#include "ifly.hpp"
#include "crypto.hpp"
#include "net.hpp"
#include "util.hpp"

#include <chrono>
#include <cstring>
#include <stdexcept>

namespace vk {

namespace {

static constexpr const char* kHost = "100ime-iat-api.xfyun.cn";
static constexpr const char* kPath = "/v2/iat";
static constexpr const char* kAppId = "100IME";
static constexpr const char* kApiKey = "15461402826c8360ebcf1270cbba88e5";
static constexpr const char* kApiSecret = "sH8v2wSSxxHTy1UNfN6dFaSqVjlmR7BB";
static constexpr size_t kChunk = 1280;

std::string auth_url() {
    std::string date = http_gmt();
    std::string origin = std::string("host: ") + kHost + "\ndate: " + date + "\nGET " + kPath + " HTTP/1.1";
    auto mac = crypto::hmac_sha256(
        reinterpret_cast<const uint8_t*>(kApiSecret), std::strlen(kApiSecret),
        reinterpret_cast<const uint8_t*>(origin.data()), origin.size());
    std::string sig = base64_encode(mac.data(), mac.size());
    std::string auth_origin = std::string("api_key=\"") + kApiKey +
                              "\", algorithm=\"hmac-sha256\", headers=\"host date request-line\", signature=\"" +
                              sig + "\"";
    std::string auth = base64_encode(auth_origin);
    return std::string("wss://") + kHost + kPath + "?authorization=" + url_encode(auth) +
           "&date=" + url_encode(date) + "&host=" + kHost;
}

std::string build_frame(int status, const uint8_t* audio_data, size_t len, bool first) {
    std::string audio_b64 = len > 0 ? base64_encode(audio_data, len) : std::string();
    std::string out;
    out.reserve((first ? 260 : 96) + audio_b64.size());
    if (first) {
        out += R"({"common":{"app_id":")";
        out += kAppId;
        out += R"("},"business":{"language":"zh_cn","domain":"iat","accent":"mandarin","vad_eos":3000,"dwa":"wpgs","nunum":1,"ptt":1},"data":{"status":)";
    } else {
        out += R"({"data":{"status":)";
    }
    out += static_cast<char>('0' + status);
    out += R"(,"format":"audio/L16;rate=16000","encoding":"raw","audio":")";
    out += audio_b64;
    out += R"("}})";
    return out;
}

} // namespace

void IflyEngine::prewarm() {
    net::pool::prewarm(kHost);
}

std::optional<std::string> ifly_pgs_text(std::map<int64_t, std::string>& segs, const Json& v) {
    const auto& r = v["data"]["result"];
    if (!r.is_object()) return std::nullopt;
    auto sn = r["sn"].as_i64();
    if (!sn.has_value()) return std::nullopt;

    std::string t;
    if (const auto* ws = r["ws"].as_array()) {
        for (const auto& w : *ws) {
            if (const auto* cw = w["cw"].as_array(); cw && !cw->empty()) {
                if (auto s = (*cw)[0]["w"].as_string()) {
                    t += *s;
                }
            }
        }
    }

    if (r["pgs"].as_string().value_or("") == "rpl") {
        if (const auto* rg = r["rg"].as_array(); rg && rg->size() == 2) {
            int64_t a = (*rg)[0].as_i64().value_or(0);
            int64_t b = (*rg)[1].as_i64().value_or(0);
            for (auto it = segs.begin(); it != segs.end();) {
                if (it->first >= a && it->first <= b) {
                    it = segs.erase(it);
                } else {
                    ++it;
                }
            }
        }
    }

    segs[*sn] = std::move(t);
    std::string out;
    for (const auto& [_, s] : segs) out += s;
    return out;
}

std::string IflyEngine::run(std::shared_ptr<audio::AudioChannel> audio_ch, PartialFn partial) {
    struct Rewarm {
        IflyEngine* e;
        ~Rewarm() { e->prewarm_async(); }
    } rewarm{this};
    audio::Lead lead(std::move(audio_ch));
    auto ws = net::WsClient::connect(auth_url(), {}, 5000);
    prewarm_async();  // replace the pooled socket we just took, ready for a back-to-back request

    std::map<int64_t, std::string> segs;
    std::string text;
    bool first = true;
    std::vector<uint8_t> buf;
    buf.reserve(kChunk * 4);
    size_t buf_pos = 0;
    bool last = false;

    auto apply = [&](const std::vector<uint8_t>& raw) -> bool {
        std::string s(reinterpret_cast<const char*>(raw.data()), raw.size());
        auto v = Json::parse(s);
        if (!v) throw std::runtime_error("讯飞响应 JSON 无效");
        int64_t code = (*v)["code"].as_i64().value_or(-1);
        if (code != 0) {
            throw std::runtime_error("讯飞" + (*v)["message"].as_string().value_or("识别失败"));
        }
        if (auto w = ifly_pgs_text(segs, *v)) {
            if (*w != text) {
                text = *w;
                if (partial) partial(text);
            }
        }
        return (*v)["data"]["status"].as_i64() == std::optional<int64_t>(2);
    };

    while (auto frame_pcm = lead.recv()) {
        size_t old_sz = buf.size();
        buf.resize(old_sz + frame_pcm->size() * 2);
        uint8_t* dst = buf.data() + old_sz;
        for (size_t i = 0; i < frame_pcm->size(); ++i) {
            uint16_t u = static_cast<uint16_t>((*frame_pcm)[i]);
            dst[i * 2] = static_cast<uint8_t>(u & 0xFF);
            dst[i * 2 + 1] = static_cast<uint8_t>((u >> 8) & 0xFF);
        }
        while (buf.size() - buf_pos >= kChunk) {
            ws.send_text(build_frame(first ? 0 : 1, buf.data() + buf_pos, kChunk, first), 15000);
            buf_pos += kChunk;
            first = false;
        }
        if (buf_pos >= buf.size()) {
            buf.clear();
            buf_pos = 0;
        } else if (buf_pos >= kChunk * 2) {
            buf.erase(buf.begin(), buf.begin() + static_cast<ptrdiff_t>(buf_pos));
            buf_pos = 0;
        }
        // Drain results that already arrived, without blocking (a 1ms wait per 20ms frame added
        // ~0.4s per request in fast mode).
        while (ws.readable(0)) {
            auto d = ws.recv_opt(5);
            if (!d.has_value()) break;
            last = apply(*d);
        }
    }

    if (buf.size() > buf_pos) {
        ws.send_text(build_frame(first ? 0 : 1, buf.data() + buf_pos, buf.size() - buf_pos, first), 15000);
        first = false;
    }
    ws.send_text(build_frame(2, nullptr, 0, first), 15000);
    trace("ifly: all audio sent");

    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(2500);
    while (!last && std::chrono::steady_clock::now() < deadline) {
        auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                       deadline - std::chrono::steady_clock::now())
                       .count();
        if (rem <= 0) break;
        if (auto d = ws.recv_opt(static_cast<int>(rem))) {
            last = apply(*d);
        }
    }

    ws.close();
    trace("ifly: done (last=%d)", last ? 1 : 0);
    if (text.empty()) {
        throw std::runtime_error("讯飞没有识别文本");
    }
    return text;
}

} // namespace vk
