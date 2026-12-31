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
    std::string audio_b64 = base64_encode(audio_data, len);
    Json data = Json::object({
        {"status", int64_t(status)},
        {"format", "audio/L16;rate=16000"},
        {"encoding", "raw"},
        {"audio", audio_b64},
    });
    if (first) {
        Json j = Json::object({
            {"common", Json::object({{"app_id", kAppId}})},
            {"business", Json::object({
                {"language", "zh_cn"},
                {"domain", "iat"},
                {"accent", "mandarin"},
                {"vad_eos", int64_t(3000)},
                {"dwa", "wpgs"},
                {"nunum", int64_t(1)},
                {"ptt", int64_t(1)},
            })},
            {"data", std::move(data)},
        });
        return j.dump();
    }
    return Json::object({{"data", std::move(data)}}).dump();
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
        for (int16_t sample : *frame_pcm) {
            buf.push_back(static_cast<uint8_t>(sample & 0xFF));
            buf.push_back(static_cast<uint8_t>((static_cast<uint16_t>(sample) >> 8) & 0xFF));
        }
        while (buf.size() >= kChunk) {
            ws.send_text(build_frame(first ? 0 : 1, buf.data(), kChunk, first), 15000);
            buf.erase(buf.begin(), buf.begin() + static_cast<ptrdiff_t>(kChunk));
            first = false;
        }
        // Drain results that already arrived, without blocking (a 1ms wait per 20ms frame added
        // ~0.4s per request in fast mode).
        while (ws.readable(0)) {
            auto d = ws.recv_opt(5);
            if (!d.has_value()) break;
            last = apply(*d);
        }
    }

    if (!buf.empty()) {
        ws.send_text(build_frame(first ? 0 : 1, buf.data(), buf.size(), first), 15000);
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
