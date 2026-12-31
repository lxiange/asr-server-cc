#include "baidu.hpp"
#include "crypto.hpp"
#include "json.hpp"
#include "net.hpp"
#include "opus.hpp"
#include "util.hpp"

#include <atomic>
#include <cstring>
#include <mutex>
#include <stdexcept>
#include <thread>

namespace vk {

namespace {

static constexpr const char* kHost = "https://vse.baidu.com/v2";
static constexpr const char* kVer = "4.8.3.285";
static constexpr int64_t kPid = 597;
static constexpr const char* kKey = "com.baidu.input_nlu";
static constexpr const char* kApp = "com.baidu.input";
static constexpr size_t kPack = 8;

std::vector<uint8_t> pkt(uint8_t typ, const uint8_t* payload, size_t len) {
    uint32_t n = static_cast<uint32_t>(len + 1);
    std::vector<uint8_t> v;
    v.reserve(4 + n);
    v.push_back(static_cast<uint8_t>(n & 0xFF));
    v.push_back(static_cast<uint8_t>((n >> 8) & 0xFF));
    v.push_back(static_cast<uint8_t>((n >> 16) & 0xFF));
    v.push_back(static_cast<uint8_t>((n >> 24) & 0xFF));
    v.push_back(typ);
    if (len > 0) v.insert(v.end(), payload, payload + len);
    return v;
}

std::vector<uint8_t> pkt(uint8_t typ, const std::vector<uint8_t>& payload) {
    return pkt(typ, payload.data(), payload.size());
}

std::vector<uint8_t> start_pkt(const std::string& sn, const std::string& cuid) {
    Json j = Json::object({
        {"key", kKey},
        {"appid", kPid},
        {"pam", ""},
        {"vp_pam", ""},
        {"wwd", ""},
        {"ctl", R"({"s_wake":true,"s_sdk_vad_mode":1,"s_link_switch":"ws"})"},
        {"cuid", cuid},
        {"sdk_vad_mode", int64_t(0)},
        {"pfm", ""},
        {"ver", kVer},
        {"use_mapping", int64_t(0)},
        {"map_multi_info", ""},
        {"pid", kPid},
        {"smr", int64_t(16000)},
        {"trig", int64_t(0)},
        {"enable_combined_tts", int64_t(1)},
        {"sn", sn},
        {"lsn", sn},
        {"rgn_id", ""},
        {"app", kApp},
        {"offline_auth_ctrl", int64_t(0)},
        {"cid", int64_t(0)},
        {"prop_list", Json::array({int64_t(10005)})},
        {"debug", int64_t(0)},
        {"msn", sn},
        {"crt", int64_t(0)},
        {"dep", R"({"pkg":"com.apple.mobilenotes"})"},
        {"cookie", ""},
        {"masr", int64_t(0)},
        {"midx", int64_t(1)},
        {"fun", int64_t(537198592)},
    });
    std::string raw = j.dump(2);
    auto raw_ptr = reinterpret_cast<const uint8_t*>(raw.data());
    auto defl = crypto::deflate_raw(raw_ptr, raw.size());
    uint32_t crc = crypto::crc32(raw_ptr, raw.size());
    uint32_t raw_len = static_cast<uint32_t>(raw.size());

    std::vector<uint8_t> payload;
    payload.reserve(10 + defl.size() + 8);
    payload.push_back('u');
    payload.push_back('{');
    static constexpr uint8_t kHdr[8] = {8, 0, 0, 0, 0, 0, 0, 3};
    payload.insert(payload.end(), kHdr, kHdr + 8);
    payload.insert(payload.end(), defl.begin(), defl.end());
    payload.push_back(static_cast<uint8_t>(crc & 0xFF));
    payload.push_back(static_cast<uint8_t>((crc >> 8) & 0xFF));
    payload.push_back(static_cast<uint8_t>((crc >> 16) & 0xFF));
    payload.push_back(static_cast<uint8_t>((crc >> 24) & 0xFF));
    payload.push_back(static_cast<uint8_t>(raw_len & 0xFF));
    payload.push_back(static_cast<uint8_t>((raw_len >> 8) & 0xFF));
    payload.push_back(static_cast<uint8_t>((raw_len >> 16) & 0xFF));
    payload.push_back(static_cast<uint8_t>((raw_len >> 24) & 0xFF));
    return pkt(0, payload);
}

std::optional<std::string> extract_word(const Json& v) {
    const auto* arr = v["result"]["word"].as_array();
    if (!arr || arr->empty()) return std::nullopt;
    return (*arr)[0].as_string();
}

struct BaiduTranscript {
    std::string text;
    std::optional<std::string> err;
    std::mutex mu;
    bool done = false;
};

void on_frame(BaiduTranscript& t, uint8_t typ, const uint8_t* body, size_t len, const PartialFn& partial) {
    if (typ == 244 || typ == 243 || len == 0) {
        if (typ == 243) {
            std::lock_guard<std::mutex> lk(t.mu);
            t.done = true;
        }
        return;
    }
    std::string s(reinterpret_cast<const char*>(body), len);
    auto v = Json::parse(s);
    if (!v) return;
    if (auto w = extract_word(*v)) {
        bool changed = false;
        {
            std::lock_guard<std::mutex> lk(t.mu);
            if (*w != t.text) {
                t.text = *w;
                changed = true;
            }
        }
        if (changed && partial) partial(*w);
    }
    int64_t err_no = (*v)["err_no"].as_i64().value_or(0);
    std::string kind = (*v)["result_type"].as_string().value_or("");
    std::lock_guard<std::mutex> lk(t.mu);
    if (err_no != 0 && t.text.empty()) {
        t.err = (*v)["err_msg"].as_string().value_or("识别失败");
        t.done = true;
    }
    if (kind == "TS_RESULT_TYPE_ONEBSET") {
        t.done = true;
    }
}

std::string load_baidu_cuid() {
    static std::mutex mu;
    static std::string cached;
    std::lock_guard<std::mutex> lk(mu);
    if (!cached.empty()) return cached;

    auto p = data_file("baidu.json");
    if (auto b = read_file_bytes(p)) {
        std::string s(reinterpret_cast<const char*>(b->data()), b->size());
        if (auto j = Json::parse(s)) {
            if (auto c = (*j)["cuid"].as_string(); c && !c->empty()) {
                cached = *c;
                return cached;
            }
        }
    }
    cached = to_upper_ascii(uuid_v4_simple()) + "|" + to_upper_ascii(rand_lower(9));
    write_file_string(p, Json::object({{"cuid", cached}}).dump());
    return cached;
}

} // namespace

void BaiduEngine::prewarm() {
    net::pool::prewarm("vse.baidu.com", 443, true, 2);
}

std::string BaiduEngine::run(std::shared_ptr<audio::AudioChannel> audio_ch, PartialFn partial) {
    struct Rewarm {
        BaiduEngine* e;
        ~Rewarm() { e->prewarm_async(); }
    } rewarm{this};
    audio::Lead lead(std::move(audio_ch));
    std::string sn = uuid_v4();
    std::string cuid = load_baidu_cuid();

    BaiduTranscript transcript;
    std::atomic<bool> down_stop{false};

    // Start /down streaming response in background thread
    std::thread down_thread([&, sn]() {
        try {
            auto ds = net::HttpStream::start_post_stream_response(
                std::string(kHost) + "/down?sn=" + sn,
                {{"Content-Type", "text/json"}, {"Accept-Encoding", "identity"}},
                nullptr, 0, 10000);
            if (ds.response_status() < 200 || ds.response_status() >= 300) {
                std::lock_guard<std::mutex> lk(transcript.mu);
                if (!transcript.err.has_value()) {
                    transcript.err = "下行 HTTP " + std::to_string(ds.response_status());
                }
                transcript.done = true;
                return;
            }
            std::vector<uint8_t> buf;
            size_t buf_pos = 0;
            while (!down_stop.load(std::memory_order_relaxed)) {
                auto chunk = ds.read_body_chunk(8000);
                if (!chunk.has_value() || chunk->empty()) break;
                buf.insert(buf.end(), chunk->begin(), chunk->end());
                while (buf.size() - buf_pos >= 4) {
                    const uint8_t* p = buf.data() + buf_pos;
                    uint32_t n = static_cast<uint32_t>(p[0]) |
                                 (static_cast<uint32_t>(p[1]) << 8) |
                                 (static_cast<uint32_t>(p[2]) << 16) |
                                 (static_cast<uint32_t>(p[3]) << 24);
                    if (n == 0 || n > 1000000 || buf.size() - buf_pos < 4 + n) break;
                    uint8_t typ = p[4];
                    on_frame(transcript, typ, p + 5, n - 1, partial);
                    buf_pos += 4 + n;
                }
                if (buf_pos >= buf.size()) {
                    buf.clear();
                    buf_pos = 0;
                } else if (buf_pos >= 4096) {
                    buf.erase(buf.begin(), buf.begin() + static_cast<ptrdiff_t>(buf_pos));
                    buf_pos = 0;
                }
                {
                    std::lock_guard<std::mutex> lk(transcript.mu);
                    if (transcript.done) break;
                }
            }
        } catch (const std::exception& e) {
            std::lock_guard<std::mutex> lk(transcript.mu);
            if (!transcript.err.has_value()) {
                transcript.err = std::string("下行失败：") + e.what();
            }
            transcript.done = true;
        }
    });

    // Open /up chunked upload stream
    try {
        auto up = net::HttpStream::start_chunked_post(
            std::string(kHost) + "/up?sn=" + sn,
            {{"Content-Type", "application/octet-stream"}},
            10000);
        net::pool::prewarm("vse.baidu.com", 443, true, 2);  // ready for a back-to-back request

        auto sp = start_pkt(sn, cuid);
        up.write_chunk(sp.data(), sp.size(), 10000);

        static const char kLog[] = R"({"realtime-log":"INPUT&a1&13.3.16.2&0&com.baidu.input"})";
        auto lp = pkt(5, reinterpret_cast<const uint8_t*>(kLog), std::strlen(kLog));
        up.write_chunk(lp.data(), lp.size(), 10000);

        auto enc = Opus::baidu();
        std::vector<uint8_t> batch;
        batch.reserve(2048);
        bool first = true;
        size_t n = 0;
        while (auto frame = lead.recv()) {
            if (first && batch.empty()) {
                batch.push_back(0x44);
                batch.push_back(0);
                batch.push_back(0);
                batch.push_back(0);
            }
            auto bd = enc.encode_bd(*frame);
            batch.insert(batch.end(), bd.begin(), bd.end());
            n += 1;
            if (n >= kPack) {
                first = false;
                auto p = pkt(1, batch);
                up.write_chunk(p.data(), p.size(), 10000);
                batch.clear();
                n = 0;
            }
        }
        if (!batch.empty()) {
            auto p = pkt(1, batch);
            up.write_chunk(p.data(), p.size(), 10000);
        }
        auto p9 = pkt(9, {});
        auto p7 = pkt(7, {});
        up.write_chunk(p9.data(), p9.size(), 10000);
        up.write_chunk(p7.data(), p7.size(), 10000);
        trace("baidu: all audio sent");
        bool already_done = false;
        {
            std::lock_guard<std::mutex> lk(transcript.mu);
            already_done = transcript.done;
        }
        if (!already_done) {
            try {
                up.finish_chunked_post(4000);
            } catch (...) {
            }
            trace("baidu: /up response received");
        } else {
            up.close();
            trace("baidu: /down already done, skipping /up finish wait");
        }
    } catch (...) {
        down_stop.store(true, std::memory_order_relaxed);
        if (down_thread.joinable()) down_thread.join();
        throw;
    }

    if (down_thread.joinable()) down_thread.join();
    trace("baidu: /down finished");

    std::lock_guard<std::mutex> lk(transcript.mu);
    if (transcript.err.has_value() && transcript.text.empty()) {
        throw std::runtime_error("百度" + *transcript.err);
    }
    return transcript.text;
}

} // namespace vk
