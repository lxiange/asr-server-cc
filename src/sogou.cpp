#include "sogou.hpp"
#include "json.hpp"
#include "net.hpp"
#include "opus.hpp"
#include "util.hpp"

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <mutex>
#include <stdexcept>

namespace vk {

namespace {

static constexpr const char* kHost = "https://ltalk.speech.sogou.com/index.lt";
static constexpr size_t kPack = 10;       // 200ms per POST when streaming in real time
static constexpr size_t kFastPack = 500;  // 10s per POST in fast (file) mode
static constexpr int kTypeNo = 20512;
static constexpr int kVer = 1258;
static constexpr const char* kPkg = "com.sogou.sogouinput";

void append_opus(std::vector<uint8_t>& out, const std::vector<uint8_t>& op) {
    out.push_back('o');
    out.push_back('p');
    out.push_back('u');
    out.push_back('s');
    uint32_t len = static_cast<uint32_t>(op.size());
    out.push_back(static_cast<uint8_t>(len & 0xFF));
    out.push_back(static_cast<uint8_t>((len >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>((len >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((len >> 24) & 0xFF));
    out.insert(out.end(), op.begin(), op.end());
}

std::optional<std::string> extract_word(const Json& v) {
    const auto* res = v["result"].as_array();
    if (!res || res->empty()) return std::nullopt;
    const auto* vs = (*res)[0]["vs"].as_array();
    if (!vs || vs->empty()) return std::nullopt;
    return (*vs)[0]["s"].as_string();
}

std::string load_sogou_imei() {
    static std::mutex mu;
    static std::string cached;
    std::lock_guard<std::mutex> lk(mu);
    if (!cached.empty()) return cached;

    auto p = data_file("sogou.json");
    if (auto b = read_file_bytes(p)) {
        std::string s(reinterpret_cast<const char*>(b->data()), b->size());
        if (auto j = Json::parse(s)) {
            if (auto imei = (*j)["imei"].as_string(); imei && !imei->empty()) {
                cached = *imei;
                return cached;
            }
        }
    }
    cached = to_upper_ascii(uuid_v4());
    write_file_string(p, Json::object({{"imei", cached}}).dump());
    return cached;
}

Json post_batch(const std::string& imei, uint64_t start, int64_t seq, const std::vector<uint8_t>& blob) {
    std::string url = std::string(kHost) +
                      "?area=0&base_no=&cancel=0&imei_no=" + imei +
                      "&start_time=" + std::to_string(start) +
                      "&sequence_no=" + std::to_string(seq) +
                      "&voice_length=" + std::to_string(blob.size()) +
                      "&result_amount=5&type_no=" + std::to_string(kTypeNo) +
                      "&v=" + std::to_string(kVer) +
                      "&package_name=" + kPkg +
                      "&action_type=0&input_type=0&partial=1&token=0&net_type=wifi&action_time=" +
                      std::to_string(now_ms()) +
                      "&entry_type=0&contactkey=%7C%7C" + imei + "%7C%7C&chuosign=0&audio_type=1";

    static const char kPrefix[] = "voice_content=";
    std::vector<uint8_t> body;
    body.reserve(14 + blob.size());
    body.insert(body.end(), kPrefix, kPrefix + 14);
    body.insert(body.end(), blob.begin(), blob.end());

    auto resp = net::http_post(url, {}, body, 15000);
    std::string s(reinterpret_cast<const char*>(resp.body.data()), resp.body.size());
    if (trace_enabled()) {
        std::string flat = s;
        for (char& c : flat) if (c == '\n' || c == '\r') c = ' ';
        trace("sogou: seq=%lld bytes=%zu resp=%.300s", static_cast<long long>(seq), blob.size(), flat.c_str());
    }
    auto j = Json::parse(s);
    if (!j) {
        throw std::runtime_error("搜狗响应 JSON 无效 (HTTP " + std::to_string(resp.status) + ")");
    }
    return *j;
}

} // namespace

void SogouEngine::prewarm() {
    // Requests use HTTP keep-alive, so the pooled socket is returned after each run.
    net::pool::prewarm("ltalk.speech.sogou.com");
}

std::string SogouEngine::run(std::shared_ptr<audio::AudioChannel> audio_ch, PartialFn partial) {
    const bool streaming = audio_ch->is_streaming();
    audio::Lead lead(std::move(audio_ch));
    std::string imei = load_sogou_imei();
    // The server dedups requests by (device, start_time, sequence_no): concurrent requests that start
    // in the same millisecond got "duplicated_request" and an empty result. Make it unique.
    static std::atomic<uint64_t> last_start{0};
    uint64_t start = now_ms();
    uint64_t prev = last_start.load();
    while (true) {
        uint64_t want = std::max(start, prev + 1);
        if (last_start.compare_exchange_weak(prev, want)) {
            start = want;
            break;
        }
    }
    Opus enc(Opus::AUDIO, 16000, 5);

    std::vector<uint8_t> batch;
    size_t n = 0;
    // Server protocol (verified): sequence_no starts at 1 (a batch sent with 0 is silently dropped),
    // and the final batch carries a negative sequence_no, which triggers the full multi-pass decode
    // with punctuation ("decoded_completely"); without it the tail of the utterance is lost.
    // In fast (file) mode we send large batches: each POST costs one round trip, and small batches
    // sent faster than real time make the server fail with socket_read_failed.
    const size_t pack = (!streaming && audio::is_fast_mode()) ? kFastPack : kPack;
    int64_t seq = 1;
    std::string text;
    std::optional<std::vector<uint8_t>> ready;  // full batch held back until we know it isn't last

    auto handle = [&](const Json& v, bool final_batch) {
        if (auto word = extract_word(v)) {
            if (final_batch || *word != text) {
                bool changed = *word != text;
                text = *word;
                if (changed && partial) partial(text);
            }
        }
        int64_t st = v["status"].as_i64().value_or(0);
        if (st < 0 && text.empty()) {
            throw std::runtime_error("搜狗" + v["message"].as_string().value_or("识别失败"));
        }
    };

    while (auto frame = lead.recv()) {
        if (ready) {
            handle(post_batch(imei, start, seq, *ready), false);
            ready.reset();
            seq += 1;
        }
        append_opus(batch, enc.encode(*frame));
        n += 1;
        if (streaming) {
            // Drain any frames queued during the previous HTTP RTT so live streaming never falls behind.
            std::vector<int16_t> extra;
            bool eof = false;
            while (n < kFastPack && lead.try_recv(extra, &eof)) {
                append_opus(batch, enc.encode(extra));
                n += 1;
            }
        }
        if (n >= pack) {
            ready = std::move(batch);
            batch.clear();
            n = 0;
        }
    }

    if (ready && !batch.empty()) {
        handle(post_batch(imei, start, seq, *ready), false);
        seq += 1;
        ready = std::move(batch);
    } else if (!ready) {
        ready = std::move(batch);
    }
    handle(post_batch(imei, start, -seq, *ready), true);
    return text;
}

} // namespace vk
