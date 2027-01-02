#include "qwen.hpp"
#include "crypto.hpp"
#include "json.hpp"
#include "net.hpp"
#include "pb.hpp"
#include "util.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <poll.h>
#include <stdexcept>
#include <thread>

namespace vk {

namespace {

static constexpr const char* kVe = "1.2.35.46";
static constexpr const char* kOrigin = "https://www.qianwen.com";
static constexpr const char* kHmacKey = "2d473b000fdb53e617446f805d4eaaacbb324bd16ee9f6d8237abd0ab79c5e48";
static constexpr const char* kAesKey = "a0a6237b2b735a54";
static constexpr const char* kUa =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) "
    "Version/17.0 Safari/605.1.15 TONGYI_DESKTOP/0.1.0 QuarkPC/ime_voice";
static constexpr size_t kChunk = 3840;

void debug_log(const char* tag, const std::vector<uint8_t>& d) {
    if (std::getenv("QWEN_DEBUG")) {
        std::string s(reinterpret_cast<const char*>(d.data()), d.size());
        std::fprintf(stderr, "QWEN_%s %s\n", tag, utf8_take_chars(s, 800).c_str());
    }
}

struct QwenUtdidCache {
    std::mutex mu;
    std::string utdid;
};

QwenUtdidCache& utdid_cache() {
    static QwenUtdidCache c;
    return c;
}

std::string load_qwen_utdid() {
    auto& c = utdid_cache();
    std::lock_guard<std::mutex> lk(c.mu);
    if (!c.utdid.empty()) return c.utdid;

    auto file = data_file("qwen.json");
    if (auto b = read_file_bytes(file)) {
        std::string s(reinterpret_cast<const char*>(b->data()), b->size());
        if (auto j = Json::parse(s)) {
            if (auto u = (*j)["utdid"].as_string(); u && !u->empty()) {
                c.utdid = *u;
                return c.utdid;
            }
        }
    }
    std::string hex = to_upper_ascii(uuid_v4_simple());
    c.utdid = "VK" + hex.substr(0, 20);
    write_file_string(file, Json::object({{"utdid", c.utdid}}).dump());
    return c.utdid;
}

void reset_qwen_device() {
    {
        auto& c = utdid_cache();
        std::lock_guard<std::mutex> lk(c.mu);
        c.utdid.clear();
    }
    std::error_code ec;
    std::filesystem::remove(data_file("qwen.json"), ec);
}

struct QwenAuth {
    std::string ut;
    std::string chid;
    std::string reqt;
    std::string sign;

    static QwenAuth make() {
        std::string utdid = load_qwen_utdid();
        auto key = reinterpret_cast<const uint8_t*>(kAesKey);
        auto enc = crypto::aes128_cbc_encrypt_pkcs7(
            key, key, reinterpret_cast<const uint8_t*>(utdid.data()), utdid.size());
        std::vector<uint8_t> packed;
        packed.reserve(2 + enc.size());
        packed.push_back(0x4E);
        packed.push_back(0xA4);
        packed.insert(packed.end(), enc.begin(), enc.end());

        QwenAuth a;
        a.ut = base64_encode(packed);
        a.chid = uuid_v4() + "_1";
        a.reqt = std::to_string(now_ms());
        std::string msg = a.ut + kVe + a.chid + a.reqt;
        auto mac = crypto::hmac_sha1(
            reinterpret_cast<const uint8_t*>(kHmacKey), std::strlen(kHmacKey),
            reinterpret_cast<const uint8_t*>(msg.data()), msg.size());
        a.sign = "4ea4" + hex_encode(mac.data(), mac.size(), false);
        return a;
    }

    net::Headers headers() const {
        return {
            {"Cache-Control", "no-cache"},
            {"User-Agent", kUa},
            {"Origin", kOrigin},
            {"clt-acs-ut", url_encode(ut)},
            {"clt-acs-ve", kVe},
            {"clt-acs-kp", ""},
            {"clt-acs-reqt", reqt},
            {"clt-acs-wsgnver", "1"},
            {"clt-acs-request-params", "chid"},
            {"clt-acs-sign", sign},
            {"clt-acs-caer", "tlbe"},
            {"x-wpk-reqid", chid},
        };
    }

    std::string query() const {
        return "chid=" + chid +
               "&biz_id=ai_qwen_input&from=kkframenew_quark_asr&uc_param_str=vepffrprsvchut&ut=" +
               url_encode(ut) + "&ve=" + kVe +
               "&pf=8002&pr=qwen&fr=mac&sv=release&ch=qianwen-ime";
    }
};

struct Transcript {
    PartialFn partial;
    std::string asr;
    std::string polished;
    bool asr_done = false;
    bool polish_done = false;

    void walk(const Json& v) {
        if (auto obj = v.as_object()) {
            auto cit = obj->find("content");
            if (cit != obj->end()) {
                if (auto t = cit->second["text"].as_string(); t && !t->empty()) {
                    asr = *t;
                    if (partial) partial(*t);
                }
            }
            for (const auto& [k, child] : *obj) {
                if (child.is_string() && (k == "translatedText" || k == "translated_text")) {
                    continue;
                }
                walk(child);
            }
        } else if (auto arr = v.as_array()) {
            for (const auto& elem : *arr) {
                walk(elem);
            }
        }
    }
};

} // namespace

struct QwenEngine::Session {
    QwenAuth auth;
    net::WsClient ws;
    std::string session_id;
    std::string round_id;
    bool dead = false;
    bool attached = false;

    static std::unique_ptr<Session> open() {
        auto s = std::make_unique<Session>();
        s->auth = QwenAuth::make();
        std::string url = "wss://voice-input.qianwen.com/ws/v1/voice?" + s->auth.query();
        try {
            s->ws = net::WsClient::connect(url, s->auth.headers(), 5000);
        } catch (const std::exception& e) {
            throw std::runtime_error(std::string("千问 ") + e.what());
        }
        return s;
    }

    static std::pair<std::unique_ptr<Session>, int> open_origin_race(int timeout_ms = 4500) {
        std::mutex auth_mu;
        std::map<std::string, QwenAuth> auth_by_url;
        net::WsProbeTarget t;
        t.url = "wss://voice-input.qianwen.com/ws/v1/voice";
        t.extra_dns_hosts = {"voice-input-cn.qianwen.com"};
        t.make_request = [&]() -> std::pair<std::string, net::Headers> {
            auto a = QwenAuth::make();
            std::string url = "wss://voice-input.qianwen.com/ws/v1/voice?" + a.query();
            auto hdrs = a.headers();
            {
                std::lock_guard<std::mutex> lk(auth_mu);
                auth_by_url[url] = a;
            }
            return {std::move(url), std::move(hdrs)};
        };
        if (auto win = net::race_ws_origin({t}, timeout_ms, 6)) {
            auto s = std::make_unique<Session>();
            {
                std::lock_guard<std::mutex> lk(auth_mu);
                auto it = auth_by_url.find(win->url);
                if (it != auth_by_url.end()) s->auth = it->second;
            }
            s->ws = std::move(win->ws);
            trace("qwen: best IP elected by WS pong -> %s (%dms)",
                  net::dns::format_addr(win->addr).c_str(), win->ping_rtt_ms);
            return {std::move(s), win->ping_rtt_ms};
        }
        return {nullptr, -1};
    }

    void note_session(const std::string& id, const std::optional<std::string>& round) {
        session_id = id;
        if (round && !round->empty()) {
            round_id = *round;
        } else {
            round_id = "ro_" + id + "_0";
        }
        attached = true;
    }

    std::vector<uint8_t> attach_packet(bool polish) const {
        std::string reqt = std::to_string(now_ms());
        const char* polish_mode = polish ? "on" : "off";
        Json asr = Json::object({
            {"body", Json::object({
                {"bitDepth", "16"},
                {"channel", "mono"},
                {"format", "pcm"},
                {"maxEndSilence", "180000"},
                {"maxStartSilence", "180000"},
                {"sampleRate", "16000"},
                {"type", "manualStreamStop"},
            })},
            {"chid", auth.chid},
            {"header", Json::object({{"clt-acs-reqt", reqt}, {"ai_polish_mode", polish_mode}})},
            {"param", Json::object({})},
            {"route", "/app/live/init"},
        });
        Json pipe = Json::object({
            {"biz_data", Json::object({})},
            {"biz_id", "ai_command"},
            {"chat_client", "native"},
            {"client_tm", reqt},
            {"endpoint_config", Json::object({})},
            {"from", "kkframenew_quark_asr"},
            {"scene", "voice_input_assistant"},
            {"ai_polish_mode", polish_mode},
        });
        pb::PBuf pb;
        pb.s(1, "/voice_assistant/channel/attach")
            .s(2, auth.chid)
            .kv(3, "clt-acs-reqt", reqt)
            .kv(5, "asrConfig", asr.dump())
            .kv(5, "pipelineContext", pipe.dump())
            .kv(5, "trigger", "local_device");
        return pb.data;
    }

    pb::PBuf base(std::string_view route) const {
        pb::PBuf pb;
        pb.s(1, route)
            .s(2, auth.chid)
            .kv(3, "clt-acs-reqt", std::to_string(now_ms()))
            .kv(4, "roundId", round_id)
            .kv(4, "sessionId", session_id);
        return pb;
    }

    std::vector<uint8_t> asr_send(const uint8_t* pcm, size_t len) const {
        pb::PBuf audio;
        audio.s(1, "audio").s(2, "pcm").b(3, pcm, len);
        auto b = base("/voice_assistant/channel/asr/send");
        b.kv(5, "streamInputState", "process").m(6, audio);
        return b.data;
    }

    std::vector<uint8_t> asr_complete() const {
        return base("/voice_assistant/channel/asr/complete").data;
    }

    void ensure_attach(bool polish) {
        if (attached && !session_id.empty()) return;
        try {
            attach(polish);
        } catch (...) {
            dead = true;
            throw;
        }
    }

    void attach(bool polish) {
        ws.send_binary(attach_packet(polish), 5000);
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(3500);
        while (std::chrono::steady_clock::now() < deadline && session_id.empty()) {
            auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                           deadline - std::chrono::steady_clock::now())
                           .count();
            if (rem <= 0) break;
            auto d = ws.recv_opt(static_cast<int>(rem));
            if (!d.has_value()) break;
            debug_log("ATTACH", *d);
            std::string s(reinterpret_cast<const char*>(d->data()), d->size());
            auto v = Json::parse(s);
            if (!v) continue;
            auto sid = (*v)["data"]["sessionId"].as_string();
            if (sid && !sid->empty()) {
                note_session(*sid, (*v)["data"]["roundId"].as_string());
            }
        }
        if (session_id.empty()) {
            throw std::runtime_error("千问 attach 没有 sessionId");
        }
    }

    void handle(const std::vector<uint8_t>& d, Transcript& t) {
        debug_log("DOWN", d);
        std::string s(reinterpret_cast<const char*>(d.data()), d.size());
        auto v = Json::parse(s);
        if (!v) return;
        std::string route = (*v)["route"].as_string().value_or("");
        if (route == "/voice_assistant/voiceInput/polish/result") {
            std::string content_text;
            std::string rewrite_text;
            if (const auto* msgs = (*v)["data"]["messages"].as_array()) {
                for (const auto& m : *msgs) {
                    if (auto c = m["content"].as_string(); c && !c->empty()) {
                        content_text = *c;
                    }
                    if (auto rq = m["meta_data"]["rewrite_query"].as_string(); rq && !rq->empty()) {
                        rewrite_text = *rq;
                    }
                }
            }
            if (!content_text.empty()) {
                t.polished = std::move(content_text);
            } else if (!rewrite_text.empty()) {
                t.polished = std::move(rewrite_text);
            }
            t.polish_done = true;
            if (!t.polished.empty() && t.partial) {
                t.partial(t.polished);
            }
            return;
        }
        if (route.contains("/polish/")) {
            return;
        }
        if (auto sid = (*v)["data"]["sessionId"].as_string(); sid && !sid->empty()) {
            if (route == "/voice_assistant/channel/attach") {
                note_session(*sid, (*v)["data"]["roundId"].as_string());
            }
            if (auto nr = (*v)["data"]["newRoundId"].as_string(); nr && !nr->empty()) {
                round_id = *nr;
                t.asr_done = true;
            }
        }
        t.walk(*v);
    }
};

namespace {
bool qwen_polish_env() {
    const char* v = std::getenv("VK_QWEN_POLISH");
    if (!v) return false;
    auto lo = to_lower_ascii(v);
    return lo == "1" || lo == "true";
}
} // namespace

QwenEngine::QwenEngine() : polish_(qwen_polish_env()) {}
QwenEngine::~QwenEngine() {
    join_warm();
}

int QwenEngine::ping_origin_ms(int timeout_ms) {
    try {
        int tmo = timeout_ms > 0 ? std::max(timeout_ms, 3000) : 4500;
        auto [s, rtt] = Session::open_origin_race(tmo);
        if (s) {
            if (rtt <= 0) rtt = s->ws.ping_rtt_ms(2000);
            s->ws.close();
            return rtt;
        }
        return -1;
    } catch (...) {
        return -1;
    }
}

namespace {
// Measured: the qianwen server pings idle WebSockets and closes them ~10s later if no pong comes
// back (client-initiated pings do not help). The keep-warm loop services every warm session every
// ~2s via idle_check(), which answers those pings, so upgraded WebSockets stay alive cleanly.
// IMPORTANT: we intentionally do NOT send /voice_assistant/channel/attach during prewarm — an
// attached session left idle for >= ~20s silently degrades on the server to non-streaming fallback
// (zero interim partials until asr/complete). Sending attach at run() start only costs ~200-300ms
// (overlapping with initial speech) while keeping live streaming 100% reliable.
constexpr auto kWarmMaxAge = std::chrono::seconds(150);
constexpr auto kWarmRefreshAge = std::chrono::seconds(120);

size_t warm_pool_target() {
    static const size_t n = []() -> size_t {
        if (const char* v = std::getenv("VK_QWEN_WARM_POOL"); v && v[0] != '\0') {
            int parsed = std::atoi(v);
            return static_cast<size_t>(std::clamp(parsed, 1, 4));
        }
        return 2;
    }();
    return n;
}
} // namespace

std::unique_ptr<QwenEngine::Session> QwenEngine::take_warm() {
    while (true) {
        WarmEntry entry;
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (warm_.empty()) return nullptr;
            entry = std::move(warm_.back());
            warm_.pop_back();
        }
        auto age = std::chrono::steady_clock::now() - entry.since;
        if (age < kWarmMaxAge && entry.session->ws.idle_check()) {
            return std::move(entry.session);
        }
        trace("qwen: discarding warm session (age %.0fms)",
              std::chrono::duration<double, std::milli>(age).count());
    }
}

void QwenEngine::prewarm() {
    const size_t target = warm_pool_target();
    for (int round = 0; round < 3; ++round) {
        size_t need = 0;
        {
            std::lock_guard<std::mutex> lk(mu_);
            auto now = std::chrono::steady_clock::now();
            for (auto it = warm_.begin(); it != warm_.end();) {
                if (now - it->since >= kWarmRefreshAge) {
                    it = warm_.erase(it);
                } else if (!it->session->ws.idle_check()) {
                    // idle_check() also answers the server's keepalive pings
                    trace("qwen: warm session closed by server, dropping");
                    it = warm_.erase(it);
                } else {
                    ++it;
                }
            }
            size_t have = warm_.size() + opening_;
            if (have >= target) return;
            need = target - have;
            opening_ += need;
        }

        std::atomic<bool> any_ok{false};
        if (need >= 1 && !net::has_fastest_ip("voice-input.qianwen.com", 443)) {
            std::unique_ptr<Session> raced;
            try {
                raced = Session::open_origin_race().first;
            } catch (const std::exception& e) {
                trace("qwen: ws origin race failed: %s", e.what());
            }
            if (raced) {
                std::lock_guard<std::mutex> lk(mu_);
                if (opening_ > 0) --opening_;
                any_ok.store(true, std::memory_order_relaxed);
                warm_.push_back(WarmEntry{std::move(raced), std::chrono::steady_clock::now()});
                while (warm_.size() > target) warm_.pop_front();
                trace("qwen: warm ws ready from origin race (pool=%zu/%zu)", warm_.size(), target);
                --need;
            }
        }

        auto open_one = [this, target, &any_ok]() {
            std::unique_ptr<Session> s;
            try {
                s = open_ws_session();
            } catch (const std::exception& e) {
                trace("qwen: warm session open failed: %s", e.what());
            }
            std::lock_guard<std::mutex> lk(mu_);
            if (opening_ > 0) --opening_;
            if (s) {
                any_ok.store(true, std::memory_order_relaxed);
                warm_.push_back(WarmEntry{std::move(s), std::chrono::steady_clock::now()});
                while (warm_.size() > target) warm_.pop_front();
                trace("qwen: warm ws ready (pool=%zu/%zu)", warm_.size(), target);
            }
        };

        if (need == 1) {
            open_one();
        } else if (need > 1) {
            std::vector<std::thread> workers;
            workers.reserve(need);
            for (size_t i = 0; i < need; ++i) {
                workers.emplace_back(open_one);
            }
            for (auto& w : workers) w.join();
        }
        if (!any_ok.load(std::memory_order_relaxed)) break;
    }
}

std::unique_ptr<QwenEngine::Session> QwenEngine::open_ws_session() {
    try {
        return Session::open();
    } catch (...) {
        reset_qwen_device();
        throw;
    }
}

std::unique_ptr<QwenEngine::Session> QwenEngine::open_attached_session(bool polish) {
    auto s = open_ws_session();
    s->ensure_attach(polish);
    return s;
}

std::string QwenEngine::run(std::shared_ptr<audio::AudioChannel> audio_ch, PartialFn partial) {
    const bool want_polish = polish_.load(std::memory_order_relaxed);
    audio::Lead lead(std::move(audio_ch));
    // A used socket is never reused: re-attaching on it hangs non-deterministically (measured up
    // to 8s) and reusing the server's newRoundId yields no text. Take a warm unattached WebSocket
    // and attach fresh right now so the server's live streaming ASR never hits its ~20s idle fallback.
    auto s = take_warm();
    trace("qwen: session ready (warm=%d, polish=%d)", s ? 1 : 0, want_polish ? 1 : 0);
    prewarm_async();  // start preparing the next warm WS now, so back-to-back requests stay warm
    if (s) {
        try {
            s->ensure_attach(want_polish);
        } catch (const std::exception& e) {
            trace("qwen: warm ws attach failed (%s), reopening fresh session", e.what());
            s->ws.close();
            s = open_attached_session(want_polish);
        }
    } else {
        s = open_attached_session(want_polish);
    }
    trace("qwen: attached");

    Transcript t{std::move(partial), "", "", false, false};
    std::vector<uint8_t> pcm;
    pcm.reserve(kChunk * 4);
    size_t pcm_pos = 0;

    auto append_and_flush_pcm = [&](const std::vector<int16_t>& frame) {
        size_t old_sz = pcm.size();
        size_t bytes = frame.size() * 2;
        pcm.resize(old_sz + bytes);
        uint8_t* dst = pcm.data() + old_sz;
        for (size_t i = 0; i < frame.size(); ++i) {
            uint16_t u = static_cast<uint16_t>(frame[i]);
            dst[i * 2] = static_cast<uint8_t>(u & 0xFF);
            dst[i * 2 + 1] = static_cast<uint8_t>((u >> 8) & 0xFF);
        }
        while (pcm.size() - pcm_pos >= kChunk) {
            s->ws.send_binary(s->asr_send(pcm.data() + pcm_pos, kChunk), 15000);
            pcm_pos += kChunk;
        }
        if (pcm_pos >= pcm.size()) {
            pcm.clear();
            pcm_pos = 0;
        } else if (pcm_pos >= kChunk * 2) {
            pcm.erase(pcm.begin(), pcm.begin() + static_cast<ptrdiff_t>(pcm_pos));
            pcm_pos = 0;
        }
    };

    try {
        bool eof = false;
        while (!eof) {
            // Drain any immediately available audio frames
            std::vector<int16_t> frame;
            while (lead.try_recv(frame, &eof)) {
                append_and_flush_pcm(frame);
                // Check if any WS message arrived without blocking
                while (s->ws.has_pending()) {
                    if (auto d = s->ws.recv_opt(0)) {
                        s->handle(*d, t);
                    } else {
                        break;
                    }
                }
            }
            if (eof) break;

            // Multiplex audio wakeup pipe and WS socket via poll()
            lead.drain_wake();
            // Re-check after draining wake pipe to avoid lost wakeup
            if (lead.try_recv(frame, &eof)) {
                append_and_flush_pcm(frame);
                continue;
            }
            if (eof) break;

            struct pollfd pfds[2];
            pfds[0] = {s->ws.fd(), POLLIN, 0};
            pfds[1] = {lead.wake_fd(), POLLIN, 0};
            int pr = ::poll(pfds, 2, 50);
            if (pr > 0 && (pfds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
                if (auto d = s->ws.recv_opt(10)) {
                    s->handle(*d, t);
                    while (s->ws.has_pending()) {
                        if (auto d2 = s->ws.recv_opt(0)) {
                            s->handle(*d2, t);
                        } else {
                            break;
                        }
                    }
                }
            }
        }

        size_t rem_pcm = pcm.size() - pcm_pos;
        if (rem_pcm > 0) {
            if (pcm_pos > 0) {
                pcm.erase(pcm.begin(), pcm.begin() + static_cast<ptrdiff_t>(pcm_pos));
                pcm_pos = 0;
            }
            pcm.resize(kChunk, 0);
            s->ws.send_binary(s->asr_send(pcm.data(), pcm.size()), 15000);
        }
        s->ws.send_binary(s->asr_complete(), 15000);
        trace("qwen: all audio sent, asr/complete sent");

        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(2000);
        while (!t.asr_done && std::chrono::steady_clock::now() < deadline) {
            auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                           deadline - std::chrono::steady_clock::now())
                           .count();
            if (rem <= 0) break;
            if (auto d = s->ws.recv_opt(static_cast<int>(rem))) {
                s->handle(*d, t);
            }
        }
        if (want_polish && t.asr_done && !t.polish_done) {
            auto polish_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(2000);
            while (!t.polish_done && std::chrono::steady_clock::now() < polish_deadline) {
                auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                               polish_deadline - std::chrono::steady_clock::now())
                               .count();
                if (rem <= 0) break;
                if (auto d = s->ws.recv_opt(static_cast<int>(rem))) {
                    s->handle(*d, t);
                }
            }
        }
        trace("qwen: finished waiting (asr_done=%d, polish_done=%d)",
              t.asr_done ? 1 : 0, t.polish_done ? 1 : 0);
    } catch (...) {
        s->ws.close();
        prewarm_async();
        if (want_polish && !t.polished.empty()) {
            return t.polished;
        }
        if (!t.asr.empty()) {
            return t.asr;
        }
        throw;
    }

    s->ws.close();
    prewarm_async();  // have a fresh attached session ready for the next request
    std::string final_text = (want_polish && !t.polished.empty()) ? std::move(t.polished) : std::move(t.asr);
    if (final_text.empty()) {
        throw std::runtime_error("千问没有识别文本");
    }
    return final_text;
}

} // namespace vk
