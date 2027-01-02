#include "wetype.hpp"
#include "crypto.hpp"
#include "json.hpp"
#include "net.hpp"
#include "opus.hpp"
#include "pb.hpp"
#include "util.hpp"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <map>
#include <stdexcept>
#include <thread>

namespace vk {

namespace {

static constexpr size_t kPacketsPerRequest = 6;
static constexpr const char* kHost = "wetype.weixin.qq.com";
static constexpr const char* kSignKey = "zN7rB3bL4pO8jW1o";
static constexpr const char* kBootKey = "D4Y5U3Y2M0C0T7N4P1P7O2N6E1I2Y1U6";
static constexpr const char* kVersion = "2.2.3(657)";
static constexpr const char* kOsType = "5";
static constexpr const char* kPlatform = "2";
static constexpr const char* kDeviceModel = "Mac16,12";
static constexpr uint64_t kCmdDh = 2147483646ULL;
static constexpr uint64_t kCmdUin = 0x7FFFFDFDULL;
static constexpr uint64_t kCmdNotify = 8074ULL;
static constexpr uint64_t kCmdVoice = 4548ULL;

struct VoicePacket {
    std::string_view voice_id;
    const std::vector<uint8_t>* opus = nullptr;
    uint64_t seq = 0;
    size_t total = 0;
    bool is_end = false;
};

struct Reply {
    uint64_t status = 0;
    std::map<std::string, std::string> headers;
    std::vector<uint8_t> body;
};

std::vector<uint8_t> aes_enc(const uint8_t key[32], const uint8_t* data, size_t len) {
    return crypto::aes256_ecb_encrypt_pkcs7(key, data, len);
}

std::vector<uint8_t> aes_dec(const uint8_t key[32], const std::vector<uint8_t>& data) {
    return crypto::aes256_ecb_decrypt_pkcs7(key, data.data(), data.size());
}

struct WeTypeIdentityCache {
    std::mutex mu;
    bool loaded = false;
    std::string device;
    std::string uin;
};

WeTypeIdentityCache& identity_cache() {
    static WeTypeIdentityCache c;
    return c;
}

bool load_cached_identity(std::string& out_device, std::string& out_uin) {
    auto& c = identity_cache();
    std::lock_guard<std::mutex> lk(c.mu);
    if (!c.loaded) {
        c.loaded = true;
        auto file = data_file("wetype.json");
        if (auto bytes = read_file_bytes(file)) {
            std::string s(reinterpret_cast<const char*>(bytes->data()), bytes->size());
            if (auto j = Json::parse(s)) {
                auto d = (*j)["device"].as_string();
                auto u = (*j)["uin"].as_string();
                if (d && u && !d->empty() && !u->empty()) {
                    c.device = *d;
                    c.uin = *u;
                }
            }
        }
    }
    if (!c.device.empty() && !c.uin.empty()) {
        out_device = c.device;
        out_uin = c.uin;
        return true;
    }
    return false;
}

void save_cached_identity(const std::string& dev, const std::string& uin) {
    auto& c = identity_cache();
    {
        std::lock_guard<std::mutex> lk(c.mu);
        c.loaded = true;
        c.device = dev;
        c.uin = uin;
    }
    Json id = Json::object({{"device", dev}, {"uin", uin}});
    write_file_string(data_file("wetype.json"), id.dump());
}

size_t wetype_pool_target() {
    static const size_t n = []() -> size_t {
        if (const char* v = std::getenv("VK_WETYPE_WARM_POOL"); v && v[0] != '\0') {
            int parsed = std::atoi(v);
            return static_cast<size_t>(std::clamp(parsed, 1, 4));
        }
        return 2;
    }();
    return n;
}

bool wetype_no_polish() {
    static const bool flag = []() {
        const char* v = std::getenv("WETYPE_NO_POLISH");
        if (!v) return false;
        auto lo = to_lower_ascii(v);
        return lo == "1" || lo == "true";
    }();
    return flag;
}

} // namespace

struct WeTypeEngine::Client {
    net::WsClient ws;
    bool dead = false;
    uint64_t task = 0;
    std::string uin = "0";
    std::string device;
    std::optional<std::vector<uint8_t>> session_key;
    std::string server_public;
    std::string uin_token;

    static std::unique_ptr<Client> open() {
        auto c = std::make_unique<Client>();
        c->ws = net::WsClient::connect(
            std::string("wss://") + kHost + "/",
            {{"Sec-WebSocket-Protocol", "wxws_pb"}},
            5000);
        c->handshake();
        return c;
    }

    static std::pair<std::unique_ptr<Client>, int> open_origin_race(int timeout_ms = 4500,
                                                                    bool do_handshake = true) {
        net::WsProbeTarget t;
        t.url = std::string("wss://") + kHost + "/";
        t.headers = {{"Sec-WebSocket-Protocol", "wxws_pb"}};
        // Respect Tencent's GeoDNS for wetype.weixin.qq.com: overseas users resolve to
        // oversea.wetype.weixin.qq.com (Tencent Cloud Global Accelerator, ~7ms TCP, 0% loss),
        // while Mainland China users resolve to sh.wetype.weixin.qq.com automatically.
        // Do NOT force sh.wetype.weixin.qq.com for overseas users, as cross-Pacific public
        // internet to Shanghai suffers packet-loss stalls on long voice streams.
        if (auto win = net::race_ws_origin({t}, timeout_ms, 6)) {
            auto c = std::make_unique<Client>();
            c->ws = std::move(win->ws);
            trace("wetype: best IP elected by WS pong -> %s (%dms)",
                  net::dns::format_addr(win->addr).c_str(), win->ping_rtt_ms);
            if (do_handshake) c->handshake();
            return {std::move(c), win->ping_rtt_ms};
        }
        return {nullptr, -1};
    }

    const uint8_t* key32() const {
        if (!session_key.has_value() || session_key->size() != 32) {
            throw std::runtime_error("微信会话密钥缺失");
        }
        return session_key->data();
    }

    void handshake() {
        roundtrip("/timestamp", {}, 0, "1", "");
        std::string saved_device, saved_uin;
        bool has_saved = load_cached_identity(saved_device, saved_uin);
        if (has_saved) {
            device = saved_device;
            uin = saved_uin;
            try {
                exchange_key(false);
            } catch (...) {
                register_device();
            }
        } else {
            register_device();
        }
        if (!has_saved || saved_device != device || saved_uin != uin) {
            save_cached_identity(device, uin);
        }
        auto body = aes_enc(key32(), nullptr, 0);
        roundtrip("/api_v2", body, kCmdNotify, "1", "");
    }

    void exchange_key(bool need_uin) {
        auto [k, pub_hex] = crypto::secp128r1::keypair();
        pb::PBuf req;
        req.s(1, pub_hex).s(2, pub_hex);
        if (need_uin) {
            req.v(3, 1);
        }
        req.s(4, device);
        if (!need_uin) {
            uint64_t u = 0;
            try { u = std::stoull(uin); } catch (...) {}
            req.v(5, u);
        }
        req.s(7, "").s(8, kDeviceModel).s(9, "");
        auto enc = aes_enc(reinterpret_cast<const uint8_t*>(kBootKey), req.data.data(), req.data.size());
        auto body = request("/oauth_pubkey_v2", enc, kCmdDh, "");
        auto plain = aes_dec(reinterpret_cast<const uint8_t*>(kBootKey), body);
        auto f = pb::parse(plain);
        auto server = f.str(2);
        if (!server.has_value()) {
            throw std::runtime_error("微信密钥交换不完整");
        }
        auto token = f.str(4);
        if (need_uin && !token.has_value()) {
            throw std::runtime_error("微信密钥交换不完整");
        }
        std::string sx = crypto::secp128r1::shared_x(k, *server);
        session_key = std::vector<uint8_t>(sx.begin(), sx.end());
        server_public = *server;
        uin_token = token.value_or("");
    }

    void register_device() {
        uin = "0";
        size_t model_len = std::strlen(kDeviceModel);
        std::string body = "MAC" + std::string(17 - model_len, '0') + kDeviceModel + rand_lower(12);
        device = body + crypto::md5_upper_hex(body + kSignKey);
        exchange_key(true);

        pb::PBuf req;
        req.s(1, device).s(2, server_public).s(4, uin_token);
        auto enc = aes_enc(key32(), req.data.data(), req.data.size());
        std::string tok = uin_token;
        auto r = request("/gen_uin_v2", enc, kCmdUin, tok);
        auto plain = aes_dec(key32(), r);
        auto issued = pb::parse(plain).varint(2);
        if (!issued.has_value() || *issued == 0) {
            throw std::runtime_error("微信未签发 UIN");
        }
        uin = std::to_string(*issued);
    }

    struct VoiceReply {
        std::string text;
        std::string polished;
        bool is_final = false;
    };

    VoiceReply voice(const VoicePacket& p) {
        pb::PBuf inner;
        inner.s(2, p.voice_id);
        if (p.opus && !p.opus->empty()) {
            inner.b(4, *p.opus);
        }
        inner.v(5, 5);
        if (p.is_end) {
            inner.v(6, 1);
        }
        inner.v(7, p.seq);
        if (p.total > 0) {
            inner.v(11, static_cast<uint64_t>(p.total));
        }
        inner.v(22, 1).v(23, 1).v(24, 1);
        pb::PBuf outer;
        outer.m(1, inner);
        auto compressed = crypto::snappy::compress(outer.data.data(), outer.data.size());
        auto body = aes_enc(key32(), compressed.data(), compressed.size());
        auto r = roundtrip("/api_v2", body, kCmdVoice, "2", "", 6000);
        if (r.status != 200 || r.body.empty()) {
            throw std::runtime_error("微信语音请求失败 " + std::to_string(r.status));
        }
        auto plain = aes_dec(key32(), r.body);
        std::string ctype;
        if (auto it = r.headers.find("Kb-CompressionType"); it != r.headers.end()) {
            ctype = it->second;
        } else if (auto it2 = r.headers.find("CompressionType"); it2 != r.headers.end()) {
            ctype = it2->second;
        }
        if (ctype == "2") {
            plain = crypto::snappy::decompress(plain.data(), plain.size());
        }
        auto top = pb::parse(plain);
        auto inner_bytes = top.bytes(1);
        auto f = inner_bytes.has_value() ? pb::parse(*inner_bytes) : pb::parse(plain);
        return VoiceReply{
            f.str(4).value_or(""),
            f.str(14).value_or(""),
            f.varint(5).value_or(0) == 1,
        };
    }

    std::vector<uint8_t> request(const std::string& path,
                                 const std::vector<uint8_t>& body,
                                 uint64_t cmd,
                                 const std::string& token) {
        auto r = roundtrip(path, body, cmd, "1", token);
        if (r.status != 200 || r.body.empty()) {
            throw std::runtime_error("微信 " + path + " 状态 " + std::to_string(r.status));
        }
        return r.body;
    }

    Reply roundtrip(const std::string& path,
                    const std::vector<uint8_t>& body,
                    uint64_t cmd,
                    const std::string& compress,
                    const std::string& token,
                    int io_timeout_ms = 8000) {
        try {
            return roundtrip_inner(path, body, cmd, compress, token, io_timeout_ms);
        } catch (...) {
            dead = true;
            throw;
        }
    }

    Reply roundtrip_inner(const std::string& path,
                          const std::vector<uint8_t>& body,
                          uint64_t cmd,
                          const std::string& compress,
                          const std::string& token,
                          int io_timeout_ms) {
        bool dh = (cmd == kCmdDh);
        bool gen_uin = (cmd == kCmdUin);
        if (!(dh || gen_uin)) {
            task += 1;
        }
        uint64_t task_id = (dh || gen_uin) ? cmd : task;
        std::string trace = rand_lower(16);
        std::string md5 = crypto::md5_upper_hex(body);
        std::string ts = std::to_string(now_ms());
        std::string cmd_str = std::to_string(cmd);
        std::string task_str = std::to_string(task_id);

        std::string sign_input;
        if (dh) {
            sign_input = std::string(kOsType) + kVersion + kPlatform + ts + md5 + trace + cmd_str + kSignKey;
        } else if (gen_uin) {
            sign_input = std::string(kOsType) + kVersion + kPlatform + ts + md5 + token + trace + cmd_str + kSignKey;
        } else {
            sign_input = std::string(kOsType) + kVersion + kPlatform + cmd_str + "0" + ts + md5 + uin + trace + task_str + kSignKey;
        }
        auto digest = crypto::sha256(reinterpret_cast<const uint8_t*>(sign_input.data()), sign_input.size());
        std::string sign = hex_encode(digest.data(), digest.size(), true);

        std::vector<std::pair<std::string, std::string>> headers;
        if (!token.empty()) {
            headers.emplace_back("Kb-GenUinToken", token);
        }
        headers.emplace_back("Kb-Uin", uin);
        if (dh || gen_uin) {
            headers.emplace_back("Kb-DeviceCodeRestrictionV2", "1");
        }
        if (!dh) {
            if (session_key.has_value() && session_key->size() >= 4) {
                std::string suffix(reinterpret_cast<const char*>(session_key->data() + session_key->size() - 4), 4);
                headers.emplace_back("Kb-SharedKeySuffix", suffix);
            }
            headers.emplace_back("Kb-CmdId", cmd_str);
            headers.emplace_back("Kb-SubCmdId", "0");
        }
        headers.emplace_back("Kb-OsType", kOsType);
        headers.emplace_back("Kb-Version", kVersion);
        headers.emplace_back("Kb-SystemVersion", "27.0.0");
        headers.emplace_back("Kb-PackageType", "3");
        headers.emplace_back("Use_DebugNet", "0");
        headers.emplace_back("Kb-TimeStamp", ts);
        headers.emplace_back("Kb-BodyMd5", md5);
        headers.emplace_back("Kb-TraceId", trace);
        headers.emplace_back("Kb-TaskId", task_str);
        headers.emplace_back("Kb-Scene", "2");
        headers.emplace_back("Kb-Sign", sign);
        headers.emplace_back("Content-Length", std::to_string(body.size()));
        headers.emplace_back("Kb-CompressionType", compress);
        headers.emplace_back("Content-Type", "application/octet-stream");
        headers.emplace_back("HOST", kHost);

        pb::PBuf http;
        http.s(1, "POST").s(3, path).s(4, "");
        for (const auto& [k, v] : headers) {
            http.kv(5, k, v);
        }
        http.b(6, body);

        pb::PBuf frame;
        frame.v(1, 0).v(2, 0).v(3, task_id).m(5, http);
        ws.send_binary(frame.data, io_timeout_ms);

        auto raw = ws.recv(io_timeout_ms);
        auto top = pb::parse(raw);
        auto f4 = top.bytes(4);
        pb::Fields fields = f4.has_value() ? pb::parse(*f4) : pb::Fields{};

        Reply reply;
        reply.status = fields.varint(2).value_or(0);
        reply.body = fields.bytes(5).value_or(std::vector<uint8_t>{});
        for (const auto& [f, v] : fields.items) {
            if (f == 5 || v.kind != pb::Val::Kind::Bytes) continue;
            try {
                auto kv = pb::parse(v.bytes_val);
                if (kv.items.size() >= 2 &&
                    kv.items[0].second.kind == pb::Val::Kind::Bytes &&
                    kv.items[1].second.kind == pb::Val::Kind::Bytes) {
                    const auto& kb = kv.items[0].second.bytes_val;
                    const auto& vb = kv.items[1].second.bytes_val;
                    reply.headers[std::string(reinterpret_cast<const char*>(kb.data()), kb.size())] =
                        std::string(reinterpret_cast<const char*>(vb.data()), vb.size());
                }
            } catch (...) {
            }
        }
        return reply;
    }
};

WeTypeEngine::WeTypeEngine() : polish_(!wetype_no_polish()) {}
WeTypeEngine::~WeTypeEngine() {
    join_warm();
}

int WeTypeEngine::ping_origin_ms(int timeout_ms) {
    try {
        int tmo = timeout_ms > 0 ? std::max(timeout_ms, 3000) : 4500;
        auto [c, rtt] = Client::open_origin_race(tmo, false);
        if (c) {
            if (rtt <= 0) rtt = c->ws.ping_rtt_ms(2000);
            c->ws.close();
            return rtt;
        }
        return -1;
    } catch (...) {
        return -1;
    }
}

std::pair<std::unique_ptr<WeTypeEngine::Client>, bool> WeTypeEngine::take_client() {
    while (true) {
        WarmClient entry;
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (pool_.empty()) break;
            entry = std::move(pool_.back());
            pool_.pop_back();
        }
        // idle_check() catches a connection the server already closed, which would otherwise
        // cost a failed round trip (or a 15s timeout) before reconnecting.
        if (entry.client && !entry.client->dead && entry.client->ws.idle_check()) {
            return {std::move(entry.client), true};
        }
    }
    return {Client::open(), false};
}

void WeTypeEngine::prewarm() {
    using namespace std::chrono;
    const size_t target = wetype_pool_target();
    size_t need = 0;
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto now = steady_clock::now();
        for (auto it = pool_.begin(); it != pool_.end();) {
            if (!it->client || it->client->dead) {
                it = pool_.erase(it);
                continue;
            }
            if (now - it->last_used >= seconds(8)) {
                // The server drops a silent connection after ~20s: a WebSocket ping keeps it open.
                if (it->client->ws.idle_check()) {
                    try {
                        it->client->ws.send_ping(5000);
                        it->last_used = now;
                        trace("wetype: keepalive ping");
                        ++it;
                        continue;
                    } catch (...) {
                    }
                }
                it = pool_.erase(it);
                continue;
            }
            ++it;
        }
        size_t have = pool_.size() + opening_;
        if (have >= target) return;
        need = target - have;
        opening_ += need;
    }

    if (need >= 1 && !net::has_fastest_ip(kHost, 443)) {
        std::unique_ptr<Client> raced;
        try {
            raced = Client::open_origin_race().first;
        } catch (const std::exception& e) {
            trace("wetype: ws origin race failed: %s", e.what());
        }
        if (raced && !raced->dead) {
            std::lock_guard<std::mutex> lk(mu_);
            if (opening_ > 0) --opening_;
            pool_.push_back(WarmClient{std::move(raced), steady_clock::now()});
            while (pool_.size() > target) pool_.pop_front();
            trace("wetype: warm client ready from origin race (pool=%zu/%zu)", pool_.size(), target);
            --need;
        }
    }

    if (need == 0) return;

    auto open_one = [this, target]() {
        std::unique_ptr<Client> c;
        try {
            c = Client::open(); // ~1s handshake (ECDH + device auth), done outside the lock
        } catch (const std::exception& e) {
            trace("wetype: warm client open failed: %s", e.what());
        }
        std::lock_guard<std::mutex> lk(mu_);
        if (opening_ > 0) --opening_;
        if (c && !c->dead) {
            pool_.push_back(WarmClient{std::move(c), steady_clock::now()});
            while (pool_.size() > target) pool_.pop_front();
            trace("wetype: warm client ready (pool=%zu/%zu)", pool_.size(), target);
        }
    };

    if (need == 1) {
        open_one();
    } else {
        std::vector<std::thread> workers;
        workers.reserve(need);
        for (size_t i = 0; i < need; ++i) workers.emplace_back(open_one);
        for (auto& w : workers) w.join();
    }
}

std::string WeTypeEngine::run(std::shared_ptr<audio::AudioChannel> audio_ch, PartialFn partial) {
    const bool streaming = audio_ch->is_streaming();
    audio::Lead lead(std::move(audio_ch));
    auto [c, reused] = take_client();
    trace("wetype: client ready (reused=%d)", reused ? 1 : 0);
    // Top up warm pool in background so concurrent requests don't pay a ~1s cold handshake.
    prewarm_async();

    std::string voice_id = uuid_v4_simple();
    size_t total = 0;
    uint64_t seq = 0;
    std::string text;
    std::string polished;
    bool asr_final = false;

    auto send_pkt = [&](const std::vector<uint8_t>* opus, uint64_t pkt_seq, bool is_end) {
        VoicePacket pkt{voice_id, opus, pkt_seq, total, is_end};
        Client::VoiceReply res;
        try {
            res = c->voice(pkt);
        } catch (...) {
            if (!reused) throw;
            c = Client::open();
            res = c->voice(pkt);
        }
        reused = false;
        if (!res.text.empty()) {
            if (partial) partial(res.text);
            text = res.text;
        }
        if (!res.polished.empty()) {
            polished = res.polished;
        }
        if (res.is_final) {
            asr_final = true;
        }
    };

    auto upload = [&](const std::vector<std::vector<uint8_t>>& batch, bool is_end) {
        seq += 1;
        std::vector<uint8_t> framed;
        if (seq == 1) {
            static const char kHdr[] = "#!OPUS_RAW_V1";
            framed.insert(framed.end(), kHdr, kHdr + 13);
            framed.push_back(2);
            framed.push_back(1);
            framed.push_back(0);
        }
        for (const auto& p : batch) {
            framed.push_back(static_cast<uint8_t>(p.size() & 0xFF));
            framed.push_back(static_cast<uint8_t>((p.size() >> 8) & 0xFF));
            framed.insert(framed.end(), p.begin(), p.end());
        }
        total += framed.size();
        send_pkt(&framed, seq, is_end);
    };

    size_t packets_per_req = (!streaming && audio::is_fast_mode()) ? 200 : kPacketsPerRequest;
    Opus enc(Opus::AUDIO, 64000, 5);
    std::vector<std::vector<uint8_t>> packets;
    while (auto frame = lead.recv()) {
        packets.push_back(enc.encode(*frame));
        if (streaming) {
            // Drain any frames already queued while waiting on the previous RTT so high-RTT
            // live streaming never builds a multi-second backlog.
            std::vector<int16_t> extra;
            bool eof = false;
            while (packets.size() < 200 && lead.try_recv(extra, &eof)) {
                packets.push_back(enc.encode(extra));
            }
        }
        if (packets.size() >= packets_per_req) {
            upload(packets, false);
            packets.clear();
        }
    }
    upload(packets, true);
    trace("wetype: all audio uploaded (seq=%llu, final=%d, text=%zu bytes, polished=%zu bytes)",
          static_cast<unsigned long long>(seq), asr_final ? 1 : 0, text.size(), polished.size());

    // Phase 1: Wait for server ASR finalization (protobuf field 5 == 1).
    // - On silence/accidental tap, the server already replies final=1 with text="" on the
    //   end packet, so we exit immediately (~180ms) instead of polling for 3+ seconds.
    // - On long batch uploads, polling until final=1 prevents returning a truncated interim
    //   result and guarantees final punctuation/corrections are included.
    if (!asr_final) {
        static constexpr int kFinalPollMs[] = {80, 100, 120, 150, 200, 250, 250, 250};
        for (size_t i = 0; i < sizeof(kFinalPollMs) / sizeof(kFinalPollMs[0]) && !asr_final; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(kFinalPollMs[i]));
            send_pkt(nullptr, 0, true);
            trace("wetype: final poll #%zu (final=%d, text=%zu bytes, polished=%zu bytes)",
                  i + 1, asr_final ? 1 : 0, text.size(), polished.size());
        }
    }

    // Phase 2: If server-side polish is enabled and we got non-empty text without a polish
    // rewrite yet, do up to 2 short extra polls. WeType only populates field 14 when it
    // chooses to rewrite the utterance, so capping at 2 polls avoids a 3s stall on clean speech.
    const bool want_polish = polish_.load(std::memory_order_relaxed);
    if (want_polish && !text.empty() && polished.empty()) {
        static constexpr int kPolishPollMs[] = {150, 250};
        for (size_t i = 0; i < sizeof(kPolishPollMs) / sizeof(kPolishPollMs[0]) && polished.empty(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(kPolishPollMs[i]));
            send_pkt(nullptr, 0, true);
            trace("wetype: polish poll #%zu (text=%zu bytes, polished=%zu bytes)",
                  i + 1, text.size(), polished.size());
        }
    }

    std::string final_text = (want_polish && !polished.empty())
                                 ? std::move(polished)
                                 : (text.empty() ? std::move(polished) : std::move(text));
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (c && !c->dead) {
            pool_.push_back(WarmClient{std::move(c), std::chrono::steady_clock::now()});
            const size_t target = wetype_pool_target();
            while (pool_.size() > target) pool_.pop_front();
        }
    }
    return final_text;
}

} // namespace vk
