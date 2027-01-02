#include "doubao.hpp"
#include "json.hpp"
#include "net.hpp"
#include "opus.hpp"
#include "pb.hpp"
#include "util.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <exception>
#include <mutex>
#include <poll.h>
#include <stdexcept>
#include <thread>

namespace vk {

namespace {

static constexpr const char* kCandidateHosts[] = {
    "audio.doubao.com",
    "sami.bytedance.com",
    "frontier-audio-ime-ws.doubao.com",
};
static constexpr const char* kWsPath = "/ocean/api/v1/ws";
static constexpr int64_t kOk = 20000000;
static constexpr const char* kAppKey = "OrnqKvSSrs";
static constexpr uint64_t kFirst = 1;
static constexpr uint64_t kMiddle = 3;
static constexpr uint64_t kLast = 9;
static constexpr auto kWarmRefreshAge = std::chrono::seconds(90);
static constexpr auto kWarmMaxAge = std::chrono::seconds(120);
static constexpr auto kKeepalivePingInterval = std::chrono::seconds(15);
static constexpr auto kHostCacheTtl = std::chrono::seconds(600);

struct BestHostCache {
    std::mutex mu;
    std::string host;
    std::chrono::steady_clock::time_point expires{};

    static BestHostCache& instance() {
        static BestHostCache c;
        return c;
    }
};

bool has_fresh_doubao_host() {
    auto& c = BestHostCache::instance();
    std::lock_guard<std::mutex> lk(c.mu);
    if (c.host.empty() || std::chrono::steady_clock::now() >= c.expires) return false;
    return net::has_fastest_ip(c.host, 443);
}

std::string resolve_doubao_host() {
    auto& c = BestHostCache::instance();
    std::lock_guard<std::mutex> lk(c.mu);
    if (!c.host.empty() && std::chrono::steady_clock::now() < c.expires) {
        return c.host;
    }
    return kCandidateHosts[0];
}

size_t doubao_pool_target() {
    static const size_t n = []() -> size_t {
        if (const char* v = std::getenv("VK_DOUBAO_WARM_POOL"); v && v[0] != '\0') {
            int parsed = std::atoi(v);
            return static_cast<size_t>(std::clamp(parsed, 1, 4));
        }
        return 2;
    }();
    return n;
}

struct RejectedError : public std::runtime_error {
    using std::runtime_error::runtime_error;
};

std::vector<uint8_t> make_request(std::string_view token,
                                  std::string_view method,
                                  std::string_view payload,
                                  const std::vector<uint8_t>& audio_data,
                                  std::string_view rid,
                                  uint64_t frame_kind) {
    pb::PBuf pb;
    if (!token.empty()) pb.s(2, token);
    pb.s(3, "ASR").s(5, method);
    if (!payload.empty()) pb.s(6, payload);
    if (!audio_data.empty()) pb.b(7, audio_data);
    pb.s(8, rid);
    if (frame_kind != 0) pb.v(9, frame_kind);
    return pb.data;
}

struct DoubaoResponse {
    std::string event;
    int64_t status = 0;
    std::string message;
    std::string result;

    static DoubaoResponse parse(const std::vector<uint8_t>& data) {
        auto f = pb::parse(data);
        DoubaoResponse r;
        r.event = f.str(4).value_or("");
        r.status = static_cast<int32_t>(f.varint(5).value_or(0));
        r.message = f.str(6).value_or("");
        r.result = f.str(7).value_or("");
        return r;
    }

    std::string error_msg() const {
        return "豆包 " + event + " " + std::to_string(status) + ": " + message;
    }
};

struct Phone {
    std::string brand;
    std::string model;
    std::string os;
    std::string api;
    std::string build;
    std::string resolution;
    std::string dpi;

    static Phone from_index(size_t idx) {
        static const char* kPhones[17][7] = {
            {"google", "Pixel 7 Pro", "16", "36", "BP2A.250605.031.A2", "1080*2340", "420"},
            {"google", "Pixel 8", "15", "35", "AP4A.250205.002", "1080*2400", "420"},
            {"google", "Pixel 9", "15", "35", "AP4A.250205.002", "1080*2424", "420"},
            {"google", "Pixel 6", "14", "34", "AP2A.240805.005", "1080*2400", "420"},
            {"samsung", "SM-S9210", "14", "34", "UP1A.231005.007", "1080*2340", "480"},
            {"samsung", "SM-S9280", "14", "34", "UP1A.231005.007", "1080*2340", "450"},
            {"samsung", "SM-S9180", "14", "34", "UP1A.231005.007", "1080*2316", "450"},
            {"Xiaomi", "23127PN0CC", "14", "34", "UKQ1.230804.001", "1200*2670", "440"},
            {"Xiaomi", "2211133C", "14", "34", "UKQ1.230804.001", "1080*2400", "440"},
            {"Xiaomi", "24129PN74C", "15", "35", "AQ3A.240912.001", "1200*2670", "440"},
            {"Redmi", "23090RA98C", "14", "34", "UKQ1.231003.002", "1220*2712", "440"},
            {"Redmi", "23113RKC6C", "14", "34", "UKQ1.231003.002", "1440*3200", "560"},
            {"vivo", "V2309A", "14", "34", "UP1A.231005.007", "1260*2800", "480"},
            {"vivo", "V2324A", "14", "34", "UP1A.231005.007", "1260*2800", "480"},
            {"OPPO", "PHZ110", "14", "34", "UKQ1.231108.001", "1264*2780", "480"},
            {"OnePlus", "PJD110", "14", "34", "UKQ1.230924.001", "1440*3168", "560"},
            {"OnePlus", "PJE110", "14", "34", "UKQ1.230924.001", "1264*2780", "480"},
        };
        const auto& p = kPhones[idx % 17];
        return Phone{p[0], p[1], p[2], p[3], p[4], p[5], p[6]};
    }

    static Phone random_phone() {
        return from_index(static_cast<size_t>(random_u64() % 17));
    }

    std::string ua() const {
        return "com.bytedance.android.doubaoime/100406010 (Linux; U; Android " + os +
               "; en_US; " + model + "; Build/" + build +
               "; Cronet/TTNetVersion:94cf429a 2025-11-17 QuicVersion:1f89f732 2025-05-08)";
    }

    std::vector<std::pair<std::string, std::string>> params() const {
        return {
            {"aid", "401734"}, {"app_name", "oime"}, {"channel", "official"},
            {"version_code", "100406010"}, {"version_name", "1.4.6"},
            {"manifest_version_code", "100406010"}, {"update_version_code", "100406010"},
            {"package", "com.bytedance.android.doubaoime"},
            {"device_platform", "android"}, {"os", "android"}, {"os_api", api},
            {"os_version", os}, {"device_type", model}, {"device_brand", brand},
            {"device_model", model}, {"resolution", resolution}, {"dpi", dpi},
            {"language", "zh"}, {"timezone", "8"}, {"access", "wifi"},
            {"rom", build}, {"rom_version", build},
        };
    }

    Json to_json() const {
        return Json::object({
            {"brand", brand}, {"model", model}, {"os", os}, {"api", api},
            {"build", build}, {"resolution", resolution}, {"dpi", dpi},
        });
    }

    static Phone from_json(const Json& j) {
        if (!j.is_object() || !j["model"].is_string()) return from_index(0);
        return Phone{
            j["brand"].as_string().value_or("google"),
            j["model"].as_string().value_or("Pixel 7 Pro"),
            j["os"].as_string().value_or("16"),
            j["api"].as_string().value_or("36"),
            j["build"].as_string().value_or("BP2A.250605.031.A2"),
            j["resolution"].as_string().value_or("1080*2340"),
            j["dpi"].as_string().value_or("420"),
        };
    }
};

struct DoubaoDevice {
    std::string did;
    Phone phone;

    static std::filesystem::path file() { return data_file("doubao.json"); }

    static void reset();
    static DoubaoDevice load();
    static DoubaoDevice register_device();
};

struct DoubaoDeviceCache {
    std::mutex mu;
    std::optional<DoubaoDevice> device;
};

DoubaoDeviceCache& doubao_device_cache() {
    static DoubaoDeviceCache c;
    return c;
}

void DoubaoDevice::reset() {
    {
        auto& c = doubao_device_cache();
        std::lock_guard<std::mutex> lk(c.mu);
        c.device.reset();
    }
    std::error_code ec;
    std::filesystem::remove(file(), ec);
}

DoubaoDevice DoubaoDevice::load() {
    auto& c = doubao_device_cache();
    {
        std::lock_guard<std::mutex> lk(c.mu);
        if (c.device.has_value()) return *c.device;
    }
    std::optional<DoubaoDevice> loaded;
    if (auto b = read_file_bytes(file())) {
        std::string s(reinterpret_cast<const char*>(b->data()), b->size());
        if (auto j = Json::parse(s)) {
            auto did = (*j)["did"].as_string();
            if (did && !did->empty()) {
                loaded = DoubaoDevice{*did, Phone::from_json((*j)["phone"])};
            }
        }
    }
    if (!loaded) {
        auto d = register_device();
        Json j = Json::object({{"did", d.did}, {"phone", d.phone.to_json()}});
        write_file_string(file(), j.dump());
        loaded = std::move(d);
    }
    std::lock_guard<std::mutex> lk(c.mu);
    c.device = *loaded;
    return *loaded;
}

DoubaoDevice DoubaoDevice::register_device() {
        Phone phone = Phone::random_phone();
        std::string cdid = uuid_v4();
        uint64_t now = now_ms();
        std::string now_str = std::to_string(now);
        auto q = phone.params();

        Json header = Json::object({});
        for (const auto& [k, v] : q) {
            header[k] = v;
        }
        char udid_buf[32];
        std::snprintf(udid_buf, sizeof(udid_buf), "%016llx", (unsigned long long)random_u64());
        header["device_id"] = int64_t(0);
        header["install_id"] = int64_t(0);
        header["cdid"] = cdid;
        header["openudid"] = std::string(udid_buf);
        header["clientudid"] = uuid_v4();
        header["region"] = "CN";
        header["tz_name"] = "Asia/Shanghai";
        header["tz_offset"] = int64_t(28800);
        header["sim_region"] = "cn";
        header["carrier_region"] = "cn";
        header["cpu_abi"] = "arm64-v8a";
        header["build_serial"] = "unknown";
        header["not_request_sender"] = int64_t(0);
        header["sig_hash"] = "";
        header["google_aid"] = "";
        header["mc"] = "";
        header["serial_number"] = "";

        Json body = Json::object({
            {"magic_tag", "ss_app_log"},
            {"header", std::move(header)},
            {"_gen_time", static_cast<int64_t>(now)},
        });
        std::string body_str = body.dump();

        q.emplace_back("ssmix", "a");
        q.emplace_back("_rticket", now_str);
        q.emplace_back("cdid", cdid);
        q.emplace_back("ac", "wifi");

        std::string url = "https://log-klink.zijieapi.com/service/2/device_register/?";
        for (size_t i = 0; i < q.size(); ++i) {
            if (i > 0) url.push_back('&');
            url += url_encode(q[i].first) + "=" + url_encode(q[i].second);
        }
        auto resp = net::http_post(
            url,
            {{"User-Agent", phone.ua()}, {"Content-Type", "application/json"}},
            reinterpret_cast<const uint8_t*>(body_str.data()),
            body_str.size(),
            10000);
        if (resp.status != 200) {
            throw std::runtime_error("豆包设备注册 HTTP 失败");
        }
        std::string resp_str(reinterpret_cast<const char*>(resp.body.data()), resp.body.size());
        auto reg = Json::parse(resp_str).value_or(Json(nullptr));
        std::string did;
        if (auto s = reg["device_id_str"].as_string()) {
            did = *s;
        } else if (auto n = reg["device_id"].as_i64()) {
            did = std::to_string(*n);
        }
        if (did.empty() || did == "0") {
            throw std::runtime_error("豆包设备注册被拒绝");
        }
    return DoubaoDevice{did, phone};
}

void expect_event(net::WsClient& ws, std::string_view event) {
    while (true) {
        auto r = DoubaoResponse::parse(ws.recv(5000));
        if (r.event.size() >= 6 && r.event.compare(r.event.size() - 6, 6, "Failed") == 0) {
            throw std::runtime_error(r.error_msg());
        }
        if (r.event == event) {
            if (r.status != kOk) throw std::runtime_error(r.error_msg());
            return;
        }
    }
}

std::pair<std::unique_ptr<net::WsClient>, int> race_doubao_origin(const DoubaoDevice& device,
                                                                  int timeout_ms = 4500) {
    net::Headers hdrs = {
        {"User-Agent", device.phone.ua()},
        {"proto-version", "v2"},
        {"x-custom-keepalive", "true"},
    };
    std::vector<net::WsProbeTarget> targets;
    targets.reserve(sizeof(kCandidateHosts) / sizeof(kCandidateHosts[0]));
    for (const char* h : kCandidateHosts) {
        net::WsProbeTarget t;
        t.url = std::string("wss://") + h + kWsPath + "?aid=401734&device_id=" + device.did;
        t.headers = hdrs;
        if (std::string_view(h) == "audio.doubao.com") {
            // Ensure ByteDance's CN-direct GTM entry is raced alongside global CDN edges
            // so WS Ping/Pong picks whichever path actually reaches the ASR origin fastest.
            t.extra_dns_hosts = {"audio.doubao.com.gtm.byte008.com"};
        }
        targets.push_back(std::move(t));
    }
    if (auto win = net::race_ws_origin(targets, timeout_ms, 6)) {
        auto& c = BestHostCache::instance();
        std::lock_guard<std::mutex> lk(c.mu);
        c.host = win->host;
        c.expires = std::chrono::steady_clock::now() + kHostCacheTtl;
        trace("doubao: best host elected by WS pong -> %s (%s, %dms)",
              win->host.c_str(), net::dns::format_addr(win->addr).c_str(), win->ping_rtt_ms);
        return {std::make_unique<net::WsClient>(std::move(win->ws)), win->ping_rtt_ms};
    }
    return {nullptr, -1};
}

std::unique_ptr<net::WsClient> open_doubao_ws(const DoubaoDevice& device) {
    std::string primary = resolve_doubao_host();
    net::Headers hdrs = {
        {"User-Agent", device.phone.ua()},
        {"proto-version", "v2"},
        {"x-custom-keepalive", "true"},
    };
    try {
        std::string url = "wss://" + primary + kWsPath + "?aid=401734&device_id=" + device.did;
        auto ws = net::WsClient::connect(url, hdrs, 5000);
        return std::make_unique<net::WsClient>(std::move(ws));
    } catch (const std::exception& e) {
        trace("doubao: ws connect to %s failed (%s), re-racing origin by WS pong",
              primary.c_str(), e.what());
    }

    // Re-race all candidate hosts by real WS Ping/Pong so failover never locks onto
    // a low-TCP-SYN / high-origin-RTT CDN edge (e.g. US East backhauling to Beijing).
    if (auto [ws, rtt] = race_doubao_origin(device, 4500); ws) {
        (void)rtt;
        return std::move(ws);
    }

    // Emergency sequential fallback without locking an unverified host into BestHostCache.
    std::exception_ptr last_exc;
    for (const char* h : kCandidateHosts) {
        if (primary == h) continue;
        try {
            std::string url = std::string("wss://") + h + kWsPath + "?aid=401734&device_id=" + device.did;
            auto ws = net::WsClient::connect(url, hdrs, 5000);
            trace("doubao: emergency fallback connected to %s", h);
            return std::make_unique<net::WsClient>(std::move(ws));
        } catch (...) {
            last_exc = std::current_exception();
            trace("doubao: ws connect to %s failed, trying next host", h);
        }
    }
    if (last_exc) std::rethrow_exception(last_exc);
    throw std::runtime_error("豆包连接失败");
}

std::string run_session(std::shared_ptr<audio::AudioChannel> audio_ch,
                        const PartialFn& partial,
                        bool enable_threepass,
                        std::function<std::unique_ptr<net::WsClient>(const std::string&)> take_warm_ws,
                        std::function<void()> trigger_rewarm,
                        std::vector<std::vector<int16_t>>* recorded_frames = nullptr) {
    audio::Lead lead(std::move(audio_ch));
    auto device = DoubaoDevice::load();
    trace("doubao: device loaded");
    std::string rid = uuid_v4();

    bool reused = false;
    std::unique_ptr<net::WsClient> ws_ptr;
    if (take_warm_ws) {
        ws_ptr = take_warm_ws(device.did);
        reused = (ws_ptr != nullptr);
    }
    trace("doubao: ws ready (warm=%d)", reused ? 1 : 0);
    if (trigger_rewarm) trigger_rewarm();
    if (!ws_ptr) {
        ws_ptr = open_doubao_ws(device);
    }

    Json sess_cfg = Json::object({
        {"audio_info", Json::object({{"channel", int64_t(1)}, {"format", "speech_opus"}, {"sample_rate", int64_t(16000)}})},
        {"enable_punctuation", true},
        {"enable_speech_rejection", true},
        {"extra", Json::object({
            {"app_name", "oime"},
            {"cell_compress_rate", int64_t(8)},
            {"did", device.did},
            {"enable_asr_threepass", enable_threepass},
            {"enable_asr_twopass", true},
            {"input_mode", "stream"},
        })},
    });
    std::string sess_str = sess_cfg.dump();

    auto start_on = [&](net::WsClient& conn) {
        // Pipelined: both requests go out back to back and the server answers them in order,
        // saving one round trip (~200ms) versus waiting for TaskStarted first.
        conn.send_binary(make_request(kAppKey, "StartTask", "", {}, rid, 0), 10000);
        conn.send_binary(make_request(kAppKey, "StartSession", sess_str, {}, rid, 0), 10000);
        expect_event(conn, "TaskStarted");
        expect_event(conn, "SessionStarted");
    };

    try {
        start_on(*ws_ptr);
        trace("doubao: session started");
    } catch (const std::exception& e) {
        if (reused) {
            trace("doubao: warm ws start failed (%s), reopening fresh ws", e.what());
            ws_ptr->close();
            ws_ptr = open_doubao_ws(device);
            try {
                start_on(*ws_ptr);
                trace("doubao: session started (fresh retry)");
            } catch (...) {
                DoubaoDevice::reset();
                throw;
            }
        } else {
            DoubaoDevice::reset();
            throw;
        }
    }
    net::WsClient& ws = *ws_ptr;

    DoubaoTranscript transcript;
    bool finished = false;
    std::optional<std::string> outcome_err;

    auto handle_msg = [&](const std::vector<uint8_t>& raw) {
        auto r = DoubaoResponse::parse(raw);
        if (!r.result.empty()) {
            if (auto text = transcript.update(r.result)) {
                if (partial) partial(*text);
            }
        }
        if (r.event.size() >= 6 && r.event.compare(r.event.size() - 6, 6, "Failed") == 0) {
            outcome_err = r.error_msg();
            finished = true;
        } else if (r.event == "SessionFinished") {
            finished = true;
        }
    };

    Opus enc(Opus::VOIP, 16000, 5);
    uint64_t ts0 = now_ms();
    auto meta = [&](uint64_t i) {
        return std::string(R"({"extra":{},"timestamp_ms":)") + std::to_string(ts0 + i * 20) + "}";
    };

    uint64_t index = 0;
    auto send_frame = [&](const std::vector<int16_t>& frame) {
        if (recorded_frames && index >= audio::LEAD) {
            recorded_frames->push_back(frame);
        }
        auto pkt = enc.encode(frame);
        uint64_t kind = (index == 0) ? kFirst : kMiddle;
        ws.send_binary(make_request("", "TaskRequest", meta(index), pkt, rid, kind), 15000);
        index += 1;
    };

    try {
        bool eof = false;
        while (!eof && !finished) {
            std::vector<int16_t> frame;
            while (!finished && lead.try_recv(frame, &eof)) {
                send_frame(frame);
                while (!finished && ws.has_pending()) {
                    if (auto d = ws.recv_opt(0)) handle_msg(*d);
                    else break;
                }
            }
            if (eof || finished) break;

            lead.drain_wake();
            if (lead.try_recv(frame, &eof)) {
                send_frame(frame);
                continue;
            }
            if (eof || finished) break;

            struct pollfd pfds[2];
            pfds[0] = {ws.fd(), POLLIN, 0};
            pfds[1] = {lead.wake_fd(), POLLIN, 0};
            int pr = ::poll(pfds, 2, 50);
            if (pr > 0 && (pfds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
                if (auto d = ws.recv_opt(10)) {
                    handle_msg(*d);
                    while (!finished && ws.has_pending()) {
                        if (auto d2 = ws.recv_opt(0)) handle_msg(*d2);
                        else break;
                    }
                }
            }
        }

        if (!finished) {
            ws.send_binary(make_request("", "TaskRequest", meta(index), {}, rid, kLast), 15000);
            ws.send_binary(make_request(kAppKey, "FinishSession", "", {}, rid, 0), 15000);
            trace("doubao: all audio sent (%llu frames), FinishSession sent", static_cast<unsigned long long>(index));

            int64_t limit_ms = static_cast<int64_t>((10.0 + static_cast<double>(index) / 200.0) * 1000.0);
            auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(limit_ms);
            while (!finished && std::chrono::steady_clock::now() < deadline) {
                auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
                               deadline - std::chrono::steady_clock::now())
                               .count();
                if (rem <= 0) break;
                auto d = ws.recv_opt(static_cast<int>(rem));
                if (!d.has_value()) {
                    outcome_err = "豆包定稿超时";
                    break;
                }
                handle_msg(*d);
            }
            if (!finished && !outcome_err.has_value()) {
                outcome_err = "豆包定稿超时";
            }
        }
    } catch (const std::exception& e) {
        if (!outcome_err.has_value()) outcome_err = e.what();
    }

    ws.close();
    trace("doubao: done (finished=%d)", finished ? 1 : 0);
    std::string text = transcript.result();
    if (outcome_err.has_value() && text.empty()) {
        if (outcome_err->contains("Failed")) {
            throw RejectedError(*outcome_err);
        }
        throw std::runtime_error(*outcome_err);
    }
    return text;
}

} // namespace

DoubaoEngine::DoubaoEngine() = default;
DoubaoEngine::~DoubaoEngine() {
    join_warm();
}

int DoubaoEngine::ping_best_host_ms(int timeout_ms) {
    try {
        auto device = DoubaoDevice::load();
        int tmo = timeout_ms > 0 ? std::max(timeout_ms, 3000) : 4500;
        auto [ws, rtt] = race_doubao_origin(device, tmo);
        if (ws) {
            if (rtt <= 0) rtt = ws->ping_rtt_ms(2000);
            ws->close();
            return rtt;
        }
        return -1;
    } catch (...) {
        return -1;
    }
}

void DoubaoEngine::reset_best_host() {
    auto& c = BestHostCache::instance();
    std::lock_guard<std::mutex> lk(c.mu);
    c.host.clear();
    c.expires = {};
}

void DoubaoEngine::clear_warm() {
    std::lock_guard<std::mutex> lk(mu_);
    warm_.clear();
}

std::unique_ptr<net::WsClient> DoubaoEngine::take_warm(const std::string& expected_did) {
    while (true) {
        WarmWs entry;
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (warm_.empty()) return nullptr;
            entry = std::move(warm_.back());
            warm_.pop_back();
        }
        auto age = std::chrono::steady_clock::now() - entry.created;
        if (entry.ws && entry.did == expected_did && age < kWarmMaxAge && entry.ws->idle_check()) {
            return std::move(entry.ws);
        }
        trace("doubao: discarding warm ws (age %.0fms)",
              std::chrono::duration<double, std::milli>(age).count());
    }
}

void DoubaoEngine::prewarm() {
    auto device = DoubaoDevice::load();
    const size_t target = doubao_pool_target();
    size_t need = 0;
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto now = std::chrono::steady_clock::now();
        for (auto it = warm_.begin(); it != warm_.end();) {
            if (!it->ws || it->did != device.did || now - it->created >= kWarmRefreshAge) {
                it = warm_.erase(it);
                continue;
            }
            if (!it->ws->idle_check()) {
                trace("doubao: warm ws closed by server, dropping");
                it = warm_.erase(it);
                continue;
            }
            if (now - it->last_ping >= kKeepalivePingInterval) {
                try {
                    it->ws->send_ping(5000);
                    it->last_ping = now;
                    trace("doubao: keepalive ping");
                } catch (...) {
                    it = warm_.erase(it);
                    continue;
                }
            }
            ++it;
        }
        size_t have = warm_.size() + opening_;
        if (have >= target) return;
        need = target - have;
        opening_ += need;
    }

    if (need >= 1 && !has_fresh_doubao_host()) {
        std::unique_ptr<net::WsClient> raced_ws;
        try {
            raced_ws = race_doubao_origin(device).first;
        } catch (const std::exception& e) {
            trace("doubao: ws origin race failed: %s", e.what());
        }
        if (raced_ws) {
            std::lock_guard<std::mutex> lk(mu_);
            if (opening_ > 0) --opening_;
            auto now = std::chrono::steady_clock::now();
            warm_.push_back(WarmWs{std::move(raced_ws), device.did, now, now});
            while (warm_.size() > target) warm_.pop_front();
            trace("doubao: warm ws ready from origin race (pool=%zu/%zu)", warm_.size(), target);
            --need;
        }
    }

    if (need == 0) return;

    auto open_one = [this, device, target]() {
        std::unique_ptr<net::WsClient> ws;
        try {
            ws = open_doubao_ws(device);
        } catch (const std::exception& e) {
            trace("doubao: warm ws open failed: %s", e.what());
        }
        std::lock_guard<std::mutex> lk(mu_);
        if (opening_ > 0) --opening_;
        if (ws) {
            auto now = std::chrono::steady_clock::now();
            warm_.push_back(WarmWs{std::move(ws), device.did, now, now});
            while (warm_.size() > target) warm_.pop_front();
            trace("doubao: warm ws ready (pool=%zu/%zu)", warm_.size(), target);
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

std::string DoubaoTranscript::result() const {
    std::vector<std::string> parts;
    parts.reserve(sentences.size() + 1);
    for (const auto& [_, s] : sentences) {
        parts.push_back(s);
    }
    if (!current.empty()) {
        parts.push_back(current);
    }
    return join_sentences(parts);
}

std::optional<std::string> DoubaoTranscript::update(const std::string& json_str) {
    auto v = Json::parse(json_str);
    if (!v) return std::nullopt;
    const auto* results = (*v)["results"].as_array();
    if (!results) return std::nullopt;

    bool has_index = false;
    for (const auto& r : *results) {
        if (r.contains("index")) {
            has_index = true;
            break;
        }
    }
    if (!has_index) {
        if (results->empty()) return std::nullopt;
        auto text = (*results)[0]["text"].as_string();
        if (!text || text->empty()) return std::nullopt;
        sentences.clear();
        current = *text;
        return current;
    }

    for (const auto& r : *results) {
        auto t = r["text"].as_string();
        if (!t || t->empty()) continue;
        bool fin = r["extra"]["nonstream_result"].as_bool().value_or(false) ||
                   (r["is_interim"].as_bool() == std::optional<bool>(false) &&
                    r["is_vad_finished"].as_bool() == std::optional<bool>(true));
        if (fin) {
            int64_t idx = r["index"].as_i64().value_or(next_index);
            sentences[idx] = *t;
            next_index = std::max(next_index, idx + 1);
            current.clear();
        } else {
            current = *t;
        }
    }
    return result();
}

std::string DoubaoEngine::run(std::shared_ptr<audio::AudioChannel> audio_ch, PartialFn partial) {
    struct Rewarm {
        DoubaoEngine* e;
        ~Rewarm() { e->prewarm_async(); }  // replace the pooled socket we just used
    } rewarm{this};

    const bool streaming = audio_ch->is_streaming();
    const bool enable_threepass = polish_.load(std::memory_order_relaxed);
    std::vector<std::vector<int16_t>> kept;
    auto take_fn = [this](const std::string& did) { return take_warm(did); };
    auto rewarm_fn = [this]() { prewarm_async(); };
    try {
        return run_session(audio_ch, partial, enable_threepass, take_fn, rewarm_fn, &kept);
    } catch (const RejectedError& rej) {
        DoubaoDevice::reset();
        clear_warm();

        // Drain any remaining frames not yet read from audio_ch and replay with a new device.
        auto replay_ch = std::make_shared<audio::AudioChannel>(0, streaming);
        std::atomic<bool> stop_replay{false};
        std::thread replay([&]() {
            for (auto& f : kept) {
                if (stop_replay.load(std::memory_order_relaxed)) break;
                if (!replay_ch->push(std::move(f))) break;
                if (!streaming) std::this_thread::sleep_for(std::chrono::milliseconds(5));
            }
            while (!stop_replay.load(std::memory_order_relaxed)) {
                auto f = audio_ch->recv();
                if (!f.has_value()) break;
                if (!replay_ch->push(std::move(*f))) break;
            }
            replay_ch->close();
        });

        try {
            std::string res = run_session(replay_ch, partial, enable_threepass, nullptr, rewarm_fn, nullptr);
            stop_replay.store(true, std::memory_order_relaxed);
            replay_ch->cancel();
            audio_ch->cancel();
            if (replay.joinable()) replay.join();
            return res;
        } catch (const std::exception& e2) {
            stop_replay.store(true, std::memory_order_relaxed);
            replay_ch->cancel();
            audio_ch->cancel();
            if (replay.joinable()) replay.join();
            DoubaoDevice::reset();
            clear_warm();
            throw std::runtime_error(std::string(rej.what()) + "；换设备重试：" + e2.what());
        }
    }
}

} // namespace vk
