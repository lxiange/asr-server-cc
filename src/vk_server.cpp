// OpenAI-compatible HTTP ASR server backed by C++23 voicekey-core
//
// Endpoints:
//   GET  /
//   GET  /health
//   GET  /v1/models
//   POST /v1/audio/transcriptions

#include "audio.hpp"
#include "baidu.hpp"
#include "doubao.hpp"
#include "engine.hpp"
#include "http_server.hpp"
#include "ifly.hpp"
#include "json.hpp"
#include "net.hpp"
#include "qwen.hpp"
#include "realtime.hpp"
#include "sogou.hpp"
#include "util.hpp"
#include "wetype.hpp"

#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using namespace vk;

struct AppState {
    std::string api_key;
    std::string default_model;
    std::string root_json_cache;
    std::string models_json_cache;
    std::shared_ptr<WeTypeEngine> wetype;
    std::shared_ptr<QwenEngine> qwen;
    std::shared_ptr<DoubaoEngine> doubao;
    std::shared_ptr<IflyEngine> iflytek;
    std::shared_ptr<BaiduEngine> baidu;
    std::shared_ptr<SogouEngine> sogou;

    // Last request time per model (steady clock ms), used to decide which engines to keep warm
    std::mutex used_mu;
    std::map<std::string, int64_t> last_used_ms;

    Engine* engine_for(const std::string& model) const {
        if (model == "doubao") return doubao.get();
        if (model == "qwen") return qwen.get();
        if (model == "iflytek") return iflytek.get();
        if (model == "baidu") return baidu.get();
        if (model == "sogou") return sogou.get();
        return wetype.get();
    }
};

int64_t steady_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch()).count();
}

static constexpr std::pair<const char*, const char*> kModels[] = {
    {"wetype", "tencent-wetype"},
    {"doubao", "bytedance-doubao"},
    {"qwen", "alibaba-qwen"},
    {"iflytek", "iflytek"},
    {"baidu", "baidu"},
    {"sogou", "sogou"},
};

std::optional<std::string> match_known_model(std::string_view key) {
    if (key == "wetype" || key == "wetype-voice" || key == "wechat" || key == "wechat-voice" || key == "weixin") {
        return "wetype";
    }
    if (key == "doubao" || key == "doubao-asr" || key == "doubao-voice") {
        return "doubao";
    }
    if (key == "qwen" || key == "qwen-asr" || key == "qwen-ime") {
        return "qwen";
    }
    if (key == "iflytek" || key == "ifly" || key == "xunfei") {
        return "iflytek";
    }
    if (key == "baidu") return "baidu";
    if (key == "sogou") return "sogou";
    return std::nullopt;
}

std::string normalize_model(std::string_view raw, std::string_view default_model) {
    std::string m = to_lower_ascii(trim_ascii(raw));
    if (!m.empty()) {
        if (auto known = match_known_model(m)) return *known;
    }
    std::string def = to_lower_ascii(trim_ascii(default_model));
    if (auto known = match_known_model(def)) return *known;
    return "wetype";
}

bool check_auth(const http::Request& req, const std::string& expected) {
    if (expected.empty()) return true;
    auto auth = req.header("authorization");
    if (!auth) return false;
    static constexpr std::string_view kPrefix = "Bearer ";
    if (auth->size() < kPrefix.size() || auth->compare(0, kPrefix.size(), kPrefix) != 0) {
        return false;
    }
    return auth->substr(kPrefix.size()) == expected;
}

http::Response error_response(int status, const std::string& msg) {
    Json j = Json::object({
        {"error", Json::object({{"message", msg}, {"type", "server_error"}})},
        {"detail", msg},
    });
    return http::Response::json(status, j.dump());
}

std::string run_engine(AppState& state,
                       const std::string& model,
                       const std::vector<std::vector<int16_t>>& frames) {
    Engine* engine = state.engine_for(model);
    {
        std::lock_guard<std::mutex> lk(state.used_mu);
        state.last_used_ms[model] = steady_ms();
    }

    std::string last_err = "ASR 识别失败";
    for (int attempt = 1; attempt <= 3; ++attempt) {
        auto ch = audio::frames_to_channel(frames);
        try {
            trace("engine %s: attempt %d start", model.c_str(), attempt);
            auto text = engine->run(ch, nullptr);
            trace("engine %s: attempt %d done", model.c_str(), attempt);
            return text;
        } catch (const std::exception& e) {
            last_err = e.what();
            std::fprintf(stderr, "[WARN] model=%s attempt=%d/3 failed: %s\n",
                         model.c_str(), attempt, e.what());
            if (attempt < 3) {
                std::this_thread::sleep_for(std::chrono::milliseconds(150 * attempt));
            }
        }
    }
    throw std::runtime_error(last_err);
}

http::Response handle_root(const AppState& state) {
    return http::Response::json(200, state.root_json_cache);
}

http::Response handle_list_models(const AppState& state, const http::Request& req) {
    if (!check_auth(req, state.api_key)) {
        return error_response(401, "Invalid or missing API key");
    }
    return http::Response::json(200, state.models_json_cache);
}

http::Response handle_transcribe(AppState& state, const http::Request& req) {
    if (!check_auth(req, state.api_key)) {
        return error_response(401, "Invalid or missing API key");
    }

    auto started = std::chrono::steady_clock::now();
    auto ct = req.header("content-type");
    if (!ct) {
        return error_response(400, "缺少 Content-Type 头");
    }

    std::vector<http::MultipartFieldView> fields;
    try {
        fields = http::parse_multipart_views(*ct, req.body);
    } catch (const std::exception& e) {
        return error_response(400, std::string("解析 multipart 请求失败: ") + e.what());
    }

    const uint8_t* audio_ptr = nullptr;
    size_t audio_len = 0;
    bool has_file = false;
    std::string filename = "audio.wav";
    std::string model_raw;
    std::string language = "zh";
    std::string response_format = "json";

    for (auto& f : fields) {
        if (f.name == "file") {
            if (f.filename && !f.filename->empty()) {
                filename = *f.filename;
            }
            audio_ptr = f.data;
            audio_len = f.size;
            has_file = true;
        } else if (f.name == "model") {
            model_raw.assign(reinterpret_cast<const char*>(f.data), f.size);
        } else if (f.name == "language") {
            std::string t = trim_ascii(std::string_view(reinterpret_cast<const char*>(f.data), f.size));
            if (!t.empty()) language = std::move(t);
        } else if (f.name == "response_format") {
            std::string t = trim_ascii(std::string_view(reinterpret_cast<const char*>(f.data), f.size));
            if (!t.empty()) response_format = std::move(t);
        }
    }

    if (!has_file) {
        return error_response(400, "缺少 file 字段");
    }
    size_t size = audio_len;
    std::string model = normalize_model(model_raw, state.default_model);

    std::vector<std::vector<int16_t>> frames;
    try {
        frames = audio::decode_audio_to_frames(audio_ptr, audio_len);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "[ERR] decode failed file=\"%s\" size=%zu: %s\n",
                     filename.c_str(), size, e.what());
        return error_response(400, std::string("音频解码失败: ") + e.what());
    }
    if (frames.empty()) {
        return http::Response::json(200, Json::object({{"text", ""}}).dump());
    }

    double duration_sec = static_cast<double>(frames.size()) * 0.02;
    try {
        std::string text = run_engine(state, model, frames);
        auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                              std::chrono::steady_clock::now() - started)
                              .count();
        std::string preview = utf8_take_chars(text, 40);
        std::fprintf(stderr,
                     "[OK] model=%s (req=\"%s\") file=\"%s\" size=%zu audio=%.1fs cost=%lldms format=%s text=\"%s\"\n",
                     model.c_str(), model_raw.c_str(), filename.c_str(), size, duration_sec,
                     (long long)elapsed_ms, response_format.c_str(), preview.c_str());

        if (response_format == "text") {
            return http::Response::text(200, text);
        }
        if (response_format == "verbose_json" || response_format == "srt" || response_format == "vtt") {
            Json j = Json::object({
                {"task", "transcribe"},
                {"language", language},
                {"duration", duration_sec},
                {"text", text},
                {"segments", Json::array()},
            });
            return http::Response::json(200, j.dump());
        }
        return http::Response::json(200, Json::object({{"text", text}}).dump());
    } catch (const std::exception& e) {
        auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                              std::chrono::steady_clock::now() - started)
                              .count();
        std::fprintf(stderr, "[ERR] model=%s file=\"%s\" size=%zu cost=%lldms err=%s\n",
                     model.c_str(), filename.c_str(), size, (long long)elapsed_ms, e.what());
        return error_response(500, e.what());
    }
}

std::string env_or(const char* name, const char* fallback) {
    const char* v = std::getenv(name);
    return (v && v[0] != '\0') ? std::string(v) : std::string(fallback);
}

} // namespace

int main() {
    std::signal(SIGPIPE, SIG_IGN);

    // Match Rust vk-server: default fast mode enabled unless VOICEKEY_FAST=0/false
    const char* fast_env = std::getenv("VOICEKEY_FAST");
    if (fast_env && (std::string(fast_env) == "0" || to_lower_ascii(fast_env) == "false")) {
        audio::set_fast_mode(false);
    } else {
        audio::set_fast_mode(true);
    }

    std::filesystem::path data_dir_path = env_or("DATA_DIR", "./data");
    set_data_dir(data_dir_path);

    std::string host = env_or("HOST", "0.0.0.0");
    uint16_t port = static_cast<uint16_t>(std::atoi(env_or("PORT", "8000").c_str()));
    if (port == 0) port = 8000;
    const char* api_key_env = std::getenv("API_KEY");
    std::string api_key = api_key_env ? std::string(api_key_env) : std::string();
    std::string default_model = env_or("DEFAULT_MODEL", "wetype");

    auto state = std::make_shared<AppState>();
    state->api_key = api_key;
    state->default_model = default_model;
    {
        Json::Array models;
        Json::Array model_objs;
        for (const auto& [id, owner] : kModels) {
            models.emplace_back(id);
            model_objs.push_back(Json::object({
                {"id", id},
                {"object", "model"},
                {"created", int64_t(1700000000)},
                {"owned_by", owner},
            }));
        }
        state->root_json_cache = Json::object({
            {"status", "ok"},
            {"service", "voicekey-asr"},
            {"default_model", state->default_model},
            {"models", std::move(models)},
            {"endpoints", Json::array({"/v1/audio/transcriptions", "/v1/realtime", "/v1/models", "/health"})},
        }).dump();
        state->models_json_cache = Json::object({
            {"object", "list"},
            {"data", std::move(model_objs)},
        }).dump();
    }
    state->wetype = std::make_shared<WeTypeEngine>();
    state->qwen = std::make_shared<QwenEngine>();
    state->doubao = std::make_shared<DoubaoEngine>();
    state->iflytek = std::make_shared<IflyEngine>();
    state->baidu = std::make_shared<BaiduEngine>();
    state->sogou = std::make_shared<SogouEngine>();

    // Warm every engine once at startup (DNS, TLS sockets, device credentials, sessions), then keep
    // the default model and recently used engines warm so requests skip connection setup.
    for (const auto& [id, _] : kModels) {
        state->engine_for(id)->prewarm_async();
    }
    const char* kw = std::getenv("VK_KEEPWARM");
    bool keepwarm = !(kw && (std::string(kw) == "0" || to_lower_ascii(kw) == "false"));
    int64_t keepwarm_idle_ms = 1000LL * std::atoll(env_or("VK_KEEPWARM_IDLE_SEC", "600").c_str());
    std::string default_norm = normalize_model(default_model, default_model);
    if (keepwarm) {
        std::thread([state, keepwarm_idle_ms, default_norm]() {
            while (true) {
                std::this_thread::sleep_for(std::chrono::seconds(2));
                net::pool::sweep();
                int64_t now = steady_ms();
                for (const auto& [id, _] : kModels) {
                    bool hot = (id == default_norm);
                    {
                        std::lock_guard<std::mutex> lk(state->used_mu);
                        auto it = state->last_used_ms.find(id);
                        if (it != state->last_used_ms.end() && now - it->second < keepwarm_idle_ms) hot = true;
                    }
                    if (hot) state->engine_for(id)->prewarm_async();
                }
            }
        }).detach();
    }

    std::fprintf(stderr,
                 "[INFO] voicekey-asr listening on http://%s:%u (default_model=%s, data_dir=%s)\n",
                 host.c_str(), port, default_model.c_str(), data_dir_path.c_str());

    constexpr size_t kMaxBody = 25 * 1024 * 1024;
    http::Server server(host, port, kMaxBody, [state](const http::Request& req) -> http::Response {
        if (req.method == "GET" && (req.path == "/" || req.path == "/health")) {
            return handle_root(*state);
        }
        if (req.method == "GET" && req.path == "/v1/models") {
            return handle_list_models(*state, req);
        }
        if (req.method == "POST" && req.path == "/v1/audio/transcriptions") {
            return handle_transcribe(*state, req);
        }
        return error_response(404, "Not Found");
    });

    realtime::ServerHooks rt_hooks{
        state->api_key,
        state->default_model,
        [](std::string_view raw, std::string_view fallback) { return normalize_model(raw, fallback); },
        [state](const std::string& model) -> Engine* {
            {
                std::lock_guard<std::mutex> lk(state->used_mu);
                state->last_used_ms[model] = steady_ms();
            }
            return state->engine_for(model);
        },
    };
    server.set_ws_handler(
        [rt_hooks](const http::Request& req, std::string& proto) {
            return realtime::check_upgrade(rt_hooks, req, proto);
        },
        [rt_hooks](const http::Request& req, http::WsServerConn& conn) {
            realtime::handle_session(rt_hooks, req, conn);
        });

    try {
        server.listen_and_serve();
    } catch (const std::exception& e) {
        std::fprintf(stderr, "[FATAL] %s\n", e.what());
        return 1;
    }
    return 0;
}
