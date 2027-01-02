#include "vk_capi.h"

#include "audio.hpp"
#include "baidu.hpp"
#include "doubao.hpp"
#include "engine.hpp"
#include "ifly.hpp"
#include "net.hpp"
#include "qwen.hpp"
#include "sogou.hpp"
#include "util.hpp"
#include "wetype.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using namespace vk;

constexpr const char* kAllModels[] = {
    "wetype", "qwen", "doubao", "iflytek", "baidu", "sogou",
};

constexpr int64_t kKeepwarmIdleMs = 600'000; // 10 minutes

int64_t steady_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

char* dup_cstr(const std::string& s) {
    char* p = static_cast<char*>(std::malloc(s.size() + 1));
    if (!p) return nullptr;
    std::memcpy(p, s.data(), s.size());
    p[s.size()] = '\0';
    return p;
}

void set_out(char** out, const std::string& s) {
    if (out) *out = dup_cstr(s);
}

std::string normalize_model(std::string_view raw, std::string_view fallback) {
    auto match = [](std::string_view key) -> std::optional<std::string> {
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
    };

    std::string m = to_lower_ascii(trim_ascii(raw));
    if (!m.empty()) {
        if (auto known = match(m)) return *known;
    }
    std::string def = to_lower_ascii(trim_ascii(fallback));
    if (auto known = match(def)) return *known;
    return "wetype";
}

inline int16_t f32_to_i16(float sample) {
    if (!std::isfinite(sample)) return 0;
    float clamped = std::clamp(sample, -1.0f, 1.0f);
    return static_cast<int16_t>(std::lrintf(clamped * 32767.0f));
}

std::vector<std::vector<int16_t>> float16k_to_frames(const float* samples, size_t count) {
    std::vector<std::vector<int16_t>> frames;
    if (!samples || count == 0) return frames;

    size_t num_frames = (count + audio::FRAME - 1) / audio::FRAME;
    frames.reserve(num_frames);

    size_t offset = 0;
    while (offset < count) {
        std::vector<int16_t> frame(audio::FRAME, 0);
        size_t take = std::min(audio::FRAME, count - offset);
        for (size_t i = 0; i < take; ++i) {
            frame[i] = f32_to_i16(samples[offset + i]);
        }
        frames.push_back(std::move(frame));
        offset += take;
    }
    return frames;
}

} // namespace

struct vk_ctx {
    std::shared_ptr<vk::WeTypeEngine> wetype;
    std::shared_ptr<vk::QwenEngine> qwen;
    std::shared_ptr<vk::DoubaoEngine> doubao;
    std::shared_ptr<vk::IflyEngine> iflytek;
    std::shared_ptr<vk::BaiduEngine> baidu;
    std::shared_ptr<vk::SogouEngine> sogou;

    std::mutex mu;
    std::condition_variable cv;
    bool stop = false;
    bool keepwarm = true;
    std::string active_model = "wetype";
    std::map<std::string, int64_t> last_used_ms;
    std::thread kw_thread;

    vk::Engine* engine_for(const std::string& model) const {
        if (model == "doubao") return doubao.get();
        if (model == "qwen") return qwen.get();
        if (model == "iflytek") return iflytek.get();
        if (model == "baidu") return baidu.get();
        if (model == "sogou") return sogou.get();
        return wetype.get();
    }

    std::string resolve_model(const char* raw) {
        std::lock_guard<std::mutex> lk(mu);
        return normalize_model(raw ? std::string_view(raw) : std::string_view{}, active_model);
    }

    void mark_used(const std::string& model) {
        std::lock_guard<std::mutex> lk(mu);
        last_used_ms[model] = steady_ms();
    }

    void start_keepwarm_loop() {
        kw_thread = std::thread([this]() {
            std::unique_lock<std::mutex> lk(mu);
            while (!stop) {
                cv.wait_for(lk, std::chrono::seconds(2), [this]() { return stop; });
                if (stop) break;
                bool enabled = keepwarm;
                std::string active = active_model;
                auto used_copy = last_used_ms;
                lk.unlock();

                try {
                    vk::net::pool::sweep();
                    if (enabled) {
                        int64_t now = steady_ms();
                        for (const char* id : kAllModels) {
                            bool hot = (active == id);
                            if (!hot) {
                                auto it = used_copy.find(id);
                                if (it != used_copy.end() && now - it->second < kKeepwarmIdleMs) {
                                    hot = true;
                                }
                            }
                            if (hot) {
                                engine_for(id)->prewarm_async();
                            }
                        }
                    }
                } catch (...) {
                }

                lk.lock();
            }
        });
    }

    void shutdown() {
        {
            std::lock_guard<std::mutex> lk(mu);
            stop = true;
        }
        cv.notify_all();
        if (kw_thread.joinable()) {
            kw_thread.join();
        }
    }
};

struct vk_stream {
    std::shared_ptr<vk::audio::AudioChannel> ch;
    std::mutex push_mu;
    std::vector<int16_t> pending;
    size_t total_samples = 0;

    std::mutex cb_mu;
    vk_partial_cb on_partial = nullptr;
    void* user_data = nullptr;
    bool cb_disabled = false;

    std::mutex state_mu;
    bool finished = false;
    std::string final_text;
    std::string last_partial;
    std::string error_msg;

    std::atomic<bool> cancelled{false};
    std::thread worker;
};

extern "C" {

vk_ctx_t* vk_ctx_create(const char* data_dir, const char* default_model, bool keepwarm) {
    try {
        vk::audio::set_fast_mode(true);
        if (data_dir && data_dir[0] != '\0') {
            std::filesystem::path dir(data_dir);
            std::error_code ec;
            std::filesystem::create_directories(dir, ec);
            vk::set_data_dir(dir);
        }

        auto ctx = std::make_unique<vk_ctx>();
        ctx->keepwarm = keepwarm;
        ctx->active_model = normalize_model(
            default_model ? std::string_view(default_model) : std::string_view{},
            "wetype");

        ctx->wetype = std::make_shared<vk::WeTypeEngine>();
        ctx->qwen = std::make_shared<vk::QwenEngine>();
        ctx->doubao = std::make_shared<vk::DoubaoEngine>();
        ctx->iflytek = std::make_shared<vk::IflyEngine>();
        ctx->baidu = std::make_shared<vk::BaiduEngine>();
        ctx->sogou = std::make_shared<vk::SogouEngine>();

        if (keepwarm) {
            ctx->engine_for(ctx->active_model)->prewarm_async();
        }
        ctx->start_keepwarm_loop();
        return ctx.release();
    } catch (...) {
        return nullptr;
    }
}

void vk_ctx_destroy(vk_ctx_t* ctx) {
    if (!ctx) return;
    try {
        ctx->shutdown();
    } catch (...) {
    }
    delete ctx;
}

void vk_ctx_set_model(vk_ctx_t* ctx, const char* model) {
    if (!ctx) return;
    try {
        std::string norm;
        bool kw = false;
        {
            std::lock_guard<std::mutex> lk(ctx->mu);
            norm = normalize_model(model ? std::string_view(model) : std::string_view{}, ctx->active_model);
            ctx->active_model = norm;
            kw = ctx->keepwarm;
        }
        if (kw) {
            ctx->engine_for(norm)->prewarm_async();
        }
    } catch (...) {
    }
}

void vk_ctx_set_keepwarm(vk_ctx_t* ctx, bool enabled) {
    if (!ctx) return;
    try {
        std::string active;
        {
            std::lock_guard<std::mutex> lk(ctx->mu);
            ctx->keepwarm = enabled;
            active = ctx->active_model;
        }
        if (enabled) {
            ctx->engine_for(active)->prewarm_async();
        }
    } catch (...) {
    }
}

void vk_ctx_set_polish(vk_ctx_t* ctx, bool enabled) {
    if (!ctx) return;
    try {
        if (ctx->wetype) ctx->wetype->set_polish(enabled);
        if (ctx->qwen) ctx->qwen->set_polish(enabled);
        if (ctx->doubao) ctx->doubao->set_polish(enabled);
    } catch (...) {
    }
}

void vk_ctx_on_wake(vk_ctx_t* ctx) {
    if (!ctx) return;
    try {
        vk::net::dns::clear_cache();
        vk::DoubaoEngine::reset_best_host();
        vk::net::pool::sweep();
        std::string active;
        bool kw = false;
        {
            std::lock_guard<std::mutex> lk(ctx->mu);
            active = ctx->active_model;
            kw = ctx->keepwarm;
        }
        if (kw) {
            ctx->engine_for(active)->prewarm_async();
        }
    } catch (...) {
    }
}

int vk_ping_model_ms(const char* model, int timeout_ms) {
    try {
        int tmo = timeout_ms > 0 ? timeout_ms : 3000;
        std::string norm = normalize_model(model ? std::string_view(model) : std::string_view{}, "wetype");
        if (norm == "doubao") {
            return vk::DoubaoEngine::ping_best_host_ms(tmo);
        }
        if (norm == "qwen") {
            return vk::QwenEngine::ping_origin_ms(tmo);
        }
        if (norm == "wetype") {
            return vk::WeTypeEngine::ping_origin_ms(tmo);
        }
        const char* host = "100ime-iat-api.xfyun.cn";
        if (norm == "baidu") host = "vse.baidu.com";
        else if (norm == "sogou") host = "ltalk.speech.sogou.com";
        return vk::net::tcp_ping_ms(host, 443, tmo);
    } catch (...) {
        return -1;
    }
}

int vk_transcribe_batch(
    vk_ctx_t* ctx,
    const char* model,
    const float* samples_16k,
    size_t sample_count,
    vk_partial_cb on_partial,
    void* user_data,
    char** out_text,
    char** out_error) {
    if (out_text) *out_text = nullptr;
    if (out_error) *out_error = nullptr;
    if (!ctx) {
        set_out(out_error, "VoiceKey context is not initialized");
        return -1;
    }

    try {
        auto frames = float16k_to_frames(samples_16k, sample_count);
        if (frames.empty()) {
            set_out(out_text, "");
            return 0;
        }

        std::string norm = ctx->resolve_model(model);
        vk::Engine* engine = ctx->engine_for(norm);
        ctx->mark_used(norm);

        std::string last_err = "ASR transcription failed";
        std::atomic<bool> cancelled{false};

        for (int attempt = 1; attempt <= 3; ++attempt) {
            auto ch = vk::audio::frames_to_channel(frames);
            vk::PartialFn partial_fn;
            if (on_partial) {
                partial_fn = [on_partial, user_data, ch, &cancelled](const std::string& text) {
                    if (cancelled.load()) return;
                    if (!on_partial(text.c_str(), user_data)) {
                        cancelled.store(true);
                        ch->cancel();
                    }
                };
            }
            try {
                std::string text = engine->run(ch, partial_fn);
                if (cancelled.load()) {
                    set_out(out_error, "Transcription cancelled");
                    return -2;
                }
                set_out(out_text, text);
                return 0;
            } catch (const std::exception& e) {
                if (cancelled.load()) {
                    set_out(out_error, "Transcription cancelled");
                    return -2;
                }
                last_err = e.what();
                if (attempt < 3) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(150 * attempt));
                }
            }
        }
        set_out(out_error, last_err);
        return -1;
    } catch (const std::exception& e) {
        set_out(out_error, e.what());
        return -1;
    } catch (...) {
        set_out(out_error, "Unknown C++ error during batch transcription");
        return -1;
    }
}

vk_stream_t* vk_stream_open(
    vk_ctx_t* ctx,
    const char* model,
    vk_partial_cb on_partial,
    void* user_data,
    char** out_error) {
    if (out_error) *out_error = nullptr;
    if (!ctx) {
        set_out(out_error, "VoiceKey context is not initialized");
        return nullptr;
    }

    try {
        std::string norm = ctx->resolve_model(model);
        vk::Engine* engine = ctx->engine_for(norm);
        ctx->mark_used(norm);

        auto s = std::make_unique<vk_stream>();
        s->ch = std::make_shared<vk::audio::AudioChannel>(0, /*streaming=*/true);
        s->pending.reserve(vk::audio::FRAME);
        s->on_partial = on_partial;
        s->user_data = user_data;

        vk_stream* raw = s.get();
        s->worker = std::thread([raw, engine]() {
            vk::PartialFn partial_fn = [raw](const std::string& text) {
                if (raw->cancelled.load()) return;
                {
                    std::lock_guard<std::mutex> slk(raw->state_mu);
                    raw->last_partial = text;
                }
                std::lock_guard<std::mutex> clk(raw->cb_mu);
                if (raw->cb_disabled || !raw->on_partial) return;
                if (!raw->on_partial(text.c_str(), raw->user_data)) {
                    raw->cancelled.store(true);
                    raw->ch->cancel();
                }
            };

            try {
                std::string result = engine->run(raw->ch, partial_fn);
                std::lock_guard<std::mutex> slk(raw->state_mu);
                raw->final_text = std::move(result);
                raw->finished = true;
            } catch (const std::exception& e) {
                std::lock_guard<std::mutex> slk(raw->state_mu);
                raw->error_msg = e.what();
                raw->finished = true;
                raw->ch->cancel();
            } catch (...) {
                std::lock_guard<std::mutex> slk(raw->state_mu);
                raw->error_msg = "Unknown C++ error during streaming transcription";
                raw->finished = true;
                raw->ch->cancel();
            }
        });

        return s.release();
    } catch (const std::exception& e) {
        set_out(out_error, e.what());
        return nullptr;
    } catch (...) {
        set_out(out_error, "Unknown C++ error opening stream");
        return nullptr;
    }
}

int vk_stream_push_f32(
    vk_stream_t* stream,
    const float* samples_16k,
    size_t sample_count,
    char** out_error) {
    if (out_error) *out_error = nullptr;
    if (!stream) {
        set_out(out_error, "Invalid stream");
        return -1;
    }

    try {
        {
            std::lock_guard<std::mutex> slk(stream->state_mu);
            if (stream->finished && !stream->error_msg.empty()) {
                set_out(out_error, stream->error_msg);
                return -1;
            }
        }
        if (stream->cancelled.load()) {
            set_out(out_error, "Stream cancelled");
            return -2;
        }
        if (!samples_16k || sample_count == 0) {
            return 0;
        }

        std::lock_guard<std::mutex> plk(stream->push_mu);
        stream->total_samples += sample_count;
        for (size_t i = 0; i < sample_count; ++i) {
            stream->pending.push_back(f32_to_i16(samples_16k[i]));
            if (stream->pending.size() == vk::audio::FRAME) {
                std::vector<int16_t> frame;
                frame.swap(stream->pending);
                stream->pending.reserve(vk::audio::FRAME);
                if (!stream->ch->push(std::move(frame))) {
                    std::lock_guard<std::mutex> slk(stream->state_mu);
                    set_out(out_error, stream->error_msg.empty() ? "Stream closed" : stream->error_msg);
                    return -1;
                }
            }
        }
        return 0;
    } catch (const std::exception& e) {
        set_out(out_error, e.what());
        return -1;
    } catch (...) {
        set_out(out_error, "Unknown C++ error pushing audio");
        return -1;
    }
}

int vk_stream_finish(
    vk_stream_t* stream,
    char** out_text,
    char** out_error) {
    if (out_text) *out_text = nullptr;
    if (out_error) *out_error = nullptr;
    if (!stream) {
        set_out(out_error, "Invalid stream");
        return -1;
    }

    std::unique_ptr<vk_stream> guard(stream);
    try {
        bool had_audio = false;
        {
            std::lock_guard<std::mutex> plk(guard->push_mu);
            had_audio = (guard->total_samples > 0);
            if (!guard->pending.empty() && !guard->cancelled.load()) {
                guard->pending.resize(vk::audio::FRAME, 0);
                guard->ch->push(std::move(guard->pending));
                guard->pending.clear();
            }
        }

        if (!had_audio) {
            guard->cancelled.store(true);
            {
                std::lock_guard<std::mutex> clk(guard->cb_mu);
                guard->cb_disabled = true;
            }
            guard->ch->cancel();
            if (guard->worker.joinable()) guard->worker.join();
            set_out(out_text, "");
            return 0;
        }

        guard->ch->close();
        if (guard->worker.joinable()) {
            guard->worker.join();
        }

        if (!guard->final_text.empty()) {
            set_out(out_text, guard->final_text);
            return 0;
        }
        if (!guard->error_msg.empty()) {
            if (!guard->last_partial.empty()) {
                set_out(out_text, guard->last_partial);
                return 0;
            }
            set_out(out_error, guard->error_msg);
            return -1;
        }
        set_out(out_text, guard->last_partial);
        return 0;
    } catch (const std::exception& e) {
        set_out(out_error, e.what());
        return -1;
    } catch (...) {
        set_out(out_error, "Unknown C++ error finishing stream");
        return -1;
    }
}

void vk_stream_cancel(vk_stream_t* stream) {
    if (!stream) return;
    std::unique_ptr<vk_stream> guard(stream);
    try {
        guard->cancelled.store(true);
        {
            std::lock_guard<std::mutex> clk(guard->cb_mu);
            guard->cb_disabled = true;
        }
        guard->ch->cancel();
        if (guard->worker.joinable()) {
            guard->worker.join();
        }
    } catch (...) {
    }
}

void vk_free_string(char* s) {
    std::free(s);
}

} // extern "C"
