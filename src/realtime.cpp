#include "realtime.hpp"
#include "audio.hpp"
#include "json.hpp"
#include "util.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace vk::realtime {

namespace {

enum class AudioEncoding {
    Pcm16,
    G711Ulaw,
    G711Alaw,
};

struct VadConfig {
    bool enabled = false;
    float threshold = 0.5f;
    int silence_duration_ms = 500;
    int prefix_padding_ms = 300;
};

struct SessionConfig {
    std::string id;
    std::string model;
    std::string language = "zh";
    AudioEncoding encoding = AudioEncoding::Pcm16;
    uint32_t sample_rate = 24000;
    VadConfig vad;
    bool beta_transcription_mode = false;
};

std::string next_event_id() {
    return "evt_" + uuid_v4_simple().substr(0, 20);
}

std::string next_item_id() {
    return "item_" + uuid_v4_simple().substr(0, 20);
}

const char* format_name_beta(AudioEncoding enc) {
    switch (enc) {
        case AudioEncoding::Pcm16: return "pcm16";
        case AudioEncoding::G711Ulaw: return "g711_ulaw";
        case AudioEncoding::G711Alaw: return "g711_alaw";
    }
    return "pcm16";
}

[[maybe_unused]] const char* format_mime_ga(AudioEncoding enc) {
    switch (enc) {
        case AudioEncoding::Pcm16: return "audio/pcm";
        case AudioEncoding::G711Ulaw: return "audio/pcmu";
        case AudioEncoding::G711Alaw: return "audio/pcma";
    }
    return "audio/pcm";
}

[[maybe_unused]] Json build_session_json(const SessionConfig& cfg) {
    Json turn_det = Json(nullptr);
    if (cfg.vad.enabled) {
        turn_det = Json::object({
            {"type", "server_vad"},
            {"threshold", static_cast<double>(cfg.vad.threshold)},
            {"prefix_padding_ms", int64_t(cfg.vad.prefix_padding_ms)},
            {"silence_duration_ms", int64_t(cfg.vad.silence_duration_ms)},
        });
    }
    Json ga_fmt = Json::object({{"type", format_mime_ga(cfg.encoding)}});
    if (cfg.encoding == AudioEncoding::Pcm16) {
        ga_fmt["rate"] = int64_t(cfg.sample_rate);
    }
    Json transcription = Json::object({
        {"model", cfg.model},
        {"language", cfg.language},
    });
    return Json::object({
        {"id", cfg.id},
        {"object", cfg.beta_transcription_mode ? "realtime.transcription_session" : "realtime.session"},
        {"type", "transcription"},
        {"model", cfg.model},
        {"input_audio_format", format_name_beta(cfg.encoding)},
        {"input_audio_transcription", transcription},
        {"turn_detection", turn_det},
        {"audio", Json::object({
            {"input", Json::object({
                {"format", std::move(ga_fmt)},
                {"transcription", std::move(transcription)},
                {"turn_detection", turn_det},
            })},
        })},
    });
}

void send_event(http::WsServerConn& conn, Json evt) {
    if (!evt.contains("event_id")) {
        evt["event_id"] = next_event_id();
    }
    conn.send_text(evt.dump());
}

void send_error(http::WsServerConn& conn, const std::string& type, const std::string& code, const std::string& msg) {
    send_event(conn, Json::object({
        {"type", "error"},
        {"error", Json::object({
            {"type", type},
            {"code", code},
            {"message", msg},
        })},
    }));
}

[[maybe_unused]] bool parse_format_string(std::string_view raw, AudioEncoding& enc, uint32_t& rate) {
    std::string f = to_lower_ascii(trim_ascii(raw));
    if (f == "pcm16" || f == "audio/pcm") {
        enc = AudioEncoding::Pcm16;
        return true;
    }
    if (f == "g711_ulaw" || f == "audio/pcmu" || f == "ulaw" || f == "mulaw") {
        enc = AudioEncoding::G711Ulaw;
        rate = 8000;
        return true;
    }
    if (f == "g711_alaw" || f == "audio/pcma" || f == "alaw") {
        enc = AudioEncoding::G711Alaw;
        rate = 8000;
        return true;
    }
    return false;
}

[[maybe_unused]] void apply_turn_detection(const Json& td, VadConfig& vad) {
    if (td.is_null()) {
        vad.enabled = false;
        return;
    }
    if (!td.is_object()) return;
    std::string typ = to_lower_ascii(td["type"].as_string().value_or(""));
    if (typ == "server_vad" || typ == "semantic_vad") {
        vad.enabled = true;
        if (auto th = td["threshold"].as_double()) {
            vad.threshold = static_cast<float>(std::clamp(*th, 0.01, 0.99));
        }
        if (auto sil = td["silence_duration_ms"].as_i64()) {
            vad.silence_duration_ms = static_cast<int>(std::clamp<int64_t>(*sil, 100, 10000));
        }
        if (auto pre = td["prefix_padding_ms"].as_i64()) {
            vad.prefix_padding_ms = static_cast<int>(std::clamp<int64_t>(*pre, 0, 2000));
        }
    } else if (typ == "none" || typ == "null") {
        vad.enabled = false;
    }
}

struct ActiveTurn {
    std::string session_id;
    std::string item_id;
    std::string model;
    std::shared_ptr<audio::AudioChannel> ch;
    std::thread worker;
    std::string emitted_text;
    std::chrono::steady_clock::time_point started;
    std::atomic<size_t> frames_pushed{0};
    std::mutex delta_mu;
    std::mutex state_mu;
    std::condition_variable state_cv;
    bool committed = false;
    std::atomic<bool> suppressed{false};
    std::atomic<bool> done{false};
};

} // namespace

float decode_ulaw(uint8_t u) {
    u = static_cast<uint8_t>(~u);
    int sign = u & 0x80;
    int exponent = (u >> 4) & 0x07;
    int mantissa = u & 0x0F;
    int sample = ((mantissa << 3) + 0x84) << exponent;
    sample -= 0x84;
    int16_t pcm = static_cast<int16_t>(sign ? -sample : sample);
    return static_cast<float>(pcm) / 32768.0f;
}

float decode_alaw(uint8_t a) {
    a ^= 0x55;
    int sign = a & 0x80;
    int exponent = (a >> 4) & 0x07;
    int mantissa = a & 0x0F;
    int sample = (mantissa << 4) + 8;
    if (exponent != 0) sample += 0x100;
    if (exponent > 1) sample <<= (exponent - 1);
    int16_t pcm = static_cast<int16_t>(sign ? sample : -sample);
    return static_cast<float>(pcm) / 32768.0f;
}

std::string compute_delta(std::string& emitted_text, std::string_view cumulative) {
    if (cumulative.empty() || cumulative == emitted_text) {
        return {};
    }
    if (cumulative.size() > emitted_text.size() &&
        cumulative.compare(0, emitted_text.size(), emitted_text) == 0) {
        std::string delta(cumulative.substr(emitted_text.size()));
        emitted_text.assign(cumulative);
        return delta;
    }
    // Upstream revised earlier characters (e.g. inserted punctuation or corrected a homophone).
    // First check if the tail of emitted_text shifted right (e.g. punctuation inserted earlier);
    // otherwise emit only codepoints beyond emitted_text's length so live text doesn't duplicate.
    auto old_cps = utf8_decode(emitted_text);
    auto new_cps = utf8_decode(cumulative);
    if (new_cps.size() <= old_cps.size()) {
        return {};
    }
    size_t emit_from = old_cps.size();
    if (!old_cps.empty()) {
        uint32_t tail_cp = old_cps.back();
        size_t search_start = old_cps.size() - 1;
        size_t search_end = std::min(new_cps.size(), old_cps.size() + 4);
        for (size_t i = search_start; i < search_end; ++i) {
            if (new_cps[i] == tail_cp) {
                emit_from = i + 1;
                break;
            }
        }
    }
    if (emit_from >= new_cps.size()) {
        emitted_text.assign(cumulative);
        return {};
    }
    std::string delta;
    for (size_t i = emit_from; i < new_cps.size(); ++i) {
        utf8_append(delta, new_cps[i]);
    }
    emitted_text.assign(cumulative);
    return delta;
}

std::optional<http::Response> check_upgrade(const ServerHooks& hooks,
                                            const http::Request& req,
                                            std::string& selected_subprotocol) {
    if (req.path != "/v1/realtime") {
        return http::Response::json(
            404, R"({"error":{"message":"Not Found","type":"invalid_request_error"},"detail":"Not Found"})");
    }

    auto q = parse_query_string(req.query);
    bool authed = hooks.api_key.empty();

    // 1. Authorization: Bearer <API_KEY>
    if (!authed) {
        if (auto auth = req.header("authorization")) {
            static constexpr std::string_view kBearer = "Bearer ";
            if (auth->size() >= kBearer.size() &&
                auth->compare(0, kBearer.size(), kBearer) == 0 &&
                auth->substr(kBearer.size()) == hooks.api_key) {
                authed = true;
            }
        }
    }

    // 2. Sec-WebSocket-Protocol: realtime, openai-insecure-api-key.<KEY>, ...
    if (auto protos = req.header("sec-websocket-protocol")) {
        size_t pos = 0;
        while (pos < protos->size()) {
            auto comma = protos->find(',', pos);
            std::string tok = trim_ascii(comma == std::string::npos
                                             ? std::string_view(*protos).substr(pos)
                                             : std::string_view(*protos).substr(pos, comma - pos));
            if (tok == "realtime") {
                selected_subprotocol = "realtime";
            } else {
                static constexpr std::string_view kPrefix = "openai-insecure-api-key.";
                if (!authed && tok.size() > kPrefix.size() &&
                    tok.compare(0, kPrefix.size(), kPrefix) == 0 &&
                    tok.substr(kPrefix.size()) == hooks.api_key) {
                    authed = true;
                }
            }
            if (comma == std::string::npos) break;
            pos = comma + 1;
        }
    }

    // 3. Query fallback: ?api_key=<KEY>
    if (!authed) {
        if (auto it = q.find("api_key"); it != q.end() && it->second == hooks.api_key) {
            authed = true;
        }
    }

    if (!authed) {
        return http::Response::json(
            401, R"({"error":{"message":"Invalid or missing API key","type":"authentication_error"},"detail":"Invalid or missing API key"})");
    }
    return std::nullopt;
}

void handle_session(const ServerHooks& hooks,
                    const http::Request& req,
                    http::WsServerConn& conn) {
    auto q = parse_query_string(req.query);

    SessionConfig cfg;
    cfg.id = "sess_" + uuid_v4_simple().substr(0, 20);
    std::string url_model = q.contains("model") ? q["model"] : "";
    cfg.model = hooks.normalize_model(url_model, hooks.default_model);
    if (q.contains("language") && !q["language"].empty()) {
        cfg.language = q["language"];
    }
    if (q.contains("sample_rate")) {
        int r = std::atoi(q["sample_rate"].c_str());
        if (r >= 8000 && r <= 48000) cfg.sample_rate = static_cast<uint32_t>(r);
    }
    if (q.contains("format")) {
        parse_format_string(q["format"], cfg.encoding, cfg.sample_rate);
    }

    bool has_beta_hdr = false;
    if (auto b = req.header("openai-beta"); b && to_lower_ascii(*b).contains("realtime=v1")) {
        has_beta_hdr = true;
    }
    if (auto p = req.header("sec-websocket-protocol"); p && to_lower_ascii(*p).contains("openai-beta.realtime-v1")) {
        has_beta_hdr = true;
    }
    bool intent_transcription = q.contains("intent") && to_lower_ascii(q["intent"]) == "transcription";
    cfg.beta_transcription_mode = has_beta_hdr && intent_transcription;

    std::fprintf(stderr, "[INFO] realtime connected id=%s model=%s rate=%u fmt=%s\n",
                 cfg.id.c_str(), cfg.model.c_str(), cfg.sample_rate, format_name_beta(cfg.encoding));

    // Prewarm selected engine immediately on connect so first speech frame has minimal delay
    if (Engine* eng = hooks.resolve_engine(cfg.model)) {
        eng->prewarm_async();
    }

    // Send initial session.created / transcription_session.created event
    send_event(conn, Json::object({
        {"type", cfg.beta_transcription_mode ? "transcription_session.created" : "session.created"},
        {"session", build_session_json(cfg)},
    }));

    audio::Framer framer(cfg.sample_rate);
    std::optional<uint8_t> pcm_carry;
    std::unique_ptr<ActiveTurn> turn;
    std::vector<std::unique_ptr<ActiveTurn>> pending_turns;
    std::string previous_item_id;
    std::vector<float> mono_scratch;

    // Server VAD state
    std::deque<std::vector<int16_t>> vad_prefix;
    bool vad_speaking = false;
    int vad_silence_ms = 0;
    int64_t total_audio_ms = 0;

    auto reap_done_turns = [&]() {
        for (auto it = pending_turns.begin(); it != pending_turns.end();) {
            if ((*it)->done.load(std::memory_order_acquire)) {
                if ((*it)->worker.joinable()) (*it)->worker.join();
                it = pending_turns.erase(it);
            } else {
                ++it;
            }
        }
    };

    auto start_turn = [&](const std::vector<std::vector<int16_t>>& initial_frames) {
        if (turn) return;
        reap_done_turns();
        auto t = std::make_unique<ActiveTurn>();
        t->session_id = cfg.id;
        t->item_id = next_item_id();
        t->model = cfg.model;
        t->ch = std::make_shared<audio::AudioChannel>(0, /*streaming=*/true);
        t->started = std::chrono::steady_clock::now();

        for (const auto& f : initial_frames) {
            t->ch->push(f);
            t->frames_pushed.fetch_add(1, std::memory_order_relaxed);
        }

        Engine* engine = hooks.resolve_engine(t->model);
        ActiveTurn* raw = t.get();
        t->worker = std::thread([raw, engine, &conn]() {
            std::string final_text;
            std::string error_msg;
            bool ok = false;
            try {
                final_text = engine->run(raw->ch, [raw, &conn](const std::string& partial_text) {
                    if (raw->suppressed.load(std::memory_order_relaxed) || conn.is_closed()) return;
                    std::string delta;
                    {
                        std::lock_guard<std::mutex> lk(raw->delta_mu);
                        delta = compute_delta(raw->emitted_text, partial_text);
                    }
                    if (!delta.empty()) {
                        send_event(conn, Json::object({
                            {"type", "conversation.item.input_audio_transcription.delta"},
                            {"item_id", raw->item_id},
                            {"content_index", int64_t(0)},
                            {"delta", delta},
                        }));
                    }
                });
                ok = true;
            } catch (const std::exception& e) {
                error_msg = e.what();
                ok = false;
            }

            // Wait until commit_turn() emits input_audio_buffer.committed + conversation.item.created
            // (or until cancel/disconnect suppresses this turn) so event order is strictly preserved.
            {
                std::unique_lock<std::mutex> lk(raw->state_mu);
                raw->state_cv.wait(lk, [&]() {
                    return raw->committed || raw->suppressed.load(std::memory_order_acquire);
                });
            }

            if (!raw->suppressed.load(std::memory_order_acquire) && !conn.is_closed()) {
                auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                      std::chrono::steady_clock::now() - raw->started)
                                      .count();
                double audio_sec = static_cast<double>(raw->frames_pushed.load(std::memory_order_relaxed)) * 0.02;

                if (ok) {
                    std::string final_delta;
                    {
                        std::lock_guard<std::mutex> lk(raw->delta_mu);
                        if (raw->emitted_text.empty() && !final_text.empty()) {
                            final_delta = final_text;
                            raw->emitted_text = final_text;
                        }
                    }
                    if (!final_delta.empty()) {
                        send_event(conn, Json::object({
                            {"type", "conversation.item.input_audio_transcription.delta"},
                            {"item_id", raw->item_id},
                            {"content_index", int64_t(0)},
                            {"delta", final_delta},
                        }));
                    }
                    send_event(conn, Json::object({
                        {"type", "conversation.item.input_audio_transcription.completed"},
                        {"item_id", raw->item_id},
                        {"content_index", int64_t(0)},
                        {"transcript", final_text},
                    }));
                    std::string preview = utf8_take_chars(final_text, 40);
                    std::fprintf(stderr,
                                 "[OK] realtime id=%s model=%s audio=%.1fs cost=%lldms text=\"%s\"\n",
                                 raw->session_id.c_str(), raw->model.c_str(), audio_sec,
                                 (long long)elapsed_ms, preview.c_str());
                } else {
                    send_event(conn, Json::object({
                        {"type", "conversation.item.input_audio_transcription.failed"},
                        {"item_id", raw->item_id},
                        {"content_index", int64_t(0)},
                        {"error", Json::object({
                            {"type", "server_error"},
                            {"code", "transcription_failed"},
                            {"message", error_msg},
                        })},
                    }));
                    std::fprintf(stderr, "[ERR] realtime id=%s model=%s audio=%.1fs cost=%lldms err=%s\n",
                                 raw->session_id.c_str(), raw->model.c_str(), audio_sec,
                                 (long long)elapsed_ms, error_msg.c_str());
                }
            }

            raw->done.store(true, std::memory_order_release);
        });
        turn = std::move(t);
    };

    auto cancel_turn = [&]() {
        if (!turn) return;
        turn->suppressed.store(true, std::memory_order_release);
        {
            std::lock_guard<std::mutex> lk(turn->state_mu);
        }
        turn->state_cv.notify_all();
        turn->ch->cancel();
        if (turn->worker.joinable()) turn->worker.join();
        turn.reset();
    };

    auto commit_turn = [&](bool emit_empty_error) {
        reap_done_turns();
        if (auto tail = framer.flush()) {
            if (!turn) {
                start_turn({*tail});
            } else {
                turn->ch->push(std::move(*tail));
                turn->frames_pushed.fetch_add(1, std::memory_order_relaxed);
            }
        }
        pcm_carry.reset();

        if (!turn || turn->frames_pushed.load(std::memory_order_relaxed) == 0) {
            cancel_turn();
            if (emit_empty_error) {
                send_error(conn, "invalid_request_error", "input_audio_buffer_commit_empty",
                           "Error committing input audio buffer: buffer too small.");
            }
            return;
        }

        auto committed = std::move(turn);

        Json prev_id = previous_item_id.empty() ? Json(nullptr) : Json(previous_item_id);
        send_event(conn, Json::object({
            {"type", "input_audio_buffer.committed"},
            {"previous_item_id", prev_id},
            {"item_id", committed->item_id},
        }));
        send_event(conn, Json::object({
            {"type", "conversation.item.created"},
            {"previous_item_id", prev_id},
            {"item", Json::object({
                {"id", committed->item_id},
                {"object", "realtime.item"},
                {"type", "message"},
                {"status", "completed"},
                {"role", "user"},
                {"content", Json::array({Json::object({
                    {"type", "input_audio"},
                    {"transcript", nullptr},
                })})},
            })},
        }));
        previous_item_id = committed->item_id;

        // Signal end of audio and allow worker to emit .completed/.failed asynchronously,
        // without blocking the WebSocket read loop for subsequent turns or pings.
        {
            std::lock_guard<std::mutex> lk(committed->state_mu);
            committed->committed = true;
        }
        committed->state_cv.notify_all();
        committed->ch->close();
        pending_turns.push_back(std::move(committed));
    };

    auto push_frame = [&](std::vector<int16_t> frame) {
        if (!cfg.vad.enabled) {
            if (!turn) {
                start_turn({std::move(frame)});
            } else {
                turn->ch->push(std::move(frame));
                turn->frames_pushed.fetch_add(1, std::memory_order_relaxed);
            }
            total_audio_ms += 20;
            return;
        }

        // Server VAD mode
        float lvl = audio::level(frame);
        bool voiced = (lvl >= cfg.vad.threshold);
        size_t max_prefix = static_cast<size_t>(std::max(1, cfg.vad.prefix_padding_ms / 20));

        if (!vad_speaking) {
            if (voiced) {
                vad_speaking = true;
                vad_silence_ms = 0;
                std::vector<std::vector<int16_t>> init_frames(vad_prefix.begin(), vad_prefix.end());
                vad_prefix.clear();
                init_frames.push_back(std::move(frame));
                int64_t start_ms = std::max<int64_t>(0, total_audio_ms - static_cast<int64_t>(init_frames.size() - 1) * 20);
                start_turn(init_frames);
                send_event(conn, Json::object({
                    {"type", "input_audio_buffer.speech_started"},
                    {"audio_start_ms", start_ms},
                    {"item_id", turn->item_id},
                }));
            } else {
                vad_prefix.push_back(std::move(frame));
                while (vad_prefix.size() > max_prefix) vad_prefix.pop_front();
            }
        } else {
            if (turn) {
                turn->ch->push(std::move(frame));
                turn->frames_pushed.fetch_add(1, std::memory_order_relaxed);
            }
            if (voiced) {
                vad_silence_ms = 0;
            } else {
                vad_silence_ms += 20;
                if (vad_silence_ms >= cfg.vad.silence_duration_ms) {
                    vad_speaking = false;
                    vad_silence_ms = 0;
                    if (turn) {
                        send_event(conn, Json::object({
                            {"type", "input_audio_buffer.speech_stopped"},
                            {"audio_end_ms", total_audio_ms + 20},
                            {"item_id", turn->item_id},
                        }));
                        commit_turn(false);
                    }
                }
            }
        }
        total_audio_ms += 20;
    };

    // Main WebSocket receive loop (periodic 30s poll keeps connection healthy)
    while (!conn.is_closed()) {
        bool timed_out = false;
        auto msg = conn.recv(30000, &timed_out);
        if (timed_out) {
            conn.send_ping();
            continue;
        }
        if (!msg.has_value()) break;
        if (msg->is_binary) {
            send_error(conn, "invalid_request_error", "unsupported_frame",
                       "Expected JSON text events; send base64 audio via input_audio_buffer.append.");
            continue;
        }

        auto parsed = Json::parse(msg->data);
        if (!parsed || !parsed->is_object()) {
            send_error(conn, "invalid_request_error", "invalid_json", "Invalid JSON payload");
            continue;
        }

        std::string type = (*parsed)["type"].as_string().value_or("");

        if (type == "session.update" || type == "transcription_session.update") {
            const Json& sess = (*parsed)["session"];
            if (sess.is_object()) {
                uint32_t old_rate = cfg.sample_rate;
                AudioEncoding old_enc = cfg.encoding;
                std::string requested_model;

                // Beta flat fields
                if (auto fmt = sess["input_audio_format"].as_string()) {
                    parse_format_string(*fmt, cfg.encoding, cfg.sample_rate);
                }
                if (auto sr = sess["input_audio_sample_rate"].as_i64(); sr && *sr >= 8000 && *sr <= 48000) {
                    cfg.sample_rate = static_cast<uint32_t>(*sr);
                }
                if (sess["input_audio_transcription"].is_object()) {
                    if (auto m = sess["input_audio_transcription"]["model"].as_string(); m && !m->empty()) {
                        requested_model = *m;
                    }
                    if (auto lang = sess["input_audio_transcription"]["language"].as_string(); lang && !lang->empty()) {
                        cfg.language = *lang;
                    }
                }
                if (sess.contains("turn_detection")) {
                    apply_turn_detection(sess["turn_detection"], cfg.vad);
                }

                // GA nested fields: session.audio.input.{format, transcription, turn_detection}
                const Json& ain = sess["audio"]["input"];
                if (ain.is_object()) {
                    const Json& afmt = ain["format"];
                    if (afmt.is_object()) {
                        if (auto ft = afmt["type"].as_string()) {
                            parse_format_string(*ft, cfg.encoding, cfg.sample_rate);
                        }
                        if (auto sr = afmt["rate"].as_i64(); sr && *sr >= 8000 && *sr <= 48000) {
                            cfg.sample_rate = static_cast<uint32_t>(*sr);
                        }
                    } else if (auto fs = afmt.as_string()) {
                        parse_format_string(*fs, cfg.encoding, cfg.sample_rate);
                    }
                    if (ain["transcription"].is_object()) {
                        if (auto m = ain["transcription"]["model"].as_string(); m && !m->empty()) {
                            requested_model = *m;
                        }
                        if (auto lang = ain["transcription"]["language"].as_string(); lang && !lang->empty()) {
                            cfg.language = *lang;
                        }
                    }
                    if (ain.contains("turn_detection")) {
                        apply_turn_detection(ain["turn_detection"], cfg.vad);
                    }
                }

                if (!requested_model.empty()) {
                    std::string next_model = hooks.normalize_model(requested_model, cfg.model);
                    if (next_model != cfg.model) {
                        cfg.model = next_model;
                        if (Engine* eng = hooks.resolve_engine(cfg.model)) {
                            eng->prewarm_async();
                        }
                    }
                }
                if (cfg.sample_rate != old_rate || cfg.encoding != old_enc) {
                    framer = audio::Framer(cfg.sample_rate);
                    pcm_carry.reset();
                }
            }

            std::string reply_type = (type == "transcription_session.update")
                                         ? "transcription_session.updated"
                                         : "session.updated";
            send_event(conn, Json::object({
                {"type", reply_type},
                {"session", build_session_json(cfg)},
            }));
        } else if (type == "input_audio_buffer.append") {
            auto audio_b64 = (*parsed)["audio"].as_string();
            if (!audio_b64) {
                send_error(conn, "invalid_request_error", "missing_audio",
                           "Missing 'audio' field in input_audio_buffer.append");
                continue;
            }
            auto raw = base64_decode(*audio_b64);
            if (!raw) {
                send_error(conn, "invalid_request_error", "invalid_base64",
                           "Invalid base64 audio payload");
                continue;
            }
            mono_scratch.clear();
            if (cfg.encoding == AudioEncoding::Pcm16) {
                std::vector<uint8_t> aligned;
                const uint8_t* ptr = raw->data();
                size_t len = raw->size();
                if (pcm_carry.has_value()) {
                    aligned.reserve(1 + len);
                    aligned.push_back(*pcm_carry);
                    aligned.insert(aligned.end(), ptr, ptr + len);
                    pcm_carry.reset();
                    ptr = aligned.data();
                    len = aligned.size();
                }
                if (len & 1u) {
                    pcm_carry = ptr[len - 1];
                    --len;
                }
                mono_scratch.reserve(len / 2);
                for (size_t i = 0; i + 1 < len; i += 2) {
                    int16_t s = static_cast<int16_t>(
                        static_cast<uint16_t>(ptr[i]) | (static_cast<uint16_t>(ptr[i + 1]) << 8));
                    mono_scratch.push_back(static_cast<float>(s) * (1.0f / 32768.0f));
                }
            } else if (cfg.encoding == AudioEncoding::G711Ulaw) {
                mono_scratch.reserve(raw->size());
                for (uint8_t b : *raw) mono_scratch.push_back(decode_ulaw(b));
            } else {
                mono_scratch.reserve(raw->size());
                for (uint8_t b : *raw) mono_scratch.push_back(decode_alaw(b));
            }

            if (!mono_scratch.empty()) {
                auto frames = framer.push(mono_scratch);
                for (auto& f : frames) {
                    push_frame(std::move(f));
                }
            }
        } else if (type == "input_audio_buffer.commit") {
            vad_speaking = false;
            vad_silence_ms = 0;
            vad_prefix.clear();
            commit_turn(true);
        } else if (type == "input_audio_buffer.clear") {
            cancel_turn();
            framer = audio::Framer(cfg.sample_rate);
            pcm_carry.reset();
            vad_speaking = false;
            vad_silence_ms = 0;
            vad_prefix.clear();
            send_event(conn, Json::object({{"type", "input_audio_buffer.cleared"}}));
        } else if (type == "response.create" || type == "response.cancel" || type == "conversation.item.truncate") {
            // Transcription-only server: ignore conversational response triggers cleanly
        } else {
            send_error(conn, "invalid_request_error", "unknown_event_type",
                       "Unsupported event type: " + type);
        }
    }

    cancel_turn();
    for (auto& pt : pending_turns) {
        pt->suppressed.store(true, std::memory_order_release);
        {
            std::lock_guard<std::mutex> lk(pt->state_mu);
        }
        pt->state_cv.notify_all();
        pt->ch->cancel();
        if (pt->worker.joinable()) pt->worker.join();
    }
    pending_turns.clear();
    std::fprintf(stderr, "[INFO] realtime disconnected id=%s\n", cfg.id.c_str());
}

} // namespace vk::realtime
