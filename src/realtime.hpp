#pragma once

#include "engine.hpp"
#include "http_server.hpp"

#include <functional>
#include <string>
#include <string_view>

namespace vk::realtime {

struct ServerHooks {
    std::string api_key;
    std::string default_model;
    // Maps a raw model string (may be empty or e.g. "whisper-1") to canonical engine name.
    std::function<std::string(std::string_view raw, std::string_view fallback)> normalize_model;
    // Returns the Engine* for a canonical model name and records it as active for keep-warm.
    std::function<Engine*(const std::string& model)> resolve_engine;
};

// Pure helper (exposed for unit tests): compute incremental delta string from cumulative partial text.
std::string compute_delta(std::string& emitted_text, std::string_view cumulative);

// Pure helpers (exposed for unit tests): G.711 mu-law / A-law decoding to normalized float [-1, 1].
float decode_ulaw(uint8_t u);
float decode_alaw(uint8_t a);

// Validates auth & path for WebSocket upgrade on /v1/realtime.
// Returns nullopt to accept upgrade, or an HTTP error Response to reject.
std::optional<http::Response> check_upgrade(const ServerHooks& hooks,
                                            const http::Request& req,
                                            std::string& selected_subprotocol);

// Handles an upgraded /v1/realtime WebSocket session until client disconnect.
void handle_session(const ServerHooks& hooks,
                    const http::Request& req,
                    http::WsServerConn& conn);

} // namespace vk::realtime
