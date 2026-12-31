#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace vk::http {

struct Request {
    std::string method;
    std::string path;
    std::string query; // raw query string without leading '?'
    std::map<std::string, std::string> headers; // lowercased keys
    std::vector<uint8_t> body;

    std::optional<std::string> header(std::string_view lower_name) const;
};

struct Response {
    int status = 200;
    std::string content_type = "application/json; charset=utf-8";
    std::string body;

    static Response json(int status, std::string body);
    static Response text(int status, std::string body);
};

struct MultipartField {
    std::string name;
    std::optional<std::string> filename;
    std::vector<uint8_t> data;
};

struct MultipartFieldView {
    std::string name;
    std::optional<std::string> filename;
    const uint8_t* data = nullptr;
    size_t size = 0;
};

// Parse RFC 7578 multipart/form-data body without copying field payloads (views reference `body`).
std::vector<MultipartFieldView> parse_multipart_views(std::string_view content_type,
                                                      const std::vector<uint8_t>& body);

// Parse RFC 7578 multipart/form-data body. Throws std::runtime_error on invalid payload.
std::vector<MultipartField> parse_multipart(std::string_view content_type,
                                            const std::vector<uint8_t>& body);

struct WsMessage {
    std::string data;
    bool is_binary = false;
};

// Server-side RFC 6455 WebSocket connection (thread-safe sends, single-reader recv).
class WsServerConn {
public:
    WsServerConn(int fd, std::vector<uint8_t> initial_rx);
    ~WsServerConn();

    WsServerConn(const WsServerConn&) = delete;
    WsServerConn& operator=(const WsServerConn&) = delete;

    bool send_text(std::string_view text);
    bool send_ping();
    void send_close(uint16_t code = 1000, std::string_view reason = "");
    bool is_closed() const { return closed_.load(std::memory_order_relaxed); }

    // Blocks until next complete Text or Binary message (returns nullopt on close/EOF/error).
    // If timeout_ms >= 0 and no message arrives in time, sets *timed_out = true and returns nullopt.
    std::optional<WsMessage> recv(int timeout_ms = -1, bool* timed_out = nullptr);

private:
    std::mutex send_mu_;
    std::vector<uint8_t> tx_buf_;
    std::vector<uint8_t> rx_buf_;
    size_t rx_pos_ = 0;
    int fd_ = -1;
    std::atomic<bool> closed_{false};

    bool send_frame(uint8_t opcode, const uint8_t* data, size_t len);
    bool ensure_bytes(size_t need, int timeout_ms, bool* timed_out);
    void compact_rx();
};

using Handler = std::function<Response(const Request&)>;
// Return an HTTP Response to reject the upgrade (e.g. 401/404), or nullopt to accept.
using WsAuthHandler = std::function<std::optional<Response>(const Request&, std::string& selected_subprotocol)>;
using WsHandler = std::function<void(const Request&, WsServerConn&)>;

class Server {
public:
    Server(std::string host, uint16_t port, size_t max_body_bytes, Handler handler);
    ~Server();

    void set_ws_handler(WsAuthHandler auth_handler, WsHandler ws_handler);
    void listen_and_serve();

private:
    std::string host_;
    size_t max_body_bytes_;
    Handler handler_;
    WsAuthHandler ws_auth_;
    WsHandler ws_handler_;
    int listen_fd_ = -1;
    uint16_t port_;
    size_t max_conns_ = 128;

    void handle_client(int fd);
};

} // namespace vk::http
