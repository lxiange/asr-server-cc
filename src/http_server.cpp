#include "http_server.hpp"
#include "crypto.hpp"
#include "util.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <memory>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/time.h>
#include <thread>
#include <unistd.h>

namespace vk::http {

namespace {

const char* status_reason(int code) {
    switch (code) {
        case 101: return "Switching Protocols";
        case 200: return "OK";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 413: return "Payload Too Large";
        case 500: return "Internal Server Error";
        case 503: return "Service Unavailable";
        default: return "OK";
    }
}

bool send_all_fd(int fd, const void* data, size_t len) {
    const auto* p = static_cast<const uint8_t*>(data);
    size_t sent = 0;
    while (sent < len) {
#ifdef MSG_NOSIGNAL
        ssize_t n = ::send(fd, p + sent, len - sent, MSG_NOSIGNAL);
#else
        ssize_t n = ::send(fd, p + sent, len - sent, 0);
#endif
        if (n > 0) {
            sent += static_cast<size_t>(n);
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return false;
        }
    }
    return true;
}

bool write_response(int fd, const Response& resp, bool keep_alive = false) {
    std::string out;
    out.reserve(256 + resp.body.size());
    out += "HTTP/1.1 " + std::to_string(resp.status) + " " + status_reason(resp.status) + "\r\n";
    out += "Content-Type: " + resp.content_type + "\r\n";
    out += "Content-Length: " + std::to_string(resp.body.size()) + "\r\n";
    if (keep_alive) {
        out += "Connection: keep-alive\r\nKeep-Alive: timeout=30\r\n\r\n";
    } else {
        out += "Connection: close\r\n\r\n";
    }
    out += resp.body;
    return send_all_fd(fd, out.data(), out.size());
}

std::optional<std::string> extract_param(std::string_view header_val, std::string_view key) {
    size_t pos = 0;
    while (pos < header_val.size()) {
        auto semi = header_val.find(';', pos);
        auto part = trim_ascii(semi == std::string_view::npos
                                   ? header_val.substr(pos)
                                   : header_val.substr(pos, semi - pos));
        auto eq = part.find('=');
        if (eq != std::string::npos) {
            auto k = to_lower_ascii(trim_ascii(std::string_view(part).substr(0, eq)));
            if (k == key) {
                auto v = trim_ascii(std::string_view(part).substr(eq + 1));
                if (v.size() >= 2 && v.front() == '"' && v.back() == '"') {
                    v = v.substr(1, v.size() - 2);
                }
                return v;
            }
        }
        if (semi == std::string_view::npos) break;
        pos = semi + 1;
    }
    return std::nullopt;
}

size_t find_bytes(const std::vector<uint8_t>& hay, size_t from, const std::string& needle) {
    if (needle.empty() || from + needle.size() > hay.size()) return std::string::npos;
    auto it = std::search(
        hay.begin() + static_cast<ptrdiff_t>(from), hay.end(),
        reinterpret_cast<const uint8_t*>(needle.data()),
        reinterpret_cast<const uint8_t*>(needle.data() + needle.size()));
    if (it == hay.end()) return std::string::npos;
    return static_cast<size_t>(it - hay.begin());
}

[[maybe_unused]] int64_t steady_now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

} // namespace

std::optional<std::string> Request::header(std::string_view lower_name) const {
    auto it = headers.find(std::string(lower_name));
    if (it == headers.end()) return std::nullopt;
    return it->second;
}

Response Response::json(int status, std::string body) {
    return Response{status, "application/json; charset=utf-8", std::move(body)};
}

Response Response::text(int status, std::string body) {
    return Response{status, "text/plain; charset=utf-8", std::move(body)};
}

// ============================================================
// WsServerConn (RFC 6455)
// ============================================================
WsServerConn::WsServerConn(int fd, std::vector<uint8_t> initial_rx)
    : rx_buf_(std::move(initial_rx)), fd_(fd) {}

WsServerConn::~WsServerConn() {
    closed_.store(true, std::memory_order_relaxed);
}

void WsServerConn::compact_rx() {
    if (rx_pos_ > 0) {
        if (rx_pos_ >= rx_buf_.size()) {
            rx_buf_.clear();
            rx_pos_ = 0;
        } else if (rx_pos_ >= 4096) {
            rx_buf_.erase(rx_buf_.begin(), rx_buf_.begin() + static_cast<ptrdiff_t>(rx_pos_));
            rx_pos_ = 0;
        }
    }
}

bool WsServerConn::send_frame(uint8_t opcode, const uint8_t* data, size_t len) {
    std::lock_guard<std::mutex> lk(send_mu_);
    if (closed_.load(std::memory_order_relaxed) || fd_ < 0) return false;

    tx_buf_.clear();
    tx_buf_.reserve(10 + len);
    tx_buf_.push_back(static_cast<uint8_t>(0x80 | (opcode & 0x0F)));
    if (len < 126) {
        tx_buf_.push_back(static_cast<uint8_t>(len));
    } else if (len <= 0xFFFF) {
        tx_buf_.push_back(126);
        tx_buf_.push_back(static_cast<uint8_t>((len >> 8) & 0xFF));
        tx_buf_.push_back(static_cast<uint8_t>(len & 0xFF));
    } else {
        tx_buf_.push_back(127);
        for (int i = 7; i >= 0; --i) {
            tx_buf_.push_back(static_cast<uint8_t>((static_cast<uint64_t>(len) >> (8 * i)) & 0xFF));
        }
    }
    if (len > 0 && data) {
        tx_buf_.insert(tx_buf_.end(), data, data + len);
    }
    bool ok = send_all_fd(fd_, tx_buf_.data(), tx_buf_.size());
    if (!ok) closed_.store(true, std::memory_order_relaxed);
    return ok;
}

bool WsServerConn::send_text(std::string_view text) {
    return send_frame(0x01, reinterpret_cast<const uint8_t*>(text.data()), text.size());
}

bool WsServerConn::send_ping() {
    return send_frame(0x09, nullptr, 0);
}

void WsServerConn::send_close(uint16_t code, std::string_view reason) {
    if (closed_.exchange(true, std::memory_order_relaxed)) return;
    std::lock_guard<std::mutex> lk(send_mu_);
    if (fd_ < 0) return;
    std::vector<uint8_t> payload;
    payload.reserve(2 + reason.size());
    payload.push_back(static_cast<uint8_t>((code >> 8) & 0xFF));
    payload.push_back(static_cast<uint8_t>(code & 0xFF));
    payload.insert(payload.end(), reason.begin(), reason.end());

    std::vector<uint8_t> frame;
    frame.reserve(4 + payload.size());
    frame.push_back(0x88);
    frame.push_back(static_cast<uint8_t>(std::min<size_t>(payload.size(), 125)));
    frame.insert(frame.end(), payload.begin(), payload.begin() + static_cast<ptrdiff_t>(frame.back()));
    send_all_fd(fd_, frame.data(), frame.size());
}

bool WsServerConn::ensure_bytes(size_t need, int timeout_ms, bool* timed_out) {
    int64_t deadline = (timeout_ms >= 0) ? (steady_now_ms() + timeout_ms) : -1;
    while (rx_buf_.size() - rx_pos_ < need) {
        if (closed_.load(std::memory_order_relaxed) || fd_ < 0) return false;
        int wait_ms = -1;
        if (deadline >= 0) {
            int64_t rem = deadline - steady_now_ms();
            if (rem <= 0) {
                if (timed_out) *timed_out = true;
                return false;
            }
            wait_ms = static_cast<int>(rem);
        }
        struct pollfd pfd{};
        pfd.fd = fd_;
        pfd.events = POLLIN;
        int pr = ::poll(&pfd, 1, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            closed_.store(true, std::memory_order_relaxed);
            return false;
        }
        if (pr == 0) {
            if (timed_out) *timed_out = true;
            return false;
        }
        uint8_t tmp[16384];
        ssize_t n = ::recv(fd_, tmp, sizeof(tmp), 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            closed_.store(true, std::memory_order_relaxed);
            return false;
        }
        rx_buf_.insert(rx_buf_.end(), tmp, tmp + n);
    }
    return true;
}

std::optional<WsMessage> WsServerConn::recv(int timeout_ms, bool* timed_out) {
    if (timed_out) *timed_out = false;
    std::string message;
    bool in_fragment = false;
    bool msg_binary = false;

    while (true) {
        bool to = false;
        if (!ensure_bytes(2, in_fragment ? 10000 : timeout_ms, &to)) {
            if (to && !in_fragment && timed_out) *timed_out = true;
            return std::nullopt;
        }
        uint8_t b0 = rx_buf_[rx_pos_];
        uint8_t b1 = rx_buf_[rx_pos_ + 1];
        bool fin = (b0 & 0x80) != 0;
        uint8_t opcode = b0 & 0x0F;
        bool masked = (b1 & 0x80) != 0;
        uint64_t plen = b1 & 0x7F;
        size_t hdr_len = 2;
        if (plen == 126) hdr_len += 2;
        else if (plen == 127) hdr_len += 8;
        if (masked) hdr_len += 4;

        if (!ensure_bytes(hdr_len, 10000, nullptr)) return std::nullopt;
        size_t off = rx_pos_ + 2;
        if (plen == 126) {
            plen = (static_cast<uint64_t>(rx_buf_[off]) << 8) | rx_buf_[off + 1];
            off += 2;
        } else if (plen == 127) {
            plen = 0;
            for (int i = 0; i < 8; ++i) {
                plen = (plen << 8) | rx_buf_[off + i];
            }
            off += 8;
        }
        uint8_t mask[4]{};
        if (masked) {
            std::memcpy(mask, rx_buf_.data() + off, 4);
            off += 4;
        }
        if (plen > 16 * 1024 * 1024) {
            send_close(1009, "Message too big");
            return std::nullopt;
        }
        if (!ensure_bytes(hdr_len + static_cast<size_t>(plen), 15000, nullptr)) {
            return std::nullopt;
        }

        std::string payload(static_cast<size_t>(plen), '\0');
        if (plen > 0) {
            const uint8_t* src = rx_buf_.data() + off;
            if (!masked) {
                std::memcpy(payload.data(), src, static_cast<size_t>(plen));
            } else {
                uint32_t m32 = 0;
                std::memcpy(&m32, mask, 4);
                uint64_t m64 = static_cast<uint64_t>(m32) | (static_cast<uint64_t>(m32) << 32);
                size_t i = 0;
                for (; i + 8 <= plen; i += 8) {
                    uint64_t v = 0;
                    std::memcpy(&v, src + i, 8);
                    v ^= m64;
                    std::memcpy(payload.data() + i, &v, 8);
                }
                for (; i < plen; ++i) {
                    payload[i] = static_cast<char>(src[i] ^ mask[i & 3]);
                }
            }
        }
        rx_pos_ += hdr_len + static_cast<size_t>(plen);
        compact_rx();

        if (opcode == 0x08) { // Close
            send_close(1000, "");
            return std::nullopt;
        }
        if (opcode == 0x09) { // Ping -> reply Pong
            send_frame(0x0A, reinterpret_cast<const uint8_t*>(payload.data()), payload.size());
            continue;
        }
        if (opcode == 0x0A) { // Pong
            continue;
        }
        if (opcode == 0x01 || opcode == 0x02) {
            bool is_bin = (opcode == 0x02);
            if (fin && !in_fragment) {
                return WsMessage{std::move(payload), is_bin};
            }
            message = std::move(payload);
            msg_binary = is_bin;
            in_fragment = true;
            if (fin) return WsMessage{std::move(message), msg_binary};
        } else if (opcode == 0x00 && in_fragment) {
            message.append(payload);
            if (fin) return WsMessage{std::move(message), msg_binary};
        }
    }
}

// ============================================================
// Multipart parser
// ============================================================
std::vector<MultipartFieldView> parse_multipart_views(std::string_view content_type,
                                                      const std::vector<uint8_t>& body) {
    auto boundary_opt = extract_param(content_type, "boundary");
    if (!boundary_opt || boundary_opt->empty()) {
        throw std::runtime_error("缺少 multipart boundary");
    }
    std::string delim = "--" + *boundary_opt;
    std::vector<MultipartFieldView> fields;

    size_t pos = find_bytes(body, 0, delim);
    if (pos == std::string::npos) {
        throw std::runtime_error("未找到 multipart 起始分隔符");
    }

    while (pos != std::string::npos) {
        pos += delim.size();
        if (pos + 2 <= body.size() && body[pos] == '-' && body[pos + 1] == '-') {
            break; // closing boundary
        }
        if (pos + 2 <= body.size() && body[pos] == '\r' && body[pos + 1] == '\n') {
            pos += 2;
        } else if (pos < body.size() && body[pos] == '\n') {
            pos += 1;
        } else {
            throw std::runtime_error("multipart 分隔符格式无效");
        }

        size_t hdr_end = find_bytes(body, pos, "\r\n\r\n");
        size_t sep_len = 4;
        if (hdr_end == std::string::npos) {
            hdr_end = find_bytes(body, pos, "\n\n");
            sep_len = 2;
        }
        if (hdr_end == std::string::npos) {
            throw std::runtime_error("multipart part 头不完整");
        }

        std::string_view hdrs(reinterpret_cast<const char*>(body.data() + pos), hdr_end - pos);
        size_t data_start = hdr_end + sep_len;
        size_t next_delim = find_bytes(body, data_start, delim);
        if (next_delim == std::string::npos) {
            throw std::runtime_error("multipart part 缺少结束分隔符");
        }

        size_t data_end = next_delim;
        if (data_end >= data_start + 2 && body[data_end - 2] == '\r' && body[data_end - 1] == '\n') {
            data_end -= 2;
        } else if (data_end >= data_start + 1 && body[data_end - 1] == '\n') {
            data_end -= 1;
        }

        std::string disp;
        size_t hp = 0;
        while (hp < hdrs.size()) {
            auto nl = hdrs.find('\n', hp);
            std::string_view line = (nl == std::string_view::npos)
                                        ? hdrs.substr(hp)
                                        : hdrs.substr(hp, nl - hp);
            if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
            auto colon = line.find(':');
            if (colon != std::string_view::npos) {
                auto k = to_lower_ascii(trim_ascii(line.substr(0, colon)));
                if (k == "content-disposition") {
                    disp = trim_ascii(line.substr(colon + 1));
                }
            }
            if (nl == std::string_view::npos) break;
            hp = nl + 1;
        }

        if (!disp.empty()) {
            MultipartFieldView f;
            f.name = extract_param(disp, "name").value_or("");
            f.filename = extract_param(disp, "filename");
            f.data = body.data() + data_start;
            f.size = data_end - data_start;
            fields.push_back(std::move(f));
        }

        pos = next_delim;
    }

    return fields;
}

std::vector<MultipartField> parse_multipart(std::string_view content_type,
                                            const std::vector<uint8_t>& body) {
    auto views = parse_multipart_views(content_type, body);
    std::vector<MultipartField> fields;
    fields.reserve(views.size());
    for (auto& v : views) {
        MultipartField f;
        f.name = std::move(v.name);
        f.filename = std::move(v.filename);
        if (v.size > 0 && v.data) {
            f.data.assign(v.data, v.data + v.size);
        }
        fields.push_back(std::move(f));
    }
    return fields;
}

// ============================================================
// Server (HTTP/1.1 Keep-Alive + RFC 6455 WebSocket + Bounded Worker Pool)
// ============================================================
Server::Server(std::string host, uint16_t port, size_t max_body_bytes, Handler handler)
    : host_(std::move(host)), max_body_bytes_(max_body_bytes), handler_(std::move(handler)), port_(port) {
    if (const char* v = std::getenv("VK_MAX_CONNS"); v && v[0] != '\0') {
        int n = std::atoi(v);
        if (n >= 4 && n <= 4096) max_conns_ = static_cast<size_t>(n);
    }
}

Server::~Server() {
    if (listen_fd_ >= 0) {
        ::close(listen_fd_);
        listen_fd_ = -1;
    }
}

void Server::set_ws_handler(WsAuthHandler auth_handler, WsHandler ws_handler) {
    ws_auth_ = std::move(auth_handler);
    ws_handler_ = std::move(ws_handler);
}

void Server::handle_client(int fd) {
    struct timeval tv{};
    tv.tv_sec = 60;
    tv.tv_usec = 0;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    int one = 1;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifdef SO_NOSIGPIPE
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif

    auto close_fd = [&]() { ::close(fd); };

    try {
        std::vector<uint8_t> buf;
        buf.reserve(8192);
        size_t buf_pos = 0;

        auto compact_buf = [&]() {
            if (buf_pos > 0) {
                if (buf_pos >= buf.size()) {
                    buf.clear();
                    buf_pos = 0;
                } else if (buf_pos >= 4096) {
                    buf.erase(buf.begin(), buf.begin() + static_cast<ptrdiff_t>(buf_pos));
                    buf_pos = 0;
                }
            }
        };

        for (int req_idx = 0;; ++req_idx) {
            // Wait for next HTTP request on keep-alive connection with 30s idle timeout
            if (req_idx > 0 && buf_pos >= buf.size()) {
                struct pollfd pfd{fd, POLLIN, 0};
                int pr = 0;
                do {
                    pr = ::poll(&pfd, 1, 30000);
                } while (pr < 0 && errno == EINTR);
                if (pr <= 0) break;
            }

            size_t hdr_end = find_bytes(buf, buf_pos, "\r\n\r\n");
            size_t scan = (buf.size() > buf_pos + 3) ? (buf.size() - 3) : buf_pos;
            while (hdr_end == std::string::npos) {
                uint8_t tmp[4096];
                ssize_t n = ::recv(fd, tmp, sizeof(tmp), 0);
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) {
                    close_fd();
                    return;
                }
                buf.insert(buf.end(), tmp, tmp + n);
                hdr_end = find_bytes(buf, scan, "\r\n\r\n");
                scan = (buf.size() > buf_pos + 3) ? (buf.size() - 3) : buf_pos;
                if (buf.size() - buf_pos > 65536 && hdr_end == std::string::npos) {
                    write_response(fd, Response::json(400, R"({"error":{"message":"Header too large","type":"server_error"},"detail":"Header too large"})"), false);
                    close_fd();
                    return;
                }
            }

            std::string_view head(reinterpret_cast<const char*>(buf.data() + buf_pos), hdr_end - buf_pos);
            auto eol = head.find("\r\n");
            if (eol == std::string_view::npos) {
                write_response(fd, Response::json(400, R"({"error":{"message":"Bad request","type":"server_error"},"detail":"Bad request"})"), false);
                close_fd();
                return;
            }

            Request req;
            std::string_view req_line = head.substr(0, eol);
            auto sp1 = req_line.find(' ');
            auto sp2 = (sp1 != std::string_view::npos) ? req_line.find(' ', sp1 + 1) : std::string_view::npos;
            if (sp1 == std::string_view::npos || sp2 == std::string_view::npos) {
                write_response(fd, Response::json(400, R"({"error":{"message":"Bad request line","type":"server_error"},"detail":"Bad request line"})"), false);
                close_fd();
                return;
            }
            req.method = std::string(req_line.substr(0, sp1));
            std::string_view target = req_line.substr(sp1 + 1, sp2 - sp1 - 1);
            std::string_view version = req_line.substr(sp2 + 1);
            auto qmark = target.find('?');
            if (qmark == std::string_view::npos) {
                req.path = std::string(target);
            } else {
                req.path = std::string(target.substr(0, qmark));
                req.query = std::string(target.substr(qmark + 1));
            }

            size_t pos = eol + 2;
            while (pos < head.size()) {
                auto next = head.find("\r\n", pos);
                std::string_view line = (next == std::string_view::npos)
                                            ? head.substr(pos)
                                            : head.substr(pos, next - pos);
                if (!line.empty()) {
                    auto colon = line.find(':');
                    if (colon != std::string_view::npos) {
                        auto k = to_lower_ascii(trim_ascii(line.substr(0, colon)));
                        auto v = trim_ascii(line.substr(colon + 1));
                        req.headers[std::move(k)] = std::move(v);
                    }
                }
                if (next == std::string_view::npos) break;
                pos = next + 2;
            }

            buf_pos = hdr_end + 4;

            // Check WebSocket Upgrade (RFC 6455)
            auto upgrade_hdr = req.header("upgrade");
            auto ws_key = req.header("sec-websocket-key");
            if (ws_handler_ && req.method == "GET" && upgrade_hdr && ws_key &&
                to_lower_ascii(*upgrade_hdr).contains("websocket")) {
                std::string selected_proto;
                if (ws_auth_) {
                    if (auto rej = ws_auth_(req, selected_proto)) {
                        write_response(fd, *rej, false);
                        close_fd();
                        return;
                    }
                }
                std::string accept_src = *ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
                auto digest = crypto::sha1(reinterpret_cast<const uint8_t*>(accept_src.data()), accept_src.size());
                std::string accept = base64_encode(digest.data(), digest.size());

                std::string hs;
                hs.reserve(256);
                hs += "HTTP/1.1 101 Switching Protocols\r\n";
                hs += "Upgrade: websocket\r\n";
                hs += "Connection: Upgrade\r\n";
                hs += "Sec-WebSocket-Accept: " + accept + "\r\n";
                if (!selected_proto.empty()) {
                    hs += "Sec-WebSocket-Protocol: " + selected_proto + "\r\n";
                }
                hs += "\r\n";
                if (!send_all_fd(fd, hs.data(), hs.size())) {
                    close_fd();
                    return;
                }

                struct timeval no_tv{};
                ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &no_tv, sizeof(no_tv));

                std::vector<uint8_t> init_rx(buf.begin() + static_cast<ptrdiff_t>(buf_pos), buf.end());
                WsServerConn conn(fd, std::move(init_rx));
                ws_handler_(req, conn);
                close_fd();
                return;
            }

            // Handle Expect: 100-continue (used by curl -F for uploads > 1KB)
            if (auto exp = req.header("expect"); exp && to_lower_ascii(*exp).contains("100-continue")) {
                static const char k100[] = "HTTP/1.1 100 Continue\r\n\r\n";
                send_all_fd(fd, k100, sizeof(k100) - 1);
            }

            bool keep_alive = (version == "HTTP/1.1");
            if (auto conn_hdr = req.header("connection")) {
                auto lc = to_lower_ascii(*conn_hdr);
                if (lc.contains("close")) keep_alive = false;
                else if (lc.contains("keep-alive")) keep_alive = true;
            }

            auto te = req.header("transfer-encoding");
            bool is_chunked = te && to_lower_ascii(*te).contains("chunked");

            if (is_chunked) {
                auto ensure_buf = [&](size_t need) -> bool {
                    while (buf.size() - buf_pos < need) {
                        uint8_t tmp[16384];
                        ssize_t n = ::recv(fd, tmp, sizeof(tmp), 0);
                        if (n < 0 && errno == EINTR) continue;
                        if (n <= 0) return false;
                        buf.insert(buf.end(), tmp, tmp + n);
                    }
                    return true;
                };
                while (true) {
                    size_t crlf = std::string::npos;
                    while ((crlf = find_bytes(buf, buf_pos, "\r\n")) == std::string::npos) {
                        if (!ensure_buf(buf.size() - buf_pos + 1)) {
                            close_fd();
                            return;
                        }
                    }
                    std::string sz_str(reinterpret_cast<const char*>(buf.data() + buf_pos), crlf - buf_pos);
                    size_t csz = static_cast<size_t>(std::strtoull(sz_str.c_str(), nullptr, 16));
                    buf_pos = crlf + 2;
                    if (csz == 0) {
                        // Consume optional trailers + final CRLF so keep-alive stays aligned
                        while (true) {
                            size_t tcrlf = std::string::npos;
                            while ((tcrlf = find_bytes(buf, buf_pos, "\r\n")) == std::string::npos) {
                                if (!ensure_buf(buf.size() - buf_pos + 1)) {
                                    close_fd();
                                    return;
                                }
                            }
                            bool empty_line = (tcrlf == buf_pos);
                            buf_pos = tcrlf + 2;
                            if (empty_line) break;
                        }
                        break;
                    }
                    if (req.body.size() + csz > max_body_bytes_) {
                        write_response(fd, Response::json(413, R"({"error":{"message":"Body too large","type":"server_error"},"detail":"Body too large"})"), false);
                        close_fd();
                        return;
                    }
                    if (!ensure_buf(csz + 2)) {
                        close_fd();
                        return;
                    }
                    req.body.insert(req.body.end(),
                                    buf.begin() + static_cast<ptrdiff_t>(buf_pos),
                                    buf.begin() + static_cast<ptrdiff_t>(buf_pos + csz));
                    buf_pos += csz + 2;
                    compact_buf();
                }
            } else if (auto cl = req.header("content-length")) {
                size_t content_len = static_cast<size_t>(std::strtoull(cl->c_str(), nullptr, 10));
                if (content_len > max_body_bytes_) {
                    write_response(fd, Response::json(413, R"({"error":{"message":"Body too large","type":"server_error"},"detail":"Body too large"})"), false);
                    close_fd();
                    return;
                }
                req.body.reserve(content_len);
                size_t avail = buf.size() - buf_pos;
                size_t from_buf = std::min(avail, content_len);
                if (from_buf > 0) {
                    req.body.insert(req.body.end(),
                                    buf.begin() + static_cast<ptrdiff_t>(buf_pos),
                                    buf.begin() + static_cast<ptrdiff_t>(buf_pos + from_buf));
                    buf_pos += from_buf;
                }
                while (req.body.size() < content_len) {
                    size_t old_sz = req.body.size();
                    size_t want = std::min<size_t>(65536, content_len - old_sz);
                    req.body.resize(old_sz + want);
                    ssize_t n = ::recv(fd, req.body.data() + old_sz, want, 0);
                    if (n < 0 && errno == EINTR) {
                        req.body.resize(old_sz);
                        continue;
                    }
                    if (n <= 0) {
                        close_fd();
                        return;
                    }
                    req.body.resize(old_sz + static_cast<size_t>(n));
                }
            }
            compact_buf();

            Response resp = handler_(req);
            if (!write_response(fd, resp, keep_alive) || !keep_alive) {
                break;
            }
        }
    } catch (const std::exception& e) {
        std::fprintf(stderr, "[ERR] HTTP connection error: %s\n", e.what());
    }
    close_fd();
}

void Server::listen_and_serve() {
    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    struct addrinfo* res = nullptr;
    std::string port_str = std::to_string(port_);
    int rc = ::getaddrinfo(host_.c_str(), port_str.c_str(), &hints, &res);
    if (rc != 0 || !res) {
        throw std::runtime_error("解析监听地址失败: " + host_ + ":" + port_str);
    }

    int fd = -1;
    for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
        fd = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        int one = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (::bind(fd, p->ai_addr, p->ai_addrlen) == 0 && ::listen(fd, 128) == 0) {
            break;
        }
        ::close(fd);
        fd = -1;
    }
    ::freeaddrinfo(res);
    if (fd < 0) {
        throw std::runtime_error("监听失败 " + host_ + ":" + port_str + " (" + std::strerror(errno) + ")");
    }
    listen_fd_ = fd;

    // Bounded dynamic worker pool: keeps core workers warm (zero thread-spawn overhead for HTTP),
    // scales up to max_conns_ for concurrent WebSockets/keep-alive, and rejects overload with 503.
    struct Pool {
        std::mutex mu;
        std::condition_variable cv;
        std::deque<int> queue;
        size_t workers = 0;
        size_t idle_workers = 0;
        size_t active_conns = 0;
        size_t core_workers = 8;
        size_t max_workers = 128;
        bool stop = false;
    };
    auto pool = std::make_shared<Pool>();
    pool->max_workers = max_conns_;
    pool->core_workers = std::min<size_t>(16, max_conns_);

    auto worker_loop = [this, pool]() {
        while (true) {
            int cfd = -1;
            {
                std::unique_lock<std::mutex> lk(pool->mu);
                ++pool->idle_workers;
                bool keep_forever = (pool->workers <= pool->core_workers);
                if (keep_forever) {
                    pool->cv.wait(lk, [&]() { return pool->stop || !pool->queue.empty(); });
                } else {
                    pool->cv.wait_for(lk, std::chrono::seconds(60),
                                      [&]() { return pool->stop || !pool->queue.empty(); });
                }
                --pool->idle_workers;
                if (pool->queue.empty()) {
                    if (pool->stop || pool->workers > pool->core_workers) {
                        --pool->workers;
                        return;
                    }
                    continue;
                }
                cfd = pool->queue.front();
                pool->queue.pop_front();
            }
            handle_client(cfd);
            {
                std::lock_guard<std::mutex> lk(pool->mu);
                if (pool->active_conns > 0) --pool->active_conns;
            }
        }
    };

    while (true) {
        int cfd = ::accept(listen_fd_, nullptr, nullptr);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        bool need_spawn = false;
        bool rejected = false;
        {
            std::lock_guard<std::mutex> lk(pool->mu);
            if (pool->active_conns >= pool->max_workers) {
                rejected = true;
            } else {
                ++pool->active_conns;
                pool->queue.push_back(cfd);
                if (pool->idle_workers == 0 && pool->workers < pool->max_workers) {
                    ++pool->workers;
                    need_spawn = true;
                }
            }
        }
        if (rejected) {
            write_response(cfd, Response::json(503, R"({"error":{"message":"Too many connections","type":"server_error"},"detail":"Too many connections"})"), false);
            ::close(cfd);
            continue;
        }
        if (need_spawn) {
            std::thread(worker_loop).detach();
        }
        pool->cv.notify_one();
    }

    {
        std::lock_guard<std::mutex> lk(pool->mu);
        pool->stop = true;
    }
    pool->cv.notify_all();
}

} // namespace vk::http
