#include "http_server.hpp"
#include "crypto.hpp"
#include "util.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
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

void write_response(int fd, const Response& resp) {
    std::string out;
    out.reserve(256 + resp.body.size());
    out += "HTTP/1.1 " + std::to_string(resp.status) + " " + status_reason(resp.status) + "\r\n";
    out += "Content-Type: " + resp.content_type + "\r\n";
    out += "Content-Length: " + std::to_string(resp.body.size()) + "\r\n";
    out += "Connection: close\r\n\r\n";
    out += resp.body;
    send_all_fd(fd, out.data(), out.size());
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

    std::vector<uint8_t> frame;
    frame.reserve(10 + len);
    frame.push_back(static_cast<uint8_t>(0x80 | (opcode & 0x0F)));
    if (len < 126) {
        frame.push_back(static_cast<uint8_t>(len));
    } else if (len <= 0xFFFF) {
        frame.push_back(126);
        frame.push_back(static_cast<uint8_t>((len >> 8) & 0xFF));
        frame.push_back(static_cast<uint8_t>(len & 0xFF));
    } else {
        frame.push_back(127);
        for (int i = 7; i >= 0; --i) {
            frame.push_back(static_cast<uint8_t>((static_cast<uint64_t>(len) >> (8 * i)) & 0xFF));
        }
    }
    if (len > 0 && data) {
        frame.insert(frame.end(), data, data + len);
    }
    bool ok = send_all_fd(fd_, frame.data(), frame.size());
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
            std::memcpy(payload.data(), rx_buf_.data() + off, static_cast<size_t>(plen));
            if (masked) {
                for (size_t i = 0; i < plen; ++i) {
                    payload[i] = static_cast<char>(static_cast<uint8_t>(payload[i]) ^ mask[i & 3]);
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
std::vector<MultipartField> parse_multipart(std::string_view content_type,
                                            const std::vector<uint8_t>& body) {
    auto boundary_opt = extract_param(content_type, "boundary");
    if (!boundary_opt || boundary_opt->empty()) {
        throw std::runtime_error("缺少 multipart boundary");
    }
    std::string delim = "--" + *boundary_opt;
    std::vector<MultipartField> fields;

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

        std::string hdrs(reinterpret_cast<const char*>(body.data() + pos), hdr_end - pos);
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
            std::string_view line = (nl == std::string::npos)
                                        ? std::string_view(hdrs).substr(hp)
                                        : std::string_view(hdrs).substr(hp, nl - hp);
            if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
            auto colon = line.find(':');
            if (colon != std::string_view::npos) {
                auto k = to_lower_ascii(trim_ascii(line.substr(0, colon)));
                if (k == "content-disposition") {
                    disp = trim_ascii(line.substr(colon + 1));
                }
            }
            if (nl == std::string::npos) break;
            hp = nl + 1;
        }

        if (!disp.empty()) {
            MultipartField f;
            f.name = extract_param(disp, "name").value_or("");
            f.filename = extract_param(disp, "filename");
            f.data.assign(body.begin() + static_cast<ptrdiff_t>(data_start),
                          body.begin() + static_cast<ptrdiff_t>(data_end));
            fields.push_back(std::move(f));
        }

        pos = next_delim;
    }

    return fields;
}

// ============================================================
// Server
// ============================================================
Server::Server(std::string host, uint16_t port, size_t max_body_bytes, Handler handler)
    : host_(std::move(host)), max_body_bytes_(max_body_bytes), handler_(std::move(handler)), port_(port) {}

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
        size_t hdr_end = std::string::npos;

        while (hdr_end == std::string::npos) {
            uint8_t tmp[4096];
            ssize_t n = ::recv(fd, tmp, sizeof(tmp), 0);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) {
                close_fd();
                return;
            }
            buf.insert(buf.end(), tmp, tmp + n);
            hdr_end = find_bytes(buf, 0, "\r\n\r\n");
            if (buf.size() > 65536 && hdr_end == std::string::npos) {
                write_response(fd, Response::json(400, R"({"error":{"message":"Header too large","type":"server_error"},"detail":"Header too large"})"));
                close_fd();
                return;
            }
        }

        std::string head(reinterpret_cast<const char*>(buf.data()), hdr_end);
        auto eol = head.find("\r\n");
        if (eol == std::string::npos) {
            write_response(fd, Response::json(400, R"({"error":{"message":"Bad request","type":"server_error"},"detail":"Bad request"})"));
            close_fd();
            return;
        }

        Request req;
        std::string req_line = head.substr(0, eol);
        auto sp1 = req_line.find(' ');
        auto sp2 = (sp1 != std::string::npos) ? req_line.find(' ', sp1 + 1) : std::string::npos;
        if (sp1 == std::string::npos || sp2 == std::string::npos) {
            write_response(fd, Response::json(400, R"({"error":{"message":"Bad request line","type":"server_error"},"detail":"Bad request line"})"));
            close_fd();
            return;
        }
        req.method = req_line.substr(0, sp1);
        std::string target = req_line.substr(sp1 + 1, sp2 - sp1 - 1);
        auto qmark = target.find('?');
        if (qmark == std::string::npos) {
            req.path = target;
        } else {
            req.path = target.substr(0, qmark);
            req.query = target.substr(qmark + 1);
        }

        size_t pos = eol + 2;
        while (pos < head.size()) {
            auto next = head.find("\r\n", pos);
            std::string_view line = (next == std::string::npos)
                                        ? std::string_view(head).substr(pos)
                                        : std::string_view(head).substr(pos, next - pos);
            if (!line.empty()) {
                auto colon = line.find(':');
                if (colon != std::string_view::npos) {
                    auto k = to_lower_ascii(trim_ascii(line.substr(0, colon)));
                    auto v = trim_ascii(line.substr(colon + 1));
                    req.headers[k] = v;
                }
            }
            if (next == std::string::npos) break;
            pos = next + 2;
        }

        size_t body_off = hdr_end + 4;
        std::vector<uint8_t> rem(buf.begin() + static_cast<ptrdiff_t>(body_off), buf.end());

        // Check WebSocket Upgrade (RFC 6455)
        auto upgrade_hdr = req.header("upgrade");
        auto ws_key = req.header("sec-websocket-key");
        if (ws_handler_ && req.method == "GET" && upgrade_hdr && ws_key &&
            to_lower_ascii(*upgrade_hdr).contains("websocket")) {
            std::string selected_proto;
            if (ws_auth_) {
                if (auto rej = ws_auth_(req, selected_proto)) {
                    write_response(fd, *rej);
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

            // Clear blocking SO_RCVTIMEO (WsServerConn uses poll())
            struct timeval no_tv{};
            ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &no_tv, sizeof(no_tv));

            WsServerConn conn(fd, std::move(rem));
            ws_handler_(req, conn);
            close_fd();
            return;
        }

        // Handle Expect: 100-continue (used by curl -F for uploads > 1KB)
        if (auto exp = req.header("expect"); exp && to_lower_ascii(*exp).contains("100-continue")) {
            static const char k100[] = "HTTP/1.1 100 Continue\r\n\r\n";
            send_all_fd(fd, k100, sizeof(k100) - 1);
        }

        auto te = req.header("transfer-encoding");
        bool is_chunked = te && to_lower_ascii(*te).contains("chunked");

        if (is_chunked) {
            size_t rpos = 0;
            auto ensure_rem = [&](size_t need) -> bool {
                while (rem.size() - rpos < need) {
                    uint8_t tmp[16384];
                    ssize_t n = ::recv(fd, tmp, sizeof(tmp), 0);
                    if (n < 0 && errno == EINTR) continue;
                    if (n <= 0) return false;
                    rem.insert(rem.end(), tmp, tmp + n);
                }
                return true;
            };
            while (true) {
                size_t crlf = std::string::npos;
                while ((crlf = find_bytes(rem, rpos, "\r\n")) == std::string::npos) {
                    if (!ensure_rem(rem.size() - rpos + 1)) {
                        close_fd();
                        return;
                    }
                }
                std::string sz_str(reinterpret_cast<const char*>(rem.data() + rpos), crlf - rpos);
                size_t csz = static_cast<size_t>(std::strtoull(sz_str.c_str(), nullptr, 16));
                rpos = crlf + 2;
                if (csz == 0) break;
                if (req.body.size() + csz > max_body_bytes_) {
                    write_response(fd, Response::json(413, R"({"error":{"message":"Body too large","type":"server_error"},"detail":"Body too large"})"));
                    close_fd();
                    return;
                }
                if (!ensure_rem(csz + 2)) {
                    close_fd();
                    return;
                }
                req.body.insert(req.body.end(),
                                rem.begin() + static_cast<ptrdiff_t>(rpos),
                                rem.begin() + static_cast<ptrdiff_t>(rpos + csz));
                rpos += csz + 2;
            }
        } else if (auto cl = req.header("content-length")) {
            size_t content_len = static_cast<size_t>(std::strtoull(cl->c_str(), nullptr, 10));
            if (content_len > max_body_bytes_) {
                write_response(fd, Response::json(413, R"({"error":{"message":"Body too large","type":"server_error"},"detail":"Body too large"})"));
                close_fd();
                return;
            }
            req.body = std::move(rem);
            if (req.body.size() > content_len) {
                req.body.resize(content_len);
            }
            req.body.reserve(content_len);
            while (req.body.size() < content_len) {
                uint8_t tmp[32768];
                size_t want = std::min(sizeof(tmp), content_len - req.body.size());
                ssize_t n = ::recv(fd, tmp, want, 0);
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) {
                    close_fd();
                    return;
                }
                req.body.insert(req.body.end(), tmp, tmp + n);
            }
        }

        Response resp = handler_(req);
        write_response(fd, resp);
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

    while (true) {
        int cfd = ::accept(listen_fd_, nullptr, nullptr);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        std::thread([this, cfd]() { handle_client(cfd); }).detach();
    }
}

} // namespace vk::http
