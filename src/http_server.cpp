#include "http_server.hpp"
#include "util.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/time.h>
#include <thread>
#include <unistd.h>

namespace vk::http {

namespace {

const char* status_reason(int code) {
    switch (code) {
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

        // Find end of part headers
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

        // Parse Content-Disposition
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

Server::Server(std::string host, uint16_t port, size_t max_body_bytes, Handler handler)
    : host_(std::move(host)), max_body_bytes_(max_body_bytes), handler_(std::move(handler)), port_(port) {}

Server::~Server() {
    if (listen_fd_ >= 0) {
        ::close(listen_fd_);
        listen_fd_ = -1;
    }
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
        req.path = (qmark == std::string::npos) ? target : target.substr(0, qmark);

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

        // Handle Expect: 100-continue (used by curl -F for uploads > 1KB)
        if (auto exp = req.header("expect"); exp && to_lower_ascii(*exp).contains("100-continue")) {
            static const char k100[] = "HTTP/1.1 100 Continue\r\n\r\n";
            send_all_fd(fd, k100, sizeof(k100) - 1);
        }

        size_t body_off = hdr_end + 4;
        std::vector<uint8_t> rem(buf.begin() + static_cast<ptrdiff_t>(body_off), buf.end());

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
