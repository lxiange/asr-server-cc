#include "net.hpp"
#include "crypto.hpp"
#include "util.hpp"

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/error.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fcntl.h>
#include <memory>
#include <mutex>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

namespace vk::net {

namespace {

struct TlsContext {
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt cacert;
    bool ok = false;

    static TlsContext& instance() {
        static TlsContext ctx;
        static std::once_flag once;
        std::call_once(once, [&]() { ctx.init(); });
        return ctx;
    }

    void init() {
        auto t0 = std::chrono::steady_clock::now();
        psa_crypto_init();
        mbedtls_entropy_init(&entropy);
        mbedtls_ctr_drbg_init(&ctr_drbg);
        mbedtls_ssl_config_init(&conf);
        mbedtls_x509_crt_init(&cacert);

        static const char kPers[] = "voicekey-asr-cc";
        if (mbedtls_ctr_drbg_seed(&ctr_drbg, mbedtls_entropy_func, &entropy,
                                  reinterpret_cast<const unsigned char*>(kPers), sizeof(kPers) - 1) != 0) {
            return;
        }
        if (mbedtls_ssl_config_defaults(&conf,
                                        MBEDTLS_SSL_IS_CLIENT,
                                        MBEDTLS_SSL_TRANSPORT_STREAM,
                                        MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
            return;
        }

        // Load system CA bundle if available
        std::vector<std::string> ca_paths;
        if (const char* env = std::getenv("SSL_CERT_FILE"); env && env[0] != '\0') {
            ca_paths.emplace_back(env);
        }
        ca_paths.emplace_back("/etc/ssl/certs/ca-certificates.crt");
        ca_paths.emplace_back("/etc/ssl/cert.pem");
        ca_paths.emplace_back("/opt/homebrew/etc/openssl@3/cert.pem");
        ca_paths.emplace_back("/etc/pki/tls/certs/ca-bundle.crt");

        bool loaded_ca = false;
        for (const auto& p : ca_paths) {
            if (::access(p.c_str(), R_OK) == 0) {
                int r = mbedtls_x509_crt_parse_file(&cacert, p.c_str());
                if (r >= 0) {
                    loaded_ca = true;
                    break;
                }
            }
        }
        if (loaded_ca) {
            mbedtls_ssl_conf_ca_chain(&conf, &cacert, nullptr);
            mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
        } else {
            mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_NONE);
        }
        mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &ctr_drbg);
        // Surface TLS 1.3 NewSessionTicket so we can cache sessions for 0-extra-RTT resumption
        mbedtls_ssl_conf_tls13_enable_signal_new_session_tickets(
            &conf, MBEDTLS_SSL_TLS1_3_SIGNAL_NEW_SESSION_TICKETS_ENABLED);
        ok = true;
        trace("tls: context init (CA loaded=%d) took %.1fms", loaded_ca ? 1 : 0,
              std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count());
    }
};

struct MbedSslBox {
    mbedtls_ssl_context ssl;
    int fd = -1;

    explicit MbedSslBox(int sock_fd) : fd(sock_fd) {
        mbedtls_ssl_init(&ssl);
    }
    ~MbedSslBox() {
        mbedtls_ssl_free(&ssl);
    }
};

// Per-host TLS session cache: lets new connections resume (TLS 1.2 session ID/ticket saves
// one full round trip; TLS 1.3 PSK resumption skips certificate transfer + verification).
class SessionCache {
public:
    static SessionCache& instance() {
        static SessionCache c;
        return c;
    }

    void save(const std::string& host, const mbedtls_ssl_context* ssl) {
        auto s = std::make_unique<mbedtls_ssl_session>();
        mbedtls_ssl_session_init(s.get());
        if (mbedtls_ssl_get_session(ssl, s.get()) != 0) {
            mbedtls_ssl_session_free(s.get());
            return;
        }
        std::lock_guard<std::mutex> lk(mu_);
        auto& slot = map_[host];
        if (slot) mbedtls_ssl_session_free(slot.get());
        slot = std::move(s);
    }

    void load(const std::string& host, mbedtls_ssl_context* ssl) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = map_.find(host);
        if (it != map_.end() && it->second) {
            mbedtls_ssl_set_session(ssl, it->second.get());
        }
    }

private:
    std::mutex mu_;
    std::map<std::string, std::unique_ptr<mbedtls_ssl_session>> map_;
};

int bio_send(void* ctx, const unsigned char* buf, size_t len) {
    int fd = static_cast<MbedSslBox*>(ctx)->fd;
#ifdef MSG_NOSIGNAL
    ssize_t n = ::send(fd, buf, len, MSG_NOSIGNAL);
#else
    ssize_t n = ::send(fd, buf, len, 0);
#endif
    if (n >= 0) return static_cast<int>(n);
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    }
    return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
}

int bio_recv(void* ctx, unsigned char* buf, size_t len) {
    int fd = static_cast<MbedSslBox*>(ctx)->fd;
    ssize_t n = ::recv(fd, buf, len, 0);
    if (n > 0) return static_cast<int>(n);
    if (n == 0) return 0;
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
        return MBEDTLS_ERR_SSL_WANT_READ;
    }
    return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
}

std::string mbed_err_str(int code) {
    char buf[128];
    mbedtls_strerror(code, buf, sizeof(buf));
    return std::string(buf) + " (" + std::to_string(code) + ")";
}

int64_t steady_now_ms() {
    auto dur = std::chrono::steady_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(dur).count();
}

int remaining_ms(int64_t deadline_ms) {
    int64_t rem = deadline_ms - steady_now_ms();
    return rem > 0 ? static_cast<int>(rem) : 0;
}

void set_nonblocking(int fd, bool nb) {
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags < 0) return;
    if (nb) flags |= O_NONBLOCK;
    else flags &= ~O_NONBLOCK;
    ::fcntl(fd, F_SETFL, flags);
}

namespace {

struct FastestEntry {
    dns::ResolvedAddr addr;
    std::chrono::steady_clock::time_point expires;
};

struct FastestIpCache {
    std::mutex mu;
    std::map<std::string, FastestEntry> entries;

    static FastestIpCache& instance() {
        static FastestIpCache c;
        return c;
    }

    static std::string make_key(const std::string& host, uint16_t port) {
        return to_lower_ascii(host) + ":" + std::to_string(port);
    }

    std::optional<dns::ResolvedAddr> get(const std::string& host, uint16_t port) {
        std::lock_guard<std::mutex> lk(mu);
        auto it = entries.find(make_key(host, port));
        if (it != entries.end() && std::chrono::steady_clock::now() < it->second.expires) {
            return it->second.addr;
        }
        return std::nullopt;
    }

    void put(const std::string& host, uint16_t port, const dns::ResolvedAddr& addr) {
        std::lock_guard<std::mutex> lk(mu);
        entries[make_key(host, port)] = FastestEntry{
            addr,
            std::chrono::steady_clock::now() + std::chrono::seconds(600),
        };
    }

    void invalidate_host(const std::string& host) {
        std::string prefix = to_lower_ascii(host) + ":";
        std::lock_guard<std::mutex> lk(mu);
        for (auto it = entries.begin(); it != entries.end();) {
            if (it->first.starts_with(prefix)) it = entries.erase(it);
            else ++it;
        }
    }

    [[maybe_unused]] void clear() {
        std::lock_guard<std::mutex> lk(mu);
        entries.clear();
    }
};

std::string format_resolved_addr(const dns::ResolvedAddr& a) {
    char buf[INET6_ADDRSTRLEN]{};
    if (a.family == AF_INET) {
        if (::inet_ntop(AF_INET, a.addr, buf, sizeof(buf))) return buf;
    } else if (a.family == AF_INET6) {
        if (::inet_ntop(AF_INET6, a.addr, buf, sizeof(buf))) return buf;
    }
    return "?";
}

bool same_resolved_addr(const dns::ResolvedAddr& a, const dns::ResolvedAddr& b) {
    if (a.family != b.family) return false;
    size_t n = (a.family == AF_INET) ? 4 : 16;
    return std::memcmp(a.addr, b.addr, n) == 0;
}

bool fill_addr_sockaddr(const dns::ResolvedAddr& a, uint16_t port,
                        struct sockaddr_storage& ss, socklen_t& slen) {
    std::memset(&ss, 0, sizeof(ss));
    if (a.family == AF_INET) {
        auto* sin = reinterpret_cast<struct sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        std::memcpy(&sin->sin_addr, a.addr, 4);
        slen = sizeof(struct sockaddr_in);
        return true;
    }
    if (a.family == AF_INET6) {
        auto* sin6 = reinterpret_cast<struct sockaddr_in6*>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(port);
        std::memcpy(&sin6->sin6_addr, a.addr, 16);
        slen = sizeof(struct sockaddr_in6);
        return true;
    }
    return false;
}

// Pick up to `max_n` candidates covering distinct /24 IPv4 subnets first so every
// geographic POP / CDN edge returned by multi-DNS gets raced in parallel.
std::vector<dns::ResolvedAddr> select_race_candidates(const std::vector<dns::ResolvedAddr>& addrs,
                                                      size_t max_n = 6) {
    std::vector<dns::ResolvedAddr> chosen;
    chosen.reserve(std::min(addrs.size(), max_n));
    std::vector<bool> used(addrs.size(), false);

    // Pass 1: one IPv4 per distinct /24 subnet
    std::vector<uint32_t> seen_v4_24;
    for (size_t i = 0; i < addrs.size() && chosen.size() < max_n; ++i) {
        if (addrs[i].family != AF_INET) continue;
        uint32_t net24 = (static_cast<uint32_t>(addrs[i].addr[0]) << 16) |
                         (static_cast<uint32_t>(addrs[i].addr[1]) << 8) |
                         static_cast<uint32_t>(addrs[i].addr[2]);
        if (std::find(seen_v4_24.begin(), seen_v4_24.end(), net24) == seen_v4_24.end()) {
            seen_v4_24.push_back(net24);
            chosen.push_back(addrs[i]);
            used[i] = true;
        }
    }
    // Pass 2: one IPv6 per distinct /48 prefix (at most 2)
    size_t v6_added = 0;
    for (size_t i = 0; i < addrs.size() && chosen.size() < max_n && v6_added < 2; ++i) {
        if (addrs[i].family != AF_INET6) continue;
        bool dup48 = false;
        for (const auto& c : chosen) {
            if (c.family == AF_INET6 && std::memcmp(c.addr, addrs[i].addr, 6) == 0) {
                dup48 = true;
                break;
            }
        }
        if (!dup48) {
            chosen.push_back(addrs[i]);
            used[i] = true;
            ++v6_added;
        }
    }
    // Pass 3: fill remaining slots with extra IPv4s (backup within same subnet)
    for (size_t i = 0; i < addrs.size() && chosen.size() < max_n; ++i) {
        if (!used[i] && addrs[i].family == AF_INET) {
            chosen.push_back(addrs[i]);
            used[i] = true;
        }
    }
    // Pass 4: any remaining IPv6s
    for (size_t i = 0; i < addrs.size() && chosen.size() < max_n; ++i) {
        if (!used[i]) {
            chosen.push_back(addrs[i]);
            used[i] = true;
        }
    }
    return chosen;
}

// Race non-blocking TCP connects across `candidates` using a single poll() loop.
// Returns the first connected socket fd (lowest RTT) and closes all other sockets.
int tcp_race_connect(const std::vector<dns::ResolvedAddr>& candidates,
                     uint16_t port,
                     int timeout_ms,
                     dns::ResolvedAddr* out_winner,
                     int* out_rtt_ms,
                     int* out_last_err) {
    struct Attempt {
        int fd = -1;
        dns::ResolvedAddr addr;
        std::chrono::steady_clock::time_point started;
        bool active = false;
    };

    std::vector<Attempt> attempts;
    attempts.reserve(candidates.size());
    int last_err = ETIMEDOUT;
    int64_t deadline = steady_now_ms() + std::max(timeout_ms, 1);

    auto close_all = [&](int keep_fd) {
        for (auto& at : attempts) {
            if (at.fd >= 0 && at.fd != keep_fd) {
                ::close(at.fd);
                at.fd = -1;
            }
        }
    };

    for (const auto& a : candidates) {
        struct sockaddr_storage ss{};
        socklen_t slen = 0;
        if (!fill_addr_sockaddr(a, port, ss, slen)) continue;
        int fd = ::socket(a.family, SOCK_STREAM, 0);
        if (fd < 0) {
            last_err = errno;
            continue;
        }
        int one = 1;
        ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifdef SO_NOSIGPIPE
        ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
        set_nonblocking(fd, true);
        auto t0 = std::chrono::steady_clock::now();
        int c = ::connect(fd, reinterpret_cast<struct sockaddr*>(&ss), slen);
        if (c == 0) {
            if (out_winner) *out_winner = a;
            if (out_rtt_ms) *out_rtt_ms = 1;
            close_all(fd);
            return fd;
        }
        if (errno == EINPROGRESS) {
            attempts.push_back(Attempt{fd, a, t0, true});
        } else {
            last_err = errno;
            ::close(fd);
        }
    }

    while (true) {
        std::vector<struct pollfd> pfds;
        std::vector<size_t> map_idx;
        pfds.reserve(attempts.size());
        map_idx.reserve(attempts.size());
        for (size_t i = 0; i < attempts.size(); ++i) {
            if (attempts[i].active && attempts[i].fd >= 0) {
                pfds.push_back({attempts[i].fd, POLLOUT, 0});
                map_idx.push_back(i);
            }
        }
        if (pfds.empty()) break;

        int rem = remaining_ms(deadline);
        if (rem <= 0) {
            last_err = ETIMEDOUT;
            break;
        }
        int pr = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), rem);
        if (pr < 0) {
            if (errno == EINTR) continue;
            last_err = errno;
            break;
        }
        if (pr == 0) {
            last_err = ETIMEDOUT;
            break;
        }

        for (size_t k = 0; k < pfds.size(); ++k) {
            if (pfds[k].revents == 0) continue;
            auto& at = attempts[map_idx[k]];
            int so_err = 0;
            socklen_t errlen = sizeof(so_err);
            ::getsockopt(at.fd, SOL_SOCKET, SO_ERROR, &so_err, &errlen);
            if (so_err == 0) {
                auto dt = std::chrono::duration_cast<std::chrono::milliseconds>(
                              std::chrono::steady_clock::now() - at.started)
                              .count();
                int win_fd = at.fd;
                if (out_winner) *out_winner = at.addr;
                if (out_rtt_ms) *out_rtt_ms = static_cast<int>(dt < 1 ? 1 : dt);
                close_all(win_fd);
                return win_fd;
            }
            last_err = so_err;
            ::close(at.fd);
            at.fd = -1;
            at.active = false;
        }
    }

    close_all(-1);
    if (out_last_err) *out_last_err = last_err;
    return -1;
}

} // namespace

int tcp_connect_timeout(const std::string& host, uint16_t port, int timeout_ms) {
    int64_t deadline = steady_now_ms() + timeout_ms;

    // Fast path: reuse the previously elected lowest-RTT IP for (host, port).
    if (auto cached = FastestIpCache::instance().get(host, port)) {
        auto t_conn = std::chrono::steady_clock::now();
        int rtt_ms = 0;
        int last_err = 0;
        int fd = tcp_race_connect({*cached}, port, std::min(remaining_ms(deadline), 2500),
                                  nullptr, &rtt_ms, &last_err);
        if (fd >= 0) {
            trace("net: tcp connect %s:%u -> %s (cached fastest) took %.1fms",
                  host.c_str(), port, format_resolved_addr(*cached).c_str(),
                  std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t_conn).count());
            return fd;
        }
        trace("net: cached fastest IP %s for %s failed, re-racing",
              format_resolved_addr(*cached).c_str(), host.c_str());
        dns::invalidate_host(host);
    }

    auto t_dns = std::chrono::steady_clock::now();
    auto addrs = dns::resolve(host, std::min(remaining_ms(deadline), 5000));
    trace("net: dns %s (%zu addr) took %.1fms", host.c_str(), addrs.size(),
          std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t_dns).count());
    if (addrs.empty()) {
        throw std::runtime_error("DNS 解析失败: " + host);
    }

    auto candidates = select_race_candidates(addrs, 6);
    auto t_conn = std::chrono::steady_clock::now();
    dns::ResolvedAddr winner{};
    int rtt_ms = 0;
    int last_err = ETIMEDOUT;
    int connected_fd = tcp_race_connect(candidates, port, remaining_ms(deadline),
                                        &winner, &rtt_ms, &last_err);

    // Fallback: if all first-wave candidates failed and there are more IPs, try the rest.
    if (connected_fd < 0 && addrs.size() > candidates.size() && remaining_ms(deadline) > 0) {
        std::vector<dns::ResolvedAddr> rest;
        for (const auto& a : addrs) {
            bool already = false;
            for (const auto& c : candidates) {
                if (same_resolved_addr(a, c)) { already = true; break; }
            }
            if (!already) rest.push_back(a);
        }
        if (!rest.empty()) {
            connected_fd = tcp_race_connect(rest, port, remaining_ms(deadline),
                                            &winner, &rtt_ms, &last_err);
        }
    }

    if (connected_fd < 0) {
        if (last_err == ETIMEDOUT) {
            throw std::runtime_error("连接服务器超时");
        }
        throw std::runtime_error("连接服务器失败：" + std::string(std::strerror(last_err)));
    }

    FastestIpCache::instance().put(host, port, winner);
    trace("net: tcp race %s:%u (%zu candidates) won by %s in %.1fms",
          host.c_str(), port, candidates.size(), format_resolved_addr(winner).c_str(),
          std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t_conn).count());
    return connected_fd;
}

} // namespace

int tcp_ping_ms(const std::string& host, uint16_t port, int timeout_ms) {
    try {
        if (timeout_ms <= 0) timeout_ms = 3000;
        int64_t deadline = steady_now_ms() + timeout_ms;
        auto addrs = dns::resolve(host, timeout_ms);
        if (addrs.empty()) return -1;

        auto candidates = select_race_candidates(addrs, 6);
        dns::ResolvedAddr winner{};
        int rtt_ms = -1;
        int last_err = 0;
        int fd = tcp_race_connect(candidates, port, remaining_ms(deadline),
                                  &winner, &rtt_ms, &last_err);
        if (fd >= 0) {
            ::close(fd);
            if (!FastestIpCache::instance().get(host, port).has_value()) {
                FastestIpCache::instance().put(host, port, winner);
            }
            trace("net: tcp ping %s:%u won by %s (%dms)",
                  host.c_str(), port, format_resolved_addr(winner).c_str(), rtt_ms);
            return rtt_ms;
        }
        return -1;
    } catch (...) {
        return -1;
    }
}

bool has_fastest_ip(const std::string& host, uint16_t port) {
    return FastestIpCache::instance().get(host, port).has_value();
}

namespace {

std::string build_http_request(const std::string& method,
                               const ParsedUrl& u,
                               const Headers& extra,
                               std::optional<size_t> content_length,
                               bool chunked,
                               bool keep_alive = false) {
    std::string req;
    req.reserve(512);
    req += method + " " + u.target + " HTTP/1.1\r\n";
    bool has_host = false;
    bool has_conn = false;
    for (const auto& [k, v] : extra) {
        auto lk = to_lower_ascii(k);
        if (lk == "host") has_host = true;
        if (lk == "connection") has_conn = true;
    }
    if (!has_host) {
        bool default_port = (u.tls && u.port == 443) || (!u.tls && u.port == 80);
        req += "Host: " + u.host;
        if (!default_port) req += ":" + std::to_string(u.port);
        req += "\r\n";
    }
    for (const auto& [k, v] : extra) {
        req += k + ": " + v + "\r\n";
    }
    if (chunked) {
        req += "Transfer-Encoding: chunked\r\n";
    } else if (content_length.has_value()) {
        req += "Content-Length: " + std::to_string(*content_length) + "\r\n";
    }
    if (!has_conn) {
        req += keep_alive ? "Connection: keep-alive\r\n" : "Connection: close\r\n";
    }
    req += "\r\n";
    return req;
}

} // namespace

// ============================================================
// Pure-C++ RFC 1035 DNS Stub Resolver
// ============================================================
namespace dns {

namespace {

constexpr uint16_t kTypeA = 1;
constexpr uint16_t kTypeCname = 5;
constexpr uint16_t kTypeAaaa = 28;
constexpr uint16_t kClassIn = 1;

inline uint16_t rd_be16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

inline uint32_t rd_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

std::optional<ResolvedAddr> parse_ip_literal(std::string_view s) {
    std::string str(s);
    if (auto pct = str.find('%'); pct != std::string::npos) {
        str.resize(pct);
    }
    ResolvedAddr a;
    if (::inet_pton(AF_INET, str.c_str(), a.addr) == 1) {
        a.family = AF_INET;
        return a;
    }
    if (::inet_pton(AF_INET6, str.c_str(), a.addr) == 1) {
        a.family = AF_INET6;
        return a;
    }
    return std::nullopt;
}

bool decode_name(const uint8_t* pkt, size_t len, size_t& off, std::string* out) {
    size_t cur = off;
    size_t end_off = 0;
    bool jumped = false;
    int jumps = 0;
    if (out) out->clear();

    while (true) {
        if (cur >= len) return false;
        uint8_t lab = pkt[cur];
        if (lab == 0) {
            if (!jumped) end_off = cur + 1;
            break;
        }
        if ((lab & 0xC0) == 0xC0) {
            if (cur + 1 >= len) return false;
            if (!jumped) {
                end_off = cur + 2;
                jumped = true;
            }
            size_t ptr = (static_cast<size_t>(lab & 0x3F) << 8) | pkt[cur + 1];
            if (ptr >= len || ++jumps > 16) return false;
            cur = ptr;
            continue;
        }
        if ((lab & 0xC0) != 0) return false;
        cur += 1;
        if (cur + lab > len) return false;
        if (out) {
            if (!out->empty()) out->push_back('.');
            out->append(reinterpret_cast<const char*>(pkt + cur), lab);
            if (out->size() > 255) return false;
        }
        cur += lab;
    }
    off = end_off;
    return true;
}

bool fill_sockaddr(const ResolvedAddr& a, uint16_t port, struct sockaddr_storage& ss, socklen_t& slen) {
    std::memset(&ss, 0, sizeof(ss));
    if (a.family == AF_INET) {
        auto* sin = reinterpret_cast<struct sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_port = htons(port);
        std::memcpy(&sin->sin_addr, a.addr, 4);
        slen = sizeof(struct sockaddr_in);
        return true;
    }
    if (a.family == AF_INET6) {
        auto* sin6 = reinterpret_cast<struct sockaddr_in6*>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(port);
        std::memcpy(&sin6->sin6_addr, a.addr, 16);
        slen = sizeof(struct sockaddr_in6);
        return true;
    }
    return false;
}

std::optional<DnsAnswer> query_udp(const ResolvedAddr& ns, const std::vector<uint8_t>& query,
                                   uint16_t txid, int timeout_ms) {
    struct sockaddr_storage ss{};
    socklen_t slen = 0;
    if (!fill_sockaddr(ns, 53, ss, slen)) return std::nullopt;

    int fd = ::socket(ns.family, SOCK_DGRAM, 0);
    if (fd < 0) return std::nullopt;
    set_nonblocking(fd, true);
    if (::connect(fd, reinterpret_cast<struct sockaddr*>(&ss), slen) != 0) {
        ::close(fd);
        return std::nullopt;
    }
    ssize_t sent = ::send(fd, query.data(), query.size(), 0);
    if (sent != static_cast<ssize_t>(query.size())) {
        ::close(fd);
        return std::nullopt;
    }

    int64_t deadline = steady_now_ms() + timeout_ms;
    while (true) {
        int rem = remaining_ms(deadline);
        if (rem <= 0) break;
        struct pollfd pfd{fd, POLLIN, 0};
        int pr = ::poll(&pfd, 1, rem);
        if (pr < 0 && errno == EINTR) continue;
        if (pr <= 0) break;
        uint8_t buf[4096];
        ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        if (auto ans = parse_response(buf, static_cast<size_t>(n), txid)) {
            ::close(fd);
            return ans;
        }
    }
    ::close(fd);
    return std::nullopt;
}

std::optional<DnsAnswer> query_tcp(const ResolvedAddr& ns, const std::vector<uint8_t>& query,
                                   uint16_t txid, int timeout_ms) {
    struct sockaddr_storage ss{};
    socklen_t slen = 0;
    if (!fill_sockaddr(ns, 53, ss, slen)) return std::nullopt;

    int fd = ::socket(ns.family, SOCK_STREAM, 0);
    if (fd < 0) return std::nullopt;
    set_nonblocking(fd, true);
#ifdef SO_NOSIGPIPE
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    int64_t deadline = steady_now_ms() + timeout_ms;
    int c = ::connect(fd, reinterpret_cast<struct sockaddr*>(&ss), slen);
    if (c != 0) {
        if (errno != EINPROGRESS) {
            ::close(fd);
            return std::nullopt;
        }
        struct pollfd pfd{fd, POLLOUT, 0};
        int rem = remaining_ms(deadline);
        if (rem <= 0 || ::poll(&pfd, 1, rem) <= 0) {
            ::close(fd);
            return std::nullopt;
        }
        int so_err = 0;
        socklen_t el = sizeof(so_err);
        ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &el);
        if (so_err != 0) {
            ::close(fd);
            return std::nullopt;
        }
    }

    std::vector<uint8_t> framed;
    framed.reserve(2 + query.size());
    framed.push_back(static_cast<uint8_t>((query.size() >> 8) & 0xFF));
    framed.push_back(static_cast<uint8_t>(query.size() & 0xFF));
    framed.insert(framed.end(), query.begin(), query.end());

    size_t sent = 0;
    while (sent < framed.size()) {
#ifdef MSG_NOSIGNAL
        ssize_t n = ::send(fd, framed.data() + sent, framed.size() - sent, MSG_NOSIGNAL);
#else
        ssize_t n = ::send(fd, framed.data() + sent, framed.size() - sent, 0);
#endif
        if (n > 0) {
            sent += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            int rem = remaining_ms(deadline);
            struct pollfd pfd{fd, POLLOUT, 0};
            if (rem <= 0 || ::poll(&pfd, 1, rem) <= 0) {
                ::close(fd);
                return std::nullopt;
            }
            continue;
        }
        ::close(fd);
        return std::nullopt;
    }

    auto read_all = [&](uint8_t* dst, size_t need) -> bool {
        size_t got = 0;
        while (got < need) {
            ssize_t n = ::recv(fd, dst + got, need - got, 0);
            if (n > 0) {
                got += static_cast<size_t>(n);
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                int rem = remaining_ms(deadline);
                struct pollfd pfd{fd, POLLIN, 0};
                if (rem <= 0 || ::poll(&pfd, 1, rem) <= 0) return false;
                continue;
            }
            return false;
        }
        return true;
    };

    uint8_t len_hdr[2];
    if (!read_all(len_hdr, 2)) {
        ::close(fd);
        return std::nullopt;
    }
    uint16_t resp_len = rd_be16(len_hdr);
    if (resp_len < 12) {
        ::close(fd);
        return std::nullopt;
    }
    std::vector<uint8_t> resp(resp_len);
    bool ok = read_all(resp.data(), resp_len);
    ::close(fd);
    if (!ok) return std::nullopt;
    return parse_response(resp.data(), resp.size(), txid);
}

std::vector<ResolvedAddr> load_nameservers() {
    struct CachedResolv {
        std::mutex mu;
        std::chrono::steady_clock::time_point last_check{};
        time_t mtime = 0;
        off_t size = -1;
        std::vector<ResolvedAddr> servers;
    };
    static CachedResolv cache;

    auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lk(cache.mu);
    if (!cache.servers.empty() && now - cache.last_check < std::chrono::seconds(5)) {
        return cache.servers;
    }
    cache.last_check = now;

    struct stat st{};
    bool has_file = (::stat("/etc/resolv.conf", &st) == 0);
    if (!cache.servers.empty() && has_file && st.st_mtime == cache.mtime && st.st_size == cache.size) {
        return cache.servers;
    }

    std::vector<ResolvedAddr> servers;
    if (has_file) {
        cache.mtime = st.st_mtime;
        cache.size = st.st_size;
        if (auto bytes = read_file_bytes("/etc/resolv.conf")) {
            std::string_view sv(reinterpret_cast<const char*>(bytes->data()), bytes->size());
            servers = parse_resolv_conf(sv);
        }
    } else {
        cache.mtime = 0;
        cache.size = -1;
    }
    for (const char* fb : {"1.1.1.1", "8.8.8.8"}) {
        if (auto a = parse_ip_literal(fb)) {
            bool dup = false;
            for (const auto& s : servers) {
                if (s.family == a->family && std::memcmp(s.addr, a->addr, 4) == 0) {
                    dup = true;
                    break;
                }
            }
            if (!dup) servers.push_back(*a);
        }
    }
    cache.servers = std::move(servers);
    return cache.servers;
}

std::vector<ResolvedAddr> lookup_hosts_cached(const std::string& lower_host) {
    struct CachedHosts {
        std::mutex mu;
        std::chrono::steady_clock::time_point last_check{};
        time_t mtime = 0;
        off_t size = -1;
        bool loaded = false;
        std::map<std::string, std::vector<ResolvedAddr>> table;
    };
    static CachedHosts cache;

    auto now = std::chrono::steady_clock::now();
    std::lock_guard<std::mutex> lk(cache.mu);
    if (!cache.loaded || now - cache.last_check >= std::chrono::seconds(5)) {
        cache.last_check = now;
        struct stat st{};
        bool has_file = (::stat("/etc/hosts", &st) == 0);
        if (!cache.loaded || !has_file || st.st_mtime != cache.mtime || st.st_size != cache.size) {
            cache.table.clear();
            cache.loaded = true;
            if (has_file) {
                cache.mtime = st.st_mtime;
                cache.size = st.st_size;
                if (auto bytes = read_file_bytes("/etc/hosts")) {
                    std::string_view content(reinterpret_cast<const char*>(bytes->data()), bytes->size());
                    size_t pos = 0;
                    while (pos < content.size()) {
                        auto nl = content.find('\n', pos);
                        auto line = (nl == std::string_view::npos) ? content.substr(pos) : content.substr(pos, nl - pos);
                        pos = (nl == std::string_view::npos) ? content.size() : nl + 1;
                        if (auto hash = line.find('#'); hash != std::string_view::npos) {
                            line = line.substr(0, hash);
                        }
                        std::vector<std::string_view> toks;
                        size_t i = 0;
                        while (i < line.size()) {
                            while (i < line.size() && (line[i] == ' ' || line[i] == '\t' || line[i] == '\r')) ++i;
                            size_t start = i;
                            while (i < line.size() && line[i] != ' ' && line[i] != '\t' && line[i] != '\r') ++i;
                            if (i > start) toks.push_back(line.substr(start, i - start));
                        }
                        if (toks.size() < 2) continue;
                        auto ip = parse_ip_literal(toks[0]);
                        if (!ip) continue;
                        for (size_t k = 1; k < toks.size(); ++k) {
                            cache.table[to_lower_ascii(toks[k])].push_back(*ip);
                        }
                    }
                }
            } else {
                cache.mtime = 0;
                cache.size = -1;
            }
        }
    }
    auto it = cache.table.find(lower_host);
    if (it != cache.table.end()) return it->second;
    return {};
}

struct CacheEntry {
    std::vector<ResolvedAddr> addrs;
    std::chrono::steady_clock::time_point expires;
};

struct DnsCache {
    std::mutex mu;
    std::map<std::string, CacheEntry> entries;

    static DnsCache& instance() {
        static DnsCache c;
        return c;
    }
};

} // namespace

std::vector<uint8_t> build_query(uint16_t txid, std::string_view host, uint16_t qtype) {
    while (!host.empty() && host.back() == '.') host.remove_suffix(1);
    if (host.empty() || host.size() > 253) return {};

    std::vector<uint8_t> out;
    out.reserve(12 + host.size() + 6);
    out.push_back(static_cast<uint8_t>(txid >> 8));
    out.push_back(static_cast<uint8_t>(txid & 0xFF));
    out.push_back(0x01);
    out.push_back(0x00);
    out.push_back(0x00); out.push_back(0x01);
    out.push_back(0x00); out.push_back(0x00);
    out.push_back(0x00); out.push_back(0x00);
    out.push_back(0x00); out.push_back(0x00);

    size_t pos = 0;
    while (pos < host.size()) {
        auto dot = host.find('.', pos);
        size_t end = (dot == std::string_view::npos) ? host.size() : dot;
        size_t lab_len = end - pos;
        if (lab_len == 0 || lab_len > 63) return {};
        out.push_back(static_cast<uint8_t>(lab_len));
        out.insert(out.end(), host.data() + pos, host.data() + end);
        if (dot == std::string_view::npos) break;
        pos = dot + 1;
    }
    out.push_back(0x00);
    out.push_back(static_cast<uint8_t>(qtype >> 8));
    out.push_back(static_cast<uint8_t>(qtype & 0xFF));
    out.push_back(static_cast<uint8_t>(kClassIn >> 8));
    out.push_back(static_cast<uint8_t>(kClassIn & 0xFF));
    return out;
}

std::optional<DnsAnswer> parse_response(const uint8_t* pkt, size_t len, uint16_t expected_txid) {
    if (len < 12) return std::nullopt;
    if (rd_be16(pkt) != expected_txid) return std::nullopt;
    uint16_t flags = rd_be16(pkt + 2);
    if ((flags & 0x8000) == 0) return std::nullopt;

    DnsAnswer ans;
    ans.truncated = (flags & 0x0200) != 0;
    ans.rcode = static_cast<uint8_t>(flags & 0x000F);
    ans.min_ttl = 300;
    if (ans.rcode != 0) return ans;

    uint16_t qdcount = rd_be16(pkt + 4);
    uint16_t ancount = rd_be16(pkt + 6);
    size_t off = 12;

    for (uint16_t i = 0; i < qdcount; ++i) {
        if (!decode_name(pkt, len, off, nullptr)) return std::nullopt;
        if (off + 4 > len) return std::nullopt;
        off += 4;
    }

    bool have_ttl = false;
    for (uint16_t i = 0; i < ancount; ++i) {
        if (!decode_name(pkt, len, off, nullptr)) return std::nullopt;
        if (off + 10 > len) return std::nullopt;
        uint16_t rtype = rd_be16(pkt + off);
        uint16_t rclass = rd_be16(pkt + off + 2);
        uint32_t ttl = rd_be32(pkt + off + 4);
        uint16_t rdlen = rd_be16(pkt + off + 8);
        off += 10;
        if (off + rdlen > len) return std::nullopt;

        if (rclass == kClassIn && rtype == kTypeA && rdlen == 4) {
            ResolvedAddr a;
            a.family = AF_INET;
            std::memcpy(a.addr, pkt + off, 4);
            ans.addrs.push_back(a);
            ans.min_ttl = have_ttl ? std::min(ans.min_ttl, ttl) : ttl;
            have_ttl = true;
        } else if (rclass == kClassIn && rtype == kTypeAaaa && rdlen == 16) {
            ResolvedAddr a;
            a.family = AF_INET6;
            std::memcpy(a.addr, pkt + off, 16);
            ans.addrs.push_back(a);
            ans.min_ttl = have_ttl ? std::min(ans.min_ttl, ttl) : ttl;
            have_ttl = true;
        } else if (rclass == kClassIn && rtype == kTypeCname) {
            size_t cname_off = off;
            std::string target;
            if (decode_name(pkt, len, cname_off, &target) && !target.empty()) {
                ans.cname = std::move(target);
            }
        }
        off += rdlen;
    }
    return ans;
}

std::vector<ResolvedAddr> parse_hosts(std::string_view content, std::string_view host) {
    std::string target = to_lower_ascii(host);
    std::vector<ResolvedAddr> out;
    size_t pos = 0;
    while (pos < content.size()) {
        auto nl = content.find('\n', pos);
        auto line = (nl == std::string_view::npos) ? content.substr(pos) : content.substr(pos, nl - pos);
        pos = (nl == std::string_view::npos) ? content.size() : nl + 1;

        if (auto hash = line.find('#'); hash != std::string_view::npos) {
            line = line.substr(0, hash);
        }
        std::vector<std::string_view> toks;
        size_t i = 0;
        while (i < line.size()) {
            while (i < line.size() && (line[i] == ' ' || line[i] == '\t' || line[i] == '\r')) ++i;
            size_t start = i;
            while (i < line.size() && line[i] != ' ' && line[i] != '\t' && line[i] != '\r') ++i;
            if (i > start) toks.push_back(line.substr(start, i - start));
        }
        if (toks.size() < 2) continue;
        auto ip = parse_ip_literal(toks[0]);
        if (!ip) continue;
        for (size_t k = 1; k < toks.size(); ++k) {
            if (to_lower_ascii(toks[k]) == target) {
                out.push_back(*ip);
                break;
            }
        }
    }
    return out;
}

std::vector<ResolvedAddr> parse_resolv_conf(std::string_view content) {
    std::vector<ResolvedAddr> out;
    size_t pos = 0;
    while (pos < content.size()) {
        auto nl = content.find('\n', pos);
        auto line = (nl == std::string_view::npos) ? content.substr(pos) : content.substr(pos, nl - pos);
        pos = (nl == std::string_view::npos) ? content.size() : nl + 1;

        if (auto hash = line.find('#'); hash != std::string_view::npos) line = line.substr(0, hash);
        if (auto semi = line.find(';'); semi != std::string_view::npos) line = line.substr(0, semi);

        size_t i = 0;
        auto next_tok = [&]() -> std::string_view {
            while (i < line.size() && (line[i] == ' ' || line[i] == '\t' || line[i] == '\r')) ++i;
            size_t start = i;
            while (i < line.size() && line[i] != ' ' && line[i] != '\t' && line[i] != '\r') ++i;
            return line.substr(start, i - start);
        };
        auto kw = next_tok();
        if (kw != "nameserver") continue;
        auto val = next_tok();
        if (auto ip = parse_ip_literal(val)) {
            out.push_back(*ip);
        }
    }
    return out;
}

bool is_non_public_ip(const ResolvedAddr& a) {
    if (a.family == AF_INET) {
        uint8_t b0 = a.addr[0], b1 = a.addr[1];
        if (b0 == 0 || b0 == 10 || b0 == 127) return true;
        if (b0 == 100 && (b1 >= 64 && b1 <= 127)) return true; // CGNAT / Tailscale
        if (b0 == 169 && b1 == 254) return true;               // link-local
        if (b0 == 172 && (b1 >= 16 && b1 <= 31)) return true;  // RFC1918
        if (b0 == 192 && b1 == 168) return true;               // RFC1918
        if (b0 == 198 && (b1 == 18 || b1 == 19)) return true;  // Surge/Clash fake-IP
        return false;
    }
    if (a.family == AF_INET6) {
        bool loopback = true;
        for (int i = 0; i < 15; ++i) if (a.addr[i] != 0) loopback = false;
        if (loopback && a.addr[15] == 1) return true;
        if ((a.addr[0] & 0xFE) == 0xFC) return true; // fc00::/7 ULA
        if (a.addr[0] == 0xFE && (a.addr[1] & 0xC0) == 0x80) return true; // fe80::/10
        return false;
    }
    return false;
}

std::vector<ResolvedAddr> resolve_via_single_ns(const ResolvedAddr& ns,
                                                const std::string& key,
                                                uint16_t qtype,
                                                int64_t deadline_ms,
                                                uint32_t& out_ttl) {
    std::string cur = key;
    for (int hop = 0; hop < 4; ++hop) {
        int rem = remaining_ms(deadline_ms);
        if (rem <= 0) return {};
        uint16_t txid = static_cast<uint16_t>(random_u64() & 0xFFFF);
        auto q = build_query(txid, cur, qtype);
        if (q.empty()) return {};
        int try_ms = std::min(rem, 1200);
        auto ans = query_udp(ns, q, txid, try_ms);
        if (ans && ans->truncated) {
            int tcp_rem = remaining_ms(deadline_ms);
            if (tcp_rem > 0) {
                if (auto tcp_ans = query_tcp(ns, q, txid, std::min(tcp_rem, 1500))) {
                    ans = std::move(tcp_ans);
                }
            }
        }
        if (!ans || ans->rcode != 0) return {};
        if (!ans->addrs.empty()) {
            out_ttl = ans->min_ttl;
            return ans->addrs;
        }
        if (!ans->cname.empty() && to_lower_ascii(ans->cname) != cur) {
            cur = to_lower_ascii(ans->cname);
            continue;
        }
        return {};
    }
    return {};
}

std::vector<ResolvedAddr> resolve_system_getaddrinfo(const std::string& host) {
    std::vector<ResolvedAddr> out;
    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    if (::getaddrinfo(host.c_str(), nullptr, &hints, &res) == 0 && res) {
        for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
            if (p->ai_family == AF_INET) {
                auto* sin = reinterpret_cast<struct sockaddr_in*>(p->ai_addr);
                ResolvedAddr a;
                a.family = AF_INET;
                std::memcpy(a.addr, &sin->sin_addr, 4);
                out.push_back(a);
            } else if (p->ai_family == AF_INET6) {
                auto* sin6 = reinterpret_cast<struct sockaddr_in6*>(p->ai_addr);
                ResolvedAddr a;
                a.family = AF_INET6;
                std::memcpy(a.addr, &sin6->sin6_addr, 16);
                out.push_back(a);
            }
        }
        ::freeaddrinfo(res);
    }
    return out;
}

void append_unique_addrs(std::vector<ResolvedAddr>& dst, const std::vector<ResolvedAddr>& src) {
    for (const auto& a : src) {
        bool dup = false;
        for (const auto& e : dst) {
            if (same_resolved_addr(a, e)) { dup = true; break; }
        }
        if (!dup) dst.push_back(a);
    }
}

std::string format_addr(const ResolvedAddr& addr) {
    return format_resolved_addr(addr);
}

std::optional<ResolvedAddr> parse_ip(std::string_view s) {
    return parse_ip_literal(s);
}

void clear_cache() {
    {
        auto& cache = DnsCache::instance();
        std::lock_guard<std::mutex> lk(cache.mu);
        cache.entries.clear();
    }
    FastestIpCache::instance().clear();
}

void invalidate_host(const std::string& host) {
    std::string key = to_lower_ascii(host);
    {
        auto& cache = DnsCache::instance();
        std::lock_guard<std::mutex> lk(cache.mu);
        cache.entries.erase(key);
    }
    FastestIpCache::instance().invalidate_host(key);
}

std::vector<ResolvedAddr> resolve(const std::string& host, int timeout_ms) {
    if (auto ip = parse_ip_literal(host)) {
        return {*ip};
    }

    std::string key = to_lower_ascii(host);

    if (auto found = lookup_hosts_cached(key); !found.empty()) {
        return found;
    }
    if (key == "localhost") {
        ResolvedAddr v4;
        v4.family = AF_INET;
        v4.addr[0] = 127; v4.addr[1] = 0; v4.addr[2] = 0; v4.addr[3] = 1;
        return {v4};
    }

    auto& cache = DnsCache::instance();
    {
        std::lock_guard<std::mutex> lk(cache.mu);
        auto it = cache.entries.find(key);
        if (it != cache.entries.end() && std::chrono::steady_clock::now() < it->second.expires) {
            return it->second.addrs;
        }
    }

    int64_t deadline = steady_now_ms() + std::max(timeout_ms, 500);

    // Build a diverse set of DNS servers so users on non-ECS resolvers (like 1.1.1.1)
    // still receive geo-optimal CDN edge IPs alongside their system resolver's results.
    std::vector<ResolvedAddr> dns_servers;
    auto add_ns = [&](const ResolvedAddr& ns) {
        for (const auto& e : dns_servers) {
            if (same_resolved_addr(e, ns)) return;
        }
        dns_servers.push_back(ns);
    };
    // ECS-capable public resolvers (Google + Alibaba)
    if (auto g = parse_ip_literal("8.8.8.8")) add_ns(*g);
    if (auto ali = parse_ip_literal("223.5.5.5")) add_ns(*ali);
    // Include first nameserver from /etc/resolv.conf (important on static Linux / local ISP DNS)
    auto conf_ns = load_nameservers();
    if (!conf_ns.empty()) add_ns(conf_ns.front());

    struct MergeState {
        std::mutex mu;
        std::condition_variable cv;
        std::vector<ResolvedAddr> sys_addrs;
        std::vector<ResolvedAddr> pub_addrs;
        uint32_t min_ttl = 300;
        bool have_ttl = false;
        size_t completed = 0;
        size_t total = 0;
        bool any_result = false;
    };
    auto st = std::make_shared<MergeState>();
    st->total = 1 + dns_servers.size();

    // Source 0: System resolver (getaddrinfo -> mDNSResponder on macOS; respects VPN/proxy fake-IP)
    std::thread([st, host]() {
        auto res = resolve_system_getaddrinfo(host);
        {
            std::lock_guard<std::mutex> lk(st->mu);
            st->sys_addrs = std::move(res);
            if (!st->sys_addrs.empty()) st->any_result = true;
            st->completed++;
        }
        st->cv.notify_all();
    }).detach();

    // Sources 1..N: Direct UDP queries to ECS-capable public DNS + resolv.conf NS
    int64_t udp_deadline = std::min(deadline, steady_now_ms() + 1500);
    for (const auto& ns : dns_servers) {
        std::thread([st, ns, key, udp_deadline]() {
            uint32_t ttl = 300;
            auto res = resolve_via_single_ns(ns, key, kTypeA, udp_deadline, ttl);
            if (res.empty()) {
                res = resolve_via_single_ns(ns, key, kTypeAaaa, udp_deadline, ttl);
            }
            {
                std::lock_guard<std::mutex> lk(st->mu);
                if (!res.empty()) {
                    append_unique_addrs(st->pub_addrs, res);
                    st->min_ttl = st->have_ttl ? std::min(st->min_ttl, ttl) : ttl;
                    st->have_ttl = true;
                    st->any_result = true;
                }
                st->completed++;
            }
            st->cv.notify_all();
        }).detach();
    }

    // Wait for all sources to finish, or up to 350ms after the first valid result arrives
    // (so a blocked resolver like 8.8.8.8 in China never stalls startup).
    std::vector<ResolvedAddr> addrs;
    uint32_t ttl = 300;
    {
        std::unique_lock<std::mutex> lk(st->mu);
        int rem0 = remaining_ms(deadline);
        if (rem0 > 0) {
            st->cv.wait_for(lk, std::chrono::milliseconds(rem0), [&]() {
                return st->any_result || st->completed >= st->total;
            });
        }
        if (st->any_result && st->completed < st->total) {
            // If system DNS already returned a private/fake-IP (e.g. proxy TUN 198.18.x.x),
            // don't wait for public resolvers at all.
            bool sys_private = false;
            for (const auto& a : st->sys_addrs) {
                if (is_non_public_ip(a)) { sys_private = true; break; }
            }
            if (!sys_private) {
                int extra_ms = std::min(remaining_ms(deadline), 350);
                if (extra_ms > 0) {
                    st->cv.wait_for(lk, std::chrono::milliseconds(extra_ms), [&]() {
                        return st->completed >= st->total;
                    });
                }
            }
        }

        bool sys_private = false;
        for (const auto& a : st->sys_addrs) {
            if (is_non_public_ip(a)) { sys_private = true; break; }
        }
        if (sys_private) {
            addrs = st->sys_addrs;
            ttl = 60;
        } else {
            append_unique_addrs(addrs, st->sys_addrs);
            append_unique_addrs(addrs, st->pub_addrs);
            ttl = st->have_ttl ? st->min_ttl : 300;
        }
    }

    if (!addrs.empty()) {
        // Cache for 5–10 min (cleared on system wake / connection failure) so normal dictations pay 0ms DNS.
        uint32_t clamped = std::clamp<uint32_t>(ttl, 300, 600);
        std::lock_guard<std::mutex> lk(cache.mu);
        cache.entries[key] = CacheEntry{
            addrs,
            std::chrono::steady_clock::now() + std::chrono::seconds(clamped),
        };
    }
    return addrs;
}

} // namespace dns

ParsedUrl parse_url(std::string_view url) {
    ParsedUrl u;
    auto pos = url.find("://");
    if (pos == std::string_view::npos) {
        throw std::runtime_error("无效 URL: " + std::string(url));
    }
    u.scheme = to_lower_ascii(url.substr(0, pos));
    if (u.scheme == "https" || u.scheme == "wss") {
        u.tls = true;
        u.port = 443;
    } else if (u.scheme == "http" || u.scheme == "ws") {
        u.tls = false;
        u.port = 80;
    } else {
        throw std::runtime_error("不支持的协议: " + u.scheme);
    }

    auto rest = url.substr(pos + 3);
    auto slash = rest.find('/');
    auto qmark = rest.find('?');
    size_t auth_end = std::min(slash, qmark);
    std::string_view authority = (auth_end == std::string_view::npos) ? rest : rest.substr(0, auth_end);
    if (auth_end == std::string_view::npos) {
        u.target = "/";
    } else if (rest[auth_end] == '?') {
        u.target = "/" + std::string(rest.substr(auth_end));
    } else {
        u.target = std::string(rest.substr(auth_end));
    }

    if (!authority.empty() && authority.front() == '[') {
        auto rb = authority.find(']');
        if (rb == std::string_view::npos) throw std::runtime_error("无效 IPv6 主机");
        u.host = std::string(authority.substr(1, rb - 1));
        if (rb + 1 < authority.size() && authority[rb + 1] == ':') {
            u.port = static_cast<uint16_t>(std::stoi(std::string(authority.substr(rb + 2))));
        }
    } else {
        auto colon = authority.rfind(':');
        if (colon != std::string_view::npos) {
            u.host = std::string(authority.substr(0, colon));
            u.port = static_cast<uint16_t>(std::stoi(std::string(authority.substr(colon + 1))));
        } else {
            u.host = std::string(authority);
        }
    }
    if (u.host.empty()) {
        throw std::runtime_error("URL 缺少主机名");
    }
    return u;
}

// ============================================================
// TlsStream (static mbedTLS 3.6)
// ============================================================
TlsStream::~TlsStream() {
    close();
}

TlsStream::TlsStream(TlsStream&& other) noexcept
    : fd_(other.fd_), ssl_(other.ssl_), host_(std::move(other.host_)) {
    other.fd_ = -1;
    other.ssl_ = nullptr;
}

TlsStream& TlsStream::operator=(TlsStream&& other) noexcept {
    if (this != &other) {
        close();
        fd_ = other.fd_;
        ssl_ = other.ssl_;
        host_ = std::move(other.host_);
        other.fd_ = -1;
        other.ssl_ = nullptr;
    }
    return *this;
}

void TlsStream::close() {
    if (ssl_) {
        auto* box = static_cast<MbedSslBox*>(ssl_);
        mbedtls_ssl_close_notify(&box->ssl);
        delete box;
        ssl_ = nullptr;
    }
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

bool TlsStream::has_buffered() const {
    if (!ssl_) return false;
    auto* box = static_cast<MbedSslBox*>(ssl_);
    return mbedtls_ssl_get_bytes_avail(&box->ssl) > 0;
}

bool TlsStream::alive() {
    if (fd_ < 0) return false;
    if (!ssl_) {
        uint8_t b;
        ssize_t n = ::recv(fd_, &b, 1, MSG_PEEK | MSG_DONTWAIT);
        if (n == 0) return false;                                   // orderly close
        if (n > 0) return false;                                    // unexpected data
        return errno == EAGAIN || errno == EWOULDBLOCK;             // nothing pending: alive
    }
    if (has_buffered()) return false;
    auto* box = static_cast<MbedSslBox*>(ssl_);
    for (int i = 0; i < 8; ++i) {
        uint8_t b;
        int n = mbedtls_ssl_read(&box->ssl, &b, 1);  // socket is non-blocking
        if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) return true;
        if (n == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
            SessionCache::instance().save(host_, &box->ssl);
            continue;
        }
        return false;  // close_notify, EOF, error, or unexpected application data
    }
    return false;
}

bool TlsStream::wait_io(bool want_write, int timeout_ms) {
    if (fd_ < 0) return false;
    struct pollfd pfd{};
    pfd.fd = fd_;
    pfd.events = want_write ? POLLOUT : POLLIN;
    while (true) {
        int r = ::poll(&pfd, 1, timeout_ms);
        if (r > 0) return true;
        if (r == 0) return false;
        if (errno == EINTR) continue;
        return false;
    }
}

TlsStream TlsStream::connect_fd(int fd, const std::string& host, bool use_tls, int64_t deadline) {
    TlsStream s;
    s.fd_ = fd;
    s.host_ = host;
    if (!use_tls) {
        return s;
    }

    auto& ctx = TlsContext::instance();
    if (!ctx.ok) {
        s.close();
        throw std::runtime_error("mbedTLS 初始化失败");
    }

    auto* box = new MbedSslBox(fd);
    s.ssl_ = box;

    int rc = mbedtls_ssl_setup(&box->ssl, &ctx.conf);
    if (rc != 0) {
        s.close();
        throw std::runtime_error("TLS setup 失败: " + mbed_err_str(rc));
    }
    rc = mbedtls_ssl_set_hostname(&box->ssl, host.c_str());
    if (rc != 0) {
        s.close();
        throw std::runtime_error("TLS SNI 设置失败: " + mbed_err_str(rc));
    }
    mbedtls_ssl_set_bio(&box->ssl, box, bio_send, bio_recv, nullptr);
    SessionCache::instance().load(host, &box->ssl);

    auto t_hs = std::chrono::steady_clock::now();
    while (true) {
        int r = mbedtls_ssl_handshake(&box->ssl);
        if (r == 0) break;
        if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) {
            int rem = remaining_ms(deadline);
            if (rem <= 0 || !s.wait_io(r == MBEDTLS_ERR_SSL_WANT_WRITE, rem)) {
                s.close();
                throw std::runtime_error("TLS 握手超时");
            }
            continue;
        }
        s.close();
        throw std::runtime_error("TLS 握手失败: " + mbed_err_str(r));
    }
    SessionCache::instance().save(host, &box->ssl);  // TLS 1.2 sessions are available right away
    trace("tls: handshake %s took %.1fms", host.c_str(),
          std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t_hs).count());
    return s;
}

TlsStream TlsStream::connect(const std::string& host, uint16_t port, bool use_tls, int timeout_ms) {
    int64_t deadline = steady_now_ms() + timeout_ms;
    int fd = tcp_connect_timeout(host, port, timeout_ms);
    return connect_fd(fd, host, use_tls, deadline);
}

TlsStream TlsStream::connect_addr(const std::string& host,
                                  const dns::ResolvedAddr& addr,
                                  uint16_t port,
                                  bool use_tls,
                                  int timeout_ms) {
    int64_t deadline = steady_now_ms() + timeout_ms;
    int last_err = ETIMEDOUT;
    int rtt_ms = 0;
    int fd = tcp_race_connect({addr}, port, timeout_ms, nullptr, &rtt_ms, &last_err);
    if (fd < 0) {
        if (last_err == ETIMEDOUT) {
            throw std::runtime_error("连接服务器超时");
        }
        throw std::runtime_error("连接服务器失败：" + std::string(std::strerror(last_err)));
    }
    return connect_fd(fd, host, use_tls, deadline);
}

ssize_t TlsStream::read_some(uint8_t* buf, size_t len, int timeout_ms) {
    if (fd_ < 0) throw std::runtime_error("连接已关闭");
    int64_t deadline = steady_now_ms() + timeout_ms;

    if (!ssl_) {
        while (true) {
            ssize_t n = ::recv(fd_, buf, len, 0);
            if (n >= 0) return n;
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                int rem = remaining_ms(deadline);
                if (rem <= 0) return -2;
                if (!wait_io(false, rem)) return -2;
                continue;
            }
            throw std::runtime_error("读取 socket 失败: " + std::string(std::strerror(errno)));
        }
    }

    auto* box = static_cast<MbedSslBox*>(ssl_);
    while (true) {
        int n = mbedtls_ssl_read(&box->ssl, buf, std::min<size_t>(len, 1 << 20));
        if (n > 0) return n;
        if (n == 0 || n == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) return 0;
        if (n == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
            SessionCache::instance().save(host_, &box->ssl);
            continue;
        }
        if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) {
            int rem = remaining_ms(deadline);
            if (rem <= 0) return -2;
            if (!wait_io(n == MBEDTLS_ERR_SSL_WANT_WRITE, rem)) return -2;
            continue;
        }
        throw std::runtime_error("TLS 读取失败: " + mbed_err_str(n));
    }
}

void TlsStream::read_exact(uint8_t* buf, size_t len, int timeout_ms) {
    int64_t deadline = steady_now_ms() + timeout_ms;
    size_t got = 0;
    while (got < len) {
        int rem = remaining_ms(deadline);
        ssize_t n = read_some(buf + got, len - got, rem);
        if (n == -2) throw std::runtime_error("读取超时");
        if (n == 0) throw std::runtime_error("连接已断开");
        got += static_cast<size_t>(n);
    }
}

void TlsStream::write_all(const uint8_t* buf, size_t len, int timeout_ms) {
    if (fd_ < 0) throw std::runtime_error("连接已关闭");
    int64_t deadline = steady_now_ms() + timeout_ms;
    size_t sent = 0;

    if (!ssl_) {
        while (sent < len) {
#ifdef MSG_NOSIGNAL
            ssize_t n = ::send(fd_, buf + sent, len - sent, MSG_NOSIGNAL);
#else
            ssize_t n = ::send(fd_, buf + sent, len - sent, 0);
#endif
            if (n > 0) {
                sent += static_cast<size_t>(n);
                continue;
            }
            if (n < 0 && errno == EINTR) continue;
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                int rem = remaining_ms(deadline);
                if (rem <= 0 || !wait_io(true, rem)) {
                    throw std::runtime_error("写入超时");
                }
                continue;
            }
            throw std::runtime_error("写入 socket 失败: " + std::string(std::strerror(errno)));
        }
        return;
    }

    auto* box = static_cast<MbedSslBox*>(ssl_);
    while (sent < len) {
        size_t chunk = std::min<size_t>(len - sent, 16384);
        int n = mbedtls_ssl_write(&box->ssl, buf + sent, chunk);
        if (n > 0) {
            sent += static_cast<size_t>(n);
            continue;
        }
        if (n == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
            // A TLS 1.3 ticket that arrived while the connection was idle (e.g. pooled) was
            // processed; nothing was written yet, so just cache the session and retry.
            SessionCache::instance().save(host_, &box->ssl);
            continue;
        }
        if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) {
            int rem = remaining_ms(deadline);
            if (rem <= 0 || !wait_io(n == MBEDTLS_ERR_SSL_WANT_WRITE, rem)) {
                throw std::runtime_error("TLS 写入超时");
            }
            continue;
        }
        throw std::runtime_error("TLS 写入失败: " + mbed_err_str(n));
    }
}

// ============================================================
// Connection pool (pre-connected / keep-alive streams)
// ============================================================
namespace pool {

namespace {

struct Idle {
    TlsStream stream;
    std::chrono::steady_clock::time_point since;
};

struct PoolState {
    std::mutex mu;
    std::map<std::string, std::deque<Idle>> idle;
    std::map<std::string, size_t> connecting;
};

PoolState& state() {
    static PoolState s;
    return s;
}

std::string pool_key(const std::string& host, uint16_t port, bool tls) {
    return host + ":" + std::to_string(port) + (tls ? ":tls" : ":tcp");
}

// Measured server-side idle timeouts for a connected-but-silent socket: wetype 20s, qianwen 30s,
// sogou/xfyun/baidu 60s, doubao >= 90s. Stay well below them so we never race a server close.
int64_t max_idle_ms(const std::string& host) {
    if (host == "wetype.weixin.qq.com") return 12000;
    if (host == "voice-input.qianwen.com") return 20000;
    return 45000;
}

constexpr size_t kMaxIdlePerKey = 4;

} // namespace

TlsStream take(const std::string& host, uint16_t port, bool tls, int timeout_ms, bool* reused) {
    if (reused) *reused = false;
    auto& st = state();
    auto key = pool_key(host, port, tls);
    auto limit = std::chrono::milliseconds(max_idle_ms(host));
    while (true) {
        Idle cand;
        {
            std::lock_guard<std::mutex> lk(st.mu);
            auto it = st.idle.find(key);
            if (it == st.idle.end() || it->second.empty()) break;
            cand = std::move(it->second.back());  // most recently used first
            it->second.pop_back();
        }
        auto age = std::chrono::steady_clock::now() - cand.since;
        if (age < limit && cand.stream.alive()) {
            if (reused) *reused = true;
            trace("pool: reuse %s (idle %.0fms)", key.c_str(),
                  std::chrono::duration<double, std::milli>(age).count());
            return std::move(cand.stream);
        }
        // expired or dead: drop and try the next one
    }
    return TlsStream::connect(host, port, tls, timeout_ms);
}

void put(const std::string& host, uint16_t port, bool tls, TlsStream s) {
    if (!s.valid()) return;
    auto& st = state();
    std::lock_guard<std::mutex> lk(st.mu);
    auto& q = st.idle[pool_key(host, port, tls)];
    q.push_back(Idle{std::move(s), std::chrono::steady_clock::now()});
    while (q.size() > kMaxIdlePerKey) q.pop_front();
}

void prewarm(const std::string& host, uint16_t port, bool tls, size_t want) {
    auto& st = state();
    auto key = pool_key(host, port, tls);
    auto limit = std::chrono::milliseconds(max_idle_ms(host));
    size_t need = 0;
    {
        std::lock_guard<std::mutex> lk(st.mu);
        auto& q = st.idle[key];
        auto now = std::chrono::steady_clock::now();
        // Expire old entries so they get replaced before the server drops them
        while (!q.empty() && now - q.front().since >= limit) q.pop_front();
        size_t have = q.size() + st.connecting[key];
        if (have >= want) return;
        need = want - have;
        st.connecting[key] += need;
    }
    for (size_t i = 0; i < need; ++i) {
        std::thread([host, port, tls, key]() {
            try {
                auto s = TlsStream::connect(host, port, tls, 10000);
                put(host, port, tls, std::move(s));
                trace("pool: prewarmed %s", key.c_str());
            } catch (const std::exception& e) {
                trace("pool: prewarm %s failed: %s", key.c_str(), e.what());
            }
            auto& st2 = state();
            std::lock_guard<std::mutex> lk(st2.mu);
            if (st2.connecting[key] > 0) st2.connecting[key]--;
        }).detach();
    }
}

void sweep() {
    auto& st = state();
    std::lock_guard<std::mutex> lk(st.mu);
    auto now = std::chrono::steady_clock::now();
    for (auto& [key, q] : st.idle) {
        auto host = key.substr(0, key.find(':'));
        auto limit = std::chrono::milliseconds(max_idle_ms(host));
        while (!q.empty() && now - q.front().since >= limit) q.pop_front();
    }
}

void invalidate_host(const std::string& host) {
    std::string prefix = to_lower_ascii(host) + ":";
    auto& st = state();
    std::lock_guard<std::mutex> lk(st.mu);
    for (auto it = st.idle.begin(); it != st.idle.end();) {
        if (to_lower_ascii(it->first).starts_with(prefix)) it = st.idle.erase(it);
        else ++it;
    }
}

} // namespace pool

// ============================================================
// HttpStream & http_post
// ============================================================
void HttpStream::compact_buf() {
    if (buf_pos_ > 0) {
        if (buf_pos_ >= buf_.size()) {
            buf_.clear();
            buf_pos_ = 0;
        } else if (buf_pos_ >= 4096) {
            buf_.erase(buf_.begin(), buf_.begin() + static_cast<ptrdiff_t>(buf_pos_));
            buf_pos_ = 0;
        }
    }
}

bool HttpStream::fill_buf(int timeout_ms) {
    uint8_t tmp[8192];
    ssize_t n = stream_.read_some(tmp, sizeof(tmp), timeout_ms);
    if (n == -2) throw std::runtime_error("HTTP 响应超时");
    if (n <= 0) return false;
    got_response_bytes_ = true;
    buf_.insert(buf_.end(), tmp, tmp + n);
    return true;
}

std::string HttpStream::read_line_crlf(int timeout_ms) {
    int64_t deadline = steady_now_ms() + timeout_ms;
    size_t scan = buf_pos_;
    while (true) {
        for (size_t i = scan; i + 1 < buf_.size(); ++i) {
            if (buf_[i] == '\r' && buf_[i + 1] == '\n') {
                std::string line(reinterpret_cast<const char*>(buf_.data() + buf_pos_), i - buf_pos_);
                buf_pos_ = i + 2;
                compact_buf();
                return line;
            }
        }
        size_t cur_avail = buf_.size() - buf_pos_;
        size_t next_scan_rel = cur_avail > 0 ? cur_avail - 1 : 0;
        if (!fill_buf(remaining_ms(deadline))) {
            throw std::runtime_error("HTTP 响应意外断开");
        }
        scan = buf_pos_ + next_scan_rel;
    }
}

void HttpStream::read_response_head(int timeout_ms) {
    int64_t deadline = steady_now_ms() + timeout_ms;
    std::string status_line = read_line_crlf(remaining_ms(deadline));
    auto sp1 = status_line.find(' ');
    if (sp1 == std::string::npos) {
        throw std::runtime_error("无效 HTTP 状态行: " + status_line);
    }
    resp_status_ = std::atoi(status_line.c_str() + sp1 + 1);
    resp_headers_.clear();
    while (true) {
        std::string line = read_line_crlf(remaining_ms(deadline));
        if (line.empty()) break;
        auto colon = line.find(':');
        if (colon != std::string::npos) {
            auto k = to_lower_ascii(trim_ascii(std::string_view(line).substr(0, colon)));
            auto v = trim_ascii(std::string_view(line).substr(colon + 1));
            resp_headers_[k] = v;
        }
    }
    auto te = resp_headers_.find("transfer-encoding");
    if (te != resp_headers_.end() && to_lower_ascii(te->second).contains("chunked")) {
        chunked_resp_ = true;
    }
    auto cl = resp_headers_.find("content-length");
    if (cl != resp_headers_.end()) {
        content_length_ = std::strtoll(cl->second.c_str(), nullptr, 10);
    }
}

HttpStream HttpStream::start_chunked_post(std::string_view url, const Headers& headers, int timeout_ms) {
    auto u = parse_url(url);
    HttpStream hs;
    hs.stream_ = pool::take(u.host, u.port, u.tls, timeout_ms);
    std::string req = build_http_request("POST", u, headers, std::nullopt, true);
    hs.stream_.write_all(reinterpret_cast<const uint8_t*>(req.data()), req.size(), timeout_ms);
    return hs;
}

void HttpStream::write_chunk(const uint8_t* data, size_t len, int timeout_ms) {
    if (len == 0) return;
    char hdr[32];
    int n = std::snprintf(hdr, sizeof(hdr), "%zx\r\n", len);
    tx_buf_.clear();
    tx_buf_.reserve(static_cast<size_t>(n) + len + 2);
    tx_buf_.insert(tx_buf_.end(), hdr, hdr + n);
    tx_buf_.insert(tx_buf_.end(), data, data + len);
    tx_buf_.push_back('\r');
    tx_buf_.push_back('\n');
    stream_.write_all(tx_buf_.data(), tx_buf_.size(), timeout_ms);
}

HttpResponse HttpStream::finish_chunked_post(int timeout_ms) {
    static const uint8_t kEnd[] = {'0', '\r', '\n', '\r', '\n'};
    stream_.write_all(kEnd, sizeof(kEnd), timeout_ms);
    int64_t deadline = steady_now_ms() + timeout_ms;
    read_response_head(remaining_ms(deadline));
    HttpResponse resp;
    resp.status = resp_status_;
    resp.headers = resp_headers_;
    while (true) {
        auto chunk = read_body_chunk(remaining_ms(deadline));
        if (!chunk.has_value() || chunk->empty()) break;
        resp.body.insert(resp.body.end(), chunk->begin(), chunk->end());
    }
    return resp;
}

HttpStream HttpStream::start_post_stream_response(std::string_view url,
                                                  const Headers& headers,
                                                  const uint8_t* body,
                                                  size_t body_len,
                                                  int timeout_ms) {
    auto u = parse_url(url);
    int64_t deadline = steady_now_ms() + timeout_ms;
    HttpStream hs;
    hs.stream_ = pool::take(u.host, u.port, u.tls, remaining_ms(deadline));
    std::string req = build_http_request("POST", u, headers, body_len, false);
    hs.stream_.write_all(reinterpret_cast<const uint8_t*>(req.data()), req.size(), remaining_ms(deadline));
    if (body_len > 0) {
        hs.stream_.write_all(body, body_len, remaining_ms(deadline));
    }
    hs.read_response_head(remaining_ms(deadline));
    return hs;
}

std::optional<std::vector<uint8_t>> HttpStream::read_body_chunk(int timeout_ms) {
    int64_t deadline = steady_now_ms() + timeout_ms;
    if (chunked_resp_) {
        if (chunk_eof_) return std::nullopt;
        if (cur_chunk_rem_ == 0) {
            std::string size_line = read_line_crlf(remaining_ms(deadline));
            auto semi = size_line.find(';');
            if (semi != std::string::npos) size_line.resize(semi);
            size_t sz = static_cast<size_t>(std::strtoull(size_line.c_str(), nullptr, 16));
            if (sz == 0) {
                chunk_eof_ = true;
                // consume optional trailers up to the terminating empty line (needed for keep-alive)
                while (true) {
                    std::string trailer = read_line_crlf(remaining_ms(deadline));
                    if (trailer.empty()) break;
                }
                return std::nullopt;
            }
            cur_chunk_rem_ = sz;
        }
        while (buf_pos_ >= buf_.size()) {
            if (!fill_buf(remaining_ms(deadline))) {
                chunk_eof_ = true;
                return std::nullopt;
            }
        }
        size_t avail = buf_.size() - buf_pos_;
        size_t take = std::min(cur_chunk_rem_, avail);
        std::vector<uint8_t> out(buf_.begin() + static_cast<ptrdiff_t>(buf_pos_),
                                 buf_.begin() + static_cast<ptrdiff_t>(buf_pos_ + take));
        buf_pos_ += take;
        cur_chunk_rem_ -= take;
        if (cur_chunk_rem_ == 0) {
            while (buf_.size() - buf_pos_ < 2) {
                if (!fill_buf(remaining_ms(deadline))) break;
            }
            if (buf_.size() - buf_pos_ >= 2 && buf_[buf_pos_] == '\r' && buf_[buf_pos_ + 1] == '\n') {
                buf_pos_ += 2;
            }
        }
        compact_buf();
        return out;
    }

    if (content_length_ >= 0 && body_read_ >= content_length_) {
        return std::nullopt;
    }
    if (buf_pos_ >= buf_.size()) {
        if (!fill_buf(remaining_ms(deadline))) {
            return std::nullopt;
        }
    }
    size_t take = buf_.size() - buf_pos_;
    if (content_length_ >= 0) {
        size_t rem = static_cast<size_t>(content_length_ - body_read_);
        take = std::min(take, rem);
    }
    std::vector<uint8_t> out(buf_.begin() + static_cast<ptrdiff_t>(buf_pos_),
                             buf_.begin() + static_cast<ptrdiff_t>(buf_pos_ + take));
    buf_pos_ += take;
    compact_buf();
    body_read_ += static_cast<int64_t>(take);
    return out;
}

void HttpStream::close() {
    stream_.close();
}

bool HttpStream::reusable() const {
    if (!stream_.valid() || buf_pos_ < buf_.size()) return false;
    auto conn = resp_headers_.find("connection");
    if (conn != resp_headers_.end() && to_lower_ascii(conn->second).contains("close")) return false;
    if (chunked_resp_) return chunk_eof_;
    return content_length_ >= 0 && body_read_ >= content_length_;
}

HttpResponse http_post(std::string_view url,
                       const Headers& headers,
                       const uint8_t* body,
                       size_t body_len,
                       int timeout_ms) {
    auto u = parse_url(url);
    int64_t deadline = steady_now_ms() + timeout_ms;
    std::string req = build_http_request("POST", u, headers, body_len, false, /*keep_alive=*/true);

    for (int attempt = 0;; ++attempt) {
        HttpStream hs;
        bool reused = false;
        hs.stream_ = pool::take(u.host, u.port, u.tls, remaining_ms(deadline), &reused);
        HttpResponse resp;
        try {
            hs.stream_.write_all(reinterpret_cast<const uint8_t*>(req.data()), req.size(), remaining_ms(deadline));
            if (body_len > 0) hs.stream_.write_all(body, body_len, remaining_ms(deadline));
            hs.read_response_head(remaining_ms(deadline));
            resp.status = hs.resp_status_;
            resp.headers = hs.resp_headers_;
            while (true) {
                auto chunk = hs.read_body_chunk(remaining_ms(deadline));
                if (!chunk.has_value() || chunk->empty()) break;
                resp.body.insert(resp.body.end(), chunk->begin(), chunk->end());
            }
        } catch (const std::exception& e) {
            // A pooled keep-alive connection may have been closed by the server just before we
            // used it. If nothing came back yet, the request was not processed: retry once fresh.
            if (reused && attempt == 0 && !hs.got_response_bytes_) {
                trace("http: stale pooled connection to %s (%s), retrying", u.host.c_str(), e.what());
                continue;
            }
            throw;
        }
        if (hs.reusable()) {
            pool::put(u.host, u.port, u.tls, std::move(hs.stream_));
        }
        trace("http: POST %s%.40s status=%d reused=%d total %lldms", u.host.c_str(), u.target.c_str(),
              resp.status, reused ? 1 : 0, static_cast<long long>(timeout_ms - remaining_ms(deadline)));
        return resp;
    }
}

HttpResponse http_post(std::string_view url,
                       const Headers& headers,
                       const std::vector<uint8_t>& body,
                       int timeout_ms) {
    return http_post(url, headers, body.data(), body.size(), timeout_ms);
}

// ============================================================
// WsClient (RFC 6455)
// ============================================================
WsClient WsClient::connect(std::string_view url, const Headers& headers, int timeout_ms) {
    auto u = parse_url(url);
    int64_t deadline = steady_now_ms() + timeout_ms;
    for (int attempt = 0;; ++attempt) {
        bool reused = false;
        WsClient ws;
        ws.stream_ = pool::take(u.host, u.port, u.tls, remaining_ms(deadline), &reused);
        try {
            ws.upgrade(u, headers, deadline);
            return ws;
        } catch (const std::exception& e) {
            if (reused && attempt == 0 && !ws.got_upgrade_bytes_) {
                trace("ws: stale pooled connection to %s (%s), retrying", u.host.c_str(), e.what());
                continue;
            }
            throw;
        }
    }
}

WsClient WsClient::connect_addr(std::string_view url,
                                const dns::ResolvedAddr& addr,
                                const Headers& headers,
                                int timeout_ms) {
    auto u = parse_url(url);
    int64_t deadline = steady_now_ms() + timeout_ms;
    WsClient ws;
    ws.stream_ = TlsStream::connect_addr(u.host, addr, u.port, u.tls, remaining_ms(deadline));
    ws.upgrade(u, headers, deadline);
    return ws;
}

void WsClient::upgrade(const ParsedUrl& u, const Headers& headers, int64_t deadline) {
    WsClient& ws = *this;
    int timeout_ms = remaining_ms(deadline);
    auto t_start = steady_now_ms();

    uint8_t nonce[16];
    fast_random_bytes(nonce, 16);
    std::string ws_key = base64_encode(nonce, 16);

    bool default_port = (u.tls && u.port == 443) || (!u.tls && u.port == 80);
    std::string host_hdr = u.host + (default_port ? "" : (":" + std::to_string(u.port)));

    std::string req;
    req.reserve(512);
    req += "GET " + u.target + " HTTP/1.1\r\n";
    req += "Host: " + host_hdr + "\r\n";
    req += "Upgrade: websocket\r\n";
    req += "Connection: Upgrade\r\n";
    req += "Sec-WebSocket-Key: " + ws_key + "\r\n";
    req += "Sec-WebSocket-Version: 13\r\n";
    for (const auto& [k, v] : headers) {
        req += k + ": " + v + "\r\n";
    }
    req += "\r\n";
    ws.stream_.write_all(reinterpret_cast<const uint8_t*>(req.data()), req.size(), remaining_ms(deadline));

    std::vector<uint8_t> raw;
    size_t hdr_end = std::string::npos;
    while (hdr_end == std::string::npos) {
        uint8_t tmp[4096];
        int rem = remaining_ms(deadline);
        if (rem <= 0) throw std::runtime_error("连接服务器超时");
        ssize_t n = ws.stream_.read_some(tmp, sizeof(tmp), rem);
        if (n == -2) throw std::runtime_error("连接服务器超时");
        if (n <= 0) throw std::runtime_error("WebSocket 握手断开");
        ws.got_upgrade_bytes_ = true;
        raw.insert(raw.end(), tmp, tmp + n);
        for (size_t i = 0; i + 3 < raw.size(); ++i) {
            if (raw[i] == '\r' && raw[i + 1] == '\n' && raw[i + 2] == '\r' && raw[i + 3] == '\n') {
                hdr_end = i + 4;
                break;
            }
        }
        if (raw.size() > 65536) throw std::runtime_error("WebSocket 握手响应头过大");
    }

    std::string head(reinterpret_cast<const char*>(raw.data()), hdr_end);
    auto eol = head.find("\r\n");
    std::string status_line = head.substr(0, eol);
    if (!status_line.contains(" 101 ") && !status_line.contains(" 101\r")) {
        throw std::runtime_error("WebSocket 升级失败: " + status_line);
    }

    std::string accept_src = ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    auto digest = crypto::sha1(reinterpret_cast<const uint8_t*>(accept_src.data()), accept_src.size());
    std::string expected_accept = base64_encode(digest.data(), digest.size());

    size_t pos = eol + 2;
    std::string got_accept;
    while (pos < head.size()) {
        auto next = head.find("\r\n", pos);
        if (next == std::string::npos || next == pos) break;
        auto line = std::string_view(head).substr(pos, next - pos);
        auto colon = line.find(':');
        if (colon != std::string_view::npos) {
            auto k = to_lower_ascii(trim_ascii(line.substr(0, colon)));
            if (k == "sec-websocket-accept") {
                got_accept = trim_ascii(line.substr(colon + 1));
            }
        }
        pos = next + 2;
    }
    if (got_accept != expected_accept) {
        throw std::runtime_error("WebSocket Accept 校验失败");
    }

    if (hdr_end < raw.size()) {
        ws.rx_buf_.assign(raw.begin() + static_cast<ptrdiff_t>(hdr_end), raw.end());
    }
    (void)timeout_ms;
    trace("ws: upgraded %s in %lldms", u.host.c_str(), static_cast<long long>(steady_now_ms() - t_start));
}

bool WsClient::readable(int timeout_ms) const {
    if (has_pending()) return true;
    if (!stream_.valid()) return false;
    struct pollfd pfd{};
    pfd.fd = stream_.fd();
    pfd.events = POLLIN;
    return ::poll(&pfd, 1, timeout_ms) > 0;
}

bool WsClient::idle_check() {
    if (closed_ || !stream_.valid()) return false;
    try {
        while (readable(0)) {
            // Processes pings/pongs; a data message on an idle connection is unexpected.
            if (auto m = recv_opt(1)) {
                if (trace_enabled()) {
                    std::string s(reinterpret_cast<const char*>(m->data()), std::min<size_t>(m->size(), 300));
                    for (char& c : s) if (static_cast<unsigned char>(c) < 0x20) c = '.';
                    trace("ws: idle_check got unexpected message (%zu bytes): %s", m->size(), s.c_str());
                }
                return false;
            }
            if (!has_pending() && !readable(0)) break;
        }
        return true;
    } catch (const std::exception& e) {
        trace("ws: idle_check: connection dead (%s)", e.what());
        return false;
    }
}

void WsClient::compact_rx() {
    if (rx_pos_ > 0) {
        if (rx_pos_ >= rx_buf_.size()) {
            rx_buf_.clear();
        } else if (rx_pos_ >= 4096) {
            rx_buf_.erase(rx_buf_.begin(), rx_buf_.begin() + static_cast<ptrdiff_t>(rx_pos_));
        } else {
            return;
        }
        rx_pos_ = 0;
    }
}

bool WsClient::ensure_bytes(size_t need, int64_t deadline_ms) {
    while (rx_buf_.size() - rx_pos_ < need) {
        int rem = remaining_ms(deadline_ms);
        if (rem <= 0 && !stream_.has_buffered()) {
            return false;
        }
        uint8_t tmp[8192];
        ssize_t n = stream_.read_some(tmp, sizeof(tmp), rem);
        if (n == -2) return false;
        if (n == 0) throw std::runtime_error("连接已断开");
        rx_buf_.insert(rx_buf_.end(), tmp, tmp + n);
    }
    return true;
}

void WsClient::send_frame(uint8_t opcode, const uint8_t* data, size_t len, int timeout_ms) {
    tx_buf_.clear();
    tx_buf_.reserve(14 + len);
    tx_buf_.push_back(static_cast<uint8_t>(0x80 | (opcode & 0x0F)));
    if (len < 126) {
        tx_buf_.push_back(static_cast<uint8_t>(0x80 | len));
    } else if (len <= 0xFFFF) {
        tx_buf_.push_back(0x80 | 126);
        tx_buf_.push_back(static_cast<uint8_t>((len >> 8) & 0xFF));
        tx_buf_.push_back(static_cast<uint8_t>(len & 0xFF));
    } else {
        tx_buf_.push_back(0x80 | 127);
        for (int i = 7; i >= 0; --i) {
            tx_buf_.push_back(static_cast<uint8_t>((static_cast<uint64_t>(len) >> (8 * i)) & 0xFF));
        }
    }
    uint8_t mask[4];
    fast_random_bytes(mask, 4);
    tx_buf_.insert(tx_buf_.end(), mask, mask + 4);
    size_t base = tx_buf_.size();
    tx_buf_.resize(base + len);
    uint8_t* dst = tx_buf_.data() + base;
    uint32_t m32 = 0;
    std::memcpy(&m32, mask, 4);
    uint64_t m64 = static_cast<uint64_t>(m32) | (static_cast<uint64_t>(m32) << 32);
    size_t i = 0;
    for (; i + 8 <= len; i += 8) {
        uint64_t v = 0;
        std::memcpy(&v, data + i, 8);
        v ^= m64;
        std::memcpy(dst + i, &v, 8);
    }
    for (; i < len; ++i) {
        dst[i] = data[i] ^ mask[i & 3];
    }
    stream_.write_all(tx_buf_.data(), tx_buf_.size(), timeout_ms);
}

void WsClient::send_binary(const uint8_t* data, size_t len, int timeout_ms) {
    send_frame(0x02, data, len, timeout_ms);
}

void WsClient::send_binary(const std::vector<uint8_t>& data, int timeout_ms) {
    send_binary(data.data(), data.size(), timeout_ms);
}

void WsClient::send_text(std::string_view text, int timeout_ms) {
    send_frame(0x01, reinterpret_cast<const uint8_t*>(text.data()), text.size(), timeout_ms);
}

void WsClient::send_ping(int timeout_ms) {
    send_frame(0x09, nullptr, 0, timeout_ms);
}

int WsClient::ping_rtt_ms(int timeout_ms) {
    if (closed_ || !stream_.valid()) return -1;
    try {
        uint8_t nonce[8];
        fast_random_bytes(nonce, sizeof(nonce));
        auto t0 = std::chrono::steady_clock::now();
        int64_t deadline = steady_now_ms() + std::max(timeout_ms, 1);
        send_frame(0x09, nonce, sizeof(nonce), remaining_ms(deadline));

        while (true) {
            if (!ensure_bytes(2, deadline)) return -1;
            uint8_t b0 = rx_buf_[rx_pos_];
            uint8_t b1 = rx_buf_[rx_pos_ + 1];
            uint8_t opcode = b0 & 0x0F;
            bool masked = (b1 & 0x80) != 0;
            uint64_t plen = b1 & 0x7F;
            size_t hdr_len = 2;
            if (plen == 126) hdr_len += 2;
            else if (plen == 127) hdr_len += 8;
            if (masked) hdr_len += 4;

            if (!ensure_bytes(hdr_len, deadline)) return -1;
            size_t off = rx_pos_ + 2;
            if (plen == 126) {
                plen = (static_cast<uint64_t>(rx_buf_[off]) << 8) | rx_buf_[off + 1];
                off += 2;
            } else if (plen == 127) {
                plen = 0;
                for (int i = 0; i < 8; ++i) plen = (plen << 8) | rx_buf_[off + i];
                off += 8;
            }
            uint8_t mask[4]{};
            if (masked) {
                std::memcpy(mask, rx_buf_.data() + off, 4);
                off += 4;
            }
            if (plen > 65536) return -1;
            if (!ensure_bytes(hdr_len + static_cast<size_t>(plen), deadline)) return -1;

            std::vector<uint8_t> payload(static_cast<size_t>(plen));
            if (plen > 0) {
                const uint8_t* src = rx_buf_.data() + off;
                for (size_t i = 0; i < plen; ++i) {
                    payload[i] = masked ? static_cast<uint8_t>(src[i] ^ mask[i & 3]) : src[i];
                }
            }
            rx_pos_ += hdr_len + static_cast<size_t>(plen);
            compact_rx();

            if (opcode == 0x0A) {
                if (payload.empty() ||
                    (payload.size() == sizeof(nonce) && std::memcmp(payload.data(), nonce, sizeof(nonce)) == 0)) {
                    auto dt = std::chrono::duration_cast<std::chrono::milliseconds>(
                                  std::chrono::steady_clock::now() - t0)
                                  .count();
                    return static_cast<int>(dt < 1 ? 1 : dt);
                }
                continue;
            }
            if (opcode == 0x09) {
                send_frame(0x0A, payload.data(), payload.size(), std::max(remaining_ms(deadline), 1000));
                continue;
            }
            if (opcode == 0x08) {
                closed_ = true;
                return -1;
            }
            // Unexpected data frame during idle ping probe: bail out cleanly.
            return -1;
        }
    } catch (...) {
        return -1;
    }
}

void WsClient::close() {
    if (!closed_ && stream_.valid()) {
        closed_ = true;
        try {
            send_frame(0x08, nullptr, 0, 2000);
        } catch (...) {
        }
    }
    stream_.close();
}

std::optional<std::vector<uint8_t>> WsClient::recv_opt(int timeout_ms) {
    int64_t deadline = steady_now_ms() + timeout_ms;
    std::vector<uint8_t> message;
    bool in_fragment = false;

    while (true) {
        // Respect the caller's timeout_ms when polling for the start of a new message,
        // but once any bytes of a frame have arrived (or mid-fragment), allow up to 5s
        // for the rest of the frame/message to arrive across TCP/TLS segments.
        int64_t wait_deadline = in_fragment ? std::max(deadline, steady_now_ms() + 5000) : deadline;
        if (!ensure_bytes(1, wait_deadline)) {
            if (!in_fragment) return std::nullopt;
            throw std::runtime_error("服务器响应超时");
        }
        int64_t frame_deadline = std::max(deadline, steady_now_ms() + 5000);
        if (!ensure_bytes(2, frame_deadline)) {
            throw std::runtime_error("服务器响应超时");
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

        if (!ensure_bytes(hdr_len, frame_deadline)) {
            throw std::runtime_error("服务器响应超时");
        }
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
        if (plen > 32 * 1024 * 1024) {
            throw std::runtime_error("WebSocket 帧过大");
        }
        if (!ensure_bytes(hdr_len + static_cast<size_t>(plen), frame_deadline)) {
            throw std::runtime_error("服务器响应超时");
        }

        std::vector<uint8_t> payload(static_cast<size_t>(plen));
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
                for (; i < plen; ++i) payload[i] = src[i] ^ mask[i & 3];
            }
        }
        rx_pos_ += hdr_len + static_cast<size_t>(plen);
        compact_rx();

        if (opcode == 0x08) {
            closed_ = true;
            throw std::runtime_error("服务器关闭了连接");
        }
        if (opcode == 0x09) {
            try {
                send_frame(0x0A, payload.data(), payload.size(), 5000);
            } catch (...) {
            }
            continue;
        }
        if (opcode == 0x0A) {
            continue;
        }
        if (opcode == 0x01 || opcode == 0x02) {
            if (fin && !in_fragment) {
                return payload;
            }
            message = std::move(payload);
            in_fragment = true;
            if (fin) return message;
        } else if (opcode == 0x00 && in_fragment) {
            message.insert(message.end(), payload.begin(), payload.end());
            if (fin) return message;
        }
    }
}

std::vector<uint8_t> WsClient::recv(int timeout_ms) {
    auto r = recv_opt(timeout_ms);
    if (!r.has_value()) {
        throw std::runtime_error("服务器响应超时");
    }
    return std::move(*r);
}

namespace {

bool is_non_public_addr(const dns::ResolvedAddr& a) {
    if (a.family == AF_INET) {
        uint8_t b0 = a.addr[0], b1 = a.addr[1];
        if (b0 == 0 || b0 == 10 || b0 == 127) return true;
        if (b0 == 100 && (b1 >= 64 && b1 <= 127)) return true;
        if (b0 == 169 && b1 == 254) return true;
        if (b0 == 172 && (b1 >= 16 && b1 <= 31)) return true;
        if (b0 == 192 && b1 == 168) return true;
        if (b0 == 198 && (b1 == 18 || b1 == 19)) return true;
        return false;
    }
    if (a.family == AF_INET6) {
        bool loopback = true;
        for (int i = 0; i < 15; ++i) if (a.addr[i] != 0) loopback = false;
        if (loopback && a.addr[15] == 1) return true;
        if ((a.addr[0] & 0xFE) == 0xFC) return true;
        if (a.addr[0] == 0xFE && (a.addr[1] & 0xC0) == 0x80) return true;
        return false;
    }
    return false;
}

std::string subnet_key(const dns::ResolvedAddr& a) {
    if (a.family == AF_INET) {
        return "4:" + std::to_string(a.addr[0]) + "." + std::to_string(a.addr[1]) + "." + std::to_string(a.addr[2]);
    }
    if (a.family == AF_INET6) {
        char buf[16];
        std::snprintf(buf, sizeof(buf), "6:%02x%02x%02x%02x%02x%02x",
                      a.addr[0], a.addr[1], a.addr[2], a.addr[3], a.addr[4], a.addr[5]);
        return buf;
    }
    return "?";
}

} // namespace

std::optional<WsRaceResult> race_ws_origin(const std::vector<WsProbeTarget>& targets,
                                           int timeout_ms,
                                           size_t max_candidates) {
    if (targets.empty() || max_candidates == 0) return std::nullopt;
    int64_t deadline = steady_now_ms() + std::max(timeout_ms, 1000);

    // Resolve all primary and extra DNS hosts in parallel.
    struct TargetAddrs {
        ParsedUrl parsed;
        std::vector<dns::ResolvedAddr> interleaved; // primary & extra subnets interleaved
    };
    std::vector<TargetAddrs> resolved(targets.size());
    std::vector<std::thread> dns_threads;
    dns_threads.reserve(targets.size());

    for (size_t i = 0; i < targets.size(); ++i) {
        std::string sample_url = targets[i].url;
        if (sample_url.empty() && targets[i].make_request) {
            sample_url = targets[i].make_request().first;
        }
        resolved[i].parsed = parse_url(sample_url);
        dns_threads.emplace_back([&, i]() {
            int dns_to = std::min(remaining_ms(deadline), 2000);
            if (dns_to <= 0) return;
            auto primary = dns::resolve(resolved[i].parsed.host, dns_to);
            bool all_non_public = !primary.empty();
            for (const auto& a : primary) {
                if (!is_non_public_addr(a)) {
                    all_non_public = false;
                    break;
                }
            }

            // Dedup primary by /24 (IPv4) /48 (IPv6)
            std::vector<dns::ResolvedAddr> pri_dedup;
            std::vector<std::string> seen_sub;
            for (const auto& a : primary) {
                auto sk = subnet_key(a);
                if (std::find(seen_sub.begin(), seen_sub.end(), sk) == seen_sub.end()) {
                    seen_sub.push_back(sk);
                    pri_dedup.push_back(a);
                }
            }

            // Resolve extra sibling hosts (unless primary is strictly proxy fake-IP / private)
            std::vector<dns::ResolvedAddr> ext_dedup;
            if (!all_non_public && !targets[i].extra_dns_hosts.empty()) {
                std::vector<std::vector<dns::ResolvedAddr>> ext_lists(targets[i].extra_dns_hosts.size());
                std::vector<std::thread> et;
                for (size_t j = 0; j < targets[i].extra_dns_hosts.size(); ++j) {
                    et.emplace_back([&, j]() {
                        int rem = std::min(remaining_ms(deadline), 1500);
                        if (rem > 0) {
                            ext_lists[j] = dns::resolve(targets[i].extra_dns_hosts[j], rem);
                        }
                    });
                }
                for (auto& t : et) t.join();
                for (const auto& list : ext_lists) {
                    for (const auto& a : list) {
                        if (is_non_public_addr(a)) continue;
                        auto sk = subnet_key(a);
                        if (std::find(seen_sub.begin(), seen_sub.end(), sk) == seen_sub.end()) {
                            seen_sub.push_back(sk);
                            ext_dedup.push_back(a);
                        }
                    }
                }
            }

            // Interleave primary and extra subnets so both CDN edges and direct origin IPs
            // are represented early in the candidate list.
            size_t pi = 0, ei = 0;
            while (pi < pri_dedup.size() || ei < ext_dedup.size()) {
                if (pi < pri_dedup.size()) resolved[i].interleaved.push_back(pri_dedup[pi++]);
                if (ei < ext_dedup.size()) resolved[i].interleaved.push_back(ext_dedup[ei++]);
            }
        });
    }
    for (auto& t : dns_threads) t.join();

    // Round-robin across targets so every target host gets represented up to max_candidates.
    struct Candidate {
        size_t target_idx = 0;
        std::string host;
        uint16_t port = 443;
        dns::ResolvedAddr addr{};
    };
    std::vector<Candidate> cands;
    std::vector<size_t> cursors(targets.size(), 0);
    std::vector<std::string> seen_host_sub;
    while (cands.size() < max_candidates) {
        bool progressed = false;
        for (size_t i = 0; i < targets.size() && cands.size() < max_candidates; ++i) {
            while (cursors[i] < resolved[i].interleaved.size()) {
                const auto& a = resolved[i].interleaved[cursors[i]++];
                std::string key = to_lower_ascii(resolved[i].parsed.host) + "|" + subnet_key(a);
                if (std::find(seen_host_sub.begin(), seen_host_sub.end(), key) == seen_host_sub.end()) {
                    seen_host_sub.push_back(std::move(key));
                    cands.push_back(Candidate{i, resolved[i].parsed.host, resolved[i].parsed.port, a});
                    progressed = true;
                    break;
                }
            }
        }
        if (!progressed) break;
    }

    if (cands.empty()) return std::nullopt;

    // Single candidate (e.g. proxy fake-IP or single origin IP): connect directly without ping overhead.
    if (cands.size() == 1) {
        const auto& c = cands[0];
        std::string url = targets[c.target_idx].url;
        Headers hdrs = targets[c.target_idx].headers;
        if (targets[c.target_idx].make_request) {
            auto req = targets[c.target_idx].make_request();
            url = std::move(req.first);
            hdrs = std::move(req.second);
        }
        try {
            auto ws = WsClient::connect_addr(url, c.addr, hdrs, remaining_ms(deadline));
            FastestIpCache::instance().put(c.host, c.port, c.addr);
            trace("net: ws origin race single candidate %s -> %s",
                  c.host.c_str(), format_resolved_addr(c.addr).c_str());
            return WsRaceResult{std::move(ws), c.host, url, c.addr, 0};
        } catch (...) {
            return std::nullopt;
        }
    }

    struct ProbeOutcome {
        bool ok = false;
        WsClient ws;
        std::string host;
        std::string url;
        uint16_t port = 443;
        dns::ResolvedAddr addr{};
        int ping_rtt_ms = -1;
        int min_ping_ms = -1;
        int max_ping_ms = -1;
    };
    struct RaceState {
        std::mutex mu;
        std::condition_variable cv;
        std::vector<ProbeOutcome> outcomes;
        size_t completed = 0;
        size_t total = 0;
        bool any_ok = false;
        bool closed = false;
    };
    auto st = std::make_shared<RaceState>();
    st->outcomes.resize(cands.size());
    st->total = cands.size();

    for (size_t idx = 0; idx < cands.size(); ++idx) {
        const auto c = cands[idx];
        std::string url = targets[c.target_idx].url;
        Headers hdrs = targets[c.target_idx].headers;
        if (targets[c.target_idx].make_request) {
            auto req = targets[c.target_idx].make_request();
            url = std::move(req.first);
            hdrs = std::move(req.second);
        }
        std::thread([st, idx, c, url = std::move(url), hdrs = std::move(hdrs), deadline]() {
            ProbeOutcome out;
            out.host = c.host;
            out.url = url;
            out.port = c.port;
            out.addr = c.addr;
            try {
                int rem = remaining_ms(deadline);
                if (rem > 100) {
                    auto ws = WsClient::connect_addr(url, c.addr, hdrs, rem);
                    // Send up to 3 WS Pings and score by worst-of-N (max) RTT so lossy
                    // cross-ocean direct routes with packet-loss spikes cannot beat a
                    // slightly slower but zero-loss dedicated backbone / CDN edge.
                    int min_p = -1;
                    int max_p = -1;
                    int ok_pings = 0;
                    bool failed_ping = false;
                    for (int k = 0; k < 3; ++k) {
                        int r = remaining_ms(deadline);
                        if (k > 0 && r < (max_p + 250)) break;
                        int p = ws.ping_rtt_ms(std::min(r, 2000));
                        if (p < 0) {
                            failed_ping = true;
                            break;
                        }
                        min_p = (min_p < 0) ? p : std::min(min_p, p);
                        max_p = (max_p < 0) ? p : std::max(max_p, p);
                        ok_pings++;
                    }
                    if (!failed_ping && ok_pings > 0) {
                        out.ok = true;
                        out.ws = std::move(ws);
                        out.min_ping_ms = min_p;
                        out.max_ping_ms = max_p;
                        out.ping_rtt_ms = max_p;
                    } else {
                        ws.close();
                    }
                }
            } catch (...) {
            }

            bool drop_now = false;
            {
                std::lock_guard<std::mutex> lk(st->mu);
                if (st->closed) {
                    drop_now = true;
                } else {
                    if (out.ok) {
                        trace("net: ws origin probe %s (%s) pong=%d/%dms (min/max)",
                              out.host.c_str(), format_resolved_addr(out.addr).c_str(),
                              out.min_ping_ms, out.max_ping_ms);
                        st->any_ok = true;
                    }
                    st->outcomes[idx] = std::move(out);
                    st->completed++;
                }
            }
            if (drop_now && out.ok) {
                out.ws.close();
            }
            st->cv.notify_all();
        }).detach();
    }

    // Wait for first successful WS Pong, then allow a 900ms window for other fast nodes
    // to finish their 3-ping stability check without blocking on dead/stalled IPs.
    {
        std::unique_lock<std::mutex> lk(st->mu);
        int rem0 = remaining_ms(deadline);
        if (rem0 > 0) {
            st->cv.wait_for(lk, std::chrono::milliseconds(rem0), [&]() {
                return st->any_ok || st->completed >= st->total;
            });
        }
        if (st->any_ok && st->completed < st->total) {
            int extra = std::min(remaining_ms(deadline), 900);
            if (extra > 0) {
                st->cv.wait_for(lk, std::chrono::milliseconds(extra), [&]() {
                    return st->completed >= st->total;
                });
            }
        }
        st->closed = true;

        int best_idx = -1;
        for (size_t i = 0; i < st->outcomes.size(); ++i) {
            if (!st->outcomes[i].ok) continue;
            if (best_idx < 0 || st->outcomes[i].ping_rtt_ms < st->outcomes[best_idx].ping_rtt_ms) {
                best_idx = static_cast<int>(i);
            }
        }

        std::optional<WsRaceResult> winner;
        if (best_idx >= 0) {
            auto& w = st->outcomes[best_idx];
            auto prev = FastestIpCache::instance().get(w.host, w.port);
            FastestIpCache::instance().put(w.host, w.port, w.addr);
            if (!prev || !same_resolved_addr(*prev, w.addr)) {
                pool::invalidate_host(w.host);
            }
            trace("net: ws origin race won by %s (%s) pong=%dms (%zu/%zu finished)",
                  w.host.c_str(), format_resolved_addr(w.addr).c_str(), w.ping_rtt_ms,
                  st->completed, st->total);
            winner = WsRaceResult{std::move(w.ws), w.host, w.url, w.addr, w.ping_rtt_ms};
        }
        for (size_t i = 0; i < st->outcomes.size(); ++i) {
            if (static_cast<int>(i) != best_idx && st->outcomes[i].ok) {
                st->outcomes[i].ws.close();
            }
        }
        return winner;
    }
}

} // namespace vk::net
