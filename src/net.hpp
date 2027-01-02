#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace vk::net {

struct ParsedUrl {
    std::string scheme;
    std::string host;
    std::string target; // path + optional ?query
    uint16_t port = 0;
    bool tls = false;
};

ParsedUrl parse_url(std::string_view url);

// Pure-C++ RFC 1035 DNS stub resolver (FTLC's embedded Linux libc getaddrinfo() only reads
// /etc/hosts and numeric IPs, so we resolve A/AAAA directly against /etc/resolv.conf).
namespace dns {

struct ResolvedAddr {
    uint8_t addr[16]{};
    int family = 0; // AF_INET (4 bytes) or AF_INET6 (16 bytes)
};

struct DnsAnswer {
    std::vector<ResolvedAddr> addrs;
    std::string cname;
    uint32_t min_ttl = 60;
    uint8_t rcode = 0;
    bool truncated = false;
};

std::vector<uint8_t> build_query(uint16_t txid, std::string_view host, uint16_t qtype);
std::optional<DnsAnswer> parse_response(const uint8_t* pkt, size_t len, uint16_t expected_txid);
std::vector<ResolvedAddr> parse_hosts(std::string_view content, std::string_view host);
std::vector<ResolvedAddr> parse_resolv_conf(std::string_view content);
std::vector<ResolvedAddr> resolve(const std::string& host, int timeout_ms = 5000);
std::string format_addr(const ResolvedAddr& addr);
std::optional<ResolvedAddr> parse_ip(std::string_view s);
void clear_cache();
void invalidate_host(const std::string& host);

} // namespace dns

using Headers = std::vector<std::pair<std::string, std::string>>;

class TlsStream {
public:
    TlsStream() = default;
    ~TlsStream();

    TlsStream(const TlsStream&) = delete;
    TlsStream& operator=(const TlsStream&) = delete;
    TlsStream(TlsStream&& other) noexcept;
    TlsStream& operator=(TlsStream&& other) noexcept;

    static TlsStream connect(const std::string& host, uint16_t port, bool use_tls, int timeout_ms = 10000);
    static TlsStream connect_addr(const std::string& host,
                                  const dns::ResolvedAddr& addr,
                                  uint16_t port,
                                  bool use_tls,
                                  int timeout_ms = 10000);

    bool valid() const { return fd_ >= 0; }
    int fd() const { return fd_; }
    bool has_buffered() const;
    // True if an idle connection is still usable: peer has not closed it and no unexpected
    // application data is pending (TLS 1.3 session tickets are consumed transparently).
    bool alive();
    const std::string& host() const { return host_; }

    // Returns bytes read, 0 on clean EOF, -2 on timeout, throws on error.
    ssize_t read_some(uint8_t* buf, size_t len, int timeout_ms);
    void read_exact(uint8_t* buf, size_t len, int timeout_ms);
    void write_all(const uint8_t* buf, size_t len, int timeout_ms = 15000);
    void close();

private:
    static TlsStream connect_fd(int fd, const std::string& host, bool use_tls, int64_t deadline_ms);
    int fd_ = -1;
    void* ssl_ = nullptr; // MbedSslBox*
    std::string host_;
    bool wait_io(bool want_write, int timeout_ms);
};

// Pool of pre-connected (TCP + TLS handshake done, no request sent yet) or keep-alive streams.
// Saves DNS + TCP + TLS round trips (typically 3-4 RTT) on the request path.
namespace pool {
// Returns a pooled live stream if available, otherwise connects a new one.
// *reused is set to true when the stream came from the pool.
TlsStream take(const std::string& host, uint16_t port, bool tls, int timeout_ms, bool* reused = nullptr);
// Returns an idle keep-alive stream to the pool.
void put(const std::string& host, uint16_t port, bool tls, TlsStream s);
// Asynchronously ensures at least `want` idle streams to host are pooled.
void prewarm(const std::string& host, uint16_t port = 443, bool tls = true, size_t want = 1);
// Drops expired/dead idle streams (called periodically).
void sweep();
// Drops all pooled idle streams for host (e.g. after switching fastest IP).
void invalidate_host(const std::string& host);
} // namespace pool

// Measures TCP handshake RTT (in ms) to host:port. Returns >= 0 on success, -1 on failure/timeout.
int tcp_ping_ms(const std::string& host, uint16_t port = 443, int timeout_ms = 3000);
// True if FastestIpCache currently holds an unexpired IP for (host, port).
bool has_fastest_ip(const std::string& host, uint16_t port = 443);

struct HttpResponse {
    int status = 0;
    std::map<std::string, std::string> headers; // lowercased header names
    std::vector<uint8_t> body;
};

HttpResponse http_post(std::string_view url,
                       const Headers& headers,
                       const uint8_t* body,
                       size_t body_len,
                       int timeout_ms = 10000);

HttpResponse http_post(std::string_view url,
                       const Headers& headers,
                       const std::vector<uint8_t>& body,
                       int timeout_ms = 10000);

// Streaming HTTP/1.1 connection (for Baidu /up chunked upload & /down streaming download)
class HttpStream {
public:
    HttpStream() = default;
    ~HttpStream() = default;

    HttpStream(HttpStream&&) noexcept = default;
    HttpStream& operator=(HttpStream&&) noexcept = default;

    // Open HTTP/1.1 POST with Transfer-Encoding: chunked request body
    static HttpStream start_chunked_post(std::string_view url,
                                         const Headers& headers,
                                         int timeout_ms = 10000);
    void write_chunk(const uint8_t* data, size_t len, int timeout_ms = 10000);
    HttpResponse finish_chunked_post(int timeout_ms = 12000);

    // Open HTTP/1.1 POST with fixed body and read response headers only; body is streamed via read_body_chunk
    static HttpStream start_post_stream_response(std::string_view url,
                                                 const Headers& headers,
                                                 const uint8_t* body,
                                                 size_t body_len,
                                                 int timeout_ms = 10000);
    int response_status() const { return resp_status_; }
    // Reads next chunk of decoded HTTP response body. Returns empty vector on EOF.
    std::optional<std::vector<uint8_t>> read_body_chunk(int timeout_ms = 10000);
    void close();

private:
    friend HttpResponse http_post(std::string_view, const Headers&, const uint8_t*, size_t, int);
    TlsStream stream_;
    std::map<std::string, std::string> resp_headers_;
    int64_t content_length_ = -1;
    int64_t body_read_ = 0;
    size_t cur_chunk_rem_ = 0;
    std::vector<uint8_t> buf_;
    size_t buf_pos_ = 0;
    std::vector<uint8_t> tx_buf_;
    int resp_status_ = 0;
    bool chunked_resp_ = false;
    bool chunk_eof_ = false;
    bool got_response_bytes_ = false;

    void read_response_head(int timeout_ms);
    bool fill_buf(int timeout_ms);
    void compact_buf();
    std::string read_line_crlf(int timeout_ms);
    // True when the full response was consumed and the server allows keep-alive.
    bool reusable() const;
};

class WsClient {
public:
    WsClient() = default;
    ~WsClient() = default;

    WsClient(WsClient&&) noexcept = default;
    WsClient& operator=(WsClient&&) noexcept = default;

    static WsClient connect(std::string_view url,
                            const Headers& headers = {},
                            int timeout_ms = 10000);
    static WsClient connect_addr(std::string_view url,
                                 const dns::ResolvedAddr& addr,
                                 const Headers& headers = {},
                                 int timeout_ms = 10000);

    bool valid() const { return stream_.valid(); }
    int fd() const { return stream_.fd(); }
    bool has_pending() const { return rx_pos_ < rx_buf_.size() || stream_.has_buffered(); }
    // Non-blocking check whether a message may be available (buffered or socket readable).
    bool readable(int timeout_ms = 0) const;
    // Liveness check for an idle connection: answers pings, returns false if the peer closed
    // it or sent unexpected data.
    bool idle_check();

    void send_binary(const uint8_t* data, size_t len, int timeout_ms = 15000);
    void send_binary(const std::vector<uint8_t>& data, int timeout_ms = 15000);
    void send_text(std::string_view text, int timeout_ms = 15000);
    void send_ping(int timeout_ms = 10000);
    // Sends a WebSocket Ping frame with a unique payload and waits for the matching Pong.
    // Returns round-trip time in milliseconds (>= 1), or -1 on error/timeout.
    int ping_rtt_ms(int timeout_ms = 3000);
    void close();

    // Receive next complete Text or Binary message. Throws on timeout/close/error.
    std::vector<uint8_t> recv(int timeout_ms);
    // Receive next complete Text or Binary message. Returns nullopt on timeout; throws on close/error.
    std::optional<std::vector<uint8_t>> recv_opt(int timeout_ms);

private:
    TlsStream stream_;
    std::vector<uint8_t> rx_buf_;
    size_t rx_pos_ = 0;
    std::vector<uint8_t> tx_buf_;
    bool closed_ = false;
    bool got_upgrade_bytes_ = false;

    void upgrade(const ParsedUrl& u, const Headers& headers, int64_t deadline_ms);
    void send_frame(uint8_t opcode, const uint8_t* data, size_t len, int timeout_ms);
    bool ensure_bytes(size_t need, int64_t deadline_ms);
    void compact_rx();
};

struct WsProbeTarget {
    std::string url;
    Headers headers;
    // Optional sibling hostnames whose DNS records serve the same service under the primary
    // target's TLS SNI and HTTP Host (e.g. direct CN origin vs global CDN edge).
    std::vector<std::string> extra_dns_hosts;
    // Optional factory invoked per candidate when each probe needs fresh auth/query parameters.
    std::function<std::pair<std::string, Headers>()> make_request;
};

struct WsRaceResult {
    WsClient ws;
    std::string host;
    std::string url;
    dns::ResolvedAddr addr{};
    int ping_rtt_ms = -1;
};

// Probes candidate WebSocket endpoints in parallel across distinct /24 IPv4 (and /48 IPv6)
// subnets, measuring true origin round-trip via WebSocket Ping/Pong rather than TCP SYN to
// a nearby CDN edge. Caches the winning IP in FastestIpCache and returns the already-upgraded
// winning WsClient ready for use or warm-pooling.
std::optional<WsRaceResult> race_ws_origin(const std::vector<WsProbeTarget>& targets,
                                           int timeout_ms = 4500,
                                           size_t max_candidates = 6);

} // namespace vk::net
