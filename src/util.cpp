#include "util.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdarg>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <mutex>
#include <unistd.h>

namespace vk {

namespace {
std::mutex g_data_dir_mu;
std::optional<std::filesystem::path> g_data_dir;
bool g_data_dir_created = false;

bool is_cjk(uint32_t cp) {
    return (cp >= 0x2E80 && cp <= 0x9FFF) ||
           (cp >= 0xF900 && cp <= 0xFAFF) ||
           (cp >= 0xFF00 && cp <= 0xFFEF);
}

bool is_ascii_alnum(uint32_t cp) {
    return (cp >= '0' && cp <= '9') ||
           (cp >= 'A' && cp <= 'Z') ||
           (cp >= 'a' && cp <= 'z');
}

bool is_ascii_digit(uint32_t cp) {
    return cp >= '0' && cp <= '9';
}

bool is_ascii_alpha(uint32_t cp) {
    return (cp >= 'A' && cp <= 'Z') || (cp >= 'a' && cp <= 'z');
}

bool is_unicode_whitespace(uint32_t cp) {
    return cp == ' ' || cp == '\t' || cp == '\n' || cp == '\r' ||
           cp == '\v' || cp == '\f' || cp == 0x00A0 || cp == 0x3000;
}

[[maybe_unused]] bool is_terminal(uint32_t cp) {
    // "。．｡！？!?.…"
    switch (cp) {
        case 0x3002: // 。
        case 0xFF0E: // ．
        case 0xFF61: // ｡
        case 0xFF01: // ！
        case 0xFF1F: // ？
        case '!':
        case '?':
        case '.':
        case 0x2026: // …
            return true;
        default:
            return false;
    }
}

[[maybe_unused]] bool is_closer(uint32_t cp) {
    // "」』”’\"'）)】]》〉］}"
    switch (cp) {
        case 0x300D: // 」
        case 0x300F: // 』
        case 0x201D: // ”
        case 0x2019: // ’
        case '"':
        case '\'':
        case 0xFF09: // ）
        case ')':
        case 0x3011: // 】
        case ']':
        case 0x300B: // 》
        case 0x3009: // 〉
        case 0xFF3D: // ］
        case '}':
            return true;
        default:
            return false;
    }
}

[[maybe_unused]] bool kept_punct(std::optional<uint32_t> prev, uint32_t c,
                const std::vector<uint32_t>& chars, size_t next_idx) {
    std::optional<uint32_t> next;
    if (next_idx < chars.size()) {
        next = chars[next_idx];
    }
    auto has_alnum = [](std::optional<uint32_t> o) { return o && is_ascii_alnum(*o); };
    auto has_digit = [](std::optional<uint32_t> o) { return o && is_ascii_digit(*o); };
    auto has_alpha = [](std::optional<uint32_t> o) { return o && is_ascii_alpha(*o); };

    if (c == '.') {
        return has_alnum(prev) && has_alnum(next);
    }
    if (c == ':') {
        return has_alnum(prev) &&
               (has_digit(next) || (next && (*next == '/' || *next == '\\')));
    }
    if (c == ',') {
        size_t rem = chars.size() - next_idx;
        if (has_digit(prev) && rem >= 3 &&
            is_ascii_digit(chars[next_idx]) &&
            is_ascii_digit(chars[next_idx + 1]) &&
            is_ascii_digit(chars[next_idx + 2])) {
            if (rem > 3 && is_ascii_digit(chars[next_idx + 3])) {
                return false;
            }
            return true;
        }
        return false;
    }
    if (c == '\'' || c == 0x2019) { // ' or ’
        return has_alpha(prev) && has_alpha(next);
    }
    return false;
}

int64_t div_euclid(int64_t a, int64_t b) {
    int64_t q = a / b;
    int64_t r = a % b;
    if (r < 0) {
        q -= 1;
    }
    return q;
}

int64_t rem_euclid(int64_t a, int64_t b) {
    int64_t r = a % b;
    if (r < 0) {
        r += b;
    }
    return r;
}

} // namespace

void set_data_dir(const std::filesystem::path& dir) {
    std::lock_guard<std::mutex> lk(g_data_dir_mu);
    g_data_dir = dir;
    g_data_dir_created = false;
}

std::filesystem::path data_dir() {
    std::lock_guard<std::mutex> lk(g_data_dir_mu);
    if (!g_data_dir.has_value()) {
        std::filesystem::path d;
        const char* home = std::getenv("HOME");
        if (home && home[0] != '\0') {
#ifdef __APPLE__
            d = std::filesystem::path(home) / "Library" / "Application Support" / "VoiceKey";
#else
            const char* xdg = std::getenv("XDG_DATA_HOME");
            if (xdg && xdg[0] != '\0') {
                d = std::filesystem::path(xdg) / "VoiceKey";
            } else {
                d = std::filesystem::path(home) / ".local" / "share" / "VoiceKey";
            }
#endif
        } else {
            d = std::filesystem::temp_directory_path() / "VoiceKey";
        }
        g_data_dir = std::move(d);
    }
    if (!g_data_dir_created) {
        std::error_code ec;
        std::filesystem::create_directories(*g_data_dir, ec);
        g_data_dir_created = true;
    }
    return *g_data_dir;
}

std::filesystem::path data_file(const std::string& name) {
    return data_dir() / name;
}

uint64_t now_ms() {
    auto dur = std::chrono::system_clock::now().time_since_epoch();
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(dur).count());
}

namespace {
const auto g_process_start = std::chrono::steady_clock::now();
}

bool trace_enabled() {
    static const bool enabled = []() {
        const char* v = std::getenv("VK_TRACE");
        return v && v[0] != '\0' && v[0] != '0';
    }();
    return enabled;
}

void trace(const char* fmt, ...) {
    if (!trace_enabled()) return;
    double ms = std::chrono::duration<double, std::milli>(
                    std::chrono::steady_clock::now() - g_process_start).count();
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    std::fprintf(stderr, "[TRACE +%.1fms] %s\n", ms, buf);
}

int64_t now_sec() {
    auto dur = std::chrono::system_clock::now().time_since_epoch();
    return static_cast<int64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(dur).count());
}

std::string http_gmt() {
    int64_t t = now_sec();
    int64_t z = div_euclid(t, 86400);
    int64_t tod = rem_euclid(t, 86400);
    int64_t h = tod / 3600;
    int64_t m = (tod % 3600) / 60;
    int64_t s = tod % 60;
    static const char* kWdays[7] = {"Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"};
    static const char* kMons[12] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    const char* wday = kWdays[static_cast<size_t>(rem_euclid(z, 7))];
    z += 719468;
    int64_t era = div_euclid(z, 146097);
    int64_t doe = z - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t y = yoe + era * 400;
    int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int64_t mp = (5 * doy + 2) / 153;
    int64_t d = doy - (153 * mp + 2) / 5 + 1;
    int64_t mo = mp + (mp < 10 ? 3 : -9);
    y += (mo <= 2 ? 1 : 0);
    const char* mon = kMons[static_cast<size_t>(mo - 1)];
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%s, %02lld %s %lld %02lld:%02lld:%02lld GMT",
                  wday, (long long)d, mon, (long long)y, (long long)h, (long long)m, (long long)s);
    return std::string(buf);
}

namespace {

int urandom_fd() {
    static int fd = []() {
        return ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    }();
    return fd;
}

struct Xoshiro256ss {
    uint64_t s[4]{};
    bool seeded = false;

    static inline uint64_t rotl(uint64_t x, int k) {
        return (x << k) | (x >> (64 - k));
    }

    void ensure_seeded() {
        if (seeded) return;
        random_bytes(reinterpret_cast<uint8_t*>(s), sizeof(s));
        if ((s[0] | s[1] | s[2] | s[3]) == 0) {
            s[0] = 0x9e3779b97f4a7c15ULL;
            s[1] = 0xbf58476d1ce4e5b9ULL;
            s[2] = 0x94d049bb133111ebULL;
            s[3] = now_ms() ^ static_cast<uint64_t>(::getpid());
        }
        seeded = true;
    }

    uint64_t next() {
        ensure_seeded();
        const uint64_t result = rotl(s[1] * 5, 7) * 9;
        const uint64_t t = s[1] << 17;
        s[2] ^= s[0];
        s[3] ^= s[1];
        s[1] ^= s[2];
        s[0] ^= s[3];
        s[2] ^= t;
        s[3] = rotl(s[3], 45);
        return result;
    }
};

thread_local Xoshiro256ss tl_rng;

} // namespace

void random_bytes(uint8_t* out, size_t len) {
    int fd = urandom_fd();
    size_t got = 0;
    if (fd >= 0) {
        while (got < len) {
            ssize_t n = ::read(fd, out + got, len - got);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            got += static_cast<size_t>(n);
        }
    }
    if (got < len) {
        uint64_t s = now_ms() ^ reinterpret_cast<uintptr_t>(out) ^ static_cast<uint64_t>(::getpid());
        for (size_t i = got; i < len; ++i) {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            out[i] = static_cast<uint8_t>(s & 0xFF);
        }
    }
}

void fast_random_bytes(uint8_t* out, size_t len) {
    size_t i = 0;
    while (i + 8 <= len) {
        uint64_t v = tl_rng.next();
        std::memcpy(out + i, &v, 8);
        i += 8;
    }
    if (i < len) {
        uint64_t v = tl_rng.next();
        std::memcpy(out + i, &v, len - i);
    }
}

uint64_t random_u64() {
    return tl_rng.next();
}

std::string rand_lower(size_t n) {
    uint8_t stack_buf[64];
    std::vector<uint8_t> heap_buf;
    uint8_t* buf = stack_buf;
    if (n > sizeof(stack_buf)) {
        heap_buf.resize(n);
        buf = heap_buf.data();
    }
    fast_random_bytes(buf, n);
    std::string out;
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        out.push_back(static_cast<char>('a' + (buf[i] % 26)));
    }
    return out;
}

std::string uuid_v4() {
    uint8_t b[16];
    fast_random_bytes(b, 16);
    b[6] = static_cast<uint8_t>((b[6] & 0x0F) | 0x40);
    b[8] = static_cast<uint8_t>((b[8] & 0x3F) | 0x80);
    char buf[37];
    std::snprintf(buf, sizeof(buf),
                  "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                  b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                  b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return std::string(buf, 36);
}

std::string uuid_v4_simple() {
    uint8_t b[16];
    fast_random_bytes(b, 16);
    b[6] = static_cast<uint8_t>((b[6] & 0x0F) | 0x40);
    b[8] = static_cast<uint8_t>((b[8] & 0x3F) | 0x80);
    return hex_encode(b, 16, false);
}

std::string hex_encode(const uint8_t* data, size_t len, bool upper) {
    const char* digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(digits[data[i] >> 4]);
        out.push_back(digits[data[i] & 0x0F]);
    }
    return out;
}

std::string hex_encode(const std::vector<uint8_t>& data, bool upper) {
    return hex_encode(data.data(), data.size(), upper);
}

std::string base64_encode(const uint8_t* data, size_t len) {
    static const char* kTbl =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    size_t i = 0;
    while (i + 3 <= len) {
        uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                     (static_cast<uint32_t>(data[i + 1]) << 8) |
                     static_cast<uint32_t>(data[i + 2]);
        out.push_back(kTbl[(v >> 18) & 0x3F]);
        out.push_back(kTbl[(v >> 12) & 0x3F]);
        out.push_back(kTbl[(v >> 6) & 0x3F]);
        out.push_back(kTbl[v & 0x3F]);
        i += 3;
    }
    if (i < len) {
        uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        if (i + 1 < len) {
            v |= static_cast<uint32_t>(data[i + 1]) << 8;
        }
        out.push_back(kTbl[(v >> 18) & 0x3F]);
        out.push_back(kTbl[(v >> 12) & 0x3F]);
        out.push_back((i + 1 < len) ? kTbl[(v >> 6) & 0x3F] : '=');
        out.push_back('=');
    }
    return out;
}

std::string base64_encode(const std::vector<uint8_t>& data) {
    return base64_encode(data.data(), data.size());
}

std::string base64_encode(std::string_view s) {
    return base64_encode(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

std::optional<std::vector<uint8_t>> base64_decode(std::string_view s) {
    static constexpr auto kDec = []() {
        std::array<int8_t, 256> t{};
        for (auto& x : t) x = -1;
        for (int c = 'A'; c <= 'Z'; ++c) t[static_cast<size_t>(c)] = static_cast<int8_t>(c - 'A');
        for (int c = 'a'; c <= 'z'; ++c) t[static_cast<size_t>(c)] = static_cast<int8_t>(c - 'a' + 26);
        for (int c = '0'; c <= '9'; ++c) t[static_cast<size_t>(c)] = static_cast<int8_t>(c - '0' + 52);
        t['+'] = 62; t['-'] = 62;
        t['/'] = 63; t['_'] = 63;
        t[' '] = -2; t['\t'] = -2; t['\r'] = -2; t['\n'] = -2;
        t['='] = -3;
        return t;
    }();
    std::vector<uint8_t> out;
    out.reserve((s.size() * 3) / 4);
    uint32_t acc = 0;
    int bits = 0;
    bool pad = false;
    for (unsigned char c : s) {
        int8_t v = kDec[c];
        if (v >= 0) {
            if (pad) return std::nullopt;
            acc = (acc << 6) | static_cast<uint32_t>(v);
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                out.push_back(static_cast<uint8_t>((acc >> bits) & 0xFF));
            }
        } else if (v == -2) {
            continue;
        } else if (v == -3) {
            pad = true;
        } else {
            return std::nullopt;
        }
    }
    return out;
}

std::string url_encode(std::string_view s) {
    static const char* kHex = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size() + 16);
    for (unsigned char b : s) {
        if ((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') ||
            (b >= '0' && b <= '9') || b == '-' || b == '_' || b == '.' || b == '~') {
            out.push_back(static_cast<char>(b));
        } else {
            out.push_back('%');
            out.push_back(kHex[b >> 4]);
            out.push_back(kHex[b & 0x0F]);
        }
    }
    return out;
}

std::string url_decode(std::string_view s) {
    auto hex = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size()) {
            int hi = hex(s[i + 1]);
            int lo = hex(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        } else if (s[i] == '+') {
            out.push_back(' ');
            continue;
        }
        out.push_back(s[i]);
    }
    return out;
}

std::map<std::string, std::string> parse_query_string(std::string_view query) {
    std::map<std::string, std::string> out;
    if (!query.empty() && query.front() == '?') query.remove_prefix(1);
    size_t pos = 0;
    while (pos < query.size()) {
        auto amp = query.find('&', pos);
        auto part = (amp == std::string_view::npos) ? query.substr(pos) : query.substr(pos, amp - pos);
        if (!part.empty()) {
            auto eq = part.find('=');
            if (eq == std::string_view::npos) {
                out[url_decode(part)] = "";
            } else {
                out[url_decode(part.substr(0, eq))] = url_decode(part.substr(eq + 1));
            }
        }
        if (amp == std::string_view::npos) break;
        pos = amp + 1;
    }
    return out;
}

std::string to_lower_ascii(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
    }
    return out;
}

std::string to_upper_ascii(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - ('a' - 'A'));
    }
    return out;
}

std::string trim_ascii(std::string_view s) {
    size_t a = 0;
    while (a < s.size() && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) {
        ++a;
    }
    size_t b = s.size();
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) {
        --b;
    }
    return std::string(s.substr(a, b - a));
}

std::optional<std::vector<uint8_t>> read_file_bytes(const std::filesystem::path& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) return std::nullopt;
    auto sz = f.tellg();
    if (sz < 0) return std::nullopt;
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    f.seekg(0, std::ios::beg);
    if (sz > 0 && !f.read(reinterpret_cast<char*>(buf.data()), sz)) {
        return std::nullopt;
    }
    return buf;
}

bool write_file_bytes(const std::filesystem::path& path, const void* data, size_t len) {
    std::error_code ec;
    if (path.has_parent_path()) {
        std::filesystem::create_directories(path.parent_path(), ec);
    }
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    if (len > 0) {
        f.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len));
    }
    return static_cast<bool>(f);
}

bool write_file_string(const std::filesystem::path& path, std::string_view s) {
    return write_file_bytes(path, s.data(), s.size());
}

std::vector<uint32_t> utf8_decode(std::string_view s) {
    std::vector<uint32_t> out;
    out.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        uint8_t c = static_cast<uint8_t>(s[i]);
        if (c < 0x80) {
            out.push_back(c);
            i += 1;
        } else if ((c & 0xE0) == 0xC0 && i + 1 < s.size()) {
            uint32_t cp = ((c & 0x1F) << 6) | (static_cast<uint8_t>(s[i + 1]) & 0x3F);
            out.push_back(cp);
            i += 2;
        } else if ((c & 0xF0) == 0xE0 && i + 2 < s.size()) {
            uint32_t cp = ((c & 0x0F) << 12) |
                          ((static_cast<uint8_t>(s[i + 1]) & 0x3F) << 6) |
                          (static_cast<uint8_t>(s[i + 2]) & 0x3F);
            out.push_back(cp);
            i += 3;
        } else if ((c & 0xF8) == 0xF0 && i + 3 < s.size()) {
            uint32_t cp = ((c & 0x07) << 18) |
                          ((static_cast<uint8_t>(s[i + 1]) & 0x3F) << 12) |
                          ((static_cast<uint8_t>(s[i + 2]) & 0x3F) << 6) |
                          (static_cast<uint8_t>(s[i + 3]) & 0x3F);
            out.push_back(cp);
            i += 4;
        } else {
            out.push_back(0xFFFD);
            i += 1;
        }
    }
    return out;
}

void utf8_append(std::string& out, uint32_t cp) {
    if (cp < 0x80) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
        out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

std::string utf8_take_chars(std::string_view s, size_t max_chars) {
    auto cps = utf8_decode(s);
    std::string out;
    size_t n = std::min(cps.size(), max_chars);
    for (size_t i = 0; i < n; ++i) {
        utf8_append(out, cps[i]);
    }
    return out;
}

std::string join_sentences(const std::vector<std::string>& parts) {
    std::string out;
    std::optional<uint32_t> last_cp;
    for (const auto& t : parts) {
        if (t.empty()) continue;
        auto cps = utf8_decode(t);
        if (cps.empty()) continue;
        if (last_cp.has_value() && !is_cjk(*last_cp) && !is_cjk(cps.front())) {
            out.push_back(' ');
        }
        out.append(t);
        last_cp = cps.back();
    }
    return out;
}

bool is_punct(uint32_t cp) {
    // ",.!?;:\"'()[]，。！？；：、“”‘’（）【】《》〈〉「」『』…—～·・"
    switch (cp) {
        case ',': case '.': case '!': case '?': case ';': case ':':
        case '"': case '\'': case '(': case ')': case '[': case ']':
        case 0xFF0C: // ，
        case 0x3002: // 。
        case 0xFF01: // ！
        case 0xFF1F: // ？
        case 0xFF1B: // ；
        case 0xFF1A: // ：
        case 0x3001: // 、
        case 0x201C: // “
        case 0x201D: // ”
        case 0x2018: // ‘
        case 0x2019: // ’
        case 0xFF08: // （
        case 0xFF09: // ）
        case 0x3010: // 【
        case 0x3011: // 】
        case 0x300A: // 《
        case 0x300B: // 》
        case 0x3008: // 〈
        case 0x3009: // 〉
        case 0x300C: // 「
        case 0x300D: // 」
        case 0x300E: // 『
        case 0x300F: // 』
        case 0x2026: // …
        case 0x2014: // —
        case 0xFF5E: // ～
        case 0x00B7: // ·
        case 0x30FB: // ・
            return true;
        default:
            return false;
    }
}

std::string strip_punctuation(std::string_view text) {
    auto chars = utf8_decode(text);
    std::vector<uint32_t> out;
    out.reserve(chars.size());
    bool gap = false;
    for (size_t i = 0; i < chars.size(); ++i) {
        uint32_t c = chars[i];
        std::optional<uint32_t> prev = (i > 0) ? std::optional<uint32_t>(chars[i - 1]) : std::nullopt;
        if (is_punct(c) && !kept_punct(prev, c, chars, i + 1)) {
            gap = true;
        } else if (is_unicode_whitespace(c)) {
            if (!out.empty() && out.back() != ' ') {
                out.push_back(' ');
            }
        } else {
            if (gap && !out.empty() && out.back() != ' ' && !is_cjk(out.back()) && !is_cjk(c)) {
                out.push_back(' ');
            }
            gap = false;
            out.push_back(c);
        }
    }
    while (!out.empty() && is_unicode_whitespace(out.back())) {
        out.pop_back();
    }
    std::string res;
    res.reserve(text.size());
    for (uint32_t cp : out) {
        utf8_append(res, cp);
    }
    return res;
}

std::string strip_trailing_punctuation(std::string_view text) {
    auto chars = utf8_decode(text);
    size_t body_len = chars.size();
    while (body_len > 0 && is_unicode_whitespace(chars[body_len - 1])) {
        --body_len;
    }
    std::optional<size_t> cut;
    for (size_t i = body_len; i > 0; --i) {
        uint32_t c = chars[i - 1];
        if (is_terminal(c)) {
            cut = i - 1;
        } else if (!is_closer(c)) {
            break;
        }
    }
    if (!cut.has_value()) {
        return std::string(text);
    }
    std::string out;
    out.reserve(text.size());
    for (size_t i = 0; i < *cut; ++i) {
        utf8_append(out, chars[i]);
    }
    return out;
}

std::string apply_punctuation_mode(PunctuationMode mode, std::string_view text) {
    switch (mode) {
        case PunctuationMode::Keep:
            return std::string(text);
        case PunctuationMode::Trailing:
            return strip_trailing_punctuation(text);
        case PunctuationMode::Strip:
            return strip_punctuation(text);
    }
    return std::string(text);
}

PunctuationMode punctuation_mode_from_legacy_strip(bool strip) {
    return strip ? PunctuationMode::Strip : PunctuationMode::Keep;
}

} // namespace vk
