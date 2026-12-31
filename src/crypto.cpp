#include "crypto.hpp"
#include "pb.hpp"
#include "util.hpp"

#include <mbedtls/aes.h>
#include <mbedtls/md5.h>
#include <mbedtls/sha1.h>
#include <mbedtls/sha256.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>

namespace vk::crypto {

namespace {

static constexpr uint8_t kEmptyByte = 0;

// Precomputed 256-entry IEEE 802.3 CRC-32 table
static constexpr std::array<uint32_t, 256> kCrc32Table = []() {
    std::array<uint32_t, 256> t{};
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t c = i;
        for (int j = 0; j < 8; ++j) {
            c = (c >> 1) ^ (0xEDB88320u & (~(c & 1u) + 1u));
        }
        t[i] = c;
    }
    return t;
}();

// ============================================================
// Deflate bit writer + fixed Huffman tables (RFC 1951)
// ============================================================
struct BitWriter {
    std::vector<uint8_t> out;
    uint32_t acc = 0;
    int bits = 0;

    void write_bits(uint32_t val, int n) {
        acc |= (val << bits);
        bits += n;
        while (bits >= 8) {
            out.push_back(static_cast<uint8_t>(acc & 0xFF));
            acc >>= 8;
            bits -= 8;
        }
    }

    void write_huff(uint32_t code, int len) {
        // Huffman codes in DEFLATE are written MSB-first
        uint32_t rev = 0;
        for (int i = 0; i < len; ++i) {
            rev = (rev << 1) | ((code >> i) & 1);
        }
        write_bits(rev, len);
    }

    void write_litlen(int sym) {
        if (sym <= 143) {
            write_huff(0x30u + static_cast<uint32_t>(sym), 8);
        } else if (sym <= 255) {
            write_huff(0x190u + static_cast<uint32_t>(sym - 144), 9);
        } else if (sym <= 279) {
            write_huff(static_cast<uint32_t>(sym - 256), 7);
        } else {
            write_huff(0xC0u + static_cast<uint32_t>(sym - 280), 8);
        }
    }

    void flush() {
        if (bits > 0) {
            out.push_back(static_cast<uint8_t>(acc & 0xFF));
            acc = 0;
            bits = 0;
        }
    }
};

} // namespace

// ============================================================
// MD5 / SHA-1 / SHA-256 / HMAC / AES (backed by linked mbedTLS)
// ============================================================
std::array<uint8_t, 16> md5(const uint8_t* data, size_t len) {
    std::array<uint8_t, 16> out{};
    mbedtls_md5(len > 0 ? data : &kEmptyByte, len, out.data());
    return out;
}

std::array<uint8_t, 16> md5(const std::vector<uint8_t>& data) {
    return md5(data.data(), data.size());
}

std::string md5_upper_hex(const uint8_t* data, size_t len) {
    auto d = md5(data, len);
    return hex_encode(d.data(), d.size(), true);
}

std::string md5_upper_hex(const std::vector<uint8_t>& data) {
    return md5_upper_hex(data.data(), data.size());
}

std::string md5_upper_hex(std::string_view s) {
    return md5_upper_hex(reinterpret_cast<const uint8_t*>(s.data()), s.size());
}

std::array<uint8_t, 20> sha1(const uint8_t* data, size_t len) {
    std::array<uint8_t, 20> out{};
    mbedtls_sha1(len > 0 ? data : &kEmptyByte, len, out.data());
    return out;
}

std::array<uint8_t, 32> sha256(const uint8_t* data, size_t len) {
    std::array<uint8_t, 32> out{};
    mbedtls_sha256(len > 0 ? data : &kEmptyByte, len, out.data(), 0);
    return out;
}

std::array<uint8_t, 20> hmac_sha1(const uint8_t* key, size_t key_len,
                                  const uint8_t* data, size_t data_len) {
    uint8_t k[64]{};
    if (key_len > 64) {
        auto h = sha1(key, key_len);
        std::memcpy(k, h.data(), 20);
    } else if (key_len > 0) {
        std::memcpy(k, key, key_len);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; ++i) {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }

    uint8_t ih[20];
    mbedtls_sha1_context ctx;
    mbedtls_sha1_init(&ctx);
    mbedtls_sha1_starts(&ctx);
    mbedtls_sha1_update(&ctx, ipad, 64);
    if (data_len > 0) mbedtls_sha1_update(&ctx, data, data_len);
    mbedtls_sha1_finish(&ctx, ih);

    std::array<uint8_t, 20> out{};
    mbedtls_sha1_starts(&ctx);
    mbedtls_sha1_update(&ctx, opad, 64);
    mbedtls_sha1_update(&ctx, ih, 20);
    mbedtls_sha1_finish(&ctx, out.data());
    mbedtls_sha1_free(&ctx);
    return out;
}

std::array<uint8_t, 32> hmac_sha256(const uint8_t* key, size_t key_len,
                                    const uint8_t* data, size_t data_len) {
    uint8_t k[64]{};
    if (key_len > 64) {
        auto h = sha256(key, key_len);
        std::memcpy(k, h.data(), 32);
    } else if (key_len > 0) {
        std::memcpy(k, key, key_len);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; ++i) {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }

    uint8_t ih[32];
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    mbedtls_sha256_starts(&ctx, 0);
    mbedtls_sha256_update(&ctx, ipad, 64);
    if (data_len > 0) mbedtls_sha256_update(&ctx, data, data_len);
    mbedtls_sha256_finish(&ctx, ih);

    std::array<uint8_t, 32> out{};
    mbedtls_sha256_starts(&ctx, 0);
    mbedtls_sha256_update(&ctx, opad, 64);
    mbedtls_sha256_update(&ctx, ih, 32);
    mbedtls_sha256_finish(&ctx, out.data());
    mbedtls_sha256_free(&ctx);
    return out;
}

std::vector<uint8_t> aes256_ecb_encrypt_pkcs7(const uint8_t key[32],
                                              const uint8_t* data, size_t len) {
    size_t pad = 16 - (len % 16);
    std::vector<uint8_t> out(len + pad);
    if (len > 0) std::memcpy(out.data(), data, len);
    std::memset(out.data() + len, static_cast<int>(pad), pad);

    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    mbedtls_aes_setkey_enc(&ctx, key, 256);
    for (size_t off = 0; off < out.size(); off += 16) {
        mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_ENCRYPT, out.data() + off, out.data() + off);
    }
    mbedtls_aes_free(&ctx);
    return out;
}

std::vector<uint8_t> aes256_ecb_decrypt_pkcs7(const uint8_t key[32],
                                              const uint8_t* data, size_t len) {
    if (len == 0 || (len % 16) != 0) {
        throw std::runtime_error("AES 解密失败");
    }
    std::vector<uint8_t> out(len);
    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    mbedtls_aes_setkey_dec(&ctx, key, 256);
    for (size_t off = 0; off < len; off += 16) {
        mbedtls_aes_crypt_ecb(&ctx, MBEDTLS_AES_DECRYPT, data + off, out.data() + off);
    }
    mbedtls_aes_free(&ctx);

    uint8_t pad = out.back();
    if (pad == 0 || pad > 16 || pad > out.size()) {
        throw std::runtime_error("AES 解密失败");
    }
    for (size_t i = out.size() - pad; i < out.size(); ++i) {
        if (out[i] != pad) {
            throw std::runtime_error("AES 解密失败");
        }
    }
    out.resize(out.size() - pad);
    return out;
}

std::vector<uint8_t> aes128_cbc_encrypt_pkcs7(const uint8_t key[16],
                                              const uint8_t iv[16],
                                              const uint8_t* data, size_t len) {
    size_t pad = 16 - (len % 16);
    std::vector<uint8_t> out(len + pad);
    if (len > 0) std::memcpy(out.data(), data, len);
    std::memset(out.data() + len, static_cast<int>(pad), pad);

    uint8_t iv_mut[16];
    std::memcpy(iv_mut, iv, 16);
    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);
    mbedtls_aes_setkey_enc(&ctx, key, 128);
    mbedtls_aes_crypt_cbc(&ctx, MBEDTLS_AES_ENCRYPT, out.size(), iv_mut, out.data(), out.data());
    mbedtls_aes_free(&ctx);
    return out;
}

// ============================================================
// CRC-32 (IEEE 802.3, table-driven)
// ============================================================
uint32_t crc32(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc = (crc >> 8) ^ kCrc32Table[(crc ^ data[i]) & 0xFFu];
    }
    return ~crc;
}

// ============================================================
// RFC 1951 Raw Deflate (Fixed Huffman + hash-chained LZ77)
// ============================================================
std::vector<uint8_t> deflate_raw(const uint8_t* data, size_t len) {
    static constexpr uint16_t kLenBase[29] = {
        3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,
        35,43,51,59,67,83,99,115,131,163,195,227,258
    };
    static constexpr uint8_t kLenExtra[29] = {
        0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,
        3,3,3,3,4,4,4,4,5,5,5,5,0
    };
    static constexpr uint16_t kDistBase[30] = {
        1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,
        257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577
    };
    static constexpr uint8_t kDistExtra[30] = {
        0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,
        7,7,8,8,9,9,10,10,11,11,12,12,13,13
    };

    BitWriter bw;
    bw.out.reserve(len / 2 + 16);
    // BFINAL=1, BTYPE=01 (fixed Huffman)
    bw.write_bits(1, 1);
    bw.write_bits(1, 2);

    constexpr size_t kHashBits = 12;
    constexpr size_t kHashSize = 1u << kHashBits;
    constexpr size_t kWinSize = 32768;
    constexpr size_t kWinMask = kWinSize - 1;
    std::array<int32_t, kHashSize> head;
    head.fill(-1);
    std::vector<int32_t> prev(std::min<size_t>(len, kWinSize), -1);

    auto hash3 = [&](size_t pos) -> size_t {
        uint32_t v = (static_cast<uint32_t>(data[pos]) << 16) |
                     (static_cast<uint32_t>(data[pos + 1]) << 8) |
                     static_cast<uint32_t>(data[pos + 2]);
        return ((v * 2654435761u) >> (32 - kHashBits)) & (kHashSize - 1);
    };
    auto insert_pos = [&](size_t pos) -> int32_t {
        size_t h = hash3(pos);
        int32_t old = head[h];
        prev[pos & kWinMask] = old;
        head[h] = static_cast<int32_t>(pos);
        return old;
    };

    size_t i = 0;
    while (i < len) {
        size_t best_len = 0;
        size_t best_dist = 0;
        size_t max_len = std::min<size_t>(len - i, 258);
        if (max_len >= 3) {
            int32_t cand = insert_pos(i);
            int chain_limit = 32;
            while (cand >= 0 && chain_limit-- > 0) {
                size_t cpos = static_cast<size_t>(cand);
                size_t dist = i - cpos;
                if (dist == 0 || dist > kWinSize) break;
                if (data[cpos] == data[i] && data[cpos + 1] == data[i + 1] &&
                    data[cpos + 2] == data[i + 2]) {
                    size_t l = 3;
                    while (l < max_len && data[cpos + l] == data[i + l]) ++l;
                    if (l > best_len) {
                        best_len = l;
                        best_dist = dist;
                        if (l == max_len) break;
                    }
                }
                cand = prev[cpos & kWinMask];
            }
        }

        if (best_len >= 3) {
            int lcode = 0;
            for (int c = 28; c >= 0; --c) {
                if (best_len >= kLenBase[c]) {
                    lcode = c;
                    break;
                }
            }
            bw.write_litlen(257 + lcode);
            if (kLenExtra[lcode] > 0) {
                bw.write_bits(static_cast<uint32_t>(best_len - kLenBase[lcode]), kLenExtra[lcode]);
            }
            int dcode = 0;
            for (int c = 29; c >= 0; --c) {
                if (best_dist >= kDistBase[c]) {
                    dcode = c;
                    break;
                }
            }
            bw.write_huff(static_cast<uint32_t>(dcode), 5);
            if (kDistExtra[dcode] > 0) {
                bw.write_bits(static_cast<uint32_t>(best_dist - kDistBase[dcode]), kDistExtra[dcode]);
            }
            for (size_t k = 1; k < best_len && i + k + 2 < len; ++k) {
                insert_pos(i + k);
            }
            i += best_len;
        } else {
            bw.write_litlen(data[i]);
            ++i;
        }
    }

    bw.write_litlen(256); // EOB
    bw.flush();
    return bw.out;
}

// ============================================================
// Snappy (matching wetype.rs)
// ============================================================
namespace snappy {

std::vector<uint8_t> compress(const uint8_t* data, size_t len) {
    std::vector<uint8_t> out;
    pb::uvarint(out, len);
    size_t i = 0;
    while (i < len) {
        size_t chunk = std::min<size_t>(60, len - i);
        out.push_back(static_cast<uint8_t>((chunk - 1) << 2));
        out.insert(out.end(), data + i, data + i + chunk);
        i += chunk;
    }
    return out;
}

std::vector<uint8_t> decompress(const uint8_t* buf, size_t len) {
    size_t i = 0;
    size_t length = static_cast<size_t>(pb::read_varint(buf, len, i));
    if (length > 64 * 1024 * 1024) {
        throw std::runtime_error("snappy 长度过大");
    }
    std::vector<uint8_t> out;
    out.reserve(length);

    auto read_byte = [&]() -> size_t {
        if (i >= len) throw std::runtime_error("snappy 截断");
        return buf[i++];
    };
    auto copy = [&](size_t off, size_t n) {
        if (off == 0 || off > out.size() || out.size() + n > length) {
            throw std::runtime_error("snappy 复制越界");
        }
        for (size_t k = 0; k < n; ++k) {
            out.push_back(out[out.size() - off]);
        }
    };

    while (i < len) {
        size_t tag = read_byte();
        switch (tag & 3) {
            case 0: {
                size_t n = tag >> 2;
                if (n >= 60) {
                    size_t width = n - 59;
                    n = 0;
                    for (size_t k = 0; k < width; ++k) {
                        n |= read_byte() << (8 * k);
                    }
                }
                n += 1;
                if (i + n > len || out.size() + n > length) {
                    throw std::runtime_error("snappy 字面量越界");
                }
                out.insert(out.end(), buf + i, buf + i + n);
                i += n;
                break;
            }
            case 1: {
                size_t lo = read_byte();
                copy(((tag >> 5) << 8) | lo, ((tag >> 2) & 7) + 4);
                break;
            }
            case 2: {
                size_t lo = read_byte();
                size_t hi = read_byte();
                copy(lo | (hi << 8), (tag >> 2) + 1);
                break;
            }
            default: {
                size_t off = 0;
                for (size_t k = 0; k < 4; ++k) {
                    off |= read_byte() << (8 * k);
                }
                copy(off, (tag >> 2) + 1);
                break;
            }
        }
    }
    if (out.size() != length) {
        throw std::runtime_error("snappy 长度不符");
    }
    return out;
}

} // namespace snappy

// ============================================================
// secp128r1 ECDH (exact port of wetype.rs)
// ============================================================
namespace secp128r1 {

namespace {

constexpr u128 make_u128(uint64_t hi, uint64_t lo) {
    return (static_cast<u128>(hi) << 64) | static_cast<u128>(lo);
}

constexpr u128 P = make_u128(0xFFFFFFFDFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL);
constexpr u128 A = make_u128(0xFFFFFFFDFFFFFFFFULL, 0xFFFFFFFFFFFFFFFCULL);
constexpr u128 N = make_u128(0xFFFFFFFE00000000ULL, 0x75A30D1B9038A115ULL);
constexpr u128 GX = make_u128(0x161FF7528B899B2DULL, 0x0C28607CA52C5B86ULL);
constexpr u128 GY = make_u128(0xCF5AC8395BAFEB13ULL, 0xC02DA292DDED7A83ULL);

struct Point {
    bool inf = true;
    u128 x = 0;
    u128 y = 0;
};

std::pair<u128, u128> mul_wide(u128 a, u128 b) {
    constexpr u128 m = 0xFFFFFFFFFFFFFFFFULL;
    u128 a1 = a >> 64, a0 = a & m;
    u128 b1 = b >> 64, b0 = b & m;
    u128 p00 = a0 * b0;
    u128 p01 = a0 * b1;
    u128 p10 = a1 * b0;
    u128 p11 = a1 * b1;
    u128 mid = (p00 >> 64) + (p01 & m) + (p10 & m);
    u128 lo = (p00 & m) | (mid << 64);
    u128 hi = p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64);
    return {hi, lo};
}

u128 mod_mul(u128 x, u128 y) {
    auto [hi, lo] = mul_wide(x, y);
    constexpr u128 fold = (static_cast<u128>(1) << 97) + 1;
    while (hi != 0) {
        auto [h2, l2] = mul_wide(hi, fold);
        u128 s = lo + l2;
        u128 carry = (s < lo) ? 1 : 0;
        lo = s;
        hi = h2 + carry;
    }
    while (lo >= P) lo -= P;
    return lo;
}

u128 mod_add(u128 x, u128 y) {
    u128 s = x + y;
    bool overflow = (s < x);
    if (overflow || s >= P) return s - P;
    return s;
}

u128 mod_sub(u128 x, u128 y) {
    if (x >= y) return x - y;
    return x + (P - y);
}

u128 mod_inv(u128 x) {
    u128 r = 1;
    u128 b = x % P;
    u128 e = P - 2;
    while (e > 0) {
        if (e & 1) r = mod_mul(r, b);
        b = mod_mul(b, b);
        e >>= 1;
    }
    return r;
}

Point add_points(Point p1, Point p2) {
    if (p1.inf) return p2;
    if (p2.inf) return p1;
    if (p1.x == p2.x && mod_add(p1.y, p2.y) == 0) {
        return Point{};
    }
    u128 slope;
    if (p1.x == p2.x && p1.y == p2.y) {
        slope = mod_mul(mod_add(mod_mul(3, mod_mul(p1.x, p1.x)), A), mod_inv(mod_mul(2, p1.y)));
    } else {
        slope = mod_mul(mod_sub(p2.y, p1.y), mod_inv(mod_sub(p2.x, p1.x)));
    }
    u128 x3 = mod_sub(mod_sub(mod_mul(slope, slope), p1.x), p2.x);
    u128 y3 = mod_sub(mod_mul(slope, mod_sub(p1.x, x3)), p1.y);
    return Point{false, x3, y3};
}

Point multiply(u128 k, Point pt) {
    Point r{};
    Point addend = pt;
    while (k > 0) {
        if (k & 1) r = add_points(r, addend);
        addend = add_points(addend, addend);
        k >>= 1;
    }
    return r;
}

std::string u128_hex_upper(u128 v) {
    uint8_t bytes[16];
    for (int i = 15; i >= 0; --i) {
        bytes[i] = static_cast<uint8_t>(v & 0xFF);
        v >>= 8;
    }
    return hex_encode(bytes, 16, true);
}

bool parse_hex_u128(std::string_view s, u128& out) {
    if (s.size() != 32) return false;
    u128 v = 0;
    for (char c : s) {
        v <<= 4;
        if (c >= '0' && c <= '9') v |= static_cast<u128>(c - '0');
        else if (c >= 'a' && c <= 'f') v |= static_cast<u128>(10 + c - 'a');
        else if (c >= 'A' && c <= 'F') v |= static_cast<u128>(10 + c - 'A');
        else return false;
    }
    out = v;
    return true;
}

} // namespace

std::pair<u128, std::string> keypair() {
    Point G{false, GX, GY};
    while (true) {
        uint8_t raw[16];
        random_bytes(raw, 16);
        u128 k = 0;
        for (int i = 0; i < 16; ++i) k = (k << 8) | raw[i];
        k = (k % (N - 1)) + 1;
        Point pub = multiply(k, G);
        if (!pub.inf) {
            return {k, "04" + u128_hex_upper(pub.x) + u128_hex_upper(pub.y)};
        }
    }
}

std::string shared_x(u128 priv_k, std::string_view pub_hex) {
    if (pub_hex.size() != 66 || pub_hex[0] != '0' || pub_hex[1] != '4') {
        throw std::runtime_error("微信服务端公钥无效");
    }
    u128 x = 0, y = 0;
    if (!parse_hex_u128(pub_hex.substr(2, 32), x) ||
        !parse_hex_u128(pub_hex.substr(34, 32), y)) {
        throw std::runtime_error("微信服务端公钥无效");
    }
    Point p = multiply(priv_k, Point{false, x, y});
    if (p.inf) {
        throw std::runtime_error("微信服务端公钥无效");
    }
    return u128_hex_upper(p.x);
}

} // namespace secp128r1

} // namespace vk::crypto
