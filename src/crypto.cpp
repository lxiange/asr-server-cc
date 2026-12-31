#include "crypto.hpp"
#include "pb.hpp"
#include "util.hpp"

#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace vk::crypto {

namespace {

inline uint32_t rotl32(uint32_t x, uint32_t n) { return (x << n) | (x >> (32 - n)); }
inline uint32_t rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

inline uint32_t load_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline void store_le32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

inline uint32_t load_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

inline void store_be32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[3] = static_cast<uint8_t>(v & 0xFF);
}

// ============================================================
// AES S-box & Inv S-box
// ============================================================
static constexpr uint8_t kSbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static constexpr uint8_t kInvSbox[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};

static constexpr uint8_t kRcon[11] = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

inline uint8_t xtime(uint8_t x) {
    return static_cast<uint8_t>((x << 1) ^ ((x & 0x80) ? 0x1b : 0x00));
}

inline uint8_t gmul(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    for (int i = 0; i < 8; ++i) {
        if (b & 1) p ^= a;
        a = xtime(a);
        b >>= 1;
    }
    return p;
}

void aes_key_expansion(const uint8_t* key, int nk, int nr, uint8_t* rk) {
    std::memcpy(rk, key, static_cast<size_t>(nk * 4));
    uint8_t temp[4];
    int total_words = 4 * (nr + 1);
    for (int i = nk; i < total_words; ++i) {
        std::memcpy(temp, rk + (i - 1) * 4, 4);
        if (i % nk == 0) {
            uint8_t t = temp[0];
            temp[0] = kSbox[temp[1]] ^ kRcon[i / nk];
            temp[1] = kSbox[temp[2]];
            temp[2] = kSbox[temp[3]];
            temp[3] = kSbox[t];
        } else if (nk > 6 && (i % nk) == 4) {
            for (int j = 0; j < 4; ++j) temp[j] = kSbox[temp[j]];
        }
        for (int j = 0; j < 4; ++j) {
            rk[i * 4 + j] = rk[(i - nk) * 4 + j] ^ temp[j];
        }
    }
}

void aes_add_round_key(uint8_t s[16], const uint8_t* rk) {
    for (int i = 0; i < 16; ++i) s[i] ^= rk[i];
}

void aes_encrypt_block(const uint8_t in[16], uint8_t out[16], const uint8_t* rk, int nr) {
    uint8_t s[16];
    std::memcpy(s, in, 16);
    aes_add_round_key(s, rk);
    for (int round = 1; round <= nr; ++round) {
        for (int i = 0; i < 16; ++i) s[i] = kSbox[s[i]];
        // ShiftRows (column-major: index = col*4 + row)
        uint8_t t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
        std::swap(s[2], s[10]); std::swap(s[6], s[14]);
        t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
        if (round < nr) {
            for (int c = 0; c < 4; ++c) {
                uint8_t* col = s + c * 4;
                uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
                uint8_t xr = a0 ^ a1 ^ a2 ^ a3;
                col[0] ^= xr ^ xtime(a0 ^ a1);
                col[1] ^= xr ^ xtime(a1 ^ a2);
                col[2] ^= xr ^ xtime(a2 ^ a3);
                col[3] ^= xr ^ xtime(a3 ^ a0);
            }
        }
        aes_add_round_key(s, rk + round * 16);
    }
    std::memcpy(out, s, 16);
}

void aes_decrypt_block(const uint8_t in[16], uint8_t out[16], const uint8_t* rk, int nr) {
    uint8_t s[16];
    std::memcpy(s, in, 16);
    aes_add_round_key(s, rk + nr * 16);
    for (int round = nr - 1; round >= 0; --round) {
        // InvShiftRows
        uint8_t t = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = t;
        std::swap(s[2], s[10]); std::swap(s[6], s[14]);
        t = s[3]; s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = t;
        for (int i = 0; i < 16; ++i) s[i] = kInvSbox[s[i]];
        aes_add_round_key(s, rk + round * 16);
        if (round > 0) {
            for (int c = 0; c < 4; ++c) {
                uint8_t* col = s + c * 4;
                uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
                col[0] = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
                col[1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
                col[2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
                col[3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
            }
        }
    }
    std::memcpy(out, s, 16);
}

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
// MD5 (RFC 1321)
// ============================================================
std::array<uint8_t, 16> md5(const uint8_t* data, size_t len) {
    static constexpr uint32_t kS[64] = {
        7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
        5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
        4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
        6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
    };
    static constexpr uint32_t kK[64] = {
        0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
        0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
        0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
        0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
        0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
        0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
        0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
        0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391
    };

    std::vector<uint8_t> msg(data, data + len);
    msg.push_back(0x80);
    while ((msg.size() % 64) != 56) msg.push_back(0);
    uint64_t bit_len = static_cast<uint64_t>(len) * 8;
    for (int i = 0; i < 8; ++i) msg.push_back(static_cast<uint8_t>((bit_len >> (8 * i)) & 0xFF));

    uint32_t a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
    for (size_t off = 0; off < msg.size(); off += 64) {
        uint32_t M[16];
        for (int j = 0; j < 16; ++j) M[j] = load_le32(msg.data() + off + j * 4);
        uint32_t A = a0, B = b0, C = c0, D = d0;
        for (uint32_t i = 0; i < 64; ++i) {
            uint32_t F = 0, g = 0;
            if (i < 16) { F = (B & C) | ((~B) & D); g = i; }
            else if (i < 32) { F = (D & B) | ((~D) & C); g = (5 * i + 1) % 16; }
            else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
            else { F = C ^ (B | (~D)); g = (7 * i) % 16; }
            F = F + A + kK[i] + M[g];
            A = D;
            D = C;
            C = B;
            B = B + rotl32(F, kS[i]);
        }
        a0 += A; b0 += B; c0 += C; d0 += D;
    }

    std::array<uint8_t, 16> out{};
    store_le32(out.data() + 0, a0);
    store_le32(out.data() + 4, b0);
    store_le32(out.data() + 8, c0);
    store_le32(out.data() + 12, d0);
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

// ============================================================
// SHA-1 (FIPS 180-4)
// ============================================================
std::array<uint8_t, 20> sha1(const uint8_t* data, size_t len) {
    std::vector<uint8_t> msg(data, data + len);
    msg.push_back(0x80);
    while ((msg.size() % 64) != 56) msg.push_back(0);
    uint64_t bit_len = static_cast<uint64_t>(len) * 8;
    for (int i = 7; i >= 0; --i) msg.push_back(static_cast<uint8_t>((bit_len >> (8 * i)) & 0xFF));

    uint32_t h0 = 0x67452301, h1 = 0xEFCDAB89, h2 = 0x98BADCFE, h3 = 0x10325476, h4 = 0xC3D2E1F0;
    for (size_t off = 0; off < msg.size(); off += 64) {
        uint32_t w[80];
        for (int i = 0; i < 16; ++i) w[i] = load_be32(msg.data() + off + i * 4);
        for (int i = 16; i < 80; ++i) w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        uint32_t a = h0, b = h1, c = h2, d = h3, e = h4;
        for (int i = 0; i < 80; ++i) {
            uint32_t f = 0, k = 0;
            if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5A827999; }
            else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
            else { f = b ^ c ^ d; k = 0xCA62C1D6; }
            uint32_t temp = rotl32(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rotl32(b, 30); b = a; a = temp;
        }
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
    }

    std::array<uint8_t, 20> out{};
    store_be32(out.data() + 0, h0);
    store_be32(out.data() + 4, h1);
    store_be32(out.data() + 8, h2);
    store_be32(out.data() + 12, h3);
    store_be32(out.data() + 16, h4);
    return out;
}

// ============================================================
// SHA-256 (FIPS 180-4)
// ============================================================
std::array<uint8_t, 32> sha256(const uint8_t* data, size_t len) {
    static constexpr uint32_t kK[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    };

    std::vector<uint8_t> msg(data, data + len);
    msg.push_back(0x80);
    while ((msg.size() % 64) != 56) msg.push_back(0);
    uint64_t bit_len = static_cast<uint64_t>(len) * 8;
    for (int i = 7; i >= 0; --i) msg.push_back(static_cast<uint8_t>((bit_len >> (8 * i)) & 0xFF));

    uint32_t h[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };

    for (size_t off = 0; off < msg.size(); off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) w[i] = load_be32(msg.data() + off + i * 4);
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = hh + S1 + ch + kK[i] + w[i];
            uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;
            hh = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    std::array<uint8_t, 32> out{};
    for (int i = 0; i < 8; ++i) store_be32(out.data() + i * 4, h[i]);
    return out;
}

std::array<uint8_t, 20> hmac_sha1(const uint8_t* key, size_t key_len,
                                  const uint8_t* data, size_t data_len) {
    uint8_t k[64]{};
    if (key_len > 64) {
        auto h = sha1(key, key_len);
        std::memcpy(k, h.data(), 20);
    } else {
        std::memcpy(k, key, key_len);
    }
    std::vector<uint8_t> inner(64 + data_len);
    for (int i = 0; i < 64; ++i) inner[i] = k[i] ^ 0x36;
    if (data_len > 0) std::memcpy(inner.data() + 64, data, data_len);
    auto ih = sha1(inner.data(), inner.size());

    uint8_t outer[64 + 20];
    for (int i = 0; i < 64; ++i) outer[i] = k[i] ^ 0x5c;
    std::memcpy(outer + 64, ih.data(), 20);
    return sha1(outer, sizeof(outer));
}

std::array<uint8_t, 32> hmac_sha256(const uint8_t* key, size_t key_len,
                                    const uint8_t* data, size_t data_len) {
    uint8_t k[64]{};
    if (key_len > 64) {
        auto h = sha256(key, key_len);
        std::memcpy(k, h.data(), 32);
    } else {
        std::memcpy(k, key, key_len);
    }
    std::vector<uint8_t> inner(64 + data_len);
    for (int i = 0; i < 64; ++i) inner[i] = k[i] ^ 0x36;
    if (data_len > 0) std::memcpy(inner.data() + 64, data, data_len);
    auto ih = sha256(inner.data(), inner.size());

    uint8_t outer[64 + 32];
    for (int i = 0; i < 64; ++i) outer[i] = k[i] ^ 0x5c;
    std::memcpy(outer + 64, ih.data(), 32);
    return sha256(outer, sizeof(outer));
}

std::vector<uint8_t> aes256_ecb_encrypt_pkcs7(const uint8_t key[32],
                                              const uint8_t* data, size_t len) {
    uint8_t rk[240];
    aes_key_expansion(key, 8, 14, rk);
    size_t pad = 16 - (len % 16);
    std::vector<uint8_t> buf(len + pad);
    if (len > 0) std::memcpy(buf.data(), data, len);
    std::memset(buf.data() + len, static_cast<int>(pad), pad);

    std::vector<uint8_t> out(buf.size());
    for (size_t off = 0; off < buf.size(); off += 16) {
        aes_encrypt_block(buf.data() + off, out.data() + off, rk, 14);
    }
    return out;
}

std::vector<uint8_t> aes256_ecb_decrypt_pkcs7(const uint8_t key[32],
                                              const uint8_t* data, size_t len) {
    if (len == 0 || (len % 16) != 0) {
        throw std::runtime_error("AES 解密失败");
    }
    uint8_t rk[240];
    aes_key_expansion(key, 8, 14, rk);
    std::vector<uint8_t> out(len);
    for (size_t off = 0; off < len; off += 16) {
        aes_decrypt_block(data + off, out.data() + off, rk, 14);
    }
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
    uint8_t rk[176];
    aes_key_expansion(key, 4, 10, rk);
    size_t pad = 16 - (len % 16);
    std::vector<uint8_t> buf(len + pad);
    if (len > 0) std::memcpy(buf.data(), data, len);
    std::memset(buf.data() + len, static_cast<int>(pad), pad);

    std::vector<uint8_t> out(buf.size());
    uint8_t prev[16];
    std::memcpy(prev, iv, 16);
    for (size_t off = 0; off < buf.size(); off += 16) {
        uint8_t block[16];
        for (int i = 0; i < 16; ++i) block[i] = buf[off + i] ^ prev[i];
        aes_encrypt_block(block, out.data() + off, rk, 10);
        std::memcpy(prev, out.data() + off, 16);
    }
    return out;
}

// ============================================================
// CRC-32 (IEEE 802.3)
// ============================================================
uint32_t crc32(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int j = 0; j < 8; ++j) {
            crc = (crc >> 1) ^ (0xEDB88320u & (~(crc & 1u) + 1u));
        }
    }
    return ~crc;
}

// ============================================================
// RFC 1951 Raw Deflate (Fixed Huffman + LZ77 matching)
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
    // BFINAL=1, BTYPE=01 (fixed Huffman)
    bw.write_bits(1, 1);
    bw.write_bits(1, 2);

    size_t i = 0;
    while (i < len) {
        size_t best_len = 0;
        size_t best_dist = 0;
        size_t max_dist = std::min<size_t>(i, 32768);
        size_t max_len = std::min<size_t>(len - i, 258);
        if (max_len >= 3) {
            size_t search_limit = std::min<size_t>(max_dist, 1024);
            for (size_t d = 1; d <= search_limit; ++d) {
                if (data[i - d] != data[i] || data[i - d + 1] != data[i + 1] ||
                    data[i - d + 2] != data[i + 2]) {
                    continue;
                }
                size_t l = 3;
                while (l < max_len && data[i - d + l] == data[i + l]) ++l;
                if (l > best_len) {
                    best_len = l;
                    best_dist = d;
                    if (l == max_len) break;
                }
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
