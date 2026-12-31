#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace vk::crypto {

std::array<uint8_t, 16> md5(const uint8_t* data, size_t len);
std::array<uint8_t, 16> md5(const std::vector<uint8_t>& data);
std::string md5_upper_hex(const uint8_t* data, size_t len);
std::string md5_upper_hex(const std::vector<uint8_t>& data);
std::string md5_upper_hex(std::string_view s);

std::array<uint8_t, 20> sha1(const uint8_t* data, size_t len);
std::array<uint8_t, 32> sha256(const uint8_t* data, size_t len);

std::array<uint8_t, 20> hmac_sha1(const uint8_t* key, size_t key_len,
                                  const uint8_t* data, size_t data_len);
std::array<uint8_t, 32> hmac_sha256(const uint8_t* key, size_t key_len,
                                    const uint8_t* data, size_t data_len);

std::vector<uint8_t> aes256_ecb_encrypt_pkcs7(const uint8_t key[32],
                                              const uint8_t* data, size_t len);
std::vector<uint8_t> aes256_ecb_decrypt_pkcs7(const uint8_t key[32],
                                              const uint8_t* data, size_t len);

std::vector<uint8_t> aes128_cbc_encrypt_pkcs7(const uint8_t key[16],
                                              const uint8_t iv[16],
                                              const uint8_t* data, size_t len);

uint32_t crc32(const uint8_t* data, size_t len);
std::vector<uint8_t> deflate_raw(const uint8_t* data, size_t len);

namespace snappy {
std::vector<uint8_t> compress(const uint8_t* data, size_t len);
std::vector<uint8_t> decompress(const uint8_t* data, size_t len);
} // namespace snappy

namespace secp128r1 {
using u128 = unsigned __int128;
std::pair<u128, std::string> keypair();
std::string shared_x(u128 priv_k, std::string_view pub_hex);
} // namespace secp128r1

} // namespace vk::crypto
