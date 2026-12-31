#pragma once

#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace vk {

void set_data_dir(const std::filesystem::path& dir);
std::filesystem::path data_dir();
std::filesystem::path data_file(const std::string& name);

uint64_t now_ms();

// Latency tracing: enabled with VK_TRACE=1, prints "[TRACE +12.3ms] ..." to stderr
bool trace_enabled();
void trace(const char* fmt, ...) __attribute__((format(printf, 1, 2)));
int64_t now_sec();
std::string http_gmt();

void random_bytes(uint8_t* out, size_t len);
void fast_random_bytes(uint8_t* out, size_t len);
uint64_t random_u64();
std::string rand_lower(size_t n);
std::string uuid_v4();
std::string uuid_v4_simple();

std::string hex_encode(const uint8_t* data, size_t len, bool upper = false);
std::string hex_encode(const std::vector<uint8_t>& data, bool upper = false);
std::string base64_encode(const uint8_t* data, size_t len);
std::string base64_encode(const std::vector<uint8_t>& data);
std::string base64_encode(std::string_view s);
std::optional<std::vector<uint8_t>> base64_decode(std::string_view s);
std::string url_encode(std::string_view s);
std::string url_decode(std::string_view s);
std::map<std::string, std::string> parse_query_string(std::string_view query);

std::string to_lower_ascii(std::string_view s);
std::string to_upper_ascii(std::string_view s);
std::string trim_ascii(std::string_view s);

std::optional<std::vector<uint8_t>> read_file_bytes(const std::filesystem::path& path);
bool write_file_bytes(const std::filesystem::path& path, const void* data, size_t len);
bool write_file_string(const std::filesystem::path& path, std::string_view s);

std::string join_sentences(const std::vector<std::string>& parts);

enum class PunctuationMode {
    Keep,
    Trailing,
    Strip,
};

bool is_punct(uint32_t cp);
std::string strip_punctuation(std::string_view text);
std::string strip_trailing_punctuation(std::string_view text);
std::string apply_punctuation_mode(PunctuationMode mode, std::string_view text);
PunctuationMode punctuation_mode_from_legacy_strip(bool strip);

// UTF-8 helpers
std::vector<uint32_t> utf8_decode(std::string_view s);
void utf8_append(std::string& out, uint32_t cp);
std::string utf8_take_chars(std::string_view s, size_t max_chars);

} // namespace vk
