#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace vk::pb {

void uvarint(std::vector<uint8_t>& out, uint64_t n);
uint64_t read_varint(const uint8_t* buf, size_t len, size_t& i);

struct PBuf {
    std::vector<uint8_t> data;

    PBuf& v(uint64_t field, uint64_t value);
    PBuf& b(uint64_t field, const uint8_t* ptr, size_t len);
    PBuf& b(uint64_t field, const std::vector<uint8_t>& value);
    PBuf& s(uint64_t field, std::string_view value);
    PBuf& m(uint64_t field, const PBuf& sub);
    PBuf& kv(uint64_t field, std::string_view k, std::string_view v);
};

struct Val {
    enum class Kind { Varint, Bytes, Fixed };
    Kind kind = Kind::Fixed;
    uint64_t varint_val = 0;
    std::vector<uint8_t> bytes_val;
};

struct Fields {
    std::vector<std::pair<uint64_t, Val>> items;

    std::optional<std::vector<uint8_t>> bytes(uint64_t f) const;
    std::optional<uint64_t> varint(uint64_t f) const;
    std::optional<std::string> str(uint64_t f) const;
};

Fields parse(const uint8_t* buf, size_t len);
Fields parse(const std::vector<uint8_t>& buf);

} // namespace vk::pb
