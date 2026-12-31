#include "pb.hpp"

#include <stdexcept>

namespace vk::pb {

void uvarint(std::vector<uint8_t>& out, uint64_t n) {
    while (n >= 0x80) {
        out.push_back(static_cast<uint8_t>((n & 0x7F) | 0x80));
        n >>= 7;
    }
    out.push_back(static_cast<uint8_t>(n));
}

uint64_t read_varint(const uint8_t* buf, size_t len, size_t& i) {
    uint64_t v = 0;
    uint32_t shift = 0;
    while (true) {
        if (i >= len || shift >= 64) {
            throw std::runtime_error("protobuf varint 截断");
        }
        uint8_t b = buf[i++];
        v |= static_cast<uint64_t>(b & 0x7F) << shift;
        if (b < 0x80) {
            return v;
        }
        shift += 7;
    }
}

PBuf& PBuf::v(uint64_t field, uint64_t value) {
    uvarint(data, field << 3);
    uvarint(data, value);
    return *this;
}

PBuf& PBuf::b(uint64_t field, const uint8_t* ptr, size_t len) {
    uvarint(data, (field << 3) | 2);
    uvarint(data, len);
    data.insert(data.end(), ptr, ptr + len);
    return *this;
}

PBuf& PBuf::b(uint64_t field, const std::vector<uint8_t>& value) {
    return b(field, value.data(), value.size());
}

PBuf& PBuf::s(uint64_t field, std::string_view value) {
    return b(field, reinterpret_cast<const uint8_t*>(value.data()), value.size());
}

PBuf& PBuf::m(uint64_t field, const PBuf& sub) {
    return b(field, sub.data);
}

PBuf& PBuf::kv(uint64_t field, std::string_view k, std::string_view val) {
    PBuf sub;
    sub.s(1, k).s(2, val);
    return m(field, sub);
}

Fields parse(const uint8_t* buf, size_t len) {
    Fields out;
    size_t i = 0;
    while (i < len) {
        uint64_t tag = read_varint(buf, len, i);
        uint64_t field = tag >> 3;
        uint64_t wire = tag & 7;
        if (wire == 0) {
            Val val;
            val.kind = Val::Kind::Varint;
            val.varint_val = read_varint(buf, len, i);
            out.items.emplace_back(field, std::move(val));
        } else if (wire == 1 || wire == 5) {
            size_t step = (wire == 1) ? 8 : 4;
            if (i + step > len) {
                throw std::runtime_error("protobuf 字段截断");
            }
            i += step;
            Val val;
            val.kind = Val::Kind::Fixed;
            out.items.emplace_back(field, std::move(val));
        } else if (wire == 2) {
            uint64_t n = read_varint(buf, len, i);
            if (n > len - i) {
                throw std::runtime_error("protobuf 字段截断");
            }
            Val val;
            val.kind = Val::Kind::Bytes;
            val.bytes_val.assign(buf + i, buf + i + n);
            i += static_cast<size_t>(n);
            out.items.emplace_back(field, std::move(val));
        } else {
            throw std::runtime_error("不支持的 protobuf wire type");
        }
    }
    return out;
}

Fields parse(const std::vector<uint8_t>& buf) {
    return parse(buf.data(), buf.size());
}

std::optional<std::vector<uint8_t>> Fields::bytes(uint64_t f) const {
    for (const auto& [k, v] : items) {
        if (k == f && v.kind == Val::Kind::Bytes) {
            return v.bytes_val;
        }
    }
    return std::nullopt;
}

std::optional<uint64_t> Fields::varint(uint64_t f) const {
    for (const auto& [k, v] : items) {
        if (k == f && v.kind == Val::Kind::Varint) {
            return v.varint_val;
        }
    }
    return std::nullopt;
}

std::optional<std::string> Fields::str(uint64_t f) const {
    auto b = bytes(f);
    if (!b.has_value()) return std::nullopt;
    return std::string(reinterpret_cast<const char*>(b->data()), b->size());
}

} // namespace vk::pb
