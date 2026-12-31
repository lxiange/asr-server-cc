#include "json.hpp"
#include "util.hpp"

#include <cmath>
#include <cstdio>
#include <cstdlib>

namespace vk {

namespace {

const Json kNullJson{};

void dump_string(std::string& out, std::string_view s) {
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"': out.append("\\\""); break;
            case '\\': out.append("\\\\"); break;
            case '\b': out.append("\\b"); break;
            case '\f': out.append("\\f"); break;
            case '\n': out.append("\\n"); break;
            case '\r': out.append("\\r"); break;
            case '\t': out.append("\\t"); break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out.append(buf);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
}

class Parser {
public:
    explicit Parser(std::string_view s) : s_(s) {}

    std::optional<Json> parse_root() {
        skip_ws();
        auto v = parse_value(0);
        if (!v) return std::nullopt;
        skip_ws();
        if (pos_ != s_.size()) return std::nullopt;
        return v;
    }

private:
    std::string_view s_;
    size_t pos_ = 0;

    void skip_ws() {
        while (pos_ < s_.size()) {
            char c = s_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    std::optional<Json> parse_value(int depth) {
        if (depth > 128) return std::nullopt;
        skip_ws();
        if (pos_ >= s_.size()) return std::nullopt;
        char c = s_[pos_];
        if (c == 'n') return parse_null();
        if (c == 't' || c == 'f') return parse_bool();
        if (c == '"') {
            auto str = parse_string();
            if (!str) return std::nullopt;
            return Json(std::move(*str));
        }
        if (c == '[') return parse_array(depth + 1);
        if (c == '{') return parse_object(depth + 1);
        if (c == '-' || (c >= '0' && c <= '9')) return parse_number();
        return std::nullopt;
    }

    std::optional<Json> parse_null() {
        if (s_.substr(pos_, 4) == "null") {
            pos_ += 4;
            return Json(nullptr);
        }
        return std::nullopt;
    }

    std::optional<Json> parse_bool() {
        if (s_.substr(pos_, 4) == "true") {
            pos_ += 4;
            return Json(true);
        }
        if (s_.substr(pos_, 5) == "false") {
            pos_ += 5;
            return Json(false);
        }
        return std::nullopt;
    }

    std::optional<uint16_t> parse_hex4() {
        if (pos_ + 4 > s_.size()) return std::nullopt;
        uint16_t v = 0;
        for (int i = 0; i < 4; ++i) {
            char c = s_[pos_++];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= static_cast<uint16_t>(c - '0');
            else if (c >= 'a' && c <= 'f') v |= static_cast<uint16_t>(10 + c - 'a');
            else if (c >= 'A' && c <= 'F') v |= static_cast<uint16_t>(10 + c - 'A');
            else return std::nullopt;
        }
        return v;
    }

    std::optional<std::string> parse_string() {
        if (pos_ >= s_.size() || s_[pos_] != '"') return std::nullopt;
        ++pos_;
        std::string out;
        while (pos_ < s_.size()) {
            unsigned char c = static_cast<unsigned char>(s_[pos_++]);
            if (c == '"') return out;
            if (c < 0x20) return std::nullopt;
            if (c == '\\') {
                if (pos_ >= s_.size()) return std::nullopt;
                char esc = s_[pos_++];
                switch (esc) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        auto u1 = parse_hex4();
                        if (!u1) return std::nullopt;
                        uint32_t cp = *u1;
                        if (cp >= 0xD800 && cp <= 0xDBFF) {
                            if (pos_ + 2 <= s_.size() && s_[pos_] == '\\' && s_[pos_ + 1] == 'u') {
                                pos_ += 2;
                                auto u2 = parse_hex4();
                                if (!u2 || *u2 < 0xDC00 || *u2 > 0xDFFF) return std::nullopt;
                                cp = 0x10000 + (((cp - 0xD800) << 10) | (*u2 - 0xDC00));
                            } else {
                                return std::nullopt;
                            }
                        }
                        utf8_append(out, cp);
                        break;
                    }
                    default:
                        return std::nullopt;
                }
            } else {
                out.push_back(static_cast<char>(c));
            }
        }
        return std::nullopt;
    }

    std::optional<Json> parse_number() {
        size_t start = pos_;
        bool is_float = false;
        if (s_[pos_] == '-') ++pos_;
        if (pos_ >= s_.size()) return std::nullopt;
        if (s_[pos_] == '0') {
            ++pos_;
        } else if (s_[pos_] >= '1' && s_[pos_] <= '9') {
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        } else {
            return std::nullopt;
        }
        if (pos_ < s_.size() && s_[pos_] == '.') {
            is_float = true;
            ++pos_;
            if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') return std::nullopt;
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        }
        if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
            is_float = true;
            ++pos_;
            if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
            if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') return std::nullopt;
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        }
        std::string num(s_.substr(start, pos_ - start));
        if (!is_float) {
            char* end = nullptr;
            errno = 0;
            long long v = std::strtoll(num.c_str(), &end, 10);
            if (errno == 0 && end == num.c_str() + num.size()) {
                return Json(static_cast<int64_t>(v));
            }
        }
        char* end = nullptr;
        double d = std::strtod(num.c_str(), &end);
        if (end != num.c_str() + num.size()) return std::nullopt;
        return Json(d);
    }

    std::optional<Json> parse_array(int depth) {
        ++pos_; // '['
        Json::Array arr;
        skip_ws();
        if (pos_ < s_.size() && s_[pos_] == ']') {
            ++pos_;
            return Json(std::move(arr));
        }
        while (true) {
            auto val = parse_value(depth);
            if (!val) return std::nullopt;
            arr.push_back(std::move(*val));
            skip_ws();
            if (pos_ >= s_.size()) return std::nullopt;
            if (s_[pos_] == ']') {
                ++pos_;
                return Json(std::move(arr));
            }
            if (s_[pos_] != ',') return std::nullopt;
            ++pos_;
        }
    }

    std::optional<Json> parse_object(int depth) {
        ++pos_; // '{'
        Json::Object obj;
        skip_ws();
        if (pos_ < s_.size() && s_[pos_] == '}') {
            ++pos_;
            return Json(std::move(obj));
        }
        while (true) {
            skip_ws();
            auto key = parse_string();
            if (!key) return std::nullopt;
            skip_ws();
            if (pos_ >= s_.size() || s_[pos_] != ':') return std::nullopt;
            ++pos_;
            auto val = parse_value(depth);
            if (!val) return std::nullopt;
            obj[std::move(*key)] = std::move(*val);
            skip_ws();
            if (pos_ >= s_.size()) return std::nullopt;
            if (s_[pos_] == '}') {
                ++pos_;
                return Json(std::move(obj));
            }
            if (s_[pos_] != ',') return std::nullopt;
            ++pos_;
        }
    }
};

} // namespace

std::optional<bool> Json::as_bool() const {
    if (type_ == Type::Bool) return bool_val_;
    return std::nullopt;
}

std::optional<int64_t> Json::as_i64() const {
    if (type_ == Type::Int) return int_val_;
    if (type_ == Type::Double) return static_cast<int64_t>(double_val_);
    return std::nullopt;
}

std::optional<double> Json::as_double() const {
    if (type_ == Type::Double) return double_val_;
    if (type_ == Type::Int) return static_cast<double>(int_val_);
    return std::nullopt;
}

std::optional<std::string> Json::as_string() const {
    if (type_ == Type::String) return str_val_;
    return std::nullopt;
}

const std::string* Json::as_string_ptr() const {
    return type_ == Type::String ? &str_val_ : nullptr;
}

const Json::Array* Json::as_array() const {
    return type_ == Type::Array ? &arr_val_ : nullptr;
}

const Json::Object* Json::as_object() const {
    return type_ == Type::Object ? &obj_val_ : nullptr;
}

const Json& Json::operator[](const std::string& key) const {
    if (type_ != Type::Object) return kNullJson;
    auto it = obj_val_.find(key);
    return it == obj_val_.end() ? kNullJson : it->second;
}

Json& Json::operator[](const std::string& key) {
    if (type_ != Type::Object) {
        type_ = Type::Object;
        obj_val_.clear();
    }
    return obj_val_[key];
}

const Json& Json::operator[](size_t idx) const {
    if (type_ != Type::Array || idx >= arr_val_.size()) return kNullJson;
    return arr_val_[idx];
}

bool Json::contains(const std::string& key) const {
    return type_ == Type::Object && obj_val_.contains(key);
}

void Json::dump_impl(std::string& out, int indent, int depth) const {
    switch (type_) {
        case Type::Null:
            out.append("null");
            break;
        case Type::Bool:
            out.append(bool_val_ ? "true" : "false");
            break;
        case Type::Int:
            out.append(std::to_string(int_val_));
            break;
        case Type::Double: {
            if (!std::isfinite(double_val_)) {
                out.append("null");
            } else {
                char buf[64];
                std::snprintf(buf, sizeof(buf), "%.17g", double_val_);
                out.append(buf);
            }
            break;
        }
        case Type::String:
            dump_string(out, str_val_);
            break;
        case Type::Array: {
            out.push_back('[');
            for (size_t i = 0; i < arr_val_.size(); ++i) {
                if (i > 0) out.push_back(',');
                if (indent >= 0) {
                    out.push_back('\n');
                    out.append(static_cast<size_t>((depth + 1) * indent), ' ');
                }
                arr_val_[i].dump_impl(out, indent, depth + 1);
            }
            if (indent >= 0 && !arr_val_.empty()) {
                out.push_back('\n');
                out.append(static_cast<size_t>(depth * indent), ' ');
            }
            out.push_back(']');
            break;
        }
        case Type::Object: {
            out.push_back('{');
            bool first = true;
            for (const auto& [k, v] : obj_val_) {
                if (!first) out.push_back(',');
                first = false;
                if (indent >= 0) {
                    out.push_back('\n');
                    out.append(static_cast<size_t>((depth + 1) * indent), ' ');
                }
                dump_string(out, k);
                out.push_back(':');
                if (indent >= 0) out.push_back(' ');
                v.dump_impl(out, indent, depth + 1);
            }
            if (indent >= 0 && !obj_val_.empty()) {
                out.push_back('\n');
                out.append(static_cast<size_t>(depth * indent), ' ');
            }
            out.push_back('}');
            break;
        }
    }
}

std::string Json::dump(int indent) const {
    std::string out;
    dump_impl(out, indent, 0);
    return out;
}

std::optional<Json> Json::parse(std::string_view input) {
    Parser p(input);
    return p.parse_root();
}

} // namespace vk
