#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace vk {

class Json {
public:
    enum class Type { Null, Bool, Int, Double, String, Array, Object };
    using Array = std::vector<Json>;
    using Object = std::map<std::string, Json>;

    Json() : type_(Type::Null) {}
    Json(std::nullptr_t) : type_(Type::Null) {}
    Json(bool b) : type_(Type::Bool), bool_val_(b) {}
    Json(int v) : type_(Type::Int), int_val_(v) {}
    Json(int64_t v) : type_(Type::Int), int_val_(v) {}
    Json(uint64_t v) : type_(Type::Int), int_val_(static_cast<int64_t>(v)) {}
    Json(double v) : type_(Type::Double), double_val_(v) {}
    Json(const char* s) : type_(Type::String), str_val_(s ? s : "") {}
    Json(std::string s) : type_(Type::String), str_val_(std::move(s)) {}
    Json(std::string_view s) : type_(Type::String), str_val_(s) {}
    Json(Array a) : type_(Type::Array), arr_val_(std::move(a)) {}
    Json(Object o) : type_(Type::Object), obj_val_(std::move(o)) {}

    static Json array(Array a = {}) { return Json(std::move(a)); }
    static Json object(Object o = {}) { return Json(std::move(o)); }

    Type type() const { return type_; }
    bool is_null() const { return type_ == Type::Null; }
    bool is_bool() const { return type_ == Type::Bool; }
    bool is_int() const { return type_ == Type::Int; }
    bool is_number() const { return type_ == Type::Int || type_ == Type::Double; }
    bool is_string() const { return type_ == Type::String; }
    bool is_array() const { return type_ == Type::Array; }
    bool is_object() const { return type_ == Type::Object; }

    std::optional<bool> as_bool() const;
    std::optional<int64_t> as_i64() const;
    std::optional<double> as_double() const;
    std::optional<std::string> as_string() const;
    const std::string* as_string_ptr() const;
    const Array* as_array() const;
    const Object* as_object() const;
    Array& arr() { return arr_val_; }
    Object& obj() { return obj_val_; }

    const Json& operator[](const std::string& key) const;
    Json& operator[](const std::string& key);
    const Json& operator[](size_t idx) const;
    bool contains(const std::string& key) const;

    std::string dump(int indent = -1) const;
    static std::optional<Json> parse(std::string_view input);

private:
    Type type_ = Type::Null;
    bool bool_val_ = false;
    int64_t int_val_ = 0;
    double double_val_ = 0.0;
    std::string str_val_;
    Array arr_val_;
    Object obj_val_;

    void dump_impl(std::string& out, int indent, int depth) const;
};

} // namespace vk
