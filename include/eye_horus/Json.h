#pragma once
#include <cmath>
#include <cstdint>
#include <string>
#include <type_traits>

namespace eyehorus {
// Writes one JSON document. Text from the network (SSID, host names) may hold any
// bytes: whatever is not valid UTF-8 becomes '?', so a browser can always read it.
class Json {
public:
    Json& open(char bracket) {
        separate();
        out_ += bracket;
        first_ = true;
        return *this;
    }
    Json& close(char bracket) {
        out_ += bracket;
        first_ = false;
        return *this;
    }
    Json& key(const std::string& name) {
        value(name);
        out_ += ':';
        first_ = true;
        return *this;
    }
    Json& value(const std::string& text);
    Json& value(const char* text) {
        return value(std::string(text));
    }
    Json& value(bool flag) {
        return raw(flag ? "true" : "false");
    }
    template <typename Number, typename = std::enable_if_t<std::is_arithmetic_v<Number>>>
    Json& value(Number number) {
        if constexpr (std::is_floating_point_v<Number>)
            return real(static_cast<double>(number));
        else
            return raw(std::to_string(number));
    }
    Json& null() {
        return raw("null");
    }
    template <typename Value> Json& field(const std::string& name, const Value& item) {
        key(name);
        return value(item);
    }
    const std::string& text() const {
        return out_;
    }

private:
    Json& raw(const std::string& text) {
        separate();
        out_ += text;
        return *this;
    }
    Json& real(double number);
    void separate() {
        if (!first_)
            out_ += ',';
        first_ = false;
    }
    std::string out_;
    bool first_ = true;
};
} // namespace eyehorus
