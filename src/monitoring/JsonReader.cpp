#include "JsonReader.h"

#include <cctype>
#include <cstdint>
#include <stdexcept>
#include <utility>

namespace netops {
namespace {
class JsonReader {
private:
    const std::string& in_;
    const std::string& sender_;
    std::size_t at_ = 0;

    [[noreturn]] void fail() const {
        throw std::runtime_error(sender_ + " sent an unreadable answer");
    }
    void space() {
        while (at_ < in_.size() &&
               (in_[at_] == ' ' || in_[at_] == '\n' || in_[at_] == '\r' || in_[at_] == '\t'))
            ++at_;
    }
    char next() {
        if (at_ >= in_.size())
            fail();
        return in_[at_++];
    }
    bool take(char c) {
        space();
        if (at_ < in_.size() && in_[at_] == c) {
            ++at_;
            return true;
        }
        return false;
    }
    unsigned hex() {
        unsigned value = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = next();
            if (std::isxdigit(static_cast<unsigned char>(c)) == 0)
                fail();
            value = value * 16U + static_cast<unsigned>(c <= '9' ? c - '0' : (c | 32) - 'a' + 10);
        }
        return value;
    }
    static void utf8(std::string& out, unsigned code) {
        const auto put = [&](unsigned value) { out += static_cast<char>(value); };
        if (code < 0x80U) {
            put(code);
        } else if (code < 0x800U) {
            put(0xc0U | (code >> 6U));
            put(0x80U | (code & 63U));
        } else if (code < 0x10000U) {
            put(0xe0U | (code >> 12U));
            put(0x80U | ((code >> 6U) & 63U));
            put(0x80U | (code & 63U));
        } else {
            put(0xf0U | (code >> 18U));
            put(0x80U | ((code >> 12U) & 63U));
            put(0x80U | ((code >> 6U) & 63U));
            put(0x80U | (code & 63U));
        }
    }
    std::string string() {
        std::string out;
        for (;;) {
            const char c = next();
            if (c == '"')
                return out;
            if (c != '\\') {
                out += c;
                continue;
            }
            const char e = next();
            if (e == 'u') {
                unsigned code = hex();
                if (code >= 0xd800U && code < 0xdc00U) {
                    if (next() != '\\' || next() != 'u')
                        fail();
                    const unsigned low = hex();
                    if (low < 0xdc00U || low > 0xdfffU)
                        fail();
                    code = 0x10000U + ((code - 0xd800U) << 10U) + (low - 0xdc00U);
                } else if (code >= 0xdc00U && code < 0xe000U) {
                    fail();
                }
                utf8(out, code);
            } else if (e == 'n') {
                out += '\n';
            } else if (e == 't') {
                out += '\t';
            } else if (e == 'r' || e == 'b' || e == 'f') {
                out += ' ';
            } else if (e == '"' || e == '\\' || e == '/') {
                out += e;
            } else {
                fail();
            }
        }
    }
    JsonValue value(int depth) {
        if (depth > 32)
            fail();
        JsonValue out;
        if (take('"')) {
            out.kind = JsonValue::Kind::String;
            out.text = string();
        } else if (take('[')) {
            out.kind = JsonValue::Kind::Array;
            if (take(']'))
                return out;
            do
                out.items.push_back(value(depth + 1));
            while (take(','));
            if (!take(']'))
                fail();
        } else if (take('{')) {
            out.kind = JsonValue::Kind::Object;
            if (take('}'))
                return out;
            do {
                if (!take('"'))
                    fail();
                auto name = string();
                if (!take(':'))
                    fail();
                out.fields[std::move(name)] = value(depth + 1);
            } while (take(','));
            if (!take('}'))
                fail();
        } else { // number, true, false, null
            const auto start = at_;
            while (at_ < in_.size() && (std::isalnum(static_cast<unsigned char>(in_[at_])) != 0 ||
                                        in_[at_] == '-' || in_[at_] == '+' || in_[at_] == '.'))
                ++at_;
            if (at_ == start)
                fail();
            out.text = in_.substr(start, at_ - start);
        }
        return out;
    }

public:
    JsonReader(const std::string& in, const std::string& sender) : in_(in), sender_(sender) {}
    JsonValue read() {
        auto out = value(0);
        space();
        if (at_ != in_.size())
            fail();
        return out;
    }
};
} // namespace

JsonValue JsonValue::parse(const std::string& text, const std::string& sender) {
    return JsonReader(text, sender).read();
}
std::string printableText(const std::string& text) {
    std::string out;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const auto c = static_cast<unsigned char>(text[i]);
        const bool c1 =
            c == 0xc2U && i + 1 < text.size() && static_cast<unsigned char>(text[i + 1]) < 0xa0U;
        if (c1)
            ++i;
        else if (c == '\n' || c == '\t' || (c >= 0x20U && c != 0x7fU))
            out += text[i];
    }
    return out;
}
} // namespace netops
