#include "eye_horus/Json.h"

#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>

namespace eyehorus {
namespace {
// Length of the valid UTF-8 sequence at i, or 0.
std::size_t sequence(const std::string& text, std::size_t i) {
    const auto at = [&](std::size_t n) { return static_cast<unsigned char>(text[n]); };
    const unsigned char lead = at(i);
    const std::size_t length = lead < 0x80                   ? 1
                               : lead >= 0xC2 && lead < 0xE0 ? 2
                               : lead >= 0xE0 && lead < 0xF0 ? 3
                               : lead >= 0xF0 && lead < 0xF5 ? 4
                                                             : 0;
    if (length == 0 || i + length > text.size())
        return 0;
    for (std::size_t n = 1; n < length; ++n)
        if ((at(i + n) & 0xC0U) != 0x80U)
            return 0;
    if ((lead == 0xE0 && at(i + 1) < 0xA0) || (lead == 0xED && at(i + 1) > 0x9F) ||
        (lead == 0xF0 && at(i + 1) < 0x90) || (lead == 0xF4 && at(i + 1) > 0x8F))
        return 0;
    return length;
}
} // namespace

Json& Json::value(const std::string& text) {
    separate();
    out_ += '"';
    for (std::size_t i = 0; i < text.size();) {
        const auto length = sequence(text, i);
        const auto c = static_cast<unsigned char>(text[i]);
        if (length == 0) {
            out_ += '?';
            ++i;
            continue;
        }
        if (c == '"' || c == '\\') {
            out_ += '\\';
            out_ += text[i];
        } else if (c < 0x20 || c == 0x7F) {
            std::array<char, 8> code{};
            std::snprintf(code.data(), code.size(), "\\u%04x", static_cast<unsigned>(c));
            out_ += code.data();
        } else {
            out_.append(text, i, length);
        }
        i += length;
    }
    out_ += '"';
    return *this;
}
Json& Json::real(double number) {
    if (!std::isfinite(number))
        return null();
    // Milliseconds and percentages: three decimals, and never a decimal comma.
    const double scaled = std::round(std::fabs(number) * 1000.0);
    if (scaled >= 9e15)
        return null();
    const auto whole = static_cast<std::uint64_t>(scaled);
    std::string text = number < 0 && whole ? "-" : "";
    text += std::to_string(whole / 1000U);
    if (const auto part = whole % 1000U) {
        auto digits = std::to_string(1000U + part).substr(1);
        digits.erase(digits.find_last_not_of('0') + 1);
        text += '.' + digits;
    }
    return raw(text);
}
} // namespace eyehorus
