#include "eye_horus/Proof.h"
#include "JsonReader.h"
#include "eye_horus/Json.h"

#include <chrono>
#include <cstdio>
#include <ctime>

namespace eyehorus {
std::string Proof::clock(std::uint64_t seconds) {
    const auto time = static_cast<std::time_t>(seconds);
    std::tm parts{};
#ifdef _WIN32
    gmtime_s(&parts, &time);
#else
    gmtime_r(&time, &parts);
#endif
    char text[32];
    std::strftime(text, sizeof text, "%Y-%m-%d %H:%M UTC", &parts);
    return text;
}
std::uint64_t Proof::seconds(const std::string& iso) {
    int year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0;
    if (iso.size() < 20 || iso.back() != 'Z' ||
        std::sscanf(iso.c_str(), "%4d-%2d-%2dT%2d:%2d:%2d", &year, &month, &day, &hour, &minute,
                    &second) != 6 ||
        year < 1970 || month < 1 || month > 12 || day < 1 || day > 31)
        return 0;
    // Days since 1970 in the Gregorian calendar, with March as the first month.
    const int y = month > 2 ? year : year - 1, m = month > 2 ? month - 3 : month + 9;
    const long long days =
        365LL * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + day - 1 - 719468;
    const auto out = days * 86400 + hour * 3600 + minute * 60 + second;
    return out > 0 ? static_cast<std::uint64_t>(out) : 0;
}
std::uint64_t Proof::now() {
    const auto since = std::chrono::system_clock::now().time_since_epoch();
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(since).count());
}
std::string Proof::clean(const std::string& text, std::size_t most) {
    auto out = netops::printableText(text);
    for (auto& c : out)
        c = c == '`' ? '\'' : c == '\n' || c == '\r' || c == '\t' ? ' ' : c;
    if (out.size() > most) {
        while (most > 0 && (static_cast<unsigned char>(out[most]) & 0xc0U) == 0x80U)
            --most; // not inside a character
        out.resize(most);
        out += "...";
    }
    return out;
}
void Proof::write(Json& json) const {
    if (empty()) {
        json.null();
        return;
    }
    json.open('{').field("source", source).field("at", at).field("detail", clean(detail));
    json.field("guess", guess).close('}');
}
std::string Proof::guessText(bool vi) {
    return vi ? "Kết luận là suy đoán, chưa kiểm tra" : "The conclusion is a guess, not tested";
}
std::string Proof::text(bool vi) const {
    std::string out = source.empty() ? (vi ? "không rõ nguồn" : "unknown source") : clean(source);
    out += ", " + (at ? clock(at) : std::string(vi ? "không rõ thời điểm" : "time not known"));
    if (!detail.empty())
        out += ": " + clean(detail);
    return guess ? out + ". " + guessText(vi) : out;
}
} // namespace eyehorus
