#include "eye_horus/Operator.h"

#ifdef _WIN32
#include <windows.h>

#include <lmcons.h>
#else
#include <cstdlib>
#include <pwd.h>
#include <unistd.h>
#endif

namespace eyehorus {
namespace {
#ifdef _WIN32
std::string utf8(const wchar_t* text, DWORD length) {
    const auto size = WideCharToMultiByte(CP_UTF8, 0, text, static_cast<int>(length), nullptr, 0,
                                          nullptr, nullptr);
    std::string out(static_cast<std::size_t>(size), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text, static_cast<int>(length), out.data(), size, nullptr,
                        nullptr);
    return out;
}
#else
std::string account(uid_t id) {
    const auto* entry = getpwuid(id);
    return entry ? std::string(entry->pw_name) : "uid " + std::to_string(id);
}
#endif
} // namespace

std::string Operator::name() {
#ifdef _WIN32
    wchar_t text[UNLEN + 1];
    DWORD size = UNLEN + 1;
    return GetUserNameW(text, &size) && size > 1 ? utf8(text, size - 1) : "unknown";
#else
    auto out = account(geteuid());
    const char* caller = std::getenv("SUDO_USER");
    if (geteuid() == 0 && caller && *caller)
        out += " (sudo: " + std::string(caller).substr(0, 64) + ")";
    return out;
#endif
}
std::string Operator::host() {
#ifdef _WIN32
    wchar_t text[256];
    DWORD size = 256;
    return GetComputerNameExW(ComputerNameDnsHostname, text, &size) ? utf8(text, size) : "unknown";
#else
    char text[256] = {};
    return gethostname(text, sizeof text - 1) == 0 && text[0] ? text : "unknown";
#endif
}
} // namespace eyehorus
