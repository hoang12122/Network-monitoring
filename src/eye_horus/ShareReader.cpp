// Lists the shares of Windows computers: with smbclient, or with Windows itself.
#include "eye_horus/LocalPrograms.h"
#include "eye_horus/RansomTrace.h"

#include <algorithm>
#include <ctime>

#if defined(_WIN32)
#include <windows.h>

#include <aclapi.h>
#include <lm.h>
#endif

namespace eyehorus {
namespace {
constexpr std::size_t kShares = 64;

bool has(const std::string& text, const char* part) {
    return text.find(part) != std::string::npos;
}
// Administrative shares that only repeat others or hold no files.
bool skipped(const std::string& share) {
    return share == "IPC$" || share == "ADMIN$" || share == "print$" || share == "PRINT$";
}
#if defined(_WIN32)
constexpr std::size_t kDeepest = 40;

std::wstring wide(const std::string& text) {
    const auto size =
        MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    std::wstring out(static_cast<std::size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), size);
    return out;
}
std::string narrow(const wchar_t* text) {
    const auto size = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<std::size_t>(std::max(size, 1)), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text, -1, out.data(), size, nullptr, nullptr);
    out.pop_back();
    return out;
}
class WindowsReader : public ShareReader {
public:
    std::vector<std::string> shares(const std::string& host, const ShareLogin&,
                                    std::string& problem) override {
        std::vector<std::string> out;
        auto server = wide("\\\\" + host);
        BYTE* buffer = nullptr;
        DWORD got = 0, total = 0, resume = 0;
        const auto code =
            NetShareEnum(server.data(), 1, &buffer, MAX_PREFERRED_LENGTH, &got, &total, &resume);
        if (code == NERR_Success || code == ERROR_MORE_DATA) {
            const auto* item = reinterpret_cast<const SHARE_INFO_1*>(buffer);
            for (DWORD i = 0; i < got && out.size() < kShares; ++i) {
                const auto name = narrow(item[i].shi1_netname);
                if ((item[i].shi1_type & STYPE_MASK) == STYPE_DISKTREE && !skipped(name))
                    out.push_back(name);
            }
        } else if (code == ERROR_ACCESS_DENIED) {
            problem = "denied";
        } else if (code == ERROR_LOGON_FAILURE || code == ERROR_INVALID_PASSWORD) {
            problem = "login";
        } else {
            problem = "closed";
        }
        if (buffer)
            NetApiBufferFree(buffer);
        return out;
    }
    bool list(const std::string& host, const std::string& share, const std::string& folder,
              bool deep, const ShareLogin&, Clock::time_point until, const Take& take,
              bool& complete) override {
        return walk(L"\\\\" + wide(host) + L"\\" + wide(share), folder, deep, 0, until, take,
                    complete);
    }
    std::string owner(const std::string& host, const std::string& share, const std::string& file,
                      const ShareLogin&) override {
        auto path = L"\\\\" + wide(host) + L"\\" + wide(share) + L"\\" + wide(file);
        PSID who = nullptr;
        PSECURITY_DESCRIPTOR all = nullptr;
        if (GetNamedSecurityInfoW(path.data(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &who,
                                  nullptr, nullptr, nullptr, &all) != ERROR_SUCCESS)
            return {};
        wchar_t name[257] = L"", domain[257] = L"";
        DWORD nameSize = 257, domainSize = 257;
        SID_NAME_USE use = SidTypeUnknown;
        const auto server = wide("\\\\" + host);
        std::string out;
        if (LookupAccountSidW(server.c_str(), who, name, &nameSize, domain, &domainSize, &use))
            out = (*domain ? narrow(domain) + "\\" : std::string()) + narrow(name);
        LocalFree(all);
        return out;
    }

private:
    static bool walk(const std::wstring& root, const std::string& folder, bool deep,
                     std::size_t depth, Clock::time_point until, const Take& take, bool& complete) {
        const auto here = root + L"\\" + (folder.empty() ? L"" : wide(folder) + L"\\");
        WIN32_FIND_DATAW item{};
        const auto search =
            FindFirstFileExW((here + L"*").c_str(), FindExInfoBasic, &item, FindExSearchNameMatch,
                             nullptr, FIND_FIRST_EX_LARGE_FETCH);
        if (search == INVALID_HANDLE_VALUE)
            return GetLastError() == ERROR_FILE_NOT_FOUND;
        std::vector<std::string> below;
        do {
            const std::wstring name = item.cFileName;
            if (name == L"." || name == L"..")
                continue;
            if (Clock::now() > until) {
                complete = false;
                break;
            }
            ShareFile file;
            file.path = (folder.empty() ? "" : folder + "\\") + narrow(item.cFileName);
            file.directory = (item.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            file.size = (static_cast<std::uint64_t>(item.nFileSizeHigh) << 32) | item.nFileSizeLow;
            const auto ticks =
                (static_cast<std::uint64_t>(item.ftLastWriteTime.dwHighDateTime) << 32) |
                item.ftLastWriteTime.dwLowDateTime;
            file.time =
                ticks > 116444736000000000ULL ? (ticks - 116444736000000000ULL) / 10000000 : 0;
            take(file);
            if (file.directory && (item.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0)
                below.push_back(file.path);
        } while (FindNextFileW(search, &item));
        FindClose(search);
        if (deep && depth >= kDeepest && !below.empty())
            complete = false;
        if (deep && depth < kDeepest)
            for (const auto& next : below) {
                if (!complete)
                    break;
                walk(root, next, true, depth + 1, until, take, complete);
            }
        return true;
    }
};
#else
class SmbClient : public ShareReader {
public:
    std::vector<std::string> shares(const std::string& host, const ShareLogin& login,
                                    std::string& problem) override {
        std::vector<std::string> out;
        bool answered = false, complete = true;
        run(
            {"-g", "-L", "//" + host}, login, Clock::now() + std::chrono::seconds(20),
            [&](const std::string& line) {
                answered = answered || has(line, "|IPC$|");
                const auto end = line.find('|', 5);
                if (line.rfind("Disk|", 0) == 0 && end != std::string::npos &&
                    out.size() < kShares) {
                    const auto name = line.substr(5, end - 5);
                    if (!skipped(name) && name.find('/') == std::string::npos)
                        out.push_back(name);
                }
                if (problem.empty())
                    problem = reason(line);
            },
            complete);
        if (!out.empty() || answered)
            problem.clear();
        else if (problem.empty())
            problem = "closed";
        return out;
    }
    bool list(const std::string& host, const std::string& share, const std::string& folder,
              bool deep, const ShareLogin& login, Clock::time_point until, const Take& take,
              bool& complete) override {
        std::vector<std::string> command{"//" + host + "/" + share};
        if (!folder.empty()) {
            command.emplace_back("-D");
            command.push_back(folder);
        }
        command.emplace_back("-c");
        command.emplace_back(deep ? "recurse ON;ls" : "ls");
        std::string where = folder;
        bool any = false;
        run(
            command, login, until,
            [&](const std::string& line) {
                if (!line.empty() && line[0] == '\\') { // the folder that follows
                    where = line.substr(1);
                    return;
                }
                auto file = ShareReader::parse(line);
                if (file.path.empty())
                    return;
                any = true;
                if (file.path == "." || file.path == "..")
                    return;
                if (!where.empty())
                    file.path = where + "\\" + file.path;
                take(file);
            },
            complete);
        return any;
    }
    std::string owner(const std::string& host, const std::string& share, const std::string& file,
                      const ShareLogin& login) override {
        std::string out;
        bool complete = true;
        const auto tool = LocalPrograms::find("smbcacls");
        if (tool.empty())
            return out;
        run(
            {"//" + host + "/" + share, file}, login, Clock::now() + std::chrono::seconds(10),
            [&](const std::string& line) {
                if (line.rfind("OWNER:", 0) == 0)
                    out = line.substr(6, 200);
            },
            complete, tool);
        return out;
    }

private:
    static std::string reason(const std::string& line) {
        if (has(line, "NT_STATUS_ACCESS_DENIED"))
            return "denied";
        if (has(line, "NT_STATUS_LOGON_FAILURE") || has(line, "NT_STATUS_ACCOUNT_") ||
            has(line, "NT_STATUS_PASSWORD_") || has(line, "NT_STATUS_LOGON_TYPE"))
            return "login";
        if (has(line, "NT_STATUS_") && !has(line, "NT_STATUS_OK"))
            return "closed";
        return {};
    }
    // The password goes through the environment of the child, which other users cannot read;
    // command lines are public. No shell is involved.
    static void run(std::vector<std::string> command, const ShareLogin& login,
                    Clock::time_point until, const ChildProcess::Lines& lines, bool& complete,
                    const std::string& other = {}) {
        command.insert(command.begin(), other.empty() ? LocalPrograms::find("smbclient") : other);
        std::map<std::string, std::string> environment{{"LC_ALL", "C.UTF-8"}};
        if (login.user.empty()) {
            command.emplace_back("-N");
            command.emplace_back("-U%");
        } else {
            command.push_back("--user=" + login.user);
            environment["PASSWD"] = login.password;
        }
        if (command[0].empty())
            return;
        std::atomic<bool> late{false};
        ChildProcess child;
        if (!child.start(command, environment, [&](const std::string& line) {
                if (!late)
                    lines(line);
            }))
            return;
        while (child.running()) {
            if (Clock::now() > until) {
                complete = false;
                late = true;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        child.stop(); // also waits for its last lines
    }
};
#endif
} // namespace

std::unique_ptr<ShareReader> ShareReader::system() {
#if defined(_WIN32)
    return std::make_unique<WindowsReader>();
#else
    return std::make_unique<SmbClient>();
#endif
}
bool ShareReader::available() {
#if defined(_WIN32)
    return true;
#else
    return !LocalPrograms::find("smbclient").empty();
#endif
}
bool ShareReader::takesLogin() {
#if defined(_WIN32)
    return false;
#else
    return true;
#endif
}
// "  NAME                A  2296  Fri Jan  1 02:22:33 2027", read from the right: a name may
// hold spaces.
ShareFile ShareReader::parse(const std::string& line) {
    ShareFile file;
    constexpr std::size_t kTime = 24;
    if (line.size() < kTime + 8 || line.compare(0, 2, "  ") != 0)
        return file;
    const auto stamp = line.substr(line.size() - kTime);
    static const std::string months = "JanFebMarAprMayJunJulAugSepOctNovDec";
    const auto month = months.find(stamp.substr(4, 3));
    const auto number = [&](std::size_t at, std::size_t size) {
        int value = 0;
        for (const char c : stamp.substr(at, size)) {
            if (c == ' ')
                continue;
            if (c < '0' || c > '9')
                return -1;
            value = value * 10 + (c - '0');
        }
        return value;
    };
    if (month == std::string::npos || month % 3 != 0 || stamp[3] != ' ' || stamp[13] != ':')
        return file;
    std::tm parts{};
    parts.tm_mon = static_cast<int>(month / 3);
    parts.tm_mday = number(8, 2);
    parts.tm_hour = number(11, 2);
    parts.tm_min = number(14, 2);
    parts.tm_sec = number(17, 2);
    parts.tm_year = number(20, 4) - 1900;
    parts.tm_isdst = -1;
    if (parts.tm_mday < 1 || parts.tm_hour < 0 || parts.tm_min < 0 || parts.tm_sec < 0 ||
        parts.tm_year < 0)
        return file;
    auto end = line.find_last_not_of(' ', line.size() - kTime - 1);
    auto start = line.find_last_not_of("0123456789", end);
    if (end == std::string::npos || start == std::string::npos || start == end ||
        line[start] != ' ' || end - start > 19)
        return file;
    file.size = std::stoull(line.substr(start + 1, end - start));
    end = line.find_last_not_of(' ', start);
    start = end == std::string::npos ? end : line.find_last_of(' ', end);
    if (end == std::string::npos || start == std::string::npos || start < 2)
        return file;
    const auto flags = line.substr(start + 1, end - start);
    const auto last = line.find_last_not_of(' ', start);
    if (last == std::string::npos || last < 2)
        return file;
    file.directory = flags.find('D') != std::string::npos;
    file.path = line.substr(2, last - 1);
    const auto time = std::mktime(&parts);
    file.time = time > 0 ? static_cast<std::uint64_t>(time) : 0;
    return file;
}
} // namespace eyehorus
