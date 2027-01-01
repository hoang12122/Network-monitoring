#include "PacketMonitor.h"
#include "PcapInspector.h"

#include <algorithm>
#include <cctype>
#include <sstream>

#if defined(_WIN32)
#include <winsock2.h>

#include <ws2tcpip.h>

#include <windows.h>

#include <iphlpapi.h>

#include <mstcpip.h>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <ostream>
#include <streambuf>
#include <thread>
#endif

namespace netops {
std::vector<PacketMonitor::Adapter> PacketMonitor::parseAdapters(const std::string& text) {
    std::vector<Adapter> adapters;
    std::istringstream lines(text);
    std::string line;
    while (std::getline(lines, line)) {
        std::istringstream row(line);
        std::string id, mac, name;
        if (!(row >> id >> mac) || id.size() > 6 || mac.size() != 17 ||
            id.find_first_not_of("0123456789") != std::string::npos) {
            continue;
        }
        bool valid = true;
        for (std::size_t i = 0; i < mac.size(); ++i) {
            if (i % 3 == 2) {
                valid = valid && (mac[i] == '-' || mac[i] == ':');
                mac[i] = ':';
            } else {
                valid = valid && std::isxdigit(static_cast<unsigned char>(mac[i])) != 0;
                mac[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(mac[i])));
            }
        }
        std::getline(row >> std::ws, name);
        while (!name.empty() && std::isspace(static_cast<unsigned char>(name.back())) != 0) {
            name.pop_back();
        }
        if (valid && !name.empty()) {
            adapters.push_back({static_cast<unsigned>(std::stoul(id)), mac, name});
        }
    }
    return adapters;
}

std::optional<std::vector<unsigned char>> PacketMonitor::ethernetFromWifi(const unsigned char* b,
                                                                          std::size_t n) {
    if (b == nullptr || n < 24 || (b[0] & 0x0fU) != 0x08U) { // version 0, data frame
        return std::nullopt;
    }
    const bool toDs = (b[1] & 1U) != 0, fromDs = (b[1] & 2U) != 0, secured = (b[1] & 0x40U) != 0;
    const bool qos = (b[0] & 0x80U) != 0;
    if ((b[0] & 0x40U) != 0 || (b[22] & 15U) != 0) {
        return std::nullopt; // no data, or a later fragment without the LLC header
    }
    std::size_t at = 24U + (toDs && fromDs ? 6U : 0U);
    at += qos ? 2U + ((b[1] & 0x80U) != 0 ? 4U : 0U) : 0U;
    const auto snap = [&](std::size_t p) {
        return p + 8 <= n && b[p] == 0xaa && b[p + 1] == 0xaa && b[p + 2] == 3 && b[p + 3] == 0 &&
               b[p + 4] == 0 && b[p + 5] == 0;
    };
    if (!snap(at)) {
        at += 8; // decrypted by the driver, security header still in place
        if (!secured || !snap(at)) {
            return std::nullopt;
        }
    }
    const auto* destination = toDs ? b + 16 : b + 4;
    const auto* source = !fromDs ? b + 10 : toDs ? b + 24 : b + 16;
    std::vector<unsigned char> out(destination, destination + 6);
    out.insert(out.end(), source, source + 6);
    out.insert(out.end(), b + at + 6, b + n);
    return out;
}

#if defined(_WIN32)
namespace {
std::string narrow(const wchar_t* text) {
    const int size = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    std::string out(size > 0 ? static_cast<std::size_t>(size) : 1U, '\0');
    WideCharToMultiByte(CP_UTF8, 0, text, -1, out.data(), size, nullptr, nullptr);
    out.resize(out.size() - 1);
    return out;
}
std::wstring toolPath() {
    wchar_t system[MAX_PATH]{};
    const UINT length = GetSystemDirectoryW(system, MAX_PATH);
    return length == 0 || length >= MAX_PATH ? std::wstring()
                                             : std::wstring(system, length) + L"\\pktmon.exe";
}
bool toolPresent() {
    const auto path = toolPath();
    return !path.empty() && GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}
// Runs the tool from System32 without a window; false when it cannot start or reports failure.
bool run(const std::wstring& arguments, std::string* output = nullptr) {
    SECURITY_ATTRIBUTES inherit{};
    inherit.nLength = sizeof(inherit);
    inherit.bInheritHandle = TRUE;
    HANDLE readEnd = nullptr, writeEnd = nullptr;
    if (!CreatePipe(&readEnd, &writeEnd, &inherit, 0)) {
        return false;
    }
    SetHandleInformation(readEnd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdOutput = writeEnd;
    startup.hStdError = writeEnd;
    PROCESS_INFORMATION process{};
    const auto path = toolPath();
    std::wstring command = L"\"" + path + L"\" " + arguments;
    const BOOL started = CreateProcessW(path.c_str(), command.data(), nullptr, nullptr, TRUE,
                                        CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process);
    CloseHandle(writeEnd);
    if (!started) {
        CloseHandle(readEnd);
        return false;
    }
    char chunk[4096];
    DWORD count = 0;
    while (ReadFile(readEnd, chunk, sizeof(chunk), &count, nullptr) && count != 0) {
        if (output != nullptr && output->size() < 1024U * 1024U) {
            output->append(chunk, count);
        }
    }
    CloseHandle(readEnd);
    WaitForSingleObject(process.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(process.hProcess, &code);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    return code == 0;
}
// oldSyntax is set on the first Windows 10 releases, whose commands differ.
std::vector<PacketMonitor::Adapter> listAdapters(bool& oldSyntax) {
    std::string text;
    oldSyntax = !run(L"list", &text) || PacketMonitor::parseAdapters(text).empty();
    if (oldSyntax) {
        text.clear();
        run(L"comp list", &text);
    }
    return PacketMonitor::parseAdapters(text);
}
// Windows Server 2022 reports success when asked to start over a running recording, so the
// state is read first. An idle tool answers in one line, in the language of the system;
// a running one lists its settings.
bool anotherRecording() {
    std::string text;
    if (!run(L"status", &text)) {
        return false;
    }
    std::istringstream lines(text);
    std::string line;
    unsigned filled = 0;
    while (std::getline(lines, line)) {
        filled += line.find_first_not_of(" \t\r") != std::string::npos ? 1U : 0U;
    }
    return filled > 1;
}
bool administrator() {
    SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
    PSID group = nullptr;
    BOOL member = FALSE;
    if (AllocateAndInitializeSid(&authority, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &group)) {
        CheckTokenMembership(nullptr, group, &member);
        FreeSid(group);
    }
    return member != FALSE;
}
class LocalAdapter {
public:
    std::string mac, alias;
    sockaddr_in address{};
};
std::vector<LocalAdapter> localAdapters() {
    std::vector<LocalAdapter> found;
    ULONG size = 0;
    if (GetAdaptersAddresses(AF_INET, 0, nullptr, nullptr, &size) != ERROR_BUFFER_OVERFLOW) {
        return found;
    }
    std::vector<unsigned char> buffer(size);
    auto* first = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
    if (GetAdaptersAddresses(AF_INET, 0, nullptr, first, &size) != NO_ERROR) {
        return found;
    }
    for (const auto* a = first; a != nullptr; a = a->Next) {
        if (a->PhysicalAddressLength != 6) {
            continue;
        }
        LocalAdapter item;
        constexpr char digits[] = "0123456789abcdef";
        for (unsigned i = 0; i < 6; ++i) {
            item.mac += i != 0 ? ":" : "";
            item.mac += digits[a->PhysicalAddress[i] >> 4U];
            item.mac += digits[a->PhysicalAddress[i] & 15U];
        }
        item.alias = narrow(a->FriendlyName);
        if (a->FirstUnicastAddress != nullptr &&
            a->FirstUnicastAddress->Address.lpSockaddr->sa_family == AF_INET) {
            item.address =
                *reinterpret_cast<const sockaddr_in*>(a->FirstUnicastAddress->Address.lpSockaddr);
        }
        found.push_back(std::move(item));
    }
    return found;
}
// While the socket is open, Windows keeps the card in promiscuous mode. The packets
// themselves are read from Packet Monitor; nothing is received here.
class Promiscuous {
private:
    bool winsock_ = false;
    SOCKET socket_ = INVALID_SOCKET;

public:
    bool active = false;
    explicit Promiscuous(const std::string& mac) {
        WSADATA data{};
        winsock_ = WSAStartup(MAKEWORD(2, 2), &data) == 0;
        for (const auto& item : localAdapters()) {
            if (!winsock_ || active || item.mac != mac || item.address.sin_family != AF_INET) {
                continue;
            }
            if (socket_ != INVALID_SOCKET) {
                closesocket(socket_);
            }
            socket_ = socket(AF_INET, SOCK_RAW, IPPROTO_IP);
            sockaddr_in local = item.address;
            local.sin_port = 0;
            DWORD mode = RCVALL_ON, returned = 0;
            active = socket_ != INVALID_SOCKET &&
                     bind(socket_, reinterpret_cast<const sockaddr*>(&local), sizeof(local)) == 0 &&
                     WSAIoctl(socket_, SIO_RCVALL, &mode, sizeof(mode), nullptr, 0, &returned,
                              nullptr, nullptr) == 0;
        }
    }
    ~Promiscuous() {
        if (socket_ != INVALID_SOCKET) {
            closesocket(socket_);
        }
        if (winsock_) {
            WSACleanup();
        }
    }
    Promiscuous(const Promiscuous&) = delete;
    Promiscuous& operator=(const Promiscuous&) = delete;
};

std::atomic<bool> recording{false};
std::atomic<bool> ownFilters{false};
// Ctrl+C must not leave the system-wide recording running.
BOOL WINAPI stopOnExit(DWORD) {
    if (recording.exchange(false)) {
        run(L"stop");
    }
    if (ownFilters.exchange(false)) {
        run(L"filter remove");
    }
    return FALSE;
}
class Recording {
private:
    std::filesystem::path directory_;

public:
    explicit Recording(std::filesystem::path directory) : directory_(std::move(directory)) {
        std::filesystem::create_directories(directory_);
        SetConsoleCtrlHandler(stopOnExit, TRUE);
    }
    bool stop() {
        const bool stopped = !recording.exchange(false) || run(L"stop");
        if (ownFilters.exchange(false)) {
            run(L"filter remove");
        }
        return stopped;
    }
    ~Recording() {
        stop();
        SetConsoleCtrlHandler(stopOnExit, FALSE);
        std::error_code ec;
        std::filesystem::remove_all(directory_, ec);
    }
    Recording(const Recording&) = delete;
    Recording& operator=(const Recording&) = delete;
};
bool filtersPresent() {
    std::string text;
    run(L"filter list", &text);
    std::istringstream lines(text);
    std::string line;
    while (std::getline(lines, line)) {
        const auto first = line.find_first_not_of(' ');
        if (first != std::string::npos &&
            std::isdigit(static_cast<unsigned char>(line[first])) != 0) {
            return true;
        }
    }
    return false;
}
class NullBuffer : public std::streambuf {
    int_type overflow(int_type c) override {
        return traits_type::not_eof(c);
    }
};
} // namespace

std::vector<CaptureInterface> PacketMonitor::interfaces(std::string& problem) {
    problem.clear();
    if (!toolPresent()) {
        problem = "Capture needs Windows 10 version 2004 or later, or Npcap (https://npcap.com)";
        return {};
    }
    if (!administrator()) {
        problem = "Open the terminal with \"Run as administrator\" to capture packets";
        return {};
    }
    std::vector<CaptureInterface> result;
    const auto local = localAdapters();
    bool oldSyntax = false;
    for (const auto& adapter : listAdapters(oldSyntax)) {
        const auto match = std::find_if(local.begin(), local.end(),
                                        [&](const auto& item) { return item.mac == adapter.mac; });
        result.push_back(
            {adapter.name, match == local.end() ? std::string() : match->alias, adapter.mac});
    }
    if (result.empty()) {
        problem = "Windows Packet Monitor reported no network adapter";
    }
    return result;
}

std::string PacketMonitor::capture(const std::string& name, const CaptureOptions& options,
                                   const CaptureOptions::Sink& sink, std::string& source) {
    bool oldSyntax = false;
    const auto adapters = listAdapters(oldSyntax);
    const auto chosen = std::find_if(adapters.begin(), adapters.end(),
                                     [&](const auto& item) { return item.name == name; });
    if (chosen == adapters.end()) {
        return "Adapter no longer present";
    }
    if (!oldSyntax && anotherRecording()) {
        source = "Windows Packet Monitor";
        return "Packet Monitor is already recording for another program; end that first "
               "(pktmon status)";
    }
    std::optional<Promiscuous> promiscuous;
    if (options.promiscuous) {
        promiscuous.emplace(chosen->mac);
        // LLDP still arrives without it: Windows itself listens for LLDP.
        if (!promiscuous->active && !options.discoveryOnly) {
            return "Promiscuous mode needs an IPv4 address on this adapter, or Npcap";
        }
    }
    const bool all = promiscuous && promiscuous->active;
    source =
        all ? "Windows Packet Monitor (promiscuous)" : "Windows Packet Monitor (non-promiscuous)";
    const auto directory = std::filesystem::temp_directory_path() /
                           ("eye_horus_capture_" + std::to_string(GetCurrentProcessId()) + "_" +
                            std::to_string(GetTickCount64()));
    Recording session(directory);
    const bool foreignFilters = filtersPresent();
    if (foreignFilters) {
        source += "; existing pktmon filters limit what is seen";
    } else if (options.discoveryOnly) {
        // Without a filter a busy link would overwrite the rare LLDP/CDP frames.
        ownFilters = true;
        if (!run(L"filter add EyeHorusLldp -d 0x88CC") ||
            !run(L"filter add EyeHorusCdp -m 01-00-0C-CC-CC-CC")) {
            return "Packet Monitor rejected the LLDP/CDP filter";
        }
    }
    const auto log = directory / "capture.etl", converted = directory / "capture.pcapng";
    const std::wstring component = std::to_wstring(chosen->id);
    const std::wstring size = options.discoveryOnly ? L"2048" : L"256";
    const std::wstring file = L" --file-name \"" + log.wstring() + L"\" --file-size 64";
    if (!run(oldSyntax ? L"start --etw -c " + component + L" -p " + size + L" -f \"" +
                             log.wstring() + L"\" -s 64"
                       : L"start --capture --comp " + component + L" --pkt-size " + size + file)) {
        return "Packet Monitor could not start (pktmon status shows its state)";
    }
    recording = true;
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(options.seconds);
    while (std::chrono::steady_clock::now() < end && !(options.stopped && options.stopped())) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    if (!session.stop()) {
        return "Packet Monitor did not stop cleanly";
    }
    if (!run(oldSyntax
                 ? L"pcapng \"" + log.wstring() + L"\" -o \"" + converted.wstring() + L"\""
                 : L"etl2pcap \"" + log.wstring() + L"\" --out \"" + converted.wstring() + L"\"")) {
        return "Packet Monitor could not convert its recording";
    }
    std::error_code ec;
    if (std::filesystem::file_size(converted, ec) < 24 || ec) {
        return ec ? "Packet Monitor wrote no recording" : "";
    }
    NullBuffer buffer;
    std::ostream ignored(&buffer);
    std::uint64_t frames = 0;
    const bool complete = PcapInspector::readFrames(
        converted.string(), ignored,
        [&](const unsigned char* bytes, std::size_t captured, std::size_t wire, int link,
            const std::string&, std::uint64_t micros) {
            if (++frames > options.frameLimit) {
                return;
            }
            constexpr int kWifi = 105;
            if (link != kWifi) {
                sink(bytes, captured, wire, link, micros);
            } else if (const auto frame = ethernetFromWifi(bytes, captured)) {
                sink(frame->data(), frame->size(), wire - (captured - frame->size()), 1, micros);
            }
        });
    return complete || frames >= options.frameLimit ? "" : "The recording could not be read fully";
}
#endif
} // namespace netops
