#include "eye_horus/RemoteHelp.h"
#include "NetworkOperations.h"
#include "eye_horus/AuditLog.h"
#include "eye_horus/EvidencePackage.h"
#include "eye_horus/LocalPrograms.h"
#include "eye_horus/RansomPlan.h"
#include "eye_horus/ToolAdvisor.h"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <random>
#include <sstream>
#include <stdexcept>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace eyehorus {
namespace {
namespace fs = std::filesystem;
constexpr const char* kIsolation = "Windows\\EyeHorus-isolation";
constexpr const char* kEvidence = "Windows\\EyeHorus-evidence";

// Only SYSTEM and administrators may look into the folder: it holds the registry.
std::string head() {
    return "@echo off\r\n"
           "set S=%SystemRoot%\\System32\r\n"
           "cd /d \"%~dp0\"\r\n"
           "del done-*.txt 2>nul\r\n"
           "%S%\\icacls.exe . /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F "
           "*S-1-5-32-544:(OI)(CI)F >nul\r\n";
}
// The last word comes by renaming, so it is never read half written.
std::string tail() {
    return "echo ok> word.txt\r\n"
           "move /y word.txt done-%1.txt >nul\r\n"
           "exit /b 0\r\n"
           ":failed\r\n"
           "echo failed> word.txt\r\n"
           "move /y word.txt done-%1.txt >nul\r\n"
           "exit /b 1\r\n";
}
// A folder of this computer for what comes in. Made under sudo it belongs to the person, as the
// samba tools run as that person.
class Incoming {
public:
    explicit Incoming(const fs::path& path) : path_(path) {
        std::error_code ec;
        fs::create_directories(path_);
        fs::permissions(path_, fs::perms::owner_all, ec);
        mine(path_);
    }
    ~Incoming() {
        std::error_code ec;
        if (!keep_)
            fs::remove_all(path_, ec);
    }
    Incoming(const Incoming&) = delete;
    Incoming& operator=(const Incoming&) = delete;
    fs::path folder(const std::string& name) const {
        const auto out = path_ / name;
        fs::create_directories(out);
        mine(out);
        return out;
    }
    const fs::path& path() const {
        return path_;
    }
    void keep() {
        keep_ = true;
    }

private:
    static void mine(const fs::path& path) {
#if !defined(_WIN32)
        const char *user = std::getenv("SUDO_UID"), *group = std::getenv("SUDO_GID");
        if (geteuid() == 0 && user && group &&
            lchown(path.c_str(), static_cast<uid_t>(std::strtoul(user, nullptr, 10)),
                   static_cast<gid_t>(std::strtoul(group, nullptr, 10))) != 0)
            throw std::runtime_error("Cannot hand over " + path.u8string());
#else
        (void)path;
#endif
    }
    fs::path path_;
    bool keep_ = false;
};
fs::path incomingPath(const std::string& dataDir, const std::string& address) {
    return fs::absolute(fs::u8path(dataDir)) / "incoming" /
           (address + "-" + std::to_string(std::time(nullptr)));
}
std::string reasonVi(const std::string& reason) {
    if (reason == "login")
        return "sai tài khoản hoặc mật khẩu";
    if (reason == "denied")
        return "tài khoản không có quyền quản trị từ xa trên máy đó. Hãy dùng tài khoản "
               "Administrator có sẵn của chính máy đó";
    if (reason == "tool")
        return "máy này chưa có smbclient và net (Kali: sudo apt install smbclient "
               "samba-common-bin)";
    if (reason == "late")
        return "máy đó không trả lời kịp";
    return reason;
}
} // namespace

RemoteHelp::RemoteHelp(std::string dataDir, Make make)
    : dataDir_(std::move(dataDir)), make_(make ? std::move(make) : [](const Order& order) {
          return RemoteWindows::system(order.address, order.login);
      }) {}
RemoteHelp::~RemoteHelp() {
    stop_ = true;
    wait();
}
void RemoteHelp::wait() {
    const std::lock_guard<std::mutex> one(startMutex_);
    if (thread_.joinable())
        thread_.join();
}
RemoteHelp::Progress RemoteHelp::progress() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return progress_;
}
void RemoteHelp::say(const std::string& vi, const std::string& en) {
    const std::lock_guard<std::mutex> lock(mutex_);
    progress_.lines.push_back({vi, en});
}
std::string RemoteHelp::ownAddress(const std::string& target) {
    // Connecting a UDP socket sends nothing; it only chooses the way.
    std::string out;
    sockaddr_in to{}, own{};
    to.sin_family = AF_INET;
    to.sin_port = htons(445);
    if (inet_pton(AF_INET, target.c_str(), &to.sin_addr) != 1)
        return out;
#if defined(_WIN32)
    WSADATA data;
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0)
        return out;
    const auto s = socket(AF_INET, SOCK_DGRAM, 0);
    const bool open = s != INVALID_SOCKET;
#else
    const auto s = socket(AF_INET, SOCK_DGRAM, 0);
    const bool open = s >= 0;
#endif
    socklen_t size = sizeof own;
    char text[INET_ADDRSTRLEN] = "";
    if (open && connect(s, reinterpret_cast<const sockaddr*>(&to), sizeof to) == 0 &&
        getsockname(s, reinterpret_cast<sockaddr*>(&own), &size) == 0 &&
        inet_ntop(AF_INET, &own.sin_addr, text, sizeof text))
        out = text;
#if defined(_WIN32)
    if (open)
        closesocket(s);
    WSACleanup();
#else
    if (open)
        close(s);
#endif
    return out;
}
std::string RemoteHelp::isolateScript(const std::vector<std::string>& allow) {
    std::string who;
    for (const auto& address : allow) {
        if (!ToolAdvisor::localAddress(address))
            throw std::invalid_argument("Only private addresses can stay reachable");
        who += (who.empty() ? "" : ",") + address;
    }
    if (who.empty())
        throw std::invalid_argument("One address has to stay reachable");
    const std::string rule = "%S%\\netsh.exe advfirewall firewall add rule name=\"Eye Horus\" ";
    return head() +
           // The first backup is the real one; a second isolation must not replace it.
           "if not exist before.wfw %S%\\netsh.exe advfirewall export \"%~dp0before.wfw\" >nul\r\n"
           "if not exist before.wfw goto failed\r\n"
           "%S%\\netsh.exe advfirewall firewall set rule name=all new enable=no >nul\r\n" +
           rule + "dir=in action=allow remoteip=" + who + " >nul || goto undo\r\n" + rule +
           "dir=out action=allow remoteip=" + who + " >nul || goto undo\r\n" +
           // Without DHCP the computer would lose its address, and with it this way in.
           rule +
           "dir=out action=allow protocol=udp localport=68 remoteport=67 >nul || goto undo\r\n"
           "%S%\\netsh.exe advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound "
           ">nul || goto undo\r\n"
           "%S%\\netsh.exe advfirewall set allprofiles state on >nul || goto undo\r\n" +
           "goto good\r\n"
           ":undo\r\n"
           "%S%\\netsh.exe advfirewall import \"%~dp0before.wfw\" >nul\r\n"
           "goto failed\r\n"
           ":good\r\n" +
           tail();
}
std::string RemoteHelp::releaseScript() {
    return head() +
           "if not exist before.wfw goto failed\r\n"
           "%S%\\netsh.exe advfirewall import \"%~dp0before.wfw\" >nul || goto failed\r\n"
           "ren before.wfw before-%RANDOM%%RANDOM%.wfw\r\n" +
           tail();
}
std::string RemoteHelp::collectScript(char memoryDrive) {
    std::string out = head();
    if (memoryDrive)
        out +=
            std::string("memory.exe ") + memoryDrive + ":\\EyeHorus-ram.raw > memory.txt 2>&1\r\n";
    out += "mkdir state registry 2>nul\r\n"
           "%S%\\netstat.exe -anob > state\\netstat.txt 2>&1\r\n"
           "%S%\\tasklist.exe /v > state\\tasklist.txt 2>&1\r\n"
           "%S%\\tasklist.exe /svc > state\\services.txt 2>&1\r\n"
           "%S%\\quser.exe > state\\quser.txt 2>&1\r\n"
           "%S%\\net.exe session > state\\sessions.txt 2>&1\r\n"
           "%S%\\arp.exe -a > state\\arp.txt 2>&1\r\n"
           "%S%\\ipconfig.exe /all > state\\ipconfig.txt 2>&1\r\n"
           "%S%\\schtasks.exe /query /v /fo list > state\\tasks.txt 2>&1\r\n"
           "for %%h in (SYSTEM SOFTWARE SAM SECURITY) do %S%\\reg.exe save HKLM\\%%h "
           "registry\\%%h.hiv /y >nul 2>&1\r\n"
           "if not exist registry\\SYSTEM.hiv goto failed\r\n";
    return out + tail();
}
void RemoteHelp::start(Order order) {
    if (order.action != "isolate" && order.action != "release" && order.action != "collect")
        throw std::invalid_argument("Unknown action");
    if (!ToolAdvisor::localAddress(order.address))
        throw std::invalid_argument("Use one private IPv4 address");
    for (const auto* text : {&order.login.user, &order.login.password, &order.person})
        if (text->size() > 200 ||
            std::any_of(text->begin(), text->end(), [](unsigned char c) { return c < 32; }))
            throw std::invalid_argument("The account or password has characters that do not fit");
    if (ShareReader::takesLogin() && order.login.user.empty())
        throw std::invalid_argument("An administrator of that computer is needed");
    if (order.action == "isolate") {
        if (order.allow.empty())
            order.allow = ownAddress(order.address);
        std::vector<std::string> allow;
        std::istringstream in(order.allow);
        for (std::string one; std::getline(in, one, ',');)
            allow.push_back(one);
        isolateScript(allow); // throws for a wrong list
    }
    if (!order.memoryTool.empty()) {
        std::error_code ec;
        if (!fs::is_regular_file(fs::u8path(order.memoryTool), ec))
            throw std::invalid_argument("This memory tool cannot be read: " + order.memoryTool);
        if (!((order.memoryDrive >= 'A' && order.memoryDrive <= 'Z') ||
              (order.memoryDrive >= 'a' && order.memoryDrive <= 'z')))
            throw std::invalid_argument("Name the drive of that computer for the memory image");
    }
    const std::lock_guard<std::mutex> one(startMutex_);
    if (progress().running)
        throw std::runtime_error("Another remote action is running");
    if (thread_.joinable())
        thread_.join();
    AuditLog(dataDir_).write("ransom-remote", order.address, "started",
                             order.action + " by " + order.person +
                                 (order.login.user.empty() ? "" : ", account " + order.login.user));
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        progress_ = Progress();
        progress_.running = true;
        progress_.action = order.action;
        progress_.address = order.address;
    }
    thread_ = std::thread([this, order = std::move(order)] { work(order); });
}
void RemoteHelp::work(const Order& order) {
    std::string error;
    try {
        const auto remote = make_(order);
        if (order.action == "isolate")
            isolate(order, *remote);
        else if (order.action == "release")
            release(order, *remote);
        else
            collect(order, *remote);
    } catch (const std::exception& e) {
        error = e.what();
        say("Không xong: " + reasonVi(error), "Failed: " + error);
    }
    try {
        AuditLog(dataDir_).write("ransom-remote", order.address, error.empty() ? "done" : "failed",
                                 order.action + (error.empty() ? "" : ": " + error));
    } catch (const std::exception& e) {
        error = e.what();
    }
    const std::lock_guard<std::mutex> lock(mutex_);
    progress_.error = error;
    progress_.done = error.empty();
    progress_.running = false;
}
void RemoteHelp::script(RemoteWindows& remote, const std::string& folder, const std::string& text,
                        unsigned seconds) {
    Incoming place(incomingPath(dataDir_, "script"));
    {
        std::ofstream out(place.path() / "run.cmd", std::ios::binary);
        out << text;
        if (!out.flush())
            throw std::runtime_error("Cannot write the script");
    }
    std::error_code ec;
    fs::permissions(place.path() / "run.cmd", fs::perms::others_read | fs::perms::group_read,
                    fs::perm_options::add, ec);
    remote.upload(place.path() / "run.cmd", folder + "\\run.cmd");
    std::random_device random;
    // A word of its own for each run, so an older one is never taken for the answer.
    const auto token = std::to_string(random() % 1000000000U);
    const auto word = "done-" + token + ".txt";
    remote.run("EyeHorus" + std::to_string(random() % 1000000U),
               "C:\\Windows\\System32\\cmd.exe /c start \"\" /b C:\\Windows\\System32\\cmd.exe /c "
               "C:\\" +
                   folder + "\\run.cmd " + token);
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
    const auto answer = place.folder("answer");
    while (!stop_ && std::chrono::steady_clock::now() < until) {
        try {
            if (remote.download(folder, word, false, answer)) {
                std::ifstream in(answer / word);
                std::string said;
                in >> said;
                if (said == "ok")
                    return;
                throw std::invalid_argument("The script failed on that computer");
            }
        } catch (const std::runtime_error&) {
            // the firewall is changing; ask again
        }
        std::this_thread::sleep_for(std::chrono::seconds(1));
    }
    throw std::runtime_error("late");
}
void RemoteHelp::isolate(const Order& order, RemoteWindows& remote) {
    std::vector<std::string> allow;
    std::istringstream in(order.allow.empty() ? ownAddress(order.address) : order.allow);
    for (std::string one; std::getline(in, one, ',');)
        allow.push_back(one);
    say("Đang đặt tường lửa của " + order.address + ", chỉ cho " + order.allow + " kết nối",
        "Setting the firewall of " + order.address + " to let only " + order.allow + " through");
    try {
        remote.makeFolder(kIsolation);
    } catch (const std::runtime_error& e) {
        if (std::string(e.what()).rfind("NT_STATUS_OBJECT_NAME", 0) != 0)
            throw;
    }
    script(remote, kIsolation, isolateScript(allow), 120);
    RansomPlan(dataDir_).done(order.address, "offline", order.person,
                              "tường lửa từ xa / remote firewall, " + order.allow);
    say("Đã cô lập bằng tường lửa của máy đó. Mã độc có quyền quản trị vẫn gỡ được, nên hãy rút "
        "mạng hoặc tắt cổng switch ngay khi có thể",
        "Isolated by the firewall of that computer. Malware with administrator rights can undo it, "
        "so unplug it or shut the switch port as soon as you can");
}
void RemoteHelp::release(const Order& order, RemoteWindows& remote) {
    say("Đang trả lại tường lửa cũ của " + order.address,
        "Putting the firewall of " + order.address + " back");
    script(remote, kIsolation, releaseScript(), 120);
    RansomPlan(dataDir_).undo(order.address, "offline");
    say("Đã gỡ cô lập. Máy vẫn bị đánh dấu nhiễm cho tới khi bạn bỏ dấu",
        "Released. The computer stays marked as infected until you remove the mark");
}
void RemoteHelp::collect(const Order& order, RemoteWindows& remote) {
    try {
        remote.makeFolder(kEvidence);
    } catch (const std::runtime_error& e) {
        if (std::string(e.what()).rfind("NT_STATUS_OBJECT_NAME", 0) != 0)
            throw;
    }
    const bool memory = !order.memoryTool.empty();
    if (memory) {
        remote.upload(fs::u8path(order.memoryTool), std::string(kEvidence) + "\\memory.exe");
        say("Đang chụp RAM trước, có thể mất nhiều phút",
            "Taking the memory first, which may take many minutes");
    } else {
        say("Không chụp RAM: chưa chọn công cụ. RAM mất khi máy tắt, nên hãy chụp riêng",
            "No memory image: no tool was chosen. Memory is lost at power off, so take it "
            "separately");
    }
    say("Đang ghi kết nối, tiến trình và registry",
        "Writing connections, processes and the registry");
    script(remote, kEvidence, collectScript(memory ? order.memoryDrive : '\0'),
           memory ? 3 * 3600 : 900);

    Incoming place(incomingPath(dataDir_, order.address));
    place.keep(); // until everything is sealed
    const RansomPlan plan(dataDir_);
    const auto tar = LocalPrograms::find("tar");
    if (tar.empty())
        throw std::runtime_error("The program tar is missing on this computer");
    const auto pack = [&](const std::string& step) {
        const auto file = place.path() / (step + ".tar");
        ChildProcess child;
        if (!child.start({tar, "-cf", file.u8string(), "-C", place.path().u8string(), step}))
            throw std::runtime_error("tar did not start");
        while (child.running())
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        std::error_code ec;
        if (!fs::exists(file, ec))
            throw std::runtime_error("tar wrote no file");
        const auto sealed = plan.seal(order.address, step, file.u8string(), order.person);
        say("Đã niêm phong " + step + ".tar, SHA-256 " + sealed.sha256,
            "Sealed " + step + ".tar, SHA-256 " + sealed.sha256);
        return sealed;
    };
    RansomPlan::Sealed last;
    bool whole = true; // nothing is left that exists only here
    for (const char* step : {"state", "registry"}) {
        const auto folder = place.folder(step);
        if (remote.download(std::string(kEvidence) + "\\" + step, "*", false, folder) == 0)
            throw std::runtime_error(std::string("Nothing came for ") + step);
        last = pack(step);
    }
    say("Đang chép nhật ký", "Copying the logs");
    place.folder("logs");
    class Source {
    public:
        const char *folder, *pattern, *to;
    };
    std::size_t files = 0;
    for (const auto& source : {Source{"Windows\\System32\\winevt\\Logs", "*.evtx", "evtx"},
                               Source{"Windows\\Prefetch", "*", "prefetch"},
                               Source{"Windows\\System32\\Tasks", "*", "tasks"},
                               Source{"Windows\\CryptoGuard", "*", "cryptoguard"},
                               Source{"ProgramData\\HitmanPro.Alert", "*", "hitmanpro"},
                               Source{"ProgramData\\Sophos", "*.log", "sophos"},
                               Source{"Program Files\\Microsoft SQL Server", "ERRORLOG*", "sql"},
                               Source{"inetpub\\logs\\LogFiles", "*.log", "iis"}}) {
        const auto count = remote.download(source.folder, source.pattern, true,
                                           place.folder(std::string("logs/") + source.to));
        files += count;
        say(std::string(source.to) + ": " + std::to_string(count) + " file",
            std::string(source.to) + ": " + std::to_string(count) + " files");
    }
    if (files)
        last = pack("logs");
    if (memory) {
        say("Đang chép file RAM", "Copying the memory image");
        const auto file = place.path() / ("ram-" + order.address + ".raw");
        remote.fetch(order.memoryDrive, "EyeHorus-ram.raw", file);
        last = plan.seal(order.address, "memory", file.u8string(), order.person);
        if (!last.copied) {
            say("File RAM lớn nên chỉ ghi mã băm vào gói. File nằm ở " + file.u8string(),
                "The memory image is large, so only its hash is in the package. The file is " +
                    file.u8string());
            for (const char* part :
                 {"state", "registry", "logs", "state.tar", "registry.tar", "logs.tar"}) {
                std::error_code ec;
                fs::remove_all(place.path() / part, ec);
            }
            whole = false;
        }
    }
    std::error_code ec;
    if (whole)
        fs::remove_all(place.path(), ec);
    say("Gói bằng chứng: " + last.folder +
            ". Dấu vân tay, hãy ghi ra nơi khác: " + last.fingerprint,
        "Evidence package: " + last.folder +
            ". Fingerprint, write it down elsewhere: " + last.fingerprint);
}
} // namespace eyehorus
