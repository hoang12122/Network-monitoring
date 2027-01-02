// The way into a Windows computer for RemoteHelp: the samba tools, or Windows itself.
#include "eye_horus/LocalPrograms.h"
#include "eye_horus/RansomSigns.h"
#include "eye_horus/RemoteHelp.h"

#include <chrono>
#include <map>
#include <stdexcept>

#if defined(_WIN32)
#include <windows.h>
#endif

namespace eyehorus {
namespace {
namespace fs = std::filesystem;
#if defined(_WIN32)
class NativeRemote : public RemoteWindows {
public:
    explicit NativeRemote(std::string host) : host_(std::move(host)) {}
    void makeFolder(const std::string& folder) override {
        std::error_code ec;
        fs::create_directory(path(folder), ec);
        if (ec)
            fail(ec);
    }
    void upload(const fs::path& file, const std::string& to) override {
        std::error_code ec;
        fs::copy_file(file, path(to), fs::copy_options::overwrite_existing, ec);
        if (ec)
            fail(ec);
    }
    std::size_t download(const std::string& folder, const std::string& pattern, bool deep,
                         const fs::path& to) override {
        std::size_t count = 0;
        std::error_code ec;
        for (fs::directory_iterator it(path(folder), ec), end; !ec && it != end; it.increment(ec)) {
            const auto name = it->path().filename();
            std::error_code one;
            if (it->is_symlink(one))
                continue;
            if (it->is_directory(one)) {
                if (deep)
                    count += download(folder + "\\" + name.u8string(), pattern, deep, to / name);
            } else if (RansomSigns::matches(pattern, name.u8string())) {
                fs::create_directories(to, one);
                count +=
                    fs::copy_file(it->path(), to / name, fs::copy_options::overwrite_existing, one)
                        ? 1
                        : 0;
            }
        }
        return count;
    }
    void fetch(char drive, const std::string& file, const fs::path& to) override {
        std::error_code ec;
        fs::copy_file(fs::u8path("\\\\" + host_ + "\\" + drive + "$\\" + file), to, ec);
        if (ec)
            fail(ec);
    }
    void run(const std::string& service, const std::string& command) override {
        const auto manager = OpenSCManagerA(("\\\\" + host_).c_str(), nullptr,
                                            SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE);
        if (!manager)
            fail(std::error_code(static_cast<int>(GetLastError()), std::system_category()));
        const auto made =
            CreateServiceA(manager, service.c_str(), service.c_str(), SERVICE_START | DELETE,
                           SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_IGNORE,
                           command.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
        const auto error = GetLastError();
        if (made) {
            // The command is no real service, so this ends with an error after it was started.
            StartServiceA(made, 0, nullptr);
            DeleteService(made);
            CloseServiceHandle(made);
        }
        CloseServiceHandle(manager);
        if (!made)
            fail(std::error_code(static_cast<int>(error), std::system_category()));
    }

private:
    fs::path path(const std::string& below) const {
        return fs::u8path("\\\\" + host_ + "\\C$\\" + below);
    }
    [[noreturn]] static void fail(const std::error_code& ec) {
        throw std::runtime_error(ec.value() == ERROR_ACCESS_DENIED ? "denied"
                                 : ec.value() == ERROR_LOGON_FAILURE
                                     ? "login"
                                     : "Windows error " + std::to_string(ec.value()));
    }
    std::string host_;
};
#else
class SambaRemote : public RemoteWindows {
public:
    SambaRemote(std::string host, ShareLogin login)
        : host_(std::move(host)), login_(std::move(login)) {}
    void makeFolder(const std::string& folder) override {
        smb("mkdir \"" + folder + "\"");
    }
    void upload(const fs::path& file, const std::string& to) override {
        smb("put \"" + plain(file) + "\" \"" + to + "\"", 3600);
    }
    std::size_t download(const std::string& folder, const std::string& pattern, bool deep,
                         const fs::path& to) override {
        // Single files that cannot be read must not stop the others. With -D a missing folder ends
        // it; a "cd" in the commands would go on with "mget" in the folder above, the whole drive.
        smb("lcd \"" + plain(to) + "\";prompt OFF;recurse " + (deep ? "ON" : "OFF") + ";mask \"" +
                pattern + "\";mget *",
            4 * 3600, false, 'C', folder);
        std::size_t count = 0;
        std::error_code ec;
        for (fs::recursive_directory_iterator it(to, ec), end; !ec && it != end; it.increment(ec))
            count += it->is_regular_file(ec) ? 1 : 0;
        return count;
    }
    void fetch(char drive, const std::string& file, const fs::path& to) override {
        smb("get \"" + file + "\" \"" + plain(to) + "\"", 4 * 3600, true, drive);
    }
    void run(const std::string& service, const std::string& command) override {
        net({"create", service, service, command}, true);
        // The command is no real service, so this ends with an error after it was started.
        net({"start", service}, false);
        net({"delete", service}, false);
    }

private:
    static std::string plain(const fs::path& path) {
        const auto text = path.u8string();
        if (text.find_first_of("\";\n\r") != std::string::npos)
            throw std::runtime_error("The path has characters that do not fit: " + text);
        return text;
    }
    void smb(const std::string& commands, unsigned seconds = 120, bool strict = true,
             char drive = 'C', const std::string& folder = {}) const {
        std::vector<std::string> command{LocalPrograms::find("smbclient"),
                                         "//" + host_ + "/" + drive + "$"};
        if (!folder.empty())
            command.insert(command.end(), {"-D", folder});
        command.insert(command.end(), {"-c", commands});
        call(std::move(command), seconds, strict);
    }
    void net(std::vector<std::string> words, bool strict) const {
        words.insert(words.begin(), {LocalPrograms::find("net"), "rpc", "service"});
        words.insert(words.end(), {"-S", host_});
        call(std::move(words), 90, strict);
    }
    // The password goes through the environment, as in ShareReader.
    void call(std::vector<std::string> command, unsigned seconds, bool strict) const {
        command.push_back("--user=" + login_.user);
        if (command[0].empty())
            throw std::runtime_error("tool");
        std::mutex mutex;
        std::string problem;
        ChildProcess child;
        if (!child.start(command, {{"LC_ALL", "C.UTF-8"}, {"PASSWD", login_.password}},
                         [&](const std::string& line) {
                             const auto at = line.find("NT_STATUS_");
                             const std::lock_guard<std::mutex> lock(mutex);
                             if (at != std::string::npos && problem.empty())
                                 problem = line.substr(
                                     at, line.find_first_not_of(
                                             "ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789", at) -
                                             at);
                             else if (line.find("WERR_ACCESS_DENIED") != std::string::npos)
                                 problem = "NT_STATUS_ACCESS_DENIED";
                         }))
            throw std::runtime_error("tool");
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
        bool late = false;
        while (child.running() && !late) {
            std::this_thread::sleep_for(std::chrono::milliseconds(30));
            late = std::chrono::steady_clock::now() > until;
        }
        child.stop();
        const auto fatal = problem.find("LOGON") != std::string::npos ||
                           problem.find("ACCOUNT") != std::string::npos ||
                           problem.find("PASSWORD") != std::string::npos;
        if (fatal)
            throw std::runtime_error("login");
        if (!strict)
            return;
        if (problem == "NT_STATUS_ACCESS_DENIED")
            throw std::runtime_error("denied");
        if (!problem.empty() && problem != "NT_STATUS_OK" &&
            problem != "NT_STATUS_OBJECT_NAME_COLLISION")
            throw std::runtime_error(problem);
        if (late)
            throw std::runtime_error("late");
    }
    std::string host_;
    ShareLogin login_;
};
#endif
} // namespace

std::unique_ptr<RemoteWindows> RemoteWindows::system(const std::string& host,
                                                     const ShareLogin& login) {
#if defined(_WIN32)
    (void)login; // the account that is signed in, or the one given to "net use"
    return std::make_unique<NativeRemote>(host);
#else
    return std::make_unique<SambaRemote>(host, login);
#endif
}
bool RemoteWindows::available() {
#if defined(_WIN32)
    return true;
#else
    return !LocalPrograms::find("smbclient").empty() && !LocalPrograms::find("net").empty();
#endif
}
} // namespace eyehorus
