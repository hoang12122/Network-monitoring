#include "eye_horus/LocalPrograms.h"

#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <system_error>
#include <utility>

#if defined(_WIN32)
#include <windows.h>

#include <shellapi.h>
#else
#include <csignal>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/prctl.h>
#endif
extern char** environ;
#endif

namespace eyehorus {
namespace {
namespace fs = std::filesystem;
std::string variable(const char* name) {
    const char* text = std::getenv(name);
    return text ? text : "";
}
bool usable(const fs::path& path) {
    std::error_code ec;
    if (!fs::is_regular_file(path, ec))
        return false;
#if defined(_WIN32)
    return true;
#else
    return access(path.c_str(), X_OK) == 0;
#endif
}
#if defined(_WIN32)
// Quotes one argument the way the C runtime of the started program takes it apart again.
std::string quoted(const std::string& text) {
    std::string out = "\"";
    std::size_t slashes = 0;
    for (const char c : text) {
        if (c == '"')
            out.append(slashes + 1, '\\');
        slashes = c == '\\' ? slashes + 1 : 0;
        out += c;
    }
    out.append(slashes, '\\');
    return out + '"';
}
std::string commandLine(const std::vector<std::string>& command) {
    std::string line;
    for (const auto& item : command)
        line += (line.empty() ? "" : " ") + quoted(item);
    return line;
}
HANDLE handle(std::intptr_t value) {
    return reinterpret_cast<HANDLE>(value);
}
#else
// The person behind sudo. Browsers refuse root, and little else here needs it.
class Person {
public:
    Person() {
        home = variable("HOME");
        const auto user = std::strtoul(variable("SUDO_UID").c_str(), nullptr, 10);
        const auto* entry = geteuid() == 0 && user ? getpwuid(static_cast<uid_t>(user)) : nullptr;
        if (!entry)
            return;
        other = true;
        uid = entry->pw_uid;
        gid = entry->pw_gid;
        name = entry->pw_name;
        home = entry->pw_dir;
    }
    bool other = false;
    uid_t uid = 0;
    gid_t gid = 0;
    std::string name, home;
};
// Everything a child needs, prepared before fork(): after it, in a program with threads,
// only system calls are safe.
class Prepared {
public:
    Prepared(const std::vector<std::string>& command,
             const std::map<std::string, std::string>& extra, bool keepRights)
        : arguments_(command) {
        if (keepRights)
            person_.other = false;
        auto changed = extra;
        if (person_.other) {
            const auto runtime = "/run/user/" + std::to_string(person_.uid);
            changed["HOME"] = person_.home;
            changed["USER"] = changed["LOGNAME"] = person_.name;
            changed["XDG_RUNTIME_DIR"] = runtime;
            changed["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=" + runtime + "/bus";
        }
        for (char** item = environ; *item; ++item) {
            const std::string text = *item;
            if (!changed.count(text.substr(0, text.find('='))))
                environment_.push_back(text);
        }
        for (const auto& item : changed)
            environment_.push_back(item.first + "=" + item.second);
        for (auto& item : arguments_)
            argv_.push_back(item.data());
        for (auto& item : environment_)
            envp_.push_back(item.data());
        argv_.push_back(nullptr);
        envp_.push_back(nullptr);
        silent_ = open("/dev/null", O_RDWR | O_CLOEXEC);
    }
    ~Prepared() {
        if (silent_ >= 0)
            close(silent_);
    }
    Prepared(const Prepared&) = delete;
    Prepared& operator=(const Prepared&) = delete;

    // Only in the child.
    [[noreturn]] void run(int output, bool tied) const {
        if (person_.other) {
            const gid_t group = person_.gid;
            if (setgroups(1, &group) != 0 || setgid(person_.gid) != 0 || setuid(person_.uid) != 0)
                _exit(126);
        }
#if defined(__linux__)
        if (tied)
            prctl(PR_SET_PDEATHSIG, SIGTERM); // also when Eye Horus is killed
#else
        (void)tied;
#endif
        sigset_t none;
        sigemptyset(&none);
        sigprocmask(SIG_SETMASK, &none, nullptr);
        dup2(silent_, 0);
        dup2(output >= 0 ? output : silent_, 1);
        dup2(output >= 0 ? output : silent_, 2);
        execve(argv_[0], argv_.data(), envp_.data());
        _exit(127);
    }

private:
    Person person_;
    std::vector<std::string> arguments_, environment_;
    std::vector<char*> argv_, envp_;
    int silent_ = -1;
};
#endif
} // namespace

// --- A program that ends with Eye Horus ---

ChildProcess::~ChildProcess() {
    stop();
}
void ChildProcess::read(Lines lines) {
    std::string waiting;
    char buffer[2048];
    while (true) {
#if defined(_WIN32)
        DWORD got = 0;
        if (!ReadFile(handle(output_), buffer, sizeof(buffer), &got, nullptr) || got == 0)
            break;
#else
        const auto got = ::read(static_cast<int>(output_), buffer, sizeof(buffer));
        if (got <= 0)
            break;
#endif
        waiting.append(buffer, static_cast<std::size_t>(got));
        for (std::size_t end; (end = waiting.find('\n')) != std::string::npos;) {
            lines(waiting.substr(0, end));
            waiting.erase(0, end + 1);
        }
        if (waiting.size() > 65536)
            waiting.clear();
    }
    if (!waiting.empty())
        lines(waiting); // the last words of a program that failed
}
#if defined(_WIN32)
bool ChildProcess::start(const std::vector<std::string>& command,
                         const std::map<std::string, std::string>& environment, Lines lines,
                         bool /*keepRights*/) {
    stop();
    HANDLE reading = nullptr, writing = nullptr;
    STARTUPINFOA startup{};
    startup.cb = sizeof(startup);
    if (lines) {
        SECURITY_ATTRIBUTES inherited{};
        inherited.nLength = sizeof(inherited);
        inherited.bInheritHandle = TRUE;
        if (!CreatePipe(&reading, &writing, &inherited, 0))
            return false;
        SetHandleInformation(reading, HANDLE_FLAG_INHERIT, 0);
        startup.dwFlags = STARTF_USESTDHANDLES;
        startup.hStdOutput = startup.hStdError = writing;
    }
    for (const auto& item : environment)
        SetEnvironmentVariableA(item.first.c_str(), item.second.c_str());
    auto line = commandLine(command);
    PROCESS_INFORMATION started{};
    const BOOL ok =
        CreateProcessA(command[0].c_str(), line.data(), nullptr, nullptr, lines ? TRUE : FALSE,
                       CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr, nullptr, &startup, &started);
    for (const auto& item : environment)
        SetEnvironmentVariableA(item.first.c_str(), nullptr);
    if (writing)
        CloseHandle(writing);
    if (!ok) {
        if (reading)
            CloseHandle(reading);
        return false;
    }
    // Windows ends every program in the job when Eye Horus ends, however it ends.
    const HANDLE job = CreateJobObjectA(nullptr, nullptr);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (job) {
        SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits));
        AssignProcessToJobObject(job, started.hProcess);
    }
    ResumeThread(started.hThread);
    CloseHandle(started.hThread);
    process_ = reinterpret_cast<std::intptr_t>(started.hProcess);
    job_ = reinterpret_cast<std::intptr_t>(job);
    if (lines) {
        output_ = reinterpret_cast<std::intptr_t>(reading);
        reader_ = std::thread(&ChildProcess::read, this, std::move(lines));
    }
    return true;
}
bool ChildProcess::running() {
    return process_ && WaitForSingleObject(handle(process_), 0) == WAIT_TIMEOUT;
}
void ChildProcess::stop() {
    if (job_)
        CloseHandle(handle(job_));
    if (process_) {
        if (WaitForSingleObject(handle(process_), 2000) == WAIT_TIMEOUT)
            TerminateProcess(handle(process_), 1);
        CloseHandle(handle(process_));
    }
    job_ = process_ = 0;
    if (reader_.joinable())
        reader_.join();
    if (output_ != -1)
        CloseHandle(handle(output_));
    output_ = -1;
}
#else
bool ChildProcess::start(const std::vector<std::string>& command,
                         const std::map<std::string, std::string>& environment, Lines lines,
                         bool keepRights) {
    stop();
    int ends[2] = {-1, -1};
    if (lines) {
        if (pipe(ends) != 0)
            return false;
        fcntl(ends[0], F_SETFD, FD_CLOEXEC);
        fcntl(ends[1], F_SETFD, FD_CLOEXEC);
    }
    const Prepared prepared(command, environment, keepRights);
    const pid_t child = fork();
    if (child == 0) {
        setpgid(0, 0); // Ctrl+C reaches Eye Horus, which then stops the program in order
        prepared.run(ends[1], true);
    }
    if (ends[1] >= 0)
        close(ends[1]);
    if (child < 0) {
        if (ends[0] >= 0)
            close(ends[0]);
        return false;
    }
    setpgid(child, child);
    process_ = child;
    if (lines) {
        output_ = ends[0];
        reader_ = std::thread(&ChildProcess::read, this, std::move(lines));
    }
    return true;
}
bool ChildProcess::running() {
    if (!process_)
        return false;
    int status = 0;
    if (waitpid(static_cast<pid_t>(process_), &status, WNOHANG) == 0)
        return true;
    process_ = 0;
    return false;
}
void ChildProcess::stop() {
    const auto group = static_cast<pid_t>(process_);
    if (running()) {
        kill(-group, SIGTERM);
        for (int i = 0; i < 50 && running(); ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        if (running()) {
            kill(-group, SIGKILL);
            int status = 0;
            waitpid(group, &status, 0);
        }
    }
    process_ = 0;
    if (reader_.joinable())
        reader_.join();
    if (output_ != -1)
        close(static_cast<int>(output_));
    output_ = -1;
}
#endif

// --- Programs of this computer ---

std::string LocalPrograms::find(const std::string& name) {
#if defined(_WIN32)
    constexpr char separator = ';';
    const std::string file = name + ".exe";
#else
    constexpr char separator = ':';
    const std::string& file = name;
#endif
    const auto all = variable("PATH");
    for (std::size_t at = 0; at <= all.size();) {
        auto end = all.find(separator, at);
        if (end == std::string::npos)
            end = all.size();
        const auto folder = all.substr(at, end - at);
        // Never from the current folder: anything could lie there.
        if (fs::path(folder).is_absolute() && usable(fs::path(folder) / file))
            return (fs::path(folder) / file).string();
        at = end + 1;
    }
    return {};
}
#if defined(_WIN32)
bool LocalPrograms::openBrowser(const std::string& url) {
    return reinterpret_cast<INT_PTR>(
               ShellExecuteA(nullptr, "open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL)) > 32;
}
bool LocalPrograms::launch(const std::vector<std::string>& command) {
    STARTUPINFOA startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION started{};
    auto line = commandLine(command);
    if (!CreateProcessA(command[0].c_str(), line.data(), nullptr, nullptr, FALSE, 0, nullptr,
                        nullptr, &startup, &started))
        return false;
    CloseHandle(started.hThread);
    CloseHandle(started.hProcess);
    return true;
}
#else
bool LocalPrograms::openBrowser(const std::string& url) {
#if defined(__APPLE__)
    return launch({"/usr/bin/open", url});
#else
    if (variable("DISPLAY").empty() && variable("WAYLAND_DISPLAY").empty())
        return false; // no desktop here, for example over SSH
    const auto opener = find("xdg-open");
    return !opener.empty() && launch({opener, url});
#endif
}
bool LocalPrograms::launch(const std::vector<std::string>& command) {
    const Prepared prepared(command, {}, false);
    const pid_t child = fork();
    if (child < 0)
        return false;
    if (child == 0) {
        // The middle process ends at once, so the program is never our zombie.
        if (fork() != 0)
            _exit(0);
        setsid();
        prepared.run(-1, false);
    }
    int status = 0;
    waitpid(child, &status, 0);
    return true;
}
#endif
namespace {
// The browsers of this computer that can show a plain window and print, and a folder that they
// may write to. Empty when there is none, or when it would run as root.
class Browsers {
public:
    Browsers() {
        std::vector<fs::path> all;
#if defined(_WIN32)
        const auto local = variable("LOCALAPPDATA");
        for (const char* file :
             {"Microsoft\\Edge\\Application\\msedge.exe", "Google\\Chrome\\Application\\chrome.exe",
              "BraveSoftware\\Brave-Browser\\Application\\brave.exe"})
            for (const auto& parent :
                 {variable("ProgramFiles"), variable("ProgramFiles(x86)"), local})
                if (!parent.empty())
                    all.push_back(fs::path(parent) / file);
        if (local.empty())
            return;
        folder = fs::path(local) / "Eye Horus";
#else
        const Person person;
        if (person.home.empty() || (geteuid() == 0 && !person.other))
            return; // these browsers do not run as root
#if defined(__APPLE__)
        for (const char* name : {"Google Chrome", "Microsoft Edge", "Chromium", "Brave Browser"})
            all.push_back(fs::path("/Applications") / (std::string(name) + ".app") /
                          "Contents/MacOS" / name);
        folder = fs::path(person.home) / "Library/Caches/Eye Horus";
#else
        for (const char* name :
             {"chromium", "google-chrome-stable", "google-chrome", "brave-browser",
              "microsoft-edge-stable", "microsoft-edge", "chromium-browser"})
            if (const auto path = LocalPrograms::find(name); !path.empty())
                all.emplace_back(path);
        folder = fs::path(person.home) / ".cache/eye-horus";
#endif
#endif
        for (const auto& path : all) {
            if (!usable(path))
                continue;
#if defined(__linux__)
            // A snap may only write to its own folder in the home directory.
            if (path.string().rfind("/snap/", 0) == 0 || usable("/snap/bin/chromium"))
                folder = fs::path(person.home) / "snap/chromium/common/eye-horus";
#endif
            program = path;
            return;
        }
    }
    fs::path program, folder;
};
// A folder of its own for one print, for the person who runs the browser only.
class PrintFolder {
public:
    explicit PrintFolder(const fs::path& parent) {
        const auto made = [](const fs::path& folder) {
            std::error_code ec;
            if (fs::create_directory(folder, ec))
                own(folder);
        };
        std::vector<fs::path> missing;
        for (auto at = parent; !at.empty() && !fs::exists(at); at = at.parent_path())
            missing.push_back(at);
        for (auto it = missing.rbegin(); it != missing.rend(); ++it)
            made(*it);
        const auto time = std::chrono::steady_clock::now().time_since_epoch().count();
        path_ = parent / ("print-" + std::to_string(time));
        std::error_code ec;
        ready_ = fs::create_directory(path_, ec);
        if (ready_) {
            fs::permissions(path_, fs::perms::owner_all, ec);
            own(path_);
        }
    }
    ~PrintFolder() {
        std::error_code ec;
        for (int i = 0; ready_ && i < 10 && fs::exists(path_, ec); ++i) {
            fs::remove_all(path_, ec); // Windows keeps a file while the browser is ending
            if (fs::exists(path_, ec))
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }
    }
    PrintFolder(const PrintFolder&) = delete;
    PrintFolder& operator=(const PrintFolder&) = delete;

    bool write(const std::string& name, const std::string& text) const {
        {
            std::ofstream out(path_ / name, std::ios::binary);
            out << text;
            out.flush();
            if (!ready_ || !out)
                return false;
        }
        own(path_ / name);
        return true;
    }
    const fs::path& path() const {
        return path_;
    }

private:
    static void own(const fs::path& item) {
#if defined(_WIN32)
        (void)item;
#else
        const Person person;
        if (person.other && lchown(item.c_str(), person.uid, person.gid) != 0)
            return; // the browser then cannot read it, and there is no PDF
#endif
    }
    fs::path path_;
    bool ready_ = false;
};
std::string fileUrl(const fs::path& path) {
    std::string out = "file://";
    const auto text = path.generic_u8string();
    if (text.rfind('/', 0) != 0)
        out += '/'; // "C:/..."
    static constexpr char digits[] = "0123456789ABCDEF";
    for (const char c : text) {
        const auto byte = static_cast<unsigned char>(c);
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
            c == '/' || c == ':' || c == '-' || c == '_' || c == '.') {
            out += c;
        } else {
            out += '%';
            out += digits[byte >> 4U];
            out += digits[byte & 15U];
        }
    }
    return out;
}
std::string finished(const fs::path& pdf) {
    std::ifstream in(pdf, std::ios::binary);
    std::string bytes{std::istreambuf_iterator<char>(in), {}};
    const auto end = bytes.size() > 64 ? bytes.size() - 64 : 0;
    return bytes.rfind("%PDF-", 0) == 0 && bytes.find("%%EOF", end) != std::string::npos
               ? bytes
               : std::string();
}
} // namespace

std::vector<std::string> LocalPrograms::windowCommand(const std::string& url) {
#if defined(__linux__)
    if (variable("DISPLAY").empty() && variable("WAYLAND_DISPLAY").empty())
        return {};
#endif
    const Browsers browsers;
    if (browsers.program.empty())
        return {};
    return {browsers.program.string(),
            "--app=" + url,
            "--user-data-dir=" + (browsers.folder / "window").string(),
            "--no-first-run",
            "--no-default-browser-check",
            "--window-size=1320,880",
            "--disable-features=Translate",
#if defined(__linux__)
            "--class=eye-horus"
#endif
    };
}
std::string LocalPrograms::printPdf(const std::string& html) {
    try {
        const Browsers browsers;
        if (browsers.program.empty())
            return {};
        const PrintFolder folder(browsers.folder);
        if (!folder.write("report.html", html))
            return {};
        const auto pdf = folder.path() / "report.pdf";
        ChildProcess browser;
        if (!browser.start({browsers.program.string(), "--headless", "--disable-gpu",
                            "--no-first-run", "--no-default-browser-check", "--disable-extensions",
                            "--disable-background-networking", "--disable-component-update",
                            "--host-resolver-rules=MAP * ~NOTFOUND", // it reads one local file
                            "--user-data-dir=" + (folder.path() / "profile").string(),
                            "--no-pdf-header-footer", "--print-to-pdf-no-header",
                            "--print-to-pdf=" + pdf.string(),
                            fileUrl(folder.path() / "report.html")}))
            return {};
        // Some browsers hand over to another process, so what counts is the file.
        int after = 0;
        for (int i = 0; i < 300 && after < 25; ++i) {
            if (auto bytes = finished(pdf); !bytes.empty())
                return bytes;
            after += browser.running() ? 0 : 1;
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }
    } catch (const fs::filesystem_error&) {
        return {};
    }
    return {};
}
} // namespace eyehorus
