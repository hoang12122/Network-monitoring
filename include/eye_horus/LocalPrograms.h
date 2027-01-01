#pragma once
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <string>
#include <thread>
#include <vector>

namespace eyehorus {
// A file with secrets: only its owner may read it, also while it is being written.
class PrivateFile {
public:
    static bool write(const std::filesystem::path& path, const std::string& text);
};

// A program started by Eye Horus that ends with it.
class ChildProcess {
public:
    using Lines = std::function<void(const std::string&)>;

    ChildProcess() = default;
    ~ChildProcess();
    ChildProcess(const ChildProcess&) = delete;
    ChildProcess& operator=(const ChildProcess&) = delete;

    // command[0] is a full path. Under sudo the program runs as the person, not as root.
    // lines receives what the program prints, from another thread; without it that is dropped.
    bool start(const std::vector<std::string>& command,
               const std::map<std::string, std::string>& environment = {}, Lines lines = {});
    bool running();
    void stop();

private:
    void read(Lines lines);

    std::intptr_t process_ = 0, output_ = -1;
#if defined(_WIN32)
    std::intptr_t job_ = 0;
#endif
    std::thread reader_;
};

class LocalPrograms {
public:
    // Full path of a program in PATH, or empty.
    static std::string find(const std::string& name);
    // Opens the address in the usual browser. False without a desktop.
    static bool openBrowser(const std::string& url);
    // Command that shows the address in a window of its own, without tabs or address bar.
    // Edge, Chrome, Chromium and Brave can do that; empty when none is installed.
    static std::vector<std::string> windowCommand(const std::string& url);
    // Starts a program that outlives Eye Horus.
    static bool launch(const std::vector<std::string>& command);
};
} // namespace eyehorus
