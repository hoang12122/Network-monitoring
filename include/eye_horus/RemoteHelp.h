#pragma once
#include "eye_horus/RansomTrace.h"

#include <atomic>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace eyehorus {
// What an administrator may do on a Windows computer over SMB. Paths are below C:\, with
// backslashes. Everything throws std::runtime_error with a reason.
class RemoteWindows {
public:
    virtual ~RemoteWindows() = default;
    virtual void makeFolder(const std::string& folder) = 0;
    virtual void upload(const std::filesystem::path& file, const std::string& to) = 0;
    // The files of a folder that fit `pattern`, with those of its folders when deep. Files that
    // are locked are left out. Returns how many came.
    virtual std::size_t download(const std::string& folder, const std::string& pattern, bool deep,
                                 const std::filesystem::path& to) = 0;
    // One file at the top of a drive.
    virtual void fetch(char drive, const std::string& file, const std::filesystem::path& to) = 0;
    // Runs a command line as a service of this name that is removed again.
    virtual void run(const std::string& service, const std::string& command) = 0;
    static std::unique_ptr<RemoteWindows> system(const std::string& host, const ShareLogin& login);
    static bool available();
};
// Help for an infected Windows computer from a clean one, when nobody can go there. A person
// starts each action for one computer. There are three and no others:
//   isolate  the firewall of that computer lets only the named addresses through
//   release  puts its firewall back as it was
//   collect  takes connections, processes, registry and logs, and seals them as evidence
// It signs in as an administrator and writes two small scripts to C:\Windows\EyeHorus-*, so it
// leaves traces: cutting the cable and a snapshot of a virtual machine are better.
class RemoteHelp {
public:
    class Order {
    public:
        std::string action, address, person;
        ShareLogin login;
        std::string allow;       // addresses with commas that stay reachable; empty: this computer
        std::string memoryTool;  // WinPmem on this computer; empty: no memory
        char memoryDrive = '\0'; // drive of that computer for the memory image
    };
    class Line {
    public:
        std::string vi, en;
    };
    class Progress {
    public:
        bool running = false, done = false;
        std::string action, address, error;
        std::vector<Line> lines;
    };
    using Make = std::function<std::unique_ptr<RemoteWindows>(const Order&)>;
    explicit RemoteHelp(std::string dataDir, Make make = {});
    ~RemoteHelp();
    RemoteHelp(const RemoteHelp&) = delete;
    RemoteHelp& operator=(const RemoteHelp&) = delete;

    // Throws std::invalid_argument for a wrong order. Written to the audit log first.
    void start(Order order);
    void wait();
    Progress progress() const;

    static std::string isolateScript(const std::vector<std::string>& allow);
    static std::string releaseScript();
    static std::string collectScript(char memoryDrive);
    // The address of this computer that the other one sees.
    static std::string ownAddress(const std::string& target);

private:
    void work(const Order& order);
    void isolate(const Order& order, RemoteWindows& remote);
    void release(const Order& order, RemoteWindows& remote);
    void collect(const Order& order, RemoteWindows& remote);
    // Uploads the script, runs it and waits for its last word.
    void script(RemoteWindows& remote, const std::string& folder, const std::string& text,
                unsigned seconds);
    void say(const std::string& vi, const std::string& en);
    const std::string dataDir_;
    const Make make_;
    mutable std::mutex mutex_;
    std::mutex startMutex_;
    Progress progress_;
    std::atomic<bool> stop_{false};
    std::thread thread_;
};
} // namespace eyehorus
