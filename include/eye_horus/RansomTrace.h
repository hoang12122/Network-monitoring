#pragma once
#include "eye_horus/HubClients.h" // HubProblem
#include "eye_horus/Json.h"
#include "eye_horus/RansomSigns.h"
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace eyehorus {
// Unchecked is not clean: nothing could be read there. NotSeen only speaks for what was read.
enum class RansomVerdict { Unchecked, NotSeen, Suspect, Hit };
class RansomFind {
public:
    std::string kind;  // note, encrypted, file, hash, extension, log or user
    std::string where; // share and path
    std::string vi, en;
    std::uint64_t time = 0; // when the file was last written, by the clock of that computer
    bool sure = true;
};
class RansomHost {
public:
    std::string address, name;
    RansomVerdict verdict = RansomVerdict::Unchecked;
    std::string family;
    std::set<std::uint16_t> ports;
    std::vector<std::string> read, refused; // shares
    std::uint64_t files = 0, notes = 0, encrypted = 0;
    std::uint64_t first = 0, last = 0; // oldest and newest note or encrypted file
    std::string owner;                 // account that wrote the oldest note
    std::vector<RansomFind> finds;     // the first of them
    std::string problem;               // why it was not checked: closed, login, denied, tool…
    bool complete = true;              // false: time was up before everything was listed
    std::uint64_t checked = 0;

    bool byUser() const; // marked by the user
    bool marked() const {
        return verdict == RansomVerdict::Hit || verdict == RansomVerdict::Suspect;
    }
    std::string summary(bool vi) const;
};
class ShareFile {
public:
    std::string path; // "Users\Public\a.txt", inside the share
    bool directory = false;
    std::uint64_t size = 0, time = 0;
};
class ShareLogin {
public:
    std::string user, password; // empty: as a guest (Linux, macOS) or as this user (Windows)
};
// Reads the names of files on the shares of a Windows computer. Never writes, and never opens
// a file.
class ShareReader {
public:
    using Clock = std::chrono::steady_clock;
    using Take = std::function<void(const ShareFile&)>;
    virtual ~ShareReader() = default;
    // Names of the folders shared there. problem: empty, or closed, login, denied, tool.
    virtual std::vector<std::string> shares(const std::string& host, const ShareLogin& login,
                                            std::string& problem) = 0;
    // False when it could not be read; complete becomes false when time was up.
    virtual bool list(const std::string& host, const std::string& share, const std::string& folder,
                      bool deep, const ShareLogin& login, Clock::time_point until, const Take& take,
                      bool& complete) = 0;
    virtual std::string owner(const std::string& host, const std::string& share,
                              const std::string& file, const ShareLogin& login) = 0;
    static std::unique_ptr<ShareReader> system();
    static bool available(); // smbclient is installed, or this is Windows
    static bool takesLogin();

    // One line of "smbclient ls". Empty path when it is no file.
    static ShareFile parse(const std::string& line);
};
// What is known about ransomware in the network, in ransomware.json of the data folder.
class RansomStore {
public:
    static constexpr const char* kFile = "ransomware.json";
    explicit RansomStore(std::string dataDir);
    std::vector<RansomHost> hosts() const; // worst and oldest first
    // A computer that was found infected and cannot be read now stays marked.
    void keep(const RansomHost& host) const;
    // The user knows it is infected, or cleaned it up.
    // Such a computer is evidence: a trace leaves it alone until the mark is removed.
    void mark(const std::string& address, const std::string& note, std::uint64_t now) const;
    bool clear(const std::string& address) const;
    std::vector<HubProblem> problems() const;
    static void write(Json& json, const RansomHost& host);
    static const char* verdictName(RansomVerdict verdict);
    static std::string csv(const std::vector<RansomHost>& hosts);

private:
    void save(const std::vector<RansomHost>& hosts) const;
    std::string dataDir_;
};
// Looks for signs of ransomware on many computers. Reads only.
class RansomTrace {
public:
    static constexpr std::size_t kHosts = 1024;
    static constexpr std::size_t kFinds = 40;
    RansomTrace(RansomSigns signs, ShareReader& reader);

    // Addresses, ranges and networks with commas; private addresses only.
    // Throws std::invalid_argument.
    static std::vector<std::string> targets(const std::string& text);
    // ports: TCP ports that answered. seconds: for all shares of this computer.
    RansomHost check(const std::string& address, const std::set<std::uint16_t>& ports,
                     const ShareLogin& login, unsigned seconds, const std::atomic<bool>& stop);
    // A folder or drive of this computer, a mounted disk or an image. Also compares programs
    // by SHA-256 and looks into encrypted files for the mark of InternalTool2M.
    RansomHost folder(const std::string& path, const std::atomic<bool>& stop);
    static std::set<std::uint16_t> openPorts(const std::string& address);

private:
    class Tally;
    RansomSigns signs_;
    ShareReader& reader_;
};
// One trace through the network in the background.
class RansomHunt {
public:
    class Order {
    public:
        std::string targets;
        ShareLogin login;
        unsigned seconds = 60; // for each computer
    };
    class Progress {
    public:
        bool running = false, stopped = false;
        std::size_t total = 0, done = 0, hit = 0, suspect = 0, unchecked = 0;
        std::string targets, error;
        std::vector<std::string> spared; // marked by the user, so not contacted
    };
    explicit RansomHunt(std::string dataDir) : dataDir_(std::move(dataDir)) {}
    ~RansomHunt();
    RansomHunt(const RansomHunt&) = delete;
    RansomHunt& operator=(const RansomHunt&) = delete;
    using Seen = std::function<void(const RansomHost&)>;
    // Written to the audit log first. Throws when the order is wrong or one is running.
    void start(Order order, Seen seen = {});
    void stop();
    void wait();
    Progress progress() const;

private:
    void work(const Order& order, const std::vector<std::string>& addresses, const Seen& seen);
    const std::string dataDir_;
    mutable std::mutex mutex_;
    std::mutex startMutex_;
    Progress progress_;
    std::atomic<bool> stop_{false};
    std::thread thread_;
};
} // namespace eyehorus
