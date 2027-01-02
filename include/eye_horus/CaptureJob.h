#pragma once
#include "NetworkOperations.h"
#include "eye_horus/Json.h"
#include <array>
#include <atomic>
#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace eyehorus {
// One capture at a time in the background, counted while it runs. Addresses are kept
// in memory for the "who talks most" tables only; the optional file holds headers.
class CaptureJob {
public:
    class Request {
    public:
        std::string interfaceName;
        unsigned seconds = 30;
        bool promiscuous = false;
        bool discovery = false; // listen for LLDP/CDP and add the links to the map
        bool save = false;
    };
    explicit CaptureJob(std::string dataDir);
    ~CaptureJob();
    CaptureJob(const CaptureJob&) = delete;
    CaptureJob& operator=(const CaptureJob&) = delete;

    // Throws with a readable reason; a second start while one runs is refused.
    void start(const Request& request);
    void stop() {
        cancelled_ = true;
    }
    bool running() const {
        return running_;
    }
    void write(Json& json) const;
    // Counts one frame; public for tests.
    void count(const unsigned char* bytes, std::size_t captured, std::size_t wire, int linkType,
               std::uint64_t unixMicros);

    static constexpr std::size_t kTop = 12;   // rows of the "who talks most" tables
    static constexpr std::size_t kGroups = 6; // TCP, UDP, ICMP, ARP, IPv6, other
    static constexpr std::size_t kApps = static_cast<std::size_t>(netops::AppProtocol::Count);

    class Volume {
    public:
        std::uint64_t frames = 0, bytes = 0;
        void add(std::size_t size) {
            ++frames;
            bytes += size;
        }
    };
    using Volumes = std::map<std::string, Volume>;
    class Result {
    public:
        Request request;
        std::uint64_t startedMs = 0, frames = 0, bytes = 0, resets = 0, syns = 0, malformed = 0;
        std::map<std::uint64_t, std::array<std::uint64_t, kGroups>> perSecond; // bytes
        std::array<Volume, kGroups> groups;
        std::array<Volume, kApps> apps;
        Volumes hosts, conversations;
        std::string error, source, file;
        std::int64_t dropped = -1, links = -1;
        bool started = false;
    };
    // A copy of the newest result, also while it still runs.
    Result result() const;
    // The result of a capture file made earlier.
    static Result read(const std::string& path);
    // The largest first.
    static std::vector<std::pair<std::string, Volume>> top(const Volumes& volumes);
    // The newest file in the captures folder; empty when there is none.
    static std::string newestFile(const std::string& dataDir);
    // "capture-1767225600.pcap": made here, never a path.
    static bool validName(const std::string& name);

private:
    void run(Request request, netops::CaptureInterface chosen);
    static void writeTop(Json& json, const std::string& name, const Volumes& volumes);

    const std::string dataDir_;
    mutable std::mutex mutex_;
    Result result_;
    std::atomic<bool> running_{false}, cancelled_{false};
    std::thread thread_;
};
} // namespace eyehorus
