#pragma once
#include "TrafficCounters.h"
#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace eyehorus {
// Mean rates over the time since the point before it.
class TrafficPoint {
public:
    std::uint64_t unixMs = 0;
    double rxBytes = 0, txBytes = 0, rxPackets = 0, txPackets = 0; // per second
};
class InterfaceTraffic {
public:
    netops::InterfaceCounters total; // since the interface came up
    std::uint64_t sessionRx = 0, sessionTx = 0;
    TrafficPoint now;
};
// Reads the counters of every interface once a second. The last hour is kept in memory,
// one-minute windows go to the journal for the longer charts.
class TrafficRecorder {
public:
    using Reader = std::function<std::vector<netops::InterfaceCounters>()>;

    // windowMs: shortest window for the journal, which takes up to 60 s.
    explicit TrafficRecorder(std::string dataDir, Reader reader = netops::TrafficCounters::snapshot,
                             std::uint64_t windowMs = 58500);
    ~TrafficRecorder();
    TrafficRecorder(const TrafficRecorder&) = delete;
    TrafficRecorder& operator=(const TrafficRecorder&) = delete;

    void start();
    void stop();
    // One reading at the given times; start() calls it every second.
    void sample(std::uint64_t steadyMs, std::uint64_t unixMs);

    std::vector<InterfaceTraffic> interfaces() const;
    // Up to an hour comes from memory, longer spans from the journal. At most
    // maxPoints, each the mean of the span it stands for.
    std::vector<TrafficPoint> series(const std::string& name, std::uint64_t seconds,
                                     std::size_t maxPoints = 600) const;
    static std::vector<TrafficPoint> thin(const std::vector<TrafficPoint>& points,
                                          std::size_t maxPoints);

private:
    class Track {
    public:
        InterfaceTraffic info;
        netops::InterfaceCounters previous, windowStart;
        std::uint64_t previousMs = 0, windowMs = 0;
        std::deque<TrafficPoint> points;
    };
    void run();

    const std::string dataDir_;
    const Reader reader_;
    const std::uint64_t windowMs_;
    mutable std::mutex mutex_;
    std::map<std::string, Track> tracks_;
    std::atomic<bool> running_{false};
    std::thread thread_;
};
} // namespace eyehorus
