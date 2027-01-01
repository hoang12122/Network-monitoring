#include "eye_horus/TrafficRecorder.h"
#include "NetworkOperations.h"

#include <algorithm>
#include <chrono>
#include <iterator>
#include <utility>

namespace eyehorus {
namespace {
constexpr std::size_t kHour = 3600;
constexpr std::uint64_t kWindowMs = 58500; // the journal takes windows of up to 60 s

template <typename Clock> std::uint64_t milliseconds() {
    return static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch())
            .count());
}
double rate(std::uint64_t before, std::uint64_t after, std::uint64_t ms) {
    return after < before || ms == 0
               ? 0.0
               : static_cast<double>(after - before) * 1000.0 / static_cast<double>(ms);
}
} // namespace

TrafficRecorder::TrafficRecorder(std::string dataDir, Reader reader)
    : dataDir_(std::move(dataDir)), reader_(std::move(reader)) {}
TrafficRecorder::~TrafficRecorder() {
    stop();
}
void TrafficRecorder::start() {
    if (running_.exchange(true))
        return;
    thread_ = std::thread(&TrafficRecorder::run, this);
}
void TrafficRecorder::stop() {
    running_ = false;
    if (thread_.joinable())
        thread_.join();
}
void TrafficRecorder::run() {
    auto next = std::chrono::steady_clock::now();
    while (running_) {
        sample(milliseconds<std::chrono::steady_clock>(),
               milliseconds<std::chrono::system_clock>());
        next = std::max(next + std::chrono::seconds(1), std::chrono::steady_clock::now());
        while (running_ && std::chrono::steady_clock::now() < next)
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
}
void TrafficRecorder::sample(std::uint64_t steadyMs, std::uint64_t unixMs) {
    const auto readings = reader_();
    std::vector<std::pair<std::string, netops::CounterWindow>> windows;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        for (const auto& item : readings) {
            auto& track = tracks_[item.name];
            track.info.total = item;
            if (track.previousMs == 0 || item.rx < track.previous.rx ||
                item.tx < track.previous.tx) {
                // First reading, or the interface was reset: nothing to compare with.
                track.windowStart = item;
                track.windowMs = steadyMs;
            } else if (steadyMs > track.previousMs) {
                const auto ms = steadyMs - track.previousMs;
                const auto& old = track.previous;
                track.info.now = {unixMs, rate(old.rx, item.rx, ms), rate(old.tx, item.tx, ms),
                                  rate(old.rxPackets, item.rxPackets, ms),
                                  rate(old.txPackets, item.txPackets, ms)};
                track.info.sessionRx += item.rx - old.rx;
                track.info.sessionTx += item.tx - old.tx;
                track.points.push_back(track.info.now);
                if (track.points.size() > kHour)
                    track.points.pop_front();
                if (const auto span = steadyMs - track.windowMs; span >= kWindowMs) {
                    const auto window =
                        netops::TrafficCounters::between(track.windowStart, item, span);
                    // A longer span means the computer slept; its rate would be wrong.
                    if (span <= 60000 && window.error().empty() && window.rx() + window.tx() > 0)
                        windows.emplace_back(item.name, window);
                    track.windowStart = item;
                    track.windowMs = steadyMs;
                }
            }
            track.previous = item;
            track.previousMs = steadyMs;
        }
        for (auto it = tracks_.begin(); it != tracks_.end();)
            it = std::any_of(readings.begin(), readings.end(),
                             [&](const auto& item) { return item.name == it->first; })
                     ? std::next(it)
                     : tracks_.erase(it);
    }
    for (const auto& window : windows)
        netops::OperationsJournal::recordCounters(dataDir_, window.first, window.second);
}
std::vector<InterfaceTraffic> TrafficRecorder::interfaces() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    std::vector<InterfaceTraffic> out;
    for (const auto& track : tracks_)
        out.push_back(track.second.info);
    return out;
}
std::vector<TrafficPoint> TrafficRecorder::series(const std::string& name, std::uint64_t seconds,
                                                  std::size_t maxPoints) const {
    std::vector<TrafficPoint> out;
    if (seconds > kHour) {
        for (const auto& p : netops::OperationsJournal::counterHistory(dataDir_, name, seconds)) {
            if (p.durationMs == 0)
                continue;
            out.push_back({static_cast<std::uint64_t>(p.ts) * 1000U, rate(0, p.rx, p.durationMs),
                           rate(0, p.tx, p.durationMs), 0, 0});
        }
        return thin(out, maxPoints);
    }
    const std::lock_guard<std::mutex> lock(mutex_);
    const auto track = tracks_.find(name);
    if (track == tracks_.end() || track->second.points.empty())
        return out;
    const auto& points = track->second.points;
    const auto from = points.back().unixMs - std::min(points.back().unixMs, seconds * 1000U);
    std::copy_if(points.begin(), points.end(), std::back_inserter(out),
                 [&](const TrafficPoint& p) { return p.unixMs >= from; });
    return thin(out, maxPoints);
}
std::vector<TrafficPoint> TrafficRecorder::thin(const std::vector<TrafficPoint>& points,
                                                std::size_t maxPoints) {
    if (maxPoints == 0 || points.size() <= maxPoints)
        return points;
    const std::size_t step = (points.size() + maxPoints - 1) / maxPoints;
    std::vector<TrafficPoint> out;
    for (std::size_t at = 0; at < points.size(); at += step) {
        const auto end = std::min(at + step, points.size());
        TrafficPoint mean;
        for (auto i = at; i < end; ++i) {
            mean.rxBytes += points[i].rxBytes;
            mean.txBytes += points[i].txBytes;
            mean.rxPackets += points[i].rxPackets;
            mean.txPackets += points[i].txPackets;
        }
        const auto n = static_cast<double>(end - at);
        mean = {points[end - 1].unixMs, mean.rxBytes / n, mean.txBytes / n, mean.rxPackets / n,
                mean.txPackets / n};
        out.push_back(mean);
    }
    return out;
}
} // namespace eyehorus
