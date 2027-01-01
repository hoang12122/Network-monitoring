#pragma once
#include "ProbeResult.h"
#include <cstdint>
#include <limits>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <utility>
#include <vector>

namespace eyehorus {
class LegacyDevice {
public:
    int id = 0;
    std::string label, address;
    bool enabled = true;
    std::vector<std::uint16_t> ports;
};
class PublishedCycle {
public:
    std::uint64_t sequence = 0;
    std::vector<LegacyDevice> inventory;
    std::vector<ProbeResult> probes;
};
// One completed cycle independent of the display/history ring.
// The coordinating consumer joins the worker and consumes the publication
// before starting another cycle. A sequence gap is an error, not silent loss.
class CyclePublication {
public:
    std::uint64_t sequence() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return sequence_;
    }
    void publish(std::vector<LegacyDevice> inventory, std::vector<ProbeResult> probes) {
        if (inventory.empty() || inventory.size() > 256 || probes.empty() || probes.size() > 65536)
            throw std::invalid_argument("completed cycle limits");
        std::lock_guard<std::mutex> lock(mutex_);
        if (sequence_ == std::numeric_limits<std::uint64_t>::max())
            throw std::overflow_error("cycle sequence exhausted");
        latest_ = PublishedCycle{sequence_ + 1, std::move(inventory), std::move(probes)};
        ++sequence_;
    }
    std::optional<PublishedCycle> after(std::uint64_t consumed) const {
        std::lock_guard<std::mutex> lock(mutex_);
        if (consumed == sequence_)
            return {};
        if (consumed > sequence_ || sequence_ - consumed != 1 || !latest_)
            throw std::runtime_error("completed cycle publication gap");
        return latest_;
    }

private:
    mutable std::mutex mutex_;
    std::uint64_t sequence_ = 0;
    std::optional<PublishedCycle> latest_;
};
} // namespace eyehorus
