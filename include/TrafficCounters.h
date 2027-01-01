#pragma once
#include <cstdint>
#include <string>
#include <vector>
namespace netops {
class CounterWindow {
    friend class TrafficCounters;

private:
    std::uint64_t durationMs_ = 0, rx_ = 0, tx_ = 0, rxErrors_ = 0, txErrors_ = 0;
    std::string error_;

public:
    std::uint64_t durationMs() const {
        return durationMs_;
    }
    std::uint64_t rx() const {
        return rx_;
    }
    std::uint64_t tx() const {
        return tx_;
    }
    std::uint64_t rxErrors() const {
        return rxErrors_;
    }
    std::uint64_t txErrors() const {
        return txErrors_;
    }
    const std::string& error() const {
        return error_;
    }
    std::vector<std::string> describe() const;
};
// Totals of one interface since it came up, read without waiting.
class InterfaceCounters {
public:
    std::string name;  // stable key, the same as in interfaces()
    std::string label; // what the user calls it; equal to name where the OS has no other
    std::uint64_t rx = 0, tx = 0, rxErrors = 0, txErrors = 0, rxPackets = 0, txPackets = 0;
};
class TrafficCounters {
public:
    static std::vector<InterfaceCounters> snapshot();
    // Difference of two readings; error() is set after a counter reset.
    static CounterWindow between(const InterfaceCounters& before, const InterfaceCounters& after,
                                 std::uint64_t durationMs);
    static std::vector<std::string> interfaces();
    static CounterWindow sample(const std::string& name, unsigned milliseconds = 5000);
};
} // namespace netops
