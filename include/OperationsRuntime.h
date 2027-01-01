#pragma once
#include "AppController.h"
#include "MonitoringEngine.h"
#include "SnmpDecoder.h"
#include <atomic>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>
namespace netops {
class NeighborEntry {
    std::string ip_, mac_, interface_, vendor_;

public:
    NeighborEntry(std::string ip, std::string mac, std::string interfaceName,
                  std::string vendor = {});
    const std::string& ip() const {
        return ip_;
    }
    const std::string& mac() const {
        return mac_;
    }
    const std::string& interfaceName() const {
        return interface_;
    }
    const std::string& vendor() const {
        return vendor_;
    }
};
class NeighborInventory {
public:
    // Cache only, never sends discovery packets. Input is a local trusted file.
    static std::vector<NeighborEntry> parseLinuxCache(const std::string& text);
    static std::vector<NeighborEntry> collect();
    static std::string vendor(const std::string& mac,
                              const std::map<std::string, std::string>& oui);
    static std::map<std::string, std::string> loadOui(const std::string& file);
    static std::optional<std::string> reverseName(const std::string& ip);
};
class SnmpTrapListener {
public:
    // Bounded loopback receive for an authorized local relay or lab fixture.
    // Unauthenticated notifications are evidence only, never authoritative alerts.
    static std::optional<SnmpSummary> inspect(const unsigned char* bytes, std::size_t size);
    static std::optional<SnmpSummary> receiveLocal(unsigned short port, unsigned timeoutMs);
};
class AlertTransition {
    std::string ip_;
    bool active_;

public:
    AlertTransition(std::string ip, bool active) : ip_(std::move(ip)), active_(active) {}
    const std::string& ip() const {
        return ip_;
    }
    bool active() const {
        return active_;
    }
};
class AlertTransitions {
    std::map<std::string, bool> previous_;

public:
    void seed(const std::vector<AlertRecord>& records);
    std::vector<AlertTransition> observe(const std::vector<AlertRecord>& records);
};
// Uses the existing AppController, not a parallel scanner. Stops on request.
class PollingSession {
    AppController& controller_;
    nethealth::MonitoringScheduler scheduler_;
    AlertTransitions transitions_;
    std::atomic<unsigned> completed_{0};
    std::atomic<unsigned> failedSaves_{0};

public:
    explicit PollingSession(AppController& controller) : controller_(controller) {}
    ~PollingSession();
    void start(unsigned seconds, unsigned cycles,
               std::function<void(const AlertTransition&)> sink = {});
    void stop();
    unsigned completed() const {
        return completed_.load();
    }
    unsigned failedSaves() const {
        return failedSaves_.load();
    }
    std::string error() const {
        return scheduler_.lastError();
    }
};
enum class NotificationProvider { Telegram, Discord, Slack };
class WebhookNotifier {
public:
    static bool supported();
    // Explicitly opt in. Fixed provider endpoints, TLS verification, no redirects.
    // Only a generic transition and an optionally enabled IP are transmitted.
    static std::string message(const AlertTransition& event, bool includeIp = false);
    static bool send(NotificationProvider provider, const AlertTransition& event,
                     bool includeIp = false);
};
} // namespace netops
