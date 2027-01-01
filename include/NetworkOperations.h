#pragma once

#include "PacketLayers.h"
#include "ProbeResult.h"
#include "TrafficCounters.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace netops {

class Cidr {
private:
    std::uint32_t network_ = 0;
    unsigned prefix_ = 0;
    Cidr(std::uint32_t network, unsigned prefix);

public:
    static std::optional<Cidr> parse(const std::string& text);
    static std::optional<Cidr> fromMask(const std::string& address, const std::string& mask);
    static std::optional<std::uint32_t> address(const std::string& text);
    static std::string formatAddress(std::uint32_t value);
    std::string text() const;
    unsigned prefix() const;
    bool contains(const std::string& ip) const;
    bool contains(const Cidr& other) const;
    std::uint64_t hostCount() const;
    std::vector<std::string> hosts(std::size_t limit = 1024) const;
};

class InterfaceAddress {
private:
    std::string name_;
    std::string ip_;
    Cidr cidr_;

public:
    InterfaceAddress(std::string name, std::string ip, Cidr cidr);
    const std::string& name() const;
    const std::string& ip() const;
    const Cidr& cidr() const;
};

class RouteInfo {
private:
    std::string interface_;
    std::string gateway_;
    Cidr network_;
    unsigned metric_;

public:
    RouteInfo(std::string interfaceName, std::string gateway, Cidr network, unsigned metric);
    const std::string& interfaceName() const;
    const std::string& gateway() const;
    const Cidr& network() const;
    unsigned metric() const;
};

class NetworkEnvironment {
private:
    std::vector<InterfaceAddress> interfaces_;
    std::vector<RouteInfo> routes_;
    std::vector<std::string> dns_;
    std::vector<std::string> notes_;

public:
    static NetworkEnvironment collect();
    const std::vector<InterfaceAddress>& interfaces() const;
    const std::vector<RouteInfo>& routes() const;
    const std::vector<std::string>& dns() const;
    const std::vector<std::string>& notes() const;
    std::optional<RouteInfo> bestRoute(const std::string& destination) const;
    // Discovery never expands beyond an observed local interface or the host cap.
    bool allowedDiscovery(const Cidr& cidr) const;
    std::optional<Cidr> automaticScope() const;
    std::vector<std::string> describe() const;
};

// Captured bytes are inspected only for headers; no payload, credentials, or
// endpoint identifiers are retained. Unknown protocols remain countable.
enum class PacketKind : std::size_t {
    Other,
    Arp,
    Tcp,
    Udp,
    Icmp,
    Ipv6Other,
    Ipv4Other,
    Malformed,
    Count
};
class PacketSummary {
    friend class PacketTelemetry;

private:
    PacketKind kind_ = PacketKind::Other;
    bool truncated_ = false;
    bool rst_ = false;
    bool syn_ = false;
    std::uint16_t sourcePort_ = 0;
    std::uint16_t destinationPort_ = 0;

public:
    PacketKind kind() const;
    bool truncated() const;
    bool rst() const;
    bool syn() const;
    std::uint16_t sourcePort() const;
    std::uint16_t destinationPort() const;
};

class CaptureReport {
    friend class PacketTelemetry;

private:
    std::array<std::uint64_t, static_cast<std::size_t>(PacketKind::Count)> counts_{};
    std::array<std::uint64_t, static_cast<std::size_t>(AppProtocol::Count)> applications_{};
    std::map<std::string, std::uint16_t> neighbors_;
    std::uint64_t malformedLayers_ = 0;
    std::uint64_t durationMs_ = 0;
    std::uint64_t frames_ = 0;
    std::uint64_t bytes_ = 0;
    std::uint64_t truncated_ = 0;
    std::uint64_t reset_ = 0;
    std::uint64_t syn_ = 0;
    std::optional<std::uint64_t> dropped_;
    std::string source_;
    std::string error_;

public:
    std::uint64_t frames() const;
    std::uint64_t bytes() const {
        return bytes_;
    }
    std::uint64_t durationMs() const {
        return durationMs_;
    }
    std::optional<std::uint64_t> dropped() const {
        return dropped_;
    }
    std::uint64_t applicationCount(AppProtocol app) const;
    std::uint64_t count(PacketKind kind) const;
    const std::string& error() const;
    const std::string& source() const {
        return source_;
    }
    std::vector<std::string> describe() const;
};

// Options of one explicit, time-limited local capture.
class CaptureOptions {
public:
    using Sink = std::function<void(const unsigned char* bytes, std::size_t captured,
                                    std::size_t wire, int linkType, std::uint64_t unixMicros)>;
    unsigned seconds = 5; // 1-300
    // Needed for frames not addressed to this computer: LLDP/CDP and mirrored ports.
    bool promiscuous = false;
    bool discoveryOnly = false; // keep LLDP and CDP frames only
    std::uint64_t frameLimit = 100000;
    Sink sink;
    std::function<bool()> stopped; // optional; polled while capturing, true ends it early
};
class CaptureInterface {
public:
    std::string name, description, mac;
};

class PacketTelemetry {
private:
    static void accumulate(CaptureReport& report, const unsigned char* bytes, std::size_t captured,
                           std::size_t wire, int linkType);

public:
    // Supported link types: Ethernet (1), Linux cooked v1/v2 (113/276),
    // BSD loopback (0/108), raw IP (12). Bounds checked; no reassembly.
    static PacketSummary parse(const unsigned char* bytes, std::size_t captured, std::size_t wire,
                               int linkType = 1);
    static std::vector<std::string> interfaces();
    // Explicit interface; no promiscuous/monitor mode, payload storage or transmit.
    static CaptureReport capture(const std::string& interfaceName, unsigned seconds = 5);
    static CaptureReport capture(const std::string& interfaceName, const CaptureOptions& options);
    // Empty result: problem, when given, receives what the user can do about it.
    static std::vector<CaptureInterface> describedInterfaces(std::string* problem = nullptr);
};

// One availability sample per observed TCP check, not a claim about time uptime.
class ServiceSli {
private:
    std::uint64_t good_ = 0;
    std::uint64_t bad_ = 0;
    std::uint64_t unknown_ = 0;

public:
    ServiceSli() = default;
    ServiceSli(std::uint64_t good, std::uint64_t bad, std::uint64_t unknown);
    std::uint64_t good() const;
    std::uint64_t bad() const;
    std::uint64_t unknown() const;
    std::optional<double> availability() const;
    std::optional<double> conservativeLowerBound() const;
    double budgetRemaining() const;
    std::string describe() const;
};

class ServiceState {
private:
    unsigned failures_ = 0;
    unsigned recoveries_ = 0;
    bool active_ = false;

public:
    ServiceState() = default;
    ServiceState(unsigned failures, unsigned recoveries, bool active);
    // Errors are inconclusive; they cannot trigger or resolve a service outage.
    bool observe(ProbeStatus status);
    unsigned failures() const;
    unsigned recoveries() const;
    bool active() const;
};

// Stored RX/TX bytes of one interface window, ended at ts.
class CounterPoint {
public:
    std::int64_t ts = 0; // UTC seconds
    std::uint64_t durationMs = 0, rx = 0, tx = 0;
};

enum class HistoryStatus { Ok, Empty, Invalid, Unavailable, ReadError };
class HistoryResult {
public:
    HistoryStatus status;
    std::vector<std::string> lines;
    int exitCode() const noexcept {
        switch (status) {
            case HistoryStatus::Ok:
                return 0;
            case HistoryStatus::Empty:
                return 3;
            case HistoryStatus::Invalid:
                return 1;
            case HistoryStatus::Unavailable:
            case HistoryStatus::ReadError:
                return 2;
        }
        return 2;
    }
};

class OperationsJournal {
public:
    static bool supported();
    static std::string recordSnmpHealth(const std::string& dataDir, const std::string& ip,
                                        unsigned cpuIndex, unsigned ramIndex, ProbeStatus status,
                                        std::optional<double> cpu, std::optional<double> ram);
    static HistoryResult querySnmpHealthHistory(const std::string& dataDir, const std::string& ip,
                                                unsigned days = 30);
    static std::vector<std::string> snmpHealthHistory(const std::string& dataDir,
                                                      const std::string& ip, unsigned days = 30);
    static std::string recordCounters(const std::string& dataDir, const std::string& interfaceName,
                                      const CounterWindow& window);
    // Oldest first; empty without SQLite or stored windows.
    static std::vector<CounterPoint> counterHistory(const std::string& dataDir,
                                                    const std::string& interfaceName,
                                                    std::uint64_t seconds);
    static std::string recordTraffic(const std::string& dataDir, const std::string& interfaceName,
                                     const CaptureReport& report);
    static std::vector<std::string> trafficHistory(const std::string& dataDir,
                                                   const std::string& interfaceName,
                                                   unsigned days = 30);
    // SQLite stores metadata only; errors are returned explicitly, not hidden.
    static std::string record(const std::string& dataDir, const ProbeResult& ping,
                              const std::vector<ProbeResult>& services);
    static std::vector<std::string> report(const std::string& dataDir, const std::string& ip,
                                           const std::vector<std::uint16_t>& ports,
                                           unsigned days = 30);
};

} // namespace netops
