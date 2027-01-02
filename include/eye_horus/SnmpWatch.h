#pragma once
#include "SnmpMonitor.h"
#include "eye_horus/HubClients.h"
#include "eye_horus/Json.h"
#include "eye_horus/Topology.h"
#include "eye_horus/TrafficRecorder.h"
#include <atomic>
#include <condition_variable>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace eyehorus {
// One port of a switch, router or server, read by SNMP.
class SnmpPort {
public:
    std::string alias;
    bool up = false;
    double bitsPerSecond = 0; // speed of the port; 0: not reported
    netops::InterfaceCounters counters;
};
// Graphs of network devices over months: reads the counters of each port twice a minute
// and keeps one point per minute in the journal. It only reads.
class SnmpWatch {
public:
    using Walk = std::function<std::vector<netops::SnmpRow>(const netops::SnmpProfile&,
                                                            const std::string&, int)>;
    static constexpr std::size_t kDevices = 16, kPorts = 128;

    explicit SnmpWatch(std::string dataDir, Walk walk = netops::snmpWalk);
    ~SnmpWatch();
    SnmpWatch(const SnmpWatch&) = delete;
    SnmpWatch& operator=(const SnmpWatch&) = delete;

    void start();
    void stop();
    // Reads the device first; throws when it does not answer.
    void add(const std::string& address, netops::SnmpVersion version);
    void remove(const std::string& address);
    // One reading of every device at the given times; the thread calls it.
    void poll(std::uint64_t steadyMs, std::uint64_t unixMs);

    // What the other parts of Eye Horus should know, as if it were a monitoring system.
    HubReading reading() const;
    void write(Json& json) const;
    std::vector<TrafficPoint> series(const std::string& address, const std::string& port,
                                     std::uint64_t seconds) const;
    // Rows of IF-MIB, with the 64-bit counters where the device has them.
    static std::vector<SnmpPort> ports(const std::vector<netops::SnmpRow>& rows);

private:
    class Device {
    public:
        std::string address, name, error;
        netops::SnmpVersion version = netops::SnmpVersion::V2c;
        std::vector<SnmpPort> ports;
        std::unique_ptr<TrafficRecorder> recorder;
        double cpu = -1;
        std::uint64_t readAt = 0;
        std::map<std::string, std::uint64_t> wentDown, errors; // since when; errors per reading
        std::set<std::string> wasUp;
    };
    class Answer {
    public:
        std::string name;
        std::vector<SnmpPort> ports;
        double cpu = -1;
    };
    std::shared_ptr<Device> make(const std::string& address, netops::SnmpVersion version) const;
    Answer ask(const std::string& address, netops::SnmpVersion version) const;
    void load();
    void store() const;
    void run();

    const std::string dataDir_;
    const Walk walk_;
    mutable std::mutex mutex_;
    std::condition_variable wake_;
    std::vector<std::shared_ptr<Device>> devices_;
    bool stopping_ = false;
    std::thread thread_;
};

// Where each computer is plugged in, from the forwarding table of one switch.
class SwitchTable {
public:
    LinkEnd self;
    std::string address;
    std::map<std::string, std::set<std::string>> ports; // port name -> MAC addresses behind it
    std::vector<NeighborLink> cables;                   // reported by LLDP

    // Rows of BRIDGE-MIB or Q-BRIDGE-MIB, and the names of the ports.
    void addForwarding(const std::vector<netops::SnmpRow>& rows);
    // Cables to the devices that do not speak LLDP. A MAC address is seen on every switch on
    // the way, so it belongs to the port that sees the fewest others.
    static void attach(std::vector<SwitchTable>& tables,
                       const std::map<std::string, std::string>& macToAddress, std::uint64_t now);
};
// Draws the map by itself: asks each known device by SNMP for its neighbours, then asks
// those neighbours as well.
class MapDiscovery {
public:
    static constexpr std::size_t kMost = 128;

    explicit MapDiscovery(std::string dataDir, SnmpWatch::Walk walk = netops::snmpWalk);
    ~MapDiscovery();
    MapDiscovery(const MapDiscovery&) = delete;
    MapDiscovery& operator=(const MapDiscovery&) = delete;

    void start(std::vector<std::string> addresses, netops::SnmpVersion version,
               std::map<std::string, std::string> macToAddress);
    void stop();
    void write(Json& json) const;
    void work(std::vector<std::string> addresses, netops::SnmpVersion version,
              const std::map<std::string, std::string>& macToAddress); // start() runs it
    // Identity of a switch in the cable list -> address it was asked at.
    static std::map<std::string, std::string> addresses(const std::string& dataDir);
    static void remember(const std::string& dataDir, const std::string& id,
                         const std::string& address);

private:
    const std::string dataDir_;
    const SnmpWatch::Walk walk_;
    mutable std::mutex mutex_;
    std::atomic<bool> running_{false}, cancelled_{false};
    std::size_t asked_ = 0, total_ = 0, answered_ = 0, cables_ = 0;
    bool finished_ = false;
    std::string error_;
    std::thread thread_;
};
} // namespace eyehorus
