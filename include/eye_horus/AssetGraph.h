#pragma once
#include "eye_horus/HubClients.h"
#include "eye_horus/Topology.h"
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace eyehorus {
// What the user writes down about a device; kept in assets.json in the data folder.
class AssetNote {
public:
    std::string owner, location, role;
    unsigned importance = 0; // 0: normal, 1: important, 2: critical for the work
};
class AssetNotes {
public:
    static std::map<std::string, AssetNote> load(const std::string& dataDir);
    static void save(const std::string& dataDir, const std::map<std::string, AssetNote>& notes);
};

class AssetDevice {
public:
    std::string address, name;
    HostState state = HostState::Unknown;
};
// Everything known at one moment, from every source.
class AssetInput {
public:
    std::vector<AssetDevice> devices;              // the list of Eye Horus
    std::vector<HubProblem> alerts;                // its own open alerts
    std::map<std::string, std::string> neighbours; // address -> MAC, from the ARP table
    OasmResult weaknesses;                         // local scan and OASM
    std::vector<HubReading> readings;
    std::vector<NeighborLink> cables;
    std::map<std::string, std::string> switches; // id in the cables -> address
    std::map<std::string, AssetNote> notes;      // by asset id
    std::set<std::string> own;                   // addresses of this computer
    std::string ownName, gateway;
    std::function<bool(const std::string& address)> onLink; // reached without the gateway
};
class AssetReason {
public:
    unsigned points = 0; // what it adds to the risk, before importance
    std::string vi, en;
    Proof proof = {};
};
// One device, whatever the systems call it.
class LinkedAsset {
public:
    std::string id; // IPv4 address, or a name when no address is known
    std::string name, address, mac, vendor, group;
    AssetNote note;
    bool self = false, managed = false; // managed: in the list of Eye Horus
    HostState state = HostState::Unknown;
    std::map<std::string, HostState> views; // what each system says, by its id
    std::set<std::string> sources;          // also "arp", "scan", "lldp", "alert"
    std::vector<std::string> missing;       // inventories that do not know it
    std::vector<std::pair<std::string, double>> metrics;
    std::set<std::uint16_t> ports;
    std::map<std::uint16_t, Proof> seen; // who saw that port open
    std::vector<OasmFinding> findings;
    std::vector<HubProblem> problems;
    std::string upstream, cause;    // ids: next device towards this computer; the one that broke
    std::set<std::string> affected; // ids that are cut off behind this one
    unsigned risk = 0;              // 0-100
    Severity level = Severity::Info;
    std::vector<AssetReason> reasons;
};
class AssetEdge {
public:
    std::string from, to, label; // from is nearer to this computer
    std::string source;          // lldp, parent (Checkmk) or route (from the addresses)
};
// Joins devices, weaknesses, alerts and the map: each fact is attached to one device, and
// facts of different systems explain each other. It sends nothing.
class AssetGraph {
public:
    explicit AssetGraph(AssetInput input);
    const std::vector<LinkedAsset>& assets() const { // highest risk first
        return assets_;
    }
    const std::vector<AssetEdge>& edges() const {
        return edges_;
    }
    std::string csv() const;
    static const char* stateName(HostState state);

private:
    class Link { // before its direction is known
    public:
        std::size_t from, to;
        std::string label, source;
    };
    std::size_t place(const std::string& address, const std::string& name);
    void gather();
    void connect();
    void explain();
    void score(LinkedAsset& asset) const;

    AssetInput input_;
    std::vector<LinkedAsset> assets_;
    std::vector<AssetEdge> edges_;
    std::map<std::string, std::size_t> index_; // address or lower-case name -> asset
    std::vector<Link> known_;
};
} // namespace eyehorus
