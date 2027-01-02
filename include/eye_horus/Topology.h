#pragma once
#include "SnmpRow.h"
#include <cstddef>
#include <cstdint>
#include <iosfwd>
#include <optional>
#include <string>
#include <vector>

namespace eyehorus {
// One end of a cable. id: LLDP chassis ID (MAC where available) or "host:<name>".
class LinkEnd {
public:
    std::string id, name, port, description;
    std::string mac; // address of the port itself, only known for this computer
};
// "local" reported that it hears "remote" on its port. Devices announce
// themselves without authentication, so this is a report and not proof.
class NeighborLink {
public:
    LinkEnd local, remote;
    std::string address;          // management address announced by the remote end
    std::string source;           // lldp, cdp (heard on the wire), lldp-mib or fdb (switch tables)
    std::uint64_t observedAt = 0; // UTC seconds
};
enum class LinkStatus {
    BothEnds, // each end reports the other on the matching port
    OneEnd,   // only one end has been read so far
    Multiple, // several neighbours on one port: hub, unmanaged switch or wrong data
    Stale     // not seen for 24 hours
};
class MappedLink {
public:
    NeighborLink link;
    LinkStatus status = LinkStatus::OneEnd;
};

// Decodes the remote end of an LLDP or CDP frame; empty for other or damaged frames
// and for a shutdown notice (time to live 0).
std::optional<NeighborLink> neighborFromFrame(const unsigned char* bytes, std::size_t captured,
                                              std::size_t wire, int linkType);
// Keeps one record per announcing port: a device that speaks LLDP and CDP is one neighbour.
class NeighborCollector {
public:
    explicit NeighborCollector(LinkEnd local) : local_(std::move(local)) {}
    void add(const unsigned char* bytes, std::size_t captured, std::size_t wire, int linkType,
             std::uint64_t utc);
    std::vector<NeighborLink> links() const;

private:
    class Entry {
    public:
        std::string mac;
        NeighborLink link;
    };
    LinkEnd local_;
    std::vector<Entry> entries_;
};

// Numeric output of "snmpwalk -On ... 1.0.8802.1.1.2" saved to a file.
std::vector<netops::SnmpRow> parseSnmpWalk(std::istream& in);
// LLDP-MIB tables of one switch. Throws when the switch did not report its identity.
std::vector<NeighborLink> linksFromLldpMib(const std::vector<netops::SnmpRow>& rows,
                                           std::uint64_t utc, std::string* deviceName = nullptr);

// Evidence file <directory>/topology.tsv; rewritten atomically.
class TopologyStore {
public:
    explicit TopologyStore(const std::string& directory);
    std::vector<NeighborLink> load() const;
    // Replaces what the same local ports reported through the same source before.
    void update(const std::vector<NeighborLink>& links) const;
    // A walk returns the complete table, so it replaces all earlier rows of the switch.
    void replaceDevice(const std::string& deviceId, const std::vector<NeighborLink>& links) const;

private:
    void save(const std::vector<NeighborLink>& links) const;
    std::string path_;
};

std::vector<MappedLink> buildTopology(const std::vector<NeighborLink>& links, std::uint64_t now);
const char* linkStatusName(LinkStatus status);
std::string formatLink(const MappedLink& item);
// Graphviz; render with "dot -Tpng".
void writeDot(std::ostream& out, const std::vector<MappedLink>& links);
LinkEnd localHostEnd(const std::string& port, const std::string& mac);
} // namespace eyehorus
