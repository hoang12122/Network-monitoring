#include "eye_horus/Topology.h"
#include "PacketLayers.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <map>
#include <ostream>
#include <set>
#include <sstream>
#include <stdexcept>
#include <tuple>
#include <utility>
#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace eyehorus {
namespace {
constexpr std::uint64_t kStaleSeconds = 24U * 3600U;
constexpr std::uint64_t kSameTimeSeconds = 3600U;
constexpr std::size_t kMaxLinks = 20000;
constexpr const char* kHeader =
    "local_id\tlocal_name\tlocal_port\tlocal_description\tlocal_mac\tremote_id\tremote_name\t"
    "remote_port\tremote_description\taddress\tsource\tobserved_at";

unsigned u16(const unsigned char* p) {
    return (static_cast<unsigned>(p[0]) << 8U) | p[1];
}
// Announced text is untrusted: bounded, and no control bytes for terminals or the TSV.
std::string clean(std::string text) {
    while (!text.empty() && text.back() == '\0')
        text.pop_back();
    if (text.size() > 128)
        text.resize(128);
    for (char& c : text) {
        const auto byte = static_cast<unsigned char>(c);
        if (byte < 32 || byte == 127)
            c = ' ';
    }
    const auto first = text.find_first_not_of(' ');
    return first == std::string::npos ? std::string()
                                      : text.substr(first, text.find_last_not_of(' ') - first + 1);
}
std::string hexText(const std::string& bytes, char separator) {
    constexpr char digits[] = "0123456789abcdef";
    std::string out;
    for (std::size_t i = 0; i < bytes.size() && i < 32; ++i) {
        if (i && separator)
            out += separator;
        const auto byte = static_cast<unsigned char>(bytes[i]);
        out += digits[byte >> 4U];
        out += digits[byte & 15U];
    }
    return out;
}
std::string ipv4(const std::string& bytes) {
    std::string out;
    for (std::size_t i = 0; i < 4; ++i)
        out += (i ? "." : "") + std::to_string(static_cast<unsigned char>(bytes[i]));
    return out;
}
// Chassis and port IDs share their formats; only the subtype numbers differ.
std::string identifier(const std::string& raw, bool isMac, bool isAddress) {
    if (isMac && raw.size() == 6)
        return hexText(raw, ':');
    if (isAddress && raw.size() == 5 && raw[0] == 1)
        return ipv4(raw.substr(1));
    const bool printable = std::all_of(raw.begin(), raw.end(), [](char c) {
        return static_cast<unsigned char>(c) >= 32 && static_cast<unsigned char>(c) < 127;
    });
    return printable ? clean(raw) : hexText(raw, 0);
}
std::string chassisId(unsigned subtype, const std::string& raw) {
    return identifier(raw, subtype == 4, subtype == 5);
}
std::string portId(unsigned subtype, const std::string& raw) {
    return identifier(raw, subtype == 3, subtype == 4);
}
std::string text(const unsigned char* p, std::size_t size) {
    return std::string(reinterpret_cast<const char*>(p), size);
}
bool sameText(const std::string& a, const std::string& b) {
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [](char x, char y) {
               return std::tolower(static_cast<unsigned char>(x)) ==
                      std::tolower(static_cast<unsigned char>(y));
           });
}
void readLldp(const unsigned char* p, std::size_t n, NeighborLink& link) {
    for (std::size_t at = 0; n - at >= 2;) {
        const unsigned head = u16(p + at), kind = head >> 9U;
        const std::size_t size = head & 511U;
        at += 2;
        if (kind == 0 || size > n - at)
            return;
        const auto* v = p + at;
        if (kind == 1 && size >= 2)
            link.remote.id = chassisId(v[0], text(v + 1, size - 1));
        else if (kind == 2 && size >= 2)
            link.remote.port = portId(v[0], text(v + 1, size - 1));
        else if (kind == 4)
            link.remote.description = clean(text(v, size));
        else if (kind == 5)
            link.remote.name = clean(text(v, size));
        else if (kind == 8 && size >= 6 && v[0] == 5 && v[1] == 1 && link.address.empty())
            link.address = ipv4(text(v + 2, 4));
        at += size;
    }
}
void readCdp(const unsigned char* p, std::size_t n, NeighborLink& link) {
    for (std::size_t at = 4; at < n && n - at >= 4;) {
        const unsigned kind = u16(p + at);
        const std::size_t size = u16(p + at + 2);
        if (size < 4 || size > n - at)
            return;
        const auto* v = p + at + 4;
        const std::size_t length = size - 4;
        if (kind == 1) {
            link.remote.name = clean(text(v, length));
            link.remote.id = link.remote.name;
        } else if (kind == 3) {
            link.remote.port = clean(text(v, length));
        } else if (kind == 6) {
            link.remote.description = clean(text(v, length));
        } else if (kind == 2 && length >= 13 && u16(v + 2) >= 1 && v[4] == 1 && v[5] == 1 &&
                   v[6] == 0xcc && u16(v + 7) == 4) {
            link.address = ipv4(text(v + 9, 4));
        }
        at += size;
    }
}
int hexDigit(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    const char lower = static_cast<char>(c | 32);
    return lower >= 'a' && lower <= 'f' ? lower - 'a' + 10 : -1;
}
std::string hexBytes(const std::string& value) {
    std::string out;
    int high = -1;
    for (const char c : value) {
        const int digit = hexDigit(c);
        if (digit < 0) {
            if (!std::isspace(static_cast<unsigned char>(c)) || high >= 0)
                throw std::invalid_argument("invalid Hex-STRING in SNMP walk");
            continue;
        }
        if (high < 0) {
            high = digit;
        } else {
            out.push_back(static_cast<char>(high * 16 + digit));
            high = -1;
        }
    }
    if (high >= 0)
        throw std::invalid_argument("invalid Hex-STRING in SNMP walk");
    return out;
}
std::string unquote(const std::string& value) {
    if (value.size() < 2 || value.front() != '"' || value.back() != '"')
        return value;
    std::string out;
    for (std::size_t i = 1; i + 1 < value.size(); ++i) {
        if (value[i] == '\\' && i + 2 < value.size())
            ++i;
        out.push_back(value[i]);
    }
    return out;
}
bool startsWith(const std::string& s, const char* prefix) {
    return s.rfind(prefix, 0) == 0;
}
netops::SnmpRow walkRow(const std::string& oid, const std::string& rest) {
    const auto colon = rest.find(':');
    const std::string type = rest.substr(0, colon);
    std::string value = colon == std::string::npos ? "" : rest.substr(colon + 1);
    const auto first = value.find_first_not_of(" \r\n");
    value = first == std::string::npos ? "" : value.substr(first);
    while (!value.empty() && (value.back() == '\n' || value.back() == '\r'))
        value.pop_back();
    if (type == "Hex-STRING")
        return {oid, hexBytes(value)};
    if (type == "STRING")
        return {oid, unquote(value)};
    if (type == "INTEGER") { // plain "4" or, with MIB files installed, "macAddress(4)"
        const auto open = value.find('(');
        if (open != std::string::npos)
            value = value.substr(open + 1, value.find(')') - open - 1);
    }
    return {oid, value};
}
unsigned smallNumber(const std::string& s) {
    return !s.empty() && s.size() <= 3 &&
                   std::all_of(s.begin(), s.end(), [](char c) { return c >= '0' && c <= '9'; })
               ? static_cast<unsigned>(std::stoul(s))
               : 0;
}
// True when "seen" is how a neighbour describes the given end.
bool describes(const LinkEnd& seen, const LinkEnd& actual) {
    if (seen.id == actual.id && sameText(seen.port, actual.port))
        return true;
    // This computer is known by name; a switch knows its port address.
    return !actual.mac.empty() &&
           (seen.port == actual.mac || (seen.id == actual.mac && sameText(seen.port, actual.port)));
}
// Some devices use a MAC address as port ID and put the readable name next to it.
const std::string& portLabel(const LinkEnd& end) {
    const bool mac = end.port.size() == 17 && end.port[2] == ':' && end.port[14] == ':';
    return mac && !end.description.empty() ? end.description : end.port;
}
std::string endText(const LinkEnd& end) {
    return (end.name.empty() ? end.id : end.name) + " [" + portLabel(end) + "]";
}
std::string dotQuote(const std::string& s) {
    std::string out = "\"";
    for (const char c : s) {
        if (c == '"' || c == '\\')
            out += '\\';
        out += c;
    }
    return out + '"';
}
using LocalKey = std::tuple<std::string, std::string, std::string>;
LocalKey localKey(const NeighborLink& l) {
    return {l.local.id, l.local.port, l.source};
}
} // namespace

std::optional<NeighborLink> neighborFromFrame(const unsigned char* b, std::size_t n,
                                              std::size_t wire, int linkType) {
    const auto layers = netops::PacketLayers::inspect(b, n, wire, linkType);
    if (!layers.hasNeighbor() || layers.malformed() || layers.incomplete() ||
        layers.neighborTtl() == 0)
        return std::nullopt;
    const std::size_t start = 14U + 4U * layers.vlanCount();
    NeighborLink link;
    if (layers.app() == netops::AppProtocol::Lldp) {
        link.source = "lldp";
        readLldp(b + start, n - start, link);
    } else {
        link.source = "cdp";
        const std::size_t payload = u16(b + start - 2); // length field checked by inspect()
        readCdp(b + start + 8, payload - 8, link);
    }
    if (link.remote.id.empty() || link.remote.port.empty())
        return std::nullopt;
    return link;
}

void NeighborCollector::add(const unsigned char* b, std::size_t n, std::size_t wire, int linkType,
                            std::uint64_t utc) {
    auto link = neighborFromFrame(b, n, wire, linkType);
    if (!link)
        return;
    link->local = local_;
    link->observedAt = utc;
    const std::string mac = hexText(text(b + 6, 6), ':');
    if (mac == local_.mac)
        return; // our own LLDP agent
    for (auto& entry : entries_) {
        if (entry.mac == mac) {
            // Prefer LLDP: its chassis ID also appears in the tables of other switches.
            if (entry.link.source == link->source || link->source == "lldp")
                entry.link = std::move(*link);
            return;
        }
    }
    if (entries_.size() < 1024)
        entries_.push_back({mac, std::move(*link)});
}
std::vector<NeighborLink> NeighborCollector::links() const {
    std::vector<NeighborLink> out;
    for (const auto& entry : entries_)
        out.push_back(entry.link);
    return out;
}

std::vector<netops::SnmpRow> parseSnmpWalk(std::istream& in) {
    std::vector<netops::SnmpRow> rows;
    std::string line, oid, value;
    std::size_t lines = 0;
    const auto flush = [&] {
        if (!oid.empty())
            rows.push_back(walkRow(oid, value));
        oid.clear();
    };
    while (std::getline(in, line)) {
        if (++lines > 400000 || line.size() > 8192)
            throw std::invalid_argument("SNMP walk file too large");
        const auto equals = line.find(" = ");
        const bool starts =
            equals != std::string::npos && (startsWith(line, ".1.") || startsWith(line, "iso."));
        if (starts) {
            flush();
            oid = line.substr(0, equals);
            if (startsWith(oid, "iso."))
                oid = ".1" + oid.substr(3);
            value = line.substr(equals + 3);
        } else if (!oid.empty() && value.size() < 65536) {
            value += '\n' + line; // long values continue on the next line
        }
    }
    flush();
    if (rows.empty())
        throw std::invalid_argument("no SNMP rows found; save the output of snmpwalk -On");
    return rows;
}

std::vector<NeighborLink> linksFromLldpMib(const std::vector<netops::SnmpRow>& rows,
                                           std::uint64_t utc, std::string* deviceName) {
    const std::string base = ".1.0.8802.1.1.2.1.";
    LinkEnd self;
    std::string chassis;
    unsigned chassisType = 0;
    class Port {
    public:
        unsigned type = 0;
        std::string id, description;
    };
    class Remote {
    public:
        unsigned chassisType = 0, portType = 0;
        std::string chassis, port, description, name;
    };
    std::map<std::string, Port> ports;
    std::map<std::string, Remote> remotes;
    for (const auto& row : rows) {
        if (!startsWith(row.oid, base.c_str()))
            continue;
        const std::string tail = row.oid.substr(base.size());
        if (tail == "3.1.0")
            chassisType = smallNumber(row.value);
        else if (tail == "3.2.0")
            chassis = row.value;
        else if (tail == "3.3.0")
            self.name = clean(row.value);
        else if (startsWith(tail, "3.7.1.") || startsWith(tail, "4.1.1.")) {
            const auto dot = tail.find('.', 6);
            if (dot == std::string::npos)
                continue;
            const unsigned column = smallNumber(tail.substr(6, dot - 6));
            const std::string index = tail.substr(dot + 1);
            if (ports.size() + remotes.size() > kMaxLinks)
                throw std::invalid_argument("LLDP table too large");
            if (tail[0] == '3') {
                auto& port = ports[index];
                if (column == 2)
                    port.type = smallNumber(row.value);
                else if (column == 3)
                    port.id = row.value;
                else if (column == 4)
                    port.description = clean(row.value);
            } else {
                auto& remote = remotes[index];
                if (column == 4)
                    remote.chassisType = smallNumber(row.value);
                else if (column == 5)
                    remote.chassis = row.value;
                else if (column == 6)
                    remote.portType = smallNumber(row.value);
                else if (column == 7)
                    remote.port = row.value;
                else if (column == 8)
                    remote.description = clean(row.value);
                else if (column == 9)
                    remote.name = clean(row.value);
            }
        }
    }
    self.id = chassisId(chassisType, chassis);
    if (self.id.empty())
        throw std::invalid_argument(
            "no LLDP identity in the SNMP data; enable LLDP on the switch and walk 1.0.8802.1.1.2");
    if (deviceName)
        *deviceName = self.name.empty() ? self.id : self.name;
    std::vector<NeighborLink> links;
    for (const auto& [index, remote] : remotes) {
        // Index: time mark . local port number . remote index
        const auto a = index.find('.'), b = index.find('.', a + 1);
        if (a == std::string::npos || b == std::string::npos)
            continue;
        const std::string number = index.substr(a + 1, b - a - 1);
        NeighborLink link;
        link.local = self;
        const auto port = ports.find(number);
        if (port != ports.end()) {
            link.local.port = portId(port->second.type, port->second.id);
            link.local.description = port->second.description;
        }
        if (link.local.port.empty())
            link.local.port = "#" + number;
        link.remote.id = chassisId(remote.chassisType, remote.chassis);
        link.remote.port = portId(remote.portType, remote.port);
        link.remote.name = remote.name;
        link.remote.description = remote.description;
        link.source = "lldp-mib";
        link.observedAt = utc;
        if (!link.remote.id.empty() && !link.remote.port.empty())
            links.push_back(std::move(link));
    }
    if (links.empty()) {
        // Still record that the switch was read: an empty table removes its old rows.
        NeighborLink none;
        none.local = self;
        links.push_back(std::move(none));
    }
    return links;
}

TopologyStore::TopologyStore(const std::string& directory)
    : path_((std::filesystem::path(directory) / "topology.tsv").string()) {}

std::vector<NeighborLink> TopologyStore::load() const {
    std::vector<NeighborLink> links;
    std::error_code ec;
    if (!std::filesystem::exists(path_, ec))
        return links;
    std::ifstream in(path_, std::ios::binary);
    std::string line;
    if (!in || !std::getline(in, line) || line != kHeader)
        throw std::runtime_error("topology.tsv is not a valid topology file");
    while (std::getline(in, line)) {
        std::array<std::string, 12> f;
        std::size_t count = 0, start = 0;
        for (;;) {
            const auto end = line.find('\t', start);
            if (count < f.size())
                f[count] = clean(line.substr(start, end - start));
            ++count;
            if (end == std::string::npos)
                break;
            start = end + 1;
        }
        const bool numeric = !f[11].empty() && f[11].size() <= 12 &&
                             f[11].find_first_not_of("0123456789") == std::string::npos;
        if (count != f.size() || !numeric || links.size() >= kMaxLinks)
            throw std::runtime_error("topology.tsv is damaged");
        NeighborLink l;
        l.local = {f[0], f[1], f[2], f[3], f[4]};
        l.remote = {f[5], f[6], f[7], f[8], ""};
        l.address = f[9];
        l.source = f[10];
        l.observedAt = std::stoull(f[11]);
        links.push_back(std::move(l));
    }
    return links;
}
void TopologyStore::save(const std::vector<NeighborLink>& links) const {
    if (links.size() > kMaxLinks)
        throw std::runtime_error("too many topology links");
    const auto parent = std::filesystem::path(path_).parent_path();
    if (!parent.empty())
        std::filesystem::create_directories(parent);
    const std::string temporary = path_ + ".tmp";
    {
        std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
        out << kHeader << '\n';
        for (const auto& l : links)
            out << l.local.id << '\t' << l.local.name << '\t' << l.local.port << '\t'
                << l.local.description << '\t' << l.local.mac << '\t' << l.remote.id << '\t'
                << l.remote.name << '\t' << l.remote.port << '\t' << l.remote.description << '\t'
                << l.address << '\t' << l.source << '\t' << l.observedAt << '\n';
        out.flush();
        if (!out)
            throw std::runtime_error("cannot write topology.tsv");
    }
    std::filesystem::rename(temporary, path_);
}
void TopologyStore::update(const std::vector<NeighborLink>& links) const {
    std::set<LocalKey> replaced;
    for (const auto& l : links) {
        replaced.insert(localKey(l));
        // A port that now speaks LLDP no longer needs its older CDP record.
        if (l.source == "lldp")
            replaced.insert({l.local.id, l.local.port, "cdp"});
    }
    auto all = load();
    all.erase(std::remove_if(all.begin(), all.end(),
                             [&](const auto& l) { return replaced.count(localKey(l)) != 0; }),
              all.end());
    all.insert(all.end(), links.begin(), links.end());
    save(all);
}
void TopologyStore::replaceDevice(const std::string& deviceId,
                                  const std::vector<NeighborLink>& links) const {
    auto all = load();
    all.erase(std::remove_if(all.begin(), all.end(),
                             [&](const auto& l) {
                                 return l.local.id == deviceId &&
                                        (l.source == "lldp-mib" || l.source == "fdb");
                             }),
              all.end());
    std::copy_if(links.begin(), links.end(), std::back_inserter(all),
                 [](const auto& l) { return !l.remote.id.empty(); });
    save(all);
}

std::vector<MappedLink> buildTopology(const std::vector<NeighborLink>& links, std::uint64_t now) {
    std::vector<MappedLink> out;
    std::vector<bool> merged(links.size(), false);
    std::map<LocalKey, std::set<std::string>> heard;
    const auto stale = [now](const NeighborLink& l) {
        return now > l.observedAt && now - l.observedAt > kStaleSeconds;
    };
    for (const auto& l : links)
        if (!stale(l))
            heard[localKey(l)].insert(l.remote.id + '\n' + l.remote.port);
    for (std::size_t i = 0; i < links.size(); ++i) {
        if (merged[i])
            continue;
        const auto& link = links[i];
        MappedLink item{link, LinkStatus::OneEnd};
        if (stale(link)) {
            item.status = LinkStatus::Stale;
        } else if (heard[localKey(link)].size() > 1) {
            item.status = LinkStatus::Multiple;
        } else {
            for (std::size_t k = i + 1; k < links.size(); ++k) {
                const auto& other = links[k];
                const auto gap = other.observedAt > link.observedAt
                                     ? other.observedAt - link.observedAt
                                     : link.observedAt - other.observedAt;
                if (!merged[k] && !stale(other) && gap <= kSameTimeSeconds &&
                    heard[localKey(other)].size() == 1 && describes(link.remote, other.local) &&
                    describes(other.remote, link.local)) {
                    item.status = LinkStatus::BothEnds;
                    merged[k] = true;
                    break;
                }
            }
        }
        out.push_back(std::move(item));
    }
    return out;
}
const char* linkStatusName(LinkStatus status) {
    switch (status) {
        case LinkStatus::BothEnds:
            return "BOTH ENDS AGREE";
        case LinkStatus::Multiple:
            return "SEVERAL NEIGHBOURS";
        case LinkStatus::Stale:
            return "OLD DATA";
        case LinkStatus::OneEnd:
            break;
    }
    return "ONE END ONLY";
}
std::string formatLink(const MappedLink& item) {
    const auto& l = item.link;
    std::string out = endText(l.local) +
                      (item.status == LinkStatus::BothEnds ? " <==> " : " ---> ") +
                      endText(l.remote);
    if (!l.address.empty())
        out += " " + l.address;
    return out + "  (" + l.source + ", " + linkStatusName(item.status) + ")";
}
void writeDot(std::ostream& out, const std::vector<MappedLink>& links) {
    out << "graph network {\n  node [shape=box];\n";
    std::map<std::string, std::string> names;
    // A computer and the switch port that sees it use different IDs for the same box.
    std::map<std::string, std::string> alias;
    for (const auto& item : links)
        if (!item.link.local.mac.empty())
            alias[item.link.local.mac] = item.link.local.id;
    const auto node = [&](const LinkEnd& end) {
        const auto found = alias.find(end.id);
        return found == alias.end() ? end.id : found->second;
    };
    for (const auto& item : links)
        for (const auto* end : {&item.link.local, &item.link.remote}) {
            auto& name = names[node(*end)];
            if (name.empty())
                name = end->name;
        }
    for (const auto& [id, name] : names)
        out << "  " << dotQuote(id) << " [label=" << dotQuote(name.empty() ? id : name) << "];\n";
    for (const auto& item : links) {
        const auto& l = item.link;
        out << "  " << dotQuote(node(l.local)) << " -- " << dotQuote(node(l.remote))
            << " [taillabel=" << dotQuote(portLabel(l.local))
            << ", headlabel=" << dotQuote(portLabel(l.remote))
            << (item.status == LinkStatus::BothEnds ? "" : ", style=dashed") << "];\n";
    }
    out << "}\n";
}
LinkEnd localHostEnd(const std::string& port, const std::string& mac) {
    std::array<char, 256> name{};
#ifdef _WIN32
    DWORD size = static_cast<DWORD>(name.size());
    if (!GetComputerNameA(name.data(), &size))
        name[0] = '\0';
#else
    if (gethostname(name.data(), name.size() - 1) != 0)
        name[0] = '\0';
#endif
    const std::string host = name[0] ? clean(name.data()) : "this-computer";
    return {"host:" + host, host, clean(port), "", mac};
}
} // namespace eyehorus
