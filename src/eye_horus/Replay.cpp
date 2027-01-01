#include "eye_horus/Replay.h"
#include "eye_horus/Runtime.h"
#include <cmath>
#include <cstdint>
#include <fstream>
#include <limits>
#include <memory>
#include <sstream>
#include <stdexcept>
namespace eyehorus {
namespace {
std::vector<std::string> split(const std::string& line) {
    std::vector<std::string> parts;
    std::size_t start = 0;
    for (;;) {
        auto pos = line.find('\t', start);
        parts.push_back(line.substr(start, pos - start));
        if (pos == std::string::npos)
            break;
        start = pos + 1;
    }
    return parts;
}
std::uint64_t integer(const std::string& s, std::uint64_t limit) {
    if (s.empty() || s.size() > 20)
        throw std::invalid_argument("invalid integer");
    std::uint64_t n = 0;
    for (char c : s) {
        if (c < '0' || c > '9')
            throw std::invalid_argument("invalid integer");
        const unsigned d = static_cast<unsigned>(c - '0');
        if (d > limit || n > (limit - d) / 10)
            throw std::invalid_argument("integer range");
        n = n * 10 + d;
    }
    return n;
}
std::optional<double> number(const std::string& s, double max) {
    if (s == "-")
        return {};
    if (s.empty() || s.size() > 32 || s.find_first_not_of("0123456789.") != std::string::npos)
        throw std::invalid_argument("invalid number");
    std::size_t end = 0;
    double v = std::stod(s, &end);
    if (end != s.size() || !std::isfinite(v) || v < 0 || v > max)
        throw std::invalid_argument("number range");
    return v;
}
ProbeStatus status(const std::string& s) {
    if (s == "ok")
        return ProbeStatus::Responding;
    if (s == "timeout")
        return ProbeStatus::Timeout;
    if (s == "error")
        return ProbeStatus::Error;
    if (s == "refused")
        return ProbeStatus::Refused;
    throw std::invalid_argument("invalid status");
}
class Entry {
public:
    DeviceProfile profile;
    ProbeBatch batch;
};
Entry parse(const std::vector<std::string>& x) {
    if (x.size() != 10)
        throw std::invalid_argument("expected 10 TSV columns");
    Entry e;
    e.profile.id = x[1];
    const auto address = canonicalAddress(x[2]);
    if (!address)
        throw std::invalid_argument("invalid address");
    e.profile.address = *address;
    e.profile.label = x[1];
    e.profile.intervalSeconds = 1;
    e.profile.snmpV3 = true;
    if (!validProfile(e.profile))
        throw std::invalid_argument("invalid profile");
    const auto ping = status(x[3]);
    const auto rtt = number(x[4], 3600000);
    if (ping == ProbeStatus::Refused || ((ping == ProbeStatus::Responding) != rtt.has_value()))
        throw std::invalid_argument("ICMP RTT/status mismatch");
    e.batch.history.emplace_back(*address, std::uint16_t{0}, Protocol::Icmp, ping,
                                 rtt.value_or(-1));
    const auto port = integer(x[5], 65535);
    if (port) {
        e.batch.ports.push_back(static_cast<std::uint16_t>(port));
        e.batch.history.emplace_back(*address, static_cast<std::uint16_t>(port), Protocol::Tcp,
                                     status(x[6]));
    } else if (x[6] != "-")
        throw std::invalid_argument("TCP status without port");
    SnmpValues v;
    v.responding = x[7] != "-" || x[8] != "-";
    if (x[7] != "-")
        v.cpu = integer(x[7], 100);
    if (x[8] != "-") {
        v.memoryUsed = integer(x[8], 100);
        v.memorySize = 100;
    }
    e.batch.snmp = v;
    e.batch.utilization = number(x[9], 100);
    return e;
}
} // namespace
int replayFile(const std::string& path, std::ostream& out,
               const std::function<void(const Runtime&)>& onComplete, const ServiceSnapshot* saved,
               const std::function<void(const Runtime&)>& onCycle) {
    try {
        std::ifstream in(path, std::ios::binary);
        if (!in)
            return 2;
        in.seekg(0, std::ios::end);
        auto size = in.tellg();
        if (size < 0 || size > 4 * 1024 * 1024)
            throw std::invalid_argument("file size limit");
        in.seekg(0);
        std::string line;
        if (!std::getline(in, line))
            throw std::invalid_argument("missing header");
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        if (line != "utc\tid\taddress\ticmp\trtt_ms\tport\ttcp\tcpu_pct\tram_pct\tutil_pct")
            throw std::invalid_argument("invalid header");
        std::map<std::string, Entry> group;
        std::map<std::string, DeviceProfile> initial;
        std::unique_ptr<Runtime> runtime;
        std::uint64_t utc = 0, first = 0, rows = 0;
        const auto start = DeviceScheduler::Clock::now();
        const auto flush = [&] {
            if (group.empty())
                return;
            if (!runtime) {
                std::vector<DeviceProfile> profiles;
                if (saved) {
                    for (const auto& p : saved->profiles) {
                        if (!p.enabled || p.intervalSeconds != 1 || !p.snmpV3)
                            throw std::invalid_argument("checkpoint is not a replay inventory");
                        initial.emplace(p.id, p);
                    }
                    runtime = std::make_unique<Runtime>(*saved, 4, 256);
                } else {
                    for (const auto& e : group) {
                        profiles.push_back(e.second.profile);
                        initial.emplace(e.first, e.second.profile);
                    }
                    runtime = std::make_unique<Runtime>(profiles, std::vector<Link>{}, 4, 256);
                }
                first = utc;
            }
            if (group.size() != initial.size() || utc - first > 31ULL * 86400)
                throw std::invalid_argument("cycle inventory/time range");
            for (const auto& e : group) {
                const auto i = initial.find(e.first);
                if (i == initial.end() || i->second.address != e.second.profile.address)
                    throw std::invalid_argument("inventory changed");
            }
            const auto c =
                runtime->cycle(start + std::chrono::seconds(utc - first), utc,
                               [&](const DeviceProfile& p) { return group.at(p.id).batch; });
            if (c.failed || c.completed != group.size())
                throw std::runtime_error("replay processing failed");
            if (onCycle)
                onCycle(*runtime);
            group.clear();
        };
        while (std::getline(in, line)) {
            if (++rows > 65536 || line.size() > 512)
                throw std::invalid_argument("row limit");
            if (!line.empty() && line.back() == '\r')
                line.pop_back();
            auto parts = split(line);
            if (parts.size() != 10)
                throw std::invalid_argument("invalid row");
            const auto t = integer(parts[0], 4102444800ULL);
            if (!t || t < utc)
                throw std::invalid_argument("timestamps must be ordered");
            if (t != utc) {
                flush();
                utc = t;
            }
            auto entry = parse(parts);
            auto id = entry.profile.id;
            if (group.size() >= 256 || !group.emplace(id, std::move(entry)).second)
                throw std::invalid_argument("duplicate or excessive device");
        }
        if (!in.eof())
            throw std::runtime_error("read failure");
        flush();
        if (!runtime)
            throw std::invalid_argument("empty replay");
        if (onComplete)
            onComplete(*runtime);
        std::ostringstream report;
        report << "OFFLINE REPLAY - caller-provided data, not live measurements\n";
        runtime->report(report, "viewer");
        out << report.str();
        return out ? 0 : 2;
    } catch (const std::exception& e) {
        out << "Replay rejected: " << e.what() << '\n';
        return 2;
    }
}
} // namespace eyehorus
