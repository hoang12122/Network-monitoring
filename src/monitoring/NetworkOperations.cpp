#include "NetworkOperations.h"

#include <algorithm>
#include <cmath>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace netops {
namespace {
std::uint32_t mask(unsigned prefix) {
    return prefix == 0 ? 0U : 0xffffffffU << (32U - prefix);
}
std::optional<unsigned> decimal(const std::string& s, unsigned maximum) {
    if (s.empty() || s.size() > 3 || (s.size() > 1 && s.front() == '0')) {
        return std::nullopt;
    }
    unsigned value = 0;
    for (const char ch : s) {
        if (ch < '0' || ch > '9') {
            return std::nullopt;
        }
        value = value * 10U + static_cast<unsigned>(ch - '0');
    }
    return value <= maximum ? std::optional<unsigned>(value) : std::nullopt;
}
} // namespace

Cidr::Cidr(std::uint32_t network, unsigned prefix) : network_(network), prefix_(prefix) {}
std::optional<std::uint32_t> Cidr::address(const std::string& text) {
    std::uint32_t value = 0;
    std::size_t start = 0;
    for (unsigned i = 0; i < 4; ++i) {
        const auto end = text.find('.', start);
        if ((i == 3) != (end == std::string::npos)) {
            return std::nullopt;
        }
        const auto part =
            decimal(text.substr(start, end == std::string::npos ? end : end - start), 255);
        if (!part) {
            return std::nullopt;
        }
        value = (value << 8U) | *part;
        if (end != std::string::npos) {
            start = end + 1;
        }
    }
    return value;
}
std::string Cidr::formatAddress(std::uint32_t v) {
    return std::to_string(v >> 24U) + "." + std::to_string((v >> 16U) & 255U) + "." +
           std::to_string((v >> 8U) & 255U) + "." + std::to_string(v & 255U);
}
std::optional<Cidr> Cidr::parse(const std::string& text) {
    const auto slash = text.find('/');
    if (slash == std::string::npos) {
        return std::nullopt;
    }
    const auto ip = address(text.substr(0, slash));
    const auto prefix = decimal(text.substr(slash + 1), 32);
    if (!ip || !prefix) {
        return std::nullopt;
    }
    return Cidr(*ip & mask(*prefix), *prefix);
}
std::optional<Cidr> Cidr::fromMask(const std::string& ip, const std::string& maskText) {
    const auto addr = address(ip);
    const auto m = address(maskText);
    if (!addr || !m) {
        return std::nullopt;
    }
    unsigned p = 0;
    while (p < 32 && (*m & (0x80000000U >> p)) != 0) {
        ++p;
    }
    return *m == mask(p) ? std::optional<Cidr>(Cidr(*addr & *m, p)) : std::nullopt;
}
std::string Cidr::text() const {
    return formatAddress(network_) + "/" + std::to_string(prefix_);
}
unsigned Cidr::prefix() const {
    return prefix_;
}
bool Cidr::contains(const std::string& ip) const {
    const auto v = address(ip);
    return v && (*v & mask(prefix_)) == network_;
}
bool Cidr::contains(const Cidr& other) const {
    return prefix_ <= other.prefix_ && (other.network_ & mask(prefix_)) == network_;
}
std::uint64_t Cidr::hostCount() const {
    const auto count = std::uint64_t{1} << (32U - prefix_);
    return prefix_ < 31 ? count - 2 : count;
}
std::vector<std::string> Cidr::hosts(std::size_t limit) const {
    const auto count = hostCount();
    // Bound both caller and library. Large subnets must be explicitly narrowed.
    if (count > std::min<std::size_t>(1024, limit)) {
        throw std::invalid_argument(
            "CIDR exceeds 1024-host discovery limit; select a smaller scope");
    }
    std::vector<std::string> result;
    result.reserve(static_cast<std::size_t>(count));
    const auto first = static_cast<std::uint64_t>(network_) + (prefix_ < 31 ? 1U : 0U);
    for (std::uint64_t i = 0; i < count; ++i) {
        result.push_back(formatAddress(static_cast<std::uint32_t>(first + i)));
    }
    return result;
}
InterfaceAddress::InterfaceAddress(std::string name, std::string ip, Cidr cidr)
    : name_(std::move(name)), ip_(std::move(ip)), cidr_(cidr) {}
const std::string& InterfaceAddress::name() const {
    return name_;
}
const std::string& InterfaceAddress::ip() const {
    return ip_;
}
const Cidr& InterfaceAddress::cidr() const {
    return cidr_;
}
RouteInfo::RouteInfo(std::string interfaceName, std::string gateway, Cidr network, unsigned metric)
    : interface_(std::move(interfaceName)), gateway_(std::move(gateway)), network_(network),
      metric_(metric) {}
const std::string& RouteInfo::interfaceName() const {
    return interface_;
}
const std::string& RouteInfo::gateway() const {
    return gateway_;
}
const Cidr& RouteInfo::network() const {
    return network_;
}
unsigned RouteInfo::metric() const {
    return metric_;
}
const std::vector<InterfaceAddress>& NetworkEnvironment::interfaces() const {
    return interfaces_;
}
const std::vector<RouteInfo>& NetworkEnvironment::routes() const {
    return routes_;
}
const std::vector<std::string>& NetworkEnvironment::dns() const {
    return dns_;
}
const std::vector<std::string>& NetworkEnvironment::notes() const {
    return notes_;
}
std::optional<RouteInfo> NetworkEnvironment::bestRoute(const std::string& destination) const {
    const RouteInfo* best = nullptr;
    for (const auto& r : routes_) {
        if (r.network().contains(destination) &&
            (!best || r.network().prefix() > best->network().prefix() ||
             (r.network().prefix() == best->network().prefix() && r.metric() < best->metric()))) {
            best = &r;
        }
    }
    return best ? std::optional<RouteInfo>(*best) : std::nullopt;
}
bool NetworkEnvironment::allowedDiscovery(const Cidr& cidr) const {
    return cidr.prefix() > 0 && cidr.hostCount() <= 1024 &&
           std::any_of(interfaces_.begin(), interfaces_.end(),
                       [&](const auto& i) { return i.cidr().contains(cidr); });
}
std::optional<Cidr> NetworkEnvironment::automaticScope() const {
    // Do not guess a network, choose across VPNs, or silently narrow a big subnet.
    if (interfaces_.size() != 1 || !allowedDiscovery(interfaces_.front().cidr())) {
        return std::nullopt;
    }
    return interfaces_.front().cidr();
}
std::vector<std::string> NetworkEnvironment::describe() const {
    std::vector<std::string> lines;
    for (const auto& i : interfaces_) {
        lines.push_back("Interface " + i.name() + " | IPv4 " + i.ip() + " | CIDR " +
                        i.cidr().text());
    }
    for (const auto& r : routes_) {
        lines.push_back("Route " + r.network().text() + " via " +
                        (r.gateway().empty() ? "on-link" : r.gateway()) + " dev " +
                        r.interfaceName() + " metric " + std::to_string(r.metric()));
    }
    for (const auto& d : dns_) {
        lines.push_back("Configured DNS resolver: " + d);
    }
    for (const auto& n : notes_) {
        lines.push_back(n);
    }
    lines.push_back("Logical topology only: local interface -> on-link CIDR; routes -> next hop. "
                    "Not physical switch links.");
    return lines;
}
ServiceSli::ServiceSli(std::uint64_t good, std::uint64_t bad, std::uint64_t unknown)
    : good_(good), bad_(bad), unknown_(unknown) {}
std::uint64_t ServiceSli::good() const {
    return good_;
}
std::uint64_t ServiceSli::bad() const {
    return bad_;
}
std::uint64_t ServiceSli::unknown() const {
    return unknown_;
}
std::optional<double> ServiceSli::availability() const {
    const auto n = static_cast<double>(good_) + static_cast<double>(bad_);
    return n == 0 ? std::nullopt : std::optional<double>(100.0 * static_cast<double>(good_) / n);
}
std::optional<double> ServiceSli::conservativeLowerBound() const {
    // Treat observed inconclusive checks as non-successes for this illustrative
    // Wilson 95% bound. Missing intervals are not measured by this journal.
    const auto n =
        static_cast<double>(good_) + static_cast<double>(bad_) + static_cast<double>(unknown_);
    if (n == 0) {
        return std::nullopt;
    }
    constexpr double z = 1.959963984540054;
    const double p = static_cast<double>(good_) / n;
    const double a = 1.0 + z * z / n;
    return 100.0 * std::max(0.0, (p + z * z / (2.0 * n) -
                                  z * std::sqrt((p * (1.0 - p) + z * z / (4.0 * n)) / n)) /
                                     a);
}
double ServiceSli::budgetRemaining() const {
    // Divide instead of multiplying by 0.001: 1000 / 1000.0 is exact, and a
    // fused multiply-add (ARM64, x86-64-v3) must not leave a residue.
    return (static_cast<double>(good_) + static_cast<double>(bad_)) / 1000.0 -
           static_cast<double>(bad_);
}
std::string ServiceSli::describe() const {
    const auto a = availability();
    const auto b = conservativeLowerBound();
    std::ostringstream s;
    s << "TCP sample SLI=";
    if (a) {
        s << *a << "%";
    } else {
        s << "N/A";
    }
    s << " good=" << good_ << " bad=" << bad_ << " unknown=" << unknown_;
    if (a) {
        s << " budget remaining=" << budgetRemaining() << " samples (99.9% target)";
    }
    if (b) {
        s << " Wilson lower=" << *b << "% (IID assumption; descriptive only)";
    }
    s << " coverage/time uptime not established";
    return s.str();
}
ServiceState::ServiceState(unsigned failures, unsigned recoveries, bool active)
    : failures_(std::min(3U, failures)), recoveries_(std::min(2U, recoveries)), active_(active) {}
bool ServiceState::observe(ProbeStatus status) {
    const bool old = active_;
    if (status == ProbeStatus::Responding) {
        failures_ = 0;
        recoveries_ = std::min(2U, recoveries_ + 1U);
        if (recoveries_ >= 2) {
            active_ = false;
        }
    } else if (status == ProbeStatus::Timeout || status == ProbeStatus::NoReply ||
               status == ProbeStatus::Refused) {
        recoveries_ = 0;
        failures_ = std::min(3U, failures_ + 1U);
        if (failures_ >= 3) {
            active_ = true;
        }
    } else {
        failures_ = recoveries_ = 0;
    }
    return old != active_;
}
unsigned ServiceState::failures() const {
    return failures_;
}
unsigned ServiceState::recoveries() const {
    return recoveries_;
}
bool ServiceState::active() const {
    return active_;
}
} // namespace netops
