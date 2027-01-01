#include "NetworkOperations.h"

#include <array>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <random>
#include <stdexcept>
#include <string>

namespace {
void require(bool ok, const char* message) {
    if (!ok) {
        throw std::runtime_error(message);
    }
}
void cidr() {
    const auto a = netops::Cidr::parse("192.168.17.123/23");
    require(a && a->text() == "192.168.16.0/23" && a->hostCount() == 510, "normalize /23");
    require(a->hosts().front() == "192.168.16.1" && a->hosts().back() == "192.168.17.254",
            "host boundaries");
    require(a->contains("192.168.17.99") && !a->contains("192.168.18.1"), "contains");
    require(!netops::Cidr::parse("01.2.3.4/24") && !netops::Cidr::parse("1.2.3.4/33") &&
                !netops::Cidr::fromMask("10.0.0.1", "255.0.255.0"),
            "reject invalid input");
    require(netops::Cidr::parse("10.0.0.0/31")->hosts().size() == 2 &&
                netops::Cidr::parse("255.255.255.255/32")->hosts().size() == 1,
            "point-to-point ranges");
    bool rejected = false;
    try {
        (void)netops::Cidr::parse("10.0.0.0/8")->hosts();
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    require(rejected, "range cap");
}
void packet() {
    std::array<unsigned char, 64> b{};
    b[12] = 8;
    b[14] = 0x45;
    b[17] = 40;
    b[23] = 6;
    b[34] = 1;
    b[35] = 0xbb;
    b[36] = 0;
    b[37] = 80;
    b[46] = 0x50;
    b[47] = 0x06;
    auto p = netops::PacketTelemetry::parse(b.data(), 54, 54);
    require(p.kind() == netops::PacketKind::Tcp && p.rst() && p.syn() && p.sourcePort() == 443 &&
                p.destinationPort() == 80,
            "TCP header");
    p = netops::PacketTelemetry::parse(b.data(), 34, 54);
    require(p.truncated() && p.kind() == netops::PacketKind::Tcp && p.sourcePort() == 0,
            "truncated transport");
    b[20] = 0;
    b[21] = 1;
    p = netops::PacketTelemetry::parse(b.data(), 54, 54);
    require(p.kind() == netops::PacketKind::Tcp && !p.rst() && p.sourcePort() == 0,
            "fragment no false ports");
    require(netops::PacketTelemetry::parse(nullptr, 10, 10).kind() == netops::PacketKind::Malformed,
            "null");
    // Deterministic malformed-input exercise; intended for ASan/UBSan builds.
    std::mt19937 random(17);
    for (unsigned i = 0; i < 40000; ++i) {
        for (auto& v : b) {
            v = static_cast<unsigned char>(random());
        }
        const auto n = static_cast<std::size_t>(random() % 65);
        for (const auto link : {1, 12, 101, 113, 276, 0, 108, 999}) {
            (void)netops::PacketTelemetry::parse(b.data(), n, n + random() % 64, link);
        }
    }
}
void sli() {
    netops::ServiceSli s(999, 1, 0);
    require(s.availability() && *s.availability() > 99.89 && *s.availability() < 99.91 &&
                s.budgetRemaining() == 0,
            "SLI");
    require(netops::ServiceSli(0, 0, 1).availability() == std::nullopt, "unknown not success");
    require(netops::ServiceSli(1000, 0, 0).conservativeLowerBound().value() < 99.9,
            "finite evidence");
    netops::ServiceState service;
    using S = ProbeStatus;
    require(!service.observe(S::Timeout) && !service.observe(S::Refused) &&
                service.observe(S::NoReply) && service.active(),
            "alert after three failures");
    require(!service.observe(S::Error) && service.active(), "monitor error not recovery");
    require(!service.observe(S::Responding) && service.observe(S::Responding) && !service.active(),
            "two success recovery");
}
void environment() {
    const auto e = netops::NetworkEnvironment::collect();
    for (const auto& i : e.interfaces()) {
        require(i.cidr().contains(i.ip()), "local address in local subnet");
    }
    require(!e.allowedDiscovery(*netops::Cidr::parse("0.0.0.0/0")), "never global scan");
    require(!netops::PacketTelemetry::capture("nonexistent-test-interface", 1).error().empty(),
            "invalid capture rejected");
    std::cout << "local interfaces=" << e.interfaces().size() << ", routes=" << e.routes().size()
              << ", resolvers=" << e.dns().size() << '\n';
}
void journal() {
    if (!netops::OperationsJournal::supported()) {
        std::cout << "SKIP: SQLite unavailable\n";
        return;
    }
    auto dir = std::filesystem::temp_directory_path() /
               ("netmon-ops-" +
                std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    const ProbeResult ping("127.0.0.1", 0, Protocol::Icmp, ProbeStatus::Responding, 1.0);
    const ProbeResult down("127.0.0.1", 443, Protocol::Tcp, ProbeStatus::Refused);
    const ProbeResult up("127.0.0.1", 443, Protocol::Tcp, ProbeStatus::Responding, 2.0);
    try {
        for (int i = 0; i < 3; ++i) {
            require(netops::OperationsJournal::record(dir.string(), ping, {down}).empty(),
                    "journal insert");
        }
        auto lines = netops::OperationsJournal::report(dir.string(), "127.0.0.1", {443});
        require(lines.size() >= 2 && lines[1].find("ACTIVE") != std::string::npos &&
                    lines[1].find("bad=3") != std::string::npos,
                "persistent service alert");
        for (int i = 0; i < 2; ++i) {
            require(netops::OperationsJournal::record(dir.string(), ping, {up}).empty(),
                    "journal recovery");
        }
        lines = netops::OperationsJournal::report(dir.string(), "127.0.0.1", {443});
        require(lines[1].find("no active alert") != std::string::npos &&
                    lines[1].find("good=2") != std::string::npos,
                "persistent recovery and SLI");
    } catch (...) {
        std::filesystem::remove_all(dir);
        throw;
    }
    std::filesystem::remove_all(dir);
}
} // namespace
int main(int argc, char** argv) {
    try {
        const std::string name = argc > 1 ? argv[1] : "";
        if (name == "cidr") {
            cidr();
        } else if (name == "packet") {
            packet();
        } else if (name == "sli") {
            sli();
        } else if (name == "environment") {
            environment();
        } else if (name == "journal") {
            journal();
        } else if (name == "capture-loopback") {
            const auto r = netops::PacketTelemetry::capture("lo", 2);
            for (const auto& line : r.describe()) {
                std::cout << line << '\n';
            }
            return r.error().empty() && r.frames() > 0 ? 0 : 2;
        } else {
            return 2;
        }
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << ex.what() << '\n';
        return 1;
    }
}
