#include "eye_horus/Runtime.h"
#include <cstdint>
#include <iostream>
#include <sstream>
#include <stdexcept>
using namespace eyehorus;
namespace {
void check(bool v, const char* m) {
    if (!v)
        throw std::runtime_error(m);
}
DeviceProfile profile(std::string id = "a", std::string ip = "::1") {
    DeviceProfile p;
    p.id = std::move(id);
    p.address = std::move(ip);
    p.label = "Fixture";
    p.intervalSeconds = 1;
    return p;
}
ProbeBatch batch(const DeviceProfile& p, ProbeStatus status = ProbeStatus::Responding,
                 double rtt = 10) {
    ProbeBatch b;
    b.history.emplace_back(p.address, std::uint16_t{0}, Protocol::Icmp, status, rtt);
    return b;
}
void normalize() {
    auto p = profile();
    auto b = batch(p);
    b.ports = {443};
    b.history.emplace_back(p.address, std::uint16_t{443}, Protocol::Tcp, ProbeStatus::Refused);
    b.snmp = SnmpValues{true, 20, 10, 100, 42, 1, 2};
    auto s = normalizeBatch(p, b, 1);
    check(s.path.lossPercent == 0 && s.path.latencyMs == 10 && s.path.serviceAvailable == false &&
              !s.path.cpuPercent,
          "probe normalizing");
    p.snmpV3 = true;
    s = normalizeBatch(p, b, 2);
    check(s.path.cpuPercent == 20 && s.memoryPercent == 10, "snmp bridge");
}
void unknown() {
    auto p = profile();
    auto b = batch(p, ProbeStatus::Error, -1);
    b.ports = {443};
    auto s = normalizeBatch(p, b, 1);
    check(s.path.monitoringError && !s.path.lossPercent && !s.path.latencyMs &&
              !s.path.serviceAvailable,
          "unknown values");
}
void runtime() {
    auto a = profile(), b = profile("b", "127.0.0.1");
    Runtime r({a, b}, {{a.id, b.id, "1", "2", Evidence::Imported}}, 2, 8);
    auto now = DeviceScheduler::Clock::now();
    auto c = r.cycle(now, 1, [](const DeviceProfile& p) {
        return batch(p, ProbeStatus::Responding, p.id == "a" ? 180 : 10);
    });
    check(c.completed == 2 && !c.failed && r.service().report("viewer")->openIncidents == 1,
          "cycle");
    check(!r.transition("viewer", "a", IncidentState::Acknowledged, 2) &&
              r.transition("operator", "a", IncidentState::Acknowledged, 2) &&
              r.transition("operator", "a", IncidentState::Investigating, 3),
          "RBAC");
    check(!r.transition("operator", "a", IncidentState::Resolved, 4), "no recovery");
    c = r.cycle(now + std::chrono::seconds(1), 5, [](const DeviceProfile& p) { return batch(p); });
    check(c.completed == 2 && r.transition("operator", "a", IncidentState::Resolved, 6),
          "recovery without SNMP");
    auto rep = r.service().report("viewer");
    check(rep->samples == 4 && rep->resolvedIncidents == 1 && rep->links == 1, "report");
    std::ostringstream text;
    r.report(text, "viewer");
    check(text.str().find("evidence=imported") != std::string::npos, "topology output");
}
void failures() {
    Runtime r({profile()}, {}, 1, 8);
    auto now = DeviceScheduler::Clock::now();
    auto c = r.cycle(
        now, 1, [](const DeviceProfile&) -> ProbeBatch { throw std::runtime_error("backend"); });
    check(c.failed == 1 && r.service().report("viewer")->openIncidents == 1, "backend failure");
    auto no = r.cycle(now, 2, [](const DeviceProfile& p) { return batch(p); });
    check(no.scheduled == 0, "no early schedule");
    bool threw = false;
    try {
        r.cycle(now, 2, [](const DeviceProfile& p) { return batch(p); });
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    check(threw, "stale UTC");
}
void wifi() {
    Runtime r({}, {});
    WifiSample s;
    s.setInterfaceName("lab");
    s.setConnected(true);
    s.setBssid("a");
    s.setRssiDbm(-60);
    s.setNoiseDbm(-90);
    check(r.wifi({s}, 1).empty(), "initial");
    s.setBssid("b");
    auto e = r.wifi({s}, 2);
    check(e.size() == 1 && e[0].kind == "BSSID_CHANGED" && e[0].snr == 30, "event");
    check(r.wifi({s}, 2).empty(), "stale event");
}
void stress() {
    std::vector<DeviceProfile> p;
    for (int i = 0; i < 128; ++i)
        p.push_back(profile("d" + std::to_string(i)));
    Runtime r(p, {}, 8, 256);
    auto now = DeviceScheduler::Clock::now();
    for (int i = 0; i < 100; ++i) {
        auto c = r.cycle(now + std::chrono::seconds(i), 1 + i,
                         [](const DeviceProfile& x) { return batch(x); });
        check(c.completed == 128 && !c.failed && !c.missed, "load cycle");
    }
    check(r.service().report("viewer")->samples == 12800, "load samples");
}
void rejected() {
    bool threw = false;
    try {
        Runtime r({profile(), profile()}, {});
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    check(threw, "duplicate");
}
} // namespace
int main(int argc, char** argv) {
    try {
        if (argc != 2)
            return 2;
        std::string c = argv[1];
        if (c == "normalize")
            normalize();
        else if (c == "unknown")
            unknown();
        else if (c == "runtime")
            runtime();
        else if (c == "failures")
            failures();
        else if (c == "wifi")
            wifi();
        else if (c == "stress")
            stress();
        else if (c == "rejected")
            rejected();
        else
            return 2;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
