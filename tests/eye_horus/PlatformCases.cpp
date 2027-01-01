#include "eye_horus/Platform.h"
#include <atomic>
#include <future>
#include <iostream>
#include <stdexcept>
using namespace eyehorus;
using namespace std::chrono_literals;
namespace {
void check(bool ok, const char* msg) {
    if (!ok)
        throw std::runtime_error(msg);
}
DeviceProfile device(std::string id = "lab1", std::string address = "::1") {
    DeviceProfile p;
    p.id = std::move(id);
    p.address = std::move(address);
    p.label = "Lab fixture";
    p.intervalSeconds = 5;
    return p;
}
HealthSample sample(std::uint64_t t, double loss = 0, double rtt = 10) {
    HealthSample s;
    s.timestamp = t;
    s.path.lossPercent = loss;
    s.path.latencyMs = rtt;
    s.path.cpuPercent = 10;
    s.path.serviceAvailable = true;
    return s;
}
CentralService service() {
    return CentralService(
        {{"admin", Role::Administrator}, {"operator", Role::Operator}, {"viewer", Role::Viewer}});
}
void pool() {
    WorkerPool p(4, 1024);
    std::atomic<int> done{0};
    for (int i = 0; i < 1000; ++i)
        check(p.submit("job-" + std::to_string(i), [&] { ++done; }), "submit");
    check(p.submit("exception", [] { throw 1; }), "exception submit");
    p.stop();
    auto s = p.stats();
    check(done == 1000 && s.completed == 1000 && s.failed == 1 && s.accepted == 1001, "counts");
    check(!p.submit("after", [] {}), "stopped");
}
void queue() {
    WorkerPool p(1, 1);
    std::promise<void> started, release;
    auto ready = release.get_future();
    check(p.submit("one",
                   [&] {
                       started.set_value();
                       ready.wait();
                   }),
          "one");
    started.get_future().wait();
    const bool dup = p.submit("one", [] {}), second = p.submit("two", [] {}),
               third = p.submit("three", [] {});
    release.set_value();
    p.stop();
    check(!dup && second && !third, "duplicate or capacity");
    check(p.stats().rejected == 2, "reject count");
}
void cancel() {
    WorkerPool p(1, 8);
    std::promise<void> started, release;
    auto ready = release.get_future();
    check(p.submit("running",
                   [&] {
                       started.set_value();
                       ready.wait();
                   }),
          "running");
    started.get_future().wait();
    check(p.submit("queued", [] { throw 1; }), "queued");
    std::thread stopper([&] { p.stop(false); });
    while (p.stats().cancelled == 0)
        std::this_thread::yield();
    release.set_value();
    stopper.join();
    auto r = p.stats();
    check(r.cancelled == 1 && r.completed == 1 && r.failed == 0, "cancel queue");
}
void scheduler() {
    WorkerPool p(2, 8);
    DeviceScheduler s(p);
    auto start = DeviceScheduler::Clock::now();
    std::atomic<int> n{0};
    auto d = device();
    std::promise<void> started, release;
    auto ready = release.get_future();
    auto poll = [&](DeviceProfile) {
        ++n;
        started.set_value();
        ready.wait();
    };
    const auto first = s.tick(start, {d}, poll);
    started.get_future().wait();
    const auto early = s.tick(start + 1s, {d}, poll), late = s.tick(start + 16s, {d}, poll);
    release.set_value();
    p.stop();
    check(first == 1 && early == 0 && late == 0 && s.missed() == 3 && n == 1, "deadline/overlap");
}
void ip() {
    check(canonicalAddress("2001:0db8:0:0::1") == std::optional<std::string>("2001:db8::1"),
          "IPv6 canonical");
    check(canonicalAddress("127.0.0.1").has_value(), "IPv4");
    for (auto x : {"::", "ff02::1", "fe80::1", "::ffff:127.0.0.1", "0.0.0.0", "224.0.0.1",
                   "256.1.1.1", "localhost", "::1%eth0"})
        check(!canonicalAddress(x), "invalid target");
}
void profiles() {
    auto s = service();
    auto d = device();
    check(!s.setProfile("viewer", d) && !s.setProfile("operator", d) && !s.setProfile("forged", d),
          "deny writes");
    check(s.setProfile("admin", d), "admin write");
    d.intervalSeconds = 0;
    check(!s.setProfile("admin", d), "invalid interval");
    check(s.profiles("viewer")->size() == 1 && !s.profiles("unknown"), "read");
    check(!s.audit("viewer") && s.audit("admin")->size() == 1, "audit role");
}
void rules() {
    auto s = service();
    auto d = device();
    d.rules.lossPercent = 50;
    check(s.setProfile("admin", d), "rules");
    check(s.ingest("operator", "lab1", sample(1, 20)), "sample");
    check(s.report("viewer")->openIncidents == 0, "custom threshold");
    check(s.ingest("operator", "lab1", sample(2, 55)), "sample2");
    check(s.report("viewer")->openIncidents == 1, "custom threshold triggered");
    d.rules.lossPercent = 0;
    check(!validProfile(d), "invalid threshold");
}
void snmp() {
    auto s = sample(1);
    SnmpValues v;
    v.responding = true;
    v.cpu = 35;
    v.memoryUsed = 25;
    v.memorySize = 100;
    v.uptime = 12;
    v.inOctets = 42;
    auto h = mergeSnmp(s, v);
    check(h.path.cpuPercent == 35 && h.memoryPercent == 25 && h.uptimeTicks == 12U &&
              h.inOctets == 42U,
          "SNMP values");
    v.cpu = 101;
    v.memorySize = 0;
    h = mergeSnmp(s, v);
    check(!h.path.cpuPercent && !h.memoryPercent, "invalid values");
    v.responding = false;
    h = mergeSnmp(s, v);
    check(!h.path.cpuPercent && !h.uptimeTicks && h.path.lossPercent == 0,
          "no SNMP response not host down");
}
void wifi() {
    WifiSample native;
    native.setInterfaceName("wlan0");
    native.setRssiDbm(-60);
    native.setNoiseDbm(-90);
    auto converted = fromWifiSample(native, 1);
    check(converted.rssi == -60 && converted.noise == -90, "native conversion");
    WifiObservation a{"wlan0", "a", true, -60, -90, 1};
    auto b = a;
    b.timestamp = 2;
    b.bssid = "b";
    auto r = wifiChange(a, b);
    check(r && r->kind == "BSSID_CHANGED" && r->snr == 30, "roam observation");
    b.connected = false;
    b.noise.reset();
    r = wifiChange(a, b);
    check(r && r->kind == "DISCONNECTED" && !r->snr, "disconnect");
    b.timestamp = 1;
    check(!wifiChange(a, b), "stale");
}
void topology() {
    auto s = service();
    check(s.setProfile("admin", device("a")) && s.setProfile("admin", device("b", "127.0.0.1")),
          "devices");
    Link l{"a", "b", "1", "2", Evidence::Imported};
    check(!s.addLink("operator", l) && s.addLink("admin", l), "permission");
    Link rev{"b", "a", "2", "1", Evidence::Declared};
    check(!s.addLink("admin", rev), "duplicate");
    l.portA = "3";
    l.evidence = Evidence::Verified;
    check(!s.addLink("admin", l), "no fabricated evidence");
    check(s.report("viewer")->links == 1, "count");
}
void incident() {
    auto s = service();
    check(s.setProfile("admin", device()), "device");
    check(s.ingest("operator", "lab1", sample(100, 20, 200)), "fault");
    check(!s.ingest("operator", "lab1", sample(100)), "stale");
    check(!s.transition("viewer", "lab1", IncidentState::Acknowledged, 101), "viewer deny");
    check(s.transition("operator", "lab1", IncidentState::Acknowledged, 101) &&
              s.transition("operator", "lab1", IncidentState::Investigating, 102),
          "workflow");
    check(!s.transition("operator", "lab1", IncidentState::Resolved, 103), "no recovery");
    auto d = device();
    d.enabled = false;
    check(!s.setProfile("admin", d) && s.report("viewer")->samples == 1, "no destructive reject");
    check(s.ingest("operator", "lab1", sample(105)), "recovery sample");
    check(!s.transition("operator", "lab1", IncidentState::Resolved, 300), "stale recovery");
    check(s.transition("operator", "lab1", IncidentState::Resolved, 110), "resolve");
    auto r = s.report("viewer");
    check(r->openIncidents == 0 && r->resolvedIncidents == 1 && r->meanResolutionSeconds == 10 &&
              r->meanLoss == 10,
          "report");
}
void stress() {
    auto s = service();
    WorkerPool p(8, 512);
    std::atomic<unsigned> accepted{0};
    for (int i = 0; i < 128; ++i) {
        auto d = device("lab-" + std::to_string(i));
        check(s.setProfile("admin", d), "profile");
        check(p.submit(d.id,
                       [&, id = d.id] {
                           for (unsigned j = 1; j <= 400; ++j)
                               if (s.ingest("operator", id, sample(j)))
                                   ++accepted;
                       }),
              "job");
    }
    p.stop();
    check(accepted == 51200 && p.stats().completed == 128, "load");
    auto r = s.report("viewer");
    check(r->devices == 128 && r->samples == 32768 && r->openIncidents == 0 && r->meanLoss == 0,
          "bounded samples");
}
void missing() {
    auto s = service();
    check(s.setProfile("admin", device()), "device");
    HealthSample h;
    h.timestamp = 1;
    check(s.ingest("operator", "lab1", h), "unknown allowed");
    h.timestamp = 2;
    h.path.maintenance = true;
    h.path.lossPercent = 100;
    check(s.ingest("operator", "lab1", h), "maintenance");
    auto r = s.report("viewer");
    check(!r->meanLoss && !r->meanRtt && r->openIncidents == 0, "unknown not zero");
}
} // namespace
int main(int argc, char** argv) {
    try {
        if (argc != 2)
            return 2;
        const std::string c = argv[1];
        if (c == "pool")
            pool();
        else if (c == "queue")
            queue();
        else if (c == "cancel")
            cancel();
        else if (c == "scheduler")
            scheduler();
        else if (c == "ip")
            ip();
        else if (c == "profiles")
            profiles();
        else if (c == "rules")
            rules();
        else if (c == "snmp")
            snmp();
        else if (c == "wifi")
            wifi();
        else if (c == "topology")
            topology();
        else if (c == "incident")
            incident();
        else if (c == "stress")
            stress();
        else if (c == "missing")
            missing();
        else
            return 2;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
