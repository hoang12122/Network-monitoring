#include "eye_horus/NativeNeighbors.h"
#include "eye_horus/Persistence.h"
#include "eye_horus/Runtime.h"
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <sqlite3.h>
#include <sstream>
#include <stdexcept>
#ifdef __linux__
#include <net/if.h>
#endif
using namespace eyehorus;
namespace {
void require(bool x, const char* s) {
    if (!x)
        throw std::runtime_error(s);
}
class Temp {
public:
    std::filesystem::path dir =
        std::filesystem::temp_directory_path() /
        ("eye12-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    Temp() {
        require(std::filesystem::create_directory(dir), "temp");
    }
    ~Temp() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    std::string db() const {
        return (dir / "test.db").string();
    }
};
DeviceProfile profile() {
    DeviceProfile p;
    p.id = "lab";
    p.address = "192.0.2.1";
    p.label = "Lab";
    p.intervalSeconds = 1;
    return p;
}
ProbeBatch batch(const DeviceProfile& p, double delay) {
    ProbeBatch b;
    b.history.emplace_back(p.address, std::uint16_t{0}, Protocol::Icmp, ProbeStatus::Responding,
                           delay);
    return b;
}
void neighbors() {
    CachedNeighbor a{7, "192.0.2.1", {2, 0, 0, 0, 0, 1}, true};
    auto b = a;
    b.address = "FE80:0:0:0:0:0:0:1";
    auto c = a;
    c.interfaceIndex = 8;
    auto d = a;
    d.address = "192.0.2.2";
    d.usable = false;
    auto e = a;
    e.mac[0] = 3;
    auto rows = normalizeNeighbors({a, b, c, d, e, a}, 7, "lab");
    require(rows.size() == 2, "cache filter/dedup");
    bool v6 = false;
    for (const auto& row : rows) {
        require(row.scope == "lab:if7" && row.vlan == "unknown" && row.source == "os-neighbor",
                "interface scope");
        v6 = v6 || row.address == "fe80::1";
    }
    require(v6, "scoped link-local");
    require(!canonicalEvidenceAddress("fe80::1%7"), "zone kept separate");
}
void identity() {
    Temp t;
    PersistentStore db(t.db());
    MacEvidence a{"lab:if7", "10", "02:00:00:00:00:01", "192.0.2.1", "arp", 1};
    auto b = a;
    b.address = "";
    b.source = "ethernet";
    auto c = a;
    c.mac = "02:00:00:00:00:02";
    auto d = a;
    d.scope = "lab:if8";
    d.mac = "02:00:00:00:00:03";
    auto e = a;
    e.vlan = "unknown";
    e.mac = "02:00:00:00:00:04";
    db.saveEvidence({a, b, c, d, e}, 100);
    std::ostringstream out;
    db.identityReport(out, "lab:if7", "10");
    require(out.str().find("sources=2") != std::string::npos &&
                out.str().find("REVIEW_MULTIPLE_MAC 192.0.2.1 candidates=2") != std::string::npos &&
                out.str().find(d.mac) == std::string::npos &&
                out.str().find(e.mac) == std::string::npos,
            "scope and VLAN isolation");
}
void profileMatch() {
    Temp t;
    PersistentStore db(t.db());
    Runtime r({profile()}, {});
    db.saveRun("first", "runtime-checkpoint", 100, r.service());
    MacEvidence a{"lab:if7", "10", "02:00:00:00:00:01", "192.0.2.1", "arp", 1};
    auto b = a;
    b.mac = "02:00:00:00:00:02";
    b.vlan = "20";
    auto c = a;
    c.vlan = "unknown";
    db.saveEvidence({a, b, c}, 100);
    std::ostringstream out;
    db.profileIdentity(out, "first", "lab", "lab:if7", "10");
    require(out.str().find("CANDIDATE_ONLY") != std::string::npos &&
                out.str().find(b.mac) == std::string::npos,
            "configured profile match only in requested scope");
    std::ostringstream unknown;
    db.profileIdentity(unknown, "first", "lab", "lab:if7", "unknown");
    require(unknown.str().find("REVIEW_UNKNOWN_VLAN") != std::string::npos,
            "unknown VLAN never verified");
}
void recovery() {
    Temp t;
    auto p = profile();
    auto q = p;
    q.id = "lab2";
    q.address = "192.0.2.2";
    {
        Runtime r({p, q}, {{p.id, q.id, "1", "2", Evidence::Declared}});
        auto now = DeviceScheduler::Clock::now();
        r.cycle(now, 100,
                [](const DeviceProfile& d) { return batch(d, d.id == "lab" ? 200 : 10); });
        require(r.transition("operator", "lab", IncidentState::Acknowledged, 101), "ack");
        PersistentStore db(t.db());
        db.saveRun("first", "runtime-checkpoint", 1000, r.service());
        db.saveRun("archive", "offline-replay", 1001, r.service());
    }
    {
        PersistentStore db(t.db());
        require(db.latestCheckpoint() == std::optional<std::string>("first"),
                "only checkpoint selected");
        auto saved = db.loadRun("first");
        Runtime r(saved, 4, 256);
        auto rep = r.service().report("viewer");
        require(rep && rep->devices == 2 && rep->samples == 2 && rep->openIncidents == 1 &&
                    rep->links == 1,
                "restored state");
        require(r.service().incidents("viewer")->at(0).incident.state() ==
                    IncidentState::Acknowledged,
                "incident state");
        bool rejected = false;
        try {
            r.cycle(DeviceScheduler::Clock::now(), 100,
                    [](const DeviceProfile& d) { return batch(d, 10); });
        } catch (const std::exception&) {
            rejected = true;
        }
        require(rejected, "old cycle denied");
        require(r.transition("operator", "lab", IncidentState::Investigating, 102), "investigate");
        auto result = r.cycle(DeviceScheduler::Clock::now(), 103,
                              [](const DeviceProfile& d) { return batch(d, 10); });
        require(result.completed == 2, "new samples");
        require(r.transition("operator", "lab", IncidentState::Resolved, 104), "resolved");
        db.saveRun("second", "runtime-checkpoint", 1002, r.service());
    }
    PersistentStore db(t.db(), true);
    require(db.latestCheckpoint() == std::optional<std::string>("second"), "latest checkpoint");
    Runtime r(db.loadRun("second"), 4, 256);
    auto rep = r.service().report("viewer");
    require(rep->samples == 4 && rep->resolvedIncidents == 1 && rep->openIncidents == 0,
            "resolved state retained");
}
void corrupt() {
    Temp t;
    auto p = profile();
    {
        Runtime r({p}, {});
        r.cycle(DeviceScheduler::Clock::now(), 100,
                [](const DeviceProfile& d) { return batch(d, 10); });
        PersistentStore db(t.db());
        db.saveRun("first", "runtime-checkpoint", 1000, r.service());
    }
    sqlite3* raw = nullptr;
    require(sqlite3_open(t.db().c_str(), &raw) == SQLITE_OK, "open raw");
    const auto rc = sqlite3_exec(raw, "UPDATE samples SET loss=1000", nullptr, nullptr, nullptr);
    sqlite3_close(raw);
    require(rc == SQLITE_OK, "corrupt fixture");
    PersistentStore db(t.db(), true);
    bool denied = false;
    try {
        (void)db.loadRun("first");
    } catch (const std::exception&) {
        denied = true;
    }
    require(denied, "corrupt saved metrics rejected");
}
void local() {
#ifdef __linux__
    const auto ix = if_nametoindex("lo");
    require(ix != 0, "local loopback index");
    auto rows = localNeighbors(ix, "lab-loopback");
    for (const auto& row : rows)
        require(row.scope == "lab-loopback:if" + std::to_string(ix) && validEvidence(row),
                "kernel cache scope");
#endif
}
} // namespace
int main(int argc, char** argv) {
    try {
        if (argc != 2)
            return 2;
        std::string c = argv[1];
        if (c == "neighbors")
            neighbors();
        else if (c == "identity")
            identity();
        else if (c == "profile")
            profileMatch();
        else if (c == "recovery")
            recovery();
        else if (c == "corrupt")
            corrupt();
        else if (c == "local")
            local();
        else
            return 2;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
