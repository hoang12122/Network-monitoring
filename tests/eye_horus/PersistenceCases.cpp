#include "eye_horus/CoreBridge.h"
#include "eye_horus/Replay.h"
#include "eye_horus/Runtime.h"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <sqlite3.h>
#include <sstream>
#include <stdexcept>
using namespace eyehorus;
namespace {
void require(bool x, const char* msg) {
    if (!x)
        throw std::runtime_error(msg);
}
class Temp {
public:
    std::filesystem::path dir =
        std::filesystem::temp_directory_path() /
        ("eye11-db-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    Temp() {
        require(std::filesystem::create_directory(dir), "temp directory");
    }
    ~Temp() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
    std::string db() const {
        return (dir / "store.db").string();
    }
};
void mac() {
    Temp t;
    MacEvidence a{"lab", "10", "02:00:00:00:00:01", "192.0.2.10", "neighbor", 2};
    auto b = a;
    b.mac = "02:00:00:00:00:02";
    auto c = a;
    c.vlan = "20";
    c.mac = "02:00:00:00:00:03";
    {
        PersistentStore db(t.db());
        db.saveEvidence({a, b, c}, 100);
        db.saveEvidence({a}, 200);
    }
    PersistentStore db(t.db(), true);
    std::ostringstream out;
    db.macReport(out);
    require(out.str().find("neighbor\t4\t100\t200") != std::string::npos, "dedup and times");
    require(out.str().find("REVIEW_MULTIPLE_MAC lab 10 192.0.2.10 candidates=2") !=
                    std::string::npos &&
                out.str().find("REVIEW_MULTIPLE_MAC lab 20") == std::string::npos,
            "VLAN-scoped conflict");
}
void rollback() {
    Temp t;
    PersistentStore db(t.db());
    MacEvidence a{"lab", "10", "02:00:00:00:00:01", "192.0.2.10", "neighbor", 1};
    auto b = a;
    b.mac = "ff:ff:ff:ff:ff:ff";
    bool caught = false;
    try {
        db.saveEvidence({a, b}, 100);
    } catch (const std::exception&) {
        caught = true;
    }
    std::ostringstream out;
    db.macReport(out);
    require(caught && out.str().find(a.mac) == std::string::npos, "whole batch rollback");
}
void snapshot() {
    Temp t;
    DeviceProfile p;
    p.id = "a";
    p.label = "Lab";
    p.address = "192.0.2.1";
    p.intervalSeconds = 1;
    p.snmpV3 = true;
    Runtime r({p}, {});
    auto now = DeviceScheduler::Clock::now();
    auto source = [](const DeviceProfile& d) {
        ProbeBatch b;
        b.history.emplace_back(d.address, std::uint16_t{0}, Protocol::Icmp, ProbeStatus::Responding,
                               10);
        SnmpValues v;
        v.responding = true;
        v.cpu = 20;
        v.inOctets = std::numeric_limits<std::uint64_t>::max();
        b.snmp = v;
        return b;
    };
    r.cycle(now, 1, source);
    r.cycle(now + std::chrono::seconds(1), 2, source);
    {
        PersistentStore db(t.db());
        db.saveRun("test", "offline-replay", 100, r.service());
        bool rejected = false;
        try {
            db.saveRun("test", "offline-replay", 101, r.service());
        } catch (const std::exception&) {
            rejected = true;
        }
        require(rejected, "duplicate run rejected");
    }
    PersistentStore db(t.db(), true);
    std::ostringstream out;
    db.report(out);
    require(out.str().find("devices=1 samples=2") != std::string::npos &&
                out.str().find("sample_utc=2") != std::string::npos &&
                out.str().find("cpu=20.0") != std::string::npos &&
                out.str().find("ram=N/A") != std::string::npos,
            "reopen and preserve NULL");
    sqlite3* raw = nullptr;
    require(sqlite3_open_v2(t.db().c_str(), &raw, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK,
            "open query");
    sqlite3_stmt* st = nullptr;
    const int rc =
        sqlite3_prepare_v2(raw, "SELECT in_octets FROM samples LIMIT 1", -1, &st, nullptr);
    bool exact = rc == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW && sqlite3_column_text(st, 0) &&
                 std::string(reinterpret_cast<const char*>(sqlite3_column_text(st, 0))) ==
                     "18446744073709551615";
    sqlite3_finalize(st);
    sqlite3_close(raw);
    require(exact, "64-bit counter precision");
}
void incidents() {
    Temp t;
    DeviceProfile p;
    p.id = "a";
    p.label = "Lab";
    p.address = "192.0.2.1";
    p.intervalSeconds = 1;
    auto q = p;
    q.id = "b";
    q.address = "192.0.2.2";
    Runtime r({p, q}, {{"a", "b", "1", "2", Evidence::Imported}}, 2, 8);
    const auto now = DeviceScheduler::Clock::now();
    r.cycle(now, 100, [](const DeviceProfile& d) {
        ProbeBatch b;
        b.history.emplace_back(d.address, std::uint16_t{0}, Protocol::Icmp, ProbeStatus::Responding,
                               d.id == "a" ? 200 : 10);
        return b;
    });
    require(r.transition("operator", "a", IncidentState::Acknowledged, 101) &&
                r.transition("operator", "a", IncidentState::Investigating, 102),
            "incident transitions");
    r.cycle(now + std::chrono::seconds(1), 103, [](const DeviceProfile& d) {
        ProbeBatch b;
        b.history.emplace_back(d.address, std::uint16_t{0}, Protocol::Icmp, ProbeStatus::Responding,
                               10);
        return b;
    });
    require(r.transition("operator", "a", IncidentState::Resolved, 104), "recovery");
    require(!r.service().snapshot("viewer"), "full audit snapshot admin only");
    {
        PersistentStore db(t.db());
        db.saveRun("incident", "offline-replay", 200, r.service());
    }
    PersistentStore db(t.db(), true);
    std::ostringstream out;
    db.report(out);
    require(out.str().find("devices=2 samples=4 open_incidents=0 resolved=1 links=1") !=
                std::string::npos,
            "incidents and topology retained after reopen");
}
void legacy() {
    Temp t;
    std::vector<LegacyDevice> d{{1, "A", "192.0.2.1", true, {443}},
                                {2, "B", "192.0.2.2", false, {}},
                                {3, "C", "192.0.2.3", true, {}}};
    std::vector<ProbeResult> p;
    p.emplace_back("192.0.2.1", std::uint16_t{0}, Protocol::Icmp, ProbeStatus::Responding, 10);
    p.emplace_back("192.0.2.1", std::uint16_t{443}, Protocol::Tcp, ProbeStatus::Responding, 10);
    p.emplace_back("192.0.2.2", std::uint16_t{0}, Protocol::Icmp, ProbeStatus::Timeout);
    {
        PersistentStore db(t.db());
        archiveLegacy(db, "legacy", 100, d, p);
    }
    PersistentStore db(t.db(), true);
    std::ostringstream out;
    db.report(out);
    require(out.str().find("kind=legacy-snapshot") != std::string::npos &&
                out.str().find("devices=3 samples=1") != std::string::npos &&
                out.str().find("legacy-1 sample_utc=100") != std::string::npos,
            "legacy bridge archives enabled observed device only");
}
void foreign() {
    Temp t;
    sqlite3* db = nullptr;
    require(sqlite3_open(t.db().c_str(), &db) == SQLITE_OK, "foreign DB");
    const auto rc = sqlite3_exec(db, "CREATE TABLE other(x)", nullptr, nullptr, nullptr);
    sqlite3_close(db);
    require(rc == SQLITE_OK, "foreign schema");
    bool caught = false;
    try {
        PersistentStore s(t.db());
    } catch (const std::exception&) {
        caught = true;
    }
    require(caught, "unrelated DB rejected");
}
void imported() {
    Temp t;
    auto path = t.dir / "e.tsv";
    {
        std::ofstream f(path);
        f << "scope\tvlan\tmac\taddress\tsource\nlab\t10\t02:AA:00:00:00:01\t2001:0db8::"
             "1\tneighbor\n";
    }
    auto rows = importEvidence(path.string());
    require(rows.size() == 1 && rows[0].address == "2001:db8::1" &&
                rows[0].mac == "02:aa:00:00:00:01",
            "explicit import normalization");
    {
        std::ofstream f(path, std::ios::app);
        f << "lab\t10\t02:00:00:00:00:01\t-\tlldp\n";
    }
    bool caught = false;
    try {
        (void)importEvidence(path.string());
    } catch (const std::exception&) {
        caught = true;
    }
    require(caught, "cannot impersonate parsed protocol evidence");
}
} // namespace
int main(int argc, char** argv) {
    try {
        if (argc != 2)
            return 2;
        std::string c = argv[1];
        if (c == "mac")
            mac();
        else if (c == "rollback")
            rollback();
        else if (c == "snapshot")
            snapshot();
        else if (c == "incidents")
            incidents();
        else if (c == "legacy")
            legacy();
        else if (c == "foreign")
            foreign();
        else if (c == "import")
            imported();
        else
            return 2;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
