#include "eye_horus/CoreBridge.h"
#include "eye_horus/LiveLayer2.h"
#include "eye_horus/Replay.h"
#include "eye_horus/Runtime.h"
#include <filesystem>
#include <iostream>
#include <sqlite3.h>
#include <sstream>
#include <stdexcept>
using namespace eyehorus;
namespace {
void require(bool yes, const char* message) {
    if (!yes)
        throw std::runtime_error(message);
}
class Temp {
public:
    std::filesystem::path path =
        std::filesystem::temp_directory_path() /
        ("eye13-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    Temp() {
        require(std::filesystem::create_directory(path), "temp directory");
    }
    ~Temp() {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
    std::string db() const {
        return (path / "test.db").string();
    }
};
DeviceProfile profile() {
    DeviceProfile p;
    p.id = "lab";
    p.label = "Lab";
    p.address = "192.0.2.10";
    p.intervalSeconds = 1;
    return p;
}
WifiSample wifi(const std::string& bssid, bool connected = true) {
    WifiSample w;
    w.setInterfaceName("lab-wifi");
    w.setConnected(connected);
    w.setBssid(bssid);
    w.setRssiDbm(-60);
    w.setNoiseDbm(-90);
    return w;
}
void wifiRestore() {
    Temp t;
    {
        Runtime r({profile()}, {});
        require(r.wifi({wifi("02:00:00:00:00:01")}, 100).empty(), "first baseline");
        PersistentStore db(t.db());
        db.saveCheckpoint("live", 100, r.checkpoint(), true);
    }
    {
        PersistentStore db(t.db());
        Runtime r(db.loadRun("live"), 2, 8);
        require(r.checkpoint().wifiBaseline.at("lab-wifi").rssi == std::optional<int>{-60},
                "RSSI restored");
        require(r.wifi({wifi("02:00:00:00:00:02")}, 99).empty(), "old baseline ignored");
        auto events = r.wifi({wifi("02:00:00:00:00:02")}, 101);
        require(events.size() == 1 && events[0].kind == "BSSID_CHANGED" &&
                    events[0].snr == std::optional<int>{30},
                "restart change");
        db.saveCheckpoint("live", 101, r.checkpoint(), true);
    }
    PersistentStore db(t.db(), true);
    Runtime r(db.loadRun("live"), 2, 8);
    auto events = r.wifi({wifi("", false)}, 102);
    require(events.size() == 1 && events[0].kind == "DISCONNECTED", "restart disconnect");
}
void rolling() {
    Temp t;
    PersistentStore db(t.db());
    Runtime r({profile()}, {});
    for (unsigned i = 1; i <= 40; ++i) {
        r.cycle(DeviceScheduler::Clock::now() + std::chrono::seconds(i), i,
                [](const DeviceProfile& p) {
                    ProbeBatch b;
                    b.history.emplace_back(p.address, std::uint16_t{0}, Protocol::Icmp,
                                           ProbeStatus::Responding, 10);
                    return b;
                });
        db.saveCheckpoint("live", i, r.checkpoint(), true);
    }
    auto saved = db.loadRun("live");
    require(saved.history.at("lab").size() == 40, "rolling >32 cycles");
    require(db.latestCheckpoint() == std::optional<std::string>{"live"}, "rolling id");
    // SQLite range failure occurs after DELETE, exercising rollback of replacement.
    auto corrupt = saved;
    corrupt.wifiBaseline.emplace("lab-wifi",
                                 WifiObservation{"lab-wifi", "", false, {}, {}, UINT64_MAX});
    bool caught = false;
    try {
        db.saveCheckpoint("live", 41, corrupt, true);
    } catch (const std::exception&) {
        caught = true;
    }
    require(caught && db.loadRun("live").history.at("lab").size() == 40, "transaction rollback");
}
void migration() {
    Temp t;
    {
        PersistentStore db(t.db());
        Runtime r({profile()}, {});
        db.saveRun("legacy", "runtime-checkpoint", 100, r.service());
    }
    sqlite3* raw = nullptr;
    require(sqlite3_open(t.db().c_str(), &raw) == SQLITE_OK, "raw open");
    int rc = sqlite3_exec(raw, "DROP TABLE wifi_baseline; PRAGMA user_version=1", nullptr, nullptr,
                          nullptr);
    sqlite3_close(raw);
    require(rc == SQLITE_OK, "v1 fixture");
    {
        PersistentStore db(t.db(), true);
        require(db.loadRun("legacy").wifiBaseline.empty(), "v1 readonly");
    }
    {
        PersistentStore db(t.db());
        Runtime r(db.loadRun("legacy"), 2, 8);
        r.wifi({wifi("fixture")}, 101);
        db.saveCheckpoint("legacy", 101, r.checkpoint(), true);
    }
    PersistentStore db(t.db(), true);
    require(db.loadRun("legacy").wifiBaseline.size() == 1, "v1 upgraded");
}
void layer() {
    unsigned char arp[] = {0xff, 0, 0, 0, 0, 0, 2, 0,   0, 0, 0,  1, 8, 6, 0, 1, 8, 0,   6, 4, 0,
                           2,    2, 0, 0, 0, 0, 1, 192, 0, 2, 10, 0, 0, 0, 0, 0, 0, 192, 0, 2, 11};
    auto rows = discoveryFrameEvidence(arp, sizeof arp, sizeof arp, 1, "lab");
    require(rows.size() == 2, "discovery metadata");
    arp[13] = 0;
    require(discoveryFrameEvidence(arp, sizeof arp, sizeof arp, 1, "lab").empty(),
            "non-discovery discarded");
    require(discoveryFrameEvidence(arp, 8, sizeof arp, 1, "lab").empty(), "truncated discarded");
    if (!liveLayer2Available()) {
        bool caught = false;
        try {
            (void)collectLiveLayer2("fixture", "lab", 1);
        } catch (const std::exception&) {
            caught = true;
        }
        require(caught, "missing SDK fails closed");
    }
}
void core() {
    Temp t;
    PersistentStore db(t.db());
    std::vector<LegacyDevice> devices{{1, "Lab", "192.0.2.10", true, {443}}};
    std::vector<ProbeResult> fresh{{"192.0.2.10", 0, Protocol::Icmp, ProbeStatus::Responding, 180},
                                   {"192.0.2.10", 443, Protocol::Tcp, ProbeStatus::Responding, 10}};
    checkpointLegacyCycle(db, "core", 100, devices, fresh);
    fresh[0].setRttMs(10);
    checkpointLegacyCycle(db, "core", 101, devices, fresh);
    auto s = db.loadRun("core");
    require(s.history.at("legacy-1").size() == 2 &&
                s.history.at("legacy-1").back().timestamp == 101,
            "core cycles accumulated");
    bool caught = false;
    try {
        checkpointLegacyCycle(db, "core", 102, devices, {});
    } catch (const std::exception&) {
        caught = true;
    }
    require(caught && db.loadRun("core").history.at("legacy-1").size() == 2,
            "missing cycle not committed");
    caught = false;
    try {
        checkpointLegacyCycle(db, "core", 101, devices, fresh);
    } catch (const std::exception&) {
        caught = true;
    }
    require(caught, "stale cycle rejected");
}
void delta() {
    std::vector<ProbeResult> old{
        {"192.0.2.10", 0, Protocol::Icmp, ProbeStatus::Responding, 10, "old"}};
    auto current = old;
    current.emplace_back("192.0.2.10", std::uint16_t{0}, Protocol::Icmp, ProbeStatus::Responding,
                         11, "new");
    require(freshCoreResults(old, current).size() == 1, "append delta");
    current[0].setTimestamp("changed");
    bool caught = false;
    try {
        (void)freshCoreResults(old, current);
    } catch (const std::exception&) {
        caught = true;
    }
    require(caught, "wrapped or replaced history denied");
}
void topology() {
    Temp t;
    PersistentStore db(t.db());
    db.saveEvidence({{"lab", "10", "02:00:00:00:00:01", "", "lldp", 1},
                     {"lab", "20", "02:00:00:00:00:02", "", "cdp", 1},
                     {"lab", "10", "02:00:00:00:00:03", "192.0.2.10", "arp", 1}},
                    100);
    std::ostringstream out;
    db.topologyCandidates(out, "lab", "10");
    require(out.str().find("neighbor=02:00:00:00:00:01") != std::string::npos &&
                out.str().find("00:02") == std::string::npos &&
                out.str().find("00:03") == std::string::npos,
            "topology evidence isolation");
}
} // namespace
int main(int argc, char** argv) {
    try {
        if (argc != 2)
            return 2;
        std::string c = argv[1];
        if (c == "wifi")
            wifiRestore();
        else if (c == "rolling")
            rolling();
        else if (c == "migration")
            migration();
        else if (c == "layer2")
            layer();
        else if (c == "core")
            core();
        else if (c == "topology")
            topology();
        else if (c == "delta")
            delta();
        else
            return 2;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
