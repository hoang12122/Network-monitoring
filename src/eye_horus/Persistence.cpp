#include "eye_horus/Persistence.h"
#include <charconv>
#include <chrono>
#include <cmath>
#include <limits>
#include <ostream>
#include <sqlite3.h>
#include <stdexcept>
namespace eyehorus {
namespace {
constexpr int appId = 0x45594831;
void check(sqlite3* db, int rc) {
    if (rc != SQLITE_OK)
        throw std::runtime_error(std::string("SQLite: ") + sqlite3_errmsg(db));
}
void exec(sqlite3* db, const char* sql) {
    check(db, sqlite3_exec(db, sql, nullptr, nullptr, nullptr));
}
class Stmt {
    sqlite3* db_;
    sqlite3_stmt* s_ = nullptr;

public:
    Stmt(sqlite3* db, const char* sql) : db_(db) {
        check(db_, sqlite3_prepare_v2(db_, sql, -1, &s_, nullptr));
    }
    ~Stmt() {
        sqlite3_finalize(s_);
    }
    Stmt(const Stmt&) = delete;
    void text(int i, const std::string& s) {
        check(db_,
              sqlite3_bind_text(s_, i, s.c_str(), static_cast<int>(s.size()), SQLITE_TRANSIENT));
    }
    void number(int i, std::uint64_t n) {
        if (n > static_cast<std::uint64_t>(std::numeric_limits<sqlite3_int64>::max()))
            throw std::invalid_argument("integer exceeds SQLite range");
        check(db_, sqlite3_bind_int64(s_, i, static_cast<sqlite3_int64>(n)));
    }
    void signedInt(int i, const std::optional<int>& n) {
        if (n)
            check(db_, sqlite3_bind_int(s_, i, *n));
        else
            check(db_, sqlite3_bind_null(s_, i));
    }
    void real(int i, double n) {
        if (!std::isfinite(n))
            throw std::invalid_argument("non-finite metric");
        check(db_, sqlite3_bind_double(s_, i, n));
    }
    void opt(int i, const std::optional<double>& n) {
        if (n)
            real(i, *n);
        else
            check(db_, sqlite3_bind_null(s_, i));
    }
    void optInt(int i, const std::optional<std::uint64_t>& n) {
        if (n)
            text(i, std::to_string(*n));
        else
            check(db_, sqlite3_bind_null(s_, i));
    }
    void optBool(int i, const std::optional<bool>& n) {
        if (n)
            number(i, *n);
        else
            check(db_, sqlite3_bind_null(s_, i));
    }
    bool row() {
        const auto rc = sqlite3_step(s_);
        if (rc == SQLITE_ROW)
            return true;
        if (rc == SQLITE_DONE)
            return false;
        check(db_, rc);
        return false;
    }
    void insert() {
        if (row())
            throw std::runtime_error("unexpected SQLite row");
        check(db_, sqlite3_reset(s_));
        check(db_, sqlite3_clear_bindings(s_));
    }
    std::int64_t integer(int i) const {
        return sqlite3_column_int64(s_, i);
    }
    bool null(int i) const {
        return sqlite3_column_type(s_, i) == SQLITE_NULL;
    }
    std::uint64_t natural(int i) const {
        if (sqlite3_column_type(s_, i) != SQLITE_INTEGER || integer(i) < 0)
            throw std::runtime_error("invalid saved integer");
        return static_cast<std::uint64_t>(integer(i));
    }
    unsigned small(int i, unsigned max) const {
        const auto n = natural(i);
        if (n > max)
            throw std::runtime_error("saved integer out of range");
        return static_cast<unsigned>(n);
    }
    double decimal(int i) const {
        const int t = sqlite3_column_type(s_, i);
        if (t != SQLITE_FLOAT && t != SQLITE_INTEGER)
            throw std::runtime_error("invalid saved metric");
        const double d = sqlite3_column_double(s_, i);
        if (!std::isfinite(d))
            throw std::runtime_error("nonfinite saved metric");
        return d;
    }
    std::optional<double> maybeDecimal(int i) const {
        return null(i) ? std::optional<double>{} : decimal(i);
    }
    std::optional<int> maybeSigned(int i, int min, int max) const {
        if (null(i))
            return {};
        if (sqlite3_column_type(s_, i) != SQLITE_INTEGER || integer(i) < min || integer(i) > max)
            throw std::runtime_error("invalid signed metric");
        return static_cast<int>(integer(i));
    }
    std::optional<bool> maybeBool(int i) const {
        return null(i) ? std::optional<bool>{} : std::optional<bool>{small(i, 1) != 0};
    }
    std::optional<std::uint64_t> counter(int i) const {
        if (null(i))
            return {};
        if (sqlite3_column_type(s_, i) != SQLITE_TEXT)
            throw std::runtime_error("invalid saved counter");
        auto s = string(i);
        std::uint64_t n = 0;
        auto r = std::from_chars(s.data(), s.data() + s.size(), n);
        if (r.ec != std::errc{} || r.ptr != s.data() + s.size())
            throw std::runtime_error("invalid saved counter");
        return n;
    }
    std::string string(int i) const {
        const auto* p = sqlite3_column_text(s_, i);
        return p ? std::string(reinterpret_cast<const char*>(p),
                               static_cast<std::size_t>(sqlite3_column_bytes(s_, i)))
                 : "N/A";
    }
};
std::int64_t scalar(sqlite3* db, const char* sql) {
    Stmt s(db, sql);
    if (!s.row())
        throw std::runtime_error("missing SQLite scalar");
    return s.integer(0);
}
class Tx {
    sqlite3* db_;
    bool committed_ = false;

public:
    explicit Tx(sqlite3* db) : db_(db) {
        exec(db_, "BEGIN IMMEDIATE");
    }
    ~Tx() {
        if (!committed_)
            sqlite3_exec(db_, "ROLLBACK", nullptr, nullptr, nullptr);
    }
    void commit() {
        exec(db_, "COMMIT");
        committed_ = true;
    }
};
constexpr const char* wifiSchema =
    "CREATE TABLE wifi_baseline(run TEXT REFERENCES runs(id),interface TEXT,bssid TEXT,connected "
    "INTEGER NOT NULL,rssi INTEGER,noise INTEGER,utc INTEGER NOT NULL,PRIMARY KEY(run,interface));";
constexpr const char* schema = R"SQL(
CREATE TABLE runs(id TEXT PRIMARY KEY,kind TEXT NOT NULL,imported_at INTEGER NOT NULL);
CREATE TABLE profiles(run TEXT REFERENCES runs(id),id TEXT,address TEXT,label TEXT,enabled INTEGER,snmp INTEGER,interval_seconds INTEGER,cpu_index INTEGER,memory_index INTEGER,interface_index INTEGER,loss_threshold REAL,rtt_threshold REAL,util_threshold REAL,cpu_threshold REAL,PRIMARY KEY(run,id));
CREATE TABLE samples(run TEXT,device TEXT,utc INTEGER,maintenance INTEGER,monitor_error INTEGER,loss REAL,rtt REAL,util REAL,cpu REAL,service INTEGER,ram REAL,uptime TEXT,in_octets TEXT,out_octets TEXT,PRIMARY KEY(run,device,utc),FOREIGN KEY(run,device) REFERENCES profiles(run,id));
CREATE TABLE incidents(run TEXT,device TEXT,code TEXT,state INTEGER,opened INTEGER,updated INTEGER,resolved INTEGER,PRIMARY KEY(run,device,code,opened),FOREIGN KEY(run,device) REFERENCES profiles(run,id));
CREATE TABLE links(run TEXT REFERENCES runs(id),a TEXT,b TEXT,port_a TEXT,port_b TEXT,evidence INTEGER,PRIMARY KEY(run,a,b,port_a,port_b));
CREATE TABLE audit(run TEXT REFERENCES runs(id),ordinal INTEGER,entry TEXT,PRIMARY KEY(run,ordinal));
CREATE TABLE mac(scope TEXT,vlan TEXT,mac TEXT,address TEXT,source TEXT,first_import INTEGER,last_import INTEGER,observations INTEGER,PRIMARY KEY(scope,vlan,mac,address,source));
CREATE INDEX mac_address ON mac(scope,vlan,address);
)SQL";
} // namespace
std::uint64_t importTime() {
    auto t = std::chrono::duration_cast<std::chrono::seconds>(
                 std::chrono::system_clock::now().time_since_epoch())
                 .count();
    if (t <= 0)
        throw std::runtime_error("invalid system clock");
    return static_cast<std::uint64_t>(t);
}
PersistentStore::PersistentStore(const std::string& path, bool ro) : readOnly_(ro) {
    if (path.empty() || path == ":memory:")
        throw std::invalid_argument("persistent database path required");
    try {
        const auto flags = ro ? SQLITE_OPEN_READONLY : SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE;
        check(db_, sqlite3_open_v2(path.c_str(), &db_, flags, nullptr));
        check(db_, sqlite3_busy_timeout(db_, 3000));
        exec(db_, "PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF");
        if (!ro) {
            Tx tx(db_);
            const auto id = scalar(db_, "PRAGMA application_id");
            const auto v = scalar(db_, "PRAGMA user_version");
            if (id == 0 && v == 0 &&
                scalar(db_, "SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'") ==
                    0) {
                exec(db_, schema);
                exec(db_,
                     ("PRAGMA application_id=" + std::to_string(appId) + "; PRAGMA user_version=1")
                         .c_str());
            } else if (id != appId || (v != 1 && v != 2))
                throw std::runtime_error("unsupported Eye Horus database");
            if (scalar(db_, "PRAGMA user_version") == 1) {
                exec(db_, wifiSchema);
                exec(db_, "PRAGMA user_version=2");
            }
            tx.commit();
            exec(db_, "PRAGMA synchronous=FULL");
            exec(db_, "PRAGMA max_page_count=65536");
        } else {
            const auto v = scalar(db_, "PRAGMA user_version");
            if (scalar(db_, "PRAGMA application_id") != appId || (v != 1 && v != 2))
                throw std::runtime_error("unsupported Eye Horus database");
        }
    } catch (...) {
        if (db_)
            sqlite3_close(db_);
        db_ = nullptr;
        throw;
    }
}
PersistentStore::~PersistentStore() {
    if (db_)
        sqlite3_close(db_);
}
void PersistentStore::saveEvidence(const std::vector<MacEvidence>& rows, std::uint64_t utc) {
    if (readOnly_ || !utc || rows.size() > 40000)
        throw std::invalid_argument("MAC import limits");
    Tx tx(db_);
    Stmt s(db_,
           "INSERT INTO mac VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(scope,vlan,mac,address,source) DO "
           "UPDATE SET "
           "first_import=min(first_import,excluded.first_import),last_import=max(last_import,"
           "excluded.last_import),observations=min(1000000000,observations+excluded.observations)");
    for (const auto& e : rows) {
        if (!validEvidence(e))
            throw std::invalid_argument("invalid MAC record");
        s.text(1, e.scope);
        s.text(2, e.vlan);
        s.text(3, e.mac);
        s.text(4, e.address);
        s.text(5, e.source);
        s.number(6, utc);
        s.number(7, utc);
        s.number(8, e.observations);
        s.insert();
    }
    if (scalar(db_, "SELECT count(*) FROM mac") > 100000)
        throw std::runtime_error("MAC database row limit; archive to another database");
    tx.commit();
}
void PersistentStore::saveRun(const std::string& run, const std::string& kind, std::uint64_t utc,
                              const CentralService& service) {
    const auto snap = service.snapshot("admin");
    if (!snap)
        throw std::runtime_error("trusted snapshot access denied");
    saveSnapshot(run, kind, utc, *snap, false);
}
void PersistentStore::saveCheckpoint(const std::string& run, std::uint64_t utc,
                                     const ServiceSnapshot& snapshot, bool rolling) {
    saveSnapshot(run, "runtime-checkpoint", utc, snapshot, rolling);
}
void PersistentStore::saveSnapshot(const std::string& run, const std::string& kind,
                                   std::uint64_t utc, const ServiceSnapshot& snapshot,
                                   bool rolling) {
    if (readOnly_ || !validScope(run) || !utc ||
        (kind != "offline-replay" && kind != "legacy-snapshot" && kind != "runtime-checkpoint"))
        throw std::invalid_argument("run arguments");
    CentralService validator({{"admin", Role::Administrator}});
    if (!validator.restore("admin", snapshot))
        throw std::invalid_argument("invalid service snapshot");
    if (snapshot.wifiBaseline.size() > 256)
        throw std::invalid_argument("Wi-Fi baseline limit");
    for (const auto& e : snapshot.wifiBaseline)
        if (e.first != e.second.interfaceId || !validWifiObservation(e.second))
            throw std::invalid_argument("invalid Wi-Fi baseline");
    const auto* snap = &snapshot;
    Tx tx(db_);
    if (rolling) {
        Stmt existing(db_, "SELECT kind FROM runs WHERE id=?");
        existing.text(1, run);
        if (existing.row()) {
            if (existing.string(0) != "runtime-checkpoint" || kind != "runtime-checkpoint")
                throw std::runtime_error("rolling checkpoint cannot replace archive");
            const auto latest = latestCheckpoint();
            if (!latest || *latest != run)
                throw std::runtime_error("rolling checkpoint must be latest");
            for (const auto* sql :
                 {"DELETE FROM wifi_baseline WHERE run=?", "DELETE FROM samples WHERE run=?",
                  "DELETE FROM incidents WHERE run=?", "DELETE FROM links WHERE run=?",
                  "DELETE FROM audit WHERE run=?", "DELETE FROM profiles WHERE run=?",
                  "DELETE FROM runs WHERE id=?"}) {
                Stmt del(db_, sql);
                del.text(1, run);
                del.insert();
            }
        }
    }
    if (scalar(db_, "SELECT count(*) FROM runs") >= 32)
        throw std::runtime_error("run limit; archive database before creating more runs");
    Stmt r(db_, "INSERT INTO runs VALUES(?,?,?)");
    r.text(1, run);
    r.text(2, kind);
    r.number(3, utc);
    r.insert();
    Stmt p(db_, "INSERT INTO profiles VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
    for (const auto& v : snap->profiles) {
        p.text(1, run);
        p.text(2, v.id);
        p.text(3, v.address);
        p.text(4, v.label);
        p.number(5, v.enabled);
        p.number(6, v.snmpV3);
        p.number(7, v.intervalSeconds);
        p.number(8, v.cpuIndex);
        p.number(9, v.memoryIndex);
        p.number(10, v.interfaceIndex);
        p.real(11, v.rules.lossPercent);
        p.real(12, v.rules.latencyMs);
        p.real(13, v.rules.utilizationPercent);
        p.real(14, v.rules.cpuPercent);
        p.insert();
    }
    Stmt h(db_, "INSERT INTO samples VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
    for (const auto& item : snap->history)
        for (const auto& v : item.second) {
            h.text(1, run);
            h.text(2, item.first);
            h.number(3, v.timestamp);
            h.number(4, v.path.maintenance);
            h.number(5, v.path.monitoringError);
            h.opt(6, v.path.lossPercent);
            h.opt(7, v.path.latencyMs);
            h.opt(8, v.path.utilizationPercent);
            h.opt(9, v.path.cpuPercent);
            h.optBool(10, v.path.serviceAvailable);
            h.opt(11, v.memoryPercent);
            h.optInt(12, v.uptimeTicks);
            h.optInt(13, v.inOctets);
            h.optInt(14, v.outOctets);
            h.insert();
        }
    Stmt i(db_, "INSERT INTO incidents VALUES(?,?,?,?,?,?,?)");
    for (const auto& v : snap->incidents) {
        i.text(1, run);
        i.text(2, v.device);
        i.text(3, v.code);
        i.number(4, static_cast<unsigned>(v.incident.state()));
        i.number(5, v.opened);
        i.number(6, v.updated);
        i.number(7, v.resolved);
        i.insert();
    }
    Stmt l(db_, "INSERT INTO links VALUES(?,?,?,?,?,?)");
    for (const auto& v : snap->links) {
        l.text(1, run);
        l.text(2, v.a);
        l.text(3, v.b);
        l.text(4, v.portA);
        l.text(5, v.portB);
        l.number(6, static_cast<unsigned>(v.evidence));
        l.insert();
    }
    Stmt a(db_, "INSERT INTO audit VALUES(?,?,?)");
    std::uint64_t ordinal = 0;
    for (const auto& v : snap->audit) {
        a.text(1, run);
        a.number(2, ++ordinal);
        a.text(3, v);
        a.insert();
    }
    Stmt w(db_, "INSERT INTO wifi_baseline VALUES(?,?,?,?,?,?,?)");
    for (const auto& e : snap->wifiBaseline) {
        const auto& v = e.second;
        w.text(1, run);
        w.text(2, v.interfaceId);
        w.text(3, v.bssid);
        w.number(4, v.connected);
        w.signedInt(5, v.rssi);
        w.signedInt(6, v.noise);
        w.number(7, v.timestamp);
        w.insert();
    }
    tx.commit();
}
std::optional<std::string> PersistentStore::latestCheckpoint() const {
    Stmt s(db_, "SELECT id FROM runs WHERE kind='runtime-checkpoint' ORDER BY rowid DESC LIMIT 1");
    if (!s.row())
        return {};
    return s.string(0);
}
ServiceSnapshot PersistentStore::loadRun(const std::string& run) const {
    if (!validScope(run))
        throw std::invalid_argument("invalid run ID");
    exec(db_, "BEGIN");
    try {
        Stmt r(db_, "SELECT id FROM runs WHERE id=?");
        r.text(1, run);
        if (!r.row())
            throw std::runtime_error("saved run not found");
        ServiceSnapshot result;
        Stmt p(db_, "SELECT "
                    "id,address,label,enabled,snmp,interval_seconds,cpu_index,memory_index,"
                    "interface_index,loss_threshold,rtt_threshold,util_threshold,cpu_threshold "
                    "FROM profiles WHERE run=? ORDER BY id");
        p.text(1, run);
        while (p.row()) {
            if (result.profiles.size() >= 256)
                throw std::runtime_error("saved profile limit");
            DeviceProfile v;
            v.id = p.string(0);
            v.address = p.string(1);
            v.label = p.string(2);
            v.enabled = p.small(3, 1) != 0;
            v.snmpV3 = p.small(4, 1) != 0;
            v.intervalSeconds = p.small(5, 3600);
            v.cpuIndex = p.small(6, 2147483647);
            v.memoryIndex = p.small(7, 2147483647);
            v.interfaceIndex = p.small(8, 2147483647);
            v.rules = {p.decimal(9), p.decimal(10), p.decimal(11), p.decimal(12)};
            result.profiles.push_back(std::move(v));
        }
        Stmt h(db_, "SELECT "
                    "device,utc,maintenance,monitor_error,loss,rtt,util,cpu,service,ram,uptime,in_"
                    "octets,out_octets FROM samples WHERE run=? ORDER BY device,utc");
        h.text(1, run);
        while (h.row()) {
            HealthSample v;
            v.timestamp = h.natural(1);
            v.path.maintenance = h.small(2, 1) != 0;
            v.path.monitoringError = h.small(3, 1) != 0;
            v.path.lossPercent = h.maybeDecimal(4);
            v.path.latencyMs = h.maybeDecimal(5);
            v.path.utilizationPercent = h.maybeDecimal(6);
            v.path.cpuPercent = h.maybeDecimal(7);
            v.path.serviceAvailable = h.maybeBool(8);
            v.memoryPercent = h.maybeDecimal(9);
            v.uptimeTicks = h.counter(10);
            v.inOctets = h.counter(11);
            v.outOctets = h.counter(12);
            auto& q = result.history[h.string(0)];
            if (result.history.size() > 256 || q.size() >= 256)
                throw std::runtime_error("saved sample limit");
            q.push_back(v);
        }
        Stmt i(db_, "SELECT device,code,state,opened,updated,resolved FROM incidents WHERE run=? "
                    "ORDER BY opened,device,code");
        i.text(1, run);
        while (i.row()) {
            if (result.incidents.size() >= 4352)
                throw std::runtime_error("saved incident limit");
            IncidentRecord v;
            v.device = i.string(0);
            v.code = i.string(1);
            auto state = i.small(2, 3);
            v.opened = i.natural(3);
            v.updated = i.natural(4);
            v.resolved = i.natural(5);
            if (state >= 1 && !v.incident.acknowledge())
                throw std::runtime_error("invalid state");
            if (state >= 2 && !v.incident.investigate())
                throw std::runtime_error("invalid state");
            if (state == 3 && !v.incident.resolve(true))
                throw std::runtime_error("invalid state");
            result.incidents.push_back(std::move(v));
        }
        Stmt l(
            db_,
            "SELECT a,b,port_a,port_b,evidence FROM links WHERE run=? ORDER BY a,b,port_a,port_b");
        l.text(1, run);
        while (l.row()) {
            if (result.links.size() >= 1024)
                throw std::runtime_error("saved link limit");
            result.links.push_back({l.string(0), l.string(1), l.string(2), l.string(3),
                                    static_cast<Evidence>(l.small(4, 1))});
        }
        Stmt a(db_, "SELECT entry FROM audit WHERE run=? ORDER BY ordinal");
        a.text(1, run);
        while (a.row()) {
            if (result.audit.size() >= 4096)
                throw std::runtime_error("saved audit limit");
            result.audit.push_back(a.string(0));
        }
        if (scalar(db_, "PRAGMA user_version") == 2) {
            Stmt w(db_, "SELECT interface,bssid,connected,rssi,noise,utc FROM wifi_baseline WHERE "
                        "run=? ORDER BY interface");
            w.text(1, run);
            while (w.row()) {
                WifiObservation v{w.string(0),
                                  w.string(1),
                                  w.small(2, 1) != 0,
                                  w.maybeSigned(3, -120, 0),
                                  w.maybeSigned(4, -140, 0),
                                  w.natural(5)};
                if (result.wifiBaseline.size() >= 256 || !validWifiObservation(v) ||
                    !result.wifiBaseline.emplace(v.interfaceId, v).second)
                    throw std::runtime_error("invalid saved Wi-Fi baseline");
            }
        }
        CentralService validate({{"admin", Role::Administrator}});
        if (!validate.restore("admin", result))
            throw std::runtime_error("saved state validation failed");
        exec(db_, "COMMIT");
        return result;
    } catch (...) {
        sqlite3_exec(db_, "ROLLBACK", nullptr, nullptr, nullptr);
        throw;
    }
}
void PersistentStore::profileIdentity(std::ostream& out, const std::string& run,
                                      const std::string& device, const std::string& scope,
                                      const std::string& vlan) const {
    if (!validScope(run) || !validScope(device) || !validScope(scope) || vlan.empty() ||
        vlan.size() > 19)
        throw std::invalid_argument("explicit profile, scope and VLAN required");
    Stmt p(db_, "SELECT address FROM profiles WHERE run=? AND id=?");
    p.text(1, run);
    p.text(2, device);
    if (!p.row())
        throw std::runtime_error("profile not found");
    const auto address = p.string(0);
    Stmt s(db_, "SELECT mac,count(DISTINCT source),max(last_import) FROM mac WHERE scope=? AND "
                "vlan=? AND address=? GROUP BY mac ORDER BY mac");
    s.text(1, scope);
    s.text(2, vlan);
    s.text(3, address);
    out << "profile=" << device << " address=" << address << " scope=" << scope << " vlan=" << vlan
        << " (historical evidence, not verified identity)\n";
    std::size_t count = 0;
    while (s.row()) {
        ++count;
        out << "candidate=" << s.string(0) << " binding_sources=" << s.integer(1)
            << " last_import=" << s.integer(2) << '\n';
    }
    out << "status="
        << (count == 0          ? "NO_EVIDENCE"
            : count > 1         ? "REVIEW_MULTIPLE_MAC"
            : vlan == "unknown" ? "REVIEW_UNKNOWN_VLAN"
                                : "CANDIDATE_ONLY")
        << '\n';
}
void PersistentStore::identityReport(std::ostream& out, const std::string& scope,
                                     const std::string& vlan) const {
    if (!validScope(scope) || vlan.empty() || vlan.size() > 19)
        throw std::invalid_argument("explicit scope and VLAN required");
    out << "Scoped identity candidates; import timestamps, not verified device identities or "
           "current reachability.\n";
    Stmt s(db_,
           "SELECT mac,count(DISTINCT source),count(DISTINCT CASE WHEN address<>'' THEN address "
           "END),max(last_import) FROM mac WHERE scope=? AND vlan=? GROUP BY mac ORDER BY mac");
    s.text(1, scope);
    s.text(2, vlan);
    while (s.row())
        out << "candidate=" << s.string(0) << " sources=" << s.integer(1)
            << " addresses=" << s.integer(2) << " last_import=" << s.integer(3) << '\n';
    Stmt a(db_, "SELECT address,mac,source,last_import FROM mac WHERE scope=? AND vlan=? AND "
                "address<>'' ORDER BY address,mac,source");
    a.text(1, scope);
    a.text(2, vlan);
    while (a.row())
        out << "binding " << a.string(0) << ' ' << a.string(1) << " via=" << a.string(2)
            << " last_import=" << a.integer(3) << '\n';
    Stmt c(db_, "SELECT address,count(DISTINCT mac) FROM mac WHERE scope=? AND vlan=? AND "
                "address<>'' GROUP BY address HAVING count(DISTINCT mac)>1 ORDER BY address");
    c.text(1, scope);
    c.text(2, vlan);
    while (c.row())
        out << "REVIEW_MULTIPLE_MAC " << c.string(0) << " candidates=" << c.integer(1) << '\n';
    if (vlan == "unknown")
        out << "VLAN unknown: do not merge with any known VLAN or infer physical links.\n";
}
void PersistentStore::report(std::ostream& out) const {
    out << "Eye Horus saved run snapshots (offline; not current monitoring state)\n";
    Stmt r(db_,
           "SELECT id,kind,imported_at,(SELECT count(*) FROM profiles WHERE run=runs.id),(SELECT "
           "count(*) FROM samples WHERE run=runs.id),(SELECT count(*) FROM incidents WHERE "
           "run=runs.id AND state<>3),(SELECT count(*) FROM incidents WHERE run=runs.id AND "
           "state=3),(SELECT count(*) FROM links WHERE run=runs.id),(SELECT count(*) FROM audit "
           "WHERE run=runs.id) FROM runs ORDER BY imported_at,id");
    while (r.row()) {
        out << "run=" << r.string(0) << " kind=" << r.string(1) << " imported_at=" << r.integer(2)
            << " devices=" << r.integer(3) << " samples=" << r.integer(4)
            << " open_incidents=" << r.integer(5) << " resolved=" << r.integer(6)
            << " links=" << r.integer(7) << " audit=" << r.integer(8) << '\n';
    }
    Stmt h(db_, "SELECT run,device,utc,loss,rtt,cpu,ram FROM samples AS s WHERE utc=(SELECT "
                "max(utc) FROM samples WHERE run=s.run AND device=s.device) ORDER BY run,device");
    while (h.row())
        out << "  " << h.string(0) << ' ' << h.string(1) << " sample_utc=" << h.integer(2)
            << " loss=" << h.string(3) << " rtt_ms=" << h.string(4) << " cpu=" << h.string(5)
            << " ram=" << h.string(6) << '\n';
}
void PersistentStore::topologyCandidates(std::ostream& out, const std::string& scope,
                                         const std::string& vlan) const {
    if (!validScope(scope) || vlan.empty() || vlan.size() > 19)
        throw std::invalid_argument("explicit topology scope and VLAN required");
    Stmt s(db_, "SELECT mac,source,last_import FROM mac WHERE scope=? AND vlan=? AND source IN "
                "('lldp','cdp','bridge-fdb') ORDER BY mac,source");
    s.text(1, scope);
    s.text(2, vlan);
    out << "Topology candidates only; physical port-to-port links not verified\n";
    while (s.row())
        out << "neighbor=" << s.string(0) << " source=" << s.string(1)
            << " last_import=" << s.integer(2) << '\n';
}
void PersistentStore::macReport(std::ostream& out) const {
    out << "MAC evidence: unauthenticated observations; no globally verified IP/MAC identity. "
           "Times are IMPORT times.\n";
    Stmt rows(db_, "SELECT scope,vlan,mac,address,source,observations,first_import,last_import "
                   "FROM mac ORDER BY scope,vlan,mac,address,source");
    while (rows.row()) {
        out << rows.string(0) << '\t' << rows.string(1) << '\t' << rows.string(2) << '\t'
            << rows.string(3) << '\t' << rows.string(4) << '\t' << rows.integer(5) << '\t'
            << rows.integer(6) << '\t' << rows.integer(7) << '\n';
    }
    Stmt multi(db_, "SELECT scope,vlan,mac,count(DISTINCT source) FROM mac GROUP BY scope,vlan,mac "
                    "HAVING count(DISTINCT source)>1 ORDER BY scope,vlan,mac");
    while (multi.row())
        out << "MULTI_SOURCE " << multi.string(0) << ' ' << multi.string(1) << ' '
            << multi.string(2) << " sources=" << multi.integer(3) << " (not proof of identity)\n";
    Stmt conflicts(db_, "SELECT scope,vlan,address,count(DISTINCT mac) FROM mac WHERE address<>'' "
                        "AND vlan<>'unknown' GROUP BY scope,vlan,address HAVING count(DISTINCT "
                        "mac)>1 ORDER BY scope,vlan,address");
    while (conflicts.row())
        out << "REVIEW_MULTIPLE_MAC " << conflicts.string(0) << ' ' << conflicts.string(1) << ' '
            << conflicts.string(2) << " candidates=" << conflicts.integer(3)
            << " (may be historical or legitimate change)\n";
}
} // namespace eyehorus
