#include "NetworkOperations.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <utility>

#if defined(NETMON_HAVE_SQLITE)
#include <sqlite3.h>
#endif

namespace netops {
#if defined(NETMON_HAVE_SQLITE)
namespace {
constexpr std::int64_t daySeconds = 86400;
std::int64_t nowSeconds() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}
class Database {
private:
    std::unique_ptr<sqlite3, decltype(&sqlite3_close)> db_{nullptr, sqlite3_close};

public:
    explicit Database(const std::string& dir) {
        if (dir.empty()) {
            throw std::runtime_error("Empty data directory");
        }
        std::filesystem::create_directories(dir);
        // SQLITE_OPEN_NOFOLLOW rejects a symlink anywhere in the path, and macOS
        // keeps its temp directory behind /var -> /private/var. Resolve the
        // directory first so that only the database file itself is refused.
        const auto path = std::filesystem::canonical(dir) / "operations-v1.sqlite3";
        if (std::filesystem::is_symlink(path)) {
            throw std::runtime_error("Refusing database symlink");
        }
        sqlite3* handle = nullptr;
        const int status = sqlite3_open_v2(path.u8string().c_str(), &handle,
                                           SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
                                               SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_NOFOLLOW,
                                           nullptr);
        db_.reset(handle);
        if (status != SQLITE_OK || !db_) {
            throw std::runtime_error("Could not open operations database");
        }
        sqlite3_busy_timeout(db_.get(), 1500);
        sqlite3_limit(db_.get(), SQLITE_LIMIT_LENGTH, 1024 * 1024);
        exec("PRAGMA trusted_schema=OFF; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA "
             "max_page_count=65536;");
        exec("CREATE TABLE IF NOT EXISTS probe(ts INTEGER NOT NULL, ip TEXT NOT NULL, port INTEGER "
             "NOT NULL, status INTEGER NOT NULL, rtt REAL);"
             "CREATE INDEX IF NOT EXISTS probe_key ON probe(ip,port,ts);"
             "CREATE INDEX IF NOT EXISTS probe_time ON probe(ts);"
             "CREATE TABLE IF NOT EXISTS service_state(ip TEXT NOT NULL, port INTEGER NOT NULL, "
             "fails INTEGER NOT NULL, recovers INTEGER NOT NULL, active INTEGER NOT NULL, last_ts "
             "INTEGER NOT NULL, PRIMARY KEY(ip,port));"
             "CREATE TABLE IF NOT EXISTS service_event(ts INTEGER NOT NULL, ip TEXT NOT NULL, port "
             "INTEGER NOT NULL, active INTEGER NOT NULL);"
             "CREATE INDEX IF NOT EXISTS event_time ON service_event(ts);"
             "CREATE TABLE IF NOT EXISTS traffic_window(ts INTEGER NOT NULL, interface TEXT NOT "
             "NULL, duration_ms INTEGER NOT NULL, frames INTEGER NOT NULL, bytes INTEGER NOT NULL, "
             "dropped INTEGER);"
             "CREATE TABLE IF NOT EXISTS interface_window(ts INTEGER NOT NULL, interface TEXT NOT "
             "NULL, duration_ms INTEGER NOT NULL, rx INTEGER NOT NULL, tx INTEGER NOT NULL, "
             "rx_errors INTEGER NOT NULL, tx_errors INTEGER NOT NULL);"
             "CREATE INDEX IF NOT EXISTS interface_window_time ON interface_window(interface,ts);"
             "CREATE INDEX IF NOT EXISTS interface_prune ON interface_window(ts);"
             "CREATE INDEX IF NOT EXISTS traffic_time ON traffic_window(ts);"
             "CREATE INDEX IF NOT EXISTS traffic_interface ON traffic_window(interface,ts);"
             "CREATE TABLE IF NOT EXISTS snmp_health(ts INTEGER NOT NULL, ip TEXT NOT NULL, "
             "cpu_index INTEGER NOT NULL, ram_index INTEGER NOT NULL, status INTEGER NOT NULL, cpu "
             "REAL, ram REAL);"
             "CREATE INDEX IF NOT EXISTS snmp_health_key ON snmp_health(ip,ts);"
             "CREATE INDEX IF NOT EXISTS snmp_health_prune ON snmp_health(ts);"
             "CREATE TABLE IF NOT EXISTS maintenance(id INTEGER PRIMARY KEY CHECK(id=1), ts "
             "INTEGER NOT NULL);");
    }
    sqlite3* get() const {
        return db_.get();
    }
    void exec(const char* sql) {
        if (sqlite3_exec(db_.get(), sql, nullptr, nullptr, nullptr) != SQLITE_OK) {
            throw std::runtime_error(sqlite3_errmsg(db_.get()));
        }
    }
};
class Statement {
private:
    sqlite3* db_;
    std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> stmt_{nullptr, sqlite3_finalize};
    void check(int status) const {
        if (status != SQLITE_OK) {
            throw std::runtime_error(sqlite3_errmsg(db_));
        }
    }

public:
    Statement(Database& db, const char* sql) : db_(db.get()) {
        sqlite3_stmt* value = nullptr;
        const int status = sqlite3_prepare_v2(db_, sql, -1, &value, nullptr);
        stmt_.reset(value);
        check(status);
    }
    void text(int i, const std::string& value) {
        check(sqlite3_bind_text(stmt_.get(), i, value.c_str(), -1, SQLITE_TRANSIENT));
    }
    void integer(int i, std::int64_t value) {
        check(sqlite3_bind_int64(stmt_.get(), i, value));
    }
    void real(int i, double value) {
        check(sqlite3_bind_double(stmt_.get(), i, value));
    }
    void null(int i) {
        check(sqlite3_bind_null(stmt_.get(), i));
    }
    bool row() {
        const int status = sqlite3_step(stmt_.get());
        if (status == SQLITE_ROW) {
            return true;
        }
        if (status != SQLITE_DONE) {
            throw std::runtime_error(sqlite3_errmsg(db_));
        }
        return false;
    }
    std::int64_t value(int i) const {
        return sqlite3_column_int64(stmt_.get(), i);
    }
    std::optional<double> nullableReal(int i) const {
        if (sqlite3_column_type(stmt_.get(), i) == SQLITE_NULL)
            return std::nullopt;
        return sqlite3_column_double(stmt_.get(), i);
    }
};
int statusCode(ProbeStatus s) {
    if (s == ProbeStatus::Responding) {
        return 1;
    }
    if (s == ProbeStatus::Timeout || s == ProbeStatus::NoReply || s == ProbeStatus::Refused) {
        return 0;
    }
    return 2;
}
void storeProbe(Database& db, const ProbeResult& p, std::int64_t ts) {
    Statement s(db, "INSERT INTO probe(ts,ip,port,status,rtt) VALUES(?,?,?,?,?)");
    s.integer(1, ts);
    s.text(2, p.getIpAddress());
    s.integer(3, p.getPort());
    s.integer(4, statusCode(p.getStatus()));
    if (p.isResponding() && std::isfinite(p.getRttMs()) && p.getRttMs() >= 0) {
        s.real(5, p.getRttMs());
    } else {
        s.null(5);
    }
    s.row();
}
void updateService(Database& db, const ProbeResult& p, std::int64_t ts) {
    ServiceState state;
    {
        Statement get(
            db, "SELECT fails,recovers,active,last_ts FROM service_state WHERE ip=? AND port=?");
        get.text(1, p.getIpAddress());
        get.integer(2, p.getPort());
        if (get.row()) {
            const bool recent = get.value(3) <= ts && get.value(3) >= ts - 300;
            state = ServiceState(
                recent ? static_cast<unsigned>(std::clamp<std::int64_t>(get.value(0), 0, 3)) : 0U,
                recent ? static_cast<unsigned>(std::clamp<std::int64_t>(get.value(1), 0, 2)) : 0U,
                get.value(2) != 0);
        }
    }
    const bool transition = state.observe(p.getStatus());
    Statement put(db, "INSERT INTO service_state(ip,port,fails,recovers,active,last_ts) "
                      "VALUES(?,?,?,?,?,?) ON CONFLICT(ip,port) DO UPDATE SET "
                      "fails=excluded.fails,recovers=excluded.recovers,active=excluded.active,last_"
                      "ts=excluded.last_ts");
    put.text(1, p.getIpAddress());
    put.integer(2, p.getPort());
    put.integer(3, state.failures());
    put.integer(4, state.recoveries());
    put.integer(5, state.active() ? 1 : 0);
    put.integer(6, ts);
    put.row();
    if (transition) {
        Statement event(db, "INSERT INTO service_event(ts,ip,port,active) VALUES(?,?,?,?)");
        event.integer(1, ts);
        event.text(2, p.getIpAddress());
        event.integer(3, p.getPort());
        event.integer(4, state.active() ? 1 : 0);
        event.row();
    }
}
void prune(Database& db, std::int64_t now) {
    {
        Statement last(db, "SELECT ts FROM maintenance WHERE id=1");
        if (last.row() && last.value(0) > now - daySeconds) {
            return;
        }
    }
    for (const auto* sql :
         {"DELETE FROM probe WHERE ts<?", "DELETE FROM service_event WHERE ts<?",
          "DELETE FROM service_state WHERE last_ts<?", "DELETE FROM traffic_window WHERE ts<?",
          "DELETE FROM interface_window WHERE ts<?", "DELETE FROM snmp_health WHERE ts<?"}) {
        Statement s(db, sql);
        s.integer(1, now - 90 * daySeconds);
        s.row();
    }
    Statement s(
        db,
        "INSERT INTO maintenance(id,ts) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET ts=excluded.ts");
    s.integer(1, now);
    s.row();
}
} // namespace
#endif
#if defined(NETMON_HAVE_SQLITE)
namespace {
bool safeInterfaceName(const std::string& name) {
    return !name.empty() && name.size() <= 256 &&
           std::all_of(name.begin(), name.end(),
                       [](unsigned char c) { return c >= 32 && c < 127; });
}
} // namespace
#endif
std::string OperationsJournal::recordCounters(const std::string& dir, const std::string& name,
                                              const CounterWindow& window) {
#if defined(NETMON_HAVE_SQLITE)
    try {
        constexpr auto max = static_cast<std::uint64_t>(9223372036854775807ULL);
        if (!safeInterfaceName(name) || !window.error().empty() || !window.durationMs() ||
            window.durationMs() > 60000 || window.rx() > max || window.tx() > max ||
            window.rxErrors() > max || window.txErrors() > max) {
            return "Invalid counter window";
        }
        Database db(dir);
        db.exec("BEGIN IMMEDIATE");
        const auto now = nowSeconds();
        Statement s(
            db, "INSERT INTO interface_window(ts,interface,duration_ms,rx,tx,rx_errors,tx_errors) "
                "VALUES(?,?,?,?,?,?,?)");
        s.integer(1, now);
        s.text(2, name);
        s.integer(3, static_cast<std::int64_t>(window.durationMs()));
        s.integer(4, static_cast<std::int64_t>(window.rx()));
        s.integer(5, static_cast<std::int64_t>(window.tx()));
        s.integer(6, static_cast<std::int64_t>(window.rxErrors()));
        s.integer(7, static_cast<std::int64_t>(window.txErrors()));
        s.row();
        prune(db, now);
        db.exec("COMMIT");
        return {};
    } catch (const std::exception& e) {
        return e.what();
    }
#else
    (void)dir;
    (void)name;
    (void)window;
    return "SQLite unavailable";
#endif
}
std::vector<CounterPoint> OperationsJournal::counterHistory(const std::string& dir,
                                                            const std::string& name,
                                                            std::uint64_t seconds) {
    std::vector<CounterPoint> out;
#if defined(NETMON_HAVE_SQLITE)
    try {
        Database db(dir);
        const auto now = nowSeconds();
        const auto span = static_cast<std::int64_t>(std::min<std::uint64_t>(seconds, 7776000U));
        Statement s(db, "SELECT ts,duration_ms,rx,tx FROM interface_window WHERE interface=? AND "
                        "ts>=? AND ts<=? ORDER BY ts LIMIT 50000");
        s.text(1, name);
        s.integer(2, now - span);
        s.integer(3, now);
        while (s.row()) {
            out.push_back({s.value(0), static_cast<std::uint64_t>(s.value(1)),
                           static_cast<std::uint64_t>(s.value(2)),
                           static_cast<std::uint64_t>(s.value(3))});
        }
    } catch (const std::exception&) {
        out.clear();
    }
#else
    (void)dir;
    (void)name;
    (void)seconds;
#endif
    return out;
}
std::string OperationsJournal::recordTraffic(const std::string& dir, const std::string& name,
                                             const CaptureReport& report) {
#if defined(NETMON_HAVE_SQLITE)
    try {
        if (!safeInterfaceName(name) || !report.error().empty() || !report.durationMs() ||
            report.durationMs() > 60000) {
            return "Invalid or incomplete capture window; not recorded";
        }
        Database db(dir);
        db.exec("BEGIN IMMEDIATE");
        const auto now = nowSeconds();
        Statement s(db, "INSERT INTO traffic_window(ts,interface,duration_ms,frames,bytes,dropped) "
                        "VALUES(?,?,?,?,?,?)");
        s.integer(1, now);
        s.text(2, name);
        s.integer(3, static_cast<std::int64_t>(report.durationMs()));
        s.integer(4, static_cast<std::int64_t>(report.frames()));
        s.integer(5, static_cast<std::int64_t>(report.bytes()));
        if (report.dropped()) {
            s.integer(6, static_cast<std::int64_t>(*report.dropped()));
        } else {
            s.null(6);
        }
        s.row();
        prune(db, now);
        db.exec("COMMIT");
        return {};
    } catch (const std::exception& e) {
        return e.what();
    }
#else
    (void)dir;
    (void)name;
    (void)report;
    return "SQLite unavailable";
#endif
}
std::vector<std::string> OperationsJournal::trafficHistory(const std::string& dir,
                                                           const std::string& name, unsigned days) {
#if defined(NETMON_HAVE_SQLITE)
    try {
        if (!safeInterfaceName(name) || days == 0 || days > 90) {
            return {"Invalid traffic history scope"};
        }
        if (!std::filesystem::exists(std::filesystem::path(dir) / "operations-v1.sqlite3")) {
            return {"No traffic observations recorded"};
        }
        Database db(dir);
        const auto now = nowSeconds();
        Statement s(
            db, "SELECT ts,duration_ms,frames,bytes,dropped,dropped IS NULL FROM traffic_window "
                "WHERE interface=? AND ts>=? AND ts<=? ORDER BY ts DESC LIMIT 100");
        s.text(1, name);
        s.integer(2, now - static_cast<std::int64_t>(days) * daySeconds);
        s.integer(3, now);
        std::vector<std::string> lines{
            "Last 100 sampled capture windows; gaps and overlaps are not extrapolated"};
        while (s.row()) {
            const auto ms = s.value(1);
            const double mbps =
                ms > 0 ? static_cast<double>(s.value(3)) * 8.0 / (1000.0 * static_cast<double>(ms))
                       : 0;
            lines.push_back(
                "UTC epoch=" + std::to_string(s.value(0)) + " duration_ms=" + std::to_string(ms) +
                " frames=" + std::to_string(s.value(2)) + " bytes=" + std::to_string(s.value(3)) +
                " observed Mbps=" + std::to_string(mbps) +
                " dropped=" + (s.value(5) ? "N/A" : std::to_string(s.value(4))));
        }
        Statement counters(db,
                           "SELECT ts,duration_ms,rx,tx,rx_errors,tx_errors FROM interface_window "
                           "WHERE interface=? AND ts>=? AND ts<=? ORDER BY ts DESC LIMIT 100");
        counters.text(1, name);
        counters.integer(2, now - static_cast<std::int64_t>(days) * daySeconds);
        counters.integer(3, now);
        lines.push_back(
            "OS counter windows (independent from capture; do not add these to capture totals)");
        while (counters.row()) {
            const double ms = static_cast<double>(counters.value(1));
            lines.push_back(
                "UTC epoch=" + std::to_string(counters.value(0)) +
                " duration_ms=" + std::to_string(counters.value(1)) +
                " RX bytes=" + std::to_string(counters.value(2)) +
                " TX bytes=" + std::to_string(counters.value(3)) + " RX Mbps=" +
                std::to_string(ms > 0 ? static_cast<double>(counters.value(2)) * 8.0 / (1000.0 * ms)
                                      : 0) +
                " TX Mbps=" +
                std::to_string(ms > 0 ? static_cast<double>(counters.value(3)) * 8.0 / (1000.0 * ms)
                                      : 0) +
                " RX errors=" + std::to_string(counters.value(4)) +
                " TX errors=" + std::to_string(counters.value(5)));
        }
        return lines;
    } catch (const std::exception& e) {
        return {std::string("Traffic journal error: ") + e.what()};
    }
#else
    (void)dir;
    (void)name;
    (void)days;
    return {"SQLite unavailable"};
#endif
}
std::string OperationsJournal::recordSnmpHealth(const std::string& dir, const std::string& ip,
                                                unsigned cpuIndex, unsigned ramIndex,
                                                ProbeStatus status, std::optional<double> cpu,
                                                std::optional<double> ram) {
#if defined(NETMON_HAVE_SQLITE)
    auto valid = [](std::optional<double> x) {
        return !x || (std::isfinite(*x) && *x >= 0 && *x <= 100);
    };
    if (!Cidr::address(ip) || cpuIndex > 2147483647U || ramIndex > 2147483647U || !valid(cpu) ||
        !valid(ram) || (cpu && !cpuIndex) || (ram && !ramIndex) ||
        (status != ProbeStatus::Responding && (cpu || ram)))
        return "Invalid SNMP health sample";
    try {
        Database db(dir);
        db.exec("BEGIN IMMEDIATE");
        const auto now = nowSeconds();
        Statement q(db, "INSERT INTO snmp_health(ts,ip,cpu_index,ram_index,status,cpu,ram) "
                        "VALUES(?,?,?,?,?,?,?)");
        q.integer(1, now);
        q.text(2, ip);
        q.integer(3, cpuIndex);
        q.integer(4, ramIndex);
        q.integer(5, statusCode(status));
        if (cpu)
            q.real(6, *cpu);
        else
            q.null(6);
        if (ram)
            q.real(7, *ram);
        else
            q.null(7);
        q.row();
        prune(db, now);
        db.exec("COMMIT");
        return {};
    } catch (const std::exception&) {
        return "SNMP health journal write failed";
    }
#else
    (void)dir;
    (void)ip;
    (void)cpuIndex;
    (void)ramIndex;
    (void)status;
    (void)cpu;
    (void)ram;
    return "SQLite support unavailable";
#endif
}
HistoryResult OperationsJournal::querySnmpHealthHistory(const std::string& dir,
                                                        const std::string& ip, unsigned days) {
#if defined(NETMON_HAVE_SQLITE)
    if (!Cidr::address(ip) || days < 1 || days > 90)
        return {HistoryStatus::Invalid, {"Invalid SNMP history request"}};
    try {
        Database db(dir);
        Statement q(db, "SELECT "
                        "ts/"
                        "86400,cpu_index,ram_index,count(*),count(cpu),avg(cpu),max(cpu),count(ram)"
                        ",avg(ram),max(ram),sum(status=1) FROM snmp_health WHERE ip=? AND ts>=? "
                        "GROUP BY ts/86400,cpu_index,ram_index ORDER BY 1 DESC LIMIT 4096");
        q.text(1, ip);
        q.integer(2, nowSeconds() - static_cast<std::int64_t>(days) * daySeconds);
        std::vector<std::string> lines;
        auto format = [](std::optional<double> x) {
            return x ? std::to_string(*x) : std::string("N/A");
        };
        while (q.row())
            lines.push_back(
                "UTC epoch day=" + std::to_string(q.value(0)) + " CPU index=" +
                std::to_string(q.value(1)) + " RAM index=" + std::to_string(q.value(2)) +
                " samples=" + std::to_string(q.value(3)) + " responding=" +
                std::to_string(q.value(10)) + " CPU valid=" + std::to_string(q.value(4)) +
                " CPU avg=" + format(q.nullableReal(5)) + " CPU max=" + format(q.nullableReal(6)) +
                " RAM valid=" + std::to_string(q.value(7)) +
                " RAM avg=" + format(q.nullableReal(8)) + " RAM max=" + format(q.nullableReal(9)));
        if (lines.empty())
            return {HistoryStatus::Empty, {"No SNMP health samples"}};
        return {HistoryStatus::Ok, std::move(lines)};
    } catch (const std::exception&) {
        return {HistoryStatus::ReadError, {"SNMP health journal read failed"}};
    }
#else
    (void)dir;
    (void)ip;
    (void)days;
    return {HistoryStatus::Unavailable, {"SQLite support unavailable"}};
#endif
}
std::vector<std::string>
OperationsJournal::snmpHealthHistory(const std::string& dir, const std::string& ip, unsigned days) {
    return querySnmpHealthHistory(dir, ip, days).lines;
}
bool OperationsJournal::supported() {
#if defined(NETMON_HAVE_SQLITE)
    return true;
#else
    return false;
#endif
}
std::string OperationsJournal::record(const std::string& dir, const ProbeResult& ping,
                                      const std::vector<ProbeResult>& services) {
#if defined(NETMON_HAVE_SQLITE)
    try {
        if (!Cidr::address(ping.getIpAddress()) || ping.getProtocol() != Protocol::Icmp ||
            ping.getPort() != 0) {
            return "Invalid cycle identity";
        }
        Database db(dir);
        db.exec("BEGIN IMMEDIATE");
        const auto now = nowSeconds();
        storeProbe(db, ping, now);
        std::map<std::uint16_t, ProbeResult> unique;
        for (const auto& p : services) {
            if (p.getIpAddress() == ping.getIpAddress() && p.getProtocol() == Protocol::Tcp &&
                p.getPort() != 0) {
                unique.insert_or_assign(p.getPort(), p);
            }
        }
        for (const auto& p : unique) {
            storeProbe(db, p.second, now);
            updateService(db, p.second, now);
        }
        prune(db, now);
        db.exec("COMMIT");
        return {};
    } catch (const std::exception& ex) {
        return ex.what();
    }
#else
    (void)dir;
    (void)ping;
    (void)services;
    return "SQLite not available; long-term journal disabled";
#endif
}
std::vector<std::string> OperationsJournal::report(const std::string& dir, const std::string& ip,
                                                   const std::vector<std::uint16_t>& ports,
                                                   unsigned days) {
#if defined(NETMON_HAVE_SQLITE)
    try {
        if (!Cidr::address(ip) || days == 0 || days > 90) {
            return {"Invalid report scope"};
        }
        if (!std::filesystem::exists(std::filesystem::path(dir) / "operations-v1.sqlite3")) {
            return {"No long-term observations recorded"};
        }
        Database db(dir);
        const auto now = nowSeconds();
        std::vector<std::string> lines{"Recorded sample window: last " + std::to_string(days) +
                                       " days (missing intervals not measured)"};
        for (const auto port : ports) {
            if (port == 0) {
                continue;
            }
            Statement samples(db,
                              "SELECT "
                              "COALESCE(SUM(status=1),0),COALESCE(SUM(status=0),0),COALESCE(SUM("
                              "status=2),0) FROM probe WHERE ip=? AND port=? AND ts>=? AND ts<=?");
            samples.text(1, ip);
            samples.integer(2, port);
            samples.integer(3, now - static_cast<std::int64_t>(days) * daySeconds);
            samples.integer(4, now);
            if (!samples.row()) {
                continue;
            }
            ServiceSli sli(static_cast<std::uint64_t>(samples.value(0)),
                           static_cast<std::uint64_t>(samples.value(1)),
                           static_cast<std::uint64_t>(samples.value(2)));
            Statement state(db,
                            "SELECT active,fails,last_ts FROM service_state WHERE ip=? AND port=?");
            state.text(1, ip);
            state.integer(2, port);
            std::string alert = "no state";
            if (state.row()) {
                alert = state.value(0) ? "ACTIVE (last recorded)" : "no active alert";
                if (state.value(2) > now || state.value(2) < now - 300) {
                    alert += " / stale";
                }
            }
            lines.push_back("TCP/" + std::to_string(port) + " " + alert + " | " + sli.describe());
            if (ports.size() == 1) {
                Statement daily(db,
                                "SELECT "
                                "ts/"
                                "86400,COALESCE(SUM(status=1),0),COALESCE(SUM(status=0),0),"
                                "COALESCE(SUM(status=2),0) FROM probe WHERE ip=? AND port=? AND "
                                "ts>=? AND ts<=? GROUP BY ts/86400 ORDER BY ts/86400 DESC LIMIT 7");
                daily.text(1, ip);
                daily.integer(2, port);
                daily.integer(3, now - static_cast<std::int64_t>(days) * daySeconds);
                daily.integer(4, now);
                while (daily.row()) {
                    lines.push_back("UTC day index=" + std::to_string(daily.value(0)) +
                                    " good=" + std::to_string(daily.value(1)) +
                                    " bad=" + std::to_string(daily.value(2)) +
                                    " unknown=" + std::to_string(daily.value(3)));
                }
            }
        }
        if (ports.empty()) {
            lines.push_back("No configured TCP services");
        }
        return lines;
    } catch (const std::exception& ex) {
        return {std::string("Journal error: ") + ex.what()};
    }
#else
    (void)dir;
    (void)ip;
    (void)ports;
    (void)days;
    return {"SQLite not available; long-term journal disabled"};
#endif
}
} // namespace netops
