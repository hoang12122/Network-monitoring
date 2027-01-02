#include "eye_horus/LocalAsm.h"
#include "JsonReader.h"
#include "eye_horus/Json.h"
#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <sstream>

#ifdef _WIN32
#include <cstdlib>
#define EYE_HORUS_POPEN _popen
#define EYE_HORUS_PCLOSE _pclose
#else
#include <cstdlib>
#define EYE_HORUS_POPEN popen
#define EYE_HORUS_PCLOSE pclose
#endif

#ifdef NETMON_HAVE_SQLITE
#include <sqlite3.h>
#endif

namespace eyehorus {
namespace {

int severityRank(Severity s) {
    return static_cast<int>(s);
}

bool isIpv4(const std::string& value) {
    int parts = 0;
    std::size_t i = 0;
    while (i < value.size() && parts < 4) {
        std::size_t start = i;
        unsigned octet = 0;
        while (i < value.size() && value[i] >= '0' && value[i] <= '9') {
            octet = octet * 10 + static_cast<unsigned>(value[i] - '0');
            ++i;
        }
        if (i == start || octet > 255)
            return false;
        ++parts;
        if (parts < 4) {
            if (i >= value.size() || value[i] != '.')
                return false;
            ++i;
        }
    }
    return parts == 4 && i == value.size();
}

// Put the scanned host into a finding/service: an IPv4 goes to address, a name to host.
void placeHost(const std::string& value, std::string& host, std::string& address) {
    if (isIpv4(value))
        address = value;
    else if (!value.empty())
        host = value;
}

std::uint16_t toPort(const std::string& text) {
    unsigned value = 0;
    const auto end = text.data() + text.size();
    const auto res = std::from_chars(text.data(), end, value);
    if (res.ec != std::errc{} || res.ptr != end || value == 0 || value > 65535)
        return 0;
    return static_cast<std::uint16_t>(value);
}

std::uint64_t toSeconds(const netops::JsonValue& item) {
    std::uint64_t value = 0;
    if (const auto* seen = item.field("seen"); seen)
        std::from_chars(seen->text.data(), seen->text.data() + seen->text.size(), value);
    return value;
}

std::vector<std::string> splitFields(const std::string& line, char sep) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : line) {
        if (c == sep) {
            out.push_back(cur);
            cur.clear();
        } else {
            cur += c;
        }
    }
    out.push_back(cur);
    return out;
}

void ensureParent(const std::string& path) {
    const std::filesystem::path parent = std::filesystem::path(path).parent_path();
    if (!parent.empty()) {
        std::error_code ec;
        std::filesystem::create_directories(parent, ec);
    }
}

std::string defaultShellRun(const std::string& command) {
    std::string out;
    FILE* pipe = EYE_HORUS_POPEN(command.c_str(), "r");
    if (!pipe)
        return out;
    std::array<char, 4096> buf{};
    std::size_t n = 0;
    while ((n = std::fread(buf.data(), 1, buf.size(), pipe)) > 0)
        out.append(buf.data(), n);
    EYE_HORUS_PCLOSE(pipe);
    return out;
}

class PlannedRun {
public:
    std::string tool;
    std::string command;
};

std::vector<PlannedRun> plannedRuns(const std::string& target, bool installedOnly) {
    const std::string q = "'" + target + "'";
    const std::array<PlannedRun, 3> all{{
        {"nmap", "nmap -Pn -sV --open -T4 --host-timeout 300s -oG - " + q + " 2>/dev/null"},
        {"naabu", "naabu -host " + q + " -silent 2>/dev/null"},
        {"nuclei", "nuclei -u " + q + " -jsonl -silent 2>/dev/null"},
    }};
    std::vector<PlannedRun> out;
    for (const auto& run : all)
        if (!installedOnly || LocalAsm::installed(run.tool))
            out.push_back(run);
    return out;
}

} // namespace

std::vector<ScannerTool> LocalAsm::tools() {
    std::vector<ScannerTool> out{
        {"nmap", "cổng mở và dịch vụ / open ports and services", "nmap", false},
        {"naabu", "quét cổng nhanh / fast port scan", "naabu", false},
        {"nuclei", "lỗ hổng đã biết theo mẫu / known-vulnerability templates", "nuclei", false},
    };
    for (auto& tool : out)
        tool.installed = installed(tool.name);
    return out;
}

bool LocalAsm::installed(const std::string& tool) {
    if (!validTarget(tool)) // reuse the safe-character check on the tool name
        return false;
#ifdef _WIN32
    const std::string command = "where " + tool + " >nul 2>nul";
#else
    const std::string command = "command -v '" + tool + "' >/dev/null 2>&1";
#endif
    return std::system(command.c_str()) == 0;
}

bool LocalAsm::validTarget(const std::string& target) {
    if (target.empty() || target.size() > 255)
        return false;
    for (char c : target) {
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '.' || c == ':' || c == '/' || c == '_' ||
                        c == '-' || c == ',';
        if (!ok)
            return false;
    }
    return true;
}

std::vector<OasmService> LocalAsm::parseNmapGreppable(const std::string& text) {
    std::vector<OasmService> out;
    std::istringstream stream(text);
    std::string line;
    while (std::getline(stream, line)) {
        const auto hostAt = line.find("Host: ");
        const auto portsAt = line.find("Ports: ");
        if (hostAt == std::string::npos || portsAt == std::string::npos)
            continue;
        std::string host = line.substr(hostAt + 6);
        host = host.substr(0, host.find_first_of(" \t"));
        std::string ports = line.substr(portsAt + 7);
        if (const auto tab = ports.find('\t'); tab != std::string::npos)
            ports = ports.substr(0, tab);
        for (auto& entry : splitFields(ports, ',')) {
            while (!entry.empty() && entry.front() == ' ')
                entry.erase(entry.begin());
            const auto fields = splitFields(entry, '/');
            if (fields.size() < 2 || fields[1] != "open")
                continue;
            const auto port = toPort(fields[0]);
            if (!port)
                continue;
            OasmService service;
            service.port = port;
            service.scanner = "nmap";
            // port/state/protocol/owner/service/rpc/version/
            for (const std::size_t i : {4U, 6U})
                if (i < fields.size() && !fields[i].empty())
                    service.evidence += (service.evidence.empty() ? "" : " ") + fields[i];
            placeHost(host, service.host, service.address);
            out.push_back(service);
        }
    }
    return out;
}

std::vector<OasmService> LocalAsm::parseNaabu(const std::string& text) {
    std::vector<OasmService> out;
    std::istringstream stream(text);
    std::string line;
    while (std::getline(stream, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ' '))
            line.pop_back();
        const auto colon = line.find_last_of(':');
        if (colon == std::string::npos)
            continue;
        const auto port = toPort(line.substr(colon + 1));
        if (!port)
            continue;
        OasmService service;
        service.port = port;
        service.scanner = "naabu";
        placeHost(line.substr(0, colon), service.host, service.address);
        out.push_back(service);
    }
    return out;
}

Severity LocalAsm::severityFrom(const std::string& text) {
    std::string lower;
    for (char c : text)
        lower += static_cast<char>((c >= 'A' && c <= 'Z') ? c - 'A' + 'a' : c);
    if (lower == "critical")
        return Severity::Critical;
    if (lower == "high")
        return Severity::High;
    if (lower == "medium")
        return Severity::Medium;
    if (lower == "low")
        return Severity::Low;
    return Severity::Info;
}

std::vector<OasmFinding> LocalAsm::parseNucleiJsonl(const std::string& text) {
    std::vector<OasmFinding> out;
    std::istringstream stream(text);
    std::string line;
    while (std::getline(stream, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == ' '))
            line.pop_back();
        if (line.empty() || line.front() != '{')
            continue;
        netops::JsonValue doc;
        try {
            doc = netops::JsonValue::parse(line, "nuclei");
        } catch (const std::exception&) {
            continue; // a malformed line never stops the rest
        }
        OasmFinding finding;
        finding.scanner = "nuclei";
        const auto* info = doc.field("info");
        if (info) {
            finding.name = info->string("name");
            finding.severity = severityFrom(info->string("severity"));
            if (const auto* rem = info->field("remediation"); rem)
                finding.solution = rem->text;
        }
        if (finding.name.empty())
            finding.name = doc.string("template-id");
        if (finding.name.empty())
            continue;
        placeHost(doc.string("host"), finding.host, finding.address);
        if (finding.host.empty() && finding.address.empty())
            placeHost(doc.string("ip"), finding.host, finding.address);
        const std::string matched = doc.string("matched-at");
        finding.evidence = matched;
        if (const auto* got = doc.field("extracted-results"); got)
            for (std::size_t i = 0; i < got->items.size() && i < 3; ++i)
                finding.evidence += (finding.evidence.empty() ? "" : " ") + got->items[i].text;
        if (const auto rule = doc.string("template-id"); !rule.empty())
            finding.evidence += (finding.evidence.empty() ? "" : " ") + ("[" + rule + "]");
        finding.evidence = Proof::clean(finding.evidence);
        if (const auto colon = matched.find_last_of(':'); colon != std::string::npos)
            if (const auto port = toPort(matched.substr(
                    colon + 1, matched.find_first_of("/?", colon + 1) - (colon + 1)));
                port)
                finding.ports.push_back(port);
        // CVE ids: info.classification.cve-id (array or single string).
        const netops::JsonValue* cls = info ? info->field("classification") : nullptr;
        if (cls) {
            if (const auto* cve = cls->field("cve-id"); cve) {
                if (cve->kind == netops::JsonValue::Kind::Array) {
                    for (const auto& item : cve->items)
                        if (!item.text.empty())
                            finding.cves.push_back(item.text);
                } else if (!cve->text.empty()) {
                    finding.cves.push_back(cve->text);
                }
            }
        }
        out.push_back(std::move(finding));
    }
    return out;
}

std::vector<std::string> LocalAsm::commandsFor(const std::string& target) {
    std::vector<std::string> out;
    for (const auto& run : plannedRuns(target, true))
        out.push_back(run.command);
    return out;
}

OasmResult LocalAsm::scan(const std::string& target, const Runner& runner) {
    if (!validTarget(target))
        throw std::invalid_argument("invalid target: only host names, IPv4 and IPv4/CIDR");
    const bool custom = static_cast<bool>(runner);
    const Runner run = custom ? runner : Runner(defaultShellRun);
    OasmResult result;
    result.servicesRead = true;
    // With the real shell runner, skip scanners that are not installed. With a
    // supplied runner (tests, or a caller that drives the tools itself), run all.
    for (const auto& planned : plannedRuns(target, !custom)) {
        const std::string output = run(planned.command);
        if (planned.tool == "nmap") {
            auto services = parseNmapGreppable(output);
            result.services.insert(result.services.end(), services.begin(), services.end());
        } else if (planned.tool == "naabu") {
            auto services = parseNaabu(output);
            result.services.insert(result.services.end(), services.begin(), services.end());
        } else if (planned.tool == "nuclei") {
            auto findings = parseNucleiJsonl(output);
            result.findings.insert(result.findings.end(), findings.begin(), findings.end());
        }
    }
    const auto now = Proof::now();
    for (auto& service : result.services)
        service.seen = now;
    for (auto& finding : result.findings)
        finding.seen = now;
    OasmResult deduped;
    deduped.servicesRead = result.servicesRead;
    LocalAsm::merge(deduped, result);
    return deduped;
}

namespace {
// Of two equal results the one that can be shown better: the later scan, or more detail.
template <typename Item> bool newer(const Item& known, const Item& other) {
    return other.seen != known.seen ? other.seen > known.seen
                                    : known.evidence.empty() && !other.evidence.empty();
}
} // namespace
void LocalAsm::merge(OasmResult& into, const OasmResult& extra) {
    for (const auto& service : extra.services) {
        const auto known =
            std::find_if(into.services.begin(), into.services.end(), [&](const OasmService& s) {
                return s.port == service.port && s.host == service.host &&
                       s.address == service.address;
            });
        if (known == into.services.end())
            into.services.push_back(service);
        else if (newer(*known, service))
            *known = service;
    }
    for (const auto& finding : extra.findings) {
        const auto known =
            std::find_if(into.findings.begin(), into.findings.end(), [&](const OasmFinding& f) {
                return f.name == finding.name && f.host == finding.host &&
                       f.address == finding.address && f.ports == finding.ports &&
                       f.cves == finding.cves;
            });
        if (known == into.findings.end()) {
            into.findings.push_back(finding);
        } else if (newer(*known, finding)) {
            const bool exploited = known->knownExploited || finding.knownExploited;
            *known = finding;
            known->knownExploited = exploited;
        }
    }
    std::stable_sort(into.findings.begin(), into.findings.end(),
                     [](const OasmFinding& a, const OasmFinding& b) {
                         return severityRank(a.severity) > severityRank(b.severity);
                     });
}

std::string LocalAsm::toJson(const std::string& target, const OasmResult& result) {
    Json json;
    json.open('{');
    json.field("target", target);
    json.key("findings").open('[');
    for (const auto& finding : result.findings) {
        json.open('{');
        json.field("name", finding.name);
        json.field("host", finding.host);
        json.field("address", finding.address);
        json.field("scanner", finding.scanner);
        json.field("severity", static_cast<int>(finding.severity));
        json.field("solution", finding.solution);
        json.field("evidence", finding.evidence).field("seen", finding.seen);
        json.key("ports").open('[');
        for (auto port : finding.ports)
            json.value(static_cast<unsigned>(port));
        json.close(']');
        json.key("cves").open('[');
        for (const auto& cve : finding.cves)
            json.value(cve);
        json.close(']');
        json.close('}');
    }
    json.close(']');
    json.key("services").open('[');
    for (const auto& service : result.services) {
        json.open('{');
        json.field("host", service.host);
        json.field("address", service.address);
        json.field("port", static_cast<unsigned>(service.port));
        json.field("scanner", service.scanner).field("evidence", service.evidence);
        json.field("seen", service.seen);
        json.close('}');
    }
    json.close(']');
    json.close('}');
    return json.text();
}

OasmResult LocalAsm::fromJson(const std::string& text) {
    OasmResult result;
    result.servicesRead = true;
    if (text.empty())
        return result;
    netops::JsonValue doc = netops::JsonValue::parse(text, "local asm store");
    if (const auto* findings = doc.field("findings"); findings) {
        for (const auto& item : findings->items) {
            OasmFinding finding;
            finding.name = item.string("name");
            finding.host = item.string("host");
            finding.address = item.string("address");
            finding.scanner = item.string("scanner");
            finding.solution = item.string("solution");
            finding.evidence = item.string("evidence");
            finding.seen = toSeconds(item);
            if (const auto* sev = item.field("severity"); sev)
                finding.severity = static_cast<Severity>(toPort(sev->text) % 5);
            if (const auto* ports = item.field("ports"); ports)
                for (const auto& port : ports->items)
                    if (const auto value = toPort(port.text); value)
                        finding.ports.push_back(value);
            if (const auto* cves = item.field("cves"); cves)
                for (const auto& cve : cves->items)
                    if (!cve.text.empty())
                        finding.cves.push_back(cve.text);
            result.findings.push_back(std::move(finding));
        }
    }
    if (const auto* services = doc.field("services"); services) {
        for (const auto& item : services->items) {
            OasmService service;
            service.host = item.string("host");
            service.address = item.string("address");
            if (const auto* port = item.field("port"); port)
                service.port = toPort(port->text);
            service.scanner = item.string("scanner");
            service.evidence = item.string("evidence");
            service.seen = toSeconds(item);
            result.services.push_back(service);
        }
    }
    return result;
}

bool LocalAsm::sqliteBacked() {
#ifdef NETMON_HAVE_SQLITE
    return true;
#else
    return false;
#endif
}

std::string LocalAsm::defaultPath(const std::string& dataDir) {
    std::string dir = dataDir.empty() ? "data" : dataDir;
    if (dir.back() == '/' || dir.back() == '\\')
        dir.pop_back();
#ifdef NETMON_HAVE_SQLITE
    return dir + "/asm.db";
#else
    return dir + "/asm.json";
#endif
}

#ifdef NETMON_HAVE_SQLITE
namespace {
void exec(sqlite3* db, const char* sql) {
    char* err = nullptr;
    if (sqlite3_exec(db, sql, nullptr, nullptr, &err) != SQLITE_OK) {
        const std::string message = err ? err : "sqlite error";
        sqlite3_free(err);
        throw std::runtime_error("local asm store: " + message);
    }
}
std::string joinPorts(const std::vector<std::uint16_t>& ports) {
    std::string out;
    for (auto port : ports)
        out += (out.empty() ? "" : ",") + std::to_string(port);
    return out;
}
std::string joinStrings(const std::vector<std::string>& items) {
    std::string out;
    for (const auto& item : items)
        out += (out.empty() ? "" : ",") + item;
    return out;
}
} // namespace

void LocalAsm::save(const std::string& path, const std::string& target, const OasmResult& result) {
    ensureParent(path);
    sqlite3* db = nullptr;
    if (sqlite3_open(path.c_str(), &db) != SQLITE_OK) {
        sqlite3_close(db);
        throw std::runtime_error("local asm store: cannot open " + path);
    }
    try {
        exec(db, "CREATE TABLE IF NOT EXISTS asm_finding (target TEXT, name TEXT, host TEXT, "
                 "address TEXT, scanner TEXT, severity INTEGER, solution TEXT, ports TEXT, "
                 "cves TEXT, evidence TEXT, seen INTEGER)");
        exec(db, "CREATE TABLE IF NOT EXISTS asm_service (target TEXT, host TEXT, address TEXT, "
                 "port INTEGER, scanner TEXT, evidence TEXT, seen INTEGER)");
        // A store of an earlier version has no source and no time.
        for (const char* column :
             {"asm_finding ADD COLUMN evidence TEXT", "asm_finding ADD COLUMN seen INTEGER",
              "asm_service ADD COLUMN scanner TEXT", "asm_service ADD COLUMN evidence TEXT",
              "asm_service ADD COLUMN seen INTEGER"})
            sqlite3_exec(db, (std::string("ALTER TABLE ") + column).c_str(), nullptr, nullptr,
                         nullptr); // fails when it is there already
        exec(db, "BEGIN");
        const auto bindText = [](sqlite3_stmt* stmt, int i, const std::string& v) {
            sqlite3_bind_text(stmt, i, v.c_str(), -1, SQLITE_TRANSIENT);
        };
        sqlite3_stmt* del = nullptr;
        for (const char* sql :
             {"DELETE FROM asm_finding WHERE target=?", "DELETE FROM asm_service WHERE target=?"}) {
            sqlite3_prepare_v2(db, sql, -1, &del, nullptr);
            bindText(del, 1, target);
            sqlite3_step(del);
            sqlite3_finalize(del);
            del = nullptr;
        }
        sqlite3_stmt* fi = nullptr;
        sqlite3_prepare_v2(db,
                           "INSERT INTO asm_finding (target,name,host,address,scanner,severity,"
                           "solution,ports,cves,evidence,seen) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                           -1, &fi, nullptr);
        for (const auto& f : result.findings) {
            bindText(fi, 1, target);
            bindText(fi, 2, f.name);
            bindText(fi, 3, f.host);
            bindText(fi, 4, f.address);
            bindText(fi, 5, f.scanner);
            sqlite3_bind_int(fi, 6, static_cast<int>(f.severity));
            bindText(fi, 7, f.solution);
            bindText(fi, 8, joinPorts(f.ports));
            bindText(fi, 9, joinStrings(f.cves));
            bindText(fi, 10, f.evidence);
            sqlite3_bind_int64(fi, 11, static_cast<sqlite3_int64>(f.seen));
            sqlite3_step(fi);
            sqlite3_reset(fi);
        }
        sqlite3_finalize(fi);
        sqlite3_stmt* se = nullptr;
        sqlite3_prepare_v2(db,
                           "INSERT INTO asm_service (target,host,address,port,scanner,evidence,"
                           "seen) VALUES (?,?,?,?,?,?,?)",
                           -1, &se, nullptr);
        for (const auto& s : result.services) {
            bindText(se, 1, target);
            bindText(se, 2, s.host);
            bindText(se, 3, s.address);
            sqlite3_bind_int(se, 4, s.port);
            bindText(se, 5, s.scanner);
            bindText(se, 6, s.evidence);
            sqlite3_bind_int64(se, 7, static_cast<sqlite3_int64>(s.seen));
            sqlite3_step(se);
            sqlite3_reset(se);
        }
        sqlite3_finalize(se);
        exec(db, "COMMIT");
    } catch (...) {
        sqlite3_close(db);
        throw;
    }
    sqlite3_close(db);
}

OasmResult LocalAsm::load(const std::string& path) {
    OasmResult result;
    result.servicesRead = true;
    sqlite3* db = nullptr;
    if (sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
        sqlite3_close(db);
        return result; // no store yet
    }
    const auto splitPorts = [](const std::string& text) {
        std::vector<std::uint16_t> ports;
        for (auto& part : splitFields(text, ','))
            if (const auto port = toPort(part); port)
                ports.push_back(port);
        return ports;
    };
    sqlite3_stmt* fi = nullptr;
    // The second query reads a store of an earlier version.
    if (sqlite3_prepare_v2(db,
                           "SELECT name,host,address,scanner,severity,solution,ports,cves,evidence,"
                           "seen FROM asm_finding",
                           -1, &fi, nullptr) == SQLITE_OK ||
        sqlite3_prepare_v2(db,
                           "SELECT name,host,address,scanner,severity,solution,ports,cves,'',0 "
                           "FROM asm_finding",
                           -1, &fi, nullptr) == SQLITE_OK) {
        while (sqlite3_step(fi) == SQLITE_ROW) {
            const auto col = [&](int i) {
                const auto* t = sqlite3_column_text(fi, i);
                return t ? std::string(reinterpret_cast<const char*>(t)) : std::string();
            };
            OasmFinding f;
            f.name = col(0);
            f.host = col(1);
            f.address = col(2);
            f.scanner = col(3);
            f.severity = static_cast<Severity>(sqlite3_column_int(fi, 4) % 5);
            f.solution = col(5);
            f.ports = splitPorts(col(6));
            for (auto& cve : splitFields(col(7), ','))
                if (!cve.empty())
                    f.cves.push_back(cve);
            f.evidence = col(8);
            f.seen = static_cast<std::uint64_t>(sqlite3_column_int64(fi, 9));
            result.findings.push_back(std::move(f));
        }
    }
    sqlite3_finalize(fi);
    sqlite3_stmt* se = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT host,address,port,scanner,evidence,seen FROM asm_service",
                           -1, &se, nullptr) == SQLITE_OK ||
        sqlite3_prepare_v2(db, "SELECT host,address,port,'','',0 FROM asm_service", -1, &se,
                           nullptr) == SQLITE_OK) {
        while (sqlite3_step(se) == SQLITE_ROW) {
            const auto col = [&](int i) {
                const auto* t = sqlite3_column_text(se, i);
                return t ? std::string(reinterpret_cast<const char*>(t)) : std::string();
            };
            OasmService s;
            s.host = col(0);
            s.address = col(1);
            s.port = static_cast<std::uint16_t>(sqlite3_column_int(se, 2));
            s.scanner = col(3);
            s.evidence = col(4);
            s.seen = static_cast<std::uint64_t>(sqlite3_column_int64(se, 5));
            result.services.push_back(s);
        }
    }
    sqlite3_finalize(se);
    sqlite3_close(db);
    OasmResult sorted;
    sorted.servicesRead = true;
    LocalAsm::merge(sorted, result);
    return sorted;
}
#else  // no SQLite: a JSON file.
void LocalAsm::save(const std::string& path, const std::string& target, const OasmResult& result) {
    ensureParent(path);
    std::FILE* file = std::fopen(path.c_str(), "wb");
    if (!file)
        throw std::runtime_error("local asm store: cannot open " + path);
    const std::string json = toJson(target, result);
    std::fwrite(json.data(), 1, json.size(), file);
    std::fclose(file);
}

OasmResult LocalAsm::load(const std::string& path) {
    std::FILE* file = std::fopen(path.c_str(), "rb");
    if (!file)
        return OasmResult{};
    std::string text;
    std::array<char, 4096> buf{};
    std::size_t n = 0;
    while ((n = std::fread(buf.data(), 1, buf.size(), file)) > 0)
        text.append(buf.data(), n);
    std::fclose(file);
    return fromJson(text);
}
#endif // NETMON_HAVE_SQLITE

} // namespace eyehorus
