#include "PcapInspector.h"
#include "eye_horus/Replay.h"
#include "eye_horus/Runtime.h"
#include <cstdint>
#include <iostream>
#ifdef EYE_HORUS_PERSISTENCE
#include "eye_horus/LiveLayer2.h"
#include "eye_horus/NativeNeighbors.h"
#include "eye_horus/Persistence.h"
#include <charconv>
#endif
#ifdef EYE_HORUS_CORE_BRIDGE
#include "eye_horus/CoreBridge.h"
#endif
#include <sstream>
#include <stdexcept>
#include <thread>
#include <vector>
#ifndef _WIN32
#include <array>
#include <unistd.h>
#endif
#ifdef EYE_HORUS_EMBEDDED_OPS
int eyeHorusOperationsMain(int argc, char** argv);
int eyeHorusAdvisorMain(int argc, char** argv);
int eyeHorusAsmMain(int argc, char** argv);
int eyeHorusEvidenceMain(int argc, char** argv);
int eyeHorusWebMain(int argc, char** argv);
int eyeHorusHubMain(int argc, char** argv);
int eyeHorusRansomMain(int argc, char** argv);
int eyeHorusReportMain(int argc, char** argv);
int eyeHorusScopeMain(int argc, char** argv);
int eyeHorusAuditMain(int argc, char** argv);
#endif
#ifdef EYE_HORUS_EMBEDDED_DASHBOARD
int eyeHorusDashboardMain(int argc, char** argv);
#endif
int eyeHorusCheckMain(int argc, char** argv);
int eyeHorusAdminMain(int argc, char** argv);
int eyeHorusFieldMain(int argc, char** argv);
using namespace eyehorus;
namespace {
DeviceProfile profile(std::string id, std::string ip) {
    DeviceProfile p;
    p.id = std::move(id);
    p.address = std::move(ip);
    p.label = "Synthetic lab device";
    p.intervalSeconds = 1;
    return p;
}
ProbeBatch sample(const DeviceProfile& p, bool fault) {
    ProbeBatch b;
    b.ports = {443};
    b.history.emplace_back(p.address, std::uint16_t{0}, Protocol::Icmp, ProbeStatus::Responding,
                           fault ? 180 : 10);
    b.history.emplace_back(p.address, std::uint16_t{443}, Protocol::Tcp, ProbeStatus::Responding,
                           10);
    b.utilization = fault ? 92 : 20;
    if (p.snmpV3) {
        SnmpValues v;
        v.responding = true;
        v.cpu = 20;
        v.memoryUsed = 40;
        v.memorySize = 100;
        b.snmp = v;
    }
    return b;
}
int demo() {
    auto a = profile("lab-router", "2001:db8::1"), b = profile("lab-switch", "192.0.2.2");
    a.snmpV3 = true;
    Runtime r({a, b}, {{a.id, b.id, "1", "2", Evidence::Declared}}, 2, 8);
    const auto start = DeviceScheduler::Clock::now();
    const auto first =
        r.cycle(start, 100, [&](const DeviceProfile& p) { return sample(p, p.id == a.id); });
    if (first.completed != 2 || first.failed || r.service().report("viewer")->openIncidents != 1)
        return 1;
    if (r.transition("viewer", a.id, IncidentState::Acknowledged, 101) ||
        !r.transition("operator", a.id, IncidentState::Acknowledged, 101) ||
        !r.transition("operator", a.id, IncidentState::Investigating, 102))
        return 1;
    const auto second = r.cycle(start + std::chrono::seconds(1), 103,
                                [](const DeviceProfile& p) { return sample(p, false); });
    if (second.completed != 2 || second.failed ||
        !r.transition("operator", a.id, IncidentState::Resolved, 104))
        return 1;
    WifiSample w;
    w.setInterfaceName("lab-wifi");
    w.setConnected(true);
    w.setBssid("fixture-a");
    w.setRssiDbm(-60);
    w.setNoiseDbm(-90);
    r.wifi({w}, 100);
    w.setBssid("fixture-b");
    const auto events = r.wifi({w}, 104);
    std::cout << "Eye Horus 2.0.0 RC15 - SYNTHETIC LAB DATA (no network traffic)\n";
    std::cout << "completed=" << first.completed + second.completed
              << " failed=" << first.failed + second.failed << '\n';
    for (const auto& e : events) {
        std::cout << "wifi " << e.kind;
        if (e.snr)
            std::cout << " snr_db=" << *e.snr;
        std::cout << '\n';
    }
    r.report(std::cout, "viewer");
    return events.size() == 1 ? 0 : 1;
}
int localWifi() {
    const auto samples = WifiTelemetry::collect();
    std::cout << "Local Wi-Fi backend: " << WifiTelemetry::backendName() << '\n';
    if (samples.empty()) {
        std::cout << "No local Wi-Fi readings available\n";
        return 3;
    }
    // Report metrics only; no SSID/BSSID or identifiers exported.
    for (const auto& w : samples) {
        const auto s = fromWifiSample(w, 1);
        std::cout << "connected=" << s.connected << " rssi=";
        if (s.rssi)
            std::cout << *s.rssi;
        else
            std::cout << "N/A";
        std::cout << " noise=";
        if (s.noise)
            std::cout << *s.noise;
        else
            std::cout << "N/A";
        std::cout << '\n';
    }
    return 0;
}
#ifndef _WIN32
// Find the bundled oasm.sh. Eye Horus never runs a security scanner; this
// helper only hands Docker/Git infrastructure work to the script, which
// clones and operates a local OASM on a machine the user controls.
std::string locateOasmScript(const char* argv0) {
    // An explicit override is authoritative: if it is set we use it, and if it
    // is unreadable we report not-found rather than silently pick another path.
    if (const char* env = std::getenv("EYE_HORUS_OASM_SCRIPT"); env && *env)
        return ::access(env, R_OK) == 0 ? std::string(env) : std::string();
    std::string exe;
    std::array<char, 4096> buf{};
    const auto n = ::readlink("/proc/self/exe", buf.data(), buf.size() - 1);
    if (n > 0)
        exe.assign(buf.data(), static_cast<std::size_t>(n));
    else if (argv0)
        exe = argv0;
    std::string dir = ".";
    if (const auto slash = exe.find_last_of('/'); slash != std::string::npos)
        dir = exe.substr(0, slash);
    std::vector<std::string> candidates{
        dir + "/oasm.sh",
        dir + "/scripts/oasm/oasm.sh",
        dir + "/../share/eye-horus/oasm.sh",
        dir + "/../scripts/oasm/oasm.sh",
        dir + "/../../scripts/oasm/oasm.sh",
        "/usr/share/eye-horus/oasm.sh",
        "/usr/local/share/eye-horus/oasm.sh",
    };
    for (const auto& path : candidates)
        if (::access(path.c_str(), R_OK) == 0)
            return path;
    return {};
}

int runOasmScript(int argc, char** argv) {
    const std::string script = locateOasmScript(argv[0]);
    if (script.empty()) {
        std::cerr << "Không tìm thấy oasm.sh. Đặt biến EYE_HORUS_OASM_SCRIPT tới đường dẫn "
                     "scripts/oasm/oasm.sh, hoặc chạy trực tiếp script đó.\n"
                     "oasm.sh not found. Set EYE_HORUS_OASM_SCRIPT to scripts/oasm/oasm.sh, or "
                     "run that script directly.\n";
        return 3;
    }
    std::vector<char*> args;
    args.push_back(const_cast<char*>("bash"));
    args.push_back(const_cast<char*>(script.c_str()));
    for (int i = 2; i < argc; ++i)
        args.push_back(argv[i]);
    args.push_back(nullptr);
    ::execvp("bash", args.data());
    std::cerr << "Eye Horus: cannot run bash for oasm.sh\n";
    return 1;
}
#endif
} // namespace
int main(int argc, char** argv) {
    try {
        // Preserve argv[0] for the embedded entry points and remove the mode flag.
        const auto runEmbedded = [&](int (*entry)(int, char**)) {
            std::vector<char*> args{argv[0]};
            for (int i = 2; i < argc; ++i)
                args.push_back(argv[i]);
            args.push_back(nullptr);
            return entry(argc - 1, args.data());
        };
        if (argc >= 2 && std::string(argv[1]) == "--check")
            return runEmbedded(eyeHorusCheckMain);
        if (argc >= 2 && std::string(argv[1]) == "--admin")
            return runEmbedded(eyeHorusAdminMain);
        if (argc >= 2 && std::string(argv[1]) == "--field")
            return runEmbedded(eyeHorusFieldMain);
        if (argc >= 2 && std::string(argv[1]) == "--oasm") {
#ifndef _WIN32
            return runOasmScript(argc, argv);
#else
            std::cerr << "--oasm khởi chạy OASM (Docker) chỉ hỗ trợ trên Linux/Kali.\n"
                         "--oasm (Docker-based OASM bring-up) runs on Linux/Kali only.\n";
            return 3;
#endif
        }
#ifdef EYE_HORUS_EMBEDDED_OPS
        if (argc >= 2 && std::string(argv[1]) == "--advisor")
            return runEmbedded(eyeHorusAdvisorMain);
        if (argc >= 2 && std::string(argv[1]) == "--asm")
            return runEmbedded(eyeHorusAsmMain);
        if (argc >= 2 && std::string(argv[1]) == "--evidence")
            return runEmbedded(eyeHorusEvidenceMain);
        if (argc >= 2 && std::string(argv[1]) == "--gui")
            return runEmbedded(eyeHorusWebMain);
        if (argc >= 2 && std::string(argv[1]) == "--hub")
            return runEmbedded(eyeHorusHubMain);
        if (argc >= 2 && std::string(argv[1]) == "--ransom")
            return runEmbedded(eyeHorusRansomMain);
        if (argc >= 2 && std::string(argv[1]) == "--report")
            return runEmbedded(eyeHorusReportMain);
        if (argc >= 2 && std::string(argv[1]) == "--scope")
            return runEmbedded(eyeHorusScopeMain);
        if (argc >= 2 && std::string(argv[1]) == "--audit")
            return runEmbedded(eyeHorusAuditMain);
#endif
        if (argc >= 2 && std::string(argv[1]) == "--ops") {
#ifdef EYE_HORUS_EMBEDDED_OPS
            return runEmbedded(eyeHorusOperationsMain);
#else
            std::cerr << "Core operations not built\n";
            return 3;
#endif
        }
        if (argc >= 2 && std::string(argv[1]) == "--dashboard") {
#ifdef EYE_HORUS_EMBEDDED_DASHBOARD
            return runEmbedded(eyeHorusDashboardMain);
#else
            std::cerr << "FTXUI dashboard not built; configure Full mode\n";
            return 3;
#endif
        }

        if (argc == 2) {
            const std::string arg = argv[1];
            if (arg == "--demo")
                return demo();
            if (arg == "--wifi-local")
                return localWifi();
            if (arg == "--version") {
                std::cout << "Eye Horus 2.0.0 RC15\n";
                return 0;
            }
        }
#ifdef EYE_HORUS_PERSISTENCE
        if (argc == 2 && std::string(argv[1]) == "--capture-backend") {
            std::cout << (liveLayer2Available() ? "libpcap/Npcap SDK backend compiled"
                                                : "live capture unavailable")
                      << '\n';
            return liveLayer2Available() ? 0 : 3;
        }
        if (argc == 6 && std::string(argv[1]) == "--mac-live") {
            const std::string duration = argv[5];
            unsigned seconds = 0;
            const auto parsed =
                std::from_chars(duration.data(), duration.data() + duration.size(), seconds);
            if (parsed.ec != std::errc{} || parsed.ptr != duration.data() + duration.size())
                throw std::invalid_argument("duration required");
            const auto rows = collectLiveLayer2(argv[3], argv[4], seconds);
            PersistentStore db(argv[2]);
            db.saveEvidence(rows, importTime());
            std::cout << "Imported " << rows.size()
                      << " local discovery metadata rows; no verified identity\n";
            return 0;
        }
        if (argc == 5 && std::string(argv[1]) == "--mac-neighbors") {
            const std::string ix = argv[3];
            unsigned index = 0;
            auto r = std::from_chars(ix.data(), ix.data() + ix.size(), index);
            if (r.ec != std::errc{} || r.ptr != ix.data() + ix.size() || !index)
                throw std::invalid_argument("interface index required");
            const auto rows = localNeighbors(index, argv[4]);
            PersistentStore db(argv[2]);
            db.saveEvidence(rows, importTime());
            std::cout << "Imported " << rows.size()
                      << " local cached records; no active network probing\n";
            return 0;
        }
        if (argc == 7 && std::string(argv[1]) == "--identity-profile") {
            PersistentStore db(argv[2], true);
            db.profileIdentity(std::cout, argv[3], argv[4], argv[5], argv[6]);
            return 0;
        }
        if (argc == 5 && std::string(argv[1]) == "--topology-candidates") {
            PersistentStore db(argv[2], true);
            db.topologyCandidates(std::cout, argv[3], argv[4]);
            return 0;
        }
        if (argc == 5 && std::string(argv[1]) == "--identity") {
            PersistentStore db(argv[2], true);
            db.identityReport(std::cout, argv[3], argv[4]);
            return 0;
        }
        if (argc == 3 && std::string(argv[1]) == "--restore-db") {
            PersistentStore db(argv[2], true);
            const auto id = db.latestCheckpoint();
            if (!id)
                throw std::runtime_error("no runtime checkpoint");
            Runtime r(db.loadRun(*id), 4, 256);
            std::cout << "Restored checkpoint " << *id << " (historical, no live health claim)\n";
            std::cout << "wifi_baselines=" << r.checkpoint().wifiBaseline.size() << '\n';
            r.report(std::cout, "viewer");
            return 0;
        }
        if (argc == 5 && std::string(argv[1]) == "--checkpoint-replay") {
            PersistentStore db(argv[3]);
            std::optional<ServiceSnapshot> saved;
            const auto id = db.latestCheckpoint();
            if (id)
                saved = db.loadRun(*id);
            return replayFile(
                argv[2], std::cout,
                [&](const Runtime& r) { db.saveCheckpoint(argv[4], importTime(), r.checkpoint()); },
                saved ? &*saved : nullptr);
        }
        if (argc == 5 && std::string(argv[1]) == "--continuous-replay") {
            PersistentStore db(argv[3]);
            std::optional<ServiceSnapshot> saved;
            const auto id = db.latestCheckpoint();
            if (id) {
                if (*id != argv[4])
                    throw std::invalid_argument("use latest checkpoint ID for continuous replay");
                saved = db.loadRun(*id);
            }
            return replayFile(argv[2], std::cout, {}, saved ? &*saved : nullptr,
                              [&](const Runtime& r) {
                                  db.saveCheckpoint(argv[4], importTime(), r.checkpoint(), true);
                              });
        }
        if (argc == 3 && std::string(argv[1]) == "--wifi-checkpoint") {
            PersistentStore db(argv[2]);
            const auto id = db.latestCheckpoint();
            if (!id)
                throw std::runtime_error("runtime checkpoint required");
            Runtime r(db.loadRun(*id), 4, 256);
            const auto samples = WifiTelemetry::collect();
            if (samples.empty()) {
                std::cout << "No local Wi-Fi observations; checkpoint unchanged\n";
                return 3;
            }
            const auto utc = importTime();
            const auto events = r.wifi(samples, utc);
            db.saveCheckpoint(*id, utc, r.checkpoint(), true);
            for (const auto& e : events)
                std::cout << "wifi " << e.kind << '\n';
            std::cout << "Wi-Fi baseline saved; no SSID or packet content exported\n";
            return 0;
        }
        if (argc == 5 && std::string(argv[1]) == "--mac-pcap") {
            const auto rows = captureEvidence(argv[4], argv[3]);
            PersistentStore db(argv[2]);
            db.saveEvidence(rows, importTime());
            std::cout << "Imported " << rows.size()
                      << " unique metadata records; not verified identities\n";
            return 0;
        }
        if (argc == 5 && std::string(argv[1]) == "--mac-cache") {
            const auto rows = readLocalArpCache(argv[3], argv[4]);
            PersistentStore db(argv[2]);
            db.saveEvidence(rows, importTime());
            std::cout << "Imported " << rows.size()
                      << " cached local ARP records; no active probing\n";
            return 0;
        }
        if (argc == 4 && std::string(argv[1]) == "--mac-import") {
            const auto rows = importEvidence(argv[3]);
            PersistentStore db(argv[2]);
            db.saveEvidence(rows, importTime());
            std::cout << "Imported " << rows.size() << " declared metadata records\n";
            return 0;
        }
        if (argc == 3 && std::string(argv[1]) == "--mac-list") {
            PersistentStore db(argv[2], true);
            db.macReport(std::cout);
            return 0;
        }
        if (argc == 3 && std::string(argv[1]) == "--db-report") {
            PersistentStore db(argv[2], true);
            db.report(std::cout);
            return 0;
        }
        if (argc == 5 && std::string(argv[1]) == "--replay-db")
            return replayFile(argv[2], std::cout, [&](const Runtime& r) {
                PersistentStore db(argv[3]);
                db.saveRun(argv[4], "offline-replay", importTime(), r.service());
            });
#ifdef EYE_HORUS_CORE_BRIDGE
        if (argc == 7 && std::string(argv[1]) == "--core-monitor") {
            const auto number = [](const std::string& text) {
                unsigned n = 0;
                const auto p = std::from_chars(text.data(), text.data() + text.size(), n);
                if (p.ec != std::errc{} || p.ptr != text.data() + text.size())
                    throw std::invalid_argument("invalid bounded session parameter");
                return n;
            };
            return monitorCoreCheckpoints(argv[2], argv[3], argv[4], number(argv[5]),
                                          number(argv[6]), std::cout);
        }
        if (argc == 5 && std::string(argv[1]) == "--core-snapshot")
            return importCoreSnapshot(argv[2], argv[3], argv[4], std::cout);
        if (argc == 5 && std::string(argv[1]) == "--core-import")
            return importCore(argv[2], argv[3], argv[4], std::cout);
#endif
#endif
        if (argc == 3 && std::string(argv[1]) == "--replay")
            return replayFile(argv[2], std::cout);
        if (argc == 3 && std::string(argv[1]) == "--inspect-pcap")
            return netops::PcapInspector::inspectFile(argv[2], std::cout) ? 0 : 2;
        std::cout << "Eye Horus RC15 local application\nUsage: eye_horus --demo | --replay "
                     "<TSV> | --wifi-local | --inspect-pcap <authorized file> | --version\nNo "
                     "remote listener. Demo is synthetic.\n  --check --help (offline diagnosis)\n  "
                     "--admin --help (synthetic management)\n  --field --help (Wi-Fi survey, lab "
                     "capture, physical link map)\n";
#ifndef _WIN32
        std::cout << "  --oasm up|status|key|down (clone and run a local OASM for real scans; "
                     "Linux/Kali)\n";
#endif
#ifdef EYE_HORUS_EMBEDDED_OPS
        std::cout << "  --gui [--help] (graphical interface in the browser)\n";
        std::cout << "  --report [--help] (reports as PDF, HTML, JSON or CSV)\n";
        std::cout << "  --hub --help (Zabbix, Prometheus, Checkmk, OpManager and assets joined)\n";
        std::cout << "  --asm --help (native attack-surface scanning with real scanners)\n";
        std::cout << "  --scope --help (what may be scanned)\n  --audit --help (who scanned "
                     "what, and when)\n";
        std::cout << "  --ransom --help (trace ransomware such as LockBit in the local network)\n";
        std::cout << "  --evidence --help (incident evidence that can be checked later)\n";
        std::cout << "  --ops --help (Core operations)\n  --advisor --help (security tool "
                     "assistant)\n";
#endif
#ifdef EYE_HORUS_EMBEDDED_DASHBOARD
        std::cout << "  --dashboard [--data-dir PATH] (FTXUI)\n";
#else
        std::cout << "  Dashboard unavailable in this build; use Full mode.\n";
#endif
#ifdef EYE_HORUS_PERSISTENCE
        std::cout
            << "  --mac-pcap <DB> <scope> <authorized capture>\n  --mac-import <DB> <TSV>\n  "
               "--mac-cache <DB> <local Linux interface> <scope>\n  --mac-list <DB>\n  "
               "--capture-backend\n  --mac-live <DB> <authorized local Ethernet interface> <scope> "
               "<seconds 1-10>\n  --mac-neighbors <DB> <local interface index> <scope>\n  "
               "--topology-candidates <DB> <scope> <VLAN>\n  --identity <DB> <scope> <VLAN>\n  "
               "--identity-profile <DB> <run> <device> <scope> <VLAN>\n  --checkpoint-replay <TSV> "
               "<DB> <new run>\n  --restore-db <DB>\n  --continuous-replay <TSV> <DB> <checkpoint> "
               "(commit each completed cycle)\n  --wifi-checkpoint <DB> (local Wi-Fi baseline "
               "only)\n  --replay-db <TSV> <DB> <run>\n  --db-report <DB>\n";
#ifdef EYE_HORUS_CORE_BRIDGE
        std::cout << "  --core-import <CSV directory> <DB> <run> (offline archived data)\n  "
                     "--core-snapshot <offline CSV copy> <DB> <run> (Core build only)\n  "
                     "--core-monitor <approved local Core data directory> <DB> <run> <interval> "
                     "<cycles> (Core build only, bounded)\n";
#endif
#else
        std::cout << "SQLite persistence not built\n";
#endif
        return argc == 1 || (argc == 2 && std::string(argv[1]) == "--help") ? 0 : 2;
    } catch (const std::exception& e) {
        std::cerr << "Eye Horus: " << e.what() << '\n';
        return 1;
    }
}
