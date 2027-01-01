#include "AppController.h"
#include "Dashboard.h"
#include "MacResolver.h"
#include "NetworkDiagnostics.h"
#include "NetworkOperations.h"
#include "PcapInspector.h"
#include "RFRegisterReader.h"
#include "SimulationMonitor.h"
#include "Types.h"
#include "WifiTelemetry.h"

#include <chrono>
#include <exception>
#include <filesystem>
#include <iostream>
#include <memory>
#include <string>
#include <system_error>
#include <utility>

namespace {

constexpr int kMaxDataDirSearchDepth = 6;

std::string findDataDirFromBase(const std::filesystem::path& startDir) {
    try {
        std::filesystem::path current = startDir;
        for (int depth = 0; depth < kMaxDataDirSearchDepth && !current.empty(); ++depth) {
            const std::filesystem::path candidate = current / "data";
            if (std::filesystem::is_regular_file(candidate / "devices.csv")) {
                return candidate.string();
            }
            const std::filesystem::path parent = current.parent_path();
            if (parent == current) {
                break;
            }
            current = parent;
        }
    } catch (const std::filesystem::filesystem_error&) {
        return {};
    }
    return {};
}

std::string resolveDefaultDataDir(const char* argv0) {
    try {
        const std::string fromCwd = findDataDirFromBase(std::filesystem::current_path());
        if (!fromCwd.empty()) {
            return fromCwd;
        }
    } catch (const std::filesystem::filesystem_error&) {
    }
    if (argv0 != nullptr && argv0[0] != '\0') {
        try {
            const std::filesystem::path argPath(argv0);
            if (argPath.has_parent_path()) {
                const std::filesystem::path exePath = std::filesystem::weakly_canonical(argPath);
                if (exePath.has_parent_path()) {
                    const std::string fromExe = findDataDirFromBase(exePath.parent_path());
                    if (!fromExe.empty()) {
                        return fromExe;
                    }
                }
            }
        } catch (const std::filesystem::filesystem_error&) {
        }
    }
    return "data";
}

void printUsage() {
    std::cout
        << "Eye Horus 2.0.0 RC15\n"
        << "Usage: eye_horus --dashboard [options] (legacy netmonitor also supported)\n\n"
        << "Options:\n"
        << "  -h, --help             Show this help message\n"
        << "  -v, --version          Print version information\n"
        << "  --data-dir <path>      Directory for CSV files (default: data)\n"
        << "  --smoke                Run non-interactive check using SimulationMonitor\n"
        << "  --wifi                 Show local Wi-Fi telemetry\n"
        << "  --mac <IPv4>           Look up an on-link MAC address\n"
        << "  --rf                   Show local hardware and RF support\n"
        << "  --rf-snapshot <path>   Import a matching vendor register export\n"
        << "  --network-info         Local interface, CIDR, DNS and route inventory\n"
        << "  --route <IPv4>         Diagnostic route lookup (not traceroute)\n"
        << "  --discover <CIDR>     Discover explicit authorized local IPv4 scope (<=1024 hosts)\n"
        << "  --capture-interfaces  List available capture interfaces\n"
        << "  --capture <name>      5 seconds of passive header metadata\n"
        << "  --history <IP:port>    30-day TCP service sample SLI and alert state\n"
        << "  --inspect-pcap <file>  Layer-by-layer metadata from classic PCAP\n"
        << "  --dns-check <IPv4:name> Query one configured DNS resolver\n"
        << "  --trace <IPv4>        Bounded TTL trace to local destination\n"
        << "  --topology-import <file> Import read-only SNMP topology evidence\n"
        << "  --traffic-sample <name> Capture and journal one 5-second window\n"
        << "  --traffic-watch <name> Journal up to 60 consecutive windows\n"
        << "  --traffic-history <name> Read stored traffic windows\n"
        << "  --counter-interfaces  List OS counter interfaces\n"
        << "  --counter-sample <name> Store one RX/TX counter window\n"
        << "  --counter-watch <name> Store up to 60 RX/TX windows\n";
}

// Thu muc tam, tu xoa: du lieu gia lap cua --smoke khong duoc lan vao nhat ky that.
class ScratchDirectory {
private:
    std::filesystem::path path_;

public:
    ScratchDirectory()
        : path_(std::filesystem::temp_directory_path() /
                ("eye-horus-smoke-" +
                 std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))) {
        std::filesystem::create_directory(path_);
    }
    ~ScratchDirectory() {
        std::error_code ignored;
        std::filesystem::remove_all(path_, ignored);
    }
    ScratchDirectory(const ScratchDirectory&) = delete;
    ScratchDirectory& operator=(const ScratchDirectory&) = delete;
    std::string string() const {
        return path_.string();
    }
};

int runSmokeCheck() {
    const ScratchDirectory scratch;
    auto pingSim = std::make_unique<SimulationMonitor>();
    auto tcpSim = std::make_unique<SimulationMonitor>();

    pingSim->setResponseForIp("192.168.1.1",
                              ProbeResult("192.168.1.1", 0, Protocol::Icmp, ProbeStatus::Responding,
                                          4.2, currentIsoTimestamp()));
    pingSim->setResponseForIp("192.168.1.250",
                              ProbeResult("192.168.1.250", 0, Protocol::Icmp, ProbeStatus::Timeout,
                                          -1.0, currentIsoTimestamp(), "Timed out"));
    tcpSim->setResponseForTarget("192.168.1.1", 80,
                                 ProbeResult("192.168.1.1", 80, Protocol::Tcp,
                                             ProbeStatus::Responding, 6.5, currentIsoTimestamp()));

    AppController controller(std::move(pingSim), std::move(tcpSim), scratch.string(), 3);
    controller.addDevice("Gateway", "192.168.1.1", {80}, true, "Primary router");
    controller.addDevice("OfflineNode", "192.168.1.250", {}, true, "Simulated timeout host");

    for (int cycle = 0; cycle < 3; ++cycle) {
        if (!controller.startProbeCycle()) {
            std::cerr << "Smoke check failed: could not start probe cycle.\n";
            return 1;
        }
        controller.waitForBackgroundTask();
    }

    const AppSnapshot snap = controller.getSnapshot();
    const NetworkStats& stats = snap.getStats();
    const bool ok = stats.getTotalDevices() == 2 && stats.getOnlineCount() == 1 &&
                    stats.getOfflineCount() == 1 && !snap.getAlerts().empty();

    std::cout << "Smoke check " << (ok ? "PASSED" : "FAILED")
              << ": devices=" << stats.getTotalDevices() << ", online=" << stats.getOnlineCount()
              << ", offline=" << stats.getOfflineCount() << ", alerts=" << snap.getAlerts().size()
              << "\n";
    return ok ? 0 : 1;
}

} // namespace

#ifdef EYE_HORUS_EMBEDDED_ENTRY
int eyeHorusDashboardMain(int argc, char* argv[]) {
#else
int main(int argc, char* argv[]) {
#endif
    std::string dataDir;
    bool customDataDir = false;
    bool smokeMode = false;
    bool wifiMode = false;
    bool rfMode = false;
    bool networkMode = false;
    bool captureListMode = false;
    bool counterListMode = false;
    std::string operationsMode;
    std::string operationsArgument;
    std::string macTarget;
    std::string rfSnapshot;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            printUsage();
            return 0;
        }
        if (arg == "-v" || arg == "--version") {
            std::cout << "Eye Horus 2.0.0 RC15\n";
            return 0;
        }
        if (arg == "--smoke") {
            smokeMode = true;
            continue;
        }
        if (arg == "--network-info") {
            networkMode = true;
            continue;
        }
        if (arg == "--counter-interfaces") {
            counterListMode = true;
            continue;
        }
        if (arg == "--capture-interfaces") {
            captureListMode = true;
            continue;
        }
        if (arg == "--route" || arg == "--discover" || arg == "--capture" || arg == "--history" ||
            arg == "--inspect-pcap" || arg == "--dns-check" || arg == "--trace" ||
            arg == "--topology-import" || arg == "--traffic-sample" || arg == "--traffic-watch" ||
            arg == "--traffic-history" || arg == "--counter-sample" || arg == "--counter-watch") {
            if (!operationsMode.empty() || i + 1 >= argc || argv[i + 1][0] == '\0' ||
                argv[i + 1][0] == '-') {
                std::cerr << "Choose one diagnostic operation and supply its argument\n";
                return 1;
            }
            operationsMode = arg;
            operationsArgument = argv[++i];
            continue;
        }
        if (arg == "--wifi") {
            wifiMode = true;
            continue;
        }
        if (arg == "--rf") {
            rfMode = true;
            continue;
        }
        if (arg == "--mac" || arg == "--rf-snapshot") {
            if (i + 1 >= argc || argv[i + 1][0] == '\0' || argv[i + 1][0] == '-') {
                std::cerr << "Missing value for " << arg << '\n';
                return 1;
            }
            if (arg == "--mac") {
                macTarget = argv[++i];
            } else {
                rfSnapshot = argv[++i];
                rfMode = true;
            }
            continue;
        }
        if (arg == "--data-dir") {
            if (i + 1 >= argc || argv[i + 1][0] == '\0' || argv[i + 1][0] == '-') {
                std::cerr << "Missing value for --data-dir\n";
                printUsage();
                return 1;
            }
            dataDir = argv[++i];
            customDataDir = true;
            continue;
        }
        std::cerr << "Unknown option: " << arg << "\n";
        printUsage();
        return 1;
    }

    if (!customDataDir) {
        dataDir = resolveDefaultDataDir(argc > 0 ? argv[0] : nullptr);
    }

    try {
        const int modes = static_cast<int>(smokeMode) + static_cast<int>(wifiMode) +
                          static_cast<int>(rfMode) + static_cast<int>(!macTarget.empty()) +
                          static_cast<int>(networkMode) + static_cast<int>(captureListMode) +
                          static_cast<int>(!operationsMode.empty()) +
                          static_cast<int>(counterListMode);
        if (modes > 1) {
            std::cerr << "Choose one diagnostic mode at a time.\n";
            return 1;
        }
        if (networkMode) {
            for (const auto& line : netops::NetworkEnvironment::collect().describe()) {
                std::cout << line << '\n';
            }
            return 0;
        }
        if (counterListMode) {
            const auto names = netops::TrafficCounters::interfaces();
            for (const auto& name : names) {
                std::cout << name << '\n';
            }
            return names.empty() ? 2 : 0;
        }
        if (captureListMode) {
            const auto names = netops::PacketTelemetry::interfaces();
            if (names.empty()) {
                std::cerr << "No capture interface/backend available\n";
                return 2;
            }
            for (const auto& name : names) {
                std::cout << name << '\n';
            }
            return 0;
        }
        if (operationsMode == "--inspect-pcap") {
            return netops::PcapInspector::inspectFile(operationsArgument, std::cout) ? 0 : 2;
        }
        if (operationsMode == "--trace" || operationsMode == "--topology-import" ||
            operationsMode == "--dns-check") {
            const auto colon = operationsArgument.find(':');
            if (operationsMode == "--dns-check" && colon == std::string::npos) {
                std::cerr << "Expected resolver IPv4:name\n";
                return 1;
            }
            const auto result =
                operationsMode == "--trace" ? netops::NetworkDiagnostics::trace(operationsArgument)
                : operationsMode == "--topology-import"
                    ? netops::NetworkDiagnostics::importSnmpTopology(operationsArgument)
                    : netops::NetworkDiagnostics::dnsCheck(operationsArgument.substr(0, colon),
                                                           operationsArgument.substr(colon + 1));
            for (const auto& line : result.lines()) {
                std::cout << line << '\n';
            }
            return result.ok() ? 0 : 2;
        }
        if (operationsMode == "--counter-sample" || operationsMode == "--counter-watch") {
            if (!netops::OperationsJournal::supported()) {
                std::cerr << "SQLite unavailable\n";
                return 2;
            }
            const unsigned windows = operationsMode == "--counter-watch" ? 60U : 1U;
            for (unsigned i = 0; i < windows; ++i) {
                const auto window = netops::TrafficCounters::sample(operationsArgument);
                const auto error =
                    netops::OperationsJournal::recordCounters(dataDir, operationsArgument, window);
                for (const auto& line : window.describe()) {
                    std::cout << line << '\n';
                }
                if (!error.empty()) {
                    std::cerr << error << '\n';
                    return 2;
                }
                std::cout << "Stored counter window " << i + 1 << "/" << windows << std::endl;
            }
            return 0;
        }
        if (operationsMode == "--traffic-sample" || operationsMode == "--traffic-watch") {
            if (!netops::OperationsJournal::supported()) {
                std::cerr << "SQLite unavailable\n";
                return 2;
            }
            const unsigned windows = operationsMode == "--traffic-watch" ? 60U : 1U;
            for (unsigned i = 0; i < windows; ++i) {
                const auto report = netops::PacketTelemetry::capture(operationsArgument);
                const auto error =
                    netops::OperationsJournal::recordTraffic(dataDir, operationsArgument, report);
                for (const auto& line : report.describe()) {
                    std::cout << line << '\n';
                }
                if (!error.empty()) {
                    std::cerr << error << '\n';
                    return 2;
                }
                std::cout << "Stored window " << i + 1 << "/" << windows << std::endl;
            }
            return 0;
        }
        if (operationsMode == "--traffic-history") {
            for (const auto& line :
                 netops::OperationsJournal::trafficHistory(dataDir, operationsArgument)) {
                std::cout << line << '\n';
            }
            return netops::OperationsJournal::supported() ? 0 : 2;
        }
        if (operationsMode == "--capture") {
            const auto report = netops::PacketTelemetry::capture(operationsArgument);
            for (const auto& line : report.describe()) {
                std::cout << line << '\n';
            }
            return report.error().empty() ? 0 : 2;
        }
        if (operationsMode == "--route") {
            if (!netops::Cidr::address(operationsArgument)) {
                std::cerr << "Invalid IPv4 address\n";
                return 1;
            }
            const auto route = netops::NetworkEnvironment::collect().bestRoute(operationsArgument);
            if (!route) {
                std::cerr << "No matching observed route\n";
                return 2;
            }
            std::cout << route->network().text() << " via "
                      << (route->gateway().empty() ? "on-link" : route->gateway()) << " dev "
                      << route->interfaceName() << " metric " << route->metric()
                      << " (diagnostic only; not actual hop trace)\n";
            return 0;
        }
        if (operationsMode == "--history") {
            const auto split = operationsArgument.find(':');
            const auto ip = operationsArgument.substr(0, split);
            const auto portText =
                split == std::string::npos ? "" : operationsArgument.substr(split + 1);
            if (!netops::Cidr::address(ip) || portText.empty() || portText.size() > 5 ||
                portText.find_first_not_of("0123456789") != std::string::npos) {
                std::cerr << "Expected IPv4:TCP-port\n";
                return 1;
            }
            const auto port = std::stoul(portText);
            if (port == 0 || port > 65535) {
                std::cerr << "Invalid TCP port\n";
                return 1;
            }
            for (const auto& line : netops::OperationsJournal::report(
                     dataDir, ip, {static_cast<std::uint16_t>(port)})) {
                std::cout << line << '\n';
            }
            return netops::OperationsJournal::supported() ? 0 : 2;
        }
        if (operationsMode == "--discover") {
            const auto cidr = netops::Cidr::parse(operationsArgument);
            if (!cidr || !netops::NetworkEnvironment::collect().allowedDiscovery(*cidr)) {
                std::cerr << "Select an authorized observed local CIDR of <=1024 hosts\n";
                return 1;
            }
            AppController controller(dataDir);
            if (!controller.loadInitialData() || !controller.startLanDiscovery(cidr->text())) {
                std::cerr << controller.getSnapshot().getStatusMessage() << '\n';
                return 2;
            }
            controller.waitForBackgroundTask();
            const auto snap = controller.getSnapshot();
            std::cout << snap.getStatusMessage() << '\n';
            // CLI discovery does not write device configuration implicitly.
            return snap.getStatusMessage().find("Discovery complete:") == 0 ? 0 : 2;
        }
        if (wifiMode) {
            std::cout << "Wi-Fi backend: " << WifiTelemetry::backendName() << '\n';
            const auto samples = WifiTelemetry::collect();
            if (samples.empty()) {
                std::cout << "No readable local Wi-Fi adapter or access restricted.\n";
            }
            for (const auto& sample : samples) {
                std::cout << WifiTelemetry::formatSample(sample) << '\n';
            }
            return 0;
        }
        if (!macTarget.empty()) {
            const auto result = MacResolver::resolve(macTarget);
            if (result.found()) {
                std::cout << macTarget << " -> " << result.address() << " [" << result.source()
                          << "]\n";
                return 0;
            }
            std::cerr << macTarget << ": " << result.message() << '\n';
            return 2;
        }
        if (rfMode) {
            rfdiag::RFRegisterReader reader;
            if (!rfSnapshot.empty()) {
                reader.addSnapshotFile(rfSnapshot);
            }
            const auto lines = reader.describeLocal();
            if (lines.empty()) {
                std::cout << "No readable local Wi-Fi adapter. No RF registers read.\n";
            }
            for (const auto& line : lines) {
                std::cout << line << '\n';
            }
            return 0;
        }
        if (smokeMode) {
            return runSmokeCheck();
        }

        AppController controller(dataDir);
        if (!controller.loadInitialData()) {
            std::cerr << "Warning: " << controller.getSnapshot().getStatusMessage() << "\n";
        } else if (!std::filesystem::exists(std::filesystem::path(controller.getDataDir()) /
                                            "devices.csv")) {
            std::cerr << "Warning: devices.csv not found in " << controller.getDataDir()
                      << " (starting with 0 devices).\n";
        }
        Dashboard dashboard(controller);
        return dashboard.run();
    } catch (const std::exception& ex) {
        std::cerr << "Fatal error: " << ex.what() << "\n";
        return 1;
    }
}
