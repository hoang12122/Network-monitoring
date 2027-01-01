#include "NetworkOperations.h"
#include "OperationsRuntime.h"
#include "PcapInspector.h"
#include "SnmpMonitor.h"
#include <chrono>
#include <csignal>
#include <iostream>
#include <stdexcept>
#include <thread>
namespace {
volatile std::sig_atomic_t stopped = 0;
void stopSignal(int) {
    stopped = 1;
}
unsigned number(const std::string& s, unsigned max) {
    if (s.empty() || s.size() > 10 || s.find_first_not_of("0123456789") != std::string::npos)
        throw std::invalid_argument("Invalid numeric option");
    auto n = std::stoull(s);
    if (n > max)
        throw std::invalid_argument("Numeric option out of range");
    return static_cast<unsigned>(n);
}
} // namespace
#ifdef EYE_HORUS_EMBEDDED_ENTRY
int eyeHorusOperationsMain(int argc, char** argv) {
    try {
#else
int main(int argc, char** argv) {
    try {
#endif
        std::string mode, argument, dir = "data", oui, notify, snmpTarget, version = "3";
        unsigned interval = 10, cycles = 0, cpu = 0, ram = 0, iface = 0;
        bool includeIp = false;
        auto value = [&](int& i) {
            if (i + 1 >= argc)
                throw std::invalid_argument("Option value missing");
            return std::string(argv[++i]);
        };
        for (int i = 1; i < argc; ++i) {
            std::string a = argv[i];
            if (a == "--version") {
                std::cout << "Eye Horus 2.0.0 RC14 Unified\n";
                return 0;
            }
            if (a == "--help") {
                std::cout
                    << "Eye Horus 2.0.0 RC14 Unified | eye_horus --ops --poll --interval 10 "
                       "[--cycles N] [--data-dir PATH] [--notify telegram|discord|slack] "
                       "[--include-ip]\n--neighbors [--oui PATH]\n--reverse IP\n--snmp IP "
                       "[--snmp-version 1|2c|3] [--cpu-index N --ram-index N --if-index "
                       "N]\n--trap-local PORT\n--snmp-history IP [--data-dir PATH]\n--inspect-pcap "
                       "FILE\n--poll ... [--snmp-target IP --cpu-index N --ram-index N]\n";
                return 0;
            }
            if (a == "--poll" || a == "--neighbors" || a == "--reverse" || a == "--snmp" ||
                a == "--trap-local" || a == "--snmp-history" || a == "--inspect-pcap") {
                if (!mode.empty())
                    throw std::invalid_argument("Select one mode");
                mode = a;
                if (a != "--poll" && a != "--neighbors")
                    argument = value(i);
            } else if (a == "--interval")
                interval = number(value(i), 3600);
            else if (a == "--cycles")
                cycles = number(value(i), 1000000);
            else if (a == "--data-dir")
                dir = value(i);
            else if (a == "--oui")
                oui = value(i);
            else if (a == "--notify")
                notify = value(i);
            else if (a == "--include-ip")
                includeIp = true;
            else if (a == "--snmp-target")
                snmpTarget = value(i);
            else if (a == "--snmp-version")
                version = value(i);
            else if (a == "--cpu-index")
                cpu = number(value(i), 2147483647);
            else if (a == "--ram-index")
                ram = number(value(i), 2147483647);
            else if (a == "--if-index")
                iface = number(value(i), 2147483647);
            else
                throw std::invalid_argument("Unknown option");
        }
        if (mode == "--inspect-pcap")
            return netops::PcapInspector::inspectFile(argument, std::cout) ? 0 : 2;
        if (mode == "--snmp-history") {
            const auto result = netops::OperationsJournal::querySnmpHealthHistory(dir, argument);
            auto& out = (result.exitCode() == 1 || result.exitCode() == 2) ? std::cerr : std::cout;
            for (const auto& row : result.lines)
                out << row << '\n';
            return result.exitCode();
        }
        if (mode == "--neighbors") {
            std::map<std::string, std::string> map;
            if (!oui.empty())
                map = netops::NeighborInventory::loadOui(oui);
            for (const auto& n : netops::NeighborInventory::collect())
                std::cout << n.ip() << ' ' << n.mac() << ' ' << n.interfaceName() << ' '
                          << netops::NeighborInventory::vendor(n.mac(), map) << '\n';
            std::cout << "Cache observations only; absence is not proof of offline.\n";
            return 0;
        }
        if (mode == "--reverse") {
            auto n = netops::NeighborInventory::reverseName(argument);
            if (n)
                std::cout << *n << '\n';
            return n ? 0 : 2;
        }
        if (mode == "--trap-local") {
            const auto s = netops::SnmpTrapListener::receiveLocal(
                static_cast<unsigned short>(number(argument, 65535)), 10000);
            if (s)
                std::cout << "UNVERIFIED notification: " << s->describe() << '\n';
            return s ? 0 : 2;
        }
        if (mode == "--snmp") {
            if (!netops::nativeSnmpSupported()) {
                std::cerr << "Net-SNMP backend unavailable\n";
                return 2;
            }
            auto v = version == "1"    ? netops::SnmpVersion::V1
                     : version == "2c" ? netops::SnmpVersion::V2c
                                       : netops::SnmpVersion::V3;
            if (version != "1" && version != "2c" && version != "3")
                throw std::invalid_argument("Invalid SNMP version");
            netops::SnmpMonitor monitor(netops::SnmpProfile(argument, v, cpu, ram, iface),
                                        netops::makeNativeSnmpBackend());
            const auto r = monitor.poll();
            std::cout << probeStatusToString(r.status()) << ' ' << r.systemName() << '\n';
            for (auto m : {netops::SnmpMetric::UptimeTicks, netops::SnmpMetric::CpuPercent,
                           netops::SnmpMetric::MemoryUnits, netops::SnmpMetric::MemorySize,
                           netops::SnmpMetric::MemoryUsed, netops::SnmpMetric::InOctets,
                           netops::SnmpMetric::OutOctets}) {
                const auto v = r.value(m);
                std::cout << static_cast<int>(m) << ": " << (v ? std::to_string(*v) : "N/A")
                          << '\n';
            }
            return r.status() == ProbeStatus::Responding ? 0 : 2;
        }
        if (mode != "--poll" || interval == 0)
            throw std::invalid_argument("Use --help for options");
        std::optional<netops::NotificationProvider> provider;
        if (notify == "telegram")
            provider = netops::NotificationProvider::Telegram;
        else if (notify == "discord")
            provider = netops::NotificationProvider::Discord;
        else if (notify == "slack")
            provider = netops::NotificationProvider::Slack;
        else if (!notify.empty())
            throw std::invalid_argument("Unknown notification provider");
        if (provider && !netops::WebhookNotifier::supported())
            throw std::runtime_error("HTTPS backend unavailable");
        AppController controller(dir);
        if (!controller.loadInitialData())
            throw std::runtime_error("Cannot load configuration");
        const auto snapshot = controller.getSnapshot();
        bool enabled = false;
        for (const auto& d : snapshot.getDevices())
            enabled = enabled || d.isEnabled();
        if (!enabled)
            throw std::runtime_error("No enabled configured devices");
        if (!snmpTarget.empty()) {
            if (version != "3" || !netops::nativeSnmpSupported() ||
                !netops::OperationsJournal::supported())
                throw std::runtime_error(
                    "SNMPv3 backend and SQLite required for background health polling");
            if (!controller.configureSnmp(
                    netops::SnmpProfile(snmpTarget, netops::SnmpVersion::V3, cpu, ram, iface),
                    netops::makeNativeSnmpBackend()))
                throw std::runtime_error("SNMP profile requires an enabled configured device");
        }
        std::signal(SIGINT, stopSignal);
        std::signal(SIGTERM, stopSignal);
        netops::PollingSession polling(controller);
        polling.start(interval, cycles, [&](const auto& e) {
            std::cout << netops::WebhookNotifier::message(e, true) << '\n';
            if (provider && !netops::WebhookNotifier::send(*provider, e, includeIp))
                std::cerr << "Notification failed (no secret logged)\n";
        });
        while (!stopped && (!cycles || polling.completed() < cycles)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            if (!polling.error().empty()) {
                std::cerr << "Polling error\n";
                break;
            }
        }
        if (stopped) {
            controller.cancelActiveOperation();
        }
        polling.stop();
        std::cout << "Completed cycles: " << polling.completed()
                  << "; failed CSV saves: " << polling.failedSaves() << '\n';
        return polling.failedSaves() || !polling.error().empty() ? 2 : 0;
    } catch (const std::exception& ex) {
        std::cerr << ex.what() << '\n';
        return 1;
    }
}
