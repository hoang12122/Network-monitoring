#include "Dashboard.h"

#include "Types.h"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <ftxui/component/component.hpp>
#include <ftxui/component/event.hpp>
#include <ftxui/component/screen_interactive.hpp>
#include <ftxui/dom/elements.hpp>
#include <ftxui/screen/color.hpp>

namespace {

std::string formatRtt(double rttMs) {
    if (rttMs < 0.0) {
        return "N/A";
    }
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(1) << rttMs << " ms";
    return oss.str();
}

std::string formatRate(double ratePercent) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(1) << ratePercent << "%";
    return oss.str();
}

std::string formatPorts(const std::vector<std::uint16_t>& ports) {
    if (ports.empty()) {
        return "-";
    }
    std::ostringstream oss;
    for (std::size_t i = 0; i < ports.size(); ++i) {
        if (i > 0) {
            oss << ",";
        }
        oss << ports[i];
    }
    return oss.str();
}

std::vector<std::uint16_t> parsePorts(const std::string& raw) {
    std::vector<std::uint16_t> result;
    std::stringstream ss(raw);
    std::string token;
    while (std::getline(ss, token, ',')) {
        std::string trimmed;
        for (char ch : token) {
            if (!std::isspace(static_cast<unsigned char>(ch))) {
                trimmed.push_back(ch);
            }
        }
        if (trimmed.empty()) {
            continue;
        }
        std::size_t parsedLen = 0;
        const int value = std::stoi(trimmed, &parsedLen);
        if (parsedLen != trimmed.size() || value < 1 || value > 65535) {
            throw std::invalid_argument("Invalid port (1-65535): " + trimmed);
        }
        result.push_back(static_cast<std::uint16_t>(value));
    }
    return result;
}

ftxui::Color statusColor(ProbeStatus status) {
    switch (status) {
        case ProbeStatus::Responding:
            return ftxui::Color::Green;
        case ProbeStatus::Refused:
            return ftxui::Color::Yellow;
        case ProbeStatus::NoReply:
        case ProbeStatus::Timeout:
        case ProbeStatus::Error:
            return ftxui::Color::Red;
    }
    return ftxui::Color::GrayLight;
}

} // namespace

Dashboard::Dashboard(AppController& controller) : controller_(controller) {}

int Dashboard::run() {
    auto screen = ftxui::ScreenInteractive::Fullscreen();

    controller_.setOnStateChanged([&screen]() { screen.PostEvent(ftxui::Event::Custom); });

    bool showDeviceModal = false;
    bool showStorageModal = false;
    std::string activeFilter;
    std::string modalFeedback;

    std::string nameInput;
    std::string ipInput;
    std::string portsInput;
    std::string notesInput;
    std::string searchInput;

    auto getVisibleDevices = [&](const AppSnapshot& snap) -> std::vector<NetworkDevice> {
        if (activeFilter.empty()) {
            return snap.getDevices();
        }
        return controller_.searchDevices(activeFilter);
    };

    auto populateModalFromSelection = [&]() {
        const AppSnapshot snap = controller_.getSnapshot();
        const std::vector<NetworkDevice> visible = getVisibleDevices(snap);
        modalFeedback.clear();
        if (!visible.empty()) {
            const std::size_t idx = std::min(snap.getSelectedIndex(), visible.size() - 1);
            const NetworkDevice& dev = visible[idx];
            nameInput = dev.getName();
            ipInput = dev.getIpv4();
            portsInput = formatPorts(dev.getPorts());
            if (portsInput == "-") {
                portsInput.clear();
            }
            notesInput = dev.getNotes();
        } else {
            nameInput.clear();
            ipInput.clear();
            portsInput.clear();
            notesInput.clear();
        }
        searchInput = activeFilter;
    };

    auto inputName = ftxui::Input(&nameInput, "e.g. Router-LAN");
    auto inputIp = ftxui::Input(&ipInput, "e.g. 192.168.1.1");
    auto inputPorts = ftxui::Input(&portsInput, "e.g. 22,80,443");
    auto inputNotes = ftxui::Input(&notesInput, "Optional notes");
    auto inputSearch = ftxui::Input(&searchInput, "Filter by name, IP, or note");

    auto btnAdd = ftxui::Button("Add", [&]() {
        try {
            const auto ports = parsePorts(portsInput);
            controller_.addDevice(nameInput, ipInput, ports, true, notesInput);
            modalFeedback = "Added device " + nameInput + ".";
            showDeviceModal = false;
        } catch (const std::exception& ex) {
            modalFeedback = std::string("Error: ") + ex.what();
        }
    });

    auto btnUpdate = ftxui::Button("Update Selected", [&]() {
        try {
            const AppSnapshot snap = controller_.getSnapshot();
            const std::vector<NetworkDevice> visible = getVisibleDevices(snap);
            if (visible.empty()) {
                modalFeedback = "No device selected.";
                return;
            }
            const std::size_t idx = std::min(snap.getSelectedIndex(), visible.size() - 1);
            const auto ports = parsePorts(portsInput);
            if (controller_.updateDevice(visible[idx].getId(), nameInput, ipInput, ports,
                                         visible[idx].isEnabled(), notesInput)) {
                modalFeedback = "Updated device.";
                showDeviceModal = false;
            } else {
                modalFeedback = "Device update failed.";
            }
        } catch (const std::exception& ex) {
            modalFeedback = std::string("Error: ") + ex.what();
        }
    });

    auto btnDelete = ftxui::Button("Delete Selected", [&]() {
        const AppSnapshot snap = controller_.getSnapshot();
        const std::vector<NetworkDevice> visible = getVisibleDevices(snap);
        if (visible.empty()) {
            modalFeedback = "No device selected.";
            return;
        }
        const std::size_t idx = std::min(snap.getSelectedIndex(), visible.size() - 1);
        if (controller_.removeDevice(visible[idx].getId())) {
            showDeviceModal = false;
        } else {
            modalFeedback = "Unable to delete device.";
        }
    });

    auto btnSearch = ftxui::Button("Apply Search", [&]() {
        activeFilter = searchInput;
        controller_.setSelectedIndex(0);
        showDeviceModal = false;
    });

    auto btnClearSearch = ftxui::Button("Clear Search", [&]() {
        activeFilter.clear();
        searchInput.clear();
        controller_.setSelectedIndex(0);
        showDeviceModal = false;
    });

    auto btnCloseDevice = ftxui::Button("Close", [&]() { showDeviceModal = false; });

    auto deviceActionRow1 = ftxui::Container::Horizontal({btnAdd, btnUpdate, btnDelete});
    auto deviceActionRow2 =
        ftxui::Container::Horizontal({btnSearch, btnClearSearch, btnCloseDevice});
    auto deviceModalControls = ftxui::Container::Vertical({
        inputName,
        inputIp,
        inputPorts,
        inputNotes,
        inputSearch,
        deviceActionRow1,
        deviceActionRow2,
    });

    auto deviceModalRenderer = ftxui::Renderer(deviceModalControls, [&]() {
        return ftxui::vbox({
                   ftxui::text(" Device Management & Search ") | ftxui::bold | ftxui::center,
                   ftxui::separator(),
                   ftxui::hbox({ftxui::text("Name   : "), inputName->Render() | ftxui::flex}),
                   ftxui::hbox({ftxui::text("IPv4   : "), inputIp->Render() | ftxui::flex}),
                   ftxui::hbox({ftxui::text("Ports  : "), inputPorts->Render() | ftxui::flex}),
                   ftxui::hbox({ftxui::text("Notes  : "), inputNotes->Render() | ftxui::flex}),
                   ftxui::separator(),
                   ftxui::hbox({ftxui::text("Search : "), inputSearch->Render() | ftxui::flex}),
                   ftxui::separator(),
                   deviceActionRow1->Render() | ftxui::center,
                   deviceActionRow2->Render() | ftxui::center,
                   modalFeedback.empty() ? ftxui::text("Esc to close") | ftxui::dim | ftxui::center
                                         : ftxui::text(modalFeedback) |
                                               ftxui::color(ftxui::Color::Yellow) | ftxui::center,
               }) |
               ftxui::border | ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 68) | ftxui::clear_under |
               ftxui::center;
    });

    auto btnSaveCsv = ftxui::Button("Save CSV", [&]() {
        controller_.saveAllData();
        showStorageModal = false;
    });

    auto btnLoadCsv = ftxui::Button("Load CSV", [&]() {
        controller_.loadInitialData();
        showStorageModal = false;
    });

    auto btnCloseStorage = ftxui::Button("Close", [&]() { showStorageModal = false; });

    auto storageControls = ftxui::Container::Horizontal({btnSaveCsv, btnLoadCsv, btnCloseStorage});

    auto storageModalRenderer = ftxui::Renderer(storageControls, [&]() {
        return ftxui::vbox({
                   ftxui::text(" CSV Persistence ") | ftxui::bold | ftxui::center,
                   ftxui::separator(),
                   ftxui::text("Directory: " + controller_.getDataDir()),
                   ftxui::text("Files: devices.csv, probes.csv, events.csv") | ftxui::dim,
                   ftxui::separator(),
                   storageControls->Render() | ftxui::center,
               }) |
               ftxui::border | ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 54) | ftxui::clear_under |
               ftxui::center;
    });

    auto mainRenderer = ftxui::Renderer([&]() {
        const AppSnapshot snap = controller_.getSnapshot();
        const NetworkStats& stats = snap.getStats();
        const std::vector<NetworkDevice> visible = getVisibleDevices(snap);
        const std::size_t selected =
            visible.empty() ? 0 : std::min(snap.getSelectedIndex(), visible.size() - 1);

        auto header = ftxui::vbox({
            ftxui::hbox({
                ftxui::text(" Network Monitor (netmonitor) ") | ftxui::bold |
                    ftxui::color(ftxui::Color::Cyan),
                ftxui::filler(),
                ftxui::text("Subnet: " + snap.getActiveSubnet() + ".0/24  "),
                snap.isScanning()
                    ? ftxui::text(" SCANNING ") | ftxui::bold | ftxui::color(ftxui::Color::Yellow)
                    : ftxui::text(" IDLE ") | ftxui::color(ftxui::Color::Green),
            }),
            ftxui::separator(),
            ftxui::hbox({
                ftxui::text(" Devices: " + std::to_string(stats.getTotalDevices())),
                ftxui::text("  |  Online: " + std::to_string(stats.getOnlineCount())) |
                    ftxui::color(ftxui::Color::Green),
                ftxui::text("  |  Offline: " + std::to_string(stats.getOfflineCount())) |
                    ftxui::color(ftxui::Color::Red),
                ftxui::text("  |  Response: " + formatRate(stats.getResponseRatePercent())),
                ftxui::text("  |  Mean RTT: " + formatRtt(stats.getMeanRttMs())),
            }),
        });

        ftxui::Elements deviceRows;
        deviceRows.push_back(
            ftxui::hbox({
                ftxui::text("ID") | ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 4),
                ftxui::text("Name") | ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 18),
                ftxui::text("IPv4") | ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 16),
                ftxui::text("Ports") | ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 14),
                ftxui::text("Status") | ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 12),
                ftxui::text("RTT") | ftxui::flex,
            }) |
            ftxui::bold);
        deviceRows.push_back(ftxui::separator());

        if (visible.empty()) {
            deviceRows.push_back(
                ftxui::text("No devices found. Press D to discover LAN or A to add a device.") |
                ftxui::dim);
        } else {
            for (std::size_t i = 0; i < visible.size(); ++i) {
                const NetworkDevice& dev = visible[i];
                const auto it = snap.getLatestProbes().find(dev.getIpv4());
                std::string statusText = "PENDING";
                std::string rttText = "N/A";
                ftxui::Color rowStatusColor = ftxui::Color::GrayLight;
                if (it != snap.getLatestProbes().end()) {
                    statusText = probeStatusToString(it->second.getStatus());
                    rttText = formatRtt(it->second.getRttMs());
                    rowStatusColor = statusColor(it->second.getStatus());
                }

                auto row = ftxui::hbox({
                    ftxui::text(std::to_string(dev.getId())) |
                        ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 4),
                    ftxui::text(dev.getName()) | ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 18),
                    ftxui::text(dev.getIpv4()) | ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 16),
                    ftxui::text(formatPorts(dev.getPorts())) |
                        ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 14),
                    ftxui::text(statusText) | ftxui::color(rowStatusColor) |
                        ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 12),
                    ftxui::text(rttText) | ftxui::flex,
                });

                if (i == selected) {
                    row = row | ftxui::inverted;
                }
                deviceRows.push_back(row);
            }
        }

        std::string devicePaneTitle = " Devices & Live Probes ";
        if (!activeFilter.empty()) {
            devicePaneTitle += "(filter: " + activeFilter + ") ";
        }
        auto devicePane = ftxui::window(ftxui::text(devicePaneTitle) | ftxui::bold,
                                        ftxui::vbox(std::move(deviceRows))) |
                          ftxui::flex;

        ftxui::Elements alertRows;
        const std::vector<AlertRecord>& alerts = snap.getAlerts();
        if (alerts.empty()) {
            alertRows.push_back(ftxui::text("No alerts or recovery events.") | ftxui::dim);
        } else {
            const std::size_t maxDisplay = 10;
            const std::size_t startIdx =
                alerts.size() > maxDisplay ? alerts.size() - maxDisplay : 0;
            for (std::size_t i = alerts.size(); i > startIdx; --i) {
                const AlertRecord& rec = alerts[i - 1];
                const bool active = rec.isActive();
                alertRows.push_back(ftxui::hbox({
                    ftxui::text(active ? "[ACTIVE] " : "[RESOLVED] ") |
                        ftxui::color(active ? ftxui::Color::Red : ftxui::Color::Green),
                    ftxui::text(rec.getIpAddress() + " - " + rec.getMessage()),
                }));
            }
        }

        ftxui::Elements probeLogRows;
        const std::vector<ProbeResult>& recent = snap.getRecentProbes();
        if (recent.empty()) {
            probeLogRows.push_back(ftxui::text("No probe samples yet.") | ftxui::dim);
        } else {
            const std::size_t maxLog = 8;
            const std::size_t startIdx = recent.size() > maxLog ? recent.size() - maxLog : 0;
            for (std::size_t i = recent.size(); i > startIdx; --i) {
                const ProbeResult& sample = recent[i - 1];
                std::string targetLabel = sample.getIpAddress();
                if (sample.getProtocol() == Protocol::Tcp) {
                    targetLabel += ":" + std::to_string(sample.getPort());
                }
                probeLogRows.push_back(ftxui::hbox({
                    ftxui::text(protocolToString(sample.getProtocol()) + " ") | ftxui::dim,
                    ftxui::text(targetLabel + " "),
                    ftxui::text(probeStatusToString(sample.getStatus())) |
                        ftxui::color(statusColor(sample.getStatus())),
                    ftxui::text(" (" + formatRtt(sample.getRttMs()) + ")"),
                }));
            }
        }

        auto rightPane = ftxui::vbox({
                             ftxui::window(ftxui::text(" Alerts & Events ") | ftxui::bold,
                                           ftxui::vbox(std::move(alertRows))) |
                                 ftxui::flex,
                             ftxui::window(ftxui::text(" Recent Probes ") | ftxui::bold,
                                           ftxui::vbox(std::move(probeLogRows))) |
                                 ftxui::flex,
                         }) |
                         ftxui::size(ftxui::WIDTH, ftxui::GREATER_THAN, 38);

        auto footer = ftxui::vbox({
            ftxui::text(" Status: " + snap.getStatusMessage()),
            ftxui::text(" [D] Discover /24  [S] Scan  [C] Cancel  [R] Refresh  [A] Devices/Search  "
                        "[H] CSV  [j/k] Move  [Q] Quit") |
                ftxui::dim,
        });

        return ftxui::vbox({
                   header | ftxui::border,
                   ftxui::hbox({devicePane, rightPane}) | ftxui::flex,
                   footer | ftxui::border,
               }) |
               ftxui::flex;
    });

    auto layered = mainRenderer | ftxui::Modal(deviceModalRenderer, &showDeviceModal) |
                   ftxui::Modal(storageModalRenderer, &showStorageModal);

    auto root = ftxui::CatchEvent(layered, [&](ftxui::Event event) -> bool {
        if (showDeviceModal || showStorageModal) {
            if (event == ftxui::Event::Escape) {
                showDeviceModal = false;
                showStorageModal = false;
                return true;
            }
            return false;
        }

        if (event == ftxui::Event::Character('q') || event == ftxui::Event::Character('Q')) {
            controller_.cancelActiveOperation();
            screen.ExitLoopClosure()();
            return true;
        }
        if (event == ftxui::Event::Character('d') || event == ftxui::Event::Character('D')) {
            controller_.startLanDiscovery();
            return true;
        }
        if (event == ftxui::Event::Character('s') || event == ftxui::Event::Character('S')) {
            controller_.startProbeCycle();
            return true;
        }
        if (event == ftxui::Event::Character('c') || event == ftxui::Event::Character('C')) {
            controller_.cancelActiveOperation();
            return true;
        }
        if (event == ftxui::Event::Character('r') || event == ftxui::Event::Character('R')) {
            controller_.refreshState();
            return true;
        }
        if (event == ftxui::Event::Character('a') || event == ftxui::Event::Character('A')) {
            populateModalFromSelection();
            showDeviceModal = true;
            return true;
        }
        if (event == ftxui::Event::Character('h') || event == ftxui::Event::Character('H')) {
            showStorageModal = true;
            return true;
        }
        if (event == ftxui::Event::Character('j') || event == ftxui::Event::ArrowDown) {
            controller_.moveSelection(1);
            return true;
        }
        if (event == ftxui::Event::Character('k') || event == ftxui::Event::ArrowUp) {
            controller_.moveSelection(-1);
            return true;
        }
        return false;
    });

    screen.Loop(root);
    controller_.setOnStateChanged(nullptr);
    controller_.cancelActiveOperation();
    controller_.waitForBackgroundTask();
    return 0;
}
