#include "Dashboard.h"

#include "Types.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <ftxui/component/component.hpp>
#include <ftxui/component/event.hpp>
#include <ftxui/component/screen_interactive.hpp>
#include <ftxui/dom/elements.hpp>
#include <ftxui/screen/color.hpp>

namespace {

std::string toLowerAscii(const std::string& text) {
    std::string out = text;
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    return out;
}

std::vector<NetworkDevice> filterDevices(const std::vector<NetworkDevice>& devices,
                                         const std::string& filter) {
    if (filter.empty()) {
        return devices;
    }
    const std::string needle = toLowerAscii(filter);
    std::vector<NetworkDevice> filtered;
    for (const NetworkDevice& dev : devices) {
        if (toLowerAscii(dev.getName()).find(needle) != std::string::npos ||
            toLowerAscii(dev.getIpv4()).find(needle) != std::string::npos ||
            toLowerAscii(dev.getNotes()).find(needle) != std::string::npos) {
            filtered.push_back(dev);
        }
    }
    return filtered;
}

std::string trimAscii(const std::string& text) {
    std::size_t start = 0;
    while (start < text.size() && std::isspace(static_cast<unsigned char>(text[start]))) {
        ++start;
    }
    std::size_t end = text.size();
    while (end > start && std::isspace(static_cast<unsigned char>(text[end - 1]))) {
        --end;
    }
    return text.substr(start, end - start);
}

std::string formatOneDecimal(double value) {
    if (!std::isfinite(value) || value >= 1e15 || value <= -1e15) {
        return "0.0";
    }
    const long long scaled = std::llround(value * 10.0);
    const bool negative = scaled < 0;
    const unsigned long long absScaled = negative
                                             ? static_cast<unsigned long long>(-(scaled + 1)) + 1ULL
                                             : static_cast<unsigned long long>(scaled);
    const unsigned long long whole = absScaled / 10ULL;
    const unsigned long long frac = absScaled % 10ULL;
    return std::string(negative ? "-" : "") + std::to_string(whole) + "." + std::to_string(frac);
}

std::string formatRtt(double rttMs) {
    if (!std::isfinite(rttMs) || rttMs < 0.0) {
        return "N/A";
    }
    return formatOneDecimal(rttMs) + " ms";
}

std::string formatRate(double ratePercent) {
    return formatOneDecimal(ratePercent) + "%";
}

std::string formatPorts(const std::vector<std::uint16_t>& ports) {
    if (ports.empty()) {
        return "-";
    }
    std::string out;
    for (std::size_t i = 0; i < ports.size(); ++i) {
        if (i > 0) {
            out += ',';
        }
        out += std::to_string(ports[i]);
    }
    return out;
}

std::vector<std::uint16_t> parsePorts(const std::string& raw) {
    const std::string whole = trimAscii(raw);
    if (whole.empty()) {
        return {};
    }
    std::vector<std::uint16_t> result;
    std::size_t start = 0;
    while (true) {
        const std::size_t comma = whole.find(',', start);
        const std::string token = trimAscii(
            comma == std::string::npos ? whole.substr(start) : whole.substr(start, comma - start));
        if (token.empty()) {
            throw std::invalid_argument("Invalid empty port entry.");
        }
        int value = 0;
        for (char ch : token) {
            if (!std::isdigit(static_cast<unsigned char>(ch))) {
                throw std::invalid_argument("Invalid port (1-65535): " + token);
            }
            value = value * 10 + (ch - '0');
            if (value > 65535) {
                throw std::invalid_argument("Invalid port (1-65535): " + token);
            }
        }
        if (value < 1) {
            throw std::invalid_argument("Invalid port (1-65535): " + token);
        }
        const auto port = static_cast<std::uint16_t>(value);
        if (std::find(result.begin(), result.end(), port) == result.end()) {
            result.push_back(port);
        }
        if (comma == std::string::npos) {
            break;
        }
        start = comma + 1;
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

ftxui::Element buildHeaderElement(const AppSnapshot& snap) {
    const NetworkStats& stats = snap.getStats();
    return ftxui::vbox({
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
}

ftxui::Element buildDeviceTablePane(const AppSnapshot& snap,
                                    const std::vector<NetworkDevice>& visible, std::size_t selected,
                                    const std::string& activeFilter) {
    auto deviceHeader = ftxui::hbox({
                            ftxui::text("ID ") | ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 4),
                            ftxui::text("Name ") | ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 16),
                            ftxui::text("IPv4 ") | ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 16),
                            ftxui::text("En ") | ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 4),
                            ftxui::text("Ports ") | ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 12),
                            ftxui::text("Status ") | ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 12),
                            ftxui::text("RTT") | ftxui::flex,
                        }) |
                        ftxui::bold;

    ftxui::Elements deviceRows;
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
                ftxui::text(dev.getName()) | ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 16),
                ftxui::text(dev.getIpv4()) | ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 16),
                ftxui::text(dev.isEnabled() ? "ON" : "OFF") |
                    ftxui::color(dev.isEnabled() ? ftxui::Color::Green : ftxui::Color::GrayDark) |
                    ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 4),
                ftxui::text(formatPorts(dev.getPorts())) |
                    ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 12),
                ftxui::text(statusText) | ftxui::color(rowStatusColor) |
                    ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 12),
                ftxui::text(rttText) | ftxui::flex,
            });

            if (i == selected) {
                row = row | ftxui::inverted | ftxui::focus;
            }
            deviceRows.push_back(row);
        }
    }

    std::string devicePaneTitle = " Devices & Live Probes ";
    if (!activeFilter.empty()) {
        devicePaneTitle += "(filter: " + activeFilter + ") ";
    }
    return ftxui::window(ftxui::text(devicePaneTitle) | ftxui::bold,
                         ftxui::vbox({
                             deviceHeader,
                             ftxui::separator(),
                             ftxui::vbox(std::move(deviceRows)) | ftxui::vscroll_indicator |
                                 ftxui::yframe | ftxui::flex,
                         })) |
           ftxui::flex;
}

ftxui::Element buildAlertsAndProbesPane(const AppSnapshot& snap) {
    ftxui::Elements alertRows;
    const std::vector<AlertRecord>& alerts = snap.getAlerts();
    if (alerts.empty()) {
        alertRows.push_back(ftxui::text("No alerts or recovery events.") | ftxui::dim);
    } else {
        const std::size_t maxDisplay = 10;
        const std::size_t startIdx = alerts.size() > maxDisplay ? alerts.size() - maxDisplay : 0;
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

    return ftxui::vbox({
               ftxui::window(ftxui::text(" Alerts & Events ") | ftxui::bold,
                             ftxui::vbox(std::move(alertRows)) | ftxui::yframe | ftxui::flex) |
                   ftxui::flex,
               ftxui::window(ftxui::text(" Recent Probes ") | ftxui::bold,
                             ftxui::vbox(std::move(probeLogRows)) | ftxui::yframe | ftxui::flex) |
                   ftxui::flex,
           }) |
           ftxui::size(ftxui::WIDTH, ftxui::GREATER_THAN, 38);
}

ftxui::Element buildFooterElement(const AppSnapshot& snap) {
    return ftxui::vbox({
        ftxui::text(" Status: " + snap.getStatusMessage()),
        ftxui::text(" [D] Discover /24  [S] Scan  [C] Cancel  [R] Refresh  [A] Devices/Search  "
                    "[H] CSV  [j/k] Move  [Q] Quit") |
            ftxui::dim,
    });
}

std::size_t clampSelection(const std::vector<NetworkDevice>& visible,
                           std::size_t& visibleSelectedIndex, int& selectedDeviceId) {
    if (visible.empty()) {
        visibleSelectedIndex = 0;
        selectedDeviceId = -1;
        return 0;
    }
    if (selectedDeviceId > 0) {
        for (std::size_t i = 0; i < visible.size(); ++i) {
            if (visible[i].getId() == selectedDeviceId) {
                visibleSelectedIndex = i;
                return i;
            }
        }
    }
    visibleSelectedIndex = std::min(visibleSelectedIndex, visible.size() - 1);
    selectedDeviceId = visible[visibleSelectedIndex].getId();
    return visibleSelectedIndex;
}

void moveVisibleSelection(AppController& controller, const std::string& activeFilter,
                          std::size_t& visibleSelectedIndex, int& selectedDeviceId, int delta) {
    const std::vector<NetworkDevice> visible =
        filterDevices(controller.getSnapshot().getDevices(), activeFilter);
    if (visible.empty()) {
        clampSelection(visible, visibleSelectedIndex, selectedDeviceId);
        controller.setSelectedIndex(0);
        return;
    }
    const std::size_t current = clampSelection(visible, visibleSelectedIndex, selectedDeviceId);
    const std::size_t maxIdx = visible.size() - 1;
    if (delta > 0) {
        const std::size_t step = static_cast<std::size_t>(delta);
        visibleSelectedIndex = (maxIdx - current) < step ? maxIdx : (current + step);
    } else if (delta < 0) {
        const std::size_t step = static_cast<std::size_t>(-delta);
        visibleSelectedIndex = current > step ? (current - step) : 0;
    }
    selectedDeviceId = visible[visibleSelectedIndex].getId();
    controller.setSelectedIndex(visibleSelectedIndex);
}

void populateDeviceModal(AppController& controller, const std::string& activeFilter,
                         std::size_t& visibleSelectedIndex, int& selectedDeviceId,
                         int& editingDeviceId, std::string& modalFeedback, std::string& nameInput,
                         std::string& ipInput, std::string& portsInput, std::string& notesInput,
                         std::string& searchInput, bool& enabledInput) {
    const AppSnapshot snap = controller.getSnapshot();
    const std::vector<NetworkDevice> visible = filterDevices(snap.getDevices(), activeFilter);
    modalFeedback.clear();
    if (!visible.empty()) {
        const std::size_t idx = clampSelection(visible, visibleSelectedIndex, selectedDeviceId);
        const NetworkDevice& dev = visible[idx];
        editingDeviceId = dev.getId();
        nameInput = dev.getName();
        ipInput = dev.getIpv4();
        portsInput = formatPorts(dev.getPorts());
        if (portsInput == "-") {
            portsInput.clear();
        }
        notesInput = dev.getNotes();
        enabledInput = dev.isEnabled();
    } else {
        editingDeviceId = -1;
        nameInput.clear();
        ipInput.clear();
        portsInput.clear();
        notesInput.clear();
        enabledInput = true;
    }
    searchInput = activeFilter;
}

ftxui::Component buildDeviceModal(AppController& controller, bool& showDeviceModal,
                                  std::string& activeFilter, std::string& modalFeedback,
                                  std::size_t& visibleSelectedIndex, int& selectedDeviceId,
                                  int& editingDeviceId, std::string& nameInput,
                                  std::string& ipInput, std::string& portsInput,
                                  std::string& notesInput, std::string& searchInput,
                                  bool& enabledInput) {
    auto inputName = ftxui::Input(&nameInput, "e.g. Router-LAN");
    auto inputIp = ftxui::Input(&ipInput, "e.g. 192.168.1.1");
    auto inputPorts = ftxui::Input(&portsInput, "e.g. 22,80,443");
    auto inputNotes = ftxui::Input(&notesInput, "Optional notes");
    auto checkboxEnabled = ftxui::Checkbox("Enabled for probing", &enabledInput);
    auto inputSearch = ftxui::Input(&searchInput, "Filter by name, IP, or note");

    auto btnAdd = ftxui::Button("Add", [&]() {
        try {
            const auto ports = parsePorts(portsInput);
            const NetworkDevice created =
                controller.addDevice(nameInput, ipInput, ports, enabledInput, notesInput);
            selectedDeviceId = created.getId();
            modalFeedback.clear();
            editingDeviceId = -1;
            showDeviceModal = false;
        } catch (const std::exception& ex) {
            modalFeedback = std::string("Error: ") + ex.what();
        }
    });

    auto btnUpdate = ftxui::Button("Update Selected", [&]() {
        try {
            if (editingDeviceId <= 0) {
                modalFeedback = "No device selected.";
                return;
            }
            const auto ports = parsePorts(portsInput);
            if (controller.updateDevice(editingDeviceId, nameInput, ipInput, ports, enabledInput,
                                        notesInput)) {
                selectedDeviceId = editingDeviceId;
                modalFeedback.clear();
                showDeviceModal = false;
            } else {
                modalFeedback = "Device update failed.";
            }
        } catch (const std::exception& ex) {
            modalFeedback = std::string("Error: ") + ex.what();
        }
    });

    auto btnDelete = ftxui::Button("Delete Selected", [&]() {
        if (editingDeviceId <= 0) {
            modalFeedback = "No device selected.";
            return;
        }
        if (controller.removeDevice(editingDeviceId)) {
            editingDeviceId = -1;
            selectedDeviceId = -1;
            const std::vector<NetworkDevice> remaining =
                filterDevices(controller.getSnapshot().getDevices(), activeFilter);
            clampSelection(remaining, visibleSelectedIndex, selectedDeviceId);
            controller.setSelectedIndex(visibleSelectedIndex);
            showDeviceModal = false;
        } else {
            modalFeedback = "Unable to delete device.";
        }
    });

    auto btnSearch = ftxui::Button("Apply Search", [&]() {
        activeFilter = searchInput;
        visibleSelectedIndex = 0;
        selectedDeviceId = -1;
        controller.setSelectedIndex(0);
        showDeviceModal = false;
    });

    auto btnClearSearch = ftxui::Button("Clear Search", [&]() {
        activeFilter.clear();
        searchInput.clear();
        visibleSelectedIndex = 0;
        selectedDeviceId = -1;
        controller.setSelectedIndex(0);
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
        checkboxEnabled,
        inputSearch,
        deviceActionRow1,
        deviceActionRow2,
    });

    return ftxui::Renderer(deviceModalControls, [&, inputName, inputIp, inputPorts, inputNotes,
                                                 checkboxEnabled, inputSearch, deviceActionRow1,
                                                 deviceActionRow2]() {
        return ftxui::vbox({
                   ftxui::text(" Device Management & Search ") | ftxui::bold | ftxui::center,
                   ftxui::separator(),
                   ftxui::hbox({ftxui::text("Name   : "), inputName->Render() | ftxui::flex}),
                   ftxui::hbox({ftxui::text("IPv4   : "), inputIp->Render() | ftxui::flex}),
                   ftxui::hbox({ftxui::text("Ports  : "), inputPorts->Render() | ftxui::flex}),
                   ftxui::hbox({ftxui::text("Notes  : "), inputNotes->Render() | ftxui::flex}),
                   checkboxEnabled->Render(),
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
}

ftxui::Component buildStorageModal(AppController& controller, bool& showStorageModal,
                                   std::string& storageFeedback, std::size_t& visibleSelectedIndex,
                                   int& selectedDeviceId) {
    auto btnSaveCsv = ftxui::Button("Save CSV", [&]() {
        if (controller.saveAllData()) {
            storageFeedback.clear();
            showStorageModal = false;
        } else {
            storageFeedback = controller.getSnapshot().getStatusMessage();
        }
    });

    auto btnLoadCsv = ftxui::Button("Load CSV", [&]() {
        if (controller.loadInitialData()) {
            storageFeedback.clear();
            visibleSelectedIndex = 0;
            selectedDeviceId = -1;
            controller.setSelectedIndex(0);
            showStorageModal = false;
        } else {
            storageFeedback = controller.getSnapshot().getStatusMessage();
        }
    });

    auto btnCloseStorage = ftxui::Button("Close", [&]() {
        storageFeedback.clear();
        showStorageModal = false;
    });

    auto storageControls = ftxui::Container::Horizontal({btnSaveCsv, btnLoadCsv, btnCloseStorage});

    return ftxui::Renderer(storageControls, [&, storageControls]() {
        return ftxui::vbox({
                   ftxui::text(" CSV Persistence ") | ftxui::bold | ftxui::center,
                   ftxui::separator(),
                   ftxui::text("Directory: " + controller.getDataDir()),
                   ftxui::text("Files: devices.csv, probes.csv, events.csv") | ftxui::dim,
                   ftxui::separator(),
                   storageControls->Render() | ftxui::center,
                   storageFeedback.empty()
                       ? ftxui::text("Esc to close") | ftxui::dim | ftxui::center
                       : ftxui::text(storageFeedback) | ftxui::color(ftxui::Color::Yellow) |
                             ftxui::center,
               }) |
               ftxui::border | ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 58) | ftxui::clear_under |
               ftxui::center;
    });
}

bool handleMainKeyEvent(ftxui::Event event, AppController& controller,
                        ftxui::ScreenInteractive& screen, const std::string& activeFilter,
                        std::size_t& visibleSelectedIndex, int& selectedDeviceId,
                        int& editingDeviceId, bool& showDeviceModal, bool& showStorageModal,
                        std::string& modalFeedback, std::string& storageFeedback,
                        std::string& nameInput, std::string& ipInput, std::string& portsInput,
                        std::string& notesInput, std::string& searchInput, bool& enabledInput) {
    if (showDeviceModal || showStorageModal) {
        if (event == ftxui::Event::Escape) {
            showDeviceModal = false;
            showStorageModal = false;
            return true;
        }
        return false;
    }

    if (event == ftxui::Event::Character('q') || event == ftxui::Event::Character('Q')) {
        controller.cancelActiveOperation();
        screen.ExitLoopClosure()();
        return true;
    }
    if (event == ftxui::Event::Character('d') || event == ftxui::Event::Character('D')) {
        controller.startLanDiscovery();
        return true;
    }
    if (event == ftxui::Event::Character('s') || event == ftxui::Event::Character('S')) {
        controller.startProbeCycle();
        return true;
    }
    if (event == ftxui::Event::Character('c') || event == ftxui::Event::Character('C')) {
        controller.cancelActiveOperation();
        return true;
    }
    if (event == ftxui::Event::Character('r') || event == ftxui::Event::Character('R')) {
        controller.refreshState();
        return true;
    }
    if (event == ftxui::Event::Character('a') || event == ftxui::Event::Character('A')) {
        populateDeviceModal(controller, activeFilter, visibleSelectedIndex, selectedDeviceId,
                            editingDeviceId, modalFeedback, nameInput, ipInput, portsInput,
                            notesInput, searchInput, enabledInput);
        showDeviceModal = true;
        return true;
    }
    if (event == ftxui::Event::Character('h') || event == ftxui::Event::Character('H')) {
        storageFeedback.clear();
        showStorageModal = true;
        return true;
    }
    if (event == ftxui::Event::Character('j') || event == ftxui::Event::ArrowDown) {
        moveVisibleSelection(controller, activeFilter, visibleSelectedIndex, selectedDeviceId, 1);
        return true;
    }
    if (event == ftxui::Event::Character('k') || event == ftxui::Event::ArrowUp) {
        moveVisibleSelection(controller, activeFilter, visibleSelectedIndex, selectedDeviceId, -1);
        return true;
    }
    return false;
}

} // namespace

Dashboard::Dashboard(AppController& controller) : controller_(controller) {}

int Dashboard::run() {
    auto screen = ftxui::ScreenInteractive::Fullscreen();
    bool showDeviceModal = false, showStorageModal = false, enabledInput = true;
    std::string activeFilter, modalFeedback, storageFeedback;
    std::string nameInput, ipInput, portsInput, notesInput, searchInput;
    std::size_t visibleSelectedIndex = 0;
    int selectedDeviceId = -1, editingDeviceId = -1;
    auto cleanup = [&]() {
        controller_.setOnStateChanged(nullptr);
        controller_.cancelActiveOperation();
        controller_.waitForBackgroundTask();
    };
    try {
        controller_.setOnStateChanged([&screen]() { screen.PostEvent(ftxui::Event::Custom); });
        auto deviceModalRenderer =
            buildDeviceModal(controller_, showDeviceModal, activeFilter, modalFeedback,
                             visibleSelectedIndex, selectedDeviceId, editingDeviceId, nameInput,
                             ipInput, portsInput, notesInput, searchInput, enabledInput);
        auto storageModalRenderer = buildStorageModal(
            controller_, showStorageModal, storageFeedback, visibleSelectedIndex, selectedDeviceId);
        auto mainRenderer = ftxui::Renderer([&]() {
            const AppSnapshot snap = controller_.getSnapshot();
            const std::vector<NetworkDevice> visible =
                filterDevices(snap.getDevices(), activeFilter);
            const std::size_t selected =
                clampSelection(visible, visibleSelectedIndex, selectedDeviceId);
            return ftxui::vbox({
                       buildHeaderElement(snap) | ftxui::border,
                       ftxui::hbox({buildDeviceTablePane(snap, visible, selected, activeFilter),
                                    buildAlertsAndProbesPane(snap)}) |
                           ftxui::flex,
                       buildFooterElement(snap) | ftxui::border,
                   }) |
                   ftxui::flex;
        });
        auto layered = mainRenderer | ftxui::Modal(deviceModalRenderer, &showDeviceModal) |
                       ftxui::Modal(storageModalRenderer, &showStorageModal);
        auto root = ftxui::CatchEvent(layered, [&](ftxui::Event event) -> bool {
            return handleMainKeyEvent(
                event, controller_, screen, activeFilter, visibleSelectedIndex, selectedDeviceId,
                editingDeviceId, showDeviceModal, showStorageModal, modalFeedback, storageFeedback,
                nameInput, ipInput, portsInput, notesInput, searchInput, enabledInput);
        });
        screen.Loop(root);
    } catch (...) {
        cleanup();
        throw;
    }
    cleanup();
    return 0;
}
