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

// --- Ho tro ngon ngu va chuoi hien thi ---

const char* tr(bool vi, const char* enText, const char* viText) {
    return vi ? viText : enText;
}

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

std::string fitCell(const std::string& text, std::size_t maxWidth) {
    if (text.size() <= maxWidth) {
        return text;
    }
    if (maxWidth <= 3) {
        return text.substr(0, maxWidth);
    }
    return text.substr(0, maxWidth - 3) + "...";
}

std::string padCell(const std::string& text, std::size_t width) {
    if (text.size() >= width) {
        return text;
    }
    return text + std::string(width - text.size(), ' ');
}

std::string formatColumn(const std::string& text, std::size_t maxContent, std::size_t colWidth) {
    return padCell(fitCell(text, maxContent), colWidth);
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

std::string formatRtt(double rttMs, const char* missingText = "N/A") {
    if (!std::isfinite(rttMs) || rttMs < 0.0) {
        return missingText;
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

std::vector<std::uint16_t> parsePorts(const std::string& raw, bool vi) {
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
            throw std::invalid_argument(
                tr(vi, "Invalid empty port entry.", "Co cong bi de trong."));
        }
        int value = 0;
        for (char ch : token) {
            if (!std::isdigit(static_cast<unsigned char>(ch))) {
                throw std::invalid_argument(std::string(tr(vi, "Invalid port (1-65535): ",
                                                           "Cong khong hop le (1-65535): ")) +
                                            token);
            }
            value = value * 10 + (ch - '0');
            if (value > 65535) {
                throw std::invalid_argument(std::string(tr(vi, "Invalid port (1-65535): ",
                                                           "Cong khong hop le (1-65535): ")) +
                                            token);
            }
        }
        if (value < 1) {
            throw std::invalid_argument(
                std::string(tr(vi, "Invalid port (1-65535): ", "Cong khong hop le (1-65535): ")) +
                token);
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

std::string formatProbeStatus(bool vi, ProbeStatus status) {
    if (!vi) {
        return probeStatusToString(status);
    }
    switch (status) {
        case ProbeStatus::Responding:
            return "Hoat dong";
        case ProbeStatus::Refused:
            return "Tu choi";
        case ProbeStatus::NoReply:
        case ProbeStatus::Timeout:
            return "Mat ket noi";
        case ProbeStatus::Error:
            return "Loi";
    }
    return "Loi";
}

std::string localizeAlertMessage(bool vi, const std::string& message) {
    if (!vi) {
        return message;
    }
    if (message.rfind("TIMEOUT", 0) == 0 || message.rfind("NO_REPLY", 0) == 0) {
        return "Khong phan hoi";
    }
    if (message.rfind("REFUSED", 0) == 0) {
        return "Tu choi ket noi";
    }
    if (message.rfind("ERROR", 0) == 0) {
        return "Loi kiem tra";
    }
    if (message.rfind("High RTT:", 0) == 0) {
        return "Do tre cao" + message.substr(8);
    }
    if (message == "Device offline") {
        return "Thiet bi mat ket noi";
    }
    if (message == "Device recovered") {
        return "Thiet bi da phuc hoi";
    }
    return message;
}

std::string localizeExceptionMessage(bool vi, const std::string& msg) {
    if (!vi) {
        return msg;
    }
    if (msg == "Device name must not be empty or whitespace.") {
        return "Ten thiet bi khong duoc de trong.";
    }
    if (msg.rfind("Invalid IPv4 address: ", 0) == 0) {
        return "Dia chi IPv4 khong hop le: " + msg.substr(22);
    }
    if (msg.rfind("Duplicate IPv4 address: ", 0) == 0) {
        return "Dia chi IPv4 bi trung: " + msg.substr(24);
    }
    return msg;
}

std::string localizeStatusMessage(bool vi, const std::string& msg) {
    if (!vi) {
        return msg;
    }
    if (msg.rfind("Ready.", 0) == 0) {
        return "San sang. Nhan D de tim thiet bi hoac S de kiem tra.";
    }
    if (msg == "View refreshed.") {
        return "Da lam moi man hinh.";
    }
    if (msg == "Operation already in progress.") {
        return "Dang co tac vu khac dang chay.";
    }
    if (msg == "Cancelling active operation...") {
        return "Dang dung tac vu hien tai...";
    }
    if (msg == "No enabled devices to probe.") {
        return "Khong co thiet bi nao dang bat.";
    }
    if (msg == "Cannot load CSV while an operation is in progress.") {
        return "Khong the mo file khi dang quet mang.";
    }
    if (msg == "Failed to save one or more CSV files.") {
        return "Khong the luu mot hoac nhieu file CSV.";
    }
    if (msg.rfind("Loaded ", 0) == 0) {
        const auto pos = msg.find(" device(s) from ");
        if (pos != std::string::npos) {
            std::string tail = msg.substr(pos + 16);
            const std::string skipSuffix = " invalid/duplicate row(s) skipped)";
            const auto skipPos = tail.find(" (");
            if (skipPos != std::string::npos && tail.size() >= skipPos + 2 + skipSuffix.size() &&
                tail.compare(tail.size() - skipSuffix.size(), skipSuffix.size(), skipSuffix) == 0) {
                const std::string count =
                    tail.substr(skipPos + 2, tail.size() - skipPos - 2 - skipSuffix.size());
                tail = tail.substr(0, skipPos) + " (bo qua " + count + " dong loi/trung)";
            }
            return "Da nap " + msg.substr(7, pos - 7) + " thiet bi tu " + tail;
        }
    }
    if (msg.rfind("Saved CSV files to ", 0) == 0) {
        return "Da luu cac file CSV vao " + msg.substr(19);
    }
    if (msg.rfind("Discovering ", 0) == 0) {
        return "Dang tim thiet bi trong " + msg.substr(12);
    }
    if (msg.rfind("Discovery complete: ", 0) == 0) {
        const auto pos = msg.find(" active host(s) on ");
        if (pos != std::string::npos) {
            return "Tim xong: " + msg.substr(20, pos - 20) + " may hoat dong trong " +
                   msg.substr(pos + 19);
        }
    }
    if (msg.rfind("Discovery cancelled: ", 0) == 0) {
        const auto pos = msg.find(" active host(s) on ");
        if (pos != std::string::npos) {
            return "Da dung tim kiem: " + msg.substr(21, pos - 21) + " may hoat dong trong " +
                   msg.substr(pos + 19);
        }
    }
    if (msg.rfind("Probing ", 0) == 0) {
        const auto pos = msg.find(" enabled device(s)...");
        if (pos != std::string::npos) {
            return "Dang kiem tra " + msg.substr(8, pos - 8) + " thiet bi dang bat...";
        }
    }
    if (msg.rfind("Probe cycle complete: ", 0) == 0) {
        const auto pos = msg.find(" device(s) checked.");
        if (pos != std::string::npos) {
            std::string suffix;
            const std::string rest = msg.substr(pos + 19);
            const std::string skipSuffix = " TCP scan(s) skipped)";
            if (rest.rfind(" (", 0) == 0 && rest.size() >= 2 + skipSuffix.size() &&
                rest.compare(rest.size() - skipSuffix.size(), skipSuffix.size(), skipSuffix) == 0) {
                suffix = " (bo qua " + rest.substr(2, rest.size() - 2 - skipSuffix.size()) +
                         " luot quet TCP)";
            }
            return "Kiem tra xong: da do " + msg.substr(22, pos - 22) + " thiet bi." + suffix;
        }
    }
    if (msg.rfind("Probe cycle cancelled after ", 0) == 0) {
        const auto pos = msg.find(" device(s) checked.");
        if (pos != std::string::npos) {
            std::string suffix;
            const std::string rest = msg.substr(pos + 19);
            const std::string skipSuffix = " TCP scan(s) skipped)";
            if (rest.rfind(" (", 0) == 0 && rest.size() >= 2 + skipSuffix.size() &&
                rest.compare(rest.size() - skipSuffix.size(), skipSuffix.size(), skipSuffix) == 0) {
                suffix = " (bo qua " + rest.substr(2, rest.size() - 2 - skipSuffix.size()) +
                         " luot quet TCP)";
            }
            return "Da dung kiem tra sau " + msg.substr(28, pos - 28) + " thiet bi." + suffix;
        }
    }
    if (msg.rfind("TCP port scan skipped: ", 0) == 0) {
        return "Bo qua quet cong TCP: " + msg.substr(23);
    }
    if (msg.rfind("Added device ", 0) == 0) {
        return "Da them thiet bi " + msg.substr(13);
    }
    if (msg.rfind("Updated device ", 0) == 0) {
        return "Da cap nhat thiet bi " + msg.substr(15);
    }
    if (msg.rfind("Removed device ", 0) == 0) {
        return "Da xoa thiet bi " + msg.substr(15);
    }
    if (msg.rfind("Load failed: ", 0) == 0) {
        return "Loi doc file: " + msg.substr(13);
    }
    if (msg.rfind("Save failed: ", 0) == 0) {
        return "Loi luu file: " + msg.substr(13);
    }
    if (msg.rfind("Discovery launch failed: ", 0) == 0) {
        return "Khong mo duoc tac vu tim mang: " + msg.substr(25);
    }
    if (msg.rfind("Probe launch failed: ", 0) == 0) {
        return "Khong mo duoc tac vu kiem tra: " + msg.substr(21);
    }
    if (msg.rfind("Discovery error: ", 0) == 0) {
        return "Loi tim mang: " + msg.substr(17);
    }
    if (msg.rfind("Probe error: ", 0) == 0) {
        return "Loi kiem tra: " + msg.substr(13);
    }
    return msg;
}

// --- Nhan dong cho cac nut va o nhap lieu ---

class UiLabels {
private:
    std::string phName_;
    std::string phIp_;
    std::string phPorts_;
    std::string phNotes_;
    std::string phSearch_;
    std::string chkEnabled_;
    std::string btnAdd_;
    std::string btnUpdate_;
    std::string btnDelete_;
    std::string btnSearch_;
    std::string btnClearSearch_;
    std::string btnSaveCsv_;
    std::string btnLoadCsv_;
    std::string btnClose_;

public:
    UiLabels() {
        setLanguage(false);
    }

    void setLanguage(bool vi) {
        phName_ = tr(vi, "e.g. Router-LAN", "vd. Router phong");
        phIp_ = tr(vi, "e.g. 192.168.1.1", "vd. 192.168.1.1");
        phPorts_ = tr(vi, "e.g. 22,80,443", "vd. 22,80,443");
        phNotes_ = tr(vi, "Optional notes", "Ghi chu (neu co)");
        phSearch_ = tr(vi, "Filter by name, IP, or note", "Loc theo ten, IP hoac ghi chu");
        chkEnabled_ = tr(vi, "Enabled for probing", "Bat theo doi thiet bi");
        btnAdd_ = tr(vi, "Add", "Them");
        btnUpdate_ = tr(vi, "Update Selected", "Sua muc chon");
        btnDelete_ = tr(vi, "Delete Selected", "Xoa muc chon");
        btnSearch_ = tr(vi, "Apply Search", "Tim kiem");
        btnClearSearch_ = tr(vi, "Clear Search", "Bo loc");
        btnSaveCsv_ = tr(vi, "Save CSV", "Luu CSV");
        btnLoadCsv_ = tr(vi, "Load CSV", "Mo CSV");
        btnClose_ = tr(vi, "Close", "Dong");
    }

    std::string& phName() {
        return phName_;
    }
    std::string& phIp() {
        return phIp_;
    }
    std::string& phPorts() {
        return phPorts_;
    }
    std::string& phNotes() {
        return phNotes_;
    }
    std::string& phSearch() {
        return phSearch_;
    }
    const std::string& chkEnabled() const {
        return chkEnabled_;
    }
    const std::string& btnAdd() const {
        return btnAdd_;
    }
    const std::string& btnUpdate() const {
        return btnUpdate_;
    }
    const std::string& btnDelete() const {
        return btnDelete_;
    }
    const std::string& btnSearch() const {
        return btnSearch_;
    }
    const std::string& btnClearSearch() const {
        return btnClearSearch_;
    }
    const std::string& btnSaveCsv() const {
        return btnSaveCsv_;
    }
    const std::string& btnLoadCsv() const {
        return btnLoadCsv_;
    }
    const std::string& btnClose() const {
        return btnClose_;
    }
};

// --- Dung cac khung giao dien chinh ---

ftxui::Element buildHeaderElement(const AppSnapshot& snap, bool vi) {
    const NetworkStats& stats = snap.getStats();
    const std::string subnetPrefix = tr(vi, "Subnet: ", "Mang hien tai: ");
    const std::string scanBadge =
        snap.isScanning() ? tr(vi, " SCANNING ", " Dang quet... ") : tr(vi, " IDLE ", " Dang cho ");

    return ftxui::vbox({
        ftxui::hbox({
            ftxui::text(tr(vi, " Network Monitor (netmonitor) ", " Theo doi mang (netmonitor) ")) |
                ftxui::bold | ftxui::color(ftxui::Color::Cyan),
            ftxui::filler(),
            ftxui::text(subnetPrefix + snap.getActiveSubnet() + ".0/24  "),
            snap.isScanning()
                ? ftxui::text(scanBadge) | ftxui::bold | ftxui::color(ftxui::Color::Yellow)
                : ftxui::text(scanBadge) | ftxui::color(ftxui::Color::Green),
        }),
        ftxui::separator(),
        ftxui::hbox({
            ftxui::text(std::string(tr(vi, " Devices: ", " Thiet bi: ")) +
                        std::to_string(stats.getTotalDevices())),
            ftxui::text(std::string(tr(vi, "  |  Online: ", "  |  Hoat dong: ")) +
                        std::to_string(stats.getOnlineCount())) |
                ftxui::color(ftxui::Color::Green),
            ftxui::text(std::string(tr(vi, "  |  Offline: ", "  |  Mat ket noi: ")) +
                        std::to_string(stats.getOfflineCount())) |
                ftxui::color(ftxui::Color::Red),
            ftxui::text(std::string(tr(vi, "  |  Response: ", "  |  Phan hoi: ")) +
                        formatRate(stats.getResponseRatePercent())),
            ftxui::text(std::string(tr(vi, "  |  Mean RTT: ", "  |  Do tre TB: ")) +
                        formatRtt(stats.getMeanRttMs())),
        }),
    });
}

ftxui::Element buildDeviceTablePane(const AppSnapshot& snap,
                                    const std::vector<NetworkDevice>& visible, std::size_t selected,
                                    const std::string& activeFilter, bool vi) {
    // Dat do rong toi thieu giua cac cot de ten Host-IP khong cham cot IPv4.
    constexpr std::size_t kIdMax = 3;
    constexpr std::size_t kIdCol = 4;
    constexpr std::size_t kNameMax = 20;
    constexpr std::size_t kNameCol = 21;
    constexpr std::size_t kIpMax = 15;
    constexpr std::size_t kIpCol = 16;
    constexpr std::size_t kEnMax = 3;
    constexpr std::size_t kEnCol = 4;
    constexpr std::size_t kPortMax = 9;
    constexpr std::size_t kPortCol = 10;
    constexpr std::size_t kStatusMax = 13;
    constexpr std::size_t kStatusCol = 14;

    auto deviceHeader =
        ftxui::hbox({
            ftxui::text(formatColumn("ID", kIdMax, kIdCol)) |
                ftxui::size(ftxui::WIDTH, ftxui::EQUAL, kIdCol),
            ftxui::text(formatColumn(tr(vi, "Name", "Ten thiet bi"), kNameMax, kNameCol)) |
                ftxui::size(ftxui::WIDTH, ftxui::EQUAL, kNameCol),
            ftxui::text(formatColumn(tr(vi, "IPv4", "Dia chi IP"), kIpMax, kIpCol)) |
                ftxui::size(ftxui::WIDTH, ftxui::EQUAL, kIpCol),
            ftxui::text(formatColumn(tr(vi, "En", "Bat"), kEnMax, kEnCol)) |
                ftxui::size(ftxui::WIDTH, ftxui::EQUAL, kEnCol),
            ftxui::text(formatColumn(tr(vi, "Ports", "Cong"), kPortMax, kPortCol)) |
                ftxui::size(ftxui::WIDTH, ftxui::EQUAL, kPortCol),
            ftxui::text(formatColumn(tr(vi, "Status", "Tinh trang"), kStatusMax, kStatusCol)) |
                ftxui::size(ftxui::WIDTH, ftxui::EQUAL, kStatusCol),
            ftxui::text(tr(vi, "RTT", "Do tre")) | ftxui::flex,
        }) |
        ftxui::bold;

    ftxui::Elements deviceRows;
    if (visible.empty()) {
        deviceRows.push_back(
            ftxui::text(tr(vi, "No devices found. Press D to discover LAN or A to add a device.",
                           "Chua co thiet bi. Nhan D de tim mang hoac A de them.")) |
            ftxui::dim);
    } else {
        for (std::size_t i = 0; i < visible.size(); ++i) {
            const NetworkDevice& dev = visible[i];
            const auto it = snap.getLatestProbes().find(dev.getIpv4());
            std::string statusText = tr(vi, "PENDING", "Chua kiem tra");
            std::string rttText = "N/A";
            ftxui::Color rowStatusColor = ftxui::Color::GrayLight;
            if (it != snap.getLatestProbes().end()) {
                statusText = formatProbeStatus(vi, it->second.getStatus());
                rttText = formatRtt(it->second.getRttMs());
                rowStatusColor = statusColor(it->second.getStatus());
            }

            const std::string enText = dev.isEnabled() ? tr(vi, "ON", "Bat") : tr(vi, "OFF", "Tat");
            auto row = ftxui::hbox({
                ftxui::text(formatColumn(std::to_string(dev.getId()), kIdMax, kIdCol)) |
                    ftxui::size(ftxui::WIDTH, ftxui::EQUAL, kIdCol),
                ftxui::text(formatColumn(dev.getName(), kNameMax, kNameCol)) |
                    ftxui::size(ftxui::WIDTH, ftxui::EQUAL, kNameCol),
                ftxui::text(formatColumn(dev.getIpv4(), kIpMax, kIpCol)) |
                    ftxui::size(ftxui::WIDTH, ftxui::EQUAL, kIpCol),
                ftxui::text(formatColumn(enText, kEnMax, kEnCol)) |
                    ftxui::color(dev.isEnabled() ? ftxui::Color::Green : ftxui::Color::GrayDark) |
                    ftxui::size(ftxui::WIDTH, ftxui::EQUAL, kEnCol),
                ftxui::text(formatColumn(formatPorts(dev.getPorts()), kPortMax, kPortCol)) |
                    ftxui::size(ftxui::WIDTH, ftxui::EQUAL, kPortCol),
                ftxui::text(formatColumn(statusText, kStatusMax, kStatusCol)) |
                    ftxui::color(rowStatusColor) |
                    ftxui::size(ftxui::WIDTH, ftxui::EQUAL, kStatusCol),
                ftxui::text(fitCell(rttText, 9)) | ftxui::flex,
            });

            if (i == selected) {
                row = row | ftxui::inverted | ftxui::focus;
            }
            deviceRows.push_back(row);
        }
    }

    std::string devicePaneTitle = tr(vi, " Devices & Live Probes ", " Danh sach thiet bi ");
    if (!activeFilter.empty()) {
        devicePaneTitle += std::string(tr(vi, "(filter: ", "(loc: ")) + activeFilter + ") ";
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

ftxui::Element buildAlertsAndProbesPane(const AppSnapshot& snap, bool vi) {
    ftxui::Elements alertRows;
    const std::vector<AlertRecord>& alerts = snap.getAlerts();
    if (alerts.empty()) {
        alertRows.push_back(
            ftxui::text(tr(vi, "No alerts or recovery events.", "Chua co su co mat ket noi nao.")) |
            ftxui::dim);
    } else {
        const std::size_t maxDisplay = 10;
        const std::size_t startIdx = alerts.size() > maxDisplay ? alerts.size() - maxDisplay : 0;
        for (std::size_t i = alerts.size(); i > startIdx; --i) {
            const AlertRecord& rec = alerts[i - 1];
            const bool active = rec.isActive();
            const std::string tag =
                active ? tr(vi, "[ACTIVE] ", "[DANG LOI] ") : tr(vi, "[RESOLVED] ", "[PHUC HOI] ");
            alertRows.push_back(ftxui::hbox({
                ftxui::text(tag) | ftxui::color(active ? ftxui::Color::Red : ftxui::Color::Green),
                ftxui::text(rec.getIpAddress() + " - " +
                            localizeAlertMessage(vi, rec.getMessage())),
            }));
        }
    }

    ftxui::Elements probeLogRows;
    const std::vector<ProbeResult>& recent = snap.getRecentProbes();
    if (recent.empty()) {
        probeLogRows.push_back(
            ftxui::text(tr(vi, "No probe samples yet.", "Chua co mau kiem tra nao.")) | ftxui::dim);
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
                ftxui::text(formatProbeStatus(vi, sample.getStatus())) |
                    ftxui::color(statusColor(sample.getStatus())),
                ftxui::text(" (" + formatRtt(sample.getRttMs()) + ")"),
            }));
        }
    }

    return ftxui::vbox({
               ftxui::window(ftxui::text(tr(vi, " Alerts & Events ", " Thong bao su co ")) |
                                 ftxui::bold,
                             ftxui::vbox(std::move(alertRows)) | ftxui::xframe | ftxui::yframe |
                                 ftxui::flex) |
                   ftxui::flex,
               ftxui::window(ftxui::text(tr(vi, " Recent Probes ", " Lich su kiem tra ")) |
                                 ftxui::bold,
                             ftxui::vbox(std::move(probeLogRows)) | ftxui::xframe | ftxui::yframe |
                                 ftxui::flex) |
                   ftxui::flex,
           }) |
           ftxui::size(ftxui::WIDTH, ftxui::GREATER_THAN, 21) |
           ftxui::size(ftxui::WIDTH, ftxui::LESS_THAN, 38);
}

ftxui::Element buildFooterElement(const AppSnapshot& snap, bool vi) {
    const std::string statusPrefix = tr(vi, " Status: ", " Trang thai: ");
    return ftxui::vbox({
        ftxui::text(statusPrefix + localizeStatusMessage(vi, snap.getStatusMessage())),
        ftxui::text(
            tr(vi, " [D] Discover /24  [S] Scan  [C] Cancel  [R] Refresh  [Enter] Details",
               " [D] Tim thiet bi  [S] Kiem tra  [C] Dung  [R] Lam moi  [Enter] Chi tiet")) |
            ftxui::dim,
        ftxui::text(tr(vi, " [A] Devices/Search  [H] CSV  [L] Tieng Viet  [j/k] Move  [Q] Quit",
                       " [A] Quan ly/Tim  [H] Luu/Mo file  [L] English  [j/k] Chon  [Q] Thoat")) |
            ftxui::dim,
    });
}

// --- Dieu khien chon dong va hop thoai ---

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

void populateDeviceFormFromDevice(const NetworkDevice& dev, int& editingDeviceId,
                                  std::string& nameInput, std::string& ipInput,
                                  std::string& portsInput, std::string& notesInput,
                                  bool& enabledInput) {
    editingDeviceId = dev.getId();
    nameInput = dev.getName();
    ipInput = dev.getIpv4();
    portsInput = formatPorts(dev.getPorts());
    if (portsInput == "-") {
        portsInput.clear();
    }
    notesInput = dev.getNotes();
    enabledInput = dev.isEnabled();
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
        populateDeviceFormFromDevice(visible[idx], editingDeviceId, nameInput, ipInput, portsInput,
                                     notesInput, enabledInput);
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

const NetworkDevice* findDeviceByIdInSnapshot(const AppSnapshot& snap, int deviceId) {
    if (deviceId <= 0) {
        return nullptr;
    }
    for (const NetworkDevice& dev : snap.getDevices()) {
        if (dev.getId() == deviceId) {
            return &dev;
        }
    }
    return nullptr;
}

ftxui::Component buildDetailsModal(AppController& controller, const int& detailsDeviceId,
                                   const bool& vietnameseUi, const std::string& detailsFeedback) {
    return ftxui::Renderer([&]() {
        const bool vi = vietnameseUi;
        const AppSnapshot snap = controller.getSnapshot();
        const NetworkDevice* dev = findDeviceByIdInSnapshot(snap, detailsDeviceId);

        if (dev == nullptr) {
            return ftxui::vbox({
                       ftxui::text(tr(vi, " Device Details ", " Chi tiet thiet bi ")) |
                           ftxui::bold | ftxui::center,
                       ftxui::separator(),
                       ftxui::text(tr(vi, "Device no longer exists.",
                                      "Thiet bi khong con trong danh sach.")) |
                           ftxui::dim | ftxui::center,
                       ftxui::separator(),
                       ftxui::text(tr(vi, "[Esc] Close", "[Esc] Dong")) | ftxui::dim |
                           ftxui::center,
                   }) |
                   ftxui::borderRounded | ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 60) |
                   ftxui::clear_under | ftxui::center;
        }

        const auto latestIt = snap.getLatestProbes().find(dev->getIpv4());
        std::string badgeText = tr(vi, "[UNKNOWN]", "[Chua kiem tra]");
        ftxui::Color badgeColor = ftxui::Color::GrayLight;
        std::string latestRttText = "--";
        if (latestIt != snap.getLatestProbes().end()) {
            const ProbeResult& latest = latestIt->second;
            badgeText = "[" + formatProbeStatus(vi, latest.getStatus()) + "]";
            badgeColor = statusColor(latest.getStatus());
            latestRttText = formatRtt(latest.getRttMs(), "--");
        }

        std::size_t totalChecks = 0;
        std::size_t passChecks = 0;
        double sumRtt = 0.0;
        std::size_t rttCount = 0;
        std::vector<const ProbeResult*> deviceProbes;
        for (const ProbeResult& sample : snap.getRecentProbes()) {
            if (sample.getIpAddress() != dev->getIpv4()) {
                continue;
            }
            ++totalChecks;
            if (sample.isResponding()) {
                ++passChecks;
                if (std::isfinite(sample.getRttMs()) && sample.getRttMs() >= 0.0) {
                    sumRtt += sample.getRttMs();
                    ++rttCount;
                }
            }
            deviceProbes.push_back(&sample);
        }

        std::vector<const AlertRecord*> deviceAlerts;
        for (const AlertRecord& alert : snap.getAlerts()) {
            if (alert.getIpAddress() == dev->getIpv4()) {
                deviceAlerts.push_back(&alert);
            }
        }

        const std::string checksText = totalChecks == 0
                                           ? std::string("0")
                                           : (std::to_string(totalChecks) + " (" +
                                              formatRate(100.0 * static_cast<double>(passChecks) /
                                                         static_cast<double>(totalChecks)) +
                                              ")");
        const std::string avgRttText =
            rttCount == 0 ? std::string("--")
                          : formatRtt(sumRtt / static_cast<double>(rttCount), "--");
        const std::string portsLabel = dev->getPorts().empty()
                                           ? std::string(tr(vi, "ICMP only", "Chi ICMP"))
                                           : formatPorts(dev->getPorts());
        const std::string enabledLabel =
            dev->isEnabled() ? tr(vi, "ON", "Bat") : tr(vi, "OFF", "Tat");

        ftxui::Elements probeLines;
        if (deviceProbes.empty()) {
            probeLines.push_back(
                ftxui::text(tr(vi, "No probe checks yet.", "Chua co luot kiem tra nao.")) |
                ftxui::dim);
        } else {
            const std::size_t maxShow = 6;
            const std::size_t startIdx =
                deviceProbes.size() > maxShow ? deviceProbes.size() - maxShow : 0;
            for (std::size_t i = deviceProbes.size(); i > startIdx; --i) {
                const ProbeResult* sample = deviceProbes[i - 1];
                std::string targetTag = protocolToString(sample->getProtocol());
                if (sample->getProtocol() == Protocol::Tcp) {
                    targetTag += ":" + std::to_string(sample->getPort());
                }
                probeLines.push_back(ftxui::hbox({
                    ftxui::text(padCell(targetTag, 11)) | ftxui::dim,
                    ftxui::text(padCell(formatProbeStatus(vi, sample->getStatus()), 14)) |
                        ftxui::color(statusColor(sample->getStatus())),
                    ftxui::text(formatRtt(sample->getRttMs(), "--")),
                }));
            }
        }

        ftxui::Elements alertLines;
        if (deviceAlerts.empty()) {
            alertLines.push_back(ftxui::text(tr(vi, "No alerts for this device.",
                                                "Chua co canh bao nao cho thiet bi nay.")) |
                                 ftxui::dim);
        } else {
            const std::size_t maxAlerts = 4;
            const std::size_t startIdx =
                deviceAlerts.size() > maxAlerts ? deviceAlerts.size() - maxAlerts : 0;
            for (std::size_t i = deviceAlerts.size(); i > startIdx; --i) {
                const AlertRecord* rec = deviceAlerts[i - 1];
                const bool active = rec->isActive();
                alertLines.push_back(ftxui::hbox({
                    ftxui::text(active ? tr(vi, "[ACTIVE] ", "[DANG LOI] ")
                                       : tr(vi, "[RESOLVED] ", "[PHUC HOI] ")) |
                        ftxui::color(active ? ftxui::Color::Red : ftxui::Color::Green),
                    ftxui::text(fitCell(localizeAlertMessage(vi, rec->getMessage()), 54)),
                }));
            }
        }

        auto leftCol = ftxui::vbox({
            ftxui::hbox({ftxui::text(tr(vi, "ID         : ", "ID         : ")) | ftxui::dim,
                         ftxui::text(std::to_string(dev->getId()))}),
            ftxui::hbox({ftxui::text(tr(vi, "IPv4       : ", "Dia chi IP : ")) | ftxui::dim,
                         ftxui::text(dev->getIpv4())}),
            ftxui::hbox({ftxui::text(tr(vi, "Monitoring : ", "Theo doi   : ")) | ftxui::dim,
                         ftxui::text(enabledLabel) |
                             ftxui::color(dev->isEnabled() ? ftxui::Color::Green
                                                           : ftxui::Color::GrayDark)}),
            ftxui::hbox({ftxui::text(tr(vi, "Ports      : ", "Cong       : ")) | ftxui::dim,
                         ftxui::text(fitCell(portsLabel, 22))}),
        });

        auto rightCol = ftxui::vbox({
            ftxui::hbox({ftxui::text(tr(vi, "Latest RTT    : ", "Do tre moi nhat : ")) | ftxui::dim,
                         ftxui::text(latestRttText)}),
            ftxui::hbox({ftxui::text(tr(vi, "Recent Checks : ", "So lan kiem tra : ")) | ftxui::dim,
                         ftxui::text(checksText)}),
            ftxui::hbox({ftxui::text(tr(vi, "Avg RTT       : ", "Do tre TB       : ")) | ftxui::dim,
                         ftxui::text(avgRttText)}),
            ftxui::hbox({ftxui::text(tr(vi, "Alerts        : ", "Canh bao        : ")) | ftxui::dim,
                         ftxui::text(std::to_string(deviceAlerts.size()))}),
        });

        ftxui::Elements body{
            ftxui::hbox({
                ftxui::text(" " + dev->getName() + " ") | ftxui::bold |
                    ftxui::color(ftxui::Color::Cyan),
                ftxui::filler(),
                ftxui::text(badgeText + " ") | ftxui::bold | ftxui::color(badgeColor),
            }),
            ftxui::separator(),
            ftxui::hbox({leftCol | ftxui::flex, rightCol | ftxui::flex}),
        };
        if (!dev->getNotes().empty()) {
            body.push_back(ftxui::hbox({
                ftxui::text(tr(vi, "Notes      : ", "Ghi chu    : ")) | ftxui::dim,
                ftxui::text(fitCell(dev->getNotes(), 56)),
            }));
        }
        body.push_back(ftxui::separator());
        body.push_back(ftxui::text(tr(vi, "Recent Probes", "Lich su kiem tra")) | ftxui::bold);
        body.push_back(ftxui::vbox(std::move(probeLines)));
        body.push_back(ftxui::separator());
        body.push_back(ftxui::text(tr(vi, "Alerts", "Canh bao")) | ftxui::bold);
        body.push_back(ftxui::vbox(std::move(alertLines)));
        body.push_back(ftxui::separator());
        if (!detailsFeedback.empty()) {
            body.push_back(ftxui::text(detailsFeedback) | ftxui::color(ftxui::Color::Yellow) |
                           ftxui::center);
        }
        body.push_back(ftxui::text(tr(vi, "[E] Edit   [T] Toggle ON/OFF   [Esc] Close",
                                      "[E] Sua   [T] Bat/Tat   [Esc] Dong")) |
                       ftxui::bold | ftxui::center);

        return ftxui::vbox(std::move(body)) | ftxui::borderRounded |
               ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 76) | ftxui::clear_under | ftxui::center;
    });
}

ftxui::Component
buildDeviceModal(AppController& controller, UiLabels& labels, const bool& vietnameseUi,
                 bool& showDeviceModal, std::string& activeFilter, std::string& modalFeedback,
                 std::size_t& visibleSelectedIndex, int& selectedDeviceId, int& editingDeviceId,
                 std::string& nameInput, std::string& ipInput, std::string& portsInput,
                 std::string& notesInput, std::string& searchInput, bool& enabledInput) {
    auto inputName = ftxui::Input(&nameInput, &labels.phName());
    auto inputIp = ftxui::Input(&ipInput, &labels.phIp());
    auto inputPorts = ftxui::Input(&portsInput, &labels.phPorts());
    auto inputNotes = ftxui::Input(&notesInput, &labels.phNotes());
    auto checkboxEnabled = ftxui::Checkbox(&labels.chkEnabled(), &enabledInput);
    auto inputSearch = ftxui::Input(&searchInput, &labels.phSearch());

    auto btnAdd = ftxui::Button(&labels.btnAdd(), [&]() {
        const bool vi = vietnameseUi;
        try {
            const auto ports = parsePorts(portsInput, vi);
            const NetworkDevice created =
                controller.addDevice(nameInput, ipInput, ports, enabledInput, notesInput);
            selectedDeviceId = created.getId();
            modalFeedback.clear();
            editingDeviceId = -1;
            showDeviceModal = false;
        } catch (const std::exception& ex) {
            modalFeedback =
                std::string(tr(vi, "Error: ", "Loi: ")) + localizeExceptionMessage(vi, ex.what());
        }
    });

    auto btnUpdate = ftxui::Button(&labels.btnUpdate(), [&]() {
        const bool vi = vietnameseUi;
        try {
            if (editingDeviceId <= 0) {
                modalFeedback = tr(vi, "No device selected.", "Chua chon thiet bi.");
                return;
            }
            const auto ports = parsePorts(portsInput, vi);
            if (controller.updateDevice(editingDeviceId, nameInput, ipInput, ports, enabledInput,
                                        notesInput)) {
                selectedDeviceId = editingDeviceId;
                modalFeedback.clear();
                showDeviceModal = false;
            } else {
                modalFeedback = tr(vi, "Device update failed.", "Khong the cap nhat thiet bi.");
            }
        } catch (const std::exception& ex) {
            modalFeedback =
                std::string(tr(vi, "Error: ", "Loi: ")) + localizeExceptionMessage(vi, ex.what());
        }
    });

    auto btnDelete = ftxui::Button(&labels.btnDelete(), [&]() {
        const bool vi = vietnameseUi;
        if (editingDeviceId <= 0) {
            modalFeedback = tr(vi, "No device selected.", "Chua chon thiet bi.");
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
            modalFeedback = tr(vi, "Unable to delete device.", "Khong the xoa thiet bi.");
        }
    });

    auto btnSearch = ftxui::Button(&labels.btnSearch(), [&]() {
        activeFilter = searchInput;
        visibleSelectedIndex = 0;
        selectedDeviceId = -1;
        controller.setSelectedIndex(0);
        showDeviceModal = false;
    });

    auto btnClearSearch = ftxui::Button(&labels.btnClearSearch(), [&]() {
        activeFilter.clear();
        searchInput.clear();
        visibleSelectedIndex = 0;
        selectedDeviceId = -1;
        controller.setSelectedIndex(0);
        showDeviceModal = false;
    });

    auto btnCloseDevice = ftxui::Button(&labels.btnClose(), [&]() { showDeviceModal = false; });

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
        const bool vi = vietnameseUi;
        return ftxui::vbox({
                   ftxui::text(
                       tr(vi, " Device Management & Search ", " Quan ly va tim thiet bi ")) |
                       ftxui::bold | ftxui::center,
                   ftxui::separator(),
                   ftxui::hbox({ftxui::text(tr(vi, "Name   : ", "Ten    : ")),
                                inputName->Render() | ftxui::flex}),
                   ftxui::hbox({ftxui::text(tr(vi, "IPv4   : ", "IP     : ")),
                                inputIp->Render() | ftxui::flex}),
                   ftxui::hbox({ftxui::text(tr(vi, "Ports  : ", "Cong   : ")),
                                inputPorts->Render() | ftxui::flex}),
                   ftxui::hbox({ftxui::text(tr(vi, "Notes  : ", "Ghi chu: ")),
                                inputNotes->Render() | ftxui::flex}),
                   checkboxEnabled->Render(),
                   ftxui::separator(),
                   ftxui::hbox({ftxui::text(tr(vi, "Search : ", "Tim    : ")),
                                inputSearch->Render() | ftxui::flex}),
                   ftxui::separator(),
                   deviceActionRow1->Render() | ftxui::center,
                   deviceActionRow2->Render() | ftxui::center,
                   modalFeedback.empty() ? ftxui::text(tr(vi, "Esc to close", "Nhan Esc de dong")) |
                                               ftxui::dim | ftxui::center
                                         : ftxui::text(modalFeedback) |
                                               ftxui::color(ftxui::Color::Yellow) | ftxui::center,
               }) |
               ftxui::borderRounded | ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 68) |
               ftxui::clear_under | ftxui::center;
    });
}

ftxui::Component buildStorageModal(AppController& controller, const UiLabels& labels,
                                   const bool& vietnameseUi, bool& showStorageModal,
                                   std::string& storageFeedback, std::size_t& visibleSelectedIndex,
                                   int& selectedDeviceId) {
    auto btnSaveCsv = ftxui::Button(&labels.btnSaveCsv(), [&]() {
        if (controller.saveAllData()) {
            storageFeedback.clear();
            showStorageModal = false;
        } else {
            storageFeedback =
                localizeStatusMessage(vietnameseUi, controller.getSnapshot().getStatusMessage());
        }
    });

    auto btnLoadCsv = ftxui::Button(&labels.btnLoadCsv(), [&]() {
        if (controller.loadInitialData()) {
            storageFeedback.clear();
            visibleSelectedIndex = 0;
            selectedDeviceId = -1;
            controller.setSelectedIndex(0);
            showStorageModal = false;
        } else {
            storageFeedback =
                localizeStatusMessage(vietnameseUi, controller.getSnapshot().getStatusMessage());
        }
    });

    auto btnCloseStorage = ftxui::Button(&labels.btnClose(), [&]() {
        storageFeedback.clear();
        showStorageModal = false;
    });

    auto storageControls = ftxui::Container::Horizontal({btnSaveCsv, btnLoadCsv, btnCloseStorage});

    return ftxui::Renderer(storageControls, [&, storageControls]() {
        const bool vi = vietnameseUi;
        return ftxui::vbox({
                   ftxui::text(tr(vi, " CSV Persistence ", " Luu va mo file CSV ")) | ftxui::bold |
                       ftxui::center,
                   ftxui::separator(),
                   ftxui::text(std::string(tr(vi, "Directory: ", "Thu muc  : ")) +
                               fitCell(controller.getDataDir(), 45)),
                   ftxui::text(tr(vi, "Files: devices.csv, probes.csv, events.csv",
                                  "Cac file: devices.csv, probes.csv, events.csv")) |
                       ftxui::dim,
                   ftxui::separator(),
                   storageControls->Render() | ftxui::center,
                   storageFeedback.empty()
                       ? ftxui::text(tr(vi, "Esc to close", "Nhan Esc de dong")) | ftxui::dim |
                             ftxui::center
                       : ftxui::text(storageFeedback) | ftxui::color(ftxui::Color::Yellow) |
                             ftxui::center,
               }) |
               ftxui::borderRounded | ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 60) |
               ftxui::clear_under | ftxui::center;
    });
}

// --- Xu ly phim tat tren giao dien ---

bool handleDetailsModalKey(ftxui::Event event, AppController& controller,
                           const std::string& activeFilter, int& selectedDeviceId,
                           int& editingDeviceId, int detailsDeviceId, bool vietnameseUi,
                           bool& showDetailsModal, bool& showDeviceModal,
                           std::string& detailsFeedback, std::string& modalFeedback,
                           std::string& nameInput, std::string& ipInput, std::string& portsInput,
                           std::string& notesInput, std::string& searchInput, bool& enabledInput) {
    if (event == ftxui::Event::Escape) {
        detailsFeedback.clear();
        showDetailsModal = false;
        return true;
    }
    if (event == ftxui::Event::Character('e') || event == ftxui::Event::Character('E')) {
        const AppSnapshot snap = controller.getSnapshot();
        const NetworkDevice* dev = findDeviceByIdInSnapshot(snap, detailsDeviceId);
        if (dev == nullptr) {
            detailsFeedback.clear();
            showDetailsModal = false;
            return true;
        }
        selectedDeviceId = dev->getId();
        showDetailsModal = false;
        detailsFeedback.clear();
        modalFeedback.clear();
        populateDeviceFormFromDevice(*dev, editingDeviceId, nameInput, ipInput, portsInput,
                                     notesInput, enabledInput);
        searchInput = activeFilter;
        showDeviceModal = true;
        return true;
    }
    if (event == ftxui::Event::Character('t') || event == ftxui::Event::Character('T')) {
        const AppSnapshot snap = controller.getSnapshot();
        const NetworkDevice* dev = findDeviceByIdInSnapshot(snap, detailsDeviceId);
        if (dev == nullptr) {
            detailsFeedback.clear();
            showDetailsModal = false;
            return true;
        }
        try {
            if (!controller.updateDevice(dev->getId(), dev->getName(), dev->getIpv4(),
                                         dev->getPorts(), !dev->isEnabled(), dev->getNotes())) {
                detailsFeedback =
                    tr(vietnameseUi, "Unable to toggle device.", "Khong the doi trang thai.");
            } else {
                detailsFeedback.clear();
            }
        } catch (const std::exception& ex) {
            detailsFeedback = localizeExceptionMessage(vietnameseUi, ex.what());
        }
        return true;
    }
    // Chan phim dieu huong va phim tat khi hop thoai chi tiet dang mo.
    return event.is_character() || event == ftxui::Event::Return ||
           event == ftxui::Event::ArrowUp || event == ftxui::Event::ArrowDown ||
           event == ftxui::Event::ArrowLeft || event == ftxui::Event::ArrowRight ||
           event == ftxui::Event::Tab || event == ftxui::Event::TabReverse;
}

bool handleMainKeyEvent(ftxui::Event event, AppController& controller,
                        ftxui::ScreenInteractive& screen, UiLabels& labels, bool& vietnameseUi,
                        const std::string& activeFilter, std::size_t& visibleSelectedIndex,
                        int& selectedDeviceId, int& editingDeviceId, int& detailsDeviceId,
                        bool& showDeviceModal, bool& showStorageModal, bool& showDetailsModal,
                        std::string& modalFeedback, std::string& storageFeedback,
                        std::string& detailsFeedback, std::string& nameInput, std::string& ipInput,
                        std::string& portsInput, std::string& notesInput, std::string& searchInput,
                        bool& enabledInput) {
    if (showDeviceModal || showStorageModal) {
        if (event == ftxui::Event::Escape) {
            showDeviceModal = false;
            showStorageModal = false;
            return true;
        }
        return false;
    }
    if (showDetailsModal) {
        return handleDetailsModalKey(
            event, controller, activeFilter, selectedDeviceId, editingDeviceId, detailsDeviceId,
            vietnameseUi, showDetailsModal, showDeviceModal, detailsFeedback, modalFeedback,
            nameInput, ipInput, portsInput, notesInput, searchInput, enabledInput);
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
    if (event == ftxui::Event::Character('l') || event == ftxui::Event::Character('L')) {
        vietnameseUi = !vietnameseUi;
        labels.setLanguage(vietnameseUi);
        return true;
    }
    if (event == ftxui::Event::Return) {
        const std::vector<NetworkDevice> visible =
            filterDevices(controller.getSnapshot().getDevices(), activeFilter);
        if (!visible.empty()) {
            const std::size_t idx = clampSelection(visible, visibleSelectedIndex, selectedDeviceId);
            detailsDeviceId = visible[idx].getId();
            detailsFeedback.clear();
            showDetailsModal = true;
        }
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

// --- Khoi tao va vong lap su kien FTXUI ---

Dashboard::Dashboard(AppController& controller) : controller_(controller) {}

int Dashboard::run() {
    auto screen = ftxui::ScreenInteractive::Fullscreen();
    bool showDeviceModal = false, showStorageModal = false, showDetailsModal = false;
    bool enabledInput = true;
    UiLabels labels;
    labels.setLanguage(vietnameseUi_);
    std::string activeFilter, modalFeedback, storageFeedback, detailsFeedback;
    std::string nameInput, ipInput, portsInput, notesInput, searchInput;
    std::size_t visibleSelectedIndex = 0;
    int selectedDeviceId = -1, editingDeviceId = -1, detailsDeviceId = -1;
    auto cleanup = [&]() {
        controller_.setOnStateChanged(nullptr);
        controller_.cancelActiveOperation();
        controller_.waitForBackgroundTask();
    };
    try {
        controller_.setOnStateChanged([&screen]() { screen.PostEvent(ftxui::Event::Custom); });
        auto deviceModalRenderer =
            buildDeviceModal(controller_, labels, vietnameseUi_, showDeviceModal, activeFilter,
                             modalFeedback, visibleSelectedIndex, selectedDeviceId, editingDeviceId,
                             nameInput, ipInput, portsInput, notesInput, searchInput, enabledInput);
        auto storageModalRenderer =
            buildStorageModal(controller_, labels, vietnameseUi_, showStorageModal, storageFeedback,
                              visibleSelectedIndex, selectedDeviceId);
        auto detailsModalRenderer =
            buildDetailsModal(controller_, detailsDeviceId, vietnameseUi_, detailsFeedback);
        auto mainRenderer = ftxui::Renderer([&]() {
            const AppSnapshot snap = controller_.getSnapshot();
            const std::vector<NetworkDevice> visible =
                filterDevices(snap.getDevices(), activeFilter);
            const std::size_t selected =
                clampSelection(visible, visibleSelectedIndex, selectedDeviceId);
            return ftxui::vbox({
                       buildHeaderElement(snap, vietnameseUi_) | ftxui::border,
                       ftxui::hbox({buildDeviceTablePane(snap, visible, selected, activeFilter,
                                                         vietnameseUi_),
                                    buildAlertsAndProbesPane(snap, vietnameseUi_)}) |
                           ftxui::flex,
                       buildFooterElement(snap, vietnameseUi_) | ftxui::border,
                   }) |
                   ftxui::flex;
        });
        auto layered = mainRenderer | ftxui::Modal(deviceModalRenderer, &showDeviceModal) |
                       ftxui::Modal(storageModalRenderer, &showStorageModal) |
                       ftxui::Modal(detailsModalRenderer, &showDetailsModal);
        auto root = ftxui::CatchEvent(layered, [&](ftxui::Event event) -> bool {
            return handleMainKeyEvent(event, controller_, screen, labels, vietnameseUi_,
                                      activeFilter, visibleSelectedIndex, selectedDeviceId,
                                      editingDeviceId, detailsDeviceId, showDeviceModal,
                                      showStorageModal, showDetailsModal, modalFeedback,
                                      storageFeedback, detailsFeedback, nameInput, ipInput,
                                      portsInput, notesInput, searchInput, enabledInput);
        });
        screen.Loop(root);
    } catch (...) {
        cleanup();
        throw;
    }
    cleanup();
    return 0;
}
