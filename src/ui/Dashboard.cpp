#include "Dashboard.h"

#include "MacResolver.h"
#include "MonitoringEngine.h"
#include "NetworkOperations.h"
#include "RFRegisterReader.h"
#include "Types.h"
#include "WifiTelemetry.h"
#include "eye_horus/AdvisorReport.h"
#include "eye_horus/ScanScope.h"
#include "eye_horus/Topology.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <functional>
#include <future>
#include <iomanip>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <ftxui/component/component.hpp>
#include <ftxui/component/component_options.hpp>
#include <ftxui/component/event.hpp>
#include <ftxui/component/screen_interactive.hpp>
#include <ftxui/dom/elements.hpp>
#include <ftxui/screen/color.hpp>

namespace {

// --- Ho tro dinh dang va xu ly chuoi ---

const char* tr(bool vi, const char* enText, const char* viText) {
    return vi ? viText : enText;
}

std::string toLowerAscii(const std::string& text) {
    std::string out = text;
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    return out;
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
    return text.size() >= width ? text : text + std::string(width - text.size(), ' ');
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
    return std::string(negative ? "-" : "") + std::to_string(absScaled / 10ULL) + "." +
           std::to_string(absScaled % 10ULL);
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

const NetworkDevice* findDeviceById(const AppSnapshot& snap, int deviceId) {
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

ftxui::Color statusColor(ProbeStatus status) {
    switch (status) {
        case ProbeStatus::Responding:
            return ftxui::Color::Green;
        case ProbeStatus::Refused:
            return ftxui::Color::Yellow;
        case ProbeStatus::NoReply:
        case ProbeStatus::Timeout:
            return ftxui::Color::Red;
        case ProbeStatus::Error:
            return ftxui::Color::Yellow;
    }
    return ftxui::Color::GrayLight;
}

// --- Chuyen doi thong bao sang tieng Viet khong dau ---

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
            return "Khong phan hoi";
        case ProbeStatus::Error:
            return "Loi";
    }
    return "Loi";
}

std::string localizeErrorText(bool vi, const std::string& msg) {
    if (!vi) {
        return msg;
    }
    static constexpr std::array<std::pair<const char*, const char*>, 22> kExactErrors{{
        {"Device name must not be empty or whitespace.", "Ten thiet bi khong duoc de trong."},
        {"Invalid subnet prefix or host range.", "Dai mang /24 hoac khoang host khong hop le."},
        {"TCP port must be in range 1-65535.", "Cong TCP phai trong khoang 1-65535."},
        {"Invalid TCP port (must be 1-65535)", "Cong TCP phai trong khoang 1-65535."},
        {"Network monitors must not be null.", "Bo kiem tra mang khong duoc rong."},
        {"unknown exception.", "Loi khong xac dinh."},
        {"unknown error.", "Loi khong xac dinh."},
        {"text after closing quote", "Du ky tu sau dau ngoac kep trong CSV."},
        {"quote inside field", "Dau ngoac kep sai vi tri trong CSV."},
        {"unclosed quote", "Thieu dau ngoac kep dong trong CSV."},
        {"invalid number", "Gia tri so khong hop le trong CSV."},
        {"number out of range", "Gia tri so vuot gioi han trong CSV."},
        {"invalid enabled value", "Gia tri Bat/Tat khong hop le trong CSV."},
        {"invalid protocol", "Giao thuc khong hop le trong CSV."},
        {"invalid status", "Trang thai kiem tra khong hop le trong CSV."},
        {"invalid alert status", "Trang thai canh bao khong hop le trong CSV."},
        {"invalid port", "So cong khong hop le trong CSV."},
        {"invalid rtt", "Gia tri RTT khong hop le trong CSV."},
        {"invalid device row", "Dong thiet bi khong hop le trong CSV."},
        {"invalid or duplicate device", "Thiet bi loi hoac trung IP trong CSV."},
        {"invalid probe row", "Dong lich su kiem tra khong hop le trong CSV."},
        {"invalid event row", "Dong su kien khong hop le trong CSV."},
    }};
    for (const auto& entry : kExactErrors) {
        if (msg == entry.first) {
            return entry.second;
        }
    }
    static constexpr std::array<std::pair<const char*, const char*>, 5> kPrefixErrors{{
        {"Invalid IPv4 address: ", "Dia chi IPv4 khong hop le: "},
        {"Duplicate IPv4 address: ", "Dia chi IPv4 bi trung: "},
        {"not a file: ", "Khong phai tep hop le: "},
        {"cannot open ", "Khong mo duoc tep "},
        {"cannot read ", "Khong doc duoc tep "},
    }};
    for (const auto& entry : kPrefixErrors) {
        const std::string prefix(entry.first);
        if (msg.rfind(prefix, 0) == 0) {
            return std::string(entry.second) + msg.substr(prefix.size());
        }
    }
    return msg;
}

std::string localizeAlertMessage(bool vi, const std::string& msg) {
    if (!vi) {
        return msg;
    }
    if (msg.rfind("High RTT: ", 0) == 0) {
        const auto msPos = msg.find(" ms (threshold: ", 10);
        if (msPos != std::string::npos) {
            const auto endPos = msg.find(" ms)", msPos + 16);
            if (endPos != std::string::npos) {
                try {
                    const double rttVal = std::stod(msg.substr(10, msPos - 10));
                    const double limitVal = std::stod(msg.substr(msPos + 16, endPos - msPos - 16));
                    return "Do tre cao: " + formatOneDecimal(rttVal) + " ms (>" +
                           formatOneDecimal(limitVal) + ")";
                } catch (...) {
                }
            }
        }
        return "Do tre cao";
    }
    static constexpr std::array<std::pair<const char*, const char*>, 4> kAlertPrefixes{{
        {"TIMEOUT", "Khong phan hoi"},
        {"NO_REPLY", "Khong phan hoi"},
        {"REFUSED", "Tu choi ket noi"},
        {"ERROR", "Loi kiem tra"},
    }};
    for (const auto& entry : kAlertPrefixes) {
        const std::string tag(entry.first);
        if (msg == tag) {
            return entry.second;
        }
        if (msg.rfind(tag + ": ", 0) == 0) {
            return std::string(entry.second) + ": " +
                   localizeErrorText(true, msg.substr(tag.size() + 2));
        }
    }
    return msg;
}

std::string translateBracketSuffix(const std::string& text, const std::string& enTag,
                                   const std::string& viLabel) {
    const auto openPos = text.rfind(" (");
    if (openPos == std::string::npos || text.size() < openPos + 2 + enTag.size()) {
        return text;
    }
    if (text.compare(text.size() - enTag.size(), enTag.size(), enTag) != 0) {
        return text;
    }
    const std::string count = text.substr(openPos + 2, text.size() - openPos - 2 - enTag.size());
    return text.substr(0, openPos) + " (bo qua " + count + " " + viLabel + ")";
}

std::string localizeStatusMessage(bool vi, const std::string& msg) {
    if (!vi) {
        return msg;
    }
    // AppController appends the publication state after " | "; translate both halves.
    static const std::string kPublished = " | Completed cycle #";
    static const std::string kUnpublished = " | Cycle not published";
    if (const auto pos = msg.rfind(kPublished); pos != std::string::npos) {
        return localizeStatusMessage(true, msg.substr(0, pos)) + " | Chu ky hoan tat #" +
               msg.substr(pos + kPublished.size());
    }
    if (const auto pos = msg.rfind(kUnpublished); pos != std::string::npos) {
        return localizeStatusMessage(true, msg.substr(0, pos)) +
               " | Chu ky khong duoc cong bo (chua du phep do hoac danh sach da doi)";
    }
    static const std::string kJournal = " Journal unavailable/write errors: ";
    if (const auto pos = msg.rfind(kJournal); pos != std::string::npos) {
        return localizeStatusMessage(true, msg.substr(0, pos)) +
               " Loi ghi nhat ky: " + msg.substr(pos + kJournal.size());
    }
    if (msg.rfind("Ready.", 0) == 0) {
        return "San sang. Nhan D de tim thiet bi hoac S de kiem tra.";
    }
    static constexpr std::array<std::pair<const char*, const char*>, 6> kExactStatuses{{
        {"View refreshed.", "Da lam moi man hinh."},
        {"Operation already in progress.", "Dang co tac vu khac dang chay."},
        {"Cancelling active operation...", "Dang dung tac vu hien tai..."},
        {"No enabled devices to probe.", "Khong co thiet bi nao dang bat."},
        {"Cannot load CSV while an operation is in progress.",
         "Khong the mo file khi dang co tac vu chay."},
        {"Failed to save one or more CSV files.", "Khong the luu mot hoac nhieu file CSV."},
    }};
    for (const auto& entry : kExactStatuses) {
        if (msg == entry.first) {
            return entry.second;
        }
    }
    static constexpr std::array<std::pair<const char*, const char*>, 7> kErrorPrefixes{{
        {"Load failed: ", "Loi doc file: "},
        {"Save failed: ", "Loi luu file: "},
        {"Discovery error: ", "Loi tim mang: "},
        {"Probe error: ", "Loi kiem tra: "},
        {"TCP port scan skipped: ", "Bo qua quet cong TCP: "},
        {"Discovery launch failed: ", "Khong mo duoc tac vu tim mang: "},
        {"Probe launch failed: ", "Khong mo duoc tac vu kiem tra: "},
    }};
    for (const auto& entry : kErrorPrefixes) {
        const std::string prefix(entry.first);
        if (msg.rfind(prefix, 0) == 0) {
            return std::string(entry.second) + localizeErrorText(true, msg.substr(prefix.size()));
        }
    }
    static constexpr std::array<std::pair<const char*, const char*>, 5> kPlainPrefixes{{
        {"Saved CSV files to ", "Da luu cac file CSV vao "},
        {"Discovering ", "Dang tim thiet bi trong "},
        {"Added device ", "Da them thiet bi "},
        {"Updated device ", "Da cap nhat thiet bi "},
        {"Removed device ", "Da xoa thiet bi "},
    }};
    for (const auto& entry : kPlainPrefixes) {
        const std::string prefix(entry.first);
        if (msg.rfind(prefix, 0) == 0) {
            return std::string(entry.second) + msg.substr(prefix.size());
        }
    }
    if (msg.rfind("Loaded ", 0) == 0) {
        const auto pos = msg.find(" device(s) from ");
        if (pos != std::string::npos) {
            return "Da nap " + msg.substr(7, pos - 7) + " thiet bi tu " +
                   translateBracketSuffix(msg.substr(pos + 16),
                                          " invalid/duplicate row(s) skipped)", "dong loi/trung");
        }
    }
    if (msg.rfind("Discovery complete: ", 0) == 0 || msg.rfind("Discovery cancelled: ", 0) == 0) {
        const bool cancelled = msg.rfind("Discovery cancelled: ", 0) == 0;
        const std::size_t offset = cancelled ? 21U : 20U;
        const auto pos = msg.find(" active host(s) on ");
        if (pos != std::string::npos) {
            return std::string(cancelled ? "Da dung tim kiem: " : "Tim xong: ") +
                   msg.substr(offset, pos - offset) + " may hoat dong trong " +
                   msg.substr(pos + 19);
        }
    }
    if (msg.rfind("Probing ", 0) == 0) {
        const auto pos = msg.find(" enabled device(s)...");
        if (pos != std::string::npos) {
            return "Dang kiem tra " + msg.substr(8, pos - 8) + " thiet bi dang bat...";
        }
    }
    if (msg.rfind("Probe cycle complete: ", 0) == 0 ||
        msg.rfind("Probe cycle cancelled after ", 0) == 0) {
        const bool cancelled = msg.rfind("Probe cycle cancelled after ", 0) == 0;
        const std::size_t offset = cancelled ? 28U : 22U;
        const auto pos = msg.find(" device(s) checked.");
        if (pos != std::string::npos) {
            const std::string suffix = translateBracketSuffix(
                msg.substr(pos + 19), " TCP scan(s) skipped)", "luot quet TCP");
            return std::string(cancelled ? "Da dung kiem tra sau " : "Kiem tra xong: da do ") +
                   msg.substr(offset, pos - offset) + " thiet bi." + suffix;
        }
    }
    return msg;
}

// UI-thread state. Hardware and Wi-Fi telemetry are deliberately independent lists.
class RfScreenState {
private:
    rfdiag::RFRegisterReader reader_;
    std::vector<std::pair<rfdiag::Adapter, rfdiag::Result>> hardware_;
    std::vector<WifiSample> wifi_;
    std::size_t hardwareIndex_ = 0;
    std::size_t wifiIndex_ = 0;
    std::size_t registerPage_ = 0;
    bool wifiTab_ = false;
    bool mapTab_ = false;
    WifiScanResult nearby_;
    std::vector<eyehorus::MappedLink> links_;
    std::string mapError_;
    bool snapshotLoaded_ = false;
    std::string hardwareError_;
    std::string wifiError_;
    std::string feedback_;

    static std::size_t clamp(std::size_t index, std::size_t count) {
        return count == 0 ? 0 : std::min(index, count - 1);
    }

public:
    static constexpr std::size_t kPageSize = 5;

    void replaceHardware(std::vector<std::pair<rfdiag::Adapter, rfdiag::Result>> rows) {
        hardware_ = std::move(rows);
        hardwareIndex_ = clamp(hardwareIndex_, hardware_.size());
        registerPage_ = 0;
    }

    void replaceWifi(std::vector<WifiSample> rows) {
        wifi_ = std::move(rows);
        wifiIndex_ = clamp(wifiIndex_, wifi_.size());
    }

    void refresh() {
        hardwareError_.clear();
        wifiError_.clear();
        try {
            std::vector<std::pair<rfdiag::Adapter, rfdiag::Result>> rows;
            for (const auto& adapter : rfdiag::RFRegisterReader::enumerateLocal()) {
                rows.emplace_back(adapter, reader_.read(adapter));
            }
            replaceHardware(std::move(rows));
        } catch (const std::exception& ex) {
            replaceHardware({});
            hardwareError_ = ex.what();
        }
        try {
            replaceWifi(WifiTelemetry::collect());
            nearby_ = WifiTelemetry::scan(false);
        } catch (const std::exception& ex) {
            replaceWifi({});
            wifiError_ = ex.what();
        }
    }

    void readSelectedLive() {
        if (wifiTab_ || mapTab_ || hardware_.empty()) {
            feedback_ = "Select a local adapter on the Hardware tab first.";
            return;
        }
        try {
            auto& row = hardware_[hardwareIndex_];
            row.second = rfdiag::RFRegisterReader::readLive(row.first);
            registerPage_ = 0;
            feedback_ = row.second.detail();
        } catch (const std::exception& ex) {
            feedback_ = ex.what();
        }
    }

    void importSnapshot(const std::string& path) {
        try {
            rfdiag::RFRegisterReader replacement;
            replacement.addSnapshotFile(path);
            reader_ = std::move(replacement);
            snapshotLoaded_ = true;
            refresh();
            feedback_ = "Snapshot loaded; only exact hardware/driver matches are displayed.";
        } catch (const std::exception& ex) {
            feedback_ = std::string("Snapshot rejected: ") + ex.what();
        }
    }

    void clearSnapshot() {
        reader_ = rfdiag::RFRegisterReader();
        snapshotLoaded_ = false;
        refresh();
        feedback_ = "Imported snapshot cleared.";
    }

    bool wifiTab() const {
        return wifiTab_;
    }
    void setWifiTab(bool value) {
        wifiTab_ = value;
        mapTab_ = false;
    }
    bool mapTab() const {
        return mapTab_;
    }
    void showMap(const std::string& directory) {
        wifiTab_ = false;
        mapTab_ = true;
        mapError_.clear();
        links_.clear();
        try {
            const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch());
            links_ = eyehorus::buildTopology(eyehorus::TopologyStore(directory).load(),
                                             static_cast<std::uint64_t>(now.count()));
        } catch (const std::exception& ex) {
            mapError_ = ex.what();
        }
    }
    const auto& links() const {
        return links_;
    }
    const WifiScanResult& nearby() const {
        return nearby_;
    }
    void setNearby(WifiScanResult result) {
        nearby_ = std::move(result);
    }
    bool snapshotLoaded() const {
        return snapshotLoaded_;
    }
    const std::string& feedback() const {
        return feedback_;
    }
    const std::string& error() const {
        return mapTab_ ? mapError_ : wifiTab_ ? wifiError_ : hardwareError_;
    }
    void clearFeedback() {
        feedback_.clear();
    }
    const auto& hardware() const {
        return hardware_;
    }
    const auto& wifi() const {
        return wifi_;
    }
    std::size_t selection() const {
        return wifiTab_ ? wifiIndex_ : hardwareIndex_;
    }

    void move(int direction) {
        if (mapTab_) {
            return;
        }
        auto& index = wifiTab_ ? wifiIndex_ : hardwareIndex_;
        const auto count = wifiTab_ ? wifi_.size() : hardware_.size();
        if (direction < 0 && index > 0) {
            --index;
        } else if (direction > 0 && count > 0 && index < count - 1) {
            ++index;
        }
        if (!wifiTab_) {
            registerPage_ = 0;
        }
    }

    std::size_t registerCount() const {
        if (hardware_.empty()) {
            return 0;
        }
        const auto& result = hardware_[hardwareIndex_].second;
        return result.status() == rfdiag::Status::LiveRead ||
                       result.status() == rfdiag::Status::ImportedSnapshot
                   ? result.samples().size()
                   : 0;
    }

    std::size_t pageCount() const {
        const auto count = registerCount();
        return count == 0 ? 1 : 1 + (count - 1) / kPageSize;
    }

    std::size_t page() const {
        return registerPage_;
    }
    std::size_t firstRow() const {
        return registerPage_ * kPageSize;
    }
    std::size_t endRow() const {
        return std::min(firstRow() + kPageSize, registerCount());
    }

    void movePage(int direction) {
        if (direction < 0 && registerPage_ > 0) {
            --registerPage_;
        } else if (direction > 0 && registerPage_ < pageCount() - 1) {
            ++registerPage_;
        }
    }
};

std::string rfDisplay(std::string value) {
    if (value.empty()) {
        return "N/A";
    }
    // Do not send control characters from OS metadata or imported files to a terminal.
    for (char& ch : value) {
        const auto byte = static_cast<unsigned char>(ch);
        if (byte < 32 || byte == 127) {
            ch = '?';
        }
    }
    return value;
}

std::string rfHex(std::uint32_t value) {
    std::ostringstream out;
    out << "0x" << std::uppercase << std::hex << std::setfill('0') << std::setw(8) << value;
    return out.str();
}

std::string rfMetric(int value, const char* unit) {
    return value == -1 ? "N/A" : std::to_string(value) + unit;
}

std::string rfSnr(const WifiSample& sample) {
    if (sample.rssiDbm() == -1 || sample.noiseDbm() == -1) {
        return "N/A";
    }
    return std::to_string(static_cast<long long>(sample.rssiDbm()) - sample.noiseDbm()) + " dB";
}

// --- Lop dong goi trang thai va giao dien FTXUI ---

class DashboardUi {
private:
    AppController& controller_;
    bool& vietnameseUi_;

    bool showDeviceModal_ = false;
    bool showStorageModal_ = false;
    bool showDetailsModal_ = false;
    bool enabledInput_ = true;

    std::size_t visibleSelectedIndex_ = 0;
    int selectedDeviceId_ = -1;
    int editingDeviceId_ = -1;
    int detailsDeviceId_ = -1;

    std::string activeFilter_;
    std::string modalFeedback_;
    std::string storageFeedback_;
    std::string detailsFeedback_;
    nethealth::MonitoringScheduler scheduler_;
    std::size_t intervalIndex_ = 1;
    std::string schedulerFeedback_;
    std::string wifiSummary_;
    RfScreenState rfState_;
    bool showRfScreen_ = false;
    std::future<WifiScanResult> wifiScan_;
    std::atomic<bool> wifiScanDone_{false};
    std::function<void()> wakeScreen_;
    bool showNetworkScreen_ = false;
    bool showToolScreen_ = false;
    int toolView_ = 1; // 1 suggestions, 2 all tools, 3 investigation steps
    std::size_t toolLine_ = 0;
    std::vector<std::string> toolLines_;
    netops::NetworkEnvironment environment_;
    std::size_t interfaceIndex_ = 0;
    std::string networkFeedback_;
    std::vector<std::string> journalLines_;
    int journalDeviceId_ = -1;
    std::map<std::string, MacLookupResult> macResults_;
    std::string nameInput_;
    std::string ipInput_;
    std::string portsInput_;
    std::string notesInput_;
    std::string searchInput_;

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

    void refreshLabels() {
        const bool vi = vietnameseUi_;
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

    void cleanup() {
        scheduler_.stop();
        if (wifiScan_.valid()) {
            wifiScan_.wait(); // the scan thread still refers to this screen
        }
        controller_.setOnStateChanged(nullptr);
        controller_.cancelActiveOperation();
        controller_.waitForBackgroundTask();
    }

    std::size_t clampSelection(const std::vector<NetworkDevice>& visible) {
        if (visible.empty()) {
            visibleSelectedIndex_ = 0;
            selectedDeviceId_ = -1;
            return 0;
        }
        if (selectedDeviceId_ > 0) {
            for (std::size_t i = 0; i < visible.size(); ++i) {
                if (visible[i].getId() == selectedDeviceId_) {
                    visibleSelectedIndex_ = i;
                    return i;
                }
            }
        }
        visibleSelectedIndex_ = std::min(visibleSelectedIndex_, visible.size() - 1);
        selectedDeviceId_ = visible[visibleSelectedIndex_].getId();
        return visibleSelectedIndex_;
    }

    void moveSelection(int delta) {
        const std::vector<NetworkDevice> visible =
            filterDevices(controller_.getSnapshot().getDevices(), activeFilter_);
        if (visible.empty()) {
            clampSelection(visible);
            controller_.setSelectedIndex(0);
            return;
        }
        const std::size_t current = clampSelection(visible);
        const std::size_t maxIdx = visible.size() - 1;
        if (delta > 0) {
            const auto step = static_cast<std::size_t>(delta);
            visibleSelectedIndex_ = (maxIdx - current) < step ? maxIdx : (current + step);
        } else if (delta < 0) {
            const auto step = static_cast<std::size_t>(-delta);
            visibleSelectedIndex_ = current > step ? (current - step) : 0;
        }
        selectedDeviceId_ = visible[visibleSelectedIndex_].getId();
        controller_.setSelectedIndex(visibleSelectedIndex_);
    }

    void syncSelectionToController() {
        const std::vector<NetworkDevice> visible =
            filterDevices(controller_.getSnapshot().getDevices(), activeFilter_);
        clampSelection(visible);
        controller_.setSelectedIndex(visibleSelectedIndex_);
    }

    ftxui::Component singleLineInput(std::string& content, std::string& placeholder) {
        ftxui::InputOption option;
        option.multiline = false;
        return ftxui::Input(&content, &placeholder, option);
    }

    const NetworkDevice* lookupDetailsDevice(const AppSnapshot& snap) {
        const NetworkDevice* dev = findDeviceById(snap, detailsDeviceId_);
        if (dev == nullptr) {
            detailsFeedback_.clear();
            showDetailsModal_ = false;
        }
        return dev;
    }

    void fillDeviceForm(const NetworkDevice& dev) {
        editingDeviceId_ = dev.getId();
        nameInput_ = dev.getName();
        ipInput_ = dev.getIpv4();
        portsInput_ = formatPorts(dev.getPorts());
        if (portsInput_ == "-") {
            portsInput_.clear();
        }
        notesInput_ = dev.getNotes();
        enabledInput_ = dev.isEnabled();
    }

    void openDeviceModal() {
        const std::vector<NetworkDevice> visible =
            filterDevices(controller_.getSnapshot().getDevices(), activeFilter_);
        modalFeedback_.clear();
        if (!visible.empty()) {
            fillDeviceForm(visible[clampSelection(visible)]);
        } else {
            editingDeviceId_ = -1;
            nameInput_.clear();
            ipInput_.clear();
            portsInput_.clear();
            notesInput_.clear();
            enabledInput_ = true;
        }
        searchInput_ = activeFilter_;
        showDeviceModal_ = true;
    }

    void onAddDevice() {
        try {
            const auto ports = parsePorts(portsInput_, vietnameseUi_);
            const NetworkDevice created =
                controller_.addDevice(nameInput_, ipInput_, ports, enabledInput_, notesInput_);
            selectedDeviceId_ = created.getId();
            syncSelectionToController();
            modalFeedback_.clear();
            editingDeviceId_ = -1;
            showDeviceModal_ = false;
        } catch (const std::exception& ex) {
            modalFeedback_ = std::string(tr(vietnameseUi_, "Error: ", "Loi: ")) +
                             localizeErrorText(vietnameseUi_, ex.what());
        }
    }

    void onUpdateDevice() {
        try {
            if (editingDeviceId_ <= 0) {
                modalFeedback_ = tr(vietnameseUi_, "No device selected.", "Chua chon thiet bi.");
                return;
            }
            const auto ports = parsePorts(portsInput_, vietnameseUi_);
            if (controller_.updateDevice(editingDeviceId_, nameInput_, ipInput_, ports,
                                         enabledInput_, notesInput_)) {
                selectedDeviceId_ = editingDeviceId_;
                syncSelectionToController();
                modalFeedback_.clear();
                showDeviceModal_ = false;
            } else {
                modalFeedback_ =
                    tr(vietnameseUi_, "Device update failed.", "Khong the cap nhat thiet bi.");
            }
        } catch (const std::exception& ex) {
            modalFeedback_ = std::string(tr(vietnameseUi_, "Error: ", "Loi: ")) +
                             localizeErrorText(vietnameseUi_, ex.what());
        }
    }

    void onDeleteDevice() {
        if (editingDeviceId_ <= 0) {
            modalFeedback_ = tr(vietnameseUi_, "No device selected.", "Chua chon thiet bi.");
            return;
        }
        if (controller_.removeDevice(editingDeviceId_)) {
            editingDeviceId_ = -1;
            selectedDeviceId_ = -1;
            syncSelectionToController();
            showDeviceModal_ = false;
        } else {
            modalFeedback_ =
                tr(vietnameseUi_, "Unable to delete device.", "Khong the xoa thiet bi.");
        }
    }

    // --- Dung cac khung giao dien chinh ---

    int monitorInterval() const {
        constexpr std::array<int, 4> intervals{{5, 15, 30, 60}};
        return intervals[intervalIndex_];
    }

    void toggleMonitoring() {
        try {
            schedulerFeedback_.clear();
            if (scheduler_.running()) {
                scheduler_.stop();
                return;
            }
            // No automatic subnet discovery: check only enabled configured devices.
            scheduler_.start(std::chrono::seconds(monitorInterval()), [this]() {
                if (!controller_.isOperationRunning()) {
                    const auto snap = controller_.getSnapshot();
                    const bool hasEnabled =
                        std::any_of(snap.getDevices().begin(), snap.getDevices().end(),
                                    [](const NetworkDevice& device) { return device.isEnabled(); });
                    if (hasEnabled) {
                        controller_.startProbeCycle();
                    }
                }
            });
        } catch (const std::exception& ex) {
            schedulerFeedback_ = ex.what();
        }
    }

    void nextMonitorInterval() {
        const bool active = scheduler_.running();
        if (active) {
            scheduler_.stop();
        }
        intervalIndex_ = (intervalIndex_ + 1) % 4;
        if (active) {
            toggleMonitoring();
        }
    }

    nethealth::DeviceHealth health(const NetworkDevice& dev, const AppSnapshot& snap) const {
        return nethealth::HealthEvaluator::evaluate(dev.getIpv4(), dev.isEnabled(), dev.getPorts(),
                                                    snap.getRecentProbes());
    }

    std::string healthLabel(nethealth::Health value) const {
        if (!vietnameseUi_) {
            return nethealth::healthName(value);
        }
        switch (value) {
            case nethealth::Health::Online:
                return "Hoat dong";
            case nethealth::Health::Degraded:
                return "Bat thuong";
            case nethealth::Health::Unreachable:
                return "Mat phan hoi";
            case nethealth::Health::MonitoringError:
                return "Loi phep do";
            case nethealth::Health::Disabled:
                return "Da tat";
            case nethealth::Health::Unknown:
                return "Chua ro";
        }
        return "Chua ro";
    }

    ftxui::Color healthColor(nethealth::Health value) const {
        switch (value) {
            case nethealth::Health::Online:
                return ftxui::Color::Green;
            case nethealth::Health::Degraded:
            case nethealth::Health::MonitoringError:
                return ftxui::Color::Yellow;
            case nethealth::Health::Unreachable:
                return ftxui::Color::Red;
            default:
                return ftxui::Color::GrayLight;
        }
    }

    ftxui::Element buildHealthSummary(const AppSnapshot& snap) const {
        std::map<nethealth::Health, std::size_t> counts;
        for (const auto& dev : snap.getDevices()) {
            ++counts[health(dev, snap).status()];
        }
        const std::array<nethealth::Health, 6> order{
            {nethealth::Health::Online, nethealth::Health::Degraded, nethealth::Health::Unreachable,
             nethealth::Health::MonitoringError, nethealth::Health::Unknown,
             nethealth::Health::Disabled}};
        ftxui::Elements rows;
        for (std::size_t i = 0; i < order.size(); ++i) {
            rows.push_back(ftxui::text(" " + healthLabel(order[i]) + ": " +
                                       std::to_string(counts[order[i]]) + " ") |
                           ftxui::color(healthColor(order[i])));
        }
        // Two rows keep the summary readable in smaller terminal windows.
        return ftxui::vbox(
            {ftxui::hbox({rows[0], rows[1], rows[2]}), ftxui::hbox({rows[3], rows[4], rows[5]})});
    }

    ftxui::Element buildHealthDetails(const NetworkDevice& dev, const AppSnapshot& snap) const {
        const bool vi = vietnameseUi_;
        const auto report = health(dev, snap);
        const std::string loss =
            report.lossPercent() < 0.0 ? "N/A" : formatRate(report.lossPercent());
        ftxui::Elements rows;
        rows.push_back(ftxui::text(
            std::string(tr(vi, "ICMP loss: ", "Mat goi ICMP: ")) + loss + " (" +
            std::to_string(report.lostChecks()) + "/" + std::to_string(report.validChecks()) +
            tr(vi, "), errors: ", "), loi do: ") + std::to_string(report.errors()) +
            tr(vi, ", streak: ", ", loi lien tiep: ") + std::to_string(report.failures())));
        rows.push_back(ftxui::text(
            std::string(tr(vi, "Avg: ", "TB: ")) + formatRtt(report.meanRtt()) +
            " P95: " + formatRtt(report.p95Rtt()) + " Jitter: " + formatRtt(report.jitter())));
        rows.push_back(ftxui::text(std::string(tr(vi, "Last check: ", "Lan do cuoi: ")) +
                                   (report.lastCheck().empty() ? "N/A" : report.lastCheck())) |
                       ftxui::dim);
        rows.push_back(ftxui::text(std::string(tr(vi, "Last seen: ", "Phan hoi cuoi: ")) +
                                   (report.lastSeen().empty() ? "N/A" : report.lastSeen())) |
                       ftxui::dim);
        std::string services = "TCP: ";
        for (const auto port : dev.getPorts()) {
            const auto it = report.services().find(port);
            services += std::to_string(port) + ":";
            services += it == report.services().end()
                            ? "N/A "
                            : formatProbeStatus(vi, it->second.getStatus()) + " ";
        }
        rows.push_back(ftxui::paragraph(
            services == "TCP: " ? tr(vi, "TCP: not configured", "TCP: chua cau hinh") : services));
        return ftxui::vbox(std::move(rows));
    }

    ftxui::Element buildHeader(const AppSnapshot& snap) const {
        const bool vi = vietnameseUi_;
        const std::string badge =
            snap.isScanning() ? tr(vi, " BUSY ", " Dang do ") : tr(vi, " IDLE ", " Dang cho ");
        const std::string autoText = scheduler_.running() ? tr(vi, " AUTO ON ", " Tu dong BAT ")
                                                          : tr(vi, " AUTO OFF ", " Tu dong TAT ");
        return ftxui::vbox({
            ftxui::hbox({
                ftxui::text(tr(vi, " Eye Horus v2 | Operations ", " Eye Horus v2 | Giam sat ")) |
                    ftxui::bold | ftxui::color(ftxui::Color::Cyan),
                ftxui::filler(),
                ftxui::text(autoText + std::to_string(monitorInterval()) + "s ") |
                    ftxui::color(scheduler_.running() ? ftxui::Color::Green
                                                      : ftxui::Color::GrayLight),
                ftxui::text(badge) | ftxui::color(ftxui::Color::Yellow),
            }),
            ftxui::separator(),
            buildHealthSummary(snap),
            ftxui::text(tr(vi, " Latest recorded cycle | Space: Auto | P: Interval",
                           " Chu ky gan nhat | Space: Tu dong | P: Chu ky")) |
                ftxui::dim,
            ftxui::text(
                " " + (schedulerFeedback_.empty() ? scheduler_.lastError() : schedulerFeedback_)) |
                ftxui::dim,
        });
    }

    ftxui::Element buildDeviceTable(const AppSnapshot& snap,
                                    const std::vector<NetworkDevice>& visible,
                                    std::size_t selected) const {
        const bool vi = vietnameseUi_;
        // Giu khoang dem giua cac cot de ten Host-IP khong cham IPv4 va khong cat RTT.
        constexpr std::size_t kIdMax = 3, kIdCol = 4;
        constexpr std::size_t kNameMax = 20, kNameCol = 21;
        constexpr std::size_t kIpMax = 15, kIpCol = 16;
        constexpr std::size_t kEnMax = 3, kEnCol = 4;
        constexpr std::size_t kPortMax = 9, kPortCol = 10;
        constexpr std::size_t kStatusMax = 13, kStatusCol = 14;

        auto headerRow =
            ftxui::hbox({
                ftxui::text(formatColumn("ID", kIdMax, kIdCol)) |
                    ftxui::size(ftxui::WIDTH, ftxui::EQUAL, kIdCol),
                ftxui::text(formatColumn(tr(vi, "Name", "Ten thiet bi"), kNameMax, kNameCol)) |
                    ftxui::size(ftxui::WIDTH, ftxui::EQUAL, kNameCol),
                ftxui::text(formatColumn(tr(vi, "IPv4", "Dia chi IP"), kIpMax, kIpCol)) |
                    ftxui::size(ftxui::WIDTH, ftxui::EQUAL, kIpCol),
                ftxui::text(formatColumn(tr(vi, "En", "TD"), kEnMax, kEnCol)) |
                    ftxui::size(ftxui::WIDTH, ftxui::EQUAL, kEnCol),
                ftxui::text(formatColumn(tr(vi, "Ports", "Cong"), kPortMax, kPortCol)) |
                    ftxui::size(ftxui::WIDTH, ftxui::EQUAL, kPortCol),
                ftxui::text(formatColumn(tr(vi, "Status", "Tinh trang"), kStatusMax, kStatusCol)) |
                    ftxui::size(ftxui::WIDTH, ftxui::EQUAL, kStatusCol),
                ftxui::text(tr(vi, "RTT", "Do tre")) | ftxui::flex,
            }) |
            ftxui::bold;

        ftxui::Elements rows;
        if (visible.empty()) {
            rows.push_back(
                ftxui::text(tr(vi,
                               "No devices found. Press D to discover LAN or A to add a device.",
                               "Chua co thiet bi. Nhan D de tim mang hoac A de them.")) |
                ftxui::dim);
        } else {
            for (std::size_t i = 0; i < visible.size(); ++i) {
                const NetworkDevice& dev = visible[i];
                const auto report = health(dev, snap);
                const std::string statusText = healthLabel(report.status());
                const std::string rttText = formatRtt(report.currentRtt());
                const ftxui::Color rowColor = healthColor(report.status());
                const std::string enText =
                    dev.isEnabled() ? tr(vi, "ON", "Bat") : tr(vi, "OFF", "Tat");
                auto row = ftxui::hbox({
                    ftxui::text(formatColumn(std::to_string(dev.getId()), kIdMax, kIdCol)) |
                        ftxui::size(ftxui::WIDTH, ftxui::EQUAL, kIdCol),
                    ftxui::text(formatColumn(dev.getName(), kNameMax, kNameCol)) |
                        ftxui::size(ftxui::WIDTH, ftxui::EQUAL, kNameCol),
                    ftxui::text(formatColumn(dev.getIpv4(), kIpMax, kIpCol)) |
                        ftxui::size(ftxui::WIDTH, ftxui::EQUAL, kIpCol),
                    ftxui::text(formatColumn(enText, kEnMax, kEnCol)) |
                        ftxui::color(dev.isEnabled() ? ftxui::Color::Green
                                                     : ftxui::Color::GrayDark) |
                        ftxui::size(ftxui::WIDTH, ftxui::EQUAL, kEnCol),
                    ftxui::text(formatColumn(formatPorts(dev.getPorts()), kPortMax, kPortCol)) |
                        ftxui::size(ftxui::WIDTH, ftxui::EQUAL, kPortCol),
                    ftxui::text(formatColumn(statusText, kStatusMax, kStatusCol)) |
                        ftxui::color(rowColor) |
                        ftxui::size(ftxui::WIDTH, ftxui::EQUAL, kStatusCol),
                    ftxui::text(fitCell(rttText, 9)) | ftxui::flex,
                });
                if (i == selected) {
                    row = row | ftxui::inverted | ftxui::focus;
                }
                rows.push_back(row);
            }
        }

        std::string title = tr(vi, " Devices & Live Probes ", " Danh sach thiet bi ");
        if (!activeFilter_.empty()) {
            title += std::string(tr(vi, "(filter: ", "(loc: ")) + activeFilter_ + ") ";
        }
        return ftxui::window(ftxui::text(title) | ftxui::bold,
                             ftxui::vbox({headerRow, ftxui::separator(),
                                          ftxui::vbox(std::move(rows)) | ftxui::vscroll_indicator |
                                              ftxui::yframe | ftxui::flex})) |
               // Grow only: on narrow terminals the side pane gives way, not the RTT column.
               ftxui::yflex | ftxui::xflex_grow;
    }

    ftxui::Element buildSidePane(const AppSnapshot& snap) const {
        const bool vi = vietnameseUi_;
        ftxui::Elements alertRows;
        const std::vector<AlertRecord>& alerts = snap.getAlerts();
        if (alerts.empty()) {
            alertRows.push_back(ftxui::text(tr(vi, "No alerts or recovery events.",
                                               "Chua co canh bao hay su co nao.")) |
                                ftxui::dim);
        } else {
            const std::size_t startIdx = alerts.size() > 10 ? alerts.size() - 10 : 0;
            for (std::size_t i = alerts.size(); i > startIdx; --i) {
                const AlertRecord& rec = alerts[i - 1];
                const bool active = rec.isActive();
                alertRows.push_back(ftxui::hbox({
                    ftxui::text(active ? tr(vi, "[ACTIVE] ", "[LOI] ")
                                       : tr(vi, "[RESOLVED] ", "[OK] ")) |
                        ftxui::color(active ? ftxui::Color::Red : ftxui::Color::Green),
                    ftxui::text(fitCell(rec.getIpAddress() + " - " +
                                            localizeAlertMessage(vi, rec.getMessage()),
                                        29)),
                }));
            }
        }

        ftxui::Elements probeRows;
        const std::vector<ProbeResult>& recent = snap.getRecentProbes();
        if (recent.empty()) {
            probeRows.push_back(
                ftxui::text(tr(vi, "No probe samples yet.", "Chua co mau kiem tra nao.")) |
                ftxui::dim);
        } else {
            const std::size_t startIdx = recent.size() > 8 ? recent.size() - 8 : 0;
            for (std::size_t i = recent.size(); i > startIdx; --i) {
                const ProbeResult& sample = recent[i - 1];
                std::string label = sample.getIpAddress();
                if (sample.getProtocol() == Protocol::Tcp) {
                    label += ":" + std::to_string(sample.getPort());
                }
                probeRows.push_back(ftxui::hbox({
                    ftxui::text(protocolToString(sample.getProtocol()) + " ") | ftxui::dim,
                    ftxui::text(fitCell(label, 19) + " "),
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
                                 ftxui::vbox(std::move(probeRows)) | ftxui::xframe | ftxui::yframe |
                                     ftxui::flex) |
                       ftxui::flex,
               }) |
               ftxui::size(ftxui::WIDTH, ftxui::GREATER_THAN, 21) |
               ftxui::size(ftxui::WIDTH, ftxui::LESS_THAN, 38) | ftxui::xflex_shrink;
    }

    ftxui::Element buildFooter(const AppSnapshot& snap) const {
        const bool vi = vietnameseUi_;
        return ftxui::vbox({
            ftxui::text(std::string(tr(vi, " Status: ", " Trang thai: ")) +
                        localizeStatusMessage(vi, snap.getStatusMessage())),
            ftxui::text(wifiSummary_.empty() ? tr(vi, " [W] Local Wi-Fi", " [W] Wi-Fi may local")
                                             : " [W] " + fitCell(wifiSummary_, 105)) |
                ftxui::dim,
            ftxui::text(
                tr(vi, " [N] Network / routes / CIDR  [F] RF diagnostics  [O] Security tools",
                   " [N] Mang / dinh tuyen / CIDR  [F] Chan doan RF  [O] Cong cu bao mat")) |
                ftxui::dim,
            ftxui::text(
                tr(vi, " [D] Discover scope  [S] Scan  [C] Cancel  [R] Refresh  [Enter] Details",
                   " [D] Tim thiet bi  [S] Kiem tra  [C] Dung  [R] Lam moi  [Enter] Chi tiet")) |
                ftxui::dim,
            ftxui::text(
                tr(vi, " [A] Devices/Search  [H] CSV  [L] Tieng Viet  [j/k] Move  [Q] Quit",
                   " [A] Quan ly/Tim  [H] Luu/Mo file  [L] English  [j/k] Chon  [Q] Thoat")) |
                ftxui::dim,
        });
    }

    // --- Hop thoai chi tiet, quan ly thiet bi va luu CSV ---

    ftxui::Element buildDetailsHeader(const NetworkDevice& dev, const AppSnapshot& snap) const {
        const auto report = health(dev, snap);
        const std::string badge = "[" + healthLabel(report.status()) + "]";
        const auto badgeColor = healthColor(report.status());
        return ftxui::hbox({
            ftxui::text(" " + dev.getName() + " ") | ftxui::bold | ftxui::color(ftxui::Color::Cyan),
            ftxui::filler(),
            ftxui::text(badge + " ") | ftxui::bold | ftxui::color(badgeColor),
        });
    }

    ftxui::Element buildDetailsMetrics(const NetworkDevice& dev, const AppSnapshot& snap) const {
        const bool vi = vietnameseUi_;
        std::string latestRtt = "--";
        const auto latestIt = snap.getLatestProbes().find(dev.getIpv4());
        if (latestIt != snap.getLatestProbes().end()) {
            latestRtt = formatRtt(latestIt->second.getRttMs(), "--");
        }

        std::size_t totalChecks = 0, passChecks = 0, rttCount = 0;
        double sumRtt = 0.0;
        for (const ProbeResult& sample : snap.getRecentProbes()) {
            if (sample.getIpAddress() != dev.getIpv4()) {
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
        }
        std::size_t alertCount = 0;
        for (const AlertRecord& alert : snap.getAlerts()) {
            if (alert.getIpAddress() == dev.getIpv4()) {
                ++alertCount;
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
        const std::string portsLabel = dev.getPorts().empty()
                                           ? std::string(tr(vi, "ICMP only", "Chi ICMP"))
                                           : formatPorts(dev.getPorts());

        auto leftCol = ftxui::vbox({
            ftxui::hbox({ftxui::text("ID         : ") | ftxui::dim,
                         ftxui::text(std::to_string(dev.getId()))}),
            ftxui::hbox({ftxui::text(tr(vi, "IPv4       : ", "Dia chi IP : ")) | ftxui::dim,
                         ftxui::text(dev.getIpv4())}),
            ftxui::hbox(
                {ftxui::text(tr(vi, "Monitoring : ", "Theo doi   : ")) | ftxui::dim,
                 ftxui::text(dev.isEnabled() ? tr(vi, "ON", "Bat") : tr(vi, "OFF", "Tat")) |
                     ftxui::color(dev.isEnabled() ? ftxui::Color::Green : ftxui::Color::GrayDark)}),
            ftxui::hbox({ftxui::text(tr(vi, "Ports      : ", "Cong       : ")) | ftxui::dim,
                         ftxui::text(fitCell(portsLabel, 22))}),
        });
        auto rightCol = ftxui::vbox({
            ftxui::hbox({ftxui::text(tr(vi, "Latest RTT    : ", "Do tre moi nhat : ")) | ftxui::dim,
                         ftxui::text(latestRtt)}),
            ftxui::hbox({ftxui::text(tr(vi, "Recent Checks : ", "So lan kiem tra : ")) | ftxui::dim,
                         ftxui::text(checksText)}),
            ftxui::hbox({ftxui::text(tr(vi, "Avg RTT       : ", "Do tre TB       : ")) | ftxui::dim,
                         ftxui::text(avgRttText)}),
            ftxui::hbox({ftxui::text(tr(vi, "Alerts        : ", "Canh bao        : ")) | ftxui::dim,
                         ftxui::text(std::to_string(alertCount))}),
        });

        ftxui::Elements lines{ftxui::hbox({leftCol | ftxui::flex, rightCol | ftxui::flex})};
        if (!dev.getNotes().empty()) {
            const std::string notesText = (vi && dev.getNotes() == "Discovered on LAN")
                                              ? std::string("Tim thay trong LAN")
                                              : dev.getNotes();
            lines.push_back(ftxui::hbox({
                ftxui::text(tr(vi, "Notes      : ", "Ghi chu    : ")) | ftxui::dim,
                ftxui::text(fitCell(notesText, 56)),
            }));
        }
        return ftxui::vbox(std::move(lines));
    }

    ftxui::Element buildDetailsProbes(const AppSnapshot& snap, const std::string& ip) const {
        const bool vi = vietnameseUi_;
        std::vector<const ProbeResult*> matched;
        for (const ProbeResult& sample : snap.getRecentProbes()) {
            if (sample.getIpAddress() == ip) {
                matched.push_back(&sample);
            }
        }
        if (matched.empty()) {
            return ftxui::text(tr(vi, "No probe checks yet.", "Chua co luot kiem tra nao.")) |
                   ftxui::dim;
        }
        ftxui::Elements rows;
        const std::size_t startIdx = matched.size() > 6 ? matched.size() - 6 : 0;
        for (std::size_t i = matched.size(); i > startIdx; --i) {
            const ProbeResult* sample = matched[i - 1];
            std::string tag = protocolToString(sample->getProtocol());
            if (sample->getProtocol() == Protocol::Tcp) {
                tag += ":" + std::to_string(sample->getPort());
            }
            rows.push_back(ftxui::hbox({
                ftxui::text(padCell(tag, 11)) | ftxui::dim,
                ftxui::text(padCell(formatProbeStatus(vi, sample->getStatus()), 14)) |
                    ftxui::color(statusColor(sample->getStatus())),
                ftxui::text(formatRtt(sample->getRttMs(), "--")),
            }));
        }
        return ftxui::vbox(std::move(rows));
    }

    ftxui::Element buildDetailsAlerts(const AppSnapshot& snap, const std::string& ip) const {
        const bool vi = vietnameseUi_;
        std::vector<const AlertRecord*> matched;
        for (const AlertRecord& alert : snap.getAlerts()) {
            if (alert.getIpAddress() == ip) {
                matched.push_back(&alert);
            }
        }
        if (matched.empty()) {
            return ftxui::text(tr(vi, "No alerts for this device.",
                                  "Chua co canh bao nao cho thiet bi nay.")) |
                   ftxui::dim;
        }
        ftxui::Elements rows;
        const std::size_t startIdx = matched.size() > 4 ? matched.size() - 4 : 0;
        for (std::size_t i = matched.size(); i > startIdx; --i) {
            const AlertRecord* rec = matched[i - 1];
            const bool active = rec->isActive();
            rows.push_back(ftxui::hbox({
                ftxui::text(active ? tr(vi, "[ACTIVE] ", "[DANG LOI] ")
                                   : tr(vi, "[RESOLVED] ", "[PHUC HOI] ")) |
                    ftxui::color(active ? ftxui::Color::Red : ftxui::Color::Green),
                ftxui::text(fitCell(localizeAlertMessage(vi, rec->getMessage()), 54)),
            }));
        }
        return ftxui::vbox(std::move(rows));
    }

    ftxui::Element buildMacDetails(const std::string& ipv4) const {
        const auto entry = macResults_.find(ipv4);
        if (entry == macResults_.end()) {
            return ftxui::text(tr(vietnameseUi_, "MAC: not queried (press M)",
                                  "MAC: chua tra cuu (nhan M)")) |
                   ftxui::dim;
        }
        const auto& mac = entry->second;
        if (!mac.found()) {
            return ftxui::text("MAC: N/A - " + fitCell(mac.message(), 60)) |
                   ftxui::color(ftxui::Color::Yellow);
        }
        return ftxui::text("MAC: " + mac.address() + " [" + mac.source() + "]") |
               ftxui::color(ftxui::Color::Cyan);
    }

    ftxui::Component buildDetailsModal() {
        return ftxui::Renderer([this]() {
            const bool vi = vietnameseUi_;
            const AppSnapshot snap = controller_.getSnapshot();
            const NetworkDevice* dev = findDeviceById(snap, detailsDeviceId_);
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

            ftxui::Elements body{
                buildDetailsHeader(*dev, snap),
                ftxui::separator(),
                buildDetailsMetrics(*dev, snap),
                buildMacDetails(dev->getIpv4()),
                buildHealthDetails(*dev, snap),
                ftxui::separator(),
                ftxui::text(tr(vi, "Recent Probes", "Lich su kiem tra")) | ftxui::bold,
                buildDetailsProbes(snap, dev->getIpv4()),
                ftxui::separator(),
                ftxui::text(tr(vi, "Alerts", "Canh bao")) | ftxui::bold,
                buildDetailsAlerts(snap, dev->getIpv4()),
                ftxui::separator(),
            };
            if (!detailsFeedback_.empty()) {
                body.push_back(ftxui::paragraphAlignCenter(detailsFeedback_) |
                               ftxui::color(ftxui::Color::Yellow));
            }
            if (journalDeviceId_ == dev->getId()) {
                for (const auto& line : journalLines_) {
                    body.push_back(ftxui::paragraph(rfDisplay(line)) | ftxui::dim);
                }
            }
            body.push_back(ftxui::text(tr(vi, "[E] Edit  [T] Toggle  [M] MAC  [J] SLI  [Esc] Close",
                                          "[E] Sua  [T] Bat/Tat  [M] MAC  [J] SLI  [Esc] Dong")) |
                           ftxui::bold | ftxui::center);

            return ftxui::vbox(std::move(body)) | ftxui::borderRounded |
                   ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 76) | ftxui::clear_under | ftxui::center;
        });
    }

    ftxui::Component buildDeviceModal() {
        auto inputName = singleLineInput(nameInput_, phName_);
        auto inputIp = singleLineInput(ipInput_, phIp_);
        auto inputPorts = singleLineInput(portsInput_, phPorts_);
        auto inputNotes = singleLineInput(notesInput_, phNotes_);
        auto checkboxEnabled = ftxui::Checkbox(&chkEnabled_, &enabledInput_);
        auto inputSearch = singleLineInput(searchInput_, phSearch_);

        auto btnAdd = ftxui::Button(&btnAdd_, [this]() { onAddDevice(); });
        auto btnUpdate = ftxui::Button(&btnUpdate_, [this]() { onUpdateDevice(); });
        auto btnDelete = ftxui::Button(&btnDelete_, [this]() { onDeleteDevice(); });
        auto btnSearch = ftxui::Button(&btnSearch_, [this]() {
            activeFilter_ = searchInput_;
            visibleSelectedIndex_ = 0;
            selectedDeviceId_ = -1;
            syncSelectionToController();
            showDeviceModal_ = false;
        });
        auto btnClearSearch = ftxui::Button(&btnClearSearch_, [this]() {
            activeFilter_.clear();
            searchInput_.clear();
            visibleSelectedIndex_ = 0;
            selectedDeviceId_ = -1;
            syncSelectionToController();
            showDeviceModal_ = false;
        });
        auto btnClose = ftxui::Button(&btnClose_, [this]() { showDeviceModal_ = false; });

        auto row1 = ftxui::Container::Horizontal({btnAdd, btnUpdate, btnDelete});
        auto row2 = ftxui::Container::Horizontal({btnSearch, btnClearSearch, btnClose});
        auto controls = ftxui::Container::Vertical({
            inputName,
            inputIp,
            inputPorts,
            inputNotes,
            checkboxEnabled,
            inputSearch,
            row1,
            row2,
        });

        return ftxui::Renderer(controls, [this, inputName, inputIp, inputPorts, inputNotes,
                                          checkboxEnabled, inputSearch, row1, row2]() {
            const bool vi = vietnameseUi_;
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
                       row1->Render() | ftxui::center,
                       row2->Render() | ftxui::center,
                       modalFeedback_.empty()
                           ? ftxui::text(tr(vi, "Esc to close", "Nhan Esc de dong")) | ftxui::dim |
                                 ftxui::center
                           : ftxui::paragraphAlignCenter(modalFeedback_) |
                                 ftxui::color(ftxui::Color::Yellow),
                   }) |
                   ftxui::borderRounded | ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 68) |
                   ftxui::clear_under | ftxui::center;
        });
    }

    ftxui::Component buildStorageModal() {
        auto btnSaveCsv = ftxui::Button(&btnSaveCsv_, [this]() {
            if (controller_.saveAllData()) {
                storageFeedback_.clear();
                showStorageModal_ = false;
            } else {
                storageFeedback_ = localizeStatusMessage(
                    vietnameseUi_, controller_.getSnapshot().getStatusMessage());
            }
        });
        auto btnLoadCsv = ftxui::Button(&btnLoadCsv_, [this]() {
            if (controller_.loadInitialData()) {
                storageFeedback_.clear();
                visibleSelectedIndex_ = 0;
                selectedDeviceId_ = -1;
                syncSelectionToController();
                showStorageModal_ = false;
            } else {
                storageFeedback_ = localizeStatusMessage(
                    vietnameseUi_, controller_.getSnapshot().getStatusMessage());
            }
        });
        auto btnClose = ftxui::Button(&btnClose_, [this]() {
            storageFeedback_.clear();
            showStorageModal_ = false;
        });
        auto controls = ftxui::Container::Horizontal({btnSaveCsv, btnLoadCsv, btnClose});

        return ftxui::Renderer(controls, [this, controls]() {
            const bool vi = vietnameseUi_;
            return ftxui::vbox({
                       ftxui::text(tr(vi, " CSV Persistence ", " Luu va mo file CSV ")) |
                           ftxui::bold | ftxui::center,
                       ftxui::separator(),
                       ftxui::text(std::string(tr(vi, "Directory: ", "Thu muc  : ")) +
                                   fitCell(controller_.getDataDir(), 45)),
                       ftxui::text(tr(vi, "Files: devices.csv, probes.csv, events.csv",
                                      "Cac file: devices.csv, probes.csv, events.csv")) |
                           ftxui::dim,
                       ftxui::separator(),
                       controls->Render() | ftxui::center,
                       storageFeedback_.empty()
                           ? ftxui::text(tr(vi, "Esc to close", "Nhan Esc de dong")) | ftxui::dim |
                                 ftxui::center
                           : ftxui::paragraphAlignCenter(storageFeedback_) |
                                 ftxui::color(ftxui::Color::Yellow),
                   }) |
                   ftxui::borderRounded | ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 60) |
                   ftxui::clear_under | ftxui::center;
        });
    }

    // --- Xu ly phim tat tren giao dien ---

    bool handleDetailsKey(ftxui::Event event) {
        if (event == ftxui::Event::Character('j') || event == ftxui::Event::Character('J')) {
            const auto snap = controller_.getSnapshot();
            const auto* dev = lookupDetailsDevice(snap);
            journalLines_.clear();
            if (dev != nullptr) {
                journalDeviceId_ = dev->getId();
                journalLines_ = netops::OperationsJournal::report(controller_.getDataDir(),
                                                                  dev->getIpv4(), dev->getPorts());
                if (journalLines_.size() > 6) {
                    journalLines_.resize(6);
                    journalLines_.push_back("More results: use --history IP:PORT");
                }
            }
            return true;
        }
        if (event == ftxui::Event::Character('m') || event == ftxui::Event::Character('M')) {
            const AppSnapshot snapshot = controller_.getSnapshot();
            const NetworkDevice* device = lookupDetailsDevice(snapshot);
            if (device != nullptr) {
                try {
                    const auto result = MacResolver::resolve(device->getIpv4());
                    macResults_.insert_or_assign(device->getIpv4(), result);
                    detailsFeedback_ =
                        result.found() ? tr(vietnameseUi_, "MAC resolved: ", "Da tim thay MAC: ") +
                                             result.source()
                                       : result.message();
                } catch (const std::exception& ex) {
                    detailsFeedback_ = ex.what();
                }
            }
            return true;
        }
        if (event == ftxui::Event::Escape) {
            journalLines_.clear();
            detailsFeedback_.clear();
            showDetailsModal_ = false;
            return true;
        }
        if (event == ftxui::Event::Character('e') || event == ftxui::Event::Character('E')) {
            const AppSnapshot snap = controller_.getSnapshot();
            const NetworkDevice* dev = lookupDetailsDevice(snap);
            if (dev == nullptr) {
                return true;
            }
            selectedDeviceId_ = dev->getId();
            showDetailsModal_ = false;
            detailsFeedback_.clear();
            modalFeedback_.clear();
            fillDeviceForm(*dev);
            searchInput_ = activeFilter_;
            showDeviceModal_ = true;
            return true;
        }
        if (event == ftxui::Event::Character('t') || event == ftxui::Event::Character('T')) {
            const AppSnapshot snap = controller_.getSnapshot();
            const NetworkDevice* dev = lookupDetailsDevice(snap);
            if (dev == nullptr) {
                return true;
            }
            try {
                if (!controller_.updateDevice(dev->getId(), dev->getName(), dev->getIpv4(),
                                              dev->getPorts(), !dev->isEnabled(),
                                              dev->getNotes())) {
                    detailsFeedback_ =
                        tr(vietnameseUi_, "Unable to toggle device.", "Khong the doi trang thai.");
                } else {
                    detailsFeedback_.clear();
                }
            } catch (const std::exception& ex) {
                detailsFeedback_ = localizeErrorText(vietnameseUi_, ex.what());
            }
            return true;
        }
        // Chan phim dieu huong va phim tat khi hop thoai chi tiet dang mo.
        return event.is_character() || event == ftxui::Event::Return ||
               event == ftxui::Event::ArrowUp || event == ftxui::Event::ArrowDown ||
               event == ftxui::Event::ArrowLeft || event == ftxui::Event::ArrowRight ||
               event == ftxui::Event::Tab || event == ftxui::Event::TabReverse;
    }

    ftxui::Element buildRfList() const {
        const bool vi = vietnameseUi_;
        const std::size_t count =
            rfState_.wifiTab() ? rfState_.wifi().size() : rfState_.hardware().size();
        ftxui::Elements rows;
        if (count == 0) {
            rows.push_back(ftxui::text(tr(vi, "No readable adapters", "Khong co card doc duoc")) |
                           ftxui::dim);
        }
        for (std::size_t i = 0; i < count; ++i) {
            const auto& name = rfState_.wifiTab() ? rfState_.wifi()[i].interfaceName()
                                                  : rfState_.hardware()[i].first.interfaceName();
            auto row = ftxui::text(std::to_string(i + 1) + ". " + fitCell(rfDisplay(name), 21));
            if (i == rfState_.selection()) {
                row = row | ftxui::inverted | ftxui::focus;
            }
            rows.push_back(row);
        }
        return ftxui::window(ftxui::text(tr(vi, " Local adapters ", " Card mang local ")) |
                                 ftxui::bold,
                             ftxui::vbox(std::move(rows)) | ftxui::vscroll_indicator |
                                 ftxui::yframe | ftxui::flex) |
               ftxui::size(ftxui::WIDTH, ftxui::EQUAL, 28);
    }

    ftxui::Element buildRfHardware() const {
        const bool vi = vietnameseUi_;
        if (rfState_.hardware().empty()) {
            return ftxui::paragraph(tr(vi, "No local Wi-Fi hardware could be enumerated.",
                                       "Khong liet ke duoc card Wi-Fi local.")) |
                   ftxui::dim;
        }
        const auto& selected = rfState_.hardware()[rfState_.selection()];
        const auto& adapter = selected.first;
        const auto& result = selected.second;
        const bool live = result.status() == rfdiag::Status::LiveRead;
        const bool imported = result.status() == rfdiag::Status::ImportedSnapshot;
        const auto statusColor = live ? ftxui::Color::Green : ftxui::Color::Yellow;
        ftxui::Elements rows{
            ftxui::text(rfDisplay(adapter.interfaceName())) | ftxui::bold |
                ftxui::color(ftxui::Color::Cyan),
            ftxui::text(std::string("Vendor: ") +
                        rfdiag::RFRegisterReader::vendorName(adapter.vendor())),
            ftxui::paragraph("Hardware ID: " + rfDisplay(adapter.hardwareId())),
            ftxui::text("Driver: " + rfDisplay(adapter.driver()) +
                        " | Version: " + rfDisplay(adapter.driverVersion())),
            ftxui::paragraph("Inventory source: " + rfDisplay(adapter.source())) | ftxui::dim,
            ftxui::separator(),
            ftxui::text(std::string("RF: ") +
                        rfdiag::RFRegisterReader::statusName(result.status())) |
                ftxui::bold | ftxui::color(statusColor),
            ftxui::paragraph("Source: " + rfDisplay(result.source())),
            ftxui::paragraph(rfDisplay(result.detail())) | ftxui::dim,
        };
        if (imported) {
            rows.push_back(ftxui::text(tr(vi, "Imported, unverified; NOT a live measurement.",
                                          "Du lieu nhap, chua xac minh; KHONG phai do live.")) |
                           ftxui::color(ftxui::Color::Yellow));
        }
        rows.push_back(ftxui::separator());
        rows.push_back(ftxui::text(tr(vi, " Register values (read-only)", " Thanh ghi (chi doc)")) |
                       ftxui::bold);
        if ((!live && !imported) || result.samples().empty()) {
            rows.push_back(ftxui::text(tr(vi, "N/A - no register data", "N/A - khong co du lieu")) |
                           ftxui::dim);
        } else {
            rows.push_back(ftxui::text(padCell("Name", 22) + padCell("Address", 13) + "Value") |
                           ftxui::bold);
            for (std::size_t i = rfState_.firstRow(); i < rfState_.endRow(); ++i) {
                const auto& sample = result.samples()[i];
                rows.push_back(ftxui::text(padCell(fitCell(rfDisplay(sample.name()), 21), 22) +
                                           padCell(rfHex(sample.address()), 13) +
                                           rfHex(sample.value())));
            }
            rows.push_back(ftxui::text("Page " + std::to_string(rfState_.page() + 1) + "/" +
                                       std::to_string(rfState_.pageCount()) + " | " +
                                       std::to_string(rfState_.registerCount()) + " registers") |
                           ftxui::dim);
        }
        return ftxui::vbox(std::move(rows));
    }

    ftxui::Element buildNearby() const {
        const bool vi = vietnameseUi_;
        const auto& nearby = rfState_.nearby();
        const std::string count = std::to_string(nearby.networks.size());
        const std::string origin = wifiScan_.valid() ? tr(vi, "scanning...", "dang quet...")
                                   : nearby.fresh    ? tr(vi, "new scan", "vua quet")
                                                  : tr(vi, "system cache", "bo nho dem he thong");
        ftxui::Elements rows{
            ftxui::text(tr(vi, "Access points in range: ", "Diem phat xung quanh: ") + count +
                        " (" + origin + ")") |
            ftxui::bold};
        constexpr std::size_t kShown = 12;
        for (std::size_t i = 0; i < std::min(kShown, nearby.networks.size()); ++i) {
            rows.push_back(ftxui::text(WifiTelemetry::formatNetwork(nearby.networks[i])));
        }
        if (nearby.networks.size() > kShown) {
            rows.push_back(ftxui::text(tr(vi, "All: eye_horus --field wifi",
                                          "Xem het: eye_horus --field wifi")) |
                           ftxui::dim);
        }
        if (!nearby.note.empty()) {
            rows.push_back(ftxui::paragraph(nearby.note) | ftxui::color(ftxui::Color::Yellow));
        }
        return ftxui::vbox(std::move(rows));
    }

    ftxui::Element buildPhysicalMap() const {
        const bool vi = vietnameseUi_;
        if (rfState_.links().empty()) {
            return ftxui::vbox({
                ftxui::paragraph(
                    tr(vi, "No physical links collected yet.", "Chua thu thap duoc day noi nao.")),
                ftxui::paragraph(
                    std::string(tr(vi, "On a wired port run: ", "Tren cong mang day, chay: ")) +
                    "eye_horus --field listen <interface> 65"),
                ftxui::paragraph(std::string(tr(vi, "For a switch run: ", "Voi switch, chay: ")) +
                                 "eye_horus --field snmp <IPv4> 2c"),
            });
        }
        ftxui::Elements rows;
        for (const auto& item : rfState_.links()) {
            const auto color = item.status == eyehorus::LinkStatus::BothEnds ? ftxui::Color::Green
                               : item.status == eyehorus::LinkStatus::OneEnd
                                   ? ftxui::Color::Yellow
                                   : ftxui::Color::GrayDark;
            rows.push_back(ftxui::paragraph(eyehorus::formatLink(item)) | ftxui::color(color));
        }
        rows.push_back(ftxui::separator());
        rows.push_back(
            ftxui::paragraph(tr(vi, "Green: both ends report the same cable. Yellow: one end only.",
                                "Xanh: ca hai dau cung bao mot day. Vang: moi doc duoc mot dau.")) |
            ftxui::dim);
        return ftxui::vbox(std::move(rows));
    }

    void startWifiScan() {
        if (wifiScan_.valid()) {
            return;
        }
        // Takes several seconds; the screen must stay responsive.
        wifiScanDone_ = false;
        wifiScan_ = std::async(std::launch::async, [this]() {
            auto result = WifiTelemetry::scan(true);
            wifiScanDone_ = true;
            wakeScreen_();
            return result;
        });
    }

    void collectWifiScan() {
        if (wifiScan_.valid() && wifiScanDone_) {
            try {
                rfState_.setNearby(wifiScan_.get());
            } catch (const std::exception& ex) {
                WifiScanResult failed;
                failed.note = ex.what();
                rfState_.setNearby(std::move(failed));
            }
        }
    }

    ftxui::Element buildRfWifi() const {
        const bool vi = vietnameseUi_;
        if (rfState_.wifi().empty()) {
            return ftxui::vbox({ftxui::paragraph(tr(vi, "No readable local Wi-Fi telemetry.",
                                                    "Khong doc duoc thong so Wi-Fi local.")) |
                                    ftxui::dim,
                                ftxui::separator(), buildNearby()});
        }
        const auto& sample = rfState_.wifi()[rfState_.selection()];
        const auto rate = [](double value) {
            return std::isfinite(value) && value >= 0.0 ? formatOneDecimal(value) + " Mbps"
                                                        : std::string("N/A");
        };
        return ftxui::vbox({
            ftxui::text(rfDisplay(sample.interfaceName())) | ftxui::bold |
                ftxui::color(ftxui::Color::Cyan),
            ftxui::paragraph("Backend: " + rfDisplay(WifiTelemetry::backendName())),
            ftxui::text(std::string("Source: ") + rfDisplay(sample.source())),
            ftxui::text(sample.connected() ? "Connected" : "Connection not confirmed"),
            ftxui::text("SSID: " + rfDisplay(sample.ssid())),
            ftxui::text("AP BSSID: " + rfDisplay(sample.bssid())),
            ftxui::text("NIC MAC: " + rfDisplay(sample.interfaceMac())),
            ftxui::separator(),
            ftxui::text("RSSI: " + rfMetric(sample.rssiDbm(), " dBm") +
                        " | Noise: " + rfMetric(sample.noiseDbm(), " dBm")),
            ftxui::text("SNR (RSSI - noise): " + rfSnr(sample)),
            ftxui::text("Quality: " + rfMetric(sample.signalPercent(), "%") +
                        " | Freq: " + rfMetric(sample.frequencyMhz(), " MHz")),
            ftxui::text("TX: " + rate(sample.txRateMbps()) + " | RX: " + rate(sample.rxRateMbps())),
            sample.note().empty() ? ftxui::emptyElement()
                                  : ftxui::paragraph(rfDisplay(sample.note())) | ftxui::dim,
            ftxui::separator(),
            buildNearby(),
            ftxui::separator(),
            ftxui::paragraph(tr(vi, "OS telemetry only; not direct RF register values.",
                                "Thong so tu OS; khong phai gia tri thanh ghi RF truc tiep.")) |
                ftxui::dim,
        });
    }

    ftxui::Element buildRfScreen() const {
        const bool vi = vietnameseUi_;
        auto hardwareTab = ftxui::text(" [1] Hardware ");
        auto wifiTab = ftxui::text(" [2] Wi-Fi Telemetry ");
        auto mapTab = ftxui::text(tr(vi, " [3] Physical links ", " [3] So do day noi "));
        if (rfState_.mapTab()) {
            mapTab = mapTab | ftxui::inverted;
        } else if (rfState_.wifiTab()) {
            wifiTab = wifiTab | ftxui::inverted;
        } else {
            hardwareTab = hardwareTab | ftxui::inverted;
        }
        ftxui::Elements footer{
            ftxui::text(tr(vi, "[j/k or arrows] Adapter  [Left/Right] Register page  [R] Refresh",
                           "[j/k hoac mui ten] Card  [Trai/Phai] Trang  [R] Lam moi")),
            ftxui::text(tr(vi, "[S] Scan Wi-Fi now  [G] Read supported PHY registers",
                           "[S] Quet Wi-Fi  [G] Doc thanh ghi PHY duoc ho tro")),
            ftxui::text(tr(vi, "[I] Import rf_snapshot.txt  [X] Clear import  [L] Language",
                           "[I] Nhap rf_snapshot.txt  [X] Bo du lieu  [L] Ngon ngu")),
            ftxui::text(tr(vi, "[Esc/F] Back  | Local machine only; no register writes",
                           "[Esc/F] Quay lai | Chi may local; khong ghi thanh ghi")) |
                ftxui::dim,
        };
        if (!rfState_.error().empty()) {
            footer.push_back(ftxui::paragraph(rfDisplay(rfState_.error())) |
                             ftxui::color(ftxui::Color::Yellow));
        }
        if (!rfState_.feedback().empty()) {
            footer.push_back(ftxui::paragraph(rfDisplay(rfState_.feedback())) | ftxui::dim);
        }
        return ftxui::vbox({
                   ftxui::hbox({ftxui::text(" NETWORK MONITOR | RF DIAGNOSTICS ") | ftxui::bold |
                                    ftxui::color(ftxui::Color::Cyan),
                                ftxui::filler(),
                                ftxui::text(rfState_.snapshotLoaded() ? " SNAPSHOT LOADED "
                                                                      : " LOCAL / READ ONLY ")}),
                   ftxui::separator(),
                   ftxui::hbox({hardwareTab, wifiTab, mapTab}),
                   ftxui::separator(),
                   ftxui::hbox({rfState_.mapTab() ? ftxui::emptyElement() : buildRfList(),
                                ftxui::window(ftxui::text(rfState_.mapTab()    ? " LLDP / CDP "
                                                          : rfState_.wifiTab() ? " OS telemetry "
                                                                               : " RF hardware "),
                                              (rfState_.mapTab()    ? buildPhysicalMap()
                                               : rfState_.wifiTab() ? buildRfWifi()
                                                                    : buildRfHardware()) |
                                                  ftxui::yframe | ftxui::flex) |
                                    ftxui::flex}) |
                       ftxui::flex,
                   ftxui::separator(),
                   ftxui::vbox(std::move(footer)),
               }) |
               ftxui::border | ftxui::flex;
    }

    bool handleRfKey(ftxui::Event event) {
        if (event == ftxui::Event::Escape || event == ftxui::Event::Character('f') ||
            event == ftxui::Event::Character('F')) {
            showRfScreen_ = false;
            return true;
        }
        if (event == ftxui::Event::Character('1')) {
            rfState_.setWifiTab(false);
        } else if (event == ftxui::Event::Character('2')) {
            rfState_.setWifiTab(true);
        } else if (event == ftxui::Event::Character('3')) {
            rfState_.showMap(controller_.getDataDir());
        } else if (event == ftxui::Event::Character('s') || event == ftxui::Event::Character('S')) {
            rfState_.setWifiTab(true);
            startWifiScan();
        } else if (event == ftxui::Event::Character('j') || event == ftxui::Event::ArrowDown) {
            rfState_.move(1);
        } else if (event == ftxui::Event::Character('k') || event == ftxui::Event::ArrowUp) {
            rfState_.move(-1);
        } else if (event == ftxui::Event::ArrowLeft) {
            if (!rfState_.wifiTab()) {
                rfState_.movePage(-1);
            }
        } else if (event == ftxui::Event::ArrowRight) {
            if (!rfState_.wifiTab()) {
                rfState_.movePage(1);
            }
        } else if (event == ftxui::Event::Character('r') || event == ftxui::Event::Character('R')) {
            rfState_.clearFeedback();
            if (rfState_.mapTab()) {
                rfState_.showMap(controller_.getDataDir());
            } else {
                rfState_.refresh();
            }
        } else if (event == ftxui::Event::Character('g') || event == ftxui::Event::Character('G')) {
            rfState_.readSelectedLive();
        } else if (event == ftxui::Event::Character('i') || event == ftxui::Event::Character('I')) {
            const auto path = std::filesystem::path(controller_.getDataDir()) / "rf_snapshot.txt";
            rfState_.importSnapshot(path.string());
            rfState_.setWifiTab(false);
        } else if (event == ftxui::Event::Character('x') || event == ftxui::Event::Character('X')) {
            rfState_.clearSnapshot();
        } else if (event == ftxui::Event::Character('l') || event == ftxui::Event::Character('L')) {
            vietnameseUi_ = !vietnameseUi_;
            refreshLabels();
        } else {
            // Keep dashboard shortcuts from starting network operations in this screen.
            return event.is_character() || event == ftxui::Event::Return ||
                   event == ftxui::Event::Tab || event == ftxui::Event::TabReverse;
        }
        return true;
    }

    void openNetworkScreen() {
        networkFeedback_.clear();
        try {
            environment_ = netops::NetworkEnvironment::collect();
            interfaceIndex_ = 0;
        } catch (const std::exception& ex) {
            environment_ = netops::NetworkEnvironment();
            networkFeedback_ = ex.what();
        }
        showNetworkScreen_ = true;
    }

    ftxui::Element buildNetworkScreen() const {
        const bool vi = vietnameseUi_;
        ftxui::Elements rows;
        rows.push_back(ftxui::text(tr(vi, " EYE HORUS | LOCAL NETWORK / ROUTES / LOGICAL TOPOLOGY ",
                                      " EYE HORUS | MANG LOCAL / DINH TUYEN / SO DO LOGIC ")) |
                       ftxui::bold | ftxui::color(ftxui::Color::Cyan));
        rows.push_back(ftxui::separator());
        const auto& interfaces = environment_.interfaces();
        if (interfaces.empty()) {
            rows.push_back(ftxui::text(
                tr(vi, "No usable IPv4 interface detected", "Khong tim thay card mang IPv4 nao")));
        }
        for (std::size_t i = 0; i < interfaces.size(); ++i) {
            const auto& info = interfaces[i];
            auto row = ftxui::paragraph(
                (i == interfaceIndex_ ? "> " : "  ") + rfDisplay(info.name()) + " | " + info.ip() +
                " | " + info.cidr().text() + " | hosts=" + std::to_string(info.cidr().hostCount()));
            if (i == interfaceIndex_) {
                row = row | ftxui::inverted;
            }
            rows.push_back(row);
        }
        rows.push_back(ftxui::separator());
        for (const auto& r : environment_.routes()) {
            rows.push_back(ftxui::paragraph("Route " + r.network().text() + " via " +
                                            (r.gateway().empty() ? "on-link" : r.gateway()) +
                                            " dev " + rfDisplay(r.interfaceName()) + " metric " +
                                            std::to_string(r.metric())));
        }
        for (const auto& d : environment_.dns()) {
            rows.push_back(
                ftxui::paragraph(tr(vi, "Configured DNS: ", "DNS da cau hinh: ") + rfDisplay(d)));
        }
        for (const auto& n : environment_.notes()) {
            rows.push_back(ftxui::paragraph(rfDisplay(n)) | ftxui::dim);
        }
        rows.push_back(
            ftxui::paragraph(tr(vi, "Logical links only; no inferred physical switch topology.",
                                "Chi la lien ket logic, khong suy ra so do switch vat ly.")));
        if (!networkFeedback_.empty()) {
            rows.push_back(ftxui::paragraph(rfDisplay(networkFeedback_)) |
                           ftxui::color(ftxui::Color::Yellow));
        }
        return ftxui::vbox(
                   {ftxui::vbox(std::move(rows)) | ftxui::yframe | ftxui::flex, ftxui::separator(),
                    ftxui::paragraph(tr(vi,
                                        "[j/k] Interface  [D] Discover selected local CIDR (<=1024 "
                                        "hosts)  [R] Reload  [L] Tieng Viet  [Esc] Back",
                                        "[j/k] Chon card  [D] Tim thiet bi trong CIDR dang chon "
                                        "(<=1024 may)  [R] Tai lai  [L] English  [Esc] Quay lai")),
                    ftxui::paragraph(
                        "Packet layers: CLI --inspect-pcap <file> / --capture <interface>") |
                        ftxui::dim,
                    ftxui::paragraph("DNS / route: --dns-check <resolver:name> / --trace <IPv4>") |
                        ftxui::dim,
                    ftxui::paragraph("Topology: --topology-import <file> | Traffic: "
                                     "--traffic-watch / --traffic-history <interface>") |
                        ftxui::dim}) |
               ftxui::border | ftxui::flex;
    }

    bool handleNetworkKey(ftxui::Event event) {
        if (event == ftxui::Event::Escape || event == ftxui::Event::Character('n') ||
            event == ftxui::Event::Character('N')) {
            showNetworkScreen_ = false;
        } else if (event == ftxui::Event::Character('l') || event == ftxui::Event::Character('L')) {
            vietnameseUi_ = !vietnameseUi_;
            refreshLabels();
        } else if (event == ftxui::Event::Character('r') || event == ftxui::Event::Character('R')) {
            openNetworkScreen();
        } else if (event == ftxui::Event::ArrowDown || event == ftxui::Event::Character('j')) {
            if (interfaceIndex_ + 1 < environment_.interfaces().size()) {
                ++interfaceIndex_;
            }
        } else if (event == ftxui::Event::ArrowUp || event == ftxui::Event::Character('k')) {
            if (interfaceIndex_ > 0) {
                --interfaceIndex_;
            }
        } else if (event == ftxui::Event::Character('d') || event == ftxui::Event::Character('D')) {
            if (environment_.interfaces().empty()) {
                networkFeedback_ =
                    tr(vietnameseUi_, "No local interface", "Khong co card mang local");
                return true;
            }
            const auto scope = environment_.interfaces()[interfaceIndex_].cidr();
            if (!environment_.allowedDiscovery(scope)) {
                networkFeedback_ =
                    tr(vietnameseUi_,
                       "Scope exceeds host cap; choose a smaller authorized CIDR via CLI",
                       "Dai mang vuot 1024 may; hay quet dai nho hon bang --discover");
                return true;
            }
            scheduler_.stop();
            if (controller_.startLanDiscovery(scope.text())) {
                showNetworkScreen_ = false;
            } else {
                const auto why = controller_.getSnapshot().getStatusMessage();
                networkFeedback_ =
                    why.rfind("Outside the authorised scope", 0) == 0
                        ? std::string(tr(vietnameseUi_,
                                         "Outside the authorised scope. Declare it: ",
                                         "Ngoai pham vi duoc phep. Khai bao bang: ")) +
                              "eye_horus --scope add " + scope.text() + " --data-dir " +
                              controller_.getDataDir()
                        : tr(vietnameseUi_, "Cannot start discovery; check active operation",
                             "Khong bat dau duoc; co the dang co tac vu khac chay");
            }
        }
        return true;
    }

    void openToolScreen(int view) {
        const eyehorus::ToolAdvisor advisor;
        const auto snap = controller_.getSnapshot();
        std::vector<ProbeResult> probes;
        for (const auto& item : snap.getLatestProbes()) {
            probes.push_back(item.second);
        }
        auto context = eyehorus::advisorContext(probes, snap.getAlerts());
        context.authorised = eyehorus::ScanScope::checker(controller_.getDataDir());
        if (view == 2) {
            toolLines_ = eyehorus::toolLines(advisor, vietnameseUi_);
        } else if (view == 3) {
            const eyehorus::Investigation work(advisor, context, eyehorus::ThisComputer::look());
            toolLines_ = eyehorus::investigationLines(advisor, work.cases(), vietnameseUi_);
        } else {
            toolLines_ = eyehorus::suggestionLines(advisor, context, vietnameseUi_);
        }
        toolView_ = view;
        toolLine_ = 0;
        showToolScreen_ = true;
    }

    ftxui::Element buildToolScreen() const {
        const bool vi = vietnameseUi_;
        ftxui::Elements lines;
        for (std::size_t i = 0; i < toolLines_.size(); ++i) {
            auto line = ftxui::paragraph(toolLines_[i].empty() ? " " : rfDisplay(toolLines_[i]));
            lines.push_back(i == toolLine_ ? line | ftxui::focus : line);
        }
        return ftxui::vbox({
                   ftxui::text(tr(vi, " EYE HORUS | SECURITY TOOL ASSISTANT ",
                                  " EYE HORUS | TRO LY CONG CU BAO MAT ")) |
                       ftxui::bold | ftxui::color(ftxui::Color::Cyan),
                   ftxui::separator(),
                   ftxui::vbox(std::move(lines)) | ftxui::yframe | ftxui::flex,
                   ftxui::separator(),
                   ftxui::text(tr(vi,
                                  "[1] Suggestions  [2] All tools  [3] Investigate  [j/k] Scroll  "
                                  "[Esc/O] Back",
                                  "[1] Goi y  [2] Tat ca cong cu  [3] Dieu tra  [j/k] Cuon  "
                                  "[Esc/O] Quay lai")),
                   ftxui::text(tr(vi,
                                  "Nothing is started from here. More: eye_horus --advisor --help",
                                  "Man hinh nay khong chay cong cu. Xem them: eye_horus --advisor "
                                  "--help")) |
                       ftxui::dim,
               }) |
               ftxui::border | ftxui::flex;
    }

    bool handleToolKey(ftxui::Event event) {
        if (event == ftxui::Event::Escape || event == ftxui::Event::Character('o') ||
            event == ftxui::Event::Character('O')) {
            showToolScreen_ = false;
        } else if (event == ftxui::Event::Character('1') || event == ftxui::Event::Character('2') ||
                   event == ftxui::Event::Character('3')) {
            openToolScreen(event.character()[0] - '0');
        } else if (event == ftxui::Event::Character('l') || event == ftxui::Event::Character('L')) {
            vietnameseUi_ = !vietnameseUi_;
            refreshLabels();
            openToolScreen(toolView_);
        } else if (event == ftxui::Event::ArrowDown || event == ftxui::Event::Character('j')) {
            toolLine_ += toolLine_ + 1 < toolLines_.size() ? 1U : 0U;
        } else if (event == ftxui::Event::ArrowUp || event == ftxui::Event::Character('k')) {
            toolLine_ -= toolLine_ > 0 ? 1U : 0U;
        } else {
            // Keep dashboard shortcuts from starting network operations in this screen.
            return event.is_character() || event == ftxui::Event::Return ||
                   event == ftxui::Event::Tab || event == ftxui::Event::TabReverse;
        }
        return true;
    }

    bool handleMainKey(ftxui::Event event, ftxui::ScreenInteractive& screen) {
        if (showToolScreen_) {
            return handleToolKey(event);
        }
        if (showNetworkScreen_) {
            return handleNetworkKey(event);
        }
        if (showRfScreen_) {
            return handleRfKey(event);
        }
        if (showDeviceModal_ || showStorageModal_) {
            if (event == ftxui::Event::Escape) {
                showDeviceModal_ = false;
                showStorageModal_ = false;
                return true;
            }
            return false;
        }
        if (showDetailsModal_) {
            return handleDetailsKey(event);
        }

        if (event == ftxui::Event::Character(' ')) {
            toggleMonitoring();
            return true;
        }
        if (event == ftxui::Event::Character('p') || event == ftxui::Event::Character('P')) {
            nextMonitorInterval();
            return true;
        }
        if (event == ftxui::Event::Character('w') || event == ftxui::Event::Character('W')) {
            try {
                const auto samples = WifiTelemetry::collect();
                wifiSummary_ = samples.empty()
                                   ? tr(vietnameseUi_, "No readable local Wi-Fi adapter",
                                        "Khong doc duoc card Wi-Fi nao")
                                   : WifiTelemetry::formatSample(samples.front());
            } catch (const std::exception& ex) {
                wifiSummary_ = ex.what();
            }
            return true;
        }
        if (event == ftxui::Event::Character('o') || event == ftxui::Event::Character('O')) {
            openToolScreen(1);
            return true;
        }
        if (event == ftxui::Event::Character('f') || event == ftxui::Event::Character('F')) {
            rfState_.clearFeedback();
            rfState_.setWifiTab(false);
            rfState_.refresh();
            showRfScreen_ = true;
            return true;
        }
        if (event == ftxui::Event::Character('q') || event == ftxui::Event::Character('Q')) {
            scheduler_.stop();
            controller_.cancelActiveOperation();
            screen.ExitLoopClosure()();
            return true;
        }
        if (event == ftxui::Event::Character('n') || event == ftxui::Event::Character('N') ||
            event == ftxui::Event::Character('d') || event == ftxui::Event::Character('D')) {
            // Explicitly choose the observed scope before sending network probes.
            openNetworkScreen();
            return true;
        }
        if (event == ftxui::Event::Character('s') || event == ftxui::Event::Character('S')) {
            controller_.startProbeCycle();
            return true;
        }
        if (event == ftxui::Event::Character('c') || event == ftxui::Event::Character('C')) {
            scheduler_.stop();
            controller_.cancelActiveOperation();
            return true;
        }
        if (event == ftxui::Event::Character('r') || event == ftxui::Event::Character('R')) {
            controller_.refreshState();
            return true;
        }
        if (event == ftxui::Event::Character('l') || event == ftxui::Event::Character('L')) {
            vietnameseUi_ = !vietnameseUi_;
            refreshLabels();
            return true;
        }
        if (event == ftxui::Event::Return) {
            const std::vector<NetworkDevice> visible =
                filterDevices(controller_.getSnapshot().getDevices(), activeFilter_);
            if (!visible.empty()) {
                detailsDeviceId_ = visible[clampSelection(visible)].getId();
                detailsFeedback_.clear();
                showDetailsModal_ = true;
            }
            return true;
        }
        if (event == ftxui::Event::Character('a') || event == ftxui::Event::Character('A')) {
            openDeviceModal();
            return true;
        }
        if (event == ftxui::Event::Character('h') || event == ftxui::Event::Character('H')) {
            storageFeedback_.clear();
            showStorageModal_ = true;
            return true;
        }
        if (event == ftxui::Event::Character('j') || event == ftxui::Event::ArrowDown) {
            moveSelection(1);
            return true;
        }
        if (event == ftxui::Event::Character('k') || event == ftxui::Event::ArrowUp) {
            moveSelection(-1);
            return true;
        }
        return false;
    }

public:
    DashboardUi(AppController& controller, bool& vietnameseUi)
        : controller_(controller), vietnameseUi_(vietnameseUi) {
        refreshLabels();
    }

    DashboardUi(const DashboardUi&) = delete;
    DashboardUi& operator=(const DashboardUi&) = delete;

    int run() {
        auto screen = ftxui::ScreenInteractive::Fullscreen();
        try {
            controller_.setOnStateChanged([&screen]() { screen.PostEvent(ftxui::Event::Custom); });
            wakeScreen_ = [&screen]() { screen.PostEvent(ftxui::Event::Custom); };
            auto deviceModal = buildDeviceModal();
            auto storageModal = buildStorageModal();
            auto detailsModal = buildDetailsModal();
            auto mainView = ftxui::Renderer([this]() {
                collectWifiScan();
                if (showToolScreen_) {
                    return buildToolScreen();
                }
                if (showNetworkScreen_) {
                    return buildNetworkScreen();
                }
                if (showRfScreen_) {
                    return buildRfScreen();
                }
                const AppSnapshot snap = controller_.getSnapshot();
                const std::vector<NetworkDevice> visible =
                    filterDevices(snap.getDevices(), activeFilter_);
                const std::size_t selected = clampSelection(visible);
                return ftxui::vbox({
                           buildHeader(snap) | ftxui::border,
                           ftxui::hbox(
                               {buildDeviceTable(snap, visible, selected), buildSidePane(snap)}) |
                               ftxui::flex,
                           buildFooter(snap) | ftxui::border,
                       }) |
                       ftxui::flex;
            });
            auto layered = mainView | ftxui::Modal(deviceModal, &showDeviceModal_) |
                           ftxui::Modal(storageModal, &showStorageModal_) |
                           ftxui::Modal(detailsModal, &showDetailsModal_);
            auto root = ftxui::CatchEvent(layered, [this, &screen](ftxui::Event event) {
                return handleMainKey(event, screen);
            });
            screen.Loop(root);
        } catch (...) {
            cleanup();
            throw;
        }
        cleanup();
        return 0;
    }
};

} // namespace

// --- Khoi tao va chay giao dien chinh ---

Dashboard::Dashboard(AppController& controller) : controller_(controller) {}

int Dashboard::run() {
    DashboardUi ui(controller_, vietnameseUi_);
    return ui.run();
}
