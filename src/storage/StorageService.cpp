#include "StorageService.h"

#include "Types.h"

#include <cmath>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <set>
#include <stdexcept>

namespace {

// --- Ham ho tro xu ly chuoi va phan tich CSV ---

const std::string kDevicesHeader = "id,name,ipv4,ports,enabled,notes";
const std::string kProbesHeader = "ip_address,port,protocol,status,rtt_ms,timestamp,error_detail";
const std::string kEventsHeader = "ip_address,message,timestamp,status";

std::string escapeCsv(const std::string& text) {
    std::string value = text;
    for (char& c : value) {
        if (c == '\n' || c == '\r') {
            c = ' ';
        }
    }
    if (value.find_first_of(",\"") == std::string::npos) {
        return value;
    }
    std::string result = "\"";
    for (char c : value) {
        if (c == '"') {
            result += '"';
        }
        result += c;
    }
    return result + "\"";
}

// Tach 1 dong CSV theo dau phay va ngoac kep; nem loi neu ngoac kep bi thieu.
std::vector<std::string> splitCsvLine(const std::string& line) {
    std::vector<std::string> fields;
    std::string field;
    bool quoted = false;
    bool inQuotes = false;
    for (std::size_t i = 0; i < line.size(); i++) {
        char c = line[i];
        if (inQuotes) {
            if (c != '"') {
                field += c;
            } else if (i + 1 < line.size() && line[i + 1] == '"') {
                field += '"';
                i++;
            } else {
                inQuotes = false;
            }
        } else if (c == ',') {
            fields.push_back(field);
            field.clear();
            quoted = false;
        } else if (quoted) {
            throw std::invalid_argument("text after closing quote");
        } else if (c == '"') {
            if (!field.empty()) {
                throw std::invalid_argument("quote inside field");
            }
            inQuotes = true;
            quoted = true;
        } else {
            field += c;
        }
    }
    if (inQuotes) {
        throw std::invalid_argument("unclosed quote");
    }
    fields.push_back(field);
    return fields;
}

bool isBlank(const std::string& text) {
    return text.find_first_not_of(" \t\r\n\v\f") == std::string::npos;
}

// Doc cac dong du lieu trong file CSV (bo qua dong trong dau file va dong tieu de).
std::vector<std::string> readLines(const std::string& path, const std::string& header) {
    std::vector<std::string> lines;
    if (!std::filesystem::exists(path)) {
        return lines;
    }
    if (std::filesystem::is_directory(path)) {
        throw std::runtime_error("not a file: " + path);
    }
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        throw std::runtime_error("cannot open " + path);
    }

    std::string line;
    bool firstLine = true;
    bool headerChecked = false;
    while (std::getline(file, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (firstLine) {
            firstLine = false;
            if (line.rfind("\xEF\xBB\xBF", 0) == 0) {
                line.erase(0, 3); // Bo BOM UTF-8 do Excel them vao.
            }
        }
        if (line.empty() || (!headerChecked && isBlank(line))) {
            continue;
        }
        if (!headerChecked) {
            headerChecked = true;
            if (line == header) {
                continue;
            }
        }
        lines.push_back(line);
    }
    if (file.bad()) {
        throw std::runtime_error("cannot read " + path);
    }
    return lines;
}

void removeTempFile(const std::string& path) {
    try {
        std::filesystem::remove(path);
    } catch (...) {
    }
}

// Ghi vao file tam .tmp roi doi ten de tranh mat du lieu cu khi loi.
bool writeRows(const std::string& dir, const std::string& fileName, const std::string& header,
               const std::vector<std::vector<std::string>>& rows) {
    const std::string path = dir + "/" + fileName;
    const std::string tempPath = path + ".tmp";
    try {
        std::filesystem::create_directories(dir);

        std::ofstream file(tempPath, std::ios::binary);
        if (!file) {
            removeTempFile(tempPath);
            return false;
        }
        file << header << '\n';
        for (const auto& row : rows) {
            for (std::size_t i = 0; i < row.size(); i++) {
                if (i > 0) {
                    file << ',';
                }
                file << escapeCsv(row[i]);
            }
            file << '\n';
        }
        file.close();
        if (!file) {
            removeTempFile(tempPath);
            return false;
        }

        std::filesystem::rename(tempPath, path);
        return true;
    } catch (const std::exception&) {
        removeTempFile(tempPath);
        return false;
    }
}

// Chi nhan chuoi so nguyen duong khong dau.
int toInt(const std::string& text) {
    if (text.empty() || text.size() > 9 ||
        text.find_first_not_of("0123456789") != std::string::npos) {
        throw std::invalid_argument("invalid number");
    }
    return std::stoi(text);
}

// Doc so thap phan ASCII don gian, khong phu thuoc locale.
double toDouble(const std::string& text) {
    const std::size_t dot = text.find('.');
    const std::string whole = text.substr(0, dot);
    const std::string fraction = dot == std::string::npos ? "" : text.substr(dot + 1);
    if (whole.empty() || (dot != std::string::npos && fraction.empty())) {
        throw std::invalid_argument("invalid number");
    }

    double value = 0.0;
    for (char ch : whole) {
        if (ch < '0' || ch > '9') {
            throw std::invalid_argument("invalid number");
        }
        value = value * 10.0 + static_cast<double>(ch - '0');
    }

    bool hasNonZeroFrac = false;
    double div = 10.0;
    for (char ch : fraction) {
        if (ch < '0' || ch > '9') {
            throw std::invalid_argument("invalid number");
        }
        if (ch != '0') {
            hasNonZeroFrac = true;
            if (div < 1e300) {
                value += static_cast<double>(ch - '0') / div;
            }
        }
        if (div < 1e300) {
            div *= 10.0;
        }
    }

    if (!std::isfinite(value) || (hasNonZeroFrac && value == 0.0)) {
        throw std::invalid_argument("number out of range");
    }
    return value;
}

std::string formatRtt(double rtt) {
    if (!std::isfinite(rtt) || rtt < 0.0 || rtt >= 1e12) {
        return "N/A";
    }
    const long long millisScaled = std::llround(rtt * 1000.0);
    const long long whole = millisScaled / 1000;
    const long long frac = millisScaled % 1000;
    std::string fracText = std::to_string(frac);
    while (fracText.size() < 3) {
        fracText = "0" + fracText;
    }
    return std::to_string(whole) + "." + fracText;
}

bool toEnabled(const std::string& text) {
    if (text == "1") {
        return true;
    }
    if (text == "0") {
        return false;
    }
    throw std::invalid_argument("invalid enabled value");
}

Protocol toProtocol(const std::string& text) {
    if (text == "ICMP") {
        return Protocol::Icmp;
    }
    if (text == "SNMP") {
        return Protocol::Snmp;
    }
    if (text == "TCP") {
        return Protocol::Tcp;
    }
    throw std::invalid_argument("invalid protocol");
}

ProbeStatus toProbeStatus(const std::string& text) {
    if (text == "RESPONDING") {
        return ProbeStatus::Responding;
    }
    if (text == "NO_REPLY") {
        return ProbeStatus::NoReply;
    }
    if (text == "REFUSED") {
        return ProbeStatus::Refused;
    }
    if (text == "TIMEOUT") {
        return ProbeStatus::Timeout;
    }
    if (text == "ERROR") {
        return ProbeStatus::Error;
    }
    throw std::invalid_argument("invalid status");
}

AlertStatus toAlertStatus(const std::string& text) {
    if (text == "ACTIVE") {
        return AlertStatus::Active;
    }
    if (text == "RESOLVED") {
        return AlertStatus::Resolved;
    }
    throw std::invalid_argument("invalid alert status");
}

// Tach chuoi cong dang "22;80;443" (tu choi muc rong nhu "80;;443").
std::vector<std::uint16_t> parsePorts(const std::string& text) {
    std::vector<std::uint16_t> ports;
    if (text.empty()) {
        return ports;
    }
    std::size_t start = 0;
    while (true) {
        std::size_t end = text.find(';', start);
        int port = toInt(text.substr(start, end - start));
        if (port < 1 || port > 65535) {
            throw std::invalid_argument("invalid port");
        }
        ports.push_back(static_cast<std::uint16_t>(port));
        if (end == std::string::npos) {
            break;
        }
        start = end + 1;
    }
    return ports;
}

std::string joinPorts(const std::vector<std::uint16_t>& ports) {
    std::string text;
    for (std::size_t i = 0; i < ports.size(); i++) {
        if (i > 0) {
            text += ';';
        }
        text += std::to_string(ports[i]);
    }
    return text;
}

} // namespace

// --- Luu va doc devices.csv, probes.csv, events.csv ---

StorageService::StorageService(const std::string& dataDir)
    : dataDir_(dataDir.empty() ? "data" : dataDir) {}

bool StorageService::saveDevices(const std::vector<NetworkDevice>& devices) const {
    std::vector<std::vector<std::string>> rows;
    for (const NetworkDevice& d : devices) {
        rows.push_back({std::to_string(d.getId()), d.getName(), d.getIpv4(),
                        joinPorts(d.getPorts()), d.isEnabled() ? "1" : "0", d.getNotes()});
    }
    return writeRows(dataDir_, "devices.csv", kDevicesHeader, rows);
}

std::vector<NetworkDevice> StorageService::loadDevices() const {
    std::vector<NetworkDevice> devices;
    std::set<int> usedIds;
    std::set<std::string> usedIps;
    lastSkippedRowCount_ = 0;
    for (const std::string& line : readLines(dataDir_ + "/devices.csv", kDevicesHeader)) {
        try {
            std::vector<std::string> row = splitCsvLine(line);
            if (row.size() < 5 || row.size() > 6 || isBlank(row[1]) ||
                !NetworkDevice::isValidIPv4(row[2])) {
                throw std::invalid_argument("invalid device row");
            }
            int id = toInt(row[0]);
            if (id <= 0 || usedIds.count(id) > 0 || usedIps.count(row[2]) > 0) {
                throw std::invalid_argument("invalid or duplicate device");
            }
            std::string notes = row.size() == 6 ? row[5] : "";
            devices.emplace_back(id, row[1], row[2], parsePorts(row[3]), toEnabled(row[4]), notes);
            usedIds.insert(id);
            usedIps.insert(row[2]);
        } catch (const std::exception&) {
            lastSkippedRowCount_++;
        }
    }
    return devices;
}

bool StorageService::saveProbes(const std::vector<ProbeResult>& probes) const {
    std::vector<std::vector<std::string>> rows;
    for (const ProbeResult& p : probes) {
        rows.push_back({p.getIpAddress(), std::to_string(p.getPort()),
                        protocolToString(p.getProtocol()), probeStatusToString(p.getStatus()),
                        formatRtt(p.getRttMs()), p.getTimestamp(), p.getErrorDetail()});
    }
    return writeRows(dataDir_, "probes.csv", kProbesHeader, rows);
}

std::vector<ProbeResult> StorageService::loadProbes() const {
    std::vector<ProbeResult> probes;
    lastSkippedRowCount_ = 0;
    for (const std::string& line : readLines(dataDir_ + "/probes.csv", kProbesHeader)) {
        try {
            std::vector<std::string> row = splitCsvLine(line);
            if (row.size() < 6 || row.size() > 7 || !NetworkDevice::isValidIPv4(row[0])) {
                throw std::invalid_argument("invalid probe row");
            }
            int port = toInt(row[1]);
            Protocol protocol = toProtocol(row[2]);
            if (port > 65535 || (protocol == Protocol::Tcp && port == 0)) {
                throw std::invalid_argument("invalid port");
            }
            double rtt = -1.0;
            if (row[4] != "N/A") {
                rtt = toDouble(row[4]);
                if (!std::isfinite(rtt)) {
                    throw std::invalid_argument("invalid rtt");
                }
            }
            std::string error = row.size() == 7 ? row[6] : "";
            probes.emplace_back(row[0], static_cast<std::uint16_t>(port), protocol,
                                toProbeStatus(row[3]), rtt, row[5], error);
        } catch (const std::exception&) {
            lastSkippedRowCount_++;
        }
    }
    return probes;
}

bool StorageService::saveEvents(const std::vector<AlertRecord>& events) const {
    std::vector<std::vector<std::string>> rows;
    for (const AlertRecord& e : events) {
        rows.push_back({e.getIpAddress(), e.getMessage(), e.getTimestamp(),
                        e.isActive() ? "ACTIVE" : "RESOLVED"});
    }
    return writeRows(dataDir_, "events.csv", kEventsHeader, rows);
}

std::vector<AlertRecord> StorageService::loadEvents() const {
    std::vector<AlertRecord> events;
    lastSkippedRowCount_ = 0;
    for (const std::string& line : readLines(dataDir_ + "/events.csv", kEventsHeader)) {
        try {
            std::vector<std::string> row = splitCsvLine(line);
            if (row.size() != 4 || !NetworkDevice::isValidIPv4(row[0]) || isBlank(row[1]) ||
                isBlank(row[2])) {
                throw std::invalid_argument("invalid event row");
            }
            events.emplace_back(row[0], row[1], row[2], toAlertStatus(row[3]));
        } catch (const std::exception&) {
            lastSkippedRowCount_++;
        }
    }
    return events;
}

const std::string& StorageService::getDataDir() const {
    return dataDir_;
}

std::size_t StorageService::getLastSkippedRowCount() const {
    return lastSkippedRowCount_;
}
