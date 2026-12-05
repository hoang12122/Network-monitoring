#include "StorageService.h"

#include "Types.h"

#include <cmath>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iomanip>
#include <locale>
#include <set>
#include <sstream>
#include <stdexcept>
#include <system_error>

namespace {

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

// Split one CSV line. Throws on a broken quote so the caller can skip the row.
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

// Return the non-empty lines of a CSV file without the header line.
// A missing file gives no lines; a file that cannot be read throws.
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
                line.erase(0, 3); // UTF-8 BOM added by Excel
            }
        }
        if (line.empty()) {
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

// Write to a .tmp file first, then rename it, so a failed save keeps the old file.
bool writeRows(const std::string& dir, const std::string& fileName, const std::string& header,
               const std::vector<std::vector<std::string>>& rows) {
    std::string path = dir + "/" + fileName;
    std::string tempPath = path + ".tmp";
    std::error_code ec;
    try {
        std::filesystem::create_directories(dir);

        std::ofstream file(tempPath, std::ios::binary);
        if (!file) {
            std::filesystem::remove(tempPath, ec);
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
            std::filesystem::remove(tempPath, ec);
            return false;
        }

        std::filesystem::rename(tempPath, path);
        return true;
    } catch (const std::exception&) {
        std::filesystem::remove(tempPath, ec);
        return false;
    }
}

bool isBlank(const std::string& text) {
    return text.find_first_not_of(" \t") == std::string::npos;
}

bool isValidIp(const std::string& ip) {
    std::stringstream ss(ip);
    std::string part;
    int count = 0;
    while (std::getline(ss, part, '.')) {
        if (part.empty() || part.size() > 3 || (part.size() > 1 && part[0] == '0') ||
            part.find_first_not_of("0123456789") != std::string::npos || std::stoi(part) > 255) {
            return false;
        }
        count++;
    }
    return count == 4 && ip.back() != '.';
}

// Only plain digits are accepted (no spaces, signs or hex).
int toInt(const std::string& text) {
    if (text.empty() || text.size() > 9 ||
        text.find_first_not_of("0123456789") != std::string::npos) {
        throw std::invalid_argument("invalid number");
    }
    return std::stoi(text);
}

// Plain decimal like "12" or "12.5", always read with the "C" locale.
double toDouble(const std::string& text) {
    std::size_t dot = text.find('.');
    std::string whole = text.substr(0, dot);
    std::string fraction = dot == std::string::npos ? "0" : text.substr(dot + 1);
    if (whole.empty() || fraction.empty() ||
        (whole + fraction).find_first_not_of("0123456789") != std::string::npos) {
        throw std::invalid_argument("invalid number");
    }
    std::istringstream in(text);
    in.imbue(std::locale::classic());
    double value = 0.0;
    in >> value;
    return value;
}

std::string formatRtt(double rtt) {
    if (!std::isfinite(rtt) || rtt < 0.0) {
        return "N/A";
    }
    if (rtt == 0.0) {
        rtt = 0.0; // turn -0.0 into 0.0
    }
    std::ostringstream out;
    out.imbue(std::locale::classic());
    out << std::fixed << std::setprecision(3) << rtt;
    return out.str();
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
    for (Protocol p : {Protocol::Icmp, Protocol::Tcp}) {
        if (protocolToString(p) == text) {
            return p;
        }
    }
    throw std::invalid_argument("invalid protocol");
}

ProbeStatus toProbeStatus(const std::string& text) {
    for (ProbeStatus s : {ProbeStatus::Responding, ProbeStatus::NoReply, ProbeStatus::Refused,
                          ProbeStatus::Timeout, ProbeStatus::Error}) {
        if (probeStatusToString(s) == text) {
            return s;
        }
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

// "22;80;443" -> {22, 80, 443}. Empty items like "80;;443" or "80;" are rejected.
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
            if (row.size() < 5 || row.size() > 6 || isBlank(row[1]) || !isValidIp(row[2])) {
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
            if (row.size() < 6 || row.size() > 7 || !isValidIp(row[0])) {
                throw std::invalid_argument("invalid probe row");
            }
            int port = toInt(row[1]);
            if (port > 65535) {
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
            probes.emplace_back(row[0], static_cast<std::uint16_t>(port), toProtocol(row[2]),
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
            if (row.size() != 4 || !isValidIp(row[0]) || isBlank(row[1]) || isBlank(row[2])) {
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
