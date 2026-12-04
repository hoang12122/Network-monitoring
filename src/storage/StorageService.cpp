#include "StorageService.h"

#include "Types.h"

#include <cmath>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <system_error>

namespace {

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

std::vector<std::string> splitCsvLine(const std::string& line) {
    std::vector<std::string> fields;
    std::string field;
    bool inQuotes = false;
    for (std::size_t i = 0; i < line.size(); i++) {
        char c = line[i];
        if (inQuotes) {
            if (c == '"' && i + 1 < line.size() && line[i + 1] == '"') {
                field += '"';
                i++;
            } else if (c == '"') {
                inQuotes = false;
            } else {
                field += c;
            }
        } else if (c == '"') {
            inQuotes = true;
        } else if (c == ',') {
            fields.push_back(field);
            field.clear();
        } else {
            field += c;
        }
    }
    fields.push_back(field);
    return fields;
}

// Read all rows except the header line, skipping empty lines.
std::vector<std::vector<std::string>> readRows(const std::string& path) {
    std::vector<std::vector<std::string>> rows;
    std::ifstream file(path);
    std::string line;
    bool isHeader = true;
    while (std::getline(file, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (isHeader) {
            isHeader = false;
            continue;
        }
        if (!line.empty()) {
            rows.push_back(splitCsvLine(line));
        }
    }
    return rows;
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

bool isValidIp(const std::string& ip) {
    std::stringstream ss(ip);
    std::string part;
    int count = 0;
    while (std::getline(ss, part, '.')) {
        if (part.empty() || part.size() > 3 ||
            part.find_first_not_of("0123456789") != std::string::npos || std::stoi(part) > 255) {
            return false;
        }
        count++;
    }
    return count == 4 && ip.back() != '.';
}

std::vector<std::uint16_t> parsePorts(const std::string& text) {
    std::vector<std::uint16_t> ports;
    std::stringstream ss(text);
    std::string item;
    while (std::getline(ss, item, ';')) {
        if (item.empty()) {
            continue;
        }
        int port = std::stoi(item);
        if (port < 1 || port > 65535) {
            throw std::invalid_argument("invalid port");
        }
        ports.push_back(static_cast<std::uint16_t>(port));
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
    return writeRows(dataDir_, "devices.csv", "id,name,ipv4,ports,enabled,notes", rows);
}

std::vector<NetworkDevice> StorageService::loadDevices() const {
    std::vector<NetworkDevice> devices;
    lastSkippedRowCount_ = 0;
    for (const auto& row : readRows(dataDir_ + "/devices.csv")) {
        try {
            if (row.size() < 5 || row[1].empty() || !isValidIp(row[2])) {
                throw std::invalid_argument("invalid device row");
            }
            int id = std::stoi(row[0]);
            if (id <= 0) {
                throw std::invalid_argument("invalid id");
            }
            std::string notes = row.size() > 5 ? row[5] : "";
            devices.emplace_back(id, row[1], row[2], parsePorts(row[3]), row[4] == "1", notes);
        } catch (const std::exception&) {
            lastSkippedRowCount_++;
        }
    }
    return devices;
}

bool StorageService::saveProbes(const std::vector<ProbeResult>& probes) const {
    std::vector<std::vector<std::string>> rows;
    for (const ProbeResult& p : probes) {
        std::string rtt = p.getRttMs() < 0 ? "N/A" : std::to_string(p.getRttMs());
        rows.push_back({p.getIpAddress(), std::to_string(p.getPort()),
                        protocolToString(p.getProtocol()), probeStatusToString(p.getStatus()), rtt,
                        p.getTimestamp(), p.getErrorDetail()});
    }
    return writeRows(dataDir_, "probes.csv",
                     "ip_address,port,protocol,status,rtt_ms,timestamp,error_detail", rows);
}

std::vector<ProbeResult> StorageService::loadProbes() const {
    std::vector<ProbeResult> probes;
    lastSkippedRowCount_ = 0;
    for (const auto& row : readRows(dataDir_ + "/probes.csv")) {
        try {
            if (row.size() < 6 || !isValidIp(row[0])) {
                throw std::invalid_argument("invalid probe row");
            }
            int port = std::stoi(row[1]);
            if (port < 0 || port > 65535) {
                throw std::invalid_argument("invalid port");
            }
            double rtt = -1.0;
            if (row[4] != "N/A") {
                rtt = std::stod(row[4]);
                if (!std::isfinite(rtt) || rtt < 0.0) {
                    throw std::invalid_argument("invalid rtt");
                }
            }
            std::string error = row.size() > 6 ? row[6] : "";
            probes.emplace_back(row[0], static_cast<std::uint16_t>(port), stringToProtocol(row[2]),
                                stringToProbeStatus(row[3]), rtt, row[5], error);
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
    return writeRows(dataDir_, "events.csv", "ip_address,message,timestamp,status", rows);
}

std::vector<AlertRecord> StorageService::loadEvents() const {
    std::vector<AlertRecord> events;
    lastSkippedRowCount_ = 0;
    for (const auto& row : readRows(dataDir_ + "/events.csv")) {
        if (row.size() < 4 || !isValidIp(row[0])) {
            lastSkippedRowCount_++;
            continue;
        }
        AlertStatus status = row[3] == "RESOLVED" ? AlertStatus::Resolved : AlertStatus::Active;
        events.emplace_back(row[0], row[1], row[2], status);
    }
    return events;
}

const std::string& StorageService::getDataDir() const {
    return dataDir_;
}

std::size_t StorageService::getLastSkippedRowCount() const {
    return lastSkippedRowCount_;
}
