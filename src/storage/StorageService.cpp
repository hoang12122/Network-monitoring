#include "StorageService.h"

StorageService::StorageService(const std::string& dataDir)
    : dataDir_(dataDir.empty() ? "data" : dataDir) {}

bool StorageService::saveDevices(const std::vector<NetworkDevice>& devices) const {
    // TODO(TV5): Write devices.csv with header id,name,ipv4,ports,enabled,notes using atomic write.
    static_cast<void>(devices);
    return false;
}

std::vector<NetworkDevice> StorageService::loadDevices() const {
    // TODO(TV5): Parse devices.csv, validate rows, and track invalid rows in lastSkippedRowCount_.
    lastSkippedRowCount_ = 0;
    return {};
}

bool StorageService::saveProbes(const std::vector<ProbeResult>& probes) const {
    // TODO(TV5): Write probes.csv using RFC 4180 CSV escaping.
    static_cast<void>(probes);
    return false;
}

std::vector<ProbeResult> StorageService::loadProbes() const {
    // TODO(TV5): Parse probes.csv and record skipped invalid rows in lastSkippedRowCount_.
    lastSkippedRowCount_ = 0;
    return {};
}

bool StorageService::saveEvents(const std::vector<AlertRecord>& events) const {
    // TODO(TV5): Write events.csv for active and resolved AlertRecords.
    static_cast<void>(events);
    return false;
}

std::vector<AlertRecord> StorageService::loadEvents() const {
    // TODO(TV5): Parse events.csv and record skipped invalid rows in lastSkippedRowCount_.
    lastSkippedRowCount_ = 0;
    return {};
}

const std::string& StorageService::getDataDir() const {
    return dataDir_;
}

std::size_t StorageService::getLastSkippedRowCount() const {
    return lastSkippedRowCount_;
}
