#pragma once

#include "AlertRecord.h"
#include "NetworkDevice.h"
#include "ProbeResult.h"

#include <cstddef>
#include <string>
#include <vector>

// Doc va ghi 3 file CSV (devices.csv, probes.csv, events.csv) bang ifstream/ofstream.
class StorageService {
private:
    std::string dataDir_;
    mutable std::size_t lastSkippedRowCount_ = 0;

public:
    explicit StorageService(const std::string& dataDir = "data");

    bool saveDevices(const std::vector<NetworkDevice>& devices) const;
    std::vector<NetworkDevice> loadDevices() const;

    bool saveProbes(const std::vector<ProbeResult>& probes) const;
    std::vector<ProbeResult> loadProbes() const;

    bool saveEvents(const std::vector<AlertRecord>& events) const;
    std::vector<AlertRecord> loadEvents() const;

    const std::string& getDataDir() const;
    std::size_t getLastSkippedRowCount() const;
};
