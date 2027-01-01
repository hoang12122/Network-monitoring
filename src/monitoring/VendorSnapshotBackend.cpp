#include "RFRegisterReader.h"

#include <charconv>
#include <set>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace rfdiag {
namespace {
constexpr std::size_t kMaxBytes = 65536;
constexpr std::size_t kMaxSamples = 256;

std::uint32_t parseHex(const std::string& text) {
    if (text.size() < 3 || text.size() > 10 || text.substr(0, 2) != "0x") {
        throw std::invalid_argument("Expected 0x followed by 1-8 hex digits");
    }
    std::uint32_t value = 0;
    const auto result = std::from_chars(text.data() + 2, text.data() + text.size(), value, 16);
    if (result.ec != std::errc{} || result.ptr != text.data() + text.size()) {
        throw std::invalid_argument("Invalid hexadecimal value");
    }
    return value;
}
std::string field(std::istream& input, const std::string& key) {
    std::string line;
    if (!std::getline(input, line) || line.rfind(key + "=", 0) != 0) {
        throw std::invalid_argument("Missing field: " + key);
    }
    if (!line.empty() && line.back() == '\r') {
        line.pop_back();
    }
    const std::string value = line.substr(key.size() + 1);
    if (value.empty() || value.size() > 256 || value.find_first_of("\t\r\n") != std::string::npos) {
        throw std::invalid_argument("Invalid field: " + key);
    }
    return value;
}
} // namespace

VendorSnapshotBackend::VendorSnapshotBackend(std::string document) {
    if (document.size() > kMaxBytes || document.find('\0') != std::string::npos) {
        throw std::invalid_argument("Snapshot exceeds size limit or contains NUL");
    }
    std::istringstream input(std::move(document));
    if (field(input, "format") != "RF-SNAPSHOT-1") {
        throw std::invalid_argument("Unsupported snapshot format");
    }
    hardwareId_ = field(input, "hardware_id");
    driver_ = field(input, "driver");
    version_ = field(input, "driver_version");
    source_ = field(input, "source");
    std::set<std::string> names;
    std::string line;
    while (std::getline(input, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        if (line.empty()) {
            continue;
        }
        std::istringstream row(line);
        std::string name, addr, value, extra;
        if (!(row >> name >> addr >> value) || (row >> extra) || name.size() > 80 ||
            !names.insert(name).second || samples_.size() >= kMaxSamples) {
            throw std::invalid_argument("Invalid, duplicate or excessive register rows");
        }
        samples_.emplace_back(name, parseHex(addr), parseHex(value));
    }
    if (samples_.empty()) {
        throw std::invalid_argument("Empty register snapshot");
    }
}
std::string VendorSnapshotBackend::name() const {
    return "VendorSnapshot";
}
bool VendorSnapshotBackend::supports(const Adapter& adapter) const {
    return !adapter.hardwareId().empty() && !adapter.driver().empty() &&
           !adapter.driverVersion().empty() && adapter.hardwareId() == hardwareId_ &&
           adapter.driver() == driver_ && adapter.driverVersion() == version_;
}
Result VendorSnapshotBackend::read(const Adapter& adapter) const {
    if (!supports(adapter)) {
        return Result(Status::Unsupported, name(), "Hardware or driver version mismatch");
    }
    return Result(Status::ImportedSnapshot, source_,
                  "Imported user-supplied vendor export; not authenticated or a live measurement",
                  samples_);
}
} // namespace rfdiag
