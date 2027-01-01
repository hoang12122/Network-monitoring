#include "RFRegisterReader.h"

#include <algorithm>
#include <cctype>
#include <exception>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace rfdiag {
namespace {
std::string lower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return value;
}
} // namespace

Adapter::Adapter(std::string interfaceName, std::string hardwareId, std::string driver,
                 std::string driverVersion, std::string source, Vendor vendor)
    : interfaceName_(std::move(interfaceName)), hardwareId_(std::move(hardwareId)),
      driver_(std::move(driver)), driverVersion_(std::move(driverVersion)),
      source_(std::move(source)), vendor_(vendor) {}
const std::string& Adapter::interfaceName() const {
    return interfaceName_;
}
const std::string& Adapter::hardwareId() const {
    return hardwareId_;
}
const std::string& Adapter::driver() const {
    return driver_;
}
const std::string& Adapter::driverVersion() const {
    return driverVersion_;
}
const std::string& Adapter::source() const {
    return source_;
}
Vendor Adapter::vendor() const {
    return vendor_;
}

RegisterSample::RegisterSample(std::string name, std::uint32_t address, std::uint32_t value)
    : name_(std::move(name)), address_(address), value_(value) {}
const std::string& RegisterSample::name() const {
    return name_;
}
std::uint32_t RegisterSample::address() const {
    return address_;
}
std::uint32_t RegisterSample::value() const {
    return value_;
}

Result::Result(Status status, std::string source, std::string detail,
               std::vector<RegisterSample> samples)
    : status_(status), source_(std::move(source)), detail_(std::move(detail)),
      samples_(std::move(samples)) {
    const bool success = status == Status::ImportedSnapshot || status == Status::LiveRead;
    if ((success && samples_.empty()) || (!success && !samples_.empty())) {
        throw std::invalid_argument("Inconsistent register result");
    }
}
Status Result::status() const {
    return status_;
}
const std::string& Result::source() const {
    return source_;
}
const std::string& Result::detail() const {
    return detail_;
}
const std::vector<RegisterSample>& Result::samples() const {
    return samples_;
}

Vendor RFRegisterReader::classifyHardwareId(const std::string& hardwareId) {
    const std::string id = lower(hardwareId);
    // Recognize PCI vendor IDs only; USB IDs may describe the board vendor,
    // and are not sufficient to establish the underlying radio chipset.
    std::string vendor;
    if (id.rfind("pci:", 0) == 0 && id.size() >= 13 && id[8] == ':') {
        vendor = id.substr(4, 4);
    } else if (id.rfind("pci\\ven_", 0) == 0 && id.size() >= 12) {
        vendor = id.substr(8, 4);
    }
    if (vendor == "8086") {
        return Vendor::Intel;
    }
    if (vendor == "10ec") {
        return Vendor::Realtek;
    }
    if (vendor == "17cb") {
        return Vendor::Qualcomm;
    }
    if (vendor == "168c") {
        return Vendor::Atheros;
    }
    if (vendor == "14c3") {
        return Vendor::MediaTek;
    }
    if (vendor == "14e4") {
        return Vendor::Broadcom;
    }
    if (vendor == "106b") {
        return Vendor::Apple;
    }
    return Vendor::Unknown;
}
const char* RFRegisterReader::vendorName(Vendor vendor) {
    switch (vendor) {
        case Vendor::Intel:
            return "Intel";
        case Vendor::Realtek:
            return "Realtek";
        case Vendor::Qualcomm:
            return "Qualcomm";
        case Vendor::MediaTek:
            return "MediaTek";
        case Vendor::Broadcom:
            return "Broadcom";
        case Vendor::Apple:
            return "Apple";
        case Vendor::Atheros:
            return "Atheros";
        case Vendor::Unknown:
            return "Unknown";
    }
    return "Unknown";
}
const char* RFRegisterReader::statusName(Status status) {
    switch (status) {
        case Status::Unsupported:
            return "Unsupported";
        case Status::PermissionDenied:
            return "PermissionDenied";
        case Status::Unavailable:
            return "Unavailable";
        case Status::ImportedSnapshot:
            return "ImportedSnapshot";
        case Status::LiveRead:
            return "LiveRead";
    }
    return "Unavailable";
}
void RFRegisterReader::addBackend(std::shared_ptr<const RegisterBackend> backend) {
    if (!backend) {
        throw std::invalid_argument("Null register backend");
    }
    backends_.push_back(std::move(backend));
}
Result RFRegisterReader::read(const Adapter& adapter) const {
    for (const auto& backend : backends_) {
        try {
            if (backend->supports(adapter)) {
                return backend->read(adapter);
            }
        } catch (const std::exception& e) {
            return Result(Status::Unavailable, backend->name(), e.what());
        }
    }
    return Result(Status::Unsupported, "RFRegisterReader",
                  "No reviewed register backend for this exact hardware and driver");
}
void RFRegisterReader::addSnapshotFile(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw std::runtime_error("Cannot open RF snapshot");
    }
    std::string document(65537, '\0');
    input.read(document.data(), static_cast<std::streamsize>(document.size()));
    if (input.bad() || input.gcount() > 65536) {
        throw std::runtime_error("RF snapshot too large or unreadable");
    }
    document.resize(static_cast<std::size_t>(input.gcount()));
    addBackend(std::make_shared<VendorSnapshotBackend>(std::move(document)));
}

std::vector<std::string> RFRegisterReader::describeLocal() const {
    std::vector<std::string> lines;
    for (const auto& adapter : enumerateLocal()) {
        const auto result = read(adapter);
        std::ostringstream summary;
        summary << adapter.interfaceName() << " | " << vendorName(adapter.vendor())
                << " | ID=" << (adapter.hardwareId().empty() ? "N/A" : adapter.hardwareId())
                << " | driver=" << (adapter.driver().empty() ? "N/A" : adapter.driver())
                << " | version="
                << (adapter.driverVersion().empty() ? "N/A" : adapter.driverVersion())
                << " | RF=" << statusName(result.status()) << " | " << result.detail();
        lines.push_back(summary.str());
        for (const auto& sample : result.samples()) {
            std::ostringstream row;
            row << "  " << statusName(result.status()) << " [" << result.source() << "] "
                << sample.name() << " address=0x" << std::hex << sample.address() << " value=0x"
                << sample.value();
            lines.push_back(row.str());
        }
    }
    return lines;
}

} // namespace rfdiag
