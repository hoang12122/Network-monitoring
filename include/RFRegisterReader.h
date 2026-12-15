#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace rfdiag {

enum class Vendor { Unknown, Intel, Realtek, Qualcomm, MediaTek, Broadcom, Apple, Atheros };
enum class Status { Unsupported, PermissionDenied, Unavailable, ImportedSnapshot, LiveRead };

class Adapter {
public:
    Adapter(std::string interfaceName, std::string hardwareId, std::string driver,
            std::string driverVersion, std::string source, Vendor vendor);
    const std::string& interfaceName() const;
    const std::string& hardwareId() const;
    const std::string& driver() const;
    const std::string& driverVersion() const;
    const std::string& source() const;
    Vendor vendor() const;

private:
    std::string interfaceName_, hardwareId_, driver_, driverVersion_, source_;
    Vendor vendor_;
};

// A register value from a documented vendor diagnostic. Address and value are
// data, never arguments to an arbitrary kernel or physical-memory operation.
class RegisterSample {
public:
    RegisterSample(std::string name, std::uint32_t address, std::uint32_t value);
    const std::string& name() const;
    std::uint32_t address() const;
    std::uint32_t value() const;

private:
    std::string name_;
    std::uint32_t address_, value_;
};

class Result {
public:
    Result(Status status, std::string source, std::string detail,
           std::vector<RegisterSample> samples = {});
    Status status() const;
    const std::string& source() const;
    const std::string& detail() const;
    const std::vector<RegisterSample>& samples() const;

private:
    Status status_;
    std::string source_, detail_;
    std::vector<RegisterSample> samples_;
};

// Implement in a reviewed adapter for a specific vendor SDK. No generic raw
// register access, write operation, privilege escalation or kernel IOCTL API.
class RegisterBackend {
public:
    virtual ~RegisterBackend() = default;
    virtual std::string name() const = 0;
    virtual bool supports(const Adapter& adapter) const = 0;
    virtual Result read(const Adapter& adapter) const = 0;
};

class RFRegisterReader {
public:
    static std::vector<Adapter> enumerateLocal();
    static Vendor classifyHardwareId(const std::string& hardwareId);
    static const char* vendorName(Vendor vendor);
    static const char* statusName(Status status);
    void addBackend(std::shared_ptr<const RegisterBackend> backend);
    Result read(const Adapter& adapter) const;
    // Explicit, local, driver-mediated request. Never invoked by inventory refresh.
    static Result readLive(const Adapter& adapter);
    // Pure parser; parsed data alone is never labeled LiveRead.
    static std::vector<RegisterSample> parseAth9kDiagnostic(const std::string& document);
    void addSnapshotFile(const std::string& path);
    std::vector<std::string> describeLocal() const;

private:
    std::vector<std::shared_ptr<const RegisterBackend>> backends_;
};

// Imports a bounded, normalized export supplied by a vendor diagnostic tool.
// This never reads registers from hardware and does not authenticate the export.
class VendorSnapshotBackend final : public RegisterBackend {
public:
    explicit VendorSnapshotBackend(std::string document);
    std::string name() const override;
    bool supports(const Adapter& adapter) const override;
    Result read(const Adapter& adapter) const override;

private:
    std::string hardwareId_, driver_, version_, source_;
    std::vector<RegisterSample> samples_;
};

} // namespace rfdiag
