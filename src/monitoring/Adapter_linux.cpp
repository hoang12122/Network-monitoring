#include "RFRegisterReader.h"

#include <filesystem>
#include <fstream>
#include <system_error>

namespace rfdiag {
namespace fs = std::filesystem;
namespace {
std::string readToken(const fs::path& path) {
    std::ifstream in(path);
    std::string token;
    in >> token;
    return token;
}
std::string linkName(const fs::path& path) {
    std::error_code ec;
    const auto target = fs::read_symlink(path, ec);
    return ec ? std::string{} : target.filename().string();
}
std::string stripHex(std::string value) {
    if (value.rfind("0x", 0) == 0) {
        value.erase(0, 2);
    }
    return value;
}
} // namespace
std::vector<Adapter> RFRegisterReader::enumerateLocal() {
    std::vector<Adapter> result;
    std::error_code ec;
    fs::directory_iterator it("/sys/class/net", ec), end;
    while (!ec && it != end) {
        const auto base = it->path();
        std::error_code probe;
        const bool wireless = fs::exists(base / "phy80211", probe) ||
                              fs::is_directory(base / "wireless", probe);
        if (wireless) {
            const auto device = base / "device";
            const auto vendor = stripHex(readToken(device / "vendor"));
            const auto model = stripHex(readToken(device / "device"));
            const auto driver = linkName(device / "driver");
            std::string hardware;
            if (vendor.size() == 4 && model.size() == 4 && linkName(device / "subsystem") == "pci") {
                hardware = "pci:" + vendor + ":" + model;
            } else {
                // USB radio IDs can be on a parent of the interface device.
                std::error_code canonicalError;
                auto physical = fs::canonical(device, canonicalError);
                for (int level = 0; !canonicalError && level < 4 && !physical.empty(); ++level) {
                    const auto usbVendor = readToken(physical / "idVendor");
                    const auto usbProduct = readToken(physical / "idProduct");
                    if (usbVendor.size() == 4 && usbProduct.size() == 4) {
                        hardware = "usb:" + usbVendor + ":" + usbProduct;
                        break;
                    }
                    physical = physical.parent_path();
                }
            }
            const auto version = readToken(device / "driver/module/version");
            result.emplace_back(base.filename().string(), hardware, driver, version,
                                "Linux sysfs (read-only metadata)", classifyHardwareId(hardware));
        }
        it.increment(ec);
    }
    return result;
}
} // namespace rfdiag
