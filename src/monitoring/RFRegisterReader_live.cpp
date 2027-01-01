#include "RFRegisterReader.h"

#include <array>
#include <charconv>
#include <istream>
#include <sstream>
#include <string_view>
#include <utility>

#if defined(__linux__)
#include <cerrno>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <sys/vfs.h>
#include <unistd.h>
#endif

namespace rfdiag {
namespace {

constexpr const char* kSource = "Linux ath9k driver diagnostic";
constexpr std::size_t kMaxDumpBytes = 256 * 1024;

// AR9002 PHY diagnostic registers. These are not analog RF register addresses.
// Only fixed, non-key diagnostic values are returned; raw dumps are never exported.
constexpr std::array<std::pair<std::uint32_t, const char*>, 3> kAllowed{{
    {0x9848, "PHY_RXGAIN"},
    {0x985C, "PHY_AGC_CTL1"},
    {0x9864, "PHY_CCA"},
}};

bool hex32(std::string_view token, std::uint32_t& value) {
    if (token.size() < 3 || token.size() > 10 || token.substr(0, 2) != "0x") {
        return false;
    }
    token.remove_prefix(2);
    const auto parsed = std::from_chars(token.data(), token.data() + token.size(), value, 16);
    return parsed.ec == std::errc{} && parsed.ptr == token.data() + token.size();
}

bool knownAdapter(const Adapter& adapter) {
    return adapter.vendor() == Vendor::Atheros && adapter.driver() == "ath9k" &&
           adapter.hardwareId() == "pci:168c:002a";
}

#if defined(__linux__)
namespace fs = std::filesystem;

class FileHandle {
private:
    int fd_;

public:
    explicit FileHandle(int fd) : fd_(fd) {}
    ~FileHandle() {
        if (fd_ >= 0) {
            close(fd_);
        }
    }
    FileHandle(const FileHandle&) = delete;
    FileHandle& operator=(const FileHandle&) = delete;
    int get() const {
        return fd_;
    }
};

bool safeName(const std::string& name) {
    return !name.empty() && name.size() <= 64 && name != "." && name != ".." &&
           name.find_first_not_of(
               "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.:") ==
               std::string::npos;
}

std::string readToken(const fs::path& path) {
    std::ifstream input(path);
    std::string value;
    input >> value;
    return value;
}

Result readAth9k(const Adapter& adapter) {
    if (!safeName(adapter.interfaceName())) {
        return Result(Status::Unavailable, kSource, "Invalid interface identity");
    }
    const fs::path net = fs::path("/sys/class/net") / adapter.interfaceName();
    std::error_code ec;
    const auto driver = fs::read_symlink(net / "device/driver", ec);
    if (ec || driver.filename() != "ath9k" || readToken(net / "device/vendor") != "0x168c" ||
        readToken(net / "device/device") != "0x002a") {
        return Result(Status::Unsupported, kSource, "Current local adapter does not match profile");
    }
    const auto phy = fs::canonical(net / "phy80211", ec).filename().string();
    if (ec || phy.size() < 4 || phy.rfind("phy", 0) != 0 ||
        phy.find_first_not_of("0123456789", 3) != std::string::npos) {
        return Result(Status::Unavailable, kSource, "No matching local wireless PHY");
    }
    const fs::path path = fs::path("/sys/kernel/debug/ieee80211") / phy / "ath9k/regdump";
    const FileHandle file(open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    if (file.get() < 0) {
        const int error = errno;
        return Result(error == EACCES || error == EPERM ? Status::PermissionDenied
                                                        : Status::Unavailable,
                      kSource, "Driver diagnostic not accessible with current permissions");
    }
    struct statfs info {};
    constexpr long kDebugFsMagic = 0x64626720;
    if (fstatfs(file.get(), &info) != 0 || info.f_type != kDebugFsMagic) {
        return Result(Status::Unavailable, kSource, "Not a kernel debugfs endpoint");
    }
    // Consume the bounded driver report without persisting it or exposing unrelated rows.
    std::string data;
    std::array<char, 4096> chunk{};
    for (;;) {
        const auto count = ::read(file.get(), chunk.data(), chunk.size());
        if (count < 0) {
            return Result(Status::Unavailable, kSource, "Driver read failed");
        }
        if (count == 0) {
            break;
        }
        const auto size = static_cast<std::size_t>(count);
        if (size > kMaxDumpBytes - data.size()) {
            return Result(Status::Unavailable, kSource, "Driver report exceeds limit");
        }
        data.append(chunk.data(), size);
    }
    auto samples = RFRegisterReader::parseAth9kDiagnostic(data);
    if (samples.empty()) {
        return Result(Status::Unavailable, kSource, "No complete recognized PHY diagnostic set");
    }
    return Result(Status::LiveRead, kSource,
                  "Driver-mediated PHY register report; not analog RF registers",
                  std::move(samples));
}
#endif
class Ath9kDiagnosticBackend final : public RegisterBackend {
public:
    std::string name() const override {
        return kSource;
    }
    bool supports(const Adapter& adapter) const override {
        return knownAdapter(adapter);
    }
    Result read(const Adapter& adapter) const override {
#if defined(__linux__)
        return readAth9k(adapter);
#else
        (void)adapter;
        return Result(Status::Unsupported, kSource, "Live driver backend is Linux only");
#endif
    }
};
} // namespace

std::vector<RegisterSample> RFRegisterReader::parseAth9kDiagnostic(const std::string& document) {
    if (document.empty() || document.size() > kMaxDumpBytes) {
        return {};
    }
    std::array<bool, kAllowed.size()> seen{};
    std::array<std::uint32_t, kAllowed.size()> values{};
    std::istringstream input(document);
    std::string line;
    while (std::getline(input, line)) {
        if (line.size() > 64) {
            return {};
        }
        std::istringstream row(line);
        std::string a, v, extra;
        std::uint32_t address = 0, value = 0;
        if (!(row >> a >> v) || (row >> extra) || !hex32(a, address) || !hex32(v, value)) {
            return {};
        }
        for (std::size_t i = 0; i < kAllowed.size(); ++i) {
            if (address == kAllowed[i].first) {
                if (seen[i]) {
                    return {};
                }
                seen[i] = true;
                values[i] = value;
            }
        }
    }
    std::vector<RegisterSample> samples;
    for (std::size_t i = 0; i < kAllowed.size(); ++i) {
        if (!seen[i]) {
            return {};
        }
        samples.emplace_back(kAllowed[i].second, kAllowed[i].first, values[i]);
    }
    return samples;
}

Result RFRegisterReader::readLive(const Adapter& adapter) {
    RFRegisterReader reader;
    reader.addBackend(std::make_shared<Ath9kDiagnosticBackend>());
    return reader.read(adapter);
}
} // namespace rfdiag
