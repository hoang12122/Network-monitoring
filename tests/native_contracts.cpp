#include "ArpPacketParser.h"
#include "MacResolver.h"
#include "RFRegisterReader.h"
#include "WifiTelemetry.h"

#include <array>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>

namespace {
using namespace rfdiag;

void require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

const std::string kDocument = "format=RF-SNAPSHOT-1\n"
                              "hardware_id=pci:8086:1234\n"
                              "driver=test-driver\n"
                              "driver_version=1\n"
                              "source=synthetic-test-only\n"
                              "EXAMPLE_TEST 0x1 0x2\n";

Adapter testAdapter(const std::string& version = "1") {
    return Adapter("test-only", "pci:8086:1234", "test-driver", version, "test", Vendor::Intel);
}

void macTest() {
    require(MacResolver::validMac("02:11:22:33:44:55"), "valid MAC");
    require(!MacResolver::validMac("00:00:00:00:00:00"), "zero MAC");
    require(!MacResolver::validMac("ff:ff:ff:ff:ff:ff"), "broadcast MAC");
    require(!MacResolver::validMac("00:11:22:33:44"), "short MAC");
    require(!MacResolver::resolve("127.0.0.1").found(), "loopback MAC");
    require(!MacResolver::resolve("999.0.0.1").found(), "invalid IP");
    require(!MacResolver::resolve("224.0.0.1").found(), "multicast IP");
}

void arpTest() {
    std::array<unsigned char, 42> frame{};
    frame[12] = 8;
    frame[13] = 6;
    frame[15] = 1;
    frame[16] = 8;
    frame[18] = 6;
    frame[19] = 4;
    frame[21] = 2;
    frame[22] = 2;
    frame[23] = 0x11;
    frame[24] = 0x22;
    frame[25] = 0x33;
    frame[26] = 0x44;
    frame[27] = 0x55;
    frame[28] = 192;
    frame[29] = 168;
    frame[30] = 1;
    frame[31] = 20;
    auto result = ArpPacketParser::parseEthernet(frame.data(), frame.size());
    require(result.has_value() && result->senderIp() == "192.168.1.20" &&
                result->senderMac() == "02:11:22:33:44:55" && result->operation() == 2,
            "ARP payload");
    std::array<unsigned char, 46> tagged{};
    for (std::size_t i = 0; i < 12; ++i) {
        tagged[i] = frame[i];
    }
    tagged[12] = 0x81;
    tagged[16] = 8;
    tagged[17] = 6;
    for (std::size_t i = 14; i < frame.size(); ++i) {
        tagged[i + 4] = frame[i];
    }
    result = ArpPacketParser::parseEthernet(tagged.data(), tagged.size());
    require(result.has_value() && result->senderMac() == "02:11:22:33:44:55", "VLAN");
    require(!ArpPacketParser::parseEthernet(tagged.data(), 20).has_value(), "truncation");
    require(!ArpPacketParser::parseEthernet(nullptr, 42).has_value(), "null");
}

void wifiTest() {
    WifiSample sample;
    require(sample.rssiDbm() == -1 && !sample.connected(), "default missing");
    sample.setInterfaceMac("02:11:22:33:44:55");
    sample.setBssid("12:34:56:78:9a:bc");
    sample.setRssiDbm(-58);
    sample.setTxRateMbps(144.4);
    const auto text = WifiTelemetry::formatSample(sample);
    require(text.find("NIC_MAC=02:11:22:33:44:55") != std::string::npos &&
                text.find("AP_BSSID=12:34:56:78:9a:bc") != std::string::npos &&
                text.find("RSSI=-58dBm") != std::string::npos &&
                text.find("TX=144.4Mbps") != std::string::npos,
            "Wi-Fi format");
}

void vendorTest() {
    require(RFRegisterReader::classifyHardwareId("pci:8086:1234") == Vendor::Intel, "Intel");
    require(RFRegisterReader::classifyHardwareId("PCI\\VEN_10EC&DEV_1234") == Vendor::Realtek,
            "Realtek");
    require(RFRegisterReader::classifyHardwareId("pci:17cb:1234") == Vendor::Qualcomm, "Qualcomm");
    require(RFRegisterReader::classifyHardwareId("pci:168c:1234") == Vendor::Atheros, "Atheros");
    require(RFRegisterReader::classifyHardwareId("pci:14c3:1234") == Vendor::MediaTek, "MediaTek");
    require(RFRegisterReader::classifyHardwareId("pci:14e4:1234") == Vendor::Broadcom, "Broadcom");
    require(RFRegisterReader::classifyHardwareId("pci:106b:1234") == Vendor::Apple, "Apple");
    require(RFRegisterReader::classifyHardwareId("usb:8086:1234") == Vendor::Unknown,
            "USB vendor not inferred from PCI IDs");
}

void snapshotTest() {
    RFRegisterReader reader;
    require(reader.read(testAdapter()).status() == Status::Unsupported, "no fake live read");
    reader.addBackend(std::make_shared<VendorSnapshotBackend>(kDocument));
    const auto result = reader.read(testAdapter());
    require(result.status() == Status::ImportedSnapshot && result.samples().size() == 1 &&
                result.samples().front().value() == 2,
            "snapshot result");
    require(reader.read(testAdapter("2")).status() == Status::Unsupported, "driver version match");
}

void rejectTest() {
    for (const auto& invalid : {kDocument + "EXAMPLE_TEST 0x2 0x3\n",
                                kDocument + "OVERFLOW 0x100000000 0x1\n",
                                kDocument + "BAD 0x1 0xZZ\n", std::string(65537, 'x')}) {
        bool rejected = false;
        try {
            VendorSnapshotBackend backend(invalid);
        } catch (const std::invalid_argument&) {
            rejected = true;
        }
        require(rejected, "reject invalid snapshot");
    }
    bool rejected = false;
    try {
        Result result(Status::LiveRead, "test", "empty");
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    require(rejected, "reject empty live read");
}

void inventoryTest() {
    RFRegisterReader reader;
    const auto rf = reader.describeLocal();
    const auto wifi = WifiTelemetry::collect();
    std::cout << "Local RF descriptions: " << rf.size() << ", Wi-Fi samples: " << wifi.size()
              << '\n';
}

void liveContractTest() {
    const std::string report = "0x009848 0x00000011\n"
                               "0x00985c 0x00000022\n"
                               "0x009864 0x00000033\n"
                               "0x001000 0x12345678\n";
    const auto rows = RFRegisterReader::parseAth9kDiagnostic(report);
    require(rows.size() == 3 && rows.back().value() == 0x33, "filter synthetic report");
    require(RFRegisterReader::parseAth9kDiagnostic(report + "0x009848 0x1\n").empty(),
            "reject duplicate");
    require(RFRegisterReader::parseAth9kDiagnostic("0x009848 0x1\n").empty(), "reject missing");
    require(RFRegisterReader::parseAth9kDiagnostic(report + "malformed\n").empty(),
            "reject malformed");
    require(RFRegisterReader::parseAth9kDiagnostic(std::string(262145, 'x')).empty(),
            "reject oversized");
    require(RFRegisterReader::readLive(testAdapter()).status() == Status::Unsupported,
            "unsupported profile is not read");
}
} // namespace

int main(int argc, char* argv[]) {
    try {
        const std::string test = argc == 2 ? argv[1] : "";
        if (test == "mac") {
            macTest();
        } else if (test == "arp") {
            arpTest();
        } else if (test == "wifi") {
            wifiTest();
        } else if (test == "vendor") {
            vendorTest();
        } else if (test == "snapshot") {
            snapshotTest();
        } else if (test == "reject") {
            rejectTest();
        } else if (test == "inventory") {
            inventoryTest();
        } else if (test == "live_contracts") {
            liveContractTest();
        } else {
            return 2;
        }
        std::cout << "PASS: " << test << '\n';
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << ex.what() << '\n';
        return 1;
    }
}
