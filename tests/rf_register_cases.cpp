#include "RFRegisterReader.h"

#include <gtest/gtest.h>

#include <memory>
#include <stdexcept>
#include <string>

namespace {
using namespace rfdiag;

const std::string kDocument = "format=RF-SNAPSHOT-1\n"
                              "hardware_id=pci:8086:1234\n"
                              "driver=test-driver\n"
                              "driver_version=1\n"
                              "source=synthetic-test-only\n"
                              "EXAMPLE_TEST 0x1 0x2\n";

Adapter testAdapter(const std::string& version = "1") {
    return Adapter("test-only", "pci:8086:1234", "test-driver", version, "test", Vendor::Intel);
}
} // namespace

TEST(RFRegisterCases, ClassifiesPciVendors) {
    using namespace rfdiag;
    EXPECT_EQ(RFRegisterReader::classifyHardwareId("pci:8086:1234"), Vendor::Intel);
    EXPECT_EQ(RFRegisterReader::classifyHardwareId("PCI\\VEN_10EC&DEV_1234"), Vendor::Realtek);
    EXPECT_EQ(RFRegisterReader::classifyHardwareId("pci:17cb:1234"), Vendor::Qualcomm);
    EXPECT_EQ(RFRegisterReader::classifyHardwareId("pci:168c:1234"), Vendor::Atheros);
    EXPECT_EQ(RFRegisterReader::classifyHardwareId("pci:14c3:1234"), Vendor::MediaTek);
    EXPECT_EQ(RFRegisterReader::classifyHardwareId("pci:14e4:1234"), Vendor::Broadcom);
    EXPECT_EQ(RFRegisterReader::classifyHardwareId("pci:106b:1234"), Vendor::Apple);
    EXPECT_EQ(RFRegisterReader::classifyHardwareId("usb:8086:1234"), Vendor::Unknown);
}

TEST(RFRegisterCases, DistinguishesImportedFromLiveRead) {
    using namespace rfdiag;
    RFRegisterReader reader;
    EXPECT_EQ(reader.read(testAdapter()).status(), Status::Unsupported);
    reader.addBackend(std::make_shared<VendorSnapshotBackend>(kDocument));
    const auto imported = reader.read(testAdapter());
    EXPECT_EQ(imported.status(), Status::ImportedSnapshot);
    ASSERT_EQ(imported.samples().size(), 1U);
    EXPECT_EQ(imported.samples().front().value(), 2U);
    EXPECT_EQ(reader.read(testAdapter("2")).status(), Status::Unsupported);
}

TEST(RFRegisterCases, RejectsInvalidData) {
    using namespace rfdiag;
    EXPECT_THROW(VendorSnapshotBackend(kDocument + "EXAMPLE_TEST 0x2 0x3\n"),
                 std::invalid_argument);
    EXPECT_THROW(VendorSnapshotBackend(kDocument + "OVERFLOW 0x100000000 0x1\n"),
                 std::invalid_argument);
    EXPECT_THROW(VendorSnapshotBackend(kDocument + "BAD 0x1 0xZZ\n"), std::invalid_argument);
    EXPECT_THROW(Result(Status::LiveRead, "test", "empty"), std::invalid_argument);
}

TEST(RFRegisterCases, FiltersAth9kDiagnosticRegisters) {
    using namespace rfdiag;
    const std::string report = "0x009848 0x00000011\n"
                               "0x00985c 0x00000022\n"
                               "0x009864 0x00000033\n"
                               "0x001000 0x12345678\n";
    const auto rows = RFRegisterReader::parseAth9kDiagnostic(report);
    ASSERT_EQ(rows.size(), 3U);
    EXPECT_EQ(rows.back().value(), 0x33U);
    EXPECT_TRUE(RFRegisterReader::parseAth9kDiagnostic(report + "0x009848 0x1\n").empty());
    EXPECT_TRUE(RFRegisterReader::parseAth9kDiagnostic("0x009848 0x1\n").empty());
    EXPECT_TRUE(RFRegisterReader::parseAth9kDiagnostic(report + "malformed\n").empty());
    EXPECT_TRUE(RFRegisterReader::parseAth9kDiagnostic(std::string(262145, 'x')).empty());
}

TEST(RFRegisterCases, UnsupportedLiveProfileDoesNotRead) {
    using namespace rfdiag;
    EXPECT_EQ(RFRegisterReader::readLive(testAdapter()).status(), Status::Unsupported);
}
