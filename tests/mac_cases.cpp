#include "ArpPacketParser.h"
#include "MacResolver.h"

#include <gtest/gtest.h>

#include <array>

TEST(MacResolverCases, RejectInvalidAddressesAndLoopback) {
    EXPECT_FALSE(MacResolver::validMac("00:00:00:00:00:00"));
    EXPECT_FALSE(MacResolver::validMac("ff:ff:ff:ff:ff:ff"));
    EXPECT_FALSE(MacResolver::validMac("00:11:22:33:44"));
    EXPECT_TRUE(MacResolver::validMac("02:11:22:33:44:55"));
    EXPECT_FALSE(MacResolver::resolve("999.0.0.1").found());
    EXPECT_FALSE(MacResolver::resolve("127.0.0.1").found());
    EXPECT_FALSE(MacResolver::resolve("224.0.0.1").found());
}

TEST(ArpPacketParserCases, EthernetReplyAndVlanTag) {
    std::array<unsigned char, 42> frame{};
    frame[12] = 0x08;
    frame[13] = 0x06;
    frame[15] = 1;
    frame[16] = 0x08;
    frame[18] = 6;
    frame[19] = 4;
    frame[21] = 2;
    frame[22] = 0x02;
    frame[23] = 0x11;
    frame[24] = 0x22;
    frame[25] = 0x33;
    frame[26] = 0x44;
    frame[27] = 0x55;
    frame[28] = 192;
    frame[29] = 168;
    frame[30] = 1;
    frame[31] = 20;

    const auto result = ArpPacketParser::parseEthernet(frame.data(), frame.size());
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->senderIp(), "192.168.1.20");
    EXPECT_EQ(result->senderMac(), "02:11:22:33:44:55");
    EXPECT_EQ(result->operation(), 2U);

    std::array<unsigned char, 46> vlan{};
    for (std::size_t i = 0; i < 12; ++i) {
        vlan[i] = frame[i];
    }
    vlan[12] = 0x81;
    vlan[13] = 0;
    vlan[14] = 0;
    vlan[15] = 100;
    vlan[16] = frame[12];
    vlan[17] = frame[13];
    for (std::size_t i = 14; i < frame.size(); ++i) {
        vlan[i + 4] = frame[i];
    }
    const auto tagged = ArpPacketParser::parseEthernet(vlan.data(), vlan.size());
    ASSERT_TRUE(tagged.has_value());
    EXPECT_EQ(tagged->senderMac(), "02:11:22:33:44:55");
}

TEST(ArpPacketParserCases, RejectTruncatedAndNonArpFrames) {
    std::array<unsigned char, 42> frame{};
    frame[12] = 0x08;
    frame[13] = 0x00;
    EXPECT_FALSE(ArpPacketParser::parseEthernet(frame.data(), frame.size()).has_value());
    EXPECT_FALSE(ArpPacketParser::parseEthernet(nullptr, 42).has_value());
    EXPECT_FALSE(ArpPacketParser::parseEthernet(frame.data(), 13).has_value());
}
