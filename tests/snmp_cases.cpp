#include "PacketLayers.h"
#include "SnmpDecoder.h"

#include <algorithm>
#include <array>
#include <iostream>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>
#if defined(NETMON_HAVE_OPENSSL)
#include <openssl/hmac.h>
#endif

namespace {
using Bytes = std::vector<std::uint8_t>;
using netops::SnmpAuthResult;
using netops::SnmpDecoder;
void require(bool yes, const char* msg) {
    if (!yes)
        throw std::runtime_error(msg);
}
Bytes concat(std::initializer_list<Bytes> parts) {
    Bytes out;
    for (const auto& p : parts)
        out.insert(out.end(), p.begin(), p.end());
    return out;
}
Bytes tlv(std::uint8_t tag, const Bytes& body) {
    Bytes out{tag};
    if (body.size() < 128)
        out.push_back(static_cast<std::uint8_t>(body.size()));
    else if (body.size() < 256) {
        out.push_back(0x81);
        out.push_back(static_cast<std::uint8_t>(body.size()));
    } else {
        out.push_back(0x82);
        out.push_back(static_cast<std::uint8_t>(body.size() >> 8));
        out.push_back(static_cast<std::uint8_t>(body.size()));
    }
    out.insert(out.end(), body.begin(), body.end());
    return out;
}
Bytes integer(unsigned b) {
    return tlv(2, Bytes{static_cast<std::uint8_t>(b)});
}
Bytes varbinds(const Bytes& value = tlv(5, {})) {
    return tlv(0x30, tlv(0x30, concat({tlv(6, {43, 6, 1, 2, 1, 1, 1, 0}), value})));
}
Bytes pdu(unsigned type = 0xa0, const Bytes& value = tlv(5, {})) {
    return tlv(static_cast<std::uint8_t>(type),
               concat({integer(1), integer(0), integer(0), varbinds(value)}));
}
Bytes v12(unsigned v, const Bytes& p) {
    return tlv(0x30,
               concat({integer(v), tlv(4, {'l', 'a', 'b', '-', 's', 'e', 'c', 'r', 'e', 't'}), p}));
}
Bytes v3(unsigned flags, const Bytes& auth = {}, const Bytes& scoped = {}) {
    auto global = tlv(0x30, concat({integer(7), tlv(2, {0x10, 0x00}),
                                    tlv(4, {static_cast<std::uint8_t>(flags)}), integer(3)}));
    auto sec = tlv(4, tlv(0x30, concat({tlv(4, {0x80, 1, 2, 3, 4}), integer(1), integer(2),
                                        tlv(4, {'l', 'a', 'b'}), tlv(4, auth),
                                        tlv(4, (flags & 2) ? Bytes(8, 42) : Bytes{})})));
    auto actual = scoped.empty()
                      ? tlv(0x30, concat({tlv(4, {0x80, 1, 2, 3, 4}), tlv(4, {}), pdu(0xa2)}))
                      : scoped;
    return tlv(0x30, concat({integer(3), global, sec, actual}));
}
netops::SnmpSummary inspect(const Bytes& b) {
    return SnmpDecoder::inspect(b.data(), b.size());
}
void versions() {
    auto a = inspect(v12(0, pdu()));
    require(a.valid() && a.version() == 0 && a.varBindCount() == 1, "v1");
    a = inspect(v12(1, pdu(0xa5, tlv(4, Bytes(150, 65)))));
    require(a.valid() && a.pdu() == 0xa5, "v2c BER long length");
    require(a.describe().find("lab-secret") == std::string::npos, "community redacted");
    a = inspect(v3(0));
    require(a.valid() && a.version() == 3 && !a.encrypted(), "v3 plaintext");
    a = inspect(v3(3, Bytes(12, 1), tlv(4, Bytes(64, 55))));
    require(a.valid() && a.encrypted() && a.pdu() == 0 && a.varBindCount() == 0,
            "encrypted metadata");
    require(!inspect(v3(2, {}, tlv(4, {1}))).valid(), "invalid priv flag");
    require(!inspect(v3(1, Bytes(11, 1))).valid(), "invalid auth length");
    require(!inspect(v3(3, Bytes(12, 1))).valid(), "encrypted tag mismatch");
}
void trap() {
    const auto p =
        tlv(0xa4, concat({tlv(6, {0x88, 0x37, 3}), tlv(0x40, {192, 0, 2, 1}), integer(2),
                          integer(0), tlv(0x43, {0, 0xff, 0xff, 0xff, 0xff}), varbinds()}));
    auto a = inspect(v12(0, p));
    require(a.valid() && a.isV1Trap() && a.genericTrap() == 2 && a.enterpriseOid() == "2.999.3" &&
                a.agentAddress() == "192.0.2.1" && a.ticks() == 0xffffffffU,
            "trap structure unsigned ticks and first OID arc");
    require(!inspect(v12(1, p)).valid(), "v2c v1 trap rejected");
    const auto wrong = tlv(0xa4, concat({tlv(6, {43}), tlv(4, {192, 0, 2, 1}), integer(2),
                                         integer(0), tlv(0x43, {1}), varbinds()}));
    require(!inspect(v12(0, wrong)).valid(), "trap wrong agent tag");
}
void auth() {
    const Bytes key(20, 0x6b);
    auto b = v3(1, Bytes(12, 0));
    require(inspect(b).valid(), "HMAC fixture valid");
    require(SnmpDecoder::verifySha1(b.data(), b.size(), key.data(), 0) ==
                SnmpAuthResult::InvalidKey,
            "empty key");
#if defined(NETMON_HAVE_OPENSSL)
    // Test-only signing of a synthetic message, independent of parser offset.
    const Bytes marker{4, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    auto offset = std::search(b.begin(), b.end(), marker.begin(), marker.end());
    require(offset != b.end(), "fixture auth field");
    offset += 2;
    std::array<unsigned char, EVP_MAX_MD_SIZE> mac{};
    unsigned n = 0;
    require(HMAC(EVP_sha1(), key.data(), 20, b.data(), b.size(), mac.data(), &n) != nullptr &&
                n == 20,
            "fixture HMAC");
    std::copy_n(mac.begin(), 12, offset);
    require(SnmpDecoder::verifySha1(b.data(), b.size(), key.data(), key.size()) ==
                SnmpAuthResult::MacVerified,
            "MAC valid");
    auto wrong = key;
    wrong[0] ^= 1;
    require(SnmpDecoder::verifySha1(b.data(), b.size(), wrong.data(), wrong.size()) ==
                SnmpAuthResult::Mismatch,
            "wrong key");
    *offset ^= 1;
    require(SnmpDecoder::verifySha1(b.data(), b.size(), key.data(), key.size()) ==
                SnmpAuthResult::Mismatch,
            "tampered MAC");
#else
    require(SnmpDecoder::verifySha1(b.data(), b.size(), key.data(), key.size()) ==
                SnmpAuthResult::Unsupported,
            "disabled crypto");
#endif
}
void sha2() {
    using netops::SnmpAuthAlgorithm;
    const std::array<SnmpAuthAlgorithm, 4> algorithms{
        {SnmpAuthAlgorithm::Sha224_128, SnmpAuthAlgorithm::Sha256_192,
         SnmpAuthAlgorithm::Sha384_256, SnmpAuthAlgorithm::Sha512_384}};
    const std::array<std::size_t, 4> keys{{28, 32, 48, 64}}, tags{{16, 24, 32, 48}};
    for (std::size_t i = 0; i < algorithms.size(); ++i) {
        const Bytes key(keys[i], 0x5b);
        auto b = v3(1, Bytes(tags[i], 0));
        require(inspect(b).valid(), "SHA2 message syntax");
        require(SnmpDecoder::verify(algorithms[i], b.data(), b.size(), key.data(), 0) ==
                    SnmpAuthResult::InvalidKey,
                "key length");
        require(SnmpDecoder::verifySha1(b.data(), b.size(), key.data(), key.size()) ==
                    SnmpAuthResult::InvalidMessage,
                "algorithm mismatch");
#if defined(NETMON_HAVE_OPENSSL)
        const std::array<const EVP_MD*, 4> md{
            {EVP_sha224(), EVP_sha256(), EVP_sha384(), EVP_sha512()}};
        Bytes marker{4, static_cast<std::uint8_t>(tags[i])};
        marker.resize(tags[i] + 2, 0);
        auto offset = std::search(b.begin(), b.end(), marker.begin(), marker.end());
        require(offset != b.end(), "test auth field");
        offset += 2;
        std::array<unsigned char, EVP_MAX_MD_SIZE> mac{};
        unsigned n = 0;
        require(HMAC(md[i], key.data(), static_cast<int>(key.size()), b.data(), b.size(),
                     mac.data(), &n) != nullptr &&
                    n == key.size(),
                "test HMAC");
        std::copy_n(mac.begin(), tags[i], offset);
        require(SnmpDecoder::verify(algorithms[i], b.data(), b.size(), key.data(), key.size()) ==
                    SnmpAuthResult::MacVerified,
                "SHA2 MAC");
        *offset ^= 1;
        require(SnmpDecoder::verify(algorithms[i], b.data(), b.size(), key.data(), key.size()) ==
                    SnmpAuthResult::Mismatch,
                "SHA2 mismatch");
#else
        require(SnmpDecoder::verify(algorithms[i], b.data(), b.size(), key.data(), key.size()) ==
                    SnmpAuthResult::Unsupported,
                "crypto disabled");
#endif
    }
}
void malformed() {
    auto b = v12(1, pdu());
    for (std::size_t n = 0; n < b.size(); ++n)
        require(!SnmpDecoder::inspect(b.data(), n).valid(), "prefix truncation");
    b.push_back(0);
    require(!inspect(b).valid(), "trailing data");
    require(!inspect({0x30, 0x80, 2, 1, 0, 0, 0}).valid(), "indefinite BER");
    require(!inspect({0x30, 0x84, 0xff, 0xff, 0xff, 0xff}).valid(), "large length");
    require(!inspect(v12(1, pdu(0xa2, tlv(2, {0, 0, 0, 0, 0})))).valid(), "integer overflow");
    require(!inspect(v12(1, pdu(0xa2, tlv(6, {0x81})))).valid(), "OID unterminated");
    std::mt19937 gen(7);
    Bytes random(256);
    for (unsigned i = 0; i < 100000; ++i) {
        for (auto& c : random)
            c = static_cast<std::uint8_t>(gen());
        (void)SnmpDecoder::inspect(random.data(), i % random.size());
    }
}
void frame() {
    const auto data = v12(1, pdu());
    Bytes b(42, 0);
    b[12] = 8;
    b[14] = 0x45;
    b[22] = 64;
    b[23] = 17;
    b[26] = 192;
    b[29] = 1;
    b[30] = 192;
    b[33] = 2;
    const auto iplen = 28 + data.size(), udplen = 8 + data.size();
    b[16] = static_cast<std::uint8_t>(iplen >> 8);
    b[17] = static_cast<std::uint8_t>(iplen);
    b[34] = 0x12;
    b[35] = 0x34;
    b[37] = 161;
    b[38] = static_cast<std::uint8_t>(udplen >> 8);
    b[39] = static_cast<std::uint8_t>(udplen);
    b.insert(b.end(), data.begin(), data.end());
    const auto a = netops::PacketLayers::inspect(b.data(), b.size(), b.size());
    require(a.app() == netops::AppProtocol::SnmpEnvelope, "L7 dispatch");
    bool found = false;
    for (const auto& line : a.describe()) {
        found |= line.find("SNMPv2c") != std::string::npos;
        require(line.find("lab-secret") == std::string::npos, "no credential output");
    }
    require(found, "SNMP metadata");
}
} // namespace
int main(int argc, char** argv) {
    try {
        if (argc != 2)
            return 2;
        const std::string test = argv[1];
        if (test == "versions")
            versions();
        else if (test == "trap")
            trap();
        else if (test == "auth")
            auth();
        else if (test == "sha2")
            sha2();
        else if (test == "malformed")
            malformed();
        else if (test == "frame")
            frame();
        else
            return 2;
        std::cout << test << " passed\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
