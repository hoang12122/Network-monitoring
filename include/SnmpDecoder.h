#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace netops {
// Passive metadata: deliberately does not expose credentials, raw values or ciphertext.
class SnmpSummary {
    friend class SnmpDecoder;
    friend class SnmpParser;

private:
    bool valid_ = false;
    int version_ = -1;
    unsigned flags_ = 0, pdu_ = 0;
    std::size_t count_ = 0, authOffset_ = 0, authLength_ = 0;
    bool encrypted_ = false, trap_ = false;
    unsigned genericTrap_ = 0;
    std::uint32_t specificTrap_ = 0, ticks_ = 0;
    std::string enterprise_, agentAddress_;

public:
    bool valid() const {
        return valid_;
    }
    int version() const {
        return version_;
    }
    unsigned flags() const {
        return flags_;
    }
    unsigned pdu() const {
        return pdu_;
    }
    std::size_t varBindCount() const {
        return count_;
    }
    bool encrypted() const {
        return encrypted_;
    }
    bool isV1Trap() const {
        return trap_;
    }
    unsigned genericTrap() const {
        return genericTrap_;
    }
    std::uint32_t specificTrap() const {
        return specificTrap_;
    }
    std::uint32_t ticks() const {
        return ticks_;
    }
    const std::string& enterpriseOid() const {
        return enterprise_;
    }
    const std::string& agentAddress() const {
        return agentAddress_;
    }
    std::string describe() const;
};
enum class SnmpAuthAlgorithm { Sha1_96, Sha224_128, Sha256_192, Sha384_256, Sha512_384 };
enum class SnmpAuthResult {
    Unsupported,
    InvalidMessage,
    InvalidKey,
    Mismatch,
    MacVerified,
    CryptoError
};
class SnmpDecoder {
public:
    static SnmpSummary inspect(const std::uint8_t* message, std::size_t size);
    // Verify a message from an explicitly authorized SNMP session using its already
    // localized key. No key acquisition, password derivation, or decryption.
    // MacVerified is integrity only, not timeliness, replay or peer authorization.
    static SnmpAuthResult verify(SnmpAuthAlgorithm algorithm, const std::uint8_t* message,
                                 std::size_t size, const std::uint8_t* localizedKey,
                                 std::size_t keySize);
    static SnmpAuthResult verifySha1(const std::uint8_t* message, std::size_t size,
                                     const std::uint8_t* localizedKey, std::size_t keySize);
};
} // namespace netops
