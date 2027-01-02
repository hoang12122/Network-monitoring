#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace eyehorus {
// SHA-256 (FIPS 180-4). Written out here because evidence must be hashed the same way in every
// build, also in one without OpenSSL.
class Sha256 {
public:
    void update(const char* bytes, std::size_t size);
    std::string finish(); // 64 lower-case hex digits; the object is used up
    static std::string hex(const std::string& text);

private:
    void block(const unsigned char* bytes);
    std::array<std::uint32_t, 8> state_{0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
                                        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
    std::array<unsigned char, 64> waiting_{};
    std::size_t held_ = 0;
    std::uint64_t total_ = 0;
};
} // namespace eyehorus
