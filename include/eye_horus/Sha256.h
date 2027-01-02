#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace eyehorus {
// SHA-256 (FIPS 180-4), so that records can be sealed in builds without OpenSSL.
class Sha256 {
public:
    void update(const void* data, std::size_t size);
    void update(const std::string& text) {
        update(text.data(), text.size());
    }
    // Lower-case hexadecimal. The object is used up after this.
    std::string finish();
    static std::string hex(const std::string& text);

private:
    void block(const unsigned char* bytes);

    std::array<std::uint32_t, 8> state_{0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
                                        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
    std::array<unsigned char, 64> waiting_{};
    std::uint64_t size_ = 0;
};
} // namespace eyehorus
