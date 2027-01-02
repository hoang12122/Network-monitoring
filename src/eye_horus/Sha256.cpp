#include "eye_horus/Sha256.h"

#include <algorithm>

namespace eyehorus {
namespace {
constexpr std::array<std::uint32_t, 64> kRound{
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U,
    0xab1c5ed5U, 0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU,
    0x9bdc06a7U, 0xc19bf174U, 0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU,
    0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU, 0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU,
    0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U, 0xa2bfe8a1U, 0xa81a664bU,
    0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U, 0x19a4c116U,
    0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U,
    0xc67178f2U};
std::uint32_t turn(std::uint32_t value, unsigned bits) {
    return (value >> bits) | (value << (32U - bits));
}
} // namespace

void Sha256::block(const unsigned char* bytes) {
    std::array<std::uint32_t, 64> w{};
    for (std::size_t i = 0; i < 16; ++i)
        w[i] = (static_cast<std::uint32_t>(bytes[i * 4]) << 24U) |
               (static_cast<std::uint32_t>(bytes[i * 4 + 1]) << 16U) |
               (static_cast<std::uint32_t>(bytes[i * 4 + 2]) << 8U) |
               static_cast<std::uint32_t>(bytes[i * 4 + 3]);
    for (std::size_t i = 16; i < 64; ++i) {
        const auto a = turn(w[i - 15], 7) ^ turn(w[i - 15], 18) ^ (w[i - 15] >> 3U);
        const auto b = turn(w[i - 2], 17) ^ turn(w[i - 2], 19) ^ (w[i - 2] >> 10U);
        w[i] = w[i - 16] + a + w[i - 7] + b;
    }
    auto s = state_;
    for (std::size_t i = 0; i < 64; ++i) {
        const auto one = s[7] + (turn(s[4], 6) ^ turn(s[4], 11) ^ turn(s[4], 25)) +
                         ((s[4] & s[5]) ^ (~s[4] & s[6])) + kRound[i] + w[i];
        const auto two = (turn(s[0], 2) ^ turn(s[0], 13) ^ turn(s[0], 22)) +
                         ((s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]));
        s = {one + two, s[0], s[1], s[2], s[3] + one, s[4], s[5], s[6]};
    }
    for (std::size_t i = 0; i < 8; ++i)
        state_[i] += s[i];
}
void Sha256::update(const char* bytes, std::size_t size) {
    total_ += size;
    while (size > 0) {
        const auto part = std::min(size, waiting_.size() - held_);
        std::transform(bytes, bytes + part, waiting_.begin() + static_cast<std::ptrdiff_t>(held_),
                       [](char c) { return static_cast<unsigned char>(c); });
        held_ += part;
        bytes += part;
        size -= part;
        if (held_ == waiting_.size()) {
            block(waiting_.data());
            held_ = 0;
        }
    }
}
std::string Sha256::finish() {
    const std::uint64_t bits = total_ * 8U;
    std::string tail(1, static_cast<char>(0x80));
    tail.append((held_ < 56 ? 55 : 119) - held_, '\0');
    for (unsigned shift = 64; shift > 0; shift -= 8)
        tail += static_cast<char>((bits >> (shift - 8U)) & 255U);
    update(tail.data(), tail.size());
    std::string out;
    for (const auto word : state_)
        for (unsigned shift = 32; shift > 0; shift -= 4)
            out += "0123456789abcdef"[(word >> (shift - 4U)) & 15U];
    return out;
}
std::string Sha256::hex(const std::string& text) {
    Sha256 hash;
    hash.update(text.data(), text.size());
    return hash.finish();
}
} // namespace eyehorus
