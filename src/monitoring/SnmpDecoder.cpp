#include "SnmpDecoder.h"

#include <algorithm>
#include <array>
#include <limits>
#include <utility>
#if defined(NETMON_HAVE_OPENSSL)
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#endif

namespace netops {
namespace {
using Byte = std::uint8_t;
// Offsets refer to the original message, even within nested OCTET STRINGs.
class Tlv {
public:
    unsigned tag = 0;
    std::size_t begin = 0, end = 0;
    std::size_t size() const {
        return end - begin;
    }
};
class Cursor {
    const Byte* data_;
    std::size_t pos_, end_;

public:
    Cursor(const Byte* data, std::size_t start, std::size_t end)
        : data_(data), pos_(start), end_(end) {}
    bool done() const {
        return pos_ == end_;
    }
    bool next(Tlv& t) {
        if (end_ - pos_ < 2)
            return false;
        const unsigned tag = data_[pos_++];
        // SNMP uses low-tag-number, definite length BER.
        if ((tag & 31U) == 31U || tag == 0)
            return false;
        std::size_t len = data_[pos_++];
        if (len & 128U) {
            const auto width = len & 127U;
            if (!width || width > 4 || width > end_ - pos_)
                return false;
            len = 0;
            for (std::size_t i = 0; i < width; ++i) {
                if (len > (std::numeric_limits<std::size_t>::max() >> 8U))
                    return false;
                len = (len << 8U) | data_[pos_++];
            }
        }
        if (len > end_ - pos_)
            return false;
        t.tag = tag;
        t.begin = pos_;
        t.end = pos_ + len;
        pos_ = t.end;
        return true;
    }
    bool expect(unsigned tag, Tlv& t) {
        return next(t) && t.tag == tag;
    }
};
bool signed32(const Byte* p, const Tlv& t, std::int32_t& out) {
    if (t.tag != 2 || t.size() == 0 || t.size() > 4)
        return false;
    if (t.size() > 1 && ((p[t.begin] == 0 && !(p[t.begin + 1] & 128U)) ||
                         (p[t.begin] == 255 && (p[t.begin + 1] & 128U))))
        return false;
    std::uint64_t v = 0;
    for (auto i = t.begin; i < t.end; ++i)
        v = (v << 8U) | p[i];
    const auto value = (p[t.begin] & 128U)
                           ? static_cast<std::int64_t>(v) - (std::int64_t{1} << (t.size() * 8U))
                           : static_cast<std::int64_t>(v);
    out = static_cast<std::int32_t>(value);
    return true;
}
bool nonnegative(const Byte* p, const Tlv& t, std::uint32_t& out, unsigned tag = 2) {
    if (t.tag != tag || !t.size() || t.size() > 5 || (p[t.begin] & 128U))
        return false;
    if (t.size() > 1 && p[t.begin] == 0 && !(p[t.begin + 1] & 128U))
        return false;
    std::uint64_t v = 0;
    for (auto i = t.begin; i < t.end; ++i)
        v = (v << 8U) | p[i];
    if (v > (tag == 2 ? 2147483647ULL : 4294967295ULL))
        return false;
    out = static_cast<std::uint32_t>(v);
    return true;
}
bool oid(const Byte* p, const Tlv& t, std::string* text = nullptr) {
    if (t.tag != 6 || !t.size() || t.size() > 640)
        return false;
    std::uint64_t v = 0;
    unsigned arcs = 0;
    bool firstByte = true;
    for (auto i = t.begin; i < t.end; ++i) {
        const unsigned b = p[i];
        if (firstByte && b == 128)
            return false;
        if (v > ((4294967295ULL + 80ULL) >> 7U))
            return false;
        v = (v << 7U) | (b & 127U);
        firstByte = false;
        if (!(b & 128U)) {
            if (++arcs > 127 || v > (arcs == 1 ? 4294967375ULL : 4294967295ULL))
                return false;
            if (text) {
                if (arcs == 1) {
                    const unsigned a = v < 40 ? 0 : v < 80 ? 1 : 2;
                    *text = std::to_string(a) + "." + std::to_string(v - 40U * a);
                } else
                    *text += "." + std::to_string(v);
            }
            v = 0;
            firstByte = true;
        }
    }
    return firstByte && arcs > 0;
}
bool valueSyntax(const Byte* p, const Tlv& t, int version) {
    std::int32_t s = 0;
    std::uint32_t u = 0;
    switch (t.tag) {
        case 2:
            return signed32(p, t, s);
        case 4:
        case 0x44:
            return true; // octet/opaque: never copied
        case 5:
            return t.size() == 0;
        case 6:
            return oid(p, t);
        case 0x40:
            return t.size() == 4;
        case 0x41:
        case 0x42:
        case 0x43:
            return nonnegative(p, t, u, t.tag);
        case 0x46:
            return version != 0 && t.size() >= 1 && t.size() <= 9 && !(p[t.begin] & 128U) &&
                   (t.size() < 9 || p[t.begin] == 0) &&
                   (t.size() == 1 || p[t.begin] != 0 || (p[t.begin + 1] & 128U));
        case 0x80:
        case 0x81:
        case 0x82:
            return version != 0 && t.size() == 0;
        default:
            return false;
    }
}
} // namespace
class SnmpParser {
    const Byte* p_;
    std::size_t n_;
    SnmpSummary r_;
    bool varBinds(Cursor& c) {
        Tlv list;
        if (!c.expect(0x30, list) || !c.done())
            return false;
        Cursor items(p_, list.begin, list.end);
        while (!items.done()) {
            Tlv item, name, value;
            if (++r_.count_ > 256 || !items.expect(0x30, item))
                return false;
            Cursor fields(p_, item.begin, item.end);
            if (!fields.expect(6, name) || !oid(p_, name) || !fields.next(value) ||
                !valueSyntax(p_, value, r_.version_) || !fields.done())
                return false;
        }
        return true;
    }
    bool pdu(Cursor& c) {
        Tlv t, a, b, d, e, f;
        if (!c.next(t) || !c.done())
            return false;
        r_.pdu_ = t.tag;
        Cursor fields(p_, t.begin, t.end);
        if (t.tag == 0xa4) {
            if (r_.version_ != 0 || !fields.expect(6, a) || !oid(p_, a, &r_.enterprise_) ||
                !fields.expect(0x40, b) || b.size() != 4 || !fields.expect(2, d) ||
                !fields.expect(2, e) || !fields.expect(0x43, f))
                return false;
            std::uint32_t g = 0;
            if (!nonnegative(p_, d, g) || g > 6 || !nonnegative(p_, e, r_.specificTrap_) ||
                !nonnegative(p_, f, r_.ticks_, 0x43))
                return false;
            r_.genericTrap_ = g;
            r_.trap_ = true;
            for (std::size_t i = b.begin; i < b.end; ++i) {
                if (i != b.begin)
                    r_.agentAddress_ += '.';
                r_.agentAddress_ += std::to_string(p_[i]);
            }
        } else {
            if (t.tag < 0xa0 || t.tag > (r_.version_ == 0 ? 0xa3U : 0xa8U) ||
                (t.tag == 0xa8 && r_.version_ != 3))
                return false;
            std::int32_t request = 0;
            std::uint32_t first = 0, second = 0;
            if (!fields.expect(2, a) || !signed32(p_, a, request) || !fields.expect(2, b) ||
                !nonnegative(p_, b, first) || !fields.expect(2, d) || !nonnegative(p_, d, second))
                return false;
            if (t.tag != 0xa5 && first > (r_.version_ == 0 ? 5U : 18U))
                return false;
        }
        return varBinds(fields);
    }
    bool v3(Cursor& c) {
        Tlv global, security, scoped, a, b, flags, model, seq, engine, boots, time, user, auth,
            priv;
        std::uint32_t id = 0, max = 0, m = 0, tmp = 0;
        if (!c.expect(0x30, global) || !c.expect(4, security) || !c.next(scoped) || !c.done())
            return false;
        Cursor g(p_, global.begin, global.end);
        if (!g.expect(2, a) || !nonnegative(p_, a, id) || !g.expect(2, b) ||
            !nonnegative(p_, b, max) || max < 484 || !g.expect(4, flags) || flags.size() != 1 ||
            !g.expect(2, model) || !nonnegative(p_, model, m) || m != 3 || !g.done())
            return false;
        r_.flags_ = p_[flags.begin];
        if ((r_.flags_ & ~7U) || ((r_.flags_ & 2U) && !(r_.flags_ & 1U)))
            return false;
        Cursor sec(p_, security.begin, security.end);
        if (!sec.expect(0x30, seq) || !sec.done())
            return false;
        Cursor u(p_, seq.begin, seq.end);
        if (!u.expect(4, engine) || engine.size() > 32 ||
            (engine.size() != 0 && engine.size() < 5) || !u.expect(2, boots) ||
            !nonnegative(p_, boots, tmp) || !u.expect(2, time) || !nonnegative(p_, time, tmp) ||
            !u.expect(4, user) || user.size() > 32 || !u.expect(4, auth) || !u.expect(4, priv) ||
            !u.done())
            return false;
        if (r_.flags_ & 1U) {
            if (engine.size() < 5 || !user.size() ||
                (auth.size() != 12 && auth.size() != 16 && auth.size() != 24 && auth.size() != 32 &&
                 auth.size() != 48))
                return false;
        } else if (auth.size())
            return false;
        r_.authOffset_ = auth.begin;
        r_.authLength_ = auth.size();
        if (r_.flags_ & 2U) {
            if (priv.size() != 8 || scoped.tag != 4 || !scoped.size())
                return false;
            r_.encrypted_ = true;
            return true;
        }
        if (priv.size() || scoped.tag != 0x30)
            return false;
        Cursor s(p_, scoped.begin, scoped.end);
        if (!s.expect(4, a) || a.size() > 32 || !s.expect(4, b) || b.size() > 32)
            return false;
        return pdu(s);
    }

public:
    SnmpParser(const Byte* p, std::size_t n) : p_(p), n_(n) {}
    SnmpSummary run() {
        if (!p_ || n_ < 5 || n_ > 65535)
            return {};
        Cursor input(p_, 0, n_);
        Tlv root, ver, community;
        if (!input.expect(0x30, root) || !input.done())
            return {};
        Cursor c(p_, root.begin, root.end);
        std::int32_t v = -1;
        if (!c.expect(2, ver) || !signed32(p_, ver, v) || (v != 0 && v != 1 && v != 3))
            return {};
        r_.version_ = v;
        const bool ok =
            v == 3 ? v3(c) : (c.expect(4, community) && community.size() <= 255 && pdu(c));
        if (!ok)
            return {};
        r_.valid_ = true;
        return r_;
    }
};
SnmpSummary SnmpDecoder::inspect(const Byte* p, std::size_t n) {
    return SnmpParser(p, n).run();
}
std::string SnmpSummary::describe() const {
    if (!valid_)
        return "SNMP malformed/unsupported";
    std::string s = version_ == 0 ? "SNMPv1" : version_ == 1 ? "SNMPv2c" : "SNMPv3";
    if (version_ == 3) {
        s += encrypted_      ? " authPriv (encrypted, not decoded)"
             : (flags_ & 1U) ? " authNoPriv"
                             : " noAuthNoPriv";
        if (flags_ & 1U)
            s += " MAC not verified";
    } else
        s += " unauthenticated observation";
    if (!encrypted_)
        s += " PDU=" + std::to_string(pdu_) + " VarBinds=" + std::to_string(count_);
    if (trap_)
        s += " enterprise=" + enterprise_ + " agent=" + agentAddress_ +
             " generic=" + std::to_string(genericTrap_) +
             " specific=" + std::to_string(specificTrap_) + " ticks=" + std::to_string(ticks_);
    return s;
}
SnmpAuthResult SnmpDecoder::verify(SnmpAuthAlgorithm algorithm, const Byte* p, std::size_t n,
                                   const Byte* key, std::size_t keySize) {
    std::size_t expectedKey = 0, expectedMac = 0;
    switch (algorithm) {
        case SnmpAuthAlgorithm::Sha1_96:
            expectedKey = 20;
            expectedMac = 12;
            break;
        case SnmpAuthAlgorithm::Sha224_128:
            expectedKey = 28;
            expectedMac = 16;
            break;
        case SnmpAuthAlgorithm::Sha256_192:
            expectedKey = 32;
            expectedMac = 24;
            break;
        case SnmpAuthAlgorithm::Sha384_256:
            expectedKey = 48;
            expectedMac = 32;
            break;
        case SnmpAuthAlgorithm::Sha512_384:
            expectedKey = 64;
            expectedMac = 48;
            break;
        default:
            return SnmpAuthResult::Unsupported;
    }
    const auto s = inspect(p, n);
    if (!s.valid_ || s.version_ != 3 || !(s.flags_ & 1U) || s.authLength_ != expectedMac ||
        s.authOffset_ > n || expectedMac > n - s.authOffset_) {
        return SnmpAuthResult::InvalidMessage;
    }
    if (!key || keySize != expectedKey)
        return SnmpAuthResult::InvalidKey;
#if defined(NETMON_HAVE_OPENSSL)
    const EVP_MD* digest = nullptr;
    switch (algorithm) {
        case SnmpAuthAlgorithm::Sha1_96:
            digest = EVP_sha1();
            break;
        case SnmpAuthAlgorithm::Sha224_128:
            digest = EVP_sha224();
            break;
        case SnmpAuthAlgorithm::Sha256_192:
            digest = EVP_sha256();
            break;
        case SnmpAuthAlgorithm::Sha384_256:
            digest = EVP_sha384();
            break;
        case SnmpAuthAlgorithm::Sha512_384:
            digest = EVP_sha512();
            break;
        default:
            return SnmpAuthResult::Unsupported;
    }
    if (!digest)
        return SnmpAuthResult::CryptoError;
    std::vector<Byte> copy(p, p + n);
    std::fill_n(copy.begin() + static_cast<std::ptrdiff_t>(s.authOffset_), expectedMac, Byte{0});
    std::array<Byte, EVP_MAX_MD_SIZE> mac{};
    unsigned len = 0;
    const auto* result =
        HMAC(digest, key, static_cast<int>(keySize), copy.data(), copy.size(), mac.data(), &len);
    OPENSSL_cleanse(copy.data(), copy.size());
    if (!result || len != expectedKey) {
        OPENSSL_cleanse(mac.data(), mac.size());
        return SnmpAuthResult::CryptoError;
    }
    const bool equal = CRYPTO_memcmp(mac.data(), p + s.authOffset_, expectedMac) == 0;
    OPENSSL_cleanse(mac.data(), mac.size());
    return equal ? SnmpAuthResult::MacVerified : SnmpAuthResult::Mismatch;
#else
    return SnmpAuthResult::Unsupported;
#endif
}
SnmpAuthResult SnmpDecoder::verifySha1(const Byte* p, std::size_t n, const Byte* key,
                                       std::size_t keySize) {
    return verify(SnmpAuthAlgorithm::Sha1_96, p, n, key, keySize);
}
} // namespace netops
