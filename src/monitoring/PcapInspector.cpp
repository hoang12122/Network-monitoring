#include "PcapInspector.h"
#include "PacketLayers.h"
#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <vector>
namespace netops {
namespace {
std::uint32_t number(const unsigned char* p, bool little) {
    std::uint32_t v = 0;
    for (unsigned i = 0; i < 4; ++i) {
        v = (v << 8U) | p[little ? 3 - i : i];
    }
    return v;
}
std::uint16_t shortNumber(const unsigned char* p, bool little) {
    return static_cast<std::uint16_t>((static_cast<unsigned>(p[little ? 1 : 0]) << 8U) |
                                      p[little ? 0 : 1]);
}
class Interface {
    int link_;
    std::uint32_t snap_;
    unsigned resolution_; // if_tsresol: 10^-n, or 2^-n with the top bit set

public:
    Interface(int link, std::uint32_t snap, unsigned resolution)
        : link_(link), snap_(snap), resolution_(resolution) {}
    std::uint64_t micros(std::uint64_t ticks) const {
        if ((resolution_ & 128U) != 0) {
            const unsigned shift = std::min(resolution_ & 127U, 63U);
            const std::uint64_t unit = std::uint64_t{1} << shift;
            return (ticks / unit) * 1000000U +
                   static_cast<std::uint64_t>(static_cast<double>(ticks % unit) * 1e6 /
                                              static_cast<double>(unit));
        }
        for (unsigned i = 6; i < std::min(resolution_, 20U); ++i)
            ticks /= 10U;
        for (unsigned i = resolution_; i < 6; ++i)
            ticks *= 10U;
        return ticks;
    }
    int link() const {
        return link_;
    }
    std::uint32_t snap() const {
        return snap_;
    }
};
bool knownLink(int link) {
    return link == 0 || link == 1 || link == 12 || link == 101 || link == 108 || link == 113 ||
           link == 276 || link == 105;
}
unsigned timeResolution(const std::vector<unsigned char>& block, bool little) {
    for (std::size_t at = 16; at + 8 <= block.size();) {
        const unsigned code = shortNumber(block.data() + at, little),
                       length = shortNumber(block.data() + at + 2, little);
        if (code == 0 || length > block.size() - at - 8)
            break;
        if (code == 9 && length == 1)
            return block[at + 4];
        at += 4U + ((length + 3U) & ~3U);
    }
    return 6;
}
// PCAPNG subset: section headers, interface descriptions, enhanced packets.
// Other block contents (including secrets) are never decoded or exported.
bool inspectNg(std::istream& in, std::uint64_t size, std::ostream& out,
               const PcapInspector::TimedVisitor& visitor) {
    std::vector<Interface> interfaces;
    std::uint64_t consumed = 0;
    unsigned blocks = 0, frames = 0, skipped = 0, sectionId = 0;
    bool section = false, little = false;
    auto fail = [&out]() {
        out << "Invalid or unsupported PCAPNG block\n";
        return false;
    };
    while (consumed < size) {
        std::array<unsigned char, 12> h{};
        if (++blocks > 150000 || size - consumed < h.size() ||
            !in.read(reinterpret_cast<char*>(h.data()), 12))
            return fail();
        const bool shb = number(h.data(), false) == 0x0a0d0d0aU;
        if (shb) {
            const auto magic = number(h.data() + 8, false);
            if (magic != 0x1a2b3c4dU && magic != 0x4d3c2b1aU)
                return fail();
            little = magic == 0x4d3c2b1aU;
        } else if (!section)
            return fail();
        const auto type = number(h.data(), little), length = number(h.data() + 4, little);
        if (length < 12 || length % 4 || length > size - consumed || length > 1048576U)
            return fail();
        std::vector<unsigned char> block(length);
        std::copy(h.begin(), h.end(), block.begin());
        if (length > 12 && !in.read(reinterpret_cast<char*>(block.data() + 12),
                                    static_cast<std::streamsize>(length - 12)))
            return fail();
        consumed += length;
        if (number(block.data() + length - 4, little) != length)
            return fail();
        if (shb) {
            if (length < 28 || shortNumber(block.data() + 12, little) != 1 ||
                shortNumber(block.data() + 14, little) != 0)
                return fail();
            section = true;
            ++sectionId;
            interfaces.clear();
            continue;
        }
        if (type == 1) {
            if (length < 20 || interfaces.size() >= 256)
                return fail();
            interfaces.emplace_back(shortNumber(block.data() + 8, little),
                                    number(block.data() + 12, little),
                                    timeResolution(block, little));
        } else if (type == 6) {
            if (length < 32 || ++frames > 100000)
                return fail();
            const auto id = number(block.data() + 8, little),
                       cap = number(block.data() + 20, little),
                       wire = number(block.data() + 24, little);
            if (id >= interfaces.size() || !cap || cap > 262144 || cap > wire ||
                ((cap + 3U) & ~3U) > length - 32)
                return fail();
            const auto& iface = interfaces[id];
            if (iface.snap() && cap > iface.snap())
                return fail();
            out << "Frame " << frames << " interface=" << id << " captured=" << cap
                << " wire=" << wire << '\n';
            if (knownLink(iface.link())) {
                if (visitor)
                    visitor(block.data() + 28, cap, wire, iface.link(),
                            "s" + std::to_string(sectionId) + "i" + std::to_string(id),
                            iface.micros((std::uint64_t{number(block.data() + 12, little)} << 32U) |
                                         number(block.data() + 16, little)));
                const auto packet =
                    PacketLayers::inspect(block.data() + 28, cap, wire, iface.link());
                for (const auto& line : packet.describe())
                    out << "  " << line << '\n';
            } else
                out << "  Unsupported link type " << iface.link() << '\n';
        } else {
            ++skipped;
        }
        if (!out)
            return false;
    }
    out << "Frames inspected=" << frames << "; other blocks skipped=" << skipped
        << "; metadata only; timestamps not interpreted.\n";
    return section && static_cast<bool>(out);
}

} // namespace
bool PcapInspector::inspectFile(const std::string& path, std::ostream& out,
                                const FrameVisitor& visitor) {
    if (!visitor)
        return readFrames(path, out, {});
    return readFrames(path, out,
                      [&](const unsigned char* bytes, std::size_t captured, std::size_t wire,
                          int link, const std::string& name,
                          std::uint64_t) { visitor(bytes, captured, wire, link, name); });
}
bool PcapInspector::readFrames(const std::string& path, std::ostream& out,
                               const TimedVisitor& visitor) {
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec) || ec) {
        out << "Expected a regular PCAP or PCAPNG file\n";
        return false;
    }
    const auto size = std::filesystem::file_size(path, ec);
    if (ec || size < 24 || size > 64U * 1024U * 1024U) {
        out << "PCAP file size out of range (24 bytes to 64 MiB)\n";
        return false;
    }
    std::ifstream in(path, std::ios::binary);
    std::array<unsigned char, 24> header{};
    if (!in.read(reinterpret_cast<char*>(header.data()),
                 static_cast<std::streamsize>(header.size()))) {
        out << "Invalid PCAP header\n";
        return false;
    }
    const auto magic = number(header.data(), false);
    if (magic == 0x0a0d0d0aU) {
        in.seekg(0);
        return inspectNg(in, size, out, visitor);
    }
    const bool little = magic == 0xd4c3b2a1U || magic == 0x4d3cb2a1U;
    const bool nano = magic == 0x4d3cb2a1U || magic == 0xa1b23c4dU;
    if (!little && magic != 0xa1b2c3d4U && magic != 0xa1b23c4dU) {
        out << "Unsupported capture format\n";
        return false;
    }
    const auto version = number(header.data() + 4, little);
    if (version != (little ? 0x00040002U : 0x00020004U)) {
        out << "Unsupported PCAP version\n";
        return false;
    }
    const auto snap = number(header.data() + 16, little), link = number(header.data() + 20, little);
    if (!snap || snap > 262144 ||
        !(link == 0 || link == 1 || link == 12 || link == 101 || link == 108 || link == 113 ||
          link == 276)) {
        out << "Unsupported PCAP snap length or link type\n";
        return false;
    }
    std::array<unsigned char, 16> record{};
    std::vector<unsigned char> bytes;
    std::uint64_t consumed = 24;
    unsigned frames = 0;
    while (consumed < size) {
        if (++frames > 100000 || size - consumed < record.size() ||
            !in.read(reinterpret_cast<char*>(record.data()),
                     static_cast<std::streamsize>(record.size()))) {
            out << "PCAP record limit/truncation\n";
            return false;
        }
        consumed += record.size();
        const auto seconds = number(record.data(), little),
                   fraction = number(record.data() + 4, little),
                   cap = number(record.data() + 8, little),
                   wire = number(record.data() + 12, little);
        if (!cap || cap > snap || cap > wire || cap > size - consumed ||
            fraction >= (nano ? 1000000000U : 1000000U)) {
            out << "Invalid PCAP record\n";
            return false;
        }
        bytes.resize(cap);
        if (!in.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(cap))) {
            out << "Truncated PCAP frame\n";
            return false;
        }
        consumed += cap;
        if (visitor)
            visitor(bytes.data(), bytes.size(), wire, static_cast<int>(link), "i0",
                    std::uint64_t{seconds} * 1000000U + (nano ? fraction / 1000U : fraction));
        const auto p =
            PacketLayers::inspect(bytes.data(), bytes.size(), wire, static_cast<int>(link));
        out << "Frame " << frames << " UTC epoch=" << seconds << " fraction=" << fraction
            << (nano ? "ns" : "us") << " captured=" << cap << " wire=" << wire << '\n';
        for (const auto& line : p.describe()) {
            out << "  " << line << '\n';
        }
        if (!out) {
            return false;
        }
    }
    out << "Frames inspected=" << frames << "; metadata only, no payload emitted.\n";
    return static_cast<bool>(out);
}
} // namespace netops
