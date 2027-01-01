#pragma once
#include <cstddef>
#include <functional>
#include <ostream>
#include <string>
namespace netops {
class PcapInspector {
public:
    // Classic PCAP and PCAPNG enhanced packet blocks. Streams sanitized frame metadata, not
    // captured payloads.
    using FrameVisitor = std::function<void(const unsigned char*, std::size_t, std::size_t, int,
                                            const std::string&)>;
    static bool inspectFile(const std::string& path, std::ostream& output,
                            const FrameVisitor& visitor = {});
};
} // namespace netops
