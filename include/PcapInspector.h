#pragma once
#include <cstddef>
#include <cstdint>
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
    // Same checks; the visitor also receives the capture time in UTC microseconds.
    using TimedVisitor = std::function<void(const unsigned char*, std::size_t, std::size_t, int,
                                            const std::string&, std::uint64_t)>;
    static bool readFrames(const std::string& path, std::ostream& output,
                           const TimedVisitor& visitor);
};
} // namespace netops
