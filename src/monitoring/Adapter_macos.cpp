#include "RFRegisterReader.h"

#include <CoreFoundation/CoreFoundation.h>
#include <SystemConfiguration/SystemConfiguration.h>

#include <string>

namespace rfdiag {
namespace {
std::string utf8(CFStringRef value) {
    if (value == nullptr) {
        return {};
    }
    char buffer[1024]{};
    if (!CFStringGetCString(value, buffer, sizeof(buffer), kCFStringEncodingUTF8)) {
        return {};
    }
    return buffer;
}
} // namespace
std::vector<Adapter> RFRegisterReader::enumerateLocal() {
    std::vector<Adapter> result;
    const CFArrayRef interfaces = SCNetworkInterfaceCopyAll();
    if (interfaces == nullptr) {
        return result;
    }
    const CFIndex count = CFArrayGetCount(interfaces);
    for (CFIndex i = 0; i < count; ++i) {
        const auto interface =
            static_cast<SCNetworkInterfaceRef>(CFArrayGetValueAtIndex(interfaces, i));
        const auto type = SCNetworkInterfaceGetInterfaceType(interface);
        if (type == nullptr || !CFEqual(type, kSCNetworkInterfaceTypeIEEE80211)) {
            continue;
        }
        // Do not infer the radio manufacturer from an Apple-branded computer.
        // Public SystemConfiguration metadata does not establish a register map.
        result.emplace_back(utf8(SCNetworkInterfaceGetBSDName(interface)), "", "", "",
                            "macOS SystemConfiguration (Wi-Fi interface metadata)",
                            Vendor::Unknown);
    }
    CFRelease(interfaces);
    return result;
}
} // namespace rfdiag
