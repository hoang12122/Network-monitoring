#include "WifiTelemetry.h"

#if defined(_WIN32)
// clang-format off
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>

#include <ws2tcpip.h>

#include <windows.h>

#include <iphlpapi.h>

#include <netioapi.h>

#include <wlanapi.h>
// clang-format on
#include <algorithm>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

namespace {

std::string formatMac(const unsigned char* bytes, unsigned length) {
    if (bytes == nullptr || length != 6) {
        return {};
    }
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (unsigned i = 0; i < length; ++i) {
        if (i != 0) {
            out << ':';
        }
        out << std::setw(2) << static_cast<unsigned>(bytes[i]);
    }
    return out.str();
}

std::string findLocalMac(const GUID& guid) {
    ULONG bytes = 0;
    const ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    if (GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, nullptr, &bytes) != ERROR_BUFFER_OVERFLOW) {
        return {};
    }
    std::vector<unsigned char> data(bytes);
    auto* adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(data.data());
    if (GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, adapters, &bytes) != NO_ERROR) {
        return {};
    }
    for (auto* item = adapters; item != nullptr; item = item->Next) {
        GUID interfaceGuid{};
        if (ConvertInterfaceLuidToGuid(&item->Luid, &interfaceGuid) == NO_ERROR &&
            IsEqualGUID(interfaceGuid, guid)) {
            return formatMac(item->PhysicalAddress, item->PhysicalAddressLength);
        }
    }
    return {};
}

std::string ssidToText(const DOT11_SSID& raw) {
    std::string text;
    for (unsigned i = 0; i < std::min(raw.uSSIDLength, 32UL); ++i) {
        const unsigned char ch = raw.ucSSID[i];
        text.push_back(ch >= 32 && ch != 127 ? static_cast<char>(ch) : '?');
    }
    return text;
}

} // namespace

const char* WifiTelemetry::backendName() {
    return "Windows Native Wi-Fi (user mode; driver mediated via WLAN service/NDIS)";
}

std::vector<WifiSample> WifiTelemetry::collect() {
    std::vector<WifiSample> result;
    HANDLE handle = nullptr;
    DWORD version = 0;
    if (WlanOpenHandle(2, nullptr, &version, &handle) != ERROR_SUCCESS) {
        return result;
    }

    PWLAN_INTERFACE_INFO_LIST interfaces = nullptr;
    if (WlanEnumInterfaces(handle, nullptr, &interfaces) != ERROR_SUCCESS) {
        WlanCloseHandle(handle, nullptr);
        return result;
    }

    for (DWORD i = 0; i < interfaces->dwNumberOfItems; ++i) {
        const WLAN_INTERFACE_INFO& item = interfaces->InterfaceInfo[i];
        WifiSample sample;
        sample.setInterfaceName("Wi-Fi adapter " + std::to_string(i + 1));
        sample.setSource("WlanQueryInterface");
        sample.setInterfaceMac(findLocalMac(item.InterfaceGuid));
        sample.setConnected(item.isState == wlan_interface_state_connected);

        if (sample.connected()) {
            DWORD size = 0;
            PVOID buffer = nullptr;
            WLAN_OPCODE_VALUE_TYPE opcode = wlan_opcode_value_type_invalid;
            const DWORD code =
                WlanQueryInterface(handle, &item.InterfaceGuid, wlan_intf_opcode_current_connection,
                                   nullptr, &size, &buffer, &opcode);
            if (code == ERROR_SUCCESS && buffer != nullptr &&
                size >= sizeof(WLAN_CONNECTION_ATTRIBUTES)) {
                const auto* attributes = static_cast<const WLAN_CONNECTION_ATTRIBUTES*>(buffer);
                const auto& link = attributes->wlanAssociationAttributes;
                sample.setSsid(ssidToText(link.dot11Ssid));
                sample.setBssid(formatMac(link.dot11Bssid, 6));
                sample.setSignalPercent(static_cast<int>(link.wlanSignalQuality));
                sample.setTxRateMbps(static_cast<double>(link.ulTxRate) / 1000.0);
                sample.setRxRateMbps(static_cast<double>(link.ulRxRate) / 1000.0);
                sample.setNote("Signal quality is percent, not RSSI dBm; some fields may require "
                               "location access");
            } else {
                sample.setNote("WlanQueryInterface failed (code " + std::to_string(code) +
                               "); check WLAN/location permissions");
            }
            if (buffer != nullptr) {
                WlanFreeMemory(buffer);
            }
        }
        result.push_back(sample);
    }
    if (interfaces != nullptr) {
        WlanFreeMemory(interfaces);
    }
    WlanCloseHandle(handle, nullptr);
    return result;
}
#endif
