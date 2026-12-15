#include "RFRegisterReader.h"

// clang-format off
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <objbase.h>
#include <setupapi.h>
#include <wlanapi.h>
// clang-format on

#include <algorithm>
#include <cwctype>
#include <string>
#include <vector>

namespace rfdiag {
namespace {
// Network device setup class GUID (public Windows device setup class).
constexpr GUID kNetClass = {0x4d36e972, 0xe325, 0x11ce,
                            {0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18}};
std::string utf8(const std::wstring& value) {
    if (value.empty()) {
        return {};
    }
    const int length = WideCharToMultiByte(CP_UTF8, 0, value.c_str(), -1, nullptr, 0,
                                           nullptr, nullptr);
    if (length <= 0) {
        return {};
    }
    std::string out(static_cast<std::size_t>(length), '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, value.c_str(), -1, out.data(), length, nullptr,
                            nullptr) <= 0) {
                                return {};
                            }
    out.pop_back();
    return out;
}
std::wstring lower(std::wstring text) {
    std::transform(text.begin(), text.end(), text.begin(), [](wchar_t c) {
        return static_cast<wchar_t>(std::towlower(c));
    });
    return text;
}
std::wstring deviceProperty(HDEVINFO devices, SP_DEVINFO_DATA& info, DWORD property) {
    wchar_t buffer[2048]{};
    DWORD type = 0;
    if (!SetupDiGetDeviceRegistryPropertyW(devices, &info, property, &type,
                                           reinterpret_cast<PBYTE>(buffer), static_cast<DWORD>(sizeof(buffer)),
                                           nullptr)) {
                                               return {};
                                           }
    buffer[2047] = L'\0';
    if (type != REG_SZ && type != REG_MULTI_SZ) {
        return {};
    }
    return buffer;
}
std::wstring registryString(HKEY key, const wchar_t* name) {
    wchar_t buffer[2048]{};
    DWORD bytes = static_cast<DWORD>(sizeof(buffer)), type = 0;
    if (RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<BYTE*>(buffer),
                         &bytes) != ERROR_SUCCESS || type != REG_SZ) {
                             return {};
                         }
    buffer[2047] = L'\0';
    return buffer;
}
class WlanSession {
public:
    HANDLE handle = nullptr;
    PWLAN_INTERFACE_INFO_LIST interfaces = nullptr;
    ~WlanSession() {
        if (interfaces) {
            WlanFreeMemory(interfaces);
        }
        if (handle) {
            WlanCloseHandle(handle, nullptr);
        }
    }
    WlanSession() = default;
    WlanSession(const WlanSession&) = delete;
    WlanSession& operator=(const WlanSession&) = delete;
};
class DeviceSet {
public:
    HDEVINFO handle = SetupDiGetClassDevsW(&kNetClass, nullptr, nullptr, DIGCF_PRESENT);
    ~DeviceSet() {
        if (handle != INVALID_HANDLE_VALUE) { SetupDiDestroyDeviceInfoList(handle); }
    }
    DeviceSet() = default;
    DeviceSet(const DeviceSet&) = delete;
    DeviceSet& operator=(const DeviceSet&) = delete;
};
} // namespace
std::vector<Adapter> RFRegisterReader::enumerateLocal() {
    WlanSession wlan;
    DWORD version = 0;
    if (WlanOpenHandle(2, nullptr, &version, &wlan.handle) != ERROR_SUCCESS ||
        WlanEnumInterfaces(wlan.handle, nullptr, &wlan.interfaces) != ERROR_SUCCESS ||
        !wlan.interfaces) {
            return {};
        }
    DeviceSet devices;
    std::vector<Adapter> result;
    for (DWORD i = 0; i < wlan.interfaces->dwNumberOfItems; ++i) {
        const auto& item = wlan.interfaces->InterfaceInfo[i];
        wchar_t guid[64]{};
        if (StringFromGUID2(item.InterfaceGuid, guid, 64) == 0) {
            continue;
        }
        const auto expected = lower(guid);
        std::string hardware, driver, driverVersion;
        if (devices.handle != INVALID_HANDLE_VALUE) {
            for (DWORD index = 0;; ++index) {
                SP_DEVINFO_DATA info{};
                info.cbSize = static_cast<DWORD>(sizeof(info));
                if (!SetupDiEnumDeviceInfo(devices.handle, index, &info)) {
                    break;
                }
                const HKEY key = SetupDiOpenDevRegKey(devices.handle, &info, DICS_FLAG_GLOBAL,
                                                     0, DIREG_DRV, KEY_READ);
                if (key == INVALID_HANDLE_VALUE) {
                    continue;
                }
                const auto instance = registryString(key, L"NetCfgInstanceId");
                const auto ver = registryString(key, L"DriverVersion");
                RegCloseKey(key);
                if (lower(instance) != expected) {
                    continue;
                }
                hardware = utf8(deviceProperty(devices.handle, info, SPDRP_HARDWAREID));
                driver = utf8(deviceProperty(devices.handle, info, SPDRP_SERVICE));
                driverVersion = utf8(ver);
                break;
            }
        }
        result.emplace_back(utf8(item.strInterfaceDescription), hardware, driver, driverVersion,
                            "Windows Native Wi-Fi + SetupAPI metadata", classifyHardwareId(hardware));
    }
    return result;
}
} // namespace rfdiag
