#include "PcapRuntime.h"

#if defined(_WIN32)
#include <windows.h>

#include <string>
#endif

namespace netops {
bool pcapRuntimeReady() {
#if defined(_WIN32)
    static const bool ready = []() {
        // Npcap installs outside the default search path: System32\Npcap.
        wchar_t system[MAX_PATH]{};
        const UINT length = GetSystemDirectoryW(system, MAX_PATH);
        if (length == 0 || length >= MAX_PATH) {
            return false;
        }
        const std::wstring library = std::wstring(system, length) + L"\\Npcap\\wpcap.dll";
        // Loaded by full path; the delay-loaded import then resolves to this module.
        return LoadLibraryExW(library.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH) != nullptr;
    }();
    return ready;
#else
    return true;
#endif
}
} // namespace netops
