#include "DataDirectory.h"

#include <filesystem>

namespace {

constexpr int kMaxDataDirSearchDepth = 6;

std::string findDataDirFromBase(const std::filesystem::path& startDir) {
    try {
        std::filesystem::path current = startDir;
        for (int depth = 0; depth < kMaxDataDirSearchDepth && !current.empty(); ++depth) {
            const std::filesystem::path candidate = current / "data";
            if (std::filesystem::is_regular_file(candidate / "devices.csv")) {
                return candidate.string();
            }
            const std::filesystem::path parent = current.parent_path();
            if (parent == current) {
                break;
            }
            current = parent;
        }
    } catch (const std::filesystem::filesystem_error&) {
        return {};
    }
    return {};
}

} // namespace

std::string DataDirectory::find(const char* argv0) {
    try {
        const std::string fromCwd = findDataDirFromBase(std::filesystem::current_path());
        if (!fromCwd.empty()) {
            return fromCwd;
        }
    } catch (const std::filesystem::filesystem_error&) {
    }
    if (argv0 != nullptr && argv0[0] != '\0') {
        try {
            const std::filesystem::path argPath(argv0);
            if (argPath.has_parent_path()) {
                const std::filesystem::path exePath = std::filesystem::weakly_canonical(argPath);
                if (exePath.has_parent_path()) {
                    const std::string fromExe = findDataDirFromBase(exePath.parent_path());
                    if (!fromExe.empty()) {
                        return fromExe;
                    }
                }
            }
        } catch (const std::filesystem::filesystem_error&) {
        }
    }
    return "data";
}
