#include "eye_horus/PrivateFile.h"

#include <fstream>
#include <system_error>

#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace eyehorus {
namespace {
namespace fs = std::filesystem;

void make(const fs::path& path) {
    { const std::ofstream create(path, std::ios::app); }
    std::error_code ec;
    fs::permissions(path, fs::perms::owner_read | fs::perms::owner_write, ec);
#ifndef _WIN32
    struct stat folder {};
    const auto parent = path.has_parent_path() ? path.parent_path() : fs::path(".");
    if (geteuid() == 0 && stat(parent.c_str(), &folder) == 0 && folder.st_uid != 0 &&
        lchown(path.c_str(), folder.st_uid, folder.st_gid) != 0)
        fs::permissions(path, fs::perms::owner_read | fs::perms::owner_write, ec);
#endif
}
} // namespace

bool PrivateFile::write(const fs::path& path, const std::string& text) {
    auto fresh = path;
    fresh += ".new";
    std::error_code ec;
    fs::remove(fresh, ec);
    make(fresh); // private before the secret is written
    {
        std::ofstream out(fresh, std::ios::binary);
        out << text;
        out.flush();
        if (!out)
            return false;
    }
    fs::rename(fresh, path, ec);
    return !ec;
}
bool PrivateFile::ensure(const fs::path& path) {
    std::error_code ec;
    if (!fs::exists(path, ec))
        make(path);
    return fs::exists(path, ec);
}
} // namespace eyehorus
