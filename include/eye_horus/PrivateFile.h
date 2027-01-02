#pragma once
#include <filesystem>
#include <string>

namespace eyehorus {
// A file with secrets: only its owner may read it, also while it is being written. Made under
// sudo it belongs to the owner of the folder, who could not open it otherwise.
class PrivateFile {
public:
    static bool write(const std::filesystem::path& path, const std::string& text);
    // Makes an empty one when there is none yet.
    static bool ensure(const std::filesystem::path& path);
};
} // namespace eyehorus
