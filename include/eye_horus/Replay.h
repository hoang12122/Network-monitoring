#pragma once
#include <functional>
#include <iosfwd>
#include <string>
namespace eyehorus {
// Strict offline TSV replay; no network requests. Report is emitted only on success.
class Runtime;
struct ServiceSnapshot;
int replayFile(const std::string& path, std::ostream& output,
               const std::function<void(const Runtime&)>& onComplete = {},
               const ServiceSnapshot* saved = nullptr,
               const std::function<void(const Runtime&)>& onCycle = {});
} // namespace eyehorus
