#pragma once
#include "eye_horus/Layer2.h"
#include "eye_horus/Platform.h"
#include <iosfwd>
struct sqlite3;
namespace eyehorus {
// Private local database; no credentials or captured payload. One owner writer.
class PersistentStore {
public:
    explicit PersistentStore(const std::string& path, bool readOnly = false);
    ~PersistentStore();
    PersistentStore(const PersistentStore&) = delete;
    PersistentStore& operator=(const PersistentStore&) = delete;
    void saveEvidence(const std::vector<MacEvidence>& rows, std::uint64_t importedAt);
    // Completed, coherent run snapshots; never silently replace an existing run.
    void saveRun(const std::string& run, const std::string& kind, std::uint64_t importedAt,
                 const CentralService& service);
    void saveCheckpoint(const std::string& run, std::uint64_t importedAt,
                        const ServiceSnapshot& snapshot, bool rolling = false);
    ServiceSnapshot loadRun(const std::string& run) const;
    std::optional<std::string> latestCheckpoint() const;
    void profileIdentity(std::ostream& out, const std::string& run, const std::string& device,
                         const std::string& scope, const std::string& vlan) const;
    void identityReport(std::ostream& out, const std::string& scope, const std::string& vlan) const;
    void report(std::ostream& out) const;
    void topologyCandidates(std::ostream& out, const std::string& scope,
                            const std::string& vlan) const;
    void macReport(std::ostream& out) const;

private:
    void saveSnapshot(const std::string& run, const std::string& kind, std::uint64_t importedAt,
                      const ServiceSnapshot& snapshot, bool rolling);
    sqlite3* db_ = nullptr;
    bool readOnly_ = false;
};
std::uint64_t importTime();
} // namespace eyehorus
