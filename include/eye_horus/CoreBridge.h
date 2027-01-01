#pragma once
#include "eye_horus/CyclePublication.h"
#include "eye_horus/Persistence.h"
class AppController;
namespace eyehorus {
// Archive ordered legacy records as one historical summary per enabled device.
// The summary timestamp is import time, NOT the original probe timestamp.
void archiveLegacy(PersistentStore& db, const std::string& run, std::uint64_t importedAt,
                   const std::vector<LegacyDevice>& devices,
                   const std::vector<ProbeResult>& probes);
// Return an append-only delta; fail closed on a wrapped/replaced history.
std::vector<ProbeResult> freshCoreResults(const std::vector<ProbeResult>& before,
                                          const std::vector<ProbeResult>& after);
// Feed exactly one completed controller cycle, not a historical ring buffer.
// Explicit fixed inventory; a changed inventory requires an operator-reviewed migration.
void checkpointLegacyCycle(PersistentStore& db, const std::string& run, std::uint64_t utc,
                           const std::vector<LegacyDevice>& devices,
                           const std::vector<ProbeResult>& fresh);
// Full Core builds only; owner invokes after joining the completed operation.
void checkpointCoreCycle(const AppController& controller, PersistentStore& db,
                         const std::string& run, std::uint64_t utc,
                         const std::vector<ProbeResult>& fresh);
// Available only when the original Core target is built. Caller must own and
// quiesce the controller. This archives historical state, never probes or marks it fresh.
void archiveCoreSnapshot(const AppController& controller, PersistentStore& db,
                         const std::string& run, std::uint64_t importedAt);
// Full Core only: run explicit bounded sessions using the original controller,
// then commit completed cycles. No new discovery or parallel network scanner.
int monitorCoreCheckpoints(const std::string& dataDir, const std::string& db,
                           const std::string& run, unsigned interval, unsigned cycles,
                           std::ostream& out);
// Available only when the original Core/StorageService target is built.
int importCoreSnapshot(const std::string& dataDir, const std::string& db, const std::string& run,
                       std::ostream& out);
int importCore(const std::string& dataDir, const std::string& db, const std::string& run,
               std::ostream& out);
} // namespace eyehorus
