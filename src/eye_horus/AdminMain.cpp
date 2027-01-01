#include "eye_horus/Platform.h"
#include <iostream>
#include <sstream>
#include <string>
#if defined(__unix__) || defined(__APPLE__)
#include <cerrno>
#include <sys/wait.h>
#include <unistd.h>
#endif
using namespace eyehorus;
namespace {
std::string reportText(const CentralService& svc) {
    const auto r = svc.report("viewer");
    if (!r)
        return "DENIED\n";
    std::ostringstream out;
    out << "devices=" << r->devices << " samples=" << r->samples
        << " open_incidents=" << r->openIncidents << " resolved_incidents=" << r->resolvedIncidents
        << " links=" << r->links << '\n';
    return out.str();
}
#if defined(__unix__) || defined(__APPLE__)
bool writeAll(int fd, const std::string& data) {
    std::size_t offset = 0;
    while (offset < data.size()) {
        const auto n = write(fd, data.data() + offset, data.size() - offset);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        offset += static_cast<std::size_t>(n);
    }
    return true;
}
std::string readBounded(int fd, std::size_t limit) {
    std::string out;
    char c;
    for (;;) {
        const auto n = read(fd, &c, 1);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return {};
        if (!n)
            return out;
        if (out.size() == limit)
            return {};
        out.push_back(c);
    }
}
// The parent is the only client; inherited anonymous pipes are the boundary.
// No port, password, role or actor supplied by the client; fixed Viewer only.
int ipcDemo(const CentralService& svc) {
    int request[2], response[2];
    if (pipe(request) != 0)
        return 1;
    if (pipe(response) != 0) {
        close(request[0]);
        close(request[1]);
        return 1;
    }
    const auto child = fork();
    if (child < 0) {
        close(request[0]);
        close(request[1]);
        close(response[0]);
        close(response[1]);
        return 1;
    }
    if (child == 0) {
        close(request[1]);
        close(response[0]);
        const auto cmd = readBounded(request[0], 32);
        close(request[0]);
        const auto payload = cmd == "REPORT\n" ? reportText(svc) : "DENIED\n";
        const bool ok = writeAll(response[1], payload);
        close(response[1]);
        _exit(ok ? 0 : 1);
    }
    close(request[0]);
    close(response[1]);
    const bool sent = writeAll(request[1], "REPORT\n");
    close(request[1]);
    const auto reply = readBounded(response[0], 512);
    close(response[0]);
    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (!sent || waited != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0 ||
        reply != reportText(svc))
        return 1;
    std::cout << "Local client/server pipe: " << reply;
    return 0;
}
#endif
} // namespace
#ifdef EYE_HORUS_EMBEDDED_ENTRY
int eyeHorusAdminMain(int argc, char** argv) {
#else
int main(int argc, char** argv) {
#endif
    if (argc == 2 && std::string(argv[1]) == "--version") {
        std::cout << "Eye Horus 2.0.0 RC14 Unified\n";
        return 0;
    }
    const bool ipc = argc == 2 && std::string(argv[1]) == "--ipc-demo";
    if (argc != 2 || (std::string(argv[1]) != "--demo" && !ipc)) {
        std::cout << "Eye Horus RC14 Unified - local synthetic management demo only\nUsage: "
                     "eye_horus --admin --demo | --ipc-demo (POSIX) | --version\nNo network "
                     "connections, credentials or production data.\n";
        return argc == 1 || (argc == 2 && std::string(argv[1]) == "--help") ? 0 : 2;
    }
    CentralService svc(
        {{"admin", Role::Administrator}, {"operator", Role::Operator}, {"viewer", Role::Viewer}});
    DeviceProfile a;
    a.id = "lab-router";
    a.address = "2001:db8::1";
    a.label = "Synthetic router";
    a.snmpV3 = true;
    DeviceProfile b = a;
    b.id = "lab-switch";
    b.address = "192.0.2.2";
    b.label = "Synthetic switch";
    if (!svc.setProfile("admin", a) || !svc.setProfile("admin", b) ||
        !svc.addLink("admin", {a.id, b.id, "port1", "port2", Evidence::Declared}))
        return 1;
    WorkerPool pool(2, 8);
    DeviceScheduler scheduler(pool);
    scheduler.tick(DeviceScheduler::Clock::now(), {a, b}, [&](DeviceProfile p) {
        HealthSample s;
        s.timestamp = 100;
        s.path.lossPercent = p.id == a.id ? 20 : 0;
        s.path.latencyMs = p.id == a.id ? 180 : 10;
        s.path.utilizationPercent = p.id == a.id ? 90 : 20;
        s.path.serviceAvailable = true;
        SnmpValues v;
        v.responding = true;
        v.cpu = 20;
        v.memoryUsed = 40;
        v.memorySize = 100;
        if (!svc.ingest("operator", p.id, mergeSnmp(s, v)))
            throw 1;
    });
    pool.stop();
    if (pool.stats().failed || pool.stats().completed != 2)
        return 1;
    std::cout << "SYNTHETIC DATA - not a live network report\n";
    if (ipc) {
#if defined(__unix__) || defined(__APPLE__)
        return ipcDemo(svc);
#else
        std::cerr << "IPC demo unavailable on this platform\n";
        return 2;
#endif
    }
    std::cout << reportText(svc);
    const auto incidents = svc.incidents("viewer");
    if (!incidents)
        return 1;
    for (const auto& incident : *incidents)
        std::cout << incident.device << " " << incident.code << '\n';
    return 0;
}
