#include "eye_horus/CoreBridge.h"
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <thread>
using namespace eyehorus;
namespace {
void check(bool value, const char* message) {
    if (!value)
        throw std::runtime_error(message);
}
class Temp {
public:
    std::filesystem::path p =
        std::filesystem::temp_directory_path() /
        ("eh14-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    Temp() {
        check(std::filesystem::create_directory(p), "temp");
    }
    ~Temp() {
        std::error_code ec;
        std::filesystem::remove_all(p, ec);
    }
    std::string db() const {
        return (p / "test.db").string();
    }
};
std::vector<LegacyDevice> devices() {
    return {{1, "Fixture", "192.0.2.1", true, {443}}};
}
std::vector<ProbeResult> probes() {
    return {{"192.0.2.1", 0, Protocol::Icmp, ProbeStatus::Responding, 10},
            {"192.0.2.1", 443, Protocol::Tcp, ProbeStatus::Responding, 5}};
}
void publication() {
    CyclePublication pub;
    check(!pub.after(0), "empty");
    std::uint64_t consumed = 0;
    for (unsigned i = 0; i < 5000; ++i) {
        auto p = probes();
        p.front().setRttMs(i);
        pub.publish(devices(), std::move(p));
        auto c = pub.after(consumed);
        check(c && c->sequence == consumed + 1 && c->probes.front().getRttMs() == i,
              "independent cycle");
        consumed = c->sequence;
    }
    check(consumed == 5000 && !pub.after(consumed), "no duplicate");
    bool gap = false;
    try {
        (void)pub.after(consumed - 2);
    } catch (const std::runtime_error&) {
        gap = true;
    }
    check(gap, "gap detected");
}
void handoff() {
    CyclePublication pub;
    auto worker = std::thread([&] { pub.publish(devices(), probes()); });
    worker.join();
    auto c = pub.after(0);
    check(c && c->inventory.size() == 1 && c->probes.size() == 2, "thread handoff");
}
void persistence() {
    Temp temp;
    CyclePublication pub;
    PersistentStore db(temp.db());
    std::uint64_t consumed = 0;
    for (unsigned i = 1; i <= 270; ++i) {
        pub.publish(devices(), probes());
        auto c = pub.after(consumed);
        check(c.has_value(), "published");
        checkpointLegacyCycle(db, "core", i, c->inventory, c->probes);
        consumed = c->sequence;
    }
    auto state = db.loadRun("core");
    check(state.history.at("legacy-1").size() == 256 &&
              state.history.at("legacy-1").back().timestamp == 270,
          "bounded history not bounded cycle count");
    auto incomplete = probes();
    incomplete.pop_back();
    bool rejected = false;
    try {
        checkpointLegacyCycle(db, "core", 271, devices(), incomplete);
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    check(rejected && db.loadRun("core").history.at("legacy-1").back().timestamp == 270,
          "incomplete not committed");
}
} // namespace
int main(int argc, char** argv) {
    try {
        if (argc != 2)
            return 2;
        std::string c = argv[1];
        if (c == "publication")
            publication();
        else if (c == "handoff")
            handoff();
        else if (c == "persistence")
            persistence();
        else
            return 2;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
