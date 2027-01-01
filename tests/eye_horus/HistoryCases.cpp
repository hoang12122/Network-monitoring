#include "NetworkOperations.h"
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
void require(bool value, const char* message) {
    if (!value)
        throw std::runtime_error(message);
}
int main() {
    const auto dir = std::filesystem::temp_directory_path() /
                     ("eyehorus-history-" +
                      std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    try {
        using namespace netops;
        if (!OperationsJournal::supported()) {
            require(
                OperationsJournal::querySnmpHealthHistory(dir.string(), "127.0.0.1").exitCode() ==
                    2,
                "unavailable");
            return 0;
        }
        require(OperationsJournal::querySnmpHealthHistory(dir.string(), "bad").exitCode() == 1,
                "invalid");
        require(OperationsJournal::querySnmpHealthHistory(dir.string(), "127.0.0.1").exitCode() ==
                    3,
                "empty");
        require(OperationsJournal::recordSnmpHealth(dir.string(), "127.0.0.1", 1, 1,
                                                    ProbeStatus::Responding, 25., 50.)
                    .empty(),
                "record");
        require(OperationsJournal::querySnmpHealthHistory(dir.string(), "127.0.0.1").exitCode() ==
                    0,
                "success");
        const auto file = dir / "not-a-directory";
        std::ofstream(file) << "test";
        require(OperationsJournal::querySnmpHealthHistory(file.string(), "127.0.0.1").exitCode() ==
                    2,
                "read error");
        std::filesystem::remove_all(dir);
        return 0;
    } catch (const std::exception& e) {
        std::filesystem::remove_all(dir);
        std::cerr << e.what() << '\n';
        return 1;
    }
}
