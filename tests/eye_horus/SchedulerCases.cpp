#include "MonitoringEngine.h"
#include <atomic>
#include <chrono>
#include <iostream>
#include <stdexcept>
#include <thread>
using namespace std::chrono_literals;
int main() {
    try {
        nethealth::MonitoringScheduler s;
        std::atomic<unsigned> count{0};
        s.start(10ms, [&] {
            ++count;
            std::this_thread::sleep_for(35ms);
        });
        const auto end = std::chrono::steady_clock::now() + 3s;
        while (count.load() < 3 && std::chrono::steady_clock::now() < end)
            std::this_thread::sleep_for(2ms);
        s.stop();
        if (count.load() < 3 || s.missedTicks() < 3 || s.ticks() != count.load())
            throw std::runtime_error("overrun accounting");
        const auto n = count.load();
        std::this_thread::sleep_for(40ms);
        if (count.load() != n || s.running())
            throw std::runtime_error("stop");
        s.start(10ms, [] { throw std::runtime_error("fixture"); });
        const auto until = std::chrono::steady_clock::now() + 3s;
        while (s.ticks() < 2 && std::chrono::steady_clock::now() < until)
            std::this_thread::sleep_for(2ms);
        s.stop();
        if (s.ticks() < 2 || s.lastError() != "fixture")
            throw std::runtime_error("restart/error");
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
