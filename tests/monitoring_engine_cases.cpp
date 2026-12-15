#include "MonitoringEngine.h"
#include "TcpPortMonitor.h"

#include <atomic>
#include <chrono>
#include <cmath>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace {
using nethealth::Health;
using nethealth::HealthEvaluator;
using namespace std::chrono_literals;

void require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

ProbeResult ping(ProbeStatus status, double rtt = -1.0) {
    return ProbeResult("127.0.0.1", 0, Protocol::Icmp, status, rtt, "2026-12-14T01:00:00Z");
}

ProbeResult tcp(ProbeStatus status, std::uint16_t port = 8080) {
    return ProbeResult("127.0.0.1", port, Protocol::Tcp, status, -1.0,
                       "2026-12-14T01:00:01Z");
}

void healthCases() {
    const auto timeout = ping(ProbeStatus::Timeout);
    const auto good = ping(ProbeStatus::Responding, 12.0);
    const auto error = ping(ProbeStatus::Error);
    const auto response = tcp(ProbeStatus::Responding);
    const auto refused = tcp(ProbeStatus::Refused);
    const auto bad = tcp(ProbeStatus::Timeout);
    const std::string ip = "127.0.0.1";
    require(HealthEvaluator::evaluate(ip, true, {}, {}).status() == Health::Unknown,
            "Empty history must be unknown");
    require(HealthEvaluator::evaluate(ip, false, {}, {good}).status() == Health::Disabled,
            "Disabled device");
    require(HealthEvaluator::evaluate(ip, true, {}, {good}).status() == Health::Online,
            "Responding host");
    require(HealthEvaluator::evaluate(ip, true, {8080}, {timeout, response}).status() ==
                Health::Degraded,
            "TCP response prevents offline classification");
    require(HealthEvaluator::evaluate(ip, true, {8080}, {timeout, refused}).status() ==
                Health::Degraded,
            "TCP refusal is reachability evidence, not healthy service");
    require(HealthEvaluator::evaluate(ip, true, {8080}, {good, refused}).status() ==
                Health::Degraded,
            "Refused service must be degraded");
    require(HealthEvaluator::evaluate(ip, true, {}, {timeout, timeout, error}).status() ==
                Health::MonitoringError,
            "Local error must not be offline");
    require(HealthEvaluator::evaluate(ip, true, {8080}, {timeout, bad, timeout, bad}).status() ==
                Health::Unknown,
            "Threshold not reached");
    require(HealthEvaluator::evaluate(ip, true, {8080},
                                      {timeout, bad, timeout, bad, timeout, bad}).status() ==
                Health::Unreachable,
            "Three complete no-response cycles");
    require(HealthEvaluator::evaluate(ip, true, {8080},
                                      {timeout, bad, timeout, bad, timeout}).status() ==
                Health::Unknown,
            "Missing TCP sample cannot prove offline");
    require(HealthEvaluator::evaluate(ip, true, {8080},
                                      {timeout, response, timeout, bad, timeout, bad}).failures() == 2,
            "TCP reachability breaks failure chain");
    require(HealthEvaluator::hostAlertSample(timeout, {8080}, {refused}).isResponding(),
            "Host alert not triggered by refusal");
    require(HealthEvaluator::hostAlertSample(timeout, {8080}, {}).getStatus() == ProbeStatus::Error,
            "Incomplete cycle must not generate host failure");
    require(HealthEvaluator::hostAlertSample(error, {}, {}).getStatus() == ProbeStatus::Error,
            "Local error remains error");
    require(HealthEvaluator::hostAlertSample(timeout, {8080}, {bad}).getStatus() ==
                ProbeStatus::Timeout,
            "Complete failed cycle preserves timeout");
    require(HealthEvaluator::evaluate(ip, true, {}, {ping(ProbeStatus::Responding, 210.0)}).status() ==
                Health::Degraded,
            "High RTT degraded");
}

void metricCases() {
    const auto result = HealthEvaluator::evaluate(
        "127.0.0.1", true, {8080},
        {ping(ProbeStatus::Responding, 10.0), tcp(ProbeStatus::Responding),
         ping(ProbeStatus::Responding, 30.0), tcp(ProbeStatus::Responding),
         ping(ProbeStatus::Error), ping(ProbeStatus::Timeout),
         ping(ProbeStatus::Responding, 20.0), tcp(ProbeStatus::Refused)});
    require(result.validChecks() == 4 && result.errors() == 1 && result.lostChecks() == 1,
            "ICMP sample accounting");
    require(result.lossPercent() == 25.0 && result.meanRtt() == 20.0, "Loss and average");
    require(result.minRtt() == 10.0 && result.maxRtt() == 30.0 && result.p95Rtt() == 30.0,
            "RTT distribution");
    require(result.jitter() == 20.0 && result.currentRtt() == 20.0,
            "Jitter uses adjacent valid ICMP RTT only");
    require(result.services().at(8080).getStatus() == ProbeStatus::Refused,
            "Latest service state");
    const auto missing = HealthEvaluator::evaluate("127.0.0.1", true, {8080},
                                                  {ping(ProbeStatus::Responding, 10.0),
                                                   tcp(ProbeStatus::Responding),
                                                   ping(ProbeStatus::Timeout)}, 1);
    require(missing.services().empty() && missing.lossPercent() == 100.0,
            "Never reuse stale TCP from a prior cycle");
    require(HealthEvaluator::evaluate("127.0.0.1", true, {}, {ping(ProbeStatus::Error)})
                .lossPercent() < 0.0,
            "No valid samples is N/A, not zero loss");
}

void waitFor(const std::atomic<int>& counter, int target) {
    const auto deadline = std::chrono::steady_clock::now() + 4s;
    while (counter.load() < target && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(5ms);
    }
    require(counter.load() >= target, "Timed out waiting for scheduler");
}

void schedulerCases() {
    std::atomic<int> count{0};
    std::atomic<int> concurrent{0};
    std::atomic<bool> overlap{false};
    nethealth::MonitoringScheduler scheduler;
    scheduler.start(10ms, [&]() {
        if (concurrent.fetch_add(1) != 0) {
            overlap.store(true);
        }
        std::this_thread::sleep_for(25ms);
        concurrent.fetch_sub(1);
        ++count;
    });
    waitFor(count, 3);
    scheduler.stop();
    const int stopped = count.load();
    std::this_thread::sleep_for(50ms);
    require(!scheduler.running() && count.load() == stopped && !overlap.load(),
            "No overlap; no callbacks after stop");
    scheduler.start(10ms, [&]() {
        ++count;
        throw std::runtime_error("fixture error");
    });
    waitFor(count, stopped + 2);
    scheduler.stop();
    require(scheduler.lastError() == "fixture error" && scheduler.ticks() >= 2,
            "Callback exceptions are reported; scheduler can restart");
}

// Only this test-owned listening socket is contacted, on loopback.
class LoopbackListener {
private:
#if defined(_WIN32)
    SOCKET socket_ = INVALID_SOCKET;
    bool started_ = false;
#else
    int socket_ = -1;
#endif
    std::uint16_t port_ = 0;

    void release() noexcept {
#if defined(_WIN32)
        if (socket_ != INVALID_SOCKET) {
            closesocket(socket_);
            socket_ = INVALID_SOCKET;
        }
        if (started_) {
            WSACleanup();
            started_ = false;
        }
#else
        if (socket_ >= 0) {
            close(socket_);
            socket_ = -1;
        }
#endif
    }

public:
    LoopbackListener() {
        try {
#if defined(_WIN32)
            WSADATA data{};
            require(WSAStartup(MAKEWORD(2, 2), &data) == 0, "Winsock startup");
            started_ = true;
            socket_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            require(socket_ != INVALID_SOCKET, "Create test listener");
#else
            socket_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            require(socket_ >= 0, "Create test listener");
#endif
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = 0;
            require(bind(socket_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0,
                    "Bind loopback listener");
            require(listen(socket_, 16) == 0, "Listen loopback");
#if defined(_WIN32)
            int length = sizeof(addr);
#else
            socklen_t length = sizeof(addr);
#endif
            require(getsockname(socket_, reinterpret_cast<sockaddr*>(&addr), &length) == 0,
                    "Read test port");
            port_ = ntohs(addr.sin_port);
            require(port_ != 0, "Kernel assigned a test port");
        } catch (...) {
            release();
            throw;
        }
    }
    ~LoopbackListener() { release(); }
    LoopbackListener(const LoopbackListener&) = delete;
    LoopbackListener& operator=(const LoopbackListener&) = delete;
    std::uint16_t port() const { return port_; }
};

void realLoopback() {
    LoopbackListener listener;
    TcpPortMonitor monitor(500);
    std::atomic<int> count{0};
    std::atomic<int> successful{0};
    nethealth::MonitoringScheduler scheduler;
    scheduler.start(30ms, [&]() {
        if (count.load() >= 3) {
            return;
        }
        const auto sample = monitor.check(Target("127.0.0.1", listener.port(), Protocol::Tcp, 500));
        if (sample.isResponding() && sample.hasValidRtt() &&
            HealthEvaluator::hostAlertSample(ping(ProbeStatus::Timeout), {listener.port()},
                                             {sample}).isResponding()) {
            ++successful;
            std::cout << "Real TCP loopback RTT: " << sample.getRttMs() << " ms\n";
        }
        ++count;
    });
    waitFor(count, 3);
    scheduler.stop();
    require(successful.load() == 3, "All three real TCP probes must succeed");
    require(monitor.check(Target("127.0.0.1", 0, Protocol::Tcp, 500)).getStatus() == ProbeStatus::Error,
            "Invalid port handled without connection");
}

} // namespace

int main(int argc, char** argv) {
    try {
        require(argc == 2, "Pass a test case");
        const std::string name = argv[1];
        if (name == "health") {
            healthCases();
        } else if (name == "metrics") {
            metricCases();
        } else if (name == "scheduler") {
            schedulerCases();
        } else if (name == "loopback") {
            realLoopback();
        } else {
            throw std::runtime_error("Unknown case");
        }
        std::cout << name << " PASS\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << ex.what() << '\n';
        return 1;
    }
}
