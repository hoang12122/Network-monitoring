#include "SimulationMonitor.h"

#include "Types.h"

#include <chrono>
#include <thread>

// Khong goi mang that. check() chi tra ve ket qua da duoc cau hinh truoc
// (qua setResponseForIp / setResponseForTarget / enqueueResponse), giup
// Dashboard va AlertManager co du lieu on dinh de kiem thu ma khong can
// mang lab that. Dung std::mutex vi ham co the duoc goi dong thoi tu
// nhieu luong khi LANScanner/PortScanner chay song song tren nhieu target.
//
// Thu tu uu tien khi tra loi check():
//   1. Hang doi rieng cho IP (enqueueResponse) - lay ra va xoa dan, giup
//      mo phong mot thiet bi doi trang thai qua nhieu chu ky lien tiep.
//   2. Quy tac rieng cho ca (IP, port) (setResponseForTarget).
//   3. Quy tac chung cho ca IP (setResponseForIp).
//   4. Neu khong co quy tac nao khop: NoReply kem ghi chu ro rang.

void SimulationMonitor::setResponseForIp(const std::string& ipAddress, const ProbeResult& result) {
    std::lock_guard<std::mutex> lock(mutex_);
    ipRules_[ipAddress] = result;
}

void SimulationMonitor::setResponseForTarget(const std::string& ipAddress, std::uint16_t port,
                                             const ProbeResult& result) {
    std::lock_guard<std::mutex> lock(mutex_);
    targetRules_[{ipAddress, port}] = result;
}

void SimulationMonitor::enqueueResponse(const std::string& ipAddress, const ProbeResult& result) {
    std::lock_guard<std::mutex> lock(mutex_);
    queuedResponses_[ipAddress].push_back(result);
}

void SimulationMonitor::setSimulatedDelayMs(int delayMs) {
    std::lock_guard<std::mutex> lock(mutex_);
    simulatedDelayMs_ = delayMs > 0 ? delayMs : 0;
}

void SimulationMonitor::clearRules() {
    std::lock_guard<std::mutex> lock(mutex_);
    ipRules_.clear();
    targetRules_.clear();
    queuedResponses_.clear();
    simulatedDelayMs_ = 0;
}

ProbeResult SimulationMonitor::check(const Target& target) {
    ProbeResult matched(target.getIpAddress(), target.getPort(), target.getProtocol(),
                        ProbeStatus::NoReply, -1.0, "",
                        "Chua co quy tac gia lap duoc cau hinh cho muc tieu nay");
    int delayMs = 0;

    {
        std::lock_guard<std::mutex> lock(mutex_);
        delayMs = simulatedDelayMs_;

        const auto queuedIt = queuedResponses_.find(target.getIpAddress());
        if (queuedIt != queuedResponses_.end() && !queuedIt->second.empty()) {
            matched = queuedIt->second.front();
            queuedIt->second.pop_front();
        } else {
            const auto targetIt = targetRules_.find({target.getIpAddress(), target.getPort()});
            if (targetIt != targetRules_.end()) {
                matched = targetIt->second;
            } else {
                const auto ipIt = ipRules_.find(target.getIpAddress());
                if (ipIt != ipRules_.end()) {
                    matched = ipIt->second;
                }
            }
        }
    }

    if (delayMs > 0) {
        std::this_thread::sleep_for(std::chrono::milliseconds(delayMs));
    }

    // Luon dong bo lai IP/port/protocol/thoi gian theo dung target vua
    // duoc hoi, du ket qua la lay tu quy tac nao, de tranh du lieu gia
    // lap cu (vd nhap sai port khi cau hinh rule) lam sai lech ProbeResult.
    matched.setIpAddress(target.getIpAddress());
    matched.setPort(target.getPort());
    matched.setProtocol(target.getProtocol());
    matched.setTimestamp(currentIsoTimestamp());
    return matched;
}

std::string SimulationMonitor::name() const {
    return "SimulationMonitor";
}
