
#include "core/AppState.h"

#include <exception>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

using namespace netmonitor;

namespace {

// Kiểm tra điều kiện, kể cả trong bản Release.
void Require(bool condition, const std::string& message) {
    if (!condition) {
        throw std::runtime_error("TEST FAILED: " + message);
    }
}

// Xác nhận lời gọi phải phát sinh invalid_argument.
template <typename Action>
void ExpectInvalidArgument(Action&& action, const std::string& name) {
    bool rejected = false;

    try {
        std::forward<Action>(action)();
    }
    catch (const std::invalid_argument&) {
        rejected = true;
    }

    Require(rejected, name + " must throw std::invalid_argument");
}

} // namespace

int main() {
    try {
        AppState state;

        // TEST 1: Thêm thiết bị và kiểm tra trạng thái ban đầu.
        const auto device = state.AddDevice(
            "Lab",
            "192.0.2.5",
            {22, 443},
            true,
            "Test"
        );

        const int id = device.getId();
        const std::string ip = device.getIpv4();

        const auto initial = state.Snapshot();

        Require(initial.devices.size() == 1,
                "Device must be added");

        Require(
            initial.devices[0].runtime.pingStatus ==
                ProbeStatus::NotChecked,
            "Initial status must be NotChecked"
        );

        Require(
            !initial.devices[0].runtime.latencyMs.has_value(),
            "New device must not have RTT"
        );

        Require(
            initial.devices[0].runtime.consecutiveNoReply == 0,
            "Initial NoReply counter must be zero"
        );

        // TEST 2: Ping phản hồi thành công với RTT = 12 ms.
        Require(
            state.SetPingResult(
                id, ip,
                ProbeStatus::Responsive,
                12, "2026-12-08"
            ),
            "Responsive update must succeed"
        );

        const auto first = state.Snapshot();

        Require(
            first.devices[0].runtime.pingStatus ==
                ProbeStatus::Responsive,
            "Expected Responsive status"
        );

        Require(
            first.devices[0].runtime.latencyMs.has_value() &&
            *first.devices[0].runtime.latencyMs == 12,
            "RTT must equal 12 ms"
        );

        Require(
            first.devices[0].runtime.lastChecked == "2026-12-08",
            "Timestamp must be saved"
        );

        // TEST 3: Ba lần không phản hồi liên tiếp.
        for (int i = 0; i < 3; ++i) {
            Require(
                state.SetPingResult(
                    id, ip,
                    ProbeStatus::NoReply,
                    std::nullopt,
                    "timeout"
                ),
                "NoReply update must succeed"
            );
        }

        const auto noReply = state.Snapshot();

        Require(
            noReply.devices[0].runtime.pingStatus ==
                ProbeStatus::NoReply,
            "Status must be NoReply"
        );

        Require(
            noReply.devices[0].runtime.consecutiveNoReply == 3,
            "Expected three consecutive NoReply results"
        );

        Require(
            !noReply.devices[0].runtime.latencyMs.has_value(),
            "NoReply must not contain RTT"
        );

        // TEST 4: Lỗi quyền truy cập hoặc lỗi phép đo.
        Require(
            state.SetPingResult(
                id, ip,
                ProbeStatus::Error,
                std::nullopt,
                "permission issue"
            ),
            "Error update must succeed"
        );

        const auto afterError = state.Snapshot();

        Require(
            afterError.devices[0].runtime.pingStatus ==
                ProbeStatus::Error,
            "Expected Error status"
        );

        Require(
            afterError.devices[0].runtime.consecutiveNoReply == 0,
            "Error must reset NoReply counter"
        );

        // TEST 5: Từ chối dữ liệu không hợp lệ.
        ExpectInvalidArgument(
            [&] {
                (void)state.SetPingResult(
                    id, ip, ProbeStatus::NoReply, 0, "bad"
                );
            },
            "NoReply with RTT"
        );

        ExpectInvalidArgument(
            [&] {
                (void)state.SetPingResult(
                    id, ip, ProbeStatus::Error, 0, "bad"
                );
            },
            "Error with RTT"
        );

        ExpectInvalidArgument(
            [&] {
                (void)state.SetPingResult(
                    id, ip, ProbeStatus::Responsive,
                    std::nullopt, "bad"
                );
            },
            "Responsive without RTT"
        );

        ExpectInvalidArgument(
            [&] {
                (void)state.SetPingResult(
                    id, ip, ProbeStatus::Responsive, -1, "bad"
                );
            },
            "Negative RTT"
        );

        ExpectInvalidArgument(
            [&] {
                (void)state.SetPingResult(
                    id, ip, ProbeStatus::NotChecked,
                    std::nullopt, "bad"
                );
            },
            "NotChecked as completed probe"
        );

        // Dữ liệu sai không được ghi đè trạng thái hiện tại.
        const auto afterInvalid = state.Snapshot();

        Require(
            afterInvalid.devices[0].runtime.pingStatus ==
                ProbeStatus::Error,
            "Invalid result changed stored status"
        );

        Require(
            afterInvalid.devices[0].runtime.consecutiveNoReply == 0,
            "Invalid result changed counter"
        );

        // TEST 6: Từ chối ID hoặc IP không đúng.
        Require(
            !state.SetPingResult(
                id + 100, ip,
                ProbeStatus::Responsive, 5, "unknown"
            ),
            "Unknown ID must be rejected"
        );

        Require(
            !state.SetPingResult(
                id, "192.0.2.99",
                ProbeStatus::Responsive, 5, "stale"
            ),
            "Mismatched IP must be rejected"
        );

        // TEST 7: Khi đổi IP, kết quả cũ phải bị loại bỏ.
        Require(
            state.UpdateDevice(
                id, "Lab", "192.0.2.6",
                {22, 443}, true, "Test"
            ),
            "IP update must succeed"
        );

        const auto changed = state.Snapshot();

        Require(
            changed.devices[0].runtime.pingStatus ==
                ProbeStatus::NotChecked,
            "IP change must reset status"
        );

        Require(
            !changed.devices[0].runtime.latencyMs.has_value(),
            "IP change must reset RTT"
        );

        Require(
            !state.SetPingResult(
                id, ip,
                ProbeStatus::Responsive, 1, "late"
            ),
            "Late result from previous IP must be rejected"
        );

        // TEST 8: RTT bằng 0 vẫn là giá trị hợp lệ.
        Require(
            state.SetPingResult(
                id, "192.0.2.6",
                ProbeStatus::Responsive, 0, "ok"
            ),
            "Zero RTT must be accepted"
        );

        Require(
            state.Snapshot().devices[0].runtime.latencyMs.value() == 0,
            "Zero RTT must be preserved"
        );

        // TEST 9: Xóa thiết bị và từ chối kết quả đến muộn.
        Require(
            state.DeleteDevice(id),
            "Device deletion must succeed"
        );

        Require(
            state.Snapshot().devices.empty(),
            "Device list must be empty"
        );

        Require(
            !state.SetPingResult(
                id, "192.0.2.6",
                ProbeStatus::Responsive,
                10, "late-after-delete"
            ),
            "Result for deleted device must be rejected"
        );

        std::cout
            << "PASS: AppState simulated Ping contract "
            << "(9 scenarios)\n";

        return 0;
    }
    catch (const std::exception& ex) {
        std::cerr << ex.what() << '\n';
        return 1;
    }
}
