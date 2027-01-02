// eye_horus --hub: other monitoring systems, and what they say together about each device.
#include "AppController.h"
#include "eye_horus/MonitorHub.h"

#include <ctime>
#include <iostream>
#include <string>
#include <vector>

using namespace eyehorus;
namespace {
void help() {
    std::cout
        << "Eye Horus 2.0.0 RC15 - liên kết các hệ giám sát / monitoring systems joined\n"
           "  --hub systems [data]   Hệ nào đã nối, cần đặt gì để nối / what is connected\n"
           "  --hub assets [data]    Mọi thiết bị, rủi ro cao nhất trước, kèm lý do\n"
           "  --hub map [data]       Sơ đồ tự dựng, dạng cây / the map as a tree\n"
           "  --hub csv [data]       Danh mục tài sản dạng CSV / asset inventory as CSV\n"
           "  --hub events [data]    Cuộc tấn công đang mở trong nhật ký bảo mật / open attacks\n"
           "  --hub baseline [data]  Đã học được gì về mạng của bạn / what was learned\n"
           "  --hub next [data]      Việc cần làm tiếp cho từng máy / what to do next\n"
           "  --hub cases [data]     Vụ việc đang mở, kèm bằng chứng / open cases with evidence\n"
           "  --hub metrics [data]   Số liệu cho Prometheus, một lần / metrics, once\n"
           "  Thêm --en để đọc tiếng Anh / add --en for English.\n"
           "  Zabbix, Checkmk, AiSOC và các hệ khác chỉ được đọc.\n"
           "  Hướng dẫn / guide: docs/INTEGRATIONS_VI.md\n";
}
void systems(MonitorHub& hub, bool vi) {
    const auto readings = hub.readings();
    for (const auto& system : HubClients::systems()) {
        std::cout << system.title << ": " << (vi ? system.roleVi : system.roleEn) << '\n';
        const HubReading* found = nullptr;
        for (const auto& reading : readings)
            if (reading.system == system.id)
                found = &reading;
        if (!found) {
            std::cout << (vi ? "  Chưa nối. Cần: " : "  Not connected. Needs: ");
            for (const auto& field : system.fields)
                std::cout << field.name
                          << (field.optional ? (vi ? " (tùy chọn) " : " (optional) ") : " ");
            std::cout << '\n';
        } else if (!found->error.empty()) {
            std::cout << (vi ? "  Lỗi: " : "  Error: ") << found->error << '\n';
        } else {
            std::cout << "  " << found->hosts.size() << (vi ? " thiết bị, " : " devices, ")
                      << found->problems.size() << (vi ? " cảnh báo đang mở" : " open alerts")
                      << (found->complete ? ""
                          : vi            ? " (chưa đọc hết)"
                                          : " (not all were read)")
                      << '\n';
        }
    }
}
void events(MonitorHub& hub, bool vi) {
    const auto time = static_cast<std::uint64_t>(std::time(nullptr));
    const auto open = hub.siem().open(time);
    for (const auto& item : open) {
        std::cout << "[" << item.rule << "] " << (item.address.empty() ? item.host : item.address)
                  << "  " << (vi ? item.textVi : item.textEn) << "\n     - "
                  << (vi ? "Tin cậy " : "Confidence ") << item.confidence
                  << (item.whyEn.empty() ? "%" : "%: ") << (vi ? item.whyVi : item.whyEn)
                  << "\n     - " << (vi ? item.adviceVi : item.adviceEn) << '\n';
        for (const auto& line : item.lines)
            std::cout << "     " << Proof::clock(line.time) << "  " << Proof::clean(line.text)
                      << '\n';
    }
    if (open.empty())
        std::cout
            << (vi ? "Không có cuộc tấn công nào đang mở. Nhật ký chỉ được nhận khi giao diện "
                     "đang chạy và phần này đã bật.\n"
                   : "No open attack. Logs are received only while the graphical interface "
                     "runs and this part is on.\n");
}
void baseline(MonitorHub& hub, bool vi) {
    const auto known = hub.siem().baseline();
    if (known.learning())
        std::cout << (vi ? "Đang học: " : "Learning: ") << known.seenDays() << "/" << known.days()
                  << (vi ? " ngày có nhật ký.\n" : " days with logs.\n");
    else if (!known.ready())
        std::cout << (vi ? "Chưa học nền. Bật ở trang Nhật ký bảo mật, phần Học nền.\n"
                         : "No baseline yet. Start it on the Security log page.\n");
    const auto list = [](const char* title, const Baseline::Habits& habits) {
        if (!habits.empty())
            std::cout << title << '\n';
        for (const auto& item : habits) {
            const auto parts = Baseline::parts(item.first);
            if (parts[0] == "feed" || parts[0] == "logins" || item.first.rfind("repeat:", 0) == 0)
                continue;
            std::cout << "  [" << parts[0] << "] " << parts[1] << (parts[1].empty() ? "" : " -> ")
                      << parts[2] << (parts[3].empty() ? "" : "  ") << parts[3] << "  max "
                      << item.second.peak;
            if (item.second.days)
                std::cout << ", " << item.second.days << "d";
            std::cout << '\n';
        }
    };
    list(vi ? "Đã học:" : "Learned:", known.habits());
    list(vi ? "Bạn coi là bình thường:" : "Accepted by you:", known.approved());
    Baseline::Habits repeated;
    for (const auto& name : known.repeated())
        repeated[name].peak = known.repeatedPeak(name);
    list(vi ? "Lặp lại nhiều ngày, cần bạn xem:" : "Came back on several days, please check:",
         repeated);
}
std::string nameOf(const LinkedAsset& asset) {
    return asset.name.empty() || asset.name == asset.address
               ? asset.id
               : asset.name + (asset.address.empty() ? "" : " (" + asset.address + ")");
}
void assets(const AssetGraph& graph, bool vi) {
    for (const auto& asset : graph.assets()) {
        std::cout << '[' << asset.risk << "] " << nameOf(asset) << "  "
                  << AssetGraph::stateName(asset.state) << "  {";
        const char* gap = "";
        for (const auto& source : asset.sources) {
            std::cout << gap << source;
            gap = ", ";
        }
        std::cout << "}\n";
        for (const auto& reason : asset.reasons)
            std::cout << "     - " << (vi ? reason.vi : reason.en) << '\n'
                      << (reason.proof.empty() ? "" : "         " + reason.proof.text(vi) + "\n");
    }
}
void next(const Workflow& flow, bool vi) {
    for (const auto& task : flow.tasks())
        std::cout << '[' << Workflow::stageName(task.stage, vi) << "] " << task.name
                  << (task.address.empty() || task.address == task.name ? ""
                                                                        : " (" + task.address + ")")
                  << ": " << (vi ? task.vi : task.en) << '\n'
                  << (task.proof.empty() ? "" : "     " + task.proof.text(vi) + "\n");
    if (flow.tasks().empty())
        std::cout << (vi ? "Không có việc nào cần làm.\n" : "Nothing to do.\n");
}
void cases(MonitorHub& hub, bool vi) {
    bool any = false;
    for (const auto& item : hub.desk().cases())
        if (item.open()) {
            any = true;
            std::cout << SocDesk::report(item, vi) << '\n';
        }
    if (!any)
        std::cout << (vi ? "Không có vụ nào đang mở. Vụ việc được lập khi giao diện đang chạy.\n"
                         : "No open case. Cases are made while the graphical interface runs.\n");
}
void branch(const AssetGraph& graph, const std::string& id, std::size_t depth) {
    for (const auto& asset : graph.assets())
        if (asset.id == id)
            std::cout << std::string(depth * 2, ' ') << nameOf(asset) << "  "
                      << AssetGraph::stateName(asset.state) << '\n';
    for (const auto& edge : graph.edges())
        if (edge.from == id)
            branch(graph, edge.to, depth + 1);
}
} // namespace

int eyeHorusHubMain(int argc, char** argv) {
    std::vector<std::string> args(argv + 1, argv + argc);
    bool vi = true;
    if (!args.empty() && args.back() == "--en") {
        vi = false;
        args.pop_back();
    }
    const std::string mode = args.empty() ? "--help" : args[0];
    if (mode == "--help" || mode == "-h" || mode == "help") {
        help();
        return 0;
    }
    if (args.size() > 2 || (mode != "systems" && mode != "assets" && mode != "map" &&
                            mode != "csv" && mode != "metrics" && mode != "events" &&
                            mode != "next" && mode != "cases" && mode != "baseline")) {
        help();
        return 2;
    }
    AppController controller(args.size() == 2 ? args[1] : "data");
    controller.loadInitialData();
    MonitorHub hub(controller);
    if (mode == "events") {
        events(hub, vi);
        return 0;
    }
    if (mode == "baseline") {
        baseline(hub, vi);
        return 0;
    }
    if (mode == "cases") {
        cases(hub, vi);
        return 0;
    }
    hub.refresh();
    for (const auto& reading : hub.readings())
        if (!reading.error.empty() && mode != "systems")
            std::cerr << reading.system << ": " << reading.error << '\n';
    if (mode == "systems")
        systems(hub, vi);
    else if (mode == "assets")
        assets(hub.graph(), vi);
    else if (mode == "next")
        next(hub.flow(hub.graph()), vi);
    else if (mode == "map")
        branch(hub.graph(), "127.0.0.1", 0);
    else if (mode == "csv")
        std::cout << hub.graph().csv();
    else
        std::cout << hub.metrics();
    return 0;
}
