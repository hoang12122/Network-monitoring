#include "eye_horus/Workflow.h"
#include "eye_horus/ToolAdvisor.h"

#include <algorithm>

namespace eyehorus {
namespace {
constexpr FlowStage kStages[] = {FlowStage::Collect, FlowStage::Detect, FlowStage::Assess,
                                 FlowStage::Respond, FlowStage::Advise};
constexpr const char* kLevels[] = {"info", "low", "medium", "high", "critical"};
} // namespace

const char* Workflow::stageId(FlowStage stage) {
    static constexpr const char* ids[] = {"collect", "detect", "assess", "respond", "advise"};
    return ids[static_cast<std::size_t>(stage)];
}
std::string Workflow::stageName(FlowStage stage, bool vi) {
    static constexpr const char* inVi[] = {"Thu thập", "Phát hiện", "Đánh giá lỗ hổng",
                                           "Điều tra, phản ứng", "Trợ lý, tư vấn"};
    static constexpr const char* inEn[] = {"Collect", "Detect", "Assess weaknesses",
                                           "Investigate, respond", "Assistant, advice"};
    return (vi ? inVi : inEn)[static_cast<std::size_t>(stage)];
}
Workflow::Workflow(const std::vector<LinkedAsset>& assets, const std::vector<SocCase>& cases,
                   WorkflowState state)
    : state_(std::move(state)) {
    for (const auto& asset : assets) {
        FlowTask task;
        task.asset = asset.id;
        task.name = asset.name.empty() ? asset.id : asset.name;
        task.address = asset.address;
        const auto item = std::find_if(cases.begin(), cases.end(), [&](const auto& one) {
            return one.open() && one.asset == asset.id;
        });
        const bool scanned = asset.sources.count("scan") != 0;
        const bool local = !asset.address.empty() && ToolAdvisor::localAddress(asset.address);
        if (item != cases.end()) {
            task.caseId = item->id;
            task.severity = item->severity;
            unsigned most = 0;
            for (const auto& receipt : item->receipts)
                if (!receipt.proof.empty() && (task.proof.empty() || receipt.points > most)) {
                    most = receipt.points;
                    task.proof = receipt.proof;
                }
            // An attack is worth a scan only after somebody started to look at it.
            if (item->verdict != CaseVerdict::Outage && item->status == CaseStatus::Investigating &&
                !scanned && local) {
                task.stage = FlowStage::Assess;
                task.action = "scan";
                task.vi = item->id + " đang điều tra mà máy chưa quét: quét để biết kẻ tấn công có "
                                     "thể vào bằng đường nào";
                task.en = item->id + " is under investigation and the device was never scanned: "
                                     "scan it to see how an attacker could get in";
            } else {
                task.stage = FlowStage::Respond;
                task.action = "case";
                task.vi = item->id + ": " + item->titleVi();
                task.en = item->id + ": " + item->titleEn();
            }
            tasks_.push_back(task);
            continue;
        }
        const auto worst =
            std::max_element(asset.findings.begin(), asset.findings.end(),
                             [](const auto& a, const auto& b) { return a.severity < b.severity; });
        if (worst != asset.findings.end() && worst->severity >= Severity::High) {
            task.stage = FlowStage::Advise;
            task.action = "fix";
            task.severity = worst->severity;
            task.proof = worst->proof();
            task.vi = "Vá lỗ hổng: " + worst->name + ". Sau đó quét lại để xác nhận";
            task.en = "Fix the weakness: " + worst->name + ". Then scan again to confirm";
        } else if (asset.managed && !scanned && local && asset.state == HostState::Up) {
            task.stage = FlowStage::Assess;
            task.action = "scan";
            task.vi = "Chưa quét lỗ hổng lần nào";
            task.en = "Never scanned for weaknesses";
        } else if (!asset.managed && !asset.self && local) {
            task.stage = FlowStage::Collect;
            task.action = "monitor";
            task.vi = "Có trong mạng nhưng Eye Horus chưa giám sát: kiểm tra đây là máy của ai";
            task.en = "In the network but not monitored by Eye Horus: find out whose it is";
        } else {
            continue;
        }
        tasks_.push_back(task);
    }
    std::stable_sort(tasks_.begin(), tasks_.end(), [](const auto& a, const auto& b) {
        return std::make_pair(a.severity, a.stage) > std::make_pair(b.severity, b.stage);
    });
}
std::vector<FlowPart> Workflow::parts(FlowStage stage) const {
    using S = FlowPart::State;
    std::vector<FlowPart> out;
    const auto add = [&](const std::string& vi, const std::string& en, const std::string& page,
                         bool on) { out.push_back({vi, en, page, on ? S::On : S::Off}); };
    const auto system = [&](const char* id) {
        const auto title = HubClients::find(id)->title;
        add(title, title, "hub", state_.connected.count(id) != 0);
        if (state_.failing.count(id))
            out.back().state = S::Failing;
    };
    switch (stage) {
        case FlowStage::Collect:
            add("Ping, cổng dịch vụ", "Ping, service ports", "devices", true);
            add("SNMP, sơ đồ mạng", "SNMP, network map", "map", state_.snmp);
            for (const char* id : {"zabbix", "prometheus", "checkmk", "opmanager"})
                system(id);
            break;
        case FlowStage::Detect:
            add("Cảnh báo của Eye Horus", "Alerts of Eye Horus", "alerts", true);
            add("Nhật ký bảo mật (SIEM), dấu hiệu tấn công tự động",
                "Security log (SIEM), signs of automated attacks", "siem", state_.siem);
            add("Truy vết ransomware trong mạng", "Ransomware trace in the network", "ransom",
                true);
            for (const char* id : {"elastic", "aisoc"})
                system(id);
            break;
        case FlowStage::Assess:
            add("Phạm vi được phép, nhật ký ai quét gì",
                "Authorised scope, log of who scanned what", "scope", true);
            add("Quét bằng nmap, naabu, nuclei", "Scans with nmap, naabu, nuclei", "assess",
                state_.scanner);
            add("OASM", "OASM", "investigate", state_.oasm);
            add("Zero Trust", "Zero Trust", "assess", true);
            break;
        case FlowStage::Respond:
            add("Vụ việc: gộp, phân loại, lịch sử", "Cases: joined, judged, recorded", "soc", true);
            add("Các bước xử lý, hồ sơ sự cố", "Response steps, incident dossier", "investigate",
                true);
            break;
        case FlowStage::Advise:
            add("Gợi ý theo quy tắc, danh mục công cụ", "Advice by rules, tool catalogue",
                "advisor", true);
            break;
    }
    return out;
}
void Workflow::write(Json& json) const {
    static constexpr const char* states[] = {"on", "off", "failing"};
    json.key("stages").open('[');
    for (const auto stage : kStages) {
        json.open('{').field("id", stageId(stage)).field("vi", stageName(stage, true));
        json.field("en", stageName(stage, false));
        json.field("waiting", std::count_if(tasks_.begin(), tasks_.end(),
                                            [&](const auto& task) { return task.stage == stage; }));
        json.key("parts").open('[');
        for (const auto& part : parts(stage))
            json.open('{')
                .field("vi", part.titleVi)
                .field("en", part.titleEn)
                .field("page", part.page)
                .field("state", states[static_cast<std::size_t>(part.state)])
                .close('}');
        json.close(']').close('}');
    }
    json.close(']').key("tasks").open('[');
    for (const auto& task : tasks_) {
        json.open('{')
            .field("stage", stageId(task.stage))
            .field("action", task.action)
            .field("asset", task.asset)
            .field("name", task.name)
            .field("address", task.address)
            .field("case", task.caseId)
            .field("vi", task.vi)
            .field("en", task.en)
            .field("severity", kLevels[static_cast<std::size_t>(task.severity)]);
        task.proof.write(json.key("proof"));
        json.close('}');
    }
    json.close(']');
}
} // namespace eyehorus
