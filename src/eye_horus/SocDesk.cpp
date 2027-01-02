#include "eye_horus/SocDesk.h"
#include "JsonReader.h"
#include "eye_horus/LocalPrograms.h"

#include <algorithm>
#include <charconv>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <regex>
#include <stdexcept>

namespace eyehorus {
namespace {
using netops::JsonValue;
constexpr const char* kLevels[] = {"info", "low", "medium", "high", "critical"};
constexpr const char* kLevelsVi[] = {"thông tin", "thấp", "trung bình", "cao", "nghiêm trọng"};
constexpr const char* kStatus[] = {"new", "investigating", "contained", "resolved", "closed"};
constexpr const char* kStatusVi[] = {"mới", "đang điều tra", "đã cô lập", "đã xử lý", "đã đóng"};
constexpr const char* kVerdicts[] = {"attack", "unsure", "weak", "outage"};
constexpr const char* kVerdictsVi[] = {"nhiều khả năng là tấn công thật", "cần người xem",
                                       "dấu hiệu yếu", "sự cố vận hành, chưa thấy tấn công"};
constexpr const char* kVerdictsEn[] = {"most likely a real attack", "a person has to look",
                                       "weak signs", "an outage, no sign of an attack"};
constexpr unsigned kAttack = 60, kUnsure = 25; // points
constexpr std::uint64_t kQuiet = 600;          // seconds without an alert
constexpr std::size_t kHistory = 200, kAlerts = 200;

template <typename Names> std::size_t indexOf(const Names& names, const std::string& name) {
    return static_cast<std::size_t>(std::find(std::begin(names), std::end(names), name) -
                                    std::begin(names));
}
// "3 ports" and "4 ports" are the same alert that grows.
std::string keyOf(const HubProblem& problem) {
    auto key = problem.source + "|" + problem.text;
    key.erase(std::remove_if(key.begin(), key.end(), [](char c) { return c >= '0' && c <= '9'; }),
              key.end());
    return key;
}
std::string joined(const std::set<std::string>& items) {
    std::string out;
    for (const auto& item : items)
        out += (out.empty() ? "" : ", ") + item;
    return out;
}
std::string sourceTitle(const std::string& source) {
    if (source == "eye-horus")
        return "Eye Horus";
    if (source == "siem")
        return "SIEM";
    if (source == "ransomware")
        return "Ransomware";
    if (source == "snmp")
        return "SNMP";
    const auto* system = HubClients::find(source);
    return system ? system->title : source;
}
std::uint64_t number(const JsonValue& item, const std::string& name) {
    std::uint64_t value = 0;
    if (const auto* field = item.field(name))
        std::from_chars(field->text.data(), field->text.data() + field->text.size(), value);
    return value;
}
bool flag(const JsonValue& item, const std::string& name) {
    const auto* field = item.field(name);
    return field && field->text == "true";
}
const std::vector<JsonValue>& list(const JsonValue& item, const char* name) {
    static const std::vector<JsonValue> none;
    const auto* field = item.field(name);
    return field ? field->items : none;
}
std::string cut(const std::string& text, std::size_t most) {
    auto out = netops::printableText(text);
    if (out.size() > most) {
        while (most > 0 && (static_cast<unsigned char>(out[most]) & 0xc0U) == 0x80U)
            --most; // not inside a character
        out.resize(most);
    }
    return out;
}
} // namespace

// --- One case ---

AttackTechnique SocDesk::technique(const std::string& id) {
    static const std::vector<AttackTechnique> known{
        {"T1595", "Active Scanning", "Trinh sát", "Reconnaissance", 1},
        {"T1046", "Network Service Discovery", "Dò tìm", "Discovery", 7},
        {"T1190", "Exploit Public-Facing Application", "Xâm nhập ban đầu", "Initial Access", 2},
        {"T1566", "Phishing", "Xâm nhập ban đầu", "Initial Access", 2},
        {"T1078", "Valid Accounts", "Xâm nhập ban đầu", "Initial Access", 2},
        {"T1133", "External Remote Services", "Xâm nhập ban đầu", "Initial Access", 2},
        {"T1059", "Command and Scripting Interpreter", "Chạy mã", "Execution", 3},
        {"T1053", "Scheduled Task/Job", "Bám trụ", "Persistence", 4},
        {"T1136", "Create Account", "Bám trụ", "Persistence", 4},
        {"T1505", "Server Software Component", "Bám trụ", "Persistence", 4},
        {"T1548", "Abuse Elevation Control Mechanism", "Leo thang quyền", "Privilege Escalation",
         5},
        {"T1068", "Exploitation for Privilege Escalation", "Leo thang quyền",
         "Privilege Escalation", 5},
        {"T1110", "Brute Force", "Lấy thông tin đăng nhập", "Credential Access", 6},
        {"T1003", "OS Credential Dumping", "Lấy thông tin đăng nhập", "Credential Access", 6},
        {"T1021", "Remote Services", "Di chuyển ngang", "Lateral Movement", 8},
        {"T1071", "Application Layer Protocol", "Điều khiển từ xa", "Command and Control", 9},
        {"T1041", "Exfiltration Over C2 Channel", "Lấy dữ liệu ra ngoài", "Exfiltration", 10},
        {"T1567", "Exfiltration Over Web Service", "Lấy dữ liệu ra ngoài", "Exfiltration", 10},
        {"T1486", "Data Encrypted for Impact", "Phá hoại", "Impact", 11}};
    for (const auto& item : known)
        if (id == item.id || id.rfind(item.id + ".", 0) == 0) {
            auto found = item;
            found.id = id;
            return found;
        }
    AttackTechnique other;
    other.id = id;
    return other;
}
std::vector<AttackTechnique> SocCase::techniques() const {
    std::set<std::string> known;
    for (const auto& alert : alerts)
        known.insert(alert.second.techniques.begin(), alert.second.techniques.end());
    std::vector<AttackTechnique> out;
    for (const auto& number : known)
        out.push_back(SocDesk::technique(number));
    std::stable_sort(out.begin(), out.end(),
                     [](const auto& a, const auto& b) { return a.stage < b.stage; });
    return out;
}
namespace {
const CaseAlert* loudest(const SocCase& item) {
    const CaseAlert* out = nullptr;
    for (const auto& alert : item.alerts)
        if (!out || std::make_pair(alert.second.security, alert.second.severity) >
                        std::make_pair(out->security, out->severity))
            out = &alert.second;
    return out;
}
} // namespace
std::string SocCase::titleVi() const {
    const auto* first = loudest(*this);
    return first ? (first->textVi.empty() ? first->textEn : first->textVi) : name;
}
std::string SocCase::titleEn() const {
    const auto* first = loudest(*this);
    return first ? first->textEn : name;
}
std::vector<CaseStatus> SocDesk::next(CaseStatus status) {
    using S = CaseStatus;
    switch (status) {
        case S::New:
            return {S::Investigating, S::Resolved};
        case S::Investigating:
            return {S::Contained, S::Resolved};
        case S::Contained:
            return {S::Resolved};
        case S::Resolved:
            return {S::Closed, S::Investigating};
        case S::Closed:
            return {S::Investigating};
    }
    return {};
}
const char* SocDesk::statusName(CaseStatus status) {
    return kStatus[static_cast<std::size_t>(status)];
}
const char* SocDesk::verdictName(CaseVerdict verdict) {
    return kVerdicts[static_cast<std::size_t>(verdict)];
}
const char* SocDesk::statusText(CaseStatus status, bool vi) {
    return vi ? kStatusVi[static_cast<std::size_t>(status)] : statusName(status);
}
const char* SocDesk::verdictText(CaseVerdict verdict, bool vi) {
    const auto index = static_cast<std::size_t>(verdict);
    return vi ? kVerdictsVi[index] : kVerdictsEn[index];
}
std::string SocDesk::sourceName(const std::string& source) {
    return sourceTitle(source);
}
bool SocDesk::securitySource(const std::string& source) {
    return source == "siem" || source == "ransomware" || source == "elastic" || source == "aisoc";
}

// --- From alerts to cases ---

bool SocDesk::worthy(const LinkedAsset& asset) {
    if (!asset.cause.empty())
        return false; // it belongs to the device that broke first
    return asset.state == HostState::Down ||
           std::any_of(asset.problems.begin(), asset.problems.end(), [](const auto& problem) {
               return problem.severity >=
                      (securitySource(problem.source) ? Severity::Medium : Severity::High);
           });
}
// Fixed weights, each with its reason: the same evidence always gives the same verdict.
void SocDesk::weigh(SocCase& item, const LinkedAsset* asset) {
    item.receipts.clear();
    const auto add = [&](unsigned points, const std::string& vi, const std::string& en,
                         const Proof& proof = {}) {
        item.receipts.push_back({points, vi, en, proof});
    };
    const auto proofOf = [](const HubProblem& problem) {
        const auto& text = problem.textVi.empty() ? problem.text : problem.textVi;
        return Proof{sourceTitle(problem.source), problem.since,
                     problem.evidence.empty() ? text : problem.evidence, false};
    };
    std::set<std::string> sources;
    Severity worst = Severity::Info, any = Severity::Info;
    const CaseAlert* first = nullptr;
    for (const auto& alert : item.alerts) {
        any = std::max(any, alert.second.severity);
        // What AiSOC found harmless is Info: shown, but no evidence.
        if (!alert.second.security || alert.second.severity == Severity::Info)
            continue;
        sources.insert(sourceTitle(alert.second.source));
        if (!first || alert.second.severity > worst)
            first = &alert.second;
        worst = std::max(worst, alert.second.severity);
    }
    item.severity = std::max(any, Severity::Low);
    if (sources.empty()) {
        item.verdict = CaseVerdict::Outage;
        item.confidence = 0;
        const auto behind = asset ? asset->affected.size() : 0;
        add(0, "Chỉ có cảnh báo vận hành, không nguồn an ninh nào báo gì",
            "Only operational alerts; no security source reports anything");
        if (behind > 0)
            add(0, "Kéo theo " + std::to_string(behind) + " thiết bị phía sau",
                std::to_string(behind) + " devices behind it are cut off");
        if (asset && asset->state == HostState::Down)
            item.severity = std::max(item.severity, behind > 0 ? Severity::High : Severity::Medium);
        return;
    }
    static constexpr unsigned weight[] = {0, 5, 15, 25, 35};
    const auto level = static_cast<std::size_t>(worst);
    add(weight[level],
        "Cảnh báo an ninh nặng nhất ở mức " + std::string(kLevelsVi[level]) + ", từ " +
            joined(sources),
        "The worst security alert is " + std::string(kLevels[level]) + ", from " + joined(sources),
        {sourceTitle(first->source), first->since,
         first->evidence.empty() ? first->textVi : first->evidence, false});
    if (sources.size() > 1)
        add(20, std::to_string(sources.size()) + " nguồn an ninh độc lập cùng báo về máy này",
            std::to_string(sources.size()) + " independent security sources report this device");
    if (asset) {
        const auto has = [&](bool HubProblem::*what) {
            const auto found = std::find_if(asset->problems.begin(), asset->problems.end(),
                                            [&](const auto& problem) { return problem.*what; });
            return found == asset->problems.end() ? nullptr : &*found;
        };
        if (const auto* one = has(&HubProblem::breach))
            add(40, "Có dấu hiệu đã vào được bên trong", "Signs that somebody already got in",
                proofOf(*one));
        if (const auto* one = has(&HubProblem::confirmed))
            add(30, "AiSOC đã kết luận là tấn công thật", "AiSOC judged it a real attack",
                proofOf(*one));
        if (const auto* one = has(&HubProblem::outgoing))
            add(20, "Chính máy này đang đi tấn công máy khác, có thể đã bị nhiễm",
                "This device attacks others, so it may be infected", proofOf(*one));
        Severity weakness = Severity::Info;
        const OasmFinding* top = nullptr;
        bool exploited = false;
        for (const auto& finding : asset->findings) {
            if (!top || std::make_pair(finding.knownExploited, finding.severity) >
                            std::make_pair(top->knownExploited, top->severity))
                top = &finding;
            weakness = std::max(weakness, finding.severity);
            exploited = exploited || finding.knownExploited;
            item.cves.insert(finding.cves.begin(), finding.cves.end());
        }
        if (exploited || weakness >= Severity::High)
            add(exploited ? 20 : 10,
                exploited ? "Máy có lỗ hổng đang bị khai thác ngoài thực tế"
                          : "Máy có lỗ hổng mức cao trở lên",
                exploited ? "The device has a weakness that is exploited in the wild"
                          : "The device has a weakness of high severity or worse",
                {top->proof().source, top->seen,
                 Proof::clean(top->name, 120) +
                     (top->cves.empty() ? "" : " (" + top->cves.front() + ")") +
                     (top->evidence.empty() ? "" : ": " + top->evidence),
                 false});
    }
    std::set<std::string> vi, en;
    for (const auto& item2 : item.techniques())
        if (item2.stage != 0) {
            vi.insert(item2.tacticVi);
            en.insert(item2.tacticEn);
        }
    if (en.size() > 1)
        add(en.size() > 2 ? 20 : 10,
            std::to_string(en.size()) + " giai đoạn tấn công khác nhau: " + joined(vi),
            std::to_string(en.size()) + " different stages of an attack: " + joined(en));
    unsigned sum = 0;
    for (const auto& receipt : item.receipts)
        sum += receipt.points;
    item.confidence = std::min(sum, 100U);
    item.verdict = sum >= kAttack   ? CaseVerdict::Attack
                   : sum >= kUnsure ? CaseVerdict::Unsure
                                    : CaseVerdict::Weak;
    if (item.verdict == CaseVerdict::Attack)
        item.severity = std::max(item.severity, Severity::High);
}
void SocDesk::note(SocCase& item, const std::string& who, const std::string& vi,
                   const std::string& en, std::uint64_t now) {
    item.updated = now;
    item.history.push_back({now, who, vi, en});
    if (item.history.size() > kHistory) // the first line says how it began
        item.history.erase(item.history.begin() + 1);
}
bool SocDesk::update(const std::vector<LinkedAsset>& assets, std::uint64_t now) {
    const std::lock_guard<std::mutex> lock(mutex_);
    bool changed = false;
    std::map<std::string, const LinkedAsset*> present;
    for (const auto& asset : assets) {
        present[asset.id] = &asset;
        std::map<std::string, const HubProblem*> problems;
        HubProblem down;
        if (asset.cause.empty())
            for (const auto& problem : asset.problems)
                problems.emplace(keyOf(problem), &problem);
        if (asset.state == HostState::Down && asset.cause.empty()) {
            down.source = "eye-horus";
            down.text = "The device does not answer";
            down.textVi = "Thiết bị không trả lời";
            down.severity = Severity::High;
            problems.emplace(keyOf(down), &down);
        }
        // An alert that ended may open a new case when it comes back.
        auto handled = handled_.find(asset.id);
        if (handled != handled_.end()) {
            for (auto key = handled->second.begin(); key != handled->second.end();)
                key = problems.count(*key) ? std::next(key) : handled->second.erase(key);
            for (const auto& key : handled->second)
                problems.erase(key);
        }
        auto found = std::find_if(cases_.begin(), cases_.end(), [&](const auto& item) {
            return item.open() && item.asset == asset.id;
        });
        if (found == cases_.end()) {
            auto fresh = asset;
            fresh.problems.clear();
            for (const auto& item : problems)
                fresh.problems.push_back(*item.second);
            if (asset.state == HostState::Down && !problems.count(keyOf(down)))
                fresh.state = HostState::Unknown; // already handled
            if (!worthy(fresh))
                continue;
            SocCase item;
            char id[24];
            std::snprintf(id, sizeof id, "EH-%04llu", static_cast<unsigned long long>(++serial_));
            item.id = id;
            item.asset = asset.id;
            item.opened = now;
            std::string before;
            for (const auto& old : cases_)
                if (old.asset == asset.id)
                    before = old.id;
            note(item, "eye-horus",
                 "Mở vụ" + (before.empty() ? "" : ". Máy này từng có vụ " + before),
                 "Case opened" + (before.empty() ? "" : ". This device had case " + before), now);
            cases_.push_back(item);
            found = std::prev(cases_.end());
            changed = true;
        }
        auto& item = *found;
        item.name = asset.name.empty() ? asset.id : asset.name;
        item.address = asset.address;
        for (auto& alert : item.alerts)
            if (alert.second.active && !problems.count(alert.first)) {
                alert.second.active = false;
                note(item, "eye-horus", "Hết cảnh báo: " + alert.second.textVi,
                     "Alert ended: " + alert.second.textEn, now);
                changed = true;
            }
        for (const auto& entry : problems) {
            const auto& problem = *entry.second;
            const auto known = item.alerts.find(entry.first);
            if (known == item.alerts.end() && item.alerts.size() >= kAlerts)
                continue;
            auto& alert = item.alerts[entry.first];
            const bool returned = known != item.alerts.end() && !alert.active;
            const bool first = alert.source.empty();
            if (!alert.active || first) {
                const auto vi = problem.textVi.empty() ? problem.text : problem.textVi;
                note(item, "eye-horus",
                     (returned ? "Cảnh báo quay lại từ " : "Cảnh báo từ ") +
                         sourceTitle(problem.source) + ": " + vi,
                     (returned ? "Alert is back from " : "Alert from ") +
                         sourceTitle(problem.source) + ": " + problem.text,
                     now);
                changed = true;
            }
            alert.source = problem.source;
            alert.textEn = problem.text;
            alert.textVi = problem.textVi.empty() ? problem.text : problem.textVi;
            alert.severity = problem.severity;
            alert.security = securitySource(problem.source);
            alert.techniques = problem.techniques;
            alert.evidence = problem.evidence;
            alert.since = problem.since ? problem.since : alert.since ? alert.since : now;
            alert.seen = now;
            alert.active = true;
        }
        const auto before = item.verdict;
        const bool judged = !item.receipts.empty();
        // What was seen stays evidence after the alert ended.
        const auto points = item.confidence;
        const auto receipts = item.receipts;
        weigh(item, &asset);
        if (judged && item.confidence < points && before != CaseVerdict::Outage) {
            item.receipts = receipts;
            item.confidence = points;
            item.verdict = before;
        }
        if (!judged || item.verdict != before) {
            const auto index = static_cast<std::size_t>(item.verdict);
            note(item, "eye-horus", "Nhận định: " + std::string(kVerdictsVi[index]),
                 "Verdict: " + std::string(kVerdictsEn[index]), now);
            changed = true;
        }
    }
    for (auto& item : cases_) {
        if (!item.open())
            continue;
        const auto asset = present.find(item.asset);
        bool active = false;
        std::uint64_t seen = item.opened;
        for (auto& alert : item.alerts) {
            if (asset == present.end())
                alert.second.active = false; // its source is gone as well
            active = active || alert.second.active;
            seen = std::max(seen, alert.second.seen);
        }
        // An outage that ended by itself and that nobody took up needs nobody.
        if (!active && item.verdict == CaseVerdict::Outage && item.status == CaseStatus::New &&
            now >= seen + kQuiet) {
            item.status = CaseStatus::Closed;
            item.closed = now;
            note(item, "eye-horus", "Tự đóng vì máy đã hoạt động lại",
                 "Closed by itself because the device works again", now);
            changed = true;
        }
    }
    while (cases_.size() > kCases) {
        const auto old = std::find_if(cases_.begin(), cases_.end(),
                                      [](const auto& item) { return !item.open(); });
        cases_.erase(old == cases_.end() ? cases_.begin() : old);
    }
    changed_ = changed_ || changed;
    return changed;
}
std::vector<SocCase> SocDesk::cases() const {
    std::vector<SocCase> out;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        out = cases_;
    }
    std::stable_sort(out.begin(), out.end(), [](const auto& a, const auto& b) {
        if (a.open() != b.open())
            return a.open();
        if (!a.open())
            return a.closed > b.closed;
        return std::make_pair(a.severity, a.confidence) > std::make_pair(b.severity, b.confidence);
    });
    return out;
}
SocCase& SocDesk::at(const std::string& id) {
    for (auto& item : cases_)
        if (item.id == id)
            return item;
    throw std::invalid_argument("There is no such case");
}
SocCase SocDesk::find(const std::string& id) const {
    const std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& item : cases_)
        if (item.id == id)
            return item;
    throw std::invalid_argument("There is no such case");
}

// --- Decisions of people ---

void SocDesk::move(const std::string& id, const std::string& status, const std::string& reason,
                   std::uint64_t now) {
    const std::lock_guard<std::mutex> lock(mutex_);
    auto& item = at(id);
    const auto index = indexOf(kStatus, status);
    const auto to = static_cast<CaseStatus>(index);
    const auto allowed = next(item.status);
    if (index >= std::size(kStatus) ||
        std::find(allowed.begin(), allowed.end(), to) == allowed.end())
        throw std::invalid_argument("The case cannot change to that state");
    const auto why = cut(reason, 500);
    const bool back = to == CaseStatus::Investigating && item.status >= CaseStatus::Resolved;
    if (back && why.empty())
        throw std::invalid_argument("Write why the case is opened again");
    if (back && !item.open() && std::any_of(cases_.begin(), cases_.end(), [&](const auto& other) {
            return other.open() && other.asset == item.asset;
        }))
        throw std::invalid_argument("This device already has an open case");
    item.status = to;
    item.closed = to == CaseStatus::Closed ? now : 0;
    auto& handled = handled_[item.asset];
    handled.clear();
    if (to == CaseStatus::Closed)
        for (const auto& alert : item.alerts)
            if (alert.second.active)
                handled.insert(alert.first);
    const auto tail = why.empty() ? "" : ": " + why;
    note(item, "user", (back ? "Mở lại" : "Chuyển sang " + std::string(kStatusVi[index])) + tail,
         (back ? "Opened again" : "Changed to " + std::string(kStatus[index])) + tail, now);
    changed_ = true;
}
void SocDesk::step(const std::string& id, const std::string& textVi, const std::string& textEn,
                   const std::string& state, std::uint64_t now) {
    if (state != "done" && state != "skipped" && !state.empty())
        throw std::invalid_argument("Unknown state of a step");
    const std::lock_guard<std::mutex> lock(mutex_);
    auto& item = at(id);
    const auto key = cut(textEn, 500);
    if (key.empty() || (!item.steps.count(key) && item.steps.size() >= 100))
        throw std::invalid_argument("Unknown step");
    if (state.empty())
        item.steps.erase(key);
    else
        item.steps[key] = state;
    note(item, "user",
         (state == "done"      ? "Đã làm: "
          : state == "skipped" ? "Bỏ qua: "
                               : "Làm lại: ") +
             cut(textVi, 500),
         (state == "done"      ? "Done: "
          : state == "skipped" ? "Skipped: "
                               : "To do again: ") +
             key,
         now);
    changed_ = true;
}
void SocDesk::comment(const std::string& id, const std::string& text, std::uint64_t now) {
    const auto words = cut(text, 2000);
    if (words.empty())
        throw std::invalid_argument("Write a note first");
    const std::lock_guard<std::mutex> lock(mutex_);
    note(at(id), "user", words, words, now);
    changed_ = true;
}
void SocDesk::opinion(const std::string& id, const std::string& text, std::uint64_t now) {
    const std::lock_guard<std::mutex> lock(mutex_);
    auto& item = at(id);
    item.opinion = cut(text, 8000);
    const auto issues = opinionIssues(item).size();
    note(item, "ai",
         issues ? "AI đã viết nhận định, trong đó " + std::to_string(issues) +
                      " chi tiết không có trong bằng chứng"
                : "AI đã viết nhận định",
         issues ? "The AI gave its opinion; " + std::to_string(issues) +
                      " details in it are not in the evidence"
                : "The AI gave its opinion",
         now);
    changed_ = true;
}

// --- The AI ---

std::string SocDesk::question(const SocCase& item, bool vi) {
    std::string out = "Review this security case as an analyst. Say in at most 150 words what "
                      "most likely happened, what speaks against it, and what to check next. Use "
                      "only the evidence below. When it does not decide, say so. Do not invent "
                      "addresses, CVEs or techniques.\n";
    out += std::string("Answer in ") + (vi ? "Vietnamese" : "English") + ".\nEvidence:\n";
    for (const auto& receipt : item.receipts)
        out += "- " + receipt.en + "\n";
    for (const auto& technique : item.techniques())
        out += "- MITRE ATT&CK " + technique.id +
               (technique.name.empty() ? "" : " " + technique.name) + "\n";
    // The words of an alert may hold names and addresses, so only its kind goes out.
    for (const auto& alert : item.alerts)
        out += "- " + sourceTitle(alert.second.source) + " alert, severity " +
               kLevels[static_cast<std::size_t>(alert.second.severity)] +
               (alert.second.active ? ", still open\n" : ", ended\n");
    for (const auto& cve : item.cves)
        out += "- Known weakness of the device: " + cve + "\n";
    return out;
}
std::vector<std::string> SocDesk::opinionIssues(const SocCase& item) {
    std::set<std::string> known = item.cves, unknown;
    for (const auto& technique : item.techniques()) {
        known.insert(technique.id);
        known.insert(technique.id.substr(0, technique.id.find('.')));
    }
    static const std::regex claim(
        R"(CVE-\d{4}-\d{4,7}|\bT\d{4}(\.\d{3})?\b|\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b)");
    for (auto match = std::sregex_iterator(item.opinion.begin(), item.opinion.end(), claim);
         match != std::sregex_iterator(); ++match)
        if (const auto text = match->str(); !known.count(text) && text != item.address)
            unknown.insert(text);
    return {unknown.begin(), unknown.end()};
}

// --- Out and in ---

std::string SocDesk::report(const SocCase& item, bool vi) {
    const auto say = [&](const char* inVi, const char* inEn) {
        return std::string(vi ? inVi : inEn);
    };
    const auto severity = static_cast<std::size_t>(item.severity);
    const auto verdict = static_cast<std::size_t>(item.verdict);
    auto out = "# " + item.id + ": " + (vi ? item.titleVi() : item.titleEn()) + "\n\n";
    const auto row = [&](const std::string& name, const std::string& value) {
        out += "- **" + name + ":** " + value + "\n";
    };
    row(say("Thiết bị", "Device"),
        item.name +
            (item.address.empty() || item.address == item.name ? "" : " (" + item.address + ")"));
    row(say("Trạng thái", "State"),
        vi ? kStatusVi[static_cast<std::size_t>(item.status)] : statusName(item.status));
    row(say("Mức", "Severity"), vi ? kLevelsVi[severity] : kLevels[severity]);
    row(say("Nhận định", "Verdict"), std::string(vi ? kVerdictsVi[verdict] : kVerdictsEn[verdict]) +
                                         " (" + std::to_string(item.confidence) + "/100)");
    row(say("Mở lúc", "Opened"), Proof::clock(item.opened));
    out += "\n## " + say("Bằng chứng", "Evidence") + "\n\n";
    for (const auto& receipt : item.receipts)
        out += "- " + (vi ? receipt.vi : receipt.en) +
               (receipt.points ? " (+" + std::to_string(receipt.points) + ")" : "") + "\n" +
               (receipt.proof.empty() ? "" : "  - " + receipt.proof.text(vi) + "\n");
    out += "\n## " + say("Cảnh báo", "Alerts") + "\n\n";
    for (const auto& alert : item.alerts)
        out +=
            "- " + Proof::clock(alert.second.since) + ", " + sourceTitle(alert.second.source) +
            ": " + (vi ? alert.second.textVi : alert.second.textEn) +
            (alert.second.active ? "" : say(" (đã hết)", " (ended)")) + "\n" +
            (alert.second.evidence.empty() ? ""
                                           : "  - `" + Proof::clean(alert.second.evidence) + "`\n");
    if (const auto all = item.techniques(); !all.empty()) {
        out += "\n## MITRE ATT&CK\n\n";
        for (const auto& one : all)
            out += "- " + one.id + (one.name.empty() ? "" : " " + one.name) +
                   (one.stage ? ", " + (vi ? one.tacticVi : one.tacticEn) : "") + "\n";
    }
    if (!item.opinion.empty()) {
        out +=
            "\n## " + say("Nhận định của AI", "Opinion of the AI") + "\n\n" + item.opinion + "\n";
        for (const auto& text : opinionIssues(item))
            out +=
                "\n> " + say("Không có trong bằng chứng: ", "Not in the evidence: ") + text + "\n";
    }
    out += "\n## " + say("Diễn biến", "History") + "\n\n";
    for (const auto& entry : item.history)
        out += "- " + Proof::clock(entry.time) + ", " + entry.who + ": " +
               (vi ? entry.vi : entry.en) + "\n";
    return out;
}
void SocDesk::write(Json& json, const SocCase& item) {
    json.field("id", item.id).field("asset", item.asset).field("name", item.name);
    json.field("address", item.address).field("status", statusName(item.status));
    json.field("verdict", verdictName(item.verdict)).field("confidence", item.confidence);
    json.field("severity", kLevels[static_cast<std::size_t>(item.severity)]);
    json.field("opened", item.opened).field("updated", item.updated).field("closed", item.closed);
    json.field("opinion", item.opinion).key("receipts").open('[');
    for (const auto& one : item.receipts) {
        json.open('{').field("points", one.points).field("vi", one.vi).field("en", one.en);
        one.proof.write(json.key("proof"));
        json.close('}');
    }
    json.close(']').key("alerts").open('[');
    for (const auto& one : item.alerts) {
        const auto& alert = one.second;
        json.open('{').field("key", one.first).field("source", alert.source);
        json.field("vi", alert.textVi).field("en", alert.textEn);
        json.field("severity", kLevels[static_cast<std::size_t>(alert.severity)]);
        json.field("since", alert.since).field("seen", alert.seen).field("active", alert.active);
        json.field("evidence", alert.evidence);
        json.field("security", alert.security).key("techniques").open('[');
        for (const auto& id : alert.techniques)
            json.value(id);
        json.close(']').close('}');
    }
    json.close(']').key("cves").open('[');
    for (const auto& cve : item.cves)
        json.value(cve);
    json.close(']').key("history").open('[');
    for (const auto& one : item.history)
        json.open('{')
            .field("time", one.time)
            .field("who", one.who)
            .field("vi", one.vi)
            .field("en", one.en)
            .close('}');
    json.close(']').key("steps").open('{');
    for (const auto& one : item.steps)
        json.field(one.first, one.second);
    json.close('}');
}
void SocDesk::save() {
    Json json;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (!changed_)
            return;
        changed_ = false;
        json.open('{').field("serial", serial_).key("cases").open('[');
        for (const auto& item : cases_) {
            json.open('{');
            write(json, item);
            json.close('}');
        }
        json.close(']').key("handled").open('{');
        for (const auto& one : handled_) {
            if (one.second.empty())
                continue;
            json.key(one.first).open('[');
            for (const auto& key : one.second)
                json.value(key);
            json.close(']');
        }
        json.close('}').close('}');
    }
    if (!PrivateFile::write(path_, json.text())) {
        const std::lock_guard<std::mutex> lock(mutex_);
        changed_ = true;
        throw std::runtime_error("Cannot write cases.json in the data folder");
    }
}
SocDesk::SocDesk(const std::string& dataDir)
    : path_((std::filesystem::path(dataDir) / "cases.json").string()) {
    load();
}
void SocDesk::load() {
    std::ifstream in(path_, std::ios::binary);
    if (!in)
        return;
    const std::string text{std::istreambuf_iterator<char>(in), {}};
    JsonValue root;
    try {
        root = JsonValue::parse(text, "cases.json");
    } catch (const std::exception&) {
        // Kept for the user, never overwritten.
        in.close();
        std::error_code ignored;
        std::filesystem::rename(path_, path_ + ".damaged", ignored);
        return;
    }
    serial_ = number(root, "serial");
    for (const auto& from : list(root, "cases")) {
        SocCase item;
        item.id = from.string("id");
        item.asset = from.string("asset");
        item.name = from.string("name");
        item.address = from.string("address");
        item.opinion = from.string("opinion");
        const auto status = indexOf(kStatus, from.string("status"));
        const auto verdict = indexOf(kVerdicts, from.string("verdict"));
        const auto severity = indexOf(kLevels, from.string("severity"));
        if (item.id.empty() || status >= std::size(kStatus) || verdict >= std::size(kVerdicts) ||
            severity >= std::size(kLevels))
            continue;
        item.status = static_cast<CaseStatus>(status);
        item.verdict = static_cast<CaseVerdict>(verdict);
        item.severity = static_cast<Severity>(severity);
        item.confidence =
            static_cast<unsigned>(std::min<std::uint64_t>(number(from, "confidence"), 100));
        item.opened = number(from, "opened");
        item.updated = number(from, "updated");
        item.closed = number(from, "closed");
        for (const auto& one : list(from, "receipts")) {
            CaseReceipt receipt{static_cast<unsigned>(number(one, "points")), one.string("vi"),
                                one.string("en")};
            if (const auto* proof = one.field("proof"))
                receipt.proof = {proof->string("source"), number(*proof, "at"),
                                 proof->string("detail"), flag(*proof, "guess")};
            item.receipts.push_back(receipt);
        }
        for (const auto& one : list(from, "alerts")) {
            CaseAlert alert;
            alert.source = one.string("source");
            alert.textVi = one.string("vi");
            alert.textEn = one.string("en");
            alert.evidence = one.string("evidence");
            const auto level = indexOf(kLevels, one.string("severity"));
            alert.severity =
                level < std::size(kLevels) ? static_cast<Severity>(level) : Severity::Medium;
            alert.since = number(one, "since");
            alert.seen = number(one, "seen");
            alert.active = flag(one, "active");
            alert.security = flag(one, "security");
            for (const auto& id : list(one, "techniques"))
                alert.techniques.push_back(id.text);
            item.alerts[one.string("key")] = alert;
        }
        for (const auto& one : list(from, "cves"))
            item.cves.insert(one.text);
        for (const auto& one : list(from, "history"))
            item.history.push_back(
                {number(one, "time"), one.string("who"), one.string("vi"), one.string("en")});
        if (const auto* steps = from.field("steps"))
            for (const auto& one : steps->fields)
                item.steps[one.first] = one.second.text;
        cases_.push_back(item);
    }
    if (const auto* handled = root.field("handled"))
        for (const auto& one : handled->fields)
            for (const auto& key : one.second.items)
                handled_[one.first].insert(key.text);
}
} // namespace eyehorus
