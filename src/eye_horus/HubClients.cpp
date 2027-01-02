#include "eye_horus/HubClients.h"
#include "HttpCall.h"
#include "JsonReader.h"
#include "NetworkDevice.h"
#include "eye_horus/Json.h"
#include "eye_horus/ToolAdvisor.h"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <functional>
#include <initializer_list>
#include <locale>
#include <sstream>
#include <stdexcept>

namespace eyehorus {
namespace {
using netops::JsonValue;
constexpr std::size_t kMost = 5000;
constexpr std::size_t kLongestText = 300;

std::string shortText(const std::string& text) {
    auto out = netops::printableText(text);
    std::replace_if(out.begin(), out.end(), [](char c) { return c == '\n' || c == '\t'; }, ' ');
    if (out.size() <= kLongestText)
        return out;
    auto end = kLongestText;
    while (end > 0 && (static_cast<unsigned char>(out[end]) & 0xc0U) == 0x80U)
        --end; // not inside a character
    return out.substr(0, end) + "...";
}
// A number or the text of a field: servers mix 1 and "1".
std::string plain(const JsonValue& item, const std::string& name) {
    const auto* value = item.field(name);
    const bool simple =
        value && (value->kind == JsonValue::Kind::String || value->kind == JsonValue::Kind::Other);
    return simple && value->text != "null" ? value->text : std::string();
}
std::uint64_t whole(const std::string& text) {
    std::uint64_t value = 0;
    std::from_chars(text.data(), text.data() + text.size(), value);
    return value;
}
bool real(const std::string& text, double& value) {
    std::istringstream in(text);
    in.imbue(std::locale::classic());
    return static_cast<bool>(in >> value);
}
std::string ipv4(const std::string& text) {
    return NetworkDevice::isValidIPv4(text) ? text : std::string();
}
const std::vector<JsonValue>& list(const JsonValue* value, const char* sender) {
    if (!value || value->kind != JsonValue::Kind::Array)
        throw std::runtime_error(std::string(sender) + " sent an answer without a list");
    return value->items;
}
HubHost& hostFor(std::vector<HubHost>& hosts, const std::string& name) {
    const auto found = std::find_if(hosts.begin(), hosts.end(),
                                    [&](const HubHost& host) { return host.name == name; });
    if (found != hosts.end())
        return *found;
    HubHost host;
    host.name = name;
    host.address = ipv4(name);
    hosts.push_back(host);
    return hosts.back();
}
Severity namedSeverity(std::string name) {
    std::transform(name.begin(), name.end(), name.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (name == "critical" || name == "disaster" || name == "emergency" || name == "page")
        return Severity::Critical;
    if (name == "high" || name == "error" || name == "major")
        return Severity::High;
    if (name == "low" || name == "minor")
        return Severity::Low;
    if (name == "info" || name == "none" || name == "information")
        return Severity::Info;
    return Severity::Medium;
}
// Each row of a Prometheus vector: {"metric":{...},"value":[time,"1"]}.
void eachSample(const std::string& json,
                const std::function<void(const std::string& host, double value)>& use) {
    const auto root = JsonValue::parse(json, "Prometheus");
    const auto* data = root.field("data");
    for (const auto& row : list(data ? data->field("result") : nullptr, "Prometheus")) {
        const auto* metric = row.field("metric");
        const auto* value = row.field("value");
        double number = 0;
        if (metric && value && value->items.size() == 2 && real(value->items[1].text, number))
            use(shortText(HubClients::hostOf(metric->string("instance"))), number);
    }
}
std::string get(const HubValues& values, const std::string& name) {
    const auto found = values.find(name);
    return found == values.end() ? std::string() : found->second;
}
// A field by its dotted path; Elastic stores "a.b.c" both as objects and as one name.
const JsonValue* deep(const JsonValue& item, const std::string& path) {
    if (const auto* whole = item.field(path))
        return whole;
    for (auto dot = path.find('.'); dot != std::string::npos; dot = path.find('.', dot + 1))
        if (const auto* part = item.field(path.substr(0, dot)))
            if (const auto* found = deep(*part, path.substr(dot + 1)))
                return found;
    return nullptr;
}
std::string firstText(const JsonValue& item, std::initializer_list<const char*> paths) {
    for (const char* path : paths)
        if (const auto* value = deep(item, path)) {
            const auto& one = value->kind == JsonValue::Kind::Array && !value->items.empty()
                                  ? value->items.front()
                                  : *value;
            if (!one.text.empty() && one.text != "null")
                return one.text;
        }
    return {};
}
// Any IPv4 of a field that may hold several addresses.
std::string firstAddress(const JsonValue& item, std::initializer_list<const char*> paths) {
    for (const char* path : paths)
        if (const auto* value = deep(item, path)) {
            for (const auto& one : value->items)
                if (!ipv4(one.text).empty() && one.text.rfind("127.", 0) != 0)
                    return one.text;
            if (!ipv4(value->text).empty())
                return value->text;
        }
    return {};
}
// "2027-01-02T03:04:05..." in UTC; 0 when it is something else.
std::uint64_t utcTime(const std::string& text) {
    if (text.size() < 19 || text[4] != '-' || text[7] != '-' || text[10] != 'T')
        return 0;
    const auto part = [&](std::size_t at, std::size_t size) {
        return static_cast<std::int64_t>(whole(text.substr(at, size)));
    };
    const auto month = part(5, 2);
    const auto year = part(0, 4) - (month <= 2 ? 1 : 0);
    // Days since 1970 in the Gregorian calendar, with the year starting in March.
    const auto days = year * 365 + year / 4 - year / 100 + year / 400 +
                      (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + part(8, 2) - 1 - 719468;
    const auto seconds = days * 86400 + part(11, 2) * 3600 + part(14, 2) * 60 + part(17, 2);
    return seconds > 0 ? static_cast<std::uint64_t>(seconds) : 0;
}
std::string base64(const std::string& text) {
    static constexpr char letters[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (std::size_t i = 0; i < text.size(); i += 3) {
        unsigned bits = 0;
        for (std::size_t k = 0; k < 3; ++k)
            bits =
                bits << 8U | (i + k < text.size() ? static_cast<unsigned char>(text[i + k]) : 0U);
        for (std::size_t k = 0; k < 4; ++k)
            out += i + k > text.size() ? '=' : letters[bits >> (18U - 6U * k) & 63U];
    }
    return out;
}
std::string request(const std::string& title, const std::string& url,
                    const std::vector<std::string>& headers, const std::string& body = "") {
    netops::HttpCall call;
    call.url = url;
    call.headers = headers;
    call.headers.push_back("Accept: application/json");
    call.body = body;
    call.proxy = url.rfind("https://", 0) == 0;
    auto answer = call.send(title);
    if (answer.status == 401 || answer.status == 403)
        throw std::runtime_error(title + " does not accept this key or user");
    if (answer.status >= 300 && answer.status < 400)
        throw std::runtime_error(title + " redirects elsewhere; enter the final address");
    if (answer.status != 200 && answer.status != 201)
        throw std::runtime_error(title + " answered with status " + std::to_string(answer.status));
    return std::move(answer.body);
}
// Equal problems of one device become one, with how often they came.
class ProblemList {
public:
    void add(const HubProblem& problem) {
        const auto key = problem.address + "|" + problem.host + "|" + problem.text;
        const auto found = seen_.emplace(key, out_.size());
        if (found.second) {
            out_.push_back(problem);
            times_.push_back(1);
            return;
        }
        auto& known = out_[found.first->second];
        known.severity = std::max(known.severity, problem.severity);
        known.since = std::min(known.since, problem.since);
        ++times_[found.first->second];
    }
    std::vector<HubProblem> take() {
        for (std::size_t i = 0; i < out_.size(); ++i)
            if (times_[i] > 1)
                out_[i].text += " x" + std::to_string(times_[i]);
        return std::move(out_);
    }

private:
    std::vector<HubProblem> out_;
    std::vector<unsigned> times_;
    std::map<std::string, std::size_t> seen_;
};

HubReading readZabbix(const std::string& base, const HubValues& values) {
    const auto call = [&](const std::string& method, const std::string& parameters) {
        const auto body =
            request("Zabbix", base + "/api_jsonrpc.php",
                    {"Content-Type: application/json-rpc",
                     "Authorization: Bearer " + get(values, "EYE_HORUS_ZABBIX_TOKEN")},
                    "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"" + method +
                        "\",\"params\":" + parameters + "}");
        const auto root = JsonValue::parse(body, "Zabbix");
        if (const auto* error = root.field("error")) {
            const auto reason = error->string("data");
            if (reason.find("re-login") != std::string::npos ||
                reason.find("Not authori") != std::string::npos)
                throw std::runtime_error("Zabbix does not accept this key or user");
            throw std::runtime_error("Zabbix: " + shortText(reason));
        }
        return body;
    };
    const auto limit = std::to_string(kMost);
    const auto hosts = call(
        "host.get",
        "{\"output\":[\"hostid\",\"host\",\"name\"],\"monitored_hosts\":true,\"limit\":" + limit +
            ",\"selectInterfaces\":[\"ip\",\"dns\",\"main\",\"available\"],"
            "\"selectInventory\":[\"type\",\"vendor\",\"location\"]}");
    const auto items = call("item.get", "{\"output\":[\"hostid\",\"key_\",\"lastvalue\","
                                        "\"lastclock\"],\"monitored\":true,\"startSearch\":true,"
                                        "\"searchByAny\":true,\"search\":{\"key_\":[\"icmpping\","
                                        "\"system.cpu.util\",\"vm.memory.util\"]}}");
    const auto triggers =
        call("trigger.get", "{\"output\":[\"description\",\"priority\",\"lastchange\"],"
                            "\"only_true\":true,\"filter\":{\"value\":1},\"monitored\":true,"
                            "\"skipDependent\":true,\"expandDescription\":true,"
                            "\"selectHosts\":[\"hostid\"],\"sortField\":\"priority\","
                            "\"sortOrder\":\"DESC\",\"limit\":" +
                                limit + "}");
    HubReading reading;
    reading.hosts = HubClients::zabbixHosts(hosts, items);
    reading.problems = HubClients::zabbixProblems(triggers, hosts);
    reading.complete = reading.hosts.size() < kMost && reading.problems.size() < kMost;
    return reading;
}
HubReading readPrometheus(const std::string& base, const HubValues& values) {
    std::vector<std::string> headers;
    if (const auto token = get(values, "EYE_HORUS_PROMETHEUS_TOKEN"); !token.empty())
        headers.push_back("Authorization: Bearer " + token);
    const auto ask = [&](const std::string& what) {
        return request("Prometheus", base + "/api/v1/" + what, headers);
    };
    const auto query = [&](const std::string& expression) {
        return ask("query?query=" + HubClients::escape(expression));
    };
    auto reading = HubClients::prometheusTargets(ask("targets?state=active"));
    HubClients::prometheusProbes(reading, query("probe_success"));
    HubClients::prometheusMetric(
        reading, "cpu",
        query("100-avg by(instance)(rate(node_cpu_seconds_total{mode=\"idle\"}[5m]))*100"));
    HubClients::prometheusMetric(
        reading, "memory",
        query("100*(1-node_memory_MemAvailable_bytes/node_memory_MemTotal_bytes)"));
    HubClients::prometheusMetric(
        reading, "disk",
        query("max by(instance)(100*(1-node_filesystem_avail_bytes{fstype!~\"tmpfs|overlay|"
              "squashfs\"}/node_filesystem_size_bytes))"));
    auto alerts = HubClients::prometheusAlerts(ask("alerts"));
    reading.problems.insert(reading.problems.end(), alerts.begin(), alerts.end());
    return reading;
}
HubReading readCheckmk(const std::string& base, const HubValues& values) {
    const std::vector<std::string> headers{"Authorization: Bearer " +
                                           get(values, "EYE_HORUS_CHECKMK_USER") + " " +
                                           get(values, "EYE_HORUS_CHECKMK_SECRET")};
    const auto api = base + "/check_mk/api/1.0/domain-types/";
    HubReading reading;
    reading.hosts = HubClients::checkmkHosts(
        request("Checkmk",
                api + "host/collections/all?columns=name&columns=address&columns=state&columns="
                      "parents&columns=has_been_checked",
                headers));
    reading.problems = HubClients::checkmkProblems(
        request("Checkmk",
                api +
                    "service/collections/all?columns=host_name&columns=description&columns="
                    "state&columns=plugin_output&columns=last_state_change&query=" +
                    HubClients::escape("{\"op\":\"!=\",\"left\":\"state\",\"right\":\"0\"}"),
                headers));
    return reading;
}
HubReading readOpManager(const std::string& base, const HubValues& values) {
    const auto secret = get(values, "EYE_HORUS_OPMANAGER_KEY");
    const auto key = "apiKey=" + HubClients::escape(secret);
    // Its two manuals disagree: one wants the key in the address, the other in a header.
    const std::vector<std::string> headers{"apiKey: " + secret};
    auto reading = HubClients::opManagerDevices(request(
        "OpManager", base + "/api/json/v2/device/listDevices?page=1&rows=1000&" + key, headers));
    HubClients::opManagerAlarms(
        reading, request("OpManager", base + "/api/json/alarm/listAlarms?" + key, headers));
    return reading;
}
HubReading readElastic(const std::string& base, const HubValues& values) {
    std::vector<std::string> headers{"Content-Type: application/json"};
    const auto key = get(values, "EYE_HORUS_ELASTIC_KEY");
    const auto user = get(values, "EYE_HORUS_ELASTIC_USER");
    if (!key.empty())
        headers.push_back("Authorization: ApiKey " + key);
    else if (!user.empty())
        headers.push_back("Authorization: Basic " +
                          base64(user + ":" + get(values, "EYE_HORUS_ELASTIC_PASSWORD")));
    auto index = get(values, "EYE_HORUS_ELASTIC_INDEX");
    if (index.empty())
        index = "wazuh-alerts-*,wazuh-findings-v5*,.alerts-security.alerts-*";
    // Level 7 of Wazuh 4 is where its own guide starts to call an event "bad". Failed hardening
    // checks (SCA) have that level too, dozens for each device: only counted, so that they cannot
    // push the attacks out of the list.
    const auto answer = request(
        "Elastic",
        base + "/" + HubClients::escape(index) +
            "/_search?ignore_unavailable=true&allow_no_indices=true",
        headers,
        "{\"size\":1000,\"track_total_hits\":false,"
        "\"post_filter\":{\"bool\":{\"must_not\":[{\"term\":{\"rule.groups\":\"sca\"}}]}},"
        "\"aggs\":{\"sca\":{\"filter\":{\"term\":{\"rule.groups\":\"sca\"}},\"aggs\":{"
        "\"devices\":{\"terms\":{\"field\":\"agent.name\",\"size\":500},\"aggs\":{"
        "\"checks\":{\"cardinality\":{\"field\":\"data.sca.check.id\"}},"
        "\"address\":{\"terms\":{\"field\":\"agent.ip\",\"size\":1}}}}}}},"
        "\"sort\":[{\"@timestamp\":{\"order\":\"desc\",\"unmapped_type\":\"date\"}}],"
        "\"query\":{\"bool\":{\"filter\":[{\"range\":{\"@timestamp\":{\"gte\":\"now-24h\"}}}],"
        "\"must_not\":[{\"term\":{\"kibana.alert.workflow_status\":\"closed\"}},"
        "{\"term\":{\"wazuh.rule.level\":\"informational\"}}],"
        "\"minimum_should_match\":1,\"should\":[{\"range\":{\"rule.level\":{\"gte\":7}}},"
        "{\"exists\":{\"field\":\"wazuh.rule.level\"}},"
        "{\"exists\":{\"field\":\"kibana.alert.severity\"}}]}}}");
    HubReading reading;
    reading.problems = HubClients::elasticAlerts(answer);
    return reading;
}
HubReading readAisoc(const std::string& base, const HubValues& values) {
    const std::vector<std::string> headers{"X-API-Key: " + get(values, "EYE_HORUS_AISOC_KEY")};
    const auto api = base + "/api/v1/";
    constexpr unsigned mostPages = 5; // of 200 alerts, the most urgent first
    HubReading reading;
    std::vector<std::string> pages;
    for (std::uint64_t page = 1, last = 1; page <= last && page <= mostPages; ++page) {
        pages.push_back(request("AiSOC",
                                api +
                                    "alerts?unresolved_only=true&sort=priority&page_size=200"
                                    "&page=" +
                                    std::to_string(page),
                                headers));
        last = whole(plain(JsonValue::parse(pages.back(), "AiSOC"), "pages"));
        reading.complete = last <= mostPages;
    }
    reading.problems = HubClients::aisocProblems(
        pages, request("AiSOC", api + "cases?status=open&limit=500", headers));
    return reading;
}
} // namespace

const std::vector<HubSystem>& HubClients::systems() {
    static const std::vector<HubSystem> all{
        {"zabbix",
         "Zabbix",
         "Giám sát thiết bị mạng và máy chủ",
         "Monitoring of network devices and servers",
         {{"EYE_HORUS_ZABBIX_URL", "Địa chỉ web", "Web address", "http://192.168.1.10/zabbix",
           false, false},
          {"EYE_HORUS_ZABBIX_TOKEN", "API token", "API token", "", true, false}}},
        {"prometheus",
         "Prometheus",
         "Kiểm tra sức khỏe và số liệu CPU, RAM, ổ đĩa",
         "Health checks and CPU, memory, disk metrics",
         {{"EYE_HORUS_PROMETHEUS_URL", "Địa chỉ", "Address", "http://192.168.1.10:9090", false,
           false},
          {"EYE_HORUS_PROMETHEUS_TOKEN", "Bearer token (nếu có)", "Bearer token (if any)", "", true,
           true}}},
        {"checkmk",
         "Checkmk",
         "Quan hệ cha con để vẽ sơ đồ, trạng thái dịch vụ",
         "Parent relations for the map, service states",
         {{"EYE_HORUS_CHECKMK_URL", "Địa chỉ kèm tên site", "Address with the site name",
           "http://192.168.1.10/mysite", false, false},
          {"EYE_HORUS_CHECKMK_USER", "Người dùng automation", "Automation user", "automation",
           false, false},
          {"EYE_HORUS_CHECKMK_SECRET", "Automation secret", "Automation secret", "", true, false}}},
        {"opmanager",
         "OpManager",
         "Danh mục tài sản: hãng, loại, nhóm thiết bị",
         "Asset inventory: vendor, type, category",
         {{"EYE_HORUS_OPMANAGER_URL", "Địa chỉ", "Address", "http://192.168.1.10:8060", false,
           false},
          {"EYE_HORUS_OPMANAGER_KEY", "API key", "API key", "", true, false}}},
        {"elastic",
         "Wazuh / Elastic",
         "SIEM: cảnh báo an ninh 24 giờ qua",
         "SIEM: security alerts of the last 24 hours",
         {{"EYE_HORUS_ELASTIC_URL", "Địa chỉ Elasticsearch hoặc Wazuh indexer",
           "Address of Elasticsearch or the Wazuh indexer", "https://192.168.1.10:9200", false,
           false},
          {"EYE_HORUS_ELASTIC_USER", "Người dùng", "User", "eyehorus", false, true},
          {"EYE_HORUS_ELASTIC_PASSWORD", "Mật khẩu", "Password", "", true, true},
          {"EYE_HORUS_ELASTIC_KEY", "API key (Elastic, thay cho mật khẩu)",
           "API key (Elastic, instead of a password)", "", true, true},
          {"EYE_HORUS_ELASTIC_INDEX", "Index (để trống nếu không đổi tên)",
           "Index (empty unless renamed)", "wazuh-alerts-*", false, true}}},
        {"aisoc",
         "AiSOC",
         "Trung tâm an ninh dùng AI: cảnh báo đã phân loại và vụ việc đang mở",
         "AI security operations: triaged alerts and open cases",
         {{"EYE_HORUS_AISOC_URL", "Địa chỉ API", "API address", "http://192.168.1.10:8000", false,
           false},
          {"EYE_HORUS_AISOC_KEY", "API key", "API key", "", true, false}}}};
    return all;
}
const HubSystem* HubClients::find(const std::string& id) {
    for (const auto& system : systems())
        if (system.id == id)
            return &system;
    return nullptr;
}
bool HubClients::configured(const HubSystem& system, const HubValues& values) {
    return std::all_of(system.fields.begin(), system.fields.end(), [&](const HubField& field) {
        return field.optional || !get(values, field.name).empty();
    });
}
void HubClients::validate(const HubSystem& system, const HubValues& values) {
    for (const auto& field : system.fields) {
        const auto value = get(values, field.name);
        if (value.empty()) {
            if (!field.optional)
                throw std::invalid_argument(system.title + " needs: " + field.labelEn);
            continue;
        }
        if (&field == &system.fields.front()) {
            serverUrl(value);
            continue;
        }
        // These end up in a request header, where a line break would start another header.
        if (value.size() > 1000 ||
            std::any_of(value.begin(), value.end(), [](char c) { return c <= ' ' || c > '~'; }))
            throw std::invalid_argument(field.labelEn + " is not valid");
    }
}
HubReading HubClients::read(const HubSystem& system, const HubValues& values) {
    if (!netops::HttpCall::supported())
        throw std::runtime_error("This build has no HTTPS client; install libcurl and build again");
    validate(system, values);
    const auto base = serverUrl(get(values, system.fields.front().name));
    HubReading reading = system.id == "zabbix"       ? readZabbix(base, values)
                         : system.id == "prometheus" ? readPrometheus(base, values)
                         : system.id == "checkmk"    ? readCheckmk(base, values)
                         : system.id == "elastic"    ? readElastic(base, values)
                         : system.id == "aisoc"      ? readAisoc(base, values)
                                                     : readOpManager(base, values);
    relocate(reading, hostOf(base));
    reading.system = system.id;
    for (auto& problem : reading.problems)
        problem.source = system.id;
    reading.readAt =
        static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                       std::chrono::system_clock::now().time_since_epoch())
                                       .count());
    return reading;
}

std::string HubClients::serverUrl(const std::string& text) {
    const std::string open = "http://", secure = "https://";
    const bool encrypted = text.rfind(secure, 0) == 0;
    if (!encrypted && text.rfind(open, 0) != 0)
        throw std::invalid_argument("The address must start with http:// or https://");
    auto rest = text.substr(encrypted ? secure.size() : open.size());
    while (!rest.empty() && rest.back() == '/')
        rest.pop_back();
    const auto slash = rest.find('/');
    const auto server = rest.substr(0, slash);
    const auto path = slash == std::string::npos ? std::string() : rest.substr(slash);
    const auto colon = server.find(':');
    const auto host = server.substr(0, colon);
    const std::string letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_";
    bool good = !host.empty() && host.size() < 254 && path.size() < 200 &&
                host.find_first_not_of(letters) == std::string::npos &&
                path.find_first_not_of(letters + "/~") == std::string::npos &&
                path.find("..") == std::string::npos;
    if (good && colon != std::string::npos) {
        unsigned port = 0;
        const char* end = server.data() + server.size();
        const auto parsed = std::from_chars(server.data() + colon + 1, end, port);
        good = parsed.ec == std::errc{} && parsed.ptr == end && port > 0 && port < 65536;
    }
    if (!good)
        throw std::invalid_argument(
            "Enter the address of the server only, such as http://192.168.1.10:9090");
    const auto ends = [&](const std::string& tail) {
        return host.size() > tail.size() &&
               host.compare(host.size() - tail.size(), tail.size(), tail) == 0;
    };
    const bool near = NetworkDevice::isValidIPv4(host)
                          ? ToolAdvisor::localAddress(host)
                          : host.find('.') == std::string::npos || ends(".local") || ends(".lan") ||
                                ends(".internal");
    if (!encrypted && !near)
        throw std::invalid_argument("Use https:// for a server outside the local network: the key "
                                    "would be readable on the way");
    return (encrypted ? secure : open) + rest;
}
std::string HubClients::hostOf(const std::string& text) {
    auto host = text;
    if (const auto scheme = host.find("://"); scheme != std::string::npos)
        host.erase(0, scheme + 3);
    host = host.substr(0, host.find_first_of("/?#"));
    if (!host.empty() && host[0] == '[') // IPv6
        return host.substr(1, host.find(']') - 1);
    return std::count(host.begin(), host.end(), ':') == 1 ? host.substr(0, host.find(':')) : host;
}
std::string HubClients::escape(const std::string& text) {
    static constexpr const char* digits = "0123456789ABCDEF";
    std::string out;
    for (const char c : text) {
        const auto byte = static_cast<unsigned char>(c);
        const bool safe = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                          (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~';
        if (safe)
            out += c;
        else
            out += {'%', digits[byte >> 4U], digits[byte & 15U]};
    }
    return out;
}

// --- Zabbix ---

std::vector<HubHost> HubClients::zabbixHosts(const std::string& hosts, const std::string& items) {
    const auto root = JsonValue::parse(hosts, "Zabbix");
    std::vector<HubHost> out;
    std::map<std::string, std::size_t> byId;
    for (const auto& item : list(root.field("result"), "Zabbix")) {
        HubHost host;
        host.name = shortText(item.string("name"));
        if (host.name.empty())
            host.name = shortText(item.string("host"));
        if (const auto* interfaces = item.field("interfaces"))
            for (const auto& one : interfaces->items) {
                const auto address = ipv4(one.string("ip"));
                if (host.address.empty() || plain(one, "main") == "1")
                    host.address = address.empty() ? host.address : address;
                if (plain(one, "available") == "1")
                    host.state = HostState::Up;
            }
        if (const auto* inventory = item.field("inventory")) {
            host.group = shortText(inventory->string("type"));
            host.vendor = shortText(inventory->string("vendor"));
            host.location = shortText(inventory->string("location"));
        }
        byId[plain(item, "hostid")] = out.size();
        out.push_back(host);
    }
    const auto values = JsonValue::parse(items, "Zabbix");
    for (const auto& item : list(values.field("result"), "Zabbix")) {
        const auto found = byId.find(plain(item, "hostid"));
        double number = 0;
        if (found == byId.end() || whole(plain(item, "lastclock")) == 0 ||
            !real(plain(item, "lastvalue"), number))
            continue;
        auto& host = out[found->second];
        const auto key = item.string("key_");
        if (key.substr(0, key.find('[')) == "icmpping") // a ping says more than the agent
            host.state = number > 0 ? HostState::Up : HostState::Down;
        else if (key == "system.cpu.util")
            host.metrics.emplace_back("cpu", number);
        else if (key == "vm.memory.util" || key == "vm.memory.utilization")
            host.metrics.emplace_back("memory", number);
    }
    return out;
}
std::vector<HubProblem> HubClients::zabbixProblems(const std::string& triggers,
                                                   const std::string& hosts) {
    std::map<std::string, std::string> names;
    const auto known = JsonValue::parse(hosts, "Zabbix");
    for (const auto& item : list(known.field("result"), "Zabbix"))
        names[plain(item, "hostid")] = shortText(item.string("name"));
    static constexpr Severity levels[] = {Severity::Info,   Severity::Info, Severity::Low,
                                          Severity::Medium, Severity::High, Severity::Critical};
    std::vector<HubProblem> out;
    const auto root = JsonValue::parse(triggers, "Zabbix");
    for (const auto& item : list(root.field("result"), "Zabbix")) {
        HubProblem problem;
        problem.text = shortText(item.string("description"));
        problem.severity =
            levels[std::min<std::uint64_t>(whole(plain(item, "priority")), std::size(levels) - 1)];
        problem.since = whole(plain(item, "lastchange"));
        if (const auto* owners = item.field("hosts"))
            for (const auto& owner : owners->items) {
                const auto name = names.find(plain(owner, "hostid"));
                if (name == names.end())
                    continue;
                problem.host = name->second;
                out.push_back(problem);
            }
    }
    return out;
}

// --- Prometheus ---

HubReading HubClients::prometheusTargets(const std::string& targets) {
    HubReading reading;
    const auto root = JsonValue::parse(targets, "Prometheus");
    const auto* data = root.field("data");
    for (const auto& item : list(data ? data->field("activeTargets") : nullptr, "Prometheus")) {
        const auto* labels = item.field("labels");
        if (!labels || reading.hosts.size() >= kMost)
            continue;
        const auto instance = shortText(labels->string("instance"));
        const auto name = hostOf(instance);
        if (name.empty())
            continue;
        auto& host = hostFor(reading.hosts, name);
        const auto health = item.string("health");
        // A target that does not answer is a stopped exporter as often as a dead machine, so it
        // becomes a problem and not the state of the machine.
        if (health == "up")
            host.state = HostState::Up;
        if (health == "down") {
            HubProblem problem;
            problem.host = name;
            problem.text = shortText("Cannot scrape " + instance + " (job " +
                                     labels->string("job") + "): " + item.string("lastError"));
            reading.problems.push_back(problem);
        }
    }
    return reading;
}
void HubClients::prometheusProbes(HubReading& reading, const std::string& vector) {
    std::map<std::string, bool> answers; // one probe that gets through is enough
    eachSample(vector, [&](const std::string& host, double value) {
        if (!host.empty())
            answers[host] = answers[host] || value > 0;
    });
    for (const auto& item : answers)
        hostFor(reading.hosts, item.first).state = item.second ? HostState::Up : HostState::Down;
}
void HubClients::prometheusMetric(HubReading& reading, const std::string& name,
                                  const std::string& vector) {
    eachSample(vector, [&](const std::string& host, double value) {
        if (!host.empty() && value >= 0 && value <= 100)
            hostFor(reading.hosts, host).metrics.emplace_back(name, value);
    });
}
std::vector<HubProblem> HubClients::prometheusAlerts(const std::string& alerts) {
    std::vector<HubProblem> out;
    const auto root = JsonValue::parse(alerts, "Prometheus");
    const auto* data = root.field("data");
    for (const auto& item : list(data ? data->field("alerts") : nullptr, "Prometheus")) {
        const auto* labels = item.field("labels");
        if (!labels || item.string("state") != "firing")
            continue;
        const auto name = labels->string("alertname");
        if (name == "Watchdog" || name == "InfoInhibitor")
            continue; // always on by design
        HubProblem problem;
        problem.host = shortText(hostOf(labels->string("instance")));
        problem.severity = namedSeverity(labels->string("severity"));
        problem.text = name;
        if (const auto* notes = item.field("annotations"))
            for (const char* field : {"summary", "description"})
                if (const auto text = notes->string(field); !text.empty()) {
                    problem.text += ": " + text;
                    break;
                }
        problem.text = shortText(problem.text);
        out.push_back(problem);
    }
    return out;
}

// --- Checkmk ---

std::vector<HubHost> HubClients::checkmkHosts(const std::string& json) {
    std::vector<HubHost> out;
    const auto root = JsonValue::parse(json, "Checkmk");
    for (const auto& item : list(root.field("value"), "Checkmk")) {
        const auto* data = item.field("extensions");
        if (!data)
            continue;
        HubHost host;
        host.name = shortText(data->string("name"));
        host.address = ipv4(data->string("address"));
        if (plain(*data, "has_been_checked") != "0")
            host.state = plain(*data, "state") == "0"   ? HostState::Up
                         : plain(*data, "state") == "1" ? HostState::Down
                                                        : HostState::Unknown; // 2: unreachable
        if (const auto* parents = data->field("parents"))
            for (const auto& parent : parents->items)
                host.parents.push_back(shortText(parent.text));
        out.push_back(host);
    }
    return out;
}
std::vector<HubProblem> HubClients::checkmkProblems(const std::string& json) {
    std::vector<HubProblem> out;
    const auto root = JsonValue::parse(json, "Checkmk");
    for (const auto& item : list(root.field("value"), "Checkmk")) {
        const auto* data = item.field("extensions");
        const auto state = data ? plain(*data, "state") : std::string("0");
        if (state == "0" || state.empty())
            continue;
        HubProblem problem;
        problem.host = shortText(data->string("host_name"));
        problem.text =
            shortText(data->string("description") + ": " + data->string("plugin_output"));
        problem.severity = state == "2"   ? Severity::High
                           : state == "1" ? Severity::Medium
                                          : Severity::Low;
        problem.since = whole(plain(*data, "last_state_change"));
        out.push_back(problem);
    }
    return out;
}

// --- OpManager ---

HubReading HubClients::opManagerDevices(const std::string& json) {
    HubReading reading;
    const auto root = JsonValue::parse(json, "OpManager");
    // Older versions answer with the list alone.
    const auto& rows =
        root.kind == JsonValue::Kind::Array ? root.items : list(root.field("rows"), "OpManager");
    for (const auto& item : rows) {
        HubHost host;
        host.name = shortText(item.string("displayName"));
        if (host.name.empty())
            host.name = shortText(item.string("deviceName"));
        host.address = ipv4(item.string("ipaddress"));
        host.group = shortText(item.string("category"));
        host.vendor = shortText(item.string("vendorName"));
        // 1 critical, 2 trouble, 3 attention, 5 clear, 7 unknown. Critical may mean down; the
        // alarms tell.
        const auto status = plain(item, "statusNum");
        if (status == "5" || status == "2" || status == "3")
            host.state = HostState::Up;
        reading.hosts.push_back(host);
    }
    reading.complete = whole(plain(root, "records")) <= rows.size();
    return reading;
}
void HubClients::opManagerAlarms(HubReading& reading, const std::string& json) {
    const auto root = JsonValue::parse(json, "OpManager");
    for (const auto& item : list(&root, "OpManager")) {
        const auto level = plain(item, "numericSeverity");
        if (level == "5")
            continue; // over
        HubProblem problem;
        problem.host = shortText(item.string("displayName"));
        problem.address = ipv4(item.string("ipAddress"));
        problem.text = shortText(item.string("message"));
        problem.severity = level == "1"                   ? Severity::Critical
                           : level == "2" || level == "4" ? Severity::High
                                                          : Severity::Medium;
        problem.since = whole(plain(item, "modTimeLong")) / 1000U;
        if (item.string("eventType") == "Device Down")
            for (auto& host : reading.hosts)
                if (host.name == problem.host)
                    host.state = HostState::Down;
        reading.problems.push_back(problem);
    }
}

// --- Wazuh and Elastic ---

std::vector<HubProblem> HubClients::elasticAlerts(const std::string& json) {
    const auto root = JsonValue::parse(json, "Elastic");
    const auto* hits = root.field("hits");
    ProblemList out;
    for (const auto& hit : list(hits ? hits->field("hits") : nullptr, "Elastic")) {
        const auto* item = hit.field("_source");
        if (!item)
            continue;
        HubProblem problem;
        problem.host = shortText(
            firstText(*item, {"host.name", "host.hostname", "agent.name", "wazuh.agent.name"}));
        problem.address = firstAddress(*item, {"host.ip", "agent.ip"});
        problem.text =
            firstText(*item, {"kibana.alert.rule.name", "wazuh.rule.title", "rule.description"});
        if (problem.text.empty())
            continue;
        if (const auto level = firstText(*item, {"kibana.alert.severity", "wazuh.rule.level"});
            !level.empty()) {
            problem.severity = namedSeverity(level);
        } else { // Wazuh 4: 0 to 16
            const auto number = whole(firstText(*item, {"rule.level"}));
            problem.severity = number >= 15   ? Severity::Critical
                               : number >= 12 ? Severity::High
                               : number >= 7  ? Severity::Medium
                                              : Severity::Low;
        }
        const auto source = firstAddress(*item, {"source.ip", "data.srcip", "data.src_ip"});
        if (!source.empty())
            problem.text += " (" + source + ")";
        problem.text = shortText(problem.text);
        problem.since = utcTime(firstText(*item, {"@timestamp", "timestamp"}));
        out.add(problem);
    }
    const auto* weak = deep(root, "aggregations.sca.devices.buckets");
    for (const auto& device : weak ? weak->items : std::vector<JsonValue>{}) {
        HubProblem problem;
        problem.host = shortText(device.string("key"));
        if (const auto* address = deep(device, "address.buckets");
            address && !address->items.empty())
            problem.address = ipv4(address->items.front().string("key"));
        const auto count = firstText(device, {"checks.value"});
        problem.severity = Severity::Low;
        problem.text = "Wazuh SCA: " + count + " hardening checks failed";
        problem.textVi = "Wazuh SCA: " + count + " mục cấu hình chưa an toàn";
        out.add(problem);
    }
    return out.take();
}

// --- AiSOC ---

std::vector<HubProblem> HubClients::aisocProblems(const std::vector<std::string>& alertPages,
                                                  const std::string& cases) {
    class Case {
    public:
        std::string name, status;
        HubProblem problem;
        bool used = false;
    };
    std::map<std::string, Case> known;         // by id
    std::map<std::string, std::string> caseOf; // alert id -> case id
    const auto caseRoot = JsonValue::parse(cases, "AiSOC");
    for (const auto& item : list(&caseRoot, "AiSOC")) {
        const auto id = plain(item, "id");
        auto& one = known[id];
        one.name = shortText(plain(item, "case_number"));
        one.status = shortText(plain(item, "status"));
        one.problem.text = shortText(one.name + ": " + item.string("title"));
        one.problem.severity = namedSeverity(item.string("severity"));
        one.problem.since = utcTime(plain(item, "opened_at"));
        if (const auto* alerts = item.field("alert_ids"))
            for (const auto& alert : alerts->items)
                caseOf[alert.text] = id;
    }
    constexpr std::size_t mostDevices = 20;
    ProblemList out;
    for (const auto& page : alertPages) {
        const auto root = JsonValue::parse(page, "AiSOC");
        for (const auto& item : list(root.field("items"), "AiSOC")) {
            HubProblem problem;
            problem.text = item.string("title");
            // What Eye Horus sent there itself is already in its own list.
            if (problem.text.empty() || plain(item, "connector_type") == "eye-horus")
                continue;
            problem.severity = namedSeverity(item.string("severity"));
            problem.since = utcTime(firstText(item, {"event_time", "first_seen", "created_at"}));
            std::vector<std::string> near, names;
            std::string far;
            if (const auto* addresses = item.field("affected_ips"))
                for (const auto& one : addresses->items)
                    if (!ipv4(one.text).empty()) {
                        if (ToolAdvisor::localAddress(one.text))
                            near.push_back(one.text);
                        else if (far.empty())
                            far = one.text;
                    }
            if (const auto* hosts = item.field("affected_hosts"))
                for (const auto& one : hosts->items)
                    if (!shortText(one.text).empty())
                        names.push_back(shortText(one.text));

            auto& vi = problem.detailVi;
            auto& en = problem.detail;
            const auto note = [&](const std::string& inVi, const std::string& inEn) {
                vi += (vi.empty() ? "" : ". ") + inVi;
                en += (en.empty() ? "" : ". ") + inEn;
            };
            auto caseId = plain(item, "case_id");
            if (caseId.empty())
                caseId = caseOf[plain(item, "id")];
            if (const auto found = known.find(caseId); found != known.end()) {
                found->second.used = true;
                note("Vụ " + found->second.name + " (" + found->second.status + ")",
                     "Case " + found->second.name + " (" + found->second.status + ")");
            }
            const auto verdict = plain(item, "disposition");
            problem.confirmed = verdict == "true_positive";
            if (problem.confirmed)
                note("AiSOC kết luận: tấn công thật", "AiSOC verdict: a real attack");
            else if (verdict == "false_positive" || verdict == "benign" ||
                     verdict == "benign_true_positive" || verdict == "duplicate") {
                // Still open there, so it is shown, but it does not raise the risk.
                problem.severity = Severity::Info;
                note("AiSOC kết luận: vô hại hoặc trùng lặp",
                     "AiSOC verdict: harmless or a duplicate");
            }
            std::string techniques;
            if (const auto* all = item.field("mitre_techniques"))
                for (std::size_t i = 0; i < all->items.size() && i < 5; ++i) {
                    problem.techniques.push_back(shortText(all->items[i].text));
                    techniques += (i == 0 ? "" : ", ") + problem.techniques.back();
                }
            if (!techniques.empty())
                note("MITRE ATT&CK: " + techniques, "MITRE ATT&CK: " + techniques);
            if (const auto summary = plain(item, "ai_summary"); !summary.empty())
                note("AI: " + summary, "AI: " + summary);
            vi = shortText(vi);
            en = shortText(en);

            if (!far.empty())
                problem.text += " (" + far + ")";
            problem.text = shortText(problem.text);
            if (near.size() == 1 && names.size() == 1)
                problem.host = names.front();
            if (near.empty() && names.empty())
                out.add(problem);
            for (std::size_t i = 0; i < near.size() && i < mostDevices; ++i) {
                problem.address = near[i];
                out.add(problem);
            }
            for (std::size_t i = 0; near.empty() && i < names.size() && i < mostDevices; ++i) {
                problem.host = names[i];
                out.add(problem);
            }
        }
    }
    // A case without an open alert names no device, but somebody is still working on it.
    for (const auto& one : known)
        if (!one.second.used && !one.second.name.empty())
            out.add(one.second.problem);
    return out.take();
}
std::string HubClients::aisocBody(const OasmReport& report) {
    static constexpr const char* levels[] = {"info", "low", "medium", "high", "critical"};
    Json json;
    json.open('{').field("connector_id", "eye-horus").field("connector_type", "eye-horus");
    json.field("source_format", "json").field("title", report.name);
    json.field("description",
               report.description + (report.solution.empty() ? "" : "\n\n" + report.solution));
    json.field("severity", levels[static_cast<std::size_t>(report.severity)]);
    json.key("tags").open('[').value("eye-horus").close(']').key("events").open('[').open('{');
    // AiSOC takes the affected address from client.ipAddress of an event.
    json.field("message", report.name).key("client").open('{');
    json.field("ipAddress", report.address).close('}').key("ports").open('[');
    for (const auto port : report.ports)
        json.value(std::to_string(port));
    json.close(']').close('}').close(']').close('}');
    return json.text();
}
std::string HubClients::aisocKey(const OasmReport& report) {
    std::uint64_t hash = 14695981039346656037ULL; // FNV-1a
    for (const char c : report.name + "|" + report.description) {
        hash ^= static_cast<unsigned char>(c);
        hash *= 1099511628211ULL;
    }
    return "eye-horus:" + report.address + ":" + std::to_string(hash);
}
std::size_t HubClients::sendAisoc(const HubValues& values, const std::vector<OasmReport>& reports) {
    const auto* system = find("aisoc");
    if (!configured(*system, values))
        throw std::invalid_argument("Connect AiSOC on the Linked view page first");
    validate(*system, values);
    const auto base = serverUrl(get(values, system->fields.front().name));
    std::size_t sent = 0;
    for (const auto& report : reports) {
        try {
            request("AiSOC", base + "/api/v1/alerts/submit",
                    {"X-API-Key: " + get(values, "EYE_HORUS_AISOC_KEY"),
                     "Content-Type: application/json", "Idempotency-Key: " + aisocKey(report)},
                    aisocBody(report));
        } catch (const std::runtime_error& error) {
            throw std::runtime_error(std::string(error.what()) + " (" + std::to_string(sent) +
                                     " sent before this; sending needs the scope alerts:write)");
        }
        ++sent;
    }
    return sent;
}
void HubClients::relocate(HubReading& reading, const std::string& serverHost) {
    if (!NetworkDevice::isValidIPv4(serverHost) || serverHost.rfind("127.", 0) == 0)
        return;
    const auto move = [&](std::string& address) {
        if (address.rfind("127.", 0) == 0)
            address = serverHost;
    };
    for (auto& host : reading.hosts) {
        if (host.name == "localhost" && host.address.empty())
            host.address = serverHost;
        move(host.address);
    }
    for (auto& problem : reading.problems)
        move(problem.address);
}
} // namespace eyehorus
