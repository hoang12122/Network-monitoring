#include "eye_horus/OasmClient.h"
#include "HttpCall.h"
#include "JsonReader.h"
#include "NetworkDevice.h"
#include "eye_horus/Json.h"
#include "eye_horus/ToolAdvisor.h"

#include <array>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <iterator>
#include <stdexcept>
#include <thread>

namespace eyehorus {
namespace {
constexpr unsigned kPages = 3;
constexpr std::size_t kLongestText = 400;
const std::string kOurReports = "Eye Horus: "; // how the names of our own reports start

std::string setting(const char* name) {
    const char* value = std::getenv(name);
    return value ? value : "";
}
std::string shortText(const std::string& text) {
    auto out = netops::printableText(text);
    for (char& c : out)
        if (c == '\n' || c == '\t')
            c = ' ';
    if (out.size() <= kLongestText)
        return out;
    auto end = kLongestText;
    while (end > 0 && (static_cast<unsigned char>(out[end]) & 0xc0U) == 0x80U)
        --end; // not inside a character
    return out.substr(0, end) + "...";
}
constexpr std::array<const char*, 5> kSeverities{"info", "low", "medium", "high", "critical"};
Severity severity(const std::string& name) {
    for (std::size_t i = 0; i < kSeverities.size(); ++i)
        if (name == kSeverities[i])
            return static_cast<Severity>(i);
    return Severity::Info;
}
std::vector<std::string> texts(const netops::JsonValue& item, const std::string& name) {
    std::vector<std::string> out;
    if (const auto* list = item.field(name))
        for (const auto& value : list->items)
            if (value.kind == netops::JsonValue::Kind::String)
                out.push_back(shortText(value.text));
    return out;
}
bool isTrue(const netops::JsonValue& item, const std::string& name) {
    const auto* value = item.field(name);
    return value && value->kind == netops::JsonValue::Kind::Other && value->text == "true";
}
// OASM answers one request per second for each key.
void pause() {
    std::this_thread::sleep_for(std::chrono::milliseconds(1200));
}
// GET without a body, otherwise POST.
netops::HttpAnswer request(const std::string& base, const std::string& key, const std::string& what,
                           const std::string& body = "") {
    netops::HttpCall call;
    call.url = base + "/api/" + what;
    call.headers = {"Accept: application/json", "x-oasm-api-key: " + key};
    if (!body.empty())
        call.headers.push_back("Content-Type: application/json");
    call.body = body;
    call.proxy = base.rfind("https://", 0) == 0;
    auto answer = call.send("OASM");
    if (answer.status == 429) {
        pause();
        answer = call.send("OASM");
    }
    return answer;
}
void check(const netops::HttpAnswer& answer) {
    if (answer.status == 401)
        throw std::runtime_error("OASM does not accept this key");
    if (answer.status == 429)
        throw std::runtime_error("OASM is busy with this key; try again in a few seconds");
    if (answer.status != 200 && answer.status != 201)
        throw std::runtime_error("OASM answered with status " + std::to_string(answer.status));
}
std::string checkedKey() {
    if (!OasmClient::supported())
        throw std::runtime_error("This build has no HTTPS client; the ready-made packages do");
    if (!OasmClient::configured())
        throw std::runtime_error("OASM is off. To turn it on, set EYE_HORUS_OASM_URL and "
                                 "EYE_HORUS_OASM_KEY (see docs/TOOL_ASSISTANT_VI.md)");
    const auto key = setting("EYE_HORUS_OASM_KEY");
    if (key.size() > 512 || key.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRS"
                                                  "TUVWXYZ0123456789_-.") != std::string::npos)
        throw std::invalid_argument("EYE_HORUS_OASM_KEY is not valid");
    return key;
}
const std::vector<netops::JsonValue>& rows(const netops::JsonValue& root) {
    const auto* data = root.field("data");
    if (!data || data->kind != netops::JsonValue::Kind::Array)
        throw std::runtime_error("OASM sent an answer without a list");
    return data->items;
}
} // namespace

bool OasmClient::supported() {
    return netops::HttpCall::supported();
}
bool OasmClient::configured() {
    return !setting("EYE_HORUS_OASM_URL").empty() && !setting("EYE_HORUS_OASM_KEY").empty();
}
std::string OasmClient::server(const std::string& url) {
    const std::string plain = "http://", secure = "https://";
    const bool encrypted = url.rfind(secure, 0) == 0;
    if (!encrypted && url.rfind(plain, 0) != 0)
        throw std::invalid_argument("EYE_HORUS_OASM_URL must start with http:// or https://");
    auto rest = url.substr(encrypted ? secure.size() : plain.size());
    while (!rest.empty() && rest.back() == '/')
        rest.pop_back();
    const auto colon = rest.find(':');
    const auto host = rest.substr(0, colon);
    bool good = !host.empty() && host.size() < 254 &&
                host.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                       "0123456789.-") == std::string::npos;
    if (good && colon != std::string::npos) {
        unsigned port = 0;
        const char* end = rest.data() + rest.size();
        const auto parsed = std::from_chars(rest.data() + colon + 1, end, port);
        good = parsed.ec == std::errc{} && parsed.ptr == end && port > 0 && port < 65536;
    }
    if (!good)
        throw std::invalid_argument(
            "EYE_HORUS_OASM_URL must be a server address only, such as http://localhost:6276");
    const bool near = host == "localhost" ||
                      (NetworkDevice::isValidIPv4(host) && ToolAdvisor::localAddress(host));
    if (!encrypted && !near)
        throw std::invalid_argument("Use https:// for an OASM server outside the local network: "
                                    "the key would be readable on the way");
    return (encrypted ? secure : plain) + rest;
}
namespace {
std::string seenBy(const std::string& scanner, bool server) {
    if (server)
        return scanner.empty() ? "OASM" : "OASM / " + scanner;
    return scanner.empty() ? "Eye Horus --asm" : scanner;
}
// When OASM last saw it.
std::uint64_t seenAt(const netops::JsonValue& item) {
    const auto updated = Proof::seconds(item.string("updatedAt"));
    return updated ? updated : Proof::seconds(item.string("createdAt"));
}
} // namespace
Proof OasmFinding::proof() const {
    return {seenBy(scanner, server), seen, evidence, false};
}
Proof OasmService::proof() const {
    return {seenBy(scanner, server), seen,
            "TCP " + std::to_string(port) + (evidence.empty() ? "" : " " + evidence),
            evidence.empty()};
}
OasmPage OasmClient::readPage(const std::string& json) {
    const auto root = netops::JsonValue::parse(json, "OASM");
    OasmPage page;
    page.more = isTrue(root, "hasNextPage");
    for (const auto& item : rows(root)) {
        OasmFinding finding;
        finding.name = shortText(item.string("name"));
        if (finding.name.empty() || finding.name.rfind(kOurReports, 0) == 0)
            continue; // what this program sent is no news to it
        finding.host = shortText(item.string("host"));
        for (const auto& text : {item.string("ipAddress"), item.string("host")})
            if (finding.address.empty() && NetworkDevice::isValidIPv4(text))
                finding.address = text;
        for (const auto& text : texts(item, "ports")) {
            std::uint16_t port = 0;
            const char* end = text.data() + text.size();
            const auto parsed = std::from_chars(text.data(), end, port);
            if (parsed.ec == std::errc{} && parsed.ptr == end && port != 0)
                finding.ports.push_back(port);
        }
        finding.cves = texts(item, "cveId");
        finding.solution = shortText(item.string("solution"));
        if (const auto* tool = item.field("tool"))
            finding.scanner = shortText(tool->string("name"));
        finding.severity = severity(item.string("severity"));
        finding.knownExploited = isTrue(item, "isKnownExploited");
        finding.seen = seenAt(item);
        finding.server = true;
        page.findings.push_back(finding);
    }
    return page;
}
std::vector<OasmService> OasmClient::readServices(const std::string& json) {
    const auto root = netops::JsonValue::parse(json, "OASM");
    std::vector<OasmService> out;
    for (const auto& item : rows(root)) {
        OasmService service;
        const auto* port = item.field("port");
        const auto text = port ? port->text : std::string();
        const char* end = text.data() + text.size();
        const auto parsed = std::from_chars(text.data(), end, service.port);
        if (parsed.ec != std::errc{} || parsed.ptr != end || service.port == 0)
            continue;
        const auto name = item.string("value"); // "host:port"
        service.host = shortText(name.substr(0, name.rfind(':')));
        auto addresses = texts(item, "ipAddresses");
        addresses.push_back(service.host);
        for (const auto& address : addresses)
            if (service.address.empty() && NetworkDevice::isValidIPv4(address))
                service.address = address;
        service.seen = seenAt(item);
        service.server = true;
        out.push_back(service);
    }
    return out;
}
OasmResult OasmClient::fetch() {
    const auto key = checkedKey();
    const auto base = server(setting("EYE_HORUS_OASM_URL"));
    OasmResult result;
    for (unsigned number = 1; number <= kPages; ++number) {
        if (number > 1)
            pause();
        const auto answer =
            request(base, key,
                    "vulnerabilities?limit=100&sortBy=severity&sortOrder=DESC&page=" +
                        std::to_string(number));
        if (answer.status == 403)
            throw std::runtime_error("The OASM key needs the permission vulnerability.read");
        check(answer);
        auto page = readPage(answer.body);
        result.findings.insert(result.findings.end(),
                               std::make_move_iterator(page.findings.begin()),
                               std::make_move_iterator(page.findings.end()));
        result.complete = !page.more;
        if (!page.more)
            break;
    }
    pause();
    std::string ports;
    for (const auto port : ToolAdvisor::riskyPorts())
        ports += (ports.empty() ? "%22" : ",%22") + std::to_string(port) + "%22";
    // {"logic":"and","items":[{"field":"port","op":"in","value":[...]}]}
    const auto answer =
        request(base, key,
                "assets?limit=100&filter=%7B%22logic%22:%22and%22,%22items%22:%5B%7B"
                "%22field%22:%22port%22,%22op%22:%22in%22,%22value%22:%5B" +
                    ports + "%5D%7D%5D%7D");
    if (answer.status != 403) { // optional permission asset.read
        check(answer);
        result.services = readServices(answer.body);
        result.servicesRead = true;
    }
    return result;
}
bool OasmClient::reportsConfigured() {
    return configured() && !setting("EYE_HORUS_OASM_ASSET").empty();
}
std::string OasmClient::reportHost() {
    const auto host = setting("EYE_HORUS_OASM_ASSET");
    if (host.empty())
        throw std::runtime_error("Set EYE_HORUS_OASM_ASSET to a host that is already in OASM, such "
                                 "as the domain of your office (see docs/TOOL_ASSISTANT_VI.md)");
    if (host.size() > 253 || host.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRS"
                                                    "TUVWXYZ0123456789.-") != std::string::npos)
        throw std::invalid_argument("EYE_HORUS_OASM_ASSET must be a host name or an IPv4 address");
    return host;
}
std::string OasmClient::reportHostId(const std::string& json, const std::string& host) {
    const auto root = netops::JsonValue::parse(json, "OASM");
    for (const auto& item : rows(root)) {
        const auto id = item.string("id");
        if (item.string("host") == host && id.size() == 36 &&
            id.find_first_not_of("0123456789abcdefABCDEF-") == std::string::npos)
            return id;
    }
    throw std::runtime_error("OASM has no host " + host + "; add it there as a target first");
}
std::string OasmClient::reportBody(const OasmReport& report, const std::string& hostId) {
    Json json;
    json.open('{').field("assetId", hostId).field("name", kOurReports + report.name);
    json.field("severity", kSeverities.at(static_cast<std::size_t>(report.severity)));
    json.field("description", report.description).field("solution", report.solution);
    json.field("ipAddress", report.address);
    json.key("ports").open('[');
    for (const auto port : report.ports)
        json.value(std::to_string(port));
    json.close(']').key("tags").open('[').value("eye-horus").close(']');
    return json.close('}').text();
}
OasmSent OasmClient::send(const std::vector<OasmReport>& reports) {
    const auto key = checkedKey();
    const auto base = server(setting("EYE_HORUS_OASM_URL"));
    const auto host = reportHost();
    const auto hosts = request(base, key, "assets/host?limit=100&value=" + host);
    if (hosts.status == 403)
        throw std::runtime_error("The OASM key needs the permission asset.read");
    check(hosts);
    const auto id = reportHostId(hosts.body, host);
    OasmSent sent;
    for (std::size_t i = 0; i < reports.size() && i < kMostReports; ++i) {
        pause();
        try {
            const auto answer = request(base, key, "vulnerabilities", reportBody(reports[i], id));
            if (answer.status == 403)
                throw std::runtime_error("The OASM key needs the permission vulnerability.write");
            check(answer);
            const auto status = netops::JsonValue::parse(answer.body, "OASM").string("status");
            ++(status == "created"               ? sent.created
               : status == "previously_rejected" ? sent.rejected
                                                 : sent.updated);
        } catch (const std::exception& e) {
            throw std::runtime_error(std::string(e.what()) + " (" + std::to_string(i) + " of " +
                                     std::to_string(reports.size()) + " were sent)");
        }
    }
    return sent;
}
} // namespace eyehorus
