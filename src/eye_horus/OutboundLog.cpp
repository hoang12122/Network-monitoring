#include "eye_horus/OutboundLog.h"
#include "JsonReader.h"
#include "NetworkDevice.h"
#include "eye_horus/ToolAdvisor.h"

#include <algorithm>
#include <cctype>
#include <charconv>

namespace eyehorus {
namespace {
using Kind = SecurityEvent::Kind;

bool has(const std::string& text, const std::string& part) {
    return text.find(part) != std::string::npos;
}
bool ends(const std::string& text, const std::string& tail) {
    return text.size() >= tail.size() &&
           text.compare(text.size() - tail.size(), tail.size(), tail) == 0;
}
std::uint64_t whole(const std::string& text) {
    std::uint64_t value = 0;
    std::from_chars(text.data(), text.data() + text.size(), value);
    return value;
}
std::string lower(std::string text) {
    for (auto& c : text)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return text;
}
bool client(const std::string& address) {
    return NetworkDevice::isValidIPv4(address) && ToolAdvisor::localAddress(address);
}
std::string next(const std::string& text, std::size_t& at) {
    at = std::min(text.find_first_not_of(' ', at), text.size());
    const auto from = at;
    at = std::min(text.find(' ', at), text.size());
    return text.substr(from, at - from);
}
// "%2e%2e/" and "+" as the web server reads them.
std::string decoded(const std::string& text) {
    std::string out;
    for (std::size_t i = 0; i < text.size(); ++i) {
        unsigned value = 0;
        if (text[i] == '%' && i + 2 < text.size()) {
            const auto parsed =
                std::from_chars(text.data() + i + 1, text.data() + i + 3, value, 16);
            if (parsed.ptr == text.data() + i + 3) {
                out += static_cast<char>(value);
                i += 2;
                continue;
            }
        }
        out += text[i] == '+' ? ' ' : text[i];
    }
    return out;
}
template <std::size_t N> bool any(const std::string& text, const char* const (&parts)[N]) {
    return std::any_of(std::begin(parts), std::end(parts),
                       [&](const char* part) { return has(text, part); });
}
// What the request tries; empty for an ordinary one.
std::string technique(const std::string& path, const std::string& agent) {
    static constexpr const char* injections[] = {
        "union select", "union all select", "' or ", "sleep(", "benchmark(",
        "${jndi:",      "<script",          "$(",    "/bin/sh"};
    static constexpr const char* traversals[] = {"../", "..\\", "/etc/passwd", "win.ini"};
    static constexpr const char* secrets[] = {
        "/.env", "/.git/",     "/.svn/",         "/.aws/",   "/.ssh/",     "/.docker", "id_rsa",
        ".sql",  "/wp-config", "/server-status", "/phpinfo", "/.htpasswd", "/actuator"};
    static constexpr const char* consoles[] = {"/wp-login",        "/phpmyadmin", "/manager/html",
                                               "/solr/",           "/cgi-bin/",   "/boaform",
                                               "/v1.24/containers"};
    static constexpr const char* tools[] = {
        "sqlmap",      "nikto",   "nuclei", "gobuster", "ffuf",           "dirb",        "wpscan",
        "feroxbuster", "masscan", "zgrab",  "hydra",    "nmap scripting", "projectdisc", "wfuzz"};
    if (any(path, injections))
        return "injection";
    if (any(path, traversals))
        return "traversal";
    if (any(path, secrets))
        return "secrets";
    if (any(path, consoles))
        return "console";
    return any(agent, tools) ? "scanner" : "";
}
} // namespace

bool OutboundLog::web(const std::string& text, SecurityEvent& event) {
    // 10.0.0.9 - - [02/Jan/2027:03:04:05 +0700] "GET /.env HTTP/1.1" 404 153 "-" "curl/8"
    std::size_t at = 0;
    const auto source = next(text, at);
    const auto open = text.find("] \"", at);
    if (!NetworkDevice::isValidIPv4(source) || open == std::string::npos ||
        !has(text.substr(at, open - at), " ["))
        return false;
    const auto from = open + 3;
    auto close = from; // the server writes a quote inside the request as \x22 or backslash quote
    while (close < text.size() && text[close] != '"')
        close += text[close] == '\\' ? 2U : 1U;
    if (close >= text.size())
        return false;
    event.feed = "web";
    const auto request = text.substr(from, close - from);
    at = close + 1;
    const auto status = whole(next(text, at));
    const auto agent = text.rfind(" \"");
    event.technique = technique(lower(decoded(request)), agent == std::string::npos || agent < close
                                                             ? std::string()
                                                             : lower(text.substr(agent)));
    if (event.technique.empty()) {
        if (status != 401 && status != 403 && status != 404)
            return false;
        event.technique = "refused";
    }
    event.kind = Kind::Web;
    event.source = source;
    event.served = status >= 200 && status < 300;
    event.severity = event.technique == "refused"                   ? Severity::Info
                     : event.technique == "secrets" && event.served ? Severity::High
                                                                    : Severity::Low;
    event.text = request.substr(0, 200) + " (" + std::to_string(status) + ")";
    return true;
}
bool OutboundLog::aiCall(const std::string& from, const std::string& host, SecurityEvent& event) {
    if (!client(from) || !aiService(host))
        return false;
    event.kind = Kind::AiCall;
    event.severity = Severity::Info;
    event.address = from;
    event.text = lower(host);
    return true;
}
bool OutboundLog::lookup(const std::string& text, SecurityEvent& event) {
    std::size_t at = 0;
    if (text.rfind("query[", 0) == 0) { // dnsmasq: "query[A] api.openai.com from 192.168.1.50"
        event.feed = "dns";
        const auto type = next(text, at), host = next(text, at);
        return next(text, at) == "from" && type == "query[A]" &&
               aiCall(next(text, at), host, event);
    }
    if (text.rfind("info: ", 0) == 0) { // unbound: "info: 192.168.1.50 api.openai.com. A IN"
        at = 6;
        const auto from = next(text, at), host = next(text, at);
        const bool address = next(text, at) == "A";
        if (!NetworkDevice::isValidIPv4(from))
            return false;
        event.feed = "dns";
        return address && aiCall(from, host, event);
    }
    if (const auto query = text.find(": query: "); query != std::string::npos) {
        // BIND: "client @0x7f 192.168.1.50#5312 (api.openai.com): query: api.openai.com IN A +"
        const auto hash = text.find('#');
        if (text.rfind("client ", 0) != 0 || hash == std::string::npos || hash > query)
            return false;
        event.feed = "dns";
        const auto start = text.rfind(' ', hash) + 1;
        at = query + 9;
        const auto host = next(text, at);
        next(text, at);
        return next(text, at) == "A" && aiCall(text.substr(start, hash - start), host, event);
    }
    // Squid: "1798858800.123 921 192.168.1.50 TCP_TUNNEL/200 507 CONNECT api.openai.com:443 - …"
    const auto time = next(text, at);
    next(text, at);
    const auto from = next(text, at), result = next(text, at);
    if (!has(time, ".") || !has(result, "/") ||
        (result.rfind("TCP_", 0) != 0 && result.rfind("NONE", 0) != 0))
        return false;
    event.feed = "dns";
    next(text, at);
    next(text, at);
    auto host = next(text, at);
    if (const auto scheme = host.find("://"); scheme != std::string::npos)
        host.erase(0, scheme + 3);
    return aiCall(from, host.substr(0, host.find_first_of(":/")), event);
}
bool OutboundLog::suricata(const netops::JsonValue& root, SecurityEvent& event) {
    const auto type = root.string("event_type");
    const auto from = root.string("src_ip");
    event.feed = "ids";
    if (type == "tls") {
        const auto* tls = root.field("tls");
        return tls && aiCall(from, tls->string("sni"), event);
    }
    const auto* flow = root.field("flow");
    const auto to = root.string("dest_ip");
    if (type != "flow" || !flow || !client(from) || !NetworkDevice::isValidIPv4(to) ||
        ToolAdvisor::localAddress(to) || whole(to) >= 224)
        return false;
    const auto* sent = flow->field("bytes_toserver");
    event.megabytes = sent ? whole(sent->text) / 1000000 : 0;
    if (!event.megabytes)
        return false;
    event.kind = Kind::Upload;
    event.severity = Severity::Info;
    event.address = from;
    event.text = std::to_string(event.megabytes) + " MB to " + to;
    return true;
}
bool OutboundLog::aiService(const std::string& host) {
    static constexpr const char* names[] = {
        "api.openai.com",
        "openai.azure.com",
        "api.anthropic.com",
        "generativelanguage.googleapis.com",
        "aiplatform.googleapis.com",
        "api.mistral.ai",
        "api.cohere.ai",
        "api.cohere.com",
        "api.groq.com",
        "api.perplexity.ai",
        "api.x.ai",
        "api.deepseek.com",
        "openrouter.ai",
        "api.together.xyz",
        "api.fireworks.ai",
        "api.replicate.com",
        "router.huggingface.co",
        "api-inference.huggingface.co",
        "api.moonshot.ai",
        "api.moonshot.cn",
        "api.z.ai",
        "open.bigmodel.cn",
        "api.minimax.io",
        "api.siliconflow.cn",
        "dashscope.aliyuncs.com",
        "dashscope-intl.aliyuncs.com",
        "api.cerebras.ai",
        "api.sambanova.ai",
        "api.deepinfra.com",
        "api.novita.ai",
        "integrate.api.nvidia.com",
        "gateway.ai.cloudflare.com",
        "ai-gateway.vercel.sh",
        "api.githubcopilot.com",
    };
    auto name = lower(host);
    if (!name.empty() && name.back() == '.')
        name.pop_back();
    if (name.rfind("bedrock-runtime.", 0) == 0 && ends(name, ".amazonaws.com"))
        return true;
    return std::any_of(std::begin(names), std::end(names), [&](const char* known) {
        return name == known || ends(name, std::string(".") + known);
    });
}
} // namespace eyehorus
