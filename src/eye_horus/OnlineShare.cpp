#include "eye_horus/OnlineShare.h"
#include "eye_horus/WebConsole.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <random>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace eyehorus {
namespace {
constexpr const char* kCookie = "eye_horus_guest";
constexpr const char* kTemporary = ".trycloudflare.com";
constexpr std::size_t kGuestLimit = 50;

std::int64_t nowMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}
std::string trimmed(const std::string& text) {
    const auto first = text.find_first_not_of(" \t\r\n\"'");
    return first == std::string::npos
               ? std::string()
               : text.substr(first, text.find_last_not_of(" \t\r\n\"'") - first + 1);
}
bool same(const std::string& a, const std::string& b) {
    if (a.size() != b.size())
        return false;
    unsigned difference = 0;
    for (std::size_t i = 0; i < a.size(); ++i)
        difference |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
    return difference == 0;
}
std::string cloudflared() {
    auto path = LocalPrograms::find("cloudflared");
#if defined(_WIN32)
    for (const char* name : {"ProgramFiles(x86)", "ProgramFiles"}) {
        const char* folder = std::getenv(name);
        const auto file = std::filesystem::path(folder ? folder : "") / "cloudflared" /
                          "cloudflared.exe"; // where its installer puts it
        std::error_code ec;
        if (path.empty() && folder && std::filesystem::is_regular_file(file, ec))
            path = file.string();
    }
#endif
    return path;
}
HttpResponse redirect() {
    HttpResponse response;
    response.status = 303;
    response.headers.emplace_back("Location", "/");
    return response;
}
} // namespace

OnlineShare::OnlineShare(const std::string& dataDir, View view)
    : folder_(dataDir), view_(std::move(view)),
      server_([this](const HttpRequest& request) { return handle(request); }) {
    load();
}
OnlineShare::~OnlineShare() {
    const std::lock_guard<std::mutex> control(control_);
    close();
}

// --- Settings ---

void OnlineShare::load() {
    std::ifstream in(folder_ / "share.conf");
    for (std::string line; std::getline(in, line);) {
        const auto space = line.find(' ');
        if (space == std::string::npos)
            continue;
        const auto name = line.substr(0, space), value = line.substr(space + 1);
        if (name == "on")
            settings_.on = value == "1";
        else if (name == "domain")
            settings_.domain = value == "1";
        else if (name == "hostname")
            settings_.hostname = cleanHostname(value);
        else if (name == "token")
            settings_.token = value;
        else if (name == "guest" && value.size() > 20 && settings_.guests.size() < kGuestLimit) {
            Guest guest;
            guest.code = value.substr(0, 19);
            guest.name = value.substr(20);
            settings_.guests.push_back(guest);
        }
    }
}
void OnlineShare::store() const {
    std::string text = std::string("on ") + (settings_.on ? "1" : "0") + "\ndomain " +
                       (settings_.domain ? "1" : "0") + "\n";
    if (!settings_.hostname.empty())
        text += "hostname " + settings_.hostname + "\n";
    if (!settings_.token.empty())
        text += "token " + settings_.token + "\n";
    for (const auto& guest : settings_.guests)
        text += "guest " + guest.code + " " + guest.name + "\n";
    if (!PrivateFile::write(folder_ / "share.conf", text))
        throw std::runtime_error("Cannot write share.conf in the data folder");
}
std::string OnlineShare::makeCode() {
    // 31 characters that are hard to confuse, 16 of them: about 79 bits, beyond guessing.
    const std::string letters = "23456789abcdefghjkmnpqrstuvwxyz";
    std::random_device random;
    std::string code;
    while (code.size() < 19) {
        if (code.size() % 5 == 4) {
            code += '-';
            continue;
        }
        const auto pick = random() & 31U;
        if (pick < letters.size())
            code += letters[pick];
    }
    return code;
}
std::string OnlineShare::cleanHostname(const std::string& text) {
    auto host = trimmed(text);
    if (const auto scheme = host.find("://"); scheme != std::string::npos)
        host.erase(0, scheme + 3);
    host = host.substr(0, host.find_first_of("/:?#"));
    std::transform(host.begin(), host.end(), host.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    const bool valid =
        host.size() > 3 && host.size() < 254 && host.find('.') != std::string::npos &&
        host.find("..") == std::string::npos && host.front() != '.' && host.back() != '.' &&
        host.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-.") == std::string::npos;
    return valid ? host : std::string();
}
std::string OnlineShare::cleanToken(const std::string& text) {
    std::istringstream words(trimmed(text));
    std::string token;
    for (std::string word; words >> word;)
        token = word;
    const bool valid =
        token.size() > 40 && token.size() < 2000 && token.rfind("eyJ", 0) == 0 &&
        std::all_of(token.begin(), token.end(), [](unsigned char c) {
            return std::isalnum(c) || c == '=' || c == '+' || c == '/' || c == '-' || c == '_';
        });
    return valid ? token : std::string();
}
void OnlineShare::invite(const std::string& name) {
    const auto clean = trimmed(name);
    if (clean.empty() || clean.size() > 60 || clean.find_first_of("\r\n") != std::string::npos)
        throw std::invalid_argument("Enter the name of the person, at most 60 characters");
    const std::lock_guard<std::mutex> lock(mutex_);
    if (settings_.guests.size() >= kGuestLimit)
        throw std::invalid_argument("At most 50 people can be invited");
    Guest guest;
    guest.name = clean;
    guest.code = makeCode();
    settings_.guests.push_back(guest);
    store();
}
void OnlineShare::remove(const std::string& code) {
    const std::lock_guard<std::mutex> lock(mutex_);
    auto& guests = settings_.guests;
    guests.erase(std::remove_if(guests.begin(), guests.end(),
                                [&](const Guest& guest) { return guest.code == code; }),
                 guests.end());
    store();
}

// --- Tunnel ---

void OnlineShare::readLine(const std::string& line) {
    const std::lock_guard<std::mutex> lock(mutex_);
    if (const auto end = line.find(kTemporary); end != std::string::npos && !settings_.domain) {
        const auto begin = line.rfind("https://", end);
        const auto host =
            begin == std::string::npos
                ? std::string()
                : cleanHostname(line.substr(begin, end - begin) + std::string(kTemporary));
        if (!host.empty() && host != "api.trycloudflare.com")
            host_ = host;
    }
    if (line.find("Registered tunnel connection") != std::string::npos) {
        connected_ = true;
        problem_.clear();
    } else if (!connected_ && (line.find(" ERR ") != std::string::npos ||
                               line.find("failed") != std::string::npos ||
                               line.find("not valid") != std::string::npos)) {
        const auto mark = line.find(" ERR ");
        const auto text = mark == std::string::npos ? line : line.substr(mark + 5);
        // Its list of advice follows the error; the first line says what happened.
        if (text.rfind("Configuration file", 0) != 0 && text.rfind("  ", 0) != 0 &&
            text.rfind("Please try", 0) != 0)
            problem_ = trimmed(text).substr(0, 300);
    }
}
void OnlineShare::open(std::uint16_t port) {
    server_.start(port);
    const std::lock_guard<std::mutex> lock(mutex_);
    open_ = true;
    connected_ = ended_ = service_ = false;
    host_.clear();
    problem_.clear();
}
void OnlineShare::close() {
    tunnel_.stop();
    server_.stop();
    const std::lock_guard<std::mutex> lock(mutex_);
    open_ = connected_ = ended_ = service_ = false;
    host_.clear();
    problem_.clear();
}
bool OnlineShare::startTunnel(const Settings& settings) {
    const auto program = cloudflared();
    if (program.empty())
        return false;
#if defined(_WIN32)
    const auto config = (folder_ / "cloudflared.yml").string();
    std::ofstream(config) << "no-autoupdate: true\n";
#else
    const std::string config = "/dev/null";
#endif
    // Its own configuration: one of the person's would turn temporary addresses off.
    std::vector<std::string> command{program, "tunnel", "--config", config, "--no-autoupdate"};
    std::map<std::string, std::string> environment;
    if (settings.domain) {
        command.emplace_back("run");
        environment["TUNNEL_TOKEN"] = settings.token; // not visible in the process list
    } else {
        command.emplace_back("--url");
        command.push_back("http://127.0.0.1:" + std::to_string(server_.port()));
    }
    started_ = std::chrono::steady_clock::now();
    return tunnel_.start(command, environment, [this](const std::string& line) { readLine(line); });
}
void OnlineShare::startTemporary() {
    const std::lock_guard<std::mutex> control(control_);
    if (cloudflared().empty())
        throw std::runtime_error("cloudflared is not installed on this computer");
    close();
    Settings settings;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        settings_.domain = false;
        settings_.on = false; // the address is new each time, so it is never resumed
        store();
        settings = settings_;
    }
    open(0);
    if (!startTunnel(settings)) {
        close();
        throw std::runtime_error("cloudflared could not be started");
    }
}
void OnlineShare::startDomain(const std::string& hostname, const std::string& token, bool keep) {
    const std::lock_guard<std::mutex> control(control_);
    const auto host = cleanHostname(hostname);
    if (host.empty())
        throw std::invalid_argument("Enter the address you chose, for example eye.example.com");
    auto key = cleanToken(token);
    if (key.empty() && !trimmed(token).empty())
        throw std::invalid_argument("This is not a tunnel token; it starts with eyJ");
    if (keep && key.empty()) {
        const std::lock_guard<std::mutex> lock(mutex_);
        key = settings_.token;
    }
    close();
    Settings settings;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        settings_.domain = true;
        settings_.hostname = host;
        settings_.token = key;
        settings = settings_;
    }
    if (!key.empty() && cloudflared().empty())
        throw std::runtime_error("cloudflared is not installed on this computer");
    try {
        open(kPort);
    } catch (const std::runtime_error&) {
        throw std::runtime_error("Port 8766 is used by another program");
    }
    const bool started = key.empty() || startTunnel(settings);
    if (!started) {
        close();
        throw std::runtime_error("cloudflared could not be started");
    }
    const std::lock_guard<std::mutex> lock(mutex_);
    host_ = host;
    service_ = key.empty();
    settings_.on = true;
    store();
}
void OnlineShare::stop() {
    const std::lock_guard<std::mutex> control(control_);
    close();
    const std::lock_guard<std::mutex> lock(mutex_);
    settings_.on = false;
    store();
}
void OnlineShare::tend() {
    std::unique_lock<std::mutex> control(control_, std::try_to_lock);
    if (!control.owns_lock())
        return;
    Settings settings;
    bool isOpen = false;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        settings = settings_;
        isOpen = open_;
    }
    if (!isOpen && settings.on && settings.domain &&
        started_ == std::chrono::steady_clock::time_point()) {
        started_ = std::chrono::steady_clock::now(); // one attempt per run
        control.unlock();
        try {
            startDomain(settings.hostname, settings.token, true);
        } catch (const std::exception& e) {
            const std::lock_guard<std::mutex> lock(mutex_);
            problem_ = e.what();
        }
        return;
    }
    if (!isOpen || (settings.domain && settings.token.empty()) || tunnel_.running())
        return;
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        connected_ = false;
        ended_ = true;
    }
    if (settings.domain && std::chrono::steady_clock::now() - started_ > std::chrono::seconds(30)) {
        if (startTunnel(settings)) {
            const std::lock_guard<std::mutex> lock(mutex_);
            ended_ = false;
        }
    }
}
bool OnlineShare::active() const {
    const std::lock_guard<std::mutex> lock(mutex_);
    return open_;
}
void OnlineShare::write(Json& json) const {
    const auto program = cloudflared();
    const std::lock_guard<std::mutex> lock(mutex_);
    const char* state = !open_                         ? "off"
                        : ended_                       ? "ended"
                        : connected_ && !host_.empty() ? "online"
                        : service_                     ? "service"
                                                       : "starting";
    json.field("state", state).field("domain", settings_.domain);
    json.field("url", open_ && !host_.empty() ? "https://" + host_ : std::string());
    json.field("hostname", settings_.hostname).field("token", !settings_.token.empty());
    json.field("problem", problem_).field("installed", !program.empty());
    json.field("port", unsigned{kPort}).key("guests").open('[');
    for (const auto& guest : settings_.guests) {
        json.open('{').field("name", guest.name).field("code", guest.code);
        json.key("seen");
        if (guest.seenMs)
            json.value(guest.seenMs);
        else
            json.null();
        json.field("watching", guest.seenMs != 0 && nowMs() - guest.seenMs < 15000).close('}');
    }
    json.close(']');
}

// --- What visitors get ---

bool OnlineShare::welcome(const std::string& code) {
    const std::lock_guard<std::mutex> lock(mutex_);
    bool found = false;
    for (auto& guest : settings_.guests)
        if (same(guest.code, code)) {
            guest.seenMs = nowMs();
            found = true;
        }
    return found;
}
HttpResponse OnlineShare::login(const HttpRequest& request) {
    std::string code;
    for (const unsigned char c : request.value("code"))
        if (std::isalnum(c)) {
            if (code.size() % 5 == 4)
                code += '-';
            code += static_cast<char>(std::tolower(c));
        }
    if (!welcome(code)) {
        auto response = redirect();
        response.headers.back().second = "/?wrong=1";
        return response;
    }
    auto response = redirect();
    response.headers.emplace_back("Set-Cookie",
                                  std::string(kCookie) + "=" + code +
                                      "; Path=/; Max-Age=2592000; HttpOnly; Secure; SameSite=Lax");
    return response;
}
HttpResponse OnlineShare::handle(const HttpRequest& request) {
    HttpResponse response;
    const auto refuse = [&](int status, const char* text) {
        response.status = status;
        response.body = Json().open('{').field("error", text).close('}').text();
        return response;
    };
    const auto host = request.header("host");
    const auto port = ":" + std::to_string(server_.port());
    {
        const std::lock_guard<std::mutex> lock(mutex_);
        if (!host_.empty() && cleanHostname(host) == host_) {
            if (service_)
                connected_ = true; // the service of cloudflared reaches us
        } else if (host != "127.0.0.1" + port && host != "localhost" + port) {
            return refuse(403, "Eye Horus expects another host name");
        }
    }
    const bool get = request.method == "GET";
    if (!get && request.method == "POST" && request.path == "/login")
        return login(request);
    if (!get && request.method == "POST" && request.path == "/logout") {
        response = redirect();
        response.headers.emplace_back("Set-Cookie", std::string(kCookie) +
                                                        "=; Path=/; Max-Age=0; HttpOnly; Secure; "
                                                        "SameSite=Lax");
        return response;
    }
    if (!get)
        return refuse(405, "View only");
    if (request.path.rfind("/api/", 0) == 0)
        return welcome(request.cookie(kCookie)) ? view_(request)
                                                : refuse(401, "Enter your invitation code again");
    const bool start = request.path == "/";
    const bool known = start && welcome(request.cookie(kCookie));
    const auto* asset = findWebAsset(!start ? request.path : known ? "/index.html" : "/login.html");
    if (!asset)
        return refuse(404, "Not found");
    response.type = asset->type;
    response.body.assign(reinterpret_cast<const char*>(asset->bytes), asset->size);
    if (start) {
        const std::string plain = known ? "data-guest=\"0\"" : "data-wrong=\"0\"";
        if (known || request.value("wrong") == "1")
            if (const auto at = response.body.find(plain); at != std::string::npos)
                response.body[at + plain.size() - 2] = '1';
        response.headers.emplace_back(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'");
        response.headers.emplace_back("X-Robots-Tag", "noindex");
    }
    return response;
}
} // namespace eyehorus
