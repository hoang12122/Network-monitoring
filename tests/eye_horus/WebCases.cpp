#include "SimulationMonitor.h"
#include "eye_horus/WebConsole.h"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <vector>

using namespace eyehorus;
namespace {
void require(bool ok, const std::string& what) {
    if (!ok)
        throw std::runtime_error(what);
}
bool has(const std::string& text, const std::string& part) {
    return text.find(part) != std::string::npos;
}
class Folder {
public:
    Folder()
        : path_(std::filesystem::temp_directory_path() /
                ("eye-horus-web-" +
                 std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))) {
        std::filesystem::create_directory(path_);
    }
    ~Folder() {
        std::error_code ignored;
        std::filesystem::remove_all(path_, ignored);
    }
    Folder(const Folder&) = delete;
    Folder& operator=(const Folder&) = delete;
    std::string text() const {
        return path_.string();
    }

private:
    std::filesystem::path path_;
};
// A console on simulated monitors: nothing here reaches the network.
class Fixture {
public:
    Folder folder;
    AppController controller;
    TrafficRecorder traffic;
    WebConsole console;
    Fixture()
        : controller(std::make_unique<SimulationMonitor>(), std::make_unique<SimulationMonitor>(),
                     folder.text()),
          traffic(folder.text()), console(controller, traffic, key()) {
        console.setPort(8765);
    }
    static std::string key() {
        return std::string(32, 'a');
    }
    static HttpRequest request(const std::string& method, const std::string& path) {
        HttpRequest r;
        r.method = method;
        r.path = path;
        r.headers["host"] = "127.0.0.1:8765";
        r.headers["cookie"] = "other=1; eye_horus_8765=" + key();
        r.headers["x-eye-horus"] = "1";
        return r;
    }
    std::string post(const std::string& path, const std::string& form) {
        auto r = request("POST", path);
        HttpServer::parseForm(form, r.values);
        return console.handle(r).body;
    }
};

void json() {
    Json j;
    j.open('{').field("text", "a\"\\\n\x01 é \xff\xc0\xaf").key("list").open('[');
    j.value(1).value(-2.5).value(0.0004).value(true).null().close(']');
    j.field("big", std::uint64_t{18446744073709551615U}).field("bad", 0.0 / 1e-300 * 1e300);
    j.key("empty").open('{').close('}').close('}');
    require(j.text() == "{\"text\":\"a\\\"\\\\\\u000a\\u0001 é ???\",\"list\":[1,-2.5,0,true,null],"
                        "\"big\":18446744073709551615,\"bad\":0,\"empty\":{}}",
            j.text());
}
void requests() {
    HttpRequest r;
    require(HttpServer::parseHead("GET /api/a%20b?x=1&y=%C4%91+z HTTP/1.1\r\nHost: h\r\n"
                                  "Cookie:  a=1; bb=2 \r\n",
                                  r),
            "valid head");
    require(r.path == "/api/a b" && r.value("x") == "1" && r.value("y") == "đ z", "query");
    require(r.header("host") == "h" && r.cookie("bb") == "2" && r.cookie("b").empty(), "headers");
    for (const char* bad :
         {"", "GET\r\n", "GET http://x/ HTTP/1.1\r\n", "GET / FTP\r\n", "GET / HTTP/1.1",
          "GET / HTTP/1.1\r\nbroken\r\n", "GET / HTTP/1.1\r\nHost: a\r\nhost: b\r\n"}) {
        HttpRequest other;
        require(!HttpServer::parseHead(bad, other), std::string("refused: ") + bad);
    }
}
void access() {
    Fixture f;
    auto r = Fixture::request("GET", "/api/state");
    require(f.console.handle(r).status == 200, "cookie accepted");
    r.headers["host"] = "attacker.example:8765";
    require(f.console.handle(r).status == 403, "foreign host name refused");
    r = Fixture::request("GET", "/api/state");
    r.headers["cookie"] = "eye_horus_8765=" + std::string(32, 'b');
    require(f.console.handle(r).status == 403, "wrong key refused");
    r.headers.erase("cookie");
    require(f.console.handle(r).status == 403 && f.console.handle(r).body.size() < 200, "no key");
    r.path = "/";
    require(f.console.handle(r).status == 403, "page without key refused");
    r.values["key"] = Fixture::key();
    const auto page = f.console.handle(r);
    require(page.status == 200 && has(page.body, "app.js") && page.headers.size() == 2, "page");
    auto post = Fixture::request("POST", "/api/quit");
    post.headers.erase("x-eye-horus");
    require(f.console.handle(post).status == 403, "form of another site refused");
    post.headers["x-eye-horus"] = "1";
    post.headers["origin"] = "http://attacker.example";
    require(f.console.handle(post).status == 403 && !f.console.quitRequested(), "foreign origin");
    post.headers["origin"] = "http://127.0.0.1:8765";
    require(f.console.handle(post).status == 200 && f.console.quitRequested(), "own page");
    require(f.console.handle(Fixture::request("GET", "/api/quit")).status == 404,
            "no action by GET");
    require(f.console.handle(Fixture::request("DELETE", "/")).status == 405, "method");
    const auto one = WebConsole::makeKey();
    require(one.size() == 32 && one != WebConsole::makeKey(), "random key");
}
void devices() {
    Fixture f;
    require(has(f.post("/api/device", "name=Router&ip=192.168.1.1&ports=443,+80;80"), "\"id\":1"),
            "added");
    auto state = f.console.handle(Fixture::request("GET", "/api/state")).body;
    require(has(state, "\"ports\":[80,443]") && has(state, "\"health\":\"unknown\""), state);
    for (const char* bad : {"name=&ip=192.168.1.2", "name=a&ip=300.1.1.1",
                            "name=a&ip=192.168.1.2&ports=70000", "name=a&ip=192.168.1.1"}) {
        bool refused = false;
        try {
            f.post("/api/device", bad);
        } catch (const std::exception&) {
            refused = true;
        }
        require(refused, std::string("refused: ") + bad);
    }
    f.post("/api/device", "id=1&name=Main&ip=192.168.1.1&ports=&enabled=0");
    state = f.console.handle(Fixture::request("GET", "/api/state")).body;
    require(has(state, "\"name\":\"Main\"") && has(state, "\"health\":\"off\""), "updated");
    std::ifstream saved(f.folder.text() + "/devices.csv");
    const std::string csv{std::istreambuf_iterator<char>(saved), std::istreambuf_iterator<char>()};
    require(has(csv, "Main"), "saved at once");
    auto same = Fixture::request("GET", "/api/state");
    const auto at = state.find(':') + 1;
    same.values["revision"] = state.substr(at, state.find(',') - at);
    // saving changed the message, so ask twice: the second answer is only the revision
    same.values["revision"] = f.console.handle(same).body.substr(12);
    same.values["revision"] =
        same.values["revision"].substr(0, same.values["revision"].find_first_not_of("0123456789"));
    require(!has(f.console.handle(same).body, "devices"), "nothing new, short answer");
    auto file = Fixture::request("GET", "/api/captures/file");
    for (const char* bad : {"../devices.csv", "capture-1/../x.pcap", "capture-.pcap", ""}) {
        file.values["name"] = bad;
        bool refused = false;
        try {
            f.console.handle(file);
        } catch (const std::invalid_argument&) {
            refused = true;
        }
        require(refused, std::string("path refused: ") + bad);
    }
    require(has(f.post("/api/device/delete", "ids=1"), "true"), "deleted");
    require(f.controller.getSnapshot().getDevices().empty(), "list empty");
}
void traffic() {
    Folder folder;
    netops::InterfaceCounters now;
    now.name = now.label = "eth0";
    TrafficRecorder recorder(folder.text(),
                             [&] { return std::vector<netops::InterfaceCounters>{now}; });
    recorder.sample(1000, 1700000000000U);
    require(recorder.series("eth0", 60).empty(), "one reading is no rate");
    now.rx = 2000;
    now.tx = 500;
    now.rxPackets = 20;
    recorder.sample(3000, 1700000002000U);
    auto points = recorder.series("eth0", 60);
    require(points.size() == 1 && points[0].rxBytes == 1000 && points[0].txBytes == 250 &&
                points[0].rxPackets == 10,
            "rate per second");
    now.rx = 10; // the interface was reset
    recorder.sample(4000, 1700000003000U);
    now.rx = 110;
    recorder.sample(5000, 1700000004000U);
    points = recorder.series("eth0", 60);
    require(points.size() == 2 && points[1].rxBytes == 100, "no spike after a reset");
    require(recorder.interfaces().at(0).sessionRx == 2100, "session total");
    require(recorder.series("other", 60).empty(), "unknown interface");
    std::vector<TrafficPoint> many(1000);
    for (std::size_t i = 0; i < many.size(); ++i)
        many[i] = {i, static_cast<double>(i % 2) * 10, 0, 0, 0};
    const auto fewer = TrafficRecorder::thin(many, 100);
    require(fewer.size() == 100 && fewer[0].rxBytes == 5 && fewer.back().unixMs == 999, "thinned");
}
void journal() {
    if (!netops::OperationsJournal::supported())
        return;
    Folder folder;
    netops::InterfaceCounters now;
    now.name = now.label = "eth0";
    TrafficRecorder recorder(folder.text(),
                             [&] { return std::vector<netops::InterfaceCounters>{now}; });
    for (std::uint64_t second = 1; second <= 61; ++second) {
        now.rx += 1000;
        recorder.sample(second * 1000, 1700000000000U + second * 1000);
    }
    const auto points = recorder.series("eth0", 86400);
    require(points.size() == 1 && points[0].rxBytes > 999 && points[0].rxBytes < 1001,
            "one window a minute reaches the long chart");
}
void capture() {
    Folder folder;
    CaptureJob job(folder.text());
    // IPv4 TCP 192.168.1.10:50000 to 192.168.1.20:443, SYN.
    std::vector<unsigned char> frame{
        2, 0,   0, 0, 0,  1, 2, 0, 0,   0,   0,    2,  8,    0,    0x45, 0,  0,   40,
        0, 0,   0, 0, 64, 6, 0, 0, 192, 168, 1,    10, 192,  168,  1,    20, 195, 80,
        1, 187, 0, 0, 0,  1, 0, 0, 0,   0,   0x50, 2,  0xff, 0xff, 0,    0,  0,   0};
    job.count(frame.data(), frame.size(), frame.size(), 1, 1700000000000000U);
    job.count(frame.data(), frame.size(), frame.size(), 1, 1700000001000000U);
    Json json;
    job.write(json);
    require(has(json.text(), "\"frames\":2") && has(json.text(), "\"syns\":2"), json.text());
    require(has(json.text(), "[\"192.168.1.10 - 192.168.1.20 TCP 443\",2,108]"), json.text());
    require(has(json.text(), "[1700000000000,54,0,0,0,0,0]"), json.text());
    CaptureJob::Request request;
    request.interfaceName = "no-such-interface";
    bool refused = false;
    try {
        job.start(request);
    } catch (const std::invalid_argument&) {
        refused = true;
    }
    require(refused && !job.running(), "unknown interface refused");
}
void server() {
    HttpServer server([](const HttpRequest& r) {
        if (r.path == "/fail")
            throw std::runtime_error("no \"luck\"");
        HttpResponse response;
        response.body = r.path + r.value("a");
        return response;
    });
    server.start(0);
    require(server.port() != 0, "free port");
    require(HttpServer::localGet(server.port(), "/x?a=1") == "/x1", "round trip");
    require(HttpServer::localGet(server.port(), "/fail").empty(), "an exception is no answer 200");
    require(HttpServer::localGet(server.port(), "/" + std::string(40000, 'a')).empty(), "too long");
    HttpServer second([](const HttpRequest&) { return HttpResponse(); });
    bool refused = false;
    try {
        second.start(server.port());
    } catch (const std::runtime_error&) {
        refused = true;
    }
    require(refused, "port in use");
    server.stop();
    require(HttpServer::localGet(server.port(), "/x").empty(), "stopped");
}
void share() {
    require(OnlineShare::cleanHostname(" https://Eye.Example.com/x?y ") == "eye.example.com",
            "url");
    for (const char* bad : {"", "localhost", "a b.com", "a..b", ".com", "x.com\nX: y"})
        require(OnlineShare::cleanHostname(bad).empty(), std::string("refused: ") + bad);
    const std::string token = "eyJ" + std::string(60, 'a') + "==";
    require(OnlineShare::cleanToken("sudo cloudflared service install " + token) == token, "token");
    require(OnlineShare::cleanToken("hello").empty(), "no token");

    Fixture f;
    f.post("/api/device", "name=Router&ip=192.168.1.1&notes=secret");
    auto& online = f.console.share();
    online.invite(" Minh\t");
    online.startDomain("eye.example.com", "", false); // as if cloudflared ran as a service
    require(online.active(), "open");
    Json json;
    json.open('{');
    online.write(json);
    const auto text = json.close('}').text();
    require(has(text, "\"state\":\"service\"") && has(text, "\"name\":\"Minh\""), text);
    const auto code = text.substr(text.find("\"code\":\"") + 8, 19);

    HttpRequest r;
    r.method = "GET";
    r.path = "/api/state";
    r.headers["host"] = "eye.example.com";
    require(online.handle(r).status == 401, "nothing without a code");
    r.headers["cookie"] = "eye_horus_8765=" + Fixture::key();
    r.values["key"] = Fixture::key();
    require(online.handle(r).status == 401, "the local key does not count here");
    r.path = "/";
    require(has(online.handle(r).body, "action=\"/login\""), "sign-in page");
    HttpRequest login = r;
    login.method = "POST";
    login.path = "/login";
    login.values["code"] = std::string(19, 'a');
    require(online.handle(login).headers.size() == 1, "wrong code");
    login.values["code"] = " " + code.substr(0, 4) + " " + code.substr(5);
    auto welcome = online.handle(login);
    require(welcome.status == 303 && welcome.headers.size() == 2, "right code without a dash");
    const auto cookie = welcome.headers[1].second;
    require(has(cookie, "HttpOnly; Secure"), cookie);
    r.headers["cookie"] = cookie.substr(0, cookie.find(';'));
    require(has(online.handle(r).body, "data-guest=\"1\""), "page for guests");
    r.path = "/api/state";
    const auto state = online.handle(r);
    require(state.status == 200 && has(state.body, "Router"), state.body);
    require(!has(state.body, "secret") && !has(state.body, f.folder.text()), "private parts");
    for (const char* path : {"/api/share", "/api/ticket", "/api/capture", "/api/captures/file",
                             "/api/export", "/api/advisor", "/api/quit", "/api/"}) {
        r.path = path;
        require(online.handle(r).status == 403, std::string("closed: ") + path);
    }
    r.method = "POST";
    r.path = "/api/quit";
    r.headers["x-eye-horus"] = "1";
    require(online.handle(r).status == 405 && !f.console.quitRequested(), "no action online");
    r.method = "GET";
    r.path = "/api/state";
    r.headers["host"] = "other.example.com";
    require(online.handle(r).status == 403, "other host name");
    r.headers["host"] = "eye.example.com";
    online.remove(code);
    require(online.handle(r).status == 401, "withdrawn code");
    online.stop();
    require(!online.active(), "closed");

    f.console.share().readLine("INF |  https://blue-horse.trycloudflare.com  |");
    OnlineShare other(f.folder.text(), [](const HttpRequest&) { return HttpResponse(); });
    other.readLine("failed: Post \"https://api.trycloudflare.com/tunnel\": no such host");
    Json failed;
    failed.open('{');
    other.write(failed);
    require(has(failed.close('}').text(), "no such host") &&
                has(failed.text(), "\"hostname\":\"eye.example.com\""),
            failed.text());
    const auto ticket = f.console.makeTicket();
    HttpRequest page = Fixture::request("GET", "/");
    page.headers.erase("cookie");
    page.values["open"] = ticket;
    require(f.console.handle(page).status == 200, "ticket opens the page");
    require(f.console.handle(page).status == 403, "once");
}
void child() {
    std::mutex mutex;
    std::string output;
    const auto keep = [&](const std::string& line) {
        const std::lock_guard<std::mutex> lock(mutex);
        output += line + '|';
    };
#if defined(_WIN32)
    const auto shell = LocalPrograms::find("cmd");
    const std::vector<std::string> talk{shell, "/c", "echo one& echo %EYE_TEST%"};
    const std::vector<std::string> wait{LocalPrograms::find("ping"), "-n", "60", "127.0.0.1"};
#else
    const auto shell = LocalPrograms::find("sh");
    const std::vector<std::string> talk{shell, "-c", "echo one; echo \"$EYE_TEST\" >&2"};
    const std::vector<std::string> wait{shell, "-c", "sleep 60"};
#endif
    require(!shell.empty() && LocalPrograms::find("no-such-program-here").empty(), "find");
    ChildProcess process;
    require(process.start(talk, {{"EYE_TEST", "two words"}}, keep), "start");
    for (int i = 0; i < 100 && process.running(); ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    require(!process.running(), "ends by itself");
    process.stop();
    require(has(output, "one") && has(output, "two words"), output);
    require(process.start(wait) && process.running(), "second program");
    process.stop();
    require(!process.running(), "stopped");
}
void asmCase() {
    Fixture f;
    const auto read = f.console.handle(Fixture::request("GET", "/api/asm")).body;
    require(has(read, "\"scanners\""), "asm read lists scanners");
    bool refused = false;
    try {
        f.post("/api/asm/scan", "target=bad%3Brm%20-rf");
    } catch (const std::exception&) {
        refused = true;
    }
    require(refused, "asm scan refuses an invalid target");
}
// What the console answers, or the reason it refuses.
std::string tried(Fixture& f, const std::string& path, const std::string& form) {
    try {
        return f.post(path, form);
    } catch (const std::exception& e) {
        return e.what();
    }
}
void scopeCase() {
    Fixture f;
    const auto get = [&](const std::string& path, const std::string& form) {
        auto r = Fixture::request("GET", path);
        HttpServer::parseForm(form, r.values);
        return f.console.handle(r).body;
    };
    for (const auto* asked :
         {"/api/asm/scan?target=192.0.2.7", "/api/tool?kind=ports&target=127.0.0.1&ports=1",
          "/api/advisor/plan?scope=test+192.0.2.7+please"}) {
        const std::string text = asked;
        const auto mark = text.find('?');
        const auto answer = tried(f, text.substr(0, mark), text.substr(mark + 1));
        require(has(answer, "Outside the authorised scope"), text + ": " + answer);
    }
    require(has(get("/api/audit", ""), "\"state\":\"blocked\""), "refusals are on record");
    require(has(tried(f, "/api/scope/add", "target=192.0.2.7"), "who gave permission"),
            "a note for an outside address");
    require(has(tried(f, "/api/scope/add", "target=127.0.0.1&note=mine"), "127.0.0.1"), "declared");
    require(has(get("/api/scope", "check=127.0.0.1"), "\"allowed\":true"), "check");
    require(has(tried(f, "/api/tool", "kind=ports&target=127.0.0.1&ports=1"), "\"ports\""),
            "a declared target is checked");
    require(has(get("/api/export", "name=audit"), "scope-add"), "CSV");
    require(has(get("/api/export", "name=audit-log"), "\"hash\""), "original");
    get("/api/advisor/incident", "address=127.0.0.1");
    const auto log = get("/api/audit", "lang=en");
    require(has(log, "Incident dossier") && has(log, "\"intact\":true"), log);
    tried(f, "/api/scope/remove", "target=127.0.0.1");
    require(has(get("/api/scope", "check=127.0.0.1"), "\"allowed\":false"), "removed");
    auto guest = Fixture::request("GET", "/api/audit");
    require(f.console.guestView(guest).status == 403, "invited people do not see the log");
}
void zerotrustCase() {
    Fixture f;
    const auto answer = f.console.handle(Fixture::request("GET", "/api/advisor/zerotrust"));
    require(answer.status == 200, "zero trust read answers");
    require(has(answer.body, "\"score\"") && has(answer.body, "\"findings\"") &&
                has(answer.body, "\"pathsEn\""),
            "zero trust read carries score, findings and paths");
}
void ransomCase() {
    Fixture f;
    const auto read = [&] { return f.console.handle(Fixture::request("GET", "/api/ransom")).body; };
    require(has(read(), "\"running\":false") && has(read(), "\"hosts\":[]"), "empty at first");
    f.post("/api/ransom/mark", "address=192.168.1.66&note=server");
    require(has(read(), "\"verdict\":\"hit\"") && has(read(), "192.168.1.66"), "marked");
    const auto hub = f.console.handle(Fixture::request("GET", "/api/hub")).body;
    require(has(hub, "\"ransom\":\"hit\""), "known to the map");
    bool refused = false;
    try {
        f.post("/api/ransom/scan", "targets=8.8.8.8");
    } catch (const std::invalid_argument&) {
        refused = true;
    }
    require(refused && has(read(), "\"total\":0"), "private addresses only");
    require(f.console.guestView(Fixture::request("GET", "/api/ransom")).status == 403,
            "not for online viewers");
    f.post("/api/ransom/step", "address=192.168.1.66&step=offline&done=1");
    const auto plan = f.console.handle(Fixture::request("GET", "/api/ransom/plan")).body;
    require(has(plan, "\"phase\":\"isolate\"") && has(plan, "\"done\":false"), "the response");
    require(has(read(), "\"plans\":[\"192.168.1.66\"]"), "kept for the computer");
    require(f.console.guestView(Fixture::request("GET", "/api/ransom/plan")).status == 403,
            "not for online viewers either");
    auto name = Fixture::request("GET", "/api/ransom/identify");
    name.values["name"] = ".lockbit";
    require(has(f.console.handle(name).body, "LockBit"), "recognised by extension");
    name.values["name"] = "/etc/passwd";
    bool opened = true;
    try {
        opened = f.console.handle(name).status == 200;
    } catch (const std::invalid_argument&) {
        opened = false;
    }
    require(!opened, "a name, never a path");
    f.post("/api/ransom/clear", "address=192.168.1.66");
    require(has(read(), "\"hosts\":[]"), "cleared");
}
void evidenceCase() {
    Fixture f;
    const auto made = f.post("/api/evidence/create", "address=192.168.1.66&person=Lan");
    require(has(made, "\"intact\":true") && has(made, "\"holder\":\"Lan\""), "created: " + made);
    const auto at = made.find("\"id\":\"") + 6;
    const auto id = made.substr(at, made.find('"', at) - at);
    const auto noted = f.post("/api/evidence/note", "id=" + id + "&person=Lan&note=looked");
    require(has(noted, "looked"), "note kept");
    auto wanted = Fixture::request("GET", "/api/evidence/verify");
    wanted.values["id"] = id;
    wanted.values["fingerprint"] = std::string(64, 'a');
    require(has(f.console.handle(wanted).body, "\"intact\":false"), "foreign fingerprint shows");
    const auto file = f.post("/api/evidence/export", "id=" + id + "&person=Lan");
    const auto name = file.find("\"file\":\"") + 8;
    auto get = Fixture::request("GET", "/api/evidence/file");
    get.values["name"] = file.substr(name, file.find('"', name) - name);
    const auto tar = f.console.handle(get);
    require(tar.body.size() % 512 == 0 && has(tar.body, "custody.jsonl"), "download");
    for (const char* bad : {"../secret.tar", "EH-../../x.tar", "gui-session", ""}) {
        get.values["name"] = bad;
        bool refused = false;
        try {
            f.console.handle(get);
        } catch (const std::exception&) {
            refused = true;
        }
        require(refused, std::string("refused: ") + bad);
    }
    require(f.console.guestView(Fixture::request("GET", "/api/evidence")).status == 403,
            "invited people see no evidence");
}
} // namespace

int main(int argc, char** argv) {
    const std::string name = argc == 2 ? argv[1] : "";
    try {
        if (name == "json")
            json();
        else if (name == "requests")
            requests();
        else if (name == "access")
            access();
        else if (name == "devices")
            devices();
        else if (name == "traffic")
            traffic();
        else if (name == "journal")
            journal();
        else if (name == "capture")
            capture();
        else if (name == "server")
            server();
        else if (name == "share")
            share();
        else if (name == "asm")
            asmCase();
        else if (name == "scope")
            scopeCase();
        else if (name == "zerotrust")
            zerotrustCase();
        else if (name == "evidence")
            evidenceCase();
        else if (name == "ransom")
            ransomCase();
        else if (name == "child")
            child();
        else
            throw std::runtime_error("unknown case");
        std::cout << name << " OK\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << name << ": " << e.what() << '\n';
        return 1;
    }
}
