#include "AppController.h"
#include "SimulationMonitor.h"
#include "eye_horus/AuditLog.h"
#include "eye_horus/ScanScope.h"
#include "eye_horus/Sha256.h"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>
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
template <typename Error, typename Work> bool throws(const Work& work) {
    try {
        work();
    } catch (const Error&) {
        return true;
    }
    return false;
}
class Folder {
public:
    Folder()
        : path_(std::filesystem::temp_directory_path() /
                ("eye-horus-scope-" +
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
    std::string read(const std::string& name) const {
        std::ifstream in(path_ / name, std::ios::binary);
        return {std::istreambuf_iterator<char>(in), {}};
    }
    void write(const std::string& name, const std::string& text) const {
        std::ofstream(path_ / name, std::ios::binary) << text;
    }

private:
    std::filesystem::path path_;
};
void hash() {
    require(Sha256::hex("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "empty");
    require(Sha256::hex("abc") ==
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "abc");
    require(Sha256::hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") ==
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            "two blocks");
    require(Sha256::hex(std::string(1000000, 'a')) ==
                "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
            "a million");
}
void declare() {
    const Folder f;
    const auto refused = [&](const std::string& target, const std::string& note) {
        return throws<std::invalid_argument>([&] { ScanScope::add(f.text(), target, note); });
    };
    for (const auto* bad :
         {"", "0.0.0.0/0", "8.8.0.0/16", "224.0.0.1", "192.168.1.1-9", "a b", "192.168.1",
          "192.168.1.300", "-oN", "3232235777", "0x7f.0.0.1", "192.168.0.0/15", "1.2.3.4.nope;id"})
        require(refused(bad, "me"), std::string("not accepted: ") + bad);
    require(refused("203.0.113.9", " ") && refused("shop.example.com", ""), "needs a permission");
    require(ScanScope::add(f.text(), "192.168.1.77/24", "").target == "192.168.1.0/24", "network");
    ScanScope::add(f.text(), "203.0.113.9", "contract \"12\"\n=1");
    ScanScope::add(f.text(), "Shop.Example.com", "contract 12");
    ScanScope::add(f.text(), "192.168.1.0/24", "my home"); // replaces the first
    const auto scope = ScanScope::load(f.text());
    require(scope.entries().size() == 3 && scope.entries()[2].note == "my home" &&
                scope.entries()[0].note == "contract \"12\"\n=1" && !scope.entries()[0].by.empty(),
            "kept in the file");
    ScanScope::remove(f.text(), "shop.example.com");
    require(throws<std::invalid_argument>([&] { ScanScope::remove(f.text(), "10.0.0.1"); }) &&
                ScanScope::load(f.text()).entries().size() == 2,
            "removal");
    const auto log = AuditLog(f.text()).entries();
    require(log.size() == 5 && log[4].action == "scope-remove" && log[1].target == "203.0.113.9",
            "every change is on record");

    f.write("scope.json", "{\"entries\":[{\"target\":\"0.0.0.0/0;x\"}]}");
    const auto broken = ScanScope::load(f.text());
    require(broken.damaged() && !broken.allows("192.168.1.5"), "a damaged file allows nothing");
    require(throws<std::runtime_error>([&] { ScanScope::add(f.text(), "10.0.0.1", "x"); }) &&
                has(f.read("scope.json"), "0.0.0.0/0;x"),
            "and is not overwritten");
}
void allows() {
    const Folder f;
    require(!ScanScope::load(f.text()).allows("127.0.0.1"), "nothing at first");
    ScanScope::add(f.text(), "192.168.1.0/24", "");
    ScanScope::add(f.text(), "nas.home", "mine");
    const auto scope = ScanScope::load(f.text());
    for (const auto* good :
         {"192.168.1.5", "192.168.1.0/24", "192.168.1.128/25", "NAS.home", "192.168.1.5,nas.home"})
        require(scope.allows(good), std::string("inside: ") + good);
    for (const auto* bad :
         {"", "192.168.2.5", "192.168.0.0/16", "192.168.1.5,8.8.8.8", "192.168.1.5,",
          "192.168.1-9.5", "192.168.1.5-99", "192.168.1.5/0", "192.168.01.5", "3232235777",
          "nas.home/24", "evil.nas.home", "nas.home.evil", "192.168.1.5,6", "::1", "-iL"})
        require(!scope.allows(bad), std::string("outside: ") + bad);
}
void words() {
    const auto joined = [](const std::string& text) {
        std::string out;
        for (const auto& target : ScanScope::targetsIn(text))
            out += target + "|";
        return out;
    };
    require(joined("Máy 192.168.1.66 và (10.0.0.0/8), rồi http://shop.example.com:8080/a/b?x.") ==
                "192.168.1.66|10.0.0.0/8|shop.example.com|",
            joined("Máy 192.168.1.66 và (10.0.0.0/8), rồi http://shop.example.com:8080/a/b?x."));
    require(joined("192.168.1.5:445/tcp, 192.168.1.5.") == "192.168.1.5|", "port and full stop");
    require(joined("Apache 2.4.49 on port 80, v. 1.2").empty(), "versions are no targets");
    require(joined("2001:db8::1 192.168.1.1-9") == "2001:db8::1|192.168.1.1-9|", "other forms");
}
void guard() {
    const Folder f;
    const auto refused = [&](const std::string& target) {
        return throws<OutsideScope>([&] { ScanScope::authorise(f.text(), "scan", target); });
    };
    require(refused("192.168.1.5"), "nothing declared");
    require(
        throws<OutsideScope>([&] { ScanScope::authoriseText(f.text(), "plan", "the web server"); }),
        "no plan before anything is declared");
    ScanScope::add(f.text(), "192.168.1.5", "");
    ScanScope::authorise(f.text(), "scan", "192.168.1.5", "nmap");
    ScanScope::authoriseText(f.text(), "plan", "my server at 192.168.1.5");
    ScanScope::authoriseText(f.text(), "plan", "the web server");
    require(refused("192.168.1.6") && throws<OutsideScope>([&] {
                ScanScope::authoriseText(f.text(), "plan", "192.168.1.5 then 192.168.1.6");
            }),
            "the neighbour is outside");
    std::string results;
    for (const auto& entry : AuditLog(f.text()).entries())
        results += entry.action + ":" + entry.result + " ";
    require(results == "scan:blocked plan:blocked scope-add:done scan:started plan:started "
                       "plan:started scan:blocked plan:blocked ",
            results);

    // What cannot be put on record is not done.
    std::filesystem::remove(std::filesystem::path(f.text()) / "audit.jsonl");
    std::filesystem::create_directory(std::filesystem::path(f.text()) / "audit.jsonl");
    require(
        throws<std::runtime_error>([&] { ScanScope::authorise(f.text(), "scan", "192.168.1.5"); }),
        "no log, no scan");
    require(refused("192.168.1.6"), "still outside");
}
void chain() {
    const Folder f;
    const AuditLog log(f.text());
    require(log.check().intact && log.entries().empty(), "empty");
    const std::string tricky = "a\"b\\c\n,\"hash\":\"" + std::string(64, '0') + "\"}";
    log.write("scan", "192.168.1.5", "started", tricky);
    log.write("scan", "=cmd()", "done", std::string(5000, 'x'));
    log.write("plan", "máy chủ", "blocked");
    const auto entries = log.entries();
    require(entries.size() == 3 && entries[0].detail == tricky && entries[2].target == "máy chủ" &&
                entries[1].detail.size() < 1100 && !entries[0].user.empty() &&
                !entries[0].host.empty() && entries[0].via == "cli",
            "entries");
    require(has(log.csv(), "\"'=cmd()\""), "no formula in the spreadsheet");
    const auto good = log.check();
    require(good.intact && good.count == 3 && good.seal.size() == 64, "intact");

    const auto text = f.read("audit.jsonl"), head = f.read("audit.head");
    const auto second = text.find('\n') + 1, third = text.find('\n', second) + 1;
    const auto broken = [&](const std::string& changed, const std::string& what) {
        f.write("audit.jsonl", changed);
        require(!log.check().intact, what);
        log.write("scan", "x", "done"); // going on does not hide it
        require(!log.check().intact, what + ", later");
        f.write("audit.jsonl", text);
        f.write("audit.head", head);
        require(log.check().intact, "restored");
    };
    auto other = text;
    other.replace(other.find("192.168.1.5"), 11, "192.168.1.6");
    broken(other, "changed");
    broken(text.substr(0, second) + text.substr(third), "one line removed");
    broken(text.substr(second), "first line removed");
    broken(text.substr(0, third), "last line removed");
    broken("", "all removed");
    broken(text.substr(0, second) + text.substr(third) + text.substr(second, third - second),
           "moved");
    broken(text + "{\"seq\":4}\n", "added");
    broken(text.substr(0, text.size() - 20), "half a line");

    // The program stopped after the line and before audit.head: nothing is wrong.
    log.write("scan", "y", "done");
    f.write("audit.head", head);
    require(log.check().intact, "head one behind");
    log.write("scan", "z", "done");
    require(log.check().intact && log.check().count == 5, "goes on");
    std::filesystem::remove(std::filesystem::path(f.text()) / "audit.head");
    require(!log.check().intact, "no head");
}
void writers() {
    const Folder f;
    std::vector<std::thread> threads;
    for (int i = 0; i < 8; ++i)
        threads.emplace_back([&] {
            const AuditLog log(f.text());
            for (int k = 0; k < 25; ++k)
                log.write("scan", "192.168.1.5", "done");
        });
    for (auto& thread : threads)
        thread.join();
    const auto check = AuditLog(f.text()).check();
    require(check.intact && check.count == 200, "one chain: " + check.problemEn);
}
void discovery() {
    const Folder f;
    AppController controller(std::make_unique<SimulationMonitor>(),
                             std::make_unique<SimulationMonitor>(), f.text());
    require(!controller.startLanDiscovery("192.168.1", 1, 3), "blocked");
    require(has(controller.getSnapshot().getStatusMessage(), "192.168.1.0/24"), "says which");
    ScanScope::add(f.text(), "192.168.1.0/24", "");
    require(controller.startLanDiscovery("192.168.1", 1, 3), "declared");
    controller.waitForBackgroundTask();
    std::string results;
    for (const auto& entry : AuditLog(f.text()).entries())
        if (entry.action == "discover")
            results += entry.target + ":" + entry.result + " ";
    require(results == "192.168.1.0/24:blocked 192.168.1.0/24:started 192.168.1.0/24:done ",
            results);
}
} // namespace

int main(int argc, char** argv) {
    const std::string name = argc == 2 ? argv[1] : "";
    try {
        if (name == "hash")
            hash();
        else if (name == "declare")
            declare();
        else if (name == "allows")
            allows();
        else if (name == "words")
            words();
        else if (name == "guard")
            guard();
        else if (name == "chain")
            chain();
        else if (name == "writers")
            writers();
        else if (name == "discovery")
            discovery();
        else
            throw std::runtime_error("unknown case");
        std::cout << name << " OK\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << name << ": " << e.what() << '\n';
        return 1;
    }
}
