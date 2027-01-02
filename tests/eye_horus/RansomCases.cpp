#include "eye_horus/EvidencePackage.h"
#include "eye_horus/RansomPlan.h"
#include "eye_horus/RansomTrace.h"
#include "eye_horus/RemoteHelp.h"
#include "eye_horus/SecurityEvents.h"
#include "eye_horus/Sha256.h"

#include "eye_horus/SocDesk.h"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <stdexcept>

using namespace eyehorus;
namespace fs = std::filesystem;
namespace {
void require(bool good, const std::string& what) {
    if (!good)
        throw std::runtime_error(what);
}
bool refused(const std::function<void()>& work) {
    try {
        work();
    } catch (const std::invalid_argument&) {
        return true;
    }
    return false;
}
class Folder {
public:
    fs::path path;
    Folder()
        : path(fs::temp_directory_path() /
               ("eye-horus-ransom-" +
                std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))) {
        fs::create_directories(path);
    }
    ~Folder() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
    Folder(const Folder&) = delete;
    Folder& operator=(const Folder&) = delete;
    void write(const std::string& name, const std::string& text) const {
        const auto file = path / fs::u8path(name);
        fs::create_directories(file.parent_path());
        std::ofstream(file, std::ios::binary) << text;
    }
};
// Shares that exist only here.
class FakeShares : public ShareReader {
public:
    std::map<std::string, std::vector<ShareFile>> all; // share -> files and folders
    std::set<std::string> closed;
    std::string trouble;
    std::vector<std::string> asked;

    std::vector<std::string> shares(const std::string&, const ShareLogin&,
                                    std::string& problem) override {
        problem = trouble;
        std::vector<std::string> out;
        for (const auto& item : all)
            out.push_back(item.first);
        return out;
    }
    bool list(const std::string&, const std::string& share, const std::string& folder, bool deep,
              const ShareLogin&, Clock::time_point, const Take& take, bool&) override {
        asked.push_back(share + ":" + folder + (deep ? ":deep" : ""));
        if (closed.count(share))
            return false;
        const auto start = folder.empty() ? std::string() : folder + "\\";
        for (const auto& file : all[share])
            if (file.path.rfind(start, 0) == 0 &&
                (deep || file.path.find('\\', start.size()) == std::string::npos))
                take(file);
        return true;
    }
    std::string owner(const std::string&, const std::string& share, const std::string& file,
                      const ShareLogin&) override {
        return share + "/" + file;
    }
};
ShareFile file(const std::string& path, std::uint64_t time = 0) {
    return {path, false, 10, time};
}
ShareFile directory(const std::string& path) {
    return {path, true, 0, 0};
}

void signs() {
    const RansomSigns known;
    const auto note = known.file("Program Files\\MSSQL\\lockbit-readme.MD");
    require(note && note->sure && note->kind == "note", "the note, whatever its case");
    require(known.file("a\\b.pdf.lockbit")->kind == "ext", "the extension");
    require(known.file("Users\\Public\\elst.txt")->kind == "file", "a trace by its path");
    require(!known.file("Work\\elst.txt") && !known.file("XUsers\\Public\\elst.txt"),
            "only in that folder");
    require(!known.file("lockbit-report.docx") && !known.file("README.md") &&
                !known.file("readme.txt") && !known.file("Lockbit"),
            "ordinary names are fine");
    require(!known.file("AbCdEfGhI.README.txt")->sure, "a name that others use as well");
    require(
        known.hash("7dd0b2bce1ed80b1ca1e44859c5f8a8ae37be98f0ae8ae62cda8ff0c0380082d").has_value(),
        "a known program");
    require(RansomSigns::addedExtension("a.docx.qwxzy") == ".qwxzy", "unknown extra extension");
    for (const char* usual : {"a.docx", "a.pdf.bak", "a.docx.zip", "a.tar.gz", "a.pdf.001",
                              "v1.2.qwxzy", "a.jpg.a b", "a.sql.gz"})
        require(RansomSigns::addedExtension(usual).empty(), std::string("usual: ") + usual);
    require(RansomSigns::matches("a*b?d", "aXXbcd") && !RansomSigns::matches("a*b?d", "aXXbd"),
            "pattern");

    for (const char* bad : {"note|*.txt", "ext|lockbit", "ext|.a.b", "hash|12", "ip|1.2.3",
                            "x|abcdef", "note|abcdef|b|sure|more", ""})
        require(refused([&] { RansomSigns::parse(bad); }), std::string("refused: ") + bad);
    const Folder folder;
    RansomSigns::add(folder.path.u8string(), "ext", ".khoa", "Loại mới");
    const RansomSigns more(folder.path.u8string());
    require(more.file("a.khoa")->family == "Loại mới" && more.file("a.khoa")->own, "added sign");
    require(refused([&] { RansomSigns::add(folder.path.u8string(), "ext", ".a\next|.txt", ""); }),
            "one sign at a time");
    folder.write(RansomSigns::kFile, "# mine\n\nbroken\n");
    require(refused([&] { const RansomSigns broken(folder.path.u8string()); }),
            "a broken list is not silently ignored");
}
void listing() {
    const auto one = ShareReader::parse(
        "  hop dong 2026.pdf.lockbit           A  3000000  Fri Jan  1 02:22:33 2027");
    require(one.path == "hop dong 2026.pdf.lockbit" && one.size == 3000000 && !one.directory &&
                one.time != 0,
            "a name with spaces");
    const auto two = ShareReader::parse(
        "  Program Files                      DR        0  Sat Jan  2 12:50:53 2027");
    require(two.path == "Program Files" && two.directory, "a folder");
    require(ShareReader::parse(
                "  a                                   N        1  Sat Jan 12 12:50:53 2027")
                    .path == "a",
            "a short name");
    for (const char* other :
         {"", "\\Users\\Public", "\t\t264212084 blocks of size 1024. 62006656 blocks available",
          "NT_STATUS_ACCESS_DENIED listing \\Windows\\*", "  x  Sat Jan  2 12:50:53 2027",
          "                                        Sat Jan  2 12:50:53 2027"})
        require(ShareReader::parse(other).path.empty(), std::string("no file: ") + other);
}
void targets() {
    require(RansomTrace::targets("192.168.12.0/24").size() == 254, "a network");
    require(RansomTrace::targets("192.168.1.10-12, 192.168.1.11 10.0.0.1").size() == 4,
            "a range and single ones, each once");
    require(RansomTrace::targets("192.168.1.250-255").size() == 6, "up to the end");
    for (const char* bad : {"", "8.8.8.8", "8.8.8.0/24", "192.168.0.0/16", "host", "192.168.1.9-3",
                            "192.168.1.1-999", "192.168.1.1;id", "//192.168.1.1"})
        require(refused([&] { RansomTrace::targets(bad); }), std::string("refused: ") + bad);
}
void hosts() {
    FakeShares shares;
    shares.all["C$"] = {directory("Windows"),
                        directory("Users"),
                        directory("Program Files"),
                        directory("Users\\Public"),
                        file("Users\\Public\\elst.txt", 900),
                        file("Program Files\\LOCKBIT-README.md", 1000),
                        file("Windows\\x.dll")};
    shares.all["Data"] = {file("LOCKBIT-README.md", 500), directory("a"),
                          file("a\\b.pdf.lockbit", 700)};
    shares.all["Secret"] = {};
    shares.closed.insert("Secret");
    RansomTrace trace(RansomSigns(), shares);
    const std::atomic<bool> stop{false};
    const auto hit = trace.check("192.168.1.5", {445}, {}, 10, stop);
    require(hit.verdict == RansomVerdict::Hit && hit.notes == 2 && hit.encrypted == 1,
            "each file is counted once");
    require(hit.first == 500 && hit.last == 1000 && hit.owner == "Data/LOCKBIT-README.md",
            "the oldest note and who wrote it");
    require(hit.refused == std::vector<std::string>{"Secret"} && hit.finds.size() == 4, "the rest");
    for (const auto& question : shares.asked)
        require(question != "C$:Windows:deep" && question != "C$::deep", "Windows is left out");

    shares.all.clear();
    shares.closed.clear();
    shares.all["Data"] = {file("readme.txt"), file("a.docx")};
    const auto fine = trace.check("192.168.1.6", {445}, {}, 10, stop);
    require(fine.verdict == RansomVerdict::NotSeen && fine.files == 2, "nothing seen");
    for (int i = 0; i < 12; ++i)
        shares.all["Data"].push_back(file(std::to_string(i) + ".docx.qwxzy"));
    require(trace.check("192.168.1.6", {445}, {}, 10, stop).verdict == RansomVerdict::Suspect,
            "many documents with an unknown extension");
    shares.all.clear();
    shares.trouble = "login";
    const auto locked = trace.check("192.168.1.7", {445}, {}, 10, stop);
    require(locked.verdict == RansomVerdict::Unchecked && locked.problem == "login",
            "not read is not clean");
    const auto shut = trace.check("192.168.1.7", {3389}, {}, 10, stop);
    require(shut.verdict == RansomVerdict::Unchecked && shut.problem == "closed", "closed");
}
void folder() {
    const Folder place;
    place.write("x/a.mdf.lockbit", "LBG1....");
    place.write("x/ok.txt", "fine");
    FakeShares none;
    RansomTrace trace(RansomSigns(), none);
    const std::atomic<bool> stop{false};
    const auto found = trace.folder(place.path.u8string(), stop);
    require(found.verdict == RansomVerdict::Hit && found.encrypted == 1 && found.files == 2 &&
                found.family.rfind("InternalTool2M", 0) == 0,
            "told apart by the mark inside");
    require(refused([&] { trace.folder((place.path / "none").u8string(), stop); }), "no folder");
}
void store() {
    const Folder place;
    const RansomStore store(place.path.u8string());
    require(store.hosts().empty() && store.problems().empty(), "empty at first");
    RansomHost host;
    host.address = "192.168.1.5";
    host.verdict = RansomVerdict::Hit;
    host.family = "X";
    host.notes = 3;
    host.first = 1000;
    host.complete = false;
    host.ports = {445};
    host.finds.push_back({"note", "Data\\\"a\x01", "v", "e", 1000, true});
    store.keep(host);
    auto later = host;
    later.address = "192.168.1.4";
    later.first = 2000;
    store.keep(later);
    auto back = store.hosts();
    require(back.size() == 2 && back[0].address == "192.168.1.5", "the earliest first");
    require(back[0].notes == 3 && !back[0].complete && back[0].ports.count(445) &&
                back[0].finds.size() == 1 && back[0].finds[0].sure,
            "read back");
    RansomHost gone;
    gone.address = "192.168.1.5";
    gone.problem = "closed";
    store.keep(gone);
    require(store.hosts()[0].verdict == RansomVerdict::Hit, "isolated does not mean clean");
    gone.verdict = RansomVerdict::NotSeen;
    store.keep(gone);
    require(store.problems().size() == 1, "a new look replaces the old one");
    store.mark("192.168.1.9", "server SQL", 5);
    gone.address = "192.168.1.9";
    store.keep(gone);
    require(store.problems().size() == 2, "the word of the user stays");
    require(store.clear("192.168.1.9") && !store.clear("192.168.1.9"), "until taken back");
    require(refused([&] { store.mark("8.8.8.8", "", 5); }), "private addresses only");
    host.family = "=cmd()";
    require(RansomStore::csv({host}).find("\"'=cmd()\"") != std::string::npos, "no formula");
    require(EvidencePackage::records(place.path).size() == 1, "part of the evidence");

    // One case for the device, judged as an attack.
    AssetInput input;
    input.alerts = store.problems();
    const AssetGraph graph(std::move(input));
    SocDesk desk(place.path.u8string());
    desk.update(graph.assets(), 3000);
    const auto cases = desk.cases();
    require(cases.size() == 1 && cases[0].verdict == CaseVerdict::Attack &&
                cases[0].severity == Severity::Critical && cases[0].address == "192.168.1.4",
            "a case");
    require(graph.assets().front().risk >= 60, "high risk");
}
// A computer set apart as evidence is not contacted.
void spare() {
    const Folder place;
    RansomStore(place.path.u8string()).mark("192.168.1.9", "", 5);
    RansomHunt hunt(place.path.u8string());
    RansomHunt::Order order;
    order.targets = "192.168.1.9";
    bool asked = false;
    hunt.start(order, [&](const RansomHost&) { asked = true; });
    hunt.wait();
    const auto end = hunt.progress();
    require(!asked && end.total == 0 && end.spared == std::vector<std::string>{"192.168.1.9"},
            "left alone");
    require(RansomStore(place.path.u8string()).hosts().size() == 1, "still marked");
}
void plan() {
    const Folder place;
    const auto data = (place.path / "data").u8string();
    const RansomPlan plan(data);
    std::string order;
    for (const auto& step : RansomPlan::steps())
        if (order.find(step.phase) == std::string::npos)
            order += step.phase + " ";
    require(order == "isolate collect identify respond ", "evidence before repair");
    const auto& all = RansomPlan::steps();
    require(std::find_if(all.begin(), all.end(), [](const auto& s) { return s.evidence; })->id ==
                "memory",
            "the most volatile first");
    require(refused([&] { plan.done("8.8.8.8", "offline", "Lan", ""); }) &&
                refused([&] { plan.done("192.168.1.5", "format", "Lan", ""); }) &&
                refused([&] { plan.done("192.168.1.5", "offline", "Lan", "a\x1b[2J"); }),
            "wrong input");
    plan.done("192.168.1.5", "offline", "Lan", "cổng 7");
    require(plan.of("192.168.1.5").done.at("offline").note == "cổng 7", "kept");
    require(RansomStore(data).hosts().at(0).byUser(), "isolated means set apart");

    place.write("ram.raw", "memory");
    place.write("disk.raw", "a large disk");
    const auto ram = (place.path / "ram.raw").u8string(),
               disk = (place.path / "disk.raw").u8string();
    require(refused([&] { plan.seal("192.168.1.5", "offline", ram, "Lan"); }) &&
                refused([&] { plan.seal("192.168.1.5", "logs", place.path.u8string(), "Lan"); }) &&
                refused([&] { plan.seal("192.168.1.5", "logs", ram + "x", "Lan"); }),
            "only files, only for evidence");
    require(plan.of("192.168.1.5").package.empty(), "no empty package");
    const auto one = plan.seal("192.168.1.5", "memory", ram, "Lan");
    const auto two = plan.seal("192.168.1.5", "disk", disk, "Lan", 10);
    require(one.copied && !two.copied && one.folder == two.folder, "one package");
    Sha256 sum;
    sum.update("a large disk", 12);
    require(two.sha256 == sum.finish(), "hash of what stays outside");
    const auto check = EvidencePackage(std::filesystem::u8path(one.folder)).verify(one.fingerprint);
    require(check.intact() && check.matchedStep > 0 && check.holder == "Lan" &&
                check.steps.back().note.find(two.sha256) != std::string::npos,
            "sealed");
    auto state = plan.of("192.168.1.5");
    require(state.done.count("memory") && state.done.count("disk") && !RansomPlan::collected(state),
            "steps done");
    for (const char* step : {"state", "registry", "logs"})
        plan.done("192.168.1.5", step, "Lan", "");
    require(RansomPlan::collected(plan.of("192.168.1.5")), "complete");
    plan.undo("192.168.1.5", "disk");
    require(!RansomPlan::collected(plan.of("192.168.1.5")), "taken back");
    require(RansomPlan::fill("a <IP> <IP>", "1.2.3.4") == "a 1.2.3.4 1.2.3.4", "filled in");

    const RansomSigns signs;
    const auto byName = RansomPlan::identify(signs, "LOCKBIT-README.md");
    require(byName.family.find("InternalTool2M") == 0 && !byName.sure, "a name is no proof");
    require(!RansomPlan::identify(signs, ".lockbit").family.empty(), "an extension");
    place.write("a.pdf.lockbit", "LBG1xxxx");
    const auto file = (place.path / "a.pdf.lockbit").u8string();
    require(RansomPlan::identify(signs, file).sure &&
                !RansomPlan::identify(signs, file, false).sure,
            "by content, only when allowed to open it");
    const auto none = RansomPlan::identify(signs, "a.docx.qwxzy");
    require(none.family.empty() && !none.advice.empty() &&
                none.en.find("qwxzy") != std::string::npos,
            "unknown stays unknown");
}
// A Windows computer that only exists in this test.
class FakeWindows : public RemoteWindows {
public:
    explicit FakeWindows(std::string& log, bool good) : log_(log), good_(good) {}
    void makeFolder(const std::string& folder) override {
        log_ += "mkdir " + folder + "\n";
    }
    void upload(const fs::path& file, const std::string& to) override {
        std::ifstream in(file, std::ios::binary);
        log_ += "put " + to + "\n" +
                std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    std::size_t download(const std::string& folder, const std::string& pattern, bool,
                         const fs::path& to) override {
        const bool word = pattern.rfind("done-", 0) == 0;
        if (word && command_.find(pattern.substr(5, pattern.size() - 9)) == std::string::npos)
            return 0;
        if (folder.find("CryptoGuard") != std::string::npos)
            return 0;
        std::ofstream(to / (word ? pattern : "file.bin")) << (!word || good_ ? "ok" : "failed");
        return 1;
    }
    void fetch(char, const std::string&, const fs::path& to) override {
        std::ofstream(to) << "memory";
    }
    void run(const std::string& service, const std::string& command) override {
        log_ += "run " + service + "\n";
        command_ = command;
    }

private:
    std::string& log_;
    bool good_;
    std::string command_;
};
void remote() {
    const Folder place;
    const auto data = (place.path / "data").u8string();
    std::string log;
    bool good = true;
    RemoteHelp help(
        data, [&](const RemoteHelp::Order&) { return std::make_unique<FakeWindows>(log, good); });
    RemoteHelp::Order order;
    order.address = "192.168.1.5";
    order.person = "Lan";
    order.login = {"Administrator", "x"};
    order.allow = "192.168.1.9";
    order.action = "format";
    require(refused([&] { help.start(order); }), "three actions only");
    order.action = "isolate";
    for (const char* wrong : {"8.8.8.8", "192.168.1.9 & calc", "192.168.1.9,", ","}) {
        auto bad = order;
        bad.allow = wrong;
        if (std::string(wrong) != "192.168.1.9,")
            require(refused([&] { help.start(bad); }), "nothing else gets into the script");
    }
    auto outside = order;
    outside.address = "8.8.8.8";
    require(refused([&] { help.start(outside); }), "private addresses only");
    require(log.empty(), "nothing was done yet");

    help.start(order);
    help.wait();
    require(help.progress().done && log.find("remoteip=192.168.1.9 ") != std::string::npos,
            "isolated: " + help.progress().error);
    require(log.find("export") < log.find("enable=no"), "the old rules are kept first");
    require(RansomPlan(data).of("192.168.1.5").done.count("offline") == 1, "on record");
    order.action = "release";
    help.start(order);
    help.wait();
    require(help.progress().done && !RansomPlan(data).of("192.168.1.5").done.count("offline"),
            "released");
    good = false;
    order.action = "isolate";
    help.start(order);
    help.wait();
    require(!help.progress().done && !RansomPlan(data).of("192.168.1.5").done.count("offline"),
            "a failure is no success");
    good = true;
    order.action = "collect";
    place.write("winpmem.exe", "tool");
    order.memoryTool = (place.path / "winpmem.exe").u8string();
    require(refused([&] { help.start(order); }), "a drive is needed");
    order.memoryDrive = 'D';
    log.clear();
    help.start(order);
    help.wait();
    require(help.progress().done, "collected: " + help.progress().error);
    require(log.find("memory.exe D:") < log.find("netstat"), "memory first");
    const auto state = RansomPlan(data).of("192.168.1.5");
    for (const char* step : {"memory", "state", "registry", "logs"})
        require(state.done.count(step) == 1, step);
    require(
        EvidencePackage(EvidencePackage::root(fs::u8path(data)) / state.package).verify().intact(),
        "sealed");
    require(fs::is_empty(place.path / "data" / "incoming"), "no second copy is left");
}
void cures() {
    const auto names = [](const std::string& family) {
        std::string out;
        for (const auto& cure : RansomCures::find(family))
            out += cure.family + ";";
        return out;
    };
    require(RansomCures::all().size() > 150, "the list");
    for (const auto& cure : RansomCures::all())
        require(!cure.family.empty() && !cure.publisher.empty() &&
                    cure.source.rfind("https://", 0) == 0 && names(cure.family) != "",
                cure.family);
    require(names("LockBit 3 (Black)") == "LockBit 3 / LockBit;", "version in the name");
    require(names("8base") == "Phobos / 8Base;" && names("stop/djvu") == "STOP / Djvu;",
            "other names");
    // A wrong tool destroys files, so names that only resemble each other must not match.
    require(names("InternalTool2M (LockBit giả / fake)").empty() && names("LockBit 5").empty() &&
                names("Globe") == "Globe;" && names("").empty(),
            "no lookalikes");
    const RansomSigns signs;
    const auto phobos = RansomPlan::identify(signs, "a.docx.id[1-2].[x@y.z].eking");
    require(phobos.family == "Phobos" && phobos.cures.size() == 1, "from the file to the tool");
    require(RansomPlan::identify(signs, "!__README__!.txt").family == "Interlock", "a new family");
    for (const char* harmless : {"python-readme.txt", "README_German.txt", "gradle.lockfile",
                                 "SYSTEM.hiv", "main.inc", "readme.txt", "notes.md"})
        require(!signs.file(harmless), harmless);
}
void logs() {
    const auto read = [](const std::string& line, SecurityEvent& event) {
        return LogParser::parse(line, "192.168.1.8", 1000, event);
    };
    SecurityEvent event;
    require(
        read("<14>Jan  1 02:22:00 SQL01 Security: 4688 vssadmin.exe Delete Shadows /all", event) &&
            event.kind == SecurityEvent::Kind::Intrusion && event.severity == Severity::High &&
            event.address == "192.168.1.8" && event.text.rfind("Ransomware: ", 0) == 0,
        "shadow copies");
    require(read("<14>Jan  1 02:22:00 SQL01 System: service PSEXESVC was installed", event),
            "PsExec");
    require(!read("<14>Jan  1 02:22:00 SQL01 System: service Spooler was started", event),
            "an ordinary line");
    require(!RansomSigns().log("GET http://95.214.181.80/") &&
                RansomSigns().log("GET http://95.214.181.8/pn86_w86.exe"),
            "the exact address");
    require(read("Jan  1 02:22:00 h sshd[1]: Failed password for invalid user psexesvc from "
                 "192.168.1.3 port 22 ssh2",
                 event) &&
                event.kind == SecurityEvent::Kind::LoginFailed,
            "a typed name raises no alarm");
}
} // namespace
int main(int argc, char** argv) {
    const std::string name = argc == 2 ? argv[1] : "";
    const std::map<std::string, void (*)()> cases{
        {"signs", signs},   {"listing", listing}, {"targets", targets}, {"hosts", hosts},
        {"folder", folder}, {"store", store},     {"logs", logs},       {"spare", spare},
        {"plan", plan},     {"remote", remote},   {"cures", cures}};
    try {
        cases.at(name)();
        std::cout << name << " OK\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << name << ": " << e.what() << '\n';
        return 1;
    }
}
