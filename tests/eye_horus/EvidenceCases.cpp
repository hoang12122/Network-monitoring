#include "eye_horus/EvidencePackage.h"
#include "eye_horus/Sha256.h"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>

using namespace eyehorus;
namespace fs = std::filesystem;
namespace {
void require(bool good, const std::string& what) {
    if (!good)
        throw std::runtime_error(what);
}
std::string read(const fs::path& file) {
    std::ifstream in(file, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}
void write(const fs::path& file, const std::string& text) {
    std::error_code ec;
    fs::permissions(file, fs::perms::owner_read | fs::perms::owner_write, ec);
    std::ofstream(file, std::ios::binary) << text;
}
void refused(const std::string& what, const std::function<void()>& action) {
    try {
        action();
    } catch (const EvidenceError& e) {
        require(!e.vi().empty(), "reason in Vietnamese: " + what);
        return;
    }
    throw std::runtime_error("not refused: " + what);
}
class Scene {
public:
    fs::path folder;
    Scene()
        : folder(fs::temp_directory_path() /
                 ("eye-horus-evidence-" +
                  std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()))) {
        fs::create_directories(folder / "data");
        write(folder / "data" / "probes.csv", "ip_address\n192.168.1.66\n");
        write(folder / "data" / "share.conf", "secret");
        write(folder / "my capture $(x).pcap", std::string("\0\r\n\xff", 4) + "packets");
    }
    ~Scene() {
        std::error_code ec;
        fs::remove_all(folder, ec);
    }
    Scene(const Scene&) = delete;
    Scene& operator=(const Scene&) = delete;
    EvidencePackage open() const {
        return EvidencePackage::create(EvidencePackage::root(folder / "data"), "192.168.1.66",
                                       "Lan", {{"ho-so.md", "# x\n"}},
                                       EvidencePackage::records(folder / "data"));
    }
};

void sha256() {
    require(Sha256::hex("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "empty");
    require(Sha256::hex("abc") ==
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "abc");
    require(Sha256::hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") ==
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            "two blocks");
    Sha256 million;
    for (int i = 0; i < 1000; ++i)
        million.update(std::string(1000, 'a').data(), 1000);
    require(million.finish() == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
            "a million letters");
    for (std::size_t size = 50; size < 140; ++size) { // every padding length, in uneven parts
        const std::string text(size, 'x');
        Sha256 parts;
        parts.update(text.data(), 37);
        parts.update(text.data() + 37, size - 37);
        require(parts.finish() == Sha256::hex(text), "parts " + std::to_string(size));
    }
}
void package() {
    const Scene scene;
    auto package = scene.open();
    const auto opened = package.verify();
    require(opened.intact() && opened.holder == "Lan", "a new package is intact");
    require(opened.steps.size() == 4, "opened, guide, dossier and one record");
    for (const auto& step : opened.steps) {
        require(step.time.size() == 24 && step.time.back() == 'Z', "UTC with milliseconds");
        require(!step.clock.empty() && !step.account.empty() && !step.tool.empty(), "who and how");
        require(step.from.find("share.conf") == std::string::npos, "no secrets");
    }
    const auto source = scene.folder / "my capture $(x).pcap";
    const auto step = package.collect(source, "Lan", "từ cổng mirror");
    require(step.item == "items/004-my_capture___x_.pcap", "safe name: " + step.item);
    require(step.sha256 == Sha256::hex(read(source)) &&
                read(package.folder() / step.item) == read(source),
            "byte for byte");
    require(step.from.find("my capture $(x).pcap") != std::string::npos && !step.modified.empty(),
            "where it came from");
    const auto now = package.verify(opened.fingerprint());
    require(now.intact() && now.matchedStep == 4 && now.steps.size() == 5,
            "an earlier fingerprint stays valid");
    require(EvidencePackage::list(EvidencePackage::root(scene.folder / "data")) ==
                std::vector<std::string>{package.id()},
            "listed");
}
void tamper() {
    const Scene scene;
    const auto broken = [&](const std::string& what,
                            const std::function<void(const fs::path&)>& change) {
        auto package = scene.open();
        package.note("Lan", "first");
        package.note("Lan", "second");
        change(package.folder());
        require(!package.verify().intact(), "found: " + what);
        refused("adding after " + what, [&] { package.note("Lan", "more"); });
    };
    const auto edit = [](const fs::path& file, const std::string& from, const std::string& to) {
        auto text = read(file);
        const auto at = text.find(from);
        require(at != std::string::npos, "text to change: " + from);
        write(file, text.replace(at, from.size(), to));
    };
    const auto record = fs::path("items") / "003-probes.csv";
    broken("a changed byte", [&](const fs::path& f) { edit(f / record, "66", "67"); });
    broken("a removed file", [&](const fs::path& f) {
        write(f / record, "");
        fs::remove(f / record);
    });
    broken("an added file", [&](const fs::path& f) { write(f / "items" / "009-new.txt", "x"); });
    broken("a changed note",
           [&](const fs::path& f) { edit(f / "custody.jsonl", "first", "First"); });
    broken("a changed time",
           [&](const fs::path& f) { edit(f / "custody.jsonl", "\"time\":\"2", "\"time\":\"1"); });
    broken("a removed step", [&](const fs::path& f) {
        auto text = read(f / "custody.jsonl");
        const auto at = text.find("{\"step\":5,");
        write(f / "custody.jsonl", text.erase(at, text.find('\n', at) + 1 - at));
    });
    broken("a cut line", [&](const fs::path& f) {
        const auto text = read(f / "custody.jsonl");
        write(f / "custody.jsonl", text.substr(0, text.size() - 5));
    });
    broken("no steps", [&](const fs::path& f) { write(f / "custody.jsonl", ""); });
    broken("rubbish", [&](const fs::path& f) { write(f / "custody.jsonl", "{]\n\n\n"); });
    broken("a changed list", [&](const fs::path& f) { edit(f / "SHA256SUMS", "a", "b"); });

    // Somebody who drops the last step and works out every hash again: only the fingerprint
    // that was kept elsewhere shows it.
    auto package = scene.open();
    const auto shorter = read(package.folder() / "custody.jsonl");
    const auto sums = read(package.folder() / "SHA256SUMS");
    const auto kept = package.note("Lan", "inconvenient").fingerprint;
    write(package.folder() / "custody.jsonl", shorter);
    write(package.folder() / "SHA256SUMS", sums);
    require(package.verify().intact(), "consistent in itself");
    require(!package.verify(kept).intact(), "the fingerprint shows the rewrite");

    // A path in the log never leads out of the package.
    auto escaping = scene.open();
    edit(escaping.folder() / "custody.jsonl", "items/003-probes.csv", "items/../../../x");
    require(!escaping.verify().intact(), "no way out of the folder");
}
void custody() {
    const Scene scene;
    auto package = scene.open();
    refused("somebody else", [&] { package.note("Minh", "x"); });
    refused("receiving without handing over", [&] { package.receive("Minh"); });
    package.handOver("Lan", "Minh", "biên bản 01");
    require(package.verify().awaiting == "Minh", "waits for Minh");
    refused("work while nobody holds it", [&] { package.note("Lan", "x"); });
    refused("the wrong receiver", [&] { package.receive("Nam"); });
    package.receive("Minh");
    const auto check = package.verify();
    require(check.intact() && check.holder == "Minh" && check.awaiting.empty(), "Minh holds it");
    refused("the earlier holder", [&] { package.note("Lan", "x"); });
    package.note("Minh", "phân tích");
    require(package.verify().intact(), "unbroken");
}
void archive() {
    const Scene scene;
    auto package = scene.open();
    package.handOver("Lan", "Minh");
    const auto made = package.exportTo(scene.folder / "out", "Lan");
    const auto tar = read(made.file);
    require(Sha256::hex(tar) == made.sha256 && tar.size() % 512 == 0, "hash of the archive");
    require(tar.compare(257, 5, "ustar") == 0, "tar header");
    require(made.fingerprint == package.verify().fingerprint(), "the export is in the log");
    const auto log = read(package.folder() / "custody.jsonl");
    require(tar.find(log) != std::string::npos, "the log of the archive is complete");
}
void refuse() {
    const Scene scene;
    const auto root = scene.folder / "data" / "evidence";
    refused("not an address", [&] { EvidencePackage::create(root, "../x", "Lan", {}, {}); });
    refused("no name", [&] { EvidencePackage::create(root, "192.168.1.66", " ", {}, {}); });
    refused("a name that drives the terminal",
            [&] { EvidencePackage::create(root, "192.168.1.66", "a\x1b[2J", {}, {}); });
    refused("a missing file",
            [&] { EvidencePackage::create(root, "192.168.1.66", "Lan", {}, {root / "none"}); });
    require(EvidencePackage::list(root).empty(), "nothing half made is left");
    refused("no package", [&] { const EvidencePackage none(root); });
    auto package = scene.open();
    const auto before = package.verify().steps.size();
    refused("a folder", [&] { package.collect(root, "Lan"); });
    refused("an empty note", [&] { package.note("Lan", "  "); });
    fs::create_directory(package.folder() / ".lock");
    refused("two writers", [&] { package.note("Lan", "x"); });
    fs::remove(package.folder() / ".lock");
    require(package.verify().intact() && package.verify().steps.size() == before, "unchanged");
    for (const char* bad : {"EH-/x", "EH-..\\x", "x", "", "../EH-1"})
        require(!EvidencePackage::validId(bad), std::string("bad id ") + bad);
}
} // namespace

int main(int argc, char** argv) {
    const std::string name = argc == 2 ? argv[1] : "";
    try {
        if (name == "sha256")
            sha256();
        else if (name == "package")
            package();
        else if (name == "tamper")
            tamper();
        else if (name == "custody")
            custody();
        else if (name == "archive")
            archive();
        else if (name == "refuse")
            refuse();
        else
            throw std::runtime_error("unknown case");
        std::cout << name << " OK\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << name << ": " << e.what() << '\n';
        return 1;
    }
}
