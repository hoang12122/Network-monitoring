// Evidence packages in the graphical interface: open, check, add to and download.
#include "eye_horus/EvidencePackage.h"
#include "eye_horus/IncidentReport.h"
#include "eye_horus/LocalAsm.h"
#include "eye_horus/WebConsole.h"

#include <algorithm>
#include <filesystem>
#include <stdexcept>

namespace eyehorus {
namespace {
void writeTexts(Json& json, const std::string& name, const std::vector<EvidenceText>& texts) {
    json.key(name).open('[');
    for (const auto& text : texts)
        json.open('{').field("vi", text.vi).field("en", text.en).close('}');
    json.close(']');
}
void writeCheck(Json& json, const EvidencePackage& package, const EvidenceCheck& check) {
    json.field("id", package.id()).field("folder", package.folder().u8string());
    json.field("intact", check.intact()).field("fingerprint", check.fingerprint());
    json.field("holder", check.holder).field("awaiting", check.awaiting);
    json.field("matchedStep", check.matchedStep);
    writeTexts(json, "problems", check.problems);
    writeTexts(json, "warnings", check.warnings);
    json.key("steps").open('[');
    for (const auto& step : check.steps) {
        json.open('{').field("number", step.number).field("time", step.time);
        json.field("clock", step.clock).field("action", step.action).field("person", step.person);
        json.field("account", step.account).field("host", step.host).field("item", step.item);
        json.field("size", step.size).field("sha256", step.sha256).field("from", step.from);
        json.field("modified", step.modified).field("to", step.to).field("note", step.note);
        json.close('}');
    }
    json.close(']');
}
} // namespace

void WebConsole::registerEvidence() {
    const auto root = [this] { return EvidencePackage::root(controller_.getDataDir()); };
    const auto open = [root](const HttpRequest& r) {
        const auto id = r.value("id");
        if (!EvidencePackage::validId(id))
            throw std::invalid_argument("Unknown evidence package");
        return EvidencePackage(root() / id);
    };
    const auto person = [](const HttpRequest& r) {
        const auto name = r.value("person");
        return name.empty() ? EvidencePackage::defaultPerson() : name;
    };
    reads_["evidence"] = [this, root](const HttpRequest&, Json& json) {
        json.field("person", EvidencePackage::defaultPerson()).key("packages").open('[');
        for (const auto& id : EvidencePackage::list(root()))
            json.value(id);
        json.close(']').key("captures").open('[');
        std::vector<std::string> names;
        std::error_code ec;
        const auto folder = std::filesystem::path(controller_.getDataDir()) / "captures";
        for (std::filesystem::directory_iterator it(folder, ec), end; !ec && it != end;
             it.increment(ec))
            if (it->path().extension() == ".pcap")
                names.push_back(it->path().filename().u8string());
        std::sort(names.rbegin(), names.rend());
        for (const auto& name : names)
            json.value(name);
        json.close(']');
    };
    reads_["evidence/verify"] = [this, open](const HttpRequest& r, Json& json) {
        const std::lock_guard<std::mutex> lock(evidenceMutex_);
        const auto package = open(r);
        writeCheck(json, package, package.verify(r.value("fingerprint")));
    };
    actions_["evidence/create"] = [this, root, person](const HttpRequest& r, Json& json) {
        const auto subject = r.value("address");
        save(); // what the package copies is what the page shows
        OasmResult found = weaknesses();
        LocalAsm::merge(found, LocalAsm::load(LocalAsm::defaultPath(controller_.getDataDir())));
        const ToolAdvisor advisor;
        const Investigation work(advisor, evidence(), ThisComputer::look(), std::move(found));
        const IncidentReport report(work.trace(subject));
        const std::lock_guard<std::mutex> lock(evidenceMutex_);
        const auto package = EvidencePackage::create(
            root(), subject, person(r),
            {{"ho-so.md", report.markdown(true)}, {"ho-so.json", report.json()}},
            EvidencePackage::records(controller_.getDataDir()));
        record("evidence", subject, "new " + package.id());
        writeCheck(json, package, package.verify());
    };
    actions_["evidence/note"] = [this, open, person](const HttpRequest& r, Json& json) {
        const std::lock_guard<std::mutex> lock(evidenceMutex_);
        auto package = open(r);
        package.note(person(r), r.value("note"));
        record("evidence", package.id(), "note");
        writeCheck(json, package, package.verify());
    };
    actions_["evidence/capture"] = [this, open, person](const HttpRequest& r, Json& json) {
        const auto name = r.value("name");
        if (name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-.") != std::string::npos ||
            name.compare(0, 8, "capture-") != 0)
            throw std::invalid_argument("Unknown capture");
        const std::lock_guard<std::mutex> lock(evidenceMutex_);
        auto package = open(r);
        package.collect(std::filesystem::path(controller_.getDataDir()) / "captures" / name,
                        person(r));
        record("evidence", package.id(), "add " + name);
        writeCheck(json, package, package.verify());
    };
    actions_["evidence/export"] = [this, root, open, person](const HttpRequest& r, Json& json) {
        const std::lock_guard<std::mutex> lock(evidenceMutex_);
        auto package = open(r);
        const auto file = package.exportTo(root() / "exports", person(r));
        record("evidence", package.id(), "export");
        json.field("file", file.file.filename().u8string()).field("sha256", file.sha256);
        json.field("fingerprint", file.fingerprint);
    };
}
} // namespace eyehorus
