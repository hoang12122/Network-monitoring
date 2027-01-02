// The ransomware trace in the graphical interface.
#include "eye_horus/AuditLog.h"
#include "eye_horus/EvidencePackage.h"
#include "eye_horus/RansomPlan.h"
#include "eye_horus/RansomTrace.h"
#include "eye_horus/RemoteHelp.h"
#include "eye_horus/WebConsole.h"

#include <ctime>

namespace eyehorus {
namespace {
void writeCures(Json& json, const std::vector<RansomCure>& cures) {
    for (const auto& cure : cures)
        json.open('{')
            .field("family", cure.family)
            .field("publisher", cure.publisher)
            .field("source", cure.source)
            .field("vi", cure.vi)
            .field("en", cure.en)
            .close('}');
}
} // namespace

void WebConsole::registerRansom() {
    reads_["ransom"] = [this](const HttpRequest&, Json& json) {
        const auto now = ransom_.progress();
        json.field("running", now.running).field("stopped", now.stopped);
        json.field("total", now.total).field("done", now.done).field("error", now.error);
        json.field("targets", now.targets).field("tool", ShareReader::available());
        json.field("login", ShareReader::takesLogin()).key("spared").open('[');
        for (const auto& address : now.spared)
            json.value(address);
        json.close(']').key("hosts").open('[');
        for (const auto& host : RansomStore(controller_.getDataDir()).hosts())
            RansomStore::write(json, host);
        json.close(']').key("plans").open('[');
        for (const auto& item : RansomPlan(controller_.getDataDir()).cases())
            json.value(item.first);
        json.close(']');
    };
    reads_["ransom/plan"] = [this](const HttpRequest& r, Json& json) {
        const auto address = r.value("address");
        const auto state =
            address.empty() ? RansomPlan::Case() : RansomPlan(controller_.getDataDir()).of(address);
        json.field("address", address).field("package", state.package);
        json.field("dataDir", controller_.getDataDir());
        json.field("collected", RansomPlan::collected(state)).key("steps").open('[');
        for (const auto& step : RansomPlan::steps()) {
            const auto done = state.done.find(step.id);
            json.open('{').field("id", step.id).field("phase", step.phase);
            json.field("phaseVi", RansomPlan::phaseName(step.phase, true));
            json.field("phaseEn", RansomPlan::phaseName(step.phase, false));
            json.field("vi", step.vi).field("en", step.en).field("evidence", step.evidence);
            json.field("done", done != state.done.end());
            if (done != state.done.end())
                json.field("time", done->second.time)
                    .field("person", done->second.person)
                    .field("note", done->second.note);
            json.key("commands").open('[');
            for (const auto& command : step.commands)
                json.open('{')
                    .field("vi", command.vi)
                    .field("en", command.en)
                    .field("text", RansomPlan::fill(command.text, address))
                    .close('}');
            json.close(']').close('}');
        }
        json.close(']');
    };
    reads_["ransom/identify"] = [this](const HttpRequest& r, Json& json) {
        // A name only: the browser must not make this program open files.
        const auto name = r.value("name");
        if (name.empty() || name.size() > 260 || name.find_first_of("/\\") != std::string::npos)
            throw std::invalid_argument("Enter the name of one file, or an extension");
        const auto found = RansomPlan::identify(RansomSigns(controller_.getDataDir()), name, false);
        json.field("family", found.family).field("sure", found.sure);
        json.field("vi", found.vi).field("en", found.en).key("advice").open('[');
        for (const auto& item : found.advice)
            json.open('{').field("vi", item.vi).field("en", item.en).close('}');
        json.close(']').key("cures").open('[');
        writeCures(json, found.cures);
        json.close(']');
    };
    reads_["ransom/cures"] = [](const HttpRequest&, Json& json) {
        json.field("asOf", RansomCures::kAsOf).key("cures").open('[');
        writeCures(json, RansomCures::all());
        json.close(']');
        const auto list = [&](const char* name, const std::vector<RansomCures::Text>& texts) {
            json.key(name).open('[');
            for (const auto& text : texts)
                json.open('{').field("vi", text.vi).field("en", text.en).close('}');
            json.close(']');
        };
        list("ways", RansomCures::ways());
        list("care", RansomCures::care());
    };
    reads_["ransom/remote"] = [this](const HttpRequest&, Json& json) {
        const auto now = remote_.progress();
        json.field("running", now.running).field("done", now.done).field("error", now.error);
        json.field("action", now.action).field("address", now.address);
        json.field("login", ShareReader::takesLogin()).field("tool", RemoteWindows::available());
        json.key("lines").open('[');
        for (const auto& line : now.lines)
            json.open('{').field("vi", line.vi).field("en", line.en).close('}');
        json.close(']');
    };
    actions_["ransom/remote"] = [this](const HttpRequest& r, Json& json) {
        RemoteHelp::Order order;
        order.action = r.value("action");
        order.address = r.value("address");
        order.allow = r.value("allow");
        order.login = {r.value("user"), r.value("password")};
        order.person = EvidencePackage::defaultPerson();
        remote_.start(std::move(order));
        json.field("ok", true);
    };
    actions_["ransom/step"] = [this](const HttpRequest& r, Json& json) {
        const RansomPlan plan(controller_.getDataDir());
        if (r.value("done") == "1")
            plan.done(r.value("address"), r.value("step"), EvidencePackage::defaultPerson(),
                      r.value("note"));
        else
            plan.undo(r.value("address"), r.value("step"));
        json.field("ok", true);
    };
    actions_["ransom/scan"] = [this](const HttpRequest& r, Json& json) {
        RansomHunt::Order order;
        order.targets = r.value("targets");
        order.login = {r.value("user"), r.value("password")};
        order.seconds = r.value("thorough") == "1" ? 900 : 60;
        ransom_.start(std::move(order));
        json.field("ok", true);
    };
    actions_["ransom/stop"] = [this](const HttpRequest&, Json& json) {
        ransom_.stop();
        json.field("ok", true);
    };
    actions_["ransom/mark"] = [this](const HttpRequest& r, Json& json) {
        RansomStore(controller_.getDataDir())
            .mark(r.value("address"), r.value("note"),
                  static_cast<std::uint64_t>(std::time(nullptr)));
        record("ransom-mark", r.value("address"), r.value("note"));
        json.field("ok", true);
    };
    actions_["ransom/clear"] = [this](const HttpRequest& r, Json& json) {
        const bool found = RansomStore(controller_.getDataDir()).clear(r.value("address"));
        if (found)
            record("ransom-clear", r.value("address"));
        json.field("ok", found);
    };
}
} // namespace eyehorus
