// The ransomware trace in the graphical interface.
#include "eye_horus/AuditLog.h"
#include "eye_horus/RansomTrace.h"
#include "eye_horus/WebConsole.h"

#include <ctime>

namespace eyehorus {
void WebConsole::registerRansom() {
    reads_["ransom"] = [this](const HttpRequest&, Json& json) {
        const auto now = ransom_.progress();
        json.field("running", now.running).field("stopped", now.stopped);
        json.field("total", now.total).field("done", now.done).field("error", now.error);
        json.field("targets", now.targets).field("tool", ShareReader::available());
        json.field("login", ShareReader::takesLogin()).key("hosts").open('[');
        for (const auto& host : RansomStore(controller_.getDataDir()).hosts())
            RansomStore::write(json, host);
        json.close(']').key("steps").open('[');
        for (const auto& step : RansomAdvice::steps())
            json.open('{').field("vi", step.vi).field("en", step.en).close('}');
        json.close(']');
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
