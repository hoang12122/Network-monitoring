// "Export report" in the graphical interface: one feature or all of them, in four formats.
#include "eye_horus/EvidencePackage.h"
#include "eye_horus/LocalPrograms.h"
#include "eye_horus/ReportBuilder.h"
#include "eye_horus/WebConsole.h"

#include <ctime>
#include <stdexcept>

namespace eyehorus {
void WebConsole::registerReport() {
    reads_["report/modules"] = [](const HttpRequest&, Json& json) {
        json.field("person", EvidencePackage::defaultPerson()).key("modules").open('[');
        for (const auto& one : ReportBuilder::modules())
            json.open('{')
                .field("id", one.id)
                .field("vi", one.title.vi)
                .field("en", one.title.en)
                .close('}');
        json.close(']');
    };
}
HttpResponse WebConsole::report(const HttpRequest& request) {
    const auto format = request.value("format", "html");
    const bool vi = request.value("lang") != "en", show = request.value("show") == "1";
    if (format != "pdf" && format != "html" && format != "json" && format != "csv")
        throw std::invalid_argument("Unknown report format");
    ReportOrder order;
    order.module = request.value("module", "all");
    order.target = request.value("target");
    order.organisation = request.value("organisation");
    order.person = request.value("person");
    const auto days = request.value("days", "7");
    order.days = days.size() < 3 && days.find_first_not_of("0123456789") == std::string::npos
                     ? static_cast<unsigned>(std::stoul(days))
                     : 0;
    const std::lock_guard<std::mutex> lock(reportMutex_); // one browser at a time for a PDF
    const auto known = weaknesses();
    hub_.desk().update(hub_.graph(known).assets(), static_cast<std::uint64_t>(std::time(nullptr)));
    ReportBuilder builder(controller_, hub_, traffic_, known);
    builder.setCapture(capture_.result());
    const auto made = builder.build(order);
    HttpResponse response;
    if (format == "json") {
        response.body = made.json();
    } else if (format == "csv") {
        response.type = "text/csv; charset=utf-8";
        response.body = made.csv(vi);
    } else {
        response.type = "text/html; charset=utf-8";
        response.body = made.html(vi);
        response.headers.emplace_back("Content-Security-Policy",
                                      "default-src 'none'; style-src 'unsafe-inline'; base-uri "
                                      "'none'; form-action 'none'; frame-ancestors 'none'");
        if (format == "pdf") {
            response.type = "application/pdf";
            response.body = LocalPrograms::printPdf(response.body);
            if (response.body.empty()) {
                response = {};
                response.status = 503;
                response.body =
                    "{\"error\":\"No browser of this computer could make the PDF\",\"pdf\":false}";
                return response;
            }
        }
    }
    record("report", made.module, format);
    response.headers.emplace_back("Content-Disposition",
                                  std::string(show && format == "html" ? "inline" : "attachment") +
                                      "; filename=\"" + made.fileName(format) + "\"");
    return response;
}
} // namespace eyehorus
