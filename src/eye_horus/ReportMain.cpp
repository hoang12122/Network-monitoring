// eye_horus --report: what Eye Horus found, as a document to send, print or process.
#include "AppController.h"
#include "eye_horus/AuditLog.h"
#include "eye_horus/LocalPrograms.h"
#include "eye_horus/PrivateFile.h"
#include "eye_horus/ReportBuilder.h"

#include <algorithm>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace eyehorus;
namespace {
class Options {
public:
    ReportOrder order;
    std::string dataDir = "data", file, format;
    bool vi = true, good = true, help = false;

    Options(int argc, char** argv) {
        std::vector<std::string> words;
        for (int i = 1; i < argc; ++i) {
            const std::string arg = argv[i];
            const auto next = [&] {
                good = good && i + 1 < argc;
                return i + 1 < argc ? std::string(argv[++i]) : std::string();
            };
            if (arg == "--en")
                vi = false;
            else if (arg == "--help" || arg == "-h" || arg == "help")
                help = true;
            else if (arg == "--data-dir")
                dataDir = next();
            else if (arg == "--org")
                order.organisation = next();
            else if (arg == "--by")
                order.person = next();
            else if (arg == "--format")
                format = next();
            else if (arg == "--days")
                days(next());
            else if (arg.rfind("--", 0) == 0)
                good = false;
            else
                words.push_back(arg);
        }
        std::size_t at = 0;
        if (at < words.size() && extension(words[at]).empty())
            order.module = words[at++];
        if ((order.module == "incident" || order.module == "case") && at < words.size())
            order.target = words[at++];
        if (at < words.size())
            file = words[at++];
        good = good && at == words.size();
        if (format.empty())
            format = file.empty() ? "pdf" : extension(file);
        good = good && known(format);
    }
    // "html" for "report.html"; empty for a name that is no report file.
    static std::string extension(const std::string& name) {
        const auto dot = name.rfind('.');
        const auto end = dot == std::string::npos ? std::string() : name.substr(dot + 1);
        return known(end) ? end : std::string();
    }

private:
    static bool known(const std::string& name) {
        return name == "pdf" || name == "html" || name == "json" || name == "csv";
    }
    void days(const std::string& text) {
        good = good && !text.empty() && text.size() < 3 &&
               text.find_first_not_of("0123456789") == std::string::npos;
        if (good)
            order.days = static_cast<unsigned>(std::stoul(text));
    }
};
int usage(const Options& o, int code) {
    auto& out = code ? std::cerr : std::cout;
    out << (o.vi ? "Xuất báo cáo. Chỉ đọc dữ liệu đã có, không quét gì.\n"
                   "  eye_horus --report                       Báo cáo tổng hợp, file PDF\n"
                   "  eye_horus --report <tính năng> [file]    Riêng một tính năng\n"
                   "  eye_horus --report incident <IPv4> [file]\n"
                   "  eye_horus --report case <EH-0001> [file]\n"
                   "Đuôi file chọn định dạng: .pdf, .html, .json, .csv\n"
                   "  --org \"<đơn vị>\"   --by \"<người lập>\"   --days <1-30>   --format <đuôi>\n"
                   "  --data-dir <thư mục>   --en: báo cáo tiếng Anh\n"
                   "Tính năng:\n"
                 : "Exports a report. It only reads what is there; nothing is scanned.\n"
                   "  eye_horus --report                       The whole report, as PDF\n"
                   "  eye_horus --report <feature> [file]      One feature\n"
                   "  eye_horus --report incident <IPv4> [file]\n"
                   "  eye_horus --report case <EH-0001> [file]\n"
                   "The end of the file name chooses the format: .pdf, .html, .json, .csv\n"
                   "  --org \"<organisation>\"   --by \"<person>\"   --days <1-30>   --format "
                   "<format>\n"
                   "  --data-dir <folder>   --en: in English\n"
                   "Features:\n");
    out << "  all         " << (o.vi ? "Tổng hợp mọi phần" : "All of them") << '\n';
    for (const auto& one : ReportBuilder::modules())
        out << "  " << one.id << std::string(12 - one.id.size(), ' ') << one.title.in(o.vi) << '\n';
    return code;
}
} // namespace

int eyeHorusReportMain(int argc, char** argv) {
    const Options o(argc, argv);
    if (o.help || !o.good)
        return usage(o, o.help ? 0 : 2);
    const auto& all = ReportBuilder::modules();
    const auto& module = o.order.module;
    if (module != "all" && module != "incident" && module != "case" &&
        std::none_of(all.begin(), all.end(), [&](const auto& one) { return one.id == module; })) {
        std::cerr << (o.vi ? "Không có báo cáo này: " : "There is no such report: ") << module
                  << "\n\n";
        return usage(o, 2);
    }
    try {
        AppController controller(o.dataDir);
        controller.loadInitialData();
        MonitorHub hub(controller);
        hub.refresh(); // the connected systems, when there are any
        for (const auto& reading : hub.readings())
            if (!reading.error.empty())
                std::cerr << reading.system << ": " << reading.error << '\n';
        OasmResult oasm;
        if (OasmClient::configured()) {
            try {
                oasm = OasmClient::fetch();
            } catch (const std::exception& e) {
                std::cerr << "OASM: " << e.what() << '\n';
            }
        }
        TrafficRecorder traffic(o.dataDir);
        // The names of the cards; what they carried comes from the journal.
        traffic.sample(1, Proof::now() * 1000);
        const auto report = ReportBuilder(controller, hub, traffic, std::move(oasm)).build(o.order);

        auto format = o.format;
        auto path = std::filesystem::u8path(o.file.empty() ? report.fileName(format) : o.file);
        std::string bytes = format == "json"  ? report.json()
                            : format == "csv" ? report.csv(o.vi)
                                              : report.html(o.vi);
        bool printed = true;
        if (format == "pdf") {
            if (auto pdf = LocalPrograms::printPdf(bytes); !pdf.empty()) {
                bytes = std::move(pdf);
            } else {
                printed = false;
                format = "html";
                path.replace_extension(".html");
            }
        }
        // It names weaknesses of the network: only its owner may read it.
        if (!PrivateFile::write(path, bytes))
            throw std::runtime_error((o.vi ? "Không ghi được " : "Cannot write ") +
                                     path.u8string());
        AuditLog(o.dataDir).write("report", report.module, "done", format);
        if (!printed)
            std::cerr << (o.vi ? "Không tạo được PDF: cần Chrome, Edge, Chromium hoặc Brave, và "
                                 "không chạy bằng root. Đã lưu HTML; mở ra rồi chọn In, Lưu PDF.\n"
                               : "No PDF: it needs Chrome, Edge, Chromium or Brave, and not the "
                                 "root account. Saved as HTML; open it and choose Print, Save as "
                                 "PDF.\n");
        std::cout << report.summary.in(o.vi) << '\n'
                  << (o.vi ? "Đã lưu: " : "Saved: ") << std::filesystem::absolute(path).u8string()
                  << '\n';
        return printed ? 0 : 1;
    } catch (const std::exception& e) {
        std::cerr << (o.vi ? "Không lập được báo cáo: " : "The report was not made: ") << e.what()
                  << '\n';
        return 1;
    }
}
