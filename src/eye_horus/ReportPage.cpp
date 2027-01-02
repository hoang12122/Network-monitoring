// The report as one HTML page, made for printing on A4.
#include "eye_horus/Report.h"

#include <algorithm>
#include <cstdio>
#include <iterator>
#include <set>
#include <sstream>

namespace eyehorus {
namespace {
constexpr const char* kStyle = R"css(
:root{--ink:#16203a;--soft:#55607d;--line:#d6dcea;--tint:#f4f6fb;--blue:#24408e;--gold:#b98518}
*{box-sizing:border-box}
@page{size:A4;margin:16mm 15mm 17mm;@bottom-right{content:counter(page) " / " counter(pages);font:8.5pt sans-serif;color:#55607d}}
html{-webkit-print-color-adjust:exact;print-color-adjust:exact}
body{margin:0 auto;max-width:182mm;padding:24px 16px;background:#fff;color:var(--ink);font:10.5pt/1.5 "Segoe UI","Noto Sans",Roboto,"Helvetica Neue","Liberation Sans","DejaVu Sans",Arial,sans-serif}
h1,h2,h3,h4,p,ul,ol{margin:0}
.cover{border-top:6px solid var(--gold);padding-top:18px;margin-bottom:22px}
.brand{font-weight:600;color:var(--blue);font-size:10pt}
h1{font-size:25pt;line-height:1.18;margin:6px 0 16px;letter-spacing:-.01em}
.facts{display:grid;grid-template-columns:repeat(2,1fr);gap:3px 24px;border:solid var(--line);border-width:1px 0;padding:10px 0}
.facts div{display:flex;gap:8px}.facts span{color:var(--soft);min-width:26mm;flex:none}
h2{font-size:15pt;line-height:1.25;color:var(--blue);margin:30px 0 8px;break-after:avoid}
h3{font-size:11.5pt;margin:18px 0 6px;break-after:avoid}
h4{font-size:10.5pt;margin:12px 0 4px;break-after:avoid}
.result{font-size:12.5pt;line-height:1.45}
.figures{display:flex;flex-wrap:wrap;gap:0;margin:14px 0 4px;border:1px solid var(--line);border-radius:6px}
.figures div{flex:1;min-width:28mm;padding:9px 14px;border-left:1px solid var(--line)}.figures div:first-child{border:0}
.figures b{display:block;font-size:17pt;line-height:1.2}.figures span{color:var(--soft);font-size:9pt}
.finding{padding:10px 0 11px;border-top:1px solid var(--line)}
.finding h4{display:flex;gap:10px;align-items:baseline;margin:0 0 3px;font-size:11pt}
.finding .where{color:var(--soft);font-weight:400}
.level{flex:none;min-width:25mm;text-align:center;border-radius:3px;padding:1px 7px;font-size:8.5pt;font-weight:600;color:#fff;background:#66718f}
.critical{background:#8e1230}.high{background:#c0392b}.medium{background:#96650a}.low{background:#3f6aa8}
.body{padding-left:calc(25mm + 10px)}
.do b,.proof b{font-weight:600}
.points{list-style:none;padding:0}.points>li{margin-top:5px;break-inside:avoid}.do{break-after:avoid}
.proof{color:var(--soft);font-size:9pt;border-left:2px solid var(--line);padding-left:9px;margin-top:2px}
code{font:8.8pt/1.45 Consolas,"Cascadia Mono","Noto Sans Mono","DejaVu Sans Mono",Menlo,monospace;color:var(--ink);overflow-wrap:anywhere}
.proof code{display:block}
.guess{color:#8a5a00;font-weight:600}
table{border-collapse:collapse;width:100%;font-size:9pt;margin:6px 0 4px}
th{text-align:left;background:var(--tint);font-weight:600;border-bottom:1.5px solid var(--line)}
th,td{padding:4px 7px;vertical-align:top}.w{overflow-wrap:anywhere}.k{white-space:nowrap}td{border-bottom:1px solid var(--line)}
.n{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}
thead{display:table-header-group}tr{break-inside:avoid}
section>p{margin-bottom:8px}section>p:first-of-type{break-after:avoid}
.more,.note{color:var(--soft);font-size:9pt}.note{margin-top:6px}
svg{display:block;width:100%;height:auto}svg text{font-size:10px;fill:var(--soft)}
figure{margin:8px 0;break-inside:avoid}figcaption{font-size:9.5pt;font-weight:600}
.keys{font-weight:400;color:var(--soft)}.keys i{display:inline-block;width:14px;height:3px;margin:0 5px 3px 12px;vertical-align:middle}
.doc ul,.doc ol{padding-left:18px}.doc p{margin:4px 0}.doc blockquote{margin:6px 0;padding-left:10px;border-left:2px solid var(--gold)}
.appendix{break-before:page}
@media print{body{padding:0;max-width:none}}
@media(max-width:620px){.facts{grid-template-columns:1fr}.body{padding-left:0}h1{font-size:20pt}.finding h4{flex-wrap:wrap}table{display:block;overflow-x:auto}}
)css";

std::string number(double value) {
    char text[32];
    std::snprintf(text, sizeof text, "%.1f", value);
    return text;
}
// What the appendix lists about one finding.
class Evidence {
public:
    std::string code, device, title;
    std::set<std::string> sources;
    std::uint64_t latest;
};
// **bold** and `code` inside one line.
std::string inlineMarks(const std::string& plain) {
    std::string out;
    bool bold = false, code = false;
    for (std::size_t i = 0; i < plain.size(); ++i) {
        if (plain[i] == '`') {
            out += code ? "</code>" : "<code>";
            code = !code;
        } else if (!code && plain.compare(i, 2, "**") == 0) {
            out += bold ? "</b>" : "<b>";
            bold = !bold;
            ++i;
        } else {
            out += Report::escape(plain.substr(i, 1));
        }
    }
    return out + (code ? "</code>" : "") + (bold ? "</b>" : "");
}
// How many findings and rows are printed; the data files hold all of them.
class Limits {
public:
    std::size_t findings, rows;
};
class Writer {
public:
    Writer(const Report& report, bool vi) : r_(report), vi_(vi) {}

    std::string page() {
        const auto& created = r_.created;
        out_ = "<!doctype html>\n<html lang=\"" + std::string(vi_ ? "vi" : "en") +
               "\">\n<head>\n<meta charset=\"utf-8\">\n"
               "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; "
               "style-src 'unsafe-inline'\">\n"
               "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>" +
               text(r_.title) + (r_.organisation.empty() ? "" : " - " + e(r_.organisation)) +
               "</title>\n<style>" + kStyle + "</style>\n</head>\n<body>\n";
        out_ += "<header class=\"cover\"><div class=\"brand\">Eye Horus</div><h1>" +
                text(r_.title) + "</h1><div class=\"facts\">";
        fact("Đơn vị", "Organisation", r_.organisation);
        fact("Người lập", "Prepared by", r_.person);
        fact("Lập lúc", "Prepared at", Report::clock(created) + " (" + Report::zone(created) + ")");
        fact("Máy lập", "Computer", r_.computer);
        fact("Dữ liệu", "Data", r_.period.in(vi_));
        out_ += "</div></header>\n<main>\n";

        heading("Tóm tắt", "Summary");
        out_ += "<p class=\"result\">" + text(r_.summary) + "</p>";
        if (!r_.figures.empty()) {
            out_ += "<div class=\"figures\">";
            for (const auto& figure : r_.figures)
                out_ += "<div><b>" + text(figure.value) + "</b><span>" + text(figure.name) +
                        "</span></div>";
            out_ += "</div>";
        }
        const bool whole = r_.sections.size() > 1;
        if (whole && !r_.first.empty()) {
            heading("Việc cần làm trước", "What to do first");
            for (const auto& finding : r_.first)
                write(finding);
        }
        if (whole) {
            heading("Kết quả từng phần", "Result of each part");
            out_ += "<table><tbody>";
            for (const auto& section : r_.sections)
                out_ += "<tr><td><b>" + text(section.title) + "</b></td><td>" + text(section.lead) +
                        "</td></tr>";
            out_ += "</tbody></table>";
        }
        const Limits limits{whole ? std::size_t{5} : std::size_t{100},
                            whole ? std::size_t{15} : std::size_t{200}};
        for (const auto& section : r_.sections) // one without content is in the table above
            if (!whole || !section.findings.empty() || !section.tables.empty() ||
                !section.charts.empty())
                write(section, limits, whole);
        appendix();
        out_ += "</main>\n</body>\n</html>\n";
        return std::move(out_);
    }

private:
    std::string say(const char* vietnamese, const char* english) const {
        return vi_ ? vietnamese : english;
    }
    static std::string e(const std::string& plain) {
        return Report::escape(plain);
    }
    std::string text(const ReportText& both) const {
        return e(both.in(vi_));
    }
    void heading(const char* vietnamese, const char* english) {
        out_ += "\n<h2>" + say(vietnamese, english) + "</h2>";
    }
    void fact(const char* vietnamese, const char* english, const std::string& value) {
        if (!value.empty())
            out_ +=
                "<div><span>" + say(vietnamese, english) + "</span><b>" + e(value) + "</b></div>";
    }
    void write(const ReportFinding& finding) {
        out_ +=
            "\n<div class=\"finding\"><h4><span class=\"level " +
            std::string(Report::levelId(finding.level)) + "\">" +
            e(Report::levelName(finding.level, vi_)) + "</span><span>" + text(finding.title) +
            (finding.device.empty() ? ""
                                    : " <span class=\"where\">" + e(finding.device) + "</span>") +
            "</span></h4><div class=\"body\">";
        if (!finding.action.empty())
            out_ += "<p class=\"do\"><b>" + say("Cần làm: ", "To do: ") + "</b>" +
                    inlineMarks(finding.action.in(vi_)) + "</p>";
        out_ += "<ul class=\"points\">";
        const auto before = codes_;
        Evidence all{"", finding.device, finding.title.in(vi_), {}, 0};
        for (const auto& point : finding.points) {
            if (point.text.empty() && point.proof.empty())
                continue;
            out_ += "<li>" + text(point.text);
            if (!point.proof.empty())
                write(point.proof, all);
            out_ += "</li>";
        }
        out_ += "</ul></div></div>";
        if (codes_ == before)
            return;
        all.code = "E" + std::to_string(before + 1) +
                   (codes_ > before + 1 ? "-E" + std::to_string(codes_) : std::string());
        evidence_.push_back(std::move(all));
    }
    void write(const Proof& proof, Evidence& all) {
        const auto source =
            proof.source.empty() ? say("không rõ nguồn", "unknown source") : proof.source;
        const auto time =
            proof.at ? Report::clock(proof.at) : say("không rõ thời điểm", "time not known");
        const auto code = "E" + std::to_string(++codes_);
        out_ += "<div class=\"proof\"><b>" + say("Dẫn chứng ", "Evidence ") + code + "</b> " +
                e(source) + ", " + e(time);
        // Several log lines are joined with " | ".
        for (std::size_t at = 0; !proof.detail.empty() && at <= proof.detail.size();) {
            const auto end = std::min(proof.detail.find(" | ", at), proof.detail.size());
            out_ += "<code>" + e(Proof::clean(proof.detail.substr(at, end - at))) + "</code>";
            at = end + 3;
        }
        if (proof.guess)
            out_ += "<span class=\"guess\">" + e(Proof::guessText(vi_)) + "</span>";
        out_ += "</div>";
        all.sources.insert(source);
        all.latest = std::max(all.latest, proof.at);
    }
    void write(const ReportTable& table, std::size_t most) {
        if (table.columns.empty() || table.rows.empty())
            return;
        if (!table.title.empty())
            out_ += "\n<h3>" + text(table.title) + "</h3>";
        out_ += "\n<table><thead><tr>";
        for (const auto& column : table.columns)
            out_ += std::string("<th") + (column.number ? " class=\"n\">" : ">") +
                    text(column.title) + "</th>";
        out_ += "</tr></thead><tbody>";
        for (std::size_t i = 0; i < std::min(most, table.rows.size()); ++i) {
            out_ += "<tr>";
            for (std::size_t k = 0; k < table.rows[i].size(); ++k)
                out_ += "<td class=\"" +
                        std::string(k < table.columns.size() && table.columns[k].number
                                        ? "n"
                                        : width(table.rows[i][k].in(vi_))) +
                        "\">" + text(table.rows[i][k]) + "</td>";
            out_ += "</tr>";
        }
        out_ += "</tbody></table>";
        more(table.rows.size(), most, "dòng", "rows");
    }
    // Short cells such as times stay in one line; a long word may break anywhere.
    static const char* width(const std::string& plain) {
        if (plain.size() <= 16)
            return "k";
        std::size_t word = 0;
        for (const char c : plain) {
            word = c == ' ' ? 0 : word + 1;
            if (word > 28)
                return "w";
        }
        return "";
    }
    void more(std::size_t all, std::size_t shown, const char* vietnamese, const char* english) {
        if (all > shown)
            out_ += "<p class=\"more\">" + say("Còn ", "") + std::to_string(all - shown) + " " +
                    say(vietnamese, english) +
                    say(" nữa; bản JSON có đủ.", " more; the JSON file has all of them.") + "</p>";
    }
    void write(const ReportSection& section, const Limits& limits, bool whole) {
        out_ += "\n<section><h2>" + (whole ? text(section.title) : say("Chi tiết", "Details")) +
                "</h2>";
        if (whole)
            out_ += "<p>" + text(section.lead) + "</p>";
        for (const auto& chart : section.charts)
            write(chart);
        for (std::size_t i = 0; i < std::min(limits.findings, section.findings.size()); ++i)
            write(section.findings[i]);
        more(section.findings.size(), limits.findings, "phát hiện", "findings");
        for (const auto& table : section.tables)
            write(table, limits.rows);
        if (!section.document.empty())
            out_ += "<div class=\"doc\">" + Report::markdown(section.document.in(vi_)) + "</div>";
        for (const auto& note : section.notes)
            out_ += "<p class=\"note\"><b>" + say("Giới hạn: ", "Limit: ") + "</b>" + text(note) +
                    "</p>";
        out_ += "</section>";
    }
    void write(const ReportChart& chart) {
        static constexpr const char* colours[] = {"#24408e", "#c07a10"};
        constexpr double left = 62, right = 694, top = 8, bottom = 168;
        if (chart.times.size() < 2)
            return;
        double most = 125; // 1 kb/s
        for (const auto& curve : chart.curves)
            for (const auto value : curve.values)
                most = std::max(most, value);
        const auto from = chart.times.front(), to = std::max(chart.times.back(), from + 1);
        const auto x = [&](std::uint64_t time) {
            return left + (right - left) * static_cast<double>(time - from) /
                              static_cast<double>(to - from);
        };
        const auto y = [&](double value) { return bottom - (bottom - top) * value / most; };
        auto steps = std::vector<std::uint64_t>();
        for (std::size_t i = 1; i < chart.times.size(); ++i)
            steps.push_back(chart.times[i] - chart.times[i - 1]);
        std::nth_element(steps.begin(),
                         steps.begin() + static_cast<std::ptrdiff_t>(steps.size() / 2),
                         steps.end());
        const auto gap = steps[steps.size() / 2] * 3; // nothing was measured in between
        out_ += "\n<figure><figcaption>" + text(chart.title) + "<span class=\"keys\">";
        for (std::size_t i = 0; i < chart.curves.size(); ++i)
            out_ += std::string("<i style=\"background:") + colours[i % 2] + "\"></i>" +
                    text(chart.curves[i].name);
        out_ += "</span></figcaption><svg viewBox=\"0 0 700 190\" role=\"img\" aria-label=\"" +
                text(chart.title) + "\">";
        for (int i = 0; i <= 4; ++i) {
            const auto value = most * i / 4;
            out_ += "<line x1=\"62\" x2=\"694\" y1=\"" + number(y(value)) + "\" y2=\"" +
                    number(y(value)) + "\" stroke=\"#d6dcea\"/><text x=\"56\" y=\"" +
                    number(y(value) + 3) + "\" text-anchor=\"end\">" + e(Report::rate(value)) +
                    "</text>";
        }
        for (std::uint64_t i = 0; i <= 4; ++i) {
            const auto time = from + (to - from) * i / 4;
            out_ += "<text x=\"" + number(x(time)) + "\" y=\"184\" text-anchor=\"" +
                    (i == 0   ? "start"
                     : i == 4 ? "end"
                              : "middle") +
                    "\">" + e(Report::clock(time / 1000).substr(5)) + "</text>";
        }
        for (std::size_t i = 0; i < chart.curves.size(); ++i) {
            std::string path;
            const auto& values = chart.curves[i].values;
            for (std::size_t k = 0; k < std::min(values.size(), chart.times.size()); ++k)
                path += (k == 0 || chart.times[k] - chart.times[k - 1] > gap ? "M" : "L") +
                        number(x(chart.times[k])) + " " + number(y(values[k]));
            out_ += "<path d=\"" + path + "\" fill=\"none\" stroke=\"" + colours[i % 2] +
                    "\" stroke-width=\"1.4\" stroke-linejoin=\"round\" stroke-linecap=\"round\"/>";
        }
        out_ += "</svg></figure>";
    }
    void appendix() {
        ReportTable index;
        index.title = {"Danh mục dẫn chứng", "List of evidence"};
        index.columns = {{"", false},
                         {{"Thiết bị", "Device"}, false},
                         {{"Phát hiện", "Finding"}, false},
                         {{"Nguồn", "Source"}, false},
                         {{"Mới nhất", "Latest"}, false}};
        for (const auto& item : evidence_) {
            std::string sources;
            for (const auto& source : item.sources)
                sources += (sources.empty() ? "" : ", ") + source;
            index.rows.push_back(
                {item.code, item.device, item.title, sources, Report::clock(item.latest)});
        }
        out_ += std::string("\n<section") + (r_.sections.size() > 1 ? " class=\"appendix\"" : "") +
                "><h2>" + say("Phụ lục", "Appendix") + "</h2><p>" +
                say("Báo cáo chỉ dùng những gì Eye Horus đã ghi được; lúc lập không quét thiết bị "
                    "nào. Giờ trong báo cáo là giờ của máy lập, trừ chỗ ghi UTC: ",
                    "The report uses only what Eye Horus had on record; no device was scanned for "
                    "it. Times are those of the computer it was made on, except where UTC is "
                    "written: ") +
                e(Report::zone(r_.created)) + ".</p>";
        write(index, index.rows.size());
        for (const auto& table : r_.appendix)
            write(table, table.rows.size());
        out_ += "</section>";
    }

    const Report& r_;
    const bool vi_;
    std::string out_;
    std::vector<Evidence> evidence_; // one for each finding
    std::size_t codes_ = 0;
};
} // namespace

std::string Report::escape(const std::string& plain) {
    std::string out;
    for (const char c : plain)
        switch (c) {
            case '&':
                out += "&amp;";
                break;
            case '<':
                out += "&lt;";
                break;
            case '>':
                out += "&gt;";
                break;
            case '"':
                out += "&quot;";
                break;
            case '\'':
                out += "&#39;";
                break;
            default:
                if (static_cast<unsigned char>(c) >= 0x20 || c == '\n' || c == '\t')
                    out += c;
        }
    return out;
}
// Only what the dossiers of Eye Horus use: headings, lists, quotes, bold text and code.
std::string Report::markdown(const std::string& plain) {
    std::string out;
    std::vector<std::string> open; // lists
    const auto shrink = [&](std::size_t depth) {
        while (open.size() > depth) {
            out += "</li></" + open.back() + ">";
            open.pop_back();
        }
    };
    std::istringstream in(plain);
    for (std::string line; std::getline(in, line);) {
        const auto start = line.find_first_not_of(' ');
        if (start == std::string::npos)
            continue;
        auto rest = line.substr(start);
        const auto digits = rest.find_first_not_of("0123456789");
        const bool numbered =
            digits != std::string::npos && digits > 0 && rest.compare(digits, 2, ". ") == 0;
        if (numbered || rest.rfind("- ", 0) == 0) {
            const auto depth = std::min<std::size_t>(start == 0 ? 1 : 2, open.size() + 1);
            const std::string kind = numbered ? "ol" : "ul";
            shrink(depth);
            if (open.size() == depth && open.back() != kind)
                shrink(depth - 1);
            if (open.size() == depth) {
                out += "</li><li>";
            } else {
                open.push_back(kind);
                out += "<" + open.back() + "><li>";
            }
            rest = rest.substr(numbered ? digits + 2 : 2);
            out += rest.rfind("[ ] ", 0) == 0 ? "&#9744; " + inlineMarks(rest.substr(4))
                                              : inlineMarks(rest);
            continue;
        }
        shrink(0);
        const auto level = rest.find_first_not_of('#');
        if (level != std::string::npos && level > 0 && level < 5 && rest[level] == ' ') {
            const auto tag = level < 3 ? "h3>" : "h4>";
            out += std::string("<") + tag + inlineMarks(rest.substr(level + 1)) + "</" + tag;
        } else if (rest.rfind("> ", 0) == 0) {
            out += "<blockquote>" + inlineMarks(rest.substr(2)) + "</blockquote>";
        } else if (rest.size() > 2 && rest.front() == '_' && rest.back() == '_') {
            out += "<p><em>" + inlineMarks(rest.substr(1, rest.size() - 2)) + "</em></p>";
        } else {
            out += "<p>" + inlineMarks(rest) + "</p>";
        }
    }
    shrink(0);
    return out;
}
std::string Report::html(bool vi) const {
    return Writer(*this, vi).page();
}
} // namespace eyehorus
