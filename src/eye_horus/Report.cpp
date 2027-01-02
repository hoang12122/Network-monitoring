#include "eye_horus/Report.h"
#include "eye_horus/Json.h"

#include <cstdio>
#include <ctime>

namespace eyehorus {
namespace {
std::tm localParts(std::uint64_t seconds) {
    const auto time = static_cast<std::time_t>(seconds);
    std::tm parts{};
#if defined(_WIN32)
    localtime_s(&parts, &time);
#else
    localtime_r(&time, &parts);
#endif
    return parts;
}
std::string shaped(const char* format, std::uint64_t seconds) {
    const auto parts = localParts(seconds);
    char text[32];
    return std::string(text, std::strftime(text, sizeof text, format, &parts));
}
std::string scaled(double value, double base, const char* const* units, std::size_t count) {
    std::size_t unit = 0;
    while (value >= base && unit + 1 < count) {
        value /= base;
        ++unit;
    }
    char text[48];
    std::snprintf(text, sizeof text, "%.*f %s",
                  unit == 0 || value >= 100 ? 0
                  : value >= 10             ? 1
                                            : 2,
                  value, units[unit]);
    return text;
}
std::string cell(std::string text) {
    std::string out = "\"";
    if (!text.empty() && std::string("=+-@\t\r").find(text[0]) != std::string::npos && text != "-")
        text.insert(0, "'"); // a spreadsheet would run it as a formula
    for (const char c : text) {
        if (c == '"')
            out += '"';
        out += c;
    }
    return out + '"';
}
void write(Json& json, const std::string& name, const ReportText& text) {
    json.key(name).open('{').field("vi", text.vi).field("en", text.en).close('}');
}
void write(Json& json, const std::string& name, const std::vector<ReportFinding>& findings) {
    json.key(name).open('[');
    for (const auto& finding : findings) {
        json.open('{').field("level", Report::levelId(finding.level));
        json.field("device", finding.device);
        write(json, "title", finding.title);
        write(json, "action", finding.action);
        json.key("evidence").open('[');
        for (const auto& point : finding.points) {
            json.open('{');
            write(json, "text", point.text);
            point.proof.write(json.key("proof"));
            json.close('}');
        }
        json.close(']').close('}');
    }
    json.close(']');
}
void write(Json& json, const ReportTable& table) {
    json.open('{');
    write(json, "title", table.title);
    json.key("columns").open('[');
    for (const auto& column : table.columns)
        json.open('{').field("vi", column.title.vi).field("en", column.title.en).close('}');
    json.close(']').key("rows").open('[');
    for (const auto& row : table.rows) {
        json.open('[');
        for (const auto& item : row)
            if (item.vi == item.en)
                json.value(item.en);
            else
                json.open('{').field("vi", item.vi).field("en", item.en).close('}');
        json.close(']');
    }
    json.close(']').close('}');
}
} // namespace

const char* Report::levelId(Severity level) {
    static constexpr const char* names[] = {"info", "low", "medium", "high", "critical"};
    return names[static_cast<std::size_t>(level)];
}
std::string Report::levelName(Severity level, bool vi) {
    static constexpr const char* names[][2] = {{"Thông tin", "Info"},
                                               {"Thấp", "Low"},
                                               {"Trung bình", "Medium"},
                                               {"Cao", "High"},
                                               {"Nghiêm trọng", "Critical"}};
    return names[static_cast<std::size_t>(level)][vi ? 0 : 1];
}
std::string Report::clock(std::uint64_t seconds) {
    return seconds ? shaped("%Y-%m-%d %H:%M", seconds) : std::string("-");
}
std::string Report::zone(std::uint64_t seconds) {
    const auto text = shaped("%z", seconds); // "+0700"
    return text.size() == 5 ? "UTC" + text.substr(0, 3) + ":" + text.substr(3) : "UTC";
}
std::string Report::rate(double bytes) {
    static constexpr const char* units[] = {"b/s", "kb/s", "Mb/s", "Gb/s"};
    return scaled(bytes * 8, 1000, units, 4);
}
std::string Report::size(double bytes) {
    static constexpr const char* units[] = {"B", "KB", "MB", "GB", "TB"};
    return scaled(bytes, 1024, units, 5);
}
std::string Report::fileName(const std::string& extension) const {
    std::string part;
    for (const char c : module)
        part += (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                        c == '.' || c == '-'
                    ? c
                    : '-';
    return "eye-horus-" + part + shaped("-%Y%m%d-%H%M.", created) + extension;
}
std::string Report::json() const {
    Json json;
    json.open('{').field("format", "eye-horus-report").field("version", 1);
    json.field("module", module);
    write(json, "title", title);
    json.field("organisation", organisation).field("person", person).field("computer", computer);
    json.field("created", created);
    write(json, "period", period);
    write(json, "summary", summary);
    json.key("figures").open('[');
    for (const auto& figure : figures) {
        json.open('{');
        write(json, "name", figure.name);
        write(json, "value", figure.value);
        json.close('}');
    }
    json.close(']');
    write(json, "first", first);
    json.key("sections").open('[');
    for (const auto& section : sections) {
        json.open('{').field("id", section.id);
        write(json, "title", section.title);
        write(json, "result", section.lead);
        write(json, "findings", section.findings);
        json.key("tables").open('[');
        for (const auto& table : section.tables)
            write(json, table);
        json.close(']').key("charts").open('[');
        for (const auto& chart : section.charts) {
            json.open('{');
            write(json, "title", chart.title);
            json.key("unixMs").open('[');
            for (const auto time : chart.times)
                json.value(time);
            json.close(']').key("curves").open('[');
            for (const auto& curve : chart.curves) {
                json.open('{');
                write(json, "name", curve.name);
                json.key("bytesPerSecond").open('[');
                for (const auto value : curve.values)
                    json.value(value);
                json.close(']').close('}');
            }
            json.close(']').close('}');
        }
        json.close(']').key("limits").open('[');
        for (const auto& note : section.notes)
            json.open('{').field("vi", note.vi).field("en", note.en).close('}');
        json.close(']');
        if (!section.document.empty())
            write(json, "document", section.document);
        json.close('}');
    }
    json.close(']').key("appendix").open('[');
    for (const auto& table : appendix)
        write(json, table);
    return json.close(']').close('}').text();
}
std::string Report::csv(bool vi) const {
    std::string out = "\xEF\xBB\xBF"; // so that Excel reads Vietnamese
    const auto line = [&](const std::vector<std::string>& items) {
        for (std::size_t i = 0; i < items.size(); ++i)
            out += (i ? "," : "") + cell(items[i]);
        out += "\r\n";
    };
    if (sections.size() == 1 && !sections[0].data.columns.empty()) {
        const auto& table = sections[0].data;
        std::vector<std::string> items;
        for (const auto& column : table.columns)
            items.push_back(column.title.in(vi));
        line(items);
        for (const auto& row : table.rows) {
            items.clear();
            for (const auto& item : row)
                items.push_back(item.in(vi));
            line(items);
        }
        return out;
    }
    if (vi)
        line({"Phần", "Mức", "Thiết bị", "Vấn đề", "Việc cần làm", "Dẫn chứng"});
    else
        line({"Part", "Level", "Device", "Problem", "What to do", "Evidence"});
    for (const auto& section : sections)
        for (const auto& finding : section.findings) {
            std::string evidence;
            for (const auto& point : finding.points) {
                evidence += (evidence.empty() ? "" : " | ") + point.text.in(vi);
                if (!point.proof.empty())
                    evidence += (point.text.empty() ? "[" : " [") + point.proof.text(vi) + "]";
            }
            line({section.title.in(vi), levelName(finding.level, vi), finding.device,
                  finding.title.in(vi), finding.action.in(vi), evidence});
        }
    return out;
}
} // namespace eyehorus
