#pragma once
#include "eye_horus/OasmClient.h" // Severity
#include "eye_horus/Proof.h"
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace eyehorus {
// The same text in both languages.
class ReportText {
public:
    std::string vi, en;
    ReportText() = default;
    ReportText(std::string both) : vi(both), en(std::move(both)) {}
    ReportText(const char* both) : vi(both), en(both) {}
    ReportText(std::string vietnamese, std::string english)
        : vi(std::move(vietnamese)), en(std::move(english)) {}
    const std::string& in(bool vietnamese) const {
        return vietnamese ? vi : en;
    }
    bool empty() const {
        return vi.empty() && en.empty();
    }
};
class ReportPoint { // one reason of a finding, and what it rests on
public:
    ReportText text;
    Proof proof = {};
};
class ReportFinding {
public:
    Severity level = Severity::Medium;
    std::string device;
    ReportText title, action; // what is wrong, and what to do about it
    std::vector<ReportPoint> points;
};
class ReportColumn {
public:
    ReportText title;
    bool number = false;
};
class ReportTable {
public:
    ReportText title;
    std::vector<ReportColumn> columns;
    std::vector<std::vector<ReportText>> rows;
};
class ReportCurve {
public:
    ReportText name;
    std::vector<double> values; // bytes per second
};
class ReportChart {
public:
    ReportText title;
    std::vector<std::uint64_t> times; // Unix milliseconds
    std::vector<ReportCurve> curves;
};
class ReportSection {
public:
    std::string id;
    ReportText title;
    ReportText lead;   // the result in one or two sentences
    bool known = true; // false: nothing was ever collected, so there is no result
    std::vector<ReportFinding> findings;
    std::vector<ReportChart> charts;
    std::vector<ReportTable> tables;
    std::vector<ReportText> notes; // what the result does not cover
    ReportText document;           // a dossier in Markdown that exists already
    ReportTable data;              // rows for the CSV file; without it, the findings
};
class ReportFact {
public:
    ReportText name, value;
};
// A report that can be printed and sent: the result first, then each finding with its evidence,
// then the sources. Everything in it was known before; nothing is scanned for it.
class Report {
public:
    std::string module;
    ReportText title;
    std::string organisation, person, computer;
    std::uint64_t created = 0; // UTC seconds
    ReportText period;
    ReportText summary;                  // the result of the whole report
    std::vector<ReportFact> figures;     // a few numbers that matter
    std::vector<ReportFinding> first;    // what to do first
    std::vector<ReportSection> sections; // in reading order
    std::vector<ReportTable> appendix;   // sources and the authorised scope

    // One file that needs nothing else, without scripts. Text from the network stays text.
    std::string html(bool vi) const;
    std::string json() const; // both languages, all rows, UTC
    std::string csv(bool vi) const;
    // "eye-horus-siem-20270102-2105.pdf"
    std::string fileName(const std::string& extension) const;

    static std::string levelName(Severity level, bool vi);
    static const char* levelId(Severity level);
    static std::string clock(std::uint64_t seconds); // time of this computer
    static std::string zone(std::uint64_t seconds);  // "UTC+07:00"
    static std::string rate(double bytesPerSecond);  // "1.25 Mb/s"
    static std::string size(double bytes);
    static std::string escape(const std::string& text); // for HTML
    static std::string markdown(const std::string& text);
};
} // namespace eyehorus
