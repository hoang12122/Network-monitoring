#include "eye_horus/Diagnostics.h"
#include <iostream>
#include <stdexcept>
#include <string>
namespace {
std::optional<double> number(const std::string& s) {
    if (s == "NA")
        return std::nullopt;
    std::size_t used = 0;
    const double v = std::stod(s, &used);
    if (used != s.size())
        throw std::invalid_argument("Invalid measurement");
    return v;
}
} // namespace
#ifdef EYE_HORUS_EMBEDDED_ENTRY
int eyeHorusCheckMain(int argc, char** argv) {
#else
int main(int argc, char** argv) {
#endif
    if (argc == 2 && std::string(argv[1]) == "--version") {
        std::cout << "Eye Horus 2.0.0 RC14 Unified\n";
        return 0;
    }
    if (argc != 6 || std::string(argv[1]) != "--diagnose") {
        std::cout << "Eye Horus RC14 Unified - offline rule evaluation\nUsage: eye_horus --check "
                     "--diagnose LOSS_PERCENT RTT_MS UTIL_PERCENT CPU_PERCENT\nUse NA for unknown "
                     "values. No network access. Findings are hypotheses.\n";
        return argc == 1 || (argc == 2 && std::string(argv[1]) == "--help") ? 0 : 1;
    }
    try {
        eyehorus::Observation o;
        o.lossPercent = number(argv[2]);
        o.latencyMs = number(argv[3]);
        o.utilizationPercent = number(argv[4]);
        o.cpuPercent = number(argv[5]);
        const auto r = eyehorus::diagnose(o);
        for (const auto& f : r.findings)
            std::cout << f.code << ": " << f.evidence << " | " << f.nextCheck << '\n';
        if (r.valid && r.sufficient && r.findings.empty())
            std::cout << "No configured rule triggered; not a guarantee of health.\n";
        return !r.valid ? 1 : !r.sufficient ? 3 : 0;
    } catch (const std::exception&) {
        std::cerr << "Invalid measurement\n";
        return 1;
    }
}
