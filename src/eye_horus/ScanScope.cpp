#include "eye_horus/ScanScope.h"
#include "JsonReader.h"
#include "NetworkOperations.h"
#include "eye_horus/AuditLog.h"
#include "eye_horus/Json.h"
#include "eye_horus/Operator.h"
#include "eye_horus/PrivateFile.h"

#include <algorithm>
#include <cctype>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <mutex>
#include <optional>

namespace eyehorus {
namespace {
using netops::Cidr;
constexpr std::size_t kMostEntries = 200;
constexpr unsigned kWidestPublic = 24; // a /24 of addresses on the internet at most

std::filesystem::path fileOf(const std::string& dataDir) {
    return std::filesystem::path(dataDir) / "scope.json";
}
std::mutex& changes() {
    static std::mutex one;
    return one;
}
std::string lower(std::string text) {
    for (auto& c : text)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return text;
}
bool digit(char c) {
    return c >= '0' && c <= '9';
}
// One address or one network. No ranges, and no other ways to write an address that a
// scanner might read differently.
std::optional<Cidr> network(const std::string& text) {
    return Cidr::parse(text.find('/') == std::string::npos ? text + "/32" : text);
}
std::string textOf(const Cidr& cidr) {
    const auto text = cidr.text();
    return cidr.prefix() == 32 ? text.substr(0, text.find('/')) : text;
}
// The last part needs a letter first: "1.2.3.4-9", "0x7f.1" and "3232235777" are addresses
// to some programs.
bool hostName(const std::string& text) {
    if (text.empty() || text.size() > 253 || text.find("..") != std::string::npos ||
        !std::isalnum(static_cast<unsigned char>(text[0])) || text.back() == '.' ||
        text.back() == '-')
        return false;
    const auto dot = text.rfind('.');
    const auto first = text[dot == std::string::npos ? 0 : dot + 1];
    return std::isalpha(static_cast<unsigned char>(first)) &&
           text.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                  "0123456789._-") == std::string::npos;
}
bool privateNetwork(const Cidr& cidr) {
    static constexpr const char* ranges[] = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                             "127.0.0.0/8", "169.254.0.0/16"};
    return std::any_of(std::begin(ranges), std::end(ranges),
                       [&](const char* range) { return Cidr::parse(range)->contains(cidr); });
}
std::string now() {
    const auto time = std::time(nullptr);
    std::tm parts{};
#ifdef _WIN32
    gmtime_s(&parts, &time);
#else
    gmtime_r(&time, &parts);
#endif
    char text[32];
    std::strftime(text, sizeof text, "%Y-%m-%dT%H:%M:%SZ", &parts);
    return text;
}
} // namespace

ScanScope ScanScope::load(const std::string& dataDir) {
    ScanScope out;
    std::ifstream in(fileOf(dataDir), std::ios::binary);
    std::error_code ec;
    if (!in) {
        out.damaged_ = std::filesystem::exists(fileOf(dataDir), ec);
        return out;
    }
    const std::string text{std::istreambuf_iterator<char>(in), {}};
    try {
        const auto root = netops::JsonValue::parse(text, "scope.json");
        const auto* list = root.field("entries");
        if (!list || list->kind != netops::JsonValue::Kind::Array)
            throw std::runtime_error("no list");
        for (const auto& item : list->items) {
            ScopeEntry entry{item.string("target"), item.string("note"), item.string("by"),
                             item.string("added")};
            if (!network(entry.target) && !hostName(entry.target))
                throw std::runtime_error("bad target");
            out.entries_.push_back(std::move(entry));
        }
    } catch (const std::exception&) {
        out.entries_.clear();
        out.damaged_ = true;
    }
    return out;
}
void ScanScope::save(const std::string& dataDir) const {
    Json json;
    json.open('{').key("entries").open('[');
    for (const auto& entry : entries_)
        json.open('{')
            .field("target", entry.target)
            .field("note", entry.note)
            .field("by", entry.by)
            .field("added", entry.added)
            .close('}');
    json.close(']').close('}');
    if (!PrivateFile::write(fileOf(dataDir), json.text() + "\n"))
        throw std::runtime_error("Cannot write scope.json in the data folder");
}
bool ScanScope::allows(const std::string& target) const {
    if (target.empty() || target.back() == ',')
        return false;
    for (std::size_t from = 0; from < target.size();) {
        const auto end = std::min(target.find(',', from), target.size());
        const auto part = target.substr(from, end - from);
        from = end + 1;
        const auto asked = network(part);
        if (!asked && !hostName(part))
            return false;
        if (std::none_of(entries_.begin(), entries_.end(), [&](const ScopeEntry& entry) {
                const auto given = network(entry.target);
                return asked ? given && given->contains(*asked)
                             : !given && lower(entry.target) == lower(part);
            }))
            return false;
    }
    return true;
}
std::vector<std::string> ScanScope::targetsIn(const std::string& text) {
    static const std::string inside = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                      "0123456789._-/:";
    std::vector<std::string> out;
    for (std::size_t from = 0; (from = text.find_first_of(inside, from)) != std::string::npos;) {
        const auto end = std::min(text.find_first_not_of(inside, from), text.size());
        auto word = text.substr(from, end - from);
        from = end;
        if (const auto scheme = word.find("://"); scheme != std::string::npos)
            word.erase(0, scheme + 3);
        const auto trim = [&] {
            while (!word.empty() && std::string("._-/:").find(word.back()) != std::string::npos)
                word.pop_back();
        };
        trim();
        const bool six = std::count(word.begin(), word.end(), ':') > 1; // IPv6
        if (!six) {
            word = word.substr(0, word.find(':')); // the port
            // "/24" belongs to a network, anything else is a path.
            if (const auto slash = word.find('/');
                slash != std::string::npos &&
                (!digit(word[0]) || slash + 1 == word.size() ||
                 word.find_first_not_of("0123456789", slash + 1) != std::string::npos))
                word = word.substr(0, slash);
            trim();
        }
        const auto dots = std::count(word.begin(), word.end(), '.');
        const bool address = dots == 3 && digit(word[0]);
        const auto last = word.substr(word.rfind('.') + 1);
        const bool name = dots > 0 && last.size() > 1 && hostName(word);
        if ((six || address || name) && std::find(out.begin(), out.end(), word) == out.end())
            out.push_back(word);
    }
    return out;
}
ScopeEntry ScanScope::add(const std::string& dataDir, const std::string& target,
                          const std::string& note) {
    const auto cidr = network(target);
    if (!cidr && !hostName(target))
        throw std::invalid_argument("Scope: an IPv4 address, a network such as 192.168.1.0/24, or "
                                    "a host name");
    const auto first =
        cidr ? *Cidr::address(cidr->text().substr(0, cidr->text().find('/'))) >> 24U : 1U;
    const bool local = cidr && privateNetwork(*cidr);
    if (first == 0 || first > 223 || (cidr && !local && cidr->prefix() < kWidestPublic))
        throw std::invalid_argument(
            "This range is too wide: outside the local network at most a /24 can be declared");
    if (note.size() > 300)
        throw std::invalid_argument("Scope: at most 300 characters for the permission");
    if (!local && note.find_first_not_of(" \t\r\n") == std::string::npos)
        throw std::invalid_argument("Outside the local network, write who gave permission or "
                                    "which document says so");
    const std::lock_guard<std::mutex> lock(changes());
    auto scope = load(dataDir);
    if (scope.damaged_)
        throw std::runtime_error("scope.json cannot be read; repair or remove it first");
    ScopeEntry entry{cidr ? textOf(*cidr) : lower(target), note, Operator::name(), now()};
    auto& list = scope.entries_;
    list.erase(std::remove_if(list.begin(), list.end(),
                              [&](const auto& item) { return item.target == entry.target; }),
               list.end());
    if (list.size() >= kMostEntries)
        throw std::invalid_argument("Scope: at most 200 entries");
    list.push_back(entry);
    // First the record: a permission must not appear without one.
    AuditLog(dataDir).write("scope-add", entry.target, "done", entry.note);
    scope.save(dataDir);
    return entry;
}
void ScanScope::remove(const std::string& dataDir, const std::string& target) {
    const std::lock_guard<std::mutex> lock(changes());
    auto scope = load(dataDir);
    if (scope.damaged_)
        throw std::runtime_error("scope.json cannot be read; repair or remove it first");
    const auto cidr = network(target);
    const auto wanted = cidr ? textOf(*cidr) : lower(target);
    auto& list = scope.entries_;
    const auto found = std::find_if(list.begin(), list.end(),
                                    [&](const auto& item) { return item.target == wanted; });
    if (found == list.end())
        throw std::invalid_argument("This target is not in the scope");
    list.erase(found);
    AuditLog(dataDir).write("scope-remove", wanted, "done");
    scope.save(dataDir);
}
OutsideScope ScanScope::refusal(const ScanScope& scope, const std::string& target) {
    if (scope.damaged_)
        return {"Không đọc được scope.json nên mọi lượt quét đều bị chặn.",
                "scope.json cannot be read, so every scan is blocked"};
    return {"Ngoài phạm vi được phép: " + target + ". Đã chặn và ghi vào nhật ký.",
            "Outside the authorised scope: " + target + ". Blocked and logged."};
}
void ScanScope::authorise(const std::string& dataDir, const std::string& action,
                          const std::string& target, const std::string& detail) {
    const auto scope = load(dataDir);
    if (scope.allows(target)) {
        AuditLog(dataDir).write(action, target, "started", detail);
        return;
    }
    try {
        AuditLog(dataDir).write(action, target, "blocked", detail);
    } catch (const std::runtime_error&) {
        // It stays blocked either way.
    }
    throw refusal(scope, target);
}
void ScanScope::authoriseText(const std::string& dataDir, const std::string& action,
                              const std::string& text) {
    const auto scope = load(dataDir);
    std::string outside;
    for (const auto& target : targetsIn(text))
        if (!scope.allows(target))
            outside += (outside.empty() ? "" : ", ") + target;
    if (outside.empty() && !scope.entries_.empty()) {
        AuditLog(dataDir).write(action, text, "started");
        return;
    }
    try {
        AuditLog(dataDir).write(action, text, "blocked");
    } catch (const std::runtime_error&) {
        // It stays blocked either way.
    }
    throw refusal(scope, outside.empty() ? text : outside);
}
std::function<bool(const std::string&)> ScanScope::checker(const std::string& dataDir) {
    return [scope = load(dataDir)](const std::string& target) { return scope.allows(target); };
}
} // namespace eyehorus
