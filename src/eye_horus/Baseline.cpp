#include "eye_horus/Baseline.h"
#include "JsonReader.h"
#include "eye_horus/Json.h"

#include <algorithm>
#include <charconv>
#include <stdexcept>

namespace eyehorus {
namespace {
constexpr std::uint64_t kDay = 86400;
const std::string kRepeat = "repeat:";

std::uint64_t whole(const netops::JsonValue& item, const std::string& name) {
    std::uint64_t value = 0;
    if (const auto* field = item.field(name))
        std::from_chars(field->text.data(), field->text.data() + field->text.size(), value);
    return value;
}
} // namespace

std::string Baseline::name(std::initializer_list<std::string> parts) {
    std::string out;
    const char* gap = "";
    for (auto part : parts) {
        // Text from a log must not pass for another part.
        std::replace_if(
            part.begin(), part.end(), [](char c) { return c == '|' || c == '\n'; }, '/');
        out += gap + part;
        gap = "|";
    }
    return out;
}
std::vector<std::string> Baseline::parts(const std::string& name) {
    std::vector<std::string> out;
    std::size_t from = name.rfind(kRepeat, 0) == 0 ? kRepeat.size() : 0;
    for (;;) {
        const auto end = name.find('|', from);
        out.push_back(name.substr(from, end - from));
        if (end == std::string::npos)
            break;
        from = end + 1;
    }
    out.resize(4);
    return out;
}

// --- Learning ---

void Baseline::start(unsigned days, std::uint64_t now) {
    if (days < 1 || days > kLongest)
        throw std::invalid_argument("Learn for 1 to 30 days");
    next_.clear();
    days_ = days;
    seenDays_ = 0;
    lastDay_ = 0;
    started_ = std::max<std::uint64_t>(now, 1);
    changed = true;
}
void Baseline::cancel() {
    next_.clear();
    started_ = 0;
    changed = true;
}
bool Baseline::finish(std::uint64_t now) {
    if (!learning() || !seenDays_)
        return false;
    learned_ = std::move(next_);
    next_.clear();
    days_ = seenDays_;
    started_ = 0;
    finished_ = std::max<std::uint64_t>(now, 1);
    changed = true;
    return true;
}
void Baseline::seen(const std::string& feed, std::uint64_t now) {
    if (!learning())
        return;
    // Days without any log teach nothing, so they do not count.
    if (now / kDay > lastDay_) {
        lastDay_ = now / kDay;
        ++seenDays_;
        changed = true;
    }
    if (!feed.empty())
        observe(name({"feed", "", feed, ""}), 1, now);
    if (seenDays_ >= days_ && now >= started_ + days_ * kDay)
        finish(now);
}
void Baseline::add(Habits& habits, const std::string& name, std::uint64_t value,
                   std::uint64_t now) {
    auto& habit = habits[name];
    if (now / kDay > habit.last || !habit.days) {
        habit.before = habit.peak;
        habit.last = now / kDay;
        ++habit.days;
    }
    habit.peak = std::max(habit.peak, value);
    habit.hours |= std::uint32_t{1} << (now / 3600 % 24);
}
void Baseline::observe(const std::string& name, std::uint64_t value, std::uint64_t now) {
    if (!learning() || name.empty())
        return;
    // Addresses in syslog can be forged: a flood must not fill the memory.
    if (next_.size() >= kHabits && !next_.count(name))
        return;
    add(next_, name, value, now);
    changed = true;
}
void Baseline::distrust(const std::string& address, std::uint64_t now) {
    if (!learning() || address.empty())
        return;
    for (auto it = next_.begin(); it != next_.end();) {
        const auto of = parts(it->first);
        auto& habit = it->second;
        if (it->first.rfind(kRepeat, 0) == 0 || of[0] == "feed" || habit.last != now / kDay ||
            (of[1] != address && of[2] != address)) {
            ++it;
        } else if (habit.days <= 1) {
            it = next_.erase(it);
        } else {
            habit.peak = habit.before;
            --habit.days;
            --habit.last;
            ++it;
        }
    }
    changed = true;
}
void Baseline::accept(const std::string& name, std::uint64_t value, std::uint64_t now) {
    if (accepted_.size() >= kHabits && !accepted_.count(name))
        throw std::invalid_argument("Too many entries; remove some first");
    add(accepted_, name, value, now);
    learned_.erase(kRepeat + name);
    next_.erase(kRepeat + name);
    changed = true;
}
bool Baseline::forget(const std::string& name) {
    const auto gone = accepted_.erase(name) + learned_.erase(name) + next_.erase(name);
    changed = changed || gone;
    return gone != 0;
}

// --- Questions ---

const Habit* Baseline::find(const Habits& habits, const std::string& name) {
    const auto found = habits.find(name);
    return found == habits.end() ? nullptr : &found->second;
}
const Habit* Baseline::learned(const std::string& name) const {
    return ready() ? find(learned_, name) : nullptr;
}
const Habit* Baseline::accepted(const std::string& name) const {
    return find(accepted_, name);
}
bool Baseline::regular(const std::string& name) const {
    const auto* habit = learned(name);
    return habit && habit->days >= kRegular;
}
bool Baseline::covers(const std::string& feed) const {
    return learned(name({"feed", "", feed, ""})) != nullptr;
}
bool Baseline::usualHour(const std::string& name, std::uint64_t now) const {
    if (!regular(name))
        return true;
    const auto hour = now / 3600 % 24;
    const auto hours = learned(name)->hours;
    for (const auto near : {hour, (hour + 1) % 24, (hour + 23) % 24})
        if (hours >> near & 1U)
            return true;
    return false;
}
std::vector<std::string> Baseline::repeated() const {
    std::vector<std::string> out;
    for (const auto& item : learning() ? next_ : learned_)
        if (item.first.rfind(kRepeat, 0) == 0 && item.second.days >= kRegular)
            out.push_back(item.first.substr(kRepeat.size()));
    return out;
}
std::uint64_t Baseline::repeatedPeak(const std::string& name) const {
    const auto* habit = find(learning() ? next_ : learned_, kRepeat + name);
    return habit ? habit->peak : 0;
}

// --- Keeping ---

std::string Baseline::text() const {
    Json state;
    state.open('{').key("state").open('{').field("days", days_).field("seenDays", seenDays_);
    state.field("started", started_).field("finished", finished_).field("lastDay", lastDay_);
    auto out = state.close('}').close('}').text() + "\n";
    const auto list = [&](const char* set, const Habits& habits) {
        for (const auto& item : habits) {
            Json json;
            json.open('{').field("set", set).field("name", item.first);
            json.field("peak", item.second.peak).field("before", item.second.before);
            json.field("days", item.second.days);
            json.field("last", item.second.last).field("hours", item.second.hours);
            out += json.close('}').text() + "\n";
        }
    };
    list("learned", learned_);
    list("next", next_);
    list("accepted", accepted_);
    return out;
}
void Baseline::read(const std::string& line) {
    const auto root = netops::JsonValue::parse(line, "baseline.jsonl");
    if (const auto* state = root.field("state")) {
        days_ = static_cast<unsigned>(
            std::clamp<std::uint64_t>(whole(*state, "days"), 1, std::uint64_t{kLongest} * 20));
        seenDays_ = static_cast<unsigned>(whole(*state, "seenDays"));
        started_ = whole(*state, "started");
        finished_ = whole(*state, "finished");
        lastDay_ = whole(*state, "lastDay");
        return;
    }
    const auto set = root.string("set"), name = root.string("name");
    auto& habits = set == "learned" ? learned_ : set == "next" ? next_ : accepted_;
    if (name.empty() || (set != "learned" && set != "next" && set != "accepted") ||
        habits.size() >= kHabits)
        return;
    Habit habit;
    habit.peak = whole(root, "peak");
    habit.before = whole(root, "before");
    habit.days = static_cast<unsigned>(whole(root, "days"));
    habit.last = whole(root, "last");
    habit.hours = static_cast<std::uint32_t>(whole(root, "hours"));
    habits[name] = habit;
}
} // namespace eyehorus
