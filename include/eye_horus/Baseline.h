#pragma once
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <map>
#include <string>
#include <vector>

namespace eyehorus {
// What one device or service usually does.
class Habit {
public:
    std::uint64_t peak = 0;   // the most in one window
    std::uint64_t before = 0; // the same without the last day
    unsigned days = 0;        // on how many days it happened
    std::uint64_t last = 0;   // the last of these days, since 1970
    std::uint32_t hours = 0;  // one bit for each hour of the day, UTC
};
// What is normal in this network. It is learned for some days, then stays as it is until the
// user learns again: a baseline that follows by itself could be led slowly to an attack.
// A habit is named "rule|source|device|detail"; parts that do not matter are empty.
class Baseline {
public:
    static constexpr std::size_t kHabits = 5000; // more are not learned
    static constexpr unsigned kLongest = 30, kUsual = 7;
    static constexpr unsigned kRegular = 3; // on that many days: a habit, not an accident
    using Habits = std::map<std::string, Habit>;

    static std::string name(std::initializer_list<std::string> parts);
    static std::vector<std::string> parts(const std::string& name);
    static std::uint64_t grown(std::uint64_t peak) { // some room above the usual
        return peak + (peak + 1) / 2;
    }

    // Learns anew; what was learned before is used until the end. Throws std::invalid_argument.
    void start(unsigned days, std::uint64_t now);
    void cancel();
    // Ends the learning now. False when nothing was seen yet.
    bool finish(std::uint64_t now);
    // A line of that kind of log arrived. Ends the learning when it lasted long enough.
    void seen(const std::string& feed, std::uint64_t now);
    bool learning() const {
        return started_ != 0;
    }
    bool ready() const {
        return finished_ != 0;
    }

    // Kept only while learning.
    void observe(const std::string& name, std::uint64_t value, std::uint64_t now);
    // That device attacks or was attacked: what it did today is no example.
    void distrust(const std::string& address, std::uint64_t now);
    // The user says it is normal. Stays when learning again.
    void accept(const std::string& name, std::uint64_t value, std::uint64_t now);
    bool forget(const std::string& name);

    const Habit* learned(const std::string& name) const; // null while nothing was learned
    const Habit* accepted(const std::string& name) const;
    bool regular(const std::string& name) const;
    // The feed was there while learning, so its silence says something too.
    bool covers(const std::string& feed) const;
    // False only for a device known well enough, at an hour it was never active.
    bool usualHour(const std::string& name, std::uint64_t now) const;
    // Things that looked like an attack again and again while learning, for the user to judge.
    std::vector<std::string> repeated() const;
    std::uint64_t repeatedPeak(const std::string& name) const;

    const Habits& habits() const {
        return learned_;
    }
    const Habits& approved() const {
        return accepted_;
    }
    unsigned days() const {
        return days_;
    }
    unsigned seenDays() const {
        return seenDays_;
    }
    std::uint64_t started() const {
        return started_;
    }
    std::uint64_t finished() const {
        return finished_;
    }
    bool full() const {
        return next_.size() >= kHabits || learned_.size() >= kHabits;
    }

    // One JSON document on each line.
    std::string text() const;
    void read(const std::string& line);
    bool changed = false;

private:
    static const Habit* find(const Habits& habits, const std::string& name);
    static void add(Habits& habits, const std::string& name, std::uint64_t value,
                    std::uint64_t now);

    Habits learned_, next_, accepted_;
    unsigned days_ = kUsual, seenDays_ = 0;
    std::uint64_t started_ = 0, finished_ = 0, lastDay_ = 0;
};
} // namespace eyehorus
