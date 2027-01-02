#pragma once
#include <cstdint>
#include <string>

namespace eyehorus {
class Json;
// Where a statement comes from, so that the reader can check it: who saw it, when, and what
// exactly. A statement nobody has tested says so.
class Proof {
public:
    std::string source;   // the program or system that saw it, such as "nmap"
    std::uint64_t at = 0; // UTC seconds, 0: the source does not say
    std::string detail;   // the log line, address or version it saw; text from outside
    bool guess = false;   // concluded from a port number or a pattern, not tested

    bool empty() const {
        return source.empty() && detail.empty() && !guess;
    }
    // "nmap, 2027-01-02 13:05 UTC: Apache httpd 2.4.49". In one line, without backticks.
    std::string text(bool vietnamese) const;
    void write(Json& json) const; // an object, or null when there is none
    static std::string guessText(bool vietnamese);
    static std::string clock(std::uint64_t seconds);      // "2027-01-02 13:05 UTC"
    static std::uint64_t seconds(const std::string& iso); // "2027-01-02T13:05:00Z", 0: not one
    static std::uint64_t now();
    // One line of text from outside that is safe to show and to put into Markdown.
    static std::string clean(const std::string& text, std::size_t most = 300);
};
} // namespace eyehorus
