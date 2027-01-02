#pragma once
#include <string>
#include <vector>

namespace eyehorus {
// A free decryptor that exists for a family, by whom, and where to get it. Eye Horus has none of
// these tools, downloads none and runs none.
class RansomCure {
public:
    std::string family, publisher, source; // source: page that lists the tool
    std::string vi, en;                    // what it can and cannot do; may be empty
};
class RansomCures {
public:
    static constexpr const char* kAsOf = "2027-01-01";
    static const std::vector<RansomCure>& all();
    // Tools whose family is named in the text, such as "LockBit 3 (Black)".
    static std::vector<RansomCure> find(const std::string& family);
    class Text {
    public:
        std::string vi, en;
    };
    // The ways to get data back, the best first.
    static const std::vector<Text>& ways();
    // How to use a tool without losing more.
    static const std::vector<Text>& care();
};
} // namespace eyehorus
