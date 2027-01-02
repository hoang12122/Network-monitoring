#pragma once
#include <string>

namespace eyehorus {
// The person at this computer, for records of who did what.
class Operator {
public:
    // The account of the operating system; under sudo "root (sudo: name)".
    static std::string name();
    static std::string host();
};
} // namespace eyehorus
