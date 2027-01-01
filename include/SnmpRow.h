#pragma once
#include <string>

namespace netops {
// One value of an SNMP walk: numeric OID with a leading dot, and its raw bytes
// (strings) or decimal text (integers).
class SnmpRow {
public:
    std::string oid, value;
};
} // namespace netops
