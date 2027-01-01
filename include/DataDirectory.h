#pragma once

#include <string>

// Tim thu muc data co devices.csv tu thu muc hien tai hoac thu muc cua chuong trinh.
class DataDirectory {
public:
    static std::string find(const char* argv0);
};
