#pragma once

#include "AppController.h"

// Lop giao dien terminal FTXUI hien thi trang thai mang va nhan phim tat.
class Dashboard {
private:
    AppController& controller_;
    bool vietnameseUi_ = false;

public:
    explicit Dashboard(AppController& controller);

    int run();
};
