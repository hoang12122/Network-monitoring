#pragma once

#include "AppController.h"

class Dashboard {
private:
    AppController& controller_;

public:
    explicit Dashboard(AppController& controller);

    int run();
};
