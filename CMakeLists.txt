cmake_minimum_required(VERSION 3.21)

project(netmonitor VERSION 1.0.0 LANGUAGES CXX)

if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(NETMON_BUILD_TESTS "Build unit tests" ON)
option(NETMON_WARNINGS_AS_ERRORS "Treat compiler warnings as errors on project targets" OFF)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

include(FetchContent)
find_package(Threads REQUIRED)

set(FTXUI_BUILD_DOCS OFF CACHE BOOL "" FORCE)
set(FTXUI_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(FTXUI_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(FTXUI_ENABLE_INSTALL OFF CACHE BOOL "" FORCE)

FetchContent_Declare(
    ftxui
    GIT_REPOSITORY https://github.com/ArthurSonzogni/FTXUI.git
    GIT_TAG v6.1.9
    GIT_SHALLOW TRUE
)
FetchContent_MakeAvailable(ftxui)

function(netmon_apply_warnings target_name)
    if(MSVC)
        target_compile_options(${target_name} PRIVATE /W4 /utf-8 /EHsc)
        if(NETMON_WARNINGS_AS_ERRORS)
            target_compile_options(${target_name} PRIVATE /WX)
        endif()
    else()
        target_compile_options(${target_name} PRIVATE -Wall -Wextra -Wpedantic)
        if(NETMON_WARNINGS_AS_ERRORS)
            target_compile_options(${target_name} PRIVATE -Werror)
        endif()
    endif()
endfunction()

add_library(netmonitor_core STATIC
    src/devices/NetworkDevice.cpp
    src/devices/DeviceManager.cpp
    src/core/AppState.cpp
    src/monitoring/NetworkMonitor.cpp
    src/monitoring/PingMonitor.cpp
    src/monitoring/TcpPortMonitor.cpp
    src/monitoring/SimulationMonitor.cpp
    src/scanning/LANScanner.cpp
    src/scanning/PortScanner.cpp
    src/core/AlertRecord.cpp
    src/core/AlertManager.cpp
    src/storage/StorageService.cpp
    src/core/StatisticsManager.cpp
    src/core/AppController.cpp
)

target_include_directories(netmonitor_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(netmonitor_core PUBLIC Threads::Threads)

if(WIN32)
    target_compile_definitions(netmonitor_core PRIVATE
        NOMINMAX
        WIN32_LEAN_AND_MEAN
        _WIN32_WINNT=0x0601
    )
    target_link_libraries(netmonitor_core PRIVATE ws2_32 iphlpapi)
endif()

netmon_apply_warnings(netmonitor_core)

add_executable(netmonitor
    src/main.cpp
    src/ui/Dashboard.cpp
)

target_link_libraries(netmonitor PRIVATE
    netmonitor_core
    ftxui::screen
    ftxui::dom
    ftxui::component
)

netmon_apply_warnings(netmonitor)

if(NETMON_BUILD_TESTS)
    if(WIN32)
        if(MSVC)
            set(gtest_force_shared_crt OFF CACHE BOOL "" FORCE)
        else()
            set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
        endif()
    endif()
    set(BUILD_GMOCK OFF CACHE BOOL "" FORCE)
    set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)

    FetchContent_Declare(
        googletest
        GIT_REPOSITORY https://github.com/google/googletest.git
        GIT_TAG v1.15.2
        GIT_SHALLOW TRUE
    )
    FetchContent_MakeAvailable(googletest)

    enable_testing()
    include(GoogleTest)

    add_executable(netmonitor_tests
        tests/device_cases.cpp
        tests/monitor_cases.cpp
        tests/scan_alert_cases.cpp
        tests/storage_stats_cases.cpp
    )

    target_link_libraries(netmonitor_tests PRIVATE
        netmonitor_core
        GTest::gtest_main
    )

    netmon_apply_warnings(netmonitor_tests)

    gtest_discover_tests(netmonitor_tests DISCOVERY_TIMEOUT 30)
endif()
