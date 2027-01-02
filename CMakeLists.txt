cmake_minimum_required(VERSION 3.21)

project(netmonitor VERSION 2.0.0 LANGUAGES CXX)

if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(NETMON_NATIVE_CHECKS_ONLY "Build native diagnostics checks without FTXUI or GoogleTest" OFF)
option(NETMON_ENABLE_NETSNMP "Enable maintained Net-SNMP management backend" OFF)
option(NETMON_ENABLE_WEBHOOKS "Require libcurl: HTTPS webhooks, AI, OASM and other monitoring systems" OFF)
option(NETMON_AUTO_HTTPS "Use libcurl when a Linux system has it, without requiring it" ON)
option(NETMON_CORE_CHECKS_ONLY "Build and test the full controller without FTXUI/GoogleTest" OFF)
option(NETMON_REQUIRE_SNMP_CRYPTO "Require OpenSSL for SNMP HMAC verification" OFF)
option(NETMON_REQUIRE_JOURNAL "Fail configure if SQLite support is absent" OFF)
option(NETMON_REQUIRE_PCAP "Fail configure if libpcap/Npcap support is absent" OFF)
option(NETMON_ENABLE_PCAP "Use a locally installed libpcap/Npcap SDK" ON)
option(NETMON_ENABLE_JOURNAL "Enable long-term SQLite journal when installed" ON)
option(NETMON_OFFLINE "Require local dependency source trees; never download" OFF)
option(NETMON_BUILD_TESTS "Build unit tests" ON)
option(NETMON_WARNINGS_AS_ERRORS "Treat compiler warnings as errors on project targets" OFF)
option(NETMON_HARDENED "Compiler and linker protections for a build that is installed (Linux)" OFF)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

include(FetchContent)
find_package(Threads REQUIRED)
if(NETMON_HARDENED)
    include(cmake/Hardening.cmake)
endif()

function(netmon_apply_warnings target_name)
    if(MSVC)
        target_compile_options(${target_name} PRIVATE /W4 /utf-8 /EHsc)
        # std::getenv is standard C++; the suggested replacement exists only on Windows.
        target_compile_definitions(${target_name} PRIVATE _CRT_SECURE_NO_WARNINGS)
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

add_library(RFRegisterReader STATIC
    src/monitoring/RFRegisterReader.cpp
    src/monitoring/RFRegisterReader_live.cpp
    src/monitoring/VendorSnapshotBackend.cpp
)
target_include_directories(RFRegisterReader PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_features(RFRegisterReader PUBLIC cxx_std_17)
add_library(netmonitor_native STATIC
    src/scanning/MacResolver.cpp
    src/scanning/ArpPacketParser.cpp
    src/monitoring/WifiTelemetry.cpp
    src/monitoring/MonitoringEngine.cpp
    src/monitoring/NetworkOperations.cpp
    src/monitoring/NetworkEnvironment.cpp
    src/monitoring/PacketTelemetry.cpp
    src/monitoring/PacketLayers.cpp
    src/monitoring/IcmpDecoder.cpp
    src/monitoring/SnmpDecoder.cpp
    src/monitoring/NetworkDiagnostics.cpp
    src/monitoring/PcapInspector.cpp
    src/monitoring/PcapRuntime.cpp
    src/monitoring/PacketMonitor.cpp
    src/monitoring/PcapWriter.cpp
    src/monitoring/TrafficCounters.cpp
    src/storage/OperationsJournal.cpp
)
target_include_directories(netmonitor_native PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_link_libraries(netmonitor_native PUBLIC RFRegisterReader Threads::Threads)
find_package(OpenSSL 3.0 QUIET COMPONENTS Crypto)
if(TARGET OpenSSL::Crypto)
    target_link_libraries(netmonitor_native PRIVATE OpenSSL::Crypto)
    target_compile_definitions(netmonitor_native PUBLIC NETMON_HAVE_OPENSSL=1)
elseif(NETMON_REQUIRE_SNMP_CRYPTO)
    message(FATAL_ERROR "OpenSSL >=3.0 Crypto SDK required for SNMP HMAC")
else()
    message(STATUS "SNMP metadata parser enabled; HMAC verification unavailable")
endif()
if(NETMON_ENABLE_PCAP)
    find_path(NETMON_PCAP_INCLUDE_DIR NAMES pcap.h PATH_SUFFIXES pcap)
    find_library(NETMON_PCAP_LIBRARY NAMES pcap wpcap)
    if(NETMON_PCAP_INCLUDE_DIR AND NETMON_PCAP_LIBRARY)
        target_include_directories(netmonitor_native PRIVATE ${NETMON_PCAP_INCLUDE_DIR})
        target_link_libraries(netmonitor_native PRIVATE ${NETMON_PCAP_LIBRARY})
        target_compile_definitions(netmonitor_native PRIVATE NETMON_HAVE_PCAP=1)
        if(MSVC)
            # Load wpcap.dll on first use, so the program starts without Npcap.
            target_link_libraries(netmonitor_native PUBLIC delayimp)
            target_link_options(netmonitor_native PUBLIC /DELAYLOAD:wpcap.dll /IGNORE:4199)
        endif()
    else()
        message(STATUS "libpcap SDK absent: Linux native capture fallback; other OS capture unavailable")
    endif()
endif()
if(NETMON_ENABLE_JOURNAL)
    if(MSVC)
        # vcpkg: FindSQLite3 may hand the debug library to a Release link, which
        # mixes two C runtimes. Its own config package maps each configuration.
        find_package(unofficial-sqlite3 CONFIG QUIET)
    endif()
    if(TARGET unofficial::sqlite3::sqlite3)
        add_library(SQLite::SQLite3 INTERFACE IMPORTED)
        set_target_properties(SQLite::SQLite3 PROPERTIES
            INTERFACE_LINK_LIBRARIES unofficial::sqlite3::sqlite3)
        set(SQLite3_FOUND TRUE)
    else()
        find_package(SQLite3 3.38 QUIET)
    endif()
    # CMake 4.3 renamed the target that FindSQLite3 makes.
    if(TARGET SQLite3::SQLite3)
        set(NETMON_SQLITE SQLite3::SQLite3)
    else()
        set(NETMON_SQLITE SQLite::SQLite3)
    endif()
    if(SQLite3_FOUND)
        target_link_libraries(netmonitor_native PRIVATE ${NETMON_SQLITE})
        target_compile_definitions(netmonitor_native PRIVATE NETMON_HAVE_SQLITE=1)
    else()
        message(STATUS "SQLite SDK absent: long-term journal explicitly disabled")
    endif()
endif()

if(NETMON_REQUIRE_JOURNAL AND (NOT NETMON_ENABLE_JOURNAL OR NOT SQLite3_FOUND))
    message(FATAL_ERROR "SQLite >=3.38 development package required")
endif()
if(NETMON_REQUIRE_PCAP AND (NOT NETMON_ENABLE_PCAP OR NOT NETMON_PCAP_INCLUDE_DIR OR NOT NETMON_PCAP_LIBRARY))
    message(FATAL_ERROR "libpcap/Npcap development package required")
endif()
if(WIN32)
    target_sources(RFRegisterReader PRIVATE src/monitoring/Adapter_windows.cpp)
    target_compile_definitions(RFRegisterReader PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0601)
    target_link_libraries(RFRegisterReader PRIVATE wlanapi setupapi advapi32 ole32)
    target_sources(netmonitor_native PRIVATE src/monitoring/WifiTelemetry_windows.cpp)
    target_compile_definitions(netmonitor_native PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0601)
    target_link_libraries(netmonitor_native PRIVATE ws2_32 iphlpapi wlanapi)
elseif(APPLE)
    target_sources(RFRegisterReader PRIVATE src/monitoring/Adapter_macos.cpp)
    find_library(RFDIAG_SC SystemConfiguration REQUIRED)
    find_library(RFDIAG_CF CoreFoundation REQUIRED)
    target_link_libraries(RFRegisterReader PRIVATE ${RFDIAG_SC} ${RFDIAG_CF})
    target_sources(netmonitor_native PRIVATE src/monitoring/WifiTelemetry_macos.cpp)
    target_link_libraries(netmonitor_native PRIVATE objc ${RFDIAG_SC} ${RFDIAG_CF})
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_sources(RFRegisterReader PRIVATE src/monitoring/Adapter_linux.cpp)
    target_sources(netmonitor_native PRIVATE src/monitoring/WifiTelemetry_linux.cpp)
else()
    target_sources(RFRegisterReader PRIVATE src/monitoring/Adapter_unsupported.cpp)
    target_sources(netmonitor_native PRIVATE src/monitoring/WifiTelemetry_unsupported.cpp)
endif()
netmon_apply_warnings(RFRegisterReader)
netmon_apply_warnings(netmonitor_native)

# These checks use the very same native targets as the normal app.
# They do not build the terminal UI or replace the full GoogleTest suite.
if(NETMON_NATIVE_CHECKS_ONLY OR NETMON_CORE_CHECKS_ONLY OR NETMON_BUILD_TESTS)
    enable_testing()
    add_executable(netmonitor_native_checks tests/native_contracts.cpp)
    target_link_libraries(netmonitor_native_checks PRIVATE netmonitor_native)
    netmon_apply_warnings(netmonitor_native_checks)
    foreach(case mac arp wifi vendor snapshot reject inventory live_contracts)
        add_test(NAME native_${case} COMMAND netmonitor_native_checks ${case})
    endforeach()
    add_executable(netmonitor_operations_checks tests/operations_cases.cpp)
    target_link_libraries(netmonitor_operations_checks PRIVATE netmonitor_native)
    netmon_apply_warnings(netmonitor_operations_checks)
    foreach(case cidr packet sli environment journal)
        add_test(NAME ops_${case} COMMAND netmonitor_operations_checks ${case})
    endforeach()
    add_executable(netmonitor_deep_checks tests/deep_diagnostics_cases.cpp)
    target_link_libraries(netmonitor_deep_checks PRIVATE netmonitor_native)
    netmon_apply_warnings(netmonitor_deep_checks)
    foreach(case layers dns topology pcap pcapng malformed trace traffic)
        add_test(NAME deep_${case} COMMAND netmonitor_deep_checks ${case})
        set_tests_properties(deep_${case} PROPERTIES TIMEOUT 20)
    endforeach()
    add_executable(netmonitor_snmp_checks tests/snmp_cases.cpp)
    target_link_libraries(netmonitor_snmp_checks PRIVATE netmonitor_native)
    if(TARGET OpenSSL::Crypto)
        target_link_libraries(netmonitor_snmp_checks PRIVATE OpenSSL::Crypto)
    endif()
    netmon_apply_warnings(netmonitor_snmp_checks)
    foreach(case versions trap auth sha2 malformed frame)
        add_test(NAME snmp_${case} COMMAND netmonitor_snmp_checks ${case})
        set_tests_properties(snmp_${case} PROPERTIES TIMEOUT 20)
    endforeach()
    add_executable(netmonitor_icmp_checks tests/icmp_cases.cpp)
    target_link_libraries(netmonitor_icmp_checks PRIVATE netmonitor_native)
    netmon_apply_warnings(netmonitor_icmp_checks)
    foreach(case echo4 errors echo6 nd frame malformed)
        add_test(NAME icmp_${case} COMMAND netmonitor_icmp_checks ${case})
        set_tests_properties(icmp_${case} PROPERTIES TIMEOUT 30)
    endforeach()
    # Exercise the original socket monitor even in the no-FTXUI build.
    add_executable(netmonitor_engine_checks
        tests/monitoring_engine_cases.cpp
        src/monitoring/TcpPortMonitor.cpp
        src/monitoring/NetworkMonitor.cpp
    )
    target_link_libraries(netmonitor_engine_checks PRIVATE netmonitor_native)
    if(WIN32)
        target_compile_definitions(netmonitor_engine_checks PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0601)
        target_link_libraries(netmonitor_engine_checks PRIVATE ws2_32)
    endif()
    netmon_apply_warnings(netmonitor_engine_checks)
    foreach(case health metrics scheduler loopback)
        add_test(NAME engine_${case} COMMAND netmonitor_engine_checks ${case})
        set_tests_properties(engine_${case} PROPERTIES TIMEOUT 15)
    endforeach()
endif()
include(cmake/EyeHorus.cmake)
if(NETMON_NATIVE_CHECKS_ONLY)
    include(cmake/EyeHorusPackage.cmake)
    return()
endif()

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
    src/storage/DataDirectory.cpp
    src/core/StatisticsManager.cpp
    src/core/AppController.cpp
    src/monitoring/SnmpMonitor.cpp
    src/monitoring/SnmpBackend.cpp
    src/monitoring/OperationsRuntime.cpp
    src/monitoring/JsonReader.cpp
    src/monitoring/HttpCall.cpp
    src/monitoring/AiAssistant.cpp
    src/eye_horus/Proof.cpp
    src/eye_horus/ToolAdvisor.cpp
    src/eye_horus/AdvisorReport.cpp
    src/eye_horus/Investigation.cpp
    src/eye_horus/IncidentReport.cpp
    src/eye_horus/Sha256.cpp
    src/eye_horus/EvidencePackage.cpp
    src/eye_horus/ZeroTrust.cpp
    src/eye_horus/Json.cpp
    src/eye_horus/OasmClient.cpp
    src/eye_horus/LocalAsm.cpp
    src/eye_horus/Operator.cpp
    src/eye_horus/PrivateFile.cpp
    src/eye_horus/AuditLog.cpp
    src/eye_horus/ScanScope.cpp
)

target_include_directories(netmonitor_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(netmonitor_core PUBLIC Threads::Threads netmonitor_native)

if(WIN32)
    target_compile_definitions(netmonitor_core PRIVATE
        NOMINMAX
        WIN32_LEAN_AND_MEAN
        _WIN32_WINNT=0x0601
    )
    target_link_libraries(netmonitor_core PRIVATE ws2_32 iphlpapi)
endif()

netmon_apply_warnings(netmonitor_core)
# Native attack-surface module stores its scans in SQLite when it is available.
if(SQLite3_FOUND)
    target_link_libraries(netmonitor_core PRIVATE ${NETMON_SQLITE})
    target_compile_definitions(netmonitor_core PRIVATE NETMON_HAVE_SQLITE=1)
endif()
if(NETMON_ENABLE_NETSNMP)
    find_path(NETMON_SNMP_INCLUDE NAMES net-snmp/net-snmp-includes.h REQUIRED)
    find_library(NETMON_SNMP_LIBRARY NAMES netsnmp REQUIRED)
    find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)
    target_include_directories(netmonitor_core PRIVATE ${NETMON_SNMP_INCLUDE})
    target_link_libraries(netmonitor_core PRIVATE ${NETMON_SNMP_LIBRARY} OpenSSL::Crypto)
    target_compile_definitions(netmonitor_core PRIVATE NETMON_HAVE_NETSNMP=1)
    if(MSVC)
        # Comments in the Net-SNMP headers are not UTF-8.
        set_source_files_properties(src/monitoring/SnmpBackend.cpp PROPERTIES COMPILE_OPTIONS /wd4828)
        # The static Net-SNMP of packaging/net-snmp/build.ps1 needs these as well.
        find_package(OpenSSL 3.0 REQUIRED COMPONENTS SSL)
        target_link_libraries(netmonitor_core PRIVATE OpenSSL::SSL OpenSSL::Crypto
            ws2_32 iphlpapi advapi32 user32 gdi32 crypt32)
    endif()
endif()
if(NETMON_ENABLE_WEBHOOKS OR (NETMON_AUTO_HTTPS AND CMAKE_SYSTEM_NAME STREQUAL "Linux"))
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
        pkg_check_modules(NETMON_CURL QUIET IMPORTED_TARGET libcurl>=7.85)
    endif()
endif()
if(NETMON_ENABLE_WEBHOOKS OR TARGET PkgConfig::NETMON_CURL)
    if(TARGET PkgConfig::NETMON_CURL)
        target_link_libraries(netmonitor_core PRIVATE PkgConfig::NETMON_CURL)
    else()
        find_package(CURL 7.85 REQUIRED)
        target_link_libraries(netmonitor_core PRIVATE CURL::libcurl)
    endif()
    target_compile_definitions(netmonitor_core PRIVATE NETMON_HAVE_CURL=1)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(STATUS "libcurl 7.85 or newer not found: Zabbix, Prometheus, Checkmk, OpManager, OASM and AI stay off (Debian/Kali: libcurl4-openssl-dev)")
endif()
add_executable(netmonitor_ops src/operations_main.cpp)
target_link_libraries(netmonitor_ops PRIVATE netmonitor_core)
netmon_apply_warnings(netmonitor_ops)

if(NETMON_CORE_CHECKS_ONLY OR NETMON_BUILD_TESTS)
    enable_testing()
    add_executable(netmonitor_controller_checks tests/controller_operations_cases.cpp)
    target_link_libraries(netmonitor_controller_checks PRIVATE netmonitor_core)
    netmon_apply_warnings(netmonitor_controller_checks)
    add_test(NAME controller_operations COMMAND netmonitor_controller_checks)
    add_executable(netmonitor_runtime_checks tests/runtime_cases.cpp)
    target_link_libraries(netmonitor_runtime_checks PRIVATE netmonitor_core)
    netmon_apply_warnings(netmonitor_runtime_checks)
    add_test(NAME runtime_management COMMAND netmonitor_runtime_checks)
    set_tests_properties(runtime_management PROPERTIES TIMEOUT 20)
    set_tests_properties(controller_operations PROPERTIES TIMEOUT 30)
endif()
if(NETMON_CORE_CHECKS_ONLY)
    include(cmake/EyeHorusPackage.cmake)
    return()
endif()

# Keep the same pinned dependency versions in online builds. Offline users
# provide trusted, extracted source trees of those versions outside the repo.
if(NETMON_OFFLINE)
    if(NOT IS_DIRECTORY "${FETCHCONTENT_SOURCE_DIR_FTXUI}" OR
       NOT EXISTS "${FETCHCONTENT_SOURCE_DIR_FTXUI}/CMakeLists.txt")
        message(FATAL_ERROR "NETMON_OFFLINE: set FETCHCONTENT_SOURCE_DIR_FTXUI to FTXUI v6.1.9 source")
    endif()
    if(NETMON_BUILD_TESTS AND (NOT IS_DIRECTORY "${FETCHCONTENT_SOURCE_DIR_GOOGLETEST}" OR
       NOT EXISTS "${FETCHCONTENT_SOURCE_DIR_GOOGLETEST}/CMakeLists.txt"))
        message(FATAL_ERROR "NETMON_OFFLINE: set FETCHCONTENT_SOURCE_DIR_GOOGLETEST to GoogleTest v1.15.2 source")
    endif()
    set(FETCHCONTENT_FULLY_DISCONNECTED ON)
endif()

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


add_executable(netmonitor
    src/main.cpp
    src/ui/Dashboard.cpp
)

target_link_libraries(netmonitor PRIVATE
    netmonitor_core
    eye_horus_layer2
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
        tests/mac_cases.cpp
        tests/wifi_cases.cpp
        tests/rf_register_cases.cpp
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

include(cmake/EyeHorusPackage.cmake)
