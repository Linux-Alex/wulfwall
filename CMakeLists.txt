# Wulfwall — Unified Network Security Management
# Copyright (c) 2026 Wulfwall contributors. SPDX-License-Identifier: MIT
cmake_minimum_required(VERSION 3.24)

project(Wulfwall
    VERSION 0.1.0
    DESCRIPTION "Unified Network Security Management"
    LANGUAGES CXX)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
endif()

# ---------------------------------------------------------------- options ----
option(WULFWALL_BUILD_GUI      "Build the Qt desktop GUI frontend"          ON)
option(WULFWALL_BUILD_CLI      "Build the command line frontend"            ON)
option(WULFWALL_BUILD_TUI      "Build the terminal frontend (needs FTXUI)"  OFF)
option(WULFWALL_BUILD_TESTS    "Build the automated test suite"             ON)
option(WULFWALL_WERROR         "Treat compiler warnings as errors"          OFF)
option(WULFWALL_ENABLE_SANITIZERS "Build with AddressSanitizer+UBSan"       OFF)
option(WULFWALL_BUILD_TOOLS    "Build developer helper tools"               OFF)

include(WulfwallWarnings)
include(WulfwallSanitizers)

# ------------------------------------------------------------------- Qt6 ----
find_package(Qt6 6.5 REQUIRED COMPONENTS Core Network Sql Concurrent)
find_package(Qt6 6.5 QUIET COMPONENTS Test)
find_package(Qt6 6.5 QUIET COMPONENTS Gui Widgets Svg SvgWidgets)

if(WULFWALL_BUILD_GUI)
    if(NOT Qt6Widgets_FOUND OR NOT Qt6Gui_FOUND OR NOT Qt6Svg_FOUND)
        message(WARNING "Qt Widgets/Gui/Svg not found - disabling WULFWALL_BUILD_GUI")
        set(WULFWALL_BUILD_GUI OFF)
    endif()
endif()

qt_standard_project_setup(REQUIRES 6.5)

if(WULFWALL_BUILD_TESTS AND NOT Qt6Test_FOUND)
    message(WARNING "Qt Test not found - disabling WULFWALL_BUILD_TESTS")
    set(WULFWALL_BUILD_TESTS OFF)
endif()

if(WULFWALL_BUILD_TESTS)
    enable_testing()
endif()

# ---------------------------------------------------------------- targets ---
add_subdirectory(src)
add_subdirectory(resources)

if(WULFWALL_BUILD_GUI)
    add_subdirectory(src/frontends/gui)
endif()
if(WULFWALL_BUILD_CLI)
    add_subdirectory(src/frontends/cli)
endif()
if(WULFWALL_BUILD_TUI)
    add_subdirectory(src/frontends/tui)
endif()
if(WULFWALL_BUILD_TESTS)
    add_subdirectory(tests)
endif()

# ------------------------------------------------------------------- info ---
message(STATUS "")
message(STATUS "Wulfwall ${PROJECT_VERSION} - Unified Network Security Management")
message(STATUS "  build type ......... ${CMAKE_BUILD_TYPE}")
message(STATUS "  compiler ........... ${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION}")
message(STATUS "  Qt ................. ${Qt6Core_VERSION}")
message(STATUS "  GUI frontend ....... ${WULFWALL_BUILD_GUI}")
message(STATUS "  CLI frontend ....... ${WULFWALL_BUILD_CLI}")
message(STATUS "  TUI frontend ....... ${WULFWALL_BUILD_TUI}")
message(STATUS "  tests .............. ${WULFWALL_BUILD_TESTS}")
message(STATUS "  sanitizers ......... ${WULFWALL_ENABLE_SANITIZERS}")
message(STATUS "  install prefix ..... ${CMAKE_INSTALL_PREFIX}")
message(STATUS "")
