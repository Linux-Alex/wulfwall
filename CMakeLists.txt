# Wulfwall — Unified Network Security Management
# Copyright (c) 2026 Wulfwall contributors. SPDX-License-Identifier: MIT
cmake_minimum_required(VERSION 3.24)

project(Wulfwall
    VERSION 0.2.2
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
    find_package(LibArchive REQUIRED)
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

# ------------------------------------------------------------- packaging ---
# A .deb for the distribution this project targets. The package installs exactly what a
# user needs to run Wulfwall -- the two frontends, the icon set, the desktop entry, the
# application metadata and the documentation -- and nothing that changes the system behind
# the operator's back: no service, no timer, no rule, no network listener.
include(GNUInstallDirs)
# Debian convention: /usr/share/doc/<package>, lower case, not the project name.
set(CMAKE_INSTALL_DOCDIR "share/doc/wulfwall")

install(FILES README.md LICENSE CHANGELOG.md
        DESTINATION ${CMAKE_INSTALL_DOCDIR})
install(PROGRAMS scripts/enable-signed-agent-updates.sh scripts/wulfwall-agent-updater.sh
        scripts/sign-agent-update.sh DESTINATION ${CMAKE_INSTALL_DATADIR}/wulfwall/agent-updates)
install(FILES packaging/wulfwall-agent-release.pub
        DESTINATION ${CMAKE_INSTALL_DATADIR}/wulfwall/agent-updates)
install(DIRECTORY docs/
        DESTINATION ${CMAKE_INSTALL_DOCDIR}/docs
        FILES_MATCHING PATTERN "*.md")
install(DIRECTORY docs/screenshots/
        DESTINATION ${CMAKE_INSTALL_DOCDIR}/docs/screenshots
        FILES_MATCHING PATTERN "*.png")
install(DIRECTORY docs/images/
        DESTINATION ${CMAKE_INSTALL_DOCDIR}/docs/images
        FILES_MATCHING PATTERN "*.png")

if(WULFWALL_BUILD_GUI)
    install(FILES packaging/org.wulfwall.Wulfwall.desktop
            DESTINATION ${CMAKE_INSTALL_DATADIR}/applications)
    install(FILES packaging/org.wulfwall.Wulfwall.metainfo.xml
            DESTINATION ${CMAKE_INSTALL_DATADIR}/metainfo)
    install(FILES packaging/icons/wulfwall.svg
            DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/scalable/apps)
    foreach(size 16 24 32 48 64 128 256 512)
        # hicolor looks the icon up by name, so every size must be "wulfwall.png".
        install(FILES packaging/icons/wulfwall-${size}.png
                DESTINATION ${CMAKE_INSTALL_DATADIR}/icons/hicolor/${size}x${size}/apps
                RENAME wulfwall.png)
    endforeach()
endif()

set(CPACK_PACKAGE_NAME "wulfwall")
set(CPACK_PACKAGE_VENDOR "Wulfwall")
set(CPACK_PACKAGE_CONTACT "Wulfwall <dev@wulfwall.invalid>")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY
    "Unified network security management for Linux firewalls")
set(CPACK_PACKAGE_DESCRIPTION
    "Wulfwall manages the firewall tooling a Linux host already has - nftables, iptables-nft, Docker, WireGuard and reverse proxies - through one object model and one policy workflow. It is a management application, not a new packet filter, and it only ever changes rules it owns. Policies are validated before deployment (including SSH lockout analysis), compiled to a reviewable artefact, and deployed through a staged workflow with a backup, an independent rollback and verification against the kernel.")
set(CPACK_PACKAGE_VERSION ${PROJECT_VERSION})
set(CPACK_PACKAGE_INSTALL_DIRECTORY "wulfwall")
set(CPACK_DEBIAN_PACKAGE_SECTION "admin")
set(CPACK_DEBIAN_PACKAGE_PRIORITY "optional")
set(CPACK_DEBIAN_PACKAGE_MAINTAINER "Wulfwall <dev@wulfwall.invalid>")
# Accept either Debian Qt package name where distributions use different t64
# names. The binaries require a runtime compatible with the Qt used to build them.
set(_ww_qt_deps "")
foreach(module core gui widgets sql network concurrent)
    string(APPEND _ww_qt_deps
        "libqt6${module}6t64 (>= ${Qt6Core_VERSION}) | libqt6${module}6 (>= ${Qt6Core_VERSION}), ")
endforeach()
set(CPACK_DEBIAN_PACKAGE_DEPENDS
    "libc6 (>= 2.38), libstdc++6 (>= 14), ${_ww_qt_deps}libqt6sql6-sqlite (>= ${Qt6Core_VERSION}), libqt6svg6 (>= ${Qt6Core_VERSION}), libqt6svgwidgets6 (>= ${Qt6Core_VERSION}), nftables, iptables, iproute2, openssh-client, adduser")
if(WULFWALL_BUILD_GUI)
    string(APPEND CPACK_DEBIAN_PACKAGE_DEPENDS ", libarchive13t64 | libarchive13")
endif()
set(CPACK_DEBIAN_PACKAGE_RECOMMENDS "docker.io | docker-ce, wireguard-tools, nginx")
if(WULFWALL_BUILD_GUI)
    string(APPEND CPACK_DEBIAN_PACKAGE_RECOMMENDS ", pkexec")
endif()
set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
set(CPACK_GENERATOR "DEB")
set(CPACK_STRIP_FILES ON)
set(CPACK_SOURCE_GENERATOR "")
include(CPack)
