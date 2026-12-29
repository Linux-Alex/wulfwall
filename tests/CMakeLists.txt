# Wulfwall automated tests.
#
# Every test binary links the same core library the frontends use, so a test can
# never pass against a private copy of the logic.

function(wulfwall_add_test name source)
    add_executable(${name} ${source})
    target_link_libraries(${name} PRIVATE wulfwall_core Qt6::Test wulfwall_warnings wulfwall_sanitizers)
    target_include_directories(${name} PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_CURRENT_SOURCE_DIR}
    )
    set_target_properties(${name} PROPERTIES AUTOMOC ON)
    add_test(NAME ${name} COMMAND ${name})
    set_tests_properties(${name} PROPERTIES
        ENVIRONMENT "QT_QPA_PLATFORM=offscreen;WULFWALL_TEST_FIXTURES=${CMAKE_CURRENT_SOURCE_DIR}/fixtures"
    )
endfunction()

wulfwall_add_test(tst_network_object unit/tst_network_object.cpp)
wulfwall_add_test(tst_object_index unit/tst_object_index.cpp)
wulfwall_add_test(tst_policy_database unit/tst_policy_database.cpp)
wulfwall_add_test(tst_configuration_import unit/tst_configuration_import.cpp)
wulfwall_add_test(tst_compiler unit/tst_compiler.cpp)
wulfwall_add_test(tst_discovery_parsers unit/tst_discovery_parsers.cpp)
wulfwall_add_test(tst_deployment unit/tst_deployment.cpp)
wulfwall_add_test(tst_commands unit/tst_commands.cpp)
wulfwall_add_test(tst_validation unit/tst_validation.cpp)
wulfwall_add_test(tst_revisions unit/tst_revisions.cpp)
wulfwall_add_test(tst_nat unit/tst_nat.cpp)

# GUI model test: links the real model and bridge sources so chips data, drag
# payloads and undo integration are verified against the shipping code.
if(WULFWALL_BUILD_GUI)
    add_executable(tst_gui_model
        unit/tst_gui_model.cpp
        ${CMAKE_SOURCE_DIR}/src/frontends/gui/Theme.cpp
        ${CMAKE_SOURCE_DIR}/src/frontends/gui/IconProvider.cpp
        ${CMAKE_SOURCE_DIR}/src/frontends/gui/UndoBridge.cpp
        ${CMAKE_SOURCE_DIR}/src/frontends/gui/models/PolicyTableModel.cpp
        ${CMAKE_SOURCE_DIR}/src/frontends/gui/models/ObjectLibraryModel.cpp
    )
    target_include_directories(tst_gui_model PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/src/frontends
        ${CMAKE_SOURCE_DIR}/src/frontends/gui
        ${CMAKE_CURRENT_SOURCE_DIR}
    )
    target_link_libraries(tst_gui_model PRIVATE
        wulfwall_core Qt6::Widgets Qt6::Gui Qt6::Svg Qt6::Test
        wulfwall_warnings wulfwall_sanitizers
    )
    set_target_properties(tst_gui_model PROPERTIES AUTOMOC ON)
    add_test(NAME tst_gui_model COMMAND tst_gui_model)
    set_tests_properties(tst_gui_model PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen")
endif()

# Shell regression test: links the whole GUI (except main.cpp) so navigation
# colour, the start page, dock buttons and the real drag-and-drop path are tested
# against the shipping widgets.
if(WULFWALL_BUILD_GUI)
    file(GLOB_RECURSE WULFWALL_GUI_SOURCES_FOR_TEST CONFIGURE_DEPENDS
        ${CMAKE_SOURCE_DIR}/src/frontends/gui/*.cpp
        ${CMAKE_SOURCE_DIR}/src/frontends/gui/*.h
        ${CMAKE_SOURCE_DIR}/src/frontends/gui/*/*.cpp
        ${CMAKE_SOURCE_DIR}/src/frontends/gui/*/*.h
    )
    list(FILTER WULFWALL_GUI_SOURCES_FOR_TEST EXCLUDE REGEX "/main\\.cpp$")
    add_executable(tst_gui_shell unit/tst_gui_shell.cpp ${WULFWALL_GUI_SOURCES_FOR_TEST})
    target_include_directories(tst_gui_shell PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/src/frontends
        ${CMAKE_SOURCE_DIR}/src/frontends/gui
        ${CMAKE_CURRENT_SOURCE_DIR}
    )
    target_link_libraries(tst_gui_shell PRIVATE
        wulfwall_core Qt6::Widgets Qt6::Gui Qt6::Svg Qt6::SvgWidgets Qt6::Test
        LibArchive::LibArchive
        wulfwall_warnings wulfwall_sanitizers
    )
    set_target_properties(tst_gui_shell PROPERTIES AUTOMOC ON)
    add_test(NAME tst_gui_shell COMMAND tst_gui_shell)
    set_tests_properties(tst_gui_shell PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen")
endif()
wulfwall_add_test(tst_nftables_backend unit/tst_nftables_backend.cpp)
wulfwall_add_test(tst_ssh_transport unit/tst_ssh_transport.cpp)
wulfwall_add_test(tst_iptables_compiler unit/tst_iptables_compiler.cpp)

find_package(Python3 QUIET COMPONENTS Interpreter)
if(Python3_Interpreter_FOUND)
    add_test(NAME integration_apache_management
             COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/integration/apache_management.py)
endif()

# The live backend test needs an isolated network namespace; the wrapper creates one
# with unprivileged user namespaces. Exit code 77 means "namespace support missing".
add_test(NAME integration_nftables_namespace
         COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/integration/nftables_namespace.sh $<TARGET_FILE:tst_nftables_backend>)
set_tests_properties(integration_nftables_namespace PROPERTIES
    SKIP_RETURN_CODE 77
    TIMEOUT 180
)
# The SSH integration test needs a disposable Ubuntu container: it drives the real CLI
# against a real sshd. Exit code 77 means Docker is unavailable, and the test is skipped.
if(WULFWALL_BUILD_CLI)
    add_test(NAME integration_signed_agent_updates
             COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/integration/signed_agent_updates.sh
                     $<TARGET_FILE:wulfwall>)
    set_tests_properties(integration_signed_agent_updates PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 90)
    add_test(NAME integration_ssh_remote
             COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/integration/ssh_remote.sh
                     $<TARGET_FILE:wulfwall>)
    set_tests_properties(integration_ssh_remote PROPERTIES
        SKIP_RETURN_CODE 77
        TIMEOUT 1200
    )
endif()
