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
wulfwall_add_test(tst_compiler unit/tst_compiler.cpp)
wulfwall_add_test(tst_discovery_parsers unit/tst_discovery_parsers.cpp)
wulfwall_add_test(tst_deployment unit/tst_deployment.cpp)
wulfwall_add_test(tst_commands unit/tst_commands.cpp)
wulfwall_add_test(tst_validation unit/tst_validation.cpp)
