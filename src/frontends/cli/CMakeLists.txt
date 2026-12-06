# Wulfwall command line interface.
add_executable(wulfwall main.cpp CliRunner.h CliRunner.cpp)

target_link_libraries(wulfwall PRIVATE wulfwall_core wulfwall_warnings wulfwall_sanitizers)

set_target_properties(wulfwall PROPERTIES AUTOMOC ON)

install(TARGETS wulfwall RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
