# Wulfwall core library: domain, persistence, engines and backends.
# Deliberately independent of Qt Widgets so the TUI and CLI reuse it unchanged.
set(WULFWALL_CORE_DIRS
    core
    domain
    database
    application
    discovery
    validation
    compiler
    deployment
    transport
    backends
    monitoring
    security
)

# Sources are collected relative to this directory: AUTOMOC pairs a header with
# the source file of the same name only when both are named consistently, and
# relative paths keep the mapping obvious in build logs.
set(WULFWALL_CORE_SOURCES "")
foreach(dir IN LISTS WULFWALL_CORE_DIRS)
    file(GLOB_RECURSE dir_sources CONFIGURE_DEPENDS
        RELATIVE "${CMAKE_CURRENT_SOURCE_DIR}"
        "${CMAKE_CURRENT_SOURCE_DIR}/${dir}/*.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/${dir}/*.h"
    )
    list(APPEND WULFWALL_CORE_SOURCES ${dir_sources})
endforeach()

list(LENGTH WULFWALL_CORE_SOURCES core_source_count)
message(STATUS "Wulfwall core: ${core_source_count} source files")

add_library(wulfwall_core STATIC ${WULFWALL_CORE_SOURCES})

target_include_directories(wulfwall_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})

target_link_libraries(wulfwall_core
    PUBLIC
        Qt6::Core
        Qt6::Network
        Qt6::Sql
        Qt6::Concurrent
    PRIVATE
        wulfwall_warnings
        wulfwall_sanitizers
)

target_compile_definitions(wulfwall_core PUBLIC WULFWALL_VERSION="${PROJECT_VERSION}")

set_target_properties(wulfwall_core PROPERTIES
    AUTOMOC ON
    POSITION_INDEPENDENT_CODE ON
)
