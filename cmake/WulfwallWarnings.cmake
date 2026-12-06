# Central compiler warning configuration for every Wulfwall target.
include_guard(GLOBAL)

add_library(wulfwall_warnings INTERFACE)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(wulfwall_warnings INTERFACE
        -Wall
        -Wextra
        -Wpedantic
        -Wnon-virtual-dtor
        -Wold-style-cast
        -Wcast-align
        -Wcast-qual
        -Wunused
        -Woverloaded-virtual
        -Wdouble-promotion
        -Wformat=2
        -Wimplicit-fallthrough
        -Wnull-dereference
        -Wmisleading-indentation
        -Wextra-semi
        -Wlogical-op
        -Wduplicated-branches
        -Wshadow
        -Wundef
    )
    if(WULFWALL_WERROR)
        target_compile_options(wulfwall_warnings INTERFACE -Werror)
    endif()
elseif(MSVC)
    target_compile_options(wulfwall_warnings INTERFACE /W4 /permissive-)
endif()
