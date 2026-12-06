# AddressSanitizer / UndefinedBehaviorSanitizer support for development builds.
# ThreadSanitizer is deliberately not offered: it conflicts with ASan and is not
# part of the standard developer workflow for this project.
include_guard(GLOBAL)

add_library(wulfwall_sanitizers INTERFACE)

if(WULFWALL_ENABLE_SANITIZERS)
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(wulfwall_sanitizers INTERFACE
            -fsanitize=address,undefined
            -fno-omit-frame-pointer
            -fno-sanitize-recover=undefined
        )
        target_link_options(wulfwall_sanitizers INTERFACE
            -fsanitize=address,undefined
        )
    else()
        message(WARNING "WULFWALL_ENABLE_SANITIZERS ignored: sanitizers need GCC or Clang")
    endif()
endif()
