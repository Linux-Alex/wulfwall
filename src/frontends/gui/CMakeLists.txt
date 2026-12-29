# Wulfwall graphical frontend.
file(GLOB_RECURSE WULFWALL_GUI_SOURCES CONFIGURE_DEPENDS
    RELATIVE "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/*.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/*.h"
)

add_executable(wulfwall-gui ${WULFWALL_GUI_SOURCES})

target_include_directories(wulfwall-gui PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/..)

target_link_libraries(wulfwall-gui
    PRIVATE
        wulfwall_core
        Qt6::Widgets
        Qt6::Gui
        Qt6::Svg
        Qt6::SvgWidgets
        LibArchive::LibArchive
        wulfwall_warnings
        wulfwall_sanitizers
)

set_target_properties(wulfwall-gui PROPERTIES
    AUTOMOC ON
    WIN32_EXECUTABLE OFF
)

install(TARGETS wulfwall-gui RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
