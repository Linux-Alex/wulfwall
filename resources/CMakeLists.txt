# Qt resources: SVG iconography, themes and translations.
# Files are globbed so that dropping a new SVG into resources/icons is enough to
# make it available as ":/wulfwall/icons/<name>.svg".
file(GLOB_RECURSE WULFWALL_RESOURCE_FILES CONFIGURE_DEPENDS
    RELATIVE "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/icons/*.svg"
    "${CMAKE_CURRENT_SOURCE_DIR}/images/*.png"
    "${CMAKE_CURRENT_SOURCE_DIR}/themes/*.qss"
    "${CMAKE_CURRENT_SOURCE_DIR}/themes/*.json"
)

if(WULFWALL_RESOURCE_FILES)
    list(TRANSFORM WULFWALL_RESOURCE_FILES PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/")
    qt_add_resources(wulfwall_core "wulfwall_assets"
        PREFIX "/wulfwall"
        BASE "${CMAKE_CURRENT_SOURCE_DIR}"
        FILES ${WULFWALL_RESOURCE_FILES}
    )
    list(LENGTH WULFWALL_RESOURCE_FILES resource_count)
    message(STATUS "Wulfwall resources: ${resource_count} files")
else()
    message(STATUS "Wulfwall resources: none yet")
endif()
