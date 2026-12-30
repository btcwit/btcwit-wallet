# BTCWit Wallet — CMake helper functions (IDE target folders & macOS .app bundle signing)

if(NOT DEFINED BTCWIT_APP_VERSION)
    set(BTCWIT_APP_VERSION "1.0.0")
endif()
if(NOT DEFINED BTCWIT_CODESIGN_ID)
    set(BTCWIT_CODESIGN_ID "" CACHE STRING "macOS codesign identity (empty = ad-hoc)")
endif()

function(btcwit_set_folder folder)
    foreach(t ${ARGN})
        if(TARGET ${t})
            set_target_properties(${t} PROPERTIES FOLDER "${folder}")
        endif()
    endforeach()
endfunction()

function(btcwit_mac_bundle tgt)
    cmake_parse_arguments(MB "HARDENED" "ID;NAME;PLIST;ICON;LPROJ_DIR;SIGN_VAR" "HELPERS" ${ARGN})
    if(MB_ICON)
        target_sources(${tgt} PRIVATE "${MB_ICON}")
        set_source_files_properties("${MB_ICON}" PROPERTIES MACOSX_PACKAGE_LOCATION "Resources")
    endif()
    if(MB_LPROJ_DIR)
        foreach(_lang en)
            set(_f "${MB_LPROJ_DIR}/${_lang}.lproj/InfoPlist.strings")
            if(EXISTS "${_f}")
                target_sources(${tgt} PRIVATE "${_f}")
                set_source_files_properties("${_f}" PROPERTIES MACOSX_PACKAGE_LOCATION "Resources/${_lang}.lproj")
            endif()
        endforeach()
    endif()

    set(_mb_ver "${BTCWIT_APP_VERSION}")
    file(GLOB _mb_ver_hdrs "${CMAKE_CURRENT_SOURCE_DIR}/src/core/*Version.h")
    foreach(_vh ${_mb_ver_hdrs})
        if(EXISTS "${_vh}")
            set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_vh}")
            file(READ "${_vh}" _vh_txt)
            if(_vh_txt MATCHES "#define[ \t]+[A-Za-z0-9_]+(VERSION|VER_DOTSTR)[ \t]+\"([0-9]+\\.[0-9]+\\.[0-9]+)\"")
                set(_mb_ver "${CMAKE_MATCH_2}")
                break()
            endif()
        endif()
    endforeach()

    set_target_properties(${tgt} PROPERTIES
        MACOSX_BUNDLE_INFO_PLIST     "${MB_PLIST}"
        MACOSX_BUNDLE_BUNDLE_NAME    "${MB_NAME}"
        MACOSX_BUNDLE_GUI_IDENTIFIER "${MB_ID}"
        MACOSX_BUNDLE_BUNDLE_VERSION       "${_mb_ver}"
        MACOSX_BUNDLE_SHORT_VERSION_STRING "${_mb_ver}"
        XCODE_ATTRIBUTE_PRODUCT_BUNDLE_IDENTIFIER "${MB_ID}"
    )

    if(MB_SIGN_VAR)
        set(${MB_SIGN_VAR} "${BTCWIT_CODESIGN_ID}" CACHE STRING "macOS codesign identity (empty = ad-hoc)")
        set(_sign "${${MB_SIGN_VAR}}")
    else()
        set(_sign "${BTCWIT_CODESIGN_ID}")
    endif()
    if(NOT _sign)
        set(_sign "-")
    endif()
    set(_opts "")
    if(MB_HARDENED AND NOT _sign STREQUAL "-")
        set(_opts --options runtime)
    endif()

    set_property(TARGET ${tgt} APPEND PROPERTY LINK_DEPENDS "$<TARGET_BUNDLE_CONTENT_DIR:${tgt}>/Info.plist")
    foreach(_h ${MB_HELPERS})
        add_dependencies(${tgt} ${_h})
        set_property(TARGET ${tgt} APPEND PROPERTY LINK_DEPENDS "$<TARGET_FILE:${_h}>")
        add_custom_command(TARGET ${tgt} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy "$<TARGET_FILE:${_h}>" "$<TARGET_BUNDLE_CONTENT_DIR:${tgt}>/MacOS/"
            COMMAND codesign --force ${_opts} --sign "${_sign}"
                    "$<TARGET_BUNDLE_CONTENT_DIR:${tgt}>/MacOS/$<TARGET_FILE_NAME:${_h}>"
            VERBATIM
            COMMENT "${tgt}: bundle helper ${_h}"
        )
    endforeach()
    add_custom_command(TARGET ${tgt} POST_BUILD
        COMMAND codesign --force ${_opts} --sign "${_sign}" "$<TARGET_BUNDLE_DIR:${tgt}>"
        VERBATIM
        COMMENT "codesign ${tgt} (${_sign})"
    )
endfunction()
