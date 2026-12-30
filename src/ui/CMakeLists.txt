# BTCWit::ui — Native desktop WebView host (Win32 WebView2 / macOS WKWebView)

set(BTCWIT_UI_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/UICore/DUIClipboard.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/UICore/DUIDialog.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/UICore/DUIScreen.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/UICore/DUIShell.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/UICore/DUITheme.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/UICore/DUIWindow.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/UIWeb/DWebShellApp.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/UIWeb/DWebShellBase.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/UIWeb/DWebView.cpp
)

if(WIN32)
    list(APPEND BTCWIT_UI_SOURCES
        ${CMAKE_CURRENT_SOURCE_DIR}/UIWeb/DWebShellWin.cpp
    )
elseif(APPLE)
    list(APPEND BTCWIT_UI_SOURCES
        ${CMAKE_CURRENT_SOURCE_DIR}/OCBridge/DUIClipboardMac.mm
        ${CMAKE_CURRENT_SOURCE_DIR}/OCBridge/DUIDialogMac.mm
        ${CMAKE_CURRENT_SOURCE_DIR}/OCBridge/DUIShellMac.mm
        ${CMAKE_CURRENT_SOURCE_DIR}/OCBridge/DUIWindowMac.mm
        ${CMAKE_CURRENT_SOURCE_DIR}/OCBridge/DWebShellAppMac.mm
        ${CMAKE_CURRENT_SOURCE_DIR}/UIWeb/DWebShellMac.mm
    )
else()
    list(APPEND BTCWIT_UI_SOURCES
        ${CMAKE_CURRENT_SOURCE_DIR}/UICore/DUIDialogLinux.cpp
    )
    if(BTCWIT_HAS_LINUX_GUI)
        list(APPEND BTCWIT_UI_SOURCES
            ${CMAKE_CURRENT_SOURCE_DIR}/UIWeb/DLinuxWebView.cpp
            ${CMAKE_CURRENT_SOURCE_DIR}/UIWeb/DWebShellAppLinux.cpp
        )
    endif()
endif()

add_library(btcwit_ui STATIC ${BTCWIT_UI_SOURCES})
add_library(BTCWit::ui ALIAS btcwit_ui)

target_include_directories(btcwit_ui PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
)
target_link_libraries(btcwit_ui PUBLIC BTCWit::runtime)
if(BTCWIT_HAS_LINUX_GUI)
    target_link_libraries(btcwit_ui PUBLIC PkgConfig::BTCWIT_LINUX_GUI)
    target_compile_definitions(btcwit_ui PUBLIC BTCWIT_LINUX_GTK_WEBKIT=1)
endif()

set_target_properties(btcwit_ui PROPERTIES
    OUTPUT_NAME btcwit_ui
    DEBUG_POSTFIX d
    FOLDER "Engine"
)
