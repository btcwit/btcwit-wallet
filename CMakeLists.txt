# BTCWit Wallet — Self-Custodial Native Bitcoin Desktop Wallet
#
# Quick build:
#   cmake -S . -B build -G "Ninja Multi-Config"
#   cmake --build build --config Release
#   ctest --test-dir build -C Release --output-on-failure

cmake_minimum_required(VERSION 3.22)

if(POLICY CMP0156)
    cmake_policy(SET CMP0156 NEW)
endif()
if(POLICY CMP0167)
    cmake_policy(SET CMP0167 NEW)
endif()

project(BTCWitWallet
    VERSION     1.1.2
    DESCRIPTION "Self-custodial open-source native Bitcoin desktop wallet"
    LANGUAGES   C CXX
)

set(CMAKE_CXX_STANDARD          20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS        OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

if(APPLE)
    enable_language(OBJCXX)
endif()

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

option(BTCWIT_BUILD_TESTS      "Build BTCWit Wallet core unit tests and selftest" ON)
option(BTCWIT_SANITIZERS       "Enable ASan + UBSan on GCC/Clang" OFF)
option(BTCWIT_BUILD_LINUX_GUI  "Build native Linux GTK3 + WebKit2GTK desktop app when dependencies exist" ON)
option(BTCWIT_REQUIRE_LINUX_GUI "Fail configure if Linux GTK3 + WebKit2GTK dependencies are missing" OFF)

set(BTCWIT_HAS_LINUX_GUI FALSE)
if(UNIX AND NOT APPLE AND BTCWIT_BUILD_LINUX_GUI)
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
        pkg_check_modules(BTCWIT_LINUX_GUI QUIET IMPORTED_TARGET gtk+-3.0 webkit2gtk-4.1)
        if(BTCWIT_LINUX_GUI_FOUND)
            set(BTCWIT_HAS_LINUX_GUI TRUE)
        endif()
    endif()
    if(BTCWIT_REQUIRE_LINUX_GUI AND NOT BTCWIT_HAS_LINUX_GUI)
        message(FATAL_ERROR "BTCWIT_REQUIRE_LINUX_GUI=ON but gtk+-3.0 and webkit2gtk-4.1 were not found via pkg-config.")
    endif()
endif()

set_property(GLOBAL PROPERTY USE_FOLDERS ON)
set_property(GLOBAL PROPERTY PREDEFINED_TARGETS_FOLDER "CMake")

include(BuildHelpers)
include(PlatformDetect)
include(CompilerFlags)

if(BTCWIT_BUILD_TESTS)
    enable_testing()
endif()

# ---- First-party layered architecture (zero external dependencies) ----
add_subdirectory(src/runtime)
add_subdirectory(src/btc)
add_subdirectory(src/core)
add_subdirectory(src/ui)

# ---- Desktop Shell sources ----
set(_BTCWIT_SHELL_SRCS
    src/shell/WBBridge.h
    src/shell/WBBridge.cpp
    src/shell/bridge/WBBridgeInternal.h
    src/shell/bridge/WBBridgeCore.cpp
    src/shell/bridge/WBBridgeRpcWorker.cpp
    src/shell/bridge/WBBridgeTx.cpp
    src/shell/bridge/WBBridgePsbt.cpp
    src/shell/bridge/WBBridgePrivacy.cpp
    src/shell/bridge/WBBridgeScripts.cpp
    src/shell/bridge/WBBridgeNet.cpp
    src/shell/WBEmbeddedWeb.h
    src/shell/WBEmbeddedWeb.cpp
    src/shell/WBHidPlatform.h
    src/shell/WBTorManager.h
)

# ---- Core Unit Tests (runs on Windows, macOS, and Linux x64/arm64) ----
if(BTCWIT_BUILD_TESTS)
    set(_BTCWIT_TEST_HID_SRC "")
    if(WIN32)
        set(_BTCWIT_TEST_HID_SRC src/platform/win/WBHidWin.cpp)
    elseif(APPLE AND NOT IOS)
        set(_BTCWIT_TEST_HID_SRC src/platform/mac/WBHidMac.mm)
    elseif(UNIX)
        set(_BTCWIT_TEST_HID_SRC src/platform/linux/WBHidLinux.cpp)
    endif()

    add_executable(BTCWitWallet_core_test
        tests/WBStoreTest.cpp
        ${_BTCWIT_TEST_HID_SRC}
    )
    target_include_directories(BTCWitWallet_core_test PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    target_link_libraries(BTCWitWallet_core_test PRIVATE
        BTCWit::core
    )
    if(APPLE AND NOT IOS)
        target_link_libraries(BTCWitWallet_core_test PRIVATE "-framework IOKit" "-framework CoreFoundation")
    endif()
    btcwit_set_folder("Tests" BTCWitWallet_core_test)
    add_test(NAME BTCWitWallet_core_test COMMAND BTCWitWallet_core_test)
    set_tests_properties(BTCWitWallet_core_test PROPERTIES TIMEOUT 180)
endif()

# ---- Embedded Multi-Language Web UI ----
set(_BTCWIT_EMBED_CPP "${CMAKE_CURRENT_BINARY_DIR}/generated/WBEmbeddedWebData_BTCWitWallet.cpp")
set(_BTCWIT_APP_JS_FILES
    "${CMAKE_CURRENT_SOURCE_DIR}/src/web/js/state.js"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/web/js/i18n-packs.js"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/web/js/i18n.js"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/web/js/api.js"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/web/js/modals.js"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/web/js/wallet.js"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/web/js/transfer.js"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/web/js/psbt.js"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/web/js/privacy.js"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/web/js/scripts.js"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/web/js/qr-codec.js"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/web/js/tools.js"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/web/js/app.js"
)
add_custom_command(
    OUTPUT "${_BTCWIT_EMBED_CPP}"
    COMMAND "${CMAKE_COMMAND}"
        "-DINDEX_HTML=${CMAKE_CURRENT_SOURCE_DIR}/src/web/index.html"
        "-DAPP_CSS=${CMAKE_CURRENT_SOURCE_DIR}/src/web/styles/app.css"
        "-DCOMMON_JS=${CMAKE_CURRENT_SOURCE_DIR}/src/web/shared/lp-common.js"
        "-DQR_DECODER_JS=${CMAKE_CURRENT_SOURCE_DIR}/src/web/shared/qr-decoder.js"
        "-DAPP_JS_FILES=${_BTCWIT_APP_JS_FILES}"
        "-DOUTPUT_CPP=${_BTCWIT_EMBED_CPP}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/EmbedWeb.cmake"
    DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/cmake/EmbedWeb.cmake"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/web/index.html"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/web/styles/app.css"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/web/shared/lp-common.js"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/web/shared/qr-decoder.js"
        ${_BTCWIT_APP_JS_FILES}
    COMMENT "BTCWitWallet: embedding web UI assets into binary"
    VERBATIM
)

# ---- Desktop Application (Windows WebView2 / macOS WKWebView) ----
if(WIN32)
    set_source_files_properties(src/platform/win/res/BTCWitWallet.rc PROPERTIES
        OBJECT_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/core/WBVersion.h"
    )
    add_executable(BTCWitWallet WIN32
        src/platform/win/main.cpp
        src/platform/win/WBHidWin.cpp
        src/platform/win/WBTorWin.cpp
        src/platform/win/res/BTCWitWallet.rc
        ${_BTCWIT_SHELL_SRCS}
        "${_BTCWIT_EMBED_CPP}"
    )
    target_include_directories(BTCWitWallet PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    target_link_libraries(BTCWitWallet PRIVATE
        BTCWit::core
        BTCWit::ui
    )
    btcwit_set_folder("App" BTCWitWallet)

    add_custom_command(TARGET BTCWitWallet POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E remove_directory "$<TARGET_FILE_DIR:BTCWitWallet>/web"
        COMMENT "BTCWitWallet: ensuring no loose web/ folder next to executable"
    )

elseif(APPLE AND NOT IOS)
    add_executable(BTCWitWallet MACOSX_BUNDLE
        src/platform/mac/main.mm
        src/platform/mac/WBHidMac.mm
        src/platform/mac/WBTorMac.mm
        ${_BTCWIT_SHELL_SRCS}
        "${_BTCWIT_EMBED_CPP}"
    )
    target_include_directories(BTCWitWallet PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    target_link_libraries(BTCWitWallet PRIVATE
        "-framework IOKit"
        BTCWit::core
        BTCWit::ui
    )
    set_target_properties(BTCWitWallet PROPERTIES OUTPUT_NAME "BTCWitWallet")
    btcwit_set_folder("App" BTCWitWallet)

    add_custom_command(TARGET BTCWitWallet POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E remove_directory "$<TARGET_BUNDLE_CONTENT_DIR:BTCWitWallet>/Resources/web"
        COMMENT "BTCWitWallet: ensuring no loose web/ folder inside .app bundle"
    )

    btcwit_mac_bundle(BTCWitWallet
        ID "com.btcwit.wallet"
        NAME "BTCWit Wallet"
        PLIST "${CMAKE_CURRENT_SOURCE_DIR}/src/platform/mac/Info.plist"
        ICON "${CMAKE_CURRENT_SOURCE_DIR}/src/platform/mac/BTCWitWallet.icns"
        LPROJ_DIR "${CMAKE_CURRENT_SOURCE_DIR}/src/platform/mac"
        SIGN_VAR BTCWIT_CODESIGN_ID
    )
elseif(BTCWIT_HAS_LINUX_GUI)
    add_executable(BTCWitWallet
        src/platform/linux/main.cpp
        src/platform/linux/WBHidLinux.cpp
        src/platform/linux/WBTorLinux.cpp
        ${_BTCWIT_SHELL_SRCS}
        "${_BTCWIT_EMBED_CPP}"
    )
    target_include_directories(BTCWitWallet PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    )
    target_link_libraries(BTCWitWallet PRIVATE
        BTCWit::core
        BTCWit::ui
    )
    set_target_properties(BTCWitWallet PROPERTIES OUTPUT_NAME "btcwit-wallet")
    btcwit_set_folder("App" BTCWitWallet)
    include(LinuxPackaging)
else()
    message(STATUS "BTCWitWallet desktop GUI skipped on Linux (install libgtk-3-dev and libwebkit2gtk-4.1-dev to enable)")
endif()

if(BTCWIT_BUILD_TESTS AND TARGET BTCWitWallet)
    add_test(NAME BTCWitWallet_selftest COMMAND BTCWitWallet --selftest)
    set_tests_properties(BTCWitWallet_selftest PROPERTIES TIMEOUT 30)
endif()

message(STATUS "")
message(STATUS "=== BTCWit Wallet Build Configuration ===")
message(STATUS "  Version   : ${PROJECT_VERSION}")
message(STATUS "  Platform  : ${BTCWIT_PLATFORM}")
message(STATUS "  Compiler  : ${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION}")
message(STATUS "  Tests     : ${BTCWIT_BUILD_TESTS}")
if(UNIX AND NOT APPLE)
    message(STATUS "  Linux GUI : ${BTCWIT_HAS_LINUX_GUI}")
endif()
if(WIN32 AND MSVC)
    message(STATUS "  No-CRT    : ON (freestanding /NODEFAULTLIB + /Brepro)")
endif()
message(STATUS "=========================================")
message(STATUS "")
