# BTCWit Wallet — Cross-platform target detection & baseline compile definitions

if(WIN32)
    set(BTCWIT_PLATFORM "windows")
    add_compile_definitions(
        BUILD_FOR_WINDOWS=1
        _CRT_SECURE_NO_WARNINGS
        NOMINMAX
        WIN32_LEAN_AND_MEAN
        FD_SETSIZE=1024
    )
elseif(IOS OR CMAKE_SYSTEM_NAME STREQUAL "iOS")
    set(BTCWIT_PLATFORM "ios")
    add_compile_definitions(BUILD_FOR_IOS=1)
elseif(APPLE)
    set(BTCWIT_PLATFORM "mac")
    add_compile_definitions(BUILD_FOR_MAC=1)
elseif(ANDROID OR CMAKE_SYSTEM_NAME STREQUAL "Android")
    set(BTCWIT_PLATFORM "android")
    add_compile_definitions(BUILD_FOR_ANDROID=1)
else()
    set(BTCWIT_PLATFORM "linux")
    add_compile_definitions(BUILD_FOR_LINUX=1)
endif()

if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    add_compile_definitions(TARGET_64BIT=1)
endif()
