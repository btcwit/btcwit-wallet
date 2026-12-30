# BTCWit::core — Wallet store, key management, protocol orchestration & support utilities

add_library(btcwit_core STATIC
    ${CMAKE_CURRENT_SOURCE_DIR}/WBCore.h
    ${CMAKE_CURRENT_SOURCE_DIR}/WBStrings.h
    ${CMAKE_CURRENT_SOURCE_DIR}/WBVersion.h
    ${CMAKE_CURRENT_SOURCE_DIR}/WBStoreInternal.h
    ${CMAKE_CURRENT_SOURCE_DIR}/WBStorePersistence.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/WBStoreKeys.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/WBStoreProtocols.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/support/HAJson.h
    ${CMAKE_CURRENT_SOURCE_DIR}/support/HAJson.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/support/LPCrash.h
    ${CMAKE_CURRENT_SOURCE_DIR}/support/LPCrash.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/support/LPStore.h
    ${CMAKE_CURRENT_SOURCE_DIR}/support/LPStore.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/support/LPSelfTest.h
    ${CMAKE_CURRENT_SOURCE_DIR}/support/LPSelfTest.cpp
)
add_library(BTCWit::core ALIAS btcwit_core)

target_include_directories(btcwit_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/..
)
target_link_libraries(btcwit_core PUBLIC
    BTCWit::btc
    BTCWit::runtime
)

if(MSVC)
    target_compile_options(btcwit_core PRIVATE $<$<CONFIG:Release>:/Gy /GF>)
endif()

set_target_properties(btcwit_core PROPERTIES
    OUTPUT_NAME btcwit_core
    DEBUG_POSTFIX d
    FOLDER "Engine"
)
