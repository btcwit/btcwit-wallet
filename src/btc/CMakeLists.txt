# BTCWit::btc — Native Bitcoin protocol, PSBT, Multisig, MuSig2, Miniscript, Privacy & Post-Quantum Vault engine

set(BTCWIT_BTC_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/DBtcAddress.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/DBtcAssets.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/DBtcBackend.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/DBtcDescriptor.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/DBtcHwi.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/DBtcInspector.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/DBtcMiniscript.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/DBtcMultisig.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/DBtcMusig2.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/DBtcNode.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/DBtcP2p.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/DBtcPrivacy.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/DBtcPsbt.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/DBtcScripts.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/DBtcSpv.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/DBtcTools.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/DBtcTx.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/DWeb3Engine.cpp
    ${CMAKE_CURRENT_SOURCE_DIR}/DWeb3Pqc.cpp
)

add_library(btcwit_btc STATIC ${BTCWIT_BTC_SOURCES})
add_library(BTCWit::btc ALIAS btcwit_btc)

target_include_directories(btcwit_btc PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/..
)
target_link_libraries(btcwit_btc PUBLIC BTCWit::runtime)

set_target_properties(btcwit_btc PROPERTIES
    OUTPUT_NAME btcwit_btc
    DEBUG_POSTFIX d
    FOLDER "Engine"
)
