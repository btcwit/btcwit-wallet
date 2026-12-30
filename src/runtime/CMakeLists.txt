# Pruned Dream Core Runtime (minimal subset for BTCWit Wallet)

set(_DREAM_CORE_REL
    Async/DAsyncFile.cpp
    Async/DAsyncResolver.cpp
    Async/DAsyncTcp.cpp
    Async/DCoroutine.cpp
    Async/DEventLoop.cpp
    Async/DScheduler.cpp
    Async/DThreadPool.cpp
    Base/Allocator/DCRTStubs.cpp
    Base/Allocator/DDefAllocator.cpp
    Base/Allocator/DDLPoolAllocator.cpp
    Base/Allocator/DPoolAllocator.cpp
    Base/DAllocator.cpp
    Base/DAPI.cpp
    Base/DAPI_Co.cpp
    Base/DAPI_Fs.cpp
    Base/DAPI_IO.cpp
    Base/DAPI_IOCP.cpp
    Base/DAPI_Net.cpp
    Base/DAPI_SysInfo.cpp
    Base/DAPI_Unix.cpp
    Base/DAPI_Win.cpp
    Base/DAtomic.cpp
    Base/DBigNumDC.cpp
    Base/DBitStream.cpp
    Base/DBuffer.cpp
    Base/DChecksum.cpp
    Base/DError.cpp
    Base/DFile.cpp
    Base/DFloatKit.cpp
    Base/DIOErr.cpp
    Base/DList.cpp
    Base/DLog.cpp
    Base/DMath.cpp
    Base/DMemAlloc.cpp
    Base/DMisc.cpp
    Base/DNumConv.cpp
    Base/DNumConv_bignum.cpp
    Base/DNumConv_fast.cpp
    Base/DNumConv_fixed.cpp
    Base/DPath.cpp
    Base/DProcess.cpp
    Base/DStdLib.cpp
    Base/DStrFmt.cpp
    Base/DString.cpp
    Base/DTest.cpp
    Base/DThread.cpp
    Base/DTime.cpp
    Base/DTimer.cpp
    Base/DUnicodeNorm.cpp
    Base/DUTF16.cpp
    Base/DUTF8.cpp
    Base/DVector.cpp
    BitCoin/DBase58.cpp
    BitCoin/DBIP32.cpp
    BitCoin/DBIP39.cpp
    Client/DAsyncSSL.cpp
    Client/DHttpClient.cpp
    Client/DUrlUtil.cpp
    Codec/Compress/DDeflate.cpp
    Codec/Serialize/DPEM.cpp
    Component/DDirScan.cpp
    Component/DFileMgr.cpp
    Component/DI18N.cpp
    Component/DSecretStore.cpp
    Component/Error/DCrashHandler.cpp
    Crypt/Cipher/Asym/DASymCrypt.cpp
    Crypt/Cipher/Asym/DHybridKEM.cpp
    Crypt/Cipher/Asym/DRSAPKCS1.cpp
    Crypt/Cipher/Asym/DRSAPSS.cpp
    Crypt/Cipher/Sym/DAESARM.cpp
    Crypt/Cipher/Sym/DAESGCM.cpp
    Crypt/Cipher/Sym/DAESGCMSIV.cpp
    Crypt/Cipher/Sym/DAESModes.cpp
    Crypt/Cipher/Sym/DAESNI.cpp
    Crypt/Cipher/Sym/DChaCha20.cpp
    Crypt/Cipher/Sym/DChaChaAVX2.cpp
    Crypt/Cipher/Sym/DChaChaNEON.cpp
    Crypt/Cipher/Sym/DChaChaNI.cpp
    Crypt/Cipher/Sym/DChaChaPoly.cpp
    Crypt/Cipher/Sym/DSymCrypt.cpp
    Crypt/DRBG/DCSPRNG.cpp
    Crypt/DRBG/DHMACDRBG.cpp
    Crypt/DRBG/DPrimeGen.cpp
    Crypt/ECC/DCurve25519.cpp
    Crypt/ECC/DECCConstTime.cpp
    Crypt/ECC/DECDSADER.cpp
    Crypt/ECC/DECP256.cpp
    Crypt/ECC/DECP256K1.cpp
    Crypt/ECC/DECP384.cpp
    Crypt/ECC/DECP521.cpp
    Crypt/ECC/DEd25519.cpp
    Crypt/Hash/DBlake2b.cpp
    Crypt/Hash/DBlake2bAVX2.cpp
    Crypt/Hash/DDigest.cpp
    Crypt/Hash/DFNV.cpp
    Crypt/Hash/DRIPEMD160.cpp
    Crypt/Hash/DSHA3.cpp
    Crypt/Hash/DSHAARM.cpp
    Crypt/Hash/DSHANI.cpp
    Crypt/Hash/DSipHash.cpp
    Crypt/KDF/DArgon2.cpp
    Crypt/KDF/DHKDF.cpp
    Crypt/KDF/DPBKDF2.cpp
    Crypt/KDF/DScrypt.cpp
    Crypt/KEM/DMLKEM768.cpp
    Crypt/MAC/DHMAC.cpp
    Crypt/MAC/DPoly1305.cpp
    Crypt/MAC/DPoly1305AVX2.cpp
    Crypt/Misc/DBech32.cpp
    Crypt/Misc/DCPUFeature.cpp
    Crypt/Misc/DGHASHARM.cpp
    Crypt/Misc/DGHASHNI.cpp
    Crypt/Misc/DSecretServiceDH.cpp
    Crypt/Misc/DSecureCompare.cpp
    Crypt/Signature/DMLDSA65.cpp
    Crypt/Signature/DRFC6979.cpp
    Crypt/Signature/DSLHDSA128s.cpp
    Crypt/X509/DASN1.cpp
    Crypt/X509/DOID.cpp
    Data/Array/DArray.cpp
    Data/Map/DMap.cpp
    Data/Serialize/DData.cpp
    Data/Serialize/DJson.cpp
    Dream.cpp
    File/DFileFormat.cpp
    Math/BigNum/DBigNumHD.cpp
    Net/Base/DIP.cpp
    Net/Base/DIPv6.cpp
    Net/Base/DNet.cpp
    Net/Http/DIDN.cpp
    Net/Http/DURL.cpp
    Net/Protocol/DDNS.cpp
    Net/Socket/DTCP.cpp
    Net/TLS/DTLS12.cpp
    Net/TLS/DTLS13CertVerify.cpp
    Net/TLS/DTLS13Client.cpp
    Net/TLS/DTLS13ClientAuth.cpp
    Net/TLS/DTLS13Fingerprint.cpp
    Net/TLS/DTLS13Finished.cpp
    Net/TLS/DTLS13Hybrid.cpp
    Net/TLS/DTLS13KS.cpp
    Net/TLS/DTLS13PrivKey.cpp
    Net/TLS/DTLS13PSK.cpp
    Net/TLS/DTLS13Rec.cpp
    Net/TLS/DTLS13SessionCache.cpp
    Net/TLS/DTLS13TrustStore.cpp
    Net/TLS/DTLS13Wire.cpp
    Net/TLS/DTLS13X509.cpp
    Net/TLS/DTLSSyncClient.cpp
)
list(TRANSFORM _DREAM_CORE_REL PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/")
set(DREAM_CORE_SOURCES ${_DREAM_CORE_REL})

if(WIN32)
    list(APPEND DREAM_CORE_SOURCES
        ${CMAKE_CURRENT_SOURCE_DIR}/Base/Allocator/DWinLowFragHeapAllocator.cpp
        ${CMAKE_CURRENT_SOURCE_DIR}/Base/Allocator/DWinOwnerHeapAllocator.cpp
        ${CMAKE_CURRENT_SOURCE_DIR}/Base/Allocator/DWinPageAllocator.cpp
        ${CMAKE_CURRENT_SOURCE_DIR}/WinExtra/COM/DWinWebView2.cpp
        ${CMAKE_CURRENT_SOURCE_DIR}/WinExtra/DWinSecret.cpp
    )
elseif(APPLE)
    list(APPEND DREAM_CORE_SOURCES
        ${CMAKE_CURRENT_SOURCE_DIR}/OCBridge/DMacWebView.mm
    )
else()
    list(APPEND DREAM_CORE_SOURCES
        ${CMAKE_CURRENT_SOURCE_DIR}/Component/DSecretStoreLinux.cpp
        ${CMAKE_CURRENT_SOURCE_DIR}/Net/Protocol/DDBus.cpp
    )
endif()

add_library(btcwit_runtime STATIC ${DREAM_CORE_SOURCES})
add_library(BTCWit::runtime ALIAS btcwit_runtime)
set_target_properties(btcwit_runtime PROPERTIES
    OUTPUT_NAME btcwit_runtime
    DEBUG_POSTFIX d
    FOLDER "Engine"
)
target_compile_definitions(btcwit_runtime PUBLIC D_SOURCE_MODE)

target_include_directories(btcwit_runtime PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/Base
    ${CMAKE_CURRENT_SOURCE_DIR}/Data
    ${CMAKE_CURRENT_SOURCE_DIR}/Component
    ${CMAKE_CURRENT_SOURCE_DIR}/Math
    ${CMAKE_CURRENT_SOURCE_DIR}/Async
    ${CMAKE_CURRENT_SOURCE_DIR}/Client
)
foreach(_top Crypt Codec Data)
    file(GLOB _subs LIST_DIRECTORIES true CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/${_top}/*")
    foreach(_d ${_subs})
        if(IS_DIRECTORY "${_d}")
            target_include_directories(btcwit_runtime PUBLIC "${_d}")
            file(GLOB _subs2 LIST_DIRECTORIES true CONFIGURE_DEPENDS "${_d}/*")
            foreach(_d2 ${_subs2})
                if(IS_DIRECTORY "${_d2}")
                    target_include_directories(btcwit_runtime PUBLIC "${_d2}")
                endif()
            endforeach()
        endif()
    endforeach()
endforeach()

if(WIN32)
    target_link_libraries(btcwit_runtime PUBLIC
        ws2_32 winmm ole32 oleaut32 user32 gdi32 advapi32 shell32 iphlpapi psapi
    )
elseif(APPLE)
    target_link_libraries(btcwit_runtime PUBLIC
        "-framework Foundation"
        "-framework Cocoa"
        "-framework AppKit"
        "-framework QuartzCore"
        "-framework WebKit"
        "-framework IOKit"
        "-framework Security"
        "-framework UniformTypeIdentifiers"
        resolv pthread
    )
else()
    target_link_libraries(btcwit_runtime PUBLIC pthread dl)
    target_compile_definitions(btcwit_runtime PUBLIC UICORE_HEADLESS=1)
endif()

if(WIN32 AND MSVC)
    set(_BTCWIT_WIN_ARM64 FALSE)
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(ARM64|arm64|aarch64|ARM64EC)$"
       OR CMAKE_CXX_COMPILER_ARCHITECTURE_ID MATCHES "^(ARM64|ARM64EC)$"
       OR CMAKE_C_COMPILER_ARCHITECTURE_ID MATCHES "^(ARM64|ARM64EC)$")
        set(_BTCWIT_WIN_ARM64 TRUE)
    endif()

    target_compile_definitions(btcwit_runtime PUBLIC DREAM_NO_CRT)
    target_compile_options(btcwit_runtime PUBLIC
        "$<$<COMPILE_LANGUAGE:C,CXX>:/GS>"
        "$<$<COMPILE_LANGUAGE:C,CXX>:/EHs-c->"
        "$<$<COMPILE_LANGUAGE:C,CXX>:/GR->"
        "$<$<COMPILE_LANGUAGE:CXX>:/Zc:threadSafeInit->"
    )
    if(_BTCWIT_WIN_ARM64)
        enable_language(ASM_MARMASM)
        target_sources(btcwit_runtime PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/Base/Allocator/DChkStk_arm64.asm)
    elseif(CMAKE_SIZEOF_VOID_P EQUAL 8)
        enable_language(ASM_MASM)
        target_sources(btcwit_runtime PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/Base/Allocator/DChkStk_x64.asm)
    else()
        enable_language(ASM_MASM)
        target_sources(btcwit_runtime PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/Base/Allocator/DCRTHelpers_x86.asm)
    endif()
    target_sources(btcwit_runtime PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/Base/Allocator/DCRTExeEntry.cpp
        ${CMAKE_CURRENT_SOURCE_DIR}/Base/Allocator/DCRTWinMainBridge.cpp
    )
    target_link_options(btcwit_runtime PUBLIC
        /NODEFAULTLIB:libcmt.lib /NODEFAULTLIB:libcmtd.lib
        /NODEFAULTLIB:msvcrt.lib /NODEFAULTLIB:msvcrtd.lib
        /NODEFAULTLIB:libucrt.lib /NODEFAULTLIB:libucrtd.lib
        /NODEFAULTLIB:libvcruntime.lib /NODEFAULTLIB:libvcruntimed.lib
        /NODEFAULTLIB:msvcprt.lib /NODEFAULTLIB:msvcprtd.lib
        /NODEFAULTLIB:libcpmt.lib /NODEFAULTLIB:libcpmtd.lib
        /NODEFAULTLIB:oldnames.lib
        "$<IF:$<STREQUAL:$<TARGET_PROPERTY:TYPE>,SHARED_LIBRARY>,/ENTRY:Dream_DllEntryPoint,/ENTRY:Dream_EntryPoint>"
    )
    target_link_libraries(btcwit_runtime PUBLIC kernel32 user32 advapi32 ws2_32)
endif()
