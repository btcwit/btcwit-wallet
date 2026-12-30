# BTCWit Wallet — Linux install layout and DEB / RPM packaging via CPack

include(GNUInstallDirs)

if(TARGET BTCWitWallet)
    install(TARGETS BTCWitWallet
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    )
    install(FILES "${CMAKE_SOURCE_DIR}/src/platform/linux/btcwit-wallet.desktop"
        DESTINATION "${CMAKE_INSTALL_DATADIR}/applications"
    )
    foreach(_sz 128x128 256x256 512x512)
        install(FILES "${CMAKE_SOURCE_DIR}/src/platform/linux/icons/${_sz}/btcwit-wallet.png"
            DESTINATION "${CMAKE_INSTALL_DATADIR}/icons/hicolor/${_sz}/apps"
        )
    endforeach()
endif()

install(FILES
    "${CMAKE_SOURCE_DIR}/LICENSE"
    "${CMAKE_SOURCE_DIR}/NOTICE"
    "${CMAKE_SOURCE_DIR}/installer/USER_AGREEMENT.txt"
    "${CMAKE_SOURCE_DIR}/README.md"
    DESTINATION "${CMAKE_INSTALL_DATADIR}/doc/btcwit-wallet"
)

set(CPACK_PACKAGE_NAME "btcwit-wallet")
set(CPACK_PACKAGE_VENDOR "BTCWit Contributors")
set(CPACK_PACKAGE_CONTACT "BTCWit Contributors <dev@btcwit.org>")
set(CPACK_PACKAGE_HOMEPAGE_URL "https://github.com/btcwit/btcwit-wallet")
set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
set(CPACK_PACKAGE_VERSION_MAJOR "${PROJECT_VERSION_MAJOR}")
set(CPACK_PACKAGE_VERSION_MINOR "${PROJECT_VERSION_MINOR}")
set(CPACK_PACKAGE_VERSION_PATCH "${PROJECT_VERSION_PATCH}")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Self-custodial open-source native Bitcoin desktop wallet")
set(CPACK_PACKAGE_DESCRIPTION
    "BTCWit Wallet is a self-custodial, open-source native Bitcoin desktop wallet supporting SegWit (BIP-84), Taproot (BIP-86), Multisig, PSBT v0/v2, BBQr air-gapped signing, Miniscript/Tapscript vaults, MuSig2, PayJoin, Silent Payments (BIP-352), Neutrino SPV, USB hardware wallets, and managed Tor routing.")
set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_SOURCE_DIR}/LICENSE")
set(CPACK_STRIP_FILES ON)

# Debian / Ubuntu (.deb)
set(CPACK_DEBIAN_PACKAGE_NAME "btcwit-wallet")
set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
set(CPACK_DEBIAN_PACKAGE_MAINTAINER "BTCWit Contributors <dev@btcwit.org>")
set(CPACK_DEBIAN_PACKAGE_HOMEPAGE "https://github.com/btcwit/btcwit-wallet")
set(CPACK_DEBIAN_PACKAGE_SECTION "utils")
set(CPACK_DEBIAN_PACKAGE_PRIORITY "optional")
set(CPACK_DEBIAN_PACKAGE_DEPENDS "libgtk-3-0t64 | libgtk-3-0, libwebkit2gtk-4.1-0, libc6 (>= 2.35), libstdc++6")
set(CPACK_DEBIAN_PACKAGE_RECOMMENDS "xdg-utils, tor")

# Fedora / RHEL / Rocky / openSUSE (.rpm)
set(CPACK_RPM_PACKAGE_NAME "btcwit-wallet")
set(CPACK_RPM_PACKAGE_RELEASE "1")
set(CPACK_RPM_FILE_NAME RPM-DEFAULT)
set(CPACK_RPM_PACKAGE_LICENSE "Apache-2.0")
set(CPACK_RPM_PACKAGE_GROUP "Applications/Internet")
set(CPACK_RPM_PACKAGE_URL "https://github.com/btcwit/btcwit-wallet")
set(CPACK_RPM_PACKAGE_DESCRIPTION "${CPACK_PACKAGE_DESCRIPTION}")
set(CPACK_RPM_SPEC_MORE_DEFINE "%define _build_id_links none")
set(CPACK_RPM_PACKAGE_AUTOREQ "NO")
set(CPACK_RPM_PACKAGE_REQUIRES "libgtk-3.so.0()(64bit), libwebkit2gtk-4.1.so.0()(64bit)")
set(CPACK_RPM_EXCLUDE_FROM_AUTO_FILELIST_ADDITION
    /usr
    /usr/bin
    /usr/share
    /usr/share/applications
    /usr/share/doc
    /usr/share/icons
    /usr/share/icons/hicolor
    /usr/share/icons/hicolor/128x128
    /usr/share/icons/hicolor/128x128/apps
    /usr/share/icons/hicolor/256x256
    /usr/share/icons/hicolor/256x256/apps
    /usr/share/icons/hicolor/512x512
    /usr/share/icons/hicolor/512x512/apps
)

include(CPack)
