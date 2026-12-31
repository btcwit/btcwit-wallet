# Changelog

All notable changes to **BTCWit Wallet** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.2] - 2026-12-31

### Fixed
- **Send Amount Input Layout**: Converted `.amount-box` into a unified flex input group so the `BTC` unit label never overlaps the `Max` button across all 20 languages (including CJK and RTL layouts).

## [1.1.1] - 2026-12-31

### Added
- **Windows Installer Simplified & Traditional Chinese Support**:
  - Bundled complete UTF-8 Inno Setup 6.5+ localization packs for Simplified Chinese (`installer/Languages/ChineseSimplified.isl`) and Traditional Chinese (`installer/Languages/ChineseTraditional.isl`).
  - Enabled the Inno Setup language selection dialog (`ShowLanguageDialog=yes`) with automatic OS language pre-selection across 29 installer languages, including Simplified Chinese and Traditional Chinese.

## [1.1.0] - 2026-12-31

### Added
- **Full Multi-Language Switching (20 Languages + Auto OS Detection)**:
  - Live instant language switcher in the titlebar supporting **20 major languages** plus automatic OS locale detection (`Auto (System)`): English, Simplified Chinese (`zh-CN`), Traditional Chinese (`zh-TW`), Japanese (`ja`), Korean (`ko`), Spanish (`es`), French (`fr`), German (`de`), Brazilian Portuguese (`pt-BR`), Russian (`ru`), Italian (`it`), Dutch (`nl`), Polish (`pl`), Turkish (`tr`), Vietnamese (`vi`), Thai (`th`), Indonesian (`id`), Ukrainian (`uk`), Arabic (`ar`), and Hindi (`hi`).
  - Full Right-to-Left (RTL) layout mirroring for Arabic (`dir="rtl"`) while keeping Bitcoin addresses, transaction hex, PSBT payloads, amounts, and mnemonics strictly Left-to-Right (`unicode-bidi: isolate`).
  - Native C++ persistence across restarts via `app.getLang` / `app.setLang` stored in `wallets.json` and OS locale detection via `DBaseAPI::GetUILanguage` (Windows, macOS, and Linux).
  - Zero external CDN requests: all 20 language packs are compiled directly into the standalone desktop binary.
  - Multi-language Inno Setup 6 Windows installer wizard (`ShowLanguageDialog=auto`) across 25+ built-in installer languages.

## [1.0.0] - 2026-12-30

### Added
- **Self-Custodial Native Bitcoin Engine (`src/btc`, `src/core`)**:
  - BIP-39 mnemonics (12/15/18/21/24 words, NFKD normalization, BIP-39 passphrase), BIP-32/44/49/84/86/48 HD derivation, and uncompressed/compressed WIF import & signing.
  - Native SegWit (`bc1q`/`tb1q`), Taproot (`bc1p`/`tb1p`), P2SH-P2WPKH, Legacy P2PKH, P2WSH Multisig (BIP-380 descriptors), MuSig2 (BIP-327) Taproot multisig, and Miniscript/Tapscript policy vaults.
  - Full PSBT (BIP-174) & BBQr / SeedQR / Compact SeedQR air-gapped workflows with built-in zero-dependency JS QR decoder (`src/web/shared/qr-decoder.js`).
  - Privacy & standard tools: BIP-352 Silent Payments, Stonewall solo CoinJoin, BIP-78 PayJoin v1 & BIP-77 PayJoin v2 (OHTTP), BIP-353 DNSSEC-verified human-readable addresses, BIP-137/BIP-322 message signing, BIP-85 child mnemonics, BIP-329 labels, and CPFP/RBF fee bumping.
  - Post-quantum encrypted backups (`.btcwitvault`) powered by Argon2id + AES-256-GCM-SIV + ML-KEM-768/X-Wing + ML-DSA-65 / SLH-DSA-128s (`BTCWit-PQC-Vault`).
  - Backends: Esplora/Mempool REST, Electrum (SSL/TCP), Bitcoin Core JSON-RPC, Neutrino BIP-157/158 P2P SPV, plus managed Tor SOCKS5 and strict Air-Gap mode.
  - Zero-dependency native USB HID hardware wallet transport (Windows `hid.dll`, macOS `IOKit`, Linux `/dev/hidraw*`).
- **Hardened Desktop Shell & Embedded English Web UI (`src/ui`, `src/shell`, `src/web`)**:
  - Freestanding no-CRT Windows x64 & ARM64 (`/GS`, `/Brepro`) WebView2 executables, macOS arm64 WKWebView `.app` bundle, and Linux x64 & ARM64 native GTK3 + WebKit2GTK desktop app (`btcwit-wallet`), with all HTML/CSS/JS compiled directly into the binary (zero loose `web/` files on disk).
  - OS-native encrypted credential storage (Windows DPAPI, macOS Keychain, Linux Secret Service) with optional Argon2id local vault lock.
  - Modularized `wallets.json` v3 object-array persistence, zero telemetry, and strict SSRF/CSP/navigation guards.
- **Cross-Platform CI, Tests & Packaging**:
  - 1,430+ C++ unit & protocol assertions (`BTCWitWallet_core_test`), desktop `--selftest` smoke check, 50/50 Web UI & QR round-trip test suite (`tests/web_ui_test.mjs`), and open-source hygiene gate (`scripts/check_hygiene.py`).
  - Full cross-platform release matrix with `SHA256SUMS.txt`:
    - Windows x64 & ARM64: Inno Setup 6 installers (`.exe`) and portable `.zip` archives.
    - macOS arm64: drag-to-Applications `.dmg` and portable `.zip`.
    - Linux x64 & ARM64: native Debian/Ubuntu `.deb`, Fedora/RHEL/openSUSE `.rpm`, and portable `.tar.gz` desktop bundles.
