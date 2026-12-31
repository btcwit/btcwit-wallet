# BTCWit Wallet

[![CI](https://github.com/btcwit/btcwit-wallet/actions/workflows/ci.yml/badge.svg)](https://github.com/btcwit/btcwit-wallet/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**BTCWit Wallet** is a fast, self-custodial, open-source native Bitcoin desktop wallet engineered in C++20 with zero third-party runtime dependencies (freestanding no-CRT build on Windows) and zero telemetry.

Built to pair Sparrow-class sovereign Bitcoin capabilities with native desktop speed, hardened air-gapped signing, full descriptor support, and post-quantum key-agility readiness.

---

## Core Capabilities

### Key Management & Wallet Architectures
- **All 4 Standard Single-Sig Script Types**:
  - Native SegWit (`bc1q...` / `tb1q...`, BIP-84)
  - Taproot (`bc1p...` / `tb1p...`, BIP-86)
  - Nested SegWit (`3...` / `2...`, BIP-49)
  - Legacy P2PKH (`1...` / `m,n...`, BIP-44)
- **P2WSH Multisig (`M-of-N`, up to 15-of-15)** with BIP-380 `wsh(sortedmulti(...))#checksum` output descriptors and cosigner import/export.
- **Miniscript & Tapscript Policy Vaults**: First-class P2WSH Miniscript (BIP-380 AST minimum-weight witness satisfier & BIP-143 spend) and multi-leaf BIP-341 Tapscript trees (`or`, `and`, `thresh`, `after`, `older`, `pk`, `sha256`, `hash256`).
- **Watch-Only Wallets**: Descriptor (`wpkh`, `tr`, `sh(wpkh)`, `pkh`, `wsh`) and SLIP-132 extended public key (`xpub`/`ypub`/`zpub`/`tpub`/`upub`/`vpub`) import with zero private keys on disk.
- **Native Hardware Wallet USB HID Support** (zero libusb/external driver dependencies — native Win32 HID / macOS IOKit / Linux `/dev/hidraw*`):
  - Coldcard, Trezor, Ledger (with Bitcoin App v2 policy registration & HMAC persistence), and BitBox02 (with 20-character OLED pairing verification).
- **Air-Gap Cold/Hot Pairing**: Hard OS network-interface probe + Air-Gap enforcement switch that blocks all outbound sockets at the native layer; animated **BBQr** & static QR PSBT exchange.
- **Backup & Recovery**: BIP-39 12/24-word mnemonics + BIP-39 passphrase, dice/extra entropy mixing, 3-word random backup verification quiz, offline paper-backup drill, Vault Health Check, and BIP-85 child entropy derivation.
- **Native Desktop UX & 20 Languages**: Instant live language switching across **20 major languages** (English, Simplified Chinese, Traditional Chinese, Japanese, Korean, Spanish, French, German, Brazilian Portuguese, Russian, Italian, Dutch, Polish, Turkish, Vietnamese, Thai, Indonesian, Ukrainian, Arabic with full RTL layout mirroring, and Hindi) plus automatic OS locale detection — all compiled offline directly into the binary.
- **Post-Quantum Agility**: Deterministic single-seed ML-DSA-65, SLH-DSA-128s, and X-Wing (X25519 + ML-KEM-768) key derivation alongside local Argon2id vault locking and encrypted `.btcwitvault` backups.

### Transaction Construction, Privacy & Verification
- **Full PSBT v0 (BIP-174) & PSBT v2 (BIP-370)** creation, inspection, partial signing, combining, finalization, extraction, and broadcast.
- **Full UTXO Coin Control**: Gap-limit HD scanning, coin freezing (protecting Ordinals inscriptions / Runes / dust), manual UTXO selection, multi-output batch payments, Send Max, RBF fee bumping & cancellation, CPFP child-pays-for-parent, and WIF private-key sweeping.
- **Pre-Broadcast & Post-Confirmation Transaction Inspector**: Full hex/PSBT decoding, input/output script anatomy, fee/vsize/feerate auditing, and **SPV Merkle Proof** verification against block headers.
- **Privacy Suite**:
  - **BIP-352 Silent Payments** (receive address derivation, scanning, and full spend signing).
  - **BIP-353 Human-Readable Addresses** (`user@domain.com` via DNS-over-HTTPS with mandatory DNSSEC `AD=true` enforcement).
  - **BIP-78 PayJoin** & **Stonewall** CoinJoin-like transaction construction.
  - **Taproot MuSig2 (BIP-327)** interactive multi-party Schnorr signing with native one-time nonce sessions (`DSecureZero` wiped after use).
  - **Managed Tor Daemon Controller**: Automatically attaches to system Tor (`9050`), Tor Browser (`9150`), or launches an isolated managed `tor` binary (`19050`) bound to an OS Job Object / process group so no orphan Tor process remains on exit.
- **Advanced Bitcoin Scripts & Protocols**: BIP-322 generic message signing/verification, BIP-329 wallet label import/export (JSONL), BIP-21 payment URIs, CLTV/CSV timelocks, HTLC atomic swaps, `OP_RETURN`, and Runes Runestone etching/transfer.

### Sovereign Network Backends (5 Networks)
- Supports **Mainnet**, **Testnet3**, **Testnet4**, **Signet**, and **Regtest**.
- Connect via:
  - **Esplora HTTP/HTTPS API** (custom self-hosted or public mempool/blockstream)
  - **Electrum TCP/SSL** (direct or over Tor `.onion`)
  - **Bitcoin Core JSON-RPC** (full-node sovereign mode with raw transaction history reconstruction)
  - **Neutrino BIP-157/158 P2P Compact Block Filters**: Direct P2P header sync, PoW & difficulty check, Golomb-coded filter matching, and `getdata` (`MSG_WITNESS_BLOCK`) block download with Merkle verification.
- Built-in **API & Network Call Log Drawer** showing method, endpoint, latency, and sanitized request/response payloads.

---

## Security Architecture

- **Strict Secret Isolation**: Wallet metadata (`wallets.json`) never contains mnemonics or private keys. All secrets are stored in OS-native encrypted keystores (Windows DPAPI, macOS Keychain, Linux Secret Service), optionally wrapped by a local Argon2id vault passphrase.
- **Memory & Crash Hardening**: Sensitive buffers are wiped via `DSecureZero`; OS core dumps and Windows minidumps are disabled (`SetMinidumpEnabled(false)`) so key material is never spilled to crash dumps.
- **Zero Telemetry & Zero External Web Assets**: All HTML/JS assets are compiled directly into the executable with strict CSP, zero inline event handlers, and a locked WebView navigation filter. BTCWit Wallet never phones home.
- **Fail-Closed Verification**: TLS certificate verification, DNSSEC `AD=true` checks for BIP-353, PSBT sighash/value audits, and SPV PoW/Merkle checks all fail closed.

See [SECURITY.md](SECURITY.md) and [THREAT_MODEL.md](THREAT_MODEL.md) for the complete security specification.

---

## Building from Source

### Prerequisites
- **CMake** >= 3.22 and **Ninja**
- **Windows**: Visual Studio 2022 or newer (MSVC x64 / ARM64 + MASM/ARMASM64), optional Inno Setup 6 for installer packaging
- **macOS**: Xcode Command Line Tools (macOS 12+ SDK)
- **Linux**: GCC 11+ or Clang 14+; install `libgtk-3-dev` and `libwebkit2gtk-4.1-dev` for the native desktop app (`btcwit-wallet`), plus `dpkg-deb` / `rpm` for `.deb` & `.rpm` packaging

### Windows (MSVC x64 & ARM64 + Ninja, Freestanding No-CRT)
Run from an **x64 Native Tools Command Prompt for VS** (or **x64_arm64 Cross Tools** for ARM64):
```bat
cmake -S . -B build\win-ninja-x64 -G "Ninja Multi-Config"
cmake --build build\win-ninja-x64 --config Release
ctest --test-dir build\win-ninja-x64 -C Release --output-on-failure
```
Cross-compile for **Windows ARM64**:
```bat
cmake -S . -B build\win-ninja-arm64 -G "Ninja Multi-Config" -DCMAKE_SYSTEM_NAME=Windows -DCMAKE_SYSTEM_PROCESSOR=ARM64
cmake --build build\win-ninja-arm64 --config Release
```
Build the Windows installer (requires Inno Setup 6):
```bat
installer\build_installer.bat x64
installer\build_installer.bat arm64
```

### macOS (Apple Silicon / Intel)
```bash
cmake -S . -B build/mac -G "Ninja Multi-Config"
cmake --build build/mac --config Release
ctest --test-dir build/mac -C Release --output-on-failure
```

### Linux (Native GTK3 + WebKit2GTK Desktop App, DEB & RPM)
```bash
cmake -S . -B build/linux -G Ninja -DCMAKE_BUILD_TYPE=Release -DBTCWIT_REQUIRE_LINUX_GUI=ON
cmake --build build/linux
ctest --test-dir build/linux --output-on-failure
(cd build/linux && cpack -G DEB && cpack -G RPM)
```
With AddressSanitizer + UndefinedBehaviorSanitizer (core + HID tests):
```bash
cmake -S . -B build/linux-asan -G Ninja -DCMAKE_BUILD_TYPE=Debug -DBTCWIT_SANITIZERS=ON -DBTCWIT_BUILD_LINUX_GUI=OFF
cmake --build build/linux-asan
ctest --test-dir build/linux-asan --output-on-failure
```

---

## Repository Structure

```text
├── src/
│   ├── runtime/       # Minimal zero-CRT C++20 runtime (crypto, BIP-32/39, lean HTTP/1.1 + TLS 1.2/1.3)
│   ├── btc/           # Native Bitcoin protocol, PSBT, Multisig, MuSig2, Miniscript, Privacy & PQC Vault
│   ├── core/          # Wallet persistence (wallets.json v3), key management & support utilities
│   ├── ui/            # Native desktop WebView host (Win32 WebView2 / macOS WKWebView / Linux GTK3+WebKit2GTK)
│   ├── shell/         # WebView JS<->C++ JSON-RPC bridge, embedded web assembler, HID & Tor interfaces
│   ├── platform/      # Platform entry points & native USB HID / Tor managers (win / mac / linux)
│   └── web/           # 100% English modular Web UI (compiled directly into the binary)
├── tests/             # C++ core/protocol regression suite & Node.js Web UI / QR decoder tests
├── installer/         # Inno Setup 6 Windows installer script & English User Agreement
├── cmake/             # Compiler flags, platform detection, reproducible build & asset embedding
└── scripts/           # Open-source hygiene, zero-CJK UI, and security verification gate
```

---

## Reproducible Builds & Verification

Release builds enable deterministic toolchain flags:
- **MSVC**: `/Brepro` and `/PDBALTPATH:%_PDB%` (`.pdb` symbols are excluded from end-user installers).
- **GCC/Clang**: `-ffile-prefix-map` stripping absolute workspace paths.

Each tagged release publishes `SHA256SUMS.txt` alongside artifacts on [GitHub Releases](https://github.com/btcwit/btcwit-wallet/releases).

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
