# Security Policy

## Reporting a Vulnerability

We take the security of **BTCWit Wallet** seriously. Because this software handles Bitcoin private keys and transaction signing, **please do not report security vulnerabilities through public GitHub issues**.

Instead, please report vulnerabilities privately via:
- **GitHub Security Advisories**: https://github.com/btcwit/btcwit-wallet/security/advisories/new

Please include:
1. Affected version, platform, and build configuration.
2. Clear reproduction steps or a minimal proof-of-concept (never include real mainnet private keys or funds).
3. Impact assessment and any suggested mitigation.

We aim to acknowledge reports within 48 hours and provide a remediation timeline after triage.

---

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `1.0.x` | Yes       |

---

## Security Engineering Guarantees

BTCWit Wallet is built with strict defense-in-depth invariants enforced in CI:

1. **Zero Plaintext Key Storage**:
   - Wallet metadata (`wallets.json`) stores only public keys, descriptors, addresses, and preferences.
   - Mnemonics, private keys, and RPC/proxy credentials are stored exclusively via OS-native encrypted vaults (Windows DPAPI, macOS Keychain, Linux Secret Service) and may be additionally wrapped with an Argon2id local vault passphrase.
2. **Memory Scrubbing & Crash Hardening**:
   - All private keys, seeds, nonces, and passphrases are wiped using `DSecureZero`.
   - OS core dumps are disabled at startup (`DBaseAPI::DisableCoreDumps()`), Windows minidump generation is disabled (`LPCrash::SetMinidumpEnabled(false)`), and crash breadcrumbs automatically redact secret fields.
   - MuSig2 secret nonces never leave native memory and are single-use (`DSecureZero` wiped immediately upon partial signing).
3. **Fail-Closed Cryptography & Networking**:
   - RFC 6979 deterministic ECDSA signing and BIP-340 Schnorr signing with auxiliary randomness.
   - TLS certificate validation fails closed; sensitive HTTP calls disable automatic redirects (`SetMaxRedirects(0)`).
   - BIP-353 DNS-over-HTTPS resolution requires `AD=true` (DNSSEC authenticated data) and rejects unauthenticated responses.
   - Neutrino P2P sync validates header PoW and Merkle proofs before accepting block matches.
4. **Hardened WebView Sandbox**:
   - All HTML/JS UI assets are compiled directly into the executable (no external `web/` files read from disk in Release).
   - Strict CSP, zero inline HTML event handlers, non-persistent WebView storage, DevTools disabled in Release, screen-capture protection enabled, and an origin/navigation allowlist (`SetNavFn`) blocking external navigations and drag-drop navigation.
5. **Windows DLL & Platform Hardening**:
   - System DLLs (such as `hid.dll` and `setupapi.dll`) are loaded exclusively with `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_SYSTEM32)`.
   - Windows managed Tor processes are executed directly via `CreateProcessW` (no shell command interpolation) and bound to a `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job Object.
   - Linux USB HID strictly opens only validated `/dev/hidraw<N>` character devices with `O_NOFOLLOW | O_CLOEXEC`.
6. **Zero Telemetry**:
   - BTCWit Wallet makes zero background telemetry, analytics, or automatic update-check requests. Outbound connections occur solely when the user explicitly interacts with their configured Bitcoin backend, Tor, or BIP-353 resolver (and all outbound sockets are hard-blocked when Air-Gap mode is enabled).
