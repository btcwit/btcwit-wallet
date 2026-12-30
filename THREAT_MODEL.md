# BTCWit Wallet Threat Model

This document defines the assets, trust boundaries, adversary capabilities, and concrete mitigations implemented in **BTCWit Wallet**.

---

## 1. Protected Assets

1. **Private Key Material**: BIP-39 mnemonics, BIP-39 passphrases, extended private keys (`xprv`/`tprv`), WIF keys, Taproot tweaks, BIP-352 Silent Payment spend keys, and post-quantum secret keys (ML-DSA-65 / SLH-DSA-128s / X-Wing).
2. **Ephemeral Cryptographic State**: MuSig2 secret nonces (`secNonce`), local vault unlock keys, and in-progress mnemonic creation drafts.
3. **Transaction Integrity**: Recipient addresses, amounts, change outputs, fee rates, PSBT prevout amounts/scripts, and multisig/Miniscript policies.
4. **Network & Financial Privacy**: IP-to-address linkage, UTXO graph correlation, XPUB exposure, and DNS queries.

---

## 2. Deployment Modes & Trust Boundaries

| Mode | Private Keys on Machine? | Network Allowed? | Primary Trust Boundary |
| ---- | ------------------------ | ---------------- | ---------------------- |
| **Hot HD Wallet** | Yes (OS Keystore + optional Argon2id lock) | Yes | Local OS user account, memory, WebView IPC |
| **Watch-Only + Hardware Wallet (USB HID)** | No (kept on Coldcard/Trezor/Ledger/BitBox02) | Yes | Hardware device screen verification & USB HID framing |
| **Air-Gap Cold Signer + Hot Watch-Only** | Yes on offline machine only | Hard-blocked on cold machine | Physical QR / BBQr / SD PSBT air gap |
| **P2WSH Multisig (`M-of-N`)** | Distributed across `N` signers | Depends on role | Quorum threshold `M` & BIP-380 descriptor consistency |

---

## 3. Threat Scenarios & Mitigations

### T1. Malicious or Compromised Bitcoin Backend (Esplora / Electrum / Public Node)
- **Attack**: Lies about balance, feeds spoofed UTXO amounts to cause excessive miner fees, returns fake confirmations, or correlates user IP with addresses.
- **Mitigations**:
  - SegWit v0 (BIP-143) and Taproot (BIP-341) commit input values and scriptPubKeys into the sighash; hardware wallets and the local PSBT inspector verify prevout amounts before signing.
  - SPV Merkle Proof verification (`DBtcSpv`) and Neutrino BIP-157/158 P2P compact block filter sync (`DBtcP2p`) allow independent PoW and inclusion verification.
  - Users can point directly to their own Bitcoin Core RPC or Electrum server, and route all traffic over Tor (`socks5h://`, preventing DNS leaks).

### T2. DNS Spoofing / Hijacking on BIP-353 Human-Readable Addresses
- **Attack**: Attacker intercepts `user@domain.com` lookup and substitutes their own Bitcoin address.
- **Mitigations**:
  - `DBtcTools::ResolveBip353` queries TXT records over HTTPS (DoH) and **strictly enforces `AD=true` (DNSSEC Authenticated Data)**; unauthenticated responses are rejected fail-closed.

### T3. Hostile PSBT / Fee-Drain / Change-Substitution Attacks
- **Attack**: Malicious coordinator sends a PSBT omitting witness UTXOs, hiding exorbitant fees, or redirecting change to an attacker address.
- **Mitigations**:
  - Built-in PSBT v0/v2 & RawTx Inspector displays every input, output, script type, address, fee, fee rate (sat/vB), and sighash flag before signing.
  - Dust/fee sanity bounds and explicit UTXO freezing prevent accidental burning of Ordinals/Runes or overpaying fees.

### T4. Nonce Reuse in MuSig2 Schnorr Multi-Party Signing
- **Attack**: Replaying or reusing a MuSig2 `secNonce` leaks the signer's private key algebraically.
- **Mitigations**:
  - `WBStore::CreateMusig2NonceSession` keeps `secNonce` strictly inside native memory (never serialized to JS or disk), binds it to a single-use session ID, and immediately wipes and deletes the session via `DSecureZero` inside `PartialSignMusig2Session`.

### T5. Local Disk / Backup Exfiltration or Crash Dump Leakage
- **Attack**: Malware reads config files, crash dumps (`.dmp`), or browser cache to extract mnemonics or RPC credentials.
- **Mitigations**:
  - `wallets.json` stores zero secrets; secrets and custom RPC/proxy URLs are stored in OS-native encrypted keystores.
  - Local Argon2id Vault Lock encrypts sensitive operations behind a user passphrase.
  - WebView uses non-persistent storage (`nonPersistentWebData = true`) and disables DevTools in Release.
  - Core dumps and Windows minidumps are disabled at process init; crash logs scrub secret fields.

### T6. WebView XSS / Navigation Escape / IPC Abuse
- **Attack**: Untrusted blockchain metadata (e.g., OP_RETURN, labels, DNS strings) injects HTML/JS into the UI or tricks the bridge into reading local files.
- **Mitigations**:
  - Strict escaping (`esc()`) for all rendered strings, zero inline event handlers (`data-*` delegation), and locked `SetNavFn` blocking navigation away from the embedded origin.
  - Native IPC never accepts arbitrary file paths from JS; file open/save goes through native OS dialogs (`DUIDialog`), and HID/Tor paths are strictly validated against device prefixes (`\\?\hid#`, `/dev/hidraw<N>`, executable basename `tor` / `tor.exe`).

### T7. Accidental Network Leakage on Air-Gapped Cold Machines
- **Attack**: User intends to keep a machine offline, but Wi-Fi/Ethernet is active or an accidental click triggers a network query.
- **Mitigations**:
  - Air-Gap Mode persists a hard gate inside native network paths blocking all outbound RPC/HTTP/P2P calls, accompanied by real-time OS non-loopback network adapter detection in the UI.

---

## 4. Out of Scope

- A fully compromised operating system kernel, rootkit, or hardware keylogger on a hot signing machine (use Hardware Wallets or Air-Gap Cold Signer mode to mitigate host compromise).
- Social engineering or physical coercion of the wallet holder.
