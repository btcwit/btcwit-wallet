# Contributing to BTCWit Wallet

Thank you for your interest in contributing to **BTCWit Wallet**!

## Development Standards

BTCWit Wallet maintains strict systems-engineering and security invariants:

1. **Zero Warnings**: All code must compile cleanly with `/W4 /WX` (MSVC) and `-Wall -Werror` (GCC/Clang).
2. **Freestanding / No-CRT Compatibility (Windows)**:
   - Avoid C++ exceptions, RTTI, and raw `new`/`new[]`. Use `::new (DNewNothrow)` (or `new (DNewNothrow)` for `DData`/`DArray`) and check allocation failures.
   - Check `DBuffer(n)` allocations via `buf.GetSize() != n`.
3. **Cryptographic & Memory Safety**:
   - Wipe all temporary key material, seeds, passphrases, and nonces using `DSecureZero`.
   - Never log mnemonics, WIF keys, `xprv`, or unredacted RPC/proxy credentials.
   - Enforce fail-closed behavior for TLS, DNSSEC, PSBT verification, and SPV checks.
4. **Web UI Security**:
   - Keep `src/web/index.html` 100% English.
   - Escape all dynamic values with `esc()` before inserting into HTML.
   - Never use inline event handlers (`onclick=`, `onchange=`, etc.); use `data-*` attributes and delegated event listeners.
5. **Formatting & Encoding**:
   - All source files must be UTF-8 **without BOM**.
   - Format C++ code with `.clang-format`.

## Running Local Checks

```bash
# Run hygiene and security gate
python3 scripts/check_hygiene.py

# Build & run unit tests (Linux/macOS example)
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

On Windows, also verify the GUI selftest:
```bat
build\win-ninja-x64\Release\BTCWitWallet.exe --selftest
```

## Pull Request Checklist

- [ ] `python3 scripts/check_hygiene.py` passes with zero issues
- [ ] `BTCWitWallet_core_test` passes 100% of assertions
- [ ] `BTCWitWallet --selftest` passes (on Windows/macOS)
- [ ] New protocol or wallet logic includes unit tests in `tests/WBStoreTest.cpp`
- [ ] No private URLs, local developer paths, or `.pdb`/secret files included
