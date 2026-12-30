## Summary
Describe the changes and motivation concisely.

## Verification Checklist
- [ ] `python3 scripts/check_hygiene.py` passes with 0 violations
- [ ] `node tests/web_ui_test.mjs` passes all assertions
- [ ] `BTCWitWallet_core_test` passes 100% (including new regression tests for bug fixes)
- [ ] `BTCWitWallet --selftest` passes (Windows / macOS)
- [ ] Compiles cleanly with `/W4 /WX` (MSVC) and `-Wall -Werror` (GCC/Clang)
- [ ] All temporary secrets/keys/nonces are wiped with `DSecureZero`; zero telemetry or private URLs added
