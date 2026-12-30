//
//  DCSPRNG.h
//
//  Cryptographically Secure Pseudo-Random Number Generator — public Crypt
//  OS-backed CSPRNG facade.
//
//  Fail-closed contract:
//    - Never falls back to DStdLib::rand() or any non-cryptographic PRNG.
//    - TryGetUInt32 / TryGetUInt64 / TryGetUniform / TryGetUniform64 propagate
//      platform RNG failures explicitly via DBool return values.
//    - FillNonZeroBytes / GetNonZeroByte use stack-local batching with
//      immediate DSecureZero cleanup (zero global state, 100% fork-safe).
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"

class DAPI DCSPRNG
{
public:
    // Fill buf[0..n) with cryptographically-secure random bytes.
    // Returns true on success; on failure wipes buf[0..n) and returns false.
    static DBool GetBytes(DByte* buf, DInt32 n);

    // DBuffer overload: fill non-empty buffer completely with CSPRNG bytes.
    // Returns false if out.GetSize() == 0 or platform CSPRNG fails.
    static DBool GetBytes(DBuffer& out);

    // Allocate and return a DBuffer of n bytes filled with CSPRNG bytes.
    // Returns empty buffer on invalid n or CSPRNG failure.
    static DBuffer GetBuffer(DInt32 n);

    // Fill buf[0..len) with uniform non-zero bytes in [1..255] (e.g. RSA PKCS#1 v1.5 padding).
    // Uses a 32-byte stack refill buffer wiped via DSecureZero on exit.
    static DBool FillNonZeroBytes(DByte* buf, DSizeT len);

    // Random byte uniformly in [1..255] (never 0 on success; 0 indicates RNG failure).
    static DByte GetNonZeroByte();

    // Fail-closed typed integer & unbiased bounded uniform sampling APIs.
    // On error (out == NULL, bound == 0, or OS CSPRNG failure), *out is set to 0 and returns false.
    static DBool TryGetUInt32(DUInt32* out);
    static DBool TryGetUInt64(DUInt64* out);
    static DBool TryGetUniform(DUInt32 bound, DUInt32* out);
    static DBool TryGetUniform64(DUInt64 bound, DUInt64* out);

    // Convenience wrappers (preserve legacy signatures; prefer TryGet* in security-critical paths).
    // Returns 0 on failure or when bound <= 1.
    static DUInt32 GetUInt32();
    static DUInt64 GetUInt64();
    static DUInt32 GetUniform(DUInt32 bound);
    static DUInt64 GetUniform64(DUInt64 bound);
};
