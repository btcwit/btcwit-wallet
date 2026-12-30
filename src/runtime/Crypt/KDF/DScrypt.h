//
//  DScrypt.h
//
//  scrypt Password-Based Key Derivation Function (RFC 7914 / Percival 2009).
//  Memory-hard KDF accelerated with SIMD Salsa20/8 (SSE2 on x86/x64, NEON on
//  ARM64), single-allocation aligned ROMix workspace, and precomputed PBKDF2
//  HMAC-SHA-256 midstates.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"

class DAPI DScrypt
{
public:
    // RFC 7914 scrypt KDF:
    //   N: CPU/memory cost (power of 2, N >= 2)
    //   r: block size parameter (r >= 1, typically 8; memory = 128 * N * r bytes)
    //   p: parallelization parameter (p >= 1)
    // Returns false and zeros out[0..dkLen-1] on invalid arguments or OOM.
    static DBool Derive(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen, DUInt32 N,
                        DUInt32 r, DUInt32 p, DByte* out, DInt32 dkLen);

    // Constant-time password verification (raw pointers)
    static DBool Verify(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen, DUInt32 N,
                        DUInt32 r, DUInt32 p, const DByte* expectedDk, DInt32 dkLen);

    // Modern DBuffer helpers & Constant-time verification
    static DBuffer Derive(const DBuffer& password, const DBuffer& salt, DUInt32 N, DUInt32 r, DUInt32 p, DInt32 dkLen);
    static DBool Verify(const DBuffer& password, const DBuffer& salt, DUInt32 N, DUInt32 r, DUInt32 p,
                        const DBuffer& expectedDk);
};
