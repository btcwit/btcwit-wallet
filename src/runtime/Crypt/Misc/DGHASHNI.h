//
//  DGHASHNI.h
//
//  GF(2^128) carry-less multiply for GCM GHASH, accelerated by Intel
//  PCLMULQDQ.
//
//  Caller MUST check DCPUFeature::HasPCLMULQDQ() before invoking — calling
//  on a CPU without PCLMULQDQ raises SIGILL.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

class DAPI DGHASHNI
{
public:
    // GF(2^128) multiply z = x * y mod (x^128 + x^7 + x^2 + x + 1).
    // x, y, z are 16 bytes each, NIST SP 800-38D §6.3 byte ordering
    // (bit 7 of byte 0 = highest-degree / x^0 reflected coefficient).
    static DVoid Gf128Mul(const DByte x[16], const DByte y[16], DByte z[16]);

    // Precompute H powers H^4, H^3, H^2, H^1 (in standard polynomial form
    // suitable for direct PCLMULQDQ consumption) for use with Ghash4 / GhashBlocks.
    static DVoid PrecomputeH4(const DByte H[16], DByte hPowsOut[64]);

    // Aggregated 4-way GHASH update — process 4 input blocks (= 64 bytes)
    // using Karatsuba multiplications and a single polynomial reduction:
    //   Y = ((Y XOR B0) * H^4 + B1 * H^3 + B2 * H^2 + B3 * H^1) mod p
    static DVoid Ghash4(DByte Y[16], const DByte hPows[64], const DByte blocks[64]);

    // Multi-block GHASH update over numBlocks 16-byte blocks:
    // Keeps Y in standard polynomial domain across the entire run (4-way Ghash4
    // + 1..3 tail blocks), performing bit-reflection only once on entry and exit.
    static DVoid GhashBlocks(DByte Y[16], const DByte hPows[64], const DByte* blocks, DInt32 numBlocks);
};
