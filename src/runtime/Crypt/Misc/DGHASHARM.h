//
//  DGHASHARM.h
//
//  GF(2^128) carry-less multiply & 4-way aggregated GHASH for GCM,
//  accelerated by ARMv8 Crypto Extensions PMULL / PMULL2.
//
//  Caller MUST check DCPUFeature::HasARMPMULL() before invoking.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

class DAPI DGHASHARM
{
public:
    // GF(2^128) multiply z = x * y mod (x^128 + x^7 + x^2 + x + 1).
    static DVoid Gf128Mul(const DByte x[16], const DByte y[16], DByte z[16]);

    // Precompute H powers H^4, H^3, H^2, H^1 (in standard polynomial form)
    // into 64-byte buffer hPowsOut for Ghash4 / GhashBlocks.
    static DVoid PrecomputeH4(const DByte H[16], DByte hPowsOut[64]);

    // Aggregated 4-way GHASH update with delayed Karatsuba reduction:
    //   Y = ((Y XOR B0) * H^4 + B1 * H^3 + B2 * H^2 + B3 * H^1) mod p
    static DVoid Ghash4(DByte Y[16], const DByte hPows[64], const DByte blocks[64]);

    // Multi-block GHASH update over numBlocks 16-byte blocks, keeping Y in
    // standard polynomial form across the run.
    static DVoid GhashBlocks(DByte Y[16], const DByte hPows[64], const DByte* blocks, DInt32 numBlocks);
};
