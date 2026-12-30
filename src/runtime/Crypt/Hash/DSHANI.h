//
//  DSHANI.h
//
//  SHA-1 / SHA-256 single-block and multi-block compression accelerated by
//  Intel SHA Extensions (Goldmont 2016+ / Cannon Lake 2018+ / Zen 2017+).
//
//  Caller MUST check DCPUFeature::HasSHAExt() before invoking — calling
//  on a CPU without SHA-Ext raises SIGILL.
//
//  Hash storage convention matches DDigest::sha1_block_operate /
//  sha256_block_operate: memory bytes of hash[] are in the natural big-endian
//  byte order of FIPS 180-4 (each DUInt32 holds DByteOrder::HostToBE32(word)).
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

class DAPI DSHANI
{
public:
    // Process 1 or N contiguous 64-byte SHA-1 blocks, updating hash[0..4] in place.
    static DVoid SHA1_Block(const DByte block[64], DUInt32 hash[5]);
    static DVoid SHA1_Blocks(const DByte* blocks, DSizeT numBlocks, DUInt32 hash[5]);

    // Process 1 or N contiguous 64-byte SHA-256 blocks, updating hash[0..7] in place.
    static DVoid SHA256_Block(const DByte block[64], DUInt32 hash[8]);
    static DVoid SHA256_Blocks(const DByte* blocks, DSizeT numBlocks, DUInt32 hash[8]);

    // AVX2 vectorized message-schedule + unrolled rounds for x86 CPUs with AVX2 (no SHA-NI required).
    // SHA-256 hash[] follows DDigest BE-word convention; SHA-512 hash[] follows DDigest host-endian DUInt64 convention.
    static DVoid SHA256_Blocks_AVX2(const DByte* blocks, DSizeT numBlocks, DUInt32 hash[8]);
    static DVoid SHA512_Blocks_AVX2(const DByte* blocks, DSizeT numBlocks, DUInt64 hash[8]);
};
