//
//  DSHAARM.h
//
//  ARMv8 / ARMv8.2 Crypto Extensions accelerated SHA-1, SHA-256, and SHA-512
//  single-block and multi-block compression.
//
//  Caller MUST check DCPUFeature::HasARMSHA1() / HasARMSHA256() / HasARMSHA512()
//  before invoking — calling on an ARM CPU without the corresponding Crypto
//  Extension raises SIGILL.
//
//  Storage conventions match DDigest:
//    - SHA-1 / SHA-256: hash[] memory bytes are in FIPS 180-4 big-endian order
//      (each DUInt32 holds DByteOrder::HostToBE32(word)).
//    - SHA-512 / SHA-384: hash[0..7] holds host-endian DUInt64 state words.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

class DAPI DSHAARM
{
public:
    // ARMv8 FEAT_SHA1: 64-byte block(s), updating hash[0..4] in place.
    static DVoid SHA1_Block(const DByte block[64], DUInt32 hash[5]);
    static DVoid SHA1_Blocks(const DByte* blocks, DSizeT numBlocks, DUInt32 hash[5]);

    // ARMv8 FEAT_SHA256: 64-byte block(s), updating hash[0..7] in place.
    static DVoid SHA256_Block(const DByte block[64], DUInt32 hash[8]);
    static DVoid SHA256_Blocks(const DByte* blocks, DSizeT numBlocks, DUInt32 hash[8]);

    // ARMv8.2 FEAT_SHA512: 128-byte block(s), updating host-endian hash[0..7] in place.
    static DVoid SHA512_Block(const DByte block[128], DUInt64 hash[8]);
    static DVoid SHA512_Blocks(const DByte* blocks, DSizeT numBlocks, DUInt64 hash[8]);
};
