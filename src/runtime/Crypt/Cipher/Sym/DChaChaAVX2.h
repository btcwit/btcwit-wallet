//
//  DChaChaAVX2.h
//
//  ChaCha20 keystream generator accelerated by AVX2 (8-block parallel).
//  Caller MUST check DCPUFeature::HasAVX2() before invoking.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

class DAPI DChaChaAVX2
{
public:
    static DVoid Encrypt(const DByte key[32], const DByte nonce[12], DUInt32 counter, const DByte* in, DInt32 len,
                         DByte* out);
};
