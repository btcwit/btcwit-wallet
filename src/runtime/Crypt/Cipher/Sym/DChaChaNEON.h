//
//  DChaChaNEON.h
//
//  ChaCha20 keystream generator accelerated by ARMv8 NEON (4-block parallel).
//  Caller MUST check DCPUFeature::HasARMNEON() before invoking.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

class DAPI DChaChaNEON
{
public:
    static DVoid Encrypt(const DByte key[32], const DByte nonce[12], DUInt32 counter, const DByte* in, DInt32 len,
                         DByte* out);
};
