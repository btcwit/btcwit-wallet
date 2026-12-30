//
//  DChaChaNI.h
//
//  ChaCha20 keystream generator accelerated by SSSE3 (4-block parallel).
//  Caller MUST check DCPUFeature::HasSSSE3() before invoking.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

class DAPI DChaChaNI
{
public:
    static DVoid Encrypt(const DByte key[32], const DByte nonce[12], DUInt32 counter, const DByte* in, DInt32 len,
                         DByte* out);
};
