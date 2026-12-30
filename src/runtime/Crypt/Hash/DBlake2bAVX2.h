//
//  DBlake2bAVX2.h
//
//  AVX2-accelerated BLAKE2b compression function (RFC 7693).
//  Caller MUST check DCPUFeature::HasAVX2() before invoking.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

class DAPI DBlake2bAVX2
{
public:
    // BLAKE2b single-block compression F (RFC 7693 §3.2)
    static DVoid Compress(DUInt64 h[8], const DByte block[128], const DUInt64 t[2], const DUInt64 f[2]);
};
