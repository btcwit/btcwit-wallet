//
//  DFNV.cpp
//
//  FNV-1a 32-bit and 64-bit implementation with 4-way unrolled loops and
//  sentinel-free Init/Update streaming.
//

#include "DFNV.h"
#include "Base/DBuffer.h"
#include "Base/DStdLib.h"

DUInt32 DFNV::Update32Span(DUInt32 hash, const DByte* data, DSizeT len) noexcept
{
    if (data == NULL || len == 0) return hash;

    DUInt32 h = hash;
    DSizeT i = 0;
    while (len - i >= 4)
    {
        h = (h ^ (DUInt32)data[i + 0]) * FNV_PRIME_32;
        h = (h ^ (DUInt32)data[i + 1]) * FNV_PRIME_32;
        h = (h ^ (DUInt32)data[i + 2]) * FNV_PRIME_32;
        h = (h ^ (DUInt32)data[i + 3]) * FNV_PRIME_32;
        i += 4;
    }
    while (i < len)
    {
        h = (h ^ (DUInt32)data[i]) * FNV_PRIME_32;
        i++;
    }
    return h;
}

DUInt64 DFNV::Update64Span(DUInt64 hash, const DByte* data, DSizeT len) noexcept
{
    if (data == NULL || len == 0) return hash;

    DUInt64 h = hash;
    DSizeT i = 0;
    while (len - i >= 4)
    {
        h = (h ^ (DUInt64)data[i + 0]) * FNV_PRIME_64;
        h = (h ^ (DUInt64)data[i + 1]) * FNV_PRIME_64;
        h = (h ^ (DUInt64)data[i + 2]) * FNV_PRIME_64;
        h = (h ^ (DUInt64)data[i + 3]) * FNV_PRIME_64;
        i += 4;
    }
    while (i < len)
    {
        h = (h ^ (DUInt64)data[i]) * FNV_PRIME_64;
        i++;
    }
    return h;
}

DUInt32 DFNV::Update32(DUInt32 hash, const DByte* data, DInt32 len) noexcept
{
    if (data == NULL || len <= 0) return hash;
    return Update32Span(hash, data, (DSizeT)len);
}

DUInt64 DFNV::Update64(DUInt64 hash, const DByte* data, DInt32 len) noexcept
{
    if (data == NULL || len <= 0) return hash;
    return Update64Span(hash, data, (DSizeT)len);
}

DUInt32 DFNV::Hash32Span(const DByte* data, DSizeT len) noexcept
{
    if (data == NULL && len > 0) return 0;
    return Update32Span(FNV_OFFSET_32, data, len);
}

DUInt64 DFNV::Hash64Span(const DByte* data, DSizeT len) noexcept
{
    if (data == NULL && len > 0) return 0;
    return Update64Span(FNV_OFFSET_64, data, len);
}

DUInt32 DFNV::Hash32(const DByte* data, DInt32 len)
{
    if (len < 0 || (data == NULL && len > 0)) return 0;
    return Update32Span(FNV_OFFSET_32, data, (DSizeT)len);
}

DUInt64 DFNV::Hash64(const DByte* data, DInt32 len)
{
    if (len < 0 || (data == NULL && len > 0)) return 0;
    return Update64Span(FNV_OFFSET_64, data, (DSizeT)len);
}

DUInt32 DFNV::Hash32Str(DCStr str) noexcept
{
    if (str == NULL) return 0;
    DUInt32 h = FNV_OFFSET_32;
    const DByte* p = (const DByte*)str;
    while (*p != 0)
    {
        h = (h ^ (DUInt32)(*p)) * FNV_PRIME_32;
        ++p;
    }
    return h;
}

DUInt64 DFNV::Hash64Str(DCStr str) noexcept
{
    if (str == NULL) return 0;
    DUInt64 h = FNV_OFFSET_64;
    const DByte* p = (const DByte*)str;
    while (*p != 0)
    {
        h = (h ^ (DUInt64)(*p)) * FNV_PRIME_64;
        ++p;
    }
    return h;
}

DUInt32 DFNV::Hash32WithSeed(DUInt32 seed, const DByte* data, DInt32 len)
{
    const DUInt32 h = (seed == 0) ? FNV_OFFSET_32 : seed;
    if (data == NULL || len <= 0) return h;
    return Update32Span(h, data, (DSizeT)len);
}

DUInt64 DFNV::Hash64WithSeed(DUInt64 seed, const DByte* data, DInt32 len)
{
    const DUInt64 h = (seed == 0) ? FNV_OFFSET_64 : seed;
    if (data == NULL || len <= 0) return h;
    return Update64Span(h, data, (DSizeT)len);
}

DUInt32 DFNV::Hash32(const DBuffer& data)
{
    return Update32Span(FNV_OFFSET_32, data.GetBuf(), (DSizeT)data.GetSize());
}

DUInt64 DFNV::Hash64(const DBuffer& data)
{
    return Update64Span(FNV_OFFSET_64, data.GetBuf(), (DSizeT)data.GetSize());
}
