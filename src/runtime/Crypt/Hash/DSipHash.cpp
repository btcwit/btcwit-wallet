//
//  DSipHash.cpp
//
//  SipHash (Aumasson & Bernstein 2012) — register-only fast paths for 2-4 / 1-3
//  and full streaming context.
//

#include "DSipHash.h"
#include "Base/DByteOrder.h"
#include "Base/DBuffer.h"
#include "Base/DStdLib.h"
#include "Crypt/Misc/DSecureCompare.h"

namespace
{

static inline DUInt64 _Rol64(DUInt64 x, DInt32 n) noexcept
{
    return (x << n) | (x >> (64 - n));
}

static inline DUInt64 _LoadTailWord(const DByte* tail, DSizeT left, DSizeT totalLen) noexcept
{
    DUInt64 b = ((DUInt64)(totalLen & 0xFFu)) << 56;
    switch (left)
    {
        case 7:
            b |= ((DUInt64)tail[6]) << 48;
            [[fallthrough]];
        case 6:
            b |= ((DUInt64)tail[5]) << 40;
            [[fallthrough]];
        case 5:
            b |= ((DUInt64)tail[4]) << 32;
            [[fallthrough]];
        case 4:
            b |= (DUInt64)DByteOrder::LoadLE32(tail);
            break;
        case 3:
            b |= ((DUInt64)tail[2]) << 16;
            [[fallthrough]];
        case 2:
            b |= ((DUInt64)tail[1]) << 8;
            [[fallthrough]];
        case 1:
            b |= ((DUInt64)tail[0]);
            [[fallthrough]];
        case 0:
        default:
            break;
    }
    return b;
}

#define D_SIPROUND(v0, v1, v2, v3) \
    do                             \
    {                              \
        (v0) += (v1);              \
        (v1) = _Rol64((v1), 13);   \
        (v1) ^= (v0);              \
        (v0) = _Rol64((v0), 32);   \
        (v2) += (v3);              \
        (v3) = _Rol64((v3), 16);   \
        (v3) ^= (v2);              \
        (v0) += (v3);              \
        (v3) = _Rol64((v3), 21);   \
        (v3) ^= (v0);              \
        (v2) += (v1);              \
        (v1) = _Rol64((v1), 17);   \
        (v1) ^= (v2);              \
        (v2) = _Rol64((v2), 32);   \
    } while (0)

}  // namespace

DUInt64 DSipHash::SipHash24Span(const DByte key[SIPHASH_KEY_SIZE], const DByte* msg, DSizeT msgLen)
{
    if (key == NULL) return 0;
    if (msg == NULL && msgLen > 0) return 0;

    const DUInt64 k0 = DByteOrder::LoadLE64(key + 0);
    const DUInt64 k1 = DByteOrder::LoadLE64(key + 8);

    DUInt64 v0 = k0 ^ 0x736f6d6570736575ULL;
    DUInt64 v1 = k1 ^ 0x646f72616e646f6dULL;
    DUInt64 v2 = k0 ^ 0x6c7967656e657261ULL;
    DUInt64 v3 = k1 ^ 0x7465646279746573ULL;

    const DSizeT left = msgLen & 7u;
    const DByte* p = msg;
    const DByte* const end = (msg != NULL) ? (msg + (msgLen - left)) : NULL;

    while (p != end)
    {
        const DUInt64 m = DByteOrder::LoadLE64(p);
        v3 ^= m;
        D_SIPROUND(v0, v1, v2, v3);
        D_SIPROUND(v0, v1, v2, v3);
        v0 ^= m;
        p += 8;
    }

    const DUInt64 b = _LoadTailWord(p, left, msgLen);
    v3 ^= b;
    D_SIPROUND(v0, v1, v2, v3);
    D_SIPROUND(v0, v1, v2, v3);
    v0 ^= b;

    v2 ^= 0xffULL;
    D_SIPROUND(v0, v1, v2, v3);
    D_SIPROUND(v0, v1, v2, v3);
    D_SIPROUND(v0, v1, v2, v3);
    D_SIPROUND(v0, v1, v2, v3);

    return v0 ^ v1 ^ v2 ^ v3;
}

DUInt64 DSipHash::SipHash13Span(const DByte key[SIPHASH_KEY_SIZE], const DByte* msg, DSizeT msgLen)
{
    if (key == NULL) return 0;
    if (msg == NULL && msgLen > 0) return 0;

    const DUInt64 k0 = DByteOrder::LoadLE64(key + 0);
    const DUInt64 k1 = DByteOrder::LoadLE64(key + 8);

    DUInt64 v0 = k0 ^ 0x736f6d6570736575ULL;
    DUInt64 v1 = k1 ^ 0x646f72616e646f6dULL;
    DUInt64 v2 = k0 ^ 0x6c7967656e657261ULL;
    DUInt64 v3 = k1 ^ 0x7465646279746573ULL;

    const DSizeT left = msgLen & 7u;
    const DByte* p = msg;
    const DByte* const end = (msg != NULL) ? (msg + (msgLen - left)) : NULL;

    while (p != end)
    {
        const DUInt64 m = DByteOrder::LoadLE64(p);
        v3 ^= m;
        D_SIPROUND(v0, v1, v2, v3);
        v0 ^= m;
        p += 8;
    }

    const DUInt64 b = _LoadTailWord(p, left, msgLen);
    v3 ^= b;
    D_SIPROUND(v0, v1, v2, v3);
    v0 ^= b;

    v2 ^= 0xffULL;
    D_SIPROUND(v0, v1, v2, v3);
    D_SIPROUND(v0, v1, v2, v3);
    D_SIPROUND(v0, v1, v2, v3);

    return v0 ^ v1 ^ v2 ^ v3;
}

DUInt64 DSipHash::SipHash24(const DByte key[SIPHASH_KEY_SIZE], const DByte* msg, DInt32 msgLen)
{
    if (key == NULL || msgLen < 0 || (msg == NULL && msgLen > 0)) return 0;
    return SipHash24Span(key, msg, (DSizeT)msgLen);
}

DUInt64 DSipHash::SipHash13(const DByte key[SIPHASH_KEY_SIZE], const DByte* msg, DInt32 msgLen)
{
    if (key == NULL || msgLen < 0 || (msg == NULL && msgLen > 0)) return 0;
    return SipHash13Span(key, msg, (DSizeT)msgLen);
}

DVoid DSipHash::SipHash24_128Span(const DByte key[SIPHASH_KEY_SIZE], const DByte* msg, DSizeT msgLen,
                                  DByte out[SIPHASH128_OUT_SIZE])
{
    if (out == NULL) return;
    if (key == NULL || (msg == NULL && msgLen > 0))
    {
        DMemZero(out, SIPHASH128_OUT_SIZE);
        return;
    }

    const DUInt64 k0 = DByteOrder::LoadLE64(key + 0);
    const DUInt64 k1 = DByteOrder::LoadLE64(key + 8);

    DUInt64 v0 = k0 ^ 0x736f6d6570736575ULL;
    DUInt64 v1 = (k1 ^ 0x646f72616e646f6dULL) ^ 0xeeULL;
    DUInt64 v2 = k0 ^ 0x6c7967656e657261ULL;
    DUInt64 v3 = k1 ^ 0x7465646279746573ULL;

    const DSizeT left = msgLen & 7u;
    const DByte* p = msg;
    const DByte* const end = (msg != NULL) ? (msg + (msgLen - left)) : NULL;

    while (p != end)
    {
        const DUInt64 m = DByteOrder::LoadLE64(p);
        v3 ^= m;
        D_SIPROUND(v0, v1, v2, v3);
        D_SIPROUND(v0, v1, v2, v3);
        v0 ^= m;
        p += 8;
    }

    const DUInt64 b = _LoadTailWord(p, left, msgLen);
    v3 ^= b;
    D_SIPROUND(v0, v1, v2, v3);
    D_SIPROUND(v0, v1, v2, v3);
    v0 ^= b;

    v2 ^= 0xeeULL;
    D_SIPROUND(v0, v1, v2, v3);
    D_SIPROUND(v0, v1, v2, v3);
    D_SIPROUND(v0, v1, v2, v3);
    D_SIPROUND(v0, v1, v2, v3);
    DByteOrder::StoreLE64(out + 0, v0 ^ v1 ^ v2 ^ v3);

    v1 ^= 0xddULL;
    D_SIPROUND(v0, v1, v2, v3);
    D_SIPROUND(v0, v1, v2, v3);
    D_SIPROUND(v0, v1, v2, v3);
    D_SIPROUND(v0, v1, v2, v3);
    DByteOrder::StoreLE64(out + 8, v0 ^ v1 ^ v2 ^ v3);
}

DVoid DSipHash::SipHash13_128Span(const DByte key[SIPHASH_KEY_SIZE], const DByte* msg, DSizeT msgLen,
                                  DByte out[SIPHASH128_OUT_SIZE])
{
    if (out == NULL) return;
    if (key == NULL || (msg == NULL && msgLen > 0))
    {
        DMemZero(out, SIPHASH128_OUT_SIZE);
        return;
    }

    const DUInt64 k0 = DByteOrder::LoadLE64(key + 0);
    const DUInt64 k1 = DByteOrder::LoadLE64(key + 8);

    DUInt64 v0 = k0 ^ 0x736f6d6570736575ULL;
    DUInt64 v1 = (k1 ^ 0x646f72616e646f6dULL) ^ 0xeeULL;
    DUInt64 v2 = k0 ^ 0x6c7967656e657261ULL;
    DUInt64 v3 = k1 ^ 0x7465646279746573ULL;

    const DSizeT left = msgLen & 7u;
    const DByte* p = msg;
    const DByte* const end = (msg != NULL) ? (msg + (msgLen - left)) : NULL;

    while (p != end)
    {
        const DUInt64 m = DByteOrder::LoadLE64(p);
        v3 ^= m;
        D_SIPROUND(v0, v1, v2, v3);
        v0 ^= m;
        p += 8;
    }

    const DUInt64 b = _LoadTailWord(p, left, msgLen);
    v3 ^= b;
    D_SIPROUND(v0, v1, v2, v3);
    v0 ^= b;

    v2 ^= 0xeeULL;
    D_SIPROUND(v0, v1, v2, v3);
    D_SIPROUND(v0, v1, v2, v3);
    D_SIPROUND(v0, v1, v2, v3);
    DByteOrder::StoreLE64(out + 0, v0 ^ v1 ^ v2 ^ v3);

    v1 ^= 0xddULL;
    D_SIPROUND(v0, v1, v2, v3);
    D_SIPROUND(v0, v1, v2, v3);
    D_SIPROUND(v0, v1, v2, v3);
    DByteOrder::StoreLE64(out + 8, v0 ^ v1 ^ v2 ^ v3);
}

DVoid DSipHash::SipHash24_128(const DByte key[SIPHASH_KEY_SIZE], const DByte* msg, DInt32 msgLen,
                              DByte out[SIPHASH128_OUT_SIZE])
{
    if (out == NULL) return;
    if (key == NULL || msgLen < 0 || (msg == NULL && msgLen > 0))
    {
        DMemZero(out, SIPHASH128_OUT_SIZE);
        return;
    }
    SipHash24_128Span(key, msg, (DSizeT)msgLen, out);
}

DVoid DSipHash::SipHash13_128(const DByte key[SIPHASH_KEY_SIZE], const DByte* msg, DInt32 msgLen,
                              DByte out[SIPHASH128_OUT_SIZE])
{
    if (out == NULL) return;
    if (key == NULL || msgLen < 0 || (msg == NULL && msgLen > 0))
    {
        DMemZero(out, SIPHASH128_OUT_SIZE);
        return;
    }
    SipHash13_128Span(key, msg, (DSizeT)msgLen, out);
}

DVoid DSipHash::ComputeSpan(DInt32 cRounds, DInt32 dRounds, const DByte key[SIPHASH_KEY_SIZE], const DByte* msg,
                            DSizeT msgLen, DByte* out, DInt32 outBytes)
{
    if (out == NULL || (outBytes != 8 && outBytes != 16)) return;
    if (cRounds <= 0 || dRounds <= 0 || key == NULL || (msg == NULL && msgLen > 0))
    {
        DMemZero(out, (DSizeT)outBytes);
        return;
    }

    if (cRounds == 2 && dRounds == 4)
    {
        if (outBytes == 8)
            DByteOrder::StoreLE64(out, SipHash24Span(key, msg, msgLen));
        else
            SipHash24_128Span(key, msg, msgLen, out);
        return;
    }
    if (cRounds == 1 && dRounds == 3)
    {
        if (outBytes == 8)
            DByteOrder::StoreLE64(out, SipHash13Span(key, msg, msgLen));
        else
            SipHash13_128Span(key, msg, msgLen, out);
        return;
    }

    const DUInt64 k0 = DByteOrder::LoadLE64(key + 0);
    const DUInt64 k1 = DByteOrder::LoadLE64(key + 8);

    DUInt64 v0 = k0 ^ 0x736f6d6570736575ULL;
    DUInt64 v1 = k1 ^ 0x646f72616e646f6dULL;
    DUInt64 v2 = k0 ^ 0x6c7967656e657261ULL;
    DUInt64 v3 = k1 ^ 0x7465646279746573ULL;

    if (outBytes == 16) v1 ^= 0xeeULL;

    const DSizeT left = msgLen & 7u;
    const DByte* p = msg;
    const DByte* const end = (msg != NULL) ? (msg + (msgLen - left)) : NULL;

    while (p != end)
    {
        const DUInt64 m = DByteOrder::LoadLE64(p);
        v3 ^= m;
        for (DInt32 r = 0; r < cRounds; r++)
            D_SIPROUND(v0, v1, v2, v3);
        v0 ^= m;
        p += 8;
    }

    const DUInt64 b = _LoadTailWord(p, left, msgLen);
    v3 ^= b;
    for (DInt32 r = 0; r < cRounds; r++)
        D_SIPROUND(v0, v1, v2, v3);
    v0 ^= b;

    v2 ^= (outBytes == 16) ? 0xeeULL : 0xffULL;
    for (DInt32 r = 0; r < dRounds; r++)
        D_SIPROUND(v0, v1, v2, v3);

    DByteOrder::StoreLE64(out, v0 ^ v1 ^ v2 ^ v3);

    if (outBytes == 16)
    {
        v1 ^= 0xddULL;
        for (DInt32 r = 0; r < dRounds; r++)
            D_SIPROUND(v0, v1, v2, v3);
        DByteOrder::StoreLE64(out + 8, v0 ^ v1 ^ v2 ^ v3);
    }
}

DVoid DSipHash::Compute(DInt32 cRounds, DInt32 dRounds, const DByte key[SIPHASH_KEY_SIZE], const DByte* msg,
                        DInt32 msgLen, DByte* out, DInt32 outBytes)
{
    if (out == NULL || (outBytes != 8 && outBytes != 16)) return;
    if (msgLen < 0 || (msg == NULL && msgLen > 0) || key == NULL || cRounds <= 0 || dRounds <= 0)
    {
        DMemZero(out, (DSizeT)outBytes);
        return;
    }
    ComputeSpan(cRounds, dRounds, key, msg, (DSizeT)msgLen, out, outBytes);
}

DBool DSipHash::Verify24(const DByte key[SIPHASH_KEY_SIZE], const DByte* msg, DInt32 msgLen, DUInt64 expectedTag)
{
    if (key == NULL || msgLen < 0 || (msg == NULL && msgLen > 0)) return false;
    DByte actualBytes[SIPHASH_OUT_SIZE];
    DByte expectedBytes[SIPHASH_OUT_SIZE];
    DByteOrder::StoreLE64(actualBytes, SipHash24Span(key, msg, (DSizeT)msgLen));
    DByteOrder::StoreLE64(expectedBytes, expectedTag);
    const DBool ok = DSecureCompare::Equal(actualBytes, expectedBytes, SIPHASH_OUT_SIZE);
    DSecureZero(actualBytes, sizeof(actualBytes));
    DSecureZero(expectedBytes, sizeof(expectedBytes));
    return ok;
}

DBool DSipHash::Verify24(const DByte key[SIPHASH_KEY_SIZE], const DByte* msg, DInt32 msgLen,
                         const DByte tag[SIPHASH_OUT_SIZE])
{
    if (key == NULL || tag == NULL || msgLen < 0 || (msg == NULL && msgLen > 0)) return false;
    DByte actualBytes[SIPHASH_OUT_SIZE];
    DByteOrder::StoreLE64(actualBytes, SipHash24Span(key, msg, (DSizeT)msgLen));
    const DBool ok = DSecureCompare::Equal(actualBytes, tag, SIPHASH_OUT_SIZE);
    DSecureZero(actualBytes, sizeof(actualBytes));
    return ok;
}

DBool DSipHash::Verify24_128(const DByte key[SIPHASH_KEY_SIZE], const DByte* msg, DInt32 msgLen,
                             const DByte tag[SIPHASH128_OUT_SIZE])
{
    if (key == NULL || tag == NULL || msgLen < 0 || (msg == NULL && msgLen > 0)) return false;
    DByte expected[SIPHASH128_OUT_SIZE];
    SipHash24_128Span(key, msg, (DSizeT)msgLen, expected);
    const DBool ok = DSecureCompare::Equal(expected, tag, SIPHASH128_OUT_SIZE);
    DSecureZero(expected, sizeof(expected));
    return ok;
}

DVoid DSipHash::Init(Ctx* ctx, const DByte key[SIPHASH_KEY_SIZE], DInt32 cRounds, DInt32 dRounds, DBool is128)
{
    if (ctx == NULL) return;
    DMemZero(ctx, sizeof(*ctx));
    if (key == NULL || cRounds <= 0 || dRounds <= 0)
    {
        ctx->valid = false;
        return;
    }

    const DUInt64 k0 = DByteOrder::LoadLE64(key + 0);
    const DUInt64 k1 = DByteOrder::LoadLE64(key + 8);
    ctx->v0 = k0 ^ 0x736f6d6570736575ULL;
    ctx->v1 = k1 ^ 0x646f72616e646f6dULL;
    ctx->v2 = k0 ^ 0x6c7967656e657261ULL;
    ctx->v3 = k1 ^ 0x7465646279746573ULL;
    if (is128) ctx->v1 ^= 0xeeULL;

    ctx->totalLen = 0;
    ctx->cRounds = cRounds;
    ctx->dRounds = dRounds;
    ctx->bufLen = 0;
    ctx->is128 = is128;
    ctx->valid = true;
    ctx->finalized = false;
}

DVoid DSipHash::Init24(Ctx* ctx, const DByte key[SIPHASH_KEY_SIZE])
{
    Init(ctx, key, 2, 4, false);
}

DVoid DSipHash::Init13(Ctx* ctx, const DByte key[SIPHASH_KEY_SIZE])
{
    Init(ctx, key, 1, 3, false);
}

DVoid DSipHash::Init24_128(Ctx* ctx, const DByte key[SIPHASH_KEY_SIZE])
{
    Init(ctx, key, 2, 4, true);
}

DVoid DSipHash::Init13_128(Ctx* ctx, const DByte key[SIPHASH_KEY_SIZE])
{
    Init(ctx, key, 1, 3, true);
}

DVoid DSipHash::UpdateSpan(Ctx* ctx, const DByte* data, DSizeT len)
{
    if (ctx == NULL || !ctx->valid || ctx->finalized || len == 0) return;
    if (data == NULL)
    {
        ctx->valid = false;
        return;
    }
    if (ctx->bufLen < 0 || ctx->bufLen >= 8) ctx->bufLen = 0;

    ctx->totalLen += len;
    DSizeT idx = 0;

    if (ctx->bufLen > 0)
    {
        DSizeT fill = (DSizeT)(8 - ctx->bufLen);
        if (fill > len) fill = len;
        DStdLib::memcpy(ctx->buf + ctx->bufLen, data, fill);
        ctx->bufLen += (DInt32)fill;
        idx += fill;

        if (ctx->bufLen == 8)
        {
            const DUInt64 m = DByteOrder::LoadLE64(ctx->buf);
            ctx->v3 ^= m;
            for (DInt32 r = 0; r < ctx->cRounds; r++)
                D_SIPROUND(ctx->v0, ctx->v1, ctx->v2, ctx->v3);
            ctx->v0 ^= m;
            ctx->bufLen = 0;
        }
    }

    if (ctx->cRounds == 2)
    {
        while (len - idx >= 8)
        {
            const DUInt64 m = DByteOrder::LoadLE64(data + idx);
            ctx->v3 ^= m;
            D_SIPROUND(ctx->v0, ctx->v1, ctx->v2, ctx->v3);
            D_SIPROUND(ctx->v0, ctx->v1, ctx->v2, ctx->v3);
            ctx->v0 ^= m;
            idx += 8;
        }
    }
    else
    {
        while (len - idx >= 8)
        {
            const DUInt64 m = DByteOrder::LoadLE64(data + idx);
            ctx->v3 ^= m;
            for (DInt32 r = 0; r < ctx->cRounds; r++)
                D_SIPROUND(ctx->v0, ctx->v1, ctx->v2, ctx->v3);
            ctx->v0 ^= m;
            idx += 8;
        }
    }

    const DSizeT rem = len - idx;
    if (rem > 0)
    {
        DStdLib::memcpy(ctx->buf, data + idx, rem);
        ctx->bufLen = (DInt32)rem;
    }
}

DVoid DSipHash::Update(Ctx* ctx, const DByte* data, DInt32 len)
{
    if (ctx == NULL || !ctx->valid || ctx->finalized) return;
    if (len < 0 || (data == NULL && len > 0))
    {
        ctx->valid = false;
        return;
    }
    if (len == 0) return;
    UpdateSpan(ctx, data, (DSizeT)len);
}

DUInt64 DSipHash::Final64(Ctx* ctx)
{
    if (ctx == NULL) return 0;
    if (!ctx->valid || ctx->finalized || ctx->is128 || ctx->cRounds <= 0 || ctx->dRounds <= 0)
    {
        DSecureZero(ctx, sizeof(*ctx));
        ctx->finalized = true;
        return 0;
    }

    const DSizeT left = (ctx->bufLen >= 0 && ctx->bufLen < 8) ? (DSizeT)ctx->bufLen : 0u;
    DUInt64 v0 = ctx->v0;
    DUInt64 v1 = ctx->v1;
    DUInt64 v2 = ctx->v2;
    DUInt64 v3 = ctx->v3;

    const DUInt64 b = _LoadTailWord(ctx->buf, left, ctx->totalLen);
    v3 ^= b;
    for (DInt32 r = 0; r < ctx->cRounds; r++)
        D_SIPROUND(v0, v1, v2, v3);
    v0 ^= b;

    v2 ^= 0xffULL;
    for (DInt32 r = 0; r < ctx->dRounds; r++)
        D_SIPROUND(v0, v1, v2, v3);

    const DUInt64 res = v0 ^ v1 ^ v2 ^ v3;
    DSecureZero(ctx, sizeof(*ctx));
    ctx->finalized = true;
    return res;
}

DVoid DSipHash::Final128(Ctx* ctx, DByte out[SIPHASH128_OUT_SIZE])
{
    if (out == NULL)
    {
        if (ctx != NULL)
        {
            DSecureZero(ctx, sizeof(*ctx));
            ctx->finalized = true;
        }
        return;
    }
    if (ctx == NULL)
    {
        DMemZero(out, SIPHASH128_OUT_SIZE);
        return;
    }
    if (!ctx->valid || ctx->finalized || !ctx->is128 || ctx->cRounds <= 0 || ctx->dRounds <= 0)
    {
        DMemZero(out, SIPHASH128_OUT_SIZE);
        DSecureZero(ctx, sizeof(*ctx));
        ctx->finalized = true;
        return;
    }

    const DSizeT left = (ctx->bufLen >= 0 && ctx->bufLen < 8) ? (DSizeT)ctx->bufLen : 0u;
    DUInt64 v0 = ctx->v0;
    DUInt64 v1 = ctx->v1;
    DUInt64 v2 = ctx->v2;
    DUInt64 v3 = ctx->v3;

    const DUInt64 b = _LoadTailWord(ctx->buf, left, ctx->totalLen);
    v3 ^= b;
    for (DInt32 r = 0; r < ctx->cRounds; r++)
        D_SIPROUND(v0, v1, v2, v3);
    v0 ^= b;

    v2 ^= 0xeeULL;
    for (DInt32 r = 0; r < ctx->dRounds; r++)
        D_SIPROUND(v0, v1, v2, v3);
    DByteOrder::StoreLE64(out + 0, v0 ^ v1 ^ v2 ^ v3);

    v1 ^= 0xddULL;
    for (DInt32 r = 0; r < ctx->dRounds; r++)
        D_SIPROUND(v0, v1, v2, v3);
    DByteOrder::StoreLE64(out + 8, v0 ^ v1 ^ v2 ^ v3);

    DSecureZero(ctx, sizeof(*ctx));
    ctx->finalized = true;
}

DVoid DSipHash::Cleanup(Ctx* ctx)
{
    if (ctx == NULL) return;
    DSecureZero(ctx, sizeof(*ctx));
}

DUInt64 DSipHash::SipHash24(const DBuffer& key, const DBuffer& msg)
{
    if (key.GetSize() != SIPHASH_KEY_SIZE) return 0;
    return SipHash24Span(key.GetBuf(), msg.GetBuf(), (DSizeT)msg.GetSize());
}

DUInt64 DSipHash::SipHash13(const DBuffer& key, const DBuffer& msg)
{
    if (key.GetSize() != SIPHASH_KEY_SIZE) return 0;
    return SipHash13Span(key.GetBuf(), msg.GetBuf(), (DSizeT)msg.GetSize());
}

DBuffer DSipHash::SipHash24_128(const DBuffer& key, const DBuffer& msg)
{
    if (key.GetSize() != SIPHASH_KEY_SIZE) return DBuffer();
    DBuffer out(SIPHASH128_OUT_SIZE);
    if (out.GetSize() != SIPHASH128_OUT_SIZE) return DBuffer();
    SipHash24_128Span(key.GetBuf(), msg.GetBuf(), (DSizeT)msg.GetSize(), out.GetBuf());
    return out;
}

DBuffer DSipHash::SipHash13_128(const DBuffer& key, const DBuffer& msg)
{
    if (key.GetSize() != SIPHASH_KEY_SIZE) return DBuffer();
    DBuffer out(SIPHASH128_OUT_SIZE);
    if (out.GetSize() != SIPHASH128_OUT_SIZE) return DBuffer();
    SipHash13_128Span(key.GetBuf(), msg.GetBuf(), (DSizeT)msg.GetSize(), out.GetBuf());
    return out;
}

DBool DSipHash::Verify24(const DBuffer& key, const DBuffer& msg, DUInt64 expectedTag)
{
    if (key.GetSize() != SIPHASH_KEY_SIZE) return false;
    DByte actualBytes[SIPHASH_OUT_SIZE];
    DByte expectedBytes[SIPHASH_OUT_SIZE];
    DByteOrder::StoreLE64(actualBytes, SipHash24Span(key.GetBuf(), msg.GetBuf(), (DSizeT)msg.GetSize()));
    DByteOrder::StoreLE64(expectedBytes, expectedTag);
    const DBool ok = DSecureCompare::Equal(actualBytes, expectedBytes, SIPHASH_OUT_SIZE);
    DSecureZero(actualBytes, sizeof(actualBytes));
    DSecureZero(expectedBytes, sizeof(expectedBytes));
    return ok;
}

DBool DSipHash::Verify24(const DBuffer& key, const DBuffer& msg, const DBuffer& tag)
{
    if (key.GetSize() != SIPHASH_KEY_SIZE || tag.GetSize() != SIPHASH_OUT_SIZE) return false;
    DByte actualBytes[SIPHASH_OUT_SIZE];
    DByteOrder::StoreLE64(actualBytes, SipHash24Span(key.GetBuf(), msg.GetBuf(), (DSizeT)msg.GetSize()));
    const DBool ok = DSecureCompare::Equal(actualBytes, tag.GetBuf(), SIPHASH_OUT_SIZE);
    DSecureZero(actualBytes, sizeof(actualBytes));
    return ok;
}

DBool DSipHash::Verify24_128(const DBuffer& key, const DBuffer& msg, const DBuffer& tag)
{
    if (key.GetSize() != SIPHASH_KEY_SIZE || tag.GetSize() != SIPHASH128_OUT_SIZE) return false;
    DByte expected[SIPHASH128_OUT_SIZE];
    SipHash24_128Span(key.GetBuf(), msg.GetBuf(), (DSizeT)msg.GetSize(), expected);
    const DBool ok = DSecureCompare::Equal(expected, tag.GetBuf(), SIPHASH128_OUT_SIZE);
    DSecureZero(expected, sizeof(expected));
    return ok;
}
