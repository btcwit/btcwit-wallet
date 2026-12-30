//
//  DRIPEMD160.cpp
//
//  RIPEMD-160 (ISO/IEC 10118-3) — 5×16 unrolled parallel lines, streaming Ctx,
//  endian-clean Hash160, and zero-allocation HMAC-RIPEMD-160 + VerifyHMAC.
//

#include "DRIPEMD160.h"
#include "DDigest.h"
#include "Base/DBuffer.h"
#include "Base/DByteOrder.h"
#include "Base/DStdLib.h"
#include "Crypt/Misc/DSecureCompare.h"

namespace
{

static D_FORCE_INLINE DUInt32 _Rol32(DUInt32 x, DUInt32 n) noexcept
{
    return (x << n) | (x >> (32u - n));
}

static D_FORCE_INLINE DUInt32 _F1(DUInt32 x, DUInt32 y, DUInt32 z) noexcept
{
    return x ^ y ^ z;
}
static D_FORCE_INLINE DUInt32 _F2(DUInt32 x, DUInt32 y, DUInt32 z) noexcept
{
    return z ^ (x & (y ^ z));
}
static D_FORCE_INLINE DUInt32 _F3(DUInt32 x, DUInt32 y, DUInt32 z) noexcept
{
    return (x | ~y) ^ z;
}
static D_FORCE_INLINE DUInt32 _F4(DUInt32 x, DUInt32 y, DUInt32 z) noexcept
{
    return y ^ (z & (x ^ y));
}
static D_FORCE_INLINE DUInt32 _F5(DUInt32 x, DUInt32 y, DUInt32 z) noexcept
{
    return x ^ (y | ~z);
}

static DVoid _CompressBlocks(DUInt32 h[5], const DByte* blocks, DSizeT numBlocks) noexcept
{
    if (numBlocks == 0) return;

    DUInt32 h0 = h[0], h1 = h[1], h2 = h[2], h3 = h[3], h4 = h[4];
    DUInt32 X[16];

#define RMD_STEP(FN, a, b, c, d, e, x, s, k)                          \
    do                                                                \
    {                                                                 \
        (a) = _Rol32((a) + FN((b), (c), (d)) + (x) + (k), (s)) + (e); \
        (c) = _Rol32((c), 10);                                        \
    } while (0)

#define RMD1(a, b, c, d, e, r, s) RMD_STEP(_F1, a, b, c, d, e, X[r], s, 0x00000000u)
#define RMD2(a, b, c, d, e, r, s) RMD_STEP(_F2, a, b, c, d, e, X[r], s, 0x5A827999u)
#define RMD3(a, b, c, d, e, r, s) RMD_STEP(_F3, a, b, c, d, e, X[r], s, 0x6ED9EBA1u)
#define RMD4(a, b, c, d, e, r, s) RMD_STEP(_F4, a, b, c, d, e, X[r], s, 0x8F1BBCDCu)
#define RMD5(a, b, c, d, e, r, s) RMD_STEP(_F5, a, b, c, d, e, X[r], s, 0xA953FD4Eu)

#define RMDP1(a, b, c, d, e, r, s) RMD_STEP(_F5, a, b, c, d, e, X[r], s, 0x50A28BE6u)
#define RMDP2(a, b, c, d, e, r, s) RMD_STEP(_F4, a, b, c, d, e, X[r], s, 0x5C4DD124u)
#define RMDP3(a, b, c, d, e, r, s) RMD_STEP(_F3, a, b, c, d, e, X[r], s, 0x6D703EF3u)
#define RMDP4(a, b, c, d, e, r, s) RMD_STEP(_F2, a, b, c, d, e, X[r], s, 0x7A6D76E9u)
#define RMDP5(a, b, c, d, e, r, s) RMD_STEP(_F1, a, b, c, d, e, X[r], s, 0x00000000u)

    for (DSizeT blk = 0; blk < numBlocks; blk++, blocks += 64)
    {
        for (DInt32 i = 0; i < 16; i++)
            X[i] = DByteOrder::LoadLE32(blocks + 4 * i);

        DUInt32 al = h0, bl = h1, cl = h2, dl = h3, el = h4;
        DUInt32 ar = h0, br = h1, cr = h2, dr = h3, er = h4;

        // Left line: rounds 0..15
        RMD1(al, bl, cl, dl, el, 0, 11);
        RMD1(el, al, bl, cl, dl, 1, 14);
        RMD1(dl, el, al, bl, cl, 2, 15);
        RMD1(cl, dl, el, al, bl, 3, 12);
        RMD1(bl, cl, dl, el, al, 4, 5);
        RMD1(al, bl, cl, dl, el, 5, 8);
        RMD1(el, al, bl, cl, dl, 6, 7);
        RMD1(dl, el, al, bl, cl, 7, 9);
        RMD1(cl, dl, el, al, bl, 8, 11);
        RMD1(bl, cl, dl, el, al, 9, 13);
        RMD1(al, bl, cl, dl, el, 10, 14);
        RMD1(el, al, bl, cl, dl, 11, 15);
        RMD1(dl, el, al, bl, cl, 12, 6);
        RMD1(cl, dl, el, al, bl, 13, 7);
        RMD1(bl, cl, dl, el, al, 14, 9);
        RMD1(al, bl, cl, dl, el, 15, 8);

        // Left line: rounds 16..31
        RMD2(el, al, bl, cl, dl, 7, 7);
        RMD2(dl, el, al, bl, cl, 4, 6);
        RMD2(cl, dl, el, al, bl, 13, 8);
        RMD2(bl, cl, dl, el, al, 1, 13);
        RMD2(al, bl, cl, dl, el, 10, 11);
        RMD2(el, al, bl, cl, dl, 6, 9);
        RMD2(dl, el, al, bl, cl, 15, 7);
        RMD2(cl, dl, el, al, bl, 3, 15);
        RMD2(bl, cl, dl, el, al, 12, 7);
        RMD2(al, bl, cl, dl, el, 0, 12);
        RMD2(el, al, bl, cl, dl, 9, 15);
        RMD2(dl, el, al, bl, cl, 5, 9);
        RMD2(cl, dl, el, al, bl, 2, 11);
        RMD2(bl, cl, dl, el, al, 14, 7);
        RMD2(al, bl, cl, dl, el, 11, 13);
        RMD2(el, al, bl, cl, dl, 8, 12);

        // Left line: rounds 32..47
        RMD3(dl, el, al, bl, cl, 3, 11);
        RMD3(cl, dl, el, al, bl, 10, 13);
        RMD3(bl, cl, dl, el, al, 14, 6);
        RMD3(al, bl, cl, dl, el, 4, 7);
        RMD3(el, al, bl, cl, dl, 9, 14);
        RMD3(dl, el, al, bl, cl, 15, 9);
        RMD3(cl, dl, el, al, bl, 8, 13);
        RMD3(bl, cl, dl, el, al, 1, 15);
        RMD3(al, bl, cl, dl, el, 2, 14);
        RMD3(el, al, bl, cl, dl, 7, 8);
        RMD3(dl, el, al, bl, cl, 0, 13);
        RMD3(cl, dl, el, al, bl, 6, 6);
        RMD3(bl, cl, dl, el, al, 13, 5);
        RMD3(al, bl, cl, dl, el, 11, 12);
        RMD3(el, al, bl, cl, dl, 5, 7);
        RMD3(dl, el, al, bl, cl, 12, 5);

        // Left line: rounds 48..63
        RMD4(cl, dl, el, al, bl, 1, 11);
        RMD4(bl, cl, dl, el, al, 9, 12);
        RMD4(al, bl, cl, dl, el, 11, 14);
        RMD4(el, al, bl, cl, dl, 10, 15);
        RMD4(dl, el, al, bl, cl, 0, 14);
        RMD4(cl, dl, el, al, bl, 8, 15);
        RMD4(bl, cl, dl, el, al, 12, 9);
        RMD4(al, bl, cl, dl, el, 4, 8);
        RMD4(el, al, bl, cl, dl, 13, 9);
        RMD4(dl, el, al, bl, cl, 3, 14);
        RMD4(cl, dl, el, al, bl, 7, 5);
        RMD4(bl, cl, dl, el, al, 15, 6);
        RMD4(al, bl, cl, dl, el, 14, 8);
        RMD4(el, al, bl, cl, dl, 5, 6);
        RMD4(dl, el, al, bl, cl, 6, 5);
        RMD4(cl, dl, el, al, bl, 2, 12);

        // Left line: rounds 64..79
        RMD5(bl, cl, dl, el, al, 4, 9);
        RMD5(al, bl, cl, dl, el, 0, 15);
        RMD5(el, al, bl, cl, dl, 5, 5);
        RMD5(dl, el, al, bl, cl, 9, 11);
        RMD5(cl, dl, el, al, bl, 7, 6);
        RMD5(bl, cl, dl, el, al, 12, 8);
        RMD5(al, bl, cl, dl, el, 2, 13);
        RMD5(el, al, bl, cl, dl, 10, 12);
        RMD5(dl, el, al, bl, cl, 14, 5);
        RMD5(cl, dl, el, al, bl, 1, 12);
        RMD5(bl, cl, dl, el, al, 3, 13);
        RMD5(al, bl, cl, dl, el, 8, 14);
        RMD5(el, al, bl, cl, dl, 11, 11);
        RMD5(dl, el, al, bl, cl, 6, 8);
        RMD5(cl, dl, el, al, bl, 15, 5);
        RMD5(bl, cl, dl, el, al, 13, 6);

        // Right line: rounds 0..15
        RMDP1(ar, br, cr, dr, er, 5, 8);
        RMDP1(er, ar, br, cr, dr, 14, 9);
        RMDP1(dr, er, ar, br, cr, 7, 9);
        RMDP1(cr, dr, er, ar, br, 0, 11);
        RMDP1(br, cr, dr, er, ar, 9, 13);
        RMDP1(ar, br, cr, dr, er, 2, 15);
        RMDP1(er, ar, br, cr, dr, 11, 15);
        RMDP1(dr, er, ar, br, cr, 4, 5);
        RMDP1(cr, dr, er, ar, br, 13, 7);
        RMDP1(br, cr, dr, er, ar, 6, 7);
        RMDP1(ar, br, cr, dr, er, 15, 8);
        RMDP1(er, ar, br, cr, dr, 8, 11);
        RMDP1(dr, er, ar, br, cr, 1, 14);
        RMDP1(cr, dr, er, ar, br, 10, 14);
        RMDP1(br, cr, dr, er, ar, 3, 12);
        RMDP1(ar, br, cr, dr, er, 12, 6);

        // Right line: rounds 16..31
        RMDP2(er, ar, br, cr, dr, 6, 9);
        RMDP2(dr, er, ar, br, cr, 11, 13);
        RMDP2(cr, dr, er, ar, br, 3, 15);
        RMDP2(br, cr, dr, er, ar, 7, 7);
        RMDP2(ar, br, cr, dr, er, 0, 12);
        RMDP2(er, ar, br, cr, dr, 13, 8);
        RMDP2(dr, er, ar, br, cr, 5, 9);
        RMDP2(cr, dr, er, ar, br, 10, 11);
        RMDP2(br, cr, dr, er, ar, 14, 7);
        RMDP2(ar, br, cr, dr, er, 15, 7);
        RMDP2(er, ar, br, cr, dr, 8, 12);
        RMDP2(dr, er, ar, br, cr, 12, 7);
        RMDP2(cr, dr, er, ar, br, 4, 6);
        RMDP2(br, cr, dr, er, ar, 9, 15);
        RMDP2(ar, br, cr, dr, er, 1, 13);
        RMDP2(er, ar, br, cr, dr, 2, 11);

        // Right line: rounds 32..47
        RMDP3(dr, er, ar, br, cr, 15, 9);
        RMDP3(cr, dr, er, ar, br, 5, 7);
        RMDP3(br, cr, dr, er, ar, 1, 15);
        RMDP3(ar, br, cr, dr, er, 3, 11);
        RMDP3(er, ar, br, cr, dr, 7, 8);
        RMDP3(dr, er, ar, br, cr, 14, 6);
        RMDP3(cr, dr, er, ar, br, 6, 6);
        RMDP3(br, cr, dr, er, ar, 9, 14);
        RMDP3(ar, br, cr, dr, er, 11, 12);
        RMDP3(er, ar, br, cr, dr, 8, 13);
        RMDP3(dr, er, ar, br, cr, 12, 5);
        RMDP3(cr, dr, er, ar, br, 2, 14);
        RMDP3(br, cr, dr, er, ar, 10, 13);
        RMDP3(ar, br, cr, dr, er, 0, 13);
        RMDP3(er, ar, br, cr, dr, 4, 7);
        RMDP3(dr, er, ar, br, cr, 13, 5);

        // Right line: rounds 48..63
        RMDP4(cr, dr, er, ar, br, 8, 15);
        RMDP4(br, cr, dr, er, ar, 6, 5);
        RMDP4(ar, br, cr, dr, er, 4, 8);
        RMDP4(er, ar, br, cr, dr, 1, 11);
        RMDP4(dr, er, ar, br, cr, 3, 14);
        RMDP4(cr, dr, er, ar, br, 11, 14);
        RMDP4(br, cr, dr, er, ar, 15, 6);
        RMDP4(ar, br, cr, dr, er, 0, 14);
        RMDP4(er, ar, br, cr, dr, 5, 6);
        RMDP4(dr, er, ar, br, cr, 12, 9);
        RMDP4(cr, dr, er, ar, br, 2, 12);
        RMDP4(br, cr, dr, er, ar, 13, 9);
        RMDP4(ar, br, cr, dr, er, 9, 12);
        RMDP4(er, ar, br, cr, dr, 7, 5);
        RMDP4(dr, er, ar, br, cr, 10, 15);
        RMDP4(cr, dr, er, ar, br, 14, 8);

        // Right line: rounds 64..79
        RMDP5(br, cr, dr, er, ar, 12, 8);
        RMDP5(ar, br, cr, dr, er, 15, 5);
        RMDP5(er, ar, br, cr, dr, 10, 12);
        RMDP5(dr, er, ar, br, cr, 4, 9);
        RMDP5(cr, dr, er, ar, br, 1, 12);
        RMDP5(br, cr, dr, er, ar, 5, 5);
        RMDP5(ar, br, cr, dr, er, 8, 14);
        RMDP5(er, ar, br, cr, dr, 7, 6);
        RMDP5(dr, er, ar, br, cr, 6, 8);
        RMDP5(cr, dr, er, ar, br, 2, 13);
        RMDP5(br, cr, dr, er, ar, 13, 6);
        RMDP5(ar, br, cr, dr, er, 14, 5);
        RMDP5(er, ar, br, cr, dr, 0, 15);
        RMDP5(dr, er, ar, br, cr, 3, 13);
        RMDP5(cr, dr, er, ar, br, 9, 11);
        RMDP5(br, cr, dr, er, ar, 11, 11);

        // Note: after 80 rotations of 5 variables (80 % 5 == 0), (al,bl,cl,dl,el) correspond directly
        // to (a1,b1,c1,d1,e1) of the cyclic state!
        const DUInt32 t = h1 + cl + dr;
        h1 = h2 + dl + er;
        h2 = h3 + el + ar;
        h3 = h4 + al + br;
        h4 = h0 + bl + cr;
        h0 = t;
    }

#undef RMDP5
#undef RMDP4
#undef RMDP3
#undef RMDP2
#undef RMDP1
#undef RMD5
#undef RMD4
#undef RMD3
#undef RMD2
#undef RMD1
#undef RMD_STEP

    h[0] = h0;
    h[1] = h1;
    h[2] = h2;
    h[3] = h3;
    h[4] = h4;
    DSecureZero(X, sizeof(X));
}

}  // namespace

DVoid DRIPEMD160::Init(Ctx* ctx)
{
    if (ctx == NULL) return;
    ctx->h[0] = 0x67452301u;
    ctx->h[1] = 0xEFCDAB89u;
    ctx->h[2] = 0x98BADCFEu;
    ctx->h[3] = 0x10325476u;
    ctx->h[4] = 0xC3D2E1F0u;
    ctx->totalBits = 0;
    ctx->bufLen = 0;
    ctx->finalized = false;
    DMemZero(ctx->buf, DRIPEMD160_BLOCK_SIZE);
}

DVoid DRIPEMD160::UpdateSpan(Ctx* ctx, const DByte* data, DSizeT len)
{
    if (ctx == NULL || ctx->finalized || data == NULL || len == 0) return;
    if (ctx->bufLen < 0 || ctx->bufLen >= DRIPEMD160_BLOCK_SIZE) ctx->bufLen = 0;
    ctx->totalBits += (DUInt64)len * 8ULL;

    if (ctx->bufLen > 0)
    {
        const DSizeT fill = (DSizeT)(DRIPEMD160_BLOCK_SIZE - ctx->bufLen);
        const DSizeT take = (len < fill) ? len : fill;
        DStdLib::memcpy(ctx->buf + ctx->bufLen, data, take);
        ctx->bufLen += (DInt32)take;
        data += take;
        len -= take;
        if (ctx->bufLen == DRIPEMD160_BLOCK_SIZE)
        {
            _CompressBlocks(ctx->h, ctx->buf, 1);
            ctx->bufLen = 0;
        }
    }

    const DSizeT fullBlocks = len / (DSizeT)DRIPEMD160_BLOCK_SIZE;
    if (fullBlocks > 0)
    {
        _CompressBlocks(ctx->h, data, fullBlocks);
        data += fullBlocks * (DSizeT)DRIPEMD160_BLOCK_SIZE;
        len -= fullBlocks * (DSizeT)DRIPEMD160_BLOCK_SIZE;
    }

    if (len > 0)
    {
        DStdLib::memcpy(ctx->buf, data, len);
        ctx->bufLen = (DInt32)len;
    }
}

DVoid DRIPEMD160::Update(Ctx* ctx, const DByte* data, DInt32 len)
{
    if (len <= 0) return;
    UpdateSpan(ctx, data, (DSizeT)len);
}

DVoid DRIPEMD160::Final(Ctx* ctx, DByte out[DRIPEMD160_DIGEST_SIZE])
{
    if (out == NULL) return;
    if (ctx == NULL || ctx->finalized)
    {
        DSecureZero(out, DRIPEMD160_DIGEST_SIZE);
        return;
    }
    if (ctx->bufLen < 0 || ctx->bufLen >= DRIPEMD160_BLOCK_SIZE) ctx->bufLen = 0;

    const DUInt64 bits = ctx->totalBits;
    ctx->buf[ctx->bufLen++] = 0x80u;
    if (ctx->bufLen > DRIPEMD160_BLOCK_SIZE - 8)
    {
        DMemZero(ctx->buf + ctx->bufLen, (DSizeT)(DRIPEMD160_BLOCK_SIZE - ctx->bufLen));
        _CompressBlocks(ctx->h, ctx->buf, 1);
        ctx->bufLen = 0;
    }
    DMemZero(ctx->buf + ctx->bufLen, (DSizeT)(DRIPEMD160_BLOCK_SIZE - 8 - ctx->bufLen));
    DByteOrder::StoreLE64(ctx->buf + DRIPEMD160_BLOCK_SIZE - 8, bits);

    _CompressBlocks(ctx->h, ctx->buf, 1);

    for (DInt32 k = 0; k < 5; k++)
        DByteOrder::StoreLE32(out + 4 * k, ctx->h[k]);

    DSecureZero(ctx, sizeof(*ctx));
    ctx->finalized = true;
}

DVoid DRIPEMD160::Cleanup(Ctx* ctx)
{
    if (ctx == NULL) return;
    DSecureZero(ctx, sizeof(*ctx));
    ctx->finalized = true;
}

DVoid DRIPEMD160::HashSpan(const DByte* msg, DSizeT msgLen, DByte out[DRIPEMD160_DIGEST_SIZE])
{
    if (out == NULL) return;
    if (msg == NULL && msgLen > 0)
    {
        DSecureZero(out, DRIPEMD160_DIGEST_SIZE);
        return;
    }
    Ctx ctx;
    Init(&ctx);
    if (msg != NULL && msgLen > 0)
    {
        UpdateSpan(&ctx, msg, msgLen);
    }
    Final(&ctx, out);
}

DVoid DRIPEMD160::Hash(const DByte* msg, DInt32 msgLen, DByte out[DRIPEMD160_DIGEST_SIZE])
{
    if (out == NULL) return;
    if (msgLen < 0 || (msg == NULL && msgLen > 0))
    {
        DSecureZero(out, DRIPEMD160_DIGEST_SIZE);
        return;
    }
    HashSpan(msg, (DSizeT)msgLen, out);
}

DVoid DRIPEMD160::Hash160Span(const DByte* msg, DSizeT msgLen, DByte out[DRIPEMD160_DIGEST_SIZE])
{
    if (out == NULL) return;
    if (msg == NULL && msgLen > 0)
    {
        DSecureZero(out, DRIPEMD160_DIGEST_SIZE);
        return;
    }

    // Endian-clean SHA-256 byte output (big-endian FIPS 180-4 digest bytes on all architectures)
    DByte sha[32];
    DDigest::SHA256Span(msg, msgLen, sha);
    HashSpan(sha, 32, out);
    DSecureZero(sha, sizeof(sha));
}

DVoid DRIPEMD160::Hash160(const DByte* msg, DInt32 msgLen, DByte out[DRIPEMD160_DIGEST_SIZE])
{
    if (out == NULL) return;
    if (msgLen < 0 || (msg == NULL && msgLen > 0))
    {
        DSecureZero(out, DRIPEMD160_DIGEST_SIZE);
        return;
    }
    Hash160Span(msg, (DSizeT)msgLen, out);
}

DVoid DRIPEMD160::HMACSpan(const DByte* key, DSizeT keyLen, const DByte* msg, DSizeT msgLen,
                           DByte out[DRIPEMD160_DIGEST_SIZE])
{
    if (out == NULL) return;
    if ((key == NULL && keyLen > 0) || (msg == NULL && msgLen > 0))
    {
        DSecureZero(out, DRIPEMD160_DIGEST_SIZE);
        return;
    }

    // Zero-heap-allocation streaming RFC 2104 HMAC-RIPEMD-160
    DByte k0[DRIPEMD160_BLOCK_SIZE];
    DMemZero(k0, sizeof(k0));
    if (keyLen > (DSizeT)DRIPEMD160_BLOCK_SIZE)
    {
        HashSpan(key, keyLen, k0);
    }
    else if (keyLen > 0 && key != NULL)
    {
        DStdLib::memcpy(k0, key, keyLen);
    }

    DByte pad[DRIPEMD160_BLOCK_SIZE];
    for (DInt32 i = 0; i < DRIPEMD160_BLOCK_SIZE; i++)
        pad[i] = (DByte)(k0[i] ^ 0x36u);

    Ctx ctx;
    Init(&ctx);
    UpdateSpan(&ctx, pad, DRIPEMD160_BLOCK_SIZE);
    if (msg != NULL && msgLen > 0)
    {
        UpdateSpan(&ctx, msg, msgLen);
    }
    DByte innerDigest[DRIPEMD160_DIGEST_SIZE];
    Final(&ctx, innerDigest);

    for (DInt32 i = 0; i < DRIPEMD160_BLOCK_SIZE; i++)
        pad[i] = (DByte)(k0[i] ^ 0x5Cu);

    Init(&ctx);
    UpdateSpan(&ctx, pad, DRIPEMD160_BLOCK_SIZE);
    UpdateSpan(&ctx, innerDigest, DRIPEMD160_DIGEST_SIZE);
    Final(&ctx, out);

    DSecureZero(k0, sizeof(k0));
    DSecureZero(pad, sizeof(pad));
    DSecureZero(innerDigest, sizeof(innerDigest));
}

DVoid DRIPEMD160::HMAC(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                       DByte out[DRIPEMD160_DIGEST_SIZE])
{
    if (out == NULL) return;
    if (keyLen < 0 || (key == NULL && keyLen > 0) || msgLen < 0 || (msg == NULL && msgLen > 0))
    {
        DSecureZero(out, DRIPEMD160_DIGEST_SIZE);
        return;
    }
    HMACSpan(key, (DSizeT)keyLen, msg, (DSizeT)msgLen, out);
}

DBool DRIPEMD160::VerifyHMAC(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                             const DByte expectedTag[DRIPEMD160_DIGEST_SIZE])
{
    if (expectedTag == NULL || keyLen < 0 || (key == NULL && keyLen > 0) || msgLen < 0 || (msg == NULL && msgLen > 0))
        return false;

    DByte computed[DRIPEMD160_DIGEST_SIZE];
    HMACSpan(key, (DSizeT)keyLen, msg, (DSizeT)msgLen, computed);
    const DBool ok = DSecureCompare::Equal(computed, expectedTag, DRIPEMD160_DIGEST_SIZE);
    DSecureZero(computed, sizeof(computed));
    return ok;
}

DBuffer DRIPEMD160::Hash(const DBuffer& msg)
{
    DBuffer out(DRIPEMD160_DIGEST_SIZE);
    if (out.GetSize() != DRIPEMD160_DIGEST_SIZE) return DBuffer();
    HashSpan((const DByte*)msg.GetBuf(), (DSizeT)msg.GetSize(), out.GetBuf());
    return out;
}

DBuffer DRIPEMD160::Hash160(const DBuffer& msg)
{
    DBuffer out(DRIPEMD160_DIGEST_SIZE);
    if (out.GetSize() != DRIPEMD160_DIGEST_SIZE) return DBuffer();
    Hash160Span((const DByte*)msg.GetBuf(), (DSizeT)msg.GetSize(), out.GetBuf());
    return out;
}

DBuffer DRIPEMD160::HMAC(const DBuffer& key, const DBuffer& msg)
{
    DBuffer out(DRIPEMD160_DIGEST_SIZE);
    if (out.GetSize() != DRIPEMD160_DIGEST_SIZE) return DBuffer();
    HMACSpan((const DByte*)key.GetBuf(), (DSizeT)key.GetSize(), (const DByte*)msg.GetBuf(), (DSizeT)msg.GetSize(),
             out.GetBuf());
    return out;
}

DBool DRIPEMD160::VerifyHMAC(const DBuffer& key, const DBuffer& msg, const DBuffer& expectedTag)
{
    if (expectedTag.GetSize() != DRIPEMD160_DIGEST_SIZE) return false;
    DByte computed[DRIPEMD160_DIGEST_SIZE];
    HMACSpan((const DByte*)key.GetBuf(), (DSizeT)key.GetSize(), (const DByte*)msg.GetBuf(), (DSizeT)msg.GetSize(),
             computed);
    const DBool ok = DSecureCompare::Equal(computed, expectedTag.GetBuf(), DRIPEMD160_DIGEST_SIZE);
    DSecureZero(computed, sizeof(computed));
    return ok;
}
