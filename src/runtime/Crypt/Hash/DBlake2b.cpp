//
//  DBlake2b.cpp
//
//  BLAKE2b (RFC 7693) — zero-copy multi-block streaming, RFC 7693 parameter block
//  (16B salt + 16B personalization), constant-time VerifyMAC, full state wipe,
//  and runtime AVX2 dispatch.
//

#include "DBlake2b.h"
#include "DBlake2bAVX2.h"
#include "Base/DBuffer.h"
#include "Base/DByteOrder.h"
#include "Base/DStdLib.h"
#include "Crypt/Misc/DCPUFeature.h"
#include "Crypt/Misc/DSecureCompare.h"

namespace
{

static const DUInt64 IV[8] = { 0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
                               0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
                               0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL };

static const DByte SIGMA[12][16] = {
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 }, { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 },
    { 11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4 }, { 7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8 },
    { 9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13 }, { 2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9 },
    { 12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11 }, { 13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10 },
    { 6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5 }, { 10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0 },
    { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15 }, { 14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3 }
};

static D_FORCE_INLINE DUInt64 _Rotr64(DUInt64 x, DUInt32 n) noexcept
{
    return (x >> n) | (x << (64u - n));
}

static D_FORCE_INLINE DVoid _IncCounter(DUInt64 t[2], DUInt64 inc) noexcept
{
    t[0] += inc;
    if (t[0] < inc) t[1]++;
}

static D_FORCE_INLINE DVoid _DispatchCompress(DUInt64 h[8], const DByte block[128], const DUInt64 t[2],
                                              const DUInt64 f[2])
{
    if (DCPUFeature::HasAVX2())
    {
        DBlake2bAVX2::Compress(h, block, t, f);
    }
    else
    {
        DBlake2b::CompressScalar(h, block, t, f);
    }
}

}  // namespace

DVoid DBlake2b::CompressScalar(DUInt64 h[8], const DByte block[128], const DUInt64 t[2], const DUInt64 f[2])
{
    if (h == NULL || block == NULL || t == NULL || f == NULL) return;

    DUInt64 m[16];
    for (DInt32 i = 0; i < 16; i++)
        m[i] = DByteOrder::LoadLE64(block + i * 8);

    DUInt64 v[16];
    for (DInt32 i = 0; i < 8; i++)
        v[i] = h[i];
    v[8] = IV[0];
    v[9] = IV[1];
    v[10] = IV[2];
    v[11] = IV[3];
    v[12] = IV[4] ^ t[0];
    v[13] = IV[5] ^ t[1];
    v[14] = IV[6] ^ f[0];
    v[15] = IV[7] ^ f[1];

#define BLAKE2B_G(a, b, c, d, x, y)   \
    do                                \
    {                                 \
        (a) = (a) + (b) + (x);        \
        (d) = _Rotr64((d) ^ (a), 32); \
        (c) = (c) + (d);              \
        (b) = _Rotr64((b) ^ (c), 24); \
        (a) = (a) + (b) + (y);        \
        (d) = _Rotr64((d) ^ (a), 16); \
        (c) = (c) + (d);              \
        (b) = _Rotr64((b) ^ (c), 63); \
    } while (0)

    for (DInt32 r = 0; r < 12; r++)
    {
        const DByte* s = SIGMA[r];
        BLAKE2B_G(v[0], v[4], v[8], v[12], m[s[0]], m[s[1]]);
        BLAKE2B_G(v[1], v[5], v[9], v[13], m[s[2]], m[s[3]]);
        BLAKE2B_G(v[2], v[6], v[10], v[14], m[s[4]], m[s[5]]);
        BLAKE2B_G(v[3], v[7], v[11], v[15], m[s[6]], m[s[7]]);
        BLAKE2B_G(v[0], v[5], v[10], v[15], m[s[8]], m[s[9]]);
        BLAKE2B_G(v[1], v[6], v[11], v[12], m[s[10]], m[s[11]]);
        BLAKE2B_G(v[2], v[7], v[8], v[13], m[s[12]], m[s[13]]);
        BLAKE2B_G(v[3], v[4], v[9], v[14], m[s[14]], m[s[15]]);
    }

#undef BLAKE2B_G

    for (DInt32 i = 0; i < 8; i++)
        h[i] ^= v[i] ^ v[i + 8];

    DSecureZero(v, sizeof(v));
    DSecureZero(m, sizeof(m));
}

DBool DBlake2b::InitParams(Ctx* ctx, DInt32 outLen, const DByte* key, DInt32 keyLen,
                           const DByte salt[DBLAKE2B_SALT_SIZE], const DByte personal[DBLAKE2B_PERSONAL_SIZE])
{
    if (ctx == NULL) return false;
    if (outLen < 1 || outLen > DBLAKE2B_OUTLEN_MAX || keyLen < 0 || keyLen > DBLAKE2B_KEY_MAX ||
        (key == NULL && keyLen != 0))
    {
        DSecureZero(ctx, sizeof(*ctx));
        ctx->finalized = true;
        return false;
    }

    for (DInt32 i = 0; i < 8; i++)
        ctx->h[i] = IV[i];

    // RFC 7693 §2.5 Parameter Block:
    //   P[0] = 0x0101kknn (fanout=1, depth=1, key_length=kk, digest_length=nn)
    //   P[4..5] = 16B salt (LE64 × 2)
    //   P[6..7] = 16B personalization (LE64 × 2)
    const DUInt64 param0 = 0x01010000ULL ^ ((DUInt64)keyLen << 8) ^ (DUInt64)outLen;
    ctx->h[0] ^= param0;
    if (salt != NULL)
    {
        ctx->h[4] ^= DByteOrder::LoadLE64(salt + 0);
        ctx->h[5] ^= DByteOrder::LoadLE64(salt + 8);
    }
    if (personal != NULL)
    {
        ctx->h[6] ^= DByteOrder::LoadLE64(personal + 0);
        ctx->h[7] ^= DByteOrder::LoadLE64(personal + 8);
    }

    ctx->t[0] = 0;
    ctx->t[1] = 0;
    ctx->f[0] = 0;
    ctx->f[1] = 0;
    ctx->buflen = 0;
    ctx->outlen = outLen;
    ctx->finalized = false;
    DMemZero(ctx->buf, DBLAKE2B_BLOCK_SIZE);

    if (keyLen > 0)
    {
        DByte block[DBLAKE2B_BLOCK_SIZE];
        DMemZero(block, DBLAKE2B_BLOCK_SIZE);
        DStdLib::memcpy(block, key, (DSizeT)keyLen);
        UpdateSpan(ctx, block, DBLAKE2B_BLOCK_SIZE);
        DSecureZero(block, sizeof(block));
    }
    return true;
}

DBool DBlake2b::InitKey(Ctx* ctx, DInt32 outLen, const DByte* key, DInt32 keyLen)
{
    return InitParams(ctx, outLen, key, keyLen, NULL, NULL);
}

DBool DBlake2b::Init(Ctx* ctx, DInt32 outLen)
{
    return InitParams(ctx, outLen, NULL, 0, NULL, NULL);
}

DVoid DBlake2b::UpdateSpan(Ctx* ctx, const DByte* input, DSizeT len)
{
    if (ctx == NULL || ctx->finalized || input == NULL || len == 0) return;
    if (ctx->buflen < 0 || ctx->buflen > DBLAKE2B_BLOCK_SIZE) ctx->buflen = 0;

    // BLAKE2 never compresses the final block until Final(): compress only while strictly > 128 bytes remain.
    if (ctx->buflen > 0)
    {
        const DSizeT fill = (DSizeT)(DBLAKE2B_BLOCK_SIZE - ctx->buflen);
        if (len > fill)
        {
            if (fill > 0)
            {
                DStdLib::memcpy(ctx->buf + ctx->buflen, input, fill);
                input += fill;
                len -= fill;
            }
            _IncCounter(ctx->t, DBLAKE2B_BLOCK_SIZE);
            _DispatchCompress(ctx->h, ctx->buf, ctx->t, ctx->f);
            ctx->buflen = 0;
        }
    }

    // Zero-copy direct compression of interior full blocks when buffer is empty.
    while (len > (DSizeT)DBLAKE2B_BLOCK_SIZE)
    {
        _IncCounter(ctx->t, DBLAKE2B_BLOCK_SIZE);
        _DispatchCompress(ctx->h, input, ctx->t, ctx->f);
        input += DBLAKE2B_BLOCK_SIZE;
        len -= DBLAKE2B_BLOCK_SIZE;
    }

    if (len > 0)
    {
        DStdLib::memcpy(ctx->buf + ctx->buflen, input, len);
        ctx->buflen += (DInt32)len;
    }
}

DVoid DBlake2b::Update(Ctx* ctx, const DByte* input, DInt32 len)
{
    if (len <= 0) return;
    UpdateSpan(ctx, input, (DSizeT)len);
}

DVoid DBlake2b::Final(Ctx* ctx, DByte* out)
{
    if (out == NULL || ctx == NULL) return;
    if (ctx->finalized || ctx->outlen < 1 || ctx->outlen > DBLAKE2B_OUTLEN_MAX)
    {
        if (ctx->outlen >= 1 && ctx->outlen <= DBLAKE2B_OUTLEN_MAX) DSecureZero(out, (DSizeT)ctx->outlen);
        return;
    }
    if (ctx->buflen < 0 || ctx->buflen > DBLAKE2B_BLOCK_SIZE) ctx->buflen = 0;

    _IncCounter(ctx->t, (DUInt64)ctx->buflen);
    if (ctx->buflen < DBLAKE2B_BLOCK_SIZE)
        DMemZero(ctx->buf + ctx->buflen, (DSizeT)(DBLAKE2B_BLOCK_SIZE - ctx->buflen));

    ctx->f[0] = 0xFFFFFFFFFFFFFFFFULL;
    _DispatchCompress(ctx->h, ctx->buf, ctx->t, ctx->f);

    DByte hashbuf[64];
    for (DInt32 i = 0; i < 8; i++)
        DByteOrder::StoreLE64(hashbuf + i * 8, ctx->h[i]);

    const DInt32 savedOutLen = ctx->outlen;
    DStdLib::memcpy(out, hashbuf, (DSizeT)savedOutLen);

    DSecureZero(hashbuf, sizeof(hashbuf));
    DSecureZero(ctx, sizeof(*ctx));
    ctx->outlen = savedOutLen;
    ctx->finalized = true;
}

DBool DBlake2b::HashSpan(const DByte* key, DSizeT keyLen, const DByte* input, DSizeT inputLen, DByte* out,
                         DInt32 outLen)
{
    if (out == NULL || outLen < 1 || outLen > DBLAKE2B_OUTLEN_MAX) return false;
    if (keyLen > (DSizeT)DBLAKE2B_KEY_MAX || (key == NULL && keyLen != 0) || (input == NULL && inputLen > 0))
    {
        DSecureZero(out, (DSizeT)outLen);
        return false;
    }

    Ctx ctx;
    if (!InitParams(&ctx, outLen, key, (DInt32)keyLen, NULL, NULL))
    {
        DSecureZero(out, (DSizeT)outLen);
        DSecureZero(&ctx, sizeof(ctx));
        return false;
    }
    if (input != NULL && inputLen > 0)
    {
        UpdateSpan(&ctx, input, inputLen);
    }
    Final(&ctx, out);
    DSecureZero(&ctx, sizeof(ctx));
    return true;
}

DBool DBlake2b::Hash(const DByte* key, DInt32 keyLen, const DByte* input, DInt32 inputLen, DByte* out, DInt32 outLen)
{
    if (out == NULL || outLen < 1 || outLen > DBLAKE2B_OUTLEN_MAX) return false;
    if (keyLen < 0 || keyLen > DBLAKE2B_KEY_MAX || (key == NULL && keyLen != 0) || inputLen < 0 ||
        (input == NULL && inputLen > 0))
    {
        DSecureZero(out, (DSizeT)outLen);
        return false;
    }
    return HashSpan(key, (DSizeT)keyLen, input, (DSizeT)inputLen, out, outLen);
}

DBool DBlake2b::HashParams(const DByte* key, DInt32 keyLen, const DByte salt[DBLAKE2B_SALT_SIZE],
                           const DByte personal[DBLAKE2B_PERSONAL_SIZE], const DByte* input, DInt32 inputLen,
                           DByte* out, DInt32 outLen)
{
    if (out == NULL || outLen < 1 || outLen > DBLAKE2B_OUTLEN_MAX) return false;
    if (inputLen < 0 || (input == NULL && inputLen > 0))
    {
        DSecureZero(out, (DSizeT)outLen);
        return false;
    }
    Ctx ctx;
    if (!InitParams(&ctx, outLen, key, keyLen, salt, personal))
    {
        DSecureZero(out, (DSizeT)outLen);
        DSecureZero(&ctx, sizeof(ctx));
        return false;
    }
    if (input != NULL && inputLen > 0)
    {
        UpdateSpan(&ctx, input, (DSizeT)inputLen);
    }
    Final(&ctx, out);
    DSecureZero(&ctx, sizeof(ctx));
    return true;
}

DBool DBlake2b::VerifyMAC(const DByte* key, DInt32 keyLen, const DByte* input, DInt32 inputLen, const DByte* expected,
                          DInt32 tagLen)
{
    if (key == NULL || keyLen < 1 || keyLen > DBLAKE2B_KEY_MAX || expected == NULL || tagLen < 1 ||
        tagLen > DBLAKE2B_OUTLEN_MAX || inputLen < 0 || (input == NULL && inputLen > 0))
    {
        return false;
    }
    DByte computed[DBLAKE2B_OUTLEN_MAX];
    if (!Hash(key, keyLen, input, inputLen, computed, tagLen))
    {
        DSecureZero(computed, sizeof(computed));
        return false;
    }
    const DBool ok = DSecureCompare::Equal(computed, expected, tagLen);
    DSecureZero(computed, sizeof(computed));
    return ok;
}

DVoid DBlake2b::Cleanup(Ctx* ctx)
{
    if (ctx == NULL) return;
    DSecureZero(ctx, sizeof(*ctx));
    ctx->finalized = true;
}

DBuffer DBlake2b::Hash(const DBuffer& input, DInt32 outLen)
{
    if (outLen < 1 || outLen > DBLAKE2B_OUTLEN_MAX) return DBuffer();
    DBuffer out((DUInt32)outLen);
    if (out.GetSize() != (DUInt32)outLen) return DBuffer();
    if (!HashSpan(NULL, 0, (const DByte*)input.GetBuf(), (DSizeT)input.GetSize(), out.GetBuf(), outLen))
        return DBuffer();
    return out;
}

DBuffer DBlake2b::KeyedHash(const DBuffer& key, const DBuffer& input, DInt32 outLen)
{
    if (outLen < 1 || outLen > DBLAKE2B_OUTLEN_MAX) return DBuffer();
    DBuffer out((DUInt32)outLen);
    if (out.GetSize() != (DUInt32)outLen) return DBuffer();
    if (!HashSpan((const DByte*)key.GetBuf(), (DSizeT)key.GetSize(), (const DByte*)input.GetBuf(),
                  (DSizeT)input.GetSize(), out.GetBuf(), outLen))
        return DBuffer();
    return out;
}

DBuffer DBlake2b::MAC(const DBuffer& key, const DBuffer& input, DInt32 outLen)
{
    return KeyedHash(key, input, outLen);
}

DBool DBlake2b::VerifyMAC(const DBuffer& key, const DBuffer& input, const DBuffer& expectedTag)
{
    const DUInt32 kLen = key.GetSize();
    const DUInt32 tLen = expectedTag.GetSize();
    if (kLen < 1 || kLen > DBLAKE2B_KEY_MAX || tLen < 1 || tLen > DBLAKE2B_OUTLEN_MAX) return false;

    DByte computed[DBLAKE2B_OUTLEN_MAX];
    if (!HashSpan((const DByte*)key.GetBuf(), (DSizeT)kLen, (const DByte*)input.GetBuf(), (DSizeT)input.GetSize(),
                  computed, (DInt32)tLen))
    {
        DSecureZero(computed, sizeof(computed));
        return false;
    }
    const DBool ok = DSecureCompare::Equal(computed, expectedTag.GetBuf(), (DInt32)tLen);
    DSecureZero(computed, sizeof(computed));
    return ok;
}
