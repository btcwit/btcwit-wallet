//
//  DAESGCM.cpp
//
//  AES-GCM AEAD (NIST SP 800-38D): single-expansion GCTR + PCLMULQDQ / PMULL /
//  constant-time Karatsuba GHASH + variable-length IV + streaming Ctx.
//

#include "DAESGCM.h"
#include "DAESNI.h"
#include "DCPUFeature.h"
#include "DGHASHNI.h"
#include "DGHASHARM.h"
#include "DSecureCompare.h"
#include "Base/DStdLib.h"
#include "Base/DByteOrder.h"

namespace
{

// Maximum GCM plaintext/ciphertext bytes per invocation: 2^39 - 256 bits = 2^36 - 32 bytes.
static const DUInt64 kGcmMaxDataBytes = ((1ULL << 36) - 32ULL);

static inline DUInt64 rbit8_u64(DUInt64 v)
{
    v = ((v >> 4) & 0x0F0F0F0F0F0F0F0FULL) | ((v & 0x0F0F0F0F0F0F0F0FULL) << 4);
    v = ((v >> 2) & 0x3333333333333333ULL) | ((v & 0x3333333333333333ULL) << 2);
    v = ((v >> 1) & 0x5555555555555555ULL) | ((v & 0x5555555555555555ULL) << 1);
    return v;
}

static inline DUInt64 bmul32_ct(DUInt32 x, DUInt32 y)
{
    const DUInt64 m = 0x11111111ULL;
    const DUInt64 m64 = 0x1111111111111111ULL;
    DUInt64 x0 = (DUInt64)x & m;
    DUInt64 x1 = ((DUInt64)x >> 1) & m;
    DUInt64 x2 = ((DUInt64)x >> 2) & m;
    DUInt64 x3 = ((DUInt64)x >> 3) & m;
    DUInt64 y0 = (DUInt64)y & m;
    DUInt64 y1 = ((DUInt64)y >> 1) & m;
    DUInt64 y2 = ((DUInt64)y >> 2) & m;
    DUInt64 y3 = ((DUInt64)y >> 3) & m;

    DUInt64 z0 = ((x0 * y0) ^ (((x1 * y3) ^ (x2 * y2) ^ (x3 * y1)) << 4)) & m64;
    DUInt64 z1 = ((x0 * y1) ^ (x1 * y0) ^ (((x2 * y3) ^ (x3 * y2)) << 4)) & m64;
    DUInt64 z2 = ((x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ ((x3 * y3) << 4)) & m64;
    DUInt64 z3 = ((x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0)) & m64;
    return z0 | (z1 << 1) | (z2 << 2) | (z3 << 3);
}

static inline DVoid bmul64_ct(DUInt64 x, DUInt64 y, DUInt64& lo, DUInt64& hi)
{
    DUInt32 xl = (DUInt32)x, xh = (DUInt32)(x >> 32);
    DUInt32 yl = (DUInt32)y, yh = (DUInt32)(y >> 32);
    DUInt64 p0 = bmul32_ct(xl, yl);
    DUInt64 p1 = bmul32_ct(xh, yh);
    DUInt64 pm = bmul32_ct(xl ^ xh, yl ^ yh) ^ p0 ^ p1;
    lo = p0 ^ (pm << 32);
    hi = p1 ^ (pm >> 32);
}

// Constant-time software GF(2^128) multiply in NIST SP 800-38D bit-reflected byte order.
static DVoid Gf128MulSwCT(const DByte x[16], const DByte y[16], DByte z[16])
{
    DUInt64 a0 = rbit8_u64(DByteOrder::LoadLE64(x));
    DUInt64 a1 = rbit8_u64(DByteOrder::LoadLE64(x + 8));
    DUInt64 b0 = rbit8_u64(DByteOrder::LoadLE64(y));
    DUInt64 b1 = rbit8_u64(DByteOrder::LoadLE64(y + 8));

    DUInt64 l0, l1, h0, h1, m0, m1;
    bmul64_ct(a0, b0, l0, l1);
    bmul64_ct(a1, b1, h0, h1);
    bmul64_ct(a0 ^ a1, b0 ^ b1, m0, m1);
    m0 ^= l0 ^ h0;
    m1 ^= l1 ^ h1;
    l1 ^= m0;
    h0 ^= m1;

    l1 ^= (h1 << 7) ^ (h1 << 2) ^ (h1 << 1) ^ h1;
    h0 ^= (h1 >> 57) ^ (h1 >> 62) ^ (h1 >> 63);
    l0 ^= (h0 << 7) ^ (h0 << 2) ^ (h0 << 1) ^ h0;
    l1 ^= (h0 >> 57) ^ (h0 >> 62) ^ (h0 >> 63);

    DByteOrder::StoreLE64(z, rbit8_u64(l0));
    DByteOrder::StoreLE64(z + 8, rbit8_u64(l1));
    DSecureZero(&a0, sizeof(a0));
    DSecureZero(&a1, sizeof(a1));
    DSecureZero(&b0, sizeof(b0));
    DSecureZero(&b1, sizeof(b1));
}

static DInt32 SelectGhashBackend(const DByte H[16], DByte hPows[64])
{
    if (DCPUFeature::HasPCLMULQDQ())
    {
        DGHASHNI::PrecomputeH4(H, hPows);
        return 1;
    }
    if (DCPUFeature::HasARMPMULL())
    {
        DGHASHARM::PrecomputeH4(H, hPows);
        return 2;
    }
    DStdLib::memset(hPows, 0, 64);
    return 0;
}

static DVoid GhashBlocksDispatch(DByte Y[16], const DByte H[16], const DByte hPows[64], DInt32 backend,
                                 const DByte* blocks, DInt32 numBlocks)
{
    if (numBlocks <= 0) return;
    if (backend == 1)
    {
        DGHASHNI::GhashBlocks(Y, hPows, blocks, numBlocks);
        return;
    }
    if (backend == 2)
    {
        DGHASHARM::GhashBlocks(Y, hPows, blocks, numBlocks);
        return;
    }
    for (DInt32 b = 0; b < numBlocks; b++)
    {
        const DByte* blk = blocks + (DSizeT)b * 16;
        for (DInt32 i = 0; i < 16; i++)
            Y[i] ^= blk[i];
        Gf128MulSwCT(Y, H, Y);
    }
}

static DVoid GhashUpdatePadded(DByte Y[16], const DByte H[16], const DByte hPows[64], DInt32 backend, const DByte* data,
                               DInt32 len)
{
    if (data == NULL || len <= 0) return;
    const DInt32 fullBlocks = len / 16;
    if (fullBlocks > 0)
    {
        GhashBlocksDispatch(Y, H, hPows, backend, data, fullBlocks);
    }
    const DInt32 rem = len - fullBlocks * 16;
    if (rem > 0)
    {
        DByte tail[16] = { 0 };
        DMemCopy(tail, (DSizeT)rem, data + (DSizeT)fullBlocks * 16, (DSizeT)rem);
        GhashBlocksDispatch(Y, H, hPows, backend, tail, 1);
        DSecureZero(tail, sizeof(tail));
    }
}

static DVoid DeriveJ0(const DByte* iv, DInt32 ivLen, const DByte H[16], const DByte hPows[64], DInt32 backend,
                      DByte J0[16])
{
    DStdLib::memset(J0, 0, 16);
    if (ivLen == 12)
    {
        DMemCopy(J0, 12, iv, 12);
        J0[15] = 1;
    }
    else
    {
        GhashUpdatePadded(J0, H, hPows, backend, iv, ivLen);
        DByte lenBlk[16] = { 0 };
        DByteOrder::StoreBE64(lenBlk + 8, (DUInt64)(DUInt32)ivLen * 8ULL);
        GhashBlocksDispatch(J0, H, hPows, backend, lenBlk, 1);
        DSecureZero(lenBlk, sizeof(lenBlk));
    }
}

static inline DVoid IncCounter32(DByte block[16])
{
    DByteOrder::StoreBE32(block + 12, DByteOrder::LoadBE32(block + 12) + 1u);
}

static DBool HasInvalidSealOverlap(const DByte* ct, DInt32 ptLen, const DByte* pt, const DByte* key, DInt32 keyLen,
                                   const DByte* iv, DInt32 ivLen, const DByte* aad, DInt32 aadLen, const DByte* tag)
{
    if (ptLen <= 0 || ct == NULL) return false;
    const DSizeT n = (DSizeT)ptLen;
    if (pt != NULL && DSecureCompare::BuffersPartialOverlap(ct, pt, n)) return true;
    if (key != NULL && DSecureCompare::BuffersOverlap(ct, n, key, (DSizeT)keyLen)) return true;
    if (iv != NULL && ivLen > 0 && DSecureCompare::BuffersOverlap(ct, n, iv, (DSizeT)ivLen)) return true;
    if (aad != NULL && aadLen > 0 && DSecureCompare::BuffersOverlap(ct, n, aad, (DSizeT)aadLen)) return true;
    if (tag != NULL && DSecureCompare::BuffersOverlap(ct, n, tag, AESGCM_TAG_SIZE)) return true;
    return false;
}

static DBool HasInvalidOpenOverlap(const DByte* pt, DInt32 ctLen, const DByte* ct, const DByte* key, DInt32 keyLen,
                                   const DByte* iv, DInt32 ivLen, const DByte* aad, DInt32 aadLen, const DByte* tag)
{
    if (ctLen <= 0 || pt == NULL) return false;
    const DSizeT n = (DSizeT)ctLen;
    if (ct != NULL && DSecureCompare::BuffersPartialOverlap(pt, ct, n)) return true;
    if (key != NULL && DSecureCompare::BuffersOverlap(pt, n, key, (DSizeT)keyLen)) return true;
    if (iv != NULL && ivLen > 0 && DSecureCompare::BuffersOverlap(pt, n, iv, (DSizeT)ivLen)) return true;
    if (aad != NULL && aadLen > 0 && DSecureCompare::BuffersOverlap(pt, n, aad, (DSizeT)aadLen)) return true;
    if (tag != NULL && DSecureCompare::BuffersOverlap(pt, n, tag, AESGCM_TAG_SIZE)) return true;
    return false;
}

static DBool SealVarIVCore(const DByte* key, DInt32 keyLen, const DByte* iv, DInt32 ivLen, const DByte* aad,
                           DInt32 aadLen, const DByte* pt, DInt32 ptLen, DByte* ct, DByte tag[16])
{
    if (tag == NULL) return false;
    if (key == NULL || iv == NULL || ivLen <= 0 || aadLen < 0 || ptLen < 0 || (aadLen > 0 && aad == NULL) ||
        (ptLen > 0 && (pt == NULL || ct == NULL)))
    {
        DStdLib::memset(tag, 0, 16);
        return false;
    }
    if (HasInvalidSealOverlap(ct, ptLen, pt, key, keyLen, iv, ivLen, aad, aadLen, tag))
    {
        DStdLib::memset(tag, 0, 16);
        return false;
    }

    if (ivLen == 12 && (keyLen == 16 || keyLen == 24 || keyLen == 32) && DCPUFeature::HasAESNI() &&
        DCPUFeature::HasPCLMULQDQ() && DCPUFeature::HasSSSE3())
    {
        DAESNI::GCM_Seal_Stitched(key, keyLen, iv, aad, aadLen, pt, ptLen, ct, tag);
        return true;
    }

    // Expand AES key ONCE per Seal
    DSymCrypt::AESKey ks;
    if (!ks.InitEncrypt(key, keyLen))
    {
        DStdLib::memset(tag, 0, 16);
        return false;
    }

    DByte H[16] = { 0 };
    ks.EncryptBlock(H, H);

    DByte hPows[64];
    const DInt32 backend = SelectGhashBackend(H, hPows);

    DByte J0[16];
    DeriveJ0(iv, ivLen, H, hPows, backend, J0);

    if (ptLen > 0)
    {
        DByte ctr0[16];
        DMemCopy(ctr0, 16, J0, 16);
        IncCounter32(ctr0);
        ks.EncryptCTR32(ctr0, pt, ptLen, ct);
        DSecureZero(ctr0, sizeof(ctr0));
    }

    DByte Y[16] = { 0 };
    GhashUpdatePadded(Y, H, hPows, backend, aad, aadLen);
    GhashUpdatePadded(Y, H, hPows, backend, ct, ptLen);
    DByte lenBlk[16];
    DByteOrder::StoreBE64(lenBlk, (DUInt64)(DUInt32)aadLen * 8ULL);
    DByteOrder::StoreBE64(lenBlk + 8, (DUInt64)(DUInt32)ptLen * 8ULL);
    GhashBlocksDispatch(Y, H, hPows, backend, lenBlk, 1);

    DByte EJ0[16];
    ks.EncryptBlock(J0, EJ0);
    for (DInt32 i = 0; i < 16; i++)
        tag[i] = (DByte)(EJ0[i] ^ Y[i]);

    DSecureZero(H, sizeof(H));
    DSecureZero(hPows, sizeof(hPows));
    DSecureZero(J0, sizeof(J0));
    DSecureZero(Y, sizeof(Y));
    DSecureZero(lenBlk, sizeof(lenBlk));
    DSecureZero(EJ0, sizeof(EJ0));
    ks.Cleanup();
    return true;
}

static DBool OpenVarIVCore(const DByte* key, DInt32 keyLen, const DByte* iv, DInt32 ivLen, const DByte* aad,
                           DInt32 aadLen, const DByte* ct, DInt32 ctLen, const DByte tag[16], DByte* pt)
{
    if (key == NULL || iv == NULL || ivLen <= 0 || tag == NULL || aadLen < 0 || ctLen < 0 ||
        (aadLen > 0 && aad == NULL) || (ctLen > 0 && (ct == NULL || pt == NULL)))
    {
        if (pt != NULL && ctLen > 0) DSecureZero(pt, (DSizeT)ctLen);
        return false;
    }
    if (HasInvalidOpenOverlap(pt, ctLen, ct, key, keyLen, iv, ivLen, aad, aadLen, tag))
    {
        if (pt != NULL && ctLen > 0 &&
            (ct == NULL || !DSecureCompare::BuffersOverlap(pt, (DSizeT)ctLen, ct, (DSizeT)ctLen)))
            DSecureZero(pt, (DSizeT)ctLen);
        return false;
    }

    if (ivLen == 12 && (keyLen == 16 || keyLen == 24 || keyLen == 32) && DCPUFeature::HasAESNI() &&
        DCPUFeature::HasPCLMULQDQ() && DCPUFeature::HasSSSE3())
    {
        return DAESNI::GCM_Open_Stitched(key, keyLen, iv, aad, aadLen, ct, ctLen, tag, pt);
    }

    // Expand AES key ONCE per Open
    DSymCrypt::AESKey ks;
    if (!ks.InitEncrypt(key, keyLen))
    {
        if (pt != NULL && ctLen > 0) DSecureZero(pt, (DSizeT)ctLen);
        return false;
    }

    DByte H[16] = { 0 };
    ks.EncryptBlock(H, H);

    DByte hPows[64];
    const DInt32 backend = SelectGhashBackend(H, hPows);

    DByte J0[16];
    DeriveJ0(iv, ivLen, H, hPows, backend, J0);

    // Verify GHASH authentication tag BEFORE touching pt (safe for in-place pt == ct!)
    DByte Y[16] = { 0 };
    GhashUpdatePadded(Y, H, hPows, backend, aad, aadLen);
    GhashUpdatePadded(Y, H, hPows, backend, ct, ctLen);
    DByte lenBlk[16];
    DByteOrder::StoreBE64(lenBlk, (DUInt64)(DUInt32)aadLen * 8ULL);
    DByteOrder::StoreBE64(lenBlk + 8, (DUInt64)(DUInt32)ctLen * 8ULL);
    GhashBlocksDispatch(Y, H, hPows, backend, lenBlk, 1);

    DByte expected[16];
    ks.EncryptBlock(J0, expected);
    for (DInt32 i = 0; i < 16; i++)
        expected[i] ^= Y[i];

    const DBool ok = DSecureCompare::Equal(expected, tag, 16);
    DSecureZero(H, sizeof(H));
    DSecureZero(hPows, sizeof(hPows));
    DSecureZero(Y, sizeof(Y));
    DSecureZero(lenBlk, sizeof(lenBlk));
    DSecureZero(expected, sizeof(expected));

    if (!ok)
    {
        DSecureZero(J0, sizeof(J0));
        ks.Cleanup();
        if (pt != NULL && ctLen > 0) DSecureZero(pt, (DSizeT)ctLen);
        return false;
    }

    if (ctLen > 0)
    {
        DByte ctr0[16];
        DMemCopy(ctr0, 16, J0, 16);
        IncCounter32(ctr0);
        ks.EncryptCTR32(ctr0, ct, ctLen, pt);
        DSecureZero(ctr0, sizeof(ctr0));
    }

    DSecureZero(J0, sizeof(J0));
    ks.Cleanup();
    return true;
}

static DVoid FlushAadPartial(DAESGCM::Ctx* c)
{
    if (c->aadPartialLen > 0)
    {
        DStdLib::memset(c->aadPartial + c->aadPartialLen, 0, (DSizeT)(16 - c->aadPartialLen));
        GhashBlocksDispatch(c->Y, c->H, c->hPows, c->ghashBackend, c->aadPartial, 1);
        DSecureZero(c->aadPartial, sizeof(c->aadPartial));
        c->aadPartialLen = 0;
    }
}

static DVoid FeedGhashStreaming(DByte Y[16], const DByte H[16], const DByte hPows[64], DInt32 backend,
                                DByte partial[16], DInt32* partialLen, const DByte* data, DInt32 len)
{
    DInt32 pos = 0;
    if (*partialLen > 0)
    {
        DInt32 take = 16 - *partialLen;
        if (take > len) take = len;
        DMemCopy(partial + *partialLen, (DSizeT)take, data, (DSizeT)take);
        *partialLen += take;
        pos += take;
        if (*partialLen == 16)
        {
            GhashBlocksDispatch(Y, H, hPows, backend, partial, 1);
            *partialLen = 0;
        }
    }
    const DInt32 fullBlocks = (len - pos) / 16;
    if (fullBlocks > 0)
    {
        GhashBlocksDispatch(Y, H, hPows, backend, data + pos, fullBlocks);
        pos += fullBlocks * 16;
    }
    if (pos < len)
    {
        const DInt32 rem = len - pos;
        DMemCopy(partial, (DSizeT)rem, data + pos, (DSizeT)rem);
        *partialLen = rem;
    }
}

static DVoid StreamGctr(DAESGCM::Ctx* c, const DByte* in, DInt32 len, DByte* out)
{
    DInt32 pos = 0;
    while (c->ksUsed < 16 && pos < len)
    {
        out[pos] = (DByte)(in[pos] ^ c->ksBuf[c->ksUsed]);
        c->ksBuf[c->ksUsed] = 0;
        c->ksUsed++;
        pos++;
    }
    const DInt32 fullBytes = ((len - pos) / 16) * 16;
    if (fullBytes > 0)
    {
        // EncryptCTR32 advances c->counter in place by fullBytes / 16 blocks.
        c->ks.EncryptCTR32(c->counter, in + pos, fullBytes, out + pos);
        pos += fullBytes;
    }
    if (pos < len)
    {
        c->ks.EncryptBlock(c->counter, c->ksBuf);
        IncCounter32(c->counter);
        c->ksUsed = 0;
        while (pos < len)
        {
            out[pos] = (DByte)(in[pos] ^ c->ksBuf[c->ksUsed]);
            c->ksBuf[c->ksUsed] = 0;
            c->ksUsed++;
            pos++;
        }
    }
}

}  // namespace

// ============================================================================
// DAESGCM::Ctx Streaming Implementation
// ============================================================================

DAESGCM::Ctx::Ctx()
    : totalAadBytes(0),
      totalDataBytes(0),
      ksUsed(16),
      aadPartialLen(0),
      ctPartialLen(0),
      ghashBackend(0),
      mode(0),
      initialized(false)
{
    DStdLib::memset(H, 0, sizeof(H));
    DStdLib::memset(Y, 0, sizeof(Y));
    DStdLib::memset(hPows, 0, sizeof(hPows));
    DStdLib::memset(J0, 0, sizeof(J0));
    DStdLib::memset(counter, 0, sizeof(counter));
    DStdLib::memset(ksBuf, 0, sizeof(ksBuf));
    DStdLib::memset(aadPartial, 0, sizeof(aadPartial));
    DStdLib::memset(ctPartial, 0, sizeof(ctPartial));
}

DAESGCM::Ctx::~Ctx()
{
    Cleanup();
}

DVoid DAESGCM::Ctx::Cleanup()
{
    ks.Cleanup();
    DSecureZero(H, sizeof(H));
    DSecureZero(Y, sizeof(Y));
    DSecureZero(hPows, sizeof(hPows));
    DSecureZero(J0, sizeof(J0));
    DSecureZero(counter, sizeof(counter));
    DSecureZero(ksBuf, sizeof(ksBuf));
    DSecureZero(aadPartial, sizeof(aadPartial));
    DSecureZero(ctPartial, sizeof(ctPartial));
    totalAadBytes = 0;
    totalDataBytes = 0;
    ksUsed = 16;
    aadPartialLen = 0;
    ctPartialLen = 0;
    ghashBackend = 0;
    mode = 0;
    initialized = false;
}

DBool DAESGCM::Ctx::Init(const DByte* key, DInt32 keyLen, const DByte* iv, DInt32 ivLen)
{
    Cleanup();
    if (key == NULL || iv == NULL || ivLen <= 0) return false;
    if (!ks.InitEncrypt(key, keyLen)) return false;

    DStdLib::memset(H, 0, 16);
    ks.EncryptBlock(H, H);
    ghashBackend = SelectGhashBackend(H, hPows);
    DeriveJ0(iv, ivLen, H, hPows, ghashBackend, J0);
    DMemCopy(counter, 16, J0, 16);
    IncCounter32(counter);
    ksUsed = 16;
    mode = 0;
    initialized = true;
    return true;
}

DBool DAESGCM::Ctx::UpdateAAD(const DByte* aad, DInt32 aadLen)
{
    if (!initialized || mode != 0 || aadLen < 0 || (aadLen > 0 && aad == NULL)) return false;
    if (aadLen == 0) return true;
    totalAadBytes += (DUInt64)(DUInt32)aadLen;
    FeedGhashStreaming(Y, H, hPows, ghashBackend, aadPartial, &aadPartialLen, aad, aadLen);
    return true;
}

DBool DAESGCM::Ctx::UpdateEncrypt(const DByte* pt, DInt32 ptLen, DByte* ct)
{
    if (!initialized || (mode != 0 && mode != 1) || ptLen < 0 || (ptLen > 0 && (pt == NULL || ct == NULL)))
        return false;
    if (mode == 0)
    {
        FlushAadPartial(this);
        mode = 1;
    }
    if (ptLen == 0) return true;
    if (DSecureCompare::BuffersPartialOverlap(ct, pt, (DSizeT)ptLen)) return false;
    if (totalDataBytes + (DUInt64)(DUInt32)ptLen > kGcmMaxDataBytes) return false;

    totalDataBytes += (DUInt64)(DUInt32)ptLen;
    StreamGctr(this, pt, ptLen, ct);
    FeedGhashStreaming(Y, H, hPows, ghashBackend, ctPartial, &ctPartialLen, ct, ptLen);
    return true;
}

DBool DAESGCM::Ctx::UpdateDecrypt(const DByte* ct, DInt32 ctLen, DByte* pt)
{
    if (!initialized || (mode != 0 && mode != 2) || ctLen < 0 || (ctLen > 0 && (ct == NULL || pt == NULL)))
        return false;
    if (mode == 0)
    {
        FlushAadPartial(this);
        mode = 2;
    }
    if (ctLen == 0) return true;
    if (DSecureCompare::BuffersPartialOverlap(pt, ct, (DSizeT)ctLen)) return false;
    if (totalDataBytes + (DUInt64)(DUInt32)ctLen > kGcmMaxDataBytes) return false;

    totalDataBytes += (DUInt64)(DUInt32)ctLen;
    // Update GHASH over ciphertext BEFORE decrypting so in-place pt == ct works cleanly!
    FeedGhashStreaming(Y, H, hPows, ghashBackend, ctPartial, &ctPartialLen, ct, ctLen);
    StreamGctr(this, ct, ctLen, pt);
    return true;
}

DBool DAESGCM::Ctx::FinalSeal(DByte tagOut[AESGCM_TAG_SIZE])
{
    if (!initialized || (mode != 0 && mode != 1) || tagOut == NULL) return false;
    FlushAadPartial(this);
    if (ctPartialLen > 0)
    {
        DStdLib::memset(ctPartial + ctPartialLen, 0, (DSizeT)(16 - ctPartialLen));
        GhashBlocksDispatch(Y, H, hPows, ghashBackend, ctPartial, 1);
        DSecureZero(ctPartial, sizeof(ctPartial));
        ctPartialLen = 0;
    }
    DByte lenBlk[16];
    DByteOrder::StoreBE64(lenBlk, totalAadBytes * 8ULL);
    DByteOrder::StoreBE64(lenBlk + 8, totalDataBytes * 8ULL);
    GhashBlocksDispatch(Y, H, hPows, ghashBackend, lenBlk, 1);

    DByte EJ0[16];
    ks.EncryptBlock(J0, EJ0);
    for (DInt32 i = 0; i < 16; i++)
        tagOut[i] = (DByte)(EJ0[i] ^ Y[i]);

    DSecureZero(lenBlk, sizeof(lenBlk));
    DSecureZero(EJ0, sizeof(EJ0));
    Cleanup();
    return true;
}

DBool DAESGCM::Ctx::FinalOpen(const DByte expectedTag[AESGCM_TAG_SIZE])
{
    if (!initialized || (mode != 0 && mode != 2) || expectedTag == NULL)
    {
        Cleanup();
        return false;
    }
    FlushAadPartial(this);
    if (ctPartialLen > 0)
    {
        DStdLib::memset(ctPartial + ctPartialLen, 0, (DSizeT)(16 - ctPartialLen));
        GhashBlocksDispatch(Y, H, hPows, ghashBackend, ctPartial, 1);
        DSecureZero(ctPartial, sizeof(ctPartial));
        ctPartialLen = 0;
    }
    DByte lenBlk[16];
    DByteOrder::StoreBE64(lenBlk, totalAadBytes * 8ULL);
    DByteOrder::StoreBE64(lenBlk + 8, totalDataBytes * 8ULL);
    GhashBlocksDispatch(Y, H, hPows, ghashBackend, lenBlk, 1);

    DByte computed[16];
    ks.EncryptBlock(J0, computed);
    for (DInt32 i = 0; i < 16; i++)
        computed[i] ^= Y[i];

    const DBool ok = DSecureCompare::Equal(computed, expectedTag, 16);
    DSecureZero(lenBlk, sizeof(lenBlk));
    DSecureZero(computed, sizeof(computed));
    Cleanup();
    return ok;
}

// ============================================================================
// One-Shot 12-Byte & Variable-IV Wrappers
// ============================================================================

DVoid DAESGCM::Seal128(const DByte key[16], const DByte nonce[12], const DByte* aad, DInt32 aadLen, const DByte* pt,
                       DInt32 ptLen, DByte* ct, DByte tag[16])
{
    SealVarIVCore(key, 16, nonce, 12, aad, aadLen, pt, ptLen, ct, tag);
}

DBool DAESGCM::Open128(const DByte key[16], const DByte nonce[12], const DByte* aad, DInt32 aadLen, const DByte* ct,
                       DInt32 ctLen, const DByte tag[16], DByte* pt)
{
    return OpenVarIVCore(key, 16, nonce, 12, aad, aadLen, ct, ctLen, tag, pt);
}

DVoid DAESGCM::Seal192(const DByte key[24], const DByte nonce[12], const DByte* aad, DInt32 aadLen, const DByte* pt,
                       DInt32 ptLen, DByte* ct, DByte tag[16])
{
    SealVarIVCore(key, 24, nonce, 12, aad, aadLen, pt, ptLen, ct, tag);
}

DBool DAESGCM::Open192(const DByte key[24], const DByte nonce[12], const DByte* aad, DInt32 aadLen, const DByte* ct,
                       DInt32 ctLen, const DByte tag[16], DByte* pt)
{
    return OpenVarIVCore(key, 24, nonce, 12, aad, aadLen, ct, ctLen, tag, pt);
}

DVoid DAESGCM::Seal256(const DByte key[32], const DByte nonce[12], const DByte* aad, DInt32 aadLen, const DByte* pt,
                       DInt32 ptLen, DByte* ct, DByte tag[16])
{
    SealVarIVCore(key, 32, nonce, 12, aad, aadLen, pt, ptLen, ct, tag);
}

DBool DAESGCM::Open256(const DByte key[32], const DByte nonce[12], const DByte* aad, DInt32 aadLen, const DByte* ct,
                       DInt32 ctLen, const DByte tag[16], DByte* pt)
{
    return OpenVarIVCore(key, 32, nonce, 12, aad, aadLen, ct, ctLen, tag, pt);
}

DBool DAESGCM::Seal128_VarIV(const DByte key[16], const DByte* iv, DInt32 ivLen, const DByte* aad, DInt32 aadLen,
                             const DByte* pt, DInt32 ptLen, DByte* ct, DByte tag[16])
{
    return SealVarIVCore(key, 16, iv, ivLen, aad, aadLen, pt, ptLen, ct, tag);
}

DBool DAESGCM::Open128_VarIV(const DByte key[16], const DByte* iv, DInt32 ivLen, const DByte* aad, DInt32 aadLen,
                             const DByte* ct, DInt32 ctLen, const DByte tag[16], DByte* pt)
{
    return OpenVarIVCore(key, 16, iv, ivLen, aad, aadLen, ct, ctLen, tag, pt);
}

DBool DAESGCM::Seal192_VarIV(const DByte key[24], const DByte* iv, DInt32 ivLen, const DByte* aad, DInt32 aadLen,
                             const DByte* pt, DInt32 ptLen, DByte* ct, DByte tag[16])
{
    return SealVarIVCore(key, 24, iv, ivLen, aad, aadLen, pt, ptLen, ct, tag);
}

DBool DAESGCM::Open192_VarIV(const DByte key[24], const DByte* iv, DInt32 ivLen, const DByte* aad, DInt32 aadLen,
                             const DByte* ct, DInt32 ctLen, const DByte tag[16], DByte* pt)
{
    return OpenVarIVCore(key, 24, iv, ivLen, aad, aadLen, ct, ctLen, tag, pt);
}

DBool DAESGCM::Seal256_VarIV(const DByte key[32], const DByte* iv, DInt32 ivLen, const DByte* aad, DInt32 aadLen,
                             const DByte* pt, DInt32 ptLen, DByte* ct, DByte tag[16])
{
    return SealVarIVCore(key, 32, iv, ivLen, aad, aadLen, pt, ptLen, ct, tag);
}

DBool DAESGCM::Open256_VarIV(const DByte key[32], const DByte* iv, DInt32 ivLen, const DByte* aad, DInt32 aadLen,
                             const DByte* ct, DInt32 ctLen, const DByte tag[16], DByte* pt)
{
    return OpenVarIVCore(key, 32, iv, ivLen, aad, aadLen, ct, ctLen, tag, pt);
}

DBuffer DAESGCM::Seal(const DBuffer& key, const DBuffer& iv, const DBuffer& aad, const DBuffer& pt)
{
    const DUInt32 kLen = key.GetSize();
    if ((kLen != 16 && kLen != 24 && kLen != 32) || iv.GetSize() == 0 || iv.GetSize() > (DUInt32)D_INT_MAX ||
        aad.GetSize() > (DUInt32)D_INT_MAX || pt.GetSize() > (DUInt32)(D_INT_MAX - AESGCM_TAG_SIZE))
        return DBuffer();

    DBuffer out(pt.GetSize() + AESGCM_TAG_SIZE, false);
    if (out.GetSize() != pt.GetSize() + AESGCM_TAG_SIZE) return DBuffer();

    if (!SealVarIVCore(key.GetBuf(), (DInt32)kLen, iv.GetBuf(), (DInt32)iv.GetSize(),
                       aad.GetSize() ? aad.GetBuf() : NULL, (DInt32)aad.GetSize(), pt.GetSize() ? pt.GetBuf() : NULL,
                       (DInt32)pt.GetSize(), pt.GetSize() ? out.GetBuf() : NULL, out.GetBuf() + pt.GetSize()))
    {
        out.SecureWipe();
        return DBuffer();
    }
    return out;
}

DBool DAESGCM::Open(const DBuffer& key, const DBuffer& iv, const DBuffer& aad, const DBuffer& ctAndTag, DBuffer& ptOut)
{
    const DUInt32 kLen = key.GetSize();
    if ((kLen != 16 && kLen != 24 && kLen != 32) || iv.GetSize() == 0 || iv.GetSize() > (DUInt32)D_INT_MAX ||
        aad.GetSize() > (DUInt32)D_INT_MAX || ctAndTag.GetSize() < AESGCM_TAG_SIZE ||
        ctAndTag.GetSize() > (DUInt32)D_INT_MAX)
    {
        ptOut = DBuffer();
        return false;
    }

    const DUInt32 ctLen = ctAndTag.GetSize() - AESGCM_TAG_SIZE;
    DBuffer pt(ctLen);
    if (pt.GetSize() != ctLen)
    {
        ptOut = DBuffer();
        return false;
    }

    if (!OpenVarIVCore(key.GetBuf(), (DInt32)kLen, iv.GetBuf(), (DInt32)iv.GetSize(),
                       aad.GetSize() ? aad.GetBuf() : NULL, (DInt32)aad.GetSize(), ctLen ? ctAndTag.GetBuf() : NULL,
                       (DInt32)ctLen, ctAndTag.GetBuf() + ctLen, ctLen ? pt.GetBuf() : NULL))
    {
        pt.SecureWipe();
        ptOut = DBuffer();
        return false;
    }
    ptOut = static_cast<DBuffer&&>(pt);
    return true;
}
