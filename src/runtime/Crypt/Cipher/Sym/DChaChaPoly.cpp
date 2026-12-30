//
//  DChaChaPoly.cpp
//
//  RFC 8439 §2.8 ChaCha20-Poly1305 AEAD with strict buffer-overlap rejection,
//  RAII Poly1305 state wiping, and fail-closed plaintext zeroing.
//

#include "DChaChaPoly.h"
#include "Crypt/Misc/DSecureCompare.h"
#include "Base/DStdLib.h"
#include "Base/DByteOrder.h"

namespace
{

static DVoid FeedAndPad16(DPoly1305::Ctx* ctx, const DByte* data, DInt32 len)
{
    if (len <= 0) return;
    DPoly1305::Update(ctx, data, len);
    const DInt32 rem = len & 15;
    if (rem != 0)
    {
        static const DByte kZeroPad[16] = { 0 };
        DPoly1305::Update(ctx, kZeroPad, 16 - rem);
    }
}

static DVoid ComputeMacData(DPoly1305::Ctx* ctx, const DByte* aad, DInt32 aadLen, const DByte* ct, DInt32 ctLen)
{
    FeedAndPad16(ctx, aad, aadLen);
    FeedAndPad16(ctx, ct, ctLen);
    DByte lens[16];
    DByteOrder::StoreLE64(lens + 0, (DUInt64)(DUInt32)aadLen);
    DByteOrder::StoreLE64(lens + 8, (DUInt64)(DUInt32)ctLen);
    DPoly1305::Update(ctx, lens, 16);
    DSecureZero(lens, sizeof(lens));
}

static DVoid DeriveMacKey(const DByte key[32], const DByte nonce[12], DByte macKey[32])
{
    DByte block[64];
    DChaCha20::Block(key, nonce, 0, block);
    DMemCopy(macKey, 32, block, 32);
    DSecureZero(block, sizeof(block));
}

}  // namespace

DVoid DChaChaPoly::Seal(const DByte key[CHACHAPOLY_KEY_SIZE], const DByte nonce[CHACHAPOLY_NONCE_SIZE],
                        const DByte* aad, DInt32 aadLen, const DByte* pt, DInt32 ptLen, DByte* ct,
                        DByte tag[CHACHAPOLY_TAG_SIZE])
{
    if (tag == NULL) return;
    if (key == NULL || nonce == NULL || aadLen < 0 || ptLen < 0 || (aadLen > 0 && aad == NULL) ||
        (ptLen > 0 && (pt == NULL || ct == NULL)))
    {
        DStdLib::memset(tag, 0, CHACHAPOLY_TAG_SIZE);
        return;
    }
    if (ptLen > 0)
    {
        const DSizeT n = (DSizeT)ptLen;
        if (DSecureCompare::BuffersPartialOverlap(ct, pt, n) ||
            DSecureCompare::BuffersOverlap(ct, n, key, CHACHAPOLY_KEY_SIZE) ||
            DSecureCompare::BuffersOverlap(ct, n, nonce, CHACHAPOLY_NONCE_SIZE) ||
            (aadLen > 0 && DSecureCompare::BuffersOverlap(ct, n, aad, (DSizeT)aadLen)) ||
            DSecureCompare::BuffersOverlap(ct, n, tag, CHACHAPOLY_TAG_SIZE))
        {
            DStdLib::memset(tag, 0, CHACHAPOLY_TAG_SIZE);
            return;
        }
    }

    DByte macKey[32];
    DeriveMacKey(key, nonce, macKey);

    if (ptLen > 4096)
    {
        // L1D-cache-resident 8KB chunked encrypt + Poly1305 MAC (avoids 2nd DRAM/L2 pass on large payloads)
        DPoly1305::Scope pscope(macKey);
        FeedAndPad16(pscope.Get(), aad, aadLen);
        DInt32 off = 0;
        DUInt32 blkCtr = 1u;
        const DInt32 kChunk = 8192;  // multiple of 512B (ChaCha AVX2) and 64B (Poly1305 AVX2)
        while (off < ptLen)
        {
            DInt32 take = ptLen - off;
            if (take > kChunk) take = kChunk;
            if (!DChaCha20::TryEncrypt(key, nonce, blkCtr, pt + off, take, ct + off))
            {
                DSecureZero(macKey, sizeof(macKey));
                DStdLib::memset(tag, 0, CHACHAPOLY_TAG_SIZE);
                return;
            }
            DPoly1305::Update(pscope.Get(), ct + off, take);
            off += take;
            blkCtr += (DUInt32)(take / 64);
        }
        const DInt32 rem = ptLen & 15;
        if (rem != 0)
        {
            static const DByte kZeroPad[16] = { 0 };
            DPoly1305::Update(pscope.Get(), kZeroPad, 16 - rem);
        }
        DByte lens[16];
        DByteOrder::StoreLE64(lens + 0, (DUInt64)(DUInt32)aadLen);
        DByteOrder::StoreLE64(lens + 8, (DUInt64)(DUInt32)ptLen);
        DPoly1305::Update(pscope.Get(), lens, 16);
        DSecureZero(lens, sizeof(lens));
        DPoly1305::Finish(pscope.Get(), tag);
    }
    else
    {
        if (ptLen > 0)
        {
            if (!DChaCha20::TryEncrypt(key, nonce, 1, pt, ptLen, ct))
            {
                DSecureZero(macKey, sizeof(macKey));
                DStdLib::memset(tag, 0, CHACHAPOLY_TAG_SIZE);
                return;
            }
        }

        {
            DPoly1305::Scope pscope(macKey);
            ComputeMacData(pscope.Get(), aad, aadLen, ct, ptLen);
            DPoly1305::Finish(pscope.Get(), tag);
        }
    }

    DSecureZero(macKey, sizeof(macKey));
}

DBool DChaChaPoly::Open(const DByte key[CHACHAPOLY_KEY_SIZE], const DByte nonce[CHACHAPOLY_NONCE_SIZE],
                        const DByte* aad, DInt32 aadLen, const DByte* ct, DInt32 ctLen,
                        const DByte tag[CHACHAPOLY_TAG_SIZE], DByte* pt)
{
    if (key == NULL || nonce == NULL || tag == NULL || aadLen < 0 || ctLen < 0 || (aadLen > 0 && aad == NULL) ||
        (ctLen > 0 && (ct == NULL || pt == NULL)))
    {
        if (pt != NULL && ctLen > 0) DSecureZero(pt, (DSizeT)ctLen);
        return false;
    }
    if (ctLen > 0)
    {
        const DSizeT n = (DSizeT)ctLen;
        if (DSecureCompare::BuffersPartialOverlap(pt, ct, n) ||
            DSecureCompare::BuffersOverlap(pt, n, key, CHACHAPOLY_KEY_SIZE) ||
            DSecureCompare::BuffersOverlap(pt, n, nonce, CHACHAPOLY_NONCE_SIZE) ||
            (aadLen > 0 && DSecureCompare::BuffersOverlap(pt, n, aad, (DSizeT)aadLen)) ||
            DSecureCompare::BuffersOverlap(pt, n, tag, CHACHAPOLY_TAG_SIZE))
        {
            if (!DSecureCompare::BuffersOverlap(pt, n, ct, n)) DSecureZero(pt, n);
            return false;
        }
    }

    DByte macKey[32];
    DeriveMacKey(key, nonce, macKey);

    DByte expected[CHACHAPOLY_TAG_SIZE];
    {
        DPoly1305::Scope pscope(macKey);
        ComputeMacData(pscope.Get(), aad, aadLen, ct, ctLen);
        DPoly1305::Finish(pscope.Get(), expected);
    }
    DSecureZero(macKey, sizeof(macKey));

    const DBool ok = DPoly1305::VerifyConstTime(expected, tag, CHACHAPOLY_TAG_SIZE);
    DSecureZero(expected, sizeof(expected));
    if (!ok)
    {
        if (pt != NULL && ctLen > 0) DSecureZero(pt, (DSizeT)ctLen);
        return false;
    }

    if (ctLen > 0)
    {
        if (!DChaCha20::TryDecrypt(key, nonce, 1, ct, ctLen, pt))
        {
            DSecureZero(pt, (DSizeT)ctLen);
            return false;
        }
    }

    return true;
}

DBuffer DChaChaPoly::Seal(const DBuffer& key, const DBuffer& nonce, const DBuffer& aad, const DBuffer& pt)
{
    if (key.GetSize() != CHACHAPOLY_KEY_SIZE || nonce.GetSize() != CHACHAPOLY_NONCE_SIZE ||
        aad.GetSize() > (DUInt32)D_INT_MAX || pt.GetSize() > (DUInt32)(D_INT_MAX - CHACHAPOLY_TAG_SIZE))
        return DBuffer();

    DBuffer out(pt.GetSize() + CHACHAPOLY_TAG_SIZE, false);
    if (out.GetSize() != pt.GetSize() + CHACHAPOLY_TAG_SIZE) return DBuffer();

    Seal(key.GetBuf(), nonce.GetBuf(), aad.GetSize() ? aad.GetBuf() : NULL, (DInt32)aad.GetSize(),
         pt.GetSize() ? pt.GetBuf() : NULL, (DInt32)pt.GetSize(), pt.GetSize() ? out.GetBuf() : NULL,
         out.GetBuf() + pt.GetSize());
    return out;
}

DBool DChaChaPoly::Open(const DBuffer& key, const DBuffer& nonce, const DBuffer& aad, const DBuffer& ctAndTag,
                        DBuffer& ptOut)
{
    if (key.GetSize() != CHACHAPOLY_KEY_SIZE || nonce.GetSize() != CHACHAPOLY_NONCE_SIZE ||
        aad.GetSize() > (DUInt32)D_INT_MAX || ctAndTag.GetSize() < CHACHAPOLY_TAG_SIZE ||
        ctAndTag.GetSize() > (DUInt32)D_INT_MAX)
    {
        ptOut = DBuffer();
        return false;
    }

    const DUInt32 ctLen = ctAndTag.GetSize() - CHACHAPOLY_TAG_SIZE;
    DBuffer pt(ctLen);
    if (pt.GetSize() != ctLen)
    {
        ptOut = DBuffer();
        return false;
    }

    if (!Open(key.GetBuf(), nonce.GetBuf(), aad.GetSize() ? aad.GetBuf() : NULL, (DInt32)aad.GetSize(),
              ctLen ? ctAndTag.GetBuf() : NULL, (DInt32)ctLen, ctAndTag.GetBuf() + ctLen, ctLen ? pt.GetBuf() : NULL))
    {
        pt.SecureWipe();
        ptOut = DBuffer();
        return false;
    }
    ptOut = static_cast<DBuffer&&>(pt);
    return true;
}
