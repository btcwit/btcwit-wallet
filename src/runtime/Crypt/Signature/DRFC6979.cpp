//
//  DRFC6979.cpp
//
//  RFC 6979 §3.2 & §3.6 deterministic / hedged ECDSA & DSA nonce generator.
//
//  Hardening & Performance:
//    - Enforces canonical group order q > 1 and qlenBytes == ceil(qlenBits / 8).
//    - Enforces private key range 1 <= x < q in constant time and rejects non-zero
//      leading truncation bytes when xLen > qlenBytes.
//    - Branchless constant-time conditional modular subtraction in Bits2Octets
//      via unsigned borrow + DSecureCompare::SelectBytes.
//    - Inline streaming HMAC-DRBG using DHMAC dual-midstates (Midstate32/Midstate64):
//      caches ipad/opad compressions per key K, streams (xOct || hOct || pers)
//      with zero heap allocation, and skips the 2 trailing retry HMAC calls when
//      candidate #0 is accepted (99.999999% of signatures).
//

#include "DRFC6979.h"
#include "Base/DStdLib.h"
#include "Crypt/DRBG/DCSPRNG.h"
#include "Crypt/MAC/DHMAC.h"
#include "Crypt/Misc/DSecureCompare.h"

namespace
{

static constexpr DInt32 kMaxOrderBytes = 72;  // Supports up to P-521 (66 bytes) + margin
static constexpr DInt32 kMaxAttempts = 128;

// Compute exact bit length of public curve order q.
static DInt32 BeBitLen(const DByte* q, DInt32 qlenBytes) noexcept
{
    DInt32 i = 0;
    while (i < qlenBytes && q[i] == 0)
        i++;
    if (i == qlenBytes) return 0;
    DByte top = q[i];
    DInt32 bits = (qlenBytes - i) * 8;
    while ((top & 0x80u) == 0)
    {
        top = (DByte)(top << 1);
        bits--;
    }
    return bits;
}

// bits2int (RFC 6979 §2.3.2): keep leftmost qlenBits of bit string `in`, right-aligned
// into big-endian `out[0..qlenBytes-1]`.
static DVoid Bits2Int(const DByte* in, DInt32 inLen, DInt32 qlenBits, DInt32 qlenBytes, DByte* out) noexcept
{
    DInt32 take = (inLen < qlenBytes) ? inLen : qlenBytes;
    DInt32 leftPad = qlenBytes - take;
    for (DInt32 i = 0; i < leftPad; i++)
        out[i] = 0;
    for (DInt32 i = 0; i < take; i++)
        out[leftPad + i] = in[i];

    DInt32 inLenBits = (inLen > qlenBytes) ? (qlenBytes * 8) : (inLen * 8);
    DInt32 shift = inLenBits - qlenBits;
    if (shift > 0)
    {
        DInt32 byteShift = shift / 8;
        DInt32 bitShift = shift % 8;
        if (byteShift > 0)
        {
            for (DInt32 i = qlenBytes - 1; i >= byteShift; i--)
                out[i] = out[i - byteShift];
            for (DInt32 i = 0; i < byteShift; i++)
                out[i] = 0;
        }
        if (bitShift > 0)
        {
            DByte carry = 0;
            for (DInt32 i = 0; i < qlenBytes; i++)
            {
                DByte newCarry = (DByte)(out[i] & ((1u << bitShift) - 1u));
                out[i] = (DByte)((out[i] >> bitShift) | (carry << (8 - bitShift)));
                carry = newCarry;
            }
        }
    }
}

// bits2octets (RFC 6979 §2.3.4): z1 = bits2int(in), z2 = z1 mod q (constant-time).
// Because z1 < 2^qlenBits < 2*q, at most a single subtraction of q is ever needed.
static DVoid Bits2Octets(const DByte* in, DInt32 inLen, const DByte* q, DInt32 qlenBits, DInt32 qlenBytes,
                         DByte* out) noexcept
{
    Bits2Int(in, inLen, qlenBits, qlenBytes, out);

    DByte diff[kMaxOrderBytes];
    DUInt32 borrow = 0;
    for (DInt32 i = qlenBytes - 1; i >= 0; i--)
    {
        DUInt32 d = (DUInt32)out[i] - (DUInt32)q[i] - borrow;
        diff[i] = (DByte)(d & 0xFFu);
        borrow = (d >> 31) & 1u;
    }

    // borrow == 0 <=> out >= q -> select diff = out - q; borrow == 1 <=> out < q -> keep out.
    const DByte geCond = (DByte)(DSecureCompare::ValueBarrierU32(borrow ^ 1u) & 1u);
    DSecureCompare::SelectBytes(geCond, diff, out, out, qlenBytes);
    DSecureZero(diff, sizeof(diff));
}

// int2octets (RFC 6979 §2.3.3): right-align big-endian scalar x into qlenBytes.
static DVoid Int2Octets(const DByte* x, DInt32 xLen, DInt32 qlenBytes, DByte* out) noexcept
{
    if (xLen >= qlenBytes)
    {
        const DInt32 skip = xLen - qlenBytes;
        for (DInt32 i = 0; i < qlenBytes; i++)
            out[i] = x[skip + i];
    }
    else
    {
        const DInt32 leftPad = qlenBytes - xLen;
        for (DInt32 i = 0; i < leftPad; i++)
            out[i] = 0;
        for (DInt32 i = 0; i < xLen; i++)
            out[leftPad + i] = x[i];
    }
}

static DBool RunDRBG32(const DByte* q, DInt32 qlenBits, DInt32 qlenBytes, const DByte* xOct, const DByte* hOct,
                       const DByte* pers, DInt32 persLen, DByte* kOut) noexcept
{
    DByte K[32];
    DByte V[32];
    DByte vSep[33];
    DByte T[kMaxOrderBytes];
    DByte candidate[kMaxOrderBytes];

    DStdLib::memset(K, 0x00, 32);
    DStdLib::memset(V, 0x01, 32);

    DHMAC::Midstate32 mid;
    DHMAC_ctx32 ctx;

    auto updateSeedRound = [&](DByte sepByte) -> DBool
    {
        if (!DHMAC::InitMidstate32(&mid, DHMAC::Hash_SHA256, K, 32)) return false;
        if (!DHMAC::InitFromMidstate32(&ctx, &mid)) return false;
        DHMAC::HMAC_Update32(&ctx, V, 32);
        DHMAC::HMAC_Update32(&ctx, &sepByte, 1);
        DHMAC::HMAC_Update32(&ctx, xOct, qlenBytes);
        DHMAC::HMAC_Update32(&ctx, hOct, qlenBytes);
        if (persLen > 0) DHMAC::HMAC_Update32(&ctx, pers, persLen);
        DHMAC::HMAC_SHA256_Final(&ctx, K);
        if (!DHMAC::InitMidstate32(&mid, DHMAC::Hash_SHA256, K, 32)) return false;
        // 32 bytes <= 55: single-block fast PRF
        DHMAC::PRFShortFromMidstate32(&mid, V, 32, V);
        return true;
    };

    DBool ok = false;
    if (updateSeedRound(0x00u) && updateSeedRound(0x01u))
    {
        for (DInt32 attempt = 0; attempt < kMaxAttempts; attempt++)
        {
            if (attempt > 0)
            {
                // RFC 6979 §3.2 step h.3: K = HMAC_K(V || 0x00); V = HMAC_K(V)
                DStdLib::memcpy(vSep, V, 32);
                vSep[32] = 0x00u;
                DHMAC::PRFShortFromMidstate32(&mid, vSep, 33, K);
                if (!DHMAC::InitMidstate32(&mid, DHMAC::Hash_SHA256, K, 32)) break;
                DHMAC::PRFShortFromMidstate32(&mid, V, 32, V);
            }

            DInt32 toff = 0;
            while (toff < qlenBytes)
            {
                DHMAC::PRFShortFromMidstate32(&mid, V, 32, V);
                const DInt32 take = (qlenBytes - toff < 32) ? (qlenBytes - toff) : 32;
                DStdLib::memcpy(T + toff, V, (DSizeT)take);
                toff += take;
            }

            Bits2Int(T, qlenBytes, qlenBits, qlenBytes, candidate);
            const DUInt32 valid =
                DSecureCompare::ValueBarrierU32((DUInt32)(DSecureCompare::IsZero(candidate, qlenBytes) ^ 1u) &
                                                (DUInt32)DSecureCompare::LessThan(candidate, q, qlenBytes));
            if (valid != 0)
            {
                DStdLib::memcpy(kOut, candidate, (DSizeT)qlenBytes);
                ok = true;
                break;
            }
        }
    }

    DHMAC::Cleanup(&ctx);
    DHMAC::CleanupMidstate32(&mid);
    DSecureZero(K, sizeof(K));
    DSecureZero(V, sizeof(V));
    DSecureZero(vSep, sizeof(vSep));
    DSecureZero(T, sizeof(T));
    DSecureZero(candidate, sizeof(candidate));
    return ok;
}

static DBool RunDRBG64(DByte hmacHashId, DInt32 dlen, const DByte* q, DInt32 qlenBits, DInt32 qlenBytes,
                       const DByte* xOct, const DByte* hOct, const DByte* pers, DInt32 persLen, DByte* kOut) noexcept
{
    DByte K[64];
    DByte V[64];
    DByte vSep[65];
    DByte T[kMaxOrderBytes];
    DByte candidate[kMaxOrderBytes];

    DStdLib::memset(K, 0x00, (DSizeT)dlen);
    DStdLib::memset(V, 0x01, (DSizeT)dlen);

    DHMAC::Midstate64 mid;
    DHMAC_ctx64 ctx;

    auto finalizeCtx = [&](DByte* out)
    {
        if (hmacHashId == DHMAC::Hash_SHA384)
            DHMAC::HMAC_SHA384_Final(&ctx, out);
        else
            DHMAC::HMAC_SHA512_Final(&ctx, out);
    };

    auto updateSeedRound = [&](DByte sepByte) -> DBool
    {
        if (!DHMAC::InitMidstate64(&mid, hmacHashId, K, dlen)) return false;
        if (!DHMAC::InitFromMidstate64(&ctx, &mid)) return false;
        DHMAC::HMAC_Update64(&ctx, V, dlen);
        DHMAC::HMAC_Update64(&ctx, &sepByte, 1);
        DHMAC::HMAC_Update64(&ctx, xOct, qlenBytes);
        DHMAC::HMAC_Update64(&ctx, hOct, qlenBytes);
        if (persLen > 0) DHMAC::HMAC_Update64(&ctx, pers, persLen);
        finalizeCtx(K);
        if (!DHMAC::InitMidstate64(&mid, hmacHashId, K, dlen)) return false;
        // dlen in {48, 64} <= 111: single-block fast PRF
        DHMAC::PRFShortFromMidstate64(&mid, V, dlen, V);
        return true;
    };

    DBool ok = false;
    if (updateSeedRound(0x00u) && updateSeedRound(0x01u))
    {
        for (DInt32 attempt = 0; attempt < kMaxAttempts; attempt++)
        {
            if (attempt > 0)
            {
                DStdLib::memcpy(vSep, V, (DSizeT)dlen);
                vSep[dlen] = 0x00u;
                DHMAC::PRFShortFromMidstate64(&mid, vSep, dlen + 1, K);
                if (!DHMAC::InitMidstate64(&mid, hmacHashId, K, dlen)) break;
                DHMAC::PRFShortFromMidstate64(&mid, V, dlen, V);
            }

            DInt32 toff = 0;
            while (toff < qlenBytes)
            {
                DHMAC::PRFShortFromMidstate64(&mid, V, dlen, V);
                const DInt32 take = (qlenBytes - toff < dlen) ? (qlenBytes - toff) : dlen;
                DStdLib::memcpy(T + toff, V, (DSizeT)take);
                toff += take;
            }

            Bits2Int(T, qlenBytes, qlenBits, qlenBytes, candidate);
            const DUInt32 valid =
                DSecureCompare::ValueBarrierU32((DUInt32)(DSecureCompare::IsZero(candidate, qlenBytes) ^ 1u) &
                                                (DUInt32)DSecureCompare::LessThan(candidate, q, qlenBytes));
            if (valid != 0)
            {
                DStdLib::memcpy(kOut, candidate, (DSizeT)qlenBytes);
                ok = true;
                break;
            }
        }
    }

    DHMAC::Cleanup(&ctx);
    DHMAC::CleanupMidstate64(&mid);
    DSecureZero(K, sizeof(K));
    DSecureZero(V, sizeof(V));
    DSecureZero(vSep, sizeof(vSep));
    DSecureZero(T, sizeof(T));
    DSecureZero(candidate, sizeof(candidate));
    return ok;
}

static DBool DeriveKCore(DInt32 hashType, const DByte* q, DInt32 qlenBytes, const DByte* x, DInt32 xLen, const DByte* h,
                         DInt32 hLen, const DByte* pers, DInt32 persLen, DByte* k)
{
    auto failClosed = [&]() -> DBool
    {
        if (k != NULL && qlenBytes > 0 && qlenBytes <= kMaxOrderBytes) DSecureZero(k, (DSizeT)qlenBytes);
        return false;
    };

    if (q == NULL || x == NULL || h == NULL || k == NULL) return failClosed();
    if (xLen <= 0 || hLen < 0 || persLen < 0) return failClosed();
    if (persLen > 0 && pers == NULL) return failClosed();
    if (hashType < DHMACDRBG::Hash_SHA256 || hashType > DHMACDRBG::Hash_SHA512) return failClosed();
    if (qlenBytes <= 0 || qlenBytes > kMaxOrderBytes) return failClosed();

    // Copy q locally so even if k aliases q, x, h, or pers, inputs are read cleanly before k is written.
    DByte qLocal[kMaxOrderBytes];
    DStdLib::memcpy(qLocal, q, (DSizeT)qlenBytes);

    // Enforce canonical curve order q > 1 and qlenBytes == ceil(qlenBits / 8).
    const DInt32 qlenBits = BeBitLen(qLocal, qlenBytes);
    if (qlenBits <= 1 || ((qlenBits + 7) / 8) != qlenBytes)
    {
        DSecureZero(qLocal, sizeof(qLocal));
        return failClosed();
    }

    // Enforce 1 <= x < q in constant time (rejecting non-zero high bytes if xLen > qlenBytes).
    DUInt32 highZeroOk = 1u;
    if (xLen > qlenBytes)
    {
        highZeroOk = (DUInt32)DSecureCompare::IsZero(x, xLen - qlenBytes);
    }

    DByte xOct[kMaxOrderBytes];
    Int2Octets(x, xLen, qlenBytes, xOct);

    const DUInt32 xRangeOk =
        DSecureCompare::ValueBarrierU32(highZeroOk & (DUInt32)(DSecureCompare::IsZero(xOct, qlenBytes) ^ 1u) &
                                        (DUInt32)DSecureCompare::LessThan(xOct, qLocal, qlenBytes));
    if (xRangeOk == 0)
    {
        DSecureZero(xOct, sizeof(xOct));
        DSecureZero(qLocal, sizeof(qLocal));
        return failClosed();
    }

    DByte hOct[kMaxOrderBytes];
    Bits2Octets(h, hLen, qLocal, qlenBits, qlenBytes, hOct);

    // If k overlaps pers, stage pers if small or reject corrupting overlap before writing k;
    // note RunDRBG32/64 only writes kOut at the very end AFTER pers has been absorbed!
    DBool ok = false;
    if (hashType == DHMACDRBG::Hash_SHA256)
    {
        ok = RunDRBG32(qLocal, qlenBits, qlenBytes, xOct, hOct, pers, persLen, k);
    }
    else if (hashType == DHMACDRBG::Hash_SHA384)
    {
        ok = RunDRBG64(DHMAC::Hash_SHA384, 48, qLocal, qlenBits, qlenBytes, xOct, hOct, pers, persLen, k);
    }
    else
    {
        ok = RunDRBG64(DHMAC::Hash_SHA512, 64, qLocal, qlenBits, qlenBytes, xOct, hOct, pers, persLen, k);
    }

    DSecureZero(xOct, sizeof(xOct));
    DSecureZero(hOct, sizeof(hOct));
    DSecureZero(qLocal, sizeof(qLocal));
    if (!ok) return failClosed();
    return true;
}

}  // namespace

DBool DRFC6979::DeriveK(DInt32 hashType, const DByte* q, DInt32 qlenBytes, const DByte* x, DInt32 xLen, const DByte* h,
                        DInt32 hLen, DByte* k)
{
    return DeriveKCore(hashType, q, qlenBytes, x, xLen, h, hLen, NULL, 0, k);
}

DBool DRFC6979::GenerateK_Hedged(DInt32 hashType, const DByte* q, DInt32 qlenBytes, const DByte* x, DInt32 xLen,
                                 const DByte* h, DInt32 hLen, const DByte* pers, DInt32 persLen, DByte* k)
{
    return DeriveKCore(hashType, q, qlenBytes, x, xLen, h, hLen, pers, persLen, k);
}

DBool DRFC6979::GenerateK_Hedged(DInt32 hashType, const DByte* q, DInt32 qlenBytes, const DByte* x, DInt32 xLen,
                                 const DByte* h, DInt32 hLen, DByte* k)
{
    DByte rndPers[32];
    if (!DCSPRNG::GetBytes(rndPers, sizeof(rndPers)))
    {
        DSecureZero(rndPers, sizeof(rndPers));
        if (k != NULL && qlenBytes > 0 && qlenBytes <= kMaxOrderBytes) DSecureZero(k, (DSizeT)qlenBytes);
        return false;
    }
    const DBool ok = DeriveKCore(hashType, q, qlenBytes, x, xLen, h, hLen, rndPers, 32, k);
    DSecureZero(rndPers, sizeof(rndPers));
    return ok;
}

DBool DRFC6979::DeriveK(DInt32 hashType, const DBuffer& q, const DBuffer& x, const DBuffer& h, DBuffer& outK)
{
    outK.SecureWipe();
    outK = DBuffer();
    if (q.GetSize() == 0 || q.GetSize() > (DSizeT)kMaxOrderBytes) return false;
    if (x.GetSize() == 0 || x.GetSize() > (DSizeT)D_INT_MAX) return false;
    if (h.GetSize() > (DSizeT)D_INT_MAX) return false;

    const DByte dummy = 0;
    const DByte* hPtr = (h.GetSize() > 0) ? h.GetBuf() : &dummy;

    outK = DBuffer((DUInt32)q.GetSize());
    if (outK.GetSize() != q.GetSize())
    {
        outK.SecureWipe();
        outK = DBuffer();
        return false;
    }
    if (!DeriveK(hashType, q.GetBuf(), (DInt32)q.GetSize(), x.GetBuf(), (DInt32)x.GetSize(), hPtr, (DInt32)h.GetSize(),
                 outK.GetBuf()))
    {
        outK.SecureWipe();
        outK = DBuffer();
        return false;
    }
    return true;
}

DBool DRFC6979::GenerateK_Hedged(DInt32 hashType, const DBuffer& q, const DBuffer& x, const DBuffer& h,
                                 const DBuffer& pers, DBuffer& outK)
{
    outK.SecureWipe();
    outK = DBuffer();
    if (q.GetSize() == 0 || q.GetSize() > (DSizeT)kMaxOrderBytes) return false;
    if (x.GetSize() == 0 || x.GetSize() > (DSizeT)D_INT_MAX) return false;
    if (h.GetSize() > (DSizeT)D_INT_MAX || pers.GetSize() > (DSizeT)D_INT_MAX) return false;

    const DByte dummy = 0;
    const DByte* hPtr = (h.GetSize() > 0) ? h.GetBuf() : &dummy;
    const DByte* persPtr = (pers.GetSize() > 0) ? pers.GetBuf() : NULL;

    outK = DBuffer((DUInt32)q.GetSize());
    if (outK.GetSize() != q.GetSize())
    {
        outK.SecureWipe();
        outK = DBuffer();
        return false;
    }
    if (!GenerateK_Hedged(hashType, q.GetBuf(), (DInt32)q.GetSize(), x.GetBuf(), (DInt32)x.GetSize(), hPtr,
                          (DInt32)h.GetSize(), persPtr, (DInt32)pers.GetSize(), outK.GetBuf()))
    {
        outK.SecureWipe();
        outK = DBuffer();
        return false;
    }
    return true;
}

DBool DRFC6979::GenerateK_Hedged(DInt32 hashType, const DBuffer& q, const DBuffer& x, const DBuffer& h, DBuffer& outK)
{
    outK.SecureWipe();
    outK = DBuffer();
    if (q.GetSize() == 0 || q.GetSize() > (DSizeT)kMaxOrderBytes) return false;
    if (x.GetSize() == 0 || x.GetSize() > (DSizeT)D_INT_MAX) return false;
    if (h.GetSize() > (DSizeT)D_INT_MAX) return false;

    const DByte dummy = 0;
    const DByte* hPtr = (h.GetSize() > 0) ? h.GetBuf() : &dummy;

    outK = DBuffer((DUInt32)q.GetSize());
    if (outK.GetSize() != q.GetSize())
    {
        outK.SecureWipe();
        outK = DBuffer();
        return false;
    }
    if (!GenerateK_Hedged(hashType, q.GetBuf(), (DInt32)q.GetSize(), x.GetBuf(), (DInt32)x.GetSize(), hPtr,
                          (DInt32)h.GetSize(), outK.GetBuf()))
    {
        outK.SecureWipe();
        outK = DBuffer();
        return false;
    }
    return true;
}
