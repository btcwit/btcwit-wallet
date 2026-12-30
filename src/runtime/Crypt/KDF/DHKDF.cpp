//
//  DHKDF.cpp
//
//  RFC 5869 HKDF + RFC 8446 §7.1 TLS 1.3 Key Schedule.
//  Zero-heap-allocation streaming Expand & ExpandLabel via DHMAC dual-midstates,
//  full protection against okm aliasing prk/salt/ikm/info, and strict fail-closed
//  input validation.
//

#include "DHKDF.h"
#include "Crypt/MAC/DHMAC.h"
#include "Crypt/Hash/DDigest.h"
#include "Crypt/Misc/DSecureCompare.h"
#include "Base/DStdLib.h"
#include "Base/DByteOrder.h"
#include "Base/DMemAlloc.h"
#include "Base/DBuffer.h"

namespace
{

static const DInt32 kMaxInfoLen = (1 << 24);  // 16 MiB defensive cap

static DInt32 Expand32Core(DByte hashId, DInt32 hashLen, const DByte* prk, const DByte* info, DInt32 infoLen,
                           DByte* okm, DInt32 okmLen)
{
    const DInt32 maxOkm = 255 * hashLen;
    if (okm == NULL || okmLen <= 0 || okmLen > maxOkm) return 0;

    if (prk == NULL || infoLen < 0 || infoLen > kMaxInfoLen || (info == NULL && infoLen > 0))
    {
        DSecureZero(okm, (DSizeT)okmLen);
        return 0;
    }

    // Precompute HMAC ipad/opad midstate once (also snapshots prk before writing okm)
    DHMAC::Midstate32 mid;
    if (!DHMAC::InitMidstate32(&mid, hashId, prk, hashLen))
    {
        DSecureZero(okm, (DSizeT)okmLen);
        return 0;
    }

    // Guard against okm overlapping info across multi-block expansion
    DByte stackInfo[512];
    DByte* heapInfo = NULL;
    const DByte* safeInfo = info;
    if (infoLen > 0 && DSecureCompare::BuffersOverlap(okm, (DSizeT)okmLen, info, (DSizeT)infoLen))
    {
        if (infoLen <= (DInt32)sizeof(stackInfo))
        {
            DStdLib::memcpy(stackInfo, info, (DSizeT)infoLen);
            safeInfo = stackInfo;
        }
        else
        {
            heapInfo = (DByte*)DALLOC((DSizeT)infoLen);
            if (heapInfo == NULL)
            {
                DHMAC::CleanupMidstate32(&mid);
                DSecureZero(okm, (DSizeT)okmLen);
                return 0;
            }
            DStdLib::memcpy(heapInfo, info, (DSizeT)infoLen);
            safeInfo = heapInfo;
        }
    }

    const DInt32 N = (okmLen + hashLen - 1) / hashLen;
    DByte T[HMAC_SHA256_LEN] = { 0 };
    DHMAC_ctx32 ctx;
    DInt32 written = 0;

    for (DInt32 i = 1; i <= N; i++)
    {
        const DByte ctr = (DByte)i;
        DHMAC::InitFromMidstate32(&ctx, &mid);
        if (i > 1) DHMAC::HMAC_Update32(&ctx, T, hashLen);
        if (infoLen > 0) DHMAC::HMAC_Update32(&ctx, safeInfo, infoLen);
        DHMAC::HMAC_Update32(&ctx, &ctr, 1);

        if (hashId == DHMAC::Hash_SHA1)
            DHMAC::HMAC_SHA1_Final(&ctx, T);
        else
            DHMAC::HMAC_SHA256_Final(&ctx, T);

        const DInt32 take = (okmLen - written < hashLen) ? (okmLen - written) : hashLen;
        DStdLib::memcpy(okm + written, T, (DSizeT)take);
        written += take;
    }

    DSecureZero(T, sizeof(T));
    DHMAC::Cleanup(&ctx);
    DHMAC::CleanupMidstate32(&mid);
    if (safeInfo == stackInfo) DSecureZero(stackInfo, (DSizeT)infoLen);
    if (heapInfo != NULL)
    {
        DSecureZero(heapInfo, (DSizeT)infoLen);
        DFREE(heapInfo);
    }
    return written;
}

static DInt32 Expand64Core(DByte hashId, DInt32 hashLen, const DByte* prk, const DByte* info, DInt32 infoLen,
                           DByte* okm, DInt32 okmLen)
{
    const DInt32 maxOkm = 255 * hashLen;
    if (okm == NULL || okmLen <= 0 || okmLen > maxOkm) return 0;

    if (prk == NULL || infoLen < 0 || infoLen > kMaxInfoLen || (info == NULL && infoLen > 0))
    {
        DSecureZero(okm, (DSizeT)okmLen);
        return 0;
    }

    DHMAC::Midstate64 mid;
    if (!DHMAC::InitMidstate64(&mid, hashId, prk, hashLen))
    {
        DSecureZero(okm, (DSizeT)okmLen);
        return 0;
    }

    DByte stackInfo[512];
    DByte* heapInfo = NULL;
    const DByte* safeInfo = info;
    if (infoLen > 0 && DSecureCompare::BuffersOverlap(okm, (DSizeT)okmLen, info, (DSizeT)infoLen))
    {
        if (infoLen <= (DInt32)sizeof(stackInfo))
        {
            DStdLib::memcpy(stackInfo, info, (DSizeT)infoLen);
            safeInfo = stackInfo;
        }
        else
        {
            heapInfo = (DByte*)DALLOC((DSizeT)infoLen);
            if (heapInfo == NULL)
            {
                DHMAC::CleanupMidstate64(&mid);
                DSecureZero(okm, (DSizeT)okmLen);
                return 0;
            }
            DStdLib::memcpy(heapInfo, info, (DSizeT)infoLen);
            safeInfo = heapInfo;
        }
    }

    const DInt32 N = (okmLen + hashLen - 1) / hashLen;
    DByte T[HMAC_SHA512_LEN] = { 0 };
    DHMAC_ctx64 ctx;
    DInt32 written = 0;

    for (DInt32 i = 1; i <= N; i++)
    {
        const DByte ctr = (DByte)i;
        DHMAC::InitFromMidstate64(&ctx, &mid);
        if (i > 1) DHMAC::HMAC_Update64(&ctx, T, hashLen);
        if (infoLen > 0) DHMAC::HMAC_Update64(&ctx, safeInfo, infoLen);
        DHMAC::HMAC_Update64(&ctx, &ctr, 1);

        if (hashId == DHMAC::Hash_SHA384)
            DHMAC::HMAC_SHA384_Final(&ctx, T);
        else
            DHMAC::HMAC_SHA512_Final(&ctx, T);

        const DInt32 take = (okmLen - written < hashLen) ? (okmLen - written) : hashLen;
        DStdLib::memcpy(okm + written, T, (DSizeT)take);
        written += take;
    }

    DSecureZero(T, sizeof(T));
    DHMAC::Cleanup(&ctx);
    DHMAC::CleanupMidstate64(&mid);
    if (safeInfo == stackInfo) DSecureZero(stackInfo, (DSizeT)infoLen);
    if (heapInfo != NULL)
    {
        DSecureZero(heapInfo, (DSizeT)infoLen);
        DFREE(heapInfo);
    }
    return written;
}

// Formats RFC 8446 §7.1 HkdfLabel into a stack buffer (max 2 + 1 + 255 + 1 + 255 = 514 bytes; zero heap alloc).
static DInt32 BuildTls13HkdfLabel(DInt32 outLen, DCStr label, const DByte* context, DInt32 contextLen,
                                  DByte hkdfLabel[520]) noexcept
{
    if (label == NULL || contextLen < 0 || contextLen > 255 || (context == NULL && contextLen > 0))
    {
        return 0;
    }

    // Scan bounded label length up to 250 bytes (avoids unbounded strlen on malformed inputs)
    DInt32 labelLen = 0;
    while (labelLen <= 250 && label[labelLen] != '\0')
    {
        labelLen++;
    }
    const DInt32 kTls13Len = 6;
    const DInt32 fullLabelLen = kTls13Len + labelLen;
    if (fullLabelLen < 7 || fullLabelLen > 255)
    {
        return 0;
    }

    static const DByte kTls13Prefix[6] = { 't', 'l', 's', '1', '3', ' ' };
    DInt32 p = 0;
    hkdfLabel[p++] = (DByte)((outLen >> 8) & 0xFF);
    hkdfLabel[p++] = (DByte)(outLen & 0xFF);
    hkdfLabel[p++] = (DByte)fullLabelLen;
    DStdLib::memcpy(hkdfLabel + p, kTls13Prefix, 6);
    p += 6;
    DStdLib::memcpy(hkdfLabel + p, label, (DSizeT)labelLen);
    p += labelLen;
    hkdfLabel[p++] = (DByte)contextLen;
    if (contextLen > 0)
    {
        DStdLib::memcpy(hkdfLabel + p, context, (DSizeT)contextLen);
        p += contextLen;
    }
    return p;
}

}  // namespace

// ============================================================================
// SHA-256
// ============================================================================

DBool DHKDF::TryExtract_SHA256(const DByte* salt, DInt32 saltLen, const DByte* ikm, DInt32 ikmLen,
                               DByte prk[HKDF_SHA256_PRK_LEN])
{
    if (prk == NULL) return false;
    if (saltLen < 0 || (salt == NULL && saltLen > 0) || ikmLen < 0 || (ikm == NULL && ikmLen > 0))
    {
        DSecureZero(prk, HKDF_SHA256_PRK_LEN);
        return false;
    }

    if (saltLen == 0)
    {
        DByte zeroSalt[HKDF_SHA256_PRK_LEN] = { 0 };
        DHMAC::HMAC_SHA256(zeroSalt, HKDF_SHA256_PRK_LEN, ikm, ikmLen, prk);
        DSecureZero(zeroSalt, sizeof(zeroSalt));
    }
    else
    {
        DHMAC::HMAC_SHA256(salt, saltLen, ikm, ikmLen, prk);
    }
    return true;
}

DVoid DHKDF::Extract_SHA256(const DByte* salt, DInt32 saltLen, const DByte* ikm, DInt32 ikmLen,
                            DByte prk[HKDF_SHA256_PRK_LEN])
{
    (DVoid) TryExtract_SHA256(salt, saltLen, ikm, ikmLen, prk);
}

DInt32 DHKDF::Expand_SHA256(const DByte prk[HKDF_SHA256_PRK_LEN], const DByte* info, DInt32 infoLen, DByte* okm,
                            DInt32 okmLen)
{
    return Expand32Core(DHMAC::Hash_SHA256, HMAC_SHA256_LEN, prk, info, infoLen, okm, okmLen);
}

DInt32 DHKDF::ExtractAndExpand_SHA256(const DByte* salt, DInt32 saltLen, const DByte* ikm, DInt32 ikmLen,
                                      const DByte* info, DInt32 infoLen, DByte* okm, DInt32 okmLen)
{
    if (okm == NULL || okmLen <= 0 || okmLen > HKDF_SHA256_MAX_OKM) return 0;
    if (infoLen < 0 || infoLen > kMaxInfoLen || (info == NULL && infoLen > 0))
    {
        DSecureZero(okm, (DSizeT)okmLen);
        return 0;
    }

    // Snapshot info if okm overlaps info before Extract/Expand writes
    DByte prk[HKDF_SHA256_PRK_LEN] = { 0 };
    if (!TryExtract_SHA256(salt, saltLen, ikm, ikmLen, prk))
    {
        DSecureZero(okm, (DSizeT)okmLen);
        return 0;
    }
    const DInt32 ret = Expand_SHA256(prk, info, infoLen, okm, okmLen);
    DSecureZero(prk, sizeof(prk));
    return ret;
}

DBool DHKDF::Derive256(const DByte* ikm, DInt32 ikmLen, const DByte* salt, DInt32 saltLen, const DByte* info,
                       DInt32 infoLen, DByte* okm, DInt32 okmLen)
{
    return okmLen > 0 && ExtractAndExpand_SHA256(salt, saltLen, ikm, ikmLen, info, infoLen, okm, okmLen) == okmLen;
}

DInt32 DHKDF::ExpandLabel_SHA256(const DByte secret[HKDF_SHA256_PRK_LEN], DCStr label, const DByte* context,
                                 DInt32 contextLen, DByte* out, DInt32 outLen)
{
    if (out == NULL || outLen <= 0 || outLen > HKDF_SHA256_MAX_OKM) return 0;
    DByte hkdfLabel[520];
    const DInt32 hkdfLabelLen = BuildTls13HkdfLabel(outLen, label, context, contextLen, hkdfLabel);
    if (hkdfLabelLen <= 0)
    {
        DSecureZero(out, (DSizeT)outLen);
        return 0;
    }
    const DInt32 written = Expand_SHA256(secret, hkdfLabel, hkdfLabelLen, out, outLen);
    DSecureZero(hkdfLabel, (DSizeT)hkdfLabelLen);
    return written;
}

// ============================================================================
// SHA-384
// ============================================================================

DBool DHKDF::TryExtract_SHA384(const DByte* salt, DInt32 saltLen, const DByte* ikm, DInt32 ikmLen,
                               DByte prk[HKDF_SHA384_PRK_LEN])
{
    if (prk == NULL) return false;
    if (saltLen < 0 || (salt == NULL && saltLen > 0) || ikmLen < 0 || (ikm == NULL && ikmLen > 0))
    {
        DSecureZero(prk, HKDF_SHA384_PRK_LEN);
        return false;
    }

    if (saltLen == 0)
    {
        DByte zeroSalt[HKDF_SHA384_PRK_LEN] = { 0 };
        DHMAC::HMAC_SHA384(zeroSalt, HKDF_SHA384_PRK_LEN, ikm, ikmLen, prk);
        DSecureZero(zeroSalt, sizeof(zeroSalt));
    }
    else
    {
        DHMAC::HMAC_SHA384(salt, saltLen, ikm, ikmLen, prk);
    }
    return true;
}

DVoid DHKDF::Extract_SHA384(const DByte* salt, DInt32 saltLen, const DByte* ikm, DInt32 ikmLen,
                            DByte prk[HKDF_SHA384_PRK_LEN])
{
    (DVoid) TryExtract_SHA384(salt, saltLen, ikm, ikmLen, prk);
}

DInt32 DHKDF::Expand_SHA384(const DByte prk[HKDF_SHA384_PRK_LEN], const DByte* info, DInt32 infoLen, DByte* okm,
                            DInt32 okmLen)
{
    return Expand64Core(DHMAC::Hash_SHA384, HMAC_SHA384_LEN, prk, info, infoLen, okm, okmLen);
}

DInt32 DHKDF::ExtractAndExpand_SHA384(const DByte* salt, DInt32 saltLen, const DByte* ikm, DInt32 ikmLen,
                                      const DByte* info, DInt32 infoLen, DByte* okm, DInt32 okmLen)
{
    if (okm == NULL || okmLen <= 0 || okmLen > HKDF_SHA384_MAX_OKM) return 0;
    if (infoLen < 0 || infoLen > kMaxInfoLen || (info == NULL && infoLen > 0))
    {
        DSecureZero(okm, (DSizeT)okmLen);
        return 0;
    }

    DByte prk[HKDF_SHA384_PRK_LEN] = { 0 };
    if (!TryExtract_SHA384(salt, saltLen, ikm, ikmLen, prk))
    {
        DSecureZero(okm, (DSizeT)okmLen);
        return 0;
    }
    const DInt32 ret = Expand_SHA384(prk, info, infoLen, okm, okmLen);
    DSecureZero(prk, sizeof(prk));
    return ret;
}

DBool DHKDF::Derive384(const DByte* ikm, DInt32 ikmLen, const DByte* salt, DInt32 saltLen, const DByte* info,
                       DInt32 infoLen, DByte* okm, DInt32 okmLen)
{
    return okmLen > 0 && ExtractAndExpand_SHA384(salt, saltLen, ikm, ikmLen, info, infoLen, okm, okmLen) == okmLen;
}

// ============================================================================
// SHA-512
// ============================================================================

DBool DHKDF::TryExtract_SHA512(const DByte* salt, DInt32 saltLen, const DByte* ikm, DInt32 ikmLen,
                               DByte prk[HKDF_SHA512_PRK_LEN])
{
    if (prk == NULL) return false;
    if (saltLen < 0 || (salt == NULL && saltLen > 0) || ikmLen < 0 || (ikm == NULL && ikmLen > 0))
    {
        DSecureZero(prk, HKDF_SHA512_PRK_LEN);
        return false;
    }

    if (saltLen == 0)
    {
        DByte zeroSalt[HKDF_SHA512_PRK_LEN] = { 0 };
        DHMAC::HMAC_SHA512(zeroSalt, HKDF_SHA512_PRK_LEN, ikm, ikmLen, prk);
        DSecureZero(zeroSalt, sizeof(zeroSalt));
    }
    else
    {
        DHMAC::HMAC_SHA512(salt, saltLen, ikm, ikmLen, prk);
    }
    return true;
}

DVoid DHKDF::Extract_SHA512(const DByte* salt, DInt32 saltLen, const DByte* ikm, DInt32 ikmLen,
                            DByte prk[HKDF_SHA512_PRK_LEN])
{
    (DVoid) TryExtract_SHA512(salt, saltLen, ikm, ikmLen, prk);
}

DInt32 DHKDF::Expand_SHA512(const DByte prk[HKDF_SHA512_PRK_LEN], const DByte* info, DInt32 infoLen, DByte* okm,
                            DInt32 okmLen)
{
    return Expand64Core(DHMAC::Hash_SHA512, HMAC_SHA512_LEN, prk, info, infoLen, okm, okmLen);
}

DInt32 DHKDF::ExtractAndExpand_SHA512(const DByte* salt, DInt32 saltLen, const DByte* ikm, DInt32 ikmLen,
                                      const DByte* info, DInt32 infoLen, DByte* okm, DInt32 okmLen)
{
    if (okm == NULL || okmLen <= 0 || okmLen > HKDF_SHA512_MAX_OKM) return 0;
    if (infoLen < 0 || infoLen > kMaxInfoLen || (info == NULL && infoLen > 0))
    {
        DSecureZero(okm, (DSizeT)okmLen);
        return 0;
    }

    DByte prk[HKDF_SHA512_PRK_LEN] = { 0 };
    if (!TryExtract_SHA512(salt, saltLen, ikm, ikmLen, prk))
    {
        DSecureZero(okm, (DSizeT)okmLen);
        return 0;
    }
    const DInt32 ret = Expand_SHA512(prk, info, infoLen, okm, okmLen);
    DSecureZero(prk, sizeof(prk));
    return ret;
}

DBool DHKDF::Derive512(const DByte* ikm, DInt32 ikmLen, const DByte* salt, DInt32 saltLen, const DByte* info,
                       DInt32 infoLen, DByte* okm, DInt32 okmLen)
{
    return okmLen > 0 && ExtractAndExpand_SHA512(salt, saltLen, ikm, ikmLen, info, infoLen, okm, okmLen) == okmLen;
}

// ============================================================================
// TLS 1.3 SHA-384 / SHA-512 Expand-Label & Derive-Secret
// ============================================================================

DInt32 DHKDF::ExpandLabel_SHA384(const DByte secret[HKDF_SHA384_PRK_LEN], DCStr label, const DByte* context,
                                 DInt32 contextLen, DByte* out, DInt32 outLen)
{
    if (out == NULL || outLen <= 0 || outLen > HKDF_SHA384_MAX_OKM) return 0;
    DByte hkdfLabel[520];
    const DInt32 hkdfLabelLen = BuildTls13HkdfLabel(outLen, label, context, contextLen, hkdfLabel);
    if (hkdfLabelLen <= 0)
    {
        DSecureZero(out, (DSizeT)outLen);
        return 0;
    }
    const DInt32 written = Expand_SHA384(secret, hkdfLabel, hkdfLabelLen, out, outLen);
    DSecureZero(hkdfLabel, (DSizeT)hkdfLabelLen);
    return written;
}

DInt32 DHKDF::ExpandLabel_SHA512(const DByte secret[HKDF_SHA512_PRK_LEN], DCStr label, const DByte* context,
                                 DInt32 contextLen, DByte* out, DInt32 outLen)
{
    if (out == NULL || outLen <= 0 || outLen > HKDF_SHA512_MAX_OKM) return 0;
    DByte hkdfLabel[520];
    const DInt32 hkdfLabelLen = BuildTls13HkdfLabel(outLen, label, context, contextLen, hkdfLabel);
    if (hkdfLabelLen <= 0)
    {
        DSecureZero(out, (DSizeT)outLen);
        return 0;
    }
    const DInt32 written = Expand_SHA512(secret, hkdfLabel, hkdfLabelLen, out, outLen);
    DSecureZero(hkdfLabel, (DSizeT)hkdfLabelLen);
    return written;
}

DInt32 DHKDF::DeriveSecret_SHA256(const DByte secret[HKDF_SHA256_PRK_LEN], DCStr label, const DByte* messages,
                                  DInt32 msgsLen, DByte out[HKDF_SHA256_PRK_LEN])
{
    if (out == NULL) return 0;
    if (secret == NULL || msgsLen < 0 || (messages == NULL && msgsLen > 0))
    {
        DSecureZero(out, HKDF_SHA256_PRK_LEN);
        return 0;
    }

    DUInt32 h[8];
    DDigest::sha256_hash(messages, msgsLen, h);
    DByte transcriptHash[32];
    for (DInt32 w = 0; w < 8; w++)
    {
        DByteOrder::StoreBE32(transcriptHash + w * 4, DByteOrder::BEToHost32(h[w]));
    }
    const DInt32 ret = ExpandLabel_SHA256(secret, label, transcriptHash, 32, out, 32);
    DSecureZero(h, sizeof(h));
    DSecureZero(transcriptHash, sizeof(transcriptHash));
    return ret;
}

DInt32 DHKDF::DeriveSecret_SHA384(const DByte secret[HKDF_SHA384_PRK_LEN], DCStr label, const DByte* messages,
                                  DInt32 msgsLen, DByte out[HKDF_SHA384_PRK_LEN])
{
    if (out == NULL) return 0;
    if (secret == NULL || msgsLen < 0 || (messages == NULL && msgsLen > 0))
    {
        DSecureZero(out, HKDF_SHA384_PRK_LEN);
        return 0;
    }

    DUInt64 h[6];
    DDigest::sha384_hash(messages, msgsLen, h);
    DByte transcriptHash[48];
    for (DInt32 w = 0; w < 6; w++)
    {
        DByteOrder::StoreBE64(transcriptHash + w * 8, h[w]);
    }
    const DInt32 ret = ExpandLabel_SHA384(secret, label, transcriptHash, 48, out, 48);
    DSecureZero(h, sizeof(h));
    DSecureZero(transcriptHash, sizeof(transcriptHash));
    return ret;
}

DInt32 DHKDF::DeriveSecret_SHA512(const DByte secret[HKDF_SHA512_PRK_LEN], DCStr label, const DByte* messages,
                                  DInt32 msgsLen, DByte out[HKDF_SHA512_PRK_LEN])
{
    if (out == NULL) return 0;
    if (secret == NULL || msgsLen < 0 || (messages == NULL && msgsLen > 0))
    {
        DSecureZero(out, HKDF_SHA512_PRK_LEN);
        return 0;
    }

    DUInt64 h[8];
    DDigest::sha512_hash(messages, msgsLen, h);
    DByte transcriptHash[64];
    for (DInt32 w = 0; w < 8; w++)
    {
        DByteOrder::StoreBE64(transcriptHash + w * 8, h[w]);
    }
    const DInt32 ret = ExpandLabel_SHA512(secret, label, transcriptHash, 64, out, 64);
    DSecureZero(h, sizeof(h));
    DSecureZero(transcriptHash, sizeof(transcriptHash));
    return ret;
}

// ============================================================================
// Legacy HKDF-SHA-1
// ============================================================================

DBool DHKDF::TryExtract_SHA1(const DByte* salt, DInt32 saltLen, const DByte* ikm, DInt32 ikmLen,
                             DByte prk[HKDF_SHA1_PRK_LEN])
{
    if (prk == NULL) return false;
    if (saltLen < 0 || (salt == NULL && saltLen > 0) || ikmLen < 0 || (ikm == NULL && ikmLen > 0))
    {
        DSecureZero(prk, HKDF_SHA1_PRK_LEN);
        return false;
    }

    if (saltLen == 0)
    {
        DByte zeroSalt[HKDF_SHA1_PRK_LEN] = { 0 };
        DHMAC::HMAC_SHA1(zeroSalt, HKDF_SHA1_PRK_LEN, ikm, ikmLen, prk);
        DSecureZero(zeroSalt, sizeof(zeroSalt));
    }
    else
    {
        DHMAC::HMAC_SHA1(salt, saltLen, ikm, ikmLen, prk);
    }
    return true;
}

DVoid DHKDF::Extract_SHA1(const DByte* salt, DInt32 saltLen, const DByte* ikm, DInt32 ikmLen,
                          DByte prk[HKDF_SHA1_PRK_LEN])
{
    (DVoid) TryExtract_SHA1(salt, saltLen, ikm, ikmLen, prk);
}

DInt32 DHKDF::Expand_SHA1(const DByte prk[HKDF_SHA1_PRK_LEN], const DByte* info, DInt32 infoLen, DByte* okm,
                          DInt32 okmLen)
{
    return Expand32Core(DHMAC::Hash_SHA1, HMAC_SHA1_LEN, prk, info, infoLen, okm, okmLen);
}

DInt32 DHKDF::ExtractAndExpand_SHA1(const DByte* salt, DInt32 saltLen, const DByte* ikm, DInt32 ikmLen,
                                    const DByte* info, DInt32 infoLen, DByte* okm, DInt32 okmLen)
{
    if (okm == NULL || okmLen <= 0 || okmLen > HKDF_SHA1_MAX_OKM) return 0;
    if (infoLen < 0 || infoLen > kMaxInfoLen || (info == NULL && infoLen > 0))
    {
        DSecureZero(okm, (DSizeT)okmLen);
        return 0;
    }

    DByte prk[HKDF_SHA1_PRK_LEN] = { 0 };
    if (!TryExtract_SHA1(salt, saltLen, ikm, ikmLen, prk))
    {
        DSecureZero(okm, (DSizeT)okmLen);
        return 0;
    }
    const DInt32 ret = Expand_SHA1(prk, info, infoLen, okm, okmLen);
    DSecureZero(prk, sizeof(prk));
    return ret;
}

// ============================================================================
// Modern DBuffer Overloads & Verification
// ============================================================================

DBuffer DHKDF::Extract_SHA256(const DBuffer& salt, const DBuffer& ikm)
{
    DBuffer prk(HKDF_SHA256_PRK_LEN, false);
    if (prk.GetSize() != HKDF_SHA256_PRK_LEN) return DBuffer();
    if (!TryExtract_SHA256(salt.GetBuf(), (DInt32)salt.GetSize(), ikm.GetBuf(), (DInt32)ikm.GetSize(), prk.GetBuf()))
    {
        return DBuffer();
    }
    return prk;
}

DBuffer DHKDF::Expand_SHA256(const DBuffer& prk, const DBuffer& info, DInt32 okmLen)
{
    if (okmLen <= 0 || okmLen > HKDF_SHA256_MAX_OKM || prk.GetSize() != HKDF_SHA256_PRK_LEN) return DBuffer();
    DBuffer okm((DUInt32)okmLen, false);
    if ((DInt32)okm.GetSize() != okmLen) return DBuffer();
    if (Expand_SHA256(prk.GetBuf(), info.GetBuf(), (DInt32)info.GetSize(), okm.GetBuf(), okmLen) != okmLen)
    {
        return DBuffer();
    }
    return okm;
}

DBuffer DHKDF::ExtractAndExpand_SHA256(const DBuffer& salt, const DBuffer& ikm, const DBuffer& info, DInt32 okmLen)
{
    if (okmLen <= 0 || okmLen > HKDF_SHA256_MAX_OKM) return DBuffer();
    DBuffer okm((DUInt32)okmLen, false);
    if ((DInt32)okm.GetSize() != okmLen) return DBuffer();
    if (ExtractAndExpand_SHA256(salt.GetBuf(), (DInt32)salt.GetSize(), ikm.GetBuf(), (DInt32)ikm.GetSize(),
                                info.GetBuf(), (DInt32)info.GetSize(), okm.GetBuf(), okmLen) != okmLen)
    {
        return DBuffer();
    }
    return okm;
}

DBuffer DHKDF::Derive256(const DBuffer& ikm, const DBuffer& salt, const DBuffer& info, DInt32 okmLen)
{
    return ExtractAndExpand_SHA256(salt, ikm, info, okmLen);
}

DBuffer DHKDF::ExpandLabel_SHA256(const DBuffer& secret, DCStr label, const DBuffer& context, DInt32 outLen)
{
    if (outLen <= 0 || outLen > HKDF_SHA256_MAX_OKM || secret.GetSize() != HKDF_SHA256_PRK_LEN) return DBuffer();
    DBuffer out((DUInt32)outLen, false);
    if ((DInt32)out.GetSize() != outLen) return DBuffer();
    if (ExpandLabel_SHA256(secret.GetBuf(), label, context.GetBuf(), (DInt32)context.GetSize(), out.GetBuf(), outLen) !=
        outLen)
    {
        return DBuffer();
    }
    return out;
}

DBuffer DHKDF::DeriveSecret_SHA256(const DBuffer& secret, DCStr label, const DBuffer& messages)
{
    if (secret.GetSize() != HKDF_SHA256_PRK_LEN) return DBuffer();
    DBuffer out(HKDF_SHA256_PRK_LEN, false);
    if (out.GetSize() != HKDF_SHA256_PRK_LEN) return DBuffer();
    if (DeriveSecret_SHA256(secret.GetBuf(), label, messages.GetBuf(), (DInt32)messages.GetSize(), out.GetBuf()) !=
        HKDF_SHA256_PRK_LEN)
    {
        return DBuffer();
    }
    return out;
}

DBuffer DHKDF::Extract_SHA384(const DBuffer& salt, const DBuffer& ikm)
{
    DBuffer prk(HKDF_SHA384_PRK_LEN, false);
    if (prk.GetSize() != HKDF_SHA384_PRK_LEN) return DBuffer();
    if (!TryExtract_SHA384(salt.GetBuf(), (DInt32)salt.GetSize(), ikm.GetBuf(), (DInt32)ikm.GetSize(), prk.GetBuf()))
    {
        return DBuffer();
    }
    return prk;
}

DBuffer DHKDF::Expand_SHA384(const DBuffer& prk, const DBuffer& info, DInt32 okmLen)
{
    if (okmLen <= 0 || okmLen > HKDF_SHA384_MAX_OKM || prk.GetSize() != HKDF_SHA384_PRK_LEN) return DBuffer();
    DBuffer okm((DUInt32)okmLen, false);
    if ((DInt32)okm.GetSize() != okmLen) return DBuffer();
    if (Expand_SHA384(prk.GetBuf(), info.GetBuf(), (DInt32)info.GetSize(), okm.GetBuf(), okmLen) != okmLen)
    {
        return DBuffer();
    }
    return okm;
}

DBuffer DHKDF::ExtractAndExpand_SHA384(const DBuffer& salt, const DBuffer& ikm, const DBuffer& info, DInt32 okmLen)
{
    if (okmLen <= 0 || okmLen > HKDF_SHA384_MAX_OKM) return DBuffer();
    DBuffer okm((DUInt32)okmLen, false);
    if ((DInt32)okm.GetSize() != okmLen) return DBuffer();
    if (ExtractAndExpand_SHA384(salt.GetBuf(), (DInt32)salt.GetSize(), ikm.GetBuf(), (DInt32)ikm.GetSize(),
                                info.GetBuf(), (DInt32)info.GetSize(), okm.GetBuf(), okmLen) != okmLen)
    {
        return DBuffer();
    }
    return okm;
}

DBuffer DHKDF::Derive384(const DBuffer& ikm, const DBuffer& salt, const DBuffer& info, DInt32 okmLen)
{
    return ExtractAndExpand_SHA384(salt, ikm, info, okmLen);
}

DBuffer DHKDF::ExpandLabel_SHA384(const DBuffer& secret, DCStr label, const DBuffer& context, DInt32 outLen)
{
    if (outLen <= 0 || outLen > HKDF_SHA384_MAX_OKM || secret.GetSize() != HKDF_SHA384_PRK_LEN) return DBuffer();
    DBuffer out((DUInt32)outLen, false);
    if ((DInt32)out.GetSize() != outLen) return DBuffer();
    if (ExpandLabel_SHA384(secret.GetBuf(), label, context.GetBuf(), (DInt32)context.GetSize(), out.GetBuf(), outLen) !=
        outLen)
    {
        return DBuffer();
    }
    return out;
}

DBuffer DHKDF::DeriveSecret_SHA384(const DBuffer& secret, DCStr label, const DBuffer& messages)
{
    if (secret.GetSize() != HKDF_SHA384_PRK_LEN) return DBuffer();
    DBuffer out(HKDF_SHA384_PRK_LEN, false);
    if (out.GetSize() != HKDF_SHA384_PRK_LEN) return DBuffer();
    if (DeriveSecret_SHA384(secret.GetBuf(), label, messages.GetBuf(), (DInt32)messages.GetSize(), out.GetBuf()) !=
        HKDF_SHA384_PRK_LEN)
    {
        return DBuffer();
    }
    return out;
}

DBuffer DHKDF::Extract_SHA512(const DBuffer& salt, const DBuffer& ikm)
{
    DBuffer prk(HKDF_SHA512_PRK_LEN, false);
    if (prk.GetSize() != HKDF_SHA512_PRK_LEN) return DBuffer();
    if (!TryExtract_SHA512(salt.GetBuf(), (DInt32)salt.GetSize(), ikm.GetBuf(), (DInt32)ikm.GetSize(), prk.GetBuf()))
    {
        return DBuffer();
    }
    return prk;
}

DBuffer DHKDF::Expand_SHA512(const DBuffer& prk, const DBuffer& info, DInt32 okmLen)
{
    if (okmLen <= 0 || okmLen > HKDF_SHA512_MAX_OKM || prk.GetSize() != HKDF_SHA512_PRK_LEN) return DBuffer();
    DBuffer okm((DUInt32)okmLen, false);
    if ((DInt32)okm.GetSize() != okmLen) return DBuffer();
    if (Expand_SHA512(prk.GetBuf(), info.GetBuf(), (DInt32)info.GetSize(), okm.GetBuf(), okmLen) != okmLen)
    {
        return DBuffer();
    }
    return okm;
}

DBuffer DHKDF::ExtractAndExpand_SHA512(const DBuffer& salt, const DBuffer& ikm, const DBuffer& info, DInt32 okmLen)
{
    if (okmLen <= 0 || okmLen > HKDF_SHA512_MAX_OKM) return DBuffer();
    DBuffer okm((DUInt32)okmLen, false);
    if ((DInt32)okm.GetSize() != okmLen) return DBuffer();
    if (ExtractAndExpand_SHA512(salt.GetBuf(), (DInt32)salt.GetSize(), ikm.GetBuf(), (DInt32)ikm.GetSize(),
                                info.GetBuf(), (DInt32)info.GetSize(), okm.GetBuf(), okmLen) != okmLen)
    {
        return DBuffer();
    }
    return okm;
}

DBuffer DHKDF::Derive512(const DBuffer& ikm, const DBuffer& salt, const DBuffer& info, DInt32 okmLen)
{
    return ExtractAndExpand_SHA512(salt, ikm, info, okmLen);
}

DBuffer DHKDF::ExpandLabel_SHA512(const DBuffer& secret, DCStr label, const DBuffer& context, DInt32 outLen)
{
    if (outLen <= 0 || outLen > HKDF_SHA512_MAX_OKM || secret.GetSize() != HKDF_SHA512_PRK_LEN) return DBuffer();
    DBuffer out((DUInt32)outLen, false);
    if ((DInt32)out.GetSize() != outLen) return DBuffer();
    if (ExpandLabel_SHA512(secret.GetBuf(), label, context.GetBuf(), (DInt32)context.GetSize(), out.GetBuf(), outLen) !=
        outLen)
    {
        return DBuffer();
    }
    return out;
}

DBuffer DHKDF::DeriveSecret_SHA512(const DBuffer& secret, DCStr label, const DBuffer& messages)
{
    if (secret.GetSize() != HKDF_SHA512_PRK_LEN) return DBuffer();
    DBuffer out(HKDF_SHA512_PRK_LEN, false);
    if (out.GetSize() != HKDF_SHA512_PRK_LEN) return DBuffer();
    if (DeriveSecret_SHA512(secret.GetBuf(), label, messages.GetBuf(), (DInt32)messages.GetSize(), out.GetBuf()) !=
        HKDF_SHA512_PRK_LEN)
    {
        return DBuffer();
    }
    return out;
}

DBool DHKDF::Verify(const DByte* okm, const DByte* expected, DInt32 len) noexcept
{
    if (okm == NULL || expected == NULL || len <= 0) return false;
    return DSecureCompare::Equal(okm, expected, len);
}

DBool DHKDF::Verify(const DBuffer& okm, const DBuffer& expected) noexcept
{
    if (okm.GetSize() == 0 || okm.GetSize() != expected.GetSize()) return false;
    return DSecureCompare::Equal(okm.GetBuf(), expected.GetBuf(), (DInt32)okm.GetSize());
}
