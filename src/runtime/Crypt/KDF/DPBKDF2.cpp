//
//  DPBKDF2.cpp
//
//  RFC 8018 §5.2 PBKDF2 高性能实现：
//    - 预计算 DHMAC::Midstate32 / Midstate64，每轮仅执行 2 次单块压缩且无内层 volatile 清零
//    - 流式吸收 salt + 4B 大端块序号，零堆分配支持高达 16 MiB salt
//    - 严防 (ptr == NULL && len > 0) 静默退化与 dk / password / salt 原地覆盖
//

#include "DPBKDF2.h"
#include "Crypt/MAC/DHMAC.h"
#include "Crypt/Misc/DSecureCompare.h"
#include "Base/DStdLib.h"
#include "Base/DByteOrder.h"
#include "Base/DMemAlloc.h"
#include "Base/DBuffer.h"

namespace
{

static DBool ValidateCommonParams(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                                  DInt32 iterations, DByte* dk, DInt32 dkLen) noexcept
{
    if (dk == NULL || dkLen <= 0 || dkLen > DPBKDF2_MAX_DK_LEN) return false;
    if (iterations <= 0 || iterations > DPBKDF2_MAX_ITERATIONS || passwordLen < 0 ||
        (password == NULL && passwordLen > 0) || saltLen < 0 || saltLen > DPBKDF2_MAX_SALT_LEN ||
        (salt == NULL && saltLen > 0))
    {
        DSecureZero(dk, (DSizeT)dkLen);
        return false;
    }
    return true;
}

static DBool Derive32(DByte hashId, DInt32 hLen, const DByte* password, DInt32 passwordLen, const DByte* salt,
                      DInt32 saltLen, DInt32 iterations, DByte* dk, DInt32 dkLen)
{
    if (!ValidateCommonParams(password, passwordLen, salt, saltLen, iterations, dk, dkLen)) return false;

    // 1. 预计算双中间态：吸收完 password 后后续不再读取 password，天然免疫 dk == password 原地覆盖
    DHMAC::Midstate32 mid;
    if (!DHMAC::InitMidstate32(&mid, hashId, password, passwordLen))
    {
        DSecureZero(dk, (DSizeT)dkLen);
        return false;
    }

    // 2. 仅当跨多块 (dkLen > hLen) 且 dk 与 salt 发生内存重叠时才备份 salt；常规路径 100% 零堆分配流式吸收
    DBuffer saltCopy;
    const DByte* saltPtr = salt;
    if (saltLen > 0 && dkLen > hLen && DSecureCompare::BuffersOverlap(dk, (DSizeT)dkLen, salt, (DSizeT)saltLen))
    {
        saltCopy = DBuffer(salt, (DUInt32)saltLen);
        if (saltCopy.GetSize() != (DUInt32)saltLen)
        {
            DHMAC::CleanupMidstate32(&mid);
            DSecureZero(dk, (DSizeT)dkLen);
            return false;
        }
        saltPtr = saltCopy.GetBuf();
    }

    DByte U[HMAC_SHA256_LEN] = { 0 };
    DByte T[HMAC_SHA256_LEN] = { 0 };
    const DInt32 numBlocks = (dkLen + hLen - 1) / hLen;
    DInt32 written = 0;

    for (DInt32 i = 1; i <= numBlocks; i++)
    {
        DByte ctrBE[4];
        DByteOrder::StoreBE32(ctrBE, (DUInt32)i);

        // U_1 = HMAC(P, salt || INT_32_BE(i))
        if (saltLen <= 51)
        {
            DByte firstMsg[56];
            if (saltLen > 0) DStdLib::memcpy(firstMsg, saltPtr, (DSizeT)saltLen);
            DStdLib::memcpy(firstMsg + saltLen, ctrBE, 4);
            DHMAC::PRFShortFromMidstate32(&mid, firstMsg, saltLen + 4, U);
            DSecureZero(firstMsg, sizeof(firstMsg));
        }
        else
        {
            DHMAC_ctx32 hctx;
            DHMAC::InitFromMidstate32(&hctx, &mid);
            DHMAC::HMAC_Update32(&hctx, saltPtr, saltLen);
            DHMAC::HMAC_Update32(&hctx, ctrBE, 4);
            if (hashId == DHMAC::Hash_SHA1)
                DHMAC::HMAC_SHA1_Final(&hctx, U);
            else if (hashId == DHMAC::Hash_SHA224)
                DHMAC::HMAC_SHA224_Final(&hctx, U);
            else
                DHMAC::HMAC_SHA256_Final(&hctx, U);
        }

        DStdLib::memcpy(T, U, (DSizeT)hLen);

        // 热循环 j = 2..c：32-bit word 批量异或 + 双中间态快速单块 PRF
        for (DInt32 j = 2; j <= iterations; j++)
        {
            DHMAC::PRFShortFromMidstate32(&mid, U, hLen, U);
            for (DInt32 k = 0; k < hLen; k += 4)
            {
                const DUInt32 tw = DByteOrder::LoadLE32(T + k) ^ DByteOrder::LoadLE32(U + k);
                DByteOrder::StoreLE32(T + k, tw);
            }
        }

        const DInt32 take = (dkLen - written < hLen) ? (dkLen - written) : hLen;
        DStdLib::memcpy(dk + written, T, (DSizeT)take);
        written += take;
    }

    DSecureZero(U, sizeof(U));
    DSecureZero(T, sizeof(T));
    DHMAC::CleanupMidstate32(&mid);
    saltCopy.SecureWipe();
    return true;
}

static DBool Derive64(DByte hashId, DInt32 hLen, const DByte* password, DInt32 passwordLen, const DByte* salt,
                      DInt32 saltLen, DInt32 iterations, DByte* dk, DInt32 dkLen)
{
    if (!ValidateCommonParams(password, passwordLen, salt, saltLen, iterations, dk, dkLen)) return false;

    DHMAC::Midstate64 mid;
    if (!DHMAC::InitMidstate64(&mid, hashId, password, passwordLen))
    {
        DSecureZero(dk, (DSizeT)dkLen);
        return false;
    }

    DBuffer saltCopy;
    const DByte* saltPtr = salt;
    if (saltLen > 0 && dkLen > hLen && DSecureCompare::BuffersOverlap(dk, (DSizeT)dkLen, salt, (DSizeT)saltLen))
    {
        saltCopy = DBuffer(salt, (DUInt32)saltLen);
        if (saltCopy.GetSize() != (DUInt32)saltLen)
        {
            DHMAC::CleanupMidstate64(&mid);
            DSecureZero(dk, (DSizeT)dkLen);
            return false;
        }
        saltPtr = saltCopy.GetBuf();
    }

    DByte U[HMAC_SHA512_LEN] = { 0 };
    DByte T[HMAC_SHA512_LEN] = { 0 };
    const DInt32 numBlocks = (dkLen + hLen - 1) / hLen;
    DInt32 written = 0;

    for (DInt32 i = 1; i <= numBlocks; i++)
    {
        DByte ctrBE[4];
        DByteOrder::StoreBE32(ctrBE, (DUInt32)i);

        if (saltLen <= 107)
        {
            DByte firstMsg[112];
            if (saltLen > 0) DStdLib::memcpy(firstMsg, saltPtr, (DSizeT)saltLen);
            DStdLib::memcpy(firstMsg + saltLen, ctrBE, 4);
            DHMAC::PRFShortFromMidstate64(&mid, firstMsg, saltLen + 4, U);
            DSecureZero(firstMsg, sizeof(firstMsg));
        }
        else
        {
            DHMAC_ctx64 hctx;
            DHMAC::InitFromMidstate64(&hctx, &mid);
            DHMAC::HMAC_Update64(&hctx, saltPtr, saltLen);
            DHMAC::HMAC_Update64(&hctx, ctrBE, 4);
            if (hashId == DHMAC::Hash_SHA384)
                DHMAC::HMAC_SHA384_Final(&hctx, U);
            else
                DHMAC::HMAC_SHA512_Final(&hctx, U);
        }

        DStdLib::memcpy(T, U, (DSizeT)hLen);

        for (DInt32 j = 2; j <= iterations; j++)
        {
            DHMAC::PRFShortFromMidstate64(&mid, U, hLen, U);
            for (DInt32 k = 0; k < hLen; k += 8)
            {
                const DUInt64 tw = DByteOrder::LoadLE64(T + k) ^ DByteOrder::LoadLE64(U + k);
                DByteOrder::StoreLE64(T + k, tw);
            }
        }

        const DInt32 take = (dkLen - written < hLen) ? (dkLen - written) : hLen;
        DStdLib::memcpy(dk + written, T, (DSizeT)take);
        written += take;
    }

    DSecureZero(U, sizeof(U));
    DSecureZero(T, sizeof(T));
    DHMAC::CleanupMidstate64(&mid);
    saltCopy.SecureWipe();
    return true;
}

typedef DBool (*DeriveFn)(const DByte*, DInt32, const DByte*, DInt32, DInt32, DByte*, DInt32);

static DBool VerifyCommon(DeriveFn fn, const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                          DInt32 iterations, const DByte* expectedDk, DInt32 dkLen)
{
    if (expectedDk == NULL || dkLen <= 0 || dkLen > DPBKDF2_MAX_DK_LEN) return false;
    DByte* derived = (DByte*)DALLOC((DSizeT)dkLen);
    if (derived == NULL) return false;
    DBool ok = fn(password, passwordLen, salt, saltLen, iterations, derived, dkLen);
    if (ok)
    {
        ok = DSecureCompare::Equal(derived, expectedDk, dkLen);
    }
    DSecureZero(derived, (DSizeT)dkLen);
    DFREE(derived);
    return ok;
}

static DBuffer DeriveBufferCommon(DeriveFn fn, const DBuffer& password, const DBuffer& salt, DInt32 iterations,
                                  DInt32 dkLen)
{
    if (dkLen <= 0 || dkLen > DPBKDF2_MAX_DK_LEN) return DBuffer();
    DBuffer out((DUInt32)dkLen);
    if (out.GetSize() != (DUInt32)dkLen) return DBuffer();
    if (!fn((const DByte*)password.GetBuf(), (DInt32)password.GetSize(), (const DByte*)salt.GetBuf(),
            (DInt32)salt.GetSize(), iterations, out.GetBuf(), dkLen))
    {
        out.SecureWipe();
        return DBuffer();
    }
    return out;
}

}  // namespace

DBool DPBKDF2::DeriveKey_SHA1(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                              DInt32 iterations, DByte* dk, DInt32 dkLen)
{
    return Derive32(DHMAC::Hash_SHA1, HMAC_SHA1_LEN, password, passwordLen, salt, saltLen, iterations, dk, dkLen);
}

DBool DPBKDF2::DeriveKey_SHA224(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                                DInt32 iterations, DByte* dk, DInt32 dkLen)
{
    return Derive32(DHMAC::Hash_SHA224, HMAC_SHA224_LEN, password, passwordLen, salt, saltLen, iterations, dk, dkLen);
}

DBool DPBKDF2::DeriveKey_SHA256(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                                DInt32 iterations, DByte* dk, DInt32 dkLen)
{
    return Derive32(DHMAC::Hash_SHA256, HMAC_SHA256_LEN, password, passwordLen, salt, saltLen, iterations, dk, dkLen);
}

DBool DPBKDF2::DeriveKey_SHA384(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                                DInt32 iterations, DByte* dk, DInt32 dkLen)
{
    return Derive64(DHMAC::Hash_SHA384, HMAC_SHA384_LEN, password, passwordLen, salt, saltLen, iterations, dk, dkLen);
}

DBool DPBKDF2::DeriveKey_SHA512(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                                DInt32 iterations, DByte* dk, DInt32 dkLen)
{
    return Derive64(DHMAC::Hash_SHA512, HMAC_SHA512_LEN, password, passwordLen, salt, saltLen, iterations, dk, dkLen);
}

DBool DPBKDF2::Verify_SHA1(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                           DInt32 iterations, const DByte* expectedDk, DInt32 dkLen)
{
    return VerifyCommon(&DeriveKey_SHA1, password, passwordLen, salt, saltLen, iterations, expectedDk, dkLen);
}

DBool DPBKDF2::Verify_SHA256(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                             DInt32 iterations, const DByte* expectedDk, DInt32 dkLen)
{
    return VerifyCommon(&DeriveKey_SHA256, password, passwordLen, salt, saltLen, iterations, expectedDk, dkLen);
}

DBool DPBKDF2::Verify_SHA384(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                             DInt32 iterations, const DByte* expectedDk, DInt32 dkLen)
{
    return VerifyCommon(&DeriveKey_SHA384, password, passwordLen, salt, saltLen, iterations, expectedDk, dkLen);
}

DBool DPBKDF2::Verify_SHA512(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                             DInt32 iterations, const DByte* expectedDk, DInt32 dkLen)
{
    return VerifyCommon(&DeriveKey_SHA512, password, passwordLen, salt, saltLen, iterations, expectedDk, dkLen);
}

DBuffer DPBKDF2::DeriveKey_SHA1(const DBuffer& password, const DBuffer& salt, DInt32 iterations, DInt32 dkLen)
{
    return DeriveBufferCommon(&DeriveKey_SHA1, password, salt, iterations, dkLen);
}

DBuffer DPBKDF2::DeriveKey_SHA224(const DBuffer& password, const DBuffer& salt, DInt32 iterations, DInt32 dkLen)
{
    return DeriveBufferCommon(&DeriveKey_SHA224, password, salt, iterations, dkLen);
}

DBuffer DPBKDF2::DeriveKey_SHA256(const DBuffer& password, const DBuffer& salt, DInt32 iterations, DInt32 dkLen)
{
    return DeriveBufferCommon(&DeriveKey_SHA256, password, salt, iterations, dkLen);
}

DBuffer DPBKDF2::DeriveKey_SHA384(const DBuffer& password, const DBuffer& salt, DInt32 iterations, DInt32 dkLen)
{
    return DeriveBufferCommon(&DeriveKey_SHA384, password, salt, iterations, dkLen);
}

DBuffer DPBKDF2::DeriveKey_SHA512(const DBuffer& password, const DBuffer& salt, DInt32 iterations, DInt32 dkLen)
{
    return DeriveBufferCommon(&DeriveKey_SHA512, password, salt, iterations, dkLen);
}

DBool DPBKDF2::Verify_SHA1(const DBuffer& password, const DBuffer& salt, DInt32 iterations, const DBuffer& expectedDk)
{
    if (expectedDk.GetSize() == 0) return false;
    return Verify_SHA1((const DByte*)password.GetBuf(), (DInt32)password.GetSize(), (const DByte*)salt.GetBuf(),
                       (DInt32)salt.GetSize(), iterations, (const DByte*)expectedDk.GetBuf(),
                       (DInt32)expectedDk.GetSize());
}

DBool DPBKDF2::Verify_SHA256(const DBuffer& password, const DBuffer& salt, DInt32 iterations, const DBuffer& expectedDk)
{
    if (expectedDk.GetSize() == 0) return false;
    return Verify_SHA256((const DByte*)password.GetBuf(), (DInt32)password.GetSize(), (const DByte*)salt.GetBuf(),
                         (DInt32)salt.GetSize(), iterations, (const DByte*)expectedDk.GetBuf(),
                         (DInt32)expectedDk.GetSize());
}

DBool DPBKDF2::Verify_SHA384(const DBuffer& password, const DBuffer& salt, DInt32 iterations, const DBuffer& expectedDk)
{
    if (expectedDk.GetSize() == 0) return false;
    return Verify_SHA384((const DByte*)password.GetBuf(), (DInt32)password.GetSize(), (const DByte*)salt.GetBuf(),
                         (DInt32)salt.GetSize(), iterations, (const DByte*)expectedDk.GetBuf(),
                         (DInt32)expectedDk.GetSize());
}

DBool DPBKDF2::Verify_SHA512(const DBuffer& password, const DBuffer& salt, DInt32 iterations, const DBuffer& expectedDk)
{
    if (expectedDk.GetSize() == 0) return false;
    return Verify_SHA512((const DByte*)password.GetBuf(), (DInt32)password.GetSize(), (const DByte*)salt.GetBuf(),
                         (DInt32)salt.GetSize(), iterations, (const DByte*)expectedDk.GetBuf(),
                         (DInt32)expectedDk.GetSize());
}

DBool DPBKDF2::IsFipsCompliantParams(DInt32 passwordLen, DInt32 saltLen, DInt32 iterations, DInt32 dkLen)
{
    if (passwordLen < 1) return false;
    if (saltLen < DPBKDF2_FIPS_MIN_SALT_LEN || saltLen > DPBKDF2_MAX_SALT_LEN) return false;
    if (iterations < DPBKDF2_FIPS_MIN_ITERATIONS || iterations > DPBKDF2_MAX_ITERATIONS) return false;
    if (dkLen < DPBKDF2_FIPS_MIN_DK_LEN || dkLen > DPBKDF2_MAX_DK_LEN) return false;
    return true;
}

DBool DPBKDF2::DeriveKey_SHA256_FIPS(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                                     DInt32 iterations, DByte* dk, DInt32 dkLen)
{
    if (!IsFipsCompliantParams(passwordLen, saltLen, iterations, dkLen))
    {
        if (dk != NULL && dkLen > 0 && dkLen <= DPBKDF2_MAX_DK_LEN) DSecureZero(dk, (DSizeT)dkLen);
        return false;
    }
    return DeriveKey_SHA256(password, passwordLen, salt, saltLen, iterations, dk, dkLen);
}

DBool DPBKDF2::DeriveKey_SHA512_FIPS(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                                     DInt32 iterations, DByte* dk, DInt32 dkLen)
{
    if (!IsFipsCompliantParams(passwordLen, saltLen, iterations, dkLen))
    {
        if (dk != NULL && dkLen > 0 && dkLen <= DPBKDF2_MAX_DK_LEN) DSecureZero(dk, (DSizeT)dkLen);
        return false;
    }
    return DeriveKey_SHA512(password, passwordLen, salt, saltLen, iterations, dk, dkLen);
}
