//
//  DRSAPSS.cpp
//
//  RSA-PSS (RFC 8017 §8.1 / §9.1) — SHA-1 / SHA-256 / SHA-384 / SHA-512.
//

#include "DRSAPSS.h"
#include "Base/DByteOrder.h"
#include "Base/DStdLib.h"
#include "Base/DMemAlloc.h"
#include "Crypt/DRBG/DCSPRNG.h"
#include "Crypt/Hash/DDigest.h"
#include "Crypt/Misc/DSecureCompare.h"

namespace
{

typedef DVoid (*HashFn)(const DByte* in, DInt32 len, DByte* out, DInt32 outLen);

static DVoid SHA1_FN(const DByte* in, DInt32 len, DByte* out, DInt32 outLen)
{
    DUInt32 h[5];
    DDigest::sha1_hash((DByte*)in, len, h);
    DByte tmp[20];
    for (DInt32 w = 0; w < 5; w++)
        DByteOrder::StoreBE32(tmp + w * 4, DByteOrder::Swap32(h[w]));
    const DInt32 take = (outLen < 20) ? outLen : 20;
    if (take > 0) DMemCopy(out, take, tmp, take);
    DSecureZero(tmp, sizeof(tmp));
    DSecureZero(h, sizeof(h));
}

static DVoid SHA256_FN(const DByte* in, DInt32 len, DByte* out, DInt32 outLen)
{
    DUInt32 h[8];
    DDigest::sha256_hash((DByte*)in, len, h);
    DByte tmp[32];
    for (DInt32 w = 0; w < 8; w++)
        DByteOrder::StoreBE32(tmp + w * 4, DByteOrder::Swap32(h[w]));
    const DInt32 take = (outLen < 32) ? outLen : 32;
    if (take > 0) DMemCopy(out, take, tmp, take);
    DSecureZero(tmp, sizeof(tmp));
    DSecureZero(h, sizeof(h));
}

static DVoid SHA384_FN(const DByte* in, DInt32 len, DByte* out, DInt32 outLen)
{
    DUInt64 h[6];
    DDigest::sha384_hash((DByte*)in, len, h);
    DByte tmp[48];
    for (DInt32 w = 0; w < 6; w++)
        DByteOrder::StoreBE64(tmp + w * 8, h[w]);
    const DInt32 take = (outLen < 48) ? outLen : 48;
    if (take > 0) DMemCopy(out, take, tmp, take);
    DSecureZero(tmp, sizeof(tmp));
    DSecureZero(h, sizeof(h));
}

static DVoid SHA512_FN(const DByte* in, DInt32 len, DByte* out, DInt32 outLen)
{
    DUInt64 h[8];
    DDigest::sha512_hash((DByte*)in, len, h);
    DByte tmp[64];
    for (DInt32 w = 0; w < 8; w++)
        DByteOrder::StoreBE64(tmp + w * 8, h[w]);
    const DInt32 take = (outLen < 64) ? outLen : 64;
    if (take > 0) DMemCopy(out, take, tmp, take);
    DSecureZero(tmp, sizeof(tmp));
    DSecureZero(h, sizeof(h));
}

// MGF1 (RFC 8017 §B.2.1)
static DBool MGF1(HashFn hashFn, DInt32 hLen, const DByte* seed, DInt32 seedLen, DByte* mask, DInt32 maskLen)
{
    if (mask == NULL || maskLen <= 0) return false;
    if (seed == NULL || seedLen < 0 || hLen <= 0)
    {
        DMemZero(mask, maskLen);
        return false;
    }
    DByte stackBuf[520];
    const DInt32 bufLen = seedLen + 4;
    DByte* buf = (bufLen <= (DInt32)sizeof(stackBuf)) ? stackBuf : (DByte*)DALLOC(bufLen);
    if (!buf)
    {
        DMemZero(mask, maskLen);
        return false;
    }
    if (seedLen > 0) DMemCopy(buf, seedLen, seed, seedLen);

    DInt32 written = 0;
    DUInt32 counter = 0;
    DByte block[64];
    while (written < maskLen)
    {
        DByteOrder::StoreBE32(buf + seedLen, counter);
        hashFn(buf, bufLen, block, hLen);
        const DInt32 take = (maskLen - written < hLen) ? (maskLen - written) : hLen;
        DMemCopy(mask + written, take, block, take);
        written += take;
        counter++;
    }
    DSecureZero(block, sizeof(block));
    DSecureZero(buf, (DSizeT)bufLen);
    if (buf != stackBuf) DFREE(buf);
    return true;
}

static DBool _GetTrimmedBigEndian(const DBigNumHD& bn, const DByte** outPtr, DInt32* outLen) noexcept
{
    if (bn.IsNull() || bn.GetSign() != 0) return false;
    const DByte* p = bn.GetIntData();
    DInt32 len = bn.GetDataLength();
    if (p == NULL || len <= 0) return false;
    DInt32 off = 0;
    while (off < len && p[off] == 0)
        off++;
    if (off >= len) return false;
    *outPtr = p + off;
    *outLen = len - off;
    return true;
}

static DBool _IsValidRsaPublicKey(const DRSAKey& pub, const DByte** nPtr, DInt32* nLen, const DByte** ePtr,
                                  DInt32* eLen) noexcept
{
    if (!_GetTrimmedBigEndian(pub.modulus, nPtr, nLen) || *nLen <= 0) return false;
    if (((*nPtr)[*nLen - 1] & 0x01u) == 0 || (*nLen == 1 && (*nPtr)[0] < 3u)) return false;
    if (!_GetTrimmedBigEndian(pub.exponent, ePtr, eLen) || *eLen <= 0) return false;
    if (((*ePtr)[*eLen - 1] & 0x01u) == 0 || (*eLen == 1 && (*ePtr)[0] < 3u)) return false;
    if (pub.exponent.Compare(pub.modulus) >= 0) return false;
    return true;
}

static DBool _IsValidRsaPrivateKey(const DRSAKey& priv, const DByte** nPtr, DInt32* nLen, const DByte** dPtr,
                                   DInt32* dLen) noexcept
{
    if (!_GetTrimmedBigEndian(priv.modulus, nPtr, nLen) || *nLen <= 0) return false;
    if (((*nPtr)[*nLen - 1] & 0x01u) == 0 || (*nLen == 1 && (*nPtr)[0] < 3u)) return false;
    if (!_GetTrimmedBigEndian(priv.exponent, dPtr, dLen) || *dLen <= 0) return false;
    if (*dLen == 1 && (*dPtr)[0] <= 1u) return false;
    return true;
}

static DInt32 _ResolveSignSaltLen(DInt32 saltLen, DInt32 hLen, DInt32 emLen) noexcept
{
    if (saltLen == RSAPSS_SALTLEN_DIGEST) return hLen;
    if (saltLen == RSAPSS_SALTLEN_MAX) return emLen - hLen - 2;
    return saltLen;
}

// EMSA-PSS-Encode (RFC 8017 §9.1.1) with stack fast-path up to RSA-4096 (0 heap allocations).
static DBool PSS_Encode(HashFn hashFn, DInt32 hLen, const DByte* mHash, const DByte* salt, DInt32 sLen, DInt32 emBits,
                        DByte* EM)
{
    if (!mHash || !EM) return false;
    if (sLen < 0 || (salt == NULL && sLen > 0)) return false;
    if (emBits <= 0) return false;

    const DInt32 emLen = (emBits + 7) / 8;
    if (emLen < hLen + 2 || sLen > emLen - hLen - 2) return false;

    const DInt32 mPrimeLen = 8 + hLen + sLen;
    const DInt32 dbLen = emLen - hLen - 1;
    const DInt32 psLen = emLen - sLen - hLen - 2;

    DByte stackWs[3 * 520];
    const DSizeT wsBytes = (DSizeT)(mPrimeLen + 2 * dbLen);
    DByte* ws = (wsBytes <= sizeof(stackWs)) ? stackWs : (DByte*)DALLOC(wsBytes);
    if (!ws) return false;

    DByte* mPrime = ws;
    DByte* DB = mPrime + mPrimeLen;
    DByte* dbMask = DB + dbLen;

    DMemZero(mPrime, 8);
    DMemCopy(mPrime + 8, hLen, mHash, hLen);
    if (sLen > 0) DMemCopy(mPrime + 8 + hLen, sLen, salt, sLen);

    DByte H[64] = { 0 };
    hashFn(mPrime, mPrimeLen, H, hLen);

    if (psLen > 0) DMemZero(DB, psLen);
    DB[psLen] = 0x01;
    if (sLen > 0) DMemCopy(DB + psLen + 1, sLen, salt, sLen);

    if (!MGF1(hashFn, hLen, H, hLen, dbMask, dbLen))
    {
        DSecureZero(ws, wsBytes);
        if (ws != stackWs) DFREE(ws);
        DSecureZero(H, sizeof(H));
        return false;
    }
    for (DInt32 i = 0; i < dbLen; i++)
        DB[i] ^= dbMask[i];

    const DInt32 leftmostBits = 8 * emLen - emBits;
    if (leftmostBits > 0)
    {
        const DByte mask = (DByte)(0xFFu >> leftmostBits);
        DB[0] &= mask;
    }

    DMemCopy(EM, dbLen, DB, dbLen);
    DMemCopy(EM + dbLen, hLen, H, hLen);
    EM[emLen - 1] = 0xbc;

    DSecureZero(ws, wsBytes);
    if (ws != stackWs) DFREE(ws);
    DSecureZero(H, sizeof(H));
    return true;
}

// EMSA-PSS-Verify (RFC 8017 §9.1.2) supporting explicit sLen >= 0, RSAPSS_SALTLEN_DIGEST, and RSAPSS_SALTLEN_AUTO.
static DBool PSS_Verify(HashFn hashFn, DInt32 hLen, const DByte* mHash, const DByte* EM, DInt32 emLen, DInt32 emBits,
                        DInt32 sLenParam)
{
    if (!mHash || !EM) return false;
    if (emBits <= 0 || emLen < hLen + 2) return false;

    DInt32 expectedSLen = sLenParam;
    if (expectedSLen == RSAPSS_SALTLEN_DIGEST)
    {
        expectedSLen = hLen;
    }
    if (expectedSLen != RSAPSS_SALTLEN_AUTO)
    {
        if (expectedSLen < 0 || expectedSLen > emLen - hLen - 2) return false;
    }

    if (EM[emLen - 1] != 0xbc) return false;

    const DInt32 leftmostBits = 8 * emLen - emBits;
    if (leftmostBits > 0)
    {
        const DByte topMask = (DByte)(0xFFu << (8 - leftmostBits));
        if ((EM[0] & topMask) != 0) return false;
    }

    const DInt32 dbLen = emLen - hLen - 1;
    const DByte* maskedDB = EM;
    const DByte* H = EM + dbLen;

    const DInt32 maxMPrimeLen = 8 + hLen + dbLen;
    DByte stackWs[3 * 520];
    const DSizeT wsBytes = (DSizeT)(2 * dbLen + maxMPrimeLen);
    DByte* ws = (wsBytes <= sizeof(stackWs)) ? stackWs : (DByte*)DALLOC(wsBytes);
    if (!ws) return false;

    DByte* dbMask = ws;
    DByte* DB = dbMask + dbLen;
    DByte* mPrime = DB + dbLen;

    if (!MGF1(hashFn, hLen, H, hLen, dbMask, dbLen))
    {
        DSecureZero(ws, wsBytes);
        if (ws != stackWs) DFREE(ws);
        return false;
    }
    for (DInt32 i = 0; i < dbLen; i++)
        DB[i] = (DByte)(maskedDB[i] ^ dbMask[i]);

    if (leftmostBits > 0)
    {
        const DByte mask = (DByte)(0xFFu >> leftmostBits);
        DB[0] &= mask;
    }

    DInt32 psLen = 0;
    DInt32 actualSLen = 0;
    if (expectedSLen == RSAPSS_SALTLEN_AUTO)
    {
        while (psLen < dbLen && DB[psLen] == 0x00)
            psLen++;
        if (psLen >= dbLen || DB[psLen] != 0x01)
        {
            DSecureZero(ws, wsBytes);
            if (ws != stackWs) DFREE(ws);
            return false;
        }
        actualSLen = dbLen - psLen - 1;
    }
    else
    {
        actualSLen = expectedSLen;
        psLen = emLen - actualSLen - hLen - 2;
        for (DInt32 i = 0; i < psLen; i++)
        {
            if (DB[i] != 0x00)
            {
                DSecureZero(ws, wsBytes);
                if (ws != stackWs) DFREE(ws);
                return false;
            }
        }
        if (DB[psLen] != 0x01)
        {
            DSecureZero(ws, wsBytes);
            if (ws != stackWs) DFREE(ws);
            return false;
        }
    }

    const DInt32 mPrimeLen = 8 + hLen + actualSLen;
    DMemZero(mPrime, 8);
    DMemCopy(mPrime + 8, hLen, mHash, hLen);
    if (actualSLen > 0) DMemCopy(mPrime + 8 + hLen, actualSLen, DB + psLen + 1, actualSLen);

    DByte hPrime[64] = { 0 };
    hashFn(mPrime, mPrimeLen, hPrime, hLen);

    const DBool valid = DSecureCompare::Equal(H, hPrime, hLen);

    DSecureZero(hPrime, sizeof(hPrime));
    DSecureZero(ws, wsBytes);
    if (ws != stackWs) DFREE(ws);
    return valid;
}

static DBool SignPSS_WithSalt(HashFn hashFn, DInt32 hLen, DRSAKey& privKey, const DByte* msg, DInt32 msgLen,
                              const DByte* salt, DInt32 saltLen, DByte* sig)
{
    if (!sig) return false;
    if (msg == NULL && msgLen > 0) return false;
    if (msgLen < 0 || saltLen < 0) return false;
    if (salt == NULL && saltLen > 0) return false;
    if (privKey.modulus.IsNull() || privKey.exponent.IsNull()) return false;

    const DInt32 rawModLen = privKey.modulus.GetDataLength();
    if (rawModLen <= 0) return false;

    const DByte *nBytes = NULL, *dRaw = NULL;
    DInt32 modLen = 0, dRawLen = 0;
    if (!_IsValidRsaPrivateKey(privKey, &nBytes, &modLen, &dRaw, &dRawLen))
    {
        DStdLib::memset(sig, 0, rawModLen);
        return false;
    }

    const DInt32 modBits = (DInt32)privKey.modulus.BitLength();
    if (modBits <= 1)
    {
        DStdLib::memset(sig, 0, modLen);
        return false;
    }
    const DInt32 emBits = modBits - 1;
    const DInt32 emLen = (emBits + 7) / 8;

    DByte mHash[64] = { 0 };
    hashFn(msg, msgLen, mHash, hLen);

    const DInt32 dPadLen = (dRawLen > modLen) ? dRawLen : modLen;
    DByte stackWs[2 * 512];
    const DSizeT wsBytes = (DSizeT)(modLen + dPadLen);
    DByte* ws = (wsBytes <= sizeof(stackWs)) ? stackWs : (DByte*)DALLOC(wsBytes);
    if (!ws)
    {
        DStdLib::memset(sig, 0, modLen);
        DSecureZero(mHash, sizeof(mHash));
        return false;
    }

    DByte* msgBlock = ws;
    DByte* dFixed = msgBlock + modLen;
    DMemZero(msgBlock, modLen);
    DMemZero(dFixed, dPadLen);
    DMemCopy(dFixed + (dPadLen - dRawLen), dRawLen, dRaw, dRawLen);

    const DInt32 pad = modLen - emLen;
    DBool ok = (pad >= 0) && PSS_Encode(hashFn, hLen, mHash, salt, saltLen, emBits, msgBlock + pad);
    if (ok)
    {
        ok = (DSecureCompare::LessThan(msgBlock, nBytes, modLen) != 0) &&
             DBigNumHD::ModPowFixed_CT(msgBlock, (DUInt32)modLen, dFixed, (DUInt32)dPadLen, nBytes, (DUInt32)modLen,
                                       sig);
    }
    if (!ok)
    {
        DStdLib::memset(sig, 0, modLen);
    }

    DSecureZero(ws, wsBytes);
    if (ws != stackWs) DFREE(ws);
    DSecureZero(mHash, sizeof(mHash));
    return ok;
}

static DBool SignPSS(HashFn hashFn, DInt32 hLen, DRSAKey& privKey, const DByte* msg, DInt32 msgLen, DByte* sig,
                     DInt32 saltLenParam)
{
    if (!sig) return false;
    if (privKey.modulus.IsNull() || privKey.exponent.IsNull()) return false;
    const DInt32 modLen = privKey.modulus.GetDataLength();
    if (modLen <= 0) return false;

    const DInt32 modBits = (DInt32)privKey.modulus.BitLength();
    if (modBits <= 1)
    {
        DStdLib::memset(sig, 0, modLen);
        return false;
    }
    const DInt32 emBits = modBits - 1;
    const DInt32 emLen = (emBits + 7) / 8;
    const DInt32 saltLen = _ResolveSignSaltLen(saltLenParam, hLen, emLen);
    if (saltLen < 0 || emLen < hLen + 2 || saltLen > emLen - hLen - 2)
    {
        DStdLib::memset(sig, 0, modLen);
        return false;
    }

    DByte stackSalt[512];
    DByte* salt = (saltLen <= (DInt32)sizeof(stackSalt)) ? stackSalt : (DByte*)DALLOC(saltLen);
    if (!salt)
    {
        DStdLib::memset(sig, 0, modLen);
        return false;
    }
    if (saltLen > 0)
    {
        if (!DCSPRNG::GetBytes(salt, saltLen))
        {
            DSecureZero(salt, (DSizeT)saltLen);
            if (salt != stackSalt) DFREE(salt);
            DStdLib::memset(sig, 0, modLen);
            return false;
        }
    }
    const DBool ok = SignPSS_WithSalt(hashFn, hLen, privKey, msg, msgLen, salt, saltLen, sig);
    DSecureZero(salt, (DSizeT)(saltLen > 0 ? saltLen : 1));
    if (salt != stackSalt) DFREE(salt);
    return ok;
}

static DBool VerifyPSS(HashFn hashFn, DInt32 hLen, DRSAKey& pubKey, const DByte* msg, DInt32 msgLen, const DByte* sig,
                       DInt32 sigLen, DInt32 saltLen)
{
    if (!sig || sigLen <= 0) return false;
    if (msg == NULL && msgLen > 0) return false;
    if (msgLen < 0) return false;
    if (pubKey.modulus.IsNull() || pubKey.exponent.IsNull()) return false;

    const DByte *nBytes = NULL, *eBytes = NULL;
    DInt32 modLen = 0, eLen = 0;
    if (!_IsValidRsaPublicKey(pubKey, &nBytes, &modLen, &eBytes, &eLen)) return false;
    if (sigLen != modLen) return false;

    const DInt32 modBits = (DInt32)pubKey.modulus.BitLength();
    if (modBits <= 1) return false;
    const DInt32 emBits = modBits - 1;
    const DInt32 emLen = (emBits + 7) / 8;
    if (emLen < hLen + 2) return false;

    if (saltLen == RSAPSS_SALTLEN_DIGEST)
    {
        if (hLen > emLen - hLen - 2) return false;
    }
    else if (saltLen != RSAPSS_SALTLEN_AUTO)
    {
        if (saltLen < 0 || saltLen > emLen - hLen - 2) return false;
    }

    if (DSecureCompare::LessThan(sig, nBytes, modLen) == 0) return false;

    DByte stackBlock[512];
    DByte* msgBlock = (modLen <= (DInt32)sizeof(stackBlock)) ? stackBlock : (DByte*)DALLOC(modLen);
    if (!msgBlock) return false;

    if (!DBigNumHD::ModPowPublic(sig, (DUInt32)modLen, eBytes, (DUInt32)eLen, nBytes, (DUInt32)modLen, msgBlock))
    {
        DSecureZero(msgBlock, (DSizeT)modLen);
        if (msgBlock != stackBlock) DFREE(msgBlock);
        return false;
    }

    const DInt32 pad = modLen - emLen;
    for (DInt32 i = 0; i < pad; i++)
    {
        if (msgBlock[i] != 0x00)
        {
            DSecureZero(msgBlock, (DSizeT)modLen);
            if (msgBlock != stackBlock) DFREE(msgBlock);
            return false;
        }
    }
    const DByte* EM = msgBlock + pad;

    DByte mHash[64] = { 0 };
    hashFn(msg, msgLen, mHash, hLen);

    const DBool ok = PSS_Verify(hashFn, hLen, mHash, EM, emLen, emBits, saltLen);
    DSecureZero(msgBlock, (DSizeT)modLen);
    if (msgBlock != stackBlock) DFREE(msgBlock);
    DSecureZero(mHash, sizeof(mHash));
    return ok;
}

static DBool SignPSS_WithSalt_CRT(HashFn hashFn, DInt32 hLen, const DRSAPrivateKeyCRT& privKey, const DByte* msg,
                                  DInt32 msgLen, const DByte* salt, DInt32 saltLen, DByte* sig)
{
    if (!sig) return false;
    if (msg == NULL && msgLen > 0) return false;
    if (msgLen < 0 || saltLen < 0) return false;
    if (salt == NULL && saltLen > 0) return false;
    if (privKey.modulus.IsNull()) return false;

    const DByte* nBytes = NULL;
    DInt32 modLen = 0;
    if (!_GetTrimmedBigEndian(privKey.modulus, &nBytes, &modLen) || modLen <= 0) return false;

    const DInt32 modBits = (DInt32)privKey.modulus.BitLength();
    if (modBits <= 1)
    {
        DStdLib::memset(sig, 0, modLen);
        return false;
    }
    const DInt32 emBits = modBits - 1;
    const DInt32 emLen = (emBits + 7) / 8;

    DByte mHash[64] = { 0 };
    hashFn(msg, msgLen, mHash, hLen);

    DByte stackBlock[512];
    DByte* msgBlock = (modLen <= (DInt32)sizeof(stackBlock)) ? stackBlock : (DByte*)DALLOC(modLen);
    if (!msgBlock)
    {
        DStdLib::memset(sig, 0, modLen);
        DSecureZero(mHash, sizeof(mHash));
        return false;
    }
    DMemZero(msgBlock, modLen);

    const DInt32 pad = modLen - emLen;
    DBool ok = (pad >= 0) && PSS_Encode(hashFn, hLen, mHash, salt, saltLen, emBits, msgBlock + pad);
    if (ok)
    {
        ok = DASymCrypt::rsa_private_op_crt(msgBlock, modLen, sig, modLen, privKey);
    }
    else
    {
        DStdLib::memset(sig, 0, modLen);
    }

    DSecureZero(msgBlock, (DSizeT)modLen);
    if (msgBlock != stackBlock) DFREE(msgBlock);
    DSecureZero(mHash, sizeof(mHash));
    return ok;
}

static DBool SignPSS_CRT(HashFn hashFn, DInt32 hLen, const DRSAPrivateKeyCRT& privKey, const DByte* msg, DInt32 msgLen,
                         DByte* sig, DInt32 saltLenParam)
{
    if (!sig) return false;
    if (privKey.modulus.IsNull()) return false;
    const DInt32 modLen = privKey.modulus.GetDataLength();
    if (modLen <= 0) return false;

    const DInt32 modBits = (DInt32)privKey.modulus.BitLength();
    if (modBits <= 1)
    {
        DStdLib::memset(sig, 0, modLen);
        return false;
    }
    const DInt32 emBits = modBits - 1;
    const DInt32 emLen = (emBits + 7) / 8;
    const DInt32 saltLen = _ResolveSignSaltLen(saltLenParam, hLen, emLen);
    if (saltLen < 0 || emLen < hLen + 2 || saltLen > emLen - hLen - 2)
    {
        DStdLib::memset(sig, 0, modLen);
        return false;
    }

    DByte stackSalt[512];
    DByte* salt = (saltLen <= (DInt32)sizeof(stackSalt)) ? stackSalt : (DByte*)DALLOC(saltLen);
    if (!salt)
    {
        DStdLib::memset(sig, 0, modLen);
        return false;
    }
    if (saltLen > 0)
    {
        if (!DCSPRNG::GetBytes(salt, saltLen))
        {
            DSecureZero(salt, (DSizeT)saltLen);
            if (salt != stackSalt) DFREE(salt);
            DStdLib::memset(sig, 0, modLen);
            return false;
        }
    }
    const DBool ok = SignPSS_WithSalt_CRT(hashFn, hLen, privKey, msg, msgLen, salt, saltLen, sig);
    DSecureZero(salt, (DSizeT)(saltLen > 0 ? saltLen : 1));
    if (salt != stackSalt) DFREE(salt);
    return ok;
}

}  // namespace

// ---- Public API ----

DBool DRSAPSS::SignPSS_SHA1_WithSalt(DRSAKey& privKey, const DByte* msg, DInt32 msgLen, const DByte* salt,
                                     DInt32 saltLen, DByte* sig)
{
    return SignPSS_WithSalt(SHA1_FN, RSAPSS_SHA1_HLEN, privKey, msg, msgLen, salt, saltLen, sig);
}

DBool DRSAPSS::SignPSS_SHA1(DRSAKey& privKey, const DByte* msg, DInt32 msgLen, DByte* sig, DInt32 saltLen)
{
    return SignPSS(SHA1_FN, RSAPSS_SHA1_HLEN, privKey, msg, msgLen, sig, saltLen);
}

DBool DRSAPSS::SignPSS_SHA1_CRT(const DRSAPrivateKeyCRT& privKey, const DByte* msg, DInt32 msgLen, DByte* sig,
                                DInt32 saltLen)
{
    return SignPSS_CRT(SHA1_FN, RSAPSS_SHA1_HLEN, privKey, msg, msgLen, sig, saltLen);
}

DBool DRSAPSS::VerifyPSS_SHA1(DRSAKey& pubKey, const DByte* msg, DInt32 msgLen, const DByte* sig, DInt32 sigLen,
                              DInt32 saltLen)
{
    return VerifyPSS(SHA1_FN, RSAPSS_SHA1_HLEN, pubKey, msg, msgLen, sig, sigLen, saltLen);
}

DBool DRSAPSS::SignPSS_SHA256_WithSalt(DRSAKey& privKey, const DByte* msg, DInt32 msgLen, const DByte* salt,
                                       DInt32 saltLen, DByte* sig)
{
    return SignPSS_WithSalt(SHA256_FN, RSAPSS_SHA256_HLEN, privKey, msg, msgLen, salt, saltLen, sig);
}

DBool DRSAPSS::SignPSS_SHA256(DRSAKey& privKey, const DByte* msg, DInt32 msgLen, DByte* sig, DInt32 saltLen)
{
    return SignPSS(SHA256_FN, RSAPSS_SHA256_HLEN, privKey, msg, msgLen, sig, saltLen);
}

DBool DRSAPSS::SignPSS_SHA256_CRT(const DRSAPrivateKeyCRT& privKey, const DByte* msg, DInt32 msgLen, DByte* sig,
                                  DInt32 saltLen)
{
    return SignPSS_CRT(SHA256_FN, RSAPSS_SHA256_HLEN, privKey, msg, msgLen, sig, saltLen);
}

DBool DRSAPSS::VerifyPSS_SHA256(DRSAKey& pubKey, const DByte* msg, DInt32 msgLen, const DByte* sig, DInt32 sigLen,
                                DInt32 saltLen)
{
    return VerifyPSS(SHA256_FN, RSAPSS_SHA256_HLEN, pubKey, msg, msgLen, sig, sigLen, saltLen);
}

DBool DRSAPSS::SignPSS_SHA384_WithSalt(DRSAKey& privKey, const DByte* msg, DInt32 msgLen, const DByte* salt,
                                       DInt32 saltLen, DByte* sig)
{
    return SignPSS_WithSalt(SHA384_FN, RSAPSS_SHA384_HLEN, privKey, msg, msgLen, salt, saltLen, sig);
}

DBool DRSAPSS::SignPSS_SHA384(DRSAKey& privKey, const DByte* msg, DInt32 msgLen, DByte* sig, DInt32 saltLen)
{
    return SignPSS(SHA384_FN, RSAPSS_SHA384_HLEN, privKey, msg, msgLen, sig, saltLen);
}

DBool DRSAPSS::SignPSS_SHA384_CRT(const DRSAPrivateKeyCRT& privKey, const DByte* msg, DInt32 msgLen, DByte* sig,
                                  DInt32 saltLen)
{
    return SignPSS_CRT(SHA384_FN, RSAPSS_SHA384_HLEN, privKey, msg, msgLen, sig, saltLen);
}

DBool DRSAPSS::VerifyPSS_SHA384(DRSAKey& pubKey, const DByte* msg, DInt32 msgLen, const DByte* sig, DInt32 sigLen,
                                DInt32 saltLen)
{
    return VerifyPSS(SHA384_FN, RSAPSS_SHA384_HLEN, pubKey, msg, msgLen, sig, sigLen, saltLen);
}

DBool DRSAPSS::SignPSS_SHA512_WithSalt(DRSAKey& privKey, const DByte* msg, DInt32 msgLen, const DByte* salt,
                                       DInt32 saltLen, DByte* sig)
{
    return SignPSS_WithSalt(SHA512_FN, RSAPSS_SHA512_HLEN, privKey, msg, msgLen, salt, saltLen, sig);
}

DBool DRSAPSS::SignPSS_SHA512(DRSAKey& privKey, const DByte* msg, DInt32 msgLen, DByte* sig, DInt32 saltLen)
{
    return SignPSS(SHA512_FN, RSAPSS_SHA512_HLEN, privKey, msg, msgLen, sig, saltLen);
}

DBool DRSAPSS::SignPSS_SHA512_CRT(const DRSAPrivateKeyCRT& privKey, const DByte* msg, DInt32 msgLen, DByte* sig,
                                  DInt32 saltLen)
{
    return SignPSS_CRT(SHA512_FN, RSAPSS_SHA512_HLEN, privKey, msg, msgLen, sig, saltLen);
}

DBool DRSAPSS::VerifyPSS_SHA512(DRSAKey& pubKey, const DByte* msg, DInt32 msgLen, const DByte* sig, DInt32 sigLen,
                                DInt32 saltLen)
{
    return VerifyPSS(SHA512_FN, RSAPSS_SHA512_HLEN, pubKey, msg, msgLen, sig, sigLen, saltLen);
}

DBuffer DRSAPSS::SignPSS_SHA1(DRSAKey& privKey, const DBuffer& msg, DInt32 saltLen)
{
    if (privKey.modulus.IsNull() || privKey.exponent.IsNull()) return DBuffer();
    DInt32 modLen = privKey.modulus.GetDataLength();
    if (modLen <= 0) return DBuffer();
    DBuffer sig((DUInt32)modLen);
    if (sig.GetSize() != (DUInt32)modLen) return DBuffer();
    if (!SignPSS_SHA1(privKey, msg.GetBuf(), msg.GetSize(), sig.GetBuf(), saltLen)) return DBuffer();
    return sig;
}

DBuffer DRSAPSS::SignPSS_SHA256(DRSAKey& privKey, const DBuffer& msg, DInt32 saltLen)
{
    if (privKey.modulus.IsNull() || privKey.exponent.IsNull()) return DBuffer();
    DInt32 modLen = privKey.modulus.GetDataLength();
    if (modLen <= 0) return DBuffer();
    DBuffer sig((DUInt32)modLen);
    if (sig.GetSize() != (DUInt32)modLen) return DBuffer();
    if (!SignPSS_SHA256(privKey, msg.GetBuf(), msg.GetSize(), sig.GetBuf(), saltLen)) return DBuffer();
    return sig;
}

DBuffer DRSAPSS::SignPSS_SHA384(DRSAKey& privKey, const DBuffer& msg, DInt32 saltLen)
{
    if (privKey.modulus.IsNull() || privKey.exponent.IsNull()) return DBuffer();
    DInt32 modLen = privKey.modulus.GetDataLength();
    if (modLen <= 0) return DBuffer();
    DBuffer sig((DUInt32)modLen);
    if (sig.GetSize() != (DUInt32)modLen) return DBuffer();
    if (!SignPSS_SHA384(privKey, msg.GetBuf(), msg.GetSize(), sig.GetBuf(), saltLen)) return DBuffer();
    return sig;
}

DBuffer DRSAPSS::SignPSS_SHA512(DRSAKey& privKey, const DBuffer& msg, DInt32 saltLen)
{
    if (privKey.modulus.IsNull() || privKey.exponent.IsNull()) return DBuffer();
    DInt32 modLen = privKey.modulus.GetDataLength();
    if (modLen <= 0) return DBuffer();
    DBuffer sig((DUInt32)modLen);
    if (sig.GetSize() != (DUInt32)modLen) return DBuffer();
    if (!SignPSS_SHA512(privKey, msg.GetBuf(), msg.GetSize(), sig.GetBuf(), saltLen)) return DBuffer();
    return sig;
}

DBuffer DRSAPSS::SignPSS_SHA1_CRT(const DRSAPrivateKeyCRT& privKey, const DBuffer& msg, DInt32 saltLen)
{
    if (privKey.modulus.IsNull()) return DBuffer();
    DInt32 modLen = privKey.modulus.GetDataLength();
    if (modLen <= 0) return DBuffer();
    DBuffer sig((DUInt32)modLen);
    if (sig.GetSize() != (DUInt32)modLen) return DBuffer();
    if (!SignPSS_SHA1_CRT(privKey, msg.GetBuf(), msg.GetSize(), sig.GetBuf(), saltLen)) return DBuffer();
    return sig;
}

DBuffer DRSAPSS::SignPSS_SHA256_CRT(const DRSAPrivateKeyCRT& privKey, const DBuffer& msg, DInt32 saltLen)
{
    if (privKey.modulus.IsNull()) return DBuffer();
    DInt32 modLen = privKey.modulus.GetDataLength();
    if (modLen <= 0) return DBuffer();
    DBuffer sig((DUInt32)modLen);
    if (sig.GetSize() != (DUInt32)modLen) return DBuffer();
    if (!SignPSS_SHA256_CRT(privKey, msg.GetBuf(), msg.GetSize(), sig.GetBuf(), saltLen)) return DBuffer();
    return sig;
}

DBuffer DRSAPSS::SignPSS_SHA384_CRT(const DRSAPrivateKeyCRT& privKey, const DBuffer& msg, DInt32 saltLen)
{
    if (privKey.modulus.IsNull()) return DBuffer();
    DInt32 modLen = privKey.modulus.GetDataLength();
    if (modLen <= 0) return DBuffer();
    DBuffer sig((DUInt32)modLen);
    if (sig.GetSize() != (DUInt32)modLen) return DBuffer();
    if (!SignPSS_SHA384_CRT(privKey, msg.GetBuf(), msg.GetSize(), sig.GetBuf(), saltLen)) return DBuffer();
    return sig;
}

DBuffer DRSAPSS::SignPSS_SHA512_CRT(const DRSAPrivateKeyCRT& privKey, const DBuffer& msg, DInt32 saltLen)
{
    if (privKey.modulus.IsNull()) return DBuffer();
    DInt32 modLen = privKey.modulus.GetDataLength();
    if (modLen <= 0) return DBuffer();
    DBuffer sig((DUInt32)modLen);
    if (sig.GetSize() != (DUInt32)modLen) return DBuffer();
    if (!SignPSS_SHA512_CRT(privKey, msg.GetBuf(), msg.GetSize(), sig.GetBuf(), saltLen)) return DBuffer();
    return sig;
}

DBool DRSAPSS::VerifyPSS_SHA1(DRSAKey& pubKey, const DBuffer& msg, const DBuffer& sig, DInt32 saltLen)
{
    return VerifyPSS_SHA1(pubKey, msg.GetBuf(), msg.GetSize(), sig.GetBuf(), sig.GetSize(), saltLen);
}

DBool DRSAPSS::VerifyPSS_SHA256(DRSAKey& pubKey, const DBuffer& msg, const DBuffer& sig, DInt32 saltLen)
{
    return VerifyPSS_SHA256(pubKey, msg.GetBuf(), msg.GetSize(), sig.GetBuf(), sig.GetSize(), saltLen);
}

DBool DRSAPSS::VerifyPSS_SHA384(DRSAKey& pubKey, const DBuffer& msg, const DBuffer& sig, DInt32 saltLen)
{
    return VerifyPSS_SHA384(pubKey, msg.GetBuf(), msg.GetSize(), sig.GetBuf(), sig.GetSize(), saltLen);
}

DBool DRSAPSS::VerifyPSS_SHA512(DRSAKey& pubKey, const DBuffer& msg, const DBuffer& sig, DInt32 saltLen)
{
    return VerifyPSS_SHA512(pubKey, msg.GetBuf(), msg.GetSize(), sig.GetBuf(), sig.GetSize(), saltLen);
}
