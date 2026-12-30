//
//  DRSAPKCS1.cpp
//
//  RSASSA-PKCS1-v1_5 sign / verify (RFC 8017 §8.2).
//

#include "DRSAPKCS1.h"
#include "Base/DByteOrder.h"
#include "Base/DStdLib.h"
#include "Base/DMemAlloc.h"
#include "Crypt/Hash/DDigest.h"
#include "Crypt/Misc/DSecureCompare.h"

namespace
{

static const DByte SHA1_PREFIX[15] = { 0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e,
                                       0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14 };

static const DByte SHA256_PREFIX[19] = { 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                                         0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20 };

static const DByte SHA384_PREFIX[19] = { 0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                                         0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30 };

static const DByte SHA512_PREFIX[19] = { 0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
                                         0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40 };

static DVoid sha1_be(const DByte* msg, DInt32 msgLen, DByte out[20])
{
    DUInt32 h[5];
    DDigest::sha1_hash((DByte*)msg, msgLen, h);
    for (DInt32 w = 0; w < 5; w++)
        DByteOrder::StoreBE32(out + w * 4, DByteOrder::Swap32(h[w]));
    DSecureZero(h, sizeof(h));
}

static DVoid sha256_be(const DByte* msg, DInt32 msgLen, DByte out[32])
{
    DUInt32 h[8];
    DDigest::sha256_hash((DByte*)msg, msgLen, h);
    for (DInt32 w = 0; w < 8; w++)
        DByteOrder::StoreBE32(out + w * 4, DByteOrder::Swap32(h[w]));
    DSecureZero(h, sizeof(h));
}

static DVoid sha384_be(const DByte* msg, DInt32 msgLen, DByte out[48])
{
    DUInt64 h[6];
    DDigest::sha384_hash((DByte*)msg, msgLen, h);
    for (DInt32 w = 0; w < 6; w++)
        DByteOrder::StoreBE64(out + w * 8, h[w]);
    DSecureZero(h, sizeof(h));
}

static DVoid sha512_be(const DByte* msg, DInt32 msgLen, DByte out[64])
{
    DUInt64 h[8];
    DDigest::sha512_hash((DByte*)msg, msgLen, h);
    for (DInt32 w = 0; w < 8; w++)
        DByteOrder::StoreBE64(out + w * 8, h[w]);
    DSecureZero(h, sizeof(h));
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

static DBool EmsaEncode(const DByte* prefix, DInt32 prefixLen, const DByte* hash, DInt32 hashLen, DInt32 emLen,
                        DByte* em)
{
    if (!prefix || !hash || !em) return false;
    if (prefixLen < 0 || hashLen < 0 || emLen < 0) return false;
    const DInt32 tLen = prefixLen + hashLen;
    if (emLen < tLen + 11) return false;
    const DInt32 psLen = emLen - tLen - 3;

    DInt32 pos = 0;
    em[pos++] = 0x00;
    em[pos++] = 0x01;
    for (DInt32 i = 0; i < psLen; i++)
        em[pos++] = 0xFF;
    em[pos++] = 0x00;
    DMemCopy(em + pos, prefixLen, prefix, prefixLen);
    pos += prefixLen;
    DMemCopy(em + pos, hashLen, hash, hashLen);
    return true;
}

typedef DVoid (*HashFn)(const DByte* in, DInt32 len, DByte* out);

static DBool SignGeneric(DRSAKey& privKey, const DByte* msg, DInt32 msgLen, const DByte* prefix, DInt32 prefixLen,
                         DInt32 hashLen, HashFn hashFn, DByte* sig)
{
    if (!sig) return false;
    if (msg == NULL && msgLen > 0) return false;
    if (msgLen < 0) return false;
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

    DByte hash[64] = { 0 };
    hashFn(msg, msgLen, hash);

    const DInt32 dPadLen = (dRawLen > modLen) ? dRawLen : modLen;
    DByte stackWs[2 * 512];
    const DSizeT wsBytes = (DSizeT)(modLen + dPadLen);
    DByte* ws = (wsBytes <= sizeof(stackWs)) ? stackWs : (DByte*)DALLOC(wsBytes);
    if (!ws)
    {
        DStdLib::memset(sig, 0, modLen);
        DSecureZero(hash, sizeof(hash));
        return false;
    }

    DByte* em = ws;
    DByte* dFixed = em + modLen;
    DMemZero(dFixed, dPadLen);
    DMemCopy(dFixed + (dPadLen - dRawLen), dRawLen, dRaw, dRawLen);

    DBool ok = EmsaEncode(prefix, prefixLen, hash, hashLen, modLen, em);
    if (ok)
    {
        ok = (DSecureCompare::LessThan(em, nBytes, modLen) != 0) &&
             DBigNumHD::ModPowFixed_CT(em, (DUInt32)modLen, dFixed, (DUInt32)dPadLen, nBytes, (DUInt32)modLen, sig);
    }
    if (!ok)
    {
        DStdLib::memset(sig, 0, modLen);
    }

    DSecureZero(ws, wsBytes);
    if (ws != stackWs) DFREE(ws);
    DSecureZero(hash, sizeof(hash));
    return ok;
}

static DBool VerifyGeneric(DRSAKey& pubKey, const DByte* msg, DInt32 msgLen, const DByte* sig, DInt32 sigLen,
                           const DByte* prefix, DInt32 prefixLen, DInt32 hashLen, HashFn hashFn)
{
    if (!sig || sigLen <= 0) return false;
    if (msg == NULL && msgLen > 0) return false;
    if (msgLen < 0) return false;
    if (pubKey.modulus.IsNull() || pubKey.exponent.IsNull()) return false;

    const DByte *nBytes = NULL, *eBytes = NULL;
    DInt32 modLen = 0, eLen = 0;
    if (!_IsValidRsaPublicKey(pubKey, &nBytes, &modLen, &eBytes, &eLen)) return false;
    if (sigLen != modLen || modLen < prefixLen + hashLen + 11) return false;
    if (DSecureCompare::LessThan(sig, nBytes, modLen) == 0) return false;

    DByte stackWs[2 * 512];
    const DSizeT wsBytes = (DSizeT)(2 * modLen);
    DByte* ws = (wsBytes <= sizeof(stackWs)) ? stackWs : (DByte*)DALLOC(wsBytes);
    if (!ws) return false;

    DByte* em = ws;
    DByte* expectedEm = em + modLen;

    DBool match = false;
    if (DBigNumHD::ModPowPublic(sig, (DUInt32)modLen, eBytes, (DUInt32)eLen, nBytes, (DUInt32)modLen, em))
    {
        DByte hash[64] = { 0 };
        hashFn(msg, msgLen, hash);
        if (EmsaEncode(prefix, prefixLen, hash, hashLen, modLen, expectedEm))
        {
            match = DSecureCompare::Equal(em, expectedEm, modLen);
        }
        DSecureZero(hash, sizeof(hash));
    }

    DSecureZero(ws, wsBytes);
    if (ws != stackWs) DFREE(ws);
    return match;
}

static DBool SignGenericCRT(const DRSAPrivateKeyCRT& privKey, const DByte* msg, DInt32 msgLen, const DByte* prefix,
                            DInt32 prefixLen, DInt32 hashLen, HashFn hashFn, DByte* sig)
{
    if (!sig) return false;
    if (msg == NULL && msgLen > 0) return false;
    if (msgLen < 0) return false;
    if (privKey.modulus.IsNull()) return false;

    const DByte* nBytes = NULL;
    DInt32 modLen = 0;
    if (!_GetTrimmedBigEndian(privKey.modulus, &nBytes, &modLen) || modLen <= 0) return false;

    DByte hash[64] = { 0 };
    hashFn(msg, msgLen, hash);

    DByte stackEm[512];
    DByte* em = (modLen <= (DInt32)sizeof(stackEm)) ? stackEm : (DByte*)DALLOC(modLen);
    if (!em)
    {
        DStdLib::memset(sig, 0, modLen);
        DSecureZero(hash, sizeof(hash));
        return false;
    }

    DBool ok = EmsaEncode(prefix, prefixLen, hash, hashLen, modLen, em);
    if (ok)
    {
        ok = DASymCrypt::rsa_private_op_crt(em, modLen, sig, modLen, privKey);
    }
    else
    {
        DStdLib::memset(sig, 0, modLen);
    }

    DSecureZero(em, (DSizeT)modLen);
    if (em != stackEm) DFREE(em);
    DSecureZero(hash, sizeof(hash));
    return ok;
}

}  // namespace

DBool DRSAPKCS1::Sign_SHA1(DRSAKey& privKey, const DByte* msg, DInt32 msgLen, DByte* sig)
{
    return SignGeneric(privKey, msg, msgLen, SHA1_PREFIX, 15, 20, (HashFn)sha1_be, sig);
}

DBool DRSAPKCS1::Sign_SHA256(DRSAKey& privKey, const DByte* msg, DInt32 msgLen, DByte* sig)
{
    return SignGeneric(privKey, msg, msgLen, SHA256_PREFIX, 19, 32, (HashFn)sha256_be, sig);
}

DBool DRSAPKCS1::Sign_SHA384(DRSAKey& privKey, const DByte* msg, DInt32 msgLen, DByte* sig)
{
    return SignGeneric(privKey, msg, msgLen, SHA384_PREFIX, 19, 48, (HashFn)sha384_be, sig);
}

DBool DRSAPKCS1::Sign_SHA512(DRSAKey& privKey, const DByte* msg, DInt32 msgLen, DByte* sig)
{
    return SignGeneric(privKey, msg, msgLen, SHA512_PREFIX, 19, 64, (HashFn)sha512_be, sig);
}

DBool DRSAPKCS1::Sign_SHA1_CRT(const DRSAPrivateKeyCRT& privKey, const DByte* msg, DInt32 msgLen, DByte* sig)
{
    return SignGenericCRT(privKey, msg, msgLen, SHA1_PREFIX, 15, 20, (HashFn)sha1_be, sig);
}

DBool DRSAPKCS1::Sign_SHA256_CRT(const DRSAPrivateKeyCRT& privKey, const DByte* msg, DInt32 msgLen, DByte* sig)
{
    return SignGenericCRT(privKey, msg, msgLen, SHA256_PREFIX, 19, 32, (HashFn)sha256_be, sig);
}

DBool DRSAPKCS1::Sign_SHA384_CRT(const DRSAPrivateKeyCRT& privKey, const DByte* msg, DInt32 msgLen, DByte* sig)
{
    return SignGenericCRT(privKey, msg, msgLen, SHA384_PREFIX, 19, 48, (HashFn)sha384_be, sig);
}

DBool DRSAPKCS1::Sign_SHA512_CRT(const DRSAPrivateKeyCRT& privKey, const DByte* msg, DInt32 msgLen, DByte* sig)
{
    return SignGenericCRT(privKey, msg, msgLen, SHA512_PREFIX, 19, 64, (HashFn)sha512_be, sig);
}

DBool DRSAPKCS1::Verify_SHA1(DRSAKey& pubKey, const DByte* msg, DInt32 msgLen, const DByte* sig, DInt32 sigLen)
{
    return VerifyGeneric(pubKey, msg, msgLen, sig, sigLen, SHA1_PREFIX, 15, 20, (HashFn)sha1_be);
}

DBool DRSAPKCS1::Verify_SHA256(DRSAKey& pubKey, const DByte* msg, DInt32 msgLen, const DByte* sig, DInt32 sigLen)
{
    return VerifyGeneric(pubKey, msg, msgLen, sig, sigLen, SHA256_PREFIX, 19, 32, (HashFn)sha256_be);
}

DBool DRSAPKCS1::Verify_SHA384(DRSAKey& pubKey, const DByte* msg, DInt32 msgLen, const DByte* sig, DInt32 sigLen)
{
    return VerifyGeneric(pubKey, msg, msgLen, sig, sigLen, SHA384_PREFIX, 19, 48, (HashFn)sha384_be);
}

DBool DRSAPKCS1::Verify_SHA512(DRSAKey& pubKey, const DByte* msg, DInt32 msgLen, const DByte* sig, DInt32 sigLen)
{
    return VerifyGeneric(pubKey, msg, msgLen, sig, sigLen, SHA512_PREFIX, 19, 64, (HashFn)sha512_be);
}

DBuffer DRSAPKCS1::Sign_SHA1(DRSAKey& privKey, const DBuffer& msg)
{
    DInt32 modLen = privKey.modulus.GetDataLength();
    if (modLen <= 0) return DBuffer();
    DBuffer sig((DUInt32)modLen);
    if (sig.GetSize() != (DUInt32)modLen) return DBuffer();
    if (!Sign_SHA1(privKey, msg.GetBuf(), msg.GetSize(), sig.GetBuf())) return DBuffer();
    return sig;
}

DBuffer DRSAPKCS1::Sign_SHA1_CRT(const DRSAPrivateKeyCRT& privKey, const DBuffer& msg)
{
    DInt32 modLen = privKey.modulus.GetDataLength();
    if (modLen <= 0) return DBuffer();
    DBuffer sig((DUInt32)modLen);
    if (sig.GetSize() != (DUInt32)modLen) return DBuffer();
    if (!Sign_SHA1_CRT(privKey, msg.GetBuf(), msg.GetSize(), sig.GetBuf())) return DBuffer();
    return sig;
}

DBool DRSAPKCS1::Verify_SHA1(DRSAKey& pubKey, const DBuffer& msg, const DBuffer& sig)
{
    return Verify_SHA1(pubKey, msg.GetBuf(), msg.GetSize(), sig.GetBuf(), sig.GetSize());
}

DBuffer DRSAPKCS1::Sign_SHA256(DRSAKey& privKey, const DBuffer& msg)
{
    DInt32 modLen = privKey.modulus.GetDataLength();
    if (modLen <= 0) return DBuffer();
    DBuffer sig((DUInt32)modLen);
    if (sig.GetSize() != (DUInt32)modLen) return DBuffer();
    if (!Sign_SHA256(privKey, msg.GetBuf(), msg.GetSize(), sig.GetBuf())) return DBuffer();
    return sig;
}

DBuffer DRSAPKCS1::Sign_SHA256_CRT(const DRSAPrivateKeyCRT& privKey, const DBuffer& msg)
{
    DInt32 modLen = privKey.modulus.GetDataLength();
    if (modLen <= 0) return DBuffer();
    DBuffer sig((DUInt32)modLen);
    if (sig.GetSize() != (DUInt32)modLen) return DBuffer();
    if (!Sign_SHA256_CRT(privKey, msg.GetBuf(), msg.GetSize(), sig.GetBuf())) return DBuffer();
    return sig;
}

DBool DRSAPKCS1::Verify_SHA256(DRSAKey& pubKey, const DBuffer& msg, const DBuffer& sig)
{
    return Verify_SHA256(pubKey, msg.GetBuf(), msg.GetSize(), sig.GetBuf(), sig.GetSize());
}

DBuffer DRSAPKCS1::Sign_SHA384(DRSAKey& privKey, const DBuffer& msg)
{
    DInt32 modLen = privKey.modulus.GetDataLength();
    if (modLen <= 0) return DBuffer();
    DBuffer sig((DUInt32)modLen);
    if (sig.GetSize() != (DUInt32)modLen) return DBuffer();
    if (!Sign_SHA384(privKey, msg.GetBuf(), msg.GetSize(), sig.GetBuf())) return DBuffer();
    return sig;
}

DBuffer DRSAPKCS1::Sign_SHA384_CRT(const DRSAPrivateKeyCRT& privKey, const DBuffer& msg)
{
    DInt32 modLen = privKey.modulus.GetDataLength();
    if (modLen <= 0) return DBuffer();
    DBuffer sig((DUInt32)modLen);
    if (sig.GetSize() != (DUInt32)modLen) return DBuffer();
    if (!Sign_SHA384_CRT(privKey, msg.GetBuf(), msg.GetSize(), sig.GetBuf())) return DBuffer();
    return sig;
}

DBool DRSAPKCS1::Verify_SHA384(DRSAKey& pubKey, const DBuffer& msg, const DBuffer& sig)
{
    return Verify_SHA384(pubKey, msg.GetBuf(), msg.GetSize(), sig.GetBuf(), sig.GetSize());
}

DBuffer DRSAPKCS1::Sign_SHA512(DRSAKey& privKey, const DBuffer& msg)
{
    DInt32 modLen = privKey.modulus.GetDataLength();
    if (modLen <= 0) return DBuffer();
    DBuffer sig((DUInt32)modLen);
    if (sig.GetSize() != (DUInt32)modLen) return DBuffer();
    if (!Sign_SHA512(privKey, msg.GetBuf(), msg.GetSize(), sig.GetBuf())) return DBuffer();
    return sig;
}

DBuffer DRSAPKCS1::Sign_SHA512_CRT(const DRSAPrivateKeyCRT& privKey, const DBuffer& msg)
{
    DInt32 modLen = privKey.modulus.GetDataLength();
    if (modLen <= 0) return DBuffer();
    DBuffer sig((DUInt32)modLen);
    if (sig.GetSize() != (DUInt32)modLen) return DBuffer();
    if (!Sign_SHA512_CRT(privKey, msg.GetBuf(), msg.GetSize(), sig.GetBuf())) return DBuffer();
    return sig;
}

DBool DRSAPKCS1::Verify_SHA512(DRSAKey& pubKey, const DBuffer& msg, const DBuffer& sig)
{
    return Verify_SHA512(pubKey, msg.GetBuf(), msg.GetSize(), sig.GetBuf(), sig.GetSize());
}
