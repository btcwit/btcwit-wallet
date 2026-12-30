//
//  DRSAPSS.h
//
//  RSA-PSS signature scheme (RFC 8017 §8.1 / FIPS 186-5 §5.4).
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Crypt/Cipher/Asym/DASymCrypt.h"

#define RSAPSS_SHA1_HLEN 20
#define RSAPSS_SHA256_HLEN 32
#define RSAPSS_SHA384_HLEN 48
#define RSAPSS_SHA512_HLEN 64
#define RSAPSS_DEFAULT_SLEN 32

// Special saltLen sentinels (compatible with OpenSSL / BoringSSL conventions):
//   RSAPSS_SALTLEN_DIGEST (-1): saltLen == hash digest length hLen (20 / 32 / 48 / 64)
//   RSAPSS_SALTLEN_AUTO   (-2): Verify recovers salt length automatically from 0x01 separator in DB
//   RSAPSS_SALTLEN_MAX    (-3): Sign uses maximum permissible salt length (emLen - hLen - 2)
#define RSAPSS_SALTLEN_DIGEST (-1)
#define RSAPSS_SALTLEN_AUTO (-2)
#define RSAPSS_SALTLEN_MAX (-3)

class DAPI DRSAPSS
{
public:
    // PSS Sign (supports explicit saltLen >= 0 up to emLen - hLen - 2, RSAPSS_SALTLEN_DIGEST, or RSAPSS_SALTLEN_MAX).
    static DBool SignPSS_SHA1(DRSAKey& privKey, const DByte* msg, DInt32 msgLen, DByte* sig, DInt32 saltLen);
    static DBool SignPSS_SHA256(DRSAKey& privKey, const DByte* msg, DInt32 msgLen, DByte* sig, DInt32 saltLen);
    static DBool SignPSS_SHA384(DRSAKey& privKey, const DByte* msg, DInt32 msgLen, DByte* sig, DInt32 saltLen);
    static DBool SignPSS_SHA512(DRSAKey& privKey, const DByte* msg, DInt32 msgLen, DByte* sig, DInt32 saltLen);

    // CRT-accelerated PSS signing (Garner's formula + constant-time Fermat blinding + Bellcore fault defense).
    static DBool SignPSS_SHA1_CRT(const DRSAPrivateKeyCRT& privKey, const DByte* msg, DInt32 msgLen, DByte* sig,
                                  DInt32 saltLen);
    static DBool SignPSS_SHA256_CRT(const DRSAPrivateKeyCRT& privKey, const DByte* msg, DInt32 msgLen, DByte* sig,
                                    DInt32 saltLen);
    static DBool SignPSS_SHA384_CRT(const DRSAPrivateKeyCRT& privKey, const DByte* msg, DInt32 msgLen, DByte* sig,
                                    DInt32 saltLen);
    static DBool SignPSS_SHA512_CRT(const DRSAPrivateKeyCRT& privKey, const DByte* msg, DInt32 msgLen, DByte* sig,
                                    DInt32 saltLen);

    // Deterministic PSS signing with caller-supplied salt (for KAT / Wycheproof / TLS test vectors).
    static DBool SignPSS_SHA1_WithSalt(DRSAKey& privKey, const DByte* msg, DInt32 msgLen, const DByte* salt,
                                       DInt32 saltLen, DByte* sig);
    static DBool SignPSS_SHA256_WithSalt(DRSAKey& privKey, const DByte* msg, DInt32 msgLen, const DByte* salt,
                                         DInt32 saltLen, DByte* sig);
    static DBool SignPSS_SHA384_WithSalt(DRSAKey& privKey, const DByte* msg, DInt32 msgLen, const DByte* salt,
                                         DInt32 saltLen, DByte* sig);
    static DBool SignPSS_SHA512_WithSalt(DRSAKey& privKey, const DByte* msg, DInt32 msgLen, const DByte* salt,
                                         DInt32 saltLen, DByte* sig);

    // PSS Verify (supports explicit saltLen >= 0, RSAPSS_SALTLEN_DIGEST (-1), or RSAPSS_SALTLEN_AUTO (-2)).
    static DBool VerifyPSS_SHA1(DRSAKey& pubKey, const DByte* msg, DInt32 msgLen, const DByte* sig, DInt32 sigLen,
                                DInt32 saltLen);
    static DBool VerifyPSS_SHA256(DRSAKey& pubKey, const DByte* msg, DInt32 msgLen, const DByte* sig, DInt32 sigLen,
                                  DInt32 saltLen);
    static DBool VerifyPSS_SHA384(DRSAKey& pubKey, const DByte* msg, DInt32 msgLen, const DByte* sig, DInt32 sigLen,
                                  DInt32 saltLen);
    static DBool VerifyPSS_SHA512(DRSAKey& pubKey, const DByte* msg, DInt32 msgLen, const DByte* sig, DInt32 sigLen,
                                  DInt32 saltLen);

    // Modern DBuffer Overloads (default saltLen = RSAPSS_SALTLEN_DIGEST -> sLen == hLen per RFC 8017 / TLS 1.3)
    static DBuffer SignPSS_SHA1(DRSAKey& privKey, const DBuffer& msg, DInt32 saltLen = RSAPSS_SALTLEN_DIGEST);
    static DBuffer SignPSS_SHA256(DRSAKey& privKey, const DBuffer& msg, DInt32 saltLen = RSAPSS_SALTLEN_DIGEST);
    static DBuffer SignPSS_SHA384(DRSAKey& privKey, const DBuffer& msg, DInt32 saltLen = RSAPSS_SALTLEN_DIGEST);
    static DBuffer SignPSS_SHA512(DRSAKey& privKey, const DBuffer& msg, DInt32 saltLen = RSAPSS_SALTLEN_DIGEST);

    static DBuffer SignPSS_SHA1_CRT(const DRSAPrivateKeyCRT& privKey, const DBuffer& msg,
                                    DInt32 saltLen = RSAPSS_SALTLEN_DIGEST);
    static DBuffer SignPSS_SHA256_CRT(const DRSAPrivateKeyCRT& privKey, const DBuffer& msg,
                                      DInt32 saltLen = RSAPSS_SALTLEN_DIGEST);
    static DBuffer SignPSS_SHA384_CRT(const DRSAPrivateKeyCRT& privKey, const DBuffer& msg,
                                      DInt32 saltLen = RSAPSS_SALTLEN_DIGEST);
    static DBuffer SignPSS_SHA512_CRT(const DRSAPrivateKeyCRT& privKey, const DBuffer& msg,
                                      DInt32 saltLen = RSAPSS_SALTLEN_DIGEST);

    static DBool VerifyPSS_SHA1(DRSAKey& pubKey, const DBuffer& msg, const DBuffer& sig,
                                DInt32 saltLen = RSAPSS_SALTLEN_DIGEST);
    static DBool VerifyPSS_SHA256(DRSAKey& pubKey, const DBuffer& msg, const DBuffer& sig,
                                  DInt32 saltLen = RSAPSS_SALTLEN_DIGEST);
    static DBool VerifyPSS_SHA384(DRSAKey& pubKey, const DBuffer& msg, const DBuffer& sig,
                                  DInt32 saltLen = RSAPSS_SALTLEN_DIGEST);
    static DBool VerifyPSS_SHA512(DRSAKey& pubKey, const DBuffer& msg, const DBuffer& sig,
                                  DInt32 saltLen = RSAPSS_SALTLEN_DIGEST);
};
