//
//  DRSAPKCS1.h
//
//  RSASSA-PKCS1-v1_5 sign / verify (RFC 8017 §8.2 / §9.2).
//
//  Legacy 但仍然主流的 RSA 签名 padding scheme:
//    - 大量旧 X.509 v3 证书 (sha256WithRSAEncryption OID 1.2.840.113549.1.1.11)
//    - TLS 1.2 server signature in CertificateVerify (legacy cipher suites)
//    - SSH ssh-rsa
//    - DNSSEC RSASHA256
//    - PGP / GPG (RFC 4880)
//
//  RFC 8017 §9.2 EMSA-PKCS1-v1_5-Encode:
//    EM = 0x00 || 0x01 || PS || 0x00 || T
//      PS = 0xFF * (emLen - tLen - 3)         (≥ 8 bytes 必须)
//      T  = DigestInfo (DER) || Hash(M)
//
//  DigestInfo prefix (RFC 8017 §9.2 footnote / RFC 3447 Annex C.1):
//    SHA-256: 30 31 30 0d 06 09 60 86 48 01 65 03 04 02 01 05 00 04 20
//    SHA-384: 30 41 30 0d 06 09 60 86 48 01 65 03 04 02 02 05 00 04 30
//    SHA-512: 30 51 30 0d 06 09 60 86 48 01 65 03 04 02 03 05 00 04 40
//
//  注意: PKCS#1 v1.5 sign 比 PSS 更容易受适应性选择消息攻击 (Bleichenbacher 1998
//  variant). NIST SP 800-131A 建议新系统用 PSS, 但 verify 路径仍需要支持
//  v1.5 以处理 legacy 证书 / 客户端。
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Crypt/Cipher/Asym/DASymCrypt.h"

class DAPI DRSAPKCS1
{
public:
    // Sign with SHA-1/256/384/512.
    //   privKey: RSA private key
    //   msg/msgLen: message
    //   sig: output, 长度 = modulus 字节数
    // Returns true on success; false if modulus too small for chosen hash
    // (emLen < tLen + 11) or other parameter error.
    static DBool Sign_SHA1(DRSAKey& privKey, const DByte* msg, DInt32 msgLen, DByte* sig);
    static DBool Sign_SHA256(DRSAKey& privKey, const DByte* msg, DInt32 msgLen, DByte* sig);
    static DBool Sign_SHA384(DRSAKey& privKey, const DByte* msg, DInt32 msgLen, DByte* sig);
    static DBool Sign_SHA512(DRSAKey& privKey, const DByte* msg, DInt32 msgLen, DByte* sig);

    // CRT-accelerated private-key signing (Garner's formula + multiplicative blinding).
    static DBool Sign_SHA1_CRT(const DRSAPrivateKeyCRT& privKey, const DByte* msg, DInt32 msgLen, DByte* sig);
    static DBool Sign_SHA256_CRT(const DRSAPrivateKeyCRT& privKey, const DByte* msg, DInt32 msgLen, DByte* sig);
    static DBool Sign_SHA384_CRT(const DRSAPrivateKeyCRT& privKey, const DByte* msg, DInt32 msgLen, DByte* sig);
    static DBool Sign_SHA512_CRT(const DRSAPrivateKeyCRT& privKey, const DByte* msg, DInt32 msgLen, DByte* sig);

    // Verify.
    //   pubKey: RSA public key
    //   msg/msgLen: message
    //   sig/sigLen: signature (sigLen 应当 = modulus 字节数)
    // Returns true if signature valid.
    static DBool Verify_SHA1(DRSAKey& pubKey, const DByte* msg, DInt32 msgLen, const DByte* sig, DInt32 sigLen);
    static DBool Verify_SHA256(DRSAKey& pubKey, const DByte* msg, DInt32 msgLen, const DByte* sig, DInt32 sigLen);
    static DBool Verify_SHA384(DRSAKey& pubKey, const DByte* msg, DInt32 msgLen, const DByte* sig, DInt32 sigLen);
    static DBool Verify_SHA512(DRSAKey& pubKey, const DByte* msg, DInt32 msgLen, const DByte* sig, DInt32 sigLen);

    // Modern DBuffer Overloads
    static DBuffer Sign_SHA1(DRSAKey& privKey, const DBuffer& msg);
    static DBuffer Sign_SHA1_CRT(const DRSAPrivateKeyCRT& privKey, const DBuffer& msg);
    static DBool Verify_SHA1(DRSAKey& pubKey, const DBuffer& msg, const DBuffer& sig);

    static DBuffer Sign_SHA256(DRSAKey& privKey, const DBuffer& msg);
    static DBuffer Sign_SHA256_CRT(const DRSAPrivateKeyCRT& privKey, const DBuffer& msg);
    static DBool Verify_SHA256(DRSAKey& pubKey, const DBuffer& msg, const DBuffer& sig);

    static DBuffer Sign_SHA384(DRSAKey& privKey, const DBuffer& msg);
    static DBuffer Sign_SHA384_CRT(const DRSAPrivateKeyCRT& privKey, const DBuffer& msg);
    static DBool Verify_SHA384(DRSAKey& pubKey, const DBuffer& msg, const DBuffer& sig);

    static DBuffer Sign_SHA512(DRSAKey& privKey, const DBuffer& msg);
    static DBuffer Sign_SHA512_CRT(const DRSAPrivateKeyCRT& privKey, const DBuffer& msg);
    static DBool Verify_SHA512(DRSAKey& pubKey, const DBuffer& msg, const DBuffer& sig);
};
