//
//  DTLS13CertVerify.cpp
//
//  TLS 1.3 Certificate / CertificateVerify handling (RFC 8446 §4.4.2/§4.4.3).
//

#include "DTLS13CertVerify.h"
#include "Crypt/ECC/DEd25519.h"
#include "Crypt/ECC/DECP256.h"
#include "Crypt/ECC/DECP384.h"
#include "Crypt/ECC/DECP521.h"
#include "Crypt/ECC/DECDSADER.h"
#include "Crypt/Hash/DDigest.h"
#include "Crypt/Cipher/Asym/DRSAPSS.h"
#include "Crypt/Cipher/Asym/DASymCrypt.h"
#include "Crypt/Signature/DMLDSA65.h"
#include "Crypt/Signature/DSLHDSA128s.h"
#include "DTLS13Wire.h"
#include "Base/DByteOrder.h"
#include "Base/DStdLib.h"

namespace
{

// 证书列表 / 单张证书的 24 位长度走 DByteOrder::LoadBE24 (台账 §3.3a 遗留)。

static DUInt16 read_u16(const DByte* p)
{
    return (DUInt16)(((DUInt16)p[0] << 8) | p[1]);
}

}  // namespace

// ============================================================================
// ParseCertificateBody
// ============================================================================

DBool DTLS13CertVerify::ParseCertificateBody(const DByte* body, DInt32 bodyLen, const DByte** leaf_der_out,
                                             DInt32* leaf_der_len_out, DInt32* cert_count_out)
{
    if (!body || !leaf_der_out || !leaf_der_len_out || !cert_count_out) return false;
    if (bodyLen < 4) return false;  // need at least: ctx_len(1) + list_len(3)

    DInt32 pos = 0;

    // certificate_request_context (1 byte length + bytes; usually empty for server)
    DInt32 ctx_len = body[pos];
    pos += 1;
    if (ctx_len < 0 || ctx_len > 255) return false;
    if (pos + ctx_len > bodyLen) return false;
    pos += ctx_len;

    // certificate_list_length (3 bytes)
    if (pos + 3 > bodyLen) return false;
    DInt32 list_len = (DInt32)DByteOrder::LoadBE24(body + pos);
    pos += 3;
    if (list_len < 0) return false;
    if (pos + list_len > bodyLen) return false;
    DInt32 list_end = pos + list_len;

    *leaf_der_out = NULL;
    *leaf_der_len_out = 0;
    *cert_count_out = 0;

    DBool first = true;
    while (pos < list_end)
    {
        // cert_data_length (3 bytes)
        if (pos + 3 > list_end) return false;
        DInt32 cert_len = (DInt32)DByteOrder::LoadBE24(body + pos);
        pos += 3;
        if (cert_len <= 0) return false;  // empty certs not allowed
        if (pos + cert_len > list_end) return false;

        if (first)
        {
            *leaf_der_out = body + pos;
            *leaf_der_len_out = cert_len;
            first = false;
        }
        pos += cert_len;

        // extensions_length (2 bytes)
        if (pos + 2 > list_end) return false;
        DInt32 ext_len = (DInt32)read_u16(body + pos);
        pos += 2;
        if (ext_len < 0) return false;
        if (pos + ext_len > list_end) return false;
        pos += ext_len;

        (*cert_count_out)++;
    }

    return *cert_count_out > 0;
}

// ============================================================================
// ParseCertificateVerifyBody
// ============================================================================

DBool DTLS13CertVerify::ParseCertificateVerifyBody(const DByte* body, DInt32 bodyLen, DUInt16* sig_alg_out,
                                                   const DByte** sig_out, DInt32* sig_len_out)
{
    if (!body || !sig_alg_out || !sig_out || !sig_len_out) return false;
    if (bodyLen < 4) return false;  // alg(2) + sig_len(2)

    *sig_alg_out = read_u16(body);
    DInt32 sig_len = (DInt32)read_u16(body + 2);
    if (sig_len < 0) return false;
    if (4 + sig_len != bodyLen) return false;  // strict: no trailing bytes

    *sig_out = body + 4;
    *sig_len_out = sig_len;
    return true;
}

// ============================================================================
// ComputeSignedContent
// ============================================================================

// Literal label is 33 bytes (RFC 8446 §4.4.3).
static const char kServerLabel[] = "TLS 1.3, server CertificateVerify";

DInt32 DTLS13CertVerify::ComputeSignedContent(const DByte* tHash, DInt32 tHashLen, DByte* out, DInt32 outCap)
{
    if (!tHash || !out || tHashLen <= 0 || tHashLen > 64 || outCap <= 0) return -1;
    // kServerLabel is 33 bytes (excluding NUL)
    DInt32 label_len = (DInt32)(sizeof(kServerLabel) - 1);
    DInt32 total = 64 + label_len + 1 + tHashLen;
    if (outCap < total) return -1;

    DByte* p = out;
    for (DInt32 i = 0; i < 64; i++)
        *p++ = 0x20;
    for (DInt32 i = 0; i < label_len; i++)
        *p++ = (DByte)kServerLabel[i];
    *p++ = 0x00;
    for (DInt32 i = 0; i < tHashLen; i++)
        *p++ = tHash[i];
    return total;
}

// ============================================================================
// Verify_Ed25519
// ============================================================================

DBool DTLS13CertVerify::Verify_Ed25519(const DByte leaf_pubkey[32], const DByte tHash[32], const DByte sig[64],
                                       DInt32 tHashLen)
{
    if (!leaf_pubkey || !tHash || !sig || tHashLen <= 0 || tHashLen > 64) return false;

    DByte content[256];
    DInt32 content_len = ComputeSignedContent(tHash, tHashLen, content, sizeof(content));
    if (content_len <= 0) return false;

    return DEd25519::Verify(leaf_pubkey, content, content_len, sig);
}

// ============================================================================
// Verify_ECDSA_secp256r1_SHA256
// ============================================================================

// SHA-256 helper: DDigest::sha256_hash byte-swaps internally so the memory
// layout of the DUInt32[8] state already matches the BE digest.
static DVoid sha256_be_cv(const DByte* msg, DInt32 msgLen, DByte out[32])
{
    DUInt32 h[8];
    DDigest::sha256_hash((DByte*)msg, msgLen, h);
    const DByte* src = (const DByte*)h;
    for (DInt32 i = 0; i < 32; i++)
        out[i] = src[i];
    DSecureZero(h, sizeof(h));
}

DBool DTLS13CertVerify::Verify_ECDSA_secp256r1_SHA256(const DByte leaf_pubkey[64], const DByte tHash[32],
                                                      const DByte* sig_der, DInt32 sigLen, DInt32 tHashLen)
{
    if (!leaf_pubkey || !tHash || !sig_der || sigLen <= 0 || tHashLen <= 0 || tHashLen > 64) return false;

    // 1) DER → 64-byte raw r||s
    DByte raw_sig[64];
    if (!DECDSADER::Decode64(sig_der, sigLen, raw_sig)) return false;

    // 2) Build signed_content
    DByte content[256];
    DInt32 content_len = ComputeSignedContent(tHash, tHashLen, content, sizeof(content));
    if (content_len <= 0) return false;

    // 3) SHA-256 the signed_content
    DByte digest[32];
    sha256_be_cv(content, content_len, digest);

    // 4) ECDSA verify
    return DECP256::ECDSA_Verify(leaf_pubkey, digest, raw_sig);
}

// ============================================================================
// Verify_RSA_PSS_RSAE_SHA256
// ============================================================================

DBool DTLS13CertVerify::Verify_RSA_PSS_RSAE_SHA256(const DByte* rsa_n, DInt32 nLen, const DByte* rsa_e, DInt32 eLen,
                                                   const DByte tHash[32], const DByte* sig, DInt32 sigLen,
                                                   DInt32 tHashLen)
{
    if (!rsa_n || nLen <= 0 || !rsa_e || eLen <= 0) return false;
    if (!tHash || !sig || sigLen <= 0 || tHashLen <= 0 || tHashLen > 64) return false;

    // 1) Build DRSAKey
    DRSAKey pubKey;
    if (!pubKey.modulus.Load((DByte*)rsa_n, (DUInt32)nLen)) return false;
    if (!pubKey.exponent.Load((DByte*)rsa_e, (DUInt32)eLen)) return false;

    // 2) Build signed_content
    DByte content[256];
    DInt32 content_len = ComputeSignedContent(tHash, tHashLen, content, sizeof(content));
    if (content_len <= 0) return false;

    // 3) PSS verify (saltLen = 32 = hash output length per RFC 8446)
    return DRSAPSS::VerifyPSS_SHA256(pubKey, content, content_len, sig, sigLen, 32);
}

// ============================================================================
// Phase 180: ECDSA-P384/SHA384, ECDSA-P521/SHA512, RSA-PSS-SHA384/SHA512
// ============================================================================

namespace
{

// SHA-384/512: DDigest::shaXX_hash 输出的 DUInt64[N] 是**本机序**的状态字 (跟 SHA-256 不同, 那个在 LE 上已翻好),
// 必须逐字大端序列化 —— 与 DHMAC / DRSAPSS / DTLS13KS / DEd25519 的做法一致. 2026-09 前这里是原样 memcpy,
// 在 LE 机器上得到的不是标准摘要 (测试桩两端同错所以没暴露), 对真实 P-384/P-521/RSA-PSS-SHA384 服务端会验签失败.
static DVoid sha384_be_cv(const DByte* msg, DInt32 msgLen, DByte out[48])
{
    DUInt64 h[6];
    DDigest::sha384_hash((DByte*)msg, msgLen, h);
    for (DInt32 w = 0; w < 6; w++)
    {
        DUInt64 v = h[w];
        for (DInt32 b = 0; b < 8; b++)
            out[w * 8 + b] = (DByte)((v >> ((7 - b) * 8)) & 0xFF);
    }
    DSecureZero(h, sizeof(h));
}

static DVoid sha512_be_cv(const DByte* msg, DInt32 msgLen, DByte out[64])
{
    DUInt64 h[8];
    DDigest::sha512_hash((DByte*)msg, msgLen, h);
    for (DInt32 w = 0; w < 8; w++)
    {
        DUInt64 v = h[w];
        for (DInt32 b = 0; b < 8; b++)
            out[w * 8 + b] = (DByte)((v >> ((7 - b) * 8)) & 0xFF);
    }
    DSecureZero(h, sizeof(h));
}

}  // namespace

DBool DTLS13CertVerify::Verify_ECDSA_secp384r1_SHA384(const DByte leaf_pubkey[96], const DByte tHash[32],
                                                      const DByte* sig_der, DInt32 sigLen, DInt32 tHashLen)
{
    if (!leaf_pubkey || !tHash || !sig_der || sigLen <= 0 || tHashLen <= 0 || tHashLen > 64) return false;

    // DER → raw 96-byte r||s (intLen = 48 for P-384).
    DByte raw_sig[96];
    DByte r48[48], s48[48];
    if (!DECDSADER::Decode(sig_der, sigLen, r48, s48, 48)) return false;
    for (DInt32 i = 0; i < 48; i++)
        raw_sig[i] = r48[i];
    for (DInt32 i = 0; i < 48; i++)
        raw_sig[48 + i] = s48[i];

    // signed_content
    DByte content[256];
    DInt32 content_len = ComputeSignedContent(tHash, tHashLen, content, sizeof(content));
    if (content_len <= 0) return false;

    // SHA-384(content)
    DByte digest[48];
    sha384_be_cv(content, content_len, digest);

    return DECP384::ECDSA_Verify(leaf_pubkey, digest, raw_sig);
}

DBool DTLS13CertVerify::Verify_ECDSA_secp521r1_SHA512(const DByte leaf_pubkey[132], const DByte tHash[32],
                                                      const DByte* sig_der, DInt32 sigLen, DInt32 tHashLen)
{
    if (!leaf_pubkey || !tHash || !sig_der || sigLen <= 0 || tHashLen <= 0 || tHashLen > 64) return false;

    // DER → raw 132-byte r||s (intLen = 66 for P-521).
    DByte raw_sig[132];
    DByte r66[66], s66[66];
    if (!DECDSADER::Decode(sig_der, sigLen, r66, s66, 66)) return false;
    for (DInt32 i = 0; i < 66; i++)
        raw_sig[i] = r66[i];
    for (DInt32 i = 0; i < 66; i++)
        raw_sig[66 + i] = s66[i];

    // signed_content
    DByte content[256];
    DInt32 content_len = ComputeSignedContent(tHash, tHashLen, content, sizeof(content));
    if (content_len <= 0) return false;

    // SHA-512(content); P-521 ECDSA 入 hash 64 byte 但接口拿 66 byte —
    // 前 2 byte zero-pad (BE 高位).
    DByte digest64[64];
    sha512_be_cv(content, content_len, digest64);
    DByte digest66[66];
    digest66[0] = 0;
    digest66[1] = 0;
    for (DInt32 i = 0; i < 64; i++)
        digest66[2 + i] = digest64[i];

    return DECP521::ECDSA_Verify(leaf_pubkey, digest66, raw_sig);
}

DBool DTLS13CertVerify::Verify_RSA_PSS_RSAE_SHA384(const DByte* rsa_n, DInt32 nLen, const DByte* rsa_e, DInt32 eLen,
                                                   const DByte tHash[32], const DByte* sig, DInt32 sigLen,
                                                   DInt32 tHashLen)
{
    if (!rsa_n || nLen <= 0 || !rsa_e || eLen <= 0) return false;
    if (!tHash || !sig || sigLen <= 0 || tHashLen <= 0 || tHashLen > 64) return false;

    DRSAKey pubKey;
    if (!pubKey.modulus.Load((DByte*)rsa_n, (DUInt32)nLen)) return false;
    if (!pubKey.exponent.Load((DByte*)rsa_e, (DUInt32)eLen)) return false;

    DByte content[256];
    DInt32 content_len = ComputeSignedContent(tHash, tHashLen, content, sizeof(content));
    if (content_len <= 0) return false;

    // saltLen = 48 (= SHA-384 hash output) per RFC 8446.
    return DRSAPSS::VerifyPSS_SHA384(pubKey, content, content_len, sig, sigLen, 48);
}

DBool DTLS13CertVerify::Verify_RSA_PSS_RSAE_SHA512(const DByte* rsa_n, DInt32 nLen, const DByte* rsa_e, DInt32 eLen,
                                                   const DByte tHash[32], const DByte* sig, DInt32 sigLen,
                                                   DInt32 tHashLen)
{
    if (!rsa_n || nLen <= 0 || !rsa_e || eLen <= 0) return false;
    if (!tHash || !sig || sigLen <= 0 || tHashLen <= 0 || tHashLen > 64) return false;

    DRSAKey pubKey;
    if (!pubKey.modulus.Load((DByte*)rsa_n, (DUInt32)nLen)) return false;
    if (!pubKey.exponent.Load((DByte*)rsa_e, (DUInt32)eLen)) return false;

    DByte content[256];
    DInt32 content_len = ComputeSignedContent(tHash, tHashLen, content, sizeof(content));
    if (content_len <= 0) return false;

    // saltLen = 64 (= SHA-512 hash output) per RFC 8446.
    return DRSAPSS::VerifyPSS_SHA512(pubKey, content, content_len, sig, sigLen, 64);
}

// ============================================================================
// PR-27: server-side CertificateVerify signing
// ============================================================================

DBool DTLS13CertVerify::Sign_Ed25519(const DByte server_priv[64], const DByte tHash[32], DByte sig_out[64],
                                     DInt32 tHashLen)
{
    if (!server_priv || !tHash || !sig_out || tHashLen <= 0 || tHashLen > 64) return false;

    DByte content[256];
    DInt32 content_len = ComputeSignedContent(tHash, tHashLen, content, sizeof(content));
    if (content_len <= 0) return false;

    DEd25519::Sign(server_priv, content, content_len, sig_out);
    DSecureZero(content, sizeof(content));
    return true;
}

DBool DTLS13CertVerify::Sign_ECDSA_secp256r1_SHA256(const DByte server_sk[32], const DByte tHash[32],
                                                    DByte* sig_der_out, DInt32 sig_der_cap, DInt32* sig_der_len_out,
                                                    DInt32 tHashLen)
{
    if (!server_sk || !tHash || !sig_der_out || !sig_der_len_out || tHashLen <= 0 || tHashLen > 64) return false;
    if (sig_der_cap < 72) return false;

    DByte content[256];
    DInt32 content_len = ComputeSignedContent(tHash, tHashLen, content, sizeof(content));
    if (content_len <= 0) return false;

    DByte digest[32];
    sha256_be_cv(content, content_len, digest);
    DSecureZero(content, sizeof(content));

    DByte raw_sig[64];
    if (!DECP256::ECDSA_Sign(server_sk, digest, raw_sig))
    {
        DSecureZero(digest, sizeof(digest));
        DSecureZero(raw_sig, sizeof(raw_sig));
        return false;
    }
    DSecureZero(digest, sizeof(digest));

    DInt32 dlen = DECDSADER::Encode64(raw_sig, sig_der_out);
    DSecureZero(raw_sig, sizeof(raw_sig));
    if (dlen <= 0) return false;
    *sig_der_len_out = dlen;
    return true;
}

DBool DTLS13CertVerify::Sign_RSA_PSS_RSAE_SHA256(const DByte* rsa_n, DInt32 nLen, const DByte* rsa_d, DInt32 dLen,
                                                 const DByte tHash[32], const DByte salt[32], DByte* sig_out,
                                                 DInt32 tHashLen)
{
    if (!rsa_n || nLen <= 0 || !rsa_d || dLen <= 0 || !tHash || !salt || !sig_out || tHashLen <= 0 || tHashLen > 64)
        return false;

    DRSAKey priv;
    if (!priv.modulus.Load((DByte*)rsa_n, (DUInt32)nLen)) return false;
    if (!priv.exponent.Load((DByte*)rsa_d, (DUInt32)dLen)) return false;

    DByte content[256];
    DInt32 content_len = ComputeSignedContent(tHash, tHashLen, content, sizeof(content));
    if (content_len <= 0) return false;

    DBool ok = DRSAPSS::SignPSS_SHA256_WithSalt(priv, content, content_len, (DByte*)salt, 32, sig_out);
    DSecureZero(content, sizeof(content));
    return ok;
}

// ============================================================================
// Post-Quantum ML-DSA (FIPS 204 / draft-ietf-tls-mldsa)
// ============================================================================

DBool DTLS13CertVerify::Verify_MLDSA44(const DByte leaf_pubkey[1312], const DByte* tHash, const DByte* sig,
                                       DInt32 sigLen, DInt32 tHashLen)
{
    if (!leaf_pubkey || !tHash || !sig || sigLen != DMLDSA44_SIG_SIZE || tHashLen <= 0 || tHashLen > 64) return false;
    DByte content[256];
    DInt32 content_len = ComputeSignedContent(tHash, tHashLen, content, sizeof(content));
    if (content_len <= 0) return false;
    return DMLDSA44::Verify(leaf_pubkey, content, content_len, sig);
}

DBool DTLS13CertVerify::Verify_MLDSA65(const DByte leaf_pubkey[1952], const DByte* tHash, const DByte* sig,
                                       DInt32 sigLen, DInt32 tHashLen)
{
    if (!leaf_pubkey || !tHash || !sig || sigLen != DMLDSA65_SIG_SIZE || tHashLen <= 0 || tHashLen > 64) return false;
    DByte content[256];
    DInt32 content_len = ComputeSignedContent(tHash, tHashLen, content, sizeof(content));
    if (content_len <= 0) return false;
    return DMLDSA65::Verify(leaf_pubkey, content, content_len, sig);
}

DBool DTLS13CertVerify::Verify_MLDSA87(const DByte leaf_pubkey[2592], const DByte* tHash, const DByte* sig,
                                       DInt32 sigLen, DInt32 tHashLen)
{
    if (!leaf_pubkey || !tHash || !sig || sigLen != DMLDSA87_SIG_SIZE || tHashLen <= 0 || tHashLen > 64) return false;
    DByte content[256];
    DInt32 content_len = ComputeSignedContent(tHash, tHashLen, content, sizeof(content));
    if (content_len <= 0) return false;
    return DMLDSA87::Verify(leaf_pubkey, content, content_len, sig);
}

DBool DTLS13CertVerify::Sign_MLDSA44(const DByte server_sk[2560], const DByte* tHash, DByte sig_out[2420],
                                     DInt32 tHashLen)
{
    if (!server_sk || !tHash || !sig_out || tHashLen <= 0 || tHashLen > 64) return false;
    DByte content[256];
    DInt32 content_len = ComputeSignedContent(tHash, tHashLen, content, sizeof(content));
    if (content_len <= 0) return false;
    DBool ok = DMLDSA44::SignHedged(server_sk, content, content_len, sig_out);
    DSecureZero(content, sizeof(content));
    return ok;
}

DBool DTLS13CertVerify::Sign_MLDSA65(const DByte server_sk[4032], const DByte* tHash, DByte sig_out[3309],
                                     DInt32 tHashLen)
{
    if (!server_sk || !tHash || !sig_out || tHashLen <= 0 || tHashLen > 64) return false;
    DByte content[256];
    DInt32 content_len = ComputeSignedContent(tHash, tHashLen, content, sizeof(content));
    if (content_len <= 0) return false;
    DBool ok = DMLDSA65::SignHedged(server_sk, content, content_len, sig_out);
    DSecureZero(content, sizeof(content));
    return ok;
}

DBool DTLS13CertVerify::Sign_MLDSA87(const DByte server_sk[4896], const DByte* tHash, DByte sig_out[4627],
                                     DInt32 tHashLen)
{
    if (!server_sk || !tHash || !sig_out || tHashLen <= 0 || tHashLen > 64) return false;
    DByte content[256];
    DInt32 content_len = ComputeSignedContent(tHash, tHashLen, content, sizeof(content));
    if (content_len <= 0) return false;
    DBool ok = DMLDSA87::SignHedged(server_sk, content, content_len, sig_out);
    DSecureZero(content, sizeof(content));
    return ok;
}

// ============================================================================
// Post-Quantum SLH-DSA (FIPS 205 / draft-ietf-tls-slhdsa)
// ============================================================================

DBool DTLS13CertVerify::Verify_SLHDSA(DUInt16 sigScheme, const DByte* leaf_pubkey, DInt32 pkLen, const DByte* tHash,
                                      const DByte* sig, DInt32 sigLen, DInt32 tHashLen)
{
    if (!leaf_pubkey || !tHash || !sig || tHashLen <= 0 || tHashLen > 64) return false;
    DByte content[256];
    DInt32 content_len = ComputeSignedContent(tHash, tHashLen, content, sizeof(content));
    if (content_len <= 0) return false;
    DBool ok = false;
    switch (sigScheme)
    {
        case DTLS13_SIG_SLHDSA_SHA2_128S:
            ok = (pkLen == DSLHDSA_SHA2_128S_PK_SIZE && sigLen == DSLHDSA_SHA2_128S_SIG_SIZE) &&
                 DSLHDSA_SHA2_128s::Verify(leaf_pubkey, content, content_len, sig);
            break;
        case DTLS13_SIG_SLHDSA_SHA2_128F:
            ok = (pkLen == DSLHDSA_SHA2_128F_PK_SIZE && sigLen == DSLHDSA_SHA2_128F_SIG_SIZE) &&
                 DSLHDSA_SHA2_128f::Verify(leaf_pubkey, content, content_len, sig);
            break;
        case DTLS13_SIG_SLHDSA_SHAKE_128S:
            ok = (pkLen == DSLHDSA128S_PK_SIZE && sigLen == DSLHDSA128S_SIG_SIZE) &&
                 DSLHDSA128s::Verify(leaf_pubkey, content, content_len, sig);
            break;
        case DTLS13_SIG_SLHDSA_SHAKE_128F:
            ok = (pkLen == DSLHDSA128F_PK_SIZE && sigLen == DSLHDSA128F_SIG_SIZE) &&
                 DSLHDSA128f::Verify(leaf_pubkey, content, content_len, sig);
            break;
        case DTLS13_SIG_SLHDSA_SHAKE_192S:
            ok = (pkLen == DSLHDSA192S_PK_SIZE && sigLen == DSLHDSA192S_SIG_SIZE) &&
                 DSLHDSA192s::Verify(leaf_pubkey, content, content_len, sig);
            break;
        case DTLS13_SIG_SLHDSA_SHAKE_192F:
            ok = (pkLen == DSLHDSA192F_PK_SIZE && sigLen == DSLHDSA192F_SIG_SIZE) &&
                 DSLHDSA192f::Verify(leaf_pubkey, content, content_len, sig);
            break;
        case DTLS13_SIG_SLHDSA_SHAKE_256S:
            ok = (pkLen == DSLHDSA256S_PK_SIZE && sigLen == DSLHDSA256S_SIG_SIZE) &&
                 DSLHDSA256s::Verify(leaf_pubkey, content, content_len, sig);
            break;
        case DTLS13_SIG_SLHDSA_SHAKE_256F:
            ok = (pkLen == DSLHDSA256F_PK_SIZE && sigLen == DSLHDSA256F_SIG_SIZE) &&
                 DSLHDSA256f::Verify(leaf_pubkey, content, content_len, sig);
            break;
        default:
            ok = false;
            break;
    }
    DSecureZero(content, sizeof(content));
    return ok;
}

DBool DTLS13CertVerify::Sign_SLHDSA(DUInt16 sigScheme, const DByte* server_sk, DInt32 skLen, const DByte* tHash,
                                    DByte* sig_out, DInt32 sigCap, DInt32* sigLenOut, DInt32 tHashLen)
{
    if (!server_sk || !tHash || !sig_out || !sigLenOut || tHashLen <= 0 || tHashLen > 64) return false;
    *sigLenOut = 0;
    DByte content[256];
    DInt32 content_len = ComputeSignedContent(tHash, tHashLen, content, sizeof(content));
    if (content_len <= 0) return false;
    DBool ok = false;
    DInt32 needSig = 0;
    switch (sigScheme)
    {
        case DTLS13_SIG_SLHDSA_SHA2_128S:
            needSig = DSLHDSA_SHA2_128S_SIG_SIZE;
            if (skLen == DSLHDSA_SHA2_128S_SK_SIZE && sigCap >= needSig)
                ok = DSLHDSA_SHA2_128s::Sign(server_sk, content, content_len, sig_out);
            break;
        case DTLS13_SIG_SLHDSA_SHA2_128F:
            needSig = DSLHDSA_SHA2_128F_SIG_SIZE;
            if (skLen == DSLHDSA_SHA2_128F_SK_SIZE && sigCap >= needSig)
                ok = DSLHDSA_SHA2_128f::Sign(server_sk, content, content_len, sig_out);
            break;
        case DTLS13_SIG_SLHDSA_SHAKE_128S:
            needSig = DSLHDSA128S_SIG_SIZE;
            if (skLen == DSLHDSA128S_SK_SIZE && sigCap >= needSig)
                ok = DSLHDSA128s::Sign(server_sk, content, content_len, sig_out);
            break;
        case DTLS13_SIG_SLHDSA_SHAKE_128F:
            needSig = DSLHDSA128F_SIG_SIZE;
            if (skLen == DSLHDSA128F_SK_SIZE && sigCap >= needSig)
                ok = DSLHDSA128f::Sign(server_sk, content, content_len, sig_out);
            break;
        case DTLS13_SIG_SLHDSA_SHAKE_192S:
            needSig = DSLHDSA192S_SIG_SIZE;
            if (skLen == DSLHDSA192S_SK_SIZE && sigCap >= needSig)
                ok = DSLHDSA192s::Sign(server_sk, content, content_len, sig_out);
            break;
        case DTLS13_SIG_SLHDSA_SHAKE_192F:
            needSig = DSLHDSA192F_SIG_SIZE;
            if (skLen == DSLHDSA192F_SK_SIZE && sigCap >= needSig)
                ok = DSLHDSA192f::Sign(server_sk, content, content_len, sig_out);
            break;
        case DTLS13_SIG_SLHDSA_SHAKE_256S:
            needSig = DSLHDSA256S_SIG_SIZE;
            if (skLen == DSLHDSA256S_SK_SIZE && sigCap >= needSig)
                ok = DSLHDSA256s::Sign(server_sk, content, content_len, sig_out);
            break;
        case DTLS13_SIG_SLHDSA_SHAKE_256F:
            needSig = DSLHDSA256F_SIG_SIZE;
            if (skLen == DSLHDSA256F_SK_SIZE && sigCap >= needSig)
                ok = DSLHDSA256f::Sign(server_sk, content, content_len, sig_out);
            break;
        default:
            ok = false;
            break;
    }
    DSecureZero(content, sizeof(content));
    if (ok) *sigLenOut = needSig;
    return ok;
}
