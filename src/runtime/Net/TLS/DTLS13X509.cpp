//
//  DTLS13X509.cpp
//
//  Minimal DER walker for SubjectPublicKeyInfo / Certificate just enough
//  to extract a leaf Ed25519 public key. Strict (rejects indefinite-length,
//  non-DER reorderings, and any malformed structure).
//

#include "DTLS13X509.h"
#include "Base/DStdLib.h"
#include "Crypt/ECC/DEd25519.h"
#include "Crypt/ECC/DECP256.h"
#include "Crypt/ECC/DECP384.h"
#include "Crypt/ECC/DECP521.h"
#include "Crypt/ECC/DECDSADER.h"
#include "Crypt/Cipher/Asym/DRSAPKCS1.h"
#include "Crypt/Cipher/Asym/DASymCrypt.h"
#include "Crypt/Signature/DMLDSA65.h"
#include "Crypt/Signature/DSLHDSA128s.h"
#include "Crypt/Hash/DDigest.h"

namespace
{

// Ed25519 algorithm OID per RFC 8410 §3: id-Ed25519 = 1.3.101.112
//   DER encoding of the OID value (after tag/len): 2B 65 70
static const DByte ED25519_OID_BODY[3] = { 0x2B, 0x65, 0x70 };
static const DInt32 ED25519_OID_LEN = 3;

// id-ecPublicKey = 1.2.840.10045.2.1   (RFC 5480)
static const DByte EC_PUBKEY_OID_BODY[7] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 };
static const DInt32 EC_PUBKEY_OID_LEN = 7;

// secp256r1 (= prime256v1) = 1.2.840.10045.3.1.7
static const DByte P256_OID_BODY[8] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
static const DInt32 P256_OID_LEN = 8;

// secp384r1 = 1.3.132.0.34   (RFC 5480)
static const DByte P384_OID_BODY[5] = { 0x2B, 0x81, 0x04, 0x00, 0x22 };
static const DInt32 P384_OID_LEN = 5;

// secp521r1 = 1.3.132.0.35
static const DByte P521_OID_BODY[5] = { 0x2B, 0x81, 0x04, 0x00, 0x23 };
static const DInt32 P521_OID_LEN = 5;

// rsaEncryption = 1.2.840.113549.1.1.1   (RFC 8017)
static const DByte RSA_OID_BODY[9] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 };
static const DInt32 RSA_OID_LEN = 9;

// NIST FIPS 204 / RFC 9881 ML-DSA OIDs: 2.16.840.1.101.3.4.3.17 / .18 / .19
static const DByte MLDSA44_OID_BODY[9] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11 };
static const DByte MLDSA65_OID_BODY[9] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12 };
static const DByte MLDSA87_OID_BODY[9] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13 };
static const DInt32 MLDSA_OID_LEN = 9;

// NIST FIPS 205 / RFC 9814 SLH-DSA OIDs: 2.16.840.1.101.3.4.3.{20,21,26..31}
struct _SlhDsaOidInfo
{
    DInt32 alg;
    DByte lastByte;
    DInt32 pkLen;
    DInt32 sigLen;
};
static const DByte SLHDSA_OID_PREFIX[8] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03 };
static const _SlhDsaOidInfo kSlhDsaTable[8] = {
    { 8, 0x14, DSLHDSA_SHA2_128S_PK_SIZE, DSLHDSA_SHA2_128S_SIG_SIZE },  // SLH-DSA-SHA2-128s (.20)
    { 9, 0x15, DSLHDSA_SHA2_128F_PK_SIZE, DSLHDSA_SHA2_128F_SIG_SIZE },  // SLH-DSA-SHA2-128f (.21)
    { 10, 0x1A, DSLHDSA128S_PK_SIZE, DSLHDSA128S_SIG_SIZE },             // SLH-DSA-SHAKE-128s (.26)
    { 11, 0x1B, DSLHDSA128F_PK_SIZE, DSLHDSA128F_SIG_SIZE },             // SLH-DSA-SHAKE-128f (.27)
    { 12, 0x1C, DSLHDSA192S_PK_SIZE, DSLHDSA192S_SIG_SIZE },             // SLH-DSA-SHAKE-192s (.28)
    { 13, 0x1D, DSLHDSA192F_PK_SIZE, DSLHDSA192F_SIG_SIZE },             // SLH-DSA-SHAKE-192f (.29)
    { 14, 0x1E, DSLHDSA256S_PK_SIZE, DSLHDSA256S_SIG_SIZE },             // SLH-DSA-SHAKE-256s (.30)
    { 15, 0x1F, DSLHDSA256F_PK_SIZE, DSLHDSA256F_SIG_SIZE },             // SLH-DSA-SHAKE-256f (.31)
};

static DBool _VerifySlhDsaByAlg(DInt32 alg, const DByte* pk, DInt32 pkLen, const DByte* data, DInt32 dataLen,
                                const DByte* sig, DInt32 sigLen)
{
    if (!pk || !sig || dataLen < 0 || (dataLen > 0 && !data)) return false;
    switch (alg)
    {
        case 8:
            return (pkLen == DSLHDSA_SHA2_128S_PK_SIZE && sigLen == DSLHDSA_SHA2_128S_SIG_SIZE) &&
                   DSLHDSA_SHA2_128s::Verify(pk, data, dataLen, sig);
        case 9:
            return (pkLen == DSLHDSA_SHA2_128F_PK_SIZE && sigLen == DSLHDSA_SHA2_128F_SIG_SIZE) &&
                   DSLHDSA_SHA2_128f::Verify(pk, data, dataLen, sig);
        case 10:
            return (pkLen == DSLHDSA128S_PK_SIZE && sigLen == DSLHDSA128S_SIG_SIZE) &&
                   DSLHDSA128s::Verify(pk, data, dataLen, sig);
        case 11:
            return (pkLen == DSLHDSA128F_PK_SIZE && sigLen == DSLHDSA128F_SIG_SIZE) &&
                   DSLHDSA128f::Verify(pk, data, dataLen, sig);
        case 12:
            return (pkLen == DSLHDSA192S_PK_SIZE && sigLen == DSLHDSA192S_SIG_SIZE) &&
                   DSLHDSA192s::Verify(pk, data, dataLen, sig);
        case 13:
            return (pkLen == DSLHDSA192F_PK_SIZE && sigLen == DSLHDSA192F_SIG_SIZE) &&
                   DSLHDSA192f::Verify(pk, data, dataLen, sig);
        case 14:
            return (pkLen == DSLHDSA256S_PK_SIZE && sigLen == DSLHDSA256S_SIG_SIZE) &&
                   DSLHDSA256s::Verify(pk, data, dataLen, sig);
        case 15:
            return (pkLen == DSLHDSA256F_PK_SIZE && sigLen == DSLHDSA256F_SIG_SIZE) &&
                   DSLHDSA256f::Verify(pk, data, dataLen, sig);
        default:
            return false;
    }
}

// id-ce-subjectAltName = 2.5.29.17 (RFC 5280)
static const DByte SAN_OID_BODY[3] = { 0x55, 0x1D, 0x11 };
static const DInt32 SAN_OID_LEN = 3;

// Read a DER tag + length. Returns header_len (bytes consumed for tag+len)
// or -1 on malformed input. Sets *tag_out and *content_len_out. Rejects
// indefinite-length form (length byte = 0x80) and high-tag form (we only
// need tags ≤ 30, all single-byte).
static DInt32 read_der_header(const DByte* p, DInt32 avail, DByte* tag_out, DInt32* content_len_out)
{
    if (p == NULL || avail < 2 || tag_out == NULL || content_len_out == NULL) return -1;
    DByte tag_byte = p[0];
    // Reject high-tag form (tag bits = 0b11111 in low 5 bits).
    if ((tag_byte & 0x1F) == 0x1F) return -1;
    *tag_out = tag_byte;

    DByte len0 = p[1];
    if (len0 < 0x80)
    {
        if ((DInt32)len0 > avail - 2) return -1;
        *content_len_out = (DInt32)len0;
        return 2;
    }
    if (len0 == 0x80) return -1;  // indefinite-length not allowed in DER
    DInt32 nlen = (DInt32)(len0 & 0x7F);
    if (nlen > 4) return -1;  // > 2^32 is unreasonable
    if (avail < 2 + nlen) return -1;
    if (p[2] == 0) return -1;  // non-minimal long-form length (leading zero)
    DUInt32 ulen = 0;
    for (DInt32 i = 0; i < nlen; i++)
    {
        ulen = (ulen << 8) | (DUInt32)p[2 + i];
    }
    if (ulen < 0x80U || ulen > 0x7FFFFFFFU) return -1;  // non-minimal or overflow (> INT_MAX)
    DInt32 content_len = (DInt32)ulen;
    // 内容长度不得超过缓冲剩余字节。否则调用点的 hlen + content_len (以及 p + hlen + content_len)
    // 会整型/指针溢出 —— 畸形证书的 4 字节长度域可达 0x7FFFFFFF, 在边界一次性拒收。
    if (content_len > avail - (2 + nlen)) return -1;
    *content_len_out = content_len;
    return 2 + nlen;
}

// Match an OID: outer node MUST be a primitive OBJECT IDENTIFIER (tag 0x06),
// content equals the supplied bytes.
static DBool match_oid(const DByte* p, DInt32 avail, const DByte* expected_body, DInt32 expected_len,
                       DInt32* total_len_out)
{
    if (p == NULL || avail < 2 || expected_body == NULL || expected_len <= 0) return false;
    DByte tag;
    DInt32 clen;
    DInt32 hlen = read_der_header(p, avail, &tag, &clen);
    if (hlen < 0) return false;
    if (tag != 0x06) return false;  // OBJECT IDENTIFIER (universal/primitive)
    if (clen != expected_len) return false;
    if (avail < hlen + clen) return false;
    for (DInt32 i = 0; i < expected_len; i++)
    {
        if (p[hlen + i] != expected_body[i]) return false;
    }
    if (total_len_out) *total_len_out = hlen + clen;
    return true;
}

}  // namespace

// ============================================================================
// ParseSpkiEd25519
// ============================================================================

DBool DTLS13X509::ParseSpkiEd25519(const DByte* spki_der, DInt32 spki_len, DByte pubKey[32])
{
    if (!spki_der || spki_len <= 0 || !pubKey) return false;

    // SPKI must be a SEQUENCE
    DByte tag;
    DInt32 outer_clen;
    DInt32 outer_hlen = read_der_header(spki_der, spki_len, &tag, &outer_clen);
    if (outer_hlen < 0) return false;
    if (tag != 0x30) return false;  // SEQUENCE (universal/constructed)
    if (outer_hlen + outer_clen != spki_len) return false;

    const DByte* p = spki_der + outer_hlen;
    const DByte* end = p + outer_clen;

    // First child: AlgorithmIdentifier SEQUENCE
    DInt32 alg_hlen = read_der_header(p, (DInt32)(end - p), &tag, &outer_clen);
    if (alg_hlen < 0) return false;
    if (tag != 0x30) return false;
    if (p + alg_hlen + outer_clen > end) return false;

    const DByte* alg_p = p + alg_hlen;
    const DByte* alg_end = alg_p + outer_clen;
    p = alg_end;  // advance past AlgorithmIdentifier

    // Inside AlgorithmIdentifier: OID == Ed25519 OID, followed by no params
    // (per RFC 8410 §3, parameters MUST be absent for Ed25519).
    DInt32 oid_total = 0;
    if (!match_oid(alg_p, (DInt32)(alg_end - alg_p), ED25519_OID_BODY, ED25519_OID_LEN, &oid_total))
    {
        return false;
    }
    if (alg_p + oid_total != alg_end) return false;  // forbid extra params

    // Second child: BIT STRING wrapping the 32-byte pubkey
    DInt32 bs_hlen = read_der_header(p, (DInt32)(end - p), &tag, &outer_clen);
    if (bs_hlen < 0) return false;
    if (tag != 0x03) return false;                      // BIT STRING (universal/primitive)
    if (outer_clen != 33) return false;                 // 1 byte unused-bits prefix + 32 byte key
    if (p + bs_hlen + outer_clen != end) return false;  // strict trailing

    const DByte* bs = p + bs_hlen;
    if (bs[0] != 0x00) return false;  // unused bits MUST be 0 for Ed25519

    for (DInt32 i = 0; i < 32; i++)
        pubKey[i] = bs[1 + i];
    return true;
}

// ============================================================================
// ExtractSpkiFromCert
// ============================================================================

DBool DTLS13X509::ExtractSpkiFromCert(const DByte* cert_der, DInt32 cert_len, const DByte** spki_out,
                                      DInt32* spki_len_out)
{
    if (!cert_der || cert_len <= 0 || !spki_out || !spki_len_out) return false;

    // Certificate ::= SEQUENCE
    DByte tag;
    DInt32 clen;
    DInt32 hlen = read_der_header(cert_der, cert_len, &tag, &clen);
    if (hlen < 0) return false;
    if (tag != 0x30) return false;
    if (hlen + clen != cert_len) return false;

    // First child: tbsCertificate SEQUENCE
    const DByte* p = cert_der + hlen;
    const DByte* cert_end = p + clen;

    DInt32 tbs_hlen = read_der_header(p, (DInt32)(cert_end - p), &tag, &clen);
    if (tbs_hlen < 0) return false;
    if (tag != 0x30) return false;
    if (p + tbs_hlen + clen > cert_end) return false;

    const DByte* tbs_p = p + tbs_hlen;
    const DByte* tbs_end = tbs_p + clen;

    // Walk TBSCertificate fields:
    //   [0] version (optional, EXPLICIT) — tag 0xA0
    //   serialNumber       (INTEGER)     — tag 0x02
    //   signature          (SEQUENCE)    — tag 0x30
    //   issuer             (SEQUENCE)    — tag 0x30
    //   validity           (SEQUENCE)    — tag 0x30
    //   subject            (SEQUENCE)    — tag 0x30
    //   subjectPublicKeyInfo (SEQUENCE)  — tag 0x30   ← target
    //
    // Skip the first six children, then the seventh (or sixth if no version)
    // is the SPKI.

    // Skip optional version [0] EXPLICIT
    DInt32 child_hlen = read_der_header(tbs_p, (DInt32)(tbs_end - tbs_p), &tag, &clen);
    if (child_hlen < 0) return false;
    if (tag == 0xA0)
    {  // [0] EXPLICIT version present
        if (tbs_p + child_hlen + clen > tbs_end) return false;
        tbs_p += child_hlen + clen;
    }

    // Skip serialNumber, signature, issuer, validity, subject (5 children)
    for (DInt32 i = 0; i < 5; i++)
    {
        child_hlen = read_der_header(tbs_p, (DInt32)(tbs_end - tbs_p), &tag, &clen);
        if (child_hlen < 0) return false;
        if (tbs_p + child_hlen + clen > tbs_end) return false;
        tbs_p += child_hlen + clen;
    }

    // Now tbs_p points at SubjectPublicKeyInfo
    child_hlen = read_der_header(tbs_p, (DInt32)(tbs_end - tbs_p), &tag, &clen);
    if (child_hlen < 0) return false;
    if (tag != 0x30) return false;
    if (tbs_p + child_hlen + clen > tbs_end) return false;

    *spki_out = tbs_p;
    *spki_len_out = child_hlen + clen;
    return true;
}

// ============================================================================
// ExtractEd25519PubKeyFromCert
// ============================================================================

DBool DTLS13X509::ExtractEd25519PubKeyFromCert(const DByte* cert_der, DInt32 cert_len, DByte pubKey[32])
{
    const DByte* spki = NULL;
    DInt32 spki_len = 0;
    if (!ExtractSpkiFromCert(cert_der, cert_len, &spki, &spki_len)) return false;
    return ParseSpkiEd25519(spki, spki_len, pubKey);
}

// ============================================================================
// ParseSpkiEcdsaP256
// ============================================================================
//
// SubjectPublicKeyInfo ::= SEQUENCE {
//   AlgorithmIdentifier ::= SEQUENCE {
//     OID id-ecPublicKey,
//     OID prime256v1
//   },
//   BIT STRING { 0x00, 0x04, X[32], Y[32] }    -- uncompressed point
// }

DBool DTLS13X509::ParseSpkiEcdsaP256(const DByte* spki_der, DInt32 spki_len, DByte pubKey[64])
{
    if (!spki_der || spki_len <= 0 || !pubKey) return false;

    // Outer SEQUENCE
    DByte tag;
    DInt32 outer_clen;
    DInt32 outer_hlen = read_der_header(spki_der, spki_len, &tag, &outer_clen);
    if (outer_hlen < 0) return false;
    if (tag != 0x30) return false;
    if (outer_hlen + outer_clen != spki_len) return false;

    const DByte* p = spki_der + outer_hlen;
    const DByte* end = p + outer_clen;

    // AlgorithmIdentifier SEQUENCE
    DInt32 alg_hlen = read_der_header(p, (DInt32)(end - p), &tag, &outer_clen);
    if (alg_hlen < 0) return false;
    if (tag != 0x30) return false;
    if (p + alg_hlen + outer_clen > end) return false;

    const DByte* alg_p = p + alg_hlen;
    const DByte* alg_end = alg_p + outer_clen;
    p = alg_end;

    // First OID: id-ecPublicKey
    DInt32 oid1_total = 0;
    if (!match_oid(alg_p, (DInt32)(alg_end - alg_p), EC_PUBKEY_OID_BODY, EC_PUBKEY_OID_LEN, &oid1_total))
    {
        return false;
    }
    alg_p += oid1_total;

    // Second OID: prime256v1 (the namedCurve)
    DInt32 oid2_total = 0;
    if (!match_oid(alg_p, (DInt32)(alg_end - alg_p), P256_OID_BODY, P256_OID_LEN, &oid2_total))
    {
        return false;
    }
    if (alg_p + oid2_total != alg_end) return false;  // forbid extra fields

    // BIT STRING: 1 byte unused-bits prefix + 1 byte 0x04 + 32 byte X + 32 byte Y = 66 bytes content
    DInt32 bs_hlen = read_der_header(p, (DInt32)(end - p), &tag, &outer_clen);
    if (bs_hlen < 0) return false;
    if (tag != 0x03) return false;
    if (outer_clen != 66) return false;  // strict
    if (p + bs_hlen + outer_clen != end) return false;

    const DByte* bs = p + bs_hlen;
    if (bs[0] != 0x00) return false;  // unused-bits prefix
    if (bs[1] != 0x04) return false;  // uncompressed point indicator

    for (DInt32 i = 0; i < 64; i++)
        pubKey[i] = bs[2 + i];
    return true;
}

DBool DTLS13X509::ExtractEcdsaP256PubKeyFromCert(const DByte* cert_der, DInt32 cert_len, DByte pubKey[64])
{
    const DByte* spki = NULL;
    DInt32 spki_len = 0;
    if (!ExtractSpkiFromCert(cert_der, cert_len, &spki, &spki_len)) return false;
    return ParseSpkiEcdsaP256(spki, spki_len, pubKey);
}

// ============================================================================
// ParseSpkiRSA
// ============================================================================
//
// SubjectPublicKeyInfo ::= SEQUENCE {
//   AlgorithmIdentifier ::= SEQUENCE {
//     OID rsaEncryption,
//     NULL                                       -- per RFC 3279 §2.3.1
//   },
//   BIT STRING { 0x00, RSAPublicKey ::= SEQUENCE { INTEGER N, INTEGER E } }
// }

// Read a DER INTEGER, strip a leading 0x00 sign byte (DER convention for
// positive integers whose high bit would otherwise indicate negative), and
// copy the magnitude bytes to caller buffer. Returns total bytes consumed
// (header + content), or -1 on error.
static DInt32 read_der_integer(const DByte* p, DInt32 avail, DByte* out, DInt32 cap, DInt32* out_len)
{
    DByte tag;
    DInt32 clen;
    DInt32 hlen = read_der_header(p, avail, &tag, &clen);
    if (hlen < 0) return -1;
    if (tag != 0x02) return -1;
    if (hlen + clen > avail) return -1;
    if (clen <= 0) return -1;

    const DByte* val = p + hlen;
    DInt32 val_len = clen;
    // Strip leading zero (sign byte) if value bytes start with 0x00
    if (val_len > 1 && val[0] == 0x00)
    {
        val++;
        val_len--;
    }
    if (val_len > cap) return -1;
    for (DInt32 i = 0; i < val_len; i++)
        out[i] = val[i];
    *out_len = val_len;
    return hlen + clen;
}

DBool DTLS13X509::ParseSpkiRSA(const DByte* spki_der, DInt32 spki_len, DByte* n_out, DInt32 n_cap, DInt32* n_len_out,
                               DByte* e_out, DInt32 e_cap, DInt32* e_len_out)
{
    if (!spki_der || spki_len <= 0) return false;
    if (!n_out || n_cap <= 0 || !n_len_out) return false;
    if (!e_out || e_cap <= 0 || !e_len_out) return false;

    // Outer SEQUENCE
    DByte tag;
    DInt32 outer_clen;
    DInt32 outer_hlen = read_der_header(spki_der, spki_len, &tag, &outer_clen);
    if (outer_hlen < 0) return false;
    if (tag != 0x30) return false;
    if (outer_hlen + outer_clen != spki_len) return false;

    const DByte* p = spki_der + outer_hlen;
    const DByte* end = p + outer_clen;

    // AlgorithmIdentifier SEQUENCE
    DInt32 alg_hlen = read_der_header(p, (DInt32)(end - p), &tag, &outer_clen);
    if (alg_hlen < 0) return false;
    if (tag != 0x30) return false;
    if (p + alg_hlen + outer_clen > end) return false;

    const DByte* alg_p = p + alg_hlen;
    const DByte* alg_end = alg_p + outer_clen;
    p = alg_end;

    // OID: rsaEncryption
    DInt32 oid_total = 0;
    if (!match_oid(alg_p, (DInt32)(alg_end - alg_p), RSA_OID_BODY, RSA_OID_LEN, &oid_total))
    {
        return false;
    }
    alg_p += oid_total;

    // Parameters MUST be NULL (RFC 3279 §2.3.1)
    if (alg_p + 2 != alg_end) return false;
    if (alg_p[0] != 0x05 || alg_p[1] != 0x00) return false;

    // BIT STRING wrapping RSAPublicKey
    DInt32 bs_hlen = read_der_header(p, (DInt32)(end - p), &tag, &outer_clen);
    if (bs_hlen < 0) return false;
    if (tag != 0x03) return false;
    if (p + bs_hlen + outer_clen != end) return false;
    if (outer_clen < 1) return false;

    const DByte* bs = p + bs_hlen;
    if (bs[0] != 0x00) return false;  // unused-bits prefix

    // Inner DER: RSAPublicKey ::= SEQUENCE { INTEGER N, INTEGER E }
    const DByte* inner = bs + 1;
    DInt32 inner_avail = outer_clen - 1;

    DInt32 inner_clen;
    DInt32 inner_hlen = read_der_header(inner, inner_avail, &tag, &inner_clen);
    if (inner_hlen < 0) return false;
    if (tag != 0x30) return false;
    if (inner_hlen + inner_clen != inner_avail) return false;

    const DByte* fields = inner + inner_hlen;
    DInt32 fields_avail = inner_clen;

    // INTEGER N
    DInt32 consumed = read_der_integer(fields, fields_avail, n_out, n_cap, n_len_out);
    if (consumed < 0) return false;
    fields += consumed;
    fields_avail -= consumed;

    // INTEGER E
    consumed = read_der_integer(fields, fields_avail, e_out, e_cap, e_len_out);
    if (consumed < 0) return false;
    fields += consumed;
    fields_avail -= consumed;

    if (fields_avail != 0) return false;  // strict trailing
    return true;
}

DBool DTLS13X509::ExtractRSAPubKeyFromCert(const DByte* cert_der, DInt32 cert_len, DByte* n_out, DInt32 n_cap,
                                           DInt32* n_len_out, DByte* e_out, DInt32 e_cap, DInt32* e_len_out)
{
    const DByte* spki = NULL;
    DInt32 spki_len = 0;
    if (!ExtractSpkiFromCert(cert_der, cert_len, &spki, &spki_len)) return false;
    return ParseSpkiRSA(spki, spki_len, n_out, n_cap, n_len_out, e_out, e_cap, e_len_out);
}

// ============================================================================
// ExtractValidity / NormalizeTime / IsValidAt
// ============================================================================

DBool DTLS13X509::ExtractValidity(const DByte* cert_der, DInt32 cert_len, DByte* nb_out, DInt32 nb_cap,
                                  DInt32* nb_len_out, DByte* na_out, DInt32 na_cap, DInt32* na_len_out,
                                  DBool* nb_is_gt_out, DBool* na_is_gt_out)
{
    if (!cert_der || cert_len <= 0 || !nb_out || !na_out) return false;
    if (!nb_len_out || !na_len_out) return false;

    // Walk Certificate → tbsCertificate (same as ExtractSpkiFromCert prefix)
    DByte tag;
    DInt32 clen;
    DInt32 hlen = read_der_header(cert_der, cert_len, &tag, &clen);
    if (hlen < 0 || tag != 0x30 || hlen + clen != cert_len) return false;

    const DByte* p = cert_der + hlen;
    const DByte* cert_end = p + clen;

    DInt32 tbs_hlen = read_der_header(p, (DInt32)(cert_end - p), &tag, &clen);
    if (tbs_hlen < 0 || tag != 0x30 || p + tbs_hlen + clen > cert_end) return false;

    const DByte* tbs_p = p + tbs_hlen;
    const DByte* tbs_end = tbs_p + clen;

    // Skip optional version
    DInt32 child_hlen = read_der_header(tbs_p, (DInt32)(tbs_end - tbs_p), &tag, &clen);
    if (child_hlen < 0) return false;
    if (tag == 0xA0)
    {
        if (tbs_p + child_hlen + clen > tbs_end) return false;
        tbs_p += child_hlen + clen;
    }

    // Skip serialNumber, signature alg, issuer (3 children)
    for (DInt32 i = 0; i < 3; i++)
    {
        child_hlen = read_der_header(tbs_p, (DInt32)(tbs_end - tbs_p), &tag, &clen);
        if (child_hlen < 0) return false;
        if (tbs_p + child_hlen + clen > tbs_end) return false;
        tbs_p += child_hlen + clen;
    }

    // validity SEQUENCE
    child_hlen = read_der_header(tbs_p, (DInt32)(tbs_end - tbs_p), &tag, &clen);
    if (child_hlen < 0 || tag != 0x30) return false;
    if (tbs_p + child_hlen + clen > tbs_end) return false;

    const DByte* val_p = tbs_p + child_hlen;
    const DByte* val_end = val_p + clen;

    // notBefore
    DInt32 nb_hlen = read_der_header(val_p, (DInt32)(val_end - val_p), &tag, &clen);
    if (nb_hlen < 0) return false;
    if (tag != 0x17 && tag != 0x18) return false;  // UTCTime or GeneralizedTime
    if (val_p + nb_hlen + clen > val_end) return false;
    // RFC 5280 §4.1.2.5: DER UTCTime is strictly YYMMDDHHMMSSZ (13) and GeneralizedTime is YYYYMMDDHHMMSSZ (15)
    if (tag == 0x17 && (clen != 13 || val_p[nb_hlen + 12] != 'Z')) return false;
    if (tag == 0x18 && (clen != 15 || val_p[nb_hlen + 14] != 'Z')) return false;
    if (clen > nb_cap) return false;
    for (DInt32 i = 0; i < clen; i++)
        nb_out[i] = val_p[nb_hlen + i];
    *nb_len_out = clen;
    if (nb_is_gt_out) *nb_is_gt_out = (tag == 0x18);
    val_p += nb_hlen + clen;

    // notAfter
    DInt32 na_hlen = read_der_header(val_p, (DInt32)(val_end - val_p), &tag, &clen);
    if (na_hlen < 0) return false;
    if (tag != 0x17 && tag != 0x18) return false;
    if (val_p + na_hlen + clen != val_end) return false;  // strict trailing
    if (tag == 0x17 && (clen != 13 || val_p[na_hlen + 12] != 'Z')) return false;
    if (tag == 0x18 && (clen != 15 || val_p[na_hlen + 14] != 'Z')) return false;
    if (clen > na_cap) return false;
    for (DInt32 i = 0; i < clen; i++)
        na_out[i] = val_p[na_hlen + i];
    *na_len_out = clen;
    if (na_is_gt_out) *na_is_gt_out = (tag == 0x18);

    return true;
}

static DBool validate_calendar_14(const DByte ts[14])
{
    for (DInt32 i = 0; i < 14; i++)
    {
        if (ts[i] < '0' || ts[i] > '9') return false;
    }
    DInt32 yyyy = (ts[0] - '0') * 1000 + (ts[1] - '0') * 100 + (ts[2] - '0') * 10 + (ts[3] - '0');
    DInt32 mm = (ts[4] - '0') * 10 + (ts[5] - '0');
    DInt32 dd = (ts[6] - '0') * 10 + (ts[7] - '0');
    DInt32 hh = (ts[8] - '0') * 10 + (ts[9] - '0');
    DInt32 mi = (ts[10] - '0') * 10 + (ts[11] - '0');
    DInt32 ss = (ts[12] - '0') * 10 + (ts[13] - '0');
    if (mm < 1 || mm > 12) return false;
    static const DInt32 kDaysInMonth[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    DInt32 maxDay = kDaysInMonth[mm - 1];
    if (mm == 2 && (((yyyy % 4) == 0 && (yyyy % 100) != 0) || (yyyy % 400) == 0)) maxDay = 29;
    if (dd < 1 || dd > maxDay) return false;
    if (hh < 0 || hh > 23) return false;
    if (mi < 0 || mi > 59) return false;
    if (ss < 0 || ss > 59) return false;
    return true;
}

DBool DTLS13X509::NormalizeTime(const DByte* raw, DInt32 raw_len, DBool is_generalized, DByte out[14])
{
    if (!raw || !out || raw_len <= 0) return false;

    // Strip optional trailing 'Z'
    DInt32 datLen = raw_len;
    if (datLen > 0 && raw[datLen - 1] == 'Z') datLen--;

    if (is_generalized)
    {
        if (datLen != 14) return false;
        for (DInt32 i = 0; i < 14; i++)
        {
            if (raw[i] < '0' || raw[i] > '9') return false;
            out[i] = raw[i];
        }
        return validate_calendar_14(out);
    }
    // UTCTime: YYMMDDHHMMSS (12 chars)
    if (datLen != 12) return false;
    for (DInt32 i = 0; i < 12; i++)
    {
        if (raw[i] < '0' || raw[i] > '9') return false;
    }

    // RFC 5280 §4.1.2.5.1: YY < 50 → 20YY, else 19YY
    DInt32 yy = (raw[0] - '0') * 10 + (raw[1] - '0');
    if (yy < 50)
    {
        out[0] = '2';
        out[1] = '0';
    }
    else
    {
        out[0] = '1';
        out[1] = '9';
    }
    for (DInt32 i = 0; i < 12; i++)
        out[2 + i] = raw[i];
    return validate_calendar_14(out);
}

// Find the SAN extension's extnValue contents: pointer + length to the
// GeneralNames SEQUENCE bytes (already unwrapped from the OCTET STRING).
// Returns true if found.
static DBool find_san_value(const DByte* cert_der, DInt32 cert_len, const DByte** san_seq_out, DInt32* san_seq_len_out)
{
    DByte tag;
    DInt32 clen;
    DInt32 hlen = read_der_header(cert_der, cert_len, &tag, &clen);
    if (hlen < 0 || tag != 0x30 || hlen + clen != cert_len) return false;

    const DByte* p = cert_der + hlen;
    const DByte* cert_end = p + clen;

    DInt32 tbs_hlen = read_der_header(p, (DInt32)(cert_end - p), &tag, &clen);
    if (tbs_hlen < 0 || tag != 0x30 || p + tbs_hlen + clen > cert_end) return false;

    const DByte* tbs_p = p + tbs_hlen;
    const DByte* tbs_end = tbs_p + clen;

    // Skip [0] version (optional)
    DInt32 child_hlen = read_der_header(tbs_p, (DInt32)(tbs_end - tbs_p), &tag, &clen);
    if (child_hlen < 0) return false;
    if (tag == 0xA0)
    {
        if (tbs_p + child_hlen + clen > tbs_end) return false;
        tbs_p += child_hlen + clen;
    }

    // Skip serial / sigAlg / issuer / validity / subject / SPKI (6 children)
    for (DInt32 i = 0; i < 6; i++)
    {
        child_hlen = read_der_header(tbs_p, (DInt32)(tbs_end - tbs_p), &tag, &clen);
        if (child_hlen < 0) return false;
        if (tbs_p + child_hlen + clen > tbs_end) return false;
        tbs_p += child_hlen + clen;
    }

    // Now optional [1] issuerUniqueID, [2] subjectUniqueID, [3] EXPLICIT extensions.
    // Iterate remaining children, skip non-extension wrappers, find tag 0xA3.
    while (tbs_p < tbs_end)
    {
        child_hlen = read_der_header(tbs_p, (DInt32)(tbs_end - tbs_p), &tag, &clen);
        if (child_hlen < 0) return false;
        if (tbs_p + child_hlen + clen > tbs_end) return false;
        if (tag == 0xA3)
        {
            // Inside [3] EXPLICIT: a SEQUENCE OF Extension
            const DByte* ext_p = tbs_p + child_hlen;
            const DByte* ext_end = ext_p + clen;
            DInt32 seq_hlen = read_der_header(ext_p, (DInt32)(ext_end - ext_p), &tag, &clen);
            if (seq_hlen < 0 || tag != 0x30) return false;
            if (ext_p + seq_hlen + clen > ext_end) return false;
            const DByte* seq_p = ext_p + seq_hlen;
            const DByte* seq_end = seq_p + clen;
            // Iterate Extensions
            while (seq_p < seq_end)
            {
                DInt32 e_hlen = read_der_header(seq_p, (DInt32)(seq_end - seq_p), &tag, &clen);
                if (e_hlen < 0 || tag != 0x30) return false;
                if (seq_p + e_hlen + clen > seq_end) return false;
                const DByte* e_p = seq_p + e_hlen;
                const DByte* e_end = e_p + clen;
                seq_p += e_hlen + clen;

                // OID
                DInt32 oid_total = 0;
                if (!match_oid(e_p, (DInt32)(e_end - e_p), SAN_OID_BODY, SAN_OID_LEN, &oid_total))
                {
                    // Not SAN — continue
                    continue;
                }
                e_p += oid_total;

                // Optional BOOLEAN critical
                DInt32 next_hlen = read_der_header(e_p, (DInt32)(e_end - e_p), &tag, &clen);
                if (next_hlen < 0) return false;
                if (tag == 0x01)
                {  // BOOLEAN critical
                    e_p += next_hlen + clen;
                    next_hlen = read_der_header(e_p, (DInt32)(e_end - e_p), &tag, &clen);
                    if (next_hlen < 0) return false;
                }

                // OCTET STRING extnValue
                if (tag != 0x04) return false;
                if (e_p + next_hlen + clen != e_end) return false;
                const DByte* val_p = e_p + next_hlen;

                // val_p points at the wrapped DER; wrapped value is GeneralNames SEQUENCE
                DInt32 gn_clen = 0;
                DInt32 gn_hlen = read_der_header(val_p, clen, &tag, &gn_clen);
                if (gn_hlen < 0 || tag != 0x30 || gn_hlen + gn_clen != clen) return false;
                *san_seq_out = val_p + gn_hlen;
                *san_seq_len_out = gn_clen;
                return true;
            }
            return false;  // [3] present but no SAN extension inside
        }
        tbs_p += child_hlen + clen;
    }
    return false;  // No extensions [3]
}

DBool DTLS13X509::ExtractDNSName(const DByte* cert_der, DInt32 cert_len, DInt32 idx, DByte* out, DInt32 out_cap,
                                 DInt32* out_len)
{
    if (!cert_der || !out || idx < 0 || !out_len) return false;

    const DByte* gn_p = NULL;
    DInt32 gn_len = 0;
    if (!find_san_value(cert_der, cert_len, &gn_p, &gn_len)) return false;

    const DByte* end = gn_p + gn_len;
    DInt32 dns_idx = 0;
    while (gn_p < end)
    {
        DByte tag;
        DInt32 clen;
        DInt32 hlen = read_der_header(gn_p, (DInt32)(end - gn_p), &tag, &clen);
        if (hlen < 0) return false;
        if (gn_p + hlen + clen > end) return false;

        if (tag == 0x82)
        {  // dNSName [2] IMPLICIT IA5String
            if (dns_idx == idx)
            {
                if (clen > out_cap) return false;
                for (DInt32 i = 0; i < clen; i++)
                    out[i] = gn_p[hlen + i];
                *out_len = clen;
                return true;
            }
            dns_idx++;
        }
        gn_p += hlen + clen;
    }
    return false;
}

DBool DTLS13X509::ExtractIPAddress(const DByte* cert_der, DInt32 cert_len, DInt32 idx, DByte* out, DInt32 out_cap,
                                   DInt32* out_len)
{
    if (!cert_der || !out || idx < 0 || !out_len) return false;

    const DByte* gn_p = NULL;
    DInt32 gn_len = 0;
    if (!find_san_value(cert_der, cert_len, &gn_p, &gn_len)) return false;

    const DByte* end = gn_p + gn_len;
    DInt32 ip_idx = 0;
    while (gn_p < end)
    {
        DByte tag;
        DInt32 clen;
        DInt32 hlen = read_der_header(gn_p, (DInt32)(end - gn_p), &tag, &clen);
        if (hlen < 0) return false;
        if (gn_p + hlen + clen > end) return false;

        if (tag == 0x87)
        {  // iPAddress [7] IMPLICIT OCTET STRING: 4 (IPv4) 或 16 (IPv6) 字节
            if (ip_idx == idx)
            {
                if (clen != 4 && clen != 16) return false;
                if (clen > out_cap) return false;
                for (DInt32 i = 0; i < clen; i++)
                    out[i] = gn_p[hlen + i];
                *out_len = clen;
                return true;
            }
            ip_idx++;
        }
        gn_p += hlen + clen;
    }
    return false;
}

// "1.2.3.4" → 4 字节. 每段 0..255, 不许前导零以外的怪写法 (八进制 / 十六进制 / 不足四段一律不认)。
static DBool parse_ipv4_literal(const DByte* s, DInt32 len, DByte out[4])
{
    DInt32 seg = 0, val = 0, digits = 0;
    for (DInt32 i = 0; i <= len; i++)
    {
        if (i == len || s[i] == '.')
        {
            if (digits == 0 || digits > 3 || seg > 3) return false;
            out[seg] = (DByte)val;
            seg++;
            val = 0;
            digits = 0;
            continue;
        }
        if (s[i] < '0' || s[i] > '9') return false;
        val = val * 10 + (s[i] - '0');
        digits++;
        if (val > 255) return false;
    }
    return seg == 4;
}

// IPv6 字面量 → 16 字节. 认 "::" 压缩与末尾的 IPv4 写法 ("::ffff:1.2.3.4"); 不认 scope id ("%eth0")。
static DBool parse_ipv6_literal(const DByte* s, DInt32 len, DByte out[16])
{
    DByte buf[16];
    DStdLib::memset(buf, 0, sizeof(buf));
    DInt32 filled = 0;  // "::" 之前已填的字节数
    DInt32 gap = -1;    // "::" 的位置 (buf 下标); -1 = 没有
    DInt32 i = 0;
    if (len >= 2 && s[0] == ':' && s[1] == ':')
    {
        gap = 0;
        i = 2;
        if (i == len)
        {
            DStdLib::memcpy(out, buf, 16);
            return true;
        }
    }
    else if (len > 0 && s[0] == ':')
    {
        return false;  // 单个前导 ':' 不合法
    }
    while (i < len)
    {
        // 一段: 1..4 个十六进制数字; 或者末尾的 IPv4 写法
        DInt32 start = i;
        DInt32 val = 0, digits = 0;
        while (i < len && s[i] != ':')
        {
            DByte c = s[i];
            DInt32 d;
            if (c >= '0' && c <= '9')
                d = c - '0';
            else if (c >= 'a' && c <= 'f')
                d = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F')
                d = c - 'A' + 10;
            else if (c == '.')
            {
                // 末尾 IPv4
                DByte v4[4];
                if (!parse_ipv4_literal(s + start, len - start, v4)) return false;
                if (filled + 4 > 16) return false;
                for (DInt32 k = 0; k < 4; k++)
                    buf[filled + k] = v4[k];
                filled += 4;
                i = len;
                digits = -1;  // 标记: 这一段已按 IPv4 处理
                break;
            }
            else
                return false;
            val = val * 16 + d;
            digits++;
            if (digits > 4) return false;
            i++;
        }
        if (digits == 0) return false;  // ":::" 之类
        if (digits > 0)
        {
            if (filled + 2 > 16) return false;
            buf[filled] = (DByte)(val >> 8);
            buf[filled + 1] = (DByte)(val & 0xFF);
            filled += 2;
        }
        if (i >= len) break;
        // 这里 s[i] == ':'
        i++;
        if (i < len && s[i] == ':')
        {
            if (gap >= 0) return false;  // 只许一个 "::"
            gap = filled;
            i++;
            if (i == len) break;
        }
        else if (i == len)
        {
            return false;  // 末尾单个 ':'
        }
    }
    if (gap < 0)
    {
        if (filled != 16) return false;
        DStdLib::memcpy(out, buf, 16);
        return true;
    }
    if (filled > 16) return false;
    DInt32 tail = filled - gap;  // "::" 之后的字节
    DStdLib::memset(out, 0, 16);
    for (DInt32 k = 0; k < gap; k++)
        out[k] = buf[k];
    for (DInt32 k = 0; k < tail; k++)
        out[16 - tail + k] = buf[gap + k];
    return true;
}

DBool DTLS13X509::ParseIPLiteral(const DByte* host, DInt32 host_len, DByte out[16], DInt32* out_len)
{
    if (!host || !out || !out_len || host_len <= 0) return false;
    // URL 里的 IPv6 带方括号 ("[::1]"), 去掉再解析
    if (host[0] == '[')
    {
        if (host_len < 3 || host[host_len - 1] != ']') return false;
        host++;
        host_len -= 2;
    }
    DBool hasColon = false;
    for (DInt32 i = 0; i < host_len; i++)
        if (host[i] == ':') hasColon = true;
    if (hasColon)
    {
        if (!parse_ipv6_literal(host, host_len, out)) return false;
        *out_len = 16;
        return true;
    }
    DByte v4[4];
    if (!parse_ipv4_literal(host, host_len, v4)) return false;
    for (DInt32 i = 0; i < 4; i++)
        out[i] = v4[i];
    *out_len = 4;
    return true;
}

static DByte ascii_lower(DByte c)
{
    return (c >= 'A' && c <= 'Z') ? (DByte)(c + 32) : c;
}

DBool DTLS13X509::MatchHostname(const DByte* pattern, DInt32 pattern_len, const DByte* host, DInt32 host_len)
{
    if (!pattern || !host || pattern_len <= 0 || host_len <= 0) return false;
    for (DInt32 i = 0; i < host_len; i++)
    {
        if (host[i] == '*') return false;
    }

    // Wildcard support: '*' must be the entire leftmost label.
    if (pattern[0] == '*')
    {
        // Pattern starts with "*." and must have at least two non-empty labels after "*."
        // (RFC 6125 §6.4.3 / CABForum: reject top-level wildcards such as "*.com").
        if (pattern_len < 4 || pattern[1] != '.') return false;
        DBool has_inner_dot = false;
        for (DInt32 i = 2; i < pattern_len; i++)
        {
            if (pattern[i] == '*') return false;
            if (pattern[i] == '.')
            {
                if (i == 2 || i == pattern_len - 1 || pattern[i - 1] == '.') return false;
                has_inner_dot = true;
            }
        }
        if (!has_inner_dot) return false;
        // Find first '.' in host (where the leftmost label ends)
        DInt32 host_dot = -1;
        for (DInt32 i = 0; i < host_len; i++)
        {
            if (host[i] == '.')
            {
                host_dot = i;
                break;
            }
        }
        if (host_dot < 0) return false;  // host has no dot → can't have leftmost label match
        // Compare pattern[1..] with host[host_dot..] (case-insensitive)
        DInt32 plen = pattern_len - 1;
        DInt32 hlen = host_len - host_dot;
        if (plen != hlen) return false;
        for (DInt32 i = 0; i < plen; i++)
        {
            if (ascii_lower(pattern[1 + i]) != ascii_lower(host[host_dot + i])) return false;
        }
        // Reject host where leftmost label is empty (e.g. ".example.com")
        if (host_dot == 0) return false;
        return true;
    }

    // No wildcard — exact case-insensitive match (reject partial-label or mid-label '*')
    for (DInt32 i = 0; i < pattern_len; i++)
    {
        if (pattern[i] == '*') return false;
    }
    if (pattern_len != host_len) return false;
    for (DInt32 i = 0; i < pattern_len; i++)
    {
        if (ascii_lower(pattern[i]) != ascii_lower(host[i])) return false;
    }
    return true;
}

DBool DTLS13X509::VerifyHostname(const DByte* cert_der, DInt32 cert_len, const DByte* hostname, DInt32 hostname_len)
{
    if (!cert_der || !hostname || hostname_len <= 0) return false;

    const DByte* san_p = NULL;
    DInt32 san_len = 0;
    if (!find_san_value(cert_der, cert_len, &san_p, &san_len)) return false;
    const DByte* san_end = san_p + san_len;

    // host 是 IP 字面量: 严格按 iPAddress 型 SAN 逐字节比 (RFC 6125 §6.4.2 / RFC 9525 / RFC 5280),
    // 禁止拿 IP 字面量去匹配 dNSName SAN。
    DByte want_ip[16];
    DInt32 want_len = 0;
    if (ParseIPLiteral(hostname, hostname_len, want_ip, &want_len))
    {
        const DByte* gn_p = san_p;
        for (DInt32 count = 0; gn_p < san_end && count < 4096; count++)
        {
            DByte tag = 0;
            DInt32 clen = 0;
            DInt32 hlen = read_der_header(gn_p, (DInt32)(san_end - gn_p), &tag, &clen);
            if (hlen < 0 || gn_p + hlen + clen > san_end) return false;
            const DByte* val = gn_p + hlen;
            gn_p += hlen + clen;
            if (tag == 0x87)
            {
                if (clen != 4 && clen != 16) return false;
                if (clen == want_len && DStdLib::memcmp(val, want_ip, (DSizeT)want_len) == 0) return true;
            }
        }
        return false;
    }

    const DByte* gn_p = san_p;
    for (DInt32 count = 0; gn_p < san_end && count < 4096; count++)
    {
        DByte tag = 0;
        DInt32 clen = 0;
        DInt32 hlen = read_der_header(gn_p, (DInt32)(san_end - gn_p), &tag, &clen);
        if (hlen < 0 || gn_p + hlen + clen > san_end) return false;
        const DByte* val = gn_p + hlen;
        gn_p += hlen + clen;
        if (tag == 0x82)
        {
            if (clen > 255) continue;
            if (MatchHostname(val, clen, hostname, hostname_len)) return true;
        }
    }
    return false;
}

DBool DTLS13X509::IsValidAt(const DByte* cert_der, DInt32 cert_len, const DByte now_yyyymmddhhmmss[14])
{
    if (!cert_der || !now_yyyymmddhhmmss) return false;
    if (!validate_calendar_14(now_yyyymmddhhmmss)) return false;

    DByte nb_raw[24], na_raw[24];
    DInt32 nb_len, na_len;
    DBool nb_gt, na_gt;
    if (!ExtractValidity(cert_der, cert_len, nb_raw, sizeof(nb_raw), &nb_len, na_raw, sizeof(na_raw), &na_len, &nb_gt,
                         &na_gt))
        return false;

    DByte nb_norm[14], na_norm[14];
    if (!NormalizeTime(nb_raw, nb_len, nb_gt, nb_norm)) return false;
    if (!NormalizeTime(na_raw, na_len, na_gt, na_norm)) return false;

    // Lex compare: nb ≤ now ≤ na
    for (DInt32 i = 0; i < 14; i++)
    {
        if (now_yyyymmddhhmmss[i] < nb_norm[i]) return false;
        if (now_yyyymmddhhmmss[i] > nb_norm[i]) break;
    }
    for (DInt32 i = 0; i < 14; i++)
    {
        if (now_yyyymmddhhmmss[i] > na_norm[i]) return false;
        if (now_yyyymmddhhmmss[i] < na_norm[i]) break;
    }
    return true;
}

// ============================================================================
// PR-16: cert signature verification
// ============================================================================

DBool DTLS13X509::ExtractTbsCertificateBytes(const DByte* cert_der, DInt32 cert_len, const DByte** tbs_out,
                                             DInt32* tbs_len_out)
{
    if (!cert_der || cert_len <= 0 || !tbs_out || !tbs_len_out) return false;

    DByte tag;
    DInt32 clen;
    DInt32 hlen = read_der_header(cert_der, cert_len, &tag, &clen);
    if (hlen < 0 || tag != 0x30 || hlen + clen != cert_len) return false;

    const DByte* p = cert_der + hlen;
    const DByte* cert_end = p + clen;

    DInt32 tbs_hlen = read_der_header(p, (DInt32)(cert_end - p), &tag, &clen);
    if (tbs_hlen < 0 || tag != 0x30 || p + tbs_hlen + clen > cert_end) return false;

    // Return the bytes of the outer SEQUENCE (incl. tag + length)
    *tbs_out = p;
    *tbs_len_out = tbs_hlen + clen;
    return true;
}

DBool DTLS13X509::ExtractCertSignature(const DByte* cert_der, DInt32 cert_len, const DByte** alg_oid_body_out,
                                       DInt32* alg_oid_body_len_out, const DByte** sig_out, DInt32* sig_len_out)
{
    if (!cert_der || cert_len <= 0) return false;
    if (!alg_oid_body_out || !alg_oid_body_len_out) return false;
    if (!sig_out || !sig_len_out) return false;

    DByte tag;
    DInt32 clen;
    DInt32 hlen = read_der_header(cert_der, cert_len, &tag, &clen);
    if (hlen < 0 || tag != 0x30 || hlen + clen != cert_len) return false;

    const DByte* p = cert_der + hlen;
    const DByte* cert_end = p + clen;

    // Inspect tbsCertificate to verify inner signature AlgorithmIdentifier (RFC 5280 §4.1.1.2)
    DInt32 tbs_hlen = read_der_header(p, (DInt32)(cert_end - p), &tag, &clen);
    if (tbs_hlen < 0 || tag != 0x30) return false;
    if (p + tbs_hlen + clen > cert_end) return false;
    const DByte* tbs_p = p + tbs_hlen;
    const DByte* tbs_end = tbs_p + clen;
    p += tbs_hlen + clen;

    DInt32 ch_hlen = read_der_header(tbs_p, (DInt32)(tbs_end - tbs_p), &tag, &clen);
    if (ch_hlen < 0) return false;
    if (tag == 0xA0)
    {
        tbs_p += ch_hlen + clen;
        ch_hlen = read_der_header(tbs_p, (DInt32)(tbs_end - tbs_p), &tag, &clen);
        if (ch_hlen < 0) return false;
    }
    if (tag != 0x02) return false;  // serialNumber INTEGER
    tbs_p += ch_hlen + clen;

    DInt32 inner_alg_hlen = read_der_header(tbs_p, (DInt32)(tbs_end - tbs_p), &tag, &clen);
    if (inner_alg_hlen < 0 || tag != 0x30) return false;
    const DByte* inner_alg_seq = tbs_p;
    DInt32 inner_alg_seq_len = inner_alg_hlen + clen;

    // signatureAlgorithm SEQUENCE { OID, [params] }
    DInt32 alg_hlen = read_der_header(p, (DInt32)(cert_end - p), &tag, &clen);
    if (alg_hlen < 0 || tag != 0x30) return false;
    if (p + alg_hlen + clen > cert_end) return false;

    const DByte* outer_alg_seq = p;
    DInt32 outer_alg_seq_len = alg_hlen + clen;
    if (inner_alg_seq_len != outer_alg_seq_len) return false;
    for (DInt32 i = 0; i < outer_alg_seq_len; i++)
    {
        if (inner_alg_seq[i] != outer_alg_seq[i]) return false;
    }

    const DByte* alg_p = p + alg_hlen;
    const DByte* alg_end = alg_p + clen;
    p = alg_end;

    // OID inside AlgorithmIdentifier
    DInt32 oid_hlen = read_der_header(alg_p, (DInt32)(alg_end - alg_p), &tag, &clen);
    if (oid_hlen < 0 || tag != 0x06) return false;
    if (alg_p + oid_hlen + clen > alg_end) return false;
    *alg_oid_body_out = alg_p + oid_hlen;
    *alg_oid_body_len_out = clen;

    // BIT STRING signature
    DInt32 bs_hlen = read_der_header(p, (DInt32)(cert_end - p), &tag, &clen);
    if (bs_hlen < 0 || tag != 0x03) return false;
    if (p + bs_hlen + clen != cert_end) return false;
    if (clen < 1) return false;

    const DByte* bs = p + bs_hlen;
    if (bs[0] != 0x00) return false;  // unused-bits prefix MUST be 0
    *sig_out = bs + 1;
    *sig_len_out = clen - 1;
    return true;
}

DBool DTLS13X509::VerifyCertSignedByEd25519(const DByte* cert_der, DInt32 cert_len, const DByte parent_pubkey[32])
{
    if (!cert_der || !parent_pubkey) return false;

    const DByte* tbs = NULL;
    DInt32 tbs_len = 0;
    if (!ExtractTbsCertificateBytes(cert_der, cert_len, &tbs, &tbs_len)) return false;

    const DByte* alg = NULL;
    DInt32 alg_len = 0;
    const DByte* sig = NULL;
    DInt32 sig_len = 0;
    if (!ExtractCertSignature(cert_der, cert_len, &alg, &alg_len, &sig, &sig_len)) return false;

    // Algorithm must be id-Ed25519 (1.3.101.112)
    if (alg_len != 3) return false;
    if (alg[0] != 0x2B || alg[1] != 0x65 || alg[2] != 0x70) return false;

    // Ed25519 sig is fixed 64 bytes
    if (sig_len != 64) return false;

    return DEd25519::Verify(parent_pubkey, tbs, tbs_len, sig);
}

// SHA-256 helper for cert sig verification (BE bytes).
static DVoid sha256_be_x509(const DByte* msg, DInt32 msgLen, DByte out[32])
{
    DUInt32 h[8];
    DDigest::sha256_hash((DByte*)msg, msgLen, h);
    const DByte* src = (const DByte*)h;
    for (DInt32 i = 0; i < 32; i++)
        out[i] = src[i];
}

DBool DTLS13X509::VerifyCertSignedByECDSA_P256(const DByte* cert_der, DInt32 cert_len, const DByte parent_pubkey[64])
{
    if (!cert_der || !parent_pubkey) return false;

    const DByte* tbs = NULL;
    DInt32 tbs_len = 0;
    if (!ExtractTbsCertificateBytes(cert_der, cert_len, &tbs, &tbs_len)) return false;

    const DByte* alg = NULL;
    DInt32 alg_len = 0;
    const DByte* sig = NULL;
    DInt32 sig_len = 0;
    if (!ExtractCertSignature(cert_der, cert_len, &alg, &alg_len, &sig, &sig_len)) return false;

    // OID for ecdsa-with-SHA256 = 1.2.840.10045.4.3.2 → 2A 86 48 CE 3D 04 03 02
    static const DByte ECDSA_SHA256_OID[8] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
    if (alg_len != 8) return false;
    for (DInt32 i = 0; i < 8; i++)
        if (alg[i] != ECDSA_SHA256_OID[i]) return false;

    // DER → 64-byte raw r||s
    DByte raw_sig[64];
    if (!DECDSADER::Decode64(sig, sig_len, raw_sig)) return false;

    // SHA-256(tbs) → digest
    DByte digest[32];
    sha256_be_x509(tbs, tbs_len, digest);

    // ECDSA verify
    return DECP256::ECDSA_Verify(parent_pubkey, digest, raw_sig);
}

DBool DTLS13X509::IsRSAModulusAtLeast2048Bits(const DByte* n, DInt32 nLen)
{
    if (!n || nLen <= 0) return false;
    while (nLen > 0 && n[0] == 0)
    {
        n++;
        nLen--;
    }
    if (nLen < 256) return false;
    if (nLen == 256 && (n[0] & 0x80u) == 0) return false;
    return true;
}

DBool DTLS13X509::VerifyCertSignedByRSA_PKCS1_SHA256(const DByte* cert_der, DInt32 cert_len, const DByte* parent_n,
                                                     DInt32 nLen, const DByte* parent_e, DInt32 eLen)
{
    if (!cert_der || !parent_n || !parent_e || !IsRSAModulusAtLeast2048Bits(parent_n, nLen) || eLen <= 0) return false;

    const DByte* tbs = NULL;
    DInt32 tbs_len = 0;
    if (!ExtractTbsCertificateBytes(cert_der, cert_len, &tbs, &tbs_len)) return false;

    const DByte* alg = NULL;
    DInt32 alg_len = 0;
    const DByte* sig = NULL;
    DInt32 sig_len = 0;
    if (!ExtractCertSignature(cert_der, cert_len, &alg, &alg_len, &sig, &sig_len)) return false;

    // OID for sha256WithRSAEncryption = 1.2.840.113549.1.1.11
    //   → 2A 86 48 86 F7 0D 01 01 0B
    static const DByte RSA_SHA256_OID[9] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B };
    if (alg_len != 9) return false;
    for (DInt32 i = 0; i < 9; i++)
        if (alg[i] != RSA_SHA256_OID[i]) return false;

    DRSAKey pubKey;
    if (!pubKey.modulus.Load((DByte*)parent_n, (DUInt32)nLen)) return false;
    if (!pubKey.exponent.Load((DByte*)parent_e, (DUInt32)eLen)) return false;

    return DRSAPKCS1::Verify_SHA256(pubKey, tbs, tbs_len, sig, sig_len);
}

namespace
{
// Consume a bounded DER node before forming any content pointers.
static DBool issuer_node(const DByte** p, const DByte* end, DByte* tag, const DByte** value, DInt32* len)
{
    DInt32 h = read_der_header(*p, (DInt32)(end - *p), tag, len);
    if (h < 0 || *len > end - *p - h) return false;
    *value = *p + h;
    *p = *value + *len;
    return true;
}

// RFC 5280 6.1.4(k),(l),(m),(n): in-path issuers need cA, pathLenConstraint >= sub_ca_count,
// and, when present, keyCertSign. The out-of-band trust anchor is supplied as a public key.
static DBool issuer_can_sign(const DByte* cert, DInt32 cert_len, DInt32 sub_ca_count, DByte requiredKp = 0x01)
{
    const DByte* tbs = NULL;
    DInt32 tbs_len = 0;
    if (!DTLS13X509::ExtractTbsCertificateBytes(cert, cert_len, &tbs, &tbs_len)) return false;
    const DByte* p = tbs;
    const DByte* end = tbs + tbs_len;
    const DByte* v = NULL;
    DByte tag = 0;
    DInt32 len = 0;
    if (!issuer_node(&p, end, &tag, &v, &len) || tag != 0x30 || p != end) return false;
    p = v;
    end = v + len;
    if (p < end && *p == 0xA0)
        if (!issuer_node(&p, end, &tag, &v, &len)) return false;
    for (DInt32 i = 0; i < 6; i++)
        if (!issuer_node(&p, end, &tag, &v, &len)) return false;
    while (p < end && (*p == 0x81 || *p == 0x82))
        if (!issuer_node(&p, end, &tag, &v, &len)) return false;
    if (!issuer_node(&p, end, &tag, &v, &len) || tag != 0xA3 || p != end) return false;
    p = v;
    end = v + len;
    if (!issuer_node(&p, end, &tag, &v, &len) || tag != 0x30 || p != end) return false;
    p = v;
    end = v + len;
    DBool has_ca = false, has_usage = false, has_eku = false;
    while (p < end)
    {
        if (!issuer_node(&p, end, &tag, &v, &len) || tag != 0x30) return false;
        const DByte* e = v;
        const DByte* ee = v + len;
        if (!issuer_node(&e, ee, &tag, &v, &len) || tag != 0x06) return false;
        DBool bc = len == 3 && v[0] == 0x55 && v[1] == 0x1D && v[2] == 0x13;
        DBool ku = len == 3 && v[0] == 0x55 && v[1] == 0x1D && v[2] == 0x0F;
        DBool eku = len == 3 && v[0] == 0x55 && v[1] == 0x1D && v[2] == 0x25;
        DBool known_ext =
            bc || ku || eku ||
            (len == 3 && v[0] == 0x55 && v[1] == 0x1D &&
             (v[2] == 0x0E || v[2] == 0x11 || v[2] == 0x1E || v[2] == 0x1F || v[2] == 0x20 || v[2] == 0x23));
        DBool is_crit = false;
        if (e < ee && *e == 0x01)
        {
            if (!issuer_node(&e, ee, &tag, &v, &len) || len != 1 || (v[0] != 0 && v[0] != 0xFF)) return false;
            is_crit = (v[0] == 0xFF);
        }
        if (!issuer_node(&e, ee, &tag, &v, &len) || tag != 0x04 || e != ee) return false;
        if (is_crit && !known_ext) return false;
        if (!bc && !ku && !eku) continue;
        const DByte* q = v;
        const DByte* qe = v + len;
        if (!issuer_node(&q, qe, &tag, &v, &len) || q != qe) return false;
        if (bc)
        {
            if (has_ca || tag != 0x30) return false;
            q = v;
            qe = v + len;
            if (!issuer_node(&q, qe, &tag, &v, &len) || tag != 0x01 || len != 1 || v[0] != 0xFF) return false;
            // Optional nonnegative pathLenConstraint, with no trailing fields.
            if (q < qe)
            {
                if (!issuer_node(&q, qe, &tag, &v, &len) || tag != 0x02 || len == 0 || (v[0] & 0x80)) return false;
                if (len > 1 && v[0] == 0x00 && (v[1] & 0x80) == 0) return false;
                DInt32 max_path = 0;
                if (len > 4)
                {
                    max_path = 0x7FFFFFFF;
                }
                else
                {
                    for (DInt32 k = 0; k < len; k++)
                        max_path = (max_path << 8) | (DInt32)v[k];
                }
                if (sub_ca_count > max_path) return false;
            }
            if (q != qe) return false;
            has_ca = true;
        }
        else if (ku)
        {
            if (has_usage || tag != 0x03 || len < 2 || len > 3 || v[0] > 7) return false;
            if ((v[len - 1] & ((1 << v[0]) - 1)) != 0) return false;
            if (!(v[1] & 0x04) || (len == 2 && v[0] > 2)) return false;
            has_usage = true;
        }
        else
        {
            if (has_eku || tag != 0x30 || len == 0) return false;
            q = v;
            qe = v + len;
            DBool eku_ok = false;
            while (q < qe)
            {
                if (!issuer_node(&q, qe, &tag, &v, &len) || tag != 0x06) return false;
                // Required id-kp-* purpose (e.g. 0x01 id-kp-serverAuth) or anyExtendedKeyUsage (2.5.29.37.0).
                if (len == 8 && v[0] == 0x2B && v[1] == 0x06 && v[2] == 0x01 && v[3] == 0x05 && v[4] == 0x05 &&
                    v[5] == 0x07 && v[6] == 0x03 && v[7] == requiredKp)
                {
                    eku_ok = true;
                }
                else if (len == 4 && v[0] == 0x55 && v[1] == 0x1D && v[2] == 0x25 && v[3] == 0x00)
                {
                    eku_ok = true;
                }
            }
            if (!eku_ok) return false;
            has_eku = true;
        }
    }
    return has_ca;
}

static DBool leaf_extensions_ok(const DByte* cert, DInt32 cert_len, DInt32 n_certs = 1, DBool for_client_auth = false)
{
    const DByte* tbs = NULL;
    DInt32 tbs_len = 0;
    if (!DTLS13X509::ExtractTbsCertificateBytes(cert, cert_len, &tbs, &tbs_len)) return false;
    const DByte* p = tbs;
    const DByte* end = tbs + tbs_len;
    const DByte* v = NULL;
    DByte tag = 0;
    DInt32 len = 0;
    if (!issuer_node(&p, end, &tag, &v, &len) || tag != 0x30 || p != end) return false;
    p = v;
    end = v + len;
    if (p < end && *p == 0xA0)
        if (!issuer_node(&p, end, &tag, &v, &len)) return false;
    for (DInt32 i = 0; i < 6; i++)
        if (!issuer_node(&p, end, &tag, &v, &len)) return false;
    while (p < end && (*p == 0x81 || *p == 0x82))
        if (!issuer_node(&p, end, &tag, &v, &len)) return false;
    if (p == end) return true;
    if (!issuer_node(&p, end, &tag, &v, &len) || tag != 0xA3 || p != end) return false;
    p = v;
    end = v + len;
    if (!issuer_node(&p, end, &tag, &v, &len) || tag != 0x30 || p != end) return false;
    p = v;
    end = v + len;
    DBool seen_bc = false;
    DBool seen_ku = false;
    DBool seen_eku = false;
    while (p < end)
    {
        if (!issuer_node(&p, end, &tag, &v, &len) || tag != 0x30) return false;
        const DByte* e = v;
        const DByte* ee = v + len;
        if (!issuer_node(&e, ee, &tag, &v, &len) || tag != 0x06) return false;
        const DByte* oid = v;
        DInt32 oid_len = len;
        DBool known_ext = (oid_len == 3 && oid[0] == 0x55 && oid[1] == 0x1D &&
                           (oid[2] == 0x0E || oid[2] == 0x0F || oid[2] == 0x11 || oid[2] == 0x13 || oid[2] == 0x1F ||
                            oid[2] == 0x20 || oid[2] == 0x23 || oid[2] == 0x25));
        DBool is_crit = false;
        if (e < ee && *e == 0x01)
        {
            if (!issuer_node(&e, ee, &tag, &v, &len) || len != 1 || (v[0] != 0 && v[0] != 0xFF)) return false;
            is_crit = (v[0] == 0xFF);
        }
        if (!issuer_node(&e, ee, &tag, &v, &len) || tag != 0x04 || e != ee) return false;
        if (is_crit && !known_ext) return false;

        if (oid_len == 3 && oid[0] == 0x55 && oid[1] == 0x1D && oid[2] == 0x13)
        {
            if (seen_bc) return false;
            seen_bc = true;
            const DByte* x = v;
            const DByte* xe = v + len;
            if (!issuer_node(&x, xe, &tag, &v, &len) || tag != 0x30 || x != xe) return false;
            x = v;
            xe = v + len;
            if (x < xe && *x == 0x01)
            {
                if (!issuer_node(&x, xe, &tag, &v, &len) || len != 1 || (v[0] != 0 && v[0] != 0xFF)) return false;
                if (v[0] == 0xFF)
                {
                    if (n_certs > 1) return false;
                    const DByte* iss = NULL;
                    DInt32 iss_len = 0;
                    const DByte* sub = NULL;
                    DInt32 sub_len = 0;
                    DTLS13X509::DTLS13PubKeyDesc self_pk;
                    if (!DTLS13X509::ExtractIssuerNameDER(cert, cert_len, &iss, &iss_len) ||
                        !DTLS13X509::ExtractSubjectNameDER(cert, cert_len, &sub, &sub_len) || iss_len != sub_len ||
                        DStdLib::memcmp(iss, sub, (DSizeT)iss_len) != 0 ||
                        !DTLS13X509::ExtractPubKeyDesc(cert, cert_len, &self_pk) ||
                        !DTLS13X509::VerifyCertSignedByDesc(cert, cert_len, &self_pk))
                    {
                        return false;
                    }
                }
            }
        }
        else if (oid_len == 3 && oid[0] == 0x55 && oid[1] == 0x1D && oid[2] == 0x0F)
        {
            if (seen_ku) return false;
            seen_ku = true;
            const DByte* x = v;
            const DByte* xe = v + len;
            if (!issuer_node(&x, xe, &tag, &v, &len) || tag != 0x03 || x != xe || len < 2 || len > 3 || v[0] > 7)
            {
                return false;
            }
            if ((v[len - 1] & ((1 << v[0]) - 1)) != 0) return false;
            // digitalSignature (0x80), keyEncipherment (0x20), or keyAgreement (0x08)
            if ((v[1] & 0xA8) == 0) return false;
        }
        else if (oid_len == 3 && oid[0] == 0x55 && oid[1] == 0x1D && oid[2] == 0x25)
        {
            if (seen_eku) return false;
            seen_eku = true;
            const DByte* x = v;
            const DByte* xe = v + len;
            if (!issuer_node(&x, xe, &tag, &v, &len) || tag != 0x30 || x != xe || len == 0) return false;
            x = v;
            xe = v + len;
            DBool ok_eku = false;
            while (x < xe)
            {
                const DByte* kp = NULL;
                DInt32 kp_len = 0;
                if (!issuer_node(&x, xe, &tag, &kp, &kp_len) || tag != 0x06) return false;
                static const DByte kOidServerAuth[8] = { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01 };
                static const DByte kOidClientAuth[8] = { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02 };
                static const DByte kOidAnyEku[4] = { 0x55, 0x1D, 0x25, 0x00 };
                const DByte* wantOid = for_client_auth ? kOidClientAuth : kOidServerAuth;
                if ((kp_len == 8 && DStdLib::memcmp(kp, wantOid, 8) == 0) ||
                    (kp_len == 4 && DStdLib::memcmp(kp, kOidAnyEku, 4) == 0))
                {
                    ok_eku = true;
                }
            }
            if (!ok_eku) return false;
        }
    }
    return true;
}
static DBool nc_dns_match(const DByte* constraint, DInt32 clen, const DByte* name, DInt32 nlen, DBool is_excluded)
{
    if (!name || nlen <= 0) return false;
    for (DInt32 i = 0; i < nlen; i++)
        if (name[i] == 0) return false;
    if (clen == 0) return true;
    if (!constraint) return false;
    for (DInt32 i = 0; i < clen; i++)
        if (constraint[i] == 0) return false;

    if (constraint[0] == '.')
    {
        if (nlen > clen)
        {
            DBool eq = true;
            for (DInt32 i = 0; i < clen; i++)
            {
                if (ascii_lower(name[nlen - clen + i]) != ascii_lower(constraint[i]))
                {
                    eq = false;
                    break;
                }
            }
            if (eq) return true;
        }
    }
    else
    {
        if (nlen == clen)
        {
            DBool eq = true;
            for (DInt32 i = 0; i < clen; i++)
            {
                if (ascii_lower(name[i]) != ascii_lower(constraint[i]))
                {
                    eq = false;
                    break;
                }
            }
            if (eq) return true;
        }
        else if (nlen > clen && name[nlen - clen - 1] == '.')
        {
            DBool eq = true;
            for (DInt32 i = 0; i < clen; i++)
            {
                if (ascii_lower(name[nlen - clen + i]) != ascii_lower(constraint[i]))
                {
                    eq = false;
                    break;
                }
            }
            if (eq) return true;
        }
    }

    // For excluded subtrees, a wildcard leaf SAN "*.example.com" overlaps excluded "sub.example.com"
    if (is_excluded && nlen > 2 && name[0] == '*' && name[1] == '.')
    {
        DInt32 suf_len = nlen - 1;  // ".example.com"
        if (clen > suf_len)
        {
            DBool eq = true;
            for (DInt32 i = 0; i < suf_len; i++)
            {
                if (ascii_lower(constraint[clen - suf_len + i]) != ascii_lower(name[1 + i]))
                {
                    eq = false;
                    break;
                }
            }
            if (eq) return true;
        }
    }
    return false;
}

static DBool nc_ip_match(const DByte* constraint, DInt32 clen, const DByte* ip, DInt32 iplen)
{
    if (!constraint || !ip) return false;
    if ((clen != 8 && clen != 32) || iplen != (clen / 2)) return false;
    const DByte* mask = constraint + iplen;
    for (DInt32 i = 0; i < iplen; i++)
    {
        if ((ip[i] & mask[i]) != (constraint[i] & mask[i])) return false;
    }
    return true;
}

// RFC 5280 §4.2.1.10: Enforce CA NameConstraints (critical OR non-critical) against leaf SANs & hostname.
// Fails closed on malformed NameConstraints or unsupported GeneralName constraint forms.
static DBool check_issuer_name_constraints(const DByte* ca_cert, DInt32 ca_len, const DByte* leaf_cert, DInt32 leaf_len,
                                           const DByte* hostname, DInt32 hostname_len)
{
    const DByte* tbs = NULL;
    DInt32 tbs_len = 0;
    if (!DTLS13X509::ExtractTbsCertificateBytes(ca_cert, ca_len, &tbs, &tbs_len)) return false;
    const DByte* p = tbs;
    const DByte* end = tbs + tbs_len;
    const DByte* v = NULL;
    DByte tag = 0;
    DInt32 len = 0;
    if (!issuer_node(&p, end, &tag, &v, &len) || tag != 0x30 || p != end) return false;
    p = v;
    end = v + len;
    if (p < end && *p == 0xA0)
        if (!issuer_node(&p, end, &tag, &v, &len)) return false;
    for (DInt32 i = 0; i < 6; i++)
        if (!issuer_node(&p, end, &tag, &v, &len)) return false;
    while (p < end && (*p == 0x81 || *p == 0x82))
        if (!issuer_node(&p, end, &tag, &v, &len)) return false;
    if (p == end) return true;
    if (!issuer_node(&p, end, &tag, &v, &len) || tag != 0xA3 || p != end) return false;
    p = v;
    end = v + len;
    if (!issuer_node(&p, end, &tag, &v, &len) || tag != 0x30 || p != end) return false;
    p = v;
    end = v + len;

    const DByte* nc_val = NULL;
    DInt32 nc_len = 0;
    while (p < end)
    {
        if (!issuer_node(&p, end, &tag, &v, &len) || tag != 0x30) return false;
        const DByte* e = v;
        const DByte* ee = v + len;
        if (!issuer_node(&e, ee, &tag, &v, &len) || tag != 0x06) return false;
        DBool is_nc = (len == 3 && v[0] == 0x55 && v[1] == 0x1D && v[2] == 0x1E);
        if (e < ee && *e == 0x01)
        {
            if (!issuer_node(&e, ee, &tag, &v, &len) || len != 1 || (v[0] != 0 && v[0] != 0xFF)) return false;
        }
        if (!issuer_node(&e, ee, &tag, &v, &len) || tag != 0x04 || e != ee) return false;
        if (!is_nc) continue;
        if (nc_val != NULL) return false;  // duplicate NameConstraints extension
        nc_val = v;
        nc_len = len;
    }
    if (nc_val == NULL) return true;  // no NameConstraints on this CA

    // Parse NameConstraints ::= SEQUENCE { [0] permittedSubtrees OPTIONAL, [1] excludedSubtrees OPTIONAL }
    const DByte* ncp = nc_val;
    const DByte* nce = nc_val + nc_len;
    if (!issuer_node(&ncp, nce, &tag, &v, &len) || tag != 0x30 || ncp != nce || len == 0) return false;
    ncp = v;
    nce = v + len;

    const DByte* perm_p = NULL;
    DInt32 perm_len = 0;
    const DByte* excl_p = NULL;
    DInt32 excl_len = 0;
    if (ncp < nce && *ncp == 0xA0)
    {
        if (!issuer_node(&ncp, nce, &tag, &perm_p, &perm_len) || perm_len == 0) return false;
    }
    if (ncp < nce && *ncp == 0xA1)
    {
        if (!issuer_node(&ncp, nce, &tag, &excl_p, &excl_len) || excl_len == 0) return false;
    }
    if (ncp != nce) return false;

    // Validate subtree syntax and check supported types
    DBool has_perm_dns = false;
    DBool has_perm_ip = false;
    if (perm_p != NULL)
    {
        const DByte* sp = perm_p;
        const DByte* se = perm_p + perm_len;
        while (sp < se)
        {
            const DByte* st = NULL;
            DInt32 st_len = 0;
            if (!issuer_node(&sp, se, &tag, &st, &st_len) || tag != 0x30) return false;
            const DByte* ste = st + st_len;
            const DByte* base = NULL;
            DInt32 base_len = 0;
            DByte btag = 0;
            if (!issuer_node(&st, ste, &btag, &base, &base_len)) return false;
            // Reject non-default minimum/maximum fields
            if (st != ste) return false;
            if (btag == 0x82)
            {
                has_perm_dns = true;
            }
            else if (btag == 0x87)
            {
                if (base_len != 8 && base_len != 32) return false;
                has_perm_ip = true;
            }
            else
            {
                return false;  // unsupported permitted NameConstraints form -> fail closed
            }
        }
    }
    if (excl_p != NULL)
    {
        const DByte* sp = excl_p;
        const DByte* se = excl_p + excl_len;
        while (sp < se)
        {
            const DByte* st = NULL;
            DInt32 st_len = 0;
            if (!issuer_node(&sp, se, &tag, &st, &st_len) || tag != 0x30) return false;
            const DByte* ste = st + st_len;
            const DByte* base = NULL;
            DInt32 base_len = 0;
            DByte btag = 0;
            if (!issuer_node(&st, ste, &btag, &base, &base_len)) return false;
            if (st != ste) return false;
            if (btag == 0x87)
            {
                if (base_len != 8 && base_len != 32) return false;
            }
            else if (btag != 0x82)
            {
                return false;  // unsupported excluded NameConstraints form -> fail closed
            }
        }
    }

    // Helper checks for a single DNS name or IP address against perm/excl subtrees
    const DByte* san_p = NULL;
    DInt32 san_len = 0;
    if (!find_san_value(leaf_cert, leaf_len, &san_p, &san_len)) return false;
    const DByte* san_end = san_p + san_len;

    const DByte* gn = san_p;
    for (DInt32 count = 0; gn < san_end && count < 4096; count++)
    {
        DByte gtag = 0;
        DInt32 glen = 0;
        DInt32 hlen = read_der_header(gn, (DInt32)(san_end - gn), &gtag, &glen);
        if (hlen < 0 || gn + hlen + glen > san_end) return false;
        const DByte* gval = gn + hlen;
        gn += hlen + glen;

        if (gtag == 0x82)
        {
            if (has_perm_dns)
            {
                DBool matched = false;
                const DByte* sp = perm_p;
                const DByte* se = perm_p + perm_len;
                while (sp < se)
                {
                    const DByte* st = NULL;
                    DInt32 st_len = 0;
                    if (!issuer_node(&sp, se, &tag, &st, &st_len)) return false;
                    const DByte* base = NULL;
                    DInt32 base_len = 0;
                    DByte btag = 0;
                    if (!issuer_node(&st, st + st_len, &btag, &base, &base_len)) return false;
                    if (btag == 0x82 && nc_dns_match(base, base_len, gval, glen, false))
                    {
                        matched = true;
                        break;
                    }
                }
                if (!matched) return false;
            }
            if (excl_p != NULL)
            {
                const DByte* sp = excl_p;
                const DByte* se = excl_p + excl_len;
                while (sp < se)
                {
                    const DByte* st = NULL;
                    DInt32 st_len = 0;
                    if (!issuer_node(&sp, se, &tag, &st, &st_len)) return false;
                    const DByte* base = NULL;
                    DInt32 base_len = 0;
                    DByte btag = 0;
                    if (!issuer_node(&st, st + st_len, &btag, &base, &base_len)) return false;
                    if (btag == 0x82 && nc_dns_match(base, base_len, gval, glen, true)) return false;
                }
            }
        }
        else if (gtag == 0x87)
        {
            if (glen != 4 && glen != 16) return false;
            if (has_perm_ip)
            {
                DBool matched = false;
                const DByte* sp = perm_p;
                const DByte* se = perm_p + perm_len;
                while (sp < se)
                {
                    const DByte* st = NULL;
                    DInt32 st_len = 0;
                    if (!issuer_node(&sp, se, &tag, &st, &st_len)) return false;
                    const DByte* base = NULL;
                    DInt32 base_len = 0;
                    DByte btag = 0;
                    if (!issuer_node(&st, st + st_len, &btag, &base, &base_len)) return false;
                    if (btag == 0x87 && nc_ip_match(base, base_len, gval, glen))
                    {
                        matched = true;
                        break;
                    }
                }
                if (!matched) return false;
            }
            if (excl_p != NULL)
            {
                const DByte* sp = excl_p;
                const DByte* se = excl_p + excl_len;
                while (sp < se)
                {
                    const DByte* st = NULL;
                    DInt32 st_len = 0;
                    if (!issuer_node(&sp, se, &tag, &st, &st_len)) return false;
                    const DByte* base = NULL;
                    DInt32 base_len = 0;
                    DByte btag = 0;
                    if (!issuer_node(&st, st + st_len, &btag, &base, &base_len)) return false;
                    if (btag == 0x87 && nc_ip_match(base, base_len, gval, glen)) return false;
                }
            }
        }
    }

    // Also enforce against the requested hostname/IP directly
    if (hostname != NULL && hostname_len > 0)
    {
        DByte ip_buf[16];
        DInt32 ip_len = 0;
        if (DTLS13X509::ParseIPLiteral(hostname, hostname_len, ip_buf, &ip_len))
        {
            if (has_perm_ip)
            {
                DBool matched = false;
                const DByte* sp = perm_p;
                const DByte* se = perm_p + perm_len;
                while (sp < se)
                {
                    const DByte* st = NULL;
                    DInt32 st_len = 0;
                    if (!issuer_node(&sp, se, &tag, &st, &st_len)) return false;
                    const DByte* base = NULL;
                    DInt32 base_len = 0;
                    DByte btag = 0;
                    if (!issuer_node(&st, st + st_len, &btag, &base, &base_len)) return false;
                    if (btag == 0x87 && nc_ip_match(base, base_len, ip_buf, ip_len))
                    {
                        matched = true;
                        break;
                    }
                }
                if (!matched) return false;
            }
            if (excl_p != NULL)
            {
                const DByte* sp = excl_p;
                const DByte* se = excl_p + excl_len;
                while (sp < se)
                {
                    const DByte* st = NULL;
                    DInt32 st_len = 0;
                    if (!issuer_node(&sp, se, &tag, &st, &st_len)) return false;
                    const DByte* base = NULL;
                    DInt32 base_len = 0;
                    DByte btag = 0;
                    if (!issuer_node(&st, st + st_len, &btag, &base, &base_len)) return false;
                    if (btag == 0x87 && nc_ip_match(base, base_len, ip_buf, ip_len)) return false;
                }
            }
        }
        else
        {
            if (has_perm_dns)
            {
                DBool matched = false;
                const DByte* sp = perm_p;
                const DByte* se = perm_p + perm_len;
                while (sp < se)
                {
                    const DByte* st = NULL;
                    DInt32 st_len = 0;
                    if (!issuer_node(&sp, se, &tag, &st, &st_len)) return false;
                    const DByte* base = NULL;
                    DInt32 base_len = 0;
                    DByte btag = 0;
                    if (!issuer_node(&st, st + st_len, &btag, &base, &base_len)) return false;
                    if (btag == 0x82 && nc_dns_match(base, base_len, hostname, hostname_len, false))
                    {
                        matched = true;
                        break;
                    }
                }
                if (!matched) return false;
            }
            if (excl_p != NULL)
            {
                const DByte* sp = excl_p;
                const DByte* se = excl_p + excl_len;
                while (sp < se)
                {
                    const DByte* st = NULL;
                    DInt32 st_len = 0;
                    if (!issuer_node(&sp, se, &tag, &st, &st_len)) return false;
                    const DByte* base = NULL;
                    DInt32 base_len = 0;
                    DByte btag = 0;
                    if (!issuer_node(&st, st + st_len, &btag, &base, &base_len)) return false;
                    if (btag == 0x82 && nc_dns_match(base, base_len, hostname, hostname_len, true)) return false;
                }
            }
        }
    }
    return true;
}
}  // namespace

// ============================================================================
// PR-18: full cert chain validation (Ed25519-only MVP)
// ============================================================================

DBool DTLS13X509::ValidateEd25519Chain(const DByte* const* certs, const DInt32* cert_lens, DInt32 n_certs,
                                       const DByte trust_anchor_pubkey[32], const DByte* hostname, DInt32 hostname_len,
                                       const DByte now_yyyymmddhhmmss[14])
{
    if (!certs || !cert_lens || n_certs <= 0 || n_certs > 10) return false;
    if (!trust_anchor_pubkey || !hostname || !now_yyyymmddhhmmss) return false;
    if (hostname_len <= 0) return false;
    for (DInt32 i = 0; i < n_certs; i++)
    {
        if (!certs[i] || cert_lens[i] <= 0) return false;
        // 即使后续在信任锚处短路，所有随报文呈交的条目仍须为语法合法的 X.509 DER 证书，拒绝尾部垃圾填充
        const DByte* tbs_chk = NULL;
        DInt32 tbs_chk_len = 0;
        if (!ExtractTbsCertificateBytes(certs[i], cert_lens[i], &tbs_chk, &tbs_chk_len)) return false;
    }

    // 1. All certs must currently be valid
    for (DInt32 i = 0; i < n_certs; i++)
    {
        if (!IsValidAt(certs[i], cert_lens[i], now_yyyymmddhhmmss)) return false;
    }
    if (!leaf_extensions_ok(certs[0], cert_lens[0], n_certs)) return false;

    // 2. Leaf hostname must match SAN
    if (!VerifyHostname(certs[0], cert_lens[0], hostname, hostname_len)) return false;

    // 3. Each cert at index i is signed by the cert at i+1 (Ed25519)
    for (DInt32 i = 0; i < n_certs - 1; i++)
    {
        const DByte* child_iss = NULL;
        DInt32 child_iss_len = 0;
        const DByte* parent_sub = NULL;
        DInt32 parent_sub_len = 0;
        if (!ExtractIssuerNameDER(certs[i], cert_lens[i], &child_iss, &child_iss_len) ||
            !ExtractSubjectNameDER(certs[i + 1], cert_lens[i + 1], &parent_sub, &parent_sub_len))
        {
            return false;
        }
        if (child_iss_len != parent_sub_len || DStdLib::memcmp(child_iss, parent_sub, (DSizeT)child_iss_len) != 0)
        {
            return false;
        }
        // OpenSSL 4.0 X509_V_FLAG_X509_STRICT: 子证书 AKID keyIdentifier 与签发者 SKI 均存在时必须匹配
        if (!VerifyAkidMatchesIssuerSki(certs[i], cert_lens[i], certs[i + 1], cert_lens[i + 1], false))
        {
            return false;
        }
        if (!issuer_can_sign(certs[i + 1], cert_lens[i + 1], i)) return false;
        if (!check_issuer_name_constraints(certs[i + 1], cert_lens[i + 1], certs[0], cert_lens[0], hostname,
                                           hostname_len))
        {
            return false;
        }
        DByte parent_pk[32];
        if (!ExtractEd25519PubKeyFromCert(certs[i + 1], cert_lens[i + 1], parent_pk))
        {
            return false;
        }
        if (!VerifyCertSignedByEd25519(certs[i], cert_lens[i], parent_pk)) return false;
    }

    // 4. Last cert in chain must be signed by the trust anchor
    if (!VerifyCertSignedByEd25519(certs[n_certs - 1], cert_lens[n_certs - 1], trust_anchor_pubkey))
    {
        return false;
    }

    return true;
}

// ============================================================================
// PR-26: mixed-algorithm chain validation
// ============================================================================

DBool DTLS13X509::ExtractPubKeyDesc(const DByte* cert_der, DInt32 cert_len, DTLS13PubKeyDesc* pk_out)
{
    if (!cert_der || cert_len <= 0 || !pk_out) return false;
    pk_out->has_subject_hash = 0;
    const DByte* sub = NULL;
    DInt32 sub_len = 0;
    if (ExtractSubjectNameDER(cert_der, cert_len, &sub, &sub_len) && sub != NULL && sub_len > 2)
    {
        sha256_be_x509(sub, sub_len, pk_out->subject_sha256);
        pk_out->has_subject_hash = 1;
    }

    // Try Ed25519 first (most specific OID match)
    if (ExtractEd25519PubKeyFromCert(cert_der, cert_len, pk_out->ed25519_pk))
    {
        pk_out->alg = 0;
        return true;
    }
    // Try ECDSA P-256
    if (ExtractEcdsaP256PubKeyFromCert(cert_der, cert_len, pk_out->ecdsa_pk))
    {
        pk_out->alg = 1;
        return true;
    }
    // Try ECDSA P-384 (PR-42)
    if (ExtractEcdsaP384PubKeyFromCert(cert_der, cert_len, pk_out->ecdsa_p384_pk))
    {
        pk_out->alg = 3;
        return true;
    }
    // Try ECDSA P-521 (PR-46)
    if (ExtractEcdsaP521PubKeyFromCert(cert_der, cert_len, pk_out->ecdsa_p521_pk))
    {
        pk_out->alg = 4;
        return true;
    }
    // Try RSA
    if (ExtractRSAPubKeyFromCert(cert_der, cert_len, pk_out->rsa_n, sizeof(pk_out->rsa_n), &pk_out->rsa_n_len,
                                 pk_out->rsa_e, sizeof(pk_out->rsa_e), &pk_out->rsa_e_len))
    {
        pk_out->alg = 2;
        return true;
    }
    // Try Post-Quantum ML-DSA-44 / ML-DSA-65 / ML-DSA-87 (FIPS 204 / RFC 9881)
    if (ExtractMLDSA44PubKeyFromCert(cert_der, cert_len, pk_out->mldsa_pk))
    {
        pk_out->alg = 5;
        pk_out->mldsa_pk_len = DMLDSA44_PK_SIZE;
        return true;
    }
    if (ExtractMLDSA65PubKeyFromCert(cert_der, cert_len, pk_out->mldsa_pk))
    {
        pk_out->alg = 6;
        pk_out->mldsa_pk_len = DMLDSA65_PK_SIZE;
        return true;
    }
    if (ExtractMLDSA87PubKeyFromCert(cert_der, cert_len, pk_out->mldsa_pk))
    {
        pk_out->alg = 7;
        pk_out->mldsa_pk_len = DMLDSA87_PK_SIZE;
        return true;
    }
    // Try Post-Quantum SLH-DSA (FIPS 205 / RFC 9814)
    {
        DInt32 slhAlg = 0;
        DInt32 slhLen = 0;
        if (ExtractSLHDSAPubKeyFromCert(cert_der, cert_len, &slhAlg, pk_out->slhdsa_pk, &slhLen))
        {
            pk_out->alg = slhAlg;
            pk_out->slhdsa_pk_len = slhLen;
            return true;
        }
    }
    return false;
}

DBool DTLS13X509::VerifyCertSignedByDesc(const DByte* cert_der, DInt32 cert_len, const DTLS13PubKeyDesc* parent_pk)
{
    if (!cert_der || cert_len <= 0 || !parent_pk) return false;

    const DByte* tbs = NULL;
    DInt32 tbs_len = 0;
    if (!ExtractTbsCertificateBytes(cert_der, cert_len, &tbs, &tbs_len)) return false;

    const DByte* alg = NULL;
    DInt32 alg_len = 0;
    const DByte* sig = NULL;
    DInt32 sig_len = 0;
    if (!ExtractCertSignature(cert_der, cert_len, &alg, &alg_len, &sig, &sig_len)) return false;

    return VerifySignatureByDesc(parent_pk, alg, alg_len, tbs, tbs_len, sig, sig_len);
}

DBool DTLS13X509::ValidateChainAny(const DByte* const* certs, const DInt32* cert_lens, DInt32 n_certs,
                                   const DTLS13PubKeyDesc* trust_anchor_pk, const DByte* hostname, DInt32 hostname_len,
                                   const DByte now_yyyymmddhhmmss[14])
{
    if (!certs || !cert_lens || n_certs <= 0 || n_certs > 10) return false;
    if (!trust_anchor_pk || !hostname || !now_yyyymmddhhmmss) return false;
    if (hostname_len <= 0) return false;
    for (DInt32 i = 0; i < n_certs; i++)
    {
        if (!certs[i] || cert_lens[i] <= 0) return false;
        // 即使后续在信任锚处短路，所有随报文呈交的条目仍须为语法合法的 X.509 DER 证书，拒绝尾部垃圾填充
        const DByte* tbs_chk = NULL;
        DInt32 tbs_chk_len = 0;
        if (!ExtractTbsCertificateBytes(certs[i], cert_lens[i], &tbs_chk, &tbs_chk_len)) return false;
    }

    // 1. Leaf validity, extensions, key strength (RSA >= 2048 bits exact), and hostname
    if (!IsValidAt(certs[0], cert_lens[0], now_yyyymmddhhmmss)) return false;
    if (!leaf_extensions_ok(certs[0], cert_lens[0], n_certs)) return false;
    {
        DTLS13PubKeyDesc leaf_pk;
        if (!ExtractPubKeyDesc(certs[0], cert_lens[0], &leaf_pk)) return false;
        if (leaf_pk.alg == 2 && !IsRSAModulusAtLeast2048Bits(leaf_pk.rsa_n, leaf_pk.rsa_n_len)) return false;
    }
    if (!VerifyHostname(certs[0], cert_lens[0], hostname, hostname_len)) return false;

    auto signedByAnchor = [trust_anchor_pk](const DByte* cert, DInt32 cert_len) -> DBool
    {
        if (trust_anchor_pk->has_subject_hash != 0)
        {
            const DByte* top_iss = NULL;
            DInt32 top_iss_len = 0;
            if (!ExtractIssuerNameDER(cert, cert_len, &top_iss, &top_iss_len) || top_iss == NULL || top_iss_len <= 2)
            {
                return false;
            }
            DByte iss_hash[32];
            sha256_be_x509(top_iss, top_iss_len, iss_hash);
            if (DStdLib::memcmp(iss_hash, trust_anchor_pk->subject_sha256, 32) != 0)
            {
                return false;
            }
        }
        return VerifyCertSignedByDesc(cert, cert_len, trust_anchor_pk);
    };

    // 2. Walk chain leaf -> intermediate -> ... with RFC 5280 trust-anchor short-circuiting:
    //    as soon as certs[i] chains directly to trust_anchor_pk, succeed immediately without
    //    rejecting due to trailing cross-signed / expired legacy root certificates on the wire.
    for (DInt32 i = 0; i < n_certs; i++)
    {
        if (signedByAnchor(certs[i], cert_lens[i])) return true;
        if (i + 1 >= n_certs) return false;

        if (!IsValidAt(certs[i + 1], cert_lens[i + 1], now_yyyymmddhhmmss)) return false;
        const DByte* child_iss = NULL;
        DInt32 child_iss_len = 0;
        const DByte* parent_sub = NULL;
        DInt32 parent_sub_len = 0;
        if (!ExtractIssuerNameDER(certs[i], cert_lens[i], &child_iss, &child_iss_len) ||
            !ExtractSubjectNameDER(certs[i + 1], cert_lens[i + 1], &parent_sub, &parent_sub_len))
        {
            return false;
        }
        if (child_iss_len != parent_sub_len || DStdLib::memcmp(child_iss, parent_sub, (DSizeT)child_iss_len) != 0)
        {
            return false;
        }
        // OpenSSL 4.0 X509_V_FLAG_X509_STRICT: 子证书 AKID keyIdentifier 与签发者 SKI 均存在时必须匹配
        if (!VerifyAkidMatchesIssuerSki(certs[i], cert_lens[i], certs[i + 1], cert_lens[i + 1], false))
        {
            return false;
        }
        if (!issuer_can_sign(certs[i + 1], cert_lens[i + 1], i)) return false;
        if (!check_issuer_name_constraints(certs[i + 1], cert_lens[i + 1], certs[0], cert_lens[0], hostname,
                                           hostname_len))
        {
            return false;
        }
        DTLS13PubKeyDesc parent_pk;
        if (!ExtractPubKeyDesc(certs[i + 1], cert_lens[i + 1], &parent_pk)) return false;
        if (!VerifyCertSignedByDesc(certs[i], cert_lens[i], &parent_pk)) return false;
    }

    return false;
}

DBool DTLS13X509::ValidateClientChainAny(const DByte* const* certs, const DInt32* cert_lens, DInt32 n_certs,
                                         const DTLS13PubKeyDesc* trust_anchor_pk, const DByte now_yyyymmddhhmmss[14])
{
    if (!certs || !cert_lens || n_certs <= 0 || n_certs > 10) return false;
    if (!trust_anchor_pk || !now_yyyymmddhhmmss) return false;
    for (DInt32 i = 0; i < n_certs; i++)
    {
        if (!certs[i] || cert_lens[i] <= 0) return false;
        const DByte* tbs_chk = NULL;
        DInt32 tbs_chk_len = 0;
        if (!ExtractTbsCertificateBytes(certs[i], cert_lens[i], &tbs_chk, &tbs_chk_len)) return false;
    }

    // 1. Leaf validity, clientAuth extensions, key strength (RSA >= 2048 bits exact)
    if (!IsValidAt(certs[0], cert_lens[0], now_yyyymmddhhmmss)) return false;
    if (!leaf_extensions_ok(certs[0], cert_lens[0], n_certs, true)) return false;
    {
        DTLS13PubKeyDesc leaf_pk;
        if (!ExtractPubKeyDesc(certs[0], cert_lens[0], &leaf_pk)) return false;
        if (leaf_pk.alg == 2 && !IsRSAModulusAtLeast2048Bits(leaf_pk.rsa_n, leaf_pk.rsa_n_len)) return false;
    }

    auto signedByAnchor = [trust_anchor_pk](const DByte* cert, DInt32 cert_len) -> DBool
    {
        if (trust_anchor_pk->has_subject_hash != 0)
        {
            const DByte* top_iss = NULL;
            DInt32 top_iss_len = 0;
            if (!ExtractIssuerNameDER(cert, cert_len, &top_iss, &top_iss_len) || top_iss == NULL || top_iss_len <= 2)
            {
                return false;
            }
            DByte iss_hash[32];
            sha256_be_x509(top_iss, top_iss_len, iss_hash);
            if (DStdLib::memcmp(iss_hash, trust_anchor_pk->subject_sha256, 32) != 0)
            {
                return false;
            }
        }
        return VerifyCertSignedByDesc(cert, cert_len, trust_anchor_pk);
    };

    // 2. Walk chain leaf -> intermediate -> ... with RFC 5280 trust-anchor short-circuiting
    for (DInt32 i = 0; i < n_certs; i++)
    {
        if (signedByAnchor(certs[i], cert_lens[i])) return true;
        if (i + 1 >= n_certs) return false;

        if (!IsValidAt(certs[i + 1], cert_lens[i + 1], now_yyyymmddhhmmss)) return false;
        const DByte* child_iss = NULL;
        DInt32 child_iss_len = 0;
        const DByte* parent_sub = NULL;
        DInt32 parent_sub_len = 0;
        if (!ExtractIssuerNameDER(certs[i], cert_lens[i], &child_iss, &child_iss_len) ||
            !ExtractSubjectNameDER(certs[i + 1], cert_lens[i + 1], &parent_sub, &parent_sub_len))
        {
            return false;
        }
        if (child_iss_len != parent_sub_len || DStdLib::memcmp(child_iss, parent_sub, (DSizeT)child_iss_len) != 0)
        {
            return false;
        }
        // OpenSSL 4.0 X509_V_FLAG_X509_STRICT: 子证书 AKID keyIdentifier 与签发者 SKI 均存在时必须匹配
        if (!VerifyAkidMatchesIssuerSki(certs[i], cert_lens[i], certs[i + 1], cert_lens[i + 1], false))
        {
            return false;
        }
        if (!issuer_can_sign(certs[i + 1], cert_lens[i + 1], i, 0x02)) return false;
        if (!check_issuer_name_constraints(certs[i + 1], cert_lens[i + 1], certs[0], cert_lens[0], NULL, 0))
        {
            return false;
        }
        DTLS13PubKeyDesc parent_pk;
        if (!ExtractPubKeyDesc(certs[i + 1], cert_lens[i + 1], &parent_pk)) return false;
        if (!VerifyCertSignedByDesc(certs[i], cert_lens[i], &parent_pk)) return false;
    }

    return false;
}

// ============================================================================
// PR-42: ECDSA P-384 SPKI + cert signature verify
// ============================================================================

DBool DTLS13X509::ParseSpkiEcdsaP384(const DByte* spki_der, DInt32 spki_len, DByte pubKey[96])
{
    if (!spki_der || spki_len <= 0 || !pubKey) return false;

    DByte tag;
    DInt32 outer_clen;
    DInt32 outer_hlen = read_der_header(spki_der, spki_len, &tag, &outer_clen);
    if (outer_hlen < 0 || tag != 0x30) return false;
    if (outer_hlen + outer_clen != spki_len) return false;

    const DByte* p = spki_der + outer_hlen;
    const DByte* end = p + outer_clen;

    DInt32 alg_hlen = read_der_header(p, (DInt32)(end - p), &tag, &outer_clen);
    if (alg_hlen < 0 || tag != 0x30) return false;
    if (p + alg_hlen + outer_clen > end) return false;

    const DByte* alg_p = p + alg_hlen;
    const DByte* alg_end = alg_p + outer_clen;
    p = alg_end;

    DInt32 oid1_total = 0;
    if (!match_oid(alg_p, (DInt32)(alg_end - alg_p), EC_PUBKEY_OID_BODY, EC_PUBKEY_OID_LEN, &oid1_total)) return false;
    alg_p += oid1_total;

    DInt32 oid2_total = 0;
    if (!match_oid(alg_p, (DInt32)(alg_end - alg_p), P384_OID_BODY, P384_OID_LEN, &oid2_total)) return false;
    if (alg_p + oid2_total != alg_end) return false;

    // BIT STRING: 1 byte unused-bits + 1 byte 0x04 + 48 X + 48 Y = 98 bytes
    DInt32 bs_hlen = read_der_header(p, (DInt32)(end - p), &tag, &outer_clen);
    if (bs_hlen < 0 || tag != 0x03) return false;
    if (outer_clen != 98) return false;
    if (p + bs_hlen + outer_clen != end) return false;

    const DByte* bs = p + bs_hlen;
    if (bs[0] != 0x00) return false;
    if (bs[1] != 0x04) return false;

    for (DInt32 i = 0; i < 96; i++)
        pubKey[i] = bs[2 + i];
    return true;
}

DBool DTLS13X509::ExtractEcdsaP384PubKeyFromCert(const DByte* cert_der, DInt32 cert_len, DByte pubKey[96])
{
    const DByte* spki = NULL;
    DInt32 spki_len = 0;
    if (!ExtractSpkiFromCert(cert_der, cert_len, &spki, &spki_len)) return false;
    return ParseSpkiEcdsaP384(spki, spki_len, pubKey);
}

// SHA-384 helper for cert sig verify (BE bytes).
static DVoid sha384_be_x509(const DByte* msg, DInt32 msgLen, DByte out[48])
{
    DUInt64 h[6];
    DDigest::sha384_hash((DByte*)msg, msgLen, h);
    for (DInt32 w = 0; w < 6; w++)
    {
        DUInt64 v = h[w];
        for (DInt32 b = 0; b < 8; b++)
        {
            out[w * 8 + b] = (DByte)((v >> ((7 - b) * 8)) & 0xFF);
        }
    }
}

DBool DTLS13X509::VerifyCertSignedByECDSA_P384(const DByte* cert_der, DInt32 cert_len, const DByte parent_pubkey[96])
{
    if (!cert_der || !parent_pubkey) return false;

    const DByte* tbs = NULL;
    DInt32 tbs_len = 0;
    if (!ExtractTbsCertificateBytes(cert_der, cert_len, &tbs, &tbs_len)) return false;

    const DByte* alg = NULL;
    DInt32 alg_len = 0;
    const DByte* sig = NULL;
    DInt32 sig_len = 0;
    if (!ExtractCertSignature(cert_der, cert_len, &alg, &alg_len, &sig, &sig_len)) return false;

    // OID for ecdsa-with-SHA384 = 1.2.840.10045.4.3.3 → 2A 86 48 CE 3D 04 03 03
    static const DByte ECDSA_SHA384_OID[8] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03 };
    if (alg_len != 8) return false;
    for (DInt32 i = 0; i < 8; i++)
        if (alg[i] != ECDSA_SHA384_OID[i]) return false;

    // DER → 96-byte raw r||s (each 48-byte big-endian)
    DByte raw_sig[96];
    if (!DECDSADER::Decode(sig, sig_len, raw_sig, raw_sig + 48, 48)) return false;

    DByte digest[48];
    sha384_be_x509(tbs, tbs_len, digest);

    return DECP384::ECDSA_Verify(parent_pubkey, digest, raw_sig);
}

// ============================================================================
// PR-46: ECDSA P-521 SPKI + cert signature verify
// ============================================================================

DBool DTLS13X509::ParseSpkiEcdsaP521(const DByte* spki_der, DInt32 spki_len, DByte pubKey[132])
{
    if (!spki_der || spki_len <= 0 || !pubKey) return false;

    DByte tag;
    DInt32 outer_clen;
    DInt32 outer_hlen = read_der_header(spki_der, spki_len, &tag, &outer_clen);
    if (outer_hlen < 0 || tag != 0x30) return false;
    if (outer_hlen + outer_clen != spki_len) return false;

    const DByte* p = spki_der + outer_hlen;
    const DByte* end = p + outer_clen;

    DInt32 alg_hlen = read_der_header(p, (DInt32)(end - p), &tag, &outer_clen);
    if (alg_hlen < 0 || tag != 0x30) return false;
    if (p + alg_hlen + outer_clen > end) return false;

    const DByte* alg_p = p + alg_hlen;
    const DByte* alg_end = alg_p + outer_clen;
    p = alg_end;

    DInt32 oid1_total = 0;
    if (!match_oid(alg_p, (DInt32)(alg_end - alg_p), EC_PUBKEY_OID_BODY, EC_PUBKEY_OID_LEN, &oid1_total)) return false;
    alg_p += oid1_total;

    DInt32 oid2_total = 0;
    if (!match_oid(alg_p, (DInt32)(alg_end - alg_p), P521_OID_BODY, P521_OID_LEN, &oid2_total)) return false;
    if (alg_p + oid2_total != alg_end) return false;

    // BIT STRING: 1 + 1 + 66 + 66 = 134 bytes content
    DInt32 bs_hlen = read_der_header(p, (DInt32)(end - p), &tag, &outer_clen);
    if (bs_hlen < 0 || tag != 0x03) return false;
    if (outer_clen != 134) return false;
    if (p + bs_hlen + outer_clen != end) return false;

    const DByte* bs = p + bs_hlen;
    if (bs[0] != 0x00) return false;
    if (bs[1] != 0x04) return false;

    for (DInt32 i = 0; i < 132; i++)
        pubKey[i] = bs[2 + i];
    return true;
}

DBool DTLS13X509::ExtractEcdsaP521PubKeyFromCert(const DByte* cert_der, DInt32 cert_len, DByte pubKey[132])
{
    const DByte* spki = NULL;
    DInt32 spki_len = 0;
    if (!ExtractSpkiFromCert(cert_der, cert_len, &spki, &spki_len)) return false;
    return ParseSpkiEcdsaP521(spki, spki_len, pubKey);
}

static DVoid sha512_be_x509(const DByte* msg, DInt32 msgLen, DByte out[64])
{
    DUInt64 h[8];
    DDigest::sha512_hash((DByte*)msg, msgLen, h);
    for (DInt32 w = 0; w < 8; w++)
    {
        DUInt64 v = h[w];
        for (DInt32 b = 0; b < 8; b++)
        {
            out[w * 8 + b] = (DByte)((v >> ((7 - b) * 8)) & 0xFF);
        }
    }
}

DBool DTLS13X509::VerifyCertSignedByECDSA_P521(const DByte* cert_der, DInt32 cert_len, const DByte parent_pubkey[132])
{
    if (!cert_der || !parent_pubkey) return false;

    const DByte* tbs = NULL;
    DInt32 tbs_len = 0;
    if (!ExtractTbsCertificateBytes(cert_der, cert_len, &tbs, &tbs_len)) return false;

    const DByte* alg = NULL;
    DInt32 alg_len = 0;
    const DByte* sig = NULL;
    DInt32 sig_len = 0;
    if (!ExtractCertSignature(cert_der, cert_len, &alg, &alg_len, &sig, &sig_len)) return false;

    // OID for ecdsa-with-SHA512 = 1.2.840.10045.4.3.4 → 2A 86 48 CE 3D 04 03 04
    static const DByte ECDSA_SHA512_OID[8] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04 };
    if (alg_len != 8) return false;
    for (DInt32 i = 0; i < 8; i++)
        if (alg[i] != ECDSA_SHA512_OID[i]) return false;

    DByte raw_sig[132];
    if (!DECDSADER::Decode(sig, sig_len, raw_sig, raw_sig + 66, 66)) return false;

    // P-521 ECDSA uses SHA-512; the digest is then truncated/reduced to
    // the curve order bit length. DECP521::ECDSA_Verify takes a 66-byte
    // hash input — we pass the full SHA-512 (64 bytes) and the high-order
    // bits via a 66-byte buffer (top 2 bytes zero per SEC1 §4.1.4 z = leftmost
    // qlen=521 bits of hash, here the full 64-byte hash zero-padded to 66
    // since 64 < 66). Actually for hash longer than the curve, take the
    // leftmost qlen bits — for 64-byte hash and 521-bit curve, take all
    // 512 bits + need 9 more from... no wait. SHA-512 = 512 bits, qlen
    // = 521. Take all 512 bits, treat as integer < 2^521. So just left-pad
    // to 66 bytes.
    DByte digest[64];
    sha512_be_x509(tbs, tbs_len, digest);
    DByte digest66[66] = { 0 };
    for (DInt32 i = 0; i < 64; i++)
        digest66[2 + i] = digest[i];

    return DECP521::ECDSA_Verify(parent_pubkey, digest66, raw_sig);
}

// ============================================================================
// 2026-09: 证书字段抠取 + 通用验签 (OCSP / TLS 1.2 SKE / 以后的服务端共用)
// ============================================================================

#include "Base/DStdLib.h"

namespace
{

// 定位 TBSCertificate 里 (跳过可选 [0] version 后) 第 idx 个子项: 0=serialNumber 1=signature 2=issuer 3=validity
// 4=subject 5=subjectPublicKeyInfo 6.. = issuerUniqueID / subjectUniqueID / extensions (看 tag).
// tlv 指向该项 tag 起点, 长度含头. 返 false = 格式坏 / 没有这一项.
static DBool tbs_child(const DByte* cert_der, DInt32 cert_len, DInt32 idx, const DByte** tlv_out, DInt32* tlv_len_out,
                       DByte* tag_out)
{
    if (!cert_der || cert_len <= 0 || idx < 0 || !tlv_out || !tlv_len_out) return false;
    DByte tag;
    DInt32 clen;
    DInt32 hlen = read_der_header(cert_der, cert_len, &tag, &clen);
    if (hlen < 0 || tag != 0x30 || hlen + clen != cert_len) return false;
    const DByte* p = cert_der + hlen;
    const DByte* end = p + clen;
    DInt32 th = read_der_header(p, (DInt32)(end - p), &tag, &clen);
    if (th < 0 || tag != 0x30 || p + th + clen > end) return false;
    const DByte* q = p + th;
    const DByte* tend = q + clen;
    DInt32 h2 = read_der_header(q, (DInt32)(tend - q), &tag, &clen);
    if (h2 < 0) return false;
    if (tag == 0xA0)
    {
        if (q + h2 + clen > tend) return false;
        q += h2 + clen;
    }
    for (DInt32 i = 0; q < tend; i++)
    {
        h2 = read_der_header(q, (DInt32)(tend - q), &tag, &clen);
        if (h2 < 0 || q + h2 + clen > tend) return false;
        if (i == idx)
        {
            *tlv_out = q;
            *tlv_len_out = h2 + clen;
            if (tag_out) *tag_out = tag;
            return true;
        }
        q += h2 + clen;
    }
    return false;
}

// 把摘要装进 outLen 字节的整数 (FIPS 186-4 §6.4: 比阶长的取最左字节, 比阶短的左补零)
static DVoid fit_digest(DByte* out, DInt32 outLen, const DByte* d, DInt32 dl)
{
    if (!out || outLen <= 0 || !d || dl <= 0) return;
    if (dl >= outLen)
    {
        for (DInt32 i = 0; i < outLen; i++)
            out[i] = d[i];
    }
    else
    {
        for (DInt32 i = 0; i < outLen - dl; i++)
            out[i] = 0;
        for (DInt32 i = 0; i < dl; i++)
            out[outLen - dl + i] = d[i];
    }
}

}  // namespace

DBool DTLS13X509::ExtractSerialNumber(const DByte* cert_der, DInt32 cert_len, const DByte** serial_out,
                                      DInt32* serial_len_out)
{
    if (!serial_out || !serial_len_out) return false;
    const DByte* tlv = NULL;
    DInt32 tl = 0;
    DByte tag = 0;
    if (!tbs_child(cert_der, cert_len, 0, &tlv, &tl, &tag) || tag != 0x02) return false;
    DInt32 clen = 0;
    DInt32 h = read_der_header(tlv, tl, &tag, &clen);
    if (h < 0 || clen <= 0) return false;
    *serial_out = tlv + h;
    *serial_len_out = clen;
    return true;
}

DBool DTLS13X509::ExtractIssuerNameDER(const DByte* cert_der, DInt32 cert_len, const DByte** name_out,
                                       DInt32* name_len_out)
{
    if (!name_out || !name_len_out) return false;
    DByte tag = 0;
    if (!tbs_child(cert_der, cert_len, 2, name_out, name_len_out, &tag) || tag != 0x30) return false;
    return true;
}

DBool DTLS13X509::ExtractSubjectNameDER(const DByte* cert_der, DInt32 cert_len, const DByte** name_out,
                                        DInt32* name_len_out)
{
    if (!name_out || !name_len_out) return false;
    DByte tag = 0;
    if (!tbs_child(cert_der, cert_len, 4, name_out, name_len_out, &tag) || tag != 0x30) return false;
    return true;
}

DBool DTLS13X509::ExtractSpkiPublicKeyBits(const DByte* cert_der, DInt32 cert_len, const DByte** bits_out,
                                           DInt32* bits_len_out)
{
    if (!bits_out || !bits_len_out) return false;
    const DByte* spki = NULL;
    DInt32 sl = 0;
    if (!ExtractSpkiFromCert(cert_der, cert_len, &spki, &sl)) return false;
    DByte tag;
    DInt32 clen;
    DInt32 h = read_der_header(spki, sl, &tag, &clen);
    if (h < 0 || tag != 0x30 || h + clen != sl) return false;
    const DByte* p = spki + h;
    const DByte* end = p + clen;
    DInt32 ah = read_der_header(p, (DInt32)(end - p), &tag, &clen);
    if (ah < 0 || tag != 0x30 || p + ah + clen > end) return false;
    p += ah + clen;
    DInt32 bh = read_der_header(p, (DInt32)(end - p), &tag, &clen);
    if (bh < 0 || tag != 0x03 || p + bh + clen != end || clen < 2) return false;
    if (p[bh] != 0x00) return false;
    *bits_out = p + bh + 1;
    *bits_len_out = clen - 1;
    return true;
}

DBool DTLS13X509::HasExtKeyUsage(const DByte* cert_der, DInt32 cert_len, const DByte* purpose_oid,
                                 DInt32 purpose_oid_len)
{
    if (!purpose_oid || purpose_oid_len <= 0) return false;
    for (DInt32 idx = 6; idx < 9; idx++)
    {
        const DByte* tlv = NULL;
        DInt32 tl = 0;
        DByte tag = 0;
        if (!tbs_child(cert_der, cert_len, idx, &tlv, &tl, &tag)) return false;
        if (tag != 0xA3) continue;  // issuerUniqueID [1] / subjectUniqueID [2]
        DInt32 clen = 0;
        DInt32 h = read_der_header(tlv, tl, &tag, &clen);
        if (h < 0) return false;
        const DByte* p = tlv + h;
        const DByte* end = p + clen;
        DInt32 sh = read_der_header(p, (DInt32)(end - p), &tag, &clen);
        if (sh < 0 || tag != 0x30 || p + sh + clen > end) return false;
        p += sh;
        end = p + clen;
        while (p < end)
        {
            // Extension ::= SEQUENCE { extnID OID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }
            DInt32 eh = read_der_header(p, (DInt32)(end - p), &tag, &clen);
            if (eh < 0 || tag != 0x30 || p + eh + clen > end) return false;
            const DByte* e = p + eh;
            const DByte* eend = e + clen;
            p = eend;
            DInt32 oh = read_der_header(e, (DInt32)(eend - e), &tag, &clen);
            if (oh < 0 || tag != 0x06 || e + oh + clen > eend) return false;
            DBool isEku = (clen == 3 && e[oh] == 0x55 && e[oh + 1] == 0x1D && e[oh + 2] == 0x25);
            e += oh + clen;
            if (!isEku) continue;
            DInt32 vh = read_der_header(e, (DInt32)(eend - e), &tag, &clen);
            if (vh < 0) return false;
            if (tag == 0x01)
            {
                e += vh + clen;
                vh = read_der_header(e, (DInt32)(eend - e), &tag, &clen);
                if (vh < 0) return false;
            }
            if (tag != 0x04 || e + vh + clen > eend) return false;
            const DByte* v = e + vh;
            const DByte* vend = v + clen;
            DInt32 kh = read_der_header(v, (DInt32)(vend - v), &tag, &clen);
            if (kh < 0 || tag != 0x30 || v + kh + clen > vend) return false;
            v += kh;
            vend = v + clen;
            while (v < vend)
            {
                DInt32 ph = read_der_header(v, (DInt32)(vend - v), &tag, &clen);
                if (ph < 0 || tag != 0x06 || v + ph + clen > vend) return false;
                if (clen == purpose_oid_len && DStdLib::memcmp(v + ph, purpose_oid, clen) == 0) return true;
                v += ph + clen;
            }
            return false;
        }
        return false;
    }
    return false;
}

static DBool _FindCertExtValueByShortOid(const DByte* cert_der, DInt32 cert_len, DByte oid2, const DByte** val_out,
                                         DInt32* val_len_out)
{
    if (!cert_der || cert_len <= 0 || !val_out || !val_len_out) return false;
    const DByte* tbs = NULL;
    DInt32 tbs_len = 0;
    if (!DTLS13X509::ExtractTbsCertificateBytes(cert_der, cert_len, &tbs, &tbs_len)) return false;
    const DByte* p = tbs;
    const DByte* end = tbs + tbs_len;
    const DByte* v = NULL;
    DByte tag = 0;
    DInt32 len = 0;
    if (!issuer_node(&p, end, &tag, &v, &len) || tag != 0x30 || p != end) return false;
    p = v;
    end = v + len;
    if (p < end && *p == 0xA0)
        if (!issuer_node(&p, end, &tag, &v, &len)) return false;
    for (DInt32 i = 0; i < 6; i++)
        if (!issuer_node(&p, end, &tag, &v, &len)) return false;
    while (p < end && (*p == 0x81 || *p == 0x82))
        if (!issuer_node(&p, end, &tag, &v, &len)) return false;
    if (p == end) return false;
    if (!issuer_node(&p, end, &tag, &v, &len) || tag != 0xA3 || p != end) return false;
    p = v;
    end = v + len;
    if (!issuer_node(&p, end, &tag, &v, &len) || tag != 0x30 || p != end) return false;
    p = v;
    end = v + len;
    while (p < end)
    {
        if (!issuer_node(&p, end, &tag, &v, &len) || tag != 0x30) return false;
        const DByte* e = v;
        const DByte* ee = v + len;
        if (!issuer_node(&e, ee, &tag, &v, &len) || tag != 0x06) return false;
        const DBool match = (len == 3 && v[0] == 0x55 && v[1] == 0x1D && v[2] == oid2);
        if (e < ee && *e == 0x01)
            if (!issuer_node(&e, ee, &tag, &v, &len) || len != 1) return false;
        if (!issuer_node(&e, ee, &tag, &v, &len) || tag != 0x04 || e != ee) return false;
        if (match)
        {
            *val_out = v;
            *val_len_out = len;
            return true;
        }
    }
    return false;
}

DBool DTLS13X509::ExtractSubjectKeyIdentifier(const DByte* cert_der, DInt32 cert_len, const DByte** ski_out,
                                              DInt32* ski_len_out)
{
    if (!ski_out || !ski_len_out) return false;
    const DByte* extVal = NULL;
    DInt32 extLen = 0;
    if (!_FindCertExtValueByShortOid(cert_der, cert_len, 0x0E, &extVal, &extLen)) return false;
    const DByte* p = extVal;
    const DByte* end = extVal + extLen;
    const DByte* v = NULL;
    DByte tag = 0;
    DInt32 len = 0;
    if (!issuer_node(&p, end, &tag, &v, &len) || tag != 0x04 || len <= 0 || p != end) return false;
    *ski_out = v;
    *ski_len_out = len;
    return true;
}

DBool DTLS13X509::ExtractAuthorityKeyIdentifier(const DByte* cert_der, DInt32 cert_len, const DByte** akid_out,
                                                DInt32* akid_len_out)
{
    if (!akid_out || !akid_len_out) return false;
    const DByte* extVal = NULL;
    DInt32 extLen = 0;
    if (!_FindCertExtValueByShortOid(cert_der, cert_len, 0x23, &extVal, &extLen)) return false;
    const DByte* p = extVal;
    const DByte* end = extVal + extLen;
    const DByte* v = NULL;
    DByte tag = 0;
    DInt32 len = 0;
    if (!issuer_node(&p, end, &tag, &v, &len) || tag != 0x30 || p != end) return false;
    const DByte* sp = v;
    const DByte* send = v + len;
    while (sp < send)
    {
        if (!issuer_node(&sp, send, &tag, &v, &len)) return false;
        if (tag == 0x80)  // [0] IMPLICIT KeyIdentifier
        {
            if (len <= 0) return false;
            *akid_out = v;
            *akid_len_out = len;
            return true;
        }
    }
    return false;
}

DBool DTLS13X509::VerifyAkidMatchesIssuerSki(const DByte* child_der, DInt32 child_len, const DByte* issuer_der,
                                             DInt32 issuer_len, DBool require_both)
{
    if (!child_der || child_len <= 0 || !issuer_der || issuer_len <= 0) return false;
    const DByte* akid = NULL;
    DInt32 akidLen = 0;
    const DByte* ski = NULL;
    DInt32 skiLen = 0;
    const DBool hasAkid = ExtractAuthorityKeyIdentifier(child_der, child_len, &akid, &akidLen);
    const DBool hasSki = ExtractSubjectKeyIdentifier(issuer_der, issuer_len, &ski, &skiLen);
    if (!hasAkid || !hasSki) return !require_both;
    return (akidLen == skiLen) && (DStdLib::memcmp(akid, ski, (DSizeT)akidLen) == 0);
}

DBool DTLS13X509::HasUnknownCriticalExt(const DByte* cert_der, DInt32 cert_len)
{
    if (!cert_der || cert_len <= 0) return true;
    const DByte* tbs = NULL;
    DInt32 tbs_len = 0;
    if (!ExtractTbsCertificateBytes(cert_der, cert_len, &tbs, &tbs_len)) return true;
    const DByte* p = tbs;
    const DByte* end = tbs + tbs_len;
    const DByte* v = NULL;
    DByte tag = 0;
    DInt32 len = 0;
    if (!issuer_node(&p, end, &tag, &v, &len) || tag != 0x30 || p != end) return true;
    p = v;
    end = v + len;
    if (p < end && *p == 0xA0)
        if (!issuer_node(&p, end, &tag, &v, &len)) return true;
    for (DInt32 i = 0; i < 6; i++)
        if (!issuer_node(&p, end, &tag, &v, &len)) return true;
    while (p < end && (*p == 0x81 || *p == 0x82))
        if (!issuer_node(&p, end, &tag, &v, &len)) return true;
    if (p == end) return false;
    if (!issuer_node(&p, end, &tag, &v, &len) || tag != 0xA3 || p != end) return true;
    p = v;
    end = v + len;
    if (!issuer_node(&p, end, &tag, &v, &len) || tag != 0x30 || p != end) return true;
    p = v;
    end = v + len;
    static const DByte kOcspNoCheck[] = { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x05 };
    while (p < end)
    {
        if (!issuer_node(&p, end, &tag, &v, &len) || tag != 0x30) return true;
        const DByte* e = v;
        const DByte* ee = v + len;
        if (!issuer_node(&e, ee, &tag, &v, &len) || tag != 0x06) return true;
        const DByte* oid = v;
        DInt32 oid_len = len;
        DBool known_ext =
            (oid_len == 3 && oid[0] == 0x55 && oid[1] == 0x1D &&
             (oid[2] == 0x0E || oid[2] == 0x0F || oid[2] == 0x11 || oid[2] == 0x13 || oid[2] == 0x1F ||
              oid[2] == 0x20 || oid[2] == 0x23 || oid[2] == 0x25)) ||
            (oid_len == (DInt32)sizeof(kOcspNoCheck) && DStdLib::memcmp(oid, kOcspNoCheck, sizeof(kOcspNoCheck)) == 0);
        DBool is_crit = false;
        if (e < ee && *e == 0x01)
        {
            if (!issuer_node(&e, ee, &tag, &v, &len) || len != 1 || (v[0] != 0 && v[0] != 0xFF)) return true;
            is_crit = (v[0] == 0xFF);
        }
        if (!issuer_node(&e, ee, &tag, &v, &len) || tag != 0x04 || e != ee) return true;
        if (is_crit && !known_ext) return true;
    }
    return false;
}

DBool DTLS13X509::CheckKeyUsageMask(const DByte* cert_der, DInt32 cert_len, DByte required_first_byte_mask,
                                    DBool allow_absent)
{
    if (!cert_der || cert_len <= 0) return false;
    const DByte* tbs = NULL;
    DInt32 tbs_len = 0;
    if (!ExtractTbsCertificateBytes(cert_der, cert_len, &tbs, &tbs_len)) return false;
    const DByte* p = tbs;
    const DByte* end = tbs + tbs_len;
    const DByte* v = NULL;
    DByte tag = 0;
    DInt32 len = 0;
    if (!issuer_node(&p, end, &tag, &v, &len) || tag != 0x30 || p != end) return false;
    p = v;
    end = v + len;
    if (p < end && *p == 0xA0)
        if (!issuer_node(&p, end, &tag, &v, &len)) return false;
    for (DInt32 i = 0; i < 6; i++)
        if (!issuer_node(&p, end, &tag, &v, &len)) return false;
    while (p < end && (*p == 0x81 || *p == 0x82))
        if (!issuer_node(&p, end, &tag, &v, &len)) return false;
    if (p == end) return allow_absent;
    if (!issuer_node(&p, end, &tag, &v, &len) || tag != 0xA3 || p != end) return false;
    p = v;
    end = v + len;
    if (!issuer_node(&p, end, &tag, &v, &len) || tag != 0x30 || p != end) return false;
    p = v;
    end = v + len;
    DBool seen_ku = false;
    while (p < end)
    {
        if (!issuer_node(&p, end, &tag, &v, &len) || tag != 0x30) return false;
        const DByte* e = v;
        const DByte* ee = v + len;
        if (!issuer_node(&e, ee, &tag, &v, &len) || tag != 0x06) return false;
        DBool is_ku = (len == 3 && v[0] == 0x55 && v[1] == 0x1D && v[2] == 0x0F);
        if (e < ee && *e == 0x01)
        {
            if (!issuer_node(&e, ee, &tag, &v, &len) || len != 1 || (v[0] != 0 && v[0] != 0xFF)) return false;
        }
        if (!issuer_node(&e, ee, &tag, &v, &len) || tag != 0x04 || e != ee) return false;
        if (!is_ku) continue;
        if (seen_ku) return false;
        seen_ku = true;
        const DByte* x = v;
        const DByte* xe = v + len;
        if (!issuer_node(&x, xe, &tag, &v, &len) || tag != 0x03 || x != xe || len < 2 || len > 3 || v[0] > 7)
            return false;
        if ((v[len - 1] & ((1 << v[0]) - 1)) != 0) return false;
        if ((v[1] & required_first_byte_mask) != required_first_byte_mask) return false;
    }
    return seen_ku ? true : allow_absent;
}

DBool DTLS13X509::VerifyEcdsaDigestByDesc(const DTLS13PubKeyDesc* pk, const DByte* digest, DInt32 digest_len,
                                          const DByte* sig_der, DInt32 sig_len)
{
    if (!pk || !digest || digest_len <= 0 || !sig_der || sig_len <= 0) return false;
    if (pk->alg == 1)
    {
        DByte e[32];
        fit_digest(e, 32, digest, digest_len);
        DByte raw[64];
        if (!DECDSADER::Decode64(sig_der, sig_len, raw)) return false;
        return DECP256::ECDSA_Verify(pk->ecdsa_pk, e, raw);
    }
    if (pk->alg == 3)
    {
        DByte e[48];
        fit_digest(e, 48, digest, digest_len);
        DByte raw[96];
        if (!DECDSADER::Decode(sig_der, sig_len, raw, raw + 48, 48)) return false;
        return DECP384::ECDSA_Verify(pk->ecdsa_p384_pk, e, raw);
    }
    if (pk->alg == 4)
    {
        DByte e[66];
        fit_digest(e, 66, digest, digest_len);
        DByte raw[132];
        if (!DECDSADER::Decode(sig_der, sig_len, raw, raw + 66, 66)) return false;
        return DECP521::ECDSA_Verify(pk->ecdsa_p521_pk, e, raw);
    }
    return false;
}

DBool DTLS13X509::VerifySignatureByDesc(const DTLS13PubKeyDesc* pk, const DByte* alg_oid, DInt32 alg_oid_len,
                                        const DByte* data, DInt32 data_len, const DByte* sig, DInt32 sig_len)
{
    if (!pk || !alg_oid || alg_oid_len <= 0 || !data || data_len <= 0 || !sig || sig_len <= 0) return false;
    static const DByte kEcdsaSha256[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
    static const DByte kEcdsaSha384[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03 };
    static const DByte kEcdsaSha512[] = { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04 };
    static const DByte kRsaSha256[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B };
    static const DByte kRsaSha384[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C };
    static const DByte kRsaSha512[] = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D };
    static const DByte kEd25519[] = { 0x2B, 0x65, 0x70 };
    DInt32 hashId = 0;  // 1=sha256 2=sha384 3=sha512
    DInt32 family = 0;  // 1=ecdsa 2=rsa-pkcs1 3=ed25519
    if (alg_oid_len == 8 && DStdLib::memcmp(alg_oid, kEcdsaSha256, 8) == 0)
    {
        family = 1;
        hashId = 1;
    }
    else if (alg_oid_len == 8 && DStdLib::memcmp(alg_oid, kEcdsaSha384, 8) == 0)
    {
        family = 1;
        hashId = 2;
    }
    else if (alg_oid_len == 8 && DStdLib::memcmp(alg_oid, kEcdsaSha512, 8) == 0)
    {
        family = 1;
        hashId = 3;
    }
    else if (alg_oid_len == 9 && DStdLib::memcmp(alg_oid, kRsaSha256, 9) == 0)
    {
        family = 2;
        hashId = 1;
    }
    else if (alg_oid_len == 9 && DStdLib::memcmp(alg_oid, kRsaSha384, 9) == 0)
    {
        family = 2;
        hashId = 2;
    }
    else if (alg_oid_len == 9 && DStdLib::memcmp(alg_oid, kRsaSha512, 9) == 0)
    {
        family = 2;
        hashId = 3;
    }
    else if (alg_oid_len == 3 && DStdLib::memcmp(alg_oid, kEd25519, 3) == 0)
    {
        family = 3;
    }
    else if (alg_oid_len == MLDSA_OID_LEN && DStdLib::memcmp(alg_oid, MLDSA44_OID_BODY, MLDSA_OID_LEN) == 0)
    {
        if (pk->alg != 5 || pk->mldsa_pk_len != DMLDSA44_PK_SIZE || sig_len != DMLDSA44_SIG_SIZE) return false;
        return DMLDSA44::Verify(pk->mldsa_pk, data, data_len, sig);
    }
    else if (alg_oid_len == MLDSA_OID_LEN && DStdLib::memcmp(alg_oid, MLDSA65_OID_BODY, MLDSA_OID_LEN) == 0)
    {
        if (pk->alg != 6 || pk->mldsa_pk_len != DMLDSA65_PK_SIZE || sig_len != DMLDSA65_SIG_SIZE) return false;
        return DMLDSA65::Verify(pk->mldsa_pk, data, data_len, sig);
    }
    else if (alg_oid_len == MLDSA_OID_LEN && DStdLib::memcmp(alg_oid, MLDSA87_OID_BODY, MLDSA_OID_LEN) == 0)
    {
        if (pk->alg != 7 || pk->mldsa_pk_len != DMLDSA87_PK_SIZE || sig_len != DMLDSA87_SIG_SIZE) return false;
        return DMLDSA87::Verify(pk->mldsa_pk, data, data_len, sig);
    }
    else if (alg_oid_len == 9 && DStdLib::memcmp(alg_oid, SLHDSA_OID_PREFIX, 8) == 0)
    {
        for (DInt32 i = 0; i < 8; ++i)
        {
            if (alg_oid[8] == kSlhDsaTable[i].lastByte)
            {
                if (pk->alg != kSlhDsaTable[i].alg) return false;
                return _VerifySlhDsaByAlg(pk->alg, pk->slhdsa_pk, pk->slhdsa_pk_len, data, data_len, sig, sig_len);
            }
        }
        return false;
    }
    else
        return false;

    if (family == 3)
    {
        if (pk->alg != 0 || sig_len != 64) return false;
        return DEd25519::Verify(pk->ed25519_pk, data, data_len, sig);
    }
    if (family == 1)
    {
        DByte dg[64];
        DInt32 dl = 0;
        if (hashId == 1)
        {
            sha256_be_x509(data, data_len, dg);
            dl = 32;
        }
        else if (hashId == 2)
        {
            sha384_be_x509(data, data_len, dg);
            dl = 48;
        }
        else
        {
            sha512_be_x509(data, data_len, dg);
            dl = 64;
        }
        return VerifyEcdsaDigestByDesc(pk, dg, dl, sig, sig_len);
    }
    // RSA PKCS#1 v1.5 (require >= 2048-bit modulus exact MSB)
    if (pk->alg != 2 || !IsRSAModulusAtLeast2048Bits(pk->rsa_n, pk->rsa_n_len) || pk->rsa_e_len <= 0) return false;
    DRSAKey pub;
    if (!pub.modulus.Load((DByte*)pk->rsa_n, (DUInt32)pk->rsa_n_len)) return false;
    if (!pub.exponent.Load((DByte*)pk->rsa_e, (DUInt32)pk->rsa_e_len)) return false;
    if (hashId == 1) return DRSAPKCS1::Verify_SHA256(pub, data, data_len, sig, sig_len);
    if (hashId == 2) return DRSAPKCS1::Verify_SHA384(pub, data, data_len, sig, sig_len);
    return DRSAPKCS1::Verify_SHA512(pub, data, data_len, sig, sig_len);
}

// ============================================================================
// Post-Quantum ML-DSA (FIPS 204 / RFC 9881) SPKI & Certificate Verification
// ============================================================================

static DBool _ParseSpkiMLDSA(const DByte* spki_der, DInt32 spki_len, const DByte* expectedOid, DInt32 expectedPkLen,
                             DByte* pubKeyOut)
{
    if (!spki_der || spki_len <= 0 || !expectedOid || expectedPkLen <= 0 || !pubKeyOut) return false;
    DByte tag = 0;
    DInt32 outer_clen = 0;
    DInt32 outer_hlen = read_der_header(spki_der, spki_len, &tag, &outer_clen);
    if (outer_hlen < 0 || tag != 0x30 || outer_hlen + outer_clen != spki_len) return false;

    const DByte* p = spki_der + outer_hlen;
    const DByte* end = p + outer_clen;

    DInt32 alg_clen = 0;
    DInt32 alg_hlen = read_der_header(p, (DInt32)(end - p), &tag, &alg_clen);
    if (alg_hlen < 0 || tag != 0x30 || p + alg_hlen + alg_clen > end) return false;
    const DByte* alg_p = p + alg_hlen;
    const DByte* alg_end = alg_p + alg_clen;
    p = alg_end;

    // RFC 9881: AlgorithmIdentifier parameters MUST be absent for ML-DSA
    DInt32 oid_total = 0;
    if (!match_oid(alg_p, (DInt32)(alg_end - alg_p), expectedOid, MLDSA_OID_LEN, &oid_total)) return false;
    if (alg_p + oid_total != alg_end) return false;

    DInt32 bs_clen = 0;
    DInt32 bs_hlen = read_der_header(p, (DInt32)(end - p), &tag, &bs_clen);
    if (bs_hlen < 0 || tag != 0x03 || bs_clen != expectedPkLen + 1 || p + bs_hlen + bs_clen != end) return false;
    const DByte* bs = p + bs_hlen;
    if (bs[0] != 0x00) return false;  // unused bits MUST be 0

    DStdLib::memcpy(pubKeyOut, bs + 1, (DSizeT)expectedPkLen);
    return true;
}

DBool DTLS13X509::ParseSpkiMLDSA44(const DByte* spki_der, DInt32 spki_len, DByte pubKey[1312])
{
    return _ParseSpkiMLDSA(spki_der, spki_len, MLDSA44_OID_BODY, DMLDSA44_PK_SIZE, pubKey);
}

DBool DTLS13X509::ParseSpkiMLDSA65(const DByte* spki_der, DInt32 spki_len, DByte pubKey[1952])
{
    return _ParseSpkiMLDSA(spki_der, spki_len, MLDSA65_OID_BODY, DMLDSA65_PK_SIZE, pubKey);
}

DBool DTLS13X509::ParseSpkiMLDSA87(const DByte* spki_der, DInt32 spki_len, DByte pubKey[2592])
{
    return _ParseSpkiMLDSA(spki_der, spki_len, MLDSA87_OID_BODY, DMLDSA87_PK_SIZE, pubKey);
}

DBool DTLS13X509::ExtractMLDSA44PubKeyFromCert(const DByte* cert_der, DInt32 cert_len, DByte pubKey[1312])
{
    const DByte* spki = NULL;
    DInt32 spki_len = 0;
    if (!ExtractSpkiFromCert(cert_der, cert_len, &spki, &spki_len)) return false;
    return ParseSpkiMLDSA44(spki, spki_len, pubKey);
}

DBool DTLS13X509::ExtractMLDSA65PubKeyFromCert(const DByte* cert_der, DInt32 cert_len, DByte pubKey[1952])
{
    const DByte* spki = NULL;
    DInt32 spki_len = 0;
    if (!ExtractSpkiFromCert(cert_der, cert_len, &spki, &spki_len)) return false;
    return ParseSpkiMLDSA65(spki, spki_len, pubKey);
}

DBool DTLS13X509::ExtractMLDSA87PubKeyFromCert(const DByte* cert_der, DInt32 cert_len, DByte pubKey[2592])
{
    const DByte* spki = NULL;
    DInt32 spki_len = 0;
    if (!ExtractSpkiFromCert(cert_der, cert_len, &spki, &spki_len)) return false;
    return ParseSpkiMLDSA87(spki, spki_len, pubKey);
}

DBool DTLS13X509::VerifyCertSignedByMLDSA44(const DByte* cert_der, DInt32 cert_len, const DByte parent_pubkey[1312])
{
    if (!cert_der || cert_len <= 0 || !parent_pubkey) return false;
    const DByte* tbs = NULL;
    DInt32 tbs_len = 0;
    const DByte* alg = NULL;
    DInt32 alg_len = 0;
    const DByte* sig = NULL;
    DInt32 sig_len = 0;
    if (!ExtractTbsCertificateBytes(cert_der, cert_len, &tbs, &tbs_len)) return false;
    if (!ExtractCertSignature(cert_der, cert_len, &alg, &alg_len, &sig, &sig_len)) return false;
    if (alg_len != MLDSA_OID_LEN || DStdLib::memcmp(alg, MLDSA44_OID_BODY, MLDSA_OID_LEN) != 0) return false;
    if (sig_len != DMLDSA44_SIG_SIZE) return false;
    return DMLDSA44::Verify(parent_pubkey, tbs, tbs_len, sig);
}

DBool DTLS13X509::VerifyCertSignedByMLDSA65(const DByte* cert_der, DInt32 cert_len, const DByte parent_pubkey[1952])
{
    if (!cert_der || cert_len <= 0 || !parent_pubkey) return false;
    const DByte* tbs = NULL;
    DInt32 tbs_len = 0;
    const DByte* alg = NULL;
    DInt32 alg_len = 0;
    const DByte* sig = NULL;
    DInt32 sig_len = 0;
    if (!ExtractTbsCertificateBytes(cert_der, cert_len, &tbs, &tbs_len)) return false;
    if (!ExtractCertSignature(cert_der, cert_len, &alg, &alg_len, &sig, &sig_len)) return false;
    if (alg_len != MLDSA_OID_LEN || DStdLib::memcmp(alg, MLDSA65_OID_BODY, MLDSA_OID_LEN) != 0) return false;
    if (sig_len != DMLDSA65_SIG_SIZE) return false;
    return DMLDSA65::Verify(parent_pubkey, tbs, tbs_len, sig);
}

DBool DTLS13X509::VerifyCertSignedByMLDSA87(const DByte* cert_der, DInt32 cert_len, const DByte parent_pubkey[2592])
{
    if (!cert_der || cert_len <= 0 || !parent_pubkey) return false;
    const DByte* tbs = NULL;
    DInt32 tbs_len = 0;
    const DByte* alg = NULL;
    DInt32 alg_len = 0;
    const DByte* sig = NULL;
    DInt32 sig_len = 0;
    if (!ExtractTbsCertificateBytes(cert_der, cert_len, &tbs, &tbs_len)) return false;
    if (!ExtractCertSignature(cert_der, cert_len, &alg, &alg_len, &sig, &sig_len)) return false;
    if (alg_len != MLDSA_OID_LEN || DStdLib::memcmp(alg, MLDSA87_OID_BODY, MLDSA_OID_LEN) != 0) return false;
    if (sig_len != DMLDSA87_SIG_SIZE) return false;
    return DMLDSA87::Verify(parent_pubkey, tbs, tbs_len, sig);
}

// ============================================================================
// Post-Quantum SLH-DSA (FIPS 205 / RFC 9814) SPKI & Certificate Verification
// ============================================================================

DBool DTLS13X509::ParseSpkiSLHDSA(const DByte* spki_der, DInt32 spki_len, DInt32* algOut, DByte pubKeyOut[64],
                                  DInt32* pkLenOut)
{
    if (!spki_der || spki_len <= 0 || !algOut || !pubKeyOut || !pkLenOut) return false;
    DByte tag = 0;
    DInt32 outer_clen = 0;
    DInt32 outer_hlen = read_der_header(spki_der, spki_len, &tag, &outer_clen);
    if (outer_hlen < 0 || tag != 0x30 || outer_hlen + outer_clen != spki_len) return false;

    const DByte* p = spki_der + outer_hlen;
    const DByte* end = p + outer_clen;

    DInt32 alg_clen = 0;
    DInt32 alg_hlen = read_der_header(p, (DInt32)(end - p), &tag, &alg_clen);
    if (alg_hlen < 0 || tag != 0x30 || p + alg_hlen + alg_clen > end) return false;
    const DByte* alg_p = p + alg_hlen;
    const DByte* alg_end = alg_p + alg_clen;
    p = alg_end;

    // RFC 9814: AlgorithmIdentifier parameters MUST be absent for SLH-DSA
    DInt32 oid_clen = 0;
    DInt32 oid_hlen = read_der_header(alg_p, (DInt32)(alg_end - alg_p), &tag, &oid_clen);
    if (oid_hlen < 0 || tag != 0x06 || oid_clen != 9 || alg_p + oid_hlen + oid_clen != alg_end) return false;
    const DByte* oidBody = alg_p + oid_hlen;
    if (DStdLib::memcmp(oidBody, SLHDSA_OID_PREFIX, 8) != 0) return false;

    DInt32 matchIdx = -1;
    for (DInt32 i = 0; i < 8; ++i)
    {
        if (oidBody[8] == kSlhDsaTable[i].lastByte)
        {
            matchIdx = i;
            break;
        }
    }
    if (matchIdx < 0) return false;

    DInt32 expectedPkLen = kSlhDsaTable[matchIdx].pkLen;
    DInt32 bs_clen = 0;
    DInt32 bs_hlen = read_der_header(p, (DInt32)(end - p), &tag, &bs_clen);
    if (bs_hlen < 0 || tag != 0x03 || bs_clen != expectedPkLen + 1 || p + bs_hlen + bs_clen != end) return false;
    const DByte* bs = p + bs_hlen;
    if (bs[0] != 0x00) return false;

    DStdLib::memset(pubKeyOut, 0, 64);
    DStdLib::memcpy(pubKeyOut, bs + 1, (DSizeT)expectedPkLen);
    *algOut = kSlhDsaTable[matchIdx].alg;
    *pkLenOut = expectedPkLen;
    return true;
}

DBool DTLS13X509::ExtractSLHDSAPubKeyFromCert(const DByte* cert_der, DInt32 cert_len, DInt32* algOut,
                                              DByte pubKeyOut[64], DInt32* pkLenOut)
{
    const DByte* spki = NULL;
    DInt32 spki_len = 0;
    if (!ExtractSpkiFromCert(cert_der, cert_len, &spki, &spki_len)) return false;
    return ParseSpkiSLHDSA(spki, spki_len, algOut, pubKeyOut, pkLenOut);
}

DBool DTLS13X509::VerifyCertSignedBySLHDSA(const DByte* cert_der, DInt32 cert_len, DInt32 alg,
                                           const DByte* parent_pubkey, DInt32 pkLen)
{
    if (!cert_der || cert_len <= 0 || !parent_pubkey) return false;
    DInt32 matchIdx = -1;
    for (DInt32 i = 0; i < 8; ++i)
    {
        if (kSlhDsaTable[i].alg == alg)
        {
            matchIdx = i;
            break;
        }
    }
    if (matchIdx < 0 || pkLen != kSlhDsaTable[matchIdx].pkLen) return false;

    const DByte* tbs = NULL;
    DInt32 tbs_len = 0;
    const DByte* oid = NULL;
    DInt32 oid_len = 0;
    const DByte* sig = NULL;
    DInt32 sig_len = 0;
    if (!ExtractTbsCertificateBytes(cert_der, cert_len, &tbs, &tbs_len)) return false;
    if (!ExtractCertSignature(cert_der, cert_len, &oid, &oid_len, &sig, &sig_len)) return false;
    if (oid_len != 9 || DStdLib::memcmp(oid, SLHDSA_OID_PREFIX, 8) != 0 || oid[8] != kSlhDsaTable[matchIdx].lastByte)
        return false;
    return _VerifySlhDsaByAlg(alg, parent_pubkey, pkLen, tbs, tbs_len, sig, sig_len);
}
