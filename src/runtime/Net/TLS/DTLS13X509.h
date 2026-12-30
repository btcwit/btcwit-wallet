//
//  DTLS13X509.h
//
//  TLS 1.3 helper: extract a server's public key from X.509 certificate
//  bytes (or just the SubjectPublicKeyInfo subtree).
//
//  In a TLS 1.3 handshake the client gets the server's certificate as DER
//  bytes inside the Certificate handshake message. Before the client can
//  verify the CertificateVerify signature it must obtain the leaf's public
//  key. This module does the public-key extraction while X.509 chain
//  validation (issuer/subject matching, validity dates, name matching,
//  signature chain to a trust anchor) is deferred to future PRs.
//
//  Currently supported algorithms:
//    - Ed25519       (id-Ed25519,        OID 1.3.101.112,        RFC 8410)
//    - ECDSA P-256   (id-ecPublicKey + prime256v1,
//                     OIDs 1.2.840.10045.2.1 / 1.2.840.10045.3.1.7,
//                     RFC 5480)
//    - RSA           (rsaEncryption,    OID 1.2.840.113549.1.1.1, RFC 8017)
//
//  ----------------------------------------------------------------------
//  X.509 cert structure (RFC 5280):
//    Certificate ::= SEQUENCE {
//      tbsCertificate       TBSCertificate,
//      signatureAlgorithm   AlgorithmIdentifier,
//      signature            BIT STRING
//    }
//    TBSCertificate ::= SEQUENCE {
//      version              [0] EXPLICIT Version DEFAULT v1,
//      serialNumber         CertificateSerialNumber,
//      signature            AlgorithmIdentifier,
//      issuer               Name,
//      validity             Validity,
//      subject              Name,
//      subjectPublicKeyInfo SubjectPublicKeyInfo,        ← we need this
//      ...optional fields...
//    }
//    SubjectPublicKeyInfo ::= SEQUENCE {
//      algorithm            AlgorithmIdentifier,        // SEQUENCE { OID, params }
//      subjectPublicKey     BIT STRING                   // depends on algorithm
//    }
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DStdLib.h"

class DAPI DTLS13X509
{
public:
    // Parse a stand-alone SubjectPublicKeyInfo DER block and extract an
    // Ed25519 public key.
    //
    //   spki_der / spki_len: bytes of the SPKI SEQUENCE (incl. outer tag)
    //   pubKey[32]:          caller buffer; 32-byte Ed25519 pubkey output
    //
    // Returns true iff the SPKI parses cleanly + algorithm OID =
    // 1.3.101.112 (Ed25519) + BIT STRING length is 33 bytes (1 byte
    // unused-bits prefix + 32 byte key) + unused-bits prefix is 0x00.
    static DBool ParseSpkiEd25519(const DByte* spki_der, DInt32 spki_len, DByte pubKey[32]);

    // Extract the SubjectPublicKeyInfo subtree from a full X.509 cert DER.
    //
    //   cert_der / cert_len: full cert bytes
    //   spki_out:            pointer set to start of SPKI bytes within cert_der
    //                        (NOT copied)
    //   spki_len_out:        length of SPKI subtree in bytes
    //
    // Returns true iff the cert parses far enough to identify the SPKI
    // (Certificate → tbsCertificate → SubjectPublicKeyInfo). Does not
    // validate signature, issuer, validity, etc.
    static DBool ExtractSpkiFromCert(const DByte* cert_der, DInt32 cert_len, const DByte** spki_out,
                                     DInt32* spki_len_out);

    // Convenience: parse full cert DER → 32-byte Ed25519 pubkey.
    // Composes ExtractSpkiFromCert + ParseSpkiEd25519.
    static DBool ExtractEd25519PubKeyFromCert(const DByte* cert_der, DInt32 cert_len, DByte pubKey[32]);

    // ---- ECDSA P-256 ----
    //
    // Parse a stand-alone SubjectPublicKeyInfo DER block and extract an
    // ECDSA secp256r1 (prime256v1) public key.
    //
    //   spki_der / spki_len: bytes of the SPKI SEQUENCE
    //   pubKey[64]:          caller buffer; X || Y, big-endian, no prefix
    //
    // Wire format expectations (RFC 5480):
    //   AlgorithmIdentifier { OID id-ecPublicKey, OID prime256v1 }
    //   BIT STRING { 0x00, 0x04, X[32], Y[32] }   -- uncompressed point
    //
    // Returns false on any DER / OID / size / encoding mismatch.
    static DBool ParseSpkiEcdsaP256(const DByte* spki_der, DInt32 spki_len, DByte pubKey[64]);

    // Convenience: full cert DER → 64-byte ECDSA P-256 pubkey.
    static DBool ExtractEcdsaP256PubKeyFromCert(const DByte* cert_der, DInt32 cert_len, DByte pubKey[64]);

    // ---- PR-42: ECDSA P-384 ----
    //
    // Parse SPKI for ECDSA secp384r1 (NIST P-384). AlgorithmIdentifier
    // contains id-ecPublicKey + secp384r1 OID (1.3.132.0.34, DER body
    // 2B 81 04 00 22). BIT STRING: 0x00 + 0x04 + X[48] + Y[48].
    //
    //   pubKey[96]:  X || Y, big-endian, no prefix
    static DBool ParseSpkiEcdsaP384(const DByte* spki_der, DInt32 spki_len, DByte pubKey[96]);

    // Convenience: full cert DER → 96-byte ECDSA P-384 pubkey.
    static DBool ExtractEcdsaP384PubKeyFromCert(const DByte* cert_der, DInt32 cert_len, DByte pubKey[96]);

    // Verify a cert's signature with ECDSA-secp384r1-SHA384 (sigAlg OID
    // 1.2.840.10045.4.3.3 ecdsa-with-SHA384). Signature is DER-encoded
    // SEQUENCE { INTEGER r, INTEGER s }.
    static DBool VerifyCertSignedByECDSA_P384(const DByte* cert_der, DInt32 cert_len, const DByte parent_pubkey[96]);

    // ---- PR-46: ECDSA P-521 ----
    //
    // Parse SPKI for ECDSA secp521r1 (NIST P-521). AlgorithmIdentifier
    // contains id-ecPublicKey + secp521r1 OID (1.3.132.0.35, DER body
    // 2B 81 04 00 23). BIT STRING: 0x00 + 0x04 + X[66] + Y[66] = 134 bytes.
    //
    //   pubKey[132]:  X || Y, big-endian, no prefix
    static DBool ParseSpkiEcdsaP521(const DByte* spki_der, DInt32 spki_len, DByte pubKey[132]);

    static DBool ExtractEcdsaP521PubKeyFromCert(const DByte* cert_der, DInt32 cert_len, DByte pubKey[132]);

    // Verify a cert with ECDSA-secp521r1-SHA512 (sigAlg OID
    // 1.2.840.10045.4.3.4 ecdsa-with-SHA512). Signature DER-encoded
    // SEQUENCE { INTEGER r, INTEGER s }; SHA-512 over tbsCertificate.
    static DBool VerifyCertSignedByECDSA_P521(const DByte* cert_der, DInt32 cert_len, const DByte parent_pubkey[132]);

    // ---- RSA ----
    //
    // Parse a stand-alone SubjectPublicKeyInfo DER block and extract an
    // RSA public key (modulus N, exponent E).
    //
    //   spki_der / spki_len: bytes of the SPKI SEQUENCE
    //   n_out, n_cap:        caller buffer for N (big-endian, leading 0x00
    //                        sign byte stripped). n_len_out is the actual
    //                        length written.
    //   e_out, e_cap:        caller buffer for E. e_len_out is actual length.
    //
    // Wire format expectations (RFC 8017 Appendix A.1.1, RFC 3279 §2.3.1):
    //   AlgorithmIdentifier { OID rsaEncryption, NULL }
    //   BIT STRING { 0x00, SEQUENCE { INTEGER N, INTEGER E } }
    //
    // Returns false on any DER / OID / encoding mismatch or buffer overflow.
    static DBool ParseSpkiRSA(const DByte* spki_der, DInt32 spki_len, DByte* n_out, DInt32 n_cap, DInt32* n_len_out,
                              DByte* e_out, DInt32 e_cap, DInt32* e_len_out);

    // Convenience: full cert DER → RSA (N, E).
    static DBool ExtractRSAPubKeyFromCert(const DByte* cert_der, DInt32 cert_len, DByte* n_out, DInt32 n_cap,
                                          DInt32* n_len_out, DByte* e_out, DInt32 e_cap, DInt32* e_len_out);

    // Exact RSA >= 2048-bit modulus strength check (strips leading zero bytes and verifies MSB >= bit 2047).
    static DBool IsRSAModulusAtLeast2048Bits(const DByte* n, DInt32 nLen);

    // ---- Post-Quantum ML-DSA (FIPS 204 / RFC 9881, OIDs 2.16.840.1.101.3.4.3.17/18/19) ----
    static DBool ParseSpkiMLDSA44(const DByte* spki_der, DInt32 spki_len, DByte pubKey[1312]);
    static DBool ParseSpkiMLDSA65(const DByte* spki_der, DInt32 spki_len, DByte pubKey[1952]);
    static DBool ParseSpkiMLDSA87(const DByte* spki_der, DInt32 spki_len, DByte pubKey[2592]);
    static DBool ExtractMLDSA44PubKeyFromCert(const DByte* cert_der, DInt32 cert_len, DByte pubKey[1312]);
    static DBool ExtractMLDSA65PubKeyFromCert(const DByte* cert_der, DInt32 cert_len, DByte pubKey[1952]);
    static DBool ExtractMLDSA87PubKeyFromCert(const DByte* cert_der, DInt32 cert_len, DByte pubKey[2592]);
    static DBool VerifyCertSignedByMLDSA44(const DByte* cert_der, DInt32 cert_len, const DByte parent_pubkey[1312]);
    static DBool VerifyCertSignedByMLDSA65(const DByte* cert_der, DInt32 cert_len, const DByte parent_pubkey[1952]);
    static DBool VerifyCertSignedByMLDSA87(const DByte* cert_der, DInt32 cert_len, const DByte parent_pubkey[2592]);

    // ---- Post-Quantum SLH-DSA (FIPS 205 / RFC 9814 / OpenSSL 3.5, OIDs 2.16.840.1.101.3.4.3.20..31) ----
    // alg 编码: 8=SHA2-128s, 9=SHA2-128f, 10=SHAKE-128s, 11=SHAKE-128f,
    //          12=SHAKE-192s, 13=SHAKE-192f, 14=SHAKE-256s, 15=SHAKE-256f
    static DBool ParseSpkiSLHDSA(const DByte* spki_der, DInt32 spki_len, DInt32* algOut, DByte pubKeyOut[64],
                                 DInt32* pkLenOut);
    static DBool ExtractSLHDSAPubKeyFromCert(const DByte* cert_der, DInt32 cert_len, DInt32* algOut,
                                             DByte pubKeyOut[64], DInt32* pkLenOut);
    static DBool VerifyCertSignedBySLHDSA(const DByte* cert_der, DInt32 cert_len, DInt32 alg,
                                          const DByte* parent_pubkey, DInt32 pkLen);

    // ---- Validity period (RFC 5280 §4.1.2.5) ----
    //
    // Extract notBefore / notAfter from the cert's tbsCertificate.Validity
    // SEQUENCE. Each is an ASN.1 UTCTime (tag 0x17, 13 chars: YYMMDDHHMMSSZ)
    // or GeneralizedTime (tag 0x18, 15 chars: YYYYMMDDHHMMSSZ).
    //
    //   nb_out / nb_cap / nb_len_out: notBefore raw bytes (caller buffer)
    //   na_out / na_cap / na_len_out: notAfter raw bytes
    //   nb_is_gt_out:  if non-NULL, *nb_is_gt_out = true if notBefore is
    //                  GeneralizedTime, false if UTCTime
    //   na_is_gt_out:  same for notAfter
    //
    // Returns false on any parse / size mismatch.
    static DBool ExtractValidity(const DByte* cert_der, DInt32 cert_len, DByte* nb_out, DInt32 nb_cap,
                                 DInt32* nb_len_out, DByte* na_out, DInt32 na_cap, DInt32* na_len_out,
                                 DBool* nb_is_gt_out, DBool* na_is_gt_out);

    // Convert a UTCTime / GeneralizedTime byte string into a 14-char
    // "YYYYMMDDHHMMSS" form suitable for lexical comparison.
    //
    //   raw / raw_len: bytes from ExtractValidity (without 'Z' trailer or
    //                  with — both accepted)
    //   is_generalized: true if `raw` is GeneralizedTime, false for UTCTime
    //   out[14]:       caller buffer; 14 ASCII chars, NO trailing NUL or Z
    //
    // UTCTime year disambiguation per RFC 5280 §4.1.2.5.1: YY < 50 → 20YY;
    // YY ≥ 50 → 19YY.
    //
    // Returns false on malformed input (length / digits).
    static DBool NormalizeTime(const DByte* raw, DInt32 raw_len, DBool is_generalized, DByte out[14]);

    // Convenience: cert DER → IsValidAt("YYYYMMDDHHMMSS" lex string).
    //
    // Returns true iff notBefore ≤ now_yyyymmddhhmmss ≤ notAfter,
    // using string lexical comparison after both endpoints are normalized.
    // Caller is responsible for forming `now` correctly.
    static DBool IsValidAt(const DByte* cert_der, DInt32 cert_len, const DByte now_yyyymmddhhmmss[14]);

    // ---- Subject Alternative Name + hostname matching (RFC 5280 §4.2.1.6,
    //                                                    RFC 6125) ----
    //
    // Extract the idx-th dNSName entry from the SAN extension.
    //
    //   cert_der/cert_len: full cert
    //   idx: 0-based index
    //   out / out_cap: caller buffer for the DNS name (no NUL terminator)
    //   out_len: actual length written
    //
    // Returns true if cert has at least (idx+1) dNSName entries; false if
    // SAN extension absent, idx out of range, or buffer too small.
    static DBool ExtractDNSName(const DByte* cert_der, DInt32 cert_len, DInt32 idx, DByte* out, DInt32 out_cap,
                                DInt32* out_len);

    // 同上, 取 SAN 里第 idx 个 iPAddress ([7] IMPLICIT OCTET STRING): IPv4 写 4 字节、IPv6 写 16 字节 (网络序)。
    // internal issue tracker: 以前只认 dNSName, 于是"连 IP 地址 + 证书里是 IP 型 SAN"这种 (内网 / 本机服务常见) 一律验不过。
    static DBool ExtractIPAddress(const DByte* cert_der, DInt32 cert_len, DInt32 idx, DByte* out, DInt32 out_cap,
                                  DInt32* out_len);

    // host 是不是 IP 字面量 (IPv4 点分十进制 / IPv6, 可带方括号)。是则写进 out (4 或 16 字节) 并返 true。
    static DBool ParseIPLiteral(const DByte* host, DInt32 host_len, DByte out[16], DInt32* out_len);

    // Match a hostname against a single DNS name pattern (RFC 6125 §6.4).
    //   pattern / pattern_len: a name from a cert SAN (e.g. "*.example.com"
    //                          or "example.com")
    //   host / host_len:       the hostname being verified (e.g. "foo.example.com")
    //
    // Rules:
    //   - Comparison is case-insensitive (ASCII A-Z ↔ a-z).
    //   - A wildcard '*' is allowed ONLY as the leftmost label of `pattern`,
    //     and ONLY by itself (not part of a longer label like "foo*").
    //     "*.example.com" matches "foo.example.com" but NOT "foo.bar.example.com"
    //     and NOT "example.com".
    //   - All other characters must match exactly (case-insensitive).
    //
    // Returns true iff `pattern` matches `host`.
    static DBool MatchHostname(const DByte* pattern, DInt32 pattern_len, const DByte* host, DInt32 host_len);

    // High-level: does the cert authorize the given hostname?
    // Iterates the SAN dNSName entries and returns true on the first match.
    // Returns false if SAN is absent or no dNSName entry matches.
    // host 是 IP 字面量时先按 iPAddress 型 SAN 逐字节比 (RFC 6125 §6.4.2 的做法); 没有 iPAddress 项才退回按
    // dNSName 逐字比 —— 老证书里把 IP 写成 dNSName 的仍然认, 不收紧既有行为。
    static DBool VerifyHostname(const DByte* cert_der, DInt32 cert_len, const DByte* hostname, DInt32 hostname_len);

    // ---- PR-16: cert signature verification ----
    //
    // Extract the tbsCertificate (the part covered by the cert's signature).
    // The returned pointer points at the OUTER tag of the SEQUENCE
    // (i.e., the bytes that were hashed and signed, including the SEQUENCE
    // header per RFC 5280 §4.1.1.1).
    static DBool ExtractTbsCertificateBytes(const DByte* cert_der, DInt32 cert_len, const DByte** tbs_out,
                                            DInt32* tbs_len_out);

    // Extract the cert's signatureAlgorithm OID body + signature BIT STRING
    // contents (with the unused-bits 0x00 prefix stripped).
    static DBool ExtractCertSignature(const DByte* cert_der, DInt32 cert_len, const DByte** alg_oid_body_out,
                                      DInt32* alg_oid_body_len_out, const DByte** sig_out, DInt32* sig_len_out);

    // Verify a cert's signature using a parent's Ed25519 public key.
    // Checks that the cert's signatureAlgorithm OID is id-Ed25519
    // (1.3.101.112) and Ed25519::Verify(parent_pubkey, tbs, signature) holds.
    //
    //   cert_der/cert_len:    child cert bytes
    //   parent_pubkey[32]:    issuer cert's Ed25519 public key
    static DBool VerifyCertSignedByEd25519(const DByte* cert_der, DInt32 cert_len, const DByte parent_pubkey[32]);

    // Verify a cert's signature using a parent's ECDSA P-256 public key.
    // Checks that the cert's signatureAlgorithm OID is ecdsa-with-SHA256
    // (1.2.840.10045.4.3.2). Signature is DER-encoded
    // SEQUENCE { INTEGER r, INTEGER s }; SHA-256 over tbsCertificate.
    static DBool VerifyCertSignedByECDSA_P256(const DByte* cert_der, DInt32 cert_len, const DByte parent_pubkey[64]);

    // Verify a cert's signature using a parent's RSA public key (PKCS#1 v1.5
    // with SHA-256). Checks signatureAlgorithm OID is
    // sha256WithRSAEncryption (1.2.840.113549.1.1.11).
    static DBool VerifyCertSignedByRSA_PKCS1_SHA256(const DByte* cert_der, DInt32 cert_len, const DByte* parent_n,
                                                    DInt32 nLen, const DByte* parent_e, DInt32 eLen);

    // ---- PR-18: full cert chain validation (Ed25519-only) ----
    //
    // Validate a TLS 1.3 server cert chain end to end:
    //   1. Each cert at index i in [0..n-1] is signed by cert i+1 (Ed25519)
    //   2. The last cert is signed by `trust_anchor_pubkey` (Ed25519 root)
    //   3. Each cert is currently valid (notBefore ≤ now ≤ notAfter)
    //   In-path issuers must assert basicConstraints cA and, when present, keyCertSign.
    //   4. The leaf cert's SAN includes a dNSName matching `hostname`
    //
    //   certs / cert_lens / n_certs:  the chain (leaf at index 0,
    //                                  intermediates after, last cert
    //                                  signed by the trust anchor)
    //   trust_anchor_pubkey[32]:      out-of-band trust root
    //   hostname / hostname_len:      hostname being verified
    //   now_yyyymmddhhmmss[14]:       current time
    //
    // Returns true iff every check passes. This MVP supports all-Ed25519
    // chains; mixed-algorithm chains land in follow-up PRs.
    static DBool ValidateEd25519Chain(const DByte* const* certs, const DInt32* cert_lens, DInt32 n_certs,
                                      const DByte trust_anchor_pubkey[32], const DByte* hostname, DInt32 hostname_len,
                                      const DByte now_yyyymmddhhmmss[14]);

    // ---- PR-26: mixed-algorithm cert chain validation ----

    // Public-key descriptor for use with the mixed-alg API. Stack-allocatable;
    // alg field selects which substructure is meaningful.
    struct DTLS13PubKeyDesc
    {
        DTLS13PubKeyDesc()
        {
            DStdLib::memset(this, 0, sizeof(*this));
        }

        DInt32
            alg;  // 0=Ed25519, 1=ECDSA-P256, 2=RSA-PKCS1-SHA256, 3=ECDSA-P384, 4=ECDSA-P521, 5..7=ML-DSA-44/65/87, 8..15=SLH-DSA
        DByte ed25519_pk[32];
        DByte ecdsa_pk[64];
        DByte rsa_n[600];  // up to 4096-bit RSA + slack
        DInt32 rsa_n_len;
        DByte rsa_e[8];
        DInt32 rsa_e_len;
        DByte ecdsa_p384_pk[96];
        DByte ecdsa_p521_pk[132];
        DByte mldsa_pk[2592];  // ML-DSA-44(1312) / ML-DSA-65(1952) / ML-DSA-87(2592)
        DInt32 mldsa_pk_len;
        DByte slhdsa_pk[64];  // SLH-DSA-128(32) / 192(48) / 256(64)
        DInt32 slhdsa_pk_len;
        DUInt8 has_subject_hash;
        DByte subject_sha256[32];
    };

    // Detect a cert's leaf public key algorithm + extract the key material
    // into the descriptor. Returns false on unknown / unsupported algorithm.
    //
    //   cert_der/cert_len:   any cert
    //   pk_out:               descriptor populated with the cert's pubkey
    //
    // The detected algorithm corresponds to what an issuer using this key
    // would sign with (Ed25519 → uses Ed25519 to sign, etc.).
    static DBool ExtractPubKeyDesc(const DByte* cert_der, DInt32 cert_len, DTLS13PubKeyDesc* pk_out);

    // Verify a child cert's signature using a parent key descriptor.
    // Dispatches on pk->alg to Verify_{Ed25519, ECDSA_P256, RSA_PKCS1_SHA256}.
    static DBool VerifyCertSignedByDesc(const DByte* cert_der, DInt32 cert_len, const DTLS13PubKeyDesc* parent_pk);

    // Full chain validator with mixed-algorithm support.
    // In-path issuers require basicConstraints cA and keyCertSign when KeyUsage is present.
    //   certs, cert_lens, n_certs:  leaf at index 0; last cert signed by trust anchor
    //   trust_anchor_pk:             descriptor for the trusted root pubkey
    //   hostname, hostname_len:      hostname being verified
    //   now_yyyymmddhhmmss[14]:      current time
    static DBool ValidateChainAny(const DByte* const* certs, const DInt32* cert_lens, DInt32 n_certs,
                                  const DTLS13PubKeyDesc* trust_anchor_pk, const DByte* hostname, DInt32 hostname_len,
                                  const DByte now_yyyymmddhhmmss[14]);

    // mTLS 客户端证书链校验 (RFC 5280 签名链/有效期/密钥强度/CA 约束/clientAuth EKU, 不强求主机名 SAN 匹配).
    static DBool ValidateClientChainAny(const DByte* const* certs, const DInt32* cert_lens, DInt32 n_certs,
                                        const DTLS13PubKeyDesc* trust_anchor_pk, const DByte now_yyyymmddhhmmss[14]);

    // ---- 2026-09 (R2.2 OCSP / R2.13 TLS 1.2 SKE 验签 / 以后的服务端): 证书字段抠取 + 通用验签 ----

    // TBSCertificate.serialNumber 的 INTEGER 内容 (原样, 含可能的前导 0x00 符号位). 指针指进 cert_der.
    static DBool ExtractSerialNumber(const DByte* cert_der, DInt32 cert_len, const DByte** serial_out,
                                     DInt32* serial_len_out);
    // issuer / subject Name 的完整 DER (含 SEQUENCE 头) —— OCSP CertID.issuerNameHash 的输入.
    static DBool ExtractIssuerNameDER(const DByte* cert_der, DInt32 cert_len, const DByte** name_out,
                                      DInt32* name_len_out);
    static DBool ExtractSubjectNameDER(const DByte* cert_der, DInt32 cert_len, const DByte** name_out,
                                       DInt32* name_len_out);
    // SPKI.subjectPublicKey BIT STRING 的内容 (去掉 unused-bits 字节) —— OCSP CertID.issuerKeyHash 的输入.
    static DBool ExtractSpkiPublicKeyBits(const DByte* cert_der, DInt32 cert_len, const DByte** bits_out,
                                          DInt32* bits_len_out);
    // ExtendedKeyUsage (2.5.29.37) 里是否含 purpose OID (内容字节), 如 id-kp-OCSPSigning = 1.3.6.1.5.5.7.3.9.
    // 没有 EKU 扩展 → false.
    static DBool HasExtKeyUsage(const DByte* cert_der, DInt32 cert_len, const DByte* purpose_oid,
                                DInt32 purpose_oid_len);
    // 是否含有不认识的 critical X.509v3 扩展 (或扩展块 DER 损坏).
    static DBool HasUnknownCriticalExt(const DByte* cert_der, DInt32 cert_len);
    // 校验 KeyUsage (2.5.29.15) 首字节掩码 (如 0x80=digitalSignature, 0x04=keyCertSign, 0x02=cRLSign).
    // 证书不含 KeyUsage 扩展时返回 allow_absent.
    static DBool CheckKeyUsageMask(const DByte* cert_der, DInt32 cert_len, DByte required_first_byte_mask,
                                   DBool allow_absent = true);
    // OpenSSL 4.0 X509_V_FLAG_X509_STRICT: 提取 SubjectKeyIdentifier (2.5.29.14) 与 AuthorityKeyIdentifier
    // (2.5.29.35 [0] keyIdentifier) 并在证书链校验中核对子证书 AKID 与签发者 SKI 一致性。
    static DBool ExtractSubjectKeyIdentifier(const DByte* cert_der, DInt32 cert_len, const DByte** ski_out,
                                             DInt32* ski_len_out);
    static DBool ExtractAuthorityKeyIdentifier(const DByte* cert_der, DInt32 cert_len, const DByte** akid_out,
                                               DInt32* akid_len_out);
    // 若子证书携带 AKID keyIdentifier 且签发者携带 SKI, 二者必须逐字节相等; require_both=true 时缺失任一即拒。
    static DBool VerifyAkidMatchesIssuerSki(const DByte* child_der, DInt32 child_len, const DByte* issuer_der,
                                            DInt32 issuer_len, DBool require_both = false);
    // ECDSA: 用 desc 里的曲线 (alg 1/3/4) 验 DER 编码的 (r,s). digest 按 FIPS 186-4 §6.4 处理: 比阶长的取最左
    // 字节, 比阶短的左补零 (P-521 + SHA-512 / P-256 + SHA-384 等混搭都能验).
    static DBool VerifyEcdsaDigestByDesc(const DTLS13PubKeyDesc* pk, const DByte* digest, DInt32 digest_len,
                                         const DByte* sig_der, DInt32 sig_len);
    // 通用验签: 按 AlgorithmIdentifier 的 OID (内容字节) 验 data 的签名 (OCSP 响应 / CRL / 服务端共用).
    // 认 ecdsa-with-SHA256/384/512、sha256/384/512WithRSAEncryption (PKCS#1 v1.5)、Ed25519. 钥的算法与 OID 族不符
    // 即 false. RSA-PSS 形态的 X.509 签名 (id-RSASSA-PSS) 不认.
    static DBool VerifySignatureByDesc(const DTLS13PubKeyDesc* pk, const DByte* alg_oid, DInt32 alg_oid_len,
                                       const DByte* data, DInt32 data_len, const DByte* sig, DInt32 sig_len);

private:
    D_DISALLOW_ALL_DEFAULT(DTLS13X509);
};
