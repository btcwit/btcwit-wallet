//
//  DTLS13CertVerify.h
//
//  TLS 1.3 Certificate / CertificateVerify handling (RFC 8446 §4.4.2/§4.4.3).
//
//  Two responsibilities:
//
//  1) Parse the wire-format messages:
//     - Certificate (HandshakeType=11): a list of CertificateEntry, each
//       containing one DER-encoded X.509 cert + per-cert extensions list.
//     - CertificateVerify (HandshakeType=15): sig_algorithm(2) + signature.
//
//  2) Verify the CertificateVerify signature.
//     RFC 8446 §4.4.3: server signs
//
//        signed_content = 64 × 0x20
//                       || "TLS 1.3, server CertificateVerify"
//                       || 0x00
//                       || transcript_hash(CH..server Certificate)
//
//     using the leaf cert's private key. Client verifies with the leaf
//     cert's public key + the matching signature scheme.
//
//  This module covers the TLS-protocol-level pieces. Extracting the public
//  key from the X.509 DER and validating the chain against a trust anchor
//  is X.509 territory and lives elsewhere (future DX509 PR).
//
//  Supported signature schemes in this PR:
//    - Ed25519 (DTLS13_SIG_ED25519, 0x0807)
//
//  RSA-PSS / ECDSA verification will be added in follow-up PRs (those
//  schemes need additional pubkey extraction + bignum plumbing wired in).
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

class DAPI DTLS13CertVerify
{
public:
    // ---- Parse Certificate handshake body ----
    //
    //   body / bodyLen: bytes after the 4-byte handshake header
    //   leaf_der_out:    pointer set to the start of the FIRST cert's DER
    //                    bytes (within `body`). NOT copied.
    //   leaf_der_len_out: length of that DER blob.
    //   cert_count_out:   total number of certificates in the list.
    //
    // Returns true if the message parses cleanly. The caller can use the
    // returned pointer/length to feed an X.509 parser.
    //
    // Wire format (RFC 8446 §4.4.2):
    //   uint8 certificate_request_context<0..255>;     (1 byte len + bytes)
    //   uint24 certificate_list_length;                  (3 bytes)
    //   repeated CertificateEntry:
    //     uint24 cert_data_length;                       (3 bytes)
    //     opaque cert_data[cert_data_length];
    //     uint16 extensions_length;                      (2 bytes)
    //     opaque extensions[extensions_length];
    static DBool ParseCertificateBody(const DByte* body, DInt32 bodyLen, const DByte** leaf_der_out,
                                      DInt32* leaf_der_len_out, DInt32* cert_count_out);

    // ---- Parse CertificateVerify handshake body ----
    //
    //   body / bodyLen: bytes after the 4-byte handshake header
    //   sig_alg_out:     SignatureScheme (2 bytes BE)
    //   sig_out:         pointer set to start of signature bytes within `body`
    //   sig_len_out:     signature length in bytes
    //
    // Wire format (RFC 8446 §4.4.3):
    //   uint16 algorithm;
    //   uint16 signature_length;
    //   opaque signature[signature_length];
    static DBool ParseCertificateVerifyBody(const DByte* body, DInt32 bodyLen, DUInt16* sig_alg_out,
                                            const DByte** sig_out, DInt32* sig_len_out);

    // ---- Compute the bytes that the server signs ----
    //
    //   tHash: transcript-hash up to AND INCLUDING the server Certificate
    //   tHashLen: 32 (SHA-256) or 48 (SHA-384) — we only support 32 in this PR
    //   out: caller buffer; written = 64 + 33 + 1 + tHashLen = 98+tHashLen
    //                                  (with the literal label below)
    //   outCap: caller buffer cap (must be ≥ 98 + tHashLen)
    //
    // Returns total bytes written, or -1 on error.
    //
    // Per RFC 8446 §4.4.3:
    //   signed_content = 64 octets of 0x20
    //                  ‖ "TLS 1.3, server CertificateVerify"     (33 bytes)
    //                  ‖ 0x00
    //                  ‖ transcript_hash(CH..server Certificate)
    static DInt32 ComputeSignedContent(const DByte* tHash, DInt32 tHashLen, DByte* out, DInt32 outCap);

    // ---- Verify Ed25519 CertificateVerify signature ----
    //
    //   leaf_pubkey[32]: server's Ed25519 public key (extracted from leaf cert)
    //   tHash[32]:       transcript-hash CH..server Certificate
    //   sig[64]:         signature bytes from CertificateVerify
    //
    // Returns true iff signature verifies under leaf_pubkey over the proper
    // signed_content per RFC 8446.
    //
    // 2026-09 (R2.13): 所有 Verify_* 尾部加 tHashLen (默认 32); 协商到 TLS_AES_256_GCM_SHA384 时 transcript hash 是
    // 48 字节, 传 48. 签名内容 = 64×0x20 || label || 0x00 || tHash[tHashLen].
    static DBool Verify_Ed25519(const DByte leaf_pubkey[32], const DByte tHash[32], const DByte sig[64],
                                DInt32 tHashLen = 32);

    // ---- Verify ECDSA-secp256r1 + SHA-256 CertificateVerify signature ----
    //
    //   leaf_pubkey[64]: server's P-256 public key (X || Y, big-endian)
    //                    extracted from the leaf cert SPKI.
    //   tHash[32]:       transcript-hash CH..server Certificate
    //   sig_der/sigLen:  signature in DER form (SEQUENCE { INTEGER r, INTEGER s })
    //                    as carried on the TLS 1.3 wire (RFC 8446 §4.2.3 +
    //                    SEC1 §4.1.6).
    //
    // Steps:
    //   1) DER-decode signature → 64-byte r||s
    //   2) build signed_content via ComputeSignedContent
    //   3) SHA-256(signed_content) → 32-byte digest
    //   4) ECDSA verify(leaf_pubkey, digest, r||s)
    //
    // Returns true iff the signature verifies; fail-closed on any DER /
    // pubkey / signature error.
    static DBool Verify_ECDSA_secp256r1_SHA256(const DByte leaf_pubkey[64], const DByte tHash[32], const DByte* sig_der,
                                               DInt32 sigLen, DInt32 tHashLen = 32);

    // ---- Verify RSA-PSS-rsae + SHA-256 CertificateVerify signature ----
    //
    //   rsa_n / nLen:  RSA modulus N (big-endian, leading zero bytes may be
    //                  trimmed by caller)
    //   rsa_e / eLen:  RSA public exponent E (big-endian, e.g. {0x01,0x00,0x01}
    //                  for 65537)
    //   tHash[32]:     transcript-hash CH..server Certificate
    //   sig / sigLen:  raw signature bytes from CertificateVerify (sigLen
    //                  equals modulus byte size, e.g. 256 for 2048-bit RSA)
    //
    // TLS 1.3 SignatureScheme rsa_pss_rsae_sha256 = 0x0804 (RFC 8446 §4.2.3).
    // PSS parameters per the cipher suite: hash = SHA-256, MGF1-SHA-256,
    // saltLen = 32 (= hash output length).
    //
    // Steps:
    //   1) Construct DRSAKey from (N, E)
    //   2) Build signed_content via ComputeSignedContent
    //   3) DRSAPSS::VerifyPSS_SHA256(pubKey, content, sig, sigLen, 32)
    //
    // Returns true iff signature verifies. Fail-closed on any error.
    static DBool Verify_RSA_PSS_RSAE_SHA256(const DByte* rsa_n, DInt32 nLen, const DByte* rsa_e, DInt32 eLen,
                                            const DByte tHash[32], const DByte* sig, DInt32 sigLen,
                                            DInt32 tHashLen = 32);

    // ---- Phase 180: 扩展 sig_alg dispatch ----
    //
    // ECDSA-secp384r1 + SHA-384 (sig_alg 0x0503). leaf_pubkey 96 byte
    // (X||Y, 各 48 byte big-endian). sig DER 编码 r||s.
    static DBool Verify_ECDSA_secp384r1_SHA384(const DByte leaf_pubkey[96], const DByte tHash[32], const DByte* sig_der,
                                               DInt32 sigLen, DInt32 tHashLen = 32);

    // ECDSA-secp521r1 + SHA-512 (sig_alg 0x0603). leaf_pubkey 132 byte
    // (X||Y, 各 66 byte big-endian). sig DER 编码 r||s.
    static DBool Verify_ECDSA_secp521r1_SHA512(const DByte leaf_pubkey[132], const DByte tHash[32],
                                               const DByte* sig_der, DInt32 sigLen, DInt32 tHashLen = 32);

    // RSA-PSS-rsae + SHA-384 (sig_alg 0x0805). saltLen=48 per RFC 8446.
    static DBool Verify_RSA_PSS_RSAE_SHA384(const DByte* rsa_n, DInt32 nLen, const DByte* rsa_e, DInt32 eLen,
                                            const DByte tHash[32], const DByte* sig, DInt32 sigLen,
                                            DInt32 tHashLen = 32);

    // RSA-PSS-rsae + SHA-512 (sig_alg 0x0806). saltLen=64 per RFC 8446.
    static DBool Verify_RSA_PSS_RSAE_SHA512(const DByte* rsa_n, DInt32 nLen, const DByte* rsa_e, DInt32 eLen,
                                            const DByte tHash[32], const DByte* sig, DInt32 sigLen,
                                            DInt32 tHashLen = 32);

    // ---- PR-27: server-side CertificateVerify signing ----

    // Sign a TLS 1.3 server CertificateVerify with Ed25519. Builds the
    // proper signed_content per RFC 8446 §4.4.3 and signs.
    //
    //   server_priv[64]:  Ed25519 private key (seed||pub)
    //   tHash[32]:        transcript-hash CH..server Certificate
    //   sig_out[64]:      caller buffer
    // tHashLen: transcript-hash 的长度 (32 = SHA-256 族套件, 48 = TLS_AES_256_GCM_SHA384)。
    // 与 Verify_* 对称 —— 之前只有 Verify 侧有这个参数, 服务端签 SHA-384 套件时会短 16 字节。
    static DBool Sign_Ed25519(const DByte server_priv[64], const DByte tHash[32], DByte sig_out[64],
                              DInt32 tHashLen = 32);

    // ECDSA-secp256r1 + SHA-256 sign. Returns DER-encoded signature
    // (variable length, ≤ 72 bytes for P-256).
    //
    //   server_sk[32]:    P-256 private key (big-endian, 1 ≤ d < n)
    //   tHash[32]:        transcript-hash CH..server Certificate
    //   sig_der_out:      caller buffer ≥ 72 bytes
    //   sig_der_len_out:  actual DER length written
    static DBool Sign_ECDSA_secp256r1_SHA256(const DByte server_sk[32], const DByte tHash[32], DByte* sig_der_out,
                                             DInt32 sig_der_cap, DInt32* sig_der_len_out, DInt32 tHashLen = 32);

    // RSA-PSS-rsae + SHA-256 sign. Output sig is `nLen` bytes (RSA modulus).
    // saltLen = 32 per RFC 8446. Caller provides salt for determinism (in
    // production, fresh CSPRNG bytes).
    //
    //   rsa_n / nLen:     server RSA modulus
    //   rsa_d / dLen:     server RSA private exponent
    //   tHash[32]:        transcript-hash CH..server Certificate
    //   salt[32]:         32 bytes of salt (caller's responsibility)
    //   sig_out:          caller buffer ≥ nLen
    static DBool Sign_RSA_PSS_RSAE_SHA256(const DByte* rsa_n, DInt32 nLen, const DByte* rsa_d, DInt32 dLen,
                                          const DByte tHash[32], const DByte salt[32], DByte* sig_out,
                                          DInt32 tHashLen = 32);

    // ---- Post-Quantum ML-DSA (FIPS 204 / draft-ietf-tls-mldsa, OpenSSL 3.5 parity) ----
    // Pure ML-DSA with empty context over RFC 8446 §4.4.3 signed_content.
    static DBool Verify_MLDSA44(const DByte leaf_pubkey[1312], const DByte* tHash, const DByte* sig, DInt32 sigLen,
                                DInt32 tHashLen = 32);
    static DBool Verify_MLDSA65(const DByte leaf_pubkey[1952], const DByte* tHash, const DByte* sig, DInt32 sigLen,
                                DInt32 tHashLen = 32);
    static DBool Verify_MLDSA87(const DByte leaf_pubkey[2592], const DByte* tHash, const DByte* sig, DInt32 sigLen,
                                DInt32 tHashLen = 32);
    static DBool Sign_MLDSA44(const DByte server_sk[2560], const DByte* tHash, DByte sig_out[2420],
                              DInt32 tHashLen = 32);
    static DBool Sign_MLDSA65(const DByte server_sk[4032], const DByte* tHash, DByte sig_out[3309],
                              DInt32 tHashLen = 32);
    static DBool Sign_MLDSA87(const DByte server_sk[4896], const DByte* tHash, DByte sig_out[4627],
                              DInt32 tHashLen = 32);

    // ---- Post-Quantum SLH-DSA (FIPS 205 / draft-ietf-tls-slhdsa, OpenSSL 3.5 parity) ----
    // sigScheme ∈ DTLS13_SIG_SLHDSA_{SHA2_128S..SHAKE_256F}; Pure SLH-DSA with empty context over RFC 8446 §4.4.3 signed_content.
    static DBool Verify_SLHDSA(DUInt16 sigScheme, const DByte* leaf_pubkey, DInt32 pkLen, const DByte* tHash,
                               const DByte* sig, DInt32 sigLen, DInt32 tHashLen = 32);
    static DBool Sign_SLHDSA(DUInt16 sigScheme, const DByte* server_sk, DInt32 skLen, const DByte* tHash,
                             DByte* sig_out, DInt32 sigCap, DInt32* sigLenOut, DInt32 tHashLen = 32);

private:
    D_DISALLOW_ALL_DEFAULT(DTLS13CertVerify);
};
