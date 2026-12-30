//
//  DTLS13Wire.h
//
//  TLS 1.3 handshake wire format (RFC 8446 §4) — ClientHello / ServerHello /
//  handshake message header marshaling + parsing.
//
//  Handshake message header (4 bytes):
//      uint8 msg_type;          // HandshakeType
//      uint24 length;            // body length, big-endian 3 bytes
//
//  ClientHello body:
//      uint16 legacy_version = 0x0303;
//      opaque random[32];
//      opaque legacy_session_id<0..32>;       // 1 byte len + bytes
//      uint16 cipher_suites<2..2^16-2>;       // 2 byte len + 2*N bytes
//      opaque legacy_compression_methods<1..255> = { 0x00 };
//      Extension extensions<8..2^16-1>;
//
//  ServerHello body: same as ClientHello but session_id is echo, cipher_suite
//  is single (2 bytes), no compression list.
//
//  Extension format:
//      uint16 type; uint16 data_length; opaque data[data_length];
//
//  This module marshals only the most common cipher suite + extensions used
//  by RFC 8448 §3 simple 1-RTT handshake; expansive functionality (PSK, 0-RTT,
//  early data, key exchange modes, etc.) deferred to future PRs.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

// ---- AlertLevel (RFC 8446 §6) ----
#define DTLS13_ALERT_WARNING 1
#define DTLS13_ALERT_FATAL 2

// ---- AlertDescription (RFC 8446 §6) ----
#define DTLS13_AD_CLOSE_NOTIFY 0
#define DTLS13_AD_UNEXPECTED_MESSAGE 10
#define DTLS13_AD_BAD_RECORD_MAC 20
#define DTLS13_AD_RECORD_OVERFLOW 22
#define DTLS13_AD_HANDSHAKE_FAILURE 40
#define DTLS13_AD_BAD_CERTIFICATE 42
#define DTLS13_AD_UNSUPPORTED_CERTIFICATE 43
#define DTLS13_AD_CERTIFICATE_REVOKED 44
#define DTLS13_AD_CERTIFICATE_EXPIRED 45
#define DTLS13_AD_CERTIFICATE_UNKNOWN 46
#define DTLS13_AD_ILLEGAL_PARAMETER 47
#define DTLS13_AD_UNKNOWN_CA 48
#define DTLS13_AD_ACCESS_DENIED 49
#define DTLS13_AD_DECODE_ERROR 50
#define DTLS13_AD_DECRYPT_ERROR 51
#define DTLS13_AD_PROTOCOL_VERSION 70
#define DTLS13_AD_INSUFFICIENT_SECURITY 71
#define DTLS13_AD_INTERNAL_ERROR 80
#define DTLS13_AD_INAPPROPRIATE_FALLBACK 86
#define DTLS13_AD_USER_CANCELED 90
#define DTLS13_AD_MISSING_EXTENSION 109
#define DTLS13_AD_UNSUPPORTED_EXTENSION 110
#define DTLS13_AD_UNRECOGNIZED_NAME 112
#define DTLS13_AD_BAD_CERTIFICATE_STATUS_RESPONSE 113
#define DTLS13_AD_UNKNOWN_PSK_IDENTITY 115
#define DTLS13_AD_CERTIFICATE_REQUIRED 116
#define DTLS13_AD_NO_APPLICATION_PROTOCOL 120

// ---- HandshakeType (RFC 8446 §4) ----
#define DTLS13_HS_CLIENT_HELLO 1
#define DTLS13_HS_SERVER_HELLO 2
#define DTLS13_HS_NEW_SESSION_TICKET 4
#define DTLS13_HS_END_OF_EARLY_DATA 5
#define DTLS13_HS_ENCRYPTED_EXTENSIONS 8
#define DTLS13_HS_CERTIFICATE 11
#define DTLS13_HS_CERTIFICATE_REQUEST 13
#define DTLS13_HS_CERTIFICATE_VERIFY 15
#define DTLS13_HS_FINISHED 20
#define DTLS13_HS_KEY_UPDATE 24

// ---- CipherSuite (RFC 8446 §B.4) ----
#define DTLS13_CS_AES_128_GCM_SHA256 0x1301
#define DTLS13_CS_AES_256_GCM_SHA384 0x1302
#define DTLS13_CS_CHACHA20_POLY1305_SHA256 0x1303

// ---- ExtensionType ----
#define DTLS13_EXT_SUPPORTED_VERSIONS 43
#define DTLS13_EXT_SUPPORTED_GROUPS 10
#define DTLS13_EXT_KEY_SHARE 51
#define DTLS13_EXT_SIGNATURE_ALGORITHMS 13
#define DTLS13_EXT_SERVER_NAME 0
#define DTLS13_EXT_PSK_KEY_EXCHANGE_MODES 45
#define DTLS13_EXT_STATUS_REQUEST 5   // RFC 6066 §8 (OCSP stapling)
#define DTLS13_EXT_ALPN 16            // RFC 7301
#define DTLS13_EXT_PRE_SHARED_KEY 41  // RFC 8446 §4.2.11 (必须是 ClientHello 最后一个扩展)
#define DTLS13_EXT_EARLY_DATA 42

// ---- NamedGroup ----
#define DTLS13_GRP_X25519 0x001D
// OpenSSL 3.5 / draft-ietf-tls-ecdhe-mlkem 后量子混合密钥交换三元组 (IANA 已注册):
//   0x11EB SecP256r1MLKEM768:  client = P256_sec1(65) ‖ MLKEM768_ek(1184) = 1249B, server = 1153B, ss = 64B
//   0x11EC X25519MLKEM768:     client = MLKEM768_ek(1184) ‖ X25519_pk(32) = 1216B, server = 1120B, ss = 64B
//   0x11ED SecP384r1MLKEM1024: client = P384_sec1(97) ‖ MLKEM1024_ek(1568) = 1665B, server = 1665B, ss = 80B
#define DTLS13_GRP_SECP256R1MLKEM768 0x11EB
#define DTLS13_GRP_X25519MLKEM768 0x11EC
#define DTLS13_GRP_SECP384R1MLKEM1024 0x11ED
#define DTLS13_GRP_CURVESM2MLKEM768 0x11EE  // OpenSSL 4.0 / draft-yang-tls-hybrid-sm2-mlkem
#define DTLS13_GRP_SECP256R1 0x0017
#define DTLS13_GRP_SECP384R1 0x0018
#define DTLS13_GRP_SECP521R1 0x0019

// ---- SignatureScheme ----
#define DTLS13_SIG_RSA_PSS_RSAE_SHA256 0x0804
#define DTLS13_SIG_RSA_PSS_RSAE_SHA384 0x0805
#define DTLS13_SIG_RSA_PSS_RSAE_SHA512 0x0806
#define DTLS13_SIG_ECDSA_SECP256R1_SHA256 0x0403
#define DTLS13_SIG_ECDSA_SECP384R1_SHA384 0x0503
#define DTLS13_SIG_ECDSA_SECP521R1_SHA512 0x0603
#define DTLS13_SIG_ED25519 0x0807
// NIST FIPS 204 ML-DSA (draft-ietf-tls-mldsa / OpenSSL 3.5 IANA code points)
#define DTLS13_SIG_MLDSA44 0x0904
#define DTLS13_SIG_MLDSA65 0x0905
#define DTLS13_SIG_MLDSA87 0x0906
// NIST FIPS 205 SLH-DSA (draft-ietf-tls-slhdsa / OpenSSL 3.5 code points)
#define DTLS13_SIG_SLHDSA_SHA2_128S 0x0911
#define DTLS13_SIG_SLHDSA_SHA2_128F 0x0912
#define DTLS13_SIG_SLHDSA_SHAKE_128S 0x0917
#define DTLS13_SIG_SLHDSA_SHAKE_128F 0x0918
#define DTLS13_SIG_SLHDSA_SHAKE_192S 0x0919
#define DTLS13_SIG_SLHDSA_SHAKE_192F 0x091A
#define DTLS13_SIG_SLHDSA_SHAKE_256S 0x091B
#define DTLS13_SIG_SLHDSA_SHAKE_256F 0x091C

// 服务端 key_share 的最大字节数 = 最大的那个组。
// X25519 32 / secp256r1 65 / X25519MLKEM768 1120 / SecP256r1MLKEM768 1153 /
// SecP384r1MLKEM1024 1665 (P-384 sec1 97 + ML-KEM-1024 ct 1568)。
#define DTLS13_MAX_SERVER_SHARE 1665

class DAPI DTLS13Wire
{
public:
    // ---- Handshake header ----
    // Returns total bytes written (= 4 + bodyLen). out must be ≥ 4 + bodyLen.
    static DInt32 BuildHsHeader(DByte msg_type, DInt32 bodyLen, DByte out[4]);

    // Parse 4-byte header → (type, body_len). Returns false if header malformed.
    static DBool ParseHsHeader(const DByte* msg, DInt32 msgLen, DByte* type_out, DInt32* bodyLen_out);

    // ---- ClientHello ----
    //
    // Build a minimal ClientHello body (excluding the 4-byte handshake
    // header). Caller wraps with BuildHsHeader.
    //
    //   random[32]:        client random (caller fills with CSPRNG)
    //   cipher_suites/n:   list of cipher suite IDs (each 2 bytes BE)
    //   keyshare_group:    NamedGroup ID for key_share extension (single entry)
    //   keyshare_pubkey/n: public key bytes (e.g., 32 for X25519, 65 for P-256)
    //   sig_algos/n:       signature scheme IDs (each 2 bytes BE)
    //   out, outCap:       caller buffer; returns body bytes written, -1 on fail
    //   sni/sniLen:        optional SNI host_name (server_name ext, RFC 6066);
    //                      NULL/0 => 省略该扩展 (真实站点必传, 否则服务器拒).
    static DInt32 BuildClientHelloBody(const DByte random[32], const DUInt16* cipher_suites, DInt32 nCipher,
                                       DUInt16 keyshare_group, const DByte* keyshare_pubkey, DInt32 pkLen,
                                       const DUInt16* sig_algos, DInt32 nSig, DByte* out, DInt32 outCap,
                                       const char* sni = NULL, DInt32 sniLen = 0, const DByte* extra_exts = NULL,
                                       DInt32 extra_len = 0);

    // Multi-curve ClientHello body builder. Emits a supported_groups list with
    // TWO NamedGroups and a key_share list with TWO entries (one per group).
    //
    //   group0 / pubkey0 / pk0Len:  first key_share (e.g. X25519, 32 bytes)
    //   group1 / pubkey1 / pk1Len:  second key_share (e.g. secp256r1, 65 bytes
    //                               = 0x04 || X || Y uncompressed point)
    //
    // Both groups are advertised in supported_groups (in order) so the server
    // can pick whichever it prefers; it replies with a single key_share for the
    // group it selected. All other params mirror BuildClientHelloBody.
    //
    // Returns body bytes written (excluding 4-byte HS header), or -1 on error.
    // 任意组数版本 (R2.16): groups/pubkeys/pkLens 三个平行数组, 长度 nGroups。
    // supported_groups 与 key_share 都按这个顺序发 —— 顺序即优先序, 服务端通常挑
    // 第一个它认识的。BuildClientHelloBody2 现在就是 nGroups=2 的薄壳。
    static DInt32 BuildClientHelloBodyN(const DByte random[32], const DUInt16* cipher_suites, DInt32 nCipher,
                                        const DUInt16* groups, const DByte* const* pubkeys, const DInt32* pkLens,
                                        DInt32 nGroups, const DUInt16* sig_algos, DInt32 nSig, DByte* out,
                                        DInt32 outCap, const char* sni, DInt32 sniLen, const DByte* extra_exts,
                                        DInt32 extra_len);

    static DInt32 BuildClientHelloBody2(const DByte random[32], const DUInt16* cipher_suites, DInt32 nCipher,
                                        DUInt16 group0, const DByte* pubkey0, DInt32 pk0Len, DUInt16 group1,
                                        const DByte* pubkey1, DInt32 pk1Len, const DUInt16* sig_algos, DInt32 nSig,
                                        DByte* out, DInt32 outCap, const char* sni = NULL, DInt32 sniLen = 0,
                                        const DByte* extra_exts = NULL, DInt32 extra_len = 0);

    // ---- ServerHello parsing ----
    //
    //   body/bodyLen: ServerHello body (after 4-byte handshake header strip)
    //   random_out[32]: server random
    //   selected_cs_out: chosen cipher suite ID
    //   selected_group_out: NamedGroup ID from server's key_share
    //   server_pubkey: caller buffer ≥ 132 (max P-521); copies in server's key
    //   pkLen_out: actual length of server pubkey
    //   negotiated_version_out: 0x0304 expected (= TLS 1.3) from supported_versions ext
    // server_pubkey / pubkeyCap: 服务端 key_share 拷进这里。**pubkeyCap 必填**且必须是
    // server_pubkey 真实的字节数 —— key_share 的长度字段是对端给的 16 位数, 没有这个上界
    // 就是一个远程栈溢出 (2026-09 修: 两个调用方都只给了 132 字节, 而 ServerHello body
    // 上限 16384, 恶意服务端能写满整整 16 KB)。长度超过 cap 一律当协议错拒掉。
    // 缓冲至少要 DTLS13_MAX_SERVER_SHARE 字节才装得下所有本端会 offer 的组。
    static DBool ParseServerHelloBody(const DByte* body, DInt32 bodyLen, DByte random_out[32], DUInt16* selected_cs_out,
                                      DUInt16* selected_group_out, DByte* server_pubkey, DInt32 pubkeyCap,
                                      DInt32* pkLen_out, DUInt16* negotiated_version_out);

    // ---- PR-22: PSK extension wire format (RFC 8446 §4.2.11) ----

    // Build psk_key_exchange_modes extension. RFC 8446 §4.2.9.
    //   modes / nModes: array of mode bytes (0=psk_ke, 1=psk_dhe_ke)
    //   out / outCap:   caller buffer
    // Returns total extension bytes written (incl. type+len header):
    //   2 (type) + 2 (data_len) + 1 (list_len) + nModes
    static DInt32 BuildPSKKeyExchangeModesExtension(const DByte* modes, DInt32 nModes, DByte* out, DInt32 outCap);

    // ---- PR-23: mTLS CertificateRequest (RFC 8446 §4.3.2) ----

    // Build a CertificateRequest body (without 4-byte handshake header).
    //
    //   ctx, ctxLen:       certificate_request_context (0..255 bytes; usually
    //                      empty for first-handshake CR; non-empty for
    //                      post-handshake auth)
    //   sig_algos, nSig:   list of SignatureScheme IDs (each 2 bytes BE);
    //                      MUST contain at least one entry per RFC 8446
    //   out, outCap:       caller buffer
    //
    // Returns total bytes written (body only), or -1 on error.
    static DInt32 BuildCertificateRequestBody(const DByte* ctx, DInt32 ctxLen, const DUInt16* sig_algos, DInt32 nSig,
                                              DByte* out, DInt32 outCap);

    // Parse a CertificateRequest body (after 4-byte handshake header strip).
    //
    //   ctx_out:            pointer set to start of context bytes within body
    //   ctx_len_out:        context length (0..255)
    //   sig_algos_out:      pointer to start of signature_algorithms list
    //                       (each entry 2 bytes BE; total len = 2*nSig)
    //   sig_algos_count_out: number of signature schemes
    //
    // Returns true if body parses cleanly and contains a signature_algorithms
    // extension.
    static DBool ParseCertificateRequestBody(const DByte* body, DInt32 bodyLen, const DByte** ctx_out,
                                             DInt32* ctx_len_out, const DByte** sig_algos_out,
                                             DInt32* sig_algos_count_out);

    // ---- PR-24: NewSessionTicket (RFC 8446 §4.6.1) ----
    //
    // NewSessionTicket ::= {
    //   uint32 ticket_lifetime;
    //   uint32 ticket_age_add;
    //   opaque ticket_nonce<0..255>;
    //   opaque ticket<1..2^16-1>;
    //   Extension extensions<0..2^16-2>;
    // }
    //
    //   body / bodyLen:    body bytes (after 4-byte handshake header strip)
    //   lifetime_out:      ticket_lifetime in seconds
    //   age_add_out:       random offset to obfuscate ticket age in CH
    //   nonce_out / nonce_len_out:  ticket_nonce (pointer into body, NOT copied)
    //   ticket_out / ticket_len_out: opaque ticket the client should echo back
    //
    // Returns true on a clean parse.
    static DBool ParseNewSessionTicketBody(const DByte* body, DInt32 bodyLen, DUInt32* lifetime_out,
                                           DUInt32* age_add_out, const DByte** nonce_out, DInt32* nonce_len_out,
                                           const DByte** ticket_out, DInt32* ticket_len_out);

    // ---- PR-37: handshake message stream reassembly ----
    //
    // After decrypting one or more TLSCiphertext records you get a
    // concatenated stream of inner-handshake bytes (each starting with the
    // 4-byte handshake header). A single message can span multiple records;
    // one record can carry multiple messages.
    //
    // TryReadOneHandshakeMessage scans the buffer for a complete handshake
    // message (4-byte header + body of declared length).
    //
    //   buf, buf_len:    accumulated decrypted handshake bytes
    //   msg_len_out:     if true: total bytes of one complete handshake message
    //                    (= 4 + body_len)
    //   need_more_out:   if false: bytes needed to complete the next message
    //
    // Returns true iff at least one complete handshake message is present.
    static DBool TryReadOneHandshakeMessage(const DByte* buf, DInt32 buf_len, DInt32* msg_len_out,
                                            DInt32* need_more_out);

    // ---- PR-27: Certificate / CertificateVerify build (server-side) ----

    // Build a Certificate handshake body wrapping a list of cert DER blobs.
    //
    //   ctx, ctxLen:        certificate_request_context (usually empty for
    //                       server's first cert flight; non-empty for
    //                       post-handshake auth response)
    //   certs[], cert_lens[]: array of DER-encoded certs (leaf at index 0)
    //   n:                  number of certs
    //   out, outCap:        caller buffer
    //
    // Returns body bytes written, or -1 on error. Per-cert extensions are
    // emitted as empty (RFC 8446 §4.4.2 allows empty extensions list per cert).
    static DInt32 BuildCertificateBody(const DByte* ctx, DInt32 ctxLen, const DByte* const* certs,
                                       const DInt32* cert_lens, DInt32 n, DByte* out, DInt32 outCap);

    // Build a CertificateVerify handshake body.
    //   sig_alg:   SignatureScheme (e.g. DTLS13_SIG_ED25519)
    //   sig, sig_len: signature bytes
    //   out, outCap: caller buffer
    static DInt32 BuildCertificateVerifyBody(DUInt16 sig_alg, const DByte* sig, DInt32 sig_len, DByte* out,
                                             DInt32 outCap);

    // ---- PR-28: SNI server_name extension (RFC 6066 §3) ----
    //
    // Build a server_name extension (type 0) carrying a single host_name
    // entry. This is what a TLS 1.3 client puts in its ClientHello to tell
    // a multi-tenant server which virtual host it wants to connect to.
    //
    //   hostname / hostname_len:  the FQDN (no NUL terminator)
    //   out, outCap:              caller buffer
    //
    // Wire layout:
    //   uint16 ext_type = 0
    //   uint16 ext_data_len = 5 + hostname_len
    //   uint16 server_name_list_total = 3 + hostname_len
    //   uint8  name_type = 0 (host_name)
    //   uint16 hostname_len
    //   hostname bytes
    //
    // Returns total extension bytes written, or -1 on error.
    static DInt32 BuildServerNameExtension(const DByte* hostname, DInt32 hostname_len, DByte* out, DInt32 outCap);

    // Parse a server_name extension data area (the bytes inside the
    // ext_data, not including the ext_type+ext_data_len header). Returns
    // pointer + length to the FIRST host_name entry.
    //
    //   ext_data / ext_data_len:  bytes inside the ext data
    //   hostname_out:             pointer to host name within ext_data
    //   hostname_len_out:         length
    static DBool ParseServerNameExtensionData(const DByte* ext_data, DInt32 ext_data_len, const DByte** hostname_out,
                                              DInt32* hostname_len_out);

    // ---- PR-29: ALPN extension (RFC 7301) ----
    //
    // ApplicationProtocolNegotiation = 0x10. Body:
    //   uint16 protocol_name_list_total
    //   ProtocolName protocols<2..2^16-1>
    // ProtocolName = uint8 len + bytes (e.g. "h2", "http/1.1")
    //
    // Build: caller passes array of protocol names. Server side replies
    // with a single chosen protocol; the parse helper handles either form.
    //
    //   protos[]:    ptrs to ASCII strings
    //   proto_lens[]: lengths
    //   n:           number of protocols
    static DInt32 BuildALPNExtension(const DByte* const* protos, const DInt32* proto_lens, DInt32 n, DByte* out,
                                     DInt32 outCap);

    // Parse ALPN extension data area (inside ext_data, after the 4-byte
    // ext header). Returns pointer to the first protocol entry's bytes
    // and its length — typical for server-side selected_protocol parsing.
    //
    //   ext_data / ext_data_len:  bytes inside ext data
    //   proto_out / proto_len_out: first protocol name in the list
    static DBool ParseALPNExtensionFirst(const DByte* ext_data, DInt32 ext_data_len, const DByte** proto_out,
                                         DInt32* proto_len_out);

    // ---- PR-30: OCSP stapling + signed_certificate_timestamp ----
    //
    // status_request extension (type 5, RFC 6066 §8) — caller advertises
    // willingness to receive a stapled OCSP response. Empty responder_id +
    // empty extensions per RFC 6066 §8 simplest form.
    //
    //   out, outCap:  caller buffer
    // Returns total ext bytes (8 bytes total).
    static DInt32 BuildStatusRequestExtension(DByte* out, DInt32 outCap);

    // Parse the OCSPResponse bytes from a CertificateStatus extension data
    // (used inside server's CertificateEntry extensions per RFC 8446 §4.4.2.1).
    //
    //   ext_data:  inside the status_request_v2 / CertificateStatus ext
    //   ocsp_out / ocsp_len_out:  pointer + length to OCSPResponse bytes
    static DBool ParseCertificateStatusOCSP(const DByte* ext_data, DInt32 ext_data_len, const DByte** ocsp_out,
                                            DInt32* ocsp_len_out);

    // signed_certificate_timestamp extension (type 18, RFC 6962 §3.3).
    //
    // BuildSCTListExtension wraps a list of SCT byte blobs into the
    // SignedCertificateTimestampList extension. Each entry is a uint16
    // length + opaque SCT bytes.
    //
    //   sct_blobs[], sct_lens[]: array of SCT byte blobs (each typically
    //                            ~120 bytes; opaque to this layer)
    //   n: number of SCTs
    static DInt32 BuildSCTListExtension(const DByte* const* sct_blobs, const DInt32* sct_lens, DInt32 n, DByte* out,
                                        DInt32 outCap);

    // Parse SCT list ext data → first SCT pointer + length.
    static DBool ParseSCTListExtensionFirst(const DByte* ext_data, DInt32 ext_data_len, const DByte** sct_out,
                                            DInt32* sct_len_out);

    // ---- PR-41: Alert messages (RFC 8446 §6) ----
    //
    // Alert wire format: 2 bytes total (level + description), carried in
    // a TLSCiphertext record with content_type = 21 (alert).
    //
    //   level:        DTLS13_ALERT_WARNING(1) or _FATAL(2)
    //   description:  one of DTLS13_AD_*
    //   out, outCap:  caller buffer (≥ 2 bytes)
    //
    // Returns 2 on success, -1 on error.
    static DInt32 BuildAlert(DByte level, DByte description, DByte* out, DInt32 outCap);

    // Parse an alert body (after record-layer decrypt; 2 bytes).
    static DBool ParseAlert(const DByte* body, DInt32 bodyLen, DByte* level_out, DByte* description_out);

    // ---- PR-25: key_update (RFC 8446 §4.6.3) ----
    //
    // KeyUpdate body is a single byte:
    //   0 = update_not_requested  (peer's reply, no need to update further)
    //   1 = update_requested      (peer should also rotate)
    //
    //   request_update: 0 or 1
    //   out:            caller buffer (≥1 byte; full message via header is 5 bytes)
    static DInt32 BuildKeyUpdateBody(DByte request_update, DByte* out, DInt32 outCap);
    static DBool ParseKeyUpdateBody(const DByte* body, DInt32 bodyLen, DByte* request_update_out);

    // Build pre_shared_key extension as it appears in a ClientHello, with
    // PLACEHOLDER (zero) binders. The caller computes the binder MACs
    // separately (over the truncated CH transcript) and patches them into
    // the buffer at offset *binder_offset_out.
    //
    //   identities[]:    each is a (ptr, len, obfuscated_age) triple
    //   n:               number of identities (must equal binder count)
    //   binder_len:      bytes per binder (32 for SHA-256, 48 for SHA-384)
    //   out:             extension bytes
    //   binder_offset_out: offset within `out` where the binders list begins
    //                       (right after the binders_len uint16). Caller
    //                       writes binders here as: [1-byte len][hash_len bytes]
    //                       per identity.
    //
    // Returns total extension bytes written (incl. extension type+len wrapper).
    static DInt32 BuildPreSharedKeyExtensionPlaceholder(const DByte* const* identities, const DInt32* identity_lens,
                                                        const DUInt32* obfuscated_ages, DInt32 n, DInt32 binder_len,
                                                        DByte* out, DInt32 outCap, DInt32* binder_offset_out);

    // ---- 2026-09 (R2.2 / R2.3): 扩展查找 + 会话恢复的 wire 件 ----

    // 在一段扩展序列 (exts = 紧跟 2 字节总长之后的 "type(2) len(2) data" 串) 里找 type. 找到返 true,
    // data_out 指向 ext_data (不拷贝). 格式坏 (长度越界) 返 false.
    static DBool FindExtension(const DByte* exts, DInt32 exts_len, DUInt16 type, const DByte** data_out,
                               DInt32* len_out);
    // ServerHello / ClientHello body (不含 4 字节握手头) 里找扩展 —— 跳过 body 前面的固定字段.
    static DBool FindServerHelloExtension(const DByte* body, DInt32 bodyLen, DUInt16 type, const DByte** data_out,
                                          DInt32* len_out);
    static DBool FindClientHelloExtension(const DByte* body, DInt32 bodyLen, DUInt16 type, const DByte** data_out,
                                          DInt32* len_out);

    // 解 ClientHello 形态的 pre_shared_key ext_data: 取第一个 identity + 第一个 binder.
    //   binders_offset_out: binders 向量 (含其 2 字节长度) 在 ext_data 内的偏移 —— 算 binder 用的"截断 ClientHello"
    //   (RFC 8446 §4.2.11.2) 就截到 ext_data + 这个偏移 (整条 ClientHello 消息含 4 字节头, 到 binders 之前为止).
    static DBool ParsePreSharedKeyFirst(const DByte* ext_data, DInt32 ext_data_len, const DByte** identity_out,
                                        DInt32* identity_len_out, DUInt32* obfuscated_age_out, const DByte** binder_out,
                                        DInt32* binder_len_out, DInt32* binders_offset_out);

    // NewSessionTicket body (RFC 8446 §4.6.1), 扩展列表为空 (不带 early_data). 返 body 字节数, -1 失败.
    static DInt32 BuildNewSessionTicketBody(DUInt32 lifetime, DUInt32 age_add, const DByte* nonce, DInt32 nonce_len,
                                            const DByte* ticket, DInt32 ticket_len, DByte* out, DInt32 outCap);

    // 辅助名称查询
    static DCStr AlertDescriptionName(DUInt8 ad);
    static DCStr HandshakeTypeName(DUInt8 hs);
    static DCStr CipherSuiteName(DUInt16 cs);
    static DCStr ExtensionTypeName(DUInt16 ext);

private:
    D_DISALLOW_ALL_DEFAULT(DTLS13Wire);
};
