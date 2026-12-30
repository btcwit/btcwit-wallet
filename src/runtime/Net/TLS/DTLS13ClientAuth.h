//
//  DTLS13ClientAuth.h
//
//  Client-side mTLS auto-response helper. When a TLS 1.3 server sends a
//  CertificateRequest (PR-23), the client responds with its own
//  Certificate (PR-27 BuildCertificateBody) followed by a
//  CertificateVerify signed by the client's private key over the
//  current transcript hash.
//
//  This module ties those pieces together: given a parsed CR, the
//  client's cert chain, and the client's signing key, it produces the
//  bytes for the Certificate and CertificateVerify handshake messages
//  ready to encrypt under the handshake traffic key and send.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"
#include "DTLS13PrivKey.h"

class DAPI DTLS13ClientAuth
{
public:
    // Split leaf-first concatenated DER certificates. Bounds: 16 certificates,
    // 64 KiB total. Returns count, or -1 for malformed/trailing data.
    static DInt32 SplitCertificateChain(const DByte* der, DInt32 len, const DByte** certs, DInt32* lengths,
                                        DInt32 capacity);
    // Normalize a concatenated DER certificate chain into leaf-first order
    // (leaf -> intermediate_1 -> intermediate_2 -> ...). Identifies the leaf by
    // matching `key` (when non-NULL and valid) or by finding a certificate whose
    // Subject is not any other certificate's Issuer, then links Subject/Issuer
    // pairs. Returns false on malformed DER chain.
    static DBool NormalizeCertificateChain(const DByte* der, DInt32 len, const DTLS13PrivKey* key, DBuffer& outChain);
    // ---- R1.5 (2026-09): 任意算法的客户端响应 (RSA-PSS / ECDSA P-256|P-384 / Ed25519) ----
    //
    //   sig_scheme:      由 DTLS13PrivKey::ChooseSigScheme 从 CertificateRequest 的 signature_algorithms 选出
    //   tHash/tHashLen:  到本端 Certificate 为止的 transcript hash (32 或 48, 按协商套件)
    //   签的是 "TLS 1.3, client CertificateVerify" 内容; 两条消息都含 4 字节握手头, 直接写进 caller 缓冲 (无中间栈缓冲).
    static DBool BuildResponseAny(const DByte* cr_ctx, DInt32 cr_ctx_len, const DByte* const* client_certs,
                                  const DInt32* client_cert_lens, DInt32 n_client_certs, const DTLS13PrivKey& key,
                                  DUInt16 sig_scheme, const DByte* tHash, DInt32 tHashLen, DByte* cert_msg_out,
                                  DInt32 cert_msg_cap, DInt32* cert_msg_len_out, DByte* cv_msg_out, DInt32 cv_msg_cap,
                                  DInt32* cv_msg_len_out);

    // 只组 Certificate 消息 (含 4 字节头). n_client_certs == 0 → 空证书列表 (RFC 8446 §4.4.2: 没有合适证书 / 算法时
    // 客户端回空列表, 由服务端决定是否 certificate_required). 返总长, -1 失败.
    static DInt32 BuildCertificateMsg(const DByte* cr_ctx, DInt32 cr_ctx_len, const DByte* const* client_certs,
                                      const DInt32* client_cert_lens, DInt32 n_client_certs, DByte* out, DInt32 outCap);

    // Build the client-side mTLS response to a CertificateRequest using
    // an Ed25519 signing key.
    //
    //   cr_ctx, cr_ctx_len:    certificate_request_context bytes (echoed
    //                          from server's CR, RFC 8446 §4.4.2)
    //   client_certs[], client_cert_lens[], n_client_certs:
    //                          client's cert chain (leaf at index 0)
    //   client_priv[64]:       Ed25519 private key for leaf cert
    //   tHash[32]:             transcript-hash through (CH..CR..)
    //                          — caller computes
    //
    //   cert_msg_out, cert_msg_cap:
    //                          buffer for full Certificate handshake message
    //                          (incl. 4-byte hs header)
    //   cert_msg_len_out:      bytes written
    //   cv_msg_out, cv_msg_cap:
    //                          buffer for full CertificateVerify handshake
    //                          message (incl. 4-byte hs header). The signed
    //                          content uses the CLIENT label per RFC 8446
    //                          §4.4.3 (caller must provide signed_content
    //                          with "TLS 1.3, client CertificateVerify"
    //                          label — handled internally).
    //   cv_msg_len_out:        bytes written
    //
    // Returns true on success.
    static DBool BuildResponse_Ed25519(const DByte* cr_ctx, DInt32 cr_ctx_len, const DByte* const* client_certs,
                                       const DInt32* client_cert_lens, DInt32 n_client_certs,
                                       const DByte client_priv[64], const DByte tHash[32], DByte* cert_msg_out,
                                       DInt32 cert_msg_cap, DInt32* cert_msg_len_out, DByte* cv_msg_out,
                                       DInt32 cv_msg_cap, DInt32* cv_msg_len_out);

    // Compute the client-CertificateVerify signed_content (RFC 8446 §4.4.3
    // with label "TLS 1.3, client CertificateVerify").
    //
    //   tHash:     transcript-hash up to AND INCLUDING server's CR (or up to
    //              the message just before the client's CertificateVerify)
    //   tHashLen:  32 (SHA-256) — only SHA-256 supported in this MVP
    static DInt32 ComputeClientSignedContent(const DByte* tHash, DInt32 tHashLen, DByte* out, DInt32 outCap);

private:
    D_DISALLOW_ALL_DEFAULT(DTLS13ClientAuth);
};
