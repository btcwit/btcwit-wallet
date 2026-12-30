//
//  DTLS13TrustStore.h
//
//  TLS 1.3 trust anchor store — an in-memory collection of trusted root
//  public keys (Ed25519 / ECDSA-P256/P384/P521 / RSA-PKCS1-SHA256).
//  Wraps DTLS13X509::ValidateChainAny so callers can validate a server
//  cert chain against any of the configured anchors.
//
//  Typical use:
//    DTLS13TrustStore ts;
//    ts.AddEd25519(root1_pk);
//    ts.AddRSA(google_root_n, google_root_e);
//    ts.LoadFromPEMBundle(pem, pem_len, NULL);        // 或整个 CA bundle
//    if (ts.ValidateChain(cert_list, cert_lens, n, hostname, h_len, now)) { /* accepted */ }
//
//  2026-09 review (R1.3): 锚点数组改成按需增长 (系统 CA bundle 有 140+ 个根, 原来 32 个定长放不下),
//  加 System() —— 用系统 CA bundle 建的进程级信任库, 给没有 OS 级链验证 API 的平台 (Linux / mac 走文件)
//  当"系统信任根"; Windows 走 CertGetCertificateChain (DBaseAPI::VerifySystemCertChain), 不用它。
//
#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Net/TLS/DTLS13X509.h"

#define DTLS13_TRUSTSTORE_MAX_ANCHORS 1024  // 硬上限 (系统 bundle 一般 130~170 个)

class DAPI DTLS13TrustStore
{
public:
    DTLS13TrustStore();
    ~DTLS13TrustStore();
    DTLS13TrustStore(DTLS13TrustStore&& other) noexcept;
    DTLS13TrustStore& operator=(DTLS13TrustStore&& other) noexcept;
    DVoid Swap(DTLS13TrustStore& other) noexcept;

    // Add an Ed25519 trust anchor pubkey. Returns false if store full.
    DBool AddEd25519(const DByte ed25519_pk[32]);
    // Add an ECDSA-P256 trust anchor pubkey (X || Y, big-endian).
    DBool AddEcdsaP256(const DByte ecdsa_pk[64]);
    // Add an ECDSA-P384 trust anchor pubkey (X || Y, big-endian).
    DBool AddEcdsaP384(const DByte ecdsa_pk[96]);
    // Add an ECDSA-P521 trust anchor pubkey (X || Y, big-endian, 132 bytes).
    DBool AddEcdsaP521(const DByte ecdsa_pk[132]);
    // Add an RSA trust anchor (modulus + exponent, big-endian).
    DBool AddRSA(const DByte* n, DInt32 nLen, const DByte* e, DInt32 eLen);
    // Add Post-Quantum ML-DSA (FIPS 204) trust anchors.
    DBool AddMLDSA44(const DByte pk[1312]);
    DBool AddMLDSA65(const DByte pk[1952]);
    DBool AddMLDSA87(const DByte pk[2592]);
    // Add Post-Quantum SLH-DSA (FIPS 205) trust anchor (alg ∈ 8..15, pkLen ∈ {32,48,64}).
    DBool AddSLHDSA(DInt32 alg, const DByte* pk, DInt32 pkLen);
    // Add an anchor from a ready descriptor (e.g. DTLS13X509::ExtractPubKeyDesc of a DER root cert).
    DBool AddDesc(const DTLS13X509::DTLS13PubKeyDesc& desc);

    DInt32 GetCount() const
    {
        return m_count;
    }
    DVoid Clear()
    {
        m_count = 0;
    }

    // Validate a cert chain against any configured anchor.
    // Returns true iff the chain is valid (signatures + validity + hostname)
    // AND signed by at least one anchor in the store.
    DBool ValidateChain(const DByte* const* certs, const DInt32* cert_lens, DInt32 n_certs, const DByte* hostname,
                        DInt32 hostname_len, const DByte now_yyyymmddhhmmss[14]) const;

    // Validate a client mTLS cert chain (RFC 5280 chain + validity + clientAuth EKU, no hostname SAN required).
    DBool ValidateClientChain(const DByte* const* certs, const DInt32* cert_lens, DInt32 n_certs,
                              const DByte now_yyyymmddhhmmss[14]) const;

    // ---- PR-43: PEM bundle loader ----
    //
    // Parse a PEM-formatted CA bundle (e.g. /etc/ssl/cert.pem) and add
    // each "-----BEGIN CERTIFICATE-----" block as a trust anchor. The
    // anchor's algorithm is auto-detected via ExtractPubKeyDesc.
    //
    //   pem_buf, pem_len:  ASCII bundle bytes (one or more cert blocks)
    //   added_out:         optional; number of anchors actually added
    //
    // Returns true if at least one cert was added (or the buffer was
    // empty). Stops adding when the store is full (returns true with
    // partial state).
    DBool LoadFromPEMBundle(const DChar* pem_buf, DInt32 pem_len, DInt32* added_out);

    // 读一个 PEM bundle 文件加进来 (LoadFromPEMBundle 的文件版). 读不到 / 一个都没加进去 → false.
    DBool LoadFromFile(DCStr path, DInt32* added_out);

    // 扫描 CA 目录加载其中每个 PEM/DER 证书文件 (支持 Android /apex/com.android.conscrypt/cacerts、
    // /system/etc/security/cacerts 与 OpenSSL --capath 目录). 至少成功加入 1 个锚点返 true.
    DBool LoadFromDirectory(DCStr dirPath, DInt32* added_out);

    // 进程级"系统信任根"库: 首次调用时按平台候选路径找系统 CA bundle
    // (Linux: /etc/ssl/certs/ca-certificates.crt 等; mac: /etc/ssl/cert.pem; Android/无单文件时回落 CA 目录)
    // 加载后复用; 线程安全. 找不到任何根时返回的库 GetCount() == 0 (调用方 fail closed).
    static const DTLS13TrustStore* System();

private:
    DBool _Reserve(DInt32 want);

    DTLS13X509::DTLS13PubKeyDesc* m_anchors;  // DALLOC 增长
    DInt32 m_count;
    DInt32 m_cap;

    D_DISALLOW_COPY_AND_ASSIGN(DTLS13TrustStore);
};
