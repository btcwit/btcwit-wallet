//
//  DTLS13Client.cpp
//
//  TLS 1.3 client handshake (1-RTT, X25519 + AES-128-GCM-SHA256 lock).
//

#include "DTLS13Client.h"
#include "DTLS13Wire.h"
#include "DTLS13Hybrid.h"  // R2.16: X25519MLKEM768
#include "DTLS13KS.h"
#include "Crypt/ECC/DCurve25519.h"
#include "Crypt/ECC/DECP256.h"
#include "Crypt/Hash/DDigest.h"
#include "Base/DBuffer.h"
#include "Base/DStdLib.h"

namespace
{

// SHA-256 over the concatenation of two buffers — 流式 (CH 带 pre_shared_key ticket 时可到数 KB, 不再限 1 KiB).
// DDigest 的 SHA-256 状态在 LE 上已按字节序翻好 → ctx.hash 内存即大端摘要 (跟 DTLS13KS 同).
static DVoid sha256_be_concat(const DByte* a, DInt32 aLen, const DByte* b, DInt32 bLen, DByte out[32])
{
    DDigest_ctx ctx;
    DDigest::new_sha256_digest(&ctx);
    if (a != NULL && aLen > 0) DDigest::update_digest(&ctx, a, aLen);
    if (b != NULL && bLen > 0) DDigest::update_digest(&ctx, b, bLen);
    DDigest::finalize_digest(&ctx);
    const DByte* src = (const DByte*)ctx.hash;
    for (DInt32 i = 0; i < 32; i++)
        out[i] = src[i];
    DSecureZero(&ctx, sizeof(ctx));
}

// SHA-384 流式; 64 位状态字是本机序, 逐字大端序列化.
static DVoid sha384_be_concat(const DByte* a, DInt32 aLen, const DByte* b, DInt32 bLen, DByte out[48])
{
    DDigest_sha512_ctx ctx;
    DDigest::new_sha384_digest(&ctx);
    if (a != NULL && aLen > 0) DDigest::update_sha512_digest(&ctx, a, aLen);
    if (b != NULL && bLen > 0) DDigest::update_sha512_digest(&ctx, b, bLen);
    DDigest::finalize_sha512_digest(&ctx);
    for (DInt32 w = 0; w < 6; w++)
    {
        DUInt64 v = ctx.hash[w];
        for (DInt32 bb = 0; bb < 8; bb++)
            out[w * 8 + bb] = (DByte)((v >> ((7 - bb) * 8)) & 0xFF);
    }
    DSecureZero(&ctx, sizeof(ctx));
}

// Cipher suite metadata
static DBool cipher_info(DUInt16 cs, DInt32* hash_len, DInt32* key_len, DBool* is_sha384)
{
    switch (cs)
    {
        case 0x1301:  // AES_128_GCM_SHA256
            *hash_len = 32;
            *key_len = 16;
            *is_sha384 = false;
            return true;
        case 0x1302:  // AES_256_GCM_SHA384
            *hash_len = 48;
            *key_len = 32;
            *is_sha384 = true;
            return true;
        case 0x1303:  // CHACHA20_POLY1305_SHA256
            *hash_len = 32;
            *key_len = 32;
            *is_sha384 = false;
            return true;
    }
    return false;
}

}  // namespace

// ============================================================================
// BuildClientHello
// ============================================================================

DInt32 DTLS13Client::BuildClientHello(const DByte x25519_sk[32], const DByte client_random[32], DByte* out,
                                      DInt32 outCap, const char* sni, const DByte* extra_exts, DInt32 extra_len)
{
    if (x25519_sk == NULL || client_random == NULL || out == NULL || outCap < 8) return -1;
    if (extra_len < 0 || (extra_len > 0 && extra_exts == NULL)) return -1;

    // 1) derive X25519 public key
    DByte client_pk[32];
    DCurve25519::DerivePublicKey(x25519_sk, client_pk);

    // 2) build CH body into temp buffer
    DUInt16 cipher_suites[1] = { DTLS13_CS_AES_128_GCM_SHA256 };
    DUInt16 sig_algos[3] = { DTLS13_SIG_ECDSA_SECP256R1_SHA256, DTLS13_SIG_RSA_PSS_RSAE_SHA256, DTLS13_SIG_ED25519 };

    DInt32 sniLen = 0;
    if (sni != NULL)
    {
        while (sni[sniLen] != '\0' && sniLen < 255) sniLen++;  // RFC: host_name 上限不超 record
    }

    DByte body[512];
    DInt32 bodyLen = DTLS13Wire::BuildClientHelloBody(client_random, cipher_suites, 1, DTLS13_GRP_X25519, client_pk, 32,
                                                      sig_algos, 3, body, sizeof(body), sni, sniLen, extra_exts,
                                                      extra_len);
    if (bodyLen <= 0) return -1;
    if (outCap < 4 + bodyLen) return -1;

    // 3) prepend handshake header
    DTLS13Wire::BuildHsHeader(DTLS13_HS_CLIENT_HELLO, bodyLen, out);
    for (DInt32 i = 0; i < bodyLen; i++)
        out[4 + i] = body[i];
    return 4 + bodyLen;
}

// ============================================================================
// ProcessServerHello
// ============================================================================

DBool DTLS13Client::ProcessServerHello(const DByte* ch_msg, DInt32 ch_msg_len, const DByte* sh_msg, DInt32 sh_msg_len,
                                       const DByte x25519_sk[32], DByte handshake_secret[32], DByte client_hs_ts[32],
                                       DByte server_hs_ts[32], DByte client_hs_key[16], DByte client_hs_iv[12],
                                       DByte server_hs_key[16], DByte server_hs_iv[12])
{
    if (ch_msg == NULL || sh_msg == NULL || x25519_sk == NULL) return false;
    if (handshake_secret == NULL || client_hs_ts == NULL || server_hs_ts == NULL) return false;
    if (client_hs_key == NULL || client_hs_iv == NULL || server_hs_key == NULL || server_hs_iv == NULL) return false;
    if (ch_msg_len < 4 || sh_msg_len < 4) return false;

    // 1) parse SH header → expect type=2 (SERVER_HELLO)
    DByte sh_type;
    DInt32 sh_body_len;
    if (!DTLS13Wire::ParseHsHeader(sh_msg, sh_msg_len, &sh_type, &sh_body_len))
    {
        return false;
    }
    if (sh_type != DTLS13_HS_SERVER_HELLO) return false;
    if (4 + sh_body_len > sh_msg_len) return false;

    // 2) parse SH body → server random, cipher, group, server pubkey, version
    DByte server_random[32];
    DUInt16 selected_cs = 0;
    DUInt16 selected_grp = 0;
    DByte server_pk[DTLS13_MAX_SERVER_SHARE];
    DInt32 server_pk_len = 0;
    DUInt16 negotiated_ver = 0;
    if (!DTLS13Wire::ParseServerHelloBody(sh_msg + 4, sh_body_len, server_random, &selected_cs, &selected_grp,
                                          server_pk, (DInt32)sizeof(server_pk), &server_pk_len, &negotiated_ver))
    {
        return false;
    }

    // 3) lock cipher / group / version (this MVP supports only one combo)
    if (negotiated_ver != 0x0304) return false;
    if (selected_cs != DTLS13_CS_AES_128_GCM_SHA256) return false;
    if (selected_grp != DTLS13_GRP_X25519) return false;
    if (server_pk_len != 32) return false;

    // 4) ECDH: shared = sk × server_pk
    DByte dhe[32];
    if (!DCurve25519::ComputeShared(x25519_sk, server_pk, dhe))
    {
        return false;
    }

    // 5) Key schedule:
    //    PSK=0 → Early Secret → Handshake Secret(dhe)
    DByte early[32];
    DTLS13KS::EarlySecret_SHA256(NULL, 0, early);
    DTLS13KS::HandshakeSecret_SHA256(early, dhe, 32, handshake_secret);
    DSecureZero(dhe, sizeof(dhe));
    DSecureZero(early, sizeof(early));

    // 6) Transcript hash CH..SH = SHA-256(ch_msg || sh_msg)
    DByte tHash[32];
    sha256_be_concat(ch_msg, ch_msg_len, sh_msg, sh_msg_len, tHash);

    // 7) Derive c hs traffic / s hs traffic from handshake_secret
    DBool ok = DTLS13KS::DeriveSecret_SHA256(handshake_secret, "c hs traffic", tHash, 32, client_hs_ts) &&
               DTLS13KS::DeriveSecret_SHA256(handshake_secret, "s hs traffic", tHash, 32, server_hs_ts) &&
               DTLS13KS::TrafficKeyIV_SHA256(client_hs_ts, 16, client_hs_key, client_hs_iv) &&
               DTLS13KS::TrafficKeyIV_SHA256(server_hs_ts, 16, server_hs_key, server_hs_iv);
    DSecureZero(tHash, sizeof(tHash));
    if (!ok)
    {
        DSecureZero(handshake_secret, 32);
        DSecureZero(client_hs_ts, 32);
        DSecureZero(server_hs_ts, 32);
        DSecureZero(client_hs_key, 16);
        DSecureZero(client_hs_iv, 12);
        DSecureZero(server_hs_key, 16);
        DSecureZero(server_hs_iv, 12);
        return false;
    }

    return true;
}

// ============================================================================
// DeriveAppKeys
// ============================================================================

DBool DTLS13Client::DeriveAppKeys(const DByte handshake_secret[32], const DByte transcript_hash_through_sf[32],
                                  DByte master_secret[32], DByte client_app_ts[32], DByte server_app_ts[32],
                                  DByte client_app_key[16], DByte client_app_iv[12], DByte server_app_key[16],
                                  DByte server_app_iv[12])
{
    if (!handshake_secret || !transcript_hash_through_sf) return false;
    if (!master_secret || !client_app_ts || !server_app_ts) return false;
    if (!client_app_key || !client_app_iv || !server_app_key || !server_app_iv) return false;

    // 1) MasterSecret = Extract(Derive(handshake_secret, "derived", ""), 0..)
    DTLS13KS::MasterSecret_SHA256(handshake_secret, master_secret);

    // 2) c ap traffic / s ap traffic = DeriveSecret(MS, label, tHash_CH..SF)
    // 3) AES-128 key + iv per direction
    DBool ok =
        DTLS13KS::DeriveSecret_SHA256(master_secret, "c ap traffic", transcript_hash_through_sf, 32, client_app_ts) &&
        DTLS13KS::DeriveSecret_SHA256(master_secret, "s ap traffic", transcript_hash_through_sf, 32, server_app_ts) &&
        DTLS13KS::TrafficKeyIV_SHA256(client_app_ts, 16, client_app_key, client_app_iv) &&
        DTLS13KS::TrafficKeyIV_SHA256(server_app_ts, 16, server_app_key, server_app_iv);
    if (!ok)
    {
        DSecureZero(master_secret, 32);
        DSecureZero(client_app_ts, 32);
        DSecureZero(server_app_ts, 32);
        DSecureZero(client_app_key, 16);
        DSecureZero(client_app_iv, 12);
        DSecureZero(server_app_key, 16);
        DSecureZero(server_app_iv, 12);
        return false;
    }

    return true;
}

// ============================================================================
// PR-15: cipher suite negotiation
// ============================================================================

DInt32 DTLS13Client::BuildClientHelloAny(const DByte x25519_sk[32], const DByte p256_sk[32],
                                         const DByte client_random[32], DByte* out, DInt32 outCap, const char* sni,
                                         const DByte* extra_exts, DInt32 extra_len, const DUInt16* cipher_suites,
                                         DInt32 nCipher, const DByte* hybrid_share, DUInt16 hybrid_group, DBool grease)
{
    if (x25519_sk == NULL || p256_sk == NULL || client_random == NULL || out == NULL || outCap < 12) return -1;
    if (extra_len < 0 || (extra_len > 0 && extra_exts == NULL)) return -1;
    if (nCipher < 0 || (nCipher > 0 && cipher_suites == NULL) || nCipher > 16) return -1;

    // X25519 public key (32 bytes).
    DByte x25519_pk[32];
    DCurve25519::DerivePublicKey(x25519_sk, x25519_pk);

    // secp256r1 public key as uncompressed TLS point: 0x04 || X(32) || Y(32) = 65.
    DByte p256_pk64[64];
    if (!DECP256::DerivePublicKey(p256_sk, p256_pk64)) return -1;
    DByte p256_point[65];
    p256_point[0] = 0x04;
    for (DInt32 i = 0; i < 64; i++)
        p256_point[1 + i] = p256_pk64[i];

    // 默认套件优先序 (R2.13): AES-128-GCM / AES-256-GCM (SHA-384 密钥调度) / ChaCha20-Poly1305; 调用方可自定.
    DUInt16 def_suites[3] = { DTLS13_CS_AES_128_GCM_SHA256, DTLS13_CS_AES_256_GCM_SHA384,
                              DTLS13_CS_CHACHA20_POLY1305_SHA256 };
    if (cipher_suites == NULL || nCipher <= 0)
    {
        cipher_suites = def_suites;
        nCipher = 3;
    }
    // 只列本端会验的签名方案 (含 OpenSSL 3.5 / FIPS 204 ML-DSA-44/65/87 + FIPS 205 SLH-DSA; 见 DAsyncSSL::_VerifyCert).
    DUInt16 sig_algos[18] = { DTLS13_SIG_ECDSA_SECP256R1_SHA256,
                              DTLS13_SIG_RSA_PSS_RSAE_SHA256,
                              DTLS13_SIG_ED25519,
                              DTLS13_SIG_ECDSA_SECP384R1_SHA384,
                              DTLS13_SIG_RSA_PSS_RSAE_SHA384,
                              DTLS13_SIG_ECDSA_SECP521R1_SHA512,
                              DTLS13_SIG_RSA_PSS_RSAE_SHA512,
                              DTLS13_SIG_MLDSA44,
                              DTLS13_SIG_MLDSA65,
                              DTLS13_SIG_MLDSA87,
                              DTLS13_SIG_SLHDSA_SHA2_128S,
                              DTLS13_SIG_SLHDSA_SHA2_128F,
                              DTLS13_SIG_SLHDSA_SHAKE_128S,
                              DTLS13_SIG_SLHDSA_SHAKE_128F,
                              DTLS13_SIG_SLHDSA_SHAKE_192S,
                              DTLS13_SIG_SLHDSA_SHAKE_192F,
                              DTLS13_SIG_SLHDSA_SHAKE_256S,
                              DTLS13_SIG_SLHDSA_SHAKE_256F };

    DInt32 sniLen = 0;
    if (sni != NULL)
    {
        while (sni[sniLen] != '\0' && sniLen < 255) sniLen++;
    }

    // body 直接写进 out+4.
    // OpenSSL 4.1 RFC 8701 GREASE: 开启时往套件表、组表/key_share、签名算法与扩展前缀注入随机 GREASE 哨兵
    static const DUInt16 kGreaseVals[16] = { 0x0A0Au, 0x1A1Au, 0x2A2Au, 0x3A3Au, 0x4A4Au, 0x5A5Au, 0x6A6Au, 0x7A7Au,
                                             0x8A8Au, 0x9A9Au, 0xAAAAu, 0xBABAu, 0xCACAu, 0xDADAu, 0xEAEAu, 0xFAFAu };
    DUInt16 csBuf[16];
    const DUInt16* useSuites = cipher_suites;
    DInt32 useNSuites = nCipher;
    DUInt16 sigBuf[20];
    const DUInt16* useSigs = sig_algos;
    DInt32 useNSigs = 18;
    DBuffer extBuf;
    const DByte* useExtra = extra_exts;
    DInt32 useExtraLen = extra_len;
    DUInt16 gGrp = 0u;
    const DByte kGreaseShareByte[1] = { 0x00u };

    if (grease)
    {
        const DUInt16 gCs = kGreaseVals[client_random[0] & 0x0Fu];
        gGrp = kGreaseVals[(client_random[1] + 1u) & 0x0Fu];
        const DUInt16 gSig = kGreaseVals[(client_random[2] + 2u) & 0x0Fu];
        const DUInt16 gExt = kGreaseVals[(client_random[3] + 3u) & 0x0Fu];

        if (nCipher > 15) return -1;
        csBuf[0] = gCs;
        for (DInt32 i = 0; i < nCipher; ++i)
            csBuf[i + 1] = cipher_suites[i];
        useSuites = csBuf;
        useNSuites = nCipher + 1;

        sigBuf[0] = gSig;
        for (DInt32 i = 0; i < 18; ++i)
            sigBuf[i + 1] = sig_algos[i];
        useSigs = sigBuf;
        useNSigs = 19;

        // 将 0 字节 GREASE 扩展前置在 extra_exts 之前, 保证末尾 pre_shared_key 仍为最后一个扩展 (RFC 8446 §4.2.11)
        const DInt32 safeExtra = (extra_exts != NULL && extra_len > 0) ? extra_len : 0;
        extBuf = DBuffer((DUInt32)(4 + safeExtra));
        if ((DInt32)extBuf.GetSize() != 4 + safeExtra) return -1;
        DByte* ep = extBuf.GetBuf();
        ep[0] = (DByte)((gExt >> 8) & 0xFFu);
        ep[1] = (DByte)(gExt & 0xFFu);
        ep[2] = 0u;
        ep[3] = 0u;
        if (safeExtra > 0) DStdLib::memcpy(ep + 4, extra_exts, (DSizeT)safeExtra);
        useExtra = ep;
        useExtraLen = 4 + safeExtra;
    }

    DInt32 bodyLen;
    if (hybrid_share != NULL)
    {
        if (!DTLS13Hybrid::IsHybridGroup(hybrid_group)) return -1;
        DInt32 hybridLen = DTLS13Hybrid::ClientShareSize(hybrid_group);
        // OpenSSL 3.5/4.0 PQ hybrid quad: 首选组带 pre-generated key_share 实现 1-RTT;
        // 其余三个 PQ 混合组在 supported_groups 中声明 (NULL/0 share), 服务端若强制要求则走 HRR 按需生成。
        DUInt16 otherPq[2];
        DInt32 nOther = 0;
        const DUInt16 kPqPair[2] = { DTLS13_GRP_X25519_MLKEM768, DTLS13_GRP_SECP256R1_MLKEM768 };
        for (DInt32 ti = 0; ti < 2; ++ti)
        {
            if (kPqPair[ti] != hybrid_group) otherPq[nOther++] = kPqPair[ti];
        }
        DUInt16 grps[7];
        const DByte* pks[7];
        DInt32 pkLens[7];
        DInt32 nGrps = 0;
        if (grease)
        {
            grps[nGrps] = gGrp;
            pks[nGrps] = kGreaseShareByte;
            pkLens[nGrps] = 1;
            nGrps++;
        }
        grps[nGrps] = hybrid_group;
        pks[nGrps] = hybrid_share;
        pkLens[nGrps] = hybridLen;
        nGrps++;
        for (DInt32 oi = 0; oi < nOther; ++oi)
        {
            grps[nGrps] = otherPq[oi];
            pks[nGrps] = NULL;
            pkLens[nGrps] = 0;
            nGrps++;
        }
        grps[nGrps] = DTLS13_GRP_X25519;
        pks[nGrps] = x25519_pk;
        pkLens[nGrps] = 32;
        nGrps++;
        grps[nGrps] = DTLS13_GRP_SECP256R1;
        pks[nGrps] = p256_point;
        pkLens[nGrps] = 65;
        nGrps++;
        bodyLen =
            DTLS13Wire::BuildClientHelloBodyN(client_random, useSuites, useNSuites, grps, pks, pkLens, nGrps, useSigs,
                                              useNSigs, out + 4, outCap - 4, sni, sniLen, useExtra, useExtraLen);
    }
    else if (grease)
    {
        DUInt16 grps[3] = { gGrp, DTLS13_GRP_X25519, DTLS13_GRP_SECP256R1 };
        const DByte* pks[3] = { kGreaseShareByte, x25519_pk, p256_point };
        DInt32 pkLens[3] = { 1, 32, 65 };
        bodyLen = DTLS13Wire::BuildClientHelloBodyN(client_random, useSuites, useNSuites, grps, pks, pkLens, 3, useSigs,
                                                    useNSigs, out + 4, outCap - 4, sni, sniLen, useExtra, useExtraLen);
    }
    else
    {
        bodyLen = DTLS13Wire::BuildClientHelloBody2(client_random, useSuites, useNSuites, DTLS13_GRP_X25519, x25519_pk,
                                                    32, DTLS13_GRP_SECP256R1, p256_point, 65, useSigs, useNSigs,
                                                    out + 4, outCap - 4, sni, sniLen, useExtra, useExtraLen);
    }
    if (bodyLen <= 0) return -1;
    DTLS13Wire::BuildHsHeader(DTLS13_HS_CLIENT_HELLO, bodyLen, out);
    return 4 + bodyLen;
}

DInt32 DTLS13Client::BuildClientHelloProfiled(DInt32 profile, const DByte x25519_sk[32], const DByte p256_sk[32],
                                              const DByte client_random[32], DByte* out, DInt32 outCap, const char* sni,
                                              const DByte* alpn_ext, DInt32 alpn_len, const DByte* tail_exts,
                                              DInt32 tail_len, const DByte* hybrid_share)
{
    if (x25519_sk == NULL || p256_sk == NULL || client_random == NULL || out == NULL || outCap < 64) return -1;
    if (alpn_len < 0 || (alpn_len > 0 && alpn_ext == NULL)) return -1;
    if (tail_len < 0 || (tail_len > 0 && tail_exts == NULL)) return -1;

    if (profile != DTLS13_FP_CHROME_131 && profile != DTLS13_FP_SAFARI_18 && profile != DTLS13_FP_FIREFOX_133)
    {
        if (alpn_len > 0 && tail_len > 0)
        {
            if (alpn_len > 256 || tail_len > 8192) return -1;
            DByte combined[8448];
            DStdLib::memcpy(combined, alpn_ext, (DSizeT)alpn_len);
            DStdLib::memcpy(combined + alpn_len, tail_exts, (DSizeT)tail_len);
            return BuildClientHelloAny(x25519_sk, p256_sk, client_random, out, outCap, sni, combined,
                                       alpn_len + tail_len, NULL, 0, hybrid_share);
        }
        const DByte* ext = (alpn_len > 0) ? alpn_ext : tail_exts;
        DInt32 extL = (alpn_len > 0) ? alpn_len : tail_len;
        return BuildClientHelloAny(x25519_sk, p256_sk, client_random, out, outCap, sni, ext, extL, NULL, 0,
                                   hybrid_share);
    }

    DByte x25519_pk[32];
    DCurve25519::DerivePublicKey(x25519_sk, x25519_pk);
    DByte p256_pk64[64];
    if (!DECP256::DerivePublicKey(p256_sk, p256_pk64)) return -1;
    DByte p256_point[65];
    p256_point[0] = 0x04;
    DStdLib::memcpy(p256_point + 1, p256_pk64, 64);

    DInt32 sniLen = 0;
    if (sni != NULL)
    {
        while (sni[sniLen] != '\0' && sniLen < 255)
            sniLen++;
    }

    // 套件表（均以本端支持的 TLS 1.3 三套件打头，后附各浏览器标志性 TLS 1.2 套件列表以构成真实 JA3/JA4 形状；
    // supported_versions 仅声明 TLS 1.3 (0x0304)，因此服务端只会在 0x1301/0x1302/0x1303 中协商）
    static const DUInt16 kChromeSuites[] = { 0x2A2A, 0x1301, 0x1302, 0x1303, 0xC02B,
                                             0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8 };
    static const DUInt16 kSafariSuites[] = { 0x3A3A, 0x1301, 0x1302, 0x1303, 0xC02C,
                                             0xC02B, 0xCCA9, 0xC030, 0xC02F, 0xCCA8 };
    static const DUInt16 kFirefoxSuites[] = { 0x1301, 0x1303, 0x1302, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8, 0xC02C, 0xC030 };

    static const DUInt16 kChromeSigs[] = { DTLS13_SIG_ECDSA_SECP256R1_SHA256,
                                           DTLS13_SIG_RSA_PSS_RSAE_SHA256,
                                           DTLS13_SIG_ECDSA_SECP384R1_SHA384,
                                           DTLS13_SIG_RSA_PSS_RSAE_SHA384,
                                           DTLS13_SIG_RSA_PSS_RSAE_SHA512,
                                           DTLS13_SIG_ECDSA_SECP521R1_SHA512,
                                           DTLS13_SIG_ED25519 };
    static const DUInt16 kSafariSigs[] = { DTLS13_SIG_ECDSA_SECP256R1_SHA256,
                                           DTLS13_SIG_RSA_PSS_RSAE_SHA256,
                                           DTLS13_SIG_ECDSA_SECP384R1_SHA384,
                                           DTLS13_SIG_RSA_PSS_RSAE_SHA384,
                                           DTLS13_SIG_ECDSA_SECP521R1_SHA512,
                                           DTLS13_SIG_RSA_PSS_RSAE_SHA512,
                                           DTLS13_SIG_ED25519 };
    static const DUInt16 kFirefoxSigs[] = { DTLS13_SIG_ECDSA_SECP256R1_SHA256,
                                            DTLS13_SIG_ECDSA_SECP384R1_SHA384,
                                            DTLS13_SIG_ECDSA_SECP521R1_SHA512,
                                            DTLS13_SIG_RSA_PSS_RSAE_SHA256,
                                            DTLS13_SIG_RSA_PSS_RSAE_SHA384,
                                            DTLS13_SIG_RSA_PSS_RSAE_SHA512,
                                            DTLS13_SIG_ED25519 };

    const DUInt16* suites = kChromeSuites;
    DInt32 nSuites = (DInt32)(sizeof(kChromeSuites) / sizeof(kChromeSuites[0]));
    const DUInt16* sigs = kChromeSigs;
    DInt32 nSigs = (DInt32)(sizeof(kChromeSigs) / sizeof(kChromeSigs[0]));
    if (profile == DTLS13_FP_SAFARI_18)
    {
        suites = kSafariSuites;
        nSuites = (DInt32)(sizeof(kSafariSuites) / sizeof(kSafariSuites[0]));
        sigs = kSafariSigs;
        nSigs = (DInt32)(sizeof(kSafariSigs) / sizeof(kSafariSigs[0]));
    }
    else if (profile == DTLS13_FP_FIREFOX_133)
    {
        suites = kFirefoxSuites;
        nSuites = (DInt32)(sizeof(kFirefoxSuites) / sizeof(kFirefoxSuites[0]));
        sigs = kFirefoxSigs;
        nSigs = (DInt32)(sizeof(kFirefoxSigs) / sizeof(kFirefoxSigs[0]));
    }

    DByte* p = out + 4;
    DByte* end = out + outCap;
    auto hasSpace = [&](DInt32 need) -> DBool { return (need >= 0 && (end - p) >= need); };
    auto writeU8 = [&](DByte v) { *p++ = v; };
    auto writeU16 = [&](DUInt16 v)
    {
        *p++ = (DByte)((v >> 8) & 0xFF);
        *p++ = (DByte)(v & 0xFF);
    };
    auto writeExtRaw = [&](DUInt16 extType, const DByte* data, DInt32 len) -> DBool
    {
        if (!hasSpace(4 + len)) return false;
        writeU16(extType);
        writeU16((DUInt16)len);
        if (len > 0 && data)
        {
            DStdLib::memcpy(p, data, (DSizeT)len);
            p += len;
        }
        return true;
    };

    // 1) legacy_version(2) + random(32) + 32B middlebox-compat legacy_session_id(33) + ciphers + compression
    if (!hasSpace(2 + 32 + 1 + 32 + 2 + 2 * nSuites + 2 + 2)) return -1;
    writeU16(0x0303);
    DStdLib::memcpy(p, client_random, 32);
    p += 32;
    writeU8(32);
    for (DInt32 i = 0; i < 32; ++i)
        writeU8((DByte)(client_random[i] ^ (DByte)(0x5A + (i * 7))));
    writeU16((DUInt16)(2 * nSuites));
    for (DInt32 i = 0; i < nSuites; ++i)
        writeU16(suites[i]);
    writeU8(1);
    writeU8(0);

    DByte* extLenPos = p;
    p += 2;
    DByte* extStart = p;

    auto writeSni = [&]() -> DBool
    {
        if (sniLen <= 0) return true;
        if (!hasSpace(9 + sniLen)) return false;
        writeU16(0x0000);
        writeU16((DUInt16)(5 + sniLen));
        writeU16((DUInt16)(3 + sniLen));
        writeU8(0);
        writeU16((DUInt16)sniLen);
        DStdLib::memcpy(p, sni, (DSizeT)sniLen);
        p += sniLen;
        return true;
    };
    auto writeSupportedGroups = [&](DBool withGrease, DUInt16 greaseVal, DBool includeP521) -> DBool
    {
        DUInt16 grps[8];
        DInt32 ng = 0;
        if (withGrease) grps[ng++] = greaseVal;
        if (hybrid_share != NULL) grps[ng++] = DTLS13_GRP_X25519_MLKEM768;
        grps[ng++] = DTLS13_GRP_X25519;
        grps[ng++] = DTLS13_GRP_SECP256R1;
        grps[ng++] = 0x0018;  // secp384r1
        if (includeP521) grps[ng++] = 0x0019;
        if (!hasSpace(6 + 2 * ng)) return false;
        writeU16(DTLS13_EXT_SUPPORTED_GROUPS);
        writeU16((DUInt16)(2 + 2 * ng));
        writeU16((DUInt16)(2 * ng));
        for (DInt32 i = 0; i < ng; ++i)
            writeU16(grps[i]);
        return true;
    };
    auto writeSigAlgs = [&]() -> DBool
    {
        if (!hasSpace(6 + 2 * nSigs)) return false;
        writeU16(DTLS13_EXT_SIGNATURE_ALGORITHMS);
        writeU16((DUInt16)(2 + 2 * nSigs));
        writeU16((DUInt16)(2 * nSigs));
        for (DInt32 i = 0; i < nSigs; ++i)
            writeU16(sigs[i]);
        return true;
    };
    auto writeKeyShare = [&](DBool withGrease, DUInt16 greaseVal) -> DBool
    {
        DInt32 entriesLen = 0;
        if (withGrease) entriesLen += 2 + 2 + 1;
        if (hybrid_share != NULL) entriesLen += 2 + 2 + DTLS13_HYBRID_CLIENT_SHARE_SIZE;
        entriesLen += (2 + 2 + 32) + (2 + 2 + 65);
        if (!hasSpace(6 + entriesLen)) return false;
        writeU16(DTLS13_EXT_KEY_SHARE);
        writeU16((DUInt16)(2 + entriesLen));
        writeU16((DUInt16)entriesLen);
        if (withGrease)
        {
            writeU16(greaseVal);
            writeU16(1);
            writeU8(0x00);
        }
        if (hybrid_share != NULL)
        {
            writeU16(DTLS13_GRP_X25519_MLKEM768);
            writeU16((DUInt16)DTLS13_HYBRID_CLIENT_SHARE_SIZE);
            DStdLib::memcpy(p, hybrid_share, DTLS13_HYBRID_CLIENT_SHARE_SIZE);
            p += DTLS13_HYBRID_CLIENT_SHARE_SIZE;
        }
        writeU16(DTLS13_GRP_X25519);
        writeU16(32);
        DStdLib::memcpy(p, x25519_pk, 32);
        p += 32;
        writeU16(DTLS13_GRP_SECP256R1);
        writeU16(65);
        DStdLib::memcpy(p, p256_point, 65);
        p += 65;
        return true;
    };
    auto writeSupportedVersions = [&](DBool withGrease, DUInt16 greaseVal) -> DBool
    {
        DInt32 listLen = withGrease ? 4 : 2;
        if (!hasSpace(5 + listLen)) return false;
        writeU16(DTLS13_EXT_SUPPORTED_VERSIONS);
        writeU16((DUInt16)(1 + listLen));
        writeU8((DByte)listLen);
        if (withGrease) writeU16(greaseVal);
        writeU16(0x0304);  // TLS 1.3 only
        return true;
    };
    auto writeAlpn = [&]() -> DBool
    {
        if (alpn_len <= 0 || alpn_ext == NULL) return true;
        if (!hasSpace(alpn_len)) return false;
        DStdLib::memcpy(p, alpn_ext, (DSizeT)alpn_len);
        p += alpn_len;
        return true;
    };

    const DByte kRenegInfo[1] = { 0x00 };
    const DByte kEcPointFmt[2] = { 0x01, 0x00 };
    const DByte kStatusReq[5] = { 0x01, 0x00, 0x00, 0x00, 0x00 };
    const DByte kPskModes[2] = { 0x01, 0x01 };
    const DByte kGreaseByte[1] = { 0x00 };
    const DByte kRecSizeLimit[2] = { 0x40, 0x01 };

    DBool extOk = true;
    if (profile == DTLS13_FP_CHROME_131)
    {
        extOk = writeExtRaw(0x4A4A, NULL, 0) &&               // leading GREASE
                writeSni() &&                                 // 0: server_name
                writeExtRaw(0x0017, NULL, 0) &&               // 23: extended_master_secret
                writeExtRaw(0xFF01, kRenegInfo, 1) &&         // 65281: renegotiation_info
                writeSupportedGroups(true, 0x1A1A, false) &&  // 10: supported_groups
                writeExtRaw(0x000B, kEcPointFmt, 2) &&        // 11: ec_point_formats
                writeExtRaw(0x0023, NULL, 0) &&               // 35: session_ticket
                writeAlpn() &&                                // 16: ALPN
                writeExtRaw(0x0005, kStatusReq, 5) &&         // 5: status_request
                writeSigAlgs() &&                             // 13: signature_algorithms
                writeExtRaw(0x0012, NULL, 0) &&               // 18: signed_certificate_timestamp
                writeKeyShare(true, 0x1A1A) &&                // 51: key_share
                writeExtRaw(0x002D, kPskModes, 2) &&          // 45: psk_key_exchange_modes
                writeSupportedVersions(true, 0x9A9A) &&       // 43: supported_versions
                writeExtRaw(0x6A6A, kGreaseByte, 1);          // trailing GREASE
    }
    else if (profile == DTLS13_FP_SAFARI_18)
    {
        extOk = writeExtRaw(0x5A5A, NULL, 0) &&              // leading GREASE
                writeSni() &&                                // 0: server_name
                writeExtRaw(0x0017, NULL, 0) &&              // 23: extended_master_secret
                writeExtRaw(0xFF01, kRenegInfo, 1) &&        // 65281: renegotiation_info
                writeSupportedGroups(true, 0x2A2A, true) &&  // 10: supported_groups (+P521)
                writeExtRaw(0x000B, kEcPointFmt, 2) &&       // 11: ec_point_formats
                writeAlpn() &&                               // 16: ALPN
                writeExtRaw(0x0005, kStatusReq, 5) &&        // 5: status_request
                writeSigAlgs() &&                            // 13: signature_algorithms
                writeExtRaw(0x0012, NULL, 0) &&              // 18: signed_certificate_timestamp
                writeKeyShare(true, 0x2A2A) &&               // 51: key_share
                writeExtRaw(0x002D, kPskModes, 2) &&         // 45: psk_key_exchange_modes
                writeSupportedVersions(true, 0x7A7A) &&      // 43: supported_versions
                writeExtRaw(0xBABA, kGreaseByte, 1);         // trailing GREASE
    }
    else  // DTLS13_FP_FIREFOX_133 (无 GREASE，独特扩展顺序 + record_size_limit)
    {
        extOk = writeSni() &&                            // 0: server_name
                writeExtRaw(0x0017, NULL, 0) &&          // 23: extended_master_secret
                writeExtRaw(0xFF01, kRenegInfo, 1) &&    // 65281: renegotiation_info
                writeSupportedGroups(false, 0, true) &&  // 10: supported_groups
                writeExtRaw(0x000B, kEcPointFmt, 2) &&   // 11: ec_point_formats
                writeExtRaw(0x0023, NULL, 0) &&          // 35: session_ticket
                writeAlpn() &&                           // 16: ALPN
                writeExtRaw(0x0005, kStatusReq, 5) &&    // 5: status_request
                writeKeyShare(false, 0) &&               // 51: key_share
                writeSupportedVersions(false, 0) &&      // 43: supported_versions
                writeSigAlgs() &&                        // 13: signature_algorithms
                writeExtRaw(0x002D, kPskModes, 2) &&     // 45: psk_key_exchange_modes
                writeExtRaw(0x001C, kRecSizeLimit, 2);   // 28: record_size_limit
    }
    if (!extOk) return -1;

    if (tail_len > 0 && tail_exts != NULL)
    {
        if (!hasSpace(tail_len)) return -1;
        DStdLib::memcpy(p, tail_exts, (DSizeT)tail_len);
        p += tail_len;
    }

    DInt32 extTotal = (DInt32)(p - extStart);
    if (extTotal > 65535) return -1;
    extLenPos[0] = (DByte)((extTotal >> 8) & 0xFF);
    extLenPos[1] = (DByte)(extTotal & 0xFF);

    DInt32 bodyLen = (DInt32)(p - (out + 4));
    DTLS13Wire::BuildHsHeader(DTLS13_HS_CLIENT_HELLO, bodyLen, out);
    return 4 + bodyLen;
}

DBool DTLS13Client::ProcessServerHelloAny(const DByte* ch_msg, DInt32 ch_msg_len, const DByte* sh_msg,
                                          DInt32 sh_msg_len, const DByte x25519_sk[32], const DByte p256_sk[32],
                                          DUInt16* negotiated_cs_out, DInt32* hash_len_out, DInt32* key_len_out,
                                          DByte handshake_secret[48], DByte client_hs_ts[48], DByte server_hs_ts[48],
                                          DByte client_hs_key[32], DByte client_hs_iv[12], DByte server_hs_key[32],
                                          DByte server_hs_iv[12], const DByte* psk, DInt32 pskLen,
                                          const DByte* mlkem_dk, const DByte* p384_sk, DInt32 mlkem_dk_len,
                                          const DByte* sm2_sk)
{
    if (!ch_msg || !sh_msg || ch_msg_len < 4 || sh_msg_len < 4) return false;
    if (!x25519_sk || !p256_sk) return false;
    if (!negotiated_cs_out || !hash_len_out || !key_len_out) return false;
    if (!handshake_secret || !client_hs_ts || !server_hs_ts) return false;
    if (!client_hs_key || !client_hs_iv || !server_hs_key || !server_hs_iv) return false;
    if (pskLen < 0 || (pskLen > 0 && psk == NULL)) return false;
    if (psk != NULL && pskLen <= 0) psk = NULL;

    // Parse SH header
    DByte sh_type;
    DInt32 sh_body_len;
    if (!DTLS13Wire::ParseHsHeader(sh_msg, sh_msg_len, &sh_type, &sh_body_len)) return false;
    if (sh_type != DTLS13_HS_SERVER_HELLO) return false;
    if (4 + sh_body_len > sh_msg_len) return false;

    DByte server_random[32];
    DUInt16 selected_cs = 0;
    DUInt16 selected_grp = 0;
    DByte server_pk[DTLS13_MAX_SERVER_SHARE];
    DInt32 server_pk_len = 0;
    DUInt16 negotiated_ver = 0;
    if (!DTLS13Wire::ParseServerHelloBody(sh_msg + 4, sh_body_len, server_random, &selected_cs, &selected_grp,
                                          server_pk, (DInt32)sizeof(server_pk), &server_pk_len, &negotiated_ver))
    {
        return false;
    }

    if (negotiated_ver != 0x0304) return false;

    DInt32 hash_len, key_len;
    DBool is_sha384;
    if (!cipher_info(selected_cs, &hash_len, &key_len, &is_sha384)) return false;
    if (psk != NULL && pskLen != hash_len) return false;  // 恢复 PSK 与所选套件哈希族不符 (RFC 8446 §4.2.11)

    // ECDH / PQ Hybrid — branch on the group the server selected.
    // OpenSSL 3.5 hybrid shared secrets: 64B (X25519MLKEM768 / SecP256r1MLKEM768),
    // 80B (SecP384r1MLKEM1024), 32B (X25519 / secp256r1).
    DByte dhe[DTLS13_HYBRID_MAX_SHARED_SIZE];
    DInt32 dheLen = 32;
    if (selected_grp == DTLS13_GRP_X25519_MLKEM768)
    {
        if (mlkem_dk == NULL) return false;
        if (mlkem_dk_len > 0 && mlkem_dk_len != DMLKEM768_DK_SIZE) return false;
        if (server_pk_len != DTLS13_HYBRID_SERVER_SHARE_SIZE) return false;
        if (!DTLS13Hybrid::ClientProcess(server_pk, x25519_sk, mlkem_dk, dhe)) return false;
        dheLen = DTLS13_HYBRID_SHARED_SIZE;
    }
    else if (selected_grp == DTLS13_GRP_SECP256R1_MLKEM768)
    {
        if (mlkem_dk == NULL) return false;
        if (mlkem_dk_len > 0 && mlkem_dk_len != DMLKEM768_DK_SIZE) return false;
        if (server_pk_len != DTLS13_HYBRID_P256_MLKEM768_SERVER_SHARE_SIZE) return false;
        if (!DTLS13Hybrid::ClientProcess_P256_MLKEM768(server_pk, p256_sk, mlkem_dk, dhe)) return false;
        dheLen = DTLS13_HYBRID_P256_MLKEM768_SHARED_SIZE;
    }
    else if (selected_grp == DTLS13_GRP_X25519)
    {
        if (server_pk_len != 32) return false;
        if (!DCurve25519::ComputeShared(x25519_sk, server_pk, dhe)) return false;
    }
    else if (selected_grp == DTLS13_GRP_SECP256R1)
    {
        // Server share is an uncompressed point: 0x04 || X(32) || Y(32) = 65.
        if (server_pk_len != 65 || server_pk[0] != 0x04) return false;
        if (!DECP256::ECDH(p256_sk, server_pk + 1, dhe)) return false;
    }
    else
    {
        return false;
    }

    DBool ok = false;
    if (is_sha384)
    {
        // SHA-384 path (AES-256-GCM-SHA384)
        DByte early[48];
        DTLS13KS::EarlySecret_SHA384(psk, psk ? pskLen : 0, early);
        DTLS13KS::HandshakeSecret_SHA384(early, dhe, dheLen, handshake_secret);
        DSecureZero(dhe, sizeof(dhe));
        DSecureZero(early, sizeof(early));

        DByte tHash[48];
        sha384_be_concat(ch_msg, ch_msg_len, sh_msg, sh_msg_len, tHash);

        ok = DTLS13KS::DeriveSecret_SHA384(handshake_secret, "c hs traffic", tHash, 48, client_hs_ts) &&
             DTLS13KS::DeriveSecret_SHA384(handshake_secret, "s hs traffic", tHash, 48, server_hs_ts) &&
             DTLS13KS::TrafficKeyIV_SHA384(client_hs_ts, key_len, client_hs_key, client_hs_iv) &&
             DTLS13KS::TrafficKeyIV_SHA384(server_hs_ts, key_len, server_hs_key, server_hs_iv);
        DSecureZero(tHash, sizeof(tHash));
    }
    else
    {
        // SHA-256 path (AES-128-GCM-SHA256 or CHACHA20-POLY1305-SHA256)
        DByte early[32];
        DTLS13KS::EarlySecret_SHA256(psk, psk ? pskLen : 0, early);
        DTLS13KS::HandshakeSecret_SHA256(early, dhe, dheLen, handshake_secret);
        DSecureZero(dhe, sizeof(dhe));
        DSecureZero(early, sizeof(early));

        DByte tHash[32];
        sha256_be_concat(ch_msg, ch_msg_len, sh_msg, sh_msg_len, tHash);

        ok = DTLS13KS::DeriveSecret_SHA256(handshake_secret, "c hs traffic", tHash, 32, client_hs_ts) &&
             DTLS13KS::DeriveSecret_SHA256(handshake_secret, "s hs traffic", tHash, 32, server_hs_ts) &&
             DTLS13KS::TrafficKeyIV_SHA256(client_hs_ts, key_len, client_hs_key, client_hs_iv) &&
             DTLS13KS::TrafficKeyIV_SHA256(server_hs_ts, key_len, server_hs_key, server_hs_iv);
        DSecureZero(tHash, sizeof(tHash));
    }
    if (!ok)
    {
        DSecureZero(handshake_secret, 48);
        DSecureZero(client_hs_ts, 48);
        DSecureZero(server_hs_ts, 48);
        DSecureZero(client_hs_key, 32);
        DSecureZero(client_hs_iv, 12);
        DSecureZero(server_hs_key, 32);
        DSecureZero(server_hs_iv, 12);
        return false;
    }

    *negotiated_cs_out = selected_cs;
    *hash_len_out = hash_len;
    *key_len_out = key_len;
    return true;
}

DBool DTLS13Client::DeriveAppKeysAny(DUInt16 negotiated_cs, const DByte* handshake_secret,
                                     const DByte* transcript_hash_through_sf, DByte master_secret[48],
                                     DByte client_app_ts[48], DByte server_app_ts[48], DByte client_app_key[32],
                                     DByte client_app_iv[12], DByte server_app_key[32], DByte server_app_iv[12])
{
    if (!handshake_secret || !transcript_hash_through_sf) return false;
    if (!master_secret || !client_app_ts || !server_app_ts) return false;
    if (!client_app_key || !client_app_iv || !server_app_key || !server_app_iv) return false;

    DInt32 hash_len, key_len;
    DBool is_sha384;
    if (!cipher_info(negotiated_cs, &hash_len, &key_len, &is_sha384)) return false;

    DBool ok = false;
    if (is_sha384)
    {
        DTLS13KS::MasterSecret_SHA384(handshake_secret, master_secret);
        ok = DTLS13KS::DeriveSecret_SHA384(master_secret, "c ap traffic", transcript_hash_through_sf, 48,
                                           client_app_ts) &&
             DTLS13KS::DeriveSecret_SHA384(master_secret, "s ap traffic", transcript_hash_through_sf, 48,
                                           server_app_ts) &&
             DTLS13KS::TrafficKeyIV_SHA384(client_app_ts, key_len, client_app_key, client_app_iv) &&
             DTLS13KS::TrafficKeyIV_SHA384(server_app_ts, key_len, server_app_key, server_app_iv);
    }
    else
    {
        DTLS13KS::MasterSecret_SHA256(handshake_secret, master_secret);
        ok = DTLS13KS::DeriveSecret_SHA256(master_secret, "c ap traffic", transcript_hash_through_sf, 32,
                                           client_app_ts) &&
             DTLS13KS::DeriveSecret_SHA256(master_secret, "s ap traffic", transcript_hash_through_sf, 32,
                                           server_app_ts) &&
             DTLS13KS::TrafficKeyIV_SHA256(client_app_ts, key_len, client_app_key, client_app_iv) &&
             DTLS13KS::TrafficKeyIV_SHA256(server_app_ts, key_len, server_app_key, server_app_iv);
    }
    if (!ok)
    {
        DSecureZero(master_secret, 48);
        DSecureZero(client_app_ts, 48);
        DSecureZero(server_app_ts, 48);
        DSecureZero(client_app_key, 32);
        DSecureZero(client_app_iv, 12);
        DSecureZero(server_app_key, 32);
        DSecureZero(server_app_iv, 12);
        return false;
    }
    return true;
}


////////////////////////////////////////////////////////////////
// DTLS13ClientHandshake — RFC 8446 §4 client flight 时序状态机 (sans-IO)
////////////////////////////////////////////////////////////////

DTLS13ClientHandshake::DTLS13ClientHandshake()
    : m_state(DTLS13_HSST_START), m_certRequested(false)
{
}

DTLS13ClientHandshake::DTLS13ClientHandshake(DTLS13ClientHandshake&& other) noexcept
    : m_state(other.m_state), m_certRequested(other.m_certRequested)
{
    other.m_state = DTLS13_HSST_START;
    other.m_certRequested = false;
}

DTLS13ClientHandshake& DTLS13ClientHandshake::operator=(DTLS13ClientHandshake&& other) noexcept
{
    if (this != &other)
    {
        m_state = other.m_state;
        m_certRequested = other.m_certRequested;
        other.m_state = DTLS13_HSST_START;
        other.m_certRequested = false;
    }
    return *this;
}

DVoid DTLS13ClientHandshake::Swap(DTLS13ClientHandshake& other) noexcept
{
    DTLS13HsState tmpState = m_state;
    m_state = other.m_state;
    other.m_state = tmpState;

    DBool tmpCert = m_certRequested;
    m_certRequested = other.m_certRequested;
    other.m_certRequested = tmpCert;
}

DVoid DTLS13ClientHandshake::ClientHelloSent()
{
    if (m_state == DTLS13_HSST_START)
        m_state = DTLS13_HSST_WAIT_SERVER_HELLO;
}

DBool DTLS13ClientHandshake::OnHandshakeMsg(const DByte* msg, DInt32 len)
{
    if (msg == NULL || len < 4) { _fail(); return false; }
    DUInt8 hsType = msg[0];
    // 24-bit body 长度, 必须与 len-4 自洽。
    DUInt32 bodyLen = ((DUInt32)msg[1] << 16) | ((DUInt32)msg[2] << 8) | (DUInt32)msg[3];
    if (bodyLen != (DUInt32)(len - 4)) { _fail(); return false; }

    switch (m_state)
    {
        case DTLS13_HSST_WAIT_SERVER_HELLO:
            if (hsType != DTLS13_HS_SERVER_HELLO) { _fail(); return false; }
            m_state = DTLS13_HSST_WAIT_ENCRYPTED_EXT;
            return true;

        case DTLS13_HSST_WAIT_ENCRYPTED_EXT:
            if (hsType != DTLS13_HS_ENCRYPTED_EXTENSIONS) { _fail(); return false; }
            m_state = DTLS13_HSST_WAIT_CERT_OR_CR;
            return true;

        case DTLS13_HSST_WAIT_CERT_OR_CR:
            if (hsType == DTLS13_HS_CERTIFICATE_REQUEST)
            {
                m_certRequested = true;  // mTLS
                m_state = DTLS13_HSST_WAIT_CERT;
                return true;
            }
            if (hsType == DTLS13_HS_CERTIFICATE)
            {
                m_state = DTLS13_HSST_WAIT_CERT_VERIFY;
                return true;
            }
            _fail();
            return false;

        case DTLS13_HSST_WAIT_CERT:
            if (hsType != DTLS13_HS_CERTIFICATE) { _fail(); return false; }
            m_state = DTLS13_HSST_WAIT_CERT_VERIFY;
            return true;

        case DTLS13_HSST_WAIT_CERT_VERIFY:
            if (hsType != DTLS13_HS_CERTIFICATE_VERIFY) { _fail(); return false; }
            m_state = DTLS13_HSST_WAIT_FINISHED;
            return true;

        case DTLS13_HSST_WAIT_FINISHED:
            if (hsType != DTLS13_HS_FINISHED) { _fail(); return false; }
            m_state = DTLS13_HSST_WAIT_CLIENT_FINISHED;
            return true;

        default:
            // START (未发 CH) / WAIT_CLIENT_FINISHED / CONNECTED / FAILED — 此刻不该收握手消息。
            _fail();
            return false;
    }
}

DBool DTLS13ClientHandshake::ClientFinishedSent()
{
    if (m_state != DTLS13_HSST_WAIT_CLIENT_FINISHED) { _fail(); return false; }
    m_state = DTLS13_HSST_CONNECTED;
    return true;
}
