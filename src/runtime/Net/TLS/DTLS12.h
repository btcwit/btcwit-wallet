//
//  DTLS12.h
//
//  TLS 1.2 (RFC 5246 + RFC 5288 AES-GCM) client 原语 — 纯函数, 无网络/无协程,
//  可单测。给协程化 DAsyncSSLClient 的 TLS 1.2 握手路径用 (够到只支持 1.2 的
//  真实站点, 如 www.baidu.com — 其端点对纯 TLS 1.3 ClientHello 回
//  protocol_version alert)。
//
//  复用现成 crypto 原语:
//    PRF       ← DHMAC::HMAC_SHA256        (P_SHA256, RFC 5246 §5)
//    record    ← DAESGCM::Seal128/Open128  (AES-128-GCM, RFC 5288)
//    ECDHE     ← DECP256::DerivePublicKey/ECDH (secp256r1)
//    SKE 验签  ← DRSAPKCS1::Verify_SHA256 / DECP256::ECDSA_Verify
//    cert pub  ← DTLS13X509::Extract{RSA,EcdsaP256}PubKeyFromCert
//
//  初版只锁两条 cipher suite:
//    TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256   (0xC02F)
//    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (0xC02B)
//  named group secp256r1, signature SHA-256。其余留后续。
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

// ---- content types (同 TLS 1.3 wire, 复述以自洽) ----
#define DTLS12_CT_CCS 20
#define DTLS12_CT_ALERT 21
#define DTLS12_CT_HANDSHAKE 22
#define DTLS12_CT_APPDATA 23

// ---- handshake message types ----
#define DTLS12_HS_CLIENT_HELLO 1
#define DTLS12_HS_SERVER_HELLO 2
#define DTLS12_HS_CERTIFICATE 11
#define DTLS12_HS_SERVER_KEY_EXCHANGE 12
#define DTLS12_HS_CERTIFICATE_REQUEST 13
#define DTLS12_HS_SERVER_HELLO_DONE 14
#define DTLS12_HS_CERTIFICATE_VERIFY 15
#define DTLS12_HS_CLIENT_KEY_EXCHANGE 16
#define DTLS12_HS_FINISHED 20

// ---- cipher suites (初版支持) ----
#define DTLS12_CS_ECDHE_RSA_AES128_GCM_SHA256 0xC02F
#define DTLS12_CS_ECDHE_ECDSA_AES128_GCM_SHA256 0xC02B

// ---- 2026-09 (R2.13) 加: AES-256-GCM-SHA384 一对 (RFC 5289 §3.2; PRF / Finished 用 SHA-384) ----
#define DTLS12_CS_ECDHE_RSA_AES256_GCM_SHA384 0xC030
#define DTLS12_CS_ECDHE_ECDSA_AES256_GCM_SHA384 0xC02C
// RFC 7507: TLS_FALLBACK_SCSV (TLS 1.3 -> 1.2 回落时附带, 防降级攻击)
#define DTLS12_CS_FALLBACK_SCSV 0x5600

// ---- TLS 1.2 扩展编号 ----
#define DTLS12_EXT_ALPN 0x0010
#define DTLS12_EXT_EXTENDED_MASTER_SECRET 0x0017
#define DTLS12_EXT_RENEGOTIATION_INFO 0xFF01

// ---- PRF 哈希族 ----
#define DTLS12_PRF_SHA256 0
#define DTLS12_PRF_SHA384 1

// ---- named group / curve ----
#define DTLS12_GRP_SECP256R1 0x0017
#define DTLS12_GRP_SECP384R1 0x0018

class DAPI DTLS12
{
public:
    // ========================================================================
    // PRF (RFC 5246 §5) — TLS 1.2 用 P_SHA256.
    //   PRF(secret, label, seed) = P_SHA256(secret, label || seed)
    //   P_hash(secret, s) = HMAC(secret, A(1)||s) || HMAC(secret, A(2)||s) || ...
    //   A(0)=s, A(i)=HMAC(secret, A(i-1))
    // label 是 C 串 (不含结尾 NUL); out 写 outLen 字节。
    // ========================================================================
    static DVoid PRF_SHA256(const DByte* secret, DInt32 secretLen, const char* label, const DByte* seed,
                            DInt32 seedLen, DByte* out, DInt32 outLen);

    // master_secret = PRF(pre_master, "master secret",
    //                     client_random || server_random)[0..48]
    static DVoid DeriveMasterSecret(const DByte* preMaster, DInt32 pmLen, const DByte clientRandom[32],
                                    const DByte serverRandom[32], DByte masterSecret[48]);

    // key_block = PRF(master_secret, "key expansion",
    //                 server_random || client_random)。
    // AES_128_GCM (RFC 5288): 无 MAC key; 各 16B write_key + 4B implicit
    // write_IV(salt)。顺序 = client_key, server_key, client_iv, server_iv。
    static DVoid DeriveKeyBlockAESGCM128(const DByte masterSecret[48], const DByte clientRandom[32],
                                         const DByte serverRandom[32], DByte clientKey[16], DByte serverKey[16],
                                         DByte clientSalt[4], DByte serverSalt[4]);

    // verify_data = PRF(master_secret, finishedLabel,
    //                   SHA256(handshake_messages))[0..12]。
    //   finishedLabel = "client finished" / "server finished"。
    static DVoid ComputeFinished(const DByte masterSecret[48], const char* finishedLabel, const DByte handshakeHash[32],
                                 DByte verifyData[12]);

    // ========================================================================
    // record 层 AES-128-GCM (RFC 5288 §3)。
    //   nonce(12) = salt(4) || explicit_nonce(8); explicit_nonce 取 seq (BE)。
    //   AAD(13)   = seq(8) || type(1) || version(2) || length(2)
    //               (length = 明文长度, 不含 explicit nonce / tag)。
    // ========================================================================

    // 加密一条记录的 fragment (不含 5B record 头)。
    //   out 写 explicit_nonce(8) || ciphertext(ptLen) || tag(16)。
    //   返写入字节数 (= 8 + ptLen + 16); 失败返 -1。
    static DInt32 RecordSeal(const DByte key[16], const DByte salt[4], DUInt64 seq, DByte type, DUInt16 version,
                             const DByte* pt, DInt32 ptLen, DByte* out);

    // 解密一条记录的 fragment (in = explicit_nonce(8)||ct||tag(16))。
    //   ptCap: pt 缓冲区容量 (ctLen > ptCap 时在触碰 pt 之前返 -1)。
    //   返明文长度; 认证失败 / 长度非法 / 容量不足返 -1。
    static DInt32 RecordOpen(const DByte key[16], const DByte salt[4], DUInt64 seq, DByte type, DUInt16 version,
                             const DByte* in, DInt32 inLen, DByte* pt, DInt32 ptCap);

    // ========================================================================
    // 握手报文 build / parse (handshake message = 4B 头 type|len24 + body)。
    // ========================================================================

    // 构造 ClientHello (含 4B 握手头)。
    //   clientRandom[32]: caller 填 (CSPRNG)。
    //   host/hostLen:     SNI (NULL/0 省略)。
    //   ecPub65:          客户端 secp256r1 公钥, uncompressed 0x04||X||Y (65B),
    //                     放进 supported 的 key_share? 不 — TLS 1.2 ClientHello
    //                     不带 key_share, 客户端公钥在 ClientKeyExchange 才发。
    //                     此参数未用, 保留 NULL。
    //   out/outCap:       输出缓冲; 返写入字节数, -1 失败。
    //   suites/nSuites:   offer 的套件表 (优先序), NULL/0 = DefaultCipherSuites (R2.13)。
    //   sendFallbackScsv: true 时附带 TLS_FALLBACK_SCSV (0x5600, RFC 7507)。
    //   alpn/alpnLen:     可选单条 ALPN 协议名 (RFC 7301)。
    static DInt32 BuildClientHello(const DByte clientRandom[32], const char* host, DInt32 hostLen, DByte* out,
                                   DInt32 outCap, const DUInt16* suites = NULL, DInt32 nSuites = 0,
                                   DBool sendFallbackScsv = false, const char* alpn = NULL, DInt32 alpnLen = 0);

    // 解析 ServerHello body (不含 4B 头)。取 server_random / 选定 cipher /
    // session_id (用于后续, 这里只校验长度)。emsOut 非空时输出服务端是否回显 extended_master_secret (0x0017)。
    // 返 false = 解析失败。
    static DBool ParseServerHello(const DByte* body, DInt32 bodyLen, DByte serverRandom[32], DUInt16* cipherOut,
                                  DBool* emsOut = NULL);

    // 从 Certificate body (不含 4B 头) 取第一张 (leaf) cert DER 切片 (不拷贝)。
    //   body = u24 list_len || (u24 cert_len || cert_der)*
    static DBool ParseCertificateLeaf(const DByte* body, DInt32 bodyLen, const DByte** leafOut, DInt32* leafLenOut);

    // 解析 ECDHE ServerKeyExchange body (不含 4B 头), 取曲线参数 + 服务器
    // 临时公钥 + 签名。
    //   body: ECParameters(curve_type=named_curve(3) + named_curve u16) ||
    //         ECPoint(u8 len || point) || SignatureAndHashAlgorithm(2) ||
    //         signature(u16 len || sig)。
    //   返回: serverEcPub(指向 point 0x04||X||Y, 65B 期望), sigAlg(2B 原值),
    //         sig 切片, 以及被签名的 params 区间 [paramsStart, paramsLen)
    //         (= ECParameters||ECPoint, 供验签拼 client_random||server_random||params)。
    static DBool ParseServerKeyExchangeECDHE(const DByte* body, DInt32 bodyLen, DUInt16* namedGroupOut,
                                             const DByte** serverEcPubOut, DInt32* serverEcPubLenOut,
                                             DUInt16* sigAlgOut, const DByte** sigOut, DInt32* sigLenOut,
                                             const DByte** signedParamsOut, DInt32* signedParamsLenOut);

    // RFC 5246 CertificateRequest body. Returned slices borrow body; counts
    // are certificate types and signature pairs. Failure clears all outputs.
    static DBool ParseCertificateRequest(const DByte* body, DInt32 bodyLen, const DByte** types, DInt32* nTypes,
                                         const DByte** sigAlgs, DInt32* nSigAlgs);

    // 构造 ClientKeyExchange (含 4B 头) — ECDHE: body = u8 len || ECPoint。
    //   ecPub65: 0x04 || X || Y。
    static DInt32 BuildClientKeyExchangeECDHE(const DByte* ecPub, DInt32 ecPubLen, DByte* out, DInt32 outCap);

    // 构造 Finished (含 4B 头) — body = verify_data(12)。
    static DInt32 BuildFinished(const DByte verifyData[12], DByte* out, DInt32 outCap);

    // ========================================================================
    // 2026-09 (R2.13): 套件表 / SHA-384 PRF / AES-256-GCM 记录 / SKE 验签
    // ========================================================================

    // 套件元数据: keyLen 16|32, prf DTLS12_PRF_*, isEcdsa = 证书 / SKE 签名族是 ECDSA (否则 RSA)。未知套件 false。
    static DBool CipherInfo(DUInt16 cs, DInt32* keyLen, DInt32* prf, DBool* isEcdsa);
    // 客户端默认 offer 表 (优先序): C02B, C02F, C02C, C030。返条数。
    static DInt32 DefaultCipherSuites(DUInt16* out, DInt32 cap);

    // P_SHA384 版 PRF (RFC 5289: AES-256-GCM-SHA384 套件的 PRF / Finished 都用 SHA-384)。
    static DVoid PRF_SHA384(const DByte* secret, DInt32 secretLen, const char* label, const DByte* seed, DInt32 seedLen,
                            DByte* out, DInt32 outLen);
    static DVoid PRF(DInt32 prf, const DByte* secret, DInt32 secretLen, const char* label, const DByte* seed,
                     DInt32 seedLen, DByte* out, DInt32 outLen);
    static DVoid DeriveMasterSecretEx(DInt32 prf, const DByte* preMaster, DInt32 pmLen, const DByte clientRandom[32],
                                      const DByte serverRandom[32], DByte masterSecret[48]);
    // RFC 7627 Extended Master Secret: master_secret = PRF(pre_master, "extended master secret", session_hash)[0..48]
    static DVoid DeriveExtendedMasterSecretEx(DInt32 prf, const DByte* preMaster, DInt32 pmLen,
                                              const DByte* sessionHash, DInt32 hashLen, DByte masterSecret[48]);
    // keyLen 16|32; key_block = client_key || server_key || client_salt(4) || server_salt(4)。
    static DVoid DeriveKeyBlockAESGCM(DInt32 prf, DInt32 keyLen, const DByte masterSecret[48],
                                      const DByte clientRandom[32], const DByte serverRandom[32], DByte* clientKey,
                                      DByte* serverKey, DByte clientSalt[4], DByte serverSalt[4]);
    // handshakeHash 长 = PRF 哈希长 (SHA-256: 32 / SHA-384: 48)。
    static DVoid ComputeFinishedEx(DInt32 prf, const DByte masterSecret[48], const char* finishedLabel,
                                   const DByte* handshakeHash, DInt32 hashLen, DByte verifyData[12]);
    // 记录层 keyLen 16 (AES-128-GCM) | 32 (AES-256-GCM); 其余同 RecordSeal / RecordOpen。
    static DInt32 RecordSealEx(const DByte* key, DInt32 keyLen, const DByte salt[4], DUInt64 seq, DByte type,
                               DUInt16 version, const DByte* pt, DInt32 ptLen, DByte* out);
    static DInt32 RecordOpenEx(const DByte* key, DInt32 keyLen, const DByte salt[4], DUInt64 seq, DByte type,
                               DUInt16 version, const DByte* in, DInt32 inLen, DByte* pt, DInt32 ptCap);

    // ServerKeyExchange 签名校验 (RFC 5246 §7.4.3; 0x08xx = rsa_pss_rsae, RFC 8446 §4.2.3 说明 1.2 也可用):
    //   sigAlg = SignatureAndHashAlgorithm 2 字节原值; signedMsg = client_random || server_random || ServerECDHParams。
    //   认 rsa / ecdsa × sha256 / sha384 / sha512 与 rsa_pss_rsae_sha256 / 384 / 512; 公钥从 leaf 证书 SPKI 抠
    //   (RSA / P-256 / P-384 / P-521 都行, ECDSA 摘要按 FIPS 186-4 截断或补零)。
    static DBool VerifyServerKeyExchangeSig(DUInt16 sigAlg, const DByte* leafCert, DInt32 leafLen,
                                            const DByte* signedMsg, DInt32 signedLen, const DByte* sig, DInt32 sigLen);

    // 辅助名称查询
    static DCStr ContentTypeName(DUInt8 ct);
    static DCStr HandshakeTypeName(DUInt8 hs);
    static DCStr CipherSuiteName(DUInt16 cs);

private:
    D_DISALLOW_ALL_DEFAULT(DTLS12);
};
