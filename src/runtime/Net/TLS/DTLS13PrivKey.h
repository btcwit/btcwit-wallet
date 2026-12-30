//
//  DTLS13PrivKey.h
//
//  TLS 用的私钥容器 + PEM/DER 解析 (R1.5, 2026-09). 客户端 mTLS (CertificateVerify 签名) 与以后的
//  HTTPS 服务端 (DHttpServer 接 TLS 时装服务端私钥) 共用, 所以放 Net/TLS 而不是 Client.
//
//  认的格式 (全部无口令; 加密的 "ENCRYPTED PRIVATE KEY" 一律拒):
//    PEM  "-----BEGIN PRIVATE KEY-----"      PKCS#8 PrivateKeyInfo (RFC 5958): RSA / EC P-256 / EC P-384 / Ed25519
//         "-----BEGIN RSA PRIVATE KEY-----"  PKCS#1 RSAPrivateKey (RFC 8017 A.1.2)
//         "-----BEGIN EC PRIVATE KEY-----"   SEC1 ECPrivateKey (RFC 5915), 曲线由 parameters [0] 给
//         同一文件里可以先放 CERTIFICATE 再放私钥 (curl -E 单文件形态), 解析只看第一个私钥块.
//    DER  三种结构自动识别 (看 SEQUENCE 第二项的 tag: SEQUENCE=PKCS#8, INTEGER=PKCS#1, OCTET STRING=SEC1).
//
//  解析器是手写 DER 游标 (不建节点树, 零分配) + Codec/Serialize/DPEM 的 base64.
//  大整数按大端字节存 (去前导零), RSA 上限 4096 位; EC 标量左补零到曲线定长.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

enum DTLS13PrivKeyAlg
{
    DTLS13_PK_NONE = 0,
    DTLS13_PK_RSA = 1,      // rsaEncryption 1.2.840.113549.1.1.1
    DTLS13_PK_EC_P256 = 2,  // id-ecPublicKey + prime256v1 1.2.840.10045.3.1.7
    DTLS13_PK_EC_P384 = 3,  // id-ecPublicKey + secp384r1 1.3.132.0.34
    DTLS13_PK_ED25519 = 4,  // id-Ed25519 1.3.101.112
};

#define DTLS13_PK_RSA_MAX 512  // 4096 位模数
#define DTLS13_PK_RSA_PRIME_MAX 256

struct DAPI DTLS13PrivKey
{
    DInt32 alg;  // DTLS13PrivKeyAlg

    // ---- RSA (大端, 去前导零). n / e / d 必有; p q dp dq qinv 来自 PKCS#1, 没有则长度 0 ----
    DByte rsa_n[DTLS13_PK_RSA_MAX];
    DInt32 rsa_n_len;
    DByte rsa_e[8];
    DInt32 rsa_e_len;
    DByte rsa_d[DTLS13_PK_RSA_MAX];
    DInt32 rsa_d_len;
    DByte rsa_p[DTLS13_PK_RSA_PRIME_MAX];
    DInt32 rsa_p_len;
    DByte rsa_q[DTLS13_PK_RSA_PRIME_MAX];
    DInt32 rsa_q_len;
    DByte rsa_dp[DTLS13_PK_RSA_PRIME_MAX];
    DInt32 rsa_dp_len;
    DByte rsa_dq[DTLS13_PK_RSA_PRIME_MAX];
    DInt32 rsa_dq_len;
    DByte rsa_qinv[DTLS13_PK_RSA_PRIME_MAX];
    DInt32 rsa_qinv_len;

    // ---- EC: 标量 d (P-256 前 32 字节 / P-384 前 48 字节, 左补零) + 公钥 X||Y (无 0x04; 文件没带就由 d 派生) ----
    DByte ec_d[48];
    DByte ec_pub[96];

    // ---- Ed25519: seed + 64 字节签名钥 (seed||pub) + 公钥 ----
    DByte ed_seed[32];
    DByte ed_priv[64];
    DByte ed_pub[32];

    DTLS13PrivKey();
    ~DTLS13PrivKey();
    DTLS13PrivKey(const DTLS13PrivKey& other);
    DTLS13PrivKey& operator=(const DTLS13PrivKey& other);
    DTLS13PrivKey(DTLS13PrivKey&& other) noexcept;
    DTLS13PrivKey& operator=(DTLS13PrivKey&& other) noexcept;
    DVoid Swap(DTLS13PrivKey& other) noexcept;
    DVoid Clear();
    DBool IsValid() const
    {
        return alg != DTLS13_PK_NONE;
    }
    DInt32 EcScalarLen() const
    {
        return alg == DTLS13_PK_EC_P256 ? 32 : (alg == DTLS13_PK_EC_P384 ? 48 : 0);
    }

    // ---- 解析 (失败一律返 false 且 out 清空) ----
    // 自动识别 PEM (含 "-----BEGIN") 或 DER.
    static DBool Parse(const DByte* data, DInt32 len, DTLS13PrivKey* out);
    // PEM: 找第一个 PRIVATE KEY / RSA PRIVATE KEY / EC PRIVATE KEY 块 (可跳过前面的 CERTIFICATE 块).
    static DBool ParsePEM(const DChar* pem, DInt32 pemLen, DTLS13PrivKey* out);
    // DER: PKCS#8 / PKCS#1 / SEC1 自动识别.
    static DBool ParseDER(const DByte* der, DInt32 len, DTLS13PrivKey* out);
    static DBool ParsePKCS8(const DByte* der, DInt32 len, DTLS13PrivKey* out);
    static DBool ParsePKCS1RSA(const DByte* der, DInt32 len, DTLS13PrivKey* out);
    // curveHint: SEC1 里没有 parameters [0] 时 (PKCS#8 内嵌形态) 用它; DTLS13_PK_NONE = 必须自带.
    static DBool ParseSEC1EC(const DByte* der, DInt32 len, DTLS13PrivKey* out, DInt32 curveHint = DTLS13_PK_NONE);

    // ---- 编码 (测试往返 / 生成密钥落盘用; 返写入字节数, -1 失败) ----
    // PKCS#1: 缺 CRT 分量 (p/q/dp/dq/qinv) 时对应 INTEGER 写 0 —— 只保证本模块能读回, OpenSSL 不认这种.
    static DInt32 EncodePKCS1RSA(const DTLS13PrivKey& key, DByte* out, DInt32 outCap);
    // SEC1 (带 parameters [0] 曲线 OID + publicKey [1]).
    static DInt32 EncodeSEC1EC(const DTLS13PrivKey& key, DByte* out, DInt32 outCap);
    // PKCS#8: RSA 包 PKCS#1; EC 包不带 parameters 的 SEC1 (曲线在外层 AlgorithmIdentifier); Ed25519 包 OCTET STRING seed.
    static DInt32 EncodePKCS8(const DTLS13PrivKey& key, DByte* out, DInt32 outCap);

    // ---- TLS 1.3 SignatureScheme (RFC 8446 §4.2.3) 选择与签名 —— 客户端 CertificateVerify / 以后的服务端共用 ----
    // 从对端 signature_algorithms 列表 (2 字节大端 × nSig, 对端优先序) 里挑第一个本钥能签的; 0 = 一个都不配.
    //   RSA → rsa_pss_rsae_sha256/384/512 (0x0804/0x0805/0x0806); P-256 → 0x0403; P-384 → 0x0503; Ed25519 → 0x0807.
    static DUInt16 ChooseSigScheme(const DTLS13PrivKey& key, const DByte* sig_algs, DInt32 nSig);
    // 按 scheme 对 content 签名: RSA-PSS 盐长 = 哈希长, 盐取 CSPRNG; ECDSA 输出 DER (r,s), 哈希 = scheme 指定的;
    // Ed25519 64 字节. 返 false = scheme 与钥不配 / 缓冲不够 / 签名失败.
    static DBool SignTls(const DTLS13PrivKey& key, DUInt16 scheme, const DByte* content, DInt32 contentLen,
                         DByte* sig_out, DInt32 sig_cap, DInt32* sig_len_out);
};
