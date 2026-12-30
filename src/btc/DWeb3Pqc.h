//
//  DWeb3Pqc.h —— 后量子密码敏捷层、单种子双轨确定性派生与 Hybrid .lpvault 金库信封 (Dream Web3 · Unified)
//  Created by BTCWit Contributors.
//
//  能力覆盖 (全零 CRT, 复用 Dream/DClasses/Crypt 内置 NIST FIPS 203/204/205 + RFC 9106 + RFC 8452):
//    1. 算法敏捷枚举 (DWeb3KeyScheme):
//       - 经典算法: secp256k1 ECDSA / Schnorr (BIP-340) / Ed25519
//       - 后量子签名: ML-DSA-65 (FIPS 204), SLH-DSA-SHAKE-128s (FIPS 205, 纯哈希假设)
//       - 混合双签:   Hybrid(secp256k1 ECDSA + ML-DSA-65), Hybrid(secp256k1 ECDSA + SLH-DSA-128s)
//       - 混合 KEM:   X25519 + ML-KEM-768 + CFRG X-Wing 组合器
//    2. 单种子双轨确定性派生 (SHAKE-256 域分离):
//       同一套 BIP-39 助记词 (推荐 24 词 256-bit 熵) 经域分离 SHAKE-256 确定性派生 ML-DSA-65 /
//       SLH-DSA-128s / X-Wing 密钥对, 与现有 BIP-32/44/84/86 经典链地址完全正交且 100% 可跨机恢复。
//    3. Hybrid 后量子加密备份信封 (.lpvault v1):
//       - 口令模式: Argon2id (默认 64 MiB, t=3, p=1; 解密强校验下界 >= 16 MiB 防降级) -> 确定性 X-Wing 密钥对
//         -> X25519MLKEM768 + CombineXWing -> HKDF-SHA-512 -> AES-256-GCM-SIV (全头绑定 AAD)
//         -> ML-DSA-65 或 SLH-DSA-128s 外层抗量子签名 (解包时先验签再跑 Argon2id, 防 DoS)。
//       - 公钥模式: 直接对目标设备的 X-Wing 公钥 (1216B) 封装会话密钥, 零共享口令完成冷热/跨设备加密传输。
//    4. 本地口令二次加密信封 (LPLK v1):
//       在 DSecretStore (DPAPI/Keychain) 之上提供可选 Argon2id + AES-256-GCM-SIV 二次口令加密包裹。
//
#pragma once

#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Base/DString.h"

#define DWEB3_PQC_MLDSA65_PK_SIZE 1952
#define DWEB3_PQC_MLDSA65_SIG_SIZE 3309
#define DWEB3_PQC_SLHDSA128S_PK_SIZE 32
#define DWEB3_PQC_SLHDSA128S_SIG_SIZE 7856
#define DWEB3_PQC_XWING_EK_SIZE 1216
#define DWEB3_PQC_XWING_DK_SIZE 2432
#define DWEB3_PQC_XWING_CT_SIZE 1120

enum DWeb3KeyScheme : DInt32
{
    DWEB3_SCHEME_UNKNOWN = 0,
    DWEB3_SCHEME_SECP256K1_ECDSA = 1,
    DWEB3_SCHEME_SECP256K1_SCHNORR = 2,
    DWEB3_SCHEME_ED25519 = 3,
    DWEB3_SCHEME_MLDSA65 = 4,                      // NIST FIPS 204 ML-DSA-65 (pk=1952B, sk=4032B, sig=3309B)
    DWEB3_SCHEME_SLHDSA_SHAKE128S = 5,             // NIST FIPS 205 SLH-DSA-SHAKE-128s (pk=32B, sk=64B, sig=7856B)
    DWEB3_SCHEME_HYBRID_SECP256K1_MLDSA65 = 6,     // ECDSA(65B) + ML-DSA-65(3309B) 双签
    DWEB3_SCHEME_HYBRID_SECP256K1_SLHDSA128S = 7,  // ECDSA(65B) + SLH-DSA-128s(7856B) 双签
    DWEB3_SCHEME_XWING_KEM = 8                     // X25519 + ML-KEM-768 + CFRG X-Wing (ek=1216B, dk=2432B, ct=1120B)
};

// 单轨后量子密钥对 (析构时恒定时间安全擦除私钥缓冲)
struct DAPI DWeb3PqKeyPair
{
    DWeb3KeyScheme scheme;
    DStringA derivationPath;     // 如 "m/pqc/mldsa65/0'/0"
    DBuffer publicKey;           // 原始公钥字节 (ML-DSA-65: 1952B, SLH-DSA-128s: 32B, X-Wing: 1216B)
    DBuffer secretKey;           // 原始私钥字节 (析构安全擦除)
    DStringA fingerprintHex;     // 64 位小写 hex: SHA3-256("LPQ-FP-v1" || scheme || publicKey)
    DStringA bip360PreviewAddr;  // 未来 BIP-360 P2QRH 预览地址 (witness v2 bc1z.../tb1z..., 仅供展示, 未在主网激活)

    DWeb3PqKeyPair();
    DWeb3PqKeyPair(const DWeb3PqKeyPair& other);
    DWeb3PqKeyPair& operator=(const DWeb3PqKeyPair& other);
    ~DWeb3PqKeyPair();
    DVoid WipeSecret();
};

// 一套助记词/私钥同时派生出的完整后量子身份包
struct DAPI DWeb3PqBundle
{
    DUInt32 accountIndex;
    DWeb3PqKeyPair mlDsa65;     // 日常高频后量子签名 (合约金库 / .lpvault 默认签名)
    DWeb3PqKeyPair slhDsa128s;  // 纯哈希十年级冷归档签名 (SLH-DSA-SHAKE-128s)
    DWeb3PqKeyPair xwingKem;    // X25519 + ML-KEM-768 X-Wing 混合加密通信/备份公钥对

    DWeb3PqBundle();
    DVoid WipeSecrets();
};

// .lpvault v1 封装参数
struct DAPI DWeb3VaultSealOpts
{
    DUInt32 argon2MemoryKiB;   // 默认 65536 (64 MiB); 合法范围 [16384, 524288]
    DUInt32 argon2TimeCost;    // 默认 3; 合法范围 [1, 32]
    DUInt32 argon2Lanes;       // 默认 1; 合法范围 [1, 8]
    DWeb3KeyScheme sigScheme;  // DWEB3_SCHEME_MLDSA65 (默认) 或 DWEB3_SCHEME_SLHDSA_SHAKE128S
    DBuffer signerPublicKey;   // 可选: 指定签名公钥与私钥 (若为空则自动生成一次性签名密钥并随头附带)
    DBuffer signerSecretKey;

    DWeb3VaultSealOpts();
    ~DWeb3VaultSealOpts();
};

// .lpvault v1 解包后的摘要与安全审计信息
struct DAPI DWeb3VaultOpenInfo
{
    DInt32 version;
    DStringA kemMode;            // "passphrase-derived" 或 "recipient-pk"
    DStringA sigAlg;             // "ML-DSA-65" 或 "SLH-DSA-SHAKE-128s"
    DStringA signerFingerprint;  // 签名公钥 SHA3-256 指纹
    DBool signatureVerified;
    DUInt32 argon2MemoryKiB;
    DUInt32 argon2TimeCost;
    DUInt32 argon2Lanes;

    DWeb3VaultOpenInfo();
};

// 本地口令二次加密信封配置 (包裹在 DSecretStore 之上的 Argon2id + AES-256-GCM-SIV)
struct DAPI DWeb3LocalLockOpts
{
    DUInt32 argon2MemoryKiB;  // 默认 65536 (64 MiB); 合法范围 [16384, 524288]
    DUInt32 argon2TimeCost;   // 默认 3
    DUInt32 argon2Lanes;      // 默认 1

    DWeb3LocalLockOpts();
};

class DAPI DWeb3Pqc
{
public:
    static DCStr SchemeName(DWeb3KeyScheme scheme);
    static DWeb3KeyScheme ParseScheme(DCStr name);
    static DBool IsPostQuantumScheme(DWeb3KeyScheme scheme);

    // ---- 1. 单种子双轨确定性派生 (SHAKE-256 域分离) ----
    // 将助记词 (BIP-39) 或 64 位十六进制私钥归一化为 64 字节主种子 (内部清零临时缓冲)。
    static DBool MasterSeedFromSecret(DCStr mnemonicOrPrivKey, DCStr passphrase, DByte masterSeedOut[64],
                                      DStringA* errOut = NULL);

    // 从 64 字节主种子按 (scheme, coinType, accountIndex, childIndex) 确定性派生单个 PQC 密钥对。
    static DBool DeriveKeyPair(const DByte masterSeed[64], DWeb3KeyScheme scheme, DUInt32 coinType,
                               DUInt32 accountIndex, DUInt32 childIndex, DWeb3PqKeyPair& outPair,
                               DBool testnetPreviewAddr = false);

    // 一步派生完整后量子三件套 (ML-DSA-65 + SLH-DSA-128s + X-Wing KEM)。
    static DBool DeriveBundleFromSecret(DCStr mnemonicOrPrivKey, DCStr passphrase, DUInt32 accountIndex,
                                        DWeb3PqBundle& outBundle, DBool testnetPreviewAddr = false,
                                        DStringA* errOut = NULL);

    // 计算公钥指纹 (SHA3-256) 与未来 BIP-360 预览地址 (witness v2 Bech32m)
    static DStringA ComputePublicKeyFingerprint(DWeb3KeyScheme scheme, const DByte* pubKey, DInt32 pubKeyLen);
    static DStringA ComputeBip360PreviewAddress(const DByte* pubKey, DInt32 pubKeyLen, DBool testnet = false);

    // ---- 2. 算法敏捷统一签名 / 验签 (含经典 + 后量子 Hybrid 双签) ----
    // 对任意消息 msg (带域分离 ctx) 执行签名:
    //   - DWEB3_SCHEME_SECP256K1_ECDSA: classicalSk32 须为 32B, 输出 65B (r||s||v)
    //   - DWEB3_SCHEME_MLDSA65 / DWEB3_SCHEME_SLHDSA_SHAKE128S: 使用 pqSk
    //   - DWEB3_SCHEME_HYBRID_*: 同时使用 classicalSk32 与 pqSk, 产出带魔数 "HQ" 的混合双签包
    static DBool SignUnified(DWeb3KeyScheme scheme, const DByte* classicalSk32, const DBuffer& pqSk, const DByte* msg,
                             DInt32 msgLen, const DByte* ctx, DInt32 ctxLen, DBuffer& outSig, DStringA* errOut = NULL);

    // 统一验签 (Hybrid 模式下必须经典与后量子双方全部通过才返回 true; classicalPkOrAddr 为 20B EVM 地址)
    static DBool VerifyUnified(DWeb3KeyScheme scheme, const DByte* expectedEvmAddr20, const DBuffer& pqPk,
                               const DByte* msg, DInt32 msgLen, const DByte* ctx, DInt32 ctxLen, const DBuffer& sig,
                               DStringA* errOut = NULL);

    // ---- 3. .lpvault v1 Hybrid 后量子加密备份信封 ----
    // 口令模式封装 (Argon2id + X25519MLKEM768 X-Wing + HKDF-SHA-512 + AES-256-GCM-SIV + ML-DSA-65/SLH-DSA-128s)
    static DBool SealVaultWithPassphrase(const DStringA& plaintextPayload, DCStr passphrase,
                                         const DWeb3VaultSealOpts& opts, DStringA& outVaultJson,
                                         DStringA* errOut = NULL);

    // 接收方公钥模式封装 (无需共享口令, 直接加密给对方 X-Wing 1216B 公钥)
    static DBool SealVaultForRecipientPk(const DStringA& plaintextPayload, const DBuffer& recipientXWingEk,
                                         const DWeb3VaultSealOpts& opts, DStringA& outVaultJson,
                                         DStringA* errOut = NULL);

    // 仅校外层后量子签名并读取元数据 (不跑 Argon2id, 极速抗 DoS 预检)
    static DBool VerifyVaultSignatureOnly(DCStr vaultJson, DWeb3VaultOpenInfo& outInfo, DStringA* errOut = NULL);

    // 口令模式解包 (先验外层后量子签名, 再强校验 Argon2id 参数下界并解密 AES-256-GCM-SIV)
    static DBool OpenVaultWithPassphrase(DCStr vaultJson, DCStr passphrase, DStringA& outPlaintext,
                                         DWeb3VaultOpenInfo* outInfo = NULL, DStringA* errOut = NULL);

    // 接收方私钥模式解包 (用本机 X-Wing 2432B 私钥解封)
    static DBool OpenVaultWithRecipientDk(DCStr vaultJson, const DBuffer& recipientXWingDk, DStringA& outPlaintext,
                                          DWeb3VaultOpenInfo* outInfo = NULL, DStringA* errOut = NULL);

    // ---- 4. 本地口令二次加密信封 (LPLK1, 叠加在 DSecretStore 之上) ----
    static DBool IsLocalLockedBlob(DCStr blob);
    static DBool LockLocalSecret(const DStringA& plainSecret, DCStr passphrase, const DWeb3LocalLockOpts& opts,
                                 DStringA& outLockedBlob, DStringA* errOut = NULL);
    static DBool UnlockLocalSecret(DCStr lockedBlob, DCStr passphrase, DStringA& outPlainSecret,
                                   DStringA* errOut = NULL);
};
