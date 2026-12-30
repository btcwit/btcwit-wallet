//
//  DBtcMultisig.h —— 比特币原生 SegWit P2WSH 多签 (BIP-48 + BIP-67 sortedmulti + BIP-380 Descriptor)
//  Created by BTCWit Contributors.
//
//  规格依据:
//    - BIP-48:  多签 HD 账户派生路径 m/48'/{0'|1'}/{account}'/2'/{0|1}/{index} (2' = Native SegWit P2WSH)
//    - BIP-67:  确定性多签公钥字典序排序 (sortedmulti, 任意共签方顺序均派生同一地址)
//    - BIP-141: P2WSH 锁定脚本 OP_0 <32B SHA256(witnessScript)> (62 字符 Bech32 bc1q.../tb1q...)
//    - BIP-143: P2WSH v0 见证程序签名哈希 (scriptCode = CompactSize(len) || witnessScript)
//    - BIP-380: 标准 Output Descriptor 格式 wsh(sortedmulti(M,[fp/path]xpub/<0;1>/*,...))#checksum
//    - SLIP-132: 兼容解析与导出 Zpub (0x02AA7ED3, 主网 P2WSH) 与 Vpub (0x02575483, 测试网 P2WSH)
//
#pragma once

#include "DTypes.h"
#include "Base/DString.h"
#include "btc/DBtcAddress.h"
#include "btc/DBtcTx.h"

#define DBTC_MULTISIG_MAX_COSIGNERS 15
#define DBTC_MULTISIG_MAX_WITNESS_SCRIPT 520

// SLIP-132 BIP-48 Native SegWit P2WSH 扩展公钥版本号
#define DBTC_SLIP132_ZPUB_MAINNET 0x02AA7ED3U
#define DBTC_SLIP132_VPUB_TESTNET 0x02575483U

// 单个多签共签方扩展公钥描述 (不含任何私钥)
struct DAPI DBtcCosigner
{
    DStringA label;        // 可选备注
    DByte masterFp[4];     // 4 字节 BIP-32 主指纹 (大端)
    DBool hasMasterFp;     // 是否携带主指纹
    DStringA originPath;   // 账户来源路径 (如 "48'/0'/0'/2'" 或 "48'/1'/0'/2'")
    DStringA xpub;         // 规范化 BIP-32 扩展公钥 (主网 xpub / 测试网 tpub)
    DByte chainCode[32];   // 32 字节 BIP-32 chain code
    DByte accountPub[33];  // 33 字节 SEC1 压缩公钥 (已验证在 secp256k1 曲线上)
    DBool isTestnet;       // true = tpub/Vpub, false = xpub/Zpub
    DBool isValid;

    DBtcCosigner();
};

// M-of-N 原生 SegWit P2WSH 多签钱包策略
struct DAPI DBtcMultisigPolicy
{
    DInt32 threshold;  // 门槛 M (1..N)
    DInt32 total;      // 总共签方数 N (2..15)
    DBool isTestnet;   // true = 测试网, false = 主网
    DBtcCosigner cosigners[DBTC_MULTISIG_MAX_COSIGNERS];

    DBtcMultisigPolicy();
};

// 派生出的单个 P2WSH 多签收款 / 找零地址与完整见证脚本
struct DAPI DBtcMultisigAddress
{
    DBool ok;
    DUInt32 changeBranch;  // 0 = 收款链, 1 = 找零链
    DUInt32 addressIndex;  // 0, 1, 2, ...
    DStringA address;      // 62 字符 Bech32 P2WSH 地址 (bc1q... / tb1q...)
    DByte scriptPubKey[34];
    DByte witnessScript[DBTC_MULTISIG_MAX_WITNESS_SCRIPT];
    DInt32 witnessScriptLen;
    DByte sortedPubKeys[DBTC_MULTISIG_MAX_COSIGNERS][33];  // BIP-67 字典序排列后的 N 个 33B 压缩公钥
    DInt32 cosignerOrder[DBTC_MULTISIG_MAX_COSIGNERS];     // sortedPubKeys[k] 对应 policy.cosigners[idx]
    DInt32 threshold;
    DInt32 total;

    DBtcMultisigAddress();
};

class DAPI DBtcMultisig
{
public:
    // 4 字节指纹 ↔ 8 位小写十六进制串
    static DStringA FingerprintToHex(const DByte fp[4]);
    static DBool FingerprintFromHex(DCStr hex8, DByte fpOut[4]);

    // 格式化单个共签方描述符片段: "[deadbeef/48'/0'/0'/2']xpub..." (无指纹时省略前缀)
    static DStringA FormatCosignerKeyExpr(const DBtcCosigner& cosigner, DBool includeMultipathSuffix = false);

    // 解析共签方扩展公钥: 支持裸 xpub / Zpub / tpub / Vpub, 以及带起源与后缀的 "[fp/48'/0'/0'/2']xpub/<0;1>/*"
    static DBool ParseCosignerKey(DCStr input, DBtcCosigner& out, DStringA* errOut = NULL);

    // 从 64 字节 BIP-39 种子或助记词导出 BIP-48 P2WSH (m/48'/{0'|1'}/{acct}'/2') 扩展公钥 (同时可选输出 SLIP-132 Zpub/Vpub)
    static DBool ExportBip48CosignerFromSeed(const DByte seed64[64], DUInt32 accountIndex, DBool testnet,
                                             DBtcCosigner& out, DStringA* zpubOut = NULL, DStringA* errOut = NULL);
    static DBool ExportBip48CosignerFromMnemonic(DCStr mnemonic, DCStr passphrase, DUInt32 accountIndex, DBool testnet,
                                                 DBtcCosigner& out, DStringA* zpubOut = NULL, DStringA* errOut = NULL);

    // 从 64 字节种子按 BIP-48 派生具体某一位收款/找零子私钥与 33B 压缩公钥 (调用方须在使用后清零 privOut32)
    static DBool DeriveBip48ChildPrivFromSeed(const DByte seed64[64], DUInt32 accountIndex, DBool testnet,
                                              DUInt32 changeBranch, DUInt32 addressIndex, DByte privOut32[32],
                                              DByte pubOut33[33] = NULL);

    // 严格校验多签策略 (1<=M<=N<=15, 全部共签方合法且网络一致, 禁止重复账户公钥)
    static DBool ValidatePolicy(const DBtcMultisigPolicy& policy, DStringA* errOut = NULL);

    // 按 BIP-67 排序派生第 (changeBranch, addressIndex) 个 P2WSH 多签地址与 witnessScript
    static DBool DeriveAddress(const DBtcMultisigPolicy& policy, DUInt32 changeBranch, DUInt32 addressIndex,
                               DBtcMultisigAddress& out, DStringA* errOut = NULL);

    // 从原始 P2WSH witnessScript 反解析 M、N 与 N 个 33B 压缩公钥 (并校验 OP_M/OP_N/OP_CHECKMULTISIG 与点合法性)
    static DBool ParseWitnessScript(const DByte* script, DInt32 scriptLen, DInt32& outM, DInt32& outN,
                                    DByte outPubKeys[DBTC_MULTISIG_MAX_COSIGNERS][33]);

    // 从 witnessScript 计算 P2WSH scriptPubKey (0x00 0x20 SHA256(witnessScript)) 与 62 字符 Bech32 地址
    static DBool WitnessScriptToScriptPubKey(const DByte* witnessScript, DInt32 witnessScriptLen,
                                             DByte outScriptPubKey[34], DStringA* outAddress = NULL,
                                             DBool testnet = false);

    // BIP-380 Output Descriptor 8 字符校验和、规范化导出与 fail-closed 解析
    static DStringA DescriptorChecksum(DCStr descNoChecksum);
    static DStringA FormatDescriptor(const DBtcMultisigPolicy& policy, DBool withChecksum = true);
    static DBool ParseDescriptor(DCStr descStr, DBtcMultisigPolicy& outPolicy, DStringA* errOut = NULL);

    // 计算 BIP-143 SegWit v0 P2WSH 签名哈希 (scriptCode = CompactSize(witnessScriptLen) || witnessScript)
    static DBool ComputeP2WSHSigHash(DUInt32 version, const DBtcUtxo* inputs, DInt32 inputCount, DInt32 inputIdx,
                                     const DByte* witnessScript, DInt32 witnessScriptLen, const DBtcOutput* outputs,
                                     DInt32 outputCount, DUInt32 lockTime, DByte sighashType, DByte sighashOut[32]);

    // 估算 P2WSH M-of-N 交易的虚拟体积 (vbytes, 按 BIP-141 weight 保守估算防费率不足)
    static DUInt32 EstimateP2WSHVSize(DInt32 inputCount, DInt32 outputCount, DInt32 threshold, DInt32 total);

    // 对 32 字节 sighash 执行 RFC 6979 + BIP-62 Low-S + BIP-66 DER + SIGHASH_ALL(0x01) 签名与严格验签
    static DBool SignP2WSHInput(const DByte privKey32[32], const DByte sighash32[32], DByte derSigOut[73],
                                DInt32& derSigLenOut, DByte pubKeyOut[33] = NULL);
    static DBool VerifyP2WSHInputSig(const DByte pubKey33[33], const DByte sighash32[32], const DByte* derSigWithType,
                                     DInt32 derSigLen);

    // 扫描多签策略的收款/找零链 (0..maxScanIndex), 判断指定 scriptPubKey 是否确属本多签钱包 (防 PSBT 找零劫持)
    static DBool MatchScriptPubKey(const DBtcMultisigPolicy& policy, const DByte* scriptPubKey, DInt32 scriptLen,
                                   DUInt32 maxScanIndex, DUInt32* outBranch = NULL, DUInt32* outIndex = NULL);

    // 校验已完结的 P2WSH 多签 SegWit 原始交易结构 (含 OP_0 dummy、M 个严格 DER Low-S 签名与合法 witnessScript) 并计算 txid
    static DBool InspectSignedP2WSH(const DByte* rawTx, DInt32 rawLen, DByte txidOut[DBTC_TXID_SIZE] = NULL,
                                    DInt32* inputCountOut = NULL, DInt32* outputCountOut = NULL);
};
