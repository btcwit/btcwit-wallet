//
//  DBtcPsbt.h —— 比特币 BIP-174 PSBT (Partially Signed Bitcoin Transaction) 多签协作引擎
//  Created by BTCWit Contributors.
//
//  支持标准 BIP-174 v0 线格式 (Magic "psbt\xff") 与 Base64 编解码, 专用于 P2WSH M-of-N 多签协作:
//    1. CreateMultisig: 自动选币、计算 P2WSH vbytes 手续费、构造带 witnessUtxo / witnessScript / BIP-32 derivation
//                       与找零校验信息的标准 PSBT
//    2. Parse / Serialize / FromBase64 / ToBase64: 严格拒绝重复键、非法长度与越界偏移 (fail-closed)
//    3. Inspect: 本地核验 witnessScript 哈希、每笔局部签名的 ECDSA Low-S 有效性、矿工费率与找零归属 (防找零劫持)
//    4. SignWithSeed: 自动匹配本机密钥对应的共签席位并追加 BIP-143 P2WSH 签名 (私钥用毕立即清零)
//    5. Combine: 逐字节核验未签名交易一致后安全合并多方局部签名
//    6. Finalize: 按 witnessScript 公钥顺序拼装 BIP-141 见证栈 (OP_0 + M 签名 + witnessScript) 输出可广播原始交易
//
#pragma once

#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Base/DString.h"
#include "btc/DBtcDescriptor.h"
#include "btc/DBtcMiniscript.h"
#include "btc/DBtcMultisig.h"
#include "btc/DBtcTx.h"

#define DBTC_PSBT_MAX_BYTES 65536
#define DBTC_PSBT_MAX_PATH_DEPTH 10
#define DBTC_PSBT_MAX_TAP_LEAVES 4
#define DBTC_PSBT_MAX_TAP_SIGS 8

struct DAPI DBtcPsbtPartialSig
{
    DByte pubKey[33];
    DByte derSig[73];
    DInt32 derSigLen;

    DBtcPsbtPartialSig();
};

struct DAPI DBtcPsbtBip32Deriv
{
    DByte pubKey[33];
    DByte masterFp[4];
    DUInt32 path[DBTC_PSBT_MAX_PATH_DEPTH];
    DInt32 pathLen;

    DBtcPsbtBip32Deriv();
};

// BIP-371 Taproot 派生路径项 (PSBT_IN_TAP_BIP32_DERIVATION 0x16 / PSBT_OUT_TAP_BIP32_DERIVATION 0x07)
struct DAPI DBtcPsbtTapBip32Deriv
{
    DByte xonlyPubKey[32];
    DByte masterFp[4];
    DUInt32 path[DBTC_PSBT_MAX_PATH_DEPTH];
    DInt32 pathLen;

    DBtcPsbtTapBip32Deriv();
};

// BIP-371 Tapscript 叶子脚本与控制块 (PSBT_IN_TAP_LEAF_SCRIPT 0x15)
struct DAPI DBtcPsbtTapLeafScript
{
    DBuffer controlBlock;  // (leafVersion | parity) || internalXOnly[32] || merklePath[32*d]
    DBuffer script;        // 原始 Tapscript 字节码
    DByte leafVersion;     // BIP-342 标准 Tapscript 版本 = 0xC0

    DBtcPsbtTapLeafScript();
};

// BIP-371 Tapscript 局部 Schnorr 签名 (PSBT_IN_TAP_SCRIPT_SIG 0x14)
struct DAPI DBtcPsbtTapScriptSig
{
    DByte xonlyPubKey[32];
    DByte leafHash[32];
    DByte sig[65];  // 64B (SIGHASH_DEFAULT) 或 65B (带 sighashType 尾字节)
    DInt32 sigLen;

    DBtcPsbtTapScriptSig();
};

struct DAPI DBtcPsbtInput
{
    DBuffer nonWitnessUtxo;  // BIP-174 PSBT_IN_NON_WITNESS_UTXO (0x00): 完整前序原始交易 (防御 CVE-2020-14199)

    DBool hasWitnessUtxo;
    DUInt64 witnessUtxoAmount;
    DByte witnessUtxoScript[DBTC_MAX_SCRIPT_SIZE];
    DInt32 witnessUtxoScriptLen;

    DByte witnessScript[DBTC_MULTISIG_MAX_WITNESS_SCRIPT];
    DInt32 witnessScriptLen;

    DByte redeemScript[DBTC_MAX_SCRIPT_SIZE];
    DInt32 redeemScriptLen;

    DBool hasTapInternalKey;
    DByte tapInternalKey[32];

    DBool hasTapBip32Deriv;
    DBtcPsbtTapBip32Deriv tapBip32Deriv;

    DByte tapKeySig[65];
    DInt32 tapKeySigLen;

    DBool hasTapMerkleRoot;
    DByte tapMerkleRoot[32];

    DBtcPsbtTapLeafScript tapLeafScripts[DBTC_PSBT_MAX_TAP_LEAVES];
    DInt32 tapLeafScriptCount;

    DBtcPsbtTapScriptSig tapScriptSigs[DBTC_PSBT_MAX_TAP_SIGS];
    DInt32 tapScriptSigCount;

    DBool hasSighashType;
    DUInt32 sighashType;

    DBtcPsbtPartialSig partialSigs[DBTC_MULTISIG_MAX_COSIGNERS];
    DInt32 partialSigCount;

    DBtcPsbtBip32Deriv bip32Derivs[DBTC_MULTISIG_MAX_COSIGNERS];
    DInt32 bip32DerivCount;

    DBuffer finalScriptSig;
    DBuffer finalScriptWitness;

    DBtcPsbtInput();
};

struct DAPI DBtcPsbtOutput
{
    DByte witnessScript[DBTC_MULTISIG_MAX_WITNESS_SCRIPT];
    DInt32 witnessScriptLen;

    DBool hasTapInternalKey;
    DByte tapInternalKey[32];

    DBool hasTapBip32Deriv;
    DBtcPsbtTapBip32Deriv tapBip32Deriv;

    DBtcPsbtBip32Deriv bip32Derivs[DBTC_MULTISIG_MAX_COSIGNERS];
    DInt32 bip32DerivCount;

    DBtcPsbtOutput();
};

// 完整 BIP-174 PSBT 文档 (结构体较大, 建议调用方通过 ::new (DNewNothrow) 在堆上分配)
struct DAPI DBtcPsbtDoc
{
    DUInt32 psbtVersion;  // 0 = BIP-174 PSBT v0, 2 = BIP-370 PSBT v2
    DUInt32 txVersion;
    DUInt32 lockTime;

    DBtcUtxo txInputs[DBTC_MAX_INPUTS];
    DInt32 inputCount;

    DBtcOutput txOutputs[DBTC_MAX_OUTPUTS];
    DInt32 outputCount;

    DBtcPsbtInput inputs[DBTC_MAX_INPUTS];
    DBtcPsbtOutput outputs[DBTC_MAX_OUTPUTS];

    DBtcPsbtDoc();
    DVoid Reset();
};

struct DAPI DBtcPsbtInputSummary
{
    DStringA txidHex;
    DUInt32 vout;
    DUInt64 valueSats;
    DStringA address;
    DInt32 threshold;
    DInt32 total;
    DInt32 validSigCount;
    DBool finalized;
    DStringA signedPubKeysHex[DBTC_MULTISIG_MAX_COSIGNERS];
    DInt32 signedPubKeyCount;

    DBtcPsbtInputSummary();
};

struct DAPI DBtcPsbtOutputSummary
{
    DStringA address;
    DUInt64 valueSats;
    DBool isOwnChange;
    DUInt32 changeBranch;
    DUInt32 changeIndex;

    DBtcPsbtOutputSummary();
};

struct DAPI DBtcPsbtInspectSummary
{
    DBool ok;
    DUInt32 psbtVersion;
    DStringA txidHex;
    DUInt64 totalInSats;
    DUInt64 totalOutSats;
    DUInt64 feeSats;
    DUInt32 estimatedVSize;
    DUInt64 feeRateSatVb;
    DInt32 threshold;
    DInt32 totalCosigners;
    DInt32 minSignedCount;
    DInt32 maxSignedCount;
    DBool readyToFinalize;
    DBool alreadyFinalized;
    DInt32 inputCount;
    DInt32 outputCount;
    DBtcPsbtInputSummary inputs[DBTC_MAX_INPUTS];
    DBtcPsbtOutputSummary outputs[DBTC_MAX_OUTPUTS];
    DStringA message;

    DBtcPsbtInspectSummary();
    DVoid Reset();
};

// 单个协作式 CoinJoin 参与者条目 (P2WPKH 输入 + 等额混币输出 + 可选独立找零)
struct DAPI DBtcCoinJoinParticipant
{
    DBtcUtxo utxo;
    DByte inputScriptPubKey[22];  // 22B P2WPKH scriptPubKey (OP_0 0x14 <hash160>)
    DStringA equalOutputAddress;  // 全新未暴露的等额收款地址
    DStringA changeAddress;       // 可选独立找零地址

    DBtcCoinJoinParticipant();
};

class DAPI DBtcPsbt
{
public:
    // RFC 4648 Base64 编解码 (用于 PSBT 文本交换, 忽略空白换行, 严格拒收非法字符)
    static DStringA EncodeBase64(const DByte* data, DInt32 len);
    static DBool DecodeBase64(DCStr b64, DBuffer& outBytes);

    // 序列化 / 解析 BIP-174 二进制与 Base64 格式
    static DBool Serialize(const DBtcPsbtDoc& doc, DBuffer& outBytes, DStringA* errOut = NULL);
    static DBool Parse(const DByte* data, DInt32 len, DBtcPsbtDoc& outDoc, DStringA* errOut = NULL);
    static DBool ToBase64(const DBtcPsbtDoc& doc, DStringA& outBase64, DStringA* errOut = NULL);
    static DBool FromBase64(DCStr b64, DBtcPsbtDoc& outDoc, DStringA* errOut = NULL);

    // 为 P2WSH 多签钱包自动选币并创建标准 BIP-174 PSBT
    static DBool CreateMultisig(const DBtcMultisigPolicy& policy, DUInt32 spendBranch, DUInt32 spendIndex,
                                const DBtcUtxo* availableUtxos, DInt32 utxoCount, const DBtcOutput* recipients,
                                DInt32 recipientCount, DUInt64 feeRateSatVb, DUInt32 changeIndex, DBtcPsbtDoc& outDoc,
                                DStringA* errOut = NULL);

    // 为单签钱包 (热钱包或 Watch-Only 观察钱包) 创建标准 BIP-174 (v0) 或 BIP-370 (v2) PSBT
    // 支持 P2WPKH / P2SH-P2WPKH / P2TR / P2PKH 与跨地址多槽位 UTXO 联合构造
    static DBool CreateSingleSig(const DBtcSingleDescriptor& desc, const DBtcUtxo* utxos, const DUInt32* utxoBranches,
                                 const DUInt32* utxoIndices, DInt32 utxoCount, const DBtcOutput* recipients,
                                 DInt32 recipientCount, DUInt64 feeRateSatVb, DUInt32 changeIndex, DUInt32 psbtVersion,
                                 DBtcPsbtDoc& outDoc, DStringA* errOut = NULL);

    // 为指定输入附加 BIP-174 PSBT_IN_NON_WITNESS_UTXO (0x00) 完整前序交易并严格核验 TXID 与 vout 一致性
    static DBool AttachNonWitnessUtxo(DBtcPsbtDoc& doc, DInt32 inputIdx, const DByte* prevRawTx, DInt32 prevRawTxLen,
                                      DStringA* errOut = NULL);

    // 解析并核验 PSBT 全部输入/输出、签名进度、费率及找零归属 (optionalPolicy != NULL 时深度核验找零是否归属本钱包)
    static DBool Inspect(const DBtcPsbtDoc& doc, const DBtcMultisigPolicy* optionalPolicy, DBool testnet,
                         DBtcPsbtInspectSummary& outSummary);
    static DBool InspectWithSingleDesc(const DBtcPsbtDoc& doc, const DBtcSingleDescriptor* optionalDesc,
                                       DBtcNetwork net, DBtcPsbtInspectSummary& outSummary);

    // 使用 64 字节 BIP-39 种子或助记词对 PSBT 中匹配本机密钥的 P2WSH 输入追加 BIP-143 局部签名
    static DBool SignWithSeed(DBtcPsbtDoc& doc, const DByte seed64[64], DUInt32 accountIndex, DBool testnet,
                              DInt32& outAddedSigs, DStringA* errOut = NULL);
    static DBool SignWithMnemonic(DBtcPsbtDoc& doc, DCStr mnemonic, DCStr passphrase, DUInt32 accountIndex,
                                  DBool testnet, DInt32& outAddedSigs, DStringA* errOut = NULL);

    // 合并两份同一未签名交易的 PSBT (严格核验未签名交易字节一致并验签每笔局部签名)
    static DBool Combine(const DBtcPsbtDoc& a, const DBtcPsbtDoc& b, DBtcPsbtDoc& outCombined, DStringA* errOut = NULL);

    // 完结 PSBT: 收集满 M 份合法签名后按 BIP-67 顺序拼装 BIP-141 Witness, 输出可广播 DBtcSignedTx
    static DBool Finalize(const DBtcPsbtDoc& doc, DBtcSignedTx& outTx, DStringA* errOut = NULL);

    // ── 协作式 CoinJoin (多人 P2WPKH PSBT 等额混币 + BIP-69 字典序打乱防关联) ──
    static DBool CreateCoinJoin(const DBtcCoinJoinParticipant* participants, DInt32 participantCount,
                                DUInt64 equalDenomSats, DUInt64 feeRateSatVb, DBtcPsbtDoc& outDoc,
                                DStringA* errOut = NULL);

    // 单个 CoinJoin 参与者仅使用自己的私钥对匹配自身 P2WPKH 公钥哈希的输入追加签名
    static DBool SignP2WPKHInputsWithKey(DBtcPsbtDoc& doc, const DByte sk32[32], DInt32& outAddedSigs,
                                         DStringA* errOut = NULL);

    // ── BIP-371 Tapscript 多方协作 PSBT (支持 pk / older / after / multi_a 叶子路径) ──
    // 为 BIP-341 Tapscript 树的指定叶子构造标准 BIP-371 PSBT (写入 TAP_INTERNAL_KEY / TAP_MERKLE_ROOT /
    // TAP_LEAF_SCRIPT)
    static DBool CreateTapscriptPsbt(const DBtcTapscriptTree& tree, DInt32 leafIndex, const DBtcUtxo& utxo,
                                     DCStr toAddress, DUInt64 feeSats, DUInt32 nSequence, DUInt32 nLockTime,
                                     DBtcPsbtDoc& outDoc, DStringA* errOut = NULL);

    // 使用 32 字节私钥对指定输入及叶子脚本计算 BIP-342 Tapscript Sighash 并写入 PSBT_IN_TAP_SCRIPT_SIG (0x14)
    // 若 leafScriptIdx < 0, 自动扫描该输入的全部 tapLeafScripts 并为包含该公钥的叶子追加签名
    static DBool SignTapscriptInputWithKey(DBtcPsbtDoc& doc, DInt32 inputIdx, DInt32 leafScriptIdx,
                                           const DByte sk32[32], DStringA* errOut = NULL);
};
