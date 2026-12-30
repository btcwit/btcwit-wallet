//
//  DBtcTx.h —— 比特币 UTXO 交易构造、BIP-143 SegWit 签名、验签与自动选币找零 (Dream Web3 · BTC)
//  Created by BTCWit Contributors.
//
//  规格依据:
//    - BIP-141 (Segregated Witness):
//        Witness Transaction = nVersion(4 LE) || marker(0x00) || flag(0x01) || txins || txouts || witnesses || nLockTime(4 LE)
//        Base Transaction    = nVersion(4 LE) || txins || txouts || nLockTime(4 LE)
//        txid  = Reverse(HASH256(Base Transaction))
//        wtxid = Reverse(HASH256(Witness Transaction))
//        vsize = ceil((base_size * 3 + total_size) / 4)
//    - BIP-143 (Transaction Signature Verification for Version 0 Witness Program):
//        156 字节摘要原像 = nVersion(4) || hashPrevouts(32) || hashSequence(32) || outpoint(36) ||
//                           scriptCode(26: 0x19 0x76 0xA9 0x14 <20B-hash160> 0x88 0xAC) ||
//                           value(8 LE) || nSequence(4 LE) || hashOutputs(32) || nLockTime(4) || sighashType(4 LE)
//    - BIP-66 (Strict DER ECDSA signatures) + BIP-62 Low-S + SIGHASH_ALL (0x01)
//
#pragma once

#include "DTypes.h"
#include "Base/DString.h"
#include "btc/DBtcAddress.h"

#define DBTC_TXID_SIZE 32
#define DBTC_MAX_INPUTS 32
#define DBTC_MAX_OUTPUTS 32
#define DBTC_DUST_THRESHOLD_SATS 546ULL
#define DBTC_DEFAULT_SEQUENCE 0xFFFFFFFDUL  // 默认开启 BIP-125 RBF 且允许 nLockTime

// 单个待花费的未花费输出 (UTXO)
struct DAPI DBtcUtxo
{
    DByte txid[DBTC_TXID_SIZE];  // 显示序 (大端, 与区块浏览器 64 位 hex 一致; 入报文时自动反转为小端)
    DUInt32 vout;                // 输出下标 (0, 1, ...)
    DUInt64 valueSats;           // 金额 (satoshis, 1 BTC = 10^8 sats)
    DUInt32 sequence;            // 默认 DBTC_DEFAULT_SEQUENCE (0xFFFFFFFD)

    DBtcUtxo();
};

typedef DBtcUtxo DBtcTxIn;

// 多 UTXO 自动选币结果 (Branch-and-Bound 精确无找零匹配 + Largest-First 贪心回退)
struct DAPI DBtcCoinSelectResult
{
    DBool ok;
    DInt32 selectedIndices[64];
    DInt32 selectedCount;
    DUInt64 totalInputSats;
    DUInt64 feeSats;
    DUInt64 changeSats;
    DBool hasChangeOutput;

    DBtcCoinSelectResult();
};

// 单个交易收款输出
struct DAPI DBtcOutput
{
    DStringA address;   // 收款地址 (支持 bc1q / bc1p / 1... / 3... / tb1q 等任意合法格式)
    DUInt64 valueSats;  // 转账金额 (satoshis)
    DByte scriptPubKey[DBTC_MAX_SCRIPT_SIZE];
    DInt32 scriptPubKeyLen;  // 若 > 0 则直接使用此脚本, 否则由 address 自动解析生成

    DBtcOutput();
};

// 单签交易输入脚本类型 (覆盖原生 SegWit / Taproot / Legacy 1... / 嵌套隔离见证 3...)
enum DBtcInputSpendKind
{
    DBTC_SPEND_P2WPKH = 0,               // BIP-84 bc1q / tb1q
    DBTC_SPEND_P2TR = 1,                 // BIP-86 bc1p / tb1p
    DBTC_SPEND_P2PKH_LEGACY = 2,         // BIP-44 1... / m,n... (compressed pubkey)
    DBTC_SPEND_P2SH_P2WPKH = 3,          // BIP-49 3... / 2...
    DBTC_SPEND_P2PKH_UNCOMPRESSED = 4    // Legacy uncompressed WIF (5... / 9..., 65-byte SEC1 pubkey)
};

// 高级交易构造选项 (支持币控 / RBF / nLockTime / v3 TRUC + P2A / OP_RETURN / 全输入类型)
struct DAPI DBtcBuildOptions
{
    DBtcInputSpendKind spendKind;
    DUInt32 txVersion;     // 默认 2; 开启 TRUC 时为 3
    DUInt32 lockTime;      // 默认 0 (区块高度 < 5e8 或 Unix 时间戳 >= 5e8)
    DBool enableRbf;       // 默认 true (sequence = 0xFFFFFFFD); false 时置 0xFFFFFFFF
    DBool useExactInputs;  // true = 手动币控: 精确花费传入的全部 UTXO 不删减
    DBool hasOpReturn;
    DByte opReturnScript[DBTC_MAX_SCRIPT_SIZE];
    DInt32 opReturnScriptLen;
    DBool appendP2AAnchor;  // 附加 0-sat P2A (0x51 0x02 0x4e 0x73) 无密钥锚点输出 (适合 v3 TRUC CPFP)

    DBtcBuildOptions();
};

// 交易构造与签名结果摘要
struct DAPI DBtcSignedTx
{
    DBool ok;
    DByte txid[DBTC_TXID_SIZE];  // 标准显示序 txid (大端 32 字节)
    DStringA txidHex;            // 64 位小写 hex txid
    DByte rawBytes[8192];        // 完整 SegWit 序列化交易字节
    DInt32 rawLen;               // 总字节数 (total_size)
    DInt32 baseLen;              // 不含 witness 的基础字节数 (base_size)
    DUInt32 vsize;               // 虚拟体积 (vbytes = (baseLen * 3 + rawLen + 3) / 4)
    DUInt64 totalInSats;         // 总输入 (sats)
    DUInt64 totalOutSats;        // 总输出 (含找零, sats)
    DUInt64 feeSats;             // 实际矿工费 (totalInSats - totalOutSats)
    DUInt64 changeSats;          // 找零金额 (sats; 0 表示无找零输出)
    DInt32 usedInputCount;       // 实际选用的 UTXO 数量
    DInt32 finalOutputCount;     // 最终输出数量 (含可能的找零输出)
    DStringA message;            // 失败原因或说明

    DBtcSignedTx();
};

class DAPI DBtcTx
{
public:
    // 双 SHA-256: out32 = SHA256(SHA256(data[0..len-1]))
    static DVoid Hash256(const DByte* data, DInt32 len, DByte out32[32]);

    // Bitcoin CompactSize 变长无符号整数编解码 (1 / 3 / 5 / 9 字节)
    static DInt32 EncodeCompactSize(DUInt64 v, DByte* out, DInt32 cap);
    static DBool DecodeCompactSize(const DByte* in, DInt32 len, DUInt64& out, DInt32* consumedOut = NULL);

    // 64 位 hex 字符串 ↔ 32 字节显示序 txid
    static DBool TxidFromHex(DCStr hex64, DByte txidOut[DBTC_TXID_SIZE]);
    static DStringA TxidToHex(const DByte txid[DBTC_TXID_SIZE]);

    // 64 字节 (r||s) ECDSA 签名 ↔ BIP-66 严格 DER + 1 字节 sighashType (通常 71..73 字节)
    static DInt32 EncodeDerSigWithHashType(const DByte sig64[64], DByte sighashType, DByte out[73]);
    static DBool DecodeDerSigWithHashType(const DByte* der, DInt32 derLen, DByte sig64Out[64],
                                          DByte* sighashTypeOut = NULL);

    // 计算 BIP-143 SegWit v0 P2WPKH 第 inputIdx 个输入的 32 字节签名哈希 (sighashType = 0x01 SIGHASH_ALL)
    static DBool ComputeBip143P2WPKHSigHash(DUInt32 version, const DBtcUtxo* inputs, DInt32 inputCount, DInt32 inputIdx,
                                            const DByte signerHash160[DBTC_HASH160_SIZE], const DBtcOutput* outputs,
                                            DInt32 outputCount, DUInt32 lockTime, DByte sighashType,
                                            DByte sighashOut[32]);

    // 按给定的 inputs 与 outputs 构造并签名一笔 SegWit v0 (P2WPKH) 交易
    static DBool BuildAndSignP2WPKH(const DByte sk[DBTC_PRIVKEY_SIZE], const DBtcUtxo* inputs, DInt32 inputCount,
                                    const DBtcOutput* outputs, DInt32 outputCount, DBtcSignedTx& out,
                                    DUInt32 lockTime = 0);

    // 自动选币 + 动态计算 vbytes 矿工费 + 自动找零 + 构造并签名 P2WPKH 交易:
    //   - availableUtxos : 可用的 UTXO 池
    //   - recipients     : 目标收款人列表 (支持 1 个或多个收款人批量转账)
    //   - feeRateSatVb   : 费率 (sat/vB, <= 0 时默认 2 sat/vB)
    //   - changeAddress  : 找零地址 (通常为发送方自己的 bc1q/tb1q 地址)
    static DBool SelectCoinsAndBuildP2WPKH(const DByte sk[DBTC_PRIVKEY_SIZE], const DBtcUtxo* availableUtxos,
                                           DInt32 utxoCount, const DBtcOutput* recipients, DInt32 recipientCount,
                                           DUInt64 feeRateSatVb, DCStr changeAddress, DBtcSignedTx& out);

    // 估算 P2WPKH 交易的虚拟体积: vbytes = 11 + 68 * inputCount + 31 * outputCount
    static DUInt32 EstimateP2WPKHVSize(DInt32 inputCount, DInt32 outputCount);

    // 估算 Taproot (P2TR Key-Path) 交易的虚拟体积: vbytes = 11 + 58 * inputCount + 43 * outputCount
    static DUInt32 EstimateTaprootVSize(DInt32 inputCount, DInt32 outputCount);

    // 多 UTXO 选币算法:
    //   1) 优先尝试 Branch-and-Bound (BnB) 精确无找零子集匹配: 寻找输入总额落在
    //      [target + feeNoChange, target + feeNoChange + 546] 内的组合, 省去找零输出 (节省 31~43 vBytes);
    //   2) 若无精确无找零解, 回退到 Largest-First / Knapsack 贪心累加选币。
    static DBool SelectCoins(const DBtcTxIn* utxos, DInt32 utxoCount, DUInt64 targetAmountSats, DUInt64 feeRateSatVb,
                             DBool isTaproot = false, DBool* outSelectedMask = NULL,
                             DBtcCoinSelectResult* outResult = NULL);

    // ── BIP-340 Schnorr 签名 & BIP-86 / BIP-341 Taproot (P2TR, bc1p...) ──
    static DVoid TaggedHash(DCStr tag, const DByte* msg, DInt32 msgLen, DByte out32[32]);
    static DBool SchnorrSign(const DByte seckey32[32], const DByte msg32[32], const DByte auxRand32[32],
                             DByte outSig64[64]);
    static DBool SchnorrVerify(const DByte pubkeyX32[32], const DByte msg32[32], const DByte sig64[64]);

    // BIP-341 / BIP-86 Key-Path Taproot 密钥 Tweaking (无脚本树 merkle_root):
    //   t = TaggedHash("TapTweak", internalPubKeyX32)
    //   d_tweaked = (d_even + t) mod n, Q = P_even + t * G
    static DBool DeriveTaprootOutputKey(const DByte internalPrivKey32[32], DByte outTweakedPrivKey32[32],
                                        DByte outTweakedPubKeyX32[32], DInt32* outParity = NULL);

    // 从私钥直接派生 BIP-86 Taproot Bech32m 地址 (bc1p... / tb1p..., witness version 1)
    static DStringA PrivKeyToTaprootAddress(const DByte privKey32[32], DBool testnet = false);

    // 将任意合法比特币地址 (bc1p / tb1p / bc1q / tb1q / 1... / 3...) 转换为锁定脚本 scriptPubKey
    static DBool AddressToScriptPubKey(DCStr address, DByte scriptOut[DBTC_MAX_SCRIPT_SIZE],
                                       DInt32* scriptLenOut = NULL);

    // 计算 BIP-341 Taproot Key-Path 第 inputIdx 个输入的 32 字节签名哈希 (TaggedHash("TapSighash", ...))
    // sighashType = 0x00 (SIGHASH_DEFAULT) 或 0x01..0x03 (可组合 0x80 SIGHASH_ANYONECANPAY)
    static DBool ComputeTaprootSighash(DUInt32 version, const DBtcUtxo* inputs, DInt32 inputCount, DInt32 inputIdx,
                                       const DByte spentOutputKeyX32[32], const DBtcOutput* outputs, DInt32 outputCount,
                                       DUInt32 lockTime, DByte sighashType, DByte sighashOut[32]);

    // 按给定的 inputs 与 outputs 构造并签名一笔 SegWit v1 Taproot (P2TR Key-Path, 64 字节 Schnorr 见证) 交易
    static DBool BuildAndSignTaproot(const DByte internalSk[DBTC_PRIVKEY_SIZE], const DBtcUtxo* inputs,
                                     DInt32 inputCount, const DBtcOutput* outputs, DInt32 outputCount,
                                     DBtcSignedTx& out, DUInt32 lockTime = 0);

    // 自动选币 (BnB + Largest-First) + 构造并签名 Taproot (P2TR) 交易
    static DBool SelectCoinsAndBuildTaproot(const DByte internalSk[DBTC_PRIVKEY_SIZE], const DBtcUtxo* availableUtxos,
                                            DInt32 utxoCount, const DBtcOutput* recipients, DInt32 recipientCount,
                                            DUInt64 feeRateSatVb, DCStr changeAddress, DBtcSignedTx& out);

    // 解析并验签一笔已签名的 SegWit v1 Taproot (P2TR Key-Path) 交易
    static DBool InspectSignedTaproot(const DByte* rawTx, DInt32 rawLen, const DByte spentOutputKeyX32[32],
                                      DBtcUtxo* inputsOut, DInt32 maxInputs, DInt32& inputCountOut,
                                      DBtcOutput* outputsOut, DInt32 maxOutputs, DInt32& outputCountOut,
                                      DByte txidOut[DBTC_TXID_SIZE], DUInt32* vsizeOut = NULL,
                                      const DUInt64* prevValuesSats = NULL);

    // 解析并验签一笔已签名的 SegWit v0 P2WPKH 交易:
    //   - 还原 inputs (txid + vout + sequence)、outputs (scriptPubKey + valueSats) 与 txid / vsize
    //   - 若 prevValuesSats != NULL, 则对每个输入计算 BIP-143 摘要并执行 secp256k1 ECDSA 严格验签
    static DBool InspectSignedP2WPKH(const DByte* rawTx, DInt32 rawLen, DBtcUtxo* inputsOut, DInt32 maxInputs,
                                     DInt32& inputCountOut, DBtcOutput* outputsOut, DInt32 maxOutputs,
                                     DInt32& outputCountOut, DByte signerHash160Out[DBTC_HASH160_SIZE],
                                     DByte txidOut[DBTC_TXID_SIZE], DUInt32* vsizeOut = NULL,
                                     const DUInt64* prevValuesSats = NULL);

    // ── Legacy (P2PKH 1...) / Nested SegWit (P2SH-P2WPKH 3...) / v3 TRUC + P2A / OP_RETURN / RBF / CPFP ──
    static DUInt32 EstimateLegacyP2PKHVSize(DInt32 inputCount, DInt32 outputCount);
    static DUInt32 EstimateNestedP2WPKHVSize(DInt32 inputCount, DInt32 outputCount);

    static DBool ComputeLegacyP2PKHSigHash(DUInt32 version, const DBtcUtxo* inputs, DInt32 inputCount, DInt32 inputIdx,
                                           const DByte* scriptCode, DInt32 scriptCodeLen, const DBtcOutput* outputs,
                                           DInt32 outputCount, DUInt32 lockTime, DByte sighashType,
                                           DByte sighashOut[32]);

    static DBool BuildAndSignP2WPKHEx(const DByte sk[DBTC_PRIVKEY_SIZE], const DBtcUtxo* inputs, DInt32 inputCount,
                                      const DBtcOutput* outputs, DInt32 outputCount, DUInt32 txVersion,
                                      DUInt32 lockTime, DBtcSignedTx& out);
    static DBool BuildAndSignTaprootEx(const DByte internalSk[DBTC_PRIVKEY_SIZE], const DBtcUtxo* inputs,
                                       DInt32 inputCount, const DBtcOutput* outputs, DInt32 outputCount,
                                       DUInt32 txVersion, DUInt32 lockTime, DBtcSignedTx& out);
    static DBool BuildAndSignLegacyP2PKH(const DByte sk[DBTC_PRIVKEY_SIZE], const DBtcUtxo* inputs, DInt32 inputCount,
                                         const DBtcOutput* outputs, DInt32 outputCount, DUInt32 txVersion,
                                         DUInt32 lockTime, DBtcSignedTx& out);
    static DBool BuildAndSignNestedP2WPKH(const DByte sk[DBTC_PRIVKEY_SIZE], const DBtcUtxo* inputs, DInt32 inputCount,
                                          const DBtcOutput* outputs, DInt32 outputCount, DUInt32 txVersion,
                                          DUInt32 lockTime, DBtcSignedTx& out);

    // 统一高级构造器: 支持全 4 种单签输入类型、手动币控、RBF、nLockTime、OP_RETURN / Runes 与 v3 TRUC + P2A
    static DBool SelectCoinsAndBuildEx(const DByte sk[DBTC_PRIVKEY_SIZE], const DBtcUtxo* availableUtxos,
                                       DInt32 utxoCount, const DBtcOutput* recipients, DInt32 recipientCount,
                                       DUInt64 feeRateSatVb, DCStr changeAddress, const DBtcBuildOptions& opts,
                                       DBtcSignedTx& out);

    // BIP-125 RBF 加速 / 撤回替换交易构造 (严格保证新矿工费 >= 旧矿工费 + 1 sat/vB 增量中继费)
    static DBool BuildRbfReplacement(const DByte sk[DBTC_PRIVKEY_SIZE], DBtcInputSpendKind spendKind,
                                     const DBtcUtxo* origInputs, DInt32 origInputCount, const DBtcOutput* recipients,
                                     DInt32 recipientCount, DUInt64 newFeeRateSatVb, DUInt64 prevFeeSats,
                                     DCStr changeAddress, DBool cancelToSelf, DBtcSignedTx& out, DUInt32 lockTime = 0);

    // CPFP 子带父加速交易构造: 计算满足目标打包综合费率 (parent+child) 所需的子交易手续费并回流自身地址
    static DBool BuildCpfpChild(const DByte sk[DBTC_PRIVKEY_SIZE], DBtcInputSpendKind spendKind,
                                const DBtcUtxo& unconfirmedParentOut, DUInt32 parentVSize, DUInt64 parentFeeSats,
                                DUInt64 targetPackageFeeRateSatVb, DCStr sweepToAddress, DBtcSignedTx& out);

    // ── 跨地址多子私钥联合签名 (HD Gap-Limit 多槽位联合选币与混合脚本类型花费, 对标 Sparrow) ──
    static DBool ComputeTaprootSighashMulti(DUInt32 version, const DBtcUtxo* inputs,
                                            const DByte (*inputSpks)[DBTC_MAX_SCRIPT_SIZE], const DInt32* inputSpkLens,
                                            DInt32 inputCount, DInt32 inputIdx, const DBtcOutput* outputs,
                                            DInt32 outputCount, DUInt32 lockTime, DByte sighashType,
                                            DByte sighashOut[32]);

    static DBool BuildAndSignMultiKey(const DBtcUtxo* inputs, const DBtcInputSpendKind* inputKinds,
                                      const DByte (*inputPrivKeys)[DBTC_PRIVKEY_SIZE], DInt32 inputCount,
                                      const DBtcOutput* outputs, DInt32 outputCount, DUInt32 txVersion,
                                      DUInt32 lockTime, DBtcSignedTx& out);

    static DBool SelectCoinsAndBuildMultiKey(const DBtcUtxo* availableUtxos, const DBtcInputSpendKind* availableKinds,
                                             const DByte (*availablePrivKeys)[DBTC_PRIVKEY_SIZE], DInt32 utxoCount,
                                             const DBtcOutput* recipients, DInt32 recipientCount, DUInt64 feeRateSatVb,
                                             DCStr changeAddress, const DBtcBuildOptions& opts, DBtcSignedTx& out);
};
