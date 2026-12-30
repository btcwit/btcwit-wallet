//
//  DBtcInspector.h —— 比特币全类型交易解剖器、脚本反编译器与本地 SPV Merkle Proof 验真器
//  Created by BTCWit Contributors.
//
//  能力覆盖 (纯离线无 IO, 支持打包前预览 + 打包后链上凭证核验):
//    1. DecodeRawTx: 通用解码任意 Bitcoin 交易 (Legacy / SegWit v0 & v1 / Coinbase / v3 TRUC / P2PK /
//                    P2PKH / P2MS / P2SH / OP_RETURN / P2WPKH / P2WSH / P2TR / P2A / CLTV / CSV / HTLC /
//                    Runes Runestone / Ordinals Inscription Envelope), 输出分色字节段、权重与省费占比
//    2. DisassembleScript: 将任意 scriptPubKey / scriptSig / witnessScript 反编译为标准 Bitcoin Script 汇编
//    3. ClassifyScriptPubKey: 精准归类全部 9 种标准输出脚本类型并提取地址 / OP_RETURN 原文 / Runes 标记
//    4. VerifyMerkleProof: 本地 SHA256d 逐层复算默克尔路径核对区块 merkle_root (零盲信第三方 API)
//    5. ValidateForBroadcast: 覆盖全交易类型的广播前本地结构校验门禁
//
#pragma once

#include "DTypes.h"
#include "Base/DString.h"
#include "btc/DBtcAddress.h"
#include "btc/DBtcTx.h"

#define DBTC_INSPECT_MAX_INPUTS 64
#define DBTC_INSPECT_MAX_OUTPUTS 64
#define DBTC_INSPECT_MAX_WITNESS_ITEMS 24
#define DBTC_INSPECT_MAX_SEGMENTS 256
#define DBTC_INSPECT_MAX_MERKLE_DEPTH 32

struct DAPI DBtcByteSegment
{
    DInt32 byteOffset;
    DInt32 byteLen;
    DStringA kind;   // "version" | "marker" | "incount" | "input" | "outcount" | "output" | "witness" | "locktime"
    DStringA label;  // 人类可读字段说明

    DBtcByteSegment();
};

struct DAPI DBtcDecodedWitnessItem
{
    DInt32 byteLen;
    DStringA hexPreview;  // 完整或截断小写 hex
    DStringA
        role;  // "ECDSA DER 签名 (SIGHASH_ALL)" / "Schnorr 签名" / "压缩公钥" / "WitnessScript" / "Ordinals 铭文" 等
    DStringA asmText;  // 若为 WitnessScript / Tapscript 则附带脚本汇编

    DBtcDecodedWitnessItem();
};

struct DAPI DBtcDecodedInput
{
    DStringA prevTxidHex;
    DUInt32 prevVout;
    DUInt32 sequence;
    DBool isCoinbase;
    DBool rbfSignaled;          // sequence < 0xFFFFFFFE
    DBool hasRelativeTimelock;  // BIP-68 CSV (tx.version >= 2 && (seq & (1<<31)) == 0)
    DStringA relativeLockDesc;  // 如 "相对延迟 144 区块" / "相对延迟 5120 秒"
    DInt32 scriptSigLen;
    DStringA scriptSigHex;
    DStringA scriptSigAsm;
    DStringA detectedType;     // "COINBASE" / "P2WPKH" / "P2TR" / "P2WSH" / "P2SH-P2WPKH" / "P2PKH" 等
    DBool hasOrdinalEnvelope;  // 是否在 Tapscript 见证中检测到 Ordinals "ord" 信封
    DStringA ordinalMime;
    DInt32 ordinalBodyBytes;
    DBtcDecodedWitnessItem witnessItems[DBTC_INSPECT_MAX_WITNESS_ITEMS];
    DInt32 witnessCount;

    DBtcDecodedInput();
};

struct DAPI DBtcDecodedOutput
{
    DInt32 index;
    DUInt64 valueSats;
    DInt32 scriptLen;
    DStringA scriptHex;
    DStringA scriptAsm;
    DStringA
        scriptType;  // "P2WPKH" / "P2WSH" / "P2TR" / "P2PKH" / "P2SH" / "P2PK" / "P2MS" / "OP_RETURN" / "P2A" / "NONSTANDARD"
    DStringA address;        // 有标准地址格式时填写
    DStringA opReturnText;   // 若为可打印 UTF-8 的 OP_RETURN, 返回解码文本
    DStringA opReturnHex;    // OP_RETURN 数据载荷 hex
    DBool isRunesRunestone;  // 是否为 OP_RETURN OP_13 Runes 协议载荷
    DStringA runesSummary;   // 若为 Runes Runestone, 返回摘要说明

    DBtcDecodedOutput();
};

// 通用 Bitcoin 交易解剖结果 (结构体较大, 请使用 ::new (DNewNothrow) 在堆上分配)
struct DAPI DBtcDecodedTx
{
    DBool ok;
    DStringA txidHex;
    DStringA wtxidHex;
    DUInt32 version;
    DBool isSegwit;
    DBool isCoinbase;
    DBool isTrucV3;
    DBool rbfSignaled;
    DUInt32 lockTime;
    DStringA lockTimeDesc;

    DInt32 totalBytes;
    DInt32 baseBytes;
    DInt32 witnessBytes;
    DUInt32 weightUnits;
    DUInt32 vsize;
    DInt32 segwitDiscountPct;  // 相对非 SegWit 序列化节省的虚拟体积百分比 (0..75)
    DUInt64 totalOutSats;

    DStringA txCategory;  // 如 "SegWit 单签 (P2WPKH)" / "P2WSH 多签" / "Taproot (P2TR)" / "Coinbase 出块交易" 等

    DBtcDecodedInput inputs[DBTC_INSPECT_MAX_INPUTS];
    DInt32 inputCount;
    DBtcDecodedOutput outputs[DBTC_INSPECT_MAX_OUTPUTS];
    DInt32 outputCount;

    DBtcByteSegment segments[DBTC_INSPECT_MAX_SEGMENTS];
    DInt32 segmentCount;

    DStringA rawHex;
    DStringA message;

    DBtcDecodedTx();
    DVoid Reset();
};

struct DAPI DBtcMerkleStep
{
    DInt32 level;
    DStringA siblingHex;
    DBool siblingOnRight;
    DStringA combinedHex;

    DBtcMerkleStep();
};

class DAPI DBtcInspector
{
public:
    // 解码任意原始比特币交易字节或十六进制字符串 (涵盖全部 9 种标准脚本 + Coinbase + v3 TRUC + Runes/Ordinals)
    static DBool DecodeRawTx(const DByte* rawTx, DInt32 rawLen, DBool testnet, DBtcDecodedTx& out,
                             DStringA* errOut = NULL);
    static DBool DecodeRawTxHex(DCStr rawHex, DBool testnet, DBtcDecodedTx& out, DStringA* errOut = NULL);

    // 将任意 Bitcoin Script 字节流反编译为标准操作码汇编文本
    static DStringA DisassembleScript(const DByte* script, DInt32 scriptLen);

    // 精准识别 9 种标准 scriptPubKey 类型 (P2PK / P2PKH / P2MS / P2SH / OP_RETURN / P2WPKH / P2WSH / P2TR / P2A)
    static DVoid ClassifyScriptPubKey(const DByte* script, DInt32 scriptLen, DBool testnet, DStringA& typeOut,
                                      DStringA* addressOut = NULL, DStringA* opReturnTextOut = NULL,
                                      DStringA* opReturnHexOut = NULL, DBool* isRunesOut = NULL);

    // 本地 SPV 默克尔包含证明验真: 用 SHA256d 逐层向上复算并比对 expectedMerkleRootHex
    static DBool VerifyMerkleProof(DCStr txidHex, DUInt32 posInBlock, const DStringA* siblingsHex, DInt32 siblingCount,
                                   DCStr expectedMerkleRootHex, DBtcMerkleStep* stepsOut = NULL, DInt32 maxSteps = 0,
                                   DInt32* stepCountOut = NULL, DStringA* computedRootOut = NULL);

    // 广播前全类型交易结构门禁校验 (涵盖 P2WPKH / P2TR / P2WSH / Legacy P2PKH / Nested P2SH-P2WPKH / 脚本 / TRUC v3)
    static DBool ValidateForBroadcast(const DByte* rawTx, DInt32 rawLen, DByte txidOut[DBTC_TXID_SIZE] = NULL,
                                      DInt32* inputCountOut = NULL, DInt32* outputCountOut = NULL,
                                      DStringA* errOut = NULL);
};
