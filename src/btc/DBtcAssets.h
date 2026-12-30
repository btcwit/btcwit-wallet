//
//  DBtcAssets.h —— 比特币 Runes 符文 (OP_RETURN OP_13 Runestone) 与 Ordinals 铭文保护/编解码引擎
//  Created by BTCWit Contributors.
//
//  覆盖能力:
//    1. Runes Protocol Runestone (LEB128 变长编码, OP_RETURN OP_13 <payload>):
//       - BuildRunestoneTransfer: 构造符文转账 Edict + 可选 Pointer
//       - BuildRunestoneEtch:     构造符文蚀刻 Etch (Base-26 符文名编码 + 精度/符号/预挖)
//       - DecodeRunestone:        反解任意 Runes Runestone 载荷 (供交易透视器可读展示)
//    2. Ordinals Inscription Envelope:
//       - BuildOrdinalsEnvelopeScript: 构造标准 OP_FALSE OP_IF "ord" <MIME> OP_0 <body...> OP_ENDIF 脚本
//       - IsLikelyAssetPostageUtxo:    识别常见铭文/符文邮资面额 UTXO (<= 10000 sats), 防自动选币误烧资产
//
#pragma once

#include "DTypes.h"
#include "Base/DString.h"
#include "btc/DBtcAddress.h"

#define DBTC_RUNES_MAX_EDICTS 16

struct DAPI DBtcRuneEdict
{
    DUInt64 blockHeight;
    DUInt32 txIndex;
    DUInt64 amount;
    DUInt32 outputIndex;

    DBtcRuneEdict();
};

struct DAPI DBtcRunestoneInfo
{
    DBool ok;
    DBool hasEtch;
    DBool hasMint;
    DBool hasPointer;
    DUInt32 pointerOutput;
    DStringA etchName;     // 解码后的大写 Base-26 符文名称 (如 "UNCOMMONGOODS")
    DStringA etchSymbol;   // 符文 Unicode 符号 (如 "¤")
    DUInt32 divisibility;  // 小数位 (0..38)
    DUInt64 premine;
    DUInt64 mintBlock;
    DUInt32 mintTxIndex;
    DBtcRuneEdict edicts[DBTC_RUNES_MAX_EDICTS];
    DInt32 edictCount;
    DStringA summary;

    DBtcRunestoneInfo();
};

class DAPI DBtcAssets
{
public:
    // LEB128 无符号 64 位整数编解码
    static DInt32 EncodeLeb128(DUInt64 v, DByte out[10]);
    static DBool DecodeLeb128(const DByte* in, DInt32 len, DInt32& pos, DUInt64& out);

    // Runes 符文名称 (A-Z, 忽略分隔符 '•'/'.') ↔ Base-26 整数 (支持 1..13 字符 64 位范围)
    static DBool EncodeRuneName(DCStr name, DUInt64& outVal);
    static DStringA DecodeRuneName(DUInt64 val);

    // 构造 Runes 符文转账 OP_RETURN OP_13 <Runestone> 输出脚本 (<= 80 字节载荷)
    static DBool BuildRunestoneTransfer(DUInt64 runeBlock, DUInt32 runeTxIndex, DUInt64 amount, DUInt32 targetOutputIdx,
                                        DInt32 pointerOutputIdx, DByte scriptOut[DBTC_MAX_SCRIPT_SIZE],
                                        DInt32& scriptLenOut, DStringA* errOut = NULL);

    // 构造 Runes 符文蚀刻 OP_RETURN OP_13 <Runestone> 输出脚本
    static DBool BuildRunestoneEtch(DCStr runeName, DCStr symbolUtf8, DUInt32 divisibility, DUInt64 premine,
                                    DByte scriptOut[DBTC_MAX_SCRIPT_SIZE], DInt32& scriptLenOut,
                                    DStringA* errOut = NULL);

    // 解码 OP_RETURN OP_13 Runestone 脚本
    static DBool DecodeRunestone(const DByte* script, DInt32 scriptLen, DBtcRunestoneInfo& out);

    // 构造标准 Ordinals 铭文信封脚本 (用于 Tapscript 铭文构造或透视验证)
    static DBool BuildOrdinalsEnvelopeScript(DCStr mimeType, const DByte* body, DInt32 bodyLen, DByte* outScript,
                                             DInt32 outCap, DInt32& outLen);

    // 启发式判定该 UTXO 是否疑似承载 Ordinals/Runes 的小额邮资输出 (<= 10000 sats)
    static DBool IsLikelyAssetPostageUtxo(DUInt64 valueSats);
};
