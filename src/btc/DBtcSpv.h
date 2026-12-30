//
//  DBtcSpv.h —— 比特币 SPV 80 字节区块头链与 Proof-of-Work 难度校验器 (零 CRT, 跨平台)
//  Created by BTCWit Contributors.
//
//  核心能力:
//    1. 80 字节标准比特币区块头解析与 Double-SHA256 区块哈希计算;
//    2. Compact nBits 目标值展开 (256-bit Target) 与严格 PoW 校验 (blockHash <= target(nBits), 拦截负数/溢出/零难度);
//    3. 连续区块头链校验 (prevBlockHash 逐块首尾咬合 + 逐块 PoW 验证);
//    4. 结合区块头 80B + BIP-37/Esplora Merkle 路径完成真正无信任 SPV 交易入块验真;
//    5. 内置主网创世块 #0 与第 4 次减半块 #840,000 硬编码信任检查点。
//
#pragma once

#include "DTypes.h"
#include "Base/DString.h"
#include "btc/DBtcAddress.h"
#include "btc/DBtcInspector.h"

#define DBTC_BLOCK_HEADER_SIZE 80

struct DAPI DBtcBlockHeaderInfo
{
    DBool valid;
    DBool powValid;
    DInt32 version;
    DStringA blockHashHex;      // 64 位大端显示序 hex (0000000000...)
    DStringA prevBlockHashHex;  // 64 位大端显示序 hex
    DStringA merkleRootHex;     // 64 位大端显示序 hex
    DUInt32 timestamp;
    DUInt32 bits;
    DUInt32 nonce;
    DStringA message;

    DBtcBlockHeaderInfo();
};

struct DAPI DBtcSpvCheckpoint
{
    DUInt64 height;
    DCStr blockHashHex;
    DUInt32 timestamp;
    DUInt32 bits;
};

class DAPI DBtcSpv
{
public:
    // 获取内置硬编码安全检查点 (主网 #840000 减半区块与全 5 网 #0 创世区块)
    static DBtcSpvCheckpoint GetMainnetHalving840kCheckpoint();
    static DBtcSpvCheckpoint GetMainnetGenesisCheckpoint();
    static DBtcSpvCheckpoint GetGenesisCheckpoint(DBtcNetwork net);

    // 展开 32 位 Compact nBits 到 32 字节大端 256 位目标阈值 (严格 fail-closed 拦截负标志与溢出)
    static DBool CompactBitsToTarget256(DUInt32 nBits, DByte outTargetBE[32]);

    // 解析并校验单个 80 字节区块头及其 Proof-of-Work (可传二进制 80B 或 160 位 hex, 严格校验 target <= networkPowLimit)
    static DBool VerifyHeader80(const DByte header80[DBTC_BLOCK_HEADER_SIZE], DBtcBlockHeaderInfo& outInfo,
                                DStringA* errOut = NULL, DBtcNetwork net = DBTC_NET_MAINNET);
    static DBool VerifyHeaderHex(DCStr header160Hex, DBtcBlockHeaderInfo& outInfo, DStringA* errOut = NULL,
                                 DBtcNetwork net = DBTC_NET_MAINNET);

    // 校验连续一段 80 字节区块头链 (prevBlockHash 咬合 + 全链每块 PoW 通过 + target <= networkPowLimit)
    // expectedPrevHashHex 若非空, 要求 headers[0].prevBlockHash == expectedPrevHashHex
    static DBool VerifyHeaderChain(const DByte* headersConcat, DInt32 headerCount, DCStr expectedPrevHashHex,
                                   DStringA* outTipHashHex = NULL, DStringA* errOut = NULL,
                                   DBtcNetwork net = DBTC_NET_MAINNET);

    // 真正无信任 SPV 交易验真: 同时校验 80B 区块头 PoW 与 Merkle Proof 根哈希严格匹配 header80.merkleRoot!
    static DBool VerifyTxInclusionWithHeader80(DCStr txidHex, DUInt32 posInBlock, const DStringA* siblingsHex,
                                               DInt32 siblingCount, const DByte header80[DBTC_BLOCK_HEADER_SIZE],
                                               DBtcBlockHeaderInfo* outHdrInfo = NULL, DBtcMerkleStep* stepsOut = NULL,
                                               DInt32 maxSteps = 0, DInt32* stepCountOut = NULL,
                                               DStringA* errOut = NULL, DBtcNetwork net = DBTC_NET_MAINNET);
};
