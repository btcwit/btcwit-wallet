//
//  DBtcNode.h —— 比特币 Esplora / Mempool.space REST API 客户端 (Dream Web3 · BTC)
//  Created by BTCWit Contributors.
//
//  支持所有遵循 Esplora / Mempool.space 规范的免 Key 公共节点或自建实例:
//    - 主网默认: https://mempool.space/api (备选: https://blockstream.info/api)
//    - 测试网默认: https://mempool.space/testnet/api (或 https://mempool.space/testnet4/api)
//
//  接口覆盖:
//    1. GET  /address/:addr             → 查询链上已确认余额与内存池未确认净额 (satoshis)
//    2. GET  /address/:addr/utxo        → 拉取地址下所有可用 UTXO (txid + vout + value)
//    3. GET  /v1/fees/recommended       → 查询实时推荐矿工费率 (fastestFee / halfHourFee / hourFee, sat/vB)
//    4. POST /tx                        → 广播原始签名交易 hex, 节点返回 64 位 txid 并与本地 txid 交叉核对
//    5. GET  /tx/:txid/status           → 查询交易确认状态与打包区块高度
//
//  纯逻辑 (解析/拼装) 与网络 IO 分离, 可离线单测; IO 同时提供协程版 (Co*) 与阻塞版。
//
#pragma once

#include "DTypes.h"
#include "Base/DString.h"
#include "btc/DBtcInspector.h"
#include "btc/DBtcTx.h"

class DEventLoop;

struct DAPI DBtcNodeConfig
{
    DStringA baseUrl;   // 如 "https://mempool.space/api" (末尾 '/' 自动剥除)
    DStringA apiKey;    // 可选 Authorization Bearer token; 析构自动清零
    DStringA proxyUrl;  // 可选 HTTP/SOCKS5 代理 URL (如 "http://127.0.0.1:7890" / "socks5://127.0.0.1:10808"); 析构清零
    DUInt32 timeoutMs;  // 0 = 默认 15000ms

    DBtcNodeConfig();
    DBtcNodeConfig(const DBtcNodeConfig& other);
    DBtcNodeConfig& operator=(const DBtcNodeConfig& other);
    ~DBtcNodeConfig()
    {
        apiKey.Zero();
        proxyUrl.Zero();
    }
};

struct DAPI DBtcBroadcast
{
    DBool ok;
    DInt32 httpStatus;
    DStringA txid;      // 节点返回的 64 位 hex txid
    DBool txidMatches;  // 节点返回的 txid 是否与本地计算的 txid 完全一致
    DStringA message;   // 错误说明或状态摘要

    DBtcBroadcast();
};

struct DAPI DBtcTxReceipt
{
    DBool found;          // 链上或内存池中是否已存在该交易
    DBool confirmed;      // 是否已打包进区块
    DUInt64 blockHeight;  // 打包块高 (未确认时为 0)
    DStringA blockHash;   // 区块哈希
    DStringA message;

    DBtcTxReceipt();
};

// 地址余额与抗量子公钥暴露统计 (来自 GET /address/:addr)
struct DAPI DBtcAddressStats
{
    DUInt64 confirmedSats;
    DInt64 mempoolDeltaSats;
    DUInt64 totalSats;
    DUInt32 fundedTxoCount;
    DUInt32 spentTxoCount;
    DUInt32 txCount;
    DUInt32 mempoolFundedCount;
    DUInt32 mempoolSpentCount;

    DBtcAddressStats();
    DBool IsPubKeyExposed() const
    {
        return spentTxoCount > 0 || mempoolSpentCount > 0;
    }
};

// 单个交易输出的花费去向 (来自 GET /tx/:txid/outspends)
struct DAPI DBtcOutspend
{
    DBool spent;
    DStringA spentByTxid;
    DUInt32 spentByVin;
    DBool confirmed;

    DBtcOutspend();
};

// 区块头与打包实况摘要 (来自 GET /block/:hash)
struct DAPI DBtcBlockInfo
{
    DBool found;
    DStringA blockHash;
    DUInt64 height;
    DUInt64 timestamp;
    DUInt32 txCount;
    DUInt32 sizeBytes;
    DUInt32 weightUnits;
    DStringA merkleRoot;
    DStringA prevBlockHash;

    DBtcBlockInfo();
};

// 交易在区块中的默克尔证明 (来自 GET /tx/:txid/merkle-proof)
struct DAPI DBtcMerkleProofData
{
    DBool found;
    DUInt64 blockHeight;
    DUInt32 posInBlock;
    DStringA siblings[DBTC_INSPECT_MAX_MERKLE_DEPTH];
    DInt32 siblingCount;

    DBtcMerkleProofData();
};

// Esplora 地址单笔历史交易净变动 (来自 GET /address/:addr/txs)
struct DAPI DBtcAddrTxItem
{
    DStringA txidHex;
    DInt64 blockHeight;   // >0 已确认块高, <=0 内存池未确认
    DUInt64 blockTime;    // Unix 秒
    DInt64 netDeltaSats;  // 本地址在该交易中的净增减 (+收款 -花费)

    DBtcAddrTxItem();
};

// 全生命周期交易详情 (结构体较大, 请使用 ::new (DNewNothrow) 在堆上分配)
struct DAPI DBtcTxFullDetail
{
    DBool found;
    DBool confirmed;
    DStringA txidHex;
    DUInt64 feeSats;
    DUInt64 totalInSats;
    DUInt64 totalOutSats;
    DUInt32 weightUnits;
    DUInt32 sizeBytes;
    DUInt32 vsize;
    DUInt64 feeRateSatVb;

    // 链上 / 内存池状态
    DUInt64 tipHeight;
    DUInt64 blockHeight;
    DStringA blockHash;
    DUInt64 blockTime;
    DUInt64 confirmations;
    DUInt64 mempoolFastFee;
    DUInt64 mempoolHalfFee;
    DUInt64 mempoolHourFee;
    DStringA mempoolEtaDesc;

    // 各输入前置金额与地址 (来自 GET /tx/:txid vin[].prevout)
    DUInt64 inputPrevValues[DBTC_INSPECT_MAX_INPUTS];
    DStringA inputPrevAddrs[DBTC_INSPECT_MAX_INPUTS];
    DInt32 inputPrevCount;

    // 各输出花费去向 (来自 GET /tx/:txid/outspends)
    DBtcOutspend outspends[DBTC_INSPECT_MAX_OUTPUTS];
    DInt32 outspendCount;

    // 打包区块实况与本地 SPV 默克尔验真
    DBtcBlockInfo blockInfo;
    DBtcMerkleProofData merkleProof;
    DBool merkleVerified;
    DStringA computedMerkleRoot;
    DBtcMerkleStep merkleSteps[DBTC_INSPECT_MAX_MERKLE_DEPTH];
    DInt32 merkleStepCount;

    // 完整原始字节解剖结果 (来自 GET /tx/:txid/hex)
    DBtcDecodedTx decoded;
    DStringA message;

    DBtcTxFullDetail();
    DVoid Reset();
};

class DAPI DBtcNode
{
public:
    // ---- 纯逻辑 (无 IO, 可离线单测) ----
    // 字节数组转小写十六进制 (供 POST /tx 广播请求体使用)
    static DStringA BuildBroadcastHexBody(const DByte* rawTx, DInt32 rawLen);

    // 解析 GET /address/:addr 回复: 计算 confirmedSats 与 mempoolDeltaSats, totalSats = max(0, confirmed + mempoolDelta)
    static DBool ParseAddressBalance(DCStr json, DUInt64& confirmedSats, DInt64& mempoolDeltaSats,
                                     DUInt64& totalSatsOut, DStringA& err);

    // 解析 GET /address/:addr 完整统计 (含 spent_txo_count, 用于判定 P2WPKH 地址是否曾出账并暴露公钥)
    static DBool ParseAddressStats(DCStr json, DBtcAddressStats& out, DStringA& err);

    // 解析 GET /address/:addr/utxo 回复的 JSON 数组
    static DBool ParseUtxoList(DCStr json, DBtcUtxo* utxosOut, DInt32 maxUtxos, DInt32& countOut, DStringA& err);

    // 解析 GET /v1/fees/recommended 或 /fee-estimates 回复的推荐费率 (sat/vB)
    static DBool ParseFeeEstimates(DCStr json, DUInt64& fastestSatVb, DUInt64& halfHourSatVb, DUInt64& hourSatVb,
                                   DStringA& err);

    // 解析 POST /tx 广播回复 (HTTP 200 时正文即 64 位 hex txid)
    static DBool ParseBroadcast(DCStr body, DInt32 httpStatus, DBtcBroadcast& out);

    // 解析 GET /tx/:txid/status 回复
    static DBool ParseTxStatus(DCStr json, DBtcTxReceipt& out);

    // 解析 GET /tx/:txid、/tx/:txid/merkle-proof、/block/:hash、/tx/:txid/outspends (纯逻辑可离线单测)
    static DBool ParseTxSummaryJson(DCStr json, DBtcTxFullDetail& out, DStringA& err);
    static DBool ParseMerkleProofJson(DCStr json, DBtcMerkleProofData& out, DStringA& err);
    static DBool ParseBlockInfoJson(DCStr json, DBtcBlockInfo& out, DStringA& err);
    static DBool ParseOutspendsJson(DCStr json, DBtcOutspend* outspends, DInt32 maxCount, DInt32& countOut,
                                    DStringA& err);

    // ---- IO: 协程版 ----
    static DBool CoGetBalance(DEventLoop* loop, const DBtcNodeConfig& cfg, DCStr address, DUInt64& totalSatsOut,
                              DUInt64* confirmedSatsOut = NULL, DStringA* err = NULL);
    static DBool CoGetAddressStats(DEventLoop* loop, const DBtcNodeConfig& cfg, DCStr address, DBtcAddressStats& out,
                                   DStringA* err = NULL);
    static DBool CoGetAddressTxs(DEventLoop* loop, const DBtcNodeConfig& cfg, DCStr address, DBtcAddrTxItem* outItems,
                                 DInt32 maxItems, DInt32& outCount, DStringA* err = NULL);
    static DBool ParseAddressTxsJson(DCStr json, DCStr targetAddress, DBtcAddrTxItem* outItems, DInt32 maxItems,
                                     DInt32& outCount, DStringA* err = NULL);
    static DBool CoGetUtxos(DEventLoop* loop, const DBtcNodeConfig& cfg, DCStr address, DBtcUtxo* utxosOut,
                            DInt32 maxUtxos, DInt32& countOut, DStringA* err = NULL);
    static DBool CoGetRecommendedFee(DEventLoop* loop, const DBtcNodeConfig& cfg, DUInt64& fastestSatVb,
                                     DUInt64& halfHourSatVb, DUInt64& hourSatVb, DStringA* err = NULL);
    static DBool CoGetTransactionStatus(DEventLoop* loop, const DBtcNodeConfig& cfg, DCStr txidHex, DBtcTxReceipt& out);
    static DBool CoGetTxFullDetail(DEventLoop* loop, const DBtcNodeConfig& cfg, DCStr txidHex, DBool testnet,
                                   DBtcTxFullDetail& out);
    static DBool CoBroadcastRawTx(DEventLoop* loop, const DBtcNodeConfig& cfg, const DByte* rawTx, DInt32 rawLen,
                                  DBtcBroadcast& out);
    static DBool CoGetTipHeaderHex(DEventLoop* loop, const DBtcNodeConfig& cfg, DUInt64& outHeight,
                                   DStringA& outHeader160Hex, DStringA* err = NULL);
    static DBool CoGetFiatPricesJson(DEventLoop* loop, const DBtcNodeConfig& cfg, DStringA& outJson,
                                     DStringA* err = NULL);
    static DBool CoPostPayJoinPsbt(DEventLoop* loop, DCStr pjEndpointUrl, DCStr proxyUrl, DCStr fallbackPsbtBase64,
                                   DUInt64 minFeeRateSatVb, DStringA& outProposalPsbtBase64, DStringA* err = NULL);
    static DBool CoPostPayJoinV2Ohttp(DEventLoop* loop, DCStr ohttpRelayUrl, DCStr proxyUrl, const DByte* encapReqBytes,
                                      DInt32 encapReqLen, DBuffer& outEncapResp, DStringA* err = NULL);

    // 一条龙 BTC 转账:
    //   1. 由私钥派生付款方 P2WPKH 地址 (按收款地址自动识别主网 bc1q 或测试网 tb1q)
    //   2. 拉取付款地址下的可用 UTXO 列表
    //   3. 若 feeRateSatVb == 0 则向节点查询实时 halfHourFee (失败兜底 2 sat/vB)
    //   4. 调用 DBtcTx::SelectCoinsAndBuildP2WPKH 选币、找零并完成 BIP-143 签名
    //   5. POST /tx 广播并核对返回的 txid
    static DBool CoTransferBtc(DEventLoop* loop, const DBtcNodeConfig& cfg, const DByte sk[DBTC_PRIVKEY_SIZE],
                               DCStr toAddress, DUInt64 amountSats, DUInt64 feeRateSatVb, DBtcSignedTx& signedOut,
                               DBtcBroadcast& broadcastOut);

    // ---- IO: 阻塞版 ----
    static DBool GetBalance(const DBtcNodeConfig& cfg, DCStr address, DUInt64& totalSatsOut,
                            DUInt64* confirmedSatsOut = NULL, DStringA* err = NULL);
    static DBool GetAddressStats(const DBtcNodeConfig& cfg, DCStr address, DBtcAddressStats& out, DStringA* err = NULL);
    static DBool GetAddressTxs(const DBtcNodeConfig& cfg, DCStr address, DBtcAddrTxItem* outItems, DInt32 maxItems,
                               DInt32& outCount, DStringA* err = NULL);
    static DBool GetUtxos(const DBtcNodeConfig& cfg, DCStr address, DBtcUtxo* utxosOut, DInt32 maxUtxos,
                          DInt32& countOut, DStringA* err = NULL);
    static DBool GetRecommendedFee(const DBtcNodeConfig& cfg, DUInt64& fastestSatVb, DUInt64& halfHourSatVb,
                                   DUInt64& hourSatVb, DStringA* err = NULL);
    static DBool GetTransactionStatus(const DBtcNodeConfig& cfg, DCStr txidHex, DBtcTxReceipt& out);
    static DBool GetTxFullDetail(const DBtcNodeConfig& cfg, DCStr txidHex, DBool testnet, DBtcTxFullDetail& out);
    static DBool BroadcastRawTx(const DBtcNodeConfig& cfg, const DByte* rawTx, DInt32 rawLen, DBtcBroadcast& out);
    static DBool TransferBtc(const DBtcNodeConfig& cfg, const DByte sk[DBTC_PRIVKEY_SIZE], DCStr toAddress,
                             DUInt64 amountSats, DUInt64 feeRateSatVb, DBtcSignedTx& signedOut,
                             DBtcBroadcast& broadcastOut);
    static DBool GetTipHeaderHex(const DBtcNodeConfig& cfg, DUInt64& outHeight, DStringA& outHeader160Hex,
                                 DStringA* err = NULL);
    static DBool GetFiatPricesJson(const DBtcNodeConfig& cfg, DStringA& outJson, DStringA* err = NULL);
    static DBool PostPayJoinPsbt(DCStr pjEndpointUrl, DCStr proxyUrl, DCStr fallbackPsbtBase64, DUInt64 minFeeRateSatVb,
                                 DStringA& outProposalPsbtBase64, DStringA* err = NULL);
    static DBool PostPayJoinV2Ohttp(DCStr ohttpRelayUrl, DCStr proxyUrl, const DByte* encapReqBytes, DInt32 encapReqLen,
                                    DBuffer& outEncapResp, DStringA* err = NULL);
};
