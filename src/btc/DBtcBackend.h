//
//  DBtcBackend.h —— 比特币主权全节点后端协议栈: Electrum (TCP/TLS + 代理/Tor) & Bitcoin Core JSON-RPC
//  Created by BTCWit Contributors.
//
//  对标 Sparrow Wallet 三模节点接入架构:
//    1. Esplora / Mempool REST (http:// / https://, 默认免配置公共节点或自建实例)
//    2. Electrum Protocol 1.4 (ssl://host:50002 / tcp://host:50001 / electrum+ssl://,
//       支持单连接 JSON-RPC 批量扫描、TLS 1.3/1.2 证书链核验与 SOCKS5/HTTP 代理含 .onion 远端解析)
//    3. Bitcoin Core JSON-RPC (bitcoincore://user:pass@127.0.0.1:8332,
//       支持 getblockchaininfo / estimatesmartfee / scantxoutset / testmempoolaccept / sendrawtransaction)
//
#pragma once

#include "DTypes.h"
#include "Base/DString.h"
#include "btc/DBtcAddress.h"
#include "btc/DBtcDescriptor.h"
#include "btc/DBtcMultisig.h"
#include "btc/DBtcNode.h"
#include "btc/DBtcTx.h"

enum DBtcBackendKind
{
    DBTC_BACKEND_ESPLORA = 0,
    DBTC_BACKEND_ELECTRUM_TLS = 1,
    DBTC_BACKEND_ELECTRUM_TCP = 2,
    DBTC_BACKEND_BITCOIN_CORE_RPC = 3
};

struct DAPI DBtcBackendConfig
{
    DStringA
        endpointUrl;  // 如 "https://mempool.space/api", "ssl://electrum.blockstream.info:50002", "bitcoincore://user:pass@127.0.0.1:8332"
    DStringA proxyUrl;      // 可选 HTTP / SOCKS5 / SOCKS4a 代理 (支持 socks5h://127.0.0.1:9050 访问 Tor .onion)
    DStringA rpcUser;       // 可选 Bitcoin Core RPC 用户名 (也可嵌在 URL 中); 析构清零
    DStringA rpcPass;       // 可选 Bitcoin Core RPC 密码; 析构清零
    DBool allowSelfSigned;  // 默认 false (fail-closed); 仅局域网自签名 Fulcrum/Electrs 显式勾选时开启
    DUInt32 timeoutMs;      // 0 = 默认 15000ms

    DBtcBackendConfig();
    DBtcBackendConfig(const DBtcBackendConfig& other);
    DBtcBackendConfig& operator=(const DBtcBackendConfig& other);
    ~DBtcBackendConfig();
};

// Electrum / Core RPC 扫描出的带来源索引 UTXO
struct DAPI DBtcScannedUtxo
{
    DBtcUtxo utxo;
    DInt32 queryIndex;    // 对应请求数组中的下标 (便于反查地址/派生分支/序号)
    DUInt64 blockHeight;  // 0 = 内存池未确认
    DBool confirmed;
    DStringA address;

    DBtcScannedUtxo();
};

struct DAPI DBtcHistoryEntry
{
    DStringA txidHex;
    DInt64 height;        // >0 已确认块高, <=0 内存池未确认
    DUInt64 blockTime;    // 区块确认 Unix 时间戳 (0 表示未知或未确认)
    DInt64 netDeltaSats;  // 该交易对本钱包的净余额变化 (+收款 / -花费)
    DInt32 queryIndex;

    DBtcHistoryEntry();
};

// 从链上历史交易逐笔倒推重建的账户余额时间轴节点 (对标 Sparrow 完整历史余额曲线)
struct DAPI DBtcBalanceTimelinePoint
{
    DUInt64 timestamp;
    DInt64 blockHeight;
    DInt64 deltaSats;
    DUInt64 balanceSats;
    DStringA txidHex;

    DBtcBalanceTimelinePoint();
};

struct DAPI DBtcBackendTestInfo
{
    DBool ok;
    DBtcBackendKind kind;
    DStringA serverBanner;
    DStringA chainName;
    DUInt64 tipHeight;
    DBool pruned;
    DStringA message;

    DBtcBackendTestInfo();
};

#define DBTC_SCAN_MAX_SLOTS 512
#define DBTC_SCAN_MAX_UTXOS 1024
#define DBTC_SCAN_MAX_HISTORY 1024

struct DAPI DBtcScannedSlot
{
    DUInt32 branch;  // 0 = 收款, 1 = 找零
    DUInt32 index;
    DStringA address;
    DStringA path;
    DUInt64 confirmedSats;
    DInt64 mempoolDeltaSats;
    DUInt64 totalSats;
    DUInt32 txCount;
    DBool pubKeyExposed;

    DBtcScannedSlot();
};

struct DAPI DBtcScannedHdUtxo
{
    DBtcUtxo utxo;
    DUInt32 branch;
    DUInt32 index;
    DBtcInputSpendKind spendKind;
    DStringA address;
    DStringA path;
    DBool confirmed;
    DUInt64 blockHeight;

    DBtcScannedHdUtxo();
};

struct DAPI DBtcWalletScanResult
{
    DBool ok;
    DBtcBackendKind backendKind;
    DUInt64 totalConfirmedSats;
    DInt64 totalMempoolDeltaSats;
    DUInt64 totalSats;
    DUInt32 nextUnusedReceiveIndex;
    DUInt32 nextUnusedChangeIndex;
    DInt32 usedReceiveCount;
    DInt32 usedChangeCount;
    DBtcScannedSlot slots[DBTC_SCAN_MAX_SLOTS];
    DInt32 slotCount;
    DBtcScannedHdUtxo utxos[DBTC_SCAN_MAX_UTXOS];
    DInt32 utxoCount;
    DBtcHistoryEntry history[DBTC_SCAN_MAX_HISTORY];
    DInt32 historyCount;
    DBtcBalanceTimelinePoint balanceTimeline[DBTC_SCAN_MAX_HISTORY];
    DInt32 balanceTimelineCount;
    DUInt64 fastFeeSatVb;
    DUInt64 halfHourFeeSatVb;
    DUInt64 hourFeeSatVb;
    DStringA message;

    DBtcWalletScanResult();
    DVoid Reset();
};

class DAPI DBtcBackend
{
public:
    // 从 URL 协议前缀自动识别后端类型 (ssl://, electrum+ssl://, tcp://, electrum://, bitcoincore://, http/https)
    static DBtcBackendKind DetectKind(DCStr endpointUrl);
    static DCStr KindToName(DBtcBackendKind kind);

    // 解析 Electrum URL -> host, port, useTls
    static DBool ParseElectrumEndpoint(DCStr url, DStringA& hostOut, DUInt16& portOut, DBool& useTlsOut,
                                       DStringA* errOut = NULL);

    // 解析 Bitcoin Core RPC URL -> http(s) URL + user + pass
    static DBool ParseCoreRpcEndpoint(DCStr url, DStringA& httpUrlOut, DStringA& userOut, DStringA& passOut,
                                      DStringA* errOut = NULL);

    // 测试后端连通性 (Electrum server.version+headers / Core getblockchaininfo / Esplora tip)
    static DBool TestConnection(const DBtcBackendConfig& cfg, DBtcBackendTestInfo& outInfo);

    // ── Electrum Protocol 1.4 同步接口 (单连接复用, 支持 JSON-RPC 批量查询) ──
    static DBool ElectrumBatchScan(const DBtcBackendConfig& cfg, const DStringA* scriptHashes, DInt32 count,
                                   DBtcAddressStats* statsOut, DBtcScannedUtxo* utxosOut, DInt32 maxUtxos,
                                   DInt32& utxoCountOut, DBtcHistoryEntry* histOut, DInt32 maxHist,
                                   DInt32& histCountOut, DStringA& errOut);

    static DBool ElectrumEstimateFees(const DBtcBackendConfig& cfg, DUInt64& fastSatVb, DUInt64& halfHourSatVb,
                                      DUInt64& hourSatVb, DStringA& errOut);

    static DBool ElectrumGetRawTx(const DBtcBackendConfig& cfg, DCStr txidHex, DStringA& rawHexOut, DStringA& errOut);

    static DBool ElectrumGetMerkle(const DBtcBackendConfig& cfg, DCStr txidHex, DUInt64 blockHeight,
                                   DBtcMerkleProofData& proofOut, DStringA& errOut);

    static DBool ElectrumBroadcast(const DBtcBackendConfig& cfg, DCStr rawTxHex, DStringA& txidOut, DStringA& errOut);

    // ── Bitcoin Core JSON-RPC 同步接口 ──
    static DBool CoreEstimateFees(const DBtcBackendConfig& cfg, DUInt64& fastSatVb, DUInt64& halfHourSatVb,
                                  DUInt64& hourSatVb, DStringA& errOut);

    static DBool CoreScanTxOutSet(const DBtcBackendConfig& cfg, const DStringA* scanObjects, DInt32 count,
                                  DBtcScannedUtxo* utxosOut, DInt32 maxUtxos, DInt32& utxoCountOut,
                                  DUInt64& totalSatsOut, DStringA& errOut);

    static DBool CoreTestMempoolAccept(const DBtcBackendConfig& cfg, DCStr rawTxHex, DBool& allowedOut,
                                       DStringA& rejectReasonOut, DStringA& errOut);

    static DBool CoreSendRawTx(const DBtcBackendConfig& cfg, DCStr rawTxHex, DStringA& txidOut, DStringA& errOut);

    static DBool CoreGetRawTx(const DBtcBackendConfig& cfg, DCStr txidHex, DStringA& rawHexOut, DStringA& errOut);

    // ── 纯离线 JSON 解析器 (供单元测试离线验证) ──
    static DBool ParseElectrumBalanceResult(DCStr json, DUInt64& confirmedSats, DInt64& unconfirmedSats);
    static DBool ParseElectrumUnspentResult(DCStr json, DInt32 queryIdx, DBtcScannedUtxo* out, DInt32 maxOut,
                                            DInt32& countOut);
    static DBool ParseElectrumHistoryResult(DCStr json, DInt32 queryIdx, DBtcHistoryEntry* out, DInt32 maxOut,
                                            DInt32& countOut);
    static DBool ParseElectrumMerkleResult(DCStr json, DUInt64 blockHeight, DBtcMerkleProofData& out);
    static DUInt64 BtcPerKbToSatVb(DDouble btcPerKb);
    static DBool ParseCoreBlockchainInfoResult(DCStr json, DStringA& chainOut, DUInt64& blocksOut, DUInt64& headersOut,
                                               DBool& prunedOut);
    static DBool ParseCoreScanTxOutSetResult(DCStr json, DBtcScannedUtxo* out, DInt32 maxOut, DInt32& countOut,
                                             DUInt64& totalSatsOut);
    static DBool ParseCoreMempoolAcceptResult(DCStr json, DBool& allowedOut, DStringA& rejectReasonOut);

    // ── HD 多地址 Gap-Limit 账户级聚合同步 (自动路由 Esplora / Electrum Batch / Bitcoin Core scantxoutset) ──
    static DBool ScanSingleWallet(const DBtcBackendConfig& cfg, const DBtcSingleDescriptor& desc, DInt32 gapLimit,
                                  DUInt32 minReceiveScan, DUInt32 minChangeScan, DBtcWalletScanResult& outResult);

    static DBool ScanMultisigWallet(const DBtcBackendConfig& cfg, const DBtcMultisigPolicy& policy, DInt32 gapLimit,
                                    DUInt32 minReceiveScan, DUInt32 minChangeScan, DBtcWalletScanResult& outResult);

    // 根据链上交易历史净变化按时间顺序重建账户完整历史余额曲线 (纯逻辑可离线单测)
    static DBool BuildBalanceTimelineFromHistory(const DBtcHistoryEntry* history, DInt32 historyCount,
                                                 DBtcBalanceTimelinePoint* outPoints, DInt32 maxPoints,
                                                 DInt32& outCount);

    // 从一组原始交易 Hex 与钱包脚本列表离线核算每笔交易对钱包的净余额变化 (供 Electrum / 离线历史重建与单测)
    static DBool ReconstructHistoryDeltasFromRawTxs(const DStringA* rawTxHexes, const DInt64* heights,
                                                    const DUInt64* blockTimes, DInt32 txCount,
                                                    const DBuffer* walletScripts, DInt32 scriptCount,
                                                    DBtcHistoryEntry* outHistory, DInt32 maxHistory, DInt32& outCount);
};
