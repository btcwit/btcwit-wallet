//
//  DBtcP2p.h —— 比特币原生 P2P 区块头同步与 BIP-157/158 Neutrino 紧致过滤器引擎 (零 CRT, 跨平台)
//  Created by BTCWit Contributors.
//
//  完全脱离中心化 Esplora / Electrum 节点，直接与比特币 P2P 全节点 TCP / Tor SOCKS5 通信:
//    1. 完整比特币 P2P 线协议编解码 (Mainnet / Testnet3 / Testnet4 / Signet / Regtest 魔数, 24B 头 + SHA256d 校验);
//    2. version (70016) / verack / ping-pong / getheaders / headers 全流程握手与批量 80B 区块头拉取;
//    3. 每一批拉回的 80B 区块头均经 DBtcSpv::VerifyHeaderChain 执行严格本地 PoW 难度 + 链咬合验真;
//    4. BIP-158 Golomb-Coded Sets (GCS, P=19, M=784931, SipHash-2-4) 紧致区块过滤器编码与 O(N) 线性匹配器。
//
#pragma once

#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Base/DString.h"
#include "btc/DBtcAddress.h"
#include "btc/DBtcSpv.h"
#include "btc/DBtcTx.h"

#define DBTC_P2P_HEADER_SIZE 24
#define DBTC_P2P_PROTOCOL_VERSION 70016
#define DBTC_P2P_SERVICE_WITNESS (1ULL << 3)
#define DBTC_P2P_SERVICE_COMPACT_FILTERS (1ULL << 6)
#define DBTC_P2P_INV_WITNESS_BLOCK 0x40000002u
#define DBTC_P2P_MAX_EXTRACTED_UTXOS 256
#define DBTC_P2P_MAX_EXTRACTED_SPENTS 256

struct DAPI DBtcP2pPeerInfo
{
    DInt32 protocolVersion;
    DUInt64 services;
    DInt64 timestamp;
    DStringA userAgent;
    DInt32 startHeight;
    DBool supportsWitness;
    DBool supportsCompactFilters;

    DBtcP2pPeerInfo();
};

struct DAPI DBtcP2pSyncResult
{
    DBool ok;
    DStringA peerEndpoint;
    DBtcP2pPeerInfo peer;
    DInt32 headersSynced;
    DUInt64 newTipHeight;
    DStringA newTipHashHex;
    DStringA newTipHeader160Hex;
    DBuffer syncedHeaders80Concat;  // 本次通过 PoW 验真的连续 80B 区块头拼接流 (可供本地 headers.bin 持久化)
    DStringA message;

    DBtcP2pSyncResult();
};

#define DBTC_P2P_MAX_FILTER_MATCHES 64

struct DAPI DBtcP2pFilterScanResult
{
    DBool ok;
    DStringA peerEndpoint;
    DBtcP2pPeerInfo peer;
    DInt32 filtersScanned;
    DInt32 matchedCount;
    DStringA matchedBlockHashesHex[DBTC_P2P_MAX_FILTER_MATCHES];
    DStringA message;

    DBtcP2pFilterScanResult();
};

struct DAPI DBtcP2pBlockUtxo
{
    DStringA txidHex;
    DUInt32 vout;
    DUInt64 valueSats;
    DInt32 watchScriptIndex;
    DStringA blockHashHex;
    DUInt32 blockTime;

    DBtcP2pBlockUtxo();
};

struct DAPI DBtcP2pSpentOutpoint
{
    DStringA prevTxidHex;
    DUInt32 prevVout;
    DStringA spendingTxidHex;
    DStringA blockHashHex;

    DBtcP2pSpentOutpoint();
};

struct DAPI DBtcP2pBlockParseResult
{
    DBool ok;
    DStringA peerEndpoint;
    DBtcP2pPeerInfo peer;
    DInt32 blocksFetched;
    DInt32 txCount;
    DInt32 utxoCount;
    DBtcP2pBlockUtxo utxos[DBTC_P2P_MAX_EXTRACTED_UTXOS];
    DInt32 spentCount;
    DBtcP2pSpentOutpoint spents[DBTC_P2P_MAX_EXTRACTED_SPENTS];
    DUInt64 totalReceivedSats;
    DStringA message;

    DBtcP2pBlockParseResult();
};

class DAPI DBtcP2p
{
public:
    // ── 1. 网络魔数与默认端口 ──
    static DUInt32 GetNetworkMagic(DBtcNetwork net);
    static DUInt16 GetDefaultPort(DBtcNetwork net);

    // ── 2. P2P 线协议消息帧编解码 (纯逻辑可离线单测) ──
    static DBool BuildMessage(DBtcNetwork net, DCStr command, const DByte* payload, DInt32 payloadLen,
                              DBuffer& outFrame);
    static DBool ParseMessageHeader(const DByte hdr24[DBTC_P2P_HEADER_SIZE], DBtcNetwork expectedNet,
                                    DStringA& outCommand, DUInt32& outPayloadLen, DByte outChecksum4[4]);
    static DBool VerifyPayloadChecksum(const DByte* payload, DInt32 payloadLen, const DByte expected4[4]);

    static DBool BuildVersionPayload(DUInt64 services, DInt32 startHeight, DCStr userAgent, DBuffer& outPayload);
    static DBool ParseVersionPayload(const DByte* payload, DInt32 payloadLen, DBtcP2pPeerInfo& outInfo);

    static DBool BuildGetHeadersPayload(const DByte (*locatorHashesBE)[32], DInt32 locatorCount, DBuffer& outPayload);
    static DBool ParseHeadersPayload(const DByte* payload, DInt32 payloadLen, DBuffer& outHeaders80Concat,
                                     DInt32& outHeaderCount);

    // ── 3. BIP-157 紧致过滤器 P2P 线协议编解码与过滤器头链校验 ──
    static DBool BuildGetCFHeadersPayload(DByte filterType, DUInt32 startHeight, const DByte stopHashBE[32],
                                          DBuffer& outPayload);
    static DBool ParseCFHeadersPayload(const DByte* payload, DInt32 len, DByte& outFilterType, DByte outStopHashBE[32],
                                       DByte outPrevFilterHeaderBE[32], DBuffer& outFilterHashes32ConcatBE,
                                       DInt32& outCount);
    static DBool ComputeNextFilterHeader(const DByte prevFilterHeaderBE[32], const DByte* gcsFilter, DInt32 filterLen,
                                         DByte outNextHeaderBE[32]);
    static DBool ComputeNextFilterHeaderFromHash(const DByte prevFilterHeaderBE[32], const DByte filterHashBE[32],
                                                 DByte outNextHeaderBE[32]);
    static DBool BuildGetCFiltersPayload(DByte filterType, DUInt32 startHeight, const DByte stopHashBE[32],
                                         DBuffer& outPayload);
    static DBool ParseCFilterPayload(const DByte* payload, DInt32 len, DByte& outFilterType, DByte outBlockHashBE[32],
                                     DBuffer& outGcsFilter);

    // ── 4. BIP-158 Golomb-Coded Sets (GCS) 紧致区块过滤器 (P=19, M=784931, SipHash-2-4) ──
    static DBool BuildCompactBlockFilter(const DByte blockHashBE[32], const DBuffer* scriptPubKeys, DInt32 scriptCount,
                                         DBuffer& outGcsFilter, DStringA* errOut = NULL);
    static DBool MatchCompactBlockFilter(const DByte blockHashBE[32], const DByte* gcsFilter, DInt32 filterLen,
                                         const DBuffer* watchScripts, DInt32 watchCount, DBool& outMatched,
                                         DStringA* errOut = NULL);

    // ── 5. 本地 Neutrino 区块头链二进制存储 (headers.bin, 原子写 + FileOpenReadBeneathNoFollow 防逃逸) ──
    static DBool SaveHeaderChainFile(DCStr baseDir, DCStr relFileName, const DByte* headersConcat80, DInt32 count,
                                     DUInt64 startHeight, DStringA* errOut = NULL);
    static DBool LoadHeaderChainFile(DCStr baseDir, DCStr relFileName, DBuffer& outHeadersConcat80, DInt32& outCount,
                                     DUInt64& outStartHeight, DStringA* errOut = NULL);

    // ── 6. 实时直连比特币 P2P 节点同步并 PoW 验真区块头链 (支持 TCP 直连与 SOCKS5 / Tor 代理) ──
    // peerHostPort: 如 "127.0.0.1:8333" 或 "seed.bitcoin.sipa.be:8333" 或 "xxx.onion:8333"
    // anchorHeight / anchorHashHex: 已知起点块高与大端哈希 (留空时主网默认从 #840,000 减半检查点起同步)
    static DBool SyncHeadersFromPeer(DCStr peerHostPort, DBtcNetwork net, DUInt64 anchorHeight, DCStr anchorHashHex,
                                     DCStr proxyUrl, DInt32 maxBatches, DUInt32 timeoutMs, DBtcP2pSyncResult& outRes);

    // ── 7. 实时直连支持 NODE_COMPACT_FILTERS (BIP-157) 的 P2P 全节点下载并匹配本地钱包脚本过滤器 ──
    static DBool ScanCompactFiltersFromPeer(DCStr peerHostPort, DBtcNetwork net, DUInt32 startHeight,
                                            const DByte stopHashBE[32], const DBuffer* watchScripts, DInt32 watchCount,
                                            DCStr proxyUrl, DUInt32 timeoutMs, DBtcP2pFilterScanResult& outRes);

    // ── 8. BIP-157/158 Neutrino 闭环最后一步: getdata (MSG_WITNESS_BLOCK) 拉取命中区块、验真 PoW/Merkle 并提取 UTXO ──
    static DBool BuildGetDataPayload(DUInt32 invType, const DByte (*hashesBE)[32], DInt32 count, DBuffer& outPayload);
    static DBool ParseBlockAndExtractWalletUtxos(const DByte* rawBlock, DInt32 rawLen, DBtcNetwork net,
                                                 const DByte* expectedBlockHashBE, const DBuffer* watchScripts,
                                                 DInt32 watchCount, const DBtcUtxo* knownOutpoints, DInt32 knownCount,
                                                 DBtcP2pBlockParseResult& outRes);
    static DBool FetchMatchedBlocksFromPeer(DCStr peerHostPort, DBtcNetwork net, const DByte (*blockHashesBE)[32],
                                            DInt32 blockCount, const DBuffer* watchScripts, DInt32 watchCount,
                                            const DBtcUtxo* knownOutpoints, DInt32 knownCount, DCStr proxyUrl,
                                            DUInt32 timeoutMs, DBtcP2pBlockParseResult& outRes);
};
