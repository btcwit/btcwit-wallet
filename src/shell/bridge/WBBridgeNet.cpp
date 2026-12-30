//
//  WBBridgeNet.cpp -- Backend probe, wallet scan/cache, SPV headers, P2P BIP-157/158 filters, Tor, fiat & balance history RPCs
//
#include "shell/bridge/WBBridgeInternal.h"

using namespace WBBridgeDetail;

static DVoid _OnBtcBackendTest(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA rpcUrl = HAJson::Str(a, "rpcUrl");
    rpcUrl.Trim();
    DStringA chainKey = HAJson::Str(a, "chain");
    const DBool testnet = HAJson::Flag(a, "testnet", false);
    if (rpcUrl.IsEmpty())
    {
        DStringA ck, exp, err;
        if (!_ResolveBtcRpcUrl(a, testnet, ck, rpcUrl, exp, err))
        {
            rep.Reject("ESCHEME", err.GetStr());
            return;
        }
    }
    else
    {
        DStringA err;
        if (!_IsAllowedRpcEndpointUrl(rpcUrl, &err))
        {
            rep.Reject("ESCHEME", err.GetStr());
            return;
        }
    }
    WBRpcJob* job = ::new (DNewNothrow) WBRpcJob();
    if (!job)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    job->op = WB_RPC_BTC_BACKEND_TEST;
    job->rep = rep;
    job->family = DWEB3_FAMILY_BTC;
    job->chainKey = chainKey;
    job->rpcUrl = rpcUrl;
    job->btcAllowSelfSigned = HAJson::Flag(a, "allowSelfSigned", false);
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Web3 network task queue is full or worker thread unavailable");
    }
}

static DVoid _OnBtcWalletScan(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBool testnet = HAJson::Flag(a, "testnet", false);
    const DBtcNetwork btcNet = _BtcNetFromChainKey(chainStr.GetStr(), testnet);
    const DBool isTest = DBtcAddress::IsTestNetwork(btcNet);
    const DBool taprootFlag = HAJson::Flag(a, "btcTaproot", false);
    DStringA addrKindStr = HAJson::Str(a, "addrKind");
    const DBtcInputSpendKind spendKind = _ParseBtcSpendKind(addrKindStr.GetStr(), taprootFlag);
    DInt32 gapLimit = (DInt32)HAJson::Int(a, "gapLimit", 6);
    if (gapLimit < 2) gapLimit = 2;
    if (gapLimit > 50) gapLimit = 50;

    WBWallet w;
    if (walletId.IsEmpty() || !WBStore::GetById(walletId, &w))
    {
        rep.Reject("EWALLET", "Please select a BTC wallet first");
        return;
    }

    DStringA chainKey, rpcUrl, explorerPrefix, rpcErr;
    if (!_ResolveBtcRpcUrl(a, isTest, chainKey, rpcUrl, explorerPrefix, rpcErr))
    {
        rep.Reject("ESCHEME", rpcErr.GetStr());
        return;
    }

    WBRpcJob* job = ::new (DNewNothrow) WBRpcJob();
    if (!job)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    job->op = WB_RPC_BTC_WALLET_SCAN;
    job->rep = rep;
    job->family = DWEB3_FAMILY_BTC;
    job->walletId = walletId;
    job->chainKey = chainKey;
    job->rpcUrl = rpcUrl;
    job->btcNet = btcNet;
    job->btcSpendKind = spendKind;
    job->btcGapLimit = gapLimit;
    job->btcAllowSelfSigned = HAJson::Flag(a, "allowSelfSigned", false);
    job->multisigSpendIndex = (DUInt32)(w.btcReceiveIndex > 0 ? w.btcReceiveIndex : 0);
    job->multisigChangeIndex = (DUInt32)(w.btcChangeIndex > 0 ? w.btcChangeIndex : 0);

    if (w.btcIsMultisig)
    {
        job->multisigDescriptor = w.btcMultisigDescriptor;
    }
    else if (w.btcIsMiniscript)
    {
        job->address = w.btcAddress;
    }
    else
    {
        DStringA descErr;
        if (!WBStore::ExportWalletSingleDescriptor(walletId, spendKind, btcNet, job->btcSingleDesc, &descErr))
        {
            delete job;
            rep.Reject("EDESC", descErr.IsEmpty() ? "This wallet does not support HD multi-address aggregate scanning" : descErr.GetStr());
            return;
        }
    }
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Web3 network task queue is full or worker thread unavailable");
    }
}


static DVoid _OnBtcWalletScanCache(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBool isTest =
        DBtcAddress::IsTestNetwork(_BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false)));
    DStringA chainKey = !chainStr.IsEmpty() ? chainStr : DStringA(isTest ? "btc-testnet" : "btc");
    DStringA addrKindStr = HAJson::Str(a, "addrKind");
    const DBool taprootFlag = HAJson::Flag(a, "btcTaproot", false);
    const DBtcInputSpendKind spendKind = _ParseBtcSpendKind(addrKindStr.GetStr(), taprootFlag);
    DCStr kindSuffix = (spendKind == DBTC_SPEND_P2TR)
                           ? "_p2tr"
                           : ((spendKind == DBTC_SPEND_P2SH_P2WPKH)
                                  ? "_p2sh"
                                  : ((spendKind == DBTC_SPEND_P2PKH_LEGACY) ? "_p2pkh" : "_p2wpkh"));
    DStringA cacheKey = chainKey + kindSuffix;
    DStringA cachedJson;
    DBool loaded = !walletId.IsEmpty() && WBStore::LoadWalletScanCacheJson(walletId, cacheKey.GetStr(), cachedJson);
    if (!loaded && addrKindStr.IsEmpty() && !taprootFlag && !walletId.IsEmpty())
    {
        loaded = WBStore::LoadWalletScanCacheJson(walletId, chainKey.GetStr(), cachedJson);
    }
    if (!loaded || cachedJson.IsEmpty() || cachedJson.GetStr()[0] != '{')
    {
        rep.Resolve("{\"ok\":true,\"cached\":false}");
        return;
    }
    DJsonValue probe;
    const DBool validJson =
        (DJson::Parse(&probe, cachedJson.GetStr()) == DJSON_PARSE_OK && DJson::Get_type(&probe) == DJSON_TYPE_JSON);
    DJson::FreeValue(&probe);
    if (!validJson)
    {
        rep.Resolve("{\"ok\":true,\"cached\":false}");
        return;
    }
    DStringA out("{\"ok\":true,\"cached\":true,\"scan\":");
    out.Append(cachedJson);
    out.Append("}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcSpvStatus(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork spvNet = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));
    const DBool isTest = DBtcAddress::IsTestNetwork(spvNet);
    DStringA chainKey = !chainStr.IsEmpty() ? chainStr : DStringA(isTest ? "btc-testnet" : "btc");

    const DBtcSpvCheckpoint cp840k = DBtcSpv::GetMainnetHalving840kCheckpoint();
    const DBtcSpvCheckpoint cp0 = DBtcSpv::GetMainnetGenesisCheckpoint();

    DUInt64 tipHeight = 0;
    DStringA tipHdrHex, tipHashHex;
    const DBool hasTip = WBStore::LoadSpvTipHeader(chainKey.GetStr(), tipHeight, tipHdrHex, &tipHashHex);
    DBtcBlockHeaderInfo tipInfo;
    const DBool tipPowOk = hasTip && DBtcSpv::VerifyHeaderHex(tipHdrHex.GetStr(), tipInfo, NULL, spvNet);

    DStringA out("{\"ok\":true,\"chain\":\"");
    out.Append(HAJson::Esc(chainKey));
    out.Append("\",\"genesisCheckpoint\":{\"height\":");
    out.Append(_FmtU64Plain(cp0.height));
    out.Append(",\"hash\":\"");
    out.Append(HAJson::Esc(cp0.blockHashHex));
    out.Append("\"},\"halvingCheckpoint\":{\"height\":");
    out.Append(_FmtU64Plain(cp840k.height));
    out.Append(",\"hash\":\"");
    out.Append(HAJson::Esc(cp840k.blockHashHex));
    out.Append("\"},\"hasTip\":");
    out.Append(HAJson::Bool(hasTip && tipPowOk));
    if (hasTip && tipPowOk)
    {
        out.Append(",\"tipHeight\":");
        out.Append(_FmtU64Plain(tipHeight));
        out.Append(",\"tipHash\":\"");
        out.Append(HAJson::Esc(tipInfo.blockHashHex));
        out.Append("\",\"tipPrevHash\":\"");
        out.Append(HAJson::Esc(tipInfo.prevBlockHashHex));
        out.Append("\",\"tipMerkleRoot\":\"");
        out.Append(HAJson::Esc(tipInfo.merkleRootHex));
        out.Append("\",\"tipTimestamp\":");
        out.Append(_FmtU64Plain((DUInt64)tipInfo.timestamp));
        out.Append(",\"tipBits\":");
        out.Append(_FmtU64Plain((DUInt64)tipInfo.bits));
        out.Append(",\"tipHeaderHex\":\"");
        out.Append(HAJson::Esc(tipHdrHex));
        out.Append("\"");
    }
    out.Append("}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcSpvVerifyHeader(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA hdrHex = HAJson::Str(a, "headerHex");
    hdrHex.Trim();
    DUInt64 height = 0;
    _ReadU64Field(a, "height", 0, height, NULL);
    const DBool saveAsTip = HAJson::Flag(a, "saveAsTip", false);
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork spvNet = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));
    const DBool isTest = DBtcAddress::IsTestNetwork(spvNet);
    DStringA chainKey = !chainStr.IsEmpty() ? chainStr : DStringA(isTest ? "btc-testnet" : "btc");

    DBtcBlockHeaderInfo info;
    DStringA err;
    if (!DBtcSpv::VerifyHeaderHex(hdrHex.GetStr(), info, &err, spvNet))
    {
        rep.Reject("EPOW", err.IsEmpty() ? "80-byte block header PoW verification failed" : err.GetStr());
        return;
    }
    DBool savedTip = false;
    if (saveAsTip)
    {
        // 禁止未链式衔接的独立单区块头直接覆盖本地已持久化 SPV 链顶（防伪造低难度孤块覆写链顶）
        DUInt64 curH = 0;
        DStringA curHdrHex, curHashHex;
        const DBool hasCurTip = WBStore::LoadSpvTipHeader(chainKey.GetStr(), curH, curHdrHex, &curHashHex);
        const DBtcSpvCheckpoint cp0 = DBtcSpv::GetMainnetGenesisCheckpoint();
        const DBtcSpvCheckpoint cp840k = DBtcSpv::GetMainnetHalving840kCheckpoint();
        const DBool matchesCheckpoint =
            (spvNet == DBTC_NET_MAINNET) && ((height == cp0.height && cp0.blockHashHex != NULL &&
                                              info.blockHashHex.CompareNoCase(cp0.blockHashHex) == 0) ||
                                             (height == cp840k.height && cp840k.blockHashHex != NULL &&
                                              info.blockHashHex.CompareNoCase(cp840k.blockHashHex) == 0));
        const DBool extendsCurTip = hasCurTip && !curHashHex.IsEmpty() && (curH < ~0ULL) && (height == curH + 1ULL) &&
                                    (info.prevBlockHashHex.CompareNoCase(curHashHex.GetStr()) == 0);
        if (!matchesCheckpoint && !extendsCurTip)
        {
            rep.Reject("ESPV_UNCHAINED",
                       "Standalone header verification cannot overwrite the persisted SPV tip; only a trusted checkpoint or "
                       "contiguous extension of the current tip is allowed. Use P2P header sync instead");
            return;
        }
        savedTip = WBStore::SaveSpvTipHeader(chainKey.GetStr(), height, hdrHex.GetStr(), NULL);
    }
    DStringA out("{\"ok\":true,\"powValid\":");
    out.Append(HAJson::Bool(info.powValid));
    out.Append(",\"blockHash\":\"");
    out.Append(HAJson::Esc(info.blockHashHex));
    out.Append("\",\"prevBlockHash\":\"");
    out.Append(HAJson::Esc(info.prevBlockHashHex));
    out.Append("\",\"merkleRoot\":\"");
    out.Append(HAJson::Esc(info.merkleRootHex));
    out.Append("\",\"version\":");
    out.Append(HAJson::Num(info.version));
    out.Append(",\"timestamp\":");
    out.Append(_FmtU64Plain((DUInt64)info.timestamp));
    out.Append(",\"bits\":");
    out.Append(_FmtU64Plain((DUInt64)info.bits));
    out.Append(",\"nonce\":");
    out.Append(_FmtU64Plain((DUInt64)info.nonce));
    out.Append(",\"savedAsTip\":");
    out.Append(HAJson::Bool(savedTip));
    out.Append("}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcSpvSyncTip(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork btcNet = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));
    const DBool isTest = DBtcAddress::IsTestNetwork(btcNet);
    DStringA chainKey, rpcUrl, explorerPrefix, rpcErr;
    if (!_ResolveBtcRpcUrl(a, isTest, chainKey, rpcUrl, explorerPrefix, rpcErr))
    {
        rep.Reject("ESCHEME", rpcErr.GetStr());
        return;
    }
    WBRpcJob* job = ::new (DNewNothrow) WBRpcJob();
    if (!job)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    job->op = WB_RPC_BTC_SPV_SYNC_TIP;
    job->rep = rep;
    job->family = DWEB3_FAMILY_BTC;
    job->chainKey = chainKey;
    job->rpcUrl = rpcUrl;
    job->btcNet = btcNet;
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Network task queue is full");
    }
}


static DVoid _OnBtcFiatRates(DCStr, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    if (WBStore::IsAirGapMode())
    {
        rep.Reject("EAIRGAP", "External fiat exchange rate fetching is disabled in Air-Gap mode");
        return;
    }
    WBRpcJob* job = ::new (DNewNothrow) WBRpcJob();
    if (!job)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    job->op = WB_RPC_BTC_FIAT_RATES;
    job->rep = rep;
    job->family = DWEB3_FAMILY_BTC;
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Network task queue is full");
    }
}

static DStringA _FormatTorStatusJson(const WBTorStatus& st)
{
    DStringA out("{\"ok\":true,\"running\":");
    out.Append(HAJson::Bool(st.running));
    out.Append(",\"managedByUs\":");
    out.Append(HAJson::Bool(st.managedByUs));
    out.Append(",\"binaryFound\":");
    out.Append(HAJson::Bool(st.binaryFound));
    out.Append(",\"socksPort\":");
    out.Append(HAJson::Num((DInt32)st.socksPort));
    out.Append(",\"socksProxyUrl\":\"");
    out.Append(HAJson::Esc(st.socksProxyUrl));
    out.Append("\",\"binaryPath\":\"");
    out.Append(HAJson::Esc(st.binaryPath));
    out.Append("\",\"modeLabel\":\"");
    out.Append(HAJson::Esc(st.modeLabel));
    out.Append("\",\"message\":\"");
    out.Append(HAJson::Esc(st.message));
    out.Append("\"}");
    return out;
}


static DVoid _OnBtcP2pSyncHeaders(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    if (WBStore::IsAirGapMode())
    {
        rep.Reject("EAIRGAP", "P2P block header sync is blocked in Air-Gap mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA peer = HAJson::Str(a, "peer");
    peer.Trim();
    if (peer.IsEmpty())
    {
        rep.Reject("EPEER", "Enter a Bitcoin P2P node address (e.g., 127.0.0.1:8333 or seed.bitcoin.sipa.be:8333)");
        return;
    }
    DStringA peerErr;
    if (!_IsSafeP2pPeerEndpoint(peer, &peerErr))
    {
        rep.Reject("ESCHEME", peerErr.IsEmpty() ? "Connecting to invalid or reserved cloud metadata addresses as P2P peers is forbidden" : peerErr.GetStr());
        return;
    }
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork btcNet = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));
    DStringA chainKey(_CanonicalBtcChainKey(btcNet));
    DInt32 maxBatches = (DInt32)HAJson::Int(a, "maxBatches", 2);
    if (maxBatches < 1) maxBatches = 1;
    if (maxBatches > 8) maxBatches = 8;

    WBRpcJob* job = ::new (DNewNothrow) WBRpcJob();
    if (!job)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    job->op = WB_RPC_BTC_P2P_SYNC_HEADERS;
    job->rep = rep;
    job->family = DWEB3_FAMILY_BTC;
    job->chainKey = chainKey;
    job->btcNet = btcNet;
    job->p2pPeer = peer;
    job->p2pMaxBatches = maxBatches;
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Network task queue is full");
    }
}


static DVoid _OnBtcTorStatus(DCStr, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    if (WBStore::IsAirGapMode())
    {
        WBTorStatus st;
        st.modeLabel = "Blocked (Air-Gap)";
        st.message = "Air-Gap mode is active; local Tor probing and network routing are disabled";
        DStringA out = _FormatTorStatusJson(st);
        rep.Resolve(out.GetStr());
        return;
    }
    const WBTorStatus st = WBTorManager::GetStatus();
    DStringA out = _FormatTorStatusJson(st);
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcTorStart(DCStr, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    if (WBStore::IsAirGapMode())
    {
        rep.Reject("EAIRGAP", "Starting or attaching to Tor is blocked in Air-Gap mode");
        return;
    }
    WBRpcJob* job = ::new (DNewNothrow) WBRpcJob();
    if (!job)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    job->op = WB_RPC_BTC_TOR_START;
    job->rep = rep;
    job->family = DWEB3_FAMILY_BTC;
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Network task queue is full");
    }
}


static DVoid _OnBtcP2pScanFilters(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    if (WBStore::IsAirGapMode())
    {
        rep.Reject("EAIRGAP", "P2P compact filter scanning is blocked in Air-Gap mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA peer = HAJson::Str(a, "peer");
    peer.Trim();
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA stopHashHex = HAJson::Str(a, "stopHash");
    stopHashHex.Trim();
    DUInt64 startHeightU64 = 0ULL;
    if (!_ReadU64Field(a, "startHeight", 0ULL, startHeightU64, NULL) || startHeightU64 > 0xFFFFFFFFULL)
    {
        rep.Reject("EP2P", "Start block height must be a non-negative 32-bit integer");
        return;
    }
    const DUInt32 startHeight = (DUInt32)startHeightU64;
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork btcNet = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));
    const DBtcInputSpendKind kind =
        _ParseBtcSpendKind(HAJson::Str(a, "addrKind").GetStr(), HAJson::Flag(a, "btcTaproot", false));

    if (peer.IsEmpty() || walletId.IsEmpty())
    {
        rep.Reject("EP2P", "Enter a BIP-157 P2P peer address and select a wallet");
        return;
    }
    DStringA peerErr;
    if (!_IsSafeP2pPeerEndpoint(peer, &peerErr))
    {
        rep.Reject("ESCHEME", peerErr.IsEmpty() ? "Connecting to reserved or cloud metadata addresses is forbidden" : peerErr.GetStr());
        return;
    }
    DStringA chainKey(_CanonicalBtcChainKey(btcNet));
    if (stopHashHex.IsEmpty())
    {
        DUInt64 tipH = 0;
        DStringA tipHdr, tipHash;
        if (WBStore::LoadSpvTipHeader(chainKey.GetStr(), tipH, tipHdr, &tipHash) && tipHash.GetDataLength() == 64)
            stopHashHex = tipHash;
    }
    if (stopHashHex.GetDataLength() != 64)
    {
        rep.Reject("EHASH", "Run P2P header sync first or provide a 64-hex stop block hash");
        return;
    }
    WBRpcJob* job = ::new (DNewNothrow) WBRpcJob();
    if (!job)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    job->op = WB_RPC_BTC_P2P_SCAN_FILTERS;
    job->rep = rep;
    job->family = DWEB3_FAMILY_BTC;
    job->walletId = walletId;
    job->chainKey = chainKey;
    job->btcNet = btcNet;
    job->btcSpendKind = kind;
    job->p2pPeer = peer;
    job->p2pFilterStartHeight = startHeight;
    job->p2pFilterStopHashHex = stopHashHex;
    job->p2pAutoFetchBlocks = HAJson::Flag(a, "autoFetchBlocks", false);
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Network task queue is full");
    }
}

static DVoid _OnBtcP2pFetchMatchedBlocks(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    if (WBStore::IsAirGapMode())
    {
        rep.Reject("EAIRGAP", "P2P block fetching is blocked in Air-Gap mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA peer = HAJson::Str(a, "peer");
    peer.Trim();
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA hashesCsv = HAJson::Str(a, "blockHashes");
    hashesCsv.Trim();
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork btcNet = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));
    const DBtcInputSpendKind kind =
        _ParseBtcSpendKind(HAJson::Str(a, "addrKind").GetStr(), HAJson::Flag(a, "btcTaproot", false));
    if (peer.IsEmpty() || walletId.IsEmpty() || hashesCsv.GetDataLength() < 64)
    {
        rep.Reject("EP2P", "Enter P2P peer address, wallet, and at least one 64-hex matched block hash");
        return;
    }
    DStringA peerErr;
    if (!_IsSafeP2pPeerEndpoint(peer, &peerErr))
    {
        rep.Reject("ESCHEME", peerErr.IsEmpty() ? "Connecting to reserved or cloud metadata addresses is forbidden" : peerErr.GetStr());
        return;
    }
    WBRpcJob* job = ::new (DNewNothrow) WBRpcJob();
    if (!job)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    job->op = WB_RPC_BTC_P2P_FETCH_BLOCKS;
    job->rep = rep;
    job->family = DWEB3_FAMILY_BTC;
    job->walletId = walletId;
    job->chainKey = _CanonicalBtcChainKey(btcNet);
    job->btcNet = btcNet;
    job->btcSpendKind = kind;
    job->p2pPeer = peer;
    job->p2pBlockHashesCsv = hashesCsv;
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Network task queue is full");
    }
}


static DVoid _OnBtcTorPickBinary(DCStr, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    if (DAtomLoad32(&g_shuttingDown) != 0)
    {
        rep.Reject("ESHUTDOWN", "Application is shutting down");
        return;
    }
    if (DAtomExchange32(&g_modalDialogBusy, 1) != 0)
    {
        rep.Reject("EBUSY", "A file dialog is already open");
        return;
    }
    const char kFilt[] = "Tor Binary (tor.exe;tor)\0tor.exe;tor\0All Files (*.*)\0*.*\0";
    DStringA filter(kFilt, (DInt32)(sizeof(kFilt) - 1));
    DUIWindow* owner = (g_host != NULL) ? g_host->MainWindow() : NULL;
    DStringA picked = DUIDialog::OpenFile(owner, DStringA("Select Local Tor Executable (tor.exe / tor)"), filter);
    DAtomStore32(&g_modalDialogBusy, 0);
    if (DAtomLoad32(&g_shuttingDown) != 0) return;
    if (picked.IsEmpty())
    {
        rep.Resolve("{\"ok\":true,\"cancelled\":true}");
        return;
    }
    DStringA err;
    if (!WBTorManager::SetCustomBinaryPath(picked.GetStr(), &err))
    {
        rep.Reject("ETOR", err.IsEmpty() ? "Selected file is not a valid local tor executable" : err.GetStr());
        return;
    }
    WBStore::SetTorBinaryPath(picked.GetStr());
    const WBTorStatus st = WBTorManager::GetStatus();
    DStringA out = _FormatTorStatusJson(st);
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcTorStop(DCStr, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    WBTorManager::StopManaged();
    DStringA curProxy = WBStore::GetProxyUrl();
    if (curProxy == "socks5h://127.0.0.1:19050" || curProxy == "socks5h://127.0.0.1:9050" ||
        curProxy == "socks5h://127.0.0.1:9150")
    {
        WBStore::SetProxyUrl("", NULL);
    }
    curProxy.Zero();
    curProxy.Empty();
    const WBTorStatus st = WBStore::IsAirGapMode() ? WBTorStatus() : WBTorManager::GetStatus();
    DStringA out = _FormatTorStatusJson(st);
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcBalanceHistory(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBool isTest =
        DBtcAddress::IsTestNetwork(_BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false)));
    DStringA chainKey = !chainStr.IsEmpty() ? chainStr : DStringA(isTest ? "btc-testnet" : "btc");

    DStringA arrJson;
    if (walletId.IsEmpty() || !WBStore::LoadWalletBalanceHistoryJson(walletId, chainKey.GetStr(), arrJson) ||
        arrJson.IsEmpty() || arrJson.GetStr()[0] != '[')
    {
        rep.Resolve("{\"ok\":true,\"points\":[]}");
        return;
    }
    DJsonValue probe;
    const DBool validArr =
        (DJson::Parse(&probe, arrJson.GetStr()) == DJSON_PARSE_OK && DJson::Get_type(&probe) == DJSON_TYPE_ARRAY);
    DJson::FreeValue(&probe);
    if (!validArr)
    {
        rep.Resolve("{\"ok\":true,\"points\":[]}");
        return;
    }
    DStringA out("{\"ok\":true,\"points\":");
    out.Append(arrJson);
    out.Append("}");
    rep.Resolve(out.GetStr());
}


namespace WBBridgeDetail
{

DVoid BindNetHandlers(DWebView* web)
{
    web->Bind("btc.backendTest", _OnBtcBackendTest, NULL);
    web->Bind("btc.walletScan", _OnBtcWalletScan, NULL);
    web->Bind("btc.walletScanCache", _OnBtcWalletScanCache, NULL);
    web->Bind("btc.spvStatus", _OnBtcSpvStatus, NULL);
    web->Bind("btc.spvVerifyHeader", _OnBtcSpvVerifyHeader, NULL);
    web->Bind("btc.spvSyncTip", _OnBtcSpvSyncTip, NULL);
    web->Bind("btc.fiatRates", _OnBtcFiatRates, NULL);
    web->Bind("btc.p2pSyncHeaders", _OnBtcP2pSyncHeaders, NULL);
    web->Bind("btc.p2pScanFilters", _OnBtcP2pScanFilters, NULL);
    web->Bind("btc.p2pFetchMatchedBlocks", _OnBtcP2pFetchMatchedBlocks, NULL);
    web->Bind("btc.torStatus", _OnBtcTorStatus, NULL);
    web->Bind("btc.torStart", _OnBtcTorStart, NULL);
    web->Bind("btc.torStop", _OnBtcTorStop, NULL);
    web->Bind("btc.torPickBinary", _OnBtcTorPickBinary, NULL);
    web->Bind("btc.balanceHistory", _OnBtcBalanceHistory, NULL);
}

}  // namespace WBBridgeDetail
