//
//  WBBridgeRpcWorker.cpp -- Background RPC job queue & asynchronous network/hardware executor
//
#include "shell/bridge/WBBridgeInternal.h"

using namespace WBBridgeDetail;

namespace
{

static DMutexLock g_rpcLock;
static WBRpcJob* g_rpcPending = NULL;
static DInt32 g_rpcPendingCount = 0;
static const DInt32 kMaxRpcPending = 64;
static WBRpcJob* g_rpcDone = NULL;
static DBool g_rpcStarted = false;
static DUInt32 g_rpcTid = 0;
static DAtomInt32 g_rpcStop(0);

static DVoid _PushRpcJob(WBRpcJob** head, WBRpcJob* j)
{
    DMutexLockGuard g(g_rpcLock);
    j->next = NULL;
    if (*head == NULL)
    {
        *head = j;
        if (head == &g_rpcPending) ++g_rpcPendingCount;
        return;
    }
    WBRpcJob* cur = *head;
    while (cur->next != NULL)
        cur = cur->next;
    cur->next = j;
    if (head == &g_rpcPending) ++g_rpcPendingCount;
}

static WBRpcJob* _PopRpcJob(WBRpcJob** head)
{
    DMutexLockGuard g(g_rpcLock);
    WBRpcJob* j = *head;
    if (j != NULL)
    {
        *head = j->next;
        j->next = NULL;
        if (head == &g_rpcPending && g_rpcPendingCount > 0) --g_rpcPendingCount;
    }
    return j;
}


static DVoid _ExecuteRpcJob(WBRpcJob* j)
{
    const DBool offlineManualAdv =
        (j->op == WB_RPC_BTC_ADV_TX && !j->btcShouldBroadcast && j->btcManualUtxoCount > 0 && j->btcFeeRate > 0);
    const DBool localHardwareOp =
        (j->op == WB_RPC_BTC_HWI_GET_XPUB || j->op == WB_RPC_BTC_HWI_VERIFY_ADDR || j->op == WB_RPC_BTC_HWI_SIGN_PSBT ||
         j->op == WB_RPC_BTC_HWI_REGISTER_LEDGER || j->op == WB_RPC_BTC_HWI_BITBOX_PAIR);
    if (WBStore::IsAirGapMode() && !offlineManualAdv && !localHardwareOp)
    {
        j->resolveOk = false;
        j->errCode = "EAIRGAP";
        j->errMsg =
            "Air-Gap offline signing mode is enabled: all network requests are hard-blocked. Use offline PSBT / BBQr / "
            "BC-UR or a local USB hardware wallet, or disable Air-Gap mode first";
        return;
    }
    if (j->op == WB_RPC_SEND_ONLINE)
    {
        DWeb3TransferResult res;
        DBool ok = false;
        const DStringA humanAmount = j->req.humanAmount;
        DBool frozenBlock = false;
        if (!j->walletId.IsEmpty())
        {
            if (j->req.btcUtxoCount > 0)
            {
                DInt32 kept = 0;
                for (DInt32 k = 0; k < j->req.btcUtxoCount; ++k)
                {
                    DStringA opStr = DBtcTx::TxidToHex(j->req.btcUtxos[k].txid);
                    opStr.Append(":");
                    opStr.Append(_FmtU64Plain((DUInt64)j->req.btcUtxos[k].vout));
                    if (!WBStore::IsUtxoFrozen(opStr.GetStr()))
                    {
                        if (kept != k) j->req.btcUtxos[kept] = j->req.btcUtxos[k];
                        ++kept;
                    }
                }
                j->req.btcUtxoCount = kept;
                if (kept <= 0)
                {
                    res.message = "All selected UTXOs are frozen by Coin Control; unfreeze a UTXO to spend";
                    frozenBlock = true;
                }
            }
            else
            {
                DBool isTestnet = false;
                DBtcAddress::Validate(j->req.toAddress.GetStr(), NULL, &isTestnet);
                DStringA fromAddr = j->req.btcUseTaproot
                                        ? DBtcTx::PrivKeyToTaprootAddress(j->req.privateKey, isTestnet)
                                        : DBtcAddress::FromPrivateKey(j->req.privateKey, isTestnet, false);
                DBtcNodeConfig bcfg;
                bcfg.baseUrl = j->req.rpcUrl;
                bcfg.apiKey = DStringA(j->req.apiKey.GetStr(), j->req.apiKey.GetDataLength());
                bcfg.proxyUrl = !j->req.proxyUrl.IsEmpty() ? j->req.proxyUrl : WBStore::GetProxyUrl();
                bcfg.timeoutMs = j->req.timeoutMs;
                DBtcUtxo fetched[DBTC_MAX_INPUTS];
                DInt32 fetchedCnt = 0;
                DStringA utxoErr;
                if (DBtcNode::GetUtxos(bcfg, fromAddr.GetStr(), fetched, DBTC_MAX_INPUTS, fetchedCnt, &utxoErr))
                {
                    DInt32 kept = 0;
                    for (DInt32 k = 0; k < fetchedCnt; ++k)
                    {
                        DStringA opStr = DBtcTx::TxidToHex(fetched[k].txid);
                        opStr.Append(":");
                        opStr.Append(_FmtU64Plain((DUInt64)fetched[k].vout));
                        if (!WBStore::IsUtxoFrozen(opStr.GetStr()))
                        {
                            j->req.btcUtxos[kept++] = fetched[k];
                        }
                    }
                    j->req.btcUtxoCount = kept;
                    if (fetchedCnt > 0 && kept == 0)
                    {
                        res.message = "All available UTXOs are frozen by Coin Control; unfreeze a UTXO to spend";
                        frozenBlock = true;
                    }
                }
                bcfg.apiKey.Zero();
                bcfg.apiKey.Empty();
            }
        }
        if (!frozenBlock)
        {
            ok = DWeb3Engine::ExecuteTransfer(j->req, res);
        }
        _WipeTransferReq(j->req);
        if (!ok)
        {
            j->resolveOk = false;
            j->errCode = "ESEND";
            j->errMsg = res.message.IsEmpty() ? DStringA("Transaction broadcast failed") : res.message;
            return;
        }
        DStringA ck = !j->chainKey.IsEmpty() ? j->chainKey : DStringA(DWeb3Engine::FamilyName(res.family));
        _RecordTx(ck, res, humanAmount, j->symbol, "BROADCAST");
        if (j->advanceBtcChangeOnSuccess && !j->walletId.IsEmpty())
        {
            WBStore::AdvanceBtcChangeIndex(j->walletId, NULL);
        }
        DStringA explorer = !j->explorerPrefix.IsEmpty() ? (j->explorerPrefix + res.txid) : DStringA();
        DStringA out("{\"ok\":true,\"chain\":\"");
        out.Append(HAJson::Esc(ck));
        out.Append("\",\"fromAddress\":\"");
        out.Append(HAJson::Esc(res.fromAddress));
        out.Append("\",\"toAddress\":\"");
        out.Append(HAJson::Esc(res.toAddress));
        out.Append("\",\"txIdOrHash\":\"");
        out.Append(HAJson::Esc(res.txid));
        if (!res.signedTxHex.IsEmpty())
        {
            out.Append("\",\"rawTxEncoded\":\"");
            out.Append(HAJson::Esc(res.signedTxHex));
        }
        out.Append("\",\"explorerUrl\":\"");
        out.Append(HAJson::Esc(explorer));
        out.Append("\"}");
        j->resolveOk = true;
        j->jsonPayload = out;
        return;
    }

    if (j->op == WB_RPC_SIMULATE)
    {
        DWeb3SimulateResult sim;
        const DBool ok = DWeb3Engine::SimulateTransfer(j->req, sim);
        _WipeTransferReq(j->req);
        if (!ok)
        {
            j->resolveOk = false;
            j->errCode = "ESIM";
            j->errMsg = sim.message.IsEmpty() ? DStringA("Transaction simulation failed") : sim.message;
            return;
        }
        DStringA out("{\"ok\":true,\"estimatedUnits\":");
        out.Append(_FmtU64Quoted(sim.estimatedUnits));
        out.Append(",\"unitPrice\":");
        out.Append(_FmtU64Quoted(sim.unitPrice));
        out.Append(",\"estimatedFee\":\"");
        out.Append(HAJson::Esc(sim.estimatedFeeHuman));
        out.Append("\",\"symbol\":\"");
        out.Append(HAJson::Esc(j->symbol));
        out.Append("\",\"message\":\"");
        out.Append(HAJson::Esc(sim.message));
        out.Append("\"}");
        j->resolveOk = true;
        j->jsonPayload = out;
        return;
    }

    if (j->op == WB_RPC_RECEIPT)
    {
        DWeb3ReceiptResult rec;
        const DBool recOk = DWeb3Engine::GetTransactionReceipt(j->family, j->rpcUrl.GetStr(), j->apiKey.GetStr(),
                                                               j->txid.GetStr(), rec);
        j->apiKey.Zero();
        j->apiKey.Empty();
        j->rpcUrl.Zero();
        j->rpcUrl.Empty();
        if (!recOk)
        {
            j->resolveOk = false;
            j->errCode = "ERECEIPT";
            j->errMsg = rec.message.IsEmpty() ? DStringA("Failed to query transaction receipt") : rec.message;
            return;
        }
        if (rec.found)
        {
            WBTxRecord upd;
            upd.txid = j->txid;
            upd.status = rec.statusText;
            WBStore::AddOrUpdateTxRecord(upd);
        }
        DStringA out("{\"found\":");
        out.Append(HAJson::Bool(rec.found));
        out.Append(",\"txSuccess\":");
        out.Append(HAJson::Bool(rec.txSuccess));
        out.Append(",\"status\":\"");
        out.Append(HAJson::Esc(rec.statusText));
        out.Append("\",\"statusText\":\"");
        out.Append(HAJson::Esc(rec.statusText));
        out.Append("\",\"blockOrSlot\":");
        out.Append(_FmtU64Quoted(rec.blockOrSlot));
        out.Append(",\"gasOrEnergyUsed\":");
        out.Append(_FmtU64Quoted(rec.gasOrEnergyUsed));
        out.Append(",\"message\":\"");
        out.Append(HAJson::Esc(rec.message));
        out.Append("\"}");
        j->resolveOk = true;
        j->jsonPayload = out;
        return;
    }

    if (j->op == WB_RPC_BTC_NETWORK_INFO)
    {
        DBtcNodeConfig cfg;
        cfg.baseUrl = j->rpcUrl;
        cfg.apiKey = DStringA(j->apiKey.GetStr(), j->apiKey.GetDataLength());
        cfg.proxyUrl = WBStore::GetProxyUrl();

        DUInt64 fast = 0, half = 0, hour = 0;
        DStringA feeErr;
        const DBool feeOk = DBtcNode::GetRecommendedFee(cfg, fast, half, hour, &feeErr);

        DBool balOk = false;
        DBtcAddressStats stats;
        DStringA balErr;
        DBool utxoOk = false;
        DBtcUtxo utxos[DBTC_MAX_INPUTS];
        DInt32 utxoCount = 0;
        DStringA utxoErr;
        if (!j->address.IsEmpty())
        {
            balOk = DBtcNode::GetAddressStats(cfg, j->address.GetStr(), stats, &balErr);
            utxoOk = DBtcNode::GetUtxos(cfg, j->address.GetStr(), utxos, DBTC_MAX_INPUTS, utxoCount, &utxoErr);
            if (utxoCount < 0) utxoCount = 0;
            if (utxoCount > DBTC_MAX_INPUTS) utxoCount = DBTC_MAX_INPUTS;
        }
        cfg.apiKey.Zero();
        cfg.apiKey.Empty();
        j->apiKey.Zero();
        j->apiKey.Empty();
        j->rpcUrl.Zero();
        j->rpcUrl.Empty();

        if (!feeOk && !balOk && !utxoOk)
        {
            j->resolveOk = false;
            j->errCode = "EBTC_NET";
            j->errMsg = !balErr.IsEmpty() ? balErr : (!feeErr.IsEmpty() ? feeErr : DStringA("BTC node network request failed"));
            return;
        }

        DStringA out("{\"feeRates\":{\"ok\":");
        out.Append(HAJson::Bool(feeOk));
        out.Append(",\"fastest\":");
        out.Append(_FmtU64Plain(fast));
        out.Append(",\"halfHour\":");
        out.Append(_FmtU64Plain(half));
        out.Append(",\"hour\":");
        out.Append(_FmtU64Plain(hour));
        out.Append(",\"error\":\"");
        out.Append(HAJson::Esc(feeOk ? DStringA() : feeErr));
        out.Append("\"},\"balance\":{\"ok\":");
        out.Append(HAJson::Bool(balOk));
        out.Append(",\"totalSats\":");
        out.Append(_FmtU64Quoted(stats.totalSats));
        out.Append(",\"confirmedSats\":");
        out.Append(_FmtU64Quoted(stats.confirmedSats));
        out.Append(",\"totalBtc\":\"");
        out.Append(HAJson::Esc(_FormatSatsAsBtc(stats.totalSats)));
        out.Append("\",\"confirmedBtc\":\"");
        out.Append(HAJson::Esc(_FormatSatsAsBtc(stats.confirmedSats)));
        out.Append("\",\"error\":\"");
        out.Append(HAJson::Esc(balOk ? DStringA() : balErr));
        out.Append("\"},\"exposure\":{\"checked\":");
        out.Append(HAJson::Bool(balOk));
        out.Append(",\"spentTxoCount\":");
        out.Append(_FmtU64Plain((DUInt64)stats.spentTxoCount + (DUInt64)stats.mempoolSpentCount));
        out.Append(",\"fundedTxoCount\":");
        out.Append(_FmtU64Plain((DUInt64)stats.fundedTxoCount + (DUInt64)stats.mempoolFundedCount));
        out.Append(",\"txCount\":");
        out.Append(_FmtU64Plain((DUInt64)stats.txCount));
        out.Append(",\"pubKeyExposed\":");
        out.Append(HAJson::Bool(stats.IsPubKeyExposed()));
        out.Append("},\"utxoOk\":");
        out.Append(HAJson::Bool(utxoOk));
        out.Append(",\"utxoCount\":");
        out.Append(HAJson::Num(utxoCount));
        out.Append(",\"utxoError\":\"");
        out.Append(HAJson::Esc(utxoOk ? DStringA() : utxoErr));
        out.Append("\",\"utxos\":[");
        for (DInt32 i = 0; i < utxoCount; ++i)
        {
            if (i > 0) out.Append(",");
            DStringA txidH = DBtcTx::TxidToHex(utxos[i].txid);
            DChar opBuf[80];
            DStdLib::snprintf(opBuf, (DInt32)sizeof(opBuf), "%s:%u", txidH.GetStr(), (unsigned)utxos[i].vout);
            const DBool isFrozen = WBStore::IsUtxoFrozen(opBuf);
            DStringA fReason;
            if (isFrozen)
            {
                const DInt32 fn = WBStore::FrozenUtxoCount();
                for (DInt32 fi = 0; fi < fn; ++fi)
                {
                    WBFrozenUtxo fu;
                    if (WBStore::GetFrozenUtxo(fi, &fu) && DStdLib::stricmp(fu.outpoint.GetStr(), opBuf) == 0)
                    {
                        fReason = fu.reason;
                        break;
                    }
                }
            }
            out.Append("{\"txid\":\"");
            out.Append(HAJson::Esc(txidH));
            out.Append("\",\"vout\":");
            out.Append(_FmtU64Plain((DUInt64)utxos[i].vout));
            out.Append(",\"valueSats\":");
            out.Append(_FmtU64Quoted(utxos[i].valueSats));
            out.Append(",\"btc\":\"");
            out.Append(HAJson::Esc(_FormatSatsAsBtc(utxos[i].valueSats)));
            out.Append("\",\"frozen\":");
            out.Append(HAJson::Bool(isFrozen));
            out.Append(",\"frozenReason\":\"");
            out.Append(HAJson::Esc(fReason));
            out.Append("\",\"likelyPostage\":");
            out.Append(HAJson::Bool(DBtcAssets::IsLikelyAssetPostageUtxo(utxos[i].valueSats)));
            out.Append("}");
        }
        out.Append("]}");
        j->resolveOk = true;
        j->jsonPayload = out;
        return;
    }

    if (j->op == WB_RPC_BTC_MULTIOUT_SEND)
    {
        const DBool isTestnet = DBtcAddress::IsTestNetwork(_BtcNetFromChainKey(j->chainKey.GetStr(), false));
        DBtcOutput recips[DBTC_MAX_OUTPUTS];
        DUInt64 totalSentSats = 0;
        DStringA parseErr;
        if (!_BuildBtcMultiOutRecipients(j->batchItems, j->batchCount, isTestnet, recips, totalSentSats, parseErr))
        {
            _WipeTransferReq(j->req);
            j->resolveOk = false;
            j->errCode = "EBATCH";
            j->errMsg = parseErr;
            return;
        }
        const DStringA fromAddr = j->req.btcUseTaproot
                                      ? DBtcTx::PrivKeyToTaprootAddress(j->req.privateKey, isTestnet)
                                      : DBtcAddress::FromPrivateKey(j->req.privateKey, isTestnet, false);
        DBtcNodeConfig cfg;
        cfg.baseUrl = j->req.rpcUrl;
        cfg.apiKey = DStringA(j->req.apiKey.GetStr(), j->req.apiKey.GetDataLength());
        cfg.proxyUrl = !j->req.proxyUrl.IsEmpty() ? j->req.proxyUrl : WBStore::GetProxyUrl();

        DBtcUtxo rawUtxos[DBTC_MAX_INPUTS];
        DBtcUtxo utxos[DBTC_MAX_INPUTS];
        DInt32 rawUtxoCount = 0;
        DInt32 utxoCount = 0;
        DStringA utxoErr;
        if (!DBtcNode::GetUtxos(cfg, fromAddr.GetStr(), rawUtxos, DBTC_MAX_INPUTS, rawUtxoCount, &utxoErr) ||
            rawUtxoCount <= 0)
        {
            cfg.apiKey.Zero();
            _WipeTransferReq(j->req);
            j->resolveOk = false;
            j->errCode = "EUTXO";
            j->errMsg = !utxoErr.IsEmpty() ? utxoErr : DStringA("No spendable BTC UTXOs found for this address");
            return;
        }
        for (DInt32 ui = 0; ui < rawUtxoCount; ++ui)
        {
            DStringA opStr = DBtcTx::TxidToHex(rawUtxos[ui].txid);
            DChar vBuf[24];
            DStdLib::snprintf(vBuf, (DInt32)sizeof(vBuf), ":%u", (unsigned)rawUtxos[ui].vout);
            opStr.Append(vBuf);
            if (!WBStore::IsUtxoFrozen(opStr.GetStr())) utxos[utxoCount++] = rawUtxos[ui];
        }
        if (utxoCount <= 0)
        {
            cfg.apiKey.Zero();
            _WipeTransferReq(j->req);
            j->resolveOk = false;
            j->errCode = "EFROZEN";
            j->errMsg = "All available UTXOs for this address are frozen (Ordinals/Runes protection)";
            return;
        }
        DUInt64 feeRate = j->req.btcFeeRateSatVb;
        if (feeRate > 1000000ULL)
        {
            cfg.apiKey.Zero();
            cfg.baseUrl.Zero();
            _WipeTransferReq(j->req);
            j->resolveOk = false;
            j->errCode = "EFEE";
            j->errMsg = "BTC fee rate exceeds safety cap (1000000 sat/vB)";
            return;
        }
        if (feeRate == 0)
        {
            DUInt64 fast = 2, half = 2, hour = 1;
            if (DBtcNode::GetRecommendedFee(cfg, fast, half, hour, NULL) && half > 0)
                feeRate = (half > 1000000ULL) ? 1000000ULL : half;
            else
                feeRate = 2;
        }
        DBtcSignedTx* stx = ::new (DNewNothrow) DBtcSignedTx();
        if (!stx)
        {
            cfg.apiKey.Zero();
            cfg.baseUrl.Zero();
            _WipeTransferReq(j->req);
            j->resolveOk = false;
            j->errCode = "ENOMEM";
            j->errMsg = "Out of memory";
            return;
        }
        const DStringA changeAddr = !j->req.btcChangeAddress.IsEmpty() ? j->req.btcChangeAddress : fromAddr;
        const DBool built = j->req.btcUseTaproot
                                ? DBtcTx::SelectCoinsAndBuildTaproot(j->req.privateKey, utxos, utxoCount, recips,
                                                                     j->batchCount, feeRate, changeAddr.GetStr(), *stx)
                                : DBtcTx::SelectCoinsAndBuildP2WPKH(j->req.privateKey, utxos, utxoCount, recips,
                                                                    j->batchCount, feeRate, changeAddr.GetStr(), *stx);
        _WipeTransferReq(j->req);
        if (!built)
        {
            cfg.apiKey.Zero();
            cfg.baseUrl.Zero();
            j->resolveOk = false;
            j->errCode = "ESIGN";
            j->errMsg = stx->message.IsEmpty() ? DStringA("Failed to build and sign BTC multi-output transaction") : stx->message;
            delete stx;
            return;
        }
        DStringA bTxid, bErr;
        const DBool sent = _BroadcastRawTxAnyBackend(cfg.baseUrl, cfg.apiKey, stx->rawBytes, stx->rawLen,
                                                     j->btcAllowSelfSigned, bTxid, bErr);
        cfg.apiKey.Zero();
        cfg.apiKey.Empty();
        cfg.baseUrl.Zero();
        cfg.baseUrl.Empty();
        if (!sent)
        {
            j->resolveOk = false;
            j->errCode = "ESEND";
            j->errMsg = bErr.IsEmpty() ? DStringA("BTC broadcast failed") : bErr;
            delete stx;
            return;
        }
        if (!bTxid.IsEmpty()) stx->txidHex = bTxid;

        DChar toSummary[96];
        DStdLib::snprintf(toSummary, (DInt32)sizeof(toSummary), "%d recipients (1-to-many batch tx)", j->batchCount);
        WBTxRecord rec;
        rec.txid = stx->txidHex;
        rec.chain = j->chainKey.IsEmpty() ? DStringA("btc") : j->chainKey;
        rec.fromAddress = fromAddr;
        rec.toAddress = toSummary;
        rec.amount = _FormatSatsAsBtc(totalSentSats);
        rec.symbol = "BTC";
        rec.status = "BROADCAST";
        WBStore::AddOrUpdateTxRecord(rec);
        if (j->advanceBtcChangeOnSuccess && !j->walletId.IsEmpty() && stx->changeSats > 0)
        {
            WBStore::AdvanceBtcChangeIndex(j->walletId, NULL);
        }

        DStringA explorer = !j->explorerPrefix.IsEmpty() ? (j->explorerPrefix + stx->txidHex) : DStringA();
        j->jsonPayload = _FormatBtcMultiOutResultJson(rec.chain.GetStr(), fromAddr, *stx, j->batchCount, totalSentSats,
                                                      explorer, true);
        j->resolveOk = true;
        delete stx;
        return;
    }

    if (j->op == WB_RPC_BTC_PSBT_CREATE)
    {
        DBtcMultisigPolicy pol;
        DStringA err;
        if (!DBtcMultisig::ParseDescriptor(j->multisigDescriptor.GetStr(), pol, &err))
        {
            j->resolveOk = false;
            j->errCode = "EMULTISIG";
            j->errMsg = err.IsEmpty() ? DStringA("Failed to parse multisig descriptor") : err;
            return;
        }
        DBtcMultisigAddress spendAddr;
        if (!DBtcMultisig::DeriveAddress(pol, j->multisigSpendBranch, j->multisigSpendIndex, spendAddr, &err))
        {
            j->resolveOk = false;
            j->errCode = "EMULTISIG";
            j->errMsg = err.IsEmpty() ? DStringA("Failed to derive multisig spending address") : err;
            return;
        }

        DBtcNodeConfig cfg;
        cfg.baseUrl = j->rpcUrl;
        cfg.apiKey = DStringA(j->apiKey.GetStr(), j->apiKey.GetDataLength());
        cfg.proxyUrl = WBStore::GetProxyUrl();

        DBtcUtxo rawUtxos[DBTC_MAX_INPUTS];
        DBtcUtxo utxos[DBTC_MAX_INPUTS];
        DInt32 rawUtxoCount = 0;
        DInt32 utxoCount = 0;
        DStringA utxoErr;
        if (!DBtcNode::GetUtxos(cfg, spendAddr.address.GetStr(), rawUtxos, DBTC_MAX_INPUTS, rawUtxoCount, &utxoErr) ||
            rawUtxoCount <= 0)
        {
            cfg.apiKey.Zero();
            j->resolveOk = false;
            j->errCode = "EUTXO";
            j->errMsg = !utxoErr.IsEmpty() ? utxoErr : DStringA("No spendable UTXOs found for this multisig address");
            return;
        }
        for (DInt32 ui = 0; ui < rawUtxoCount; ++ui)
        {
            DStringA opStr = DBtcTx::TxidToHex(rawUtxos[ui].txid);
            DChar vBuf[24];
            DStdLib::snprintf(vBuf, (DInt32)sizeof(vBuf), ":%u", (unsigned)rawUtxos[ui].vout);
            opStr.Append(vBuf);
            if (!WBStore::IsUtxoFrozen(opStr.GetStr())) utxos[utxoCount++] = rawUtxos[ui];
        }
        if (utxoCount <= 0)
        {
            cfg.apiKey.Zero();
            j->resolveOk = false;
            j->errCode = "EFROZEN";
            j->errMsg = "All UTXOs on this multisig address are frozen (Ordinals/Runes protection)";
            return;
        }
        DUInt64 feeRate = j->multisigFeeRateSatVb;
        if (feeRate > 1000000ULL)
        {
            cfg.apiKey.Zero();
            j->resolveOk = false;
            j->errCode = "EFEE";
            j->errMsg = "Multisig PSBT fee rate exceeds safety cap (1000000 sat/vB)";
            return;
        }
        if (feeRate == 0)
        {
            DUInt64 fast = 2, half = 2, hour = 1;
            if (DBtcNode::GetRecommendedFee(cfg, fast, half, hour, NULL) && half > 0)
                feeRate = (half > 1000000ULL) ? 1000000ULL : half;
            else
                feeRate = 2;
        }
        cfg.apiKey.Zero();

        DBtcPsbtDoc* doc = ::new (DNewNothrow) DBtcPsbtDoc();
        DBtcPsbtInspectSummary* sum = ::new (DNewNothrow) DBtcPsbtInspectSummary();
        if (!doc || !sum)
        {
            delete doc;
            delete sum;
            j->resolveOk = false;
            j->errCode = "ENOMEM";
            j->errMsg = "Out of memory";
            return;
        }
        if (!DBtcPsbt::CreateMultisig(pol, j->multisigSpendBranch, j->multisigSpendIndex, utxos, utxoCount,
                                      &j->multisigRecipient, 1, feeRate, j->multisigChangeIndex, *doc, &err))
        {
            delete doc;
            delete sum;
            j->resolveOk = false;
            j->errCode = "EPSBT";
            j->errMsg = err.IsEmpty() ? DStringA("Failed to build multisig PSBT") : err;
            return;
        }
        DStringA b64;
        if (!DBtcPsbt::ToBase64(*doc, b64, &err))
        {
            delete doc;
            delete sum;
            j->resolveOk = false;
            j->errCode = "EPSBT";
            j->errMsg = err.IsEmpty() ? DStringA("Failed to encode PSBT to Base64") : err;
            return;
        }
        DInt32 addedSigs = 0;
        if (j->multisigAutoSign && !j->walletId.IsEmpty())
        {
            DStringA signedB64;
            DInt32 added = 0;
            if (WBStore::SignBtcPsbtWithWallet(j->walletId, pol.isTestnet, b64.GetStr(), signedB64, &added, NULL) &&
                !signedB64.IsEmpty())
            {
                b64 = signedB64;
                addedSigs = added;
                DBtcPsbt::FromBase64(b64.GetStr(), *doc, NULL);
            }
        }
        if (!DBtcPsbt::Inspect(*doc, &pol, pol.isTestnet, *sum))
        {
            DStringA m = sum->message;
            delete doc;
            delete sum;
            j->resolveOk = false;
            j->errCode = "EPSBT";
            j->errMsg = m.IsEmpty() ? DStringA("Failed to inspect generated PSBT") : m;
            return;
        }

        // 组装完整 JSON
        DStringA out("{\"psbtBase64\":\"");
        out.Append(HAJson::Esc(b64));
        out.Append("\",\"addedSigs\":");
        out.Append(HAJson::Num(addedSigs));
        out.Append(",\"txid\":\"");
        out.Append(HAJson::Esc(sum->txidHex));
        out.Append("\",\"totalInSats\":");
        out.Append(_FmtU64Quoted(sum->totalInSats));
        out.Append(",\"totalOutSats\":");
        out.Append(_FmtU64Quoted(sum->totalOutSats));
        out.Append(",\"feeSats\":");
        out.Append(_FmtU64Quoted(sum->feeSats));
        out.Append(",\"feeBtc\":\"");
        out.Append(HAJson::Esc(_FormatSatsAsBtc(sum->feeSats)));
        out.Append("\",\"estimatedVSize\":");
        out.Append(_FmtU64Plain((DUInt64)sum->estimatedVSize));
        out.Append(",\"feeRateSatVb\":");
        out.Append(_FmtU64Plain(sum->feeRateSatVb));
        out.Append(",\"threshold\":");
        out.Append(HAJson::Num(sum->threshold));
        out.Append(",\"totalCosigners\":");
        out.Append(HAJson::Num(sum->totalCosigners));
        out.Append(",\"minSignedCount\":");
        out.Append(HAJson::Num(sum->minSignedCount));
        out.Append(",\"maxSignedCount\":");
        out.Append(HAJson::Num(sum->maxSignedCount));
        out.Append(",\"readyToFinalize\":");
        out.Append(HAJson::Bool(sum->readyToFinalize));
        out.Append(",\"inputs\":[");
        for (DInt32 i = 0; i < sum->inputCount; ++i)
        {
            if (i > 0) out.Append(",");
            const DBtcPsbtInputSummary& is = sum->inputs[i];
            out.Append("{\"txid\":\"");
            out.Append(HAJson::Esc(is.txidHex));
            out.Append("\",\"vout\":");
            out.Append(_FmtU64Plain((DUInt64)is.vout));
            out.Append(",\"valueSats\":");
            out.Append(_FmtU64Quoted(is.valueSats));
            out.Append(",\"btc\":\"");
            out.Append(HAJson::Esc(_FormatSatsAsBtc(is.valueSats)));
            out.Append("\",\"address\":\"");
            out.Append(HAJson::Esc(is.address));
            out.Append("\",\"validSigCount\":");
            out.Append(HAJson::Num(is.validSigCount));
            out.Append(",\"threshold\":");
            out.Append(HAJson::Num(is.threshold));
            out.Append(",\"total\":");
            out.Append(HAJson::Num(is.total));
            out.Append(",\"signedPubKeys\":[");
            for (DInt32 k = 0; k < is.signedPubKeyCount; ++k)
            {
                if (k > 0) out.Append(",");
                out.Append("\"");
                out.Append(HAJson::Esc(is.signedPubKeysHex[k]));
                out.Append("\"");
            }
            out.Append("]}");
        }
        out.Append("],\"outputs\":[");
        for (DInt32 i = 0; i < sum->outputCount; ++i)
        {
            if (i > 0) out.Append(",");
            const DBtcPsbtOutputSummary& os = sum->outputs[i];
            out.Append("{\"address\":\"");
            out.Append(HAJson::Esc(os.address));
            out.Append("\",\"valueSats\":");
            out.Append(_FmtU64Quoted(os.valueSats));
            out.Append(",\"btc\":\"");
            out.Append(HAJson::Esc(_FormatSatsAsBtc(os.valueSats)));
            out.Append("\",\"isOwnChange\":");
            out.Append(HAJson::Bool(os.isOwnChange));
            out.Append(",\"changeBranch\":");
            out.Append(_FmtU64Plain((DUInt64)os.changeBranch));
            out.Append(",\"changeIndex\":");
            out.Append(_FmtU64Plain((DUInt64)os.changeIndex));
            out.Append("}");
        }
        out.Append("]}");

        delete doc;
        delete sum;
        j->resolveOk = true;
        j->jsonPayload = out;
        return;
    }

    if (j->op == WB_RPC_BTC_PSBT_BROADCAST)
    {
        DBtcPsbtDoc* doc = ::new (DNewNothrow) DBtcPsbtDoc();
        DBtcSignedTx* stx = ::new (DNewNothrow) DBtcSignedTx();
        if (!doc || !stx)
        {
            delete doc;
            delete stx;
            j->resolveOk = false;
            j->errCode = "ENOMEM";
            j->errMsg = "Out of memory";
            return;
        }
        DStringA err;
        if (!DBtcPsbt::FromBase64(j->psbtBase64.GetStr(), *doc, &err) || !DBtcPsbt::Finalize(*doc, *stx, &err))
        {
            delete doc;
            delete stx;
            j->resolveOk = false;
            j->errCode = "EPSBT";
            j->errMsg = err.IsEmpty() ? DStringA("Failed to finalize PSBT (ensure all M required signatures are collected)") : err;
            return;
        }

        DStringA fromAddr;
        if (doc->inputCount > 0 && doc->inputs[0].hasWitnessUtxo)
        {
            fromAddr = DBtcAddress::ScriptPubKeyToAddress(doc->inputs[0].witnessUtxoScript,
                                                          doc->inputs[0].witnessUtxoScriptLen, j->multisigTestnet);
        }
        DStringA toAddr;
        DUInt64 primaryVal = 0;
        if (doc->outputCount > 0)
        {
            toAddr = DBtcAddress::ScriptPubKeyToAddress(doc->txOutputs[0].scriptPubKey,
                                                        doc->txOutputs[0].scriptPubKeyLen, j->multisigTestnet);
            primaryVal = doc->txOutputs[0].valueSats;
        }
        delete doc;

        DBtcNodeConfig cfg;
        cfg.baseUrl = j->rpcUrl;
        cfg.apiKey = DStringA(j->apiKey.GetStr(), j->apiKey.GetDataLength());
        cfg.proxyUrl = WBStore::GetProxyUrl();

        DStringA bTxid, bErr;
        const DBool sent = _BroadcastRawTxAnyBackend(j->rpcUrl, j->apiKey, stx->rawBytes, stx->rawLen,
                                                     j->btcAllowSelfSigned, bTxid, bErr);
        cfg.apiKey.Zero();
        if (!sent)
        {
            delete stx;
            j->resolveOk = false;
            j->errCode = "ESEND";
            j->errMsg = bErr.IsEmpty() ? DStringA("BTC PSBT transaction broadcast failed") : bErr;
            return;
        }
        if (!bTxid.IsEmpty()) stx->txidHex = bTxid;

        DStringA rawHex = DBtcNode::BuildBroadcastHexBody(stx->rawBytes, stx->rawLen);
        WBTxRecord rec;
        rec.txid = stx->txidHex;
        rec.chain =
            j->chainKey.IsEmpty() ? (j->multisigTestnet ? DStringA("btc-testnet") : DStringA("btc")) : j->chainKey;
        rec.fromAddress = fromAddr;
        rec.toAddress = toAddr;
        rec.amount = _FormatSatsAsBtc(primaryVal);
        rec.symbol = "BTC";
        rec.status = "BROADCAST";
        rec.rawHex = rawHex;
        WBStore::AddOrUpdateTxRecord(rec);
        if (j->advanceBtcChangeOnSuccess && !j->walletId.IsEmpty())
        {
            WBStore::AdvanceBtcChangeIndex(j->walletId, NULL);
        }

        DStringA explorer = !j->explorerPrefix.IsEmpty() ? (j->explorerPrefix + stx->txidHex) : DStringA();
        DStringA out("{\"broadcasted\":true,\"txid\":\"");
        out.Append(HAJson::Esc(stx->txidHex));
        out.Append("\",\"rawTxHex\":\"");
        out.Append(HAJson::Esc(rawHex));
        out.Append("\",\"vsize\":");
        out.Append(_FmtU64Plain((DUInt64)stx->vsize));
        out.Append(",\"feeSats\":");
        out.Append(_FmtU64Quoted(stx->feeSats));
        out.Append(",\"feeBtc\":\"");
        out.Append(HAJson::Esc(_FormatSatsAsBtc(stx->feeSats)));
        out.Append("\",\"explorerUrl\":\"");
        out.Append(HAJson::Esc(explorer));
        out.Append("\"}");
        delete stx;
        j->resolveOk = true;
        j->jsonPayload = out;
        return;
    }

    if (j->op == WB_RPC_BTC_INSPECT_TX)
    {
        DBtcNodeConfig cfg;
        cfg.baseUrl = j->rpcUrl;
        cfg.apiKey = DStringA(j->apiKey.GetStr(), j->apiKey.GetDataLength());
        cfg.proxyUrl = WBStore::GetProxyUrl();

        DBtcTxFullDetail* det = ::new (DNewNothrow) DBtcTxFullDetail();
        if (!det)
        {
            cfg.apiKey.Zero();
            j->resolveOk = false;
            j->errCode = "ENOMEM";
            j->errMsg = "Out of memory";
            return;
        }
        const DBool ok = DBtcNode::GetTxFullDetail(cfg, j->txid.GetStr(), j->multisigTestnet, *det);
        cfg.apiKey.Zero();
        if (!ok)
        {
            j->resolveOk = false;
            j->errCode = "EINSPECT";
            j->errMsg = det->message.IsEmpty() ? DStringA("Failed to fetch full transaction lifecycle details") : det->message;
            delete det;
            return;
        }
        j->resolveOk = true;
        j->jsonPayload = _FormatTxFullDetailJson(*det);
        delete det;
        return;
    }

    if (j->op == WB_RPC_BTC_ADV_TX)
    {
        const DBool isTestnet = DBtcAddress::IsTestNetwork(_BtcNetFromChainKey(j->chainKey.GetStr(), false));
        DBtcNodeConfig cfg;
        cfg.baseUrl = j->rpcUrl;
        cfg.apiKey = DStringA(j->apiKey.GetStr(), j->apiKey.GetDataLength());
        cfg.proxyUrl = WBStore::GetProxyUrl();

        DBtcUtxo pool[DBTC_MAX_INPUTS];
        DInt32 poolCount = 0;
        if (j->btcManualUtxoCount > 0)
        {
            for (DInt32 i = 0; i < j->btcManualUtxoCount && i < DBTC_MAX_INPUTS; ++i)
                pool[poolCount++] = j->btcManualUtxos[i];
        }
        else
        {
            DBtcUtxo fetched[DBTC_MAX_INPUTS];
            DInt32 fetchedN = 0;
            DStringA uErr;
            if (!DBtcNode::GetUtxos(cfg, j->address.GetStr(), fetched, DBTC_MAX_INPUTS, fetchedN, &uErr) ||
                fetchedN <= 0)
            {
                cfg.apiKey.Zero();
                _WipeTransferReq(j->req);
                j->resolveOk = false;
                j->errCode = "EUTXO";
                j->errMsg = !uErr.IsEmpty() ? uErr : DStringA("No spendable UTXOs found for this address");
                return;
            }
            // 自动过滤已冻结保护的 UTXO (防止误烧铭文/符文/锁定资金!)
            for (DInt32 i = 0; i < fetchedN && poolCount < DBTC_MAX_INPUTS; ++i)
            {
                DChar opBuf[80];
                DStdLib::snprintf(opBuf, (DInt32)sizeof(opBuf), "%s:%u", DBtcTx::TxidToHex(fetched[i].txid).GetStr(),
                                  (unsigned)fetched[i].vout);
                if (WBStore::IsUtxoFrozen(opBuf)) continue;
                pool[poolCount++] = fetched[i];
            }
            if (poolCount <= 0)
            {
                cfg.apiKey.Zero();
                _WipeTransferReq(j->req);
                j->resolveOk = false;
                j->errCode = "EFROZEN";
                j->errMsg = "All UTXOs at this address are frozen; unfreeze or select manually in the UTXO tab";
                return;
            }
        }

        DUInt64 feeRate = j->btcFeeRate;
        if (feeRate > 1000000ULL)
        {
            cfg.apiKey.Zero();
            _WipeTransferReq(j->req);
            j->resolveOk = false;
            j->errCode = "EFEE";
            j->errMsg = "Advanced BTC transaction fee rate exceeds safety cap (1000000 sat/vB)";
            return;
        }
        if (feeRate == 0)
        {
            DUInt64 f = 2, h = 2, hr = 1;
            if (DBtcNode::GetRecommendedFee(cfg, f, h, hr, NULL) && h > 0)
                feeRate = (h > 1000000ULL) ? 1000000ULL : h;
            else
                feeRate = 2;
        }

        DBtcSignedTx* stx = ::new (DNewNothrow) DBtcSignedTx();
        if (!stx)
        {
            cfg.apiKey.Zero();
            _WipeTransferReq(j->req);
            j->resolveOk = false;
            j->errCode = "ENOMEM";
            j->errMsg = "Out of memory";
            return;
        }
        const DStringA chg = !j->btcChangeAddr.IsEmpty() ? j->btcChangeAddr : j->address;
        // 若目标地址为 BIP-352 静默支付地址 (sp1q/tsp1q), 基于选中 UTXO 集合现场推导全球唯一一次性 Taproot 输出!
        if (!j->btcSilentPaymentTo.IsEmpty() && poolCount > 0)
        {
            const DBtcNetwork spNet = _BtcNetFromChainKey(j->chainKey.GetStr(), isTestnet);
            const DUInt64 inVb =
                (j->btcBuildOpts.spendKind == DBTC_SPEND_P2TR)
                    ? 58ULL
                    : ((j->btcBuildOpts.spendKind == DBTC_SPEND_P2SH_P2WPKH)
                           ? 91ULL
                           : ((j->btcBuildOpts.spendKind == DBTC_SPEND_P2PKH_LEGACY) ? 148ULL : 68ULL));
            DInt32 pickCnt = 0;
            DUInt64 pickedSum = 0;
            DBtcUtxo pickedUtxos[DBTC_MAX_INPUTS];
            DByte pickedPrivs[DBTC_MAX_INPUTS][32];
            DBool pickedIsTr[DBTC_MAX_INPUTS];
            DStdLib::memset(pickedPrivs, 0, sizeof(pickedPrivs));
            DStdLib::memset(pickedIsTr, 0, sizeof(pickedIsTr));
            DBool spKeysOk = true;
            for (DInt32 k = 0; k < poolCount && pickCnt < DBTC_MAX_INPUTS; ++k)
            {
                pickedUtxos[pickCnt] = pool[k];
                const DBool isTrIn = (j->btcBuildOpts.spendKind == DBTC_SPEND_P2TR);
                pickedIsTr[pickCnt] = isTrIn;
                DByte rawSk[32];
                DStdLib::memset(rawSk, 0, sizeof(rawSk));
                if (j->btcManualHasSlots && !j->walletId.IsEmpty())
                {
                    DWeb3DerivedAccount sa;
                    if (!WBStore::DeriveBtcSlotByKind(j->walletId, j->btcBuildOpts.spendKind, j->btcManualBranches[k],
                                                      j->btcManualIndices[k], isTestnet, sa, NULL, NULL))
                    {
                        spKeysOk = false;
                        break;
                    }
                    DStdLib::memcpy(rawSk, sa.privateKey, 32);
                    DSecureZero(sa.privateKey, sizeof(sa.privateKey));
                }
                else
                {
                    DStdLib::memcpy(rawSk, j->req.privateKey, 32);
                }
                if (isTrIn)
                {
                    // BIP-352 + BIP-86: P2TR 输入必须使用 Taproot Tweak 后的输出私钥，否则收款方扫描无法匹配链上 Q_x!
                    DByte tweakedSk[32];
                    DStdLib::memset(tweakedSk, 0, sizeof(tweakedSk));
                    const DBool twOk = DBtcTx::DeriveTaprootOutputKey(rawSk, tweakedSk, NULL, NULL);
                    DSecureZero(rawSk, sizeof(rawSk));
                    if (!twOk)
                    {
                        DSecureZero(tweakedSk, sizeof(tweakedSk));
                        spKeysOk = false;
                        break;
                    }
                    DStdLib::memcpy(pickedPrivs[pickCnt], tweakedSk, 32);
                    DSecureZero(tweakedSk, sizeof(tweakedSk));
                }
                else
                {
                    DStdLib::memcpy(pickedPrivs[pickCnt], rawSk, 32);
                    DSecureZero(rawSk, sizeof(rawSk));
                }
                if (pool[k].valueSats > ~0ULL - pickedSum)
                {
                    spKeysOk = false;
                    break;
                }
                pickedSum += pool[k].valueSats;
                ++pickCnt;
                const DUInt64 estVbytes = 110ULL + (DUInt64)pickCnt * inVb;
                const DUInt64 estFee = (feeRate <= ~0ULL / estVbytes) ? (feeRate * estVbytes) : ~0ULL;
                DUInt64 estNeed = ~0ULL;
                if (estFee <= ~0ULL - 1000ULL && j->btcSilentPaymentAmountSats <= ~0ULL - (estFee + 1000ULL))
                    estNeed = j->btcSilentPaymentAmountSats + estFee + 1000ULL;
                if (!j->btcBuildOpts.useExactInputs && pickedSum >= estNeed) break;
            }
            DBtcSilentPaymentOutput spOut;
            DStringA spErr;
            const DBool spOk =
                spKeysOk && pickCnt > 0 &&
                DBtcPrivacy::CreateSilentPaymentOutput(pickedPrivs, pickedUtxos, pickedIsTr, pickCnt,
                                                       j->btcSilentPaymentTo.GetStr(), 0u, spNet, spOut, &spErr);
            DSecureZero(pickedPrivs, sizeof(pickedPrivs));
            if (!spOk)
            {
                cfg.apiKey.Zero();
                _WipeTransferReq(j->req);
                delete stx;
                j->resolveOk = false;
                j->errCode = "ESILENT";
                j->errMsg = spErr.IsEmpty() ? DStringA("Failed to derive BIP-352 one-time Taproot output address") : spErr;
                return;
            }
            poolCount = pickCnt;
            for (DInt32 k = 0; k < pickCnt; ++k)
                pool[k] = pickedUtxos[k];
            j->btcBuildOpts.useExactInputs = true;
            j->btcAdvRecips[0].address = spOut.taprootAddress;
            j->btcAdvRecips[0].valueSats = j->btcSilentPaymentAmountSats;
            j->btcAdvRecips[0].scriptPubKeyLen = 0;
        }
        DBool built = false;
        if (j->btcManualHasSlots && !j->walletId.IsEmpty() && poolCount > 0 && poolCount <= DBTC_MAX_INPUTS)
        {
            DBtcInputSpendKind inKinds[DBTC_MAX_INPUTS];
            DByte inKeys[DBTC_MAX_INPUTS][DBTC_PRIVKEY_SIZE];
            DStdLib::memset(inKeys, 0, sizeof(inKeys));
            DBool keysOk = true;
            for (DInt32 k = 0; k < poolCount; ++k)
            {
                inKinds[k] = j->btcBuildOpts.spendKind;
                DWeb3DerivedAccount slotAcc;
                if (!WBStore::DeriveBtcSlotByKind(j->walletId, j->btcBuildOpts.spendKind, j->btcManualBranches[k],
                                                  j->btcManualIndices[k], isTestnet, slotAcc, NULL, NULL))
                {
                    keysOk = false;
                    break;
                }
                DStdLib::memcpy(inKeys[k], slotAcc.privateKey, DBTC_PRIVKEY_SIZE);
                DSecureZero(slotAcc.privateKey, sizeof(slotAcc.privateKey));
            }
            if (keysOk)
            {
                built = DBtcTx::SelectCoinsAndBuildMultiKey(pool, inKinds, inKeys, poolCount, j->btcAdvRecips,
                                                            j->btcAdvRecipCount, feeRate, chg.GetStr(), j->btcBuildOpts,
                                                            *stx);
            }
            DSecureZero(inKeys, sizeof(inKeys));
        }
        else
        {
            built = DBtcTx::SelectCoinsAndBuildEx(j->req.privateKey, pool, poolCount, j->btcAdvRecips,
                                                  j->btcAdvRecipCount, feeRate, chg.GetStr(), j->btcBuildOpts, *stx);
        }
        _WipeTransferReq(j->req);
        if (!built)
        {
            cfg.apiKey.Zero();
            j->resolveOk = false;
            j->errCode = "EBUILD";
            j->errMsg = stx->message.IsEmpty() ? DStringA("Failed to build advanced BTC transaction") : stx->message;
            delete stx;
            return;
        }

        DStringA explorer;
        if (j->btcShouldBroadcast)
        {
            DStringA bTxid, bErr;
            const DBool sent = _BroadcastRawTxAnyBackend(j->rpcUrl, j->apiKey, stx->rawBytes, stx->rawLen,
                                                         j->btcAllowSelfSigned, bTxid, bErr);
            cfg.apiKey.Zero();
            if (!sent)
            {
                j->resolveOk = false;
                j->errCode = "ESEND";
                j->errMsg = bErr.IsEmpty() ? DStringA("BTC broadcast failed") : bErr;
                delete stx;
                return;
            }
            if (!bTxid.IsEmpty()) stx->txidHex = bTxid;
            if (!j->explorerPrefix.IsEmpty()) explorer = j->explorerPrefix + stx->txidHex;

            WBTxRecord rec;
            rec.txid = stx->txidHex;
            rec.chain = j->chainKey;
            rec.fromAddress = j->address;
            rec.toAddress = (j->btcAdvRecipCount > 0) ? j->btcAdvRecips[0].address : DStringA("OP_RETURN");
            rec.amount = _FormatSatsAsBtc(stx->totalOutSats);
            rec.symbol = "BTC";
            rec.status = "BROADCAST";
            rec.rawHex = DBtcNode::BuildBroadcastHexBody(stx->rawBytes, stx->rawLen);
            WBStore::AddOrUpdateTxRecord(rec);
            if (j->advanceBtcChangeOnSuccess && !j->walletId.IsEmpty())
                WBStore::AdvanceBtcChangeIndex(j->walletId, NULL);
        }
        else
        {
            cfg.apiKey.Zero();
        }
        j->resolveOk = true;
        j->jsonPayload = _FormatSignedTxWithAnatomyJson(*stx, isTestnet, j->btcShouldBroadcast, explorer);
        delete stx;
        return;
    }

    if (j->op == WB_RPC_BTC_RBF_BUMP)
    {
        const DBool isTestnet = DBtcAddress::IsTestNetwork(_BtcNetFromChainKey(j->chainKey.GetStr(), false));
        DBtcNodeConfig cfg;
        cfg.baseUrl = j->rpcUrl;
        cfg.apiKey = DStringA(j->apiKey.GetStr(), j->apiKey.GetDataLength());
        cfg.proxyUrl = WBStore::GetProxyUrl();

        DBtcTxFullDetail* det = ::new (DNewNothrow) DBtcTxFullDetail();
        DBtcSignedTx* stx = ::new (DNewNothrow) DBtcSignedTx();
        if (!det || !stx)
        {
            delete det;
            delete stx;
            cfg.apiKey.Zero();
            _WipeTransferReq(j->req);
            j->resolveOk = false;
            j->errCode = "ENOMEM";
            j->errMsg = "Out of memory";
            return;
        }
        if (!DBtcNode::GetTxFullDetail(cfg, j->txid.GetStr(), isTestnet, *det) || !det->found || !det->decoded.ok)
        {
            DStringA m = det->message;
            delete det;
            delete stx;
            cfg.apiKey.Zero();
            _WipeTransferReq(j->req);
            j->resolveOk = false;
            j->errCode = "ERBF";
            j->errMsg = m.IsEmpty() ? DStringA("Failed to fetch original transaction from node for RBF") : m;
            return;
        }
        if (det->decoded.txidHex.CompareNoCase(j->txid.GetStr()) != 0)
        {
            delete det;
            delete stx;
            cfg.apiKey.Zero();
            _WipeTransferReq(j->req);
            j->resolveOk = false;
            j->errCode = "ETXID_MISMATCH";
            j->errMsg = "Raw transaction double-SHA256 hash from node does not match requested TxID; RBF build rejected";
            return;
        }
        if (det->confirmed)
        {
            delete det;
            delete stx;
            cfg.apiKey.Zero();
            _WipeTransferReq(j->req);
            j->resolveOk = false;
            j->errCode = "ECONFIRMED";
            j->errMsg = "Transaction is already confirmed; RBF replacement is unnecessary";
            return;
        }
        if (!det->decoded.rbfSignaled)
        {
            delete det;
            delete stx;
            cfg.apiKey.Zero();
            _WipeTransferReq(j->req);
            j->resolveOk = false;
            j->errCode = "ENORBF";
            j->errMsg = "Original transaction does not signal BIP-125 RBF (nSequence >= 0xFFFFFFFE); use CPFP instead";
            return;
        }
        if (j->btcFeeRate == 0ULL || j->btcFeeRate > 1000000ULL)
        {
            delete det;
            delete stx;
            cfg.apiKey.Zero();
            _WipeTransferReq(j->req);
            j->resolveOk = false;
            j->errCode = "EFEE";
            j->errMsg = "Invalid RBF target fee rate or exceeds safety cap (1000000 sat/vB)";
            return;
        }

        DBtcUtxo origIns[DBTC_MAX_INPUTS];
        DInt32 origInCount = 0;
        if (det->decoded.inputCount <= 0 || det->decoded.inputCount > DBTC_MAX_INPUTS)
        {
            delete det;
            delete stx;
            cfg.apiKey.Zero();
            _WipeTransferReq(j->req);
            j->resolveOk = false;
            j->errCode = "ERBF";
            j->errMsg = "Original transaction input count is invalid or exceeds RBF limit";
            return;
        }
        for (DInt32 i = 0; i < det->decoded.inputCount; ++i)
        {
            DBtcUtxo u;
            if (!DBtcTx::TxidFromHex(det->decoded.inputs[i].prevTxidHex.GetStr(), u.txid)) break;
            u.vout = det->decoded.inputs[i].prevVout;
            u.valueSats = (i < det->inputPrevCount) ? det->inputPrevValues[i] : 0ULL;
            if (u.valueSats == 0ULL) break;
            origIns[origInCount++] = u;
        }
        if (origInCount != det->decoded.inputCount)
        {
            delete det;
            delete stx;
            cfg.apiKey.Zero();
            _WipeTransferReq(j->req);
            j->resolveOk = false;
            j->errCode = "ERBF";
            j->errMsg = "Node omitted previous UTXO amounts for one or more inputs; refusing incomplete RBF build";
            return;
        }
        // 提取原收款输出 (剔除与发款/找零地址相同的找零输出, 严格保留 OP_RETURN / Runes / P2A 等 0-sat 数据输出!)
        DBtcOutput origRecips[DBTC_MAX_OUTPUTS];
        DInt32 origRecipCount = 0;
        for (DInt32 i = 0; i < det->decoded.outputCount; ++i)
        {
            const DBtcDecodedOutput& o = det->decoded.outputs[i];
            const DBool isZeroDataOut =
                (o.valueSats == 0ULL && (o.scriptType == "OP_RETURN" || o.scriptType == "P2A" || o.isRunesRunestone));
            if (isZeroDataOut)
            {
                if (origRecipCount >= DBTC_MAX_OUTPUTS - 1)
                {
                    delete det;
                    delete stx;
                    cfg.apiKey.Zero();
                    _WipeTransferReq(j->req);
                    j->resolveOk = false;
                    j->errCode = "ERBF";
                    j->errMsg = "Original transaction output count exceeds RBF limit";
                    return;
                }
                DBtcOutput ro;
                ro.address = o.scriptType;
                ro.valueSats = 0ULL;
                if (o.scriptLen <= 0 || o.scriptLen > DBTC_MAX_SCRIPT_SIZE ||
                    !_HexToBytesStrict(o.scriptHex.GetStr(), ro.scriptPubKey, o.scriptLen))
                {
                    delete det;
                    delete stx;
                    cfg.apiKey.Zero();
                    _WipeTransferReq(j->req);
                    j->resolveOk = false;
                    j->errCode = "ERBF";
                    j->errMsg = "Unable to preserve OP_RETURN / Runes output scripts; RBF aborted to prevent burning assets";
                    return;
                }
                ro.scriptPubKeyLen = o.scriptLen;
                origRecips[origRecipCount++] = ro;
                continue;
            }
            if (o.valueSats == 0ULL) continue;
            if (!j->address.IsEmpty() && o.address == j->address && det->decoded.outputCount > 1) continue;
            if (!j->btcChangeAddr.IsEmpty() && o.address == j->btcChangeAddr && det->decoded.outputCount > 1) continue;
            // Also recognize previously auto-rotated change addresses belonging to this wallet
            if (det->decoded.outputCount > 1 && !j->walletId.IsEmpty() && !o.address.IsEmpty())
            {
                WBWallet ownW;
                if (WBStore::GetById(j->walletId, &ownW) && !ownW.btcIsMultisig && !ownW.btcIsWatchOnly &&
                    !ownW.btcIsMiniscript)
                {
                    DBool isOwnChg = false;
                    const DInt32 maxChk = (ownW.btcChangeIndex >= 0 && ownW.btcChangeIndex < 64) ? ownW.btcChangeIndex : 64;
                    const DBtcNetwork rbfNet = _BtcNetFromChainKey(j->chainKey.GetStr(), false);
                    for (DInt32 ci = 0; ci <= maxChk; ++ci)
                    {
                        DWeb3DerivedAccount chgAcc;
                        if (WBStore::DeriveBtcSlotNet(j->walletId, j->btcBuildOpts.spendKind, 1u, (DUInt32)ci, rbfNet,
                                                      chgAcc, NULL, NULL))
                        {
                            DSecureZero(chgAcc.privateKey, sizeof(chgAcc.privateKey));
                            if (chgAcc.address == o.address)
                            {
                                isOwnChg = true;
                                break;
                            }
                        }
                    }
                    if (isOwnChg) continue;
                }
            }
            if (origRecipCount >= DBTC_MAX_OUTPUTS - 1)
            {
                delete det;
                delete stx;
                cfg.apiKey.Zero();
                _WipeTransferReq(j->req);
                j->resolveOk = false;
                j->errCode = "ERBF";
                j->errMsg = "Original transaction recipient output count exceeds RBF limit";
                return;
            }
            DBtcOutput ro;
            ro.address = o.address;
            ro.valueSats = o.valueSats;
            if (ro.address.IsEmpty() && o.scriptLen > 0 && o.scriptLen <= DBTC_MAX_SCRIPT_SIZE &&
                _HexToBytesStrict(o.scriptHex.GetStr(), ro.scriptPubKey, o.scriptLen))
            {
                ro.scriptPubKeyLen = o.scriptLen;
            }
            origRecips[origRecipCount++] = ro;
        }
        const DUInt64 prevFeeSats = det->feeSats;
        const DStringA chg = !j->btcChangeAddr.IsEmpty() ? j->btcChangeAddr : j->address;
        const DBool built = DBtcTx::BuildRbfReplacement(
            j->req.privateKey, j->btcBuildOpts.spendKind, origIns, origInCount, origRecips, origRecipCount,
            j->btcFeeRate, prevFeeSats, chg.GetStr(), j->btcRbfCancel, *stx, det->decoded.lockTime);
        _WipeTransferReq(j->req);
        delete det;
        if (!built)
        {
            cfg.apiKey.Zero();
            j->resolveOk = false;
            j->errCode = "ERBF";
            j->errMsg = stx->message.IsEmpty() ? DStringA("Failed to build RBF replacement transaction") : stx->message;
            delete stx;
            return;
        }
        static const DUInt64 kMaxRbfAbsFeeIncreaseSats = 5000000ULL;  // 单次 RBF 绝对矿工费增量硬上限 0.05 BTC
        if (stx->feeSats < prevFeeSats || (stx->feeSats - prevFeeSats) > kMaxRbfAbsFeeIncreaseSats)
        {
            cfg.apiKey.Zero();
            j->resolveOk = false;
            j->errCode = "EFEE_CAP";
            j->errMsg = "RBF fee bump exceeds safety hard cap (0.05 BTC); broadcast aborted to prevent accidental fee burn";
            delete stx;
            return;
        }
        DStringA explorer;
        if (j->btcShouldBroadcast)
        {
            DStringA bTxid, bErr;
            const DBool sent = _BroadcastRawTxAnyBackend(j->rpcUrl, j->apiKey, stx->rawBytes, stx->rawLen,
                                                         j->btcAllowSelfSigned, bTxid, bErr);
            cfg.apiKey.Zero();
            if (!sent)
            {
                j->resolveOk = false;
                j->errCode = "ESEND";
                j->errMsg = bErr.IsEmpty() ? DStringA("RBF replacement transaction broadcast failed") : bErr;
                delete stx;
                return;
            }
            if (!bTxid.IsEmpty()) stx->txidHex = bTxid;
            if (!j->explorerPrefix.IsEmpty()) explorer = j->explorerPrefix + stx->txidHex;
            WBTxRecord rec;
            rec.txid = stx->txidHex;
            rec.chain = j->chainKey;
            rec.fromAddress = j->address;
            rec.toAddress = j->btcRbfCancel ? chg : (origRecipCount > 0 ? origRecips[0].address : chg);
            rec.amount = _FormatSatsAsBtc(stx->totalOutSats);
            rec.symbol = "BTC";
            rec.status = j->btcRbfCancel ? "RBF_CANCEL" : "RBF_BUMP";
            rec.rawHex = DBtcNode::BuildBroadcastHexBody(stx->rawBytes, stx->rawLen);
            WBStore::AddOrUpdateTxRecord(rec);
        }
        else
        {
            cfg.apiKey.Zero();
        }
        j->resolveOk = true;
        j->jsonPayload = _FormatSignedTxWithAnatomyJson(*stx, isTestnet, j->btcShouldBroadcast, explorer);
        delete stx;
        return;
    }

    if (j->op == WB_RPC_BTC_CPFP)
    {
        const DBool isTestnet = DBtcAddress::IsTestNetwork(_BtcNetFromChainKey(j->chainKey.GetStr(), false));
        DBtcNodeConfig cfg;
        cfg.baseUrl = j->rpcUrl;
        cfg.apiKey = DStringA(j->apiKey.GetStr(), j->apiKey.GetDataLength());
        cfg.proxyUrl = WBStore::GetProxyUrl();

        DUInt32 pVSize = j->btcParentVSize;
        DUInt64 pFee = j->btcParentFeeSats;
        if (pVSize == 0u)
        {
            DBtcTxFullDetail* det = ::new (DNewNothrow) DBtcTxFullDetail();
            if (det && DBtcNode::GetTxFullDetail(cfg, j->txid.GetStr(), isTestnet, *det) && det->found)
            {
                pVSize = det->vsize > 0 ? det->vsize : 140u;
                pFee = det->feeSats;
            }
            delete det;
            if (pVSize == 0u) pVSize = 140u;
        }
        DBtcUtxo parentOut;
        if (!DBtcTx::TxidFromHex(j->txid.GetStr(), parentOut.txid))
        {
            cfg.apiKey.Zero();
            _WipeTransferReq(j->req);
            j->resolveOk = false;
            j->errCode = "ECPFP";
            j->errMsg = "Invalid parent transaction TxID";
            return;
        }
        parentOut.vout = j->btcParentVout;
        parentOut.valueSats = j->btcParentValSats;

        DBtcSignedTx* stx = ::new (DNewNothrow) DBtcSignedTx();
        if (!stx)
        {
            cfg.apiKey.Zero();
            _WipeTransferReq(j->req);
            j->resolveOk = false;
            j->errCode = "ENOMEM";
            j->errMsg = "Out of memory";
            return;
        }
        const DStringA sweepAddr = !j->btcChangeAddr.IsEmpty() ? j->btcChangeAddr : j->address;
        const DBool built =
            DBtcTx::BuildCpfpChild(j->req.privateKey, j->btcBuildOpts.spendKind, parentOut, pVSize, pFee,
                                   j->btcFeeRate > 0 ? j->btcFeeRate : 10ULL, sweepAddr.GetStr(), *stx);
        _WipeTransferReq(j->req);
        if (!built)
        {
            cfg.apiKey.Zero();
            j->resolveOk = false;
            j->errCode = "ECPFP";
            j->errMsg = stx->message.IsEmpty() ? DStringA("Failed to build CPFP child transaction") : stx->message;
            delete stx;
            return;
        }
        DStringA explorer;
        if (j->btcShouldBroadcast)
        {
            DStringA bTxid, bErr;
            const DBool sent = _BroadcastRawTxAnyBackend(j->rpcUrl, j->apiKey, stx->rawBytes, stx->rawLen,
                                                         j->btcAllowSelfSigned, bTxid, bErr);
            cfg.apiKey.Zero();
            if (!sent)
            {
                j->resolveOk = false;
                j->errCode = "ESEND";
                j->errMsg = bErr.IsEmpty() ? DStringA("CPFP broadcast failed") : bErr;
                delete stx;
                return;
            }
            if (!bTxid.IsEmpty()) stx->txidHex = bTxid;
            if (!j->explorerPrefix.IsEmpty()) explorer = j->explorerPrefix + stx->txidHex;
            WBTxRecord rec;
            rec.txid = stx->txidHex;
            rec.chain = j->chainKey;
            rec.fromAddress = j->address;
            rec.toAddress = sweepAddr;
            rec.amount = _FormatSatsAsBtc(stx->totalOutSats);
            rec.symbol = "BTC";
            rec.status = "CPFP";
            rec.rawHex = DBtcNode::BuildBroadcastHexBody(stx->rawBytes, stx->rawLen);
            WBStore::AddOrUpdateTxRecord(rec);
        }
        else
        {
            cfg.apiKey.Zero();
        }
        j->resolveOk = true;
        j->jsonPayload = _FormatSignedTxWithAnatomyJson(*stx, isTestnet, j->btcShouldBroadcast, explorer);
        delete stx;
        return;
    }

    if (j->op == WB_RPC_BTC_RAW_BROADCAST)
    {
        DBuffer raw;
        if (!_HexToDynamicBuf(j->btcRawTxHex.GetStr(), raw, 100000) || raw.GetSize() < 60)
        {
            j->resolveOk = false;
            j->errCode = "ERAW";
            j->errMsg = "Invalid raw transaction hex format";
            return;
        }
        DStringA bTxid, bErr;
        const DBool sent = _BroadcastRawTxAnyBackend(j->rpcUrl, j->apiKey, raw.GetBuf(), (DInt32)raw.GetSize(),
                                                     j->btcAllowSelfSigned, bTxid, bErr);
        if (!sent)
        {
            j->resolveOk = false;
            j->errCode = "ESEND";
            j->errMsg = bErr.IsEmpty() ? DStringA("Raw transaction broadcast failed") : bErr;
            return;
        }
        DStringA explorer = !j->explorerPrefix.IsEmpty() ? (j->explorerPrefix + bTxid) : DStringA();
        WBTxRecord rec;
        rec.txid = bTxid;
        rec.chain = j->chainKey;
        rec.fromAddress = j->address;
        rec.toAddress = "RawTx";
        rec.amount = "0";
        rec.symbol = "BTC";
        rec.status = "BROADCAST";
        rec.rawHex = j->btcRawTxHex;
        WBStore::AddOrUpdateTxRecord(rec);

        DStringA out("{\"ok\":true,\"broadcasted\":true,\"txid\":\"");
        out.Append(HAJson::Esc(bTxid));
        out.Append("\",\"txIdOrHash\":\"");
        out.Append(HAJson::Esc(bTxid));
        out.Append("\",\"explorerUrl\":\"");
        out.Append(HAJson::Esc(explorer));
        out.Append("\"}");
        j->resolveOk = true;
        j->jsonPayload = out;
        return;
    }

    if (j->op == WB_RPC_BTC_BACKEND_TEST)
    {
        DBtcBackendConfig bcfg;
        bcfg.endpointUrl = j->rpcUrl;
        bcfg.proxyUrl = WBStore::GetProxyUrl();
        bcfg.allowSelfSigned = j->btcAllowSelfSigned;
        DBtcBackendTestInfo info;
        if (!DBtcBackend::TestConnection(bcfg, info))
        {
            j->resolveOk = false;
            j->errCode = "EBACKEND";
            j->errMsg = info.message.IsEmpty() ? DStringA("Failed to connect to BTC backend node") : info.message;
            return;
        }
        DStringA out("{\"ok\":true,\"kind\":\"");
        out.Append(HAJson::Esc(DStringA(DBtcBackend::KindToName(info.kind))));
        out.Append("\",\"serverBanner\":\"");
        out.Append(HAJson::Esc(info.serverBanner));
        out.Append("\",\"chainName\":\"");
        out.Append(HAJson::Esc(info.chainName));
        out.Append("\",\"tipHeight\":");
        out.Append(_FmtU64Plain(info.tipHeight));
        out.Append(",\"pruned\":");
        out.Append(HAJson::Bool(info.pruned));
        out.Append(",\"message\":\"");
        out.Append(HAJson::Esc(info.message));
        out.Append("\"}");
        j->resolveOk = true;
        j->jsonPayload = out;
        return;
    }

    if (j->op == WB_RPC_BTC_WALLET_SCAN)
    {
        DBtcBackendConfig bcfg;
        bcfg.endpointUrl = j->rpcUrl;
        bcfg.proxyUrl = WBStore::GetProxyUrl();
        bcfg.allowSelfSigned = j->btcAllowSelfSigned;

        DBtcWalletScanResult* res = ::new (DNewNothrow) DBtcWalletScanResult();
        if (!res)
        {
            j->resolveOk = false;
            j->errCode = "ENOMEM";
            j->errMsg = "Out of memory";
            return;
        }
        DBool ok = false;
        if (!j->multisigDescriptor.IsEmpty())
        {
            DBtcMultisigPolicy pol;
            if (DBtcMultisig::ParseDescriptor(j->multisigDescriptor.GetStr(), pol, NULL))
            {
                ok = DBtcBackend::ScanMultisigWallet(bcfg, pol, j->btcGapLimit, j->multisigSpendIndex,
                                                     j->multisigChangeIndex, *res);
            }
            else
            {
                res->message = "Failed to parse multisig descriptor";
            }
        }
        else if (!j->address.IsEmpty() && j->btcSingleDesc.xpub.IsEmpty())
        {
            // 一等 Miniscript / 多叶 Tapscript 策略钱包单地址扫描 + 链上完整余额曲线重建
            DBtcNodeConfig ncfg;
            ncfg.baseUrl = bcfg.endpointUrl;
            ncfg.proxyUrl = bcfg.proxyUrl;
            DBtcAddressStats st;
            DStringA stErr;
            if (DBtcNode::GetAddressStats(ncfg, j->address.GetStr(), st, &stErr))
            {
                res->ok = true;
                res->backendKind = DBTC_BACKEND_ESPLORA;
                res->slotCount = 1;
                res->slots[0].branch = 0;
                res->slots[0].index = 0;
                res->slots[0].address = j->address;
                res->slots[0].path = "policy";
                res->slots[0].confirmedSats = st.confirmedSats;
                res->slots[0].totalSats = st.totalSats;
                res->slots[0].txCount = st.txCount;
                res->totalConfirmedSats = st.confirmedSats;
                res->totalSats = st.totalSats;
                res->usedReceiveCount = st.txCount > 0 ? 1 : 0;

                DBtcUtxo rawUtxos[DBTC_MAX_INPUTS];
                DInt32 uCnt = 0;
                if (DBtcNode::GetUtxos(ncfg, j->address.GetStr(), rawUtxos, DBTC_MAX_INPUTS, uCnt, NULL))
                {
                    for (DInt32 u = 0; u < uCnt && res->utxoCount < DBTC_SCAN_MAX_UTXOS; ++u)
                    {
                        DBtcScannedHdUtxo& hu = res->utxos[res->utxoCount++];
                        hu.utxo = rawUtxos[u];
                        hu.address = j->address;
                        hu.path = "policy";
                        hu.confirmed = true;
                    }
                }
                DBtcAddrTxItem* txs = ::new (DNewNothrow) DBtcAddrTxItem[64];
                DInt32 txN = 0;
                if (txs && DBtcNode::GetAddressTxs(ncfg, j->address.GetStr(), txs, 64, txN, NULL))
                {
                    for (DInt32 ti = 0; ti < txN && res->historyCount < DBTC_SCAN_MAX_HISTORY; ++ti)
                    {
                        DBtcHistoryEntry& he = res->history[res->historyCount++];
                        he.txidHex = txs[ti].txidHex;
                        he.height = txs[ti].blockHeight;
                        he.blockTime = txs[ti].blockTime;
                        he.netDeltaSats = txs[ti].netDeltaSats;
                    }
                }
                delete[] txs;
                DBtcBackend::BuildBalanceTimelineFromHistory(res->history, res->historyCount, res->balanceTimeline,
                                                             DBTC_SCAN_MAX_HISTORY, res->balanceTimelineCount);
                DBtcNode::GetRecommendedFee(ncfg, res->fastFeeSatVb, res->halfHourFeeSatVb, res->hourFeeSatVb, NULL);
                ok = true;
            }
            else
            {
                res->message = stErr.IsEmpty() ? DStringA("Failed to query on-chain state for policy wallet") : stErr;
            }
        }
        else
        {
            ok = DBtcBackend::ScanSingleWallet(bcfg, j->btcSingleDesc, j->btcGapLimit, j->multisigSpendIndex,
                                               j->multisigChangeIndex, *res);
        }
        if (!ok)
        {
            j->resolveOk = false;
            j->errCode = "ESCAN";
            j->errMsg = res->message.IsEmpty() ? DStringA("HD multi-address aggregate scan failed") : res->message;
            delete res;
            return;
        }

        DStringA out("{\"ok\":true,\"backendKind\":\"");
        out.Append(HAJson::Esc(DStringA(DBtcBackend::KindToName(res->backendKind))));
        out.Append("\",\"totalConfirmedSats\":");
        out.Append(_FmtU64Quoted(res->totalConfirmedSats));
        out.Append(",\"totalSats\":");
        out.Append(_FmtU64Quoted(res->totalSats));
        out.Append(",\"totalBtc\":\"");
        out.Append(HAJson::Esc(_FormatSatsAsBtc(res->totalSats)));
        out.Append("\",\"confirmedBtc\":\"");
        out.Append(HAJson::Esc(_FormatSatsAsBtc(res->totalConfirmedSats)));
        out.Append("\",\"nextUnusedReceiveIndex\":");
        out.Append(_FmtU64Plain((DUInt64)res->nextUnusedReceiveIndex));
        out.Append(",\"nextUnusedChangeIndex\":");
        out.Append(_FmtU64Plain((DUInt64)res->nextUnusedChangeIndex));
        out.Append(",\"usedReceiveCount\":");
        out.Append(HAJson::Num(res->usedReceiveCount));
        out.Append(",\"usedChangeCount\":");
        out.Append(HAJson::Num(res->usedChangeCount));
        out.Append(",\"feeRates\":{\"ok\":true,\"fastest\":");
        out.Append(_FmtU64Plain(res->fastFeeSatVb));
        out.Append(",\"halfHour\":");
        out.Append(_FmtU64Plain(res->halfHourFeeSatVb));
        out.Append(",\"hour\":");
        out.Append(_FmtU64Plain(res->hourFeeSatVb));
        out.Append("},\"slots\":[");
        for (DInt32 i = 0; i < res->slotCount; ++i)
        {
            if (i > 0) out.Append(",");
            const DBtcScannedSlot& sl = res->slots[i];
            DStringA lbl = WBStore::GetLabelByRef("addr", sl.address.GetStr());
            out.Append("{\"branch\":");
            out.Append(_FmtU64Plain((DUInt64)sl.branch));
            out.Append(",\"index\":");
            out.Append(_FmtU64Plain((DUInt64)sl.index));
            out.Append(",\"address\":\"");
            out.Append(HAJson::Esc(sl.address));
            out.Append("\",\"path\":\"");
            out.Append(HAJson::Esc(sl.path));
            out.Append("\",\"totalSats\":");
            out.Append(_FmtU64Quoted(sl.totalSats));
            out.Append(",\"btc\":\"");
            out.Append(HAJson::Esc(_FormatSatsAsBtc(sl.totalSats)));
            out.Append("\",\"txCount\":");
            out.Append(_FmtU64Plain((DUInt64)sl.txCount));
            out.Append(",\"pubKeyExposed\":");
            out.Append(HAJson::Bool(sl.pubKeyExposed));
            out.Append(",\"label\":\"");
            out.Append(HAJson::Esc(lbl));
            out.Append("\"}");
        }
        out.Append("],\"utxos\":[");
        for (DInt32 i = 0; i < res->utxoCount; ++i)
        {
            if (i > 0) out.Append(",");
            const DBtcScannedHdUtxo& hu = res->utxos[i];
            DStringA txh = DBtcTx::TxidToHex(hu.utxo.txid);
            DChar opBuf[80];
            DStdLib::snprintf(opBuf, (DInt32)sizeof(opBuf), "%s:%u", txh.GetStr(), (unsigned)hu.utxo.vout);
            const DBool isFrz = WBStore::IsUtxoFrozen(opBuf);
            DStringA fReason;
            if (isFrz)
            {
                const DInt32 fn = WBStore::FrozenUtxoCount();
                for (DInt32 fi = 0; fi < fn; ++fi)
                {
                    WBFrozenUtxo fu;
                    if (WBStore::GetFrozenUtxo(fi, &fu) && DStdLib::stricmp(fu.outpoint.GetStr(), opBuf) == 0)
                    {
                        fReason = fu.reason;
                        break;
                    }
                }
            }
            DStringA uLbl = WBStore::GetLabelByRef("output", opBuf);
            out.Append("{\"txid\":\"");
            out.Append(HAJson::Esc(txh));
            out.Append("\",\"vout\":");
            out.Append(_FmtU64Plain((DUInt64)hu.utxo.vout));
            out.Append(",\"valueSats\":");
            out.Append(_FmtU64Quoted(hu.utxo.valueSats));
            out.Append(",\"btc\":\"");
            out.Append(HAJson::Esc(_FormatSatsAsBtc(hu.utxo.valueSats)));
            out.Append("\",\"branch\":");
            out.Append(_FmtU64Plain((DUInt64)hu.branch));
            out.Append(",\"index\":");
            out.Append(_FmtU64Plain((DUInt64)hu.index));
            out.Append(",\"address\":\"");
            out.Append(HAJson::Esc(hu.address));
            out.Append("\",\"path\":\"");
            out.Append(HAJson::Esc(hu.path));
            out.Append("\",\"confirmed\":");
            out.Append(HAJson::Bool(hu.confirmed));
            out.Append(",\"frozen\":");
            out.Append(HAJson::Bool(isFrz));
            out.Append(",\"frozenReason\":\"");
            out.Append(HAJson::Esc(fReason));
            out.Append("\",\"label\":\"");
            out.Append(HAJson::Esc(uLbl));
            out.Append("\",\"likelyPostage\":");
            out.Append(HAJson::Bool(DBtcAssets::IsLikelyAssetPostageUtxo(hu.utxo.valueSats)));
            out.Append("}");
        }
        out.Append("],\"history\":[");
        for (DInt32 i = 0; i < res->historyCount; ++i)
        {
            if (i > 0) out.Append(",");
            DStringA hLbl = WBStore::GetLabelByRef("tx", res->history[i].txidHex.GetStr());
            out.Append("{\"txid\":\"");
            out.Append(HAJson::Esc(res->history[i].txidHex));
            out.Append("\",\"height\":");
            out.Append(HAJson::Num((DInt32)res->history[i].height));
            out.Append(",\"blockTime\":");
            out.Append(_FmtU64Plain(res->history[i].blockTime));
            out.Append(",\"netDeltaSats\":");
            out.Append(HAJson::Num(res->history[i].netDeltaSats));
            out.Append(",\"label\":\"");
            out.Append(HAJson::Esc(hLbl));
            out.Append("\"}");
        }
        out.Append("],\"balanceTimeline\":[");
        for (DInt32 i = 0; i < res->balanceTimelineCount; ++i)
        {
            if (i > 0) out.Append(",");
            const DBtcBalanceTimelinePoint& pt = res->balanceTimeline[i];
            out.Append("{\"ts\":");
            out.Append(_FmtU64Plain(pt.timestamp));
            out.Append(",\"height\":");
            out.Append(HAJson::Num((DInt32)pt.blockHeight));
            out.Append(",\"deltaSats\":");
            out.Append(HAJson::Num(pt.deltaSats));
            out.Append(",\"sats\":");
            out.Append(_FmtU64Quoted(pt.balanceSats));
            out.Append(",\"txid\":\"");
            out.Append(HAJson::Esc(pt.txidHex));
            out.Append("\"}");
        }
        out.Append("]}");
        if (!j->walletId.IsEmpty())
        {
            WBStore::RecordWalletBalancePoint(j->walletId, j->chainKey.GetStr(), 0ULL, 0ULL, res->totalSats,
                                              res->utxoCount, DBtcBackend::KindToName(res->backendKind));
            DCStr kindSuffix = (j->btcSpendKind == DBTC_SPEND_P2TR)
                                   ? "_p2tr"
                                   : ((j->btcSpendKind == DBTC_SPEND_P2SH_P2WPKH)
                                          ? "_p2sh"
                                          : ((j->btcSpendKind == DBTC_SPEND_P2PKH_LEGACY) ? "_p2pkh" : "_p2wpkh"));
            DStringA cacheKey = j->chainKey + kindSuffix;
            WBStore::SaveWalletScanCacheJson(j->walletId, cacheKey.GetStr(), out);
        }
        delete res;
        j->resolveOk = true;
        j->jsonPayload = out;
        return;
    }

    if (j->op == WB_RPC_BTC_WIF_SWEEP)
    {
        DByte sk[32];
        DBtcWifInfo wi;
        const DBool wifOk = DBtcTools::InspectWifKey(j->btcWifSecret.GetStr(), j->btcNet, wi, sk);
        j->btcWifSecret.Zero();
        j->btcWifSecret.Empty();
        if (!wifOk)
        {
            DSecureZero(sk, sizeof(sk));
            j->resolveOk = false;
            j->errCode = "EWIF";
            j->errMsg = wi.message.IsEmpty() ? DStringA("Invalid WIF private key") : wi.message;
            return;
        }

        DBtcNodeConfig ncfg;
        ncfg.baseUrl = j->rpcUrl;
        ncfg.apiKey = DStringA(j->apiKey.GetStr(), j->apiKey.GetDataLength());
        ncfg.proxyUrl = WBStore::GetProxyUrl();

        const DStringA addrs[4] = { wi.p2wpkhAddress, wi.p2trAddress, wi.p2shP2wpkhAddress, wi.p2pkhAddress };
        const DBtcInputSpendKind kinds4[4] = { DBTC_SPEND_P2WPKH, DBTC_SPEND_P2TR, DBTC_SPEND_P2SH_P2WPKH,
                                               wi.compressed ? DBTC_SPEND_P2PKH_LEGACY : DBTC_SPEND_P2PKH_UNCOMPRESSED };
        DBtcUtxo foundUtxos[DBTC_MAX_INPUTS];
        DBtcInputSpendKind foundKinds[DBTC_MAX_INPUTS];
        DByte foundKeys[DBTC_MAX_INPUTS][DBTC_PRIVKEY_SIZE];
        DStdLib::memset(foundKeys, 0, sizeof(foundKeys));
        DInt32 foundN = 0;
        DUInt64 totalIn = 0;
        const DUInt64 kMaxBtcSats = 21000000ULL * 100000000ULL;

        for (DInt32 a = 0; a < 4 && foundN < DBTC_MAX_INPUTS; ++a)
        {
            if (addrs[a].IsEmpty()) continue;
            DBtcUtxo tmp[DBTC_MAX_INPUTS];
            DInt32 tmpN = 0;
            if (DBtcNode::GetUtxos(ncfg, addrs[a].GetStr(), tmp, DBTC_MAX_INPUTS, tmpN, NULL) && tmpN > 0)
            {
                for (DInt32 u = 0; u < tmpN && foundN < DBTC_MAX_INPUTS; ++u)
                {
                    if (tmp[u].valueSats == 0 || tmp[u].valueSats > kMaxBtcSats - totalIn) continue;
                    foundUtxos[foundN] = tmp[u];
                    foundKinds[foundN] = kinds4[a];
                    DStdLib::memcpy(foundKeys[foundN], sk, 32);
                    totalIn += tmp[u].valueSats;
                    ++foundN;
                }
            }
        }
        DSecureZero(sk, sizeof(sk));

        if (foundN <= 0)
        {
            DSecureZero(foundKeys, sizeof(foundKeys));
            ncfg.apiKey.Zero();
            j->resolveOk = false;
            j->errCode = "EEMPTY";
            j->errMsg = "No unspent UTXOs found across all 4 address types derived from this WIF key (balance is 0)";
            return;
        }

        DUInt64 feeRate = j->btcFeeRate;
        if (feeRate > 1000000ULL)
        {
            ncfg.apiKey.Zero();
            DSecureZero(foundKeys, sizeof(foundKeys));
            j->resolveOk = false;
            j->errCode = "EFEE";
            j->errMsg = "WIF sweep fee rate exceeds safety cap (1000000 sat/vB)";
            return;
        }
        if (feeRate == 0)
        {
            DUInt64 f = 2, h = 2, hr = 1;
            if (DBtcNode::GetRecommendedFee(ncfg, f, h, hr, NULL) && h > 0)
                feeRate = (h > 1000000ULL) ? 1000000ULL : h;
            else
                feeRate = 2;
        }
        ncfg.apiKey.Zero();

        DUInt32 estVb = 11U + 34U;
        for (DInt32 i = 0; i < foundN; ++i)
        {
            estVb += (foundKinds[i] == DBTC_SPEND_P2TR)                 ? 58U
                     : (foundKinds[i] == DBTC_SPEND_P2SH_P2WPKH)        ? 91U
                     : (foundKinds[i] == DBTC_SPEND_P2PKH_UNCOMPRESSED) ? 180U
                     : (foundKinds[i] == DBTC_SPEND_P2PKH_LEGACY)       ? 148U
                                                                        : 68U;
        }
        if ((DUInt64)estVb > ~0ULL / feeRate)
        {
            DSecureZero(foundKeys, sizeof(foundKeys));
            j->resolveOk = false;
            j->errCode = "EFEE";
            j->errMsg = "WIF sweep fee calculation overflow";
            return;
        }
        const DUInt64 feeSats = (DUInt64)estVb * feeRate;
        if (feeSats > ~0ULL - DBTC_DUST_THRESHOLD_SATS || totalIn <= feeSats + DBTC_DUST_THRESHOLD_SATS)
        {
            DSecureZero(foundKeys, sizeof(foundKeys));
            j->resolveOk = false;
            j->errCode = "EDUST";
            j->errMsg = "WIF balance minus fee is below dust limit (546 sats); cannot sweep";
            return;
        }

        DBtcOutput sweepOut;
        sweepOut.address = j->btcChangeAddr;
        sweepOut.valueSats = totalIn - feeSats;

        DBtcSignedTx* stx = ::new (DNewNothrow) DBtcSignedTx();
        if (!stx)
        {
            DSecureZero(foundKeys, sizeof(foundKeys));
            j->resolveOk = false;
            j->errCode = "ENOMEM";
            j->errMsg = "Out of memory";
            return;
        }
        const DBool ok =
            DBtcTx::BuildAndSignMultiKey(foundUtxos, foundKinds, foundKeys, foundN, &sweepOut, 1, 2u, 0u, *stx);
        DSecureZero(foundKeys, sizeof(foundKeys));
        if (!ok)
        {
            j->resolveOk = false;
            j->errCode = "ESWEEP";
            j->errMsg = stx->message.IsEmpty() ? DStringA("Failed to sign WIF sweep transaction") : stx->message;
            delete stx;
            return;
        }

        DStringA explorer;
        if (j->btcShouldBroadcast)
        {
            DStringA bTxid, bErr;
            if (!_BroadcastRawTxAnyBackend(j->rpcUrl, j->apiKey, stx->rawBytes, stx->rawLen, j->btcAllowSelfSigned,
                                           bTxid, bErr))
            {
                j->resolveOk = false;
                j->errCode = "ESEND";
                j->errMsg = bErr;
                delete stx;
                return;
            }
            if (!bTxid.IsEmpty()) stx->txidHex = bTxid;
            if (!j->explorerPrefix.IsEmpty()) explorer = j->explorerPrefix + stx->txidHex;
            WBTxRecord rec;
            rec.txid = stx->txidHex;
            rec.chain = j->chainKey;
            rec.fromAddress = "WIF-Sweep";
            rec.toAddress = j->btcChangeAddr;
            rec.amount = _FormatSatsAsBtc(stx->totalOutSats);
            rec.symbol = "BTC";
            rec.status = "BROADCAST";
            rec.rawHex = DBtcNode::BuildBroadcastHexBody(stx->rawBytes, stx->rawLen);
            WBStore::AddOrUpdateTxRecord(rec);
        }
        j->resolveOk = true;
        j->jsonPayload = _FormatSignedTxWithAnatomyJson(*stx, DBtcAddress::IsTestNetwork(j->btcNet),
                                                        j->btcShouldBroadcast, explorer);
        delete stx;
        return;
    }

    if (j->op == WB_RPC_BTC_SPV_SYNC_TIP)
    {
        DBtcNodeConfig ncfg;
        ncfg.baseUrl = j->rpcUrl;
        ncfg.apiKey = DStringA(j->apiKey.GetStr(), j->apiKey.GetDataLength());
        ncfg.proxyUrl = WBStore::GetProxyUrl();
        DUInt64 height = 0;
        DStringA hdrHex, err;
        const DBool fetched = DBtcNode::GetTipHeaderHex(ncfg, height, hdrHex, &err);
        ncfg.apiKey.Zero();
        if (!fetched)
        {
            j->resolveOk = false;
            j->errCode = "ESPV";
            j->errMsg = err.IsEmpty() ? DStringA("Failed to fetch 80-byte raw chain-tip block header") : err;
            return;
        }
        const DBtcNetwork spvNet = _BtcNetFromChainKey(j->chainKey.GetStr(), false);
        DBtcBlockHeaderInfo info;
        if (!DBtcSpv::VerifyHeaderHex(hdrHex.GetStr(), info, &err, spvNet))
        {
            j->resolveOk = false;
            j->errCode = "EPOW";
            j->errMsg = err.IsEmpty() ? DStringA("Block header Proof-of-Work difficulty verification failed") : err;
            return;
        }
        // Anti-spoofing guard: only persist tip header if it matches a verified checkpoint, is the first anchor,
        // or contiguously extends the previously verified tip header (or matches the same height/hash).
        DUInt64 prevH = 0;
        DStringA prevHex, prevHash;
        const DBool hasPrev = WBStore::LoadSpvTipHeader(j->chainKey.GetStr(), prevH, prevHex, &prevHash);
        const DBtcSpvCheckpoint genCp = DBtcSpv::GetGenesisCheckpoint(spvNet);
        const DBtcSpvCheckpoint halvCp = DBtcSpv::GetMainnetHalving840kCheckpoint();
        const DBool isCheckpoint =
            ((height == genCp.height && info.blockHashHex == genCp.blockHashHex) ||
             (spvNet == DBTC_NET_MAINNET && height == halvCp.height && info.blockHashHex == halvCp.blockHashHex));
        const DBool extendsPrev =
            hasPrev && ((height == prevH && info.blockHashHex == prevHash) ||
                        (height == prevH + 1ULL && info.prevBlockHashHex == prevHash));
        const DBool persisted = (!hasPrev || isCheckpoint || extendsPrev);
        if (persisted)
        {
            WBStore::SaveSpvTipHeader(j->chainKey.GetStr(), height, hdrHex.GetStr(), NULL);
        }

        DStringA out("{\"ok\":true,\"height\":");
        out.Append(_FmtU64Plain(height));
        out.Append(",\"headerHex\":\"");
        out.Append(HAJson::Esc(hdrHex));
        out.Append("\",\"blockHash\":\"");
        out.Append(HAJson::Esc(info.blockHashHex));
        out.Append("\",\"prevBlockHash\":\"");
        out.Append(HAJson::Esc(info.prevBlockHashHex));
        out.Append("\",\"merkleRoot\":\"");
        out.Append(HAJson::Esc(info.merkleRootHex));
        out.Append("\",\"timestamp\":");
        out.Append(_FmtU64Plain((DUInt64)info.timestamp));
        out.Append(",\"bits\":");
        out.Append(_FmtU64Plain((DUInt64)info.bits));
        out.Append(",\"nonce\":");
        out.Append(_FmtU64Plain((DUInt64)info.nonce));
        out.Append(",\"powValid\":");
        out.Append(HAJson::Bool(info.powValid));
        out.Append("}");
        j->resolveOk = true;
        j->jsonPayload = out;
        return;
    }

    if (j->op == WB_RPC_BTC_STONEWALL)
    {
        DBtcBackendConfig bcfg;
        bcfg.endpointUrl = j->rpcUrl;
        bcfg.proxyUrl = WBStore::GetProxyUrl();
        bcfg.allowSelfSigned = j->btcAllowSelfSigned;

        DBtcWalletScanResult* scan = ::new (DNewNothrow) DBtcWalletScanResult();
        if (!scan)
        {
            j->resolveOk = false;
            j->errCode = "ENOMEM";
            j->errMsg = "Out of memory";
            return;
        }
        if (!DBtcBackend::ScanSingleWallet(bcfg, j->btcSingleDesc, j->btcGapLimit, j->multisigSpendIndex,
                                           j->multisigChangeIndex, *scan))
        {
            DStringA m = scan->message;
            delete scan;
            j->resolveOk = false;
            j->errCode = "ESCAN";
            j->errMsg = m.IsEmpty() ? DStringA("Failed to fetch wallet UTXOs for Stonewall privacy transaction") : m;
            return;
        }
        DUInt64 feeRate = j->btcFeeRate;
        if (feeRate > 1000000ULL)
        {
            delete scan;
            j->resolveOk = false;
            j->errCode = "EFEE";
            j->errMsg = "Stonewall fee rate exceeds safety cap (1000000 sat/vB)";
            return;
        }
        if (feeRate == 0)
        {
            feeRate = (scan->halfHourFeeSatVb > 0) ? scan->halfHourFeeSatVb : 2ULL;
            if (feeRate > 1000000ULL) feeRate = 1000000ULL;
        }

        DBtcUtxo availUtxos[DBTC_MAX_INPUTS];
        DBtcInputSpendKind availKinds[DBTC_MAX_INPUTS];
        DByte availKeys[DBTC_MAX_INPUTS][DBTC_PRIVKEY_SIZE];
        DStdLib::memset(availKeys, 0, sizeof(availKeys));
        DInt32 availCnt = 0;

        for (DInt32 i = 0; i < scan->utxoCount && availCnt < DBTC_MAX_INPUTS; ++i)
        {
            const DBtcScannedHdUtxo& hu = scan->utxos[i];
            DStringA txh = DBtcTx::TxidToHex(hu.utxo.txid);
            DChar opBuf[80];
            DStdLib::snprintf(opBuf, (DInt32)sizeof(opBuf), "%s:%u", txh.GetStr(), (unsigned)hu.utxo.vout);
            if (WBStore::IsUtxoFrozen(opBuf)) continue;
            if (DBtcAssets::IsLikelyAssetPostageUtxo(hu.utxo.valueSats)) continue;

            DWeb3DerivedAccount slotAcc;
            if (!WBStore::DeriveBtcSlotNet(j->walletId, j->btcSpendKind, hu.branch, hu.index, j->btcNet, slotAcc, NULL,
                                           NULL))
                continue;
            availUtxos[availCnt] = hu.utxo;
            availKinds[availCnt] = j->btcSpendKind;
            DStdLib::memcpy(availKeys[availCnt], slotAcc.privateKey, DBTC_PRIVKEY_SIZE);
            DSecureZero(slotAcc.privateKey, sizeof(slotAcc.privateKey));
            ++availCnt;
        }
        delete scan;

        DBtcStonewallResult* sw = ::new (DNewNothrow) DBtcStonewallResult();
        if (!sw)
        {
            DSecureZero(availKeys, sizeof(availKeys));
            j->resolveOk = false;
            j->errCode = "ENOMEM";
            j->errMsg = "Out of memory";
            return;
        }
        DStringA swErr;
        const DBool built = DBtcPrivacy::BuildStonewall(
            availUtxos, availKinds, availKeys, availCnt, j->address.GetStr(), j->stonewallAmountSats,
            j->stonewallDecoyAddr.GetStr(), j->stonewallChangeAddrA.GetStr(), j->stonewallChangeAddrB.GetStr(), feeRate,
            *sw, &swErr);
        DSecureZero(availKeys, sizeof(availKeys));
        if (!built)
        {
            DStringA m = !swErr.IsEmpty() ? swErr : sw->message;
            delete sw;
            j->resolveOk = false;
            j->errCode = "ESTONEWALL";
            j->errMsg = m.IsEmpty() ? DStringA("Failed to build Stonewall transaction (requires at least 2 independent UTXOs with sufficient balance)") : m;
            return;
        }

        DStringA explorer;
        if (j->btcShouldBroadcast)
        {
            DStringA bTxid, bErr;
            if (!_BroadcastRawTxAnyBackend(j->rpcUrl, j->apiKey, sw->signedTx.rawBytes, sw->signedTx.rawLen,
                                           j->btcAllowSelfSigned, bTxid, bErr))
            {
                delete sw;
                j->resolveOk = false;
                j->errCode = "ESEND";
                j->errMsg = bErr;
                return;
            }
            if (!bTxid.IsEmpty()) sw->signedTx.txidHex = bTxid;
            if (!j->explorerPrefix.IsEmpty()) explorer = j->explorerPrefix + sw->signedTx.txidHex;
            WBTxRecord rec;
            rec.txid = sw->signedTx.txidHex;
            rec.chain = j->chainKey;
            rec.fromAddress = "Stonewall-SoloCoinJoin";
            rec.toAddress = j->address;
            rec.amount = _FormatSatsAsBtc(sw->paymentSats);
            rec.symbol = "BTC";
            rec.status = "BROADCAST";
            rec.rawHex = DBtcNode::BuildBroadcastHexBody(sw->signedTx.rawBytes, sw->signedTx.rawLen);
            WBStore::AddOrUpdateTxRecord(rec);
            for (DInt32 adv = 0; adv < 3; ++adv)
                WBStore::AdvanceBtcChangeIndex(j->walletId, NULL);
        }

        DStringA baseJson = _FormatSignedTxWithAnatomyJson(sw->signedTx, DBtcAddress::IsTestNetwork(j->btcNet),
                                                           j->btcShouldBroadcast, explorer);
        if (baseJson.GetDataLength() >= 2 && baseJson.GetStr()[baseJson.GetDataLength() - 1] == '}')
        {
            baseJson = DStringA(baseJson.GetStr(), baseJson.GetDataLength() - 1);
            baseJson.Append(",\"stonewall\":{\"paymentSats\":");
            baseJson.Append(_FmtU64Quoted(sw->paymentSats));
            baseJson.Append(",\"decoyEqualSats\":");
            baseJson.Append(_FmtU64Quoted(sw->decoyEqualSats));
            baseJson.Append(",\"changeASats\":");
            baseJson.Append(_FmtU64Quoted(sw->changeASats));
            baseJson.Append(",\"changeBSats\":");
            baseJson.Append(_FmtU64Quoted(sw->changeBSats));
            baseJson.Append(",\"selectedInputCount\":");
            baseJson.Append(HAJson::Num(sw->selectedInputCount));
            baseJson.Append(",\"outputCount\":");
            baseJson.Append(HAJson::Num(sw->outputCount));
            baseJson.Append(",\"entropyMilliBits\":");
            baseJson.Append(HAJson::Num(sw->entropyMilliBits));
            baseJson.Append(",\"summary\":\"");
            baseJson.Append(HAJson::Esc(sw->summary));
            baseJson.Append("\"}}");
        }
        delete sw;
        j->resolveOk = true;
        j->jsonPayload = baseJson;
        return;
    }

    if (j->op == WB_RPC_BTC_HWI_GET_XPUB)
    {
        IDBtcHidTransport* tr = WBGetPlatformHidTransport();
        DBtcHwiXpubResult xr;
        if (!DBtcHwi::GetXpub(tr, j->hwiDev, j->hwiPath.GetStr(), j->btcNet, xr))
        {
            j->resolveOk = false;
            j->errCode = "EHWI";
            j->errMsg = xr.message.IsEmpty() ? DStringA("Failed to read xpub from USB hardware wallet") : xr.message;
            return;
        }
        DStringA out("{\"ok\":true,\"xpub\":\"");
        out.Append(HAJson::Esc(xr.xpub));
        out.Append("\",\"fingerprint\":\"");
        out.Append(HAJson::Esc(xr.fingerprintHex));
        out.Append("\",\"path\":\"");
        out.Append(HAJson::Esc(xr.derivationPath));
        out.Append("\",\"modelName\":\"");
        out.Append(HAJson::Esc(xr.modelName));
        if (!xr.pairingCode.IsEmpty())
        {
            out.Append("\",\"pairingCode\":\"");
            out.Append(HAJson::Esc(xr.pairingCode));
        }
        out.Append("\"}");
        j->resolveOk = true;
        j->jsonPayload = out;
        return;
    }

    if (j->op == WB_RPC_BTC_HWI_VERIFY_ADDR)
    {
        IDBtcHidTransport* tr = WBGetPlatformHidTransport();
        DBtcHwiAddressResult ar;
        if (!DBtcHwi::VerifyAddressOnDevice(tr, j->hwiDev, j->hwiPath.GetStr(), j->btcSpendKind, j->btcNet, ar))
        {
            j->resolveOk = false;
            j->errCode = "EHWI";
            j->errMsg = ar.message.IsEmpty() ? DStringA("Failed to verify address on hardware wallet screen") : ar.message;
            return;
        }
        DStringA out("{\"ok\":true,\"address\":\"");
        out.Append(HAJson::Esc(ar.address));
        out.Append("\",\"path\":\"");
        out.Append(HAJson::Esc(ar.derivationPath));
        out.Append("\",\"displayedOnDevice\":");
        out.Append(HAJson::Bool(ar.displayedOnDevice));
        out.Append("}");
        j->resolveOk = true;
        j->jsonPayload = out;
        return;
    }

    if (j->op == WB_RPC_BTC_HWI_SIGN_PSBT)
    {
        DBuffer psbtBin;
        if (!DBtcPsbt::DecodeBase64(j->psbtBase64.GetStr(), psbtBin) || psbtBin.GetSize() == 0)
        {
            j->resolveOk = false;
            j->errCode = "EPSBT";
            j->errMsg = "Invalid PSBT Base64 payload";
            return;
        }
        IDBtcHidTransport* tr = WBGetPlatformHidTransport();
        DBuffer signedBin;
        DStringA err;
        if (!DBtcHwi::SignPsbtOverUsb(tr, j->hwiDev, psbtBin.GetBuf(), (DInt32)psbtBin.GetSize(), signedBin, &err))
        {
            j->resolveOk = false;
            j->errCode = "EHWI";
            j->errMsg = err.IsEmpty() ? DStringA("USB hardware wallet failed to sign PSBT") : err;
            return;
        }
        DStringA signedB64 = DBtcPsbt::EncodeBase64(signedBin.GetBuf(), (DInt32)signedBin.GetSize());
        DBtcPsbtDoc* doc = ::new (DNewNothrow) DBtcPsbtDoc();
        DBtcPsbtInspectSummary* sum = ::new (DNewNothrow) DBtcPsbtInspectSummary();
        if (doc && sum && DBtcPsbt::FromBase64(signedB64.GetStr(), *doc, NULL) &&
            DBtcPsbt::Inspect(*doc, NULL, DBtcAddress::IsTestNetwork(j->btcNet), *sum))
        {
            j->jsonPayload = _FormatPsbtSummaryJson(*sum, signedB64, 1);
        }
        else
        {
            DStringA out("{\"ok\":true,\"psbtBase64\":\"");
            out.Append(HAJson::Esc(signedB64));
            out.Append("\"}");
            j->jsonPayload = out;
        }
        delete doc;
        delete sum;
        j->resolveOk = true;
        return;
    }

    if (j->op == WB_RPC_BTC_FIAT_RATES)
    {
        DBtcNodeConfig ncfg;
        ncfg.baseUrl = "https://mempool.space/api";
        ncfg.proxyUrl = WBStore::GetProxyUrl();
        ncfg.timeoutMs = 10000;
        DStringA body, err;
        if (!DBtcNode::GetFiatPricesJson(ncfg, body, &err))
        {
            j->resolveOk = false;
            j->errCode = "EFIAT";
            j->errMsg = err.IsEmpty() ? DStringA("Failed to fetch live fiat exchange rates") : err;
            return;
        }
        const DDouble usd = HAJson::Flt(body.GetStr(), "USD", 0.0);
        const DDouble cny = HAJson::Flt(body.GetStr(), "CNY", 0.0);
        const DDouble eur = HAJson::Flt(body.GetStr(), "EUR", 0.0);
        if (!(usd > 0.0 && usd < 1e9 && usd == usd))
        {
            j->resolveOk = false;
            j->errCode = "EFIAT";
            j->errMsg = "Invalid upstream fiat exchange rate data";
            return;
        }
        DChar uBuf[32], cBuf[32], eBuf[32];
        DStdLib::snprintf(uBuf, (DInt32)sizeof(uBuf), "%.2f", usd);
        DStdLib::snprintf(cBuf, (DInt32)sizeof(cBuf), "%.2f",
                          (cny > 0.0 && cny < 1e9 && cny == cny) ? cny : (usd * 7.25));
        DStdLib::snprintf(eBuf, (DInt32)sizeof(eBuf), "%.2f",
                          (eur > 0.0 && eur < 1e9 && eur == eur) ? eur : (usd * 0.92));
        DStringA out("{\"ok\":true,\"USD\":");
        out.Append(uBuf);
        out.Append(",\"CNY\":");
        out.Append(cBuf);
        out.Append(",\"EUR\":");
        out.Append(eBuf);
        out.Append(",\"source\":\"mempool.space/api/v1/prices\"}");
        j->resolveOk = true;
        j->jsonPayload = out;
        return;
    }

    if (j->op == WB_RPC_BTC_P2P_SYNC_HEADERS)
    {
        DUInt64 anchorH = 0;
        DStringA anchorHdr160, anchorHash;
        if (!WBStore::LoadSpvTipHeader(j->chainKey.GetStr(), anchorH, anchorHdr160, &anchorHash))
        {
            anchorH = 0;
            anchorHash = DStringA();
        }
        DBtcP2pSyncResult res;
        if (!DBtcP2p::SyncHeadersFromPeer(j->p2pPeer.GetStr(), j->btcNet, anchorH, anchorHash.GetStr(),
                                          WBStore::GetProxyUrl().GetStr(), j->p2pMaxBatches, 15000u, res))
        {
            j->resolveOk = false;
            j->errCode = "EP2P";
            j->errMsg = res.message.IsEmpty() ? DStringA("P2P block header sync failed") : res.message;
            return;
        }
        DInt32 storedHeaderCount = 0;
        if (res.headersSynced > 0 && !res.newTipHeader160Hex.IsEmpty())
        {
            const DStringA canonChain(_CanonicalBtcChainKey(j->btcNet));
            WBStore::SaveSpvTipHeader(canonChain.GetStr(), res.newTipHeight, res.newTipHeader160Hex.GetStr(), NULL);
            // 将通过 PoW 验真的完整 80B 区块头链增量持久化到本地 headers_<chain>.bin
            DStringA dataDir = DPath::Join(DPath::GetAppDataDir(), WBStore::DataDirName());
            DStringA relFile = DStringA("headers_") + canonChain + DStringA(".bin");
            const DUInt32 syncBytes = res.syncedHeaders80Concat.GetSize();
            if ((syncBytes % 80u) != 0u)
            {
                j->resolveOk = false;
                j->errCode = "EP2P";
                j->errMsg = "Synced block header stream is not 80-byte aligned; write rejected";
                return;
            }
            const DInt32 addCnt = (DInt32)(syncBytes / 80u);
            DBuffer existing;
            DInt32 prevCnt = 0;
            DUInt64 prevStart = 0;
            const DUInt64 batchStart = (res.newTipHeight >= (DUInt64)res.headersSynced)
                                           ? (res.newTipHeight - (DUInt64)res.headersSynced + 1ULL)
                                           : 1ULL;
            if (addCnt > 0 &&
                DBtcP2p::LoadHeaderChainFile(dataDir.GetStr(), relFile.GetStr(), existing, prevCnt, prevStart, NULL) &&
                prevCnt > 0 && existing.GetSize() == (DUInt32)prevCnt * 80u && prevStart <= ~0ULL - (DUInt64)prevCnt &&
                prevStart + (DUInt64)prevCnt == batchStart && prevCnt <= 200000 - addCnt)
            {
                const DInt32 targetCount = prevCnt + addCnt;
                if (!existing.Append(res.syncedHeaders80Concat.GetBuf(), syncBytes) ||
                    existing.GetSize() != (DUInt32)targetCount * 80u)
                {
                    j->resolveOk = false;
                    j->errCode = "ENOMEM";
                    j->errMsg = "Out of memory while appending local header chain cache";
                    return;
                }
                DStringA saveErr;
                if (!DBtcP2p::SaveHeaderChainFile(dataDir.GetStr(), relFile.GetStr(), existing.GetBuf(), targetCount,
                                                  prevStart, &saveErr))
                {
                    j->resolveOk = false;
                    j->errCode = "EIO";
                    j->errMsg = saveErr.IsEmpty() ? DStringA("Failed to persist local headers.bin") : saveErr;
                    return;
                }
                storedHeaderCount = targetCount;
            }
            else if (addCnt > 0 && addCnt <= 200000)
            {
                DStringA saveErr;
                if (!DBtcP2p::SaveHeaderChainFile(dataDir.GetStr(), relFile.GetStr(),
                                                  res.syncedHeaders80Concat.GetBuf(), addCnt, batchStart, &saveErr))
                {
                    j->resolveOk = false;
                    j->errCode = "EIO";
                    j->errMsg = saveErr.IsEmpty() ? DStringA("Failed to persist local headers.bin") : saveErr;
                    return;
                }
                storedHeaderCount = addCnt;
            }
        }
        DStringA out("{\"ok\":true,\"peerEndpoint\":\"");
        out.Append(HAJson::Esc(res.peerEndpoint));
        out.Append("\",\"protocolVersion\":");
        out.Append(HAJson::Num(res.peer.protocolVersion));
        out.Append(",\"userAgent\":\"");
        out.Append(HAJson::Esc(res.peer.userAgent));
        out.Append("\",\"startHeight\":");
        out.Append(HAJson::Num(res.peer.startHeight));
        out.Append(",\"supportsWitness\":");
        out.Append(HAJson::Bool(res.peer.supportsWitness));
        out.Append(",\"supportsCompactFilters\":");
        out.Append(HAJson::Bool(res.peer.supportsCompactFilters));
        out.Append(",\"headersSynced\":");
        out.Append(HAJson::Num(res.headersSynced));
        out.Append(",\"storedHeaderCount\":");
        out.Append(HAJson::Num(storedHeaderCount));
        out.Append(",\"newTipHeight\":");
        out.Append(_FmtU64Plain(res.newTipHeight));
        out.Append(",\"newTipHash\":\"");
        out.Append(HAJson::Esc(res.newTipHashHex));
        out.Append("\",\"newTipHeaderHex\":\"");
        out.Append(HAJson::Esc(res.newTipHeader160Hex));
        out.Append("\",\"message\":\"");
        out.Append(HAJson::Esc(res.message));
        out.Append("\"}");
        j->resolveOk = true;
        j->jsonPayload = out;
        return;
    }

    if (j->op == WB_RPC_BTC_PAYJOIN_SEND)
    {
        DBtcPrivacy::PayJoinV2Uri v2Uri;
        DBtcPrivacy::PayJoinUri uri;
        DStringA err;
        if (j->btcFeeRate == 0ULL || j->btcFeeRate > 1000000ULL)
        {
            j->resolveOk = false;
            j->errCode = "EFEE";
            j->errMsg = "Invalid PayJoin fee rate or exceeds safety cap (1000000 sat/vB)";
            return;
        }
        DBool isV2 = false;
        DStringA endpointUsed;
        DStringA propB64;

        // 含 '#' 片段的 URI 视为 BIP-77 PayJoin v2，解析失败时严格 fail-closed，绝不静默降级到 BIP-78 v1!
        if (j->payjoinUri.Find('#') >= 0)
        {
            DStringA v2Err;
            if (!DBtcPrivacy::ParsePayJoinV2Uri(j->payjoinUri.GetStr(), v2Uri, &v2Err))
            {
                j->resolveOk = false;
                j->errCode = "EPAYJOIN_V2";
                j->errMsg = v2Err.IsEmpty() ? DStringA("Invalid BIP-77 PayJoin v2 URI; refusing downgrade to v1") : v2Err;
                return;
            }
            isV2 = true;
            uri.valid = true;
            uri.address = v2Uri.address;
            uri.hasAmount = v2Uri.hasAmount;
            uri.amountSats = v2Uri.amountSats;
            uri.pjEndpoint = v2Uri.ohttpRelayUrl;
            uri.disableOutputSubstitution = v2Uri.disableOutputSubstitution;
            endpointUsed = v2Uri.ohttpRelayUrl;
            if (j->payjoinConfirmed && !j->payjoinProposalB64.IsEmpty())
            {
                propB64 = j->payjoinProposalB64;
            }
            else
            {
                if (!v2Uri.hasOhttpKey)
                {
                    j->resolveOk = false;
                    j->errCode = "EPAYJOIN_V2";
                    j->errMsg = "BIP-77 PayJoin v2 URI is missing OHTTP gateway public key (oh=) for RFC 9458 HPKE encapsulation";
                    return;
                }
                DBuffer encapReq, encapResp, respPlain;
                DByte expSec[32], encPub[32];
                if (!DBtcPrivacy::OhttpEncapsulateRequest(
                        v2Uri.ohttpKeyId, v2Uri.ohttpReceiverPub, (const DByte*)j->psbtBase64.GetStr(),
                        j->psbtBase64.GetDataLength(), encapReq, expSec, encPub, &err))
                {
                    DSecureZero(expSec, sizeof(expSec));
                    j->resolveOk = false;
                    j->errCode = "EOHTTP";
                    j->errMsg = err.IsEmpty() ? DStringA("RFC 9458 OHTTP HPKE request encapsulation failed") : err;
                    return;
                }
                if (!DBtcNode::PostPayJoinV2Ohttp(v2Uri.ohttpRelayUrl.GetStr(), WBStore::GetProxyUrl().GetStr(),
                                                  encapReq.GetBuf(), (DInt32)encapReq.GetSize(), encapResp, &err))
                {
                    DSecureZero(expSec, sizeof(expSec));
                    j->resolveOk = false;
                    j->errCode = "EOHTTP";
                    j->errMsg = err.IsEmpty() ? DStringA("Failed to submit BIP-77 PayJoin v2 request via OHTTP relay") : err;
                    return;
                }
                const DBool decOk = DBtcPrivacy::OhttpDecapsulateResponse(expSec, encPub, encapResp.GetBuf(),
                                                                          (DInt32)encapResp.GetSize(), respPlain, &err);
                DSecureZero(expSec, sizeof(expSec));
                if (!decOk || respPlain.GetSize() < 16u)
                {
                    j->resolveOk = false;
                    j->errCode = "EOHTTP";
                    j->errMsg = err.IsEmpty() ? DStringA("OHTTP response decryption failed or receiver has not posted a proposal yet") : err;
                    return;
                }
                propB64 = DStringA((DCStr)respPlain.GetBuf(), (DInt32)respPlain.GetSize());
                propB64.Trim();
            }
        }
        else
        {
            if (!DBtcPrivacy::ParsePayJoinUri(j->payjoinUri.GetStr(), uri, &err))
            {
                j->resolveOk = false;
                j->errCode = "EPAYJOIN";
                j->errMsg = err.IsEmpty() ? DStringA("Invalid PayJoin URI") : err;
                return;
            }
            endpointUsed = uri.pjEndpoint;
            if (j->payjoinConfirmed && !j->payjoinProposalB64.IsEmpty())
            {
                propB64 = j->payjoinProposalB64;
            }
            else if (!DBtcNode::PostPayJoinPsbt(uri.pjEndpoint.GetStr(), WBStore::GetProxyUrl().GetStr(),
                                                j->psbtBase64.GetStr(), j->btcFeeRate, propB64, &err))
            {
                j->resolveOk = false;
                j->errCode = "EPAYJOIN";
                j->errMsg = err.IsEmpty() ? DStringA("Failed to submit fallback PSBT to receiver PayJoin endpoint") : err;
                return;
            }
        }
        // 严格解析原始 Fallback PSBT 与收款方 Proposal PSBT，自动识别原 PSBT 的真实找零地址，并核验每笔新增输入不属于付款方自有钱包！
        DBtcPsbtDoc* origDoc = ::new (DNewNothrow) DBtcPsbtDoc();
        DBtcPsbtDoc* propDoc = ::new (DNewNothrow) DBtcPsbtDoc();
        if (!origDoc || !propDoc || !DBtcPsbt::FromBase64(j->psbtBase64.GetStr(), *origDoc, &err) ||
            !DBtcPsbt::FromBase64(propB64.GetStr(), *propDoc, &err))
        {
            delete origDoc;
            delete propDoc;
            j->resolveOk = false;
            j->errCode = "EPAYJOIN_UNSAFE";
            j->errMsg = err.IsEmpty() ? DStringA("Failed to parse PayJoin PSBT") : err;
            return;
        }

        auto isOrigOutpoint = [&](const DBtcUtxo& u) -> DBool
        {
            for (DInt32 oi = 0; oi < origDoc->inputCount; ++oi)
            {
                if (origDoc->txInputs[oi].vout == u.vout &&
                    DStdLib::memcmp(origDoc->txInputs[oi].txid, u.txid, DBTC_TXID_SIZE) == 0)
                {
                    return true;
                }
            }
            return false;
        };

        // 解析付款方自有钱包描述符，同时用于：(1) 识别原 Fallback PSBT 真实找零输出；(2) 拦截图谋诱导自签己方 UTXO 的新增输入
        DStringA effectiveChangeAddr = j->btcChangeAddr;
        if (j->walletId.IsEmpty())
        {
            // 未绑定本机钱包（纯冷签校验）时，若原 Fallback PSBT 含多笔输出则必须提供存在于原交易中的显式找零地址，防止绕过找零窃取校验!
            if (origDoc->outputCount > 1)
            {
                DBtcAddrInfo expChgInfo;
                DBool expChgFound = false;
                if (!effectiveChangeAddr.IsEmpty() &&
                    DBtcAddress::ParseAddress(effectiveChangeAddr.GetStr(), expChgInfo) &&
                    expChgInfo.scriptPubKeyLen > 0)
                {
                    for (DInt32 o = 0; o < origDoc->outputCount; ++o)
                    {
                        if (origDoc->txOutputs[o].scriptPubKeyLen == expChgInfo.scriptPubKeyLen &&
                            DStdLib::memcmp(origDoc->txOutputs[o].scriptPubKey, expChgInfo.scriptPubKey,
                                            (DSizeT)expChgInfo.scriptPubKeyLen) == 0)
                        {
                            expChgFound = true;
                            break;
                        }
                    }
                }
                if (!expChgFound)
                {
                    delete origDoc;
                    delete propDoc;
                    j->resolveOk = false;
                    j->errCode = "EPAYJOIN_UNSAFE";
                    j->errMsg =
                        "BIP-78 blocked: without a bound sender wallet, a multi-output fallback PSBT must specify a change address present in the original transaction";
                    return;
                }
            }
        }
        else
        {
            WBWallet w;
            const DBool hasW = WBStore::GetById(j->walletId, &w);
            if (!hasW)
            {
                delete origDoc;
                delete propDoc;
                j->resolveOk = false;
                j->errCode = "EPAYJOIN_UNSAFE";
                j->errMsg = "BIP-78 blocked: specified sender wallet ID not found; cannot run own-UTXO and change protection checks";
                return;
            }
            DBtcSingleDescriptor ownDescs[5];
            DInt32 ownDescCount = 0;
            const DBtcInputSpendKind allKinds[4] = { DBTC_SPEND_P2WPKH, DBTC_SPEND_P2TR, DBTC_SPEND_P2SH_P2WPKH,
                                                     DBTC_SPEND_P2PKH_LEGACY };
            for (DInt32 ki = 0; ki < 4; ++ki)
            {
                DBtcSingleDescriptor d;
                if (WBStore::ExportWalletSingleDescriptor(j->walletId, allKinds[ki], j->btcNet, d, NULL) && d.isValid)
                {
                    ownDescs[ownDescCount++] = d;
                }
            }
            if (hasW && w.btcIsWatchOnly && !w.btcSingleDescriptor.IsEmpty() && ownDescCount < 5)
            {
                DBtcSingleDescriptor wd;
                if (DBtcDescriptor::Parse(w.btcSingleDescriptor.GetStr(), j->btcNet, wd, NULL) && wd.isValid)
                {
                    ownDescs[ownDescCount++] = wd;
                }
            }
            DBtcAddrInfo ownStaticAddrs[3];
            DInt32 ownStaticCnt = 0;
            if (hasW && !w.btcAddress.IsEmpty() &&
                DBtcAddress::ParseAddress(w.btcAddress.GetStr(), ownStaticAddrs[ownStaticCnt]))
                ++ownStaticCnt;
            if (hasW && !w.btcTaprootAddress.IsEmpty() &&
                DBtcAddress::ParseAddress(w.btcTaprootAddress.GetStr(), ownStaticAddrs[ownStaticCnt]))
                ++ownStaticCnt;
            if (hasW && w.btcIsMiniscript && w.btcMiniscriptIsTapscript && ownStaticCnt < 3)
            {
                DBtcTapscriptTree* msTree = ::new (DNewNothrow) DBtcTapscriptTree();
                if (msTree)
                {
                    if (WBStore::RebuildWalletTapscriptTree(j->walletId, *msTree, NULL) && msTree->ok &&
                        !msTree->taprootAddress.IsEmpty() &&
                        DBtcAddress::ParseAddress(msTree->taprootAddress.GetStr(), ownStaticAddrs[ownStaticCnt]))
                    {
                        ++ownStaticCnt;
                    }
                    delete msTree;
                }
            }
            DBtcMultisigPolicy ownMsPol;
            DBool hasOwnMs = false;
            if (hasW && w.btcIsMultisig && !w.btcMultisigDescriptor.IsEmpty())
            {
                hasOwnMs = DBtcMultisig::ParseDescriptor(w.btcMultisigDescriptor.GetStr(), ownMsPol, NULL);
            }
            DUInt32 maxScan = 64u;
            if (hasW)
            {
                if (w.btcReceiveIndex > 0 && (DUInt32)w.btcReceiveIndex + 32u > maxScan)
                    maxScan = (DUInt32)w.btcReceiveIndex + 32u;
                if (w.btcChangeIndex > 0 && (DUInt32)w.btcChangeIndex + 32u > maxScan)
                    maxScan = (DUInt32)w.btcChangeIndex + 32u;
                if (maxScan > 256u) maxScan = 256u;
            }

            // 确认传入的 changeAddress 是否真实存在于 origDoc 中；若不存在或未传入，自动从 origDoc 匹配本钱包真实的找零输出
            DBtcAddrInfo passedChgInfo;
            DBool passedChgInOrig = false;
            if (!effectiveChangeAddr.IsEmpty() &&
                DBtcAddress::ParseAddress(effectiveChangeAddr.GetStr(), passedChgInfo) &&
                passedChgInfo.scriptPubKeyLen > 0)
            {
                for (DInt32 o = 0; o < origDoc->outputCount; ++o)
                {
                    if (origDoc->txOutputs[o].scriptPubKeyLen == passedChgInfo.scriptPubKeyLen &&
                        DStdLib::memcmp(origDoc->txOutputs[o].scriptPubKey, passedChgInfo.scriptPubKey,
                                        (DSizeT)passedChgInfo.scriptPubKeyLen) == 0)
                    {
                        passedChgInOrig = true;
                        break;
                    }
                }
            }
            if (!passedChgInOrig)
            {
                DBtcAddrInfo payTargetInfo;
                const DBool hasPayTarget =
                    (!uri.address.IsEmpty() && DBtcAddress::ParseAddress(uri.address.GetStr(), payTargetInfo) &&
                     payTargetInfo.scriptPubKeyLen > 0);
                DStringA detectedChg;
                DStringA detectedAnyOwn;
                for (DInt32 o = 0; o < origDoc->outputCount && detectedChg.IsEmpty(); ++o)
                {
                    const DBtcOutput& outp = origDoc->txOutputs[o];
                    if (outp.scriptPubKeyLen <= 0) continue;
                    if (hasPayTarget && outp.scriptPubKeyLen == payTargetInfo.scriptPubKeyLen &&
                        DStdLib::memcmp(outp.scriptPubKey, payTargetInfo.scriptPubKey,
                                        (DSizeT)payTargetInfo.scriptPubKeyLen) == 0)
                        continue;
                    for (DInt32 di = 0; di < ownDescCount; ++di)
                    {
                        DUInt32 mBr = 0, mIdx = 0;
                        if (DBtcDescriptor::MatchScriptPubKey(ownDescs[di], outp.scriptPubKey, outp.scriptPubKeyLen,
                                                              maxScan, &mBr, &mIdx))
                        {
                            DStringA matchedAddr;
                            if (DBtcDescriptor::DeriveAddress(ownDescs[di], mBr, mIdx, matchedAddr))
                            {
                                if (mBr == 1u)
                                {
                                    detectedChg = matchedAddr;
                                    break;
                                }
                                if (detectedAnyOwn.IsEmpty()) detectedAnyOwn = matchedAddr;
                            }
                        }
                    }
                    // 同时覆盖非 HD 单私钥钱包与 Miniscript/Tapscript 策略钱包的静态地址，防止遗漏找零保护!
                    for (DInt32 si = 0; si < ownStaticCnt && detectedChg.IsEmpty(); ++si)
                    {
                        if (outp.scriptPubKeyLen == ownStaticAddrs[si].scriptPubKeyLen &&
                            DStdLib::memcmp(outp.scriptPubKey, ownStaticAddrs[si].scriptPubKey,
                                            (DSizeT)ownStaticAddrs[si].scriptPubKeyLen) == 0)
                        {
                            if (detectedAnyOwn.IsEmpty()) detectedAnyOwn = ownStaticAddrs[si].canonical;
                        }
                    }
                    if (detectedChg.IsEmpty() && hasOwnMs && outp.scriptPubKeyLen == 34 &&
                        outp.scriptPubKey[0] == 0x00u && outp.scriptPubKey[1] == 0x20u)
                    {
                        DUInt32 mBr = 0, mIdx = 0;
                        if (DBtcMultisig::MatchScriptPubKey(ownMsPol, outp.scriptPubKey, outp.scriptPubKeyLen, maxScan,
                                                            &mBr, &mIdx))
                        {
                            DBtcMultisigAddress ma;
                            if (DBtcMultisig::DeriveAddress(ownMsPol, mBr, mIdx, ma, NULL))
                            {
                                if (mBr == 1u)
                                    detectedChg = ma.address;
                                else if (detectedAnyOwn.IsEmpty())
                                    detectedAnyOwn = ma.address;
                            }
                        }
                    }
                }
                if (!detectedChg.IsEmpty())
                    effectiveChangeAddr = detectedChg;
                else if (!detectedAnyOwn.IsEmpty())
                    effectiveChangeAddr = detectedAnyOwn;
            }

            for (DInt32 pi = 0; pi < propDoc->inputCount; ++pi)
            {
                if (isOrigOutpoint(propDoc->txInputs[pi])) continue;
                const DBtcPsbtInput& rIn = propDoc->inputs[pi];
                if (rIn.witnessUtxoScriptLen <= 0)
                {
                    delete origDoc;
                    delete propDoc;
                    j->resolveOk = false;
                    j->errCode = "EPAYJOIN_OWN_INPUT";
                    j->errMsg = "BIP-78 blocked: receiver-added input is missing witness_utxo script; cannot verify non-sender ownership";
                    return;
                }
                DBool belongsToOwnWallet = false;
                for (DInt32 di = 0; di < ownDescCount && !belongsToOwnWallet; ++di)
                {
                    if (DBtcDescriptor::MatchScriptPubKey(ownDescs[di], rIn.witnessUtxoScript, rIn.witnessUtxoScriptLen,
                                                          maxScan, NULL, NULL))
                    {
                        belongsToOwnWallet = true;
                        break;
                    }
                    if (ownDescs[di].hasMasterFp)
                    {
                        for (DInt32 bi = 0; bi < rIn.bip32DerivCount; ++bi)
                        {
                            if (DStdLib::memcmp(rIn.bip32Derivs[bi].masterFp, ownDescs[di].masterFp, 4) == 0)
                            {
                                belongsToOwnWallet = true;
                                break;
                            }
                        }
                        if (!belongsToOwnWallet && rIn.hasTapBip32Deriv &&
                            DStdLib::memcmp(rIn.tapBip32Deriv.masterFp, ownDescs[di].masterFp, 4) == 0)
                        {
                            belongsToOwnWallet = true;
                        }
                    }
                }
                for (DInt32 si = 0; si < ownStaticCnt && !belongsToOwnWallet; ++si)
                {
                    if (rIn.witnessUtxoScriptLen == ownStaticAddrs[si].scriptPubKeyLen &&
                        DStdLib::memcmp(rIn.witnessUtxoScript, ownStaticAddrs[si].scriptPubKey,
                                        (DSizeT)rIn.witnessUtxoScriptLen) == 0)
                    {
                        belongsToOwnWallet = true;
                    }
                }
                if (!belongsToOwnWallet && hasOwnMs && rIn.witnessUtxoScriptLen == 34 &&
                    rIn.witnessUtxoScript[0] == 0x00u && rIn.witnessUtxoScript[1] == 0x20u)
                {
                    for (DUInt32 br = 0; br <= 1u && !belongsToOwnWallet; ++br)
                    {
                        for (DUInt32 idx = 0; idx < maxScan && !belongsToOwnWallet; ++idx)
                        {
                            DBtcMultisigAddress ma;
                            if (DBtcMultisig::DeriveAddress(ownMsPol, br, idx, ma, NULL) &&
                                DStdLib::memcmp(ma.scriptPubKey, rIn.witnessUtxoScript, 34) == 0)
                            {
                                belongsToOwnWallet = true;
                            }
                        }
                    }
                }
                if (belongsToOwnWallet)
                {
                    delete origDoc;
                    delete propDoc;
                    j->resolveOk = false;
                    j->errCode = "EPAYJOIN_OWN_INPUT";
                    j->errMsg =
                        "BIP-78 blocked: receiver proposal includes a UTXO or master fingerprint belonging to the sender's own "
                        "wallet (possible self-signing theft attack)";
                    return;
                }
            }
        }

        DBtcPrivacy::PayJoinCheckResult chk;
        if (!DBtcPrivacy::ValidatePayJoinProposal(j->psbtBase64.GetStr(), propB64.GetStr(),
                                                  effectiveChangeAddr.GetStr(), j->payjoinMaxAddFee,
                                                  uri.disableOutputSubstitution, chk, &err))
        {
            delete origDoc;
            delete propDoc;
            j->resolveOk = false;
            j->errCode = "EPAYJOIN_UNSAFE";
            j->errMsg = err.IsEmpty() ? DStringA("Receiver PayJoin proposal failed BIP-78 safety validation") : err;
            return;
        }
        uri.pjEndpoint = endpointUsed;
        (DVoid) isV2;

        const DInt32 origInCount = origDoc->inputCount;
        const DInt32 propInCount = propDoc->inputCount;
        const DInt32 origOutCount = origDoc->outputCount;
        const DInt32 propOutCount = propDoc->outputCount;

        // 显式用户二次确认门禁：未携带 confirmed=true 时仅返回安全核验预览摘要，绝不自动重签或广播！
        if (!j->payjoinConfirmed)
        {
            delete origDoc;
            delete propDoc;
            DStringA out("{\"ok\":true,\"needsConfirmation\":true,\"endpoint\":\"");
            out.Append(HAJson::Esc(uri.pjEndpoint));
            out.Append("\",\"proposalPsbtBase64\":\"");
            out.Append(HAJson::Esc(propB64));
            out.Append("\",\"signedPsbtBase64\":\"\",\"origInputCount\":");
            out.Append(HAJson::Num(origInCount));
            out.Append(",\"proposalInputCount\":");
            out.Append(HAJson::Num(propInCount));
            out.Append(",\"origOutputCount\":");
            out.Append(HAJson::Num(origOutCount));
            out.Append(",\"proposalOutputCount\":");
            out.Append(HAJson::Num(propOutCount));
            out.Append(",\"addedReceiverInputs\":");
            out.Append(HAJson::Num(chk.addedReceiverInputs));
            out.Append(",\"receiverAddedSats\":");
            out.Append(_FmtU64Quoted(chk.receiverAddedSats));
            out.Append(",\"feeDeltaSats\":");
            out.Append(HAJson::Num(chk.feeDeltaSats));
            out.Append(",\"senderChangeDeltaSats\":");
            out.Append(HAJson::Num(chk.senderChangeDeltaSats));
            out.Append(
                ",\"addedSenderSigs\":0,\"finalized\":false,\"broadcasted\":false,\"txid\":\"\",\"rawHex\":\"\","
                "\"summary\":\"");
            out.Append(HAJson::Esc(chk.summary));
            out.Append("\",\"message\":\"BIP-78 security checks passed. Review the fee delta and input/output changes before confirming re-signing\"}");
            j->resolveOk = true;
            j->jsonPayload = out;
            return;
        }

        DStringA signedB64 = propB64;
        DInt32 addedSigs = 0;
        DBool finalized = false;
        DBool broadcasted = false;
        DStringA finalTxid, finalRawHex, postMsg;
        const DBool isTest = DBtcAddress::IsTestNetwork(j->btcNet);
        if (!j->walletId.IsEmpty() && WBStore::HasSecret(j->walletId))
        {
            DStringA sErr;
            if (WBStore::SignBtcPsbtWithWallet(j->walletId, isTest, propB64.GetStr(), signedB64, &addedSigs, &sErr))
            {
                DBtcPsbtDoc* signedDoc = ::new (DNewNothrow) DBtcPsbtDoc();
                DBtcSignedTx* stx = ::new (DNewNothrow) DBtcSignedTx();
                if (!signedDoc || !stx || !DBtcPsbt::FromBase64(signedB64.GetStr(), *signedDoc, NULL) ||
                    signedDoc->inputCount != propDoc->inputCount)
                {
                    delete signedDoc;
                    delete stx;
                    delete origDoc;
                    delete propDoc;
                    j->resolveOk = false;
                    j->errCode = "EPAYJOIN_UNSAFE";
                    j->errMsg = "Malformed PayJoin PSBT structure after re-signing; broadcast aborted";
                    return;
                }
                // 逐笔二次核验：绝不允许任何非原 Fallback 输入被本机签名器改动或补签！
                for (DInt32 pi = 0; pi < signedDoc->inputCount; ++pi)
                {
                    if (isOrigOutpoint(signedDoc->txInputs[pi])) continue;
                    const DBtcPsbtInput& beforeIn = propDoc->inputs[pi];
                    const DBtcPsbtInput& afterIn = signedDoc->inputs[pi];
                    const DBool witSame =
                        (beforeIn.finalScriptWitness.GetSize() == afterIn.finalScriptWitness.GetSize()) &&
                        (beforeIn.finalScriptWitness.GetSize() == 0u ||
                         DStdLib::memcmp(beforeIn.finalScriptWitness.GetBuf(), afterIn.finalScriptWitness.GetBuf(),
                                         beforeIn.finalScriptWitness.GetSize()) == 0);
                    const DBool sigSame =
                        (beforeIn.finalScriptSig.GetSize() == afterIn.finalScriptSig.GetSize()) &&
                        (beforeIn.finalScriptSig.GetSize() == 0u ||
                         DStdLib::memcmp(beforeIn.finalScriptSig.GetBuf(), afterIn.finalScriptSig.GetBuf(),
                                         beforeIn.finalScriptSig.GetSize()) == 0);
                    if (afterIn.partialSigCount != beforeIn.partialSigCount ||
                        afterIn.tapKeySigLen != beforeIn.tapKeySigLen ||
                        afterIn.tapScriptSigCount != beforeIn.tapScriptSigCount || !witSame || !sigSame)
                    {
                        delete signedDoc;
                        delete stx;
                        delete origDoc;
                        delete propDoc;
                        j->resolveOk = false;
                        j->errCode = "EPAYJOIN_UNSAFE";
                        j->errMsg = "BIP-78 blocked: detected modification of non-original sender input during signing; broadcast aborted";
                        return;
                    }
                }
                if (DBtcPsbt::Finalize(*signedDoc, *stx, NULL))
                {
                    finalized = true;
                    finalTxid = stx->txidHex;
                    finalRawHex = _BytesToHexLower(stx->rawBytes, stx->rawLen);
                    if (j->btcShouldBroadcast && !j->rpcUrl.IsEmpty())
                    {
                        DStringA bTxid, bErr;
                        if (_BroadcastRawTxAnyBackend(j->rpcUrl, j->apiKey, stx->rawBytes, stx->rawLen,
                                                      j->btcAllowSelfSigned, bTxid, bErr))
                        {
                            broadcasted = true;
                            if (!bTxid.IsEmpty()) finalTxid = bTxid;
                            postMsg = "BIP-78 PayJoin security checks passed, re-signed, and broadcast successfully";
                        }
                        else
                        {
                            postMsg = DStringA("BIP-78 security checks passed and signed, but broadcast failed: ") + bErr;
                        }
                    }
                    else
                    {
                        postMsg = "BIP-78 PayJoin security checks passed; sender re-signed and produced broadcastable raw tx";
                    }
                }
                delete signedDoc;
                delete stx;
            }
            else
            {
                postMsg = DStringA("BIP-78 checks passed, but local re-signing did not complete (can be signed offline): ") + sErr;
            }
        }
        else
        {
            postMsg = "BIP-78 security checks passed; hand the verified proposal PSBT to your cold/hardware wallet to re-sign";
        }
        delete origDoc;
        delete propDoc;

        DStringA out("{\"ok\":true,\"needsConfirmation\":false,\"endpoint\":\"");
        out.Append(HAJson::Esc(uri.pjEndpoint));
        out.Append("\",\"proposalPsbtBase64\":\"");
        out.Append(HAJson::Esc(propB64));
        out.Append("\",\"signedPsbtBase64\":\"");
        out.Append(HAJson::Esc(signedB64));
        out.Append("\",\"origInputCount\":");
        out.Append(HAJson::Num(origInCount));
        out.Append(",\"proposalInputCount\":");
        out.Append(HAJson::Num(propInCount));
        out.Append(",\"origOutputCount\":");
        out.Append(HAJson::Num(origOutCount));
        out.Append(",\"proposalOutputCount\":");
        out.Append(HAJson::Num(propOutCount));
        out.Append(",\"addedReceiverInputs\":");
        out.Append(HAJson::Num(chk.addedReceiverInputs));
        out.Append(",\"receiverAddedSats\":");
        out.Append(_FmtU64Quoted(chk.receiverAddedSats));
        out.Append(",\"feeDeltaSats\":");
        out.Append(HAJson::Num(chk.feeDeltaSats));
        out.Append(",\"senderChangeDeltaSats\":");
        out.Append(HAJson::Num(chk.senderChangeDeltaSats));
        out.Append(",\"addedSenderSigs\":");
        out.Append(HAJson::Num(addedSigs));
        out.Append(",\"finalized\":");
        out.Append(HAJson::Bool(finalized));
        out.Append(",\"broadcasted\":");
        out.Append(HAJson::Bool(broadcasted));
        out.Append(",\"txid\":\"");
        out.Append(HAJson::Esc(finalTxid));
        out.Append("\",\"rawHex\":\"");
        out.Append(HAJson::Esc(finalRawHex));
        out.Append("\",\"summary\":\"");
        out.Append(HAJson::Esc(chk.summary));
        out.Append("\",\"message\":\"");
        out.Append(HAJson::Esc(postMsg));
        out.Append("\"}");
        j->resolveOk = true;
        j->jsonPayload = out;
        return;
    }

    if (j->op == WB_RPC_BTC_TOR_START)
    {
        WBTorStatus st;
        DStringA err;
        if (!WBTorManager::StartOrAttach(WBStore::TorDataDir().GetStr(), st, &err))
        {
            j->resolveOk = false;
            j->errCode = "ETOR";
            j->errMsg = err.IsEmpty() ? DStringA("Failed to start or attach to Tor daemon") : err;
            return;
        }
        if (st.running && !st.socksProxyUrl.IsEmpty())
        {
            WBStore::SetProxyUrl(st.socksProxyUrl.GetStr(), NULL);
        }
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
        j->resolveOk = true;
        j->jsonPayload = out;
        return;
    }

    if (j->op == WB_RPC_BTC_P2P_SCAN_FILTERS || j->op == WB_RPC_BTC_P2P_FETCH_BLOCKS)
    {
        // 收集当前钱包的监听 scriptPubKey 及对应地址 (接收 + 找零地址槽位或策略/多签钱包)
        DBuffer* watchScripts = ::new (DNewNothrow) DBuffer[64];
        DStringA* watchAddrs = ::new (DNewNothrow) DStringA[64];
        if (!watchScripts || !watchAddrs)
        {
            delete[] watchScripts;
            delete[] watchAddrs;
            j->resolveOk = false;
            j->errCode = "ENOMEM";
            j->errMsg = "Out of memory";
            return;
        }
        DInt32 watchCount = 0;
        DBool watchOom = false;
        auto addWatchAddr = [&](DCStr addr)
        {
            if (watchOom || !addr || !addr[0] || watchCount >= 64) return;
            DBtcAddrInfo ai;
            if (DBtcAddress::ParseAddress(addr, ai) && ai.scriptPubKeyLen > 0)
            {
                if (!watchScripts[watchCount].Append(ai.scriptPubKey, (DUInt32)ai.scriptPubKeyLen))
                {
                    watchOom = true;
                    return;
                }
                watchAddrs[watchCount] = addr;
                ++watchCount;
            }
        };
        WBWallet w;
        if (!j->walletId.IsEmpty() && WBStore::GetById(j->walletId, &w))
        {
            if (w.btcIsMiniscript)
            {
                addWatchAddr(w.btcAddress.GetStr());
            }
            else if (w.btcIsMultisig)
            {
                DBtcMultisigPolicy pol;
                if (DBtcMultisig::ParseDescriptor(w.btcMultisigDescriptor.GetStr(), pol, NULL))
                {
                    for (DUInt32 i = 0; i < 16u; ++i)
                    {
                        DBtcMultisigAddress ma;
                        if (DBtcMultisig::DeriveAddress(pol, 0u, i, ma, NULL)) addWatchAddr(ma.address.GetStr());
                        if (DBtcMultisig::DeriveAddress(pol, 1u, i, ma, NULL)) addWatchAddr(ma.address.GetStr());
                    }
                }
            }
            else
            {
                DBtcSingleDescriptor sd;
                if (WBStore::ExportWalletSingleDescriptor(j->walletId, j->btcSpendKind, j->btcNet, sd, NULL))
                {
                    for (DUInt32 i = 0; i < 20u; ++i)
                    {
                        DStringA a0, a1;
                        if (DBtcDescriptor::DeriveAddress(sd, 0u, i, a0)) addWatchAddr(a0.GetStr());
                        if (DBtcDescriptor::DeriveAddress(sd, 1u, i, a1)) addWatchAddr(a1.GetStr());
                    }
                }
                else
                {
                    addWatchAddr(w.btcAddress.GetStr());
                    addWatchAddr(w.btcTaprootAddress.GetStr());
                }
            }
        }
        if (watchOom)
        {
            delete[] watchScripts;
            delete[] watchAddrs;
            j->resolveOk = false;
            j->errCode = "ENOMEM";
            j->errMsg = "Out of memory allocating BIP-157 watch script buffer";
            return;
        }
        if (watchCount <= 0)
        {
            delete[] watchScripts;
            delete[] watchAddrs;
            j->resolveOk = false;
            j->errCode = "EWATCH";
            j->errMsg = "Failed to derive any valid watch scripts for this wallet";
            return;
        }

        auto appendBlockParseJson = [&](DStringA& dst, const DBtcP2pBlockParseResult& bres)
        {
            dst.Append(",\"blocksFetched\":");
            dst.Append(HAJson::Num(bres.blocksFetched));
            dst.Append(",\"blockTxCount\":");
            dst.Append(HAJson::Num(bres.txCount));
            dst.Append(",\"utxoCount\":");
            dst.Append(HAJson::Num(bres.utxoCount));
            dst.Append(",\"spentCount\":");
            dst.Append(HAJson::Num(bres.spentCount));
            dst.Append(",\"totalReceivedSats\":");
            dst.Append(_FmtU64Quoted(bres.totalReceivedSats));
            dst.Append(",\"utxos\":[");
            for (DInt32 u = 0; u < bres.utxoCount; ++u)
            {
                if (u > 0) dst.Append(",");
                const DBtcP2pBlockUtxo& bu = bres.utxos[u];
                const DStringA uAddr = (bu.watchScriptIndex >= 0 && bu.watchScriptIndex < watchCount)
                                           ? watchAddrs[bu.watchScriptIndex]
                                           : DStringA();
                dst.Append("{\"txid\":\"");
                dst.Append(HAJson::Esc(bu.txidHex));
                dst.Append("\",\"vout\":");
                dst.Append(_FmtU64Plain((DUInt64)bu.vout));
                dst.Append(",\"valueSats\":");
                dst.Append(_FmtU64Quoted(bu.valueSats));
                dst.Append(",\"address\":\"");
                dst.Append(HAJson::Esc(uAddr));
                dst.Append("\",\"blockHash\":\"");
                dst.Append(HAJson::Esc(bu.blockHashHex));
                dst.Append("\",\"blockTime\":");
                dst.Append(_FmtU64Plain((DUInt64)bu.blockTime));
                dst.Append("}");
            }
            dst.Append("],\"spents\":[");
            for (DInt32 s = 0; s < bres.spentCount; ++s)
            {
                if (s > 0) dst.Append(",");
                const DBtcP2pSpentOutpoint& sp = bres.spents[s];
                dst.Append("{\"prevTxid\":\"");
                dst.Append(HAJson::Esc(sp.prevTxidHex));
                dst.Append("\",\"prevVout\":");
                dst.Append(_FmtU64Plain((DUInt64)sp.prevVout));
                dst.Append(",\"spendingTxid\":\"");
                dst.Append(HAJson::Esc(sp.spendingTxidHex));
                dst.Append("\",\"blockHash\":\"");
                dst.Append(HAJson::Esc(sp.blockHashHex));
                dst.Append("\"}");
            }
            dst.Append("]");
        };

        if (j->op == WB_RPC_BTC_P2P_FETCH_BLOCKS)
        {
            DByte hashesBE[16][32];
            DInt32 hashCnt = 0;
            DCStr p = j->p2pBlockHashesCsv.GetStr();
            while (*p != 0 && hashCnt < 16)
            {
                while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ',' || *p == ';')
                    ++p;
                if (*p == 0) break;
                DCStr start = p;
                while (*p != 0 && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && *p != ',' && *p != ';')
                    ++p;
                DStringA tok(start, (DInt32)(p - start));
                if (tok.GetDataLength() == 64 && _HexToBytesStrict(tok.GetStr(), hashesBE[hashCnt], 32)) ++hashCnt;
            }
            if (hashCnt <= 0)
            {
                delete[] watchScripts;
                delete[] watchAddrs;
                j->resolveOk = false;
                j->errCode = "EHASH";
                j->errMsg = "Provide at least 1 64-hex block hash";
                return;
            }
            DBtcP2pBlockParseResult* bres = ::new (DNewNothrow) DBtcP2pBlockParseResult();
            if (!bres)
            {
                delete[] watchScripts;
                delete[] watchAddrs;
                j->resolveOk = false;
                j->errCode = "ENOMEM";
                j->errMsg = "Out of memory";
                return;
            }
            const DBool ok = DBtcP2p::FetchMatchedBlocksFromPeer(j->p2pPeer.GetStr(), j->btcNet, hashesBE, hashCnt,
                                                                 watchScripts, watchCount, NULL, 0,
                                                                 WBStore::GetProxyUrl().GetStr(), 25000u, *bres);
            if (!ok)
            {
                j->resolveOk = false;
                j->errCode = "EP2P_BLOCK";
                j->errMsg = bres->message.IsEmpty() ? DStringA("Failed to fetch block over P2P and extract UTXOs") : bres->message;
                delete bres;
                delete[] watchScripts;
                delete[] watchAddrs;
                return;
            }
            DStringA out("{\"ok\":true,\"peerEndpoint\":\"");
            out.Append(HAJson::Esc(bres->peerEndpoint));
            out.Append("\",\"userAgent\":\"");
            out.Append(HAJson::Esc(bres->peer.userAgent));
            out.Append("\",\"watchScriptCount\":");
            out.Append(HAJson::Num(watchCount));
            appendBlockParseJson(out, *bres);
            out.Append(",\"message\":\"");
            out.Append(HAJson::Esc(bres->message));
            out.Append("\"}");
            delete bres;
            delete[] watchScripts;
            delete[] watchAddrs;
            j->resolveOk = true;
            j->jsonPayload = out;
            return;
        }

        DByte stopHashBE[32];
        if (!_HexToBytesStrict(j->p2pFilterStopHashHex.GetStr(), stopHashBE, 32))
        {
            delete[] watchScripts;
            delete[] watchAddrs;
            j->resolveOk = false;
            j->errCode = "EHASH";
            j->errMsg = "Stop block hash must be 64 hex characters";
            return;
        }
        DBtcP2pFilterScanResult* fres = ::new (DNewNothrow) DBtcP2pFilterScanResult();
        if (!fres)
        {
            delete[] watchScripts;
            delete[] watchAddrs;
            j->resolveOk = false;
            j->errCode = "ENOMEM";
            j->errMsg = "Out of memory";
            return;
        }
        const DBool ok = DBtcP2p::ScanCompactFiltersFromPeer(j->p2pPeer.GetStr(), j->btcNet, j->p2pFilterStartHeight,
                                                             stopHashBE, watchScripts, watchCount,
                                                             WBStore::GetProxyUrl().GetStr(), 20000u, *fres);
        if (!ok)
        {
            j->resolveOk = false;
            j->errCode = "EP2P_FILTER";
            j->errMsg = fres->message.IsEmpty() ? DStringA("BIP-157 compact block filter scan failed") : fres->message;
            delete fres;
            delete[] watchScripts;
            delete[] watchAddrs;
            return;
        }

        DBtcP2pBlockParseResult* autoBres = NULL;
        DStringA blockFetchNote;
        if (j->p2pAutoFetchBlocks && fres->matchedCount > 0)
        {
            DByte matchedBE[16][32];
            const DInt32 take = (fres->matchedCount > 16) ? 16 : fres->matchedCount;
            DInt32 validN = 0;
            for (DInt32 m = 0; m < take; ++m)
            {
                if (_HexToBytesStrict(fres->matchedBlockHashesHex[m].GetStr(), matchedBE[validN], 32)) ++validN;
            }
            if (validN > 0)
            {
                autoBres = ::new (DNewNothrow) DBtcP2pBlockParseResult();
                if (autoBres && !DBtcP2p::FetchMatchedBlocksFromPeer(
                                    j->p2pPeer.GetStr(), j->btcNet, matchedBE, validN, watchScripts, watchCount, NULL,
                                    0, WBStore::GetProxyUrl().GetStr(), 25000u, *autoBres))
                {
                    blockFetchNote = autoBres->message;
                    delete autoBres;
                    autoBres = NULL;
                }
            }
        }

        DStringA out("{\"ok\":true,\"peerEndpoint\":\"");
        out.Append(HAJson::Esc(fres->peerEndpoint));
        out.Append("\",\"userAgent\":\"");
        out.Append(HAJson::Esc(fres->peer.userAgent));
        out.Append("\",\"watchScriptCount\":");
        out.Append(HAJson::Num(watchCount));
        out.Append(",\"filtersScanned\":");
        out.Append(HAJson::Num(fres->filtersScanned));
        out.Append(",\"matchedCount\":");
        out.Append(HAJson::Num(fres->matchedCount));
        out.Append(",\"matchedBlockHashes\":[");
        for (DInt32 m = 0; m < fres->matchedCount; ++m)
        {
            if (m > 0) out.Append(",");
            out.Append("\"");
            out.Append(HAJson::Esc(fres->matchedBlockHashesHex[m]));
            out.Append("\"");
        }
        out.Append("]");
        if (autoBres)
        {
            appendBlockParseJson(out, *autoBres);
            delete autoBres;
        }
        else if (!blockFetchNote.IsEmpty())
        {
            out.Append(",\"blockFetchError\":\"");
            out.Append(HAJson::Esc(blockFetchNote));
            out.Append("\"");
        }
        out.Append(",\"message\":\"");
        out.Append(HAJson::Esc(fres->message));
        out.Append("\"}");
        delete fres;
        delete[] watchScripts;
        delete[] watchAddrs;
        j->resolveOk = true;
        j->jsonPayload = out;
        return;
    }

    if (j->op == WB_RPC_BTC_HWI_REGISTER_LEDGER)
    {
        IDBtcHidTransport* tr = WBGetPlatformHidTransport();
        if (!tr)
        {
            j->resolveOk = false;
            j->errCode = "EHWI";
            j->errMsg = "Native USB HID transport is not supported on this platform";
            return;
        }
        DStringA keyExprs[16];
        DInt32 keyCount = 0;
        DCStr p = j->ledgerKeyLines.GetStr();
        while (p && *p && keyCount < 16)
        {
            while (*p == '\r' || *p == '\n' || *p == ' ' || *p == '\t')
                ++p;
            if (!*p) break;
            DCStr st = p;
            while (*p && *p != '\r' && *p != '\n')
                ++p;
            DStringA line(st, (DInt32)(p - st));
            line.Trim();
            if (!line.IsEmpty()) keyExprs[keyCount++] = line;
        }
        DByte wid[32], hmac[32];
        DStringA err;
        if (!DBtcHwi::RegisterLedgerMultisigWallet(tr, j->hwiDev, j->ledgerWalletName.GetStr(),
                                                   j->ledgerDescTemplate.GetStr(), keyExprs, keyCount, wid, hmac, &err))
        {
            j->resolveOk = false;
            j->errCode = "EHWI";
            j->errMsg = err.IsEmpty() ? DStringA("Ledger failed to register multisig policy wallet") : err;
            return;
        }
        const DStringA widHex = _BytesToHexLower(wid, 32);
        const DStringA hmacHex = _BytesToHexLower(hmac, 32);
        DBool hmacSaved = false;
        if (!j->walletId.IsEmpty())
            hmacSaved = WBStore::SaveWalletLedgerHmac(j->walletId, widHex.GetStr(), hmacHex.GetStr());
        DStringA out("{\"ok\":true,\"walletIdHex\":\"");
        out.Append(HAJson::Esc(widHex));
        out.Append("\",\"hmacHex\":\"");
        out.Append(HAJson::Esc(hmacHex));
        out.Append("\",\"savedToWallet\":");
        out.Append(HAJson::Bool(hmacSaved));
        out.Append(",\"message\":\"Ledger verified and registered this multisig policy wallet on device");
        out.Append(hmacSaved ? " (HMAC saved automatically to wallet profile)\"}" : " (please back up this HMAC securely)\"}");
        j->resolveOk = true;
        j->jsonPayload = out;
        return;
    }

    if (j->op == WB_RPC_BTC_HWI_BITBOX_PAIR)
    {
        IDBtcHidTransport* tr = WBGetPlatformHidTransport();
        if (!tr)
        {
            j->resolveOk = false;
            j->errCode = "EHWI";
            j->errMsg = "Native USB HID transport is not supported on this platform";
            return;
        }
        DStringA pairingCode, err;
        DByte chHash[32];
        DStdLib::memset(chHash, 0, sizeof(chHash));
        if (!DBtcHwi::GetBitBoxPairingCode(tr, j->hwiDev, pairingCode, chHash, &err))
        {
            j->resolveOk = false;
            j->errCode = "EHWI";
            j->errMsg = err.IsEmpty() ? DStringA("Failed to fetch BitBox02 OLED pairing verification code") : err;
            return;
        }
        DStringA out("{\"ok\":true,\"pairingCode\":\"");
        out.Append(HAJson::Esc(pairingCode));
        out.Append("\",\"channelHashHex\":\"");
        out.Append(HAJson::Esc(_BytesToHexLower(chHash, 32)));
        out.Append("\",\"modelName\":\"");
        out.Append(HAJson::Esc(j->hwiDev.modelName));
        out.Append(
            "\",\"message\":\"Verify that the 20-character Base32 pairing code below matches your BitBox02 OLED screen, then confirm on device\"}");
        j->resolveOk = true;
        j->jsonPayload = out;
        return;
    }

    if (j->op == WB_RPC_BTC_BIP353_RESOLVE)
    {
        DBtcBip353Result res;
        DStringA err;
        if (!DBtcTools::ResolveBip353(j->bip353HumanAddr.GetStr(), j->bip353DohUrl.GetStr(),
                                      WBStore::GetProxyUrl().GetStr(), 10000u, res, &err))
        {
            j->resolveOk = false;
            j->errCode = "EBIP353";
            j->errMsg = err.IsEmpty() ? DStringA("BIP-353 DNS payment address resolution failed") : err;
            return;
        }
        DStringA out("{\"ok\":true,\"humanAddress\":\"");
        out.Append(HAJson::Esc(res.humanAddress));
        out.Append("\",\"qname\":\"");
        out.Append(HAJson::Esc(res.qname));
        out.Append("\",\"dnssecValidated\":");
        out.Append(HAJson::Bool(res.dnssecValidated));
        out.Append(",\"bitcoinUri\":\"");
        out.Append(HAJson::Esc(res.bitcoinUri));
        out.Append("\",\"address\":\"");
        out.Append(HAJson::Esc(res.address));
        out.Append("\",\"silentPaymentAddress\":\"");
        out.Append(HAJson::Esc(res.silentPaymentAddress));
        out.Append("\",\"payjoinEndpoint\":\"");
        out.Append(HAJson::Esc(res.payjoinEndpoint));
        out.Append("\",\"hasAmount\":");
        out.Append(HAJson::Bool(res.hasAmount));
        out.Append(",\"amountSats\":");
        out.Append(_FmtU64Quoted(res.amountSats));
        out.Append(",\"label\":\"");
        out.Append(HAJson::Esc(res.label));
        out.Append("\",\"message\":\"");
        out.Append(HAJson::Esc(res.message));
        out.Append("\",\"dohEndpoint\":\"");
        out.Append(HAJson::Esc(res.dohEndpoint));
        out.Append("\"}");
        j->resolveOk = true;
        j->jsonPayload = out;
        return;
    }
}

static DVoid* DX86_CCALL _WbRpcThreadMain(DVoid*)
{
    DNet::Init();
    while (!DAtomLoad32(&g_rpcStop))
    {
        WBRpcJob* j = _PopRpcJob(&g_rpcPending);
        if (j == NULL)
        {
            DBaseAPI::SleepMs(15);
            continue;
        }
        _ExecuteRpcJob(j);
        _PushRpcJob(&g_rpcDone, j);
    }
    return NULL;
}


}  // namespace

namespace WBBridgeDetail
{

DBool _EnqueueRpcJob(WBRpcJob* job)
{
    {
        DMutexLockGuard g(g_rpcLock);
        if (DAtomLoad32(&g_shuttingDown) != 0)
        {
            return false;
        }
        if (g_rpcPendingCount >= kMaxRpcPending)
        {
            return false;
        }
        if (!g_rpcStarted)
        {
            DAtomStore32(&g_rpcStop, 0);
            if (!DThread::Create(_WbRpcThreadMain, NULL, &g_rpcTid))
            {
                return false;
            }
            g_rpcStarted = true;
        }
    }
    _PushRpcJob(&g_rpcPending, job);
    return true;
}


DVoid PumpRpcJobs()
{
    WBRpcJob* j = NULL;
    while ((j = _PopRpcJob(&g_rpcDone)) != NULL)
    {
        if (j->resolveOk)
            j->rep.Resolve(j->jsonPayload.GetStr());
        else
            j->rep.Reject(j->errCode.GetStr(), j->errMsg.GetStr());
        delete j;
    }
}

DVoid ShutdownRpcWorker()
{
    DAtomStore32(&g_rpcStop, 1);
    DUInt32 waitTid = 0;
    {
        DMutexLockGuard g(g_rpcLock);
        waitTid = g_rpcTid;
        g_rpcTid = 0;
        g_rpcStarted = false;
    }
    if (waitTid != 0)
    {
        DThread::WaitFinish(waitTid, 3000);
    }
    WBRpcJob* j = NULL;
    while ((j = _PopRpcJob(&g_rpcPending)) != NULL)
    {
        delete j;
    }
    while ((j = _PopRpcJob(&g_rpcDone)) != NULL)
    {
        delete j;
    }
}

}  // namespace WBBridgeDetail
