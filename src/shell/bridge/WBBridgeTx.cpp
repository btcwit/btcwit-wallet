//
//  WBBridgeTx.cpp -- Bitcoin transfer, batch, raw tx inspection, advanced tx builder, RBF/CPFP, WIF & BIP-38 RPCs
//
#include "shell/bridge/WBBridgeInternal.h"

using namespace WBBridgeDetail;

static DVoid _OnSignOffline(DCStr args, DWebReply rep, DVoid*)
{
    DWeb3TransferReq req;
    DStringA sym, fillErr;
    const DWeb3ChainPreset* preset = NULL;
    if (!_FillTransferRequest(args ? args : "", req, true, &preset, &sym, &fillErr))
    {
        _WipeTransferReq(req);
        rep.Reject("EOFFLINE_PARAMS", fillErr.GetStr());
        return;
    }
    DWeb3TransferResult out;
    DBool ok = DWeb3Engine::BuildOfflineTransfer(req, out);
    DStringA humanAmount = req.humanAmount;
    _WipeTransferReq(req);
    if (!ok)
    {
        rep.Reject("ESIGN", out.message.GetStr());
        return;
    }
    DStringA chainKey(preset != NULL ? preset->key : DWeb3Engine::FamilyName(out.family));
    _RecordTx(chainKey, out, humanAmount, sym, "SIGNED");
    DStringA j("{\"chain\":\"");
    j.Append(HAJson::Esc(chainKey));
    j.Append("\",\"fromAddress\":\"");
    j.Append(HAJson::Esc(out.fromAddress));
    j.Append("\",\"toAddress\":\"");
    j.Append(HAJson::Esc(out.toAddress));
    j.Append("\",\"txIdOrHash\":\"");
    j.Append(HAJson::Esc(out.txid));
    j.Append("\",\"rawTxEncoded\":\"");
    j.Append(HAJson::Esc(out.signedTxHex));
    j.Append("\"}");
    rep.Resolve(j.GetStr());
}

static DVoid _OnSendOnline(DCStr args, DWebReply rep, DVoid*)
{
    WBRpcJob* job = ::new (DNewNothrow) WBRpcJob();
    if (!job)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    job->op = WB_RPC_SEND_ONLINE;
    job->rep = rep;
    const DWeb3ChainPreset* preset = NULL;
    DStringA fillErr;
    if (!_FillTransferRequest(args ? args : "", job->req, false, &preset, &job->symbol, &fillErr))
    {
        delete job;
        rep.Reject("EPARAMS", fillErr.GetStr());
        return;
    }
    job->walletId = HAJson::Str(args ? args : "", "walletId");
    job->advanceBtcChangeOnSuccess =
        (job->req.family == DWEB3_FAMILY_BTC && !job->req.btcChangeAddress.IsEmpty() && !job->walletId.IsEmpty());
    job->chainKey = preset != NULL ? DStringA(preset->key) : DStringA(DWeb3Engine::FamilyName(job->req.family));
    job->explorerPrefix = preset != NULL ? DStringA(preset->explorerTxPrefix) : DStringA();
    const DStringA safeRpc = WBStore::RedactRpcUrl(job->req.rpcUrl.GetStr());
    LPCrash::RecordBreadcrumb("web3.rpc", preset ? preset->key : "sendOnline", safeRpc.GetStr());
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Web3 network task queue is full or worker thread unavailable");
    }
}

static DVoid _OnSimulate(DCStr args, DWebReply rep, DVoid*)
{
    WBRpcJob* job = ::new (DNewNothrow) WBRpcJob();
    if (!job)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    job->op = WB_RPC_SIMULATE;
    job->rep = rep;
    const DWeb3ChainPreset* preset = NULL;
    DStringA fillErr;
    if (!_FillTransferRequest(args ? args : "", job->req, false, &preset, NULL, &fillErr))
    {
        delete job;
        rep.Reject("EPARAMS", fillErr.GetStr());
        return;
    }
    job->chainKey = preset != NULL ? DStringA(preset->key) : DStringA("simulate");
    job->symbol = preset != NULL ? DStringA(preset->symbol) : DStringA();
    const DStringA safeRpc = WBStore::RedactRpcUrl(job->req.rpcUrl.GetStr());
    LPCrash::RecordBreadcrumb("web3.rpc", preset ? preset->key : "simulate", safeRpc.GetStr());
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Web3 network task queue is full or worker thread unavailable");
    }
}

static DVoid _OnReceipt(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    DStringA chain = HAJson::Str(a, "chain");
    if (chain.IsEmpty()) chain = WB_DEFAULT_CHAIN;
    const DWeb3ChainPreset* preset = DWeb3Engine::FindChain(chain.GetStr());

    WBRpcJob* job = ::new (DNewNothrow) WBRpcJob();
    if (!job)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    job->op = WB_RPC_RECEIPT;
    job->rep = rep;
    job->family = preset != NULL ? preset->family : DWeb3Engine::ParseFamily(chain.GetStr());
    if (!_FlavorAllowsFamily(job->family))
    {
        delete job;
        rep.Reject("ECHAIN", "Receipt lookup for this chain is not supported in this wallet build");
        return;
    }
    job->chainKey = preset != NULL ? DStringA(preset->key) : chain;
    job->rpcUrl = HAJson::Str(a, "rpcUrl");
    job->rpcUrl.Trim();
    if (job->rpcUrl.IsEmpty() && preset != NULL) job->rpcUrl = WBStore::GetCustomRpc(preset->key);
    if (job->rpcUrl.IsEmpty() && preset != NULL) job->rpcUrl = preset->defaultRpcUrl;
    DStringA rpcErr;
    if (!_IsAllowedRpcEndpointUrl(job->rpcUrl, &rpcErr))
    {
        delete job;
        rep.Reject("ESCHEME", rpcErr.GetStr());
        return;
    }
    job->apiKey = HAJson::Str(a, "apiKey");
    job->txid = HAJson::Str(a, "txid");

    const DStringA safeRpc = WBStore::RedactRpcUrl(job->rpcUrl.GetStr());
    LPCrash::RecordBreadcrumb("web3.rpc", preset ? preset->key : chain.GetStr(), safeRpc.GetStr());
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Web3 network task queue is full or worker thread unavailable");
    }
}


static DVoid _OnBtcNetworkInfo(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA chainKey = HAJson::Str(a, "chain");
    if (chainKey.IsEmpty()) chainKey = "btc";
    const DWeb3ChainPreset* preset = DWeb3Engine::FindChain(chainKey.GetStr());
    if (preset == NULL || preset->family != DWEB3_FAMILY_BTC || !_FlavorAllowsChain(preset))
    {
        rep.Reject("ECHAIN", "Unsupported BTC network identifier");
        return;
    }
    WBRpcJob* job = ::new (DNewNothrow) WBRpcJob();
    if (!job)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    job->op = WB_RPC_BTC_NETWORK_INFO;
    job->rep = rep;
    job->family = DWEB3_FAMILY_BTC;
    job->chainKey = preset->key;
    job->rpcUrl = HAJson::Str(a, "rpcUrl");
    job->rpcUrl.Trim();
    if (job->rpcUrl.IsEmpty()) job->rpcUrl = WBStore::GetCustomRpc(preset->key);
    if (job->rpcUrl.IsEmpty()) job->rpcUrl = preset->defaultRpcUrl;
    DStringA rpcErr;
    if (!_IsAllowedRpcEndpointUrl(job->rpcUrl, &rpcErr))
    {
        delete job;
        rep.Reject("ESCHEME", rpcErr.GetStr());
        return;
    }
    job->apiKey = HAJson::Str(a, "apiKey");
    job->address = HAJson::Str(a, "address");
    job->address.Trim();
    if (!job->address.IsEmpty() && !DWeb3Engine::ValidateAddress(DWEB3_FAMILY_BTC, job->address.GetStr()))
    {
        delete job;
        rep.Reject("EADDR", "Invalid BTC address format");
        return;
    }
    const DStringA safeRpc = WBStore::RedactRpcUrl(job->rpcUrl.GetStr());
    LPCrash::RecordBreadcrumb("web3.rpc", preset->key, safeRpc.GetStr());
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Web3 network task queue is full or worker thread unavailable");
    }
}

static DVoid _OnBtcMultiOutSign(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DWeb3TransferReq req;
    DStringA sym, fillErr;
    const DWeb3ChainPreset* preset = NULL;
    if (!_FillTransferRequest(a, req, true, &preset, &sym, &fillErr) || req.family != DWEB3_FAMILY_BTC)
    {
        _WipeTransferReq(req);
        rep.Reject("EOFFLINE_PARAMS", fillErr.IsEmpty() ? "Incomplete BTC offline batch parameters" : fillErr.GetStr());
        return;
    }
    const DBool isTestnet = (preset != NULL && preset->isTestnet);
    const DStringA chainKey(preset != NULL ? preset->key : "btc");
    DStringA batchSpec = HAJson::Str(a, "batchSpec");
    WBBatchItem items[64];
    DInt32 count = _ParseBatchLines(batchSpec, items, 64);
    if (count <= 0)
    {
        _WipeTransferReq(req);
        rep.Reject("EBATCH", "Invalid batch format; enter BTC_address:BTC_amount per line or comma-separated");
        return;
    }
    DBtcOutput recips[DBTC_MAX_OUTPUTS];
    DUInt64 totalSentSats = 0;
    DStringA parseErr;
    if (!_BuildBtcMultiOutRecipients(items, count, isTestnet, recips, totalSentSats, parseErr))
    {
        _WipeTransferReq(req);
        rep.Reject("EBATCH", parseErr.GetStr());
        return;
    }
    DBtcUtxo utxo;
    DStdLib::memcpy(utxo.txid, req.btcPrevTxid, DBTC_TXID_SIZE);
    utxo.vout = req.btcPrevVout;
    utxo.valueSats = req.btcPrevValueSats;
    const DUInt64 feeRate = req.btcFeeRateSatVb > 0 ? req.btcFeeRateSatVb : 2ULL;
    const DStringA fromAddr = req.btcUseTaproot ? DBtcTx::PrivKeyToTaprootAddress(req.privateKey, isTestnet)
                                                : DBtcAddress::FromPrivateKey(req.privateKey, isTestnet, false);

    DBtcSignedTx* stx = ::new (DNewNothrow) DBtcSignedTx();
    if (!stx)
    {
        _WipeTransferReq(req);
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    const DStringA changeAddr = !req.btcChangeAddress.IsEmpty() ? req.btcChangeAddress : fromAddr;
    const DBool built = req.btcUseTaproot ? DBtcTx::SelectCoinsAndBuildTaproot(req.privateKey, &utxo, 1, recips, count,
                                                                               feeRate, changeAddr.GetStr(), *stx)
                                          : DBtcTx::SelectCoinsAndBuildP2WPKH(req.privateKey, &utxo, 1, recips, count,
                                                                              feeRate, changeAddr.GetStr(), *stx);
    _WipeTransferReq(req);
    if (!built)
    {
        DStringA err = stx->message.IsEmpty() ? DStringA("BTC multi-output offline signing failed") : stx->message;
        delete stx;
        rep.Reject("ESIGN", err.GetStr());
        return;
    }

    DChar toSummary[96];
    DStdLib::snprintf(toSummary, (DInt32)sizeof(toSummary), "%d recipients (1-to-many batch tx)", count);
    WBTxRecord rec;
    rec.txid = stx->txidHex;
    rec.chain = chainKey;
    rec.fromAddress = fromAddr;
    rec.toAddress = toSummary;
    rec.amount = _FormatSatsAsBtc(totalSentSats);
    rec.symbol = "BTC";
    rec.status = "SIGNED";
    WBStore::AddOrUpdateTxRecord(rec);

    DStringA out =
        _FormatBtcMultiOutResultJson(chainKey.GetStr(), fromAddr, *stx, count, totalSentSats, DStringA(), true);
    delete stx;
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcMultiOutSend(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    WBRpcJob* job = ::new (DNewNothrow) WBRpcJob();
    if (!job)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    job->op = WB_RPC_BTC_MULTIOUT_SEND;
    job->rep = rep;
    const DWeb3ChainPreset* preset = NULL;
    DStringA fillErr;
    if (!_FillTransferRequest(a, job->req, false, &preset, &job->symbol, &fillErr) ||
        job->req.family != DWEB3_FAMILY_BTC)
    {
        delete job;
        rep.Reject("EPARAMS", fillErr.IsEmpty() ? "Invalid BTC batch parameters" : fillErr.GetStr());
        return;
    }
    DStringA batchSpec = HAJson::Str(a, "batchSpec");
    job->batchCount = _ParseBatchLines(batchSpec, job->batchItems, 64);
    if (job->batchCount <= 0)
    {
        delete job;
        rep.Reject("EBATCH", "Invalid batch format; enter BTC_address:BTC_amount per line or comma-separated");
        return;
    }
    if (job->batchCount >= DBTC_MAX_OUTPUTS)
    {
        delete job;
        rep.Reject("EBATCH", "BTC single-transaction batch supports at most 31 recipients");
        return;
    }
    job->walletId = HAJson::Str(a, "walletId");
    job->btcAllowSelfSigned = HAJson::Flag(a, "allowSelfSigned", false);
    job->advanceBtcChangeOnSuccess = (!job->req.btcChangeAddress.IsEmpty() && !job->walletId.IsEmpty());
    job->chainKey = preset != NULL ? DStringA(preset->key) : DStringA("btc");
    job->explorerPrefix = preset != NULL ? DStringA(preset->explorerTxPrefix) : DStringA("https://mempool.space/tx/");
    const DStringA safeRpc = WBStore::RedactRpcUrl(job->req.rpcUrl.GetStr());
    LPCrash::RecordBreadcrumb("web3.rpc", job->chainKey.GetStr(), safeRpc.GetStr());
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Web3 network task queue is full or worker thread unavailable");
    }
}


static DVoid _OnBtcDecodeRawTx(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA rawHex = HAJson::Str(a, "rawTxHex");
    rawHex.Trim();
    const DBool testnet = HAJson::Flag(a, "testnet", false);
    if (rawHex.IsEmpty())
    {
        rep.Reject("ERAW", "Please provide raw transaction hex");
        return;
    }
    DBtcDecodedTx* dec = ::new (DNewNothrow) DBtcDecodedTx();
    if (!dec)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    DStringA err;
    if (!DBtcInspector::DecodeRawTxHex(rawHex.GetStr(), testnet, *dec, &err))
    {
        delete dec;
        rep.Reject("EDECODE", err.IsEmpty() ? "Failed to decode raw transaction" : err.GetStr());
        return;
    }
    DStringA out = _FormatDecodedTxJson(*dec);
    delete dec;
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcInspectTx(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA txid = HAJson::Str(a, "txid");
    txid.Trim();
    DByte dummy[32];
    if (txid.GetDataLength() != 64 || !DBtcTx::TxidFromHex(txid.GetStr(), dummy))
    {
        rep.Reject("ETXID", "Please provide a valid 64-hex Bitcoin TxID");
        return;
    }
    DStringA chain = HAJson::Str(a, "chain");
    const DBool testnet =
        DBtcAddress::IsTestNetwork(_BtcNetFromChainKey(chain.GetStr(), HAJson::Flag(a, "testnet", false)));
    DStringA chainKey, rpcUrl, explorerPrefix, rpcErr;
    if (!_ResolveBtcRpcUrl(a, testnet, chainKey, rpcUrl, explorerPrefix, rpcErr))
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
    job->op = WB_RPC_BTC_INSPECT_TX;
    job->rep = rep;
    job->family = DWEB3_FAMILY_BTC;
    job->chainKey = chainKey;
    job->explorerPrefix = explorerPrefix;
    job->multisigTestnet = testnet;
    job->txid = txid;
    job->rpcUrl = rpcUrl;
    job->apiKey = HAJson::Str(a, "apiKey");
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Web3 network task queue is full or worker thread unavailable");
    }
}

static DVoid _OnBtcAdvancedBuildTx(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA chain = HAJson::Str(a, "chain");
    const DBool testnet =
        DBtcAddress::IsTestNetwork(_BtcNetFromChainKey(chain.GetStr(), HAJson::Flag(a, "testnet", false)));
    const DBool taprootFlag = HAJson::Flag(a, "btcTaproot", false);
    DStringA addrKindStr = HAJson::Str(a, "addrKind");
    const DBtcInputSpendKind spendKind = _ParseBtcSpendKind(addrKindStr.GetStr(), taprootFlag);
    const DBool broadcast = HAJson::Flag(a, "broadcast", false);

    WBWallet w;
    if (walletId.IsEmpty() || !WBStore::GetById(walletId, &w))
    {
        rep.Reject("EWALLET", "Please select a BTC wallet first");
        return;
    }
    if (w.btcIsMultisig)
    {
        rep.Reject("EMULTISIG", "For multisig wallets, use the PSBT workflow in the Multisig tab");
        return;
    }
    if (w.btcIsWatchOnly)
    {
        rep.Reject("EWATCH", "Watch-only wallets have no private key; export an unsigned PSBT for your offline signer");
        return;
    }
    if (w.btcIsMiniscript)
    {
        rep.Reject("EMINISCRIPT",
                   "For Miniscript/Tapscript policy wallets, use Tools -> Miniscript to construct a policy spend or BIP-371 PSBT");
        return;
    }
    const DUInt32 spendBranch = (DUInt32)(HAJson::Int(a, "btcSpendBranch", 0) == 1 ? 1 : 0);
    const DInt32 defaultIdx = (spendBranch == 1u) ? (w.btcChangeIndex >= 0 ? w.btcChangeIndex : 0)
                                                  : (w.btcReceiveIndex >= 0 ? w.btcReceiveIndex : w.accountIndex);
    const DUInt32 spendIndex =
        (DUInt32)(HAJson::Int(a, "btcSpendIndex", defaultIdx) >= 0 ? HAJson::Int(a, "btcSpendIndex", defaultIdx) : 0);

    DWeb3DerivedAccount acc;
    DStringA drvErr;
    if (!WBStore::DeriveBtcSlotByKind(walletId, spendKind, spendBranch, spendIndex, testnet, acc, NULL, &drvErr))
    {
        rep.Reject("EKEY", drvErr.IsEmpty() ? "Failed to derive BTC signing key (unlock vault lock first)" : drvErr.GetStr());
        return;
    }

    DStringA changeAddr = HAJson::Str(a, "changeAddr");
    changeAddr.Trim();
    DBool advanceChange = false;
    if (changeAddr.IsEmpty())
    {
        if (w.btcAutoRotateChange)
        {
            DWeb3DerivedAccount chgAcc;
            if (WBStore::DeriveBtcSlotByKind(walletId, spendKind, 1u,
                                             (DUInt32)(w.btcChangeIndex >= 0 ? w.btcChangeIndex : 0), testnet, chgAcc,
                                             NULL, NULL))
            {
                DSecureZero(chgAcc.privateKey, sizeof(chgAcc.privateKey));
                changeAddr = chgAcc.address;
                advanceChange = true;
            }
        }
        if (changeAddr.IsEmpty()) changeAddr = acc.address;
    }

    DBtcOutput recips[DBTC_MAX_OUTPUTS];
    DInt32 recipCount = 0;

    // 1. 解析普通单笔或 1-to-N 批量收款人
    DStringA batchSpec = HAJson::Str(a, "batchSpec");
    batchSpec.Trim();
    DStringA toAddr = HAJson::Str(a, "toAddress");
    toAddr.Trim();
    DStringA amountStr = HAJson::Str(a, "amount");
    amountStr.Trim();
    DStringA opRetText = HAJson::Str(a, "opReturnText");
    DStringA opRetHex = HAJson::Str(a, "opReturnHex");
    opRetHex.Trim();
    DStringA runesMode = HAJson::Str(a, "runesMode");
    runesMode.Trim();

    DStringA silentPayRecipient;
    DUInt64 silentPayAmountSats = 0;

    if (!batchSpec.IsEmpty())
    {
        WBBatchItem items[32];
        const DInt32 n = _ParseBatchLines(batchSpec, items, 31);
        if (n <= 0)
        {
            DSecureZero(acc.privateKey, sizeof(acc.privateKey));
            rep.Reject("EBATCH", n == -2 ? "Single batch transaction supports at most 31 recipients" : "Batch format must be address:BTC_amount per line");
            return;
        }
        DUInt64 totalSent = 0;
        DStringA bErr;
        if (!_BuildBtcMultiOutRecipients(items, n, testnet, recips, totalSent, bErr))
        {
            DSecureZero(acc.privateKey, sizeof(acc.privateKey));
            rep.Reject("EBATCH", bErr.GetStr());
            return;
        }
        recipCount = n;
    }
    else if (!toAddr.IsEmpty())
    {
        DByte spScan[33], spSpend[33];
        DBool spIsTest = false;
        if (DBtcPrivacy::ParseSilentPaymentAddress(toAddr.GetStr(), spScan, spSpend, &spIsTest, NULL))
        {
            if (spIsTest != testnet)
            {
                DSecureZero(acc.privateKey, sizeof(acc.privateKey));
                rep.Reject("EADDR", "BIP-352 Silent Payment address (sp1q/tsp1q) does not match the selected network");
                return;
            }
            DByte amt256[32];
            DUInt64 spSats = 0;
            const DStringA effAmt = amountStr.IsEmpty() ? DStringA("0.00000546") : amountStr;
            if (!DWeb3Engine::ParseHumanAmount(effAmt.GetStr(), 8, amt256) ||
                !DWeb3Engine::Amount256ToU64(amt256, spSats) || spSats < DBTC_DUST_THRESHOLD_SATS)
            {
                DSecureZero(acc.privateKey, sizeof(acc.privateKey));
                rep.Reject("EAMOUNT", "Invalid Silent Payment amount or below 546 sats dust limit");
                return;
            }
            silentPayRecipient = toAddr;
            silentPayAmountSats = spSats;
            recips[0].address = toAddr;
            recips[0].valueSats = spSats;
            recips[0].scriptPubKeyLen = 0;
            recipCount = 1;
        }
        else
        {
            WBBatchItem single;
            single.toAddress = toAddr;
            single.humanAmount = amountStr.IsEmpty() ? DStringA("0.00000546") : amountStr;
            DUInt64 totalSent = 0;
            DStringA sErr;
            if (!_BuildBtcMultiOutRecipients(&single, 1, testnet, recips, totalSent, sErr))
            {
                DSecureZero(acc.privateKey, sizeof(acc.privateKey));
                rep.Reject("EADDR", sErr.GetStr());
                return;
            }
            recipCount = 1;
        }
    }

    // 2. 可选附加 Runes 符文 Runestone (OP_RETURN OP_13) 或自定义 OP_RETURN 存证输出
    if (!runesMode.IsEmpty())
    {
        // 若未填外部收款地址，自动在输出 0 放置发给自己 546 sats 的符文邮资 UTXO
        if (recipCount == 0)
        {
            recips[0].address = acc.address;
            recips[0].valueSats = DBTC_DUST_THRESHOLD_SATS;
            recips[0].scriptPubKeyLen = 0;
            recipCount = 1;
        }
        if (recipCount >= DBTC_MAX_OUTPUTS - 1)
        {
            DSecureZero(acc.privateKey, sizeof(acc.privateKey));
            rep.Reject("EOUT", "Output count exceeds maximum limit");
            return;
        }
        DByte rsScript[DBTC_MAX_SCRIPT_SIZE];
        DInt32 rsLen = 0;
        DStringA rsErr;
        DBool rsOk = false;
        if (DStdLib::stricmp(runesMode.GetStr(), "transfer") == 0)
        {
            DUInt64 rBlk = 0, rTx = 0, rAmt = 0;
            if (!_ReadU64Field(a, "runeBlock", 0ULL, rBlk, NULL) || !_ReadU64Field(a, "runeTxIndex", 0ULL, rTx, NULL) ||
                !_ReadU64Field(a, "runeAmount", 0ULL, rAmt, NULL) || rAmt == 0ULL)
            {
                DSecureZero(acc.privateKey, sizeof(acc.privateKey));
                rep.Reject("ERUNES", "Enter a valid Rune block height, tx index, and transfer amount");
                return;
            }
            rsOk = DBtcAssets::BuildRunestoneTransfer(rBlk, (DUInt32)rTx, rAmt, 0u, -1, rsScript, rsLen, &rsErr);
        }
        else if (DStdLib::stricmp(runesMode.GetStr(), "etch") == 0)
        {
            DStringA rName = HAJson::Str(a, "runeName");
            DStringA rSym = HAJson::Str(a, "runeSymbol");
            DUInt64 rDiv = 0, rPre = 0;
            _ReadU64Field(a, "runeDivisibility", 0ULL, rDiv, NULL);
            _ReadU64Field(a, "runePremine", 0ULL, rPre, NULL);
            rsOk = DBtcAssets::BuildRunestoneEtch(rName.GetStr(), rSym.GetStr(), (DUInt32)rDiv, rPre, rsScript, rsLen,
                                                  &rsErr);
        }
        else
        {
            rsErr = "Unknown Runes mode (only transfer / etch supported)";
        }
        if (!rsOk)
        {
            DSecureZero(acc.privateKey, sizeof(acc.privateKey));
            rep.Reject("ERUNES", rsErr.IsEmpty() ? "Failed to build Runes Runestone" : rsErr.GetStr());
            return;
        }
        recips[recipCount].address = "OP_RETURN";
        recips[recipCount].valueSats = 0ULL;
        DStdLib::memcpy(recips[recipCount].scriptPubKey, rsScript, (DSizeT)rsLen);
        recips[recipCount].scriptPubKeyLen = rsLen;
        ++recipCount;
    }
    else if (!opRetText.IsEmpty() || !opRetHex.IsEmpty())
    {
        DBuffer opData;
        if (!opRetHex.IsEmpty())
        {
            if (!_HexToDynamicBuf(opRetHex.GetStr(), opData, 80))
            {
                DSecureZero(acc.privateKey, sizeof(acc.privateKey));
                rep.Reject("EOPRET", "OP_RETURN hex payload is invalid or exceeds 80 bytes");
                return;
            }
        }
        else
        {
            const DInt32 tLen = opRetText.GetDataLength();
            if (tLen > 80)
            {
                DSecureZero(acc.privateKey, sizeof(acc.privateKey));
                rep.Reject("EOPRET", "OP_RETURN text payload cannot exceed 80 bytes (standard relay limit)");
                return;
            }
            opData = DBuffer((DSizeT)tLen);
            if (tLen > 0 && opData.GetSize() == (DSizeT)tLen)
                DStdLib::memcpy(opData.GetBuf(), opRetText.GetStr(), (DSizeT)tLen);
        }
        if (recipCount >= DBTC_MAX_OUTPUTS - 1)
        {
            DSecureZero(acc.privateKey, sizeof(acc.privateKey));
            rep.Reject("EOUT", "Output count exceeds maximum limit");
            return;
        }
        DByte opScript[DBTC_MAX_SCRIPT_SIZE];
        DInt32 opScriptLen = 0;
        if (!DBtcAddress::BuildOpReturnScript(opData.GetBuf(), (DInt32)opData.GetSize(), opScript, &opScriptLen))
        {
            DSecureZero(acc.privateKey, sizeof(acc.privateKey));
            rep.Reject("EOPRET", "Failed to build OP_RETURN script");
            return;
        }
        recips[recipCount].address = "OP_RETURN";
        recips[recipCount].valueSats = 0ULL;
        DStdLib::memcpy(recips[recipCount].scriptPubKey, opScript, (DSizeT)opScriptLen);
        recips[recipCount].scriptPubKeyLen = opScriptLen;
        ++recipCount;
    }

    if (recipCount == 0)
    {
        DSecureZero(acc.privateKey, sizeof(acc.privateKey));
        rep.Reject("EOUT", "Specify at least one recipient address, OP_RETURN payload, or Runes parameters");
        return;
    }

    // 3. 构建选项 (v3 TRUC + P2A / RBF / nLockTime / 币控)
    DBtcBuildOptions opts;
    opts.spendKind = spendKind;
    opts.enableRbf = HAJson::Flag(a, "enableRbf", true);
    const DBool trucP2a = HAJson::Flag(a, "trucP2a", false);
    opts.txVersion = trucP2a ? 3u : 2u;
    opts.appendP2AAnchor = trucP2a;
    DUInt64 lockU = 0, feeRate = 0;
    if (!_ReadU64Field(a, "lockTime", 0ULL, lockU, NULL) || lockU > 0xFFFFFFFFULL)
    {
        DSecureZero(acc.privateKey, sizeof(acc.privateKey));
        rep.Reject("ELOCK", "nLockTime must be an integer in 0..4294967295");
        return;
    }
    opts.lockTime = (DUInt32)lockU;
    if (!_ReadU64Field(a, "feeRateSatVb", 0ULL, feeRate, NULL) || feeRate > 1000000ULL)
    {
        DSecureZero(acc.privateKey, sizeof(acc.privateKey));
        rep.Reject("EFEE", "Invalid BTC fee rate or exceeds safety cap (1000000 sat/vB)");
        return;
    }

    DBtcUtxo manualUtxos[DBTC_MAX_INPUTS];
    DUInt32 manualBranches[DBTC_MAX_INPUTS];
    DUInt32 manualIndices[DBTC_MAX_INPUTS];
    DBool manualHasSlots = false;
    DStdLib::memset(manualBranches, 0, sizeof(manualBranches));
    DStdLib::memset(manualIndices, 0, sizeof(manualIndices));
    DInt32 manualCount = 0;
    DStringA selUtxoSpec = HAJson::Str(a, "selectedUtxos");
    selUtxoSpec.Trim();
    if (!selUtxoSpec.IsEmpty())
    {
        manualCount = _ParseManualUtxoSpec(selUtxoSpec, manualUtxos, DBTC_MAX_INPUTS, manualBranches, manualIndices,
                                           &manualHasSlots);
        if (manualCount <= 0)
        {
            DSecureZero(acc.privateKey, sizeof(acc.privateKey));
            rep.Reject("EUTXO", "Manual coin-control UTXO format must be 64-hex_TxID:vout:sats per line");
            return;
        }
        opts.useExactInputs = true;
    }

    // 4. 若用户指定了手动 UTXO 且不需要广播（纯离线预览/打包前解剖），同步即时构建返回!
    if (manualCount > 0 && !broadcast)
    {
        DBtcSignedTx* stx = ::new (DNewNothrow) DBtcSignedTx();
        if (!stx)
        {
            DSecureZero(acc.privateKey, sizeof(acc.privateKey));
            rep.Reject("ENOMEM", "Out of memory");
            return;
        }
        const DUInt64 effFee = feeRate > 0 ? feeRate : 2ULL;
        const DBtcNetwork spNet = _BtcNetFromChainKey(chain.GetStr(), testnet);
        DBool ok = false;
        if (manualHasSlots)
        {
            DBtcInputSpendKind inKinds[DBTC_MAX_INPUTS];
            DByte inKeys[DBTC_MAX_INPUTS][DBTC_PRIVKEY_SIZE];
            DBool inIsTr[DBTC_MAX_INPUTS];
            DStdLib::memset(inKeys, 0, sizeof(inKeys));
            DBool keysOk = true;
            for (DInt32 k = 0; k < manualCount; ++k)
            {
                inKinds[k] = spendKind;
                inIsTr[k] = (spendKind == DBTC_SPEND_P2TR);
                DWeb3DerivedAccount slotAcc;
                if (!WBStore::DeriveBtcSlotByKind(walletId, spendKind, manualBranches[k], manualIndices[k], testnet,
                                                  slotAcc, NULL, NULL))
                {
                    keysOk = false;
                    break;
                }
                DStdLib::memcpy(inKeys[k], slotAcc.privateKey, DBTC_PRIVKEY_SIZE);
                DSecureZero(slotAcc.privateKey, sizeof(slotAcc.privateKey));
            }
            if (keysOk && !silentPayRecipient.IsEmpty())
            {
                DByte spKeys[DBTC_MAX_INPUTS][32];
                DStdLib::memset(spKeys, 0, sizeof(spKeys));
                for (DInt32 k = 0; k < manualCount; ++k)
                {
                    if (inIsTr[k])
                    {
                        // BIP-352 + BIP-86: Taproot 输入传给静默支付推导的必须是 Tweak 后的输出私钥 (inKeys 保持原内部私钥供 DBtcTx 签名)!
                        if (!DBtcTx::DeriveTaprootOutputKey(inKeys[k], spKeys[k], NULL, NULL))
                        {
                            keysOk = false;
                            stx->message = "BIP-86 Taproot key tweak failed";
                            break;
                        }
                    }
                    else
                    {
                        DStdLib::memcpy(spKeys[k], inKeys[k], 32);
                    }
                }
                DBtcSilentPaymentOutput spOut;
                DStringA spErr;
                if (keysOk &&
                    !DBtcPrivacy::CreateSilentPaymentOutput(spKeys, manualUtxos, inIsTr, manualCount,
                                                            silentPayRecipient.GetStr(), 0u, spNet, spOut, &spErr))
                {
                    keysOk = false;
                    stx->message = spErr;
                }
                else if (keysOk)
                {
                    recips[0].address = spOut.taprootAddress;
                    recips[0].valueSats = silentPayAmountSats;
                    recips[0].scriptPubKeyLen = 0;
                }
                DSecureZero(spKeys, sizeof(spKeys));
            }
            if (keysOk)
            {
                ok = DBtcTx::SelectCoinsAndBuildMultiKey(manualUtxos, inKinds, inKeys, manualCount, recips, recipCount,
                                                         effFee, changeAddr.GetStr(), opts, *stx);
            }
            DSecureZero(inKeys, sizeof(inKeys));
        }
        else
        {
            DBool spReady = true;
            if (!silentPayRecipient.IsEmpty())
            {
                DByte spKeys[DBTC_MAX_INPUTS][32];
                DBool spIsTr[DBTC_MAX_INPUTS];
                DStdLib::memset(spKeys, 0, sizeof(spKeys));
                DStdLib::memset(spIsTr, 0, sizeof(spIsTr));
                const DBool isTrSpend = (spendKind == DBTC_SPEND_P2TR);
                DByte effSk[32];
                DStdLib::memset(effSk, 0, sizeof(effSk));
                if (isTrSpend)
                {
                    if (!DBtcTx::DeriveTaprootOutputKey(acc.privateKey, effSk, NULL, NULL))
                    {
                        spReady = false;
                        stx->message = "BIP-86 Taproot key tweak failed";
                    }
                }
                else
                {
                    DStdLib::memcpy(effSk, acc.privateKey, 32);
                }
                if (spReady)
                {
                    for (DInt32 k = 0; k < manualCount; ++k)
                    {
                        DStdLib::memcpy(spKeys[k], effSk, 32);
                        spIsTr[k] = isTrSpend;
                    }
                }
                DSecureZero(effSk, sizeof(effSk));
                DBtcSilentPaymentOutput spOut;
                DStringA spErr;
                if (spReady)
                {
                    spReady =
                        DBtcPrivacy::CreateSilentPaymentOutput(spKeys, manualUtxos, spIsTr, manualCount,
                                                               silentPayRecipient.GetStr(), 0u, spNet, spOut, &spErr);
                    if (spReady)
                    {
                        recips[0].address = spOut.taprootAddress;
                        recips[0].valueSats = silentPayAmountSats;
                        recips[0].scriptPubKeyLen = 0;
                    }
                    else
                    {
                        stx->message = spErr;
                    }
                }
                DSecureZero(spKeys, sizeof(spKeys));
            }
            if (spReady)
            {
                ok = DBtcTx::SelectCoinsAndBuildEx(acc.privateKey, manualUtxos, manualCount, recips, recipCount, effFee,
                                                   changeAddr.GetStr(), opts, *stx);
            }
        }
        DSecureZero(acc.privateKey, sizeof(acc.privateKey));
        if (!ok)
        {
            DStringA m = stx->message;
            delete stx;
            rep.Reject("EBUILD", m.IsEmpty() ? "Failed to build BTC transaction" : m.GetStr());
            return;
        }
        DStringA out = _FormatSignedTxWithAnatomyJson(*stx, testnet, false, DStringA());
        delete stx;
        rep.Resolve(out.GetStr());
        return;
    }

    // 5. 否则派发到后台 RPC 线程自动拉取 UTXO / 费率 / 可选广播
    DStringA chainKey, rpcUrl, explorerPrefix, rpcErr;
    if (!_ResolveBtcRpcUrl(a, testnet, chainKey, rpcUrl, explorerPrefix, rpcErr))
    {
        DSecureZero(acc.privateKey, sizeof(acc.privateKey));
        rep.Reject("ESCHEME", rpcErr.GetStr());
        return;
    }
    WBRpcJob* job = ::new (DNewNothrow) WBRpcJob();
    if (!job)
    {
        DSecureZero(acc.privateKey, sizeof(acc.privateKey));
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    job->op = WB_RPC_BTC_ADV_TX;
    job->rep = rep;
    job->family = DWEB3_FAMILY_BTC;
    job->chainKey = chainKey;
    job->explorerPrefix = explorerPrefix;
    job->walletId = walletId;
    job->advanceBtcChangeOnSuccess = advanceChange;
    job->address = acc.address;
    DStdLib::memcpy(job->req.privateKey, acc.privateKey, 32);
    DSecureZero(acc.privateKey, sizeof(acc.privateKey));
    job->btcBuildOpts = opts;
    job->btcManualHasSlots = manualHasSlots;
    job->btcManualUtxoCount = manualCount;
    for (DInt32 i = 0; i < manualCount; ++i)
    {
        job->btcManualUtxos[i] = manualUtxos[i];
        job->btcManualBranches[i] = manualBranches[i];
        job->btcManualIndices[i] = manualIndices[i];
    }
    job->btcAdvRecipCount = recipCount;
    for (DInt32 i = 0; i < recipCount; ++i)
        job->btcAdvRecips[i] = recips[i];
    job->btcSilentPaymentTo = silentPayRecipient;
    job->btcSilentPaymentAmountSats = silentPayAmountSats;
    job->btcChangeAddr = changeAddr;
    job->btcFeeRate = feeRate;
    job->btcShouldBroadcast = broadcast;
    job->btcAllowSelfSigned = HAJson::Flag(a, "allowSelfSigned", false);
    job->rpcUrl = rpcUrl;
    job->apiKey = HAJson::Str(a, "apiKey");
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Web3 network task queue is full or worker thread unavailable");
    }
}

static DVoid _OnBtcRbfBump(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA txid = HAJson::Str(a, "txid");
    txid.Trim();
    DByte dummy[32];
    if (txid.GetDataLength() != 64 || !DBtcTx::TxidFromHex(txid.GetStr(), dummy))
    {
        rep.Reject("ETXID", "Provide the 64-hex TxID of the original transaction to replace via RBF");
        return;
    }
    DStringA chain = HAJson::Str(a, "chain");
    const DBool testnet =
        DBtcAddress::IsTestNetwork(_BtcNetFromChainKey(chain.GetStr(), HAJson::Flag(a, "testnet", false)));
    const DBtcInputSpendKind spendKind =
        _ParseBtcSpendKind(HAJson::Str(a, "addrKind").GetStr(), HAJson::Flag(a, "btcTaproot", false));
    DUInt64 newFeeRate = 0;
    if (!_ReadU64Field(a, "newFeeRateSatVb", 0ULL, newFeeRate, NULL) || newFeeRate == 0ULL || newFeeRate > 1000000ULL)
    {
        rep.Reject("EFEE", "Enter a new target fee rate within 1..1000000 sat/vB");
        return;
    }

    WBWallet w;
    if (walletId.IsEmpty() || !WBStore::GetById(walletId, &w) || w.btcIsMultisig || w.btcIsWatchOnly ||
        w.btcIsMiniscript)
    {
        rep.Reject("EWALLET", "Please select a single-sig BTC wallet first");
        return;
    }
    const DUInt32 spendBranch = (DUInt32)(HAJson::Int(a, "branch", 0) == 1 ? 1 : 0);
    const DInt32 defIdx = (spendBranch == 1u) ? (w.btcChangeIndex > 0 ? w.btcChangeIndex - 1 : 0)
                                              : (w.btcReceiveIndex >= 0 ? w.btcReceiveIndex : 0);
    const DInt64 rawSlot = HAJson::Int(a, "slotIndex", defIdx);
    const DUInt32 spendIndex = (DUInt32)(rawSlot >= 0 ? rawSlot : 0);
    const DBtcNetwork rbfNet = _BtcNetFromChainKey(chain.GetStr(), HAJson::Flag(a, "testnet", false));
    DWeb3DerivedAccount acc;
    DStringA drvErr;
    if (!WBStore::DeriveBtcSlotNet(walletId, spendKind, spendBranch, spendIndex, rbfNet, acc, NULL, &drvErr))
    {
        rep.Reject("EKEY", drvErr.IsEmpty() ? "Failed to derive signing private key" : drvErr.GetStr());
        return;
    }

    DStringA chainKey, rpcUrl, explorerPrefix, rpcErr;
    if (!_ResolveBtcRpcUrl(a, testnet, chainKey, rpcUrl, explorerPrefix, rpcErr))
    {
        DSecureZero(acc.privateKey, sizeof(acc.privateKey));
        rep.Reject("ESCHEME", rpcErr.GetStr());
        return;
    }
    WBRpcJob* job = ::new (DNewNothrow) WBRpcJob();
    if (!job)
    {
        DSecureZero(acc.privateKey, sizeof(acc.privateKey));
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    job->op = WB_RPC_BTC_RBF_BUMP;
    job->rep = rep;
    job->family = DWEB3_FAMILY_BTC;
    job->chainKey = chainKey;
    job->explorerPrefix = explorerPrefix;
    job->walletId = walletId;
    job->txid = txid;
    job->address = acc.address;
    DStdLib::memcpy(job->req.privateKey, acc.privateKey, 32);
    DSecureZero(acc.privateKey, sizeof(acc.privateKey));
    job->btcBuildOpts.spendKind = spendKind;
    job->btcFeeRate = newFeeRate;
    job->btcRbfCancel = HAJson::Flag(a, "cancelToSelf", false);
    job->btcShouldBroadcast = HAJson::Flag(a, "broadcast", false);
    job->btcAllowSelfSigned = HAJson::Flag(a, "allowSelfSigned", false);
    job->btcChangeAddr = HAJson::Str(a, "changeAddr");
    job->btcChangeAddr.Trim();
    job->rpcUrl = rpcUrl;
    job->apiKey = HAJson::Str(a, "apiKey");
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Web3 network task queue is full or worker thread unavailable");
    }
}

static DVoid _OnBtcCpfpAccelerate(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA parentTxid = HAJson::Str(a, "parentTxid");
    parentTxid.Trim();
    DByte dummy[32];
    if (parentTxid.GetDataLength() != 64 || !DBtcTx::TxidFromHex(parentTxid.GetStr(), dummy))
    {
        rep.Reject("ETXID", "Provide the 64-hex TxID of the unconfirmed parent transaction");
        return;
    }
    DUInt64 voutU = 0, valSats = 0, pVSize = 0, pFee = 0, targetRate = 0;
    if (!_ReadU64Field(a, "parentVout", 0ULL, voutU, NULL) || voutU > 0xFFFFFFFFULL ||
        !_ReadU64Field(a, "parentValueSats", 0ULL, valSats, NULL) || valSats < DBTC_DUST_THRESHOLD_SATS ||
        !_ReadU64Field(a, "targetPackageFeeRateSatVb", 10ULL, targetRate, NULL) || targetRate == 0ULL ||
        targetRate > 1000000ULL || !_ReadU64Field(a, "parentVSize", 0ULL, pVSize, NULL) || pVSize > 0xFFFFFFFFULL ||
        !_ReadU64Field(a, "parentFeeSats", 0ULL, pFee, NULL))
    {
        rep.Reject("ECPFP", "Invalid CPFP parameters or fee rate out of range (1..1000000 sat/vB)");
        return;
    }

    DStringA chain = HAJson::Str(a, "chain");
    const DBool testnet =
        DBtcAddress::IsTestNetwork(_BtcNetFromChainKey(chain.GetStr(), HAJson::Flag(a, "testnet", false)));
    const DBtcInputSpendKind spendKind =
        _ParseBtcSpendKind(HAJson::Str(a, "addrKind").GetStr(), HAJson::Flag(a, "btcTaproot", false));

    WBWallet w;
    if (walletId.IsEmpty() || !WBStore::GetById(walletId, &w) || w.btcIsMultisig || w.btcIsWatchOnly ||
        w.btcIsMiniscript)
    {
        rep.Reject("EWALLET", "Please select a single-sig BTC wallet first");
        return;
    }
    const DUInt32 spendBranch = (DUInt32)(HAJson::Int(a, "branch", 0) == 1 ? 1 : 0);
    const DInt32 defIdx = (spendBranch == 1u) ? (w.btcChangeIndex > 0 ? w.btcChangeIndex - 1 : 0)
                                              : (w.btcReceiveIndex >= 0 ? w.btcReceiveIndex : 0);
    const DInt64 rawSlot = HAJson::Int(a, "slotIndex", defIdx);
    const DUInt32 spendIndex = (DUInt32)(rawSlot >= 0 ? rawSlot : 0);
    const DBtcNetwork cpfpNet = _BtcNetFromChainKey(chain.GetStr(), HAJson::Flag(a, "testnet", false));
    DWeb3DerivedAccount acc;
    DStringA drvErr;
    if (!WBStore::DeriveBtcSlotNet(walletId, spendKind, spendBranch, spendIndex, cpfpNet, acc, NULL, &drvErr))
    {
        rep.Reject("EKEY", drvErr.IsEmpty() ? "Failed to derive signing private key" : drvErr.GetStr());
        return;
    }

    DStringA chainKey, rpcUrl, explorerPrefix, rpcErr;
    if (!_ResolveBtcRpcUrl(a, testnet, chainKey, rpcUrl, explorerPrefix, rpcErr))
    {
        DSecureZero(acc.privateKey, sizeof(acc.privateKey));
        rep.Reject("ESCHEME", rpcErr.GetStr());
        return;
    }
    WBRpcJob* job = ::new (DNewNothrow) WBRpcJob();
    if (!job)
    {
        DSecureZero(acc.privateKey, sizeof(acc.privateKey));
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    job->op = WB_RPC_BTC_CPFP;
    job->rep = rep;
    job->family = DWEB3_FAMILY_BTC;
    job->chainKey = chainKey;
    job->explorerPrefix = explorerPrefix;
    job->walletId = walletId;
    job->txid = parentTxid;
    job->address = acc.address;
    DStdLib::memcpy(job->req.privateKey, acc.privateKey, 32);
    DSecureZero(acc.privateKey, sizeof(acc.privateKey));
    job->btcBuildOpts.spendKind = spendKind;
    job->btcParentVout = (DUInt32)voutU;
    job->btcParentValSats = valSats;
    job->btcParentVSize = (DUInt32)pVSize;
    job->btcParentFeeSats = pFee;
    job->btcFeeRate = targetRate;
    job->btcShouldBroadcast = HAJson::Flag(a, "broadcast", false);
    job->btcAllowSelfSigned = HAJson::Flag(a, "allowSelfSigned", false);
    job->btcChangeAddr = HAJson::Str(a, "sweepToAddress");
    job->btcChangeAddr.Trim();
    job->rpcUrl = rpcUrl;
    job->apiKey = HAJson::Str(a, "apiKey");
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Web3 network task queue is full or worker thread unavailable");
    }
}

static DVoid _OnBtcUtxoFreeze(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA outpoint = HAJson::Str(a, "outpoint");
    outpoint.Trim();
    const DBool frozen = HAJson::Flag(a, "frozen", true);
    DStringA reason = HAJson::Str(a, "reason");
    reason.Trim();
    if (outpoint.IsEmpty() || !WBStore::SetUtxoFrozen(outpoint.GetStr(), frozen, reason.GetStr()))
    {
        rep.Reject("EFREEZE", "Failed to update UTXO freeze status (outpoint must be txid:vout)");
        return;
    }
    DStringA out("{\"ok\":true,\"outpoint\":\"");
    out.Append(HAJson::Esc(outpoint));
    out.Append("\",\"frozen\":");
    out.Append(HAJson::Bool(WBStore::IsUtxoFrozen(outpoint.GetStr())));
    out.Append(",\"frozenCount\":");
    out.Append(HAJson::Num(WBStore::FrozenUtxoCount()));
    out.Append("}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcBroadcastRawHex(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA rawHex = HAJson::Str(a, "rawTxHex");
    rawHex.Trim();
    if (rawHex.GetDataLength() < 120)
    {
        rep.Reject("ERAW", "Invalid raw transaction hex length");
        return;
    }
    DStringA chain = HAJson::Str(a, "chain");
    const DBool testnet =
        DBtcAddress::IsTestNetwork(_BtcNetFromChainKey(chain.GetStr(), HAJson::Flag(a, "testnet", false)));
    DStringA chainKey, rpcUrl, explorerPrefix, rpcErr;
    if (!_ResolveBtcRpcUrl(a, testnet, chainKey, rpcUrl, explorerPrefix, rpcErr))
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
    job->op = WB_RPC_BTC_RAW_BROADCAST;
    job->rep = rep;
    job->family = DWEB3_FAMILY_BTC;
    job->chainKey = chainKey;
    job->explorerPrefix = explorerPrefix;
    job->address = HAJson::Str(a, "fromAddress");
    job->btcRawTxHex = rawHex;
    job->btcAllowSelfSigned = HAJson::Flag(a, "allowSelfSigned", false);
    job->rpcUrl = rpcUrl;
    job->apiKey = HAJson::Str(a, "apiKey");
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Web3 network task queue is full or worker thread unavailable");
    }
}


static DVoid _OnBtcWifInspect(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    DStringA wif = HAJson::Str(a, "wif");
    wif.Trim();
    DStringA bip38Pass = HAJson::Str(a, "bip38Passphrase");
    if (bip38Pass.IsEmpty()) bip38Pass = HAJson::Str(a, "passphrase");
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBool testnet = HAJson::Flag(a, "testnet", false);
    const DBtcNetwork net = _BtcNetFromChainKey(chainStr.GetStr(), testnet);

    DBool isBip38 = DBtcTools::IsBip38EncryptedKey(wif.GetStr());
    DBtcWifInfo info;
    DBool ok = false;
    if (isBip38)
    {
        if (bip38Pass.IsEmpty())
        {
            wif.Zero();
            wif.Empty();
            rep.Resolve("{\"ok\":true,\"isBip38\":true,\"needsPassphrase\":true}");
            return;
        }
        DStringA decErr;
        ok = DBtcTools::DecryptBip38(wif.GetStr(), bip38Pass.GetStr(), net, info, NULL, &decErr);
        bip38Pass.Zero();
        bip38Pass.Empty();
        wif.Zero();
        wif.Empty();
        if (!ok)
        {
            rep.Reject("EBIP38", decErr.IsEmpty() ? "Incorrect BIP-38 paper wallet passphrase or checksum failure" : decErr.GetStr());
            return;
        }
    }
    else
    {
        bip38Pass.Zero();
        bip38Pass.Empty();
        ok = DBtcTools::InspectWifKey(wif.GetStr(), net, info, NULL);
        wif.Zero();
        wif.Empty();
    }
    if (!ok)
    {
        rep.Reject("EWIF", info.message.IsEmpty() ? "Invalid WIF / BIP-38 private key format" : info.message.GetStr());
        return;
    }
    DStringA out("{\"ok\":true,\"isBip38\":");
    out.Append(HAJson::Bool(isBip38));
    out.Append(",\"needsPassphrase\":false,\"isTestnet\":");
    out.Append(HAJson::Bool(info.isTestnet));
    out.Append(",\"compressed\":");
    out.Append(HAJson::Bool(info.compressed));
    out.Append(",\"p2wpkh\":\"");
    out.Append(HAJson::Esc(info.p2wpkhAddress));
    out.Append("\",\"p2tr\":\"");
    out.Append(HAJson::Esc(info.p2trAddress));
    out.Append("\",\"p2shP2wpkh\":\"");
    out.Append(HAJson::Esc(info.p2shP2wpkhAddress));
    out.Append("\",\"p2pkh\":\"");
    out.Append(HAJson::Esc(info.p2pkhAddress));
    out.Append("\"}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcWifSweep(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA wif = HAJson::Str(a, "wif");
    wif.Trim();
    DStringA bip38Pass = HAJson::Str(a, "bip38Passphrase");
    if (bip38Pass.IsEmpty()) bip38Pass = HAJson::Str(a, "passphrase");
    DStringA targetAddr = HAJson::Str(a, "targetAddress");
    targetAddr.Trim();
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBool testnet = HAJson::Flag(a, "testnet", false);
    const DBtcNetwork net = _BtcNetFromChainKey(chainStr.GetStr(), testnet);
    DBtcAddrInfo targetAi;
    const DBool isBech32Target = (targetAi.type == DBTC_ADDR_P2WPKH || targetAi.type == DBTC_ADDR_P2WSH ||
                                  targetAi.type == DBTC_ADDR_P2TR || targetAi.type == DBTC_ADDR_P2A);
    (void)isBech32Target;
    if (!DBtcAddress::ParseAddress(targetAddr.GetStr(), targetAi) ||
        targetAi.isTestnet != DBtcAddress::IsTestNetwork(net) ||
        (net != DBTC_NET_REGTEST && targetAi.isRegtest) ||
        (net == DBTC_NET_REGTEST && !targetAi.isRegtest &&
         (targetAi.type == DBTC_ADDR_P2WPKH || targetAi.type == DBTC_ADDR_P2WSH ||
          targetAi.type == DBTC_ADDR_P2TR || targetAi.type == DBTC_ADDR_P2A)))
    {
        wif.Zero();
        bip38Pass.Zero();
        rep.Reject("EADDR", "Destination address is invalid or does not match the active Bitcoin network");
        return;
    }
    if (DBtcTools::IsBip38EncryptedKey(wif.GetStr()))
    {
        DByte sk32[32];
        DBtcWifInfo b38Info;
        DStringA decErr;
        const DBool decOk = DBtcTools::DecryptBip38(wif.GetStr(), bip38Pass.GetStr(), net, b38Info, sk32, &decErr);
        bip38Pass.Zero();
        bip38Pass.Empty();
        wif.Zero();
        wif.Empty();
        if (!decOk)
        {
            DSecureZero(sk32, sizeof(sk32));
            rep.Reject("EBIP38", decErr.IsEmpty() ? "Incorrect BIP-38 paper wallet passphrase or checksum failure" : decErr.GetStr());
            return;
        }
        wif = DBtcTools::EncodeWif(sk32, b38Info.compressed, DBtcAddress::IsTestNetwork(net));
        DSecureZero(sk32, sizeof(sk32));
    }
    else
    {
        bip38Pass.Zero();
        bip38Pass.Empty();
    }
    DStringA chainKey, rpcUrl, explorerPrefix, rpcErr;
    if (!_ResolveBtcRpcUrl(a, DBtcAddress::IsTestNetwork(net), chainKey, rpcUrl, explorerPrefix, rpcErr))
    {
        wif.Zero();
        rep.Reject("ESCHEME", rpcErr.GetStr());
        return;
    }
    WBRpcJob* job = ::new (DNewNothrow) WBRpcJob();
    if (!job)
    {
        wif.Zero();
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    job->op = WB_RPC_BTC_WIF_SWEEP;
    job->rep = rep;
    job->family = DWEB3_FAMILY_BTC;
    job->chainKey = chainKey;
    job->explorerPrefix = explorerPrefix;
    job->rpcUrl = rpcUrl;
    job->apiKey = HAJson::Str(a, "apiKey");
    job->btcNet = net;
    job->btcWifSecret = wif;
    wif.Zero();
    job->btcChangeAddr = targetAddr;
    if (!_ReadU64Field(a, "feeRateSatVb", 0ULL, job->btcFeeRate, NULL) || job->btcFeeRate > 1000000ULL)
    {
        delete job;
        rep.Reject("EFEE", "Invalid WIF sweep fee rate or exceeds safety cap (1000000 sat/vB)");
        return;
    }
    job->btcShouldBroadcast = HAJson::Flag(a, "broadcast", false);
    job->btcAllowSelfSigned = HAJson::Flag(a, "allowSelfSigned", false);
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Web3 network task queue is full or worker thread unavailable");
    }
}


static DVoid _OnBtcBip38Encrypt(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA pass = HAJson::Str(a, "passphrase");
    const DUInt32 branch = (DUInt32)(HAJson::Int(a, "branch", 0) == 1 ? 1 : 0);
    const DUInt32 idx = (DUInt32)(HAJson::Int(a, "slotIndex", 0) >= 0 ? HAJson::Int(a, "slotIndex", 0) : 0);
    const DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork net = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));
    const DStringA kindStr = HAJson::Str(a, "addrKind");
    const DBtcInputSpendKind kind = _ParseBtcSpendKind(kindStr.GetStr(), HAJson::Flag(a, "btcTaproot", false));

    if (pass.GetDataLength() < 4)
    {
        pass.Zero();
        rep.Reject("EPASS", "BIP-38 encryption passphrase must be at least 4 characters");
        return;
    }

    DWeb3DerivedAccount acc;
    DBool isHd = false;
    DStringA err;
    if (!WBStore::DeriveBtcSlotNet(walletId, kind, branch, idx, net, acc, &isHd, &err))
    {
        DSecureZero(acc.privateKey, sizeof(acc.privateKey));
        pass.Zero();
        rep.Reject("EBIP38",
                   err.IsEmpty() ? "Failed to derive private key for this address slot (watch-only and multisig wallets cannot export single private keys)" : err.GetStr());
        return;
    }
    DStringA enc6p;
    const DBool ok = DBtcTools::EncryptBip38(acc.privateKey, true, pass.GetStr(), enc6p, &err);
    DSecureZero(acc.privateKey, sizeof(acc.privateKey));
    pass.Zero();
    pass.Empty();
    if (!ok)
    {
        enc6p.Zero();
        rep.Reject("EBIP38", err.IsEmpty() ? "BIP-38 encryption failed" : err.GetStr());
        return;
    }
    DStringA esc6p = HAJson::Esc(enc6p);
    enc6p.Zero();
    enc6p.Empty();
    DStringA out("{\"ok\":true,\"bip38\":\"");
    out.Append(esc6p);
    out.Append("\",\"address\":\"");
    out.Append(HAJson::Esc(acc.address));
    out.Append("\",\"path\":\"");
    out.Append(HAJson::Esc(acc.derivationPath));
    out.Append("\"}");
    esc6p.Zero();
    esc6p.Empty();
    rep.ResolveSensitive(out.GetStr());
    out.Zero();
    out.Empty();
}


namespace WBBridgeDetail
{

DVoid BindTxHandlers(DWebView* web)
{
    web->Bind("web3.signOffline", _OnSignOffline, NULL);
    web->Bind("web3.sendOnline", _OnSendOnline, NULL);
    web->Bind("web3.simulate", _OnSimulate, NULL);
    web->Bind("web3.receipt", _OnReceipt, NULL);
    web->Bind("btc.networkInfo", _OnBtcNetworkInfo, NULL);
    web->Bind("btc.multiOutSign", _OnBtcMultiOutSign, NULL);
    web->Bind("btc.multiOutSend", _OnBtcMultiOutSend, NULL);
    web->Bind("btc.decodeRawTx", _OnBtcDecodeRawTx, NULL);
    web->Bind("btc.inspectTx", _OnBtcInspectTx, NULL);
    web->Bind("btc.advancedBuildTx", _OnBtcAdvancedBuildTx, NULL);
    web->Bind("btc.rbfBump", _OnBtcRbfBump, NULL);
    web->Bind("btc.cpfpAccelerate", _OnBtcCpfpAccelerate, NULL);
    web->Bind("btc.utxoFreeze", _OnBtcUtxoFreeze, NULL);
    web->Bind("btc.broadcastRawHex", _OnBtcBroadcastRawHex, NULL);
    web->Bind("btc.wifInspect", _OnBtcWifInspect, NULL);
    web->Bind("btc.wifSweep", _OnBtcWifSweep, NULL);
    web->Bind("btc.bip38Encrypt", _OnBtcBip38Encrypt, NULL);
}

}  // namespace WBBridgeDetail
