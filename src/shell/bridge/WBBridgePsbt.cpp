//
//  WBBridgePsbt.cpp -- HD slots, BIP-48 multisig, watch-only, PSBT v0/v2, BBQr/BC-UR QR transport & USB HWI RPCs
//
#include "shell/bridge/WBBridgeInternal.h"

using namespace WBBridgeDetail;

static DVoid _OnBtcHdSlots(DCStr args, DWebReply rep, DVoid*)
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
    const DBool taproot = HAJson::Flag(a, "taproot", false);
    DStringA addrKindStr = HAJson::Str(a, "addrKind");
    const DBtcInputSpendKind spendKind = _ParseBtcSpendKind(addrKindStr.GetStr(), taproot);
    WBWallet w;
    if (walletId.IsEmpty() || !WBStore::GetById(walletId, &w))
    {
        rep.Reject("EWALLET", "BTC wallet not found");
        return;
    }

    const DInt32 baseIdx = (w.btcIsMultisig || w.btcIsWatchOnly) ? 0 : (w.accountIndex >= 0 ? w.accountIndex : 0);
    DInt32 maxRecv = w.btcReceiveIndex >= baseIdx ? w.btcReceiveIndex : baseIdx;
    if (maxRecv - baseIdx > 20) maxRecv = baseIdx + 20;
    DInt32 maxChg = w.btcChangeIndex >= 0 ? w.btcChangeIndex : 0;
    if (maxChg > 20) maxChg = 20;

    DBool isHd = false;
    DStringA out("{\"walletId\":\"");
    out.Append(HAJson::Esc(walletId));
    out.Append("\",\"isMultisig\":");
    out.Append(HAJson::Bool(w.btcIsMultisig));
    out.Append(",\"isWatchOnly\":");
    out.Append(HAJson::Bool(w.btcIsWatchOnly));
    out.Append(",\"addrKind\":\"");
    out.Append(spendKind == DBTC_SPEND_P2TR ? "taproot"
                                            : (spendKind == DBTC_SPEND_P2PKH_LEGACY
                                                   ? "legacy"
                                                   : (spendKind == DBTC_SPEND_P2SH_P2WPKH ? "nested" : "segwit")));
    out.Append("\",\"receiveIndex\":");
    out.Append(HAJson::Num(w.btcReceiveIndex));
    out.Append(",\"changeIndex\":");
    out.Append(HAJson::Num(w.btcChangeIndex));
    out.Append(",\"autoRotateChange\":");
    out.Append(HAJson::Bool(w.btcAutoRotateChange));

    DStringA recvJson("[");
    DBool firstR = true;
    for (DInt32 idx = baseIdx; idx <= maxRecv; ++idx)
    {
        DStringA slotPath, slotAddr;
        DBool hdFlag = false;
        if (w.btcIsMultisig)
        {
            DBtcMultisigAddress ma;
            if (!WBStore::DeriveBtcMultisigSlot(walletId, 0u, (DUInt32)idx, ma, NULL)) break;
            hdFlag = true;
            isHd = true;
            DChar pbuf[48];
            DStdLib::snprintf(pbuf, (DInt32)sizeof(pbuf), "wsh(%d-of-%d)/0/%d", w.btcMultisigM, w.btcMultisigN, idx);
            slotPath = pbuf;
            slotAddr = ma.address;
        }
        else
        {
            DWeb3DerivedAccount acc;
            if (!WBStore::DeriveBtcSlotNet(walletId, spendKind, 0u, (DUInt32)idx, btcNet, acc, &hdFlag, NULL)) break;
            if (hdFlag) isHd = true;
            DSecureZero(acc.privateKey, sizeof(acc.privateKey));
            slotPath = acc.derivationPath;
            slotAddr = acc.address;
        }
        if (!firstR) recvJson.Append(",");
        firstR = false;
        recvJson.Append("{\"branch\":0,\"index\":");
        recvJson.Append(HAJson::Num(idx));
        recvJson.Append(",\"path\":\"");
        recvJson.Append(HAJson::Esc(slotPath));
        recvJson.Append("\",\"address\":\"");
        recvJson.Append(HAJson::Esc(slotAddr));
        recvJson.Append("\"}");
        if (!hdFlag) break;
    }
    recvJson.Append("]");

    DStringA chgJson("[");
    if (isHd)
    {
        DBool firstC = true;
        for (DInt32 idx = 0; idx <= maxChg; ++idx)
        {
            DStringA slotPath, slotAddr;
            if (w.btcIsMultisig)
            {
                DBtcMultisigAddress ma;
                if (!WBStore::DeriveBtcMultisigSlot(walletId, 1u, (DUInt32)idx, ma, NULL)) break;
                DChar pbuf[48];
                DStdLib::snprintf(pbuf, (DInt32)sizeof(pbuf), "wsh(%d-of-%d)/1/%d", w.btcMultisigM, w.btcMultisigN,
                                  idx);
                slotPath = pbuf;
                slotAddr = ma.address;
            }
            else
            {
                DWeb3DerivedAccount acc;
                if (!WBStore::DeriveBtcSlotNet(walletId, spendKind, 1u, (DUInt32)idx, btcNet, acc, NULL, NULL)) break;
                DSecureZero(acc.privateKey, sizeof(acc.privateKey));
                slotPath = acc.derivationPath;
                slotAddr = acc.address;
            }
            if (!firstC) chgJson.Append(",");
            firstC = false;
            chgJson.Append("{\"branch\":1,\"index\":");
            chgJson.Append(HAJson::Num(idx));
            chgJson.Append(",\"path\":\"");
            chgJson.Append(HAJson::Esc(slotPath));
            chgJson.Append("\",\"address\":\"");
            chgJson.Append(HAJson::Esc(slotAddr));
            chgJson.Append("\"}");
        }
    }
    chgJson.Append("]");

    out.Append(",\"isHd\":");
    out.Append(HAJson::Bool(isHd));
    out.Append(",\"receiveSlots\":");
    out.Append(recvJson);
    out.Append(",\"changeSlots\":");
    out.Append(chgJson);
    out.Append("}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcHdNextReceive(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DStringA walletId = HAJson::Str(args ? args : "", "walletId");
    DInt32 newIdx = 0;
    if (walletId.IsEmpty() || !WBStore::AdvanceBtcReceiveIndex(walletId, &newIdx))
    {
        rep.Reject("EHD", "Failed to advance BTC HD receive index");
        return;
    }
    DStringA out("{\"receiveIndex\":");
    out.Append(HAJson::Num(newIdx));
    out.Append("}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcHdSetAutoChange(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    const DBool enabled = HAJson::Flag(a, "enabled", true);
    if (walletId.IsEmpty() || !WBStore::SetBtcAutoRotateChange(walletId, enabled))
    {
        rep.Reject("EHD", "Failed to save auto-rotate change setting");
        return;
    }
    DStringA out("{\"autoRotateChange\":");
    out.Append(HAJson::Bool(enabled));
    out.Append("}");
    rep.Resolve(out.GetStr());
}


static DBool _ParsePolicyFromArgs(DCStr a, DBtcMultisigPolicy& outPol, DStringA* errOut)
{
    outPol = DBtcMultisigPolicy();
    DStringA desc = HAJson::Str(a, "descriptor");
    desc.Trim();
    if (!desc.IsEmpty())
    {
        return DBtcMultisig::ParseDescriptor(desc.GetStr(), outPol, errOut);
    }

    const DInt32 threshold = (DInt32)HAJson::Int(a, "threshold", 2);
    const DBool testnet = HAJson::Flag(a, "testnet", false);
    DStringA keysRaw = HAJson::Str(a, "cosignerKeys");
    outPol.threshold = threshold;
    outPol.isTestnet = testnet;
    outPol.total = 0;

    DCStr p = keysRaw.GetStr();
    while (*p != 0)
    {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ',' || *p == ';')
            ++p;
        if (*p == 0) break;
        DCStr start = p;
        while (*p != 0 && *p != '\r' && *p != '\n' && *p != ',' && *p != ';')
            ++p;
        DStringA line(start, (DInt32)(p - start));
        line.Trim();
        if (line.IsEmpty()) continue;
        if (outPol.total >= DBTC_MULTISIG_MAX_COSIGNERS)
        {
            if (errOut) *errOut = "Cosigner count exceeds maximum limit of 15";
            return false;
        }
        DBtcCosigner cs;
        if (!DBtcMultisig::ParseCosignerKey(line.GetStr(), cs, errOut)) return false;
        outPol.cosigners[outPol.total++] = cs;
    }
    return DBtcMultisig::ValidatePolicy(outPol, errOut);
}

static DVoid _OnBtcExportXpub(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA draftId = HAJson::Str(a, "draftId");
    const DBool testnet = HAJson::Flag(a, "testnet", false);
    const DInt32 accountIndex = (DInt32)HAJson::Int(a, "accountIndex", 0);
    DStringA passphrase = HAJson::Str(a, "passphrase");

    DBtcCosigner cs;
    DStringA zpub, err;
    DBool ok = false;
    if (!draftId.IsEmpty())
    {
        ok = WBStore::ExportDraftBtcXpub(draftId, accountIndex, passphrase.GetStr(), testnet, cs, &zpub, &err);
    }
    else if (!walletId.IsEmpty())
    {
        ok = WBStore::ExportWalletBtcXpub(walletId, testnet, cs, &zpub, &err);
    }
    else
    {
        err = "Please specify walletId or draftId";
    }
    passphrase.Zero();
    passphrase.Empty();
    if (!ok)
    {
        rep.Reject("EXPUB", err.IsEmpty() ? "Failed to export BIP-48 extended public key" : err.GetStr());
        return;
    }

    DStringA out("{\"fingerprint\":\"");
    out.Append(HAJson::Esc(DBtcMultisig::FingerprintToHex(cs.masterFp)));
    out.Append("\",\"originPath\":\"");
    out.Append(HAJson::Esc(cs.originPath));
    out.Append("\",\"xpub\":\"");
    out.Append(HAJson::Esc(cs.xpub));
    out.Append("\",\"zpub\":\"");
    out.Append(HAJson::Esc(zpub));
    out.Append("\",\"keyExpr\":\"");
    out.Append(HAJson::Esc(DBtcMultisig::FormatCosignerKeyExpr(cs, false)));
    out.Append("\",\"isTestnet\":");
    out.Append(HAJson::Bool(cs.isTestnet));
    out.Append("}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcMultisigPreview(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DBtcMultisigPolicy pol;
    DStringA err;
    if (!_ParsePolicyFromArgs(a, pol, &err))
    {
        rep.Reject("EMULTISIG", err.IsEmpty() ? "Invalid multisig policy parameters" : err.GetStr());
        return;
    }
    DBtcMultisigAddress recv0, chg0;
    if (!DBtcMultisig::DeriveAddress(pol, 0u, 0u, recv0, &err) || !DBtcMultisig::DeriveAddress(pol, 1u, 0u, chg0, &err))
    {
        rep.Reject("EMULTISIG", err.IsEmpty() ? "Failed to derive P2WSH multisig address" : err.GetStr());
        return;
    }
    const DStringA desc = DBtcMultisig::FormatDescriptor(pol, true);

    DStringA out("{\"ok\":true,\"threshold\":");
    out.Append(HAJson::Num(pol.threshold));
    out.Append(",\"total\":");
    out.Append(HAJson::Num(pol.total));
    out.Append(",\"isTestnet\":");
    out.Append(HAJson::Bool(pol.isTestnet));
    out.Append(",\"descriptor\":\"");
    out.Append(HAJson::Esc(desc));
    out.Append("\",\"firstAddress\":\"");
    out.Append(HAJson::Esc(recv0.address));
    out.Append("\",\"changeAddress\":\"");
    out.Append(HAJson::Esc(chg0.address));
    out.Append("\",\"cosigners\":[");
    for (DInt32 i = 0; i < pol.total; ++i)
    {
        if (i > 0) out.Append(",");
        out.Append("{\"fingerprint\":\"");
        out.Append(HAJson::Esc(pol.cosigners[i].hasMasterFp ? DBtcMultisig::FingerprintToHex(pol.cosigners[i].masterFp)
                                                            : DStringA()));
        out.Append("\",\"originPath\":\"");
        out.Append(HAJson::Esc(pol.cosigners[i].originPath));
        out.Append("\",\"xpub\":\"");
        out.Append(HAJson::Esc(pol.cosigners[i].xpub));
        out.Append("\"}");
    }
    out.Append("]}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcMultisigCreate(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA name = HAJson::Str(a, "name");
    name.Trim();
    DStringA localSignerId = HAJson::Str(a, "localSignerWalletId");
    DStringA draftId = HAJson::Str(a, "draftId");
    const DInt32 accountIndex = (DInt32)HAJson::Int(a, "accountIndex", 0);
    DStringA passphrase = HAJson::Str(a, "passphrase");

    DBtcMultisigPolicy pol;
    DStringA err;
    if (!_ParsePolicyFromArgs(a, pol, &err))
    {
        passphrase.Zero();
        rep.Reject("EMULTISIG", err.IsEmpty() ? "Invalid multisig policy" : err.GetStr());
        return;
    }
    const DStringA canonDesc = DBtcMultisig::FormatDescriptor(pol, true);

    DInt32 verifyPos[kWBMnemonicQuizCount] = { 0, 0, 0 };
    DStringA verifyWords[kWBMnemonicQuizCount];
    DInt32 verifyCnt = 0;
    if (!draftId.IsEmpty())
    {
        verifyPos[0] = (DInt32)HAJson::Int(a, "verifyPos0", 0);
        verifyPos[1] = (DInt32)HAJson::Int(a, "verifyPos1", 0);
        verifyPos[2] = (DInt32)HAJson::Int(a, "verifyPos2", 0);
        verifyWords[0] = HAJson::Str(a, "verifyWord0");
        verifyWords[1] = HAJson::Str(a, "verifyWord1");
        verifyWords[2] = HAJson::Str(a, "verifyWord2");
        verifyCnt = kWBMnemonicQuizCount;
    }

    WBWallet savedW;
    DBool secretStored = false;
    DBool verifyFailed = false;
    DStringA savedId = WBStore::CreateBtcMultisigWallet(name, canonDesc.GetStr(), localSignerId, draftId, accountIndex,
                                                        passphrase.GetStr(), verifyPos, verifyWords, verifyCnt, &savedW,
                                                        &secretStored, &verifyFailed, &err);
    passphrase.Zero();
    passphrase.Empty();
    for (DInt32 i = 0; i < kWBMnemonicQuizCount; ++i)
    {
        verifyWords[i].Zero();
        verifyWords[i].Empty();
    }

    if (savedId.IsEmpty())
    {
        rep.Reject(verifyFailed ? "EQUIZ" : "EMULTISIG", err.IsEmpty() ? "Failed to create multisig wallet" : err.GetStr());
        return;
    }

    DStringA out("{\"id\":\"");
    out.Append(HAJson::Esc(savedId));
    out.Append("\",\"name\":\"");
    out.Append(HAJson::Esc(savedW.name));
    out.Append("\",\"btcAddress\":\"");
    out.Append(HAJson::Esc(savedW.btcAddress));
    out.Append("\",\"threshold\":");
    out.Append(HAJson::Num(savedW.btcMultisigM));
    out.Append(",\"total\":");
    out.Append(HAJson::Num(savedW.btcMultisigN));
    out.Append(",\"isTestnet\":");
    out.Append(HAJson::Bool(savedW.btcMultisigTestnet));
    out.Append(",\"descriptor\":\"");
    out.Append(HAJson::Esc(savedW.btcMultisigDescriptor));
    out.Append("\",\"secretStored\":");
    out.Append(HAJson::Bool(secretStored));
    out.Append("}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcPsbtCreate(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    WBWallet w;
    if (walletId.IsEmpty() || !WBStore::GetById(walletId, &w) || !w.btcIsMultisig)
    {
        rep.Reject("EMULTISIG", "Please select a BTC multisig wallet first");
        return;
    }
    DStringA toAddr = HAJson::Str(a, "to");
    toAddr.Trim();
    DStringA amountStr = HAJson::Str(a, "amount");
    amountStr.Trim();
    DBtcAddrInfo toInfo;
    if (toAddr.IsEmpty() || !DBtcAddress::ParseAddress(toAddr.GetStr(), toInfo))
    {
        rep.Reject("EADDR", "Invalid recipient Bitcoin address");
        return;
    }
    if (toInfo.isTestnet != w.btcMultisigTestnet)
    {
        rep.Reject("ENET",
                   w.btcMultisigTestnet ? "Testnet multisig wallet can only send to testnet addresses" : "Mainnet multisig wallet can only send to mainnet addresses");
        return;
    }
    DByte amt256[32];
    DUInt64 amountSats = 0;
    if (!DWeb3Engine::ParseHumanAmount(amountStr.GetStr(), 8, amt256) ||
        !DWeb3Engine::Amount256ToU64(amt256, amountSats) || amountSats < DBTC_DUST_THRESHOLD_SATS)
    {
        rep.Reject("EAMOUNT", "Invalid transfer amount or below dust limit (546 sats)");
        return;
    }

    const DUInt32 spendBranch = (DUInt32)(HAJson::Int(a, "btcChangeBranch", 0) == 1 ? 1 : 0);
    const DUInt32 spendIndex =
        (DUInt32)(HAJson::Int(a, "btcAddressIndex", 0) >= 0 ? HAJson::Int(a, "btcAddressIndex", 0) : 0);
    const DUInt32 changeIndex = (DUInt32)(w.btcChangeIndex >= 0 ? w.btcChangeIndex : 0);
    DUInt64 feeRate = 0ULL;
    if (!_ReadU64Field(a, "btcFeeRateSatVb", 0ULL, feeRate, NULL) || feeRate > 1000000ULL)
    {
        rep.Reject("EFEE", "Invalid multisig PSBT fee rate or exceeds safety cap (1000000 sat/vB)");
        return;
    }
    const DBool autoSign = HAJson::Flag(a, "autoSign", true);

    DBtcOutput recip;
    recip.address = toInfo.canonical;
    recip.valueSats = amountSats;
    DStdLib::memcpy(recip.scriptPubKey, toInfo.scriptPubKey, (DSizeT)toInfo.scriptPubKeyLen);
    recip.scriptPubKeyLen = toInfo.scriptPubKeyLen;

    // 若提供了手动离线 UTXO 参数, 则纯离线构造 PSBT (不联网!)
    DStringA offTxid = HAJson::Str(a, "btcPrevTxid");
    offTxid.Trim();
    if (!offTxid.IsEmpty())
    {
        DBtcUtxo u;
        if (!DBtcTx::TxidFromHex(offTxid.GetStr(), u.txid))
        {
            rep.Reject("EUTXO", "Offline UTXO TxID must be a 64-hex hash");
            return;
        }
        DUInt64 offVoutU = 0ULL;
        DUInt64 offValSats = 0ULL;
        if (!_ReadU64Field(a, "btcPrevVout", 0ULL, offVoutU, NULL) || offVoutU > 0xFFFFFFFFULL ||
            !_ReadU64Field(a, "btcPrevValueSats", 0ULL, offValSats, NULL) || offValSats < DBTC_DUST_THRESHOLD_SATS)
        {
            rep.Reject("EUTXO", "Invalid offline UTXO vout or amount");
            return;
        }
        u.vout = (DUInt32)offVoutU;
        u.valueSats = offValSats;
        DBtcMultisigPolicy pol;
        DStringA err;
        if (!DBtcMultisig::ParseDescriptor(w.btcMultisigDescriptor.GetStr(), pol, &err))
        {
            rep.Reject("EMULTISIG", err.GetStr());
            return;
        }
        DBtcPsbtDoc* doc = ::new (DNewNothrow) DBtcPsbtDoc();
        DBtcPsbtInspectSummary* sum = ::new (DNewNothrow) DBtcPsbtInspectSummary();
        if (!doc || !sum)
        {
            delete doc;
            delete sum;
            rep.Reject("ENOMEM", "Out of memory");
            return;
        }
        DStringA b64;
        if (!DBtcPsbt::CreateMultisig(pol, spendBranch, spendIndex, &u, 1, &recip, 1, feeRate > 0 ? feeRate : 2ULL,
                                      changeIndex, *doc, &err) ||
            !DBtcPsbt::ToBase64(*doc, b64, &err))
        {
            delete doc;
            delete sum;
            rep.Reject("EPSBT", err.IsEmpty() ? "Failed to build offline multisig PSBT" : err.GetStr());
            return;
        }
        DInt32 addedSigs = 0;
        if (autoSign)
        {
            DStringA signedB64;
            DInt32 added = 0;
            if (WBStore::SignBtcPsbtWithWallet(walletId, pol.isTestnet, b64.GetStr(), signedB64, &added, NULL) &&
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
            rep.Reject("EPSBT", m.GetStr());
            return;
        }
        DStringA out = _FormatPsbtSummaryJson(*sum, b64, addedSigs);
        delete doc;
        delete sum;
        rep.Resolve(out.GetStr());
        return;
    }

    // 在线自动拉取 UTXO 与费率并在后台 RPC 线程构造 PSBT
    DStringA reqChain = HAJson::Str(a, "chain");
    reqChain.Trim();
    DStringA chainKey = w.btcMultisigTestnet
                            ? ((!reqChain.IsEmpty() && reqChain != "btc") ? reqChain : DStringA("btc-testnet"))
                            : DStringA("btc");
    const DWeb3ChainPreset* preset = DWeb3Engine::FindChain(chainKey.GetStr());
    if (!preset)
    {
        rep.Reject("ECHAIN", "Matching BTC network configuration not found");
        return;
    }
    DStringA rpcUrl = HAJson::Str(a, "rpcUrl");
    rpcUrl.Trim();
    if (rpcUrl.IsEmpty()) rpcUrl = WBStore::GetCustomRpc(preset->key);
    if (rpcUrl.IsEmpty()) rpcUrl = preset->defaultRpcUrl;
    DStringA rpcErr;
    if (!_IsAllowedRpcEndpointUrl(rpcUrl, &rpcErr))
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
    job->op = WB_RPC_BTC_PSBT_CREATE;
    job->rep = rep;
    job->family = DWEB3_FAMILY_BTC;
    job->chainKey = preset->key;
    job->walletId = walletId;
    job->rpcUrl = rpcUrl;
    job->apiKey = HAJson::Str(a, "apiKey");
    job->multisigDescriptor = w.btcMultisigDescriptor;
    job->multisigSpendBranch = spendBranch;
    job->multisigSpendIndex = spendIndex;
    job->multisigChangeIndex = changeIndex;
    job->multisigFeeRateSatVb = feeRate;
    job->multisigAutoSign = autoSign;
    job->multisigTestnet = w.btcMultisigTestnet;
    job->multisigRecipient = recip;
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Web3 network task queue is full or worker thread unavailable");
    }
}

static DVoid _OnBtcPsbtInspect(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA b64 = HAJson::Str(a, "psbtBase64");
    b64.Trim();
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork net = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));
    DBool testnet = DBtcAddress::IsTestNetwork(net);

    DBtcMultisigPolicy pol;
    const DBtcMultisigPolicy* polPtr = NULL;
    DBtcSingleDescriptor sdesc;
    const DBtcSingleDescriptor* sdescPtr = NULL;
    WBWallet w;
    if (!walletId.IsEmpty() && WBStore::GetById(walletId, &w))
    {
        if (w.btcIsMultisig && DBtcMultisig::ParseDescriptor(w.btcMultisigDescriptor.GetStr(), pol, NULL))
        {
            polPtr = &pol;
            testnet = pol.isTestnet;
        }
        else if (w.btcIsWatchOnly && !w.btcSingleDescriptor.IsEmpty() &&
                 DBtcDescriptor::Parse(w.btcSingleDescriptor.GetStr(), net, sdesc, NULL))
        {
            sdescPtr = &sdesc;
            testnet = DBtcAddress::IsTestNetwork(sdesc.network);
        }
        else if (!w.btcIsMultisig && !w.btcIsWatchOnly)
        {
            const DBtcInputSpendKind prefKind = w.btcPreferTaproot ? DBTC_SPEND_P2TR : DBTC_SPEND_P2WPKH;
            if (WBStore::ExportWalletSingleDescriptor(walletId, prefKind, net, sdesc, NULL) && sdesc.isValid)
            {
                sdescPtr = &sdesc;
            }
        }
    }

    DBtcPsbtDoc* doc = ::new (DNewNothrow) DBtcPsbtDoc();
    DBtcPsbtInspectSummary* sum = ::new (DNewNothrow) DBtcPsbtInspectSummary();
    if (!doc || !sum)
    {
        delete doc;
        delete sum;
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    DStringA err;
    if (!DBtcPsbt::FromBase64(b64.GetStr(), *doc, &err))
    {
        delete doc;
        delete sum;
        rep.Reject("EPSBT", err.IsEmpty() ? "Failed to parse PSBT" : err.GetStr());
        return;
    }
    const DBool inspOk = (sdescPtr != NULL) ? DBtcPsbt::InspectWithSingleDesc(*doc, sdescPtr, net, *sum)
                                            : DBtcPsbt::Inspect(*doc, polPtr, testnet, *sum);
    if (!inspOk)
    {
        DStringA m = sum->message;
        delete doc;
        delete sum;
        rep.Reject("EPSBT", m.IsEmpty() ? "Failed to inspect PSBT" : m.GetStr());
        return;
    }
    DStringA canonB64;
    DBtcPsbt::ToBase64(*doc, canonB64, NULL);
    DStringA out = _FormatPsbtSummaryJson(*sum, canonB64.IsEmpty() ? b64 : canonB64, 0);
    delete doc;
    delete sum;
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcPsbtSign(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA signerWalletId = HAJson::Str(a, "signerWalletId");
    if (signerWalletId.IsEmpty()) signerWalletId = walletId;
    DStringA b64 = HAJson::Str(a, "psbtBase64");
    b64.Trim();
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork net = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));
    DBool testnet = DBtcAddress::IsTestNetwork(net);

    DBtcMultisigPolicy pol;
    const DBtcMultisigPolicy* polPtr = NULL;
    DBtcSingleDescriptor sdesc;
    const DBtcSingleDescriptor* sdescPtr = NULL;
    WBWallet refW;
    if (!walletId.IsEmpty() && WBStore::GetById(walletId, &refW))
    {
        if (refW.btcIsMultisig && DBtcMultisig::ParseDescriptor(refW.btcMultisigDescriptor.GetStr(), pol, NULL))
        {
            polPtr = &pol;
            testnet = pol.isTestnet;
        }
        else if (refW.btcIsWatchOnly && !refW.btcSingleDescriptor.IsEmpty() &&
                 DBtcDescriptor::Parse(refW.btcSingleDescriptor.GetStr(), net, sdesc, NULL))
        {
            sdescPtr = &sdesc;
            testnet = DBtcAddress::IsTestNetwork(sdesc.network);
        }
    }

    DStringA signedB64, err;
    DInt32 added = 0;
    if (!WBStore::SignBtcPsbtWithWallet(signerWalletId, testnet, b64.GetStr(), signedB64, &added, &err))
    {
        rep.Reject("ESIGN", err.IsEmpty() ? "PSBT signing failed" : err.GetStr());
        return;
    }

    DBtcPsbtDoc* doc = ::new (DNewNothrow) DBtcPsbtDoc();
    DBtcPsbtInspectSummary* sum = ::new (DNewNothrow) DBtcPsbtInspectSummary();
    if (!doc || !sum)
    {
        delete doc;
        delete sum;
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    const DBool parsedOk = DBtcPsbt::FromBase64(signedB64.GetStr(), *doc, &err);
    const DBool inspOk = parsedOk && ((sdescPtr != NULL) ? DBtcPsbt::InspectWithSingleDesc(*doc, sdescPtr, net, *sum)
                                                         : DBtcPsbt::Inspect(*doc, polPtr, testnet, *sum));
    if (!inspOk)
    {
        DStringA m = !err.IsEmpty() ? err : sum->message;
        delete doc;
        delete sum;
        rep.Reject("EPSBT", m.IsEmpty() ? "Failed to inspect signed PSBT" : m.GetStr());
        return;
    }
    DStringA out = _FormatPsbtSummaryJson(*sum, signedB64, added);
    delete doc;
    delete sum;
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcPsbtCombine(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA b64A = HAJson::Str(a, "psbtA");
    DStringA b64B = HAJson::Str(a, "psbtB");
    DStringA walletId = HAJson::Str(a, "walletId");
    DBool testnet = HAJson::Flag(a, "testnet", false);

    DBtcMultisigPolicy pol;
    const DBtcMultisigPolicy* polPtr = NULL;
    WBWallet w;
    if (!walletId.IsEmpty() && WBStore::GetById(walletId, &w) && w.btcIsMultisig &&
        DBtcMultisig::ParseDescriptor(w.btcMultisigDescriptor.GetStr(), pol, NULL))
    {
        polPtr = &pol;
        testnet = pol.isTestnet;
    }

    DBtcPsbtDoc* docA = ::new (DNewNothrow) DBtcPsbtDoc();
    DBtcPsbtDoc* docB = ::new (DNewNothrow) DBtcPsbtDoc();
    DBtcPsbtDoc* combined = ::new (DNewNothrow) DBtcPsbtDoc();
    DBtcPsbtInspectSummary* sum = ::new (DNewNothrow) DBtcPsbtInspectSummary();
    if (!docA || !docB || !combined || !sum)
    {
        delete docA;
        delete docB;
        delete combined;
        delete sum;
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }

    DStringA err, outB64;
    DBool ok = DBtcPsbt::FromBase64(b64A.GetStr(), *docA, &err) && DBtcPsbt::FromBase64(b64B.GetStr(), *docB, &err) &&
               DBtcPsbt::Combine(*docA, *docB, *combined, &err) && DBtcPsbt::ToBase64(*combined, outB64, &err) &&
               DBtcPsbt::Inspect(*combined, polPtr, testnet, *sum);
    if (!ok)
    {
        DStringA m = !err.IsEmpty() ? err : sum->message;
        delete docA;
        delete docB;
        delete combined;
        delete sum;
        rep.Reject("EPSBT", m.IsEmpty() ? "Failed to combine PSBTs" : m.GetStr());
        return;
    }

    DStringA out = _FormatPsbtSummaryJson(*sum, outB64, 0);
    delete docA;
    delete docB;
    delete combined;
    delete sum;
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcPsbtFinalize(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA b64 = HAJson::Str(a, "psbtBase64");
    b64.Trim();
    DStringA walletId = HAJson::Str(a, "walletId");
    const DBool broadcast = HAJson::Flag(a, "broadcast", false);
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork reqNet = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));
    DBool testnet = DBtcAddress::IsTestNetwork(reqNet);
    WBWallet w;
    DBool advanceChange = false;
    if (!walletId.IsEmpty() && WBStore::GetById(walletId, &w))
    {
        if (w.btcIsMultisig) testnet = w.btcMultisigTestnet;
        else if (w.btcIsWatchOnly) testnet = w.btcWatchOnlyTestnet;
        else if (w.btcIsMiniscript) testnet = w.btcMiniscriptTestnet;
        advanceChange = w.btcAutoRotateChange;
    }

    if (!broadcast)
    {
        DBtcPsbtDoc* doc = ::new (DNewNothrow) DBtcPsbtDoc();
        DBtcSignedTx* stx = ::new (DNewNothrow) DBtcSignedTx();
        if (!doc || !stx)
        {
            delete doc;
            delete stx;
            rep.Reject("ENOMEM", "Out of memory");
            return;
        }
        DStringA err;
        if (!DBtcPsbt::FromBase64(b64.GetStr(), *doc, &err) || !DBtcPsbt::Finalize(*doc, *stx, &err))
        {
            delete doc;
            delete stx;
            rep.Reject("EPSBT", err.IsEmpty() ? "Failed to finalize PSBT" : err.GetStr());
            return;
        }
        DStringA rawHex = DBtcNode::BuildBroadcastHexBody(stx->rawBytes, stx->rawLen);
        DStringA out("{\"broadcasted\":false,\"txid\":\"");
        out.Append(HAJson::Esc(stx->txidHex));
        out.Append("\",\"rawTxHex\":\"");
        out.Append(HAJson::Esc(rawHex));
        out.Append("\",\"vsize\":");
        out.Append(_FmtU64Plain((DUInt64)stx->vsize));
        out.Append(",\"feeSats\":");
        out.Append(_FmtU64Quoted(stx->feeSats));
        out.Append(",\"feeBtc\":\"");
        out.Append(HAJson::Esc(_FormatSatsAsBtc(stx->feeSats)));
        out.Append("\"}");
        delete doc;
        delete stx;
        rep.Resolve(out.GetStr());
        return;
    }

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
    job->op = WB_RPC_BTC_PSBT_BROADCAST;
    job->rep = rep;
    job->family = DWEB3_FAMILY_BTC;
    job->chainKey = chainKey;
    job->explorerPrefix = explorerPrefix;
    job->walletId = walletId;
    job->advanceBtcChangeOnSuccess = advanceChange;
    job->multisigTestnet = testnet;
    job->psbtBase64 = b64;
    job->btcAllowSelfSigned = HAJson::Flag(a, "allowSelfSigned", false);
    job->rpcUrl = rpcUrl;
    job->apiKey = HAJson::Str(a, "apiKey");
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Web3 network task queue is full or worker thread unavailable");
    }
}


static DVoid _OnBtcWatchOnlyCreate(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA name = HAJson::Str(a, "name");
    name.Trim();
    DStringA descOrXpub = HAJson::Str(a, "descriptor");
    if (descOrXpub.IsEmpty()) descOrXpub = HAJson::Str(a, "xpub");
    descOrXpub.Trim();
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBool testnet = HAJson::Flag(a, "testnet", false);
    const DBtcNetwork net = _BtcNetFromChainKey(chainStr.GetStr(), testnet);

    WBWallet saved;
    DStringA err;
    DStringA wid = WBStore::CreateBtcWatchOnlyWallet(name, descOrXpub.GetStr(), net, &saved, &err);
    if (wid.IsEmpty())
    {
        rep.Reject("EWATCH", err.IsEmpty() ? "Failed to create watch-only wallet" : err.GetStr());
        return;
    }
    DStringA out("{\"ok\":true,\"id\":\"");
    out.Append(HAJson::Esc(wid));
    out.Append("\",\"name\":\"");
    out.Append(HAJson::Esc(saved.name));
    out.Append("\",\"btcAddress\":\"");
    out.Append(HAJson::Esc(saved.btcAddress));
    out.Append("\",\"descriptor\":\"");
    out.Append(HAJson::Esc(saved.btcSingleDescriptor));
    out.Append("\",\"spendKind\":");
    out.Append(HAJson::Num(saved.btcWatchOnlyKind));
    out.Append("}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcExportDescriptor(DCStr args, DWebReply rep, DVoid*)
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
    const DBtcNetwork net = _BtcNetFromChainKey(chainStr.GetStr(), testnet);
    const DBool taproot = HAJson::Flag(a, "btcTaproot", false);
    DStringA addrKindStr = HAJson::Str(a, "addrKind");
    const DBtcInputSpendKind kind = _ParseBtcSpendKind(addrKindStr.GetStr(), taproot);

    DBtcSingleDescriptor sdesc;
    DStringA err;
    if (!WBStore::ExportWalletSingleDescriptor(walletId, kind, net, sdesc, &err))
    {
        rep.Reject("EDESC", err.IsEmpty() ? "Failed to export single-sig descriptor" : err.GetStr());
        return;
    }
    DStringA descMulti = DBtcDescriptor::Format(sdesc, 2, true);
    DStringA descRecv = DBtcDescriptor::Format(sdesc, 0, true);
    DStringA descChg = DBtcDescriptor::Format(sdesc, 1, true);

    DStringA out("{\"ok\":true,\"descriptor\":\"");
    out.Append(HAJson::Esc(descMulti));
    out.Append("\",\"receiveDescriptor\":\"");
    out.Append(HAJson::Esc(descRecv));
    out.Append("\",\"changeDescriptor\":\"");
    out.Append(HAJson::Esc(descChg));
    out.Append("\",\"xpub\":\"");
    out.Append(HAJson::Esc(sdesc.xpub));
    out.Append("\",\"slip132Key\":\"");
    out.Append(HAJson::Esc(sdesc.slip132Key));
    out.Append("\",\"fingerprint\":\"");
    out.Append(HAJson::Esc(sdesc.MasterFpHex()));
    out.Append("\",\"originPath\":\"");
    out.Append(HAJson::Esc(sdesc.originPath));
    out.Append("\"}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcPsbtCreateSingle(DCStr args, DWebReply rep, DVoid*)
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
    const DBtcNetwork net = _BtcNetFromChainKey(chainStr.GetStr(), testnet);
    const DBool isTest = DBtcAddress::IsTestNetwork(net);
    const DBool taproot = HAJson::Flag(a, "btcTaproot", false);
    DStringA addrKindStr = HAJson::Str(a, "addrKind");
    const DBtcInputSpendKind kind = _ParseBtcSpendKind(addrKindStr.GetStr(), taproot);
    const DUInt32 psbtVer = (DUInt32)(HAJson::Int(a, "psbtVersion", 0) == 2 ? 2 : 0);

    WBWallet w;
    if (walletId.IsEmpty() || !WBStore::GetById(walletId, &w))
    {
        rep.Reject("EWALLET", "Please select a BTC wallet first");
        return;
    }

    DBtcSingleDescriptor sdesc;
    DStringA descErr;
    if (!WBStore::ExportWalletSingleDescriptor(walletId, kind, net, sdesc, &descErr))
    {
        rep.Reject("EDESC", descErr.IsEmpty() ? "Unable to obtain single-sig descriptor for this wallet to build PSBT" : descErr.GetStr());
        return;
    }

    DStringA utxoSpec = HAJson::Str(a, "selectedUtxos");
    utxoSpec.Trim();
    DBtcUtxo utxos[DBTC_MAX_INPUTS];
    DUInt32 branches[DBTC_MAX_INPUTS];
    DUInt32 indices[DBTC_MAX_INPUTS];
    DBool hasSlots = false;
    DStdLib::memset(branches, 0, sizeof(branches));
    DStdLib::memset(indices, 0, sizeof(indices));
    const DInt32 uCnt = _ParseManualUtxoSpec(utxoSpec, utxos, DBTC_MAX_INPUTS, branches, indices, &hasSlots);
    if (uCnt <= 0)
    {
        rep.Reject("EUTXO", "Select at least 1 UTXO (format: txid:vout:sats[:branch:index])");
        return;
    }
    if (!hasSlots)
    {
        const DUInt32 curBr = (DUInt32)(HAJson::Int(a, "branch", 0) == 1 ? 1 : 0);
        const DUInt32 curIdx = (DUInt32)(HAJson::Int(a, "slotIndex", 0) >= 0 ? HAJson::Int(a, "slotIndex", 0) : 0);
        for (DInt32 i = 0; i < uCnt; ++i)
        {
            branches[i] = curBr;
            indices[i] = curIdx;
        }
    }

    DStringA toAddr = HAJson::Str(a, "toAddress");
    DStringA amtStr = HAJson::Str(a, "amount");
    toAddr.Trim();
    amtStr.Trim();
    WBBatchItem recipItem;
    recipItem.toAddress = toAddr;
    recipItem.humanAmount = amtStr;
    DBtcOutput recip;
    DUInt64 totalSent = 0;
    DStringA rErr;
    if (!_BuildBtcMultiOutRecipients(&recipItem, 1, isTest, &recip, totalSent, rErr))
    {
        rep.Reject("EADDR", rErr.GetStr());
        return;
    }

    DUInt64 feeRate = 2ULL;
    if (!_ReadU64Field(a, "feeRateSatVb", 2ULL, feeRate, NULL) || feeRate == 0ULL || feeRate > 1000000ULL)
    {
        rep.Reject("EFEE", "Invalid single-sig PSBT fee rate or out of range (1..1000000 sat/vB)");
        return;
    }
    const DUInt32 chgIdx = (DUInt32)(w.btcChangeIndex >= 0 ? w.btcChangeIndex : 0);

    DBtcPsbtDoc* doc = ::new (DNewNothrow) DBtcPsbtDoc();
    DBtcPsbtInspectSummary* sum = ::new (DNewNothrow) DBtcPsbtInspectSummary();
    if (!doc || !sum)
    {
        delete doc;
        delete sum;
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    DStringA err;
    if (!DBtcPsbt::CreateSingleSig(sdesc, utxos, branches, indices, uCnt, &recip, 1, feeRate, chgIdx, psbtVer, *doc,
                                   &err))
    {
        delete doc;
        delete sum;
        rep.Reject("EPSBT", err.IsEmpty() ? "Failed to build single-sig PSBT" : err.GetStr());
        return;
    }
    DStringA b64;
    if (!DBtcPsbt::ToBase64(*doc, b64, &err) || !DBtcPsbt::InspectWithSingleDesc(*doc, &sdesc, net, *sum))
    {
        delete doc;
        delete sum;
        rep.Reject("EPSBT", err.IsEmpty() ? "Failed to serialize or inspect single-sig PSBT" : err.GetStr());
        return;
    }
    DStringA out("{\"ok\":true,\"psbtVersion\":");
    out.Append(HAJson::Num((DInt32)doc->psbtVersion));
    out.Append(",\"psbtBase64\":\"");
    out.Append(HAJson::Esc(b64));
    out.Append("\",\"summary\":");
    out.Append(_FormatPsbtSummaryJson(*sum, b64, 0));
    out.Append("}");
    delete doc;
    delete sum;
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcPsbtSaveFile(DCStr args, DWebReply rep, DVoid*)
{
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
    DCStr a = args ? args : "";
    DStringA b64 = HAJson::Str(a, "psbtBase64");
    b64.Trim();
    DBuffer bin;
    if (b64.IsEmpty() || !DBtcPsbt::DecodeBase64(b64.GetStr(), bin) || bin.GetSize() < 7)
    {
        DAtomStore32(&g_modalDialogBusy, 0);
        rep.Reject("EPSBT", "Invalid PSBT Base64 data");
        return;
    }

    DStringA defaultFile("BTCWitWallet-tx.psbt");
    const char kFilt[] = "Bitcoin PSBT (*.psbt)\0*.psbt\0All Files (*.*)\0*.*\0";
    DStringA filter(kFilt, (DInt32)(sizeof(kFilt) - 1));
    DUIWindow* owner = (g_host != NULL) ? g_host->MainWindow() : NULL;
    DStringA savePath = DUIDialog::SaveFile(owner, DStringA("Export Standard BIP-174/370 PSBT File"), filter, defaultFile);
    DAtomStore32(&g_modalDialogBusy, 0);
    if (DAtomLoad32(&g_shuttingDown) != 0) return;
    if (savePath.IsEmpty())
    {
        rep.Resolve("{\"cancelled\":true}");
        return;
    }
    if (!_IsSafeLocalFilePath(savePath))
    {
        rep.Reject("EPATH", "Refused to write to an unsafe path (UNC/network share paths are forbidden)");
        return;
    }
    if (!LPStore::WriteBufferAtomic(savePath, bin))
    {
        rep.Reject("EIO", "Failed to write .psbt binary file");
        return;
    }
    DStringA out("{\"saved\":true,\"cancelled\":false,\"bytes\":");
    out.Append(HAJson::Num((DInt32)bin.GetSize()));
    out.Append("}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcPsbtLoadFile(DCStr, DWebReply rep, DVoid*)
{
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
    const char kFilt[] = "Bitcoin PSBT (*.psbt;*.txt)\0*.psbt;*.txt\0All Files (*.*)\0*.*\0";
    DStringA filter(kFilt, (DInt32)(sizeof(kFilt) - 1));
    DUIWindow* owner = (g_host != NULL) ? g_host->MainWindow() : NULL;
    DStringA openPath = DUIDialog::OpenFile(owner, DStringA("Import .psbt Transaction File"), filter);
    DAtomStore32(&g_modalDialogBusy, 0);
    if (DAtomLoad32(&g_shuttingDown) != 0) return;
    if (openPath.IsEmpty())
    {
        rep.Resolve("{\"cancelled\":true}");
        return;
    }
    if (!_IsSafeLocalFilePath(openPath))
    {
        rep.Reject("EPATH", "Refused to read from an unsafe path");
        return;
    }
    DFile f;
    if (!f.OpenFileRead(openPath.GetStr()))
    {
        rep.Reject("EIO", "Failed to open selected .psbt file");
        return;
    }
    const DInt64 sz = f.GetSize();
    if (sz <= 0 || sz > DBTC_PSBT_MAX_BYTES * 2)
    {
        f.Close();
        rep.Reject("ESIZE", "PSBT file is empty or exceeds the 128 KB safety limit");
        return;
    }
    DBuffer raw = f.Read((DInt32)sz);
    f.Close();
    if ((DInt64)raw.GetSize() != sz)
    {
        rep.Reject("EIO", "Failed to read .psbt file");
        return;
    }

    DStringA b64;
    if (raw.GetSize() >= 5 && raw.GetBuf()[0] == 0x70u && raw.GetBuf()[1] == 0x73u && raw.GetBuf()[2] == 0x62u &&
        raw.GetBuf()[3] == 0x74u && raw.GetBuf()[4] == 0xFFu)
    {
        b64 = DBtcPsbt::EncodeBase64(raw.GetBuf(), (DInt32)raw.GetSize());
    }
    else
    {
        b64 = DStringA((DCStr)raw.GetBuf(), (DInt32)raw.GetSize());
        b64.Trim();
    }
    DBtcPsbtDoc* chk = ::new (DNewNothrow) DBtcPsbtDoc();
    DStringA err;
    const DBool valid = (chk != NULL && DBtcPsbt::FromBase64(b64.GetStr(), *chk, &err));
    const DUInt32 pver = valid ? chk->psbtVersion : 0U;
    delete chk;
    if (!valid)
    {
        rep.Reject("EPSBT", err.IsEmpty() ? "File is not a valid BIP-174 / BIP-370 PSBT" : err.GetStr());
        return;
    }
    DStringA out("{\"cancelled\":false,\"psbtVersion\":");
    out.Append(HAJson::Num((DInt32)pver));
    out.Append(",\"psbtBase64\":\"");
    out.Append(HAJson::Esc(b64));
    out.Append("\"}");
    rep.Resolve(out.GetStr());
}


static DVoid _OnBtcBbqrEncode(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    DStringA fileTypeStr = HAJson::Str(a, "fileType");
    DStringA payload = HAJson::Str(a, "payload");
    payload.Trim();
    DStringA inputFmt = HAJson::Str(a, "inputFormat");  // "base64" | "hex" | "utf8"
    DInt32 maxChars = (DInt32)HAJson::Int(a, "maxChars", 360);

    DBuffer bin;
    if (DStdLib::stricmp(inputFmt.GetStr(), "hex") == 0)
    {
        if (!_HexToDynamicBuf(payload.GetStr(), bin, DBTC_PSBT_MAX_BYTES))
        {
            rep.Reject("EBBQR", "Invalid hex payload");
            return;
        }
    }
    else if (DStdLib::stricmp(inputFmt.GetStr(), "utf8") == 0)
    {
        if (payload.IsEmpty() || !bin.Append((const DByte*)payload.GetStr(), (DUInt32)payload.GetDataLength()))
        {
            rep.Reject("EBBQR", "UTF-8 payload is empty");
            return;
        }
    }
    else
    {
        if (!DBtcPsbt::DecodeBase64(payload.GetStr(), bin))
        {
            rep.Reject("EBBQR", "Invalid Base64 payload");
            return;
        }
    }

    const char ft = (!fileTypeStr.IsEmpty()) ? fileTypeStr.GetStr()[0] : 'P';
    DStringA* parts = ::new (DNewNothrow) DStringA[DBTC_BBQR_MAX_PARTS];
    if (!parts)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    DInt32 partCnt = 0;
    DStringA err;
    const DBool ok = DBtcTools::EncodeBbqr(bin.GetBuf(), (DInt32)bin.GetSize(), ft, '2', maxChars, parts,
                                           DBTC_BBQR_MAX_PARTS, partCnt, &err);
    if (!ok)
    {
        delete[] parts;
        rep.Reject("EBBQR", err.IsEmpty() ? "BBQr encoding failed" : err.GetStr());
        return;
    }
    DStringA out("{\"ok\":true,\"partCount\":");
    out.Append(HAJson::Num(partCnt));
    out.Append(",\"parts\":[");
    for (DInt32 i = 0; i < partCnt; ++i)
    {
        if (i > 0) out.Append(",");
        out.Append("\"");
        out.Append(HAJson::Esc(parts[i]));
        out.Append("\"");
    }
    out.Append("]}");
    delete[] parts;
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcBbqrDecode(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    DStringA lines = HAJson::Str(a, "partsText");
    DStringA* parts = ::new (DNewNothrow) DStringA[DBTC_BBQR_MAX_PARTS];
    if (!parts)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    DInt32 cnt = 0;
    DCStr p = lines.GetStr();
    while (*p != 0 && cnt < DBTC_BBQR_MAX_PARTS)
    {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
            ++p;
        if (*p == 0) break;
        DCStr start = p;
        while (*p != 0 && *p != '\r' && *p != '\n')
            ++p;
        DStringA line(start, (DInt32)(p - start));
        line.Trim();
        if (!line.IsEmpty()) parts[cnt++] = line;
    }
    DBuffer decoded;
    char ft = 'P';
    DStringA err;
    const DBool ok = DBtcTools::DecodeBbqr(parts, cnt, decoded, &ft, &err);
    delete[] parts;
    if (!ok)
    {
        rep.Reject("EBBQR", err.IsEmpty() ? "BBQr decoding failed" : err.GetStr());
        return;
    }
    char ftStr[2] = { ft, 0 };
    DStringA b64 = DBtcPsbt::EncodeBase64(decoded.GetBuf(), (DInt32)decoded.GetSize());
    DStringA hex = _BytesToHexLower(decoded.GetBuf(), (DInt32)decoded.GetSize());
    DStringA out("{\"ok\":true,\"fileType\":\"");
    out.Append(HAJson::Esc(DStringA(ftStr)));
    out.Append("\",\"bytes\":");
    out.Append(HAJson::Num((DInt32)decoded.GetSize()));
    out.Append(",\"base64\":\"");
    out.Append(HAJson::Esc(b64));
    out.Append("\",\"hex\":\"");
    out.Append(HAJson::Esc(hex));
    out.Append("\"}");
    rep.Resolve(out.GetStr());
}


static DVoid _OnBtcBcurEncode(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    DStringA urType = HAJson::Str(a, "urType");
    if (urType.IsEmpty()) urType = "crypto-psbt";
    DStringA payload = HAJson::Str(a, "payload");
    payload.Trim();
    DStringA inputFmt = HAJson::Str(a, "inputFormat");  // "base64" | "hex" | "utf8"
    DInt32 maxFrag = (DInt32)HAJson::Int(a, "maxFragmentBytes", 180);
    DInt32 extraFountain = (DInt32)HAJson::Int(a, "extraFountainParts", 4);
    if (extraFountain < 0) extraFountain = 0;
    if (extraFountain > 32) extraFountain = 32;

    DBuffer bin;
    if (DStdLib::stricmp(inputFmt.GetStr(), "hex") == 0)
    {
        if (!_HexToDynamicBuf(payload.GetStr(), bin, DBTC_PSBT_MAX_BYTES))
        {
            rep.Reject("EBCUR", "Invalid hex payload");
            return;
        }
    }
    else if (DStdLib::stricmp(inputFmt.GetStr(), "utf8") == 0)
    {
        if (payload.IsEmpty() || !bin.Append((const DByte*)payload.GetStr(), (DUInt32)payload.GetDataLength()))
        {
            rep.Reject("EBCUR", "UTF-8 payload is empty");
            return;
        }
    }
    else
    {
        if (!DBtcPsbt::DecodeBase64(payload.GetStr(), bin))
        {
            rep.Reject("EBCUR", "Invalid Base64 payload");
            return;
        }
    }

    DStringA* parts = ::new (DNewNothrow) DStringA[DBTC_BBQR_MAX_PARTS];
    if (!parts)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    DInt32 partCnt = 0;
    DStringA err;
    const DBool ok = (extraFountain > 0)
                         ? DBtcTools::EncodeBcUrFountain(urType.GetStr(), bin.GetBuf(), (DInt32)bin.GetSize(), maxFrag,
                                                         extraFountain, parts, DBTC_BBQR_MAX_PARTS, partCnt, &err)
                         : DBtcTools::EncodeBcUr(urType.GetStr(), bin.GetBuf(), (DInt32)bin.GetSize(), maxFrag, parts,
                                                 DBTC_BBQR_MAX_PARTS, partCnt, &err);
    if (!ok)
    {
        delete[] parts;
        rep.Reject("EBCUR", err.IsEmpty() ? "BC-UR encoding failed" : err.GetStr());
        return;
    }
    DStringA out("{\"ok\":true,\"urType\":\"");
    out.Append(HAJson::Esc(urType));
    out.Append("\",\"partCount\":");
    out.Append(HAJson::Num(partCnt));
    out.Append(",\"parts\":[");
    for (DInt32 i = 0; i < partCnt; ++i)
    {
        if (i > 0) out.Append(",");
        out.Append("\"");
        out.Append(HAJson::Esc(parts[i]));
        out.Append("\"");
    }
    out.Append("]}");
    delete[] parts;
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcBcurDecode(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    DStringA lines = HAJson::Str(a, "partsText");
    DStringA* parts = ::new (DNewNothrow) DStringA[DBTC_BBQR_MAX_PARTS];
    if (!parts)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    DInt32 cnt = 0;
    DCStr p = lines.GetStr();
    while (*p != 0 && cnt < DBTC_BBQR_MAX_PARTS)
    {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
            ++p;
        if (*p == 0) break;
        DCStr start = p;
        while (*p != 0 && *p != '\r' && *p != '\n')
            ++p;
        DStringA line(start, (DInt32)(p - start));
        line.Trim();
        if (!line.IsEmpty()) parts[cnt++] = line;
    }
    DBuffer decoded;
    DStringA urType, err;
    const DBool ok = DBtcTools::DecodeBcUr(parts, cnt, decoded, &urType, &err);
    delete[] parts;
    if (!ok)
    {
        rep.Reject("EBCUR", err.IsEmpty() ? "BC-UR decoding failed" : err.GetStr());
        return;
    }
    DStringA b64 = DBtcPsbt::EncodeBase64(decoded.GetBuf(), (DInt32)decoded.GetSize());
    DStringA hex = _BytesToHexLower(decoded.GetBuf(), (DInt32)decoded.GetSize());
    DStringA out("{\"ok\":true,\"urType\":\"");
    out.Append(HAJson::Esc(urType));
    out.Append("\",\"bytes\":");
    out.Append(HAJson::Num((DInt32)decoded.GetSize()));
    out.Append(",\"base64\":\"");
    out.Append(HAJson::Esc(b64));
    out.Append("\",\"hex\":\"");
    out.Append(HAJson::Esc(hex));
    out.Append("\"}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcVaultBbqrExport(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA pass = HAJson::Str(a, "passphrase");
    DStringA sigSchemeStr = HAJson::Str(a, "sigScheme");
    DInt32 maxChars = (DInt32)HAJson::Int(a, "maxChars", 420);
    if (maxChars < 160) maxChars = 160;
    if (maxChars > 800) maxChars = 800;

    if (pass.GetDataLength() < 8)
    {
        pass.Zero();
        rep.Reject("EPASS", "Air-gapped .btcwitvault clone passphrase must be at least 8 characters");
        return;
    }

    const DWeb3KeyScheme sigScheme = (DWeb3Pqc::ParseScheme(sigSchemeStr.GetStr()) == DWEB3_SCHEME_SLHDSA_SHAKE128S)
                                         ? DWEB3_SCHEME_SLHDSA_SHAKE128S
                                         : DWEB3_SCHEME_MLDSA65;
    DStringA vaultJson, sealErr;
    const DBool sealed =
        WBStore::ExportWalletVault(walletId, pass.GetStr(), sigScheme, NULL, vaultJson, &sealErr, NULL);
    pass.Zero();
    pass.Empty();
    if (!sealed)
    {
        rep.Reject("EVAULT", sealErr.IsEmpty() ? "Failed to seal .btcwitvault backup" : sealErr.GetStr());
        return;
    }

    DStringA* parts = ::new (DNewNothrow) DStringA[DBTC_BBQR_MAX_PARTS];
    if (!parts)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    DInt32 partCnt = 0;
    DStringA bbErr;
    const DBool encOk = DBtcTools::EncodeBbqr((const DByte*)vaultJson.GetStr(), vaultJson.GetDataLength(), 'J', '2',
                                              maxChars, parts, DBTC_BBQR_MAX_PARTS, partCnt, &bbErr);
    if (!encOk)
    {
        delete[] parts;
        rep.Reject("EBBQR", bbErr.IsEmpty() ? "Failed to encode .btcwitvault with BBQr" : bbErr.GetStr());
        return;
    }

    DStringA out("{\"ok\":true,\"bytes\":");
    out.Append(HAJson::Num(vaultJson.GetDataLength()));
    out.Append(",\"sigAlg\":\"");
    out.Append(HAJson::Esc(DStringA(DWeb3Pqc::SchemeName(sigScheme))));
    out.Append("\",\"partCount\":");
    out.Append(HAJson::Num(partCnt));
    out.Append(",\"parts\":[");
    for (DInt32 i = 0; i < partCnt; ++i)
    {
        if (i > 0) out.Append(",");
        out.Append("\"");
        out.Append(HAJson::Esc(parts[i]));
        out.Append("\"");
    }
    out.Append("]}");
    delete[] parts;
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcVaultBbqrImport(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    DStringA lines = HAJson::Str(a, "partsText");
    DStringA pass = HAJson::Str(a, "passphrase");

    DStringA* parts = ::new (DNewNothrow) DStringA[DBTC_BBQR_MAX_PARTS];
    if (!parts)
    {
        pass.Zero();
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    DInt32 cnt = 0;
    DCStr p = lines.GetStr();
    while (*p != 0 && cnt < DBTC_BBQR_MAX_PARTS)
    {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
            ++p;
        if (*p == 0) break;
        DCStr start = p;
        while (*p != 0 && *p != '\r' && *p != '\n')
            ++p;
        DStringA line(start, (DInt32)(p - start));
        line.Trim();
        if (!line.IsEmpty()) parts[cnt++] = line;
    }

    DBuffer decoded;
    DStringA decErr;
    DBool decOk = false;
    if (cnt > 0 &&
        (DStdLib::strncmp(parts[0].GetStr(), "UR:", 3) == 0 || DStdLib::strncmp(parts[0].GetStr(), "ur:", 3) == 0))
    {
        decOk = DBtcTools::DecodeBcUr(parts, cnt, decoded, NULL, &decErr);
    }
    else
    {
        decOk = DBtcTools::DecodeBbqr(parts, cnt, decoded, NULL, &decErr);
    }
    delete[] parts;
    if (!decOk || decoded.GetSize() == 0)
    {
        pass.Zero();
        rep.Reject("EBBQR", decErr.IsEmpty() ? "Failed to decode animated QR fragments" : decErr.GetStr());
        return;
    }

    DStringA vaultJson((DCStr)decoded.GetBuf(), (DInt32)decoded.GetSize());
    DStringA newId, impErr;
    DWeb3VaultOpenInfo info;
    const DBool impOk =
        WBStore::ImportWalletVault(vaultJson.GetStr(), pass.GetStr(), DStringA(), newId, &info, &impErr);
    pass.Zero();
    pass.Empty();
    if (!impOk)
    {
        rep.Reject("EVAULT", impErr.IsEmpty() ? "Failed to open post-quantum clone backup (verify passphrase)" : impErr.GetStr());
        return;
    }

    DStringA out("{\"ok\":true,\"walletId\":\"");
    out.Append(HAJson::Esc(newId));
    out.Append("\",\"sigAlg\":\"");
    out.Append(HAJson::Esc(info.sigAlg));
    out.Append("\",\"signerFingerprint\":\"");
    out.Append(HAJson::Esc(info.signerFingerprint));
    out.Append("\",\"signatureVerified\":");
    out.Append(HAJson::Bool(info.signatureVerified));
    out.Append("}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcQrLoadImage(DCStr, DWebReply rep, DVoid*)
{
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
    const char kFilt[] =
        "QR Image (*.png;*.jpg;*.jpeg;*.bmp;*.webp)\0*.png;*.jpg;*.jpeg;*.bmp;*.webp\0All Files (*.*)\0*.*\0";
    DStringA filter(kFilt, (DInt32)(sizeof(kFilt) - 1));
    DUIWindow* owner = (g_host != NULL) ? g_host->MainWindow() : NULL;
    DStringA openPath = DUIDialog::OpenFile(owner, DStringA("Select QR Code Image for Offline Decoding"), filter);
    DAtomStore32(&g_modalDialogBusy, 0);
    if (DAtomLoad32(&g_shuttingDown) != 0) return;
    if (openPath.IsEmpty())
    {
        rep.Resolve("{\"cancelled\":true}");
        return;
    }
    if (!_IsSafeLocalFilePath(openPath))
    {
        rep.Reject("EPATH", "Refused to read from an unsafe path");
        return;
    }
    DFile f;
    if (!f.OpenFileRead(openPath.GetStr()))
    {
        rep.Reject("EIO", "Failed to open selected image file");
        return;
    }
    const DInt64 sz = f.GetSize();
    if (sz <= 8 || sz > 4 * 1024 * 1024)
    {
        f.Close();
        rep.Reject("ESIZE", "Image is empty or exceeds the 4 MB limit");
        return;
    }
    DBuffer raw = f.Read((DInt32)sz);
    f.Close();
    if ((DInt64)raw.GetSize() != sz)
    {
        rep.Reject("EIO", "Failed to read image file");
        return;
    }

    const DByte* b = raw.GetBuf();
    DCStr mime = NULL;
    if (raw.GetSize() >= 8 && b[0] == 0x89u && b[1] == 0x50u && b[2] == 0x4Eu && b[3] == 0x47u)
        mime = "image/png";
    else if (raw.GetSize() >= 3 && b[0] == 0xFFu && b[1] == 0xD8u && b[2] == 0xFFu)
        mime = "image/jpeg";
    else if (raw.GetSize() >= 2 && b[0] == 0x42u && b[1] == 0x4Du)
        mime = "image/bmp";
    else if (raw.GetSize() >= 12 && b[0] == 'R' && b[1] == 'I' && b[2] == 'F' && b[3] == 'F' && b[8] == 'W' &&
             b[9] == 'E' && b[10] == 'B' && b[11] == 'P')
        mime = "image/webp";
    if (!mime)
    {
        rep.Reject("EFORMAT", "Only PNG / JPEG / BMP / WebP QR code images are supported");
        return;
    }
    DStringA b64 = DBtcPsbt::EncodeBase64(b, (DInt32)raw.GetSize());
    DStringA out("{\"cancelled\":false,\"bytes\":");
    out.Append(HAJson::Num((DInt32)raw.GetSize()));
    out.Append(",\"dataUrl\":\"data:");
    out.Append(mime);
    out.Append(";base64,");
    out.Append(b64.GetStr(), b64.GetDataLength());
    out.Append("\"}");
    rep.Resolve(out.GetStr());
}

static DBool _ResolveEnumeratedHwiDevice(DCStr requestedPath, DBtcHwiDeviceInfo& outDev, DStringA& errOut)
{
    IDBtcHidTransport* tr = WBGetPlatformHidTransport();
    if (!tr)
    {
        errOut = "Native USB HID hardware wallet transport is not supported on this platform";
        return false;
    }
    DBtcHwiDeviceInfo list[DBTC_HWI_MAX_DEVICES];
    const DInt32 n = DBtcHwi::EnumerateHardwareWallets(tr, list, DBTC_HWI_MAX_DEVICES);
    if (n <= 0)
    {
        errOut = "No connected USB hardware wallet detected (unlock device, open the Bitcoin app, and retry)";
        return false;
    }
    if (!requestedPath || !requestedPath[0])
    {
        if (n == 1)
        {
            outDev = list[0];
            return true;
        }
        errOut = "Multiple USB hardware wallets detected; select a target device first";
        return false;
    }
    for (DInt32 i = 0; i < n; ++i)
    {
        if (list[i].devicePath.Compare(requestedPath) == 0)
        {
            outDev = list[i];
            return true;
        }
    }
    errOut = "Selected USB hardware wallet is disconnected; rescan devices";
    return false;
}

static DVoid _OnBtcPsbtAttachPrevTx(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA b64 = HAJson::Str(a, "psbtBase64");
    b64.Trim();
    DStringA prevHex = HAJson::Str(a, "prevRawTxHex");
    prevHex.Trim();
    const DInt32 inputIndex = (DInt32)HAJson::Int(a, "inputIndex", 0);
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork net = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));

    DBuffer prevBin;
    if (prevHex.IsEmpty() || !_HexToDynamicBuf(prevHex.GetStr(), prevBin, DBTC_PSBT_MAX_BYTES))
    {
        rep.Reject("EHEX", "Invalid previous full transaction raw hex");
        return;
    }
    DBtcPsbtDoc* doc = ::new (DNewNothrow) DBtcPsbtDoc();
    DBtcPsbtInspectSummary* sum = ::new (DNewNothrow) DBtcPsbtInspectSummary();
    if (!doc || !sum)
    {
        delete doc;
        delete sum;
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    DStringA err;
    if (!DBtcPsbt::FromBase64(b64.GetStr(), *doc, &err))
    {
        delete doc;
        delete sum;
        rep.Reject("EPSBT", err.IsEmpty() ? "Failed to parse PSBT" : err.GetStr());
        return;
    }
    if (!DBtcPsbt::AttachNonWitnessUtxo(*doc, inputIndex, prevBin.GetBuf(), (DInt32)prevBin.GetSize(), &err))
    {
        delete doc;
        delete sum;
        rep.Reject("EPREVTX", err.IsEmpty() ? "Failed to attach NON_WITNESS_UTXO (0x00)" : err.GetStr());
        return;
    }
    DStringA outB64;
    if (!DBtcPsbt::ToBase64(*doc, outB64, &err) ||
        !DBtcPsbt::Inspect(*doc, NULL, DBtcAddress::IsTestNetwork(net), *sum))
    {
        delete doc;
        delete sum;
        rep.Reject("EPSBT", err.IsEmpty() ? "Failed to serialize updated PSBT" : err.GetStr());
        return;
    }
    DStringA out = _FormatPsbtSummaryJson(*sum, outB64, 0);
    delete doc;
    delete sum;
    rep.Resolve(out.GetStr());
}


static DVoid _OnBtcHwiEnumerate(DCStr, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    IDBtcHidTransport* tr = WBGetPlatformHidTransport();
    DBtcHwiDeviceInfo devs[DBTC_HWI_MAX_DEVICES];
    const DInt32 n = tr ? DBtcHwi::EnumerateHardwareWallets(tr, devs, DBTC_HWI_MAX_DEVICES) : 0;

    DStringA out("{\"ok\":true,\"supported\":");
    out.Append(HAJson::Bool(tr != NULL));
    out.Append(",\"count\":");
    out.Append(HAJson::Num(n));
    out.Append(",\"devices\":[");
    for (DInt32 i = 0; i < n; ++i)
    {
        if (i > 0) out.Append(",");
        DChar vpBuf[32];
        DStdLib::snprintf(vpBuf, (DInt32)sizeof(vpBuf), "%04x:%04x", (unsigned)devs[i].vid, (unsigned)devs[i].pid);
        out.Append("{\"vendor\":\"");
        out.Append(HAJson::Esc(devs[i].vendorName));
        out.Append("\",\"vendorCode\":\"");
        out.Append(HAJson::Esc(DBtcHwi::VendorToString(devs[i].vendor)));
        out.Append("\",\"modelName\":\"");
        out.Append(HAJson::Esc(devs[i].modelName));
        out.Append("\",\"vidPid\":\"");
        out.Append(HAJson::Esc(vpBuf));
        out.Append("\",\"serialNumber\":\"");
        out.Append(HAJson::Esc(devs[i].serialNumber));
        out.Append("\",\"devicePath\":\"");
        out.Append(HAJson::Esc(devs[i].devicePath));
        out.Append("\",\"supportsUsbSign\":");
        out.Append(HAJson::Bool(devs[i].supportsUsbSign));
        out.Append("}");
    }
    out.Append("]}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcHwiGetXpub(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA devPath = HAJson::Str(a, "devicePath");
    DStringA path = HAJson::Str(a, "path");
    path.Trim();
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork btcNet = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));
    if (path.IsEmpty()) path = DBtcAddress::IsTestNetwork(btcNet) ? "m/84'/1'/0'" : "m/84'/0'/0'";

    DBtcHwiDeviceInfo dev;
    DStringA err;
    if (!_ResolveEnumeratedHwiDevice(devPath.GetStr(), dev, err))
    {
        rep.Reject("EHWI", err.GetStr());
        return;
    }
    WBRpcJob* job = ::new (DNewNothrow) WBRpcJob();
    if (!job)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    job->op = WB_RPC_BTC_HWI_GET_XPUB;
    job->rep = rep;
    job->family = DWEB3_FAMILY_BTC;
    job->hwiDev = dev;
    job->hwiPath = path;
    job->btcNet = btcNet;
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Task queue is full");
    }
}

static DVoid _OnBtcHwiVerifyAddr(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA devPath = HAJson::Str(a, "devicePath");
    DStringA path = HAJson::Str(a, "path");
    path.Trim();
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork btcNet = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));
    DStringA addrKindStr = HAJson::Str(a, "addrKind");
    const DBtcInputSpendKind spendKind = _ParseBtcSpendKind(addrKindStr.GetStr(), HAJson::Flag(a, "btcTaproot", false));
    if (path.IsEmpty()) path = DBtcAddress::IsTestNetwork(btcNet) ? "m/84'/1'/0'/0/0" : "m/84'/0'/0'/0/0";

    DBtcHwiDeviceInfo dev;
    DStringA err;
    if (!_ResolveEnumeratedHwiDevice(devPath.GetStr(), dev, err))
    {
        rep.Reject("EHWI", err.GetStr());
        return;
    }
    WBRpcJob* job = ::new (DNewNothrow) WBRpcJob();
    if (!job)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    job->op = WB_RPC_BTC_HWI_VERIFY_ADDR;
    job->rep = rep;
    job->family = DWEB3_FAMILY_BTC;
    job->hwiDev = dev;
    job->hwiPath = path;
    job->btcSpendKind = spendKind;
    job->btcNet = btcNet;
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Task queue is full");
    }
}

static DVoid _OnBtcHwiSignPsbt(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    if (WBStore::IsLocalVaultLocked())
    {
        rep.Reject("ELOCKED", "Local vault is locked; unlock it before signing with a hardware wallet");
        return;
    }
    DCStr a = args ? args : "";
    DStringA devPath = HAJson::Str(a, "devicePath");
    DStringA psbtB64 = HAJson::Str(a, "psbtBase64");
    psbtB64.Trim();
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork btcNet = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));
    if (psbtB64.IsEmpty())
    {
        rep.Reject("EPSBT", "Please provide PSBT Base64 to sign");
        return;
    }
    DBtcHwiDeviceInfo dev;
    DStringA err;
    if (!_ResolveEnumeratedHwiDevice(devPath.GetStr(), dev, err))
    {
        rep.Reject("EHWI", err.GetStr());
        return;
    }
    WBRpcJob* job = ::new (DNewNothrow) WBRpcJob();
    if (!job)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    job->op = WB_RPC_BTC_HWI_SIGN_PSBT;
    job->rep = rep;
    job->family = DWEB3_FAMILY_BTC;
    job->hwiDev = dev;
    job->psbtBase64 = psbtB64;
    job->btcNet = btcNet;
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Task queue is full");
    }
}


static DVoid _OnBtcHwiRegisterLedgerWallet(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA devPath = HAJson::Str(a, "devicePath");
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA wName = HAJson::Str(a, "walletName");
    DStringA tmpl = HAJson::Str(a, "descriptorTemplate");
    DStringA keys = HAJson::Str(a, "keyLines");
    wName.Trim();
    tmpl.Trim();
    keys.Trim();
    if (wName.IsEmpty() || tmpl.IsEmpty() || keys.IsEmpty())
    {
        rep.Reject("EHWI", "Enter Ledger policy wallet name, descriptor template, and cosigner key list");
        return;
    }
    DBtcHwiDeviceInfo dev;
    DStringA err;
    if (!_ResolveEnumeratedHwiDevice(devPath.GetStr(), dev, err))
    {
        rep.Reject("EHWI", err.GetStr());
        return;
    }
    WBRpcJob* job = ::new (DNewNothrow) WBRpcJob();
    if (!job)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    job->op = WB_RPC_BTC_HWI_REGISTER_LEDGER;
    job->rep = rep;
    job->family = DWEB3_FAMILY_BTC;
    job->walletId = walletId;
    job->hwiDev = dev;
    job->ledgerWalletName = wName;
    job->ledgerDescTemplate = tmpl;
    job->ledgerKeyLines = keys;
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Task queue is full");
    }
}

static DVoid _OnBtcHwiBitBoxPair(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA devPath = HAJson::Str(a, "devicePath");
    DBtcHwiDeviceInfo dev;
    DStringA err;
    if (!_ResolveEnumeratedHwiDevice(devPath.GetStr(), dev, err))
    {
        rep.Reject("EHWI", err.GetStr());
        return;
    }
    if (dev.vendor != DBTC_HWI_BITBOX02)
    {
        rep.Reject("EHWI", "Selected USB device is not a BitBox02 hardware wallet");
        return;
    }
    WBRpcJob* job = ::new (DNewNothrow) WBRpcJob();
    if (!job)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    job->op = WB_RPC_BTC_HWI_BITBOX_PAIR;
    job->rep = rep;
    job->family = DWEB3_FAMILY_BTC;
    job->hwiDev = dev;
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Task queue is full");
    }
}


namespace WBBridgeDetail
{

DVoid BindPsbtHandlers(DWebView* web)
{
    web->Bind("btc.hdSlots", _OnBtcHdSlots, NULL);
    web->Bind("btc.hdNextReceive", _OnBtcHdNextReceive, NULL);
    web->Bind("btc.hdSetAutoChange", _OnBtcHdSetAutoChange, NULL);
    web->Bind("btc.exportXpub", _OnBtcExportXpub, NULL);
    web->Bind("btc.multisigPreview", _OnBtcMultisigPreview, NULL);
    web->Bind("btc.multisigCreate", _OnBtcMultisigCreate, NULL);
    web->Bind("btc.psbtCreate", _OnBtcPsbtCreate, NULL);
    web->Bind("btc.psbtInspect", _OnBtcPsbtInspect, NULL);
    web->Bind("btc.psbtSign", _OnBtcPsbtSign, NULL);
    web->Bind("btc.psbtCombine", _OnBtcPsbtCombine, NULL);
    web->Bind("btc.psbtFinalize", _OnBtcPsbtFinalize, NULL);
    web->Bind("btc.watchOnlyCreate", _OnBtcWatchOnlyCreate, NULL);
    web->Bind("btc.exportDescriptor", _OnBtcExportDescriptor, NULL);
    web->Bind("btc.psbtCreateSingle", _OnBtcPsbtCreateSingle, NULL);
    web->Bind("btc.psbtSaveFile", _OnBtcPsbtSaveFile, NULL);
    web->Bind("btc.psbtLoadFile", _OnBtcPsbtLoadFile, NULL);
    web->Bind("btc.psbtAttachPrevTx", _OnBtcPsbtAttachPrevTx, NULL);
    web->Bind("btc.bbqrEncode", _OnBtcBbqrEncode, NULL);
    web->Bind("btc.bbqrDecode", _OnBtcBbqrDecode, NULL);
    web->Bind("btc.bcurEncode", _OnBtcBcurEncode, NULL);
    web->Bind("btc.bcurDecode", _OnBtcBcurDecode, NULL);
    web->Bind("btc.vaultBbqrExport", _OnBtcVaultBbqrExport, NULL);
    web->Bind("btc.vaultBbqrImport", _OnBtcVaultBbqrImport, NULL);
    web->Bind("btc.qrLoadImage", _OnBtcQrLoadImage, NULL);
    web->Bind("btc.hwiEnumerate", _OnBtcHwiEnumerate, NULL);
    web->Bind("btc.hwiGetXpub", _OnBtcHwiGetXpub, NULL);
    web->Bind("btc.hwiVerifyAddr", _OnBtcHwiVerifyAddr, NULL);
    web->Bind("btc.hwiSignPsbt", _OnBtcHwiSignPsbt, NULL);
    web->Bind("btc.hwiRegisterLedgerWallet", _OnBtcHwiRegisterLedgerWallet, NULL);
    web->Bind("btc.hwiBitBoxPair", _OnBtcHwiBitBoxPair, NULL);
}

}  // namespace WBBridgeDetail
