//
//  WBBridgePrivacy.cpp -- MuSig2, CoinJoin, Stonewall, Silent Payments (BIP-352), PayJoin & BIP-353 RPCs
//
#include "shell/bridge/WBBridgeInternal.h"

using namespace WBBridgeDetail;

static DBool _ResolveMusig2MsgHash(DCStr a, const DBtcMusig2KeyAgg& keyAgg, DByte msgOut32[32], DBtcUtxo* optInOut,
                                   DBtcOutput* optRecipOut, DBool* hasTxCtxOut, DStringA& errOut)
{
    if (hasTxCtxOut) *hasTxCtxOut = false;
    DStringA prevTxid = HAJson::Str(a, "prevTxid");
    prevTxid.Trim();
    if (!prevTxid.IsEmpty())
    {
        DBtcUtxo u;
        if (!DBtcTx::TxidFromHex(prevTxid.GetStr(), u.txid))
        {
            errOut = "Previous UTXO TxID must be 64 hex characters";
            return false;
        }
        DUInt64 voutU = 0, prevSats = 0, sendSats = 0;
        if (!_ReadU64Field(a, "prevVout", 0ULL, voutU, NULL) || voutU > 0xFFFFFFFFULL ||
            !_ReadU64Field(a, "prevValueSats", 0ULL, prevSats, NULL) || prevSats < DBTC_DUST_THRESHOLD_SATS)
        {
            errOut = "Invalid previous UTXO vout or amount in satoshis";
            return false;
        }
        u.vout = (DUInt32)voutU;
        u.valueSats = prevSats;
        u.sequence = DBTC_DEFAULT_SEQUENCE;

        DStringA toAddr = HAJson::Str(a, "toAddress");
        toAddr.Trim();
        DBtcAddrInfo ti;
        if (toAddr.IsEmpty() || !DBtcAddress::ParseAddress(toAddr.GetStr(), ti))
        {
            errOut = "Invalid recipient BTC address";
            return false;
        }
        if (!_ReadU64Field(a, "amountSats", 0ULL, sendSats, NULL) || sendSats < DBTC_DUST_THRESHOLD_SATS ||
            sendSats >= prevSats)
        {
            errOut = "Amount (sats) must be >= 546 and less than the previous UTXO value";
            return false;
        }
        DBtcOutput o;
        o.address = ti.canonical;
        o.valueSats = sendSats;
        DStdLib::memcpy(o.scriptPubKey, ti.scriptPubKey, (DSizeT)ti.scriptPubKeyLen);
        o.scriptPubKeyLen = ti.scriptPubKeyLen;

        if (!DBtcTx::ComputeTaprootSighash(2u, &u, 1, 0, keyAgg.tweakedOutputXOnly, &o, 1, 0u, 0x00, msgOut32))
        {
            errOut = "Failed to compute BIP-341 Taproot Key-Path SigHash";
            return false;
        }
        if (optInOut) *optInOut = u;
        if (optRecipOut) *optRecipOut = o;
        if (hasTxCtxOut) *hasTxCtxOut = true;
        return true;
    }

    DStringA msgHex = HAJson::Str(a, "msgHex");
    msgHex.Trim();
    if (!msgHex.IsEmpty())
    {
        if (!_HexToBytesStrict(msgHex.GetStr(), msgOut32, 32))
        {
            errOut = "msgHex must be 64 hex characters (32-byte digest)";
            return false;
        }
        return true;
    }
    DStringA msgText = HAJson::Str(a, "msgText");
    if (!msgText.IsEmpty())
    {
        DDigest::SHA256Span((const DByte*)msgText.GetStr(), (DSizeT)msgText.GetDataLength(), msgOut32);
        return true;
    }
    errOut = "Provide transaction UTXO/recipient parameters or a 32-byte msgHex digest";
    return false;
}

static DVoid _OnBtcMusig2KeyAgg(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork net = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));
    const DBool testnet = DBtcAddress::IsTestNetwork(net);
    const DBool includeSelf = HAJson::Flag(a, "includeSelf", true);
    DStringA peerPubsText = HAJson::Str(a, "peerPubKeys");

    DByte pubs[DBTC_MUSIG2_MAX_SIGNERS][33];
    DInt32 cnt = 0;
    DStringA myPubHex;
    if (!walletId.IsEmpty())
    {
        DByte myPub[33];
        DStringA kErr;
        if (!WBStore::DeriveWalletBtcPubKey33(walletId, DBTC_SPEND_P2TR, 0u, 0u, myPub, &kErr, testnet))
        {
            rep.Reject("EKEY", kErr.IsEmpty() ? "Failed to derive local 33-byte compressed public key" : kErr.GetStr());
            return;
        }
        myPubHex = _BytesToHexLower(myPub, 33);
        if (includeSelf)
        {
            DStdLib::memcpy(pubs[cnt++], myPub, 33);
        }
    }
    if (!peerPubsText.IsEmpty())
    {
        const DInt32 nPeers = _ParseHexTokenList(peerPubsText, 33, &pubs[cnt][0], DBTC_MUSIG2_MAX_SIGNERS - cnt);
        if (nPeers < 0)
        {
            rep.Reject("EPUB", "Cosigner public keys must be one 66-hex compressed pubkey (02/03 prefix) per line");
            return;
        }
        cnt += nPeers;
    }

    DStringA out("{\"myPubKeyHex\":\"");
    out.Append(HAJson::Esc(myPubHex));
    out.Append("\"");
    if (cnt >= 2)
    {
        DBtcMusig2KeyAgg agg;
        DStringA aggErr;
        if (!DBtcMusig2::AggregateKeys(pubs, cnt, testnet, agg, &aggErr))
        {
            rep.Reject("EMUSIG2", aggErr.IsEmpty() ? "MuSig2 KeyAgg public key aggregation failed" : aggErr.GetStr());
            return;
        }
        const DStringA netTapAddr = DBtcAddress::ToBech32mP2TRNet(agg.tweakedOutputXOnly, net);
        out.Append(",\"aggregated\":true,\"signerCount\":");
        out.Append(HAJson::Num(agg.signerCount));
        out.Append(",\"taprootAddress\":\"");
        out.Append(HAJson::Esc(netTapAddr.IsEmpty() ? agg.taprootAddress : netTapAddr));
        out.Append("\",\"tweakedOutputXOnlyHex\":\"");
        out.Append(HAJson::Esc(_BytesToHexLower(agg.tweakedOutputXOnly, 32)));
        out.Append("\",\"sortedPubKeys\":[");
        for (DInt32 i = 0; i < agg.signerCount; ++i)
        {
            if (i > 0) out.Append(",");
            out.Append("\"");
            out.Append(HAJson::Esc(_BytesToHexLower(agg.sortedPubKeys[i], 33)));
            out.Append("\"");
        }
        out.Append("]");
    }
    else
    {
        out.Append(",\"aggregated\":false,\"signerCount\":");
        out.Append(HAJson::Num(cnt));
    }
    out.Append("}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcMusig2NonceGen(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork net = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));
    const DBool testnet = DBtcAddress::IsTestNetwork(net);
    DStringA allPubsText = HAJson::Str(a, "allPubKeys");

    DByte msg32[32];
    DStdLib::memset(msg32, 0, sizeof(msg32));
    if (!allPubsText.IsEmpty())
    {
        DByte pubs[DBTC_MUSIG2_MAX_SIGNERS][33];
        const DInt32 nPubs = _ParseHexTokenList(allPubsText, 33, &pubs[0][0], DBTC_MUSIG2_MAX_SIGNERS);
        DBtcMusig2KeyAgg agg;
        DStringA err;
        if (nPubs < 2 || !DBtcMusig2::AggregateKeys(pubs, nPubs, testnet, agg, &err) ||
            !_ResolveMusig2MsgHash(a, agg, msg32, NULL, NULL, NULL, err))
        {
            rep.Reject("EMUSIG2", err.IsEmpty() ? "Failed to compute MuSig2 signing digest" : err.GetStr());
            return;
        }
    }
    else
    {
        DStringA msgHex = HAJson::Str(a, "msgHex");
        if (!_HexToBytesStrict(msgHex.GetStr(), msg32, 32))
        {
            rep.Reject("EMSG", "Provide all cosigner pubkeys and tx parameters, or a 64-hex msgHex");
            return;
        }
    }

    DStringA sessionId, err;
    DByte pubNonce66[66];
    if (!WBStore::CreateMusig2NonceSession(walletId, msg32, sessionId, pubNonce66, &err, net, 0u, 0u))
    {
        rep.Reject("ENONCE", err.IsEmpty() ? "Failed to generate one-time MuSig2 nonce" : err.GetStr());
        return;
    }
    DStringA out("{\"sessionId\":\"");
    out.Append(HAJson::Esc(sessionId));
    out.Append("\",\"pubNonceHex\":\"");
    out.Append(HAJson::Esc(_BytesToHexLower(pubNonce66, 66)));
    out.Append("\",\"sighashHex\":\"");
    out.Append(HAJson::Esc(_BytesToHexLower(msg32, 32)));
    out.Append("\"}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcMusig2PartialSign(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA sessionId = HAJson::Str(a, "sessionId");
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork net = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));
    const DBool testnet = DBtcAddress::IsTestNetwork(net);

    DByte pubs[DBTC_MUSIG2_MAX_SIGNERS][33];
    const DInt32 nPubs = _ParseHexTokenList(HAJson::Str(a, "allPubKeys"), 33, &pubs[0][0], DBTC_MUSIG2_MAX_SIGNERS);
    DBtcMusig2KeyAgg agg;
    DStringA err;
    if (nPubs < 2 || !DBtcMusig2::AggregateKeys(pubs, nPubs, testnet, agg, &err))
    {
        rep.Reject("EMUSIG2", err.IsEmpty() ? "Invalid aggregated public key list" : err.GetStr());
        return;
    }
    DByte nonces[DBTC_MUSIG2_MAX_SIGNERS][66];
    const DInt32 nNonces =
        _ParseHexTokenList(HAJson::Str(a, "allPubNonces"), 66, &nonces[0][0], DBTC_MUSIG2_MAX_SIGNERS);
    if (nNonces != nPubs)
    {
        rep.Reject("ENONCE", "Number of Round-1 public nonces (132-hex) must match cosigner count");
        return;
    }
    DByte aggNonce[66];
    if (!DBtcMusig2::AggregateNonces(nonces, nNonces, aggNonce, &err))
    {
        rep.Reject("ENONCE", err.IsEmpty() ? "Failed to aggregate nonces" : err.GetStr());
        return;
    }
    DByte msg32[32];
    if (!_ResolveMusig2MsgHash(a, agg, msg32, NULL, NULL, NULL, err))
    {
        rep.Reject("EMSG", err.GetStr());
        return;
    }
    DByte partialSig[32];
    if (!WBStore::PartialSignMusig2Session(sessionId, walletId, agg, aggNonce, msg32, partialSig, &err, net, 0u, 0u))
    {
        rep.Reject("ESIGN", err.IsEmpty() ? "MuSig2 partial signing failed" : err.GetStr());
        return;
    }
    DStringA out("{\"partialSigHex\":\"");
    out.Append(HAJson::Esc(_BytesToHexLower(partialSig, 32)));
    out.Append("\",\"aggNonceHex\":\"");
    out.Append(HAJson::Esc(_BytesToHexLower(aggNonce, 66)));
    out.Append("\",\"sighashHex\":\"");
    out.Append(HAJson::Esc(_BytesToHexLower(msg32, 32)));
    out.Append("\"}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcMusig2Aggregate(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    const DBool testnet = HAJson::Flag(a, "testnet", false);

    DByte pubs[DBTC_MUSIG2_MAX_SIGNERS][33];
    const DInt32 nPubs = _ParseHexTokenList(HAJson::Str(a, "allPubKeys"), 33, &pubs[0][0], DBTC_MUSIG2_MAX_SIGNERS);
    DBtcMusig2KeyAgg agg;
    DStringA err;
    if (nPubs < 2 || !DBtcMusig2::AggregateKeys(pubs, nPubs, testnet, agg, &err))
    {
        rep.Reject("EMUSIG2", err.IsEmpty() ? "Invalid aggregated public key" : err.GetStr());
        return;
    }
    DByte nonces[DBTC_MUSIG2_MAX_SIGNERS][66];
    const DInt32 nNonces =
        _ParseHexTokenList(HAJson::Str(a, "allPubNonces"), 66, &nonces[0][0], DBTC_MUSIG2_MAX_SIGNERS);
    DByte aggNonce[66];
    if (nNonces != nPubs || !DBtcMusig2::AggregateNonces(nonces, nNonces, aggNonce, &err))
    {
        rep.Reject("ENONCE", err.IsEmpty() ? "Failed to aggregate nonces" : err.GetStr());
        return;
    }
    DByte psigs[DBTC_MUSIG2_MAX_SIGNERS][32];
    const DInt32 nSigs =
        _ParseHexTokenList(HAJson::Str(a, "allPartialSigs"), 32, &psigs[0][0], DBTC_MUSIG2_MAX_SIGNERS);
    if (nSigs != nPubs)
    {
        rep.Reject("ESIG", "Number of Round-2 partial signatures (64-hex) must match cosigner count");
        return;
    }
    DByte msg32[32];
    DBtcUtxo txIn;
    DBtcOutput txOut;
    DBool hasTxCtx = false;
    if (!_ResolveMusig2MsgHash(a, agg, msg32, &txIn, &txOut, &hasTxCtx, err))
    {
        rep.Reject("EMSG", err.GetStr());
        return;
    }
    DByte finalSig64[64];
    if (!DBtcMusig2::PartialSigAggregate(psigs, nSigs, agg, aggNonce, msg32, finalSig64, &err))
    {
        rep.Reject("EAGG", err.IsEmpty() ? "Failed to aggregate Schnorr signature or local verification failed" : err.GetStr());
        return;
    }

    DStringA out("{\"ok\":true,\"verified\":true,\"taprootAddress\":\"");
    out.Append(HAJson::Esc(agg.taprootAddress));
    out.Append("\",\"schnorrSigHex\":\"");
    out.Append(HAJson::Esc(_BytesToHexLower(finalSig64, 64)));
    out.Append("\",\"sighashHex\":\"");
    out.Append(HAJson::Esc(_BytesToHexLower(msg32, 32)));
    out.Append("\"");

    if (hasTxCtx)
    {
        DBtcSignedTx* stx = ::new (DNewNothrow) DBtcSignedTx();
        if (stx)
        {
            DByte sigsArr[1][64];
            DStdLib::memcpy(sigsArr[0], finalSig64, 64);
            if (DBtcMusig2::AssembleSignedTaprootTx(&txIn, 1, &txOut, 1, sigsArr, 2u, 0u, *stx))
            {
                DStringA rawHex = DBtcNode::BuildBroadcastHexBody(stx->rawBytes, stx->rawLen);
                out.Append(",\"txid\":\"");
                out.Append(HAJson::Esc(stx->txidHex));
                out.Append("\",\"rawTxHex\":\"");
                out.Append(HAJson::Esc(rawHex));
                out.Append("\",\"vsize\":");
                out.Append(_FmtU64Plain((DUInt64)stx->vsize));
                out.Append(",\"feeSats\":");
                out.Append(_FmtU64Quoted(stx->feeSats));
                DBtcDecodedTx* dec = ::new (DNewNothrow) DBtcDecodedTx();
                if (dec && DBtcInspector::DecodeRawTx(stx->rawBytes, stx->rawLen, testnet, *dec, NULL))
                {
                    out.Append(",\"decoded\":");
                    out.Append(_FormatDecodedTxJson(*dec));
                }
                delete dec;
            }
            delete stx;
        }
    }
    out.Append("}");
    rep.Resolve(out.GetStr());
}


static DVoid _OnBtcCoinJoinCreate(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    const DBool testnet = HAJson::Flag(a, "testnet", false);
    DUInt64 equalSats = 0, feeRate = 2ULL;
    if (!_ReadU64Field(a, "equalDenomSats", 0ULL, equalSats, NULL) || equalSats < DBTC_DUST_THRESHOLD_SATS)
    {
        rep.Reject("EDENOM", "Enter an equal CoinJoin denomination >= 546 sats");
        return;
    }
    if (!_ReadU64Field(a, "feeRateSatVb", 2ULL, feeRate, NULL) || feeRate == 0ULL || feeRate > 1000000ULL)
    {
        rep.Reject("EFEE", "Invalid CoinJoin fee rate or out of range (1..1000000 sat/vB)");
        return;
    }

    DStringA spec = HAJson::Str(a, "participantsSpec");
    DBtcCoinJoinParticipant parts[DBTC_MAX_INPUTS];
    DInt32 pCnt = 0;
    DCStr p = spec.GetStr();
    while (*p != 0)
    {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
            ++p;
        if (*p == 0) break;
        DCStr start = p;
        while (*p != 0 && *p != '\r' && *p != '\n')
            ++p;
        DStringA line(start, (DInt32)(p - start));
        line.Trim();
        if (line.IsEmpty() || line.GetStr()[0] == '#') continue;
        if (pCnt >= DBTC_MAX_INPUTS)
        {
            rep.Reject("ECOINJOIN", "CoinJoin participant input count exceeds limit (32)");
            return;
        }

        // 格式: txid|vout|sats|fromAddr|equalAddr|changeAddr(可选) 或 ':' 分隔 (支持 '|' 或 ',')
        DStringA cols[6];
        DInt32 cIdx = 0;
        DCStr q = line.GetStr();
        while (*q != 0 && cIdx < 6)
        {
            DCStr cs = q;
            while (*q != 0 && *q != '|' && *q != ',')
                ++q;
            cols[cIdx] = DStringA(cs, (DInt32)(q - cs));
            cols[cIdx].Trim();
            ++cIdx;
            if (*q == '|' || *q == ',') ++q;
        }
        if (cIdx < 5)
        {
            rep.Reject("ECOINJOIN", "Participant format per line: txid|vout|input_sats|input_P2WPKH_addr|equal_out_addr|change_addr(optional)");
            return;
        }
        DBtcCoinJoinParticipant pt;
        DUInt64 voutU = 0, valU = 0;
        DBtcAddrInfo fromInfo, eqInfo, chgInfo;
        if (!DBtcTx::TxidFromHex(cols[0].GetStr(), pt.utxo.txid) || !_ParseDecimalU64Strict(cols[1].GetStr(), voutU) ||
            voutU > 0xFFFFFFFFULL || !_ParseDecimalU64Strict(cols[2].GetStr(), valU) || valU == 0ULL ||
            !DBtcAddress::ParseAddress(cols[3].GetStr(), fromInfo) || fromInfo.type != DBTC_ADDR_P2WPKH ||
            fromInfo.scriptPubKeyLen != 22 || fromInfo.isTestnet != testnet ||
            !DBtcAddress::ParseAddress(cols[4].GetStr(), eqInfo) || eqInfo.isTestnet != testnet ||
            (cIdx >= 6 && !cols[5].IsEmpty() &&
             (!DBtcAddress::ParseAddress(cols[5].GetStr(), chgInfo) || chgInfo.isTestnet != testnet)))
        {
            rep.Reject(
                "ECOINJOIN",
                "Invalid or cross-network participant entry (CoinJoin inputs must be same-network Native SegWit P2WPKH addresses and outputs on the same network)");
            return;
        }
        pt.utxo.vout = (DUInt32)voutU;
        pt.utxo.valueSats = valU;
        DStdLib::memcpy(pt.inputScriptPubKey, fromInfo.scriptPubKey, 22);
        pt.equalOutputAddress = cols[4];
        if (cIdx >= 6) pt.changeAddress = cols[5];
        parts[pCnt++] = pt;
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
    DStringA err, b64;
    if (!DBtcPsbt::CreateCoinJoin(parts, pCnt, equalSats, feeRate > 0 ? feeRate : 2ULL, *doc, &err) ||
        !DBtcPsbt::ToBase64(*doc, b64, &err) || !DBtcPsbt::Inspect(*doc, NULL, testnet, *sum))
    {
        delete doc;
        delete sum;
        rep.Reject("ECOINJOIN", err.IsEmpty() ? "Failed to build CoinJoin PSBT" : err.GetStr());
        return;
    }
    DStringA out = _FormatPsbtSummaryJson(*sum, b64, 0);
    delete doc;
    delete sum;
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcCoinJoinSign(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA b64 = HAJson::Str(a, "psbtBase64");
    b64.Trim();
    const DBool testnet = HAJson::Flag(a, "testnet", false);
    WBWallet w;
    if (walletId.IsEmpty() || !WBStore::GetById(walletId, &w) || w.btcIsMultisig || w.btcIsWatchOnly)
    {
        rep.Reject("EWALLET", "Select a single-sig BTC wallet to sign your local CoinJoin input");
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
    // 尝试用当前钱包常用收款/找零槽位私钥匹配并签名属于本机的 P2WPKH 输入
    DInt32 totalAdded = 0;
    const DInt32 maxRecv = w.btcReceiveIndex >= 0 ? w.btcReceiveIndex : 0;
    for (DInt32 idx = 0; idx <= maxRecv && idx <= 20; ++idx)
    {
        DWeb3DerivedAccount acc;
        if (!WBStore::DeriveBtcSlotByKind(walletId, DBTC_SPEND_P2WPKH, 0u, (DUInt32)idx, testnet, acc, NULL, NULL))
            break;
        DInt32 added = 0;
        DBtcPsbt::SignP2WPKHInputsWithKey(*doc, acc.privateKey, added, NULL);
        DSecureZero(acc.privateKey, sizeof(acc.privateKey));
        totalAdded += added;
    }
    const DInt32 maxChg = w.btcChangeIndex >= 0 ? w.btcChangeIndex : 0;
    for (DInt32 idx = 0; idx <= maxChg && idx <= 20; ++idx)
    {
        DWeb3DerivedAccount acc;
        if (!WBStore::DeriveBtcSlotByKind(walletId, DBTC_SPEND_P2WPKH, 1u, (DUInt32)idx, testnet, acc, NULL, NULL))
            break;
        DInt32 added = 0;
        DBtcPsbt::SignP2WPKHInputsWithKey(*doc, acc.privateKey, added, NULL);
        DSecureZero(acc.privateKey, sizeof(acc.privateKey));
        totalAdded += added;
    }
    if (totalAdded <= 0)
    {
        delete doc;
        delete sum;
        rep.Reject("ENOMATCH", "No unsigned input matching this wallet's P2WPKH public key was found in the CoinJoin PSBT");
        return;
    }
    DStringA signedB64;
    if (!DBtcPsbt::ToBase64(*doc, signedB64, &err) || !DBtcPsbt::Inspect(*doc, NULL, testnet, *sum))
    {
        delete doc;
        delete sum;
        rep.Reject("EPSBT", err.IsEmpty() ? "Failed to encode signed CoinJoin PSBT" : err.GetStr());
        return;
    }
    DStringA out = _FormatPsbtSummaryJson(*sum, signedB64, totalAdded);
    delete doc;
    delete sum;
    rep.Resolve(out.GetStr());
}


static DVoid _OnBtcSilentPaymentInfo(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork net = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));

    DBtcSilentPaymentIdentity spId;
    DStringA err;
    if (!WBStore::DeriveWalletSilentPayment(walletId, net, spId, &err))
    {
        rep.Reject("ESILENT", err.IsEmpty() ? "Failed to derive BIP-352 Silent Payment address" : err.GetStr());
        return;
    }
    DStringA scanHex = _BytesToHexLower(spId.scanPubKey, 33);
    DStringA spendHex = _BytesToHexLower(spId.spendPubKey, 33);
    DChar pathBuf[64];
    DStdLib::snprintf(pathBuf, (DInt32)sizeof(pathBuf), "m/352'/%u'/%u'/{0',1'}/0",
                      DBtcAddress::IsTestNetwork(net) ? 1u : 0u, (unsigned)spId.accountIndex);
    DStringA out("{\"ok\":true,\"spAddress\":\"");
    out.Append(HAJson::Esc(spId.spAddress));
    out.Append("\",\"scanPubHex\":\"");
    out.Append(HAJson::Esc(scanHex));
    out.Append("\",\"spendPubHex\":\"");
    out.Append(HAJson::Esc(spendHex));
    out.Append("\",\"path\":\"");
    out.Append(HAJson::Esc(pathBuf));
    out.Append("\",\"accountIndex\":");
    out.Append(_FmtU64Plain((DUInt64)spId.accountIndex));
    out.Append("}");
    spId.WipeSecrets();
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcSilentPaymentDeriveOut(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA recipientSp = HAJson::Str(a, "recipientSpAddr");
    recipientSp.Trim();
    DStringA utxoTxidHex = HAJson::Str(a, "utxoTxid");
    utxoTxidHex.Trim();
    const DUInt32 utxoVout = (DUInt32)HAJson::Int(a, "utxoVout", 0);
    const DUInt32 branch = (DUInt32)HAJson::Int(a, "branch", 0);
    const DUInt32 slotIdx = (DUInt32)HAJson::Int(a, "slotIndex", 0);
    const DUInt32 outK = (DUInt32)HAJson::Int(a, "outputK", 0);
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork net = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));
    DStringA addrKindStr = HAJson::Str(a, "addrKind");
    const DBtcInputSpendKind spendKind = _ParseBtcSpendKind(addrKindStr.GetStr(), HAJson::Flag(a, "btcTaproot", false));

    DBtcUtxo utxo;
    if (!DBtcTx::TxidFromHex(utxoTxidHex.GetStr(), utxo.txid))
    {
        rep.Reject("ETXID", "Provide a valid 64-hex input UTXO TxID");
        return;
    }
    utxo.vout = utxoVout;
    utxo.valueSats = 100000ULL;

    DWeb3DerivedAccount slotAcc;
    DStringA err;
    if (!WBStore::DeriveBtcSlotNet(walletId, spendKind, branch, slotIdx, net, slotAcc, NULL, &err))
    {
        rep.Reject("EWALLET", err.IsEmpty() ? "Failed to derive input slot private key (watch-only wallets cannot derive Silent Payment outputs)" : err.GetStr());
        return;
    }
    DByte inPriv[1][32];
    if (spendKind == DBTC_SPEND_P2TR)
    {
        DByte twkX[32];
        if (!DBtcTx::DeriveTaprootOutputKey(slotAcc.privateKey, inPriv[0], twkX, NULL))
        {
            DSecureZero(slotAcc.privateKey, sizeof(slotAcc.privateKey));
            DSecureZero(inPriv, sizeof(inPriv));
            rep.Reject("ESILENT", "Failed to apply BIP-86 Taproot tweak for Silent Payment derivation");
            return;
        }
    }
    else
    {
        DStdLib::memcpy(inPriv[0], slotAcc.privateKey, 32);
    }
    DSecureZero(slotAcc.privateKey, sizeof(slotAcc.privateKey));
    const DBool isTr[1] = { spendKind == DBTC_SPEND_P2TR };

    DBtcSilentPaymentOutput spOut;
    const DBool ok =
        DBtcPrivacy::CreateSilentPaymentOutput(inPriv, &utxo, isTr, 1, recipientSp.GetStr(), outK, net, spOut, &err);
    DSecureZero(inPriv, sizeof(inPriv));
    if (!ok)
    {
        rep.Reject("ESILENT", err.IsEmpty() ? "Failed to derive BIP-352 one-time Taproot output" : err.GetStr());
        return;
    }
    DStringA out("{\"ok\":true,\"taprootAddress\":\"");
    out.Append(HAJson::Esc(spOut.taprootAddress));
    out.Append("\",\"outputXOnlyHex\":\"");
    out.Append(HAJson::Esc(_BytesToHexLower(spOut.outputXOnly, 32)));
    out.Append("\",\"tweakHex\":\"");
    out.Append(HAJson::Esc(_BytesToHexLower(spOut.tweakScalar, 32)));
    out.Append("\",\"outputIndexK\":");
    out.Append(_FmtU64Plain((DUInt64)spOut.outputIndexK));
    out.Append("}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcStonewallBuild(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA toAddr = HAJson::Str(a, "toAddress");
    toAddr.Trim();
    DUInt64 amountSats = 0;
    if (!_ReadU64Field(a, "amountSats", 0, amountSats, NULL) || amountSats < 1000ULL)
    {
        rep.Reject("EAMOUNT", "Stonewall privacy transaction amount must be at least 1,000 sats");
        return;
    }
    DUInt64 feeRate = 0;
    if (!_ReadU64Field(a, "feeRateSatVb", 0, feeRate, NULL) || feeRate > 1000000ULL)
    {
        rep.Reject("EFEE", "Invalid Stonewall fee rate or exceeds safety cap (1000000 sat/vB)");
        return;
    }
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork btcNet = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));
    const DBool isTest = DBtcAddress::IsTestNetwork(btcNet);
    DStringA addrKindStr = HAJson::Str(a, "addrKind");
    const DBtcInputSpendKind spendKind = _ParseBtcSpendKind(addrKindStr.GetStr(), HAJson::Flag(a, "btcTaproot", false));
    const DBool broadcast = HAJson::Flag(a, "broadcast", false);

    WBWallet w;
    if (walletId.IsEmpty() || !WBStore::GetById(walletId, &w) || w.btcIsWatchOnly || w.btcIsMultisig)
    {
        rep.Reject("EWALLET", "Stonewall requires a single-sig hot wallet (watch-only and multisig wallets are not supported for auto coin selection)");
        return;
    }
    DBtcAddrInfo toInfo;
    if (!DBtcAddress::ParseAddress(toAddr.GetStr(), toInfo) || toInfo.isTestnet != isTest)
    {
        rep.Reject("EADDR", "Invalid destination address or network mismatch");
        return;
    }
    DStringA chainKey, rpcUrl, explorerPrefix, rpcErr;
    if (!_ResolveBtcRpcUrl(a, isTest, chainKey, rpcUrl, explorerPrefix, rpcErr))
    {
        rep.Reject("ESCHEME", rpcErr.GetStr());
        return;
    }

    // 预派生 3 个互不重复的本钱包找零/等额镜像地址 (并立刻擦除派生私钥)
    const DUInt32 baseChg = (DUInt32)(w.btcChangeIndex > 0 ? w.btcChangeIndex : 0);
    DStringA ownAddrs[3];
    for (DInt32 k = 0; k < 3; ++k)
    {
        DWeb3DerivedAccount acc;
        DStringA derr;
        if (!WBStore::DeriveBtcSlotNet(walletId, spendKind, 1u, baseChg + (DUInt32)k, btcNet, acc, NULL, &derr))
        {
            rep.Reject("EWALLET", derr.IsEmpty() ? "Failed to derive Stonewall decoy/change address" : derr.GetStr());
            return;
        }
        DSecureZero(acc.privateKey, sizeof(acc.privateKey));
        ownAddrs[k] = acc.address;
    }

    WBRpcJob* job = ::new (DNewNothrow) WBRpcJob();
    if (!job)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    DStringA descErr;
    if (!WBStore::ExportWalletSingleDescriptor(walletId, spendKind, btcNet, job->btcSingleDesc, &descErr))
    {
        delete job;
        rep.Reject("EDESC", descErr.IsEmpty() ? "Current wallet is not an HD mnemonic wallet; cannot run Stonewall" : descErr.GetStr());
        return;
    }
    job->op = WB_RPC_BTC_STONEWALL;
    job->rep = rep;
    job->family = DWEB3_FAMILY_BTC;
    job->walletId = walletId;
    job->chainKey = chainKey;
    job->rpcUrl = rpcUrl;
    job->explorerPrefix = explorerPrefix;
    job->btcNet = btcNet;
    job->btcSpendKind = spendKind;
    job->btcGapLimit = 10;
    job->btcAllowSelfSigned = HAJson::Flag(a, "allowSelfSigned", false);
    job->multisigSpendIndex = (DUInt32)(w.btcReceiveIndex > 0 ? w.btcReceiveIndex : 0);
    job->multisigChangeIndex = baseChg;
    job->address = toAddr;
    job->stonewallAmountSats = amountSats;
    job->stonewallDecoyAddr = ownAddrs[0];
    job->stonewallChangeAddrA = ownAddrs[1];
    job->stonewallChangeAddrB = ownAddrs[2];
    job->btcFeeRate = feeRate;
    job->btcShouldBroadcast = broadcast;
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Network task queue is full");
    }
}


static DVoid _OnBtcPayJoinParse(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA uriStr = HAJson::Str(a, "uri");
    uriStr.Trim();
    if (uriStr.Find('#') >= 0)
    {
        DBtcPrivacy::PayJoinV2Uri v2;
        DStringA v2Err;
        if (!DBtcPrivacy::ParsePayJoinV2Uri(uriStr.GetStr(), v2, &v2Err))
        {
            rep.Reject("EPAYJOIN_V2", v2Err.IsEmpty() ? "Failed to parse BIP-77 PayJoin v2 URI" : v2Err.GetStr());
            return;
        }
        DStringA out("{\"ok\":true,\"version\":2,\"address\":\"");
        out.Append(HAJson::Esc(v2.address));
        out.Append("\",\"hasAmount\":");
        out.Append(HAJson::Bool(v2.hasAmount));
        out.Append(",\"amountSats\":");
        out.Append(_FmtU64Quoted(v2.amountSats));
        out.Append(",\"pjEndpoint\":\"");
        out.Append(HAJson::Esc(v2.mailboxUrl));
        out.Append("\",\"ohttpRelayUrl\":\"");
        out.Append(HAJson::Esc(v2.ohttpRelayUrl));
        out.Append("\",\"hasOhttpKey\":");
        out.Append(HAJson::Bool(v2.hasOhttpKey));
        out.Append(",\"expiresAtUnix\":");
        out.Append(_FmtU64Plain(v2.expiresAtUnix));
        out.Append(",\"disableOutputSubstitution\":");
        out.Append(HAJson::Bool(v2.disableOutputSubstitution));
        out.Append(",\"message\":\"");
        out.Append(HAJson::Esc(v2.message));
        out.Append("\"}");
        rep.Resolve(out.GetStr());
        return;
    }
    DBtcPrivacy::PayJoinUri uri;
    DStringA err;
    if (!DBtcPrivacy::ParsePayJoinUri(uriStr.GetStr(), uri, &err))
    {
        rep.Reject("EPAYJOIN", err.IsEmpty() ? "Failed to parse BIP-78/77 PayJoin URI" : err.GetStr());
        return;
    }
    DStringA out("{\"ok\":true,\"version\":1,\"address\":\"");
    out.Append(HAJson::Esc(uri.address));
    out.Append("\",\"hasAmount\":");
    out.Append(HAJson::Bool(uri.hasAmount));
    out.Append(",\"amountSats\":");
    out.Append(_FmtU64Quoted(uri.amountSats));
    out.Append(",\"pjEndpoint\":\"");
    out.Append(HAJson::Esc(uri.pjEndpoint));
    out.Append("\",\"disableOutputSubstitution\":");
    out.Append(HAJson::Bool(uri.disableOutputSubstitution));
    out.Append(",\"message\":\"");
    out.Append(HAJson::Esc(uri.message));
    out.Append("\"}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcPayJoinBuildUri(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA addr = HAJson::Str(a, "address");
    addr.Trim();
    DStringA pjUrl = HAJson::Str(a, "pjEndpoint");
    pjUrl.Trim();
    DUInt64 amtSats = 0;
    _ReadU64Field(a, "amountSats", 0, amtSats, NULL);
    const DBool allowSub = HAJson::Flag(a, "allowOutputSubstitution", true);
    DStringA built = DBtcPrivacy::BuildPayJoinUri(addr.GetStr(), amtSats, pjUrl.GetStr(), allowSub);
    if (built.IsEmpty())
    {
        rep.Reject("EPAYJOIN", "Failed to build BIP-78 PayJoin URI (check recipient address and https:// or .onion endpoint)");
        return;
    }
    DStringA out("{\"ok\":true,\"uri\":\"");
    out.Append(HAJson::Esc(built));
    out.Append("\"}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcPayJoinSend(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    if (WBStore::IsAirGapMode())
    {
        rep.Reject("EAIRGAP", "Network requests to external PayJoin endpoints are blocked in Air-Gap mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA pjUri = HAJson::Str(a, "uri");
    pjUri.Trim();
    DStringA psbtB64 = HAJson::Str(a, "psbtBase64");
    psbtB64.Trim();
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA changeAddr = HAJson::Str(a, "changeAddress");
    changeAddr.Trim();
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork btcNet = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));
    const DBool isTest = DBtcAddress::IsTestNetwork(btcNet);
    const DBool shouldBroadcast = HAJson::Flag(a, "broadcast", false);
    const DBool confirmed = HAJson::Flag(a, "confirmed", false);
    DStringA proposalB64 = HAJson::Str(a, "proposalPsbtBase64");
    proposalB64.Trim();
    DUInt64 minFeeRate = 1ULL;
    DUInt64 maxAddFee = 5000ULL;
    if (!_ReadU64Field(a, "feeRateSatVb", 1ULL, minFeeRate, NULL) || minFeeRate == 0ULL || minFeeRate > 1000000ULL ||
        !_ReadU64Field(a, "maxAdditionalFeeSats", 5000ULL, maxAddFee, NULL))
    {
        rep.Reject("EFEE", "Invalid PayJoin fee rate or max additional fee parameter");
        return;
    }

    if (pjUri.IsEmpty() || psbtB64.IsEmpty())
    {
        rep.Reject("EPAYJOIN", "Provide a PayJoin URI (bitcoin:...?pj=...) and a sender-signed fallback PSBT");
        return;
    }

    DStringA chainKey, rpcUrl, explorerPrefix, rpcErr;
    if (shouldBroadcast)
    {
        if (!_ResolveBtcRpcUrl(a, isTest, chainKey, rpcUrl, explorerPrefix, rpcErr))
        {
            rep.Reject("ESCHEME", rpcErr.GetStr());
            return;
        }
    }
    else
    {
        chainKey = !chainStr.IsEmpty() ? chainStr : DStringA(isTest ? "btc-testnet" : "btc");
    }

    WBRpcJob* job = ::new (DNewNothrow) WBRpcJob();
    if (!job)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    job->op = WB_RPC_BTC_PAYJOIN_SEND;
    job->rep = rep;
    job->family = DWEB3_FAMILY_BTC;
    job->walletId = walletId;
    job->chainKey = chainKey;
    job->btcNet = btcNet;
    job->payjoinUri = pjUri;
    job->psbtBase64 = psbtB64;
    job->btcChangeAddr = changeAddr;
    job->btcFeeRate = minFeeRate;
    job->payjoinMaxAddFee = maxAddFee;
    job->payjoinConfirmed = confirmed;
    job->payjoinProposalB64 = proposalB64;
    job->btcShouldBroadcast = shouldBroadcast;
    job->rpcUrl = rpcUrl;
    job->apiKey = HAJson::Str(a, "apiKey");
    job->btcAllowSelfSigned = HAJson::Flag(a, "allowSelfSigned", false);
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Network task queue is full");
    }
}

static DVoid _OnBtcPayJoinReceiveProposal(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA psbtB64 = HAJson::Str(a, "psbtBase64");
    psbtB64.Trim();
    DStringA txidHex = HAJson::Str(a, "txid");
    txidHex.Trim();
    const DUInt32 vout = (DUInt32)HAJson::Int(a, "vout", 0);
    DUInt64 valueSats = 0;
    DUInt64 feeRate = 2ULL;
    if (!_ReadU64Field(a, "valueSats", 0, valueSats, NULL) || !_ReadU64Field(a, "feeRateSatVb", 2ULL, feeRate, NULL) ||
        feeRate == 0ULL || feeRate > 1000000ULL)
    {
        rep.Reject("EFEE", "Invalid PayJoin receiver amount or fee rate (allowed range 1..1000000 sat/vB)");
        return;
    }
    DUInt64 branchU64 = 0, indexU64 = 0;
    if (!_ReadU64Field(a, "branch", 0ULL, branchU64, NULL) || !_ReadU64Field(a, "index", 0ULL, indexU64, NULL) ||
        (branchU64 != 0ULL && branchU64 != 1ULL) || indexU64 > 0x7FFFFFFFULL)
    {
        rep.Reject("EPATH", "BIP-32 change branch must be 0 or 1, and address index must be in 0..2147483647");
        return;
    }
    const DUInt32 branch = (DUInt32)branchU64;
    const DUInt32 index = (DUInt32)indexU64;
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork btcNet = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));
    DStringA kindStr = HAJson::Str(a, "spendKind");
    WBWallet w;
    if (walletId.IsEmpty() || !WBStore::GetById(walletId, &w))
    {
        rep.Reject("ENOWALLET", "Specified receiver wallet not found");
        return;
    }
    const DBtcInputSpendKind kind = _ParseBtcSpendKind(kindStr.GetStr(), w.btcPreferTaproot);
    if (psbtB64.IsEmpty() || txidHex.GetDataLength() != 64 || valueSats == 0)
    {
        rep.Reject("EPAYJOIN", "Provide sender fallback PSBT and receiver UTXO to contribute (txid/vout/valueSats)");
        return;
    }
    DBtcUtxo rUtxo;
    if (!DBtcTx::TxidFromHex(txidHex.GetStr(), rUtxo.txid))
    {
        rep.Reject("ETXID", "Invalid receiver UTXO txid format");
        return;
    }
    rUtxo.vout = vout;
    rUtxo.valueSats = valueSats;

    DWeb3DerivedAccount slotAcc;
    DStringA dErr;
    if (!WBStore::DeriveBtcSlotNet(walletId, kind, branch, index, btcNet, slotAcc, NULL, &dErr))
    {
        DSecureZero(slotAcc.privateKey, sizeof(slotAcc.privateKey));
        rep.Reject("EDERIVE", dErr.IsEmpty() ? "Failed to derive receiver UTXO slot private key" : dErr.GetStr());
        return;
    }
    DStringA receiverAddr = HAJson::Str(a, "receiverAddress");
    receiverAddr.Trim();
    if (receiverAddr.IsEmpty()) receiverAddr = slotAcc.address;

    DStringA propB64, err;
    const DBool ok = DBtcPrivacy::BuildPayJoinProposal(psbtB64.GetStr(), receiverAddr.GetStr(), rUtxo, kind,
                                                       slotAcc.privateKey, feeRate, propB64, &err);
    DSecureZero(slotAcc.privateKey, sizeof(slotAcc.privateKey));
    if (!ok)
    {
        rep.Reject("EPAYJOIN", err.IsEmpty() ? "Failed to build BIP-78 receiver proposal PSBT" : err.GetStr());
        return;
    }

    DStringA out("{\"ok\":true,\"proposalPsbtBase64\":\"");
    out.Append(HAJson::Esc(propB64));
    out.Append("\",\"receiverAddress\":\"");
    out.Append(HAJson::Esc(receiverAddr));
    out.Append("\",\"injectedValueSats\":");
    out.Append(_FmtU64Quoted(valueSats));
    out.Append("}");
    rep.Resolve(out.GetStr());
}


static DVoid _OnBtcSilentPaymentScan(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA rawTxHex = HAJson::Str(a, "rawTxHex");
    rawTxHex.Trim();
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork net = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));
    if (walletId.IsEmpty() || rawTxHex.GetDataLength() < 40)
    {
        rep.Reject("ESILENT", "Select a wallet and paste a raw transaction hex containing Taproot outputs");
        return;
    }

    DBtcSilentPaymentIdentity spId;
    DStringA err;
    if (!WBStore::DeriveWalletSilentPayment(walletId, net, spId, &err))
    {
        rep.Reject("ESILENT", err.IsEmpty() ? "Failed to derive BIP-352 scan key" : err.GetStr());
        return;
    }

    DBuffer rawBuf;
    if (!_HexToDynamicBuf(rawTxHex.GetStr(), rawBuf, 256 * 1024))
    {
        spId.WipeSecrets();
        rep.Reject("ERAW", "Invalid raw transaction hex format");
        return;
    }

    DBtcDecodedTx* dec = ::new (DNewNothrow) DBtcDecodedTx();
    if (!dec || !DBtcInspector::DecodeRawTx(rawBuf.GetBuf(), (DInt32)rawBuf.GetSize(), DBtcAddress::IsTestNetwork(net),
                                            *dec, &err))
    {
        spId.WipeSecrets();
        delete dec;
        rep.Reject("EDECODE", err.IsEmpty() ? "Failed to parse raw transaction" : err.GetStr());
        return;
    }

    // 1. 按 BIP-352 规范在整笔交易全部输入 (dec->inputs) 上计算全局 smallest_outpoint
    // 2. 同时从原始交易字节流精确解析 P2PKH scriptSig (规避 96B 预览截断) 与 P2WPKH/P2SH-P2WPKH 见证中的 33B 压缩公钥
    DBtcUtxo smallestOp;
    DByte smallestWire36[36];
    DStdLib::memset(smallestWire36, 0xFF, sizeof(smallestWire36));
    DBool hasSmallestOp = false;
    for (DInt32 i = 0; i < dec->inputCount; ++i)
    {
        DBtcUtxo curOp;
        if (!DBtcTx::TxidFromHex(dec->inputs[i].prevTxidHex.GetStr(), curOp.txid))
        {
            spId.WipeSecrets();
            delete dec;
            rep.Reject("EDECODE", "Invalid input previous TxID format");
            return;
        }
        curOp.vout = dec->inputs[i].prevVout;
        DByte curWire36[36];
        for (DInt32 b = 0; b < 32; ++b)
            curWire36[b] = curOp.txid[31 - b];
        curWire36[32] = (DByte)(curOp.vout & 0xFFu);
        curWire36[33] = (DByte)((curOp.vout >> 8) & 0xFFu);
        curWire36[34] = (DByte)((curOp.vout >> 16) & 0xFFu);
        curWire36[35] = (DByte)((curOp.vout >> 24) & 0xFFu);
        if (!hasSmallestOp || DStdLib::memcmp(curWire36, smallestWire36, 36) < 0)
        {
            DStdLib::memcpy(smallestWire36, curWire36, 36);
            smallestOp = curOp;
            hasSmallestOp = true;
        }
    }

    // 扫描原始交易字节流提取每个输入的原始 scriptSig 切片 (供 P2PKH 压缩公钥提取)
    const DByte* rawScriptSigs[DBTC_INSPECT_MAX_INPUTS];
    DInt32 rawScriptSigLens[DBTC_INSPECT_MAX_INPUTS];
    DStdLib::memset(rawScriptSigs, 0, sizeof(rawScriptSigs));
    DStdLib::memset(rawScriptSigLens, 0, sizeof(rawScriptSigLens));
    {
        const DByte* rp = rawBuf.GetBuf();
        const DInt32 rLen = (DInt32)rawBuf.GetSize();
        DInt32 rPos = 4;
        if (rPos + 2 <= rLen && rp[rPos] == 0x00u && rp[rPos + 1] == 0x01u) rPos += 2;
        DUInt64 rawInCnt = 0;
        DInt32 csUsed = 0;
        if (rPos < rLen && DBtcTx::DecodeCompactSize(rp + rPos, rLen - rPos, rawInCnt, &csUsed))
        {
            rPos += csUsed;
            for (DUInt64 ii = 0; ii < rawInCnt && ii < (DUInt64)DBTC_INSPECT_MAX_INPUTS; ++ii)
            {
                if (rPos + 36 > rLen) break;
                rPos += 36;  // prevTxid(32) + prevVout(4)
                DUInt64 ssLen = 0;
                if (!DBtcTx::DecodeCompactSize(rp + rPos, rLen - rPos, ssLen, &csUsed)) break;
                rPos += csUsed;
                if (ssLen > (DUInt64)(rLen - rPos)) break;
                rawScriptSigs[(DInt32)ii] = rp + rPos;
                rawScriptSigLens[(DInt32)ii] = (DInt32)ssLen;
                rPos += (DInt32)ssLen;
                if (rPos + 4 > rLen) break;
                rPos += 4;  // sequence
            }
        }
    }

    DByte inPubs[DBTC_MAX_INPUTS][33];
    DBtcUtxo inOps[DBTC_MAX_INPUTS];
    DInt32 pubCnt = 0;
    for (DInt32 i = 0; i < dec->inputCount && pubCnt < DBTC_MAX_INPUTS; ++i)
    {
        DByte pk33[33];
        DStdLib::memset(pk33, 0, sizeof(pk33));
        DBool gotPk = false;
        if (dec->inputs[i].witnessCount == 2 && dec->inputs[i].witnessItems[1].byteLen == 33 &&
            dec->inputs[i].witnessItems[1].hexPreview.GetDataLength() == 66)
        {
            if (_HexToBytesStrict(dec->inputs[i].witnessItems[1].hexPreview.GetStr(), pk33, 33) &&
                (pk33[0] == 0x02u || pk33[0] == 0x03u))
                gotPk = true;
        }
        else if (dec->inputs[i].witnessCount == 0 && rawScriptSigs[i] != NULL && rawScriptSigLens[i] >= 42)
        {
            // 标准 P2PKH scriptSig: <sigLen (8..73)> <DER 0x30 ...> <0x21 (33)> <02/03 compressed pubkey[33]>
            const DByte* ss = rawScriptSigs[i];
            const DInt32 ssLen = rawScriptSigLens[i];
            const DInt32 sigLen = (DInt32)ss[0];
            if (sigLen >= 8 && sigLen <= 73 && 1 + sigLen + 1 + 33 == ssLen && ss[1] == 0x30u &&
                ss[1 + sigLen] == 0x21u && (ss[2 + sigLen] == 0x02u || ss[2 + sigLen] == 0x03u))
            {
                DStdLib::memcpy(pk33, ss + 2 + sigLen, 33);
                gotPk = true;
            }
        }
        if (gotPk && hasSmallestOp)
        {
            inOps[pubCnt] = smallestOp;
            DStdLib::memcpy(inPubs[pubCnt], pk33, 33);
            ++pubCnt;
        }
    }

    // Optional prevout Taproot x-only (64-hex) or compressed (66-hex) pubkeys for BIP-352 Taproot input scanning
    DStringA prevPubsText = HAJson::Str(a, "prevoutPubkeys");
    if (!prevPubsText.IsEmpty())
    {
        DCStr pp = prevPubsText.GetStr();
        while (*pp && pubCnt < DBTC_MAX_INPUTS)
        {
            while (*pp == ' ' || *pp == '\t' || *pp == '\r' || *pp == '\n' || *pp == ',')
                ++pp;
            if (!*pp) break;
            DCStr st = pp;
            while (*pp && *pp != ' ' && *pp != '\t' && *pp != '\r' && *pp != '\n' && *pp != ',')
                ++pp;
            DStringA tok(st, (DInt32)(pp - st));
            if (tok.GetDataLength() == 66)
            {
                DByte pk33[33];
                if (_HexToBytesStrict(tok.GetStr(), pk33, 33) && (pk33[0] == 0x02u || pk33[0] == 0x03u) &&
                    hasSmallestOp)
                {
                    inOps[pubCnt] = smallestOp;
                    DStdLib::memcpy(inPubs[pubCnt], pk33, 33);
                    ++pubCnt;
                }
            }
            else if (tok.GetDataLength() == 64)
            {
                DByte pk33[33];
                pk33[0] = 0x02u;  // BIP-352: Taproot x-only output key lifts with even Y (0x02 prefix)
                if (_HexToBytesStrict(tok.GetStr(), pk33 + 1, 32) && hasSmallestOp)
                {
                    inOps[pubCnt] = smallestOp;
                    DStdLib::memcpy(inPubs[pubCnt], pk33, 33);
                    ++pubCnt;
                }
            }
        }
    }

    DStringA out("{\"ok\":true,\"txid\":\"");
    out.Append(HAJson::Esc(dec->txidHex));
    out.Append("\",\"eligibleInputCount\":");
    out.Append(HAJson::Num(pubCnt));
    out.Append(",\"matches\":[");
    DInt32 matchCnt = 0;
    if (pubCnt > 0)
    {
        for (DInt32 o = 0; o < dec->outputCount; ++o)
        {
            if (dec->outputs[o].scriptType != "P2TR" || dec->outputs[o].scriptHex.GetDataLength() != 68) continue;
            DByte spk34[34];
            if (!_HexToBytesStrict(dec->outputs[o].scriptHex.GetStr(), spk34, 34)) continue;
            DByte tweak32[32];
            DUInt32 kIdx = 0;
            if (DBtcPrivacy::ScanSilentPaymentOutput(spId.scanPrivKey, spId.spendPubKey, inPubs, inOps, pubCnt,
                                                     spk34 + 2, 16u, tweak32, &kIdx, NULL))
            {
                if (matchCnt > 0) out.Append(",");
                out.Append("{\"vout\":");
                out.Append(HAJson::Num(o));
                out.Append(",\"valueSats\":");
                out.Append(_FmtU64Quoted(dec->outputs[o].valueSats));
                out.Append(",\"address\":\"");
                out.Append(HAJson::Esc(dec->outputs[o].address));
                out.Append("\",\"k\":");
                out.Append(_FmtU64Plain((DUInt64)kIdx));
                out.Append(",\"tweakHex\":\"");
                DStringA tHex = _BytesToHexLower(tweak32, 32);
                out.Append(HAJson::Esc(tHex));
                tHex.Zero();
                out.Append("\"}");
                DSecureZero(tweak32, sizeof(tweak32));
                ++matchCnt;
            }
        }
    }
    spId.WipeSecrets();
    delete dec;
    out.Append("],\"matchCount\":");
    out.Append(HAJson::Num(matchCnt));
    out.Append("}");
    rep.ResolveSensitive(out.GetStr());
    out.Zero();
    out.Empty();
}

static DVoid _OnBtcSilentPaymentSpend(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA txidHex = HAJson::Str(a, "txid");
    txidHex.Trim();
    DStringA tweakHex = HAJson::Str(a, "tweakHex");
    tweakHex.Trim();
    DStringA expectedAddr = HAJson::Str(a, "expectedAddress");
    expectedAddr.Trim();
    DStringA toAddress = HAJson::Str(a, "toAddress");
    toAddress.Trim();
    DStringA changeAddress = HAJson::Str(a, "changeAddress");
    changeAddress.Trim();
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork net = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));

    DUInt64 voutU64 = 0ULL, valueSats = 0ULL, amountSats = 0ULL, feeRate = 2ULL, feeSats = 0ULL, lockTimeU64 = 0ULL;
    if (walletId.IsEmpty() || txidHex.GetDataLength() != 64 || tweakHex.GetDataLength() != 64 || toAddress.IsEmpty())
    {
        rep.Reject("ESILENT", "Enter complete Silent Payment UTXO details (TxID / Tweak) and destination address");
        return;
    }
    if (!_ReadU64Field(a, "vout", 0ULL, voutU64, NULL) || voutU64 > 0xFFFFFFFFULL ||
        !_ReadU64Field(a, "valueSats", 0ULL, valueSats, NULL) || valueSats < DBTC_DUST_THRESHOLD_SATS)
    {
        rep.Reject("ESILENT", "Invalid Silent Payment UTXO vout or amount (sats)");
        return;
    }
    _ReadU64Field(a, "amountSats", 0ULL, amountSats, NULL);
    _ReadU64Field(a, "feeRate", 2ULL, feeRate, NULL);
    _ReadU64Field(a, "feeSats", 0ULL, feeSats, NULL);
    _ReadU64Field(a, "lockTime", 0ULL, lockTimeU64, NULL);
    if (lockTimeU64 > 0xFFFFFFFFULL)
    {
        rep.Reject("ELOCK", "nLockTime exceeds 32-bit range");
        return;
    }

    DBtcUtxo utxo;
    if (!DBtcTx::TxidFromHex(txidHex.GetStr(), utxo.txid))
    {
        rep.Reject("ETXID", "Invalid Silent Payment UTXO TxID format");
        return;
    }
    utxo.vout = (DUInt32)voutU64;
    utxo.valueSats = valueSats;
    utxo.sequence = DBTC_DEFAULT_SEQUENCE;

    DByte tweak32[1][32];
    if (!_HexToBytesStrict(tweakHex.GetStr(), tweak32[0], 32))
    {
        rep.Reject("ETWEAK", "BIP-352 tweak scalar must be 64 hex characters");
        return;
    }

    if (feeSats == 0ULL)
    {
        if (feeRate == 0ULL) feeRate = 2ULL;
        if (feeRate > 1000000ULL) feeRate = 1000000ULL;
        const DInt32 estOuts = (amountSats > 0ULL && !changeAddress.IsEmpty()) ? 2 : 1;
        const DUInt32 estVb = DBtcTx::EstimateTaprootVSize(1, estOuts);
        feeSats = (DUInt64)estVb * feeRate;
        if (feeSats < 110ULL) feeSats = 110ULL;
    }

    DBtcSignedTx* signedTx = ::new (DNewNothrow) DBtcSignedTx();
    if (!signedTx)
    {
        DSecureZero(tweak32, sizeof(tweak32));
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    DStringA derivedAddr, err;
    const DBool ok = WBStore::SignWalletSilentPaymentSpend(
        walletId, net, &utxo, tweak32, 1, expectedAddr.GetStr(), toAddress.GetStr(), amountSats, changeAddress.GetStr(),
        feeSats, (DUInt32)lockTimeU64, *signedTx, &derivedAddr, &err);
    DSecureZero(tweak32, sizeof(tweak32));
    if (!ok || !signedTx->ok)
    {
        DStringA msg = !err.IsEmpty()
                           ? err
                           : (!signedTx->message.IsEmpty() ? signedTx->message : DStringA("BIP-352 Silent Payment spend signing failed"));
        delete signedTx;
        rep.Reject("ESILENT", msg.GetStr());
        return;
    }

    DStringA rawHex = _BytesToHexLower(signedTx->rawBytes, signedTx->rawLen);
    DStringA out("{\"ok\":true,\"txid\":\"");
    out.Append(HAJson::Esc(signedTx->txidHex));
    out.Append("\",\"rawHex\":\"");
    out.Append(HAJson::Esc(rawHex));
    out.Append("\",\"fromAddress\":\"");
    out.Append(HAJson::Esc(derivedAddr));
    out.Append("\",\"toAddress\":\"");
    out.Append(HAJson::Esc(toAddress));
    out.Append("\",\"vsize\":");
    out.Append(_FmtU64Plain((DUInt64)signedTx->vsize));
    out.Append(",\"totalInSats\":");
    out.Append(_FmtU64Quoted(signedTx->totalInSats));
    out.Append(",\"totalOutSats\":");
    out.Append(_FmtU64Quoted(signedTx->totalOutSats));
    out.Append(",\"feeSats\":");
    out.Append(_FmtU64Quoted(signedTx->feeSats));
    out.Append(",\"changeSats\":");
    out.Append(_FmtU64Quoted(signedTx->changeSats));
    out.Append("}");
    delete signedTx;
    rep.Resolve(out.GetStr());
}


static DVoid _OnBtcBip353Resolve(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    if (WBStore::IsAirGapMode())
    {
        rep.Reject("EAIRGAP", "DoH resolution for BIP-353 addresses is blocked in Air-Gap mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA humanAddr = HAJson::Str(a, "humanAddress");
    DStringA dohUrl = HAJson::Str(a, "dohEndpoint");
    humanAddr.Trim();
    dohUrl.Trim();
    DStringA normHuman, qname, err;
    if (!DBtcTools::BuildBip353QueryName(humanAddr.GetStr(), normHuman, qname, &err))
    {
        rep.Reject("EBIP353", err.IsEmpty() ? "Invalid BIP-353 address format (example: user@domain.com)" : err.GetStr());
        return;
    }
    WBRpcJob* job = ::new (DNewNothrow) WBRpcJob();
    if (!job)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    job->op = WB_RPC_BTC_BIP353_RESOLVE;
    job->rep = rep;
    job->family = DWEB3_FAMILY_BTC;
    job->bip353HumanAddr = normHuman;
    job->bip353DohUrl = dohUrl;
    if (!_EnqueueRpcJob(job))
    {
        delete job;
        rep.Reject("EBUSY", "Network task queue is full");
    }
}


namespace WBBridgeDetail
{

DVoid BindPrivacyHandlers(DWebView* web)
{
    web->Bind("btc.musig2KeyAgg", _OnBtcMusig2KeyAgg, NULL);
    web->Bind("btc.musig2NonceGen", _OnBtcMusig2NonceGen, NULL);
    web->Bind("btc.musig2PartialSign", _OnBtcMusig2PartialSign, NULL);
    web->Bind("btc.musig2Aggregate", _OnBtcMusig2Aggregate, NULL);
    web->Bind("btc.coinjoinCreate", _OnBtcCoinJoinCreate, NULL);
    web->Bind("btc.coinjoinSign", _OnBtcCoinJoinSign, NULL);
    web->Bind("btc.silentPaymentInfo", _OnBtcSilentPaymentInfo, NULL);
    web->Bind("btc.silentPaymentDeriveOut", _OnBtcSilentPaymentDeriveOut, NULL);
    web->Bind("btc.silentPaymentScan", _OnBtcSilentPaymentScan, NULL);
    web->Bind("btc.silentPaymentSpend", _OnBtcSilentPaymentSpend, NULL);
    web->Bind("btc.stonewallBuild", _OnBtcStonewallBuild, NULL);
    web->Bind("btc.payjoinParse", _OnBtcPayJoinParse, NULL);
    web->Bind("btc.payjoinBuildUri", _OnBtcPayJoinBuildUri, NULL);
    web->Bind("btc.payjoinSend", _OnBtcPayJoinSend, NULL);
    web->Bind("btc.payjoinReceiveProposal", _OnBtcPayJoinReceiveProposal, NULL);
    web->Bind("btc.bip353Resolve", _OnBtcBip353Resolve, NULL);
}

}  // namespace WBBridgeDetail
