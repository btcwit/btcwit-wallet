//
//  WBBridgeScripts.cpp -- CLTV/CSV/HTLC, Miniscript/Tapscript, BIP-322/137, BIP-21, BIP-329, BIP-85, Air-Gap & SeedQR RPCs
//
#include "shell/bridge/WBBridgeInternal.h"

using namespace WBBridgeDetail;

static DBool _BuildScriptVaultFromArgs(DCStr a, const DStringA& walletId, DBool testnet, DBtcScriptVault& vaultOut,
                                       DStringA& errOut)
{
    DStringA kindStr = HAJson::Str(a, "templateKind");
    DByte primaryPub[33];
    DStringA priHex = HAJson::Str(a, "primaryPubHex");
    priHex.Trim();
    if (!priHex.IsEmpty())
    {
        if (!_HexToBytesStrict(priHex.GetStr(), primaryPub, 33))
        {
            errOut = "Primary public key must be 66-hex compressed pubkey";
            return false;
        }
    }
    else
    {
        if (!WBStore::DeriveWalletBtcPubKey33(walletId, DBTC_SPEND_P2WPKH, 0u, 0u, primaryPub, &errOut, testnet))
            return false;
    }

    DUInt64 lockVal = 0;
    if (!_ReadU64Field(a, "lockValue", 0ULL, lockVal, NULL) || lockVal == 0ULL || lockVal > 0xFFFFFFFFULL)
    {
        errOut = "Enter valid timelock parameters (CLTV block height/timestamp, or CSV relative blocks 1..65535)";
        return false;
    }

    if (DStdLib::stricmp(kindStr.GetStr(), "cltv") == 0)
    {
        return DBtcScripts::BuildCltvVault(primaryPub, (DUInt32)lockVal, testnet, vaultOut, &errOut);
    }

    DByte secondaryPub[33];
    DStringA secHex = HAJson::Str(a, "secondaryPubHex");
    secHex.Trim();
    if (!secHex.IsEmpty())
    {
        if (!_HexToBytesStrict(secHex.GetStr(), secondaryPub, 33))
        {
            errOut = "Backup/refund public key must be 66-hex compressed pubkey";
            return false;
        }
    }
    else
    {
        // 默认派生本钱包 index=1 槽位作为演示用备用恢复/退款密钥
        if (!WBStore::DeriveWalletBtcPubKey33(walletId, DBTC_SPEND_P2WPKH, 0u, 1u, secondaryPub, &errOut, testnet))
            return false;
    }

    if (DStdLib::stricmp(kindStr.GetStr(), "csv") == 0)
    {
        return DBtcScripts::BuildCsvRecoveryVault(primaryPub, secondaryPub, (DUInt32)lockVal, testnet, vaultOut,
                                                  &errOut);
    }
    if (DStdLib::stricmp(kindStr.GetStr(), "htlc") == 0)
    {
        DByte hash32[32];
        DStringA hashHex = HAJson::Str(a, "preimageHashHex");
        hashHex.Trim();
        DStringA preText = HAJson::Str(a, "preimageText");
        if (!hashHex.IsEmpty())
        {
            if (!_HexToBytesStrict(hashHex.GetStr(), hash32, 32))
            {
                errOut = "HTLC hashlock must be 64-hex SHA-256";
                return false;
            }
        }
        else if (!preText.IsEmpty())
        {
            DDigest::SHA256Span((const DByte*)preText.GetStr(), (DSizeT)preText.GetDataLength(), hash32);
        }
        else
        {
            errOut = "HTLC vault requires either preimageText or a 64-hex SHA-256 hashlock";
            return false;
        }
        return DBtcScripts::BuildHtlcVault(primaryPub, secondaryPub, hash32, (DUInt32)lockVal, testnet, vaultOut,
                                           &errOut);
    }
    errOut = "Unknown script template type (supports cltv / csv / htlc)";
    return false;
}

static DVoid _OnBtcScriptCreate(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    const DBool testnet = HAJson::Flag(a, "testnet", false);
    DBtcScriptVault* v = ::new (DNewNothrow) DBtcScriptVault();
    if (!v)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    DStringA err;
    if (!_BuildScriptVaultFromArgs(a, walletId, testnet, *v, err))
    {
        delete v;
        rep.Reject("ESCRIPT", err.IsEmpty() ? "Failed to create programmable script vault" : err.GetStr());
        return;
    }
    DStringA out("{\"ok\":true,\"address\":\"");
    out.Append(HAJson::Esc(v->address));
    out.Append("\",\"witnessScriptHex\":\"");
    out.Append(HAJson::Esc(v->witnessScriptHex));
    out.Append("\",\"scriptAsm\":\"");
    out.Append(HAJson::Esc(v->scriptAsm));
    out.Append("\",\"primaryPubHex\":\"");
    out.Append(HAJson::Esc(_BytesToHexLower(v->primaryPub33, 33)));
    out.Append("\",\"secondaryPubHex\":\"");
    out.Append(HAJson::Esc(_BytesToHexLower(v->secondaryPub33, 33)));
    out.Append("\",\"hashLockHex\":\"");
    out.Append(HAJson::Esc(_BytesToHexLower(v->hashLock32, 32)));
    out.Append("\",\"lockValue\":");
    out.Append(_FmtU64Plain((DUInt64)v->lockValue));
    out.Append(",\"summary\":\"");
    out.Append(HAJson::Esc(v->summary));
    out.Append("\"}");
    delete v;
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcScriptSpend(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    const DBool testnet = HAJson::Flag(a, "testnet", false);
    const DBool useSecondary = HAJson::Flag(a, "useSecondaryPath", false);
    DStringA toAddr = HAJson::Str(a, "toAddress");
    toAddr.Trim();
    DStringA prevTxid = HAJson::Str(a, "prevTxid");
    prevTxid.Trim();
    DUInt64 voutU = 0, prevVal = 0, feeRate = 2ULL;
    DBtcUtxo u;
    if (!DBtcTx::TxidFromHex(prevTxid.GetStr(), u.txid) || !_ReadU64Field(a, "prevVout", 0ULL, voutU, NULL) ||
        voutU > 0xFFFFFFFFULL || !_ReadU64Field(a, "prevValueSats", 0ULL, prevVal, NULL) ||
        prevVal < DBTC_DUST_THRESHOLD_SATS)
    {
        rep.Reject("EUTXO", "Provide the 64-hex TxID, vout, and satoshi value of the script vault UTXO to spend");
        return;
    }
    u.vout = (DUInt32)voutU;
    u.valueSats = prevVal;
    if (!_ReadU64Field(a, "feeRateSatVb", 2ULL, feeRate, NULL) || feeRate == 0ULL || feeRate > 1000000ULL)
    {
        rep.Reject("EFEE", "Invalid script spend fee rate or out of range (1..1000000 sat/vB)");
        return;
    }

    DBtcScriptVault* v = ::new (DNewNothrow) DBtcScriptVault();
    DBtcSignedTx* stx = ::new (DNewNothrow) DBtcSignedTx();
    if (!v || !stx)
    {
        delete v;
        delete stx;
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    DStringA err;
    if (!_BuildScriptVaultFromArgs(a, walletId, testnet, *v, err))
    {
        delete v;
        delete stx;
        rep.Reject("ESCRIPT", err.GetStr());
        return;
    }

    // 根据主路径(slot 0)或备用/退款路径(slot 1)派生对应签名私钥
    DWeb3DerivedAccount signerAcc;
    const DUInt32 keyIdx = useSecondary ? 1u : 0u;
    if (!WBStore::DeriveBtcSlotByKind(walletId, DBTC_SPEND_P2WPKH, 0u, keyIdx, testnet, signerAcc, NULL, &err))
    {
        delete v;
        delete stx;
        rep.Reject("EKEY", err.IsEmpty() ? "Failed to derive script signing private key" : err.GetStr());
        return;
    }

    DBool ok = false;
    if (v->kind == DBTC_SCRIPT_CLTV)
    {
        ok = DBtcScripts::SpendCltvVault(*v, signerAcc.privateKey, u, toAddr.GetStr(), feeRate, *stx, &err);
    }
    else if (v->kind == DBTC_SCRIPT_CSV_VAULT)
    {
        ok = DBtcScripts::SpendCsvRecoveryVault(*v, signerAcc.privateKey, useSecondary, u, toAddr.GetStr(), feeRate,
                                                *stx, &err);
    }
    else if (v->kind == DBTC_SCRIPT_HTLC)
    {
        DStringA preText = HAJson::Str(a, "preimageText");
        ok = DBtcScripts::SpendHtlcVault(*v, signerAcc.privateKey, useSecondary, (const DByte*)preText.GetStr(),
                                         preText.GetDataLength(), u, toAddr.GetStr(), feeRate, *stx, &err);
        preText.Zero();
        preText.Empty();
    }
    DSecureZero(signerAcc.privateKey, sizeof(signerAcc.privateKey));
    delete v;
    if (!ok)
    {
        delete stx;
        rep.Reject("ESPEND", err.IsEmpty() ? "Failed to sign script vault spend" : err.GetStr());
        return;
    }
    DStringA out = _FormatSignedTxWithAnatomyJson(*stx, testnet, false, DStringA());
    delete stx;
    rep.Resolve(out.GetStr());
}


static DVoid _OnBtcSignMessage(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA msg = HAJson::Str(a, "message");
    DStringA addrKindStr = HAJson::Str(a, "addrKind");
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBool testnet = HAJson::Flag(a, "testnet", false);
    const DBtcNetwork net = _BtcNetFromChainKey(chainStr.GetStr(), testnet);
    const DBool taproot = HAJson::Flag(a, "btcTaproot", false);
    const DBtcInputSpendKind kind = _ParseBtcSpendKind(addrKindStr.GetStr(), taproot);
    const DUInt32 br = (DUInt32)(HAJson::Int(a, "branch", 0) == 1 ? 1 : 0);
    const DUInt32 idx = (DUInt32)(HAJson::Int(a, "slotIndex", 0) >= 0 ? HAJson::Int(a, "slotIndex", 0) : 0);
    const DBool useBip322 = HAJson::Flag(a, "bip322", true);

    DStringA sigB64, err;
    if (!WBStore::SignBtcMessageWithWallet(walletId, kind, br, idx, useBip322, msg.GetStr(), sigB64, &err, net))
    {
        rep.Reject("ESIGN", err.IsEmpty() ? "Message signing failed" : err.GetStr());
        return;
    }
    DWeb3DerivedAccount acc;
    WBStore::DeriveBtcSlotNet(walletId, kind, br, idx, net, acc, NULL, NULL);
    DSecureZero(acc.privateKey, sizeof(acc.privateKey));

    DStringA out("{\"ok\":true,\"standard\":\"");
    out.Append((useBip322 && kind != DBTC_SPEND_P2PKH_LEGACY) ? "BIP-322 Simple" : "BIP-137");
    out.Append("\",\"address\":\"");
    out.Append(HAJson::Esc(acc.address));
    out.Append("\",\"signature\":\"");
    out.Append(HAJson::Esc(sigB64));
    out.Append("\"}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcVerifyMessage(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    DStringA address = HAJson::Str(a, "address");
    address.Trim();
    DStringA msg = HAJson::Str(a, "message");
    DStringA sig = HAJson::Str(a, "signature");
    sig.Trim();
    DStringA mode = HAJson::Str(a, "standard");

    DStringA detail;
    DBool ok = false;
    DStringA usedStd;
    if (DStdLib::stricmp(mode.GetStr(), "bip137") == 0)
    {
        ok = DBtcTools::VerifyMessageBip137(address.GetStr(), msg.GetStr(), sig.GetStr(), &detail);
        usedStd = "BIP-137";
    }
    else if (DStdLib::stricmp(mode.GetStr(), "bip322") == 0)
    {
        ok = DBtcTools::VerifyMessageBip322Simple(address.GetStr(), msg.GetStr(), sig.GetStr(), &detail);
        usedStd = "BIP-322 Simple";
    }
    else
    {
        // 自动识别: 先尝试 BIP-322 Simple, 若非 BIP-322 结构则回落 BIP-137
        ok = DBtcTools::VerifyMessageBip322Simple(address.GetStr(), msg.GetStr(), sig.GetStr(), &detail);
        usedStd = "BIP-322 Simple";
        if (!ok)
        {
            DStringA d137;
            if (DBtcTools::VerifyMessageBip137(address.GetStr(), msg.GetStr(), sig.GetStr(), &d137))
            {
                ok = true;
                detail = d137;
                usedStd = "BIP-137";
            }
        }
    }

    DStringA out("{\"valid\":");
    out.Append(HAJson::Bool(ok));
    out.Append(",\"standard\":\"");
    out.Append(HAJson::Esc(usedStd));
    out.Append("\",\"detail\":\"");
    out.Append(HAJson::Esc(detail));
    out.Append("\"}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcBip21Build(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    DStringA addr = HAJson::Str(a, "address");
    addr.Trim();
    if (!DBtcAddress::Validate(addr.GetStr()))
    {
        rep.Reject("EADDR", "Invalid Bitcoin address");
        return;
    }
    DUInt64 sats = 0;
    DStringA amtBtc = HAJson::Str(a, "amountBtc");
    amtBtc.Trim();
    if (!amtBtc.IsEmpty())
    {
        DByte amt256[32];
        if (!DWeb3Engine::ParseHumanAmount(amtBtc.GetStr(), 8, amt256) || !DWeb3Engine::Amount256ToU64(amt256, sats))
        {
            rep.Reject("EAMT", "Invalid amount format");
            return;
        }
    }
    else
    {
        _ReadU64Field(a, "amountSats", 0ULL, sats, NULL);
    }
    DStringA label = HAJson::Str(a, "label");
    DStringA msg = HAJson::Str(a, "message");
    DStringA uri = DBtcTools::BuildBip21Uri(addr.GetStr(), sats, label.GetStr(), msg.GetStr());
    DStringA out("{\"ok\":true,\"uri\":\"");
    out.Append(HAJson::Esc(uri));
    out.Append("\"}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcBip21Parse(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    DStringA uri = HAJson::Str(a, "uri");
    DBtcBip21Uri parsed;
    DStringA err;
    if (!DBtcTools::ParseBip21Uri(uri.GetStr(), parsed, &err))
    {
        rep.Reject("EBIP21", err.IsEmpty() ? "Invalid BIP-21 payment URI" : err.GetStr());
        return;
    }
    DStringA out("{\"ok\":true,\"address\":\"");
    out.Append(HAJson::Esc(parsed.address));
    out.Append("\",\"hasAmount\":");
    out.Append(HAJson::Bool(parsed.hasAmount));
    out.Append(",\"amountSats\":");
    out.Append(_FmtU64Quoted(parsed.amountSats));
    out.Append(",\"amountBtc\":\"");
    out.Append(HAJson::Esc(parsed.hasAmount ? _FormatSatsAsBtc(parsed.amountSats) : DStringA()));
    out.Append("\",\"label\":\"");
    out.Append(HAJson::Esc(parsed.label));
    out.Append("\",\"message\":\"");
    out.Append(HAJson::Esc(parsed.message));
    out.Append("\"}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcLabelsList(DCStr, DWebReply rep, DVoid*)
{
    const DInt32 n = WBStore::LabelCount();
    DStringA out("{\"count\":");
    out.Append(HAJson::Num(n));
    out.Append(",\"labels\":[");
    for (DInt32 i = 0; i < n; ++i)
    {
        DBtcBip329Record r;
        if (!WBStore::GetLabel(i, &r)) continue;
        if (i > 0) out.Append(",");
        out.Append("{\"type\":\"");
        out.Append(HAJson::Esc(r.type));
        out.Append("\",\"ref\":\"");
        out.Append(HAJson::Esc(r.ref));
        out.Append("\",\"label\":\"");
        out.Append(HAJson::Esc(r.label));
        out.Append("\"}");
    }
    out.Append("]}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcLabelSet(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    DStringA type = HAJson::Str(a, "type");
    DStringA ref = HAJson::Str(a, "ref");
    DStringA label = HAJson::Str(a, "label");
    type.Trim();
    ref.Trim();
    if (!WBStore::SetLabel(type.GetStr(), ref.GetStr(), label.GetStr()))
    {
        rep.Reject("ELABEL", "Failed to save BIP-329 label");
        return;
    }
    rep.Resolve("{\"ok\":true}");
}

static DVoid _OnBtcLabelsExport(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    const DBool saveFile = HAJson::Flag(a, "saveFile", false);
    DStringA jsonl = WBStore::ExportBip329Jsonl();
    if (saveFile)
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
        DStringA defName("BTCWitWallet-labels.jsonl");
        const char kFilt[] = "BIP-329 Labels (*.jsonl)\0*.jsonl\0All Files (*.*)\0*.*\0";
        DStringA filter(kFilt, (DInt32)(sizeof(kFilt) - 1));
        DUIWindow* owner = (g_host != NULL) ? g_host->MainWindow() : NULL;
        DStringA savePath = DUIDialog::SaveFile(owner, DStringA("Export BIP-329 Wallet Labels"), filter, defName);
        DAtomStore32(&g_modalDialogBusy, 0);
        if (DAtomLoad32(&g_shuttingDown) != 0) return;
        if (savePath.IsEmpty())
        {
            rep.Resolve("{\"cancelled\":true}");
            return;
        }
        if (!_IsSafeLocalFilePath(savePath) || !LPStore::WriteTextAtomic(savePath.GetStr(), jsonl))
        {
            rep.Reject("EIO", "Failed to write BIP-329 labels file");
            return;
        }
        DStringA out("{\"saved\":true,\"cancelled\":false,\"bytes\":");
        out.Append(HAJson::Num(jsonl.GetDataLength()));
        out.Append(",\"jsonl\":\"");
        out.Append(HAJson::Esc(jsonl));
        out.Append("\"}");
        rep.Resolve(out.GetStr());
        return;
    }
    DStringA out("{\"ok\":true,\"jsonl\":\"");
    out.Append(HAJson::Esc(jsonl));
    out.Append("\"}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcLabelsImport(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    DStringA jsonl = HAJson::Str(a, "jsonl");
    if (HAJson::Flag(a, "fromFile", false))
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
        const char kFilt[] = "BIP-329 Labels (*.jsonl;*.txt)\0*.jsonl;*.txt\0All Files (*.*)\0*.*\0";
        DStringA filter(kFilt, (DInt32)(sizeof(kFilt) - 1));
        DUIWindow* owner = (g_host != NULL) ? g_host->MainWindow() : NULL;
        DStringA openPath = DUIDialog::OpenFile(owner, DStringA("Import BIP-329 Labels File (.jsonl)"), filter);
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
            rep.Reject("EIO", "Failed to open labels file");
            return;
        }
        const DInt64 sz = f.GetSize();
        if (sz <= 0 || sz > 512 * 1024)
        {
            f.Close();
            rep.Reject("ESIZE", "Labels file is empty or exceeds 512 KB");
            return;
        }
        DBuffer buf = f.Read((DInt32)sz);
        f.Close();
        if ((DInt64)buf.GetSize() != sz)
        {
            rep.Reject("EIO", "Failed to read labels file");
            return;
        }
        jsonl = DStringA((DCStr)buf.GetBuf(), (DInt32)buf.GetSize());
    }

    DInt32 imported = 0;
    DStringA err;
    if (!WBStore::ImportBip329Jsonl(jsonl.GetStr(), &imported, &err))
    {
        rep.Reject("EBIP329", err.IsEmpty() ? "Failed to parse BIP-329 JSONL" : err.GetStr());
        return;
    }
    DStringA out("{\"ok\":true,\"imported\":");
    out.Append(HAJson::Num(imported));
    out.Append("}");
    rep.Resolve(out.GetStr());
}


static DVoid _OnBtcBip85Derive(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    const DInt32 wordCount = (DInt32)HAJson::Int(a, "wordCount", 12);
    const DUInt32 index = (DUInt32)(HAJson::Int(a, "index", 0) >= 0 ? HAJson::Int(a, "index", 0) : 0);

    DStringA childMnem, err;
    if (!WBStore::DeriveBip85ChildMnemonic(walletId, wordCount, index, childMnem, &err))
    {
        rep.Reject("EBIP85", err.IsEmpty() ? "BIP-85 child mnemonic derivation failed" : err.GetStr());
        return;
    }
    DChar path[64];
    DStdLib::snprintf(path, (DInt32)sizeof(path), "m/83696968'/39'/0'/%d'/%u'", wordCount, index);
    DStringA escMnem = HAJson::Esc(childMnem);
    childMnem.Zero();
    childMnem.Empty();
    DStringA out("{\"ok\":true,\"path\":\"");
    out.Append(path);
    out.Append("\",\"wordCount\":");
    out.Append(HAJson::Num(wordCount));
    out.Append(",\"index\":");
    out.Append(_FmtU64Plain((DUInt64)index));
    out.Append(",\"mnemonic\":\"");
    out.Append(escMnem);
    out.Append("\"}");
    escMnem.Zero();
    escMnem.Empty();
    rep.ResolveSensitive(out.GetStr());
    out.Zero();
    out.Empty();
}

static DStringA _FormatAirGapStatusJson(const WBAirGapStatus& st)
{
    DStringA out("{\"ok\":true,\"airGapMode\":");
    out.Append(HAJson::Bool(st.airGapMode));
    out.Append(",\"networkOnline\":");
    out.Append(HAJson::Bool(st.networkOnline));
    out.Append(",\"activeAdapterCount\":");
    out.Append(HAJson::Num(st.activeAdapterCount));
    out.Append(",\"activeAdaptersSummary\":\"");
    out.Append(HAJson::Esc(st.activeAdaptersSummary));
    out.Append("\"}");
    return out;
}

static DVoid _OnBtcAirGapStatus(DCStr, DWebReply rep, DVoid*)
{
    const WBAirGapStatus st = WBStore::ProbeAirGapStatus();
    rep.Resolve(_FormatAirGapStatusJson(st).GetStr());
}

static DVoid _OnBtcAirGapSet(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    const DBool enabled = HAJson::Flag(a, "enabled", false);
    if (!enabled && WBStore::IsLocalVaultLocked())
    {
        rep.Reject("ELOCKED", "Local vault is locked; unlock it before disabling Air-Gap mode");
        return;
    }
    if (!WBStore::SetAirGapMode(enabled))
    {
        rep.Reject("EIO", "Failed to save Air-Gap offline signing mode state");
        return;
    }
    const WBAirGapStatus st = WBStore::ProbeAirGapStatus();
    rep.Resolve(_FormatAirGapStatusJson(st).GetStr());
}

static DVoid _OnBtcHealthCheck(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    WBWalletHealthReport rpt;
    DStringA err;
    WBStore::RunWalletHealthCheck(walletId, rpt, &err);
    DStringA out("{\"ok\":");
    out.Append(HAJson::Bool(rpt.ok));
    out.Append(",\"walletId\":\"");
    out.Append(HAJson::Esc(rpt.walletId));
    out.Append("\",\"walletKind\":\"");
    out.Append(HAJson::Esc(rpt.walletKind));
    out.Append("\",\"secretReadable\":");
    out.Append(HAJson::Bool(rpt.secretReadable));
    out.Append(",\"addressesMatched\":");
    out.Append(HAJson::Bool(rpt.addressesMatched));
    out.Append(",\"descriptorValid\":");
    out.Append(HAJson::Bool(rpt.descriptorValid));
    out.Append(",\"pqcMatched\":");
    out.Append(HAJson::Bool(rpt.pqcMatched));
    out.Append(",\"masterFingerprint\":\"");
    out.Append(HAJson::Esc(rpt.masterFingerprint));
    out.Append("\",\"checkedBtcSegwit\":\"");
    out.Append(HAJson::Esc(rpt.checkedBtcSegwit));
    out.Append("\",\"checkedBtcTaproot\":\"");
    out.Append(HAJson::Esc(rpt.checkedBtcTaproot));
    out.Append("\",\"summary\":\"");
    out.Append(HAJson::Esc(rpt.summary.IsEmpty() ? err : rpt.summary));
    out.Append("\"}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcBackupDrill(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA mnem = HAJson::Str(a, "mnemonic");
    DStringA pass = HAJson::Str(a, "passphrase");

    WBBackupDrillResult res;
    WBStore::VerifyBackupBlindDrill(walletId, mnem.GetStr(), pass.GetStr(), res);
    mnem.Zero();
    mnem.Empty();
    pass.Zero();
    pass.Empty();

    DStringA out("{\"ok\":true,\"bip39Valid\":");
    out.Append(HAJson::Bool(res.bip39Valid));
    out.Append(",\"matched\":");
    out.Append(HAJson::Bool(res.matched));
    out.Append(",\"derivedFingerprint\":\"");
    out.Append(HAJson::Esc(res.derivedFingerprint));
    out.Append("\",\"matchMode\":\"");
    out.Append(HAJson::Esc(res.matchMode));
    out.Append("\",\"message\":\"");
    out.Append(HAJson::Esc(res.message));
    out.Append("\"}");
    rep.Resolve(out.GetStr());
}


static DVoid _OnBtcAccountDerive(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    const DInt32 acctIdx = (DInt32)HAJson::Int(a, "accountIndex", 1);
    DStringA newName = HAJson::Str(a, "name");
    newName.Trim();

    WBWallet outW;
    DStringA err;
    DStringA newId = WBStore::CreateDerivedAccountWallet(walletId, acctIdx, newName, &outW, &err);
    if (newId.IsEmpty())
    {
        rep.Reject("EACCOUNT", err.IsEmpty() ? "Failed to derive child account from seed" : err.GetStr());
        return;
    }
    DStringA out("{\"ok\":true,\"id\":\"");
    out.Append(HAJson::Esc(newId));
    out.Append("\",\"name\":\"");
    out.Append(HAJson::Esc(outW.name));
    out.Append("\",\"accountIndex\":");
    out.Append(HAJson::Num(outW.accountIndex));
    out.Append(",\"btcAddress\":\"");
    out.Append(HAJson::Esc(outW.btcAddress));
    out.Append("\",\"btcTaprootAddress\":\"");
    out.Append(HAJson::Esc(outW.btcTaprootAddress));
    out.Append("\"}");
    rep.Resolve(out.GetStr());
}


static DVoid _OnBtcSeedQrExport(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    const DBool compact = HAJson::Flag(a, "compact", false);

    DBuffer raw;
    DStringA digits, err;
    if (!WBStore::ExportWalletSeedQr(walletId, compact, raw, &digits, &err))
    {
        rep.Reject("ESEEDQR", err.IsEmpty() ? "Failed to export SeedQR" : err.GetStr());
        return;
    }
    DStringA hex = _BytesToHexLower(raw.GetBuf(), (DInt32)raw.GetSize());
    DStringA b64 = DBtcPsbt::EncodeBase64(raw.GetBuf(), (DInt32)raw.GetSize());
    DStringA escDigits = HAJson::Esc(digits);
    DStringA escHex = HAJson::Esc(hex);
    DStringA escB64 = HAJson::Esc(b64);
    DStringA out("{\"ok\":true,\"compact\":");
    out.Append(HAJson::Bool(compact));
    out.Append(",\"byteLength\":");
    out.Append(HAJson::Num((DInt32)raw.GetSize()));
    out.Append(",\"digits\":\"");
    out.Append(escDigits);
    out.Append("\",\"hex\":\"");
    out.Append(escHex);
    out.Append("\",\"base64\":\"");
    out.Append(escB64);
    out.Append("\"}");
    rep.ResolveSensitive(out.GetStr());
    if (raw.GetSize() > 0) DSecureZero(raw.GetBuf(), raw.GetSize());
    digits.Zero();
    digits.Empty();
    hex.Zero();
    hex.Empty();
    b64.Zero();
    b64.Empty();
    escDigits.Zero();
    escDigits.Empty();
    escHex.Zero();
    escHex.Empty();
    escB64.Zero();
    escB64.Empty();
    out.Zero();
    out.Empty();
}

static DVoid _OnBtcSeedQrDecode(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA text = HAJson::Str(a, "text");
    text.Trim();
    DStringA hex = HAJson::Str(a, "hex");
    hex.Trim();

    DBuffer bin;
    const DByte* ptr = NULL;
    DInt32 len = 0;
    if (!hex.IsEmpty())
    {
        if (!_HexToDynamicBuf(hex.GetStr(), bin, 128))
        {
            hex.Zero();
            rep.Reject("ESEEDQR", "Invalid Compact SeedQR hex");
            return;
        }
        ptr = bin.GetBuf();
        len = (DInt32)bin.GetSize();
    }
    else
    {
        ptr = (const DByte*)text.GetStr();
        len = text.GetDataLength();
    }

    DStringA mnemonic, err;
    const DBool ok = DBtcTools::DecodeSeedQr(ptr, len, mnemonic, NULL, &err);
    if (bin.GetSize() > 0) DSecureZero(bin.GetBuf(), bin.GetSize());
    text.Zero();
    hex.Zero();
    if (!ok)
    {
        mnemonic.Zero();
        rep.Reject("ESEEDQR", err.IsEmpty() ? "SeedQR verification failed (invalid format or BIP-39 checksum)" : err.GetStr());
        return;
    }
    DInt32 words = 1;
    for (DInt32 i = 0; i < mnemonic.GetDataLength(); ++i)
        if (mnemonic.GetStr()[i] == ' ') ++words;

    DStringA escMnem = HAJson::Esc(mnemonic);
    mnemonic.Zero();
    mnemonic.Empty();
    DStringA out("{\"ok\":true,\"wordCount\":");
    out.Append(HAJson::Num(words));
    out.Append(",\"mnemonic\":\"");
    out.Append(escMnem);
    out.Append("\"}");
    escMnem.Zero();
    escMnem.Empty();
    rep.ResolveSensitive(out.GetStr());
    out.Zero();
    out.Empty();
}


static DStringA _FormatMiniscriptResultJson(const DBtcMiniscriptResult& r, DCStr extraExpr = NULL)
{
    DStringA out("{\"ok\":");
    out.Append(HAJson::Bool(r.ok));
    if (extraExpr && extraExpr[0])
    {
        out.Append(",\"expr\":\"");
        out.Append(HAJson::Esc(extraExpr));
        out.Append("\"");
    }
    out.Append(",\"normalizedExpr\":\"");
    out.Append(HAJson::Esc(r.normalizedExpr));
    out.Append("\",\"isTapscript\":");
    out.Append(HAJson::Bool(r.isTapscript));
    out.Append(",\"scriptHex\":\"");
    out.Append(HAJson::Esc(r.scriptHex));
    out.Append("\",\"scriptLen\":");
    out.Append(HAJson::Num((DInt32)r.scriptBytes.GetSize()));
    out.Append(",\"scriptAsm\":\"");
    out.Append(HAJson::Esc(r.scriptAsm));
    out.Append("\",\"p2wshAddress\":\"");
    out.Append(HAJson::Esc(r.p2wshAddress));
    out.Append("\",\"tapLeafHash\":\"");
    out.Append(HAJson::Esc(r.tapLeafHashHex));
    out.Append("\",\"keyCount\":");
    out.Append(HAJson::Num(r.keyCount));
    out.Append(",\"branchCount\":");
    out.Append(HAJson::Num(r.branchCount));
    out.Append(",\"hasRelativeTimelock\":");
    out.Append(HAJson::Bool(r.hasRelativeTimelock));
    out.Append(",\"maxRelativeTimelock\":");
    out.Append(_FmtU64Plain((DUInt64)r.maxRelativeTimelock));
    out.Append(",\"hasAbsoluteTimelock\":");
    out.Append(HAJson::Bool(r.hasAbsoluteTimelock));
    out.Append(",\"maxAbsoluteTimelock\":");
    out.Append(_FmtU64Plain((DUInt64)r.maxAbsoluteTimelock));
    out.Append(",\"hasHashlock\":");
    out.Append(HAJson::Bool(r.hasHashlock));
    out.Append(",\"policySummary\":\"");
    out.Append(HAJson::Esc(r.policySummary));
    out.Append("\",\"message\":\"");
    out.Append(HAJson::Esc(r.message));
    out.Append("\"}");
    return out;
}


static DVoid _OnBtcMiniscriptCompile(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA expr = HAJson::Str(a, "expr");
    expr.Trim();
    const DBool isTapscript = HAJson::Flag(a, "isTapscript", false);
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork btcNet = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));

    DBtcMiniscriptResult res;
    DStringA err;
    if (!DBtcMiniscript::Compile(expr.GetStr(), isTapscript, btcNet, res, &err))
    {
        rep.Reject("EMINISCRIPT", err.IsEmpty() ? "Miniscript policy compilation failed" : err.GetStr());
        return;
    }
    DStringA out = _FormatMiniscriptResultJson(res, expr.GetStr());
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcMiniscriptPreset(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA preset = HAJson::Str(a, "preset");
    const DBool isTapscript = HAJson::Flag(a, "isTapscript", false);
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork btcNet = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));
    DUInt32 delayBlocks = (DUInt32)HAJson::Int(a, "delayBlocks", 52560);
    if (delayBlocks == 0 || delayBlocks > 65535u) delayBlocks = 52560u;

    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA k1 = HAJson::Str(a, "pub1");
    DStringA k2 = HAJson::Str(a, "pub2");
    DStringA k3 = HAJson::Str(a, "pub3");
    k1.Trim();
    k2.Trim();
    k3.Trim();

    const DBool isTest = DBtcAddress::IsTestNetwork(btcNet);
    const DInt32 keyBytes = isTapscript ? 32 : 33;
    if (k1.IsEmpty() && !walletId.IsEmpty())
    {
        DByte pub33[33];
        if (WBStore::DeriveWalletBtcPubKey33(walletId, isTapscript ? DBTC_SPEND_P2TR : DBTC_SPEND_P2WPKH, 0u, 0u, pub33,
                                             NULL, isTest))
        {
            k1 = _BytesToHexLower(isTapscript ? (pub33 + 1) : pub33, keyBytes);
        }
        if (k2.IsEmpty() &&
            WBStore::DeriveWalletBtcPubKey33(walletId, isTapscript ? DBTC_SPEND_P2TR : DBTC_SPEND_P2WPKH, 0u, 1u, pub33,
                                             NULL, isTest))
        {
            k2 = _BytesToHexLower(isTapscript ? (pub33 + 1) : pub33, keyBytes);
        }
        if (k3.IsEmpty() &&
            WBStore::DeriveWalletBtcPubKey33(walletId, isTapscript ? DBTC_SPEND_P2TR : DBTC_SPEND_P2WPKH, 0u, 2u, pub33,
                                             NULL, isTest))
        {
            k3 = _BytesToHexLower(isTapscript ? (pub33 + 1) : pub33, keyBytes);
        }
    }
    if (k1.IsEmpty())
        k1 = isTapscript ? "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
                         : "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    if (k2.IsEmpty())
        k2 = isTapscript ? "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
                         : "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    if (k3.IsEmpty())
        k3 = isTapscript ? "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
                         : "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";

    DStringA expr;
    if (preset == "degrading2of3")
        expr = DBtcMiniscript::BuildDegradingMultisigPolicy(k1.GetStr(), k2.GetStr(), k3.GetStr(), delayBlocks,
                                                            isTapscript);
    else
        expr = DBtcMiniscript::BuildInheritancePolicy(k1.GetStr(), k2.GetStr(), delayBlocks);

    DBtcMiniscriptResult res;
    DStringA err;
    if (!DBtcMiniscript::Compile(expr.GetStr(), isTapscript, btcNet, res, &err))
    {
        rep.Reject("EMINISCRIPT", err.IsEmpty() ? "Template Miniscript compilation failed" : err.GetStr());
        return;
    }
    DStringA out = _FormatMiniscriptResultJson(res, expr.GetStr());
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcTapscriptTreeBuild(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA intKeyHex = HAJson::Str(a, "internalKeyHex");
    intKeyHex.Trim();
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork btcNet = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));

    DByte internalXOnly[32];
    DStdLib::memset(internalXOnly, 0, sizeof(internalXOnly));
    DBool hasIntKey = false;
    if (intKeyHex.GetDataLength() == 66)
    {
        DByte comp33[33];
        if (_HexToBytesStrict(intKeyHex.GetStr(), comp33, 33) && (comp33[0] == 0x02 || comp33[0] == 0x03))
        {
            DStdLib::memcpy(internalXOnly, comp33 + 1, 32);
            hasIntKey = true;
        }
    }
    else if (intKeyHex.GetDataLength() == 64)
    {
        hasIntKey = _HexToBytesStrict(intKeyHex.GetStr(), internalXOnly, 32);
    }
    else if (intKeyHex.IsEmpty() && !walletId.IsEmpty())
    {
        DByte pub33[33];
        if (WBStore::DeriveWalletBtcPubKey33(walletId, DBTC_SPEND_P2TR, 0u, 0u, pub33, NULL,
                                             DBtcAddress::IsTestNetwork(btcNet)))
        {
            DStdLib::memcpy(internalXOnly, pub33 + 1, 32);
            hasIntKey = true;
        }
    }
    if (!hasIntKey)
    {
        // 回退使用 BIP-341 NUMS 不可花费内部点 H (强制走脚本路径)
        _HexToBytesStrict("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0", internalXOnly, 32);
    }

    DStringA leafExprs[DBTC_TAPSCRIPT_MAX_LEAVES];
    DStringA leafLabels[DBTC_TAPSCRIPT_MAX_LEAVES];
    DInt32 leafCount = 0;

    DStringA linesStr = HAJson::Str(a, "leafLines");
    DCStr p = linesStr.GetStr();
    while (p && *p && leafCount < DBTC_TAPSCRIPT_MAX_LEAVES)
    {
        while (*p == '\r' || *p == '\n' || *p == ' ' || *p == '\t')
            ++p;
        if (*p == 0) break;
        DCStr lineStart = p;
        while (*p && *p != '\r' && *p != '\n')
            ++p;
        DStringA line(lineStart, (DInt32)(p - lineStart));
        line.Trim();
        if (line.IsEmpty()) continue;
        const DInt32 sep = line.Find('|');
        if (sep > 0)
        {
            leafLabels[leafCount] = line.Left(sep);
            leafLabels[leafCount].Trim();
            leafExprs[leafCount] = line.Mid(sep + 1, line.GetDataLength() - sep - 1);
            leafExprs[leafCount].Trim();
        }
        else
        {
            DChar lblBuf[32];
            DStdLib::snprintf(lblBuf, (DInt32)sizeof(lblBuf), "Leaf #%d", leafCount + 1);
            leafLabels[leafCount] = lblBuf;
            leafExprs[leafCount] = line;
        }
        if (!leafExprs[leafCount].IsEmpty()) ++leafCount;
    }

    if (leafCount == 0)
    {
        rep.Reject("EMINISCRIPT", "Enter at least 1 Tapscript leaf Miniscript line (format: label|expression or expression)");
        return;
    }

    DBtcTapscriptTree* tree = ::new (DNewNothrow) DBtcTapscriptTree();
    if (!tree)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    DStringA err;
    if (!DBtcMiniscript::BuildTapscriptTree(internalXOnly, leafExprs, leafLabels, leafCount, btcNet, *tree, &err))
    {
        delete tree;
        rep.Reject("EMINISCRIPT", err.IsEmpty() ? "Failed to build BIP-341 multi-leaf Tapscript tree" : err.GetStr());
        return;
    }

    DStringA out("{\"ok\":true,\"taprootAddress\":\"");
    out.Append(HAJson::Esc(tree->taprootAddress));
    out.Append("\",\"merkleRoot\":\"");
    out.Append(HAJson::Esc(tree->merkleRootHex));
    out.Append("\",\"internalXOnly\":\"");
    out.Append(_BytesToHexLower(tree->internalXOnly, 32));
    out.Append("\",\"outputXOnly\":\"");
    out.Append(_BytesToHexLower(tree->outputXOnly, 32));
    out.Append("\",\"outputParity\":");
    out.Append(HAJson::Num((DInt32)tree->outputParity));
    out.Append(",\"leafCount\":");
    out.Append(HAJson::Num(tree->leafCount));
    out.Append(",\"leaves\":[");
    for (DInt32 i = 0; i < tree->leafCount; ++i)
    {
        if (i > 0) out.Append(",");
        const DBtcTapscriptLeaf& lf = tree->leaves[i];
        out.Append("{\"index\":");
        out.Append(HAJson::Num(i));
        out.Append(",\"label\":\"");
        out.Append(HAJson::Esc(lf.label));
        out.Append("\",\"expr\":\"");
        out.Append(HAJson::Esc(lf.miniscriptExpr));
        out.Append("\",\"scriptHex\":\"");
        out.Append(HAJson::Esc(lf.scriptHex));
        out.Append("\",\"scriptAsm\":\"");
        out.Append(HAJson::Esc(lf.scriptAsm));
        out.Append("\",\"leafHash\":\"");
        out.Append(_BytesToHexLower(lf.leafHash, 32));
        out.Append("\",\"controlBlockHex\":\"");
        out.Append(HAJson::Esc(lf.controlBlockHex));
        out.Append("\"}");
    }
    out.Append("]}");
    delete tree;
    rep.Resolve(out.GetStr());
}


static DVoid _OnBtcTapscriptSpend(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA intKeyHex = HAJson::Str(a, "internalKeyHex");
    intKeyHex.Trim();
    DStringA linesStr = HAJson::Str(a, "leafLines");
    const DInt32 leafIndex = (DInt32)HAJson::Int(a, "leafIndex", 0);
    DStringA txidHex = HAJson::Str(a, "txid");
    txidHex.Trim();
    const DUInt32 vout = (DUInt32)HAJson::Int(a, "vout", 0);
    DUInt64 valueSats = 0;
    DUInt64 feeSats = 600ULL;
    if (!_ReadU64Field(a, "valueSats", 0, valueSats, NULL) || !_ReadU64Field(a, "feeSats", 600ULL, feeSats, NULL))
    {
        rep.Reject("EMINISCRIPT", "Invalid integer format for Tapscript UTXO value or fee");
        return;
    }
    DStringA toAddress = HAJson::Str(a, "toAddress");
    toAddress.Trim();
    const DUInt32 nSequence = (DUInt32)HAJson::Int(a, "nSequence", (DInt64)0xFFFFFFFDu);
    const DUInt32 nLockTime = (DUInt32)HAJson::Int(a, "nLockTime", 0);
    const DUInt32 signerBranch = (DUInt32)HAJson::Int(a, "signerBranch", 0);
    const DUInt32 signerIndex = (DUInt32)HAJson::Int(a, "signerIndex", 0);
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork btcNet = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));

    if (walletId.IsEmpty() || txidHex.GetDataLength() != 64 || valueSats == 0 || toAddress.IsEmpty())
    {
        rep.Reject("EMINISCRIPT", "Specify signing wallet, Taproot UTXO (64-hex TxID and amount in sats), and destination address");
        return;
    }
    DBtcUtxo utxo;
    if (!DBtcTx::TxidFromHex(txidHex.GetStr(), utxo.txid))
    {
        rep.Reject("ETXID", "Invalid UTXO TxID format");
        return;
    }
    utxo.vout = vout;
    utxo.valueSats = valueSats;

    DByte internalXOnly[32];
    DStdLib::memset(internalXOnly, 0, sizeof(internalXOnly));
    DBool hasIntKey = false;
    if (intKeyHex.GetDataLength() == 66)
    {
        DByte comp33[33];
        if (_HexToBytesStrict(intKeyHex.GetStr(), comp33, 33) && (comp33[0] == 0x02 || comp33[0] == 0x03))
        {
            DStdLib::memcpy(internalXOnly, comp33 + 1, 32);
            hasIntKey = true;
        }
    }
    else if (intKeyHex.GetDataLength() == 64)
    {
        hasIntKey = _HexToBytesStrict(intKeyHex.GetStr(), internalXOnly, 32);
    }
    else if (intKeyHex.IsEmpty())
    {
        DByte pub33[33];
        if (WBStore::DeriveWalletBtcPubKey33(walletId, DBTC_SPEND_P2TR, 0u, 0u, pub33, NULL,
                                             DBtcAddress::IsTestNetwork(btcNet)))
        {
            DStdLib::memcpy(internalXOnly, pub33 + 1, 32);
            hasIntKey = true;
        }
    }
    if (!hasIntKey)
    {
        _HexToBytesStrict("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0", internalXOnly, 32);
    }

    DStringA leafExprs[DBTC_TAPSCRIPT_MAX_LEAVES];
    DStringA leafLabels[DBTC_TAPSCRIPT_MAX_LEAVES];
    DInt32 leafCount = 0;
    DCStr p = linesStr.GetStr();
    while (p && *p && leafCount < DBTC_TAPSCRIPT_MAX_LEAVES)
    {
        while (*p == '\r' || *p == '\n' || *p == ' ' || *p == '\t')
            ++p;
        if (*p == 0) break;
        DCStr lineStart = p;
        while (*p && *p != '\r' && *p != '\n')
            ++p;
        DStringA line(lineStart, (DInt32)(p - lineStart));
        line.Trim();
        if (line.IsEmpty()) continue;
        const DInt32 sep = line.Find('|');
        if (sep > 0)
        {
            leafLabels[leafCount] = line.Left(sep);
            leafLabels[leafCount].Trim();
            leafExprs[leafCount] = line.Mid(sep + 1, line.GetDataLength() - sep - 1);
            leafExprs[leafCount].Trim();
        }
        else
        {
            DChar lblBuf[32];
            DStdLib::snprintf(lblBuf, (DInt32)sizeof(lblBuf), "Leaf #%d", leafCount + 1);
            leafLabels[leafCount] = lblBuf;
            leafExprs[leafCount] = line;
        }
        if (!leafExprs[leafCount].IsEmpty()) ++leafCount;
    }
    if (leafCount == 0 || leafIndex < 0 || leafIndex >= leafCount)
    {
        rep.Reject("EMINISCRIPT", "Selected Tapscript leaf index is invalid");
        return;
    }

    DBtcTapscriptTree* tree = ::new (DNewNothrow) DBtcTapscriptTree();
    DBtcSignedTx* stx = ::new (DNewNothrow) DBtcSignedTx();
    if (!tree || !stx)
    {
        delete tree;
        delete stx;
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    DStringA err;
    if (!DBtcMiniscript::BuildTapscriptTree(internalXOnly, leafExprs, leafLabels, leafCount, btcNet, *tree, &err))
    {
        delete tree;
        delete stx;
        rep.Reject("EMINISCRIPT", err.IsEmpty() ? "Failed to rebuild Tapscript tree" : err.GetStr());
        return;
    }

    DWeb3DerivedAccount slotAcc;
    DStringA dErr;
    if (!WBStore::DeriveBtcSlotNet(walletId, DBTC_SPEND_P2TR, signerBranch, signerIndex, btcNet, slotAcc, NULL, &dErr))
    {
        DSecureZero(slotAcc.privateKey, sizeof(slotAcc.privateKey));
        delete tree;
        delete stx;
        rep.Reject("EDERIVE", dErr.IsEmpty() ? "Failed to derive Tapscript signing private key" : dErr.GetStr());
        return;
    }
    DByte signerKeys[1][32];
    DStdLib::memcpy(signerKeys[0], slotAcc.privateKey, 32);
    DSecureZero(slotAcc.privateKey, sizeof(slotAcc.privateKey));

    const DBool ok = DBtcMiniscript::BuildAndSignTapscriptSpend(
        *tree, leafIndex, utxo, toAddress.GetStr(), feeSats, nSequence, nLockTime, signerKeys, 1, NULL, 0, *stx, &err);
    DSecureZero(signerKeys, sizeof(signerKeys));
    if (!ok)
    {
        delete tree;
        delete stx;
        rep.Reject("EMINISCRIPT", err.IsEmpty() ? "BIP-342 Tapscript script-path offline signing failed" : err.GetStr());
        return;
    }

    const DStringA rawHex = _BytesToHexLower(stx->rawBytes, stx->rawLen);
    DBtcDecodedTx* dec = ::new (DNewNothrow) DBtcDecodedTx();
    const DBool decOk = (dec != NULL && DBtcInspector::DecodeRawTx(stx->rawBytes, stx->rawLen,
                                                                   DBtcAddress::IsTestNetwork(btcNet), *dec, NULL));

    DStringA out("{\"ok\":true,\"txIdOrHash\":\"");
    out.Append(HAJson::Esc(stx->txidHex));
    out.Append("\",\"txid\":\"");
    out.Append(HAJson::Esc(stx->txidHex));
    out.Append("\",\"rawTxHex\":\"");
    out.Append(HAJson::Esc(rawHex));
    out.Append("\",\"vsize\":");
    out.Append(_FmtU64Plain((DUInt64)stx->vsize));
    out.Append(",\"feeSats\":");
    out.Append(_FmtU64Quoted(stx->feeSats));
    out.Append(",\"totalInSats\":");
    out.Append(_FmtU64Quoted(stx->totalInSats));
    out.Append(",\"totalOutSats\":");
    out.Append(_FmtU64Quoted(stx->totalOutSats));
    out.Append(",\"taprootAddress\":\"");
    out.Append(HAJson::Esc(tree->taprootAddress));
    out.Append("\",\"leafLabel\":\"");
    out.Append(HAJson::Esc(tree->leaves[leafIndex].label));
    out.Append("\",\"controlBlockHex\":\"");
    out.Append(HAJson::Esc(tree->leaves[leafIndex].controlBlockHex));
    out.Append("\"");
    if (decOk)
    {
        out.Append(",\"decoded\":");
        out.Append(_FormatDecodedTxJson(*dec));
    }
    out.Append("}");
    delete dec;
    delete tree;
    delete stx;
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcMiniscriptSpendP2wsh(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA expr = HAJson::Str(a, "expr");
    expr.Trim();
    DStringA txidHex = HAJson::Str(a, "txid");
    txidHex.Trim();
    const DUInt32 vout = (DUInt32)HAJson::Int(a, "vout", 0);
    DUInt64 valueSats = 0;
    DUInt64 feeSats = 600ULL;
    if (!_ReadU64Field(a, "valueSats", 0, valueSats, NULL) || !_ReadU64Field(a, "feeSats", 600ULL, feeSats, NULL))
    {
        rep.Reject("EMINISCRIPT", "Invalid P2WSH Miniscript UTXO value or fee format");
        return;
    }
    DStringA toAddress = HAJson::Str(a, "toAddress");
    toAddress.Trim();
    const DUInt32 nSequence = (DUInt32)HAJson::Int(a, "nSequence", (DInt64)0xFFFFFFFDu);
    const DUInt32 nLockTime = (DUInt32)HAJson::Int(a, "nLockTime", 0);
    const DUInt32 signerBranch = (DUInt32)HAJson::Int(a, "signerBranch", 0);
    const DUInt32 signerIndex = (DUInt32)HAJson::Int(a, "signerIndex", 0);
    DStringA extraKeys = HAJson::Str(a, "extraKeys");
    DStringA preimageHex = HAJson::Str(a, "preimageHex");
    preimageHex.Trim();
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork btcNet = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));

    if (expr.IsEmpty() || txidHex.GetDataLength() != 64 || valueSats == 0 || toAddress.IsEmpty())
    {
        extraKeys.Zero();
        preimageHex.Zero();
        rep.Reject("EMINISCRIPT", "Enter P2WSH Miniscript policy expression, 64-hex TxID, amount (sats), and destination address");
        return;
    }
    DBtcUtxo utxo;
    if (!DBtcTx::TxidFromHex(txidHex.GetStr(), utxo.txid))
    {
        extraKeys.Zero();
        preimageHex.Zero();
        rep.Reject("ETXID", "Invalid UTXO TxID format");
        return;
    }
    utxo.vout = vout;
    utxo.valueSats = valueSats;

    DByte signerKeys[16][32];
    DStdLib::memset(signerKeys, 0, sizeof(signerKeys));
    DInt32 keyCnt = 0;

    if (!walletId.IsEmpty())
    {
        DWeb3DerivedAccount slotAcc;
        if (WBStore::DeriveBtcSlotNet(walletId, DBTC_SPEND_P2WPKH, signerBranch, signerIndex, btcNet, slotAcc, NULL,
                                      NULL))
        {
            DStdLib::memcpy(signerKeys[keyCnt++], slotAcc.privateKey, 32);
        }
        DSecureZero(slotAcc.privateKey, sizeof(slotAcc.privateKey));
        for (DUInt32 k = 0; k < 4u && keyCnt < 12; ++k)
        {
            if (signerBranch == 0u && k == signerIndex) continue;
            DWeb3DerivedAccount a2;
            if (WBStore::DeriveBtcSlotNet(walletId, DBTC_SPEND_P2WPKH, 0u, k, btcNet, a2, NULL, NULL))
            {
                DStdLib::memcpy(signerKeys[keyCnt++], a2.privateKey, 32);
            }
            DSecureZero(a2.privateKey, sizeof(a2.privateKey));
        }
    }

    DCStr kp = extraKeys.GetStr();
    while (kp && *kp && keyCnt < 16)
    {
        while (*kp == ' ' || *kp == '\t' || *kp == '\r' || *kp == '\n' || *kp == ',' || *kp == ';')
            ++kp;
        if (*kp == 0) break;
        DCStr start = kp;
        while (*kp && *kp != ' ' && *kp != '\t' && *kp != '\r' && *kp != '\n' && *kp != ',' && *kp != ';')
            ++kp;
        DStringA tok(start, (DInt32)(kp - start));
        DBtcWifInfo wi;
        DByte tmpSk[32];
        DStdLib::memset(tmpSk, 0, sizeof(tmpSk));
        if (tok.GetDataLength() == 64 && _HexToBytesStrict(tok.GetStr(), tmpSk, 32))
        {
            DStdLib::memcpy(signerKeys[keyCnt++], tmpSk, 32);
        }
        else if (DBtcTools::InspectWifKey(tok.GetStr(), btcNet, wi, tmpSk))
        {
            DStdLib::memcpy(signerKeys[keyCnt++], tmpSk, 32);
        }
        DSecureZero(tmpSk, sizeof(tmpSk));
        tok.Zero();
    }
    extraKeys.Zero();

    DByte preimages[1][32];
    DStdLib::memset(preimages, 0, sizeof(preimages));
    DInt32 preCount = 0;
    if (!preimageHex.IsEmpty())
    {
        if (preimageHex.GetDataLength() != 64 || !_HexToBytesStrict(preimageHex.GetStr(), preimages[0], 32))
        {
            DSecureZero(signerKeys, sizeof(signerKeys));
            preimageHex.Zero();
            rep.Reject("EPREIMAGE", "Hashlock preimage must be 64 hex characters (32 bytes)");
            return;
        }
        preCount = 1;
    }
    preimageHex.Zero();

    if (keyCnt == 0 && preCount == 0)
    {
        DSecureZero(signerKeys, sizeof(signerKeys));
        DSecureZero(preimages, sizeof(preimages));
        rep.Reject("ENOKEY", "No signing key provided (select a local HD wallet or supply a cosigner WIF/Hex key)");
        return;
    }

    DBtcSignedTx* stx = ::new (DNewNothrow) DBtcSignedTx();
    if (!stx)
    {
        DSecureZero(signerKeys, sizeof(signerKeys));
        DSecureZero(preimages, sizeof(preimages));
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }

    DStringA witSum, err;
    const DBool ok = DBtcMiniscript::BuildAndSignP2wshSpend(
        expr.GetStr(), btcNet, utxo, toAddress.GetStr(), feeSats, nSequence, nLockTime, signerKeys, keyCnt,
        (preCount > 0) ? preimages : NULL, preCount, *stx, &witSum, &err);
    DSecureZero(signerKeys, sizeof(signerKeys));
    DSecureZero(preimages, sizeof(preimages));
    if (!ok || !stx->ok)
    {
        DStringA msg = !err.IsEmpty()
                           ? err
                           : (!stx->message.IsEmpty() ? stx->message : DStringA("P2WSH Miniscript policy spend signing failed"));
        delete stx;
        rep.Reject("EMINISCRIPT", msg.GetStr());
        return;
    }

    const DStringA rawHex = _BytesToHexLower(stx->rawBytes, stx->rawLen);
    DBtcDecodedTx* dec = ::new (DNewNothrow) DBtcDecodedTx();
    const DBool decOk = (dec != NULL && DBtcInspector::DecodeRawTx(stx->rawBytes, stx->rawLen,
                                                                   DBtcAddress::IsTestNetwork(btcNet), *dec, NULL));

    DStringA out("{\"ok\":true,\"txIdOrHash\":\"");
    out.Append(HAJson::Esc(stx->txidHex));
    out.Append("\",\"txid\":\"");
    out.Append(HAJson::Esc(stx->txidHex));
    out.Append("\",\"rawTxHex\":\"");
    out.Append(HAJson::Esc(rawHex));
    out.Append("\",\"vsize\":");
    out.Append(_FmtU64Plain((DUInt64)stx->vsize));
    out.Append(",\"feeSats\":");
    out.Append(_FmtU64Quoted(stx->feeSats));
    out.Append(",\"totalInSats\":");
    out.Append(_FmtU64Quoted(stx->totalInSats));
    out.Append(",\"totalOutSats\":");
    out.Append(_FmtU64Quoted(stx->totalOutSats));
    out.Append(",\"witnessSummary\":\"");
    out.Append(HAJson::Esc(witSum));
    out.Append("\"");
    if (decOk)
    {
        out.Append(",\"decoded\":");
        out.Append(_FormatDecodedTxJson(*dec));
    }
    out.Append("}");
    delete dec;
    delete stx;
    rep.Resolve(out.GetStr());
}

// ── 新增 RPC: 一等 Miniscript / Tapscript 钱包创建 + BIP-371 Tapscript PSBT + BIP-352 扫描 + BIP-157 过滤器 + Ledger 注册 ──

static DVoid _OnBtcMiniscriptWalletCreate(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA name = HAJson::Str(a, "name");
    name.Trim();
    const DBool isTapscript = HAJson::Flag(a, "isTapscript", false);
    DStringA policy = HAJson::Str(a, isTapscript ? "leafLines" : "expr");
    if (policy.IsEmpty()) policy = HAJson::Str(a, "policy");
    DStringA intKeyHex = HAJson::Str(a, "internalKeyHex");
    intKeyHex.Trim();
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork net = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));

    if (isTapscript && intKeyHex.IsEmpty())
    {
        DByte pub33[33];
        if (!walletId.IsEmpty() && WBStore::DeriveWalletBtcPubKey33(walletId, DBTC_SPEND_P2TR, 0u, 0u, pub33, NULL,
                                                                    DBtcAddress::IsTestNetwork(net)))
            intKeyHex = _BytesToHexLower(pub33 + 1, 32);
        else
            intKeyHex = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
    }
    else if (isTapscript && intKeyHex.GetDataLength() == 66)
    {
        DByte comp33[33];
        DStdLib::memset(comp33, 0, sizeof(comp33));
        if (!_HexToBytesStrict(intKeyHex.GetStr(), comp33, 33) || (comp33[0] != 0x02u && comp33[0] != 0x03u))
        {
            rep.Reject("EKEY", "66-hex compressed internal public key must start with 02 or 03 and be valid hex");
            return;
        }
        intKeyHex = intKeyHex.Mid(2, 64);
    }

    WBWallet saved;
    DStringA err;
    DStringA wid =
        WBStore::CreateBtcMiniscriptWallet(name, isTapscript, policy.GetStr(), intKeyHex.GetStr(), net, &saved, &err);
    if (wid.IsEmpty())
    {
        rep.Reject("EMINISCRIPT", err.IsEmpty() ? "Failed to save Miniscript/Tapscript policy wallet" : err.GetStr());
        return;
    }
    DStringA out("{\"ok\":true,\"id\":\"");
    out.Append(HAJson::Esc(wid));
    out.Append("\",\"name\":\"");
    out.Append(HAJson::Esc(saved.name));
    out.Append("\",\"isTapscript\":");
    out.Append(HAJson::Bool(saved.btcMiniscriptIsTapscript));
    out.Append(",\"btcAddress\":\"");
    out.Append(HAJson::Esc(saved.btcAddress));
    out.Append("\",\"policy\":\"");
    out.Append(HAJson::Esc(saved.btcMiniscriptPolicy));
    out.Append("\"}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcPsbtCreateTapscript(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA intKeyHex = HAJson::Str(a, "internalKeyHex");
    intKeyHex.Trim();
    DStringA linesStr = HAJson::Str(a, "leafLines");
    DUInt64 leafIdxU64 = 0, voutU64 = 0, valueSats = 0, feeSats = 600ULL;
    DUInt64 nSeqU64 = 0xFFFFFFFDULL, nLockU64 = 0ULL;
    if (!_ReadU64Field(a, "leafIndex", 0ULL, leafIdxU64, NULL) || leafIdxU64 >= (DUInt64)DBTC_TAPSCRIPT_MAX_LEAVES ||
        !_ReadU64Field(a, "vout", 0ULL, voutU64, NULL) || voutU64 > 0xFFFFFFFFULL ||
        !_ReadU64Field(a, "valueSats", 0ULL, valueSats, NULL) || !_ReadU64Field(a, "feeSats", 600ULL, feeSats, NULL) ||
        !_ReadU64Field(a, "nSequence", 0xFFFFFFFDULL, nSeqU64, NULL) || nSeqU64 > 0xFFFFFFFFULL ||
        !_ReadU64Field(a, "nLockTime", 0ULL, nLockU64, NULL) || nLockU64 > 0xFFFFFFFFULL)
    {
        rep.Reject("EPSBT", "Tapscript PSBT numeric field is invalid, negative, or out of range");
        return;
    }
    const DInt32 leafIndex = (DInt32)leafIdxU64;
    const DUInt32 vout = (DUInt32)voutU64;
    const DUInt32 nSequence = (DUInt32)nSeqU64;
    const DUInt32 nLockTime = (DUInt32)nLockU64;
    DStringA txidHex = HAJson::Str(a, "txid");
    txidHex.Trim();
    DStringA toAddress = HAJson::Str(a, "toAddress");
    toAddress.Trim();
    DStringA chainStr = HAJson::Str(a, "chain");
    const DBtcNetwork btcNet = _BtcNetFromChainKey(chainStr.GetStr(), HAJson::Flag(a, "testnet", false));

    DBtcUtxo utxo;
    if (txidHex.GetDataLength() != 64 || !DBtcTx::TxidFromHex(txidHex.GetStr(), utxo.txid) || valueSats == 0 ||
        feeSats >= valueSats || valueSats - feeSats <= DBTC_DUST_THRESHOLD_SATS || toAddress.IsEmpty())
    {
        rep.Reject("EPSBT", "Enter a valid 64-hex UTXO TxID, amount in sats, valid fee, and destination address");
        return;
    }
    utxo.vout = vout;
    utxo.valueSats = valueSats;

    DBtcTapscriptTree* tree = ::new (DNewNothrow) DBtcTapscriptTree();
    DBtcPsbtDoc* doc = ::new (DNewNothrow) DBtcPsbtDoc();
    if (!tree || !doc)
    {
        delete tree;
        delete doc;
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    DStringA err;
    DBool treeOk = false;
    if (linesStr.IsEmpty() && !walletId.IsEmpty())
    {
        treeOk = WBStore::RebuildWalletTapscriptTree(walletId, *tree, &err);
    }
    else
    {
        DByte internalXOnly[32];
        DStdLib::memset(internalXOnly, 0, sizeof(internalXOnly));
        if (intKeyHex.IsEmpty())
        {
            _HexToBytesStrict("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0", internalXOnly, 32);
        }
        else if (intKeyHex.GetDataLength() == 66)
        {
            DByte comp33[33];
            DStdLib::memset(comp33, 0, sizeof(comp33));
            if (!_HexToBytesStrict(intKeyHex.GetStr(), comp33, 33) || (comp33[0] != 0x02u && comp33[0] != 0x03u))
            {
                delete tree;
                delete doc;
                rep.Reject("EKEY", "internalKeyHex 66-hex compressed pubkey must start with 02/03 and be valid hex");
                return;
            }
            DStdLib::memcpy(internalXOnly, comp33 + 1, 32);
        }
        else if (intKeyHex.GetDataLength() == 64)
        {
            if (!_HexToBytesStrict(intKeyHex.GetStr(), internalXOnly, 32))
            {
                delete tree;
                delete doc;
                rep.Reject("EKEY", "internalKeyHex must be a valid 64-hex X-only public key");
                return;
            }
        }
        else
        {
            delete tree;
            delete doc;
            rep.Reject("EKEY", "Invalid internalKeyHex length (leave empty for NUMS, or provide 64/66-hex pubkey)");
            return;
        }

        DStringA leafExprs[DBTC_TAPSCRIPT_MAX_LEAVES], leafLabels[DBTC_TAPSCRIPT_MAX_LEAVES];
        DInt32 leafCount = 0;
        DCStr p = linesStr.GetStr();
        while (p && *p && leafCount < DBTC_TAPSCRIPT_MAX_LEAVES)
        {
            while (*p == '\r' || *p == '\n' || *p == ' ' || *p == '\t')
                ++p;
            if (!*p) break;
            DCStr ls = p;
            while (*p && *p != '\r' && *p != '\n')
                ++p;
            DStringA ln(ls, (DInt32)(p - ls));
            ln.Trim();
            if (ln.IsEmpty()) continue;
            const DInt32 bar = ln.Find('|');
            if (bar > 0)
            {
                leafLabels[leafCount] = ln.Left(bar);
                leafLabels[leafCount].Trim();
                leafExprs[leafCount] = ln.Mid(bar + 1, ln.GetDataLength() - bar - 1);
                leafExprs[leafCount].Trim();
            }
            else
            {
                DChar lb[32];
                DStdLib::snprintf(lb, (DInt32)sizeof(lb), "Leaf #%d", leafCount + 1);
                leafLabels[leafCount] = lb;
                leafExprs[leafCount] = ln;
            }
            if (!leafExprs[leafCount].IsEmpty()) ++leafCount;
        }
        treeOk = (leafCount > 0) && DBtcMiniscript::BuildTapscriptTree(internalXOnly, leafExprs, leafLabels, leafCount,
                                                                       btcNet, *tree, &err);
    }
    if (!treeOk || !DBtcPsbt::CreateTapscriptPsbt(*tree, leafIndex, utxo, toAddress.GetStr(), feeSats, nSequence,
                                                  nLockTime, *doc, &err))
    {
        delete tree;
        delete doc;
        rep.Reject("EPSBT", err.IsEmpty() ? "Failed to generate BIP-371 Tapscript PSBT" : err.GetStr());
        return;
    }

    DStringA psbtB64;
    const DBool encOk = DBtcPsbt::ToBase64(*doc, psbtB64, &err);
    delete tree;
    delete doc;
    if (!encOk)
    {
        rep.Reject("EPSBT", err.IsEmpty() ? "Failed to serialize Tapscript PSBT" : err.GetStr());
        return;
    }
    DStringA out("{\"ok\":true,\"psbtBase64\":\"");
    out.Append(HAJson::Esc(psbtB64));
    out.Append("\",\"message\":\"Standard BIP-371 Tapscript PSBT generated; share with cosigners to sign and combine\"}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnBtcPsbtSignTapscript(DCStr args, DWebReply rep, DVoid*)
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

    if (walletId.IsEmpty() || psbtB64.IsEmpty())
    {
        rep.Reject("EPSBT", "Provide signing wallet and BIP-371 Tapscript PSBT Base64");
        return;
    }
    DWeb3DerivedAccount slotAcc;
    DStringA dErr;
    if (!WBStore::DeriveBtcSlotNet(walletId, DBTC_SPEND_P2TR, branch, index, btcNet, slotAcc, NULL, &dErr))
    {
        DSecureZero(slotAcc.privateKey, sizeof(slotAcc.privateKey));
        rep.Reject("EDERIVE", dErr.IsEmpty() ? "Failed to derive signing key" : dErr.GetStr());
        return;
    }

    DBtcPsbtDoc* doc = ::new (DNewNothrow) DBtcPsbtDoc();
    if (!doc)
    {
        DSecureZero(slotAcc.privateKey, sizeof(slotAcc.privateKey));
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    DStringA err;
    DBool ok = DBtcPsbt::FromBase64(psbtB64.GetStr(), *doc, &err);
    DInt32 signedInputs = 0;
    if (ok)
    {
        for (DInt32 i = 0; i < doc->inputCount; ++i)
        {
            if (DBtcPsbt::SignTapscriptInputWithKey(*doc, i, -1, slotAcc.privateKey, NULL)) ++signedInputs;
        }
        if (signedInputs == 0)
        {
            ok = false;
            err = "Derived Taproot X-only public key from this wallet does not match any Tapscript leaf in this PSBT";
        }
    }
    DSecureZero(slotAcc.privateKey, sizeof(slotAcc.privateKey));

    DStringA signedB64;
    if (ok) ok = DBtcPsbt::ToBase64(*doc, signedB64, &err);
    DBtcPsbtInspectSummary* sum = ::new (DNewNothrow) DBtcPsbtInspectSummary();
    const DBool inspOk = ok && sum && DBtcPsbt::Inspect(*doc, NULL, DBtcAddress::IsTestNetwork(btcNet), *sum);
    delete doc;
    if (!ok)
    {
        delete sum;
        rep.Reject("EPSBT", err.IsEmpty() ? "Tapscript PSBT signing failed" : err.GetStr());
        return;
    }
    DStringA out("{\"ok\":true,\"signedPsbtBase64\":\"");
    out.Append(HAJson::Esc(signedB64));
    out.Append("\",\"signedInputs\":");
    out.Append(HAJson::Num(signedInputs));
    out.Append(",\"readyToFinalize\":");
    out.Append(HAJson::Bool(inspOk ? sum->readyToFinalize : false));
    out.Append(",\"validSigCount\":");
    out.Append(HAJson::Num(inspOk ? sum->minSignedCount : signedInputs));
    out.Append(",\"threshold\":");
    out.Append(HAJson::Num(inspOk ? sum->threshold : 1));
    out.Append("}");
    delete sum;
    rep.Resolve(out.GetStr());
}


namespace WBBridgeDetail
{

DVoid BindScriptHandlers(DWebView* web)
{
    web->Bind("btc.scriptCreate", _OnBtcScriptCreate, NULL);
    web->Bind("btc.scriptSpend", _OnBtcScriptSpend, NULL);
    web->Bind("btc.signMessage", _OnBtcSignMessage, NULL);
    web->Bind("btc.verifyMessage", _OnBtcVerifyMessage, NULL);
    web->Bind("btc.bip21Build", _OnBtcBip21Build, NULL);
    web->Bind("btc.bip21Parse", _OnBtcBip21Parse, NULL);
    web->Bind("btc.labelsList", _OnBtcLabelsList, NULL);
    web->Bind("btc.labelSet", _OnBtcLabelSet, NULL);
    web->Bind("btc.labelsExport", _OnBtcLabelsExport, NULL);
    web->Bind("btc.labelsImport", _OnBtcLabelsImport, NULL);
    web->Bind("btc.bip85Derive", _OnBtcBip85Derive, NULL);
    web->Bind("btc.airGapStatus", _OnBtcAirGapStatus, NULL);
    web->Bind("btc.airGapSet", _OnBtcAirGapSet, NULL);
    web->Bind("btc.healthCheck", _OnBtcHealthCheck, NULL);
    web->Bind("btc.backupDrill", _OnBtcBackupDrill, NULL);
    web->Bind("btc.accountDerive", _OnBtcAccountDerive, NULL);
    web->Bind("btc.seedQrExport", _OnBtcSeedQrExport, NULL);
    web->Bind("btc.seedQrDecode", _OnBtcSeedQrDecode, NULL);
    web->Bind("btc.miniscriptCompile", _OnBtcMiniscriptCompile, NULL);
    web->Bind("btc.miniscriptPreset", _OnBtcMiniscriptPreset, NULL);
    web->Bind("btc.tapscriptTreeBuild", _OnBtcTapscriptTreeBuild, NULL);
    web->Bind("btc.tapscriptSpend", _OnBtcTapscriptSpend, NULL);
    web->Bind("btc.miniscriptSpendP2wsh", _OnBtcMiniscriptSpendP2wsh, NULL);
    web->Bind("btc.miniscriptWalletCreate", _OnBtcMiniscriptWalletCreate, NULL);
    web->Bind("btc.psbtCreateTapscript", _OnBtcPsbtCreateTapscript, NULL);
    web->Bind("btc.psbtSignTapscript", _OnBtcPsbtSignTapscript, NULL);
}

}  // namespace WBBridgeDetail
