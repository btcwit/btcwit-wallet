//
//  WBStorePersistence.cpp -- Wallet configuration, contacts, tx history, labels, caches & v3 JSON persistence
//
#include "core/WBStoreInternal.h"

namespace WBStoreDetail
{

DMutexLock g_lk;
LPStore g_cfg;
WBWallet g_wallets[kMaxWallets];
DInt32 g_n = 0;
WBContact g_contacts[kMaxContacts];
DInt32 g_contactN = 0;
WBTxRecord g_txRecords[kMaxTxRecords];
DInt32 g_txRecordN = 0;
DStringA g_rpcChains[kMaxRpcChains];
DInt32 g_rpcChainN = 0;
WBFrozenUtxo g_frozenUtxos[kMaxFrozenUtxos];
DInt32 g_frozenUtxoN = 0;
DBtcBip329Record g_labels[kMaxBip329Labels];
DInt32 g_labelN = 0;
DBool g_inited = false;
DBool g_writable = true;
DStringA g_dataDirOverride;
DStringA g_langTag("auto");
DBool g_vaultLockEnabled = false;
DStringA g_vaultLockCheck;
DStringA g_sessionPassphrase;
DBool g_airGapMode = false;

DStringA _EffectiveDataDir()
{
    return g_dataDirOverride.IsEmpty() ? DStringA(WB_DATA_DIR) : g_dataDirOverride;
}

DBool _AsciiPrefixEqI(DCStr s, DCStr prefix, DInt32 len)
{
    if (!s || !prefix || len <= 0) return false;
    for (DInt32 i = 0; i < len; ++i)
    {
        DChar a = s[i];
        DChar b = prefix[i];
        if (!a || !b) return false;
        if (a >= 'A' && a <= 'Z') a = (DChar)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = (DChar)(b - 'A' + 'a');
        if (a != b) return false;
    }
    return true;
}

DBool _IsSafeDataName(DCStr id, DBool allowSystemPrefixes)
{
    if (!id || !id[0]) return false;
    if (DStdLib::strcmp(id, ".") == 0 || DStdLib::strcmp(id, "..") == 0) return false;
    if (!allowSystemPrefixes)
    {
        if (DStdLib::stricmp(id, "proxy_url") == 0) return false;
        if (_AsciiPrefixEqI(id, "rpc_", 4)) return false;
    }
    DInt32 n = 0;
    for (; id[n]; ++n)
    {
        DByte c = (DByte)id[n];
        if (c < 0x20u || c == 0x7Fu || c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' || c == '"' ||
            c == '<' || c == '>' || c == '|')
            return false;
        if (n >= 128) return false;
    }
    if (n <= 0 || id[n - 1] == '.' || id[n - 1] == ' ') return false;
    // Block Windows reserved device names (CON, PRN, AUX, NUL, COM1..9, LPT1..9)
    if (DStdLib::stricmp(id, "CON") == 0 || DStdLib::stricmp(id, "PRN") == 0 || DStdLib::stricmp(id, "AUX") == 0 ||
        DStdLib::stricmp(id, "NUL") == 0)
        return false;
    if (n == 4 && (_AsciiPrefixEqI(id, "COM", 3) || _AsciiPrefixEqI(id, "LPT", 3)) && id[3] >= '1' && id[3] <= '9')
        return false;
    return true;
}

DBool _IsSafeWalletId(DCStr id)
{
    return _IsSafeDataName(id, false);
}

DStringA _SystemSecretPathOf(const DStringA& key)
{
    DStringA base = DPath::Join(DPath::GetAppDataDir(), _EffectiveDataDir());
    DFileMgr::MakeDir(base.GetStr());
    DStringA dir = DPath::Join(base, DStringA("secrets"));
    DFileMgr::MakeDir(dir.GetStr());
    DStringA name(key);
    name += ".sec";
    return DPath::Join(dir, name);
}

DStringA _SecretPathOf(const DStringA& id)
{
    return _SystemSecretPathOf(id);
}


DStringA _WbExtractJsonStringField(DCStr json, DCStr key)
{
    if (!json || !key || !key[0]) return DStringA();
    const DInt32 keyLen = (DInt32)DStdLib::strlen(key);
    DCStr p = json;
    while (*p != 0)
    {
        if (*p == '"')
        {
            DCStr kStart = p + 1;
            ++p;
            while (*p != 0 && *p != '"')
            {
                if (*p == '\\' && p[1] != 0) ++p;
                ++p;
            }
            if (*p != '"') break;
            DCStr kEnd = p;
            ++p;
            if ((DInt32)(kEnd - kStart) == keyLen && DStdLib::memcmp(kStart, key, (DSizeT)keyLen) == 0)
            {
                while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
                    ++p;
                if (*p == ':')
                {
                    ++p;
                    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
                        ++p;
                    if (*p == '"')
                    {
                        ++p;
                        DStringA out;
                        auto parseHex4 = [](DCStr h, DUInt32& v) -> DBool
                        {
                            v = 0;
                            for (DInt32 k = 0; k < 4; ++k)
                            {
                                const char c = h[k];
                                DUInt32 d = 0;
                                if (c >= '0' && c <= '9')
                                    d = (DUInt32)(c - '0');
                                else if (c >= 'a' && c <= 'f')
                                    d = (DUInt32)(c - 'a' + 10);
                                else if (c >= 'A' && c <= 'F')
                                    d = (DUInt32)(c - 'A' + 10);
                                else
                                    return false;
                                v = (v << 4) | d;
                            }
                            return true;
                        };
                        auto appendUtf8 = [&](DUInt32 cp)
                        {
                            if (cp <= 0x7Fu)
                            {
                                out += (char)cp;
                            }
                            else if (cp <= 0x7FFu)
                            {
                                out += (char)(0xC0u | ((cp >> 6) & 0x1Fu));
                                out += (char)(0x80u | (cp & 0x3Fu));
                            }
                            else if (cp <= 0xFFFFu)
                            {
                                out += (char)(0xE0u | ((cp >> 12) & 0x0Fu));
                                out += (char)(0x80u | ((cp >> 6) & 0x3Fu));
                                out += (char)(0x80u | (cp & 0x3Fu));
                            }
                            else if (cp <= 0x10FFFFu)
                            {
                                out += (char)(0xF0u | ((cp >> 18) & 0x07u));
                                out += (char)(0x80u | ((cp >> 12) & 0x3Fu));
                                out += (char)(0x80u | ((cp >> 6) & 0x3Fu));
                                out += (char)(0x80u | (cp & 0x3Fu));
                            }
                        };
                        while (*p != 0 && *p != '"')
                        {
                            if (*p == '\\' && p[1] != 0)
                            {
                                ++p;
                                const char e = *p++;
                                switch (e)
                                {
                                    case '"':
                                        out += '"';
                                        break;
                                    case '\\':
                                        out += '\\';
                                        break;
                                    case '/':
                                        out += '/';
                                        break;
                                    case 'b':
                                        out += '\b';
                                        break;
                                    case 'f':
                                        out += '\f';
                                        break;
                                    case 'n':
                                        out += '\n';
                                        break;
                                    case 'r':
                                        out += '\r';
                                        break;
                                    case 't':
                                        out += '\t';
                                        break;
                                    case 'u':
                                    {
                                        DUInt32 cp = 0;
                                        if (p[0] && p[1] && p[2] && p[3] && parseHex4(p, cp))
                                        {
                                            p += 4;
                                            if (cp >= 0xD800u && cp <= 0xDBFFu && p[0] == '\\' && p[1] == 'u' && p[2] &&
                                                p[3] && p[4] && p[5])
                                            {
                                                DUInt32 lo = 0;
                                                if (parseHex4(p + 2, lo) && lo >= 0xDC00u && lo <= 0xDFFFu)
                                                {
                                                    p += 6;
                                                    cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                                                }
                                            }
                                            appendUtf8(cp);
                                        }
                                        break;
                                    }
                                    default:
                                        out += e;
                                        break;
                                }
                            }
                            else
                            {
                                out += *p++;
                            }
                        }
                        return out;
                    }
                }
            }
            continue;
        }
        ++p;
    }
    return DStringA();
}


DStringA _SafeCacheRelName(DCStr prefix, DCStr idA, DCStr idB)
{
    if (!prefix || !idA || !idA[0] || !idB || !idB[0]) return DStringA();
    if (!_IsSafeWalletId(idA) || !_IsSafeWalletId(idB)) return DStringA();
    DStringA name(prefix);
    name.Append("_");
    name.Append(idA);
    name.Append("_");
    name.Append(idB);
    name.Append(".json");
    return name;
}

DBool _ReadDataDirFileSafe(DCStr relName, DStringA& outText, DInt64 maxBytes)
{
    outText.Empty();
    if (!relName || !relName[0]) return false;
    DStringA dir = DPath::Join(DPath::GetAppDataDir(), _EffectiveDataDir());
    DInt32 fd = DBaseAPI::FileOpenReadBeneathNoFollow(dir.GetStr(), relName, NULL);
    if (!DBaseAPI::FileFdValid(fd)) return false;
    const DInt64 sz = DBaseAPI::FileSizeFd(fd);
    if (sz <= 0 || sz > maxBytes)
    {
        DBaseAPI::FileCloseFd(fd);
        return false;
    }
    DBuffer buf((DUInt32)sz);
    if (buf.GetSize() != (DUInt32)sz)
    {
        DBaseAPI::FileCloseFd(fd);
        return false;
    }
    const DInt32 rd = DBaseAPI::FilePRead(fd, buf.GetBuf(), (DInt32)sz, 0);
    DBaseAPI::FileCloseFd(fd);
    if (rd != (DInt32)sz) return false;
    outText = DStringA((DCStr)buf.GetBuf(), rd);
    return true;
}


}  // namespace WBStoreDetail

using namespace WBStoreDetail;

DVoid WBStore::SetDataDirName(DCStr dirName)
{
    DMutexLockGuard g(g_lk);
    if (dirName && _IsSafeDataName(dirName, true))
        g_dataDirOverride = dirName;
    else
        g_dataDirOverride = DStringA();
}

DStringA WBStore::DataDirName()
{
    DMutexLockGuard g(g_lk);
    return _EffectiveDataDir();
}

DStringA WBStore::ConfigPath()
{
    DMutexLockGuard g(g_lk);
    DStringA dir = DPath::Join(DPath::GetAppDataDir(), _EffectiveDataDir());
    DFileMgr::MakeDir(dir.GetStr());
    return DPath::Join(dir, DStringA("wallets.json"));
}

struct _WBStoreScratch
{
    DStringA ids[kMaxWallets], names[kMaxWallets], btcs[kMaxWallets], btcTaps[kMaxWallets];
    DStringA pqMlDsaFps[kMaxWallets], pqSlhDsaFps[kMaxWallets], pqXWingFps[kMaxWallets];
    DStringA btcMultisigDescs[kMaxWallets], btcMultisigLocalIds[kMaxWallets], btcSingleDescs[kMaxWallets];
    DStringA btcMsPolicies[kMaxWallets], btcTapIntKeys[kMaxWallets], btcTapLeafLines[kMaxWallets];
    DStringA btcLedgerWids[kMaxWallets], btcLedgerHmacs[kMaxWallets];
    DDouble btcMsFlags[kMaxWallets];
    DDouble idxs[kMaxWallets];
    DDouble btcPrefs[kMaxWallets];
    DDouble btcDefKinds[kMaxWallets];
    DDouble schemaVers[kMaxWallets];
    DDouble btcRecvIdxs[kMaxWallets];
    DDouble btcChgIdxs[kMaxWallets];
    DDouble btcAutoRots[kMaxWallets];
    DStringA cIds[kMaxContacts], cNames[kMaxContacts], cFams[kMaxContacts], cAddrs[kMaxContacts], cNotes[kMaxContacts];
    DStringA tIds[kMaxTxRecords], tChains[kMaxTxRecords], tFroms[kMaxTxRecords], tTos[kMaxTxRecords],
        tAmts[kMaxTxRecords], tSyms[kMaxTxRecords], tSts[kMaxTxRecords], tRawHexes[kMaxTxRecords];
    DDouble tTimes[kMaxTxRecords];
    DStringA rpcKeys[kMaxRpcChains];
    DStringA fOutpoints[kMaxFrozenUtxos], fReasons[kMaxFrozenUtxos];
    DStringA lTypes[kMaxBip329Labels], lRefs[kMaxBip329Labels], lLabels[kMaxBip329Labels];
};

static DVoid _PopulateWalletDerivedFlags(WBWallet& w)
{
    if (!w.btcMultisigDescriptor.IsEmpty())
    {
        DBtcMultisigPolicy pol;
        if (DBtcMultisig::ParseDescriptor(w.btcMultisigDescriptor.GetStr(), pol, NULL))
        {
            w.btcIsMultisig = true;
            w.btcMultisigM = pol.threshold;
            w.btcMultisigN = pol.total;
            w.btcMultisigTestnet = pol.isTestnet;
            if (w.btcAddress.IsEmpty())
            {
                DBtcMultisigAddress firstAddr;
                if (DBtcMultisig::DeriveAddress(pol, 0u, 0u, firstAddr, NULL)) w.btcAddress = firstAddr.address;
            }
        }
    }
    else if (!w.btcSingleDescriptor.IsEmpty())
    {
        DBtcSingleDescriptor sdesc;
        if (DBtcDescriptor::Parse(w.btcSingleDescriptor.GetStr(), DBTC_NET_MAINNET, sdesc, NULL))
        {
            w.btcIsWatchOnly = true;
            w.btcWatchOnlyKind = (DInt32)sdesc.spendKind;
            w.btcWatchOnlyTestnet = DBtcAddress::IsTestNetwork(sdesc.network);
            w.btcDefaultAddrKind = (DInt32)sdesc.spendKind;
            w.btcPreferTaproot = (sdesc.spendKind == DBTC_SPEND_P2TR);
            if (w.btcAddress.IsEmpty())
            {
                DStringA firstAddr;
                if (DBtcDescriptor::DeriveAddress(sdesc, 0U, 0U, firstAddr)) w.btcAddress = firstAddr;
            }
        }
    }
}

static DBool _LoadV3ConfigObject(const DJsonValue* root)
{
    if (!root || DJson::Get_type(root) != DJSON_TYPE_JSON) return false;
    const DJsonValue* wArr = DJson::Find_object_value(root, "wallets");
    if (!wArr || DJson::Get_type(wArr) != DJSON_TYPE_ARRAY) return false;

    g_langTag = LPStore::JStr(root, "lang", "auto");
    g_airGapMode = LPStore::JBool(root, "airGapMode", false);
    g_vaultLockCheck = LPStore::JStr(root, "vaultLockCheck", "");
    g_vaultLockEnabled = DWeb3Pqc::IsLocalLockedBlob(g_vaultLockCheck.GetStr());

    g_n = 0;
    const DSizeT wn = DJson::Get_array_size(wArr);
    for (DSizeT i = 0; i < wn && g_n < kMaxWallets; ++i)
    {
        const DJsonValue* item = DJson::Get_array_element(wArr, i);
        if (!item || DJson::Get_type(item) != DJSON_TYPE_JSON) continue;
        DStringA wid = LPStore::JStr(item, "id", "");
        if (!_IsSafeWalletId(wid.GetStr())) continue;

        WBWallet& w = g_wallets[g_n];
        w = WBWallet();
        w.id = wid;
        w.name = LPStore::JStr(item, "name", "");
        w.btcAddress = LPStore::JStr(item, "btcAddress", "");
        w.btcTaprootAddress = LPStore::JStr(item, "btcTaprootAddress", "");
        const DDouble accIdx = LPStore::JNum(item, "accountIndex", 0.0);
        w.accountIndex = (accIdx >= 0.0 && accIdx <= 1000000.0) ? (DInt32)accIdx : 0;
        w.btcPreferTaproot = LPStore::JBool(item, "btcPreferTaproot", false);
        const DInt32 dk = (DInt32)LPStore::JNum(item, "btcDefaultAddrKind", w.btcPreferTaproot ? 1.0 : 0.0);
        w.btcDefaultAddrKind = (dk >= 0 && dk <= 3) ? dk : (w.btcPreferTaproot ? 1 : 0);
        w.btcPreferTaproot = (w.btcDefaultAddrKind == 1);
        w.btcLedgerWalletIdHex = LPStore::JStr(item, "btcLedgerWalletIdHex", "");
        w.btcLedgerHmacHex = LPStore::JStr(item, "btcLedgerHmacHex", "");
        const DInt32 sv = (DInt32)LPStore::JNum(item, "schemaVersion", 3.0);
        w.schemaVersion = (sv >= 2) ? sv : 3;
        const DInt32 rIdx = (DInt32)LPStore::JNum(item, "btcReceiveIndex", 0.0);
        const DInt32 cIdx = (DInt32)LPStore::JNum(item, "btcChangeIndex", 0.0);
        w.btcReceiveIndex = rIdx >= 0 ? rIdx : 0;
        w.btcChangeIndex = cIdx >= 0 ? cIdx : 0;
        w.btcAutoRotateChange = LPStore::JBool(item, "btcAutoRotateChange", true);
        w.pqMlDsa65Fp = LPStore::JStr(item, "pqMlDsa65Fp", "");
        w.pqSlhDsa128sFp = LPStore::JStr(item, "pqSlhDsa128sFp", "");
        w.pqXWingFp = LPStore::JStr(item, "pqXWingFp", "");
        w.btcMultisigDescriptor = LPStore::JStr(item, "btcMultisigDescriptor", "");
        w.btcMultisigLocalWalletId = LPStore::JStr(item, "btcMultisigLocalWalletId", "");
        w.btcSingleDescriptor = LPStore::JStr(item, "btcSingleDescriptor", "");
        w.btcIsMiniscript = LPStore::JBool(item, "btcIsMiniscript", false);
        w.btcMiniscriptIsTapscript = LPStore::JBool(item, "btcMiniscriptIsTapscript", false);
        w.btcMiniscriptTestnet = LPStore::JBool(item, "btcMiniscriptTestnet", false);
        w.btcMiniscriptPolicy = LPStore::JStr(item, "btcMiniscriptPolicy", "");
        w.btcTapscriptInternalKey = LPStore::JStr(item, "btcTapscriptInternalKey", "");
        w.btcTapscriptLeafLines = LPStore::JStr(item, "btcTapscriptLeafLines", "");
        _PopulateWalletDerivedFlags(w);
        ++g_n;
    }

    g_contactN = 0;
    const DJsonValue* cArr = DJson::Find_object_value(root, "contacts");
    if (cArr && DJson::Get_type(cArr) == DJSON_TYPE_ARRAY)
    {
        const DSizeT cn = DJson::Get_array_size(cArr);
        for (DSizeT i = 0; i < cn && g_contactN < kMaxContacts; ++i)
        {
            const DJsonValue* item = DJson::Get_array_element(cArr, i);
            if (!item || DJson::Get_type(item) != DJSON_TYPE_JSON) continue;
            DStringA cid = LPStore::JStr(item, "id", "");
            if (!_IsSafeWalletId(cid.GetStr())) continue;
            WBContact& c = g_contacts[g_contactN++];
            c.id = cid;
            c.name = LPStore::JStr(item, "name", "");
            c.family = LPStore::JStr(item, "family", "BTC");
            c.address = LPStore::JStr(item, "address", "");
            c.note = LPStore::JStr(item, "note", "");
        }
    }

    g_txRecordN = 0;
    const DJsonValue* tArr = DJson::Find_object_value(root, "txRecords");
    if (tArr && DJson::Get_type(tArr) == DJSON_TYPE_ARRAY)
    {
        const DSizeT tn = DJson::Get_array_size(tArr);
        for (DSizeT i = 0; i < tn && g_txRecordN < kMaxTxRecords; ++i)
        {
            const DJsonValue* item = DJson::Get_array_element(tArr, i);
            if (!item || DJson::Get_type(item) != DJSON_TYPE_JSON) continue;
            DStringA txid = LPStore::JStr(item, "txid", "");
            if (txid.IsEmpty()) continue;
            WBTxRecord& r = g_txRecords[g_txRecordN++];
            r.txid = txid;
            r.chain = LPStore::JStr(item, "chain", "");
            r.fromAddress = LPStore::JStr(item, "fromAddress", "");
            r.toAddress = LPStore::JStr(item, "toAddress", "");
            r.amount = LPStore::JStr(item, "amount", "");
            r.symbol = LPStore::JStr(item, "symbol", "BTC");
            r.status = LPStore::JStr(item, "status", "");
            r.rawHex = LPStore::JStr(item, "rawHex", "");
            r.timestampSec = (DInt64)LPStore::JNum(item, "timestampSec", 0.0);
        }
    }

    g_rpcChainN = 0;
    const DJsonValue* rArr = DJson::Find_object_value(root, "rpcChainKeys");
    if (rArr && DJson::Get_type(rArr) == DJSON_TYPE_ARRAY)
    {
        const DSizeT rn = DJson::Get_array_size(rArr);
        for (DSizeT i = 0; i < rn && g_rpcChainN < kMaxRpcChains; ++i)
        {
            const DJsonValue* item = DJson::Get_array_element(rArr, i);
            if (!item || DJson::Get_type(item) != DJSON_TYPE_STRING) continue;
            DCStr sv = DJson::Get_string(item);
            DStringA k(sv ? sv : "", (DInt32)DJson::Get_string_length(item));
            if (_IsSafeWalletId(k.GetStr())) g_rpcChains[g_rpcChainN++] = k;
        }
    }

    g_frozenUtxoN = 0;
    const DJsonValue* fArr = DJson::Find_object_value(root, "frozenUtxos");
    if (fArr && DJson::Get_type(fArr) == DJSON_TYPE_ARRAY)
    {
        const DSizeT fn = DJson::Get_array_size(fArr);
        for (DSizeT i = 0; i < fn && g_frozenUtxoN < kMaxFrozenUtxos; ++i)
        {
            const DJsonValue* item = DJson::Get_array_element(fArr, i);
            if (!item || DJson::Get_type(item) != DJSON_TYPE_JSON) continue;
            DStringA op = LPStore::JStr(item, "outpoint", "");
            if (op.IsEmpty()) continue;
            g_frozenUtxos[g_frozenUtxoN].outpoint = op;
            g_frozenUtxos[g_frozenUtxoN].reason = LPStore::JStr(item, "reason", "");
            ++g_frozenUtxoN;
        }
    }

    g_labelN = 0;
    const DJsonValue* lArr = DJson::Find_object_value(root, "bip329Labels");
    if (lArr && DJson::Get_type(lArr) == DJSON_TYPE_ARRAY)
    {
        const DSizeT ln = DJson::Get_array_size(lArr);
        for (DSizeT i = 0; i < ln && g_labelN < kMaxBip329Labels; ++i)
        {
            const DJsonValue* item = DJson::Get_array_element(lArr, i);
            if (!item || DJson::Get_type(item) != DJSON_TYPE_JSON) continue;
            DStringA tp = LPStore::JStr(item, "type", "");
            DStringA rf = LPStore::JStr(item, "ref", "");
            if (tp.IsEmpty() || rf.IsEmpty()) continue;
            g_labels[g_labelN].type = tp;
            g_labels[g_labelN].ref = rf;
            g_labels[g_labelN].label = LPStore::JStr(item, "label", "");
            ++g_labelN;
        }
    }
    return true;
}

DVoid WBStore::Init()
{
    DMutexLockGuard g(g_lk);
    if (g_inited) return;
    g_inited = true;

    const DStringA cfgPath = ConfigPath();
    const DBool fileExists = DFileMgr::Exists(cfgPath.GetStr());
    DBool loadedV3 = false;
    g_writable = true;

    if (fileExists)
    {
        DStringA raw = LPStore::ReadTextFile(cfgPath, 4u * 1024u * 1024u);
        if (!raw.IsEmpty())
        {
            DCStr txt = raw.GetStr();
            if ((DByte)txt[0] == 0xEF && (DByte)txt[1] == 0xBB && (DByte)txt[2] == 0xBF) txt += 3;
            DJsonValue root;
            DJson::InitValue(&root);
            if (DJson::Parse(&root, txt) == DJSON_PARSE_OK && DJson::Get_type(&root) == DJSON_TYPE_JSON)
            {
                loadedV3 = _LoadV3ConfigObject(&root);
            }
            else
            {
                g_writable = false;
            }
            DJson::FreeValue(&root);
        }
        else
        {
            g_writable = false;
        }
    }

    // Legacy parallel-array wallets.json backward-compatible loader (auto-migrates to v3 on next _Save)
    if (!loadedV3 && fileExists && g_writable)
    {
        g_cfg.SetPath(cfgPath);
        g_writable = g_cfg.Load();

        _WBStoreScratch* sc = ::new (DNewNothrow) _WBStoreScratch();
        if (sc && g_writable)
        {
            g_langTag = g_cfg.GetStr("lang", "auto");
            DInt32 n = g_cfg.GetStrArray("ids", sc->ids, kMaxWallets);
            DInt32 m = g_cfg.GetStrArray("names", sc->names, kMaxWallets);
            if (m < n) n = m;
            DInt32 mBtc = g_cfg.GetStrArray("btcAddresses", sc->btcs, kMaxWallets);
            DInt32 mBtcTap = g_cfg.GetStrArray("btcTaprootAddresses", sc->btcTaps, kMaxWallets);
            DInt32 mBtcPref = g_cfg.GetNumArray("btcPreferTaproot", sc->btcPrefs, kMaxWallets);
            DInt32 mBtcDefKind = g_cfg.GetNumArray("btcDefaultAddrKinds", sc->btcDefKinds, kMaxWallets);
            DInt32 mLedgerWid = g_cfg.GetStrArray("btcLedgerWalletIds", sc->btcLedgerWids, kMaxWallets);
            DInt32 mLedgerHmac = g_cfg.GetStrArray("btcLedgerHmacs", sc->btcLedgerHmacs, kMaxWallets);
            DInt32 mVer = g_cfg.GetNumArray("schemaVersions", sc->schemaVers, kMaxWallets);
            DInt32 mRecv = g_cfg.GetNumArray("btcReceiveIndices", sc->btcRecvIdxs, kMaxWallets);
            DInt32 mChg = g_cfg.GetNumArray("btcChangeIndices", sc->btcChgIdxs, kMaxWallets);
            DInt32 mRot = g_cfg.GetNumArray("btcAutoRotateChange", sc->btcAutoRots, kMaxWallets);
            DInt32 mPqMl = g_cfg.GetStrArray("pqMlDsa65Fps", sc->pqMlDsaFps, kMaxWallets);
            DInt32 mPqSlh = g_cfg.GetStrArray("pqSlhDsa128sFps", sc->pqSlhDsaFps, kMaxWallets);
            DInt32 mPqXw = g_cfg.GetStrArray("pqXWingFps", sc->pqXWingFps, kMaxWallets);
            DInt32 mMsDesc = g_cfg.GetStrArray("btcMultisigDescriptors", sc->btcMultisigDescs, kMaxWallets);
            DInt32 mMsLoc = g_cfg.GetStrArray("btcMultisigLocalWalletIds", sc->btcMultisigLocalIds, kMaxWallets);
            DInt32 mSingleDesc = g_cfg.GetStrArray("btcSingleDescriptors", sc->btcSingleDescs, kMaxWallets);
            DInt32 mMiniPol = g_cfg.GetStrArray("btcMiniscriptPolicies", sc->btcMsPolicies, kMaxWallets);
            DInt32 mTapInt = g_cfg.GetStrArray("btcTapscriptInternalKeys", sc->btcTapIntKeys, kMaxWallets);
            DInt32 mTapLeaves = g_cfg.GetStrArray("btcTapscriptLeafLines", sc->btcTapLeafLines, kMaxWallets);
            DInt32 mMiniFlags = g_cfg.GetNumArray("btcMiniscriptFlags", sc->btcMsFlags, kMaxWallets);
            m = g_cfg.GetNumArray("accountIndices", sc->idxs, kMaxWallets);
            if (m < n) n = m;
            if (n < 0) n = 0;

            g_vaultLockCheck = g_cfg.GetStr("vaultLockCheck", "");
            g_vaultLockEnabled = DWeb3Pqc::IsLocalLockedBlob(g_vaultLockCheck.GetStr());

            g_n = 0;
            for (DInt32 i = 0; i < n; i++)
            {
                if (!_IsSafeWalletId(sc->ids[i].GetStr())) continue;
                WBWallet& w = g_wallets[g_n];
                w.id = sc->ids[i];
                w.name = sc->names[i];
                w.btcAddress = (i < mBtc) ? sc->btcs[i] : DStringA();
                w.btcTaprootAddress = (i < mBtcTap) ? sc->btcTaps[i] : DStringA();
                w.accountIndex = (sc->idxs[i] >= 0.0 && sc->idxs[i] <= 1000000.0) ? (DInt32)sc->idxs[i] : 0;
                w.btcPreferTaproot = (i < mBtcPref && sc->btcPrefs[i] >= 0.5);
                if (i < mBtcDefKind)
                {
                    const DInt32 dk = (DInt32)sc->btcDefKinds[i];
                    w.btcDefaultAddrKind = (dk >= 0 && dk <= 3) ? dk : (w.btcPreferTaproot ? 1 : 0);
                    w.btcPreferTaproot = (w.btcDefaultAddrKind == 1);
                }
                else
                {
                    w.btcDefaultAddrKind = w.btcPreferTaproot ? 1 : 0;
                }
                w.btcLedgerWalletIdHex = (i < mLedgerWid) ? sc->btcLedgerWids[i] : DStringA();
                w.btcLedgerHmacHex = (i < mLedgerHmac) ? sc->btcLedgerHmacs[i] : DStringA();
                w.schemaVersion = (i < mVer && sc->schemaVers[i] >= 1.5) ? (DInt32)sc->schemaVers[i] : 2;
                w.btcReceiveIndex = (i < mRecv && sc->btcRecvIdxs[i] >= 0.0) ? (DInt32)sc->btcRecvIdxs[i] : 0;
                w.btcChangeIndex = (i < mChg && sc->btcChgIdxs[i] >= 0.0) ? (DInt32)sc->btcChgIdxs[i] : 0;
                w.btcAutoRotateChange = (i < mRot) ? (sc->btcAutoRots[i] >= 0.5) : true;
                w.pqMlDsa65Fp = (i < mPqMl) ? sc->pqMlDsaFps[i] : DStringA();
                w.pqSlhDsa128sFp = (i < mPqSlh) ? sc->pqSlhDsaFps[i] : DStringA();
                w.pqXWingFp = (i < mPqXw) ? sc->pqXWingFps[i] : DStringA();
                w.btcMultisigDescriptor = (i < mMsDesc) ? sc->btcMultisigDescs[i] : DStringA();
                w.btcMultisigLocalWalletId = (i < mMsLoc) ? sc->btcMultisigLocalIds[i] : DStringA();
                w.btcSingleDescriptor = (i < mSingleDesc) ? sc->btcSingleDescs[i] : DStringA();
                w.btcMiniscriptPolicy = (i < mMiniPol) ? sc->btcMsPolicies[i] : DStringA();
                w.btcTapscriptInternalKey = (i < mTapInt) ? sc->btcTapIntKeys[i] : DStringA();
                w.btcTapscriptLeafLines = (i < mTapLeaves) ? sc->btcTapLeafLines[i] : DStringA();
                if (i < mMiniFlags)
                {
                    const DInt32 fl = (DInt32)sc->btcMsFlags[i];
                    w.btcIsMiniscript = ((fl & 1) != 0);
                    w.btcMiniscriptIsTapscript = ((fl & 2) != 0);
                    w.btcMiniscriptTestnet = ((fl & 4) != 0);
                }
                _PopulateWalletDerivedFlags(w);
                g_n++;
            }

            DInt32 cn = g_cfg.GetStrArray("contactIds", sc->cIds, kMaxContacts);
            m = g_cfg.GetStrArray("contactNames", sc->cNames, kMaxContacts);
            if (m < cn) cn = m;
            m = g_cfg.GetStrArray("contactFamilies", sc->cFams, kMaxContacts);
            if (m < cn) cn = m;
            m = g_cfg.GetStrArray("contactAddresses", sc->cAddrs, kMaxContacts);
            if (m < cn) cn = m;
            m = g_cfg.GetStrArray("contactNotes", sc->cNotes, kMaxContacts);
            if (m < cn) cn = m;
            if (cn < 0) cn = 0;
            g_contactN = 0;
            for (DInt32 i = 0; i < cn; i++)
            {
                if (!_IsSafeWalletId(sc->cIds[i].GetStr())) continue;
                WBContact& c = g_contacts[g_contactN++];
                c.id = sc->cIds[i];
                c.name = sc->cNames[i];
                c.family = sc->cFams[i];
                c.address = sc->cAddrs[i];
                c.note = sc->cNotes[i];
            }

            DInt32 tn = g_cfg.GetStrArray("txIds", sc->tIds, kMaxTxRecords);
            m = g_cfg.GetStrArray("txChains", sc->tChains, kMaxTxRecords);
            if (m < tn) tn = m;
            m = g_cfg.GetStrArray("txFroms", sc->tFroms, kMaxTxRecords);
            if (m < tn) tn = m;
            m = g_cfg.GetStrArray("txTos", sc->tTos, kMaxTxRecords);
            if (m < tn) tn = m;
            m = g_cfg.GetStrArray("txAmounts", sc->tAmts, kMaxTxRecords);
            if (m < tn) tn = m;
            m = g_cfg.GetStrArray("txSymbols", sc->tSyms, kMaxTxRecords);
            if (m < tn) tn = m;
            m = g_cfg.GetStrArray("txStatuses", sc->tSts, kMaxTxRecords);
            if (m < tn) tn = m;
            m = g_cfg.GetNumArray("txTimestamps", sc->tTimes, kMaxTxRecords);
            if (m < tn) tn = m;
            const DInt32 rawHexN = g_cfg.GetStrArray("txRawHexes", sc->tRawHexes, kMaxTxRecords);
            if (tn < 0) tn = 0;
            g_txRecordN = 0;
            for (DInt32 i = 0; i < tn; i++)
            {
                if (sc->tIds[i].GetDataLength() == 0) continue;
                WBTxRecord& r = g_txRecords[g_txRecordN++];
                r.txid = sc->tIds[i];
                r.chain = sc->tChains[i];
                r.fromAddress = sc->tFroms[i];
                r.toAddress = sc->tTos[i];
                r.amount = sc->tAmts[i];
                r.symbol = sc->tSyms[i];
                r.status = sc->tSts[i];
                r.rawHex = (i < rawHexN) ? sc->tRawHexes[i] : DStringA();
                r.timestampSec = (DInt64)sc->tTimes[i];
            }

            DInt32 rn = g_cfg.GetStrArray("rpcChainKeys", sc->rpcKeys, kMaxRpcChains);
            if (rn < 0) rn = 0;
            g_rpcChainN = 0;
            for (DInt32 i = 0; i < rn; i++)
            {
                if (!_IsSafeWalletId(sc->rpcKeys[i].GetStr())) continue;
                g_rpcChains[g_rpcChainN++] = sc->rpcKeys[i];
            }

            DInt32 fn = g_cfg.GetStrArray("frozenUtxoOutpoints", sc->fOutpoints, kMaxFrozenUtxos);
            const DInt32 frn = g_cfg.GetStrArray("frozenUtxoReasons", sc->fReasons, kMaxFrozenUtxos);
            if (fn < 0) fn = 0;
            g_frozenUtxoN = 0;
            for (DInt32 i = 0; i < fn; ++i)
            {
                if (sc->fOutpoints[i].IsEmpty()) continue;
                g_frozenUtxos[g_frozenUtxoN].outpoint = sc->fOutpoints[i];
                g_frozenUtxos[g_frozenUtxoN].reason = (i < frn) ? sc->fReasons[i] : DStringA();
                ++g_frozenUtxoN;
            }

            DInt32 ln = g_cfg.GetStrArray("bip329Types", sc->lTypes, kMaxBip329Labels);
            const DInt32 lrn = g_cfg.GetStrArray("bip329Refs", sc->lRefs, kMaxBip329Labels);
            const DInt32 lvn = g_cfg.GetStrArray("bip329Labels", sc->lLabels, kMaxBip329Labels);
            if (lrn < ln) ln = lrn;
            if (ln < 0) ln = 0;
            g_labelN = 0;
            for (DInt32 i = 0; i < ln; ++i)
            {
                if (sc->lTypes[i].IsEmpty() || sc->lRefs[i].IsEmpty()) continue;
                g_labels[g_labelN].type = sc->lTypes[i];
                g_labels[g_labelN].ref = sc->lRefs[i];
                g_labels[g_labelN].label = (i < lvn) ? sc->lLabels[i] : DStringA();
                ++g_labelN;
            }
            g_airGapMode = g_cfg.GetBool("airGapMode", false);
        }
        delete sc;
    }

    DWeb3Engine::InitNetLog();
    DStringA savedProxy;
    if (DSecretStore::Load(_SecretPathOf(DStringA("proxy_url")).GetStr(), savedProxy) &&
        savedProxy.GetDataLength() > 0 && DWeb3Engine::ValidateProxyUrl(savedProxy.GetStr(), NULL))
    {
        DWeb3Engine::SetDefaultProxy(savedProxy.GetStr());
    }
    else
    {
        DWeb3Engine::SetDefaultProxy("");
    }
    savedProxy.Zero();
    savedProxy.Empty();
}

DBool WBStore::_Save()
{
    if (!g_writable) return false;
    DStringA out;
    out.Reserve(4096);
    out.Append("{\"configSchemaVersion\":3,\"lang\":\"");
    out.Append(HAJson::Esc(g_langTag.IsEmpty() ? DStringA("auto") : g_langTag));
    out.Append("\",\"airGapMode\":");
    out.Append(HAJson::Bool(g_airGapMode));
    out.Append(",\"vaultLockCheck\":\"");
    out.Append(HAJson::Esc(g_vaultLockEnabled ? g_vaultLockCheck : DStringA()));
    out.Append("\",\"rpcChainKeys\":[");
    for (DInt32 i = 0; i < g_rpcChainN; ++i)
    {
        if (i > 0) out.Append(",");
        out.Append("\"");
        out.Append(HAJson::Esc(g_rpcChains[i]));
        out.Append("\"");
    }
    out.Append("],\"wallets\":[");
    for (DInt32 i = 0; i < g_n; ++i)
    {
        if (i > 0) out.Append(",");
        const WBWallet& w = g_wallets[i];
        const DInt32 dk = (w.btcDefaultAddrKind >= 0 && w.btcDefaultAddrKind <= 3)
                              ? w.btcDefaultAddrKind
                              : (w.btcPreferTaproot ? 1 : 0);
        out.Append("{\"id\":\"");
        out.Append(HAJson::Esc(w.id));
        out.Append("\",\"name\":\"");
        out.Append(HAJson::Esc(w.name));
        out.Append("\",\"btcAddress\":\"");
        out.Append(HAJson::Esc(w.btcAddress));
        out.Append("\",\"btcTaprootAddress\":\"");
        out.Append(HAJson::Esc(w.btcTaprootAddress));
        out.Append("\",\"accountIndex\":");
        out.Append(HAJson::Num(w.accountIndex));
        out.Append(",\"btcPreferTaproot\":");
        out.Append(HAJson::Bool(dk == 1));
        out.Append(",\"btcDefaultAddrKind\":");
        out.Append(HAJson::Num(dk));
        out.Append(",\"btcLedgerWalletIdHex\":\"");
        out.Append(HAJson::Esc(w.btcLedgerWalletIdHex));
        out.Append("\",\"btcLedgerHmacHex\":\"");
        out.Append(HAJson::Esc(w.btcLedgerHmacHex));
        out.Append("\",\"schemaVersion\":");
        out.Append(HAJson::Num(w.schemaVersion > 0 ? w.schemaVersion : 3));
        out.Append(",\"btcReceiveIndex\":");
        out.Append(HAJson::Num(w.btcReceiveIndex >= 0 ? w.btcReceiveIndex : 0));
        out.Append(",\"btcChangeIndex\":");
        out.Append(HAJson::Num(w.btcChangeIndex >= 0 ? w.btcChangeIndex : 0));
        out.Append(",\"btcAutoRotateChange\":");
        out.Append(HAJson::Bool(w.btcAutoRotateChange));
        out.Append(",\"pqMlDsa65Fp\":\"");
        out.Append(HAJson::Esc(w.pqMlDsa65Fp));
        out.Append("\",\"pqSlhDsa128sFp\":\"");
        out.Append(HAJson::Esc(w.pqSlhDsa128sFp));
        out.Append("\",\"pqXWingFp\":\"");
        out.Append(HAJson::Esc(w.pqXWingFp));
        out.Append("\",\"btcMultisigDescriptor\":\"");
        out.Append(HAJson::Esc(w.btcMultisigDescriptor));
        out.Append("\",\"btcMultisigLocalWalletId\":\"");
        out.Append(HAJson::Esc(w.btcMultisigLocalWalletId));
        out.Append("\",\"btcSingleDescriptor\":\"");
        out.Append(HAJson::Esc(w.btcSingleDescriptor));
        out.Append("\",\"btcIsMiniscript\":");
        out.Append(HAJson::Bool(w.btcIsMiniscript));
        out.Append(",\"btcMiniscriptIsTapscript\":");
        out.Append(HAJson::Bool(w.btcMiniscriptIsTapscript));
        out.Append(",\"btcMiniscriptTestnet\":");
        out.Append(HAJson::Bool(w.btcMiniscriptTestnet));
        out.Append(",\"btcMiniscriptPolicy\":\"");
        out.Append(HAJson::Esc(w.btcMiniscriptPolicy));
        out.Append("\",\"btcTapscriptInternalKey\":\"");
        out.Append(HAJson::Esc(w.btcTapscriptInternalKey));
        out.Append("\",\"btcTapscriptLeafLines\":\"");
        out.Append(HAJson::Esc(w.btcTapscriptLeafLines));
        out.Append("\"}");
    }
    out.Append("],\"contacts\":[");
    for (DInt32 i = 0; i < g_contactN; ++i)
    {
        if (i > 0) out.Append(",");
        out.Append("{\"id\":\"");
        out.Append(HAJson::Esc(g_contacts[i].id));
        out.Append("\",\"name\":\"");
        out.Append(HAJson::Esc(g_contacts[i].name));
        out.Append("\",\"family\":\"");
        out.Append(HAJson::Esc(g_contacts[i].family));
        out.Append("\",\"address\":\"");
        out.Append(HAJson::Esc(g_contacts[i].address));
        out.Append("\",\"note\":\"");
        out.Append(HAJson::Esc(g_contacts[i].note));
        out.Append("\"}");
    }
    out.Append("],\"txRecords\":[");
    for (DInt32 i = 0; i < g_txRecordN; ++i)
    {
        if (i > 0) out.Append(",");
        char tsBuf[32];
        DStdLib::snprintf(tsBuf, (DInt32)sizeof(tsBuf), "%lld", (long long)g_txRecords[i].timestampSec);
        out.Append("{\"txid\":\"");
        out.Append(HAJson::Esc(g_txRecords[i].txid));
        out.Append("\",\"chain\":\"");
        out.Append(HAJson::Esc(g_txRecords[i].chain));
        out.Append("\",\"fromAddress\":\"");
        out.Append(HAJson::Esc(g_txRecords[i].fromAddress));
        out.Append("\",\"toAddress\":\"");
        out.Append(HAJson::Esc(g_txRecords[i].toAddress));
        out.Append("\",\"amount\":\"");
        out.Append(HAJson::Esc(g_txRecords[i].amount));
        out.Append("\",\"symbol\":\"");
        out.Append(HAJson::Esc(g_txRecords[i].symbol));
        out.Append("\",\"status\":\"");
        out.Append(HAJson::Esc(g_txRecords[i].status));
        out.Append("\",\"rawHex\":\"");
        out.Append(HAJson::Esc(g_txRecords[i].rawHex));
        out.Append("\",\"timestampSec\":");
        out.Append(tsBuf);
        out.Append("}");
    }
    out.Append("],\"frozenUtxos\":[");
    for (DInt32 i = 0; i < g_frozenUtxoN; ++i)
    {
        if (i > 0) out.Append(",");
        out.Append("{\"outpoint\":\"");
        out.Append(HAJson::Esc(g_frozenUtxos[i].outpoint));
        out.Append("\",\"reason\":\"");
        out.Append(HAJson::Esc(g_frozenUtxos[i].reason));
        out.Append("\"}");
    }
    out.Append("],\"bip329Labels\":[");
    for (DInt32 i = 0; i < g_labelN; ++i)
    {
        if (i > 0) out.Append(",");
        out.Append("{\"type\":\"");
        out.Append(HAJson::Esc(g_labels[i].type));
        out.Append("\",\"ref\":\"");
        out.Append(HAJson::Esc(g_labels[i].ref));
        out.Append("\",\"label\":\"");
        out.Append(HAJson::Esc(g_labels[i].label));
        out.Append("\"}");
    }
    out.Append("]}");
    return LPStore::WriteTextAtomic(ConfigPath(), out);
}

DInt32 WBStore::Count()
{
    DMutexLockGuard g(g_lk);
    Init();
    return g_n;
}

DBool WBStore::Get(DInt32 index, WBWallet* out)
{
    DMutexLockGuard g(g_lk);
    Init();
    if (!out || index < 0 || index >= g_n) return false;
    *out = g_wallets[index];
    return true;
}

DBool WBStore::GetById(const DStringA& id, WBWallet* out)
{
    DMutexLockGuard g(g_lk);
    Init();
    if (!out || id.GetDataLength() == 0) return false;
    for (DInt32 i = 0; i < g_n; i++)
    {
        if (g_wallets[i].id == id)
        {
            *out = g_wallets[i];
            return true;
        }
    }
    return false;
}

DStringA WBStore::Upsert(const WBWallet& w, const DStringA& secret, DBool* outSecretStored)
{
    if (outSecretStored) *outSecretStored = false;
    DMutexLockGuard g(g_lk);
    Init();
    if (!g_writable) return DStringA();
    WBWallet n = w;
    if (n.btcDefaultAddrKind < 0 || n.btcDefaultAddrKind > 3)
        n.btcDefaultAddrKind = n.btcPreferTaproot ? 1 : 0;
    else if (n.btcPreferTaproot && n.btcDefaultAddrKind == 0)
        n.btcDefaultAddrKind = 1;
    n.btcPreferTaproot = (n.btcDefaultAddrKind == 1);
    if (n.id.GetDataLength() == 0)
    {
        DByte rnd[4] = { 0, 0, 0, 0 };
        DBaseAPI::SecureRandom(rnd, 4);
        DChar buf[64];
        DStdLib::snprintf(buf, (DInt32)sizeof(buf), "w%llu%02x%02x%02x%02x",
                          (unsigned long long)DTime::GetUnixTimeStamp64(), rnd[0], rnd[1], rnd[2], rnd[3]);
        n.id = buf;
    }
    else if (!_IsSafeWalletId(n.id.GetStr()))
    {
        return DStringA();
    }

    DInt32 at = -1;
    for (DInt32 i = 0; i < g_n; i++)
        if (g_wallets[i].id == n.id)
        {
            at = i;
            break;
        }
    const DBool added = at < 0;
    if (added && g_n >= kMaxWallets)
    {
        return DStringA();
    }

    if (secret.GetDataLength() > 0 && n.btcTaprootAddress.IsEmpty() && !n.btcIsMultisig)
    {
        DCStr sp = secret.GetStr();
        while (*sp == ' ' || *sp == '\t' || *sp == '\r' || *sp == '\n')
            ++sp;
        if (*sp == '{')
        {
            DStringA mnem = _WbExtractJsonStringField(sp, "mnemonic");
            if (!mnem.IsEmpty())
            {
                DStringA pass = _WbExtractJsonStringField(sp, "passphrase");
                PopulateDerivedAddresses(n, mnem.GetStr(), pass.GetStr(), NULL);
                mnem.Zero();
                mnem.Empty();
                pass.Zero();
                pass.Empty();
            }
            else
            {
                DStringA kHex = _WbExtractJsonStringField(sp, "btcTaprootKey");
                if (kHex.IsEmpty()) kHex = _WbExtractJsonStringField(sp, "btcKey");
                if (kHex.IsEmpty()) kHex = _WbExtractJsonStringField(sp, "evmKey");
                if (kHex.IsEmpty()) kHex = _WbExtractJsonStringField(sp, "privateKey");
                DByte priv32[32];
                if (!kHex.IsEmpty() && DWeb3Engine::ParsePrivateKeyHex(kHex.GetStr(), priv32))
                {
                    DByte tweakedPriv32[32], xonly32[32];
                    if (DBtcTx::DeriveTaprootOutputKey(priv32, tweakedPriv32, xonly32))
                    {
                        n.btcTaprootAddress = DBtcAddress::ToBech32mP2TR(xonly32, false);
                    }
                    DSecureZero(tweakedPriv32, sizeof(tweakedPriv32));
                    DSecureZero(xonly32, sizeof(xonly32));
                }
                DSecureZero(priv32, sizeof(priv32));
                kHex.Zero();
                kHex.Empty();
            }
        }
        else if (secret.GetDataLength() <= 512)
        {
            PopulateDerivedAddresses(n, sp, "", NULL);
        }
    }

    // 提供了密钥时必须先成功写入系统加密凭据库，否则绝不把公开收款地址写入 wallets.json，防止无密钥死钱包导致资产永久丢失。
    DStringA prevSecret;
    DBool hadPrevSecret = false;
    const DStringA secPath = _SecretPathOf(n.id);
    if (secret.GetDataLength() > 0)
    {
        if (g_vaultLockEnabled && g_sessionPassphrase.IsEmpty())
        {
            return DStringA();
        }
        DStringA toStore = secret;
        if (g_vaultLockEnabled && !DWeb3Pqc::IsLocalLockedBlob(secret.GetStr()))
        {
            DWeb3LocalLockOpts lockOpts;
            DStringA wrapped;
            if (!DWeb3Pqc::LockLocalSecret(secret, g_sessionPassphrase.GetStr(), lockOpts, wrapped, NULL))
            {
                return DStringA();
            }
            toStore = wrapped;
            wrapped.Zero();
            wrapped.Empty();
        }
        if (!added)
        {
            hadPrevSecret = DSecretStore::Load(secPath.GetStr(), prevSecret) && prevSecret.GetDataLength() > 0;
        }
        const DBool savedSec = DSecretStore::Save(secPath.GetStr(), toStore.GetStr());
        toStore.Zero();
        toStore.Empty();
        if (!savedSec)
        {
            prevSecret.Zero();
            prevSecret.Empty();
            return DStringA();
        }
    }

    WBWallet previous;
    if (!added)
        previous = g_wallets[at];
    else
        at = g_n++;

    g_wallets[at] = n;
    if (!_Save())
    {
        if (added)
        {
            --g_n;
            g_wallets[at] = WBWallet();
            if (secret.GetDataLength() > 0) DSecretStore::Erase(secPath.GetStr());
        }
        else
        {
            g_wallets[at] = previous;
            if (secret.GetDataLength() > 0)
            {
                if (hadPrevSecret)
                    DSecretStore::Save(secPath.GetStr(), prevSecret.GetStr());
                else
                    DSecretStore::Erase(secPath.GetStr());
            }
        }
        prevSecret.Zero();
        prevSecret.Empty();
        return DStringA();
    }
    prevSecret.Zero();
    prevSecret.Empty();

    if (secret.GetDataLength() > 0)
    {
        if (outSecretStored) *outSecretStored = true;
    }
    else if (outSecretStored)
    {
        DStringA tmp;
        *outSecretStored = DSecretStore::Load(secPath.GetStr(), tmp) && tmp.GetDataLength() > 0;
        tmp.Zero();
        tmp.Empty();
    }
    return n.id;
}

DBool WBStore::Remove(const DStringA& id)
{
    if (!_IsSafeWalletId(id.GetStr())) return false;
    DMutexLockGuard g(g_lk);
    Init();
    if (g_vaultLockEnabled && g_sessionPassphrase.IsEmpty()) return false;
    for (DInt32 i = 0; i < g_n; i++)
    {
        if (!(g_wallets[i].id == id)) continue;
        WBWallet previous = g_wallets[i];
        for (DInt32 j = i; j + 1 < g_n; j++)
            g_wallets[j] = g_wallets[j + 1];
        --g_n;
        if (!_Save())
        {
            for (DInt32 j = g_n; j > i; --j)
                g_wallets[j] = g_wallets[j - 1];
            g_wallets[i] = previous;
            ++g_n;
            return false;
        }
        DSecretStore::Erase(_SecretPathOf(id).GetStr());
        // Best-effort cleanup of cached scan/balance privacy metadata for the removed wallet
        {
            static const char* kChains[5] = { "btc", "btc-testnet", "btc-testnet4", "btc-signet", "btc-regtest" };
            static const char* kKinds[5] = { "", "_p2wpkh", "_p2tr", "_p2sh", "_p2pkh" };
            DStringA baseDir = DPath::Join(DPath::GetAppDataDir(), _EffectiveDataDir());
            for (DInt32 c = 0; c < 5; ++c)
            {
                DStringA bhName("balhist_");
                bhName.Append(id);
                bhName.Append("_");
                bhName.Append(kChains[c]);
                bhName.Append(".json");
                DFileMgr::DelFile(DPath::Join(baseDir, bhName).GetStr());
                for (DInt32 k = 0; k < 5; ++k)
                {
                    DStringA scName("scan_");
                    scName.Append(id);
                    scName.Append("_");
                    scName.Append(kChains[c]);
                    scName.Append(kKinds[k]);
                    scName.Append(".json");
                    DFileMgr::DelFile(DPath::Join(baseDir, scName).GetStr());
                }
            }
        }
        g_wallets[g_n] = WBWallet();
        return true;
    }
    return false;
}

DBool WBStore::Clear()
{
    DMutexLockGuard g(g_lk);
    Init();
    DStringA ids[kMaxWallets];
    for (DInt32 i = 0; i < g_n; i++)
        ids[i] = g_wallets[i].id;
    DStringA rpcKeys[kMaxRpcChains];
    for (DInt32 i = 0; i < g_rpcChainN; i++)
        rpcKeys[i] = g_rpcChains[i];
    DInt32 oldN = g_n;
    DInt32 oldCN = g_contactN;
    DInt32 oldTN = g_txRecordN;
    DInt32 oldRN = g_rpcChainN;
    DInt32 oldFN = g_frozenUtxoN;
    DInt32 oldLN = g_labelN;
    DBool oldLock = g_vaultLockEnabled;
    DStringA oldLockCheck = g_vaultLockCheck;
    DBool oldAirGap = g_airGapMode;
    g_n = 0;
    g_contactN = 0;
    g_txRecordN = 0;
    g_rpcChainN = 0;
    g_frozenUtxoN = 0;
    g_labelN = 0;
    ClearAllMnemonicDrafts();
    g_vaultLockEnabled = false;
    g_vaultLockCheck = DStringA();
    g_airGapMode = false;
    if (!_Save())
    {
        g_n = oldN;
        g_contactN = oldCN;
        g_txRecordN = oldTN;
        g_rpcChainN = oldRN;
        g_frozenUtxoN = oldFN;
        g_labelN = oldLN;
        g_vaultLockEnabled = oldLock;
        g_vaultLockCheck = oldLockCheck;
        g_airGapMode = oldAirGap;
        return false;
    }
    g_sessionPassphrase.Zero();
    g_sessionPassphrase.Empty();
    for (DInt32 i = 0; i < oldN; i++)
    {
        if (_IsSafeWalletId(ids[i].GetStr())) DSecretStore::Erase(_SecretPathOf(ids[i]).GetStr());
        g_wallets[i] = WBWallet();
    }
    for (DInt32 i = 0; i < oldRN; i++)
    {
        if (_IsSafeWalletId(rpcKeys[i].GetStr()))
        {
            DStringA secId("rpc_");
            secId.Append(rpcKeys[i]);
            DSecretStore::Erase(_SecretPathOf(secId).GetStr());
        }
        g_rpcChains[i] = DStringA();
    }
    DSecretStore::Erase(_SecretPathOf(DStringA("proxy_url")).GetStr());
    DWeb3Engine::SetDefaultProxy("");
    for (DInt32 i = 0; i < oldCN; i++)
        g_contacts[i] = WBContact();
    for (DInt32 i = 0; i < oldTN; i++)
        g_txRecords[i] = WBTxRecord();
    for (DInt32 i = 0; i < oldFN; i++)
        g_frozenUtxos[i] = WBFrozenUtxo();
    for (DInt32 i = 0; i < oldLN; i++)
        g_labels[i] = DBtcBip329Record();
    return true;
}

DVoid WBStore::Reload()
{
    DMutexLockGuard g(g_lk);
    g_inited = false;
    g_n = 0;
    g_contactN = 0;
    g_txRecordN = 0;
    g_rpcChainN = 0;
    g_frozenUtxoN = 0;
    g_labelN = 0;
    ClearAllMnemonicDrafts();
    for (DInt32 i = 0; i < kMaxWallets; i++)
        g_wallets[i] = WBWallet();
    for (DInt32 i = 0; i < kMaxContacts; i++)
        g_contacts[i] = WBContact();
    for (DInt32 i = 0; i < kMaxTxRecords; i++)
        g_txRecords[i] = WBTxRecord();
    for (DInt32 i = 0; i < kMaxRpcChains; i++)
        g_rpcChains[i] = DStringA();
    for (DInt32 i = 0; i < kMaxFrozenUtxos; i++)
        g_frozenUtxos[i] = WBFrozenUtxo();
    for (DInt32 i = 0; i < kMaxBip329Labels; i++)
        g_labels[i] = DBtcBip329Record();
    g_cfg.Clear();
    g_langTag = "auto";
    g_airGapMode = false;
    g_vaultLockEnabled = false;
    g_vaultLockCheck = DStringA();
    g_sessionPassphrase.Zero();
    g_sessionPassphrase.Empty();
    g_writable = true;
    DWeb3Engine::SetDefaultProxy("");
    Init();
}

DInt32 WBStore::ContactCount()
{
    DMutexLockGuard g(g_lk);
    Init();
    return g_contactN;
}

DBool WBStore::GetContact(DInt32 index, WBContact* out)
{
    DMutexLockGuard g(g_lk);
    Init();
    if (!out || index < 0 || index >= g_contactN) return false;
    *out = g_contacts[index];
    return true;
}

DStringA WBStore::UpsertContact(const WBContact& c)
{
    DMutexLockGuard g(g_lk);
    Init();
    WBContact n = c;
    if (n.name.GetDataLength() == 0 || n.address.GetDataLength() == 0) return DStringA();
    if (n.id.GetDataLength() == 0)
    {
        DByte rnd[4] = { 0, 0, 0, 0 };
        DBaseAPI::SecureRandom(rnd, 4);
        DChar buf[64];
        DStdLib::snprintf(buf, (DInt32)sizeof(buf), "c%llu%02x%02x%02x%02x",
                          (unsigned long long)DTime::GetUnixTimeStamp64(), rnd[0], rnd[1], rnd[2], rnd[3]);
        n.id = buf;
    }
    else if (!_IsSafeWalletId(n.id.GetStr()))
    {
        return DStringA();
    }
    DInt32 at = -1;
    for (DInt32 i = 0; i < g_contactN; i++)
        if (g_contacts[i].id == n.id)
        {
            at = i;
            break;
        }
    WBContact prev;
    DBool isNew = (at < 0);
    if (isNew)
    {
        if (g_contactN >= kMaxContacts) return DStringA();
        at = g_contactN++;
    }
    else
    {
        prev = g_contacts[at];
    }
    g_contacts[at] = n;
    if (!_Save())
    {
        if (isNew)
        {
            --g_contactN;
            g_contacts[g_contactN] = WBContact();
        }
        else
        {
            g_contacts[at] = prev;
        }
        return DStringA();
    }
    return n.id;
}

DBool WBStore::RemoveContact(const DStringA& id)
{
    if (!_IsSafeWalletId(id.GetStr())) return false;
    DMutexLockGuard g(g_lk);
    Init();
    for (DInt32 i = 0; i < g_contactN; i++)
    {
        if (!(g_contacts[i].id == id)) continue;
        WBContact removed = g_contacts[i];
        for (DInt32 j = i; j + 1 < g_contactN; j++)
            g_contacts[j] = g_contacts[j + 1];
        --g_contactN;
        g_contacts[g_contactN] = WBContact();
        if (!_Save())
        {
            for (DInt32 j = g_contactN; j > i; j--)
                g_contacts[j] = g_contacts[j - 1];
            g_contacts[i] = removed;
            ++g_contactN;
            return false;
        }
        return true;
    }
    return false;
}

DInt32 WBStore::TxRecordCount()
{
    DMutexLockGuard g(g_lk);
    Init();
    return g_txRecordN;
}

DBool WBStore::GetTxRecord(DInt32 index, WBTxRecord* out)
{
    DMutexLockGuard g(g_lk);
    Init();
    if (!out || index < 0 || index >= g_txRecordN) return false;
    *out = g_txRecords[index];
    return true;
}

DBool WBStore::AddOrUpdateTxRecord(const WBTxRecord& r)
{
    if (r.txid.GetDataLength() == 0) return false;
    DMutexLockGuard g(g_lk);
    Init();
    WBTxRecord n = r;
    if (n.timestampSec <= 0) n.timestampSec = (DInt64)DTime::GetUnixTimeStamp64();
    for (DInt32 i = 0; i < g_txRecordN; i++)
    {
        if (g_txRecords[i].txid == n.txid)
        {
            WBTxRecord prev = g_txRecords[i];
            if (n.chain.GetDataLength() > 0) g_txRecords[i].chain = n.chain;
            if (n.fromAddress.GetDataLength() > 0) g_txRecords[i].fromAddress = n.fromAddress;
            if (n.toAddress.GetDataLength() > 0) g_txRecords[i].toAddress = n.toAddress;
            if (n.amount.GetDataLength() > 0) g_txRecords[i].amount = n.amount;
            if (n.symbol.GetDataLength() > 0) g_txRecords[i].symbol = n.symbol;
            if (n.status.GetDataLength() > 0) g_txRecords[i].status = n.status;
            if (n.rawHex.GetDataLength() > 0) g_txRecords[i].rawHex = n.rawHex;
            if (!_Save())
            {
                g_txRecords[i] = prev;
                return false;
            }
            return true;
        }
    }
    // 新记录头插到最前面, 超出上限则丢弃最旧一条
    WBTxRecord evicted;
    DBool hadEvicted = (g_txRecordN >= kMaxTxRecords);
    if (hadEvicted) evicted = g_txRecords[kMaxTxRecords - 1];
    DInt32 prevN = g_txRecordN;
    DInt32 newCount = g_txRecordN < kMaxTxRecords ? (g_txRecordN + 1) : kMaxTxRecords;
    for (DInt32 i = newCount - 1; i > 0; --i)
        g_txRecords[i] = g_txRecords[i - 1];
    g_txRecords[0] = n;
    g_txRecordN = newCount;
    if (!_Save())
    {
        for (DInt32 i = 0; i + 1 < newCount; ++i)
            g_txRecords[i] = g_txRecords[i + 1];
        if (hadEvicted)
            g_txRecords[kMaxTxRecords - 1] = evicted;
        else
            g_txRecords[prevN] = WBTxRecord();
        g_txRecordN = prevN;
        return false;
    }
    return true;
}

DBool WBStore::ClearTxRecords()
{
    DMutexLockGuard g(g_lk);
    Init();
    DInt32 prevN = g_txRecordN;
    g_txRecordN = 0;
    if (!_Save())
    {
        g_txRecordN = prevN;
        return false;
    }
    for (DInt32 i = 0; i < prevN; i++)
        g_txRecords[i] = WBTxRecord();
    return true;
}

DStringA WBStore::GetCustomRpc(DCStr chainKey)
{
    if (!_IsSafeWalletId(chainKey)) return DStringA();
    DMutexLockGuard g(g_lk);
    Init();
    DStringA secId("rpc_");
    secId.Append(chainKey);
    const DStringA secPath = _SecretPathOf(secId);
    DStringA val;
    if (DSecretStore::Load(secPath.GetStr(), val) && val.GetDataLength() > 0)
    {
        return val;
    }
    // 兼容旧版明文迁移: 若旧 wallets.json 中曾存有 rpc_<chain>, 尝试迁入加密凭据库并抹除明文
    DStringA legacy = g_cfg.GetStr(secId.GetStr(), "");
    if (legacy.GetDataLength() > 0)
    {
        if (DSecretStore::Save(secPath.GetStr(), legacy.GetStr()))
        {
            DBool tracked = false;
            for (DInt32 i = 0; i < g_rpcChainN; ++i)
            {
                if (g_rpcChains[i] == chainKey)
                {
                    tracked = true;
                    break;
                }
            }
            if (!tracked && g_rpcChainN < kMaxRpcChains)
            {
                g_rpcChains[g_rpcChainN++] = DStringA(chainKey);
            }
            g_cfg.Remove(secId.GetStr());
            _Save();
        }
        return legacy;
    }
    return DStringA();
}

DBool WBStore::SetCustomRpc(DCStr chainKey, DCStr rpcUrl)
{
    if (!_IsSafeWalletId(chainKey)) return false;
    DMutexLockGuard g(g_lk);
    Init();
    if (!g_writable) return false;
    if (g_vaultLockEnabled && g_sessionPassphrase.IsEmpty()) return false;

    DStringA trimmed(rpcUrl ? rpcUrl : "");
    trimmed.Trim();

    DStringA secId("rpc_");
    secId.Append(chainKey);
    const DStringA secPath = _SystemSecretPathOf(secId);

    if (trimmed.IsEmpty())
    {
        DInt32 foundAt = -1;
        for (DInt32 i = 0; i < g_rpcChainN; ++i)
        {
            if (g_rpcChains[i] == chainKey)
            {
                foundAt = i;
                break;
            }
        }
        if (foundAt >= 0)
        {
            for (DInt32 j = foundAt; j + 1 < g_rpcChainN; ++j)
                g_rpcChains[j] = g_rpcChains[j + 1];
            --g_rpcChainN;
            g_rpcChains[g_rpcChainN] = DStringA();
        }
        if (g_cfg.Has(secId.GetStr()))
        {
            g_cfg.Remove(secId.GetStr());
        }
        if (!_Save())
        {
            if (foundAt >= 0 && g_rpcChainN < kMaxRpcChains)
            {
                for (DInt32 j = g_rpcChainN; j > foundAt; --j)
                    g_rpcChains[j] = g_rpcChains[j - 1];
                g_rpcChains[foundAt] = DStringA(chainKey);
                ++g_rpcChainN;
            }
            return false;
        }
        DSecretStore::Erase(secPath.GetStr());
        return true;
    }

    DInt32 existingAt = -1;
    for (DInt32 i = 0; i < g_rpcChainN; ++i)
    {
        if (g_rpcChains[i] == chainKey)
        {
            existingAt = i;
            break;
        }
    }
    if (existingAt < 0 && g_rpcChainN >= kMaxRpcChains)
    {
        trimmed.Zero();
        trimmed.Empty();
        return false;
    }

    DStringA prevVal;
    const DBool hadPrev = DSecretStore::Load(secPath.GetStr(), prevVal) && prevVal.GetDataLength() > 0;
    if (!DSecretStore::Save(secPath.GetStr(), trimmed.GetStr()))
    {
        prevVal.Zero();
        prevVal.Empty();
        trimmed.Zero();
        trimmed.Empty();
        return false;
    }
    trimmed.Zero();
    trimmed.Empty();

    if (existingAt < 0)
    {
        g_rpcChains[g_rpcChainN++] = DStringA(chainKey);
    }
    if (g_cfg.Has(secId.GetStr()))
    {
        g_cfg.Remove(secId.GetStr());
    }
    if (!_Save())
    {
        if (existingAt < 0)
        {
            --g_rpcChainN;
            g_rpcChains[g_rpcChainN] = DStringA();
        }
        if (hadPrev)
            DSecretStore::Save(secPath.GetStr(), prevVal.GetStr());
        else
            DSecretStore::Erase(secPath.GetStr());
        prevVal.Zero();
        prevVal.Empty();
        return false;
    }
    prevVal.Zero();
    prevVal.Empty();
    return true;
}

DStringA WBStore::RedactRpcUrl(DCStr rawUrl)
{
    if (!rawUrl || !rawUrl[0]) return DStringA();
    DCStr p = rawUrl;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
        ++p;
    if (*p == 0) return DStringA();

    DInt32 schemeLen = 0;
    DCStr canonScheme = NULL;
    if ((p[0] == 'h' || p[0] == 'H') && (p[1] == 't' || p[1] == 'T') && (p[2] == 't' || p[2] == 'T') &&
        (p[3] == 'p' || p[3] == 'P'))
    {
        if ((p[4] == 's' || p[4] == 'S') && p[5] == ':' && p[6] == '/' && p[7] == '/')
        {
            schemeLen = 8;
            canonScheme = "https://";
        }
        else if (p[4] == ':' && p[5] == '/' && p[6] == '/')
        {
            schemeLen = 7;
            canonScheme = "http://";
        }
    }
    auto hasPrefixNoCase = [](DCStr s, DCStr pfx) -> DBool
    {
        for (; *pfx != 0; ++s, ++pfx)
        {
            char a = *s;
            char b = *pfx;
            if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
            if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
            if (a != b) return false;
        }
        return true;
    };
    if (schemeLen == 0)
    {
        if (hasPrefixNoCase(p, "ssl://"))
        {
            schemeLen = 6;
            canonScheme = "ssl://";
        }
        else if (hasPrefixNoCase(p, "electrum+ssl://"))
        {
            schemeLen = 15;
            canonScheme = "ssl://";
        }
        else if (hasPrefixNoCase(p, "tcp://"))
        {
            schemeLen = 6;
            canonScheme = "tcp://";
        }
        else if (hasPrefixNoCase(p, "electrum://"))
        {
            schemeLen = 11;
            canonScheme = "tcp://";
        }
        else if (hasPrefixNoCase(p, "bitcoincore://"))
        {
            schemeLen = 14;
            canonScheme = "bitcoincore://";
        }
        else if (hasPrefixNoCase(p, "core+https://"))
        {
            schemeLen = 13;
            canonScheme = "core+https://";
        }
    }
    if (schemeLen == 0 || canonScheme == NULL)
    {
        return DStringA("<redacted-url>");
    }

    DCStr authStart = p + schemeLen;
    DCStr authEnd = authStart;
    while (*authEnd != 0 && *authEnd != '/' && *authEnd != '?' && *authEnd != '#' && *authEnd != ' ' &&
           *authEnd != '\t' && *authEnd != '\r' && *authEnd != '\n')
    {
        ++authEnd;
    }
    DCStr hostStart = authStart;
    for (DCStr q = authStart; q < authEnd; ++q)
    {
        if (*q == '@') hostStart = q + 1;
    }
    if (hostStart >= authEnd)
    {
        return DStringA("<redacted-url>");
    }

    DStringA out(canonScheme);
    out.Append(hostStart, (DInt32)(authEnd - hostStart));
    DCStr tail = authEnd;
    while (*tail == ' ' || *tail == '\t' || *tail == '\r' || *tail == '\n')
        ++tail;
    if (*tail == 0 ||
        (*tail == '/' && (tail[1] == 0 || tail[1] == ' ' || tail[1] == '\t' || tail[1] == '\r' || tail[1] == '\n')))
    {
        return out;
    }
    out.Append("/<redacted>");
    return out;
}

static DBool _MatchPrefixCI(DCStr s, DCStr prefix, DInt32& outLen)
{
    outLen = 0;
    if (!s || !prefix) return false;
    DInt32 i = 0;
    while (prefix[i] != 0)
    {
        DChar a = s[i];
        DChar b = prefix[i];
        if (a == 0) return false;
        if (a >= 'A' && a <= 'Z') a = (DChar)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = (DChar)(b - 'A' + 'a');
        if (a != b) return false;
        ++i;
    }
    outLen = i;
    return true;
}

DStringA WBStore::GetProxyUrl()
{
    Init();
    return DWeb3Engine::GetDefaultProxy();
}

DBool WBStore::SetProxyUrl(DCStr proxyUrl, DStringA* errOut)
{
    if (errOut) *errOut = DStringA();
    DMutexLockGuard g(g_lk);
    Init();
    if (!g_writable)
    {
        if (errOut) *errOut = "Configuration directory is not writable";
        return false;
    }
    if (g_vaultLockEnabled && g_sessionPassphrase.IsEmpty())
    {
        if (errOut) *errOut = "Local vault is locked; unlock before changing proxy configuration";
        return false;
    }

    DStringA trimmed(proxyUrl ? proxyUrl : "");
    trimmed.Trim();
    if (!trimmed.IsEmpty() && !DWeb3Engine::ValidateProxyUrl(trimmed.GetStr(), errOut))
    {
        trimmed.Zero();
        trimmed.Empty();
        return false;
    }

    const DStringA secPath = _SystemSecretPathOf(DStringA("proxy_url"));
    if (trimmed.IsEmpty())
    {
        DSecretStore::Erase(secPath.GetStr());
        DWeb3Engine::SetDefaultProxy("");
        return true;
    }

    if (!DSecretStore::Save(secPath.GetStr(), trimmed.GetStr()))
    {
        trimmed.Zero();
        trimmed.Empty();
        if (errOut) *errOut = "Failed to securely save proxy configuration to the system credential store";
        return false;
    }
    DWeb3Engine::SetDefaultProxy(trimmed.GetStr());
    trimmed.Zero();
    trimmed.Empty();
    return true;
}

DStringA WBStore::RedactProxyUrl(DCStr rawUrl)
{
    if (!rawUrl || !rawUrl[0]) return DStringA();
    DCStr p = rawUrl;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
        ++p;
    if (*p == 0) return DStringA();

    DInt32 schemeLen = 0;
    DCStr canonScheme = NULL;
    if (_MatchPrefixCI(p, "http://", schemeLen))
        canonScheme = "http://";
    else if (_MatchPrefixCI(p, "socks5h://", schemeLen))
        canonScheme = "socks5h://";
    else if (_MatchPrefixCI(p, "socks5://", schemeLen))
        canonScheme = "socks5://";
    else if (_MatchPrefixCI(p, "socks4a://", schemeLen))
        canonScheme = "socks4a://";
    else if (_MatchPrefixCI(p, "socks4://", schemeLen))
        canonScheme = "socks4://";

    if (schemeLen == 0 || canonScheme == NULL)
    {
        return DStringA("<redacted-proxy>");
    }

    DCStr authStart = p + schemeLen;
    DCStr authEnd = authStart;
    while (*authEnd != 0 && *authEnd != '/' && *authEnd != '?' && *authEnd != '#' && *authEnd != ' ' &&
           *authEnd != '\t' && *authEnd != '\r' && *authEnd != '\n')
    {
        ++authEnd;
    }
    DCStr lastAt = NULL;
    for (DCStr q = authStart; q < authEnd; ++q)
    {
        if (*q == '@') lastAt = q;
    }
    DStringA out(canonScheme);
    if (lastAt != NULL)
    {
        DCStr hostStart = lastAt + 1;
        if (hostStart >= authEnd) return DStringA("<redacted-proxy>");
        out.Append("***@");
        out.Append(hostStart, (DInt32)(authEnd - hostStart));
    }
    else
    {
        if (authStart >= authEnd) return DStringA("<redacted-proxy>");
        out.Append(authStart, (DInt32)(authEnd - authStart));
    }
    return out;
}


DStringA WBStore::LangTag()
{
    DMutexLockGuard g(g_lk);
    Init();
    return g_langTag.IsEmpty() ? DStringA("auto") : g_langTag;
}

DBool WBStore::SetLangTag(DCStr tag)
{
    DMutexLockGuard g(g_lk);
    Init();
    DStringA prev = g_langTag;
    g_langTag = DStringA(tag ? tag : "auto");
    if (!_Save())
    {
        g_langTag = prev;
        return false;
    }
    return true;
}

DInt32 WBStore::FrozenUtxoCount()
{
    DMutexLockGuard g(g_lk);
    Init();
    return g_frozenUtxoN;
}

DBool WBStore::GetFrozenUtxo(DInt32 index, WBFrozenUtxo* out)
{
    DMutexLockGuard g(g_lk);
    Init();
    if (!out || index < 0 || index >= g_frozenUtxoN) return false;
    *out = g_frozenUtxos[index];
    return true;
}

DBool WBStore::IsUtxoFrozen(DCStr outpoint)
{
    if (!outpoint || !outpoint[0]) return false;
    DMutexLockGuard g(g_lk);
    Init();
    for (DInt32 i = 0; i < g_frozenUtxoN; ++i)
    {
        if (DStdLib::stricmp(g_frozenUtxos[i].outpoint.GetStr(), outpoint) == 0) return true;
    }
    return false;
}

DBool WBStore::SetUtxoFrozen(DCStr outpoint, DBool frozen, DCStr reason)
{
    if (!outpoint || !outpoint[0]) return false;
    DMutexLockGuard g(g_lk);
    Init();
    if (!frozen && g_vaultLockEnabled && g_sessionPassphrase.IsEmpty()) return false;
    DInt32 at = -1;
    for (DInt32 i = 0; i < g_frozenUtxoN; ++i)
    {
        if (DStdLib::stricmp(g_frozenUtxos[i].outpoint.GetStr(), outpoint) == 0)
        {
            at = i;
            break;
        }
    }
    if (frozen)
    {
        if (at >= 0)
        {
            const DStringA prevReason = g_frozenUtxos[at].reason;
            g_frozenUtxos[at].reason = reason ? reason : "";
            if (!_Save())
            {
                g_frozenUtxos[at].reason = prevReason;
                return false;
            }
            return true;
        }
        if (g_frozenUtxoN >= kMaxFrozenUtxos) return false;
        g_frozenUtxos[g_frozenUtxoN].outpoint = outpoint;
        g_frozenUtxos[g_frozenUtxoN].reason = (reason && reason[0]) ? reason : "Manual freeze protection";
        ++g_frozenUtxoN;
        if (!_Save())
        {
            --g_frozenUtxoN;
            g_frozenUtxos[g_frozenUtxoN] = WBFrozenUtxo();
            return false;
        }
        return true;
    }
    else
    {
        if (at < 0) return true;
        WBFrozenUtxo removed = g_frozenUtxos[at];
        for (DInt32 j = at; j + 1 < g_frozenUtxoN; ++j)
            g_frozenUtxos[j] = g_frozenUtxos[j + 1];
        --g_frozenUtxoN;
        g_frozenUtxos[g_frozenUtxoN] = WBFrozenUtxo();
        if (!_Save())
        {
            for (DInt32 j = g_frozenUtxoN; j > at; --j)
                g_frozenUtxos[j] = g_frozenUtxos[j - 1];
            g_frozenUtxos[at] = removed;
            ++g_frozenUtxoN;
            return false;
        }
        return true;
    }
}


DInt32 WBStore::LabelCount()
{
    DMutexLockGuard g(g_lk);
    Init();
    return g_labelN;
}

DBool WBStore::GetLabel(DInt32 index, DBtcBip329Record* out)
{
    DMutexLockGuard g(g_lk);
    Init();
    if (!out || index < 0 || index >= g_labelN) return false;
    *out = g_labels[index];
    return true;
}

DStringA WBStore::GetLabelByRef(DCStr type, DCStr ref)
{
    if (!type || !type[0] || !ref || !ref[0]) return DStringA();
    DMutexLockGuard g(g_lk);
    Init();
    for (DInt32 i = 0; i < g_labelN; ++i)
    {
        if (g_labels[i].type == type && DStdLib::stricmp(g_labels[i].ref.GetStr(), ref) == 0) return g_labels[i].label;
    }
    return DStringA();
}

DBool WBStore::SetLabel(DCStr type, DCStr ref, DCStr label)
{
    if (!type || !type[0] || !ref || !ref[0]) return false;
    DStringA t(type);
    if (t != "tx" && t != "addr" && t != "pubkey" && t != "input" && t != "output" && t != "xpub") return false;

    DMutexLockGuard g(g_lk);
    Init();
    DStringA val(label ? label : "");
    val.Trim();

    DInt32 at = -1;
    for (DInt32 i = 0; i < g_labelN; ++i)
    {
        if (g_labels[i].type == t && DStdLib::stricmp(g_labels[i].ref.GetStr(), ref) == 0)
        {
            at = i;
            break;
        }
    }

    if (val.IsEmpty())
    {
        if (at < 0) return true;
        DBtcBip329Record removed = g_labels[at];
        for (DInt32 j = at; j + 1 < g_labelN; ++j)
            g_labels[j] = g_labels[j + 1];
        --g_labelN;
        g_labels[g_labelN] = DBtcBip329Record();
        if (!_Save())
        {
            for (DInt32 j = g_labelN; j > at; --j)
                g_labels[j] = g_labels[j - 1];
            g_labels[at] = removed;
            ++g_labelN;
            return false;
        }
        return true;
    }

    if (at >= 0)
    {
        DStringA prev = g_labels[at].label;
        g_labels[at].label = val;
        if (!_Save())
        {
            g_labels[at].label = prev;
            return false;
        }
        return true;
    }
    if (g_labelN >= kMaxBip329Labels) return false;
    g_labels[g_labelN].type = t;
    g_labels[g_labelN].ref = ref;
    g_labels[g_labelN].label = val;
    ++g_labelN;
    if (!_Save())
    {
        --g_labelN;
        g_labels[g_labelN] = DBtcBip329Record();
        return false;
    }
    return true;
}

DStringA WBStore::ExportBip329Jsonl()
{
    DMutexLockGuard g(g_lk);
    Init();
    const DInt32 cap = kMaxBip329Labels + kMaxFrozenUtxos;
    DBtcBip329Record* all = ::new (DNewNothrow) DBtcBip329Record[cap];
    if (!all) return DStringA();
    DInt32 n = 0;
    for (DInt32 i = 0; i < g_labelN && n < cap; ++i)
    {
        all[n] = g_labels[i];
        if (all[n].type == "output")
        {
            for (DInt32 f = 0; f < g_frozenUtxoN; ++f)
            {
                if (DStdLib::stricmp(g_frozenUtxos[f].outpoint.GetStr(), all[n].ref.GetStr()) == 0)
                {
                    all[n].hasSpendable = true;
                    all[n].spendable = false;
                    break;
                }
            }
        }
        ++n;
    }
    // 补上仅被冻结但尚未单独打标的 UTXO (导出为 spendable:false 兼容 Sparrow)
    for (DInt32 f = 0; f < g_frozenUtxoN && n < cap; ++f)
    {
        DBool covered = false;
        for (DInt32 i = 0; i < g_labelN; ++i)
        {
            if (g_labels[i].type == "output" &&
                DStdLib::stricmp(g_labels[i].ref.GetStr(), g_frozenUtxos[f].outpoint.GetStr()) == 0)
            {
                covered = true;
                break;
            }
        }
        if (!covered)
        {
            all[n].type = "output";
            all[n].ref = g_frozenUtxos[f].outpoint;
            all[n].label = g_frozenUtxos[f].reason;
            all[n].hasSpendable = true;
            all[n].spendable = false;
            ++n;
        }
    }
    DStringA out = DBtcTools::ExportBip329Jsonl(all, n);
    delete[] all;
    return out;
}

DBool WBStore::ImportBip329Jsonl(DCStr jsonl, DInt32* outImportedCount, DStringA* errOut)
{
    if (outImportedCount) *outImportedCount = 0;
    DBtcBip329Record* parsed = ::new (DNewNothrow) DBtcBip329Record[kMaxBip329Labels];
    if (!parsed)
    {
        if (errOut) *errOut = "Out of memory";
        return false;
    }
    DInt32 cnt = 0;
    const DBool ok = DBtcTools::ParseBip329Jsonl(jsonl, parsed, kMaxBip329Labels, cnt, errOut);
    if (!ok)
    {
        delete[] parsed;
        return false;
    }
    DInt32 applied = 0;
    for (DInt32 i = 0; i < cnt; ++i)
    {
        if (!parsed[i].label.IsEmpty())
        {
            if (SetLabel(parsed[i].type.GetStr(), parsed[i].ref.GetStr(), parsed[i].label.GetStr())) ++applied;
        }
        if (parsed[i].type == "output" && parsed[i].hasSpendable)
        {
            SetUtxoFrozen(parsed[i].ref.GetStr(), !parsed[i].spendable,
                          parsed[i].label.IsEmpty() ? "Frozen via BIP-329 import" : parsed[i].label.GetStr());
            if (parsed[i].label.IsEmpty()) ++applied;
        }
    }
    delete[] parsed;
    if (outImportedCount) *outImportedCount = applied;
    return true;
}

// ============================================================================
// 借鉴比太钱包：Air-Gap 纯离线冷签模式、一键私钥体检、纸质备份盲测演练
// ============================================================================

DBool WBStore::IsAirGapMode()
{
    DMutexLockGuard g(g_lk);
    Init();
    return g_airGapMode;
}

DBool WBStore::SetAirGapMode(DBool enabled)
{
    DMutexLockGuard g(g_lk);
    Init();
    if (!enabled && g_vaultLockEnabled && g_sessionPassphrase.IsEmpty()) return false;
    const DBool old = g_airGapMode;
    g_airGapMode = enabled;
    if (!_Save())
    {
        g_airGapMode = old;
        return false;
    }
    return true;
}

WBAirGapStatus WBStore::ProbeAirGapStatus()
{
    WBAirGapStatus st;
    st.airGapMode = IsAirGapMode();

    DNetInterface ifaces[32];
    const DInt32 n = DNetAPI::ListIPv4Interfaces(ifaces, 32);
    for (DInt32 i = 0; i < n; ++i)
    {
        const DUInt32 ip = ifaces[i].ip;  // network byte order: low byte is first octet
        const DByte b0 = (DByte)(ip & 0xFFu);
        const DByte b1 = (DByte)((ip >> 8) & 0xFFu);
        const DByte b2 = (DByte)((ip >> 16) & 0xFFu);
        const DByte b3 = (DByte)((ip >> 24) & 0xFFu);
        if (ip == 0u || b0 == 127u) continue;    // 0.0.0.0 / loopback
        if (b0 == 169u && b1 == 254u) continue;  // APIPA link-local
        ++st.activeAdapterCount;
        if (st.activeAdapterCount <= 4)
        {
            if (!st.activeAdaptersSummary.IsEmpty()) st.activeAdaptersSummary.Append(", ");
            DChar ipStr[32];
            DStdLib::snprintf(ipStr, (DInt32)sizeof(ipStr), "%u.%u.%u.%u", (unsigned)b0, (unsigned)b1, (unsigned)b2,
                              (unsigned)b3);
            st.activeAdaptersSummary.Append(ipStr);
        }
    }
    st.networkOnline = (st.activeAdapterCount > 0);
    return st;
}


DBool WBStore::SaveWalletScanCacheJson(const DStringA& walletId, DCStr chainKey, const DStringA& cacheJson)
{
    if (cacheJson.GetDataLength() <= 0 || cacheJson.GetDataLength() > 512 * 1024) return false;
    DMutexLockGuard g(g_lk);
    Init();
    const DStringA rel = _SafeCacheRelName("scan", walletId.GetStr(), chainKey);
    if (rel.IsEmpty()) return false;
    DStringA dir = DPath::Join(DPath::GetAppDataDir(), _EffectiveDataDir());
    DFileMgr::MakeDir(dir.GetStr());
    DStringA full = DPath::Join(dir, rel);
    return LPStore::WriteTextAtomic(full.GetStr(), cacheJson);
}

DBool WBStore::LoadWalletScanCacheJson(const DStringA& walletId, DCStr chainKey, DStringA& outCacheJson)
{
    DMutexLockGuard g(g_lk);
    Init();
    const DStringA rel = _SafeCacheRelName("scan", walletId.GetStr(), chainKey);
    if (rel.IsEmpty()) return false;
    return _ReadDataDirFileSafe(rel.GetStr(), outCacheJson, 512 * 1024);
}

static DBtcNetwork _SpvNetFromChainKey(DCStr chainKey)
{
    if (!chainKey) return DBTC_NET_MAINNET;
    if (DStdLib::strcmp(chainKey, "btc-testnet") == 0) return DBTC_NET_TESTNET3;
    if (DStdLib::strcmp(chainKey, "btc-testnet4") == 0) return DBTC_NET_TESTNET4;
    if (DStdLib::strcmp(chainKey, "btc-signet") == 0) return DBTC_NET_SIGNET;
    if (DStdLib::strcmp(chainKey, "btc-regtest") == 0) return DBTC_NET_REGTEST;
    return DBTC_NET_MAINNET;
}

DBool WBStore::SaveSpvTipHeader(DCStr chainKey, DUInt64 height, DCStr header160Hex, DStringA* errOut)
{
    if (errOut) errOut->Empty();
    if (!_IsSafeWalletId(chainKey))
    {
        if (errOut) *errOut = "Invalid chain identifier";
        return false;
    }
    DBtcBlockHeaderInfo info;
    if (!DBtcSpv::VerifyHeaderHex(header160Hex, info, errOut, _SpvNetFromChainKey(chainKey))) return false;

    DStringA j("{\"height\":");
    DChar hBuf[32];
    DStdLib::snprintf(hBuf, (DInt32)sizeof(hBuf), "%llu", (unsigned long long)height);
    j.Append(hBuf);
    j.Append(",\"hash\":\"");
    j.Append(HAJson::Esc(info.blockHashHex));
    j.Append("\",\"headerHex\":\"");
    j.Append(HAJson::Esc(DStringA(header160Hex)));
    j.Append("\",\"timestamp\":");
    DStdLib::snprintf(hBuf, (DInt32)sizeof(hBuf), "%u", (unsigned)info.timestamp);
    j.Append(hBuf);
    j.Append("}");

    DMutexLockGuard g(g_lk);
    Init();
    DStringA rel("spv_tip_");
    rel.Append(chainKey);
    rel.Append(".json");
    DStringA dir = DPath::Join(DPath::GetAppDataDir(), _EffectiveDataDir());
    DFileMgr::MakeDir(dir.GetStr());
    return LPStore::WriteTextAtomic(DPath::Join(dir, rel).GetStr(), j);
}

DBool WBStore::LoadSpvTipHeader(DCStr chainKey, DUInt64& outHeight, DStringA& outHeader160Hex, DStringA* outHashHex)
{
    outHeight = 0;
    outHeader160Hex.Empty();
    if (outHashHex) outHashHex->Empty();
    if (!_IsSafeWalletId(chainKey)) return false;

    DMutexLockGuard g(g_lk);
    Init();
    DStringA rel("spv_tip_");
    rel.Append(chainKey);
    rel.Append(".json");
    DStringA txt;
    if (!_ReadDataDirFileSafe(rel.GetStr(), txt, 8192)) return false;

    DStringA hex = HAJson::Str(txt.GetStr(), "headerHex");
    DBtcBlockHeaderInfo info;
    if (!DBtcSpv::VerifyHeaderHex(hex.GetStr(), info, NULL, _SpvNetFromChainKey(chainKey))) return false;
    const DInt64 hRaw = HAJson::Int(txt.GetStr(), "height", -1);
    if (hRaw < 0) return false;
    outHeight = (DUInt64)hRaw;
    outHeader160Hex = hex;
    if (outHashHex) *outHashHex = info.blockHashHex;
    return true;
}


DBool WBStore::RecordWalletBalancePoint(const DStringA& walletId, DCStr chainKey, DUInt64 timestampSec,
                                        DUInt64 blockHeight, DUInt64 totalSats, DInt32 utxoCount, DCStr note)
{
    DMutexLockGuard g(g_lk);
    Init();
    const DStringA rel = _SafeCacheRelName("balhist", walletId.GetStr(), chainKey);
    if (rel.IsEmpty()) return false;

    const DUInt64 ts = (timestampSec > 0ULL) ? timestampSec : DTime::GetUnixTimeStamp64();
    DStringA existing;
    _ReadDataDirFileSafe(rel.GetStr(), existing, 256 * 1024);

    // 解析已有 JSON 数组条目 (最多保留最近 365 条时间轴采样点)
    struct _Pt
    {
        DUInt64 ts;
        DUInt64 h;
        DUInt64 sats;
        DInt32 utxos;
        DStringA note;
    };
    static const DInt32 kMaxPts = 365;
    _Pt* pts = ::new (DNewNothrow) _Pt[kMaxPts];
    if (!pts) return false;
    DInt32 cnt = 0;

    if (!existing.IsEmpty() && existing.GetStr()[0] == '[')
    {
        DJsonValue arr;
        DJson::InitValue(&arr);
        if (DJson::Parse(&arr, existing.GetStr()) == DJSON_PARSE_OK && DJson::Get_type(&arr) == DJSON_TYPE_ARRAY)
        {
            const DSizeT arrSz = DJson::Get_array_size(&arr);
            for (DSizeT ai = 0; ai < arrSz && cnt < kMaxPts; ++ai)
            {
                const DJsonValue* elem = DJson::Get_array_element(&arr, ai);
                if (!elem || DJson::Get_type(elem) != DJSON_TYPE_JSON) continue;
                const DJsonValue* vTs = DJson::Find_object_value(elem, "ts");
                const DJsonValue* vH = DJson::Find_object_value(elem, "height");
                const DJsonValue* vSats = DJson::Find_object_value(elem, "sats");
                const DJsonValue* vUtx = DJson::Find_object_value(elem, "utxos");
                const DJsonValue* vNote = DJson::Find_object_value(elem, "note");
                pts[cnt].ts = (vTs && DJson::Get_type(vTs) == DJSON_TYPE_NUMBER && DJson::Get_number(vTs) > 0.0)
                                  ? (DUInt64)DJson::Get_number(vTs)
                                  : 0ULL;
                pts[cnt].h = (vH && DJson::Get_type(vH) == DJSON_TYPE_NUMBER && DJson::Get_number(vH) >= 0.0)
                                 ? (DUInt64)DJson::Get_number(vH)
                                 : 0ULL;
                DUInt64 sv = 0;
                if (vSats && DJson::Get_type(vSats) == DJSON_TYPE_STRING)
                {
                    DCStr ss = DJson::Get_string(vSats);
                    const DSizeT slen = DJson::Get_string_length(vSats);
                    for (DSizeT k = 0; k < slen; ++k)
                    {
                        if (ss[k] >= '0' && ss[k] <= '9') sv = sv * 10ULL + (DUInt64)(ss[k] - '0');
                    }
                }
                pts[cnt].sats = sv;
                pts[cnt].utxos = (vUtx && DJson::Get_type(vUtx) == DJSON_TYPE_NUMBER) ? (DInt32)DJson::Get_number(vUtx) : 0;
                if (vNote && DJson::Get_type(vNote) == DJSON_TYPE_STRING)
                    pts[cnt].note = DStringA(DJson::Get_string(vNote), (DInt32)DJson::Get_string_length(vNote));
                if (pts[cnt].ts > 0ULL) ++cnt;
            }
        }
        DJson::FreeValue(&arr);
    }

    // 若与最新一条间隔 < 60 秒且余额未变则原地刷新时间戳，避免刷屏冗余
    if (cnt > 0 && pts[cnt - 1].sats == totalSats && ts >= pts[cnt - 1].ts && (ts - pts[cnt - 1].ts) < 60ULL)
    {
        pts[cnt - 1].ts = ts;
        if (blockHeight > 0ULL) pts[cnt - 1].h = blockHeight;
        pts[cnt - 1].utxos = utxoCount;
    }
    else
    {
        if (cnt >= kMaxPts)
        {
            for (DInt32 i = 1; i < kMaxPts; ++i)
                pts[i - 1] = pts[i];
            cnt = kMaxPts - 1;
        }
        pts[cnt].ts = ts;
        pts[cnt].h = blockHeight;
        pts[cnt].sats = totalSats;
        pts[cnt].utxos = utxoCount;
        pts[cnt].note = note ? note : "";
        ++cnt;
    }

    DStringA out("[");
    for (DInt32 i = 0; i < cnt; ++i)
    {
        if (i > 0) out.Append(",");
        DChar row[160];
        DStdLib::snprintf(row, (DInt32)sizeof(row),
                          "{\"ts\":%llu,\"height\":%llu,\"sats\":\"%llu\",\"utxos\":%d,\"note\":\"",
                          (unsigned long long)pts[i].ts, (unsigned long long)pts[i].h, (unsigned long long)pts[i].sats,
                          (int)pts[i].utxos);
        out.Append(row);
        out.Append(HAJson::Esc(pts[i].note));
        out.Append("\"}");
    }
    out.Append("]");
    delete[] pts;

    DStringA dir = DPath::Join(DPath::GetAppDataDir(), _EffectiveDataDir());
    DFileMgr::MakeDir(dir.GetStr());
    DStringA full = DPath::Join(dir, rel);
    return LPStore::WriteTextAtomic(full.GetStr(), out);
}

DBool WBStore::LoadWalletBalanceHistoryJson(const DStringA& walletId, DCStr chainKey, DStringA& outJsonArray)
{
    outJsonArray = "[]";
    DMutexLockGuard g(g_lk);
    Init();
    const DStringA rel = _SafeCacheRelName("balhist", walletId.GetStr(), chainKey);
    if (rel.IsEmpty()) return false;
    DStringA raw;
    if (!_ReadDataDirFileSafe(rel.GetStr(), raw, 256 * 1024) || raw.IsEmpty() || raw.GetStr()[0] != '[') return false;
    outJsonArray = raw;
    return true;
}

DStringA WBStore::TorDataDir()
{
    DMutexLockGuard g(g_lk);
    DStringA dir = DPath::Join(DPath::GetAppDataDir(), _EffectiveDataDir());
    return DPath::Join(dir, "tor_data");
}

DStringA WBStore::GetTorBinaryPath()
{
    DMutexLockGuard g(g_lk);
    Init();
    DStringA raw;
    if (!_ReadDataDirFileSafe("tor_bin_path.txt", raw, 2048)) return DStringA();
    raw.Trim();
    return raw;
}

DBool WBStore::SetTorBinaryPath(DCStr path)
{
    DMutexLockGuard g(g_lk);
    Init();
    DStringA p(path ? path : "");
    p.Trim();
    if (!p.IsEmpty())
    {
        if (p.StartsWith("\\\\") || p.StartsWith("//") || p.Find("://") >= 0 || p.Find("..") >= 0 ||
            p.GetDataLength() > 1024)
        {
            return false;
        }
    }
    DStringA dir = DPath::Join(DPath::GetAppDataDir(), _EffectiveDataDir());
    DFileMgr::MakeDir(dir.GetStr());
    DStringA full = DPath::Join(dir, "tor_bin_path.txt");
    return LPStore::WriteTextAtomic(full.GetStr(), p);
}

