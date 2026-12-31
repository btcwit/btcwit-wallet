//
//  WBBridgeCore.cpp -- Shared bridge utilities, wallets, contacts, tx history, RPC/proxy, clipboard & PQC vault RPCs
//
#include "shell/bridge/WBBridgeInternal.h"

namespace WBBridgeDetail
{

WBBridge::Host* g_host = NULL;
DAtomInt32 g_modalDialogBusy(0);
DAtomInt32 g_shuttingDown(0);

DBool _HexToBytesStrict(DCStr hex, DByte* out, DInt32 expectedBytes)
{
    if (out == NULL || expectedBytes <= 0) return false;
    DStdLib::memset(out, 0, (DSizeT)expectedBytes);
    if (hex == NULL) return false;
    while (*hex == ' ' || *hex == '\t' || *hex == '\r' || *hex == '\n')
        ++hex;
    if (hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) hex += 2;
    DInt32 hexLen = 0;
    while (hex[hexLen] != 0 && hex[hexLen] != ' ' && hex[hexLen] != '\t' && hex[hexLen] != '\r' && hex[hexLen] != '\n')
    {
        ++hexLen;
    }
    const DChar* tail = hex + hexLen;
    while (*tail == ' ' || *tail == '\t' || *tail == '\r' || *tail == '\n')
        ++tail;
    if (*tail != 0 || hexLen != expectedBytes * 2) return false;

    for (DInt32 i = 0; i < expectedBytes; ++i)
    {
        DChar h = hex[2 * i], l = hex[2 * i + 1];
        DInt32 hv = -1, lv = -1;
        if (h >= '0' && h <= '9')
            hv = h - '0';
        else if (h >= 'a' && h <= 'f')
            hv = h - 'a' + 10;
        else if (h >= 'A' && h <= 'F')
            hv = h - 'A' + 10;
        if (l >= '0' && l <= '9')
            lv = l - '0';
        else if (l >= 'a' && l <= 'f')
            lv = l - 'a' + 10;
        else if (l >= 'A' && l <= 'F')
            lv = l - 'A' + 10;
        if (hv < 0 || lv < 0)
        {
            DStdLib::memset(out, 0, (DSizeT)expectedBytes);
            return false;
        }
        out[i] = (DByte)((hv << 4) | lv);
    }
    return true;
}

// 零 double 精度的顶层 JSON 字段原始提取器: 同时兼容十进制字符串 ("1000000000000000000") 与无引号整数 token,
// 杜绝 53-bit IEEE-754 尾数截断以及 >= 2^63 强转 DInt64 触发的未定义行为。
static DCStr _SkipJsonString(DCStr p)
{
    if (*p != '"') return p;
    ++p;
    while (*p != 0)
    {
        if (*p == '\\')
        {
            ++p;
            if (*p != 0) ++p;
            continue;
        }
        if (*p == '"') return p + 1;
        ++p;
    }
    return p;
}

static DCStr _SkipJsonValue(DCStr p)
{
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
        ++p;
    if (*p == '"') return _SkipJsonString(p);
    if (*p == '{' || *p == '[')
    {
        const DChar openCh = *p;
        const DChar closeCh = (openCh == '{') ? '}' : ']';
        DInt32 depth = 1;
        ++p;
        while (*p != 0 && depth > 0)
        {
            if (*p == '"')
            {
                p = _SkipJsonString(p);
                continue;
            }
            if (*p == openCh)
                ++depth;
            else if (*p == closeCh)
                --depth;
            ++p;
        }
        return p;
    }
    while (*p != 0 && *p != ',' && *p != '}' && *p != ']' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n')
        ++p;
    return p;
}

static DBool _ExtractJsonRawScalar(DCStr json, DCStr key, DStringA& outRaw, DBool* outPresent)
{
    outRaw = DStringA();
    if (outPresent) *outPresent = false;
    if (!json || !key || !key[0]) return true;

    const DInt32 keyLen = (DInt32)DStdLib::strlen(key);
    DCStr p = json;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
        ++p;
    if (*p != '{') return true;
    ++p;

    while (*p != 0)
    {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ',')
            ++p;
        if (*p == 0 || *p == '}') break;
        if (*p != '"') break;

        DCStr kStart = p + 1;
        DCStr afterKey = _SkipJsonString(p);
        DCStr kEnd = (afterKey > p + 1 && *(afterKey - 1) == '"') ? (afterKey - 1) : afterKey;
        const DBool keyMatch = ((DInt32)(kEnd - kStart) == keyLen && DStdLib::memcmp(kStart, key, (DSizeT)keyLen) == 0);

        p = afterKey;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
            ++p;
        if (*p != ':') break;
        ++p;
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
            ++p;

        if (!keyMatch)
        {
            p = _SkipJsonValue(p);
            continue;
        }

        if (DStdLib::strncmp(p, "null", 4) == 0 &&
            (p[4] == 0 || p[4] == ',' || p[4] == '}' || p[4] == ' ' || p[4] == '\t' || p[4] == '\r' || p[4] == '\n'))
        {
            return true;
        }
        if (*p == '"')
        {
            DCStr vStart = p + 1;
            DCStr afterVal = _SkipJsonString(p);
            DCStr vEnd = (afterVal > p + 1 && *(afterVal - 1) == '"') ? (afterVal - 1) : afterVal;
            outRaw = DStringA(vStart, (DInt32)(vEnd - vStart));
            outRaw.Trim();
            if (outPresent && !outRaw.IsEmpty()) *outPresent = true;
            return true;
        }
        DCStr vEnd = _SkipJsonValue(p);
        outRaw = DStringA(p, (DInt32)(vEnd - p));
        outRaw.Trim();
        if (outPresent && !outRaw.IsEmpty()) *outPresent = true;
        return true;
    }
    return true;
}

DBool _ParseDecimalU64Strict(DCStr s, DUInt64& out)
{
    out = 0;
    if (!s) return false;
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')
        ++s;
    if (*s == '+') ++s;
    if (*s < '0' || *s > '9') return false;
    DUInt64 v = 0;
    while (*s >= '0' && *s <= '9')
    {
        DUInt64 digit = (DUInt64)(*s - '0');
        if (v > (0xFFFFFFFFFFFFFFFFULL - digit) / 10ULL) return false;
        v = v * 10ULL + digit;
        ++s;
    }
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')
        ++s;
    if (*s != 0) return false;
    out = v;
    return true;
}

DBool _ReadU64Field(DCStr json, DCStr key, DUInt64 defaultVal, DUInt64& outVal, DBool* outProvided)
{
    DStringA raw;
    DBool present = false;
    _ExtractJsonRawScalar(json, key, raw, &present);
    if (!present || raw.IsEmpty())
    {
        outVal = defaultVal;
        if (outProvided) *outProvided = false;
        return true;
    }
    if (!_ParseDecimalU64Strict(raw.GetStr(), outVal)) return false;
    if (outProvided) *outProvided = true;
    return true;
}

DStringA _FmtU64Quoted(DUInt64 v)
{
    DChar buf[32];
    DStdLib::snprintf(buf, (DInt32)sizeof(buf), "\"%llu\"", (unsigned long long)v);
    return DStringA(buf);
}

DStringA _FmtU64Plain(DUInt64 v)
{
    DChar buf[32];
    DStdLib::snprintf(buf, (DInt32)sizeof(buf), "%llu", (unsigned long long)v);
    return DStringA(buf);
}

DStringA _BytesToHexLower(const DByte* bytes, DInt32 len)
{
    static const char kHex[] = "0123456789abcdef";
    DStringA out;
    if (!bytes || len <= 0) return out;
    out.Reserve(len * 2 + 1);
    for (DInt32 i = 0; i < len; ++i)
    {
        out += kHex[(bytes[i] >> 4) & 0x0F];
        out += kHex[bytes[i] & 0x0F];
    }
    return out;
}

DStringA _FormatSatsAsBtc(DUInt64 sats)
{
    DByte be32[32];
    DStdLib::memset(be32, 0, sizeof(be32));
    for (DInt32 i = 0; i < 8; ++i)
        be32[31 - i] = (DByte)((sats >> (i * 8)) & 0xFFu);
    return DWeb3Engine::FormatHumanAmount(be32, 8);
}

DBool _FlavorAllowsChain(const DWeb3ChainPreset* p)
{
    return p != NULL && p->family == DWEB3_FAMILY_BTC;
}

DBool _FlavorAllowsFamily(DWeb3ChainFamily fam)
{
    return fam == DWEB3_FAMILY_BTC;
}


DBool _IsStrictLoopbackHost(const DStringA& host)
{
    if (host.IsEmpty()) return false;
    if (host == "localhost" || host == "::1" || host == "[::1]") return true;
    DCStr s = host.GetStr();
    DInt32 n = host.GetDataLength();
    if (n < 7 || n > 15) return false;
    DInt32 octets = 0;
    DInt32 pos = 0;
    while (pos < n)
    {
        if (octets >= 4) return false;
        DInt32 dStart = pos;
        DInt32 val = 0;
        while (pos < n && s[pos] >= '0' && s[pos] <= '9')
        {
            val = val * 10 + (s[pos] - '0');
            if (val > 255) return false;
            ++pos;
        }
        const DInt32 dLen = pos - dStart;
        if (dLen <= 0 || dLen > 3) return false;
        if (dLen > 1 && s[dStart] == '0') return false;
        if (octets == 0 && val != 127) return false;
        ++octets;
        if (octets < 4)
        {
            if (pos >= n || s[pos] != '.') return false;
            ++pos;
        }
    }
    return octets == 4 && pos == n;
}

DBool _IsStrictOnionHost(const DStringA& host)
{
    const DInt32 n = host.GetDataLength();
    if (n <= 6) return false;
    DCStr s = host.GetStr();
    if (DStdLib::strcmp(s + n - 6, ".onion") != 0) return false;
    if (s[0] == '.' || s[n - 7] == '.') return false;
    for (DInt32 i = 0; i < n - 6; ++i)
    {
        const DChar c = s[i];
        const DBool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.';
        if (!ok) return false;
        if (c == '.' && i + 1 < n - 6 && s[i + 1] == '.') return false;
    }
    return true;
}

DBool _IsAllowedRpcEndpointUrl(const DStringA& rawUrl, DStringA* outReason)
{
    DStringA u = rawUrl;
    u.Trim();
    DStringA low;
    DStringA auth;
    auto cleanupAndReturn = [&](DBool ok, DCStr reason) -> DBool
    {
        u.Zero();
        u.Empty();
        low.Zero();
        low.Empty();
        auth.Zero();
        auth.Empty();
        if (!ok && outReason && reason) *outReason = reason;
        return ok;
    };
    if (u.IsEmpty())
    {
        return cleanupAndReturn(false, "Node RPC URL cannot be empty");
    }
    DCStr s = u.GetStr();
    DInt32 n = u.GetDataLength();
    for (DInt32 i = 0; i < n; ++i)
    {
        if ((unsigned char)s[i] < 0x20)
        {
            return cleanupAndReturn(false, "Node RPC URL contains illegal control characters");
        }
    }

    low = u;
    low.MakeLower();
    const DBool isHttps = (DStdLib::strncmp(low.GetStr(), "https://", 8) == 0);
    const DBool isHttp = (DStdLib::strncmp(low.GetStr(), "http://", 7) == 0);
    const DBool isElecTls = (DStdLib::strncmp(low.GetStr(), "ssl://", 6) == 0 ||
                             DStdLib::strncmp(low.GetStr(), "electrum+ssl://", 15) == 0 ||
                             DStdLib::strncmp(low.GetStr(), "electrums://", 12) == 0);
    const DBool isElecTcp =
        (DStdLib::strncmp(low.GetStr(), "tcp://", 6) == 0 || DStdLib::strncmp(low.GetStr(), "electrum://", 11) == 0);
    const DBool isCorePlain = (DStdLib::strncmp(low.GetStr(), "bitcoincore://", 14) == 0 ||
                               DStdLib::strncmp(low.GetStr(), "core://", 7) == 0);
    const DBool isCoreHttps = (DStdLib::strncmp(low.GetStr(), "core+https://", 13) == 0);
    const DBool isCoreRpc = isCorePlain || isCoreHttps;
    if (!isHttps && !isHttp && !isElecTls && !isElecTcp && !isCoreRpc)
    {
        return cleanupAndReturn(
            false, "Node RPC supports https://, localhost http://, Electrum (ssl:// / tcp://), and Bitcoin Core (bitcoincore://)");
    }

    DInt32 authStart = 0;
    if (isHttps)
        authStart = 8;
    else if (isHttp)
        authStart = 7;
    else if (DStdLib::strncmp(low.GetStr(), "electrum+ssl://", 15) == 0)
        authStart = 15;
    else if (DStdLib::strncmp(low.GetStr(), "bitcoincore://", 14) == 0)
        authStart = 14;
    else if (isCoreHttps)
        authStart = 13;
    else if (DStdLib::strncmp(low.GetStr(), "electrums://", 12) == 0)
        authStart = 12;
    else if (DStdLib::strncmp(low.GetStr(), "electrum://", 11) == 0)
        authStart = 11;
    else if (DStdLib::strncmp(low.GetStr(), "core://", 7) == 0)
        authStart = 7;
    else
        authStart = 6;

    DInt32 authEnd = authStart;
    while (authEnd < n && low[authEnd] != '/' && low[authEnd] != '?' && low[authEnd] != '#')
        ++authEnd;
    auth = low.Mid(authStart, authEnd - authStart);
    if (auth.IsEmpty() || auth.Find('\\') >= 0)
    {
        return cleanupAndReturn(false, "Invalid node RPC host format");
    }
    DInt32 lastAt = -1;
    for (DInt32 i = auth.GetDataLength() - 1; i >= 0; --i)
    {
        if (auth[i] == '@')
        {
            lastAt = i;
            break;
        }
    }
    if (lastAt >= 0)
    {
        if (!isCoreRpc)
        {
            return cleanupAndReturn(false, "Invalid node RPC host format");
        }
        DStringA hostPort = auth.Mid(lastAt + 1, auth.GetDataLength() - lastAt - 1);
        auth.Zero();
        auth = hostPort;
        hostPort.Zero();
    }
    if (auth.IsEmpty())
    {
        return cleanupAndReturn(false, "Node RPC hostname cannot be empty");
    }

    DStringA host;
    if (auth[0] == '[')
    {
        DInt32 rbr = auth.Find(']');
        if (rbr <= 1)
        {
            return cleanupAndReturn(false, "Invalid node RPC IPv6 address format");
        }
        host = auth.Mid(1, rbr - 1);
    }
    else
    {
        DInt32 colon = auth.Find(':');
        host = (colon >= 0) ? auth.Left(colon) : auth;
    }
    if (host.IsEmpty())
    {
        return cleanupAndReturn(false, "Node RPC hostname cannot be empty");
    }

    // 拦截云元数据、未指定、链路本地与非规范数值 IP (SSRF 防护: 169.254.0.0/16, 0.0.0.0/8, ::, fe80::/10, ::ffff:)
    if (host == "169.254.169.254" || host == "metadata.google.internal" || host == "metadata" ||
        host.StartsWith("169.254.") || host.StartsWith("0.") || host == "0" || host == "::" ||
        host == "0:0:0:0:0:0:0:0" || host.StartsWith("fe8") || host.StartsWith("fe9") || host.StartsWith("fea") ||
        host.StartsWith("feb") || host.Find("169.254.") >= 0 || host.StartsWith("::ffff:") ||
        host.StartsWith("0:0:0:0:0:ffff:"))
    {
        return cleanupAndReturn(false, "Cloud metadata and reserved addresses are forbidden as RPC nodes");
    }
    // Reject ambiguous integer/hex/octal IPv4 encodings (e.g. 2852039166 or 0251.0376.0251.0376)
    {
        DBool allNumOrDot = true;
        DInt32 dots = 0;
        for (DInt32 i = 0; i < host.GetDataLength(); ++i)
        {
            const char c = host.GetStr()[i];
            if (c == '.')
                ++dots;
            else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || c == 'x'))
                allNumOrDot = false;
        }
        if (allNumOrDot && dots != 3)
        {
            return cleanupAndReturn(false, "Ambiguous numeric IPv4 host format is forbidden");
        }
        if (allNumOrDot && dots == 3)
        {
            DUInt8 oct[4] = { 0, 0, 0, 0 };
            DCStr hp = host.GetStr();
            DBool validIpv4 = true;
            for (DInt32 oi = 0; oi < 4; ++oi)
            {
                if (*hp < '0' || *hp > '9') { validIpv4 = false; break; }
                if (*hp == '0' && hp[1] >= '0' && hp[1] <= '9') { validIpv4 = false; break; }  // leading zero/octal
                DUInt32 val = 0;
                DInt32 digs = 0;
                while (*hp >= '0' && *hp <= '9')
                {
                    val = val * 10u + (DUInt32)(*hp - '0');
                    ++hp;
                    if (++digs > 3 || val > 255u) { validIpv4 = false; break; }
                }
                if (!validIpv4) break;
                oct[oi] = (DUInt8)val;
                if (oi < 3)
                {
                    if (*hp != '.') { validIpv4 = false; break; }
                    ++hp;
                }
                else if (*hp != 0)
                {
                    validIpv4 = false;
                }
            }
            if (!validIpv4)
                return cleanupAndReturn(false, "Invalid or non-canonical IPv4 host format");
            if (oct[0] == 0u || (oct[0] == 169u && oct[1] == 254u))
                return cleanupAndReturn(false, "Cloud metadata and reserved addresses are forbidden as RPC nodes");
        }
    }

    const DBool isLoopback = _IsStrictLoopbackHost(host);
    const DBool isOnion = _IsStrictOnionHost(host);
    if (isHttp && !isLoopback)
    {
        return cleanupAndReturn(false, "Remote node RPC endpoints must use encrypted https://");
    }
    if (isElecTcp && !isLoopback && !isOnion)
    {
        return cleanupAndReturn(false, "Remote non-.onion Electrum servers must use TLS (ssl://)");
    }
    if (isCorePlain && !isLoopback && !isOnion)
    {
        return cleanupAndReturn(false, "Remote non-.onion Bitcoin Core RPC endpoints must use TLS (core+https://)");
    }
    return cleanupAndReturn(true, NULL);
}


DStringA _ResolveKeyForChain(DCStr a, const DWeb3ChainPreset* preset, DBool btcUseTaproot)
{
    DStringA explicitKey = HAJson::Str(a, "privateKeyHex");
    if (!explicitKey.IsEmpty()) return explicitKey;
    DStringA walletId = HAJson::Str(a, "walletId");
    if (walletId.IsEmpty() || preset == NULL) return DStringA();
    if (preset->family == DWEB3_FAMILY_BTC)
    {
        const DInt32 chBranch = (DInt32)HAJson::Int(a, "btcChangeBranch", -1);
        const DInt32 addrIdx = (DInt32)HAJson::Int(a, "btcAddressIndex", -1);
        if (chBranch >= 0 || addrIdx >= 0)
        {
            WBWallet w;
            if (WBStore::GetById(walletId, &w))
            {
                const DUInt32 br = (chBranch == 1) ? 1u : 0u;
                const DUInt32 idx =
                    (addrIdx >= 0) ? (DUInt32)addrIdx : (DUInt32)(w.accountIndex >= 0 ? w.accountIndex : 0);
                DWeb3DerivedAccount slotAcc;
                if (WBStore::DeriveBtcSlot(walletId, br, idx, btcUseTaproot, preset->isTestnet, slotAcc, NULL, NULL))
                {
                    DStringA ret = DWeb3Engine::PrivateKeyToHex(slotAcc.privateKey);
                    DSecureZero(slotAcc.privateKey, sizeof(slotAcc.privateKey));
                    return ret;
                }
            }
        }
    }
    DStringA sec = WBStore::LoadSecret(walletId);
    if (sec.IsEmpty()) return DStringA();
    DStringA out;
    if (btcUseTaproot) out = HAJson::Str(sec.GetStr(), "btcTaprootKey");
    if (out.IsEmpty()) out = HAJson::Str(sec.GetStr(), "btcKey");
    sec.Zero();
    sec.Empty();
    DStringA ret(out.GetStr(), out.GetDataLength());
    out.Zero();
    out.Empty();
    return ret;
}

DVoid _WipeTransferReq(DWeb3TransferReq& req)
{
    DSecureZero(req.privateKey, sizeof(req.privateKey));
    req.apiKey.Zero();
    req.apiKey.Empty();
    req.rpcUrl.Zero();
    req.rpcUrl.Empty();
    req.proxyUrl.Zero();
    req.proxyUrl.Empty();
}

DBool _FillTransferRequest(DCStr a, DWeb3TransferReq& req, DBool requireOfflineParams,
                                  const DWeb3ChainPreset** outPreset, DStringA* symbolOut, DStringA* errOut)
{
    if (outPreset) *outPreset = NULL;
    if (errOut) *errOut = DStringA();

    DStringA chainKey = HAJson::Str(a, "chain");
    if (chainKey.IsEmpty()) chainKey = WB_DEFAULT_CHAIN;
    const DWeb3ChainPreset* preset = DWeb3Engine::FindChain(chainKey.GetStr());
    if (outPreset) *outPreset = preset;

    req.family = preset != NULL ? preset->family : DWeb3Engine::ParseFamily(chainKey.GetStr());
    if (!_FlavorAllowsFamily(req.family) || (preset != NULL && !_FlavorAllowsChain(preset)))
    {
        if (errOut) *errOut = "Target chain is not supported in this wallet build";
        return false;
    }
    req.btcUseTaproot = HAJson::Flag(a, "btcUseTaproot", false);

    req.rpcUrl = HAJson::Str(a, "rpcUrl");
    req.rpcUrl.Trim();
    if (req.rpcUrl.IsEmpty() && preset != NULL) req.rpcUrl = WBStore::GetCustomRpc(preset->key);
    if (req.rpcUrl.IsEmpty() && preset != NULL) req.rpcUrl = preset->defaultRpcUrl;
    if (!requireOfflineParams && !req.rpcUrl.IsEmpty())
    {
        DStringA rpcErr;
        if (!_IsAllowedRpcEndpointUrl(req.rpcUrl, &rpcErr))
        {
            _WipeTransferReq(req);
            if (errOut) *errOut = rpcErr;
            return false;
        }
    }
    req.apiKey = HAJson::Str(a, "apiKey");

    DStringA keyHex = _ResolveKeyForChain(a, preset, req.btcUseTaproot);
    DBool keyParsed = DWeb3Engine::ParsePrivateKeyHex(keyHex.GetStr(), req.privateKey);
    keyHex.Zero();
    keyHex.Empty();
    DByte keyOr = 0;
    for (DInt32 ki = 0; ki < (DInt32)sizeof(req.privateKey); ++ki)
    {
        keyOr |= req.privateKey[ki];
    }
    if (!keyParsed || keyOr == 0)
    {
        _WipeTransferReq(req);
        if (errOut) *errOut = "Invalid or zero 32-byte private key";
        return false;
    }

    req.toAddress = HAJson::Str(a, "toAddress");
    if (preset != NULL && !req.toAddress.IsEmpty())
    {
        DBool toIsTestnet = false;
        if (DBtcAddress::Validate(req.toAddress.GetStr(), NULL, &toIsTestnet) && toIsTestnet != preset->isTestnet)
        {
            _WipeTransferReq(req);
            if (errOut)
            {
                *errOut = preset->isTestnet ? "Cannot send to a mainnet address (bc1/1/3) while on BTC testnet"
                                            : "Cannot send to a testnet address (tb1/m/n/2) while on BTC mainnet";
            }
            return false;
        }
    }
    req.humanAmount = HAJson::Str(a, "amountHuman");
    req.decimals = 8;
    if (symbolOut != NULL) *symbolOut = preset != NULL ? DStringA(preset->symbol) : DStringA("BTC");

    DStringA btcPrevTx = HAJson::Str(a, "btcPrevTxidHex");
    btcPrevTx.Trim();
    DUInt64 btcVoutU64 = 0;
    DBool hasBtcPrevVal = false;
    if (!_ReadU64Field(a, "btcPrevVout", 0ULL, btcVoutU64, NULL) || btcVoutU64 > 0xFFFFFFFFULL ||
        !_ReadU64Field(a, "btcPrevValueSats", 0ULL, req.btcPrevValueSats, &hasBtcPrevVal) ||
        !_ReadU64Field(a, "btcFeeRateSatPerVb", 0ULL, req.btcFeeRateSatVb, NULL))
    {
        _WipeTransferReq(req);
        if (errOut) *errOut = "Invalid integer format for Bitcoin UTXO value, vout, or fee rate";
        return false;
    }
    if (req.btcFeeRateSatVb > 1000000ULL)
    {
        _WipeTransferReq(req);
        if (errOut) *errOut = "Bitcoin fee rate exceeds safety cap (1000000 sat/vB)";
        return false;
    }
    req.btcPrevVout = (DUInt32)btcVoutU64;
    req.btcChangeAddress = HAJson::Str(a, "btcChangeAddress");
    req.btcChangeAddress.Trim();
    if (req.btcChangeAddress.IsEmpty() && preset != NULL)
    {
        DStringA wid = HAJson::Str(a, "walletId");
        WBWallet w;
        if (!wid.IsEmpty() && WBStore::GetById(wid, &w) && w.btcAutoRotateChange)
        {
            DWeb3DerivedAccount chgAcc;
            DBool isHd = false;
            const DUInt32 cIdx = (DUInt32)(w.btcChangeIndex >= 0 ? w.btcChangeIndex : 0);
            if (WBStore::DeriveBtcSlot(wid, 1u, cIdx, req.btcUseTaproot, preset->isTestnet, chgAcc, &isHd, NULL) &&
                isHd && !chgAcc.address.IsEmpty())
            {
                req.btcChangeAddress = chgAcc.address;
            }
            DSecureZero(chgAcc.privateKey, sizeof(chgAcc.privateKey));
        }
    }

    if (requireOfflineParams)
    {
        DByte rawTxidCheck[32];
        if (btcPrevTx.IsEmpty() || !_HexToBytesStrict(btcPrevTx.GetStr(), rawTxidCheck, 32) ||
            !DBtcTx::TxidFromHex(btcPrevTx.GetStr(), req.btcPrevTxid) || !hasBtcPrevVal ||
            req.btcPrevValueSats == 0ULL)
        {
            _WipeTransferReq(req);
            if (errOut)
            {
                *errOut =
                    "Bitcoin offline signing requires a valid 64-hex previous UTXO TxID (btcPrevTxidHex) and input amount in "
                    "satoshis (btcPrevValueSats)";
            }
            return false;
        }
    }
    else if (!btcPrevTx.IsEmpty())
    {
        DByte rawTxidCheck[32];
        if (_HexToBytesStrict(btcPrevTx.GetStr(), rawTxidCheck, 32))
        {
            DBtcTx::TxidFromHex(btcPrevTx.GetStr(), req.btcPrevTxid);
        }
    }

    return true;
}

DVoid _RecordTx(const DStringA& chainKey, const DWeb3TransferResult& res, const DStringA& amount,
                       const DStringA& symbol, const DStringA& status)
{
    WBTxRecord r;
    r.txid = res.txid;
    r.chain = chainKey;
    r.fromAddress = res.fromAddress;
    r.toAddress = res.toAddress;
    r.amount = amount;
    r.symbol = symbol;
    r.status = status;
    if (res.signedTxHex.GetDataLength() > 0 && res.signedTxHex.GetDataLength() <= 16384) r.rawHex = res.signedTxHex;
    WBStore::AddOrUpdateTxRecord(r);
}

DInt32 _ParseBatchLines(const DStringA& text, WBBatchItem* out, DInt32 maxItems)
{
    if (text.IsEmpty() || out == NULL || maxItems <= 0) return 0;
    DInt32 count = 0;
    DCStr p = text.GetStr();
    while (*p != 0)
    {
        while (*p == '\r' || *p == '\n' || *p == ' ' || *p == '\t' || *p == ',')
            p++;
        if (*p == 0) break;
        if (count >= maxItems) return -2;
        DCStr end = p;
        while (*end != 0 && *end != '\r' && *end != '\n' && *end != ',')
            end++;
        DStringA line(p, (DInt32)(end - p));
        DCStr sep = DStdLib::strchr(line.GetStr(), ':');
        if (sep == NULL) return -1;
        out[count].toAddress = DStringA(line.GetStr(), (DInt32)(sep - line.GetStr()));
        out[count].toAddress.Trim();
        out[count].humanAmount = DStringA(sep + 1);
        out[count].humanAmount.Trim();
        if (out[count].toAddress.IsEmpty() || out[count].humanAmount.IsEmpty()) return -1;
        count++;
        p = end;
    }
    return count;
}


DBool _BuildBtcMultiOutRecipients(const WBBatchItem* items, DInt32 count, DBool expectTestnet,
                                         DBtcOutput* outRecips, DUInt64& outTotalSentSats, DStringA& outErr)
{
    outTotalSentSats = 0;
    outErr = DStringA();
    if (!items || count <= 0 || !outRecips)
    {
        outErr = "Batch recipient list is empty";
        return false;
    }
    if (count >= DBTC_MAX_OUTPUTS)
    {
        outErr = "BTC single-transaction batch supports at most 31 recipients (1 output reserved for change)";
        return false;
    }
    for (DInt32 i = 0; i < count; ++i)
    {
        DStringA canon;
        if (!DWeb3Engine::ValidateAddress(DWEB3_FAMILY_BTC, items[i].toAddress.GetStr(), &canon))
        {
            DChar buf[128];
            DStdLib::snprintf(buf, (DInt32)sizeof(buf), "Invalid recipient BTC address on line %d", i + 1);
            outErr = buf;
            return false;
        }
        DBool addrTestnet = false;
        if (DBtcAddress::Validate(canon.GetStr(), NULL, &addrTestnet) && addrTestnet != expectTestnet)
        {
            DChar buf[160];
            DStdLib::snprintf(buf, (DInt32)sizeof(buf), "BTC address on line %d does not match the selected network (mainnet/testnet)",
                              i + 1);
            outErr = buf;
            return false;
        }
        DByte amount256[32];
        DUInt64 sats = 0;
        if (!DWeb3Engine::ParseHumanAmount(items[i].humanAmount.GetStr(), 8, amount256) ||
            !DWeb3Engine::Amount256ToU64(amount256, sats) || sats < DBTC_DUST_THRESHOLD_SATS)
        {
            DChar buf[160];
            DStdLib::snprintf(buf, (DInt32)sizeof(buf),
                              "Invalid amount on line %d or below BTC dust limit (546 sats / 0.00000546 BTC)", i + 1);
            outErr = buf;
            return false;
        }
        if (outTotalSentSats > 0xFFFFFFFFFFFFFFFFULL - sats)
        {
            outErr = "Batch transfer total amount overflow";
            return false;
        }
        outTotalSentSats += sats;
        outRecips[i].address = canon;
        outRecips[i].valueSats = sats;
        outRecips[i].scriptPubKeyLen = 0;
    }
    return true;
}

DStringA _FormatBtcMultiOutResultJson(DCStr chainKey, const DStringA& fromAddress, const DBtcSignedTx& stx,
                                             DInt32 recipientCount, DUInt64 totalSentSats, const DStringA& explorerUrl,
                                             DBool broadcastOk)
{
    DStringA out("{\"ok\":");
    out.Append(HAJson::Bool(broadcastOk));
    out.Append(",\"chain\":\"");
    out.Append(HAJson::Esc(chainKey && chainKey[0] ? chainKey : "btc"));
    out.Append("\",\"singleTxBatch\":true,\"fromAddress\":\"");
    out.Append(HAJson::Esc(fromAddress));
    out.Append("\",\"txIdOrHash\":\"");
    out.Append(HAJson::Esc(stx.txidHex));
    out.Append("\",\"rawTxEncoded\":\"");
    out.Append(HAJson::Esc(_BytesToHexLower(stx.rawBytes, stx.rawLen)));
    out.Append("\",\"vsize\":");
    out.Append(_FmtU64Quoted((DUInt64)stx.vsize));
    out.Append(",\"feeSats\":");
    out.Append(_FmtU64Quoted(stx.feeSats));
    out.Append(",\"feeBtc\":\"");
    out.Append(HAJson::Esc(_FormatSatsAsBtc(stx.feeSats)));
    out.Append("\",\"changeSats\":");
    out.Append(_FmtU64Quoted(stx.changeSats));
    out.Append(",\"totalSentSats\":");
    out.Append(_FmtU64Quoted(totalSentSats));
    out.Append(",\"totalSentBtc\":\"");
    out.Append(HAJson::Esc(_FormatSatsAsBtc(totalSentSats)));
    out.Append("\",\"inputCount\":");
    out.Append(HAJson::Num(stx.usedInputCount));
    out.Append(",\"outputCount\":");
    out.Append(HAJson::Num(stx.finalOutputCount));
    out.Append(",\"recipientCount\":");
    out.Append(HAJson::Num(recipientCount));
    if (!explorerUrl.IsEmpty())
    {
        out.Append(",\"explorerUrl\":\"");
        out.Append(HAJson::Esc(explorerUrl));
        out.Append("\"");
    }
    out.Append("}");
    return out;
}

DBtcInputSpendKind _ParseBtcSpendKind(DCStr s, DBool fallbackTaproot)
{
    if (s && s[0])
    {
        if (DStdLib::stricmp(s, "taproot") == 0 || DStdLib::stricmp(s, "p2tr") == 0) return DBTC_SPEND_P2TR;
        if (DStdLib::stricmp(s, "legacy") == 0 || DStdLib::stricmp(s, "p2pkh") == 0) return DBTC_SPEND_P2PKH_LEGACY;
        if (DStdLib::stricmp(s, "nested") == 0 || DStdLib::stricmp(s, "p2sh") == 0 ||
            DStdLib::stricmp(s, "p2sh-p2wpkh") == 0)
            return DBTC_SPEND_P2SH_P2WPKH;
        if (DStdLib::stricmp(s, "segwit") == 0 || DStdLib::stricmp(s, "p2wpkh") == 0) return DBTC_SPEND_P2WPKH;
    }
    return fallbackTaproot ? DBTC_SPEND_P2TR : DBTC_SPEND_P2WPKH;
}

DStringA _FormatDecodedTxJson(const DBtcDecodedTx& d)
{
    DStringA out("{\"ok\":");
    out.Append(HAJson::Bool(d.ok));
    out.Append(",\"txid\":\"");
    out.Append(HAJson::Esc(d.txidHex));
    out.Append("\",\"wtxid\":\"");
    out.Append(HAJson::Esc(d.wtxidHex));
    out.Append("\",\"version\":");
    out.Append(_FmtU64Plain((DUInt64)d.version));
    out.Append(",\"isSegwit\":");
    out.Append(HAJson::Bool(d.isSegwit));
    out.Append(",\"isCoinbase\":");
    out.Append(HAJson::Bool(d.isCoinbase));
    out.Append(",\"isTrucV3\":");
    out.Append(HAJson::Bool(d.isTrucV3));
    out.Append(",\"rbfSignaled\":");
    out.Append(HAJson::Bool(d.rbfSignaled));
    out.Append(",\"lockTime\":");
    out.Append(_FmtU64Plain((DUInt64)d.lockTime));
    out.Append(",\"lockTimeDesc\":\"");
    out.Append(HAJson::Esc(d.lockTimeDesc));
    out.Append("\",\"totalBytes\":");
    out.Append(HAJson::Num(d.totalBytes));
    out.Append(",\"baseBytes\":");
    out.Append(HAJson::Num(d.baseBytes));
    out.Append(",\"witnessBytes\":");
    out.Append(HAJson::Num(d.witnessBytes));
    out.Append(",\"weightUnits\":");
    out.Append(_FmtU64Plain((DUInt64)d.weightUnits));
    out.Append(",\"vsize\":");
    out.Append(_FmtU64Plain((DUInt64)d.vsize));
    out.Append(",\"segwitDiscountPct\":");
    out.Append(HAJson::Num(d.segwitDiscountPct));
    out.Append(",\"totalOutSats\":");
    out.Append(_FmtU64Quoted(d.totalOutSats));
    out.Append(",\"totalOutBtc\":\"");
    out.Append(HAJson::Esc(_FormatSatsAsBtc(d.totalOutSats)));
    out.Append("\",\"txCategory\":\"");
    out.Append(HAJson::Esc(d.txCategory));
    out.Append("\",\"rawHex\":\"");
    out.Append(HAJson::Esc(d.rawHex));
    out.Append("\",\"inputs\":[");
    for (DInt32 i = 0; i < d.inputCount; ++i)
    {
        if (i > 0) out.Append(",");
        const DBtcDecodedInput& in = d.inputs[i];
        out.Append("{\"prevTxid\":\"");
        out.Append(HAJson::Esc(in.prevTxidHex));
        out.Append("\",\"prevVout\":");
        out.Append(_FmtU64Plain((DUInt64)in.prevVout));
        out.Append(",\"sequence\":");
        out.Append(_FmtU64Plain((DUInt64)in.sequence));
        out.Append(",\"isCoinbase\":");
        out.Append(HAJson::Bool(in.isCoinbase));
        out.Append(",\"rbfSignaled\":");
        out.Append(HAJson::Bool(in.rbfSignaled));
        out.Append(",\"hasRelativeTimelock\":");
        out.Append(HAJson::Bool(in.hasRelativeTimelock));
        out.Append(",\"relativeLockDesc\":\"");
        out.Append(HAJson::Esc(in.relativeLockDesc));
        out.Append("\",\"scriptSigLen\":");
        out.Append(HAJson::Num(in.scriptSigLen));
        out.Append(",\"scriptSigAsm\":\"");
        out.Append(HAJson::Esc(in.scriptSigAsm));
        out.Append("\",\"detectedType\":\"");
        out.Append(HAJson::Esc(in.detectedType));
        out.Append("\",\"hasOrdinalEnvelope\":");
        out.Append(HAJson::Bool(in.hasOrdinalEnvelope));
        out.Append(",\"ordinalMime\":\"");
        out.Append(HAJson::Esc(in.ordinalMime));
        out.Append("\",\"ordinalBodyBytes\":");
        out.Append(HAJson::Num(in.ordinalBodyBytes));
        out.Append(",\"witnessItems\":[");
        for (DInt32 k = 0; k < in.witnessCount; ++k)
        {
            if (k > 0) out.Append(",");
            out.Append("{\"byteLen\":");
            out.Append(HAJson::Num(in.witnessItems[k].byteLen));
            out.Append(",\"role\":\"");
            out.Append(HAJson::Esc(in.witnessItems[k].role));
            out.Append("\",\"hexPreview\":\"");
            out.Append(HAJson::Esc(in.witnessItems[k].hexPreview));
            out.Append("\",\"asmText\":\"");
            out.Append(HAJson::Esc(in.witnessItems[k].asmText));
            out.Append("\"}");
        }
        out.Append("]}");
    }
    out.Append("],\"outputs\":[");
    for (DInt32 i = 0; i < d.outputCount; ++i)
    {
        if (i > 0) out.Append(",");
        const DBtcDecodedOutput& o = d.outputs[i];
        out.Append("{\"index\":");
        out.Append(HAJson::Num(o.index));
        out.Append(",\"valueSats\":");
        out.Append(_FmtU64Quoted(o.valueSats));
        out.Append(",\"btc\":\"");
        out.Append(HAJson::Esc(_FormatSatsAsBtc(o.valueSats)));
        out.Append("\",\"scriptLen\":");
        out.Append(HAJson::Num(o.scriptLen));
        out.Append(",\"scriptType\":\"");
        out.Append(HAJson::Esc(o.scriptType));
        out.Append("\",\"address\":\"");
        out.Append(HAJson::Esc(o.address));
        out.Append("\",\"scriptAsm\":\"");
        out.Append(HAJson::Esc(o.scriptAsm));
        out.Append("\",\"opReturnText\":\"");
        out.Append(HAJson::Esc(o.opReturnText));
        out.Append("\",\"opReturnHex\":\"");
        out.Append(HAJson::Esc(o.opReturnHex));
        out.Append("\",\"isRunesRunestone\":");
        out.Append(HAJson::Bool(o.isRunesRunestone));
        out.Append(",\"runesSummary\":\"");
        out.Append(HAJson::Esc(o.runesSummary));
        out.Append("\"}");
    }
    out.Append("],\"segments\":[");
    for (DInt32 i = 0; i < d.segmentCount; ++i)
    {
        if (i > 0) out.Append(",");
        out.Append("{\"offset\":");
        out.Append(HAJson::Num(d.segments[i].byteOffset));
        out.Append(",\"len\":");
        out.Append(HAJson::Num(d.segments[i].byteLen));
        out.Append(",\"kind\":\"");
        out.Append(HAJson::Esc(d.segments[i].kind));
        out.Append("\",\"label\":\"");
        out.Append(HAJson::Esc(d.segments[i].label));
        out.Append("\"}");
    }
    out.Append("]}");
    return out;
}

DStringA _FormatTxFullDetailJson(const DBtcTxFullDetail& f)
{
    DStringA out("{\"found\":");
    out.Append(HAJson::Bool(f.found));
    out.Append(",\"confirmed\":");
    out.Append(HAJson::Bool(f.confirmed));
    out.Append(",\"txid\":\"");
    out.Append(HAJson::Esc(f.txidHex));
    out.Append("\",\"feeSats\":");
    out.Append(_FmtU64Quoted(f.feeSats));
    out.Append(",\"feeBtc\":\"");
    out.Append(HAJson::Esc(_FormatSatsAsBtc(f.feeSats)));
    out.Append("\",\"totalInSats\":");
    out.Append(_FmtU64Quoted(f.totalInSats));
    out.Append(",\"totalInBtc\":\"");
    out.Append(HAJson::Esc(_FormatSatsAsBtc(f.totalInSats)));
    out.Append("\",\"totalOutSats\":");
    out.Append(_FmtU64Quoted(f.totalOutSats));
    out.Append(",\"totalOutBtc\":\"");
    out.Append(HAJson::Esc(_FormatSatsAsBtc(f.totalOutSats)));
    out.Append("\",\"vsize\":");
    out.Append(_FmtU64Plain((DUInt64)f.vsize));
    out.Append(",\"feeRateSatVb\":");
    out.Append(_FmtU64Plain(f.feeRateSatVb));
    out.Append(",\"tipHeight\":");
    out.Append(_FmtU64Plain(f.tipHeight));
    out.Append(",\"blockHeight\":");
    out.Append(_FmtU64Plain(f.blockHeight));
    out.Append(",\"blockHash\":\"");
    out.Append(HAJson::Esc(f.blockHash));
    out.Append("\",\"blockTime\":");
    out.Append(_FmtU64Plain(f.blockTime));
    out.Append(",\"confirmations\":");
    out.Append(_FmtU64Plain(f.confirmations));
    out.Append(",\"mempoolFastFee\":");
    out.Append(_FmtU64Plain(f.mempoolFastFee));
    out.Append(",\"mempoolHalfFee\":");
    out.Append(_FmtU64Plain(f.mempoolHalfFee));
    out.Append(",\"mempoolHourFee\":");
    out.Append(_FmtU64Plain(f.mempoolHourFee));
    out.Append(",\"mempoolEtaDesc\":\"");
    out.Append(HAJson::Esc(f.mempoolEtaDesc));
    out.Append("\",\"inputPrevs\":[");
    for (DInt32 i = 0; i < f.inputPrevCount; ++i)
    {
        if (i > 0) out.Append(",");
        out.Append("{\"valueSats\":");
        out.Append(_FmtU64Quoted(f.inputPrevValues[i]));
        out.Append(",\"address\":\"");
        out.Append(HAJson::Esc(f.inputPrevAddrs[i]));
        out.Append("\"}");
    }
    out.Append("],\"outspends\":[");
    for (DInt32 i = 0; i < f.outspendCount; ++i)
    {
        if (i > 0) out.Append(",");
        out.Append("{\"spent\":");
        out.Append(HAJson::Bool(f.outspends[i].spent));
        out.Append(",\"txid\":\"");
        out.Append(HAJson::Esc(f.outspends[i].spentByTxid));
        out.Append("\",\"vin\":");
        out.Append(_FmtU64Plain((DUInt64)f.outspends[i].spentByVin));
        out.Append(",\"confirmed\":");
        out.Append(HAJson::Bool(f.outspends[i].confirmed));
        out.Append("}");
    }
    out.Append("],\"blockInfo\":{\"found\":");
    out.Append(HAJson::Bool(f.blockInfo.found));
    out.Append(",\"height\":");
    out.Append(_FmtU64Plain(f.blockInfo.height));
    out.Append(",\"timestamp\":");
    out.Append(_FmtU64Plain(f.blockInfo.timestamp));
    out.Append(",\"txCount\":");
    out.Append(_FmtU64Plain((DUInt64)f.blockInfo.txCount));
    out.Append(",\"sizeBytes\":");
    out.Append(_FmtU64Plain((DUInt64)f.blockInfo.sizeBytes));
    out.Append(",\"merkleRoot\":\"");
    out.Append(HAJson::Esc(f.blockInfo.merkleRoot));
    out.Append("\"},\"merkleProof\":{\"found\":");
    out.Append(HAJson::Bool(f.merkleProof.found));
    out.Append(",\"posInBlock\":");
    out.Append(_FmtU64Plain((DUInt64)f.merkleProof.posInBlock));
    out.Append(",\"verified\":");
    out.Append(HAJson::Bool(f.merkleVerified));
    out.Append(",\"computedRoot\":\"");
    out.Append(HAJson::Esc(f.computedMerkleRoot));
    out.Append("\",\"steps\":[");
    for (DInt32 i = 0; i < f.merkleStepCount; ++i)
    {
        if (i > 0) out.Append(",");
        out.Append("{\"level\":");
        out.Append(HAJson::Num(f.merkleSteps[i].level));
        out.Append(",\"sibling\":\"");
        out.Append(HAJson::Esc(f.merkleSteps[i].siblingHex));
        out.Append("\",\"siblingOnRight\":");
        out.Append(HAJson::Bool(f.merkleSteps[i].siblingOnRight));
        out.Append(",\"combined\":\"");
        out.Append(HAJson::Esc(f.merkleSteps[i].combinedHex));
        out.Append("\"}");
    }
    out.Append("]},\"decoded\":");
    out.Append(_FormatDecodedTxJson(f.decoded));
    out.Append(",\"message\":\"");
    out.Append(HAJson::Esc(f.message));
    out.Append("\"}");
    return out;
}

DInt32 _ParseManualUtxoSpec(const DStringA& spec, DBtcUtxo* out, DInt32 maxCount, DUInt32* outBranches,
                                   DUInt32* outIndices, DBool* outAnySlotMeta)
{
    if (outAnySlotMeta) *outAnySlotMeta = false;
    if (spec.IsEmpty() || !out || maxCount <= 0) return 0;
    DInt32 cnt = 0;
    DCStr p = spec.GetStr();
    while (*p != 0 && cnt < maxCount)
    {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ',')
            ++p;
        if (*p == 0) break;
        DCStr start = p;
        while (*p != 0 && *p != '\r' && *p != '\n' && *p != ',')
            ++p;
        DStringA line(start, (DInt32)(p - start));
        line.Trim();
        if (line.IsEmpty()) continue;
        // 格式: <64hexTxid>:<vout>:<valueSats>[:<branch>:<index>]
        DCStr c1 = DStdLib::strchr(line.GetStr(), ':');
        if (!c1) return -1;
        DCStr c2 = DStdLib::strchr(c1 + 1, ':');
        if (!c2) return -1;
        DCStr c3 = DStdLib::strchr(c2 + 1, ':');
        DCStr c4 = c3 ? DStdLib::strchr(c3 + 1, ':') : NULL;
        DStringA txidPart(line.GetStr(), (DInt32)(c1 - line.GetStr()));
        DStringA voutPart(c1 + 1, (DInt32)(c2 - (c1 + 1)));
        DStringA valPart = c3 ? DStringA(c2 + 1, (DInt32)(c3 - (c2 + 1))) : DStringA(c2 + 1);
        txidPart.Trim();
        voutPart.Trim();
        valPart.Trim();
        DBtcUtxo u;
        if (!DBtcTx::TxidFromHex(txidPart.GetStr(), u.txid)) return -1;
        DUInt64 voutU = 0, valU = 0;
        if (!_ParseDecimalU64Strict(voutPart.GetStr(), voutU) || voutU > 0xFFFFFFFFULL ||
            !_ParseDecimalU64Strict(valPart.GetStr(), valU) || valU == 0ULL)
            return -1;
        u.vout = (DUInt32)voutU;
        u.valueSats = valU;
        u.sequence = DBTC_DEFAULT_SEQUENCE;
        if (outBranches) outBranches[cnt] = 0U;
        if (outIndices) outIndices[cnt] = 0U;
        if (c3 && c4)
        {
            DStringA brPart(c3 + 1, (DInt32)(c4 - (c3 + 1)));
            DStringA idxPart(c4 + 1);
            brPart.Trim();
            idxPart.Trim();
            DUInt64 brU = 0, idxU = 0;
            if (_ParseDecimalU64Strict(brPart.GetStr(), brU) && brU <= 1ULL &&
                _ParseDecimalU64Strict(idxPart.GetStr(), idxU) && idxU < 0x80000000ULL)
            {
                if (outBranches) outBranches[cnt] = (DUInt32)brU;
                if (outIndices) outIndices[cnt] = (DUInt32)idxU;
                if (outAnySlotMeta) *outAnySlotMeta = true;
            }
        }
        out[cnt++] = u;
    }
    return cnt;
}

DBtcNetwork _BtcNetFromChainKey(DCStr chainKey, DBool fallbackTestnet)
{
    if (chainKey && chainKey[0])
    {
        if (DStdLib::stricmp(chainKey, "btc-testnet4") == 0) return DBTC_NET_TESTNET4;
        if (DStdLib::stricmp(chainKey, "btc-signet") == 0) return DBTC_NET_SIGNET;
        if (DStdLib::stricmp(chainKey, "btc-regtest") == 0) return DBTC_NET_REGTEST;
        if (DStdLib::stricmp(chainKey, "btc-testnet") == 0) return DBTC_NET_TESTNET3;
        if (DStdLib::stricmp(chainKey, "btc") == 0) return DBTC_NET_MAINNET;
    }
    return fallbackTestnet ? DBTC_NET_TESTNET4 : DBTC_NET_MAINNET;
}

DCStr _CanonicalBtcChainKey(DBtcNetwork net)
{
    switch (net)
    {
        case DBTC_NET_TESTNET3:
            return "btc-testnet";
        case DBTC_NET_TESTNET4:
            return "btc-testnet4";
        case DBTC_NET_SIGNET:
            return "btc-signet";
        case DBTC_NET_REGTEST:
            return "btc-regtest";
        case DBTC_NET_MAINNET:
        default:
            return "btc";
    }
}

DBool _ParseStrictIpv4Octets(DCStr s, DInt32 len, DByte out4[4])
{
    DStdLib::memset(out4, 0, 4);
    if (!s || len < 7 || len > 15) return false;
    DInt32 oct = 0;
    DInt32 pos = 0;
    while (pos < len && oct < 4)
    {
        DInt32 start = pos;
        while (pos < len && s[pos] != '.')
            ++pos;
        const DInt32 segLen = pos - start;
        if (segLen <= 0 || segLen > 3) return false;
        if (segLen > 1 && s[start] == '0') return false;
        DUInt32 val = 0;
        for (DInt32 i = start; i < pos; ++i)
        {
            if (s[i] < '0' || s[i] > '9') return false;
            val = val * 10u + (DUInt32)(s[i] - '0');
        }
        if (val > 255u) return false;
        out4[oct++] = (DByte)val;
        if (pos < len)
        {
            if (oct >= 4) return false;
            ++pos;
            if (pos >= len) return false;
        }
    }
    return oct == 4;
}

DBool _ParseStrictIpv6Bytes(DCStr s, DInt32 len, DByte out16[16])
{
    DStdLib::memset(out16, 0, 16);
    if (!s || len < 2 || len > 45) return false;
    DUInt16 head[8], tail[8];
    DStdLib::memset(head, 0, sizeof(head));
    DStdLib::memset(tail, 0, sizeof(tail));
    DInt32 headCnt = 0, tailCnt = 0;
    DBool sawDbl = false;
    DInt32 pos = 0;
    while (pos < len)
    {
        if (pos + 1 < len && s[pos] == ':' && s[pos + 1] == ':')
        {
            if (sawDbl) return false;
            sawDbl = true;
            pos += 2;
            if (pos == len) break;
            continue;
        }
        if (pos > 0)
        {
            if (s[pos] != ':') return false;
            ++pos;
            if (pos >= len) return false;
            if (s[pos] == ':')
            {
                if (sawDbl) return false;
                sawDbl = true;
                ++pos;
                if (pos == len) break;
                continue;
            }
        }
        DInt32 tokEnd = pos;
        DBool hasDot = false;
        while (tokEnd < len && s[tokEnd] != ':')
        {
            if (s[tokEnd] == '.') hasDot = true;
            ++tokEnd;
        }
        const DInt32 tokLen = tokEnd - pos;
        if (hasDot)
        {
            if (tokEnd != len) return false;
            DByte v4[4];
            DStdLib::memset(v4, 0, sizeof(v4));
            if (!_ParseStrictIpv4Octets(s + pos, tokLen, v4)) return false;
            const DUInt16 w0 = (DUInt16)(((DUInt16)v4[0] << 8) | v4[1]);
            const DUInt16 w1 = (DUInt16)(((DUInt16)v4[2] << 8) | v4[3]);
            if (sawDbl)
            {
                if (tailCnt + 2 > 8) return false;
                tail[tailCnt++] = w0;
                tail[tailCnt++] = w1;
            }
            else
            {
                if (headCnt + 2 > 8) return false;
                head[headCnt++] = w0;
                head[headCnt++] = w1;
            }
            pos = len;
            break;
        }
        if (tokLen <= 0 || tokLen > 4) return false;
        DUInt16 val = 0;
        for (DInt32 i = pos; i < tokEnd; ++i)
        {
            const char c = s[i];
            DUInt16 nib = 0;
            if (c >= '0' && c <= '9')
                nib = (DUInt16)(c - '0');
            else if (c >= 'a' && c <= 'f')
                nib = (DUInt16)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F')
                nib = (DUInt16)(c - 'A' + 10);
            else
                return false;
            val = (DUInt16)((val << 4) | nib);
        }
        if (sawDbl)
        {
            if (tailCnt >= 8) return false;
            tail[tailCnt++] = val;
        }
        else
        {
            if (headCnt >= 8) return false;
            head[headCnt++] = val;
        }
        pos = tokEnd;
    }
    if (sawDbl)
    {
        if (headCnt + tailCnt > 7) return false;
    }
    else
    {
        if (headCnt != 8) return false;
    }
    DUInt16 words[8];
    DStdLib::memset(words, 0, sizeof(words));
    for (DInt32 i = 0; i < headCnt; ++i)
        words[i] = head[i];
    for (DInt32 i = 0; i < tailCnt; ++i)
        words[8 - tailCnt + i] = tail[i];
    for (DInt32 i = 0; i < 8; ++i)
    {
        out16[i * 2] = (DByte)((words[i] >> 8) & 0xFFu);
        out16[i * 2 + 1] = (DByte)(words[i] & 0xFFu);
    }
    return true;
}

DBool _IsSafeP2pPeerEndpoint(const DStringA& peer, DStringA* errOut)
{
    if (errOut) errOut->Empty();
    const DInt32 len = peer.GetDataLength();
    if (len <= 0 || len > 256)
    {
        if (errOut) *errOut = "P2P peer address is empty or too long";
        return false;
    }
    DCStr s = peer.GetStr();
    for (DInt32 i = 0; i < len; ++i)
    {
        const char c = s[i];
        const DBool okC = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' ||
                          c == '-' || c == ':' || c == '[' || c == ']';
        if (!okC)
        {
            if (errOut) *errOut = "P2P peer address contains illegal characters (only host or host:port is allowed)";
            return false;
        }
    }

    auto checkPort = [](DCStr ps, DInt32 plen) -> DBool
    {
        if (!ps || plen <= 0 || plen > 5) return false;
        DUInt32 pv = 0;
        for (DInt32 i = 0; i < plen; ++i)
        {
            if (ps[i] < '0' || ps[i] > '9') return false;
            pv = pv * 10u + (DUInt32)(ps[i] - '0');
        }
        return pv >= 1u && pv <= 65535u;
    };

    DStringA host;
    DBool isBracketedIpv6 = false;
    if (s[0] == '[')
    {
        const DInt32 rbr = peer.Find(']');
        if (rbr <= 1)
        {
            if (errOut) *errOut = "Invalid P2P IPv6 peer address format";
            return false;
        }
        host = peer.Mid(1, rbr - 1);
        isBracketedIpv6 = true;
        if (rbr + 1 < len)
        {
            if (s[rbr + 1] != ':' || !checkPort(s + rbr + 2, len - rbr - 2))
            {
                if (errOut) *errOut = "Invalid P2P IPv6 peer port";
                return false;
            }
        }
    }
    else
    {
        if (peer.Find('[') >= 0 || peer.Find(']') >= 0)
        {
            if (errOut) *errOut = "Invalid brackets in P2P peer address";
            return false;
        }
        DInt32 colonCnt = 0;
        DInt32 lastColon = -1;
        for (DInt32 i = 0; i < len; ++i)
        {
            if (s[i] == ':')
            {
                ++colonCnt;
                lastColon = i;
            }
        }
        if (colonCnt > 1)
        {
            if (errOut) *errOut = "IPv6 P2P addresses must be enclosed in brackets, e.g., [::1]:8333";
            return false;
        }
        if (colonCnt == 1)
        {
            if (lastColon <= 0 || !checkPort(s + lastColon + 1, len - lastColon - 1))
            {
                if (errOut) *errOut = "Invalid P2P peer port";
                return false;
            }
            host = peer.Left(lastColon);
        }
        else
        {
            host = peer;
        }
    }

    const DInt32 hLen = host.GetDataLength();
    if (hLen <= 0 || hLen > 253)
    {
        if (errOut) *errOut = "Invalid P2P peer hostname";
        return false;
    }
    DStringA lowHost;
    lowHost.Reserve((DUInt32)(hLen + 1));
    for (DInt32 i = 0; i < hLen; ++i)
    {
        char c = host.GetStr()[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        char ch[2] = { c, 0 };
        lowHost.Append(ch);
    }

    if (lowHost.Find("metadata") >= 0 || lowHost == "instance-data")
    {
        if (errOut) *errOut = "Connecting to cloud metadata addresses as P2P peers is forbidden";
        return false;
    }

    if (isBracketedIpv6)
    {
        DByte ip6[16];
        DStdLib::memset(ip6, 0, sizeof(ip6));
        if (!_ParseStrictIpv6Bytes(lowHost.GetStr(), hLen, ip6))
        {
            if (errOut) *errOut = "Invalid P2P IPv6 peer address format";
            return false;
        }
        DBool allZero = true;
        for (DInt32 i = 0; i < 16; ++i)
        {
            if (ip6[i] != 0u) allZero = false;
        }
        // 拦截 :: 未指定地址、fe80::/10 链路本地地址
        if (allZero || (ip6[0] == 0xFEu && (ip6[1] & 0xC0u) == 0x80u))
        {
            if (errOut) *errOut = "Connecting to unspecified or link-local IPv6 addresses as P2P peers is forbidden";
            return false;
        }
        // 拦截 ::ffff:0:0/96 (IPv4 映射)、::/96 (IPv4 兼容) 与 64:ff9b::/96 (NAT64) 中的 0.0.0.0/8 与 169.254.0.0/16
        DBool zeroPrefix10 = true;
        for (DInt32 i = 0; i < 10; ++i)
        {
            if (ip6[i] != 0u) zeroPrefix10 = false;
        }
        const DBool isV4Mapped = zeroPrefix10 && ip6[10] == 0xFFu && ip6[11] == 0xFFu;
        const DBool isV4Compat = zeroPrefix10 && ip6[10] == 0u && ip6[11] == 0u &&
                                 !(ip6[12] == 0u && ip6[13] == 0u && ip6[14] == 0u && ip6[15] <= 1u);
        DBool isNat64 = (ip6[0] == 0x00u && ip6[1] == 0x64u && ip6[2] == 0xFFu && ip6[3] == 0x9Bu);
        for (DInt32 i = 4; i < 12 && isNat64; ++i)
        {
            if (ip6[i] != 0u) isNat64 = false;
        }
        if (isV4Mapped || isV4Compat || isNat64)
        {
            if (ip6[12] == 0u || (ip6[12] == 169u && ip6[13] == 254u))
            {
                if (errOut) *errOut = "Connecting to IPv6 addresses mapped to 0.0.0.0/8 or 169.254.0.0/16 is forbidden";
                return false;
            }
        }
        return true;
    }

    DCStr hs = lowHost.GetStr();
    if (hs[0] == '.' || hs[hLen - 1] == '.' || hs[0] == '-' || hs[hLen - 1] == '-' || lowHost.Find("..") >= 0 ||
        lowHost.Find("169.254.") >= 0)
    {
        if (errOut) *errOut = "Connecting to invalid hostnames or reserved cloud metadata addresses as P2P peers is forbidden";
        return false;
    }

    // 拆分标签检测所有纯数值 / 十六进制 / 八进制 / 简写 IPv4 混淆形式 (如 2852039166 / 0xa9fea9fe / 0251.0376...)
    DInt32 labelCnt = 0;
    DBool allNumericOrHex = true;
    DBool anyHexOrLeadingZero = false;
    DInt32 pos = 0;
    while (pos < hLen)
    {
        DInt32 end = pos;
        while (end < hLen && hs[end] != '.')
            ++end;
        const DInt32 lLen = end - pos;
        if (lLen <= 0)
        {
            if (errOut) *errOut = "P2P peer hostname contains an empty label";
            return false;
        }
        ++labelCnt;
        DBool isDec = true;
        for (DInt32 i = pos; i < end; ++i)
        {
            if (hs[i] < '0' || hs[i] > '9') isDec = false;
        }
        DBool isHex = (lLen > 2 && hs[pos] == '0' && hs[pos + 1] == 'x');
        for (DInt32 i = pos + 2; i < end && isHex; ++i)
        {
            const char c = hs[i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) isHex = false;
        }
        if (isHex || (isDec && lLen > 1 && hs[pos] == '0')) anyHexOrLeadingZero = true;
        if (!isDec && !isHex) allNumericOrHex = false;
        pos = (end < hLen) ? (end + 1) : end;
    }

    if (allNumericOrHex)
    {
        if (labelCnt != 4 || anyHexOrLeadingZero)
        {
            if (errOut) *errOut = "Obfuscated decimal, hex, octal, or shorthand IPv4 addresses are forbidden";
            return false;
        }
        DByte v4[4];
        DStdLib::memset(v4, 0, sizeof(v4));
        if (!_ParseStrictIpv4Octets(hs, hLen, v4))
        {
            if (errOut) *errOut = "Invalid P2P IPv4 address format";
            return false;
        }
        if (v4[0] == 0u || (v4[0] == 169u && v4[1] == 254u))
        {
            if (errOut) *errOut = "Connecting to 0.0.0.0/8 or 169.254.0.0/16 reserved/link-local addresses is forbidden";
            return false;
        }
    }
    return true;
}

DBool _BroadcastRawTxAnyBackend(const DStringA& endpointUrl, const DStringA& apiKey, const DByte* rawBytes,
                                       DInt32 rawLen, DBool allowSelfSigned, DStringA& txidOut, DStringA& errOut)
{
    txidOut.Empty();
    errOut.Empty();
    const DBtcBackendKind bk = DBtcBackend::DetectKind(endpointUrl.GetStr());
    if (bk == DBTC_BACKEND_ELECTRUM_TLS || bk == DBTC_BACKEND_ELECTRUM_TCP)
    {
        DBtcBackendConfig bcfg;
        bcfg.endpointUrl = endpointUrl;
        bcfg.proxyUrl = WBStore::GetProxyUrl();
        bcfg.allowSelfSigned = allowSelfSigned;
        DStringA rawHex = DBtcNode::BuildBroadcastHexBody(rawBytes, rawLen);
        return DBtcBackend::ElectrumBroadcast(bcfg, rawHex.GetStr(), txidOut, errOut);
    }
    if (bk == DBTC_BACKEND_BITCOIN_CORE_RPC)
    {
        DBtcBackendConfig bcfg;
        bcfg.endpointUrl = endpointUrl;
        bcfg.proxyUrl = WBStore::GetProxyUrl();
        DStringA rawHex = DBtcNode::BuildBroadcastHexBody(rawBytes, rawLen);
        return DBtcBackend::CoreSendRawTx(bcfg, rawHex.GetStr(), txidOut, errOut);
    }
    DBtcNodeConfig cfg;
    cfg.baseUrl = endpointUrl;
    cfg.apiKey = DStringA(apiKey.GetStr(), apiKey.GetDataLength());
    cfg.proxyUrl = WBStore::GetProxyUrl();
    DBtcBroadcast br;
    const DBool ok = DBtcNode::BroadcastRawTx(cfg, rawBytes, rawLen, br);
    cfg.apiKey.Zero();
    if (!ok)
    {
        errOut = br.message.IsEmpty() ? DStringA("BTC node broadcast failed") : br.message;
        return false;
    }
    txidOut = br.txid;
    return true;
}

DStringA _FormatSignedTxWithAnatomyJson(const DBtcSignedTx& stx, DBool testnet, DBool broadcasted,
                                               const DStringA& explorerUrl)
{
    DStringA rawHex = DBtcNode::BuildBroadcastHexBody(stx.rawBytes, stx.rawLen);
    DBtcDecodedTx* dec = ::new (DNewNothrow) DBtcDecodedTx();
    if (dec) DBtcInspector::DecodeRawTx(stx.rawBytes, stx.rawLen, testnet, *dec, NULL);

    DStringA out("{\"ok\":true,\"broadcasted\":");
    out.Append(HAJson::Bool(broadcasted));
    out.Append(",\"txIdOrHash\":\"");
    out.Append(HAJson::Esc(stx.txidHex));
    out.Append("\",\"txid\":\"");
    out.Append(HAJson::Esc(stx.txidHex));
    out.Append("\",\"rawTxEncoded\":\"");
    out.Append(HAJson::Esc(rawHex));
    out.Append("\",\"rawTxHex\":\"");
    out.Append(HAJson::Esc(rawHex));
    out.Append("\",\"vsize\":");
    out.Append(_FmtU64Plain((DUInt64)stx.vsize));
    out.Append(",\"feeSats\":");
    out.Append(_FmtU64Quoted(stx.feeSats));
    out.Append(",\"feeBtc\":\"");
    out.Append(HAJson::Esc(_FormatSatsAsBtc(stx.feeSats)));
    out.Append("\",\"changeSats\":");
    out.Append(_FmtU64Quoted(stx.changeSats));
    out.Append(",\"totalInSats\":");
    out.Append(_FmtU64Quoted(stx.totalInSats));
    out.Append(",\"totalOutSats\":");
    out.Append(_FmtU64Quoted(stx.totalOutSats));
    if (!explorerUrl.IsEmpty())
    {
        out.Append(",\"explorerUrl\":\"");
        out.Append(HAJson::Esc(explorerUrl));
        out.Append("\"");
    }
    if (dec && dec->ok)
    {
        out.Append(",\"decoded\":");
        out.Append(_FormatDecodedTxJson(*dec));
    }
    out.Append("}");
    delete dec;
    return out;
}


DBool _IsSafeLocalFilePath(const DStringA& p)
{
    const DInt32 n = p.GetDataLength();
    if (n <= 0 || n > 4096) return false;
    DCStr s = p.GetStr();
    if ((s[0] == '\\' && s[1] == '\\') || (s[0] == '/' && s[1] == '/')) return false;
    if (DStdLib::strstr(s, "://") != NULL) return false;
    for (DInt32 i = 0; i < n; ++i)
    {
        if ((DByte)s[i] < 0x20) return false;
    }
    return true;
}

DBool _HexToDynamicBuf(DCStr hex, DBuffer& out, DInt32 maxBytes)
{
    out = DBuffer();
    if (!hex) return false;
    while (*hex == ' ' || *hex == '\t' || *hex == '\r' || *hex == '\n')
        ++hex;
    if (hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) hex += 2;
    DInt32 len = 0;
    while (hex[len] && hex[len] != ' ' && hex[len] != '\t' && hex[len] != '\r' && hex[len] != '\n')
        ++len;
    if (len == 0 || (len & 1) != 0 || (len / 2) > maxBytes) return false;
    DBuffer buf(len / 2);
    if ((DInt32)buf.GetSize() != len / 2) return false;
    if (!_HexToBytesStrict(DStringA(hex, len).GetStr(), buf.GetBuf(), len / 2)) return false;
    out = buf;
    return true;
}


DStringA _FormatPsbtSummaryJson(const DBtcPsbtInspectSummary& sum, const DStringA& psbtBase64, DInt32 addedSigs)
{
    DStringA out("{\"psbtBase64\":\"");
    out.Append(HAJson::Esc(psbtBase64));
    out.Append("\",\"psbtVersion\":");
    out.Append(HAJson::Num((DInt32)sum.psbtVersion));
    out.Append(",\"addedSigs\":");
    out.Append(HAJson::Num(addedSigs));
    out.Append(",\"txid\":\"");
    out.Append(HAJson::Esc(sum.txidHex));
    out.Append("\",\"totalInSats\":");
    out.Append(_FmtU64Quoted(sum.totalInSats));
    out.Append(",\"totalInBtc\":\"");
    out.Append(HAJson::Esc(_FormatSatsAsBtc(sum.totalInSats)));
    out.Append("\",\"totalOutSats\":");
    out.Append(_FmtU64Quoted(sum.totalOutSats));
    out.Append(",\"totalOutBtc\":\"");
    out.Append(HAJson::Esc(_FormatSatsAsBtc(sum.totalOutSats)));
    out.Append("\",\"feeSats\":");
    out.Append(_FmtU64Quoted(sum.feeSats));
    out.Append(",\"feeBtc\":\"");
    out.Append(HAJson::Esc(_FormatSatsAsBtc(sum.feeSats)));
    out.Append("\",\"estimatedVSize\":");
    out.Append(_FmtU64Plain((DUInt64)sum.estimatedVSize));
    out.Append(",\"feeRateSatVb\":");
    out.Append(_FmtU64Plain(sum.feeRateSatVb));
    out.Append(",\"threshold\":");
    out.Append(HAJson::Num(sum.threshold));
    out.Append(",\"totalCosigners\":");
    out.Append(HAJson::Num(sum.totalCosigners));
    out.Append(",\"minSignedCount\":");
    out.Append(HAJson::Num(sum.minSignedCount));
    out.Append(",\"maxSignedCount\":");
    out.Append(HAJson::Num(sum.maxSignedCount));
    out.Append(",\"readyToFinalize\":");
    out.Append(HAJson::Bool(sum.readyToFinalize));
    out.Append(",\"alreadyFinalized\":");
    out.Append(HAJson::Bool(sum.alreadyFinalized));
    out.Append(",\"inputs\":[");
    for (DInt32 i = 0; i < sum.inputCount; ++i)
    {
        if (i > 0) out.Append(",");
        const DBtcPsbtInputSummary& is = sum.inputs[i];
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
    for (DInt32 i = 0; i < sum.outputCount; ++i)
    {
        if (i > 0) out.Append(",");
        const DBtcPsbtOutputSummary& os = sum.outputs[i];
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
    return out;
}


DInt32 _ParseHexTokenList(const DStringA& text, DInt32 bytesPerItem, DByte* outFlat, DInt32 maxItems)
{
    if (text.IsEmpty() || bytesPerItem <= 0 || !outFlat || maxItems <= 0) return 0;
    DInt32 cnt = 0;
    DCStr p = text.GetStr();
    while (*p != 0)
    {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ',' || *p == ';')
            ++p;
        if (*p == 0) break;
        if (cnt >= maxItems) return -2;
        DCStr start = p;
        while (*p != 0 && *p != '\r' && *p != '\n' && *p != ',' && *p != ';' && *p != ' ' && *p != '\t')
            ++p;
        DStringA tok(start, (DInt32)(p - start));
        tok.Trim();
        if (tok.IsEmpty()) continue;
        if (!_HexToBytesStrict(tok.GetStr(), outFlat + (DSizeT)cnt * (DSizeT)bytesPerItem, bytesPerItem)) return -1;
        ++cnt;
    }
    return cnt;
}

DBool _ResolveBtcRpcUrl(DCStr a, DBool testnet, DStringA& chainKeyOut, DStringA& rpcUrlOut,
                               DStringA& explorerPrefixOut, DStringA& errOut)
{
    DStringA reqChain = HAJson::Str(a, "chain");
    reqChain.Trim();
    if (reqChain == "btc" || reqChain == "btc-testnet" || reqChain == "btc-testnet4" || reqChain == "btc-signet" ||
        reqChain == "btc-regtest")
        chainKeyOut = reqChain;
    else
        chainKeyOut = testnet ? DStringA("btc-testnet") : DStringA("btc");
    const DWeb3ChainPreset* preset = DWeb3Engine::FindChain(chainKeyOut.GetStr());
    if (!preset)
    {
        errOut = "Matching BTC network configuration not found";
        return false;
    }
    rpcUrlOut = HAJson::Str(a, "rpcUrl");
    rpcUrlOut.Trim();
    if (rpcUrlOut.IsEmpty()) rpcUrlOut = WBStore::GetCustomRpc(preset->key);
    if (rpcUrlOut.IsEmpty()) rpcUrlOut = preset->defaultRpcUrl;
    if (!_IsAllowedRpcEndpointUrl(rpcUrlOut, &errOut)) return false;
    explorerPrefixOut = preset->explorerTxPrefix;
    return true;
}


}  // namespace WBBridgeDetail

using namespace WBBridgeDetail;

static DVoid _OnOpenUrl(DCStr args, DWebReply rep, DVoid*)
{
    if (WBStore::IsAirGapMode())
    {
        rep.Reject("EAIRGAP", "Air-Gap offline signing mode is enabled; opening external browser links is blocked");
        return;
    }
    DStringA u = HAJson::Str(args ? args : "", "url");
    DCStr p = u.GetStr();
    DBool ok = (DStdLib::strncmp(p, "https://", 8) == 0);
    if (!ok)
    {
        rep.Reject("ESCHEME", "Only encrypted https:// external URLs are allowed");
        return;
    }
    if (g_host) g_host->OpenUrl(p);
    rep.Resolve("{}");
}

static DVoid _OnCrashStatus(DCStr, DWebReply rep, DVoid*)
{
    rep.Resolve(LPCrash::BuildStatusJson().GetStr());
}

static DVoid _OnCrashClear(DCStr, DWebReply rep, DVoid*)
{
    LPCrash::ClearPreviousCrash();
    rep.Resolve("{\"ok\":true}");
}

static DBool _IsAllowedUiLangTag(DCStr tag)
{
    if (!tag || !tag[0]) return false;
    static const char* const kAllowed[] = {
        "auto", "en",    "zh-CN", "zh-TW", "ja", "ko", "es", "fr", "de", "pt-BR",
        "ru",   "it",    "nl",    "pl",    "tr", "vi", "th", "id", "uk", "ar", "hi",
    };
    for (DInt32 i = 0; i < (DInt32)(sizeof(kAllowed) / sizeof(kAllowed[0])); ++i)
    {
        if (DStdLib::strcmp(tag, kAllowed[i]) == 0) return true;
    }
    return false;
}

static DStringA _GetSystemUiLangTag()
{
    char sysBuf[64];
    DStdLib::memset(sysBuf, 0, sizeof(sysBuf));
    if (DBaseAPI::GetUILanguage(sysBuf, (DInt32)sizeof(sysBuf)) && sysBuf[0])
    {
        return DStringA(sysBuf);
    }
    return DStringA("en");
}

static DVoid _OnGetLang(DCStr, DWebReply rep, DVoid*)
{
    DStringA saved = WBStore::LangTag();
    if (!_IsAllowedUiLangTag(saved.GetStr())) saved = DStringA("auto");
    DStringA sys = _GetSystemUiLangTag();
    DStringA j("{\"lang\":\"");
    j.Append(HAJson::Esc(saved));
    j.Append("\",\"systemLang\":\"");
    j.Append(HAJson::Esc(sys));
    j.Append("\"}");
    rep.Resolve(j.GetStr());
}

static DVoid _OnSetLang(DCStr args, DWebReply rep, DVoid*)
{
    DStringA tag = HAJson::Str(args ? args : "", "lang");
    if (!_IsAllowedUiLangTag(tag.GetStr()))
    {
        rep.Reject("EINVALID", "Unsupported language tag");
        return;
    }
    if (!WBStore::SetLangTag(tag.GetStr()))
    {
        rep.Reject("EIO", "Failed to save language preference");
        return;
    }
    DI18N::SetLang(DI18N::FromTag(tag.GetStr()));
    DStringA sys = _GetSystemUiLangTag();
    DStringA j("{\"ok\":true,\"lang\":\"");
    j.Append(HAJson::Esc(tag));
    j.Append("\",\"systemLang\":\"");
    j.Append(HAJson::Esc(sys));
    j.Append("\"}");
    rep.Resolve(j.GetStr());
}


static DVoid _OnChains(DCStr, DWebReply rep, DVoid*)
{
    DStringA j("[");
    DInt32 n = DWeb3Engine::GetBuiltinChainCount();
    DBool first = true;
    for (DInt32 i = 0; i < n; ++i)
    {
        const DWeb3ChainPreset* p = DWeb3Engine::GetBuiltinChain(i);
        if (!_FlavorAllowsChain(p)) continue;
        if (!first) j.Append(",");
        first = false;
        const char* fam = DWeb3Engine::FamilyName(p->family);
        j.Append("{\"id\":\"");
        j.Append(HAJson::Esc(p->key));
        j.Append("\",\"displayName\":\"");
        j.Append(HAJson::Esc(p->name));
        j.Append("\",\"family\":\"");
        j.Append(fam);
        j.Append("\",\"chainId\":\"\",");
        j.Append("\"isTestnet\":");
        j.Append(HAJson::Bool(p->isTestnet));
        j.Append(",\"symbol\":\"");
        j.Append(HAJson::Esc(p->symbol));
        j.Append("\",\"decimals\":");
        j.Append(HAJson::Num(p->decimals));
        j.Append(",\"defaultRpcUrl\":\"");
        j.Append(HAJson::Esc(p->defaultRpcUrl));
        j.Append("\",\"customRpcUrl\":\"");
        DStringA customRpc = WBStore::GetCustomRpc(p->key);
        DStringA safeCustomRpc = customRpc.IsEmpty() ? DStringA() : WBStore::RedactRpcUrl(customRpc.GetStr());
        j.Append(HAJson::Esc(safeCustomRpc));
        customRpc.Zero();
        customRpc.Empty();
        j.Append("\",\"explorerTxPrefix\":\"");
        j.Append(HAJson::Esc(p->explorerTxPrefix));
        j.Append("\"}");
    }
    j.Append("]");
    rep.Resolve(j.GetStr());
}

static DVoid _OnSaveCustomRpc(DCStr args, DWebReply rep, DVoid*)
{
    if (WBStore::IsLocalVaultLocked())
    {
        rep.Reject("ELOCKED", "Local vault is locked; unlock it before changing custom RPC settings");
        return;
    }
    DCStr a = args ? args : "";
    DStringA chainKey = HAJson::Str(a, "chain");
    if (chainKey.IsEmpty()) chainKey = WB_DEFAULT_CHAIN;
    DStringA rpcUrl = HAJson::Str(a, "rpcUrl");
    rpcUrl.Trim();
    const DWeb3ChainPreset* preset = DWeb3Engine::FindChain(chainKey.GetStr());
    if (preset == NULL || !_FlavorAllowsChain(preset))
    {
        rpcUrl.Zero();
        rpcUrl.Empty();
        rep.Reject("ECHAIN", "Target chain is not supported in this wallet build");
        return;
    }
    if (!rpcUrl.IsEmpty())
    {
        DStringA urlErr;
        if (!_IsAllowedRpcEndpointUrl(rpcUrl, &urlErr))
        {
            rpcUrl.Zero();
            rpcUrl.Empty();
            rep.Reject("ESCHEME", urlErr.GetStr());
            return;
        }
    }
    if (!WBStore::SetCustomRpc(preset->key, rpcUrl.GetStr()))
    {
        rpcUrl.Zero();
        rpcUrl.Empty();
        rep.Reject("ENOSECRET", "Failed to securely save custom RPC to the system credential store");
        return;
    }
    rpcUrl.Zero();
    rpcUrl.Empty();
    rep.Resolve("{\"ok\":true}");
}

static DVoid _OnGetProxy(DCStr, DWebReply rep, DVoid*)
{
    DStringA raw = WBStore::GetProxyUrl();
    const DBool configured = !raw.IsEmpty();
    DStringA masked = configured ? WBStore::RedactProxyUrl(raw.GetStr()) : DStringA();
    raw.Zero();
    raw.Empty();
    DStringA j("{\"configured\":");
    j.Append(HAJson::Bool(configured));
    j.Append(",\"maskedUrl\":\"");
    j.Append(HAJson::Esc(masked));
    j.Append("\"}");
    rep.Resolve(j.GetStr());
}

static DVoid _OnSaveProxy(DCStr args, DWebReply rep, DVoid*)
{
    if (WBStore::IsLocalVaultLocked())
    {
        rep.Reject("ELOCKED", "Local vault is locked; unlock it before changing proxy settings");
        return;
    }
    DCStr a = args ? args : "";
    DStringA proxyUrl = HAJson::Str(a, "proxyUrl");
    proxyUrl.Trim();
    DStringA err;
    if (!WBStore::SetProxyUrl(proxyUrl.GetStr(), &err))
    {
        proxyUrl.Zero();
        proxyUrl.Empty();
        rep.Reject("EPROXY", err.IsEmpty() ? "Invalid proxy URL format or failed to save to the system credential store" : err.GetStr());
        return;
    }
    const DBool configured = !proxyUrl.IsEmpty();
    DStringA masked = configured ? WBStore::RedactProxyUrl(proxyUrl.GetStr()) : DStringA();
    proxyUrl.Zero();
    proxyUrl.Empty();
    DStringA j("{\"ok\":true,\"configured\":");
    j.Append(HAJson::Bool(configured));
    j.Append(",\"maskedUrl\":\"");
    j.Append(HAJson::Esc(masked));
    j.Append("\"}");
    rep.Resolve(j.GetStr());
}

static DVoid _OnNetLogs(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    DInt32 limit = (DInt32)HAJson::Int(a, "limit", 128);
    if (limit < 1) limit = 1;
    if (limit > 128) limit = 128;

    DWeb3NetLogEntry* buf = ::new (DNewNothrow) DWeb3NetLogEntry[limit];
    if (!buf)
    {
        rep.Reject("ENOMEM", "Out of memory");
        return;
    }
    DUInt64 total = 0;
    const DInt32 n = DWeb3Engine::GetNetLogs(buf, limit, &total);

    DStringA j("{\"total\":");
    j.Append(_FmtU64Plain(total));
    j.Append(",\"items\":[");
    for (DInt32 i = 0; i < n; ++i)
    {
        if (i > 0) j.Append(",");
        const DWeb3NetLogEntry& e = buf[i];
        j.Append("{\"seq\":");
        j.Append(_FmtU64Plain(e.seq));
        j.Append(",\"time\":\"");
        j.Append(HAJson::Esc(e.timeText));
        j.Append("\",\"chain\":\"");
        j.Append(HAJson::Esc(e.chain));
        j.Append("\",\"method\":\"");
        j.Append(HAJson::Esc(e.method));
        j.Append("\",\"operation\":\"");
        j.Append(HAJson::Esc(e.operation));
        j.Append("\",\"url\":\"");
        j.Append(HAJson::Esc(e.url));
        j.Append("\",\"proxy\":\"");
        j.Append(HAJson::Esc(e.proxy));
        j.Append("\",\"status\":");
        j.Append(HAJson::Num(e.statusCode));
        j.Append(",\"durationMs\":");
        j.Append(_FmtU64Plain(e.durationMs));
        j.Append(",\"ok\":");
        j.Append(HAJson::Bool(e.ok));
        j.Append(",\"request\":\"");
        j.Append(HAJson::Esc(e.requestBody));
        j.Append("\",\"response\":\"");
        j.Append(HAJson::Esc(e.responseBody));
        j.Append("\",\"error\":\"");
        j.Append(HAJson::Esc(e.error));
        j.Append("\"}");
    }
    j.Append("]}");
    delete[] buf;
    rep.Resolve(j.GetStr());
}

static DVoid _OnNetLogsClear(DCStr, DWebReply rep, DVoid*)
{
    DWeb3Engine::ClearNetLogs();
    rep.Resolve("{\"ok\":true}");
}

static DVoid _OnListContacts(DCStr, DWebReply rep, DVoid*)
{
    DStringA j("[");
    DInt32 n = WBStore::ContactCount();
    DBool first = true;
    for (DInt32 i = 0; i < n; ++i)
    {
        WBContact c;
        if (!WBStore::GetContact(i, &c)) continue;
        if (!first) j.Append(",");
        first = false;
        j.Append("{\"id\":\"");
        j.Append(HAJson::Esc(c.id));
        j.Append("\",\"name\":\"");
        j.Append(HAJson::Esc(c.name));
        j.Append("\",\"family\":\"");
        j.Append(HAJson::Esc(c.family));
        j.Append("\",\"address\":\"");
        j.Append(HAJson::Esc(c.address));
        j.Append("\",\"note\":\"");
        j.Append(HAJson::Esc(c.note));
        j.Append("\"}");
    }
    j.Append("]");
    rep.Resolve(j.GetStr());
}

static DVoid _OnSaveContact(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    WBContact c;
    c.id = HAJson::Str(a, "id");
    c.name = HAJson::Str(a, "name");
    c.family = HAJson::Str(a, "family");
    c.address = HAJson::Str(a, "address");
    c.note = HAJson::Str(a, "note");
    if (c.name.IsEmpty() || c.address.IsEmpty())
    {
        rep.Reject("ECONTACT", "Please enter contact name and address");
        return;
    }
    DWeb3ChainFamily fam = DWeb3Engine::ParseFamily(c.family.GetStr());
    DStringA canon;
    DBool addrValid = (fam != DWEB3_FAMILY_UNKNOWN && _FlavorAllowsFamily(fam) &&
                       DWeb3Engine::ValidateAddress(fam, c.address.GetStr(), &canon));
    if (!addrValid && fam == DWEB3_FAMILY_BTC && _FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        DByte spScan[33], spSpend[33];
        if (DBtcPrivacy::ParseSilentPaymentAddress(c.address.GetStr(), spScan, spSpend, NULL, NULL))
        {
            canon = c.address;
            canon.Trim();
            canon.MakeLower();
            addrValid = true;
        }
    }
    if (!addrValid)
    {
        rep.Reject("EADDR", "Invalid contact address format or wrong chain");
        return;
    }
    c.address = canon;
    DStringA savedId = WBStore::UpsertContact(c);
    if (savedId.IsEmpty())
    {
        rep.Reject("ESTORE", "Failed to save contact");
        return;
    }
    DStringA j("{\"id\":\"");
    j.Append(HAJson::Esc(savedId));
    j.Append("\",\"address\":\"");
    j.Append(HAJson::Esc(c.address));
    j.Append("\"}");
    rep.Resolve(j.GetStr());
}

static DVoid _OnRemoveContact(DCStr args, DWebReply rep, DVoid*)
{
    DStringA id = HAJson::Str(args ? args : "", "id");
    if (!WBStore::RemoveContact(id))
    {
        rep.Reject("EREMOVE", "Failed to delete contact");
        return;
    }
    rep.Resolve("{}");
}

static DVoid _OnListTxHistory(DCStr, DWebReply rep, DVoid*)
{
    DStringA j("[");
    DInt32 n = WBStore::TxRecordCount();
    DBool first = true;
    for (DInt32 i = 0; i < n; ++i)
    {
        WBTxRecord r;
        if (!WBStore::GetTxRecord(i, &r)) continue;
        if (!first) j.Append(",");
        first = false;
        j.Append("{\"txid\":\"");
        j.Append(HAJson::Esc(r.txid));
        j.Append("\",\"chain\":\"");
        j.Append(HAJson::Esc(r.chain));
        j.Append("\",\"fromAddress\":\"");
        j.Append(HAJson::Esc(r.fromAddress));
        j.Append("\",\"toAddress\":\"");
        j.Append(HAJson::Esc(r.toAddress));
        j.Append("\",\"amount\":\"");
        j.Append(HAJson::Esc(r.amount));
        j.Append("\",\"symbol\":\"");
        j.Append(HAJson::Esc(r.symbol));
        j.Append("\",\"status\":\"");
        j.Append(HAJson::Esc(r.status));
        j.Append("\",\"rawHex\":\"");
        j.Append(HAJson::Esc(r.rawHex));
        j.Append("\",\"timestampSec\":");
        j.Append(HAJson::Num(r.timestampSec));
        j.Append("}");
    }
    j.Append("]");
    rep.Resolve(j.GetStr());
}

static DVoid _OnClearTxHistory(DCStr, DWebReply rep, DVoid*)
{
    WBStore::ClearTxRecords();
    rep.Resolve("{}");
}

static DVoid _OnListWallets(DCStr, DWebReply rep, DVoid*)
{
    DStringA j("[");
    DInt32 n = WBStore::Count();
    DBool first = true;
    for (DInt32 i = 0; i < n; ++i)
    {
        WBWallet w;
        if (!WBStore::Get(i, &w)) continue;
        if (!first) j.Append(",");
        first = false;
        j.Append("{\"id\":\"");
        j.Append(HAJson::Esc(w.id));
        j.Append("\",\"name\":\"");
        j.Append(HAJson::Esc(w.name));
        DStringA btcTestnetAddr;
        if (w.btcIsMultisig)
        {
            if (w.btcMultisigTestnet) btcTestnetAddr = w.btcAddress;
        }
        else if (!w.btcAddress.IsEmpty())
        {
            DBtcAddrInfo bi;
            if (DBtcAddress::ParseAddress(w.btcAddress.GetStr(), bi) && bi.programLen == DBTC_HASH160_SIZE)
                btcTestnetAddr = DBtcAddress::ToBech32P2WPKH(bi.program, true);
        }
        DStringA btcTestnetTaprootAddr;
        if (!w.btcIsMultisig && !w.btcTaprootAddress.IsEmpty())
        {
            DBtcAddrInfo bti;
            if (DBtcAddress::ParseAddress(w.btcTaprootAddress.GetStr(), bti) && bti.programLen == 32)
                btcTestnetTaprootAddr = DBtcAddress::ToBech32mP2TR(bti.program, true);
        }
        const DBool hasOwnSec = WBStore::HasSecret(w.id);
        const DBool hasLocalSigner =
            hasOwnSec || (!w.btcMultisigLocalWalletId.IsEmpty() && WBStore::HasSecret(w.btcMultisigLocalWalletId));
        j.Append("\",\"btcAddress\":\"");
        j.Append(HAJson::Esc(w.btcAddress));
        j.Append("\",\"btcTestnetAddress\":\"");
        j.Append(HAJson::Esc(btcTestnetAddr));
        j.Append("\",\"btcTaprootAddress\":\"");
        j.Append(HAJson::Esc(w.btcTaprootAddress));
        j.Append("\",\"btcTestnetTaprootAddress\":\"");
        j.Append(HAJson::Esc(btcTestnetTaprootAddr));
        j.Append("\",\"btcPreferTaproot\":");
        j.Append(HAJson::Bool(w.btcPreferTaproot));
        j.Append(",\"btcDefaultAddrKind\":");
        j.Append(HAJson::Num(w.btcDefaultAddrKind));
        j.Append(",\"btcLedgerWalletIdHex\":\"");
        j.Append(HAJson::Esc(w.btcLedgerWalletIdHex));
        j.Append("\",\"btcLedgerHmacHex\":\"");
        j.Append(HAJson::Esc(w.btcLedgerHmacHex));
        j.Append("\",\"btcIsMultisig\":");
        j.Append(HAJson::Bool(w.btcIsMultisig));
        j.Append(",\"btcMultisigM\":");
        j.Append(HAJson::Num(w.btcMultisigM));
        j.Append(",\"btcMultisigN\":");
        j.Append(HAJson::Num(w.btcMultisigN));
        j.Append(",\"btcMultisigTestnet\":");
        j.Append(HAJson::Bool(w.btcMultisigTestnet));
        j.Append(",\"btcMultisigDescriptor\":\"");
        j.Append(HAJson::Esc(w.btcMultisigDescriptor));
        j.Append("\",\"btcMultisigLocalWalletId\":\"");
        j.Append(HAJson::Esc(w.btcMultisigLocalWalletId));
        j.Append("\",\"btcMultisigHasLocalSigner\":");
        j.Append(HAJson::Bool(hasLocalSigner));
        j.Append(",\"btcIsWatchOnly\":");
        j.Append(HAJson::Bool(w.btcIsWatchOnly));
        j.Append(",\"btcSingleDescriptor\":\"");
        j.Append(HAJson::Esc(w.btcSingleDescriptor));
        j.Append("\",\"btcWatchOnlyKind\":");
        j.Append(HAJson::Num(w.btcWatchOnlyKind));
        j.Append(",\"btcWatchOnlyTestnet\":");
        j.Append(HAJson::Bool(w.btcWatchOnlyTestnet));
        j.Append(",\"btcIsMiniscript\":");
        j.Append(HAJson::Bool(w.btcIsMiniscript));
        j.Append(",\"btcMiniscriptIsTapscript\":");
        j.Append(HAJson::Bool(w.btcMiniscriptIsTapscript));
        j.Append(",\"btcMiniscriptTestnet\":");
        j.Append(HAJson::Bool(w.btcMiniscriptTestnet));
        j.Append(",\"btcMiniscriptPolicy\":\"");
        j.Append(HAJson::Esc(w.btcMiniscriptPolicy));
        j.Append("\",\"btcTapscriptInternalKey\":\"");
        j.Append(HAJson::Esc(w.btcTapscriptInternalKey));
        j.Append("\",\"btcTapscriptLeafLines\":\"");
        j.Append(HAJson::Esc(w.btcTapscriptLeafLines));
        j.Append("\",\"schemaVersion\":");
        j.Append(HAJson::Num(w.schemaVersion > 0 ? w.schemaVersion : 2));
        j.Append(",\"btcReceiveIndex\":");
        j.Append(HAJson::Num(w.btcReceiveIndex));
        j.Append(",\"btcChangeIndex\":");
        j.Append(HAJson::Num(w.btcChangeIndex));
        j.Append(",\"btcAutoRotateChange\":");
        j.Append(HAJson::Bool(w.btcAutoRotateChange));
        j.Append(",\"pqMlDsa65Fp\":\"");
        j.Append(HAJson::Esc(w.pqMlDsa65Fp));
        j.Append("\",\"pqSlhDsa128sFp\":\"");
        j.Append(HAJson::Esc(w.pqSlhDsa128sFp));
        j.Append("\",\"pqXWingFp\":\"");
        j.Append(HAJson::Esc(w.pqXWingFp));
        j.Append("\",\"accountIndex\":");
        j.Append(HAJson::Num(w.accountIndex));
        j.Append(",\"hasSecret\":");
        j.Append(HAJson::Bool(hasOwnSec));
        j.Append("}");
    }
    j.Append("]");
    rep.Resolve(j.GetStr());
}

static DBool _IsSafeAsciiMnemonicChars(const DStringA& s)
{
    DInt32 n = s.GetDataLength();
    if (n <= 0) return false;
    DCStr p = s.GetStr();
    for (DInt32 i = 0; i < n; ++i)
    {
        char c = p[i];
        if (!((c >= 'a' && c <= 'z') || c == ' ')) return false;
    }
    return true;
}

static DVoid _OnGenerateMnemonic(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    DInt32 words = (DInt32)HAJson::Int(a, "words", 12);
    if (words == 0) words = 12;
    DInt32 index = (DInt32)HAJson::Int(a, "accountIndex", 0);
    if (index < 0) index = 0;
    DStringA passphrase = HAJson::Str(a, "passphrase");
    DStringA extraHex = HAJson::Str(a, "extraEntropyHex");
    extraHex.Trim();
    DBuffer extraBuf;
    DBool xrandomMixed = false;
    if (!extraHex.IsEmpty())
    {
        if (_HexToDynamicBuf(extraHex.GetStr(), extraBuf, 4096) && extraBuf.GetSize() > 0) xrandomMixed = true;
        extraHex.Zero();
        extraHex.Empty();
    }

    WBMnemonicDraftInfo draft;
    DStringA mnemonic;
    const DBool ok = WBStore::CreateMnemonicDraft(words, index, passphrase.GetStr(), draft, mnemonic,
                                                  xrandomMixed ? extraBuf.GetBuf() : NULL,
                                                  xrandomMixed ? (DInt32)extraBuf.GetSize() : 0);
    if (extraBuf.GetSize() > 0) DSecureZero(extraBuf.GetBuf(), extraBuf.GetSize());
    passphrase.Zero();
    passphrase.Empty();
    if (!ok || !_IsSafeAsciiMnemonicChars(mnemonic))
    {
        if (!draft.draftId.IsEmpty()) WBStore::DiscardMnemonicDraft(draft.draftId);
        mnemonic.Zero();
        mnemonic.Empty();
        rep.Reject("ERNG", "Secure CSPRNG mnemonic generation failed (supports 12/15/18/21/24 words and ASCII passphrase)");
        return;
    }
    DStringA btcTestAddr, btcTestTapAddr, btcNestedAddr, btcTestNestedAddr, btcLegacyAddr, btcTestLegacyAddr;
    {
        DBtcAddrInfo bi;
        if (DBtcAddress::ParseAddress(draft.btcAddress.GetStr(), bi) && bi.programLen == DBTC_HASH160_SIZE)
            btcTestAddr = DBtcAddress::ToBech32P2WPKH(bi.program, true);
        DBtcAddrInfo bti;
        if (DBtcAddress::ParseAddress(draft.btcTaprootAddress.GetStr(), bti) && bti.programLen == 32)
            btcTestTapAddr = DBtcAddress::ToBech32mP2TR(bti.program, true);
        WBStore::DeriveBtcNestedLegacyPreview(mnemonic.GetStr(), "", 0, btcNestedAddr, btcTestNestedAddr, btcLegacyAddr,
                                              btcTestLegacyAddr);
    }

    DStringA j;
    j.Reserve(1152);
    j.Append("{\"draftId\":\"");
    j.Append(HAJson::Esc(draft.draftId));
    j.Append("\",\"mnemonic\":\"");
    // 助记词字符已严格校验为 [a-z ], 直接写入避免 HAJson::Esc 产生未擦除临时 DStringA 副本
    j.Append(mnemonic.GetStr(), mnemonic.GetDataLength());
    j.Append("\",\"words\":");
    j.Append(HAJson::Num(draft.wordCount));
    j.Append(",\"challengeIndices\":[");
    for (DInt32 i = 0; i < kWBMnemonicQuizCount; ++i)
    {
        if (i > 0) j.Append(",");
        j.Append(HAJson::Num(draft.challengeIndices[i]));
    }
    j.Append("],\"btcAddress\":\"");
    j.Append(HAJson::Esc(draft.btcAddress));
    j.Append("\",\"btcTestnetAddress\":\"");
    j.Append(HAJson::Esc(btcTestAddr));
    j.Append("\",\"btcTaprootAddress\":\"");
    j.Append(HAJson::Esc(draft.btcTaprootAddress));
    j.Append("\",\"btcTestnetTaprootAddress\":\"");
    j.Append(HAJson::Esc(btcTestTapAddr));
    j.Append("\",\"btcNestedAddress\":\"");
    j.Append(HAJson::Esc(btcNestedAddr));
    j.Append("\",\"btcTestnetNestedAddress\":\"");
    j.Append(HAJson::Esc(btcTestNestedAddr));
    j.Append("\",\"btcLegacyAddress\":\"");
    j.Append(HAJson::Esc(btcLegacyAddr));
    j.Append("\",\"btcTestnetLegacyAddress\":\"");
    j.Append(HAJson::Esc(btcTestLegacyAddr));
    j.Append("\",\"xrandomMixed\":");
    j.Append(HAJson::Bool(xrandomMixed));
    j.Append("}");

    mnemonic.Zero();
    mnemonic.Empty();

    rep.ResolveSensitive(j.GetStr());
    j.Zero();
    j.Empty();
}

static DVoid _OnDiscardDraft(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    DStringA draftId = HAJson::Str(a, "draftId");
    if (draftId.IsEmpty())
        WBStore::ClearAllMnemonicDrafts();
    else
        WBStore::DiscardMnemonicDraft(draftId);
    rep.Resolve("{\"ok\":true}");
}

static DVoid _OnDerivePreview(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    DStringA mnemonic = HAJson::Str(a, "mnemonic");
    DStringA passphrase = HAJson::Str(a, "passphrase");
    DInt32 index = (DInt32)HAJson::Int(a, "accountIndex", 0);
    if (index < 0) index = 0;
    const DBool compromised = WBStore::IsKnownCompromisedMnemonic(mnemonic.GetStr());
    DWeb3DerivedAccount btcAcc, tapAcc;
    DStringA btcNestedAddr, btcTestNestedAddr, btcLegacyAddr, btcTestLegacyAddr;
    DBool ok = DWeb3Engine::DeriveFromMnemonic(DWEB3_FAMILY_BTC, mnemonic.GetStr(), passphrase.GetStr(), (DUInt32)index,
                                               btcAcc) &&
               DWeb3Engine::DeriveTaprootAccount(mnemonic.GetStr(), passphrase.GetStr(), (DUInt32)index, tapAcc);
    if (ok)
    {
        WBStore::DeriveBtcNestedLegacyPreview(mnemonic.GetStr(), passphrase.GetStr(), index, btcNestedAddr,
                                              btcTestNestedAddr, btcLegacyAddr, btcTestLegacyAddr);
    }
    mnemonic.Zero();
    mnemonic.Empty();
    passphrase.Zero();
    passphrase.Empty();
    if (!ok)
    {
        DSecureZero(btcAcc.privateKey, sizeof(btcAcc.privateKey));
        DSecureZero(tapAcc.privateKey, sizeof(tapAcc.privateKey));
        rep.Reject("EDERIVE", "Invalid mnemonic (must be 12..24 English BIP-39 words)");
        return;
    }
    DStringA btcTestAddr, btcTestTapAddr;
    {
        DBtcAddrInfo bi;
        if (DBtcAddress::ParseAddress(btcAcc.address.GetStr(), bi) && bi.programLen == DBTC_HASH160_SIZE)
            btcTestAddr = DBtcAddress::ToBech32P2WPKH(bi.program, true);
        DBtcAddrInfo bti;
        if (DBtcAddress::ParseAddress(tapAcc.address.GetStr(), bti) && bti.programLen == 32)
            btcTestTapAddr = DBtcAddress::ToBech32mP2TR(bti.program, true);
    }
    DStringA j("{\"btcAddress\":\"");
    j.Append(HAJson::Esc(btcAcc.address));
    j.Append("\",\"btcTestnetAddress\":\"");
    j.Append(HAJson::Esc(btcTestAddr));
    j.Append("\",\"btcTaprootAddress\":\"");
    j.Append(HAJson::Esc(tapAcc.address));
    j.Append("\",\"btcTestnetTaprootAddress\":\"");
    j.Append(HAJson::Esc(btcTestTapAddr));
    j.Append("\",\"btcNestedAddress\":\"");
    j.Append(HAJson::Esc(btcNestedAddr));
    j.Append("\",\"btcTestnetNestedAddress\":\"");
    j.Append(HAJson::Esc(btcTestNestedAddr));
    j.Append("\",\"btcLegacyAddress\":\"");
    j.Append(HAJson::Esc(btcLegacyAddr));
    j.Append("\",\"btcTestnetLegacyAddress\":\"");
    j.Append(HAJson::Esc(btcTestLegacyAddr));
    j.Append("\",\"compromised\":");
    j.Append(HAJson::Bool(compromised));
    j.Append("}");
    DSecureZero(btcAcc.privateKey, sizeof(btcAcc.privateKey));
    DSecureZero(tapAcc.privateKey, sizeof(tapAcc.privateKey));
    rep.Resolve(j.GetStr());
}


static DVoid _OnSaveWallet(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    DStringA name = HAJson::Str(a, "name");
    DStringA draftId = HAJson::Str(a, "draftId");
    DStringA mnemonic = HAJson::Str(a, "mnemonic");
    DStringA passphrase = HAJson::Str(a, "passphrase");
    DInt32 index = (DInt32)HAJson::Int(a, "accountIndex", 0);
    if (index < 0) index = 0;

    if (name.IsEmpty())
    {
        mnemonic.Zero();
        mnemonic.Empty();
        passphrase.Zero();
        passphrase.Empty();
        rep.Reject("ENAME", "Please enter a wallet name");
        return;
    }

    // 创建模式: 走原生 draftId 会话 + 强制 3 词备份回填校验, 助记词明文不经 IPC 回传
    if (!draftId.IsEmpty())
    {
        mnemonic.Zero();
        mnemonic.Empty();
        DInt32 verifyPos[kWBMnemonicQuizCount];
        DStringA verifyWords[kWBMnemonicQuizCount];
        verifyPos[0] = (DInt32)HAJson::Int(a, "verifyPos0", 0);
        verifyPos[1] = (DInt32)HAJson::Int(a, "verifyPos1", 0);
        verifyPos[2] = (DInt32)HAJson::Int(a, "verifyPos2", 0);
        verifyWords[0] = HAJson::Str(a, "verifyWord0");
        verifyWords[1] = HAJson::Str(a, "verifyWord1");
        verifyWords[2] = HAJson::Str(a, "verifyWord2");

        const DBool btcPreferTaproot = HAJson::Flag(a, "btcPreferTaproot", false);
        const DStringA kindStr = HAJson::Str(a, "btcDefaultAddrKind");
        DInt32 btcDefKind = (DInt32)HAJson::Int(a, "btcDefaultAddrKind", -1);
        if (!kindStr.IsEmpty())
            btcDefKind = (DInt32)_ParseBtcSpendKind(kindStr.GetStr(), btcPreferTaproot);
        else if (btcDefKind < 0 || btcDefKind > 3)
            btcDefKind = btcPreferTaproot ? 1 : 0;
        WBWallet savedW;
        DBool secOk = false;
        DBool verifyFailed = false;
        DStringA savedId = WBStore::SaveWalletFromDraft(draftId, name, index, passphrase.GetStr(), verifyPos,
                                                        verifyWords, kWBMnemonicQuizCount, &savedW, &secOk,
                                                        &verifyFailed, btcDefKind == 1, btcDefKind);
        passphrase.Zero();
        passphrase.Empty();
        for (DInt32 i = 0; i < kWBMnemonicQuizCount; ++i)
        {
            verifyWords[i].Zero();
            verifyWords[i].Empty();
        }
        if (verifyFailed)
        {
            rep.Reject("EBACKUP_VERIFY",
                       "Mnemonic backup verification failed (or draft expired); verify the requested words from your offline copy before saving");
            return;
        }
        if (savedId.IsEmpty() || !secOk)
        {
            rep.Reject("ENOSECRET", "Failed to write wallet secret to the system credential store; creation aborted to prevent an unrecoverable key-less wallet");
            return;
        }
        DStringA out("{\"id\":\"");
        out.Append(HAJson::Esc(savedId));
        out.Append("\",\"btcTaprootAddress\":\"");
        out.Append(HAJson::Esc(savedW.btcTaprootAddress));
        out.Append("\",\"secretStored\":true}");
        rep.Resolve(out.GetStr());
        return;
    }

    // 导入模式: 生产桥接一律拦截公开泄露的 BIP-39 测试向量 (移除测试绕过参数)
    if (WBStore::IsKnownCompromisedMnemonic(mnemonic.GetStr()))
    {
        mnemonic.Zero();
        mnemonic.Empty();
        passphrase.Zero();
        passphrase.Empty();
        rep.Reject("ECOMPROMISED",
                   "Blocked a publicly compromised BIP-39 test mnemonic! Any mainnet funds sent to these addresses will be "
                   "immediately swept by bots. Click \"Create New Wallet\" to generate a fresh secure mnemonic.");
        return;
    }

    WBWallet w;
    w.id = HAJson::Str(a, "id");
    w.name = name;
    w.accountIndex = index;
    {
        const DBool prefTap = HAJson::Flag(a, "btcPreferTaproot", false);
        const DStringA kindStr = HAJson::Str(a, "btcDefaultAddrKind");
        DInt32 defK = (DInt32)HAJson::Int(a, "btcDefaultAddrKind", -1);
        if (!kindStr.IsEmpty())
            defK = (DInt32)_ParseBtcSpendKind(kindStr.GetStr(), prefTap);
        else if (defK < 0 || defK > 3)
            defK = prefTap ? 1 : 0;
        w.btcDefaultAddrKind = defK;
        w.btcPreferTaproot = (defK == 1);
    }

    DStringA secJson;
    const DBool ok = WBStore::PopulateDerivedAddresses(w, mnemonic.GetStr(), passphrase.GetStr(), &secJson);
    mnemonic.Zero();
    mnemonic.Empty();
    passphrase.Zero();
    passphrase.Empty();
    if (!ok)
    {
        secJson.Zero();
        secJson.Empty();
        rep.Reject("EDERIVE", "Invalid mnemonic (must be 12..24 English BIP-39 words and optional ASCII passphrase)");
        return;
    }

    DBool secOk = false;
    DStringA savedId = WBStore::Upsert(w, secJson, &secOk);
    secJson.Zero();
    secJson.Empty();
    if (savedId.IsEmpty() || !secOk)
    {
        if (!savedId.IsEmpty()) WBStore::Remove(savedId);
        rep.Reject("ENOSECRET", "Failed to write wallet secret to the system credential store; creation aborted to prevent an unrecoverable key-less wallet");
        return;
    }
    DStringA out("{\"id\":\"");
    out.Append(HAJson::Esc(savedId));
    out.Append("\",\"btcTaprootAddress\":\"");
    out.Append(HAJson::Esc(w.btcTaprootAddress));
    out.Append("\",\"secretStored\":true}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnRemoveWallet(DCStr args, DWebReply rep, DVoid*)
{
    if (WBStore::IsLocalVaultLocked())
    {
        rep.Reject("ELOCKED", "Local vault is locked; unlock it before deleting a wallet");
        return;
    }
    DStringA id = HAJson::Str(args ? args : "", "id");
    if (!WBStore::Remove(id))
    {
        rep.Reject("EREMOVE", "Failed to delete wallet");
        return;
    }
    rep.Resolve("{}");
}


static DMutexLock g_clipGuardLk;
static DByte g_clipLastHash[32] = { 0 };
static DBool g_clipHasHash = false;
static DUInt64 g_clipToken = 0ULL;

static DVoid _OnCopyText(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    DStringA text = HAJson::Str(a, "text");
    const DBool sensitive = HAJson::Flag(a, "sensitive", false);
    const DBool autoClear = HAJson::Flag(a, "autoClear", sensitive);
    DUInt64 tok = 0ULL;
    if (!text.IsEmpty())
    {
        if (sensitive)
            DUIClipboard::SetSensitiveText(text);
        else
            DUIClipboard::SetText(text);

        if (autoClear)
        {
            DByte h[32];
            DDigest::SHA256Span((const DByte*)text.GetStr(), (DSizeT)text.GetDataLength(), h);
            DMutexLockGuard g(g_clipGuardLk);
            DStdLib::memcpy(g_clipLastHash, h, 32);
            g_clipHasHash = true;
            ++g_clipToken;
            tok = g_clipToken;
            DSecureZero(h, sizeof(h));
        }
    }
    text.Zero();
    text.Empty();
    DStringA out("{\"ok\":true,\"token\":");
    out.Append(_FmtU64Plain(tok));
    out.Append("}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnClearClipboardIfMatch(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    DUInt64 wantTok = 0ULL;
    _ReadU64Field(a, "token", 0ULL, wantTok, NULL);

    DByte expectHash[32];
    DBool haveHash = false;
    {
        DMutexLockGuard g(g_clipGuardLk);
        if (g_clipHasHash && (wantTok == 0ULL || wantTok == g_clipToken))
        {
            DStdLib::memcpy(expectHash, g_clipLastHash, 32);
            haveHash = true;
        }
    }
    if (!haveHash)
    {
        rep.Resolve("{\"ok\":true,\"cleared\":false}");
        return;
    }

    DStringA cur = DUIClipboard::GetText();
    DBool cleared = false;
    if (!cur.IsEmpty())
    {
        DByte curHash[32];
        DDigest::SHA256Span((const DByte*)cur.GetStr(), (DSizeT)cur.GetDataLength(), curHash);
        DByte diff = 0;
        for (DInt32 i = 0; i < 32; ++i)
            diff |= (DByte)(curHash[i] ^ expectHash[i]);
        DSecureZero(curHash, sizeof(curHash));
        if (diff == 0)
        {
            DUIClipboard::SetText(DStringA(""));
            cleared = true;
            DMutexLockGuard g(g_clipGuardLk);
            DSecureZero(g_clipLastHash, sizeof(g_clipLastHash));
            g_clipHasHash = false;
        }
    }
    cur.Zero();
    cur.Empty();
    DSecureZero(expectHash, sizeof(expectHash));

    DStringA out("{\"ok\":true,\"cleared\":");
    out.Append(HAJson::Bool(cleared));
    out.Append("}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnValidateAddress(DCStr args, DWebReply rep, DVoid*)
{
    DStringA chainKey = HAJson::Str(args ? args : "", "chain");
    DStringA addr = HAJson::Str(args ? args : "", "address");
    addr.Trim();
    const DWeb3ChainPreset* chainPreset =
        chainKey.GetDataLength() > 0 ? DWeb3Engine::FindChain(chainKey.GetStr()) : NULL;
    DBool ok = (addr.GetDataLength() > 0) && DWeb3Engine::ValidateAddress(DWEB3_FAMILY_BTC, addr.GetStr());
    DBool addrTestnet = false;
    DBool netMismatch = false;
    DBool isSilentPayment = false;
    if (ok)
    {
        DBtcAddress::Validate(addr.GetStr(), NULL, &addrTestnet);
        if (chainPreset != NULL && addrTestnet != chainPreset->isTestnet) netMismatch = true;
    }
    else if (addr.GetDataLength() > 20)
    {
        DByte spScan[33], spSpend[33];
        if (DBtcPrivacy::ParseSilentPaymentAddress(addr.GetStr(), spScan, spSpend, &addrTestnet, NULL))
        {
            ok = true;
            isSilentPayment = true;
            if (chainPreset != NULL && addrTestnet != chainPreset->isTestnet) netMismatch = true;
        }
    }
    DStringA j("{\"valid\":");
    j.Append(HAJson::Bool(ok));
    j.Append(",\"isTestnet\":");
    j.Append(HAJson::Bool(addrTestnet));
    j.Append(",\"networkMismatch\":");
    j.Append(HAJson::Bool(netMismatch));
    j.Append(",\"isSilentPayment\":");
    j.Append(HAJson::Bool(isSilentPayment));
    j.Append("}");
    rep.Resolve(j.GetStr());
}


static DVoid _OnPqcLockStatus(DCStr, DWebReply rep, DVoid*)
{
    DStringA out("{\"enabled\":");
    out.Append(HAJson::Bool(WBStore::IsLocalVaultLockEnabled()));
    out.Append(",\"locked\":");
    out.Append(HAJson::Bool(WBStore::IsLocalVaultLocked()));
    out.Append("}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnPqcLockEnable(DCStr args, DWebReply rep, DVoid*)
{
    DStringA pw = HAJson::Str(args ? args : "", "passphrase");
    DStringA err;
    const DBool ok = WBStore::EnableLocalVaultLock(pw.GetStr(), &err, NULL);
    pw.Zero();
    pw.Empty();
    if (!ok)
    {
        rep.Reject("ELOCK", err.IsEmpty() ? "Failed to enable local passphrase lock" : err.GetStr());
        return;
    }
    rep.Resolve("{\"enabled\":true,\"locked\":false}");
}

static DVoid _OnPqcLockUnlock(DCStr args, DWebReply rep, DVoid*)
{
    DStringA pw = HAJson::Str(args ? args : "", "passphrase");
    DStringA err;
    const DBool ok = WBStore::UnlockLocalVault(pw.GetStr(), &err);
    pw.Zero();
    pw.Empty();
    if (!ok)
    {
        rep.Reject("EUNLOCK", err.IsEmpty() ? "Incorrect passphrase; unlock failed" : err.GetStr());
        return;
    }
    rep.Resolve("{\"enabled\":true,\"locked\":false}");
}

static DVoid _OnPqcLockNow(DCStr, DWebReply rep, DVoid*)
{
    WBStore::LockLocalVault();
    DStringA out("{\"enabled\":");
    out.Append(HAJson::Bool(WBStore::IsLocalVaultLockEnabled()));
    out.Append(",\"locked\":");
    out.Append(HAJson::Bool(WBStore::IsLocalVaultLocked()));
    out.Append("}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnPqcLockDisable(DCStr args, DWebReply rep, DVoid*)
{
    DStringA pw = HAJson::Str(args ? args : "", "passphrase");
    DStringA err;
    const DBool ok = WBStore::DisableLocalVaultLock(pw.GetStr(), &err);
    pw.Zero();
    pw.Empty();
    if (!ok)
    {
        rep.Reject("EDISABLE", err.IsEmpty() ? "Failed to disable local passphrase lock" : err.GetStr());
        return;
    }
    rep.Resolve("{\"enabled\":false,\"locked\":false}");
}

// ---- P1: 单种子双轨后量子身份三件套与 Hybrid 签名/验签演练 ----

static DVoid _OnPqcBundle(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    const DBool testnet = HAJson::Flag(a, "testnet", false);
    if (walletId.IsEmpty())
    {
        rep.Reject("EPARAMS", "Please select a wallet");
        return;
    }
    DWeb3PqBundle pqb;
    DStringA err;
    if (!WBStore::DerivePqBundle(walletId, pqb, testnet, &err))
    {
        rep.Reject("EPQC", err.IsEmpty() ? "Failed to derive post-quantum identity bundle" : err.GetStr());
        return;
    }

    DStringA xwingEkHex = _BytesToHexLower(pqb.xwingKem.publicKey.GetBuf(), (DInt32)pqb.xwingKem.publicKey.GetSize());
    DStringA slhPkHex = _BytesToHexLower(pqb.slhDsa128s.publicKey.GetBuf(), (DInt32)pqb.slhDsa128s.publicKey.GetSize());
    const DInt32 mlPreviewBytes = pqb.mlDsa65.publicKey.GetSize() > 32 ? 32 : (DInt32)pqb.mlDsa65.publicKey.GetSize();
    DStringA mlPkPrefix = _BytesToHexLower(pqb.mlDsa65.publicKey.GetBuf(), mlPreviewBytes);

    DStringA out("{\"walletId\":\"");
    out.Append(HAJson::Esc(walletId));
    out.Append("\",\"mlDsa65\":{\"scheme\":\"ML-DSA-65\",\"path\":\"");
    out.Append(HAJson::Esc(pqb.mlDsa65.derivationPath));
    out.Append("\",\"fingerprint\":\"");
    out.Append(HAJson::Esc(pqb.mlDsa65.fingerprintHex));
    out.Append("\",\"bip360PreviewAddr\":\"");
    out.Append(HAJson::Esc(pqb.mlDsa65.bip360PreviewAddr));
    out.Append("\",\"pubKeyBytes\":");
    out.Append(HAJson::Num((DInt32)pqb.mlDsa65.publicKey.GetSize()));
    out.Append(",\"sigBytes\":");
    out.Append(HAJson::Num(DWEB3_PQC_MLDSA65_SIG_SIZE));
    out.Append(",\"pubKeyHexPrefix\":\"");
    out.Append(HAJson::Esc(mlPkPrefix));
    out.Append("\"},\"slhDsa128s\":{\"scheme\":\"SLH-DSA-SHAKE-128s\",\"path\":\"");
    out.Append(HAJson::Esc(pqb.slhDsa128s.derivationPath));
    out.Append("\",\"fingerprint\":\"");
    out.Append(HAJson::Esc(pqb.slhDsa128s.fingerprintHex));
    out.Append("\",\"bip360PreviewAddr\":\"");
    out.Append(HAJson::Esc(pqb.slhDsa128s.bip360PreviewAddr));
    out.Append("\",\"pubKeyBytes\":");
    out.Append(HAJson::Num((DInt32)pqb.slhDsa128s.publicKey.GetSize()));
    out.Append(",\"sigBytes\":");
    out.Append(HAJson::Num(DWEB3_PQC_SLHDSA128S_SIG_SIZE));
    out.Append(",\"pubKeyHex\":\"");
    out.Append(HAJson::Esc(slhPkHex));
    out.Append("\"},\"xwingKem\":{\"scheme\":\"X25519MLKEM768-XWing\",\"path\":\"");
    out.Append(HAJson::Esc(pqb.xwingKem.derivationPath));
    out.Append("\",\"fingerprint\":\"");
    out.Append(HAJson::Esc(pqb.xwingKem.fingerprintHex));
    out.Append("\",\"pubKeyBytes\":");
    out.Append(HAJson::Num((DInt32)pqb.xwingKem.publicKey.GetSize()));
    out.Append(",\"pubKeyHex\":\"");
    out.Append(HAJson::Esc(xwingEkHex));
    out.Append("\"}}");
    pqb.WipeSecrets();
    rep.Resolve(out.GetStr());
}

static DVoid _OnPqcSignTest(DCStr args, DWebReply rep, DVoid*)
{
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA schemeStr = HAJson::Str(a, "scheme");
    DStringA message = HAJson::Str(a, "message");
    DStringA context = HAJson::Str(a, "context");
    if (context.IsEmpty()) context = "BTCWitWallet-PQC-SignDemo-v1";
    if (message.IsEmpty()) message = "BTCWitWallet Post-Quantum Hybrid Self-Verify";
    if (walletId.IsEmpty())
    {
        rep.Reject("EPARAMS", "Please select a wallet first");
        return;
    }

    DWeb3KeyScheme scheme = DWeb3Pqc::ParseScheme(schemeStr.GetStr());
    if (scheme == DWEB3_SCHEME_UNKNOWN) scheme = DWEB3_SCHEME_HYBRID_SECP256K1_MLDSA65;

    WBWallet w;
    if (!WBStore::GetById(walletId, &w))
    {
        rep.Reject("EWALLET", "Wallet not found");
        return;
    }
    DWeb3PqBundle pqb;
    DStringA err;
    if (!WBStore::DerivePqBundle(walletId, pqb, false, &err))
    {
        rep.Reject("EPQC", err.IsEmpty() ? "Failed to derive post-quantum keys" : err.GetStr());
        return;
    }

    DByte classicSk[32];
    DByte classicAddr[20];
    DStdLib::memset(classicSk, 0, sizeof(classicSk));
    DStdLib::memset(classicAddr, 0, sizeof(classicAddr));
    DBool haveClassic = false;
    if (scheme == DWEB3_SCHEME_HYBRID_SECP256K1_MLDSA65 || scheme == DWEB3_SCHEME_HYBRID_SECP256K1_SLHDSA128S ||
        scheme == DWEB3_SCHEME_SECP256K1_ECDSA)
    {
        DStringA sec = WBStore::LoadSecret(walletId);
        DStringA btcHex = HAJson::Str(sec.GetStr(), "btcKey");
        sec.Zero();
        sec.Empty();
        DByte pub64[DECP256K1_PUBKEY_SIZE];
        DByte kh[32];
        haveClassic = !btcHex.IsEmpty() && DWeb3Engine::ParsePrivateKeyHex(btcHex.GetStr(), classicSk) &&
                      DECP256K1::DerivePublicKey(classicSk, pub64);
        btcHex.Zero();
        btcHex.Empty();
        if (haveClassic)
        {
            DSHA3::Keccak256(pub64, DECP256K1_PUBKEY_SIZE, kh);
            DStdLib::memcpy(classicAddr, kh + 12, 20);
        }
        DSecureZero(pub64, sizeof(pub64));
        DSecureZero(kh, sizeof(kh));
        if (!haveClassic)
        {
            DSecureZero(classicSk, sizeof(classicSk));
            pqb.WipeSecrets();
            rep.Reject("EKEY", "Failed to load classical secp256k1 private key");
            return;
        }
    }

    const DBool useSlh =
        (scheme == DWEB3_SCHEME_SLHDSA_SHAKE128S || scheme == DWEB3_SCHEME_HYBRID_SECP256K1_SLHDSA128S);
    const DBuffer& pqSk = useSlh ? pqb.slhDsa128s.secretKey : pqb.mlDsa65.secretKey;
    const DBuffer& pqPk = useSlh ? pqb.slhDsa128s.publicKey : pqb.mlDsa65.publicKey;

    const DInt64 t0 = DTime::GetTickCount64();
    DBuffer sig;
    const DBool signedOk = DWeb3Pqc::SignUnified(scheme, haveClassic ? classicSk : NULL, pqSk,
                                                 (const DByte*)message.GetStr(), message.GetDataLength(),
                                                 (const DByte*)context.GetStr(), context.GetDataLength(), sig, &err);
    DSecureZero(classicSk, sizeof(classicSk));
    const DBool verifiedOk =
        signedOk && DWeb3Pqc::VerifyUnified(scheme, haveClassic ? classicAddr : NULL, pqPk,
                                            (const DByte*)message.GetStr(), message.GetDataLength(),
                                            (const DByte*)context.GetStr(), context.GetDataLength(), sig, &err);
    const DInt64 elapsedMs = DTime::GetTickCount64() - t0;
    pqb.WipeSecrets();

    if (!signedOk)
    {
        rep.Reject("ESIGN", err.IsEmpty() ? "Post-quantum signing failed" : err.GetStr());
        return;
    }
    const DInt32 prevLen = sig.GetSize() > 48 ? 48 : (DInt32)sig.GetSize();
    DStringA sigPreview = _BytesToHexLower(sig.GetBuf(), prevLen);
    DStringA out("{\"scheme\":\"");
    out.Append(HAJson::Esc(DStringA(DWeb3Pqc::SchemeName(scheme))));
    out.Append("\",\"signatureBytes\":");
    out.Append(HAJson::Num((DInt32)sig.GetSize()));
    out.Append(",\"verified\":");
    out.Append(HAJson::Bool(verifiedOk));
    out.Append(",\"durationMs\":");
    out.Append(_FmtU64Plain(elapsedMs >= 0 ? (DUInt64)elapsedMs : 0ULL));
    out.Append(",\"signatureHexPreview\":\"");
    out.Append(HAJson::Esc(sigPreview));
    out.Append("\"}");
    rep.Resolve(out.GetStr());
}

// ---- P0: .btcwitvault hybrid post-quantum encrypted backup export / import (native file dialog + modal guard) ----

static DVoid _OnPqcVaultExportFile(DCStr args, DWebReply rep, DVoid*)
{
    if (DAtomLoad32(&g_shuttingDown) != 0)
    {
        rep.Reject("ESHUTDOWN", "Application is shutting down");
        return;
    }
    if (DAtomExchange32(&g_modalDialogBusy, 1) != 0)
    {
        rep.Reject("EBUSY", "Another file dialog is already open; finish it first");
        return;
    }

    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA passphrase = HAJson::Str(a, "passphrase");
    DStringA sigSchemeStr = HAJson::Str(a, "sigScheme");
    DStringA recipientEkHex = HAJson::Str(a, "recipientXWingEkHex");
    recipientEkHex.Trim();

    WBWallet w;
    if (walletId.IsEmpty() || !WBStore::GetById(walletId, &w))
    {
        passphrase.Zero();
        DAtomStore32(&g_modalDialogBusy, 0);
        rep.Reject("EWALLET", "Please select a wallet to back up");
        return;
    }

    DBuffer recipientEk;
    const DBuffer* ekPtr = NULL;
    if (!recipientEkHex.IsEmpty())
    {
        if (!_HexToDynamicBuf(recipientEkHex.GetStr(), recipientEk, DWEB3_PQC_XWING_EK_SIZE) ||
            (DInt32)recipientEk.GetSize() != DWEB3_PQC_XWING_EK_SIZE)
        {
            passphrase.Zero();
            DAtomStore32(&g_modalDialogBusy, 0);
            rep.Reject("EPARAMS", "Recipient X-Wing public key must be 2432 hex characters (1216 bytes)");
            return;
        }
        ekPtr = &recipientEk;
    }

    const DWeb3KeyScheme sigScheme = (DWeb3Pqc::ParseScheme(sigSchemeStr.GetStr()) == DWEB3_SCHEME_SLHDSA_SHAKE128S)
                                         ? DWEB3_SCHEME_SLHDSA_SHAKE128S
                                         : DWEB3_SCHEME_MLDSA65;

    DStringA vaultJson, sealErr;
    const DBool sealed =
        WBStore::ExportWalletVault(walletId, passphrase.GetStr(), sigScheme, ekPtr, vaultJson, &sealErr, NULL);
    passphrase.Zero();
    passphrase.Empty();
    if (!sealed)
    {
        DAtomStore32(&g_modalDialogBusy, 0);
        rep.Reject("EVAULT", sealErr.IsEmpty() ? "Failed to seal .btcwitvault post-quantum backup" : sealErr.GetStr());
        return;
    }

    DStringA defaultFile("BTCWitWallet-PQC-Backup.btcwitvault");
    const char kFilt[] = "BTCWitWallet PQC Vault (*.btcwitvault)\0*.btcwitvault\0All Files (*.*)\0*.*\0";
    DStringA filter(kFilt, (DInt32)(sizeof(kFilt) - 1));
    DUIWindow* owner = (g_host != NULL) ? g_host->MainWindow() : NULL;
    DStringA savePath = DUIDialog::SaveFile(owner, DStringA("Export Post-Quantum Encrypted Backup (.btcwitvault)"), filter, defaultFile);
    DAtomStore32(&g_modalDialogBusy, 0);

    if (DAtomLoad32(&g_shuttingDown) != 0)
    {
        return;
    }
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
    if (!LPStore::WriteTextAtomic(savePath.GetStr(), vaultJson))
    {
        rep.Reject("EIO", "Failed to atomically write .btcwitvault backup file");
        return;
    }

    DStringA out("{\"saved\":true,\"cancelled\":false,\"bytes\":");
    out.Append(HAJson::Num(vaultJson.GetDataLength()));
    out.Append(",\"sigAlg\":\"");
    out.Append(HAJson::Esc(DStringA(DWeb3Pqc::SchemeName(sigScheme))));
    out.Append("\",\"kemMode\":\"");
    out.Append(ekPtr ? "recipient-pk" : "passphrase-derived");
    out.Append("\"}");
    rep.Resolve(out.GetStr());
}

static DVoid _OnPqcVaultImportFile(DCStr args, DWebReply rep, DVoid*)
{
    if (DAtomLoad32(&g_shuttingDown) != 0)
    {
        rep.Reject("ESHUTDOWN", "Application is shutting down");
        return;
    }
    if (DAtomExchange32(&g_modalDialogBusy, 1) != 0)
    {
        rep.Reject("EBUSY", "Another file dialog is already open; finish it first");
        return;
    }

    DCStr a = args ? args : "";
    DStringA passphrase = HAJson::Str(a, "passphrase");
    DStringA recipientWalletId = HAJson::Str(a, "recipientWalletId");

    const char kFilt[] = "BTCWitWallet PQC Vault (*.btcwitvault)\0*.btcwitvault\0All Files (*.*)\0*.*\0";
    DStringA filter(kFilt, (DInt32)(sizeof(kFilt) - 1));
    DUIWindow* owner = (g_host != NULL) ? g_host->MainWindow() : NULL;
    DStringA openPath = DUIDialog::OpenFile(owner, DStringA("Select Post-Quantum Encrypted Backup (.btcwitvault)"), filter);
    DAtomStore32(&g_modalDialogBusy, 0);

    if (DAtomLoad32(&g_shuttingDown) != 0)
    {
        passphrase.Zero();
        return;
    }
    if (openPath.IsEmpty())
    {
        passphrase.Zero();
        rep.Resolve("{\"cancelled\":true}");
        return;
    }
    if (!_IsSafeLocalFilePath(openPath))
    {
        passphrase.Zero();
        rep.Reject("EPATH", "Refused to read from an unsafe path (UNC/network share paths are forbidden)");
        return;
    }

    DFile f;
    if (!f.OpenFileRead(openPath.GetStr()))
    {
        passphrase.Zero();
        rep.Reject("EIO", "Failed to open selected .btcwitvault backup file");
        return;
    }
    const DInt64 sz = f.GetSize();
    if (sz <= 0 || sz > 4LL * 1024LL * 1024LL)
    {
        f.Close();
        passphrase.Zero();
        rep.Reject("ESIZE", ".btcwitvault backup file is empty or exceeds the 4 MiB limit");
        return;
    }
    DBuffer raw = f.Read((DInt32)sz);
    f.Close();
    if ((DInt64)raw.GetSize() != sz)
    {
        passphrase.Zero();
        rep.Reject("EIO", "Incomplete read of .btcwitvault backup file");
        return;
    }

    DStringA vaultJson((DCStr)raw.GetBuf(), (DInt32)raw.GetSize());
    DStringA importedId, err;
    DWeb3VaultOpenInfo info;
    const DBool ok =
        WBStore::ImportWalletVault(vaultJson.GetStr(), passphrase.GetStr(), recipientWalletId, importedId, &info, &err);
    passphrase.Zero();
    passphrase.Empty();
    if (!ok)
    {
        rep.Reject("EVAULT", err.IsEmpty() ? "Failed to import .btcwitvault backup" : err.GetStr());
        return;
    }

    DStringA out("{\"imported\":true,\"cancelled\":false,\"walletId\":\"");
    out.Append(HAJson::Esc(importedId));
    out.Append("\",\"sigAlg\":\"");
    out.Append(HAJson::Esc(info.sigAlg));
    out.Append("\",\"kemMode\":\"");
    out.Append(HAJson::Esc(info.kemMode));
    out.Append("\",\"signerFingerprint\":\"");
    out.Append(HAJson::Esc(info.signerFingerprint));
    out.Append("\",\"argon2MemoryKiB\":");
    out.Append(HAJson::Num((DInt32)info.argon2MemoryKiB));
    out.Append("}");
    rep.Resolve(out.GetStr());
}


static DVoid _OnBtcSetDefaultAddrKind(DCStr args, DWebReply rep, DVoid*)
{
    if (!_FlavorAllowsFamily(DWEB3_FAMILY_BTC))
    {
        rep.Reject("ECHAIN", "Current wallet is not in BTC mode");
        return;
    }
    DCStr a = args ? args : "";
    DStringA walletId = HAJson::Str(a, "walletId");
    DStringA kindStr = HAJson::Str(a, "addrKind");
    DInt32 kind = (DInt32)HAJson::Int(a, "addrKind", -1);
    if (!kindStr.IsEmpty()) kind = (DInt32)_ParseBtcSpendKind(kindStr.GetStr(), false);
    if (walletId.IsEmpty() || kind < 0 || kind > 3)
    {
        rep.Reject("EADDRKIND", "Invalid wallet or default address type");
        return;
    }
    if (!WBStore::SetWalletDefaultAddrKind(walletId, kind))
    {
        rep.Reject("ESTORE", "Failed to save default address type");
        return;
    }
    DStringA out("{\"ok\":true,\"btcDefaultAddrKind\":");
    out.Append(HAJson::Num(kind));
    out.Append("}");
    rep.Resolve(out.GetStr());
}


namespace WBBridgeDetail
{

DVoid _ShutdownClipboardGuard()
{
    DByte expectHash[32];
    DBool haveHash = false;
    {
        DMutexLockGuard cg(g_clipGuardLk);
        if (g_clipHasHash)
        {
            DStdLib::memcpy(expectHash, g_clipLastHash, 32);
            haveHash = true;
            DSecureZero(g_clipLastHash, sizeof(g_clipLastHash));
            g_clipHasHash = false;
        }
    }
    if (haveHash)
    {
        DStringA cur = DUIClipboard::GetText();
        if (!cur.IsEmpty())
        {
            DByte curHash[32];
            DDigest::SHA256Span((const DByte*)cur.GetStr(), (DSizeT)cur.GetDataLength(), curHash);
            if (DStdLib::memcmp(curHash, expectHash, 32) == 0) DUIClipboard::SetText(DStringA(""));
            DSecureZero(curHash, sizeof(curHash));
        }
        cur.Zero();
        DSecureZero(expectHash, sizeof(expectHash));
    }
}

DVoid BindCoreHandlers(DWebView* web)
{
    web->Bind("app.openUrl", _OnOpenUrl, NULL);
    web->Bind("app.crashStatus", _OnCrashStatus, NULL);
    web->Bind("app.crashClear", _OnCrashClear, NULL);
    web->Bind("app.getLang", _OnGetLang, NULL);
    web->Bind("app.setLang", _OnSetLang, NULL);
    web->Bind("web3.copyText", _OnCopyText, NULL);
    web->Bind("web3.clearClipboardIfMatch", _OnClearClipboardIfMatch, NULL);
    web->Bind("web3.validateAddress", _OnValidateAddress, NULL);
    web->Bind("web3.chains", _OnChains, NULL);
    web->Bind("web3.saveCustomRpc", _OnSaveCustomRpc, NULL);
    web->Bind("web3.getProxy", _OnGetProxy, NULL);
    web->Bind("web3.saveProxy", _OnSaveProxy, NULL);
    web->Bind("web3.netLogs", _OnNetLogs, NULL);
    web->Bind("web3.netLogsClear", _OnNetLogsClear, NULL);
    web->Bind("web3.wallets", _OnListWallets, NULL);
    web->Bind("web3.generateMnemonic", _OnGenerateMnemonic, NULL);
    web->Bind("web3.discardDraft", _OnDiscardDraft, NULL);
    web->Bind("web3.derivePreview", _OnDerivePreview, NULL);
    web->Bind("web3.walletSave", _OnSaveWallet, NULL);
    web->Bind("web3.walletRemove", _OnRemoveWallet, NULL);
    web->Bind("web3.contacts", _OnListContacts, NULL);
    web->Bind("web3.contactSave", _OnSaveContact, NULL);
    web->Bind("web3.contactRemove", _OnRemoveContact, NULL);
    web->Bind("web3.txHistory", _OnListTxHistory, NULL);
    web->Bind("web3.txHistoryClear", _OnClearTxHistory, NULL);
    web->Bind("btc.setDefaultAddrKind", _OnBtcSetDefaultAddrKind, NULL);
    web->Bind("pqc.lockStatus", _OnPqcLockStatus, NULL);
    web->Bind("pqc.lockEnable", _OnPqcLockEnable, NULL);
    web->Bind("pqc.lockUnlock", _OnPqcLockUnlock, NULL);
    web->Bind("pqc.lockNow", _OnPqcLockNow, NULL);
    web->Bind("pqc.lockDisable", _OnPqcLockDisable, NULL);
    web->Bind("pqc.bundle", _OnPqcBundle, NULL);
    web->Bind("pqc.signTest", _OnPqcSignTest, NULL);
    web->Bind("pqc.vaultExportFile", _OnPqcVaultExportFile, NULL);
    web->Bind("pqc.vaultImportFile", _OnPqcVaultImportFile, NULL);
}

}  // namespace WBBridgeDetail
