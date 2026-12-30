//
//  DWeb3Engine.cpp -- Bitcoin-native account derivation, amount conversion, RPC netlog, and transfer facade
//

#include "DWeb3Engine.h"
#include "Async/DEventLoop.h"
#include "Async/DScheduler.h"
#include "Base/DAPI.h"
#include "Base/DStdLib.h"
#include "Base/DThread.h"
#include "Base/DTime.h"
#include "BitCoin/DBIP32.h"
#include "BitCoin/DBIP39.h"
#include "Net/Base/DNet.h"
#include "btc/DWeb3NetLog.h"
#include "btc/DWeb3Proxy.h"

namespace
{
static DMutexLock g_web3ProxyLk;
static DStringA g_web3DefaultProxy;

static const DInt32 kMaxWeb3NetLogs = 128;
static const DInt32 kMaxWeb3NetLogBodyBytes = 16384;
static DMutexLock g_web3NetLogLk;
static DWeb3NetLogEntry g_web3NetLogRing[kMaxWeb3NetLogs];
static DInt32 g_web3NetLogHead = 0;
static DInt32 g_web3NetLogCount = 0;
static DUInt64 g_web3NetLogTotal = 0;

static DBool _EqLowerAscii(DCStr a, DInt32 len, DCStr litLower)
{
    if (!a || !litLower || len < 0) return false;
    DInt32 i = 0;
    for (; i < len && litLower[i] != 0; ++i)
    {
        DChar c = a[i];
        if (c >= 'A' && c <= 'Z') c = (DChar)(c - 'A' + 'a');
        if (c != litLower[i]) return false;
    }
    return i == len && litLower[i] == 0;
}

static DBool _IsLikelyApiKeySeg(DCStr seg, DInt32 len)
{
    if (!seg || len < 24) return false;
    if (len >= 4 && ((seg[0] == 'b' && seg[1] == 'c' && seg[2] == '1') ||
                     (seg[0] == 't' && seg[1] == 'b' && seg[2] == '1')))
        return false;
    for (DInt32 i = 0; i < len; ++i)
    {
        DChar c = seg[i];
        DBool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_';
        if (!ok) return false;
    }
    return true;
}

static DStringA _RedactProxyForLog(DCStr rawProxy)
{
    if (!rawProxy || !rawProxy[0]) return DStringA();
    DWeb3ProxyDetail::ParsedProxy pp;
    if (!DWeb3ProxyDetail::ParseProxyUrl(rawProxy, pp, NULL) || pp.kind == DWeb3ProxyDetail::kProxyNone)
    {
        return DStringA("<redacted-proxy>");
    }
    DCStr scheme = "http://";
    if (pp.kind == DWeb3ProxyDetail::kProxySocks5)
        scheme = "socks5://";
    else if (pp.kind == DWeb3ProxyDetail::kProxySocks4)
        scheme = "socks4a://";
    DStringA out(scheme);
    if (!pp.userInfo.IsEmpty()) out.Append("***@");
    if (pp.host.Find(':') >= 0)
    {
        out.Append("[");
        out.Append(pp.host);
        out.Append("]");
    }
    else
    {
        out.Append(pp.host);
    }
    out.Append(":");
    out.Append((DInt32)pp.port);
    return out;
}

static DStringA _TruncateUtf8Safe(DCStr data, DInt32 len, DInt32 maxBytes)
{
    if (!data || len <= 0) return DStringA();
    if (len <= maxBytes) return DStringA(data, len);
    DInt32 cut = maxBytes;
    while (cut > 0 && (((DByte)data[cut] & 0xC0u) == 0x80u))
        --cut;
    DStringA out(data, cut);
    out.Append("\n... [truncated]");
    return out;
}

static DVoid _Web3NetLogSink(const DWeb3NetLogRaw& rec)
{
    DWeb3Engine::RecordNetLog(rec.chain, rec.method, rec.operation, rec.rawUrl, rec.rawProxy, rec.statusCode,
                              rec.durationMs, rec.ok, rec.requestBody, rec.requestLen, rec.responseBody,
                              rec.responseLen, rec.error);
}

static DStringA _EffectiveProxy(const DStringA& reqProxy)
{
    if (!reqProxy.IsEmpty()) return DStringA(reqProxy.GetStr(), reqProxy.GetDataLength());
    DMutexLockGuard g(g_web3ProxyLk);
    return DStringA(g_web3DefaultProxy.GetStr(), g_web3DefaultProxy.GetDataLength());
}
}  // namespace

DVoid DWeb3Engine::InitNetLog()
{
    DWeb3NetLogSetSink(_Web3NetLogSink);
}

DStringA DWeb3Engine::RedactLogUrl(DCStr rawUrl)
{
    if (!rawUrl || !rawUrl[0]) return DStringA();
    DCStr p = rawUrl;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
        ++p;
    if (*p == 0) return DStringA();

    DCStr schemeSep = DStdLib::strstr(p, "://");
    if (!schemeSep || schemeSep <= p || (DInt32)(schemeSep - p) > 12) return DStringA("<redacted-url>");

    DStringA out;
    for (DCStr s = p; s < schemeSep; ++s)
    {
        DChar c = *s;
        if (c >= 'A' && c <= 'Z') c = (DChar)(c - 'A' + 'a');
        out.Append(&c, 1);
    }
    out.Append("://");

    DCStr authStart = schemeSep + 3;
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
    if (lastAt != NULL)
    {
        if (lastAt + 1 >= authEnd) return DStringA("<redacted-url>");
        out.Append("***@");
        out.Append(lastAt + 1, (DInt32)(authEnd - (lastAt + 1)));
    }
    else
    {
        if (authStart >= authEnd) return DStringA("<redacted-url>");
        out.Append(authStart, (DInt32)(authEnd - authStart));
    }

    DCStr pathEnd = authEnd;
    while (*pathEnd != 0 && *pathEnd != '?' && *pathEnd != '#' && *pathEnd != ' ' && *pathEnd != '\t' &&
           *pathEnd != '\r' && *pathEnd != '\n')
    {
        ++pathEnd;
    }
    if (pathEnd > authEnd)
    {
        DInt32 nonEmptySegCount = 0;
        for (DCStr scan = authEnd; scan < pathEnd;)
        {
            while (scan < pathEnd && *scan == '/')
                ++scan;
            DCStr segStart = scan;
            while (scan < pathEnd && *scan != '/')
                ++scan;
            if (scan > segStart) ++nonEmptySegCount;
        }

        DBool prevWasKeyPrefix = false;
        DCStr cur = authEnd;
        while (cur < pathEnd)
        {
            if (*cur == '/')
            {
                out.Append("/");
                ++cur;
                continue;
            }
            DCStr segStart = cur;
            while (cur < pathEnd && *cur != '/')
                ++cur;
            const DInt32 segLen = (DInt32)(cur - segStart);
            if ((prevWasKeyPrefix && segLen >= 16) || (nonEmptySegCount == 1 && _IsLikelyApiKeySeg(segStart, segLen)))
            {
                out.Append("<redacted>");
                prevWasKeyPrefix = false;
            }
            else
            {
                out.Append(segStart, segLen);
                prevWasKeyPrefix = _EqLowerAscii(segStart, segLen, "v2") || _EqLowerAscii(segStart, segLen, "v3") ||
                                   _EqLowerAscii(segStart, segLen, "rpc") || _EqLowerAscii(segStart, segLen, "key") ||
                                   _EqLowerAscii(segStart, segLen, "apikey") ||
                                   _EqLowerAscii(segStart, segLen, "api-key");
            }
        }
    }

    if (*pathEnd == '?') out.Append("?<redacted>");
    return out;
}

DVoid DWeb3Engine::RecordNetLog(DCStr chain, DCStr method, DCStr operation, DCStr rawUrl, DCStr rawProxy,
                                DInt32 statusCode, DUInt64 durationMs, DBool ok, DCStr reqBody, DInt32 reqLen,
                                DCStr respBody, DInt32 respLen, DCStr error)
{
    DWeb3NetLogEntry entry;
    entry.timeText = DTime::GetLogTimeMs();
    entry.chain = chain ? chain : "";
    entry.method = method ? method : "";
    entry.operation = operation ? operation : "";
    entry.url = RedactLogUrl(rawUrl);
    if (rawProxy && rawProxy[0] && !DWeb3IsLoopbackUrl(rawUrl))
        entry.proxy = _RedactProxyForLog(rawProxy);
    else
        entry.proxy = DStringA();
    entry.statusCode = statusCode;
    entry.durationMs = durationMs;
    entry.ok = ok;
    DInt32 actualReqLen = (reqBody && reqLen >= 0) ? reqLen : (reqBody ? (DInt32)DStdLib::strlen(reqBody) : 0);
    DInt32 actualRespLen = (respBody && respLen >= 0) ? respLen : (respBody ? (DInt32)DStdLib::strlen(respBody) : 0);
    entry.requestBody = _TruncateUtf8Safe(reqBody, actualReqLen, kMaxWeb3NetLogBodyBytes);
    entry.responseBody = _TruncateUtf8Safe(respBody, actualRespLen, kMaxWeb3NetLogBodyBytes);
    entry.error = error ? error : "";

    DMutexLockGuard g(g_web3NetLogLk);
    ++g_web3NetLogTotal;
    entry.seq = g_web3NetLogTotal;
    g_web3NetLogRing[g_web3NetLogHead] = entry;
    g_web3NetLogHead = (g_web3NetLogHead + 1) % kMaxWeb3NetLogs;
    if (g_web3NetLogCount < kMaxWeb3NetLogs) ++g_web3NetLogCount;
}

DInt32 DWeb3Engine::GetNetLogs(DWeb3NetLogEntry* outEntries, DInt32 maxEntries, DUInt64* outTotalCount)
{
    DMutexLockGuard g(g_web3NetLogLk);
    if (outTotalCount) *outTotalCount = g_web3NetLogTotal;
    if (!outEntries || maxEntries <= 0 || g_web3NetLogCount <= 0) return 0;
    const DInt32 n = (g_web3NetLogCount < maxEntries) ? g_web3NetLogCount : maxEntries;
    for (DInt32 i = 0; i < n; ++i)
    {
        const DInt32 idx = (g_web3NetLogHead - 1 - i + kMaxWeb3NetLogs) % kMaxWeb3NetLogs;
        outEntries[i] = g_web3NetLogRing[idx];
    }
    return n;
}

DVoid DWeb3Engine::ClearNetLogs()
{
    DMutexLockGuard g(g_web3NetLogLk);
    for (DInt32 i = 0; i < kMaxWeb3NetLogs; ++i)
        g_web3NetLogRing[i] = DWeb3NetLogEntry();
    g_web3NetLogHead = 0;
    g_web3NetLogCount = 0;
    g_web3NetLogTotal = 0;
}

DBool DWeb3Engine::ValidateProxyUrl(DCStr proxyUrl, DStringA* errOut)
{
    return DWeb3ValidateProxyUrl(proxyUrl, errOut);
}

DBool DWeb3Engine::SetDefaultProxy(DCStr proxyUrl, DStringA* errOut)
{
    if (!DWeb3ValidateProxyUrl(proxyUrl, errOut)) return false;
    DStringA clean(proxyUrl ? proxyUrl : "");
    clean.Trim();
    DMutexLockGuard g(g_web3ProxyLk);
    g_web3DefaultProxy.Zero();
    g_web3DefaultProxy = static_cast<DStringA&&>(clean);
    return true;
}

DStringA DWeb3Engine::GetDefaultProxy()
{
    DMutexLockGuard g(g_web3ProxyLk);
    return DStringA(g_web3DefaultProxy.GetStr(), g_web3DefaultProxy.GetDataLength());
}

// ============================================================================
// Constructors / destructors (secret zeroing)
// ============================================================================

DWeb3DerivedAccount::DWeb3DerivedAccount() : family(DWEB3_FAMILY_UNKNOWN)
{
    DStdLib::memset(privateKey, 0, sizeof(privateKey));
}

DWeb3DerivedAccount::DWeb3DerivedAccount(const DWeb3DerivedAccount& other)
    : family(other.family),
      derivationPath(other.derivationPath.GetStr(), other.derivationPath.GetDataLength()),
      address(other.address.GetStr(), other.address.GetDataLength())
{
    DStdLib::memcpy(privateKey, other.privateKey, sizeof(privateKey));
}

DWeb3DerivedAccount& DWeb3DerivedAccount::operator=(const DWeb3DerivedAccount& other)
{
    if (this != &other)
    {
        family = other.family;
        derivationPath = DStringA(other.derivationPath.GetStr(), other.derivationPath.GetDataLength());
        address = DStringA(other.address.GetStr(), other.address.GetDataLength());
        DStdLib::memcpy(privateKey, other.privateKey, sizeof(privateKey));
    }
    return *this;
}

DWeb3DerivedAccount::~DWeb3DerivedAccount()
{
    DSecureZero(privateKey, sizeof(privateKey));
}

DWeb3TransferReq::DWeb3TransferReq()
    : family(DWEB3_FAMILY_BTC),
      timeoutMs(0),
      decimals(8),
      btcPrevVout(0),
      btcPrevValueSats(0),
      btcFeeRateSatVb(0),
      btcUtxoCount(0),
      btcUseTaproot(false)
{
    DStdLib::memset(privateKey, 0, sizeof(privateKey));
    DStdLib::memset(btcPrevTxid, 0, sizeof(btcPrevTxid));
    DStdLib::memset(btcUtxos, 0, sizeof(btcUtxos));
}

DWeb3TransferReq::DWeb3TransferReq(const DWeb3TransferReq& other)
    : family(other.family),
      rpcUrl(other.rpcUrl),
      apiKey(other.apiKey.GetStr(), other.apiKey.GetDataLength()),
      proxyUrl(other.proxyUrl.GetStr(), other.proxyUrl.GetDataLength()),
      timeoutMs(other.timeoutMs),
      toAddress(other.toAddress),
      humanAmount(other.humanAmount),
      decimals(other.decimals),
      btcPrevVout(other.btcPrevVout),
      btcPrevValueSats(other.btcPrevValueSats),
      btcFeeRateSatVb(other.btcFeeRateSatVb),
      btcUtxoCount(other.btcUtxoCount),
      btcUseTaproot(other.btcUseTaproot),
      btcChangeAddress(other.btcChangeAddress)
{
    DStdLib::memcpy(privateKey, other.privateKey, sizeof(privateKey));
    DStdLib::memcpy(btcPrevTxid, other.btcPrevTxid, sizeof(btcPrevTxid));
    DStdLib::memcpy(btcUtxos, other.btcUtxos, sizeof(btcUtxos));
}

DWeb3TransferReq& DWeb3TransferReq::operator=(const DWeb3TransferReq& other)
{
    if (this != &other)
    {
        family = other.family;
        rpcUrl = other.rpcUrl;
        apiKey.Zero();
        apiKey = DStringA(other.apiKey.GetStr(), other.apiKey.GetDataLength());
        proxyUrl.Zero();
        proxyUrl = DStringA(other.proxyUrl.GetStr(), other.proxyUrl.GetDataLength());
        timeoutMs = other.timeoutMs;
        DStdLib::memcpy(privateKey, other.privateKey, sizeof(privateKey));
        toAddress = other.toAddress;
        humanAmount = other.humanAmount;
        decimals = other.decimals;
        DStdLib::memcpy(btcPrevTxid, other.btcPrevTxid, sizeof(btcPrevTxid));
        btcPrevVout = other.btcPrevVout;
        btcPrevValueSats = other.btcPrevValueSats;
        btcFeeRateSatVb = other.btcFeeRateSatVb;
        DStdLib::memcpy(btcUtxos, other.btcUtxos, sizeof(btcUtxos));
        btcUtxoCount = other.btcUtxoCount;
        btcUseTaproot = other.btcUseTaproot;
        btcChangeAddress = other.btcChangeAddress;
    }
    return *this;
}

DWeb3TransferReq::~DWeb3TransferReq()
{
    DSecureZero(privateKey, sizeof(privateKey));
    apiKey.Zero();
    proxyUrl.Zero();
}

DBool DWeb3TransferReq::AddBtcUtxo(const DByte txid[32], DUInt32 vout, DUInt64 valueSats)
{
    if (txid == NULL || valueSats == 0 || btcUtxoCount < 0 || btcUtxoCount >= DBTC_MAX_INPUTS) return false;
    DStdLib::memcpy(btcUtxos[btcUtxoCount].txid, txid, 32);
    btcUtxos[btcUtxoCount].vout = vout;
    btcUtxos[btcUtxoCount].valueSats = valueSats;
    btcUtxoCount++;
    return true;
}

DBool DWeb3TransferReq::AddBtcUtxoHex(DCStr txidHex, DUInt32 vout, DUInt64 valueSats)
{
    if (txidHex == NULL || valueSats == 0 || btcUtxoCount < 0 || btcUtxoCount >= DBTC_MAX_INPUTS) return false;
    DCStr s = txidHex;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    if (DStdLib::strlen(s) != 64) return false;
    DByte txid[32];
    for (DInt32 i = 0; i < 32; i++)
    {
        char c0 = s[2 * i], c1 = s[2 * i + 1];
        DInt32 hi = (c0 >= '0' && c0 <= '9')
                        ? (c0 - '0')
                        : ((c0 >= 'a' && c0 <= 'f') ? (c0 - 'a' + 10)
                                                    : ((c0 >= 'A' && c0 <= 'F') ? (c0 - 'A' + 10) : -1));
        DInt32 lo = (c1 >= '0' && c1 <= '9')
                        ? (c1 - '0')
                        : ((c1 >= 'a' && c1 <= 'f') ? (c1 - 'a' + 10)
                                                    : ((c1 >= 'A' && c1 <= 'F') ? (c1 - 'A' + 10) : -1));
        if (hi < 0 || lo < 0) return false;
        txid[i] = (DByte)((hi << 4) | lo);
    }
    return AddBtcUtxo(txid, vout, valueSats);
}

DVoid DWeb3TransferReq::ClearBtcUtxos()
{
    DStdLib::memset(btcUtxos, 0, sizeof(btcUtxos));
    btcUtxoCount = 0;
}

DWeb3TransferResult::DWeb3TransferResult() : ok(false), family(DWEB3_FAMILY_BTC), httpStatus(0), txidMatches(false) {}

DWeb3SimulateResult::DWeb3SimulateResult() : ok(false), family(DWEB3_FAMILY_BTC), estimatedUnits(0), unitPrice(0) {}

DWeb3ReceiptResult::DWeb3ReceiptResult()
    : queryOk(false), found(false), txSuccess(false), family(DWEB3_FAMILY_BTC), blockOrSlot(0), gasOrEnergyUsed(0)
{
}

// ============================================================================
// 1. Bitcoin network presets
// ============================================================================

static const DWeb3ChainPreset kBuiltinChains[] = {
    { "btc", "Bitcoin Mainnet", "BTC", 8, DWEB3_FAMILY_BTC, "https://mempool.space/api", "https://mempool.space/tx/",
      false },
    { "btc-testnet4", "Bitcoin Testnet4", "BTC", 8, DWEB3_FAMILY_BTC, "https://mempool.space/testnet4/api",
      "https://mempool.space/testnet4/tx/", true },
    { "btc-testnet", "Bitcoin Testnet3", "BTC", 8, DWEB3_FAMILY_BTC, "https://mempool.space/testnet/api",
      "https://mempool.space/testnet/tx/", true },
    { "btc-signet", "Bitcoin Signet", "BTC", 8, DWEB3_FAMILY_BTC, "https://mempool.space/signet/api",
      "https://mempool.space/signet/tx/", true },
    { "btc-regtest", "Bitcoin Regtest", "BTC", 8, DWEB3_FAMILY_BTC, "http://127.0.0.1:3002/api",
      "http://127.0.0.1:3002/tx/", true },
};

DInt32 DWeb3Engine::GetBuiltinChainCount()
{
    return (DInt32)(sizeof(kBuiltinChains) / sizeof(kBuiltinChains[0]));
}

const DWeb3ChainPreset* DWeb3Engine::GetBuiltinChain(DInt32 index)
{
    if (index < 0 || index >= GetBuiltinChainCount()) return NULL;
    return &kBuiltinChains[index];
}

const DWeb3ChainPreset* DWeb3Engine::FindChain(DCStr key)
{
    if (key == NULL || key[0] == 0) return NULL;
    for (DInt32 i = 0; i < GetBuiltinChainCount(); i++)
        if (DStdLib::strcmp(kBuiltinChains[i].key, key) == 0) return &kBuiltinChains[i];
    return NULL;
}

DCStr DWeb3Engine::FamilyName(DWeb3ChainFamily family)
{
    return (family == DWEB3_FAMILY_BTC) ? "btc" : "unknown";
}

DWeb3ChainFamily DWeb3Engine::ParseFamily(DCStr familyStr)
{
    if (familyStr == NULL) return DWEB3_FAMILY_UNKNOWN;
    if (DStdLib::strcmp(familyStr, "btc") == 0 || DStdLib::strcmp(familyStr, "BTC") == 0 ||
        DStdLib::strcmp(familyStr, "bitcoin") == 0 || DStdLib::strcmp(familyStr, "BITCOIN") == 0)
        return DWEB3_FAMILY_BTC;
    return DWEB3_FAMILY_UNKNOWN;
}

DInt32 DWeb3Engine::DefaultDecimals(DWeb3ChainFamily)
{
    return 8;
}

// ============================================================================
// 2. Mnemonic and Bitcoin key derivation
// ============================================================================

static const char kHexLower[] = "0123456789abcdef";

static DInt32 hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static DStringA hex_of_bytes(const DByte* p, DInt32 n, DBool with0x)
{
    DStringA s;
    if (n > 0) s.Reserve(n * 2 + (with0x ? 2 : 0));
    if (with0x) s.Append("0x", 2);
    char pair[2];
    for (DInt32 i = 0; i < n; i++)
    {
        pair[0] = kHexLower[p[i] >> 4];
        pair[1] = kHexLower[p[i] & 0x0F];
        s.Append(pair, 2);
    }
    return s;
}

DBool DWeb3Engine::GenerateMnemonic(DInt32 wordCount, DStringA& outMnemonic)
{
    return DBIP39::Generate(wordCount, outMnemonic);
}

DBool DWeb3Engine::ParsePrivateKeyHex(DCStr hex, DByte skOut[32])
{
    if (hex == NULL || skOut == NULL) return false;
    while (*hex == ' ' || *hex == '\t' || *hex == '\r' || *hex == '\n')
        hex++;
    if (hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) hex += 2;
    DSizeT len = 0;
    while (hex[len] != '\0' && hex[len] != ' ' && hex[len] != '\t' && hex[len] != '\r' && hex[len] != '\n')
        len++;
    DCStr tail = hex + len;
    while (*tail == ' ' || *tail == '\t' || *tail == '\r' || *tail == '\n')
        tail++;
    if (*tail != '\0' || len != 64) return false;
    DByte tmp[32];
    DBool allZero = true;
    for (DInt32 i = 0; i < 32; i++)
    {
        DInt32 hi = hex_val(hex[2 * i]), lo = hex_val(hex[2 * i + 1]);
        if (hi < 0 || lo < 0)
        {
            DSecureZero(tmp, sizeof(tmp));
            return false;
        }
        tmp[i] = (DByte)((hi << 4) | lo);
        if (tmp[i] != 0) allZero = false;
    }
    if (allZero)
    {
        DSecureZero(tmp, sizeof(tmp));
        return false;
    }
    DStdLib::memcpy(skOut, tmp, 32);
    DSecureZero(tmp, sizeof(tmp));
    return true;
}

DStringA DWeb3Engine::PrivateKeyToHex(const DByte sk[32])
{
    if (sk == NULL) return DStringA();
    return hex_of_bytes(sk, 32, false);
}

DBool DWeb3Engine::DeriveFromPrivateKey(DWeb3ChainFamily family, const DByte sk[32], DWeb3DerivedAccount& out)
{
    out = DWeb3DerivedAccount();
    if (sk == NULL || family != DWEB3_FAMILY_BTC) return false;
    out.family = DWEB3_FAMILY_BTC;
    out.derivationPath = "raw";
    DStdLib::memcpy(out.privateKey, sk, 32);
    out.address = DBtcAddress::FromPrivateKey(sk, false, false);
    if (out.address.IsEmpty())
    {
        out = DWeb3DerivedAccount();
        return false;
    }
    return true;
}

DBool DWeb3Engine::DeriveFromMnemonic(DWeb3ChainFamily family, DCStr mnemonic, DCStr passphrase, DUInt32 accountIndex,
                                      DWeb3DerivedAccount& out)
{
    out = DWeb3DerivedAccount();
    if (family != DWEB3_FAMILY_BTC || mnemonic == NULL || !DBIP39::Validate(mnemonic)) return false;
    if (accountIndex >= 0x80000000U) return false;

    DByte seed[DBIP39_SEED_SIZE];
    if (!DBIP39::MnemonicToSeed(mnemonic, passphrase ? passphrase : "", seed))
    {
        DSecureZero(seed, sizeof(seed));
        return false;
    }
    const DBool ok = DeriveBtcAccountFromSeed(seed, 0u, 0u, false, false, out, accountIndex);
    DSecureZero(seed, sizeof(seed));
    return ok;
}

DBool DWeb3Engine::DeriveTaprootAccount(DCStr mnemonic, DCStr passphrase, DUInt32 accountIndex,
                                        DWeb3DerivedAccount& outAccount, DBool testnet)
{
    outAccount = DWeb3DerivedAccount();
    if (mnemonic == NULL || !DBIP39::Validate(mnemonic)) return false;
    if (accountIndex >= 0x80000000U) return false;

    DByte seed[DBIP39_SEED_SIZE];
    if (!DBIP39::MnemonicToSeed(mnemonic, passphrase ? passphrase : "", seed))
    {
        DSecureZero(seed, sizeof(seed));
        return false;
    }
    const DBool ok = DeriveBtcAccountFromSeed(seed, 0u, 0u, true, testnet, outAccount, accountIndex);
    DSecureZero(seed, sizeof(seed));
    return ok;
}

DBool DWeb3Engine::DeriveBtcAccountFromSeed(const DByte masterSeed[64], DUInt32 changeBranch, DUInt32 addressIndex,
                                            DBool taproot, DBool testnet, DWeb3DerivedAccount& outAccount,
                                            DUInt32 accountIndex)
{
    outAccount = DWeb3DerivedAccount();
    if (masterSeed == NULL || changeBranch > 1U || addressIndex >= 0x80000000U || accountIndex >= 0x80000000U)
        return false;

    DByte masterPriv[DBIP32_KEY_SIZE], masterChain[DBIP32_KEY_SIZE];
    if (!DBIP32::MasterFromSeed(masterSeed, DBIP39_SEED_SIZE, masterPriv, masterChain))
    {
        DSecureZero(masterPriv, sizeof(masterPriv));
        DSecureZero(masterChain, sizeof(masterChain));
        return false;
    }

    char pathBuf[64];
    DStdLib::snprintf(pathBuf, sizeof(pathBuf), "m/%d'/%u'/%u'/%u/%u", taproot ? 86 : 84, testnet ? 1U : 0U,
                      (unsigned)accountIndex, (unsigned)changeBranch, (unsigned)addressIndex);

    DByte childPriv[DBIP32_KEY_SIZE], childChain[DBIP32_KEY_SIZE];
    DBool ok = DBIP32::DerivePrivByPath(masterPriv, masterChain, pathBuf, childPriv, childChain);
    DSecureZero(masterPriv, sizeof(masterPriv));
    DSecureZero(masterChain, sizeof(masterChain));
    DSecureZero(childChain, sizeof(childChain));
    if (!ok)
    {
        DSecureZero(childPriv, sizeof(childPriv));
        return false;
    }

    DStringA addr = taproot ? DBtcTx::PrivKeyToTaprootAddress(childPriv, testnet)
                            : DBtcAddress::FromPrivateKey(childPriv, testnet, false);
    if (addr.GetDataLength() <= 0)
    {
        DSecureZero(childPriv, sizeof(childPriv));
        return false;
    }
    outAccount.family = DWEB3_FAMILY_BTC;
    outAccount.derivationPath = pathBuf;
    outAccount.address = addr;
    DStdLib::memcpy(outAccount.privateKey, childPriv, 32);
    DSecureZero(childPriv, sizeof(childPriv));
    return true;
}

DBool DWeb3Engine::DeriveBtcAccountByKindFromSeed(const DByte masterSeed[64], DBtcInputSpendKind spendKind,
                                                  DUInt32 changeBranch, DUInt32 addressIndex, DBool testnet,
                                                  DWeb3DerivedAccount& outAccount, DUInt32 accountIndex)
{
    if (spendKind == DBTC_SPEND_P2WPKH)
        return DeriveBtcAccountFromSeed(masterSeed, changeBranch, addressIndex, false, testnet, outAccount,
                                        accountIndex);
    if (spendKind == DBTC_SPEND_P2TR)
        return DeriveBtcAccountFromSeed(masterSeed, changeBranch, addressIndex, true, testnet, outAccount,
                                        accountIndex);

    outAccount = DWeb3DerivedAccount();
    if (masterSeed == NULL || changeBranch > 1U || addressIndex >= 0x80000000U || accountIndex >= 0x80000000U)
        return false;

    DByte masterPriv[DBIP32_KEY_SIZE], masterChain[DBIP32_KEY_SIZE];
    if (!DBIP32::MasterFromSeed(masterSeed, DBIP39_SEED_SIZE, masterPriv, masterChain))
    {
        DSecureZero(masterPriv, sizeof(masterPriv));
        DSecureZero(masterChain, sizeof(masterChain));
        return false;
    }

    const DInt32 purpose = (spendKind == DBTC_SPEND_P2SH_P2WPKH) ? 49 : 44;
    char pathBuf[64];
    DStdLib::snprintf(pathBuf, sizeof(pathBuf), "m/%d'/%u'/%u'/%u/%u", purpose, testnet ? 1U : 0U,
                      (unsigned)accountIndex, (unsigned)changeBranch, (unsigned)addressIndex);

    DByte childPriv[DBIP32_KEY_SIZE], childChain[DBIP32_KEY_SIZE];
    DBool ok = DBIP32::DerivePrivByPath(masterPriv, masterChain, pathBuf, childPriv, childChain);
    DSecureZero(masterPriv, sizeof(masterPriv));
    DSecureZero(masterChain, sizeof(masterChain));
    DSecureZero(childChain, sizeof(childChain));
    if (!ok)
    {
        DSecureZero(childPriv, sizeof(childPriv));
        return false;
    }

    DByte h160[DBTC_HASH160_SIZE];
    if (!DBtcAddress::PubKeyHashFromPrivateKey(childPriv, h160, NULL))
    {
        DSecureZero(childPriv, sizeof(childPriv));
        return false;
    }
    DStringA addr = (spendKind == DBTC_SPEND_P2SH_P2WPKH) ? DBtcAddress::ToBase58NestedP2WPKH(h160, testnet)
                                                          : DBtcAddress::ToBase58P2PKH(h160, testnet);
    DSecureZero(h160, sizeof(h160));
    if (addr.GetDataLength() <= 0)
    {
        DSecureZero(childPriv, sizeof(childPriv));
        return false;
    }
    outAccount.family = DWEB3_FAMILY_BTC;
    outAccount.derivationPath = pathBuf;
    outAccount.address = addr;
    DStdLib::memcpy(outAccount.privateKey, childPriv, 32);
    DSecureZero(childPriv, sizeof(childPriv));
    return true;
}

DBool DWeb3Engine::DeriveBtcAccountEx(DCStr mnemonic, DCStr passphrase, DUInt32 changeBranch, DUInt32 addressIndex,
                                      DBool taproot, DBool testnet, DWeb3DerivedAccount& outAccount,
                                      DUInt32 accountIndex)
{
    outAccount = DWeb3DerivedAccount();
    if (mnemonic == NULL || !DBIP39::Validate(mnemonic)) return false;
    if (changeBranch > 1U || addressIndex >= 0x80000000U || accountIndex >= 0x80000000U) return false;

    DByte seed[DBIP39_SEED_SIZE];
    if (!DBIP39::MnemonicToSeed(mnemonic, passphrase ? passphrase : "", seed))
    {
        DSecureZero(seed, sizeof(seed));
        return false;
    }
    const DBool ok =
        DeriveBtcAccountFromSeed(seed, changeBranch, addressIndex, taproot, testnet, outAccount, accountIndex);
    DSecureZero(seed, sizeof(seed));
    return ok;
}

// ============================================================================
// 3. Address validation
// ============================================================================

DBool DWeb3Engine::ValidateAddress(DWeb3ChainFamily family, DCStr addrStr, DStringA* canonicalOut)
{
    if (addrStr == NULL || addrStr[0] == 0 || family != DWEB3_FAMILY_BTC) return false;
    return DBtcAddress::Validate(addrStr, canonicalOut, NULL);
}

// ============================================================================
// 4. Exact fixed-point decimal conversion
// ============================================================================

static DBool u256_is_zero(const DByte a[32])
{
    for (DInt32 i = 0; i < 32; i++)
        if (a[i] != 0) return false;
    return true;
}

static DBool u256_mul10_add(DByte a[32], DByte digit)
{
    DUInt32 carry = digit;
    for (DInt32 i = 31; i >= 0; i--)
    {
        DUInt32 prod = (DUInt32)a[i] * 10U + carry;
        a[i] = (DByte)(prod & 0xFFU);
        carry = prod >> 8;
    }
    return carry == 0;
}

static DByte u256_div10(DByte a[32])
{
    DUInt32 rem = 0;
    for (DInt32 i = 0; i < 32; i++)
    {
        DUInt32 cur = (rem << 8) | a[i];
        a[i] = (DByte)(cur / 10U);
        rem = cur % 10U;
    }
    return (DByte)rem;
}

DBool DWeb3Engine::ParseHumanAmount(DCStr humanAmount, DInt32 decimals, DByte amount256Out[32])
{
    if (amount256Out != NULL) DStdLib::memset(amount256Out, 0, 32);
    if (humanAmount == NULL || amount256Out == NULL || decimals < 0 || decimals > 36) return false;

    DCStr s = humanAmount;
    while (*s == ' ' || *s == '\t')
        s++;
    if (*s == 0) return false;

    DByte acc[32];
    DStdLib::memset(acc, 0, sizeof(acc));
    DBool seenDot = false;
    DInt32 intDigits = 0;
    DInt32 fracDigits = 0;

    while (*s != 0 && *s != ' ' && *s != '\t')
    {
        char c = *s++;
        if (c == '.')
        {
            if (seenDot) return false;
            seenDot = true;
            continue;
        }
        if (c < '0' || c > '9') return false;
        if (seenDot)
        {
            fracDigits++;
            if (fracDigits > decimals) return false;
        }
        else
            intDigits++;
        if (!u256_mul10_add(acc, (DByte)(c - '0'))) return false;
    }
    while (*s == ' ' || *s == '\t')
        s++;
    if (*s != 0) return false;
    if (intDigits == 0 && fracDigits == 0) return false;

    for (DInt32 i = fracDigits; i < decimals; i++)
        if (!u256_mul10_add(acc, 0)) return false;

    DStdLib::memcpy(amount256Out, acc, 32);
    return true;
}

DBool DWeb3Engine::Amount256ToU64(const DByte amount256[32], DUInt64& u64Out)
{
    u64Out = 0;
    if (amount256 == NULL) return false;
    for (DInt32 i = 0; i < 24; i++)
        if (amount256[i] != 0) return false;
    DUInt64 v = 0;
    for (DInt32 i = 24; i < 32; i++)
        v = (v << 8) | amount256[i];
    u64Out = v;
    return true;
}

DStringA DWeb3Engine::FormatHumanAmount(const DByte amount256[32], DInt32 decimals)
{
    if (amount256 == NULL || decimals < 0 || decimals > 36) return DStringA("0");
    DByte work[32];
    DStdLib::memcpy(work, amount256, 32);
    if (u256_is_zero(work)) return DStringA("0");

    char rev[96];
    DInt32 n = 0;
    while (!u256_is_zero(work) && n < 90)
        rev[n++] = (char)('0' + u256_div10(work));
    while (n <= decimals)
        rev[n++] = '0';

    DInt32 fracDrop = 0;
    while (fracDrop < decimals && rev[fracDrop] == '0')
        fracDrop++;

    DStringA out;
    for (DInt32 i = n - 1; i >= decimals; i--)
        out.Append(&rev[i], 1);
    if (fracDrop < decimals)
    {
        out.Append(".", 1);
        for (DInt32 i = decimals - 1; i >= fracDrop; i--)
            out.Append(&rev[i], 1);
    }
    return out;
}

static DStringA format_u256_0x(const DByte be32[32])
{
    DInt32 start = 0;
    while (start < 31 && be32[start] == 0)
        start++;
    DStringA s("0x");
    DBool first = true;
    for (DInt32 i = start; i < 32; i++)
    {
        DByte hi = be32[i] >> 4;
        DByte lo = be32[i] & 0x0F;
        if (first && hi == 0)
        {
            char c = kHexLower[lo];
            s.Append(&c, 1);
        }
        else
        {
            char pair[2] = { kHexLower[hi], kHexLower[lo] };
            s.Append(pair, 2);
        }
        first = false;
    }
    return s;
}

static DVoid u64_to_be32(DUInt64 v, DByte out32[32])
{
    DStdLib::memset(out32, 0, 32);
    for (DInt32 i = 0; i < 8; i++)
        out32[31 - i] = (DByte)((v >> (i * 8)) & 0xFF);
}

// ============================================================================
// 5. Offline Bitcoin transfer build & sign
// ============================================================================

DBool DWeb3Engine::BuildOfflineTransfer(const DWeb3TransferReq& req, DWeb3TransferResult& out)
{
    out = DWeb3TransferResult();
    out.family = req.family;
    if (req.family != DWEB3_FAMILY_BTC)
    {
        out.message = "Unsupported chain family";
        return false;
    }

    DWeb3DerivedAccount sender;
    if (!DeriveFromPrivateKey(DWEB3_FAMILY_BTC, req.privateKey, sender))
    {
        out.message = "Invalid private key";
        return false;
    }
    out.fromAddress = sender.address;

    if (!ValidateAddress(DWEB3_FAMILY_BTC, req.toAddress.GetStr(), &out.toAddress))
    {
        out.message = "Invalid recipient address or bad checksum";
        return false;
    }

    DInt32 dec = req.decimals > 0 ? req.decimals : 8;
    DByte amount256[32];
    if (!ParseHumanAmount(req.humanAmount.GetStr(), dec, amount256) || u256_is_zero(amount256))
    {
        out.message = "Invalid transfer amount or amount must be greater than 0";
        return false;
    }
    out.amountRawHex = format_u256_0x(amount256);

    DUInt64 sats = 0;
    if (!Amount256ToU64(amount256, sats) || sats < DBTC_DUST_THRESHOLD_SATS)
    {
        out.message = "BTC transfer amount cannot be below dust threshold (546 satoshis = 0.00000546 BTC)";
        return false;
    }

    DBool isTestnet = false;
    DBtcAddress::Validate(out.toAddress.GetStr(), NULL, &isTestnet);
    out.fromAddress = req.btcUseTaproot ? DBtcTx::PrivKeyToTaprootAddress(req.privateKey, isTestnet)
                                        : DBtcAddress::FromPrivateKey(req.privateKey, isTestnet, false);

    DUInt64 feeRate = req.btcFeeRateSatVb > 0 ? req.btcFeeRateSatVb : 2ULL;
    if (feeRate > 1000000ULL)
    {
        out.message = "BTC fee rate exceeds safety cap (1000000 sat/vB)";
        return false;
    }
    const DUInt64 estVb =
        (DUInt64)(req.btcUseTaproot ? DBtcTx::EstimateTaprootVSize(1, 1) : DBtcTx::EstimateP2WPKHVSize(1, 1));
    DUInt64 estFee = estVb * feeRate;
    const DUInt64 kMaxBtcSats = 21000000ULL * 100000000ULL;
    if (estFee > kMaxBtcSats || sats > kMaxBtcSats - estFee)
    {
        out.message = "BTC transfer amount exceeds maximum supply";
        return false;
    }

    DBtcOutput recip;
    recip.address = out.toAddress;
    recip.valueSats = sats;

    DStringA changeAddr = out.fromAddress;
    if (req.btcChangeAddress.GetDataLength() > 0)
    {
        DBool changeTestnet = false;
        DStringA canonChange;
        if (!DBtcAddress::Validate(req.btcChangeAddress.GetStr(), &canonChange, &changeTestnet) ||
            changeTestnet != isTestnet)
        {
            out.message = "Invalid BTC change address or network mismatch";
            return false;
        }
        changeAddr = canonChange;
    }

    DBtcSignedTx signedTx;
    if (req.btcUtxoCount > 0)
    {
        DBool built = req.btcUseTaproot
                          ? DBtcTx::SelectCoinsAndBuildTaproot(req.privateKey, req.btcUtxos, req.btcUtxoCount, &recip,
                                                               1, feeRate, changeAddr.GetStr(), signedTx)
                          : DBtcTx::SelectCoinsAndBuildP2WPKH(req.privateKey, req.btcUtxos, req.btcUtxoCount, &recip, 1,
                                                              feeRate, changeAddr.GetStr(), signedTx);
        if (!built)
        {
            out.message = signedTx.message;
            return false;
        }
    }
    else
    {
        DBtcUtxo utxo;
        DBool hasPrevTxid = false;
        for (DInt32 i = 0; i < 32; i++)
        {
            if (req.btcPrevTxid[i] != 0)
            {
                hasPrevTxid = true;
                break;
            }
        }
        if (hasPrevTxid)
            DStdLib::memcpy(utxo.txid, req.btcPrevTxid, 32);
        else
            DBtcTx::Hash256((const DByte*)out.fromAddress.GetStr(), out.fromAddress.GetDataLength(), utxo.txid);
        utxo.vout = req.btcPrevVout;
        utxo.valueSats = (req.btcPrevValueSats > 0) ? req.btcPrevValueSats : (sats + estFee);

        DBool built = req.btcUseTaproot ? DBtcTx::SelectCoinsAndBuildTaproot(req.privateKey, &utxo, 1, &recip, 1,
                                                                             feeRate, changeAddr.GetStr(), signedTx)
                                        : DBtcTx::SelectCoinsAndBuildP2WPKH(req.privateKey, &utxo, 1, &recip, 1,
                                                                            feeRate, changeAddr.GetStr(), signedTx);
        if (!built)
        {
            out.message = signedTx.message;
            return false;
        }
    }
    out.txid = signedTx.txidHex;
    out.signedTxHex = hex_of_bytes(signedTx.rawBytes, signedTx.rawLen, false);
    out.ok = true;
    return true;
}

// ============================================================================
// 6. Online Bitcoin balance, simulation, receipt, and broadcast
// ============================================================================

DBool DWeb3Engine::CoQueryNativeBalance(DEventLoop* loop, DWeb3ChainFamily family, DCStr rpcUrl, DCStr apiKey,
                                        DCStr address, DStringA& humanBalanceOut, DByte rawBalance32Out[32],
                                        DStringA* err)
{
    humanBalanceOut = DStringA("0");
    if (rawBalance32Out != NULL) DStdLib::memset(rawBalance32Out, 0, 32);
    if (loop == NULL || rpcUrl == NULL || address == NULL || rawBalance32Out == NULL)
    {
        if (err) *err = "Missing required parameter";
        return false;
    }
    if (family != DWEB3_FAMILY_BTC)
    {
        if (err) *err = "Unsupported chain family";
        return false;
    }
    DStringA canon;
    if (!DBtcAddress::Validate(address, &canon, NULL))
    {
        if (err) *err = "Invalid BTC address format";
        return false;
    }
    DBtcNodeConfig cfg;
    cfg.baseUrl = rpcUrl;
    if (apiKey) cfg.apiKey = apiKey;
    cfg.proxyUrl = GetDefaultProxy();
    DUInt64 totalSats = 0;
    if (!DBtcNode::CoGetBalance(loop, cfg, canon.GetStr(), totalSats, NULL, err)) return false;
    u64_to_be32(totalSats, rawBalance32Out);
    humanBalanceOut = FormatHumanAmount(rawBalance32Out, 8);
    return true;
}

DBool DWeb3Engine::CoSimulateTransfer(DEventLoop* loop, const DWeb3TransferReq& req, DWeb3SimulateResult& out)
{
    out = DWeb3SimulateResult();
    out.family = req.family;
    if (req.family != DWEB3_FAMILY_BTC)
    {
        out.message = "Unsupported chain family";
        return false;
    }

    DWeb3DerivedAccount sender;
    if (!DeriveFromPrivateKey(DWEB3_FAMILY_BTC, req.privateKey, sender))
    {
        out.message = "Invalid private key";
        return false;
    }
    DStringA canonTo;
    if (!ValidateAddress(DWEB3_FAMILY_BTC, req.toAddress.GetStr(), &canonTo))
    {
        out.message = "Invalid recipient address";
        return false;
    }
    DInt32 dec = req.decimals > 0 ? req.decimals : 8;
    DByte amount256[32];
    if (!ParseHumanAmount(req.humanAmount.GetStr(), dec, amount256) || u256_is_zero(amount256))
    {
        out.message = "Invalid transfer amount";
        return false;
    }
    DUInt64 sats = 0;
    if (!Amount256ToU64(amount256, sats) || sats < DBTC_DUST_THRESHOLD_SATS)
    {
        out.message = "BTC transfer amount cannot be below dust threshold (546 satoshis)";
        return false;
    }
    DBtcNodeConfig cfg;
    cfg.baseUrl = req.rpcUrl;
    cfg.apiKey = DStringA(req.apiKey.GetStr(), req.apiKey.GetDataLength());
    cfg.proxyUrl = _EffectiveProxy(req.proxyUrl);
    cfg.timeoutMs = req.timeoutMs;

    DUInt64 feeRate = req.btcFeeRateSatVb;
    if (feeRate == 0)
    {
        DUInt64 fast = 2, half = 2, hour = 1;
        if (DBtcNode::CoGetRecommendedFee(loop, cfg, fast, half, hour, NULL) && half > 0)
            feeRate = half;
        else
            feeRate = 2;
    }
    if (feeRate > 1000000ULL)
    {
        out.message = "BTC fee rate exceeds safety cap (1000000 sat/vB)";
        return false;
    }
    out.estimatedUnits =
        (DUInt64)(req.btcUseTaproot ? DBtcTx::EstimateTaprootVSize(1, 2) : DBtcTx::EstimateP2WPKHVSize(1, 2));
    out.unitPrice = feeRate;
    DByte fee32[32];
    DUInt64 feeSats = (out.unitPrice != 0 && out.estimatedUnits > 0xFFFFFFFFFFFFFFFFULL / out.unitPrice)
                          ? 0xFFFFFFFFFFFFFFFFULL
                          : (out.estimatedUnits * out.unitPrice);
    u64_to_be32(feeSats, fee32);
    out.estimatedFeeHuman = FormatHumanAmount(fee32, 8);
    out.message = req.btcUseTaproot ? "BTC Taproot P2TR virtual size (vB) and live fee estimate complete"
                                    : "BTC SegWit P2WPKH virtual size (vB) and live fee estimate complete";
    out.ok = true;
    return true;
}

DBool DWeb3Engine::CoGetTransactionReceipt(DEventLoop* loop, DWeb3ChainFamily family, DCStr rpcUrl, DCStr apiKey,
                                           DCStr txid, DWeb3ReceiptResult& out)
{
    out = DWeb3ReceiptResult();
    out.family = family;
    if (txid != NULL) out.txid = txid;
    if (loop == NULL || rpcUrl == NULL || txid == NULL || txid[0] == 0)
    {
        out.message = "Missing required parameter";
        return false;
    }
    if (family != DWEB3_FAMILY_BTC)
    {
        out.message = "Unsupported chain family";
        return false;
    }
    DCStr s = txid;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    DBtcNodeConfig cfg;
    cfg.baseUrl = rpcUrl;
    if (apiKey) cfg.apiKey = apiKey;
    cfg.proxyUrl = GetDefaultProxy();
    DBtcTxReceipt r;
    if (!DBtcNode::CoGetTransactionStatus(loop, cfg, s, r))
    {
        out.message = r.message;
        return false;
    }
    out.queryOk = true;
    out.found = r.found;
    out.txSuccess = r.found;
    out.blockOrSlot = r.blockHeight;
    out.gasOrEnergyUsed = 0;
    out.statusText = !r.found ? DStringA("PENDING") : (r.confirmed ? DStringA("CONFIRMED") : DStringA("MEMPOOL"));
    out.message = r.message;
    return true;
}

DBool DWeb3Engine::CoExecuteTransfer(DEventLoop* loop, const DWeb3TransferReq& req, DWeb3TransferResult& out)
{
    out = DWeb3TransferResult();
    out.family = req.family;
    if (req.family != DWEB3_FAMILY_BTC)
    {
        out.message = "Unsupported chain family";
        return false;
    }

    DWeb3DerivedAccount sender;
    if (!DeriveFromPrivateKey(DWEB3_FAMILY_BTC, req.privateKey, sender))
    {
        out.message = "Invalid private key";
        return false;
    }
    out.fromAddress = sender.address;

    if (!ValidateAddress(DWEB3_FAMILY_BTC, req.toAddress.GetStr(), &out.toAddress))
    {
        out.message = "Invalid recipient address or bad checksum";
        return false;
    }

    DInt32 dec = req.decimals > 0 ? req.decimals : 8;
    DByte amount256[32];
    if (!ParseHumanAmount(req.humanAmount.GetStr(), dec, amount256) || u256_is_zero(amount256))
    {
        out.message = "Invalid transfer amount or amount must be greater than 0";
        return false;
    }
    out.amountRawHex = format_u256_0x(amount256);

    DUInt64 sats = 0;
    if (!Amount256ToU64(amount256, sats) || sats < DBTC_DUST_THRESHOLD_SATS)
    {
        out.message = "BTC transfer amount cannot be below dust threshold (546 satoshis)";
        return false;
    }
    DBool isTestnet = false;
    DBtcAddress::Validate(out.toAddress.GetStr(), NULL, &isTestnet);
    out.fromAddress = req.btcUseTaproot ? DBtcTx::PrivKeyToTaprootAddress(req.privateKey, isTestnet)
                                        : DBtcAddress::FromPrivateKey(req.privateKey, isTestnet, false);

    DBtcNodeConfig cfg;
    cfg.baseUrl = req.rpcUrl;
    cfg.apiKey = DStringA(req.apiKey.GetStr(), req.apiKey.GetDataLength());
    cfg.proxyUrl = _EffectiveProxy(req.proxyUrl);
    cfg.timeoutMs = req.timeoutMs;

    DStringA changeAddr = out.fromAddress;
    const DBool hasCustomChange = (req.btcChangeAddress.GetDataLength() > 0);
    if (hasCustomChange)
    {
        DBool changeTestnet = false;
        DStringA canonChange;
        if (!DBtcAddress::Validate(req.btcChangeAddress.GetStr(), &canonChange, &changeTestnet) ||
            changeTestnet != isTestnet)
        {
            out.message = "Invalid BTC change address or network mismatch";
            return false;
        }
        changeAddr = canonChange;
    }

    DBtcSignedTx signedTx;
    DBtcBroadcast b;
    DBool ok = false;
    if (req.btcUseTaproot || req.btcUtxoCount > 0 || hasCustomChange)
    {
        DBtcUtxo fetchedUtxos[DBTC_MAX_INPUTS];
        const DBtcUtxo* utxoPool = req.btcUtxos;
        DInt32 utxoCount = req.btcUtxoCount;
        if (utxoCount <= 0)
        {
            DStringA utxoErr;
            if (!DBtcNode::CoGetUtxos(loop, cfg, out.fromAddress.GetStr(), fetchedUtxos, DBTC_MAX_INPUTS, utxoCount,
                                      &utxoErr) ||
                utxoCount <= 0)
            {
                out.message = utxoErr.GetDataLength() > 0 ? utxoErr : DStringA("No spendable BTC UTXOs found");
                return false;
            }
            utxoPool = fetchedUtxos;
        }
        DUInt64 feeRate = req.btcFeeRateSatVb;
        if (feeRate == 0)
        {
            DUInt64 fast = 2, half = 2, hour = 1;
            if (DBtcNode::CoGetRecommendedFee(loop, cfg, fast, half, hour, NULL) && half > 0)
                feeRate = half;
            else
                feeRate = 2;
        }
        if (feeRate == 0ULL || feeRate > 1000000ULL)
        {
            out.message = "BTC fee rate exceeds safety cap (1000000 sat/vB); signing blocked";
            return false;
        }
        DBtcOutput recip;
        recip.address = out.toAddress;
        recip.valueSats = sats;
        DBool built = req.btcUseTaproot
                          ? DBtcTx::SelectCoinsAndBuildTaproot(req.privateKey, utxoPool, utxoCount, &recip, 1, feeRate,
                                                               changeAddr.GetStr(), signedTx)
                          : DBtcTx::SelectCoinsAndBuildP2WPKH(req.privateKey, utxoPool, utxoCount, &recip, 1, feeRate,
                                                              changeAddr.GetStr(), signedTx);
        if (!built)
        {
            out.message = signedTx.message;
            return false;
        }
        ok = DBtcNode::CoBroadcastRawTx(loop, cfg, signedTx.rawBytes, signedTx.rawLen, b);
        b.txidMatches = (ok && b.txid == signedTx.txidHex);
    }
    else
    {
        if (req.btcFeeRateSatVb > 1000000ULL)
        {
            out.message = "BTC fee rate exceeds safety cap (1000000 sat/vB); signing blocked";
            return false;
        }
        ok = DBtcNode::CoTransferBtc(loop, cfg, req.privateKey, out.toAddress.GetStr(), sats, req.btcFeeRateSatVb,
                                     signedTx, b);
    }
    out.ok = ok;
    out.httpStatus = b.httpStatus;
    out.txid = b.txid.GetDataLength() > 0 ? b.txid : signedTx.txidHex;
    if (signedTx.rawLen > 0) out.signedTxHex = hex_of_bytes(signedTx.rawBytes, signedTx.rawLen, false);
    out.txidMatches = b.txidMatches;
    out.message = b.message;
    return ok;
}

namespace
{
enum UnifiedOp
{
    kUniNativeBalance,
    kUniSimulate,
    kUniReceipt,
    kUniExecute
};

struct UnifiedCall
{
    DEventLoop* loop;
    UnifiedOp op;
    DWeb3ChainFamily family;
    DCStr rpcUrl;
    DCStr apiKey;
    DCStr address;
    DCStr txid;
    DStringA* humanBalanceOut;
    DByte* rawBalance32Out;
    DStringA* errOut;
    const DWeb3TransferReq* req;
    DWeb3TransferResult* resOut;
    DWeb3SimulateResult* simOut;
    DWeb3ReceiptResult* receiptOut;
    DBool ok;
};
}  // namespace

static DVoid unified_coro(DVoid* arg)
{
    UnifiedCall* c = (UnifiedCall*)arg;
    switch (c->op)
    {
        case kUniNativeBalance:
            c->ok = DWeb3Engine::CoQueryNativeBalance(c->loop, c->family, c->rpcUrl, c->apiKey, c->address,
                                                      *c->humanBalanceOut, c->rawBalance32Out, c->errOut);
            break;
        case kUniSimulate:
            c->ok = DWeb3Engine::CoSimulateTransfer(c->loop, *c->req, *c->simOut);
            break;
        case kUniReceipt:
            c->ok =
                DWeb3Engine::CoGetTransactionReceipt(c->loop, c->family, c->rpcUrl, c->apiKey, c->txid, *c->receiptOut);
            break;
        case kUniExecute:
            c->ok = DWeb3Engine::CoExecuteTransfer(c->loop, *c->req, *c->resOut);
            break;
    }
    c->loop->Stop();
}

static DBool run_unified_blocking(UnifiedCall& c)
{
    DNet::Init();
    DEventLoop loop;
    DScheduler sched(&loop);
    c.loop = &loop;
    c.ok = false;
    sched.Spawn(unified_coro, &c, 256 * 1024);
    if (sched.GetAliveCount() > 0) loop.Run();
    return c.ok;
}

DBool DWeb3Engine::QueryNativeBalance(DWeb3ChainFamily family, DCStr rpcUrl, DCStr apiKey, DCStr address,
                                      DStringA& humanBalanceOut, DByte rawBalance32Out[32], DStringA* err)
{
    UnifiedCall c;
    DStdLib::memset(&c, 0, sizeof(c));
    c.op = kUniNativeBalance;
    c.family = family;
    c.rpcUrl = rpcUrl;
    c.apiKey = apiKey;
    c.address = address;
    c.humanBalanceOut = &humanBalanceOut;
    c.rawBalance32Out = rawBalance32Out;
    c.errOut = err;
    return run_unified_blocking(c);
}

DBool DWeb3Engine::SimulateTransfer(const DWeb3TransferReq& req, DWeb3SimulateResult& out)
{
    UnifiedCall c;
    DStdLib::memset(&c, 0, sizeof(c));
    c.op = kUniSimulate;
    c.req = &req;
    c.simOut = &out;
    return run_unified_blocking(c);
}

DBool DWeb3Engine::GetTransactionReceipt(DWeb3ChainFamily family, DCStr rpcUrl, DCStr apiKey, DCStr txid,
                                         DWeb3ReceiptResult& out)
{
    UnifiedCall c;
    DStdLib::memset(&c, 0, sizeof(c));
    c.op = kUniReceipt;
    c.family = family;
    c.rpcUrl = rpcUrl;
    c.apiKey = apiKey;
    c.txid = txid;
    c.receiptOut = &out;
    return run_unified_blocking(c);
}

DBool DWeb3Engine::ExecuteTransfer(const DWeb3TransferReq& req, DWeb3TransferResult& out)
{
    UnifiedCall c;
    DStdLib::memset(&c, 0, sizeof(c));
    c.op = kUniExecute;
    c.req = &req;
    c.resOut = &out;
    return run_unified_blocking(c);
}
