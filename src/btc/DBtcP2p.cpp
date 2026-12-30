//
//  DBtcP2p.cpp —— 比特币原生 P2P 区块头同步与 BIP-157/158 GCS 紧致过滤器实现 (零 CRT, 跨平台)
//  Created by BTCWit Contributors.
//

#include "DBtcP2p.h"
#include "Base/DAPI.h"
#include "Base/DNew.h"
#include "Base/DPath.h"
#include "Base/DStdLib.h"
#include "Base/DTime.h"
#include "Component/DFileMgr.h"
#include "Crypt/DRBG/DCSPRNG.h"
#include "Crypt/Hash/DDigest.h"
#include "Crypt/Hash/DSipHash.h"
#include "Net/Base/DNet.h"
#include "Net/Socket/DTCP.h"
#include "btc/DWeb3NetLog.h"
#include "btc/DWeb3Proxy.h"

namespace
{
static const DUInt32 kP2pMaxPayload = 4u * 1024u * 1024u;  // 4 MB 严格单消息上限
static const DUInt32 kBip158P = 19u;
static const DUInt64 kBip158M = 784931ULL;

static DVoid _PutU32LE(DByte* p, DUInt32 v)
{
    p[0] = (DByte)(v & 0xFFu);
    p[1] = (DByte)((v >> 8) & 0xFFu);
    p[2] = (DByte)((v >> 16) & 0xFFu);
    p[3] = (DByte)((v >> 24) & 0xFFu);
}

static DVoid _PutU64LE(DByte* p, DUInt64 v)
{
    for (DInt32 i = 0; i < 8; ++i)
        p[i] = (DByte)((v >> (i * 8)) & 0xFFu);
}

static DUInt32 _GetU32LE(const DByte* p)
{
    return (DUInt32)p[0] | ((DUInt32)p[1] << 8) | ((DUInt32)p[2] << 16) | ((DUInt32)p[3] << 24);
}

static DUInt64 _GetU64LE(const DByte* p)
{
    DUInt64 v = 0;
    for (DInt32 i = 0; i < 8; ++i)
        v |= ((DUInt64)p[i] << (i * 8));
    return v;
}

static DVoid _Sha256d(const DByte* data, DSizeT len, DByte out32[32])
{
    DByte h1[32];
    DDigest::SHA256Span(data, len, h1);
    DDigest::SHA256Span(h1, 32u, out32);
}

static DBool _AppendCompactSize(DBuffer& out, DUInt64 v)
{
    if (v < 0xFDULL)
    {
        DByte b = (DByte)v;
        return out.Append(&b, 1u);
    }
    if (v <= 0xFFFFULL)
    {
        DByte b[3] = { 0xFDu, (DByte)(v & 0xFFu), (DByte)((v >> 8) & 0xFFu) };
        return out.Append(b, 3u);
    }
    if (v <= 0xFFFFFFFFULL)
    {
        DByte b[5] = { 0xFEu, (DByte)(v & 0xFFu), (DByte)((v >> 8) & 0xFFu), (DByte)((v >> 16) & 0xFFu),
                       (DByte)((v >> 24) & 0xFFu) };
        return out.Append(b, 5u);
    }
    DByte b[9];
    b[0] = 0xFFu;
    _PutU64LE(b + 1, v);
    return out.Append(b, 9u);
}

static DBool _ReadCompactSize(const DByte* p, DInt32 len, DInt32& pos, DUInt64& out)
{
    out = 0;
    if (pos >= len) return false;
    const DByte tag = p[pos++];
    if (tag < 0xFDu)
    {
        out = tag;
        return true;
    }
    if (tag == 0xFDu && pos + 2 <= len)
    {
        out = (DUInt64)p[pos] | ((DUInt64)p[pos + 1] << 8);
        pos += 2;
        return true;
    }
    if (tag == 0xFEu && pos + 4 <= len)
    {
        out = (DUInt64)_GetU32LE(p + pos);
        pos += 4;
        return true;
    }
    if (tag == 0xFFu && pos + 8 <= len)
    {
        out = _GetU64LE(p + pos);
        pos += 8;
        return true;
    }
    return false;
}

// 64x64 -> 128 位乘法取高 64 位 (BIP-158 FastRange64: floor((hash * F) / 2^64))
static DUInt64 _FastRange64(DUInt64 x, DUInt64 F)
{
    const DUInt64 xLo = x & 0xFFFFFFFFULL;
    const DUInt64 xHi = x >> 32;
    const DUInt64 fLo = F & 0xFFFFFFFFULL;
    const DUInt64 fHi = F >> 32;

    const DUInt64 p0 = xLo * fLo;
    const DUInt64 p1 = xLo * fHi;
    const DUInt64 p2 = xHi * fLo;
    const DUInt64 p3 = xHi * fHi;

    const DUInt64 mid = (p0 >> 32) + (p1 & 0xFFFFFFFFULL) + (p2 & 0xFFFFFFFFULL);
    return p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
}

static DVoid _SortU64(DUInt64* arr, DInt32 n)
{
    // 原地堆排序 O(N log N), 零递归栈消耗
    auto siftDown = [&](DInt32 start, DInt32 end)
    {
        DInt32 root = start;
        while (root * 2 + 1 <= end)
        {
            DInt32 child = root * 2 + 1;
            DInt32 swapIdx = root;
            if (arr[swapIdx] < arr[child]) swapIdx = child;
            if (child + 1 <= end && arr[swapIdx] < arr[child + 1]) swapIdx = child + 1;
            if (swapIdx == root) return;
            const DUInt64 tmp = arr[root];
            arr[root] = arr[swapIdx];
            arr[swapIdx] = tmp;
            root = swapIdx;
        }
    };
    for (DInt32 i = (n - 2) / 2; i >= 0; --i)
        siftDown(i, n - 1);
    for (DInt32 end = n - 1; end > 0; --end)
    {
        const DUInt64 tmp = arr[end];
        arr[end] = arr[0];
        arr[0] = tmp;
        siftDown(0, end - 1);
    }
}

struct _BitWriter
{
    DBuffer* out;
    DByte curByte;
    DInt32 bitsUsed;

    _BitWriter(DBuffer* o) : out(o), curByte(0), bitsUsed(0) {}

    DBool WriteBit(DUInt32 b)
    {
        curByte = (DByte)((curByte << 1) | (b & 1u));
        ++bitsUsed;
        if (bitsUsed == 8)
        {
            if (!out->Append(&curByte, 1u)) return false;
            curByte = 0;
            bitsUsed = 0;
        }
        return true;
    }

    DBool WriteBits(DUInt64 val, DInt32 nBits)
    {
        for (DInt32 i = nBits - 1; i >= 0; --i)
        {
            if (!WriteBit((DUInt32)((val >> i) & 1ULL))) return false;
        }
        return true;
    }

    DBool Flush()
    {
        if (bitsUsed > 0)
        {
            curByte = (DByte)(curByte << (8 - bitsUsed));
            if (!out->Append(&curByte, 1u)) return false;
            curByte = 0;
            bitsUsed = 0;
        }
        return true;
    }
};

struct _BitReader
{
    const DByte* data;
    DSizeT totalBits;
    DSizeT bitPos;

    _BitReader(const DByte* d, DInt32 byteLen) : data(d), totalBits(byteLen > 0 ? (DSizeT)byteLen * 8u : 0u), bitPos(0)
    {
    }

    DBool ReadBit(DUInt32& outBit)
    {
        if (!data || bitPos >= totalBits) return false;
        const DSizeT byteIdx = bitPos >> 3;
        const DSizeT bitIdx = 7u - (bitPos & 7u);
        outBit = (DUInt32)((data[byteIdx] >> bitIdx) & 1u);
        ++bitPos;
        return true;
    }

    DBool ReadBits(DInt32 nBits, DUInt64& outVal)
    {
        outVal = 0;
        if (nBits < 0 || nBits > 64 || (DSizeT)nBits > totalBits - bitPos) return false;
        for (DInt32 i = 0; i < nBits; ++i)
        {
            DUInt32 b = 0;
            if (!ReadBit(b)) return false;
            outVal = (outVal << 1) | (DUInt64)b;
        }
        return true;
    }
};

static DBool _HexTo32BE(DCStr hex, DByte out32[32])
{
    if (!hex || (DInt32)DStdLib::strlen(hex) != 64) return false;
    for (DInt32 i = 0; i < 32; ++i)
    {
        auto hv = [](char c) -> DInt32
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        const DInt32 hi = hv(hex[i * 2]);
        const DInt32 lo = hv(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out32[i] = (DByte)((hi << 4) | lo);
    }
    return true;
}

static DStringA _BytesToHexLower(const DByte* b, DInt32 n)
{
    static const char kH[] = "0123456789abcdef";
    DStringA out;
    out.Reserve((DUInt32)(n * 2 + 1));
    for (DInt32 i = 0; i < n; ++i)
    {
        char pair[3] = { kH[(b[i] >> 4) & 0x0Fu], kH[b[i] & 0x0Fu], 0 };
        out.Append(pair);
    }
    return out;
}

static DBool _ConnectP2pTcp(DTCPClient& cli, const DStringA& targetHost, DUInt16 targetPort, const DStringA& proxyUrl,
                            DUInt32 timeoutMs, DStringA& errOut)
{
    DWeb3ProxyDetail::ParsedProxy px;
    if (!DWeb3ProxyDetail::ParseProxyUrl(proxyUrl.GetStr(), px, &errOut)) return false;

    const DBool useProxy = (px.kind != DWeb3ProxyDetail::kProxyNone && !DWeb3ProxyDetail::IsLoopbackHost(targetHost));
    if (!useProxy)
    {
        if (!cli.SyncConnectPlain(targetHost, targetPort, timeoutMs))
        {
            errOut = "Failed to establish Bitcoin P2P TCP connection";
            return false;
        }
        return true;
    }

    if (px.kind != DWeb3ProxyDetail::kProxySocks5)
    {
        errOut = "Bitcoin P2P proxy tunnel only supports SOCKS5 / Tor (socks5:// or socks5h://)";
        return false;
    }
    if (!cli.SyncConnectPlain(px.host, px.port, timeoutMs))
    {
        errOut = "Failed to connect to SOCKS5 / Tor proxy";
        return false;
    }

    const DBool hasAuth = !px.userInfo.IsEmpty();
    const DByte greetNoAuth[3] = { 0x05u, 0x01u, 0x00u };
    const DByte greetWithAuth[4] = { 0x05u, 0x02u, 0x00u, 0x02u };
    DByte gresp[2] = { 0, 0 };
    if (!cli.SyncSend(hasAuth ? greetWithAuth : greetNoAuth, hasAuth ? 4u : 3u) || !cli.SyncRecvAll(gresp, 2u) ||
        gresp[0] != 0x05u)
    {
        errOut = "SOCKS5 / Tor handshake failed";
        return false;
    }
    if (gresp[1] == 0x02u)
    {
        if (!hasAuth)
        {
            errOut = "SOCKS5 proxy requires username/password authentication but no credentials configured";
            return false;
        }
        DStringA u, pw;
        const DInt32 cpos = px.userInfo.Find(':');
        if (cpos >= 0)
        {
            u = DStringA(px.userInfo.GetStr(), cpos);
            pw = DStringA(px.userInfo.GetStr() + cpos + 1, px.userInfo.GetDataLength() - cpos - 1);
        }
        else
        {
            u = px.userInfo;
        }
        const DInt32 uLen = u.GetDataLength();
        const DInt32 pLen = pw.GetDataLength();
        if (uLen > 255 || pLen > 255)
        {
            u.Zero();
            pw.Zero();
            errOut = "SOCKS5 authentication credentials too long";
            return false;
        }
        DBuffer authReq;
        const DByte ver = 0x01u;
        const DByte ul = (DByte)uLen;
        const DByte pl = (DByte)pLen;
        DBool aOk = authReq.Append(&ver, 1u) && authReq.Append(&ul, 1u) &&
                    (uLen == 0 || authReq.Append((const DByte*)u.GetStr(), (DUInt32)uLen)) && authReq.Append(&pl, 1u) &&
                    (pLen == 0 || authReq.Append((const DByte*)pw.GetStr(), (DUInt32)pLen));
        u.Zero();
        pw.Zero();
        DByte aresp[2] = { 0, 0 };
        const DBool authSent = aOk && cli.SyncSend(authReq.GetBuf(), authReq.GetSize());
        if (authReq.GetSize() > 0u) DSecureZero(authReq.GetBuf(), authReq.GetSize());
        if (!authSent || !cli.SyncRecvAll(aresp, 2u) || aresp[0] != 0x01u || aresp[1] != 0x00u)
        {
            errOut = "SOCKS5 RFC 1929 username/password authentication failed";
            return false;
        }
    }
    else if (gresp[1] != 0x00u)
    {
        errOut = "SOCKS5 / Tor proxy rejected client authentication methods";
        return false;
    }

    const DInt32 hLen = targetHost.GetDataLength();
    if (hLen <= 0 || hLen > 255)
    {
        errOut = "Invalid P2P peer hostname length";
        return false;
    }
    DBuffer req;
    const DByte hdr[5] = { 0x05u, 0x01u, 0x00u, 0x03u, (DByte)hLen };
    const DByte portBE[2] = { (DByte)((targetPort >> 8) & 0xFFu), (DByte)(targetPort & 0xFFu) };
    if (!req.Append(hdr, 5u) || !req.Append((const DByte*)targetHost.GetStr(), (DUInt32)hLen) ||
        !req.Append(portBE, 2u))
    {
        errOut = "Out of memory allocating SOCKS5 connect request";
        return false;
    }
    DByte cresp[4] = { 0, 0, 0, 0 };
    if (!cli.SyncSend(req.GetBuf(), req.GetSize()) || !cli.SyncRecvAll(cresp, 4u) || cresp[0] != 0x05u ||
        cresp[1] != 0x00u)
    {
        errOut = "SOCKS5 / Tor failed to connect to target Bitcoin P2P peer";
        return false;
    }
    DByte skip[260];
    if (cresp[3] == 0x01u)
    {
        if (!cli.SyncRecvAll(skip, 6u))
        {
            errOut = "Incomplete SOCKS5 proxy response";
            return false;
        }
    }
    else if (cresp[3] == 0x04u)
    {
        if (!cli.SyncRecvAll(skip, 18u))
        {
            errOut = "Incomplete SOCKS5 proxy response";
            return false;
        }
    }
    else if (cresp[3] == 0x03u)
    {
        DByte dl = 0;
        if (!cli.SyncRecvAll(&dl, 1u) || !cli.SyncRecvAll(skip, (DUInt32)dl + 2u))
        {
            errOut = "Incomplete SOCKS5 proxy response";
            return false;
        }
    }
    else
    {
        errOut = "SOCKS5 proxy returned unknown address type";
        return false;
    }
    return true;
}

static DBool _RecvP2pMessage(DTCPClient& cli, DBtcNetwork net, DStringA& outCmd, DBuffer& outPayload)
{
    outCmd.Empty();
    outPayload = DBuffer();
    DByte hdr[DBTC_P2P_HEADER_SIZE];
    if (!cli.SyncRecvAll(hdr, DBTC_P2P_HEADER_SIZE)) return false;
    DUInt32 pLen = 0;
    DByte csum[4];
    if (!DBtcP2p::ParseMessageHeader(hdr, net, outCmd, pLen, csum)) return false;
    if (pLen > kP2pMaxPayload) return false;
    if (pLen > 0u)
    {
        DBuffer buf(pLen);
        if (buf.GetSize() != pLen) return false;
        if (!cli.SyncRecvAll(buf.GetBuf(), pLen)) return false;
        if (!DBtcP2p::VerifyPayloadChecksum(buf.GetBuf(), (DInt32)pLen, csum)) return false;
        outPayload = buf;
    }
    else
    {
        if (!DBtcP2p::VerifyPayloadChecksum(NULL, 0, csum)) return false;
    }
    return true;
}
}  // namespace

DBtcP2pPeerInfo::DBtcP2pPeerInfo()
    : protocolVersion(0),
      services(0),
      timestamp(0),
      startHeight(0),
      supportsWitness(false),
      supportsCompactFilters(false)
{
}

DBtcP2pSyncResult::DBtcP2pSyncResult() : ok(false), headersSynced(0), newTipHeight(0) {}

DBtcP2pFilterScanResult::DBtcP2pFilterScanResult() : ok(false), filtersScanned(0), matchedCount(0) {}

DUInt32 DBtcP2p::GetNetworkMagic(DBtcNetwork net)
{
    switch (net)
    {
        case DBTC_NET_TESTNET3:
            return 0x0709110Bu;
        case DBTC_NET_TESTNET4:
            return 0x283F161Cu;
        case DBTC_NET_SIGNET:
            return 0x40CF030Au;
        case DBTC_NET_REGTEST:
            return 0xDAB5BFFAu;
        case DBTC_NET_MAINNET:
        default:
            return 0xD9B4BEF9u;
    }
}

DUInt16 DBtcP2p::GetDefaultPort(DBtcNetwork net)
{
    switch (net)
    {
        case DBTC_NET_TESTNET3:
            return 18333u;
        case DBTC_NET_TESTNET4:
            return 48333u;
        case DBTC_NET_SIGNET:
            return 38333u;
        case DBTC_NET_REGTEST:
            return 18444u;
        case DBTC_NET_MAINNET:
        default:
            return 8333u;
    }
}

DBool DBtcP2p::BuildMessage(DBtcNetwork net, DCStr command, const DByte* payload, DInt32 payloadLen, DBuffer& outFrame)
{
    outFrame = DBuffer();
    if (!command || !command[0] || payloadLen < 0 || (DUInt32)payloadLen > kP2pMaxPayload) return false;
    const DInt32 cmdLen = (DInt32)DStdLib::strlen(command);
    if (cmdLen > 12) return false;
    if (payloadLen > 0 && !payload) return false;

    DByte hdr[DBTC_P2P_HEADER_SIZE];
    DStdLib::memset(hdr, 0, sizeof(hdr));
    _PutU32LE(hdr, GetNetworkMagic(net));
    DStdLib::memcpy(hdr + 4, command, (DSizeT)cmdLen);
    _PutU32LE(hdr + 16, (DUInt32)payloadLen);
    DByte csum32[32];
    _Sha256d(payloadLen > 0 ? payload : (const DByte*)"", (DSizeT)payloadLen, csum32);
    DStdLib::memcpy(hdr + 20, csum32, 4);

    if (!outFrame.Append(hdr, DBTC_P2P_HEADER_SIZE)) return false;
    if (payloadLen > 0 && !outFrame.Append(payload, (DUInt32)payloadLen)) return false;
    return true;
}

DBool DBtcP2p::ParseMessageHeader(const DByte hdr24[DBTC_P2P_HEADER_SIZE], DBtcNetwork expectedNet,
                                  DStringA& outCommand, DUInt32& outPayloadLen, DByte outChecksum4[4])
{
    outCommand.Empty();
    outPayloadLen = 0;
    if (!hdr24 || !outChecksum4) return false;
    if (_GetU32LE(hdr24) != GetNetworkMagic(expectedNet)) return false;
    DInt32 clen = 0;
    while (clen < 12 && hdr24[4 + clen] != 0)
        ++clen;
    if (clen == 0) return false;
    outCommand = DStringA((DCStr)(hdr24 + 4), clen);
    outPayloadLen = _GetU32LE(hdr24 + 16);
    if (outPayloadLen > kP2pMaxPayload) return false;
    DStdLib::memcpy(outChecksum4, hdr24 + 20, 4);
    return true;
}

DBool DBtcP2p::VerifyPayloadChecksum(const DByte* payload, DInt32 payloadLen, const DByte expected4[4])
{
    if (!expected4 || payloadLen < 0 || (payloadLen > 0 && !payload)) return false;
    DByte h[32];
    _Sha256d(payloadLen > 0 ? payload : (const DByte*)"", (DSizeT)payloadLen, h);
    return DStdLib::memcmp(h, expected4, 4) == 0;
}

DBool DBtcP2p::BuildVersionPayload(DUInt64 services, DInt32 startHeight, DCStr userAgent, DBuffer& outPayload)
{
    outPayload = DBuffer();
    DByte fixed[80];
    DStdLib::memset(fixed, 0, sizeof(fixed));
    _PutU32LE(fixed + 0, (DUInt32)DBTC_P2P_PROTOCOL_VERSION);
    _PutU64LE(fixed + 4, services);
    _PutU64LE(fixed + 12, DTime::GetUnixTimeStamp64());
    // addr_recv (26B) + addr_from (26B) = 52B zeros (IPv4-mapped unspecified)
    DByte nonce[8];
    if (!DCSPRNG::GetBytes(nonce, 8)) DStdLib::memset(nonce, 0x42, 8);
    DStdLib::memcpy(fixed + 72, nonce, 8);
    if (!outPayload.Append(fixed, 80u)) return false;

    DCStr ua = (userAgent && userAgent[0]) ? userAgent : "/BTCWitWallet:1.0.0/";
    const DInt32 uaLen = (DInt32)DStdLib::strlen(ua);
    if (!_AppendCompactSize(outPayload, (DUInt64)uaLen)) return false;
    if (uaLen > 0 && !outPayload.Append((const DByte*)ua, (DUInt32)uaLen)) return false;

    DByte tail[5];
    _PutU32LE(tail, (DUInt32)(startHeight >= 0 ? startHeight : 0));
    tail[4] = 0x00u;  // relay = false (仅同步区块头与紧致过滤器, 省带宽防隐私暴露)
    return outPayload.Append(tail, 5u);
}

DBool DBtcP2p::ParseVersionPayload(const DByte* payload, DInt32 payloadLen, DBtcP2pPeerInfo& outInfo)
{
    outInfo = DBtcP2pPeerInfo();
    if (!payload || payloadLen < 85) return false;
    outInfo.protocolVersion = (DInt32)_GetU32LE(payload + 0);
    outInfo.services = _GetU64LE(payload + 4);
    outInfo.timestamp = (DInt64)_GetU64LE(payload + 12);
    outInfo.supportsWitness = (outInfo.services & DBTC_P2P_SERVICE_WITNESS) != 0ULL;
    outInfo.supportsCompactFilters = (outInfo.services & DBTC_P2P_SERVICE_COMPACT_FILTERS) != 0ULL;

    DInt32 pos = 80;
    DUInt64 uaLen = 0;
    if (!_ReadCompactSize(payload, payloadLen, pos, uaLen) || uaLen > 256ULL || pos + (DInt32)uaLen + 4 > payloadLen)
        return false;
    if (uaLen > 0u) outInfo.userAgent = DStringA((DCStr)(payload + pos), (DInt32)uaLen);
    pos += (DInt32)uaLen;
    outInfo.startHeight = (DInt32)_GetU32LE(payload + pos);
    return true;
}

DBool DBtcP2p::BuildGetHeadersPayload(const DByte (*locatorHashesBE)[32], DInt32 locatorCount, DBuffer& outPayload)
{
    outPayload = DBuffer();
    if (!locatorHashesBE || locatorCount <= 0 || locatorCount > 64) return false;
    DByte ver[4];
    _PutU32LE(ver, (DUInt32)DBTC_P2P_PROTOCOL_VERSION);
    if (!outPayload.Append(ver, 4u)) return false;
    if (!_AppendCompactSize(outPayload, (DUInt64)locatorCount)) return false;
    for (DInt32 i = 0; i < locatorCount; ++i)
    {
        DByte le[32];
        for (DInt32 b = 0; b < 32; ++b)
            le[b] = locatorHashesBE[i][31 - b];
        if (!outPayload.Append(le, 32u)) return false;
    }
    DByte stopZero[32];
    DStdLib::memset(stopZero, 0, sizeof(stopZero));
    return outPayload.Append(stopZero, 32u);
}

DBool DBtcP2p::ParseHeadersPayload(const DByte* payload, DInt32 payloadLen, DBuffer& outHeaders80Concat,
                                   DInt32& outHeaderCount)
{
    outHeaders80Concat = DBuffer();
    outHeaderCount = 0;
    if (!payload || payloadLen < 1) return false;
    DInt32 pos = 0;
    DUInt64 cnt = 0;
    if (!_ReadCompactSize(payload, payloadLen, pos, cnt) || cnt > 2000ULL) return false;
    for (DUInt64 i = 0; i < cnt; ++i)
    {
        if (pos + DBTC_BLOCK_HEADER_SIZE >= payloadLen) return false;
        if (!outHeaders80Concat.Append(payload + pos, DBTC_BLOCK_HEADER_SIZE)) return false;
        pos += DBTC_BLOCK_HEADER_SIZE;
        DUInt64 txCnt = 0;
        if (!_ReadCompactSize(payload, payloadLen, pos, txCnt) || txCnt != 0ULL) return false;
    }
    outHeaderCount = (DInt32)cnt;
    return true;
}

// ── BIP-158 Golomb-Coded Sets (GCS): key = wire_block_hash[0..15], P=19, M=784931 ──
DBool DBtcP2p::BuildCompactBlockFilter(const DByte blockHashBE[32], const DBuffer* scriptPubKeys, DInt32 scriptCount,
                                       DBuffer& outGcsFilter, DStringA* errOut)
{
    outGcsFilter = DBuffer();
    if (errOut) errOut->Empty();
    if (!blockHashBE || scriptCount < 0 || scriptCount > 65536 || (scriptCount > 0 && !scriptPubKeys))
    {
        if (errOut) *errOut = "Invalid BIP-158 filter construction parameters";
        return false;
    }
    if (scriptCount == 0)
    {
        DByte zero = 0;
        return outGcsFilter.Append(&zero, 1u);
    }

    // BIP-158 SipHash key = 区块哈希 wire order (little-endian) 的前 16 字节
    DByte sipKey[16];
    for (DInt32 i = 0; i < 16; ++i)
        sipKey[i] = blockHashBE[31 - i];

    DUInt64* hashes = ::new (DNewNothrow) DUInt64[(DSizeT)scriptCount];
    if (!hashes)
    {
        if (errOut) *errOut = "Out of memory";
        return false;
    }
    DInt32 validN = 0;
    for (DInt32 i = 0; i < scriptCount; ++i)
    {
        if (scriptPubKeys[i].GetSize() == 0u) continue;
        // BIP-158: 先按原始字节去重再计算 N 与 F = N * M, 避免同一脚本在区块内多次出现导致 F 偏移
        DBool dup = false;
        for (DInt32 j = 0; j < i; ++j)
        {
            if (scriptPubKeys[j].GetSize() == scriptPubKeys[i].GetSize() &&
                DStdLib::memcmp(scriptPubKeys[j].GetBuf(), scriptPubKeys[i].GetBuf(),
                                (DSizeT)scriptPubKeys[i].GetSize()) == 0)
            {
                dup = true;
                break;
            }
        }
        if (dup) continue;
        hashes[validN++] =
            DSipHash::SipHash24Span(sipKey, scriptPubKeys[i].GetBuf(), (DSizeT)scriptPubKeys[i].GetSize());
    }
    if (validN == 0)
    {
        delete[] hashes;
        DByte zero = 0;
        return outGcsFilter.Append(&zero, 1u);
    }

    const DUInt64 F = (DUInt64)validN * kBip158M;
    for (DInt32 i = 0; i < validN; ++i)
        hashes[i] = _FastRange64(hashes[i], F);
    _SortU64(hashes, validN);

    // 输出 CompactSize(N) + Golomb-Rice 编码差分流 (按 BIP-158 规范 N 为去重元素数, 保留哈希碰撞后的同值差分 0)
    const DInt32 uniqN = validN;

    if (!_AppendCompactSize(outGcsFilter, (DUInt64)uniqN))
    {
        delete[] hashes;
        return false;
    }
    _BitWriter bw(&outGcsFilter);
    DUInt64 last = 0;
    const DUInt64 remMask = (1ULL << kBip158P) - 1ULL;
    for (DInt32 i = 0; i < uniqN; ++i)
    {
        const DUInt64 delta = hashes[i] - last;
        last = hashes[i];
        const DUInt64 q = delta >> kBip158P;
        const DUInt64 r = delta & remMask;
        for (DUInt64 u = 0; u < q; ++u)
        {
            if (!bw.WriteBit(1u))
            {
                delete[] hashes;
                return false;
            }
        }
        if (!bw.WriteBit(0u) || !bw.WriteBits(r, (DInt32)kBip158P))
        {
            delete[] hashes;
            return false;
        }
    }
    const DBool ok = bw.Flush();
    delete[] hashes;
    return ok;
}

DBool DBtcP2p::MatchCompactBlockFilter(const DByte blockHashBE[32], const DByte* gcsFilter, DInt32 filterLen,
                                       const DBuffer* watchScripts, DInt32 watchCount, DBool& outMatched,
                                       DStringA* errOut)
{
    outMatched = false;
    if (errOut) errOut->Empty();
    if (!blockHashBE || !gcsFilter || filterLen <= 0 || !watchScripts || watchCount <= 0 || watchCount > 4096)
    {
        if (errOut) *errOut = "Invalid BIP-158 filter matching parameters";
        return false;
    }

    DInt32 pos = 0;
    DUInt64 N = 0;
    if (!_ReadCompactSize(gcsFilter, filterLen, pos, N))
    {
        if (errOut) *errOut = "Invalid BIP-158 filter length header";
        return false;
    }
    if (N == 0ULL) return true;
    if (N > 2000000ULL)
    {
        if (errOut) *errOut = "BIP-158 filter element count exceeds limit";
        return false;
    }

    DByte sipKey[16];
    for (DInt32 i = 0; i < 16; ++i)
        sipKey[i] = blockHashBE[31 - i];

    DUInt64* targets = ::new (DNewNothrow) DUInt64[(DSizeT)watchCount];
    if (!targets)
    {
        if (errOut) *errOut = "Out of memory";
        return false;
    }
    const DUInt64 F = N * kBip158M;
    DInt32 tCnt = 0;
    for (DInt32 i = 0; i < watchCount; ++i)
    {
        if (watchScripts[i].GetSize() == 0u) continue;
        const DUInt64 h = DSipHash::SipHash24Span(sipKey, watchScripts[i].GetBuf(), (DSizeT)watchScripts[i].GetSize());
        targets[tCnt++] = _FastRange64(h, F);
    }
    if (tCnt == 0)
    {
        delete[] targets;
        return true;
    }
    _SortU64(targets, tCnt);

    _BitReader br(gcsFilter + pos, filterLen - pos);
    DUInt64 val = 0;
    DInt32 tIdx = 0;
    for (DUInt64 i = 0; i < N; ++i)
    {
        DUInt64 q = 0;
        DUInt32 bit = 1u;
        while (true)
        {
            if (!br.ReadBit(bit))
            {
                delete[] targets;
                if (errOut) *errOut = "BIP-158 Golomb-Rice bitstream truncated unexpectedly";
                return false;
            }
            if (bit == 0u) break;
            if (++q > 1000000ULL)
            {
                delete[] targets;
                if (errOut) *errOut = "BIP-158 unary quotient abnormally large";
                return false;
            }
        }
        DUInt64 r = 0;
        if (!br.ReadBits((DInt32)kBip158P, r))
        {
            delete[] targets;
            if (errOut) *errOut = "BIP-158 remainder bits truncated";
            return false;
        }
        val += (q << kBip158P) | r;
        while (tIdx < tCnt && targets[tIdx] < val)
            ++tIdx;
        if (tIdx < tCnt && targets[tIdx] == val)
        {
            outMatched = true;
            delete[] targets;
            return true;
        }
        if (tIdx >= tCnt) break;
    }
    delete[] targets;
    return true;
}

DBool DBtcP2p::SyncHeadersFromPeer(DCStr peerHostPort, DBtcNetwork net, DUInt64 anchorHeight, DCStr anchorHashHex,
                                   DCStr proxyUrl, DInt32 maxBatches, DUInt32 timeoutMs, DBtcP2pSyncResult& outRes)
{
    outRes = DBtcP2pSyncResult();
    if (!peerHostPort || !peerHostPort[0])
    {
        outRes.message = "Please provide a Bitcoin P2P peer address (host:port)";
        return false;
    }
    if (maxBatches <= 0) maxBatches = 1;
    if (maxBatches > 20) maxBatches = 20;
    if (timeoutMs < 2000u) timeoutMs = 12000u;

    // 解析 host:port (同时兼容 IPv4 / 域名 / .onion / [IPv6]:port)
    DStringA ep(peerHostPort);
    ep.Trim();
    DStringA host;
    DUInt16 port = GetDefaultPort(net);
    auto parsePort = [&](DCStr ps) -> DBool
    {
        if (!ps || !ps[0]) return false;
        DUInt32 pval = 0;
        for (DCStr q = ps; *q != 0; ++q)
        {
            if (*q < '0' || *q > '9') return false;
            pval = pval * 10u + (DUInt32)(*q - '0');
            if (pval > 65535u) return false;
        }
        if (pval == 0u) return false;
        port = (DUInt16)pval;
        return true;
    };
    if (ep.GetDataLength() > 0 && ep.GetStr()[0] == '[')
    {
        const DInt32 rbr = ep.Find(']');
        if (rbr <= 1)
        {
            outRes.message = "Invalid IPv6 P2P address format";
            return false;
        }
        host = ep.Mid(1, rbr - 1);
        if (rbr + 1 < ep.GetDataLength())
        {
            if (ep.GetStr()[rbr + 1] != ':' || !parsePort(ep.GetStr() + rbr + 2))
            {
                outRes.message = "Invalid IPv6 P2P port number";
                return false;
            }
        }
    }
    else
    {
        const DInt32 cpos = ep.ReverseFind(':');
        if (cpos > 0)
        {
            host = DStringA(ep.GetStr(), cpos);
            if (!parsePort(ep.GetStr() + cpos + 1))
            {
                outRes.message = "Invalid P2P port number";
                return false;
            }
        }
        else
        {
            host = ep;
        }
    }
    outRes.peerEndpoint = ep;

    DStringA curHashHex(anchorHashHex ? anchorHashHex : "");
    curHashHex.Trim();
    DUInt64 curHeight = anchorHeight;
    if (curHashHex.IsEmpty())
    {
        const DBtcSpvCheckpoint cp =
            (net == DBTC_NET_MAINNET) ? DBtcSpv::GetMainnetHalving840kCheckpoint() : DBtcSpv::GetGenesisCheckpoint(net);
        curHashHex = cp.blockHashHex;
        curHeight = cp.height;
    }
    DByte locator[1][32];
    if (!_HexTo32BE(curHashHex.GetStr(), locator[0]))
    {
        outRes.message = "P2P sync anchor block hash must be 64-character hex";
        return false;
    }

    const DUInt64 t0 = DTime::MonotonicMs();
    DNet::Init();
    DTCPClient cli;
    DStringA connErr;
    if (!_ConnectP2pTcp(cli, host, port, DStringA(proxyUrl ? proxyUrl : ""), timeoutMs, connErr))
    {
        const DStringA p2pUrl = DStringA("p2p://") + ep;
        DWeb3NetLogRaw lr;
        lr.chain = "BTC";
        lr.method = "P2P";
        lr.operation = "getheaders";
        lr.rawUrl = p2pUrl.GetStr();
        lr.rawProxy = proxyUrl ? proxyUrl : "";
        lr.durationMs = DTime::MonotonicMs() - t0;
        lr.ok = false;
        lr.error = connErr.GetStr();
        DWeb3NetLogEmit(lr);
        outRes.message = connErr;
        return false;
    }

    // 1. 发送 version + 接收对端 version & verack
    DBuffer verPay, verFrame, verackFrame;
    if (!BuildVersionPayload(DBTC_P2P_SERVICE_WITNESS | DBTC_P2P_SERVICE_COMPACT_FILTERS, (DInt32)curHeight,
                             "/BTCWitWallet:1.0.0/", verPay) ||
        !BuildMessage(net, "version", verPay.GetBuf(), (DInt32)verPay.GetSize(), verFrame) ||
        !BuildMessage(net, "verack", NULL, 0, verackFrame))
    {
        cli.Close();
        outRes.message = "Failed to build Bitcoin P2P version handshake packet";
        return false;
    }
    if (!cli.SyncSend(verFrame.GetBuf(), verFrame.GetSize()))
    {
        cli.Close();
        outRes.message = "Failed to send Bitcoin P2P version handshake packet";
        return false;
    }

    DBool gotVersion = false, gotVerack = false;
    for (DInt32 guard = 0; guard < 16 && (!gotVersion || !gotVerack); ++guard)
    {
        DStringA cmd;
        DBuffer pay;
        if (!_RecvP2pMessage(cli, net, cmd, pay)) break;
        if (cmd == "version")
        {
            if (!ParseVersionPayload(pay.GetBuf(), (DInt32)pay.GetSize(), outRes.peer))
            {
                cli.Close();
                outRes.message = "Failed to parse peer Bitcoin P2P version handshake packet";
                return false;
            }
            gotVersion = true;
            if (!cli.SyncSend(verackFrame.GetBuf(), verackFrame.GetSize()))
            {
                cli.Close();
                outRes.message = "Failed to send Bitcoin P2P verack handshake packet";
                return false;
            }
        }
        else if (cmd == "verack")
        {
            gotVerack = true;
        }
        else if (cmd == "ping" && pay.GetSize() == 8u)
        {
            DBuffer pongFrame;
            if (BuildMessage(net, "pong", pay.GetBuf(), 8, pongFrame))
                cli.SyncSend(pongFrame.GetBuf(), pongFrame.GetSize());
        }
    }
    if (!gotVersion)
    {
        cli.Close();
        outRes.message = "Peer did not complete Bitcoin P2P version handshake (may not be a full node on the same network)";
        return false;
    }

    // 2. 分批拉取 getheaders -> 逐块 PoW + 链咬合验真
    DStringA lastTipHeaderHex;
    for (DInt32 batch = 0; batch < maxBatches; ++batch)
    {
        DBuffer ghPay, ghFrame;
        if (!BuildGetHeadersPayload(locator, 1, ghPay) ||
            !BuildMessage(net, "getheaders", ghPay.GetBuf(), (DInt32)ghPay.GetSize(), ghFrame))
        {
            cli.Close();
            outRes.ok = false;
            outRes.message = "Failed to build Bitcoin P2P getheaders request";
            return false;
        }
        if (!cli.SyncSend(ghFrame.GetBuf(), ghFrame.GetSize())) break;

        DBool gotHeaders = false;
        for (DInt32 guard = 0; guard < 24; ++guard)
        {
            DStringA cmd;
            DBuffer pay;
            if (!_RecvP2pMessage(cli, net, cmd, pay)) break;
            if (cmd == "ping" && pay.GetSize() == 8u)
            {
                DBuffer pongFrame;
                if (BuildMessage(net, "pong", pay.GetBuf(), 8, pongFrame))
                    cli.SyncSend(pongFrame.GetBuf(), pongFrame.GetSize());
                continue;
            }
            if (cmd != "headers") continue;

            DBuffer concat80;
            DInt32 hCnt = 0;
            if (!ParseHeadersPayload(pay.GetBuf(), (DInt32)pay.GetSize(), concat80, hCnt))
            {
                cli.Close();
                outRes.message = "Failed to parse P2P headers message";
                return false;
            }
            gotHeaders = true;
            if (hCnt == 0)
            {
                batch = maxBatches;  // 已追平链顶
                break;
            }

            DStringA batchTipHash, chainErr;
            if (!DBtcSpv::VerifyHeaderChain(concat80.GetBuf(), hCnt, curHashHex.GetStr(), &batchTipHash, &chainErr,
                                            net))
            {
                cli.Close();
                outRes.message = chainErr.IsEmpty() ? DStringA("P2P block header chain failed PoW verification") : chainErr;
                return false;
            }
            curHeight += (DUInt64)hCnt;
            curHashHex = batchTipHash;
            outRes.headersSynced += hCnt;
            const DUInt32 addBytes = (DUInt32)hCnt * (DUInt32)DBTC_BLOCK_HEADER_SIZE;
            const DUInt32 maxStoreBytes = 40000u * (DUInt32)DBTC_BLOCK_HEADER_SIZE;
            if (addBytes <= maxStoreBytes && outRes.syncedHeaders80Concat.GetSize() <= maxStoreBytes - addBytes)
            {
                if (!outRes.syncedHeaders80Concat.Append(concat80.GetBuf(), addBytes))
                {
                    cli.Close();
                    outRes.ok = false;
                    outRes.message = "Out of memory caching synced block header chain";
                    return false;
                }
            }
            lastTipHeaderHex =
                _BytesToHexLower(concat80.GetBuf() + (hCnt - 1) * DBTC_BLOCK_HEADER_SIZE, DBTC_BLOCK_HEADER_SIZE);
            _HexTo32BE(curHashHex.GetStr(), locator[0]);
            if (hCnt < 2000) batch = maxBatches;
            break;
        }
        if (!gotHeaders) break;
    }

    cli.Close();
    if (outRes.headersSynced <= 0)
    {
        outRes.ok = false;
        outRes.newTipHeight = curHeight;
        outRes.newTipHashHex = curHashHex;
        outRes.message = "No block headers synced from Bitcoin P2P peer";
        return false;
    }
    outRes.ok = true;
    outRes.newTipHeight = curHeight;
    outRes.newTipHashHex = curHashHex;
    outRes.newTipHeader160Hex = lastTipHeaderHex;
    outRes.message = "Bitcoin P2P block header chain synced and PoW verified";
    {
        const DStringA p2pUrl = DStringA("p2p://") + ep;
        DWeb3NetLogRaw lr;
        lr.chain = "BTC";
        lr.method = "P2P";
        lr.operation = "getheaders";
        lr.rawUrl = p2pUrl.GetStr();
        lr.rawProxy = proxyUrl ? proxyUrl : "";
        lr.statusCode = 200;
        lr.durationMs = DTime::MonotonicMs() - t0;
        lr.ok = true;
        DChar sum[160];
        DStdLib::snprintf(sum, (DInt32)sizeof(sum), "ua=%s synced=%d tip=#%llu", outRes.peer.userAgent.GetStr(),
                          outRes.headersSynced, (unsigned long long)outRes.newTipHeight);
        lr.responseBody = sum;
        lr.responseLen = (DInt32)DStdLib::strlen(sum);
        DWeb3NetLogEmit(lr);
    }
    return true;
}

// ── BIP-157 紧致过滤器 P2P 线协议编解码与过滤器头链校验 ──

DBool DBtcP2p::BuildGetCFHeadersPayload(DByte filterType, DUInt32 startHeight, const DByte stopHashBE[32],
                                        DBuffer& outPayload)
{
    outPayload = DBuffer();
    if (!stopHashBE) return false;
    DByte buf[37];
    buf[0] = filterType;
    _PutU32LE(buf + 1, startHeight);
    for (DInt32 b = 0; b < 32; ++b)
        buf[5 + b] = stopHashBE[31 - b];
    return outPayload.Append(buf, 37u);
}

DBool DBtcP2p::ParseCFHeadersPayload(const DByte* payload, DInt32 len, DByte& outFilterType, DByte outStopHashBE[32],
                                     DByte outPrevFilterHeaderBE[32], DBuffer& outFilterHashes32ConcatBE,
                                     DInt32& outCount)
{
    outFilterType = 0;
    outFilterHashes32ConcatBE = DBuffer();
    outCount = 0;
    if (!payload || len < 66 || !outStopHashBE || !outPrevFilterHeaderBE) return false;

    outFilterType = payload[0];
    for (DInt32 b = 0; b < 32; ++b)
    {
        outStopHashBE[b] = payload[1 + (31 - b)];
        outPrevFilterHeaderBE[b] = payload[33 + (31 - b)];
    }
    DInt32 pos = 65;
    DUInt64 cnt = 0;
    if (!_ReadCompactSize(payload, len, pos, cnt) || cnt > 2000ULL) return false;
    if ((DUInt64)(len - pos) != cnt * 32ULL) return false;

    for (DUInt64 i = 0; i < cnt; ++i)
    {
        DByte be[32];
        for (DInt32 b = 0; b < 32; ++b)
            be[b] = payload[pos + (31 - b)];
        if (!outFilterHashes32ConcatBE.Append(be, 32u)) return false;
        pos += 32;
    }
    outCount = (DInt32)cnt;
    return true;
}

DBool DBtcP2p::ComputeNextFilterHeaderFromHash(const DByte prevFilterHeaderBE[32], const DByte filterHashBE[32],
                                               DByte outNextHeaderBE[32])
{
    if (!prevFilterHeaderBE || !filterHashBE || !outNextHeaderBE) return false;
    DByte cat[64];
    for (DInt32 b = 0; b < 32; ++b)
    {
        cat[b] = filterHashBE[31 - b];
        cat[32 + b] = prevFilterHeaderBE[31 - b];
    }
    DByte nextWire[32];
    _Sha256d(cat, 64u, nextWire);
    for (DInt32 b = 0; b < 32; ++b)
        outNextHeaderBE[b] = nextWire[31 - b];
    return true;
}

DBool DBtcP2p::ComputeNextFilterHeader(const DByte prevFilterHeaderBE[32], const DByte* gcsFilter, DInt32 filterLen,
                                       DByte outNextHeaderBE[32])
{
    if (!prevFilterHeaderBE || !outNextHeaderBE || filterLen < 0 || (filterLen > 0 && !gcsFilter)) return false;
    DByte filterHashWire[32];
    _Sha256d(filterLen > 0 ? gcsFilter : (const DByte*)"", (DSizeT)filterLen, filterHashWire);
    DByte filterHashBE[32];
    for (DInt32 b = 0; b < 32; ++b)
        filterHashBE[b] = filterHashWire[31 - b];
    return ComputeNextFilterHeaderFromHash(prevFilterHeaderBE, filterHashBE, outNextHeaderBE);
}

DBool DBtcP2p::BuildGetCFiltersPayload(DByte filterType, DUInt32 startHeight, const DByte stopHashBE[32],
                                       DBuffer& outPayload)
{
    return BuildGetCFHeadersPayload(filterType, startHeight, stopHashBE, outPayload);
}

DBool DBtcP2p::ParseCFilterPayload(const DByte* payload, DInt32 len, DByte& outFilterType, DByte outBlockHashBE[32],
                                   DBuffer& outGcsFilter)
{
    outFilterType = 0;
    outGcsFilter = DBuffer();
    if (!payload || len < 34 || !outBlockHashBE) return false;

    outFilterType = payload[0];
    for (DInt32 b = 0; b < 32; ++b)
        outBlockHashBE[b] = payload[1 + (31 - b)];
    DInt32 pos = 33;
    DUInt64 flen = 0;
    if (!_ReadCompactSize(payload, len, pos, flen) || flen > kP2pMaxPayload || (DUInt64)(len - pos) != flen)
        return false;
    if (flen > 0ULL && !outGcsFilter.Append(payload + pos, (DUInt32)flen)) return false;
    return true;
}

// ── 本地 Neutrino 区块头链二进制存储 (headers.bin) ──

static DBool _IsSafeHeaderFilePath(DCStr baseDir, DCStr relFileName)
{
    if (!baseDir || !baseDir[0] || !relFileName || !relFileName[0]) return false;
    DStringA bd(baseDir);
    if (bd.StartsWith("\\\\") || bd.StartsWith("//") || bd.Find("://") >= 0) return false;

    // 仅允许单段安全文件名, 拦截路径分隔符、前导 '.'、父目录遍历与 Windows 保留设备名
    const DInt32 rlen = (DInt32)DStdLib::strlen(relFileName);
    if (rlen <= 0 || rlen > 128) return false;
    if (relFileName[0] == '.' || relFileName[0] == ' ') return false;
    if (DStdLib::strcmp(relFileName, ".") == 0 || DStdLib::strcmp(relFileName, "..") == 0) return false;
    for (DInt32 i = 0; i < rlen; ++i)
    {
        const DByte c = (DByte)relFileName[i];
        if (c < 0x20u || c == 0x7Fu || c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' || c == '"' ||
            c == '<' || c == '>' || c == '|')
            return false;
    }
    if (relFileName[rlen - 1] == ' ' || relFileName[rlen - 1] == '.') return false;

    // 拦截 Windows 保留设备名 (CON/PRN/AUX/NUL/COM1..9/LPT1..9 及其带空格/扩展名变体如 "CON .bin")
    DInt32 stemLen = rlen;
    for (DInt32 i = 0; i < rlen; ++i)
    {
        if (relFileName[i] == '.')
        {
            stemLen = i;
            break;
        }
    }
    while (stemLen > 0 && relFileName[stemLen - 1] == ' ')
        --stemLen;
    if (stemLen <= 0) return false;
    if (stemLen >= 3 && stemLen <= 4)
    {
        char up[5];
        for (DInt32 i = 0; i < stemLen; ++i)
        {
            char ch = relFileName[i];
            if (ch >= 'a' && ch <= 'z') ch = (char)(ch - 'a' + 'A');
            up[i] = ch;
        }
        up[stemLen] = 0;
        if (DStdLib::strcmp(up, "CON") == 0 || DStdLib::strcmp(up, "PRN") == 0 || DStdLib::strcmp(up, "AUX") == 0 ||
            DStdLib::strcmp(up, "NUL") == 0)
            return false;
        if (stemLen == 4 && up[3] >= '1' && up[3] <= '9')
        {
            if ((up[0] == 'C' && up[1] == 'O' && up[2] == 'M') || (up[0] == 'L' && up[1] == 'P' && up[2] == 'T'))
                return false;
        }
    }
    return true;
}

DBool DBtcP2p::SaveHeaderChainFile(DCStr baseDir, DCStr relFileName, const DByte* headersConcat80, DInt32 count,
                                   DUInt64 startHeight, DStringA* errOut)
{
    if (errOut) errOut->Empty();
    if (!_IsSafeHeaderFilePath(baseDir, relFileName))
    {
        if (errOut) *errOut = "Header chain storage path is unsafe or contains illegal characters";
        return false;
    }
    if (count < 0 || count > 200000 || (count > 0 && !headersConcat80))
    {
        if (errOut) *errOut = "Header count is invalid or exceeds 200,000 limit";
        return false;
    }

    const DUInt32 totalBytes = 16u + (DUInt32)count * (DUInt32)DBTC_BLOCK_HEADER_SIZE;
    DBuffer buf(totalBytes);
    if (buf.GetSize() != totalBytes)
    {
        if (errOut) *errOut = "Out of memory";
        return false;
    }
    DByte* p = buf.GetBuf();
    p[0] = 'L';
    p[1] = 'P';
    p[2] = 'H';
    p[3] = 'C';
    _PutU32LE(p + 4, 1u);
    _PutU64LE(p + 8, startHeight);
    if (count > 0) DStdLib::memcpy(p + 16, headersConcat80, (DSizeT)((DUInt32)count * (DUInt32)DBTC_BLOCK_HEADER_SIZE));

    DFileMgr::MakeDir(baseDir);
    const DStringA fullPath = DPath::Join(DStringA(baseDir), DStringA(relFileName));
    if (!DFileMgr::WriteFileAtomic(fullPath.GetStr(), buf.GetBuf(), buf.GetSize(), false))
    {
        if (errOut) *errOut = "Failed to atomically write local headers.bin";
        return false;
    }
    return true;
}

DBool DBtcP2p::LoadHeaderChainFile(DCStr baseDir, DCStr relFileName, DBuffer& outHeadersConcat80, DInt32& outCount,
                                   DUInt64& outStartHeight, DStringA* errOut)
{
    outHeadersConcat80 = DBuffer();
    outCount = 0;
    outStartHeight = 0;
    if (errOut) errOut->Empty();
    if (!_IsSafeHeaderFilePath(baseDir, relFileName))
    {
        if (errOut) *errOut = "Header chain read path is unsafe";
        return false;
    }
    DInt32 fd = DBaseAPI::FileOpenReadBeneathNoFollow(baseDir, relFileName, NULL);
    if (!DBaseAPI::FileFdValid(fd))
    {
        if (errOut) *errOut = "Local headers.bin does not exist yet or path is invalid";
        return false;
    }
    const DInt64 sz = DBaseAPI::FileSizeFd(fd);
    const DInt64 maxAllowed = 16LL + 200000LL * (DInt64)DBTC_BLOCK_HEADER_SIZE;
    if (sz < 16LL || sz > maxAllowed || ((sz - 16LL) % (DInt64)DBTC_BLOCK_HEADER_SIZE) != 0LL)
    {
        DBaseAPI::FileCloseFd(fd);
        if (errOut) *errOut = "headers.bin has invalid size or is corrupted";
        return false;
    }
    DBuffer raw((DUInt32)sz);
    if (raw.GetSize() != (DUInt32)sz)
    {
        DBaseAPI::FileCloseFd(fd);
        if (errOut) *errOut = "Out of memory";
        return false;
    }
    DInt64 totalRead = 0;
    while (totalRead < sz)
    {
        const DInt64 rem = sz - totalRead;
        const DInt32 chunk = (rem > 1048576LL) ? 1048576 : (DInt32)rem;
        const DInt32 rd = DBaseAPI::FilePRead(fd, raw.GetBuf() + totalRead, chunk, totalRead);
        if (rd <= 0) break;
        totalRead += (DInt64)rd;
    }
    DBaseAPI::FileCloseFd(fd);
    if (totalRead != sz)
    {
        if (errOut) *errOut = "Truncated read from headers.bin";
        return false;
    }

    const DByte* p = raw.GetBuf();
    if (p[0] != 'L' || p[1] != 'P' || p[2] != 'H' || p[3] != 'C' || _GetU32LE(p + 4) != 1u)
    {
        if (errOut) *errOut = "headers.bin magic or version mismatch";
        return false;
    }
    outStartHeight = _GetU64LE(p + 8);
    const DUInt32 payloadBytes = (DUInt32)(sz - 16LL);
    outCount = (DInt32)(payloadBytes / (DUInt32)DBTC_BLOCK_HEADER_SIZE);
    if (payloadBytes > 0u)
    {
        if (!outHeadersConcat80.Append(p + 16, payloadBytes))
        {
            if (errOut) *errOut = "Out of memory";
            return false;
        }
    }
    return true;
}

// ── 实时直连支持 BIP-157 的 P2P 全节点下载并匹配本地钱包紧致过滤器 ──

DBool DBtcP2p::ScanCompactFiltersFromPeer(DCStr peerHostPort, DBtcNetwork net, DUInt32 startHeight,
                                          const DByte stopHashBE[32], const DBuffer* watchScripts, DInt32 watchCount,
                                          DCStr proxyUrl, DUInt32 timeoutMs, DBtcP2pFilterScanResult& outRes)
{
    outRes = DBtcP2pFilterScanResult();
    if (!peerHostPort || !peerHostPort[0] || !stopHashBE || !watchScripts || watchCount <= 0 || watchCount > 4096)
    {
        outRes.message = "Invalid BIP-157 filter scan parameters (missing P2P peer, stop block hash, or watch script count out of bounds)";
        return false;
    }
    if (timeoutMs < 2000u) timeoutMs = 15000u;

    DStringA ep(peerHostPort);
    ep.Trim();
    DStringA host;
    DUInt16 port = GetDefaultPort(net);
    auto parsePort = [&](DCStr ps) -> DBool
    {
        if (!ps || !ps[0]) return false;
        DUInt32 pval = 0;
        for (DCStr q = ps; *q != 0; ++q)
        {
            if (*q < '0' || *q > '9') return false;
            pval = pval * 10u + (DUInt32)(*q - '0');
            if (pval > 65535u) return false;
        }
        if (pval == 0u) return false;
        port = (DUInt16)pval;
        return true;
    };
    if (ep.GetDataLength() > 0 && ep.GetStr()[0] == '[')
    {
        const DInt32 rbr = ep.Find(']');
        if (rbr <= 1)
        {
            outRes.message = "Invalid IPv6 P2P address format";
            return false;
        }
        host = ep.Mid(1, rbr - 1);
        if (rbr + 1 < ep.GetDataLength() && (ep.GetStr()[rbr + 1] != ':' || !parsePort(ep.GetStr() + rbr + 2)))
        {
            outRes.message = "Invalid IPv6 P2P port number";
            return false;
        }
    }
    else
    {
        const DInt32 cpos = ep.ReverseFind(':');
        if (cpos > 0)
        {
            host = DStringA(ep.GetStr(), cpos);
            if (!parsePort(ep.GetStr() + cpos + 1))
            {
                outRes.message = "Invalid P2P port number";
                return false;
            }
        }
        else
        {
            host = ep;
        }
    }
    outRes.peerEndpoint = ep;

    const DUInt64 t0 = DTime::MonotonicMs();
    DNet::Init();
    DTCPClient cli;
    DStringA connErr;
    if (!_ConnectP2pTcp(cli, host, port, DStringA(proxyUrl ? proxyUrl : ""), timeoutMs, connErr))
    {
        const DStringA p2pUrl = DStringA("p2p://") + ep;
        DWeb3NetLogRaw lr;
        lr.chain = "BTC";
        lr.method = "P2P";
        lr.operation = "getcfilters";
        lr.rawUrl = p2pUrl.GetStr();
        lr.rawProxy = proxyUrl ? proxyUrl : "";
        lr.durationMs = DTime::MonotonicMs() - t0;
        lr.ok = false;
        lr.error = connErr.GetStr();
        DWeb3NetLogEmit(lr);
        outRes.message = connErr;
        return false;
    }

    DBuffer verPay, verFrame, verackFrame;
    if (!BuildVersionPayload(DBTC_P2P_SERVICE_WITNESS | DBTC_P2P_SERVICE_COMPACT_FILTERS, (DInt32)startHeight,
                             "/BTCWitWallet:1.0.0/", verPay) ||
        !BuildMessage(net, "version", verPay.GetBuf(), (DInt32)verPay.GetSize(), verFrame) ||
        !BuildMessage(net, "verack", NULL, 0, verackFrame))
    {
        cli.Close();
        outRes.message = "Failed to build P2P version handshake packet";
        return false;
    }
    if (!cli.SyncSend(verFrame.GetBuf(), verFrame.GetSize()))
    {
        cli.Close();
        outRes.message = "Failed to send P2P version handshake packet";
        return false;
    }

    DBool gotVersion = false, gotVerack = false;
    for (DInt32 guard = 0; guard < 16 && (!gotVersion || !gotVerack); ++guard)
    {
        DStringA cmd;
        DBuffer pay;
        if (!_RecvP2pMessage(cli, net, cmd, pay)) break;
        if (cmd == "version")
        {
            if (!ParseVersionPayload(pay.GetBuf(), (DInt32)pay.GetSize(), outRes.peer))
            {
                cli.Close();
                outRes.message = "Failed to parse peer Bitcoin P2P version handshake packet";
                return false;
            }
            gotVersion = true;
            if (!cli.SyncSend(verackFrame.GetBuf(), verackFrame.GetSize()))
            {
                cli.Close();
                outRes.message = "Failed to send P2P verack handshake packet";
                return false;
            }
        }
        else if (cmd == "verack")
        {
            gotVerack = true;
        }
        else if (cmd == "ping" && pay.GetSize() == 8u)
        {
            DBuffer pongFrame;
            if (BuildMessage(net, "pong", pay.GetBuf(), 8, pongFrame))
                cli.SyncSend(pongFrame.GetBuf(), pongFrame.GetSize());
        }
    }
    if (!gotVersion)
    {
        cli.Close();
        outRes.message = "Peer did not complete Bitcoin P2P version handshake";
        return false;
    }
    if (!outRes.peer.supportsCompactFilters)
    {
        cli.Close();
        outRes.message =
            "Peer does not advertise BIP-157 NODE_COMPACT_FILTERS (enable blockfilterindex=1 and "
            "peerblockfilters=1 on Bitcoin Core or switch to a Neutrino node)";
        return false;
    }

    // 1. 先请求 BIP-157 getcfheaders 获取过滤器头承诺链 (cfheaders), 防止对端篡改或伪造 cfilter
    DBuffer gcfhPay, gcfhFrame;
    if (!BuildGetCFHeadersPayload(0x00u, startHeight, stopHashBE, gcfhPay) ||
        !BuildMessage(net, "getcfheaders", gcfhPay.GetBuf(), (DInt32)gcfhPay.GetSize(), gcfhFrame) ||
        !cli.SyncSend(gcfhFrame.GetBuf(), gcfhFrame.GetSize()))
    {
        cli.Close();
        outRes.message = "Failed to send BIP-157 getcfheaders request";
        return false;
    }

    DBool gotCfHeaders = false;
    DByte prevFilterHdrBE[32];
    DStdLib::memset(prevFilterHdrBE, 0, sizeof(prevFilterHdrBE));
    DBuffer committedFilterHashesBE;
    DInt32 expectedFilterCount = 0;
    for (DInt32 guard = 0; guard < 32 && !gotCfHeaders; ++guard)
    {
        DStringA cmd;
        DBuffer pay;
        if (!_RecvP2pMessage(cli, net, cmd, pay)) break;
        if (cmd == "ping" && pay.GetSize() == 8u)
        {
            DBuffer pongFrame;
            if (BuildMessage(net, "pong", pay.GetBuf(), 8, pongFrame))
                cli.SyncSend(pongFrame.GetBuf(), pongFrame.GetSize());
            continue;
        }
        if (cmd != "cfheaders") continue;

        DByte cfhType = 0;
        DByte cfhStopBE[32];
        DStdLib::memset(cfhStopBE, 0, sizeof(cfhStopBE));
        if (!ParseCFHeadersPayload(pay.GetBuf(), (DInt32)pay.GetSize(), cfhType, cfhStopBE, prevFilterHdrBE,
                                   committedFilterHashesBE, expectedFilterCount) ||
            cfhType != 0x00u || DStdLib::memcmp(cfhStopBE, stopHashBE, 32) != 0 || expectedFilterCount <= 0 ||
            expectedFilterCount > 2000 || committedFilterHashesBE.GetSize() != (DUInt32)expectedFilterCount * 32u)
        {
            cli.Close();
            outRes.ok = false;
            outRes.message = "Peer returned malformed BIP-157 cfheaders commitment chain or range mismatch";
            return false;
        }
        gotCfHeaders = true;
    }
    if (!gotCfHeaders)
    {
        cli.Close();
        outRes.ok = false;
        outRes.message = "No BIP-157 cfheaders commitment response received; refusing unauthenticated filters";
        return false;
    }

    // 2. 请求 getcfilters 并逐块核验 ComputeNextFilterHeader 与 cfheaders 承诺链一致 + BIP-158 GCS 匹配
    DBuffer gcfPay, gcfFrame;
    if (!BuildGetCFiltersPayload(0x00u, startHeight, stopHashBE, gcfPay) ||
        !BuildMessage(net, "getcfilters", gcfPay.GetBuf(), (DInt32)gcfPay.GetSize(), gcfFrame) ||
        !cli.SyncSend(gcfFrame.GetBuf(), gcfFrame.GetSize()))
    {
        cli.Close();
        outRes.message = "Failed to send BIP-157 getcfilters request";
        return false;
    }

    static const DUInt64 kMaxTotalFilterBytes = 32ULL * 1024ULL * 1024ULL;
    DUInt64 totalFilterBytes = 0ULL;
    DByte curFilterHdrBE[32];
    DStdLib::memcpy(curFilterHdrBE, prevFilterHdrBE, 32);
    DBool reachedStop = false;
    const DInt32 maxRecvGuard = expectedFilterCount + 256;

    for (DInt32 guard = 0; guard < maxRecvGuard; ++guard)
    {
        DStringA cmd;
        DBuffer pay;
        if (!_RecvP2pMessage(cli, net, cmd, pay)) break;
        if (cmd == "ping" && pay.GetSize() == 8u)
        {
            DBuffer pongFrame;
            if (BuildMessage(net, "pong", pay.GetBuf(), 8, pongFrame))
                cli.SyncSend(pongFrame.GetBuf(), pongFrame.GetSize());
            continue;
        }
        if (cmd != "cfilter") continue;

        if (outRes.filtersScanned >= expectedFilterCount)
        {
            cli.Close();
            outRes.ok = false;
            outRes.message = "Peer returned more BIP-157 cfilters than committed by cfheaders";
            return false;
        }

        DByte fType = 0;
        DByte blkHashBE[32];
        DStdLib::memset(blkHashBE, 0, sizeof(blkHashBE));
        DBuffer gcs;
        if (!ParseCFilterPayload(pay.GetBuf(), (DInt32)pay.GetSize(), fType, blkHashBE, gcs) || fType != 0x00u)
        {
            cli.Close();
            outRes.ok = false;
            outRes.message = "Peer returned malformed or wrong-type BIP-157 cfilter message";
            return false;
        }
        if ((DUInt64)gcs.GetSize() > kMaxTotalFilterBytes - totalFilterBytes)
        {
            cli.Close();
            outRes.ok = false;
            outRes.message = "Cumulative BIP-157 cfilter bytes exceed 32 MB safety limit";
            return false;
        }
        totalFilterBytes += (DUInt64)gcs.GetSize();

        // 逐块严格校验证明链: ComputeNextFilterHeader(cur, gcs) == ComputeNextFilterHeaderFromHash(cur, committed[i])
        const DByte* committedHashBE = committedFilterHashesBE.GetBuf() + (DUInt32)outRes.filtersScanned * 32u;
        DByte expectedNextHdrBE[32], actualNextHdrBE[32];
        DStdLib::memset(expectedNextHdrBE, 0, sizeof(expectedNextHdrBE));
        DStdLib::memset(actualNextHdrBE, 0, sizeof(actualNextHdrBE));
        if (!ComputeNextFilterHeaderFromHash(curFilterHdrBE, committedHashBE, expectedNextHdrBE) ||
            !ComputeNextFilterHeader(curFilterHdrBE, gcs.GetBuf(), (DInt32)gcs.GetSize(), actualNextHdrBE) ||
            DStdLib::memcmp(actualNextHdrBE, expectedNextHdrBE, 32) != 0)
        {
            cli.Close();
            outRes.ok = false;
            outRes.message = "BIP-157 cfilter hash does not match cfheaders commitment chain (possible filter tampering)";
            return false;
        }
        DStdLib::memcpy(curFilterHdrBE, actualNextHdrBE, 32);

        DBool hit = false;
        DStringA matchErr;
        if (!MatchCompactBlockFilter(blkHashBE, gcs.GetBuf(), (DInt32)gcs.GetSize(), watchScripts, watchCount, hit,
                                     &matchErr))
        {
            cli.Close();
            outRes.ok = false;
            outRes.message =
                matchErr.IsEmpty() ? DStringA("Corrupted BIP-158 compact filter; scan aborted fail-closed") : matchErr;
            return false;
        }
        ++outRes.filtersScanned;
        if (hit && outRes.matchedCount < DBTC_P2P_MAX_FILTER_MATCHES)
        {
            outRes.matchedBlockHashesHex[outRes.matchedCount++] = _BytesToHexLower(blkHashBE, 32);
        }
        if (DStdLib::memcmp(blkHashBE, stopHashBE, 32) == 0)
        {
            reachedStop = true;
            break;
        }
    }

    cli.Close();
    outRes.ok = (reachedStop && outRes.filtersScanned == expectedFilterCount && outRes.filtersScanned > 0);
    outRes.message = outRes.ok ? "BIP-157/158 serverless compact filter scan completed (all verified against cfheaders)"
                               : "Incomplete or unverified BIP-157 cfilter responses (peer disconnected early or stop hash not reached)";
    {
        const DStringA p2pUrl = DStringA("p2p://") + ep;
        DWeb3NetLogRaw lr;
        lr.chain = "BTC";
        lr.method = "P2P";
        lr.operation = "getcfilters";
        lr.rawUrl = p2pUrl.GetStr();
        lr.rawProxy = proxyUrl ? proxyUrl : "";
        lr.statusCode = outRes.ok ? 200 : 404;
        lr.durationMs = DTime::MonotonicMs() - t0;
        lr.ok = outRes.ok;
        DChar sum[160];
        DStdLib::snprintf(sum, (DInt32)sizeof(sum), "ua=%s scanned=%d matched=%d", outRes.peer.userAgent.GetStr(),
                          outRes.filtersScanned, outRes.matchedCount);
        lr.responseBody = sum;
        lr.responseLen = (DInt32)DStdLib::strlen(sum);
        DWeb3NetLogEmit(lr);
    }
    return outRes.ok;
}

DBtcP2pBlockUtxo::DBtcP2pBlockUtxo() : vout(0), valueSats(0), watchScriptIndex(-1), blockTime(0) {}

DBtcP2pSpentOutpoint::DBtcP2pSpentOutpoint() : prevVout(0) {}

DBtcP2pBlockParseResult::DBtcP2pBlockParseResult()
    : ok(false), blocksFetched(0), txCount(0), utxoCount(0), spentCount(0), totalReceivedSats(0)
{
}

DBool DBtcP2p::BuildGetDataPayload(DUInt32 invType, const DByte (*hashesBE)[32], DInt32 count, DBuffer& outPayload)
{
    outPayload = DBuffer();
    if (!hashesBE || count <= 0 || count > 64) return false;
    if (!_AppendCompactSize(outPayload, (DUInt64)count)) return false;
    for (DInt32 i = 0; i < count; ++i)
    {
        DByte item[36];
        _PutU32LE(item, invType);
        for (DInt32 b = 0; b < 32; ++b)
            item[4 + b] = hashesBE[i][31 - b];  // P2P wire little-endian
        if (!outPayload.Append(item, 36u)) return false;
    }
    return true;
}

DBool DBtcP2p::ParseBlockAndExtractWalletUtxos(const DByte* rawBlock, DInt32 rawLen, DBtcNetwork net,
                                               const DByte* expectedBlockHashBE, const DBuffer* watchScripts,
                                               DInt32 watchCount, const DBtcUtxo* knownOutpoints, DInt32 knownCount,
                                               DBtcP2pBlockParseResult& outRes)
{
    if (!rawBlock || rawLen < DBTC_BLOCK_HEADER_SIZE + 1 || rawLen > (DInt32)kP2pMaxPayload)
    {
        outRes.message = "Raw block byte stream length is invalid or exceeds 4 MB safety limit";
        return false;
    }
    if (watchCount < 0 || watchCount > 4096 || (watchCount > 0 && !watchScripts))
    {
        outRes.message = "Invalid watch script list parameters for block parsing";
        return false;
    }
    if (knownCount < 0 || (knownCount > 0 && !knownOutpoints))
    {
        outRes.message = "Invalid known UTXO set parameters";
        return false;
    }

    // 1. 严格验真 80B 区块头 PoW 与区块哈希
    DBtcBlockHeaderInfo hdrInfo;
    DStringA hdrErr;
    if (!DBtcSpv::VerifyHeader80(rawBlock, hdrInfo, &hdrErr, net) || !hdrInfo.valid || !hdrInfo.powValid)
    {
        outRes.message = hdrErr.IsEmpty() ? DStringA("Block header PoW verification failed; block rejected") : hdrErr;
        return false;
    }

    DByte blockHashLe[32], blockHashBE[32];
    _Sha256d(rawBlock, DBTC_BLOCK_HEADER_SIZE, blockHashLe);
    for (DInt32 b = 0; b < 32; ++b)
        blockHashBE[b] = blockHashLe[31 - b];
    if (expectedBlockHashBE && DStdLib::memcmp(blockHashBE, expectedBlockHashBE, 32) != 0)
    {
        outRes.message = "Block hash does not match requested filter-matched block hash";
        return false;
    }
    const DStringA blockHashHex = _BytesToHexLower(blockHashBE, 32);
    const DUInt32 blockTime = hdrInfo.timestamp;

    // 2. 读取交易数量并逐笔完整解析（严格界限检查 + 计算去见证 BaseTx txid）
    DInt32 pos = DBTC_BLOCK_HEADER_SIZE;
    DUInt64 txCntU64 = 0;
    if (!_ReadCompactSize(rawBlock, rawLen, pos, txCntU64) || txCntU64 == 0ULL || txCntU64 > 100000ULL)
    {
        outRes.message = "Invalid transaction count in block (must be 1..100000)";
        return false;
    }
    const DInt32 txCnt = (DInt32)txCntU64;

    DByte* txidsLe = ::new (DNewNothrow) DByte[(DSizeT)txCnt * 32u];
    if (!txidsLe)
    {
        outRes.message = "Out of memory allocating block Merkle tree hash buffer";
        return false;
    }

    // 临时存放本块命中的 UTXO 候选，待整块 Merkle Root 验真通过后再提交至 outRes (fail-closed)
    struct _LocalUtxo
    {
        DByte txidBE[32];
        DUInt32 vout;
        DUInt64 valueSats;
        DInt32 watchIdx;
    };
    struct _LocalSpent
    {
        DByte prevTxidBE[32];
        DUInt32 prevVout;
        DByte spendTxidBE[32];
    };
    _LocalUtxo* foundUtxos = ::new (DNewNothrow) _LocalUtxo[DBTC_P2P_MAX_EXTRACTED_UTXOS];
    _LocalSpent* foundSpents = ::new (DNewNothrow) _LocalSpent[DBTC_P2P_MAX_EXTRACTED_SPENTS];
    if (!foundUtxos || !foundSpents)
    {
        delete[] txidsLe;
        delete[] foundUtxos;
        delete[] foundSpents;
        outRes.message = "Out of memory allocating block extraction buffers";
        return false;
    }
    DInt32 foundUtxoCnt = 0;
    DInt32 foundSpentCnt = 0;

    // 也缓存 outRes 中已存在的 utxo txid (便于多块连续解析时识别跨块花费)
    DByte* prevOutResTxidsBE = NULL;
    const DInt32 prevOutResUtxoCnt = outRes.utxoCount;
    if (prevOutResUtxoCnt > 0)
    {
        prevOutResTxidsBE = ::new (DNewNothrow) DByte[(DSizeT)prevOutResUtxoCnt * 32u];
        if (!prevOutResTxidsBE)
        {
            delete[] txidsLe;
            delete[] foundUtxos;
            delete[] foundSpents;
            outRes.message = "Out of memory";
            return false;
        }
        for (DInt32 u = 0; u < prevOutResUtxoCnt; ++u)
        {
            if (!_HexTo32BE(outRes.utxos[u].txidHex.GetStr(), prevOutResTxidsBE + (DSizeT)u * 32u))
                DStdLib::memset(prevOutResTxidsBE + (DSizeT)u * 32u, 0, 32);
        }
    }

    DBool parseOk = true;
    DStringA parseErr;
    for (DInt32 ti = 0; ti < txCnt; ++ti)
    {
        const DInt32 txStart = pos;
        if (pos + 4 > rawLen)
        {
            parseOk = false;
            parseErr = "Block transaction version truncated";
            break;
        }
        pos += 4;  // nVersion

        DBool isSegwit = false;
        if (pos + 2 <= rawLen && rawBlock[pos] == 0x00u && rawBlock[pos + 1] == 0x01u)
        {
            isSegwit = true;
            pos += 2;
        }
        const DInt32 bodyStart = pos;

        DUInt64 inCnt = 0;
        if (!_ReadCompactSize(rawBlock, rawLen, pos, inCnt) || inCnt == 0ULL || inCnt > 100000ULL)
        {
            parseOk = false;
            parseErr = "Invalid block transaction input count";
            break;
        }

        // 记录本笔交易中命中钱包已知 UTXO 的花费输入索引 (待 txid 算完后再回填 spendTxidBE)
        const DInt32 spentStartIdx = foundSpentCnt;
        for (DUInt64 ii = 0; ii < inCnt; ++ii)
        {
            if (pos + 36 > rawLen)
            {
                parseOk = false;
                parseErr = "Block transaction input outpoint truncated";
                break;
            }
            const DByte* prevLe = rawBlock + pos;
            const DUInt32 prevVout = _GetU32LE(rawBlock + pos + 32);
            pos += 36;

            DUInt64 scriptLen = 0;
            if (!_ReadCompactSize(rawBlock, rawLen, pos, scriptLen) || scriptLen > (DUInt64)(rawLen - pos))
            {
                parseOk = false;
                parseErr = "Block transaction scriptSig length out of bounds";
                break;
            }
            pos += (DInt32)scriptLen;
            if (pos + 4 > rawLen)
            {
                parseOk = false;
                parseErr = "Block transaction sequence truncated";
                break;
            }
            pos += 4;

            if (ti > 0 && foundSpentCnt < DBTC_P2P_MAX_EXTRACTED_SPENTS &&
                (knownCount > 0 || prevOutResUtxoCnt > 0 || foundUtxoCnt > 0))
            {
                DByte prevBE[32];
                for (DInt32 b = 0; b < 32; ++b)
                    prevBE[b] = prevLe[31 - b];
                DBool isWalletSpent = false;
                for (DInt32 k = 0; k < knownCount && !isWalletSpent; ++k)
                {
                    if (knownOutpoints[k].vout == prevVout && DStdLib::memcmp(knownOutpoints[k].txid, prevBE, 32) == 0)
                        isWalletSpent = true;
                }
                for (DInt32 u = 0; u < prevOutResUtxoCnt && !isWalletSpent; ++u)
                {
                    if (outRes.utxos[u].vout == prevVout &&
                        DStdLib::memcmp(prevOutResTxidsBE + (DSizeT)u * 32u, prevBE, 32) == 0)
                        isWalletSpent = true;
                }
                for (DInt32 u = 0; u < foundUtxoCnt && !isWalletSpent; ++u)
                {
                    if (foundUtxos[u].vout == prevVout && DStdLib::memcmp(foundUtxos[u].txidBE, prevBE, 32) == 0)
                        isWalletSpent = true;
                }
                if (isWalletSpent)
                {
                    DStdLib::memcpy(foundSpents[foundSpentCnt].prevTxidBE, prevBE, 32);
                    foundSpents[foundSpentCnt].prevVout = prevVout;
                    DStdLib::memset(foundSpents[foundSpentCnt].spendTxidBE, 0, 32);
                    ++foundSpentCnt;
                }
            }
        }
        if (!parseOk) break;

        DUInt64 outCnt = 0;
        if (!_ReadCompactSize(rawBlock, rawLen, pos, outCnt) || outCnt > 100000ULL)
        {
            parseOk = false;
            parseErr = "Invalid block transaction output count";
            break;
        }

        const DInt32 utxoStartIdx = foundUtxoCnt;
        for (DUInt64 oi = 0; oi < outCnt; ++oi)
        {
            if (pos + 8 > rawLen)
            {
                parseOk = false;
                parseErr = "Block transaction output value truncated";
                break;
            }
            const DUInt64 valSats = _GetU64LE(rawBlock + pos);
            pos += 8;
            DUInt64 spkLen = 0;
            if (!_ReadCompactSize(rawBlock, rawLen, pos, spkLen) || spkLen > (DUInt64)(rawLen - pos))
            {
                parseOk = false;
                parseErr = "Block transaction scriptPubKey length out of bounds";
                break;
            }
            const DByte* spk = rawBlock + pos;
            pos += (DInt32)spkLen;

            if (watchCount > 0 && spkLen > 0ULL && foundUtxoCnt < DBTC_P2P_MAX_EXTRACTED_UTXOS)
            {
                for (DInt32 w = 0; w < watchCount; ++w)
                {
                    if (watchScripts[w].GetSize() == (DUInt32)spkLen &&
                        DStdLib::memcmp(watchScripts[w].GetBuf(), spk, (DSizeT)spkLen) == 0)
                    {
                        DStdLib::memset(foundUtxos[foundUtxoCnt].txidBE, 0, 32);
                        foundUtxos[foundUtxoCnt].vout = (DUInt32)oi;
                        foundUtxos[foundUtxoCnt].valueSats = valSats;
                        foundUtxos[foundUtxoCnt].watchIdx = w;
                        ++foundUtxoCnt;
                        break;
                    }
                }
            }
        }
        if (!parseOk) break;

        const DInt32 witnessStart = pos;
        if (isSegwit)
        {
            for (DUInt64 ii = 0; ii < inCnt; ++ii)
            {
                DUInt64 stackCnt = 0;
                if (!_ReadCompactSize(rawBlock, rawLen, pos, stackCnt) || stackCnt > 10000ULL)
                {
                    parseOk = false;
                    parseErr = "Invalid block SegWit witness stack item count";
                    break;
                }
                for (DUInt64 si = 0; si < stackCnt; ++si)
                {
                    DUInt64 itemLen = 0;
                    if (!_ReadCompactSize(rawBlock, rawLen, pos, itemLen) || itemLen > (DUInt64)(rawLen - pos))
                    {
                        parseOk = false;
                        parseErr = "Block SegWit witness item length out of bounds";
                        break;
                    }
                    pos += (DInt32)itemLen;
                }
                if (!parseOk) break;
            }
            if (!parseOk) break;
        }

        if (pos + 4 > rawLen)
        {
            parseOk = false;
            parseErr = "Block transaction nLockTime truncated";
            break;
        }
        const DInt32 locktimePos = pos;
        pos += 4;
        const DInt32 txEnd = pos;

        // 计算该笔交易的真实去见证 txid (wire little-endian)
        DByte* curTxidLe = txidsLe + (DSizeT)ti * 32u;
        if (!isSegwit)
        {
            _Sha256d(rawBlock + txStart, (DSizeT)(txEnd - txStart), curTxidLe);
        }
        else
        {
            DBuffer baseTx;
            if (!baseTx.Append(rawBlock + txStart, 4u) ||
                !baseTx.Append(rawBlock + bodyStart, (DUInt32)(witnessStart - bodyStart)) ||
                !baseTx.Append(rawBlock + locktimePos, 4u))
            {
                parseOk = false;
                parseErr = "Out of memory allocating buffer for SegWit txid calculation";
                break;
            }
            _Sha256d(baseTx.GetBuf(), baseTx.GetSize(), curTxidLe);
        }

        if (foundUtxoCnt > utxoStartIdx || foundSpentCnt > spentStartIdx)
        {
            DByte curTxidBE[32];
            for (DInt32 b = 0; b < 32; ++b)
                curTxidBE[b] = curTxidLe[31 - b];
            for (DInt32 u = utxoStartIdx; u < foundUtxoCnt; ++u)
                DStdLib::memcpy(foundUtxos[u].txidBE, curTxidBE, 32);
            for (DInt32 s = spentStartIdx; s < foundSpentCnt; ++s)
                DStdLib::memcpy(foundSpents[s].spendTxidBE, curTxidBE, 32);
        }
    }

    if (parseOk && pos != rawLen)
    {
        parseOk = false;
        parseErr = "Trailing unparsed bytes at end of raw block";
    }

    // 3. 严格重算整块 Bitcoin Merkle Root 并防护 CVE-2012-2459 尾交易重复攻击
    if (parseOk)
    {
        DInt32 levelN = txCnt;
        while (levelN > 1)
        {
            const DInt32 nextN = (levelN + 1) / 2;
            for (DInt32 i = 0; i < nextN; ++i)
            {
                const DByte* left = txidsLe + (DSizeT)(i * 2) * 32u;
                const DByte* right = (i * 2 + 1 < levelN) ? (txidsLe + (DSizeT)(i * 2 + 1) * 32u) : left;
                if (i * 2 + 1 < levelN && DStdLib::memcmp(left, right, 32) == 0)
                {
                    parseOk = false;
                    parseErr = "Duplicate Merkle tree node detected (CVE-2012-2459 malleability protection)";
                    break;
                }
                DByte pair64[64];
                DStdLib::memcpy(pair64, left, 32);
                DStdLib::memcpy(pair64 + 32, right, 32);
                _Sha256d(pair64, 64u, txidsLe + (DSizeT)i * 32u);
            }
            if (!parseOk) break;
            levelN = nextN;
        }
        if (parseOk && DStdLib::memcmp(txidsLe, rawBlock + 36, 32) != 0)
        {
            parseOk = false;
            parseErr = "Recomputed block Merkle root does not match header commitment (possible block tampering)";
        }
    }

    delete[] txidsLe;
    delete[] prevOutResTxidsBE;

    if (!parseOk)
    {
        delete[] foundUtxos;
        delete[] foundSpents;
        outRes.message = parseErr;
        return false;
    }

    // 4. 全部密码学验真通过后，将本块提取出的钱包 UTXO 与花费记录提交到 outRes
    outRes.blocksFetched += 1;
    outRes.txCount += txCnt;
    for (DInt32 u = 0; u < foundUtxoCnt && outRes.utxoCount < DBTC_P2P_MAX_EXTRACTED_UTXOS; ++u)
    {
        DBtcP2pBlockUtxo& dst = outRes.utxos[outRes.utxoCount++];
        dst.txidHex = _BytesToHexLower(foundUtxos[u].txidBE, 32);
        dst.vout = foundUtxos[u].vout;
        dst.valueSats = foundUtxos[u].valueSats;
        dst.watchScriptIndex = foundUtxos[u].watchIdx;
        dst.blockHashHex = blockHashHex;
        dst.blockTime = blockTime;
        if (dst.valueSats <= 2100000000000000ULL - outRes.totalReceivedSats) outRes.totalReceivedSats += dst.valueSats;
    }
    for (DInt32 s = 0; s < foundSpentCnt && outRes.spentCount < DBTC_P2P_MAX_EXTRACTED_SPENTS; ++s)
    {
        DBtcP2pSpentOutpoint& dst = outRes.spents[outRes.spentCount++];
        dst.prevTxidHex = _BytesToHexLower(foundSpents[s].prevTxidBE, 32);
        dst.prevVout = foundSpents[s].prevVout;
        dst.spendingTxidHex = _BytesToHexLower(foundSpents[s].spendTxidBE, 32);
        dst.blockHashHex = blockHashHex;
    }
    delete[] foundUtxos;
    delete[] foundSpents;
    outRes.ok = true;
    outRes.message = "Block PoW and Merkle root verified; wallet UTXOs extracted";
    return true;
}

DBool DBtcP2p::FetchMatchedBlocksFromPeer(DCStr peerHostPort, DBtcNetwork net, const DByte (*blockHashesBE)[32],
                                          DInt32 blockCount, const DBuffer* watchScripts, DInt32 watchCount,
                                          const DBtcUtxo* knownOutpoints, DInt32 knownCount, DCStr proxyUrl,
                                          DUInt32 timeoutMs, DBtcP2pBlockParseResult& outRes)
{
    outRes = DBtcP2pBlockParseResult();
    if (!peerHostPort || !peerHostPort[0] || !blockHashesBE || blockCount <= 0 || blockCount > 16)
    {
        outRes.message = "Invalid P2P block fetch parameters (up to 16 matched blocks per request)";
        return false;
    }
    if (!watchScripts || watchCount <= 0)
    {
        outRes.message = "Watch script list is empty";
        return false;
    }
    if (timeoutMs < 3000u) timeoutMs = 20000u;

    DStringA ep(peerHostPort);
    ep.Trim();
    DStringA host;
    DUInt16 port = GetDefaultPort(net);
    auto parsePort = [&](DCStr ps) -> DBool
    {
        if (!ps || !ps[0]) return false;
        DUInt32 pval = 0;
        for (DCStr q = ps; *q != 0; ++q)
        {
            if (*q < '0' || *q > '9') return false;
            pval = pval * 10u + (DUInt32)(*q - '0');
            if (pval > 65535u) return false;
        }
        if (pval == 0u) return false;
        port = (DUInt16)pval;
        return true;
    };
    if (ep.GetDataLength() > 0 && ep.GetStr()[0] == '[')
    {
        const DInt32 rbr = ep.Find(']');
        if (rbr <= 1)
        {
            outRes.message = "Invalid IPv6 P2P address format";
            return false;
        }
        host = ep.Mid(1, rbr - 1);
        if (rbr + 1 < ep.GetDataLength() && (ep.GetStr()[rbr + 1] != ':' || !parsePort(ep.GetStr() + rbr + 2)))
        {
            outRes.message = "Invalid IPv6 P2P port number";
            return false;
        }
    }
    else
    {
        const DInt32 cpos = ep.ReverseFind(':');
        if (cpos > 0)
        {
            host = DStringA(ep.GetStr(), cpos);
            if (!parsePort(ep.GetStr() + cpos + 1))
            {
                outRes.message = "Invalid P2P port number";
                return false;
            }
        }
        else
        {
            host = ep;
        }
    }
    outRes.peerEndpoint = ep;

    const DUInt64 t0 = DTime::MonotonicMs();
    DNet::Init();
    DTCPClient cli;
    DStringA connErr;
    if (!_ConnectP2pTcp(cli, host, port, DStringA(proxyUrl ? proxyUrl : ""), timeoutMs, connErr))
    {
        outRes.message = connErr;
        return false;
    }

    DBuffer verPay, verFrame, verackFrame;
    if (!BuildVersionPayload(DBTC_P2P_SERVICE_WITNESS | DBTC_P2P_SERVICE_COMPACT_FILTERS, 0, "/BTCWitWallet:1.0.0/",
                             verPay) ||
        !BuildMessage(net, "version", verPay.GetBuf(), (DInt32)verPay.GetSize(), verFrame) ||
        !BuildMessage(net, "verack", NULL, 0, verackFrame) || !cli.SyncSend(verFrame.GetBuf(), verFrame.GetSize()))
    {
        cli.Close();
        outRes.message = "Failed to send P2P version handshake packet";
        return false;
    }

    DBool gotVersion = false, gotVerack = false;
    for (DInt32 guard = 0; guard < 16 && (!gotVersion || !gotVerack); ++guard)
    {
        DStringA cmd;
        DBuffer pay;
        if (!_RecvP2pMessage(cli, net, cmd, pay)) break;
        if (cmd == "version")
        {
            if (!ParseVersionPayload(pay.GetBuf(), (DInt32)pay.GetSize(), outRes.peer))
            {
                cli.Close();
                outRes.message = "Failed to parse peer Bitcoin P2P version handshake packet";
                return false;
            }
            gotVersion = true;
            if (!cli.SyncSend(verackFrame.GetBuf(), verackFrame.GetSize()))
            {
                cli.Close();
                outRes.message = "Failed to send P2P verack handshake packet";
                return false;
            }
        }
        else if (cmd == "verack")
        {
            gotVerack = true;
        }
        else if (cmd == "ping" && pay.GetSize() == 8u)
        {
            DBuffer pongFrame;
            if (BuildMessage(net, "pong", pay.GetBuf(), 8, pongFrame))
                cli.SyncSend(pongFrame.GetBuf(), pongFrame.GetSize());
        }
    }
    if (!gotVersion)
    {
        cli.Close();
        outRes.message = "Peer did not complete Bitcoin P2P version handshake";
        return false;
    }
    if (!outRes.peer.supportsWitness)
    {
        cli.Close();
        outRes.message = "Peer does not support NODE_WITNESS; cannot fetch SegWit blocks";
        return false;
    }

    DBuffer gdPay, gdFrame;
    if (!BuildGetDataPayload(DBTC_P2P_INV_WITNESS_BLOCK, blockHashesBE, blockCount, gdPay) ||
        !BuildMessage(net, "getdata", gdPay.GetBuf(), (DInt32)gdPay.GetSize(), gdFrame) ||
        !cli.SyncSend(gdFrame.GetBuf(), gdFrame.GetSize()))
    {
        cli.Close();
        outRes.message = "Failed to send P2P getdata (MSG_WITNESS_BLOCK) request";
        return false;
    }

    DBool received[16];
    DStdLib::memset(received, 0, sizeof(received));
    DInt32 remaining = blockCount;
    DBool failed = false;
    for (DInt32 guard = 0; guard < blockCount * 16 + 64 && remaining > 0; ++guard)
    {
        DStringA cmd;
        DBuffer pay;
        if (!_RecvP2pMessage(cli, net, cmd, pay)) break;
        if (cmd == "ping" && pay.GetSize() == 8u)
        {
            DBuffer pongFrame;
            if (BuildMessage(net, "pong", pay.GetBuf(), 8, pongFrame))
                cli.SyncSend(pongFrame.GetBuf(), pongFrame.GetSize());
            continue;
        }
        if (cmd == "notfound")
        {
            outRes.message = "Peer reported notfound (node may be pruned and missing this historical block)";
            failed = true;
            break;
        }
        if (cmd != "block") continue;
        if (pay.GetSize() < DBTC_BLOCK_HEADER_SIZE + 1u)
        {
            outRes.message = "Received truncated P2P block message";
            failed = true;
            break;
        }

        DByte gotHashLe[32], gotHashBE[32];
        _Sha256d(pay.GetBuf(), DBTC_BLOCK_HEADER_SIZE, gotHashLe);
        for (DInt32 b = 0; b < 32; ++b)
            gotHashBE[b] = gotHashLe[31 - b];

        DInt32 matchIdx = -1;
        for (DInt32 k = 0; k < blockCount; ++k)
        {
            if (!received[k] && DStdLib::memcmp(blockHashesBE[k], gotHashBE, 32) == 0)
            {
                matchIdx = k;
                break;
            }
        }
        if (matchIdx < 0) continue;

        if (!ParseBlockAndExtractWalletUtxos(pay.GetBuf(), (DInt32)pay.GetSize(), net, blockHashesBE[matchIdx],
                                             watchScripts, watchCount, knownOutpoints, knownCount, outRes))
        {
            failed = true;
            break;
        }
        received[matchIdx] = true;
        --remaining;
    }

    cli.Close();
    outRes.ok = (!failed && remaining == 0 && outRes.blocksFetched == blockCount);
    if (!outRes.ok && outRes.message.IsEmpty())
        outRes.message = "Did not receive all requested P2P blocks (peer disconnected early or timed out)";
    else if (outRes.ok)
        outRes.message = "Neutrino P2P matched block fetch completed (all PoW + Merkle root verified and wallet UTXOs extracted)";

    {
        const DStringA p2pUrl = DStringA("p2p://") + ep;
        DWeb3NetLogRaw lr;
        lr.chain = "BTC";
        lr.method = "P2P";
        lr.operation = "getdata/block";
        lr.rawUrl = p2pUrl.GetStr();
        lr.rawProxy = proxyUrl ? proxyUrl : "";
        lr.statusCode = outRes.ok ? 200 : 404;
        lr.durationMs = DTime::MonotonicMs() - t0;
        lr.ok = outRes.ok;
        DChar sum[192];
        DStdLib::snprintf(sum, (DInt32)sizeof(sum), "ua=%s blocks=%d txs=%d utxos=%d spents=%d",
                          outRes.peer.userAgent.GetStr(), outRes.blocksFetched, outRes.txCount, outRes.utxoCount,
                          outRes.spentCount);
        lr.responseBody = sum;
        lr.responseLen = (DInt32)DStdLib::strlen(sum);
        DWeb3NetLogEmit(lr);
    }
    return outRes.ok;
}
