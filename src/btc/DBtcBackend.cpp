//
//  DBtcBackend.cpp —— 比特币主权全节点后端协议栈: Electrum (TCP/TLS + 代理/Tor) & Bitcoin Core JSON-RPC
//  Created by BTCWit Contributors.
//

#include "DBtcBackend.h"
#include "DBtcInspector.h"
#include "DBtcPsbt.h"
#include "Async/DEventLoop.h"
#include "Async/DScheduler.h"
#include "Base/DNew.h"
#include "Base/DStdLib.h"
#include "Base/DTime.h"
#include "Client/DHttpClient.h"
#include "Data/Serialize/DJson.h"
#include "Net/Base/DNet.h"
#include "Net/Socket/DTCP.h"
#include "Net/TLS/DTLSSyncClient.h"
#include "btc/DWeb3NetLog.h"
#include "btc/DWeb3Proxy.h"

namespace
{
static const DUInt32 kBackendDefaultTimeoutMs = 15000U;
static const DUInt32 kElectrumMaxLineBytes = 4U * 1024U * 1024U;
static const DUInt32 kCoreMaxHttpBytes = 32U * 1024U * 1024U;
static const DDouble kMaxSafeJsonInt = 9007199254740992.0;  // 2^53

static DBool _IsPrintableAsciiNoCtl(const DStringA& s)
{
    for (DInt32 i = 0; i < s.GetDataLength(); ++i)
    {
        const DByte c = (DByte)s.GetStr()[i];
        if (c < 0x20 || c > 0x7E) return false;
    }
    return true;
}

static DStringA _JsonEscape(DCStr s)
{
    if (!s) return DStringA();
    DStringA out;
    for (DCStr p = s; *p != 0; ++p)
    {
        const unsigned char c = (unsigned char)*p;
        if (c == '"')
            out.Append("\\\"");
        else if (c == '\\')
            out.Append("\\\\");
        else if (c == '\n')
            out.Append("\\n");
        else if (c == '\r')
            out.Append("\\r");
        else if (c == '\t')
            out.Append("\\t");
        else if (c >= 0x20 && c < 0x7F)
        {
            char ch[2] = { (char)c, 0 };
            out.Append(ch);
        }
    }
    return out;
}

static DBool _JsonToU64(const DJsonValue* v, DUInt64& out)
{
    if (!v || DJson::Get_type(v) != DJSON_TYPE_NUMBER) return false;
    const DDouble d = DJson::Get_number(v);
    if (!(d >= 0.0 && d <= kMaxSafeJsonInt)) return false;
    out = (DUInt64)(d + 0.5);
    return true;
}

static DBool _JsonToI64(const DJsonValue* v, DInt64& out)
{
    if (!v || DJson::Get_type(v) != DJSON_TYPE_NUMBER) return false;
    const DDouble d = DJson::Get_number(v);
    if (!(d >= -kMaxSafeJsonInt && d <= kMaxSafeJsonInt)) return false;
    out = (d >= 0.0) ? (DInt64)(d + 0.5) : (DInt64)(d - 0.5);
    return true;
}

static DStringA _JsonGetStr(const DJsonValue* obj, DCStr key)
{
    if (!obj || DJson::Get_type(obj) != DJSON_TYPE_JSON) return DStringA();
    DJsonValue* v = DJson::Find_object_value(obj, key);
    if (!v || DJson::Get_type(v) != DJSON_TYPE_STRING) return DStringA();
    return DStringA(DJson::Get_string(v), (DInt32)DJson::Get_string_length(v));
}

static DBool _ParsePortStrict(DCStr s, DUInt16& portOut)
{
    if (!s || !s[0]) return false;
    DUInt32 val = 0;
    for (DCStr p = s; *p != 0; ++p)
    {
        if (*p < '0' || *p > '9') return false;
        val = val * 10U + (DUInt32)(*p - '0');
        if (val > 65535U) return false;
    }
    if (val == 0U) return false;
    portOut = (DUInt16)val;
    return true;
}

static DBool _ParseHostPort(const DStringA& hostPort, DUInt16 defaultPort, DStringA& hostOut, DUInt16& portOut)
{
    hostOut.Empty();
    portOut = defaultPort;
    if (hostPort.IsEmpty() || hostPort.GetDataLength() > 260) return false;
    DCStr s = hostPort.GetStr();

    if (s[0] == '[')
    {
        DCStr rb = DStdLib::strchr(s, ']');
        if (!rb || rb == s + 1) return false;
        hostOut = DStringA(s + 1, (DInt32)(rb - (s + 1)));
        if (rb[1] == ':')
        {
            if (!_ParsePortStrict(rb + 2, portOut)) return false;
        }
        else if (rb[1] != 0)
        {
            return false;
        }
    }
    else
    {
        DCStr colon = DStdLib::strrchr(s, ':');
        if (colon != NULL)
        {
            const DInt32 hlen = (DInt32)(colon - s);
            if (hlen <= 0) return false;
            hostOut = DStringA(s, hlen);
            if (!_ParsePortStrict(colon + 1, portOut)) return false;
        }
        else
        {
            hostOut = hostPort;
        }
    }
    for (DInt32 i = 0; i < hostOut.GetDataLength(); ++i)
    {
        const DByte c = (DByte)hostOut.GetStr()[i];
        if (c < 0x21 || c > 0x7E || c == '/' || c == '?' || c == '#' || c == '@') return false;
    }
    return !hostOut.IsEmpty();
}

// 通过 SOCKS5 / SOCKS4a / HTTP CONNECT 隧道建立明文 TCP 连接到 targetHost:targetPort
static DBool _ConnectElectrumTcp(DTCPClient& cli, const DStringA& targetHost, DUInt16 targetPort,
                                 const DStringA& proxyUrl, DUInt32 timeoutMs, DStringA& errOut)
{
    DWeb3ProxyDetail::ParsedProxy px;
    if (!DWeb3ProxyDetail::ParseProxyUrl(proxyUrl.GetStr(), px, &errOut)) return false;

    const DBool useProxy = (px.kind != DWeb3ProxyDetail::kProxyNone && !DWeb3ProxyDetail::IsLoopbackHost(targetHost));
    if (!useProxy)
    {
        if (!cli.SyncConnectPlain(targetHost, targetPort, timeoutMs))
        {
            errOut = "Failed to establish Electrum TCP connection";
            return false;
        }
        return true;
    }

    if (!cli.SyncConnectPlain(px.host, px.port, timeoutMs))
    {
        errOut = "Failed to connect to proxy server (Electrum tunnel)";
        return false;
    }

    if (px.kind == DWeb3ProxyDetail::kProxySocks5)
    {
        DStringA user, pass;
        DBool hasAuth = false;
        if (!px.userInfo.IsEmpty())
        {
            const DInt32 cpos = px.userInfo.Find(':');
            if (cpos >= 0)
            {
                user = DStringA(px.userInfo.GetStr(), cpos);
                pass = DStringA(px.userInfo.GetStr() + cpos + 1, px.userInfo.GetDataLength() - cpos - 1);
            }
            else
            {
                user = px.userInfo;
            }
            if (user.GetDataLength() > 255 || pass.GetDataLength() > 255)
            {
                user.Zero();
                pass.Zero();
                errOut = "SOCKS5 proxy credentials too long";
                return false;
            }
            hasAuth = true;
        }

        DByte greet[4];
        DInt32 greetLen = 0;
        if (hasAuth)
        {
            greet[0] = 0x05u;
            greet[1] = 0x02u;
            greet[2] = 0x00u;
            greet[3] = 0x02u;
            greetLen = 4;
        }
        else
        {
            greet[0] = 0x05u;
            greet[1] = 0x01u;
            greet[2] = 0x00u;
            greetLen = 3;
        }
        DByte gresp[2] = { 0, 0 };
        if (!cli.SyncSend(greet, (DUInt32)greetLen) || !cli.SyncRecvAll(gresp, 2) || gresp[0] != 0x05u)
        {
            user.Zero();
            pass.Zero();
            errOut = "SOCKS5 proxy handshake failed";
            return false;
        }
        if (gresp[1] == 0x02u)
        {
            if (!hasAuth)
            {
                errOut = "SOCKS5 proxy requires authentication but no credentials configured";
                return false;
            }
            DByte authBuf[520];
            DInt32 apos = 0;
            authBuf[apos++] = 0x01u;
            authBuf[apos++] = (DByte)user.GetDataLength();
            if (user.GetDataLength() > 0)
            {
                DStdLib::memcpy(authBuf + apos, user.GetStr(), (DSizeT)user.GetDataLength());
                apos += user.GetDataLength();
            }
            authBuf[apos++] = (DByte)pass.GetDataLength();
            if (pass.GetDataLength() > 0)
            {
                DStdLib::memcpy(authBuf + apos, pass.GetStr(), (DSizeT)pass.GetDataLength());
                apos += pass.GetDataLength();
            }
            DByte aresp[2] = { 0, 0 };
            const DBool ok = cli.SyncSend(authBuf, (DUInt32)apos) && cli.SyncRecvAll(aresp, 2) && aresp[1] == 0x00u;
            DSecureZero(authBuf, sizeof(authBuf));
            user.Zero();
            pass.Zero();
            if (!ok)
            {
                errOut = "SOCKS5 proxy username/password authentication failed";
                return false;
            }
        }
        else
        {
            user.Zero();
            pass.Zero();
            if (gresp[1] != 0x00u)
            {
                errOut = "SOCKS5 proxy rejected authentication method";
                return false;
            }
        }

        // ATYP=0x03 (域名由代理端解析, 原生兼容 Tor .onion 且防 DNS 泄漏)
        const DInt32 hlen = targetHost.GetDataLength();
        if (hlen <= 0 || hlen > 255)
        {
            errOut = "Electrum target hostname exceeds maximum length";
            return false;
        }
        DByte req[265];
        req[0] = 0x05u;
        req[1] = 0x01u;  // CONNECT
        req[2] = 0x00u;
        req[3] = 0x03u;  // DOMAINNAME
        req[4] = (DByte)hlen;
        DStdLib::memcpy(req + 5, targetHost.GetStr(), (DSizeT)hlen);
        req[5 + hlen] = (DByte)((targetPort >> 8) & 0xFFu);
        req[6 + hlen] = (DByte)(targetPort & 0xFFu);
        if (!cli.SyncSend(req, (DUInt32)(7 + hlen)))
        {
            errOut = "Failed to send SOCKS5 CONNECT request";
            return false;
        }
        DByte rep[4] = { 0, 0, 0, 0 };
        if (!cli.SyncRecvAll(rep, 4) || rep[0] != 0x05u || rep[1] != 0x00u)
        {
            errOut = "SOCKS5 proxy refused connection to Electrum server";
            return false;
        }
        DByte skip[260];
        if (rep[3] == 0x01u)
        {
            if (!cli.SyncRecvAll(skip, 6)) return false;
        }
        else if (rep[3] == 0x04u)
        {
            if (!cli.SyncRecvAll(skip, 18)) return false;
        }
        else if (rep[3] == 0x03u)
        {
            DByte dlen = 0;
            if (!cli.SyncRecvAll(&dlen, 1) || !cli.SyncRecvAll(skip, (DUInt32)dlen + 2U)) return false;
        }
        else
        {
            errOut = "Unknown SOCKS5 response address type";
            return false;
        }
        return true;
    }

    if (px.kind == DWeb3ProxyDetail::kProxySocks4)
    {
        const DInt32 hlen = targetHost.GetDataLength();
        const DInt32 ulen = px.userInfo.GetDataLength();
        if (hlen <= 0 || hlen > 255 || ulen > 128) return false;
        DByte req[400];
        DInt32 pos = 0;
        req[pos++] = 0x04u;
        req[pos++] = 0x01u;
        req[pos++] = (DByte)((targetPort >> 8) & 0xFFu);
        req[pos++] = (DByte)(targetPort & 0xFFu);
        req[pos++] = 0x00u;
        req[pos++] = 0x00u;
        req[pos++] = 0x00u;
        req[pos++] = 0x01u;  // SOCKS4a 标志
        if (ulen > 0)
        {
            DStdLib::memcpy(req + pos, px.userInfo.GetStr(), (DSizeT)ulen);
            pos += ulen;
        }
        req[pos++] = 0x00u;
        DStdLib::memcpy(req + pos, targetHost.GetStr(), (DSizeT)hlen);
        pos += hlen;
        req[pos++] = 0x00u;
        DByte rep[8] = {};
        if (!cli.SyncSend(req, (DUInt32)pos) || !cli.SyncRecvAll(rep, 8) || rep[1] != 0x5Au)
        {
            errOut = "SOCKS4a proxy connection to Electrum failed";
            return false;
        }
        return true;
    }

    // HTTP CONNECT 隧道 (IPv6 目标主机严格加方括号)
    DStringA hostForConnect = targetHost;
    if (hostForConnect.Find(':') >= 0 && !hostForConnect.IsEmpty() && hostForConnect.GetStr()[0] != '[')
    {
        hostForConnect = DStringA("[") + hostForConnect + "]";
    }
    DStringA connReq("CONNECT ");
    connReq.Append(hostForConnect);
    connReq.Append(":");
    connReq.Append((DInt32)targetPort);
    connReq.Append(" HTTP/1.1\r\nHost: ");
    connReq.Append(hostForConnect);
    connReq.Append(":");
    connReq.Append((DInt32)targetPort);
    connReq.Append("\r\n");
    if (!px.userInfo.IsEmpty())
    {
        DStringA b64 = DBtcPsbt::EncodeBase64((const DByte*)px.userInfo.GetStr(), px.userInfo.GetDataLength());
        connReq.Append("Proxy-Authorization: Basic ");
        connReq.Append(b64);
        connReq.Append("\r\n");
        b64.Zero();
    }
    connReq.Append("\r\n");
    const DBool sent = cli.SyncSend(connReq);
    connReq.Zero();
    if (!sent)
    {
        errOut = "Failed to send HTTP CONNECT request";
        return false;
    }
    DStringA hdr;
    DByte ch = 0;
    DBool gotEnd = false;
    while (hdr.GetDataLength() < 4096)
    {
        if (!cli.SyncRecvAll(&ch, 1))
        {
            errOut = "HTTP CONNECT response truncated";
            return false;
        }
        char s[2] = { (char)ch, 0 };
        hdr.Append(s);
        if (hdr.GetDataLength() >= 4 && DStdLib::memcmp(hdr.GetStr() + hdr.GetDataLength() - 4, "\r\n\r\n", 4) == 0)
        {
            gotEnd = true;
            break;
        }
    }
    const DInt32 eol = hdr.Find("\r\n");
    const DBool statusOk = gotEnd && eol >= 12 && DStdLib::strncmp(hdr.GetStr(), "HTTP/1.", 7) == 0 &&
                           (hdr.GetStr()[7] == '0' || hdr.GetStr()[7] == '1') && hdr.GetStr()[8] == ' ' &&
                           hdr.GetStr()[9] == '2' && hdr.GetStr()[10] == '0' && hdr.GetStr()[11] == '0' &&
                           (eol == 12 || hdr.GetStr()[12] == ' ');
    if (!statusOk)
    {
        errOut = "HTTP CONNECT proxy refused tunnel connection";
        return false;
    }
    return true;
}

static DBool _OpenElectrumSession(const DBtcBackendConfig& cfg, DTCPClient& cli, DStringA& hostOut, DUInt16& portOut,
                                  DBool& useTlsOut, DStringA& errOut)
{
    if (!DBtcBackend::ParseElectrumEndpoint(cfg.endpointUrl.GetStr(), hostOut, portOut, useTlsOut, &errOut))
        return false;
    const DUInt32 timeoutMs = (cfg.timeoutMs > 0) ? cfg.timeoutMs : kBackendDefaultTimeoutMs;
    if (!_ConnectElectrumTcp(cli, hostOut, portOut, cfg.proxyUrl, timeoutMs, errOut)) return false;

    if (useTlsOut)
    {
        DTLSClientConfig tlsCfg = DTLSClientConfig::Enabled(NULL, !cfg.allowSelfSigned, hostOut.GetStr());
        cli.SetTLSConfig(tlsCfg);
        if (!cli.StartTLS(hostOut.GetStr(), timeoutMs))
        {
            if (cli.ShouldFallbackToTls12())
            {
                cli.Close();
                if (!_ConnectElectrumTcp(cli, hostOut, portOut, cfg.proxyUrl, timeoutMs, errOut)) return false;
                cli.SetTLSConfig(tlsCfg);
                if (!cli.StartTLS12(hostOut.GetStr(), timeoutMs))
                {
                    errOut = "Electrum TLS 1.2 handshake failed: ";
                    errOut.Append(cli.GetTLSError());
                    return false;
                }
            }
            else
            {
                errOut = "Electrum TLS certificate verification or handshake failed: ";
                errOut.Append(cli.GetTLSError());
                return false;
            }
        }
    }
    return true;
}

static DBool _ElectrumReadLine(DTCPClient& cli, DBuffer& rxBuf, DStringA& lineOut, DStringA& errOut)
{
    lineOut.Empty();
    while (true)
    {
        const DByte* p = rxBuf.GetBuf();
        const DUInt32 sz = rxBuf.GetSize();
        for (DUInt32 i = 0; i < sz; ++i)
        {
            if (p[i] == '\n')
            {
                DUInt32 lineLen = i;
                if (lineLen > 0 && p[lineLen - 1] == '\r') --lineLen;
                lineOut = DStringA((DCStr)p, (DInt32)lineLen);
                DBuffer rest;
                if (i + 1 < sz) rest.Append(p + i + 1, sz - (i + 1));
                rxBuf = rest;
                return true;
            }
        }
        if (sz >= kElectrumMaxLineBytes)
        {
            errOut = "Electrum response line exceeds 4MB limit";
            return false;
        }
        DByte chunk[4096];
        const DInt32 n = cli.SyncRecvSome(chunk, (DUInt32)sizeof(chunk));
        if (n <= 0)
        {
            errOut = (n == 0) ? "Electrum server closed connection" : "Timed out or network error reading Electrum response";
            return false;
        }
        if (!rxBuf.Append(chunk, (DUInt32)n))
        {
            errOut = "Out of memory";
            return false;
        }
    }
}

static DBool _ElectrumRpcRoundtrip(DTCPClient& cli, DBuffer& rxBuf, const DStringA& reqJsonLine,
                                   const DBtcBackendConfig& cfg, DCStr opName, DStringA& respLineOut, DStringA& errOut)
{
    const DUInt64 t0 = DTime::MonotonicMs();
    DStringA wire = reqJsonLine;
    wire.Append("\n");
    DBool ok = cli.SyncSend(wire) && _ElectrumReadLine(cli, rxBuf, respLineOut, errOut);
    const DUInt64 dur = DTime::MonotonicMs() - t0;

    if (DWeb3NetLogHasSink())
    {
        DWeb3NetLogRaw rec;
        rec.chain = "BTC";
        rec.method = "ELECTRUM";
        rec.operation = opName;
        rec.rawUrl = cfg.endpointUrl.GetStr();
        rec.rawProxy = cfg.proxyUrl.GetStr();
        rec.statusCode = ok ? 200 : 0;
        rec.durationMs = dur;
        rec.ok = ok;
        rec.requestBody = reqJsonLine.GetStr();
        rec.requestLen = reqJsonLine.GetDataLength();
        rec.responseBody = respLineOut.GetStr();
        rec.responseLen = respLineOut.GetDataLength();
        rec.error = ok ? "" : errOut.GetStr();
        DWeb3NetLogEmit(rec);
    }
    return ok;
}

template <typename Fn>
struct _BackendBlockingCtx
{
    DEventLoop* loop;
    Fn* fn;
    DBool ok;
};

template <typename Fn>
static DVoid _BackendBlockingEntry(DVoid* ud)
{
    _BackendBlockingCtx<Fn>* ctx = (_BackendBlockingCtx<Fn>*)ud;
    ctx->ok = (*ctx->fn)(ctx->loop);
    ctx->loop->Stop();
}

template <typename Fn>
static DBool _RunBackendBlocking(Fn fn)
{
    DNet::Init();
    DEventLoop loop;
    DScheduler sched(&loop);
    _BackendBlockingCtx<Fn> ctx = { &loop, &fn, false };
    sched.Spawn(&_BackendBlockingEntry<Fn>, &ctx, 256 * 1024);
    if (sched.GetAliveCount() > 0) loop.Run();
    return ctx.ok;
}

static DBool _CoreJsonRpcCall(const DBtcBackendConfig& cfg, DCStr method, DCStr paramsJsonArray, DStringA& respJsonOut,
                              DStringA& errOut)
{
    respJsonOut.Empty();
    DStringA httpUrl, urlUser, urlPass;
    if (!DBtcBackend::ParseCoreRpcEndpoint(cfg.endpointUrl.GetStr(), httpUrl, urlUser, urlPass, &errOut)) return false;

    DStringA user = !cfg.rpcUser.IsEmpty() ? cfg.rpcUser : urlUser;
    DStringA pass = !cfg.rpcPass.IsEmpty() ? cfg.rpcPass : urlPass;
    urlUser.Zero();
    urlPass.Zero();

    DStringA body("{\"jsonrpc\":\"1.0\",\"id\":\"btcwit\",\"method\":\"");
    body.Append(_JsonEscape(method));
    body.Append("\",\"params\":");
    body.Append((paramsJsonArray && paramsJsonArray[0]) ? paramsJsonArray : "[]");
    body.Append("}");

    DStringA authHdr;
    if (!user.IsEmpty() || !pass.IsEmpty())
    {
        DStringA cred = user;
        cred.Append(":");
        cred.Append(pass);
        if (!_IsPrintableAsciiNoCtl(cred))
        {
            cred.Zero();
            user.Zero();
            pass.Zero();
            errOut = "Bitcoin Core RPC username or password contains illegal control characters";
            return false;
        }
        DStringA b64 = DBtcPsbt::EncodeBase64((const DByte*)cred.GetStr(), cred.GetDataLength());
        cred.Zero();
        authHdr = "Authorization: Basic ";
        authHdr.Append(b64);
        b64.Zero();
    }
    user.Zero();
    pass.Zero();

    DHttpResponse resp;
    const DUInt32 timeoutMs = (cfg.timeoutMs > 0) ? cfg.timeoutMs : kBackendDefaultTimeoutMs;
    const DUInt64 t0 = DTime::MonotonicMs();
    DBool reqOk = _RunBackendBlocking(
        [&](DEventLoop* loop) -> DBool
        {
            DHttpClient http(loop);
            http.SetMaxRedirects(0);
            http.AddHeader("Accept: application/json");
            if (!authHdr.IsEmpty()) http.AddHeader(authHdr.GetStr());
            if (!DWeb3ApplyProxy(http, cfg.proxyUrl.GetStr(), httpUrl.GetStr(), &errOut)) return false;
            return http.CoPost(httpUrl.GetStr(), (const DByte*)body.GetStr(), body.GetDataLength(), "application/json",
                               resp, timeoutMs);
        });
    authHdr.Zero();
    const DUInt64 dur = DTime::MonotonicMs() - t0;

    DStringA respBody;
    if (resp.body.GetSize() > 0 && resp.body.GetSize() <= kCoreMaxHttpBytes)
        respBody = DStringA((DCStr)resp.body.GetBuf(), (DInt32)resp.body.GetSize());

    DBool ok = (reqOk && resp.status >= 200 && resp.status < 300 && !respBody.IsEmpty());
    if (!ok)
    {
        if (resp.status == 401 || resp.status == 403)
            errOut = "Bitcoin Core RPC authentication failed (401/403); check rpcuser / rpcpassword";
        else if (!respBody.IsEmpty())
            errOut = respBody;
        else if (errOut.IsEmpty())
            errOut = "Failed to connect to Bitcoin Core RPC node";
    }

    if (DWeb3NetLogHasSink())
    {
        DWeb3NetLogRaw rec;
        rec.chain = "BTC";
        rec.method = "CORE-RPC";
        rec.operation = method;
        rec.rawUrl = httpUrl.GetStr();
        rec.rawProxy = cfg.proxyUrl.GetStr();
        rec.statusCode = resp.status;
        rec.durationMs = dur;
        rec.ok = ok;
        rec.requestBody = body.GetStr();
        rec.requestLen = body.GetDataLength();
        rec.responseBody = respBody.GetStr();
        rec.responseLen = respBody.GetDataLength();
        rec.error = ok ? "" : errOut.GetStr();
        DWeb3NetLogEmit(rec);
    }

    if (!ok) return false;

    // 核验 JSON-RPC error 字段
    DJsonValue root;
    if (DJson::Parse(&root, respBody.GetStr()) != DJSON_PARSE_OK || DJson::Get_type(&root) != DJSON_TYPE_JSON)
    {
        DJson::FreeValue(&root);
        errOut = "Bitcoin Core RPC returned invalid JSON";
        return false;
    }
    DJsonValue* errObj = DJson::Find_object_value(&root, "error");
    if (errObj && DJson::Get_type(errObj) != DJSON_TYPE_NULL)
    {
        DStringA emsg = _JsonGetStr(errObj, "message");
        errOut = !emsg.IsEmpty() ? emsg : DStringA("Bitcoin Core RPC returned an error");
        DJson::FreeValue(&root);
        return false;
    }
    DJson::FreeValue(&root);
    respJsonOut = respBody;
    return true;
}

static DJsonValue* _UnwrapRpcResult(DJsonValue& root, DStringA* errOut)
{
    if (DJson::Get_type(&root) != DJSON_TYPE_JSON) return NULL;
    DJsonValue* errV = DJson::Find_object_value(&root, "error");
    if (errV && DJson::Get_type(errV) != DJSON_TYPE_NULL)
    {
        if (errOut)
        {
            DStringA m = _JsonGetStr(errV, "message");
            *errOut = !m.IsEmpty() ? m : DStringA("JSON-RPC returned an error");
        }
        return NULL;
    }
    return DJson::Find_object_value(&root, "result");
}

static DUInt64 _BtcDoubleToSats(DDouble btc)
{
    if (!(btc >= 0.0 && btc <= 21000000.0)) return 0ULL;
    return (DUInt64)(btc * 100000000.0 + 0.5);
}
}  // namespace

DBtcBackendConfig::DBtcBackendConfig() : allowSelfSigned(false), timeoutMs(0) {}

DBtcBackendConfig::DBtcBackendConfig(const DBtcBackendConfig& other)
    : endpointUrl(other.endpointUrl),
      proxyUrl(other.proxyUrl.GetStr(), other.proxyUrl.GetDataLength()),
      rpcUser(other.rpcUser.GetStr(), other.rpcUser.GetDataLength()),
      rpcPass(other.rpcPass.GetStr(), other.rpcPass.GetDataLength()),
      allowSelfSigned(other.allowSelfSigned),
      timeoutMs(other.timeoutMs)
{
}

DBtcBackendConfig& DBtcBackendConfig::operator=(const DBtcBackendConfig& other)
{
    if (this != &other)
    {
        endpointUrl = other.endpointUrl;
        proxyUrl.Zero();
        proxyUrl = DStringA(other.proxyUrl.GetStr(), other.proxyUrl.GetDataLength());
        rpcUser.Zero();
        rpcUser = DStringA(other.rpcUser.GetStr(), other.rpcUser.GetDataLength());
        rpcPass.Zero();
        rpcPass = DStringA(other.rpcPass.GetStr(), other.rpcPass.GetDataLength());
        allowSelfSigned = other.allowSelfSigned;
        timeoutMs = other.timeoutMs;
    }
    return *this;
}

DBtcBackendConfig::~DBtcBackendConfig()
{
    proxyUrl.Zero();
    rpcUser.Zero();
    rpcPass.Zero();
}

DBtcScannedUtxo::DBtcScannedUtxo() : queryIndex(-1), blockHeight(0), confirmed(false) {}

DBtcHistoryEntry::DBtcHistoryEntry() : height(0), blockTime(0), netDeltaSats(0), queryIndex(-1) {}

DBtcBalanceTimelinePoint::DBtcBalanceTimelinePoint() : timestamp(0), blockHeight(0), deltaSats(0), balanceSats(0) {}

DBtcBackendTestInfo::DBtcBackendTestInfo() : ok(false), kind(DBTC_BACKEND_ESPLORA), tipHeight(0), pruned(false) {}

DBtcBackendKind DBtcBackend::DetectKind(DCStr endpointUrl)
{
    if (!endpointUrl || !endpointUrl[0]) return DBTC_BACKEND_ESPLORA;
    DStringA s(endpointUrl);
    s.Trim();
    DCStr p = s.GetStr();
    if (DWeb3ProxyDetail::IsPrefixCi(p, "ssl://", 6) || DWeb3ProxyDetail::IsPrefixCi(p, "electrum+ssl://", 15) ||
        DWeb3ProxyDetail::IsPrefixCi(p, "electrums://", 12))
        return DBTC_BACKEND_ELECTRUM_TLS;
    if (DWeb3ProxyDetail::IsPrefixCi(p, "tcp://", 6) || DWeb3ProxyDetail::IsPrefixCi(p, "electrum://", 11))
        return DBTC_BACKEND_ELECTRUM_TCP;
    if (DWeb3ProxyDetail::IsPrefixCi(p, "bitcoincore://", 14) || DWeb3ProxyDetail::IsPrefixCi(p, "core://", 7) ||
        DWeb3ProxyDetail::IsPrefixCi(p, "core+https://", 13))
        return DBTC_BACKEND_BITCOIN_CORE_RPC;
    return DBTC_BACKEND_ESPLORA;
}

DCStr DBtcBackend::KindToName(DBtcBackendKind kind)
{
    switch (kind)
    {
        case DBTC_BACKEND_ELECTRUM_TLS:
            return "electrum-tls";
        case DBTC_BACKEND_ELECTRUM_TCP:
            return "electrum-tcp";
        case DBTC_BACKEND_BITCOIN_CORE_RPC:
            return "bitcoincore-rpc";
        default:
            return "esplora";
    }
}

DBool DBtcBackend::ParseElectrumEndpoint(DCStr url, DStringA& hostOut, DUInt16& portOut, DBool& useTlsOut,
                                         DStringA* errOut)
{
    hostOut.Empty();
    portOut = 50002U;
    useTlsOut = true;
    if (!url || !url[0])
    {
        if (errOut) *errOut = "Electrum server URL is empty";
        return false;
    }
    DStringA s(url);
    s.Trim();
    DCStr p = s.GetStr();
    DInt32 skip = 0;
    if (DWeb3ProxyDetail::IsPrefixCi(p, "ssl://", 6))
    {
        useTlsOut = true;
        skip = 6;
    }
    else if (DWeb3ProxyDetail::IsPrefixCi(p, "electrum+ssl://", 15))
    {
        useTlsOut = true;
        skip = 15;
    }
    else if (DWeb3ProxyDetail::IsPrefixCi(p, "electrums://", 12))
    {
        useTlsOut = true;
        skip = 12;
    }
    else if (DWeb3ProxyDetail::IsPrefixCi(p, "tcp://", 6))
    {
        useTlsOut = false;
        skip = 6;
    }
    else if (DWeb3ProxyDetail::IsPrefixCi(p, "electrum://", 11))
    {
        useTlsOut = false;
        skip = 11;
    }
    else
    {
        if (errOut) *errOut = "Electrum URL must start with ssl:// or tcp://";
        return false;
    }

    DStringA rest(p + skip, s.GetDataLength() - skip);
    while (!rest.IsEmpty() && rest.GetStr()[rest.GetDataLength() - 1] == '/')
        rest = DStringA(rest.GetStr(), rest.GetDataLength() - 1);

    const DUInt16 defPort = useTlsOut ? 50002U : 50001U;
    if (!_ParseHostPort(rest, defPort, hostOut, portOut))
    {
        if (errOut) *errOut = "Invalid Electrum host or port format";
        return false;
    }
    return true;
}

DBool DBtcBackend::ParseCoreRpcEndpoint(DCStr url, DStringA& httpUrlOut, DStringA& userOut, DStringA& passOut,
                                        DStringA* errOut)
{
    httpUrlOut.Empty();
    userOut.Empty();
    passOut.Empty();
    if (!url || !url[0])
    {
        if (errOut) *errOut = "Bitcoin Core RPC URL is empty";
        return false;
    }
    DStringA s(url);
    s.Trim();
    DCStr p = s.GetStr();
    DStringA scheme = "http://";
    DInt32 skip = 0;
    if (DWeb3ProxyDetail::IsPrefixCi(p, "bitcoincore://", 14))
    {
        skip = 14;
    }
    else if (DWeb3ProxyDetail::IsPrefixCi(p, "core://", 7))
    {
        skip = 7;
    }
    else if (DWeb3ProxyDetail::IsPrefixCi(p, "core+https://", 13))
    {
        scheme = "https://";
        skip = 13;
    }
    else if (DWeb3ProxyDetail::IsPrefixCi(p, "https://", 8))
    {
        scheme = "https://";
        skip = 8;
    }
    else if (DWeb3ProxyDetail::IsPrefixCi(p, "http://", 7))
    {
        skip = 7;
    }
    else
    {
        if (errOut) *errOut = "Bitcoin Core RPC URL must start with bitcoincore://, http://, or https://";
        return false;
    }

    DStringA rest(p + skip, s.GetDataLength() - skip);
    s.Zero();
    DStringA authPart;
    DStringA pathPart;
    const DInt32 slashPos = rest.Find('/');
    DStringA authority = (slashPos >= 0) ? DStringA(rest.GetStr(), slashPos) : rest;
    if (slashPos >= 0) pathPart = DStringA(rest.GetStr() + slashPos, rest.GetDataLength() - slashPos);
    rest.Zero();

    // 使用最后一个 '@' 拆分 user:pass@host:port, 防止密码含 '@' 或 user@evil.com@127.0.0.1 欺骗
    DInt32 atPos = -1;
    for (DInt32 i = authority.GetDataLength() - 1; i >= 0; --i)
    {
        if (authority.GetStr()[i] == '@')
        {
            atPos = i;
            break;
        }
    }
    DStringA hostPort = authority;
    if (atPos >= 0)
    {
        authPart = DStringA(authority.GetStr(), atPos);
        hostPort = DStringA(authority.GetStr() + atPos + 1, authority.GetDataLength() - atPos - 1);
        const DInt32 cpos = authPart.Find(':');
        if (cpos >= 0)
        {
            userOut = DStringA(authPart.GetStr(), cpos);
            passOut = DStringA(authPart.GetStr() + cpos + 1, authPart.GetDataLength() - cpos - 1);
        }
        else
        {
            userOut = authPart;
        }
        authPart.Zero();
    }
    authority.Zero();

    DStringA host;
    DUInt16 port = 8332U;
    if (!_ParseHostPort(hostPort, 8332U, host, port))
    {
        userOut.Zero();
        passOut.Zero();
        if (errOut) *errOut = "Invalid Bitcoin Core RPC host or port format";
        return false;
    }
    // 明文 HTTP Core RPC 仅允许回环地址 (127.x / localhost / ::1) 或合法 .onion 主机 (经 Tor 端到端加密)
    if (scheme == "http://")
    {
        DBool isOnion = false;
        const DInt32 hl = host.GetDataLength();
        if (hl > 6 && DStdLib::stricmp(host.GetStr() + hl - 6, ".onion") == 0 && host.GetStr()[0] != '.')
        {
            isOnion = true;
            for (DInt32 i = 0; i < hl - 6; ++i)
            {
                const char c = host.GetStr()[i];
                const DBool okC =
                    (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.';
                if (!okC || (c == '.' && i > 0 && host.GetStr()[i - 1] == '.'))
                {
                    isOnion = false;
                    break;
                }
            }
        }
        if (!DWeb3ProxyDetail::IsLoopbackHost(host) && !isOnion)
        {
            userOut.Zero();
            passOut.Zero();
            if (errOut)
                *errOut =
                    "Plaintext Bitcoin Core RPC is only allowed for localhost or .onion nodes; use https:// or core+https:// for public endpoints";
            return false;
        }
    }
    httpUrlOut = scheme;
    if (host.Find(':') >= 0)
    {
        httpUrlOut.Append("[");
        httpUrlOut.Append(host);
        httpUrlOut.Append("]");
    }
    else
    {
        httpUrlOut.Append(host);
    }
    httpUrlOut.Append(":");
    httpUrlOut.Append((DInt32)port);
    httpUrlOut.Append(pathPart.IsEmpty() ? "/" : pathPart.GetStr());
    return true;
}

DBool DBtcBackend::TestConnection(const DBtcBackendConfig& cfg, DBtcBackendTestInfo& outInfo)
{
    outInfo = DBtcBackendTestInfo();
    outInfo.kind = DetectKind(cfg.endpointUrl.GetStr());

    if (outInfo.kind == DBTC_BACKEND_ELECTRUM_TLS || outInfo.kind == DBTC_BACKEND_ELECTRUM_TCP)
    {
        DTCPClient cli;
        DStringA host;
        DUInt16 port = 0;
        DBool useTls = true;
        if (!_OpenElectrumSession(cfg, cli, host, port, useTls, outInfo.message)) return false;

        DBuffer rx;
        DStringA resp1, resp2;
        if (!_ElectrumRpcRoundtrip(
                cli, rx,
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server.version\",\"params\":[\"BTCWitWallet\",\"1.4\"]}",
                cfg, "server.version", resp1, outInfo.message))
            return false;

        DJsonValue r1;
        if (DJson::Parse(&r1, resp1.GetStr()) == DJSON_PARSE_OK)
        {
            DJsonValue* res = _UnwrapRpcResult(r1, &outInfo.message);
            if (res && DJson::Get_type(res) == DJSON_TYPE_ARRAY && DJson::Get_array_size(res) >= 1)
            {
                DJsonValue* s0 = DJson::Get_array_element(res, 0);
                if (s0 && DJson::Get_type(s0) == DJSON_TYPE_STRING)
                    outInfo.serverBanner = DStringA(DJson::Get_string(s0), (DInt32)DJson::Get_string_length(s0));
            }
            DJson::FreeValue(&r1);
        }

        if (_ElectrumRpcRoundtrip(
                cli, rx, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"blockchain.headers.subscribe\",\"params\":[]}",
                cfg, "blockchain.headers.subscribe", resp2, outInfo.message))
        {
            DJsonValue r2;
            if (DJson::Parse(&r2, resp2.GetStr()) == DJSON_PARSE_OK)
            {
                DJsonValue* res = _UnwrapRpcResult(r2, NULL);
                if (res && DJson::Get_type(res) == DJSON_TYPE_JSON)
                    _JsonToU64(DJson::Find_object_value(res, "height"), outInfo.tipHeight);
                DJson::FreeValue(&r2);
            }
        }
        outInfo.ok = true;
        outInfo.message = "Connected to Electrum server";
        return true;
    }

    if (outInfo.kind == DBTC_BACKEND_BITCOIN_CORE_RPC)
    {
        DStringA resp;
        if (!_CoreJsonRpcCall(cfg, "getblockchaininfo", "[]", resp, outInfo.message)) return false;
        DUInt64 blocks = 0, headers = 0;
        if (!ParseCoreBlockchainInfoResult(resp.GetStr(), outInfo.chainName, blocks, headers, outInfo.pruned))
        {
            outInfo.message = "Failed to parse Bitcoin Core getblockchaininfo response";
            return false;
        }
        outInfo.tipHeight = blocks;
        outInfo.serverBanner = "Bitcoin Core JSON-RPC";
        outInfo.ok = true;
        outInfo.message = "Connected to Bitcoin Core node";
        return true;
    }

    // Esplora / Mempool REST: GET /blocks/tip/height
    DStringA tipUrl = cfg.endpointUrl;
    while (tipUrl.GetDataLength() > 0 && tipUrl.GetStr()[tipUrl.GetDataLength() - 1] == '/')
        tipUrl = DStringA(tipUrl.GetStr(), tipUrl.GetDataLength() - 1);
    tipUrl.Append("/blocks/tip/height");
    DHttpResponse resp;
    const DUInt32 timeoutMs = (cfg.timeoutMs > 0) ? cfg.timeoutMs : kBackendDefaultTimeoutMs;
    DStringA httpErr;
    const DBool reqOk = _RunBackendBlocking(
        [&](DEventLoop* loop) -> DBool
        {
            DHttpClient http(loop);
            http.SetMaxRedirects(0);
            if (!DWeb3ApplyProxy(http, cfg.proxyUrl.GetStr(), tipUrl.GetStr(), &httpErr)) return false;
            return http.CoGet(tipUrl.GetStr(), resp, timeoutMs);
        });
    if (!reqOk || resp.status < 200 || resp.status >= 300 || resp.body.GetSize() == 0)
    {
        outInfo.message = !httpErr.IsEmpty() ? httpErr : DStringA("Failed to connect to Esplora node");
        return false;
    }
    DStringA bodyTxt((DCStr)resp.body.GetBuf(), (DInt32)resp.body.GetSize());
    bodyTxt.Trim();
    DUInt64 tip = 0;
    for (DInt32 i = 0; i < bodyTxt.GetDataLength(); ++i)
    {
        char c = bodyTxt.GetStr()[i];
        if (c < '0' || c > '9')
        {
            outInfo.message = "Esplora returned invalid block height";
            return false;
        }
        tip = tip * 10ULL + (DUInt64)(c - '0');
    }
    outInfo.tipHeight = tip;
    outInfo.serverBanner = "Esplora / Mempool REST";
    outInfo.ok = true;
    outInfo.message = "Connected to Esplora node";
    return true;
}

DBool DBtcBackend::ElectrumBatchScan(const DBtcBackendConfig& cfg, const DStringA* scriptHashes, DInt32 count,
                                     DBtcAddressStats* statsOut, DBtcScannedUtxo* utxosOut, DInt32 maxUtxos,
                                     DInt32& utxoCountOut, DBtcHistoryEntry* histOut, DInt32 maxHist,
                                     DInt32& histCountOut, DStringA& errOut)
{
    utxoCountOut = 0;
    histCountOut = 0;
    if (!scriptHashes || count <= 0 || count > 128)
    {
        errOut = "Invalid Electrum ScriptHash scan count (1..128)";
        return false;
    }

    DTCPClient cli;
    DStringA host;
    DUInt16 port = 0;
    DBool useTls = true;
    if (!_OpenElectrumSession(cfg, cli, host, port, useTls, errOut)) return false;

    DBuffer rx;
    DStringA verResp;
    if (!_ElectrumRpcRoundtrip(
            cli, rx,
            "{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"server.version\",\"params\":[\"BTCWitWallet\",\"1.4\"]}", cfg,
            "server.version", verResp, errOut))
        return false;

    // 构造单次 JSON-RPC Batch: 每个 scripthash 发出 3 条请求 (id = i*3+1 balance, +2 listunspent, +3 get_history)
    DStringA batch("[");
    for (DInt32 i = 0; i < count; ++i)
    {
        if (i > 0) batch.Append(",");
        DStringA esc = _JsonEscape(scriptHashes[i].GetStr());
        DChar buf[1024];
        const DInt32 n = DStdLib::snprintf(
            buf, (DInt32)sizeof(buf),
            "{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"blockchain.scripthash.get_balance\",\"params\":[\"%s\"]},"
            "{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"blockchain.scripthash.listunspent\",\"params\":[\"%s\"]},"
            "{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"blockchain.scripthash.get_history\",\"params\":[\"%s\"]}",
            i * 3 + 1, esc.GetStr(), i * 3 + 2, esc.GetStr(), i * 3 + 3, esc.GetStr());
        if (n <= 0 || n >= (DInt32)sizeof(buf))
        {
            errOut = "Electrum batch scan request exceeded buffer limit";
            return false;
        }
        batch.Append(buf);
    }
    batch.Append("]");

    DStringA batchResp;
    if (!_ElectrumRpcRoundtrip(cli, rx, batch, cfg, "batch_scripthash_scan", batchResp, errOut)) return false;

    DJsonValue root;
    if (DJson::Parse(&root, batchResp.GetStr()) != DJSON_PARSE_OK || DJson::Get_type(&root) != DJSON_TYPE_ARRAY)
    {
        DJson::FreeValue(&root);
        errOut = "Electrum batch scan returned non-array JSON";
        return false;
    }

    if (statsOut)
    {
        for (DInt32 i = 0; i < count; ++i)
            statsOut[i] = DBtcAddressStats();
    }

    const DSizeT arrLen = DJson::Get_array_size(&root);
    for (DSizeT k = 0; k < arrLen; ++k)
    {
        DJsonValue* item = DJson::Get_array_element(&root, k);
        if (!item || DJson::Get_type(item) != DJSON_TYPE_JSON) continue;
        DUInt64 rid = 0;
        if (!_JsonToU64(DJson::Find_object_value(item, "id"), rid) || rid == 0) continue;
        const DInt32 idx = (DInt32)((rid - 1ULL) / 3ULL);
        const DInt32 kind = (DInt32)((rid - 1ULL) % 3ULL);
        if (idx < 0 || idx >= count) continue;

        DJsonValue* res = DJson::Find_object_value(item, "result");
        if (!res) continue;

        if (kind == 0 && statsOut && DJson::Get_type(res) == DJSON_TYPE_JSON)
        {
            DUInt64 conf = 0;
            DInt64 unconf = 0;
            _JsonToU64(DJson::Find_object_value(res, "confirmed"), conf);
            _JsonToI64(DJson::Find_object_value(res, "unconfirmed"), unconf);
            statsOut[idx].confirmedSats = conf;
            statsOut[idx].mempoolDeltaSats = unconf;
            const DInt64 tot = (DInt64)conf + unconf;
            statsOut[idx].totalSats = (tot > 0) ? (DUInt64)tot : 0ULL;
        }
        else if (kind == 1 && utxosOut && DJson::Get_type(res) == DJSON_TYPE_ARRAY)
        {
            const DSizeT nu = DJson::Get_array_size(res);
            for (DSizeT u = 0; u < nu && utxoCountOut < maxUtxos; ++u)
            {
                DJsonValue* uo = DJson::Get_array_element(res, u);
                if (!uo || DJson::Get_type(uo) != DJSON_TYPE_JSON) continue;
                DStringA txh = _JsonGetStr(uo, "tx_hash");
                DUInt64 vout = 0, val = 0;
                DInt64 h = 0;
                if (txh.GetDataLength() != 64 || !_JsonToU64(DJson::Find_object_value(uo, "tx_pos"), vout) ||
                    !_JsonToU64(DJson::Find_object_value(uo, "value"), val))
                    continue;
                _JsonToI64(DJson::Find_object_value(uo, "height"), h);
                DBtcScannedUtxo su;
                if (!DBtcTx::TxidFromHex(txh.GetStr(), su.utxo.txid)) continue;
                su.utxo.vout = (DUInt32)vout;
                su.utxo.valueSats = val;
                su.queryIndex = idx;
                su.confirmed = (h > 0);
                su.blockHeight = (h > 0) ? (DUInt64)h : 0ULL;
                utxosOut[utxoCountOut++] = su;
            }
        }
        else if (kind == 2 && DJson::Get_type(res) == DJSON_TYPE_ARRAY)
        {
            const DSizeT nh = DJson::Get_array_size(res);
            if (statsOut) statsOut[idx].txCount = (DUInt32)nh;
            if (histOut)
            {
                for (DSizeT j = 0; j < nh && histCountOut < maxHist; ++j)
                {
                    DJsonValue* ho = DJson::Get_array_element(res, j);
                    if (!ho || DJson::Get_type(ho) != DJSON_TYPE_JSON) continue;
                    DStringA txh = _JsonGetStr(ho, "tx_hash");
                    if (txh.GetDataLength() != 64) continue;
                    DInt64 h = 0;
                    _JsonToI64(DJson::Find_object_value(ho, "height"), h);
                    histOut[histCountOut].txidHex = txh;
                    histOut[histCountOut].height = h;
                    histOut[histCountOut].queryIndex = idx;
                    ++histCountOut;
                }
            }
        }
    }
    DJson::FreeValue(&root);
    return true;
}

DBool DBtcBackend::ElectrumEstimateFees(const DBtcBackendConfig& cfg, DUInt64& fastSatVb, DUInt64& halfHourSatVb,
                                        DUInt64& hourSatVb, DStringA& errOut)
{
    fastSatVb = 10ULL;
    halfHourSatVb = 5ULL;
    hourSatVb = 2ULL;

    DTCPClient cli;
    DStringA host;
    DUInt16 port = 0;
    DBool useTls = true;
    if (!_OpenElectrumSession(cfg, cli, host, port, useTls, errOut)) return false;

    DBuffer rx;
    DStringA vresp, fresp;
    if (!_ElectrumRpcRoundtrip(
            cli, rx,
            "{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"server.version\",\"params\":[\"BTCWitWallet\",\"1.4\"]}", cfg,
            "server.version", vresp, errOut))
        return false;

    const DCStr req =
        "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"blockchain.estimatefee\",\"params\":[1]},"
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"blockchain.estimatefee\",\"params\":[3]},"
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"blockchain.estimatefee\",\"params\":[6]}]";
    if (!_ElectrumRpcRoundtrip(cli, rx, req, cfg, "blockchain.estimatefee", fresp, errOut)) return false;

    DJsonValue root;
    if (DJson::Parse(&root, fresp.GetStr()) != DJSON_PARSE_OK || DJson::Get_type(&root) != DJSON_TYPE_ARRAY)
    {
        DJson::FreeValue(&root);
        errOut = "Electrum fee estimate returned invalid JSON";
        return false;
    }
    const DSizeT n = DJson::Get_array_size(&root);
    for (DSizeT i = 0; i < n; ++i)
    {
        DJsonValue* it = DJson::Get_array_element(&root, i);
        DUInt64 id = 0;
        if (!it || !_JsonToU64(DJson::Find_object_value(it, "id"), id)) continue;
        DJsonValue* rv = DJson::Find_object_value(it, "result");
        if (!rv || DJson::Get_type(rv) != DJSON_TYPE_NUMBER) continue;
        const DUInt64 satVb = BtcPerKbToSatVb(DJson::Get_number(rv));
        if (satVb > 0)
        {
            if (id == 1ULL) fastSatVb = satVb;
            if (id == 2ULL) halfHourSatVb = satVb;
            if (id == 3ULL) hourSatVb = satVb;
        }
    }
    DJson::FreeValue(&root);
    return true;
}

DBool DBtcBackend::ElectrumGetRawTx(const DBtcBackendConfig& cfg, DCStr txidHex, DStringA& rawHexOut, DStringA& errOut)
{
    rawHexOut.Empty();
    if (!txidHex || DStdLib::strlen(txidHex) != 64)
    {
        errOut = "Invalid txid";
        return false;
    }
    DTCPClient cli;
    DStringA host;
    DUInt16 port = 0;
    DBool useTls = true;
    if (!_OpenElectrumSession(cfg, cli, host, port, useTls, errOut)) return false;

    DBuffer rx;
    DStringA vresp, rresp;
    if (!_ElectrumRpcRoundtrip(
            cli, rx,
            "{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"server.version\",\"params\":[\"BTCWitWallet\",\"1.4\"]}", cfg,
            "server.version", vresp, errOut))
        return false;

    DStringA req("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"blockchain.transaction.get\",\"params\":[\"");
    req.Append(_JsonEscape(txidHex));
    req.Append("\",false]}");
    if (!_ElectrumRpcRoundtrip(cli, rx, req, cfg, "blockchain.transaction.get", rresp, errOut)) return false;

    DJsonValue root;
    if (DJson::Parse(&root, rresp.GetStr()) != DJSON_PARSE_OK)
    {
        errOut = "Failed to parse Electrum raw transaction response";
        return false;
    }
    DJsonValue* res = _UnwrapRpcResult(root, &errOut);
    if (!res || DJson::Get_type(res) != DJSON_TYPE_STRING)
    {
        DJson::FreeValue(&root);
        if (errOut.IsEmpty()) errOut = "Raw transaction hex not found";
        return false;
    }
    rawHexOut = DStringA(DJson::Get_string(res), (DInt32)DJson::Get_string_length(res));
    DJson::FreeValue(&root);
    return !rawHexOut.IsEmpty();
}

DBool DBtcBackend::ElectrumGetMerkle(const DBtcBackendConfig& cfg, DCStr txidHex, DUInt64 blockHeight,
                                     DBtcMerkleProofData& proofOut, DStringA& errOut)
{
    proofOut = DBtcMerkleProofData();
    if (!txidHex || DStdLib::strlen(txidHex) != 64 || blockHeight == 0ULL)
    {
        errOut = "Querying Electrum Merkle proof requires valid txid and block height";
        return false;
    }
    DTCPClient cli;
    DStringA host;
    DUInt16 port = 0;
    DBool useTls = true;
    if (!_OpenElectrumSession(cfg, cli, host, port, useTls, errOut)) return false;

    DBuffer rx;
    DStringA vresp, mresp;
    if (!_ElectrumRpcRoundtrip(
            cli, rx,
            "{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"server.version\",\"params\":[\"BTCWitWallet\",\"1.4\"]}", cfg,
            "server.version", vresp, errOut))
        return false;

    DChar req[256];
    DStdLib::snprintf(
        req, (DInt32)sizeof(req),
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"blockchain.transaction.get_merkle\",\"params\":[\"%s\",%llu]}",
        _JsonEscape(txidHex).GetStr(), (unsigned long long)blockHeight);
    if (!_ElectrumRpcRoundtrip(cli, rx, req, cfg, "blockchain.transaction.get_merkle", mresp, errOut)) return false;
    if (!ParseElectrumMerkleResult(mresp.GetStr(), blockHeight, proofOut))
    {
        errOut = "Failed to parse Electrum Merkle proof";
        return false;
    }
    return true;
}

DBool DBtcBackend::ElectrumBroadcast(const DBtcBackendConfig& cfg, DCStr rawTxHex, DStringA& txidOut, DStringA& errOut)
{
    txidOut.Empty();
    if (!rawTxHex || !rawTxHex[0])
    {
        errOut = "Raw transaction hex is empty";
        return false;
    }
    DTCPClient cli;
    DStringA host;
    DUInt16 port = 0;
    DBool useTls = true;
    if (!_OpenElectrumSession(cfg, cli, host, port, useTls, errOut)) return false;

    DBuffer rx;
    DStringA vresp, bresp;
    if (!_ElectrumRpcRoundtrip(
            cli, rx,
            "{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"server.version\",\"params\":[\"BTCWitWallet\",\"1.4\"]}", cfg,
            "server.version", vresp, errOut))
        return false;

    DStringA req("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"blockchain.transaction.broadcast\",\"params\":[\"");
    req.Append(_JsonEscape(rawTxHex));
    req.Append("\"]}");
    if (!_ElectrumRpcRoundtrip(cli, rx, req, cfg, "blockchain.transaction.broadcast", bresp, errOut)) return false;

    DJsonValue root;
    if (DJson::Parse(&root, bresp.GetStr()) != DJSON_PARSE_OK)
    {
        errOut = "Failed to parse Electrum broadcast response";
        return false;
    }
    DJsonValue* res = _UnwrapRpcResult(root, &errOut);
    if (!res || DJson::Get_type(res) != DJSON_TYPE_STRING)
    {
        DJson::FreeValue(&root);
        if (errOut.IsEmpty()) errOut = "Electrum broadcast did not return txid";
        return false;
    }
    txidOut = DStringA(DJson::Get_string(res), (DInt32)DJson::Get_string_length(res));
    DJson::FreeValue(&root);
    return txidOut.GetDataLength() == 64;
}

DBool DBtcBackend::CoreEstimateFees(const DBtcBackendConfig& cfg, DUInt64& fastSatVb, DUInt64& halfHourSatVb,
                                    DUInt64& hourSatVb, DStringA& errOut)
{
    fastSatVb = 10ULL;
    halfHourSatVb = 5ULL;
    hourSatVb = 2ULL;

    const DInt32 targets[3] = { 1, 3, 6 };
    DUInt64* outs[3] = { &fastSatVb, &halfHourSatVb, &hourSatVb };
    DBool anyOk = false;
    for (DInt32 i = 0; i < 3; ++i)
    {
        DChar params[32];
        DStdLib::snprintf(params, (DInt32)sizeof(params), "[%d]", targets[i]);
        DStringA resp;
        if (!_CoreJsonRpcCall(cfg, "estimatesmartfee", params, resp, errOut)) continue;
        DJsonValue root;
        if (DJson::Parse(&root, resp.GetStr()) == DJSON_PARSE_OK)
        {
            DJsonValue* res = _UnwrapRpcResult(root, NULL);
            if (res && DJson::Get_type(res) == DJSON_TYPE_JSON)
            {
                DJsonValue* fr = DJson::Find_object_value(res, "feerate");
                if (fr && DJson::Get_type(fr) == DJSON_TYPE_NUMBER)
                {
                    const DUInt64 sv = BtcPerKbToSatVb(DJson::Get_number(fr));
                    if (sv > 0)
                    {
                        *outs[i] = sv;
                        anyOk = true;
                    }
                }
            }
            DJson::FreeValue(&root);
        }
    }
    return anyOk;
}

DBool DBtcBackend::CoreScanTxOutSet(const DBtcBackendConfig& cfg, const DStringA* scanObjects, DInt32 count,
                                    DBtcScannedUtxo* utxosOut, DInt32 maxUtxos, DInt32& utxoCountOut,
                                    DUInt64& totalSatsOut, DStringA& errOut)
{
    utxoCountOut = 0;
    totalSatsOut = 0ULL;
    if (!scanObjects || count <= 0 || count > 128)
    {
        errOut = "Invalid scantxoutset descriptor count";
        return false;
    }
    DStringA params("[\"start\",[");
    for (DInt32 i = 0; i < count; ++i)
    {
        if (i > 0) params.Append(",");
        params.Append("\"");
        params.Append(_JsonEscape(scanObjects[i].GetStr()));
        params.Append("\"");
    }
    params.Append("]]");
    DStringA resp;
    if (!_CoreJsonRpcCall(cfg, "scantxoutset", params.GetStr(), resp, errOut)) return false;
    if (!ParseCoreScanTxOutSetResult(resp.GetStr(), utxosOut, maxUtxos, utxoCountOut, totalSatsOut))
    {
        errOut = "Failed to parse Bitcoin Core scantxoutset result";
        return false;
    }
    return true;
}

DBool DBtcBackend::CoreTestMempoolAccept(const DBtcBackendConfig& cfg, DCStr rawTxHex, DBool& allowedOut,
                                         DStringA& rejectReasonOut, DStringA& errOut)
{
    allowedOut = false;
    rejectReasonOut.Empty();
    DStringA params("[[\"");
    params.Append(_JsonEscape(rawTxHex));
    params.Append("\"]]");
    DStringA resp;
    if (!_CoreJsonRpcCall(cfg, "testmempoolaccept", params.GetStr(), resp, errOut)) return false;
    if (!ParseCoreMempoolAcceptResult(resp.GetStr(), allowedOut, rejectReasonOut))
    {
        errOut = "Failed to parse testmempoolaccept response";
        return false;
    }
    return true;
}

DBool DBtcBackend::CoreSendRawTx(const DBtcBackendConfig& cfg, DCStr rawTxHex, DStringA& txidOut, DStringA& errOut)
{
    txidOut.Empty();
    DStringA params("[\"");
    params.Append(_JsonEscape(rawTxHex));
    params.Append("\"]");
    DStringA resp;
    if (!_CoreJsonRpcCall(cfg, "sendrawtransaction", params.GetStr(), resp, errOut)) return false;
    DJsonValue root;
    if (DJson::Parse(&root, resp.GetStr()) != DJSON_PARSE_OK)
    {
        errOut = "Failed to parse sendrawtransaction response";
        return false;
    }
    DJsonValue* res = _UnwrapRpcResult(root, &errOut);
    if (!res || DJson::Get_type(res) != DJSON_TYPE_STRING)
    {
        DJson::FreeValue(&root);
        return false;
    }
    txidOut = DStringA(DJson::Get_string(res), (DInt32)DJson::Get_string_length(res));
    DJson::FreeValue(&root);
    return txidOut.GetDataLength() == 64;
}

DBool DBtcBackend::CoreGetRawTx(const DBtcBackendConfig& cfg, DCStr txidHex, DStringA& rawHexOut, DStringA& errOut)
{
    rawHexOut.Empty();
    DStringA params("[\"");
    params.Append(_JsonEscape(txidHex));
    params.Append("\",false]");
    DStringA resp;
    if (!_CoreJsonRpcCall(cfg, "getrawtransaction", params.GetStr(), resp, errOut)) return false;
    DJsonValue root;
    if (DJson::Parse(&root, resp.GetStr()) != DJSON_PARSE_OK) return false;
    DJsonValue* res = _UnwrapRpcResult(root, &errOut);
    if (!res || DJson::Get_type(res) != DJSON_TYPE_STRING)
    {
        DJson::FreeValue(&root);
        return false;
    }
    rawHexOut = DStringA(DJson::Get_string(res), (DInt32)DJson::Get_string_length(res));
    DJson::FreeValue(&root);
    return !rawHexOut.IsEmpty();
}

// ============================================================================
// 纯离线 JSON 解析器
// ============================================================================

DBool DBtcBackend::ParseElectrumBalanceResult(DCStr json, DUInt64& confirmedSats, DInt64& unconfirmedSats)
{
    confirmedSats = 0;
    unconfirmedSats = 0;
    if (!json) return false;
    DJsonValue root;
    if (DJson::Parse(&root, json) != DJSON_PARSE_OK) return false;
    DJsonValue* res = _UnwrapRpcResult(root, NULL);
    if (!res) res = &root;
    if (DJson::Get_type(res) != DJSON_TYPE_JSON)
    {
        DJson::FreeValue(&root);
        return false;
    }
    const DBool ok1 = _JsonToU64(DJson::Find_object_value(res, "confirmed"), confirmedSats);
    _JsonToI64(DJson::Find_object_value(res, "unconfirmed"), unconfirmedSats);
    DJson::FreeValue(&root);
    return ok1;
}

DBool DBtcBackend::ParseElectrumUnspentResult(DCStr json, DInt32 queryIdx, DBtcScannedUtxo* out, DInt32 maxOut,
                                              DInt32& countOut)
{
    countOut = 0;
    if (!json) return false;
    DJsonValue root;
    if (DJson::Parse(&root, json) != DJSON_PARSE_OK) return false;
    DJsonValue* res = _UnwrapRpcResult(root, NULL);
    if (!res) res = &root;
    if (DJson::Get_type(res) != DJSON_TYPE_ARRAY)
    {
        DJson::FreeValue(&root);
        return false;
    }
    const DSizeT n = DJson::Get_array_size(res);
    for (DSizeT i = 0; i < n && countOut < maxOut; ++i)
    {
        DJsonValue* uo = DJson::Get_array_element(res, i);
        if (!uo || DJson::Get_type(uo) != DJSON_TYPE_JSON) continue;
        DStringA txh = _JsonGetStr(uo, "tx_hash");
        DUInt64 vout = 0, val = 0;
        DInt64 h = 0;
        if (txh.GetDataLength() != 64 || !_JsonToU64(DJson::Find_object_value(uo, "tx_pos"), vout) ||
            !_JsonToU64(DJson::Find_object_value(uo, "value"), val))
            continue;
        _JsonToI64(DJson::Find_object_value(uo, "height"), h);
        DBtcScannedUtxo su;
        if (!DBtcTx::TxidFromHex(txh.GetStr(), su.utxo.txid)) continue;
        su.utxo.vout = (DUInt32)vout;
        su.utxo.valueSats = val;
        su.queryIndex = queryIdx;
        su.confirmed = (h > 0);
        su.blockHeight = (h > 0) ? (DUInt64)h : 0ULL;
        if (out) out[countOut] = su;
        ++countOut;
    }
    DJson::FreeValue(&root);
    return true;
}

DBool DBtcBackend::ParseElectrumHistoryResult(DCStr json, DInt32 queryIdx, DBtcHistoryEntry* out, DInt32 maxOut,
                                              DInt32& countOut)
{
    countOut = 0;
    if (!json) return false;
    DJsonValue root;
    if (DJson::Parse(&root, json) != DJSON_PARSE_OK) return false;
    DJsonValue* res = _UnwrapRpcResult(root, NULL);
    if (!res) res = &root;
    if (DJson::Get_type(res) != DJSON_TYPE_ARRAY)
    {
        DJson::FreeValue(&root);
        return false;
    }
    const DSizeT n = DJson::Get_array_size(res);
    for (DSizeT i = 0; i < n && countOut < maxOut; ++i)
    {
        DJsonValue* ho = DJson::Get_array_element(res, i);
        if (!ho || DJson::Get_type(ho) != DJSON_TYPE_JSON) continue;
        DStringA txh = _JsonGetStr(ho, "tx_hash");
        if (txh.GetDataLength() != 64) continue;
        DInt64 h = 0;
        _JsonToI64(DJson::Find_object_value(ho, "height"), h);
        if (out)
        {
            out[countOut].txidHex = txh;
            out[countOut].height = h;
            out[countOut].queryIndex = queryIdx;
        }
        ++countOut;
    }
    DJson::FreeValue(&root);
    return true;
}

DBool DBtcBackend::ParseElectrumMerkleResult(DCStr json, DUInt64 blockHeight, DBtcMerkleProofData& out)
{
    out = DBtcMerkleProofData();
    if (!json) return false;
    DJsonValue root;
    if (DJson::Parse(&root, json) != DJSON_PARSE_OK) return false;
    DJsonValue* res = _UnwrapRpcResult(root, NULL);
    if (!res) res = &root;
    if (DJson::Get_type(res) != DJSON_TYPE_JSON)
    {
        DJson::FreeValue(&root);
        return false;
    }
    DUInt64 pos = 0, bh = blockHeight;
    _JsonToU64(DJson::Find_object_value(res, "block_height"), bh);
    if (!_JsonToU64(DJson::Find_object_value(res, "pos"), pos))
    {
        DJson::FreeValue(&root);
        return false;
    }
    DJsonValue* arr = DJson::Find_object_value(res, "merkle");
    if (!arr || DJson::Get_type(arr) != DJSON_TYPE_ARRAY)
    {
        DJson::FreeValue(&root);
        return false;
    }
    out.blockHeight = bh;
    out.posInBlock = (DUInt32)pos;
    const DSizeT n = DJson::Get_array_size(arr);
    for (DSizeT i = 0; i < n && out.siblingCount < DBTC_INSPECT_MAX_MERKLE_DEPTH; ++i)
    {
        DJsonValue* sv = DJson::Get_array_element(arr, i);
        if (sv && DJson::Get_type(sv) == DJSON_TYPE_STRING && DJson::Get_string_length(sv) == 64)
            out.siblings[out.siblingCount++] = DStringA(DJson::Get_string(sv), 64);
    }
    out.found = true;
    DJson::FreeValue(&root);
    return true;
}

DUInt64 DBtcBackend::BtcPerKbToSatVb(DDouble btcPerKb)
{
    if (!(btcPerKb > 0.0 && btcPerKb < 100.0)) return 0ULL;
    // 1 BTC/kB = 100,000,000 sats / 1000 vB = 100,000 sat/vB
    const DDouble sv = btcPerKb * 100000.0;
    const DUInt64 u = (DUInt64)(sv + 0.5);
    return (u > 0ULL) ? u : 1ULL;
}

DBool DBtcBackend::ParseCoreBlockchainInfoResult(DCStr json, DStringA& chainOut, DUInt64& blocksOut,
                                                 DUInt64& headersOut, DBool& prunedOut)
{
    chainOut.Empty();
    blocksOut = 0;
    headersOut = 0;
    prunedOut = false;
    if (!json) return false;
    DJsonValue root;
    if (DJson::Parse(&root, json) != DJSON_PARSE_OK) return false;
    DJsonValue* res = _UnwrapRpcResult(root, NULL);
    if (!res) res = &root;
    if (DJson::Get_type(res) != DJSON_TYPE_JSON)
    {
        DJson::FreeValue(&root);
        return false;
    }
    chainOut = _JsonGetStr(res, "chain");
    const DBool okB = _JsonToU64(DJson::Find_object_value(res, "blocks"), blocksOut);
    _JsonToU64(DJson::Find_object_value(res, "headers"), headersOut);
    DJsonValue* pv = DJson::Find_object_value(res, "pruned");
    if (pv && DJson::Get_type(pv) == DJSON_TYPE_TRUE) prunedOut = true;
    DJson::FreeValue(&root);
    return okB && !chainOut.IsEmpty();
}

DBool DBtcBackend::ParseCoreScanTxOutSetResult(DCStr json, DBtcScannedUtxo* out, DInt32 maxOut, DInt32& countOut,
                                               DUInt64& totalSatsOut)
{
    countOut = 0;
    totalSatsOut = 0ULL;
    if (!json) return false;
    DJsonValue root;
    if (DJson::Parse(&root, json) != DJSON_PARSE_OK) return false;
    DJsonValue* res = _UnwrapRpcResult(root, NULL);
    if (!res) res = &root;
    if (DJson::Get_type(res) != DJSON_TYPE_JSON)
    {
        DJson::FreeValue(&root);
        return false;
    }
    DJsonValue* arr = DJson::Find_object_value(res, "unspents");
    if (!arr || DJson::Get_type(arr) != DJSON_TYPE_ARRAY)
    {
        DJson::FreeValue(&root);
        return false;
    }
    const DSizeT n = DJson::Get_array_size(arr);
    for (DSizeT i = 0; i < n && countOut < maxOut; ++i)
    {
        DJsonValue* uo = DJson::Get_array_element(arr, i);
        if (!uo || DJson::Get_type(uo) != DJSON_TYPE_JSON) continue;
        DStringA txh = _JsonGetStr(uo, "txid");
        DUInt64 vout = 0, h = 0;
        DJsonValue* amtV = DJson::Find_object_value(uo, "amount");
        if (txh.GetDataLength() != 64 || !_JsonToU64(DJson::Find_object_value(uo, "vout"), vout) || !amtV ||
            DJson::Get_type(amtV) != DJSON_TYPE_NUMBER)
            continue;
        const DUInt64 sats = _BtcDoubleToSats(DJson::Get_number(amtV));
        if (sats == 0ULL) continue;
        _JsonToU64(DJson::Find_object_value(uo, "height"), h);
        DBtcScannedUtxo su;
        if (!DBtcTx::TxidFromHex(txh.GetStr(), su.utxo.txid)) continue;
        su.utxo.vout = (DUInt32)vout;
        su.utxo.valueSats = sats;
        su.confirmed = (h > 0);
        su.blockHeight = h;
        su.address = _JsonGetStr(uo, "desc");
        if (out) out[countOut] = su;
        ++countOut;
        totalSatsOut += sats;
    }
    DJson::FreeValue(&root);
    return true;
}

DBool DBtcBackend::ParseCoreMempoolAcceptResult(DCStr json, DBool& allowedOut, DStringA& rejectReasonOut)
{
    allowedOut = false;
    rejectReasonOut.Empty();
    if (!json) return false;
    DJsonValue root;
    if (DJson::Parse(&root, json) != DJSON_PARSE_OK) return false;
    DJsonValue* res = _UnwrapRpcResult(root, NULL);
    if (!res) res = &root;
    if (DJson::Get_type(res) != DJSON_TYPE_ARRAY || DJson::Get_array_size(res) < 1)
    {
        DJson::FreeValue(&root);
        return false;
    }
    DJsonValue* e0 = DJson::Get_array_element(res, 0);
    if (!e0 || DJson::Get_type(e0) != DJSON_TYPE_JSON)
    {
        DJson::FreeValue(&root);
        return false;
    }
    DJsonValue* av = DJson::Find_object_value(e0, "allowed");
    allowedOut = (av && DJson::Get_type(av) == DJSON_TYPE_TRUE);
    rejectReasonOut = _JsonGetStr(e0, "reject-reason");
    DJson::FreeValue(&root);
    return true;
}

DBtcScannedSlot::DBtcScannedSlot()
    : branch(0), index(0), confirmedSats(0), mempoolDeltaSats(0), totalSats(0), txCount(0), pubKeyExposed(false)
{
}

DBtcScannedHdUtxo::DBtcScannedHdUtxo()
    : branch(0), index(0), spendKind(DBTC_SPEND_P2WPKH), confirmed(false), blockHeight(0)
{
}

DBtcWalletScanResult::DBtcWalletScanResult()
    : ok(false),
      backendKind(DBTC_BACKEND_ESPLORA),
      totalConfirmedSats(0),
      totalMempoolDeltaSats(0),
      totalSats(0),
      nextUnusedReceiveIndex(0),
      nextUnusedChangeIndex(0),
      usedReceiveCount(0),
      usedChangeCount(0),
      slotCount(0),
      utxoCount(0),
      historyCount(0),
      balanceTimelineCount(0),
      fastFeeSatVb(10),
      halfHourFeeSatVb(5),
      hourFeeSatVb(2)
{
}

DVoid DBtcWalletScanResult::Reset()
{
    ok = false;
    backendKind = DBTC_BACKEND_ESPLORA;
    totalConfirmedSats = 0;
    totalMempoolDeltaSats = 0;
    totalSats = 0;
    nextUnusedReceiveIndex = 0;
    nextUnusedChangeIndex = 0;
    usedReceiveCount = 0;
    usedChangeCount = 0;
    for (DInt32 i = 0; i < slotCount && i < DBTC_SCAN_MAX_SLOTS; ++i)
        slots[i] = DBtcScannedSlot();
    slotCount = 0;
    for (DInt32 i = 0; i < utxoCount && i < DBTC_SCAN_MAX_UTXOS; ++i)
        utxos[i] = DBtcScannedHdUtxo();
    utxoCount = 0;
    for (DInt32 i = 0; i < historyCount && i < DBTC_SCAN_MAX_HISTORY; ++i)
        history[i] = DBtcHistoryEntry();
    historyCount = 0;
    for (DInt32 i = 0; i < balanceTimelineCount && i < DBTC_SCAN_MAX_HISTORY; ++i)
        balanceTimeline[i] = DBtcBalanceTimelinePoint();
    balanceTimelineCount = 0;
    fastFeeSatVb = 10;
    halfHourFeeSatVb = 5;
    hourFeeSatVb = 2;
    message.Empty();
}

namespace
{
static DBool _DeriveSlotCommon(const DBtcSingleDescriptor* sdesc, const DBtcMultisigPolicy* mpol, DUInt32 branch,
                               DUInt32 idx, DStringA& addrOut, DStringA& pathOut, DStringA& shOut,
                               DBtcInputSpendKind& kindOut)
{
    addrOut.Empty();
    pathOut.Empty();
    shOut.Empty();
    kindOut = DBTC_SPEND_P2WPKH;
    DByte spk[DBTC_MAX_SCRIPT_SIZE];
    DInt32 spkLen = 0;
    if (sdesc)
    {
        if (!DBtcDescriptor::DeriveAddress(*sdesc, branch, idx, addrOut, spk, &spkLen)) return false;
        kindOut = sdesc->spendKind;
        DChar pbuf[96];
        if (!sdesc->originPath.IsEmpty())
            DStdLib::snprintf(pbuf, (DInt32)sizeof(pbuf), "m/%s/%u/%u", sdesc->originPath.GetStr(), branch, idx);
        else
            DStdLib::snprintf(pbuf, (DInt32)sizeof(pbuf), "xpub/%u/%u", branch, idx);
        pathOut = pbuf;
        shOut = DBtcAddress::ElectrumScriptHash(spk, spkLen);
        return true;
    }
    if (mpol)
    {
        DBtcMultisigAddress ma;
        if (!DBtcMultisig::DeriveAddress(*mpol, branch, idx, ma)) return false;
        addrOut = ma.address;
        DChar pbuf[64];
        DStdLib::snprintf(pbuf, (DInt32)sizeof(pbuf), "wsh/%u/%u", branch, idx);
        pathOut = pbuf;
        shOut = DBtcAddress::ElectrumScriptHash(ma.scriptPubKey, 34);
        return true;
    }
    return false;
}

static DInt64 _AddI64Sat(DInt64 a, DInt64 b)
{
    static const DInt64 kI64Max = 0x7FFFFFFFFFFFFFFFLL;
    static const DInt64 kI64Min = (-0x7FFFFFFFFFFFFFFFLL - 1LL);
    if (b > 0 && a > kI64Max - b) return kI64Max;
    if (b < 0 && a < kI64Min - b) return kI64Min;
    return a + b;
}

static DVoid _AppendHistoryDedup(DBtcWalletScanResult& res, const DBtcHistoryEntry& h)
{
    if (res.historyCount >= DBTC_SCAN_MAX_HISTORY || h.txidHex.GetDataLength() != 64) return;
    for (DInt32 i = 0; i < res.historyCount; ++i)
    {
        if (res.history[i].txidHex == h.txidHex)
        {
            // 同一笔交易涉及钱包内多个地址 (如找零/合并输入) 时饱和累加净变化, 防止有符号溢出 UB
            res.history[i].netDeltaSats = _AddI64Sat(res.history[i].netDeltaSats, h.netDeltaSats);
            if (res.history[i].height <= 0 && h.height > 0) res.history[i].height = h.height;
            if (res.history[i].blockTime == 0ULL && h.blockTime > 0ULL) res.history[i].blockTime = h.blockTime;
            return;
        }
    }
    res.history[res.historyCount++] = h;
}

static DBool _ScanAccountCommon(const DBtcBackendConfig& cfg, const DBtcSingleDescriptor* sdesc,
                                const DBtcMultisigPolicy* mpol, DInt32 gapLimit, DUInt32 minRecv, DUInt32 minChg,
                                DBtcWalletScanResult& out)
{
    out.Reset();
    out.backendKind = DBtcBackend::DetectKind(cfg.endpointUrl.GetStr());
    if (gapLimit < 2) gapLimit = 2;
    if (gapLimit > 50) gapLimit = 50;
    if (minRecv > 120U) minRecv = 120U;
    if (minChg > 80U) minChg = 80U;

    // 1. Electrum 单连接批量扫描 (最高效: 1 次 TCP/TLS 往返即可扫描多达 40 个地址!)
    if (out.backendKind == DBTC_BACKEND_ELECTRUM_TLS || out.backendKind == DBTC_BACKEND_ELECTRUM_TCP)
    {
        const DInt32 recvN = (gapLimit > (DInt32)minRecv + 2) ? gapLimit : (DInt32)minRecv + 2;
        const DInt32 chgN = (gapLimit / 2 > (DInt32)minChg + 2) ? (gapLimit / 2) : (DInt32)minChg + 2;
        const DInt32 maxSlots = (recvN + chgN > DBTC_SCAN_MAX_SLOTS) ? DBTC_SCAN_MAX_SLOTS : (recvN + chgN);

        DStringA* shs = ::new (DNewNothrow) DStringA[maxSlots];
        DBtcAddressStats* stArr = ::new (DNewNothrow) DBtcAddressStats[maxSlots];
        DBtcScannedUtxo* rawUtxos = ::new (DNewNothrow) DBtcScannedUtxo[DBTC_SCAN_MAX_UTXOS];
        DBtcHistoryEntry* rawHist = ::new (DNewNothrow) DBtcHistoryEntry[DBTC_SCAN_MAX_HISTORY];
        DBtcInputSpendKind* kinds = ::new (DNewNothrow) DBtcInputSpendKind[maxSlots];
        if (!shs || !stArr || !rawUtxos || !rawHist || !kinds)
        {
            delete[] shs;
            delete[] stArr;
            delete[] rawUtxos;
            delete[] rawHist;
            delete[] kinds;
            out.message = "Out of memory";
            return false;
        }

        DInt32 nSlots = 0;
        for (DInt32 i = 0; i < recvN && nSlots < maxSlots; ++i)
        {
            DBtcScannedSlot& sl = out.slots[nSlots];
            sl.branch = 0U;
            sl.index = (DUInt32)i;
            if (_DeriveSlotCommon(sdesc, mpol, 0U, (DUInt32)i, sl.address, sl.path, shs[nSlots], kinds[nSlots]))
                ++nSlots;
        }
        for (DInt32 i = 0; i < chgN && nSlots < maxSlots; ++i)
        {
            DBtcScannedSlot& sl = out.slots[nSlots];
            sl.branch = 1U;
            sl.index = (DUInt32)i;
            if (_DeriveSlotCommon(sdesc, mpol, 1U, (DUInt32)i, sl.address, sl.path, shs[nSlots], kinds[nSlots]))
                ++nSlots;
        }
        out.slotCount = nSlots;

        DInt32 uCnt = 0, hCnt = 0;
        DStringA err;
        const DBool scanOk = DBtcBackend::ElectrumBatchScan(cfg, shs, nSlots, stArr, rawUtxos, DBTC_SCAN_MAX_UTXOS,
                                                            uCnt, rawHist, DBTC_SCAN_MAX_HISTORY, hCnt, err);
        if (!scanOk)
        {
            delete[] shs;
            delete[] stArr;
            delete[] rawUtxos;
            delete[] rawHist;
            delete[] kinds;
            out.message = err;
            return false;
        }

        for (DInt32 i = 0; i < nSlots; ++i)
        {
            DBtcScannedSlot& sl = out.slots[i];
            sl.confirmedSats = stArr[i].confirmedSats;
            sl.mempoolDeltaSats = stArr[i].mempoolDeltaSats;
            sl.totalSats = stArr[i].totalSats;
            sl.txCount = stArr[i].txCount;
            sl.pubKeyExposed = (sl.txCount > 0 && sl.totalSats == 0);
            out.totalConfirmedSats += sl.confirmedSats;
            out.totalMempoolDeltaSats += sl.mempoolDeltaSats;
            if (sl.txCount > 0)
            {
                if (sl.branch == 0U)
                {
                    ++out.usedReceiveCount;
                    if (sl.index + 1U > out.nextUnusedReceiveIndex) out.nextUnusedReceiveIndex = sl.index + 1U;
                }
                else
                {
                    ++out.usedChangeCount;
                    if (sl.index + 1U > out.nextUnusedChangeIndex) out.nextUnusedChangeIndex = sl.index + 1U;
                }
            }
        }
        const DInt64 tot = (DInt64)out.totalConfirmedSats + out.totalMempoolDeltaSats;
        out.totalSats = (tot > 0) ? (DUInt64)tot : 0ULL;

        for (DInt32 u = 0; u < uCnt && out.utxoCount < DBTC_SCAN_MAX_UTXOS; ++u)
        {
            const DInt32 qi = rawUtxos[u].queryIndex;
            if (qi < 0 || qi >= nSlots) continue;
            DBtcScannedHdUtxo& hu = out.utxos[out.utxoCount++];
            hu.utxo = rawUtxos[u].utxo;
            hu.branch = out.slots[qi].branch;
            hu.index = out.slots[qi].index;
            hu.spendKind = kinds[qi];
            hu.address = out.slots[qi].address;
            hu.path = out.slots[qi].path;
            hu.confirmed = rawUtxos[u].confirmed;
            hu.blockHeight = rawUtxos[u].blockHeight;
        }
        for (DInt32 h = 0; h < hCnt; ++h)
            _AppendHistoryDedup(out, rawHist[h]);

        // Electrum 历史余额曲线补齐: 单次批量拉取最多 32 笔历史原始交易与对应区块头时间, 离线核算每笔净余额变化
        if (out.historyCount > 0)
        {
            const DInt32 fetchN = (out.historyCount > 32) ? 32 : out.historyCount;
            DBuffer* slotScripts = ::new (DNewNothrow) DBuffer[(DSizeT)nSlots];
            DInt32 slotScriptCnt = 0;
            if (slotScripts)
            {
                for (DInt32 s = 0; s < nSlots; ++s)
                {
                    DBtcAddrInfo ai;
                    if (DBtcAddress::ParseAddress(out.slots[s].address.GetStr(), ai) && ai.scriptPubKeyLen > 0)
                    {
                        if (slotScripts[slotScriptCnt].Append(ai.scriptPubKey, (DUInt32)ai.scriptPubKeyLen))
                            ++slotScriptCnt;
                    }
                }
            }
            if (slotScripts && slotScriptCnt > 0)
            {
                DTCPClient tCli;
                DStringA tHost, tErr;
                DUInt16 tPort = 0;
                DBool tTls = true;
                if (_OpenElectrumSession(cfg, tCli, tHost, tPort, tTls, tErr))
                {
                    DBuffer tRx;
                    DStringA verResp;
                    if (_ElectrumRpcRoundtrip(
                            tCli, tRx,
                            "{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"server.version\",\"params\":[\"BTCWitWallet\","
                            "\"1.4\"]}",
                            cfg, "server.version", verResp, tErr))
                    {
                        DInt64 uniqHeights[32];
                        DInt32 uniqHCount = 0;
                        DStringA batch("[");
                        for (DInt32 i = 0; i < fetchN; ++i)
                        {
                            if (i > 0) batch.Append(",");
                            DChar reqBuf[256];
                            DStdLib::snprintf(reqBuf, (DInt32)sizeof(reqBuf),
                                              "{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"blockchain.transaction."
                                              "get\",\"params\":[\"%s\",false]}",
                                              i + 1, out.history[i].txidHex.GetStr());
                            batch.Append(reqBuf);
                            if (out.history[i].height > 0 && uniqHCount < 32)
                            {
                                DBool seen = false;
                                for (DInt32 k = 0; k < uniqHCount; ++k)
                                {
                                    if (uniqHeights[k] == out.history[i].height)
                                    {
                                        seen = true;
                                        break;
                                    }
                                }
                                if (!seen) uniqHeights[uniqHCount++] = out.history[i].height;
                            }
                        }
                        for (DInt32 k = 0; k < uniqHCount; ++k)
                        {
                            DChar hBuf[256];
                            DStdLib::snprintf(hBuf, (DInt32)sizeof(hBuf),
                                              ",{\"jsonrpc\":\"2.0\",\"id\":%d,\"method\":\"blockchain.block.header\","
                                              "\"params\":[%lld]}",
                                              1000 + k, (long long)uniqHeights[k]);
                            batch.Append(hBuf);
                        }
                        batch.Append("]");

                        DStringA bResp;
                        if (_ElectrumRpcRoundtrip(tCli, tRx, batch, cfg, "batch_tx_history_timeline", bResp, tErr))
                        {
                            DStringA* rawHexArr = ::new (DNewNothrow) DStringA[(DSizeT)fetchN];
                            DInt64* hArr = ::new (DNewNothrow) DInt64[(DSizeT)fetchN];
                            DUInt64* tArr = ::new (DNewNothrow) DUInt64[(DSizeT)fetchN];
                            DUInt64 uniqTimes[32];
                            DStdLib::memset(uniqTimes, 0, sizeof(uniqTimes));
                            if (rawHexArr && hArr && tArr)
                            {
                                for (DInt32 i = 0; i < fetchN; ++i)
                                {
                                    hArr[i] = out.history[i].height;
                                    tArr[i] = 0ULL;
                                }
                                DJsonValue bRoot;
                                if (DJson::Parse(&bRoot, bResp.GetStr()) == DJSON_PARSE_OK &&
                                    DJson::Get_type(&bRoot) == DJSON_TYPE_ARRAY)
                                {
                                    const DSizeT rn = DJson::Get_array_size(&bRoot);
                                    for (DSizeT r = 0; r < rn; ++r)
                                    {
                                        DJsonValue* it = DJson::Get_array_element(&bRoot, r);
                                        if (!it || DJson::Get_type(it) != DJSON_TYPE_JSON) continue;
                                        DInt64 idv = -1;
                                        if (!_JsonToI64(DJson::Find_object_value(it, "id"), idv)) continue;
                                        DJsonValue* rv = DJson::Find_object_value(it, "result");
                                        if (!rv || DJson::Get_type(rv) != DJSON_TYPE_STRING) continue;
                                        DStringA rs(DJson::Get_string(rv), (DInt32)DJson::Get_string_length(rv));
                                        if (idv >= 1 && idv <= fetchN)
                                        {
                                            rawHexArr[(DInt32)(idv - 1)] = rs;
                                        }
                                        else if (idv >= 1000 && idv < 1000 + uniqHCount && rs.GetDataLength() == 160)
                                        {
                                            // 80B 区块头字节 [68..71] (Hex 偏移 136..143) 为小端 32 位时间戳
                                            auto hval = [](char c) -> DInt32
                                            {
                                                if (c >= '0' && c <= '9') return c - '0';
                                                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                                                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                                                return -1;
                                            };
                                            DByte tb[4] = { 0, 0, 0, 0 };
                                            DBool tok = true;
                                            for (DInt32 b = 0; b < 4; ++b)
                                            {
                                                const DInt32 hi = hval(rs.GetStr()[136 + b * 2]);
                                                const DInt32 lo = hval(rs.GetStr()[136 + b * 2 + 1]);
                                                if (hi < 0 || lo < 0)
                                                {
                                                    tok = false;
                                                    break;
                                                }
                                                tb[b] = (DByte)((hi << 4) | lo);
                                            }
                                            if (tok)
                                            {
                                                uniqTimes[(DInt32)(idv - 1000)] =
                                                    (DUInt64)tb[0] | ((DUInt64)tb[1] << 8) | ((DUInt64)tb[2] << 16) |
                                                    ((DUInt64)tb[3] << 24);
                                            }
                                        }
                                    }
                                    DJson::FreeValue(&bRoot);
                                }
                                for (DInt32 i = 0; i < fetchN; ++i)
                                {
                                    for (DInt32 k = 0; k < uniqHCount; ++k)
                                    {
                                        if (uniqHeights[k] == hArr[i])
                                        {
                                            tArr[i] = uniqTimes[k];
                                            break;
                                        }
                                    }
                                }
                                DBtcHistoryEntry* enriched = ::new (DNewNothrow) DBtcHistoryEntry[(DSizeT)fetchN];
                                DInt32 enCnt = 0;
                                if (enriched && DBtcBackend::ReconstructHistoryDeltasFromRawTxs(
                                                    rawHexArr, hArr, tArr, fetchN, slotScripts, slotScriptCnt, enriched,
                                                    fetchN, enCnt))
                                {
                                    for (DInt32 e = 0; e < enCnt; ++e)
                                    {
                                        for (DInt32 o = 0; o < out.historyCount; ++o)
                                        {
                                            if (out.history[o].txidHex == enriched[e].txidHex)
                                            {
                                                out.history[o].netDeltaSats = enriched[e].netDeltaSats;
                                                out.history[o].blockTime = enriched[e].blockTime;
                                                break;
                                            }
                                        }
                                    }
                                }
                                delete[] enriched;
                            }
                            delete[] rawHexArr;
                            delete[] hArr;
                            delete[] tArr;
                        }
                    }
                    tCli.Close();
                }
            }
            delete[] slotScripts;
            DBtcBackend::BuildBalanceTimelineFromHistory(out.history, out.historyCount, out.balanceTimeline,
                                                         DBTC_SCAN_MAX_HISTORY, out.balanceTimelineCount);
        }

        DStringA feeErr;
        DBtcBackend::ElectrumEstimateFees(cfg, out.fastFeeSatVb, out.halfHourFeeSatVb, out.hourFeeSatVb, feeErr);

        delete[] shs;
        delete[] stArr;
        delete[] rawUtxos;
        delete[] rawHist;
        delete[] kinds;
        out.ok = true;
        return true;
    }

    // 2. Bitcoin Core RPC scantxoutset (支持裁剪节点, 一次扫描全部分支地址 UTXO 集)
    if (out.backendKind == DBTC_BACKEND_BITCOIN_CORE_RPC)
    {
        const DInt32 recvN = (gapLimit > (DInt32)minRecv + 2) ? gapLimit : (DInt32)minRecv + 2;
        const DInt32 chgN = (gapLimit / 2 > (DInt32)minChg + 2) ? (gapLimit / 2) : (DInt32)minChg + 2;
        const DInt32 maxSlots = (recvN + chgN > DBTC_SCAN_MAX_SLOTS) ? DBTC_SCAN_MAX_SLOTS : (recvN + chgN);

        DStringA* scanObjs = ::new (DNewNothrow) DStringA[maxSlots];
        DBtcScannedUtxo* rawUtxos = ::new (DNewNothrow) DBtcScannedUtxo[DBTC_SCAN_MAX_UTXOS];
        DBtcInputSpendKind* kinds = ::new (DNewNothrow) DBtcInputSpendKind[maxSlots];
        if (!scanObjs || !rawUtxos || !kinds)
        {
            delete[] scanObjs;
            delete[] rawUtxos;
            delete[] kinds;
            out.message = "Out of memory";
            return false;
        }

        DInt32 nSlots = 0;
        for (DInt32 i = 0; i < recvN && nSlots < maxSlots; ++i)
        {
            DBtcScannedSlot& sl = out.slots[nSlots];
            sl.branch = 0U;
            sl.index = (DUInt32)i;
            DStringA sh;
            if (_DeriveSlotCommon(sdesc, mpol, 0U, (DUInt32)i, sl.address, sl.path, sh, kinds[nSlots]))
            {
                scanObjs[nSlots] = "addr(";
                scanObjs[nSlots].Append(sl.address);
                scanObjs[nSlots].Append(")");
                ++nSlots;
            }
        }
        for (DInt32 i = 0; i < chgN && nSlots < maxSlots; ++i)
        {
            DBtcScannedSlot& sl = out.slots[nSlots];
            sl.branch = 1U;
            sl.index = (DUInt32)i;
            DStringA sh;
            if (_DeriveSlotCommon(sdesc, mpol, 1U, (DUInt32)i, sl.address, sl.path, sh, kinds[nSlots]))
            {
                scanObjs[nSlots] = "addr(";
                scanObjs[nSlots].Append(sl.address);
                scanObjs[nSlots].Append(")");
                ++nSlots;
            }
        }
        out.slotCount = nSlots;

        DInt32 uCnt = 0;
        DUInt64 totalSats = 0;
        DStringA err;
        const DBool ok =
            DBtcBackend::CoreScanTxOutSet(cfg, scanObjs, nSlots, rawUtxos, DBTC_SCAN_MAX_UTXOS, uCnt, totalSats, err);
        if (!ok)
        {
            delete[] scanObjs;
            delete[] rawUtxos;
            delete[] kinds;
            out.message = err;
            return false;
        }
        if (nSlots <= 0)
        {
            delete[] scanObjs;
            delete[] rawUtxos;
            delete[] kinds;
            out.message = "No address slots to scan";
            return false;
        }
        for (DInt32 u = 0; u < uCnt && out.utxoCount < DBTC_SCAN_MAX_UTXOS; ++u)
        {
            DInt32 matchedSlot = -1;
            for (DInt32 s = 0; s < nSlots; ++s)
            {
                if (!out.slots[s].address.IsEmpty() &&
                    DStdLib::strstr(rawUtxos[u].address.GetStr(), out.slots[s].address.GetStr()) != NULL)
                {
                    matchedSlot = s;
                    break;
                }
            }
            if (matchedSlot < 0) continue;
            DBtcScannedHdUtxo& hu = out.utxos[out.utxoCount++];
            hu.utxo = rawUtxos[u].utxo;
            hu.branch = out.slots[matchedSlot].branch;
            hu.index = out.slots[matchedSlot].index;
            hu.spendKind = kinds[matchedSlot];
            hu.address = out.slots[matchedSlot].address;
            hu.path = out.slots[matchedSlot].path;
            hu.confirmed = rawUtxos[u].confirmed;
            hu.blockHeight = rawUtxos[u].blockHeight;

            out.slots[matchedSlot].confirmedSats += hu.utxo.valueSats;
            out.slots[matchedSlot].totalSats += hu.utxo.valueSats;
            out.slots[matchedSlot].txCount += 1U;
            if (hu.branch == 0U && hu.index + 1U > out.nextUnusedReceiveIndex)
                out.nextUnusedReceiveIndex = hu.index + 1U;
            if (hu.branch == 1U && hu.index + 1U > out.nextUnusedChangeIndex) out.nextUnusedChangeIndex = hu.index + 1U;
        }
        out.totalConfirmedSats = totalSats;
        out.totalSats = totalSats;

        // Bitcoin Core RPC 历史余额曲线补齐 (兼容裁剪节点: 基于 UTXO 入块高度汇总净变动, 并尽力通过 getblockhash/getblockheader 补全区块时间戳)
        if (out.utxoCount > 0)
        {
            for (DInt32 u = 0; u < out.utxoCount; ++u)
            {
                DBtcHistoryEntry he;
                he.txidHex = DBtcTx::TxidToHex(out.utxos[u].utxo.txid);
                he.height = (DInt64)out.utxos[u].blockHeight;
                he.blockTime = 0ULL;
                he.netDeltaSats = (DInt64)out.utxos[u].utxo.valueSats;
                he.queryIndex = u;
                _AppendHistoryDedup(out, he);
            }
            // 为前 16 个不同区块高度查询精确区块头时间戳 (若 RPC 受限或失败则平滑降级按高度序绘制)
            DUInt64 queriedH[16];
            DUInt64 queriedT[16];
            DInt32 qCnt = 0;
            for (DInt32 h = 0; h < out.historyCount && qCnt < 16; ++h)
            {
                if (out.history[h].height <= 0) continue;
                const DUInt64 bh = (DUInt64)out.history[h].height;
                DBool seen = false;
                for (DInt32 k = 0; k < qCnt; ++k)
                {
                    if (queriedH[k] == bh)
                    {
                        seen = true;
                        break;
                    }
                }
                if (seen) continue;
                queriedH[qCnt] = bh;
                queriedT[qCnt] = 0ULL;
                DChar pBuf[64];
                DStdLib::snprintf(pBuf, (DInt32)sizeof(pBuf), "[%llu]", (unsigned long long)bh);
                DStringA bhResp, bhErr;
                if (_CoreJsonRpcCall(cfg, "getblockhash", pBuf, bhResp, bhErr))
                {
                    DJsonValue jr;
                    if (DJson::Parse(&jr, bhResp.GetStr()) == DJSON_PARSE_OK)
                    {
                        DJsonValue* rHash = _UnwrapRpcResult(jr, NULL);
                        if (rHash && DJson::Get_type(rHash) == DJSON_TYPE_STRING &&
                            DJson::Get_string_length(rHash) == 64u)
                        {
                            DStringA bHash(DJson::Get_string(rHash), 64);
                            DStringA hdrParams("[\"");
                            hdrParams.Append(bHash);
                            hdrParams.Append("\",true]");
                            DStringA hdrResp;
                            if (_CoreJsonRpcCall(cfg, "getblockheader", hdrParams.GetStr(), hdrResp, bhErr))
                            {
                                DJsonValue hr;
                                if (DJson::Parse(&hr, hdrResp.GetStr()) == DJSON_PARSE_OK)
                                {
                                    DJsonValue* rHdr = _UnwrapRpcResult(hr, NULL);
                                    if (rHdr && DJson::Get_type(rHdr) == DJSON_TYPE_JSON)
                                        _JsonToU64(DJson::Find_object_value(rHdr, "time"), queriedT[qCnt]);
                                    DJson::FreeValue(&hr);
                                }
                            }
                        }
                        DJson::FreeValue(&jr);
                    }
                }
                ++qCnt;
            }
            for (DInt32 h = 0; h < out.historyCount; ++h)
            {
                for (DInt32 k = 0; k < qCnt; ++k)
                {
                    if ((DUInt64)out.history[h].height == queriedH[k])
                    {
                        out.history[h].blockTime = queriedT[k];
                        break;
                    }
                }
            }
            DBtcBackend::BuildBalanceTimelineFromHistory(out.history, out.historyCount, out.balanceTimeline,
                                                         DBTC_SCAN_MAX_HISTORY, out.balanceTimelineCount);
        }

        DStringA feeErr;
        DBtcBackend::CoreEstimateFees(cfg, out.fastFeeSatVb, out.halfHourFeeSatVb, out.hourFeeSatVb, feeErr);

        delete[] scanObjs;
        delete[] rawUtxos;
        delete[] kinds;
        out.ok = true;
        return true;
    }

    // 3. Esplora / Mempool REST Gap-Limit 增量扫描 (发现连续 gapLimit 个空地址自动早停, 友好兼容公共 API 限流)
    DBtcNodeConfig ncfg;
    ncfg.baseUrl = cfg.endpointUrl;
    ncfg.proxyUrl = cfg.proxyUrl;
    ncfg.timeoutMs = cfg.timeoutMs;

    const DInt32 effectiveGap = (gapLimit > 8) ? 8 : gapLimit;
    DStringA firstErr;
    for (DUInt32 br = 0; br <= 1U; ++br)
    {
        DInt32 emptyStreak = 0;
        const DUInt32 minIdx = (br == 0U) ? minRecv : minChg;
        const DUInt32 maxBrIdx = (br == 0U) ? 24U : 16U;
        const DInt32 brGap = (br == 0U) ? effectiveGap : ((effectiveGap + 1) / 2);

        for (DUInt32 idx = 0; idx < maxBrIdx && out.slotCount < DBTC_SCAN_MAX_SLOTS; ++idx)
        {
            DStringA addr, path, sh;
            DBtcInputSpendKind kind = DBTC_SPEND_P2WPKH;
            if (!_DeriveSlotCommon(sdesc, mpol, br, idx, addr, path, sh, kind)) break;

            DBtcAddressStats st;
            DStringA err;
            if (!DBtcNode::GetAddressStats(ncfg, addr.GetStr(), st, &err))
            {
                if (firstErr.IsEmpty()) firstErr = err;
                if (out.slotCount == 0 && idx == 0)
                {
                    out.message = firstErr;
                    return false;
                }
                break;
            }

            DBtcScannedSlot& sl = out.slots[out.slotCount++];
            sl.branch = br;
            sl.index = idx;
            sl.address = addr;
            sl.path = path;
            sl.confirmedSats = st.confirmedSats;
            sl.mempoolDeltaSats = st.mempoolDeltaSats;
            sl.totalSats = st.totalSats;
            sl.txCount = st.txCount;
            sl.pubKeyExposed = st.IsPubKeyExposed();

            out.totalConfirmedSats += st.confirmedSats;
            out.totalMempoolDeltaSats += st.mempoolDeltaSats;

            if (st.txCount > 0 || st.totalSats > 0 || st.mempoolFundedCount > 0)
            {
                emptyStreak = 0;
                if (br == 0U)
                {
                    ++out.usedReceiveCount;
                    if (idx + 1U > out.nextUnusedReceiveIndex) out.nextUnusedReceiveIndex = idx + 1U;
                }
                else
                {
                    ++out.usedChangeCount;
                    if (idx + 1U > out.nextUnusedChangeIndex) out.nextUnusedChangeIndex = idx + 1U;
                }

                // 拉取有余额槽位的全部 UTXO 与完整历史交易净变化 (用于链上历史余额曲线重建)
                if (st.totalSats > 0 || st.mempoolFundedCount > 0)
                {
                    DBtcUtxo* slotUtxos = ::new (DNewNothrow) DBtcUtxo[64];
                    DInt32 suCnt = 0;
                    DStringA uErr;
                    if (slotUtxos && DBtcNode::GetUtxos(ncfg, addr.GetStr(), slotUtxos, 64, suCnt, &uErr))
                    {
                        for (DInt32 u = 0; u < suCnt && out.utxoCount < DBTC_SCAN_MAX_UTXOS; ++u)
                        {
                            DBtcScannedHdUtxo& hu = out.utxos[out.utxoCount++];
                            hu.utxo = slotUtxos[u];
                            hu.branch = br;
                            hu.index = idx;
                            hu.spendKind = kind;
                            hu.address = addr;
                            hu.path = path;
                            hu.confirmed = true;
                        }
                    }
                    delete[] slotUtxos;
                }
                if (st.txCount > 0)
                {
                    DBtcAddrTxItem* txItems = ::new (DNewNothrow) DBtcAddrTxItem[64];
                    DInt32 txCnt = 0;
                    if (txItems && DBtcNode::GetAddressTxs(ncfg, addr.GetStr(), txItems, 64, txCnt, NULL))
                    {
                        for (DInt32 t = 0; t < txCnt; ++t)
                        {
                            DBtcHistoryEntry he;
                            he.txidHex = txItems[t].txidHex;
                            he.height = txItems[t].blockHeight;
                            he.blockTime = txItems[t].blockTime;
                            he.netDeltaSats = txItems[t].netDeltaSats;
                            he.queryIndex = out.slotCount - 1;
                            _AppendHistoryDedup(out, he);
                        }
                    }
                    delete[] txItems;
                }
            }
            else
            {
                ++emptyStreak;
                if (idx >= minIdx && emptyStreak >= brGap) break;
            }
        }
    }

    const DInt64 tot = (DInt64)out.totalConfirmedSats + out.totalMempoolDeltaSats;
    out.totalSats = (tot > 0) ? (DUInt64)tot : 0ULL;
    DBtcBackend::BuildBalanceTimelineFromHistory(out.history, out.historyCount, out.balanceTimeline,
                                                 DBTC_SCAN_MAX_HISTORY, out.balanceTimelineCount);
    DStringA feeErr;
    DBtcNode::GetRecommendedFee(ncfg, out.fastFeeSatVb, out.halfHourFeeSatVb, out.hourFeeSatVb, &feeErr);
    out.ok = true;
    return true;
}
}  // namespace

DBool DBtcBackend::BuildBalanceTimelineFromHistory(const DBtcHistoryEntry* history, DInt32 historyCount,
                                                   DBtcBalanceTimelinePoint* outPoints, DInt32 maxPoints,
                                                   DInt32& outCount)
{
    outCount = 0;
    if (!history || historyCount <= 0 || !outPoints || maxPoints <= 0) return true;

    const DInt32 take = (historyCount < maxPoints) ? historyCount : maxPoints;
    DInt32* order = ::new (DNewNothrow) DInt32[(DSizeT)take];
    if (!order) return false;
    DInt32 validN = 0;
    for (DInt32 i = 0; i < historyCount && validN < take; ++i)
    {
        if (history[i].netDeltaSats == 0 && history[i].blockTime == 0ULL && history[i].height <= 0) continue;
        order[validN++] = i;
    }
    if (validN == 0)
    {
        delete[] order;
        return true;
    }

    // 按 (确认优先于未确认, 区块高度升序, 时间戳升序, txid 字典序) 稳定排序
    auto isBefore = [&](DInt32 aIdx, DInt32 bIdx) -> DBool
    {
        const DBtcHistoryEntry& a = history[aIdx];
        const DBtcHistoryEntry& b = history[bIdx];
        const DBool aConf = (a.height > 0);
        const DBool bConf = (b.height > 0);
        if (aConf != bConf) return aConf;
        if (a.height != b.height) return a.height < b.height;
        if (a.blockTime != b.blockTime) return a.blockTime < b.blockTime;
        return DStdLib::strcmp(a.txidHex.GetStr(), b.txidHex.GetStr()) < 0;
    };
    for (DInt32 i = 1; i < validN; ++i)
    {
        const DInt32 key = order[i];
        DInt32 j = i - 1;
        while (j >= 0 && isBefore(key, order[j]))
        {
            order[j + 1] = order[j];
            --j;
        }
        order[j + 1] = key;
    }

    DInt64 running = 0;
    for (DInt32 i = 0; i < validN; ++i)
    {
        const DBtcHistoryEntry& h = history[order[i]];
        running = _AddI64Sat(running, h.netDeltaSats);
        if (running < 0) running = 0;
        DBtcBalanceTimelinePoint& pt = outPoints[outCount++];
        pt.timestamp = h.blockTime;
        pt.blockHeight = h.height;
        pt.deltaSats = h.netDeltaSats;
        pt.balanceSats = (DUInt64)running;
        pt.txidHex = h.txidHex;
    }
    delete[] order;
    return true;
}

DBool DBtcBackend::ReconstructHistoryDeltasFromRawTxs(const DStringA* rawTxHexes, const DInt64* heights,
                                                      const DUInt64* blockTimes, DInt32 txCount,
                                                      const DBuffer* walletScripts, DInt32 scriptCount,
                                                      DBtcHistoryEntry* outHistory, DInt32 maxHistory, DInt32& outCount)
{
    outCount = 0;
    if (!rawTxHexes || txCount <= 0 || !walletScripts || scriptCount <= 0 || !outHistory || maxHistory <= 0)
        return false;
    const DInt32 take = (txCount > maxHistory) ? maxHistory : txCount;
    if (take > 128) return false;

    static const char kHex[] = "0123456789abcdef";
    DStringA* scriptHexes = ::new (DNewNothrow) DStringA[(DSizeT)scriptCount];
    DBtcDecodedTx* decoded = ::new (DNewNothrow) DBtcDecodedTx[(DSizeT)take];
    DBool* decOk = ::new (DNewNothrow) DBool[(DSizeT)take];
    if (!scriptHexes || !decoded || !decOk)
    {
        delete[] scriptHexes;
        delete[] decoded;
        delete[] decOk;
        return false;
    }

    for (DInt32 s = 0; s < scriptCount; ++s)
    {
        const DUInt32 sz = walletScripts[s].GetSize();
        scriptHexes[s].Reserve(sz * 2u + 1u);
        for (DUInt32 b = 0; b < sz; ++b)
        {
            const DByte v = walletScripts[s].GetBuf()[b];
            char pair[3] = { kHex[(v >> 4) & 0x0Fu], kHex[v & 0x0Fu], 0 };
            scriptHexes[s].Append(pair);
        }
    }

    auto isWalletScript = [&](const DStringA& spkHex) -> DBool
    {
        for (DInt32 s = 0; s < scriptCount; ++s)
        {
            if (scriptHexes[s] == spkHex) return true;
        }
        return false;
    };

    // 1. 逐笔解析原始交易并记录所有归属本钱包的输出 (txid, vout) -> valueSats
    struct _OwnedOut
    {
        DStringA txidHex;
        DUInt32 vout;
        DUInt64 valueSats;
    };
    const DInt32 kMaxOwned = 512;
    _OwnedOut* owned = ::new (DNewNothrow) _OwnedOut[(DSizeT)kMaxOwned];
    if (!owned)
    {
        delete[] scriptHexes;
        delete[] decoded;
        delete[] decOk;
        return false;
    }
    DInt32 ownedCnt = 0;

    for (DInt32 i = 0; i < take; ++i)
    {
        decOk[i] = false;
        const DStringA& hex = rawTxHexes[i];
        const DInt32 hLen = hex.GetDataLength();
        if (hLen < 20 || (hLen & 1) != 0 || hLen > 512 * 1024) continue;
        const DInt32 bLen = hLen / 2;
        DBuffer bin((DUInt32)bLen);
        if (bin.GetSize() != (DUInt32)bLen) continue;
        DBool hexOk = true;
        for (DInt32 b = 0; b < bLen; ++b)
        {
            auto hv = [](char c) -> DInt32
            {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            const DInt32 hi = hv(hex.GetStr()[b * 2]);
            const DInt32 lo = hv(hex.GetStr()[b * 2 + 1]);
            if (hi < 0 || lo < 0)
            {
                hexOk = false;
                break;
            }
            bin.GetBuf()[b] = (DByte)((hi << 4) | lo);
        }
        if (!hexOk) continue;
        if (!DBtcInspector::DecodeRawTx(bin.GetBuf(), bLen, false, decoded[i], NULL)) continue;
        decOk[i] = true;
        for (DInt32 o = 0; o < decoded[i].outputCount && ownedCnt < kMaxOwned; ++o)
        {
            if (isWalletScript(decoded[i].outputs[o].scriptHex))
            {
                owned[ownedCnt].txidHex = decoded[i].txidHex;
                owned[ownedCnt].vout = (DUInt32)o;
                owned[ownedCnt].valueSats = decoded[i].outputs[o].valueSats;
                ++ownedCnt;
            }
        }
    }

    // 2. 按交易核算净变化: +本钱包收款输出 - 本钱包被花费输入
    for (DInt32 i = 0; i < take && outCount < maxHistory; ++i)
    {
        if (!decOk[i]) continue;
        DInt64 delta = 0;
        for (DInt32 o = 0; o < decoded[i].outputCount; ++o)
        {
            if (isWalletScript(decoded[i].outputs[o].scriptHex))
                delta = _AddI64Sat(delta, (DInt64)decoded[i].outputs[o].valueSats);
        }
        for (DInt32 in = 0; in < decoded[i].inputCount; ++in)
        {
            for (DInt32 k = 0; k < ownedCnt; ++k)
            {
                if (owned[k].vout == decoded[i].inputs[in].prevVout &&
                    owned[k].txidHex == decoded[i].inputs[in].prevTxidHex)
                {
                    delta = _AddI64Sat(delta, -(DInt64)owned[k].valueSats);
                    break;
                }
            }
        }
        DBtcHistoryEntry& dst = outHistory[outCount++];
        dst.txidHex = decoded[i].txidHex;
        dst.height = heights ? heights[i] : 0;
        dst.blockTime = blockTimes ? blockTimes[i] : 0ULL;
        dst.netDeltaSats = delta;
        dst.queryIndex = i;
    }

    delete[] owned;
    delete[] scriptHexes;
    delete[] decoded;
    delete[] decOk;
    return outCount > 0;
}

DBool DBtcBackend::ScanSingleWallet(const DBtcBackendConfig& cfg, const DBtcSingleDescriptor& desc, DInt32 gapLimit,
                                    DUInt32 minReceiveScan, DUInt32 minChangeScan, DBtcWalletScanResult& outResult)
{
    if (!desc.isValid)
    {
        outResult.Reset();
        outResult.message = "Invalid single-sig descriptor";
        return false;
    }
    return _ScanAccountCommon(cfg, &desc, NULL, gapLimit, minReceiveScan, minChangeScan, outResult);
}

DBool DBtcBackend::ScanMultisigWallet(const DBtcBackendConfig& cfg, const DBtcMultisigPolicy& policy, DInt32 gapLimit,
                                      DUInt32 minReceiveScan, DUInt32 minChangeScan, DBtcWalletScanResult& outResult)
{
    DStringA err;
    if (!DBtcMultisig::ValidatePolicy(policy, &err))
    {
        outResult.Reset();
        outResult.message = err;
        return false;
    }
    return _ScanAccountCommon(cfg, NULL, &policy, gapLimit, minReceiveScan, minChangeScan, outResult);
}
