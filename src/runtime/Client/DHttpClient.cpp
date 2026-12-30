//
//  DHttpClient.cpp — Minimal coroutine HTTP/1.1 + TLS 1.2/1.3 + SOCKS4/5/HTTP Proxy client
//

#include "DHttpClient.h"
#include "Async/DAsyncTcp.h"
#include "Base/DAPI.h"
#include "Base/DNew.h"
#include "Base/DStdLib.h"
#include "Client/DAsyncSSL.h"
#include "Client/DUrlUtil.h"
#include "Codec/Compress/DDeflate.h"

namespace
{
static const DInt32 kMaxHeaderBytes = 64 * 1024;

static DBool _HasCrlfOrCtl(const char* s)
{
    if (!s) return false;
    for (const char* p = s; *p; ++p)
    {
        const DByte c = (DByte)*p;
        if (c == '\r' || c == '\n' || c == 0x7Fu || (c < 0x20u && c != '\t')) return true;
    }
    return false;
}

static DStringA _Base64Encode(const DByte* data, DInt32 len)
{
    static const char kB64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    DStringA out;
    if (!data || len <= 0) return out;
    out.Reserve((DUInt32)(((len + 2) / 3) * 4 + 1));
    for (DInt32 i = 0; i < len; i += 3)
    {
        const DUInt32 b0 = data[i];
        const DUInt32 b1 = (i + 1 < len) ? data[i + 1] : 0u;
        const DUInt32 b2 = (i + 2 < len) ? data[i + 2] : 0u;
        const DUInt32 v = (b0 << 16) | (b1 << 8) | b2;
        char g[5];
        g[0] = kB64[(v >> 18) & 0x3Fu];
        g[1] = kB64[(v >> 12) & 0x3Fu];
        g[2] = (i + 1 < len) ? kB64[(v >> 6) & 0x3Fu] : '=';
        g[3] = (i + 2 < len) ? kB64[v & 0x3Fu] : '=';
        g[4] = '\0';
        out.Append(g);
    }
    return out;
}

static DBool _AsciiEqCi(const char* a, DInt32 aLen, const char* b)
{
    if (!a || !b) return false;
    DInt32 i = 0;
    for (; i < aLen && b[i] != '\0'; ++i)
    {
        char ca = a[i];
        char cb = b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (char)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (char)(cb + 32);
        if (ca != cb) return false;
    }
    return i == aLen && b[i] == '\0';
}

static DBool _ContainsTokenCi(const DStringA& haystack, const char* needle)
{
    DStringA lo(haystack);
    lo.MakeLower();
    DStringA n(needle);
    n.MakeLower();
    return lo.Find(n.GetStr()) >= 0;
}

struct _ParsedUrl
{
    DBool isHttps;
    DStringA host;      // bare host (no brackets for IPv6)
    DStringA hostHdr;   // Host header value (with brackets for IPv6 and non-default port)
    DUInt16 port;
    DStringA pathQuery; // starts with '/'
    _ParsedUrl() : isHttps(false), port(80) {}
};

static DBool _ParseHttpUrl(const char* url, _ParsedUrl& out)
{
    out = _ParsedUrl();
    if (!url || !url[0]) return false;
    const DInt32 len = (DInt32)DStdLib::strlen(url);
    if (len < 8 || len > 8192) return false;
    for (DInt32 i = 0; i < len; ++i)
    {
        const DByte c = (DByte)url[i];
        if (c <= 0x20u || c >= 0x7Fu) return false;
    }
    DInt32 pos = 0;
    if (len >= 8 && _AsciiEqCi(url, 8, "https://"))
    {
        out.isHttps = true;
        out.port = 443;
        pos = 8;
    }
    else if (len >= 7 && _AsciiEqCi(url, 7, "http://"))
    {
        out.isHttps = false;
        out.port = 80;
        pos = 7;
    }
    else
    {
        return false;
    }

    DInt32 authEnd = pos;
    while (authEnd < len && url[authEnd] != '/' && url[authEnd] != '?' && url[authEnd] != '#')
        ++authEnd;
    if (authEnd <= pos) return false;
    DStringA auth(url + pos, authEnd - pos);
    if (auth.Find('@') >= 0) return false;

    DStringA portStr;
    DBool isIpv6 = false;
    if (auth.GetStr()[0] == '[')
    {
        const DInt32 rb = auth.Find(']');
        if (rb <= 1) return false;
        isIpv6 = true;
        out.host = DStringA(auth.GetStr() + 1, rb - 1);
        if (rb + 1 < auth.GetDataLength())
        {
            if (auth.GetStr()[rb + 1] != ':') return false;
            portStr = DStringA(auth.GetStr() + rb + 2, auth.GetDataLength() - rb - 2);
        }
    }
    else
    {
        const DInt32 colon = auth.Find(':');
        if (colon >= 0)
        {
            out.host = DStringA(auth.GetStr(), colon);
            portStr = DStringA(auth.GetStr() + colon + 1, auth.GetDataLength() - colon - 1);
            if (portStr.Find(':') >= 0) return false;
        }
        else
        {
            out.host = auth;
        }
    }
    if (out.host.IsEmpty()) return false;

    if (!portStr.IsEmpty())
    {
        DUInt32 pv = 0;
        for (DInt32 i = 0; i < portStr.GetDataLength(); ++i)
        {
            const char c = portStr.GetStr()[i];
            if (c < '0' || c > '9') return false;
            pv = pv * 10u + (DUInt32)(c - '0');
            if (pv > 65535u) return false;
        }
        if (pv == 0u) return false;
        out.port = (DUInt16)pv;
    }

    if (isIpv6)
    {
        out.hostHdr = "[";
        out.hostHdr.Append(out.host);
        out.hostHdr.Append("]");
    }
    else
    {
        out.hostHdr = out.host;
    }
    const DUInt16 defPort = out.isHttps ? 443u : 80u;
    if (out.port != defPort)
    {
        out.hostHdr.Append(":");
        out.hostHdr.Append((DInt32)out.port);
    }

    DInt32 frag = authEnd;
    while (frag < len && url[frag] != '#')
        ++frag;
    if (authEnd == frag)
    {
        out.pathQuery = "/";
    }
    else if (url[authEnd] == '?')
    {
        out.pathQuery = "/";
        out.pathQuery.Append(DStringA(url + authEnd, frag - authEnd));
    }
    else
    {
        out.pathQuery = DStringA(url + authEnd, frag - authEnd);
    }
    return true;
}

static DBool _HeaderPresentCi(const DStringA& extraHeaders, const char* name)
{
    if (extraHeaders.IsEmpty() || !name || !name[0]) return false;
    DCStr s = extraHeaders.GetStr();
    const DInt32 n = extraHeaders.GetDataLength();
    DInt32 pos = 0;
    while (pos < n)
    {
        DInt32 eol = pos;
        while (eol < n && s[eol] != '\r' && s[eol] != '\n')
            ++eol;
        DInt32 colon = pos;
        while (colon < eol && s[colon] != ':')
            ++colon;
        if (colon < eol && _AsciiEqCi(s + pos, colon - pos, name)) return true;
        pos = eol;
        while (pos < n && (s[pos] == '\r' || s[pos] == '\n'))
            ++pos;
    }
    return false;
}

struct _Transport
{
    DAsyncTcpConn* tcp;
    DAsyncSSLClient* ssl;
    _Transport() : tcp(NULL), ssl(NULL) {}
    ~_Transport()
    {
        Close();
    }
    DVoid Close()
    {
        if (ssl)
        {
            ssl->Close();
            delete ssl;
            ssl = NULL;
        }
        if (tcp)
        {
            tcp->Close();
            delete tcp;
            tcp = NULL;
        }
    }
    DInt32 CoWriteAll(const DByte* data, DInt32 len)
    {
        DInt32 sent = 0;
        while (sent < len)
        {
            const DInt32 n = ssl ? ssl->CoWrite(data + sent, len - sent) : tcp->CoWrite(data + sent, len - sent);
            if (n <= 0) return -1;
            sent += n;
        }
        return sent;
    }
    DInt32 CoRead(DByte* buf, DInt32 cap, DUInt32 timeoutMs)
    {
        return ssl ? ssl->CoRead(buf, cap, timeoutMs) : tcp->CoRead(buf, cap, timeoutMs);
    }
};

static DInt32 _FindCrlfCrlf(const DByte* data, DInt32 len)
{
    for (DInt32 i = 0; i + 3 < len; ++i)
    {
        if (data[i] == '\r' && data[i + 1] == '\n' && data[i + 2] == '\r' && data[i + 3] == '\n') return i;
    }
    return -1;
}

static DBool _ParseStatusAndHeaders(const DByte* hdrBytes, DInt32 hdrLen, DHttpResponse& resp)
{
    DInt32 lineEnd = 0;
    while (lineEnd < hdrLen && hdrBytes[lineEnd] != '\r' && hdrBytes[lineEnd] != '\n')
        ++lineEnd;
    if (lineEnd < 12) return false;
    if (DStdLib::strncmp((DCStr)hdrBytes, "HTTP/", 5) != 0) return false;
    DInt32 sp = 5;
    while (sp < lineEnd && hdrBytes[sp] != ' ')
        ++sp;
    while (sp < lineEnd && hdrBytes[sp] == ' ')
        ++sp;
    if (sp + 3 > lineEnd) return false;
    if (hdrBytes[sp] < '0' || hdrBytes[sp] > '9' || hdrBytes[sp + 1] < '0' || hdrBytes[sp + 1] > '9' ||
        hdrBytes[sp + 2] < '0' || hdrBytes[sp + 2] > '9')
        return false;
    resp.status = (hdrBytes[sp] - '0') * 100 + (hdrBytes[sp + 1] - '0') * 10 + (hdrBytes[sp + 2] - '0');

    DInt32 pos = lineEnd;
    while (pos < hdrLen && (hdrBytes[pos] == '\r' || hdrBytes[pos] == '\n'))
        ++pos;
    if (pos < hdrLen) resp.rawHeaders = DStringA((DCStr)(hdrBytes + pos), hdrLen - pos);

    while (pos < hdrLen)
    {
        DInt32 eol = pos;
        while (eol < hdrLen && hdrBytes[eol] != '\r' && hdrBytes[eol] != '\n')
            ++eol;
        DInt32 colon = pos;
        while (colon < eol && hdrBytes[colon] != ':')
            ++colon;
        if (colon < eol)
        {
            DInt32 vStart = colon + 1;
            while (vStart < eol && (hdrBytes[vStart] == ' ' || hdrBytes[vStart] == '\t'))
                ++vStart;
            DInt32 vEnd = eol;
            while (vEnd > vStart && (hdrBytes[vEnd - 1] == ' ' || hdrBytes[vEnd - 1] == '\t'))
                --vEnd;
            DStringA val((DCStr)(hdrBytes + vStart), vEnd - vStart);
            if (_AsciiEqCi((DCStr)(hdrBytes + pos), colon - pos, "Content-Type"))
                resp.contentType = val;
            else if (_AsciiEqCi((DCStr)(hdrBytes + pos), colon - pos, "Location"))
                resp.location = val;
            else if (_AsciiEqCi((DCStr)(hdrBytes + pos), colon - pos, "Content-Encoding"))
                resp.contentEncoding = val;
            else if (_AsciiEqCi((DCStr)(hdrBytes + pos), colon - pos, "Transfer-Encoding"))
            {
                if (_ContainsTokenCi(val, "chunked")) resp.chunked = true;
            }
            else if (_AsciiEqCi((DCStr)(hdrBytes + pos), colon - pos, "Content-Length"))
            {
                DInt64 cl = 0;
                DBool okNum = !val.IsEmpty();
                for (DInt32 k = 0; k < val.GetDataLength(); ++k)
                {
                    const char c = val.GetStr()[k];
                    if (c < '0' || c > '9' || cl > 0x3FFFFFFFFFFFFFFLL)
                    {
                        okNum = false;
                        break;
                    }
                    cl = cl * 10LL + (DInt64)(c - '0');
                }
                if (okNum) resp.contentLength = cl;
            }
        }
        pos = eol;
        while (pos < hdrLen && (hdrBytes[pos] == '\r' || hdrBytes[pos] == '\n'))
            ++pos;
    }
    return true;
}

static DBool _DecodeChunked(const DByte* in, DInt32 inLen, DBuffer& out, DInt64 maxBytes)
{
    out = DBuffer();
    DInt32 pos = 0;
    while (pos < inLen)
    {
        DInt32 eol = pos;
        while (eol + 1 < inLen && !(in[eol] == '\r' && in[eol + 1] == '\n'))
            ++eol;
        if (eol + 1 >= inLen) return false;

        DInt64 chunkSz = 0;
        DInt32 digits = 0;
        for (DInt32 i = pos; i < eol; ++i)
        {
            const char c = (char)in[i];
            if (c == ';' || c == ' ' || c == '\t') break;
            DInt32 d = -1;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
            else return false;
            if (chunkSz > 0x0FFFFFFFLL) return false;
            chunkSz = (chunkSz << 4) | d;
            ++digits;
        }
        if (digits == 0) return false;
        pos = eol + 2;
        if (chunkSz == 0) return true;
        if ((DInt64)out.GetSize() + chunkSz > maxBytes) return false;
        if (pos + chunkSz + 2 > inLen) return false;
        if (!out.Append(in + pos, (DUInt32)chunkSz)) return false;
        pos += (DInt32)chunkSz;
        if (in[pos] != '\r' || in[pos + 1] != '\n') return false;
        pos += 2;
    }
    return false;
}
}  // namespace

DStringA DHttpResponse::GetHeader(const char* name) const
{
    if (!name || !name[0] || rawHeaders.IsEmpty()) return DStringA();
    DCStr s = rawHeaders.GetStr();
    const DInt32 n = rawHeaders.GetDataLength();
    DInt32 pos = 0;
    while (pos < n)
    {
        DInt32 eol = pos;
        while (eol < n && s[eol] != '\r' && s[eol] != '\n')
            ++eol;
        DInt32 colon = pos;
        while (colon < eol && s[colon] != ':')
            ++colon;
        if (colon < eol && _AsciiEqCi(s + pos, colon - pos, name))
        {
            DInt32 vs = colon + 1;
            while (vs < eol && (s[vs] == ' ' || s[vs] == '\t'))
                ++vs;
            DInt32 ve = eol;
            while (ve > vs && (s[ve - 1] == ' ' || s[ve - 1] == '\t'))
                --ve;
            return DStringA(s + vs, ve - vs);
        }
        pos = eol;
        while (pos < n && (s[pos] == '\r' || s[pos] == '\n'))
            ++pos;
    }
    return DStringA();
}

DHttpClient::DHttpClient(DEventLoop* loop)
    : m_loop(loop),
      m_maxRedirects(5),
      m_maxResponseBytes(32LL * 1024LL * 1024LL),
      m_autoDecompress(true),
      m_insecureSkipVerify(false),
      m_proxyMode(kProxyNone),
      m_proxyPort(0),
      m_socks4RemoteResolve(true)
{
}

DHttpClient::~DHttpClient()
{
    m_proxyUser.Zero();
    m_proxyPass.Zero();
    m_proxyAuthHeader.Zero();
    m_extraHeaders.Zero();
}

DBool DHttpClient::AddHeader(const char* line)
{
    if (!line || !line[0] || _HasCrlfOrCtl(line)) return false;
    const char* colon = DStdLib::strchr(line, ':');
    if (!colon || colon == line) return false;
    m_extraHeaders.Append(line);
    m_extraHeaders.Append("\r\n");
    return true;
}

DVoid DHttpClient::ClearHeaders()
{
    m_extraHeaders.Zero();
    m_extraHeaders.Empty();
}

DVoid DHttpClient::SetHTTPProxy(const char* host, DUInt16 port)
{
    ClearSOCKS5Proxy();
    ClearSOCKS4Proxy();
    if (!host || !host[0] || port == 0)
    {
        ClearHTTPProxy();
        return;
    }
    m_proxyMode = kProxyHttp;
    m_proxyHost = host;
    m_proxyPort = port;
}

DVoid DHttpClient::SetHTTPProxyAuthBasic(const char* userpass)
{
    m_proxyAuthHeader.Zero();
    m_proxyAuthHeader.Empty();
    if (!userpass || !userpass[0]) return;
    DStringA b64 = _Base64Encode((const DByte*)userpass, (DInt32)DStdLib::strlen(userpass));
    if (!b64.IsEmpty())
    {
        m_proxyAuthHeader = "Basic ";
        m_proxyAuthHeader.Append(b64);
        b64.Zero();
    }
}

DVoid DHttpClient::ClearHTTPProxy()
{
    if (m_proxyMode == kProxyHttp) m_proxyMode = kProxyNone;
    m_proxyHost.Empty();
    m_proxyPort = 0;
    m_proxyAuthHeader.Zero();
    m_proxyAuthHeader.Empty();
}

DVoid DHttpClient::SetSOCKS5Proxy(const char* host, DUInt16 port, const char* user, const char* pass)
{
    ClearHTTPProxy();
    ClearSOCKS4Proxy();
    if (!host || !host[0] || port == 0)
    {
        ClearSOCKS5Proxy();
        return;
    }
    m_proxyMode = kProxySocks5;
    m_proxyHost = host;
    m_proxyPort = port;
    m_proxyUser.Zero();
    m_proxyPass.Zero();
    m_proxyUser = user ? DStringA(user) : DStringA();
    m_proxyPass = pass ? DStringA(pass) : DStringA();
}

DVoid DHttpClient::ClearSOCKS5Proxy()
{
    if (m_proxyMode == kProxySocks5) m_proxyMode = kProxyNone;
    m_proxyHost.Empty();
    m_proxyPort = 0;
    m_proxyUser.Zero();
    m_proxyUser.Empty();
    m_proxyPass.Zero();
    m_proxyPass.Empty();
}

DVoid DHttpClient::SetSOCKS4Proxy(const char* host, DUInt16 port, const char* userid, DBool remoteResolve)
{
    ClearHTTPProxy();
    ClearSOCKS5Proxy();
    if (!host || !host[0] || port == 0)
    {
        ClearSOCKS4Proxy();
        return;
    }
    m_proxyMode = kProxySocks4;
    m_proxyHost = host;
    m_proxyPort = port;
    m_proxyUser.Zero();
    m_proxyUser = userid ? DStringA(userid) : DStringA();
    m_socks4RemoteResolve = remoteResolve;
}

DVoid DHttpClient::ClearSOCKS4Proxy()
{
    if (m_proxyMode == kProxySocks4) m_proxyMode = kProxyNone;
    m_proxyHost.Empty();
    m_proxyPort = 0;
    m_proxyUser.Zero();
    m_proxyUser.Empty();
}

DBool DHttpClient::CoGet(const char* url, DHttpResponse& outResp, DUInt32 timeoutMs)
{
    return _CoRequest("GET", url, NULL, 0, NULL, outResp, timeoutMs);
}

DBool DHttpClient::CoPost(const char* url, const DByte* body, DInt32 bodySize, const char* contentType,
                          DHttpResponse& outResp, DUInt32 timeoutMs)
{
    return _CoRequest("POST", url, body, bodySize, contentType, outResp, timeoutMs);
}

DBool DHttpClient::_CoRequest(const char* method, const char* url, const DByte* body, DInt32 bodySize,
                              const char* contentType, DHttpResponse& outResp, DUInt32 timeoutMs)
{
    DStringA curUrl(url ? url : "");
    DStringA curMethod(method ? method : "GET");
    const DByte* curBody = body;
    DInt32 curBodySize = bodySize;
    const char* curCt = contentType;

    for (DInt32 hop = 0; hop <= m_maxRedirects; ++hop)
    {
        outResp = DHttpResponse();
        outResp.redirectCount = hop;
        if (!_CoRequestOnce(curMethod.GetStr(), curUrl.GetStr(), curBody, curBodySize, curCt, outResp, timeoutMs))
            return false;

        const DBool isRedir = (outResp.status == 301 || outResp.status == 302 || outResp.status == 303 ||
                               outResp.status == 307 || outResp.status == 308);
        if (!isRedir || outResp.location.IsEmpty() || hop >= m_maxRedirects) return true;

        DStringA nextUrl = DUrlUtil::ResolveRelative(curUrl.GetStr(), outResp.location.GetStr());
        if (nextUrl.IsEmpty()) return true;
        // Never downgrade HTTPS -> HTTP across redirects
        if (curUrl.StartsWith("https://") && !nextUrl.StartsWith("https://")) return false;
        curUrl = nextUrl;
        if (outResp.status == 301 || outResp.status == 302 || outResp.status == 303)
        {
            curMethod = "GET";
            curBody = NULL;
            curBodySize = 0;
            curCt = NULL;
        }
    }
    return true;
}

DBool DHttpClient::_CoRequestOnce(const char* method, const char* url, const DByte* body, DInt32 bodySize,
                                  const char* contentType, DHttpResponse& outResp, DUInt32 timeoutMs)
{
    if (!m_loop || !method || !method[0] || !url || !url[0]) return false;
    if (bodySize < 0 || (bodySize > 0 && body == NULL)) return false;

    _ParsedUrl u;
    if (!_ParseHttpUrl(url, u)) return false;

    const DUInt32 effTimeout = (timeoutMs > 0) ? timeoutMs : 15000u;
    const DUInt64 deadlineMs = DBaseAPI::MonotonicMs() + (DUInt64)effTimeout;

    _Transport tr;
    if (u.isHttps)
    {
        tr.ssl = ::new (DNewNothrow) DAsyncSSLClient(m_loop);
        if (!tr.ssl) return false;
        if (m_insecureSkipVerify)
            tr.ssl->SetInsecureSkipVerify(true);
        else
            tr.ssl->SetUseSystemTrustRoots(true);

        DBool connOk = false;
        if (m_proxyMode == kProxySocks5)
        {
            const char* pu = m_proxyUser.IsEmpty() ? NULL : m_proxyUser.GetStr();
            const char* pp = m_proxyPass.IsEmpty() ? NULL : m_proxyPass.GetStr();
            connOk = tr.ssl->CoConnectViaSocks5(u.host.GetStr(), u.port, m_proxyHost.GetStr(), m_proxyPort, pu, pp,
                                                effTimeout);
        }
        else if (m_proxyMode == kProxySocks4)
        {
            const char* pu = m_proxyUser.IsEmpty() ? NULL : m_proxyUser.GetStr();
            connOk = tr.ssl->CoConnectViaSocks4(u.host.GetStr(), u.port, m_proxyHost.GetStr(), m_proxyPort, pu,
                                                m_socks4RemoteResolve, effTimeout);
        }
        else if (m_proxyMode == kProxyHttp)
        {
            const char* pa = m_proxyAuthHeader.IsEmpty() ? NULL : m_proxyAuthHeader.GetStr();
            connOk = tr.ssl->CoConnectViaProxy(u.host.GetStr(), u.port, m_proxyHost.GetStr(), m_proxyPort, effTimeout,
                                               pa);
        }
        else
        {
            connOk = tr.ssl->CoConnectHostname(u.host.GetStr(), u.port, effTimeout);
        }
        if (!connOk) return false;
    }
    else
    {
        tr.tcp = ::new (DNewNothrow) DAsyncTcpConn(m_loop);
        if (!tr.tcp) return false;
        DBool connOk = false;
        if (m_proxyMode == kProxySocks5)
        {
            const char* pu = m_proxyUser.IsEmpty() ? NULL : m_proxyUser.GetStr();
            const char* pp = m_proxyPass.IsEmpty() ? NULL : m_proxyPass.GetStr();
            connOk = tr.tcp->CoConnectViaSocks5(u.host.GetStr(), u.port, m_proxyHost.GetStr(), m_proxyPort, pu, pp,
                                                effTimeout);
        }
        else if (m_proxyMode == kProxySocks4)
        {
            const char* pu = m_proxyUser.IsEmpty() ? NULL : m_proxyUser.GetStr();
            connOk = tr.tcp->CoConnectViaSocks4(u.host.GetStr(), u.port, m_proxyHost.GetStr(), m_proxyPort, pu,
                                                m_socks4RemoteResolve, effTimeout);
        }
        else if (m_proxyMode == kProxyHttp)
        {
            connOk = tr.tcp->CoConnectHostname(m_proxyHost.GetStr(), m_proxyPort, effTimeout);
        }
        else
        {
            connOk = tr.tcp->CoConnectHostname(u.host.GetStr(), u.port, effTimeout);
        }
        if (!connOk) return false;
    }

    // Build HTTP/1.1 request
    DStringA req;
    req.Reserve(512);
    req.Append(method);
    req.Append(" ");
    if (!u.isHttps && m_proxyMode == kProxyHttp)
    {
        req.Append("http://");
        req.Append(u.hostHdr);
        req.Append(u.pathQuery);
    }
    else
    {
        req.Append(u.pathQuery);
    }
    req.Append(" HTTP/1.1\r\nHost: ");
    req.Append(u.hostHdr);
    req.Append("\r\n");
    if (!_HeaderPresentCi(m_extraHeaders, "User-Agent")) req.Append("User-Agent: BTCWitWallet/1.0\r\n");
    if (!_HeaderPresentCi(m_extraHeaders, "Connection")) req.Append("Connection: close\r\n");
    if (m_autoDecompress && !_HeaderPresentCi(m_extraHeaders, "Accept-Encoding"))
        req.Append("Accept-Encoding: gzip, deflate\r\n");
    if (!u.isHttps && m_proxyMode == kProxyHttp && !m_proxyAuthHeader.IsEmpty() &&
        !_HeaderPresentCi(m_extraHeaders, "Proxy-Authorization"))
    {
        req.Append("Proxy-Authorization: ");
        req.Append(m_proxyAuthHeader);
        req.Append("\r\n");
    }
    if (contentType && contentType[0] && !_HasCrlfOrCtl(contentType) && !_HeaderPresentCi(m_extraHeaders, "Content-Type"))
    {
        req.Append("Content-Type: ");
        req.Append(contentType);
        req.Append("\r\n");
    }
    if (bodySize > 0 || DStdLib::stricmp(method, "POST") == 0 || DStdLib::stricmp(method, "PUT") == 0)
    {
        if (!_HeaderPresentCi(m_extraHeaders, "Content-Length"))
        {
            req.Append("Content-Length: ");
            req.Append(bodySize);
            req.Append("\r\n");
        }
    }
    if (!m_extraHeaders.IsEmpty()) req.Append(m_extraHeaders);
    req.Append("\r\n");

    if (tr.CoWriteAll((const DByte*)req.GetStr(), req.GetDataLength()) != req.GetDataLength()) return false;
    if (bodySize > 0 && tr.CoWriteAll(body, bodySize) != bodySize) return false;

    // Read response headers + body
    DBuffer raw;
    DInt32 hdrEnd = -1;
    DByte tmp[8192];
    while (hdrEnd < 0)
    {
        const DUInt64 now = DBaseAPI::MonotonicMs();
        if (now >= deadlineMs) return false;
        const DUInt32 rem = (DUInt32)(deadlineMs - now);
        const DInt32 n = tr.CoRead(tmp, (DInt32)sizeof(tmp), rem);
        if (n <= 0) return false;
        if (!raw.Append(tmp, (DUInt32)n)) return false;
        hdrEnd = _FindCrlfCrlf(raw.GetBuf(), (DInt32)raw.GetSize());
        if (hdrEnd < 0 && (DInt32)raw.GetSize() > kMaxHeaderBytes) return false;
    }

    if (!_ParseStatusAndHeaders(raw.GetBuf(), hdrEnd, outResp)) return false;

    DBuffer bodyRaw;
    const DInt32 bodyStart = hdrEnd + 4;
    if ((DInt32)raw.GetSize() > bodyStart)
    {
        const DUInt32 initBody = raw.GetSize() - (DUInt32)bodyStart;
        if ((DInt64)initBody > m_maxResponseBytes && !outResp.chunked) return false;
        if (!bodyRaw.Append(raw.GetBuf() + bodyStart, initBody)) return false;
    }

    if (outResp.chunked)
    {
        while (true)
        {
            DBuffer decoded;
            if (_DecodeChunked(bodyRaw.GetBuf(), (DInt32)bodyRaw.GetSize(), decoded, m_maxResponseBytes))
            {
                bodyRaw = decoded;
                break;
            }
            if ((DInt64)bodyRaw.GetSize() > m_maxResponseBytes + 1024LL * 1024LL) return false;
            const DUInt64 now = DBaseAPI::MonotonicMs();
            if (now >= deadlineMs) return false;
            const DUInt32 rem = (DUInt32)(deadlineMs - now);
            const DInt32 n = tr.CoRead(tmp, (DInt32)sizeof(tmp), rem);
            if (n <= 0) return false;
            if (!bodyRaw.Append(tmp, (DUInt32)n)) return false;
        }
    }
    else if (outResp.contentLength >= 0)
    {
        if (outResp.contentLength > m_maxResponseBytes) return false;
        while ((DInt64)bodyRaw.GetSize() < outResp.contentLength)
        {
            const DUInt64 now = DBaseAPI::MonotonicMs();
            if (now >= deadlineMs)
            {
                outResp.partial = true;
                return false;
            }
            const DUInt32 rem = (DUInt32)(deadlineMs - now);
            const DInt32 n = tr.CoRead(tmp, (DInt32)sizeof(tmp), rem);
            if (n <= 0)
            {
                outResp.partial = true;
                return false;
            }
            if (!bodyRaw.Append(tmp, (DUInt32)n)) return false;
        }
        if ((DInt64)bodyRaw.GetSize() > outResp.contentLength)
            bodyRaw = DBuffer(bodyRaw.GetBuf(), (DUInt32)outResp.contentLength);
    }
    else
    {
        while (true)
        {
            const DUInt64 now = DBaseAPI::MonotonicMs();
            if (now >= deadlineMs) break;
            const DUInt32 rem = (DUInt32)(deadlineMs - now);
            const DInt32 n = tr.CoRead(tmp, (DInt32)sizeof(tmp), rem);
            if (n <= 0) break;
            if ((DInt64)bodyRaw.GetSize() + (DInt64)n > m_maxResponseBytes) return false;
            if (!bodyRaw.Append(tmp, (DUInt32)n)) return false;
        }
    }

    if (m_autoDecompress && bodyRaw.GetSize() > 0 && !outResp.contentEncoding.IsEmpty())
    {
        if (_ContainsTokenCi(outResp.contentEncoding, "gzip"))
        {
            DBuffer dec = DDeflate::InflateGzip(bodyRaw, m_maxResponseBytes);
            if (dec.GetSize() == 0) return false;
            bodyRaw = dec;
        }
        else if (_ContainsTokenCi(outResp.contentEncoding, "deflate"))
        {
            DBuffer dec = DDeflate::InflateZlib(bodyRaw, m_maxResponseBytes);
            if (dec.GetSize() == 0) dec = DDeflate::Inflate(bodyRaw, m_maxResponseBytes);
            if (dec.GetSize() == 0) return false;
            bodyRaw = dec;
        }
    }

    outResp.body = bodyRaw;
    return true;
}
