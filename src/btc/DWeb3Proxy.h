//
//  DWeb3Proxy.h —— Web3 节点客户端共享 HTTP/SOCKS5 代理 URL 校验与注入辅助 (内部 .cpp 专用)
//
//  支持的代理协议:
//    · http://[user:pass@]host[:port]      (HTTP 绝对 URI / HTTPS CONNECT 隧道)
//    · socks5://[user:pass@]host[:port]    (SOCKS5 隧道, 主机名由代理解析防 DNS 泄漏)
//    · socks5h://[user:pass@]host[:port]   (等价 socks5://)
//    · socks4://[user@]host[:port]         (SOCKS4a 隧道)
//    · socks4a://[user@]host[:port]        (等价 socks4://)
//
//  安全红线 (Fail-Closed):
//    · 拒绝任何控制字符 / CR / LF / 空白 / 非空 path 或 query;
//    · 拒绝 https:// 代理 (DHttpClient 对 HTTPS 目标不支持 TLS-in-TLS);
//    · 若用户显式配置了代理但格式非法, 返回 false 拒绝发包, 绝不静默降级直连泄露 IP;
//    · 目标为 loopback (127.x / localhost / [::1]) 时自动绕过外部代理直连本地节点。
//
#pragma once

#include "Base/DStdLib.h"
#include "Base/DString.h"
#include "Client/DHttpClient.h"

namespace DWeb3ProxyDetail
{
static inline DBool IsPrefixCi(DCStr s, DCStr prefix, DInt32 prefixLen)
{
    for (DInt32 i = 0; i < prefixLen; ++i)
    {
        char a = s[i];
        char b = prefix[i];
        if (a == 0) return false;
        if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
        if (a != b) return false;
    }
    return true;
}

static inline DBool IsLoopbackHost(const DStringA& host)
{
    if (host.CompareNoCase("localhost") == 0) return true;
    if (host == "::1" || host == "[::1]") return true;
    // 严格校验 IPv4 127.a.b.c (4 个十进制 0..255 段), 拒绝 127.evil.com 等伪造域名
    DCStr s = host.GetStr();
    const DInt32 len = host.GetDataLength();
    if (len < 7 || len > 15 || DStdLib::strncmp(s, "127.", 4) != 0) return false;
    DInt32 pos = 4;
    for (DInt32 oct = 1; oct < 4; ++oct)
    {
        if (pos >= len) return false;
        DInt32 digits = 0;
        DUInt32 val = 0;
        if (s[pos] == '0' && pos + 1 < len && s[pos + 1] >= '0' && s[pos + 1] <= '9') return false;
        while (pos < len && s[pos] >= '0' && s[pos] <= '9')
        {
            val = val * 10u + (DUInt32)(s[pos] - '0');
            ++digits;
            ++pos;
            if (digits > 3 || val > 255u) return false;
        }
        if (digits == 0) return false;
        if (oct < 3)
        {
            if (pos >= len || s[pos] != '.') return false;
            ++pos;
        }
    }
    return pos == len;
}

enum ProxyKind
{
    kProxyNone = 0,
    kProxyHttp = 1,
    kProxySocks5 = 2,
    kProxySocks4 = 3
};

struct ParsedProxy
{
    ProxyKind kind;
    DStringA host;
    DUInt16 port;
    DStringA userInfo;  // "user:pass" 或 "user"

    ParsedProxy() : kind(kProxyNone), port(0) {}
    ~ParsedProxy()
    {
        userInfo.Zero();
    }
};

static inline DBool ParseProxyUrl(DCStr rawUrl, ParsedProxy& out, DStringA* errOut)
{
    out.kind = kProxyNone;
    out.host.Empty();
    out.port = 0;
    out.userInfo.Zero();
    out.userInfo.Empty();

    if (rawUrl == NULL) return true;
    DStringA p(rawUrl);
    p.Trim();
    if (p.IsEmpty()) return true;

    const DInt32 n = p.GetDataLength();
    if (n > 512)
    {
        p.Zero();
        if (errOut) *errOut = "Proxy URL is too long";
        return false;
    }
    for (DInt32 i = 0; i < n; ++i)
    {
        const DByte c = (DByte)p.GetStr()[i];
        if (c < 0x21 || c > 0x7E)
        {
            p.Zero();
            if (errOut) *errOut = "Proxy URL contains whitespace or invalid control characters";
            return false;
        }
    }

    DCStr s = p.GetStr();
    DInt32 schemeLen = 0;
    if (IsPrefixCi(s, "http://", 7))
    {
        out.kind = kProxyHttp;
        schemeLen = 7;
    }
    else if (IsPrefixCi(s, "socks5://", 9))
    {
        out.kind = kProxySocks5;
        schemeLen = 9;
    }
    else if (IsPrefixCi(s, "socks5h://", 10))
    {
        out.kind = kProxySocks5;
        schemeLen = 10;
    }
    else if (IsPrefixCi(s, "socks4://", 9))
    {
        out.kind = kProxySocks4;
        schemeLen = 9;
    }
    else if (IsPrefixCi(s, "socks4a://", 10))
    {
        out.kind = kProxySocks4;
        schemeLen = 10;
    }
    else if (IsPrefixCi(s, "https://", 8))
    {
        p.Zero();
        if (errOut) *errOut = "https:// proxies are not supported; use an http:// or socks5:// proxy URL";
        return false;
    }
    else
    {
        p.Zero();
        if (errOut)
            *errOut =
                "Proxy URL must start with http:// or socks5:// (e.g. http://127.0.0.1:7890 or socks5://127.0.0.1:10808)";
        return false;
    }

    DStringA rest(s + schemeLen, n - schemeLen);
    p.Zero();

    // 仅允许可选的单个末尾 '/', 拒绝路径或查询参数
    DInt32 slash = rest.Find('/');
    if (slash >= 0)
    {
        if (slash != rest.GetDataLength() - 1)
        {
            rest.Zero();
            if (errOut) *errOut = "Proxy URL must not contain a path or query string";
            return false;
        }
        DStringA trimmed(rest.GetStr(), slash);
        rest.Zero();
        rest = static_cast<DStringA&&>(trimmed);
    }
    if (rest.Find('?') >= 0 || rest.Find('#') >= 0)
    {
        rest.Zero();
        if (errOut) *errOut = "Proxy URL must not contain query parameters or fragments";
        return false;
    }

    // 找最后一个 '@' 拆分 user:pass@host:port
    DInt32 at = -1;
    for (DInt32 i = rest.GetDataLength() - 1; i >= 0; --i)
    {
        if (rest.GetStr()[i] == '@')
        {
            at = i;
            break;
        }
    }
    DStringA hostPort;
    if (at >= 0)
    {
        out.userInfo = DStringA(rest.GetStr(), at);
        hostPort = DStringA(rest.GetStr() + at + 1, rest.GetDataLength() - at - 1);
    }
    else
    {
        hostPort = rest;
    }
    rest.Zero();

    if (hostPort.IsEmpty())
    {
        if (errOut) *errOut = "Proxy host is empty";
        return false;
    }

    DStringA portStr;
    if (hostPort.GetStr()[0] == '[')
    {
        DInt32 rb = hostPort.Find(']');
        if (rb <= 1)
        {
            if (errOut) *errOut = "Invalid IPv6 address in proxy URL";
            return false;
        }
        out.host = DStringA(hostPort.GetStr() + 1, rb - 1);
        if (rb + 1 < hostPort.GetDataLength())
        {
            if (hostPort.GetStr()[rb + 1] != ':')
            {
                if (errOut) *errOut = "Invalid port format in proxy URL";
                return false;
            }
            portStr = DStringA(hostPort.GetStr() + rb + 2, hostPort.GetDataLength() - rb - 2);
        }
    }
    else
    {
        DInt32 colon = hostPort.Find(':');
        if (colon >= 0)
        {
            out.host = DStringA(hostPort.GetStr(), colon);
            portStr = DStringA(hostPort.GetStr() + colon + 1, hostPort.GetDataLength() - colon - 1);
        }
        else
        {
            out.host = hostPort;
        }
    }

    if (out.host.IsEmpty() || (out.host.Find(':') >= 0 && hostPort.GetStr()[0] != '['))
    {
        if (errOut) *errOut = "Invalid proxy hostname";
        return false;
    }

    if (portStr.IsEmpty())
    {
        out.port = (out.kind == kProxyHttp) ? (DUInt16)8080u : (DUInt16)1080u;
    }
    else
    {
        DUInt32 pv = 0;
        for (DInt32 i = 0; i < portStr.GetDataLength(); ++i)
        {
            char c = portStr.GetStr()[i];
            if (c < '0' || c > '9')
            {
                if (errOut) *errOut = "Proxy port must be a number in 1..65535";
                return false;
            }
            pv = pv * 10u + (DUInt32)(c - '0');
            if (pv > 65535u)
            {
                if (errOut) *errOut = "Proxy port is out of range (1..65535)";
                return false;
            }
        }
        if (pv == 0u)
        {
            if (errOut) *errOut = "Proxy port must be a number in 1..65535";
            return false;
        }
        out.port = (DUInt16)pv;
    }
    return true;
}
}  // namespace DWeb3ProxyDetail

static inline DBool DWeb3IsLoopbackUrl(DCStr url)
{
    if (url == NULL || url[0] == 0) return false;
    DCStr p = url;
    if (DWeb3ProxyDetail::IsPrefixCi(p, "https://", 8))
        p += 8;
    else if (DWeb3ProxyDetail::IsPrefixCi(p, "http://", 7))
        p += 7;
    else
        return false;

    // 截取 authority 段直到 '/', '?', '#'
    DCStr end = p;
    while (*end != 0 && *end != '/' && *end != '?' && *end != '#')
    {
        if (*end == '\\' || (DByte)(*end) < 0x21u || (DByte)(*end) > 0x7Eu) return false;
        ++end;
    }
    DStringA auth(p, (DInt32)(end - p));
    DInt32 at = -1;
    for (DInt32 i = auth.GetDataLength() - 1; i >= 0; --i)
    {
        if (auth.GetStr()[i] == '@')
        {
            at = i;
            break;
        }
    }
    if (at >= 0) auth = DStringA(auth.GetStr() + at + 1, auth.GetDataLength() - at - 1);
    DStringA host;
    if (!auth.IsEmpty() && auth.GetStr()[0] == '[')
    {
        DInt32 rb = auth.Find(']');
        if (rb <= 1) return false;
        if (rb + 1 < auth.GetDataLength() && auth.GetStr()[rb + 1] != ':') return false;
        host = DStringA(auth.GetStr() + 1, rb - 1);
    }
    else
    {
        DInt32 colon = auth.Find(':');
        host = (colon >= 0) ? DStringA(auth.GetStr(), colon) : auth;
    }
    return DWeb3ProxyDetail::IsLoopbackHost(host);
}

static inline DBool DWeb3ValidateProxyUrl(DCStr rawUrl, DStringA* errOut = NULL)
{
    DWeb3ProxyDetail::ParsedProxy parsed;
    return DWeb3ProxyDetail::ParseProxyUrl(rawUrl, parsed, errOut);
}

static inline DBool DWeb3ApplyProxy(DHttpClient& http, DCStr proxyUrl, DCStr targetUrl, DStringA* errOut = NULL)
{
    if (proxyUrl == NULL || proxyUrl[0] == 0) return true;
    DWeb3ProxyDetail::ParsedProxy parsed;
    if (!DWeb3ProxyDetail::ParseProxyUrl(proxyUrl, parsed, errOut)) return false;
    if (parsed.kind == DWeb3ProxyDetail::kProxyNone) return true;
    if (DWeb3IsLoopbackUrl(targetUrl)) return true;

    if (parsed.kind == DWeb3ProxyDetail::kProxySocks5)
    {
        DStringA u, pw;
        if (!parsed.userInfo.IsEmpty())
        {
            DInt32 c = parsed.userInfo.Find(':');
            if (c >= 0)
            {
                u = DStringA(parsed.userInfo.GetStr(), c);
                pw = DStringA(parsed.userInfo.GetStr() + c + 1, parsed.userInfo.GetDataLength() - c - 1);
            }
            else
            {
                u = parsed.userInfo;
            }
        }
        http.SetSOCKS5Proxy(parsed.host.GetStr(), parsed.port, u.IsEmpty() ? NULL : u.GetStr(),
                            pw.IsEmpty() ? NULL : pw.GetStr());
        u.Zero();
        pw.Zero();
    }
    else if (parsed.kind == DWeb3ProxyDetail::kProxySocks4)
    {
        DStringA u;
        if (!parsed.userInfo.IsEmpty())
        {
            DInt32 c = parsed.userInfo.Find(':');
            u = (c >= 0) ? DStringA(parsed.userInfo.GetStr(), c) : parsed.userInfo;
        }
        http.SetSOCKS4Proxy(parsed.host.GetStr(), parsed.port, u.IsEmpty() ? NULL : u.GetStr(), true);
        u.Zero();
    }
    else
    {
        http.SetHTTPProxy(parsed.host.GetStr(), parsed.port);
        if (!parsed.userInfo.IsEmpty()) http.SetHTTPProxyAuthBasic(parsed.userInfo.GetStr());
    }
    return true;
}
