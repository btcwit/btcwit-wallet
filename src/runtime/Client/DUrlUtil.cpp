//
//  DUrlUtil.cpp — RFC 3986 URL encode/decode.
//

#include "DUrlUtil.h"
#include "Base/DStdLib.h"
#include "Base/DMemAlloc.h"


static const char* HEX_DIGITS = "0123456789ABCDEF";

static inline DBool _IsUnreserved(DByte c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' ||
           c == '_' || c == '~';
}

static inline DInt32 _HexVal(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}


DStringA DUrlUtil::Encode(const char* s, DBool plusForSpace)
{
    if (s == NULL) return DStringA("");
    return Encode(s, (DInt32)DStdLib::strlen(s), plusForSpace);
}

DStringA DUrlUtil::Encode(const char* s, DInt32 len, DBool plusForSpace)
{
    if (s == NULL || len <= 0) return DStringA("");
    // Worst case: 每字节 → "%HH" 3x.
    if (len > (0x7FFFFFFF - 1) / 3) return DStringA();
    DInt32 cap = len * 3 + 1;
    char* buf = (char*)DALLOC(cap);
    if (buf == NULL) return DStringA();
    DInt32 oi = 0;
    for (DInt32 i = 0; i < len; ++i)
    {
        DByte c = (DByte)s[i];
        if (_IsUnreserved(c))
        {
            buf[oi++] = (char)c;
        }
        else if (c == ' ' && plusForSpace)
        {
            buf[oi++] = '+';
        }
        else
        {
            buf[oi++] = '%';
            buf[oi++] = HEX_DIGITS[(c >> 4) & 0xF];
            buf[oi++] = HEX_DIGITS[c & 0xF];
        }
    }
    buf[oi] = 0;
    DStringA result(buf, oi);
    DFREE(buf);
    return result;
}


DStringA DUrlUtil::Decode(const char* s)
{
    if (s == NULL) return DStringA("");
    return Decode(s, (DInt32)DStdLib::strlen(s));
}

DStringA DUrlUtil::Decode(const char* s, DInt32 len)
{
    if (s == NULL || len <= 0) return DStringA("");
    if (len == 0x7FFFFFFF) return DStringA();
    char* buf = (char*)DALLOC(len + 1);
    if (buf == NULL) return DStringA();
    DInt32 oi = 0;
    for (DInt32 i = 0; i < len; ++i)
    {
        char c = s[i];
        if (c == '+')
        {
            buf[oi++] = ' ';
        }
        else if (c == '%' && i + 2 < len)
        {
            DInt32 hi = _HexVal(s[i + 1]);
            DInt32 lo = _HexVal(s[i + 2]);
            if (hi >= 0 && lo >= 0)
            {
                buf[oi++] = (char)((hi << 4) | lo);
                i += 2;
            }
            else
            {
                // 非 hex, 保留原文 (容错)
                buf[oi++] = c;
            }
        }
        else
        {
            buf[oi++] = c;
        }
    }
    buf[oi] = 0;
    DStringA result(buf, oi);
    DFREE(buf);
    return result;
}


DInt32 DUrlUtil::ParseFormPairs(const char* s, DInt32 sLen, DStringA* outKeys, DStringA* outVals, DInt32 maxPairs)
{
    if (s == NULL || outKeys == NULL || outVals == NULL || maxPairs <= 0)
    {
        return 0;
    }
    if (sLen < 0) sLen = (DInt32)DStdLib::strlen(s);
    if (sLen <= 0) return 0;

    DInt32 nPairs = 0;
    DInt32 segStart = 0;
    for (DInt32 i = 0; i <= sLen; ++i)
    {
        // '&' 或 串尾 = 一个 segment 边界.
        if (i == sLen || s[i] == '&')
        {
            DInt32 segLen = i - segStart;
            if (segLen > 0 && nPairs < maxPairs)
            {
                // segment 内找 '='.
                DInt32 eq = -1;
                for (DInt32 k = segStart; k < i; ++k)
                {
                    if (s[k] == '=')
                    {
                        eq = k;
                        break;
                    }
                }
                if (eq < 0)
                {
                    // 没 '=' → key=seg, val="".
                    outKeys[nPairs] = Decode(s + segStart, segLen);
                    outVals[nPairs] = DStringA("");
                }
                else
                {
                    DInt32 keyLen = eq - segStart;
                    DInt32 valLen = i - (eq + 1);
                    outKeys[nPairs] = Decode(s + segStart, keyLen);
                    outVals[nPairs] = Decode(s + eq + 1, valLen);
                }
                ++nPairs;
            }
            segStart = i + 1;
        }
    }
    return nPairs;
}


// ============================================================================
// RFC 3986 的结构化操作 (internal issue tracker)
// ============================================================================

static inline DBool _IsSchemeStart(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static inline DBool _IsSchemeChar(char c)
{
    return _IsSchemeStart(c) || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.';
}

static inline char _LowerAscii(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

static inline char _UpperHex(char c)
{
    return (c >= 'a' && c <= 'f') ? (char)(c - 32) : c;
}

// "remove the last segment and its preceding '/' from output buffer" (§5.2.4 2C).
// 没有 '/' 就整个清空 —— 越过根的 ".." 丢掉, 不往上跑。
static DVoid _PopLastSegment(DStringA& out)
{
    const char* p = out.GetStr();
    DInt32 n = out.GetDataLength();
    for (DInt32 i = n - 1; i >= 0; i--)
    {
        if (p[i] == '/')
        {
            out = DStringA(p, i);
            return;
        }
    }
    out = DStringA("");
}

// §5.2.3 merge: 把相对路径接到 base 路径的"目录"后面。
static DStringA _MergePath(const DUrlUtil::Parts& base, const char* refPath)
{
    if (base.hasAuthority && base.path.GetDataLength() == 0)
    {
        DStringA r = "/";
        r += refPath;
        return r;
    }
    const char* bp = base.path.GetStr();
    DInt32 n = base.path.GetDataLength();
    DStringA r;
    for (DInt32 i = n - 1; i >= 0; i--)
    {
        if (bp[i] == '/')
        {
            r = DStringA(bp, i + 1);
            break;
        }
    }
    r += refPath;
    return r;
}

DBool DUrlUtil::Split(const char* url, Parts* out)
{
    if (url == NULL || out == NULL) return false;
    *out = Parts();
    DInt32 n = (DInt32)DStdLib::strlen(url);
    DInt32 i = 0;

    // scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":"  (§3.1)
    // 冒号之前必须全合法才算 scheme —— "/a:b" 或 "a/b:c" 里的冒号是路径的一部分。
    if (n > 0 && _IsSchemeStart(url[0]))
    {
        DInt32 j = 1;
        while (j < n && _IsSchemeChar(url[j]))
            j++;
        if (j < n && url[j] == ':')
        {
            out->scheme = DStringA(url, j);
            i = j + 1;
        }
    }

    // authority: "//" 起, 到下一个 '/' '?' '#' 为止 (§3.2)
    if (i + 1 < n && url[i] == '/' && url[i + 1] == '/')
    {
        i += 2;
        DInt32 j = i;
        while (j < n && url[j] != '/' && url[j] != '?' && url[j] != '#')
            j++;
        out->authority = DStringA(url + i, j - i);
        out->hasAuthority = true;
        i = j;
    }

    // path: 到 '?' 或 '#' (§3.3)
    {
        DInt32 j = i;
        while (j < n && url[j] != '?' && url[j] != '#')
            j++;
        out->path = DStringA(url + i, j - i);
        i = j;
    }

    if (i < n && url[i] == '?')
    {
        DInt32 j = i + 1;
        while (j < n && url[j] != '#')
            j++;
        out->query = DStringA(url + i + 1, j - i - 1);
        out->hasQuery = true;
        i = j;
    }
    if (i < n && url[i] == '#')
    {
        out->fragment = DStringA(url + i + 1, n - i - 1);
        out->hasFragment = true;
    }
    return true;
}

DStringA DUrlUtil::Join(const Parts& p)
{
    DStringA r;
    if (p.scheme.GetDataLength() > 0)
    {
        r += p.scheme;
        r += ':';
    }
    if (p.hasAuthority)
    {
        r += "//";
        r += p.authority;
    }
    r += p.path;
    if (p.hasQuery)
    {
        r += '?';
        r += p.query;
    }
    if (p.hasFragment)
    {
        r += '#';
        r += p.fragment;
    }
    return r;
}

DStringA DUrlUtil::RemoveDotSegments(const char* path)
{
    if (path == NULL) return DStringA("");
    DInt32 n = (DInt32)DStdLib::strlen(path);
    DStringA out;
    DInt32 i = 0;

    // §5.2.4 的循环, 一条一条照着来。**不能**写成字符串替换: "/a/b/../../../c"
    // 要得到 "/c", 那要求 ".." 真的去弹已经输出的段, 而不是就地消一对。
    while (i < n)
    {
        DInt32 rem = n - i;
        // 2A: 前缀 "../" 或 "./" —— 直接扔 (相对路径开头的 ".." 没有可弹的东西)
        if (rem >= 3 && path[i] == '.' && path[i + 1] == '.' && path[i + 2] == '/')
        {
            i += 3;
            continue;
        }
        if (rem >= 2 && path[i] == '.' && path[i + 1] == '/')
        {
            i += 2;
            continue;
        }
        // 2B: "/./" → "/";  结尾的 "/." → "/"
        if (rem >= 3 && path[i] == '/' && path[i + 1] == '.' && path[i + 2] == '/')
        {
            i += 2;  // 留下那个 '/' 给 2E
            continue;
        }
        if (rem == 2 && path[i] == '/' && path[i + 1] == '.')
        {
            out += '/';
            break;
        }
        // 2C: "/../" → "/" 且弹一段;  结尾的 "/.." 同理
        if ((rem >= 4 && path[i] == '/' && path[i + 1] == '.' && path[i + 2] == '.' && path[i + 3] == '/') ||
            (rem == 3 && path[i] == '/' && path[i + 1] == '.' && path[i + 2] == '.'))
        {
            _PopLastSegment(out);
            if (rem == 3)
            {
                out += '/';
                break;
            }
            i += 3;  // 留下那个 '/' 给 2E
            continue;
        }
        // 2D: 整个输入就是 "." 或 ".." → 扔掉
        if ((rem == 1 && path[i] == '.') || (rem == 2 && path[i] == '.' && path[i + 1] == '.'))
        {
            break;
        }
        // 2E: 把第一段 (含开头的 '/') 搬到输出
        DInt32 j = i;
        if (path[j] == '/') j++;
        while (j < n && path[j] != '/')
            j++;
        out.Append(path + i, j - i);
        i = j;
    }
    return out;
}

DStringA DUrlUtil::ResolveRelative(const char* base, const char* ref)
{
    if (ref == NULL) return DStringA(base != NULL ? base : "");
    if (base == NULL) return DStringA(ref);

    Parts B, R, T;
    if (!Split(base, &B) || !Split(ref, &R)) return DStringA(ref);

    // §5.2.2 的伪码, 一个分支不少地照抄。走的是 strict 那一档 ——
    // 非 strict 的"ref 的 scheme 跟 base 一样就当没写"是为了兼容老实现的, RFC 建议别要。
    if (R.scheme.GetDataLength() > 0)
    {
        T.scheme = R.scheme;
        T.authority = R.authority;
        T.hasAuthority = R.hasAuthority;
        T.path = RemoveDotSegments(R.path.GetStr());
        T.query = R.query;
        T.hasQuery = R.hasQuery;
    }
    else
    {
        if (R.hasAuthority)
        {
            T.authority = R.authority;
            T.hasAuthority = true;
            T.path = RemoveDotSegments(R.path.GetStr());
            T.query = R.query;
            T.hasQuery = R.hasQuery;
        }
        else
        {
            if (R.path.GetDataLength() == 0)
            {
                T.path = B.path;
                if (R.hasQuery)
                {
                    T.query = R.query;
                    T.hasQuery = true;
                }
                else
                {
                    T.query = B.query;
                    T.hasQuery = B.hasQuery;
                }
            }
            else
            {
                if (R.path.GetStr()[0] == '/')
                {
                    T.path = RemoveDotSegments(R.path.GetStr());
                }
                else
                {
                    DStringA merged = _MergePath(B, R.path.GetStr());
                    T.path = RemoveDotSegments(merged.GetStr());
                }
                T.query = R.query;
                T.hasQuery = R.hasQuery;
            }
            T.authority = B.authority;
            T.hasAuthority = B.hasAuthority;
        }
        T.scheme = B.scheme;
    }
    T.fragment = R.fragment;
    T.hasFragment = R.hasFragment;
    return Join(T);
}

DStringA DUrlUtil::Normalize(const char* url)
{
    if (url == NULL) return DStringA("");
    Parts p;
    if (!Split(url, &p)) return DStringA(url);

    // scheme 转小写 (§6.2.2.1)
    {
        DStringA s;
        const char* q = p.scheme.GetStr();
        DInt32 qn = p.scheme.GetDataLength();
        for (DInt32 i = 0; i < qn; i++)
            s += _LowerAscii(q[i]);
        p.scheme = s;
    }

    // authority: host 转小写 + 去默认端口 (§6.2.2.1 / §6.2.3)。
    // userinfo **原样不动** —— 用户名和密码是大小写敏感的。
    if (p.hasAuthority)
    {
        const char* a = p.authority.GetStr();
        DInt32 an = p.authority.GetDataLength();
        DInt32 at = -1;
        for (DInt32 i = 0; i < an; i++)
        {
            if (a[i] == '@') at = i;  // 取**最后**一个 '@': userinfo 里允许出现 %40 之外的转义形态
        }
        DStringA user = (at >= 0) ? DStringA(a, at + 1) : DStringA("");
        DStringA hostPort = (at >= 0) ? DStringA(a + at + 1, an - at - 1) : p.authority;

        // 端口 = 最后一个不在 "[]" 里的 ':' 之后。IPv6 字面量 "[::1]:8080" 里的冒号不算。
        const char* hp = hostPort.GetStr();
        DInt32 hn = hostPort.GetDataLength();
        DInt32 colon = -1;
        DBool inBracket = false;
        for (DInt32 i = 0; i < hn; i++)
        {
            if (hp[i] == '[')
                inBracket = true;
            else if (hp[i] == ']')
                inBracket = false;
            else if (hp[i] == ':' && !inBracket)
                colon = i;
        }
        DStringA host = (colon >= 0) ? DStringA(hp, colon) : hostPort;
        DStringA port = (colon >= 0) ? DStringA(hp + colon + 1, hn - colon - 1) : DStringA("");

        DStringA lowerHost;
        {
            const char* q = host.GetStr();
            DInt32 qn = host.GetDataLength();
            for (DInt32 i = 0; i < qn; i++)
                lowerHost += _LowerAscii(q[i]);
        }
        const char* sc = p.scheme.GetStr();
        DBool defPort = (DStdLib::strcmp(port.GetStr(), "80") == 0 &&
                         (DStdLib::strcmp(sc, "http") == 0 || DStdLib::strcmp(sc, "ws") == 0)) ||
                        (DStdLib::strcmp(port.GetStr(), "443") == 0 &&
                         (DStdLib::strcmp(sc, "https") == 0 || DStdLib::strcmp(sc, "wss") == 0));
        DStringA res = user;
        res += lowerHost;
        if (port.GetDataLength() > 0 && !defPort)
        {
            res += ':';
            res += port;
        }
        p.authority = res;
    }

    // 百分号转义归一 (§6.2.2.2): 十六进制字母转大写; unreserved 的解回字面量。
    // 其它转义**不动** —— "%2F" 解开就变成路径分隔符了, 那是改语义不是归一。
    for (DInt32 which = 0; which < 3; which++)
    {
        DStringA* t = (which == 0) ? &p.path : ((which == 1) ? &p.query : &p.fragment);
        const char* q = t->GetStr();
        DInt32 qn = t->GetDataLength();
        DStringA r;
        DInt32 i = 0;
        while (i < qn)
        {
            if (q[i] == '%' && i + 2 < qn && _HexVal(q[i + 1]) >= 0 && _HexVal(q[i + 2]) >= 0)
            {
                DInt32 v = _HexVal(q[i + 1]) * 16 + _HexVal(q[i + 2]);
                if (_IsUnreserved((DByte)v))
                {
                    r += (char)v;
                }
                else
                {
                    r += '%';
                    r += _UpperHex(q[i + 1]);
                    r += _UpperHex(q[i + 2]);
                }
                i += 3;
            }
            else
            {
                r += q[i];
                i++;
            }
        }
        *t = r;
    }

    p.path = RemoveDotSegments(p.path.GetStr());
    // 有 authority 而路径为空 → "/" (§6.2.3: http://x 与 http://x/ 等价)
    if (p.hasAuthority && p.path.GetDataLength() == 0) p.path = "/";
    return Join(p);
}

DStringA DUrlUtil::SetComponent(const char* url, Component which, const char* value)
{
    if (url == NULL) return DStringA("");
    Parts p;
    if (!Split(url, &p)) return DStringA(url);
    switch (which)
    {
        case kScheme:
            p.scheme = (value != NULL) ? value : "";
            break;
        case kAuthority:
            p.authority = (value != NULL) ? value : "";
            p.hasAuthority = (value != NULL);
            break;
        case kPath:
            p.path = (value != NULL) ? value : "";
            break;
        case kQuery:
            p.query = (value != NULL) ? value : "";
            p.hasQuery = (value != NULL);
            break;
        case kFragment:
            p.fragment = (value != NULL) ? value : "";
            p.hasFragment = (value != NULL);
            break;
        default:
            break;
    }
    return Join(p);
}
