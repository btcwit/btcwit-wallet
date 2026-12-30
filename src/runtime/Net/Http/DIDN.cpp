//
//  DIDN.cpp — IDNA + Punycode (RFC 3492)。
//

#include "DIDN.h"
#include "Base/DStdLib.h"

// RFC 3492 §5 Bootstring 参数 (punycode).
static const DInt32 kBase = 36;
static const DInt32 kTMin = 1;
static const DInt32 kTMax = 26;
static const DInt32 kSkew = 38;
static const DInt32 kDamp = 700;
static const DInt32 kInitBias = 72;
static const DInt32 kInitN = 128;

static DInt32 _Threshold(DInt32 k, DInt32 bias)
{
    if (k <= bias + kTMin) return kTMin;
    if (k >= bias + kTMax) return kTMax;
    return k - bias;
}

// 全 32-bit (RFC 3492 punycode_uint = uint32); 避免 x86 no-CRT 缺 64-bit 除法 helper (__alldvrm)。
static DInt32 _Adapt(DUInt32 delta, DInt32 numPoints, DBool firstTime)
{
    delta = firstTime ? (delta / (DUInt32)kDamp) : (delta / 2u);
    delta += delta / (DUInt32)numPoints;
    DInt32 k = 0;
    while (delta > (DUInt32)(((kBase - kTMin) * kTMax) / 2))
    {
        delta /= (DUInt32)(kBase - kTMin);
        k += kBase;
    }
    return k + (DInt32)(((DUInt32)(kBase - kTMin + 1) * delta) / (delta + (DUInt32)kSkew));
}

static char _Digit2Char(DInt32 d)  // 0..25→a-z, 26..35→0-9
{
    return (d < 26) ? (char)('a' + d) : (char)('0' + d - 26);
}

static DInt32 _Char2Digit(char c)
{
    if (c >= 'a' && c <= 'z') return c - 'a';
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= '0' && c <= '9') return c - '0' + 26;
    return -1;
}

DStringA DIDN::PunycodeEncode(const DInt32* cps, DInt32 n)
{
    if (cps == NULL || n <= 0) return DStringA();
    DStringA out;

    // 先输出所有 basic (ASCII) 码点, 按原序。
    DInt32 b = 0;
    for (DInt32 i = 0; i < n; i++)
    {
        if (cps[i] < 0 || cps[i] > 0x10FFFF || (cps[i] >= 0xD800 && cps[i] <= 0xDFFF)) return DStringA();
        if (cps[i] < 0x80)
        {
            char c = (char)cps[i];
            out += DStringA(&c, 1);
            b++;
        }
    }
    DInt32 h = b;
    if (b > 0) out += "-";

    DInt32 nn = kInitN;
    DUInt32 delta = 0;
    DInt32 bias = kInitBias;
    const DUInt32 kMaxU = 0xFFFFFFFFu;

    while (h < n)
    {
        // 找 >= nn 的最小码点。
        DInt32 m = 0x7FFFFFFF;
        for (DInt32 i = 0; i < n; i++)
            if (cps[i] >= nn && cps[i] < m) m = cps[i];

        if ((DUInt32)(m - nn) > (kMaxU - delta) / (DUInt32)(h + 1)) return DStringA();
        delta += (DUInt32)(m - nn) * (DUInt32)(h + 1);
        nn = m;

        for (DInt32 i = 0; i < n; i++)
        {
            if (cps[i] < nn)
            {
                if (delta == kMaxU) return DStringA();
                delta++;
            }
            if (cps[i] == nn)
            {
                DUInt32 q = delta;
                for (DInt32 k = kBase;; k += kBase)
                {
                    DInt32 t = _Threshold(k, bias);
                    if (q < (DUInt32)t) break;
                    DUInt32 baseT = (DUInt32)(kBase - t);
                    DInt32 d = (DInt32)((DUInt32)t + (q - (DUInt32)t) % baseT);
                    char c = _Digit2Char(d);
                    out += DStringA(&c, 1);
                    q = (q - (DUInt32)t) / baseT;
                }
                char c = _Digit2Char((DInt32)q);
                out += DStringA(&c, 1);
                bias = _Adapt(delta, h + 1, h == b);
                delta = 0;
                h++;
            }
        }
        delta++;
        nn++;
    }
    return out;
}

DInt32 DIDN::PunycodeDecode(const char* s, DInt32* out, DInt32 maxOut)
{
    if (s == NULL || out == NULL || maxOut <= 0) return -1;
    DInt32 slen = (DInt32)DStdLib::strlen(s);

    DInt32 nn = kInitN;
    DUInt32 i = 0;
    DInt32 bias = kInitBias;
    DInt32 outLen = 0;

    // basic: 最后一个 '-' 之前都是 basic 码点。
    DInt32 lastDelim = -1;
    for (DInt32 j = 0; j < slen; j++)
        if (s[j] == '-') lastDelim = j;
    DInt32 pos = 0;
    if (lastDelim >= 0)
    {
        for (DInt32 j = 0; j < lastDelim; j++)
        {
            if ((DByte)s[j] >= 0x80) return -1;
            if (outLen >= maxOut) return -1;
            out[outLen++] = (DByte)s[j];
        }
        pos = lastDelim + 1;
    }

    while (pos < slen)
    {
        DUInt32 oldi = i;
        DUInt32 w = 1;
        // RFC 3492 §6.2: 每一步都要防溢出。i / w 是 32 位无符号累加, nn 是码点 (int) —— 以前都不查:
        // i += digit*w 与 w *= (base-t) 会回绕成小值 (绕过 while 终止), nn += i/numPoints 是有符号溢出 (UB),
        // 解出负数 / 超过 0x10FFFF / 落在代理区的 "码点"。
        const DUInt32 kMaxU = 0xFFFFFFFFu;
        for (DInt32 k = kBase;; k += kBase)
        {
            if (pos >= slen) return -1;
            DInt32 digit = _Char2Digit(s[pos++]);
            if (digit < 0 || digit >= kBase) return -1;
            if ((DUInt32)digit > (kMaxU - i) / w) return -1;  // i += digit*w 溢出
            i += (DUInt32)digit * w;
            DInt32 t = _Threshold(k, bias);
            if (digit < t) break;
            if (w > kMaxU / (DUInt32)(kBase - t)) return -1;  // w *= (base-t) 溢出
            w *= (DUInt32)(kBase - t);
        }
        DInt32 numPoints = outLen + 1;
        bias = _Adapt(i - oldi, numPoints, oldi == 0);
        // nn += i/numPoints: 限住增量, 让 nn 不超过 Unicode 上限, 顺带挡住有符号溢出。
        if (i / (DUInt32)numPoints > (DUInt32)(0x10FFFF - nn)) return -1;
        nn += (DInt32)(i / (DUInt32)numPoints);
        if (nn >= 0xD800 && nn <= 0xDFFF) return -1;  // 代理区不是合法码点
        i = i % (DUInt32)numPoints;
        // 在位置 i 插入 nn。
        if (outLen >= maxOut) return -1;
        for (DInt32 j = outLen; j > (DInt32)i; j--) out[j] = out[j - 1];
        out[(DInt32)i] = nn;
        outLen++;
        i++;
    }
    return outLen;
}

// ---- UTF-8 helpers ----

static DInt32 _Utf8Next(const DByte* s, DInt32 len, DInt32* cp)
{
    if (len <= 0) return -1;
    DByte b0 = s[0];
    if (b0 < 0x80)
    {
        *cp = b0;
        return 1;
    }
    if ((b0 & 0xE0) == 0xC0)
    {
        if (len < 2) return -1;
        if ((s[1] & 0xC0) != 0x80) return -1;
        DInt32 c = ((b0 & 0x1F) << 6) | (s[1] & 0x3F);
        if (c < 0x80) return -1;
        *cp = c;
        return 2;
    }
    if ((b0 & 0xF0) == 0xE0)
    {
        if (len < 3) return -1;
        if ((s[1] & 0xC0) != 0x80 || (s[2] & 0xC0) != 0x80) return -1;
        DInt32 c = ((b0 & 0x0F) << 12) | ((s[1] & 0x3F) << 6) | (s[2] & 0x3F);
        if (c < 0x800) return -1;
        if (c >= 0xD800 && c <= 0xDFFF) return -1;
        *cp = c;
        return 3;
    }
    if ((b0 & 0xF8) == 0xF0)
    {
        if (len < 4) return -1;
        if ((s[1] & 0xC0) != 0x80 || (s[2] & 0xC0) != 0x80 || (s[3] & 0xC0) != 0x80) return -1;
        DInt32 c = ((b0 & 0x07) << 18) | ((s[1] & 0x3F) << 12) | ((s[2] & 0x3F) << 6) | (s[3] & 0x3F);
        if (c < 0x10000 || c > 0x10FFFF) return -1;
        *cp = c;
        return 4;
    }
    return -1;
}

static DVoid _Utf8Append(DStringA& out, DInt32 cp)
{
    if (cp < 0 || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return;
    char b[4];
    if (cp < 0x80)
    {
        b[0] = (char)cp;
        out += DStringA(b, 1);
    }
    else if (cp < 0x800)
    {
        b[0] = (char)(0xC0 | (cp >> 6));
        b[1] = (char)(0x80 | (cp & 0x3F));
        out += DStringA(b, 2);
    }
    else if (cp < 0x10000)
    {
        b[0] = (char)(0xE0 | (cp >> 12));
        b[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        b[2] = (char)(0x80 | (cp & 0x3F));
        out += DStringA(b, 3);
    }
    else
    {
        b[0] = (char)(0xF0 | (cp >> 18));
        b[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
        b[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
        b[3] = (char)(0x80 | (cp & 0x3F));
        out += DStringA(b, 4);
    }
}

static DBool _IStartsXn(const char* s, DInt32 len)
{
    return len >= 4 && (s[0] == 'x' || s[0] == 'X') && (s[1] == 'n' || s[1] == 'N') && s[2] == '-' && s[3] == '-';
}

static DBool _IsLdhChar(DInt32 cp)
{
    return (cp >= 'a' && cp <= 'z') || (cp >= 'A' && cp <= 'Z') || (cp >= '0' && cp <= '9') || cp == '-';
}

DStringA DIDN::ToASCII(const char* utf8Domain)
{
    if (utf8Domain == NULL) return DStringA();
    DStringA out;
    const DByte* d = (const DByte*)utf8Domain;
    DInt32 total = (DInt32)DStdLib::strlen(utf8Domain);
    if (total <= 0) return DStringA();
    DInt32 start = 0;
    DBool firstLabel = true;

    while (start <= total)
    {
        DInt32 end = start;
        while (end < total && d[end] != '.') end++;
        // Allow a single trailing root dot ("example.com."), reject empty labels elsewhere ("", ".a", "a..b")
        if (start == end)
        {
            if (end == total && !firstLabel)
            {
                out += ".";
                break;
            }
            return DStringA();
        }
        // label = [start, end)
        if (!firstLabel) out += ".";
        firstLabel = false;

        // 解码 label 成码点; 判断是否全 ASCII。
        DInt32 cps[256];
        DInt32 ncp = 0;
        DBool allAscii = true;
        DInt32 p = start;
        DBool ok = true;
        while (p < end)
        {
            DInt32 cp;
            DInt32 adv = _Utf8Next(d + p, end - p, &cp);
            if (adv < 0) { ok = false; break; }
            if (ncp >= 256) { ok = false; break; }
            if (cp >= 0x80)
            {
                allAscii = false;
            }
            else if (!_IsLdhChar(cp))
            {
                ok = false;
                break;
            }
            cps[ncp++] = cp;
            p += adv;
        }
        if (!ok || ncp <= 0) return DStringA();

        if (allAscii)
        {
            if (ncp > 63 || cps[0] == '-' || cps[ncp - 1] == '-') return DStringA();
            for (DInt32 i = 0; i < ncp; i++)
            {
                char c = (char)cps[i];
                out += DStringA(&c, 1);
            }
        }
        else
        {
            if (cps[0] == '-' || cps[ncp - 1] == '-') return DStringA();
            DStringA puny = PunycodeEncode(cps, ncp);
            if (puny.GetDataLength() == 0 || puny.GetDataLength() + 4 > 63) return DStringA();
            out += "xn--";
            out += puny;
        }

        if (out.GetDataLength() > 254) return DStringA();
        if (end >= total) break;
        start = end + 1;
    }
    return out;
}

DStringA DIDN::ToUnicode(const char* asciiDomain)
{
    if (asciiDomain == NULL) return DStringA();
    DStringA out;
    const char* d = asciiDomain;
    DInt32 total = (DInt32)DStdLib::strlen(asciiDomain);
    DInt32 start = 0;
    DBool firstLabel = true;

    while (start <= total)
    {
        DInt32 end = start;
        while (end < total && d[end] != '.') end++;
        DInt32 llen = end - start;
        if (!firstLabel) out += ".";
        firstLabel = false;

        if (_IStartsXn(d + start, llen))
        {
            DStringA punyPart(d + start + 4, llen - 4);
            DInt32 cps[256];
            DInt32 ncp = PunycodeDecode(punyPart.GetStr(), cps, 256);
            if (ncp < 0)
            {
                // 解码失败 → 原样保留该 label。
                out += DStringA(d + start, llen);
            }
            else
            {
                for (DInt32 i = 0; i < ncp; i++) _Utf8Append(out, cps[i]);
            }
        }
        else
        {
            out += DStringA(d + start, llen);
        }

        if (end >= total) break;
        start = end + 1;
    }
    return out;
}
