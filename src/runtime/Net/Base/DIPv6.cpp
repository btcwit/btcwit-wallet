//
//  DIPv6.cpp
//
//  Created by BTCWit Contributors on 06/13/2021 for Dream.
//  Copyright 2021. All rights reserved.
//

#include "DIPv6.h"
#include "Base/DStdLib.h"
#include "Net/Base/DIP.h"

///////////////////////////////////////////////////////////////////////
// DIPv6
// Reference:
//   RFC 4291 — IPv6 Addressing Architecture
//   RFC 5952 — Canonical text representation
//   "Understanding IPv6", Joseph Davies (Microsoft Press, 2002)
//
// 内部布局: m_ip[16] = wire byte order; m_ip[0] 是地址最高字节.
// 8 个 16-bit group h0..h7, hN = (m_ip[2N] << 8) | m_ip[2N+1].

DIPv6::DIPv6() : m_valid(true)
{
    for (DInt32 i = 0; i < 16; i++)
        m_ip[i] = 0;
}

DIPv6::DIPv6(const DByte* pBytes)
{
    if (pBytes == nullptr)
    {
        for (DInt32 i = 0; i < 16; i++)
            m_ip[i] = 0;
        m_valid = false;
        return;
    }
    for (DInt32 i = 0; i < 16; i++)
        m_ip[i] = pBytes[i];
    m_valid = true;
}

DIPv6::DIPv6(DCStr strIP)
{
    DBuffer buf = IPStrToBuffer(strIP);
    if (buf.GetSize() == 16)
    {
        DStdLib::memcpy(m_ip, buf.GetBuf(), 16);
        m_valid = true;
    }
    else
    {
        for (DInt32 i = 0; i < 16; i++)
            m_ip[i] = 0;
        m_valid = false;
    }
}

DIPv6::DIPv6(const DStringA& strIP)
{
    DBuffer buf = IPStrToBuffer(strIP.GetStr());
    if (buf.GetSize() == 16)
    {
        DStdLib::memcpy(m_ip, buf.GetBuf(), 16);
        m_valid = true;
    }
    else
    {
        for (DInt32 i = 0; i < 16; i++)
            m_ip[i] = 0;
        m_valid = false;
    }
}

DIPv6::DIPv6(const DBuffer& buf)
{
    if (buf.GetSize() == 16)
    {
        DStdLib::memcpy(m_ip, buf.GetBuf(), 16);
        m_valid = true;
    }
    else
    {
        for (DInt32 i = 0; i < 16; i++)
            m_ip[i] = 0;
        m_valid = false;
    }
}

DIPv6::DIPv6(const DIPv6& src) : m_valid(src.m_valid)
{
    for (DInt32 i = 0; i < 16; i++)
        m_ip[i] = src.m_ip[i];
}

DIPv6::DIPv6(DIPv6&& src) noexcept : m_valid(src.m_valid)
{
    for (DInt32 i = 0; i < 16; i++)
    {
        m_ip[i] = src.m_ip[i];
        src.m_ip[i] = 0;
    }
    src.m_valid = true;
}

DIPv6& DIPv6::operator=(const DIPv6& src)
{
    if (this != &src)
    {
        for (DInt32 i = 0; i < 16; i++)
            m_ip[i] = src.m_ip[i];
        m_valid = src.m_valid;
    }
    return *this;
}

DIPv6& DIPv6::operator=(DIPv6&& src) noexcept
{
    if (this != &src)
    {
        for (DInt32 i = 0; i < 16; i++)
        {
            m_ip[i] = src.m_ip[i];
            src.m_ip[i] = 0;
        }
        m_valid = src.m_valid;
        src.m_valid = true;
    }
    return *this;
}

DIPv6& DIPv6::operator=(DCStr strIP)
{
    DBuffer buf = IPStrToBuffer(strIP);
    if (buf.GetSize() == 16)
    {
        DStdLib::memcpy(m_ip, buf.GetBuf(), 16);
        m_valid = true;
    }
    else
    {
        for (DInt32 i = 0; i < 16; i++)
            m_ip[i] = 0;
        m_valid = false;
    }
    return *this;
}

DIPv6& DIPv6::operator=(const DStringA& strIP)
{
    return *this = strIP.GetStr();
}

DIPv6& DIPv6::operator=(const DBuffer& buf)
{
    if (buf.GetSize() == 16)
    {
        DStdLib::memcpy(m_ip, buf.GetBuf(), 16);
        m_valid = true;
    }
    else
    {
        for (DInt32 i = 0; i < 16; i++)
            m_ip[i] = 0;
        m_valid = false;
    }
    return *this;
}

DVoid DIPv6::Swap(DIPv6& other) noexcept
{
    for (DInt32 i = 0; i < 16; i++)
    {
        DByte tmp = m_ip[i];
        m_ip[i] = other.m_ip[i];
        other.m_ip[i] = tmp;
    }
    DBool tmpValid = m_valid;
    m_valid = other.m_valid;
    other.m_valid = tmpValid;
}

DBool DIPv6::operator==(const DIPv6& other) const
{
    return m_valid == other.m_valid && DStdLib::memcmp(m_ip, other.m_ip, 16) == 0;
}

DBool DIPv6::operator!=(const DIPv6& other) const
{
    return !(*this == other);
}

DBool DIPv6::IsValid() const
{
    return m_valid;
}

DBool DIPv6::IsZero() const
{
    for (DInt32 i = 0; i < 16; i++)
        if (m_ip[i] != 0) return false;
    return true;
}

DBool DIPv6::IsLoopback() const
{
    for (DInt32 i = 0; i < 15; i++)
        if (m_ip[i] != 0) return false;
    return m_ip[15] == 1;
}

DBool DIPv6::IsMulticast() const
{
    return m_ip[0] == 0xff;
}

DBool DIPv6::IsLinkLocal() const
{
    // fe80::/10: 前 10 bit = 1111 1110 10 → m_ip[0]==0xfe, (m_ip[1] & 0xc0)==0x80
    return m_ip[0] == 0xfe && (m_ip[1] & 0xc0) == 0x80;
}

DBool DIPv6::IsIPv4Mapped() const
{
    // ::ffff:a.b.c.d — 前 10 字节 0, 字节 [10..11] = 0xff,0xff
    for (DInt32 i = 0; i < 10; i++)
        if (m_ip[i] != 0) return false;
    return m_ip[10] == 0xff && m_ip[11] == 0xff;
}

DStringA DIPv6::GetStr() const
{
    DBuffer buf((DVoid*)m_ip, 16);
    return BufferToIPStr(buf);
}

DBuffer DIPv6::GetBytes() const
{
    return DBuffer(m_ip, 16);
}

DBuffer DIPv6::GetValue() const
{
    return GetBytes();
}

DVoid DIPv6::GetBytes(DByte out[16]) const
{
    if (out != NULL) DStdLib::memcpy(out, m_ip, 16);
}

DBool DIPv6::IsInSubnet(const DIPv6& prefix, DInt32 prefixLen) const
{
    DIPv6 mask = GetMask(prefixLen);
    for (DInt32 i = 0; i < 16; i++)
    {
        if ((m_ip[i] & mask.m_ip[i]) != (prefix.m_ip[i] & mask.m_ip[i])) return false;
    }
    return true;
}

DIPv6 DIPv6::GetMask(DInt32 prefixLen)
{
    DByte mask[16] = { 0 };
    if (prefixLen <= 0) return DIPv6(mask);
    if (prefixLen >= 128)
    {
        DStdLib::memset(mask, 0xFF, 16);
        return DIPv6(mask);
    }
    for (DInt32 i = 0; i < 16; i++)
    {
        if (prefixLen >= 8)
        {
            mask[i] = 0xFF;
            prefixLen -= 8;
        }
        else if (prefixLen > 0)
        {
            mask[i] = (DByte)(0xFF << (8 - prefixLen));
            prefixLen = 0;
        }
    }
    return DIPv6(mask);
}

DBool DIPv6::IsValid(DCStr strIPv6)
{
    return IPStrToBuffer(strIPv6).GetSize() == 16;
}

DBool DIPv6::IsValid(const DStringA& strIPv6)
{
    return IsValid(strIPv6.GetStr());
}

// 单 hextet 解析: 最多 4 位 hex, 0..0xFFFF.
// 返回剩余指针; 失败返 nullptr. *pHextet 写入数值.
// 至少要消费 1 个 hex digit, 否则失败.
static DCStr ParseHextet(DCStr p, DUInt16* pHextet)
{
    if (p == nullptr || pHextet == nullptr) return nullptr;
    DInt32 nDigits = 0;
    DUInt32 val = 0;
    while (DStdLib::isxdigit((DByte)*p))
    {
        if (++nDigits > 4) return nullptr;  // RFC 4291: 每段最多 4 位 hex
        DChar c = *p;
        DUInt32 d;
        if (c >= '0' && c <= '9')
            d = c - '0';
        else if (c >= 'a' && c <= 'f')
            d = c - 'a' + 10;
        else
            d = c - 'A' + 10;
        val = (val << 4) | d;
        p++;
    }
    if (nDigits == 0) return nullptr;
    *pHextet = (DUInt16)val;
    return p;
}

// 试图把当前剩余串解析为 dotted-quad IPv4 (例如 "192.168.1.4"). 成功写
// 两个 hextet (4 字节). p 走完整个 IPv4 文本后必须是结束 (NUL 或 %scope).
// 失败返 nullptr. 用于 ::ffff:1.2.3.4 / ::1.2.3.4 这类 mixed form.
static DCStr ParseEmbeddedIPv4(DCStr p, DUInt16* pHi, DUInt16* pLo)
{
    if (p == nullptr) return nullptr;
    DChar ipStr[64];
    DInt32 len = 0;
    while (p[len] && p[len] != '%' && len < 63)
    {
        ipStr[len] = p[len];
        len++;
    }
    ipStr[len] = '\0';
    if (!DIP::IsValid(ipStr)) return nullptr;
    DUInt32 ip = DIP::IPStrToUint32(ipStr);
    DByte* pByte = (DByte*)&ip;
    *pHi = ((DUInt16)pByte[0] << 8) | pByte[1];
    *pLo = ((DUInt16)pByte[2] << 8) | pByte[3];
    return p + len;
}

// RFC 4291 §2.2 文本解析.
// 支持:
//   完整: 8 个 hextet, ":" 分隔
//   压缩: "::" 一次, 代表一段连续 0 字段
//   IPv4 嵌入: 末尾 4 字节用 dotted-quad
DBuffer DIPv6::IPStrToBuffer(DCStr strIPv6)
{
    if (strIPv6 == nullptr || *strIPv6 == 0) return DBuffer();

    DUInt16 head[8] = { 0 };  // "::" 之前的 hextet
    DUInt16 tail[8] = { 0 };  // "::" 之后的 hextet
    DInt32 nHead = 0;
    DInt32 nTail = 0;
    DBool bSeenDoubleColon = false;
    DBool bInTail = false;

    DCStr p = strIPv6;

    // 处理开头 "::"
    if (p[0] == ':' && p[1] == ':')
    {
        bSeenDoubleColon = true;
        bInTail = true;
        p += 2;
        // "::" 后面允许直接结束 → :: 全 0
        if (*p == 0)
        {
            DByte zero[16] = { 0 };
            return DBuffer(zero, 16);
        }
    }
    else if (p[0] == ':')
    {
        // 单 ":" 开头非法
        return DBuffer();
    }

    while (*p && *p != '%')
    {
        // 试 IPv4 嵌入: 当前 hextet 串里包含 '.'
        DCStr scan = p;
        DBool bDotted = false;
        while (*scan && *scan != ':' && *scan != '%')
        {
            if (*scan == '.')
            {
                bDotted = true;
                break;
            }
            scan++;
        }

        if (bDotted)
        {
            DUInt16 hi, lo;
            DCStr np = ParseEmbeddedIPv4(p, &hi, &lo);
            if (np == nullptr) return DBuffer();
            DUInt16* dst = bInTail ? tail : head;
            DInt32* pCnt = bInTail ? &nTail : &nHead;
            if (*pCnt + 2 > 8) return DBuffer();
            dst[(*pCnt)++] = hi;
            dst[(*pCnt)++] = lo;
            p = np;
            break;  // IPv4 必须是末尾
        }

        DUInt16 hextet;
        DCStr np = ParseHextet(p, &hextet);
        if (np == nullptr) return DBuffer();
        DUInt16* dst = bInTail ? tail : head;
        DInt32* pCnt = bInTail ? &nTail : &nHead;
        if (*pCnt >= 8) return DBuffer();
        dst[(*pCnt)++] = hextet;
        p = np;

        if (*p == 0 || *p == '%') break;
        if (*p != ':') return DBuffer();
        p++;
        // 是否进入第二个冒号 "::" ?
        if (*p == ':')
        {
            if (bSeenDoubleColon) return DBuffer();  // "::" 只能一次
            bSeenDoubleColon = true;
            bInTail = true;
            p++;
            if (*p == 0 || *p == '%') break;  // "...::"  尾部省略
        }
        else if (*p == 0 || *p == '%')
        {
            // "1:2:" 这种空尾 — 非法
            return DBuffer();
        }
    }

    if (*p == '%')
    {
        p++;
        if (*p == 0) return DBuffer();  // 单 '%' 非法
        DInt32 zoneLen = 0;
        while (*p)
        {
            unsigned char c = (unsigned char)*p;
            DBool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' ||
                       c == '_' || c == '.' || c == '~';
            if (!ok || ++zoneLen > 64) return DBuffer();
            p++;
        }
    }
    if (*p != 0) return DBuffer();

    DInt32 total = nHead + nTail;
    if (bSeenDoubleColon)
    {
        if (total >= 8) return DBuffer();  // 必须给 "::" 至少 1 段
    }
    else
    {
        if (total != 8) return DBuffer();
    }

    // 拼装
    DUInt16 full[8] = { 0 };
    for (DInt32 i = 0; i < nHead; i++)
        full[i] = head[i];
    DInt32 zeroFill = 8 - total;  // "::" 展开的零段数 (>=1 if double colon)
    for (DInt32 i = 0; i < nTail; i++)
        full[8 - nTail + i] = tail[i];
    (void)zeroFill;

    DByte out[16];
    for (DInt32 i = 0; i < 8; i++)
    {
        out[2 * i] = (DByte)(full[i] >> 8);
        out[2 * i + 1] = (DByte)(full[i] & 0xff);
    }
    return DBuffer(out, 16);
}

DBuffer DIPv6::IPStrToBuffer(const DStringA& strIPv6)
{
    return IPStrToBuffer(strIPv6.GetStr());
}

// RFC 5952 规范输出:
//   1) 小写 hex
//   2) 每段去前导 0 (但 "0" 仍写一个 "0")
//   3) 用 "::" 压缩最长的连续全 0 段 (≥2 段). 若有多个等长串, 压缩第一个.
//   4) 不要压缩单一 0 段.
DStringA DIPv6::BufferToIPStr(const DBuffer& bufIPv6)
{
    if (bufIPv6.GetSize() != 16) return DStringA();

    DByte* pb = (DByte*)bufIPv6.GetBuf();
    DUInt16 g[8];
    for (DInt32 i = 0; i < 8; i++)
    {
        g[i] = ((DUInt16)pb[2 * i] << 8) | pb[2 * i + 1];
    }

    // 找最长全 0 run.
    DInt32 bestStart = -1, bestLen = 0;
    DInt32 curStart = -1, curLen = 0;
    for (DInt32 i = 0; i < 8; i++)
    {
        if (g[i] == 0)
        {
            if (curStart < 0)
            {
                curStart = i;
                curLen = 1;
            }
            else
                curLen++;
            if (curLen > bestLen)
            {
                bestLen = curLen;
                bestStart = curStart;
            }
        }
        else
        {
            curStart = -1;
            curLen = 0;
        }
    }
    if (bestLen < 2)
    {
        bestStart = -1;
        bestLen = 0;
    }  // RFC 5952: 单 0 不压

    DStringA out;
    for (DInt32 i = 0; i < 8;)
    {
        if (i == bestStart)
        {
            // 写 "::"; 串首/串尾 / 中间 都有效.
            if (i == 0)
                out += "::";
            else
                out += ":";  // 前面已经写过 ":" 末尾, 现再加一个就是 "::"
            i += bestLen;
            if (i == 8) break;  // "::" 在末尾, 完成
            continue;
        }
        DStringA seg;
        seg.Format("%x", g[i]);  // 小写 hex, 无前导零
        out += seg;
        i++;
        if (i < 8) out += ":";
    }
    return out;
}
