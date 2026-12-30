//
//  DDNS.cpp
//
//  Created by BTCWit Contributors on 07/17/2018 for Dream.
//  Copyright 2017. All rights reserved.
//

#include "DDNS.h"
#include "Base/DAPI.h"  // DNetAPI / DAddrInfo / DSockAddr
#include "Base/DMemAlloc.h"
#include "Base/DString.h"
#include "Base/DMisc.h"
#include "Base/DStdLib.h"
#include "Data/Serialize/DData.h"
#include "Net/Base/DIP.h"
#include "Net/Base/DNet.h"  // DNet::H2N (byte-order swap for DIP::Uint32ToIPStr)
#include "Base/DTimer.h"

template <typename T>
static inline DVoid DSwapVal(T& a, T& b) noexcept
{
    T tmp = static_cast<T&&>(a);
    a = static_cast<T&&>(b);
    b = static_cast<T&&>(tmp);
}


///////////////////////////////////////////////////////////////
// Sync DNS — host name / svr-list / domain-lookup wrappers.
// 全走 DAPI (DNetAPI::GetHostname / GetDnsServers / Resolve), 这里
// 不再 #include 任何 <netdb.h> / <winsock2.h> / <iphlpapi.h>.
///////////////////////////////////////////////////////////////

DStringA DDNS::GetLocalHostName()
{
    char host[256];
    DInt32 n = DNetAPI::GetHostname(host, (DInt32)sizeof(host));
    if (n <= 0) return DStringA();
    return DStringA(host);
}

DArray* DDNS::GetSvrList()
{
    DStringA ips[16];
    DInt32 n = DNetAPI::GetDnsServers(ips, 16);
    DArray* pArrayRet = DArray::CreateDArray();
    if (pArrayRet == NULL) return NULL;
    for (DInt32 i = 0; i < n; i++)
    {
        pArrayRet->AddStringA(ips[i]);
    }
    return pArrayRet;
}

DArray* DDNS::GetDomainIpList(DCStr strDomain)
{
    if (strDomain == NULL || strDomain[0] == 0) return NULL;
    DAddrInfo* head = DNetAPI::Resolve(strDomain, 0);
    if (head == NULL) return NULL;
    DArray* pArrayRet = DArray::CreateDArray();
    if (pArrayRet == NULL)
    {
        delete head;
        return NULL;
    }
    for (DAddrInfo* p = head; p != NULL; p = p->next)
    {
        if (!p->addr.IsV4()) continue;
        // DIP::Uint32ToIPStr 预期 network-order; DSockAddr::V4 给 host-order.
        DIP ip(DNet::H2N(p->addr.V4()));
        pArrayRet->AddStringA(ip.GetStr());
    }
    delete head;
    return pArrayRet;
}


DBuffer DDNS::GetReqBuffer(DCStr strDomain)
{
    if (strDomain == NULL || strDomain[0] == 0) return DBuffer();
    DBuffer bufDomain = DDNS::ConvertNameToBuf(strDomain);
    if (bufDomain.GetSize() == 0) return DBuffer();

    DByte txBytes[2];
    if (!DBaseAPI::SecureRandom(txBytes, sizeof(txBytes))) return DBuffer();
    DUInt16 txId = (DUInt16)(((DUInt16)txBytes[0] << 8) | (DUInt16)txBytes[1]);

    DGrowBuffer gb;
    gb.AddUInt16(txId, true);         // wTransactionID (CSPRNG)
    gb.AddUInt16(0x0100, true);       //wFlags
    gb.AddUInt16(1, true);            //Questions
    gb.AddUInt16(0, true);            //Answer RRs
    gb.AddUInt16(0, true);            //Authority RRs
    gb.AddUInt16(0, true);            //Additional RRs

    gb.AddFixBuffer(bufDomain);  //QNAME
    gb.AddUInt16(1, true);       //Type: A
    gb.AddUInt16(1, true);       //Class: IN

    DBuffer bufRet = gb.Finish();
    return bufRet;
}

// RFC 1035 §3.1: domain name as length-prefixed labels.
//   - Each label: 1 length byte (0..63) followed by that many octets.
//   - Top 2 bits of length byte reserved (0xC0 = compression pointer).
//     Length > 63 is invalid in a request → bogus DNS query.
//   - Total encoded name (including length prefixes + final 0) ≤ 255 bytes.
// 旧版：固定 128B 栈 buf + `while (i < 127)`，没做 label-length 校验也没做
// 总长度 cap，输入 ≥127 字节就静默截断（DNS 请求里被发出去的就是错的，
// caller 没法察觉）；单 label > 63 字节会写出 length byte 0x40+，DNS 服务
// 器把它当 compression pointer 解 → 服务器侧解析失败/异常。
// PR-H：严格 RFC 校验，违例返回空 DBuffer 让 caller 早 fail，不再静默
// 输出非法 DNS。
DBuffer DDNS::ConvertNameToBuf(DCStr strDomain)
{
    if (strDomain == NULL) return DBuffer();

    DByte buf[256];  // 255 + 1 padding
    DMemZero(buf, DSizeOf(buf));
    DInt32 sublen = 0;
    DInt32 lenpos = 0;
    DInt32 i = 0;
    DInt32 j = 1;

    for (;;)
    {
        DChar ch = strDomain[i];
        if (ch == 0)
        {
            if (sublen > 63) return DBuffer();  // 最后一段超长
            buf[lenpos] = (DByte)sublen;
            if (sublen > 0 || i == 0)
            {
                if (j >= 256) return DBuffer();  // 总长度超限（含 root \0）
                buf[j++] = 0;                    // root label
            }
            break;
        }
        else if (ch == '.')
        {
            if (sublen == 0) return DBuffer();  // 连续 '.' 或开头 '.'
            if (sublen > 63) return DBuffer();  // label 超 RFC 上限
            buf[lenpos] = (DByte)sublen;
            sublen = 0;
            if (j >= 256) return DBuffer();
            lenpos = j++;
            i++;
        }
        else
        {
            if (j >= 255) return DBuffer();  // 留 1 字节给 root \0
            buf[j++] = (DByte)ch;
            sublen++;
            i++;
            if (sublen > 63) return DBuffer();  // 提早 catch 不合法 label
        }
    }

    return DBuffer(buf, (DUInt32)j);
}

// PR-I：DDNS::Parse 完整实现 — RFC 1035 §4 message format。
// 之前是 stub `return DData::CreateDData(10)`，调用方拿到空 DData。这里
// 实现：header(12B) + Q + AN + NS + AR sections，含 §4.1.4 name compression
// 指针解压 + 防 pointer-loop DoS。
//
// 安全性：RFC 1035 §4.1.4 允许任一 label 用 2-byte pointer 替代（top 2
// bits = 11），attacker 可以构造：
//   (a) 自指针 ptr→ptr：旧解 parser 无限循环
//   (b) 长链 A→B→C→...→A：循环
//   (c) 巨长链 1→2→3→...→n：栈/CPU 耗尽
//   (d) ptr 指向 buffer 末尾外：OOB 读
// 防御：
//   - hop budget：单个 name 最多 16 个 ptr 跳转（RFC 没强制，但 dnsmasq /
//     getdns / Win 内核 stack 都用类似 cap）
//   - 只接受 backward pointer（ptr < cur）— RFC §4.1.4 "prior occurrence"
//   - bounds check 每读一字节
//   - 总解压 name 长度 ≤ 255（RFC §3.1）
//   - 单 label ≤ 63（RFC §3.1）

// _ParseName 从 buf[pos] 起读一个（可能压缩的）name。
// pos 是 in-out：成功时推进到 name 在 wire 上的"下一个字节"位置（不跟
// 着 pointer 走 — pointer 跟随只是为了重建 name 字符串）。返回 false 表示
// 任何 RFC 违规或 OOB / 循环 / 超长。
static DBool _DDNS_ParseName(const DByte* buf, DSizeT bufLen, DSizeT& pos, DStringA& outName,
                             DSizeT firstSegmentLimit = 0)
{
    DStringA name;
    DSizeT cur = pos;
    DSizeT activeLimit = (firstSegmentLimit > 0 && firstSegmentLimit <= bufLen) ? firstSegmentLimit : bufLen;
    DBool followedPointer = false;
    DInt32 hops = 0;
    DInt32 totalLen = 0;

    while (cur < activeLimit)
    {
        DByte b = buf[cur];
        if (b == 0)
        {
            cur++;
            if (!followedPointer) pos = cur;
            outName = name;
            return true;
        }
        if ((b & 0xC0) == 0xC0)
        {
            // Compression pointer (2 bytes)
            if (cur + 2 > activeLimit) return false;
            DUInt16 ptr = (DUInt16)((b & 0x3F) << 8) | buf[cur + 1];
            if ((DSizeT)ptr >= bufLen) return false;  // OOB
            if ((DSizeT)ptr >= cur) return false;     // 必须指向已读过的位置
            if (++hops > 16) return false;            // chain too long
            if (!followedPointer)
            {
                pos = cur + 2;  // wire-pos 锁死在第一个 ptr 后
                followedPointer = true;
                activeLimit = bufLen;
            }
            cur = (DSizeT)ptr;
            continue;
        }
        if ((b & 0xC0) != 0) return false;  // 0x80 / 0x40 reserved
        if (b > 63) return false;           // RFC §3.1
        if (cur + 1 + b > activeLimit) return false;
        if (totalLen + (DInt32)b + 1 > 255) return false;  // RFC §3.1 total cap
        if (totalLen > 0) name += (DChar)'.';
        for (DInt32 i = 0; i < (DInt32)b; i++)
        {
            name += (DChar)buf[cur + 1 + i];
        }
        totalLen += (DInt32)b + 1;
        cur += 1 + (DSizeT)b;
    }
    return false;  // 没遇到 root \0 就到 buffer 末尾
}

static DBool _DDNS_Read16BE(const DByte* buf, DSizeT bufLen, DSizeT& pos, DUInt16& out)
{
    if (pos + 2 > bufLen) return false;
    out = (DUInt16)((DUInt16)buf[pos] << 8) | (DUInt16)buf[pos + 1];
    pos += 2;
    return true;
}

static DBool _DDNS_Read32BE(const DByte* buf, DSizeT bufLen, DSizeT& pos, DUInt32& out)
{
    if (pos + 4 > bufLen) return false;
    out = ((DUInt32)buf[pos] << 24) | ((DUInt32)buf[pos + 1] << 16) | ((DUInt32)buf[pos + 2] << 8) |
          (DUInt32)buf[pos + 3];
    pos += 4;
    return true;
}

// PR-J：RFC 5952 IPv6 文本表达式 canonical form。规则：
//   - 小写 hex（DStringA::Format("%x") 默认就是小写）
//   - 抑制每段前导 0
//   - 用 :: 替换最长的零段连续 run（length ≥ 2）
//   - 等长多个 run 选最先出现的
//   - 单个 0 段不压缩（"1:0:1::1" 不写成 "1::1::1"）
// 之前 PR-I 用 "%x:%x:..." 直出 8 段全形式，能 round-trip 但不符合
// canonical（"::1" 输出成 "0:0:0:0:0:0:0:1"）。这一档对齐标准。
static DStringA _DDNS_FormatIPv6(const DByte* p)
{
    DUInt32 g[8];
    for (DInt32 i = 0; i < 8; i++)
    {
        g[i] = ((DUInt32)p[i * 2] << 8) | (DUInt32)p[i * 2 + 1];
    }

    // 找最长零段 run
    DInt32 bestStart = -1;
    DInt32 bestLen = 0;
    DInt32 curStart = -1;
    DInt32 curLen = 0;
    for (DInt32 i = 0; i < 8; i++)
    {
        if (g[i] == 0)
        {
            if (curStart == -1)
            {
                curStart = i;
                curLen = 0;
            }
            curLen++;
            if (curLen > bestLen)
            {
                bestStart = curStart;
                bestLen = curLen;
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
    }  // 单个 0 不压缩

    DStringA out;
    DBool needSep = false;
    for (DInt32 i = 0; i < 8;)
    {
        if (i == bestStart)
        {
            out += "::";  // "::" 自身覆盖前后两个冒号
            i += bestLen;
            needSep = false;  // 后面段直接拼，不再加 :
            continue;
        }
        if (needSep) out += ":";
        DStringA tmp;
        tmp.Format("%x", g[i]);
        out += tmp;
        needSep = true;
        i++;
    }
    return out;
}

// 解析单个 RR（answer / authority / additional 共用同一格式）。
// 返回创建的 DData* 或 NULL（解析失败）。caller 持有节点 ownership。
static DData* _DDNS_ParseRR(const DByte* buf, DSizeT bufLen, DSizeT& pos)
{
    DStringA name;
    if (!_DDNS_ParseName(buf, bufLen, pos, name)) return NULL;

    DUInt16 type = 0, cls = 0, rdlen = 0;
    DUInt32 ttl = 0;
    if (!_DDNS_Read16BE(buf, bufLen, pos, type)) return NULL;
    if (!_DDNS_Read16BE(buf, bufLen, pos, cls)) return NULL;
    if (!_DDNS_Read32BE(buf, bufLen, pos, ttl)) return NULL;
    if (!_DDNS_Read16BE(buf, bufLen, pos, rdlen)) return NULL;
    if (pos + rdlen > bufLen) return NULL;
    if (type == DDNS_TYPE_A && rdlen != 4) return NULL;
    if (type == DDNS_TYPE_AAAA && rdlen != 16) return NULL;

    DData* rr = DData::CreateDData(8);
    if (rr == NULL) return NULL;
    DBuffer rdataBuf((buf + pos), rdlen);
    if (rdlen > 0 && rdataBuf.GetSize() != rdlen)
    {
        rr->Release();
        return NULL;
    }
    rr->AddStringA(DDNS_RR_NAME, name);
    rr->AddUInt16(DDNS_RR_TYPE, type);
    rr->AddUInt16(DDNS_RR_CLASS, cls);
    rr->AddUInt32(DDNS_RR_TTL, ttl);
    rr->AddBuffer(DDNS_RR_RDATA, rdataBuf);

    // Decode 常见 type：A / AAAA / CNAME / PTR / NS / MX / TXT。其他 type
    // RDATA 原样保留，调用方按需解（SOA / SRV 后续 PR）。
    DStringA decoded;
    if (type == DDNS_TYPE_A && rdlen == 4)
    {
        decoded.Format("%d.%d.%d.%d", buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]);
    }
    else if (type == DDNS_TYPE_AAAA && rdlen == 16)
    {
        decoded = _DDNS_FormatIPv6(buf + pos);
    }
    else if (type == DDNS_TYPE_CNAME || type == DDNS_TYPE_PTR || type == DDNS_TYPE_NS)
    {
        // RDATA 是单个 compressed name，未压缩段不得越过 rdataEnd。
        DSizeT rdataEnd = pos + rdlen;
        DSizeT subPos = pos;
        DStringA cname;
        if (rdlen == 0 || !_DDNS_ParseName(buf, bufLen, subPos, cname, rdataEnd) || subPos != rdataEnd)
        {
            rr->Release();
            return NULL;
        }
        decoded = cname;
    }
    else if (type == DDNS_TYPE_MX)
    {
        // RFC 1035 §3.3.9: PREFERENCE(2) + EXCHANGE(name)
        DSizeT rdataEnd = pos + rdlen;
        if (rdlen < 3)
        {
            rr->Release();
            return NULL;
        }
        DUInt16 pref = (DUInt16)((DUInt16)buf[pos] << 8) | buf[pos + 1];
        DSizeT subPos = pos + 2;
        DStringA exchange;
        if (!_DDNS_ParseName(buf, bufLen, subPos, exchange, rdataEnd) || subPos != rdataEnd)
        {
            rr->Release();
            return NULL;
        }
        decoded.Format("%u %s", (DUInt32)pref, exchange.GetStr());
    }
    else if (type == DDNS_TYPE_TXT && rdlen > 0)
    {
        // RFC 1035 §3.3.14: 一个或多个 <character-string>，每个串前缀 1 字节
        // 长度。多个字符串拼接（无分隔），匹配 dig +short 行为。
        DStringA txt;
        DSizeT off = pos;
        DSizeT end = pos + rdlen;
        while (off < end)
        {
            DByte chunkLen = buf[off];
            if (off + 1 + (DSizeT)chunkLen > end) break;  // 截断 → 半段丢弃
            for (DInt32 i = 0; i < (DInt32)chunkLen; i++)
            {
                txt += (DChar)buf[off + 1 + i];
            }
            off += 1 + (DSizeT)chunkLen;
        }
        decoded = txt;
    }
    if (!decoded.IsEmpty())
    {
        rr->AddStringA(DDNS_RR_DECODED, decoded);
    }

    pos += rdlen;
    return rr;
}

DData* DDNS::Parse(DBuffer buf)
{
    if (buf.IsNull()) return NULL;
    DUInt32 size = buf.GetSize();
    if (size < 12) return NULL;  // header 必须至少 12 字节

    const DByte* p = buf.GetBuf();
    DSizeT len = (DSizeT)size;
    DSizeT pos = 0;

    DUInt16 id = 0, flags = 0, qd = 0, an = 0, ns = 0, ar = 0;
    if (!_DDNS_Read16BE(p, len, pos, id)) return NULL;
    if (!_DDNS_Read16BE(p, len, pos, flags)) return NULL;
    if (!_DDNS_Read16BE(p, len, pos, qd)) return NULL;
    if (!_DDNS_Read16BE(p, len, pos, an)) return NULL;
    if (!_DDNS_Read16BE(p, len, pos, ns)) return NULL;
    if (!_DDNS_Read16BE(p, len, pos, ar)) return NULL;

    DData* result = DData::CreateDData(10);
    if (result == NULL) return NULL;
    DData* hdr = DData::CreateDData(8);
    if (hdr == NULL)
    {
        result->Release();
        return NULL;
    }
    hdr->AddUInt16(DDNS_HEADER_ID, id);
    hdr->AddUInt16(DDNS_HEADER_FLAGS, flags);
    hdr->AddUInt16(DDNS_HEADER_QDCOUNT, qd);
    hdr->AddUInt16(DDNS_HEADER_ANCOUNT, an);
    hdr->AddUInt16(DDNS_HEADER_NSCOUNT, ns);
    hdr->AddUInt16(DDNS_HEADER_ARCOUNT, ar);
    result->AddData(DDNS_PARSE_HEADER, hdr);
    hdr->Release();

    DBool parseFailed = false;

    // Question 节：name + type(2) + class(2)
    DUInt32 initQd = (qd == 0) ? 1u : (qd < 64u ? (DUInt32)qd : 64u);
    DArray* questions = DArray::CreateDArray(initQd);
    if (questions == NULL)
    {
        parseFailed = true;
    }
    else
    {
        for (DUInt16 i = 0; i < qd; i++)
        {
            DStringA qname;
            if (!_DDNS_ParseName(p, len, pos, qname))
            {
                parseFailed = true;
                break;
            }
            DUInt16 qtype = 0, qclass = 0;
            if (!_DDNS_Read16BE(p, len, pos, qtype) || !_DDNS_Read16BE(p, len, pos, qclass))
            {
                parseFailed = true;
                break;
            }
            DData* q = DData::CreateDData(4);
            if (q == NULL)
            {
                parseFailed = true;
                break;
            }
            q->AddStringA(DDNS_RR_NAME, qname);
            q->AddUInt16(DDNS_RR_TYPE, qtype);
            q->AddUInt16(DDNS_RR_CLASS, qclass);
            questions->AddData(q);
            q->Release();
        }
        result->AddArray(DDNS_PARSE_QUESTIONS, questions);
        questions->Release();
    }

    // Answer / Authority / Additional 节：相同 RR 格式
    struct
    {
        DUInt16 count;
        DInt32 key;
    } sections[] = {
        { an, DDNS_PARSE_ANSWERS },
        { ns, DDNS_PARSE_AUTHORITIES },
        { ar, DDNS_PARSE_ADDITIONAL },
    };
    for (DInt32 s = 0; s < 3; s++)
    {
        DUInt16 cnt = parseFailed ? 0 : sections[s].count;
        DUInt32 initCnt = (cnt == 0) ? 1u : (cnt < 64u ? (DUInt32)cnt : 64u);
        DArray* arr = DArray::CreateDArray(initCnt);
        if (arr == NULL)
        {
            parseFailed = true;
        }
        else
        {
            for (DUInt16 i = 0; i < cnt; i++)
            {
                DData* rr = _DDNS_ParseRR(p, len, pos);
                if (rr == NULL)
                {
                    parseFailed = true;
                    break;
                }
                arr->AddData(rr);
                rr->Release();
            }
            result->AddArray(sections[s].key, arr);
            arr->Release();
        }
    }

    if (parseFailed)
    {
        result->Release();
        return NULL;
    }

    return result;
}

DCStr DDNS::TypeName(DUInt16 type)
{
    switch (type)
    {
        case DDNS_TYPE_A:
            return "A";
        case DDNS_TYPE_NS:
            return "NS";
        case DDNS_TYPE_CNAME:
            return "CNAME";
        case DDNS_TYPE_SOA:
            return "SOA";
        case DDNS_TYPE_PTR:
            return "PTR";
        case DDNS_TYPE_MX:
            return "MX";
        case DDNS_TYPE_TXT:
            return "TXT";
        case DDNS_TYPE_AAAA:
            return "AAAA";
        case DDNS_TYPE_SRV:
            return "SRV";
        case DDNS_TYPE_SVCB:
            return "SVCB";
        case DDNS_TYPE_HTTPS:
            return "HTTPS";
        default:
            return "UNKNOWN";
    }
}

DCStr DDNS::RCodeName(DUInt8 rcode)
{
    switch (rcode)
    {
        case 0:
            return "NoError";
        case 1:
            return "FormErr";
        case 2:
            return "ServFail";
        case 3:
            return "NXDomain";
        case 4:
            return "NotImp";
        case 5:
            return "Refused";
        case 6:
            return "YXDomain";
        case 7:
            return "YXRRSet";
        case 8:
            return "NXRRSet";
        case 9:
            return "NotAuth";
        case 10:
            return "NotZone";
        default:
            return "Unknown";
    }
}


// ===== DDNSClient — 解析事务状态机 (sans-IO, 时钟驱动) =====

DDNSClient::DDNSClient()
    : m_result(DDNS_PENDING), m_id(0), m_qtype(DDNS_TYPE_A), m_timeout(0), m_maxTries(0),
      m_sendCount(0), m_deadline(0), m_rcode(0), m_naddr(0)
{
}

DDNSClient::DDNSClient(DDNSClient&& other) noexcept
    : m_result(DDNS_PENDING),
      m_id(0),
      m_qtype(DDNS_TYPE_A),
      m_timeout(0),
      m_maxTries(0),
      m_sendCount(0),
      m_deadline(0),
      m_rcode(0),
      m_naddr(0)
{
    Swap(other);
}

DDNSClient& DDNSClient::operator=(DDNSClient&& other) noexcept
{
    if (this != &other)
    {
        DDNSClient temp(static_cast<DDNSClient&&>(other));
        Swap(temp);
    }
    return *this;
}

DVoid DDNSClient::Swap(DDNSClient& other) noexcept
{
    DSwapVal(m_result, other.m_result);
    DSwapVal(m_id, other.m_id);
    DSwapVal(m_qtype, other.m_qtype);
    DSwapVal(m_req, other.m_req);
    DSwapVal(m_timeout, other.m_timeout);
    DSwapVal(m_maxTries, other.m_maxTries);
    DSwapVal(m_sendCount, other.m_sendCount);
    DSwapVal(m_deadline, other.m_deadline);
    DSwapVal(m_rcode, other.m_rcode);
    DSwapVal(m_naddr, other.m_naddr);
    for (DInt32 i = 0; i < kMaxAddrs; i++)
    {
        DSwapVal(m_addrs[i], other.m_addrs[i]);
    }
    DSwapVal(m_cname, other.m_cname);
}

DBuffer DDNSClient::Start(DUInt16 id, const char* domain, DUInt16 qtype, DInt64 nowMs, DInt32 timeoutMs,
                          DInt32 maxTries)
{
    if (domain == NULL) return DBuffer();
    DBuffer qname = DDNS::ConvertNameToBuf(domain);
    if (qname.GetSize() == 0) return DBuffer();   // 域名非法 → 不开事务

    DGrowBuffer gb;
    gb.AddUInt16(id, true);              // ID (网络序, 匹配 Parse 大端读)
    gb.AddUInt16(0x0100, true);          // flags: RD=1 (递归查询)
    gb.AddUInt16(1, true);               // QDCOUNT
    gb.AddUInt16(0, true);               // ANCOUNT
    gb.AddUInt16(0, true);               // NSCOUNT
    gb.AddUInt16(0, true);               // ARCOUNT
    gb.AddFixBuffer(qname);              // QNAME (labels + root 0)
    gb.AddUInt16(qtype, true);           // QTYPE
    gb.AddUInt16(DDNS_CLASS_IN, true);   // QCLASS = IN

    m_req = gb.Finish();
    if (m_req.GetSize() == 0) return DBuffer();
    m_id = id;
    m_qtype = qtype;
    m_timeout = timeoutMs < 1 ? 1 : timeoutMs;
    m_maxTries = maxTries < 1 ? 1 : maxTries;
    m_sendCount = 1;
    m_deadline = nowMs + m_timeout;
    m_result = DDNS_PENDING;
    m_rcode = 0;
    m_naddr = 0;
    m_cname = DStringA();
    return m_req;
}

DBool DDNSClient::Tick(DInt64 nowMs, DBuffer* outPacket)
{
    if (m_result != DDNS_PENDING) return false;
    if (nowMs < m_deadline) return false;
    if (m_sendCount >= m_maxTries)
    {
        m_result = DDNS_TIMEOUT;
        return false;
    }
    m_sendCount++;
    m_deadline = nowMs + m_timeout;
    if (outPacket) *outPacket = m_req;
    return true;
}

static DBool _DDNS_DomainEqualCI(const DStringA& a, const DStringA& b)
{
    const DChar* sa = a.GetStr();
    const DChar* sb = b.GetStr();
    DInt32 la = a.GetDataLength();
    DInt32 lb = b.GetDataLength();
    while (la > 0 && sa[la - 1] == '.')
        --la;
    while (lb > 0 && sb[lb - 1] == '.')
        --lb;
    if (la != lb) return false;
    for (DInt32 i = 0; i < la; ++i)
    {
        DChar ca = sa[i];
        DChar cb = sb[i];
        if (ca >= 'A' && ca <= 'Z') ca = (DChar)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (DChar)(cb - 'A' + 'a');
        if (ca != cb) return false;
    }
    return true;
}

DDNSResult DDNSClient::OnResponse(const DByte* data, DUInt32 len)
{
    if (m_result != DDNS_PENDING) return m_result;   // 幂等
    if (data == NULL || len < 12 || m_req.GetSize() <= 12) return DDNS_PENDING;

    DData* p = DDNS::Parse(DBuffer(data, len));
    if (p == NULL) return DDNS_PENDING;   // 解析失败 → 忽略, 保持等待

    // 头部: ID 匹配 + QR=1 (响应) + TC=0 (非截断 UDP 包)。
    DData* h = p->GetData(DDNS_PARSE_HEADER);
    DUInt16 rid = (h != NULL) ? h->GetUInt16(DDNS_HEADER_ID) : 0;
    DUInt16 flags = (h != NULL) ? h->GetUInt16(DDNS_HEADER_FLAGS) : 0;
    if (h != NULL) h->Release();
    DBool isResp = (flags & 0x8000) != 0;
    DBool isTrunc = (flags & 0x0200) != 0;
    if (rid != m_id || !isResp || isTrunc)
    {
        p->Release();
        return DDNS_PENDING;  // 非本查询 / 非响应 / TC 截断 → 继续等
    }

    // 校验响应 Question 节与发出的查询 (q.name, q.qtype, DDNS_CLASS_IN) 精确一致
    DStringA expectedQName;
    DSizeT reqPos = 12;
    if (!_DDNS_ParseName(m_req.GetBuf(), (DSizeT)m_req.GetSize(), reqPos, expectedQName))
    {
        p->Release();
        return DDNS_PENDING;
    }
    DArray* qs = p->GetArray(DDNS_PARSE_QUESTIONS);
    DBool questionOk = false;
    if (qs != NULL && qs->GetSize() == 1)
    {
        DData* q0 = qs->GetData(0);
        if (q0 != NULL)
        {
            if (_DDNS_DomainEqualCI(q0->GetStringA(DDNS_RR_NAME), expectedQName) &&
                q0->GetUInt16(DDNS_RR_TYPE) == m_qtype && q0->GetUInt16(DDNS_RR_CLASS) == DDNS_CLASS_IN)
            {
                questionOk = true;
            }
            q0->Release();
        }
    }
    if (qs != NULL) qs->Release();
    if (!questionOk)
    {
        p->Release();
        return DDNS_PENDING;
    }

    m_rcode = (DInt32)(flags & 0x000F);
    if (m_rcode != 0)
    {
        p->Release();
        m_result = DDNS_ERR_RCODE;
        return m_result;
    }

    // 答案区: 沿 q.name -> CNAME 链 (大小写无关, CLASS=IN) 追踪最终 owner, 仅收集匹配 owner 与 CLASS=IN 的地址记录
    m_naddr = 0;
    m_cname = DStringA();
    DArray* ans = p->GetArray(DDNS_PARSE_ANSWERS);
    DInt32 na = (ans != NULL) ? (DInt32)ans->GetSize() : 0;
    DStringA curOwner = expectedQName;
    DStringA seenOwners[17];
    DInt32 seenCount = 0;
    seenOwners[seenCount++] = curOwner;

    for (DInt32 hop = 0; hop < 16; ++hop)
    {
        DBool advanced = false;
        for (DInt32 i = 0; i < na; ++i)
        {
            DData* rr = ans->GetData(i);
            if (rr == NULL) continue;
            DUInt16 t = rr->GetUInt16(DDNS_RR_TYPE);
            DUInt16 cls = rr->GetUInt16(DDNS_RR_CLASS);
            if (t == DDNS_TYPE_CNAME && cls == DDNS_CLASS_IN &&
                _DDNS_DomainEqualCI(rr->GetStringA(DDNS_RR_NAME), curOwner))
            {
                DStringA tgt = rr->GetStringA(DDNS_RR_DECODED);
                rr->Release();
                if (!tgt.IsEmpty())
                {
                    DBool loop = false;
                    for (DInt32 k = 0; k < seenCount; ++k)
                    {
                        if (_DDNS_DomainEqualCI(seenOwners[k], tgt))
                        {
                            loop = true;
                            break;
                        }
                    }
                    if (!loop)
                    {
                        curOwner = tgt;
                        m_cname = tgt;
                        seenOwners[seenCount++] = curOwner;
                        advanced = true;
                    }
                }
                break;
            }
            rr->Release();
        }
        if (!advanced) break;
    }

    for (DInt32 i = 0; i < na; i++)
    {
        DData* rr = ans->GetData(i);
        if (rr == NULL) continue;
        DUInt16 t = rr->GetUInt16(DDNS_RR_TYPE);
        DUInt16 cls = rr->GetUInt16(DDNS_RR_CLASS);
        if (t == m_qtype && cls == DDNS_CLASS_IN && _DDNS_DomainEqualCI(rr->GetStringA(DDNS_RR_NAME), curOwner) &&
            m_naddr < kMaxAddrs)
        {
            DStringA addr = rr->GetStringA(DDNS_RR_DECODED);
            if (!addr.IsEmpty())
            {
                m_addrs[m_naddr++] = addr;
            }
        }
        rr->Release();
    }
    if (ans != NULL) ans->Release();
    p->Release();

    m_result = (m_naddr > 0) ? DDNS_SUCCESS : DDNS_ERR_NOANSWER;
    return m_result;
}

DStringA DDNSClient::AddressAt(DInt32 i) const
{
    if (i < 0 || i >= m_naddr) return DStringA();
    return m_addrs[i];
}
