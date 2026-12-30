//
//  DDNS.h port 53
//
//  Created by BTCWit Contributors on 07/17/2018 for Dream.
//  Copyright 2017. All rights reserved.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Data/Array/DArray.h"
#include "Data/Serialize/DData.h"

enum DADDRINFO_DataInfo
{
    DAI_UINT32_FLAGS = 0,  // options
    // AI_PASSIVE 0x01 INADDR_ANY (0.0.0.0) or IN6ADDR_ANY (::) used in bind
    // AI_CANONNAME 0x02
    // AI_NUMERICHOST 0x04 纯数字的地址 无需解析
    // AI_ADDRCONFIG 0x0400
    // AI_NON_AUTHORITATIVE 0x04000
    // AI_SECURE 0x08000
    // AI_RETURN_PREFERRED_NAMES 0x010000
    DAI_UINT32_FAMILY = 1,
    // AF_UNSPEC 0
    // AF_INET 2
    // AF_NETBIOS 17
    // AF_INET6 23
    // AF_IRDA 26
    // AF_BTM 32
    DAI_UINT32_SOCKTYPE = 2,
    // SOCK_STREAM 1
    // SOCK_DGRAM 2
    // SOCK_RAW 3
    // SOCK_RDM 4
    // SOCK_SEQPACKET 5
    DAI_UINT32_PROTOCOL = 3,
    // IPPROTO_TCP 6
    // IPPROTO_UDP 17
    // IPPROTO_RM 113
    DAI_UINT64_ADDRLEN = 4,
    DAI_STRINGA_CANONICAL_NAME = 5,
    DAI_BUFFER_ADDR = 6
};

// PR-I：DDNS::Parse 的输出 schema。
// RFC 1035 §4.1 message format = header(12B) + question + answer +
// authority + additional sections。

// RR TYPE field — RFC 1035 §3.2.2 + RFC 3596 (AAAA) + RFC 2782 (SRV)。
enum DDNS_TYPE
{
    DDNS_TYPE_A = 1,       // IPv4 address (4 字节 RDATA)
    DDNS_TYPE_NS = 2,      // Authoritative name server (compressed name)
    DDNS_TYPE_CNAME = 5,   // Canonical name (compressed name)
    DDNS_TYPE_SOA = 6,     // Start of authority
    DDNS_TYPE_PTR = 12,    // Domain name pointer (compressed name)
    DDNS_TYPE_MX = 15,     // Mail exchange (preference + name)
    DDNS_TYPE_TXT = 16,    // 一组 length-prefixed 字符串
    DDNS_TYPE_AAAA = 28,   // IPv6 address (16 字节 RDATA, RFC 3596)
    DDNS_TYPE_SRV = 33,    // Service location (RFC 2782)
    DDNS_TYPE_SVCB = 64,   // Service binding (RFC 9460)
    DDNS_TYPE_HTTPS = 65,  // HTTPS-specific service binding (RFC 9460 §9)
};


// RR CLASS field — 99% 是 IN（Internet）。
enum DDNS_CLASS
{
    DDNS_CLASS_IN = 1,
};

// 顶层 DData keys（DDNS::Parse 返回值的 key 空间）
enum DDNS_PARSE
{
    DDNS_PARSE_HEADER = 1,     // sub-DData，下面 DDNS_HEADER_* 的 key 容器
    DDNS_PARSE_QUESTIONS = 2,  // DArray of DData(DDNS_RR_* keys)
    DDNS_PARSE_ANSWERS = 3,    // DArray of DData(DDNS_RR_* keys)
    DDNS_PARSE_AUTHORITIES = 4,
    DDNS_PARSE_ADDITIONAL = 5,
};

// HEADER sub-DData 的 keys（RFC 1035 §4.1.1 message header 字段）
enum DDNS_HEADER
{
    DDNS_HEADER_ID = 1,       // UInt16 transaction ID
    DDNS_HEADER_FLAGS = 2,    // UInt16: QR|Opcode(4)|AA|TC|RD|RA|Z(3)|RCODE(4)
    DDNS_HEADER_QDCOUNT = 3,  // UInt16
    DDNS_HEADER_ANCOUNT = 4,
    DDNS_HEADER_NSCOUNT = 5,
    DDNS_HEADER_ARCOUNT = 6,
};

// 单条 RR / Question 的 sub-DData keys。Question 只用前 3 个字段。
enum DDNS_RR
{
    DDNS_RR_NAME = 1,     // StringA — 解压后的 FQDN（dot-separated）
    DDNS_RR_TYPE = 2,     // UInt16 — DDNS_TYPE_*
    DDNS_RR_CLASS = 3,    // UInt16 — DDNS_CLASS_*
    DDNS_RR_TTL = 4,      // UInt32 — TTL 秒数
    DDNS_RR_RDATA = 5,    // Buffer — 原始 RDATA 字节
    DDNS_RR_DECODED = 6,  // StringA — A/AAAA 文本 IP / CNAME/PTR/NS 解压名（其它类型无）
};

class DAPI DDNS
{
public:
    // 本机主机名 (gethostname / GetComputerNameA 包装).
    static DStringA GetLocalHostName();

public:
    // 返回本机 DNS 服务器的列表 (resolv.conf / iphlpapi / Android props).
    static DArray* GetSvrList();

    // 输入域名，返回对应的解析列表，这里返回的是 ipv4 的
    static DArray* GetDomainIpList(DCStr strDomain);

public:
    static DBuffer GetReqBuffer(DCStr strDomain);
    static DBuffer ConvertNameToBuf(DCStr strDomain);
    static DData* Parse(DBuffer buf);

    static DCStr TypeName(DUInt16 type);
    static DCStr RCodeName(DUInt8 rcode);

private:
    D_DISALLOW_ALL_DEFAULT(DDNS);
};


// DNS 解析事务结果码。
enum DDNSResult
{
    DDNS_PENDING = 0,     // 事务进行中 (尚无最终结果)
    DDNS_SUCCESS,         // 收到 NOERROR 响应且有匹配类型的地址答案
    DDNS_ERR_RCODE,       // 响应 RCODE != 0 (NXDOMAIN=3 / SERVFAIL=2 等)
    DDNS_ERR_NOANSWER,    // NOERROR 但无匹配 QTYPE 的地址 (可能只回了 CNAME)
    DDNS_TIMEOUT,         // 重试耗尽仍无响应
};


// DDNSClient — DNS 解析客户端事务状态机 (sans-IO, 时钟驱动)。
//
// 无 socket: 只做 查询构造 (指定 16-bit ID + 域名 + QTYPE) + 重传定时 + 响应校验
// (ID 匹配 + QR + RCODE) + 地址答案提取 (A→点分十进制 / AAAA→冒号十六进制; 同一
// 响应里的 CNAME 目标记入 CanonicalName)。UDP 收发与授时由调用方负责。
//
// 状态: IDLE →Start→ PENDING (定时重传) →OnResponse→ SUCCESS/ERR_RCODE/ERR_NOANSWER
//                                        →Tick 超时→ TIMEOUT。
// 重传: 固定超时 (默认 1s), 每到 deadline 无响应即重发同一查询, 共 maxTries 次,
// 末次后再等一个超时 → TIMEOUT。
//
// 用法:
//   DDNSClient c;
//   DBuffer q = c.Start(0x1234, "example.com", DDNS_TYPE_A, nowMs);   // 发 q 给 DNS 服务器
//   ... 收到 UDP: ...
//   if (c.OnResponse(data, len) == DDNS_SUCCESS) {
//       for (DInt32 i = 0; i < c.AddressCount(); i++) DStringA ip = c.AddressAt(i);
//   }
class DAPI DDNSClient
{
public:
    static const DInt32 kMaxAddrs = 16;   // 每响应最多收集这么多地址

    DDNSClient();
    DDNSClient(DDNSClient&& other) noexcept;
    DDNSClient& operator=(DDNSClient&& other) noexcept;
    DVoid Swap(DDNSClient& other) noexcept;

    // 开查询: id=16-bit 事务 ID (caller 选, 供响应匹配), domain=FQDN, qtype=DDNS_TYPE_A/
    // AAAA, nowMs=当前时刻, timeoutMs=单次超时, maxTries=最大发送次数。构造并记住查询
    // 报文。返查询字节; 域名非法 → 返空 DBuffer 且状态保持 IDLE。
    DBuffer Start(DUInt16 id, const char* domain, DUInt16 qtype, DInt64 nowMs, DInt32 timeoutMs = 1000,
                  DInt32 maxTries = 3);

    // 时钟推进。到重传时刻: 把查询写 outPacket 返 true (caller 重发)。到最终超时:
    // 状态转 TIMEOUT 返 false。未到点 / 已完成: 返 false。
    DBool Tick(DInt64 nowMs, DBuffer* outPacket);

    // 收到响应。ID/QR/RCODE 校验后: NOERROR + 有匹配 QTYPE 地址 → SUCCESS; RCODE≠0 →
    // ERR_RCODE; NOERROR 无地址 → ERR_NOANSWER (CanonicalName 可能有值)。ID 不符 /
    // 非响应 / 解析失败 → 保持 PENDING (忽略)。已完成则幂等。
    DDNSResult OnResponse(const DByte* data, DUInt32 len);

    DDNSResult State() const { return m_result; }
    DBool IsDone() const { return m_result != DDNS_PENDING; }
    DInt32 RCode() const { return m_rcode; }             // 响应 RCODE (0=NOERROR)
    DInt32 AddressCount() const { return m_naddr; }
    DStringA AddressAt(DInt32 i) const;                  // A → "1.2.3.4" / AAAA → "2001:db8::1"
    DStringA CanonicalName() const { return m_cname; }   // 响应里的 CNAME 目标 (无则空)
    DInt32 SendCount() const { return m_sendCount; }
    DInt64 NextDeadline() const { return m_deadline; }

private:
    DDNSResult m_result;
    DUInt16 m_id;
    DUInt16 m_qtype;
    DBuffer m_req;
    DInt32 m_timeout;
    DInt32 m_maxTries;
    DInt32 m_sendCount;
    DInt64 m_deadline;
    DInt32 m_rcode;
    DInt32 m_naddr;
    DStringA m_addrs[kMaxAddrs];
    DStringA m_cname;

    D_DISALLOW_COPY_AND_ASSIGN(DDNSClient);
};
