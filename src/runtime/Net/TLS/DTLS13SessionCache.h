//
//  DTLS13SessionCache.h
//
//  TLS 1.3 客户端会话缓存 (R2.3, 2026-09): 存服务端 NewSessionTicket 派生出的 resumption PSK, 下次连同一
//  host:port 时由 DAsyncSSLClient 在 ClientHello 里带 pre_shared_key + psk_key_exchange_modes(psk_dhe_ke) 走
//  恢复握手 (省掉证书链传输与验签; 0-RTT 不做 —— 早期数据不防重放, HTTP 客户端没有必要冒这个险).
//
//  一个 DHttpClient 持一份 (客户端级); 纯数据结构, 不碰网络. 每张 ticket 只用一次 (Take 即删), 防跨连接关联.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"
#include "Base/DBuffer.h"

#define DTLS13_SESSION_CACHE_MAX 32
#define DTLS13_SESSION_TICKET_MAX 4096
#define DTLS13_SESSION_LIFETIME_MAX 604800  // RFC 8446 §4.6.1: ticket_lifetime ≤ 7 天

// 一条可恢复的会话 (一张 NewSessionTicket 的产物)
struct DAPI DTLS13SessionEntry
{
    DStringA key;        // "host:port" (host 小写)
    DBuffer ticket;      // 服务端给的 opaque ticket (原样回发做 PSK identity)
    DByte psk[48];       // resumption PSK = HKDF-Expand-Label(res_master, "resumption", ticket_nonce, hashLen)
    DInt32 pskLen;       // 32 / 48 (= 原会话套件的哈希长); 0 = 空条目
    DUInt16 cipher;      // 原会话协商的套件 (恢复时服务端只能选同哈希族的套件)
    DUInt32 lifetime;    // ticket_lifetime 秒
    DUInt32 ageAdd;      // ticket_age_add (算 obfuscated_ticket_age 用)
    DUInt64 receivedMs;  // 收到时刻 (单调毫秒)

    DTLS13SessionEntry();
    ~DTLS13SessionEntry();
    DTLS13SessionEntry(const DTLS13SessionEntry& other);
    DTLS13SessionEntry& operator=(const DTLS13SessionEntry& other);
    DTLS13SessionEntry(DTLS13SessionEntry&& other) noexcept;
    DTLS13SessionEntry& operator=(DTLS13SessionEntry&& other) noexcept;
    DVoid Swap(DTLS13SessionEntry& other) noexcept;
    DVoid Clear();
    DBool IsEmpty() const
    {
        return pskLen == 0;
    }
};

class DAPI DTLS13SessionCache
{
public:
    DTLS13SessionCache();
    ~DTLS13SessionCache();
    DTLS13SessionCache(DTLS13SessionCache&& other) noexcept;
    DTLS13SessionCache& operator=(DTLS13SessionCache&& other) noexcept;
    DVoid Swap(DTLS13SessionCache& other) noexcept;

    // 存一张 ticket. 同 key 已有则覆盖 (服务端每次握手都发新的); 满了淘汰最老的.
    // lifetime 0 / 超 7 天 / ticket 超长 / psk 长度不是 32|48 → 不存返 false.
    DBool Put(const char* host, DUInt16 port, const DByte* ticket, DInt32 ticketLen, const DByte* psk, DInt32 pskLen,
              DUInt16 cipher, DUInt32 lifetime, DUInt32 ageAdd, DUInt64 nowMs);
    // 取 host:port 的可用 ticket (未过期) 到 out 并**从缓存删除** (单次使用); 没有 / 已过期返 false.
    DBool Take(const char* host, DUInt16 port, DUInt64 nowMs, DTLS13SessionEntry* out);
    DBool Has(const char* host, DUInt16 port, DUInt64 nowMs) const;
    DVoid Remove(const char* host, DUInt16 port);
    DVoid Clear();
    DInt32 GetCount() const
    {
        return m_count;
    }
    static DVoid MakeKey(const char* host, DUInt16 port, DStringA& out);
    // 条目在 nowMs 是否仍在生命期内
    static DBool IsAlive(const DTLS13SessionEntry& e, DUInt64 nowMs);

private:
    DInt32 _Find(const DStringA& key) const;
    DVoid _RemoveAt(DInt32 idx);

    DTLS13SessionEntry m_entries[DTLS13_SESSION_CACHE_MAX];
    DInt32 m_count;

    D_DISALLOW_COPY_AND_ASSIGN(DTLS13SessionCache);
};
