//
//  DTLS13SessionCache.cpp — 客户端会话 (resumption PSK) 缓存 (见 .h)
//

#include "DTLS13SessionCache.h"
#include "Base/DStdLib.h"


DTLS13SessionEntry::DTLS13SessionEntry()
{
    pskLen = 0;
    cipher = 0;
    lifetime = 0;
    ageAdd = 0;
    receivedMs = 0;
    DSecureZero(psk, sizeof(psk));
}

DTLS13SessionEntry::~DTLS13SessionEntry()
{
    Clear();
}

DTLS13SessionEntry::DTLS13SessionEntry(const DTLS13SessionEntry& other)
    : key(other.key),
      ticket(other.ticket),
      pskLen(other.pskLen),
      cipher(other.cipher),
      lifetime(other.lifetime),
      ageAdd(other.ageAdd),
      receivedMs(other.receivedMs)
{
    DStdLib::memcpy(psk, other.psk, sizeof(psk));
}

DTLS13SessionEntry& DTLS13SessionEntry::operator=(const DTLS13SessionEntry& other)
{
    if (this != &other)
    {
        key = other.key;
        ticket = other.ticket;
        DSecureZero(psk, sizeof(psk));
        DStdLib::memcpy(psk, other.psk, sizeof(psk));
        pskLen = other.pskLen;
        cipher = other.cipher;
        lifetime = other.lifetime;
        ageAdd = other.ageAdd;
        receivedMs = other.receivedMs;
    }
    return *this;
}

DTLS13SessionEntry::DTLS13SessionEntry(DTLS13SessionEntry&& other) noexcept : DTLS13SessionEntry()
{
    Swap(other);
}

DTLS13SessionEntry& DTLS13SessionEntry::operator=(DTLS13SessionEntry&& other) noexcept
{
    if (this != &other)
    {
        DTLS13SessionEntry tmp((DTLS13SessionEntry&&)other);
        Swap(tmp);
    }
    return *this;
}

DVoid DTLS13SessionEntry::Swap(DTLS13SessionEntry& other) noexcept
{
    DStringA tmpKey = (DStringA&&)key;
    key = (DStringA&&)other.key;
    other.key = (DStringA&&)tmpKey;

    DBuffer tmpTicket = (DBuffer&&)ticket;
    ticket = (DBuffer&&)other.ticket;
    other.ticket = (DBuffer&&)tmpTicket;

    DByte tmpPsk[sizeof(psk)];
    DStdLib::memcpy(tmpPsk, psk, sizeof(psk));
    DStdLib::memcpy(psk, other.psk, sizeof(psk));
    DStdLib::memcpy(other.psk, tmpPsk, sizeof(psk));
    DSecureZero(tmpPsk, sizeof(tmpPsk));

    DInt32 tmpPl = pskLen;
    pskLen = other.pskLen;
    other.pskLen = tmpPl;
    DUInt16 tmpC = cipher;
    cipher = other.cipher;
    other.cipher = tmpC;
    DUInt32 tmpL = lifetime;
    lifetime = other.lifetime;
    other.lifetime = tmpL;
    DUInt32 tmpA = ageAdd;
    ageAdd = other.ageAdd;
    other.ageAdd = tmpA;
    DUInt64 tmpR = receivedMs;
    receivedMs = other.receivedMs;
    other.receivedMs = tmpR;
}

DVoid DTLS13SessionEntry::Clear()
{
    key = DStringA();
    ticket = DBuffer();
    DSecureZero(psk, sizeof(psk));
    pskLen = 0;
    cipher = 0;
    lifetime = 0;
    ageAdd = 0;
    receivedMs = 0;
}


DTLS13SessionCache::DTLS13SessionCache() : m_count(0) {}

DTLS13SessionCache::~DTLS13SessionCache()
{
    Clear();
}

DTLS13SessionCache::DTLS13SessionCache(DTLS13SessionCache&& other) noexcept : m_count(0)
{
    Swap(other);
}

DTLS13SessionCache& DTLS13SessionCache::operator=(DTLS13SessionCache&& other) noexcept
{
    if (this != &other)
    {
        DTLS13SessionCache tmp((DTLS13SessionCache&&)other);
        Swap(tmp);
    }
    return *this;
}

DVoid DTLS13SessionCache::Swap(DTLS13SessionCache& other) noexcept
{
    for (DInt32 i = 0; i < DTLS13_SESSION_CACHE_MAX; i++)
        m_entries[i].Swap(other.m_entries[i]);
    DInt32 tmpC = m_count;
    m_count = other.m_count;
    other.m_count = tmpC;
}

DVoid DTLS13SessionCache::MakeKey(const char* host, DUInt16 port, DStringA& out)
{
    char buf[300];
    DInt32 n = 0;
    if (host != NULL)
    {
        for (; host[n] != 0 && n < 255; n++)
        {
            char c = host[n];
            if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
            buf[n] = c;
        }
    }
    DStdLib::snprintf(buf + n, sizeof(buf) - n, ":%u", (unsigned)port);
    out = buf;
}

DBool DTLS13SessionCache::IsAlive(const DTLS13SessionEntry& e, DUInt64 nowMs)
{
    if (e.pskLen == 0 || e.lifetime == 0) return false;
    if (nowMs < e.receivedMs) return false;
    return (nowMs - e.receivedMs) < (DUInt64)e.lifetime * 1000ULL;
}

DInt32 DTLS13SessionCache::_Find(const DStringA& key) const
{
    for (DInt32 i = 0; i < m_count; i++)
    {
        if (m_entries[i].key == key) return i;
    }
    return -1;
}

DVoid DTLS13SessionCache::_RemoveAt(DInt32 idx)
{
    if (idx < 0 || idx >= m_count) return;
    for (DInt32 i = idx; i + 1 < m_count; i++)
    {
        m_entries[i].key = m_entries[i + 1].key;
        m_entries[i].ticket = m_entries[i + 1].ticket;
        DStdLib::memcpy(m_entries[i].psk, m_entries[i + 1].psk, sizeof(m_entries[i].psk));
        m_entries[i].pskLen = m_entries[i + 1].pskLen;
        m_entries[i].cipher = m_entries[i + 1].cipher;
        m_entries[i].lifetime = m_entries[i + 1].lifetime;
        m_entries[i].ageAdd = m_entries[i + 1].ageAdd;
        m_entries[i].receivedMs = m_entries[i + 1].receivedMs;
    }
    m_entries[m_count - 1].Clear();
    m_count--;
}

DBool DTLS13SessionCache::Put(const char* host, DUInt16 port, const DByte* ticket, DInt32 ticketLen, const DByte* psk,
                              DInt32 pskLen, DUInt16 cipher, DUInt32 lifetime, DUInt32 ageAdd, DUInt64 nowMs)
{
    if (host == NULL || host[0] == 0 || ticket == NULL || ticketLen <= 0 || ticketLen > DTLS13_SESSION_TICKET_MAX)
        return false;
    if (psk == NULL || (pskLen != 32 && pskLen != 48)) return false;
    if (lifetime == 0 || lifetime > DTLS13_SESSION_LIFETIME_MAX) return false;
    DBuffer tbuf((DVoid*)ticket, (DUInt32)ticketLen);
    if (tbuf.GetSize() != (DUInt32)ticketLen) return false;
    DStringA key;
    MakeKey(host, port, key);
    DInt32 idx = _Find(key);
    if (idx < 0)
    {
        if (m_count >= DTLS13_SESSION_CACHE_MAX)
        {
            // 淘汰最老的
            DInt32 oldest = 0;
            for (DInt32 i = 1; i < m_count; i++)
                if (m_entries[i].receivedMs < m_entries[oldest].receivedMs) oldest = i;
            _RemoveAt(oldest);
        }
        idx = m_count++;
    }
    DTLS13SessionEntry& e = m_entries[idx];
    e.key = key;
    e.ticket = tbuf;
    DSecureZero(e.psk, sizeof(e.psk));
    DStdLib::memcpy(e.psk, psk, pskLen);
    e.pskLen = pskLen;
    e.cipher = cipher;
    e.lifetime = lifetime;
    e.ageAdd = ageAdd;
    e.receivedMs = nowMs;
    return true;
}

DBool DTLS13SessionCache::Take(const char* host, DUInt16 port, DUInt64 nowMs, DTLS13SessionEntry* out)
{
    if (host == NULL || out == NULL) return false;
    DStringA key;
    MakeKey(host, port, key);
    DInt32 idx = _Find(key);
    if (idx < 0) return false;
    DTLS13SessionEntry& e = m_entries[idx];
    DBool alive = IsAlive(e, nowMs);
    if (alive)
    {
        out->key = e.key;
        out->ticket = e.ticket;
        DStdLib::memcpy(out->psk, e.psk, sizeof(out->psk));
        out->pskLen = e.pskLen;
        out->cipher = e.cipher;
        out->lifetime = e.lifetime;
        out->ageAdd = e.ageAdd;
        out->receivedMs = e.receivedMs;
    }
    _RemoveAt(idx);  // 用过 (或已过期) 都删
    return alive;
}

DBool DTLS13SessionCache::Has(const char* host, DUInt16 port, DUInt64 nowMs) const
{
    if (host == NULL) return false;
    DStringA key;
    MakeKey(host, port, key);
    DInt32 idx = _Find(key);
    return idx >= 0 && IsAlive(m_entries[idx], nowMs);
}

DVoid DTLS13SessionCache::Remove(const char* host, DUInt16 port)
{
    if (host == NULL) return;
    DStringA key;
    MakeKey(host, port, key);
    DInt32 idx = _Find(key);
    if (idx >= 0) _RemoveAt(idx);
}

DVoid DTLS13SessionCache::Clear()
{
    for (DInt32 i = 0; i < m_count; i++)
        m_entries[i].Clear();
    m_count = 0;
}
