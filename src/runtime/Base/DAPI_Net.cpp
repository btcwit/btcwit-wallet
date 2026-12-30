//
//  DAPI_Net.cpp
//
//  DSockAddr / DAddrInfo / DNetAPI: 跨平台 socket 抽象 (POSIX socket / winsock2 收敛于此).
//  (2026-09 从 DAPI.cpp 拆出; 前导头必须第一个 include.)
//
#include "Base/DAPI_Prologue.h"
#include "Base/DAtomic.h"
#include "Base/DNew.h"

////////////////////////////////////////////////////////////////////////////////////////////////////
// DSockAddr / DAddrInfo / DNetAPI
//
// 跨平台 socket 抽象. POSIX socket / Win winsock2 都收敛到这里, 让
// dream/DClasses/{Net,Async,DB}/*.cpp 都不需要 #include 任何平台头.
////////////////////////////////////////////////////////////////////////////////////////////////////

#include "Base/DString.h"  // DStringA (DSockAddr::ToString)
#if defined(BUILD_FOR_WINDOWS)
#include <mstcpip.h>  // SIO_KEEPALIVE_VALS / struct tcp_keepalive (DNetAPI::SetKeepAliveParams)
#endif

DSockAddr::DSockAddr() : m_family(0), m_port(0)
{
    for (DInt32 i = 0; i < 16; i++)
        m_addr[i] = 0;
    m_path[0] = 0;
}

DSockAddr DSockAddr::Unix(const char* path)
{
    DSockAddr a;
    if (path == nullptr || path[0] == 0) return a;
    if (path[0] == '@')
    {
#if defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
        if (path[1] == 0) return a;  // "@": 空抽象名 → invalid
#else
        return a;  // 抽象命名空间仅 Linux / Android 支持
#endif
    }
    DInt32 len = 0;
    while (path[len] != 0)
    {
        if (len + 1 >= (DInt32)sizeof(a.m_path)) return a;  // 放不下 (含 NUL) → invalid
        len++;
    }
    // 抽象命名空间走 sun_path[0]='\0' + name, 受限于内核 sun_path 长度 (108B)
    if (path[0] == '@' && len >= 108) return a;
    DStdLib::memcpy(a.m_path, path, (DSizeT)len + 1);
    a.m_family = 1;
    return a;
}

const char* DSockAddr::UnixPath() const
{
    return (m_family == 1) ? m_path : "";
}

DSockAddr DSockAddr::V4(DUInt32 ipHost, DUInt16 portHost)
{
    DSockAddr a;
    a.m_family = 4;
    a.m_port = portHost;
    a.m_addr[0] = (DUInt8)((ipHost >> 24) & 0xFF);
    a.m_addr[1] = (DUInt8)((ipHost >> 16) & 0xFF);
    a.m_addr[2] = (DUInt8)((ipHost >> 8) & 0xFF);
    a.m_addr[3] = (DUInt8)(ipHost & 0xFF);
    return a;
}

DSockAddr DSockAddr::V6(const DUInt8 ip6[16], DUInt16 portHost)
{
    DSockAddr a;
    a.m_family = 6;
    a.m_port = portHost;
    for (DInt32 i = 0; i < 16; i++)
        a.m_addr[i] = ip6[i];
    return a;
}

DSockAddr DSockAddr::Parse(DCStr text, DUInt16 portHost)
{
    DSockAddr a;
    if (text == nullptr) return a;

    // Lazy WSAStartup — inet_pton on Win 需要 winsock 已 init.
    DNetAPI::Init();

    // "[::1]" (URL 写法) 去方括号; "fe80::1%eth0" / "%3" 去 zone 后缀 (inet_pton 不认它们).
    // 拷到本地缓冲, 46 = INET6_ADDRSTRLEN (含 v4-mapped 最长形式) 够用, 再长必非法.
    char norm[64];
    {
        DCStr s = text;
        DInt32 n = 0;
        DBool bracketed = false;
        if (*s == '[')
        {
            bracketed = true;
            s++;
        }
        while (*s != 0 && *s != ']' && *s != '%' && n < (DInt32)sizeof(norm) - 1)
            norm[n++] = *s++;
        norm[n] = 0;
        if (*s == '%')
        {
            while (*s != 0 && *s != ']')
                s++;
        }
        // 方括号必须配对: "[::1" 与 "::1]" 都非法 (原来只跳过 ']' 不检查有没有开过, "[::1" 被当合法).
        if (bracketed)
        {
            if (*s != ']') return a;
            s++;
        }
        else if (*s == ']')
        {
            return a;
        }
        if (*s != 0 || n == 0) return a;  // 括号后还有东西 / 空串 → 非法
    }

    struct in_addr v4;
    if (::inet_pton(AF_INET, norm, &v4) == 1)
    {
        a.m_family = 4;
        a.m_port = portHost;
        const DByte* p = (const DByte*)&v4;
        for (DInt32 i = 0; i < 4; i++)
            a.m_addr[i] = p[i];
        return a;
    }
    struct in6_addr v6;
    if (::inet_pton(AF_INET6, norm, &v6) == 1)
    {
        a.m_family = 6;
        a.m_port = portHost;
        const DByte* p = (const DByte*)&v6;
        for (DInt32 i = 0; i < 16; i++)
            a.m_addr[i] = p[i];
        return a;
    }
    return a;  // 文字非合法 IP — IsValid() == false.
}

DSockAddr DSockAddr::Any(DBool ipv6, DUInt16 portHost)
{
    if (!ipv6) return V4(0, portHost);
    DUInt8 zero[16] = { 0 };
    return V6(zero, portHost);
}

DSockAddr DSockAddr::Loopback(DBool ipv6, DUInt16 portHost)
{
    if (!ipv6) return V4(0x7F000001u, portHost);
    DUInt8 lo[16] = { 0 };
    lo[15] = 1;
    return V6(lo, portHost);
}

DBool DSockAddr::IsLoopback() const
{
    if (m_family == 4) return m_addr[0] == 127;
    if (m_family == 6)
    {
        for (DInt32 i = 0; i < 15; i++)
            if (m_addr[i] != 0) return false;
        return m_addr[15] == 1;
    }
    return false;
}

DBool DSockAddr::IsMulticast() const
{
    if (m_family == 4) return (m_addr[0] & 0xF0) == 0xE0;
    if (m_family == 6) return m_addr[0] == 0xFF;
    return false;
}

DBool DSockAddr::IsUnspecified() const
{
    if (m_family == 0) return false;
    if (m_family == 1) return m_path[0] == '\0';
    DInt32 n = (m_family == 4) ? 4 : 16;
    for (DInt32 i = 0; i < n; i++)
        if (m_addr[i] != 0) return false;
    return true;
}

DBool DSockAddr::SameIP(const DSockAddr& o) const
{
    if (m_family != o.m_family || m_family == 0) return false;
    if (m_family == 1) return DStdLib::strcmp(m_path, o.m_path) == 0;
    DInt32 n = (m_family == 4) ? 4 : 16;
    for (DInt32 i = 0; i < n; i++)
        if (m_addr[i] != o.m_addr[i]) return false;
    return true;
}

DUInt32 DSockAddr::V4() const
{
    if (m_family != 4) return 0;
    return ((DUInt32)m_addr[0] << 24) | ((DUInt32)m_addr[1] << 16) | ((DUInt32)m_addr[2] << 8) | (DUInt32)m_addr[3];
}

const DUInt8* DSockAddr::V6() const
{
    return (m_family == 6) ? m_addr : nullptr;
}

// IPv6 文本 (RFC 5952): 小写 hex, 段内不补零, 最长的连续零段 (≥2 段) 压成 "::", 并列取最先的;
// v4-mapped (::ffff:a.b.c.d) 尾 4 字节按点分十进制. buf 至少 46 字节.
static DVoid _FormatV6(const DUInt8* a, char* buf, DInt32 cap)
{
    if (a == nullptr || buf == nullptr || cap <= 0) return;
    buf[0] = 0;
    DUInt32 g[8];
    for (DInt32 i = 0; i < 8; i++)
        g[i] = ((DUInt32)a[2 * i] << 8) | a[2 * i + 1];
    DBool v4mapped = true;
    for (DInt32 i = 0; i < 5; i++)
        if (g[i] != 0) v4mapped = false;
    if (g[5] != 0xFFFF) v4mapped = false;
    if (v4mapped)
    {
        DStdLib::snprintf(buf, cap, "::ffff:%u.%u.%u.%u", (unsigned)a[12], (unsigned)a[13], (unsigned)a[14],
                          (unsigned)a[15]);
        return;
    }
    // 找最长零段.
    DInt32 bestStart = -1, bestLen = 0;
    for (DInt32 i = 0; i < 8;)
    {
        if (g[i] != 0)
        {
            i++;
            continue;
        }
        DInt32 j = i;
        while (j < 8 && g[j] == 0)
            j++;
        if (j - i > bestLen)
        {
            bestLen = j - i;
            bestStart = i;
        }
        i = j;
    }
    if (bestLen < 2) bestStart = -1;
    DInt32 n = 0;
    for (DInt32 i = 0; i < 8 && n < cap - 1; i++)
    {
        if (i == bestStart)
        {
            DInt32 r = DStdLib::snprintf(buf + n, cap - n, "::");
            if (r > 0) n = (n + r < cap) ? (n + r) : (cap - 1);
            i += bestLen - 1;
            continue;
        }
        if (n > 0 && buf[n - 1] != ':')
        {
            DInt32 r = DStdLib::snprintf(buf + n, cap - n, ":");
            if (r > 0) n = (n + r < cap) ? (n + r) : (cap - 1);
        }
        if (n < cap - 1)
        {
            DInt32 r = DStdLib::snprintf(buf + n, cap - n, "%x", (unsigned)g[i]);
            if (r > 0) n = (n + r < cap) ? (n + r) : (cap - 1);
        }
    }
    buf[n] = 0;
}

DStringA DSockAddr::ToString() const
{
    char buf[80];
    if (m_family == 1) return DStringA(m_path);  // Unix domain: 就是路径
    if (m_family == 4)
    {
        DStdLib::snprintf(buf, sizeof(buf), "%u.%u.%u.%u:%u", (unsigned)m_addr[0], (unsigned)m_addr[1],
                          (unsigned)m_addr[2], (unsigned)m_addr[3], (unsigned)m_port);
        return DStringA(buf);
    }
    if (m_family == 6)
    {
        char ip[64];
        _FormatV6(m_addr, ip, sizeof(ip));
        DStdLib::snprintf(buf, sizeof(buf), "[%s]:%u", ip, (unsigned)m_port);
        return DStringA(buf);
    }
    return DStringA("<invalid>");
}

DStringA DSockAddr::IPString() const
{
    char buf[64];
    if (m_family == 1) return DStringA(m_path);
    if (m_family == 4)
    {
        DStdLib::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", (unsigned)m_addr[0], (unsigned)m_addr[1],
                          (unsigned)m_addr[2], (unsigned)m_addr[3]);
        return DStringA(buf);
    }
    if (m_family == 6)
    {
        _FormatV6(m_addr, buf, sizeof(buf));
        return DStringA(buf);
    }
    return DStringA();
}

DAddrInfo::DAddrInfo() : addr(), next(nullptr) {}

DAddrInfo::~DAddrInfo()
{
    DAddrInfo* cur = next;
    next = nullptr;
    while (cur != nullptr)
    {
        DAddrInfo* nxt = cur->next;
        cur->next = nullptr;
        delete cur;
        cur = nxt;
    }
}

// ---- DBadSocket / DSockError + DNET_E_* centralized ----
#if defined(BUILD_FOR_WINDOWS)
const DSocket DBadSocket = INVALID_SOCKET;
const DInt32 DSockError = SOCKET_ERROR;
const DInt32 DNET_E_AGAIN = WSAEWOULDBLOCK;
const DInt32 DNET_E_WOULDBLOCK = WSAEWOULDBLOCK;
const DInt32 DNET_E_INTR = WSAEINTR;
const DInt32 DNET_E_INPROGRESS = WSAEWOULDBLOCK;  // Win 连接 in-progress 返 WSAEWOULDBLOCK
#else
const DSocket DBadSocket = (DSocket)-1;
const DInt32 DSockError = -1;
const DInt32 DNET_E_AGAIN = EAGAIN;
const DInt32 DNET_E_WOULDBLOCK = EWOULDBLOCK;
const DInt32 DNET_E_INTR = EINTR;
const DInt32 DNET_E_INPROGRESS = EINPROGRESS;
#endif

// ---- DNetAPI ----

static DAtomInt32 s_netApiInit = 0;

static DSocket _CreateSocketCloexec(int family, int sockType, int proto)
{
#if defined(BUILD_FOR_WINDOWS)
#ifndef WSA_FLAG_NO_HANDLE_INHERIT
#define WSA_FLAG_NO_HANDLE_INHERIT 0x80
#endif
    SOCKET sk = ::WSASocketW(family, sockType, proto, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
    if (sk == INVALID_SOCKET)
    {
        sk = ::socket(family, sockType, proto);
        if (sk != INVALID_SOCKET) ::SetHandleInformation((HANDLE)sk, HANDLE_FLAG_INHERIT, 0);
    }
    return (DSocket)sk;
#else
    int s = -1;
#ifdef SOCK_CLOEXEC
    s = ::socket(family, sockType | SOCK_CLOEXEC, proto);
    if (s < 0 && (errno == EINVAL || errno == EPROTONOSUPPORT))
    {
        s = ::socket(family, sockType, proto);
        if (s >= 0) (void)::fcntl(s, F_SETFD, FD_CLOEXEC);
    }
#else
    s = ::socket(family, sockType, proto);
    if (s >= 0) (void)::fcntl(s, F_SETFD, FD_CLOEXEC);
#endif
#if defined(SO_NOSIGPIPE)
    if (s >= 0)
    {
        int on = 1;
        (void)::setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, (const char*)&on, sizeof(on));
    }
#endif
    return (s < 0) ? DBadSocket : (DSocket)s;
#endif
}

DBool DNetAPI::Init()
{
    if (DAtomLoad32(&s_netApiInit) == 2) return true;
    for (;;)
    {
        if (DAtomCAS32(&s_netApiInit, 0, 1))
        {
#if defined(BUILD_FOR_WINDOWS)
            WSADATA wsa;
            if (::WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
            {
                DAtomStoreRelease32(&s_netApiInit, 0);
                return false;
            }
#endif
            DAtomStoreRelease32(&s_netApiInit, 2);
            return true;
        }
        if (DAtomLoad32(&s_netApiInit) == 2) return true;
        DAtomSpinPause();
    }
}

DSocket DNetAPI::Socket(DBool bIPv6, DInt32 type)
{
    Init();
    int family = bIPv6 ? AF_INET6 : AF_INET;
    int sockType = SOCK_STREAM;
    int proto = IPPROTO_TCP;
    if (type == DSOCK_UDP)
    {
        sockType = SOCK_DGRAM;
        proto = IPPROTO_UDP;
    }
    else if (type == DSOCK_RAW)
    {
        sockType = SOCK_RAW;
        proto = IPPROTO_ICMP;  // DRaw 现仅用 ICMP raw; 如未来需 GRE/UDP-raw 等再扩 enum.
    }
    return _CreateSocketCloexec(family, sockType, proto);
}

DVoid DNetAPI::CloseSocket(DSocket s)
{
#if defined(BUILD_FOR_WINDOWS)
    ::closesocket(s);
#else
    ::close((int)s);
#endif
}

// Fill sockaddr_in / sockaddr_in6 from DSockAddr. Returns 0 on bad family.
static DInt32 _FillSockAddr(const DSockAddr& a, struct sockaddr_in* sa4, struct sockaddr_in6* sa6)
{
    if (a.m_family == 4)
    {
        DStdLib::memset(sa4, 0, sizeof(*sa4));
        sa4->sin_family = AF_INET;
        sa4->sin_port = htons(a.m_port);
        // m_addr[0..3] already network order; copy into sin_addr (also NO).
        DStdLib::memcpy(&sa4->sin_addr, a.m_addr, 4);
        return (DInt32)sizeof(*sa4);
    }
    if (a.m_family == 6)
    {
        DStdLib::memset(sa6, 0, sizeof(*sa6));
        sa6->sin6_family = AF_INET6;
        sa6->sin6_port = htons(a.m_port);
        DStdLib::memcpy(&sa6->sin6_addr, a.m_addr, 16);
        return (DInt32)sizeof(*sa6);
    }
    return 0;
}

// Inverse — sockaddr_in/in6 → DSockAddr.
static DBool _ReadSockAddr(const struct sockaddr* sa, DSockAddr* out)
{
    if (sa == nullptr || out == nullptr) return false;
    if (sa->sa_family == AF_INET)
    {
        const struct sockaddr_in* sa4 = (const struct sockaddr_in*)sa;
        out->m_family = 4;
        out->m_port = ntohs(sa4->sin_port);
        DStdLib::memcpy(out->m_addr, &sa4->sin_addr, 4);
        for (DInt32 i = 4; i < 16; i++)
            out->m_addr[i] = 0;
        return true;
    }
    if (sa->sa_family == AF_INET6)
    {
        const struct sockaddr_in6* sa6 = (const struct sockaddr_in6*)sa;
        out->m_family = 6;
        out->m_port = ntohs(sa6->sin6_port);
        DStdLib::memcpy(out->m_addr, &sa6->sin6_addr, 16);
        return true;
    }
    return false;
}

// Unix domain 形态 → sockaddr_un. 路径放不进本平台的 sun_path (Linux/Win 108, mac 104) 返 0.
// Linux / Android 支持 '@' 前缀的抽象命名空间 ("@/tmp/dbus-xxx" → sun_path[0]='\0' + 名,
// 返回精确地址长度 offsetof(sockaddr_un, sun_path) + 1 + 名长, 不带尾 0 填充, 与 dbus-daemon 对齐).
static DInt32 _FillSockAddrUn(const DSockAddr& a, struct sockaddr_un* su)
{
    if (a.m_family != 1) return 0;
    DInt32 len = 0;
    while (a.m_path[len] != 0)
        len++;
    if (len == 0 || len + 1 > (DInt32)sizeof(su->sun_path)) return 0;
    DStdLib::memset(su, 0, sizeof(*su));
    su->sun_family = AF_UNIX;
    if (a.m_path[0] == '@')
    {
#if defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
        if (len <= 1) return 0;
        su->sun_path[0] = 0;
        DStdLib::memcpy(su->sun_path + 1, a.m_path + 1, (DSizeT)(len - 1));
        return (DInt32)((const char*)su->sun_path - (const char*)su) + len;
#else
        return 0;
#endif
    }
    DStdLib::memcpy(su->sun_path, a.m_path, (DSizeT)len + 1);
    return (DInt32)sizeof(*su);
}

// libuv 1.53.0 长 Unix domain socket 路径支持:
// 当路径超过 sockaddr_un::sun_path 上限 (Linux 108B) 时, 在 Linux/Android 上以 O_DIRECTORY|O_CLOEXEC
// 打开父目录得到 dirFd, 通过 "/proc/self/fd/<dirFd>/<basename>" 装入 sun_path 执行 bind/connect,
// 全程线程安全、不修改进程 cwd。
static DBool _UnixBindOrConnect(DSocket s, const DSockAddr& a, DBool isBind)
{
    struct sockaddr_un su;
    DInt32 ulen = _FillSockAddrUn(a, &su);
    if (ulen > 0)
    {
        return isBind ? (::bind(s, (const struct sockaddr*)&su, (int)ulen) == 0)
                      : (::connect(s, (const struct sockaddr*)&su, (int)ulen) == 0);
    }
#if defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
    if (a.m_family != 1 || a.m_path[0] == '\0' || a.m_path[0] == '@') return false;
    DInt32 len = 0;
    DInt32 lastSlash = -1;
    while (a.m_path[len] != '\0')
    {
        if (a.m_path[len] == '/') lastSlash = len;
        ++len;
    }
    if (lastSlash < 0 || lastSlash + 1 >= len) return false;
    const char* base = a.m_path + lastSlash + 1;
    DInt32 baseLen = len - (lastSlash + 1);
    if (baseLen <= 0 || baseLen > 72) return false;
    if ((baseLen == 1 && base[0] == '.') || (baseLen == 2 && base[0] == '.' && base[1] == '.')) return false;

    char dirBuf[512];
    if (lastSlash == 0)
    {
        dirBuf[0] = '/';
        dirBuf[1] = '\0';
    }
    else
    {
        if (lastSlash >= (DInt32)sizeof(dirBuf)) return false;
        DStdLib::memcpy(dirBuf, a.m_path, (DSizeT)lastSlash);
        dirBuf[lastSlash] = '\0';
    }

    int dirFd = ::open(dirBuf, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirFd < 0) return false;

    DStdLib::memset(&su, 0, sizeof(su));
    su.sun_family = AF_UNIX;
    DInt32 written = DStdLib::snprintf(su.sun_path, sizeof(su.sun_path), "/proc/self/fd/%d/%s", dirFd, base);
    if (written <= 0 || written >= (DInt32)sizeof(su.sun_path))
    {
        ::close(dirFd);
        errno = ENAMETOOLONG;
        return false;
    }
    int rc = isBind ? ::bind(s, (const struct sockaddr*)&su, (socklen_t)sizeof(su))
                    : ::connect(s, (const struct sockaddr*)&su, (socklen_t)sizeof(su));
    int savedErr = errno;
    ::close(dirFd);
    errno = savedErr;
    return rc == 0;
#else
    return false;
#endif
}

DBool DNetAPI::Bind(DSocket s, const DSockAddr& a)
{
    if (a.m_family == 1)
    {
        return _UnixBindOrConnect(s, a, true);
    }
    struct sockaddr_in sa4;
    struct sockaddr_in6 sa6;
    DInt32 len = _FillSockAddr(a, &sa4, &sa6);
    if (len == 0) return false;
    const struct sockaddr* p = (a.m_family == 4) ? (const struct sockaddr*)&sa4 : (const struct sockaddr*)&sa6;
    return ::bind(s, p, (int)len) == 0;
}

DBool DNetAPI::Connect(DSocket s, const DSockAddr& a)
{
    if (a.m_family == 1)
    {
        return _UnixBindOrConnect(s, a, false);
    }
    struct sockaddr_in sa4;
    struct sockaddr_in6 sa6;
    DInt32 len = _FillSockAddr(a, &sa4, &sa6);
    if (len == 0) return false;
    const struct sockaddr* p = (a.m_family == 4) ? (const struct sockaddr*)&sa4 : (const struct sockaddr*)&sa6;
    return ::connect(s, p, (int)len) == 0;
}

DBool DNetAPI::ConnectTimeout(DSocket s, const DSockAddr& a, DUInt32 timeoutMs, const volatile DBool* cancelFlag)
{
    if (s == DBadSocket) return false;
    if (cancelFlag != nullptr && *cancelFlag) return false;
    if (timeoutMs == 0 && cancelFlag == nullptr) return Connect(s, a);
    if (a.m_family == 1) return Connect(s, a);

    struct sockaddr_in sa4;
    struct sockaddr_in6 sa6;
    DInt32 len = _FillSockAddr(a, &sa4, &sa6);
    if (len == 0) return false;
    const struct sockaddr* p = (a.m_family == 4) ? (const struct sockaddr*)&sa4 : (const struct sockaddr*)&sa6;

    if (!SetNonBlocking(s, true)) return Connect(s, a);
    int rc = ::connect(s, p, (int)len);
    if (rc == 0)
    {
        SetNonBlocking(s, false);
        return true;
    }
#if defined(BUILD_FOR_WINDOWS)
    int err = ::WSAGetLastError();
    if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS)
    {
        SetNonBlocking(s, false);
        return false;
    }
#else
    int err = errno;
    if (err != EINPROGRESS && err != EALREADY && err != EWOULDBLOCK)
    {
        SetNonBlocking(s, false);
        return false;
    }
    if ((int)s < 0)
    {
        SetNonBlocking(s, false);
        return false;
    }
#endif

    DUInt32 totalMs = (timeoutMs != 0) ? timeoutMs : 15000u;
    DUInt64 startMs = DBaseAPI::MonotonicMs();
    for (;;)
    {
        if (cancelFlag != nullptr && *cancelFlag)
        {
            SetNonBlocking(s, false);
            return false;
        }
        DUInt64 nowMs = DBaseAPI::MonotonicMs();
        DUInt64 elapsedMs = (nowMs >= startMs) ? (nowMs - startMs) : 0;
        if (elapsedMs >= (DUInt64)totalMs) break;
        DUInt64 remMs = (DUInt64)totalMs - elapsedMs;
        DUInt32 sliceMs = (remMs < 20u) ? (DUInt32)remMs : 20u;
        if (sliceMs == 0) sliceMs = 1u;

#if defined(BUILD_FOR_WINDOWS)
        fd_set wfds;
        fd_set efds;
        FD_ZERO(&wfds);
        FD_ZERO(&efds);
        FD_SET(s, &wfds);
        FD_SET(s, &efds);
        struct timeval tv;
        tv.tv_sec = (long)(sliceMs / 1000);
        tv.tv_usec = (long)((sliceMs % 1000) * 1000);
        int sel = ::select(0, nullptr, &wfds, &efds, &tv);
        if (sel < 0)
        {
            SetNonBlocking(s, false);
            return false;
        }
        if (sel > 0)
        {
            DInt32 soErr = GetSocketError(s);
            SetNonBlocking(s, false);
            if (soErr != 0) return false;
            if (FD_ISSET(s, &efds) && !FD_ISSET(s, &wfds)) return false;
            return FD_ISSET(s, &wfds) != 0;
        }
#else
        struct pollfd pfd;
        pfd.fd = (int)s;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        int sel = ::poll(&pfd, 1, (int)sliceMs);
        if (sel < 0)
        {
            if (errno == EINTR) continue;
            SetNonBlocking(s, false);
            return false;
        }
        if (sel > 0)
        {
            if (pfd.revents & POLLNVAL)
            {
                SetNonBlocking(s, false);
                return false;
            }
            DInt32 soErr = GetSocketError(s);
            SetNonBlocking(s, false);
            if (soErr != 0) return false;
            if ((pfd.revents & (POLLERR | POLLHUP)) && !(pfd.revents & POLLOUT)) return false;
            return (pfd.revents & POLLOUT) != 0;
        }
#endif
    }
    SetNonBlocking(s, false);
    return false;
}

DInt32 DNetAPI::ProbeTcpPorts(const DSockAddr* targets, DInt32 count, DUInt8* openOut, DUInt32 timeoutMs,
                              const volatile DBool* cancelFlag)
{
    if (targets == nullptr || openOut == nullptr || count <= 0) return 0;
    Init();
    for (DInt32 i = 0; i < count; i++)
        openOut[i] = 0;
    if (cancelFlag != nullptr && *cancelFlag) return 0;

    const DInt32 kMaxBatch = 32;
    DInt32 totalOpen = 0;

    for (DInt32 base = 0; base < count; base += kMaxBatch)
    {
        if (cancelFlag != nullptr && *cancelFlag) break;
        DInt32 batchN = count - base;
        if (batchN > kMaxBatch) batchN = kMaxBatch;

        DSocket socks[kMaxBatch];
        DInt32 pending = 0;
        for (DInt32 i = 0; i < batchN; i++)
        {
            socks[i] = DBadSocket;
            const DSockAddr& a = targets[base + i];
            if (a.m_family != 4 && a.m_family != 6) continue;
            DSocket s = Socket(a.m_family == 6, DSOCK_TCP);
            if (s == DBadSocket) continue;
#if !defined(BUILD_FOR_WINDOWS)
            if ((int)s < 0)
            {
                CloseSocket(s);
                continue;
            }
#endif
            SetNonBlocking(s, true);
            struct sockaddr_in sa4;
            struct sockaddr_in6 sa6;
            DInt32 len = _FillSockAddr(a, &sa4, &sa6);
            const struct sockaddr* p = (a.m_family == 4) ? (const struct sockaddr*)&sa4 : (const struct sockaddr*)&sa6;
            int rc = ::connect(s, p, (int)len);
            if (rc == 0)
            {
                openOut[base + i] = 1;
                totalOpen++;
                SetLinger(s, true, 0);
                CloseSocket(s);
                continue;
            }
#if defined(BUILD_FOR_WINDOWS)
            int err = ::WSAGetLastError();
            if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS)
            {
                CloseSocket(s);
                continue;
            }
#else
            int err = errno;
            if (err != EINPROGRESS && err != EALREADY && err != EWOULDBLOCK)
            {
                CloseSocket(s);
                continue;
            }
#endif
            socks[i] = s;
            pending++;
        }

        DUInt32 waitTotal = (timeoutMs > 0) ? timeoutMs : 180u;
        DUInt64 startMs = DBaseAPI::MonotonicMs();
        while (pending > 0)
        {
            if (cancelFlag != nullptr && *cancelFlag) break;
            DUInt64 nowMs = DBaseAPI::MonotonicMs();
            DUInt64 elapsed = (nowMs >= startMs) ? (nowMs - startMs) : 0;
            if (elapsed >= (DUInt64)waitTotal) break;
            DUInt64 rem = (DUInt64)waitTotal - elapsed;
            DUInt32 slice = (rem < 20u) ? (DUInt32)rem : 20u;
            if (slice == 0) slice = 1u;

#if defined(BUILD_FOR_WINDOWS)
            fd_set wfds;
            fd_set efds;
            FD_ZERO(&wfds);
            FD_ZERO(&efds);
            for (DInt32 i = 0; i < batchN; i++)
            {
                if (socks[i] != DBadSocket)
                {
                    FD_SET(socks[i], &wfds);
                    FD_SET(socks[i], &efds);
                }
            }
            struct timeval tv;
            tv.tv_sec = (long)(slice / 1000);
            tv.tv_usec = (long)((slice % 1000) * 1000);
            int sel = ::select(0, nullptr, &wfds, &efds, &tv);
            if (sel < 0) break;
            if (sel > 0)
            {
                for (DInt32 i = 0; i < batchN; i++)
                {
                    DSocket s = socks[i];
                    if (s == DBadSocket) continue;
                    DBool wReady = FD_ISSET(s, &wfds) != 0;
                    DBool eReady = FD_ISSET(s, &efds) != 0;
                    if (wReady || eReady)
                    {
                        DInt32 soErr = GetSocketError(s);
                        if (wReady && soErr == 0)
                        {
                            openOut[base + i] = 1;
                            totalOpen++;
                        }
                        SetLinger(s, true, 0);
                        CloseSocket(s);
                        socks[i] = DBadSocket;
                        pending--;
                    }
                }
            }
#else
            struct pollfd pfds[kMaxBatch];
            DInt32 idxMap[kMaxBatch];
            DInt32 npfds = 0;
            for (DInt32 i = 0; i < batchN; i++)
            {
                if (socks[i] != DBadSocket)
                {
                    pfds[npfds].fd = (int)socks[i];
                    pfds[npfds].events = POLLOUT;
                    pfds[npfds].revents = 0;
                    idxMap[npfds] = i;
                    npfds++;
                }
            }
            int sel = ::poll(pfds, (nfds_t)npfds, (int)slice);
            if (sel < 0)
            {
                if (errno == EINTR) continue;
                break;
            }
            if (sel > 0)
            {
                for (DInt32 k = 0; k < npfds; k++)
                {
                    short rev = pfds[k].revents;
                    if (rev == 0) continue;
                    DInt32 i = idxMap[k];
                    DSocket s = socks[i];
                    DInt32 soErr = (rev & POLLNVAL) ? -1 : GetSocketError(s);
                    if ((rev & POLLOUT) && soErr == 0)
                    {
                        openOut[base + i] = 1;
                        totalOpen++;
                    }
                    SetLinger(s, true, 0);
                    CloseSocket(s);
                    socks[i] = DBadSocket;
                    pending--;
                }
            }
#endif
        }

        for (DInt32 i = 0; i < batchN; i++)
        {
            if (socks[i] != DBadSocket)
            {
                SetLinger(socks[i], true, 0);
                CloseSocket(socks[i]);
                socks[i] = DBadSocket;
            }
        }
    }
    return totalOpen;
}

DBool DNetAPI::Listen(DSocket s, DInt32 backlog)
{
    return ::listen(s, (int)backlog) == 0;
}

DBool DNetAPI::ShutdownBoth(DSocket s)
{
    return Shutdown(s, 2);
}

DBool DNetAPI::Shutdown(DSocket s, DInt32 how)
{
    if (how < 0 || how > 2) return false;
#if defined(BUILD_FOR_WINDOWS)
    DInt32 direction = how == 0 ? SD_RECEIVE : (how == 1 ? SD_SEND : SD_BOTH);
#else
    DInt32 direction = how == 0 ? SHUT_RD : (how == 1 ? SHUT_WR : SHUT_RDWR);
#endif
    return ::shutdown(s, direction) == 0;
}

DSocket DNetAPI::Accept(DSocket listenSock, DSockAddr* outPeer)
{
    // 必须用 sockaddr_storage: 内核往这里写对端地址, AF_UNIX 的 sockaddr_un 有 110 字节,
    // 远超 sockaddr_in6 的 28 —— 用小缓冲会被 accept 直接写爆栈帧 (Windows 上实测把返回地址
    // 冲成 0, 返回时跳到地址 0; Linux 会按 addrlen 截断所以看不出来). R3.7 加 AF_UNIX 后暴露.
    struct sockaddr_storage ss;
    socklen_t slen = (socklen_t)sizeof(ss);
#if defined(BUILD_FOR_WINDOWS)
    DSocket s = (DSocket)::accept(listenSock, (struct sockaddr*)&ss, &slen);
    if (s == INVALID_SOCKET) return s;
    ::SetHandleInformation((HANDLE)s, HANDLE_FLAG_INHERIT, 0);
#elif (defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)) && defined(SOCK_CLOEXEC)
    int fd = ::accept4((int)listenSock, (struct sockaddr*)&ss, &slen, SOCK_CLOEXEC);
    if (fd < 0 && errno == ENOSYS)
    {
        fd = ::accept((int)listenSock, (struct sockaddr*)&ss, &slen);
        if (fd >= 0) (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
    }
    if (fd < 0) return DBadSocket;
    DSocket s = (DSocket)fd;
#else
    int fd = ::accept((int)listenSock, (struct sockaddr*)&ss, &slen);
    if (fd < 0) return DBadSocket;
    (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
#if defined(SO_NOSIGPIPE)
    int on = 1;
    (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, (const char*)&on, sizeof(on));
#endif
    DSocket s = (DSocket)fd;
#endif
    if (outPeer != nullptr) _ReadSockAddr((const struct sockaddr*)&ss, outPeer);
    return s;
}

// 往一个对端已经关闭的 socket 上 send, POSIX 默认给进程发 SIGPIPE, 默认处置是**终止
// 进程**。对网络库来说这不可接受 —— 服务端给已断开的客户端写一次就整个没了。
// Linux/Android 用 MSG_NOSIGNAL 逐次抑制; mac/iOS 没这个 flag, 改在 Socket()/Accept() 里置
// SO_NOSIGPIPE。不去动全进程的 signal 处置: 那是调用方的状态, 库不该替它改。
#if defined(MSG_NOSIGNAL)
#define D_SEND_FLAGS MSG_NOSIGNAL
#else
#define D_SEND_FLAGS 0
#endif

DInt32 DNetAPI::Send(DSocket s, const DByte* buf, DUInt32 len)
{
    if (len > 0x7FFFFFFFu) len = 0x7FFFFFFFu;
    int n = (int)::send(s, (const char*)buf, (int)len, D_SEND_FLAGS);
#if defined(BUILD_FOR_WINDOWS)
    return n == SOCKET_ERROR ? -1 : n;
#else
    return n;  // -1 on error, 0 on EOF
#endif
}

DInt32 DNetAPI::Recv(DSocket s, DByte* buf, DUInt32 len)
{
    if (len > 0x7FFFFFFFu) len = 0x7FFFFFFFu;
    int n = (int)::recv(s, (char*)buf, (int)len, 0);
#if defined(BUILD_FOR_WINDOWS)
    return n == SOCKET_ERROR ? -1 : n;
#else
    return n;
#endif
}

DInt32 DNetAPI::SendV(DSocket s, const DIOVec* iov, DInt32 iovcnt)
{
    if (s == DBadSocket || iovcnt < 0 || (iovcnt > 0 && iov == nullptr)) return -1;
    if (iovcnt == 0) return 0;

#if !defined(BUILD_FOR_WINDOWS) && defined(IOV_MAX)
    if (iovcnt > IOV_MAX) iovcnt = IOV_MAX;
#endif
    for (DInt32 i = 0; i < iovcnt; ++i)
    {
        if (iov[i].len > 0 && iov[i].base == nullptr) return -1;
    }

#if defined(BUILD_FOR_WINDOWS)
    WSABUF stackBufs[16];
    WSABUF* wbufs = stackBufs;
    if (iovcnt > 16)
    {
        wbufs = (WSABUF*)DALLOC(sizeof(WSABUF) * (DSizeT)iovcnt);
        if (wbufs == nullptr) return -1;
    }
    DInt32 nbufs = 0;
    DUInt64 totalCap = 0;
    for (DInt32 i = 0; i < iovcnt; ++i)
    {
        if (iov[i].len == 0) continue;
        DUInt64 rem = 0x7FFFFFFFu - totalCap;
        if (rem == 0) break;
        DUInt32 take = ((DUInt64)iov[i].len > rem) ? (DUInt32)rem : iov[i].len;
        wbufs[nbufs].buf = (CHAR*)iov[i].base;
        wbufs[nbufs].len = (ULONG)take;
        totalCap += take;
        ++nbufs;
    }
    if (nbufs == 0)
    {
        if (wbufs != stackBufs) DFREE(wbufs);
        return 0;
    }
    DWORD sent = 0;
    int rc = ::WSASend(s, wbufs, (DWORD)nbufs, &sent, 0, nullptr, nullptr);
    int wsaErr = (rc == SOCKET_ERROR) ? ::WSAGetLastError() : 0;
    if (wbufs != stackBufs) DFREE(wbufs);
    if (rc == SOCKET_ERROR)
    {
        ::WSASetLastError(wsaErr);
        return -1;
    }
    return (DInt32)sent;
#else
    struct iovec stackIov[16];
    struct iovec* nativeIov = stackIov;
    if (iovcnt > 16)
    {
        nativeIov = (struct iovec*)DALLOC(sizeof(struct iovec) * (DSizeT)iovcnt);
        if (nativeIov == nullptr)
        {
            errno = ENOMEM;
            return -1;
        }
    }
    int nbufs = 0;
    DUInt64 totalCap = 0;
    for (DInt32 i = 0; i < iovcnt; ++i)
    {
        if (iov[i].len == 0) continue;
        DUInt64 rem = 0x7FFFFFFFu - totalCap;
        if (rem == 0) break;
        DUInt32 take = ((DUInt64)iov[i].len > rem) ? (DUInt32)rem : iov[i].len;
        nativeIov[nbufs].iov_base = iov[i].base;
        nativeIov[nbufs].iov_len = (size_t)take;
        totalCap += take;
        ++nbufs;
    }
    if (nbufs == 0)
    {
        if (nativeIov != stackIov) DFREE(nativeIov);
        return 0;
    }
    ssize_t n = -1;
#if defined(MSG_NOSIGNAL)
    struct msghdr msg;
    DStdLib::memset(&msg, 0, sizeof(msg));
    msg.msg_iov = nativeIov;
    msg.msg_iovlen = (size_t)nbufs;
    do
    {
        n = ::sendmsg((int)s, &msg, MSG_NOSIGNAL);
    } while (n < 0 && errno == EINTR);
    if (n < 0 && errno == ENOTSOCK)
    {
        DUnixAPI::SigpipeState sp;
        DUnixAPI::sigpipe_block(&sp);
        do
        {
            n = ::writev((int)s, nativeIov, nbufs);
        } while (n < 0 && errno == EINTR);
        int werr = (n < 0) ? errno : 0;
        DUnixAPI::sigpipe_restore(&sp, (n < 0 && werr == EPIPE) ? 1 : 0);
        if (n < 0) errno = werr;
    }
#else
    do
    {
        n = ::writev((int)s, nativeIov, nbufs);
    } while (n < 0 && errno == EINTR);
#endif
    int savedErr = (n < 0) ? errno : 0;
    if (nativeIov != stackIov) DFREE(nativeIov);
    if (n < 0)
    {
        errno = savedErr;
        return -1;
    }
    return (DInt32)n;
#endif
}

DInt32 DNetAPI::RecvV(DSocket s, DIOVec* iov, DInt32 iovcnt)
{
    if (s == DBadSocket || iovcnt < 0 || (iovcnt > 0 && iov == nullptr)) return -1;
    if (iovcnt == 0) return 0;

#if !defined(BUILD_FOR_WINDOWS) && defined(IOV_MAX)
    if (iovcnt > IOV_MAX) iovcnt = IOV_MAX;
#endif
    for (DInt32 i = 0; i < iovcnt; ++i)
    {
        if (iov[i].len > 0 && iov[i].base == nullptr) return -1;
    }

#if defined(BUILD_FOR_WINDOWS)
    WSABUF stackBufs[16];
    WSABUF* wbufs = stackBufs;
    if (iovcnt > 16)
    {
        wbufs = (WSABUF*)DALLOC(sizeof(WSABUF) * (DSizeT)iovcnt);
        if (wbufs == nullptr) return -1;
    }
    DInt32 nbufs = 0;
    DUInt64 totalCap = 0;
    for (DInt32 i = 0; i < iovcnt; ++i)
    {
        if (iov[i].len == 0) continue;
        DUInt64 rem = 0x7FFFFFFFu - totalCap;
        if (rem == 0) break;
        DUInt32 take = ((DUInt64)iov[i].len > rem) ? (DUInt32)rem : iov[i].len;
        wbufs[nbufs].buf = (CHAR*)iov[i].base;
        wbufs[nbufs].len = (ULONG)take;
        totalCap += take;
        ++nbufs;
    }
    if (nbufs == 0)
    {
        if (wbufs != stackBufs) DFREE(wbufs);
        return 0;
    }
    DWORD got = 0;
    DWORD flags = 0;
    int rc = ::WSARecv(s, wbufs, (DWORD)nbufs, &got, &flags, nullptr, nullptr);
    int wsaErr = (rc == SOCKET_ERROR) ? ::WSAGetLastError() : 0;
    if (wbufs != stackBufs) DFREE(wbufs);
    if (rc == SOCKET_ERROR)
    {
        ::WSASetLastError(wsaErr);
        return -1;
    }
    return (DInt32)got;
#else
    struct iovec stackIov[16];
    struct iovec* nativeIov = stackIov;
    if (iovcnt > 16)
    {
        nativeIov = (struct iovec*)DALLOC(sizeof(struct iovec) * (DSizeT)iovcnt);
        if (nativeIov == nullptr)
        {
            errno = ENOMEM;
            return -1;
        }
    }
    int nbufs = 0;
    DUInt64 totalCap = 0;
    for (DInt32 i = 0; i < iovcnt; ++i)
    {
        if (iov[i].len == 0) continue;
        DUInt64 rem = 0x7FFFFFFFu - totalCap;
        if (rem == 0) break;
        DUInt32 take = ((DUInt64)iov[i].len > rem) ? (DUInt32)rem : iov[i].len;
        nativeIov[nbufs].iov_base = iov[i].base;
        nativeIov[nbufs].iov_len = (size_t)take;
        totalCap += take;
        ++nbufs;
    }
    if (nbufs == 0)
    {
        if (nativeIov != stackIov) DFREE(nativeIov);
        return 0;
    }
    ssize_t n;
    do
    {
        n = ::readv((int)s, nativeIov, nbufs);
    } while (n < 0 && errno == EINTR);
    int savedErr = (n < 0) ? errno : 0;
    if (nativeIov != stackIov) DFREE(nativeIov);
    if (n < 0)
    {
        errno = savedErr;
        return -1;
    }
    return (DInt32)n;
#endif
}

DInt32 DNetAPI::SendFileChunk(DSocket s, DFileHandle hFile, DUInt64 offset, DUInt32 count, DBool* outWouldBlock)
{
    if (outWouldBlock != nullptr) *outWouldBlock = false;
    if (s == DBadSocket) return -1;
    if (count == 0) return 0;
#if defined(BUILD_FOR_WINDOWS)
    if (hFile == nullptr || hFile == (DFileHandle)INVALID_HANDLE_VALUE) return -1;
#else
    int fd = (int)hFile;
    if (fd < 0) return -1;
#endif
    DUInt32 toRead = count > 65536u ? 65536u : count;
    DByte* buf = (DByte*)DALLOC(toRead);
    if (buf == nullptr) return -1;
#if defined(BUILD_FOR_WINDOWS)
    OVERLAPPED ov;
    DStdLib::memset(&ov, 0, sizeof(ov));
    ov.Offset = (DWORD)(offset & 0xFFFFFFFFu);
    ov.OffsetHigh = (DWORD)(offset >> 32);
    HANDLE hEvt = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (hEvt == nullptr)
    {
        DFREE(buf);
        return -1;
    }
    // Setting the low bit prevents completion notification on an IOCP-bound handle
    ov.hEvent = (HANDLE)((DSizeT)hEvt | (DSizeT)1);
    DWORD bytesRead = 0;
    BOOL ok = ::ReadFile((HANDLE)hFile, buf, (DWORD)toRead, &bytesRead, &ov);
    if (!ok)
    {
        DWORD err = ::GetLastError();
        if (err == ERROR_IO_PENDING)
        {
            ok = ::GetOverlappedResult((HANDLE)hFile, &ov, &bytesRead, TRUE);
            if (!ok) err = ::GetLastError();
        }
        if (!ok)
        {
            ::CloseHandle(hEvt);
            DFREE(buf);
            if (err == ERROR_HANDLE_EOF) return 0;
            return -1;
        }
    }
    ::CloseHandle(hEvt);
    if (bytesRead == 0)
    {
        DFREE(buf);
        return 0;
    }
    DUInt32 readCount = (DUInt32)bytesRead;
#else
    ssize_t nRead = -1;
    do
    {
        nRead = ::pread(fd, buf, (size_t)toRead, (off_t)offset);
    } while (nRead < 0 && errno == EINTR);
    if (nRead <= 0)
    {
        DFREE(buf);
        return nRead == 0 ? 0 : -1;
    }
    DUInt32 readCount = (DUInt32)nRead;
#endif
    DInt32 sent = Send(s, buf, readCount);
    DInt32 err = (sent < 0) ? DNetAPI::GetLastError() : 0;
    DFREE(buf);
    if (sent < 0)
    {
        if (err == DNET_E_AGAIN || err == DNET_E_WOULDBLOCK)
        {
            if (outWouldBlock != nullptr) *outWouldBlock = true;
            return 0;
        }
        return -1;
    }
    return sent;
}

DInt32 DNetAPI::SendTo(DSocket s, const DByte* buf, DUInt32 len, const DSockAddr& to)
{
    if (len > 0x7FFFFFFFu) len = 0x7FFFFFFFu;
    struct sockaddr_in sa4;
    struct sockaddr_in6 sa6;
    DInt32 alen = _FillSockAddr(to, &sa4, &sa6);
    if (alen == 0) return -1;
    const struct sockaddr* p = (to.m_family == 4) ? (const struct sockaddr*)&sa4 : (const struct sockaddr*)&sa6;
    int n = (int)::sendto(s, (const char*)buf, (int)len, D_SEND_FLAGS, p, (int)alen);
#if defined(BUILD_FOR_WINDOWS)
    return n == SOCKET_ERROR ? -1 : n;
#else
    return n;
#endif
}

DInt32 DNetAPI::RecvFrom(DSocket s, DByte* buf, DUInt32 len, DSockAddr* outFrom)
{
    if (len > 0x7FFFFFFFu) len = 0x7FFFFFFFu;
    struct sockaddr_storage ss;  // 同 accept: AF_UNIX 地址 110 字节, 不能用 sockaddr_in6
    DStdLib::memset(&ss, 0, sizeof(ss));
    socklen_t slen = (socklen_t)sizeof(ss);
    int n = (int)::recvfrom(s, (char*)buf, (int)len, 0, (struct sockaddr*)&ss, &slen);
#if defined(BUILD_FOR_WINDOWS)
    if (n == SOCKET_ERROR) return -1;
#else
    if (n < 0) return -1;
#endif
    if (outFrom != nullptr)
    {
        if (slen >= (socklen_t)sizeof(ss.ss_family))
            _ReadSockAddr((const struct sockaddr*)&ss, outFrom);
        else
            *outFrom = DSockAddr();
    }
    return n;
}

DInt32 DNetAPI::SendToBatch(DSocket s, DUdpPacket* pkts, DInt32 count)
{
    // libuv 1.53.0 UDP 严格参数校验: 限制批量条数上限、前置校验载荷指针/地址与 RFC 768 最大 UDP 载荷
    const DInt32 kMaxBatch = 1024;
    const DUInt32 kMaxUdpPayload = 65527u;
    if (pkts == nullptr || count <= 0 || count > kMaxBatch) return -1;
    for (DInt32 i = 0; i < count; ++i)
    {
        pkts[i].resultLen = -1;
        if ((pkts[i].len > 0u && pkts[i].buf == nullptr) || pkts[i].len > kMaxUdpPayload || !pkts[i].addr.IsValid() ||
            (pkts[i].addr.m_family != 4 && pkts[i].addr.m_family != 6))
        {
            return -1;
        }
    }

#if defined(BUILD_FOR_LINUX) && !defined(BUILD_FOR_ANDROID)
    const DInt32 kChunk = 16;
    DInt32 totalSent = 0;
    DByte emptyByte = 0;
    while (totalSent < count)
    {
        DInt32 chunk = count - totalSent;
        if (chunk > kChunk) chunk = kChunk;

        struct mmsghdr msgs[kChunk];
        struct iovec iovs[kChunk];
        struct sockaddr_storage addrs[kChunk];
        DStdLib::memset(msgs, 0, sizeof(msgs));
        DStdLib::memset(iovs, 0, sizeof(iovs));
        DStdLib::memset(addrs, 0, sizeof(addrs));

        for (DInt32 i = 0; i < chunk; ++i)
        {
            const DUdpPacket& p = pkts[totalSent + i];
            if ((p.len > 0u && p.buf == nullptr) || !p.addr.IsValid())
            {
                return (totalSent > 0) ? totalSent : -1;
            }
            struct sockaddr_in sa4;
            struct sockaddr_in6 sa6;
            DInt32 alen = _FillSockAddr(p.addr, &sa4, &sa6);
            if (alen <= 0) return (totalSent > 0) ? totalSent : -1;
            if (p.addr.m_family == 4)
                DStdLib::memcpy(&addrs[i], &sa4, (DSizeT)alen);
            else
                DStdLib::memcpy(&addrs[i], &sa6, (DSizeT)alen);

            iovs[i].iov_base = (p.buf != nullptr) ? (DVoid*)p.buf : (DVoid*)&emptyByte;
            iovs[i].iov_len = (size_t)(p.len > 0x7FFFFFFFu ? 0x7FFFFFFFu : p.len);
            msgs[i].msg_hdr.msg_name = &addrs[i];
            msgs[i].msg_hdr.msg_namelen = (socklen_t)alen;
            msgs[i].msg_hdr.msg_iov = &iovs[i];
            msgs[i].msg_hdr.msg_iovlen = 1;
        }

        int n;
        do
        {
            n = ::sendmmsg(s, msgs, (unsigned int)chunk, D_SEND_FLAGS);
        } while (n < 0 && errno == EINTR);
        if (n < 0)
        {
            if (totalSent > 0) return totalSent;
            DInt32 err = DNetAPI::GetLastError();
            if (err == DNET_E_AGAIN || err == DNET_E_WOULDBLOCK) return 0;
            return -1;
        }
        for (int i = 0; i < n; ++i)
        {
            pkts[totalSent + i].resultLen = (DInt32)msgs[i].msg_len;
        }
        totalSent += (DInt32)n;
        if (n < chunk) break;
    }
    return totalSent;
#else
    DInt32 totalSent = 0;
    DByte emptyByte = 0;
    for (DInt32 i = 0; i < count; ++i)
    {
        if ((pkts[i].len > 0u && pkts[i].buf == nullptr) || !pkts[i].addr.IsValid())
        {
            return (totalSent > 0) ? totalSent : -1;
        }
        const DByte* ptr = (pkts[i].buf != nullptr) ? pkts[i].buf : &emptyByte;
        DInt32 r = SendTo(s, ptr, pkts[i].len, pkts[i].addr);
        if (r < 0)
        {
            if (totalSent > 0) return totalSent;
            DInt32 err = DNetAPI::GetLastError();
            if (err == DNET_E_AGAIN || err == DNET_E_WOULDBLOCK) return 0;
            return -1;
        }
        pkts[i].resultLen = r;
        totalSent++;
    }
    return totalSent;
#endif
}

DInt32 DNetAPI::RecvFromBatch(DSocket s, DUdpPacket* pkts, DInt32 maxCount)
{
    // libuv 1.53.0 recvmmsg 缓冲区大小与批量条数严格约束
    const DInt32 kMaxBatch = 1024;
    if (pkts == nullptr || maxCount <= 0 || maxCount > kMaxBatch) return -1;
    for (DInt32 i = 0; i < maxCount; ++i)
    {
        pkts[i].resultLen = -1;
        if (pkts[i].buf == nullptr || pkts[i].len == 0u || pkts[i].len > 0x7FFFFFFFu) return -1;
    }

#if defined(BUILD_FOR_LINUX) && !defined(BUILD_FOR_ANDROID)
    const DInt32 kChunk = 16;
    DInt32 totalRecv = 0;
    while (totalRecv < maxCount)
    {
        DInt32 chunk = maxCount - totalRecv;
        if (chunk > kChunk) chunk = kChunk;

        struct mmsghdr msgs[kChunk];
        struct iovec iovs[kChunk];
        struct sockaddr_storage addrs[kChunk];
        DStdLib::memset(msgs, 0, sizeof(msgs));
        DStdLib::memset(iovs, 0, sizeof(iovs));
        DStdLib::memset(addrs, 0, sizeof(addrs));

        for (DInt32 i = 0; i < chunk; ++i)
        {
            DUdpPacket& p = pkts[totalRecv + i];
            if (p.buf == nullptr || p.len == 0u) return (totalRecv > 0) ? totalRecv : -1;
            iovs[i].iov_base = p.buf;
            iovs[i].iov_len = (size_t)(p.len > 0x7FFFFFFFu ? 0x7FFFFFFFu : p.len);
            msgs[i].msg_hdr.msg_name = &addrs[i];
            msgs[i].msg_hdr.msg_namelen = (socklen_t)sizeof(addrs[i]);
            msgs[i].msg_hdr.msg_iov = &iovs[i];
            msgs[i].msg_hdr.msg_iovlen = 1;
        }

        int n;
        do
        {
            n = ::recvmmsg(s, msgs, (unsigned int)chunk, MSG_DONTWAIT, nullptr);
        } while (n < 0 && errno == EINTR);
        if (n < 0)
        {
            if (totalRecv > 0) return totalRecv;
            DInt32 err = DNetAPI::GetLastError();
            if (err == DNET_E_AGAIN || err == DNET_E_WOULDBLOCK) return 0;
            return -1;
        }
        for (int i = 0; i < n; ++i)
        {
            DUInt32 rxLen = (DUInt32)msgs[i].msg_len;
            if (rxLen > pkts[totalRecv + i].len) rxLen = pkts[totalRecv + i].len;
            pkts[totalRecv + i].resultLen = (DInt32)rxLen;
            if (msgs[i].msg_hdr.msg_namelen >= (socklen_t)sizeof(sa_family_t))
                _ReadSockAddr((const struct sockaddr*)&addrs[i], &pkts[totalRecv + i].addr);
            else
                pkts[totalRecv + i].addr = DSockAddr();
        }
        totalRecv += (DInt32)n;
        if (n < chunk) break;
    }
    return totalRecv;
#else
    DInt32 totalRecv = 0;
    for (DInt32 i = 0; i < maxCount; ++i)
    {
        if (pkts[i].buf == nullptr || pkts[i].len == 0u) return (totalRecv > 0) ? totalRecv : -1;
        DSockAddr from;
        DInt32 r = -1;
        if (i == 0)
        {
            r = RecvFrom(s, pkts[i].buf, pkts[i].len, &from);
        }
        else
        {
#if defined(BUILD_FOR_WINDOWS)
            WSAPOLLFD pfd;
            pfd.fd = s;
            pfd.events = POLLRDNORM;
            pfd.revents = 0;
            int pr = ::WSAPoll(&pfd, 1, 0);
            if (pr <= 0 || (pfd.revents & (POLLRDNORM | POLLERR | POLLHUP)) == 0) break;
            r = RecvFrom(s, pkts[i].buf, pkts[i].len, &from);
#else
            struct sockaddr_storage ss;
            DStdLib::memset(&ss, 0, sizeof(ss));
            socklen_t slen = (socklen_t)sizeof(ss);
            DUInt32 want = (pkts[i].len > 0x7FFFFFFFu) ? 0x7FFFFFFFu : pkts[i].len;
            int rr;
            do
            {
                rr = (int)::recvfrom(s, (char*)pkts[i].buf, (size_t)want, MSG_DONTWAIT, (struct sockaddr*)&ss, &slen);
            } while (rr < 0 && errno == EINTR);
            r = (DInt32)rr;
            if (r >= 0 && slen >= (socklen_t)sizeof(sa_family_t)) _ReadSockAddr((const struct sockaddr*)&ss, &from);
#endif
        }
        if (r < 0)
        {
            if (totalRecv > 0) return totalRecv;
            DInt32 err = DNetAPI::GetLastError();
            if (err == DNET_E_AGAIN || err == DNET_E_WOULDBLOCK) return 0;
            return -1;
        }
        pkts[i].resultLen = r;
        pkts[i].addr = from;
        totalRecv++;
    }
    return totalRecv;
#endif
}

DBool DNetAPI::SetTimeout(DSocket s, DUInt32 ms)
{
#if defined(BUILD_FOR_WINDOWS)
    DWORD tv = (DWORD)ms;
    if (::setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof(tv)) != 0) return false;
    if (::setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tv, sizeof(tv)) != 0) return false;
#else
    struct timeval tv;
    // tv_usec 在 Apple 上是 __darwin_suseconds_t (= int), 硬转 long 会被
    // -Wshorten-64-to-32 判红 (Xcode 默认开这条, 命令行 clang 默认不开 ——
    // 于是同一份源码 Makefile 能过、gen_mac.sh 出的 Xcode 工程编不过)。
    // 用 suseconds_t 本身, 各平台都不会窄化。
    tv.tv_sec = (time_t)(ms / 1000);
    tv.tv_usec = (suseconds_t)((ms % 1000) * 1000);
    if (::setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) return false;
    if (::setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0) return false;
#endif
    return true;
}

DBool DNetAPI::GetLocalAddr(DSocket s, DSockAddr* out)
{
    struct sockaddr_storage ss;  // 同 accept: AF_UNIX 地址 110 字节, 不能用 sockaddr_in6
    socklen_t slen = (socklen_t)sizeof(ss);
    if (::getsockname(s, (struct sockaddr*)&ss, &slen) != 0) return false;
    return _ReadSockAddr((const struct sockaddr*)&ss, out);
}

DBool DNetAPI::GetRemoteAddr(DSocket s, DSockAddr* out)
{
    struct sockaddr_storage ss;  // 同 accept: AF_UNIX 地址 110 字节, 不能用 sockaddr_in6
    socklen_t slen = (socklen_t)sizeof(ss);
    if (::getpeername(s, (struct sockaddr*)&ss, &slen) != 0) return false;
    return _ReadSockAddr((const struct sockaddr*)&ss, out);
}

DAddrInfo* DNetAPI::Resolve(DCStr host, DUInt16 portHost)
{
    return Resolve(host, portHost, 0);
}

DAddrInfo* DNetAPI::Resolve(DCStr host, DUInt16 portHost, DInt32 family)
{
    if (host == nullptr) return nullptr;
    Init();
    struct addrinfo hints;
    DStdLib::memset(&hints, 0, sizeof(hints));
    hints.ai_family = (family == 4) ? AF_INET : (family == 6) ? AF_INET6 : AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* result = nullptr;
    if (::getaddrinfo(host, nullptr, &hints, &result) != 0 || result == nullptr) return nullptr;

    DAddrInfo* head = nullptr;
    DAddrInfo** tail = &head;
    for (struct addrinfo* p = result; p != nullptr; p = p->ai_next)
    {
        DSockAddr a;
        if (!_ReadSockAddr(p->ai_addr, &a)) continue;
        a.m_port = portHost;  // override (getaddrinfo 默认 port=0).
        DAddrInfo* node = ::new (DNewNothrow) DAddrInfo;
        if (node == nullptr)
        {
            delete head;
            ::freeaddrinfo(result);
            return nullptr;
        }
        node->addr = a;
        *tail = node;
        tail = &node->next;
    }
    ::freeaddrinfo(result);
    return head;
}

DBool DNetAPI::ReverseLookup(const DSockAddr& addr, char* hostOut, DInt32 cap, DBool nameRequired)
{
    if (hostOut == nullptr || cap <= 0) return false;
    hostOut[0] = 0;
    Init();
    struct sockaddr_in sa4;
    struct sockaddr_in6 sa6;
    DInt32 len = _FillSockAddr(addr, &sa4, &sa6);
    if (len == 0) return false;
    const struct sockaddr* p = (addr.m_family == 4) ? (const struct sockaddr*)&sa4 : (const struct sockaddr*)&sa6;
    char hbuf[1025];  // NI_MAXHOST
    int flags = nameRequired ? NI_NAMEREQD : 0;
    if (::getnameinfo(p, (socklen_t)len, hbuf, (socklen_t)sizeof(hbuf), nullptr, 0, flags) != 0) return false;
    DInt32 n = 0;
    while (hbuf[n] != 0 && n < cap - 1)
    {
        hostOut[n] = hbuf[n];
        n++;
    }
    hostOut[n] = 0;
    return n > 0;
}

DBool DNetAPI::HasIPv6Route()
{
    Init();
    DSocket s = _CreateSocketCloexec(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    if (s == DBadSocket) return false;
    // 2001:4860:4860::8888 (任意全局单播即可): UDP connect 只做路由查找 + 选源地址, 不发任何包.
    // 没有 v6 默认路由 / 只有 link-local 地址时 connect 失败 (ENETUNREACH / EADDRNOTAVAIL).
    DSockAddr probe = DSockAddr::Parse("2001:4860:4860::8888", 53);
    DBool ok = probe.IsValid() && Connect(s, probe);
    CloseSocket(s);
    return ok;
}

DInt32 DNetAPI::GetHostname(char* buf, DInt32 cap)
{
    if (buf == nullptr || cap <= 0) return 0;
    Init();
    if (!DBaseAPI::GetHostname(buf, cap)) return 0;
    return (DInt32)DStdLib::strlen(buf);
}

DInt32 DNetAPI::GetDnsServers(DStringA* outIPs, DInt32 maxCount)
{
    if (outIPs == nullptr || maxCount <= 0) return 0;
#if defined(BUILD_FOR_WINDOWS)
    // GetNetworkParams 头次返回所需 buf 长度.
    ULONG outBufLen = 0;
    ::GetNetworkParams(nullptr, &outBufLen);
    if (outBufLen == 0) return 0;
    FIXED_INFO* info = (FIXED_INFO*)DALLOC(outBufLen);
    if (info == nullptr) return 0;
    if (::GetNetworkParams(info, &outBufLen) != NO_ERROR)
    {
        DFREE(info);
        return 0;
    }
    DInt32 n = 0;
    for (IP_ADDR_STRING* p = &info->DnsServerList; p != nullptr && n < maxCount; p = p->Next)
    {
        if (p->IpAddress.String[0] != 0)
        {
            outIPs[n++] = DStringA(p->IpAddress.String);
        }
    }
    DFREE(info);
    return n;
#elif defined(BUILD_FOR_ANDROID)
    char buf[PROP_VALUE_MAX];
    DInt32 n = 0;
    if (n < maxCount && __system_property_get("net.dns1", buf) > 0 && buf[0] != 0) outIPs[n++] = DStringA(buf);
    if (n < maxCount && __system_property_get("net.dns2", buf) > 0 && buf[0] != 0) outIPs[n++] = DStringA(buf);
    return n;
#else
    // Linux / Mac / iOS — 直接解析 /etc/resolv.conf. 简单 + 跨发行版稳定
    // (避免 res_ninit/res_getservers 的 __res_state 平台差异).
    int fd;
    do
    {
        fd = ::open("/etc/resolv.conf", O_RDONLY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return 0;
    char rdbuf[4096];
    ssize_t total = 0;
    for (;;)
    {
        ssize_t r = ::read(fd, rdbuf + total, (size_t)(sizeof(rdbuf) - 1 - total));
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        total += r;
        if ((DInt32)total >= (DInt32)sizeof(rdbuf) - 1) break;
    }
    ::close(fd);
    rdbuf[total] = 0;

    DInt32 n = 0;
    char* line = rdbuf;
    while (line < rdbuf + total && n < maxCount)
    {
        char* nl = line;
        while (nl < rdbuf + total && *nl != '\n')
            nl++;
        // line is [line, nl).
        // Skip leading whitespace.
        char* p = line;
        while (p < nl && (*p == ' ' || *p == '\t'))
            p++;
        // Match "nameserver".
        const char* kw = "nameserver";
        DInt32 i = 0;
        while (i < 10 && p + i < nl && p[i] == kw[i])
            i++;
        if (i == 10 && (p + 10 == nl || p[10] == ' ' || p[10] == '\t'))
        {
            p += 10;
            while (p < nl && (*p == ' ' || *p == '\t'))
                p++;
            // Extract IP token.
            char* start = p;
            while (p < nl && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n')
                p++;
            DInt32 len = (DInt32)(p - start);
            if (len > 0 && len < 64)
            {
                char ipbuf[64];
                for (DInt32 j = 0; j < len; j++)
                    ipbuf[j] = start[j];
                ipbuf[len] = 0;
                outIPs[n++] = DStringA(ipbuf);
            }
        }
        line = (nl < rdbuf + total) ? nl + 1 : nl;
    }
    return n;
#endif
}

DInt32 DNetAPI::GetArpTable(struct DArpEntry* out, DInt32 maxCount)
{
    if (out == nullptr || maxCount <= 0) return 0;
#if defined(BUILD_FOR_WINDOWS)
    DWORD sz = 0;
    ::GetIpNetTable(nullptr, &sz, TRUE);
    if (sz == 0) return 0;
    PMIB_IPNETTABLE tbl = (PMIB_IPNETTABLE)DALLOC(sz);
    if (tbl == nullptr) return 0;
    if (::GetIpNetTable(tbl, &sz, TRUE) != NO_ERROR)
    {
        DFREE(tbl);
        return 0;
    }
    DInt32 n = 0;
    for (DUInt32 i = 0; i < tbl->dwNumEntries && n < maxCount; i++)
    {
        out[n].ip = tbl->table[i].dwAddr;
        out[n].ifindex = tbl->table[i].dwIndex;
        out[n].type = tbl->table[i].dwType;
        DUInt32 macLen = tbl->table[i].dwPhysAddrLen;
        if (macLen > 6) macLen = 6;
        for (DUInt32 k = 0; k < macLen; k++)
            out[n].mac[k] = tbl->table[i].bPhysAddr[k];
        for (DUInt32 k = macLen; k < 6; k++)
            out[n].mac[k] = 0;
        out[n].ifname[0] = 0;
        n++;
    }
    DFREE(tbl);
    return n;
#elif defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
    // Parse /proc/net/arp via read() (avoid <stdio.h>).
    int fd;
    do
    {
        fd = ::open("/proc/net/arp", O_RDONLY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return 0;
    char rdbuf[16384];
    ssize_t total = 0;
    for (;;)
    {
        ssize_t r = ::read(fd, rdbuf + total, (size_t)(sizeof(rdbuf) - 1 - total));
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        total += r;
        if ((DInt32)total >= (DInt32)sizeof(rdbuf) - 1) break;
    }
    ::close(fd);
    rdbuf[total] = 0;

    DInt32 n = 0;
    char* line = rdbuf;
    DBool first = true;
    while (line < rdbuf + total && n < maxCount)
    {
        char* nl = line;
        while (nl < rdbuf + total && *nl != '\n')
            nl++;
        if (first)
        {
            first = false;
        }
        else
        {
            // line is [line, nl). Parse 6 fields:
            //   IP  hwType  flags  MAC  Mask  Dev
            char ipStr[64], hwType[16], flagsStr[16], macStr[64], maskStr[16], dev[16];
            ipStr[0] = hwType[0] = flagsStr[0] = macStr[0] = maskStr[0] = dev[0] = 0;
            // Inline tokenize on whitespace, max 64-char tokens.
            const char* p = line;
            const char* eol = nl;
            auto tok = [&](char* dst, DInt32 cap) -> DBool
            {
                while (p < eol && (*p == ' ' || *p == '\t'))
                    p++;
                if (p >= eol) return false;
                DInt32 i = 0;
                while (p < eol && *p != ' ' && *p != '\t' && i < cap - 1)
                    dst[i++] = *p++;
                dst[i] = 0;
                return i > 0;
            };
            if (tok(ipStr, 64) && tok(hwType, 16) && tok(flagsStr, 16) && tok(macStr, 64) && tok(maskStr, 16) &&
                tok(dev, 16))
            {
                // IP parse via inet_pton.
                struct in_addr v4;
                if (::inet_pton(AF_INET, ipStr, &v4) == 1)
                {
                    // MAC parse "aa:bb:cc:dd:ee:ff".
                    DUInt8 mac[6] = { 0 };
                    DInt32 mi = 0;
                    DInt32 pos = 0;
                    DInt32 mlen = 0;
                    while (macStr[mlen] != 0)
                        mlen++;
                    auto hex = [](char c) -> int
                    {
                        if (c >= '0' && c <= '9') return c - '0';
                        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                        return -1;
                    };
                    DBool macOk = true;
                    while (pos < mlen && mi < 6)
                    {
                        int h1 = hex(macStr[pos]);
                        int h2 = (pos + 1 < mlen) ? hex(macStr[pos + 1]) : -1;
                        if (h1 < 0 || h2 < 0)
                        {
                            macOk = false;
                            break;
                        }
                        mac[mi++] = (DUInt8)((h1 << 4) | h2);
                        pos += 2;
                        if (pos < mlen && macStr[pos] == ':') pos++;
                    }
                    if (macOk && mi == 6)
                    {
                        out[n].ip = (DUInt32)v4.s_addr;
                        out[n].ifindex = 0;
                        for (DInt32 k = 0; k < 6; k++)
                            out[n].mac[k] = mac[k];
                        DUInt32 flagsNum = 0;
                        // flags 是 "0x2" 之类 hex.
                        for (DInt32 k = 0; flagsStr[k] != 0; k++)
                        {
                            int v = hex(flagsStr[k]);
                            if (v >= 0) flagsNum = flagsNum * 16 + (DUInt32)v;
                        }
                        out[n].type = flagsNum;
                        DInt32 dlen = 0;
                        while (dev[dlen] != 0 && dlen < 15)
                            dlen++;
                        for (DInt32 k = 0; k < dlen; k++)
                            out[n].ifname[k] = dev[k];
                        out[n].ifname[dlen] = 0;
                        n++;
                    }
                }
            }
        }
        line = (nl < rdbuf + total) ? nl + 1 : nl;
    }
    return n;
#else
    (void)out;
    (void)maxCount;
    return 0;
#endif
}

DBool DNetAPI::SetArpEntry(DUInt32 ifindex, DUInt32 ipNBO, const DUInt8 mac[6])
{
#if defined(BUILD_FOR_WINDOWS)
    MIB_IPNETROW row;
    row.dwIndex = ifindex;
    row.dwPhysAddrLen = 6;
    for (DInt32 i = 0; i < 6; i++)
        row.bPhysAddr[i] = mac[i];
    row.dwAddr = ipNBO;
    row.dwType = MIB_IPNET_TYPE_STATIC;
    return ::SetIpNetEntry(&row) == NO_ERROR;
#else
    (void)ifindex;
    (void)ipNBO;
    (void)mac;
    return false;  // POSIX 需 root + ioctl(SIOCSARP), 未实装.
#endif
}

DBool DNetAPI::DeleteArpEntry(DUInt32 ifindex, DUInt32 ipNBO)
{
#if defined(BUILD_FOR_WINDOWS)
    MIB_IPNETROW row;
    row.dwIndex = ifindex;
    row.dwAddr = ipNBO;
    return ::DeleteIpNetEntry(&row) == NO_ERROR;
#else
    (void)ifindex;
    (void)ipNBO;
    return false;
#endif
}

DInt32 DNetAPI::WaitReadable(const DSocket* fdArray, DInt32 count, DUInt8* readyOut, DUInt32 timeoutMs)
{
    if (fdArray == nullptr || readyOut == nullptr || count <= 0 || count > 65536) return -1;
#if defined(BUILD_FOR_WINDOWS)
    Init();
    for (DInt32 i = 0; i < count; i++)
    {
        if (fdArray[i] == D_INVALID_SOCKET) return -1;
        readyOut[i] = 0;
    }
    // WinSock fd_set 布局为 { u_int fd_count; SOCKET fd_array[N]; }, 内核按 fd_count 读取,
    // 不受编译期 FD_SETSIZE 限制: count <= 64 走栈数组, > 64 动态分配堆缓冲。
    struct WinFdSet64
    {
        u_int fd_count;
        SOCKET fd_array[64];
    };
    WinFdSet64 stackSet;
    DVoid* heapBlk = nullptr;
    u_int* pCount = &stackSet.fd_count;
    SOCKET* pSocks = stackSet.fd_array;
    if (count > 64)
    {
        const DSizeT bytes = offsetof(fd_set, fd_array) + sizeof(SOCKET) * (DSizeT)count;
        heapBlk = DALLOC(bytes);
        if (heapBlk == nullptr) return -1;
        fd_set* hs = (fd_set*)heapBlk;
        pCount = &hs->fd_count;
        pSocks = hs->fd_array;
    }
    u_int uniqueCount = 0;
    for (DInt32 i = 0; i < count; i++)
    {
        const SOCKET s = fdArray[i];
        DBool dup = false;
        for (u_int j = 0; j < uniqueCount; j++)
        {
            if (pSocks[j] == s)
            {
                dup = true;
                break;
            }
        }
        if (!dup) pSocks[uniqueCount++] = s;
    }
    *pCount = uniqueCount;

    struct timeval tv;
    struct timeval* ptv = nullptr;
    if (timeoutMs != (DUInt32)-1)
    {
        tv.tv_sec = (long)(timeoutMs / 1000);
        tv.tv_usec = (long)((timeoutMs % 1000) * 1000);
        ptv = &tv;
    }
    fd_set* rfds = (heapBlk != nullptr) ? (fd_set*)heapBlk : (fd_set*)&stackSet;
    int r = ::select(0, rfds, nullptr, nullptr, ptv);
    if (r <= 0)
    {
        int wsaErr = (r < 0) ? ::WSAGetLastError() : 0;
        if (heapBlk != nullptr) DFREE(heapBlk);
        if (r < 0) ::WSASetLastError(wsaErr);
        return (r < 0) ? -1 : 0;
    }
    const u_int outCount = *pCount;
    DInt32 ready = 0;
    for (DInt32 i = 0; i < count; i++)
    {
        const SOCKET s = fdArray[i];
        for (u_int j = 0; j < outCount; j++)
        {
            if (pSocks[j] == s)
            {
                readyOut[i] = 1;
                ready++;
                break;
            }
        }
    }
    if (heapBlk != nullptr) DFREE(heapBlk);
    return ready;
#else
    struct pollfd stackPfds[64];
    struct pollfd* pfds = stackPfds;
    if (count > 64)
    {
        pfds = (struct pollfd*)DALLOC(sizeof(struct pollfd) * (DSizeT)count);
        if (pfds == nullptr)
        {
            errno = ENOMEM;
            return -1;
        }
    }
    for (DInt32 i = 0; i < count; i++)
    {
        if ((int)fdArray[i] < 0)
        {
            if (pfds != stackPfds) DFREE(pfds);
            errno = EBADF;
            return -1;
        }
        pfds[i].fd = (int)fdArray[i];
        pfds[i].events = POLLIN;
        pfds[i].revents = 0;
        readyOut[i] = 0;
    }
    const DBool infinite = (timeoutMs == (DUInt32)-1);
    const DUInt64 deadline = (!infinite && timeoutMs > 0) ? (DBaseAPI::MonotonicMs() + (DUInt64)timeoutMs) : 0;
    int r;
    for (;;)
    {
        int waitMs = -1;
        if (!infinite)
        {
            if (timeoutMs == 0)
            {
                waitMs = 0;
            }
            else
            {
                const DUInt64 now = DBaseAPI::MonotonicMs();
                DUInt64 rem = (now >= deadline) ? 0 : (deadline - now);
                if (rem > 0x7FFFFFFFull) rem = 0x7FFFFFFFull;
                waitMs = (int)rem;
            }
        }
        for (DInt32 i = 0; i < count; i++)
            pfds[i].revents = 0;
        r = ::poll(pfds, (nfds_t)count, waitMs);
        if (r < 0 && errno == EINTR)
        {
            if (!infinite && timeoutMs == 0)
            {
                r = 0;
                break;
            }
            continue;
        }
        break;
    }
    if (r <= 0)
    {
        int savedErr = (r < 0) ? errno : 0;
        if (pfds != stackPfds) DFREE(pfds);
        if (r < 0) errno = savedErr;
        return (r < 0) ? -1 : 0;
    }
    DInt32 ready = 0;
    for (DInt32 i = 0; i < count; i++)
    {
        if (pfds[i].revents & POLLNVAL)
        {
            if (pfds != stackPfds) DFREE(pfds);
            errno = EBADF;
            return -1;
        }
        if (pfds[i].revents & (POLLIN | POLLHUP | POLLERR))
        {
            readyOut[i] = 1;
            ready++;
        }
    }
    if (pfds != stackPfds) DFREE(pfds);
    return ready;
#endif
}

DInt32 DNetAPI::ListIPv4Interfaces(struct DNetInterface* out, DInt32 maxCount)
{
    if (out == nullptr || maxCount <= 0) return 0;
#if defined(BUILD_FOR_WINDOWS)
    // GetIpAddrTable returns MIB_IPADDRROW table.
    DWORD sz = 0;
    ::GetIpAddrTable(nullptr, &sz, TRUE);
    if (sz == 0) return 0;
    PMIB_IPADDRTABLE tbl = (PMIB_IPADDRTABLE)DALLOC(sz);
    if (tbl == nullptr) return 0;
    if (::GetIpAddrTable(tbl, &sz, TRUE) != NO_ERROR)
    {
        DFREE(tbl);
        return 0;
    }
    DInt32 n = 0;
    for (DUInt32 i = 0; i < tbl->dwNumEntries && n < maxCount; i++)
    {
        out[n].ip = tbl->table[i].dwAddr;
        out[n].netmask = tbl->table[i].dwMask;
        out[n].broadcast = tbl->table[i].dwBCastAddr;
        out[n].ifindex = tbl->table[i].dwIndex;
        // wType==24 (MIB_IPADDR_TRANSIENT? actually 24 ≈ deprecated; original
        // code used 24 for loopback). Detect loopback by 127.0.0.0/8 prefix.
        out[n].isLoopback = ((out[n].ip & 0xFF) == 127);
        n++;
    }
    DFREE(tbl);
    return n;
#elif defined(BUILD_FOR_ANDROID)
    // NDK <26 没 getifaddrs; >=26 才有. 简化为返 0, caller 走 JNI
    // NetworkInterface.getNetworkInterfaces() 拿.
    (void)out;
    (void)maxCount;
    return 0;
#else
    struct ifaddrs* head = nullptr;
    if (::getifaddrs(&head) != 0 || head == nullptr) return 0;
    DInt32 n = 0;
    for (struct ifaddrs* p = head; p != nullptr && n < maxCount; p = p->ifa_next)
    {
        if (p->ifa_addr == nullptr) continue;
        if (p->ifa_addr->sa_family != AF_INET) continue;
        if ((p->ifa_flags & IFF_UP) == 0) continue;
        DUInt32 ip = ((struct sockaddr_in*)p->ifa_addr)->sin_addr.s_addr;
        DUInt32 mask = 0;
        DUInt32 bcast = 0;
        if (p->ifa_netmask != nullptr) mask = ((struct sockaddr_in*)p->ifa_netmask)->sin_addr.s_addr;
        if (p->ifa_broadaddr != nullptr && (p->ifa_flags & IFF_BROADCAST))
        {
            bcast = ((struct sockaddr_in*)p->ifa_broadaddr)->sin_addr.s_addr;
        }
        out[n].ip = ip;
        out[n].netmask = mask;
        out[n].broadcast = bcast;
        out[n].ifindex = ::if_nametoindex(p->ifa_name);
        out[n].isLoopback = ((p->ifa_flags & IFF_LOOPBACK) != 0);
        n++;
    }
    ::freeifaddrs(head);
    return n;
#endif
}

DBool DNetAPI::SetReuseAddr(DSocket s, DBool on)
{
    // 只设 SO_REUSEADDR (TIME_WAIT 快速 rebind; 活动 listener 仍独占端口).
    // 旧版顺手把 SO_REUSEPORT 也设上 — 那是"多 socket 共享同端口"的语义,
    // 让 DAsyncTcpServer 默认 Listen 的端口独占在 Linux 上完全失效 (同端口
    // 二次 Listen 成功). 端口共享改走显式 SetReusePort.
    int v = on ? 1 : 0;
    return ::setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*)&v, sizeof(v)) == 0;
}

DBool DNetAPI::SetReusePort(DSocket s, DBool on)
{
    int v = on ? 1 : 0;
#if defined(SO_REUSEPORT)
    // 多 socket/进程共享同端口 (kernel 负载均衡). Linux >= 3.9 / BSD / Mac.
    return ::setsockopt(s, SOL_SOCKET, SO_REUSEPORT, (const char*)&v, sizeof(v)) == 0;
#else
    // Win 无 SO_REUSEPORT — 共享语义用 SO_REUSEADDR 表达 (Win 的 REUSEADDR
    // 本就放行重复 bind).
    return ::setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*)&v, sizeof(v)) == 0;
#endif
}

DBool DNetAPI::SetExclusiveAddr(DSocket s, DBool on)
{
#if defined(BUILD_FOR_WINDOWS)
    // Win 上 SO_REUSEADDR 语义异于 POSIX: 它放行两个活动 socket bind 同地址+端口
    // (端口劫持). 默认 Listen 需严格独占 → SO_EXCLUSIVEADDRUSE: 阻止其它进程
    // (即便设了 SO_REUSEADDR) 再 bind 本端口, 重复 bind 直接失败.
    int v = on ? 1 : 0;
    return ::setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char*)&v, sizeof(v)) == 0;
#else
    // POSIX: 未设 SO_REUSEADDR 时活动 socket 本就独占端口, 无需额外 opt.
    (void)s;
    (void)on;
    return true;
#endif
}

DBool DNetAPI::SetListenExclusive(DSocket s)
{
    // 默认 Listen 想要"端口独占", 但两平台达成方式不同 — 平台分支收在 Base 内,
    // 上层 (DAsyncTcpServer 等) 只调本函数, 不必再写 #if BUILD_FOR_*.
#if defined(BUILD_FOR_WINDOWS)
    return SetExclusiveAddr(s, true);
#else
    return SetReuseAddr(s, true);
#endif
}

DBool DNetAPI::SetNonBlocking(DSocket s, DBool on)
{
#if defined(BUILD_FOR_WINDOWS)
    u_long mode = on ? 1 : 0;
    return ::ioctlsocket(s, FIONBIO, &mode) == 0;
#else
    int fl = ::fcntl((int)s, F_GETFL, 0);
    if (fl < 0) return false;
    int nf = on ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK);
    return ::fcntl((int)s, F_SETFL, nf) == 0;
#endif
}

DBool DNetAPI::SetMulticastTTL(DSocket s, DInt32 ttl)
{
    int v = (int)ttl;
    return ::setsockopt(s, IPPROTO_IP, IP_MULTICAST_TTL, (const char*)&v, sizeof(v)) == 0;
}

static DBool _ChangeMulticastV4(DSocket s, DCStr groupIp, DCStr ifaceIp, int op)
{
    if (groupIp == nullptr) return false;
    DNetAPI::Init();
    struct ip_mreq mreq;
    DStdLib::memset(&mreq, 0, sizeof(mreq));
    struct in_addr addr;
    if (::inet_pton(AF_INET, groupIp, &addr) != 1) return false;
    mreq.imr_multiaddr = addr;
    if (ifaceIp == nullptr || ifaceIp[0] == 0)
    {
        mreq.imr_interface.s_addr = htonl(INADDR_ANY);
    }
    else
    {
        if (::inet_pton(AF_INET, ifaceIp, &mreq.imr_interface) != 1) return false;
    }
    return ::setsockopt(s, IPPROTO_IP, op, (const char*)&mreq, sizeof(mreq)) == 0;
}

DBool DNetAPI::JoinMulticastV4(DSocket s, DCStr groupIp, DCStr ifaceIp)
{
    return _ChangeMulticastV4(s, groupIp, ifaceIp, IP_ADD_MEMBERSHIP);
}

DBool DNetAPI::LeaveMulticastV4(DSocket s, DCStr groupIp, DCStr ifaceIp)
{
    return _ChangeMulticastV4(s, groupIp, ifaceIp, IP_DROP_MEMBERSHIP);
}

// ---- R3.9: UDP / TCP 选项 ----

static DBool _ChangeMulticastV6(DSocket s, const DUInt8 group[16], DUInt32 ifIndex, int op)
{
    if (group == nullptr) return false;
    struct ipv6_mreq mreq;
    DStdLib::memset(&mreq, 0, sizeof(mreq));
    DStdLib::memcpy(&mreq.ipv6mr_multiaddr, group, 16);
    mreq.ipv6mr_interface = (unsigned int)ifIndex;
    return ::setsockopt(s, IPPROTO_IPV6, op, (const char*)&mreq, sizeof(mreq)) == 0;
}

DBool DNetAPI::JoinMulticastV6(DSocket s, const DUInt8 group[16], DUInt32 ifIndex)
{
#if defined(IPV6_JOIN_GROUP)
    return _ChangeMulticastV6(s, group, ifIndex, IPV6_JOIN_GROUP);
#else
    return _ChangeMulticastV6(s, group, ifIndex, IPV6_ADD_MEMBERSHIP);  // Win 老 SDK 只有这个名字
#endif
}

DBool DNetAPI::LeaveMulticastV6(DSocket s, const DUInt8 group[16], DUInt32 ifIndex)
{
#if defined(IPV6_LEAVE_GROUP)
    return _ChangeMulticastV6(s, group, ifIndex, IPV6_LEAVE_GROUP);
#else
    return _ChangeMulticastV6(s, group, ifIndex, IPV6_DROP_MEMBERSHIP);
#endif
}

DBool DNetAPI::SetMulticastHops(DSocket s, DBool ipv6, DInt32 hops)
{
    int v = (int)hops;
    if (ipv6) return ::setsockopt(s, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, (const char*)&v, sizeof(v)) == 0;
    // v4: 跟 SetMulticastTTL 同一个选项. XNU 对 IP_MULTICAST_TTL / _LOOP 同时接受 u_char 与 int 长度.
    return ::setsockopt(s, IPPROTO_IP, IP_MULTICAST_TTL, (const char*)&v, sizeof(v)) == 0;
}

DBool DNetAPI::SetMulticastLoop(DSocket s, DBool ipv6, DBool on)
{
    int v = on ? 1 : 0;
    if (ipv6) return ::setsockopt(s, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, (const char*)&v, sizeof(v)) == 0;
    return ::setsockopt(s, IPPROTO_IP, IP_MULTICAST_LOOP, (const char*)&v, sizeof(v)) == 0;
}

DBool DNetAPI::SetMulticastIfV4(DSocket s, DCStr ifaceIp)
{
    Init();
    struct in_addr addr;
    if (ifaceIp == nullptr || ifaceIp[0] == 0)
        addr.s_addr = htonl(INADDR_ANY);
    else if (::inet_pton(AF_INET, ifaceIp, &addr) != 1)
        return false;
    return ::setsockopt(s, IPPROTO_IP, IP_MULTICAST_IF, (const char*)&addr, sizeof(addr)) == 0;
}

DBool DNetAPI::SetMulticastIfV6(DSocket s, DUInt32 ifIndex)
{
    // ifIndex == 0 想表达"回到内核默认": Linux / Windows 接受; Darwin 的 ip6_setmoptions 走
    // ifindex_to_ifnet(0) 拿到 NULL → EADDRNOTAVAIL, 它没有清除出接口的操作. 这里如实转发
    // 系统结果 (不假装成功 —— 那会让调用方以为出接口被重置了).
    unsigned int v = (unsigned int)ifIndex;
    return ::setsockopt(s, IPPROTO_IPV6, IPV6_MULTICAST_IF, (const char*)&v, sizeof(v)) == 0;
}

DBool DNetAPI::SetBroadcast(DSocket s, DBool on)
{
    int v = on ? 1 : 0;
    return ::setsockopt(s, SOL_SOCKET, SO_BROADCAST, (const char*)&v, sizeof(v)) == 0;
}

DBool DNetAPI::SetTTL(DSocket s, DBool ipv6, DInt32 ttl)
{
    int v = (int)ttl;
    if (ipv6) return ::setsockopt(s, IPPROTO_IPV6, IPV6_UNICAST_HOPS, (const char*)&v, sizeof(v)) == 0;
    return ::setsockopt(s, IPPROTO_IP, IP_TTL, (const char*)&v, sizeof(v)) == 0;
}

DBool DNetAPI::SetIPv6Only(DSocket s, DBool on)
{
    int v = on ? 1 : 0;
    return ::setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (const char*)&v, sizeof(v)) == 0;
}

DBool DNetAPI::SetLinger(DSocket s, DBool on, DInt32 seconds)
{
    struct linger l;
    DStdLib::memset(&l, 0, sizeof(l));
    // Win 的两个字段是 u_short, POSIX 是 int —— 显式窄化, 两边都无告警.
    if (seconds < 0) seconds = 0;
    if (seconds > 65535) seconds = 65535;
#if defined(BUILD_FOR_WINDOWS)
    l.l_onoff = (u_short)(on ? 1 : 0);
    l.l_linger = (u_short)seconds;
#else
    l.l_onoff = on ? 1 : 0;
    l.l_linger = (int)seconds;
#endif
    return ::setsockopt(s, SOL_SOCKET, SO_LINGER, (const char*)&l, sizeof(l)) == 0;
}

DBool DNetAPI::SetKeepAliveParams(DSocket s, DInt32 idleSec, DInt32 intervalSec, DInt32 count)
{
    if (idleSec <= 0 || intervalSec <= 0) return false;
    if (!SetKeepAlive(s, true)) return false;
#if defined(BUILD_FOR_WINDOWS)
    struct tcp_keepalive ka;
    ka.onoff = 1;
    ka.keepalivetime = (u_long)idleSec * 1000u;
    ka.keepaliveinterval = (u_long)intervalSec * 1000u;
    DWORD ret = 0;
    if (::WSAIoctl(s, SIO_KEEPALIVE_VALS, &ka, sizeof(ka), nullptr, 0, &ret, nullptr, nullptr) != 0) return false;
#if defined(TCP_KEEPCNT)
    // Win10 1709+ 才认; 老系统固定探测 10 次, 设不上不算失败.
    if (count > 0)
    {
        int c = (int)count;
        ::setsockopt(s, IPPROTO_TCP, TCP_KEEPCNT, (const char*)&c, sizeof(c));
    }
#else
    (void)count;
#endif
    return true;
#else
    int idle = (int)idleSec;
    int intvl = (int)intervalSec;
#if defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    if (::setsockopt(s, IPPROTO_TCP, TCP_KEEPALIVE, (const char*)&idle, sizeof(idle)) != 0) return false;
#else
    if (::setsockopt(s, IPPROTO_TCP, TCP_KEEPIDLE, (const char*)&idle, sizeof(idle)) != 0) return false;
#endif
#if defined(TCP_KEEPINTVL)
    if (::setsockopt(s, IPPROTO_TCP, TCP_KEEPINTVL, (const char*)&intvl, sizeof(intvl)) != 0) return false;
#else
    (void)intvl;
#endif
#if defined(TCP_KEEPCNT)
    if (count > 0)
    {
        int c = (int)count;
        if (::setsockopt(s, IPPROTO_TCP, TCP_KEEPCNT, (const char*)&c, sizeof(c)) != 0) return false;
    }
#else
    (void)count;
#endif
    return true;
#endif
}

DBool DNetAPI::SetSendBuf(DSocket s, DInt32 bytes)
{
    int v = (int)bytes;
    return ::setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char*)&v, sizeof(v)) == 0;
}

DBool DNetAPI::SetRecvBuf(DSocket s, DInt32 bytes)
{
    int v = (int)bytes;
    return ::setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char*)&v, sizeof(v)) == 0;
}

DInt32 DNetAPI::GetSendBuf(DSocket s)
{
    int v = 0;
    socklen_t len = (socklen_t)sizeof(v);
    if (::getsockopt(s, SOL_SOCKET, SO_SNDBUF, (char*)&v, &len) != 0) return -1;
    return (DInt32)v;
}

DInt32 DNetAPI::GetRecvBuf(DSocket s)
{
    int v = 0;
    socklen_t len = (socklen_t)sizeof(v);
    if (::getsockopt(s, SOL_SOCKET, SO_RCVBUF, (char*)&v, &len) != 0) return -1;
    return (DInt32)v;
}

DBool DNetAPI::SetTcpNoDelay(DSocket s, DBool on)
{
    int v = on ? 1 : 0;
    return ::setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char*)&v, sizeof(v)) == 0;
}

DBool DNetAPI::SetKeepAlive(DSocket s, DBool on)
{
    int v = on ? 1 : 0;
    return ::setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, (const char*)&v, sizeof(v)) == 0;
}

DBool DNetAPI::SetTcpQuickAck(DSocket s, DBool on)
{
#if defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
    int v = on ? 1 : 0;
    return ::setsockopt(s, IPPROTO_TCP, TCP_QUICKACK, (const char*)&v, sizeof(v)) == 0;
#else
    (void)s;
    (void)on;
    return false;
#endif
}

DInt32 DNetAPI::GetLastError()
{
#if defined(BUILD_FOR_WINDOWS)
    return (DInt32)::WSAGetLastError();
#else
    return (DInt32)errno;
#endif
}

DInt32 DNetAPI::GetSocketError(DSocket s)
{
    int err = 0;
    socklen_t len = (socklen_t)sizeof(err);
    if (::getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&err, &len) != 0) return -1;
    return (DInt32)err;
}

DBool DNetAPI::MakeBytePipe(DInt32 out[2])
{
    if (out == nullptr) return false;
    out[0] = -1;
    out[1] = -1;
#if defined(BUILD_FOR_WINDOWS)
    // byte-pipe 必须保留字节流: UDP 在小缓冲读取时会截断整条报文.
    // Win 用 TCP 回环连接, 未读取部分由 socket 保留; 设独占端口并核对对端端口防本机抢连劫持。
    Init();
    DSocket listener = Socket(false, DSOCK_TCP);
    DSocket w = Socket(false, DSOCK_TCP);
    if (listener == DBadSocket || w == DBadSocket)
    {
        if (listener != DBadSocket) CloseSocket(listener);
        if (w != DBadSocket) CloseSocket(w);
        return false;
    }
    SetExclusiveAddr(listener, true);
    DSockAddr bind127 = DSockAddr::V4(0x7F000001, 0);  // 127.0.0.1:auto
    DSockAddr raddr, wLocal, peer;
    if (!Bind(listener, bind127) || !Listen(listener, 1) || !GetLocalAddr(listener, &raddr) || !Connect(w, raddr) ||
        !GetLocalAddr(w, &wLocal))
    {
        CloseSocket(listener);
        CloseSocket(w);
        return false;
    }
    DSocket r = Accept(listener, &peer);
    CloseSocket(listener);
    if (r == DBadSocket || peer.m_port != wLocal.m_port || !SetNonBlocking(r, true) || !SetNonBlocking(w, true))
    {
        if (r != DBadSocket) CloseSocket(r);
        CloseSocket(w);
        return false;
    }
    SetTcpNoDelay(w, true);
    out[0] = (DInt32)r;
    out[1] = (DInt32)w;
    return true;
#else
    int fds[2] = { -1, -1 };
#if defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
    if (::pipe2(fds, O_NONBLOCK | O_CLOEXEC) != 0)
    {
        if (::pipe(fds) != 0) return false;
        (void)::fcntl(fds[0], F_SETFD, FD_CLOEXEC);
        (void)::fcntl(fds[1], F_SETFD, FD_CLOEXEC);
        int fl0 = ::fcntl(fds[0], F_GETFL, 0);
        int fl1 = ::fcntl(fds[1], F_GETFL, 0);
        if (fl0 >= 0) (void)::fcntl(fds[0], F_SETFL, fl0 | O_NONBLOCK);
        if (fl1 >= 0) (void)::fcntl(fds[1], F_SETFL, fl1 | O_NONBLOCK);
    }
#else
    if (::pipe(fds) != 0) return false;
    (void)::fcntl(fds[0], F_SETFD, FD_CLOEXEC);
    (void)::fcntl(fds[1], F_SETFD, FD_CLOEXEC);
    int fl0 = ::fcntl(fds[0], F_GETFL, 0);
    int fl1 = ::fcntl(fds[1], F_GETFL, 0);
    if (fl0 >= 0) (void)::fcntl(fds[0], F_SETFL, fl0 | O_NONBLOCK);
    if (fl1 >= 0) (void)::fcntl(fds[1], F_SETFL, fl1 | O_NONBLOCK);
#endif
#if defined(F_SETNOSIGPIPE)
    // Darwin: 读端关了之后再写, 返 EPIPE 而不是给整个进程发 SIGPIPE (Linux 的 pipe 没有这个开关, 见 WriteBytePipe)。
    (void)::fcntl(fds[1], F_SETNOSIGPIPE, 1);
#endif
    out[0] = fds[0];
    out[1] = fds[1];
    return true;
#endif
}

DVoid DNetAPI::CloseBytePipe(DInt32 fd)
{
    if (D_FD_INVALID(fd)) return;
#if defined(BUILD_FOR_WINDOWS)
    ::closesocket((SOCKET)fd);
#else
    ::close((int)fd);
#endif
}

DInt32 DNetAPI::ReadBytePipe(DInt32 fd, DByte* buf, DInt32 maxLen)
{
    if (D_FD_INVALID(fd) || maxLen < 0 || (maxLen > 0 && buf == nullptr)) return -1;
    if (maxLen == 0) return 0;
#if defined(BUILD_FOR_WINDOWS)
    int n = ::recv((SOCKET)fd, (char*)buf, (int)maxLen, 0);
    return n == SOCKET_ERROR ? -1 : (DInt32)n;
#else
    ssize_t n;
    do
    {
        n = ::read((int)fd, buf, (size_t)maxLen);
    } while (n < 0 && errno == EINTR);
    return (DInt32)n;
#endif
}

DInt32 DNetAPI::WriteBytePipe(DInt32 fd, const DByte* buf, DInt32 len)
{
    if (D_FD_INVALID(fd) || len < 0 || (len > 0 && buf == nullptr)) return -1;
    if (len == 0) return 0;
#if defined(BUILD_FOR_WINDOWS)
    int n = ::send((SOCKET)fd, (const char*)buf, (int)len, 0);
    return n == SOCKET_ERROR ? -1 : (DInt32)n;
#elif defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
    // 读端已关时 write 会招来 SIGPIPE, 默认处置是把整个进程杀掉 (MSG_NOSIGNAL 只对 send 有效)。Linux 的 pipe 没有逐 fd
    // 的开关, 照 DChildProcess::WriteStdin 的做法: 本线程临时屏蔽 SIGPIPE → 写 → 若因 EPIPE 产生了挂起的 SIGPIPE 就消化掉
    // → 恢复原屏蔽字。errno 在恢复之后放回去: 上层 (DAsyncPipe::Write) 靠它分 EAGAIN / 其它错误 (台账 §2.21)。
    DUnixAPI::SigpipeState sp;
    DUnixAPI::sigpipe_block(&sp);
    ssize_t n;
    do
    {
        n = ::write((int)fd, buf, (size_t)len);
    } while (n < 0 && errno == EINTR);
    int err = (n < 0) ? errno : 0;
    DUnixAPI::sigpipe_restore(&sp, (n < 0 && err == EPIPE) ? 1 : 0);
    if (n < 0) errno = err;
    return (DInt32)n;
#else
    // Darwin: 写端在 MakeBytePipe 里设了 F_SETNOSIGPIPE, 读端已关时这一写直接返 EPIPE, 不发信号。
    ssize_t n;
    do
    {
        n = ::write((int)fd, buf, (size_t)len);
    } while (n < 0 && errno == EINTR);
    return (DInt32)n;
#endif
}

// ---- AF_UNIX (R3.7, 2026-09) ----

DSocket DNetAPI::SocketUnix()
{
    Init();
    return _CreateSocketCloexec(AF_UNIX, SOCK_STREAM, 0);
}

DBool DNetAPI::UnixSocketSupported()
{
    // 0 = 没试过, 1 = 支持, 2 = 不支持. 原子缓存免 TSan 竞争告警。
    static DAtomInt32 s_state = 0;
    DInt32 st = DAtomLoad32(&s_state);
    if (st == 0)
    {
        DSocket s = SocketUnix();
        if (s == DBadSocket)
        {
            st = 2;
        }
        else
        {
            CloseSocket(s);
            st = 1;
        }
        DAtomStore32(&s_state, st);
    }
    return st == 1;
}
