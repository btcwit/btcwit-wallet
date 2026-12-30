//
//  DAsyncTcp.cpp — 非阻塞 TCP, 集成 DEventLoop. POSIX + WinSock 双路径.
//

#include "DAsyncTcp.h"
#include "DAsyncFile.h"
#include "DCoroutine.h"
#include "DAsyncResolver.h"
#include "DCoIOCancel.h"  // Phase 194: Co* IO cancel preempt helper
#include "Base/DIOErr.h"
#include "Base/DAPI.h"
#include "Base/DBuffer.h"
#include "Base/DMemAlloc.h"
#include "Base/DStdLib.h"
#include "Base/DNew.h"

// 所有 socket / nonblock / error / IP 字符串 / IPv6 解析都走 Base 的 DNetAPI /
// DSockAddr (Base/DAPI.h) —— Async 只依赖 Base, 不碰 Net。
// 替代旧版的平台条件编译双路径 + 一堆 DSOCK_* 宏.
#define DSOCK_CLOSE(s) DNetAPI::CloseSocket(s)
#define DSOCK_LAST_ERR() DNetAPI::GetLastError()
#define DSOCK_EAGAIN DNET_E_AGAIN
#define DSOCK_EWOULDBLOCK DNET_E_WOULDBLOCK
#define DSOCK_EINTR DNET_E_INTR
#define DSOCK_EINPROGRESS DNET_E_INPROGRESS

static DVoid _SetNonblocking(DInt32 fd)
{
    DNetAPI::SetNonBlocking((DSocket)fd, true);
}

// 本线程新建 DAsyncTcpConn 的默认族偏好 (SetThreadDefaultIPResolve). thread_local 与 DEventLoop::Current 同款.
static thread_local DInt32 g_threadDefaultIPResolve = DIPRESOLVE_WHATEVER;

DInt32 DAsyncTcpConn::SetThreadDefaultIPResolve(DInt32 family)
{
    DInt32 prev = g_threadDefaultIPResolve;
    g_threadDefaultIPResolve = family;
    return prev;
}

// 候选地址是否被族偏好放行.
static DBool _FamilyAllowed(DInt32 ipResolve, const DSockAddr& a)
{
    if (ipResolve == DIPRESOLVE_V4) return a.IsV4();
    if (ipResolve == DIPRESOLVE_V6) return a.IsV6();
    return a.IsValid();
}


// ============================================================================
// DAsyncTcpConn
// ============================================================================

DAsyncTcpConn::DAsyncTcpConn(DEventLoop* loop)
    : m_loop(loop),
      m_fd(-1),
      m_connecting(false),
      m_closed(false),
      m_lastErr(0),
      m_connFailCode(0),
      m_lastResolveMs(0),
      m_bindPort(0),
      m_readCb(NULL),
      m_readUd(NULL),
      m_closeCb(NULL),
      m_closeUd(NULL),
      m_connectCb(NULL),
      m_connectUd(NULL),
      m_writeDrainCb(NULL),
      m_writeDrainUd(NULL),
      m_pendingBuf(NULL),
      m_pendingCap(0),
      m_pendingHead(0),
      m_pendingTail(0),
      m_writeHighWater(0),
      m_readOverflow(NULL),
      m_readOverflowCap(0),
      m_readOverflowSize(0),
      m_readOverflowHead(0),
      m_readHighWater(0),
      m_rxScratch(NULL),
      m_rxScratchCap(0),
      m_directReadBuf(NULL),
      m_directReadCap(0),
      m_fdRegistered(false),
      m_watchingWrite(false),
      m_readPaused(false),
      m_readBackpressured(false),
      m_halfCloseAware(false),
      m_readClosed(false),
      m_writeWaiter(NULL),
      m_connectWaiter(NULL),
      m_destroyGuard(NULL),
      m_ipResolve(g_threadDefaultIPResolve)
{
}

DAsyncTcpConn::~DAsyncTcpConn()
{
    // 若正在某个 _OnIOEvent 调用栈内被析构 (回调里 Close+delete 自己), 置标让那个
    // _OnIOEvent 回来后立刻 return, 不再解引用已死的 self.
    if (m_destroyGuard) *m_destroyGuard = true;
    Close();
    // Close 不再释放 read overflow stash (留给对端 FIN 后的 CoRead 排空);
    // 对象真正析构时才回收, 防泄漏.
    if (m_readOverflow != NULL)
    {
        DFREE(m_readOverflow);
        m_readOverflow = NULL;
        m_readOverflowCap = m_readOverflowSize = 0;
        m_readOverflowHead = 0;
    }
    if (m_rxScratch != NULL)
    {
        DFREE(m_rxScratch);
        m_rxScratch = NULL;
        m_rxScratchCap = 0;
    }
}

DBool DAsyncTcpConn::_AttachFd(DInt32 fd)
{
    if (fd < 0) return false;
    if (m_fd >= 0 || m_closed)
    {
        if (fd != m_fd) DNetAPI::CloseSocket((DSocket)fd);
        return false;
    }
    m_fd = fd;
    m_readClosed = false;
    m_lastErr = 0;
    _SetNonblocking(fd);
    return _RegisterFd(_WantRead() ? (DUInt32)DIO_EVENT_READ : 0u);
}

DBool DAsyncTcpConn::_RegisterFd(DUInt32 events)
{
    if (events == 0u)
    {
        m_fdRegistered = false;
        return true;
    }
    if (m_loop != NULL && m_loop->AddFd(m_fd, events, _OnIOEvent, this))
    {
        m_fdRegistered = true;
        return true;
    }
    m_fdRegistered = false;
    if (m_fd >= 0) DNetAPI::CloseSocket((DSocket)m_fd);
    m_fd = -1;
    m_connecting = false;
    m_connectCb = NULL;
    m_connectUd = NULL;
    m_connFailCode = 7;
    return false;
}

DVoid DAsyncTcpConn::_UpdateEvents()
{
    if (m_loop == NULL || m_fd < 0 || m_closed) return;
    DUInt32 ev = 0u;
    if (m_connecting)
    {
        ev = (DUInt32)(DIO_EVENT_READ | DIO_EVENT_WRITE);
    }
    else
    {
        if (_WantRead()) ev |= (DUInt32)DIO_EVENT_READ;
        if (m_watchingWrite) ev |= (DUInt32)DIO_EVENT_WRITE;
    }
    if (ev == 0u)
    {
        if (m_fdRegistered)
        {
            m_loop->DelFd(m_fd);
            m_fdRegistered = false;
        }
        return;
    }
    if (m_fdRegistered)
    {
        if (!m_loop->ModFd(m_fd, ev))
        {
            m_fdRegistered = m_loop->AddFd(m_fd, ev, _OnIOEvent, this);
        }
    }
    else
    {
        m_fdRegistered = m_loop->AddFd(m_fd, ev, _OnIOEvent, this);
    }
}

DVoid DAsyncTcpConn::_CheckReadBackpressureAfterAppend()
{
    if (m_readHighWater > 0 && !m_readBackpressured && GetReadOverflowSize() >= m_readHighWater)
    {
        m_readBackpressured = true;
        _UpdateEvents();
    }
}

DVoid DAsyncTcpConn::_CheckReadBackpressureAfterDrain()
{
    if (m_readBackpressured && (m_readHighWater <= 0 || GetReadOverflowSize() <= m_readHighWater / 2))
    {
        m_readBackpressured = false;
        _UpdateEvents();
    }
}

DBool DAsyncTcpConn::SetSendBufferSize(DInt32 bytes)
{
    if (m_fd < 0 || bytes <= 0) return false;
    return DNetAPI::SetSendBuf((DSocket)m_fd, bytes);
}

DBool DAsyncTcpConn::SetRecvBufferSize(DInt32 bytes)
{
    if (m_fd < 0 || bytes <= 0) return false;
    return DNetAPI::SetRecvBuf((DSocket)m_fd, bytes);
}

// getsockopt SO_SNDBUF/RCVBUF: kernel 在 set 后常会 round up/翻倍, getsockopt
// 拿真实生效值. 无 fd 返 -1.
DInt32 DAsyncTcpConn::GetSendBufferSize() const
{
    if (m_fd < 0) return -1;
    return DNetAPI::GetSendBuf((DSocket)m_fd);
}

DInt32 DAsyncTcpConn::GetRecvBufferSize() const
{
    if (m_fd < 0) return -1;
    return DNetAPI::GetRecvBuf((DSocket)m_fd);
}

DSockAddr DAsyncTcpConn::GetPeerAddr() const
{
    DSockAddr a;
    if (m_fd < 0) return a;
    if (!DNetAPI::GetRemoteAddr((DSocket)m_fd, &a)) return DSockAddr();
    return a;
}

DSockAddr DAsyncTcpConn::GetLocalAddr() const
{
    DSockAddr a;
    if (m_fd < 0) return a;
    if (!DNetAPI::GetLocalAddr((DSocket)m_fd, &a)) return DSockAddr();
    return a;
}

DStringA DAsyncTcpConn::GetPeerIP() const
{
    return GetPeerAddr().IPString();  // 无效地址 IPString() 返空串
}

DUInt16 DAsyncTcpConn::GetPeerPort() const
{
    return GetPeerAddr().Port();
}

DStringA DAsyncTcpConn::GetLocalIP() const
{
    return GetLocalAddr().IPString();
}

DUInt16 DAsyncTcpConn::GetLocalPort() const
{
    return GetLocalAddr().Port();
}

DBool DAsyncTcpConn::_BindLocal(DInt32 fd, DBool ipv6)
{
    // --interface / --local-port: connect 前绑本地源地址 / 端口。没配 = 不绑。
    if (m_bindAddr.GetDataLength() == 0 && m_bindPort == 0) return true;
    DSockAddr local;
    if (m_bindAddr.GetDataLength() > 0)
    {
        local = DSockAddr::Parse(m_bindAddr.GetStr(), m_bindPort);
        // --interface 给的是 v4 地址而目标是 v6 (或反之): 这条候选不可用 (curl 同样报 "Couldn't bind").
        if (!local.IsValid() || local.IsV6() != ipv6) return false;
    }
    else
    {
        local = DSockAddr::Any(ipv6, m_bindPort);  // 0.0.0.0:port / [::]:port
    }
    return DNetAPI::Bind((DSocket)fd, local);
}

DBool DAsyncTcpConn::_AdoptFd(DInt32 fd)
{
    m_connecting = false;
    return _AttachFd(fd);
}

DBool DAsyncTcpConn::Connect(const char* host_ip, DUInt16 port, DTcpConnectCallback cb, DVoid* ud)
{
    m_connFailCode = 0;
    if (host_ip == NULL || host_ip[0] == 0)
    {
        m_connFailCode = 7;
        m_connectCb = cb;
        m_connectUd = ud;
        if (cb != NULL) cb(this, false, ud);
        return false;
    }
    DSockAddr addr = DSockAddr::Parse(host_ip, port);  // v4 / v6 字面量 (含 "[::1]")
    if (!addr.IsValid())
    {
        m_connFailCode = 7;
        m_connectCb = cb;
        m_connectUd = ud;
        if (cb != NULL) cb(this, false, ud);
        return false;
    }
    return Connect(addr, cb, ud);
}

DBool DAsyncTcpConn::Connect(const DSockAddr& addr, DTcpConnectCallback cb, DVoid* ud)
{
    if (m_loop == NULL || m_fd >= 0 || m_closed)
    {
        m_connFailCode = 7;
        if (cb != NULL) cb(this, false, ud);
        return false;
    }
    m_connFailCode = 0;
    m_connectCb = cb;
    m_connectUd = ud;
    if (!addr.IsValid() || !_FamilyAllowed(m_ipResolve, addr))
    {
        m_connFailCode = 7;  // 非法地址 / 被 SetIPResolve 过滤掉
        if (cb != NULL) cb(this, false, ud);
        return false;
    }

    // Win 上 DSocket=UINT_PTR (64-bit), Async 层 fd 模型是 DInt32 (同 DAPI
    // poller 接口); 内核 socket 句柄值保证 32 位有效, 显式收窄. 按目标地址族建 socket (R3.3).
    DSocket s = DNetAPI::Socket(addr.IsV6(), DSOCK_TCP);
    if (s == DBadSocket || (DInt32)(DSizeT)s < 0)
    {
        if (s != DBadSocket) DNetAPI::CloseSocket(s);
        m_fd = -1;
        m_connFailCode = 7;
        if (cb != NULL) cb(this, false, ud);
        return false;
    }
    m_fd = (DInt32)(DSizeT)s;
    _SetNonblocking(m_fd);

    if (!_BindLocal(m_fd, addr.IsV6()))
    {
        m_connFailCode = 45;  // curl: interface failed
        DNetAPI::CloseSocket(m_fd);
        m_fd = -1;
        if (cb != NULL) cb(this, false, ud);
        return false;
    }

    if (DNetAPI::Connect(m_fd, addr))
    {
        // 立即连上 — 直接回调.
        m_connecting = false;
        if (!_RegisterFd(DIO_EVENT_READ))
        {
            if (cb != NULL) cb(this, false, ud);
            return false;
        }
        if (cb != NULL) cb(this, true, ud);
        return true;
    }
    if (DSOCK_LAST_ERR() == DSOCK_EINPROGRESS)
    {
        // 异步连接中 — 注册 WRITE 事件等待可写 = 连接完成.
        m_connecting = true;
        if (!_RegisterFd(DIO_EVENT_WRITE | DIO_EVENT_READ))
        {
            if (cb != NULL) cb(this, false, ud);
            return false;
        }
        return true;
    }
    // 失败.
    DSOCK_CLOSE(m_fd);
    m_fd = -1;
    if (cb != NULL) cb(this, false, ud);
    return false;
}

DVoid DAsyncTcpConn::SetReadCallback(DTcpReadCallback cb, DVoid* ud)
{
    m_readCb = cb;
    m_readUd = ud;
}

DVoid DAsyncTcpConn::SetCloseCallback(DTcpCloseCallback cb, DVoid* ud)
{
    m_closeCb = cb;
    m_closeUd = ud;
}

DVoid DAsyncTcpConn::SetWriteDrainCallback(DTcpWriteDrainCallback cb, DVoid* ud)
{
    m_writeDrainCb = cb;
    m_writeDrainUd = ud;
}

DBool DAsyncTcpConn::PauseRead()
{
    if (m_closed) return false;
    m_readPaused = true;
    _UpdateEvents();
    return true;
}

DBool DAsyncTcpConn::ResumeRead()
{
    if (m_closed) return false;
    m_readPaused = false;
    _UpdateEvents();
    return true;
}

DVoid DAsyncTcpConn::SetReadHighWaterMark(DInt32 bytes)
{
    m_readHighWater = (bytes > 0) ? bytes : 0;
    if (m_readHighWater <= 0)
    {
        if (m_readBackpressured)
        {
            m_readBackpressured = false;
            _UpdateEvents();
        }
        return;
    }
    DInt32 live = GetReadOverflowSize();
    if (live >= m_readHighWater && !m_readBackpressured)
    {
        m_readBackpressured = true;
        _UpdateEvents();
    }
    else if (live <= m_readHighWater / 2 && m_readBackpressured)
    {
        m_readBackpressured = false;
        _UpdateEvents();
    }
}

DInt32 DAsyncTcpConn::WriteV(const DIOVec* iov, DInt32 count)
{
    if (m_fd < 0 || m_closed || count < 0) return -1;
    if (count == 0) return 0;
    if (iov == NULL) return -1;

    DUInt64 total64 = 0;
    for (DInt32 i = 0; i < count; ++i)
    {
        if (iov[i].len > 0 && iov[i].base == NULL) return -1;
        total64 += (DUInt64)iov[i].len;
        if (total64 > (DUInt64)D_INT_MAX)
        {
            m_lastErr = D_IOERR_INVAL;
            return D_IOERR_INVAL;
        }
    }
    if (total64 == 0) return 0;

    if (!m_connecting && m_pendingTail > m_pendingHead)
    {
        DBool destroyed = false;
        DBool* prevGuard = m_destroyGuard;
        m_destroyGuard = &destroyed;
        _FlushPending();
        if (destroyed)
        {
            if (prevGuard) *prevGuard = true;
            return -1;
        }
        m_destroyGuard = prevGuard;
        if (m_closed) return -1;
    }

    DInt32 segIdx = 0;
    DUInt32 segOff = 0;
    DInt32 sentTotal = 0;

    if (!m_connecting && m_pendingTail == m_pendingHead)
    {
        while (segIdx < count)
        {
            while (segIdx < count && segOff >= iov[segIdx].len)
            {
                ++segIdx;
                segOff = 0;
            }
            if (segIdx >= count) break;

            DIOVec batch[64];
            DInt32 batchCnt = 0;
            DInt32 scanIdx = segIdx;
            DUInt32 scanOff = segOff;
            while (scanIdx < count && batchCnt < 64)
            {
                if (scanOff < iov[scanIdx].len)
                {
                    batch[batchCnt].base = (DByte*)iov[scanIdx].base + scanOff;
                    batch[batchCnt].len = iov[scanIdx].len - scanOff;
                    ++batchCnt;
                }
                ++scanIdx;
                scanOff = 0;
            }
            if (batchCnt == 0) break;

            DInt32 n = DNetAPI::SendV((DSocket)m_fd, batch, batchCnt);
            if (n > 0)
            {
                sentTotal += n;
                DUInt32 adv = (DUInt32)n;
                while (adv > 0 && segIdx < count)
                {
                    DUInt32 rem = iov[segIdx].len - segOff;
                    if (adv >= rem)
                    {
                        adv -= rem;
                        ++segIdx;
                        segOff = 0;
                    }
                    else
                    {
                        segOff += adv;
                        adv = 0;
                    }
                }
                continue;
            }
            if (n < 0 && DSOCK_LAST_ERR() == DSOCK_EINTR) continue;
            if (n < 0 && (DSOCK_LAST_ERR() == DSOCK_EAGAIN || DSOCK_LAST_ERR() == DSOCK_EWOULDBLOCK)) break;
            if (m_lastErr == 0) m_lastErr = DIOErrFromLast();
            Close();
            return -1;
        }
    }

    DInt32 accepted = sentTotal;
    while (segIdx < count)
    {
        if (segOff < iov[segIdx].len)
        {
            DInt32 rem = (DInt32)(iov[segIdx].len - segOff);
            const DByte* ptr = (const DByte*)iov[segIdx].base + segOff;
            if (!_EnqueueWrite(ptr, rem))
            {
                m_lastErr = D_IOERR_NOMEM;
                return accepted > 0 ? accepted : D_IOERR_NOMEM;
            }
            accepted += rem;
        }
        ++segIdx;
        segOff = 0;
    }
    return accepted;
}

DInt32 DAsyncTcpConn::Write(const DByte* data, DInt32 size)
{
    if (m_fd < 0 || m_closed || size < 0) return -1;
    if (size == 0) return 0;
    if (data == NULL) return -1;

    // 先把已有 pending 发掉 (保 FIFO 顺序), 再尝试新数据; 异步连接尚未建立时不可直接 send, 统一走 pending 队列.
    if (!m_connecting && m_pendingTail > m_pendingHead)
    {
        DBool destroyed = false;
        DBool* prevGuard = m_destroyGuard;
        m_destroyGuard = &destroyed;
        _FlushPending();
        if (destroyed)
        {
            if (prevGuard) *prevGuard = true;
            return -1;
        }
        m_destroyGuard = prevGuard;
        if (m_closed) return -1;
    }

    DInt32 sent = 0;
    if (!m_connecting && m_pendingTail == m_pendingHead)
    {
        // pending 已空且连接已完成, 可以直接尝试发新数据.
        while (sent < size)
        {
            DInt32 n = DNetAPI::Send((DSocket)m_fd, data + sent, size - sent);
            if (n > 0)
            {
                sent += n;
                continue;
            }
            if (n < 0 && DSOCK_LAST_ERR() == DSOCK_EINTR) continue;
            if (n < 0 && (DSOCK_LAST_ERR() == DSOCK_EAGAIN || DSOCK_LAST_ERR() == DSOCK_EWOULDBLOCK)) break;
            // 其它错误 — close.
            if (m_lastErr == 0) m_lastErr = DIOErrFromLast();
            Close();
            return -1;
        }
    }

    // 剩余进 pending buf.
    if (sent < size)
    {
        if (!_EnqueueWrite(data + sent, size - sent))
        {
            m_lastErr = D_IOERR_NOMEM;
            return sent > 0 ? sent : D_IOERR_NOMEM;
        }
    }
    return size;
}

DBool DAsyncTcpConn::_EnqueueWrite(const DByte* data, DInt32 size)
{
    if (size <= 0) return true;
    if (data == NULL) return false;

    // 必要时扩 buf. 简化: 把 head 之前的空间 reclaim, 不够再 realloc.
    DInt32 inUse = m_pendingTail - m_pendingHead;
    if (size > D_INT_MAX - inUse) return false;
    DInt32 needed = inUse + size;
    if (needed > m_pendingCap)
    {
        // grow geometric.
        DInt32 newCap = m_pendingCap == 0 ? 4096 : m_pendingCap;
        while (newCap < needed)
        {
            newCap = newCap > D_INT_MAX / 2 ? needed : newCap * 2;
        }
        DByte* newBuf = (DByte*)DALLOC(newCap);
        if (newBuf == NULL) return false;
        if (inUse > 0)
        {
            DStdLib::memcpy(newBuf, m_pendingBuf + m_pendingHead, inUse);
        }
        if (m_pendingBuf != NULL) DFREE(m_pendingBuf);
        m_pendingBuf = newBuf;
        m_pendingCap = newCap;
        m_pendingHead = 0;
        m_pendingTail = inUse;
    }
    else if (size > m_pendingCap - m_pendingTail)
    {
        // 不需要 grow 但当前 tail 位置塞不下 — compact 到 head=0.
        if (inUse > 0)
        {
            DStdLib::memmove(m_pendingBuf, m_pendingBuf + m_pendingHead, inUse);
        }
        m_pendingHead = 0;
        m_pendingTail = inUse;
    }

    DStdLib::memcpy(m_pendingBuf + m_pendingTail, data, size);
    m_pendingTail += size;

    // 开 EPOLLOUT 监听.
    if (!m_watchingWrite && m_loop != NULL && m_fd >= 0)
    {
        m_watchingWrite = true;
        _UpdateEvents();
    }
    return true;
}

DVoid DAsyncTcpConn::_FlushPending()
{
    if (m_fd < 0 || m_pendingBuf == NULL) return;
    DBool hadPending = (m_pendingTail > m_pendingHead);
    while (m_pendingTail > m_pendingHead)
    {
        DInt32 remain = m_pendingTail - m_pendingHead;
        DInt32 n = DNetAPI::Send((DSocket)m_fd, m_pendingBuf + m_pendingHead, remain);
        if (n > 0)
        {
            m_pendingHead += n;
            continue;
        }
        if (n < 0 && DSOCK_LAST_ERR() == DSOCK_EINTR) continue;
        if (n < 0 && (DSOCK_LAST_ERR() == DSOCK_EAGAIN || DSOCK_LAST_ERR() == DSOCK_EWOULDBLOCK)) return;
        // 其它错 — close.
        if (m_lastErr == 0) m_lastErr = DIOErrFromLast();
        Close();
        return;
    }

    // 队列空了 — 关 EPOLLOUT, 通知写背压 drain 回调, 唤醒 CoWrite waiter (如果有).
    if (m_pendingTail == m_pendingHead)
    {
        m_pendingHead = 0;
        m_pendingTail = 0;
        if (m_watchingWrite && m_loop != NULL && m_fd >= 0)
        {
            m_watchingWrite = false;
            _UpdateEvents();
        }
        if (hadPending && m_writeDrainCb != NULL)
        {
            DBool destroyed = false;
            DBool* prevGuard = m_destroyGuard;
            m_destroyGuard = &destroyed;
            DTcpWriteDrainCallback dcb = m_writeDrainCb;
            DVoid* dud = m_writeDrainUd;
            dcb(this, dud);
            if (destroyed)
            {
                if (prevGuard != NULL) *prevGuard = true;
                return;
            }
            m_destroyGuard = prevGuard;
            if (m_closed) return;
        }
        if (m_writeWaiter != NULL)
        {
            DCoIOWaiter* w = m_writeWaiter;
            m_writeWaiter = NULL;
            if (DCoIOWaiterClaim(w) && w->coro != NULL && !w->coro->IsDone()) w->coro->Resume();
        }
    }
}

DBool DAsyncTcpConn::SetTcpNoDelay(DBool on)
{
    if (m_fd < 0) return false;
    return DNetAPI::SetTcpNoDelay((DSocket)m_fd, on);
}

DBool DAsyncTcpConn::SetKeepAlive(DBool on)
{
    if (m_fd < 0) return false;
    return DNetAPI::SetKeepAlive((DSocket)m_fd, on);
}

DBool DAsyncTcpConn::SetTcpQuickAck(DBool on)
{
    if (m_fd < 0) return false;
    // Linux-only; 其它平台 DNetAPI 返 false. 旧 API 在非 Linux 返 true (silent
    // no-op) 让 caller 不卡, 这里保留语义.
    DBool ok = DNetAPI::SetTcpQuickAck((DSocket)m_fd, on);
    (void)ok;
    return true;
}

DBool DAsyncTcpConn::SetLinger(DBool on, DInt32 seconds)
{
    if (m_fd < 0) return false;
    return DNetAPI::SetLinger((DSocket)m_fd, on, seconds);
}

DBool DAsyncTcpConn::SetKeepAliveParams(DInt32 idleSec, DInt32 intervalSec, DInt32 count)
{
    if (m_fd < 0) return false;
    return DNetAPI::SetKeepAliveParams((DSocket)m_fd, idleSec, intervalSec, count);
}

DBool DAsyncTcpConn::Shutdown(DInt32 how)
{
    if (m_fd < 0 || m_closed) return false;
    if (how < DSHUT_RD || how > DSHUT_RDWR) return false;
    return DNetAPI::Shutdown((DSocket)m_fd, how);
}

DVoid DAsyncTcpConn::Close()
{
    if (m_closed) return;
    m_closed = true;
    m_connecting = false;
    m_connectCb = NULL;
    m_connectUd = NULL;
    m_readCb = NULL;
    m_readUd = NULL;
    m_writeDrainCb = NULL;
    m_writeDrainUd = NULL;
    m_directReadBuf = NULL;
    m_directReadCap = 0;
    m_watchingWrite = false;
    if (m_fd >= 0 && m_loop != NULL && m_fdRegistered)
    {
        m_loop->DelFd(m_fd);
    }
    m_fdRegistered = false;
    if (m_fd >= 0)
    {
        DSOCK_CLOSE(m_fd);
        m_fd = -1;
    }
    // 释放 pending buf 与 rx scratch buf
    if (m_pendingBuf != NULL)
    {
        DFREE(m_pendingBuf);
        m_pendingBuf = NULL;
        m_pendingCap = m_pendingHead = m_pendingTail = 0;
    }
    if (m_rxScratch != NULL)
    {
        DFREE(m_rxScratch);
        m_rxScratch = NULL;
        m_rxScratchCap = 0;
    }
    // 注意: 不在此释放 read overflow stash — 对端 FIN 触发 Close 时, stash 里
    // 可能还有 epoll 已收下但 CoRead 未交付的有效字节 (慢消费 backpressure).
    // 提前 free 会丢数据. stash 留给后续 CoRead 排空, 最终随对象析构释放。
    // 唤醒 CoWrite waiter (它会发现 m_closed=true)
    DTcpCloseCallback cb = m_closeCb;
    DVoid* ud = m_closeUd;
    m_closeCb = NULL;  // 防 cb 内再 Close 二次调
    m_closeUd = NULL;
    if (m_connectWaiter != NULL)
    {
        DCoIOWaiter* w = m_connectWaiter;
        m_connectWaiter = NULL;
        w->closed = true;
        w->close_err = (m_lastErr < 0) ? m_lastErr : D_IOERR_NOTCONN;
        if (DCoIOWaiterClaim(w) && w->coro != NULL && !w->coro->IsDone())
        {
            DBool destroyed = false;
            DBool* prevGuard = m_destroyGuard;
            m_destroyGuard = &destroyed;
            w->coro->Resume();
            if (destroyed)
            {
                if (prevGuard) *prevGuard = true;
                return;
            }
            m_destroyGuard = prevGuard;
        }
    }
    if (m_writeWaiter != NULL)
    {
        DCoIOWaiter* w = m_writeWaiter;
        m_writeWaiter = NULL;
        w->closed = true;
        w->close_err = (m_lastErr < 0) ? m_lastErr : D_IOERR_NOTCONN;
        if (DCoIOWaiterClaim(w) && w->coro != NULL && !w->coro->IsDone())
        {
            DBool destroyed = false;
            DBool* prevGuard = m_destroyGuard;
            m_destroyGuard = &destroyed;
            w->coro->Resume();
            if (destroyed)
            {
                if (prevGuard) *prevGuard = true;
                return;
            }
            m_destroyGuard = prevGuard;
        }
    }
    if (cb != NULL)
    {
        cb(this, ud);
    }
}

DVoid DAsyncTcpConn::_OnIOEvent(DInt32 fd, DUInt32 events, DVoid* ud)
{
    if (ud == NULL) return;
    DAsyncTcpConn* self = (DAsyncTcpConn*)ud;

    // 自毁安全: 下面 _FlushPending 的协程 resume、m_connectCb、m_readCb 都会跑 user
    // 代码, 可能在回调内把 self Close+析构 (合法). 进来时把栈标地址挂到 self, 析构
    // 会置 destroyed=true; 每个可能销毁 self 的调用后查标, 已毁立即返回, 绝不再碰
    // self. 干净出口清 m_destroyGuard, 防后续析构写到已退栈的 destroyed.
    DBool destroyed = false;
    DBool* prevGuard = self->m_destroyGuard;
    self->m_destroyGuard = &destroyed;

    // 处理 connect 完成
    if (self->m_connecting)
    {
        DInt32 err = DNetAPI::GetSocketError((DSocket)fd);
        // R3.11: 记下连接失败的原因。**必须走 Native 映射** —— Windows 上 SO_ERROR
        // 给的是 WSA 码 (WSAECONNREFUSED=10061), 拿 errno 表查是查不到的。
        if (err != 0) self->m_lastErr = DIOErrFromNative(err);
        self->m_connecting = false;
        DBool ok = (err == 0);
        // 重设监听: 若连接期间已有待发字节入队, 必须保留 DIO_EVENT_WRITE 让后续 _FlushPending 排空.
        self->m_watchingWrite = (self->m_pendingTail > self->m_pendingHead);
        self->_UpdateEvents();
        if (self->m_connectCb != NULL)
        {
            self->m_connectCb(self, ok, self->m_connectUd);
            if (destroyed)
            {
                if (prevGuard != NULL) *prevGuard = true;
                return;  // 回调内 delete 了 self
            }
            if (self->m_closed || self->m_fd < 0)
            {
                self->m_destroyGuard = prevGuard;
                return;
            }
        }
        if (!ok)
        {
            self->Close();
            // Close 同步触发 m_closeCb (CoRead 装的 _CoReadCloseCb) → resume 协程 →
            // 协程 return → self (协程栈上的 conn) 析构 → destroyed=true. 此后绝不
            // 能再碰 self (含写 m_destroyGuard), 否则 stack-use-after-return (ASan CI).
            if (destroyed)
            {
                if (prevGuard != NULL) *prevGuard = true;
                return;
            }
            self->m_destroyGuard = prevGuard;
            return;
        }
    }

    // HANGUP/ERROR 但同时可读时, 必须先走下面的 READ 分支 drain 干净再处理挂断,
    // 否则丢字节。macOS kqueue 把对端 FIN(EV_EOF) 跟仍可读的 socket buffer 放进
    // 同一个 EVFILT_READ 事件 (events 同时含 READ|HANGUP); 若此处先 Close, server
    // echo 后立即 close 的场景 client 就收 0 (整段 echo 被丢)。READ 分支已能靠
    // recv 排空 + n==0 → sawFin 正确收尾 FIN, 故只有 *纯* HANGUP/ERROR (无数据可
    // 读且无待冲刷的写事件) 才在这里直接 Close。Linux epoll 对端 close 给 EPOLLIN(+RDHUP, 未映射成
    // HANGUP), 本就走 READ 分支, 此改动对其无影响。
    if ((events & (DIO_EVENT_ERROR | DIO_EVENT_HANGUP)) && !(events & DIO_EVENT_READ) &&
        !((events & DIO_EVENT_WRITE) && self->m_watchingWrite))
    {
        DInt32 err = DNetAPI::GetSocketError((DSocket)fd);
        if (err != 0)
        {
            self->m_lastErr = DIOErrFromNative(err);
        }
        else
        {
            self->m_readClosed = true;
            if (self->m_halfCloseAware && !(events & DIO_EVENT_ERROR))
            {
                self->_UpdateEvents();
                if (self->m_readCb != NULL)
                {
                    self->m_readCb(self, NULL, 0, self->m_readUd);
                    if (destroyed)
                    {
                        if (prevGuard != NULL) *prevGuard = true;
                        return;
                    }
                }
                self->m_destroyGuard = prevGuard;
                return;
            }
        }
        self->Close();
        if (destroyed)
        {
            if (prevGuard != NULL) *prevGuard = true;
            return;  // Close→m_closeCb 可 resume 协程并析构 self (同上)
        }
        self->m_destroyGuard = prevGuard;
        return;
    }

    // EPOLLOUT — pending buf flush
    if ((events & DIO_EVENT_WRITE) && self->m_watchingWrite)
    {
        self->_FlushPending();  // 可能 resume 写等待协程 → 协程内 Close+析构 self
        if (destroyed)
        {
            if (prevGuard != NULL) *prevGuard = true;
            return;  // self 已死, 不再解引用 (修 ASan UAF)
        }
        if (self->m_closed)
        {
            self->m_destroyGuard = prevGuard;
            return;
        }
    }

    if ((events & DIO_EVENT_READ) && self->_WantRead())
    {
        // Level-triggered epoll/kqueue/AFD: 把 socket buffer 一次性排干进可复用暂存缓冲 (256 KB),
        // 避免每次读事件 DBuffer(256K) 的堆分配与零填充开销.
        //
        // 重入/自毁安全: 通过 ScratchGuard 将 m_rxScratch 移交到局部指针, 离开作用域时仅当
        // !destroyed && !m_closed && m_rxScratch == NULL 才归还, 否则直接 DFREE — 回调内任意
        // Close / delete 均零 UAF、零双释放、零泄漏.
        const DInt32 kDrainCap = 256 * 1024;
        struct RxScratchGuard
        {
            DAsyncTcpConn* owner;
            DBool* destroyed;
            DByte* buf;
            DInt32 cap;
            RxScratchGuard(DAsyncTcpConn* o, DBool* d) : owner(o), destroyed(d), buf(NULL), cap(0) {}
            ~RxScratchGuard()
            {
                if (buf != NULL)
                {
                    if (!(*destroyed) && !owner->m_closed && owner->m_rxScratch == NULL)
                    {
                        owner->m_rxScratch = buf;
                        owner->m_rxScratchCap = cap;
                    }
                    else
                    {
                        DFREE(buf);
                    }
                }
            }
            DByte* Acquire(DInt32 needCap)
            {
                if (buf != NULL) return buf;
                if (owner->m_rxScratch != NULL && owner->m_rxScratchCap >= needCap)
                {
                    buf = owner->m_rxScratch;
                    cap = owner->m_rxScratchCap;
                    owner->m_rxScratch = NULL;
                    owner->m_rxScratchCap = 0;
                    return buf;
                }
                if (owner->m_rxScratch != NULL)
                {
                    DFREE(owner->m_rxScratch);
                    owner->m_rxScratch = NULL;
                    owner->m_rxScratchCap = 0;
                }
                buf = (DByte*)DALLOC((DSizeT)needCap);
                if (buf != NULL) cap = needCap;
                return buf;
            }
        } scratchGuard(self, &destroyed);

        DInt32 total = 0;
        DBool sawFin = false;
        DBool drainErr = false;

        // P1 零拷贝直读: 有等待中的 CoRead 时 (CoRead 让出前登记了目标缓冲), 第一
        // 发 recv 直接进它, 省掉 socket→drain缓冲→user 的中间拷贝 (大 body 热点)。
        // 消费后立即清 m_directReadBuf, 防同窗口内二次可读事件重复写入同一缓冲。
        DByte* dbuf = self->m_directReadBuf;
        DInt32 dcap = self->m_directReadCap;
        DInt32 directN = 0;
        if (dbuf != NULL && dcap > 0)
        {
            DInt32 n = DNetAPI::Recv((DSocket)fd, dbuf, (DUInt32)dcap);
            if (n > 0)
            {
                directN = n;
                self->m_directReadBuf = NULL;
                self->m_directReadCap = 0;
            }
            else if (n == 0)
            {
                sawFin = true;
                self->m_directReadBuf = NULL;
                self->m_directReadCap = 0;
            }
            else if (DSOCK_LAST_ERR() != DSOCK_EAGAIN && DSOCK_LAST_ERR() != DSOCK_EWOULDBLOCK &&
                     DSOCK_LAST_ERR() != DSOCK_EINTR)
            {
                drainErr = true;
                self->m_lastErr = DIOErrFromLast();  // R3.11: 记下为什么死的
                self->m_directReadBuf = NULL;
                self->m_directReadCap = 0;
            }
            // EAGAIN: 留 m_directReadBuf 给下次可读事件 (本次无字节, 不投递)。
        }

        // drain 剩余 socket 数据进可复用暂存缓冲: 若直读未填满用户缓冲 (0 < directN < dcap),
        // 说明内核缓冲已被直读排空, 无需额外 recv 与 scratch 分配; 否则继续 drain 剩余字节。
        DByte* buf = NULL;
        DBool skipExtraDrain = (directN > 0 && directN < dcap);
        if (!sawFin && !drainErr && !skipExtraDrain)
        {
            buf = scratchGuard.Acquire(kDrainCap);
            if (buf == NULL)
            {
                self->m_lastErr = D_IOERR_NOMEM;
                drainErr = true;
            }
        }
        if (!sawFin && !drainErr && buf != NULL)
        {
            DInt32 drainLimit = kDrainCap;
            if (self->m_readHighWater > 0 && self->m_readCb == NULL)
            {
                DInt32 remainHwm = self->m_readHighWater - self->GetReadOverflowSize();
                if (remainHwm <= 0)
                {
                    drainLimit = 0;
                }
                else if (remainHwm < drainLimit)
                {
                    drainLimit = remainHwm;
                }
            }
            for (;;)
            {
                DInt32 room = drainLimit - total;
                if (room <= 0) break;  // buf 满或触及读高水位, 留给下次可读事件继续 drain
                DInt32 n = DNetAPI::Recv((DSocket)fd, buf + total, (DUInt32)room);
                if (n > 0)
                {
                    total += n;
                    if (n < room) break;  // 一次没填满 room — socket buffer 已排空, 停
                }
                else if (n == 0)
                {
                    sawFin = true;  // 对端 FIN — 推迟处理到投递累积字节之后
                    break;
                }
                else
                {
                    // n < 0: EAGAIN 表排空; 其它表错.
                    if (DSOCK_LAST_ERR() != DSOCK_EAGAIN && DSOCK_LAST_ERR() != DSOCK_EWOULDBLOCK &&
                        DSOCK_LAST_ERR() != DSOCK_EINTR)
                    {
                        drainErr = true;
                        self->m_lastErr = DIOErrFromLast();  // R3.11: 记下为什么死的
                    }
                    break;
                }
            }
        }

        if (sawFin)
        {
            // 先置 m_readClosed (以及 half-close 模式下关掉 READ 监听), 再投递 m_readCb:
            // 若 m_readCb 唤醒了正在等 CoRead 的协程, 协程在拿完本批字节后同步再调 CoRead
            // 时能立即看到 m_readClosed==true 并返回 0, 不会在已读关的 fd 上死等 Yield.
            self->m_readClosed = true;
            if (self->m_halfCloseAware)
            {
                self->_UpdateEvents();
            }
        }

        // 投递 (回调可能析构 self — 之后只在 !destroyed 碰 self):
        //   directN>0: 余量先入 stash (保证下个 CoRead 取到 & 防丢), 再用回调交付
        //              直读字节 —— data==s->buf, _CoReadStashCb 走零拷贝分支。
        //   否则:      常规 —— 累积字节一次性投递 m_readCb, 无 cb 则全入 stash。
        if (directN > 0)
        {
            if (total > 0 && !self->_AppendReadOverflow(buf, total))
            {
                drainErr = true;
            }
            // m_directReadBuf 仅由 CoRead 设, 同时必设 m_readCb=_CoReadStashCb。
            if (self->m_readCb != NULL)
            {
                self->m_readCb(self, dbuf, directN, self->m_readUd);
                if (destroyed)
                {
                    if (prevGuard != NULL) *prevGuard = true;
                    return;
                }
                if (self->m_lastErr == D_IOERR_NOMEM) drainErr = true;
            }
            else if (!self->_PrependReadOverflow(dbuf, directN))
            {
                drainErr = true;
            }
        }
        else if (total > 0)
        {
            if (self->m_readCb != NULL)
            {
                self->m_readCb(self, buf, total, self->m_readUd);
                if (destroyed)
                {
                    if (prevGuard != NULL) *prevGuard = true;
                    return;
                }
                if (self->m_lastErr == D_IOERR_NOMEM) drainErr = true;
            }
            else
            {
                // 没注册 read cb — 字节进 overflow stash, 防丢; 后续 CoRead /
                // SetReadCallback 调时取走. 修 accept-then-coread 之间到达
                // 字节的 race (server-first-write 模式没问题, client-first-write
                // 之前会静默丢字节).
                if (!self->_AppendReadOverflow(buf, total))
                {
                    drainErr = true;
                }
            }
        }

        if (drainErr)
        {
            self->Close();
            if (destroyed)
            {
                if (prevGuard != NULL) *prevGuard = true;
                return;
            }
            self->m_destroyGuard = prevGuard;
            return;
        }

        if (sawFin)
        {
            // 对端 FIN
            if (self->m_halfCloseAware)
            {
                // 通知 read cb 一下 (n=0 视作 EOF). 业务自己决定接下来咋办.
                if (self->m_readCb != NULL)
                {
                    self->m_readCb(self, NULL, 0, self->m_readUd);
                    if (destroyed)
                    {
                        if (prevGuard != NULL) *prevGuard = true;
                        return;
                    }
                }
            }
            else
            {
                self->Close();
            }
            if (destroyed)
            {
                if (prevGuard != NULL) *prevGuard = true;
                return;
            }
        }
    }

    // READ 分支里 n==0(FIN)/n<0(err) 都可能走 self->Close() → 同步 m_closeCb
    // (CoRead 的 _CoReadCloseCb) → resume 协程 → 协程 return → self (协程栈上的
    // conn) 析构 → destroyed=true. 写 m_destroyGuard 前必须确认 self 存活, 否则
    // stack-use-after-return (ASan CI detect_stack_use_after_return 抓到, DAsyncTcp:516).
    if (destroyed)
    {
        if (prevGuard != NULL) *prevGuard = true;
        return;
    }
    self->m_destroyGuard = prevGuard;  // 干净出口 (self 存活): 清标, 防之后析构写已退栈的 destroyed
}


// ============================================================================
// DAsyncTcpServer
// ============================================================================

DAsyncTcpServer::DAsyncTcpServer(DEventLoop* loop)
    : m_loop(loop),
      m_fd(-1),
      m_acceptCb(NULL),
      m_acceptUd(NULL),
      m_v6Only(-1),
      m_inCoAccept(false),
      m_acceptWaiter(NULL),
      m_destroyGuard(NULL)
{
}

DAsyncTcpServer::~DAsyncTcpServer()
{
    if (m_destroyGuard != NULL) *m_destroyGuard = true;
    Close();
}

static DBool _DoListen(DInt32& m_fd, const DSockAddr& addr, DBool reusePort, DInt32 v6Only, DEventLoop* loop,
                       DIOEventCallback cb, DVoid* self)
{
    if (!addr.IsValid() || loop == NULL || m_fd >= 0) return false;
    DSocket s = DNetAPI::Socket(addr.IsV6(), DSOCK_TCP);
    if (s == DBadSocket || (DInt32)(DSizeT)s < 0)
    {
        if (s != DBadSocket) DSOCK_CLOSE(s);
        return false;
    }
    m_fd = (DInt32)(DSizeT)s;

    // IPV6_V6ONLY 必须在 bind 之前设 (SetV6Only; 没设 = OS 默认).
    if (addr.IsV6() && v6Only >= 0) DNetAPI::SetIPv6Only(s, v6Only != 0);

    if (reusePort)
    {
        // 显式端口复用 (多 worker / 多进程共享同端口): POSIX SO_REUSEPORT,
        // Win SO_REUSEADDR — 都允许重复 bind, 这是调用方主动要的语义.
        DNetAPI::SetReuseAddr(s, true);
        DNetAPI::SetReusePort(s, true);
    }
    else
    {
        // 默认 Listen: 端口独占. 平台差异 (Win SO_EXCLUSIVEADDRUSE / POSIX
        // SO_REUSEADDR) 全部收在 Base, 本层不写平台条件编译 — 见前注释的设计.
        DNetAPI::SetListenExclusive(s);
    }
    _SetNonblocking(m_fd);

    // bind 到调用方给的地址 (Listen(port) 那两个老入口传 127.0.0.1:port, 见头文件说明).
    if (!DNetAPI::Bind(s, addr))
    {
        DSOCK_CLOSE(s);
        m_fd = -1;
        return false;
    }
    if (!DNetAPI::Listen(s, 128))
    {
        DSOCK_CLOSE(s);
        m_fd = -1;
        return false;
    }

    if (!loop->AddFd(m_fd, DIO_EVENT_READ, cb, self))
    {
        DSOCK_CLOSE(m_fd);
        m_fd = -1;
        return false;
    }
    return true;
}

DBool DAsyncTcpServer::Listen(DUInt16 port, DTcpAcceptCallback cb, DVoid* ud)
{
    return Listen(DSockAddr::V4(0x7F000001, port), cb, ud);  // 只绑本机 (有意的安全默认)
}

DBool DAsyncTcpServer::Listen(const DSockAddr& bindAddr, DTcpAcceptCallback cb, DVoid* ud)
{
    if (!_DoListen(m_fd, bindAddr, false, m_v6Only, m_loop, _OnIOEvent, this)) return false;
    m_acceptCb = cb;
    m_acceptUd = ud;
    return true;
}

DBool DAsyncTcpServer::ListenReusePort(DUInt16 port, DTcpAcceptCallback cb, DVoid* ud)
{
    return ListenReusePort(DSockAddr::V4(0x7F000001, port), cb, ud);
}

DBool DAsyncTcpServer::ListenReusePort(const DSockAddr& bindAddr, DTcpAcceptCallback cb, DVoid* ud)
{
    if (!_DoListen(m_fd, bindAddr, true, m_v6Only, m_loop, _OnIOEvent, this)) return false;
    m_acceptCb = cb;
    m_acceptUd = ud;
    return true;
}

DVoid DAsyncTcpServer::Close()
{
    if (m_fd >= 0)
    {
        if (m_loop != NULL) m_loop->DelFd(m_fd);
        DSOCK_CLOSE(m_fd);
        m_fd = -1;
    }
    m_acceptCb = NULL;
    m_acceptUd = NULL;
    m_inCoAccept = false;
    if (m_acceptWaiter != NULL)
    {
        DCoIOWaiter* w = m_acceptWaiter;
        m_acceptWaiter = NULL;
        w->closed = true;
        if (DCoIOWaiterClaim(w) && w->coro != NULL && !w->coro->IsDone())
        {
            DBool destroyed = false;
            DBool* prevGuard = m_destroyGuard;
            m_destroyGuard = &destroyed;
            w->coro->Resume();
            if (destroyed)
            {
                if (prevGuard != NULL) *prevGuard = true;
                return;
            }
            m_destroyGuard = prevGuard;
        }
    }
}

DUInt16 DAsyncTcpServer::GetLocalPort() const
{
    return GetLocalAddr().Port();
}

DSockAddr DAsyncTcpServer::GetLocalAddr() const
{
    DSockAddr a;
    if (m_fd < 0) return a;
    if (!DNetAPI::GetLocalAddr((DSocket)m_fd, &a)) return DSockAddr();
    return a;
}

DVoid DAsyncTcpServer::_OnIOEvent(DInt32 fd, DUInt32 events, DVoid* ud)
{
    if (ud == NULL) return;
    DAsyncTcpServer* self = (DAsyncTcpServer*)ud;
    (void)events;

    DBool destroyed = false;
    DBool* prevGuard = self->m_destroyGuard;
    self->m_destroyGuard = &destroyed;

    // accept loop — drain 所有 pending connection (CoAccept 模式一次只接 1 个)
    while (self->m_fd >= 0)
    {
        DBool wasCoAccept = self->m_inCoAccept;
        DSocket cfd = DNetAPI::Accept((DSocket)fd, nullptr);
        if (cfd == DBadSocket)
        {
            DInt32 err = DSOCK_LAST_ERR();
            if (err == DSOCK_EAGAIN || err == DSOCK_EWOULDBLOCK) break;
            if (err == DSOCK_EINTR) continue;
            break;  // 其它错误就放弃这轮
        }
        if (self->m_acceptCb == NULL)
        {
            // 没人接 (Listen 传的 NULL, 眼下也没有 CoAccept 在等): 当场关掉, 对端马上读到 EOF。
            // 台账 §2.31: 以前照样包成 DAsyncTcpConn 然后没人管 —— 对象与 socket 都漏, 对端一直挂着。
            DSOCK_CLOSE(cfd);
            continue;
        }
        // 包成 DAsyncTcpConn 给 cb (DSocket→DInt32 收窄同 Connect, 句柄值 32 位内)
        DAsyncTcpConn* conn = ::new (DNewNothrow) DAsyncTcpConn(self->m_loop);
        if (conn == NULL)
        {
            DSOCK_CLOSE(cfd);
            continue;
        }
        if ((DInt32)(DSizeT)cfd < 0)
        {
            DSOCK_CLOSE(cfd);
            delete conn;
            continue;
        }
        if (!conn->_AttachFd((DInt32)(DSizeT)cfd))
        {
            delete conn;
            continue;
        }
        self->m_acceptCb(conn, self->m_acceptUd);
        if (destroyed)
        {
            if (prevGuard != NULL) *prevGuard = true;
            return;
        }
        if (wasCoAccept) break;
    }

    if (destroyed)
    {
        if (prevGuard != NULL) *prevGuard = true;
        return;
    }
    self->m_destroyGuard = prevGuard;
}


// ============================================================================
// 协程化接口
//
// 模型: 协程内调 CoXxx → 注册"唤醒该协程的 callback" + Yield → IO event 触发
// callback → 在 callback 里 Resume 协程, 协程从 Yield 处继续.
//
// 关键: 协程内一次只能等一种事件 — 在 CoRead 里既不能跟 CoWrite 并发 (单
// connection 单协程模式). 上层并发要么开多个协程, 要么用 callback API.
// ============================================================================

namespace
{
// 共享 wakeup state: 协程 + 结果存放点.
struct CoWaitCtx
{
    DCoroutine* coro;
    // CoRead/CoConnect 结果通过外面变量回传.
};

// accept wakeup: 拿到新 conn.
struct AcceptWakeCtx
{
    DCoroutine* coro;
    DAsyncTcpConn* result;
    DBool got;
};

// 通用 wakeup: 把 coro 标记 "可继续". 由 EventLoop fd cb 调.
// 注意 cb 内 Resume 是合法的 (我们在 EventLoop tick 上下文里, 跟 coro
// tick 一样位于 loop 线程, swapcontext 内的栈切换没线程问题).
DVoid _ResumeCoro(DCoroutine* coro)
{
    if (coro != NULL && !coro->IsDone())
    {
        coro->Resume();
    }
}
}  // namespace


// ----- DAsyncTcpConn::CoConnect -----
namespace
{
// Phase 194: 加 fired CAS + waiter ptr 支持 cancel preempt.
struct CoConnectState
{
    DCoroutine* coro;
    DBool ok;
    DBool done;
    DBool timeout_fired;
    DBool inConnect;     // 还在 Connect / ConnectUnix 里: 这时来的回调是同步的, 见 _CoConnectCb
    DCoIOWaiter waiter;  // 给 cancel listener 用
};
DVoid _CoConnectCb(DAsyncTcpConn* conn, DBool ok, DVoid* ud)
{
    (void)conn;
    CoConnectState* s = (CoConnectState*)ud;
    // Phase 194: 抢 fired CAS — 输给 cancel listener 时不动 state.
    if (!DCoIOWaiterClaim(&s->waiter)) return;
    if (s->done) return;
    s->ok = ok;
    s->done = true;
    // Connect / ConnectUnix 还没返回就回调了 —— 地址非法或被 SetIPResolve 滤掉、本地绑定失败、
    // connect() 立即失败 (本机没 v6 路由时连 v6 地址 = 立即 ENETUNREACH; 断网没有默认路由时连外网
    // v4 同理)、立即连上: 这时协程就是当前正在跑的这个, 不能 Resume. Resume 正在跑的协程 = 切到它
    // 上次 Yield 的点, 没 Yield 过就是入口 —— POSIX 上协程从头重跑、再撞同一处, 死循环 (CPU 100%,
    // 永不返回). 只记结果, 由发起方看 done 直接返回.
    if (s->inConnect) return;
    _ResumeCoro(s->coro);
}
DVoid _CoConnectTimeoutCb(DVoid* ud)
{
    CoConnectState* s = (CoConnectState*)ud;
    if (!DCoIOWaiterClaim(&s->waiter)) return;
    if (s->done) return;
    s->timeout_fired = true;
    s->ok = false;
    s->done = true;
    _ResumeCoro(s->coro);
}
}  // namespace

DBool DAsyncTcpConn::CoConnect(const char* host_ip, DUInt16 port, DUInt32 timeoutMs)
{
    DSockAddr addr = DSockAddr::Parse(host_ip, port);
    if (!addr.IsValid())
    {
        m_connFailCode = 7;
        return false;
    }
    return CoConnect(addr, timeoutMs);
}

DBool DAsyncTcpConn::CoConnect(const DSockAddr& addr, DUInt32 timeoutMs)
{
    DCoroutine* co = DCoroutine::Current();
    if (co == NULL) return false;
    if (co->IsCancelled()) return false;

    CoConnectState s;
    s.coro = co;
    s.ok = false;
    s.done = false;
    s.timeout_fired = false;
    m_connFailCode = 0;
    DCoIOWaiterInit(&s.waiter, co, DScheduler::Current(), m_loop);
    DCoIOCancelReservation cancel(&s.waiter);
    if (!cancel.IsReady())
    {
        m_connFailCode = 7;
        return false;
    }

    s.inConnect = true;
    DBool started = Connect(addr, _CoConnectCb, &s);
    s.inConnect = false;
    if (!started)
    {
        m_connectCb = NULL;
        m_connectUd = NULL;
        if (m_connFailCode == 0) m_connFailCode = 7;  // 无法发起连接 (45 = 本地绑定失败, 保留)
        return false;
    }
    if (s.done)
    {
        m_connectCb = NULL;
        m_connectUd = NULL;
        if (!s.ok) m_connFailCode = 7;
        return s.ok;
    }

    if (timeoutMs > 0 && m_loop != NULL)
    {
        s.waiter.timer_id = m_loop->AddTimer(timeoutMs, _CoConnectTimeoutCb, &s);
        if (s.waiter.timer_id == 0)
        {
            m_connectCb = NULL;
            m_connectUd = NULL;
            m_connFailCode = 7;
            Close();
            return false;
        }
    }

    // Phase 194: arm cancel listener — token.Cancel 时 preempt.
    DEventLoop* loop = m_loop;
    m_connectWaiter = &s.waiter;
    DCancelListenerNode listener;
    DBool listener_added = DCoIOWaiterArmCancel(&s.waiter, co, &listener);

    DCoroutine::Yield();

    DCoIOWaiterDisarmCancel(co, &listener, listener_added);
    if (s.waiter.timer_id != 0 && !s.timeout_fired && loop != NULL)
    {
        loop->CancelTimer(s.waiter.timer_id);
    }
    if (s.waiter.closed)
    {
        // Close() / ~DAsyncTcpConn() 已触发 — 不再碰 this (可能已析构)
        return false;
    }
    if (m_connectWaiter == &s.waiter) m_connectWaiter = NULL;
    if (s.timeout_fired || co->IsCancelled())
    {
        m_connectCb = NULL;
        m_connectUd = NULL;
        m_connFailCode = s.timeout_fired ? 28 : 7;  // 28=超时, 7=被取消/其它
        Close();
        return false;
    }
    m_connectCb = NULL;
    m_connectUd = NULL;
    if (!s.ok) m_connFailCode = 7;
    return s.ok;
}

// ----- DAsyncTcpConn::CoConnectHostname (Resolver + happy eyeballs 拼一行) -----
namespace
{
// RFC 8305 §4 的简化排序: 两族都有时, 首选族 (本机有 v6 路由 → v6, 否则 v4) 打头, 之后两族交错
// (v6a v4a v6b v4b ...); 只有一族时保持解析顺序 (系统已按 RFC 6724 排好).
DInt32 _InterleaveFamilies(const DSockAddr* in, DInt32 n, DSockAddr* out)
{
    DBool hasV4 = false, hasV6 = false;
    for (DInt32 i = 0; i < n; i++)
    {
        if (in[i].IsV4()) hasV4 = true;
        if (in[i].IsV6()) hasV6 = true;
    }
    if (!hasV4 || !hasV6)
    {
        for (DInt32 i = 0; i < n; i++)
            out[i] = in[i];
        return n;
    }
    DBool wantV6 = DNetAPI::HasIPv6Route();  // 首选族
    DInt32 cur6 = 0, cur4 = 0, m = 0;
    while (m < n)
    {
        DInt32* cur = wantV6 ? &cur6 : &cur4;
        DInt32 i = *cur;
        while (i < n && in[i].IsV6() != wantV6)
            i++;
        if (i < n)
        {
            out[m++] = in[i];
            *cur = i + 1;
        }
        else
        {
            // 该族用完 → 剩下全是另一族, 直接接上.
            DInt32* other = wantV6 ? &cur4 : &cur6;
            for (DInt32 k = *other; k < n; k++)
                if (in[k].IsV6() != wantV6) out[m++] = in[k];
            break;
        }
        wantV6 = !wantV6;
    }
    return m;
}
}  // namespace

DBool DAsyncTcpConn::CoConnectHostname(const char* host_or_ip, DUInt16 port, DUInt32 timeoutMs)
{
    if (host_or_ip == NULL) return false;
    DCoroutine* co = DCoroutine::Current();
    if (co == NULL) return false;
    if (co->IsCancelled()) return false;

    // 时间预算: timeoutMs > 0 时分一半给解析, 剩余给连接 (1ms 等奇数小超时不可整除截断成 0=无限等待);
    // timeoutMs = 0 (无限) 两段都 0.
    DUInt64 deadline = timeoutMs > 0 ? DBaseAPI::MonotonicMs() + (DUInt64)timeoutMs : 0ULL;
    DUInt32 resolveMs = timeoutMs == 0 ? 0 : (timeoutMs / 2 > 0 ? timeoutMs / 2 : 1u);

    // 解析耗时单独记一笔 (internal issue tracker): curl 的 time_namelookup 就是这一段。
    // 以前只有一个"建连耗时(含 DNS)", 分不出"慢在 DNS 还是慢在握手"。
    DUInt64 _rt0 = DBaseAPI::MonotonicMs();
    DAsyncResolver resolver(m_loop);
    DSockAddr addrs[DRESOLVE_MAX_ADDRS];
    DInt32 n = resolver.CoResolveAll(host_or_ip, addrs, DRESOLVE_MAX_ADDRS, m_ipResolve, resolveMs);
    DUInt64 nowAfterResolve = DBaseAPI::MonotonicMs();
    m_lastResolveMs = (DUInt32)(nowAfterResolve - _rt0);
    if (n <= 0)
    {
        m_connFailCode = 6;  // DNS 解析失败 (含: 被 -4/-6 过滤后一个不剩)
        return false;
    }
    DUInt32 connectMs = 0;
    if (deadline != 0ULL)
    {
        if (nowAfterResolve >= deadline)
        {
            m_lastErr = D_IOERR_TIMEDOUT;
            m_connFailCode = 28;
            return false;
        }
        DUInt64 rem = deadline - nowAfterResolve;
        connectMs = rem > 0xFFFFFFFFULL ? 0xFFFFFFFFu : (rem > 0 ? (DUInt32)rem : 1u);
    }
    for (DInt32 i = 0; i < n; i++)
        addrs[i].m_port = port;
    if (n == 1) return CoConnect(addrs[0], connectMs);  // 单地址退化成普通连接

    DSockAddr ordered[DRESOLVE_MAX_ADDRS];
    DInt32 m = _InterleaveFamilies(addrs, n, ordered);
    return CoConnectAddrs(ordered, m, connectMs);
}


// ----- DAsyncTcpConn::CoConnectAddrs — 简化版 happy eyeballs (RFC 8305, R3.3) -----
//
// 状态机全在 loop 线程跑 (定时器 / fd 回调 / 协程 resume 同线程):
//   _HEStartNext: 起下一个候选 (裸 nonblocking socket + connect, 注册 WRITE|READ 到 loop);
//                 还有候选就再挂 250 ms 的 stagger 定时器 (RFC 8305 §5 Connection Attempt Delay).
//   _HEOnIOEvent: 某个尝试可写/出错 → SO_ERROR 判成败; 败 → 关它并立刻起下一个; 成 → _HEWin.
//   _HEWin / _HEFinish: 关掉其余在途尝试, 抢 waiter (与总超时 / 取消三选一), 唤醒协程; 协程侧接管赢家 fd.
// 状态 (DHEState) 在协程栈上; 协程被唤醒后回调不得再碰它 —— 所有回调在 resume 之后立即 return.
namespace
{
const DUInt32 kHEAttemptDelayMs = 250;

struct DHEState;
struct DHEAttempt
{
    DHEState* st;
    DSockAddr addr;
    DInt32 fd;         // -1 = 未起 / 已关 / 已被接管
    DBool inflight;    // connect 进行中 (fd 有效)
    DBool registered;  // fd 已 AddFd
    DBool failed;
};
struct DHEState
{
    DCoroutine* coro;
    DEventLoop* loop;
    DAsyncTcpConn* conn;
    DHEAttempt att[DRESOLVE_MAX_ADDRS];
    DInt32 count;
    DInt32 nextIdx;   // 下一个要起的候选
    DInt32 inflight;  // 在途尝试数
    DInt32 winnerFd;  // -1 = 尚无
    DBool ok;
    DBool done;
    DBool yielded;  // 协程已让出 (回调才可 Resume)
    DBool timedOut;
    DBool bindFailed;  // 至少一个候选因 --interface 族不合 / bind 失败被跳过 (全败时报 45)
    DUInt64 staggerTimer;
    DCoIOWaiter waiter;  // timer_id = 总超时
};

DVoid _HECloseAttempt(DHEState* s, DHEAttempt* a)
{
    if (a->fd < 0) return;
    if (a->registered)
    {
        s->loop->DelFd(a->fd);
        a->registered = false;
    }
    DNetAPI::CloseSocket((DSocket)a->fd);
    a->fd = -1;
    if (a->inflight)
    {
        a->inflight = false;
        s->inflight--;
    }
}

DVoid _HEFinish(DHEState* s, DBool ok)
{
    if (s->done) return;
    s->done = true;
    s->ok = ok;
    if (s->staggerTimer != 0)
    {
        s->loop->CancelTimer(s->staggerTimer);
        s->staggerTimer = 0;
    }
    for (DInt32 i = 0; i < s->count; i++)
        _HECloseAttempt(s, &s->att[i]);
    if (!DCoIOWaiterClaim(&s->waiter))
    {
        // 总超时 / 取消已先抢到 waiter, 协程由它们唤醒并收尾; 赢家 fd 此处直接关.
        if (s->winnerFd >= 0)
        {
            DNetAPI::CloseSocket((DSocket)s->winnerFd);
            s->winnerFd = -1;
        }
        return;
    }
    if (s->yielded) _ResumeCoro(s->coro);  // 同步完成 (还没 Yield) 时协程自己看 s->done
}

DVoid _HEWin(DHEState* s, DHEAttempt* a)
{
    if (a->registered)
    {
        s->loop->DelFd(a->fd);
        a->registered = false;
    }
    a->inflight = false;
    s->inflight--;
    s->winnerFd = a->fd;  // 所有权移交给协程侧 (_AdoptFd)
    a->fd = -1;
    _HEFinish(s, true);
}

DVoid _HEOnIOEvent(DInt32 fd, DUInt32 events, DVoid* ud);
DVoid _HEStaggerCb(DVoid* ud);

// 起下一个候选. 立即失败的候选跳过继续; 起成 (在途) 或立即连上就返回. 候选用尽且无在途 → 全败.
DVoid _HEStartNext(DHEState* s)
{
    if (s->done || s->waiter.closed) return;
    if (s->staggerTimer != 0)
    {
        s->loop->CancelTimer(s->staggerTimer);
        s->staggerTimer = 0;
    }
    while (s->nextIdx < s->count)
    {
        DHEAttempt* a = &s->att[s->nextIdx++];
        DSocket sfd = DNetAPI::Socket(a->addr.IsV6(), DSOCK_TCP);
        if (sfd == DBadSocket || (DInt32)(DSizeT)sfd < 0)
        {
            if (sfd != DBadSocket) DNetAPI::CloseSocket(sfd);
            a->failed = true;
            continue;
        }
        DInt32 fd = (DInt32)(DSizeT)sfd;
        _SetNonblocking(fd);
        if (!s->conn->_BindLocal(fd, a->addr.IsV6()))
        {
            DNetAPI::CloseSocket((DSocket)fd);
            a->failed = true;
            s->bindFailed = true;
            continue;
        }
        a->fd = fd;
        a->inflight = true;
        s->inflight++;
        if (DNetAPI::Connect((DSocket)fd, a->addr))
        {
            _HEWin(s, a);  // 立即连上 (loopback 常见) — 之后不得再碰 s
            return;
        }
        if (DSOCK_LAST_ERR() != DSOCK_EINPROGRESS ||
            !s->loop->AddFd(fd, DIO_EVENT_WRITE | DIO_EVENT_READ, _HEOnIOEvent, a))
        {
            _HECloseAttempt(s, a);
            a->failed = true;
            continue;
        }
        a->registered = true;
        // 还有候选 → 250 ms 内没连上就并行起下一个.
        if (s->nextIdx < s->count)
        {
            s->staggerTimer = s->loop->AddTimer(kHEAttemptDelayMs, _HEStaggerCb, s);
            if (s->staggerTimer == 0) continue;  // 无法延时就立即尝试下一候选.
        }
        return;
    }
    if (s->inflight == 0) _HEFinish(s, false);  // 候选用尽, 没有在途的了: 全败
}

DVoid _HEStaggerCb(DVoid* ud)
{
    DHEState* s = (DHEState*)ud;
    s->staggerTimer = 0;
    if (s->done || s->waiter.closed) return;
    _HEStartNext(s);
}

DVoid _HEOnIOEvent(DInt32 fd, DUInt32 events, DVoid* ud)
{
    DHEAttempt* a = (DHEAttempt*)ud;
    DHEState* s = a->st;
    if (s->done || s->waiter.closed || !a->inflight || a->fd != fd) return;
    DInt32 err = DNetAPI::GetSocketError((DSocket)fd);
    // R3.11: happy eyeballs 每个候选失败都记一次, 全败时留下的就是最后一个的原因。
    if (err != 0 && s->conn != NULL && !s->waiter.closed) s->conn->_SetLastError(DIOErrFromNative(err));
    DBool failed = (err != 0) || ((events & (DIO_EVENT_ERROR | DIO_EVENT_HANGUP)) && !(events & DIO_EVENT_WRITE));
    if (!failed && !(events & DIO_EVENT_WRITE)) return;  // 只报可读 (不该发生): 等可写
    if (failed)
    {
        _HECloseAttempt(s, a);
        a->failed = true;
        _HEStartNext(s);  // 失败立刻起下一个候选 (RFC 8305 §5) — 之后不得再碰 s
        return;
    }
    _HEWin(s, a);
}

DVoid _HETimeoutCb(DVoid* ud)
{
    DHEState* s = (DHEState*)ud;
    if (!DCoIOWaiterClaim(&s->waiter)) return;
    if (s->done) return;
    s->timedOut = true;
    s->done = true;
    _ResumeCoro(s->coro);  // 协程侧关掉所有在途尝试
}
}  // namespace

DBool DAsyncTcpConn::CoConnectAddrs(const DSockAddr* addrs, DInt32 count, DUInt32 timeoutMs)
{
    DCoroutine* co = DCoroutine::Current();
    if (co == NULL || addrs == NULL || count <= 0 || m_loop == NULL || m_closed || m_fd >= 0) return false;
    if (co->IsCancelled()) return false;
    m_connFailCode = 0;

    DHEState s;
    s.coro = co;
    s.loop = m_loop;
    s.conn = this;
    s.count = 0;
    for (DInt32 i = 0; i < count && s.count < DRESOLVE_MAX_ADDRS; i++)
    {
        if (!_FamilyAllowed(m_ipResolve, addrs[i])) continue;  // -4 / -6 过滤
        DHEAttempt* a = &s.att[s.count++];
        a->st = &s;
        a->addr = addrs[i];
        a->fd = -1;
        a->inflight = false;
        a->registered = false;
        a->failed = false;
    }
    if (s.count == 0)
    {
        m_connFailCode = 7;
        return false;
    }
    if (s.count == 1) return CoConnect(s.att[0].addr, timeoutMs);  // 单地址退化成普通连接

    s.nextIdx = 0;
    s.inflight = 0;
    s.winnerFd = -1;
    s.ok = false;
    s.done = false;
    s.yielded = false;
    s.timedOut = false;
    s.bindFailed = false;
    s.staggerTimer = 0;
    DCoIOWaiterInit(&s.waiter, co, DScheduler::Current(), m_loop);
    DCoIOCancelReservation cancel(&s.waiter);
    if (!cancel.IsReady())
    {
        m_connFailCode = 7;
        return false;
    }

    if (timeoutMs > 0)
    {
        s.waiter.timer_id = m_loop->AddTimer(timeoutMs, _HETimeoutCb, &s);
        if (s.waiter.timer_id == 0)
        {
            m_connFailCode = 7;
            return false;
        }
    }
    DEventLoop* loop = m_loop;
    _HEStartNext(&s);  // 可能同步完成: 立即连上 / 候选全部立即失败
    if (!s.done)
    {
        m_connectWaiter = &s.waiter;
        DCancelListenerNode listener;
        DBool listener_added = DCoIOWaiterArmCancel(&s.waiter, co, &listener);
        s.yielded = true;
        DCoroutine::Yield();
        s.yielded = false;
        DCoIOWaiterDisarmCancel(co, &listener, listener_added);
    }
    if (s.waiter.timer_id != 0 && !s.timedOut && loop != NULL) loop->CancelTimer(s.waiter.timer_id);

    // 收尾 (超时 / 取消 / Close 路径还有在途尝试; 正常路径这里已空).
    s.done = true;
    if (s.staggerTimer != 0 && loop != NULL)
    {
        loop->CancelTimer(s.staggerTimer);
        s.staggerTimer = 0;
    }
    for (DInt32 i = 0; i < s.count; i++)
        _HECloseAttempt(&s, &s.att[i]);
    if (s.waiter.closed)
    {
        if (s.winnerFd >= 0) DNetAPI::CloseSocket((DSocket)s.winnerFd);
        // Close() / ~DAsyncTcpConn() 已触发 — 不再碰 this (可能已析构)
        return false;
    }
    if (m_connectWaiter == &s.waiter) m_connectWaiter = NULL;
    if (s.timedOut || co->IsCancelled())
    {
        if (s.winnerFd >= 0) DNetAPI::CloseSocket((DSocket)s.winnerFd);
        m_connFailCode = s.timedOut ? 28 : 7;
        return false;
    }
    if (!s.ok || s.winnerFd < 0)
    {
        m_connFailCode = s.bindFailed ? 45 : 7;
        return false;
    }
    if (!_AdoptFd(s.winnerFd))
    {
        m_connFailCode = 7;
        return false;
    }
    return true;
}


// ----- DAsyncTcpConn::CoConnectViaSocks5 (Phase 184) -----
//
// RFC 1928 (SOCKS5) + RFC 1929 (username/password auth) — 协程化阻塞 API.
// 调用方应当在协程上下文, 跑完后 conn 已透明转发到 target_host:target_port.
//
// Wire format:
//   stage 1 method neg:  client → 05 NMETHODS METHODS...   (NMETHODS=1 or 2)
//                        server → 05 METHOD                 (METHOD 0/2 or FF)
//   stage 2 (opt) auth:  client → 01 ULEN UNAME PLEN PASSWD
//                        server → 01 STATUS                 (STATUS=0 ok)
//   stage 3 CONNECT:     client → 05 01 00 ATYP DST.ADDR DST.PORT
//                        server → 05 REP 00 ATYP BND.ADDR BND.PORT
//                                                            (REP=0 ok)
//
// target_host 编码:
//   - 走 inet_pton 试 IPv4 (ATYP=01, 4 byte)
//   - 失败 → 试 DIPv6 (ATYP=04, 16 byte 网络字节序)
//   - 都失败 → 当 domain (ATYP=03, 1 byte len + N byte)
namespace
{
DBool _SocksRemainingMs(DUInt64 deadline, DUInt32 timeoutMs, DUInt32& outRemain)
{
    if (timeoutMs == 0)
    {
        outRemain = 0;
        return true;
    }
    DUInt64 now = DBaseAPI::MonotonicMs();
    if (now >= deadline)
    {
        outRemain = 0;
        return false;
    }
    DUInt64 diff = deadline - now;
    outRemain = (diff > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (DUInt32)diff;
    return true;
}
}  // namespace

DBool DAsyncTcpConn::CoConnectViaSocks5(const char* target_host, DUInt16 target_port, const char* proxy_host,
                                        DUInt16 proxy_port, const char* proxy_user, const char* proxy_pass,
                                        DUInt32 timeoutMs)
{
    if (target_host == NULL || proxy_host == NULL) return false;
    if (target_host[0] == 0 || proxy_host[0] == 0) return false;
    DSizeT thlen_full = DStdLib::strlen(target_host);
    if (thlen_full == 0 || thlen_full > 255) return false;
    DByte thlen = (DByte)thlen_full;
    // 只其中一个 user/pass 非空 → 配置不全, 拒.
    DBool use_auth = false;
    if (proxy_user != NULL && proxy_pass != NULL)
    {
        if (proxy_user[0] != 0 || proxy_pass[0] != 0) use_auth = true;
    }
    else if (proxy_user != NULL || proxy_pass != NULL)
    {
        return false;
    }

    const DUInt64 deadline = (timeoutMs > 0) ? (DBaseAPI::MonotonicMs() + (DUInt64)timeoutMs) : 0ULL;
    DUInt32 remMs = 0;

    // 1) TCP 连 proxy
    if (!_SocksRemainingMs(deadline, timeoutMs, remMs))
    {
        m_lastErr = D_IOERR_TIMEDOUT;
        m_connFailCode = 28;
        return false;
    }
    if (!CoConnectHostname(proxy_host, proxy_port, remMs)) return false;

    // 2) METHOD selection
    if (!_SocksRemainingMs(deadline, timeoutMs, remMs))
    {
        m_lastErr = D_IOERR_TIMEDOUT;
        m_connFailCode = 28;
        Close();
        return false;
    }
    DByte mreq[4];
    mreq[0] = 0x05;  // VER
    if (use_auth)
    {
        mreq[1] = 0x02;  // NMETHODS = 2
        mreq[2] = 0x00;  // no-auth
        mreq[3] = 0x02;  // username/password
        if (!_CoWriteTimed(mreq, 4, deadline, timeoutMs))
        {
            Close();
            return false;
        }
    }
    else
    {
        mreq[1] = 0x01;  // NMETHODS = 1
        mreq[2] = 0x00;  // no-auth
        if (!_CoWriteTimed(mreq, 3, deadline, timeoutMs))
        {
            Close();
            return false;
        }
    }
    DByte mrsp[2];
    DInt32 got = 0;
    while (got < 2)
    {
        if (!_SocksRemainingMs(deadline, timeoutMs, remMs))
        {
            m_lastErr = D_IOERR_TIMEDOUT;
            m_connFailCode = 28;
            Close();
            return false;
        }
        DInt32 n = CoRead(mrsp + got, 2 - got, remMs);
        if (n <= 0)
        {
            Close();
            return false;
        }
        got += n;
    }
    if (mrsp[0] != 0x05)
    {
        Close();
        return false;
    }
    DByte chosen = mrsp[1];
    if (chosen == 0xFF)
    {
        Close();
        return false;
    }  // NO_ACCEPTABLE_METHODS

    // 3) (opt) user/pass auth
    if (chosen == 0x02)
    {
        if (!use_auth)
        {
            Close();
            return false;
        }  // server picked auth we didn't offer
        DSizeT ul = DStdLib::strlen(proxy_user);
        DSizeT pl = DStdLib::strlen(proxy_pass);
        if (ul == 0 || ul > 255 || pl == 0 || pl > 255)
        {
            Close();
            return false;
        }
        if (!_SocksRemainingMs(deadline, timeoutMs, remMs))
        {
            m_lastErr = D_IOERR_TIMEDOUT;
            m_connFailCode = 28;
            Close();
            return false;
        }
        DByte areq[1 + 1 + 255 + 1 + 255];
        DInt32 ai = 0;
        areq[ai++] = 0x01;  // subnego VER (RFC 1929)
        areq[ai++] = (DByte)ul;
        for (DSizeT i = 0; i < ul; i++)
            areq[ai++] = (DByte)proxy_user[i];
        areq[ai++] = (DByte)pl;
        for (DSizeT i = 0; i < pl; i++)
            areq[ai++] = (DByte)proxy_pass[i];
        DBool authWrote = _CoWriteTimed(areq, ai, deadline, timeoutMs);
        DSecureZero(areq, sizeof(areq));
        if (!authWrote)
        {
            Close();
            return false;
        }
        DByte arsp[2];
        got = 0;
        while (got < 2)
        {
            if (!_SocksRemainingMs(deadline, timeoutMs, remMs))
            {
                m_lastErr = D_IOERR_TIMEDOUT;
                m_connFailCode = 28;
                Close();
                return false;
            }
            DInt32 n = CoRead(arsp + got, 2 - got, remMs);
            if (n <= 0)
            {
                Close();
                return false;
            }
            got += n;
        }
        if (arsp[0] != 0x01 || arsp[1] != 0x00)
        {
            Close();
            return false;
        }
    }
    else if (chosen != 0x00)
    {
        Close();
        return false;  // 我们只支持 no-auth / user-pass
    }

    // 4) CONNECT
    //    target_host 优先级: IPv4 dotted-quad → IPv6 (RFC 4291) → domainname.
    DByte addr_v4[4];
    DByte addr_v6[16];
    DBool is_v4 = false;
    DBool is_v6 = false;
    {
        // 简易 IPv4 parse: a.b.c.d, 各段 0..255.
        DInt32 vals[4];
        DInt32 nv = 0;
        DInt32 cur = 0;
        DBool has_digit = false;
        DBool ok = true;
        for (DSizeT i = 0; i <= thlen_full; i++)
        {
            char c = target_host[i];
            if (c >= '0' && c <= '9')
            {
                cur = cur * 10 + (c - '0');
                if (cur > 255)
                {
                    ok = false;
                    break;
                }
                has_digit = true;
            }
            else if (c == '.' || c == 0)
            {
                if (!has_digit || nv >= 4)
                {
                    ok = false;
                    break;
                }
                vals[nv++] = cur;
                cur = 0;
                has_digit = false;
                if (c == 0) break;
            }
            else
            {
                ok = false;
                break;
            }
        }
        if (ok && nv == 4)
        {
            is_v4 = true;
            for (DInt32 k = 0; k < 4; k++)
                addr_v4[k] = (DByte)vals[k];
        }
    }
    // IPv6 走 Base 的 DSockAddr::Parse (RFC 4291 完整 + 压缩). 失败 → 当 domain.
    if (!is_v4)
    {
        DSockAddr v6a = DSockAddr::Parse(target_host, 0);
        if (v6a.IsV6())
        {
            is_v6 = true;
            DStdLib::memcpy(addr_v6, v6a.V6(), 16);
        }
    }
    if (!_SocksRemainingMs(deadline, timeoutMs, remMs))
    {
        m_lastErr = D_IOERR_TIMEDOUT;
        m_connFailCode = 28;
        Close();
        return false;
    }
    DByte creq[1 + 1 + 1 + 1 + 1 + 255 + 2];
    DInt32 ci = 0;
    creq[ci++] = 0x05;  // VER
    creq[ci++] = 0x01;  // CMD = CONNECT
    creq[ci++] = 0x00;  // RSV
    if (is_v4)
    {
        creq[ci++] = 0x01;  // ATYP = IPv4
        for (DInt32 k = 0; k < 4; k++)
            creq[ci++] = addr_v4[k];
    }
    else if (is_v6)
    {
        creq[ci++] = 0x04;  // ATYP = IPv6
        for (DInt32 k = 0; k < 16; k++)
            creq[ci++] = addr_v6[k];
    }
    else
    {
        creq[ci++] = 0x03;  // ATYP = DOMAINNAME
        creq[ci++] = thlen;
        for (DByte k = 0; k < thlen; k++)
            creq[ci++] = (DByte)target_host[k];
    }
    creq[ci++] = (DByte)((target_port >> 8) & 0xFF);
    creq[ci++] = (DByte)(target_port & 0xFF);
    if (!_CoWriteTimed(creq, ci, deadline, timeoutMs))
    {
        Close();
        return false;
    }

    // 5) parse CONNECT reply. 头 4 byte 固定 (VER REP RSV ATYP), 剩余 BND
    //    长度看 ATYP, 再 +2 byte port. 不关 BND 信息, 只校 REP=0.
    DByte crsp[4];
    got = 0;
    while (got < 4)
    {
        if (!_SocksRemainingMs(deadline, timeoutMs, remMs))
        {
            m_lastErr = D_IOERR_TIMEDOUT;
            m_connFailCode = 28;
            Close();
            return false;
        }
        DInt32 n = CoRead(crsp + got, 4 - got, remMs);
        if (n <= 0)
        {
            Close();
            return false;
        }
        got += n;
    }
    if (crsp[0] != 0x05 || crsp[1] != 0x00)
    {
        Close();
        return false;
    }
    DByte atyp = crsp[3];
    DInt32 addr_len;
    if (atyp == 0x01)
        addr_len = 4;
    else if (atyp == 0x04)
        addr_len = 16;
    else if (atyp == 0x03)
    {
        DByte alb[1];
        got = 0;
        while (got < 1)
        {
            if (!_SocksRemainingMs(deadline, timeoutMs, remMs))
            {
                m_lastErr = D_IOERR_TIMEDOUT;
                m_connFailCode = 28;
                Close();
                return false;
            }
            DInt32 n = CoRead(alb + got, 1 - got, remMs);
            if (n <= 0)
            {
                Close();
                return false;
            }
            got += n;
        }
        addr_len = alb[0];
    }
    else
    {
        Close();
        return false;
    }
    // 丢 BND.ADDR + BND.PORT
    DInt32 remain = addr_len + 2;
    DByte sink[256];
    while (remain > 0)
    {
        if (!_SocksRemainingMs(deadline, timeoutMs, remMs))
        {
            m_lastErr = D_IOERR_TIMEDOUT;
            m_connFailCode = 28;
            Close();
            return false;
        }
        DInt32 want = remain > (DInt32)sizeof(sink) ? (DInt32)sizeof(sink) : remain;
        DInt32 n = CoRead(sink, want, remMs);
        if (n <= 0)
        {
            Close();
            return false;
        }
        remain -= n;
    }
    return true;
}


// ----- DAsyncTcpConn::CoRead -----
namespace
{
struct CoReadState
{
    DAsyncTcpConn* conn;
    DCoroutine* coro;
    DByte* buf;
    DInt32 maxSize;
    DInt32 result;
    DBool done;
    DBool timeout_fired;  // 只由 _CoReadTimeoutCb 置位 —— 不能拿 result == -2 代替, 见 CoRead 末尾
    DCoIOWaiter waiter;   // Phase 195: cancel preempt
};

// 把 (data, size) 装 user buf, 多余的塞进 conn 的 overflow stash.
// 把 overflow 操作放在 DAsyncTcpConn friend-style helper — 这里同文件,
// 直接访问 private 字段 (cb 是 conn 内部 helper).
}  // namespace

// 给 cb 用 — 调用方 conn 自己暴露 (Cpp-friendly, 不开 friend).
// 走 public 接口模型: CoRead 自己直接 take 数据 + stash 剩余.
// 改造: 不通过 cb 复制, 直接 take stash 中的 byte. cb 只负责 stash 数据.

namespace
{
DVoid _CoReadStashCb(DAsyncTcpConn* conn, const DByte* data, DInt32 size, DVoid* ud)
{
    CoReadState* s = (CoReadState*)ud;
    if (!DCoIOWaiterClaim(&s->waiter) || s->done)
    {
        // 超时 / 取消已抢占唤醒权, 但字节已从内核 socket buffer 读出 —— 塞回 overflow stash 防丢字节.
        if (conn != NULL && data != NULL && size > 0)
        {
            if (data == s->buf)
                conn->_PrependReadOverflow(data, size);
            else
                conn->_AppendReadOverflow(data, size);
        }
        return;
    }
    // P1 零拷贝直读: _OnIOEvent 已把数据 recv 进 s->buf (data 指向同一缓冲),
    // size 不超 maxSize — 无需再拷, 也无 stash 余量, 直接交付。
    if (data == s->buf)
    {
        s->result = size;
        s->done = true;
        _ResumeCoro(s->coro);
        return;
    }
    // 先填 user buf
    DInt32 cp = size > s->maxSize ? s->maxSize : size;
    if (cp > 0) DStdLib::memcpy(s->buf, data, cp);
    s->result = cp;
    // 多余 → stash (走 conn 内部 friend-like helper, 简化版直接 public).
    if (size > cp)
    {
        if (!conn->_AppendReadOverflow(data + cp, size - cp))
        {
            s->result = D_IOERR_NOMEM;
        }
    }
    s->done = true;
    _ResumeCoro(s->coro);
}
DVoid _CoReadCloseCb(DAsyncTcpConn* conn, DVoid* ud)
{
    CoReadState* s = (CoReadState*)ud;
    s->waiter.closed = true;
    if (!DCoIOWaiterClaim(&s->waiter)) return;
    if (s->done) return;
    // R3.11: 连接是"干净地被对端关掉"还是"出错死掉", 结果不该一样。
    // _OnIOEvent 在判死之前会把原因存进 conn->m_lastErr, 有值就报那个码。
    DInt32 why = (conn != NULL) ? conn->GetLastError() : 0;
    s->result = (why < 0) ? why : 0;  // 0 = 真的收到 FIN
    s->done = true;
    _ResumeCoro(s->coro);
}
}  // namespace

namespace
{
DVoid _CoReadTimeoutCb(DVoid* ud)
{
    CoReadState* s = (CoReadState*)ud;
    if (!DCoIOWaiterClaim(&s->waiter)) return;
    if (s->done) return;
    s->result = -2;  // 约定: -2 表 timeout
    s->timeout_fired = true;
    s->done = true;
    _ResumeCoro(s->coro);
}
}  // namespace

DInt32 DAsyncTcpConn::CoRead(DByte* buf, DInt32 maxSize, DUInt32 timeoutMs)
{
    DCoroutine* co = DCoroutine::Current();
    if (co == NULL || buf == NULL || maxSize <= 0) return D_IOERR_INVAL;
    if (co->IsCancelled()) return D_IOERR_CANCELED;

    // 先查 overflow stash — 有数据直接返不 yield. 注意: 必须在 m_closed 判定
    // 之前 — 对端 FIN 后 _OnIOEvent 可能已 recv 走 socket buffer 里的字节塞进
    // stash 再触发 Close(m_closed=true), 此时 stash 里仍有未交付的有效数据,
    // 不能因 m_closed 提前 -1 丢掉 (慢消费 backpressure 下 1 byte 都不能丢).
    if (m_readOverflowSize > m_readOverflowHead)
    {
        DInt32 avail = m_readOverflowSize - m_readOverflowHead;
        DInt32 cp = avail > maxSize ? maxSize : avail;
        DStdLib::memcpy(buf, m_readOverflow + m_readOverflowHead, cp);
        m_readOverflowHead += cp;
        // 全部交付完 — 复位 head/size, 后续 append 从头开始 (省 compact).
        if (m_readOverflowHead >= m_readOverflowSize)
        {
            m_readOverflowHead = 0;
            m_readOverflowSize = 0;
        }
        _CheckReadBackpressureAfterDrain();
        return cp;
    }

    if (m_readClosed) return (m_lastErr < 0) ? m_lastErr : 0;
    if (m_fd < 0 || m_closed) return (m_lastErr < 0) ? m_lastErr : -1;
    // 若先前因 overflow 高水位自动暂停了 READ, 此时 overflow 已排空, 须恢复 READ 监听后再 Yield.
    _CheckReadBackpressureAfterDrain();

    CoReadState s;
    s.conn = this;
    s.coro = co;
    s.buf = buf;
    s.maxSize = maxSize;
    s.result = -1;
    s.done = false;
    s.timeout_fired = false;
    DCoIOWaiterInit(&s.waiter, co, DScheduler::Current(), m_loop);

    DTcpReadCallback prevR = m_readCb;
    DCoIOCancelReservation cancel(&s.waiter);
    if (!cancel.IsReady())
    {
        m_lastErr = D_IOERR_NOMEM;
        return D_IOERR_NOMEM;
    }
    DVoid* prevRu = m_readUd;
    DTcpCloseCallback prevC = m_closeCb;
    DVoid* prevCu = m_closeUd;
    if (timeoutMs > 0 && m_loop != NULL)
    {
        s.waiter.timer_id = m_loop->AddTimer(timeoutMs, _CoReadTimeoutCb, &s);
        if (s.waiter.timer_id == 0)
        {
            m_lastErr = D_IOERR_NOMEM;
            return D_IOERR_NOMEM;
        }
    }
    SetReadCallback(_CoReadStashCb, &s);
    SetCloseCallback(_CoReadCloseCb, &s);

    // Phase 195: arm cancel listener.
    DCancelListenerNode listener;
    DBool listener_added = DCoIOWaiterArmCancel(&s.waiter, co, &listener);

    // P1 零拷贝直读: 登记本次 CoRead 的目标缓冲, 让 _OnIOEvent 可读时直接 recv
    // 进 buf (而非先收进 drain 栈缓冲再拷过来)。_OnIOEvent 消费后会置回 NULL。
    DEventLoop* loop = m_loop;
    m_directReadBuf = buf;
    m_directReadCap = maxSize;

    DCoroutine::Yield();

    DCoIOWaiterDisarmCancel(co, &listener, listener_added);
    // 只有自己的定时器没触发才取消。判据必须是 timeout_fired, 不能是 result != -2:
    // D_IOERR_TIMEDOUT 为兼容老 CoRead 的"-2 = 超时"特意取了同值, 连接因 ETIMEDOUT 死掉时
    // _CoReadCloseCb 也会把 result 置成 -2 —— 那时定时器还挂着, 不取消就泄漏, 到点往已经
    // 出栈的 &s 上写 (台账 §8.3)。
    if (s.waiter.timer_id != 0 && !s.timeout_fired && loop != NULL)
    {
        loop->CancelTimer(s.waiter.timer_id);
    }

    if (!s.waiter.closed)
    {
        m_directReadBuf = NULL;
        m_directReadCap = 0;
        SetReadCallback(prevR, prevRu);
        SetCloseCallback(prevC, prevCu);
    }
    if (co->IsCancelled()) return D_IOERR_CANCELED;
    return s.result;
}

// public-ish helper, 给 CoRead 内部 cb 用. 不在 .h 暴露 — cb 跟方法都在
// 本 .cpp, 文件 scope 限制足够.
DBool DAsyncTcpConn::_AppendReadOverflow(const DByte* data, DInt32 size)
{
    if (data == NULL || size <= 0) return true;
    // 头部已交付字节先压实到 front, 复位 head — 容量按 live 区间 [head,size) 算,
    // 否则反复 append 会因已消费前缀虚占容量而过早扩容.
    if (m_readOverflowHead > 0)
    {
        DInt32 live = m_readOverflowSize - m_readOverflowHead;
        if (live > 0)
        {
            DStdLib::memmove(m_readOverflow, m_readOverflow + m_readOverflowHead, live);
        }
        m_readOverflowSize = live;
        m_readOverflowHead = 0;
    }
    if (size > D_INT_MAX - m_readOverflowSize)
    {
        m_lastErr = D_IOERR_NOMEM;
        return false;
    }
    DInt32 needed = m_readOverflowSize + size;
    if (needed > m_readOverflowCap)
    {
        DInt32 newCap = m_readOverflowCap == 0 ? 4096 : m_readOverflowCap;
        while (newCap < needed)
        {
            if (newCap > D_INT_MAX / 2)
            {
                newCap = needed;
                break;
            }
            newCap *= 2;
        }
        DByte* nb = (DByte*)DALLOC(newCap);
        if (nb == NULL)
        {
            m_lastErr = D_IOERR_NOMEM;
            return false;
        }
        if (m_readOverflowSize > 0)
        {
            DStdLib::memcpy(nb, m_readOverflow, m_readOverflowSize);
        }
        if (m_readOverflow != NULL) DFREE(m_readOverflow);
        m_readOverflow = nb;
        m_readOverflowCap = newCap;
    }
    DStdLib::memcpy(m_readOverflow + m_readOverflowSize, data, size);
    m_readOverflowSize += size;
    _CheckReadBackpressureAfterAppend();
    return true;
}

DBool DAsyncTcpConn::_PrependReadOverflow(const DByte* data, DInt32 size)
{
    if (data == NULL || size <= 0) return true;
    DInt32 live = m_readOverflowSize - m_readOverflowHead;
    if (live < 0) live = 0;
    if (size > D_INT_MAX - live)
    {
        m_lastErr = D_IOERR_NOMEM;
        return false;
    }
    DInt32 needed = live + size;
    if (needed > m_readOverflowCap)
    {
        DInt32 newCap = m_readOverflowCap == 0 ? 4096 : m_readOverflowCap;
        while (newCap < needed)
        {
            if (newCap > D_INT_MAX / 2)
            {
                newCap = needed;
                break;
            }
            newCap *= 2;
        }
        DByte* nb = (DByte*)DALLOC(newCap);
        if (nb == NULL)
        {
            m_lastErr = D_IOERR_NOMEM;
            return false;
        }
        DStdLib::memcpy(nb, data, size);
        if (live > 0)
        {
            DStdLib::memcpy(nb + size, m_readOverflow + m_readOverflowHead, live);
        }
        if (m_readOverflow != NULL) DFREE(m_readOverflow);
        m_readOverflow = nb;
        m_readOverflowCap = newCap;
        m_readOverflowHead = 0;
        m_readOverflowSize = needed;
        _CheckReadBackpressureAfterAppend();
        return true;
    }
    if (live > 0)
    {
        DStdLib::memmove(m_readOverflow + size, m_readOverflow + m_readOverflowHead, live);
    }
    DStdLib::memcpy(m_readOverflow, data, size);
    m_readOverflowHead = 0;
    m_readOverflowSize = needed;
    _CheckReadBackpressureAfterAppend();
    return true;
}


// ----- DAsyncTcpConn::CoWrite -----
DInt32 DAsyncTcpConn::CoWrite(const DByte* data, DInt32 size)
{
    DCoroutine* co = DCoroutine::Current();
    if (co == NULL || data == NULL || size <= 0) return D_IOERR_INVAL;
    if (co->IsCancelled()) return D_IOERR_CANCELED;
    if (m_fd < 0 || m_closed) return (m_lastErr < 0) ? m_lastErr : D_IOERR_NOTCONN;

    DCoIOWaiter waiter;
    DCoIOWaiterInit(&waiter, co, DScheduler::Current(), m_loop);
    DCoIOCancelReservation cancel(&waiter);
    if (!cancel.IsReady()) return D_IOERR_NOMEM;

    // Write 入队 (+ 同步发尽量多). 返回 size 表全入队.
    DInt32 rc = Write(data, size);
    // R3.11: 之前一律 -1。Write 失败时 m_lastErr 已由底层记下 (连接就没建起来 /
    // 对端已断), 有就报那个 —— 调用方要的是"为什么", 不是"失败了"。
    if (rc < 0) return (m_lastErr < 0) ? m_lastErr : DIOErrFromLast();

    // 还有 pending — 协程 yield 等 EPOLLOUT flush 完才 Resume.
    if (m_pendingTail > m_pendingHead)
    {
        m_writeWaiter = &waiter;
        DCancelListenerNode listener;
        DBool listener_added = DCoIOWaiterArmCancel(&waiter, co, &listener);

        DCoroutine::Yield();

        DCoIOWaiterDisarmCancel(co, &listener, listener_added);
        if (!waiter.closed)
        {
            if (m_writeWaiter == &waiter) m_writeWaiter = NULL;
        }
        if (co->IsCancelled()) return D_IOERR_CANCELED;
        if (waiter.closed) return waiter.close_err;
        // 醒来检查 closed.
        if (m_closed) return (m_lastErr < 0) ? m_lastErr : D_IOERR_NOTCONN;  // R3.11
    }
    return rc;
}

namespace
{
struct CoSendFileWaitState
{
    DCoroutine* coro;
    DCoIOWaiter waiter;
    DBool timeout_fired;
};

DVoid _CoSendFileTimeoutCb(DVoid* ud)
{
    CoSendFileWaitState* s = (CoSendFileWaitState*)ud;
    if (!DCoIOWaiterClaim(&s->waiter)) return;
    s->timeout_fired = true;
    _ResumeCoro(s->coro);
}
}  // namespace

DBool DAsyncTcpConn::_CoWriteTimed(const DByte* data, DInt32 size, DUInt64 deadline, DUInt32 timeoutMs)
{
    DCoroutine* co = DCoroutine::Current();
    if (co == NULL || data == NULL || size <= 0) return false;
    if (co->IsCancelled())
    {
        m_lastErr = D_IOERR_CANCELED;
        return false;
    }
    if (m_fd < 0 || m_closed) return false;

    DUInt32 remMs = 0;
    if (!_SocksRemainingMs(deadline, timeoutMs, remMs))
    {
        m_lastErr = D_IOERR_TIMEDOUT;
        m_connFailCode = 28;
        return false;
    }

    CoSendFileWaitState ws;
    ws.coro = co;
    ws.timeout_fired = false;
    DCoIOWaiterInit(&ws.waiter, co, DScheduler::Current(), m_loop);
    DCoIOCancelReservation cancel(&ws.waiter);
    if (!cancel.IsReady())
    {
        m_lastErr = D_IOERR_NOMEM;
        return false;
    }

    DInt32 rc = Write(data, size);
    if (rc != size)
    {
        if (m_lastErr >= 0) m_lastErr = DIOErrFromLast();
        return false;
    }

    if (m_pendingTail > m_pendingHead)
    {
        if (!_SocksRemainingMs(deadline, timeoutMs, remMs))
        {
            m_lastErr = D_IOERR_TIMEDOUT;
            m_connFailCode = 28;
            return false;
        }
        if (timeoutMs > 0 && m_loop != NULL)
        {
            ws.waiter.timer_id = m_loop->AddTimer(remMs > 0 ? remMs : 1, _CoSendFileTimeoutCb, &ws);
            if (ws.waiter.timer_id == 0)
            {
                m_lastErr = D_IOERR_NOMEM;
                return false;
            }
        }
        DEventLoop* loop = m_loop;
        m_writeWaiter = &ws.waiter;
        DCancelListenerNode listener;
        DBool listener_added = DCoIOWaiterArmCancel(&ws.waiter, co, &listener);

        DCoroutine::Yield();

        DCoIOWaiterDisarmCancel(co, &listener, listener_added);
        if (ws.waiter.timer_id != 0 && !ws.timeout_fired && loop != NULL)
        {
            loop->CancelTimer(ws.waiter.timer_id);
        }
        if (ws.waiter.closed)
        {
            return false;
        }
        if (m_writeWaiter == &ws.waiter) m_writeWaiter = NULL;
        if (ws.timeout_fired)
        {
            m_lastErr = D_IOERR_TIMEDOUT;
            m_connFailCode = 28;
            return false;
        }
        if (co->IsCancelled())
        {
            m_lastErr = D_IOERR_CANCELED;
            return false;
        }
        if (m_closed)
        {
            if (m_lastErr >= 0) m_lastErr = D_IOERR_NOTCONN;
            return false;
        }
    }
    return true;
}

DBool DAsyncTcpConn::CoSendFile(const char* filePath, DUInt64 offset, DUInt64 length, DUInt64* outSent,
                                DUInt32 timeoutMs)
{
    if (outSent != NULL) *outSent = 0;
    DCoroutine* co = DCoroutine::Current();
    if (co == NULL || filePath == NULL || filePath[0] == 0)
    {
        m_lastErr = D_IOERR_INVAL;
        return false;
    }
    if (co->IsCancelled())
    {
        m_lastErr = D_IOERR_CANCELED;
        return false;
    }
    if (m_fd < 0 || m_closed)
    {
        if (m_lastErr >= 0) m_lastErr = D_IOERR_NOTCONN;
        return false;
    }

    DAsyncFile af(m_loop);
    if (!af.CoOpen(filePath, DFILE_RDONLY))
    {
        m_lastErr = co->IsCancelled() ? D_IOERR_CANCELED : D_IOERR_INVAL;
        return false;
    }
    DInt64 fsize = af.Size();
    if (fsize < 0 || offset > (DUInt64)fsize)
    {
        af.Close();
        m_lastErr = D_IOERR_INVAL;
        return false;
    }
    DUInt64 avail = (DUInt64)fsize - offset;
    DUInt64 totalToSend = (length == 0) ? avail : length;
    if (totalToSend > avail)
    {
        af.Close();
        m_lastErr = D_IOERR_INVAL;
        return false;
    }
    if (totalToSend == 0)
    {
        if (!af.CoClose() && af.IsOpen()) af.Close();
        return true;
    }

    const DUInt32 kChunkBytes = 65536u;
    DByte* chunk = (DByte*)DALLOC(kChunkBytes);
    if (chunk == NULL)
    {
        af.Close();
        m_lastErr = D_IOERR_NOMEM;
        return false;
    }

    const DUInt64 deadline = (timeoutMs > 0) ? (DBaseAPI::MonotonicMs() + (DUInt64)timeoutMs) : 0ULL;
    DUInt64 sentTotal = 0;
    DBool ok = true;

    while (sentTotal < totalToSend)
    {
        if (co->IsCancelled())
        {
            m_lastErr = D_IOERR_CANCELED;
            ok = false;
            break;
        }
        if (m_fd < 0 || m_closed)
        {
            if (m_lastErr >= 0) m_lastErr = D_IOERR_NOTCONN;
            ok = false;
            break;
        }
        {
            DUInt32 remMs = 0;
            if (!_SocksRemainingMs(deadline, timeoutMs, remMs))
            {
                m_lastErr = D_IOERR_TIMEDOUT;
                ok = false;
                break;
            }
        }

        DUInt64 remBytes = totalToSend - sentTotal;
        DInt32 toRead = (remBytes > (DUInt64)kChunkBytes) ? (DInt32)kChunkBytes : (DInt32)remBytes;
        // 异步 offload 到 DAsyncFile worker 池预读分片, 绝不阻塞 DEventLoop 线程.
        DInt32 nRead = af.CoRead(chunk, toRead, (DInt64)(offset + sentTotal));
        if (nRead <= 0)
        {
            m_lastErr = (nRead < 0) ? nRead : D_IOERR_INVAL;
            ok = false;
            break;
        }
        if (co->IsCancelled())
        {
            m_lastErr = D_IOERR_CANCELED;
            ok = false;
            break;
        }
        if (m_fd < 0 || m_closed)
        {
            if (m_lastErr >= 0) m_lastErr = D_IOERR_NOTCONN;
            ok = false;
            break;
        }

        CoSendFileWaitState ws;
        ws.coro = co;
        ws.timeout_fired = false;
        DCoIOWaiterInit(&ws.waiter, co, DScheduler::Current(), m_loop);
        DCoIOCancelReservation cancel(&ws.waiter);
        if (!cancel.IsReady())
        {
            m_lastErr = D_IOERR_NOMEM;
            ok = false;
            break;
        }

        DInt32 rc = Write(chunk, nRead);
        if (rc < 0)
        {
            if (m_lastErr >= 0) m_lastErr = DIOErrFromLast();
            ok = false;
            break;
        }

        if (m_pendingTail > m_pendingHead)
        {
            DUInt32 remMs = 0;
            if (!_SocksRemainingMs(deadline, timeoutMs, remMs))
            {
                m_lastErr = D_IOERR_TIMEDOUT;
                ok = false;
                break;
            }
            if (timeoutMs > 0 && m_loop != NULL)
            {
                ws.waiter.timer_id = m_loop->AddTimer(remMs > 0 ? remMs : 1, _CoSendFileTimeoutCb, &ws);
                if (ws.waiter.timer_id == 0)
                {
                    m_lastErr = D_IOERR_NOMEM;
                    ok = false;
                    break;
                }
            }
            DEventLoop* loop = m_loop;
            m_writeWaiter = &ws.waiter;
            DCancelListenerNode listener;
            DBool listener_added = DCoIOWaiterArmCancel(&ws.waiter, co, &listener);

            DCoroutine::Yield();

            DCoIOWaiterDisarmCancel(co, &listener, listener_added);
            if (ws.waiter.timer_id != 0 && !ws.timeout_fired && loop != NULL)
            {
                loop->CancelTimer(ws.waiter.timer_id);
            }
            if (ws.waiter.closed)
            {
                ok = false;
                break;
            }
            if (m_writeWaiter == &ws.waiter) m_writeWaiter = NULL;
            if (ws.timeout_fired)
            {
                m_lastErr = D_IOERR_TIMEDOUT;
                ok = false;
                break;
            }
            if (co->IsCancelled())
            {
                m_lastErr = D_IOERR_CANCELED;
                ok = false;
                break;
            }
            if (m_closed)
            {
                if (m_lastErr >= 0) m_lastErr = D_IOERR_NOTCONN;
                ok = false;
                break;
            }
        }

        sentTotal += (DUInt64)rc;
        if (outSent != NULL) *outSent = sentTotal;
    }

    DFREE(chunk);
    if (af.IsOpen())
    {
        if (!co->IsCancelled()) af.CoClose();
        if (af.IsOpen()) af.Close();
    }
    return ok && (sentTotal == totalToSend);
}


// ----- DAsyncTcpServer::CoAccept -----
namespace
{
struct CoAcceptState
{
    DCoroutine* coro;
    DAsyncTcpConn* result;
    DBool done;
    DBool timeout_fired;
    DCoIOWaiter waiter;  // Phase 197: cancel preempt
};
DVoid _CoAcceptCb(DAsyncTcpConn* conn, DVoid* ud)
{
    CoAcceptState* s = (CoAcceptState*)ud;
    if (!DCoIOWaiterClaim(&s->waiter))
    {
        delete conn;
        return;
    }
    if (s->done)
    {
        delete conn;
        return;
    }
    s->result = conn;
    s->done = true;
    _ResumeCoro(s->coro);
}
DVoid _CoAcceptTimeoutCb(DVoid* ud)
{
    CoAcceptState* s = (CoAcceptState*)ud;
    if (!DCoIOWaiterClaim(&s->waiter)) return;
    if (s->done) return;
    s->result = NULL;
    s->timeout_fired = true;
    s->done = true;
    _ResumeCoro(s->coro);
}
}  // namespace

DAsyncTcpConn* DAsyncTcpServer::CoAccept(DUInt32 timeoutMs)
{
    DCoroutine* co = DCoroutine::Current();
    if (co == NULL) return NULL;
    if (co->IsCancelled()) return NULL;
    if (m_fd < 0) return NULL;

    DEventLoop* loop = m_loop;
    CoAcceptState s;
    s.coro = co;
    s.result = NULL;
    s.done = false;
    s.timeout_fired = false;
    DCoIOWaiterInit(&s.waiter, co, DScheduler::Current(), loop);

    DTcpAcceptCallback prev = m_acceptCb;
    DCoIOCancelReservation cancel(&s.waiter);
    if (!cancel.IsReady()) return NULL;
    DVoid* prevU = m_acceptUd;
    DBool prevInCo = m_inCoAccept;
    if (timeoutMs > 0 && loop != NULL)
    {
        s.waiter.timer_id = loop->AddTimer(timeoutMs, _CoAcceptTimeoutCb, &s);
        if (s.waiter.timer_id == 0) return NULL;
    }
    m_acceptCb = _CoAcceptCb;
    m_acceptUd = &s;
    m_inCoAccept = true;
    m_acceptWaiter = &s.waiter;

    // Phase 197: arm cancel listener.
    DCancelListenerNode listener;
    DBool listener_added = DCoIOWaiterArmCancel(&s.waiter, co, &listener);

    DCoroutine::Yield();

    DCoIOWaiterDisarmCancel(co, &listener, listener_added);
    if (s.waiter.timer_id != 0 && !s.timeout_fired && loop != NULL)
    {
        loop->CancelTimer(s.waiter.timer_id);
    }

    if (!s.waiter.closed)
    {
        if (m_acceptWaiter == &s.waiter) m_acceptWaiter = NULL;
        m_acceptCb = prev;
        m_acceptUd = prevU;
        m_inCoAccept = prevInCo;
    }
    if (co->IsCancelled() || s.waiter.closed)
    {
        if (s.result != NULL)
        {
            delete s.result;
            s.result = NULL;
        }
        return NULL;
    }
    return s.result;
}

// ----- DAsyncTcpConn::CoConnectViaSocks4 (Review R2.9) -----
//
// SOCKS4 (CD=1 CONNECT):  client → VN=4 CD=1 DSTPORT(2) DSTIP(4) USERID NUL
//                         server → VN=0 CD (0x5A granted / 0x5B..0x5D rejected) DSTPORT(2) DSTIP(4)
// SOCKS4a: DSTIP = 0.0.0.x (x != 0) + 在 USERID NUL 之后再跟 HOSTNAME NUL, 主机名由代理解析.
static DBool _ParseDottedQuad(const char* s, DByte out[4])
{
    DInt32 vals[4];
    DInt32 nv = 0, cur = 0;
    DBool hasDigit = false;
    for (DInt32 i = 0;; i++)
    {
        char c = s[i];
        if (c >= '0' && c <= '9')
        {
            cur = cur * 10 + (c - '0');
            if (cur > 255) return false;
            hasDigit = true;
        }
        else if (c == '.' || c == 0)
        {
            if (!hasDigit || nv >= 4) return false;
            vals[nv++] = cur;
            cur = 0;
            hasDigit = false;
            if (c == 0) break;
        }
        else
            return false;
    }
    if (nv != 4) return false;
    for (DInt32 k = 0; k < 4; k++)
        out[k] = (DByte)vals[k];
    return true;
}

DBool DAsyncTcpConn::CoConnectViaSocks4(const char* target_host, DUInt16 target_port, const char* proxy_host,
                                        DUInt16 proxy_port, const char* userid, DBool remoteResolve, DUInt32 timeoutMs)
{
    if (target_host == NULL || proxy_host == NULL || target_host[0] == 0 || proxy_host[0] == 0) return false;
    DSizeT hl = DStdLib::strlen(target_host);
    if (hl > 255) return false;
    DSizeT ul = (userid != NULL) ? DStdLib::strlen(userid) : 0;
    if (ul > 255) return false;
    const DUInt64 deadline = (timeoutMs > 0) ? (DBaseAPI::MonotonicMs() + (DUInt64)timeoutMs) : 0ULL;
    DUInt32 remMs = 0;

    DByte ip[4];
    DBool literal = _ParseDottedQuad(target_host, ip);
    if (!literal && !remoteResolve)
    {
        if (m_loop == NULL) return false;
        if (!_SocksRemainingMs(deadline, timeoutMs, remMs))
        {
            m_lastErr = D_IOERR_TIMEDOUT;
            m_connFailCode = 28;
            return false;
        }
        DAsyncResolver resolver(m_loop);
        DSockAddr addrs[DRESOLVE_MAX_ADDRS];
        DInt32 nr = resolver.CoResolveAll(target_host, addrs, DRESOLVE_MAX_ADDRS, DIPRESOLVE_V4, remMs);
        if (nr <= 0 || !addrs[0].IsV4()) return false;
        for (DInt32 k = 0; k < 4; k++)
            ip[k] = addrs[0].m_addr[k];
        literal = true;
    }

    if (!_SocksRemainingMs(deadline, timeoutMs, remMs))
    {
        m_lastErr = D_IOERR_TIMEDOUT;
        m_connFailCode = 28;
        return false;
    }
    if (!CoConnectHostname(proxy_host, proxy_port, remMs)) return false;

    if (!_SocksRemainingMs(deadline, timeoutMs, remMs))
    {
        m_lastErr = D_IOERR_TIMEDOUT;
        m_connFailCode = 28;
        Close();
        return false;
    }
    DByte req[8 + 256 + 256];
    DInt32 n = 0;
    req[n++] = 0x04;  // VN
    req[n++] = 0x01;  // CD = CONNECT
    req[n++] = (DByte)((target_port >> 8) & 0xFF);
    req[n++] = (DByte)(target_port & 0xFF);
    if (literal)
    {
        for (DInt32 k = 0; k < 4; k++)
            req[n++] = ip[k];
    }
    else
    {
        req[n++] = 0;  // 4a: 0.0.0.1
        req[n++] = 0;
        req[n++] = 0;
        req[n++] = 1;
    }
    for (DSizeT i = 0; i < ul; i++)
        req[n++] = (DByte)userid[i];
    req[n++] = 0;
    if (!literal)
    {
        for (DSizeT i = 0; i < hl; i++)
            req[n++] = (DByte)target_host[i];
        req[n++] = 0;
    }
    if (!_CoWriteTimed(req, n, deadline, timeoutMs))
    {
        Close();
        return false;
    }
    DByte rsp[8];
    DInt32 got = 0;
    while (got < 8)
    {
        if (!_SocksRemainingMs(deadline, timeoutMs, remMs))
        {
            m_lastErr = D_IOERR_TIMEDOUT;
            m_connFailCode = 28;
            Close();
            return false;
        }
        DInt32 r = CoRead(rsp + got, 8 - got, remMs);
        if (r <= 0)
        {
            Close();
            return false;
        }
        got += r;
    }
    if (rsp[0] != 0x00 || rsp[1] != 0x5A)  // 0x5B 拒绝/失败, 0x5C/0x5D identd 相关
    {
        Close();
        return false;
    }
    return true;
}


// ============================================================================
// Unix domain socket (R3.7, 2026-09) — 三个入口全放文件末尾 (与 IPv6 / 连接路径的并行改动错开).
// 建 socket / 组地址在 Base (DNetAPI::SocketUnix / DSockAddr::Unix); 连上之后走上面同一份
// _OnIOEvent / CoRead / CoWrite / Close, 这里只有 "起连接" 与 "起监听" 两段.
// ============================================================================

DBool DAsyncTcpConn::ConnectUnix(const char* path, DTcpConnectCallback cb, DVoid* ud)
{
    if (path == NULL || m_fd >= 0 || m_closed || m_loop == NULL)
    {
        m_connFailCode = 7;
        if (cb != NULL) cb(this, false, ud);
        return false;
    }
    m_connFailCode = 0;
    m_connectCb = cb;
    m_connectUd = ud;
    DSockAddr addr = DSockAddr::Unix(path);
    if (!addr.IsValid())
    {
        m_connFailCode = 7;
        if (cb != NULL) cb(this, false, ud);
        return false;
    }
    DSocket s = DNetAPI::SocketUnix();
    if (s == DBadSocket || (DInt32)(DSizeT)s < 0)
    {
        if (s != DBadSocket) DSOCK_CLOSE(s);
        m_connFailCode = 7;
        if (cb != NULL) cb(this, false, ud);
        return false;
    }
    m_fd = (DInt32)(DSizeT)s;  // 句柄收窄同 Connect
    _SetNonblocking(m_fd);

    if (DNetAPI::Connect(m_fd, addr))
    {
        // AF_UNIX 连本机 listener 一般立即成功 (Linux 直接进 backlog) — 同步回调.
        m_connecting = false;
        if (!_RegisterFd(DIO_EVENT_READ))
        {
            if (cb != NULL) cb(this, false, ud);
            return false;
        }
        if (cb != NULL) cb(this, true, ud);
        return true;
    }
    if (DSOCK_LAST_ERR() == DSOCK_EINPROGRESS)
    {
        // 异步连接中 (Win 的 AF_UNIX 走这条) — 等可写 = 连接完成, 与 TCP 同一段 _OnIOEvent.
        m_connecting = true;
        if (!_RegisterFd(DIO_EVENT_WRITE | DIO_EVENT_READ))
        {
            if (cb != NULL) cb(this, false, ud);
            return false;
        }
        return true;
    }
    DSOCK_CLOSE(m_fd);
    m_fd = -1;
    m_connFailCode = 7;
    if (cb != NULL) cb(this, false, ud);
    return false;
}

DBool DAsyncTcpConn::CoConnectUnix(const char* path, DUInt32 timeoutMs)
{
    DCoroutine* co = DCoroutine::Current();
    if (co == NULL) return false;
    if (co->IsCancelled()) return false;

    // AF_UNIX 的 connect 常常同步完成 (Linux 连本机 listener 直接进 backlog), 成功或失败都在
    // ConnectUnix 返回前回调 —— inConnect 让 _CoConnectCb 只记结果不 Resume, 同 CoConnect.
    CoConnectState s;
    s.coro = co;
    s.ok = false;
    s.done = false;
    s.timeout_fired = false;
    s.inConnect = true;
    m_connFailCode = 0;
    DCoIOWaiterInit(&s.waiter, co, DScheduler::Current(), m_loop);

    DCoIOCancelReservation cancel(&s.waiter);
    if (!cancel.IsReady())
    {
        m_connFailCode = 7;
        return false;
    }
    DBool started = ConnectUnix(path, _CoConnectCb, &s);
    s.inConnect = false;
    if (s.done)
    {
        // 同步完成 (成功 / 失败都在 ConnectUnix 里回调过了)
        m_connectCb = NULL;
        m_connectUd = NULL;
        if (!s.ok) m_connFailCode = 7;
        return s.ok;
    }
    if (!started)
    {
        m_connectCb = NULL;
        m_connectUd = NULL;
        m_connFailCode = 7;
        return false;
    }

    if (timeoutMs > 0 && m_loop != NULL)
    {
        s.waiter.timer_id = m_loop->AddTimer(timeoutMs, _CoConnectTimeoutCb, &s);
        if (s.waiter.timer_id == 0)
        {
            m_connectCb = NULL;
            m_connectUd = NULL;
            m_connFailCode = 7;
            Close();
            return false;
        }
    }

    DEventLoop* loop = m_loop;
    m_connectWaiter = &s.waiter;
    DCancelListenerNode listener;
    DBool listener_added = DCoIOWaiterArmCancel(&s.waiter, co, &listener);

    DCoroutine::Yield();

    DCoIOWaiterDisarmCancel(co, &listener, listener_added);
    if (s.waiter.timer_id != 0 && !s.timeout_fired && loop != NULL)
    {
        loop->CancelTimer(s.waiter.timer_id);
    }
    if (s.waiter.closed)
    {
        // Close() / ~DAsyncTcpConn() 已触发 — 不再碰 this (可能已析构)
        return false;
    }
    if (m_connectWaiter == &s.waiter) m_connectWaiter = NULL;
    if (s.timeout_fired || co->IsCancelled())
    {
        m_connectCb = NULL;
        m_connectUd = NULL;
        m_connFailCode = s.timeout_fired ? 28 : 7;
        Close();
        return false;
    }
    m_connectCb = NULL;
    m_connectUd = NULL;
    if (!s.ok) m_connFailCode = 7;
    return s.ok;
}

DBool DAsyncTcpServer::ListenUnix(const char* path, DTcpAcceptCallback cb, DVoid* ud)
{
    if (path == NULL || m_fd >= 0 || m_loop == NULL) return false;
    DSockAddr addr = DSockAddr::Unix(path);
    if (!addr.IsValid()) return false;
    DSocket s = DNetAPI::SocketUnix();
    if (s == DBadSocket || (DInt32)(DSizeT)s < 0)
    {
        if (s != DBadSocket) DSOCK_CLOSE(s);
        return false;
    }
    // 上次没清掉的 socket 文件会让 bind EADDRINUSE (Win 是 WSAEADDRINUSE); 不存在时删失败无所谓.
    DBaseAPI::DeleteFileByPath(path);
    DNetAPI::SetNonBlocking(s, true);
    if (!DNetAPI::Bind(s, addr) || !DNetAPI::Listen(s, 128))
    {
        DSOCK_CLOSE(s);
        return false;
    }
    m_fd = (DInt32)(DSizeT)s;
    m_acceptCb = cb;
    m_acceptUd = ud;
    if (!m_loop->AddFd(m_fd, DIO_EVENT_READ, _OnIOEvent, this))
    {
        DSOCK_CLOSE(s);
        m_fd = -1;
        m_acceptCb = NULL;
        m_acceptUd = NULL;
        return false;
    }
    return true;
}

DBool DAsyncTcpServer::IsUnixSocketSupported()
{
    return DNetAPI::UnixSocketSupported();
}
