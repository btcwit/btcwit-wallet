//
//  DEventLoop.cpp — reactor. Phase 3 把 epoll/kqueue/select/eventfd/pipe/
//  WinSock socketpair 全搬进 DBaseAPI::IOPoller* + IOWake*; 本文件不再
//  include 任何平台头.
//
//  2026-09 (libuv 对照 review): 重复 timer (AddTimerRepeat) / Run 退出复位 stop
//  请求 + RunOnce / RunNoWait / CancelTimer O(log N) (heapIndex + 槽位 id 表) /
//  fd 表改开放寻址哈希 / 通用 AddSignal (InstallSignalShutdown 基于它).
//

#include "DEventLoop.h"
#include "DCoPreparedPost.h"
#include "DThreadPool.h"
#include "Base/DAPI.h"
#include "Base/DMemAlloc.h"
#include "Base/DNew.h"
#include "Base/DStdLib.h"


// thread_local 当前 loop 指针.
static thread_local DEventLoop* g_currentLoop = NULL;

// 全局 live-loop 注册表 — TryPost 跨线程投递前确认目标 loop 仍存活, 与
// ~DEventLoop 的注销互斥. 侵入式单链 (m_nextLive), 全局锁串行化. loop 创建
// 频率低, 锁竞争可忽略; 仅 DAsyncResolver worker 这种跨线程持栈上 loop 指针
// 的冷路径走 TryPost, 普通 Post 不碰此锁.
static DMutexLock g_liveLoopLock;
static DEventLoop* g_liveLoopHead = NULL;

// 进程级信号路由表 — 信号是进程级的, 一个编号只能归一个 loop.
//   g_sigOwner[sig]:   监听该信号的 loop (只在 g_sigLock 内写; OS handler 无锁读).
//   g_sigPending[sig]: OS handler 置 1, owner loop 线程 _RunPendingSignals 用
//                      Exchange 取走清 0. 同一信号在派发前多次到达合并成一次.
// OS handler (POSIX signal handler 上下文 / Win 系统另起的控制台线程) 只做
// "置旗标 + IOWakeFire(owner 的 wake)" 两个 async-signal-safe 动作, 真正的回调
// 在 loop 线程. 信号编号 < 64 (Linux NSIG=65, mac 32, Win 只用 2/15/21).
#define D_EVLOOP_SIG_MAX 64
static DAtomInt32 g_sigPending[D_EVLOOP_SIG_MAX];
static DAtomPtr g_sigOwner[D_EVLOOP_SIG_MAX];
static DAtomInt32 g_sigInFlight = 0;
static DMutexLock g_sigLock;

// fd 哈希表 "没找到" 哨兵 (槽位下标永远 < m_fdCap ≤ 2^31).
#define D_FD_NOSLOT 0xFFFFFFFFu

static DUInt64 _Now()
{
    return DBaseAPI::MonotonicMs();
}


DEventLoop::DEventLoop()
    : m_poller(NULL),
      m_wake(NULL),
      m_fileRing(NULL),
      m_fileRingProbed(false),
      m_fileRingFd(-1),
      m_fileRingReadyCb(NULL),
      m_fileRingDestroyCb(NULL),
      m_fileRingUd(NULL),
      m_running(false),
      m_stopRequested(false),
      m_fdTable(NULL),
      m_fdCap(0),
      m_fdCount(0),
      m_fdDead(NULL),
      m_taskMutex(),
      m_taskHead(NULL),
      m_taskTail(NULL),
      m_activeTaskHead(NULL),
      m_hasQueuedTasks(0),
      m_timers(NULL),
      m_timerCount(0),
      m_timerCap(0),
      m_timerSlots(NULL),
      m_timerSlotCount(0),
      m_timerSlotCap(0),
      m_timerFree(NULL),
      m_sigHead(NULL),
      m_nextHookId(1),
      m_nowMs(DBaseAPI::MonotonicMs()),
      m_workMutex(),
      m_workPool(NULL),
      m_workList(NULL),
      m_nextWorkId(1),
      m_pendingWorkCount(0),
      m_workShuttingDown(false),
      m_metricLoopCount(0),
      m_metricEventsProcessed(0),
      m_metricEventsWaiting(0),
      m_metricIdleTimeNs(0),
      m_metricWorkSubmitted(0),
      m_metricWorkCompleted(0),
      m_metricWorkCancelled(0),
      m_nextLive(NULL)
{
    m_idleHooks.head = NULL;
    m_idleHooks.tail = NULL;
    m_idleHooks.activeCount = 0;
    m_idleHooks.iterDepth = 0;
    m_prepareHooks.head = NULL;
    m_prepareHooks.tail = NULL;
    m_prepareHooks.activeCount = 0;
    m_prepareHooks.iterDepth = 0;
    m_checkHooks.head = NULL;
    m_checkHooks.tail = NULL;
    m_checkHooks.activeCount = 0;
    m_checkHooks.iterDepth = 0;
    m_poller = DBaseAPI::IOPollerCreate();
    m_wake = DBaseAPI::IOWakeCreate();
    // 把 wake fd 加入 poller; ud=nullptr 用作 wake 标识 (业务 fd 都用
    // FdEntry* 当 ud, 永远非空).
    if (m_poller && m_wake)
    {
        DInt32 wfd = DBaseAPI::IOWakeReadFd(m_wake);
        DBaseAPI::IOPollerAdd(m_poller, wfd, DBaseAPI::D_IO_READ, NULL);
    }

    // 入 live-loop 注册表 (TryPost 可见). 放构造末尾: 此前若 IOPollerCreate 等
    // 失败也无妨, loop 对象已可被 TryPost 安全识别.
    {
        DMutexLockGuard g(g_liveLoopLock);
        m_nextLive = g_liveLoopHead;
        g_liveLoopHead = this;
    }
}

DEventLoop::~DEventLoop()
{
    if (g_currentLoop == this)
    {
        g_currentLoop = NULL;
    }

    // 出 live-loop 注册表 — 必须在任何成员拆除之前. 与 TryPost 互斥: TryPost
    // 持锁期间整段 (存活校验 + Post) 不可被打断, 故此处 remove 会阻塞到 in-flight
    // 的 TryPost 完成, 之后该 loop 再不会被投递, 后续拆 m_taskMutex/poller 安全.
    {
        DMutexLockGuard g(g_liveLoopLock);
        DEventLoop** pp = &g_liveLoopHead;
        while (*pp != NULL)
        {
            if (*pp == this)
            {
                *pp = m_nextLive;
                break;
            }
            pp = &(*pp)->m_nextLive;
        }
    }

    // 先停并 join 后台 QueueWork 线程池, 防止 worker 回调再 Post 到本 loop (必须在拆 m_taskMutex/m_wake 之前)
    if (m_fileRing != NULL)
    {
        if (m_poller != NULL && m_fileRingFd >= 0) DBaseAPI::IOPollerDel(m_poller, m_fileRingFd);
        if (m_fileRingDestroyCb != NULL) m_fileRingDestroyCb(m_fileRing, m_fileRingUd);
        DBaseAPI::FileRingDestroy(m_fileRing);
        m_fileRing = NULL;
        m_fileRingFd = -1;
        m_fileRingReadyCb = NULL;
        m_fileRingDestroyCb = NULL;
        m_fileRingUd = NULL;
    }
    DThreadPool* poolToStop = NULL;
    {
        DMutexLockGuard g(m_workMutex);
        m_workShuttingDown = true;
        for (WorkItem* w = m_workList; w != NULL; w = w->next)
        {
            DInt32 expected = 0;
            DAtomCmpXchg32(&w->state, &expected, 2);
        }
        poolToStop = m_workPool;
        m_workPool = NULL;
    }
    if (poolToStop != NULL)
    {
        poolToStop->Stop();
        delete poolToStop;
    }
    {
        DMutexLockGuard g(m_workMutex);
        WorkItem* w = m_workList;
        m_workList = NULL;
        while (w != NULL)
        {
            WorkItem* next = w->next;
            DFREE(w);
            w = next;
        }
        DAtomStore32(&m_pendingWorkCount, 0);
    }

    // 撤掉本 loop 的信号监听 — 也要在拆 m_wake 之前 (OS handler 会 IOWakeFire 它).
    while (m_sigHead != NULL)
    {
        RemoveSignal(m_sigHead->sig);
    }
    // 等其它线程已在途进入 _DEventLoop_OnSignal 的调用跑完 IOWakeFire, 之后拆 m_wake 才不会 UAF.
    while (DAtomLoad32(&g_sigInFlight) != 0)
    {
        DBaseAPI::SleepMs(0);
    }

    for (DUInt32 i = 0; i < m_fdCap; ++i)
    {
        if (m_fdTable[i] != NULL) DFREE(m_fdTable[i]);
    }
    if (m_fdTable != NULL) DFREE(m_fdTable);
    // 回收延迟释放链里残留的僵尸 FdEntry (Run 已停, 无 batch 引用).
    _ReapDeadFds();
    _FreeHookList(&m_idleHooks);
    _FreeHookList(&m_prepareHooks);
    _FreeHookList(&m_checkHooks);
    // 所有 TimerEntry (堆内的 + free-list 上的) 都在槽位表里, 一次扫完.
    for (DUInt32 i = 0; i < m_timerSlotCount; ++i)
    {
        DFREE(m_timerSlots[i]);
    }
    if (m_timerSlots != NULL) DFREE(m_timerSlots);
    if (m_timers != NULL) DFREE(m_timers);

    {
        DMutexLockGuard g(m_taskMutex);
        while (m_taskHead != NULL)
        {
            Task* next = m_taskHead->next;
            DFREE(m_taskHead);
            m_taskHead = next;
        }
        m_taskTail = NULL;
        while (m_activeTaskHead != NULL)
        {
            Task* next = m_activeTaskHead->next;
            DFREE(m_activeTaskHead);
            m_activeTaskHead = next;
        }
        if (m_wake)
        {
            if (m_poller) DBaseAPI::IOPollerDel(m_poller, DBaseAPI::IOWakeReadFd(m_wake));
            DBaseAPI::IOWakeDestroy(m_wake);
            m_wake = NULL;
        }
    }
    if (m_poller)
    {
        DBaseAPI::IOPollerDestroy(m_poller);
        m_poller = NULL;
    }
}


// ----------------------------------------------------------------------------
// fd 表 — 开放寻址哈希 (线性探测 + 反向搬移删除).
// ----------------------------------------------------------------------------

DUInt32 DEventLoop::_FdHash(DInt32 fd, DUInt32 mask)
{
    // 乘法散列 (黄金比例) + 高位折回: Win 的 SOCKET 值多是 4 的倍数, POSIX fd 是
    // 连续小整数, 两种分布都要散开.
    DUInt32 h = (DUInt32)fd * 0x9E3779B1u;
    h ^= h >> 16;
    return h & mask;
}

DUInt32 DEventLoop::_FdSlot(DInt32 fd) const
{
    if (m_fdCount == 0) return D_FD_NOSLOT;
    DUInt32 mask = m_fdCap - 1;
    DUInt32 i = _FdHash(fd, mask);
    for (;;)
    {
        FdEntry* e = m_fdTable[i];
        if (e == NULL) return D_FD_NOSLOT;  // 探测链断 = 不在表里 (负载 ≤ 1/2, 必有空槽)
        if (e->fd == fd) return i;
        i = (i + 1) & mask;
    }
}

DBool DEventLoop::_FdInsert(FdEntry* e)
{
    if ((m_fdCount + 1) * 2 > m_fdCap)
    {
        // 负载要过 1/2 → 扩容 ×2 全部重排 (探测链跟 mask 相关, 不能原地搬).
        if (m_fdCap > 0x3FFFFFFFu) return false;
        DUInt32 newCap = m_fdCap == 0 ? 16 : m_fdCap * 2;
        FdEntry** t = (FdEntry**)DALLOC(DSizeOf(FdEntry*) * newCap);
        if (t == NULL) return false;
        DStdLib::memset(t, 0, DSizeOf(FdEntry*) * newCap);
        DUInt32 nmask = newCap - 1;
        for (DUInt32 k = 0; k < m_fdCap; ++k)
        {
            FdEntry* old = m_fdTable[k];
            if (old == NULL) continue;
            DUInt32 i = _FdHash(old->fd, nmask);
            while (t[i] != NULL)
                i = (i + 1) & nmask;
            t[i] = old;
        }
        if (m_fdTable != NULL) DFREE(m_fdTable);
        m_fdTable = t;
        m_fdCap = newCap;
    }
    DUInt32 mask = m_fdCap - 1;
    DUInt32 i = _FdHash(e->fd, mask);
    while (m_fdTable[i] != NULL)
        i = (i + 1) & mask;
    m_fdTable[i] = e;
    m_fdCount++;
    return true;
}

DVoid DEventLoop::_FdRemoveAt(DUInt32 slot)
{
    DUInt32 mask = m_fdCap - 1;
    m_fdTable[slot] = NULL;
    m_fdCount--;
    // 反向搬移: 沿探测链往后看, 凡是"理想槽位不在 (hole, j] 这段环形区间里"的项,
    // 它的探测路径经过 hole, 搬到 hole 填上, hole 再往后挪; 遇到空槽即止. 探测链
    // 不断, 也不留墓碑 (arm/cancel 反复 Add/Del fd 也不会让表慢慢烂掉).
    DUInt32 hole = slot;
    DUInt32 j = slot;
    for (;;)
    {
        j = (j + 1) & mask;
        FdEntry* e = m_fdTable[j];
        if (e == NULL) break;
        DUInt32 ideal = _FdHash(e->fd, mask);
        DBool stays = (hole < j) ? (ideal > hole && ideal <= j) : (ideal > hole || ideal <= j);
        if (!stays)
        {
            m_fdTable[hole] = e;
            m_fdTable[j] = NULL;
            hole = j;
        }
    }
}

DBool DEventLoop::AddFd(DInt32 fd, DUInt32 events, DIOEventCallback cb, DVoid* ud)
{
    if (!m_poller || fd < 0 || cb == NULL) return false;
    if (_FdSlot(fd) != D_FD_NOSLOT) return false;  // 重复 Add

    FdEntry* entry = (FdEntry*)DALLOC(DSizeOf(FdEntry));
    if (entry == NULL) return false;
    entry->fd = fd;
    entry->events = events;
    entry->cb = cb;
    entry->ud = ud;
    entry->next = NULL;
    if (!_FdInsert(entry))
    {
        DFREE(entry);
        return false;
    }

    // ud = FdEntry* — Wait 时拿回来直接 dispatch cb.
    if (!DBaseAPI::IOPollerAdd(m_poller, fd, events, entry))
    {
        // 内核侧拒了 (坏 fd / epoll 已有): 表里也别留, 否则返 false 却占着表项.
        _FdRemoveAt(_FdSlot(fd));
        DFREE(entry);
        return false;
    }
    return true;
}

DBool DEventLoop::ModFd(DInt32 fd, DUInt32 events)
{
    if (!m_poller || fd < 0) return false;
    DUInt32 slot = _FdSlot(fd);
    if (slot == D_FD_NOSLOT) return false;
    FdEntry* p = m_fdTable[slot];
    p->events = events;
    // ud 必须重传 FdEntry* — MOD 在 epoll/kqueue 都会替换内核侧 user data.
    return DBaseAPI::IOPollerMod(m_poller, fd, events, p);
}

DBool DEventLoop::DelFd(DInt32 fd)
{
    if (!m_poller || fd < 0) return false;

    DUInt32 slot = _FdSlot(fd);
    if (slot == D_FD_NOSLOT)
    {
        // 本 loop 没在看这个 fd: 直接返 false, 不碰后端. 返回值必须由表决定而不是由后端 ——
        // 三个后端对 "删一个没注册的 fd" 说法不一致: Win 的链表查不到返 false, epoll 返
        // ENOENT 也是 false, 但 kqueue 的 EV_DELETE 对没注册的 filter 返 ENOENT 是被忽略的,
        // IOPollerDel 恒返 true. 以前直接把后端结果透出去, "重复 DelFd 返 false" 这条语义在
        // macOS 上就是反的 (mac CI 的 DTestEventLoop::TestFdTable 实锤).
        return false;
    }
    {
        FdEntry* victim = m_fdTable[slot];
        _FdRemoveAt(slot);
        // 延迟释放: 本调用可能处在 _PollOnce 的 batch 派发途中, victim 仍被同批
        // evs[] 的 ud 引用. 置 cb=NULL 让派发守卫跳过它, 真正 DFREE 推到 batch
        // 末的 _ReapDeadFds —— 避免 heap-use-after-free.
        victim->cb = NULL;
        victim->next = m_fdDead;
        m_fdDead = victim;
    }
    DBaseAPI::IOPollerDel(m_poller, fd);  // 后端清理尽力而为: 表里已经出了, 本 loop 不会再派发它
    return true;
}

DVoid DEventLoop::Post(DTaskCallback cb, DVoid* ud)
{
    _PostChecked(cb, ud);
}

DVoid DEventLoop::_CancelQueuedPost(DTaskCallback cb, DVoid* ud)
{
    DMutexLockGuard g(m_taskMutex);
    auto removeFrom = [&](Task*& head, Task** tailPtr)
    {
        Task* prev = NULL;
        Task* cur = head;
        while (cur != NULL)
        {
            Task* next = cur->next;
            if (cur->cb == cb && cur->ud == ud)
            {
                if (prev != NULL)
                    prev->next = next;
                else
                    head = next;
                if (tailPtr != NULL && *tailPtr == cur) *tailPtr = prev;
                DFREE(cur);
            }
            else
            {
                prev = cur;
            }
            cur = next;
        }
    };
    removeFrom(m_taskHead, &m_taskTail);
    removeFrom(m_activeTaskHead, NULL);
    if (m_taskHead == NULL) DAtomStoreRelease32(&m_hasQueuedTasks, 0);
}

DVoid DEventLoop::_DiscardQueuedPosts(DTaskCallback cb, DTaskCallback discard)
{
    Task* dropped = NULL;
    {
        DMutexLockGuard g(m_taskMutex);
        auto discardFrom = [&](Task*& head, Task** tailPtr)
        {
            Task* prev = NULL;
            Task* cur = head;
            while (cur != NULL)
            {
                Task* next = cur->next;
                if (cur->cb == cb)
                {
                    if (prev != NULL)
                        prev->next = next;
                    else
                        head = next;
                    if (tailPtr != NULL && *tailPtr == cur) *tailPtr = prev;
                    cur->next = dropped;
                    dropped = cur;
                }
                else
                {
                    prev = cur;
                }
                cur = next;
            }
        };
        discardFrom(m_taskHead, &m_taskTail);
        discardFrom(m_activeTaskHead, NULL);
        if (m_taskHead == NULL) DAtomStoreRelease32(&m_hasQueuedTasks, 0);
    }
    // 参数回收放在队列锁外, 不执行原任务或用户回调.
    while (dropped != NULL)
    {
        Task* next = dropped->next;
        if (discard != NULL) discard(dropped->ud);
        DFREE(dropped);
        dropped = next;
    }
}

DVoid* DCoPreparedPost::Prepare(DTaskCallback cb, DVoid* ud)
{
    if (cb == NULL) return NULL;
    DEventLoop::Task* t = (DEventLoop::Task*)DALLOC(sizeof(DEventLoop::Task));
    if (t == NULL) return NULL;
    t->cb = cb;
    t->ud = ud;
    t->next = NULL;
    return t;
}

DVoid DCoPreparedPost::Discard(DVoid* ticket)
{
    if (ticket != NULL) DFREE(ticket);
}

DVoid DCoPreparedPost::Post(DEventLoop* loop, DVoid* ticket)
{
    if (ticket == NULL) return;
    if (loop != NULL)
        loop->_PostPrepared(ticket);
    else
        Discard(ticket);
}

static DCoPreparedPost::DPoolShutdownFn g_poolShutdownFns[4];
static DInt32 g_poolShutdownCount = 0;

DVoid DCoPreparedPost::RegisterPoolShutdown(DPoolShutdownFn fn)
{
    if (fn == NULL) return;
    DMutexLockGuard g(g_liveLoopLock);
    for (DInt32 i = 0; i < g_poolShutdownCount; ++i)
    {
        if (g_poolShutdownFns[i] == fn) return;
    }
    if (g_poolShutdownCount < 4)
    {
        g_poolShutdownFns[g_poolShutdownCount++] = fn;
    }
}

DBool DCoPreparedPost::TryPost(DEventLoop* loop, DVoid* ticket)
{
    if (loop == NULL || ticket == NULL) return false;
    DMutexLockGuard g(g_liveLoopLock);
    for (DEventLoop* p = g_liveLoopHead; p != NULL; p = p->m_nextLive)
    {
        if (p == loop)
        {
            loop->_PostPrepared(ticket);
            return true;
        }
    }
    return false;
}

DVoid DEventLoop::_PostPrepared(DVoid* ticket)
{
    if (ticket == NULL) return;
    Task* t = (Task*)ticket;
    {
        DMutexLockGuard g(m_taskMutex);
        if (m_taskTail != NULL)
            m_taskTail->next = t;
        else
            m_taskHead = t;
        m_taskTail = t;
        DAtomStoreRelease32(&m_hasQueuedTasks, 1);
        if (m_wake) DBaseAPI::IOWakeFire(m_wake);
    }
}

DBool DEventLoop::_PostChecked(DTaskCallback cb, DVoid* ud)
{
    DVoid* ticket = DCoPreparedPost::Prepare(cb, ud);
    if (ticket == NULL) return false;
    _PostPrepared(ticket);
    return true;
}

DBool DEventLoop::TryPost(DEventLoop* loop, DTaskCallback cb, DVoid* ud)
{
    if (loop == NULL || cb == NULL) return false;
    // 全程持注册表锁: 命中 (loop 存活) 时在锁内 Post —— ~DEventLoop 的出链同样
    // 要拿此锁, 故 loop 不可能在本次 Post 中途被析构 (TOCTOU 关闭). 未命中 =
    // loop 已析构, 返 false 让调用方回收 job (绝不解引用 loop).
    // 锁序: g_liveLoopLock → m_taskMutex (Post 内). 无反向路径, 不会死锁.
    DMutexLockGuard g(g_liveLoopLock);
    for (DEventLoop* p = g_liveLoopHead; p != NULL; p = p->m_nextLive)
    {
        if (p == loop)
        {
            return loop->_PostChecked(cb, ud);
        }
    }
    return false;
}


// ----------------------------------------------------------------------------
// Timer — 最小堆 (heapIndex 反查) + 槽位 id 表.
// ----------------------------------------------------------------------------

DEventLoop::TimerEntry* DEventLoop::_AllocTimerEntry()
{
    TimerEntry* t = m_timerFree;
    if (t != NULL)
    {
        m_timerFree = t->freeNext;
        t->gen++;  // 槽位复用: 代数 +1, 旧 id (旧 gen) 从此对不上 → 失效
        return t;
    }
    if (m_timerSlotCount >= m_timerSlotCap)
    {
        if (m_timerSlotCap > 0x3FFFFFFFu) return NULL;
        DUInt32 newCap = m_timerSlotCap == 0 ? 16 : m_timerSlotCap * 2;
        TimerEntry** arr = (TimerEntry**)DALLOC(DSizeOf(TimerEntry*) * newCap);
        if (arr == NULL) return NULL;
        for (DUInt32 i = 0; i < m_timerSlotCount; ++i)
            arr[i] = m_timerSlots[i];
        if (m_timerSlots != NULL) DFREE(m_timerSlots);
        m_timerSlots = arr;
        m_timerSlotCap = newCap;
    }
    t = (TimerEntry*)DALLOC(DSizeOf(TimerEntry));
    if (t == NULL) return NULL;
    t->slot = m_timerSlotCount;
    t->gen = 1;
    t->freeNext = NULL;
    m_timerSlots[m_timerSlotCount++] = t;
    return t;
}

DVoid DEventLoop::_FreeTimerEntry(TimerEntry* t)
{
    if (t == NULL) return;
    t->id = 0;  // 空闲标记: _FindTimer 对任何 (非 0) id 都不命中
    t->cb = NULL;
    t->freeNext = m_timerFree;
    m_timerFree = t;
}

DEventLoop::TimerEntry* DEventLoop::_FindTimer(DUInt64 id) const
{
    if (id == 0) return NULL;
    DUInt32 slot = (DUInt32)(id & 0xFFFFFFFFu);
    if (slot == 0 || slot > m_timerSlotCount) return NULL;
    TimerEntry* t = m_timerSlots[slot - 1];
    return (t->id == id) ? t : NULL;  // gen 对不上 / 已释放 (id=0) 都算失效
}

DBool DEventLoop::_HeapReserve(DUInt32 need)
{
    if (need <= m_timerCap) return true;
    if (need > 0x3FFFFFFFu) return false;
    DUInt32 newCap = m_timerCap == 0 ? 16 : m_timerCap * 2;
    while (newCap < need)
    {
        if (newCap > 0x3FFFFFFFu) return false;
        newCap *= 2;
    }
    TimerEntry** newArr = (TimerEntry**)DALLOC(DSizeOf(TimerEntry*) * newCap);
    if (newArr == NULL) return false;
    for (DUInt32 i = 0; i < m_timerCount; ++i)
        newArr[i] = m_timers[i];
    if (m_timers != NULL) DFREE(m_timers);
    m_timers = newArr;
    m_timerCap = newCap;
    return true;
}

DVoid DEventLoop::_HeapSwap(DUInt32 i, DUInt32 j)
{
    TimerEntry* tmp = m_timers[i];
    m_timers[i] = m_timers[j];
    m_timers[j] = tmp;
    m_timers[i]->heapIndex = i;
    m_timers[j]->heapIndex = j;
}

DVoid DEventLoop::_HeapSiftUp(DUInt32 i)
{
    while (i > 0)
    {
        DUInt32 p = (i - 1) / 2;
        if (m_timers[p]->deadline_ms <= m_timers[i]->deadline_ms) break;
        _HeapSwap(p, i);
        i = p;
    }
}

DVoid DEventLoop::_HeapSiftDown(DUInt32 i)
{
    for (;;)
    {
        DUInt32 l = 2 * i + 1;
        DUInt32 r = 2 * i + 2;
        DUInt32 best = i;
        if (l < m_timerCount && m_timers[l]->deadline_ms < m_timers[best]->deadline_ms) best = l;
        if (r < m_timerCount && m_timers[r]->deadline_ms < m_timers[best]->deadline_ms) best = r;
        if (best == i) break;
        _HeapSwap(i, best);
        i = best;
    }
}

// 摘走 m_timers[i]: 与末尾交换, 缩堆, 换上来的元素可能比父小 (上滤) 也可能比子
// 大 (下滤) —— 两个都调, 只会真动一个. 调用方持有被摘 entry 的指针自行处置.
DVoid DEventLoop::_HeapRemoveAt(DUInt32 i)
{
    DUInt32 last = m_timerCount - 1;
    if (i != last) _HeapSwap(i, last);
    m_timerCount--;
    if (i < m_timerCount)
    {
        _HeapSiftUp(i);
        _HeapSiftDown(i);
    }
}

DUInt64 DEventLoop::_AddTimerImpl(DUInt32 first_ms, DUInt32 repeat_ms, DTimerCallback cb, DVoid* ud)
{
    if (cb == NULL) return 0;
    if (!_HeapReserve(m_timerCount + 1)) return 0;  // 先保堆容量, 分配失败不留半成品
    TimerEntry* t = _AllocTimerEntry();
    if (t == NULL) return 0;
    t->id = ((DUInt64)t->gen << 32) | (DUInt64)(t->slot + 1);  // slot+1 ≥ 1 → id 永不为 0
    t->deadline_ms = _Now() + first_ms;
    t->repeat_ms = repeat_ms;
    t->cb = cb;
    t->ud = ud;
    t->heapIndex = m_timerCount;
    m_timers[m_timerCount++] = t;
    _HeapSiftUp(t->heapIndex);
    return t->id;
}

DUInt64 DEventLoop::AddTimer(DUInt32 delay_ms, DTimerCallback cb, DVoid* ud)
{
    return _AddTimerImpl(delay_ms, 0, cb, ud);
}

DUInt64 DEventLoop::AddTimerRepeat(DUInt32 first_ms, DUInt32 repeat_ms, DTimerCallback cb, DVoid* ud)
{
    return _AddTimerImpl(first_ms, repeat_ms, cb, ud);
}

DBool DEventLoop::CancelTimer(DUInt64 timer_id)
{
    TimerEntry* t = _FindTimer(timer_id);
    if (t == NULL) return false;
    _HeapRemoveAt(t->heapIndex);
    _FreeTimerEntry(t);
    return true;
}

DInt32 DEventLoop::_NextTimerTimeout()
{
    if (m_timerCount == 0) return -1;

    DUInt64 now = _Now();
    DUInt64 earliest = m_timers[0]->deadline_ms;
    if (earliest <= now) return 0;
    DUInt64 diff = earliest - now;
    if (diff > 0x7FFFFFFF) return 0x7FFFFFFF;
    return (DInt32)diff;
}

DBool DEventLoop::_RunReadyTimers()
{
    if (m_timerCount == 0) return false;
    DBool any = false;
    DUInt64 now = _Now();
    // 本轮最多派发进入时已在堆里的那么多个: 回调里新加的 0ms timer (DScheduler::
    // Yield = AddTimer(0)) 留到下一轮, 让 IO 有机会插进来, 也不会在同一 ms 内空转.
    DUInt32 budget = m_timerCount;
    while (budget > 0 && m_timerCount > 0)
    {
        TimerEntry* t = m_timers[0];
        if (t->deadline_ms > now) break;
        budget--;

        DTimerCallback cb = t->cb;
        DVoid* ud = t->ud;
        if (t->repeat_ms == 0)
        {
            _HeapRemoveAt(0);
            _FreeTimerEntry(t);
        }
        else
        {
            // 按计划时刻重排, 不按回调返回时刻 (防漂移); 已落后整周期以上就对齐到
            // 未来最近一个周期, 不补发积压的那几次.
            t->deadline_ms += t->repeat_ms;
            if (t->deadline_ms <= now) t->deadline_ms = now + t->repeat_ms;
            _HeapSiftDown(0);
        }
        any = true;
        m_metricEventsProcessed++;
        // 堆已整理完才调 cb: cb 里 Cancel 自己 / 加别的 timer 都安全; cb 返回后不再碰 t.
        cb(ud);
    }
    return any;
}

DBool DEventLoop::_RunPostedTasks()
{
    if (m_activeTaskHead == NULL && DAtomLoadAcquire32(&m_hasQueuedTasks) == 0) return false;
    DBool any = false;
    {
        DMutexLockGuard g(m_taskMutex);
        if (m_taskHead != NULL)
        {
            any = true;
            if (m_activeTaskHead == NULL)
            {
                m_activeTaskHead = m_taskHead;
            }
            else
            {
                Task* tail = m_activeTaskHead;
                while (tail->next != NULL)
                    tail = tail->next;
                tail->next = m_taskHead;
            }
            m_taskHead = NULL;
            m_taskTail = NULL;
            DAtomStoreRelease32(&m_hasQueuedTasks, 0);
        }
    }
    while (true)
    {
        Task* cur = NULL;
        {
            DMutexLockGuard g(m_taskMutex);
            cur = m_activeTaskHead;
            if (cur != NULL)
            {
                m_activeTaskHead = cur->next;
                cur->next = NULL;
            }
        }
        if (cur == NULL) break;
        any = true;
        m_metricEventsProcessed++;
        DTaskCallback cb = cur->cb;
        DVoid* ud = cur->ud;
        DFREE(cur);
        if (cb != NULL) cb(ud);
    }
    return any;
}

DVoid DEventLoop::_ReapDeadFds()
{
    while (m_fdDead != NULL)
    {
        FdEntry* next = m_fdDead->next;
        DFREE(m_fdDead);
        m_fdDead = next;
    }
}

DBool DEventLoop::_PollOnce(DInt32 timeout_ms)
{
    if (!m_poller) return false;
    DBaseAPI::DIOPollEvent evs[64];
    DUInt64 waitStartNs = (timeout_ms != 0) ? DBaseAPI::MonotonicNs() : 0ULL;
    DInt32 n = DBaseAPI::IOPollerWait(m_poller, evs, 64, timeout_ms);
    if (timeout_ms != 0)
    {
        DUInt64 waitEndNs = DBaseAPI::MonotonicNs();
        if (waitEndNs > waitStartNs) m_metricIdleTimeNs += (waitEndNs - waitStartNs);
    }

    DBool any = false;
    DUInt64 readyBiz = 0ULL;
    for (DInt32 i = 0; i < n; ++i)
    {
        // wake fd: ud == NULL (IOPollerAdd 时刻意传 nullptr 当 sentinel).
        if (evs[i].ud == NULL)
        {
            DBaseAPI::IOWakeDrain(m_wake);
            continue;
        }
        // Linux io_uring 异步文件直通环事件 fd: ud == &m_fileRing (不占 m_fdTable, 不污染 activeFds)
        if (evs[i].ud == (DVoid*)&m_fileRing)
        {
            if (m_fileRing != NULL && m_fileRingReadyCb != NULL)
            {
                any = true;
                readyBiz++;
                m_metricEventsProcessed++;
                m_fileRingReadyCb(m_fileRing, m_fileRingUd);
            }
            continue;
        }
        FdEntry* entry = (FdEntry*)evs[i].ud;
        // entry 可能已被本 batch 前序回调 DelFd 出表 (cb 置 NULL) —— 守卫跳过.
        // 内存仍有效 (延迟释放), 读 cb 安全; 真正 DFREE 见 _ReapDeadFds.
        if (entry->cb != NULL)
        {
            any = true;
            readyBiz++;
            m_metricEventsProcessed++;
            entry->cb(entry->fd, evs[i].events, entry->ud);
        }
    }
    m_metricEventsWaiting = readyBiz;

    // batch 派发完 —— evs[] 不再被引用, 安全回收 DelFd 途中延迟释放的僵尸 FdEntry.
    _ReapDeadFds();
    return any;
}


// ----------------------------------------------------------------------------
// Run / RunOnce / RunNoWait / Stop
// ----------------------------------------------------------------------------

DBool DEventLoop::_Tick(DInt32 timeout_ms, DBool once)
{
    m_metricLoopCount++;
    UpdateTime();
    DBool did = false;
    if (_RunPostedTasks()) did = true;
    if (DAtomLoadBool(&m_stopRequested)) return did;
    if (_RunReadyTimers()) did = true;
    if (DAtomLoadBool(&m_stopRequested)) return did;
    if (_RunPendingSignals()) did = true;
    if (DAtomLoadBool(&m_stopRequested)) return did;
    DBool idleRan = _RunHooks(&m_idleHooks);
    if (idleRan) did = true;
    if (DAtomLoadBool(&m_stopRequested)) return did;
    if (_RunHooks(&m_prepareHooks)) did = true;
    if (DAtomLoadBool(&m_stopRequested)) return did;

    DInt32 timeout = _NextTimerTimeout();
    if (idleRan || m_idleHooks.activeCount > 0) timeout = 0;
    if (once)
    {
        // ONCE 模式: 已经干过活就不再等 (uv_run ONCE 同款), 否则最多等 timeout_ms.
        if (did)
            timeout = 0;
        else if (timeout_ms >= 0 && (timeout < 0 || timeout_ms < timeout))
            timeout = timeout_ms;
    }
    if (timeout != 0 && DAtomLoadAcquire32(&m_hasQueuedTasks) != 0)
    {
        timeout = 0;
    }
    if (_PollOnce(timeout)) did = true;
    if (timeout != 0 || did || m_timerCount > 0 || m_checkHooks.activeCount > 0) UpdateTime();
    if (!DAtomLoadBool(&m_stopRequested) && _RunHooks(&m_checkHooks)) did = true;

    if (once)
    {
        // poll 期间到的 Post / 到期的 timer / 信号这轮就跑掉, RunOnce(-1) 才真是
        // "等到有事并处理完再返回".
        if (_RunPostedTasks()) did = true;
        if (!DAtomLoadBool(&m_stopRequested) && _RunReadyTimers()) did = true;
        if (!DAtomLoadBool(&m_stopRequested) && _RunPendingSignals()) did = true;
    }
    return did;
}

DVoid DEventLoop::Run()
{
    if (DAtomLoadBool(&m_running)) return;
    DAtomStoreBool(&m_running, true);

    DEventLoop* prev = g_currentLoop;
    g_currentLoop = this;

    while (!DAtomLoadBool(&m_stopRequested))
    {
        _Tick(-1, false);
    }

    // 消费这次 stop 请求, 下次 Run 从干净状态开始 (DHttpServer "Stop → drain →
    // Run 二次" 靠这个). 只在退出时清, 不在进入时清 —— 进入时清会盖掉 "worker
    // 还没 enter Run 主线程就 Stop" 的请求 (DEventLoopPool 慢启动 race, Phase 13).
    DAtomStoreBool(&m_stopRequested, false);

    DAtomStoreBool(&m_running, false);
    g_currentLoop = prev;
}

// 还有没有"等得着的东西": 有 timer / 注册过 fd / 排着 task. 都没有就别再等了 (否则
// RunOnce(-1) 会在一个空 loop 上永远转下去).
DBool DEventLoop::_HasPendingWork() const
{
    if (m_timerCount > 0 || m_fdCount > 0 || m_sigHead != NULL || m_idleHooks.activeCount > 0 ||
        DAtomLoad32(const_cast<DAtomInt32*>(&m_pendingWorkCount)) > 0 ||
        (m_fileRing != NULL && DBaseAPI::FileRingPendingCount(m_fileRing) > 0u))
        return true;
    return DAtomLoadAcquire32(const_cast<DAtomInt32*>(&m_hasQueuedTasks)) != 0 || m_activeTaskHead != NULL;
}

DVoid DEventLoop::UpdateTime()
{
    m_nowMs = DBaseAPI::MonotonicMs();
}

DUInt64 DEventLoop::_AddHook(HookList* list, DLoopHookCallback cb, DVoid* ud)
{
    if (list == NULL || cb == NULL) return 0;
    HookEntry* e = (HookEntry*)DALLOC(DSizeOf(HookEntry));
    if (e == NULL) return 0;
    DUInt64 id = m_nextHookId++;
    if (id == 0) id = m_nextHookId++;
    e->id = id;
    e->cb = cb;
    e->ud = ud;
    e->removed = false;
    e->next = NULL;
    if (list->tail != NULL)
        list->tail->next = e;
    else
        list->head = e;
    list->tail = e;
    list->activeCount++;
    return id;
}

DBool DEventLoop::_RemoveHook(HookList* list, DUInt64 id)
{
    if (list == NULL || id == 0) return false;
    HookEntry* prev = NULL;
    HookEntry* cur = list->head;
    while (cur != NULL)
    {
        if (cur->id == id && !cur->removed)
        {
            cur->removed = true;
            cur->cb = NULL;
            if (list->activeCount > 0) list->activeCount--;
            if (list->iterDepth == 0)
            {
                if (prev != NULL)
                    prev->next = cur->next;
                else
                    list->head = cur->next;
                if (list->tail == cur) list->tail = prev;
                DFREE(cur);
            }
            return true;
        }
        prev = cur;
        cur = cur->next;
    }
    return false;
}

DVoid DEventLoop::_ReapHooks(HookList* list)
{
    if (list == NULL || list->iterDepth != 0) return;
    HookEntry* prev = NULL;
    HookEntry* cur = list->head;
    while (cur != NULL)
    {
        HookEntry* next = cur->next;
        if (cur->removed)
        {
            if (prev != NULL)
                prev->next = next;
            else
                list->head = next;
            if (list->tail == cur) list->tail = prev;
            DFREE(cur);
        }
        else
        {
            prev = cur;
        }
        cur = next;
    }
}

DVoid DEventLoop::_FreeHookList(HookList* list)
{
    if (list == NULL) return;
    HookEntry* cur = list->head;
    while (cur != NULL)
    {
        HookEntry* next = cur->next;
        DFREE(cur);
        cur = next;
    }
    list->head = NULL;
    list->tail = NULL;
    list->activeCount = 0;
    list->iterDepth = 0;
}

DBool DEventLoop::_RunHooks(HookList* list)
{
    if (list == NULL || list->head == NULL || list->activeCount == 0) return false;
    // 快照本轮尾节点, 回调内新 Add 的钩子留到下一轮执行, 防止自追加造成死循环.
    HookEntry* stopAt = list->tail;
    DBool any = false;
    list->iterDepth++;
    HookEntry* cur = list->head;
    while (cur != NULL)
    {
        HookEntry* next = cur->next;
        if (!cur->removed && cur->cb != NULL)
        {
            any = true;
            m_metricEventsProcessed++;
            cur->cb(cur->ud);
        }
        if (cur == stopAt || DAtomLoadBool(&m_stopRequested)) break;
        cur = next;
    }
    list->iterDepth--;
    if (list->iterDepth == 0) _ReapHooks(list);
    return any;
}

DUInt64 DEventLoop::AddIdle(DLoopHookCallback cb, DVoid* ud)
{
    return _AddHook(&m_idleHooks, cb, ud);
}

DBool DEventLoop::RemoveIdle(DUInt64 hook_id)
{
    return _RemoveHook(&m_idleHooks, hook_id);
}

DUInt64 DEventLoop::AddPrepare(DLoopHookCallback cb, DVoid* ud)
{
    return _AddHook(&m_prepareHooks, cb, ud);
}

DBool DEventLoop::RemovePrepare(DUInt64 hook_id)
{
    return _RemoveHook(&m_prepareHooks, hook_id);
}

DUInt64 DEventLoop::AddCheck(DLoopHookCallback cb, DVoid* ud)
{
    return _AddHook(&m_checkHooks, cb, ud);
}

DBool DEventLoop::RemoveCheck(DUInt64 hook_id)
{
    return _RemoveHook(&m_checkHooks, hook_id);
}

// ============================================================================
// 后台可取消工作队列 (对标 libuv uv_queue_work / uv_cancel)
// ============================================================================

DVoid DEventLoop::_ReleaseWorkItem(WorkItem* item)
{
    if (item == NULL) return;
    if (DAtomFetchSub32(&item->refs, 1) != 1) return;
    DMutexLockGuard g(m_workMutex);
    WorkItem** pp = &m_workList;
    while (*pp != NULL)
    {
        if (*pp == item)
        {
            *pp = item->next;
            break;
        }
        pp = &(*pp)->next;
    }
    DFREE(item);
}

DVoid* DEventLoop::_WorkPoolEntry(DVoid* arg)
{
    WorkItem* item = (WorkItem*)arg;
    if (item == NULL || item->loop == NULL) return NULL;
    DEventLoop* loop = item->loop;

    DInt32 expected = 0;  // QUEUED
    if (DAtomCmpXchg32(&item->state, &expected, 1))
    {
        if (item->workFn != NULL) item->workFn(item->ud);
        DAtomStore32(&item->state, 3);  // DONE

        DBool posted = false;
        {
            DMutexLockGuard g(loop->m_workMutex);
            if (!loop->m_workShuttingDown)
            {
                posted = loop->_PostChecked(_WorkLoopDone, item);
            }
        }
        if (!posted)
        {
            // loop 正在销毁或 Post OOM: 回收本应移交 loop 的那份引用
            DAtomFetchSub32(&loop->m_pendingWorkCount, 1);
            loop->_ReleaseWorkItem(item);
        }
    }
    // 释放 worker 持有的引用
    loop->_ReleaseWorkItem(item);
    return NULL;
}

DVoid DEventLoop::_WorkLoopDone(DVoid* arg)
{
    WorkItem* item = (WorkItem*)arg;
    if (item == NULL || item->loop == NULL) return;
    DEventLoop* loop = item->loop;
    DWorkDoneCallback doneFn = item->doneFn;
    DVoid* ud = item->ud;
    DBool cancelled = (DAtomLoad32(&item->state) == 2);
    if (!cancelled) DAtomFetchAdd64(&loop->m_metricWorkCompleted, 1);
    DAtomFetchSub32(&loop->m_pendingWorkCount, 1);
    loop->_ReleaseWorkItem(item);
    if (doneFn != NULL) doneFn(ud, cancelled);
}

DUInt64 DEventLoop::QueueWork(DWorkCallback workFn, DWorkDoneCallback doneFn, DVoid* ud)
{
    if (workFn == NULL) return 0;

    WorkItem* item = (WorkItem*)DALLOC(DSizeOf(WorkItem));
    if (item == NULL) return 0;

    DUInt64 id = 0;
    DBool posted = false;
    {
        DMutexLockGuard g(m_workMutex);
        if (m_workShuttingDown)
        {
            DFREE(item);
            return 0;
        }
        if (m_workPool == NULL)
        {
            DThreadPool* p = ::new (DNewNothrow) DThreadPool(DThreadPool::DefaultWorkerCount());
            if (p == NULL || !p->Start())
            {
                delete p;
                DFREE(item);
                return 0;
            }
            m_workPool = p;
        }
        DThreadPool* pool = m_workPool;
        id = m_nextWorkId++;
        if (id == 0) id = m_nextWorkId++;
        item->id = id;
        item->loop = this;
        item->workFn = workFn;
        item->doneFn = doneFn;
        item->ud = ud;
        DAtomStore32(&item->state, 0);
        DAtomStore32(&item->refs, 2);
        item->next = m_workList;
        m_workList = item;
        DAtomFetchAdd32(&m_pendingWorkCount, 1);
        DAtomFetchAdd64(&m_metricWorkSubmitted, 1);

        // Hold m_workMutex across TryPost so neither CancelWork nor ~DEventLoop can race with TryPost failure.
        posted = pool->TryPost(_WorkPoolEntry, item);
        if (!posted)
        {
            DInt32 expected = 0;
            if (DAtomCmpXchg32(&item->state, &expected, 2))
            {
                DAtomFetchSub64(&m_metricWorkSubmitted, 1);
                DAtomFetchSub32(&m_pendingWorkCount, 1);
            }
            WorkItem** pp = &m_workList;
            while (*pp != NULL)
            {
                if (*pp == item)
                {
                    *pp = item->next;
                    item->next = NULL;
                    break;
                }
                pp = &(*pp)->next;
            }
        }
    }

    if (!posted)
    {
        // Release both refs (worker + loop-done) through the refcount path; never raw DFREE.
        _ReleaseWorkItem(item);
        _ReleaseWorkItem(item);
        return 0;
    }
    return id;
}

DBool DEventLoop::CancelWork(DUInt64 work_id)
{
    if (work_id == 0) return false;
    WorkItem* target = NULL;
    DBool releaseTargetOnOom = false;
    {
        DMutexLockGuard g(m_workMutex);
        if (m_workShuttingDown) return false;
        for (WorkItem* w = m_workList; w != NULL; w = w->next)
        {
            if (w->id == work_id)
            {
                DInt32 expected = 0;  // 仅当尚未开始执行 (QUEUED) 时可取消
                if (DAtomCmpXchg32(&w->state, &expected, 2))
                {
                    target = w;
                }
                break;
            }
        }
        if (target == NULL) return false;
        if (!_PostChecked(_WorkLoopDone, target))
        {
            DAtomFetchSub32(&m_pendingWorkCount, 1);
            releaseTargetOnOom = true;
        }
    }
    if (releaseTargetOnOom) _ReleaseWorkItem(target);
    DAtomFetchAdd64(&m_metricWorkCancelled, 1);
    return true;
}

DUInt32 DEventLoop::GetPendingWorkCount() const
{
    DInt32 v = DAtomLoad32(const_cast<DAtomInt32*>(&m_pendingWorkCount));
    return (v > 0) ? (DUInt32)v : 0u;
}

DBool DEventLoop::IsAlive() const
{
    return _HasPendingWork();
}

DVoid DEventLoop::GetMetrics(DLoopMetrics* out) const
{
    if (out == NULL) return;
    out->loopCount = m_metricLoopCount;
    out->eventsProcessed = m_metricEventsProcessed;
    out->eventsWaiting = m_metricEventsWaiting;
    out->idleTimeNs = m_metricIdleTimeNs;
    DInt64 sub = DAtomLoad64(const_cast<DAtomInt64*>(&m_metricWorkSubmitted));
    DInt64 comp = DAtomLoad64(const_cast<DAtomInt64*>(&m_metricWorkCompleted));
    DInt64 canc = DAtomLoad64(const_cast<DAtomInt64*>(&m_metricWorkCancelled));
    out->workSubmitted = (sub > 0) ? (DUInt64)sub : 0ULL;
    out->workCompleted = (comp > 0) ? (DUInt64)comp : 0ULL;
    out->workCancelled = (canc > 0) ? (DUInt64)canc : 0ULL;
    out->activeFds = m_fdCount;
    out->activeTimers = m_timerCount;
    out->pendingWork = GetPendingWorkCount();
}

DUInt64 DEventLoop::GetIdleTimeNs() const
{
    return m_metricIdleTimeNs;
}

DVoid DEventLoop::ResetMetrics()
{
    m_metricLoopCount = 0ULL;
    m_metricEventsProcessed = 0ULL;
    m_metricEventsWaiting = 0ULL;
    m_metricIdleTimeNs = 0ULL;
    DAtomStore64(&m_metricWorkSubmitted, 0);
    DAtomStore64(&m_metricWorkCompleted, 0);
    DAtomStore64(&m_metricWorkCancelled, 0);
}

DCStr DEventLoop::GetBackendName() const
{
    return DBaseAPI::IOPollerBackendName(m_poller);
}

struct DFileRing* DEventLoop::_EnsureFileRing(DFileRingCallback onReady, DFileRingCallback onDestroy, DVoid* ud)
{
    if (m_fileRing != NULL)
    {
        if (onReady != NULL) m_fileRingReadyCb = onReady;
        if (onDestroy != NULL) m_fileRingDestroyCb = onDestroy;
        if (ud != NULL) m_fileRingUd = ud;
        return m_fileRing;
    }
    if (m_fileRingProbed || m_poller == NULL) return NULL;
    m_fileRingProbed = true;

    struct DFileRing* ring = DBaseAPI::FileRingCreate();
    if (ring == NULL) return NULL;
    DInt32 wfd = DBaseAPI::FileRingWakeFd(ring);
    if (wfd < 0 || !DBaseAPI::IOPollerAdd(m_poller, wfd, DBaseAPI::D_IO_READ, (DVoid*)&m_fileRing))
    {
        DBaseAPI::FileRingDestroy(ring);
        return NULL;
    }
    m_fileRing = ring;
    m_fileRingFd = wfd;
    m_fileRingReadyCb = onReady;
    m_fileRingDestroyCb = onDestroy;
    m_fileRingUd = ud;
    return m_fileRing;
}

DBool DEventLoop::RunOnce(DInt32 timeout_ms)
{
    if (DAtomLoadBool(&m_running)) return false;
    DAtomStoreBool(&m_running, true);

    DEventLoop* prev = g_currentLoop;
    g_currentLoop = this;

    DBool did = false;
    if (!DAtomLoadBool(&m_stopRequested))
    {
        did = _Tick(timeout_ms, true);
        // timeout_ms < 0 的契约是"一直等到有事" (见头文件). 一轮 _Tick 可能什么都没干成:
        // poll 是按下一个 timer 的剩余时间等的, 而 select/epoll 允许**提前一点点**返回
        // (毫秒级超时的常见行为), 于是醒来时那个 timer 还差几十微秒没到期 —— 这时直接返
        // false 就违背了契约 (Windows 上 DTestEventLoop 的 RunOnce(-1) 间歇红就是这个).
        // 只要还有等得着的东西 (timer / fd / 排队的 task) 就接着等.
        while (!did && timeout_ms < 0 && !DAtomLoadBool(&m_stopRequested) && _HasPendingWork())
            did = _Tick(timeout_ms, true);
    }
    DAtomStoreBool(&m_stopRequested, false);  // 同 Run: 这轮观察到的 stop 请求算消费掉

    DAtomStoreBool(&m_running, false);
    g_currentLoop = prev;
    return did;
}

DBool DEventLoop::RunNoWait()
{
    return RunOnce(0);
}

DVoid DEventLoop::Stop()
{
    DAtomStoreBool(&m_stopRequested, true);  // 跨线程 (主线程调 Stop, worker 在 Run 里读)
    if (m_wake) DBaseAPI::IOWakeFire(m_wake);
}

DEventLoop* DEventLoop::Current()
{
    return g_currentLoop;
}


// ============================================================================
// 信号 — AddSignal / RemoveSignal / InstallSignalShutdown.
//
// OS handler 严格 async-signal-safe; 只:
//   1) 原子写 g_sigPending[sig] = 1
//   2) IOWakeFire(owner loop 的 wake) (单 syscall write/send — async-signal-safe)
// 回调在 owner loop 线程的 _RunPendingSignals 里跑.
// ============================================================================
static void _DEventLoop_OnSignal(DInt32 sig)
{
    if (sig < 0 || sig >= D_EVLOOP_SIG_MAX) return;
    DAtomFetchAdd32(&g_sigInFlight, 1);
    DAtomStore32(&g_sigPending[sig], 1);
    DEventLoop* lp = (DEventLoop*)DAtomLoadPtr(&g_sigOwner[sig]);
    if (lp != NULL) DBaseAPI::IOWakeFire(lp->_GetWakeObj());
    DAtomFetchSub32(&g_sigInFlight, 1);
}

DEventLoop::SignalEntry* DEventLoop::_FindSignal(DInt32 sig) const
{
    for (SignalEntry* e = m_sigHead; e != NULL; e = e->next)
    {
        if (e->sig == sig) return e;
    }
    return NULL;
}

DBool DEventLoop::AddSignal(DInt32 sig, DSignalEventCallback cb, DVoid* ud)
{
    if (sig <= 0 || sig >= D_EVLOOP_SIG_MAX || cb == NULL) return false;

    SignalEntry* e = _FindSignal(sig);
    DBool fresh = (e == NULL);
    if (fresh)
    {
        e = (SignalEntry*)DALLOC(DSizeOf(SignalEntry));
        if (e == NULL) return false;
        e->sig = sig;
        e->next = m_sigHead;
        m_sigHead = e;
    }
    e->cb = cb;
    e->ud = ud;

    DMutexLockGuard g(g_sigLock);
    DEventLoop* prev = (DEventLoop*)DAtomLoadPtr(&g_sigOwner[sig]);
    if (prev != this)
    {
        // 清掉无主期间 (或归别的 loop 时) 残留的 pending, 别给新主人派发幽灵信号.
        DAtomStore32(&g_sigPending[sig], 0);
        DAtomStorePtr(&g_sigOwner[sig], this);
        if (prev == NULL && !DBaseAPI::SignalWatch(sig, _DEventLoop_OnSignal))
        {
            DAtomStorePtr(&g_sigOwner[sig], NULL);
            if (fresh)
            {
                m_sigHead = e->next;
                DFREE(e);
            }
            return false;
        }
        // prev != NULL: OS handler 早装好了, 只是换 owner; prev 那边的登记就此作废
        // (它的 _RunPendingSignals 看 owner 不是自己不派发, 它 RemoveSignal 时也
        // 不会动 OS handler).
    }
    return true;
}

DBool DEventLoop::RemoveSignal(DInt32 sig)
{
    if (sig <= 0 || sig >= D_EVLOOP_SIG_MAX) return false;
    SignalEntry** pp = &m_sigHead;
    while (*pp != NULL && (*pp)->sig != sig)
        pp = &(*pp)->next;
    if (*pp == NULL) return false;
    SignalEntry* victim = *pp;
    *pp = victim->next;
    DFREE(victim);

    DMutexLockGuard g(g_sigLock);
    if ((DEventLoop*)DAtomLoadPtr(&g_sigOwner[sig]) == this)
    {
        DAtomStorePtr(&g_sigOwner[sig], NULL);
        DBaseAPI::SignalUnwatch(sig);
        DAtomStore32(&g_sigPending[sig], 0);
    }
    return true;
}

DBool DEventLoop::_RunPendingSignals()
{
    if (m_sigHead == NULL) return false;
    // 先把到达的收集齐 (Exchange 取走 pending), 再逐个回调 —— 回调里 Add/Remove
    // 信号会改链表, 所以派发前按 sig 重新查一次, 不拿着链表指针跨回调.
    DInt32 fired[D_EVLOOP_SIG_MAX];
    DInt32 n = 0;
    for (SignalEntry* e = m_sigHead; e != NULL; e = e->next)
    {
        DInt32 sig = e->sig;
        if ((DEventLoop*)DAtomLoadPtr(&g_sigOwner[sig]) != this) continue;  // 被别的 loop 抢走的登记不派发
        if (DAtomExchange32(&g_sigPending[sig], 0) != 0) fired[n++] = sig;
    }
    for (DInt32 i = 0; i < n; ++i)
    {
        SignalEntry* e = _FindSignal(fired[i]);
        if (e != NULL && e->cb != NULL)
        {
            m_metricEventsProcessed++;
            e->cb(fired[i], e->ud);
        }
    }
    return n > 0;
}

namespace
{
DVoid _DEventLoop_StopOnSignal(DInt32 sig, DVoid* ud)
{
    (void)sig;
    ((DEventLoop*)ud)->Stop();
}
}  // namespace

DVoid DEventLoop::InstallSignalShutdown()
{
    AddSignal(DBaseAPI::D_SIGINT, _DEventLoop_StopOnSignal, this);
    AddSignal(DBaseAPI::D_SIGTERM, _DEventLoop_StopOnSignal, this);
}

namespace
{
struct _DEventLoopPoolReaper
{
    _DEventLoopPoolReaper() = default;
    ~_DEventLoopPoolReaper()
    {
        for (DInt32 i = 0; i < g_poolShutdownCount; ++i)
        {
            if (g_poolShutdownFns[i] != NULL) g_poolShutdownFns[i]();
        }
    }
    D_DISALLOW_COPY_AND_ASSIGN(_DEventLoopPoolReaper)
};
// 声明在 g_liveLoopLock / g_sigLock 之后, 同 TU 内析构一定先于它们执行,
// 保证所有跨线程调 DCoPreparedPost::TryPost 的后台池先停完再拆 g_liveLoopLock。
static _DEventLoopPoolReaper s_eventLoopPoolReaper;
}  // namespace
