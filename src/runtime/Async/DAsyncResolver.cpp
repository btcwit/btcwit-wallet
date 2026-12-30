//
//  DAsyncResolver.cpp — 异步 DNS 解析 (正向列表 + 反向), thread-pool offload + Co* API.
//

#include "DAsyncResolver.h"
#include "DCoroutine.h"
#include "DCoIOCancel.h"  // Phase 196
#include "DCoPreparedPost.h"
#include "Base/DAPI.h"    // DNetAPI::Resolve / ReverseLookup / DSockAddr
#include "Base/DMemAlloc.h"
#include "Base/DThread.h"
#include "Base/DStdLib.h"
#include "Base/DTime.h"
#include "Base/DNew.h"
// IP 字符串走 Base 的 DSockAddr::IPString —— Async 只依赖 Base, 不碰 Net。


// 作业 — 正向 (hostname → addrs) 或反向 (addr → hostname). 堆上 DALLOC, 最后一份引用放手时 DFREE (_ReleaseJob).
// 字段分两组: worker 线程只写 addrs/count/hostname/ok; loop 线程只碰 owner/cancelled/链指针 —— 不同字段, 无竞争.
struct DResolveJob
{
    DInt32 kind;                          // 0 = 正向, 1 = 反向
    char hostname[256];                   // 正向: 输入; 反向: 输出
    DSockAddr addrs[DRESOLVE_MAX_ADDRS];  // 正向: 输出; 反向: addrs[0] 是输入
    DInt32 count;
    DInt32 family;       // 正向过滤 (DIPResolve)
    DBool nameRequired;  // 反向: NI_NAMEREQD
    DBool ok;
    DEventLoop* loop;
    DTaskCallback onDone;
    DVoid* userUd;
    DResolveCallback rcb;      // 回调式: 单地址
    DResolveListCallback lcb;  // 回调式: 列表
    DReverseCallback vcb;      // 回调式: 反向
    DAsyncResolver* owner;     // 回调式请求的发起者 (Cancel 用); NULL = 协程式 / 已 Cancel
    DResolveJob* ownerNext;    // owner 的 pending 链
    DResolveJob* next;         // worker 队列链
    DBool cancelled;
    DAtomInt32 aborted;  // 1 = 调用方已 Cancel / 超时, worker 出队时跳过阻塞 DNS 查询
    // 台账 §8.5: 协程式「谁先到」的 CAS 字放在 job 里, 不在协程栈上 —— 超时 / 取消先把协程唤醒走、
    // worker 之后才做完时, 完成回调抢输了只放手 job, 不碰已经失效的协程栈.
    DAtomInt32 refs;     // 回调式 1 (完成方); 协程式 2 (+ 等待的协程, 醒来收完尾才放)
    DCoIOWaiter waiter;  // 协程式: 完成 / 超时 / 取消三路抢的 CAS 字
    DBool testHold;      // 测试钩子 TestHoldNextJob 扣住的那一个
    DUInt32 testCompletionAllocator;
    DVoid* completionPost;  // 提交前预留, 完成时只消费.
};


// ============================================================================
// 内部 worker thread pool — 进程内单例, lazy-init, 多 worker (默认 4, 范围 1..16).
//
// 模型跟 DAsyncFile / libuv UV_THREADPOOL_SIZE 同款: blocking getaddrinfo / getnameinfo
// 在并发 worker 池里跑, 单个慢域名不再队头阻塞全进程 DNS 查询; 完成时 loop->Post 把回调 hop 回 loop 线程.
// ============================================================================
namespace
{

// 按族过滤 (原地压实). family 0 = 不过滤. 返剩余个数.
DInt32 _FilterFamily(DSockAddr* addrs, DInt32 count, DInt32 family)
{
    if (family != DIPRESOLVE_V4 && family != DIPRESOLVE_V6) return count;
    DInt32 n = 0;
    for (DInt32 i = 0; i < count; i++)
    {
        DBool keep = (family == DIPRESOLVE_V4) ? addrs[i].IsV4() : addrs[i].IsV6();
        if (keep) addrs[n++] = addrs[i];
    }
    return n;
}

// 老的单地址语义: 有 v4 取第一个 v4 (兼容只认 v4 的老调用方), 否则第一个 v6.
DSockAddr _PickSingle(const DSockAddr* addrs, DInt32 count)
{
    for (DInt32 i = 0; i < count; i++)
        if (addrs[i].IsV4()) return addrs[i];
    return count > 0 ? addrs[0] : DSockAddr();
}

// 测试钩子 (台账 §8.5): 扣住下一个提交的作业 —— worker 取到它先等放行, 做完 (完成回调已投出) 再置 s_testHeldDone.
DAtomInt32 s_testHoldArm = 0;      // 1 = 下一个 Submit 的作业要扣住
// 缓存命中 / 未命中计数 (internal issue tracker)。缓存有没有真起作用只能靠**判决**看 ——
// 拿"第二次快一点"当判据是计时断言, 在负载高的自建 runner 上必然偶发假红。
DAtomInt32 s_cacheHits = 0;
DAtomInt32 s_cacheMisses = 0;
// 0 = 关掉缓存 (每次都真查)。默认 60 秒, 跟 curl 的 --dns-cache-timeout 一个量级。
DAtomInt32 s_cacheTtlMs = 60000;
DAtomInt32 s_testHoldRelease = 0;  // 1 = 放行
DAtomInt32 s_testHeldDone = 0;     // 1 = 被扣的作业已做完
DAtomInt32 s_testCompletionAllocator = DUSE_MAIN;
DAtomInt32 s_testFailWorkerStart = 0;
DAtomInt32 s_desiredWorkers = 4;

// 放手一份引用, 最后一份放手时释放 (台账 §8.5).
DVoid _ReleaseJob(DResolveJob* j)
{
    if (DAtomFetchSub32(&j->refs, 1) == 1)
    {
        DCoPreparedPost::Discard(j->completionPost);
        DFREE(j);
    }
}

// Windows no-CRT 关闭局部 static 的线程安全初始化; 锁在单线程启动阶段构造.
DMutexLock s_resolverPoolInitLock;

class ResolverPool
{
public:
    static const DInt32 kMaxWorkers = 16;

    ResolverPool() : m_head(NULL), m_tail(NULL), m_cv(m_mtx), m_started(false), m_stop(false), m_workerCount(0)
    {
        DAtomStore32(&m_workersAlive, 0);
        for (DInt32 i = 0; i < kMaxWorkers; i++)
            m_workerTids[i] = 0;
        for (DInt32 i = 0; i < kCacheSize; i++)
            m_cache[i].expiresMs = 0;
    }
    ~ResolverPool()
    {
        DUInt32 tids[kMaxWorkers];
        DInt32 count = 0;
        {
            DMutexLockGuard g(m_mtx);
            m_stop = true;
            count = m_workerCount;
            for (DInt32 i = 0; i < count; i++)
                tids[i] = m_workerTids[i];
            m_workerCount = 0;
            m_cv.NotifyAll();
        }
        for (DInt32 i = 0; i < count; i++)
        {
            if (tids[i] != 0) DThread::WaitFinish(tids[i], D_INFINITE);
        }
        while (DAtomLoad32(&m_workersAlive) != 0)
            DThread::SleepMs(1);
        while (m_head != NULL)
        {
            DResolveJob* j = m_head;
            m_head = j->next;
            _ReleaseJob(j);
        }
        m_tail = NULL;
    }

    DBool Submit(DResolveJob* j)
    {
        DMutexLockGuard g(m_mtx);
        // 测试也能在共享池已被其它用例启动后模拟启动失败.
        DBool failStart = DAtomExchange32(&s_testFailWorkerStart, 0) != 0;
        if (failStart) return false;
        DInt32 want = DAtomLoad32(&s_desiredWorkers);
        if (want < 1) want = 1;
        if (want > kMaxWorkers) want = kMaxWorkers;
        while (m_workerCount < want)
        {
            DUInt32 tid = 0;
            DAtomFetchAdd32(&m_workersAlive, 1);
            if (!DThread::Create(&ResolverPool::_WorkerEntry, this, &tid))
            {
                DAtomFetchSub32(&m_workersAlive, 1);
                if (m_workerCount == 0) return false;
                break;
            }
            m_workerTids[m_workerCount++] = tid;
            m_stop = false;
            m_started = true;
        }
        j->next = NULL;
        j->testHold = (DAtomExchange32(&s_testHoldArm, 0) != 0);
        j->testCompletionAllocator = (DUInt32)DAtomLoad32(&s_testCompletionAllocator);
        if (m_tail == NULL)
            m_head = j;
        else
            m_tail->next = j;
        m_tail = j;
        m_cv.Notify();
        return true;
    }

    // TTL cache lookup. 命中 + 未过期时按 family 过滤后写 out[], 返个数 (0 = 未命中或该族为空).
    DInt32 TryLookup(const char* hostname, DInt32 family, DSockAddr* out, DInt32 maxOut)
    {
        if (hostname == NULL || out == NULL || maxOut <= 0) return 0;
        if (DAtomLoad32(&s_cacheTtlMs) == 0) return 0;  // 缓存关着
        DUInt64 now = DTime::MonotonicMs();
        DMutexLockGuard g(m_cacheMtx);
        for (DInt32 i = 0; i < kCacheSize; i++)
        {
            if (m_cache[i].expiresMs <= now) continue;
            if (DStdLib::strcmp(m_cache[i].hostname, hostname) != 0) continue;
            DSockAddr tmp[DRESOLVE_MAX_ADDRS];
            DInt32 n = m_cache[i].count;
            for (DInt32 k = 0; k < n; k++)
                tmp[k] = m_cache[i].addrs[k];
            n = _FilterFamily(tmp, n, family);
            if (n > maxOut) n = maxOut;
            for (DInt32 k = 0; k < n; k++)
                out[k] = tmp[k];
            // 命中了但这个族一个地址都没有, 那还得真查一次 —— 不算命中
            if (n > 0) DAtomFetchAdd32(&s_cacheHits, 1);
            return n;
        }
        DAtomFetchAdd32(&s_cacheMisses, 1);
        return 0;
    }

    DVoid FlushCache()
    {
        DMutexLockGuard g(m_cacheMtx);
        for (DInt32 i = 0; i < kCacheSize; i++)
            m_cache[i].expiresMs = 0;
    }

    // 插入 / 替换整表 (不过滤). 默认 TTL 60s. 满时替换最快过期的 entry (= 最早 inserted).
    DVoid Insert(const char* hostname, const DSockAddr* addrs, DInt32 count, DUInt32 ttlMs = 0)
    {
        if (hostname == NULL || addrs == NULL || count <= 0) return;
        // ttlMs = 0 → 用当前配置的 TTL; 配置本身是 0 就等于缓存关着, 不存
        if (ttlMs == 0) ttlMs = (DUInt32)DAtomLoad32(&s_cacheTtlMs);
        if (ttlMs == 0) return;
        if (count > DRESOLVE_MAX_ADDRS) count = DRESOLVE_MAX_ADDRS;
        DUInt64 now = DTime::MonotonicMs();
        DMutexLockGuard g(m_cacheMtx);
        DInt32 victim = 0;
        DUInt64 oldestExp = m_cache[0].expiresMs;
        for (DInt32 i = 0; i < kCacheSize; i++)
        {
            // 优先复用同 hostname slot.
            if (m_cache[i].expiresMs > now && DStdLib::strcmp(m_cache[i].hostname, hostname) == 0)
            {
                victim = i;
                break;
            }
            if (m_cache[i].expiresMs < oldestExp)
            {
                oldestExp = m_cache[i].expiresMs;
                victim = i;
            }
        }
        DUInt32 hn = (DUInt32)DStdLib::strlen(hostname);
        if (hn + 1 > sizeof(m_cache[victim].hostname)) hn = sizeof(m_cache[victim].hostname) - 1;
        DStdLib::memcpy(m_cache[victim].hostname, hostname, hn);
        m_cache[victim].hostname[hn] = 0;
        for (DInt32 k = 0; k < count; k++)
            m_cache[victim].addrs[k] = addrs[k];
        m_cache[victim].count = count;
        m_cache[victim].expiresMs = now + ttlMs;
    }

    static ResolverPool* Instance()
    {
        // 实例的读取和发布都守同一把锁, 不能在锁外读取普通指针.
        DMutexLockGuard g(s_resolverPoolInitLock);
        if (s_instance == NULL)
        {
            s_instance = ::new (DNewNothrow) ResolverPool();
            if (s_instance != NULL)
            {
                DAtomStoreRelease32(&s_hasInstance, 1);
                DCoPreparedPost::RegisterPoolShutdown(&ResolverPool::Shutdown);
            }
        }
        return s_instance;
    }

    static DVoid FlushCacheIfCreated()
    {
        if (DAtomLoad32(&s_hasInstance) == 0) return;
        DMutexLockGuard g(s_resolverPoolInitLock);
        if (s_instance != NULL) s_instance->FlushCache();
    }

    static DVoid Shutdown()
    {
        if (DAtomLoad32(&s_hasInstance) == 0) return;
        ResolverPool* pool = NULL;
        {
            DMutexLockGuard g(s_resolverPoolInitLock);
            pool = s_instance;
            s_instance = NULL;
            DAtomStoreRelease32(&s_hasInstance, 0);
        }
        delete pool;
    }

private:
    static ResolverPool* s_instance;
    static DAtomInt32 s_hasInstance;
    DResolveJob* m_head;
    DResolveJob* m_tail;
    DMutexLock m_mtx;
    DCondVar m_cv;
    DBool m_started;
    DBool m_stop;
    DUInt32 m_workerTids[kMaxWorkers];
    DInt32 m_workerCount;
    DAtomInt32 m_workersAlive;

    // TTL cache. 用 fixed array 而非 hash map 因 entries 少 (64) +
    // 线性扫 cache-friendly. 多线程访问独立 mutex 避免堵塞 worker queue.
    struct CacheEntry
    {
        char hostname[256];
        DSockAddr addrs[DRESOLVE_MAX_ADDRS];
        DInt32 count;
        DUInt64 expiresMs;  // 0 = empty slot
    };
    static const DInt32 kCacheSize = 64;
    CacheEntry m_cache[kCacheSize];
    DMutexLock m_cacheMtx;

    D_DISALLOW_COPY_AND_ASSIGN(ResolverPool)

    DResolveJob* _Take()
    {
        DMutexLockGuard g(m_mtx);
        while (m_head == NULL && !m_stop)
        {
            m_cv.Wait();
        }
        if (m_head == NULL) return NULL;
        DResolveJob* j = m_head;
        m_head = j->next;
        if (m_head == NULL) m_tail = NULL;
        return j;
    }

    DVoid _RunForward(DResolveJob* j)
    {
        j->ok = false;
        j->count = 0;
        // 先看 hostname 本身是不是 IP 字面量 (绕开 DNS).
        DSockAddr lit = DSockAddr::Parse(j->hostname, 0);
        if (lit.IsValid())
        {
            j->addrs[0] = lit;
            j->count = 1;
        }
        else
        {
            // 走 DNS (两族都查, 整表进缓存; family 过滤在取时做).
            DAddrInfo* head = DNetAPI::Resolve(j->hostname, 0, 0);
            for (DAddrInfo* p = head; p != NULL && j->count < DRESOLVE_MAX_ADDRS; p = p->next)
            {
                if (!p->addr.IsValid()) continue;
                // getaddrinfo 偶尔按 socktype 重复同一地址, 去重.
                DBool dup = false;
                for (DInt32 k = 0; k < j->count && !dup; k++)
                    dup = j->addrs[k].SameIP(p->addr);
                if (dup) continue;
                j->addrs[j->count++] = p->addr;
            }
            delete head;
            if (j->count > 0) Insert(j->hostname, j->addrs, j->count);
        }
        j->count = _FilterFamily(j->addrs, j->count, j->family);
        j->ok = j->count > 0;
    }

    DVoid _RunReverse(DResolveJob* j)
    {
        j->ok = DNetAPI::ReverseLookup(j->addrs[0], j->hostname, (DInt32)sizeof(j->hostname), j->nameRequired);
        if (!j->ok) j->hostname[0] = 0;
    }

    static DVoid* DX86_CCALL _WorkerEntry(DVoid* arg)
    {
        ResolverPool* self = (ResolverPool*)arg;
        for (;;)
        {
            DResolveJob* j = self->_Take();
            if (j == NULL) break;
            DBool held = j->testHold;  // 先取出来: 投出去之后 j 可能已被 loop 线程释放
            while (held && DAtomLoad32(&s_testHoldRelease) == 0)
                DThread::SleepMs(1);

            if (!held && DAtomLoadAcquire32(&j->aborted) != 0)
            {
                j->ok = false;
                j->count = 0;
                if (j->kind == 1) j->hostname[0] = 0;
            }
            else if (j->kind == 0)
                self->_RunForward(j);
            else
                self->_RunReverse(j);

            // 仍在 live-loop 锁内检查目标存活; 完成投递不再向 worker 分配器申请节点.
            if (held) DMemAlloc::SetCurrentAllocator(j->testCompletionAllocator);
            DVoid* completionPost = j->completionPost;
            j->completionPost = NULL;  // 发布后 loop 可以立即释放 job.
            if (!DCoPreparedPost::TryPost(j->loop, completionPost))
            {
                DCoPreparedPost::Discard(completionPost);
                _ReleaseJob(j);
            }
            if (held)
            {
                DMemAlloc::SetCurrentAllocator(DUSE_MAIN);
                DAtomStore32(&s_testHeldDone, 1);
            }
        }
        DAtomFetchSub32(&self->m_workersAlive, 1);
        return NULL;
    }
};

ResolverPool* ResolverPool::s_instance = NULL;
DAtomInt32 ResolverPool::s_hasInstance = 0;
struct _ResolverPoolReaper
{
    _ResolverPoolReaper() = default;
    ~_ResolverPoolReaper()
    {
        ResolverPool::Shutdown();
    }
    D_DISALLOW_COPY_AND_ASSIGN(_ResolverPoolReaper)
};
static _ResolverPoolReaper s_resolverPoolReaper;

// 回调式完成 (loop 线程): 摘 owner 的 pending 链, 未被 Cancel 就派发.
DVoid _OnJobDoneCallback(DVoid* arg)
{
    if (arg == NULL) return;
    DResolveJob* j = (DResolveJob*)arg;
    if (j->owner != NULL) j->owner->_Unlink(j);
    if (!j->cancelled)
    {
        if (j->kind == 1)
        {
            if (j->vcb != NULL) j->vcb(j->ok, j->hostname, j->userUd);
        }
        else if (j->lcb != NULL)
        {
            j->lcb(j->ok, j->addrs, j->ok ? j->count : 0, j->userUd);
        }
        else if (j->rcb != NULL)
        {
            char ip[64];
            ip[0] = 0;
            if (j->ok)
            {
                DStringA s = _PickSingle(j->addrs, j->count).IPString();
                DStdLib::snprintf(ip, sizeof(ip), "%s", s.GetStr());
            }
            j->rcb(j->ok, ip, j->userUd);
        }
    }
    _ReleaseJob(j);
}

// 协程式的结果槽, 在等待的协程栈上. 只有抢到 j->waiter 的那一路才写它 (那时协程一定还挂在 _CoWait 里);
// 抢输的一路一个字节都不碰 (台账 §8.5: 以前 CAS 字也在这里, 超时 / 取消把协程唤醒走以后 worker 才做完,
// 完成回调就去 CAS 一块已经失效的栈).
struct ResolveCoState
{
    DCoroutine* coro;
    DSockAddr* out;  // 正向输出
    DInt32 maxOut;
    DInt32 count;
    char* hostOut;  // 反向输出
    DUInt32 hostCap;
    DBool ok;
    DBool done;
};

DVoid _OnJobDoneCoro(DVoid* arg)
{
    if (arg == NULL) return;
    DResolveJob* j = (DResolveJob*)arg;
    if (DCoIOWaiterClaim(&j->waiter))
    {
        ResolveCoState* s = (ResolveCoState*)j->userUd;  // 抢到了: 协程一定还挂着, 结果槽有效
        s->ok = j->ok;
        if (j->ok)
        {
            if (s->out != NULL)
            {
                DInt32 n = j->count > s->maxOut ? s->maxOut : j->count;
                for (DInt32 k = 0; k < n; k++)
                    s->out[k] = j->addrs[k];
                s->count = n;
            }
            if (s->hostOut != NULL && s->hostCap > 0)
            {
                DUInt32 n = (DUInt32)DStdLib::strlen(j->hostname);
                if (n + 1 > s->hostCap) n = s->hostCap - 1;
                DStdLib::memcpy(s->hostOut, j->hostname, n);
                s->hostOut[n] = 0;
            }
        }
        s->done = true;
        if (s->coro != NULL && !s->coro->IsDone()) s->coro->Resume();
    }
    _ReleaseJob(j);  // 抢输了 (超时 / 取消先到, 协程已经走了) 就只放手, 不碰它的栈
}

DVoid _OnResolveTimeoutCb(DVoid* ud)
{
    // ud 是 job. 定时器只会在协程还挂着时触发 (它醒来收尾时 CancelTimer), 那时 job 至少还有它那一份.
    if (ud == NULL) return;
    DResolveJob* j = (DResolveJob*)ud;
    if (!DCoIOWaiterClaim(&j->waiter)) return;
    DAtomStoreRelease32(&j->aborted, 1);
    ResolveCoState* s = (ResolveCoState*)j->userUd;
    s->ok = false;
    s->done = true;
    if (s->coro != NULL && !s->coro->IsDone()) s->coro->Resume();
}

DResolveJob* _NewJob(DEventLoop* loop, DInt32 kind)
{
    DResolveJob* j = (DResolveJob*)DALLOC(DSizeOf(DResolveJob));
    if (j == NULL) return NULL;
    DStdLib::memset(j, 0, DSizeOf(DResolveJob));
    j->kind = kind;
    j->loop = loop;
    DAtomStore32(&j->refs, 1);  // 完成方那一份; 协程式在 _CoWait 里再加协程那一份
    return j;
}

DVoid _CopyHostname(DResolveJob* j, const char* hostname)
{
    if (j == NULL || hostname == NULL) return;
    DUInt32 n = (DUInt32)DStdLib::strlen(hostname);
    if (n + 1 > sizeof(j->hostname)) n = sizeof(j->hostname) - 1;
    DStdLib::memcpy(j->hostname, hostname, n);
    j->hostname[n] = 0;
}

// 字面量 IP 直通 + 缓存快路径 (调用线程同步完成, 不提交 worker): 返个数. *isLiteral = 文本本身是 IP.
// 字面量与 family 不合 → 0 且 *isLiteral=true (调用方据此不再查 DNS).
DInt32 _LiteralOrCache(const char* hostname, DInt32 family, DSockAddr* out, DInt32 maxOut, DBool* isLiteral)
{
    *isLiteral = false;
    DSockAddr lit = DSockAddr::Parse(hostname, 0);
    if (lit.IsValid())
    {
        *isLiteral = true;
        if (family == DIPRESOLVE_V4 && !lit.IsV4()) return 0;
        if (family == DIPRESOLVE_V6 && !lit.IsV6()) return 0;
        out[0] = lit;
        return 1;
    }
    ResolverPool* pool = ResolverPool::Instance();
    return pool != NULL ? pool->TryLookup(hostname, family, out, maxOut) : 0;
}

// 协程式 Co* 的公共骨架: 提交 job, 带超时 + 取消等结果. 返 s.ok.
DBool _CoWait(DEventLoop* loop, DResolveJob* j, ResolveCoState* s, DCoroutine* co, DUInt32 timeoutMs)
{
    s->coro = co;
    s->ok = false;
    s->done = false;
    if (loop == NULL)
    {
        _ReleaseJob(j);
        return false;
    }
    j->completionPost = DCoPreparedPost::Prepare(_OnJobDoneCoro, j);
    if (j->completionPost == NULL)
    {
        _ReleaseJob(j);
        return false;
    }
    DCoIOWaiterInit(&j->waiter, co, DScheduler::Current(), loop);
    DCoIOCancelReservation cancel(&j->waiter);
    if (!cancel.IsReady())
    {
        _ReleaseJob(j);
        return false;
    }
    j->onDone = &_OnJobDoneCoro;
    j->userUd = s;
    // 有限等待的计时器必须在发布作业前准备好; 失败时不能退化为无限等待.
    if (timeoutMs > 0)
    {
        j->waiter.timer_id = loop->AddTimer(timeoutMs, _OnResolveTimeoutCb, j);
        if (j->waiter.timer_id == 0)
        {
            _ReleaseJob(j);
            return false;
        }
    }
    DAtomStore32(&j->refs, 2);  // 完成回调一份 + 本协程一份 (醒来收完尾才放, 超时 / 取消回调因此总能读 job)
    ResolverPool* pool = ResolverPool::Instance();
    if (pool == NULL || !pool->Submit(j))
    {
        if (j->waiter.timer_id != 0) loop->CancelTimer(j->waiter.timer_id);
        DAtomStore32(&j->refs, 1);
        _ReleaseJob(j);
        return false;
    }

    // Phase 196: arm cancel listener (当前协程挂的 DCancelToken).
    DCancelListenerNode listener;
    DBool listener_added = DCoIOWaiterArmCancel(&j->waiter, co, &listener);

    if (!s->done) DCoroutine::Yield();

    DCoIOWaiterDisarmCancel(co, &listener, listener_added);
    if (!s->done || co->IsCancelled())
    {
        DAtomStoreRelease32(&j->aborted, 1);
    }
    if (j->waiter.timer_id != 0 && loop != NULL)
    {
        loop->CancelTimer(j->waiter.timer_id);
    }
    _ReleaseJob(j);  // 此后不再碰 j: 超时 / 取消先到时完成回调还没跑, 由它放最后一份
    if (co->IsCancelled()) return false;
    return s->ok;
}

}  // namespace


DVoid DAsyncResolver::TestHoldNextJob(DBool hold, DUInt32 completionAllocator)
{
    if (hold)
    {
        DAtomStore32(&s_testHeldDone, 0);
        DAtomStore32(&s_testCompletionAllocator, (DInt32)completionAllocator);
        DAtomStore32(&s_testHoldRelease, 0);
        DAtomStore32(&s_testHoldArm, 1);
    }
    else
    {
        DAtomStore32(&s_testHoldArm, 0);
        DAtomStore32(&s_testHoldRelease, 1);
    }
}

DBool DAsyncResolver::TestHeldJobFinished()
{
    return DAtomLoad32(&s_testHeldDone) != 0;
}

DVoid DAsyncResolver::TestFailNextWorkerStart()
{
    DAtomStore32(&s_testFailWorkerStart, 1);
}

DAsyncResolver::DAsyncResolver(DEventLoop* loop) : m_loop(loop), m_pending(NULL) {}

DAsyncResolver::~DAsyncResolver()
{
    Cancel();
}

DVoid DAsyncResolver::Cancel()
{
    DResolveJob* j = m_pending;
    m_pending = NULL;
    while (j != NULL)
    {
        DResolveJob* nx = j->ownerNext;
        j->cancelled = true;
        DAtomStoreRelease32(&j->aborted, 1);
        j->owner = NULL;
        j->ownerNext = NULL;
        _ReleaseJob(j);
        j = nx;
    }
}

DVoid DAsyncResolver::_Unlink(DResolveJob* j)
{
    if (j == NULL) return;
    DBool unlinked = false;
    DResolveJob** pp = &m_pending;
    while (*pp != NULL)
    {
        if (*pp == j)
        {
            *pp = j->ownerNext;
            unlinked = true;
            break;
        }
        pp = &(*pp)->ownerNext;
    }
    j->owner = NULL;
    j->ownerNext = NULL;
    if (unlinked) _ReleaseJob(j);
}

// 回调式提交: 挂 pending 链 (Cancel 用) 再进 worker 队列 / 直接 Post (结果已就绪).
DVoid DAsyncResolver::_Submit(DResolveJob* j, DBool ready)
{
    if (j == NULL) return;
    j->onDone = &_OnJobDoneCallback;
    if (m_loop != NULL)
    {
        j->completionPost = DCoPreparedPost::Prepare(j->onDone, j);
        if (j->completionPost == NULL)
        {
            j->ok = false;
            j->count = 0;
            _OnJobDoneCallback(j);
            return;
        }
    }
    DAtomFetchAdd32(&j->refs, 1);
    j->owner = this;
    j->ownerNext = m_pending;
    m_pending = j;
    if (j->ok || ready)
    {
        // 字面量 / 缓存命中: 结果已就绪, 只需 hop 回 loop 线程 (保留 "callback 在 loop 线程" 语义).
        if (m_loop != NULL)
        {
            DVoid* completionPost = j->completionPost;
            j->completionPost = NULL;
            if (!DCoPreparedPost::TryPost(m_loop, completionPost))
            {
                DCoPreparedPost::Discard(completionPost);
                _ReleaseJob(j);
            }
        }
        else
            _OnJobDoneCallback(j);
        return;
    }
    ResolverPool* pool = m_loop != NULL ? ResolverPool::Instance() : NULL;
    if (pool == NULL || !pool->Submit(j))
    {
        j->ok = false;
        j->count = 0;
        if (m_loop != NULL)
        {
            DVoid* completionPost = j->completionPost;
            j->completionPost = NULL;
            if (!DCoPreparedPost::TryPost(m_loop, completionPost))
            {
                DCoPreparedPost::Discard(completionPost);
                _ReleaseJob(j);
            }
        }
        else
            _OnJobDoneCallback(j);
    }
}

DVoid DAsyncResolver::Resolve(const char* hostname, DResolveCallback cb, DVoid* ud)
{
    if (hostname == NULL || cb == NULL) return;
    DResolveJob* j = _NewJob(m_loop, 0);
    if (j == NULL) return;
    _CopyHostname(j, hostname);
    j->family = DIPRESOLVE_WHATEVER;
    j->rcb = cb;
    j->userUd = ud;
    DBool literal = false;
    j->count = _LiteralOrCache(hostname, j->family, j->addrs, DRESOLVE_MAX_ADDRS, &literal);
    j->ok = j->count > 0;
    _Submit(j);
}

DVoid DAsyncResolver::ResolveAll(const char* hostname, DInt32 family, DResolveListCallback cb, DVoid* ud)
{
    if (hostname == NULL || cb == NULL) return;
    DResolveJob* j = _NewJob(m_loop, 0);
    if (j == NULL) return;
    _CopyHostname(j, hostname);
    j->family = family;
    j->lcb = cb;
    j->userUd = ud;
    DBool literal = false;
    j->count = _LiteralOrCache(hostname, family, j->addrs, DRESOLVE_MAX_ADDRS, &literal);
    j->ok = j->count > 0;
    if (!j->ok && literal)
    {
        // 字面量但族不合: 不查 DNS, 直接回失败.
        _Submit(j, true);
        return;
    }
    _Submit(j);
}

DVoid DAsyncResolver::Reverse(const DSockAddr& addr, DBool nameRequired, DReverseCallback cb, DVoid* ud)
{
    if (cb == NULL) return;
    DResolveJob* j = _NewJob(m_loop, 1);
    if (j == NULL) return;
    j->addrs[0] = addr;
    j->count = 1;
    j->nameRequired = nameRequired;
    j->vcb = cb;
    j->userUd = ud;
    if (!addr.IsValid())
    {
        j->ok = false;
        _Submit(j, true);
        return;
    }
    _Submit(j);
}

DBool DAsyncResolver::CoResolve(const char* hostname, char* ipOut, DUInt32 bufSize, DUInt32 timeoutMs)
{
    if (ipOut != NULL && bufSize > 0) ipOut[0] = 0;
    if (hostname == NULL || ipOut == NULL || bufSize < 16) return false;
    DSockAddr addrs[DRESOLVE_MAX_ADDRS];
    DInt32 n = CoResolveAll(hostname, addrs, DRESOLVE_MAX_ADDRS, DIPRESOLVE_WHATEVER, timeoutMs);
    if (n <= 0) return false;
    DStringA s = _PickSingle(addrs, n).IPString();
    DUInt32 len = (DUInt32)s.GetDataLength();
    if (len + 1 > bufSize) return false;  // 装不下 (v6 最长 45 字符): 宁可失败也不截成错 IP
    DStdLib::memcpy(ipOut, s.GetStr(), len);
    ipOut[len] = 0;
    return true;
}

// ---- DNS 缓存的控制与观测 (internal issue tracker) ----
// 缓存本身早就有了 (60 秒 TTL, 带地址族过滤), 但一直**没有任何测试**, 也没法从外面看它有没有命中。
// 下面这几个就是为了让"缓存真的在工作"这件事可以被断言, 而不是靠计时猜。
DVoid DAsyncResolver::SetCacheTtlMs(DUInt32 ms)
{
    DAtomStore32(&s_cacheTtlMs, (DInt32)ms);
}

DUInt32 DAsyncResolver::GetCacheTtlMs()
{
    return (DUInt32)DAtomLoad32(&s_cacheTtlMs);
}

DVoid DAsyncResolver::FlushCache()
{
    ResolverPool::FlushCacheIfCreated();
}

DInt32 DAsyncResolver::GetCacheHits()
{
    return DAtomLoad32(&s_cacheHits);
}

DInt32 DAsyncResolver::GetCacheMisses()
{
    return DAtomLoad32(&s_cacheMisses);
}

DVoid DAsyncResolver::ResetCacheStats()
{
    DAtomStore32(&s_cacheHits, 0);
    DAtomStore32(&s_cacheMisses, 0);
}

DInt32 DAsyncResolver::CoResolveAll(const char* hostname, DSockAddr* out, DInt32 maxOut, DInt32 family,
                                    DUInt32 timeoutMs)
{
    DCoroutine* co = DCoroutine::Current();
    if (co == NULL || hostname == NULL || out == NULL || maxOut <= 0) return 0;
    if (co->IsCancelled()) return 0;

    // 字面量 IP 直通 / 缓存快路径 — 调用线程同步完成, 不 yield, 不依赖 worker 时序
    // (修过的 Windows CI 案例: 字面量 "127.0.0.1" 曾必须等 worker, 时序敏感时协程超时).
    DBool literal = false;
    DInt32 n = _LiteralOrCache(hostname, family, out, maxOut, &literal);
    if (n > 0) return n;
    if (literal) return 0;  // 字面量但族不合 (curl -6 http://1.2.3.4/): 不查 DNS

    ResolveCoState s;
    s.out = out;
    s.maxOut = maxOut;
    s.count = 0;
    s.hostOut = NULL;
    s.hostCap = 0;
    DResolveJob* j = _NewJob(m_loop, 0);
    if (j == NULL) return 0;
    _CopyHostname(j, hostname);
    j->family = family;
    if (!_CoWait(m_loop, j, &s, co, timeoutMs)) return 0;
    return s.count;
}

DBool DAsyncResolver::CoReverse(const DSockAddr& addr, char* hostOut, DUInt32 bufSize, DUInt32 timeoutMs,
                                DBool nameRequired)
{
    DCoroutine* co = DCoroutine::Current();
    if (co == NULL || hostOut == NULL || bufSize < 2 || !addr.IsValid()) return false;
    hostOut[0] = 0;
    if (co->IsCancelled()) return false;

    ResolveCoState s;
    s.out = NULL;
    s.maxOut = 0;
    s.count = 0;
    s.hostOut = hostOut;
    s.hostCap = bufSize;
    DResolveJob* j = _NewJob(m_loop, 1);
    if (j == NULL) return false;
    j->addrs[0] = addr;
    j->count = 1;
    j->nameRequired = nameRequired;
    return _CoWait(m_loop, j, &s, co, timeoutMs);
}

DVoid DAsyncResolver::SetWorkerCount(DInt32 count)
{
    if (count < 1) count = 1;
    if (count > ResolverPool::kMaxWorkers) count = ResolverPool::kMaxWorkers;
    DAtomStore32(&s_desiredWorkers, count);
}

DInt32 DAsyncResolver::GetWorkerCount()
{
    return DAtomLoad32(&s_desiredWorkers);
}
