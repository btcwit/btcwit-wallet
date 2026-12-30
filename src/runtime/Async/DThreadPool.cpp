//
//  DThreadPool.cpp — 通用计算线程池. 见 DThreadPool.h.
//

#include "DThreadPool.h"
#include "Base/DAPI.h"
#include "Base/DMemAlloc.h"
#include "Base/DNew.h"


// ============================================================================
// DThreadPoolFuture
// ============================================================================

DThreadPoolFuture::DThreadPoolFuture()
    : m_cv(m_mtx),
      m_ready(false),
      m_result(NULL)
{
    DAtomStore32(&m_refs, 1);
}

DThreadPoolFuture::~DThreadPoolFuture()
{
}

DVoid DThreadPoolFuture::_Ref()
{
    DAtomFetchAdd32(&m_refs, 1);
}

DVoid DThreadPoolFuture::Release()
{
    if (DAtomFetchSub32(&m_refs, 1) == 1)
    {
        DVoid* storage = ((DVoid**)this)[-1];
        this->~DThreadPoolFuture();
        DFREE(storage);
    }
}

DVoid DThreadPoolFuture::_Complete(DVoid* result)
{
    DMutexLockGuard g(m_mtx);
    m_result = result;
    m_ready = true;
    m_cv.NotifyAll();
}

DBool DThreadPoolFuture::Wait(DUInt32 timeoutMs)
{
    DMutexLockGuard g(m_mtx);
    if (timeoutMs == 0)
    {
        // 无限等: 循环 (DCondVar::Wait 默认 5s 超时, 醒了再 check, spurious-safe)。
        while (!m_ready) m_cv.Wait();
        return true;
    }
    DUInt64 deadline = DBaseAPI::MonotonicMs() + timeoutMs;
    while (!m_ready)
    {
        DUInt64 now = DBaseAPI::MonotonicMs();
        if (now >= deadline) break;
        m_cv.Wait((DUInt32)(deadline - now));
    }
    return m_ready;
}

DBool DThreadPoolFuture::IsReady()
{
    DMutexLockGuard g(m_mtx);
    return m_ready;
}

DVoid* DThreadPoolFuture::Get()
{
    DMutexLockGuard g(m_mtx);
    return m_ready ? m_result : NULL;
}


// ============================================================================
// DThreadPool
// ============================================================================

DUInt32 DThreadPool::DefaultWorkerCount()
{
    DUInt32 cpu = DBaseAPI::GetCPUCount();
    if (cpu < 2) cpu = 2;
    if (cpu > 8) cpu = 8;
    return cpu;
}

DThreadPool::DThreadPool(DUInt32 workerCount)
    : m_aliveWorkers(0),
      m_workerCount(workerCount < 1 ? 1 : workerCount),
      m_spawnedWorkers(0),
      m_tids(NULL),
      m_started(false),
      m_stop(false),
      m_head(NULL),
      m_tail(NULL),
      m_pending(0),
      m_cvWork(m_mtx),
      m_cvIdle(m_mtx)
{
    // 数组字节数和有符号存活计数都必须可表示, 在乘法和分配之前拒绝.
    if (m_workerCount > 0x7FFFFFFFu || (DSizeT)m_workerCount > ((DSizeT)-1) / DSizeOf(DUInt32))
    {
        m_workerCount = 0;
        return;
    }
    m_tids = (DUInt32*)DALLOC(sizeof(DUInt32) * m_workerCount);
}

DThreadPool::~DThreadPool()
{
    Stop();
    if (m_tids != NULL)
    {
        DFREE(m_tids);
        m_tids = NULL;
    }
}

DBool DThreadPool::Start()
{
    DUInt32 targetCount = 0;
    {
        DMutexLockGuard g(m_mtx);
        if (m_started) return true;
        if (m_tids == NULL || m_workerCount == 0) return false;
        m_stop = false;
        m_started = true;
        m_spawnedWorkers = 0;
        targetCount = m_workerCount;
        for (DUInt32 i = 0; i < targetCount; ++i)
            m_tids[i] = 0;
    }
    DUInt32 startedCount = 0;
    for (DUInt32 i = 0; i < targetCount; ++i)
    {
        DAtomInc32(&m_aliveWorkers);  // 先记再起: 免得 worker 抢先退出时计数变负
        DUInt32 tid = 0;
        if (!DThread::Create(&DThreadPool::_WorkerEntry, this, &tid))
        {
            // 第 i 个起不来: 停止继续创建, 本轮只运行已拉起的 startedCount 个, 但保留 m_workerCount 配置容量.
            DAtomDec32(&m_aliveWorkers);
            break;
        }
        DMutexLockGuard g(m_mtx);
        m_tids[startedCount] = tid;
        startedCount++;
        m_spawnedWorkers = startedCount;
    }
    if (startedCount == 0)
    {
        DMutexLockGuard g(m_mtx);
        Job* j = m_head;
        while (j != NULL)
        {
            Job* nx = j->next;
            if (j->fut != NULL)
            {
                j->fut->_Complete(NULL);
                j->fut->Release();
            }
            m_pending--;
            DFREE(j);
            j = nx;
        }
        m_head = NULL;
        m_tail = NULL;
        m_spawnedWorkers = 0;
        m_started = false;
        if (m_pending == 0) m_cvIdle.NotifyAll();
        return false;
    }
    return true;
}

DVoid DThreadPool::Stop()
{
    DUInt32 toJoin = 0;
    {
        DMutexLockGuard g(m_mtx);
        if (!m_started) return;
        // 丢弃未开始的任务: 完成其 future (NULL 结果) 唤醒等待方, 平衡 pending。
        Job* j = m_head;
        while (j != NULL)
        {
            Job* nx = j->next;
            if (j->fut != NULL)
            {
                j->fut->_Complete(NULL);
                j->fut->Release();
            }
            m_pending--;
            DFREE(j);
            j = nx;
        }
        m_head = NULL;
        m_tail = NULL;
        m_stop = true;
        toJoin = m_spawnedWorkers;
        m_cvWork.NotifyAll();
        if (m_pending == 0) m_cvIdle.NotifyAll();
    }
    // join: 正在跑的任务跑完后 worker 退出。WaitFinish 内部已回收句柄。
    for (DUInt32 i = 0; i < toJoin; ++i)
    {
        if (m_tids[i] != 0)
        {
            DThread::WaitFinish(m_tids[i], D_INFINITE);
            m_tids[i] = 0;
        }
    }
    // 线程 ID 可复用, join 的返回值不能代替本池 worker 的退出确认。
    // 不设超时: 仍在执行的用户回调可能访问池/停止标记, 此时释放状态会 UAF。
    while (DAtomLoad32(&m_aliveWorkers) > 0)
        DThread::SleepMs(1);
    DMutexLockGuard g(m_mtx);
    m_spawnedWorkers = 0;
    m_started = false;
}

DBool DThreadPool::StopGracefully(DUInt32 timeoutMs)
{
    DBool drained = WaitIdle(timeoutMs);
    Stop();
    return drained;
}

DVoid DThreadPool::Post(DThreadPoolTask fn, DVoid* arg)
{
    TryPost(fn, arg);
}

DBool DThreadPool::TryPost(DThreadPoolTask fn, DVoid* arg)
{
    return _Enqueue(fn, arg, NULL);
}

DThreadPoolFuture* DThreadPool::Submit(DThreadPoolTask fn, DVoid* arg)
{
    if (fn == NULL) return NULL;
    // DMutexLock/DCondVar 要求 16 字节对齐，Win32 的 HeapAlloc 只保证 8 字节。
    const DSizeT alignment = alignof(DThreadPoolFuture);
    DVoid* storage = DALLOC(sizeof(DThreadPoolFuture) + alignment - 1 + sizeof(DVoid*));
    if (storage == NULL) return NULL;
    DSizeT aligned = ((DSizeT)storage + sizeof(DVoid*) + alignment - 1) & ~(alignment - 1);
    DThreadPoolFuture* f = (DThreadPoolFuture*)aligned;
    ((DVoid**)f)[-1] = storage;
    DNewAt(f) DThreadPoolFuture();
    if (!_Enqueue(fn, arg, f))
    {
        f->Release();
        return NULL;
    }
    return f;
}

DBool DThreadPool::_Enqueue(DThreadPoolTask fn, DVoid* arg, DThreadPoolFuture* fut)
{
    if (fn == NULL) return false;
    Job* j = (Job*)DALLOC(sizeof(Job));
    if (j == NULL) return false;
    j->fn = fn;
    j->arg = arg;
    j->fut = fut;
    j->next = NULL;

    DMutexLockGuard g(m_mtx);
    if (!m_started || m_stop)
    {
        DFREE(j);
        return false;
    }
    // 只有接受成功才转移内部引用和 arg 的执行责任。
    if (fut != NULL) fut->_Ref();
    if (m_tail == NULL)
        m_head = j;
    else
        m_tail->next = j;
    m_tail = j;
    m_pending++;
    m_cvWork.Notify();
    return true;
}

DThreadPool::Job* DThreadPool::_Take()
{
    DMutexLockGuard g(m_mtx);
    while (m_head == NULL && !m_stop) m_cvWork.Wait();
    if (m_head == NULL) return NULL;  // stop && empty
    Job* j = m_head;
    m_head = j->next;
    if (m_head == NULL) m_tail = NULL;
    return j;
}

DVoid DThreadPool::_OnJobDone()
{
    DMutexLockGuard g(m_mtx);
    m_pending--;
    if (m_pending == 0) m_cvIdle.NotifyAll();
}

DBool DThreadPool::WaitIdle(DUInt32 timeoutMs)
{
    DMutexLockGuard g(m_mtx);
    if (timeoutMs == 0)
    {
        while (m_pending > 0) m_cvIdle.Wait();
        return true;
    }
    DUInt64 deadline = DBaseAPI::MonotonicMs() + timeoutMs;
    while (m_pending > 0)
    {
        DUInt64 now = DBaseAPI::MonotonicMs();
        if (now >= deadline) break;
        m_cvIdle.Wait((DUInt32)(deadline - now));
    }
    return m_pending == 0;
}

DVoid* DX86_CCALL DThreadPool::_WorkerEntry(DVoid* arg)
{
    DThreadPool* self = (DThreadPool*)arg;
    for (;;)
    {
        Job* j = self->_Take();
        if (j == NULL) break;

        DVoid* r = (j->fn != NULL) ? j->fn(j->arg) : NULL;
        if (j->fut != NULL)
        {
            j->fut->_Complete(r);
            j->fut->Release();  // 释放 pool 内部那份引用
        }
        DFREE(j);
        self->_OnJobDone();
    }
    // 之后不再碰 self —— 这个减一就是"本 worker 已经不会再访问池对象"的信号。
    DAtomDec32(&self->m_aliveWorkers);
    return NULL;
}
