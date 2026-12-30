//
//  DThreadPool.h — 通用计算线程池 (CPU-bound), 与事件循环解耦.
//
//  Async 里已有的 "线程池" 都是 reactor 耦合 (DEventLoopPool = N 个事件循环) 或
//  内部专用 (DAsyncFile 的 FileWorkerPool 甩 blocking IO)。这个是缺的那一块:
//  纯计算池 —— N 个 worker 线程抢一个任务队列, 给并行算法 (parallel-for) 用,
//  不需要事件循环 / 协程。
//
//  与协程世界的 DFuture<T> 区别: DFuture 是模板 + 协程耦合 (CoWait 需要协程在
//  loop 上跑); 这里的 DThreadPoolFuture 非模板、可被**任意普通线程**阻塞 Wait,
//  结果是 void* (大对象用指针)。符合本库 "不用模板类" 约定。
//
//  两种用法:
//    1) parallel-for (fire-and-forget + 屏障):
//         DThreadPool pool(4); pool.Start();
//         for (i...) pool.Post(work, &items[i]);
//         pool.WaitIdle();        // 等全部跑完
//         pool.Stop();
//    2) submit + 取结果:
//         DThreadPoolFuture* f = pool.Submit(compute, arg);
//         if (f == NULL) return;  // 投递失败
//         f->Wait();
//         void* r = f->Get();
//         f->Release();           // 调用方用完必须 Release
//
//  只依赖 Base (DThread/DMutexLock/DCondVar/DAtomic) —— Async 层基础设施。
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DThread.h"
#include "Base/DAtomic.h"

// 计算任务原型. arg 透传; 返回值 (void*) 作为结果 —— Submit 存进 future, Post 忽略。
typedef DVoid* (*DThreadPoolTask)(DVoid* arg);

class DThreadPool;

// ----------------------------------------------------------------------------
// DThreadPoolFuture — 单次结果句柄 (非模板, 引用计数, 可被普通线程阻塞 Wait)。
//   生命周期: Submit 返回时 refcount=2 (调用方 + pool 内部各 1)。worker 跑完
//   _Complete 后 Release 掉内部那份; 调用方用完 Release 掉自己那份 → 归 0 delete。
// ----------------------------------------------------------------------------
class DAPI DThreadPoolFuture
{
public:
    // 阻塞直到任务完成. timeoutMs=0 → 无限等. 返回是否已完成 (超时返 false)。
    DBool Wait(DUInt32 timeoutMs = 0);
    // 是否已完成 (非阻塞)。
    DBool IsReady();
    // 结果 (完成后有效); 未完成返 NULL。
    DVoid* Get();
    // 调用方用完释放自己持有的引用。
    DVoid Release();

private:
    friend class DThreadPool;
    friend class DTestThreadPool;  // 回归可发送不改变完成状态的条件变量通知.
    DThreadPoolFuture();
    ~DThreadPoolFuture();
    DVoid _Ref();
    DVoid _Complete(DVoid* result);  // worker 调: 存结果 + 唤醒等待方

    DAtomInt32 m_refs;
    DMutexLock m_mtx;
    DCondVar m_cv;
    DBool m_ready;
    DVoid* m_result;

    D_DISALLOW_COPY_AND_ASSIGN(DThreadPoolFuture)
};

// ----------------------------------------------------------------------------
// DThreadPool — 固定 N worker 的计算线程池。
// ----------------------------------------------------------------------------
class DAPI DThreadPool
{
public:
    // workerCount 个 worker 线程 (<1 视为 1)。构造不启动, 需显式 Start()。
    // 计数或数组字节数无法表示时, worker 数为 0, Start 返回 false.
    explicit DThreadPool(DUInt32 workerCount);

    // 无参数池的推荐默认线程数: clamp(CPU 核数, 2, 8)。
    // 纯计算型任务通常 >=核数 才吃满; >8 在普通场景收益递减只添调度噪声。
    static DUInt32 DefaultWorkerCount();
    ~DThreadPool();  // 若已 Start 自动 Stop()

    // 拉起 worker 线程。重复调用无副作用 (已启动返 true)。
    DBool Start();
    // 丢弃未开始的任务 + join 所有 worker (正在跑的任务会跑完)。已投递但未取的
    // future 会被 _Complete(NULL) 唤醒, 避免等待方 hang。
    DVoid Stop();
    // 先排空已投递任务 (WaitIdle) 再 Stop。返回是否在超时内排空。
    DBool StopGracefully(DUInt32 timeoutMs = 5000);

    // Start/Stop/StopGracefully 由外部串行控制；投递可与 Stop 并发。
    // fire-and-forget 投递。需要确认接受状态时用 TryPost。
    DVoid Post(DThreadPoolTask fn, DVoid* arg);
    // 未启动、已停止、fn=NULL 或分配失败返回 false，arg 仍由调用方持有。
    DBool TryPost(DThreadPoolTask fn, DVoid* arg);
    // 带结果投递。拒绝返回 NULL；成功返回 future，调用方 Wait/Get 后必须 Release。
    DThreadPoolFuture* Submit(DThreadPoolTask fn, DVoid* arg);

    // 阻塞直到当前所有已投递任务跑完 (parallel-for 收尾屏障)。timeoutMs=0 无限。
    DBool WaitIdle(DUInt32 timeoutMs = 0);

    DUInt32 GetWorkerCount() const
    {
        return m_workerCount;
    }
    // 还有几个 worker 没退出。Stop() 返回后必须是 0 —— 那是"没人再碰本对象"的
    // 保证, 拆状态/析构的安全前提。给诊断和测试用。
    DInt32 GetAliveWorkerCount()
    {
        return DAtomLoad32(&m_aliveWorkers);
    }  // DAtomLoad32 要非 const 指针

    // 是否正在运行 (已 Start 且未进入 Stop)
    DBool IsRunning()
    {
        DMutexLockGuard g(m_mtx);
        return m_started && !m_stop;
    }

    // 当前已投递未完成的任务数 (含队列中排队与正在 worker 线程执行的任务)
    DInt32 GetPendingCount()
    {
        DMutexLockGuard g(m_mtx);
        return m_pending;
    }

private:
    friend class DTestThreadPool;  // 回归可发送不改变 pending 的条件变量通知.
    struct Job
    {
        DThreadPoolTask fn;
        DVoid* arg;
        DThreadPoolFuture* fut;  // NULL = Post (fire-and-forget)
        Job* next;
    };

    static DVoid* DX86_CCALL _WorkerEntry(DVoid* arg);
    Job* _Take();  // 阻塞取一个 job; stop+空 返 NULL
    DBool _Enqueue(DThreadPoolTask fn, DVoid* arg, DThreadPoolFuture* fut);
    DVoid _OnJobDone();  // pending-- + idle 通知

    // 还有几个 worker 没退出。**为什么不能只靠 WaitFinish**: 它按 tid 查全局线程表,
    // 而 tid 会被 OS 复用 —— 匹配不到"未 join 且未结束"的条目就一秒不等直接返回
    // (2026-09-05 起它会返 false 告诉你这件事)。池的 Stop() 之后要拆状态, 万一 worker
    // 还在跑就是 use-after-free, 比 DNetReceiver 那次的测试红严重得多。worker 自己在
    // 退出前把这个计数减一, 那才是"没人再碰本对象"的权威信号。
    DAtomInt32 m_aliveWorkers;
    DUInt32 m_workerCount;     // 构造确定的目标容量 (构造后只读, 不被部分启动失败永久改写)
    DUInt32 m_spawnedWorkers;  // 当前一轮 Start 实际拉起的线程数 (受 m_mtx 保护)
    DUInt32* m_tids;           // [m_workerCount]
    DBool m_started;

    // m_started 及以下队列状态受 m_mtx 保护。
    DBool m_stop;
    Job* m_head;
    Job* m_tail;
    DInt32 m_pending;  // 已投递未完成 (含正在跑的)

    DMutexLock m_mtx;
    DCondVar m_cvWork;  // worker 等任务
    DCondVar m_cvIdle;  // WaitIdle 等 pending==0

    D_DISALLOW_COPY_AND_ASSIGN(DThreadPool)
};
