//
//  DScheduler.h
//
//  把多个 DCoroutine 跑在一个 DEventLoop 上. 协程内部"co_await IO" 风格:
//  Read/Sleep 等异步操作内部 yield, 操作完成时 scheduler resume.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DAtomic.h"


class DEventLoop;
class DCoroutine;
template <typename T>
class DFuture;


// ----------------------------------------------------------------------------
// DScheduler — 协程调度器, 跟 DEventLoop 配对.
//
// 用法:
//   DEventLoop loop;
//   DScheduler sched(&loop);
//   sched.Spawn(my_coro_fn, my_arg);   // 启动一个协程
//   sched.Spawn(...);                   // 多个
//   loop.Run();                         // 协程在 loop 内交替跑
//
// 协程内可调:
//   DScheduler::Sleep(ms)  — 让出 loop ms 毫秒
//   DScheduler::Yield()    — 让出一轮 (同 DCoroutine::Yield)
//
// 协程结束 (entry 返回), scheduler 自动 delete 协程对象 —— 不管最后是谁把它唤醒的 (调度器自己的 Spawn / Sleep
// 回调, 还是 DFuture / DChannel / 各 Co* IO 的唤醒回调)。跑完先挂进待回收链, 在调度器自己的下一个回调开头或析构时
// delete (唤醒它的那个回调返回后可能还要读 IsDone, 不能当场删)。台账 §2.31 之前只有调度器自己回调里跑完的才删,
// 其余的连 64 KB 栈一起漏掉。
//
// **约定: 析构调度器之前, 让它的协程都跑完** —— 取消它们 (DCancelToken / 各 Co* 的超时) 并继续驱动 loop, 直到
// GetAliveCount() == 0。析构时还没跑完的协程 (挂着的, 或 Spawn 了还没轮到第一次 tick 的) 不回收: loop 的 fd 回调 /
// 定时器 / DFuture 等待表里可能还攥着它们, 日后被唤醒时对象必须还在 —— 每个连同自己的栈就此漏掉, 析构时打一条
// Warning 报个数 (台账 §2.31 第 1 组 C)。挂着的那些会被摘掉指回调度器的钩子, 日后跑完也不碰已析构的调度器, 但醒来
// 之后不能再用调度器 (Sleep / Yield 等); Spawn 了还没开跑的, loop 之后也不能再跑到 (首个 tick 会碰已析构的调度器)。
// ----------------------------------------------------------------------------
class DAPI DScheduler
{
public:
    typedef DVoid (*CoroFn)(DVoid* arg);

    explicit DScheduler(DEventLoop* loop);
    ~DScheduler();

    // 创建一个协程, 放进 ready queue 等下一次 loop tick 跑. 可从其它线程提交; 析构前须停止提交.
    // **跑 TLS 的协程 (DAsyncSSL* / DHttpClient 的 https / DHttpServer 的 HTTPS) 给 256K**: 握手 + 记录层那条链很深,
    // 默认 64K 在 mac ARM64 Debug 上实测峰值 63312 / 65520 字节 (Release 45K), 只剩 2K —— 再深几百字节就撞 guard page,
    // 表现是 GHASH 里的 SIGBUS, 看着像加解密出了错。链上的大缓冲一律放堆上。
    DBool Spawn(CoroFn fn, DVoid* arg, DUInt32 stackSize = 64 * 1024);

    // 协程内调 — 异步 sleep, 让出 ms 毫秒后 resume. 取消或准备资源失败时立即返回.
    static DVoid Sleep(DUInt32 ms);

    // 协程内调 — 让出一轮 (= Sleep(0)). 给 long-running 协程协作机会让
    // 其它 ready 协程抢占执行权.
    static DVoid Yield();

    // 当前关联的 EventLoop.
    DEventLoop* GetLoop() const
    {
        return m_loop;
    }

    // 当前 thread 的 scheduler (loop.Run 期间).
    static DScheduler* Current();

    // 当前 alive 协程数 — Spawn 后 +1, 协程 entry 返回 -1 (不管是谁唤醒的, 台账 §2.31). 给 ops / 测试
    // 看协程残留 / loop 何时可关 退出.
    DInt32 GetAliveCount() const
    {
        return DAtomLoad32(&m_aliveCount);
    }

    // 内部 — Spawn 投递的 task callback.
    static DVoid _OnSpawnTick(DVoid* ud);
    // 内部 — 协程 entry 跑完, 清理.
    static DVoid _OnTimerWake(DVoid* ud);

    // Phase 186: 外部 wake callback (DChannel / DFuture 用) 调 Resume 前,
    // 必须先 SetCurrent 把 thread-local sched 标好, 否则协程内 DScheduler::
    // Current() 返 NULL, _WaitOnQueue 等就误判 "非协程上下文".
    // 返之前的 sched, 调用方应当在 Resume 后 SetCurrent(prev) 恢复.
    static DScheduler* _SetCurrent(DScheduler* s);

    // Phase 191: Sleep 抢占式 cancel 的内部 cb. 公开仅为静态成员访问私
    // 字段 (跟 _OnTimerWake 一致, 不暴露给业务调).
    static DVoid _OnSleepCancelResume(DVoid* ud);
    static DVoid _OnSleepCancelListener(DVoid* ud);

private:
    friend class DCoroutineScope;
    friend DFuture<DInt32> DSpawnFuture(DScheduler& sched, CoroFn fn, DVoid* arg);
    DBool _TrySpawn(CoroFn fn, DVoid* arg, DUInt32 stackSize, CoroFn onStartFailure = NULL);
    template <typename T>
    friend class DFuture;
    // 内部等待组合需要区分准备失败, 避免 Sleep 立即返回后变成忙循环.
    static DBool _SleepChecked(DUInt32 ms);
    DEventLoop* m_loop;

    // 尚未结束的协程数: 提交线程增加, loop 线程减少, 跨线程读取须用原子操作.
    mutable DAtomInt32 m_aliveCount;

    // 台账 §2.31: 还没跑完的协程 (CoroBundle 双链, 首个 tick 时挂上) / 跑完待 delete 的 (单链)。类型定义在 .cpp。
    DVoid* m_live;
    DVoid* m_zombies;

    static DVoid _OnCoroDone(DCoroutine* co, DVoid* ud);  // DCoroutine 的 done-hook
    DVoid _ReapZombies();

    DScheduler(const DScheduler&);
    DScheduler& operator=(const DScheduler&);
};
