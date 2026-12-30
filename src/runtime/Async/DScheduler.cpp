//
//  DScheduler.cpp — 协程在 DEventLoop 上调度.
//

#include "DScheduler.h"
#include "DCoroutine.h"
#include "DEventLoop.h"
#include "DCoPreparedPost.h"
#include "DCancelToken.h"  // Phase 191: 抢占式 Sleep cancel
#include "Base/DMemAlloc.h"
#include "Base/DAtomic.h"
#include "Base/DLog.h"  // 析构时还有协程没跑完就告警 (台账 §2.31 第 1 组 C)
#include "Base/DNew.h"


// thread_local — 当前线程的 scheduler. 协程内 Sleep / GetLoop 用.
static thread_local DScheduler* g_currentSched = NULL;


// 包装: 协程 + 它绑定的 scheduler. Spawn 时进 ready queue; 首个 tick 时挂进 sched 的 live 双链、给协程装 done-hook;
// 跑完 (done-hook) 从 live 链摘下、挂进 zombie 单链 (复用 next), 由 _ReapZombies delete 协程并释放本结构 (台账 §2.31).
struct CoroBundle
{
    DCoroutine* coro;
    DScheduler* sched;
    CoroBundle* prev;
    CoroBundle* next;
    DScheduler::CoroFn onStartFailure;
    DVoid* arg;
};

// 包装: timer 唤醒数据. sleep 用. Phase 191 加 fired CAS + timer_id 抢占
// 控制 — timer 跟 cancel listener 两路谁先到谁负责 wake.
struct WakeData
{
    DCoroutine* coro;
    DScheduler* sched;
    DEventLoop* loop;  // Phase 191
    DUInt64 timer_id;  // Phase 191
    DVoid* cancelTicket;
    DAtomInt32 fired;  // Phase 191: 0=both 未 fire, 1=已被某一方 fire
};


DScheduler::DScheduler(DEventLoop* loop) : m_loop(loop), m_aliveCount(0), m_live(NULL), m_zombies(NULL) {}

DScheduler::~DScheduler()
{
    _ReapZombies();
    // 没跑完的协程 (挂着的 + Spawn 了还没开跑的) 不回收, 只报个数 —— 约定是析构前让它们跑完, 见头注释
    // (台账 §2.31 第 1 组 C, 用户 09-19 定「写契约 + 析构告警, 不回收」)。alive=N 是给测试 / grep 用的 ASCII 记号。
    const DInt32 alive = GetAliveCount();
    if (alive > 0)
    {
        DLogWarn("DScheduler",
                 "析构时还有 %d 个协程没跑完 (alive=%d), 不回收, 各自的栈一起漏掉; "
                 "析构前应先取消它们并继续驱动 loop, 直到 GetAliveCount() == 0\n",
                 alive, alive);
    }
    // 还没跑完的协程 (停机时挂着的; 回收它们是 §2.31 的后续一步): 摘掉 done-hook —— 日后万一在别的回调里跑完,
    // 不能回头碰这个已经析构的调度器 (协程本身像以前一样留着). bundle 此后没人引用, 释放.
    CoroBundle* b = (CoroBundle*)m_live;
    while (b != NULL)
    {
        CoroBundle* next = b->next;
        b->coro->SetDoneHook(NULL, NULL);
        DFREE(b);
        b = next;
    }
    m_live = NULL;
}

// 协程跑完 (DCoroutine::Resume 切回调用方之后调, 不管是谁 Resume 的): 计数减一, 从 live 链摘下, 挂进 zombie 链.
// 不在这里 delete —— Resume 的调用方返回后还可能读 IsDone(). 跑在 loop 线程上 (协程只在自己的 loop 线程上被唤醒).
DVoid DScheduler::_OnCoroDone(DCoroutine* co, DVoid* ud)
{
    (void)co;
    if (ud == NULL) return;
    CoroBundle* b = (CoroBundle*)ud;
    DScheduler* s = b->sched;
    if (s == NULL) return;
    DAtomFetchSub32(&s->m_aliveCount, 1);
    if (b->prev != NULL)
        b->prev->next = b->next;
    else
        s->m_live = b->next;
    if (b->next != NULL) b->next->prev = b->prev;
    b->prev = NULL;
    b->next = (CoroBundle*)s->m_zombies;
    s->m_zombies = b;
}

// delete 跑完的协程. 只在调度器自己的顶层回调开头 (loop 直接调的, 底下没有别的回调帧还攥着刚唤醒过的协程)
// 与析构里调.
DVoid DScheduler::_ReapZombies()
{
    CoroBundle* b = (CoroBundle*)m_zombies;
    m_zombies = NULL;
    while (b != NULL)
    {
        CoroBundle* next = b->next;
        delete b->coro;
        DFREE(b);
        b = next;
    }
}

DBool DScheduler::Spawn(CoroFn fn, DVoid* arg, DUInt32 stackSize)
{
    return _TrySpawn(fn, arg, stackSize);
}

DBool DScheduler::_TrySpawn(CoroFn fn, DVoid* arg, DUInt32 stackSize, CoroFn onStartFailure)
{
    // 把 (fn, arg) 包成协程, 投到 loop 的 task 队列等下次 loop tick 跑.
    if (m_loop == NULL || fn == NULL) return false;
    if (stackSize == 0) stackSize = 64 * 1024;
    CoroBundle* b = (CoroBundle*)DALLOC(DSizeOf(CoroBundle));
    if (b == NULL) return false;
    DVoid* ticket = DCoPreparedPost::Prepare(_OnSpawnTick, b);
    if (ticket == NULL)
    {
        DFREE(b);
        return false;
    }
    b->coro = ::new (DNewNothrow) DCoroutine(fn, arg, stackSize);
    if (b->coro == NULL)
    {
        DCoPreparedPost::Discard(ticket);
        DFREE(b);
        return false;
    }
    b->coro->SetSchedOwner(this);  // 让 Current()/Sleep 能从运行协程反查 scheduler
    b->sched = this;
    b->prev = NULL;
    b->next = NULL;
    b->onStartFailure = onStartFailure;
    b->arg = arg;
    DAtomFetchAdd32(&m_aliveCount, 1);
    DCoPreparedPost::Post(m_loop, ticket);
    return true;
}

DVoid DScheduler::_OnSpawnTick(DVoid* ud)
{
    if (ud == NULL) return;
    CoroBundle* b = (CoroBundle*)ud;
    DScheduler* s = b->sched;
    if (s == NULL || b->coro == NULL) return;
    s->_ReapZombies();  // 顶层回调开头: 先回收之前跑完的 (台账 §2.31)
    // 挂 live 链 + 装 done-hook 都在 loop 线程上做 (Spawn 可能是别的线程调的).
    b->next = (CoroBundle*)s->m_live;
    if (b->next != NULL) b->next->prev = b;
    s->m_live = b;
    b->coro->SetDoneHook(_OnCoroDone, b);

    DScheduler* prev = g_currentSched;
    g_currentSched = s;

    DCoroutine* co = b->coro;
    CoroFn failed = b->onStartFailure;
    DVoid* arg = b->arg;
    b->onStartFailure = NULL;
    co->Resume();  // 跑到协程内部第一次 Yield (或结束 —— 结束时 done-hook 已把 b 挪进 zombie 链)

    if (failed != NULL && (co->m_savedCtx == NULL || co->m_coroCtx == NULL))
    {
        failed(arg);  // 入口未执行, 由包装器完成失败通知并收回参数; Resume 后不再碰 b / s.
    }

    g_currentSched = prev;
    // 没跑完: 协程 Yield 后等再被 resume (Sleep 的 timer / 各种唤醒回调); 跑完由 done-hook 接手.
}

DVoid DScheduler::_OnTimerWake(DVoid* ud)
{
    if (ud == NULL) return;
    WakeData* w = (WakeData*)ud;
    // Phase 191: 抢 fire CAS. 输给 cancel listener → 不 Resume / 不 free
    // (resume cb 走 listener Post 路径会处理 free).
    DInt32 expected = 0;
    if (!DAtomCmpXchg32(&w->fired, &expected, 1))
    {
        return;  // 输 — 啥都不做, resume cb 路径 free.
    }
    DCoPreparedPost::Discard(w->cancelTicket);
    w->cancelTicket = NULL;
    if (w->sched != NULL) w->sched->_ReapZombies();  // 顶层回调开头 (台账 §2.31); w->coro 挂在 Sleep 里, 不在待回收链上
    DScheduler* prev = g_currentSched;
    g_currentSched = w->sched;

    if (w->coro != NULL) w->coro->Resume();  // 继续 sleep 后的代码 (跑完由 done-hook 挂进待回收链)

    g_currentSched = prev;
    DFREE(w);
}

// Phase 191: cancel listener 触发 — 跨线程 Post wake 到 sleep 协程的 loop.
// 注: CancelTimer 跟 Resume 都在 loop 线程 (resume cb 走 Post 进 loop 才跑),
// 跨线程安全.
DVoid DScheduler::_OnSleepCancelResume(DVoid* ud)
{
    WakeData* w = (WakeData*)ud;
    if (w == NULL) return;
    if (w->sched != NULL) w->sched->_ReapZombies();  // 顶层回调开头 (台账 §2.31)
    // 在 loop 线程 — 取消可能还在排队的 timer.
    if (w->loop != NULL && w->timer_id != 0)
    {
        w->loop->CancelTimer(w->timer_id);
    }
    DScheduler* prev = DScheduler::_SetCurrent(w->sched);
    if (w->coro != NULL) w->coro->Resume();
    DScheduler::_SetCurrent(prev);
    DFREE(w);
}

DVoid DScheduler::_OnSleepCancelListener(DVoid* ud)
{
    WakeData* w = (WakeData*)ud;
    if (w == NULL) return;
    DInt32 expected = 0;
    if (!DAtomCmpXchg32(&w->fired, &expected, 1))
    {
        return;  // timer 抢先 — 跳.
    }
    // 我们赢 — Post resume 到 loop. CancelTimer 由 resume cb 在 loop
    // 线程做 (跨线程调 CancelTimer 不安全).
    DVoid* ticket = w->cancelTicket;
    w->cancelTicket = NULL;
    if (w->loop == NULL || !DCoPreparedPost::TryPost(w->loop, ticket))
    {
        DCoPreparedPost::Discard(ticket);
        DFREE(w);
    }
}

DVoid DScheduler::Sleep(DUInt32 ms)
{
    _SleepChecked(ms);
}

DBool DScheduler::_SleepChecked(DUInt32 ms)
{
    DCoroutine* co = DCoroutine::Current();
    DScheduler* sched = Current();  // 从运行协程反查 owner — 不读残留 g_currentSched
    if (co == NULL || sched == NULL || sched->m_loop == NULL)
    {
        return false;
    }
    if (co->IsCancelled()) return false;  // 已取消 — 不睡

    WakeData* w = (WakeData*)DALLOC(DSizeOf(WakeData));
    if (w == NULL) return false;
    w->coro = co;
    w->sched = sched;
    w->loop = sched->m_loop;
    DCancelTokenState* token_state = DGetCoroutineCancelTokenState(co);
    w->cancelTicket = token_state != NULL ? DCoPreparedPost::Prepare(_OnSleepCancelResume, w) : NULL;
    if (token_state != NULL && w->cancelTicket == NULL)
    {
        DFREE(w);
        return false;
    }
    DAtomStore32(&w->fired, 0);
    w->timer_id = sched->m_loop->AddTimer(ms, _OnTimerWake, w);
    if (w->timer_id == 0)
    {
        DCoPreparedPost::Discard(w->cancelTicket);
        DFREE(w);
        return false;  // 没有唤醒源时不能挂起协程.
    }

    // Phase 191: 注册 cancel listener (如挂了 token) — token Cancel 时
    // 立刻取消 timer + Post wake.
    DCancelListenerNode listener;
    DBool listener_added = false;
    if (token_state != NULL)
    {
        listener.on_cancel = _OnSleepCancelListener;
        listener.ud = w;
        listener.next = NULL;
        listener.prev = NULL;
        listener_added = token_state->AddListener(&listener);
        if (!listener_added)
        {
            // 已 cancelled — listener cb 已被同步 fire → w 已 freed
            // (走 _SleepCancelResumeCb) 或正在 Post. 不再 Yield, return.
            // 注: 这里 w 已 fired (在 AddListener 内同步触发), 我们不能
            // 触碰. 但 listener cb 已 schedule Resume, 等其触发即可.
            // 直接 Yield 等 wake.
            DCoroutine::Yield();
            return !co->IsCancelled();
        }
    }

    DCoroutine::Yield();

    // 醒来. 摘 listener (如果还在 list 中 — 即 timer 先 fire 的话).
    if (listener_added && token_state != NULL)
    {
        token_state->RemoveListener(&listener);
    }
    // 上层业务再 check IsCancelled() 决定后续.
    return !co->IsCancelled();
}

DVoid DScheduler::Yield()
{
    // 用 AddTimer(0) 让一轮 — loop 处理完 ready timers / IO 后再 resume.
    Sleep(0);
}

DScheduler* DScheduler::Current()
{
    // 唯一真相源: 当前运行协程登记的 owner scheduler. 这样无论协程是被
    // scheduler tick (_OnSpawnTick/_OnTimerWake) 还是被 IO 回调 (DAsyncTcp
    // _ResumeCoro/_FlushPending — 不经过 _SetCurrent) 恢复, Current() 都正确.
    // 协程外 (主线程) 或未登记 owner 的裸协程退回 g_currentSched (兼容旧路径).
    DCoroutine* co = DCoroutine::Current();
    if (co != NULL)
    {
        DScheduler* owner = (DScheduler*)co->GetSchedOwner();
        if (owner != NULL) return owner;
    }
    return g_currentSched;
}

DScheduler* DScheduler::_SetCurrent(DScheduler* s)
{
    DScheduler* prev = g_currentSched;
    g_currentSched = s;
    return prev;
}
