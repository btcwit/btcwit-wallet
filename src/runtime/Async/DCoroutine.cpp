//
//  DCoroutine.cpp — stackful coroutine via DBaseAPI Co* (Phase 3 把 ucontext /
//  Fiber 平台头吃进 DAPI). 本文件不再 include <ucontext.h> / <windows.h>.
//

#include "DCoroutine.h"
#include "Base/DAPI.h"
#include "Base/DMemAlloc.h"
#include "Base/DStdLib.h"
#include "Base/DAtomic.h"


// thread_local 追踪"当前协程", 给 static Yield() / Current() 用. C++11.
static thread_local DCoroutine* g_currentCoro = NULL;

// 现存的 DCoroutine 对象数 (GetLiveCount, 台账 §2.31)。协程在多条线程上建 / 删, 用原子。
static DAtomInt32 g_liveCoros = 0;


DCoroutine::DCoroutine(EntryFn fn, DVoid* arg, DUInt32 stackSize)
    : m_entry(fn),
      m_arg(arg),
      m_stackSize(stackSize == 0 ? 64 * 1024 : stackSize),
      m_stack(NULL),
      m_stackMmapTotal(0),
      m_done(false),
      m_started(false),
      m_cancelled(false),
      m_cancelSuppress(0),
      m_cancelTokenOpaque(NULL),
      m_cancelCheckFn(NULL),
      m_cancelReleaseFn(NULL),
      m_schedOwner(NULL),
      m_savedCtx(NULL),
      m_coroCtx(NULL),
      m_doneFn(NULL),
      m_doneUd(NULL)
{
    // Lazy: 第一次 Resume 时才 alloc ctx (Win 那时 ConvertThreadToFiber;
    // POSIX 那时也分配并 makecontext).
    DAtomFetchAdd32(&g_liveCoros, 1);
}

DCoroutine::~DCoroutine()
{
    if (m_cancelTokenOpaque != NULL && m_cancelReleaseFn != NULL)
    {
        DVoid* op = m_cancelTokenOpaque;
        CancelReleaseFn rel = m_cancelReleaseFn;
        m_cancelTokenOpaque = NULL;
        m_cancelCheckFn = NULL;
        m_cancelReleaseFn = NULL;
        rel(op);
    }
    // 注意 m_savedCtx 是 caller-side ctx (CoCtxCurrent 返的); 跟 ~DCoroutine
    // 同线程跑时 destroy 它会有 Win DeleteFiber 风险 — DAPI 的 isCaller flag
    // 防住了 (DeleteFiber 不会调).
    if (m_coroCtx != NULL)
    {
        DBaseAPI::CoDestroy((DCoCtx*)m_coroCtx);
        m_coroCtx = NULL;
    }
    if (m_savedCtx != NULL)
    {
        DBaseAPI::CoDestroy((DCoCtx*)m_savedCtx);
        m_savedCtx = NULL;
    }
    DAtomFetchSub32(&g_liveCoros, 1);
}

// 静态 entry shim — DAPI Co* 期望 (entry, arg) pair. 把 DCoroutine* 当 arg
// 透传, 在 trampoline 里走原 _Trampoline 流程.
static DVoid _EntryShim(DVoid* arg)
{
    DCoroutine* self = (DCoroutine*)arg;
    if (self != NULL)
    {
        DCoroutine::_Trampoline(self);
    }
}

DVoid DCoroutine::_Trampoline(DCoroutine* self)
{
    if (self->m_entry != NULL)
    {
        self->m_entry(self->m_arg);
    }
    self->m_done = true;
    // entry 退出后死循环 yield — POSIX ucontext uc_link 没设, 直接 return
    // 是 UB; Win fiber 返回会 ExitThread. 让 caller 在 dtor 里 destroy 我们.
    while (1)
        DCoroutine::Yield();
}

DVoid DCoroutine::Resume()
{
    if (m_done) return;

    DCoroutine* prev = g_currentCoro;
    g_currentCoro = this;

    if (!m_started)
    {
        // Lazy 创建 ctx pair. CoCtxCurrent 在 Win 上首次会 ConvertThreadToFiber;
        // POSIX 上分配 empty ucontext_t — swapcontext 时自动 save.
        m_savedCtx = (DVoid*)DBaseAPI::CoCtxCurrent();
        if (m_savedCtx != NULL) m_coroCtx = (DVoid*)DBaseAPI::CoCreateEntry(_EntryShim, this, m_stackSize);
        m_started = true;
        if (m_savedCtx == NULL || m_coroCtx == NULL)
        {
            // 没有可运行的上下文, 走完成钩子让 owner 收尾, 不能留成永远挂起的协程.
            m_cancelled = true;
            m_done = true;
        }
    }
    if (!m_done && m_savedCtx != NULL && m_coroCtx != NULL)
    {
        DBaseAPI::CoSwap((DCoCtx*)m_savedCtx, (DCoCtx*)m_coroCtx);
    }
    g_currentCoro = prev;
    if (m_done && m_doneFn != NULL)
    {
        DoneFn fn = m_doneFn;  // 先清掉: 只调一次
        m_doneFn = NULL;
        fn(this, m_doneUd);
    }
}

DVoid DCoroutine::Yield()
{
    DCoroutine* self = g_currentCoro;
    if (self == NULL || self->m_coroCtx == NULL || self->m_savedCtx == NULL) return;
    DBaseAPI::CoSwap((DCoCtx*)self->m_coroCtx, (DCoCtx*)self->m_savedCtx);
}

DCoroutine* DCoroutine::Current()
{
    return g_currentCoro;
}

DInt32 DCoroutine::GetLiveCount()
{
    return DAtomLoad32(&g_liveCoros);
}
