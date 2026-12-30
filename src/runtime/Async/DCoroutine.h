//
//  DCoroutine.h
//
//  Stackful coroutine — POSIX ucontext / Win Fiber. 不依赖 libuv / Boost.Context.
//
//  Created by Claude on 2026-05-12 for Dream.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"


// ----------------------------------------------------------------------------
// DCoroutine — stackful 协程.
//
// 作用: 同一线程内多个"轻量线程"协作调度. Resume 切到协程执行, 协程内
//   Yield 切回 caller. 不抢占, 不并发 — 单线程跑.
//
// 实现:
//   - POSIX: getcontext / makecontext / swapcontext (deprecated 但稳定; macOS
//     带 -Wno-deprecated-declarations 编译).
//   - Win:   ConvertThreadToFiber / CreateFiber / SwitchToFiber.
//   - thread_local 追踪 "current coroutine", static Yield() 用.
//
// 不依赖 libuv. (Dream Async/ 旧 libuv-based DIO/DObj/DReq 已删 — Phase 15.)
//
// 例 (ping-pong):
//   DCoroutine* co = nullptr;
//   auto fn = [](DVoid* arg) -> DVoid {
//       for (int i = 0; i < 3; ++i) {
//           printf("co: %d\n", i);
//           DCoroutine::Yield();
//       }
//   };
//   co = new DCoroutine(fn, nullptr);
//   while (!co->IsDone()) {
//       co->Resume();
//       printf("main\n");
//   }
//   delete co;
// ----------------------------------------------------------------------------
class DAPI DCoroutine
{
public:
    // 协程入口函数. 第一次 Resume 时调用, 返回后协程进入 Done 状态.
    typedef DVoid (*EntryFn)(DVoid* arg);

    // 构造 — 不立即跑, 第一次 Resume 才进入 fn. stackSize 默认 64K.
    DCoroutine(EntryFn fn, DVoid* arg, DUInt32 stackSize = 64 * 1024);
    ~DCoroutine();

    // 切到协程执行 (Resume after Yield, or 第一次启动). 协程 Yield 或返回时
    // 这个调用才返回.
    DVoid Resume();

    // 在协程内调 — 切回最后一次 Resume 这条线程上下文. 协程外调是 no-op.
    static DVoid Yield();

    // 协程已启动 (第一次 Resume 之后为 true).
    DBool IsStarted() const
    {
        return m_started;
    }

    // 协程栈容量 (字节).
    DUInt32 GetStackSize() const
    {
        return m_stackSize;
    }

    // 协程已结束 (entry fn 已返回, 或上下文准备失败; 后者 IsCancelled() 也为 true).
    DBool IsDone() const
    {
        return m_done;
    }

    // 取消标志 — 外部协程 (或主线程) 调 Cancel() 设 true. 协程内的 Co* IO
    // 进入 yield 前会检查; 协程自己业务循环也可调 IsCancelled() 自检 + 提前 return.
    // 注意: Cancel 不抢占; 仅设标志, 协程下次 yield 点检测.
    DVoid Cancel()
    {
        m_cancelled = true;
    }
    DBool IsCancelled() const
    {
        if (m_cancelSuppress > 0) return false;
        if (m_cancelled) return true;
        // Phase 190: 附挂的 cancel token 也算 cancel 源.
        if (m_cancelCheckFn != NULL) return m_cancelCheckFn(m_cancelTokenOpaque);
        return false;
    }

    // 内部用 (DCoroutineScope 结构化并发析构 / JoinAll): 在收尾等待子协程退出期间临时屏蔽父协程自身的取消态,
    // 防止已取消的父协程在 CoWait 入口立刻返回 false、带着仍在运行的子协程提前退栈触发 Stack UAF.
    DVoid _PushCancelSuppress()
    {
        ++m_cancelSuppress;
    }
    DVoid _PopCancelSuppress()
    {
        if (m_cancelSuppress > 0) --m_cancelSuppress;
    }
    DBool _IsCancelSuppressed() const
    {
        return m_cancelSuppress > 0;
    }

    // Phase 190: 附挂一个 cancel token. token 内任意 ancestor 被 Cancel
    // 时, 本协程 IsCancelled() 也算 true. opaque + fn 双 ptr 来解头依赖
    // (DCoroutine.h 不 include DCancelToken.h). 一般用 AttachCancelToken
    // helper 而不是直接调本接口.
    typedef DBool (*CancelCheckFn)(DVoid* opaque);
    typedef DVoid (*CancelReleaseFn)(DVoid* opaque);
    DVoid AttachCancelStateRaw(DVoid* opaque, CancelCheckFn fn, CancelReleaseFn releaseFn = NULL)
    {
        DVoid* oldOpaque = m_cancelTokenOpaque;
        CancelReleaseFn oldRelease = m_cancelReleaseFn;
        m_cancelTokenOpaque = opaque;
        m_cancelCheckFn = fn;
        m_cancelReleaseFn = releaseFn;
        if (oldOpaque != NULL && oldRelease != NULL) oldRelease(oldOpaque);
    }
    DVoid* _GetCancelOpaque() const
    {
        return m_cancelTokenOpaque;
    }
    CancelCheckFn _GetCancelCheckFn() const
    {
        return m_cancelCheckFn;
    }
    CancelReleaseFn _GetCancelReleaseFn() const
    {
        return m_cancelReleaseFn;
    }

    // 当前正在执行的协程 (协程内访问); 主线程返 NULL.
    static DCoroutine* Current();

    // 所属 scheduler (opaque DVoid* 解头依赖 — DCoroutine.h 不 include
    // DScheduler.h). DScheduler::Spawn 创建协程时登记自己, 让 DScheduler::
    // Current() 能从"当前运行协程"直接反查其 scheduler — 不再依赖单独维护的
    // thread_local g_currentSched. 后者在 IO 回调 (DAsyncTcp _ResumeCoro /
    // _FlushPending) 直接 Resume 协程的路径上不会被设, 导致协程 IO 恢复后
    // g_currentSched 残留 NULL → DScheduler::Sleep/Yield 静默 no-op (本类 flaky
    // 握手挂死的根因). 反查 owner 是唯一真相源, 杜绝该类竞态.
    DVoid SetSchedOwner(DVoid* sched)
    {
        m_schedOwner = sched;
    }
    DVoid* GetSchedOwner() const
    {
        return m_schedOwner;
    }

    // 协程结束 (entry 返回) 后回调一次 —— 在 Resume 里切回调用方之后调, 跑在调用方栈上 (台账 §2.31)。
    // DScheduler 用它把跑完的协程挂进待回收链, 不管最后是谁 Resume 的 (调度器自己 / DFuture / DChannel / 各 Co* IO
    // 的唤醒回调)。回调里不许 delete 协程本身: Resume 的调用方返回后可能还要读 IsDone()。fn = NULL 即摘掉。
    typedef DVoid (*DoneFn)(DCoroutine* co, DVoid* ud);
    DVoid SetDoneHook(DoneFn fn, DVoid* ud)
    {
        m_doneFn = fn;
        m_doneUd = ud;
    }

    // 进程里现存的 DCoroutine 对象数 (构造 +1、析构 -1) —— 看协程有没有被回收 (台账 §2.31)。
    static DInt32 GetLiveCount();

    // Trampoline 必须 public 让 .cpp 里的 file-scope helper 可调.
    // (POSIX makecontext 要 free function, 不能 use member friend.)
    static DVoid _Trampoline(DCoroutine* self);

private:
    friend class DScheduler;
    // 不可 copy.
    DCoroutine(const DCoroutine&);
    DCoroutine& operator=(const DCoroutine&);

    EntryFn m_entry;
    DVoid* m_arg;
    DUInt32 m_stackSize;
    DByte* m_stack;            // POSIX: mmap base + guard. Win: NULL.
    DUInt32 m_stackMmapTotal;  // POSIX: 完整 mmap 字节数 (含 guard), munmap 用
    DBool m_done;
    DBool m_started;
    DBool m_cancelled;  // Cancel() 设 true; IO 路径检查后提前 return.
    DInt32 m_cancelSuppress;  // >0 时屏蔽本协程自身取消检查 (DCoroutineScope join 用)

    // Phase 190: 结构化 cancel token 挂载点. opaque + check fn 双 ptr 来
    // 解 DCoroutine.h 跟 DCancelToken.h 的循环依赖.
    DVoid* m_cancelTokenOpaque;
    CancelCheckFn m_cancelCheckFn;
    CancelReleaseFn m_cancelReleaseFn;

    // 所属 scheduler (opaque). Spawn 时登记; DScheduler::Current() 反查用.
    DVoid* m_schedOwner;

    // 平台 ctx storage. void* 用最大 align (ucontext_t / fiber HANDLE).
    DVoid* m_savedCtx;  // 调 Resume 时保存 caller 上下文
    DVoid* m_coroCtx;   // 协程自己的上下文

    DoneFn m_doneFn;  // SetDoneHook; 调过一次即清
    DVoid* m_doneUd;
};
