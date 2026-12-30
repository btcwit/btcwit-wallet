//
//  DThread.h
//
//  Created by BTCWit Contributors on 06/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//
//  跨平台线程与同步原语. 全静态接口的 DThread (创建/销毁/查询) + 5 个同步类:
//    DMutexLock        — 互斥锁 (Win CRITICAL_SECTION / POSIX pthread_mutex)
//    DMutexLockGuard   — RAII 锁守卫
//    DCondVar          — 条件变量 (与 DMutexLock 配对)
//    DCountDownLatch   — 一次性倒数同步
//    DEvent            — 信号事件 (Win event / 自定义)
//    DRWLock           — 读写锁 (Win SRWLOCK / POSIX rwlock)
//
//  设计:
//    - 平台特定字段都用 DOpaqueXxx 包裹 (固定大小 byte array + alignas), 上层
//      不需要 include <pthread.h> 或 <windows.h>.
//    - 线程函数原型用 DX86_CCALL 宏处理 Win __cdecl.
//    - DThreadData 双向链表存全局线程列表, FindThread/Dump 用.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"
#include "Base/DVector.h"

// 线程函数原型。__cdecl 是 MSVC 内置；非 Windows 上需要展开为空，
// 因此走 Dream 的 DX86_CCALL 宏（DConfig_Win 上是 __cdecl，其它平台为空）。
typedef DVoid*(DX86_CCALL* DThreadStart)(DVoid* para);

// 每个线程对象内部维护的数据结构，全局用单链表管理
typedef struct tagDThreadData
{
    DVoid* handle;        // 线程的句柄: Windows上是 HANDLE，Linux上是 pthread_t
    DUInt32 tid;          // 线程的ID：Windows上是 DWORD，Linux上是 LWP ID
    DVoid* fn;            // 线程启动函数
    DVoid* para;          // 线程启动参数
    DUInt32 stackSize;    // 线程栈大小
    DUInt32 createFlags;  // 创建标志
    DUInt64 startTime;    // 开始时间
    DUInt64 exitTime;     // 退出时间
    DVoid* exitCode;      // 线程退出码
    DBool isMain;         // 是否是主线程
    DUInt32 errorCode;    // 每个线程独立一个错误码
    DVoid* waitEvent;     // 等这个事件激发了再启动运行 (POSIX: 起跑闸门 —— 子线程报 ID / 等放行, 台账 §2.29)
    DBool joined;         // WaitFinish 成功后置 true — 防双 join (macOS strict)
    DBool finished;       // 槽位已 reap (join 完成 + handle 释放) → Create 可原地复用.
                          // 不变量: finished==true ⟹ handle==NULL && joined==true && 线程已退出.
} DThreadData;

class DEvent;

// ----------------------------------------------------------------------------
// DThread — 线程创建 / 控制 / 同步的全静态接口.
//
// 实现:
//   - Create/CreateEx 调 ::CreateThread (Win) / pthread_create (POSIX).
//   - 每个线程 DThreadData 节点存在全局 DSList, 用 tid 索引查找.
//   - SetErrorCode/GetErrorCode 按 tid 读写线程表里那条记录的 errorCode 字段 —— 只有 DThread 登记过的
//     线程有记录。登记用的就是子线程自己的 GetCurThreadID (POSIX 上子线程先自报、创建方挂表之后才放行, 台账 §2.29;
//     Linux 上是内核 TID), 子线程一开跑就查得到自己。线程自己的错误码仍建议用 DError::SetErrorCode
//     (thread_local, 台账 §5.9)。
// 例:
//   DUInt32 tid = 0;
//   DThread::Create(my_worker, &arg, &tid);
//   DThread::WaitFinish(tid, D_INFINITE);
// ----------------------------------------------------------------------------
class DAPI DThread
{
public:
    // 创建与销毁

    // 初始化全局线程表 (Dream::Init 内部调).
    static DBool Init();
    // 清理线程表与缓存启动闸门. 必须先结束所有模块线程, 并停止访问线程表.
    // 正常 main 返回或显式卸载模块前也须满足此条件.
    static DVoid ClearThreadData();

    // 创建线程, 默认栈大小 + 立即运行. tid 输出.
    static DBool Create(DThreadStart fn, DVoid* para, DUInt32* tid);
    // 同上, 但可指定栈大小 / 创建 flags (suspend 启动 / handle inherit).
    static DBool CreateEx(DThreadStart fn, DVoid* para, DUInt32 stackSize, DUInt32 createFlags, DBool bInherit,
                          DUInt32* tid);
    // 关闭 thread handle (Win: CloseHandle, POSIX: pthread_detach).
    static DVoid CloseThreadHandle(DUInt32 tid);

    // 当前线程 ID. Win 上是 GetCurrentThreadId, Linux LWP, macOS pthread_mach_thread.
    static DUInt32 GetCurThreadID();
    // 当前线程 handle (Win 伪句柄, POSIX 返 nullptr).
    static DVoid* GetCurThreadHandle();
    // 设置当前线程名称 (供调试器 / profiler 识别).
    static DBool SetCurrentThreadName(DCStr name);
    // 读取已登记线程的退出码 (尚未退出或未找到时返 nullptr).
    static DVoid* GetExitCode(DUInt32 tid);

    // 强制结束目标线程. 危险 (跳过析构), 仅用于卡死救援.
    static DVoid Terminate(DUInt32 tid, DUInt32 exitcode);
    // 目标线程是否还在运行.
    static DBool IsActive(DUInt32 tid);

    // 主动让出 CPU (Win SwitchToThread / POSIX sched_yield).
    static DBool SwitchToOthers();
    // 暂停目标线程: 仅 Windows 实现. Linux/macOS 未支持, 返回 0 且不执行暂停.
    static DUInt32 Suspend(DUInt32 tid);
    // 恢复 Suspend 的线程: 仅 Windows 实现. Linux/macOS 未支持, 返回 0 且不执行恢复.
    static DUInt32 Resume(DUInt32 tid);
    // 当前线程睡 ms 毫秒.
    static DVoid SleepMs(DUInt32 ms);


    // 取线程 CPU 时间: kernel_time / user_time 分别返 100ns 单位累计.
    static DBool GetRunTimes(DUInt32 tid, DUInt64* kernel_time, DUInt64* user_time);
    // 取线程的 stack trace / 寄存器 context 转字符串 (调试用).
    static DStringA GetContextStr(DUInt32 tid);

    // 所有活跃线程 ID. 用于 dump / debugger.
    static DIntArray GetAllThreadID();

    // 按 tid 设 / 取线程表记录上的错误码 (只认 DThread 登记过的线程; 线程局部错误码推荐用 DError::SetErrorCode).
    static DVoid SetErrorCode(DUInt32 tid, DUInt32 code);
    static DUInt32 GetErrorCode(DUInt32 tid);

public:
    // 相关 Dump 函数
#if defined(BUILD_FOR_WINDOWS)
    // pc 实为 Win32 PCONTEXT —— 跨平台头里用 void* opaque (不暴露 windows.h 类型),
    // 实现 (DThread.cpp) 内 cast 回 PCONTEXT。目标1 纯度: DThread.h 不依赖 windows.h。
#if defined(BUILD_FOR_X86) && (BUILD_FOR_X86 == 1)
    static DStringA WinX86ContextToString(void* pc);
#endif
#if defined(BUILD_FOR_X64) && (BUILD_FOR_X64 == 1)
    static DStringA WinX64ContextToString(void* pc);
#endif
#endif

public:
    // 同步等待
    // 当前线程阻塞直到 tid 完成, 或 timeinms 超时. D_INFINITE 表示无限等.
    // 等 tid 线程结束。
    //
    // **返 true 才代表真的等到了**。返 false 表示全局线程表里没有该 tid 的"未 join 且
    // 未结束"条目 —— 可能是已经被 join 过、句柄已提前关闭, 也可能 tid 被 OS 复用后
    // 匹配不上。此时本函数**一秒都没等**就返回了, 调用方若有"线程已停"的后置条件,
    // 必须另找权威信号确认 (例如线程退出前自己清的运行标志)。
    // 2026-09-05: DNetReceiver / DNetSender 的 Shutdown 都因为只信这个函数而后置条件
    // 不成立, 前者在一次本机全量跑里真的红了。
    //
    // **timeinms 超时支持**: D_INFINITE 表示无限等; 有限毫秒数在 Windows 上走
    // WaitForSingleObject(timeinms), 在 POSIX 上先等待托管线程置 exitTime 到期前再
    // pthread_join。超时未退出时返 false 且保留线程条目供后续重试 WaitFinish。
    static DBool WaitFinish(DUInt32 tid, DUInt32 timeinms);
    // 阻塞直到 event 激发. 用 DEvent + 这个组合做生产者-消费者.
    static DVoid WaitEvent(DEvent& ev, DUInt32 timeinms);  // 让此线程等待 ev 事件被激发

public:
    // 查找与打印
    // 在全局线程表里找 tid 对应的 DThreadData. NULL 表示没找到.
    // 同 tid 挂多条时 (fire-and-forget 的 CloseThreadHandle 残留 + tid 回收) 优先
    // 返回 handle != NULL 的活线程条目 (Backlog 1.13).
    static DThreadData* FindThread(DUInt32 tid);
    // **测试专用钩子**: 手工往全局线程表**头部**插一条假残留 (tid, handle=NULL,
    // joined/finished=false — 与 fire-and-forget 线程 CloseThreadHandle 后的残留
    // 完全同构)。给 TestWaitFinishResidue 构造 "残留在前 + 活线程在后" 的同 tid
    // 场景用 (Windows/Linux 的 tid 都不会在可接受次数内真实回收)。生产代码禁用。
    static DBool DebugAddStaleResidue(DUInt32 tid);
    // 单线程 dump 字符串 (含 tid/handle/状态).
    static DStringA GetDumpString(DThreadData* tdata);
    // 所有线程 dump 字符串.
    static DStringA GetAllDumpString();
    // dump 全部到 stdout.
    static DVoid Dump();

    D_DISALLOW_ALL_DEFAULT(DThread)
};


// Opaque platform-primitive storage. Sizes large enough for both
// glibc and Darwin (worst case rwlock=200B on macOS); static_assert in
// DThread.cpp验证。Consumers of this header no longer need
// <pthread.h>/<windows.h> for these classes.
struct alignas(16) DOpaqueMutex
{
    unsigned char b[64];
};
struct alignas(16) DOpaqueMutexAttr
{
    unsigned char b[16];
};
struct alignas(16) DOpaqueCond
{
    unsigned char b[64];
};
struct alignas(16) DOpaqueRWLock
{
    unsigned char b[256];
};

// ----------------------------------------------------------------------------
// DMutexLock — 互斥锁. Win CRITICAL_SECTION / POSIX pthread_mutex.
//
// 作用: 保护跨线程共享数据的串行访问. 比 DSpinLock 重 (内核态), 但适合
//   争用激烈或临界区长的场景.
// 例:
//   DMutexLock lk;
//   {
//       DMutexLockGuard g(lk);   // RAII, 析构自动 Unlock
//       shared_data++;
//   }
// ----------------------------------------------------------------------------
class DAPI DMutexLock
{
public:
    // 构造 — 初始化底层 CS/mutex.
    DMutexLock();
    // 析构 — 释放底层资源.
    ~DMutexLock();
    // 加锁 (递归 mutex 支持同线程多次 Lock).
    DVoid Lock();
    // 尝试加锁 (不阻塞): 成功获取返 true, 已被其它线程持有返 false.
    DBool TryLock();
    // 解锁. 必须配对 Lock / TryLock 成功的次数.
    DVoid Unlock();
    // 当前线程是否持有.
    DBool IsLockedByThisThread();
    // Debug 断言: 必须当前线程持有, 否则 DAssert. 写防御代码用.
    DVoid AssertLocked();

#if defined(BUILD_FOR_WINDOWS)
    DOpaqueMutex m_cs;  // CRITICAL_SECTION
#else
    DOpaqueMutex m_mutex;     // pthread_mutex_t
    DOpaqueMutexAttr m_attr;  // pthread_mutexattr_t
#endif
    DUInt32 m_holder;         // 当前持有者的 thread id（统一 Win/Unix 类型）
    DInt32 m_recursionCount;  // 当前线程递归持有层数
    D_DISALLOW_COPY_AND_ASSIGN(DMutexLock)
};


// ----------------------------------------------------------------------------
// DMutexLockGuard — RAII 锁守卫. 构造时 Lock, 析构时 Unlock.
//
// 推荐用法 (代替手动 Lock/Unlock 防忘记 Unlock):
//   { DMutexLockGuard g(mtx);  shared_data++; }   // 离开作用域自动解锁
// ----------------------------------------------------------------------------
class DAPI DMutexLockGuard
{
public:
    DMutexLockGuard(DMutexLock& lock);
    ~DMutexLockGuard();

private:
    DMutexLock& m_lock;
    D_DISALLOW_COPY_AND_ASSIGN(DMutexLockGuard)
};


// ----------------------------------------------------------------------------
// DCondVar — 条件变量, 与 DMutexLock 配对.
//
// 典型用法 (生产者-消费者):
//   DMutexLock lk; DCondVar cv(lk);
//   // 消费:
//   { DMutexLockGuard g(lk); while (!has_data) cv.Wait(); }
//   // 生产:
//   { DMutexLockGuard g(lk); has_data = true; cv.Notify(); }
// ----------------------------------------------------------------------------
class DAPI DCondVar
{
public:
    // 构造 — 绑定到一个 DMutexLock.
    DCondVar(DMutexLock& lock);
    ~DCondVar();
    // 唤醒 1 个等待线程.
    DVoid Notify();
    // 唤醒所有等待线程.
    DVoid NotifyAll();
    // 释放锁 + 等待 (默认 5s 超时). 返 true 未超时返回 (含虚假唤醒, 须配 while 谓词循环), false 超时.
    DBool Wait(DUInt32 dwMilliseconds = 5000);

    DOpaqueCond m_cond;  // CONDITION_VARIABLE（Win）/ pthread_cond_t（Unix）
    DMutexLock& m_lock;  // 关联的互斥体（统一命名，避免 Win/Unix 分支不一致）
    D_DISALLOW_COPY_AND_ASSIGN(DCondVar)
};


// ----------------------------------------------------------------------------
// DCountDownLatch — 一次性倒计数同步.
//
// 作用: 主线程 Wait 直到 N 个子线程都 CountDown 后才继续. 常用于"等待
//   所有 worker 就绪"或"等所有任务完成".
// 例:
//   DCountDownLatch latch(3);
//   for (int i=0;i<3;++i) DThread::Create(worker_calls_CountDown, &latch, &tid);
//   latch.Wait();   // 3 个 worker 都 CountDown 后才返
// ----------------------------------------------------------------------------
class DAPI DCountDownLatch
{
public:
    // 构造 — 初始 count = 等待数.
    DCountDownLatch(DInt32 count);
    // 阻塞直到 count 减到 0.
    DVoid Wait();
    // count -= 1. 0 时 broadcast 唤醒所有 Wait.
    DVoid CountDown();

private:
    mutable DMutexLock m_lock;
    DCondVar m_condvar;
    DInt32 m_count;
};


// ----------------------------------------------------------------------------
// DSemaphore — 计数信号量 (OS 级, 跨线程; 协程级的是 Async/DAsyncSemaphore).
//
// 作用: N 个资源 / 限流; Acquire 拿一个 (没有就阻塞), Release 还回去. mutex + condvar 组合, 三平台一致
//   (mac 的 sem_init 早已废弃, 所以不走 POSIX 信号量).
// 例:
//   DSemaphore slots(3);
//   slots.Acquire(); ... slots.Release();
//   if (slots.AcquireTimeout(200)) { ... }
// ----------------------------------------------------------------------------
class DAPI DSemaphore
{
public:
    // initial = 初始可用数; maxCount = 上限 (Release 超过上限不再增加, 默认无上限).
    DSemaphore(DInt32 initial = 0, DInt32 maxCount = 0x7FFFFFFF);
    // 阻塞直到拿到一个.
    DVoid Acquire();
    // 不阻塞: 有就拿, 返 true; 没有返 false.
    DBool TryAcquire();
    // 最多等 ms 毫秒; 拿到返 true.
    DBool AcquireTimeout(DUInt32 ms);
    // 归还 n 个 (唤醒等待者).
    DVoid Release(DInt32 n = 1);
    DInt32 GetCount() const;

private:
    mutable DMutexLock m_lock;
    DCondVar m_condvar;
    DInt32 m_count;
    DInt32 m_max;
    D_DISALLOW_COPY_AND_ASSIGN(DSemaphore)
};

// ----------------------------------------------------------------------------
// DOnce — 一次性初始化 (pthread_once / InitOnceExecuteOnce 等价).
//
// 作用: 多线程并发 Call 只有一个真跑 fn, 其它线程阻塞到它跑完再返回; 之后的 Call 直接返回.
//   fn 里再调同一个 DOnce 的 Call 会死锁 (同 pthread_once), 别这么用.
// 例:
//   static DOnce s_once;  s_once.Call(InitTables, NULL);
// ----------------------------------------------------------------------------
class DAPI DOnce
{
public:
    DOnce();
    DVoid Call(DVoid (*fn)(DVoid* arg), DVoid* arg);
    DBool IsDone() const;

private:
    mutable DMutexLock m_lock;
    DCondVar m_condvar;
    DInt32 m_state;  // 0 = 未跑, 1 = 跑中, 2 = 完成
    D_DISALLOW_COPY_AND_ASSIGN(DOnce)
};

// ----------------------------------------------------------------------------
// DBarrier — 可重用屏障 (pthread_barrier 等价).
//
// 作用: parties 个线程都到 Wait 才一起放行, 放行后自动进入下一代, 可反复用 (DCountDownLatch 是一次性的).
// 例:
//   DBarrier b(4);  // 4 个 worker 每一轮末尾 b.Wait();
//   Wait() 对最后到的那个线程返 true (leader), 其它返 false —— 给"每轮只由一个线程做汇总"用.
// ----------------------------------------------------------------------------
class DAPI DBarrier
{
public:
    DBarrier(DInt32 parties);
    DBool Wait();
    DInt32 GetParties() const
    {
        return m_parties;
    }

private:
    mutable DMutexLock m_lock;
    DCondVar m_condvar;
    DInt32 m_parties;
    DInt32 m_waiting;
    DInt32 m_generation;
    D_DISALLOW_COPY_AND_ASSIGN(DBarrier)
};

// ----------------------------------------------------------------------------
// DEvent — 信号事件. Win event / Unix 自实现.
//
// 作用: 不同于条件变量, event 自带状态 (signaled / non-signaled), 不需要
//   绑定 mutex. 给 DThread::WaitEvent 用.
// 例:
//   DEvent ev; ev.Create(u"my_event");
//   ev.Set();        // 激发
//   DThread::WaitEvent(ev, D_INFINITE);
// ----------------------------------------------------------------------------
class DAPI DEvent
{
public:
    DEvent();
    ~DEvent();
    // 创建事件. wName 是事件名 (Win 跨进程命名), bAuto=true 时被 wait 后
    // 自动 Reset (一次 Set 只放行一个 wait). POSIX 与 Win32 语义一致 (2026-09-25 以前 POSIX 不看 bAuto).
    DVoid Create(DCWStr wName, DBool bAuto = false);
    // 销毁.
    DVoid Close();
    // 设为 signaled 状态 (manual: 唤醒所有 wait; auto: 放行一个).
    DBool Set();
    // 设为 non-signaled.
    DBool Reset();
    // 脉冲: 放行此刻已在 wait 的 (manual 全部 / auto 一个), 之后事件保持 non-signaled; 之后到的不算.
    DBool Pulse();
    operator DVoid*()
    {
        return handle;
    }

public:
    DVoid* handle;

    // 拥有 handle 且析构会 Close() — 必须禁拷贝, 否则浅拷贝后两次 Close 同一
    // handle (double-CloseHandle / double-free 内部 DEventData) (审计发现)。
    D_DISALLOW_COPY_AND_ASSIGN(DEvent)
};


// ----------------------------------------------------------------------------
// DRWLock — 读写锁. 多读 / 单写.
//
// 作用: 共享数据"读多写少"场景比 mutex 更高效. 多读者并发, 写者独占.
// 例:
//   DRWLock lock;
//   lock.LockRead();  read_data();  lock.UnlockRead();
//   lock.LockWrite(); modify();     lock.UnlockWrite();
// ----------------------------------------------------------------------------
class DAPI DRWLock
{
public:
    DRWLock();
    ~DRWLock();
    // 加写锁 (独占, 无其它读/写).
    DVoid LockWrite();
    // 尝试加写锁 (不阻塞).
    DBool TryLockWrite();
    DVoid UnlockWrite();
    // 加读锁 (与其它 LockRead 并存).
    DVoid LockRead();
    // 尝试加读锁 (不阻塞).
    DBool TryLockRead();
    DVoid UnlockRead();

public:
    // SRWLOCK（Win，实际 8B）/ pthread_rwlock_t（Unix）
    DOpaqueRWLock m_lock;

    D_DISALLOW_COPY_AND_ASSIGN(DRWLock)
};

// ----------------------------------------------------------------------------
// DReadLockGuard / DWriteLockGuard — DRWLock 的 RAII 读/写锁守卫.
// ----------------------------------------------------------------------------
class DAPI DReadLockGuard
{
public:
    DReadLockGuard(DRWLock& lock);
    ~DReadLockGuard();

private:
    DRWLock& m_lock;
    D_DISALLOW_COPY_AND_ASSIGN(DReadLockGuard)
};

class DAPI DWriteLockGuard
{
public:
    DWriteLockGuard(DRWLock& lock);
    ~DWriteLockGuard();

private:
    DRWLock& m_lock;
    D_DISALLOW_COPY_AND_ASSIGN(DWriteLockGuard)
};
