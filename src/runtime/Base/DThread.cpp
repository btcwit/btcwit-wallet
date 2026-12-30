//
//  DThread.cpp
//
//  Created by BTCWit Contributors on 03/01/2018 for Dream.
//  Copyright 2018. All rights reserved.
//

#include "DThread.h"
#include "Base/DAPI.h"
#include "Base/DAPI_Native.h"
#include "Base/DMemAlloc.h"
#include "Base/DMisc.h"
#include "Base/DTime.h"
#include "Base/DTimer.h"
#include "Base/DString.h"
#include "Base/DList.h"
#include "Base/DNew.h"  // DNewAt: POSIX 起跑闸门 (台账 §2.29)
#include "Base/DAtomic.h"

// 平台头不在这里 include — pthread_mutex_t / pthread_cond_t / pthread_rwlock_t
// 等类型由 DConfig_Linux/Mac/iOS/Android.h 透传 <pthread.h> 提供 (DConfig
// 是 Dream 的平台 boundary, 跟 DAPI 一起承担 C 库 include).

// 验证 DThread.h 里的 opaque 缓冲足以容纳真实平台原语类型。
#if defined(BUILD_FOR_WINDOWS)
static_assert(sizeof(DOpaqueMutex) >= sizeof(CRITICAL_SECTION), "DOpaqueMutex too small");
static_assert(sizeof(DOpaqueCond) >= sizeof(CONDITION_VARIABLE), "DOpaqueCond too small");
static_assert(sizeof(DOpaqueRWLock) >= sizeof(SRWLOCK), "DOpaqueRWLock too small");
#else
static_assert(sizeof(DOpaqueMutex) >= sizeof(pthread_mutex_t), "DOpaqueMutex too small");
static_assert(sizeof(DOpaqueMutexAttr) >= sizeof(pthread_mutexattr_t), "DOpaqueMutexAttr too small");
static_assert(sizeof(DOpaqueCond) >= sizeof(pthread_cond_t), "DOpaqueCond too small");
static_assert(sizeof(DOpaqueRWLock) >= sizeof(pthread_rwlock_t), "DOpaqueRWLock too small");
#endif

// 注意：mach/syscall 等平台原语都已经收敛到 DAPI（DUNIX_API_thread_self_id /
// pthread_to_thread_id / thread_id_to_pthread），本文件不再直接 include
// <mach/*.h> 或 <sys/syscall.h>。

#if !defined(BUILD_FOR_WINDOWS)
// Linux/Mac 用 条件变量 + Mutex 模拟 Event。定义提前到此处，以便
// DThread::WaitEvent 引用。
// Win32 事件语义 (Base review 2026-09-25 D2): 以前 POSIX 分支不看 bAuto、Set 只 signal 一个、Pulse 就是 Set+Reset ——
// auto-reset 事件第一次 Set 之后 flag 永远为真, WaitEvent 永远立即返回 (DLevelDB 的后台线程因此空转占满一核);
// 两个线程等同一个 manual 事件只醒一个; Pulse 时被唤醒的线程还没拿到锁 flag 就被 Reset 了, 又睡回去。
typedef struct tagDEventData
{
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    DBool flag;
    DBool bAuto;     // auto-reset: 一次 Set 只放行一个等待者, 放行即复位
    DUInt32 gen;     // Pulse 的代数: 等待者进来时记下, 变了就说明被 Pulse 过
    DInt32 waiters;  // 正在 WaitEvent 里的线程数 (Pulse 没人等时什么都不做, 同 Win32)
    DInt32 tokens;   // auto-reset 的 Pulse 只放行一个: 剩余名额
    DCWStr name;
} DEventData;
#endif


// 维护当前运行中的线程与已结束线程的单链表。放在不参加普通 TU 静态析构排序的 union 存储里,
// 由 DMemAlloc::Init / FinalizeAllocatorTable 统一管理生命周期, 保证其它 TU 的静态析构
// (如后台线程池 / 异步日志 / 网络收发器) 在退出阶段 join 线程时线程表与互斥锁始终有效。
struct _DThreadGlobals
{
    DSList runningList;
    DMutexLock trlistMutex;
    DCondVar exitCond;
    DSList finishList;
    DMutexLock tflistMutex;
    _DThreadGlobals() : exitCond(trlistMutex) {}
};
union _DThreadGlobalsStorage
{
    _DThreadGlobals v;
    constexpr _DThreadGlobalsStorage() {}
    ~_DThreadGlobalsStorage() {}
};
static _DThreadGlobalsStorage s_threadGlobals;
// 0 = 未初始化, 1 = 正在初始化, 2 = 存活, 3 = 正在关闭/已关闭
static DAtomInt32 s_threadGlobalsState = 0;
static DAtomInt32 s_threadGlobalsUsers = 0;
static DUInt64 s_threadCreateSeq = 0;
#define g_ThreadRunningList (s_threadGlobals.v.runningList)
#define g_trlistMutex (s_threadGlobals.v.trlistMutex)
#define g_exitCond (s_threadGlobals.v.exitCond)
#define g_ThreadFinishList (s_threadGlobals.v.finishList)
#define g_tflistMutex (s_threadGlobals.v.tflistMutex)

// 锁定全局线程表生命周期的轻量引用守卫:
// 仅当状态为 2 (存活) 时才允许工作线程退出路径访问 g_trlistMutex,
// DThread_FinalizeGlobals 通过 SEQ_CST Dekker 顺序先发布状态 3 再等待所有活跃访问者离开,
// 彻底消除退出竞态与 mutex use-after-destroy。
struct _DThreadGlobalsPin
{
    DBool active;
    _DThreadGlobalsPin() : active(false)
    {
        if (DAtomLoadAcquire32(&s_threadGlobalsState) != 2) return;
        DAtomFetchAdd32(&s_threadGlobalsUsers, 1);
        if (DAtomLoad32(&s_threadGlobalsState) == 2)
        {
            active = true;
        }
        else
        {
            DAtomFetchSub32(&s_threadGlobalsUsers, 1);
        }
    }
    ~_DThreadGlobalsPin()
    {
        if (active) DAtomFetchSub32(&s_threadGlobalsUsers, 1);
    }
    D_DISALLOW_COPY_AND_ASSIGN(_DThreadGlobalsPin)
};

// 同 tid 存在多条 handle != NULL 记录时 (如旧线程退出未 join、macOS XNU 已提前回收复用其 mach port):
// 1) 优先仍在运行的活线程 (exitTime == 0);
// 2) 同为运行中或同为已退出时, 优先最新创建的实例 (startTime 递增序号更大)。
static inline DBool _IsBetterThreadCandidate(const DThreadData* cand, const DThreadData* cur)
{
    if (cur == NULL) return true;
    const DBool candAlive = (cand->exitTime == 0);
    const DBool curAlive = (cur->exitTime == 0);
    if (candAlive != curAlive) return candAlive;
    return cand->startTime >= cur->startTime;
}

static inline DVoid _EnsureThreadGlobals()
{
    for (;;)
    {
        DInt32 st = DAtomLoadAcquire32(&s_threadGlobalsState);
        if (st == 2 || st == 3) return;
        if (st == 0)
        {
            DInt32 expected = 0;
            if (DAtomCmpXchg32(&s_threadGlobalsState, &expected, 1))
            {
                DNewAt(&s_threadGlobals.v) _DThreadGlobals();
                DAtomStore32(&s_threadGlobalsState, 2);
                return;
            }
        }
        DBaseAPI::SleepMs(0);
    }
}

DVoid DThread_InitGlobals()
{
    _EnsureThreadGlobals();
}

static DVoid _FreeStartGate(DThreadData* tdata);

DVoid DThread_FinalizeGlobals()
{
    DInt32 expected = 2;
    if (!DAtomCmpXchg32(&s_threadGlobalsState, &expected, 3)) return;
    // 等待所有正在锁内/将要进锁的托管线程退出区全部离开，避免销毁仍被持有的互斥锁
    for (DInt32 spins = 0; spins < 5000 && DAtomLoad32(&s_threadGlobalsUsers) > 0; ++spins)
    {
        if (spins >= 64) DBaseAPI::SleepMs(1);
    }
    if (DAtomLoad32(&s_threadGlobalsUsers) == 0)
    {
        g_trlistMutex.Lock();
        for (DSLinkNode* it = g_ThreadRunningList.GetHead(); it != nullptr; it = it->pNext)
        {
            DThreadData* td = (DThreadData*)(it->pData);
            if (td != NULL) _FreeStartGate(td);
        }
        DSList::FreeList(g_ThreadRunningList);
        g_trlistMutex.Unlock();

        g_tflistMutex.Lock();
        DSList::FreeList(g_ThreadFinishList);
        g_tflistMutex.Unlock();

        s_threadGlobals.v.~_DThreadGlobals();
    }
}


static DBool _IsThreadDataLiveLocked(const DThreadData* tdata, DUInt32 selfTid)
{
    for (DSLinkNode* it = g_ThreadRunningList.GetHead(); it != nullptr; it = it->pNext)
    {
        if (it->pData == tdata && it->nData32 == selfTid) return true;
    }
    return false;
}

// 托管线程函数
#if defined(BUILD_FOR_WINDOWS)
DWORD DX86_STDCALL DManagedThread_Win(LPVOID para)
{
    DThreadData* tdata = (DThreadData*)para;
    DWinAPI_WaitForSingleObject(tdata->waitEvent, INFINITE);

    DThreadStart f = (DThreadStart)(tdata->fn);
    DVoid* ret = f(tdata->para);

    _DThreadGlobalsPin pin;
    if (!pin.active) return (DWORD)(DSizeT)ret;
    DUInt64 exitTs = DTime::GetUnixTimeStamp64();
    if (exitTs == 0) exitTs = 1;
    const DUInt32 selfTid = DThread::GetCurThreadID();
    g_trlistMutex.Lock();
    if (_IsThreadDataLiveLocked(tdata, selfTid))
    {
        tdata->exitCode = ret;
        tdata->exitTime = exitTs;
        // 若已由 CloseThreadHandle 提前关掉句柄 (handle == NULL), 本线程退出后不再有任何调用方或线程自身访问此槽,
        // 原地置 joined=true / finished=true 供后续 Create 复用, 消除 fire-and-forget 线程 (如 DMsgQueue) 的永久槽位泄漏。
        if (tdata->handle == nullptr)
        {
            tdata->joined = true;
            tdata->finished = true;
        }
        g_exitCond.NotifyAll();
    }
    g_trlistMutex.Unlock();
    return (DWORD)(DSizeT)ret;
}
static DVoid _FreeStartGate(DThreadData* tdata)
{
    if (tdata->waitEvent == NULL) return;
    DWinAPI_CloseHandle((HANDLE)tdata->waitEvent);
    tdata->waitEvent = NULL;
}
#else
// 台账 §2.29 (方案 B): POSIX 托管入口 —— 子线程先自报线程 ID (GetCurThreadID: Linux 上是内核 TID, Mac 上是 mach port),
// 创建方按它挂表之后才放行, 跟上面 Windows 的托管线程同一套握手。以前 pthread_create 直接跑用户函数, 返回之后才按
// pthread_t 算出的 ID 挂表: ① Linux 上那是 pthread_t 截断成的 32 位数, 跟子线程里的 GetCurThreadID (gettid) 不是一套,
// 子线程查不到自己; ② 挂表之前子线程可能已经在跑; ③ glibc 把退出线程的栈 / 控制块留给新线程复用, 新线程拿到跟旧线程
// 一样的键, CloseThreadHandle 取到旧线程那条、新线程没被 detach (DMsgQueue 的 worker, TSan thread leak)。
// 起跑闸门挂在 DThreadData::waitEvent 上 (Windows 那边放的是 Event), 槽位复用时沿用 —— 复用的前提是上一个线程已经
// join 完, 不会再碰它。
struct DThreadStartGate
{
    DMutexLock lock;
    DCondVar cv;
    DInt32 state;  // 0 = 刚建, 1 = 子线程已报上 ID, 2 = 已挂表、放行
    DUInt32 tid;
    DThreadStartGate() : cv(lock), state(0), tid(0) {}
};

static DVoid _FinalizeUnixManagedThread(DThreadData* tdata, DVoid* retVal, DBool completedNormally)
{
    if (tdata == nullptr) return;
    _DThreadGlobalsPin pin;
    if (!pin.active) return;
    DUInt64 exitTs = DTime::GetUnixTimeStamp64();
    if (exitTs == 0) exitTs = 1;
    const DUInt32 selfTid = DThread::GetCurThreadID();
    g_trlistMutex.Lock();
    if (_IsThreadDataLiveLocked(tdata, selfTid) && tdata->exitTime == 0)
    {
        if (completedNormally)
        {
            tdata->exitCode = retVal;
        }
        else if (tdata->exitCode == nullptr)
        {
            tdata->exitCode = (DVoid*)(~(DSizeT)0);
        }
        tdata->exitTime = exitTs;
        if (tdata->handle == nullptr)
        {
            tdata->joined = true;
            tdata->finished = true;
        }
        g_exitCond.NotifyAll();
    }
    g_trlistMutex.Unlock();
}

// 双重退出守卫 (免直调 pthread_cleanup_push 宏, 防止 macOS 宏展开裸调 pthread_self 破坏 scan_base_direct_calls.py):
//   1. 栈上 RAII _UnixThreadScopeGuard 覆盖正常返回与 Linux C++ forced-unwind 取消路径;
//   2. thread_local _UnixThreadTlsFallback 覆盖 macOS / -fno-exceptions 下 pthread_cancel / pthread_exit 跳过栈析构的路径,
//      确保任何退出方式下 exitTime 与 g_exitCond 必被登记与广播。
struct _UnixThreadTlsFallback
{
    DThreadData* tdata = nullptr;
    ~_UnixThreadTlsFallback()
    {
        if (tdata != nullptr)
        {
            DThreadData* pending = tdata;
            tdata = nullptr;
            _FinalizeUnixManagedThread(pending, nullptr, false);
        }
    }
};
static thread_local _UnixThreadTlsFallback t_unixThreadFallback;

struct _UnixThreadScopeGuard
{
    DThreadData* tdata;
    DVoid* retVal;
    DBool completedNormally;
    explicit _UnixThreadScopeGuard(DThreadData* td) : tdata(td), retVal(nullptr), completedNormally(false)
    {
        t_unixThreadFallback.tdata = td;
    }
    ~_UnixThreadScopeGuard()
    {
        t_unixThreadFallback.tdata = nullptr;
        _FinalizeUnixManagedThread(tdata, retVal, completedNormally);
    }
    D_DISALLOW_COPY_AND_ASSIGN(_UnixThreadScopeGuard)
};

static DVoid* DManagedThread_Unix(DVoid* para)
{
    DThreadData* tdata = (DThreadData*)para;
    DThreadStartGate* gate = (DThreadStartGate*)tdata->waitEvent;
    const DUInt32 self = DThread::GetCurThreadID();
    gate->lock.Lock();
    gate->tid = self;
    gate->state = 1;
    gate->cv.NotifyAll();
    while (gate->state != 2)
        gate->cv.Wait(100);
    gate->lock.Unlock();

    _UnixThreadScopeGuard exitGuard(tdata);
    DThreadStart f = (DThreadStart)(tdata->fn);
    DVoid* ret = f(tdata->para);
    exitGuard.retVal = ret;
    exitGuard.completedNormally = true;
    return ret;
}

static DVoid _FreeStartGate(DThreadData* tdata)
{
    if (tdata->waitEvent == NULL) return;
    ((DThreadStartGate*)tdata->waitEvent)->~DThreadStartGate();
    DFREE(tdata->waitEvent);
    tdata->waitEvent = NULL;
}
#endif

// 进程正常退出 (main return / exit) 时放掉起跑闸门。
//
// 线程表 g_ThreadRunningList 的静态析构 (~DSList → Clear) 按节点类型放掉 DThreadData, 但不认识挂在上面的闸门 ——
// 闸门只有 ClearThreadData 才放, 而正常退出的程序不会去调它。于是**起过线程、正常 return 的程序每个线程槽漏一个
// 闸门** (LSan: Direct leak, 192 字节; 2026-09-29 dreamui_test 起了个线程才撞上 —— dream_test 走 _exit 不跑析构,
// 一直没暴露)。本对象定义在两张表之后: 同一翻译单元里的静态对象按定义的**逆序**析构, 它先于表析构, 趁节点还在
// 把闸门放掉。POSIX 只放已放行的 (state == 2), Windows 还需关闭缓存的启动事件.
// 正常返回或卸载模块前, 调用方须先结束模块线程, 不能在仍使用线程表时销毁它.
struct _DThreadGateReaper
{
    _DThreadGateReaper() {}
    ~_DThreadGateReaper()
    {
        _DThreadGlobalsPin pin;
        if (!pin.active) return;
        g_trlistMutex.Lock();
        for (DSLinkNode* it = g_ThreadRunningList.GetHead(); it != nullptr; it = it->pNext)
        {
            DThreadData* td = (DThreadData*)(it->pData);
            if (td == NULL || td->waitEvent == NULL) continue;
#if defined(BUILD_FOR_WINDOWS)
            _FreeStartGate(td);
#else
            DThreadStartGate* gate = (DThreadStartGate*)td->waitEvent;
            gate->lock.Lock();
            DBool started = gate->state == 2;
            gate->lock.Unlock();
            if (started) _FreeStartGate(td);
#endif
        }
        g_trlistMutex.Unlock();
    }
    D_DISALLOW_COPY_AND_ASSIGN(_DThreadGateReaper)
};
static _DThreadGateReaper g_threadGateReaper;


///////////////////////////////////////////////////////////////////////////////
// DThread
//
// http://docs.libuv.org/en/v1.x/threading.html?highlight=uv_once#c.uv_once
//

DBool DThread::Init()
{
    _EnsureThreadGlobals();
    // Init在主线程调用一次，用来初始化主线程的信息
    if (!g_ThreadRunningList.IsEmpty()) return false;

    // 初始化的时候，添加主线程的数据进去
    DThreadData* tdata = (DThreadData*)DALLOC(sizeof(DThreadData));
    if (tdata != nullptr)
    {
        DStdLib::memset(tdata, 0, sizeof(DThreadData));
        tdata->handle = nullptr;  // 主线程
        tdata->tid = DThread::GetCurThreadID();
        tdata->fn = nullptr;    //  main函数
        tdata->para = nullptr;  //  main函数的参数
        tdata->startTime = DTime::GetUnixTimeStamp64();
        tdata->stackSize = 0;  //  栈的大小
        tdata->exitCode = 0;   //  退出码
        tdata->isMain = true;
        tdata->joined = true;     // 主线程从不被 join
        tdata->finished = false;  // 主线程槽位永不复用 (Acquire 扫描跳过 isMain)
        tdata->waitEvent = nullptr;

        // 添加到链表
        g_trlistMutex.Lock();
        DSLinkNode* previousTail = g_ThreadRunningList.GetTail();
        g_ThreadRunningList.Add(nullptr, DThread::GetCurThreadID(), DSLinkNodeType::DThreadData);
        DSLinkNode* reserved = g_ThreadRunningList.GetTail();
        DBool registered = reserved != previousTail;
        if (registered) reserved->pData = tdata;
        g_trlistMutex.Unlock();
        if (!registered)
        {
            DFREE(tdata);
            return false;
        }
        return true;
    }

    return false;
}

DVoid DThread::ClearThreadData()
{
    _DThreadGlobalsPin pin;
    if (!pin.active) return;
    g_trlistMutex.Lock();
    // 台账 §2.29: 槽位上的起跑闸门跟节点一起放 (节点由下面的 FreeList 放)
    for (DSLinkNode* it = g_ThreadRunningList.GetHead(); it != nullptr; it = it->pNext)
    {
        DThreadData* td = (DThreadData*)(it->pData);
        if (td != NULL) _FreeStartGate(td);
    }
    DSList::FreeList(g_ThreadRunningList);
    g_trlistMutex.Unlock();

    g_tflistMutex.Lock();
    DSList::FreeList(g_ThreadFinishList);
    g_tflistMutex.Unlock();
}

// 为新线程取一个 DThreadData 槽位: 优先原地复用一个已 reap 的节点, 否则新分配.
//
// 动机: 旧版每次 Create 都 DALLOC 一个节点 append 到 g_ThreadRunningList 且永不
// 移除 → 长跑服务反复 spawn 短命线程会让链表无界增长, FindThread 的 O(n) 扫描
// 越来越慢 (审计发现的内存/性能缺陷). 复用把链表上限钳在 "峰值并发线程数".
//
// 安全性 (zero-UAF-by-construction): 节点本身 (含其 DThreadData) 永不 free, 故
// FindThread 返回的裸指针永不悬空到已释放内存. Find32 按 tid 匹配, 复用节点带着
// 新 tid → 旧 tid 的查询不会命中它. 复用只发生在 finished==true 的槽位 (= 已 join
// 完成, 见 WaitFinish 的 reap), 该状态由 g_trlistMutex 建立 happens-before, 故复用
// 时的字段覆写与上一轮 worker / WaitFinish 的访问之间有锁序, 不构成 data race.
//
// 返回值: 复用时 *ppNode = 既有链表节点 (成功后须把 nData32 重发布为新 tid);
// 新分配时 *ppNode = NULL (成功后由调用方 Add 入链表). OOM 时返回 NULL.
static DThreadData* AcquireThreadData(DSLinkNode** ppNode)
{
    _EnsureThreadGlobals();
    g_trlistMutex.Lock();
    for (DSLinkNode* it = g_ThreadRunningList.GetHead(); it != nullptr; it = it->pNext)
    {
        DThreadData* td = (DThreadData*)(it->pData);
        // 只复用已 reap 的非主线程槽 (finished 短路在前 → 非复用槽不读 isMain).
        if (td != NULL && td->finished && !td->isMain)
        {
            // 锁内 claim: 立刻翻 finished=false 让其它 Create 扫描 / WaitFinish 跳过.
            // tid/nData32 清 0 (0 非有效线程 id) → 建线程半程中 FindThread(真 tid)
            // 不会误命中这个仍在初始化的槽. handle 在 reap 时已为 NULL, 这里冗余确认.
            td->finished = false;
            td->joined = false;
            td->handle = nullptr;
            td->tid = 0;
            it->nData32 = 0;
            *ppNode = it;
            g_trlistMutex.Unlock();
            return td;
        }
    }
    g_trlistMutex.Unlock();

    *ppNode = NULL;
    DThreadData* td = (DThreadData*)DALLOC(sizeof(DThreadData));
    if (td != nullptr)
    {
        // 新节点入链表前不可见, 这些字段的初值由后续 Add 的锁释放发布.
        td->joined = false;
        td->finished = false;
        td->handle = nullptr;
        td->waitEvent = nullptr;
        td->tid = 0;
    }
    return td;
}

// CreateEx 失败回退: 已登记的槽归还空闲池, 未登记的槽直接释放。
// 失败发生在系统线程启动前, 启动事件/闸门也可立即释放。
static DVoid ReleaseThreadData(DThreadData* tdata, DSLinkNode* reusedNode)
{
    if (reusedNode != NULL)
    {
        _FreeStartGate(tdata);
        g_trlistMutex.Lock();
        tdata->joined = true;    // No native thread was started for this reservation.
        tdata->finished = true;  // 归还: 下次 Create 可再复用 (handle 已为 NULL)
        g_trlistMutex.Unlock();
        return;
    }
#if defined(BUILD_FOR_WINDOWS)
    if (tdata->waitEvent != nullptr) DWinAPI_CloseHandle((HANDLE)tdata->waitEvent);
#else
    _FreeStartGate(tdata);  // POSIX 起跑闸门 (台账 §2.29)
#endif
    DFREE(tdata);
}

// 创建一个线程，得到其thread_id
DBool DThread::Create(DThreadStart fn, DVoid* para, DUInt32* tid)
{
    return CreateEx(fn, para, 0, 0, false, tid);
}

// stackSize 0表示使用 /STACK:[reserve][,commit] 默认 reserve是1M commit是1页。
// 指定的话，reserve=max(cbStackSize,1M) reserve=cbStackSize
// createFlags 0表示立即调度，CREATE_SUSPENDED表示稍后Resume
DBool DThread::CreateEx(DThreadStart fn, DVoid* para, DUInt32 stackSize, DUInt32 createFlags, DBool bInherit,
                        DUInt32* tid)
{
    // 1.取记录节点 — 优先复用一个已 reap 的槽位 (有界增长), 否则新分配.
    //   reusedNode != NULL 时 tdata 已在链表中 (待发布新 tid); == NULL 时新分配 (待 Add).
    DSLinkNode* reusedNode = NULL;
    DThreadData* tdata = AcquireThreadData(&reusedNode);
    if (tdata == nullptr) return false;

    // 2.保存创建参数 (joined/finished/handle/waitEvent/tid 已由 AcquireThreadData 处理).
    // DThreadData::fn 声明为 DVoid* 通用槽位；DThreadStart 是函数指针。
    // 在 GCC 下隐式转换不通过，显式 reinterpret_cast 即可。
    tdata->fn = (DVoid*)(void*)fn;
    tdata->para = para;
    tdata->stackSize = stackSize;
    tdata->createFlags = createFlags;
    tdata->startTime = DTime::GetUnixTimeStamp64();
    tdata->exitTime = 0;
    tdata->exitCode = 0;
    tdata->isMain = false;
    tdata->errorCode = 0;

    // Reserve the list node before starting a native thread. The zero key is
    // replaced under the list lock once the native handle and ID are ready.
    if (reusedNode == NULL)
    {
        g_trlistMutex.Lock();
        DSLinkNode* previousTail = g_ThreadRunningList.GetTail();
        g_ThreadRunningList.Add(nullptr, 0, DSLinkNodeType::DThreadData);
        DSLinkNode* reserved = g_ThreadRunningList.GetTail();
        if (reserved != previousTail)
        {
            reserved->pData = tdata;
            reusedNode = reserved;
        }
        g_trlistMutex.Unlock();
        if (reusedNode == NULL)
        {
            ReleaseThreadData(tdata, NULL);
            return false;
        }
    }

    // 3. 创建新的线程
#if defined(BUILD_FOR_WINDOWS)

    // 让托管线程等待在这个事件上. 复用槽位沿用既有 auto-reset event (上一轮 worker
    // 已 wait 消费 → 现非激发态), 新槽位才创建 — 避免每次 Create 泄漏一个 event handle.
    HANDLE tWait = (HANDLE)tdata->waitEvent;
    if (tWait == NULL)
    {
        // Windows上用 _beginthreadex 保证对应的C运行时得到处理 — PS: 我不需要 C 库了.
        tWait = DWinAPI_CreateEventW(NULL, FALSE, FALSE, 0);
        if (tWait == NULL)
        {
            ReleaseThreadData(tdata, reusedNode);
            return false;
        }
        tdata->waitEvent = tWait;
    }
    else
    {
        DWinAPI_ResetEvent(tWait);  // 防御性: 确保非激发, worker 必须等到下面的 SetEvent
    }

    DWORD dwThreadID = 0;
    HANDLE hThread = NULL;
    if (!bInherit)
    {
        hThread = DWinAPI_CreateThread(NULL, stackSize, DManagedThread_Win, tdata, createFlags, &dwThreadID);
    }
    else
    {
        SECURITY_ATTRIBUTES sa;
        sa.nLength = sizeof(sa);         // Used for versioning
        sa.lpSecurityDescriptor = NULL;  // Address of an initialized SD
        sa.bInheritHandle = TRUE;        // 如果想让子进程继承到这个线程句柄，可以设置，通常不需要
        hThread = DWinAPI_CreateThread(&sa, stackSize, DManagedThread_Win, tdata, createFlags, &dwThreadID);
    }

    // CreateThread 失败返回的是 NULL (不是 INVALID_HANDLE_VALUE)。旧代码判
    // INVALID_HANDLE_VALUE 永不成立, 失败时会带着 NULL 句柄继续往下 → tdata/tWait
    // 泄漏 + 后续对 NULL 句柄 WaitForSingleObject (审计发现的 Critical)。
    if (hThread == NULL || hThread == INVALID_HANDLE_VALUE)
    {
        ReleaseThreadData(tdata, reusedNode);  // waitEvent 随槽位保留 (复用) 或被关闭 (新槽)
        return false;
    }

    // 全部都成功了 — 在锁内发布 handle/tid (GetAllDumpString/WaitFinish 锁内读 handle).
    g_trlistMutex.Lock();
    tdata->startTime = ++s_threadCreateSeq;
    tdata->handle = hThread;
    tdata->tid = dwThreadID;
    reusedNode->nData32 = dwThreadID;
    g_trlistMutex.Unlock();

    // 返回线程ID
    if (tid != nullptr) *tid = dwThreadID;

    // 托管线程可以开始跑了
    DWinAPI_SetEvent(tWait);

#else


    // 起跑闸门 (台账 §2.29): 复用槽位沿用上一轮的, 新槽位才建。
    DThreadStartGate* gate = (DThreadStartGate*)tdata->waitEvent;
    if (gate == NULL)
    {
        gate = (DThreadStartGate*)DALLOC(sizeof(DThreadStartGate));
        if (gate == NULL)
        {
            ReleaseThreadData(tdata, reusedNode);
            return false;
        }
        DNewAt(gate) DThreadStartGate();
        tdata->waitEvent = gate;
    }
    gate->state = 0;

    // Linux上用 pthread_create 创建; 入口是托管函数 DManagedThread_Unix —— 它先报 ID、等放行, 再调用户函数 fn(para)
    pthread_attr_t attr;
    pthread_attr_t* pAttr = nullptr;
    if (stackSize > 0)
    {
        if (DUNIX_API_pthread_attr_init(&attr) == 0)
        {
            const DSizeT kMinStack = 65536;
            DSizeT actualStack = (DSizeT)stackSize;
            if (actualStack < kMinStack) actualStack = kMinStack;
            // 对齐至 16KB 页大小 (macOS ARM64 / Linux 要求页对齐, 否则返 EINVAL)
            const DSizeT kPageAlign = 16384;
            actualStack = (actualStack + kPageAlign - 1) & ~(kPageAlign - 1);
            if (DUNIX_API_pthread_attr_setstacksize(&attr, actualStack) == 0)
            {
                pAttr = &attr;
            }
            else
            {
                const DSizeT kAlign64K = 65536;
                actualStack = (actualStack + kAlign64K - 1) & ~(kAlign64K - 1);
                if (DUNIX_API_pthread_attr_setstacksize(&attr, actualStack) == 0)
                {
                    pAttr = &attr;
                }
                else
                {
                    DUNIX_API_pthread_attr_destroy(&attr);
                }
            }
        }
    }

    pthread_t t_pthread;
    int ret = DUNIX_API_pthread_create(&t_pthread, pAttr, DManagedThread_Unix, tdata);
    if (pAttr != nullptr)
    {
        DUNIX_API_pthread_attr_destroy(&attr);
    }
    if (ret != 0)  // 常见错误码有 EAGAIN EINVAL
    {
        ReleaseThreadData(tdata, reusedNode);
        return false;
    }

    // 等子线程报上自己的 ID, 挂表就用它 —— Linux 上是内核 TID (跟子线程里的 GetCurThreadID、日志里的 [T:…] 一致),
    // Mac 上是 mach port (跟以前 pthread_to_thread_id 算出来的一样)。
    gate->lock.Lock();
    while (gate->state != 1)
        gate->cv.Wait(100);
    const DUInt32 newtid = gate->tid;
    gate->lock.Unlock();
    g_trlistMutex.Lock();
    tdata->startTime = ++s_threadCreateSeq;
    tdata->handle = (void*)t_pthread;
    tdata->tid = newtid;
    reusedNode->nData32 = newtid;
    g_trlistMutex.Unlock();
    // 挂好了才放行 —— 子线程跑用户函数时, FindThread(自己的 GetCurThreadID) 一定查得到。
    gate->lock.Lock();
    gate->state = 2;
    gate->cv.NotifyAll();
    gate->lock.Unlock();

    // 返回线程ID
    if (tid != nullptr) *tid = newtid;


#endif

    return true;
}

// 关闭线程句柄.
// 真 bug 修复: 旧版先 Lock(g_trlistMutex) 再调 FindThread(), 而 FindThread()
// 内部又 Lock 同一把非可重入 mutex → 同线程二次锁 → 死锁. coverage build 下
// 跑 DTestThread::TestHelpers 触发. 这里改成直接内联 Find32, 不调 FindThread.
DVoid DThread::CloseThreadHandle(DUInt32 tid)
{
    _EnsureThreadGlobals();
    g_trlistMutex.Lock();
    // 台账 §2.29: 找句柄还在的那条 (同 WaitFinish 的全表扫) —— 同一个 ID 可能还挂着早已退出的旧线程的记录
    // (以前 Linux 上 glibc 复用控制块时经常撞; 换成内核 TID 之后只剩 TID 回绕这一种), 只取第一条会拿到旧的、
    // 新线程没被 detach。同 tid 多条 handle != NULL 时优先活线程与最新创建条目。
    DSLinkNode* pNode = nullptr;
    DThreadData* pBest = nullptr;
    for (DSLinkNode* it = g_ThreadRunningList.GetHead(); it != nullptr; it = it->pNext)
    {
        if (it->nData32 != tid) continue;
        DThreadData* td = (DThreadData*)(it->pData);
        if (td != NULL && td->handle != NULL && _IsBetterThreadCandidate(td, pBest))
        {
            pNode = it;
            pBest = td;
        }
    }
    if (pNode != nullptr)
    {
        DThreadData* pTData = (DThreadData*)(pNode->pData);
        // handle!=NULL 守卫: WaitFinish 现在 join 后会 CloseHandle 并置 NULL, 此处
        // 再无脑 CloseHandle 会二次关闭 (句柄值可能已被回收 → 误关无关句柄). 关后置
        // NULL 同样防自身被二次调用.
        if (pTData != NULL && pTData->handle != NULL)
        {
#if defined(BUILD_FOR_WINDOWS)
            DWinAPI_CloseHandle((HANDLE)(pTData->handle));
            pTData->handle = nullptr;
#else
            // 真 bug 修复 (2026-09 Base review §1.2): 本段此前整体只在 Win 分支内,
            // POSIX 是纯 no-op —— 而头文件契约写的是 "POSIX: pthread_detach".
            // 于是 fire-and-forget 线程 (创建后只调 CloseThreadHandle 不 WaitFinish)
            // 从不 detach, 退出后 pthread 栈与 TCB 一直不被回收。
            // 与 Win 一致把 handle 置 NULL (WaitFinish 见 NULL 会走 "没真的等" 分支)。
            //
            // 注意: 若线程仍在跑 (exitTime == 0), 这里不能提前置 finished=true, 由 worker
            // 在 DManagedThread 末尾的 g_trlistMutex 内见到 handle == nullptr 后自行置位;
            // 若 worker 在 CloseThreadHandle 之前已退出 (exitTime != 0), 此时两边都已结束,
            // 立即标记 finished=true 供后续 Create 原地复用。
            DUNIX_API_pthread_detach((pthread_t)(pTData->handle));
            pTData->handle = nullptr;
#endif
            if (pTData->exitTime != 0)
            {
                pTData->joined = true;
                pTData->finished = true;
            }
        }
    }
    g_trlistMutex.Unlock();
}

// 当前运行线程的ID：Windows上是 DWORD，Linux上是
// pthread_t 本质上是一个地址 指向 [struct pthread] [线程局部存储] [线程栈]，所以不同进程的可能相同
// syscall(__NR_gettid) 返回的是 LWP(轻量级进程) 的ID，是个int，全局唯一
DUInt32 DThread::GetCurThreadID()
{
#if defined(BUILD_FOR_WINDOWS)
    return DWinAPI_GetCurrentThreadId();
#else
    return DUNIX_API_thread_self_id();
#endif
}

DVoid* DThread::GetCurThreadHandle()
{
#if defined(BUILD_FOR_WINDOWS)
    return (DVoid*)DWinAPI_GetCurrentThread();  // 返回一个伪句柄，并非真实的
#else
    return nullptr;
#endif
}

DBool DThread::SetCurrentThreadName(DCStr name)
{
    if (name == nullptr) return false;
    return DBaseAPI::SetCurrentThreadName(name);
}

static DThreadData* FindThreadLocked(DUInt32 tid);

DVoid* DThread::GetExitCode(DUInt32 tid)
{
    _EnsureThreadGlobals();
    g_trlistMutex.Lock();
    DThreadData* pNode = FindThreadLocked(tid);
    DVoid* code = (pNode != nullptr) ? pNode->exitCode : nullptr;
    g_trlistMutex.Unlock();
    return code;
}

// 调用方必须已执行 _EnsureThreadGlobals() 且持有 g_trlistMutex。
static DThreadData* FindThreadLocked(DUInt32 tid)
{
    DThreadData* pBestHandle = nullptr;
    DThreadData* pBestAny = nullptr;
    for (DSLinkNode* it = g_ThreadRunningList.GetHead(); it != nullptr; it = it->pNext)
    {
        if (it->nData32 != tid) continue;
        DThreadData* td = (DThreadData*)(it->pData);
        if (td == NULL) continue;
        if (pBestAny == nullptr || (td->isMain && !pBestAny->isMain) ||
            (!pBestAny->isMain && td->startTime >= pBestAny->startTime))
        {
            pBestAny = td;
        }
        if (td->handle != NULL && _IsBetterThreadCandidate(td, pBestHandle))
        {
            pBestHandle = td;
        }
    }
    return (pBestHandle != nullptr) ? pBestHandle : pBestAny;
}

DVoid DThread::Terminate(DUInt32 tid, DUInt32 exitcode)
{
    _EnsureThreadGlobals();
    g_trlistMutex.Lock();
#if defined(BUILD_FOR_WINDOWS)
    DThreadData* pNode = FindThreadLocked(tid);
    if (pNode != NULL && pNode->handle != NULL)
    {
        if (DWinAPI_TerminateThread((HANDLE)(pNode->handle), (DWORD)exitcode))
        {
            DUInt64 exitTs = DTime::GetUnixTimeStamp64();
            if (exitTs == 0) exitTs = 1;
            pNode->exitCode = (DVoid*)(DSizeT)exitcode;
            pNode->exitTime = exitTs;
            g_exitCond.NotifyAll();
        }
    }
#else
    // POSIX: pthread_cancel 发 cancel request. 目标线程在 cancellation
    // point (大多数 syscall) 接到并经 pthread_cleanup_push 登记 exitTime 后退出.
    DThreadData* pNode = FindThreadLocked(tid);
    if (pNode != NULL && pNode->handle != NULL)
    {
        pNode->exitCode = (DVoid*)(DSizeT)exitcode;
        DUnixAPI::pthread_cancel((pthread_t)pNode->handle);
    }
#endif
    g_trlistMutex.Unlock();
}

DBool DThread::IsActive(DUInt32 tid)
{
    _EnsureThreadGlobals();
    g_trlistMutex.Lock();
    DThreadData* pBest = nullptr;
    for (DSLinkNode* it = g_ThreadRunningList.GetHead(); it != nullptr; it = it->pNext)
    {
        if (it->nData32 != tid) continue;
        DThreadData* td = (DThreadData*)(it->pData);
        if (td != NULL && td->handle != NULL && _IsBetterThreadCandidate(td, pBest))
        {
            pBest = td;
        }
    }
    DBool active = false;
    // POSIX: 对已退出的 pthread_t 调 pthread_kill(h, 0) 属 POSIX 未定义行为 (glibc/macOS
    // 在 join 前栈/TCB 已解映射或复用会崩溃)。受管线程退出时在 g_trlistMutex 内写非零
    // exitTime, WaitFinish/CloseThreadHandle 在锁内将 handle 置 nullptr, 故直接锁内判状态。
    if (pBest != nullptr && pBest->handle != nullptr && !pBest->finished && pBest->exitTime == 0)
    {
#if defined(BUILD_FOR_WINDOWS)
        DWORD dwCode = 0;
        active = DWinAPI_GetExitCodeThread((HANDLE)(pBest->handle), &dwCode) && (dwCode == STILL_ACTIVE);
#else
        active = true;
#endif
    }
    g_trlistMutex.Unlock();
    return active;
}

// 挂起一个线程, 返回之前的 suspend count，最大 MAXIMUM_SUSPEND_COUNT = 127
// 挂起之前需要小心，避免被挂起的线程持有lock，造成死锁
DUInt32 DThread::Suspend(DUInt32 tid)
{
#if defined(BUILD_FOR_WINDOWS)
    _EnsureThreadGlobals();
    g_trlistMutex.Lock();
    DUInt32 ret = 0;
    DThreadData* pNode = FindThreadLocked(tid);
    if (pNode != NULL && pNode->handle != NULL)
    {
        ret = DWinAPI_SuspendThread(pNode->handle);
    }
    g_trlistMutex.Unlock();
    return ret;
#else

    // Mac/iOS 的 Mach thread_suspend/thread_resume 需要 thread_act_t (mach
    // port), pthread_t/DUInt32 没法直接转; 真要做需要 pthread_mach_thread_np.
    // 现在没用例, 先 stub 0 让编译过, 用到再补真实现.
    (void)tid;
    return 0;

#endif
}

// 恢复一个线程
DUInt32 DThread::Resume(DUInt32 tid)
{
#if defined(BUILD_FOR_WINDOWS)
    _EnsureThreadGlobals();
    g_trlistMutex.Lock();
    DUInt32 ret = 0;
    DThreadData* pNode = FindThreadLocked(tid);
    if (pNode != NULL && pNode->handle != NULL)
    {
        ret = DWinAPI_ResumeThread(pNode->handle);
    }
    g_trlistMutex.Unlock();
    return ret;
#else
    (void)tid;
    return 0;
#endif
}

// 让当前线程切换到其它线程, Windows上每个线程运行20ms左右，GetSystemTimeAdjustment, Spy++
// Sleep(0) 仍然会让当前线程参与调度，Switch则会让低优线程调度。
DBool DThread::SwitchToOthers()
{
#if defined(BUILD_FOR_WINDOWS)
    return DWinAPI_SwitchToThread() ? true : false;
#else
    return DUNIX_API_sched_yield() == 0;
#endif
}


DVoid DThread::SleepMs(DUInt32 ms)
{
#if defined(BUILD_FOR_WINDOWS)
    DWinAPI_Sleep(ms);
#else
    // 旧版 Unix 分支空实现 — 调用方期待睡眠但实际无效, 导致 spin-poll
    // 模式 (DTestNetReceiver 等) 把全 timeout 跑完, worker thread 都没
    // 机会被调度. 用 DBaseAPI::SleepMs (走 nanosleep) 走通.
    DBaseAPI::SleepMs(ms);
#endif
}

#if defined(BUILD_FOR_WINDOWS)
DUInt64 FileTimeToDUInt64(PFILETIME pft)
{
    return (Int64ShllMod32(pft->dwHighDateTime, 32) | pft->dwLowDateTime);
}
#endif

DBool DThread::GetRunTimes(DUInt32 tid, DUInt64* kernel_time, DUInt64* user_time)
{
#if defined(BUILD_FOR_WINDOWS)
    if (kernel_time == NULL || user_time == NULL) return false;
    _EnsureThreadGlobals();
    g_trlistMutex.Lock();
    DThreadData* pNode = FindThreadLocked(tid);
    if (pNode == NULL || pNode->handle == NULL)
    {
        g_trlistMutex.Unlock();
        return false;
    }

    FILETIME ftKernelTime;
    FILETIME ftUserTime;
    FILETIME ftDummy;
    DBool ok = DWinAPI_GetThreadTimes((HANDLE)pNode->handle, &ftDummy, &ftDummy, &ftKernelTime, &ftUserTime) != 0;
    g_trlistMutex.Unlock();
    if (!ok) return false;
    *kernel_time = FileTimeToDUInt64(&ftKernelTime);
    *user_time = FileTimeToDUInt64(&ftUserTime);
    return true;
#else
    D_UNUSED(tid);
    D_UNUSED(kernel_time);
    D_UNUSED(user_time);
    return false;
#endif
}

DStringA DThread::GetContextStr(DUInt32 tid)
{
    DStringA strRet;
#if defined(BUILD_FOR_WINDOWS)
    _EnsureThreadGlobals();
    CONTEXT Context = {};
    DBool ok = false;
    if (tid == DThread::GetCurThreadID())
    {
        DWinAPI_RtlCaptureContext(&Context);
        ok = true;
    }
    else
    {
        g_trlistMutex.Lock();
        DThreadData* pNode = FindThreadLocked(tid);
        if (pNode != NULL && pNode->handle != NULL)
        {
            DWORD susp = DWinAPI_SuspendThread((HANDLE)pNode->handle);
            if (susp != 0xFFFFFFFFu)
            {
                Context.ContextFlags = CONTEXT_FULL | CONTEXT_DEBUG_REGISTERS;
                ok = DWinAPI_GetThreadContext((HANDLE)pNode->handle, &Context) != 0;
                DWinAPI_ResumeThread((HANDLE)pNode->handle);
            }
        }
        g_trlistMutex.Unlock();
    }
    if (ok)
    {
#if defined(BUILD_FOR_X86) && (BUILD_FOR_X86 == 1)
        strRet = DThread::WinX86ContextToString(&Context);
#elif defined(BUILD_FOR_X64) && (BUILD_FOR_X64 == 1)
        strRet = DThread::WinX64ContextToString(&Context);
#endif
    }
    return strRet;
#else
    D_UNUSED(tid);
    return strRet;
#endif
}

DIntArray DThread::GetAllThreadID()
{
    _EnsureThreadGlobals();
    DIntArray arrRet;
    // 遍历全程持 g_trlistMutex — 其它读写方 (Add/FindThread/FreeList) 都
    // 拿锁, 这里曾裸读, 与并发 Add/退出回收撞上是数据竞争 (审计).
    g_trlistMutex.Lock();
    DSLinkNode* pNode = g_ThreadRunningList.GetHead();
    while (pNode != nullptr)
    {
        arrRet.Add(pNode->nData32);
        pNode = pNode->pNext;
    }
    g_trlistMutex.Unlock();
    return arrRet;
}

#if defined(BUILD_FOR_X86) && (BUILD_FOR_X86 == 1)
DStringA DThread::WinX86ContextToString(void* pcv)
{
    PCONTEXT pc = (PCONTEXT)pcv;  // 头里 opaque void*, 实现内 cast 回 (见 DThread.h)
    DStringA strRet, strTemp;

    // CONTEXT_DEBUG_REGISTERS
    strTemp.Format("Dr0=0x%08x\r\n", pc->Dr0);
    strRet += strTemp;
    strTemp.Format("Dr1=0x%08x\r\n", pc->Dr1);
    strRet += strTemp;
    strTemp.Format("Dr2=0x%08x\r\n", pc->Dr2);
    strRet += strTemp;
    strTemp.Format("Dr3=0x%08x\r\n", pc->Dr3);
    strRet += strTemp;
    strTemp.Format("Dr6=0x%08x\r\n", pc->Dr6);
    strRet += strTemp;
    strTemp.Format("Dr7=0x%08x\r\n", pc->Dr7);
    strRet += strTemp;

    // CONTEXT_SEGMENTS
    strTemp.Format("SegGs=0x%08x\r\n", pc->SegGs);
    strRet += strTemp;
    strTemp.Format("SegFs=0x%08x\r\n", pc->SegFs);
    strRet += strTemp;
    strTemp.Format("SegEs=0x%08x\r\n", pc->SegEs);
    strRet += strTemp;
    strTemp.Format("SegDs=0x%08x\r\n", pc->SegDs);
    strRet += strTemp;

    // CONTEXT_INTEGER
    strTemp.Format("Edi=0x%08x\r\n", pc->Edi);
    strRet += strTemp;
    strTemp.Format("Esi=0x%08x\r\n", pc->Esi);
    strRet += strTemp;
    strTemp.Format("Ebx=0x%08x\r\n", pc->Ebx);
    strRet += strTemp;
    strTemp.Format("Edx=0x%08x\r\n", pc->Edx);
    strRet += strTemp;
    strTemp.Format("Ecx=0x%08x\r\n", pc->Ecx);
    strRet += strTemp;
    strTemp.Format("Eax=0x%08x\r\n", pc->Eax);
    strRet += strTemp;

    // CONTEXT_CONTROL
    strTemp.Format("Ebp=0x%08x\r\n", pc->Ebp);
    strRet += strTemp;
    strTemp.Format("Eip=0x%08x\r\n", pc->Eip);
    strRet += strTemp;
    strTemp.Format("SegCs=0x%08x\r\n", pc->SegCs);
    strRet += strTemp;
    strTemp.Format("EFlags=0x%08x\r\n", pc->EFlags);
    strRet += strTemp;
    strTemp.Format("Esp=0x%08x\r\n", pc->Esp);
    strRet += strTemp;
    strTemp.Format("SegSs=0x%08x\r\n", pc->SegSs);
    strRet += strTemp;

    return strRet;
}
#endif
#if defined(BUILD_FOR_WINDOWS)
#if defined(BUILD_FOR_X64) && (BUILD_FOR_X64 == 1)
DStringA DThread::WinX64ContextToString(void* pcv)
{
    if (pcv == nullptr) return DStringA();
    PCONTEXT pc = (PCONTEXT)pcv;
    DStringA strRet, strTemp;

    strTemp.Format("Rip=0x%016llx\r\n", (unsigned long long)pc->Rip);
    strRet += strTemp;
    strTemp.Format("Rsp=0x%016llx\r\n", (unsigned long long)pc->Rsp);
    strRet += strTemp;
    strTemp.Format("Rbp=0x%016llx\r\n", (unsigned long long)pc->Rbp);
    strRet += strTemp;
    strTemp.Format("Rax=0x%016llx\r\n", (unsigned long long)pc->Rax);
    strRet += strTemp;
    strTemp.Format("Rbx=0x%016llx\r\n", (unsigned long long)pc->Rbx);
    strRet += strTemp;
    strTemp.Format("Rcx=0x%016llx\r\n", (unsigned long long)pc->Rcx);
    strRet += strTemp;
    strTemp.Format("Rdx=0x%016llx\r\n", (unsigned long long)pc->Rdx);
    strRet += strTemp;
    strTemp.Format("Rsi=0x%016llx\r\n", (unsigned long long)pc->Rsi);
    strRet += strTemp;
    strTemp.Format("Rdi=0x%016llx\r\n", (unsigned long long)pc->Rdi);
    strRet += strTemp;
    strTemp.Format("R8=0x%016llx\r\n", (unsigned long long)pc->R8);
    strRet += strTemp;
    strTemp.Format("R9=0x%016llx\r\n", (unsigned long long)pc->R9);
    strRet += strTemp;
    strTemp.Format("R10=0x%016llx\r\n", (unsigned long long)pc->R10);
    strRet += strTemp;
    strTemp.Format("R11=0x%016llx\r\n", (unsigned long long)pc->R11);
    strRet += strTemp;
    strTemp.Format("R12=0x%016llx\r\n", (unsigned long long)pc->R12);
    strRet += strTemp;
    strTemp.Format("R13=0x%016llx\r\n", (unsigned long long)pc->R13);
    strRet += strTemp;
    strTemp.Format("R14=0x%016llx\r\n", (unsigned long long)pc->R14);
    strRet += strTemp;
    strTemp.Format("R15=0x%016llx\r\n", (unsigned long long)pc->R15);
    strRet += strTemp;
    strTemp.Format("EFlags=0x%08x\r\n", (unsigned int)pc->EFlags);
    strRet += strTemp;

    return strRet;
}
#endif
#endif

// 等待某个其它线程运行结束，或者超时
DBool DThread::WaitFinish(DUInt32 tid, DUInt32 timeinms)
{
    _EnsureThreadGlobals();
    if (tid == GetCurThreadID()) return false;  // 不能等待自身, 更不能将自身槽标记可复用。
    // 内联 find — 避开 FindThread→Lock 死锁 (mutex 非递归). 锁内: 找首
    // 个 tid==target && joined==false 的 entry, 置 joined=true. 锁外: 真
    // join (可能阻塞).
    //
    // joined 标记防双 join:
    //   - macOS ASan 'Joining already joined thread' (Linux glibc 静默接受)
    //   - Linux LWP id 线程死后复用 — Atomic 等测试多 sub-test 各自创建
    //     新 worker 拿同一 LWP id; 列表里同时有两个 tdata 共享 tid. Find32
    //     只拿首匹配, 若首个是 stale (joined=true), 新 sub-test 拿不到新
    //     tdata → 看到 stale 已 joined 直接 noop, worker 没等到. Fix: 走
    //     全表扫, 选 tid 匹配 + joined=false 的首个.
    g_trlistMutex.Lock();
    DThreadData* pTData = NULL;
    DSLinkNode* pFallback = NULL;
    for (DSLinkNode* it = g_ThreadRunningList.GetHead(); it != nullptr; it = it->pNext)
    {
        if (it->nData32 != tid) continue;
        DThreadData* td = (DThreadData*)(it->pData);
        if (td != NULL && !td->joined && !td->finished)
        {
            // Backlog 1.13: 同 tid 多条未 join 时优先 handle != NULL 的活条目 —
            // fire-and-forget 的 CloseThreadHandle 残留条目 (handle=NULL) 永不
            // 回收且排在链表前部, tid 回收后新线程的条目会被它挡住 → 真线程
            // 没人 join, 调用方 (DChildProcess::Run) 返回后读线程 UAF。
            // 若旧测试遗留了未 join 的已退出线程且 OS (如 macOS mach port) 已将该 tid
            // 分配给新活线程, _IsBetterThreadCandidate 优先选仍在运行的活线程与最新创建实例。
            if (pFallback == NULL) pFallback = it;
            if (td->handle != NULL && _IsBetterThreadCandidate(td, pTData))
            {
                pTData = td;
            }
        }
    }
    if (pTData != NULL)
    {
        pTData->joined = true;
    }
    else if (pFallback != NULL)
    {
        // 只有残留条目 (handle 都为 NULL): 维持原语义 — claim 之, join 走
        // "没真的等" 分支 (返回 false, 线程可能仍在跑, 槽不复用)。
        DThreadData* td = (DThreadData*)(pFallback->pData);
        td->joined = true;
        pTData = td;
    }
    // handle 副本锁内取出: join 在锁外阻塞, 期间该槽不可被复用 (finished 仍 false,
    // joined 已 true), 故 pTData 内存稳定; 取副本仍守 "裸字段不跨锁" 的纪律.
    // handle 存的是 pthread_create 返回的完整 8-字节 pthread_t / Win HANDLE —
    // 直接用, 绕过 DUInt32 round-trip 截断 (此前 bug fix).
    DVoid* hWait = (pTData != NULL) ? pTData->handle : NULL;
    g_trlistMutex.Unlock();
    if (pTData == NULL) return false;  // 没找到可等的条目 —— 一秒都没等, 如实告诉调用方

    DBool waited = false;
#if defined(BUILD_FOR_WINDOWS)
    if (hWait != NULL) waited = DWinAPI_WaitForSingleObject(hWait, timeinms) == WAIT_OBJECT_0;
#else
    DVoid* joinRet = nullptr;
    DBool gotJoinRet = false;
    if (hWait != NULL)
    {
        if (timeinms == D_INFINITE)
        {
            waited = DUNIX_API_pthread_join((pthread_t)hWait, &joinRet) == 0;
            gotJoinRet = waited;
        }
        else
        {
            DUInt64 deadlineNs = DBaseAPI::MonotonicNs() + (DUInt64)timeinms * 1000000ULL;
            DBool exited = false;
            g_trlistMutex.Lock();
            while (pTData->exitTime == 0)
            {
                if (timeinms == 0) break;
                DUInt64 nowNs = DBaseAPI::MonotonicNs();
                if (nowNs >= deadlineNs) break;
                DUInt64 remMs = (deadlineNs - nowNs + 999999ULL) / 1000000ULL;
                g_exitCond.Wait((DUInt32)(remMs > 0x7FFFFFFFU ? 0x7FFFFFFFU : remMs));
            }
            exited = (pTData->exitTime != 0);
            g_trlistMutex.Unlock();
            if (exited)
            {
                waited = DUNIX_API_pthread_join((pthread_t)hWait, &joinRet) == 0;
                gotJoinRet = waited;
            }
        }
    }
#endif
    if (hWait != NULL && !waited)
    {
        // OS 等待失败不代表线程退出; 保留句柄与槽位, 允许调用方重试。
        g_trlistMutex.Lock();
        pTData->joined = false;
        g_trlistMutex.Unlock();
        return false;
    }

    // reap: 真正 join 完成 → 线程已彻底退出, 释放 OS 资源 (Win 关 handle 修历史
    // 泄漏) 并把槽位标记可复用. 节点永不 free, 故复用不产生 UAF. 仅在确实 join 过
    // (hWait!=NULL) 时才 finished=true — 否则 (句柄已被 CloseThreadHandle 提前关掉)
    // 线程可能仍在跑, 标记复用会让 Create 覆写运行中线程的槽 → 必须避免.
    g_trlistMutex.Lock();
#if defined(BUILD_FOR_WINDOWS)
    if (pTData->handle != NULL)
    {
        if (waited && pTData->exitTime == 0)
        {
            DWORD dwExit = 0;
            if (DWinAPI_GetExitCodeThread((HANDLE)pTData->handle, &dwExit))
            {
                pTData->exitCode = (DVoid*)(DSizeT)dwExit;
            }
            DUInt64 exitTs = DTime::GetUnixTimeStamp64();
            if (exitTs == 0) exitTs = 1;
            pTData->exitTime = exitTs;
        }
        DWinAPI_CloseHandle((HANDLE)pTData->handle);
    }
#else
    if (gotJoinRet)
    {
#if defined(PTHREAD_CANCELED)
        if (joinRet != PTHREAD_CANCELED)
        {
            pTData->exitCode = joinRet;
        }
        else if (pTData->exitCode == nullptr)
        {
            pTData->exitCode = joinRet;
        }
#else
        pTData->exitCode = joinRet;
#endif
    }
#endif
    pTData->handle = nullptr;
    if (waited) pTData->finished = true;
    g_trlistMutex.Unlock();
    return waited;  // 只有 OS 确认线程退出才报告成功。
}

DVoid DThread::WaitEvent(DEvent& ev, DUInt32 timeinms)
{
#if defined(BUILD_FOR_WINDOWS)
    DWinAPI_WaitForSingleObject((HANDLE)ev, timeinms);
#else
    DEventData* evd = (DEventData*)ev.handle;
    if (evd == NULL) return;

    DUInt64 deadlineNs = 0;
    if (timeinms != D_INFINITE)
    {
        deadlineNs = DBaseAPI::MonotonicNs() + (DUInt64)timeinms * 1000000ULL;
    }

    DUNIX_API_pthread_mutex_lock(&evd->mutex);
    DUInt32 myGen = evd->gen;
    evd->waiters++;
    DBool timedOut = false;
    for (;;)
    {
        if (evd->flag)
        {
            if (evd->bAuto) evd->flag = false;  // auto-reset: 放行一个就复位 (D2: 以前不复位)
            break;
        }
        if (evd->gen != myGen)  // 等的时候被 Pulse 过
        {
            if (!evd->bAuto) break;  // manual: Pulse 放行当时所有等待者
            if (evd->tokens > 0)     // auto: Pulse 只放行一个
            {
                evd->tokens--;
                break;
            }
            myGen = evd->gen;  // 名额被别人拿了, 接着等
        }
        if (timedOut) break;
        // spurious wakeup -> 必须用循环; 超时 / 出错之后再查一轮 flag / gen 才走 (刚好在超时那一刻被 Set 的不算超时)
        if (timeinms == D_INFINITE)
        {
            DUNIX_API_pthread_cond_wait(&evd->cond, &evd->mutex);
        }
        else
        {
            DUInt64 nowNs = DBaseAPI::MonotonicNs();
            if (nowNs >= deadlineNs ||
                DUNIX_API_pthread_cond_timedwait_rel_ns(&evd->cond, &evd->mutex, deadlineNs - nowNs) != 0)
            {
                timedOut = true;
            }
        }
    }
    evd->waiters--;
    DUNIX_API_pthread_mutex_unlock(&evd->mutex);
#endif
}


DThreadData* DThread::FindThread(DUInt32 tid)
{
    _EnsureThreadGlobals();
    // 同 tid 可能挂多条: fire-and-forget 线程 CloseThreadHandle 后残留
    // (handle=NULL, joined/finished 恒 false, 槽永不复用) + tid 回收后的新线程。
    // 优先取 handle != NULL 的活线程 (Terminate / DChildProcess::_WinJoinReader
    // 要的都是活的); 没有活的再退回首条 (对无句柄条目本来也只能 no-op)。
    // (Backlog 1.13: 旧版 Find32 首匹配会命中残留项, _WinJoinReader 拿不到
    //  新读线程的句柄 → join 落空 → Run 返回后读线程 UAF。)
    g_trlistMutex.Lock();
    DThreadData* pTData = FindThreadLocked(tid);
    g_trlistMutex.Unlock();
    return pTData;
}

// 测试专用钩子 (见 DThread.h 注释): 头插一条假 fire-and-forget 残留。
// 节点与 DThreadData 均 DALLOC 且永不 free — 与真实条目的生命周期约定一致。
DBool DThread::DebugAddStaleResidue(DUInt32 tid)
{
    _EnsureThreadGlobals();
    DThreadData* td = (DThreadData*)DALLOC(sizeof(DThreadData));
    if (td == NULL) return false;
    DMemZero(td, sizeof(DThreadData));
    td->handle = nullptr;
    td->joined = false;
    td->finished = false;
    td->tid = tid;
    g_trlistMutex.Lock();
    // DSList 无头插: Add 到尾再 Reverse — 链表里 tid 全局唯一, 扫描顺序无语义,
    // 反转对其它条目无影响; 结果是残留条目排在同 tid 活线程条目**之前**
    // (与真实场景"残留先入表"同构)。
    g_ThreadRunningList.Add(td, tid, DSLinkNodeType::DThreadData);
    g_ThreadRunningList.Reverse();
    g_trlistMutex.Unlock();
    return true;
}

DStringA DThread::GetDumpString(DThreadData* tdata)
{
    DStringA strRet;
    if (tdata == nullptr) return strRet;
    if (tdata->isMain)
    {
        strRet.Format("tid:%u, main\r\n", tdata->tid);
    }
    else
    {
        strRet.Format("tid:%u, %p\r\n", tdata->tid, tdata->handle);
    }
    return strRet;
}

DStringA DThread::GetAllDumpString()
{
    _EnsureThreadGlobals();
    DStringA strRet, strTemp;
    g_trlistMutex.Lock();

    DSLinkNode* pNode = g_ThreadRunningList.GetHead();
    while (pNode != nullptr)
    {
        DThreadData* pTD = (DThreadData*)(pNode->pData);
        DUInt32 tid = pNode->nData32;
        if (pTD == NULL || pTD->isMain)
        {
            strTemp.Format("tid:%u, main\r\n", tid);
        }
        else
        {
            strTemp.Format("tid:%u, %p\r\n", tid, pTD->handle);
        }
        strRet += strTemp;
        pNode = pNode->pNext;
    }

    g_trlistMutex.Unlock();
    return strRet;
}

DVoid DThread::Dump()
{
    DStringA strRet = GetAllDumpString();
    strRet.Print();
}


// 旧版两个都空 — DError::SetErrorCode 调用链断裂, caller 拿不到线程局部
// 错误码. tdata->errorCode 字段已存在, 直接读写就行.
DVoid DThread::SetErrorCode(DUInt32 tid, DUInt32 code)
{
    _EnsureThreadGlobals();
    g_trlistMutex.Lock();
    DThreadData* pNode = FindThreadLocked(tid);
    if (pNode != NULL) pNode->errorCode = code;
    g_trlistMutex.Unlock();
}

DUInt32 DThread::GetErrorCode(DUInt32 tid)
{
    _EnsureThreadGlobals();
    g_trlistMutex.Lock();
    DThreadData* pNode = FindThreadLocked(tid);
    DUInt32 code = (pNode != NULL) ? pNode->errorCode : 0;
    g_trlistMutex.Unlock();
    return code;
}


///////////////////////////////////////////////////////////////////////////////
// DMutexLock
// 互斥锁
// Windows 下用 CRITICAL_SECTION，Linux下用 pthread_mutex_t

DMutexLock::DMutexLock()
{
#if defined(BUILD_FOR_WINDOWS)
    // 带 spin count: 短临界区竞争时先自旋 ~4000 次再陷内核休眠, 省掉一次内核态切换
    // (高吞吐多线程网络栈下临界区通常极短, 自旋命中率高). CRITICAL_SECTION 本就递归,
    // 且与 SleepConditionVariableCS 配对 (见 DCondWait), 故不改用 SRWLock.
    DWinAPI_InitializeCriticalSectionAndSpinCount((CRITICAL_SECTION*)&m_cs, 4000);
#else
    DUNIX_API_pthread_mutexattr_init((pthread_mutexattr_t*)&m_attr);
    // 递归 mutex: 与 Windows 的 CRITICAL_SECTION (本就递归) 行为一致, 兑现头文件
    // "递归 mutex 支持同线程多次 Lock" 的承诺。旧代码用 NORMAL, 同线程二次 Lock
    // 在 POSIX 上死锁, 而 Windows 不会 — 跨平台行为分叉 (审计发现)。
    DUNIX_API_pthread_mutexattr_settype((pthread_mutexattr_t*)&m_attr, PTHREAD_MUTEX_RECURSIVE);
    DUNIX_API_pthread_mutex_init((pthread_mutex_t*)&m_mutex, (pthread_mutexattr_t*)&m_attr);
#endif
    m_holder = 0;
    m_recursionCount = 0;
}

DMutexLock::~DMutexLock()
{
    DAssert((DUInt32)DAtomLoad32((DAtomInt32*)&m_holder) == 0 && m_recursionCount == 0);
#if defined(BUILD_FOR_WINDOWS)
    DWinAPI_DeleteCriticalSection((CRITICAL_SECTION*)&m_cs);
#else
    DUNIX_API_pthread_mutexattr_destroy((pthread_mutexattr_t*)&m_attr);
    DUNIX_API_pthread_mutex_destroy((pthread_mutex_t*)&m_mutex);
#endif
}

DVoid DMutexLock::Lock()
{
#if defined(BUILD_FOR_WINDOWS)
    DWinAPI_EnterCriticalSection((CRITICAL_SECTION*)&m_cs);
#else
    DUNIX_API_pthread_mutex_lock((pthread_mutex_t*)&m_mutex);
#endif
    // m_holder 只给 IsLockedByThisThread / 析构断言做诊断用, 且读者比较的是"自己的 tid" (自己写的值在
    // 本线程内顺序可见), 不需要 xchg 全屏障 —— release 存储在 x86 上是普通 mov, 每次加解锁省两条 lock 指令。
    DAtomStoreRelease32((DAtomInt32*)&m_holder, (DInt32)DThread::GetCurThreadID());
    m_recursionCount++;
}

DBool DMutexLock::TryLock()
{
#if defined(BUILD_FOR_WINDOWS)
    if (!DWinAPI_TryEnterCriticalSection((CRITICAL_SECTION*)&m_cs)) return false;
#else
    if (DUNIX_API_pthread_mutex_trylock((pthread_mutex_t*)&m_mutex) != 0) return false;
#endif
    DAtomStoreRelease32((DAtomInt32*)&m_holder, (DInt32)DThread::GetCurThreadID());
    m_recursionCount++;
    return true;
}

DVoid DMutexLock::Unlock()
{
    if (m_recursionCount > 0) --m_recursionCount;
    if (m_recursionCount == 0) DAtomStoreRelease32((DAtomInt32*)&m_holder, 0);
#if defined(BUILD_FOR_WINDOWS)
    DWinAPI_LeaveCriticalSection((CRITICAL_SECTION*)&m_cs);
#else
    DUNIX_API_pthread_mutex_unlock((pthread_mutex_t*)&m_mutex);
#endif
}

DBool DMutexLock::IsLockedByThisThread()
{
    return (DUInt32)DAtomLoad32((DAtomInt32*)&m_holder) == DThread::GetCurThreadID();
}

DVoid DMutexLock::AssertLocked()
{
    DAssert(IsLockedByThisThread());
}


///////////////////////////////////////////////////////////////////////////////
// DMutexLockGuard

DMutexLockGuard::DMutexLockGuard(DMutexLock& lock) : m_lock(lock)
{
    m_lock.Lock();
}

DMutexLockGuard::~DMutexLockGuard()
{
    m_lock.Unlock();
}


///////////////////////////////////////////////////////////////////////////////
// DCondVar
// 条件变量
//
// 解锁和等待这两个步骤必须在同一个原子操作中，
// 才能确保 cond_wait 在唤醒之前不会有其他线程获得这个互斥体对象。
//
//（1）pthread_cond_wait 函数在阻塞时，会释放其绑定的互斥体并阻塞线程。
//（2）收到条件信号时，pthread_cond_wait 会返回并对其绑定的互斥体进行加锁，
// 因此在其下面一定有个对互斥体进行解锁的操作
//
// 存在虚假唤醒的问题（信号中断）spurious wakeup
// 需要在 while 循环里调用
// https://docs.microsoft.com/en-us/windows/win32/sync/condition-variables

DCondVar::DCondVar(DMutexLock& lock) : m_lock(lock)
{
#if defined(BUILD_FOR_WINDOWS)
    DWinAPI_InitializeConditionVariable((CONDITION_VARIABLE*)&m_cond);
#else
    DUNIX_API_pthread_cond_init_monotonic((pthread_cond_t*)&m_cond);
#endif
}

DCondVar::~DCondVar()
{
#if defined(BUILD_FOR_WINDOWS)

#else
    DUNIX_API_pthread_cond_destroy((pthread_cond_t*)&m_cond);
#endif
}

DBool DCondVar::Wait(DUInt32 dwMilliseconds)
{
    DAssert(m_lock.m_recursionCount >= 1);
    DUInt32 savedHolder = DThread::GetCurThreadID();
    DInt32 savedCount = m_lock.m_recursionCount > 0 ? m_lock.m_recursionCount : 1;
    DAtomStoreRelease32((DAtomInt32*)&m_lock.m_holder, 0);
    m_lock.m_recursionCount = 0;
    for (DInt32 i = 1; i < savedCount; ++i)
    {
#if defined(BUILD_FOR_WINDOWS)
        DWinAPI_LeaveCriticalSection((CRITICAL_SECTION*)&(m_lock.m_cs));
#else
        DUNIX_API_pthread_mutex_unlock((pthread_mutex_t*)&(m_lock.m_mutex));
#endif
    }
#if defined(BUILD_FOR_WINDOWS)
    DBool ok = DWinAPI_SleepConditionVariableCS((CONDITION_VARIABLE*)&m_cond, (CRITICAL_SECTION*)&(m_lock.m_cs),
                                                dwMilliseconds)
                   ? true
                   : false;
#else
    DBool ok = false;
    if (dwMilliseconds == D_INFINITE)
    {
        int rc = DUNIX_API_pthread_cond_wait((pthread_cond_t*)&m_cond, (pthread_mutex_t*)&(m_lock.m_mutex));
        ok = (rc == 0);
    }
    else
    {
        int rc = DUNIX_API_pthread_cond_timedwait_rel_ns((pthread_cond_t*)&m_cond, (pthread_mutex_t*)&(m_lock.m_mutex),
                                                         (DUInt64)dwMilliseconds * 1000000ULL);
        ok = (rc == 0);
    }
#endif
    for (DInt32 i = 1; i < savedCount; ++i)
    {
#if defined(BUILD_FOR_WINDOWS)
        DWinAPI_EnterCriticalSection((CRITICAL_SECTION*)&(m_lock.m_cs));
#else
        DUNIX_API_pthread_mutex_lock((pthread_mutex_t*)&(m_lock.m_mutex));
#endif
    }
    DAtomStoreRelease32((DAtomInt32*)&m_lock.m_holder, (DInt32)savedHolder);
    m_lock.m_recursionCount = savedCount;
    return ok;
}

DVoid DCondVar::Notify()
{
#if defined(BUILD_FOR_WINDOWS)
    DWinAPI_WakeConditionVariable((CONDITION_VARIABLE*)&m_cond);
#else
    DUNIX_API_pthread_cond_signal((pthread_cond_t*)&m_cond);
#endif
}

DVoid DCondVar::NotifyAll()
{
#if defined(BUILD_FOR_WINDOWS)
    DWinAPI_WakeAllConditionVariable((CONDITION_VARIABLE*)&m_cond);
#else
    DUNIX_API_pthread_cond_broadcast((pthread_cond_t*)&m_cond);
#endif
}


///////////////////////////////////////////////////////////////////////////////
// DCountDownLatch
// 倒计时，几人一起去爬山

DCountDownLatch::DCountDownLatch(DInt32 count) : m_lock(), m_condvar(m_lock), m_count(count) {}

DVoid DCountDownLatch::Wait()
{
    DMutexLockGuard lock(m_lock);
    while (m_count > 0)
        m_condvar.Wait(D_INFINITE);
}

DVoid DCountDownLatch::CountDown()
{
    DMutexLockGuard lock(m_lock);
    // 多调的 CountDown 不应把 m_count 减成负数 (审计): 否则后续 Wait 的
    // while(m_count>0) 逻辑被破坏, 复用/重置时计数错乱。到 0 即唤醒, 之后钳住。
    if (m_count > 0)
    {
        --m_count;
        if (m_count == 0) m_condvar.NotifyAll();
    }
}

// ---- DSemaphore ----
DSemaphore::DSemaphore(DInt32 initial, DInt32 maxCount) : m_condvar(m_lock), m_count(initial), m_max(maxCount)
{
    if (m_count < 0) m_count = 0;
    if (m_max < 1) m_max = 1;
    if (m_count > m_max) m_count = m_max;
}

DVoid DSemaphore::Acquire()
{
    DMutexLockGuard lock(m_lock);
    while (m_count <= 0)
        m_condvar.Wait(D_INFINITE);
    --m_count;
}

DBool DSemaphore::TryAcquire()
{
    DMutexLockGuard lock(m_lock);
    if (m_count <= 0) return false;
    --m_count;
    return true;
}

DBool DSemaphore::AcquireTimeout(DUInt32 ms)
{
    DMutexLockGuard lock(m_lock);
    DUInt64 deadline = DBaseAPI::MonotonicMs() + ms;
    while (m_count <= 0)
    {
        DUInt64 now = DBaseAPI::MonotonicMs();
        if (now >= deadline) return false;
        DUInt64 left = deadline - now;
        m_condvar.Wait((DUInt32)(left > 0x7FFFFFFFU ? 0x7FFFFFFFU : left));
    }
    --m_count;
    return true;
}

DVoid DSemaphore::Release(DInt32 n)
{
    if (n <= 0) return;
    DMutexLockGuard lock(m_lock);
    DInt32 room = m_max - m_count;
    if (n > room) n = room;
    if (n <= 0) return;
    m_count += n;
    if (n == 1)
        m_condvar.Notify();
    else
        m_condvar.NotifyAll();
}

DInt32 DSemaphore::GetCount() const
{
    DMutexLockGuard lock(m_lock);
    return m_count;
}

// ---- DOnce ----
DOnce::DOnce() : m_condvar(m_lock), m_state(0) {}

DVoid DOnce::Call(DVoid (*fn)(DVoid* arg), DVoid* arg)
{
    {
        DMutexLockGuard lock(m_lock);
        while (m_state == 1)
            m_condvar.Wait(D_INFINITE);  // 别的线程正在跑, 等它完
        if (m_state == 2) return;
        m_state = 1;  // 我来跑
    }
    if (fn != NULL) fn(arg);  // 锁外跑, fn 里可以阻塞
    {
        DMutexLockGuard lock(m_lock);
        m_state = 2;
        m_condvar.NotifyAll();
    }
}

DBool DOnce::IsDone() const
{
    DMutexLockGuard lock(m_lock);
    return m_state == 2;
}

// ---- DBarrier ----
DBarrier::DBarrier(DInt32 parties)
    : m_condvar(m_lock), m_parties(parties < 1 ? 1 : parties), m_waiting(0), m_generation(0)
{
}

DBool DBarrier::Wait()
{
    DMutexLockGuard lock(m_lock);
    DInt32 gen = m_generation;
    if (++m_waiting >= m_parties)
    {
        // 最后一个到: 开下一代, 放行所有人
        m_waiting = 0;
        m_generation++;
        m_condvar.NotifyAll();
        return true;
    }
    while (gen == m_generation)
        m_condvar.Wait(D_INFINITE);
    return false;
}


///////////////////////////////////////////////////////////////////////////////
// DEvent
// 事件

DEvent::DEvent()
{
    handle = NULL;
}

DEvent::~DEvent()
{
    Close();
}

DVoid DEvent::Create(DCWStr wName, DBool bAuto)
{
    if (handle != NULL)
    {
        Close();
    }
#if defined(BUILD_FOR_WINDOWS)
    handle = DWinAPI_CreateEventW(NULL, !bAuto, 0, (LPCWSTR)wName);
#else
    DEventData* event = (DEventData*)DALLOC(DSizeOf(DEventData));
    if (event == NULL)  // 分配失败保护, 避免对 NULL 写 flag
    {
        handle = NULL;
        return;
    }
    event->flag = false;
    event->bAuto = bAuto;
    event->gen = 0;
    event->waiters = 0;
    event->tokens = 0;
    DUNIX_API_pthread_mutex_init(&event->mutex, 0);
    DUNIX_API_pthread_cond_init_monotonic(&event->cond);
    event->name = wName;
    handle = event;  // handle 指向 DEventData 结构体
#endif
}

DVoid DEvent::Close()
{
#if defined(BUILD_FOR_WINDOWS)
    if (handle)
    {
        DWinAPI_CloseHandle(handle);
        handle = NULL;
    }
#else
    if (handle)
    {
        // 旧代码漏了 cond_destroy → 条件变量资源泄漏 / 某些 libc 上 UB (审计)。
        DUNIX_API_pthread_cond_destroy(&((DEventData*)handle)->cond);
        DUNIX_API_pthread_mutex_destroy(&((DEventData*)handle)->mutex);
        DFREE(handle);
        handle = NULL;
    }
#endif
}

DBool DEvent::Set()
{
#if defined(BUILD_FOR_WINDOWS)
    return DWinAPI_SetEvent(handle) ? true : false;
#else
    if (handle)
    {
        DEventData* event = (DEventData*)handle;
        DUNIX_API_pthread_mutex_lock(&event->mutex);
        event->flag = true;
        if (event->bAuto)
            DUNIX_API_pthread_cond_signal(&event->cond);  // auto: 放行一个 (它一进来就复位)
        else
            DUNIX_API_pthread_cond_broadcast(&event->cond);  // manual: 放行所有等待者 (D2: 以前 signal 只醒一个)
        DUNIX_API_pthread_mutex_unlock(&event->mutex);
        return true;
    }
    return false;
#endif
}

DBool DEvent::Reset()
{
#if defined(BUILD_FOR_WINDOWS)
    return DWinAPI_ResetEvent(handle) ? true : false;
#else
    if (handle)
    {
        DEventData* event = (DEventData*)handle;
        DUNIX_API_pthread_mutex_lock(&event->mutex);
        event->flag = false;
        DUNIX_API_pthread_mutex_unlock(&event->mutex);
        return true;
    }
    return false;
#endif
}

DBool DEvent::Pulse()
{
#if defined(BUILD_FOR_WINDOWS)
    return DWinAPI_PulseEvent(handle) ? true : false;
#else
    // Win32 PulseEvent: 放行此刻正在等的线程 (manual 全部 / auto 一个), 然后事件保持未触发; 没人等就什么都不做。
    // 以前是 Set() + Reset(): 被唤醒的线程还没拿到锁, flag 就被 Reset 了, 它看到 false 又睡回去 —— 谁也没放行 (D2)。
    if (handle)
    {
        DEventData* event = (DEventData*)handle;
        DUNIX_API_pthread_mutex_lock(&event->mutex);
        if (event->waiters > 0)
        {
            event->gen++;
            if (event->bAuto)
            {
                event->tokens = 1;
                DUNIX_API_pthread_cond_signal(&event->cond);
            }
            else
            {
                DUNIX_API_pthread_cond_broadcast(&event->cond);
            }
        }
        event->flag = false;
        DUNIX_API_pthread_mutex_unlock(&event->mutex);
        return true;
    }
    return false;
#endif
}


///////////////////////////////////////////////////////////////////////////////
// DRWLock
// 读写锁
// Linux:
// int DUNIX_API_pthread_rwlock_init(pthread_rwlock_t* rwlock, const pthread_rwlockattr_t* attr);
// int DUNIX_API_pthread_rwlock_destroy(pthread_rwlock_t* rwlock);
// 读锁：
// int DUNIX_API_pthread_rwlock_rdlock(pthread_rwlock_t* rwlock);
// int pthread_rwlock_tryrdlock(pthread_rwlock_t* rwlock);
// int pthread_rwlock_timedrdlock(pthread_rwlock_t* rwlock, const struct timespec* abstime);
// 写锁：
// int DUNIX_API_pthread_rwlock_wrlock(pthread_rwlock_t* rwlock);
// int pthread_rwlock_trywrlock(pthread_rwlock_t* rwlock);
// int pthread_rwlock_timedwrlock(pthread_rwlock_t* rwlock, const struct timespec* abstime);
// 读锁共享，写锁独占
// int DUNIX_API_pthread_rwlock_unlock(pthread_rwlock_t* rwlock);
// try不到返回 EBUSY
// 写者优先的读写锁：
// pthread_rwlockattr_t attr;
// DUNIX_API_pthread_rwlockattr_init(&attr);
// pthread_rwlockattr_setkind_np(&attr, PTHREAD_RWLOCK_PREFER_WRITER_NONRECIRSOVE_NP);
// pthread_rwlock_t rwlock;
// DUNIX_API_pthread_rwlock_init(&rwlock, &attr);
// DUNIX_API_pthread_rwlockattr_destroy(&attr);

DRWLock::DRWLock()
{
#if defined(BUILD_FOR_WINDOWS)
    DWinAPI_InitializeSRWLock((SRWLOCK*)&m_lock);
#else
    DUNIX_API_pthread_rwlock_init((pthread_rwlock_t*)&m_lock, nullptr);
#endif
}

DRWLock::~DRWLock()
{
#if defined(BUILD_FOR_WINDOWS)
#else
    DUNIX_API_pthread_rwlock_destroy((pthread_rwlock_t*)&m_lock);
#endif
}

DVoid DRWLock::LockWrite()
{
#if defined(BUILD_FOR_WINDOWS)
    DWinAPI_AcquireSRWLockExclusive((SRWLOCK*)&m_lock);
#else
    DUNIX_API_pthread_rwlock_wrlock((pthread_rwlock_t*)&m_lock);
#endif
}

DBool DRWLock::TryLockWrite()
{
#if defined(BUILD_FOR_WINDOWS)
    return DWinAPI_TryAcquireSRWLockExclusive((SRWLOCK*)&m_lock) != 0;
#else
    return DUNIX_API_pthread_rwlock_trywrlock((pthread_rwlock_t*)&m_lock) == 0;
#endif
}

DVoid DRWLock::UnlockWrite()
{
#if defined(BUILD_FOR_WINDOWS)
    DWinAPI_ReleaseSRWLockExclusive((SRWLOCK*)&m_lock);
#else
    DUNIX_API_pthread_rwlock_unlock((pthread_rwlock_t*)&m_lock);
#endif
}

DVoid DRWLock::LockRead()
{
#if defined(BUILD_FOR_WINDOWS)
    DWinAPI_AcquireSRWLockShared((SRWLOCK*)&m_lock);
#else
    DUNIX_API_pthread_rwlock_rdlock((pthread_rwlock_t*)&m_lock);
#endif
}

DBool DRWLock::TryLockRead()
{
#if defined(BUILD_FOR_WINDOWS)
    return DWinAPI_TryAcquireSRWLockShared((SRWLOCK*)&m_lock) != 0;
#else
    return DUNIX_API_pthread_rwlock_tryrdlock((pthread_rwlock_t*)&m_lock) == 0;
#endif
}

DVoid DRWLock::UnlockRead()
{
#if defined(BUILD_FOR_WINDOWS)
    DWinAPI_ReleaseSRWLockShared((SRWLOCK*)&m_lock);
#else
    DUNIX_API_pthread_rwlock_unlock((pthread_rwlock_t*)&m_lock);
#endif
}

DReadLockGuard::DReadLockGuard(DRWLock& lock) : m_lock(lock)
{
    m_lock.LockRead();
}

DReadLockGuard::~DReadLockGuard()
{
    m_lock.UnlockRead();
}

DWriteLockGuard::DWriteLockGuard(DRWLock& lock) : m_lock(lock)
{
    m_lock.LockWrite();
}

DWriteLockGuard::~DWriteLockGuard()
{
    m_lock.UnlockWrite();
}
