//
//  DEventLoop.h
//
//  自实现单线程事件循环 — IO 多路复用 (epoll/kqueue/select) + timer (一次性 /
//  重复) + 任务队列 + 进程信号. 不依赖 libuv.
//
//  Created by Claude on 2026-05-12 for Dream.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DThread.h"  // DMutexLock
#include "Base/DAtomic.h"  // m_stopRequested 跨线程 (Stop 写 / Run 读), 须原子
// timer 是二叉最小堆按 deadline (见下 m_timers), timer id 表 / fd 表都是本类自带的
// 槽位表 / 开放寻址哈希 —— 不依赖 Data, Async 只依赖 Base。


// IO 事件位 — 跨平台值, 内部映射到 epoll EPOLLIN/EPOLLOUT/EPOLLPRI、kqueue EVFILT_READ/WRITE/EXCEPT(NOTE_OOB).
#define DIO_EVENT_READ 0x01
#define DIO_EVENT_WRITE 0x02
#define DIO_EVENT_ERROR 0x04
#define DIO_EVENT_HANGUP 0x08
#define DIO_EVENT_OOB 0x10


// IO 事件 callback. fd / events / ud 是用户数据.
typedef DVoid (*DIOEventCallback)(DInt32 fd, DUInt32 events, DVoid* ud);

// 任务 callback — Post 进来的, 在 loop 线程跑一次.
typedef DVoid (*DTaskCallback)(DVoid* ud);

// Timer callback — deadline 到时调用. AddTimer 的触发一次; AddTimerRepeat 的每个
// 周期调一次, 直到 CancelTimer.
typedef DVoid (*DTimerCallback)(DVoid* ud);

// 信号 callback — AddSignal 注册. 信号到达后在 loop 线程 (Run / RunOnce 内) 调用,
// 跟 IO / timer 回调同线程, 可随意调 Stop / AddFd / Post. sig = 信号编号.
typedef DVoid (*DSignalEventCallback)(DInt32 sig, DVoid* ud);

// 轮次生命周期钩子 callback (对标 libuv uv_idle_t / uv_prepare_t / uv_check_t):
//   Idle:    每轮 _Tick 在 Prepare 之前触发; 存在活跃 Idle 时本轮 poll 超时压成 0 (不阻塞).
//   Prepare: 每轮进入 poll 之前触发 (适合合并刷出待发 IO 批量).
//   Check:   每轮 poll 醒来之后触发 (适合 IO 后置聚合/指标统计).
typedef DVoid (*DLoopHookCallback)(DVoid* ud);

// 后台阻塞工作回调与主循环完成回调 (对标 libuv uv_queue_work / uv_cancel):
//   DWorkCallback:     在独立工作线程执行 (适合磁盘/CPU/同步阻塞调用, 不阻塞事件循环).
//   DWorkDoneCallback: 始终投递回 DEventLoop 线程执行; cancelled=true 表任务在开始前已被 CancelWork 取消.
typedef DVoid (*DWorkCallback)(DVoid* ud);
typedef DVoid (*DWorkDoneCallback)(DVoid* ud, DBool cancelled);

// 事件循环高精度运行指标快照 (对标 libuv uv_metrics_t / uv_metrics_info / uv_metrics_idle_time):
struct DAPI DLoopMetrics
{
    DUInt64 loopCount;        // 累计事件循环迭代轮次 (_Tick 次数)
    DUInt64 eventsProcessed;  // 累计已派发回调总数 (IO + timer + posted task + signal + hook)
    DUInt64 eventsWaiting;    // 最近一轮内核 poll 醒来就绪的业务 IO 事件数
    DUInt64 idleTimeNs;       // 累计阻塞等待在内核 poll/IOCP 上的纳秒数 (timeout != 0)
    DUInt64 workSubmitted;    // 累计 QueueWork 成功入队次数
    DUInt64 workCompleted;    // 累计 QueueWork 后台执行完成次数
    DUInt64 workCancelled;    // 累计 CancelWork 成功取消次数
    DUInt32 activeFds;        // 当前活跃注册 fd 数
    DUInt32 activeTimers;     // 当前待触发 timer 数
    DUInt32 pendingWork;      // 当前在途 QueueWork 任务数

    DLoopMetrics()
        : loopCount(0),
          eventsProcessed(0),
          eventsWaiting(0),
          idleTimeNs(0),
          workSubmitted(0),
          workCompleted(0),
          workCancelled(0),
          activeFds(0),
          activeTimers(0),
          pendingWork(0)
    {
    }
};


// ----------------------------------------------------------------------------
// DEventLoop — 单线程 reactor.
//
// 作用: 等多个 IO fd 中任一就绪 + 触发 timer + 跑 posted task + 派发进程信号.
//   同一线程一个实例, Run() 阻塞直到 Stop(); 也可 RunOnce / RunNoWait 一轮一轮
//   嵌进别的主循环 (对标 uv_run 的 DEFAULT / ONCE / NOWAIT 三种模式).
//
// 实现:
//   - Linux/Android: epoll_wait + eventfd wake (Linux 上单 fd 8-byte counter)
//   - macOS/iOS:     kqueue + pipe wake (生产 ready)
//   - Windows:       IOCP + 32 分片 \Device\Afd (IOCTL_AFD_POLL, 见 DAPI_IOCP.cpp) + WinSock socketpair wake;
//                    AFD 不可用或 DREAM_IO_BACKEND=select 时自动回退 WSAPoll (堆数组上限 65536 fd).
//   - 跨线程唤醒: Linux=eventfd write u64, Mac/BSD=pipe write 1B, Win=send 1B.
//   - timer: 二叉最小堆 + 槽位 id 表, AddTimer / CancelTimer 都 O(log N).
//   - fd 表: 开放寻址哈希 (Win 的 fd 是 SOCKET 句柄值, 不是小整数), O(1) 查找.
//
// 例:
//   DEventLoop loop;
//   loop.AddFd(fd, DIO_EVENT_READ, my_on_read, &my_state);
//   loop.AddTimer(5000, my_timeout, &my_state);
//   loop.AddTimerRepeat(0, 1000, my_tick, &my_state);   // 立即一次, 之后每秒
//   loop.AddSignal(DBaseAPI::D_SIGINT, my_on_sigint, &my_state);
//   loop.Run();
//   // 其它线程: loop.Stop() 或 loop.Post(my_task, ud) 跨线程投递
// ----------------------------------------------------------------------------
class DAPI DEventLoop
{
public:
    DEventLoop();
    ~DEventLoop();

    // 注册 fd 到 poller. events = DIO_EVENT_READ | DIO_EVENT_WRITE.
    // 不允许重复 Add 同一 fd; 先 DelFd 再 AddFd.
    DBool AddFd(DInt32 fd, DUInt32 events, DIOEventCallback cb, DVoid* ud);

    // 修改 fd 监听的事件集.
    DBool ModFd(DInt32 fd, DUInt32 events);

    // 移除 fd. cb 之后不再触发. 返 true = 本 loop 之前确实在看这个 fd; 没注册过 (或已移除)
    // 返 false —— 返回值由 loop 自己的 fd 表决定, 与后端 (epoll / kqueue / select) 对"删一个
    // 没注册的 fd"各不相同的说法无关.
    DBool DelFd(DInt32 fd);

    // 投递任务到 loop. 跨线程安全 — wake up loop.
    DVoid Post(DTaskCallback cb, DVoid* ud);

    // 跨线程安全投递 + loop 存活校验. 给"持有 loop 裸指针、且可能在 loop
    // 析构后才完成"的后台线程用 (典型: DAsyncResolver worker — 协程超时后
    // 栈上 DEventLoop 已销毁, worker 仍卡在 getaddrinfo). 内部在全局 live-loop
    // 注册表锁内确认 loop 仍存活才 Post, 与 ~DEventLoop 的注销互斥; loop 已死
    // 或任务分配失败时返 false (不投递), 调用方据此自行回收资源. 返 true = 已入队.
    static DBool TryPost(DEventLoop* loop, DTaskCallback cb, DVoid* ud);

    // 注册一次性 timer. delay_ms 从现在算; cb 在该时刻或之后触发一次.
    // 返 timer id (0 = 失败). CancelTimer(id) 取消. 触发过 / 取消过的 id 再
    // Cancel 返 false (id 不复用, 旧 id 不会误伤后来的 timer).
    DUInt64 AddTimer(DUInt32 delay_ms, DTimerCallback cb, DVoid* ud);

    // 重复 timer — 语义同 uv_timer_start(timeout, repeat): first_ms 后首次触发,
    // 之后每 repeat_ms 触发一次, 直到 CancelTimer (回调里 Cancel 自己也行).
    // 下一次的计划时刻 = 本次的计划时刻 + repeat_ms, 不是回调返回时刻, 回调耗时
    // 不会累积成漂移; loop 被卡住错过了整数个周期时不补发, 直接对齐到未来最近
    // 的一个周期 (now + repeat_ms). repeat_ms == 0 等价 AddTimer(first_ms).
    DUInt64 AddTimerRepeat(DUInt32 first_ms, DUInt32 repeat_ms, DTimerCallback cb, DVoid* ud);

    // 取消 timer. O(log N): 槽位表定位 + 堆内删除. 返 true = 原本 pending.
    DBool CancelTimer(DUInt64 timer_id);

    // 主循环. 阻塞直到 Stop(). 退出时把这次 stop 请求消费掉, 之后可以再次 Run
    // (例: DHttpServer "信号 → Stop → 加 drain timer → Run 二次"). 单线程;
    // 回调里嵌套调 Run / RunOnce 直接返回 (不可重入).
    DVoid Run();

    // 跑一轮: posted task + 到期 timer + 到达的信号 + 一次 poll (最多等
    // timeout_ms; <0 = 一直等到有事; 上限自动压到下一个 timer 的到期时刻),
    // poll 醒来后再把这轮新到的 task / 到期 timer 跑掉. 返 true = 这轮干了活
    // (跑过 task / timer / IO 回调 / 信号). 等价 uv_run(UV_RUN_ONCE).
    // Stop 已请求时立即返 false (并消费该请求, 同 Run).
    DBool RunOnce(DInt32 timeout_ms = -1);

    // = RunOnce(0): 不阻塞, 等价 uv_run(UV_RUN_NOWAIT). 嵌进 GUI 消息泵等别的
    // 主循环时用.
    DBool RunNoWait();

    // 触发 Run / RunOnce 退出. 跨线程安全. 请求一直保留到下一次 Run / RunOnce
    // 把它消费掉 (先 Stop 再 Run = 那次 Run 立即返回).
    DVoid Stop();

    // 监听进程信号 sig: OS handler 只写旗标 + 唤醒 loop, cb 在 loop 线程回调.
    // 一个信号同一时刻只归一个 loop (进程级), 后 Add 的替换先前的 (先前 loop 上
    // 的注册作废); 同一 loop 重复 Add 同一 sig = 换 cb. RemoveSignal 撤销并恢复
    // OS 原处置 (POSIX 默认多半是结束进程 — 撤销后再收到就真退了).
    // 同一信号在 loop 处理前多次到达合并成一次回调 (跟 POSIX 信号语义一致).
    //   POSIX: 任何 signal(2) 能装的信号 (D_SIGINT / D_SIGTERM / D_SIGHUP /
    //          D_SIGUSR1 / D_SIGUSR2 ...).
    //   Win:   没有 POSIX 信号, 映射控制台事件: Ctrl-C → D_SIGINT, Ctrl-Break →
    //          D_SIGBREAK, 关闭窗口 / 注销 / 关机 → D_SIGTERM (系统给 5s 左右
    //          宽限, 足够 Stop + drain). DBaseAPI::raise_signal(sig) 也能触发
    //          (软件模拟). 本平台不存在的信号常量是 -1, Add 返 false.
    // 返 false = sig 无效 / cb 为空 / OS 装不上.
    DBool AddSignal(DInt32 sig, DSignalEventCallback cb, DVoid* ud);
    DBool RemoveSignal(DInt32 sig);

    // 装 SIGINT (Ctrl-C) + SIGTERM → Stop(). 基于 AddSignal 实现: 一个信号只归
    // 一个 loop, 后装的替换前者. 配合 DHttpServer.WaitForDrain 实现"Ctrl-C →
    // drain 活跃 conn → 退出"优雅 shutdown 流程. Win 上 Ctrl-C / Ctrl-Break /
    // 关闭控制台窗口都会走到这里 (SetConsoleCtrlHandler, 见 AddSignal).
    DVoid InstallSignalShutdown();

    // 当前线程内的 loop (Run 期间). 协程 / callback 内可用.
    static DEventLoop* Current();

    // 状态查询: 是否正在运行主循环 / 是否收到了 Stop 请求
    DBool IsRunning() const
    {
        return DAtomLoadBool(const_cast<DAtomBool*>(&m_running));
    }
    DBool IsStopRequested() const
    {
        return DAtomLoadBool(const_cast<DAtomBool*>(&m_stopRequested));
    }

    // 诊断: 当前 pending timer 数 (没 fire / 没 cancel 的; 重复 timer 一直算).
    DUInt32 GetPendingTimerCount() const
    {
        return m_timerCount;
    }

    // 诊断: 当前注册的 fd 数 (不含内部 wake fd).
    DUInt32 GetFdCount() const
    {
        return m_fdCount;
    }

    // 轮次钩子 (对标 libuv uv_idle_t / uv_prepare_t / uv_check_t; 单线程 loop 内调用):
    //   Add*:    注册回调, 返非 0 句柄 ID (cb==NULL 或 OOM 返 0); 支持回调内安全自删或增删其它钩子.
    //   Remove*: 摘除对应钩子, 原本活跃返 true, 不存在或已摘除返 false.
    DUInt64 AddIdle(DLoopHookCallback cb, DVoid* ud);
    DBool RemoveIdle(DUInt64 hook_id);
    DUInt64 AddPrepare(DLoopHookCallback cb, DVoid* ud);
    DBool RemovePrepare(DUInt64 hook_id);
    DUInt64 AddCheck(DLoopHookCallback cb, DVoid* ud);
    DBool RemoveCheck(DUInt64 hook_id);

    // 缓存单调时钟 (对标 libuv uv_now / uv_update_time):
    //   Now():        返本轮缓存的单调毫秒时间戳 (每轮 _Tick 开头与 poll 醒来后自动刷新, 热路径零系统调用).
    //   UpdateTime(): 显式强制刷新缓存时间戳 (长耗时同步回调后需要精确当前时间时调用).
    DUInt64 Now() const
    {
        return m_nowMs;
    }
    DVoid UpdateTime();

    // 后台可取消工作队列 (对标 libuv uv_queue_work / uv_cancel):
    //   QueueWork:  将阻塞/CPU 密集型 workFn 投递到后台工作线程池, 完成后将 doneFn(ud, false) 投递回本 loop 线程;
    //               返非 0 任务 ID (workFn==NULL 或 OOM 返 0). 后台池按需惰性启动并在 ~DEventLoop 时安全排空回收.
    //   CancelWork: 若 work_id 尚未开始执行, 取消之 (不执行 workFn) 并投递 doneFn(ud, true) 到 loop 线程, 返 true;
    //               若已开始执行、已完成或 ID 无效, 返 false (对标 UV_EBUSY).
    DUInt64 QueueWork(DWorkCallback workFn, DWorkDoneCallback doneFn, DVoid* ud);
    DBool CancelWork(DUInt64 work_id);
    DUInt32 GetPendingWorkCount() const;

    // 活跃状态与高精度运行指标 (对标 libuv uv_loop_alive / uv_metrics_info / uv_metrics_idle_time):
    DBool IsAlive() const;
    DVoid GetMetrics(DLoopMetrics* out) const;
    DUInt64 GetIdleTimeNs() const;
    DVoid ResetMetrics();
    // 诊断: 返回底层 reactor 后端名称 ("io_uring" / "epoll" / "kqueue" / "iocp" / "wsapoll" / "none")
    DCStr GetBackendName() const;
    // 诊断: 当前 loop 是否已激活 Linux 原生 io_uring 异步文件直通环
    DBool HasAsyncFileRing() const
    {
        return m_fileRing != NULL;
    }

    // 内部 — DAsyncFile 懒挂接 Linux io_uring 异步文件直通环用.
    typedef DVoid (*DFileRingCallback)(struct DFileRing* ring, DVoid* ud);
    struct DFileRing* _EnsureFileRing(DFileRingCallback onReady, DFileRingCallback onDestroy, DVoid* ud);

    // 内部 — signal handler 用. 不要业务调. 返 DIOWake* (DBaseAPI::IOWakeFire
    // 在 handler 里 wake reactor). Phase 3 之前是 DInt32 fd; 现改 opaque ptr.
    struct DIOWake* _GetWakeObj() const
    {
        return m_wake;
    }

private:
    friend class DEventLoopPool;
    friend class DCoPreparedPost;
    DVoid _PostPrepared(DVoid* ticket);
    // worker 已退出后撤销池内部尚未执行的停止标记，不影响普通用户任务。
    DVoid _CancelQueuedPost(DTaskCallback cb, DVoid* ud);
    // 池析构时回收指定内部任务的参数; worker 必须已退出.
    DVoid _DiscardQueuedPosts(DTaskCallback cb, DTaskCallback discard);
    // 保留 Post 的 void 签名, TryPost 使用实际入队状态.
    DBool _PostChecked(DTaskCallback cb, DVoid* ud);
    // 一轮: task → timer → 信号 → poll (→ once 模式再 task / timer). 返 true = 干了活.
    DBool _Tick(DInt32 timeout_ms, DBool once);
    // 内部 — Poll 一次 (timeout_ms 上限). 返 true = 派发过业务 fd 事件.
    DBool _PollOnce(DInt32 timeout_ms);
    // RunOnce(-1) 判"还值不值得继续等": 有 timer / fd / 排队 task 之一即 true.
    DBool _HasPendingWork() const;
    // 回收 DelFd 延迟释放的 FdEntry 僵尸链 (m_fdDead). 只在没有 evs[] batch 引用
    // 存活的安全点调 —— 即 _PollOnce 派发循环结束后.
    DVoid _ReapDeadFds();
    // 派发 ready 的 timer. 返 true = 至少 fire 了一个.
    DBool _RunReadyTimers();
    // 跑所有 posted task. 返 true = 至少跑了一个.
    DBool _RunPostedTasks();
    // 派发已到达的信号. 返 true = 至少派发了一个.
    DBool _RunPendingSignals();
    // 算下次最近的 timer 还剩多少 ms (没 timer 返 -1 等到 IO).
    DInt32 _NextTimerTimeout();

    // Phase 3: opaque reactor + wake-up handles. 平台 (epoll/kqueue/select /
    // eventfd/pipe/UDP socketpair) 全在 DAPI 内部, 这里只持 ptr.
    struct DIOPoller* m_poller;
    struct DIOWake* m_wake;
    struct DFileRing* m_fileRing;
    DBool m_fileRingProbed;
    DInt32 m_fileRingFd;
    DFileRingCallback m_fileRingReadyCb;
    DFileRingCallback m_fileRingDestroyCb;
    DVoid* m_fileRingUd;
    DAtomBool m_running;        // 主循环运行状态 (Run/RunOnce 读写, IsRunning 跨线程读)
    DAtomBool m_stopRequested;  // Stop() 跨线程写, Run() 读 → 原子 (TSan)

    // Fd → (events, cb, ud) 映射. Win select 路径需要 events 重建 fd_set
    // 每次 select; epoll/kqueue 内核里有所以这字段只是冗余, 不影响.
    struct FdEntry
    {
        DInt32 fd;
        DUInt32 events;
        DIOEventCallback cb;
        DVoid* ud;
        FdEntry* next;  // 只给僵尸链 (m_fdDead) 用
    };
    // 开放寻址哈希表: 2^k 个槽, key = fd (乘法散列, Win 上 fd 是 SOCKET 句柄值,
    // 不是小整数), 线性探测, 删除用反向搬移 (不留墓碑), 负载 ≤ 1/2 时扩容 ×2.
    // AddFd / ModFd / DelFd 平均 O(1); 原来的单链表每个 Co* IO 都要线性扫一遍.
    FdEntry** m_fdTable;
    DUInt32 m_fdCap;    // 槽数 (0 或 2^k)
    DUInt32 m_fdCount;  // 表内 entry 数
    // 延迟释放链 —— DelFd 若在 _PollOnce 派发 batch 途中被回调调用, 该 FdEntry 可能
    // 仍被同批 evs[] 里后续(或同 fd 的 READ/WRITE 双)事件的 ud 引用. 立即 DFREE 会
    // 造成 _PollOnce 读 entry->cb 的 heap-use-after-free (ASan 实证; kqueue 单 fd 双
    // 事件 / 跨 fd 回调级联 close 均可触发, epoll 同理). 故 DelFd 只出表 + 置 cb=NULL
    // (派发循环的 cb!=NULL 守卫即跳过僵尸), 真正 DFREE 推迟到本轮 batch 派发完
    // (_ReapDeadFds). FdEntry::next 是僵尸链指针.
    FdEntry* m_fdDead;
    static DUInt32 _FdHash(DInt32 fd, DUInt32 mask);
    DUInt32 _FdSlot(DInt32 fd) const;  // 返槽位下标; 没找到返 D_FD_NOSLOT
    DBool _FdInsert(FdEntry* e);       // 满 1/2 先扩容; 失败 (OOM) 返 false
    DVoid _FdRemoveAt(DUInt32 slot);   // 出表 + 反向搬移修探测链

    // Posted tasks — 跨线程, 加锁访问.
    struct Task
    {
        DTaskCallback cb;
        DVoid* ud;
        Task* next;
    };
    DMutexLock m_taskMutex;
    Task* m_taskHead;
    Task* m_taskTail;
    Task* m_activeTaskHead;  // 当前 _RunPostedTasks 批次剩余节点, 供 _CancelQueuedPost/_DiscardQueuedPosts 撤销
    DAtomInt32 m_hasQueuedTasks;  // 0/1 无锁快路径标志 (锁内写, _RunPostedTasks/_Tick acquire 读)

    // Timer — 最小堆按 deadline + 槽位 id 表.
    struct TimerEntry
    {
        DUInt64 id;           // 0 = 空闲 (在 free-list 上)
        DUInt64 deadline_ms;  // monotonic ms — 下次 (计划) 触发时刻
        DUInt32 repeat_ms;    // 0 = 一次性
        DUInt32 heapIndex;    // 在 m_timers[] 里的下标 — CancelTimer 直接定位, 不扫堆
        DUInt32 slot;         // 在 m_timerSlots[] 里的下标 (= id 低 32 位 - 1)
        DUInt32 gen;          // 本槽位第几次复用 (= id 高 32 位), 旧 id 对不上就失效
        DTimerCallback cb;
        DVoid* ud;
        TimerEntry* freeNext;  // free-list 链 (回收复用, 见 m_timerFree)
    };
    // 二叉最小堆 (数组形态): 插入 / 弹顶 / 任意位置删除都 O(log N), entry 里记
    // heapIndex, 交换时同步更新. 不再有 "cancelled 标记延迟到弹出时清理" —— Cancel
    // 直接把节点从堆里摘掉 (与末尾交换后上滤 / 下滤).
    TimerEntry** m_timers;
    DUInt32 m_timerCount;
    DUInt32 m_timerCap;
    // 槽位表: 每个 TimerEntry 分配时占一个固定槽位, 终身不换; timer id =
    // (gen << 32) | (slot + 1), 所以 id → entry 是一次数组下标 + 一次 id 比对 (O(1),
    // 不用哈希也不用探测); 槽位复用时 gen++ 让旧 id 全部失效. 原来 CancelTimer
    // 是 O(N) 线性扫堆 —— 每个 Co* IO 都 arm + cancel 一次超时 timer, 高并发下
    // 每次 IO 都付 O(pending timers).
    TimerEntry** m_timerSlots;
    DUInt32 m_timerSlotCount;
    DUInt32 m_timerSlotCap;
    // TimerEntry 复用 free-list — 每次 Co* op (CoRead/CoWrite/...) arm 超时定时器
    // 都会 AddTimer+CancelTimer/Fire 一对, 原来各付一次 malloc/free. 高吞吐 (bulk
    // 下载每 64KB 一次 read) 下这是热点. 回收的 TimerEntry 进此链复用, 杀掉 per-op
    // 的堆分配. 链上的 entry 仍占着自己的槽位 (id=0), 析构时走槽位表统一 DFREE.
    TimerEntry* m_timerFree;
    TimerEntry* _AllocTimerEntry();  // free-list 优先, 否则开新槽位
    DVoid _FreeTimerEntry(TimerEntry* t);
    TimerEntry* _FindTimer(DUInt64 id) const;  // 槽位表定位; 失效 id 返 NULL
    DBool _HeapReserve(DUInt32 need);          // m_timers 容量 ≥ need
    DVoid _HeapSwap(DUInt32 i, DUInt32 j);
    DVoid _HeapSiftUp(DUInt32 i);
    DVoid _HeapSiftDown(DUInt32 i);
    DVoid _HeapRemoveAt(DUInt32 i);  // 摘走 m_timers[i] 并恢复堆序 (不释放 entry)
    DUInt64 _AddTimerImpl(DUInt32 first_ms, DUInt32 repeat_ms, DTimerCallback cb, DVoid* ud);

    // 信号 — 本 loop 监听的 (sig, cb, ud). 进程级 "sig → 哪个 loop" 路由表 +
    // pending 旗标在 .cpp 的静态区 (OS handler 只碰那些, 不碰这里).
    struct SignalEntry
    {
        DInt32 sig;
        DSignalEventCallback cb;
        DVoid* ud;
        SignalEntry* next;
    };
    SignalEntry* m_sigHead;
    SignalEntry* _FindSignal(DInt32 sig) const;

    // 轮次生命周期钩子链 (Idle / Prepare / Check). 回调内 Remove 仅标 removed=true, 迭代完统一 DFREE 防 UAF.
    struct HookEntry
    {
        DUInt64 id;
        DLoopHookCallback cb;
        DVoid* ud;
        DBool removed;
        HookEntry* next;
    };
    struct HookList
    {
        HookEntry* head;
        HookEntry* tail;
        DUInt32 activeCount;
        DUInt32 iterDepth;
    };
    HookList m_idleHooks;
    HookList m_prepareHooks;
    HookList m_checkHooks;
    DUInt64 m_nextHookId;
    DUInt64 m_nowMs;

    DUInt64 _AddHook(HookList* list, DLoopHookCallback cb, DVoid* ud);
    DBool _RemoveHook(HookList* list, DUInt64 id);
    DBool _RunHooks(HookList* list);
    static DVoid _ReapHooks(HookList* list);
    static DVoid _FreeHookList(HookList* list);

    // 后台工作队列 (对标 libuv uv_queue_work / uv_cancel).
    // 每个 WorkItem 均挂入 m_workList 并持 2 引用 (worker 1 + loop 完成回调 1);
    // 仅当两处引用归 0 或 ~DEventLoop 在 Stop/join 全部 worker 后统一释放, 确保零竞态/零泄漏.
    struct WorkItem
    {
        DUInt64 id;
        DEventLoop* loop;
        DWorkCallback workFn;
        DWorkDoneCallback doneFn;
        DVoid* ud;
        DAtomInt32 state;  // 0=QUEUED, 1=RUNNING, 2=CANCELLED, 3=DONE
        DAtomInt32 refs;   // 2: worker + loop
        WorkItem* next;
    };
    DMutexLock m_workMutex;
    class DThreadPool* m_workPool;
    WorkItem* m_workList;
    DUInt64 m_nextWorkId;
    DAtomInt32 m_pendingWorkCount;
    DBool m_workShuttingDown;
    DUInt64 m_metricLoopCount;
    DUInt64 m_metricEventsProcessed;
    DUInt64 m_metricEventsWaiting;
    DUInt64 m_metricIdleTimeNs;
    DAtomInt64 m_metricWorkSubmitted;
    DAtomInt64 m_metricWorkCompleted;
    DAtomInt64 m_metricWorkCancelled;
    static DVoid* _WorkPoolEntry(DVoid* arg);
    static DVoid _WorkLoopDone(DVoid* arg);
    DVoid _ReleaseWorkItem(WorkItem* item);

    // 全局 live-loop 注册表的侵入式链 (TryPost 用). 构造时入链, 析构开头出链,
    // 均在 g_liveLoopLock 内. 见 DEventLoop.cpp.
    DEventLoop* m_nextLive;

    DEventLoop(const DEventLoop&);
    DEventLoop& operator=(const DEventLoop&);
};
