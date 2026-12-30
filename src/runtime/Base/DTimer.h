//
//  DTimer.h
//
//  Created by BTCWit Contributors on 06/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//
//  多 slot 高分辨率计时器, 用于 profiling 和性能基准测试.
//
//  与 DTime 的区别: DTime 是日历时间 / 系统时钟 / monotonic clock 的 API,
//  关注 "现在几点 / 已过去多久"; DTimer 是为 micro-benchmark 准备的, 用
//  单调纳秒计时 (DBaseAPI::MonotonicNs: QPC / CLOCK_MONOTONIC), 支持多个独立
//  slot 同时测多个代码段.
//
//  典型用法:
//    DTimer t;
//    t.Start(0, "decode");
//    do_decode();
//    DUInt64 cycles = t.Stop(0);
//    t.Output(0, DTIME_IN_US);    // 打印 "decode: 1234 us"
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"

// ----------------------------------------------------------------------------
// DTimeUnit — 输出时间单位选择.
//
// 作用: Output / GetOutputString 把内部 clock 计数换算成易读单位.
//   CLOCK = 原始 cycle (CPU 周期数, 不归一)
//   NS    = 纳秒
//   US    = 微秒
//   MS    = 毫秒
//   SEC   = 秒
// 实现: ClockToNSecond/USecond/MSecond 是恒等换算 (CLOCK 已是纳秒; 旧注释
// "用 cpuspeed100 做换算"过时 — cpuspeed100 恒 0, 2026-09-22 订正),
//   开机时一次性 calibrate.
// ----------------------------------------------------------------------------
typedef enum tagDTimeUnit
{
    DTIME_IN_CLOCK = 0,  //CPU Cycle
    DTIME_IN_NS = 1,     //10^-9 s
    DTIME_IN_US = 2,     //10^-6 s
    DTIME_IN_MS = 3,     //10^-3 s
    DTIME_IN_SEC = 4,    //s
} DTimeUnit;

// ----------------------------------------------------------------------------
// DTimer — 多 slot 计时器实例.
//
// 作用: 一个 DTimer 实例内部维护多个 slot (按 index 索引), 每个 slot 独立
//   start/stop, 互不影响. 用于一次 run 中分段测速 (例: slot 0 解码, slot 1
//   渲染, slot 2 网络).
// 实现:
//   - GetCycleCount: 恒走 DBaseAPI::MonotonicNs, 返回**纳秒**单调计数 (旧注释
//     "x86 RDTSC / ARM cntvct"失实 — 不读 cycle, 2026-09-22 订正)
//   - Start 把当前 cycle 存到 slot 的起始 ts; Stop 算差值并存到 slot 的结果 ts
//   - overhead / cpuspeed100 静态字段恒为 0 (旧版会校准/扣除, 现在 Stop 不再
//     扣 overhead、ClockTo* 换算退化为恒等 — CLOCK 单位即纳秒; 字段保留兼容)
// 例:
//   DTimer t;
//   t.Start(0, "compute");
//   for (int i=0; i<1000000; ++i) work();
//   t.Stop(0);
//   t.Output(0, DTIME_IN_US);
//
//   t.Start(1, "io");
//   read_file();
//   t.Stop(1);
//   t.OutputAll(DTIME_IN_NS);   // 同时打印 slot 0 和 1
// ----------------------------------------------------------------------------
class DAPI DTimer
{
public:
    // slot 槽位数. index 必须落在 [0, DTIMER_SLOTS) 否则被忽略 (防越界)。
    enum
    {
        DTIMER_SLOTS = 30,
        DTIMER_DESC_MAX = 64
    };

    // 构造 — 初始化实例私有 slot 表为空闲态 (多实例互不干扰)。
    DTimer();
    // 重置全部或单个 slot 状态为未使用。
    DVoid Reset();
    DVoid ResetSlot(DInt32 index);
    // 开始计时. index 是 slot 槽位 [0, DTIMER_SLOTS), desc 是可选描述 (按值深拷贝保存, 防悬垂指针).
    // 例: t.Start(0, "decode");
    DVoid Start(DInt32 index, DCStr desc = NULL);
    // 停止计时, 返纳秒差值 (安全防下溢). 若该 slot 未处于运行态或越界则返 0.
    // 例: DUInt64 c = t.Stop(0);
    DUInt64 Stop(DInt32 index);
    // Stop 的同义别名.
    DUInt64 End(DInt32 index)
    {
        return Stop(index);
    }
    // 返某 slot 上次 Stop 的结果 (ns). 没 Start/Stop 过或越界返 0.
    DUInt64 GetRes(DInt32 index) const;

public:
    // 打印一个 slot 结果到 stdout. 格式: "<desc>\tUsing <num> <unit>\n"
    DVoid Output(DInt32 index, DTimeUnit unit = DTIME_IN_CLOCK) const;
    // 打印所有已完成 Stop 的 slot (含耗时 0ns 的合法测量).
    DVoid OutputAll(DTimeUnit unit = DTIME_IN_NS) const;
    // Output 的字符串版本 (写到 buffer, 不打印).
    DStringA GetOutputString(DInt32 index, DTimeUnit unit = DTIME_IN_CLOCK) const;
    // OutputAll 的字符串版本.
    DStringA GetOutputAllString(DTimeUnit unit = DTIME_IN_NS) const;

public:
    // Clock cycle → 时间换算 (内部时钟已是单调纳秒, 换算跨平台恒定).
    static DUInt64 ClockToNSecond(DUInt64 t);
    static DUInt64 ClockToUSecond(DUInt64 t);
    static DUInt64 ClockToMSecond(DUInt64 t);
    // 读当前单调纳秒计数 (DBaseAPI::MonotonicNs).
    DUInt64 GetCycleCount() const;

public:
    // 阻塞 second 秒. 走 DBaseAPI::SleepSec, 跨平台.
    static DVoid SleepSec(DUInt32 second);

public:
    // 历史兼容静态字段 (恒 0).
    static DUInt64 overhead;     // clock (ns)
    static DUInt64 cpuspeed100;  // mhz * 100

private:
    DUInt64 m_startNs[DTIMER_SLOTS];
    DUInt64 m_elapsedNs[DTIMER_SLOTS];
    DByte m_state[DTIMER_SLOTS];  // 0=UNUSED, 1=RUNNING, 2=STOPPED
    DChar m_desc[DTIMER_SLOTS][DTIMER_DESC_MAX];

    D_DISALLOW_COPY_AND_ASSIGN(DTimer)
};

// ----------------------------------------------------------------------------
// DScopedTimer — RAII 作用域计时器.
//
// 支持两种模式:
//   1. 绑定 DTimer 实例的某个 slot: 构造时 Start(slot, desc), 析构时自动 Stop(slot).
//   2. 独立轻量秒表: 构造时采样单调纳秒起点, 析构时可将耗时写入 *outElapsedNs,
//      作用域内也可随时调 ElapsedNs() / ElapsedUs() / ElapsedMs() / Stop().
// ----------------------------------------------------------------------------
class DAPI DScopedTimer
{
public:
    DScopedTimer(DTimer& timer, DInt32 slot, DCStr desc = NULL);
    explicit DScopedTimer(DUInt64* outElapsedNs = NULL);
    ~DScopedTimer();

    // 提前结束计时并返回耗时 (ns); 重复调用幂等返回首次停止值.
    DUInt64 Stop();
    // 读取当前已耗时 (运行中返回实时差值, 已停止返回锁定值).
    DUInt64 ElapsedNs() const;
    DUInt64 ElapsedUs() const
    {
        return ElapsedNs() / 1000ULL;
    }
    DUInt64 ElapsedMs() const
    {
        return ElapsedNs() / 1000000ULL;
    }

private:
    DTimer* m_timer;
    DUInt64* m_outElapsedNs;
    DUInt64 m_startNs;
    DUInt64 m_elapsedNs;
    DInt32 m_slot;
    DBool m_stopped;

    D_DISALLOW_COPY_AND_ASSIGN(DScopedTimer)
};
