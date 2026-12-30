//
//  DTime.h
//
//  Created by BTCWit Contributors on 07/11/2018 for Dream.
//  Copyright 2018. All rights reserved.
//
//  跨平台时间 API:
//    dtm        — POSIX `struct tm` 的等价物 (年月日时分秒)
//    DTime      — Unix 时间戳值类 (秒级精度) + 算术运算
//    DTimeSpan  — 两个 DTime 之差, 可加减比较
//  另外提供大量静态 helper: 系统时钟 / 单调时钟 / 日历转换 / 日志时间戳.
//
//  使用要点:
//    - 测耗时 → MonotonicMs/Us/Ns (不受 NTP/手动改时间影响)
//    - 时间戳 → GetUnixTimeStamp32/64 (Unix 秒, 1970 epoch)
//    - 文件时间 → GetFSTimeStamp64_* (Win FILETIME 兼容, 1601 epoch, 100ns 精度)
//    - 日志时间戳 → GetLogTime / GetLogTimeMs ("HH:MM:SS.mmm")
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"

// ----------------------------------------------------------------------------
// dtm — POSIX `struct tm` 的 Dream 等价物 (字段类型用 DInt32).
//
// 作用: 不依赖 <time.h> 表示日历时间 (year/month/day/hour/min/sec).
// 注意: tm_mon 是 1..12 (POSIX 是 0..11, 不一样!). tm_year 是绝对年份
//   (例如 2026), POSIX 的 tm_year 是 since-1900.
// 例:
//   dtm t = {0};
//   DTime::UnixTS2TM(1700000000ULL, &t);
//   // t.tm_year=2023, t.tm_mon=11, t.tm_mday=14, ...
// ----------------------------------------------------------------------------
typedef struct tagdtm
{
    DInt32 tm_year; /* years (absolute, e.g. 2026) */
    DInt32 tm_mon;  /* months since January - [1,12] (NOT POSIX 0..11) */
    DInt32 tm_mday; /* day of the month - [1,31] */
    DInt32 tm_hour; /* hours since midnight - [0,23] */
    DInt32 tm_sec;  /* seconds after the minute - [0,59] */
    DInt32 tm_min;  /* minutes after the hour - [0,59] */
    //DInt32 tm_wday;    /* days since Sunday - [0,6] */
    //DInt32 tm_yday;    /* days since January 1 - [0,365] */
    //DInt32 tm_isdst;   /* daylight savings time flag */
} dtm;

class DTimeSpan;

// ----------------------------------------------------------------------------
// DTime — 时间戳值类 (内部 = Unix 秒 since 1970).
//
// 作用: 表示一个绝对时刻. 与算术运算配合可以做 (now - then) 这种 timespan
//   计算, 结果回给 DTimeSpan.
// 实现:
//   - 内部存 Unix 秒 (DUInt64), 不存 FILETIME (Win 用时再转).
//   - operator-/+ 与 DTimeSpan 配合, == != < > 直接比 m_time.
// 例:
//   DTime t1 = DTime::GetUnixTimeStamp64();
//   work();
//   DTime t2 = DTime::GetUnixTimeStamp64();
//   DTimeSpan elapsed = t2 - t1;
//   DPrintf("took %lld seconds\n", elapsed.GetTotalSeconds());
// ----------------------------------------------------------------------------
class DAPI DTime
{
public:
    typedef dtm DTM;

    // --- Unix 时间戳族 (1970-01-01 UTC epoch) ---

    // 当前 Unix 秒 (32-bit). 2038-01-19 后溢出, 长期场景请用 64.
    // 例: DUInt32 now = DTime::GetUnixTimeStamp32();
    static DUInt32 GetUnixTimeStamp32();  //second since 1970.1.1
    // 当前 Unix 秒 (64-bit). 推荐.
    static DUInt64 GetUnixTimeStamp64();  //second since 1970.1.1
    // 纳秒版。**秒与亚秒来自同一次读数** —— 要单调时间戳时用它, 别把
    // GetUnixTimeStamp64() 的秒跟 MonotonicNs() 的亚秒拼起来 (那是两个时钟)。
    static DUInt64 GetUnixTimeNs();
    // Unix 时间戳 → dtm (拆解到年/月/日/时/分/秒). 内部不依赖 ::localtime,
    // 自己实现避免 mutable tm 状态.
    static DVoid UnixTS2TM(DUInt64 ts, dtm* tm);
    // 反向: dtm → Unix 时间戳.
    static DVoid TM2UnixTS(dtm* tm, DUInt64* ts);

public:
    // 当前 local time → dtm. 含时区调整 (会读系统 tzname).
    static DVoid GetCurrentLocalDTM(dtm* tm);
    // 给定 Unix 秒 (UTC) 的当地拆解。非 Windows 的偏移走自家 TZif 解析, 超出
    // transition 表 (slim 格式通常到 2037) 的时刻用 footer 的 POSIX TZ 规则外推
    // 夏令时 (台账 2.13)。Windows 走 SystemTimeToTzSpecificLocalTime 按目标时刻所属季节转换。
    static DVoid UnixTS2LocalTM(DUInt64 ts, dtm* tm);
    // 反向: 当地日历时间 → Unix 秒 (UTC), 自动处理目标日期的时区与夏令时规则。
    static DUInt64 LocalTM2UnixTS(const DTM& localTm);
    static DVoid LocalTM2UnixTS(const dtm* localTm, DUInt64* ts);

    // ISO 8601 / RFC 3339 格式化与解析:
    //   FormatISO8601:   "YYYY-MM-DDTHH:MM:SSZ" (utc=true) 或带当地偏移 "+HH:MM" (utc=false)
    //   FormatISO8601Ms: "YYYY-MM-DDTHH:MM:SS.mmmZ" 或 "+HH:MM"
    //   ParseISO8601:    支持 'Z'/'z' 及 ±HH:MM / ±HHMM / ±HH 偏移与可选小数秒
    static DStringA FormatISO8601(DUInt64 unixSec, DBool utc = true);
    static DStringA FormatISO8601Ms(DUInt64 unixMs, DBool utc = true);
    static DBool ParseISO8601(DCStr str, DUInt64* outUnixSec, DInt32* outMs = nullptr);

public:
    // --- Tick count (系统启动后毫秒) ---

    // 系统启动后毫秒数, 32-bit (Win32 上 49.7 天溢出).
    static DUInt32 GetTickCount32();  //in MILI second since system started, up to 49.7 days on Win32
    // 64-bit 版, 几百万年才溢出, 推荐.
    static DUInt64 GetTickCount64();  //in MILI second since system started
    // 阻塞 second 秒.
    static DVoid SleepSec(DUInt32 second);

    // ---- Monotonic clock helpers ----
    // 单调时钟 — 不受系统时间调整 (NTP / DST / manual set) 影响, 适合
    // 测延迟 / 超时 / benchmark. 与 wall clock (GetFSTimeStamp64_*) 区分.
    //   Linux:   clock_gettime(CLOCK_MONOTONIC)
    //   macOS:   mach_absolute_time + timebase
    //   Windows: QueryPerformanceCounter / GetTickCount64
    //
    // 适合 (now - last) 形式的时间间隔计算; 不要当 timestamp 用 (epoch
    // 是任意的 — 通常是 boot time, 但 spec 不保证).
    // 例:
    //   DUInt64 t0 = DTime::MonotonicMs();
    //   work();
    //   DUInt64 elapsed = DTime::MonotonicMs() - t0;
    static DUInt64 MonotonicNs();  // 纳秒
    static DUInt64 MonotonicUs();  // 微秒
    static DUInt64 MonotonicMs();  // 毫秒 (== GetTickCount64)

public:
    // --- FILETIME 兼容族 (1601-01-01 UTC epoch, 100ns 精度) ---
    // 给 Win FILETIME 结构体 / 文件 mtime 用. epoch 比 Unix 早 369 年.

    // 100ns 间隔数 since 1601, local 时区.
    static DUInt64 GetFSTimeStamp64_Local();  //the number of 100-nanosecond intervals since January 1, 1601 (Local)
    // 100ns 间隔数 since 1601 UTC. 直接对应 Win FILETIME.
    static DUInt64 GetFSTimeStamp64_UTC();  //the number of 100-nanosecond intervals since January 1, 1601 (UTC)
    // FILETIME → dtm.
    static DVoid FSTS2TM(DUInt64 ts, dtm* tm);
    // dtm → FILETIME.
    static DVoid TM2FSTS(dtm* tm, DUInt64* ts);

public:
    // dtm 打印到 stdout. 调试用. 格式: "YYYY/ M/ D  H: M: S".
    static DVoid PrintTM(dtm* tm);
    // Unix 时间戳 → "YYYY/ M/ D  H: M: S" 字符串 (窄字段空格填充 "%4d/%2d/%2d %2d:%2d:%2d").
    static DStringA UnixTSToStr(DUInt64 ts);
    // 时间戳 → 相对时间字符串 ("today" / "yesterday" / "weekN" / "YYYY/MM/DD"),
    // 仿微信 chat list 风格.
    static DStringA UnixTSToNiceStr(DUInt64 ts);  //As WeChat

    // 当前 datetime 字符串 "YYYY/MM/DD HH:MM:SS".
    static DStringA GetCurrentDateTimeStr();
    // 当前日期 "YYYY/MM/DD".
    static DStringA GetCurrentDateStr();
    // 当前时间 "HH:MM:SS".
    static DStringA GetCurrentTimeStr();

public:
    // 日志专用: "HH:MM:SS" (秒精度), 比 GetCurrentTimeStr 略简.
    static DStringA GetLogTime();  // "HH:MM:SS"
    // 日志专用: "HH:MM:SS.mmm" (毫秒精度). DLogger 用.
    static DStringA GetLogTimeMs();  // "HH:MM:SS.mmm"  (毫秒精度)
    // 栈缓冲版 (优化): 写 "HH:MM:SS.mmm" + NUL 进 buf (容量 >= 13), 返回 12;
    // 零堆分配零格式引擎 — DLog 每行一次, 走这个.
    static DInt32 GetLogTimeMs(DChar* buf, DInt32 bufSize);

public:
    // 闰年判断 — 能被 4 整除, 但不能被 100 整除, 除非能被 400 整除.
    static DBool IsRound(DInt32 year);
    // 一年中的第几天: 平年 [1..365], 闰年 [1..366]。1 月 1 日 = 1。
    static DInt32 GetYearDay(dtm* tm);
    // 周几: 0=星期日, 1=星期一, ..., 6=星期六 (与 POSIX tm_wday 约定一致)。
    static DInt32 GetWeekDay(dtm* tm);

public:
    // 默认构造 — 取当前 Unix 秒 (GetUnixTimeStamp64()).
    DTime();
    // 直接用 Unix 秒构造.
    explicit DTime(DUInt64 time);
    // 用 yyyy/MM/dd/HH/mm/ss 构造. 内部转 Unix 秒.
    DTime(DInt32 nYear, DInt32 nMonth, DInt32 nDay, DInt32 nHour, DInt32 nMin, DInt32 nSec);
    DTime(const DTime& timeSrc);

    DTime& operator=(DUInt64 t);
    DTime& operator=(const DTime& timeSrc);
    // 返内部 Unix 秒.
    DUInt64 GetTime() const;

public:
    // 把 m_time 当 Unix 秒打印到 stdout.
    DVoid PrintUnixTS();
    // 把 m_time 当 FILETIME (1601 epoch) 打印. 一般不用.
    DVoid PrintFSTS();

public:
    friend class DTimeSpan;
    // 两个 DTime 相减 → DTimeSpan.
    DTimeSpan operator-(DTime time) const;
    // DTime - DTimeSpan = DTime (倒推时刻).
    DTime operator-(DTimeSpan timeSpan) const;
    // DTime + DTimeSpan = DTime (向前推时刻).
    DTime operator+(DTimeSpan timeSpan) const;
    const DTime& operator+=(DTimeSpan timeSpan);
    const DTime& operator-=(DTimeSpan timeSpan);
    DBool operator==(DTime time) const;
    DBool operator!=(DTime time) const;
    DBool operator<(DTime time) const;
    DBool operator>(DTime time) const;
    DBool operator<=(DTime time) const;
    DBool operator>=(DTime time) const;

private:
    //Windows uses the number of 100-nanosecond intervals since January 1, 1601 (UTC)
    //But here we use second since 1970.1.1 (UTC)
    DUInt64 m_time;
};


/////////////////////////////////////////////////////////////////////////////
// DTimeSpan — 时长差值, 内部 = 秒数 (DUInt64).
//
// 作用: 表示 "两个 DTime 之间相差多少". 主要构造方式: DTime - DTime.
// 实现: 单字段 m_timeSpan (秒). GetDays/Hours/Minutes/Seconds 分别返
//   完整/换算/取余的几种视角.
// 例:
//   DTimeSpan span(0, 1, 30, 0);   // 1h30m
//   DPrintf("total seconds: %lld\n", span.GetTotalSeconds());  // 5400
//   DPrintf("hours part: %d\n", span.GetHours());              // 1
//   DPrintf("min part: %d\n", span.GetMinutes());              // 30
class DAPI DTimeSpan
{
public:
    // Constructors
    // 默认构造 — 0 秒.
    DTimeSpan();
    // 直接秒数 (有符号, 支持负时长).
    DTimeSpan(DInt64 time);
    // 拆分 (天, 小时, 分, 秒) 构造.
    DTimeSpan(DInt32 lDays, DInt32 nHours, DInt32 nMins, DInt32 nSecs);

    DTimeSpan(const DTimeSpan& timeSpanSrc);
    DTimeSpan& operator=(const DTimeSpan& timeSpanSrc);

    // Attributes
    DInt64 GetDays() const;          // 完整天数, 不算余
    DInt64 GetTotalHours() const;    // 总小时数 (含天换算)
    DInt32 GetHours() const;         // -23..23 取余的"小时部分"
    DInt64 GetTotalMinutes() const;  // 总分钟数
    DInt32 GetMinutes() const;       // -59..59 取余的"分钟部分"
    DInt64 GetTotalSeconds() const;  // 总秒数
    DInt32 GetSeconds() const;       // -59..59 取余的"秒部分"

    // 返内部有符号 m_timeSpan (秒).
    DInt64 GetTimeSpan() const noexcept;

    // Operations — DTimeSpan ± DTimeSpan = DTimeSpan
    DTimeSpan operator-(DTimeSpan timeSpan) const;
    DTimeSpan operator+(DTimeSpan timeSpan) const;
    const DTimeSpan& operator+=(DTimeSpan timeSpan);
    const DTimeSpan& operator-=(DTimeSpan timeSpan);
    DBool operator==(DTimeSpan timeSpan) const;
    DBool operator!=(DTimeSpan timeSpan) const;
    DBool operator<(DTimeSpan timeSpan) const;
    DBool operator>(DTimeSpan timeSpan) const;
    DBool operator<=(DTimeSpan timeSpan) const;
    DBool operator>=(DTimeSpan timeSpan) const;

    // 用类似 strftime 的 format string 输出 (%D/%H/%M/%S 等; 负时长仅输出单个前导 '-' 与正幅值分量).
    DString Format(DCWStr pFormat) const;

private:
    DInt64 m_timeSpan;
    friend class DTime;
};


/////////////////////////////////////////////////////////////////////////////
//inline Functions

inline DTime& DTime::operator=(DUInt64 time)
{
    m_time = time;
    return (*this);
}

inline DTime& DTime::operator=(const DTime& timeSrc)
{
    DTime t = timeSrc;
    m_time = t.GetTime();
    return (*this);
}

inline const DTime& DTime::operator+=(DTimeSpan span)
{
    m_time = (DUInt64)((DInt64)m_time + span.GetTimeSpan());

    return (*this);
}

inline const DTime& DTime::operator-=(DTimeSpan span)
{
    m_time = (DUInt64)((DInt64)m_time - span.GetTimeSpan());

    return (*this);
}

inline DTimeSpan DTime::operator-(DTime time) const
{
    return (DTimeSpan((DInt64)(m_time - time.m_time)));
}

inline DTime DTime::operator-(DTimeSpan span) const
{
    return (DTime((DUInt64)((DInt64)m_time - span.GetTimeSpan())));
}

inline DTime DTime::operator+(DTimeSpan span) const
{
    return (DTime((DUInt64)((DInt64)m_time + span.GetTimeSpan())));
}

inline bool DTime::operator==(DTime time) const
{
    return (m_time == time.m_time);
}

inline bool DTime::operator!=(DTime time) const
{
    return (m_time != time.m_time);
}

inline bool DTime::operator<(DTime time) const
{
    return (m_time < time.m_time);
}

inline bool DTime::operator>(DTime time) const
{
    return (m_time > time.m_time);
}

inline bool DTime::operator<=(DTime time) const
{
    return (m_time <= time.m_time);
}

inline bool DTime::operator>=(DTime time) const
{
    return (m_time >= time.m_time);
}

inline DInt64 DTimeSpan::GetTotalHours() const
{
    return (m_timeSpan / 3600);
}

inline DInt32 DTimeSpan::GetHours() const
{
    return (DInt32(GetTotalHours() - (GetDays() * 24)));
}

inline DInt64 DTimeSpan::GetTotalMinutes() const
{
    return (m_timeSpan / 60);
}

inline DInt32 DTimeSpan::GetMinutes() const
{
    return (DInt32(GetTotalMinutes() - (GetTotalHours() * 60)));
}

inline DInt64 DTimeSpan::GetTotalSeconds() const
{
    return m_timeSpan;
}

inline DInt32 DTimeSpan::GetSeconds() const
{
    return (DInt32(GetTotalSeconds() - (GetTotalMinutes() * 60)));
}

inline DInt64 DTimeSpan::GetTimeSpan() const noexcept
{
    return (m_timeSpan);
}

inline DTimeSpan DTimeSpan::operator+(DTimeSpan span) const
{
    return (DTimeSpan(m_timeSpan + span.m_timeSpan));
}

inline DTimeSpan DTimeSpan::operator-(DTimeSpan span) const
{
    return (DTimeSpan(m_timeSpan - span.m_timeSpan));
}

inline const DTimeSpan& DTimeSpan::operator+=(DTimeSpan span)
{
    m_timeSpan += span.m_timeSpan;
    return (*this);
}

inline const DTimeSpan& DTimeSpan::operator-=(DTimeSpan span)
{
    m_timeSpan -= span.m_timeSpan;
    return (*this);
}

inline bool DTimeSpan::operator==(DTimeSpan span) const
{
    return (m_timeSpan == span.m_timeSpan);
}

inline bool DTimeSpan::operator!=(DTimeSpan span) const
{
    return (m_timeSpan != span.m_timeSpan);
}

inline bool DTimeSpan::operator<(DTimeSpan span) const
{
    return (m_timeSpan < span.m_timeSpan);
}

inline bool DTimeSpan::operator>(DTimeSpan span) const
{
    return (m_timeSpan > span.m_timeSpan);
}

inline bool DTimeSpan::operator<=(DTimeSpan span) const
{
    return (m_timeSpan <= span.m_timeSpan);
}

inline bool DTimeSpan::operator>=(DTimeSpan span) const
{
    return (m_timeSpan >= span.m_timeSpan);
}
