//
//  DTime.cpp
//
//  Created by BTCWit Contributors on 07/09/2018 for Dream.
//  Copyright 2018. All rights reserved.
//

#include "DTime.h"
#include "Base/DAPI_Native.h"
#include "Base/DFile.h"
#include "Base/DBuffer.h"
#include "Base/DMemAlloc.h"
#include "Base/DStdLib.h"
#include "Base/DThread.h"
#include "Base/DAtomic.h"
#include "Base/DNew.h"

// 系统调用全部走 DAPI：跨平台用 DBaseAPI 高层包装（RealtimeSec/
// MonotonicMs/SleepSec），仅 Windows-only 入口（GetLocalTime/FILETIME
// 系列）走 DWinAPI_*。本文件无需任何 OS 头文件。

//marcos
#define SECONDOFROUNDYEAR 31622400  //3600*24*366
#define SECONDOFYEAR 31536000       //3600*24*365
#define MAXSECONDOFDAY 86400        //24*60*60

// Howard Hinnant 无分支公历换算 (days since 1970-01-01 <-> proleptic Gregorian Y/M/D):
// 取代逐年/逐月回退循环, 常数时间完成换算, 并天然支持 < 1970 的有符号本地秒。
static inline DVoid _CivilFromDays(DInt64 z, DInt32* outYear, DInt32* outMon, DInt32* outDay)
{
    z += 719468LL;
    const DInt64 era = (z >= 0 ? z : z - 146096LL) / 146097LL;
    const DUInt32 doe = (DUInt32)(z - era * 146097LL);
    const DUInt32 yoe = (doe - doe / 1460U + doe / 36524U - doe / 146096U) / 365U;
    const DInt64 y = (DInt64)yoe + era * 400LL;
    const DUInt32 doy = doe - (365U * yoe + yoe / 4U - yoe / 100U);
    const DUInt32 mp = (5U * doy + 2U) / 153U;
    const DUInt32 d = doy - (153U * mp + 2U) / 5U + 1U;
    const DUInt32 m = (mp < 10U) ? (mp + 3U) : (mp - 9U);
    const DInt64 fullYear = y + (m <= 2U ? 1LL : 0LL);
    *outYear =
        (fullYear > (DInt64)D_INT_MAX) ? D_INT_MAX : ((fullYear < (DInt64)D_INT_MIN) ? D_INT_MIN : (DInt32)fullYear);
    *outMon = (DInt32)m;
    *outDay = (DInt32)d;
}

static inline DInt64 _DaysFromCivil(DInt64 y, DInt32 m, DInt32 d)
{
    y -= (m <= 2) ? 1 : 0;
    const DInt64 era = (y >= 0 ? y : y - 399LL) / 400LL;
    const DUInt32 yoe = (DUInt32)(y - era * 400LL);
    const DUInt32 doy = (153U * (DUInt32)(m > 2 ? m - 3 : m + 9) + 2U) / 5U + (DUInt32)d - 1U;
    const DUInt32 doe = yoe * 365U + yoe / 4U - yoe / 100U + doy;
    return era * 146097LL + (DInt64)doe - 719468LL;
}

static inline DVoid _SignedSecToTM(DInt64 sec, dtm* t)
{
    if (t == NULL) return;
    DInt64 days = (sec >= 0) ? (sec / 86400LL) : ((sec - 86399LL) / 86400LL);
    DInt64 tod = sec - days * 86400LL;
    _CivilFromDays(days, &t->tm_year, &t->tm_mon, &t->tm_mday);
    t->tm_hour = (DInt32)(tod / 3600LL);
    t->tm_min = (DInt32)((tod / 60LL) % 60LL);
    t->tm_sec = (DInt32)(tod % 60LL);
}


/////////////////////////////////////////////////////////////////////////////
// TZif (RFC 8536) 解析：替代 localtime_r
//
// 读取 /etc/localtime 并缓存。给定 UTC 秒返回当地 UTC 偏移（秒）。
// 仅用 Dream 自家的 DFile / DBuffer / DALLOC，不依赖 libc。
// 失败/找不到 TZ 文件时回落到 UTC（offset = 0）。
//
// 当前限制：
//   - 不读 TZ 环境变量（若需要可扩展为读取 /proc/self/environ 或参数注入）
//   - 不解析 v3 footer 的 POSIX TZ 字符串（影响 transition 表之后的远未来时刻）
//   - 不公开时区缩写字符串（dtm 结构没有该字段）

#if !defined(BUILD_FOR_WINDOWS)

namespace
{

struct TZTransition
{
    DInt64 when;  // UTC seconds
    DInt32 typeIdx;
};
struct TZType
{
    DInt32 utoff;  // seconds east of UTC
    DByte isdst;
    DByte abbrIdx;
};

static TZTransition* g_tzTrans = NULL;
static DInt32 g_tzTransCount = 0;
static TZType* g_tzTypes = NULL;
static DInt32 g_tzTypeCount = 0;
static DInt32 g_tzDefaultOffset = 0;

// ---- v2+ footer 的 POSIX TZ 规则 (RFC 8536 §3.3) ----
// transition 表只覆盖到它写就的时刻 (slim 格式通常到 2037), 之后要靠 footer 的
// TZ 串外推夏令时切换 (台账 2.13: 不读 footer 时, 有夏令时的地区远未来差 1 小时)。
// 解析结果: std/dst 偏移 + 年内切换规则; 无 DST (如 "CST-8") 时 dst rule 无效。
static const DInt32 kTZFooterMax = 128;
static DByte g_tzFooter[kTZFooterMax];  // NUL 结尾的 POSIX TZ 串
static DBool g_tzHasFooter = false;

struct TZRuleMonth  // Mm.w.d: 第 m 月第 w 个星期 d (w=5 表示最后一个)
{
    DInt32 m, w, d;
};
struct TZPosix
{
    DInt32 stdOff;
    DInt32 dstOff;
    DBool hasDst;
    DBool startIsJulianNoLeap;  // Jn (1..365, 不含闰日) ; 否则 n (0..365) 或 M 规则
    DInt32 startJ, startN;      // Jn / n 形式
    TZRuleMonth startM;
    DInt32 startTime;  // 秒, 本地 (标准时间) 墙钟
    DBool endIsJulianNoLeap;
    DInt32 endJ, endN;
    TZRuleMonth endM;
    DInt32 endTime;
};
static TZPosix g_tzPosix;

// 时区表的一次性懒加载 (2026-09 Base review §2.4)。
// 原实现是裸的 `if (g_tzLoaded) return ...; g_tzLoaded = true; ...解析...`:
//  - 两个线程同时首次取本地时间 → 都过 if, 都去解析, g_tzTrans/g_tzTypes 各分配一次,
//    后写者覆盖先写者的指针 → **前一次分配泄漏**;
//  - 更糟的是 g_tzLoaded 在解析**之前**就置了 true, 第二个线程会直接拿着还没填好的
//    g_tzTrans/g_tzTypes 去算偏移 → 读到半初始化状态。
// 现在: 状态用一个原子量发布, 慢路径进互斥锁并二次确认; 数据写完再 release-store 状态,
// 与快路径的 DAtomLoad32 (acquire 侧) 配对 —— 见 DAtomic.h 里 DAtomStoreRelease32 的说明。
enum
{
    kTZUnloaded = 0,
    kTZReady = 1,
    kTZFailed = 2
};
static DAtomInt32 g_tzState = kTZUnloaded;
struct _DTZGlobals
{
    DMutexLock tzMutex;
};
union _DTZGlobalsStorage
{
    _DTZGlobals v;
    _DTZGlobalsStorage() {}
    ~_DTZGlobalsStorage() {}
};
static _DTZGlobalsStorage s_tzGlobals;
static DAtomInt32 s_tzGlobalsState = 0;  // 0=未构造, 1=正在构造, 2=就绪

static inline DVoid _EnsureTZGlobals()
{
    if (DAtomLoadAcquire32(&s_tzGlobalsState) == 2) return;
    for (;;)
    {
        DInt32 expected = 0;
        if (DAtomCmpXchg32(&s_tzGlobalsState, &expected, 1))
        {
            DNewAt(&s_tzGlobals.v) _DTZGlobals();
            DAtomStoreRelease32(&s_tzGlobalsState, 2);
            return;
        }
        if (expected == 2) return;
        DAtomSpinPause();
    }
}
#define g_tzMutex (s_tzGlobals.v.tzMutex)

static inline DInt32 read_be_i32(const DByte* p)
{
    return (DInt32)(((DUInt32)p[0] << 24) | ((DUInt32)p[1] << 16) | ((DUInt32)p[2] << 8) | (DUInt32)p[3]);
}

static inline DInt64 read_be_i64(const DByte* p)
{
    DUInt64 hi = (DUInt32)read_be_i32(p);
    DUInt64 lo = (DUInt32)read_be_i32(p + 4);
    return (DInt64)((hi << 32) | lo);
}

// 解析 TZif，成功后填充 g_tz* 全局。
static DBool ParseTZif(const DByte* buf, DInt32 size)
{
    g_tzHasFooter = false;
    if (size < 44) return false;
    if (buf[0] != 'T' || buf[1] != 'Z' || buf[2] != 'i' || buf[3] != 'f') return false;
    DByte version = buf[4];

    DInt32 isutcnt = read_be_i32(buf + 20);
    DInt32 isstdcnt = read_be_i32(buf + 24);
    DInt32 leapcnt = read_be_i32(buf + 28);
    DInt32 timecnt = read_be_i32(buf + 32);
    DInt32 typecnt = read_be_i32(buf + 36);
    DInt32 charcnt = read_be_i32(buf + 40);
    if (isutcnt < 0 || isstdcnt < 0 || leapcnt < 0 || timecnt < 0 || typecnt < 0 || charcnt < 0) return false;

    DBool isV2 = (version == '2' || version == '3' || version == '4');
    const DByte* p;
    DInt32 transStride;

    if (isV2)
    {
        // 跳过 v1 主体到 v2 头
        DInt64 v1Body = (DInt64)timecnt * 4 + (DInt64)timecnt + (DInt64)typecnt * 6 + charcnt + (DInt64)leapcnt * 8 +
                        isstdcnt + isutcnt;
        if (v1Body < 0 || 44 + v1Body + 44 > size) return false;
        const DByte* v2Hdr = buf + 44 + v1Body;
        if (v2Hdr[0] != 'T' || v2Hdr[1] != 'Z' || v2Hdr[2] != 'i' || v2Hdr[3] != 'f') return false;
        isutcnt = read_be_i32(v2Hdr + 20);
        isstdcnt = read_be_i32(v2Hdr + 24);
        leapcnt = read_be_i32(v2Hdr + 28);
        timecnt = read_be_i32(v2Hdr + 32);
        typecnt = read_be_i32(v2Hdr + 36);
        charcnt = read_be_i32(v2Hdr + 40);
        p = v2Hdr + 44;
        transStride = 8;
    }
    else
    {
        p = buf + 44;
        transStride = 4;
    }

    if (isutcnt < 0 || isstdcnt < 0 || leapcnt < 0 || timecnt < 0 || typecnt <= 0 || charcnt < 0) return false;

    DInt64 minBody = (DInt64)timecnt * transStride + (DInt64)timecnt + (DInt64)typecnt * 6;
    if (minBody < 0 || (p - buf) + minBody > size) return false;
    const DByte* pTrans = p;
    const DByte* pTtIdx = pTrans + (DInt64)timecnt * transStride;
    const DByte* pTtinfo = pTtIdx + timecnt;

    DInt32 transAlloc = (timecnt > 0) ? timecnt : 1;
    TZTransition* trans = (TZTransition*)DALLOC(sizeof(TZTransition) * transAlloc);
    TZType* types = (TZType*)DALLOC(sizeof(TZType) * typecnt);
    if (trans == NULL || types == NULL)
    {
        if (trans) DFREE(trans);
        if (types) DFREE(types);
        return false;
    }

    for (DInt32 i = 0; i < timecnt; i++)
    {
        if (transStride == 8)
            trans[i].when = read_be_i64(pTrans + (DInt64)i * 8);
        else
            trans[i].when = (DInt64)read_be_i32(pTrans + (DInt64)i * 4);
        trans[i].typeIdx = pTtIdx[i];
    }
    for (DInt32 i = 0; i < typecnt; i++)
    {
        types[i].utoff = read_be_i32(pTtinfo + (DInt64)i * 6);
        types[i].isdst = pTtinfo[i * 6 + 4];
        types[i].abbrIdx = pTtinfo[i * 6 + 5];
    }

    if (g_tzTrans != NULL) DFREE(g_tzTrans);
    if (g_tzTypes != NULL) DFREE(g_tzTypes);
    g_tzTrans = trans;
    g_tzTransCount = timecnt;
    g_tzTypes = types;
    g_tzTypeCount = typecnt;
    g_tzDefaultOffset = types[0].utoff;
    for (DInt32 i = 0; i < typecnt; i++)
    {
        if (types[i].isdst == 0)
        {
            g_tzDefaultOffset = types[i].utoff;
            break;
        }
    }

    // v2+ 的 footer: '\n' + POSIX TZ 串 + '\n', 位于 v2 数据块之后 (RFC 8536 §3.3)。
    // v2 数据块布局: 头 44 + transition(timecnt×8) + idx(timecnt×1) + ttinfo(typecnt×6)
    //   + abbrev(charcnt) + leap(leapcnt×12) + isstd(timecnt) + isut(timecnt)。
    //   (isstd/isut 每条对齐 transition 数; RFC 的计数器名字带 ut/std 但长度都是 timecnt。)
    if (isV2)
    {
        DInt64 v2Body = (DInt64)timecnt * 8 + (DInt64)timecnt + (DInt64)typecnt * 6 + charcnt + (DInt64)leapcnt * 12 +
                        isstdcnt + isutcnt;
        if (v2Body >= 0 && (p - buf) + v2Body < size)
        {
            const DByte* f = p + v2Body;  // p = v2Hdr + 44, 数据起点
            if (f[0] == '\n')
            {
                f++;
                DInt32 n = 0;
                while (f < buf + size && f[0] != '\n' && n < kTZFooterMax - 1)
                    g_tzFooter[n++] = *f++;
                g_tzFooter[n] = 0;
                g_tzHasFooter = (n > 0);
            }
        }
    }
    return true;
}

// ----- POSIX TZ 串 (footer) 解析与外推 -----

// 读 [+-]hh[:mm[:ss]] → 秒。成功时推进 *pp。缺省符号为 + (西半球为负)。
static DBool ParseTZOffset(const DByte** pp, DInt32* outSec)
{
    const DByte* p = *pp;
    DBool neg = false;
    if (*p == '+' || *p == '-')
    {
        neg = (*p == '-');
        p++;
    }
    DInt32 v[3] = { 0, 0, 0 };
    DInt32 got = 0;
    for (DInt32 i = 0; i < 3; i++)
    {
        DInt32 x = 0, nd = 0;
        while (p[0] >= '0' && p[0] <= '9' && nd < 4)
        {
            x = x * 10 + (p[0] - '0');
            p++;
            nd++;
        }
        if (nd == 0) break;
        v[i] = x;
        got++;
        if (p[0] != ':') break;
        p++;
    }
    if (got == 0) return false;
    DInt32 sec = v[0] * 3600 + v[1] * 60 + v[2];
    *outSec = neg ? -sec : sec;
    *pp = p;
    return true;
}

// 跳过时区名: <...> 引用形式或字母/数字/[+ -] 连续段 (POSIX 要求 ≥3 字符, 这里宽容)。
static DBool SkipTZName(const DByte** pp)
{
    const DByte* p = *pp;
    if (p[0] == '<')
    {
        p++;
        while (p[0] && p[0] != '>')
        {
            if (!(p[0] == '+' || p[0] == '-' || (p[0] >= '0' && p[0] <= '9') || (p[0] >= 'A' && p[0] <= 'Z') ||
                  (p[0] >= 'a' && p[0] <= 'z')))
                return false;
            p++;
        }
        if (p[0] != '>') return false;
        p++;
        *pp = p;
        return true;
    }
    DInt32 n = 0;
    while (p[0] && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')))
    {
        p++;
        n++;
    }
    if (n < 3) return false;
    *pp = p;
    return true;
}

// 解析切换规则日: Mm.w.d / Jn / n; 可带 /time。
static DBool ParseTZRuleDay(const DByte** pp, DBool* noLeap, DInt32* j, DInt32* n, TZRuleMonth* m, DInt32* timeSec)
{
    const DByte* p = *pp;
    if (p[0] == 'M')
    {
        p++;
        DInt32 mm = 0, w = 0, d = 0;
        DInt32 nd = 0;
        while (p[0] >= '0' && p[0] <= '9' && nd < 2)
        {
            mm = mm * 10 + (p[0] - '0');
            p++;
            nd++;
        }
        if (mm < 1 || mm > 12 || p[0] != '.') return false;
        p++;
        nd = 0;
        while (p[0] >= '0' && p[0] <= '9' && nd < 1)
        {
            w = w * 10 + (p[0] - '0');
            p++;
            nd++;
        }
        if (w < 1 || w > 5 || p[0] != '.') return false;
        p++;
        nd = 0;
        while (p[0] >= '0' && p[0] <= '9' && nd < 1)
        {
            d = d * 10 + (p[0] - '0');
            p++;
            nd++;
        }
        if (d > 6) return false;
        m->m = mm;
        m->w = w;
        m->d = d;
        *noLeap = false;
        *j = 0;
        *n = 0;
        *timeSec = 2 * 3600;
        if (p[0] == '/')
        {
            p++;
            if (!ParseTZOffset(&p, timeSec)) return false;
        }
        *pp = p;
        return true;
    }
    if (p[0] == 'J')
    {
        p++;
        *noLeap = true;
        DInt32 x = 0, nd = 0;
        while (p[0] >= '0' && p[0] <= '9' && nd < 3)
        {
            x = x * 10 + (p[0] - '0');
            p++;
            nd++;
        }
        if (x < 1 || x > 365) return false;
        m->m = m->w = m->d = 0;
        *j = x;
        *n = 0;
        *timeSec = 2 * 3600;
        if (p[0] == '/')
        {
            p++;
            if (!ParseTZOffset(&p, timeSec)) return false;
        }
        *pp = p;
        return true;
    }
    DInt32 x = 0, nd = 0;
    while (p[0] >= '0' && p[0] <= '9' && nd < 3)
    {
        x = x * 10 + (p[0] - '0');
        p++;
        nd++;
    }
    if (nd == 0 || x > 365) return false;
    m->m = m->w = m->d = 0;
    *noLeap = false;
    *j = 0;
    *n = x;
    *timeSec = 2 * 3600;
    if (p[0] == '/')
    {
        p++;
        if (!ParseTZOffset(&p, timeSec)) return false;
    }
    *pp = p;
    return true;
}

static DBool ParsePOSIXTZ(const DByte* s)
{
    DStdLib::memset(&g_tzPosix, 0, sizeof(g_tzPosix));
    // POSIX TZ 的 offset 是"西为正" ("CET-1" = UTC+1), 与我们库内的
    // utoff (东为正) 相反 —— 存储前取负。规则里的 /time 是墙钟时刻,
    // 符号就是时刻本身, 不取负 (ParseTZRuleDay 直接用字面值)。
    DInt32 off = 0;
    if (!SkipTZName(&s)) return false;
    if (!ParseTZOffset(&s, &off)) return false;
    g_tzPosix.stdOff = -off;
    g_tzPosix.hasDst = false;
    g_tzPosix.dstOff = g_tzPosix.stdOff + 3600;
    if (s[0] == 0) return true;  // 无 DST (如 "CST-8")
    if (!SkipTZName(&s)) return false;
    if (s[0] != ',' && s[0] != 0)
    {
        if (!ParseTZOffset(&s, &off)) return false;
        g_tzPosix.dstOff = -off;
    }
    g_tzPosix.hasDst = true;
    if (s[0] != ',') return false;  // 有 DST 必须带切换规则 (v2+ footer 都有)
    s++;
    if (!ParseTZRuleDay(&s, &g_tzPosix.startIsJulianNoLeap, &g_tzPosix.startJ, &g_tzPosix.startN, &g_tzPosix.startM,
                        &g_tzPosix.startTime))
        return false;
    if (s[0] != ',') return false;
    s++;
    if (!ParseTZRuleDay(&s, &g_tzPosix.endIsJulianNoLeap, &g_tzPosix.endJ, &g_tzPosix.endN, &g_tzPosix.endM,
                        &g_tzPosix.endTime))
        return false;
    return s[0] == 0;
}

// Mm.w.d 在 year (1970 起) 年内的 0 起天数。
static DInt32 MonthRuleToYday(DInt32 yearAbs, const TZRuleMonth* r)
{
    static const DInt32 mdays[13] = { 0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    DBool leap = ((yearAbs % 4 == 0 && yearAbs % 100 != 0) || yearAbs % 400 == 0);
    DInt32 dim = mdays[r->m];
    if (r->m == 2 && leap) dim = 29;
    DInt32 firstWday;  // 该月 1 号的星期 (0=周日)
    DInt64 daysBefore =
        (DInt64)(yearAbs - 1970) * 365 + ((yearAbs - 1969) / 4) - ((yearAbs - 1901) / 100) + ((yearAbs - 1601) / 400);
    for (DInt32 i = 1; i < r->m; i++)
        daysBefore += mdays[i] + ((i == 2 && leap) ? 1 : 0);
    firstWday = (DInt32)((daysBefore + 4) % 7);  // 1970-01-01 = 周四
    DInt32 day = 1 + (r->d - firstWday + 7) % 7 + (r->w - 1) * 7;
    if (day > dim) day -= 7;  // w=5: 超出月尾回退一周 ("最后一个")
    DInt32 yday = day - 1;
    for (DInt32 i = 1; i < r->m; i++)
        yday += mdays[i] + ((i == 2 && leap) ? 1 : 0);
    return yday;
}

static DAtomInt32 g_tzGen = 1;

// footer 规则下 utcSec 的偏移。调用方保证 g_tzHasFooter 且 (通常) ts 超出 transition 表。
static DInt32 PosixRuleOffset(DInt64 utcSec)
{
    if (!g_tzPosix.hasDst) return g_tzPosix.stdOff;
    DInt64 days = (utcSec >= 0) ? (utcSec / 86400LL) : ((utcSec - 86399LL) / 86400LL);
    // 钳制超远未来/过去年份防 32 位整数溢出
    if (days > 365242500LL) days = 365242500LL;
    if (days < -365242500LL) days = -365242500LL;
    DInt32 year = 1970, dummyM = 1, dummyD = 1;
    _CivilFromDays(days, &year, &dummyM, &dummyD);
    if (year < 1970) year = 1970;
    auto YearStartDays = [](DInt32 y) -> DInt64 { return _DaysFromCivil((DInt64)y, 1, 1); };

    DBool leap = ((year % 4 == 0 && year % 100 != 0) || year % 400 == 0);
    DInt32 startDay, endDay;
    if (g_tzPosix.startM.m > 0)
        startDay = MonthRuleToYday(year, &g_tzPosix.startM);
    else if (g_tzPosix.startIsJulianNoLeap)
        startDay = g_tzPosix.startJ - 1 + ((g_tzPosix.startJ >= 60 && leap) ? 1 : 0);  // J 不含闰日: 2 月后平移 1
    else
        startDay = g_tzPosix.startN;
    if (g_tzPosix.endM.m > 0)
        endDay = MonthRuleToYday(year, &g_tzPosix.endM);
    else if (g_tzPosix.endIsJulianNoLeap)
        endDay = g_tzPosix.endJ - 1 + ((g_tzPosix.endJ >= 60 && leap) ? 1 : 0);
    else
        endDay = g_tzPosix.endN;

    // 规则时刻是墙钟: 进入 DST 用标准钟, 退出用 DST 钟 (POSIX 约定)。
    DInt64 startUtc = YearStartDays(year) * 86400 + startDay * 86400 + g_tzPosix.startTime - (DInt64)g_tzPosix.stdOff;
    DInt64 endUtc = YearStartDays(year) * 86400 + endDay * 86400 + g_tzPosix.endTime - (DInt64)g_tzPosix.dstOff;

    if (startUtc <= endUtc)
    {
        // 北半球式: 夏季是 DST
        if (utcSec >= startUtc && utcSec < endUtc) return g_tzPosix.dstOff;
    }
    else
    {
        // 南半球式 (如 Australia/Sydney): 年初年末是 DST
        if (utcSec >= startUtc || utcSec < endUtc) return g_tzPosix.dstOff;
    }
    return g_tzPosix.stdOff;
}

// 解析 TZif，成功后填充 g_tz* 全局并解析 footer —— 独立入口给 LoadTZLocked 后置调用。
static DBool ParseTZifFull(const DByte* buf, DInt32 size)
{
    if (!ParseTZif(buf, size)) return false;
    g_tzHasFooter = g_tzHasFooter && ParsePOSIXTZ(g_tzFooter);
    return true;
}

static DBool _HasDotDotSegment(const char* p)
{
    if (p == nullptr) return true;
    while (*p != 0)
    {
        while (*p == '/')
            p++;
        const char* start = p;
        while (*p != 0 && *p != '/')
            p++;
        if (p - start == 2 && start[0] == '.' && start[1] == '.') return true;
    }
    return false;
}

static DBool _IsDirectUtcName(const char* tz)
{
    return DStdLib::strcmp(tz, "UTC") == 0 || DStdLib::strcmp(tz, "GMT") == 0 || DStdLib::strcmp(tz, "UTC0") == 0 ||
           DStdLib::strcmp(tz, "GMT0") == 0 || DStdLib::strcmp(tz, "UCT") == 0 ||
           DStdLib::strcmp(tz, "Universal") == 0 || DStdLib::strcmp(tz, "Etc/UTC") == 0 ||
           DStdLib::strcmp(tz, "Etc/GMT") == 0;
}

static DBool _LoadTZFile(const char* path)
{
    DFile f;
    if (!f.OpenFileRead(path)) return false;
    DInt64 size = f.GetSize();
    if (size <= 0 || size > 10 * 1024 * 1024) return false;
    DInt32 nRead = 0;
    DBuffer buf = f.Read((DInt32)size, &nRead);
    if (nRead <= 0 || (DInt64)nRead != size) return false;
    return ParseTZifFull(buf.GetBuf(), nRead);
}

// 真正读盘 + 解析。只在持有 g_tzMutex 时调用。
static DBool LoadTZLocked()
{
    DAtomFetchAdd32(&g_tzGen, 1);
    const char* tz = DBaseAPI::getenv_native("TZ");
    if (tz != nullptr && tz[0] != 0)
    {
        DBool hadColon = false;
        if (tz[0] == ':')
        {
            tz++;
            hadColon = true;
        }
        if (tz[0] == 0 || _IsDirectUtcName(tz))
        {
            if (g_tzTrans != NULL)
            {
                DFREE(g_tzTrans);
                g_tzTrans = NULL;
            }
            if (g_tzTypes != NULL)
            {
                DFREE(g_tzTypes);
                g_tzTypes = NULL;
            }
            g_tzTransCount = 0;
            g_tzTypeCount = 0;
            g_tzDefaultOffset = 0;
            g_tzHasFooter = false;
            return true;
        }
        if (_HasDotDotSegment(tz))
        {
            return false;
        }
        if (tz[0] == '/')
        {
            return _LoadTZFile(tz);
        }
        static const char* const kZoneDirs[] = {
            "/usr/share/zoneinfo/",
            "/usr/lib/zoneinfo/",
            "/var/db/timezone/zoneinfo/",
        };
        char cand[512];
        DSizeT tzLen = DStdLib::strlen(tz);
        for (DInt32 i = 0; i < (DInt32)D_LengthOf(kZoneDirs); ++i)
        {
            DSizeT dirLen = DStdLib::strlen(kZoneDirs[i]);
            if (dirLen + tzLen + 1 <= sizeof(cand))
            {
                DStdLib::memcpy(cand, kZoneDirs[i], dirLen);
                DStdLib::memcpy(cand + dirLen, tz, tzLen + 1);
                if (_LoadTZFile(cand)) return true;
            }
        }
        if (!hadColon && ParsePOSIXTZ((const DByte*)tz))
        {
            if (g_tzTrans != NULL)
            {
                DFREE(g_tzTrans);
                g_tzTrans = NULL;
            }
            if (g_tzTypes != NULL)
            {
                DFREE(g_tzTypes);
                g_tzTypes = NULL;
            }
            g_tzTransCount = 0;
            g_tzTypeCount = 0;
            g_tzDefaultOffset = g_tzPosix.stdOff;
            g_tzHasFooter = true;
            return true;
        }
        return false;
    }
    return _LoadTZFile("/etc/localtime");
}

static DBool LoadTZIfNeeded()
{
    // 快路径: 已定局就直接答。
    DInt32 st = DAtomLoad32(&g_tzState);
    if (st != kTZUnloaded) return st == kTZReady;

    _EnsureTZGlobals();
    DMutexLockGuard guard(g_tzMutex);
    // 二次确认: 等锁期间别的线程可能已经加载完了。
    st = DAtomLoad32(&g_tzState);
    if (st != kTZUnloaded) return st == kTZReady;

    DBool ok = LoadTZLocked();
    // 数据 (g_tzTrans/g_tzTypes/...) 全部写完之后才发布状态。
    DAtomStoreRelease32(&g_tzState, ok ? kTZReady : kTZFailed);
    return ok;
}

// 给定 UTC 秒，返回当地偏移（秒，东为正西为负）。
static DInt32 ResolveLocalOffset(DInt64 utcSec)
{
    if (!LoadTZIfNeeded()) return 0;
    if (g_tzTransCount == 0)
    {
        return g_tzHasFooter ? PosixRuleOffset(utcSec) : g_tzDefaultOffset;
    }

    if (utcSec < g_tzTrans[0].when)
    {
        return g_tzDefaultOffset;
    }
    // 找 transitions 中 <= utcSec 的最大者
    DInt32 lo = 0, hi = g_tzTransCount - 1;
    while (lo < hi)
    {
        DInt32 mid = lo + (hi - lo + 1) / 2;
        if (g_tzTrans[mid].when <= utcSec)
            lo = mid;
        else
            hi = mid - 1;
    }
    DInt32 idx = g_tzTrans[lo].typeIdx;
    if (idx < 0 || idx >= g_tzTypeCount) return g_tzDefaultOffset;
    // 超出 transition 表覆盖的时刻 (slim 格式通常到 2037): 用 footer 的 POSIX TZ 规则
    // 外推夏令时切换; 无 footer (或解析失败) 才退回表尾类型。
    if (lo == g_tzTransCount - 1 && g_tzHasFooter) return PosixRuleOffset(utcSec);
    return g_tzTypes[idx].utoff;
}

}  // namespace

DVoid DTime_InitGlobals()
{
    _EnsureTZGlobals();
}

DVoid DTime_ClearTZCache()
{
    if (DAtomLoadAcquire32(&s_tzGlobalsState) != 2) return;
    DMutexLockGuard guard(g_tzMutex);
    DAtomStore32(&g_tzState, kTZUnloaded);
    DAtomFetchAdd32(&g_tzGen, 1);
    if (g_tzTrans != NULL)
    {
        DFREE(g_tzTrans);
        g_tzTrans = NULL;
    }
    if (g_tzTypes != NULL)
    {
        DFREE(g_tzTypes);
        g_tzTypes = NULL;
    }
    g_tzTransCount = 0;
    g_tzTypeCount = 0;
    g_tzDefaultOffset = 0;
    g_tzHasFooter = false;
    DStdLib::memset(&g_tzPosix, 0, sizeof(g_tzPosix));
}

DVoid DTime_FinalizeGlobals()
{
    DTime_ClearTZCache();
    DInt32 expected = 2;
    if (DAtomCmpXchg32(&s_tzGlobalsState, &expected, 0))
    {
        s_tzGlobals.v.~_DTZGlobals();
    }
}

#endif  // !BUILD_FOR_WINDOWS

static DInt32 month_s[2][12] = { { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 },
                                 { 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 } };


/////////////////////////////////////////////////////////////////////////////
// DTime

DUInt32 DTime::GetUnixTimeStamp32()
{
    return (DUInt32)DBaseAPI::RealtimeSec();
}

DUInt64 DTime::GetUnixTimeStamp64()
{
    return DBaseAPI::RealtimeSec();
}

DVoid DTime::GetCurrentLocalDTM(dtm* tm)
{
#if defined(BUILD_FOR_WINDOWS)
    SYSTEMTIME stLocal;
    DWinAPI_GetLocalTime(&stLocal);
    if (tm)
    {
        tm->tm_year = stLocal.wYear;
        tm->tm_mon = stLocal.wMonth;
        tm->tm_mday = stLocal.wDay;
        tm->tm_hour = stLocal.wHour;
        tm->tm_min = stLocal.wMinute;
        tm->tm_sec = stLocal.wSecond;
    }
#else
    DInt64 utcSec = (DInt64)DBaseAPI::RealtimeSec();
    DInt32 offset = ResolveLocalOffset(utcSec);  // 自家 TZif 解析
    DInt64 localSec = utcSec + offset;
    if (tm)
    {
        _SignedSecToTM(localSec, tm);
    }
#endif
}

// 给定 Unix 秒 (UTC) 的当地拆解:
// Windows 走 FileTimeToSystemTime + SystemTimeToTzSpecificLocalTime (按目标时刻季节计算 DST, 修复
// FileTimeToLocalFileTime 按当前季节硬套历史/未来时间戳导致 1 小时夏令时误差的缺陷);
// POSIX 走 TZif + footer 外推。
DVoid DTime::UnixTS2LocalTM(DUInt64 ts, dtm* tm)
{
#if defined(BUILD_FOR_WINDOWS)
    if (tm == NULL) return;
    const DUInt64 kMaxFstsUnixSec = (0xFFFFFFFFFFFFFFFFULL / 10000000ULL) - 11644473600ULL;
    if (ts <= kMaxFstsUnixSec)
    {
        DUInt64 fsts = (ts + 11644473600ULL) * 10000000ULL;
        FILETIME ftUtc;
        ftUtc.dwLowDateTime = (DUInt32)(fsts & 0xFFFFFFFFULL);
        ftUtc.dwHighDateTime = (DUInt32)(fsts >> 32);
        SYSTEMTIME stUtc = {};
        SYSTEMTIME stLocal = {};
        if (DWinAPI_FileTimeToSystemTime(&ftUtc, &stUtc) &&
            DWinAPI_SystemTimeToTzSpecificLocalTime(nullptr, &stUtc, &stLocal))
        {
            tm->tm_year = stLocal.wYear;
            tm->tm_mon = stLocal.wMonth;
            tm->tm_mday = stLocal.wDay;
            tm->tm_hour = stLocal.wHour;
            tm->tm_min = stLocal.wMinute;
            tm->tm_sec = stLocal.wSecond;
            return;
        }
    }
    DTime::UnixTS2TM(ts, tm);
#else
    DInt64 utcSec = (DInt64)ts;
    DInt32 offset = ResolveLocalOffset(utcSec);
    DInt64 localSec = utcSec + offset;
    if (tm)
    {
        _SignedSecToTM(localSec, tm);
    }
#endif
}

DUInt64 DTime::LocalTM2UnixTS(const DTM& localTm)
{
    if (localTm.tm_year < 1970) return 0;
#if defined(BUILD_FOR_WINDOWS)
    SYSTEMTIME stLocal = {};
    stLocal.wYear = (WORD)localTm.tm_year;
    stLocal.wMonth = (WORD)(localTm.tm_mon < 1 ? 1 : (localTm.tm_mon > 12 ? 12 : localTm.tm_mon));
    stLocal.wDay = (WORD)(localTm.tm_mday < 1 ? 1 : (localTm.tm_mday > 31 ? 31 : localTm.tm_mday));
    stLocal.wHour = (WORD)(localTm.tm_hour < 0 ? 0 : (localTm.tm_hour > 23 ? 23 : localTm.tm_hour));
    stLocal.wMinute = (WORD)(localTm.tm_min < 0 ? 0 : (localTm.tm_min > 59 ? 59 : localTm.tm_min));
    stLocal.wSecond = (WORD)(localTm.tm_sec < 0 ? 0 : (localTm.tm_sec > 59 ? 59 : localTm.tm_sec));
    SYSTEMTIME stUtc = {};
    FILETIME ftUtc = {};
    if (DWinAPI_TzSpecificLocalTimeToSystemTime(nullptr, &stLocal, &stUtc) &&
        DWinAPI_SystemTimeToFileTime(&stUtc, &ftUtc))
    {
        DUInt64 fsts = ((DUInt64)ftUtc.dwHighDateTime << 32) | (DUInt64)ftUtc.dwLowDateTime;
        DUInt64 secs = fsts / 10000000ULL;
        return (secs > 11644473600ULL) ? (secs - 11644473600ULL) : 0;
    }
    dtm copy = localTm;
    DUInt64 fallback = 0;
    TM2UnixTS(&copy, &fallback);
    return fallback;
#else
    dtm copy = localTm;
    DUInt64 civilSecU = 0;
    TM2UnixTS(&copy, &civilSecU);
    DInt64 localSec = (DInt64)civilSecU;

    // 两步迭代反解 localSec = utcSec + ResolveLocalOffset(utcSec), 精确处理 DST 切换边界与回拨重叠 (fold)
    DInt32 off1 = ResolveLocalOffset(localSec);
    DInt64 guess1 = localSec - (DInt64)off1;
    DInt32 off2 = ResolveLocalOffset(guess1);
    DInt64 resultUtc = guess1;
    if (off2 == off1)
    {
        // 检查是否处于秋季回拨的重复小时 (fold): 若更早 2 小时处于不同偏移且反解自洽, 取首次出现的时刻
        DInt32 offBefore = ResolveLocalOffset(guess1 - 7200LL);
        if (offBefore != off1)
        {
            DInt64 candEarlier = localSec - (DInt64)offBefore;
            if (candEarlier < guess1 && ResolveLocalOffset(candEarlier) == offBefore)
            {
                resultUtc = candEarlier;
            }
        }
    }
    else
    {
        DInt64 guess2 = localSec - (DInt64)off2;
        if (ResolveLocalOffset(guess2) == off2)
        {
            resultUtc = guess2;
        }
    }
    return (resultUtc > 0) ? (DUInt64)resultUtc : 0;
#endif
}

DVoid DTime::LocalTM2UnixTS(const dtm* localTm, DUInt64* ts)
{
    if (ts == NULL) return;
    if (localTm == NULL)
    {
        *ts = 0;
        return;
    }
    *ts = LocalTM2UnixTS(*localTm);
}

DVoid DTime::UnixTS2TM(DUInt64 secsarg, dtm* t)
{
    if (t == NULL) return;
    DUInt64 daysU = secsarg / 86400ULL;
    DUInt64 tod = secsarg % 86400ULL;
    DInt64 days = (daysU > (DUInt64)0x7FFFFFFFFFFFFFFFULL) ? 0x7FFFFFFFFFFFFFFFLL : (DInt64)daysU;
    _CivilFromDays(days, &t->tm_year, &t->tm_mon, &t->tm_mday);
    t->tm_hour = (DInt32)(tod / 3600ULL);
    t->tm_min = (DInt32)((tod / 60ULL) % 60ULL);
    t->tm_sec = (DInt32)(tod % 60ULL);
}

DVoid DTime::TM2UnixTS(dtm* tm, DUInt64* ts)
{
    if (ts == NULL) return;
    if (tm == NULL || tm->tm_year < 1970)
    {
        *ts = 0;
        return;
    }
    DInt32 mon = tm->tm_mon;
    if (mon < 1) mon = 1;
    if (mon > 12) mon = 12;
    DInt32 mday = tm->tm_mday;
    if (mday < 1) mday = 1;
    DInt32 hour = tm->tm_hour < 0 ? 0 : tm->tm_hour;
    DInt32 min = tm->tm_min < 0 ? 0 : tm->tm_min;
    DInt32 sec = tm->tm_sec < 0 ? 0 : tm->tm_sec;

    DInt64 days = _DaysFromCivil((DInt64)tm->tm_year, mon, mday);
    if (days < 0)
    {
        *ts = 0;
        return;
    }
    DUInt64 tSecond = (DUInt64)hour * 3600ULL + (DUInt64)min * 60ULL + (DUInt64)sec;
    *ts = (DUInt64)days * 86400ULL + tSecond;
}

// FSTS = "FILETIME-style timestamp"，单位是 1601-01-01 UTC 起的 100-纳秒 tick。
// Unix sec ↔ FSTS：差值 11644473600 秒。
#define D_FSTS_PER_SEC 10000000ULL
#define D_FSTS_UNIX_DELTA_SEC 11644473600ULL

DUInt64 DTime::GetFSTimeStamp64_Local()
{
#if defined(BUILD_FOR_WINDOWS)
    FILETIME ft = {}, ftLocal = {};
    DWinAPI_GetSystemTimeAsFileTime(&ft);
    DWinAPI_FileTimeToLocalFileTime(&ft, &ftLocal);
    DUInt64 nRet = ftLocal.dwHighDateTime;
    nRet <<= 32;
    nRet += ftLocal.dwLowDateTime;  // 低 32 位也取 local (旧版误取 UTC 的 ft — 两片拼出
    return nRet;                    //  既非 UTC 又非 local 的值, 偏差随低位滚动 ±429 秒)
#else
    DInt64 utcSec = (DInt64)DBaseAPI::RealtimeSec();
    DInt64 localSec = utcSec + ResolveLocalOffset(utcSec);
    if (localSec < 0) localSec = 0;
    return ((DUInt64)localSec + D_FSTS_UNIX_DELTA_SEC) * D_FSTS_PER_SEC;
#endif
}

DUInt64 DTime::GetFSTimeStamp64_UTC()
{
#if defined(BUILD_FOR_WINDOWS)
    FILETIME ft = {};
    DWinAPI_GetSystemTimeAsFileTime(&ft);
    DUInt64 nRet = ft.dwHighDateTime;
    nRet <<= 32;
    nRet += ft.dwLowDateTime;
    return nRet;
#else
    DUInt64 utcSec = DBaseAPI::RealtimeSec();
    return (utcSec + D_FSTS_UNIX_DELTA_SEC) * D_FSTS_PER_SEC;
#endif
}

DVoid DTime::FSTS2TM(DUInt64 ts, dtm* tm)
{
    if (tm == NULL) return;
#if defined(BUILD_FOR_WINDOWS)
    SYSTEMTIME st = {};
    FILETIME ft = {};
    ft.dwHighDateTime = ts >> 32;
    ft.dwLowDateTime = (DUInt32)ts;
    DWinAPI_FileTimeToSystemTime(&ft, &st);
    tm->tm_year = st.wYear;
    tm->tm_mon = st.wMonth;
    tm->tm_mday = st.wDay;
    tm->tm_hour = st.wHour;
    tm->tm_min = st.wMinute;
    tm->tm_sec = st.wSecond;
#else
    // FSTS → 1970 起的秒 → 用现成的 UnixTS2TM 拆分。FSTS2TM 不做时区
    // 转换：调用方传入什么（UTC FSTS 或 local FSTS），就得到对应口径的
    // 年月日时分秒，与 Windows 端 FileTimeToSystemTime 行为一致。
    DUInt64 secs = ts / D_FSTS_PER_SEC;
    DUInt64 unixSec = (secs > D_FSTS_UNIX_DELTA_SEC) ? (secs - D_FSTS_UNIX_DELTA_SEC) : 0;
    UnixTS2TM(unixSec, tm);
#endif
}

DVoid DTime::TM2FSTS(dtm* tm, DUInt64* ts)
{
    if (ts == NULL) return;
    if (tm == NULL)
    {
        *ts = 0;
        return;
    }
#if defined(BUILD_FOR_WINDOWS)
    SYSTEMTIME st = {};
    st.wYear = (WORD)tm->tm_year;
    st.wMonth = (WORD)tm->tm_mon;
    st.wDay = (WORD)tm->tm_mday;
    st.wHour = (WORD)tm->tm_hour;
    st.wMinute = (WORD)tm->tm_min;
    st.wSecond = (WORD)tm->tm_sec;
    st.wMilliseconds = 0;
    st.wDayOfWeek = 0;
    FILETIME ft = {};
    DWinAPI_SystemTimeToFileTime(&st, &ft);
    *ts = ((DUInt64)ft.dwHighDateTime << 32) + ft.dwLowDateTime;
#else
    DUInt64 unixSec = 0;
    TM2UnixTS(tm, &unixSec);
    const DUInt64 kMaxFstsUnixSec = (0xFFFFFFFFFFFFFFFFULL / D_FSTS_PER_SEC) - D_FSTS_UNIX_DELTA_SEC;
    if (unixSec > kMaxFstsUnixSec) unixSec = kMaxFstsUnixSec;
    *ts = (unixSec + D_FSTS_UNIX_DELTA_SEC) * D_FSTS_PER_SEC;
#endif
}

DVoid DTime::SleepSec(DUInt32 second)
{
    DBaseAPI::SleepSec(second);
}

DUInt32 DTime::GetTickCount32()
{
    return (DUInt32)DBaseAPI::MonotonicMs();
}

//in mili seconds
DUInt64 DTime::GetTickCount64()
{
    return DBaseAPI::MonotonicMs();
}

DUInt64 DTime::GetUnixTimeNs()
{
    return DBaseAPI::RealtimeNs();
}
DUInt64 DTime::MonotonicNs()
{
    return DBaseAPI::MonotonicNs();
}
DUInt64 DTime::MonotonicUs()
{
    return DBaseAPI::MonotonicNs() / 1000ULL;
}
DUInt64 DTime::MonotonicMs()
{
    return DBaseAPI::MonotonicMs();
}

DVoid DTime::PrintTM(dtm* tm)
{
    if (tm == NULL) return;
    DPrintf("%04d/%02d/%02d %02d:%02d:%02d\n", tm->tm_year, tm->tm_mon, tm->tm_mday, tm->tm_hour, tm->tm_min,
            tm->tm_sec);
}

DStringA DTime::UnixTSToStr(DUInt64 ts)
{
    dtm tm;
    DTime::UnixTS2TM(ts, &tm);
    DStringA str;
    str.Format("%04d/%02d/%02d %02d:%02d:%02d", tm.tm_year, tm.tm_mon, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
    return str;
}

DStringA DTime::UnixTSToNiceStr(DUInt64 ts)
{
    dtm pm = {};
    DTime::UnixTS2LocalTM(ts, &pm);
    DUInt64 now = GetUnixTimeStamp64();
    dtm nowLocal = {};
    DTime::UnixTS2LocalTM(now, &nowLocal);

    DStringA strRet;
    if (ts > now)
    {
        // 未来时间戳 (时钟微调或轻微回退): 按当地时分呈现
        strRet.Format("%02d:%02d", pm.tm_hour, pm.tm_min);
        return strRet;
    }

    DInt64 todayDays = _DaysFromCivil((DInt64)nowLocal.tm_year, nowLocal.tm_mon, nowLocal.tm_mday);
    DInt64 targetDays = _DaysFromCivil((DInt64)pm.tm_year, pm.tm_mon, pm.tm_mday);
    DInt64 dayDiff = todayDays - targetDays;

    if (dayDiff >= 7)
    {
        strRet.Format("%04d/%02d/%02d", pm.tm_year, pm.tm_mon, pm.tm_mday);
    }
    else if (dayDiff >= 2)
    {
        DInt32 wday = DTime::GetWeekDay(&pm);
        strRet.Format("week%d", wday);
    }
    else if (dayDiff == 1)
    {
        strRet = "yesterday";
    }
    else
    {
        strRet.Format("%02d:%02d", pm.tm_hour, pm.tm_min);
    }
    return strRet;
}

static DStringA _FormatISO8601Impl(DUInt64 unixSec, DInt32 ms, DBool withMs, DBool utc)
{
    DChar buf[40];
    if (utc)
    {
        dtm tm = {};
        DTime::UnixTS2TM(unixSec, &tm);
        if (withMs)
        {
            DStdLib::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", (int)tm.tm_year, (int)tm.tm_mon,
                              (int)tm.tm_mday, (int)tm.tm_hour, (int)tm.tm_min, (int)tm.tm_sec, (int)ms);
        }
        else
        {
            DStdLib::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02dZ", (int)tm.tm_year, (int)tm.tm_mon,
                              (int)tm.tm_mday, (int)tm.tm_hour, (int)tm.tm_min, (int)tm.tm_sec);
        }
        return DStringA(buf);
    }

    dtm ltm = {};
    DTime::UnixTS2LocalTM(unixSec, &ltm);
    DInt64 localCivilDays = _DaysFromCivil((DInt64)ltm.tm_year, ltm.tm_mon, ltm.tm_mday);
    DInt64 localCivilSec =
        localCivilDays * 86400LL + (DInt64)ltm.tm_hour * 3600LL + (DInt64)ltm.tm_min * 60LL + (DInt64)ltm.tm_sec;
    DInt64 offSec = localCivilSec - (DInt64)unixSec;
    DChar sign = '+';
    if (offSec < 0)
    {
        sign = '-';
        offSec = -offSec;
    }
    DInt32 offH = (DInt32)((offSec / 3600LL) % 100LL);
    DInt32 offM = (DInt32)((offSec / 60LL) % 60LL);
    if (withMs)
    {
        DStdLib::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02d.%03d%c%02d:%02d", (int)ltm.tm_year,
                          (int)ltm.tm_mon, (int)ltm.tm_mday, (int)ltm.tm_hour, (int)ltm.tm_min, (int)ltm.tm_sec,
                          (int)ms, sign, (int)offH, (int)offM);
    }
    else
    {
        DStdLib::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02d%c%02d:%02d", (int)ltm.tm_year,
                          (int)ltm.tm_mon, (int)ltm.tm_mday, (int)ltm.tm_hour, (int)ltm.tm_min, (int)ltm.tm_sec, sign,
                          (int)offH, (int)offM);
    }
    return DStringA(buf);
}

DStringA DTime::FormatISO8601(DUInt64 unixSec, DBool utc)
{
    return _FormatISO8601Impl(unixSec, 0, false, utc);
}

DStringA DTime::FormatISO8601Ms(DUInt64 unixMs, DBool utc)
{
    return _FormatISO8601Impl(unixMs / 1000ULL, (DInt32)(unixMs % 1000ULL), true, utc);
}

static inline DBool _ParseFixedDigits(const DChar*& p, DInt32 count, DInt32* outVal)
{
    DInt32 v = 0;
    for (DInt32 i = 0; i < count; ++i)
    {
        DChar c = p[i];
        if (c < '0' || c > '9') return false;
        v = v * 10 + (c - '0');
    }
    p += count;
    *outVal = v;
    return true;
}

DBool DTime::ParseISO8601(DCStr str, DUInt64* outUnixSec, DInt32* outMs)
{
    if (str == nullptr || str[0] == 0) return false;
    const DChar* p = str;
    DInt32 year = 0, mon = 0, day = 0, hour = 0, min = 0, sec = 0;
    if (!_ParseFixedDigits(p, 4, &year)) return false;
    if (*p++ != '-') return false;
    if (!_ParseFixedDigits(p, 2, &mon)) return false;
    if (*p++ != '-') return false;
    if (!_ParseFixedDigits(p, 2, &day)) return false;
    if (*p != 'T' && *p != 't' && *p != ' ') return false;
    ++p;
    if (!_ParseFixedDigits(p, 2, &hour)) return false;
    if (*p++ != ':') return false;
    if (!_ParseFixedDigits(p, 2, &min)) return false;
    if (*p++ != ':') return false;
    if (!_ParseFixedDigits(p, 2, &sec)) return false;

    if (mon < 1 || mon > 12) return false;
    DInt32 leap = DTime::IsRound(year) ? 1 : 0;
    if (day < 1 || day > month_s[leap][mon - 1]) return false;
    if (hour < 0 || hour > 23 || min < 0 || min > 59 || sec < 0 || sec > 60) return false;
    if (sec == 60) sec = 59;

    DInt32 ms = 0;
    if (*p == '.' || *p == ',')
    {
        ++p;
        if (*p < '0' || *p > '9') return false;
        DInt32 digits = 0;
        while (*p >= '0' && *p <= '9')
        {
            if (digits == 0)
                ms += (*p - '0') * 100;
            else if (digits == 1)
                ms += (*p - '0') * 10;
            else if (digits == 2)
                ms += (*p - '0');
            ++p;
            ++digits;
        }
    }

    DInt64 tzOffsetSec = 0;
    if (*p == 'Z' || *p == 'z')
    {
        ++p;
    }
    else if (*p == '+' || *p == '-')
    {
        DBool neg = (*p == '-');
        ++p;
        DInt32 tzH = 0, tzM = 0;
        if (!_ParseFixedDigits(p, 2, &tzH)) return false;
        if (*p == ':')
        {
            ++p;
            if (!_ParseFixedDigits(p, 2, &tzM)) return false;
        }
        else if (*p >= '0' && *p <= '9')
        {
            if (!_ParseFixedDigits(p, 2, &tzM)) return false;
        }
        if (tzH < 0 || tzH > 23 || tzM < 0 || tzM > 59) return false;
        tzOffsetSec = (DInt64)tzH * 3600LL + (DInt64)tzM * 60LL;
        if (neg) tzOffsetSec = -tzOffsetSec;
    }
    else
    {
        return false;
    }

    if (*p != 0) return false;

    DInt64 days = _DaysFromCivil((DInt64)year, mon, day);
    DInt64 civilSec = days * 86400LL + (DInt64)hour * 3600LL + (DInt64)min * 60LL + (DInt64)sec;
    DInt64 utcSec = civilSec - tzOffsetSec;
    if (utcSec < 0) return false;

    if (outUnixSec != nullptr) *outUnixSec = (DUInt64)utcSec;
    if (outMs != nullptr) *outMs = ms;
    return true;
}

DStringA DTime::GetCurrentDateTimeStr()
{
    dtm tm;
    DTime::GetCurrentLocalDTM(&tm);
    DStringA str;
    str.Format("%04d/%02d/%02d %02d:%02d:%02d", tm.tm_year, tm.tm_mon, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
    return str;
}

DStringA DTime::GetLogTime()
{
    dtm tm;
    DTime::GetCurrentLocalDTM(&tm);
    DStringA str;
    str.Format("%02d:%02d:%02d", tm.tm_hour, tm.tm_min, tm.tm_sec);
    return str;
}

DStringA DTime::GetLogTimeMs()
{
    DChar buf[16];
    GetLogTimeMs(buf, (DInt32)sizeof(buf));
    return DStringA(buf);
}

struct _DLogTimeSecCache
{
    DUInt64 utcSec;
    DInt32 tzGen;
    DChar datePrefix[20];  // "YYYY-MM-DD HH:MM:SS"
    DChar hmsPrefix[9];    // "HH:MM:SS."
};

DInt32 DTime::GetLogTimeMs(DChar* buf, DInt32 bufSize)
{
    if (buf == NULL || bufSize < 13) return 0;

    static thread_local _DLogTimeSecCache t_secCache = { ~(DUInt64)0, 0, { 0 }, { 0 } };

#if defined(BUILD_FOR_WINDOWS)
    SYSTEMTIME stLocal;
    DWinAPI_GetLocalTime(&stLocal);
    DUInt32 frac = stLocal.wMilliseconds;
    DUInt64 localKey = ((DUInt64)stLocal.wYear << 32) | ((DUInt64)stLocal.wMonth << 24) |
                       ((DUInt64)stLocal.wDay << 16) | ((DUInt64)stLocal.wHour << 11) |
                       ((DUInt64)stLocal.wMinute << 5) | (DUInt64)stLocal.wSecond;
    if (t_secCache.utcSec != localKey)
    {
        DUInt32 y = stLocal.wYear;
        DUInt32 mo = stLocal.wMonth;
        DUInt32 d = stLocal.wDay;
        DUInt32 h = stLocal.wHour;
        DUInt32 m = stLocal.wMinute;
        DUInt32 s = stLocal.wSecond;
        t_secCache.datePrefix[0] = (DChar)('0' + (y / 1000) % 10);
        t_secCache.datePrefix[1] = (DChar)('0' + (y / 100) % 10);
        t_secCache.datePrefix[2] = (DChar)('0' + (y / 10) % 10);
        t_secCache.datePrefix[3] = (DChar)('0' + (y % 10));
        t_secCache.datePrefix[4] = '-';
        t_secCache.datePrefix[5] = (DChar)('0' + (mo / 10) % 10);
        t_secCache.datePrefix[6] = (DChar)('0' + (mo % 10));
        t_secCache.datePrefix[7] = '-';
        t_secCache.datePrefix[8] = (DChar)('0' + (d / 10) % 10);
        t_secCache.datePrefix[9] = (DChar)('0' + (d % 10));
        t_secCache.datePrefix[10] = ' ';
        t_secCache.hmsPrefix[0] = (DChar)('0' + h / 10);
        t_secCache.hmsPrefix[1] = (DChar)('0' + h % 10);
        t_secCache.hmsPrefix[2] = ':';
        t_secCache.hmsPrefix[3] = (DChar)('0' + m / 10);
        t_secCache.hmsPrefix[4] = (DChar)('0' + m % 10);
        t_secCache.hmsPrefix[5] = ':';
        t_secCache.hmsPrefix[6] = (DChar)('0' + s / 10);
        t_secCache.hmsPrefix[7] = (DChar)('0' + s % 10);
        t_secCache.hmsPrefix[8] = '.';
        DStdLib::memcpy(t_secCache.datePrefix + 11, t_secCache.hmsPrefix, 8);
        t_secCache.datePrefix[19] = 0;
        t_secCache.utcSec = localKey;
    }
#else
    DUInt64 totalMs = DBaseAPI::RealtimeMs();
    DUInt32 frac = (DUInt32)(totalMs % 1000ULL);
    DUInt64 utcSec = totalMs / 1000ULL;
    DInt32 curGen = DAtomLoad32(&g_tzGen);
    if (t_secCache.utcSec != utcSec || t_secCache.tzGen != curGen)
    {
        DInt64 localSec = (DInt64)utcSec + ResolveLocalOffset((DInt64)utcSec);
        dtm ltm = {};
        _SignedSecToTM(localSec, &ltm);
        DUInt32 y = (ltm.tm_year > 0) ? (DUInt32)ltm.tm_year : 0;
        DUInt32 mo = (DUInt32)ltm.tm_mon;
        DUInt32 d = (DUInt32)ltm.tm_mday;
        DUInt32 h = (DUInt32)ltm.tm_hour;
        DUInt32 m = (DUInt32)ltm.tm_min;
        DUInt32 s = (DUInt32)ltm.tm_sec;
        t_secCache.datePrefix[0] = (DChar)('0' + (y / 1000) % 10);
        t_secCache.datePrefix[1] = (DChar)('0' + (y / 100) % 10);
        t_secCache.datePrefix[2] = (DChar)('0' + (y / 10) % 10);
        t_secCache.datePrefix[3] = (DChar)('0' + (y % 10));
        t_secCache.datePrefix[4] = '-';
        t_secCache.datePrefix[5] = (DChar)('0' + (mo / 10) % 10);
        t_secCache.datePrefix[6] = (DChar)('0' + (mo % 10));
        t_secCache.datePrefix[7] = '-';
        t_secCache.datePrefix[8] = (DChar)('0' + (d / 10) % 10);
        t_secCache.datePrefix[9] = (DChar)('0' + (d % 10));
        t_secCache.datePrefix[10] = ' ';
        t_secCache.hmsPrefix[0] = (DChar)('0' + h / 10);
        t_secCache.hmsPrefix[1] = (DChar)('0' + h % 10);
        t_secCache.hmsPrefix[2] = ':';
        t_secCache.hmsPrefix[3] = (DChar)('0' + m / 10);
        t_secCache.hmsPrefix[4] = (DChar)('0' + m % 10);
        t_secCache.hmsPrefix[5] = ':';
        t_secCache.hmsPrefix[6] = (DChar)('0' + s / 10);
        t_secCache.hmsPrefix[7] = (DChar)('0' + s % 10);
        t_secCache.hmsPrefix[8] = '.';
        DStdLib::memcpy(t_secCache.datePrefix + 11, t_secCache.hmsPrefix, 8);
        t_secCache.datePrefix[19] = 0;
        t_secCache.utcSec = utcSec;
        t_secCache.tzGen = DAtomLoad32(&g_tzGen);
    }
#endif
    DStdLib::memcpy(buf, t_secCache.hmsPrefix, 9);
    buf[9] = (DChar)('0' + frac / 100);
    buf[10] = (DChar)('0' + (frac / 10) % 10);
    buf[11] = (DChar)('0' + frac % 10);
    buf[12] = 0;
    return 12;
}

DStringA DTime::GetCurrentDateStr()
{
    dtm tm;
    DTime::GetCurrentLocalDTM(&tm);
    DStringA str;
    str.Format("%04d/%02d/%02d", tm.tm_year, tm.tm_mon, tm.tm_mday);
    return str;
}

DStringA DTime::GetCurrentTimeStr()
{
    dtm tm;
    DTime::GetCurrentLocalDTM(&tm);
    DStringA str;
    str.Format("%02d:%02d:%02d", tm.tm_hour, tm.tm_min, tm.tm_sec);
    return str;
}

DBool DTime::IsRound(DInt32 year)
{
    // Gregorian 闰年判定 (year 为绝对公历年, 如 2024)：能被 4 整除且不被 100
    // 整除, 或能被 400 整除。例: 2000/2400 为闰年, 1900/2100 为平年, 2024 为闰年。
    return ((year % 4 == 0) && (year % 100 != 0)) || (year % 400 == 0);
}

DInt32 DTime::GetYearDay(dtm* tm)
{
    // 返回一年中的第几天: 平年 [1..365], 闰年 [1..366]。1 月 1 日 = 1。
    if (tm == NULL) return 0;
    DInt32 mon = tm->tm_mon;
    if (mon < 1) mon = 1;
    if (mon > 12) mon = 12;
    DInt32 leap = DTime::IsRound(tm->tm_year) ? 1 : 0;
    DInt32 yday = tm->tm_mday;
    for (DInt32 m = 0; m < mon - 1; ++m)
        yday += month_s[leap][m];
    return yday;
}

DInt32 DTime::GetWeekDay(dtm* tm)
{
    // 返回星期, 约定 0=周日, 1=周一, ..., 6=周六 (与 POSIX tm_wday 一致)。
    // Sakamoto 算法, 适用于任意公历日期。
    if (tm == NULL) return 0;
    static const DInt32 wt[] = { 0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4 };
    DInt32 mon = tm->tm_mon;
    if (mon < 1) mon = 1;
    if (mon > 12) mon = 12;
    DInt32 y = tm->tm_year;
    if (mon < 3) y -= 1;
    DInt32 w = (y + y / 4 - y / 100 + y / 400 + wt[mon - 1] + tm->tm_mday) % 7;
    if (w < 0) w += 7;
    return w;
}


DTime::DTime()
{
    m_time = DTime::GetUnixTimeStamp64();
}

DTime::DTime(DUInt64 time)
{
    m_time = time;
}

DTime::DTime(DInt32 nYear, DInt32 nMonth, DInt32 nDay, DInt32 nHour, DInt32 nMin, DInt32 nSec)
{
    DAssert(nYear >= 1970);
    DAssert(nMonth >= 1 && nMonth <= 12);
    DAssert(nDay >= 1 && nDay <= 31);
    DAssert(nHour >= 0 && nHour <= 23);
    DAssert(nMin >= 0 && nMin <= 59);
    DAssert(nSec >= 0 && nSec <= 59);

    dtm tm;
    tm.tm_year = nYear;
    tm.tm_mon = nMonth;
    tm.tm_mday = nDay;
    tm.tm_hour = nHour;
    tm.tm_min = nMin;
    tm.tm_sec = nSec;

    DTime::TM2UnixTS(&tm, &m_time);
}

DTime::DTime(const DTime& timeSrc)
{
    m_time = timeSrc.GetTime();
}

DUInt64 DTime::GetTime() const
{
    return m_time;
}

DVoid DTime::PrintUnixTS()
{
    dtm tm;
    UnixTS2TM(m_time, &tm);
    DTime::PrintTM(&tm);
}

DVoid DTime::PrintFSTS()
{
    dtm tm;
    FSTS2TM(m_time, &tm);
    DTime::PrintTM(&tm);
}

/////////////////////////////////////////////////////////////////////////////
// DTimeSpan

DTimeSpan::DTimeSpan() : m_timeSpan(0) {}

DTimeSpan::DTimeSpan(DInt64 time) : m_timeSpan(time) {}

DTimeSpan::DTimeSpan(DInt32 lDays, DInt32 nHours, DInt32 nMins, DInt32 nSecs)
{
    m_timeSpan = (DInt64)nSecs + 60LL * ((DInt64)nMins + 60LL * ((DInt64)nHours + 24LL * (DInt64)lDays));
}

// 显式声明的拷贝构造与赋值；不能依赖默认实现，因为 header 中已显式声明。
DTimeSpan::DTimeSpan(const DTimeSpan& timeSpanSrc) : m_timeSpan(timeSpanSrc.m_timeSpan) {}

DTimeSpan& DTimeSpan::operator=(const DTimeSpan& timeSpanSrc)
{
    m_timeSpan = timeSpanSrc.m_timeSpan;
    return *this;
}

DInt64 DTimeSpan::GetDays() const
{
    return m_timeSpan / (24 * 3600);
}

DString DTimeSpan::Format(DCWStr pFormat) const
{
    if (pFormat == NULL) return DString();

    const DBool isNeg = (m_timeSpan < 0);
    const DUInt64 absSpan = isNeg ? (0ULL - (DUInt64)m_timeSpan) : (DUInt64)m_timeSpan;
    const DUInt64 udays = absSpan / 86400ULL;
    const DUInt32 uhours = (DUInt32)((absSpan / 3600ULL) % 24ULL);
    const DUInt32 umins = (DUInt32)((absSpan / 60ULL) % 60ULL);
    const DUInt32 usecs = (DUInt32)(absSpan % 60ULL);

    DBool signEmitted = false;
    DString result;
    for (const DWChar* p = pFormat; *p != 0; ++p)
    {
        if (*p == (DWChar)'%')
        {
            ++p;
            if (*p == 0) break;
            switch (*p)
            {
                case (DWChar)'%':
                    result += (DWChar)'%';
                    break;
                case (DWChar)'D':
                {
                    if (isNeg && !signEmitted)
                    {
                        result += (DWChar)'-';
                        signEmitted = true;
                    }
                    DChar decBuf[24];
                    DInt32 decLen = 0;
                    DChar* s = DStdLib::U64ToDecChars(decBuf + sizeof(decBuf), udays, &decLen);
                    for (DInt32 i = 0; i < decLen; ++i)
                        result += (DWChar)s[i];
                    break;
                }
                case (DWChar)'H':
                {
                    if (isNeg && !signEmitted)
                    {
                        result += (DWChar)'-';
                        signEmitted = true;
                    }
                    result += (DWChar)('0' + (uhours / 10) % 10);
                    result += (DWChar)('0' + (uhours % 10));
                    break;
                }
                case (DWChar)'M':
                {
                    if (isNeg && !signEmitted)
                    {
                        result += (DWChar)'-';
                        signEmitted = true;
                    }
                    result += (DWChar)('0' + (umins / 10) % 10);
                    result += (DWChar)('0' + (umins % 10));
                    break;
                }
                case (DWChar)'S':
                {
                    if (isNeg && !signEmitted)
                    {
                        result += (DWChar)'-';
                        signEmitted = true;
                    }
                    result += (DWChar)('0' + (usecs / 10) % 10);
                    result += (DWChar)('0' + (usecs % 10));
                    break;
                }
                default:
                    result += *p;
                    break;
            }
        }
        else
        {
            result += *p;
        }
    }
    return result;
}
