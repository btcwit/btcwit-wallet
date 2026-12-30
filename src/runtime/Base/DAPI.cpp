//
//  DAPI.cpp
//
//  DBaseAPI: 跨平台基础 API 门面 (错误检查开关 / 文件 / 进程 / 随机 / 时间 / 信号 ...). 其余段见 DAPI_*.cpp.
//  (2026-09 从 DAPI.cpp 拆出; 前导头必须第一个 include.)
//
#include "Base/DAPI_Prologue.h"
#include "Base/DAtomic.h"  // HasX86Feature 的探测结果缓存 (台账 §2.23)

const char* modname = "DAPI";
DAtomInt32 g_DAPI_CheckApi;

static DSizeT _AppendCStrBounded(char* dst, DSizeT pos, DSizeT cap, const char* src)
{
    if (src == nullptr || cap == 0 || pos + 1 >= cap) return pos;
    for (DSizeT i = 0; src[i] != '\0' && pos + 1 < cap; ++i)
    {
        dst[pos++] = src[i];
    }
    dst[pos] = '\0';
    return pos;
}

static DSizeT _AppendI32Bounded(char* dst, DSizeT pos, DSizeT cap, DInt32 val)
{
    if (cap == 0 || pos + 1 >= cap) return pos;
    DUInt32 u = (val < 0) ? (0u - (DUInt32)val) : (DUInt32)val;
    if (val < 0 && pos + 1 < cap) dst[pos++] = '-';
    char rev[16];
    DInt32 n = 0;
    do
    {
        rev[n++] = (char)('0' + (u % 10u));
        u /= 10u;
    } while (u != 0u && n < 15);
    while (n > 0 && pos + 1 < cap)
    {
        dst[pos++] = rev[--n];
    }
    dst[pos] = '\0';
    return pos;
}

DVoid _DAPICheckLogFail(const char* funcname)
{
#if defined(BUILD_FOR_WINDOWS)
    const DWORD savedWinErr = ::GetLastError();
    int* pErrno = DWinAPI::errno_ptr();
    const int savedErrno = (pErrno != nullptr) ? *pErrno : 0;
#else
    const int savedErrno = errno;
#endif

    static thread_local bool s_inCheckLog = false;
    if (s_inCheckLog)
    {
#if defined(BUILD_FOR_WINDOWS)
        if (pErrno != nullptr) *pErrno = savedErrno;
        ::SetLastError(savedWinErr);
#else
        errno = savedErrno;
#endif
        return;
    }
    s_inCheckLog = true;

    char errMsg[256];
    errMsg[0] = '\0';
#if defined(BUILD_FOR_WINDOWS)
    wchar_t wmsg[256];
    wmsg[0] = L'\0';
    DWORD wlen = ::FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, savedWinErr,
                                  MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT), wmsg,
                                  (DWORD)(sizeof(wmsg) / sizeof(wmsg[0])), nullptr);
    while (wlen > 0 && (wmsg[wlen - 1] == L'\r' || wmsg[wlen - 1] == L'\n' || wmsg[wlen - 1] == L' '))
    {
        wmsg[--wlen] = L'\0';
    }
    if (wlen > 0)
    {
        int nb = ::WideCharToMultiByte(CP_UTF8, 0, wmsg, (int)wlen, errMsg, (int)sizeof(errMsg) - 1, nullptr, nullptr);
        errMsg[(nb > 0) ? nb : 0] = '\0';
    }
    const DInt32 errCode = (DInt32)savedWinErr;
#else
    const char* s = DBaseAPI::strerror_msg(savedErrno);
    _AppendCStrBounded(errMsg, 0, sizeof(errMsg), s != nullptr ? s : "");
    const DInt32 errCode = (DInt32)savedErrno;
#endif

    char lineBuf[512];
    lineBuf[0] = '\0';
    DSizeT pos = 0;
    pos = _AppendCStrBounded(lineBuf, pos, sizeof(lineBuf), funcname != nullptr ? funcname : "API");
    pos = _AppendCStrBounded(lineBuf, pos, sizeof(lineBuf), " ");
    pos = _AppendI32Bounded(lineBuf, pos, sizeof(lineBuf), errCode);
    pos = _AppendCStrBounded(lineBuf, pos, sizeof(lineBuf), ":");
    pos = _AppendCStrBounded(lineBuf, pos, sizeof(lineBuf), errMsg);

    DLogError(modname, "%s", lineBuf);

    s_inCheckLog = false;
#if defined(BUILD_FOR_WINDOWS)
    if (pErrno != nullptr) *pErrno = savedErrno;
    ::SetLastError(savedWinErr);
#else
    errno = savedErrno;
#endif
}

//////////////////////////////////////////////////////////////////////////////
// DBaseAPI

DVoid DBaseAPI::EnableErrorCheck(DBool bEnable)
{
    DAtomStore32(&g_DAPI_CheckApi, bEnable ? 1 : 0);
}

// 1970-01-01 UTC 起的秒
DUInt64 DBaseAPI::RealtimeSec()
{
#if defined(BUILD_FOR_WINDOWS)
    FILETIME ft = {};
    DWinAPI_GetSystemTimeAsFileTime(&ft);
    DUInt64 ticks = ((DUInt64)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    // 1601-01-01 -> 1970-01-01: 11644473600s = 116444736000000000 / 10^7
    return (ticks - 116444736000000000ULL) / 10000000ULL;
#else
    struct timespec ts = {};
    DUNIX_API_clock_gettime(CLOCK_REALTIME, &ts);
    return (DUInt64)ts.tv_sec;
#endif
}

// 1970-01-01 UTC 起的毫秒（含 sub-秒精度）。日志要 HH:MM:SS.mmm 时调用。
DUInt64 DBaseAPI::RealtimeMs()
{
#if defined(BUILD_FOR_WINDOWS)
    FILETIME ft = {};
    DWinAPI_GetSystemTimeAsFileTime(&ft);
    DUInt64 ticks = ((DUInt64)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    return (ticks - 116444736000000000ULL) / 10000ULL;
#else
    struct timespec ts = {};
    DUNIX_API_clock_gettime(CLOCK_REALTIME, &ts);
    return (DUInt64)ts.tv_sec * 1000ULL + (DUInt64)ts.tv_nsec / 1000000ULL;
#endif
}

// 1970-01-01 UTC 起的纳秒。RealtimeMs 的纳秒版。
//
// 跟 MonotonicNs 是**两个不同的时钟**, 别混着用: 拿这个取秒、拿 MonotonicNs 取
// 亚秒的话, 两者的亚秒相位无关, 拼出来的时间戳会周期性倒退。真发生过, 见
// Net/VPN/DWireGuard.cpp 的 Tai64n。
DUInt64 DBaseAPI::RealtimeNs()
{
#if defined(BUILD_FOR_WINDOWS)
    FILETIME ft = {};
    DWinAPI_GetSystemTimeAsFileTime(&ft);
    DUInt64 ticks = ((DUInt64)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    // FILETIME 是 100ns 单位; Windows 上的实际分辨率通常远粗于此 (默认 ~15.6ms),
    // 所以连续调用**经常返回同一个值** —— 需要严格递增的调用方必须自己加护栏。
    return (ticks - 116444736000000000ULL) * 100ULL;
#else
    struct timespec ts = {};
    DUNIX_API_clock_gettime(CLOCK_REALTIME, &ts);
    return (DUInt64)ts.tv_sec * 1000000000ULL + (DUInt64)ts.tv_nsec;
#endif
}

// 单调纳秒计数。Windows 用 QPC，Unix 用 CLOCK_MONOTONIC。
DUInt64 DBaseAPI::MonotonicNs()
{
#if defined(BUILD_FOR_WINDOWS)
    // QPF 在 Vista+ 直接读取用户态 KUSER_SHARED_DATA (零系统调用), 不做 64 位非原子静态缓存:
    // 既消除 32 位 Win32 下的 64 位撕裂风险, 也让 SetHook_QueryPerformanceFrequency 单测钩子生效。
    LARGE_INTEGER f = {};
    DWinAPI_QueryPerformanceFrequency(&f);
    if (f.QuadPart <= 0) return 0;
    LARGE_INTEGER c = {};
    DWinAPI_QueryPerformanceCounter(&c);
    const DUInt64 qpf = (DUInt64)f.QuadPart;
    DUInt64 secs = (DUInt64)c.QuadPart / qpf;
    DUInt64 rem = (DUInt64)c.QuadPart % qpf;
    return secs * 1000000000ULL + (rem * 1000000000ULL) / qpf;
#else
    struct timespec ts = {};
    DUNIX_API_clock_gettime(CLOCK_MONOTONIC, &ts);
    return (DUInt64)ts.tv_sec * 1000000000ULL + (DUInt64)ts.tv_nsec;
#endif
}

DUInt64 DBaseAPI::MonotonicMs()
{
    return DBaseAPI::MonotonicNs() / 1000000ULL;
}

DVoid DBaseAPI::SleepSec(DUInt32 sec)
{
#if defined(BUILD_FOR_WINDOWS)
    if (sec == 0)
    {
        DWinAPI_Sleep(0);
        return;
    }
    while (sec > 0)
    {
        DUInt32 chunk = (sec > 4294967u) ? 4294967u : sec;
        DWinAPI_Sleep(chunk * 1000u);
        sec -= chunk;
    }
#else
    struct timespec req;
    req.tv_sec = (time_t)sec;
    req.tv_nsec = 0;
    struct timespec rem = {};
    while (DUNIX_API_nanosleep(&req, &rem) < 0 && errno == EINTR)
    {
        req = rem;
    }
#endif
}

DVoid DBaseAPI::SleepMs(DUInt32 ms)
{
#if defined(BUILD_FOR_WINDOWS)
    if (ms == 0xFFFFFFFFu)
    {
        DWinAPI_Sleep(0xFFFFFFFEu);
        DWinAPI_Sleep(1u);
    }
    else
    {
        DWinAPI_Sleep(ms);
    }
#else
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000);
    req.tv_nsec = (long)(ms % 1000) * 1000000L;
    struct timespec rem = {};
    while (DUNIX_API_nanosleep(&req, &rem) < 0 && errno == EINTR)
    {
        req = rem;
    }
#endif
}

DUInt64 DBaseAPI::GetWorkingSetBytes()
{
#if defined(BUILD_FOR_WINDOWS)
    PROCESS_MEMORY_COUNTERS info = {};
    info.cb = sizeof(info);
    if (::GetProcessMemoryInfo(::GetCurrentProcess(), &info, sizeof(info)))
    {
        return (DUInt64)info.WorkingSetSize;
    }
    return 0;
#elif (defined(BUILD_FOR_MAC) && (BUILD_FOR_MAC == 1)) || (defined(BUILD_FOR_IOS) && (BUILD_FOR_IOS == 1))
    // macOS/iOS: 用 task_info(MACH_TASK_BASIC_INFO).resident_size.
    // /proc/self/statm 在 Darwin 不存在, 老路径会 fd<0 永远返 0.
    mach_task_basic_info_data_t info;
    mach_msg_type_number_t cnt = MACH_TASK_BASIC_INFO_COUNT;
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO, (task_info_t)&info, &cnt) == KERN_SUCCESS)
    {
        return (DUInt64)info.resident_size;
    }
    return 0;
#else
    // Linux/Android: /proc/self/statm 第 2 字段是 RSS 页数; 用 sysconf(_SC_PAGESIZE) 兼容 16KB/64KB ARM64 页大小.
    int fd;
    do
    {
        fd = DUNIX_API_open("/proc/self/statm", O_RDONLY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return 0;
    char buf[256] = { 0 };
    ssize_t n;
    do
    {
        n = DUNIX_API_read(fd, buf, sizeof(buf) - 1);
    } while (n < 0 && errno == EINTR);
    DUNIX_API_close(fd);
    if (n <= 0) return 0;

    DUInt64 rssPages = 0;
    DInt32 i = 0;
    while (i < n && buf[i] != ' ')
        i++;  // 跳过 size
    while (i < n && buf[i] == ' ')
        i++;
    while (i < n && buf[i] >= '0' && buf[i] <= '9')
    {
        rssPages = rssPages * 10 + (DUInt64)(buf[i] - '0');
        i++;
    }
    long pg = ::sysconf(_SC_PAGESIZE);
    DUInt64 pageSz = (pg > 0) ? (DUInt64)pg : 4096ULL;
    return rssPages * pageSz;
#endif
}

DUInt32 DBaseAPI::GetCPUCount()
{
#if defined(BUILD_FOR_WINDOWS)
    SYSTEM_INFO si = {};
    ::GetSystemInfo(&si);
    return si.dwNumberOfProcessors > 0 ? (DUInt32)si.dwNumberOfProcessors : 1;
#else
    long n = ::sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? (DUInt32)n : 1;
#endif
}

// <signal.h> — C99 §7.14. signal(sig, handler) 注册 handler 返旧值;
// raise(sig) 给当前线程抛信号. POSIX 直接走 ::signal/::raise (DConfig
// 透传 <signal.h>); Win MSVC CRT 也有 ::signal/::raise 同语义.
// DREAM_NO_CRT 路径: Win32 native SetUnhandledExceptionFilter / RaiseException.
#if defined(BUILD_FOR_WINDOWS) && defined(DREAM_NO_CRT)
// 全局 handler 表 (按 sig 索引, 32 槽覆盖 SIGINT(2)/SIGILL(4)/SIGFPE(8)/SIGSEGV(11)/SIGTERM(15)/SIGBREAK(21)/SIGABRT(22)).
static DBaseAPI::DSignalHandler g_noCrtSigHandlers[32] = { 0 };
static DAtomInt32 g_filterRegistered;
static LONG WINAPI _DreamUnhandledFilter(EXCEPTION_POINTERS* ep)
{
    DInt32 sig = SIGABRT;  // 22 (UCRT / DAPI_Prologue.h 编号)
    if (ep != nullptr && ep->ExceptionRecord != nullptr)
    {
        DWORD code = ep->ExceptionRecord->ExceptionCode;
        if ((code & 0xFFFFFFE0UL) == 0xE0000000UL)
        {
            sig = (DInt32)(code & 0x1FUL);
        }
        else
        {
            switch (code)
            {
                case 0xC0000005UL:  // EXCEPTION_ACCESS_VIOLATION
                    sig = SIGSEGV;
                    break;
                case 0xC000001DUL:  // EXCEPTION_ILLEGAL_INSTRUCTION
                    sig = SIGILL;
                    break;
                case 0xC000008CUL:  // EXCEPTION_ARRAY_BOUNDS_EXCEEDED
                case 0xC000008EUL:  // EXCEPTION_FLT_DIVIDE_BY_ZERO
                case 0xC0000090UL:  // EXCEPTION_FLT_INVALID_OPERATION
                case 0xC0000091UL:  // EXCEPTION_FLT_OVERFLOW
                case 0xC0000094UL:  // EXCEPTION_INT_DIVIDE_BY_ZERO
                case 0xC0000095UL:  // EXCEPTION_INT_OVERFLOW
                    sig = SIGFPE;
                    break;
                default:
                    sig = SIGABRT;
                    break;
            }
        }
    }
    if (sig > 0 && sig < 32)
    {
        DBaseAPI::DSignalHandler h = g_noCrtSigHandlers[sig];
        if (h != nullptr && h != (DBaseAPI::DSignalHandler)(DUIntPtr)1)
        {
            h(sig);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
#endif

DBaseAPI::DSignalHandler DBaseAPI::signal_register(DInt32 sig, DSignalHandler handler)
{
#if defined(BUILD_FOR_WINDOWS) && defined(DREAM_NO_CRT)
    if (sig <= 0 || sig >= 32) return (DSignalHandler)(DIntPtr)-1;  // SIG_ERR
    DSignalHandler prev = g_noCrtSigHandlers[sig];
    g_noCrtSigHandlers[sig] = handler;
    if (DAtomCAS32(&g_filterRegistered, 0, 1))
    {
        ::SetUnhandledExceptionFilter(_DreamUnhandledFilter);
    }
    return prev;
#else
    typedef void (*libc_handler_t)(int);
    libc_handler_t prev = ::signal((int)sig, (libc_handler_t)handler);
    return (DSignalHandler)prev;
#endif
}

DInt32 DBaseAPI::raise_signal(DInt32 sig)
{
#if defined(BUILD_FOR_WINDOWS) && defined(DREAM_NO_CRT)
    if (sig <= 0 || sig >= 32) return -1;
    DSignalHandler h = g_noCrtSigHandlers[sig];
    if (h == (DSignalHandler)(DUIntPtr)1)  // SIG_IGN
    {
        return 0;
    }
    if (h != nullptr)
    {
        h(sig);
        return 0;
    }
    ::RaiseException(0xE0000000u | (DUInt32)sig, 0, 0, nullptr);
    return 0;
#else
    return (DInt32)::raise((int)sig);
#endif
}

// 信号常量 — C99 强制 SIGABRT/SIGFPE/SIGILL/SIGINT/SIGSEGV/SIGTERM, 数值
// 平台依赖但有 6 个标准编号. 通过 const 暴露不向上层透传 <signal.h>.
const DInt32 DBaseAPI::D_SIGABRT = SIGABRT;
const DInt32 DBaseAPI::D_SIGFPE = SIGFPE;
const DInt32 DBaseAPI::D_SIGILL = SIGILL;
const DInt32 DBaseAPI::D_SIGINT = SIGINT;
const DInt32 DBaseAPI::D_SIGSEGV = SIGSEGV;
const DInt32 DBaseAPI::D_SIGTERM = SIGTERM;

// <fenv.h> — round 模式 + 浮点异常. 当前 stub 实现: 默认 round-to-nearest,
// exceptions 一律 0 (Dream 不主动设/查 FPU control register). 真正硬件
// 控制留 future PR (x86 FLDCW / ARM FPCR).
const DInt32 DBaseAPI::D_FE_TONEAREST = 0;
const DInt32 DBaseAPI::D_FE_DOWNWARD = 1;
const DInt32 DBaseAPI::D_FE_UPWARD = 2;
const DInt32 DBaseAPI::D_FE_TOWARDZERO = 3;
const DInt32 DBaseAPI::D_FE_DIVBYZERO = 0x04;
const DInt32 DBaseAPI::D_FE_INEXACT = 0x20;
const DInt32 DBaseAPI::D_FE_INVALID = 0x01;
const DInt32 DBaseAPI::D_FE_OVERFLOW = 0x08;
const DInt32 DBaseAPI::D_FE_UNDERFLOW = 0x10;
const DInt32 DBaseAPI::D_FE_ALL_EXCEPT = 0x3D;

static thread_local DInt32 g_round_mode = 0;  // D_FE_TONEAREST (线程局部状态)

DInt32 DBaseAPI::fegetround_native()
{
    return g_round_mode;
}
DInt32 DBaseAPI::fesetround_native(DInt32 r)
{
    g_round_mode = r;
    return 0;
}  // stub: 不实际改 FPU
DInt32 DBaseAPI::feclearexcept_native(DInt32)
{
    return 0;
}  // stub
DInt32 DBaseAPI::fetestexcept_native(DInt32)
{
    return 0;
}  // stub

#if defined(BUILD_FOR_WINDOWS)
// getenv 在 Windows 上的留存表: 每个不同的 (名, 值) 存一份 UTF-8 拷贝, 从不释放 —— 返回的指针一直有效, 跟 POSIX 的
// getenv 一样不会被下一次调用覆盖。只随 "不同的 (名, 值)" 增长 (通常几十条)。走进程堆而不是 DALLOC: 这是进程级的
// 常驻数据, 不该出现在 DMemAlloc 的泄漏账里。
struct _DEnvEntry
{
    _DEnvEntry* next;
    char* name;
    char* value;
};
static _DEnvEntry* s_envList = nullptr;
static SRWLOCK s_envLock = SRWLOCK_INIT;

static char* _EnvDupUtf8(const WCHAR* w, int wlen)  // wlen 不含 NUL; 返回进程堆上的 UTF-8 串, 失败 nullptr
{
    int n = (wlen > 0) ? ::WideCharToMultiByte(CP_UTF8, 0, w, wlen, nullptr, 0, nullptr, nullptr) : 0;
    if (wlen > 0 && n <= 0) return nullptr;
    char* s = (char*)::HeapAlloc(::GetProcessHeap(), 0, (SIZE_T)n + 1);
    if (s == nullptr) return nullptr;
    if (n > 0) ::WideCharToMultiByte(CP_UTF8, 0, w, wlen, s, n, nullptr, nullptr);
    s[n] = 0;
    return s;
}

static DBool _EnvStrEq(const char* a, const char* b)  // 逐字节比 (lstrcmpA 按区域规则比, 会把 "co-op" 与 "coop" 当相等)
{
    while (*a != 0 && *a == *b)
    {
        a++;
        b++;
    }
    return *a == *b;
}

// 读 wname 的值, 转成进程堆上的 UTF-8 串。没设 / 失败返回 nullptr。
static char* _EnvReadUtf8(const WCHAR* wname)
{
    WCHAR* wval = nullptr;
    DWORD len = 0;
    DBool ok = false;
    for (int attempt = 0; attempt < 4 && !ok; attempt++)  // 两次调用之间值被别的线程改长了就重来
    {
        DWORD need = ::GetEnvironmentVariableW(wname, nullptr, 0);  // 含结尾 NUL; 0 = 没设
        if (need == 0) break;
        if (wval != nullptr) ::HeapFree(::GetProcessHeap(), 0, wval);
        wval = (WCHAR*)::HeapAlloc(::GetProcessHeap(), 0, (SIZE_T)need * sizeof(WCHAR));
        if (wval == nullptr) break;
        wval[0] = 0;
        ::SetLastError(0);
        len = ::GetEnvironmentVariableW(wname, wval, need);                 // 成功时返回不含 NUL 的长度 (< need)
        if (len == 0 && ::GetLastError() == ERROR_ENVVAR_NOT_FOUND) break;  // 两次调用之间被删了
        ok = (len < need);
    }
    char* val = ok ? _EnvDupUtf8(wval, (int)len) : nullptr;
    if (wval != nullptr) ::HeapFree(::GetProcessHeap(), 0, wval);
    return val;
}
#endif

// 环境变量读取. POSIX 直接 ::getenv (来自 <stdlib.h>, Linux/Mac 上 glibc/
// libc++ 透传); Win 走 GetEnvironmentVariableW + UTF-8, 一致返 const char* 接口. 不存在返 nullptr.
const char* DBaseAPI::getenv_native(const char* name)
{
#if defined(BUILD_FOR_WINDOWS)
    // Base review 2026-09-25 D5: 以前是 GetEnvironmentVariableA + 1 KB 线程缓冲 —— 值是系统 ANSI 码页 (中文系统 GBK)
    // 的字节而不是 UTF-8 (中文用户名下 USERPROFILE 拼出的路径打不开: CLI HTTP client 的 netrc、SSLKEYLOGFILE), 超过 1 KB 当成
    // 没设 (PATH 取不到), 同一线程的下一次调用还会覆盖上一次返回的内容。
    if (name == nullptr || name[0] == 0) return nullptr;
    const DWORD savedErr = ::GetLastError();  // POSIX getenv 不动 errno; 这里也不改调用方的 last-error
    WCHAR wname[256];
    int nw =
        ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, name, -1, wname, (int)(sizeof(wname) / sizeof(wname[0])));
    char* val = (nw > 0) ? _EnvReadUtf8(wname) : nullptr;  // nw <= 0: 名字不是合法 UTF-8, 或超过 255 个字符

    const char* result = nullptr;
    if (val != nullptr)
    {
        ::AcquireSRWLockExclusive(&s_envLock);
        for (_DEnvEntry* e = s_envList; e != nullptr; e = e->next)
        {
            if (_EnvStrEq(e->name, name) && _EnvStrEq(e->value, val))
            {
                result = e->value;  // 同名同值: 复用那一份, 新拷贝丢掉
                break;
            }
        }
        if (result == nullptr)
        {
            SIZE_T nameLen = 0;
            while (name[nameLen] != 0)
                nameLen++;
            _DEnvEntry* e = (_DEnvEntry*)::HeapAlloc(::GetProcessHeap(), 0, sizeof(_DEnvEntry));
            char* nm = (e != nullptr) ? (char*)::HeapAlloc(::GetProcessHeap(), 0, nameLen + 1) : nullptr;
            if (nm != nullptr)
            {
                for (SIZE_T i = 0; i <= nameLen; i++)
                    nm[i] = name[i];
                e->name = nm;
                e->value = val;
                e->next = s_envList;
                s_envList = e;
                result = val;
                val = nullptr;  // 归留存表了
            }
            else if (e != nullptr)
            {
                ::HeapFree(::GetProcessHeap(), 0, e);
            }
        }
        ::ReleaseSRWLockExclusive(&s_envLock);
        if (val != nullptr) ::HeapFree(::GetProcessHeap(), 0, val);
    }
    ::SetLastError(savedErr);
    return result;
#else
    return ::getenv(name);
#endif
}

#if (defined(BUILD_FOR_MAC) && (BUILD_FOR_MAC == 1)) || (defined(BUILD_FOR_IOS) && (BUILD_FOR_IOS == 1))
// 当前可执行文件绝对路径. Darwin 用 _NSGetExecutablePath (<mach-o/dyld.h>) —— 取代旧
// OCBridge 的 NSBundle.executablePath, 去掉 Base→OCBridge 依赖。返回路径未必规范化
// (可能含符号链接/相对段), 但对 DPath::GetExePath/GetExeDir 足够。写入 buf, 返字符串
// 长度 (>0); buf 为空 / 太小 (_NSGetExecutablePath 返非 0) 返 0。
DInt32 DBaseAPI::GetExePathDarwin(char* buf, DInt32 bufSize)
{
    if (buf == nullptr || bufSize <= 0) return 0;
    uint32_t sz = (uint32_t)bufSize;
    if (_NSGetExecutablePath(buf, &sz) != 0) return 0;  // buf 太小, sz 已被写为所需大小
    buf[bufSize - 1] = '\0';
    DInt32 len = 0;
    while (len < bufSize && buf[len] != '\0')
        ++len;
    return len;
}
#endif

// DFILE_* flag bits (复制自 DAsyncFile.h, 让 DAPI 不 include 高层 header).
// 位值必须跟 DAsyncFile.h 保持一致.
enum
{
    _DF_RDONLY = 0x01,
    _DF_WRONLY = 0x02,
    _DF_RDWR = 0x04,
    _DF_CREAT = 0x10,
    _DF_TRUNC = 0x20,
    _DF_APPEND = 0x40,
    _DF_EXCL = 0x80,
};

#if defined(BUILD_FOR_WINDOWS)
// 下面所有吃路径的 Win API 统一先过这里: UTF-8 路径 → UTF-16。
//
// **为什么不能直接用 A 版**: Base 全程约定路径是 UTF-8, 而 A 版 Win32 API
// (CreateFileA / GetFileAttributesExA / CreateDirectoryA / ...) 按**系统 ANSI
// 代码页**解释入参 —— 简中机器上是 CP936 (GBK)。把 UTF-8 字节喂进去, 中文名会被
// 当 GBK 解成乱码 → 文件找不到 → **静默返 false, 不报错**。
//
// 这条链路曾经是断的: ListDir 早已改用 FindFirstFileW 并把 cFileName 转回 UTF-8,
// 但它的天然下游 (FileStatByPath / FileOpenRW) 还是 A 版 —— 枚举出来的中文名拿去
// stat 必失败 (DFileMgr 递归、desktop app 按日期排序都踩在这条线上)。
//
// 曾经的兜底是在 exe manifest 里写 <activeCodePage>UTF-8</activeCodePage>, 但那
// 要求每个 App 自己记得加 (全仓只有 desktop app 加过), 且只在 Win10 1903+ 生效。平台
// 差异该由 Base 内部消化, 不该外包给调用方的清单文件 —— 故一律在这里转 W。
//
// 成功返 true 并写 out (以 NUL 结尾); path 为 nullptr / 转换失败 / 长度超 outCap
// 返 false (MultiByteToWideChar 缓冲不足时返 0)。
static DBool _Utf8ToW(const char* path, wchar_t* out, DInt32 outCap)
{
    if (path == nullptr || out == nullptr || outCap <= 0) return false;
    int n = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, out, (int)outCap);
    return n > 0;  // 返回值含结尾 NUL; 0 = 失败 (含 outCap 不够或非法 UTF-8)
}

#ifndef IO_REPARSE_TAG_MOUNT_POINT
#define IO_REPARSE_TAG_MOUNT_POINT (0xA0000003L)
#endif
#ifndef IO_REPARSE_TAG_SYMLINK
#define IO_REPARSE_TAG_SYMLINK (0xA000000CL)
#endif
#ifndef FSCTL_GET_REPARSE_POINT
#define FSCTL_GET_REPARSE_POINT (0x000900A8UL)
#endif
#ifndef IsReparseTagNameSurrogate
#define IsReparseTagNameSurrogate(_tag) (((_tag) & 0x20000000UL) != 0)
#endif

// 判断带 FILE_ATTRIBUTE_REPARSE_POINT 的路径是否确实是名称代理重解析点 (符号链接 / 目录连接点 Junction)。
// OneDrive 云端占位文件 (IO_REPARSE_TAG_CLOUD*)、NTFS 去重文件等虽有 REPARSE_POINT 属性, 但不是链接!
static DBool _WinIsReparseLink(const wchar_t* wpath)
{
    if (wpath == nullptr || wpath[0] == L'\0') return false;
    // FindFirstFileW 不接受非盘根路径的尾部分隔符 —— 拷贝栈/堆缓冲去掉尾 '\\' / '/'。
    int len = ::lstrlenW(wpath);
    _WHeap heapTmp;
    wchar_t stackBuf[512];
    wchar_t* clean = (len + 1 <= 512) ? stackBuf : heapTmp.Alloc((DSizeT)len + 1);
    if (clean != nullptr)
    {
        for (int i = 0; i <= len; ++i)
            clean[i] = wpath[i];
        while (len > 1 && (clean[len - 1] == L'\\' || clean[len - 1] == L'/') && !(len == 3 && clean[1] == L':'))
        {
            clean[--len] = L'\0';
        }
        WIN32_FIND_DATAW ffd;
        HANDLE hFind = ::FindFirstFileW(clean, &ffd);
        if (hFind != INVALID_HANDLE_VALUE)
        {
            ::FindClose(hFind);
            if ((ffd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) return false;
            const DWORD tag = ffd.dwReserved0;
            return tag == IO_REPARSE_TAG_SYMLINK || tag == IO_REPARSE_TAG_MOUNT_POINT || IsReparseTagNameSurrogate(tag);
        }
    }
    // 兜底 (如盘根挂载点或父目录无列举权限): 打开重解析点自身读取 FILE_ATTRIBUTE_TAG_INFO。
    HANDLE h =
        ::CreateFileW(wpath, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                      OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h != INVALID_HANDLE_VALUE)
    {
        FILE_ATTRIBUTE_TAG_INFO ti = {};
        BOOL ok = ::GetFileInformationByHandleEx(h, FileAttributeTagInfo, &ti, sizeof(ti));
        ::CloseHandle(h);
        if (ok)
        {
            const DWORD tag = ti.ReparseTag;
            return tag == IO_REPARSE_TAG_SYMLINK || tag == IO_REPARSE_TAG_MOUNT_POINT || IsReparseTagNameSurrogate(tag);
        }
    }
    return false;
}

#endif

DInt32 DBaseAPI::FileOpenRW(const char* path, DUInt32 dflags)
{
    if (path == nullptr) return -1;
#if defined(BUILD_FOR_WINDOWS)
    DWORD access = 0;
    if ((dflags & _DF_APPEND) && !(dflags & _DF_TRUNC))
    {
        // POSIX O_APPEND 语义 (Base review 2026-09-25 D6): 句柄只要带普通写权限 (GENERIC_WRITE 含 FILE_WRITE_DATA),
        // Windows 就按文件指针写 —— 以前 GENERIC_WRITE | FILE_APPEND_DATA 从偏移 0 覆盖 ("AAAAAAAAAA\n" 追加 "BB" 得
        // "BBAAAAAAAA\n"; DCrashHandler 的崩溃日志每次盖掉开头)。只给 FILE_APPEND_DATA 时每次写都落在文件尾, seek 到
        // 别处再写也一样 (实测), FlushFileBuffers / 取大小照常可用。带 TRUNC 的还得要 GENERIC_WRITE 才能截断, 保持原样。
        access |= FILE_APPEND_DATA;
        if (dflags & (_DF_RDONLY | _DF_RDWR)) access |= GENERIC_READ;
    }
    else
    {
        if (dflags & _DF_RDONLY) access |= GENERIC_READ;
        if (dflags & _DF_WRONLY) access |= GENERIC_WRITE;
        if (dflags & _DF_RDWR) access |= GENERIC_READ | GENERIC_WRITE;
        if (dflags & _DF_APPEND) access |= FILE_APPEND_DATA;
    }
    DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    DWORD disp;
    if ((dflags & _DF_CREAT) && (dflags & _DF_EXCL))
        disp = CREATE_NEW;  // fail if 已存在
    else if ((dflags & _DF_CREAT) && (dflags & _DF_TRUNC))
        disp = CREATE_ALWAYS;
    else if (dflags & _DF_CREAT)
        disp = OPEN_ALWAYS;
    else if (dflags & _DF_TRUNC)
        disp = TRUNCATE_EXISTING;
    else
        disp = OPEN_EXISTING;
    _WPath wpath;
    if (!_Utf8ToWPath(path, wpath)) return -1;
    HANDLE h = ::CreateFileW(wpath.Get(), access, share, nullptr, disp, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return -1;
    // 句柄只有低 32 位有效 (MS 保证), 所以截断不丢信息; 但高位可以是 1 → 存进
    // DInt32 可能是负数。本族的无效判定因此走 D_FD_INVALID 而不是 `fd < 0`,
    // 见 DAPI_Prologue.h 里的长注释。
    return (DInt32)(intptr_t)h;
#else
    int oflags = O_CLOEXEC;
    if (dflags & _DF_RDONLY) oflags |= O_RDONLY;
    if (dflags & _DF_WRONLY) oflags |= O_WRONLY;
    if (dflags & _DF_RDWR) oflags |= O_RDWR;
    if (dflags & _DF_CREAT) oflags |= O_CREAT;
    if (dflags & _DF_TRUNC) oflags |= O_TRUNC;
    if (dflags & _DF_APPEND) oflags |= O_APPEND;
    if (dflags & _DF_EXCL) oflags |= O_EXCL;
    int fd;
    do
    {
        fd = ::open(path, oflags, 0644);
    } while (fd < 0 && errno == EINTR);
    return (DInt32)fd;
#endif
}

DInt32 DBaseAPI::FileOpenReadNoFollow(const char* path, struct DFileStat* outStat)
{
    if (outStat != nullptr)
    {
        outStat->isDir = false;
        outStat->isReg = false;
        outStat->isLink = false;
        outStat->isHidden = false;
        outStat->size = 0;
        outStat->ctimeSec = 0;
        outStat->atimeSec = 0;
        outStat->mtimeSec = 0;
    }
    if (path == nullptr || path[0] == '\0') return -1;
#if defined(BUILD_FOR_WINDOWS)
    _WPath wpath;
    if (!_Utf8ToWPath(path, wpath)) return -1;
    // FILE_FLAG_OPEN_REPARSE_POINT opens the reparse point itself atomically without traversing it,
    // eliminating the lstat-to-open TOCTOU window.
    HANDLE h = ::CreateFileW(wpath.Get(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                             OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return -1;
    if (::GetFileType(h) != FILE_TYPE_DISK)
    {
        ::CloseHandle(h);
        return -1;
    }
    BY_HANDLE_FILE_INFORMATION bhfi;
    if (!::GetFileInformationByHandle(h, &bhfi))
    {
        ::CloseHandle(h);
        return -1;
    }
    DWORD rejectMask = FILE_ATTRIBUTE_DIRECTORY;
#ifdef FILE_ATTRIBUTE_DEVICE
    rejectMask |= FILE_ATTRIBUTE_DEVICE;
#endif
    if ((bhfi.dwFileAttributes & rejectMask) != 0)
    {
        ::CloseHandle(h);
        return -1;
    }
    if ((bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
    {
        FILE_ATTRIBUTE_TAG_INFO ti = {};
        if (!::GetFileInformationByHandleEx(h, FileAttributeTagInfo, &ti, sizeof(ti)))
        {
            ::CloseHandle(h);
            return -1;
        }
        const DWORD tag = ti.ReparseTag;
        if (tag == IO_REPARSE_TAG_SYMLINK || tag == IO_REPARSE_TAG_MOUNT_POINT || IsReparseTagNameSurrogate(tag))
        {
            ::CloseHandle(h);
            return -1;
        }
        // 非名称代理重解析点 (如 WOF 压缩 / OneDrive CloudFiles / NTFS Dedup 普通文件):
        // 基于已打开句柄调用 ReOpenFile 以正常读标志重开 (无路径重查, 零 TOCTOU), 并校验卷号与文件索引一致。
        HANDLE hData = ::ReOpenFile(h, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0);
        if (hData == INVALID_HANDLE_VALUE)
        {
            ::CloseHandle(h);
            return -1;
        }
        BY_HANDLE_FILE_INFORMATION bhfi2;
        if (::GetFileType(hData) != FILE_TYPE_DISK || !::GetFileInformationByHandle(hData, &bhfi2) ||
            (bhfi2.dwFileAttributes & rejectMask) != 0 || bhfi2.dwVolumeSerialNumber != bhfi.dwVolumeSerialNumber ||
            bhfi2.nFileIndexHigh != bhfi.nFileIndexHigh || bhfi2.nFileIndexLow != bhfi.nFileIndexLow)
        {
            ::CloseHandle(hData);
            ::CloseHandle(h);
            return -1;
        }
        ::CloseHandle(h);
        h = hData;
        bhfi = bhfi2;
    }
    if (outStat != nullptr)
    {
        outStat->isDir = false;
        outStat->isReg = true;
        outStat->isLink = false;
        outStat->isHidden = (bhfi.dwFileAttributes & FILE_ATTRIBUTE_HIDDEN) != 0;
        outStat->size = ((DUInt64)bhfi.nFileSizeHigh << 32) | (DUInt64)bhfi.nFileSizeLow;
        DUInt64 wt = ((DUInt64)bhfi.ftLastWriteTime.dwHighDateTime << 32) | bhfi.ftLastWriteTime.dwLowDateTime;
        DUInt64 ct = ((DUInt64)bhfi.ftCreationTime.dwHighDateTime << 32) | bhfi.ftCreationTime.dwLowDateTime;
        DUInt64 at = ((DUInt64)bhfi.ftLastAccessTime.dwHighDateTime << 32) | bhfi.ftLastAccessTime.dwLowDateTime;
        outStat->mtimeSec = (wt >= 116444736000000000ULL) ? (wt - 116444736000000000ULL) / 10000000ULL : 0;
        outStat->ctimeSec = (ct >= 116444736000000000ULL) ? (ct - 116444736000000000ULL) / 10000000ULL : 0;
        outStat->atimeSec = (at >= 116444736000000000ULL) ? (at - 116444736000000000ULL) / 10000000ULL : 0;
    }
    return (DInt32)(intptr_t)h;
#else
    int oflags = O_RDONLY | O_CLOEXEC;
#ifdef O_NOFOLLOW
    oflags |= O_NOFOLLOW;
#endif
#ifdef O_NONBLOCK
    oflags |= O_NONBLOCK;  // Prevents blocking on FIFOs/devices before fstat rejects them.
#endif
    int fd;
    do
    {
        fd = ::open(path, oflags);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return -1;
    struct stat st;
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
    {
        ::close(fd);
        return -1;
    }
    if (outStat != nullptr)
    {
        outStat->isDir = false;
        outStat->isReg = true;
        outStat->isLink = false;
        outStat->isHidden = false;
        outStat->size = (DUInt64)st.st_size;
        outStat->ctimeSec = (DUInt64)st.st_ctime;
        outStat->atimeSec = (DUInt64)st.st_atime;
        outStat->mtimeSec = (DUInt64)st.st_mtime;
    }
    return (DInt32)fd;
#endif
}

// ---------------------------------------------------------------------------
// Confined beneath-rootDir NoFollow file primitives (zero symlink/junction escape)
// ---------------------------------------------------------------------------

struct _DBeneathSegSpan
{
    DInt32 off;
    DInt32 len;
};

static DVoid _ZeroFileStat(struct DFileStat* out)
{
    if (out == nullptr) return;
    out->isDir = false;
    out->isReg = false;
    out->isLink = false;
    out->isHidden = false;
    out->size = 0;
    out->ctimeSec = 0;
    out->atimeSec = 0;
    out->mtimeSec = 0;
}

static DBool _ParseRelPathBeneath(const char* relPath, DBool allowEmpty, _DBeneathSegSpan* segs, DInt32 maxSegs,
                                  DInt32* outCount)
{
    if (outCount != nullptr) *outCount = 0;
    if (relPath == nullptr || segs == nullptr || maxSegs <= 0) return false;
    if (relPath[0] == '\0')
    {
        return allowEmpty;
    }

    DInt32 relLen = 0;
    while (relPath[relLen] != '\0')
    {
        const unsigned char c = (unsigned char)relPath[relLen];
        if (c < 0x20u || c == 0x7Fu || c == '\\' || c == ':') return false;
        relLen++;
        if (relLen > 4096) return false;
    }

    DInt32 segCount = 0;
    DInt32 pos = 0;
    while (pos < relLen)
    {
        while (pos < relLen && relPath[pos] == '/')
            pos++;
        if (pos >= relLen) break;
        const DInt32 start = pos;
        while (pos < relLen && relPath[pos] != '/')
            pos++;
        const DInt32 slen = pos - start;
        if (slen <= 0 || slen > 255) return false;
        if ((slen == 1 && relPath[start] == '.') || (slen == 2 && relPath[start] == '.' && relPath[start + 1] == '.'))
        {
            return false;
        }
        if (segCount >= maxSegs) return false;
        segs[segCount].off = start;
        segs[segCount].len = slen;
        segCount++;
    }
    if (segCount == 0 && !allowEmpty) return false;
    if (outCount != nullptr) *outCount = segCount;
    return true;
}

#if defined(BUILD_FOR_WINDOWS)

struct _DWinUtf8Buf
{
    char fixed[1024];
    char* heap;

    _DWinUtf8Buf() : heap(nullptr)
    {
        fixed[0] = '\0';
    }
    ~_DWinUtf8Buf()
    {
        if (heap != nullptr) ::HeapFree(::GetProcessHeap(), 0, heap);
    }
    char* Alloc(DSizeT n)
    {
        if (n <= sizeof(fixed)) return fixed;
        if (heap != nullptr) ::HeapFree(::GetProcessHeap(), 0, heap);
        heap = (char*)::HeapAlloc(::GetProcessHeap(), 0, n);
        return heap;
    }
    const char* Get() const
    {
        return (heap != nullptr) ? heap : fixed;
    }

    D_DISALLOW_COPY_AND_ASSIGN(_DWinUtf8Buf)
};

static inline char _WinAsciiLower(char c)
{
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

static DBool _WinIsUnsafeSegment(const char* seg, DInt32 len)
{
    if (seg == nullptr || len <= 0 || len > 255) return true;
    const char last = seg[len - 1];
    if (last == ' ' || last == '.') return true;
    for (DInt32 i = 0; i < len; ++i)
    {
        const unsigned char c = (unsigned char)seg[i];
        if (c < 0x20u || c == 0x7Fu || c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' || c == '"' ||
            c == '<' || c == '>' || c == '|')
        {
            return true;
        }
    }
    DInt32 stemLen = len;
    for (DInt32 i = 0; i < len; ++i)
    {
        if (seg[i] == '.')
        {
            stemLen = i;
            break;
        }
    }
    while (stemLen > 0 && (seg[stemLen - 1] == ' ' || seg[stemLen - 1] == '.'))
    {
        stemLen--;
    }
    if (stemLen == 3)
    {
        const char c0 = _WinAsciiLower(seg[0]);
        const char c1 = _WinAsciiLower(seg[1]);
        const char c2 = _WinAsciiLower(seg[2]);
        if ((c0 == 'c' && c1 == 'o' && c2 == 'n') || (c0 == 'p' && c1 == 'r' && c2 == 'n') ||
            (c0 == 'a' && c1 == 'u' && c2 == 'x') || (c0 == 'n' && c1 == 'u' && c2 == 'l'))
        {
            return true;
        }
    }
    else if (stemLen == 4)
    {
        const char c0 = _WinAsciiLower(seg[0]);
        const char c1 = _WinAsciiLower(seg[1]);
        const char c2 = _WinAsciiLower(seg[2]);
        const char c3 = seg[3];
        if (c3 >= '0' && c3 <= '9')
        {
            if ((c0 == 'c' && c1 == 'o' && c2 == 'm') || (c0 == 'l' && c1 == 'p' && c2 == 't')) return true;
        }
    }
    else if (stemLen == 6)
    {
        char lo[7];
        for (DInt32 i = 0; i < 6; ++i)
            lo[i] = _WinAsciiLower(seg[i]);
        lo[6] = '\0';
        if (DStdLib::memcmp(lo, "conin$", 6) == 0 || DStdLib::memcmp(lo, "clock$", 6) == 0) return true;
    }
    else if (stemLen == 7)
    {
        char lo[8];
        for (DInt32 i = 0; i < 7; ++i)
            lo[i] = _WinAsciiLower(seg[i]);
        lo[7] = '\0';
        if (DStdLib::memcmp(lo, "conout$", 7) == 0) return true;
    }
    return false;
}

static DBool _WinGetFinalPathNormalized(HANDLE h, wchar_t* stackBuf, DWORD stackCap, _WHeap& heapBuf,
                                        const wchar_t** outPtr, DWORD* outLen)
{
    if (h == INVALID_HANDLE_VALUE || stackBuf == nullptr || stackCap == 0 || outPtr == nullptr || outLen == nullptr)
    {
        return false;
    }
    const wchar_t* ptr = stackBuf;
    DWORD len = ::GetFinalPathNameByHandleW(h, stackBuf, stackCap, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (len == 0 || len > 32768u) return false;
    if (len >= stackCap)
    {
        wchar_t* hbuf = heapBuf.Alloc((DSizeT)len + 1u);
        if (hbuf == nullptr) return false;
        const DWORD len2 = ::GetFinalPathNameByHandleW(h, hbuf, len + 1u, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (len2 == 0 || len2 > len) return false;
        ptr = hbuf;
        len = len2;
    }
    while (len > 1u && ptr[len - 1u] == L'\\' && !(len == 7u && ptr[5] == L':'))
    {
        len--;
    }
    *outPtr = ptr;
    *outLen = len;
    return len > 0;
}

static DBool _WinPathIsBeneath(const wchar_t* leafFinal, DWORD leafLen, const wchar_t* rootFinal, DWORD rootLen,
                               DBool allowEqual)
{
    if (leafFinal == nullptr || rootFinal == nullptr || leafLen == 0 || rootLen == 0 || leafLen > 32768u ||
        rootLen > 32768u)
    {
        return false;
    }
    if (leafLen < rootLen) return false;
    if (::CompareStringOrdinal(leafFinal, (int)rootLen, rootFinal, (int)rootLen, TRUE) != CSTR_EQUAL) return false;
    if (leafLen == rootLen) return allowEqual;
    return (rootFinal[rootLen - 1u] == L'\\' || leafFinal[rootLen] == L'\\');
}

static DBool _WinQueryHandleNameSurrogate(HANDLE h, DWORD attrs, DBool* outIsSurrogate)
{
    if (outIsSurrogate != nullptr) *outIsSurrogate = false;
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0) return true;
    FILE_ATTRIBUTE_TAG_INFO ti = {};
    if (!::GetFileInformationByHandleEx(h, FileAttributeTagInfo, &ti, sizeof(ti)))
    {
        return false;
    }
    const DWORD tag = ti.ReparseTag;
    if (outIsSurrogate != nullptr)
    {
        *outIsSurrogate =
            (tag == IO_REPARSE_TAG_SYMLINK || tag == IO_REPARSE_TAG_MOUNT_POINT || IsReparseTagNameSurrogate(tag));
    }
    return true;
}

static DBool _WinBuildJoinedPath(const char* rootDir, const char* relPath, const _DBeneathSegSpan* segs,
                                 DInt32 segCount, _DWinUtf8Buf& outBuf)
{
    if (rootDir == nullptr || rootDir[0] == '\0') return false;
    DSizeT rootLen = 0;
    while (rootDir[rootLen] != '\0')
        rootLen++;
    if (segCount <= 0)
    {
        char* dst = outBuf.Alloc(rootLen + 1u);
        if (dst == nullptr) return false;
        for (DSizeT i = 0; i <= rootLen; ++i)
            dst[i] = rootDir[i];
        return true;
    }
    while (rootLen > 1u && (rootDir[rootLen - 1u] == '/' || rootDir[rootLen - 1u] == '\\'))
    {
        rootLen--;
    }
    const DBool rootIsSingleSep = (rootLen == 1u && (rootDir[0] == '/' || rootDir[0] == '\\'));
    DSizeT need = rootLen + 1u;
    for (DInt32 i = 0; i < segCount; ++i)
    {
        need += (DSizeT)segs[i].len + 1u;
    }
    char* dst = outBuf.Alloc(need);
    if (dst == nullptr) return false;
    DSizeT wp = 0;
    for (DSizeT i = 0; i < rootLen; ++i)
        dst[wp++] = rootDir[i];
    for (DInt32 i = 0; i < segCount; ++i)
    {
        if (i > 0 || !rootIsSingleSep) dst[wp++] = '/';
        for (DInt32 k = 0; k < segs[i].len; ++k)
            dst[wp++] = relPath[segs[i].off + k];
    }
    dst[wp] = '\0';
    return true;
}

static DBool _WinResolveRootDir(const char* rootDir, wchar_t* rootStack, DWORD rootStackCap, _WHeap& rootHeap,
                                const wchar_t** outRootFinal, DWORD* outRootLen,
                                BY_HANDLE_FILE_INFORMATION* outRootInfo)
{
    _WPath wRoot;
    if (!_Utf8ToWPath(rootDir, wRoot)) return false;
    HANDLE hRoot =
        ::CreateFileW(wRoot.Get(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                      nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (hRoot == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION bhfi = {};
    const DBool infoOk =
        (::GetFileInformationByHandle(hRoot, &bhfi) != 0) && ((bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0);
    const DBool pathOk =
        infoOk && _WinGetFinalPathNormalized(hRoot, rootStack, rootStackCap, rootHeap, outRootFinal, outRootLen);
    ::CloseHandle(hRoot);
    if (!pathOk) return false;
    if (outRootInfo != nullptr) *outRootInfo = bhfi;
    return true;
}

static DBool _WinVerifyDirsBeneath(const char* rootDir, const char* relPath, const _DBeneathSegSpan* segs,
                                   DInt32 dirCount, const wchar_t* rootFinal, DWORD rootLen)
{
    for (DInt32 i = 0; i < dirCount; ++i)
    {
        _DWinUtf8Buf prefixBuf;
        if (!_WinBuildJoinedPath(rootDir, relPath, segs, i + 1, prefixBuf)) return false;
        _WPath wPrefix;
        if (!_Utf8ToWPath(prefixBuf.Get(), wPrefix)) return false;
        HANDLE hDir =
            ::CreateFileW(wPrefix.Get(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                          nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (hDir == INVALID_HANDLE_VALUE) return false;
        BY_HANDLE_FILE_INFORMATION bhfi = {};
        DBool isSurrogate = false;
        wchar_t curStack[1024];
        _WHeap curHeap;
        const wchar_t* curFinal = nullptr;
        DWORD curLen = 0;
        const DBool ok = (::GetFileType(hDir) == FILE_TYPE_DISK) && (::GetFileInformationByHandle(hDir, &bhfi) != 0) &&
                         ((bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) &&
                         _WinQueryHandleNameSurrogate(hDir, bhfi.dwFileAttributes, &isSurrogate) && !isSurrogate &&
                         _WinGetFinalPathNormalized(hDir, curStack, 1024u, curHeap, &curFinal, &curLen) &&
                         _WinPathIsBeneath(curFinal, curLen, rootFinal, rootLen, false);
        ::CloseHandle(hDir);
        if (!ok) return false;
    }
    return true;
}

static DVoid _WinFillStatFromBhfi(const BY_HANDLE_FILE_INFORMATION& bhfi, DBool isDir, DBool isReg, DBool isLink,
                                  struct DFileStat* out)
{
    if (out == nullptr) return;
    out->isDir = isDir;
    out->isReg = isReg;
    out->isLink = isLink;
    out->isHidden = (bhfi.dwFileAttributes & FILE_ATTRIBUTE_HIDDEN) != 0;
    out->size = isDir ? 0ULL : (((DUInt64)bhfi.nFileSizeHigh << 32) | (DUInt64)bhfi.nFileSizeLow);
    const DUInt64 wt = ((DUInt64)bhfi.ftLastWriteTime.dwHighDateTime << 32) | bhfi.ftLastWriteTime.dwLowDateTime;
    const DUInt64 ct = ((DUInt64)bhfi.ftCreationTime.dwHighDateTime << 32) | bhfi.ftCreationTime.dwLowDateTime;
    const DUInt64 at = ((DUInt64)bhfi.ftLastAccessTime.dwHighDateTime << 32) | bhfi.ftLastAccessTime.dwLowDateTime;
    out->mtimeSec = (wt >= 116444736000000000ULL) ? (wt - 116444736000000000ULL) / 10000000ULL : 0ULL;
    out->ctimeSec = (ct >= 116444736000000000ULL) ? (ct - 116444736000000000ULL) / 10000000ULL : 0ULL;
    out->atimeSec = (at >= 116444736000000000ULL) ? (at - 116444736000000000ULL) / 10000000ULL : 0ULL;
}

#else

static int _PosixWalkDirsBeneath(const char* rootDir, const char* relPath, const _DBeneathSegSpan* segs,
                                 DInt32 dirCount)
{
    int curFd;
    do
    {
        curFd = ::open(rootDir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    } while (curFd < 0 && errno == EINTR);
    if (curFd < 0) return -1;

    char segBuf[512];
    for (DInt32 i = 0; i < dirCount; ++i)
    {
        if (segs[i].len <= 0 || segs[i].len >= (DInt32)sizeof(segBuf))
        {
            ::close(curFd);
            return -1;
        }
        for (DInt32 k = 0; k < segs[i].len; ++k)
            segBuf[k] = relPath[segs[i].off + k];
        segBuf[segs[i].len] = '\0';

        int dirFlags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
#ifdef O_NOFOLLOW
        dirFlags |= O_NOFOLLOW;
#endif
        int nextFd;
        do
        {
            nextFd = ::openat(curFd, segBuf, dirFlags);
        } while (nextFd < 0 && errno == EINTR);
        ::close(curFd);
        if (nextFd < 0) return -1;
        curFd = nextFd;
    }
    return curFd;
}

#endif

DInt32 DBaseAPI::FileOpenReadBeneathNoFollow(const char* rootDir, const char* relPath, struct DFileStat* outStat)
{
    _ZeroFileStat(outStat);
    if (rootDir == nullptr || rootDir[0] == '\0' || relPath == nullptr || relPath[0] == '\0') return -1;

    _DBeneathSegSpan segs[128];
    DInt32 segCount = 0;
    if (!_ParseRelPathBeneath(relPath, false, segs, 128, &segCount) || segCount <= 0) return -1;

#if defined(BUILD_FOR_WINDOWS)
    for (DInt32 i = 0; i < segCount; ++i)
    {
        if (_WinIsUnsafeSegment(relPath + segs[i].off, segs[i].len)) return -1;
    }
    wchar_t rootStack[1024];
    _WHeap rootHeap;
    const wchar_t* rootFinal = nullptr;
    DWORD rootLen = 0;
    if (!_WinResolveRootDir(rootDir, rootStack, 1024u, rootHeap, &rootFinal, &rootLen, nullptr)) return -1;
    if (!_WinVerifyDirsBeneath(rootDir, relPath, segs, segCount - 1, rootFinal, rootLen)) return -1;

    _DWinUtf8Buf leafBuf;
    if (!_WinBuildJoinedPath(rootDir, relPath, segs, segCount, leafBuf)) return -1;

    DInt32 fd = FileOpenReadNoFollow(leafBuf.Get(), outStat);
    if (!FileFdValid(fd)) return -1;

    HANDLE hLeaf = (HANDLE)(uintptr_t)(DUInt32)fd;
    wchar_t leafStack[1024];
    _WHeap leafHeap;
    const wchar_t* leafFinal = nullptr;
    DWORD leafLen = 0;
    const DBool underRoot = _WinGetFinalPathNormalized(hLeaf, leafStack, 1024u, leafHeap, &leafFinal, &leafLen) &&
                            _WinPathIsBeneath(leafFinal, leafLen, rootFinal, rootLen, false);
    if (!underRoot)
    {
        FileCloseFd(fd);
        _ZeroFileStat(outStat);
        return -1;
    }
    return fd;
#else
    int parentFd = _PosixWalkDirsBeneath(rootDir, relPath, segs, segCount - 1);
    if (parentFd < 0) return -1;

    char segBuf[512];
    const _DBeneathSegSpan& leaf = segs[segCount - 1];
    if (leaf.len <= 0 || leaf.len >= (DInt32)sizeof(segBuf))
    {
        ::close(parentFd);
        return -1;
    }
    for (DInt32 k = 0; k < leaf.len; ++k)
        segBuf[k] = relPath[leaf.off + k];
    segBuf[leaf.len] = '\0';

    int leafFlags = O_RDONLY | O_CLOEXEC;
#ifdef O_NOFOLLOW
    leafFlags |= O_NOFOLLOW;
#endif
#ifdef O_NONBLOCK
    leafFlags |= O_NONBLOCK;
#endif
    int leafFd;
    do
    {
        leafFd = ::openat(parentFd, segBuf, leafFlags);
    } while (leafFd < 0 && errno == EINTR);
    ::close(parentFd);
    if (leafFd < 0) return -1;

    struct stat st;
    if (::fstat(leafFd, &st) != 0 || !S_ISREG(st.st_mode))
    {
        ::close(leafFd);
        return -1;
    }
    if (outStat != nullptr)
    {
        outStat->isDir = false;
        outStat->isReg = true;
        outStat->isLink = false;
        outStat->isHidden = false;
        outStat->size = (DUInt64)st.st_size;
        outStat->ctimeSec = (DUInt64)st.st_ctime;
        outStat->atimeSec = (DUInt64)st.st_atime;
        outStat->mtimeSec = (DUInt64)st.st_mtime;
    }
    return (DInt32)leafFd;
#endif
}

DBool DBaseAPI::FileStatBeneathNoFollow(const char* rootDir, const char* relPath, struct DFileStat* out)
{
    _ZeroFileStat(out);
    if (rootDir == nullptr || rootDir[0] == '\0' || relPath == nullptr || out == nullptr) return false;

    _DBeneathSegSpan segs[128];
    DInt32 segCount = 0;
    if (!_ParseRelPathBeneath(relPath, true, segs, 128, &segCount)) return false;

#if defined(BUILD_FOR_WINDOWS)
    for (DInt32 i = 0; i < segCount; ++i)
    {
        if (_WinIsUnsafeSegment(relPath + segs[i].off, segs[i].len)) return false;
    }
    wchar_t rootStack[1024];
    _WHeap rootHeap;
    const wchar_t* rootFinal = nullptr;
    DWORD rootLen = 0;
    BY_HANDLE_FILE_INFORMATION rootBhfi = {};
    if (!_WinResolveRootDir(rootDir, rootStack, 1024u, rootHeap, &rootFinal, &rootLen, &rootBhfi)) return false;
    if (segCount == 0)
    {
        _WinFillStatFromBhfi(rootBhfi, true, false, false, out);
        return true;
    }
    if (!_WinVerifyDirsBeneath(rootDir, relPath, segs, segCount - 1, rootFinal, rootLen)) return false;

    _DWinUtf8Buf leafBuf;
    if (!_WinBuildJoinedPath(rootDir, relPath, segs, segCount, leafBuf)) return false;
    _WPath wLeaf;
    if (!_Utf8ToWPath(leafBuf.Get(), wLeaf)) return false;
    HANDLE hLeaf =
        ::CreateFileW(wLeaf.Get(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                      nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (hLeaf == INVALID_HANDLE_VALUE) return false;

    BY_HANDLE_FILE_INFORMATION bhfi = {};
    if (::GetFileType(hLeaf) != FILE_TYPE_DISK || !::GetFileInformationByHandle(hLeaf, &bhfi))
    {
        ::CloseHandle(hLeaf);
        return false;
    }
#ifdef FILE_ATTRIBUTE_DEVICE
    if ((bhfi.dwFileAttributes & FILE_ATTRIBUTE_DEVICE) != 0)
    {
        ::CloseHandle(hLeaf);
        return false;
    }
#endif
    DBool isSurrogate = false;
    if (!_WinQueryHandleNameSurrogate(hLeaf, bhfi.dwFileAttributes, &isSurrogate))
    {
        ::CloseHandle(hLeaf);
        return false;
    }
    if (isSurrogate)
    {
        ::CloseHandle(hLeaf);
        out->isLink = true;
        return false;
    }
    wchar_t leafStack[1024];
    _WHeap leafHeap;
    const wchar_t* leafFinal = nullptr;
    DWORD leafLen = 0;
    const DBool underRoot = _WinGetFinalPathNormalized(hLeaf, leafStack, 1024u, leafHeap, &leafFinal, &leafLen) &&
                            _WinPathIsBeneath(leafFinal, leafLen, rootFinal, rootLen, false);
    ::CloseHandle(hLeaf);
    if (!underRoot) return false;

    const DBool isDir = (bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    _WinFillStatFromBhfi(bhfi, isDir, !isDir, false, out);
    return true;
#else
    if (segCount == 0)
    {
        int rootFd = _PosixWalkDirsBeneath(rootDir, relPath, segs, 0);
        if (rootFd < 0) return false;
        struct stat st;
        const int rc = ::fstat(rootFd, &st);
        ::close(rootFd);
        if (rc != 0 || !S_ISDIR(st.st_mode)) return false;
        out->isDir = true;
        out->isReg = false;
        out->isLink = false;
        out->isHidden = false;
        out->size = 0ULL;
        out->ctimeSec = (DUInt64)st.st_ctime;
        out->atimeSec = (DUInt64)st.st_atime;
        out->mtimeSec = (DUInt64)st.st_mtime;
        return true;
    }

    int parentFd = _PosixWalkDirsBeneath(rootDir, relPath, segs, segCount - 1);
    if (parentFd < 0) return false;

    char leafName[512];
    const _DBeneathSegSpan& leaf = segs[segCount - 1];
    if (leaf.len <= 0 || leaf.len >= (DInt32)sizeof(leafName))
    {
        ::close(parentFd);
        return false;
    }
    for (DInt32 k = 0; k < leaf.len; ++k)
        leafName[k] = relPath[leaf.off + k];
    leafName[leaf.len] = '\0';

    struct stat st;
    const int rc = ::fstatat(parentFd, leafName, &st, AT_SYMLINK_NOFOLLOW);
    ::close(parentFd);
    if (rc != 0) return false;
    if (S_ISLNK(st.st_mode))
    {
        out->isLink = true;
        return false;
    }
    if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) return false;
    out->isDir = S_ISDIR(st.st_mode);
    out->isReg = S_ISREG(st.st_mode);
    out->isLink = false;
    out->isHidden = false;
    out->size = out->isDir ? 0ULL : (DUInt64)st.st_size;
    out->ctimeSec = (DUInt64)st.st_ctime;
    out->atimeSec = (DUInt64)st.st_atime;
    out->mtimeSec = (DUInt64)st.st_mtime;
    return true;
#endif
}

DInt32 DBaseAPI::FileOpenWriteBeneathNoFollow(const char* rootDir, const char* relPath, DBool createIfMissing,
                                              DBool truncate)
{
    if (rootDir == nullptr || rootDir[0] == '\0' || relPath == nullptr || relPath[0] == '\0') return -1;

    _DBeneathSegSpan segs[128];
    DInt32 segCount = 0;
    if (!_ParseRelPathBeneath(relPath, false, segs, 128, &segCount) || segCount <= 0) return -1;

#if defined(BUILD_FOR_WINDOWS)
    for (DInt32 i = 0; i < segCount; ++i)
    {
        if (_WinIsUnsafeSegment(relPath + segs[i].off, segs[i].len)) return -1;
    }
    wchar_t rootStack[1024];
    _WHeap rootHeap;
    const wchar_t* rootFinal = nullptr;
    DWORD rootLen = 0;
    if (!_WinResolveRootDir(rootDir, rootStack, 1024u, rootHeap, &rootFinal, &rootLen, nullptr)) return -1;
    if (!_WinVerifyDirsBeneath(rootDir, relPath, segs, segCount - 1, rootFinal, rootLen)) return -1;

    _DWinUtf8Buf leafBuf;
    if (!_WinBuildJoinedPath(rootDir, relPath, segs, segCount, leafBuf)) return -1;
    _WPath wLeaf;
    if (!_Utf8ToWPath(leafBuf.Get(), wLeaf)) return -1;

    // Never pass CREATE_ALWAYS or TRUNCATE_EXISTING before verifying non-surrogate + containment!
    HANDLE h = ::CreateFileW(wLeaf.Get(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                             createIfMissing ? OPEN_ALWAYS : OPEN_EXISTING,
                             FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return -1;

    BY_HANDLE_FILE_INFORMATION bhfi = {};
    DWORD rejectMask = FILE_ATTRIBUTE_DIRECTORY;
#ifdef FILE_ATTRIBUTE_DEVICE
    rejectMask |= FILE_ATTRIBUTE_DEVICE;
#endif
    if (::GetFileType(h) != FILE_TYPE_DISK || !::GetFileInformationByHandle(h, &bhfi) ||
        (bhfi.dwFileAttributes & rejectMask) != 0)
    {
        ::CloseHandle(h);
        return -1;
    }

    DBool isSurrogate = false;
    if (!_WinQueryHandleNameSurrogate(h, bhfi.dwFileAttributes, &isSurrogate) || isSurrogate)
    {
        ::CloseHandle(h);
        return -1;
    }

    wchar_t leafStack[1024];
    _WHeap leafHeap;
    const wchar_t* leafFinal = nullptr;
    DWORD leafLen = 0;
    if (!_WinGetFinalPathNormalized(h, leafStack, 1024u, leafHeap, &leafFinal, &leafLen) ||
        !_WinPathIsBeneath(leafFinal, leafLen, rootFinal, rootLen, false))
    {
        ::CloseHandle(h);
        return -1;
    }

    if ((bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
    {
        // Non-surrogate reparse point (e.g. WOF/OneDrive regular file): reopen via handle without path lookup.
        HANDLE hData = ::ReOpenFile(h, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, 0);
        if (hData == INVALID_HANDLE_VALUE)
        {
            ::CloseHandle(h);
            return -1;
        }
        BY_HANDLE_FILE_INFORMATION bhfi2 = {};
        if (::GetFileType(hData) != FILE_TYPE_DISK || !::GetFileInformationByHandle(hData, &bhfi2) ||
            (bhfi2.dwFileAttributes & rejectMask) != 0 || bhfi2.dwVolumeSerialNumber != bhfi.dwVolumeSerialNumber ||
            bhfi2.nFileIndexHigh != bhfi.nFileIndexHigh || bhfi2.nFileIndexLow != bhfi.nFileIndexLow)
        {
            ::CloseHandle(hData);
            ::CloseHandle(h);
            return -1;
        }
        ::CloseHandle(h);
        h = hData;
    }

    if (truncate)
    {
        LARGE_INTEGER zero;
        zero.QuadPart = 0;
        if (!::SetFilePointerEx(h, zero, nullptr, FILE_BEGIN) || !::SetEndOfFile(h))
        {
            ::CloseHandle(h);
            return -1;
        }
    }
    return (DInt32)(intptr_t)h;
#else
    int parentFd = _PosixWalkDirsBeneath(rootDir, relPath, segs, segCount - 1);
    if (parentFd < 0) return -1;

    char leafName[512];
    const _DBeneathSegSpan& leaf = segs[segCount - 1];
    if (leaf.len <= 0 || leaf.len >= (DInt32)sizeof(leafName))
    {
        ::close(parentFd);
        return -1;
    }
    for (DInt32 k = 0; k < leaf.len; ++k)
        leafName[k] = relPath[leaf.off + k];
    leafName[leaf.len] = '\0';

    int oflags = O_RDWR | O_CLOEXEC;
#ifdef O_NOFOLLOW
    oflags |= O_NOFOLLOW;
#endif
#ifdef O_NONBLOCK
    oflags |= O_NONBLOCK;
#endif
    if (createIfMissing) oflags |= O_CREAT;
    // Never pass O_TRUNC before fstat verifies S_ISREG!
    int leafFd;
    do
    {
        leafFd = ::openat(parentFd, leafName, oflags, 0644);
    } while (leafFd < 0 && errno == EINTR);
    ::close(parentFd);
    if (leafFd < 0) return -1;

    struct stat st;
    if (::fstat(leafFd, &st) != 0 || !S_ISREG(st.st_mode))
    {
        ::close(leafFd);
        return -1;
    }
    if (truncate)
    {
        int trc;
        do
        {
            trc = ::ftruncate(leafFd, 0);
        } while (trc < 0 && errno == EINTR);
        if (trc != 0)
        {
            ::close(leafFd);
            return -1;
        }
    }
    return (DInt32)leafFd;
#endif
}

DBool DBaseAPI::MkdirBeneathNoFollow(const char* rootDir, const char* relPath)
{
    if (rootDir == nullptr || rootDir[0] == '\0' || relPath == nullptr || relPath[0] == '\0') return false;

    _DBeneathSegSpan segs[128];
    DInt32 segCount = 0;
    if (!_ParseRelPathBeneath(relPath, false, segs, 128, &segCount) || segCount <= 0) return false;

#if defined(BUILD_FOR_WINDOWS)
    for (DInt32 i = 0; i < segCount; ++i)
    {
        if (_WinIsUnsafeSegment(relPath + segs[i].off, segs[i].len)) return false;
    }
    wchar_t rootStack[1024];
    _WHeap rootHeap;
    const wchar_t* rootFinal = nullptr;
    DWORD rootLen = 0;
    if (!_WinResolveRootDir(rootDir, rootStack, 1024u, rootHeap, &rootFinal, &rootLen, nullptr)) return false;
    if (!_WinVerifyDirsBeneath(rootDir, relPath, segs, segCount - 1, rootFinal, rootLen)) return false;

    _DWinUtf8Buf leafBuf;
    if (!_WinBuildJoinedPath(rootDir, relPath, segs, segCount, leafBuf)) return false;
    _WPath wLeaf;
    if (!_Utf8ToWPath(leafBuf.Get(), wLeaf)) return false;
    if (!::CreateDirectoryW(wLeaf.Get(), nullptr)) return false;

    HANDLE hDir =
        ::CreateFileW(wLeaf.Get(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                      nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (hDir == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION bhfi = {};
    DBool isSurrogate = false;
    wchar_t dirStack[1024];
    _WHeap dirHeap;
    const wchar_t* dirFinal = nullptr;
    DWORD dirLen = 0;
    const DBool ok = (::GetFileInformationByHandle(hDir, &bhfi) != 0) &&
                     ((bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) &&
                     _WinQueryHandleNameSurrogate(hDir, bhfi.dwFileAttributes, &isSurrogate) && !isSurrogate &&
                     _WinGetFinalPathNormalized(hDir, dirStack, 1024u, dirHeap, &dirFinal, &dirLen) &&
                     _WinPathIsBeneath(dirFinal, dirLen, rootFinal, rootLen, false);
    ::CloseHandle(hDir);
    return ok;
#else
    int parentFd = _PosixWalkDirsBeneath(rootDir, relPath, segs, segCount - 1);
    if (parentFd < 0) return false;

    char leafName[512];
    const _DBeneathSegSpan& leaf = segs[segCount - 1];
    if (leaf.len <= 0 || leaf.len >= (DInt32)sizeof(leafName))
    {
        ::close(parentFd);
        return false;
    }
    for (DInt32 k = 0; k < leaf.len; ++k)
        leafName[k] = relPath[leaf.off + k];
    leafName[leaf.len] = '\0';

    const int rc = ::mkdirat(parentFd, leafName, 0755);
    ::close(parentFd);
    return rc == 0;
#endif
}

DBool DBaseAPI::UnlinkBeneathNoFollow(const char* rootDir, const char* relPath, DBool isDir)
{
    if (rootDir == nullptr || rootDir[0] == '\0' || relPath == nullptr || relPath[0] == '\0') return false;

    _DBeneathSegSpan segs[128];
    DInt32 segCount = 0;
    if (!_ParseRelPathBeneath(relPath, false, segs, 128, &segCount) || segCount <= 0) return false;

#if defined(BUILD_FOR_WINDOWS)
    for (DInt32 i = 0; i < segCount; ++i)
    {
        if (_WinIsUnsafeSegment(relPath + segs[i].off, segs[i].len)) return false;
    }
    wchar_t rootStack[1024];
    _WHeap rootHeap;
    const wchar_t* rootFinal = nullptr;
    DWORD rootLen = 0;
    if (!_WinResolveRootDir(rootDir, rootStack, 1024u, rootHeap, &rootFinal, &rootLen, nullptr)) return false;
    if (!_WinVerifyDirsBeneath(rootDir, relPath, segs, segCount - 1, rootFinal, rootLen)) return false;

    _DWinUtf8Buf leafBuf;
    if (!_WinBuildJoinedPath(rootDir, relPath, segs, segCount, leafBuf)) return false;
    _WPath wLeaf;
    if (!_Utf8ToWPath(leafBuf.Get(), wLeaf)) return false;

    HANDLE hLeaf = ::CreateFileW(wLeaf.Get(), DELETE | FILE_READ_ATTRIBUTES,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                 FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (hLeaf == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION bhfi = {};
    DBool isSurrogate = false;
    wchar_t leafStack[1024];
    _WHeap leafHeap;
    const wchar_t* leafFinal = nullptr;
    DWORD leafLen = 0;
    const DBool infoOk = (::GetFileType(hLeaf) == FILE_TYPE_DISK) && (::GetFileInformationByHandle(hLeaf, &bhfi) != 0);
    const DBool actualIsDir = infoOk && ((bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0);
    const DBool ok = infoOk && (actualIsDir == isDir) &&
                     _WinQueryHandleNameSurrogate(hLeaf, bhfi.dwFileAttributes, &isSurrogate) && !isSurrogate &&
                     _WinGetFinalPathNormalized(hLeaf, leafStack, 1024u, leafHeap, &leafFinal, &leafLen) &&
                     _WinPathIsBeneath(leafFinal, leafLen, rootFinal, rootLen, false);
    DBool deleted = false;
    if (ok)
    {
        FILE_DISPOSITION_INFO disp = { TRUE };
        deleted = (::SetFileInformationByHandle(hLeaf, FileDispositionInfo, &disp, sizeof(disp)) != 0);
    }
    ::CloseHandle(hLeaf);
    return deleted;
#else
    int parentFd = _PosixWalkDirsBeneath(rootDir, relPath, segs, segCount - 1);
    if (parentFd < 0) return false;

    char leafName[512];
    const _DBeneathSegSpan& leaf = segs[segCount - 1];
    if (leaf.len <= 0 || leaf.len >= (DInt32)sizeof(leafName))
    {
        ::close(parentFd);
        return false;
    }
    for (DInt32 k = 0; k < leaf.len; ++k)
        leafName[k] = relPath[leaf.off + k];
    leafName[leaf.len] = '\0';

    struct stat st;
    if (::fstatat(parentFd, leafName, &st, AT_SYMLINK_NOFOLLOW) != 0 || S_ISLNK(st.st_mode))
    {
        ::close(parentFd);
        return false;
    }
    if (isDir ? !S_ISDIR(st.st_mode) : !S_ISREG(st.st_mode))
    {
        ::close(parentFd);
        return false;
    }

    const int rc = ::unlinkat(parentFd, leafName, isDir ? AT_REMOVEDIR : 0);
    ::close(parentFd);
    return rc == 0;
#endif
}

DInt32 DBaseAPI::ListDirBeneathNoFollow(const char* rootDir, const char* relPath,
                                        DVoid (*cb)(const char* name, DBool isDir, DVoid* ud), DVoid* ud)
{
    if (rootDir == nullptr || rootDir[0] == '\0' || relPath == nullptr || cb == nullptr) return -1;

    _DBeneathSegSpan segs[128];
    DInt32 segCount = 0;
    if (!_ParseRelPathBeneath(relPath, true, segs, 128, &segCount)) return -1;

#if defined(BUILD_FOR_WINDOWS)
    for (DInt32 i = 0; i < segCount; ++i)
    {
        if (_WinIsUnsafeSegment(relPath + segs[i].off, segs[i].len)) return -1;
    }
    wchar_t rootStack[1024];
    _WHeap rootHeap;
    const wchar_t* rootFinal = nullptr;
    DWORD rootLen = 0;
    if (!_WinResolveRootDir(rootDir, rootStack, 1024u, rootHeap, &rootFinal, &rootLen, nullptr)) return -1;
    if (segCount > 0 && !_WinVerifyDirsBeneath(rootDir, relPath, segs, segCount, rootFinal, rootLen)) return -1;

    _DWinUtf8Buf dirBuf;
    if (!_WinBuildJoinedPath(rootDir, relPath, segs, segCount, dirBuf)) return -1;
    _WPath wpat;
    if (!_Utf8ToWPath(dirBuf.Get(), wpat)) return -1;
    wchar_t* wb = wpat.Buf();
    DSizeT we = 0;
    while (wb[we] != 0)
        we++;
    if (we > 0 && wb[we - 1] != L'\\' && wb[we - 1] != L'/')
    {
        wb[we++] = L'\\';
    }
    wb[we++] = L'*';
    wb[we] = 0;

    WIN32_FIND_DATAW ffd;
    HANDLE h = ::FindFirstFileW(wpat.Get(), &ffd);
    if (h == INVALID_HANDLE_VALUE)
    {
        return (::GetLastError() == ERROR_FILE_NOT_FOUND) ? 0 : -1;
    }
    DInt32 count = 0;
    do
    {
        const wchar_t* wnm = ffd.cFileName;
        if (wnm[0] == L'.' && wnm[1] == 0) continue;
        if (wnm[0] == L'.' && wnm[1] == L'.' && wnm[2] == 0) continue;
        if ((ffd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        {
            const DWORD tag = ffd.dwReserved0;
            if (tag == IO_REPARSE_TAG_SYMLINK || tag == IO_REPARSE_TAG_MOUNT_POINT || IsReparseTagNameSurrogate(tag))
            {
                continue;
            }
        }
#ifdef FILE_ATTRIBUTE_DEVICE
        if ((ffd.dwFileAttributes & FILE_ATTRIBUTE_DEVICE) != 0) continue;
#endif
        char nm[1024];
        const int nl = ::WideCharToMultiByte(CP_UTF8, 0, wnm, -1, nm, (int)sizeof(nm), nullptr, nullptr);
        if (nl <= 0) continue;
        const DBool isDir = (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        cb(nm, isDir, ud);
        count++;
    } while (::FindNextFileW(h, &ffd));
    ::FindClose(h);
    return count;
#else
    int dirFd = _PosixWalkDirsBeneath(rootDir, relPath, segs, segCount);
    if (dirFd < 0) return -1;
    DIR* d = ::fdopendir(dirFd);
    if (d == nullptr)
    {
        ::close(dirFd);
        return -1;
    }
    DInt32 count = 0;
    struct dirent* ent;
    while ((ent = ::readdir(d)) != nullptr)
    {
        const char* nm = ent->d_name;
        if (nm[0] == '.' && nm[1] == '\0') continue;
        if (nm[0] == '.' && nm[1] == '.' && nm[2] == '\0') continue;
        struct stat st;
        if (::fstatat(::dirfd(d), nm, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
        if (S_ISLNK(st.st_mode)) continue;
        if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) continue;
        cb(nm, S_ISDIR(st.st_mode), ud);
        count++;
    }
    ::closedir(d);
    return count;
#endif
}

DBool DBaseAPI::FileFdValid(DInt32 fd)
{
    return !D_FD_INVALID(fd);
}

DVoid DBaseAPI::FileCloseFd(DInt32 fd)
{
    if (D_FD_INVALID(fd)) return;
#if defined(BUILD_FOR_WINDOWS)
    ::CloseHandle((HANDLE)(uintptr_t)(DUInt32)fd);
#else
    ::close((int)fd);
#endif
}

DBool DBaseAPI::FileSync(DInt32 fd)
{
    if (D_FD_INVALID(fd)) return false;
#if defined(BUILD_FOR_WINDOWS)
    return ::FlushFileBuffers((HANDLE)(uintptr_t)(DUInt32)fd) != 0;
#else
    int rc;
    do
    {
        rc = ::fsync((int)fd);
    } while (rc < 0 && errno == EINTR);
    return rc == 0;
#endif
}

DInt64 DBaseAPI::FileSizeFd(DInt32 fd)
{
    if (D_FD_INVALID(fd)) return -1;
#if defined(BUILD_FOR_WINDOWS)
    LARGE_INTEGER li;
    if (!::GetFileSizeEx((HANDLE)(uintptr_t)(DUInt32)fd, &li)) return -1;
    return (DInt64)li.QuadPart;
#else
    // fstat (优化): 1 次 syscall 拿 size 且不动文件指针 — 旧版 lseek(END)
    // 把读写位置甩到文件尾 (调用方全用 pread/pwrite 才没踩到).
    struct stat st;
    if (::fstat((int)fd, &st) != 0) return -1;
    return (DInt64)st.st_size;
#endif
}

DBool DBaseAPI::FileStatByPath(const char* path, struct DFileStat* out)
{
    if (path == nullptr || out == nullptr) return false;
    out->isDir = false;
    out->isReg = false;
    out->isLink = false;
    out->isHidden = false;
    out->size = 0;
    out->ctimeSec = 0;
    out->atimeSec = 0;
    out->mtimeSec = 0;
#if defined(BUILD_FOR_WINDOWS)
    _WPath wpath;
    if (!_Utf8ToWPath(path, wpath)) return false;
    WIN32_FILE_ATTRIBUTE_DATA fd;
    if (!::GetFileAttributesExW(wpath.Get(), GetFileExInfoStandard, &fd)) return false;

    DWORD attr = fd.dwFileAttributes;
    DUInt64 size = ((DUInt64)fd.nFileSizeHigh << 32) | (DUInt64)fd.nFileSizeLow;
    FILETIME ftWrite = fd.ftLastWriteTime;
    FILETIME ftCreate = fd.ftCreationTime;
    FILETIME ftAccess = fd.ftLastAccessTime;

    // 符号链接 / Junction 必须跟随目标 (对齐 POSIX stat 语义: 拿目标真实 size/isDir/时间戳, 悬空链接返 false)。
    if ((attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0 && _WinIsReparseLink(wpath.Get()))
    {
        HANDLE hTarget =
            ::CreateFileW(wpath.Get(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                          nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (hTarget == INVALID_HANDLE_VALUE)
        {
            const DWORD err = ::GetLastError();
            if (err == ERROR_ACCESS_DENIED || err == ERROR_SHARING_VIOLATION)
            {
                hTarget = ::CreateFileW(wpath.Get(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
            }
        }
        if (hTarget == INVALID_HANDLE_VALUE) return false;
        BY_HANDLE_FILE_INFORMATION bhfi;
        BOOL gotInfo = ::GetFileInformationByHandle(hTarget, &bhfi);
        ::CloseHandle(hTarget);
        if (!gotInfo) return false;
        attr = bhfi.dwFileAttributes;
        size = ((DUInt64)bhfi.nFileSizeHigh << 32) | (DUInt64)bhfi.nFileSizeLow;
        ftWrite = bhfi.ftLastWriteTime;
        ftCreate = bhfi.ftCreationTime;
        ftAccess = bhfi.ftLastAccessTime;
    }

    out->isDir = (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
    out->isReg = !out->isDir;
    out->isLink = false;
    out->isHidden = (attr & FILE_ATTRIBUTE_HIDDEN) != 0;
    out->size = size;
    DUInt64 wt = ((DUInt64)ftWrite.dwHighDateTime << 32) | ftWrite.dwLowDateTime;
    DUInt64 ct = ((DUInt64)ftCreate.dwHighDateTime << 32) | ftCreate.dwLowDateTime;
    DUInt64 at = ((DUInt64)ftAccess.dwHighDateTime << 32) | ftAccess.dwLowDateTime;
    out->mtimeSec = (wt >= 116444736000000000ULL) ? (wt - 116444736000000000ULL) / 10000000ULL : 0;
    out->ctimeSec = (ct >= 116444736000000000ULL) ? (ct - 116444736000000000ULL) / 10000000ULL : 0;
    out->atimeSec = (at >= 116444736000000000ULL) ? (at - 116444736000000000ULL) / 10000000ULL : 0;
    return true;
#else
    struct stat st;
    if (::stat(path, &st) != 0) return false;
    out->isDir = S_ISDIR(st.st_mode);
    out->isReg = S_ISREG(st.st_mode);
    out->isHidden = false;  // POSIX 没"hidden" 属性; 文件名 '.' 开头由 caller 判
    out->size = (DUInt64)st.st_size;
    out->ctimeSec = (DUInt64)st.st_ctime;
    out->atimeSec = (DUInt64)st.st_atime;
    out->mtimeSec = (DUInt64)st.st_mtime;
    return true;
#endif
}

DBool DBaseAPI::FileLStatByPath(const char* path, struct DFileStat* out)
{
    if (path == nullptr || out == nullptr) return false;
    out->isDir = false;
    out->isReg = false;
    out->isLink = false;
    out->isHidden = false;
    out->size = 0;
    out->ctimeSec = 0;
    out->atimeSec = 0;
    out->mtimeSec = 0;
#if defined(BUILD_FOR_WINDOWS)
    _WPath wpath;
    if (!_Utf8ToWPath(path, wpath)) return false;
    WIN32_FILE_ATTRIBUTE_DATA fd;
    if (!::GetFileAttributesExW(wpath.Get(), GetFileExInfoStandard, &fd)) return false;
    out->isLink = ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) && _WinIsReparseLink(wpath.Get());
    out->isDir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 && !out->isLink;
    out->isReg = !out->isDir && !out->isLink;
    out->isHidden = (fd.dwFileAttributes & FILE_ATTRIBUTE_HIDDEN) != 0;
    out->size = ((DUInt64)fd.nFileSizeHigh << 32) | (DUInt64)fd.nFileSizeLow;
    DUInt64 wt = ((DUInt64)fd.ftLastWriteTime.dwHighDateTime << 32) | fd.ftLastWriteTime.dwLowDateTime;
    DUInt64 ct = ((DUInt64)fd.ftCreationTime.dwHighDateTime << 32) | fd.ftCreationTime.dwLowDateTime;
    DUInt64 at = ((DUInt64)fd.ftLastAccessTime.dwHighDateTime << 32) | fd.ftLastAccessTime.dwLowDateTime;
    out->mtimeSec = (wt >= 116444736000000000ULL) ? (wt - 116444736000000000ULL) / 10000000ULL : 0;
    out->ctimeSec = (ct >= 116444736000000000ULL) ? (ct - 116444736000000000ULL) / 10000000ULL : 0;
    out->atimeSec = (at >= 116444736000000000ULL) ? (at - 116444736000000000ULL) / 10000000ULL : 0;
    return true;
#else
    struct stat st;
    if (::lstat(path, &st) != 0) return false;
    out->isLink = S_ISLNK(st.st_mode);
    out->isDir = S_ISDIR(st.st_mode);
    out->isReg = S_ISREG(st.st_mode);
    out->isHidden = false;
    out->size = (DUInt64)st.st_size;
    out->ctimeSec = (DUInt64)st.st_ctime;
    out->atimeSec = (DUInt64)st.st_atime;
    out->mtimeSec = (DUInt64)st.st_mtime;
    return true;
#endif
}

DBool DBaseAPI::SetFileMTimeByPath(const char* path, DUInt64 mtimeSec)
{
    return SetFileTimesByPath(path, 0, mtimeSec, mtimeSec);
}

DBool DBaseAPI::SetFileTimesByPath(const char* path, DUInt64 ctimeSec, DUInt64 atimeSec, DUInt64 mtimeSec)
{
    if (path == nullptr) return false;
    if (ctimeSec == 0 && atimeSec == 0 && mtimeSec == 0) return true;
#if defined(BUILD_FOR_WINDOWS)
    _WPath wpath;
    if (!_Utf8ToWPath(path, wpath)) return false;
    HANDLE h = ::CreateFileW(wpath.Get(), FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    const DUInt64 kMaxFileTimeUnixSec = (0xFFFFFFFFFFFFFFFFULL - 116444736000000000ULL) / 10000000ULL;
    auto toFt = [kMaxFileTimeUnixSec](DUInt64 sec) -> FILETIME
    {
        if (sec > kMaxFileTimeUnixSec) sec = kMaxFileTimeUnixSec;
        DUInt64 ft100 = sec * 10000000ULL + 116444736000000000ULL;
        FILETIME ft;
        ft.dwLowDateTime = (DWORD)(ft100 & 0xFFFFFFFFULL);
        ft.dwHighDateTime = (DWORD)(ft100 >> 32);
        return ft;
    };
    FILETIME ftC = {}, ftA = {}, ftM = {};
    const FILETIME* pC = nullptr;
    const FILETIME* pA = nullptr;
    const FILETIME* pM = nullptr;
    if (ctimeSec > 0)
    {
        ftC = toFt(ctimeSec);
        pC = &ftC;
    }
    if (atimeSec > 0)
    {
        ftA = toFt(atimeSec);
        pA = &ftA;
    }
    if (mtimeSec > 0)
    {
        ftM = toFt(mtimeSec);
        pM = &ftM;
    }
    BOOL ok = ::SetFileTime(h, pC, pA, pM);
    ::CloseHandle(h);
    return ok != 0;
#else
    (DVoid) ctimeSec;
    DUInt64 a = (atimeSec > 0) ? atimeSec : mtimeSec;
    DUInt64 m = (mtimeSec > 0) ? mtimeSec : atimeSec;
    if (a == 0 && m == 0) return true;
    struct utimbuf ub;
    ub.actime = (time_t)a;
    ub.modtime = (time_t)m;
    return ::utime(path, &ub) == 0;
#endif
}

DBool DBaseAPI::CreateSymlinkByPath(const char* linkPath, const char* targetPath, DBool isDir)
{
    if (linkPath == nullptr || linkPath[0] == '\0' || targetPath == nullptr || targetPath[0] == '\0') return false;
#if defined(BUILD_FOR_WINDOWS)
    _WPath wLink;
    if (!_Utf8ToWPath(linkPath, wLink)) return false;
    // Windows 符号链接目标路径使用反斜杠 '\' 兼容性最佳
    DInt32 tlen = (DInt32)DStdLib::strlen(targetPath);
    if (tlen <= 0 || tlen >= 1024) return false;
    char normTarget[1024];
    for (DInt32 i = 0; i < tlen; ++i)
        normTarget[i] = (targetPath[i] == '/') ? '\\' : targetPath[i];
    normTarget[tlen] = '\0';
    _WPath wTarget;
    if (!_Utf8ToWPath(normTarget, wTarget)) return false;
#ifndef SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE
#define SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE 0x2
#endif
    DWORD flags = (isDir ? SYMBOLIC_LINK_FLAG_DIRECTORY : 0u) | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE;
    if (::CreateSymbolicLinkW(wLink.Get(), wTarget.Get(), flags) != 0) return true;
    // 旧版 Windows (<Win10 1703) 不认 UNPRIVILEGED 标志时回退标准调用
    flags = isDir ? SYMBOLIC_LINK_FLAG_DIRECTORY : 0u;
    return ::CreateSymbolicLinkW(wLink.Get(), wTarget.Get(), flags) != 0;
#else
    (DVoid) isDir;
    return ::symlink(targetPath, linkPath) == 0;
#endif
}

DInt32 DBaseAPI::ReadSymlinkByPath(const char* linkPath, char* outTarget, DInt32 cap)
{
    if (linkPath == nullptr || outTarget == nullptr || cap <= 1) return -1;
    outTarget[0] = '\0';
#if defined(BUILD_FOR_WINDOWS)
    _WPath wLink;
    if (!_Utf8ToWPath(linkPath, wLink)) return -1;
    HANDLE h = ::CreateFileW(wLink.Get(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                             OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return -1;
    alignas(4) DByte rbuf[16384];
    DWORD bytesRet = 0;
    BOOL ok = ::DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, nullptr, 0, rbuf, (DWORD)sizeof(rbuf), &bytesRet, nullptr);
    ::CloseHandle(h);
    if (!ok || bytesRet < 20u) return -1;
    DWORD tag = (DWORD)rbuf[0] | ((DWORD)rbuf[1] << 8) | ((DWORD)rbuf[2] << 16) | ((DWORD)rbuf[3] << 24);
    if (tag != IO_REPARSE_TAG_SYMLINK) return -1;
    // SymbolicLinkReparseBuffer: [8..9]=SubNameOff, [10..11]=SubNameLen, [12..13]=PrintNameOff, [14..15]=PrintNameLen, [20..]=PathBuffer
    DUInt16 subOff = (DUInt16)((DUInt16)rbuf[8] | ((DUInt16)rbuf[9] << 8));
    DUInt16 subLen = (DUInt16)((DUInt16)rbuf[10] | ((DUInt16)rbuf[11] << 8));
    DUInt16 prtOff = (DUInt16)((DUInt16)rbuf[12] | ((DUInt16)rbuf[13] << 8));
    DUInt16 prtLen = (DUInt16)((DUInt16)rbuf[14] | ((DUInt16)rbuf[15] << 8));
    DUInt16 useOff = (prtLen > 0) ? prtOff : subOff;
    DUInt16 useLen = (prtLen > 0) ? prtLen : subLen;
    if (useLen == 0 || (useOff & 1u) != 0 || (useLen & 1u) != 0 || (DWORD)(20u + useOff + useLen) > bytesRet) return -1;
    const WCHAR* ws = (const WCHAR*)(rbuf + 20u + useOff);
    int wchars = (int)(useLen / 2u);
    int n = ::WideCharToMultiByte(CP_UTF8, 0, ws, wchars, outTarget, cap - 1, nullptr, nullptr);
    if (n <= 0) return -1;
    outTarget[n] = '\0';
    for (int i = 0; i < n; ++i)
        if (outTarget[i] == '\\') outTarget[i] = '/';
    return n;
#else
    ssize_t n = ::readlink(linkPath, outTarget, (size_t)cap);
    if (n < 0 || n >= (ssize_t)cap)
    {
        outTarget[0] = '\0';
        return -1;
    }
    outTarget[n] = '\0';
    return (DInt32)n;
#endif
}

DBool DBaseAPI::SetFileExecutable(const char* path, DBool executable)
{
    if (path == nullptr || *path == 0) return false;
#if defined(BUILD_FOR_WINDOWS)
    (DVoid) executable;
    return true;
#else
    struct stat st;
    if (::stat(path, &st) != 0) return false;
    mode_t m = st.st_mode & 07777;
    if (executable)
        m |= (m & 0444) >> 2;  // 每一档: 能读才给执行 (r=4 右移两位正好是 x=1)
    else
        m &= ~(mode_t)0111;
    return ::chmod(path, m) == 0;
#endif
}

DBool DBaseAPI::Mkdir(const char* path)
{
    if (path == nullptr) return false;
#if defined(BUILD_FOR_WINDOWS)
    _WPath wpath;
    if (!_Utf8ToWPath(path, wpath)) return false;
    return ::CreateDirectoryW(wpath.Get(), nullptr) != 0;
#else
    return ::mkdir(path, 0755) == 0;
#endif
}

DBool DBaseAPI::Rmdir(const char* path)
{
    if (path == nullptr) return false;
#if defined(BUILD_FOR_WINDOWS)
    _WPath wpath;
    if (!_Utf8ToWPath(path, wpath)) return false;
    return ::RemoveDirectoryW(wpath.Get()) != 0;
#else
    return ::rmdir(path) == 0;
#endif
}

DBool DBaseAPI::DeleteFileByPath(const char* path)
{
    if (path == nullptr) return false;
#if defined(BUILD_FOR_WINDOWS)
    _WPath wpath;
    if (!_Utf8ToWPath(path, wpath)) return false;
    return ::DeleteFileW(wpath.Get()) != 0;
#else
    return ::unlink(path) == 0;
#endif
}

// 把 from 改名成 to, **覆盖已存在的 to**。
//
// "先写临时文件再改名"这个惯用法要的就是这一步: 中途崩溃时目标要么是旧内容、
// 要么是新内容, 不会是半截。直接往目标文件上覆盖写做不到这一点。
//
// Win 的 MoveFileW 遇到已存在的目标会失败, 必须带 MOVEFILE_REPLACE_EXISTING;
// POSIX 的 rename 本来就覆盖。两边在**同一卷内**都是原子的, 跨卷不是 ——
// 所以调用方要保证两个路径在同一个卷上 (临时文件放目标同目录即可)。
DBool DBaseAPI::RenamePath(const char* from, const char* to)
{
    if (from == nullptr || to == nullptr) return false;
#if defined(BUILD_FOR_WINDOWS)
    _WPath wf, wt;
    if (!_Utf8ToWPath(from, wf)) return false;
    if (!_Utf8ToWPath(to, wt)) return false;
    for (DInt32 attempt = 0; attempt < 6; ++attempt)
    {
        if (::MoveFileExW(wf.Get(), wt.Get(), MOVEFILE_REPLACE_EXISTING) != 0) return true;
        DWORD err = ::GetLastError();
        if (err != ERROR_ACCESS_DENIED && err != ERROR_SHARING_VIOLATION) return false;
        ::Sleep((DWORD)(5 * (attempt + 1)));
    }
    return false;
#else
    return ::rename(from, to) == 0;
#endif
}

// 系统界面语言 → "zh-CN" 这样的串。
// 放在 Base 而不是 DreamUI: 平台 #ifdef 只许待在 Base 里, 上层调中立 API。
DBool DBaseAPI::GetUILanguage(char* out, DInt32 cap)
{
    if (out == nullptr || cap < 3) return false;
    out[0] = 0;
#if defined(BUILD_FOR_WINDOWS)
    wchar_t w[LOCALE_NAME_MAX_LENGTH];
    int n = ::GetUserDefaultLocaleName(w, LOCALE_NAME_MAX_LENGTH);
    if (n > 0)
    {
        // locale name 只会是 ASCII 的字母/连字符, 直接窄化即可
        DInt32 j = 0;
        for (int i = 0; i < n && w[i] && j < cap - 1; i++)
            out[j++] = (char)(w[i] & 0x7F);
        out[j] = 0;
        if (out[0]) return true;
    }
#else
#if defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    // Apple: 系统语言设置在 CFPreferences 里 (AppleLanguages, 含"按 App 单独设的语言"), 不在环境变量里 ——
    // 从 Finder / Dock / launchd 起的 GUI 程序环境里根本没有 LANG, 只看环境变量的话"跟随系统"恒为英文。
    // 首选语言列表第一项本身就是 BCP-47 ("zh-Hans-CN" / "en-CN"), 原样给出; 取不到再退回下面的环境变量。
    CFArrayRef langs = CFLocaleCopyPreferredLanguages();
    if (langs != nullptr)
    {
        DBool got = false;
        if (CFArrayGetCount(langs) > 0)
        {
            CFStringRef first = (CFStringRef)CFArrayGetValueAtIndex(langs, 0);
            got = first != nullptr && CFStringGetCString(first, out, cap, kCFStringEncodingUTF8) && out[0] != 0;
        }
        CFRelease(langs);
        if (got) return true;
        out[0] = 0;
    }
#endif
    const char* v = ::getenv("LC_ALL");
    if (v == nullptr || v[0] == 0) v = ::getenv("LC_MESSAGES");
    if (v == nullptr || v[0] == 0) v = ::getenv("LANG");
    if (v != nullptr && v[0] != 0)
    {
        // "zh_CN.UTF-8" → "zh-CN": 下划线换连字符, 点号及之后丢掉
        DInt32 j = 0;
        for (DInt32 i = 0; v[i] && v[i] != '.' && v[i] != '@' && j < cap - 1; i++)
            out[j++] = (v[i] == '_') ? '-' : v[i];
        out[j] = 0;
        // "C" / "POSIX" 不是真语言, 当没取到
        if (out[0] && DStdLib::strcmp(out, "C") != 0 && DStdLib::strcmp(out, "POSIX") != 0) return true;
        out[0] = 0;
    }
#endif
    out[0] = 'e';
    out[1] = 'n';
    out[2] = 0;
    return false;
}

DBool DBaseAPI::SyncDir(const char* dirPath)
{
    if (dirPath == nullptr || dirPath[0] == '\0') return false;
#if defined(BUILD_FOR_WINDOWS)
    // Win directory handle 需要 FILE_FLAG_BACKUP_SEMANTICS 才能 open; FlushFileBuffers 需要 GENERIC_WRITE。
    _WPath wpath;
    if (!_Utf8ToWPath(dirPath, wpath)) return false;
    const DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    HANDLE h =
        ::CreateFileW(wpath.Get(), GENERIC_WRITE, share, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    DBool writable = (h != INVALID_HANDLE_VALUE);
    if (!writable)
    {
        h = ::CreateFileW(wpath.Get(), FILE_READ_ATTRIBUTES, share, nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS,
                          nullptr);
    }
    if (h == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION bhfi = {};
    if (!::GetFileInformationByHandle(h, &bhfi) || (bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
    {
        ::CloseHandle(h);
        return false;
    }
    BOOL ok = TRUE;
    if (writable && !::FlushFileBuffers(h))
    {
        const DWORD err = ::GetLastError();
        // 部分文件系统 (FAT32 / 网络盘 / 受限沙箱目录) 不支持目录句柄 FlushFileBuffers, 兼容放行 (见 DAPI.h 契约)。
        ok = (err == ERROR_ACCESS_DENIED || err == ERROR_INVALID_FUNCTION || err == ERROR_NOT_SUPPORTED);
    }
    ::CloseHandle(h);
    return ok != 0;
#else
    int oflags = O_RDONLY | O_CLOEXEC;
#ifdef O_DIRECTORY
    oflags |= O_DIRECTORY;
#endif
    int fd;
    do
    {
        fd = ::open(dirPath, oflags);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    struct stat st;
    if (::fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode))
    {
        ::close(fd);
        return false;
    }
    int rc;
    do
    {
        rc = ::fsync(fd);
    } while (rc < 0 && errno == EINTR);
    const int fsyncErr = (rc < 0) ? errno : 0;
    ::close(fd);
    if (rc == 0) return true;
    // 部分虚拟/网络文件系统不支持目录级 fsync (返 EINVAL / EROFS / ENOTSUP), 与 Windows 分支对称放行。
    if (fsyncErr == EINVAL || fsyncErr == EROFS
#ifdef ENOTSUP
        || fsyncErr == ENOTSUP
#endif
    )
    {
        return true;
    }
    errno = fsyncErr;
    return false;
#endif
}

DBool DBaseAPI::FileLockTryExclusive(DInt32 fd)
{
    if (D_FD_INVALID(fd)) return false;
#if defined(BUILD_FOR_WINDOWS)
    OVERLAPPED ov;
    DStdLib::memset(&ov, 0, sizeof(ov));
    // 锁 1 字节 offset 0; 锁整文件用 MAXDWORD,MAXDWORD.
    return ::LockFileEx((HANDLE)(uintptr_t)(DUInt32)fd, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0,
                        &ov) != 0;
#else
    struct flock fl;
    DStdLib::memset(&fl, 0, sizeof(fl));
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    fl.l_start = 0;
    fl.l_len = 0;  // 0 = 整文件
    return ::fcntl((int)fd, F_SETLK, &fl) == 0;
#endif
}

DBool DBaseAPI::FileUnlock(DInt32 fd)
{
    if (D_FD_INVALID(fd)) return false;
#if defined(BUILD_FOR_WINDOWS)
    OVERLAPPED ov;
    DStdLib::memset(&ov, 0, sizeof(ov));
    return ::UnlockFileEx((HANDLE)(uintptr_t)(DUInt32)fd, 0, 1, 0, &ov) != 0;
#else
    struct flock fl;
    DStdLib::memset(&fl, 0, sizeof(fl));
    fl.l_type = F_UNLCK;
    fl.l_whence = SEEK_SET;
    return ::fcntl((int)fd, F_SETLK, &fl) == 0;
#endif
}

DInt32 DBaseAPI::GetStderrFd()
{
#if defined(BUILD_FOR_WINDOWS)
    HANDLE h = ::GetStdHandle(STD_ERROR_HANDLE);
    return (DInt32)(intptr_t)h;
#else
    return 2;
#endif
}

DInt32 DBaseAPI::GetStdoutFd()
{
#if defined(BUILD_FOR_WINDOWS)
    HANDLE h = ::GetStdHandle(STD_OUTPUT_HANDLE);
    return (DInt32)(intptr_t)h;
#else
    return 1;
#endif
}

DInt32 DBaseAPI::FileWriteRaw(DInt32 fd, const DVoid* buf, DUInt32 len)
{
    if (D_FD_INVALID(fd)) return -1;
    if (buf == nullptr || len == 0) return 0;
    if (len > 0x7FFFFFFFu) len = 0x7FFFFFFFu;
#if defined(BUILD_FOR_WINDOWS)
    HANDLE h = (HANDLE)(uintptr_t)(DUInt32)fd;
    DWORD wrote = 0;
    if (!::WriteFile(h, buf, (DWORD)len, &wrote, nullptr)) return -1;
    return (DInt32)wrote;
#else
    ssize_t r;
    do
    {
        r = ::write((int)fd, buf, (size_t)len);
    } while (r < 0 && errno == EINTR);
    return (DInt32)r;
#endif
}

DVoid DBaseAPI::ProcessExitImmediate(DInt32 code)
{
#if defined(BUILD_FOR_WINDOWS)
    ::ExitProcess((UINT)code);
#else
    ::_exit((int)code);
#endif
}

DInt32 DBaseAPI::CaptureBacktrace(DVoid** frames, DInt32 maxFrames)
{
    if (frames == nullptr || maxFrames <= 0) return 0;
#if defined(BUILD_FOR_WINDOWS)
    USHORT n = ::CaptureStackBackTrace(0, (DWORD)maxFrames, frames, nullptr);
    return (DInt32)n;
#elif defined(BUILD_FOR_ANDROID)
    (void)frames;
    (void)maxFrames;
    return 0;  // NDK 无 execinfo.h
#else
    int n = ::backtrace(frames, maxFrames);
    return (DInt32)n;
#endif
}

// async-signal-safe hex u64 → buf (18 chars: "0x" + 16 hex digits + NUL).
// 反向写, 返起点指针.
[[maybe_unused]] static const char* _AsyncSafeHexU64(DUInt64 v, char buf[19])
{
    buf[18] = 0;
    DInt32 i = 17;
    if (v == 0) buf[i--] = '0';
    while (v > 0 && i >= 2)
    {
        DUInt32 d = (DUInt32)(v & 0xF);
        buf[i--] = (char)(d < 10 ? '0' + d : 'a' + d - 10);
        v >>= 4;
    }
    buf[i--] = 'x';
    buf[i--] = '0';
    return &buf[i + 1];
}

DInt32 DBaseAPI::DumpBacktraceToFd(DInt32 fd, DVoid** frames, DInt32 n)
{
    if (frames == nullptr || n <= 0) return 0;
#if defined(BUILD_FOR_WINDOWS)
    // Win 没 async-safe 符号解析 (DbgHelp 在异常 ctx 内调脆), 只 hex-print.
    for (DInt32 i = 0; i < n; i++)
    {
        char hexbuf[19];
        const char* s = _AsyncSafeHexU64((DUInt64)(DSizeT)frames[i], hexbuf);
        FileWriteRaw(fd, "  ", 2);
        DUInt32 sl = 0;
        while (s[sl])
            sl++;
        FileWriteRaw(fd, s, sl);
        FileWriteRaw(fd, "\n", 1);
    }
    return n;
#elif defined(BUILD_FOR_ANDROID)
    (void)fd;
    (void)frames;
    return 0;
#else
    // backtrace_symbols_fd async-signal-safe — 直接 ::write, 不 malloc.
    ::backtrace_symbols_fd(frames, n, (int)fd);
    return n;
#endif
}

#if !defined(BUILD_FOR_WINDOWS)
static DBool _MakePipeCloexec(int fds[2])
{
#if defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
    if (::pipe2(fds, O_CLOEXEC) == 0) return true;
#endif
    if (::pipe(fds) != 0) return false;
    ::fcntl(fds[0], F_SETFD, FD_CLOEXEC);
    ::fcntl(fds[1], F_SETFD, FD_CLOEXEC);
    return true;
}

static DBool _HasShellSpecialForExe(const char* s)
{
    if (s == nullptr || s[0] == '\'' || s[0] == '"') return false;
    for (const char* p = s; *p != '\0'; ++p)
    {
        const char c = *p;
        if (c == ' ' || c == '\t' || c == '\'' || c == '"' || c == '\\' || c == '$' || c == '`' || c == '(' ||
            c == ')' || c == '&' || c == ';' || c == '|')
        {
            return true;
        }
    }
    return false;
}
#endif

DBool DBaseAPI::RunCommand(const char* exePath, const char* cmdLine, DUInt32 timeoutMs,
                           DVoid (*onChunk)(const char* p, DUInt32 n, DVoid* ud), DVoid* ud, DInt32* exitCode)
{
    if (exitCode) *exitCode = -1;
    if (cmdLine == nullptr) return false;

#if defined(BUILD_FOR_WINDOWS)
    // 全链路 W 化: GetTempPathW + GetTempFileNameW + CreateFileW + STARTUPINFOEXW + CreateProcessW,
    // 确保 UTF-8 的 exePath / cmdLine (如中文路径参数) 在非 UTF-8 系统代码页 (GBK 等) 下不乱码!
    wchar_t tmpDir[MAX_PATH + 1];
    wchar_t tmpFile[MAX_PATH + 1];
    tmpDir[0] = L'\0';
    tmpFile[0] = L'\0';
    DWORD tdLen = ::GetTempPathW(MAX_PATH + 1, tmpDir);
    if (tdLen == 0 || tdLen > MAX_PATH) return false;
    if (::GetTempFileNameW(tmpDir, L"dcm", 0, tmpFile) == 0) return false;

    SECURITY_ATTRIBUTES sa;
    sa.nLength = (DWORD)sizeof(sa);
    sa.lpSecurityDescriptor = nullptr;
    sa.bInheritHandle = TRUE;
    HANDLE outHandle =
        ::CreateFileW(tmpFile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                      &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (outHandle == INVALID_HANDLE_VALUE)
    {
        ::DeleteFileW(tmpFile);
        return false;
    }

    STARTUPINFOW si;
    DStdLib::memset(&si, 0, sizeof(si));
    si.cb = (DWORD)sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.wShowWindow = SW_SHOWNORMAL;
    si.hStdInput = ::GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = outHandle;
    si.hStdError = outHandle;

    HANDLE inheritList[3];
    DWORD nInherit = 0;
    if (si.hStdInput != NULL && si.hStdInput != INVALID_HANDLE_VALUE) inheritList[nInherit++] = si.hStdInput;
    inheritList[nInherit++] = outHandle;

    STARTUPINFOEXW six;
    DStdLib::memset(&six, 0, sizeof(six));
    six.StartupInfo = si;
    six.StartupInfo.cb = (DWORD)sizeof(six);
    SIZE_T attrBytes = 0;
    ::InitializeProcThreadAttributeList(nullptr, 1, 0, &attrBytes);
    LPPROC_THREAD_ATTRIBUTE_LIST attrList = (LPPROC_THREAD_ATTRIBUTE_LIST)::HeapAlloc(::GetProcessHeap(), 0, attrBytes);
    if (attrList == nullptr || !::InitializeProcThreadAttributeList(attrList, 1, 0, &attrBytes) ||
        !::UpdateProcThreadAttribute(attrList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inheritList,
                                     nInherit * sizeof(HANDLE), nullptr, nullptr))
    {
        if (attrList != nullptr) ::HeapFree(::GetProcessHeap(), 0, attrList);
        ::CloseHandle(outHandle);
        ::DeleteFileW(tmpFile);
        return false;
    }
    six.lpAttributeList = attrList;

    wchar_t wCmdExeBuf[MAX_PATH + 1];
    _WPath wExePath;
    const wchar_t* wAppName = nullptr;
    const bool useShell = (exePath == nullptr || exePath[0] == '\0');
    if (useShell)
    {
        wCmdExeBuf[0] = L'\0';
        DWORD csLen = ::GetEnvironmentVariableW(L"ComSpec", wCmdExeBuf, MAX_PATH);
        if (csLen == 0 || csLen >= MAX_PATH)
        {
            static const wchar_t kDefaultCmd[] = L"C:\\Windows\\System32\\cmd.exe";
            for (DSizeT i = 0; i < sizeof(kDefaultCmd) / sizeof(kDefaultCmd[0]); ++i)
                wCmdExeBuf[i] = kDefaultCmd[i];
        }
        wAppName = wCmdExeBuf;
    }
    else
    {
        if (!_Utf8ToWPath(exePath, wExePath))
        {
            ::DeleteProcThreadAttributeList(attrList);
            ::HeapFree(::GetProcessHeap(), 0, attrList);
            ::CloseHandle(outHandle);
            ::DeleteFileW(tmpFile);
            return false;
        }
        wAppName = wExePath.Get();
    }

    int wCmdNeed = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, cmdLine, -1, nullptr, 0);
    if (wCmdNeed <= 0 || wCmdNeed > 32760)
    {
        ::DeleteProcThreadAttributeList(attrList);
        ::HeapFree(::GetProcessHeap(), 0, attrList);
        ::CloseHandle(outHandle);
        ::DeleteFileW(tmpFile);
        return false;
    }
    const DSizeT prefixLen = useShell ? 3u : 0u;  // L"/c "
    const DSizeT totalCap = prefixLen + (DSizeT)wCmdNeed + 1u;
    wchar_t stackCmd[1024];
    _WHeap heapCmd;
    wchar_t* wFullCmd = (totalCap <= 1024u) ? stackCmd : heapCmd.Alloc(totalCap);
    if (wFullCmd == nullptr)
    {
        ::DeleteProcThreadAttributeList(attrList);
        ::HeapFree(::GetProcessHeap(), 0, attrList);
        ::CloseHandle(outHandle);
        ::DeleteFileW(tmpFile);
        return false;
    }
    if (useShell)
    {
        wFullCmd[0] = L'/';
        wFullCmd[1] = L'c';
        wFullCmd[2] = L' ';
    }
    if (::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, cmdLine, -1, wFullCmd + prefixLen, wCmdNeed) <= 0)
    {
        ::DeleteProcThreadAttributeList(attrList);
        ::HeapFree(::GetProcessHeap(), 0, attrList);
        ::CloseHandle(outHandle);
        ::DeleteFileW(tmpFile);
        return false;
    }

    PROCESS_INFORMATION pi;
    DStdLib::memset(&pi, 0, sizeof(pi));
    if (!::CreateProcessW(wAppName, wFullCmd, nullptr, nullptr, TRUE, CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
                          nullptr, nullptr, &six.StartupInfo, &pi))
    {
        ::DeleteProcThreadAttributeList(attrList);
        ::HeapFree(::GetProcessHeap(), 0, attrList);
        ::CloseHandle(outHandle);
        ::DeleteFileW(tmpFile);
        return false;
    }
    ::DeleteProcThreadAttributeList(attrList);
    ::HeapFree(::GetProcessHeap(), 0, attrList);
    ::CloseHandle(pi.hThread);

    DWORD waitMs = (timeoutMs == 0) ? INFINITE : timeoutMs;
    DWORD waitRet = ::WaitForSingleObject(pi.hProcess, waitMs);
    if (waitRet == WAIT_TIMEOUT)
    {
        ::TerminateProcess(pi.hProcess, 1);
        ::WaitForSingleObject(pi.hProcess, 1000);
        if (exitCode) *exitCode = -1;
    }
    else
    {
        DWORD ec = 0;
        ::GetExitCodeProcess(pi.hProcess, &ec);
        if (exitCode) *exitCode = (DInt32)ec;
    }
    ::CloseHandle(pi.hProcess);

    // 拿 temp 文件内容, chunk 给 callback.
    if (onChunk)
    {
        ::SetFilePointer(outHandle, 0, nullptr, FILE_BEGIN);
        char rbuf[4096];
        DWORD nr = 0;
        while (::ReadFile(outHandle, rbuf, (DWORD)sizeof(rbuf), &nr, nullptr) && nr > 0)
        {
            onChunk(rbuf, (DUInt32)nr, ud);
        }
    }
    ::CloseHandle(outHandle);
    ::DeleteFileW(tmpFile);
    return true;
#else
    // POSIX: fork + execl /bin/sh -c <cmd>. 父进程在 pipe-read 上用 poll 事件等待, 管道带 O_CLOEXEC.
    char fullCmd[4096];
    if (exePath != nullptr && exePath[0] != 0)
    {
        if (_HasShellSpecialForExe(exePath))
        {
            // exePath 含空格等字符时加单引号保护, 避免 `/Applications/My App.app/...` 在 sh -c 里按空格裂开。
            DInt32 pos = 0;
            fullCmd[pos++] = '\'';
            for (const char* p = exePath; *p != '\0' && pos + 6 < (DInt32)sizeof(fullCmd); ++p)
            {
                if (*p == '\'')
                {
                    fullCmd[pos++] = '\'';
                    fullCmd[pos++] = '\\';
                    fullCmd[pos++] = '\'';
                    fullCmd[pos++] = '\'';
                }
                else
                {
                    fullCmd[pos++] = *p;
                }
            }
            fullCmd[pos++] = '\'';
            if (cmdLine[0] != '\0' && pos + 2 < (DInt32)sizeof(fullCmd))
            {
                fullCmd[pos++] = ' ';
                DStdLib::snprintf(fullCmd + pos, (DInt32)sizeof(fullCmd) - pos, "%s", cmdLine);
            }
            else
            {
                fullCmd[pos] = '\0';
            }
        }
        else if (cmdLine[0] != '\0')
        {
            DStdLib::snprintf(fullCmd, (DInt32)sizeof(fullCmd), "%s %s", exePath, cmdLine);
        }
        else
        {
            DStdLib::snprintf(fullCmd, (DInt32)sizeof(fullCmd), "%s", exePath);
        }
    }
    else
    {
        DStdLib::snprintf(fullCmd, (DInt32)sizeof(fullCmd), "%s", cmdLine);
    }

    int pipeFd[2];
    if (!_MakePipeCloexec(pipeFd)) return false;

    pid_t pid = DUNIX_API_fork();
    if (pid < 0)
    {
        ::close(pipeFd[0]);
        ::close(pipeFd[1]);
        return false;
    }
    if (pid == 0)
    {
        ::close(pipeFd[0]);
        if (pipeFd[1] != 1)
            ::dup2(pipeFd[1], 1);
        else
            ::fcntl(1, F_SETFD, 0);
        if (pipeFd[1] != 2)
            ::dup2(pipeFd[1], 2);
        else
            ::fcntl(2, F_SETFD, 0);
        if (pipeFd[1] > 2) ::close(pipeFd[1]);
        DUnixAPI::close_inherited_fds_async_safe(3, -1);
        ::execl("/bin/sh", "sh", "-c", fullCmd, (char*)nullptr);
        ::_exit(127);
    }
    ::close(pipeFd[1]);
    int fl = ::fcntl(pipeFd[0], F_GETFL, 0);
    if (fl >= 0) ::fcntl(pipeFd[0], F_SETFL, fl | O_NONBLOCK);

    char buf[4096];
    const DUInt64 tStartMs = MonotonicMs();

    DBool timedOut = false;
    DBool childExited = false;
    DBool pipeOpen = true;
    int status = 0;

    for (;;)
    {
        DUInt64 elapsed = MonotonicMs() - tStartMs;
        if (timeoutMs > 0 && elapsed >= (DUInt64)timeoutMs)
        {
            timedOut = true;
            break;
        }
        if (pipeOpen)
        {
            ssize_t n;
            do
            {
                n = ::read(pipeFd[0], buf, sizeof(buf));
            } while (n < 0 && errno == EINTR);
            if (n > 0)
            {
                if (onChunk) onChunk(buf, (DUInt32)n, ud);
                continue;
            }
            if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK))
            {
                pipeOpen = false;
            }
        }

        int wstatus = 0;
        pid_t r;
        do
        {
            r = ::waitpid(pid, &wstatus, WNOHANG);
        } while (r < 0 && errno == EINTR);
        if (r == pid)
        {
            status = wstatus;
            childExited = true;
            if (pipeOpen)
            {
                for (;;)
                {
                    ssize_t n = ::read(pipeFd[0], buf, sizeof(buf));
                    if (n > 0)
                    {
                        if (onChunk) onChunk(buf, (DUInt32)n, ud);
                    }
                    else if (n < 0 && errno == EINTR)
                    {
                        continue;
                    }
                    else
                    {
                        break;
                    }
                }
            }
            break;
        }

        int waitSliceMs = 20;
        if (timeoutMs > 0)
        {
            DUInt64 nowElapsed = MonotonicMs() - tStartMs;
            if (nowElapsed >= (DUInt64)timeoutMs)
            {
                timedOut = true;
                break;
            }
            DUInt64 rem = (DUInt64)timeoutMs - nowElapsed;
            if (rem < (DUInt64)waitSliceMs) waitSliceMs = (int)rem;
            if (waitSliceMs <= 0) waitSliceMs = 1;
        }

        if (pipeOpen)
        {
            struct pollfd pfd;
            pfd.fd = pipeFd[0];
            pfd.events = POLLIN;
            pfd.revents = 0;
            (void)::poll(&pfd, 1, waitSliceMs);
        }
        else
        {
            struct timespec req = { 0, (long)waitSliceMs * 1000000L };
            ::nanosleep(&req, nullptr);
        }
    }

    if (timedOut)
    {
        ::kill(pid, SIGKILL);
        pid_t wr;
        do
        {
            wr = ::waitpid(pid, nullptr, 0);
        } while (wr < 0 && errno == EINTR);
        if (exitCode) *exitCode = -1;
    }
    else if (childExited)
    {
        int wstatus = status;
        if (exitCode)
        {
            *exitCode =
                WIFEXITED(wstatus) ? WEXITSTATUS(wstatus) : (WIFSIGNALED(wstatus) ? (128 + WTERMSIG(wstatus)) : -1);
        }
    }
    ::close(pipeFd[0]);
    return true;
#endif
}

// ---------------------------------------------------------------------------
// 分离式进程启动与等待
// ---------------------------------------------------------------------------

#if defined(BUILD_FOR_WINDOWS)
// 把一个参数按 MSVCRT 的 argv 解析规则加引号 —— 反过来说, 就是让子进程的
// CRT 拆出来的 argv[i] 跟我们这里传的一模一样。
//
// 规则 (见 MSDN "Parsing C Command-Line Arguments"):
//   - 反斜杠只在紧跟引号时才有转义含义;
//   - 引号前的每个反斜杠要翻倍, 引号本身写成 \"。
// 路径里有空格 (C:\Program Files\...) 是常态, 不加引号会被拆成两个参数。
// 返回 false = cap 不够, 参数被截断 (调用方必须失败, 不能拿半截参数起进程)。
static DBool _WinQuoteArg(const char* a, char* out, DInt32 cap, DInt32* used)
{
    DInt32 j = 0;
    DBool ok = true;
    if (j < cap - 1)
        out[j++] = '"';
    else
        ok = false;
    DInt32 slashes = 0;
    const char* p = a;
    for (; *p; ++p)
    {
        if (j >= cap - 2)
        {
            ok = false;  // 主循环装不下剩余字符
            break;
        }
        if (*p == '\\')
        {
            slashes++;
            out[j++] = '\\';
        }
        else if (*p == '"')
        {
            // 已经写出的 slashes 个反斜杠要翻倍, 再补一个转义引号。
            for (DInt32 k = 0; k < slashes && j < cap - 3; ++k)
                out[j++] = '\\';
            slashes = 0;
            if (j >= cap - 3)
            {
                ok = false;
                break;
            }
            out[j++] = '\\';
            if (j >= cap - 3)
            {
                ok = false;
                break;
            }
            out[j++] = '"';
        }
        else
        {
            slashes = 0;
            out[j++] = *p;
        }
    }
    // 收尾引号前的反斜杠同样要翻倍。
    for (DInt32 k = 0; k < slashes; ++k)
    {
        if (j >= cap - 2)
        {
            ok = false;
            break;
        }
        out[j++] = '\\';
    }
    if (j < cap - 1)
        out[j++] = '"';
    else
        ok = false;
    out[j] = 0;
    if (used) *used = j;
    return ok && *p == 0;
}
#endif

DUInt32 DBaseAPI::SpawnDetached(const char* exePath, const char* const* argv, DInt32 argc)
{
    if (exePath == nullptr || exePath[0] == 0) return 0;

#if defined(BUILD_FOR_WINDOWS)
    _WPath wexe;
    if (!_Utf8ToWPath(exePath, wexe)) return 0;

    // lpCommandLine 里 argv[0] 也要有 —— CRT 从这里拆 argv, 不是从
    // lpApplicationName。
    char cmd[8192];
    DInt32 pos = 0;
    DInt32 used = 0;
    if (!_WinQuoteArg(exePath, cmd, (DInt32)sizeof(cmd), &used)) return 0;  // 截断即失败
    pos = used;
    for (DInt32 i = 0; i < argc && argv != nullptr; ++i)
    {
        if (argv[i] == nullptr) continue;
        if (pos + 2 >= (DInt32)sizeof(cmd)) return 0;  // 后面还有参数, 装不下即失败
        cmd[pos++] = ' ';
        if (!_WinQuoteArg(argv[i], cmd + pos, (DInt32)sizeof(cmd) - pos, &used)) return 0;
        pos += used;
    }
    cmd[pos] = 0;

    wchar_t wcmd[8192];
    if (!_Utf8ToW(cmd, wcmd, 8192)) return 0;

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ::memset(&si, 0, sizeof(si));
    ::memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);

    // DETACHED_PROCESS: 不继承控制台 —— 父进程的控制台一关, 子进程不该跟着死。
    // CREATE_NEW_PROCESS_GROUP: 父进程收到的 Ctrl+C 不转发给它。
    // bInheritHandles = FALSE: 不继承句柄, 免得子进程攥着父进程打开的文件不放
    //   (升级场景里那正好会挡住文件替换)。
    if (!::CreateProcessW(wexe.Get(), wcmd, nullptr, nullptr, FALSE, DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
                          nullptr, nullptr, &si, &pi))
        return 0;

    DUInt32 pid = (DUInt32)pi.dwProcessId;
    ::CloseHandle(pi.hThread);
    ::CloseHandle(pi.hProcess);
    return pid;
#else
    // args[64] 装不下 (argv 计数 > 62) 直接失败 — 检查必须在 fork 前: pid 由
    // 中间进程先写管道, 子进程里 _exit(127) 挡不住父进程拿到"成功"返回。
    // (旧版静默丢弃超出部分, 与 Win 侧"超长即失败"口径相反, 与头文件承诺不符。)
    if (argv != nullptr)
    {
        DInt32 nArgs = 0;
        for (DInt32 i = 0; i < argc; ++i)
            if (argv[i] != nullptr) nArgs++;
        if (nArgs > 62) return 0;
    }

    // 双 fork: 中间那个立刻退出, 孙进程被 init/launchd 收养。不这么做的话,
    // 父进程 (主 App) 一退, 孙进程虽然还活着但没人收尸; 更要命的是,
    // 主 App 在退出前根本没机会 waitpid。
    int pipeFd[2];
    if (!_MakePipeCloexec(pipeFd)) return 0;
    // exec 失败报告管道: 写端 close-on-exec —— exec 成功时内核自动关掉它, 父进程读到 EOF;
    // 失败时孙进程把 errno 写进去再 _exit。
    int errFd[2];
    if (!_MakePipeCloexec(errFd))
    {
        ::close(pipeFd[0]);
        ::close(pipeFd[1]);
        return 0;
    }

    pid_t mid = DUNIX_API_fork();
    if (mid < 0)
    {
        ::close(pipeFd[0]);
        ::close(pipeFd[1]);
        ::close(errFd[0]);
        ::close(errFd[1]);
        return 0;
    }

    if (mid == 0)
    {
        ::close(pipeFd[0]);
        ::close(errFd[0]);
        ::setsid();  // 脱离父进程的会话/控制终端

        pid_t grand = DUNIX_API_fork();
        if (grand < 0) ::_exit(127);
        if (grand > 0)
        {
            // 中间进程: 把孙进程的 pid 递出去然后退出 (_exit 顺带关掉它手里那份 errFd[1])。
            ssize_t w;
            do
            {
                w = ::write(pipeFd[1], &grand, sizeof(grand));
            } while (w < 0 && errno == EINTR);
            ::close(pipeFd[1]);
            ::_exit(0);
        }

        // 孙进程: 断开 stdio (指向 /dev/null), 免得攥着父进程的管道。
        ::close(pipeFd[1]);
        if (errFd[1] < 3)
        {
            // 父进程要是关掉过 stdio, pipe() 可能正好拿到 0..2 —— 挪高, 免得下面的 dup2 把它盖掉。
            int hi = ::fcntl(errFd[1], F_DUPFD, 3);
            if (hi >= 0)
            {
                ::fcntl(hi, F_SETFD, FD_CLOEXEC);
                ::close(errFd[1]);
                errFd[1] = hi;
            }
        }
        int devnull = ::open("/dev/null", O_RDWR);
        if (devnull >= 0)
        {
            ::dup2(devnull, 0);
            ::dup2(devnull, 1);
            ::dup2(devnull, 2);
            if (devnull > 2) ::close(devnull);
        }

        // stdio 已指向 /dev/null → async-signal-safe 关掉其余全部继承 fd (含 >=4096), 只留 exec 失败报告管道。
        DUnixAPI::close_inherited_fds_async_safe(3, errFd[1]);

        // execv 不经过 shell —— 参数原样进 argv, 不存在 shell 注入。
        char* args[64];
        DInt32 n = 0;
        args[n++] = (char*)exePath;
        for (DInt32 i = 0; i < argc && argv != nullptr && n < 63; ++i)
            if (argv[i] != nullptr) args[n++] = (char*)argv[i];
        args[n] = nullptr;
        ::execv(exePath, args);
        int execErr = errno;  // 走到这里就是 exec 失败了
        ssize_t w2;
        do
        {
            w2 = ::write(errFd[1], &execErr, sizeof(execErr));
        } while (w2 < 0 && errno == EINTR);
        ::_exit(127);
    }

    ::close(pipeFd[1]);
    ::close(errFd[1]);
    pid_t grandPid = 0;
    ssize_t got = 0;
    while (got < (ssize_t)sizeof(grandPid))
    {
        ssize_t r = ::read(pipeFd[0], (DByte*)&grandPid + got, sizeof(grandPid) - (size_t)got);
        if (r < 0)
        {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) break;
        got += r;
    }
    ::close(pipeFd[0]);
    pid_t wr;
    do
    {
        wr = ::waitpid(mid, nullptr, 0);  // 中间进程立刻就退了, 顺手收掉
    } while (wr < 0 && errno == EINTR);
    // 等孙进程 exec 的结果: EOF = exec 成功 (写端随 exec 关闭) 或孙进程没起来 (中间进程退出时关掉了它那份);
    // 读满一个 int = exec 失败, 内容是 errno。
    int execErr = 0;
    ssize_t e = 0;
    while (e < (ssize_t)sizeof(execErr))
    {
        ssize_t r = ::read(errFd[0], (DByte*)&execErr + e, sizeof(execErr) - (size_t)e);
        if (r < 0)
        {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) break;
        e += r;
    }
    ::close(errFd[0]);
    if (got != (ssize_t)sizeof(grandPid) || grandPid <= 0) return 0;
    if (e == (ssize_t)sizeof(execErr))
    {
        errno = execErr;
        return 0;
    }
    return (DUInt32)grandPid;
#endif
}

DBool DBaseAPI::ProcessAlive(DUInt32 pid)
{
    if (pid == 0) return false;
#if defined(BUILD_FOR_WINDOWS)
    HANDLE h = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, (DWORD)pid);
    if (h == nullptr)
    {
        // 拒绝访问 = 进程存在但不归我们管; 其它错才算不在了。
        return ::GetLastError() == ERROR_ACCESS_DENIED;
    }
    DWORD code = 0;
    DBool alive = false;
    if (::GetExitCodeProcess(h, &code)) alive = (code == STILL_ACTIVE);
    // STILL_ACTIVE (259) 也可能是进程真的以 259 退出。用 0 超时的 wait 兜一下。
    if (alive) alive = (::WaitForSingleObject(h, 0) == WAIT_TIMEOUT);
    ::CloseHandle(h);
    return alive;
#else
    if (::kill((pid_t)pid, 0) == 0) return true;
    return errno == EPERM;
#endif
}

DBool DBaseAPI::WaitProcessExit(DUInt32 pid, DUInt32 timeoutMs)
{
    if (pid == 0) return true;
#if defined(BUILD_FOR_WINDOWS)
    HANDLE h = ::OpenProcess(SYNCHRONIZE, FALSE, (DWORD)pid);
    if (h == nullptr)
    {
        if (::GetLastError() != ERROR_ACCESS_DENIED) return true;
        // 权限不足打不开 SYNCHRONIZE (如提权进程): 与 ProcessAlive 对齐轮询, 不能直接误判已退出。
        DUInt64 start = MonotonicMs();
        for (;;)
        {
            if (!ProcessAlive(pid)) return true;
            if (MonotonicMs() - start >= (DUInt64)timeoutMs) return false;
            ::Sleep(25);
        }
    }
    DWORD r = ::WaitForSingleObject(h, (DWORD)timeoutMs);
    ::CloseHandle(h);
    return r == WAIT_OBJECT_0;
#else
    // 非子进程没法 waitpid, 只能轮询。等的是人类尺度的事件, 50ms 一次足够,
    // 也不至于把一个核烧满。
    DUInt64 start = MonotonicMs();
    for (;;)
    {
        if (!ProcessAlive(pid)) return true;
        if (MonotonicMs() - start >= (DUInt64)timeoutMs) return false;
        struct timespec req = { 0, 50 * 1000000L };
        ::nanosleep(&req, nullptr);
    }
#endif
}

DBool DBaseAPI::KillProcess(DUInt32 pid)
{
    if (pid == 0) return false;
#if defined(BUILD_FOR_WINDOWS)
    HANDLE h = ::OpenProcess(PROCESS_TERMINATE, FALSE, (DWORD)pid);
    if (h == nullptr) return false;
    BOOL ok = ::TerminateProcess(h, 1);
    ::CloseHandle(h);
    return ok != 0;
#else
    return ::kill((pid_t)pid, SIGKILL) == 0;
#endif
}

DBool DBaseAPI::GetPowerStatus(DBool* onAc, DInt32* batteryPercent)
{
    if (onAc) *onAc = true;
    if (batteryPercent) *batteryPercent = -1;

#if defined(BUILD_FOR_WINDOWS)
    SYSTEM_POWER_STATUS sps;
    ::memset(&sps, 0, sizeof(sps));
    if (!::GetSystemPowerStatus(&sps)) return false;
    // ACLineStatus: 0 = 电池, 1 = 接电, 255 = 未知。未知时按"接电"处理 ——
    // 台式机上这个值经常是 255, 把它当没电会让所有台式机都不自动下载。
    if (onAc) *onAc = (sps.ACLineStatus != 0);
    // BatteryFlag bit 7 (128) = 没有系统电池。
    if (batteryPercent)
        *batteryPercent =
            ((sps.BatteryFlag & 128) || sps.BatteryLifePercent == 255) ? -1 : (DInt32)sps.BatteryLifePercent;
    return true;
#elif defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
    // /sys/class/power_supply/<name>/{type,scope,online,capacity}
    //   type=Mains / USB* → online 是"接没接电" (USB-C PD 供电常报 USB / USB_PD)
    //   type=Battery      → capacity 是百分比 (忽略 scope=Device 的蓝牙鼠标/耳机外设电池)
    DBool got = false;
    DBool anyMains = false;
    DBool mainsOnline = false;
    DIR* d = ::opendir("/sys/class/power_supply");
    if (d == nullptr) return false;

    struct dirent* e;
    while ((e = ::readdir(d)) != nullptr)
    {
        if (e->d_name[0] == '.') continue;

        char path[512];
        char buf[64];
        DStdLib::snprintf(path, (DInt32)sizeof(path), "/sys/class/power_supply/%s/type", e->d_name);
        int fd = ::open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        ssize_t n;
        do
        {
            n = ::read(fd, buf, sizeof(buf) - 1);
        } while (n < 0 && errno == EINTR);
        ::close(fd);
        if (n <= 0) continue;
        buf[n] = 0;

        DBool isMains = (DStdLib::strncmp(buf, "Mains", 5) == 0 || DStdLib::strncmp(buf, "USB", 3) == 0);
        DBool isBatt = (DStdLib::strncmp(buf, "Battery", 7) == 0);
        if (!isMains && !isBatt) continue;

        if (isBatt)
        {
            DStdLib::snprintf(path, (DInt32)sizeof(path), "/sys/class/power_supply/%s/scope", e->d_name);
            int sfd = ::open(path, O_RDONLY | O_CLOEXEC);
            if (sfd >= 0)
            {
                char sbuf[32];
                ssize_t sn;
                do
                {
                    sn = ::read(sfd, sbuf, sizeof(sbuf) - 1);
                } while (sn < 0 && errno == EINTR);
                ::close(sfd);
                if (sn > 0)
                {
                    sbuf[sn] = 0;
                    if (DStdLib::strncmp(sbuf, "Device", 6) == 0) continue;
                }
            }
        }

        const char* leaf = isMains ? "online" : "capacity";
        DStdLib::snprintf(path, (DInt32)sizeof(path), "/sys/class/power_supply/%s/%s", e->d_name, leaf);
        fd = ::open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;
        do
        {
            n = ::read(fd, buf, sizeof(buf) - 1);
        } while (n < 0 && errno == EINTR);
        ::close(fd);
        if (n <= 0) continue;
        buf[n] = 0;

        DInt32 v = DStdLib::atoi(buf);
        if (isMains)
        {
            anyMains = true;
            if (v != 0) mainsOnline = true;
        }
        else
        {
            if (batteryPercent) *batteryPercent = v;
        }
        got = true;
    }
    ::closedir(d);
    if (anyMains && onAc) *onAc = mainsOnline;
    return got;
#else
    // Mac: IOPowerSources 在 IOKit.framework 里, 不往 Base 拽一个 framework
    // 依赖。Mac 侧由平台适配层用 OCBridge 的 DMacSysStat::Power 覆盖。
    return false;
#endif
}

static DInt32 _DetectArmCaps()
{
    DInt32 caps = 1;  // bit 0 = probed sentinel
#if defined(D_ARCH_ARM64)
#if defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
    // 老 kernel header 可能没定义 HWCAP_SHA512 / HWCAP_SHA3, 用数值 fallback.
    unsigned long hwcap = ::getauxval(AT_HWCAP);
    if ((hwcap & HWCAP_AES) != 0) caps |= (1 << D_ARM_FEAT_AES);
    if ((hwcap & HWCAP_SHA1) != 0) caps |= (1 << D_ARM_FEAT_SHA1);
    if ((hwcap & HWCAP_SHA2) != 0) caps |= (1 << D_ARM_FEAT_SHA256);
    if ((hwcap & HWCAP_PMULL) != 0) caps |= (1 << D_ARM_FEAT_PMULL);
#ifdef HWCAP_SHA512
    if ((hwcap & HWCAP_SHA512) != 0) caps |= (1 << D_ARM_FEAT_SHA512);
#else
    if ((hwcap & (1UL << 21)) != 0) caps |= (1 << D_ARM_FEAT_SHA512);
#endif
#ifdef HWCAP_SHA3
    if ((hwcap & HWCAP_SHA3) != 0) caps |= (1 << D_ARM_FEAT_SHA3);
#else
    if ((hwcap & (1UL << 17)) != 0) caps |= (1 << D_ARM_FEAT_SHA3);
#endif
#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    // sysctlbyname 单 int. 老 macOS (< 11) 用 hw.optional.armv8_crypto 一次性
    // 标 AES+SHA1/256+PMULL; 新 macOS 用 hw.optional.arm.FEAT_*. 首调统一探测并缓存。
    auto sysctl_has = [](const char* name) -> DBool
    {
        int v = 0;
        size_t len = sizeof(v);
        return ::sysctlbyname(name, &v, &len, nullptr, 0) == 0 && v != 0;
    };
    const DBool v8Crypto = sysctl_has("hw.optional.armv8_crypto");
    if (v8Crypto || sysctl_has("hw.optional.arm.FEAT_AES")) caps |= (1 << D_ARM_FEAT_AES);
    if (v8Crypto || sysctl_has("hw.optional.arm.FEAT_SHA1")) caps |= (1 << D_ARM_FEAT_SHA1);
    if (v8Crypto || sysctl_has("hw.optional.arm.FEAT_SHA256")) caps |= (1 << D_ARM_FEAT_SHA256);
    if (v8Crypto || sysctl_has("hw.optional.arm.FEAT_PMULL")) caps |= (1 << D_ARM_FEAT_PMULL);
    if (sysctl_has("hw.optional.arm.FEAT_SHA512")) caps |= (1 << D_ARM_FEAT_SHA512);
    if (sysctl_has("hw.optional.arm.FEAT_SHA3")) caps |= (1 << D_ARM_FEAT_SHA3);
#elif defined(BUILD_FOR_WINDOWS)
    // PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE 覆盖 ARMv8.0 Crypto (AES+PMULL+SHA1+SHA256);
    // Windows 11 24H2+ 新增 PF_ARM_SHA3_INSTRUCTIONS_AVAILABLE(64) 与 PF_ARM_SHA512_INSTRUCTIONS_AVAILABLE(65),
    // 旧版系统对未知 PF_* 安全返回 FALSE。
    if (::IsProcessorFeaturePresent(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE) != 0)
    {
        caps |= (1 << D_ARM_FEAT_AES) | (1 << D_ARM_FEAT_SHA1) | (1 << D_ARM_FEAT_SHA256) | (1 << D_ARM_FEAT_PMULL);
    }
    if (::IsProcessorFeaturePresent(64) != 0) caps |= (1 << D_ARM_FEAT_SHA3);
    if (::IsProcessorFeaturePresent(65) != 0) caps |= (1 << D_ARM_FEAT_SHA512);
#endif
#endif
    return caps;
}

DBool DBaseAPI::HasArmCryptoFeature(DInt32 feat)
{
    if (feat < D_ARM_FEAT_AES || feat > D_ARM_FEAT_PMULL) return false;
    static DAtomInt32 s_armCaps;
    DInt32 caps = DAtomLoadAcquire32(&s_armCaps);
    if (caps == 0)
    {
        caps = _DetectArmCaps();
        DAtomStoreRelease32(&s_armCaps, caps);
    }
    return ((caps >> feat) & 1) != 0;
}

#if defined(D_ARCH_X86_ANY)
#if defined(_MSC_VER)
#if defined(__clang__)
static __attribute__((target("xsave"))) DUInt64 _ReadXcr0()
{
    return (DUInt64)_xgetbv(0);
}
#else
static DUInt64 _ReadXcr0()
{
    return (DUInt64)_xgetbv(0);
}
#endif
static void _QueryCpuid(int leaf, int subleaf, DUInt32 out[4])
{
    int r[4] = { 0, 0, 0, 0 };
    __cpuidex(r, leaf, subleaf);
    out[0] = (DUInt32)r[0];
    out[1] = (DUInt32)r[1];
    out[2] = (DUInt32)r[2];
    out[3] = (DUInt32)r[3];
}
#elif defined(__GNUC__) || defined(__clang__)
static DUInt64 _ReadXcr0()
{
    DUInt32 lo = 0, hi = 0;
    __asm__ __volatile__(".byte 0x0f, 0x01, 0xd0" : "=a"(lo), "=d"(hi) : "c"(0));
    return ((DUInt64)hi << 32) | (DUInt64)lo;
}
static void _QueryCpuid(int leaf, int subleaf, DUInt32 out[4])
{
    DUInt32 a = 0, b = 0, c = 0, d = 0;
#if defined(__i386__) && defined(__PIC__)
    __asm__ __volatile__(
        "xchgl %%ebx, %k1\n\t"
        "cpuid\n\t"
        "xchgl %%ebx, %k1\n\t"
        : "=a"(a), "=&r"(b), "=c"(c), "=d"(d)
        : "a"(leaf), "c"(subleaf));
#else
    __asm__ __volatile__("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(leaf), "c"(subleaf));
#endif
    out[0] = a;
    out[1] = b;
    out[2] = c;
    out[3] = d;
}
#endif
#endif

// x86 / x64 CPU 特性 (台账 §2.23)。返回位掩码: 位 0 = 已探测, 其余位号见 DX86Feat。
// 统一使用直接 CPUID + XGETBV (消除 clang-cl 下 __cpu_model 链接依赖与 Clang/GCC __builtin_cpu_supports 特性名差异)。
static DInt32 _DetectX86Caps()
{
    DInt32 caps = 1;
#if defined(D_ARCH_X86_ANY) && (defined(_MSC_VER) || defined(__GNUC__) || defined(__clang__))
    DUInt32 r0[4] = { 0, 0, 0, 0 };
    _QueryCpuid(0, 0, r0);
    const DUInt32 maxLeaf = r0[0];
    if (maxLeaf >= 1)
    {
        DUInt32 r1[4] = { 0, 0, 0, 0 };
        _QueryCpuid(1, 0, r1);
        // CPUID.1:EDX[24]=FXSR, EDX[26]=SSE2
        const DBool hasFxsrSse2 = (((r1[3] >> 24) & 1u) != 0) && (((r1[3] >> 26) & 1u) != 0);
        if (hasFxsrSse2)
        {
            // CPUID.1:ECX[1]=PCLMULQDQ, ECX[9]=SSSE3, ECX[19]=SSE4.1, ECX[20]=SSE4.2, ECX[25]=AES-NI
            if ((r1[2] >> 1) & 1u) caps |= (1 << D_X86_FEAT_PCLMUL);
            if ((r1[2] >> 9) & 1u) caps |= (1 << D_X86_FEAT_SSSE3);
            if ((r1[2] >> 19) & 1u) caps |= (1 << D_X86_FEAT_SSE41);
            if ((r1[2] >> 20) & 1u) caps |= (1 << D_X86_FEAT_SSE42);
            if ((r1[2] >> 25) & 1u) caps |= (1 << D_X86_FEAT_AES);
        }

        const DBool hasOsXsave = (((r1[2] >> 27) & 1u) != 0);
        const DBool cpuAvx = (((r1[2] >> 28) & 1u) != 0);
        const DUInt64 xcr0 = hasOsXsave ? _ReadXcr0() : 0ULL;
        const DBool ymm = (xcr0 & 0x6ULL) == 0x6ULL;
        DBool zmm = ymm && ((xcr0 & 0xE0ULL) == 0xE0ULL);
#if defined(BUILD_FOR_MAC)
        if (ymm && !zmm)
        {
            int v = 0;
            size_t vlen = sizeof(v);
            if (::sysctlbyname("hw.optional.avx512f", &v, &vlen, nullptr, 0) == 0 && v != 0) zmm = true;
        }
#endif
        if (cpuAvx && ymm) caps |= (1 << D_X86_FEAT_AVX);

        if (maxLeaf >= 7)
        {
            DUInt32 r7[4] = { 0, 0, 0, 0 };
            _QueryCpuid(7, 0, r7);
            // CPUID.7.0:EBX[5]=AVX2, EBX[8]=BMI2, EBX[16]=AVX512F, EBX[19]=ADX, EBX[29]=SHA, EBX[30]=AVX512BW, EBX[31]=AVX512VL
            if (cpuAvx && ymm && ((r7[1] >> 5) & 1u)) caps |= (1 << D_X86_FEAT_AVX2);
            if ((r7[1] >> 8) & 1u) caps |= (1 << D_X86_FEAT_BMI2);
            if ((r7[1] >> 19) & 1u) caps |= (1 << D_X86_FEAT_ADX);
            if (hasFxsrSse2 && ((r7[1] >> 29) & 1u)) caps |= (1 << D_X86_FEAT_SHA);
            if (cpuAvx && zmm && ((r7[1] >> 16) & 1u))
            {
                caps |= (1 << D_X86_FEAT_AVX512F);
                if ((r7[1] >> 30) & 1u) caps |= (1 << D_X86_FEAT_AVX512BW);
                if ((r7[1] >> 31) & 1u) caps |= (1 << D_X86_FEAT_AVX512VL);
            }
            // CPUID.7.0:ECX[9]=VAES, ECX[10]=VPCLMULQDQ (至少需 OS YMM 保存)
            if (cpuAvx && ymm && ((r7[2] >> 9) & 1u)) caps |= (1 << D_X86_FEAT_VAES);
            if (cpuAvx && ymm && ((r7[2] >> 10) & 1u)) caps |= (1 << D_X86_FEAT_VPCLMUL);
        }
    }
#endif
    return caps;
}

DBool DBaseAPI::HasX86Feature(DInt32 feat)
{
    if (feat < D_X86_FEAT_SSSE3 || feat > D_X86_FEAT_MAX) return false;
    // 零初始化的原子量: 不依赖动态初始化顺序, 也不用函数内 static 的线程安全初始化; 并发首调各探一遍, 结果相同。
    static DAtomInt32 s_caps;
    DInt32 caps = DAtomLoadAcquire32(&s_caps);
    if (caps == 0)
    {
        caps = _DetectX86Caps();
        DAtomStoreRelease32(&s_caps, caps);
    }
    return ((caps >> feat) & 1) != 0;
}

DBool DBaseAPI::GetHostname(char* buf, DInt32 cap)
{
    if (buf == nullptr || cap <= 0) return false;
    buf[0] = 0;
    if (cap == 1)
        return false;  // cap==1 装不下非空主机名 + NUL, 且避免 Win32 WideCharToMultiByte(..., 0) 走查询长度模式写越界!
#if defined(BUILD_FOR_WINDOWS)
    wchar_t wname[260];
    DWORD n = 260;
    if (!::GetComputerNameExW(ComputerNameDnsHostname, wname, &n) || n == 0)
    {
        n = 260;
        if (!::GetComputerNameW(wname, &n) || n == 0) return false;
    }
    int nb = ::WideCharToMultiByte(CP_UTF8, 0, wname, (int)n, buf, cap - 1, nullptr, nullptr);
    if (nb <= 0)
    {
        buf[0] = 0;
        return false;
    }
    buf[nb] = 0;
    return true;
#else
    char tmp[256];
    tmp[0] = 0;
    if (::gethostname(tmp, sizeof(tmp) - 1) != 0) return false;
    tmp[sizeof(tmp) - 1] = 0;
    DSizeT len = DStdLib::strlen(tmp);
    if (len == 0 || len >= (DSizeT)cap) return false;
    DStdLib::memcpy(buf, tmp, len + 1);
    return true;
#endif
}

DBool DBaseAPI::GetCurrentUserName(char* buf, DInt32 cap)
{
    if (buf == nullptr || cap <= 0) return false;
    buf[0] = 0;
    if (cap == 1) return false;
#if defined(BUILD_FOR_WINDOWS)
    // W 版 + UTF-8 转换 (Base review 2026-09-22): A 版按系统 ANSI 代码页解释,
    // ACP 表示不了的用户名 (中文机器上的日文/emoji 名) 变 '?' — 与 _Utf8ToW
    // 注释批评的 A 版路径同源。装不下 (名字 UTF-8 化后超 cap) 返 false 不截断。
    wchar_t wname[257];  // UNLEN = 256 wide + NUL
    DWORD n = 257;
    if (!::GetUserNameW(wname, &n) || n <= 1) return false;
    int nb = ::WideCharToMultiByte(CP_UTF8, 0, wname, (int)(n - 1), buf, cap - 1, nullptr, nullptr);
    if (nb <= 0)
    {
        buf[0] = 0;
        return false;
    }
    buf[nb] = 0;
    return true;
#else
    // getpwuid_r 线程安全, 且比 getlogin_r 在 daemon ctx 下更稳 (后者频繁 ENXIO).
    struct passwd pwd;
    struct passwd* pw = nullptr;
    char pwbuf[4096];
    if (::getpwuid_r(::getuid(), &pwd, pwbuf, sizeof(pwbuf), &pw) == 0 && pw != nullptr && pw->pw_name != nullptr &&
        pw->pw_name[0] != 0)
    {
        DSizeT len = DStdLib::strlen(pw->pw_name);
        if (len >= (DSizeT)cap) return false;
        DStdLib::memcpy(buf, pw->pw_name, len + 1);
        return true;
    }
    const char* env = ::getenv("USER");
    if (env != nullptr && env[0] != 0)
    {
        DSizeT len = DStdLib::strlen(env);
        if (len >= (DSizeT)cap) return false;
        DStdLib::memcpy(buf, env, len + 1);
        return true;
    }
    return false;
#endif
}

DBool DBaseAPI::GetOSReleaseString(char* buf, DInt32 cap)
{
    if (buf == nullptr || cap <= 0) return false;
    buf[0] = 0;
#if defined(BUILD_FOR_WINDOWS)
    // RtlGetVersion via GetProcAddress — 比 GetVersionExA 更准 (后者在 manifest
    // 未声明 Win8.1+ 兼容时被 OS 锁在 6.2).
    typedef LONG(NTAPI * fnRtlGetVersion)(PRTL_OSVERSIONINFOW);
    RTL_OSVERSIONINFOEXW vi;
    DStdLib::memset(&vi, 0, sizeof(vi));
    vi.dwOSVersionInfoSize = sizeof(vi);
    HMODULE hNtDll = ::GetModuleHandleW(L"ntdll.dll");
    if (!hNtDll) return false;
    fnRtlGetVersion fn = (fnRtlGetVersion)::GetProcAddress(hNtDll, "RtlGetVersion");
    if (!fn) return false;
    if (fn((PRTL_OSVERSIONINFOW)&vi) != 0) return false;
    DStdLib::snprintf(buf, cap, "%d.%d.%d", (int)vi.dwMajorVersion, (int)vi.dwMinorVersion, (int)vi.dwBuildNumber);
    return true;
#else
    struct utsname u;
    DStdLib::memset(&u, 0, sizeof(u));
    if (::uname(&u) != 0) return false;
    DStdLib::snprintf(buf, cap, "%s %s", u.sysname, u.release);
    return true;
#endif
}

DBool DBaseAPI::GetCpuBrandString(char* buf, DInt32 cap)
{
    if (buf == nullptr || cap <= 0) return false;
    buf[0] = 0;
#if defined(BUILD_FOR_WINDOWS) && (defined(_M_X64) || defined(_M_IX86))
    // CPUID 0x80000002..0x80000004 — 48 字符 brand string. 现代 x86 全部支持.
    int maxExt[4] = { 0, 0, 0, 0 };
    __cpuid(maxExt, (int)0x80000000u);
    if ((DUInt32)maxExt[0] < 0x80000004u) return false;
    int regs[4];
    char brand[49];
    DStdLib::memset(brand, 0, sizeof(brand));
    for (int i = 0; i < 3; i++)
    {
        __cpuid(regs, 0x80000002 + i);
        DStdLib::memcpy(brand + i * 16, regs, 16);
    }
    brand[48] = 0;
    DStdLib::strncpy(buf, brand, (DUInt32)(cap - 1));
    buf[cap - 1] = 0;
    return brand[0] != 0;
#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    size_t len = (size_t)cap;
    if (::sysctlbyname("machdep.cpu.brand_string", buf, &len, nullptr, 0) != 0) return false;
    if (len == 0 || len > (size_t)cap) return false;
    buf[cap - 1] = 0;
    return true;
#elif defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
    // /proc/cpuinfo 第一条 "model name" / "Processor" / "Hardware" 行.
    // 不能用 DBaseAPI::FileOpenRW (它返 raw fd); 直接 ::open + line-buffered
    // 读. 没用 FILE*/fgets 是为了不依赖 stdio.
    int fd;
    do
    {
        fd = ::open("/proc/cpuinfo", O_RDONLY | O_CLOEXEC);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    char rbuf[4096];
    ssize_t n;
    do
    {
        n = ::read(fd, rbuf, sizeof(rbuf) - 1);
    } while (n < 0 && errno == EINTR);
    ::close(fd);
    if (n <= 0) return false;
    rbuf[n] = 0;
    // 一行一行扫.
    char* p = rbuf;
    DBool found = false;
    while (*p)
    {
        char* eol = p;
        while (*eol && *eol != '\n')
            eol++;
        char saved = *eol;
        *eol = 0;
        const char* prefix = nullptr;
        DUInt32 plen = 0;
        if (DStdLib::strncmp(p, "model name", 10) == 0)
        {
            prefix = p + 10;
            plen = 10;
        }
        else if (DStdLib::strncmp(p, "Processor", 9) == 0)
        {
            prefix = p + 9;
            plen = 9;
        }
        else if (DStdLib::strncmp(p, "Hardware", 8) == 0)
        {
            prefix = p + 8;
            plen = 8;
        }
        if (prefix)
        {
            while (*prefix == ' ' || *prefix == '\t' || *prefix == ':')
                prefix++;
            DStdLib::strncpy(buf, prefix, (DUInt32)(cap - 1));
            buf[cap - 1] = 0;
            DSizeT blen = DStdLib::strlen(buf);
            while (blen > 0 && (buf[blen - 1] == '\r' || buf[blen - 1] == ' ' || buf[blen - 1] == '\t'))
                buf[--blen] = 0;
            found = (blen > 0);
            (void)plen;
            *eol = saved;
            break;
        }
        *eol = saved;
        if (saved == 0) break;
        p = eol + 1;
    }
    return found;
#else
    return false;
#endif
}

DBool DBaseAPI::GetFirstNormalMac(DByte out[6])
{
    if (out == nullptr) return false;
    for (int i = 0; i < 6; i++)
        out[i] = 0;
#if defined(BUILD_FOR_WINDOWS)
    DWORD bufLen = 0;
    DWORD r = ::GetAdaptersInfo(nullptr, &bufLen);
    if ((r != 0 && r != ERROR_BUFFER_OVERFLOW) || bufLen == 0) return false;
    IP_ADAPTER_INFO* p = (IP_ADAPTER_INFO*)DALLOC(bufLen);
    if (!p) return false;
    DBool ok = false;
    if (::GetAdaptersInfo(p, &bufLen) == 0)
    {
        for (IP_ADAPTER_INFO* a = p; a != nullptr; a = a->Next)
        {
            if (a->Type == MIB_IF_TYPE_PPP || a->Type == MIB_IF_TYPE_LOOPBACK || a->Type == MIB_IF_TYPE_OTHER ||
                a->Type == MIB_IF_TYPE_SLIP)
                continue;
            if (a->AddressLength < 6) continue;
            for (int i = 0; i < 6; i++)
                out[i] = a->Address[i];
            ok = true;
            break;
        }
    }
    DFREE(p);
    return ok;
#elif defined(BUILD_FOR_ANDROID)
    return false;  // NDK 26+ blocked getifaddrs
#else
    struct ifaddrs* head = nullptr;
    if (::getifaddrs(&head) != 0 || head == nullptr) return false;
    DBool ok = false;
    for (struct ifaddrs* p = head; p != nullptr; p = p->ifa_next)
    {
        if (p->ifa_addr == nullptr) continue;
        if ((p->ifa_flags & IFF_UP) == 0) continue;
        if (p->ifa_flags & IFF_LOOPBACK) continue;
#if defined(BUILD_FOR_LINUX)
        if (p->ifa_addr->sa_family != AF_PACKET) continue;
        struct sockaddr_ll* sll = (struct sockaddr_ll*)p->ifa_addr;
        if (sll->sll_halen != 6) continue;
        for (int i = 0; i < 6; i++)
            out[i] = sll->sll_addr[i];
        ok = true;
        break;
#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
        if (p->ifa_addr->sa_family != AF_LINK) continue;
        struct sockaddr_dl* sdl = (struct sockaddr_dl*)p->ifa_addr;
        if (sdl->sdl_alen != 6) continue;
        const DByte* a = (const DByte*)LLADDR(sdl);
        for (int i = 0; i < 6; i++)
            out[i] = a[i];
        ok = true;
        break;
#else
        (void)p;
#endif
    }
    ::freeifaddrs(head);
    return ok;
#endif
}

DInt32 DBaseAPI::EnumNormalMacs(DVoid (*cb)(const char* name, const DByte mac[6], DVoid* ud), DVoid* ud)
{
    if (cb == nullptr) return 0;
#if defined(BUILD_FOR_WINDOWS)
    DWORD bufLen = 0;
    DWORD r = ::GetAdaptersInfo(nullptr, &bufLen);
    if (r == ERROR_NO_DATA) return 0;
    if ((r != 0 && r != ERROR_BUFFER_OVERFLOW) || bufLen == 0) return -1;
    IP_ADAPTER_INFO* p = (IP_ADAPTER_INFO*)DALLOC(bufLen);
    if (!p) return -1;
    DInt32 n = 0;
    if (::GetAdaptersInfo(p, &bufLen) == 0)
    {
        for (IP_ADAPTER_INFO* a = p; a != nullptr; a = a->Next)
        {
            if (a->Type == MIB_IF_TYPE_PPP || a->Type == MIB_IF_TYPE_LOOPBACK || a->Type == MIB_IF_TYPE_OTHER ||
                a->Type == MIB_IF_TYPE_SLIP)
                continue;
            if (a->AddressLength < 6) continue;
            DByte mac[6];
            for (int i = 0; i < 6; i++)
                mac[i] = a->Address[i];
            cb(a->Description, mac, ud);
            n++;
        }
    }
    DFREE(p);
    return n;
#elif defined(BUILD_FOR_ANDROID)
    (void)ud;
    return 0;
#else
    struct ifaddrs* head = nullptr;
    if (::getifaddrs(&head) != 0 || head == nullptr) return -1;
    DInt32 n = 0;
    for (struct ifaddrs* p = head; p != nullptr; p = p->ifa_next)
    {
        if (p->ifa_addr == nullptr) continue;
        if ((p->ifa_flags & IFF_UP) == 0) continue;
        if (p->ifa_flags & IFF_LOOPBACK) continue;
        DByte mac[6];
        DBool got = false;
#if defined(BUILD_FOR_LINUX)
        if (p->ifa_addr->sa_family == AF_PACKET)
        {
            struct sockaddr_ll* sll = (struct sockaddr_ll*)p->ifa_addr;
            if (sll->sll_halen == 6)
            {
                for (int i = 0; i < 6; i++)
                    mac[i] = sll->sll_addr[i];
                got = true;
            }
        }
#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
        if (p->ifa_addr->sa_family == AF_LINK)
        {
            struct sockaddr_dl* sdl = (struct sockaddr_dl*)p->ifa_addr;
            if (sdl->sdl_alen == 6)
            {
                const DByte* a = (const DByte*)LLADDR(sdl);
                for (int i = 0; i < 6; i++)
                    mac[i] = a[i];
                got = true;
            }
        }
#endif
        if (got)
        {
            cb(p->ifa_name, mac, ud);
            n++;
        }
    }
    ::freeifaddrs(head);
    return n;
#endif
}

DBool DBaseAPI::SecureRandom(DVoid* buf, DInt32 n)
{
    if (buf == nullptr || n <= 0) return false;
#if defined(BUILD_FOR_WINDOWS)
    // BCryptGenRandom + BCRYPT_USE_SYSTEM_PREFERRED_RNG = AES-CTR_DRBG, Vista+.
    NTSTATUS s = ::BCryptGenRandom(nullptr, (PUCHAR)buf, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (s != 0)
    {
        DSecureZero(buf, (DSizeT)n);
        return false;
    }
    return true;
#elif defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
    // getrandom(2) 优先; EINTR 续传. 仅在老内核明确返回 ENOSYS 时退 /dev/urandom,
    // 其它错误 (EPERM/EACCES/EFAULT 等) 一律 fail-closed 并擦除已写缓冲。
    DByte* p = (DByte*)buf;
    DInt32 written = 0;
    while (written < n)
    {
#if defined(BUILD_FOR_ANDROID) && (!defined(__ANDROID_API__) || __ANDROID_API__ < 28)
#if defined(SYS_getrandom)
        ssize_t r = (ssize_t)::syscall(SYS_getrandom, p + written, (size_t)(n - written), 0);
#else
        errno = ENOSYS;
        ssize_t r = -1;
#endif
#else
        ssize_t r = ::getrandom(p + written, (size_t)(n - written), 0);
#endif
        if (r < 0)
        {
            if (errno == EINTR) continue;
            if (errno != ENOSYS)
            {
                DSecureZero(buf, (DSizeT)n);
                return false;
            }
            // 老 kernel (< 3.17) ENOSYS 才退 /dev/urandom.
            int fd;
            do
            {
                fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
            } while (fd < 0 && errno == EINTR);
            if (fd < 0)
            {
                DSecureZero(buf, (DSizeT)n);
                return false;
            }
            while (written < n)
            {
                ssize_t rr = ::read(fd, p + written, (size_t)(n - written));
                if (rr < 0)
                {
                    if (errno == EINTR) continue;
                    ::close(fd);
                    DSecureZero(buf, (DSizeT)n);
                    return false;
                }
                if (rr == 0)
                {
                    ::close(fd);
                    DSecureZero(buf, (DSizeT)n);
                    return false;  // unexpected EOF
                }
                written += (DInt32)rr;
            }
            ::close(fd);
            return true;
        }
        written += (DInt32)r;
    }
    return true;
#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    // arc4random_buf — ChaCha20, 永不失败.
    ::arc4random_buf(buf, (size_t)n);
    return true;
#else
    return false;
#endif
}

DInt32 DBaseAPI::VerifySystemCertChain(const DByte* const* chain, const DInt32* lens, DInt32 nChain, const char* host)
{
    // 参数与主机名防御: host 为 nullptr 或空串时必须 fail-closed (返 0), 绝不落回无主机名的链策略!
    if (chain == nullptr || lens == nullptr || nChain <= 0 || host == nullptr || host[0] == '\0') return 0;
    for (DInt32 i = 0; i < nChain; i++)
    {
        if (chain[i] == nullptr || lens[i] <= 0) return 0;
    }
#if defined(BUILD_FOR_WINDOWS)
    wchar_t whost[256];
    whost[0] = 0;
    if (::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, host, -1, whost, 256) <= 0 || whost[0] == 0)
    {
        // hostname 转 wide 失败 (超 255 wchar / 非法 UTF-8 / 空串): fail-closed, 绝不传 pwszServerName = nullptr。
        return 0;
    }

    // 1) leaf CERT_CONTEXT。
    PCCERT_CONTEXT leaf =
        ::CertCreateCertificateContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, (const BYTE*)chain[0], (DWORD)lens[0]);
    if (leaf == nullptr) return 0;

    // 2) 临时内存 store 装 server 发来的 intermediates (供建链找中间证书)。
    HCERTSTORE extra = ::CertOpenStore(CERT_STORE_PROV_MEMORY, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                       (HCRYPTPROV_LEGACY) nullptr, CERT_STORE_CREATE_NEW_FLAG, nullptr);
    if (extra != nullptr)
    {
        for (DInt32 i = 1; i < nChain; i++)
        {
            ::CertAddEncodedCertificateToStore(extra, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, (const BYTE*)chain[i],
                                               (DWORD)lens[i], CERT_STORE_ADD_ALWAYS, nullptr);
        }
    }

    // 3) 建链 — 要求 server auth EKU。hChainEngine=NULL → 默认引擎 (系统
    //    ROOT + CA store; dwFlags=0 默认不主动联网拉 OCSP/CRL, 装订 OCSP 由上层验)。
    CERT_CHAIN_PARA cp = {};
    cp.cbSize = sizeof(cp);
    LPSTR ekus[1] = { (LPSTR)szOID_PKIX_KP_SERVER_AUTH };
    cp.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND;
    cp.RequestedUsage.Usage.cUsageIdentifier = 1;
    cp.RequestedUsage.Usage.rgpszUsageIdentifier = ekus;

    PCCERT_CHAIN_CONTEXT chainCtx = nullptr;
    DInt32 result = 0;
    if (::CertGetCertificateChain(nullptr, leaf, nullptr, extra, &cp, 0, nullptr, &chainCtx) && chainCtx != nullptr)
    {
        // 4) SSL 链策略: 信任根 + 有效期 + 强制非空 hostname 核验。
        SSL_EXTRA_CERT_CHAIN_POLICY_PARA sslPara = {};
        sslPara.cbSize = sizeof(sslPara);
        sslPara.dwAuthType = AUTHTYPE_SERVER;
        sslPara.pwszServerName = whost;

        CERT_CHAIN_POLICY_PARA polPara = {};
        polPara.cbSize = sizeof(polPara);
        polPara.pvExtraPolicyPara = &sslPara;

        CERT_CHAIN_POLICY_STATUS polStatus = {};
        polStatus.cbSize = sizeof(polStatus);

        if (::CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chainCtx, &polPara, &polStatus))
            result = (polStatus.dwError == 0) ? 1 : 0;
    }

    if (chainCtx != nullptr) ::CertFreeCertificateChain(chainCtx);
    if (extra != nullptr) ::CertCloseStore(extra, 0);
    if (leaf != nullptr) ::CertFreeCertificateContext(leaf);
    return result;
#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    // 主机名转 CFString 失败 (非法 UTF-8) 或空串 → fail-closed, 绝不落回无主机名的 SSL 策略。
    CFStringRef h = ::CFStringCreateWithCString(kCFAllocatorDefault, host, kCFStringEncodingUTF8);
    if (h == nullptr || ::CFStringGetLength(h) <= 0)
    {
        if (h) ::CFRelease(h);
        return 0;
    }
    CFMutableArrayRef certs = ::CFArrayCreateMutable(kCFAllocatorDefault, nChain, &kCFTypeArrayCallBacks);
    if (certs == nullptr)
    {
        ::CFRelease(h);
        return 0;
    }
    DBool leafOk = false;
    for (DInt32 i = 0; i < nChain; i++)
    {
        CFDataRef der = ::CFDataCreate(kCFAllocatorDefault, chain[i], (CFIndex)lens[i]);
        SecCertificateRef c = der ? ::SecCertificateCreateWithData(kCFAllocatorDefault, der) : nullptr;
        if (der) ::CFRelease(der);
        if (c == nullptr) continue;
        if (i == 0) leafOk = true;
        ::CFArrayAppendValue(certs, c);
        ::CFRelease(c);
    }
    DInt32 result = 0;
    if (leafOk)
    {
        SecPolicyRef pol = ::SecPolicyCreateSSL(true, h);
        SecTrustRef trust = nullptr;
        if (pol != nullptr && ::SecTrustCreateWithCertificates(certs, pol, &trust) == errSecSuccess && trust != nullptr)
        {
            CFErrorRef err = nullptr;
            result = ::SecTrustEvaluateWithError(trust, &err) ? 1 : 0;
            if (err) ::CFRelease(err);
        }
        if (trust) ::CFRelease(trust);
        if (pol) ::CFRelease(pol);
    }
    ::CFRelease(h);
    ::CFRelease(certs);
    return result;
#else
    // Linux / Android: 没有 OS 级的链验证接口, 调用方用系统 CA bundle 建的信任库 (DTLS13TrustStore::System)。
    (void)chain;
    (void)lens;
    (void)nChain;
    (void)host;
    return -1;
#endif
}

DInt32 DBaseAPI::ListDir(const char* path, DVoid (*cb)(const char* name, DBool isDir, DVoid* ud), DVoid* ud)
{
    // 空串同 nullptr 一并拒 (返 -1). Win 下 snprintf("%s\\*", "") = "\\*" =
    // 当前盘根 (如 C:\), FindFirstFileA 会枚举整盘, 递归调用者再沿 junction 环
    // 无限下钻 → 挂死. 空 path 从无 "当前目录" 语义 (那是 "."), 直接 fail-fast.
    if (path == nullptr || path[0] == 0 || cb == nullptr) return -1;
#if defined(BUILD_FOR_WINDOWS)
    // 用 W 版枚举: A 版 (FindFirstFileA) 按系统 ANSI 代码页返 cFileName, 中文名
    // 会成 GBK —— 与全程 UTF-8 的路径约定失配 (回调方拿去 CreateFileW 打不开 →
    // 中文文件名的图打开没反应)。path 是 UTF-8 → 转 UTF-16 搜, cFileName 转回 UTF-8。
    // 走 _Utf8ToWPath: 超过 MAX_PATH 的目录也要能枚举 —— 深目录恰恰是
    // "枚举不到就静默少算"最容易出事的地方 (备份目录 / node_modules)。
    _WPath wpat;
    if (!_Utf8ToWPath(path, wpat)) return -1;
    wchar_t* wb = wpat.Buf();
    DSizeT we = 0;
    while (wb[we] != 0)
        we++;
    wb[we] = L'\\';  // 追加 "\*" 搜索模式 (缓冲尾部的余量由 _Utf8ToWPath 保证)
    wb[we + 1] = L'*';
    wb[we + 2] = 0;
    WIN32_FIND_DATAW ffd;
    HANDLE h = ::FindFirstFileW(wpat.Get(), &ffd);
    if (h == INVALID_HANDLE_VALUE) return -1;
    DInt32 n = 0;
    do
    {
        const wchar_t* wnm = ffd.cFileName;
        if (wnm[0] == L'.' && wnm[1] == 0) continue;
        if (wnm[0] == L'.' && wnm[1] == L'.' && wnm[2] == 0) continue;
        char nm[1024];
        int nl = ::WideCharToMultiByte(CP_UTF8, 0, wnm, -1, nm, (int)sizeof(nm), NULL, NULL);
        if (nl <= 0) continue;  // 名转不出 UTF-8 (罕见) → 跳过
        DBool isDir = (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        cb(nm, isDir, ud);
        n++;
    } while (::FindNextFileW(h, &ffd));
    ::FindClose(h);
    return n;
#else
    DIR* d = ::opendir(path);
    if (d == nullptr) return -1;
    DInt32 n = 0;
    struct dirent* ent;
    while ((ent = ::readdir(d)) != nullptr)
    {
        const char* nm = ent->d_name;
        if (nm[0] == '.' && nm[1] == 0) continue;
        if (nm[0] == '.' && nm[1] == '.' && nm[2] == 0) continue;
        // stat child for isDir确定 (d_type 不在所有 FS 上都填).
        struct stat st;
        // Resolve relative to the open directory: no truncated concatenated path.
        DBool isDir = (::fstatat(::dirfd(d), nm, &st, 0) == 0 && S_ISDIR(st.st_mode));
        cb(nm, isDir, ud);
        n++;
    }
    ::closedir(d);
    return n;
#endif
}

DInt32 DBaseAPI::FilePRead(DInt32 fd, DByte* buf, DInt32 size, DInt64 offset)
{
    if (D_FD_INVALID(fd) || size < 0 || offset < 0) return -1;
    if (size == 0) return 0;
    if (buf == nullptr) return -1;
#if defined(BUILD_FOR_WINDOWS)
    HANDLE h = (HANDLE)(uintptr_t)(DUInt32)fd;
    if (h == nullptr || h == INVALID_HANDLE_VALUE) return -1;
    OVERLAPPED ov;
    DStdLib::memset(&ov, 0, sizeof(ov));
    ov.Offset = (DWORD)(offset & 0xFFFFFFFF);
    ov.OffsetHigh = (DWORD)((offset >> 32) & 0xFFFFFFFF);
    DWORD got = 0;
    if (!::ReadFile(h, buf, (DWORD)size, &got, &ov))
    {
        const DWORD err = ::GetLastError();
        if (err == ERROR_HANDLE_EOF) return 0;
        if (err == ERROR_IO_PENDING)
        {
            if (!::GetOverlappedResult(h, &ov, &got, TRUE))
            {
                if (::GetLastError() == ERROR_HANDLE_EOF) return 0;
                return -1;
            }
            return (DInt32)got;
        }
        return -1;
    }
    return (DInt32)got;
#else
    ssize_t n;
    do
    {
        n = ::pread((int)fd, buf, (size_t)size, (off_t)offset);
    } while (n < 0 && errno == EINTR);
    return (DInt32)n;
#endif
}

DInt32 DBaseAPI::FilePWrite(DInt32 fd, const DByte* buf, DInt32 size, DInt64 offset)
{
    if (D_FD_INVALID(fd) || size < 0 || offset < 0) return -1;
    if (size == 0) return 0;
    if (buf == nullptr) return -1;
#if defined(BUILD_FOR_WINDOWS)
    HANDLE h = (HANDLE)(uintptr_t)(DUInt32)fd;
    if (h == nullptr || h == INVALID_HANDLE_VALUE) return -1;
    OVERLAPPED ov;
    DStdLib::memset(&ov, 0, sizeof(ov));
    ov.Offset = (DWORD)(offset & 0xFFFFFFFF);
    ov.OffsetHigh = (DWORD)((offset >> 32) & 0xFFFFFFFF);
    DWORD wrote = 0;
    if (!::WriteFile(h, buf, (DWORD)size, &wrote, &ov))
    {
        if (::GetLastError() == ERROR_IO_PENDING)
        {
            if (!::GetOverlappedResult(h, &ov, &wrote, TRUE)) return -1;
            return (DInt32)wrote;
        }
        return -1;
    }
    return (DInt32)wrote;
#else
    ssize_t n;
    do
    {
        n = ::pwrite((int)fd, buf, (size_t)size, (off_t)offset);
    } while (n < 0 && errno == EINTR);
    return (DInt32)n;
#endif
}

// POSIX home-dir lookup via getpwuid_r; Win returns 0 (callers use SHGetFolderPath
// or %USERPROFILE% there). 让 DPath::GetHomeDir 不再 #include <pwd.h>.
DInt32 DBaseAPI::GetCurrentUserHomeDir(char* buf, DInt32 cap)
{
#if defined(BUILD_FOR_WINDOWS)
    if (buf && cap > 0) buf[0] = '\0';
    return 0;
#else
    if (buf == nullptr || cap <= 0) return 0;
    buf[0] = '\0';
    struct passwd pwd;
    struct passwd* pw = nullptr;
    char pwbuf[4096];
    if (::getpwuid_r(::getuid(), &pwd, pwbuf, sizeof(pwbuf), &pw) != 0 || pw == nullptr || pw->pw_dir == nullptr)
        return 0;
    DInt32 len = 0;
    while (pw->pw_dir[len] != 0)
        len++;
    if (len == 0 || len + 1 > cap) return 0;
    for (DInt32 i = 0; i <= len; i++)
        buf[i] = pw->pw_dir[i];
    return len;
#endif
}

DInt32 DBaseAPI::GetUserDownloadsDir(char* buf, DInt32 cap)
{
    if (buf == nullptr || cap <= 0) return 0;
    buf[0] = '\0';
#if defined(BUILD_FOR_WINDOWS)
    // FOLDERID_Downloads = {374DE290-123F-4565-9164-39C4925E467B}
    static const GUID kFolderIdDownloads = {
        0x374DE290u, 0x123Fu, 0x4565u, { 0x91, 0x64, 0x39, 0xC4, 0x92, 0x5E, 0x46, 0x7B }
    };
    typedef HRESULT(WINAPI * FnSHGetKnownFolderPath)(const GUID*, DWORD, HANDLE, PWSTR*);
    typedef void(WINAPI * FnCoTaskMemFree)(LPVOID);

    HMODULE hShell = ::GetModuleHandleW(L"shell32.dll");
    DBool loadedShell = false;
    if (!hShell)
    {
        hShell = ::LoadLibraryExW(L"shell32.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        loadedShell = (hShell != nullptr);
    }
    HMODULE hOle = ::GetModuleHandleW(L"combase.dll");
    if (!hOle) hOle = ::GetModuleHandleW(L"ole32.dll");
    DBool loadedOle = false;
    if (!hOle)
    {
        hOle = ::LoadLibraryExW(L"combase.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!hOle) hOle = ::LoadLibraryExW(L"ole32.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        loadedOle = (hOle != nullptr);
    }

    DInt32 retLen = 0;
    if (hShell && hOle)
    {
        FnSHGetKnownFolderPath pfnGet = (FnSHGetKnownFolderPath)::GetProcAddress(hShell, "SHGetKnownFolderPath");
        FnCoTaskMemFree pfnFree = (FnCoTaskMemFree)::GetProcAddress(hOle, "CoTaskMemFree");
        PWSTR pszPath = nullptr;
        if (pfnGet && pfnFree &&
            SUCCEEDED(pfnGet(&kFolderIdDownloads, 0x00004000u /* KF_FLAG_DONT_VERIFY */, nullptr, &pszPath)) &&
            pszPath != nullptr)
        {
            if (pszPath[0] != 0)
            {
                int nb = ::WideCharToMultiByte(CP_UTF8, 0, pszPath, -1, buf, cap, nullptr, nullptr);
                if (nb > 1)
                {
                    retLen = (DInt32)(nb - 1);
                }
                else
                {
                    buf[0] = '\0';
                }
            }
            pfnFree(pszPath);
        }
    }
    if (loadedOle) ::FreeLibrary(hOle);
    if (loadedShell) ::FreeLibrary(hShell);
    return retLen;
#else
    return 0;
#endif
}

static DSizeT _CopyTruncatedUtf8(const char* src, char* dst, DSizeT maxBytes)
{
    DSizeT len = 0;
    while (len < maxBytes && src[len] != '\0')
        len++;
    if (len == maxBytes && (src[len] & 0xC0) == 0x80)
    {
        while (len > 0 && (src[len - 1] & 0xC0) == 0x80)
            len--;
        if (len > 0) len--;
    }
    for (DSizeT i = 0; i < len; i++)
        dst[i] = src[i];
    dst[len] = '\0';
    return len;
}

DBool DBaseAPI::SetCurrentThreadName(const char* name)
{
    if (name == nullptr) return false;
#if defined(BUILD_FOR_WINDOWS)
    typedef HRESULT(WINAPI * FnSetThreadDescription)(HANDLE, PCWSTR);
    static DAtomPtr s_pfnSetThreadDesc;
    static DAtomInt32 s_probedSetThreadDesc;
    FnSetThreadDescription pfn = (FnSetThreadDescription)DAtomLoadPtr(&s_pfnSetThreadDesc);
    if (!pfn && DAtomLoad32(&s_probedSetThreadDesc) == 0)
    {
        HMODULE hMod = ::GetModuleHandleW(L"kernelbase.dll");
        if (hMod) pfn = (FnSetThreadDescription)::GetProcAddress(hMod, "SetThreadDescription");
        if (!pfn)
        {
            hMod = ::GetModuleHandleW(L"kernel32.dll");
            if (hMod) pfn = (FnSetThreadDescription)::GetProcAddress(hMod, "SetThreadDescription");
        }
        DAtomStorePtr(&s_pfnSetThreadDesc, (DVoid*)pfn);
        DAtomStore32(&s_probedSetThreadDesc, 1);
    }
    if (!pfn) return false;

    char u8Prefix[256];
    _CopyTruncatedUtf8(name, u8Prefix, 252);
    wchar_t wtmp[256];
    wtmp[0] = 0;
    if (u8Prefix[0] != '\0')
    {
        if (::MultiByteToWideChar(CP_UTF8, 0, u8Prefix, -1, wtmp, 256) <= 0) return false;
    }
    wchar_t wbuf[64];
    DSizeT wlen = 0;
    while (wlen < 63 && wtmp[wlen] != 0)
    {
        wbuf[wlen] = wtmp[wlen];
        wlen++;
    }
    // 避免在 63 wchar 截断处劈开 UTF-16 代理对的高半部 (0xD800..0xDBFF)。
    if (wlen == 63 && wbuf[62] >= 0xD800 && wbuf[62] <= 0xDBFF)
    {
        wlen--;
    }
    wbuf[wlen] = 0;
    HRESULT hr = pfn(::GetCurrentThread(), wbuf);
    return SUCCEEDED(hr);
#elif defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
    char buf[16];
    _CopyTruncatedUtf8(name, buf, 15);
    return ::pthread_setname_np(::pthread_self(), buf) == 0;
#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    char buf[64];
    _CopyTruncatedUtf8(name, buf, 63);
    return ::pthread_setname_np(buf) == 0;
#else
    return false;
#endif
}

DUInt32 DBaseAPI::GetParentPid()
{
#if defined(BUILD_FOR_WINDOWS)
    HANDLE snap = ::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    const DWORD selfPid = ::GetCurrentProcessId();
    PROCESSENTRY32W pe;
    DStdLib::memset(&pe, 0, sizeof(pe));
    pe.dwSize = sizeof(pe);
    DUInt32 ppid = 0;
    if (::Process32FirstW(snap, &pe))
    {
        do
        {
            if (pe.th32ProcessID == selfPid)
            {
                ppid = (DUInt32)pe.th32ParentProcessID;
                break;
            }
        } while (::Process32NextW(snap, &pe));
    }
    ::CloseHandle(snap);
    return ppid;
#else
    return (DUInt32)::getppid();
#endif
}

DBool DBaseAPI::IsTerminalFd(DInt32 fd)
{
#if defined(BUILD_FOR_WINDOWS)
    if (fd == -1 || fd == 0) return false;
    const DWORD savedErr = ::GetLastError();
    DWORD mode = 0;
    const BOOL ok = ::GetConsoleMode((HANDLE)(uintptr_t)(DUInt32)fd, &mode);
    ::SetLastError(savedErr);
    return ok != 0;
#else
    if (fd < 0) return false;
    const int savedErr = errno;
    const int r = ::isatty((int)fd);
    errno = savedErr;
    return r == 1;
#endif
}

// RFC 7231 HTTP-date (IMF-fixdate). 把 <time.h> + gmtime_s/r + snprintf 隔在
// DAPI 这一处, caller (DHttpServer 等) 不再直接 include <time.h>/<stdio.h>.
DInt32 DBaseAPI::UnixTimeToHttpDate(DInt64 unixSec, char* out, DInt32 cap)
{
    if (out == nullptr || cap < 30) return 0;  // 29 chars + NUL
    static const char* DAYS[7] = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
    static const char* MONTHS[12] = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
    };
#if defined(BUILD_FOR_WINDOWS) && defined(DREAM_NO_CRT)
    // freestanding: 不 link UCRT, 没 ::gmtime_s. Win32 native 走 FILETIME →
    // SYSTEMTIME (FILETIME 是 100ns since 1601, unix epoch 1970, 差 11644473600s).
    if (unixSec < -11644473600LL || unixSec > (0x7FFFFFFFFFFFFFFFLL / 10000000LL) - 11644473600LL) return 0;
    LARGE_INTEGER li;
    li.QuadPart = (unixSec + 11644473600LL) * 10000000LL;
    FILETIME ft;
    ft.dwLowDateTime = li.LowPart;
    ft.dwHighDateTime = (DWORD)li.HighPart;
    SYSTEMTIME st;
    if (!::FileTimeToSystemTime(&ft, &st)) return 0;
    struct gm_t
    {
        DInt32 tm_wday, tm_mday, tm_mon, tm_year, tm_hour, tm_min, tm_sec;
    };
    gm_t gm;
    gm.tm_sec = st.wSecond;
    gm.tm_min = st.wMinute;
    gm.tm_hour = st.wHour;
    gm.tm_mday = st.wDay;
    gm.tm_mon = st.wMonth - 1;
    gm.tm_year = st.wYear - 1900;
    gm.tm_wday = st.wDayOfWeek;
#else
    ::time_t t = (::time_t)unixSec;
    struct ::tm gm;
#if defined(BUILD_FOR_WINDOWS)
    if (::gmtime_s(&gm, &t) != 0) return 0;
#else
    if (::gmtime_r(&t, &gm) == nullptr) return 0;
#endif
#endif
    if (gm.tm_wday < 0 || gm.tm_wday > 6) return 0;
    if (gm.tm_mon < 0 || gm.tm_mon > 11) return 0;
    // 走 DStdLib::snprintf — 跟 DAPI 里其它格式化路径 (RunCommand / GetOSVersion)
    // 一致, 避免直接 ::snprintf 拖 <stdio.h> 进 DAPI.cpp.
    DInt32 n = DStdLib::snprintf(out, cap, "%s, %02d %s %04d %02d:%02d:%02d GMT", DAYS[gm.tm_wday], gm.tm_mday,
                                 MONTHS[gm.tm_mon], gm.tm_year + 1900, gm.tm_hour, gm.tm_min, gm.tm_sec);
    if (n <= 0 || n >= cap) return 0;
    return n;
}

// errno -> 静态字符串表. 跨平台 #ifdef 包. 旧码在 DStdLib.cpp 直接
// include <errno.h>; 现在收到 DAPI 一处.
const char* DBaseAPI::strerror_msg(DInt32 errnum)
{
    switch (errnum)
    {
        case 0:
            return "Success";
#ifdef EPERM
        case EPERM:
            return "Operation not permitted";
#endif
#ifdef ENOENT
        case ENOENT:
            return "No such file or directory";
#endif
#ifdef ESRCH
        case ESRCH:
            return "No such process";
#endif
#ifdef EINTR
        case EINTR:
            return "Interrupted system call";
#endif
#ifdef EIO
        case EIO:
            return "Input/output error";
#endif
#ifdef ENXIO
        case ENXIO:
            return "No such device or address";
#endif
#ifdef E2BIG
        case E2BIG:
            return "Argument list too long";
#endif
#ifdef ENOEXEC
        case ENOEXEC:
            return "Exec format error";
#endif
#ifdef EBADF
        case EBADF:
            return "Bad file descriptor";
#endif
#ifdef ECHILD
        case ECHILD:
            return "No child processes";
#endif
#ifdef EAGAIN
        case EAGAIN:
            return "Resource temporarily unavailable";
#endif
#ifdef ENOMEM
        case ENOMEM:
            return "Out of memory";
#endif
#ifdef EACCES
        case EACCES:
            return "Permission denied";
#endif
#ifdef EFAULT
        case EFAULT:
            return "Bad address";
#endif
#ifdef EBUSY
        case EBUSY:
            return "Resource busy";
#endif
#ifdef EEXIST
        case EEXIST:
            return "File exists";
#endif
#ifdef EXDEV
        case EXDEV:
            return "Cross-device link";
#endif
#ifdef ENODEV
        case ENODEV:
            return "No such device";
#endif
#ifdef ENOTDIR
        case ENOTDIR:
            return "Not a directory";
#endif
#ifdef EISDIR
        case EISDIR:
            return "Is a directory";
#endif
#ifdef EINVAL
        case EINVAL:
            return "Invalid argument";
#endif
#ifdef ENFILE
        case ENFILE:
            return "Too many open files in system";
#endif
#ifdef EMFILE
        case EMFILE:
            return "Too many open files";
#endif
#ifdef ENOTTY
        case ENOTTY:
            return "Inappropriate I/O control operation";
#endif
#ifdef EFBIG
        case EFBIG:
            return "File too large";
#endif
#ifdef ENOSPC
        case ENOSPC:
            return "No space left on device";
#endif
#ifdef ESPIPE
        case ESPIPE:
            return "Illegal seek";
#endif
#ifdef EROFS
        case EROFS:
            return "Read-only file system";
#endif
#ifdef EMLINK
        case EMLINK:
            return "Too many links";
#endif
#ifdef EPIPE
        case EPIPE:
            return "Broken pipe";
#endif
#ifdef EDOM
        case EDOM:
            return "Numerical argument out of domain";
#endif
#ifdef ERANGE
        case ERANGE:
            return "Numerical result out of range";
#endif
#ifdef EDEADLK
        case EDEADLK:
            return "Resource deadlock avoided";
#endif
#ifdef ENAMETOOLONG
        case ENAMETOOLONG:
            return "File name too long";
#endif
#ifdef ENOSYS
        case ENOSYS:
            return "Function not implemented";
#endif
#ifdef ENOTEMPTY
        case ENOTEMPTY:
            return "Directory not empty";
#endif
#ifdef ECONNRESET
        case ECONNRESET:
            return "Connection reset by peer";
#endif
#ifdef ETIMEDOUT
        case ETIMEDOUT:
            return "Connection timed out";
#endif
#ifdef ECONNREFUSED
        case ECONNREFUSED:
            return "Connection refused";
#endif
#ifdef EHOSTUNREACH
        case EHOSTUNREACH:
            return "No route to host";
#endif
#ifdef ENETUNREACH
        case ENETUNREACH:
            return "Network unreachable";
#endif
#ifdef ENETDOWN
        case ENETDOWN:
            return "Network is down";
#endif
#ifdef ENETRESET
        case ENETRESET:
            return "Network dropped connection on reset";
#endif
#ifdef ECONNABORTED
        case ECONNABORTED:
            return "Connection aborted";
#endif
#ifdef EADDRINUSE
        case EADDRINUSE:
            return "Address already in use";
#endif
#ifdef EADDRNOTAVAIL
        case EADDRNOTAVAIL:
            return "Cannot assign requested address";
#endif
#ifdef ENOTSOCK
        case ENOTSOCK:
            return "Socket operation on non-socket";
#endif
#ifdef EISCONN
        case EISCONN:
            return "Already connected";
#endif
#ifdef ENOTCONN
        case ENOTCONN:
            return "Not connected";
#endif
#ifdef EMSGSIZE
        case EMSGSIZE:
            return "Message too long";
#endif
#ifdef EPROTOTYPE
        case EPROTOTYPE:
            return "Protocol wrong type for socket";
#endif
#ifdef ENOPROTOOPT
        case ENOPROTOOPT:
            return "Protocol option not available";
#endif
#ifdef EPROTONOSUPPORT
        case EPROTONOSUPPORT:
            return "Protocol not supported";
#endif
#ifdef EAFNOSUPPORT
        case EAFNOSUPPORT:
            return "Address family not supported";
#endif
#ifdef EOPNOTSUPP
        case EOPNOTSUPP:
            return "Operation not supported";
#endif
#ifdef EINPROGRESS
        case EINPROGRESS:
            return "Operation in progress";
#endif
#ifdef EALREADY
        case EALREADY:
            return "Operation already in progress";
#endif
        default:
            return "Unknown error";
    }
}

DUInt64 DBaseAPI::GetCPUTimeMs()
{
#if defined(BUILD_FOR_WINDOWS)
    FILETIME ftCreation, ftExit, ftKernel, ftUser;
    if (!::GetProcessTimes(::GetCurrentProcess(), &ftCreation, &ftExit, &ftKernel, &ftUser))
    {
        return 0;
    }
    // FILETIME 单位 100ns; user + kernel 累加除 10000 -> 毫秒.
    DUInt64 kt = ((DUInt64)ftKernel.dwHighDateTime << 32) | ftKernel.dwLowDateTime;
    DUInt64 ut = ((DUInt64)ftUser.dwHighDateTime << 32) | ftUser.dwLowDateTime;
    return (kt + ut) / 10000ULL;
#else
    struct rusage ru = {};
    if (::getrusage(RUSAGE_SELF, &ru) != 0) return 0;
    return (DUInt64)ru.ru_utime.tv_sec * 1000ULL + (DUInt64)ru.ru_utime.tv_usec / 1000ULL +
           (DUInt64)ru.ru_stime.tv_sec * 1000ULL + (DUInt64)ru.ru_stime.tv_usec / 1000ULL;
#endif
}
