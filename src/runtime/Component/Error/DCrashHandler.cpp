//
//  DCrashHandler.cpp
//
//  Fatal-signal crash dump. Phase 3 把 backtrace / write / _exit / open
//  全搬到 DAPI; 这里只剩 dump 编排 + async-signal-safe number formatting.
//
//  设计:
//    - POSIX: signal() 注册 + DBaseAPI::CaptureBacktrace + DumpBacktraceToFd
//      (后者内部走 backtrace_symbols_fd, 是 async-signal-safe).
//    - Win:   SetUnhandledExceptionFilter / signal 注册 + CaptureStackBackTrace
//      via DAPI. DbgHelp 在异常 ctx 内调脆, 只输出 hex 地址 (DAPI 内部已处理).
//

#include "DCrashHandler.h"
#include "Base/DAPI.h"
#include "Base/DStdLib.h"
#include "Base/DAtomic.h"


// 静态状态. 多线程 crash 同时撞 — 第一个独占输出 (atomic CAS), 后续直接
// _exit. 不用 mutex (async-signal-unsafe).
static DAtomInt32 g_installed = 0;
static DAtomInt32 g_inHandler = 0;  // CAS 0→1 抢入
static char g_logPath[512] = { 0 };
static DAtomPtr g_breadcrumbHook = 0;

static DUInt32 _StrLen(const char* s)
{
    DUInt32 n = 0;
    while (s[n])
        n++;
    return n;
}

static DVoid _Puts(DInt32 fd, const char* s)
{
    DBaseAPI::FileWriteRaw(fd, s, _StrLen(s));
}

// async-signal-safe dec u32 → buf. 返起点.
// 注: INT32_MIN = -2147483648; -v overflows. 用 64-bit 临时 cast 安全.
static const char* _DecI32(DInt32 v, char buf[16])
{
    buf[15] = 0;
    DInt32 i = 14;
    DBool neg = false;
    DInt64 v64 = (DInt64)v;
    if (v64 < 0)
    {
        neg = true;
        v64 = -v64;
    }
    if (v64 == 0) buf[i--] = '0';
    while (v64 > 0 && i >= 0)
    {
        buf[i--] = (char)('0' + (v64 % 10));
        v64 /= 10;
    }
    if (neg && i >= 0) buf[i--] = '-';
    return &buf[i + 1];
}

static const char* _SigName(DInt32 sig)
{
    if (sig == DBaseAPI::D_SIGSEGV) return "SIGSEGV";
    if (sig == DBaseAPI::D_SIGABRT) return "SIGABRT";
    if (sig == DBaseAPI::D_SIGFPE) return "SIGFPE";
    if (sig == DBaseAPI::D_SIGILL) return "SIGILL";
    if (sig == DBaseAPI::D_SIGINT) return "SIGINT";
    if (sig == DBaseAPI::D_SIGTERM) return "SIGTERM";
    return "UNKNOWN";
}

// Open dump target. g_logPath 空时返 stderr fd; 否则 open append 给的文件.
// Win 分支历史上硬返 stderr 让 DTestCrashHandler::DumpNow 给了路径还是冒到 CI
// 日志; 改走 DBaseAPI::FileOpenRW (Win 上 ::CreateFileW), 测试 (非真信号
// handler) 上下文安全.
static DInt32 _OpenLog()
{
    if (g_logPath[0] == 0) return DBaseAPI::GetStderrFd();
    DInt32 fd = DBaseAPI::FileOpenRW(g_logPath, D_FILE_WRONLY | D_FILE_CREAT | D_FILE_APPEND);
    return fd >= 0 ? fd : DBaseAPI::GetStderrFd();
}

static DVoid _DumpBacktrace(DInt32 fd, DInt32 sig, const char* reason)
{
    char buf[32];
    _Puts(fd, "\n=== DCrashHandler ===\n");
    if (reason)
    {
        _Puts(fd, "reason: ");
        _Puts(fd, reason);
        _Puts(fd, "\n");
    }
    _Puts(fd, "signal: ");
    _Puts(fd, _SigName(sig));
    _Puts(fd, " (");
    _Puts(fd, _DecI32(sig, buf));
    _Puts(fd, ")\n");

    DVoid* frames[32];
    DInt32 n = DBaseAPI::CaptureBacktrace(frames, 32);
    _Puts(fd, "backtrace:\n");
    if (n > 0)
    {
        DBaseAPI::DumpBacktraceToFd(fd, frames, n);
    }
    else
    {
        _Puts(fd, "  <unavailable>\n");
    }
    _Puts(fd, "=== end ===\n");
}

static DVoid _SignalHandler(DInt32 sig)
{
    // 多线程同时 crash — CAS 抢占, 第一个独占 dump. DAtomCmpXchg32 是 lock-
    // free (Win InterlockedCompareExchange / x86 lock cmpxchg / ARM ldrex-strex),
    // 在 signal handler ctx 内安全 (无 malloc / mutex).
    DInt32 expected = 0;
    if (!DAtomCmpXchg32(&g_inHandler, &expected, 1))
    {
        // 已有线程在 dump — 直接退出 (不再次写文件免 garble).
        DBaseAPI::ProcessExitImmediate(128 + sig);
    }

    DInt32 fd = _OpenLog();
    _DumpBacktrace(fd, sig, NULL);
    if (fd != DBaseAPI::GetStderrFd()) DBaseAPI::FileCloseFd(fd);

    // 复位 SIG_DFL + 重 raise — 让 OS 走默认行为 (core dump / 终止).
    DBaseAPI::signal_register(sig, (DBaseAPI::DSignalHandler)0);
    DBaseAPI::raise_signal(sig);
}

DVoid DCrashHandler::Install(DCStr logPath)
{
    if (logPath != NULL)
    {
        DUInt32 n = DStdLib::strlen(logPath);
        if (n >= DSizeOf(g_logPath)) n = DSizeOf(g_logPath) - 1;
        for (DUInt32 i = 0; i < n; i++)
            g_logPath[i] = logPath[i];
        g_logPath[n] = 0;
    }
    else
    {
        g_logPath[0] = 0;
    }

    DBaseAPI::signal_register(DBaseAPI::D_SIGSEGV, _SignalHandler);
    DBaseAPI::signal_register(DBaseAPI::D_SIGABRT, _SignalHandler);
    DBaseAPI::signal_register(DBaseAPI::D_SIGFPE, _SignalHandler);
    DBaseAPI::signal_register(DBaseAPI::D_SIGILL, _SignalHandler);
    DAtomStore32(&g_installed, 1);
}

DVoid DCrashHandler::Uninstall()
{
    DBaseAPI::signal_register(DBaseAPI::D_SIGSEGV, (DBaseAPI::DSignalHandler)0);
    DBaseAPI::signal_register(DBaseAPI::D_SIGABRT, (DBaseAPI::DSignalHandler)0);
    DBaseAPI::signal_register(DBaseAPI::D_SIGFPE, (DBaseAPI::DSignalHandler)0);
    DBaseAPI::signal_register(DBaseAPI::D_SIGILL, (DBaseAPI::DSignalHandler)0);
    DAtomStore32(&g_installed, 0);
    DAtomStore32(&g_inHandler, 0);
    g_logPath[0] = 0;
}

DVoid DCrashHandler::DumpNow(DCStr reason)
{
    DInt32 fd = _OpenLog();
    _DumpBacktrace(fd, 0, reason);
    if (fd != DBaseAPI::GetStderrFd()) DBaseAPI::FileCloseFd(fd);
}

DBool DCrashHandler::IsInstalled()
{
    return DAtomLoad32(&g_installed) != 0;
}

DVoid DCrashHandler::SetBreadcrumbHook(BreadcrumbHookFn fn)
{
    DAtomStorePtr(&g_breadcrumbHook, (DVoid*)(DSizeT)fn);
}

DVoid DCrashHandler::TraceBreadcrumb(DCStr category, DCStr action, DCStr detail)
{
    BreadcrumbHookFn fn = (BreadcrumbHookFn)(DSizeT)DAtomLoadPtr(&g_breadcrumbHook);
    if (fn != NULL) fn(category, action, detail);
}
