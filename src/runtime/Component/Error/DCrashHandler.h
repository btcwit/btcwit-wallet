//
//  DCrashHandler.h
//
//  Fatal-signal crash 自动 dump (SIGSEGV / SIGABRT / SIGFPE / SIGILL / SIGBUS):
//    - 安装 sigaction (POSIX) 或 SetUnhandledExceptionFilter (Win)
//    - crash 时打印 stderr: signal name + backtrace (POSIX backtrace / Win
//      CaptureStackBackTrace)
//    - 可选: 写到 caller 指定 log file (async-signal-unsafe write 走 raw
//      write() syscall, 不经 stdio buffer)
//    - dump 完恢复 SIG_DFL 重新 raise — 让 OS 出 core dump (默认行为不打断)
//
//  局限:
//    - backtrace 内 malloc / printf 不 async-signal-safe. POSIX backtrace()
//      本身有 malloc, 严格场景不应在 SIGSEGV 内调; 这里实用主义 —
//      生产事故 99% 场景能跑出 trace 比"理论 100% 安全但什么都没有"强.
//    - 符号化 (addr → function name) 依赖 backtrace_symbols, glibc 提供;
//      static link 时符号可能不全, 仍能拿到 hex 地址给 addr2line 用.
//
//  用法 (main 起点):
//    int main() {
//      DCrashHandler::Install("/tmp/myapp.crash");   // dump 到 file (NULL=stderr)
//      ...
//    }
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"


class DAPI DCrashHandler
{
public:
    // 安装所有 fatal-signal trap. logPath = NULL → stderr; 否则 append 到
    // 指定文件 (用 open O_APPEND, async-signal-safe).
    // 重复 Install 会覆盖 previous logPath.
    static DVoid Install(DCStr logPath = NULL);

    // 卸载所有 trap, 复位 SIG_DFL.
    static DVoid Uninstall();

    // 手动触发 dump (不引发崩溃) — 调试用.
    static DVoid DumpNow(DCStr reason);

    // 是否已安装.
    static DBool IsInstalled();

    // 面包屑轨迹钩子 (供上层 SDK/LPCrash 注入, 使 DreamUI/DWebView、Client、Web3 等底层模块自动上报最后执行的动作).
    typedef DVoid (*BreadcrumbHookFn)(DCStr category, DCStr action, DCStr detail);
    static DVoid SetBreadcrumbHook(BreadcrumbHookFn fn);
    static DVoid TraceBreadcrumb(DCStr category, DCStr action, DCStr detail = NULL);
};
