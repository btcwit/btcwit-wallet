//
//  DProcess.h
//
//  Created by BTCWit Contributors on 07/20/2021 for Dream.
//  Copyright 2021. All rights reserved.
//
//  当前进程的运行时信息. 进程 ID / 路径 / 内存 / CPU. 跨平台.
//  2026-09 加 DChildProcess: 跨平台子进程 (spawn / 管道 / wait / kill), 见下.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Base/DString.h"

enum DRUNTIME_INFO_DATA
{
    // 预留扩展枚举 (空).
};

// ----------------------------------------------------------------------------
// DProcess — 当前进程信息查询. 全静态.
//
// 作用: 给上层应用拿 PID / exe 路径 / cwd / 内存占用. 跨 Win/POSIX.
// 实现:
//   - MyPid/GetPID: Win 调 GetCurrentProcessId, POSIX 调 getpid.
//   - GetCurProcessPath: Win 调 GetModuleFileName(NULL), POSIX 读
//     /proc/self/exe (Linux) 或 _NSGetExecutablePath (macOS).
//   - GetWorkingSetMemory: 走 DBaseAPI::GetWorkingSetBytes (Win
//     GetProcessMemoryInfo, macOS task_info, Linux /proc/self/statm).
//   - GetUptime: 进程已运行的秒数 (浮点, 含小数).
// 例:
//   DPrintf("pid=%d, mem=%u MB, uptime=%.2f s\n",
//           DProcess::MyPid(),
//           DProcess::GetWorkingSetMemory() / (1024*1024),
//           DProcess::GetUptime());
// ----------------------------------------------------------------------------
class DAPI DProcess
{
public:
    // 当前进程 ID. 同 GetPID, 名字 alias.
    static DInt32 MyPid();

public:
    // 可执行文件的绝对路径 (例: "/usr/bin/myapp" 或 "C:\\bin\\myapp.exe").
    static DStringA GetCurProcessPath();
    // 当前工作目录 (cwd, 受 chdir 影响).
    static DStringA GetCurWorkingDir();
    // 当前进程 working set 内存占用 (字节). 失败返 0.
    // DUInt64: >4GB 进程的 RSS 不会被截断 (审计)。
    static DUInt64 GetWorkingSetMemory();
    // 进程已运行秒数 (浮点, 1ms 精度). 例: 12.345s.
    static DDouble GetUptime();
    // 已用 CPU 时间 (毫秒, user + kernel 累计).
    // DUInt64: 累计 CPU 毫秒不会在 ~49.7 天后回绕 (审计)。
    static DUInt64 GetRuntimeUsage();
    // 同 MyPid.
    static DUInt32 GetPID();
    // 父进程 ID (Win 走 CreateToolhelp32Snapshot / NtQuery, POSIX 走 getppid, 统一经 DBaseAPI::GetParentPid).
    static DUInt32 GetPPID();

public:
    // 把一个 argv 元素按 **MSVC CRT 的命令行解析规则** 引号化, 使子进程 CRT 拆出来的
    // argv[i] 与传入的一模一样 (规则见 MSDN "Parsing C Command-Line Arguments"):
    //   - 不含空白 (空格/Tab/换行) 与引号的非空参数原样返回 —— 不多加引号, 因为 cmd.exe /c
    //     会对"首尾引号"做二次处理, 无谓的引号会改变 cmd 的行为;
    //   - 否则整体加双引号; 参数内的引号写成 \"; **紧跟引号 (含收尾引号) 之前**的每个反斜杠
    //     翻倍, 其它位置的反斜杠原样 (它们没有转义含义);
    //   - 空串 → "" (两个引号).
    // 纯字符串函数, 三平台都编 (方便单测); 只有 Windows 的 CreateProcessW 路径真正用它.
    // 例: hello → hello | hello world → "hello world" | a"b → "a\"b" | C:\my path\ → "C:\my path\\"
    static DStringA QuoteArgWin(const DStringA& arg);
    // argv[0..argc) 逐个 QuoteArgWin 后用单个空格拼成 CreateProcessW 的 lpCommandLine.
    // 例: {cmd.exe, /c, echo hello} → cmd.exe /c "echo hello"
    static DStringA BuildCmdLineWin(const DStringA* argv, DInt32 argc);
    // 反过来: 按 MSVC CRT (UCRT) 的规则把一整条命令行拆成 argv —— 普通 MSVC 程序的 main 拿到的就是这个;
    // Windows 的 no-CRT 入口 (Allocator/DCRTExeEntry.cpp) 靠它给 main 造 argv. 规则:
    //   - argv[0] (程序名): 引号只当开关, 反斜杠不转义, 引号外遇到空格/Tab 结束; 行首就是空白时为空串.
    //   - 其余参数以空格/Tab 分隔. 2n 个反斜杠 + 引号 → n 个反斜杠, 引号是开关;
    //     2n+1 个 → n 个 + 字面引号; 不挨引号的反斜杠原样; 引号里连着两个引号 ("") → 一个字面引号, 仍在引号里.
    //   CommandLineToArgvW 在 "" 与程序名的拆法上跟 CRT 不同 (而且在 shell32 里), 所以不用它.
    // 特殊字符只有 ASCII 的空格/Tab/反斜杠/引号, 所以直接拆 UTF-8 字节 (多字节序列里没有 < 0x80 的字节).
    // 两遍: buf 传 NULL 只计数 (argv 也不写) —— 返参数个数 n (>= 1), *pBufBytes = buf 所需字节数
    // (含各参数结尾的 0); 再传 n+1 格的 argv (末格写 NULL) 与这么大的 buf 真拆. line 为 NULL 当空行.
    // 纯字符串函数, 三平台都编 (方便单测).
    // 例: x "a b" c\"d → {x, a b, c"d} | x "D:\dir\\" y → {x, D:\dir\, y} | x "D:\dir\" y → {x, D:\dir" y}
    static DInt32 SplitCmdLineWin(DCStr line, DChar** argv, DChar* buf, DSizeT* pBufBytes);

    D_DISALLOW_ALL_DEFAULT(DProcess)
};

// ----------------------------------------------------------------------------
// DChildProcess — 一个子进程 (对照 libuv uv_spawn 的**同步**子集, 2026-09).
//
// 与 Component/Process/DCmd::Run 的区别: argv **不经 shell** (无注入问题, 参数含空格/引号
// 也不用自己转义), stdin/stdout/stderr 三路各自可配 (继承 / 管道 / 丢弃 / stderr 并入
// stdout), 能拿退出码, 能超时, 能杀, 能改 cwd 与环境.
//
// 实现要点:
//   Windows — CreateProcessW + 匿名管道 (CreatePipe). 句柄继承只给需要的三个: 管道的
//     子进程端 / NUL / 复制出来的父进程 std 句柄都标 HANDLE_FLAG_INHERIT, 再通过
//     PROC_THREAD_ATTRIBUTE_HANDLE_LIST 精确列给 CreateProcessW —— 父进程里其它可继承句柄
//     (尤其是**并发 Start 时别的子进程的管道端**) 一个都不会漏进去, 否则读 stdout 会等不到
//     EOF. argv 按 QuoteArgWin 拼命令行; env 拼成排序的 UNICODE 环境块 (CREATE_UNICODE_
//     ENVIRONMENT, 双 NUL 结尾); 路径全是 UTF-8 进, 内部转 UTF-16.
//   POSIX — pipe(+CLOEXEC) + fork + execvp. 子进程侧只做 async-signal-safe 的事: setsid
//     (detached) / dup2 三路 / chdir / 信号处置复位 / execvp; 我方创建的 fd 全带 CLOEXEC,
//     exec 时自动关掉. exec 失败经一条 CLOEXEC 的错误管道把 errno 传回父进程 (Start 返 false
//     并给出错误串, 而不是"启动成功然后立刻退出 127").
//   两平台都不会因 stdin 被子进程提前关掉而收到 SIGPIPE (POSIX 写 stdin 时临时屏蔽 + 消化).
//
// 读写都是**阻塞**的: ReadStdout 在没有数据时挂起, 直到有数据或 EOF (返 0). 子进程同时往
// stdout 与 stderr 灌大量数据时, 单线程顺序读两路会死锁 (管道 64K 满了子进程就卡住) ——
// 用 Run(), 它 Windows 上开两个读线程, POSIX 上 poll 两路, 不会死锁.
//
// 不做的 (后续项): 与事件循环的异步集成 —— 子进程退出回调、管道接 Async/DAsyncPipe 做非阻塞
// 读写 —— 这批不做. 为此把管道端原样暴露 (GetStdinFd / GetStdoutFd / GetStderrFd /
// GetProcessHandle), 以后 DAsyncPipe 可以直接接管. 注意 Windows 当前是匿名管道 (同步 IO),
// 接 IOCP 时要换成 FILE_FLAG_OVERLAPPED 的命名管道 (libuv 的做法).
//
// 生命周期: 析构只关父进程这边的句柄, **不杀**子进程 (与 libuv 一致); 没 Wait 过的子进程
// POSIX 上会留僵尸直到父进程退出 (析构会顺手做一次非阻塞 waitpid 尽量回收). 线程安全:
// 同一对象的 WriteStdin / ReadStdout / ReadStderr 可以在**不同线程**同时各调各的 (Run 的
// Windows 实现就靠这个); 其它方法不做并发保护.
//
// 例:
//   DStringA argv[3] = { "cmd.exe", "/c", "dir" };          // POSIX: { "ls", "-l" }
//   DChildProcess::Options o;
//   o.argv = argv; o.argc = 3;
//   DStringA out, err; DInt32 code = 0;
//   if (DChildProcess::Run(o, &out, &err, &code, 5000)) DPrintf("exit=%d\n%s", code, out.GetStr());
//
//   DChildProcess cp;                                        // 手动一步步来 (要喂 stdin)
//   o.stdinMode = DChildProcess::Stdio_Pipe; o.stdoutMode = DChildProcess::Stdio_Pipe;
//   if (cp.Start(o)) { cp.WriteStdin(data, n); cp.CloseStdin(); while (cp.ReadStdout(buf, 4096) > 0) {...}
//                      cp.Wait(-1, &code); }
// ----------------------------------------------------------------------------
class DAPI DChildProcess
{
public:
    enum StdioMode
    {
        Stdio_Inherit = 0,   // 继承父进程对应的句柄/fd (父进程没有时给 NUL / /dev/null)
        Stdio_Pipe,          // 管道: 父进程用 WriteStdin / ReadStdout / ReadStderr 读写
        Stdio_Null,          // 丢弃: NUL (Win) / /dev/null (POSIX)
        Stdio_MergeToStdout  // 仅 stderr 可用: 与 stdout 指向同一个东西 (stdout 是管道就一起进管道)
    };

    struct DAPI Options
    {
        const DStringA* argv;  // argv[0] = 程序. 不经 shell. Win: CreateProcessW 按其规则搜索 (含 PATH,
                               //   可省 .exe); POSIX: execvp, 无 '/' 时搜 PATH. UTF-8.
        DInt32 argc;           // argv 个数 (>= 1)
        DStringA cwd;          // 子进程工作目录 (UTF-8). 空 = 继承父进程的.
        const DStringA* env;   // "KEY=VALUE" 数组 (UTF-8). NULL = 继承父进程整套环境; 非 NULL = 就这一套
                               //   (envCount 可为 0). Windows 上若缺 SYSTEMROOT / PATH / TEMP 等 11 个
                               //   系统必需变量 (libuv 同款清单), 自动从父进程补上, 否则很多程序起不来.
        DInt32 envCount;
        StdioMode stdinMode;  // 默认全部 Stdio_Inherit
        StdioMode stdoutMode;
        StdioMode stderrMode;  // 可用 Stdio_MergeToStdout
        DBool detached;        // Win: DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP (不共父进程控制台, 父的
                               //   Ctrl+C 不转发给它); POSIX: 子进程 setsid() 开新会话/进程组.
        DBool hideWindow;      // Win: CREATE_NO_WINDOW (GUI 父进程起 cmd.exe 之类不闪控制台黑框; detached
                               //   时无意义). POSIX 忽略.
        DSizeT maxOutputBytes;  // Run() 单路捕获字节上限 (0 = 不限; >0 时超出部分继续排空管道但截断丢弃, 防 OOM).
        Options();
    };

    DChildProcess();
    ~DChildProcess();

    // 启动. 失败返 false, 原因见 GetLastErrorStr() (含系统错误码与文本).
    // 同一对象只能 Start 一次 (再启动请新建对象).
    DBool Start(const Options& opts);
    DStringA GetLastErrorStr() const;

    // stdin 管道 (stdinMode == Stdio_Pipe 时有效). 阻塞写完 len 字节; 返写入字节数, 失败 (子进程已把
    // stdin 关了 / 没管道) 返 -1. 写完记得 CloseStdin(), 否则子进程 (cat / more / sort ...) 等不到 EOF.
    DInt32 WriteStdin(const DByte* p, DInt32 len);
    DVoid CloseStdin();

    // stdout / stderr 管道 (对应 mode == Stdio_Pipe 时有效). 阻塞读; 返读到的字节数 (>0), 0 = EOF
    // (子进程及其继承了该管道的后代都已关闭写端), -1 = 出错或没有管道.
    DInt32 ReadStdout(DByte* p, DInt32 cap);
    DInt32 ReadStderr(DByte* p, DInt32 cap);

    // 等子进程退出. timeoutMs: -1 = 无限, 0 = 只探一下. 退出返 true 并写 *exitCode (可空); 超时返 false
    // (子进程还在, 可以接着 Kill). 退出码: 正常退出 = 进程返回值; POSIX 被信号杀掉 = 128 + 信号号
    // (SIGKILL → 137, SIGTERM → 143); Windows 的 Kill 也用同样的两个数 (TerminateProcess 的退出码),
    // 两平台调用方看到的一样. 未 Start / Start 失败返 false.
    // 注意 Wait 不读管道: 子进程往没人读的管道写超过 64K 会卡住 (于是 Wait 超时) —— 要么先读完,
    // 要么用 Run().
    DBool Wait(DInt32 timeoutMs, DInt32* exitCode);
    // 杀子进程. POSIX: force ? SIGKILL : SIGTERM; Windows: 两者都是 TerminateProcess (没有优雅一说),
    // 退出码 force ? 137 : 143. 返 true = 信号已发出 (之后仍需 Wait 回收); 已退出/未启动返 false.
    DBool Kill(DBool force);
    // 子进程是否还活着 (未启动 / 已退出 = false). POSIX 上顺手回收已退出的子进程.
    DBool IsRunning();
    // 子进程 pid (未启动 = 0).
    DUInt32 GetPid() const;
    // 最近一次 Wait 成功拿到的退出码; 没拿到过 = -1.
    DInt32 GetExitCode() const;

    // 原始句柄, 给以后接事件循环 (DAsyncPipe) 用. 没有对应管道 = -1.
    //   Windows: 值是 HANDLE (匿名管道, 同步 IO); POSIX: 值是 fd (阻塞模式, 带 CLOEXEC).
    // 所有权仍在本对象 (析构会关), 别自己 close.
    DInt64 GetStdinFd() const;
    DInt64 GetStdoutFd() const;
    DInt64 GetStderrFd() const;
    // Windows: 进程 HANDLE (可 WaitForSingleObject); POSIX: pid. 未启动 = -1.
    DInt64 GetProcessHandle() const;

    // 便利: 起进程 + 同时收完 stdout 与 stderr + 等退出, 一步到位, **两路管道同时读不死锁**
    // (Windows 每路一个读线程, POSIX 单线程 poll 两路).
    //   - outStdout 非空 → 强制 stdoutMode = Stdio_Pipe 并收进去; 空则按 opts 的 mode 来 (管道则读掉丢弃).
    //   - outStderr 非空 → 同上 (但 opts.stderrMode == Stdio_MergeToStdout 时尊重合并, outStderr 留空).
    //   - opts.stdinMode == Stdio_Pipe 时 Start 后立即关掉 stdin (子进程看到 EOF); 要喂数据请手动 Start.
    //   - timeoutMs: -1 = 无限. 超时 → Kill(true) + 回收, 返 false, 已收到的输出与退出码 (137) 照样写出.
    //   - 读管道出错 (poll / read 失败, 不是 EOF) → 结束并回收子进程, 返 false: 输出不完整就不算成功 (台账 §2.20).
    //     Windows 上孙进程攥着管道、1 秒后被 CancelSynchronousIo 掐断的那种按设计不算出错 (输出到此为止, 照常返回).
    // 返 true = 子进程在时限内自然退出 (*exitCode 有效). Start 失败也返 false (*exitCode = -1).
    static DBool Run(const Options& opts, DStringA* outStdout, DStringA* outStderr, DInt32* exitCode, DInt32 timeoutMs);

    // 测试专用 (台账 §2.20): 让接下来的第一次读管道 (ReadStdout / ReadStderr / Run 内部) 返回错误, 两种构建都生效 ——
    // 用来验"读出错 → Run 返 false、不把截断的输出当成功"。on=false 撤销还没用掉的那一次。平时别调。
    static DVoid TestFailNextRead(DBool on);

    // libuv 1.53.0 观测指标: 累计通过 POSIX posix_spawn 快路径成功启动的子进程次数 (Windows 恒为 0)。
    static DUInt64 GetPosixSpawnCount();

    D_DISALLOW_COPY_AND_ASSIGN(DChildProcess)

private:
    DVoid CloseStdout();
    DVoid CloseStderr();
    DVoid CloseAll();
    DVoid SetError(const DChar* what, DUInt32 sysErr);

    DUInt32 m_pid;
    DInt32 m_exitCode;
    DBool m_started;
    DBool m_exited;  // 已 Wait 到 (Win: 进程 signaled 并取到退出码; POSIX: waitpid 已回收)
    DStringA m_lastError;
#if defined(BUILD_FOR_WINDOWS)
    // Win HANDLE 用 opaque 指针, 本头不见 windows.h (目标 1 纯度, 同 DThread.h 的做法).
    DVoid* m_hProcess;
    DVoid* m_hStdin;   // 父进程持有的管道端 (写)
    DVoid* m_hStdout;  // 父进程持有的管道端 (读)
    DVoid* m_hStderr;
#else
    DInt32 m_fdStdin;
    DInt32 m_fdStdout;
    DInt32 m_fdStderr;
#endif
};
