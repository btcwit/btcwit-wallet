//
//  DProcess.cpp
//
//  Created by BTCWit Contributors on 07/20/2021 for Dream.
//  Copyright 2021. All rights reserved.
//

#include "DProcess.h"
#include "Base/DMemAlloc.h"
#include "Base/DStdLib.h"
#include "Base/DTime.h"
#include "Base/DError.h"
#include "Base/DUTF8.h"
#include "Base/DThread.h"
#include "Base/DAtomic.h"  // TestFailNextRead 的故障标志 (Windows 上 Run 的两个读线程会同时取)
#include "Base/DAPI_Native.h"

#if !defined(BUILD_FOR_WINDOWS)
// <sys/wait.h> (waitpid / WIFEXITED …) 与 Darwin 的 <crt_externs.h> 都已收进 DAPI_Unix.h, 经 DAPI_Native.h 取;
// 本文件不再直接 include 系统头 (Base 三大目标 ①②, check_layers.sh R8; 台账 §1.16).
#if defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
// macOS 的 environ 不给动态库用 (libDream.dylib 里引用 _environ 链接不过), 要走 _NSGetEnviron() —— libuv 同款.
#define D_ENVIRON (*_NSGetEnviron())
#else
extern char** environ;
#define D_ENVIRON environ
#endif
#if !defined(NSIG)
#define NSIG 65  // 信号处置复位的上界; 平台没定义时按 Linux 的来, 多出来的号 sigaction 返 EINVAL 无害.
#endif
#endif

// 进程内存 / CPU 时间的平台分支已收到 DBaseAPI::GetWorkingSetBytes /
// GetCPUTimeMs (DAPI.cpp 内部 #include <sys/resource.h> / <psapi.h>);
// DProcess.cpp 不再直接 include 平台头.

// 进程启动时刻（CLOCK_MONOTONIC ns / QPC ns）。在静态初始化期提前记录基线，并辅以原子 CAS 懒兜底，
// 既避免首次调用 GetUptime() 恒返 0，也兼容 Windows /Zc:threadSafeInit- 无锁并发安全。
static DAtomInt64 s_processStartNs = 0;
static DAtomInt64 s_posixSpawnCount = 0;

static DUInt64 g_processStartNs()
{
    DInt64 v = DAtomLoad64(&s_processStartNs);
    if (v != 0) return (DUInt64)v;
    DUInt64 now = DBaseAPI::MonotonicNs();
    if (now == 0) now = 1;
    if (DAtomCAS64(&s_processStartNs, 0, (DInt64)now)) return now;
    return (DUInt64)DAtomLoad64(&s_processStartNs);
}

struct _DProcessStartEagerInit
{
    _DProcessStartEagerInit()
    {
        (void)g_processStartNs();
    }
};
static _DProcessStartEagerInit s_processStartEagerInit;

/////////////////////////////////////////////////////////////////////////////
// DProcess

DInt32 DProcess::MyPid()
{
#if defined(BUILD_FOR_WINDOWS)
    return DWinAPI_GetCurrentProcessId();
#else
    return DUNIX_API_getpid();
#endif
}


DStringA DProcess::GetCurProcessPath()
{
    DStringA strRet;
#if defined(BUILD_FOR_WINDOWS)
    DWORD cap = MAX_PATH;
    while (cap <= 32768)
    {
        DWChar* buf = (DWChar*)DALLOC((DSizeT)cap * sizeof(DWChar));
        if (buf == NULL) break;
        DWORD n = DWinAPI_GetModuleFileNameW(NULL, (LPWSTR)buf, cap);
        if (n == 0)
        {
            DFREE(buf);
            break;
        }
        if (n < cap)
        {
            DString s;
            s = buf;
            strRet = s.ToUTF8();
            DFREE(buf);
            break;
        }
        DFREE(buf);
        cap *= 2;
    }
#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    // macOS 没有 /proc: 可执行路径 (DBaseAPI::GetExePathDarwin, 即 _NSGetExecutablePath) 可能是相对/含符号链接的,
    // realpath 规范化 (审计 R3.15)
    char buf[4096];
    if (DBaseAPI::GetExePathDarwin(buf, (DInt32)sizeof(buf)) > 0)
    {
        char real[4096];
        if (DUNIX_API_realpath(buf, real) != NULL)
            strRet = real;
        else
            strRet = buf;
    }
#else
    char buf[4096];
    ssize_t n = DUNIX_API_readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n > 0 && (size_t)n < sizeof(buf) - 1)
    {
        buf[n] = '\0';
        strRet = buf;
    }
    else if (n >= (ssize_t)(sizeof(buf) - 1))
    {
        size_t cap = 8192;
        while (cap <= 65536)
        {
            char* dyn = (char*)DALLOC(cap);
            if (dyn == NULL) break;
            ssize_t dn = DUNIX_API_readlink("/proc/self/exe", dyn, cap - 1);
            if (dn > 0 && (size_t)dn < cap - 1)
            {
                dyn[dn] = '\0';
                strRet = dyn;
                DFREE(dyn);
                break;
            }
            DFREE(dyn);
            if (dn <= 0) break;
            cap *= 2;
        }
    }
#endif
    return strRet;
}

DStringA DProcess::GetCurWorkingDir()
{
    DStringA strRet;
#if defined(BUILD_FOR_WINDOWS)
    DWORD needed = DWinAPI_GetCurrentDirectoryW(0, NULL);
    if (needed > 0)
    {
        DWChar* buf = (DWChar*)DALLOC((DSizeT)(needed + 1) * sizeof(DWChar));
        if (buf == NULL) return strRet;
        DWORD n = DWinAPI_GetCurrentDirectoryW(needed + 1, (LPWSTR)buf);
        if (n > 0 && n < needed + 1)
        {
            DString s;
            s = buf;
            strRet = s.ToUTF8();
        }
        DFREE(buf);
    }
#else
    char buf[4096];
    if (DUNIX_API_getcwd(buf, sizeof(buf)) != NULL)
    {
        strRet = buf;
    }
    else
    {
        // 应对超出 4096 字节的超长 cwd
        size_t cap = 8192;
        while (cap <= 65536)
        {
            char* dyn = (char*)DALLOC(cap);
            if (dyn == NULL) break;
            if (DUNIX_API_getcwd(dyn, cap) != NULL)
            {
                strRet = dyn;
                DFREE(dyn);
                break;
            }
            DFREE(dyn);
            cap *= 2;
        }
    }
#endif
    return strRet;
}

// 当前进程的常驻内存 (resident set size, 字节)
DUInt64 DProcess::GetWorkingSetMemory()
{
    return DBaseAPI::GetWorkingSetBytes();  // 不再截断到 32 位 (审计)
}

// 进程启动至今的墙钟秒数（含小数）
DDouble DProcess::GetUptime()
{
    DUInt64 startNs = g_processStartNs();
    DUInt64 nowNs = DBaseAPI::MonotonicNs();
    if (nowNs <= startNs) return 0.0;
    return (DDouble)(nowNs - startNs) / 1.0e9;
}

// 累计的 user + kernel CPU 时间 (毫秒)
DUInt64 DProcess::GetRuntimeUsage()
{
    return DBaseAPI::GetCPUTimeMs();  // 不再截断到 32 位 (审计)
}

DUInt32 DProcess::GetPID()
{
    return MyPid();
}

DUInt32 DProcess::GetPPID()
{
    return DBaseAPI::GetParentPid();
}

// MSVC CRT 命令行规则 (三平台都编, 见头注释). 反斜杠先攒着 (slashes), 碰到引号才知道要不要翻倍:
// 引号前 n 个反斜杠写成 2n+1 个 (2n 个还原成 n 个字面反斜杠, 再 1 个转义引号); 收尾引号前同理写 2n 个;
// 其它位置的反斜杠原样.
DStringA DProcess::QuoteArgWin(const DStringA& arg)
{
    if (!arg.IsEmpty() && arg.FindOneOf(" \t\r\n\v\"") < 0) return arg;

    DStringA out('"', 1);
    DInt32 slashes = 0;
    const DChar* p = arg.GetStr();
    for (; *p != 0; ++p)
    {
        if (*p == '\\')
        {
            slashes++;
        }
        else if (*p == '"')
        {
            if (slashes > 0) out += DStringA('\\', slashes * 2);
            slashes = 0;
            out += "\\\"";
        }
        else
        {
            if (slashes > 0) out += DStringA('\\', slashes);
            slashes = 0;
            out += *p;
        }
    }
    if (slashes > 0) out += DStringA('\\', slashes * 2);
    out += '"';
    return out;
}

DStringA DProcess::BuildCmdLineWin(const DStringA* argv, DInt32 argc)
{
    DStringA cmd;
    if (argv == NULL) return cmd;
    for (DInt32 i = 0; i < argc; ++i)
    {
        if (i > 0) cmd += ' ';
        cmd += QuoteArgWin(argv[i]);
    }
    return cmd;
}

// 照 UCRT 的 parse_command_line 写 (规则见头注释); 计数与真拆共用一份代码, fill 为假时只数不写.
// 程序名与其它参数分两段, 规则不同: 程序名里引号只当开关、反斜杠不转义 —— CRT 原样如此.
DInt32 DProcess::SplitCmdLineWin(DCStr line, DChar** argv, DChar* buf, DSizeT* pBufBytes)
{
    const DBool fill = (argv != NULL && buf != NULL);
    DCStr p = (line != NULL) ? line : "";
    DChar* out = buf;
    DSizeT bytes = 0;
    DInt32 argc = 0;

    // argv[0]: 程序名
    if (fill) argv[argc] = out;
    argc++;
    DBool inQuotes = false;
    for (;; ++p)
    {
        if (*p == '"')
        {
            inQuotes = !inQuotes;
            continue;
        }
        if (*p == 0 || (!inQuotes && (*p == ' ' || *p == '\t'))) break;
        if (fill) *out++ = *p;
        bytes++;
    }
    if (fill) *out++ = 0;
    bytes++;

    // 其余参数
    for (;;)
    {
        while (*p == ' ' || *p == '\t')
            ++p;
        if (*p == 0) break;
        if (fill) argv[argc] = out;
        argc++;
        inQuotes = false;
        for (;;)
        {
            // 先数反斜杠: 只有紧跟引号时才有转义含义
            DInt32 slashes = 0;
            while (*p == '\\')
            {
                ++p;
                ++slashes;
            }
            DBool copy = true;
            if (*p == '"')
            {
                if ((slashes & 1) == 0)
                {
                    if (inQuotes && p[1] == '"')
                    {
                        ++p;  // 引号里的 "": 跳过前一个, 后一个下面照抄成字面引号, 仍在引号里
                    }
                    else
                    {
                        copy = false;  // 引号开关本身不进参数
                        inQuotes = !inQuotes;
                    }
                }
                slashes /= 2;  // 奇数个时, 多出的那一个把引号转义成字面引号 (照抄)
            }
            for (; slashes > 0; --slashes)
            {
                if (fill) *out++ = '\\';
                bytes++;
            }
            if (*p == 0 || (!inQuotes && (*p == ' ' || *p == '\t'))) break;
            if (copy)
            {
                if (fill) *out++ = *p;
                bytes++;
            }
            ++p;
        }
        if (fill) *out++ = 0;
        bytes++;
    }
    if (fill) argv[argc] = NULL;
    if (pBufBytes != NULL) *pBufBytes = bytes;
    return argc;
}

/////////////////////////////////////////////////////////////////////////////
// DChildProcess

DChildProcess::Options::Options()
    : argv(NULL),
      argc(0),
      env(NULL),
      envCount(0),
      stdinMode(Stdio_Inherit),
      stdoutMode(Stdio_Inherit),
      stderrMode(Stdio_Inherit),
      detached(false),
      hideWindow(false),
      maxOutputBytes(0)
{
}

DChildProcess::DChildProcess() : m_pid(0), m_exitCode(-1), m_started(false), m_exited(false)
{
#if defined(BUILD_FOR_WINDOWS)
    m_hProcess = NULL;
    m_hStdin = NULL;
    m_hStdout = NULL;
    m_hStderr = NULL;
#else
    m_fdStdin = -1;
    m_fdStdout = -1;
    m_fdStderr = -1;
#endif
}

DChildProcess::~DChildProcess()
{
    CloseAll();
}

DStringA DChildProcess::GetLastErrorStr() const
{
    return m_lastError;
}

DUInt32 DChildProcess::GetPid() const
{
    return m_pid;
}

DInt32 DChildProcess::GetExitCode() const
{
    return m_exitCode;
}

DVoid DChildProcess::SetError(const DChar* what, DUInt32 sysErr)
{
    DStringA msg = DError::GetErrorStr(sysErr);
    msg.Trim();
    m_lastError.Format("%s failed: %u %s", what, (unsigned)sysErr, msg.GetStr());
}

// 测试注入: 让接下来的第一次读管道出错 (TestFailNextRead, 台账 §2.20)。原子交换取走 —— Windows 上 Run 的两个读线程
// 会同时来取, 只许一个拿到。
static DAtomInt32 s_failNextRead = 0;

static DBool _TakeReadFault()
{
    return DAtomExchange32(&s_failNextRead, 0) != 0;
}

DVoid DChildProcess::TestFailNextRead(DBool on)
{
    DAtomExchange32(&s_failNextRead, on ? 1 : 0);
}

// Run 共用的选项整理: 要收的那一路强制成管道, 输出串清空.
static DVoid _PrepareRunOptions(DChildProcess::Options* o, DStringA* outStdout, DStringA* outStderr)
{
    if (outStdout != NULL)
    {
        outStdout->Empty();
        o->stdoutMode = DChildProcess::Stdio_Pipe;
    }
    if (outStderr != NULL)
    {
        outStderr->Empty();
        if (o->stderrMode != DChildProcess::Stdio_MergeToStdout) o->stderrMode = DChildProcess::Stdio_Pipe;
    }
}

static const DInt32 D_CHILD_READ_CHUNK = 16384;

#if defined(BUILD_FOR_WINDOWS)

// ============================================================================
// Windows: CreateProcessW + 匿名管道 + PROC_THREAD_ATTRIBUTE_HANDLE_LIST
// ============================================================================
// 下面唯一直接 ::CreatePipe 的地方: DWinAPI 门面还没收这个 API (三件套待补, 本批不动 DAPI*); 其它 Win32
// 调用全走 DWinAPI_* 宏.

// libuv 同款: 调用方自己给 env 时, 这几个系统变量缺了就从父进程补 —— 没 SYSTEMROOT 很多程序连 DLL 都
// 找不到, 没 TEMP 的 cmd.exe 起不来.
static const DWChar* const s_requiredEnvWin[] = {
    u"HOMEDRIVE", u"HOMEPATH",   u"LOGONSERVER", u"PATH",        u"SYSTEMDRIVE", u"SYSTEMROOT",
    u"TEMP",      u"USERDOMAIN", u"USERNAME",    u"USERPROFILE", u"WINDIR",
};

struct _DWinEnvEntry
{
    DWChar* s;   // "KEY=VALUE", NUL 结尾, DALLOC
    DInt32 len;  // 不含 NUL
};

// 比较两条 "KEY=VALUE" 的 KEY (到 '=' 或串尾为止), ASCII 大小写不敏感, 其余按码元 —— 环境块要按
// 这个序排, 子进程的 GetEnvironmentVariable 才能二分查到.
static DInt32 _WinEnvKeyCmp(const DWChar* a, const DWChar* b)
{
    for (;;)
    {
        DWChar ca = *a, cb = *b;
        DBool ea = (ca == 0 || ca == '=');
        DBool eb = (cb == 0 || cb == '=');
        if (ea || eb)
        {
            if (ea && eb) return 0;
            return ea ? -1 : 1;
        }
        DWChar ua = (ca >= 'a' && ca <= 'z') ? (DWChar)(ca - 32) : ca;
        DWChar ub = (cb >= 'a' && cb <= 'z') ? (DWChar)(cb - 32) : cb;
        if (ua != ub) return ua < ub ? -1 : 1;
        a++;
        b++;
    }
}

static DBool _WinEnvHas(const _DWinEnvEntry* ents, DInt32 n, const DWChar* key)
{
    for (DInt32 i = 0; i < n; ++i)
        if (_WinEnvKeyCmp(ents[i].s, key) == 0) return true;
    return false;
}

// 拼 CREATE_UNICODE_ENVIRONMENT 用的环境块 (排序, 双 NUL 结尾). 返 DALLOC 的块, 调用方 DFREE.
static DWChar* _WinBuildEnvBlock(const DStringA* env, DInt32 envCount)
{
    const DInt32 nRequired = (DInt32)D_LengthOf(s_requiredEnvWin);
    DInt32 cap = (envCount > 0 ? envCount : 0) + nRequired;
    _DWinEnvEntry* ents = (_DWinEnvEntry*)DALLOC((DSizeT)cap * sizeof(_DWinEnvEntry));
    if (ents == NULL) return NULL;
    DInt32 n = 0;

    for (DInt32 i = 0; env != NULL && i < envCount; ++i)
    {
        DString w = DUTF8::UTF8ToUTF16((DByte*)env[i].GetStr(), (DUInt32)env[i].GetDataLength());
        DInt32 len = w.GetDataLength();
        if (len <= 0) continue;
        ents[n].len = len;
        ents[n].s = (DWChar*)DALLOC((DSizeT)(len + 1) * sizeof(DWChar));
        if (ents[n].s == NULL)
        {
            for (DInt32 k = 0; k < n; ++k)
                DFREE(ents[k].s);
            DFREE(ents);
            return NULL;
        }
        DStdLib::memcpy(ents[n].s, w.GetStr(), (DSizeT)len * sizeof(DWChar));
        ents[n].s[len] = 0;
        n++;
    }

    // 补系统必需变量. 值最长 32767 (PATH 常常几 K), 缓冲放堆上 —— 协程栈只有 64K.
    const DWORD valCap = 32768;
    DWChar* val = (DWChar*)DALLOC((DSizeT)valCap * sizeof(DWChar));
    if (val == NULL)
    {
        for (DInt32 k = 0; k < n; ++k)
            DFREE(ents[k].s);
        DFREE(ents);
        return NULL;
    }
    for (DInt32 r = 0; r < nRequired; ++r)
    {
        const DWChar* key = s_requiredEnvWin[r];
        if (_WinEnvHas(ents, n, key)) continue;
        DWORD got = DWinAPI_GetEnvironmentVariableW((LPCWSTR)key, (LPWSTR)val, valCap);
        if (got == 0 || got >= valCap) continue;  // 父进程也没有 (或超长), 跳过
        DInt32 keyLen = (DInt32)DStdLib::wcslen(key);
        DInt32 len = keyLen + 1 + (DInt32)got;
        ents[n].len = len;
        ents[n].s = (DWChar*)DALLOC((DSizeT)(len + 1) * sizeof(DWChar));
        if (ents[n].s == NULL)
        {
            DFREE(val);
            for (DInt32 k = 0; k < n; ++k)
                DFREE(ents[k].s);
            DFREE(ents);
            return NULL;
        }
        DStdLib::memcpy(ents[n].s, key, (DSizeT)keyLen * sizeof(DWChar));
        ents[n].s[keyLen] = '=';
        DStdLib::memcpy(ents[n].s + keyLen + 1, val, (DSizeT)got * sizeof(DWChar));
        ents[n].s[len] = 0;
        n++;
    }
    DFREE(val);

    // 插入排序: 条目就几十上百个, 够用.
    for (DInt32 i = 1; i < n; ++i)
    {
        _DWinEnvEntry e = ents[i];
        DInt32 j = i - 1;
        while (j >= 0 && _WinEnvKeyCmp(ents[j].s, e.s) > 0)
        {
            ents[j + 1] = ents[j];
            j--;
        }
        ents[j + 1] = e;
    }

    DSizeT total = 1;  // 收尾的第二个 NUL
    for (DInt32 i = 0; i < n; ++i)
        total += (DSizeT)ents[i].len + 1;
    if (n == 0) total = 2;  // 空环境块也得是两个 NUL
    DWChar* block = (DWChar*)DALLOC(total * sizeof(DWChar));
    if (block == NULL)
    {
        for (DInt32 i = 0; i < n; ++i)
            DFREE(ents[i].s);
        DFREE(ents);
        return NULL;
    }
    DSizeT pos = 0;
    for (DInt32 i = 0; i < n; ++i)
    {
        DStdLib::memcpy(block + pos, ents[i].s, (DSizeT)ents[i].len * sizeof(DWChar));
        pos += (DSizeT)ents[i].len;
        block[pos++] = 0;
        DFREE(ents[i].s);
    }
    block[pos++] = 0;
    if (n == 0) block[pos] = 0;
    DFREE(ents);
    return block;
}

// 可继承的 NUL 设备句柄 (丢弃输出 / 空输入). 失败返 NULL.
static HANDLE _WinOpenNul(DWORD access)
{
    SECURITY_ATTRIBUTES sa;
    sa.nLength = (DWORD)sizeof(sa);
    sa.lpSecurityDescriptor = NULL;
    sa.bInheritHandle = TRUE;
    HANDLE h = DWinAPI_CreateFileW(L"NUL", access, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);
    return (h == INVALID_HANDLE_VALUE) ? NULL : h;
}

// 复制一份**可继承**的句柄给子进程 (不改父进程原句柄的 inherit 标志, 用完就关).
static HANDLE _WinDupInheritable(HANDLE h)
{
    HANDLE out = NULL;
    HANDLE cur = DWinAPI_GetCurrentProcess();
    if (!DWinAPI_DuplicateHandle(cur, h, cur, &out, 0, TRUE, DUPLICATE_SAME_ACCESS)) return NULL;
    return out;
}

static DVoid _WinCloseIf(HANDLE* h)
{
    if (*h != NULL)
    {
        DWinAPI_CloseHandle(*h);
        *h = NULL;
    }
}

static DBool _WinFileExistsRegular(const wchar_t* wpath)
{
    if (wpath == NULL || wpath[0] == 0) return false;
    HANDLE h = DWinAPI_CreateFileW(wpath, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWinAPI_CloseHandle(h);
    return true;
}

static DBool _WinHasBatchExt(const DString& wpath)
{
    DInt32 n = wpath.GetDataLength();
    if (n < 4) return false;
    const DWChar* s = wpath.GetStr() + (n - 4);
    if (s[0] != u'.') return false;
    DWChar c1 = (s[1] >= u'A' && s[1] <= u'Z') ? (DWChar)(s[1] + 32) : s[1];
    DWChar c2 = (s[2] >= u'A' && s[2] <= u'Z') ? (DWChar)(s[2] + 32) : s[2];
    DWChar c3 = (s[3] >= u'A' && s[3] <= u'Z') ? (DWChar)(s[3] + 32) : s[3];
    return (c1 == u'b' && c2 == u'a' && c3 == u't') || (c1 == u'c' && c2 == u'm' && c3 == u'd');
}

static DBool _WinTryCandidateWithExts(const DString& baseW, DBool hasExtInName, DString* outResolved)
{
    if (hasExtInName)
    {
        if (_WinFileExistsRegular((LPCWSTR)baseW.GetStr()))
        {
            *outResolved = baseW;
            return true;
        }
        return false;
    }
    static const DWChar* const s_exts[] = { u".com", u".exe", u".bat", u".cmd" };
    for (DInt32 i = 0; i < (DInt32)D_LengthOf(s_exts); ++i)
    {
        DString cand = baseW;
        cand += s_exts[i];
        if (_WinFileExistsRegular((LPCWSTR)cand.GetStr()))
        {
            *outResolved = cand;
            return true;
        }
    }
    if (_WinFileExistsRegular((LPCWSTR)baseW.GetStr()))
    {
        *outResolved = baseW;
        return true;
    }
    return false;
}

static DBool _WinTryInDir(const DString& dirW, const DString& progW, DBool hasExt, DString* outResolved)
{
    DInt32 dlen = dirW.GetDataLength();
    if (dlen <= 0) return false;
    if (dlen == 1 && dirW[0] == u'.') return false;  // 绝不隐式搜索父进程 CWD
    DString cand = dirW;
    DWChar last = cand[dlen - 1];
    if (last != u'\\' && last != u'/') cand += u'\\';
    cand += progW;
    return _WinTryCandidateWithExts(cand, hasExt, outResolved);
}

static DBool _WinResolveExecutable(const DChildProcess::Options& opts, DString* outResolved)
{
    const DStringA& prog = opts.argv[0];
    const DInt32 plen = prog.GetDataLength();
    if (plen <= 0) return false;
    const DChar* ps = prog.GetStr();

    DBool hasSep = false;
    DInt32 lastSep = -1;
    for (DInt32 i = 0; i < plen; ++i)
    {
        if (ps[i] == '/' || ps[i] == '\\' || ps[i] == ':')
        {
            hasSep = true;
            lastSep = i;
        }
    }
    DBool hasExt = false;
    for (DInt32 i = lastSep + 1; i < plen; ++i)
    {
        if (ps[i] == '.' && i > lastSep + 1)
        {
            hasExt = true;
            break;
        }
    }

    if (hasSep)
    {
        DStringA candA = prog;
        DBool isRel = !(ps[0] == '/' || ps[0] == '\\' ||
                        (plen >= 3 && ((ps[0] >= 'A' && ps[0] <= 'Z') || (ps[0] >= 'a' && ps[0] <= 'z')) &&
                         ps[1] == ':' && (ps[2] == '/' || ps[2] == '\\')));
        if (isRel && !opts.cwd.IsEmpty() && !(plen >= 2 && ps[1] == ':'))
        {
            candA = opts.cwd;
            DChar tail = candA[candA.GetDataLength() - 1];
            if (tail != '/' && tail != '\\') candA += '\\';
            candA += prog;
        }
        DStringA normCandA;
        for (DInt32 i = 0; i < candA.GetDataLength(); ++i)
        {
            DChar ch = candA[i];
            normCandA += (ch == '/') ? '\\' : ch;
        }
        DString candW = DUTF8::UTF8ToUTF16((DByte*)normCandA.GetStr(), (DUInt32)normCandA.GetDataLength());
        wchar_t fullBuf[MAX_PATH * 4];
        DWORD fn = DWinAPI_GetFullPathNameW((LPCWSTR)candW.GetStr(), (DWORD)D_LengthOf(fullBuf), fullBuf, NULL);
        DString fullW =
            (fn > 0 && fn < (DWORD)D_LengthOf(fullBuf)) ? DString((const DWChar*)fullBuf, (DInt32)fn) : candW;
        return _WinTryCandidateWithExts(fullW, hasExt, outResolved);
    }

    DString progW = DUTF8::UTF8ToUTF16((DByte*)prog.GetStr(), (DUInt32)plen);
    // 1. 宿主可执行文件所在目录 (不含父进程 CWD, 防木马劫持)
    DStringA selfExe = DProcess::GetCurProcessPath();
    if (!selfExe.IsEmpty())
    {
        DInt32 slash = DMax(selfExe.ReverseFind('/'), selfExe.ReverseFind('\\'));
        if (slash > 0)
        {
            DStringA appDirA = selfExe.Left(slash);
            DString appDirW = DUTF8::UTF8ToUTF16((DByte*)appDirA.GetStr(), (DUInt32)appDirA.GetDataLength());
            if (_WinTryInDir(appDirW, progW, hasExt, outResolved)) return true;
        }
    }
    // 2. System32 / System / Windows
    wchar_t sysBuf[MAX_PATH] = { 0 };
    DWORD sn = DWinAPI_GetSystemDirectoryW(sysBuf, MAX_PATH);
    if (sn > 0 && sn < MAX_PATH)
    {
        DString sysW((const DWChar*)sysBuf, (DInt32)sn);
        if (_WinTryInDir(sysW, progW, hasExt, outResolved)) return true;
    }
    wchar_t winBuf[MAX_PATH] = { 0 };
    DWORD wn = DWinAPI_GetWindowsDirectoryW(winBuf, MAX_PATH);
    if (wn > 0 && wn < MAX_PATH)
    {
        DString winW((const DWChar*)winBuf, (DInt32)wn);
        DString sys16W = winW;
        sys16W += u"\\System";
        if (_WinTryInDir(sys16W, progW, hasExt, outResolved)) return true;
        if (_WinTryInDir(winW, progW, hasExt, outResolved)) return true;
    }
    // 3. PATH 环境变量 (优先自定义 opts.env 中的 PATH=, 否则继承父进程 PATH)
    DString pathW;
    DBool gotCustomPath = false;
    if (opts.env != NULL)
    {
        for (DInt32 i = 0; i < opts.envCount; ++i)
        {
            const DChar* es = opts.env[i].GetStr();
            if ((es[0] == 'P' || es[0] == 'p') && (es[1] == 'A' || es[1] == 'a') && (es[2] == 'T' || es[2] == 't') &&
                (es[3] == 'H' || es[3] == 'h') && es[4] == '=')
            {
                DStringA valA(es + 5);
                pathW = DUTF8::UTF8ToUTF16((DByte*)valA.GetStr(), (DUInt32)valA.GetDataLength());
                gotCustomPath = true;
                break;
            }
        }
    }
    if (!gotCustomPath)
    {
        const DWORD kPathCap = 32768;
        DWChar* pbuf = (DWChar*)DALLOC((DSizeT)kPathCap * sizeof(DWChar));
        if (pbuf != NULL)
        {
            DWORD pn = DWinAPI_GetEnvironmentVariableW(L"PATH", (LPWSTR)pbuf, kPathCap);
            if (pn > 0 && pn < kPathCap) pathW = DString(pbuf, (DInt32)pn);
            DFREE(pbuf);
        }
    }
    const DWChar* p = pathW.GetStr();
    DInt32 totalLen = pathW.GetDataLength();
    DInt32 idx = 0;
    while (idx < totalLen)
    {
        DInt32 start = idx;
        while (idx < totalLen && p[idx] != u';')
            idx++;
        DInt32 segStart = start;
        DInt32 segEnd = idx;
        while (segStart < segEnd && (p[segStart] == u' ' || p[segStart] == u'"'))
            segStart++;
        while (segEnd > segStart && (p[segEnd - 1] == u' ' || p[segEnd - 1] == u'"'))
            segEnd--;
        if (segEnd > segStart)
        {
            DString oneDir(p + segStart, segEnd - segStart);
            if (_WinTryInDir(oneDir, progW, hasExt, outResolved)) return true;
        }
        idx++;
    }
    return false;
}

// 为 .bat / .cmd 构造防 CVE-2024-24576 (BatBadBut) 注入的 cmd.exe 命令行:
// 拒绝无法在 cmd.exe 与 MSVCRT 双重解析下保证字面安全的字符 (%, !, ", \r, \n),
// 对含空白或 cmd 元字符 (& | < > ^ ( ) ; , =) 的参数加引号并翻倍末尾反斜杠。
static DBool _WinBuildBatchCmdLine(const DStringA& batPathUtf8, const DStringA* argv, DInt32 argc, DStringA* outCmd)
{
    if (batPathUtf8.FindOneOf("\r\n\"%!") >= 0) return false;
    DStringA inner("\"");
    inner += batPathUtf8;
    inner += "\"";
    for (DInt32 i = 1; i < argc; ++i)
    {
        const DStringA& a = argv[i];
        if (a.FindOneOf("\r\n\"%!") >= 0) return false;
        inner += ' ';
        if (a.IsEmpty())
        {
            inner += "\"\"";
        }
        else if (a.FindOneOf(" \t\v&|<>^();,=") >= 0)
        {
            inner += '"';
            inner += a;
            DInt32 trailSlashes = 0;
            for (DInt32 k = a.GetDataLength() - 1; k >= 0 && a[k] == '\\'; --k)
                trailSlashes++;
            if (trailSlashes > 0) inner += DStringA('\\', trailSlashes);
            inner += '"';
        }
        else
        {
            inner += a;
        }
    }
    *outCmd = "cmd.exe /d /s /c \"";
    *outCmd += inner;
    *outCmd += "\"";
    return true;
}

DBool DChildProcess::Start(const Options& opts)
{
    if (m_started)
    {
        m_lastError = "already started";
        return false;
    }
    if (opts.argv == NULL || opts.argc < 1 || opts.argv[0].IsEmpty())
    {
        m_lastError = "argv empty";
        return false;
    }

    HANDLE childH[3] = { NULL, NULL, NULL };   // 给子进程的三个, 全部可继承, CreateProcessW 后关
    HANDLE parentH[3] = { NULL, NULL, NULL };  // 我方留下的管道端
    DBool ok = true;
    for (DInt32 i = 0; i < 3 && ok; ++i)
    {
        StdioMode mode = (i == 0) ? opts.stdinMode : (i == 1) ? opts.stdoutMode : opts.stderrMode;
        switch (mode)
        {
            case Stdio_Inherit:
            {
                HANDLE h =
                    DWinAPI_GetStdHandle(i == 0 ? STD_INPUT_HANDLE : (i == 1 ? STD_OUTPUT_HANDLE : STD_ERROR_HANDLE));
                if (h != NULL && h != INVALID_HANDLE_VALUE) childH[i] = _WinDupInheritable(h);
                // GUI 父进程没有 std 句柄 (或句柄复制不了): 给 NUL, 子进程至少有个合法的 fd 0/1/2.
                if (childH[i] == NULL) childH[i] = _WinOpenNul(i == 0 ? GENERIC_READ : GENERIC_WRITE);
                if (childH[i] == NULL)
                {
                    SetError("CreateFileW(NUL)", DWinAPI_GetLastError());
                    ok = false;
                }
                break;
            }
            case Stdio_Null:
                childH[i] = _WinOpenNul(i == 0 ? GENERIC_READ : GENERIC_WRITE);
                if (childH[i] == NULL)
                {
                    SetError("CreateFileW(NUL)", DWinAPI_GetLastError());
                    ok = false;
                }
                break;
            case Stdio_Pipe:
            {
                SECURITY_ATTRIBUTES sa;
                sa.nLength = (DWORD)sizeof(sa);
                sa.lpSecurityDescriptor = NULL;
                sa.bInheritHandle = FALSE;  // 两端先都不可继承, 只把子进程端单独标上
                HANDLE rd = NULL, wr = NULL;
                if (!DWinAPI_CreatePipe(&rd, &wr, &sa, 0))
                {
                    SetError("CreatePipe", DWinAPI_GetLastError());
                    ok = false;
                    break;
                }
                if (i == 0)
                {
                    childH[0] = rd;
                    parentH[0] = wr;
                }
                else
                {
                    childH[i] = wr;
                    parentH[i] = rd;
                }
                if (!DWinAPI_SetHandleInformation(childH[i], HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT))
                {
                    SetError("SetHandleInformation", DWinAPI_GetLastError());
                    ok = false;
                }
                break;
            }
            case Stdio_MergeToStdout:
                if (i != 2)
                {
                    m_lastError = "Stdio_MergeToStdout is only valid for stderr";
                    ok = false;
                    break;
                }
                // 单独复制一份而不是复用同一个句柄: HANDLE_LIST 里不放重复项.
                childH[2] = _WinDupInheritable(childH[1]);
                if (childH[2] == NULL)
                {
                    SetError("DuplicateHandle", DWinAPI_GetLastError());
                    ok = false;
                }
                break;
            default:
                m_lastError = "bad StdioMode";
                ok = false;
                break;
        }
    }

    // 命令行 (argv 按 CRT 规则引号化) → UTF-16 可写缓冲 (CreateProcessW 会改它).
    DStringA cmd = DProcess::BuildCmdLineWin(opts.argv, opts.argc);
    // argv 合法性: 2026-09 台账 §5.6 起 UTF8ToUTF16 对非法字节产 U+FFFD (不再返空), 故不能再靠"转换结果为空"
    // 判非法 —— 显式 isUTF8 校验。这也挡住 overlong 参数注入 (台账 §2.17 / §5.6 安全核): 否则 overlong 的空格
    // 会被解成真空格, CreateProcessW 多拆一个参数。
    if (ok && !DUTF8::isUTF8((DByte*)cmd.GetStr(), (DUInt32)cmd.GetDataLength()))
    {
        m_lastError = "argv is not valid UTF-8";
        ok = false;
    }
    DString cwdW;
    LPCWSTR cwdPtr = NULL;
    if (ok && !opts.cwd.IsEmpty())
    {
        // 同 argv: 显式 isUTF8 (UTF8ToUTF16 不再对非法返空)。
        if (!DUTF8::isUTF8((DByte*)opts.cwd.GetStr(), (DUInt32)opts.cwd.GetDataLength()))
        {
            m_lastError = "cwd is not valid UTF-8";
            ok = false;
        }
        else
        {
            cwdW = DUTF8::UTF8ToUTF16((DByte*)opts.cwd.GetStr(), (DUInt32)opts.cwd.GetDataLength());
            cwdPtr = (LPCWSTR)cwdW.GetStr();
        }
    }

    DString appW;
    if (ok)
    {
        DString resolvedW;
        if (!_WinResolveExecutable(opts, &resolvedW))
        {
            SetError("CreateProcessW", ERROR_FILE_NOT_FOUND);
            ok = false;
        }
        else if (_WinHasBatchExt(resolvedW))
        {
            wchar_t sysBuf[MAX_PATH] = { 0 };
            DWORD sn = DWinAPI_GetSystemDirectoryW(sysBuf, MAX_PATH);
            if (sn > 0 && sn < MAX_PATH)
            {
                appW = DString((const DWChar*)sysBuf, (DInt32)sn);
                appW += u"\\cmd.exe";
            }
            else
            {
                appW = u"C:\\Windows\\System32\\cmd.exe";
            }
            if (!_WinBuildBatchCmdLine(resolvedW.ToUTF8(), opts.argv, opts.argc, &cmd))
            {
                m_lastError = "unsafe metacharacter in .bat/.cmd argument";
                ok = false;
            }
        }
        else
        {
            appW = resolvedW;
        }
    }

    DString cmdW;
    wchar_t* cmdBuf = NULL;
    if (ok)
    {
        cmdW = DUTF8::UTF8ToUTF16((DByte*)cmd.GetStr(), (DUInt32)cmd.GetDataLength());
        DInt32 n = cmdW.GetDataLength();
        if (n <= 0 || n > 32766)
        {
            m_lastError = (n <= 0) ? "command line empty" : "command line too long (>32K)";
            ok = false;
        }
        else
        {
            cmdBuf = (wchar_t*)DALLOC((DSizeT)(n + 1) * sizeof(wchar_t));
            if (cmdBuf == NULL)
            {
                m_lastError = "out of memory";
                ok = false;
            }
            else
            {
                DStdLib::memcpy(cmdBuf, cmdW.GetStr(), (DSizeT)n * sizeof(wchar_t));
                cmdBuf[n] = 0;
            }
        }
    }

    DWChar* envBlock = NULL;
    if (ok && opts.env != NULL)
    {
        envBlock = _WinBuildEnvBlock(opts.env, opts.envCount);
        if (envBlock == NULL)
        {
            m_lastError = "out of memory";
            ok = false;
        }
    }

    // 句柄继承白名单: 只有 childH 这三个进子进程, 父进程里其它可继承句柄 (并发 Start 的别家管道端) 一律不漏.
    LPPROC_THREAD_ATTRIBUTE_LIST attr = NULL;
    DBool attrInited = false;
    if (ok)
    {
        SIZE_T attrSize = 0;
        DWinAPI_InitializeProcThreadAttributeList(NULL, 1, 0, &attrSize);  // 只为拿 size, 返 FALSE 是预期
        attr = (LPPROC_THREAD_ATTRIBUTE_LIST)DALLOC(attrSize);
        if (attr == NULL || !DWinAPI_InitializeProcThreadAttributeList(attr, 1, 0, &attrSize))
        {
            SetError("InitializeProcThreadAttributeList", DWinAPI_GetLastError());
            ok = false;
        }
        else
        {
            attrInited = true;
            if (!DWinAPI_UpdateProcThreadAttribute(attr, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, childH, sizeof(childH),
                                                   NULL, NULL))
            {
                SetError("UpdateProcThreadAttribute", DWinAPI_GetLastError());
                ok = false;
            }
        }
    }

    PROCESS_INFORMATION pi;
    DStdLib::memset(&pi, 0, sizeof(pi));
    if (ok)
    {
        STARTUPINFOEXW siex;
        DStdLib::memset(&siex, 0, sizeof(siex));
        siex.StartupInfo.cb = (DWORD)sizeof(siex);
        siex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        siex.StartupInfo.hStdInput = childH[0];
        siex.StartupInfo.hStdOutput = childH[1];
        siex.StartupInfo.hStdError = childH[2];
        siex.lpAttributeList = attr;

        DWORD flags = CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT;
        if (opts.detached)
            flags |= DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
        else if (opts.hideWindow)
            flags |= CREATE_NO_WINDOW;

        LPCWSTR appPtr = appW.IsEmpty() ? NULL : (LPCWSTR)appW.GetStr();
        if (!DWinAPI_CreateProcessW(appPtr, cmdBuf, NULL, NULL, TRUE, flags, envBlock, cwdPtr, &siex.StartupInfo, &pi))
        {
            SetError("CreateProcessW", DWinAPI_GetLastError());
            ok = false;
        }
    }

    if (attrInited) DWinAPI_DeleteProcThreadAttributeList(attr);
    if (attr != NULL) DFREE(attr);
    if (cmdBuf != NULL) DFREE(cmdBuf);
    if (envBlock != NULL) DFREE(envBlock);
    for (DInt32 i = 0; i < 3; ++i)
        _WinCloseIf(&childH[i]);  // 子进程已拿到自己的副本

    if (!ok)
    {
        for (DInt32 i = 0; i < 3; ++i)
            _WinCloseIf(&parentH[i]);
        return false;
    }

    DWinAPI_CloseHandle(pi.hThread);
    m_hProcess = pi.hProcess;
    m_pid = (DUInt32)pi.dwProcessId;
    m_hStdin = parentH[0];
    m_hStdout = parentH[1];
    m_hStderr = parentH[2];
    m_started = true;
    return true;
}

static DInt32 _WinReadPipe(HANDLE h, DByte* p, DInt32 cap)
{
    if (h == NULL || p == NULL || cap <= 0) return -1;
    if (_TakeReadFault())
    {
        DWinAPI_SetLastError(ERROR_IO_DEVICE);  // 测试注入的读错误 (TestFailNextRead)
        return -1;
    }
    DWORD n = 0;
    if (!DWinAPI_ReadFile(h, p, (DWORD)cap, &n, NULL))
    {
        // 写端全关 (子进程退出) 时 ReadFile 返 FALSE + ERROR_BROKEN_PIPE, 这就是 EOF.
        return (DWinAPI_GetLastError() == ERROR_BROKEN_PIPE) ? 0 : -1;
    }
    return (DInt32)n;
}

DInt32 DChildProcess::WriteStdin(const DByte* p, DInt32 len)
{
    if (m_hStdin == NULL || p == NULL || len < 0) return -1;
    DInt32 done = 0;
    while (done < len)
    {
        DWORD w = 0;
        if (!DWinAPI_WriteFile((HANDLE)m_hStdin, p + done, (DWORD)(len - done), &w, NULL)) return -1;
        if (w == 0) return -1;
        done += (DInt32)w;
    }
    return done;
}

DVoid DChildProcess::CloseStdin()
{
    _WinCloseIf((HANDLE*)&m_hStdin);
}

DVoid DChildProcess::CloseStdout()
{
    _WinCloseIf((HANDLE*)&m_hStdout);
}

DVoid DChildProcess::CloseStderr()
{
    _WinCloseIf((HANDLE*)&m_hStderr);
}

DInt32 DChildProcess::ReadStdout(DByte* p, DInt32 cap)
{
    return _WinReadPipe((HANDLE)m_hStdout, p, cap);
}

DInt32 DChildProcess::ReadStderr(DByte* p, DInt32 cap)
{
    return _WinReadPipe((HANDLE)m_hStderr, p, cap);
}

DBool DChildProcess::Wait(DInt32 timeoutMs, DInt32* exitCode)
{
    if (exitCode) *exitCode = m_exitCode;
    if (!m_started) return false;
    if (!m_exited)
    {
        DWORD ms = (timeoutMs < 0) ? INFINITE : (DWORD)timeoutMs;
        if (DWinAPI_WaitForSingleObject((HANDLE)m_hProcess, ms) != WAIT_OBJECT_0) return false;
        DWORD code = 0;
        if (!DWinAPI_GetExitCodeProcess((HANDLE)m_hProcess, &code)) code = (DWORD)-1;
        m_exitCode = (DInt32)code;
        m_exited = true;
    }
    if (exitCode) *exitCode = m_exitCode;
    return true;
}

DBool DChildProcess::Kill(DBool force)
{
    if (!m_started || m_exited) return false;
    // Windows 没有"优雅终止"这回事 (libuv 的 SIGTERM/SIGKILL 也都是 TerminateProcess);
    // 退出码用 128+信号号, 跟 POSIX 那边看齐.
    if (!DWinAPI_TerminateProcess((HANDLE)m_hProcess, force ? 137u : 143u))
    {
        SetError("TerminateProcess", DWinAPI_GetLastError());
        return false;
    }
    return true;
}

DBool DChildProcess::IsRunning()
{
    if (!m_started || m_exited) return false;
    return DWinAPI_WaitForSingleObject((HANDLE)m_hProcess, 0) == WAIT_TIMEOUT;
}

DVoid DChildProcess::CloseAll()
{
    CloseStdin();
    CloseStdout();
    CloseStderr();
    _WinCloseIf((HANDLE*)&m_hProcess);
}

DInt64 DChildProcess::GetStdinFd() const
{
    return (m_hStdin != NULL) ? (DInt64)(DSizeT)m_hStdin : -1;
}

DInt64 DChildProcess::GetStdoutFd() const
{
    return (m_hStdout != NULL) ? (DInt64)(DSizeT)m_hStdout : -1;
}

DInt64 DChildProcess::GetStderrFd() const
{
    return (m_hStderr != NULL) ? (DInt64)(DSizeT)m_hStderr : -1;
}

DInt64 DChildProcess::GetProcessHandle() const
{
    return (m_hProcess != NULL) ? (DInt64)(DSizeT)m_hProcess : -1;
}

// Run 的读线程: 一路管道一个线程, 读到 EOF 为止. 两路各自阻塞读, 互不等待, 所以不死锁.
struct _DWinPipeReader
{
    DChildProcess* cp;
    DBool isErr;
    DStringA* out;    // NULL = 读掉丢弃
    DSizeT maxBytes;  // 0 = 不限; >0 = 截断上限
    DBool failed;     // 读出错 (不是 EOF, 也不是 _WinJoinReader 故意 Cancel 的) → Run 返 false
};

static DVoid* DX86_CCALL _WinPipeReaderThread(DVoid* para)
{
    _DWinPipeReader* r = (_DWinPipeReader*)para;
    DByte* buf = (DByte*)DALLOC((DSizeT)D_CHILD_READ_CHUNK);
    if (buf == NULL)
    {
        r->failed = true;
        DWinAPI_TerminateProcess((HANDLE)(DSizeT)r->cp->GetProcessHandle(), 1);
        return NULL;
    }
    for (;;)
    {
        DInt32 n = r->isErr ? r->cp->ReadStderr(buf, D_CHILD_READ_CHUNK) : r->cp->ReadStdout(buf, D_CHILD_READ_CHUNK);
        if (n == 0) break;  // EOF
        if (n < 0)
        {
            // 出错 —— 除了 _WinJoinReader 故意 CancelSynchronousIo 掐断的那种 (孙进程攥着管道, 按设计输出到此为止):
            // 记下来让 Run 返 false, 并直接结束子进程, 免得它往没人读的管道写满后卡住、Wait 永远等不到 (台账 §2.20)
            if (DWinAPI_GetLastError() != ERROR_OPERATION_ABORTED)
            {
                r->failed = true;
                DWinAPI_TerminateProcess((HANDLE)(DSizeT)r->cp->GetProcessHandle(), 1);
            }
            break;
        }
        if (r->out != NULL)
        {
            DInt32 toAppend = n;
            if (r->maxBytes > 0)
            {
                DSizeT curLen = (DSizeT)r->out->GetDataLength();
                if (curLen >= r->maxBytes)
                {
                    toAppend = 0;
                }
                else if ((DSizeT)toAppend > r->maxBytes - curLen)
                {
                    toAppend = (DInt32)(r->maxBytes - curLen);
                }
            }
            if (toAppend > 0)
            {
                DInt32 prevLen = r->out->GetDataLength();
                if (toAppend > D_INT_MAX - prevLen)
                {
                    r->failed = true;
                    DWinAPI_TerminateProcess((HANDLE)(DSizeT)r->cp->GetProcessHandle(), 1);
                    break;
                }
                r->out->Append((const DChar*)buf, toAppend);
                if (r->out->GetDataLength() != prevLen + toAppend)
                {
                    r->failed = true;
                    DWinAPI_TerminateProcess((HANDLE)(DSizeT)r->cp->GetProcessHandle(), 1);
                    break;
                }
            }
        }
    }
    DFREE(buf);
    return NULL;
}

// 子进程已退出后等读线程收尾. 正常情况管道随子进程断开, 线程立刻返回; 若有孙进程攥着管道写端不放,
// ReadFile 会一直阻塞 —— 等 1 秒后用 CancelSynchronousIo 掐断 (输出到此为止), 再 join 回收.
static DVoid _WinJoinReader(DUInt32 tid)
{
    DThreadData* td = DThread::FindThread(tid);
    HANDLE h = (td != NULL) ? (HANDLE)td->handle : NULL;
    if (h != NULL)
    {
        DWORD wait = 1000;
        for (DInt32 tries = 0; tries < 50; ++tries)
        {
            if (DWinAPI_WaitForSingleObject(h, wait) != WAIT_TIMEOUT) break;
            DWinAPI_CancelSynchronousIo(h);
            wait = 100;
        }
    }
    DThread::WaitFinish(tid, D_INFINITE);
}

DBool DChildProcess::Run(const Options& opts, DStringA* outStdout, DStringA* outStderr, DInt32* exitCode,
                         DInt32 timeoutMs)
{
    if (exitCode) *exitCode = -1;
    Options o = opts;
    _PrepareRunOptions(&o, outStdout, outStderr);

    DChildProcess cp;
    if (!cp.Start(o)) return false;
    if (o.stdinMode == Stdio_Pipe) cp.CloseStdin();

    _DWinPipeReader rd[2];
    DUInt32 tid[2] = { 0, 0 };
    DBool has[2] = { o.stdoutMode == Stdio_Pipe, o.stderrMode == Stdio_Pipe };
    for (DInt32 k = 0; k < 2; ++k)
    {
        if (!has[k]) continue;
        rd[k].cp = &cp;
        rd[k].isErr = (k == 1);
        rd[k].out = (k == 0) ? outStdout : outStderr;
        rd[k].maxBytes = o.maxOutputBytes;
        rd[k].failed = false;
        if (!DThread::Create(_WinPipeReaderThread, &rd[k], &tid[k]))
        {
            // 没线程读就可能死锁, 不冒险: 杀掉子进程, 收掉已起的线程, 报失败.
            has[k] = false;
            cp.Kill(true);
            cp.Wait(-1, NULL);
            for (DInt32 j = 0; j < k; ++j)
                if (has[j]) _WinJoinReader(tid[j]);
            return false;
        }
    }

    DInt32 code = -1;
    DBool finished = cp.Wait(timeoutMs, &code);
    if (!finished)
    {
        cp.Kill(true);
        cp.Wait(-1, &code);
    }
    for (DInt32 k = 0; k < 2; ++k)
        if (has[k]) _WinJoinReader(tid[k]);
    if (exitCode) *exitCode = code;
    // 读线程读出错 = 输出不完整: 报失败, 不把截断的输出当成功 (台账 §2.20)
    if ((has[0] && rd[0].failed) || (has[1] && rd[1].failed)) return false;
    return finished;
}

#else

// ============================================================================
// POSIX: pipe(+CLOEXEC) + fork + execvp, exec 失败经错误管道回报
// ============================================================================
// 父进程侧的 POSIX 调用 (fork / waitpid / pipe2 / kill / poll / SIGPIPE 屏蔽) 全走 DUNIX_API_* 包装 (台账 §1.16).
// 只有 fork 之后、exec 之前的子进程侧 (_PosixChildFail / _PosixChildExec: write / _exit / setsid / sigaction /
// sigprocmask / fcntl / dup2 / chdir / execvp) **必须**裸调: 那里只许 async-signal-safe 的调用, DUnixAPI 的 Debug
// 包装会记日志 / 查 hook, 不合格 (DAPI.cpp 自己的 RunCommand / SpawnDetached 也是这么写的).

static DBool _PosixPipeCloexec(int fds[2])
{
#if defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
    return DUNIX_API_pipe2(fds, O_CLOEXEC) == 0;  // 原子地带 CLOEXEC, 多线程里别的 fork 抢不走
#else
    // Darwin 没有 pipe2: pipe + fcntl 两步 (与 DAPI 事件循环的 wake-up pipe 同款; 两步之间别的线程 fork
    // 会把裸 fd 带走, 那个子进程 exec 后就断了, 只影响 EOF 时机, 可接受).
    struct _SetCloexec
    {
        static DBool On(int fd)
        {
            int fl = DUNIX_API_fcntl(fd, F_GETFD, 0);
            return fl >= 0 && DUNIX_API_fcntl(fd, F_SETFD, fl | FD_CLOEXEC) == 0;
        }
    };
    if (DUNIX_API_pipe(fds) != 0) return false;
    if (!_SetCloexec::On(fds[0]) || !_SetCloexec::On(fds[1]))
    {
        DUNIX_API_close(fds[0]);
        DUNIX_API_close(fds[1]);
        return false;
    }
    return true;
#endif
}

static DVoid _PosixCloseIf(int* fd)
{
    if (*fd >= 0)
    {
        DUNIX_API_close(*fd);
        *fd = -1;
    }
}

// 子进程侧 (fork 之后 exec 之前): 只许裸 syscall, 不碰任何 Dream 对象 / 分配器 / 日志.
// 失败把 {阶段, errno} 写进错误管道后 _exit(127); exec 成功则错误管道被 CLOEXEC 关掉, 父进程读到 EOF.
enum
{
    D_CHILD_STAGE_DUP = 1,
    D_CHILD_STAGE_CHDIR = 2,
    D_CHILD_STAGE_EXEC = 3
};

static void _PosixChildFail(int errFd, int stage, int err)
{
    int rec[2] = { stage, err };
    ssize_t w = ::write(errFd, rec, sizeof(rec));
    (void)w;
    ::_exit(127);
}

// fork 后 exec 前: 关掉 stdio 与 errFd 之外全部继承的 fd (经 DAPI async-signal-safe 实现:
// Linux close_range / /proc/self/fd, macOS /dev/fd, 覆盖 >4096 高句柄且免空跑几千次 close)。
static void _PosixCloseInheritedFds(int keepFd)
{
    DUNIX_API_close_inherited_fds_async_safe(3, keepFd);
}

static void _PosixChildExec(const int* childFd, DBool merge, const char* cwd, char* const* args, char* const* envp,
                            DBool detached, int errFd)
{
    if (detached) ::setsid();

    // 信号处置复位 + 解除屏蔽: 父进程装的崩溃回溯 handler / 屏蔽的信号都不该带给子进程 (libuv 同款).
    for (int sig = 1; sig < NSIG; ++sig)
    {
        if (sig == SIGKILL || sig == SIGSTOP) continue;
        struct sigaction sa;
        DStdLib::memset(&sa, 0, sizeof(sa));
        sa.sa_handler = SIG_DFL;
        sigemptyset(&sa.sa_mask);
        ::sigaction(sig, &sa, NULL);
    }
    sigset_t none;
    sigemptyset(&none);
    ::sigprocmask(SIG_SETMASK, &none, NULL);

    // 若父进程曾关闭 0/1/2, errFd 可能落在 0..2 —— 必须先挪到 >= 3, 防止后续 dup2(src, 0..2) 把错误管道踩掉!
    if (errFd >= 0 && errFd < 3)
    {
        int movedErr = ::fcntl(errFd, F_DUPFD_CLOEXEC, 3);
        if (movedErr < 0) _PosixChildFail(errFd, D_CHILD_STAGE_DUP, errno);
        ::close(errFd);
        errFd = movedErr;
    }

    // 三路 fd 布置. 源 fd 落在 0..2 里时先挪到 >= 3, 免得 dup2 互相踩 (libuv 同款).
    int src[3] = { childFd[0], childFd[1], childFd[2] };
    for (int i = 0; i < 3; ++i)
    {
        if (src[i] >= 0 && src[i] < 3)
        {
            int d = ::fcntl(src[i], F_DUPFD_CLOEXEC, 3);
            if (d < 0) _PosixChildFail(errFd, D_CHILD_STAGE_DUP, errno);
            src[i] = d;
        }
    }
    for (int i = 0; i < 3; ++i)
    {
        // dup2 目标 fd 不带 CLOEXEC; 源 fd 复制完后显式 close.
        if (src[i] >= 0 && ::dup2(src[i], i) < 0) _PosixChildFail(errFd, D_CHILD_STAGE_DUP, errno);
    }
    for (int i = 0; i < 3; ++i)
    {
        if (src[i] >= 3 && src[i] != errFd)
        {
            bool sameAsPrev = false;
            for (int j = 0; j < i; ++j)
            {
                if (src[j] == src[i]) sameAsPrev = true;
            }
            if (!sameAsPrev) ::close(src[i]);
        }
    }
    if (merge && ::dup2(1, 2) < 0) _PosixChildFail(errFd, D_CHILD_STAGE_DUP, errno);

    if (cwd != NULL && ::chdir(cwd) != 0) _PosixChildFail(errFd, D_CHILD_STAGE_CHDIR, errno);

    // stdio 三路已就位 → 此刻起除 errFd (exec 失败回报用) 外全部关闭。
    _PosixCloseInheritedFds(errFd);

    // execvp 用 environ 搜 PATH; 给了 env 就先换掉 (libuv 同款).
#if defined(BUILD_FOR_IOS)
    (void)args;
    (void)envp;
    _PosixChildFail(errFd, D_CHILD_STAGE_EXEC, ENOSYS);
#else
    if (envp != NULL) D_ENVIRON = (char**)envp;
    ::execvp(args[0], args);
    _PosixChildFail(errFd, D_CHILD_STAGE_EXEC, errno);
#endif
}

DBool DChildProcess::Start(const Options& opts)
{
    if (m_started)
    {
        m_lastError = "already started";
        return false;
    }
    if (opts.argv == NULL || opts.argc < 1 || opts.argv[0].IsEmpty())
    {
        m_lastError = "argv empty";
        return false;
    }

    int childFd[3] = { -1, -1, -1 };   // 子进程 dup2 到 0/1/2 的源; -1 = 继承
    int parentFd[3] = { -1, -1, -1 };  // 我方留下的管道端
    int devnull = -1;
    int errPipe[2] = { -1, -1 };
    DBool merge = false;
    DBool ok = true;

    for (DInt32 i = 0; i < 3 && ok; ++i)
    {
        StdioMode mode = (i == 0) ? opts.stdinMode : (i == 1) ? opts.stdoutMode : opts.stderrMode;
        switch (mode)
        {
            case Stdio_Inherit:
                break;
            case Stdio_Null:
                if (devnull < 0) devnull = DUNIX_API_open("/dev/null", O_RDWR | O_CLOEXEC);
                if (devnull < 0)
                {
                    SetError("open(/dev/null)", (DUInt32)errno);
                    ok = false;
                }
                childFd[i] = devnull;
                break;
            case Stdio_Pipe:
            {
                int p[2];
                if (!_PosixPipeCloexec(p))
                {
                    SetError("pipe", (DUInt32)errno);
                    ok = false;
                    break;
                }
                if (i == 0)
                {
                    childFd[0] = p[0];
                    parentFd[0] = p[1];
#if defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
#if !defined(F_SETNOSIGPIPE)
#error "Darwin 上应有 F_SETNOSIGPIPE (sys/fcntl.h, 需 _DARWIN_C_SOURCE) —— 没有的话下面这层保护会悄悄失效"
#endif
                    // Darwin: 子进程先关了 stdin 时, 写这一端返 EPIPE、不发 SIGPIPE。WriteStdin 里 "本线程屏蔽 + 事后
                    // 消化" 那套在 Darwin 上不够: 断管的 SIGPIPE 是发给**整个进程**的, 只要有别的线程没屏蔽它 (系统框架
                    // 起的 GCD / XPC 线程就是 —— 真实 App 里几乎总有), 内核就投给那个线程, 父进程整个被杀 (实测)。
                    // Linux 的管道没有这个开关, 但那边写断管的 SIGPIPE 发给写的那个线程, 屏蔽方案成立。
                    DUNIX_API_fcntl(p[1], F_SETNOSIGPIPE, 1);
#endif
                }
                else
                {
                    childFd[i] = p[1];
                    parentFd[i] = p[0];
                }
                break;
            }
            case Stdio_MergeToStdout:
                if (i != 2)
                {
                    m_lastError = "Stdio_MergeToStdout is only valid for stderr";
                    ok = false;
                    break;
                }
                merge = true;
                break;
            default:
                m_lastError = "bad StdioMode";
                ok = false;
                break;
        }
    }
    if (ok && !_PosixPipeCloexec(errPipe))
    {
        SetError("pipe", (DUInt32)errno);
        ok = false;
    }

    // argv / envp 数组与 cwd 都在 fork 之前备好: 子进程侧只用现成指针.
    char** args = NULL;
    char** envp = NULL;
    if (ok)
    {
        args = (char**)DALLOC((DSizeT)(opts.argc + 1) * sizeof(char*));
        if (args == NULL)
        {
            m_lastError = "out of memory";
            ok = false;
        }
        else
        {
            for (DInt32 i = 0; i < opts.argc; ++i)
                args[i] = opts.argv[i].GetStr();
            args[opts.argc] = NULL;
        }
        if (ok && opts.env != NULL)
        {
            DInt32 n = (opts.envCount > 0) ? opts.envCount : 0;
            envp = (char**)DALLOC((DSizeT)(n + 1) * sizeof(char*));
            if (envp == NULL)
            {
                m_lastError = "out of memory";
                ok = false;
            }
            else
            {
                for (DInt32 i = 0; i < n; ++i)
                    envp[i] = opts.env[i].GetStr();
                envp[n] = NULL;
            }
        }
    }
    const char* cwd = opts.cwd.IsEmpty() ? NULL : opts.cwd.GetStr();

    // libuv 1.53.0: 先校验 cwd (确保 chdir 失败语义与错误前缀一致), 再优先走零页表拷贝 posix_spawn 快路径
    if (ok && cwd != NULL)
    {
        DFileStat st;
        if (!DBaseAPI::FileStatByPath(cwd, &st))
        {
            SetError("chdir", (DUInt32)errno);
            ok = false;
        }
        else if (!st.isDir)
        {
            SetError("chdir", (DUInt32)ENOTDIR);
            ok = false;
        }
    }

    pid_t pid = -1;
    DBool usedPosixSpawn = false;
    if (ok)
    {
        int spawnErr = 0;
        int sr = DUNIX_API_posix_spawn_child(&pid, childFd, merge, cwd, args, envp, opts.detached, &spawnErr);
        if (sr == 1)
        {
            usedPosixSpawn = true;
            DAtomFetchAdd64(&s_posixSpawnCount, 1);
        }
        else if (sr < 0)
        {
            SetError("execvp", (DUInt32)spawnErr);
            ok = false;
        }
        else
        {
            pid = DUNIX_API_fork();
            if (pid < 0)
            {
                SetError("fork", (DUInt32)errno);
                ok = false;
            }
            else if (pid == 0)
            {
                _PosixChildExec(childFd, merge, cwd, args, envp, opts.detached, errPipe[1]);  // 不返回
            }
        }
    }

    // 父进程: 子进程端全部关掉 (子进程有自己的一份), 只留我方管道端.
    for (DInt32 i = 0; i < 3; ++i)
        if (childFd[i] >= 0 && childFd[i] != devnull) _PosixCloseIf(&childFd[i]);
    _PosixCloseIf(&devnull);
    _PosixCloseIf(&errPipe[1]);
    if (args != NULL) DFREE(args);
    if (envp != NULL) DFREE(envp);

    if (ok && !usedPosixSpawn)
    {
        // 读错误管道: EOF = exec 成功 (CLOEXEC 关掉了写端); 读到记录 = 子进程侧失败, 它已 _exit(127).
        int rec[2] = { 0, 0 };
        ssize_t n;
        do
        {
            n = DUNIX_API_read(errPipe[0], rec, sizeof(rec));
        } while (n < 0 && errno == EINTR);
        if (n > 0)
        {
            int st = 0;
            while (DUNIX_API_waitpid(pid, &st, 0) < 0 && errno == EINTR)
            {
            }
            const char* what = (rec[0] == D_CHILD_STAGE_CHDIR) ? "chdir"
                               : (rec[0] == D_CHILD_STAGE_DUP) ? "dup2"
                                                               : "execvp";
            SetError(what, (DUInt32)rec[1]);
            ok = false;
        }
    }
    _PosixCloseIf(&errPipe[0]);

    if (!ok)
    {
        for (DInt32 i = 0; i < 3; ++i)
            _PosixCloseIf(&parentFd[i]);
        return false;
    }

    m_pid = (DUInt32)pid;
    m_fdStdin = parentFd[0];
    m_fdStdout = parentFd[1];
    m_fdStderr = parentFd[2];
    m_started = true;
    return true;
}

static DInt32 _PosixRead(int fd, DByte* p, DInt32 cap)
{
    if (fd < 0 || p == NULL || cap <= 0) return -1;
    if (_TakeReadFault())
    {
        errno = EIO;  // 测试注入的读错误 (TestFailNextRead)
        return -1;
    }
    for (;;)
    {
        ssize_t n = DUNIX_API_read(fd, p, (size_t)cap);
        if (n >= 0) return (DInt32)n;
        if (errno != EINTR) return -1;
    }
}

DInt32 DChildProcess::WriteStdin(const DByte* p, DInt32 len)
{
    if (m_fdStdin < 0 || p == NULL || len < 0) return -1;

    // 子进程先关了 stdin 时, write 会招来 SIGPIPE, 默认处置是把父进程整个杀掉. Dream 不替宿主全局
    // SIG_IGN, 而是: 本线程临时屏蔽 SIGPIPE → 写 → 若因 EPIPE 产生了挂起的 SIGPIPE 就消化掉 → 恢复原
    // 屏蔽字 (DUnixAPI::sigpipe_block / sigpipe_restore). 写之前已经挂起的 SIGPIPE 不是我们的, 不动它.
    DUnixAPI::SigpipeState sp;
    DUNIX_API_sigpipe_block(&sp);

    DInt32 done = 0;
    DBool failed = false;
    int err = 0;
    while (done < len)
    {
        ssize_t n = DUNIX_API_write(m_fdStdin, p + done, (size_t)(len - done));
        if (n < 0)
        {
            if (errno == EINTR) continue;
            err = errno;
            failed = true;
            break;
        }
        done += (DInt32)n;
    }

    DUNIX_API_sigpipe_restore(&sp, (failed && err == EPIPE) ? 1 : 0);
    return failed ? -1 : done;
}

DVoid DChildProcess::CloseStdin()
{
    _PosixCloseIf(&m_fdStdin);
}

DVoid DChildProcess::CloseStdout()
{
    _PosixCloseIf(&m_fdStdout);
}

DVoid DChildProcess::CloseStderr()
{
    _PosixCloseIf(&m_fdStderr);
}

DInt32 DChildProcess::ReadStdout(DByte* p, DInt32 cap)
{
    return _PosixRead(m_fdStdout, p, cap);
}

DInt32 DChildProcess::ReadStderr(DByte* p, DInt32 cap)
{
    return _PosixRead(m_fdStderr, p, cap);
}

// waitpid 一次. 返 true = 子进程已回收 (*code 已填: 正常退出 = 返回值, 信号 = 128+signo).
// waitpid 出错 (ECHILD: 宿主装了 waitpid(-1) 的 SIGCHLD handler 抢先收走了) 也按已回收算, code = -1,
// 否则 Wait(-1) 会永远等下去.
static DBool _PosixReap(pid_t pid, int flags, DInt32* code)
{
    int st = 0;
    pid_t r;
    do
    {
        r = DUNIX_API_waitpid(pid, &st, flags);
    } while (r < 0 && errno == EINTR);
    if (r == 0) return false;  // WNOHANG: 还在跑
    if (r < 0)
    {
        *code = -1;
        return true;
    }
    if (WIFEXITED(st))
        *code = WEXITSTATUS(st);
    else if (WIFSIGNALED(st))
        *code = 128 + WTERMSIG(st);
    else
        *code = -1;
    return true;
}

DBool DChildProcess::Wait(DInt32 timeoutMs, DInt32* exitCode)
{
    if (exitCode) *exitCode = m_exitCode;
    if (!m_started) return false;
    if (!m_exited)
    {
        if (timeoutMs < 0)
        {
            _PosixReap((pid_t)m_pid, 0, &m_exitCode);
            m_exited = true;
        }
        else
        {
            // 没有 SIGCHLD/事件循环可等 (后续项), 用 WNOHANG 轮询: 间隔从 0.5ms 翻倍到 10ms 封顶,
            // 短命子进程几乎零延迟, 长跑的也不烧 CPU.
            DUInt64 deadline = DBaseAPI::MonotonicNs() + (DUInt64)timeoutMs * 1000000ULL;
            DUInt64 napUs = 500;
            for (;;)
            {
                if (_PosixReap((pid_t)m_pid, WNOHANG, &m_exitCode))
                {
                    m_exited = true;
                    break;
                }
                DUInt64 now = DBaseAPI::MonotonicNs();
                if (now >= deadline) return false;
                DUInt64 leftUs = (deadline - now) / 1000ULL;
                DUInt64 us = (napUs < leftUs) ? napUs : leftUs;
                if (us == 0) us = 1;
                struct timespec ts;
                ts.tv_sec = (time_t)(us / 1000000ULL);
                ts.tv_nsec = (long)((us % 1000000ULL) * 1000ULL);
                DUNIX_API_nanosleep(&ts, NULL);
                if (napUs < 10000) napUs *= 2;
            }
        }
    }
    if (exitCode) *exitCode = m_exitCode;
    return true;
}

DBool DChildProcess::Kill(DBool force)
{
    if (!m_started || m_exited) return false;
    if (DUNIX_API_kill((pid_t)m_pid, force ? SIGKILL : SIGTERM) != 0)
    {
        SetError("kill", (DUInt32)errno);
        return false;
    }
    return true;
}

DBool DChildProcess::IsRunning()
{
    if (!m_started || m_exited) return false;
    if (_PosixReap((pid_t)m_pid, WNOHANG, &m_exitCode))
    {
        m_exited = true;
        return false;
    }
    return true;
}

DVoid DChildProcess::CloseAll()
{
    CloseStdin();
    CloseStdout();
    CloseStderr();
    // 没 Wait 过的子进程: 已经死了就顺手回收 (非阻塞), 还活着的不管 (不杀, 与 libuv 一致).
    if (m_started && !m_exited)
    {
        if (_PosixReap((pid_t)m_pid, WNOHANG, &m_exitCode)) m_exited = true;
    }
}

DInt64 DChildProcess::GetStdinFd() const
{
    return m_fdStdin;
}

DInt64 DChildProcess::GetStdoutFd() const
{
    return m_fdStdout;
}

DInt64 DChildProcess::GetStderrFd() const
{
    return m_fdStderr;
}

DInt64 DChildProcess::GetProcessHandle() const
{
    return m_started ? (DInt64)m_pid : -1;
}

DBool DChildProcess::Run(const Options& opts, DStringA* outStdout, DStringA* outStderr, DInt32* exitCode,
                         DInt32 timeoutMs)
{
    if (exitCode) *exitCode = -1;
    Options o = opts;
    _PrepareRunOptions(&o, outStdout, outStderr);

    DChildProcess cp;
    if (!cp.Start(o)) return false;
    if (o.stdinMode == Stdio_Pipe) cp.CloseStdin();

    // 单线程 poll 两路: 哪路有数据读哪路, 谁到 EOF 摘谁. 子进程两边一起灌也不会卡住.
    struct pollfd pfd[2];
    DStringA* outs[2] = { NULL, NULL };
    DBool isErr[2] = { false, false };
    DInt32 nfd = 0;
    if (cp.m_fdStdout >= 0)
    {
        pfd[nfd].fd = cp.m_fdStdout;
        pfd[nfd].events = POLLIN;
        pfd[nfd].revents = 0;
        outs[nfd] = outStdout;
        isErr[nfd] = false;
        nfd++;
    }
    if (cp.m_fdStderr >= 0)
    {
        pfd[nfd].fd = cp.m_fdStderr;
        pfd[nfd].events = POLLIN;
        pfd[nfd].revents = 0;
        outs[nfd] = outStderr;
        isErr[nfd] = true;
        nfd++;
    }

    DByte* buf = (DByte*)DALLOC((DSizeT)D_CHILD_READ_CHUNK);
    if (buf == NULL)
    {
        cp.Kill(true);
        cp.Wait(-1, NULL);
        return false;
    }
    const DUInt64 deadline = (timeoutMs < 0) ? 0 : DBaseAPI::MonotonicNs() + (DUInt64)timeoutMs * 1000000ULL;
    DBool timedOut = false;
    DBool ioErr = false;  // poll / read 出错 (不是 EOF): 输出收不全, 按失败收尾 (台账 §2.20)
    while (nfd > 0)
    {
        int waitMs = -1;
        if (timeoutMs >= 0)
        {
            DUInt64 now = DBaseAPI::MonotonicNs();
            if (now >= deadline)
            {
                timedOut = true;
                break;
            }
            DUInt64 left = (deadline - now) / 1000000ULL;
            waitMs = (left > 0x7FFFFFFFULL) ? 0x7FFFFFFF : (int)left;
            if (waitMs == 0) waitMs = 1;
        }
        int r = DUNIX_API_poll(pfd, (nfds_t)nfd, waitMs);
        if (r < 0)
        {
            if (errno == EINTR) continue;
            ioErr = true;
            break;
        }
        if (r == 0)
        {
            timedOut = true;
            break;
        }
        for (DInt32 k = 0; k < nfd;)
        {
            if ((pfd[k].revents & (POLLIN | POLLHUP | POLLERR)) == 0)
            {
                k++;
                continue;
            }
            DInt32 n = _PosixRead(pfd[k].fd, buf, D_CHILD_READ_CHUNK);
            if (n > 0)
            {
                if (outs[k] != NULL)
                {
                    DInt32 toAppend = n;
                    if (o.maxOutputBytes > 0)
                    {
                        DSizeT curLen = (DSizeT)outs[k]->GetDataLength();
                        if (curLen >= o.maxOutputBytes)
                        {
                            toAppend = 0;
                        }
                        else if ((DSizeT)toAppend > o.maxOutputBytes - curLen)
                        {
                            toAppend = (DInt32)(o.maxOutputBytes - curLen);
                        }
                    }
                    if (toAppend > 0)
                    {
                        DInt32 prevLen = outs[k]->GetDataLength();
                        if (toAppend > D_INT_MAX - prevLen)
                        {
                            ioErr = true;
                            break;
                        }
                        outs[k]->Append((const DChar*)buf, toAppend);
                        if (outs[k]->GetDataLength() != prevLen + toAppend)
                        {
                            ioErr = true;
                            break;
                        }
                    }
                }
                k++;
                continue;
            }
            if (n < 0)
            {
                ioErr = true;  // 读出错: 不能当 EOF 摘掉了事 —— 那样截断的输出会被当成完整的返回
                break;
            }
            // EOF: 这一路到头, 摘掉 (最后一项挪过来补位, 不递增 k).
            if (isErr[k])
                cp.CloseStderr();
            else
                cp.CloseStdout();
            nfd--;
            pfd[k] = pfd[nfd];
            outs[k] = outs[nfd];
            isErr[k] = isErr[nfd];
        }
        if (ioErr) break;
    }
    DFREE(buf);

    DInt32 code = -1;
    DBool finished = false;
    if (!timedOut && !ioErr)
    {
        DInt32 waitMs = -1;
        if (timeoutMs >= 0)
        {
            DUInt64 now = DBaseAPI::MonotonicNs();
            waitMs = (now >= deadline) ? 0 : (DInt32)((deadline - now) / 1000000ULL);
        }
        finished = cp.Wait(waitMs, &code);
        if (!finished) timedOut = true;
    }
    if (timedOut || ioErr)
    {
        cp.Kill(true);
        cp.Wait(-1, &code);
    }
    if (exitCode) *exitCode = code;
    return finished;
}

#endif  // BUILD_FOR_WINDOWS / POSIX

DUInt64 DChildProcess::GetPosixSpawnCount()
{
    return (DUInt64)DAtomLoad64(&s_posixSpawnCount);
}
