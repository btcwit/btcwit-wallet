//
//  DLog.cpp
//
//  Created by BTCWit Contributors on 18/03/2019 for Dream.
//  Copyright 2019. All rights reserved.
//

#include "DLog.h"
#include "Base/DAPI_Native.h"
#include "Base/DMemAlloc.h"
#include "Base/DStdLib.h"
#include "Base/DStrFmt.h"
#include "Base/DFile.h"
#include "Base/DTime.h"
#include "Base/DString.h"
#include "Base/DThread.h"
#include "Base/DAtomic.h"
#include "Base/DPath.h"
#include "Base/DNew.h"

/////////////////////////////////////////////////////////////////////////////
// 全局状态。所有写入路径都在 g_logMutex 保护下；读取（GetLogFile 等）
// 由调用方保证不在写入并发时调用。

static DFileHandle g_logFile = D_INVALID_FILE;
// g_logLevel 是唯一一个**在锁外**被读的全局: Log/LogStr 的第一行就要拿它做等级过滤,
// 那是每条日志都走的快路径, 不能为它进临界区。所以它必须是原子的 (2026-09 Base review §2.4)
// —— 早先是普通 DInt32, 写在 g_logMutex 里、读在锁外, 是货真价实的 data race。
// 其余全局 (g_logMode / g_colorEnabled / g_logFile / g_logSize / g_logPath) 读写都在
// g_logMutex 内 (DispatchLine 及其下游都是持锁调用的), 不需要原子。
static DAtomInt32 g_logLevel = DLogLevel_Info;
static DUInt32 g_logMode = DLogDest_Console;
static DUInt64 g_maxFileSize = 10ULL * 1024 * 1024;  // 10 MB
static DUInt32 g_maxRotateFiles = 5;
static DBool g_colorEnabled = true;
static DUInt64 g_logSize = 0;  // 当前日志文件已写字节 (open 时初始化, 写时累加) —
                               // 轮转判断用计数器, 不再每行 file.GetSize() (POSIX 3 次 lseek)
struct _DLoggerGlobals
{
    DStringA logPath;  // 记录当前文件路径用于轮转
    DMutexLock logMutex;
    DMutexLock asyncMtx;
    DCondVar asyncDrainCv;
    _DLoggerGlobals() : asyncDrainCv(asyncMtx) {}
};
union _DLoggerGlobalsStorage
{
    _DLoggerGlobals v;
    constexpr _DLoggerGlobalsStorage() {}
    ~_DLoggerGlobalsStorage() {}  // 由分配器终结回调在全部 TU 静态析构后统一销毁
};
static _DLoggerGlobalsStorage s_loggerGlobals;
static DBool s_loggerGlobalsAlive = false;
#define g_logPath (s_loggerGlobals.v.logPath)
#define g_logMutex (s_loggerGlobals.v.logMutex)
#define g_asyncMtx (s_loggerGlobals.v.asyncMtx)
#define g_asyncDrainCv (s_loggerGlobals.v.asyncDrainCv)

static inline DVoid _EnsureLoggerGlobals()
{
    if (!s_loggerGlobalsAlive)
    {
        DNewAt(&s_loggerGlobals.v) _DLoggerGlobals();
        s_loggerGlobalsAlive = true;
    }
}

DVoid DLogger_InitGlobals()
{
    _EnsureLoggerGlobals();
}

DVoid DLogger_FinalizeGlobals()
{
    if (!s_loggerGlobalsAlive) return;
    DLogger::ShutdownAsync();
    DLogger::CloseLogFile();
    s_loggerGlobals.v.~_DLoggerGlobals();
    s_loggerGlobalsAlive = false;
}

// 同线程全阶段重入保护:
//   t_inLogger 在 Log / LogStr 入口 (过滤后第一行, 早于 FmtStr2ListVA / DALLOC / GetLogTimeMs / TZ 加载)
//   以及后台 _AsyncFlushWorker 写盘期间置位, 任何内部二级日志调用立即无锁丢弃, 彻底杜绝无限递归爆栈。
//   t_inDispatch 标识当前线程正持有 g_logMutex 执行 DispatchLine, 供 _DrainAsyncRing / GetLogFile 避开重入死锁。
static thread_local DBool t_inLogger = false;
static thread_local DBool t_inDispatch = false;

struct _LogRecursionScope
{
    _LogRecursionScope()
    {
        t_inLogger = true;
    }
    ~_LogRecursionScope()
    {
        t_inLogger = false;
    }
    D_DISALLOW_COPY_AND_ASSIGN(_LogRecursionScope)
};

struct _LogDispatchScope
{
    _LogDispatchScope()
    {
        t_inDispatch = true;
    }
    ~_LogDispatchScope()
    {
        t_inDispatch = false;
    }
    D_DISALLOW_COPY_AND_ASSIGN(_LogDispatchScope)
};

// 保护调用方线程的 GetLastError() / errno 不被日志内部格式化或写盘系统调用冲刷。
struct _LogSavedErrorScope
{
#if defined(BUILD_FOR_WINDOWS)
    DWORD savedErr;
    _LogSavedErrorScope() : savedErr(DWinAPI_GetLastError()) {}
    ~_LogSavedErrorScope()
    {
        DWinAPI_SetLastError(savedErr);
    }
#else
    DInt32 savedErrno;
    _LogSavedErrorScope() : savedErrno(*DUNIX_API_errno_ptr()) {}
    ~_LogSavedErrorScope()
    {
        *DUNIX_API_errno_ptr() = savedErrno;
    }
#endif
    D_DISALLOW_COPY_AND_ASSIGN(_LogSavedErrorScope)
};

// ===== Async logging (opt-in) =====
static DVoid DispatchLine(DInt32 level, DCStr line, DInt32 len);  // fwd

namespace
{
struct AsyncLogEntry
{
    DInt32 level;
    DInt32 len;  // line 的实际字节数 — 全链路传长度, 下游不再重复 strlen
    DChar line[2048];
};
static DAtomInt32 g_asyncOn = 0;
static AsyncLogEntry* g_asyncRing = NULL;
static DUInt32 g_asyncCap = 0;
static DUInt32 g_asyncHead = 0;
static DUInt32 g_asyncCount = 0;
static DUInt64 g_asyncEnqSeq = 0;
static DUInt64 g_asyncDoneSeq = 0;
static DCondVar* g_asyncCv = NULL;
static DBool g_asyncStop = false;
static DBool g_asyncWorkerAlive = false;
static DUInt32 g_asyncWorkerTid = 0;
static DAtomInt32 g_asyncWorkerRunning = 0;

static DVoid* DX86_CCALL _AsyncFlushWorker(DVoid* arg)
{
    (void)arg;
    AsyncLogEntry tmp;
    for (;;)
    {
        DBool got = false;
        {
            DMutexLockGuard g(g_asyncMtx);
            while (!g_asyncStop && g_asyncCount == 0)
                g_asyncCv->Wait(D_INFINITE);
            if (g_asyncStop && g_asyncCount == 0) break;
            const AsyncLogEntry& src = g_asyncRing[g_asyncHead];
            tmp.level = src.level;
            DInt32 copyLen = src.len;
            if (copyLen < 0) copyLen = 0;
            if (copyLen >= (DInt32)sizeof(tmp.line)) copyLen = (DInt32)sizeof(tmp.line) - 1;
            DStdLib::memcpy(tmp.line, src.line, (DSizeT)copyLen);
            tmp.line[copyLen] = 0;
            tmp.len = copyLen;
            g_asyncHead = (g_asyncHead + 1) % g_asyncCap;
            g_asyncCount--;
            got = true;
        }
        if (got)
        {
            {
                _LogRecursionScope rec;
                DMutexLockGuard g(g_logMutex);
                _LogDispatchScope disp;
                DispatchLine(tmp.level, tmp.line, tmp.len);
            }
            {
                DMutexLockGuard g(g_asyncMtx);
                g_asyncDoneSeq++;
                if (g_asyncCount == 0) g_asyncDrainCv.NotifyAll();
            }
        }
    }
    {
        DMutexLockGuard g(g_asyncMtx);
        g_asyncDoneSeq = g_asyncEnqSeq;
        g_asyncDrainCv.NotifyAll();
    }
    DAtomStore32(&g_asyncWorkerRunning, 0);
    return NULL;
}

static DBool _AsyncEnqueue(DInt32 level, DCStr line, DInt32 len)
{
    DMutexLockGuard g(g_asyncMtx);
    if (DAtomLoad32(&g_asyncOn) == 0 || g_asyncCount >= g_asyncCap) return false;
    DUInt32 tail = (g_asyncHead + g_asyncCount) % g_asyncCap;
    g_asyncRing[tail].level = level;
    DUInt32 n = (len > 0) ? (DUInt32)len : 0;
    if (n + 1 > sizeof(g_asyncRing[tail].line)) n = sizeof(g_asyncRing[tail].line) - 1;
    DStdLib::memcpy(g_asyncRing[tail].line, line, n);
    g_asyncRing[tail].line[n] = 0;
    g_asyncRing[tail].len = (DInt32)n;
    g_asyncCount++;
    g_asyncEnqSeq++;
    g_asyncCv->Notify();
    return true;
}

// 必须在未持有 g_logMutex 时调用: 等待调用前已入队的全部异步日志落入 DispatchLine。
static DVoid _DrainAsyncRing()
{
    if (t_inDispatch) return;
    DMutexLockGuard g(g_asyncMtx);
    if (!g_asyncWorkerAlive || DAtomLoad32(&g_asyncWorkerRunning) == 0) return;
    if (DThread::GetCurThreadID() == g_asyncWorkerTid) return;
    const DUInt64 targetSeq = g_asyncEnqSeq;
    if (g_asyncDoneSeq >= targetSeq) return;
    if (g_asyncCv != NULL) g_asyncCv->Notify();
    while (DAtomLoad32(&g_asyncWorkerRunning) != 0 && g_asyncDoneSeq < targetSeq)
    {
        g_asyncDrainCv.Wait(50);
    }
}
}  // namespace


/////////////////////////////////////////////////////////////////////////////
// 颜色：spdlog 的级别色彩映射，照搬。
// Trace 灰、Debug 青、Info 默认、Warn 黄、Error/Final 红。

#if defined(BUILD_FOR_WINDOWS)
// Windows: SetConsoleTextAttribute；保存原属性以便 reset。
static WORD GetWinColorAttr(DInt32 level)
{
    switch (level)
    {
        case DLogLevel_Trace:
            return FOREGROUND_INTENSITY;  // 灰
        case DLogLevel_Debug:
            return FOREGROUND_GREEN | FOREGROUND_BLUE;  // 青
        case DLogLevel_Info:
            return FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE;  // 白（默认）
        case DLogLevel_Warning:
            return FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY;  // 亮黄
        case DLogLevel_Error:
            return FOREGROUND_RED | FOREGROUND_INTENSITY;  // 亮红
        case DLogLevel_ErrorFinal:
            return FOREGROUND_RED | FOREGROUND_INTENSITY | BACKGROUND_INTENSITY;  // 高亮红
        default:
            return FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE;
    }
}
#else
// Unix: ANSI escape sequences。
static DCStr GetAnsiColor(DInt32 level)
{
    switch (level)
    {
        case DLogLevel_Trace:
            return "\x1b[90m";  // bright black (gray)
        case DLogLevel_Debug:
            return "\x1b[36m";  // cyan
        case DLogLevel_Info:
            return "\x1b[0m";  // default
        case DLogLevel_Warning:
            return "\x1b[33m";  // yellow
        case DLogLevel_Error:
            return "\x1b[31m";  // red
        case DLogLevel_ErrorFinal:
            return "\x1b[1;31;47m";  // bold red on white
        default:
            return "\x1b[0m";
    }
}
static DCStr kAnsiReset = "\x1b[0m";
#endif

static DCStr LevelChar(DInt32 level)
{
    switch (level)
    {
        case DLogLevel_Trace:
            return "T";
        case DLogLevel_Debug:
            return "D";
        case DLogLevel_Info:
            return "I";
        case DLogLevel_Warning:
            return "W";
        case DLogLevel_Error:
            return "E";
        case DLogLevel_ErrorFinal:
            return "F";
        default:
            return "?";
    }
}


/////////////////////////////////////////////////////////////////////////////
// 文件轮转：当前文件 ≥ g_maxFileSize 时，原 file → file.1，file.1 → file.2 ...
// file.{maxRotateFiles-1} 被丢弃。新建空 file 继续写。
//
// 假设 g_logMutex 已被调用方持有。

static DVoid RotateIfNeeded()
{
    if (g_maxFileSize == 0) return;  // 用户禁用了轮转
    if (g_logPath.IsEmpty()) return;
    if (g_logSize < g_maxFileSize) return;  // 计数器判断 (优化), 不再每行查文件大小

    // 关掉当前文件。g_logSize 不能在这里清零 — 下面 rename/reopen 失败时还要
    // 用它恢复追加位置或维持轮转重试条件 (各自分支里处置)。
    DUInt64 carried = g_logSize;
    DFile file;
    file.Attach(g_logFile);
    file.Close();
    file.Detach();
    g_logFile = D_INVALID_FILE;

    // 推位：file.{N-1} 删；file.{i} -> file.{i+1}（i 从 N-2 倒推到 1）；file -> file.1
    DStringA basePath = g_logPath;
    // 简单版：直接用 basePath + "." + index 命名
    // file.{maxRotateFiles - 1} 删除（如果存在；删失败也不影响）
    DStringA oldest;
    oldest.Format("%s.%u", basePath.GetStr(), g_maxRotateFiles - 1);
    // 走 DBaseAPI::DeleteFileByPath 跨平台抽象 —— 同下面 rename 的理由, 另外
    // 旧的 #ifdef 里那支 DWinAPI_DeleteFileA 会按系统 ANSI 代码页解释路径, 日志
    // 目录含中文时删不掉最老一档 (静默失败 → 轮转文件越积越多)。
    DBaseAPI::DeleteFileByPath(oldest.GetStr());
    // PR-Q: 走 DFile::Rename 跨平台抽象, 不再 #ifdef + 直接 ::MoveFileA / ::rename.
    // 旧码靠 DStdLib.h 透传 <stdio.h> 拿 ::rename, abstraction 修干净后 Apple
    // clang 头文件不再 leak rename, build fail. 现在 DFile::Rename 内部走
    // DUNIX_API_rename / Win MoveFileW, consumer 不再触碰 platform symbol.
    for (DInt32 i = (DInt32)g_maxRotateFiles - 2; i >= 1; --i)
    {
        DStringA from, to;
        from.Format("%s.%d", basePath.GetStr(), i);
        to.Format("%s.%d", basePath.GetStr(), i + 1);
        DFile::Rename(from.GetStr(), to.GetStr());
    }
    DStringA first;
    first.Format("%s.1", basePath.GetStr());
    if (!DFile::Rename(basePath.GetStr(), first.GetStr()))
    {
        // rename 失败 (Windows 上查看器/AV 握着日志文件且未开 FILE_SHARE_DELETE):
        // 不能按"空文件"重开同一路径 — 会从 offset 0 覆写旧日志, 新旧行交织。
        // 退回: 重开原文件 seek 到尾继续追加, g_logSize 保持累计值, 下次超限再试。
        DFile keep;
        if (keep.OpenFileWrite(basePath.GetStr(), DFILE_OPEN_EXISTING) && keep.SeekToEnd())
        {
            g_logFile = keep.Detach();
            g_logSize = carried;
        }
        // 重开也失败 (磁盘满/权限): g_logFile 保持 invalid (本行起静默丢),
        // g_logSize 保持 ≥ 阈值 → 之后每行都会重进 RotateIfNeeded 重试 (自愈)。
        return;
    }

    // 重新创建空文件并 attach
    DFile fresh;
    if (fresh.OpenFileWrite(basePath.GetStr(), DFILE_OPEN_ALWAYS))
    {
        g_logFile = fresh.Detach();
        g_logSize = 0;
    }
    else
    {
        // reopen 失败: 旧版 g_logSize 已清零 → 轮转条件永不再触发, 文件 sink
        // 静默死亡到进程结束。保持 ≥ 阈值让下一行日志重试轮转。
        g_logSize = g_maxFileSize;
    }

    // fsync 父目录, 确保 rename + 新文件创建 元数据落盘 (防 power-loss
    // 时丢失轮转结果). Windows 上 MoveFileA + FlushFileBuffers 是 atomic+
    // durable, 走 NTFS journal 不需要单独 dirfd fsync.
#if !defined(BUILD_FOR_WINDOWS)
    {
        // 找 basePath 的父目录
        DStringA parent;
        DInt32 sep = -1;
        for (DInt32 i = basePath.GetDataLength() - 1; i >= 0; i--)
        {
            if (basePath[i] == '/' || basePath[i] == '\\')
            {
                sep = i;
                break;
            }
        }
        if (sep >= 0)
        {
            for (DInt32 i = 0; i < sep; i++)
                parent += basePath[i];
        }
        else
        {
            parent = ".";
        }
        if (parent.GetDataLength() == 0) parent = "/";

        DInt32 dfd = DUNIX_API_open(parent.GetStr(), 0 /*O_RDONLY*/, 0);
        if (dfd >= 0)
        {
            DUNIX_API_fsync(dfd);
            DUNIX_API_close(dfd);
        }
    }
#endif
}


/////////////////////////////////////////////////////////////////////////////
// 公开 API

DVoid DLogger::SetLogMode(DUInt32 mode, DCStr logPath)
{
    _EnsureLoggerGlobals();
    _DrainAsyncRing();
    DMutexLockGuard guard(g_logMutex);
    g_logMode = mode;

    DFile file;
    if (g_logFile != D_INVALID_FILE)
    {
        file.Attach(g_logFile);
        file.Close();
        file.Detach();
        g_logFile = D_INVALID_FILE;
        g_logSize = 0;
    }

    if ((mode & DLogDest_File) && logPath != NULL)
    {
        DFile fNew;
        if (fNew.OpenFileWrite(logPath, DFILE_OPEN_ALWAYS))
        {
            // 打开时查一次真实大小初始化计数器 (追加模式), 之后写入只累加.
            DInt64 sz = fNew.GetSize();
            g_logSize = (sz > 0) ? (DUInt64)sz : 0;
            fNew.SeekToEnd();
            g_logFile = fNew.Detach();
            g_logPath = logPath;
        }
    }
    else
    {
        // 赋值空 DStringA() 释放已有堆缓冲回 _nullStringA (DStringA::operator=("") 在 _nullStringA 上反而会 AllocBuffer(0))
        g_logPath = DStringA();
    }
}

DVoid DLogger::SetLogLevel(DInt32 level)
{
    DAtomStore32(&g_logLevel, level);
}

DInt32 DLogger::GetLogLevel()
{
    return DAtomLoad32(&g_logLevel);
}

DVoid DLogger::SetMaxFileSize(DUInt64 bytes)
{
    _EnsureLoggerGlobals();
    DMutexLockGuard guard(g_logMutex);
    g_maxFileSize = bytes;
}

DVoid DLogger::SetMaxRotateFiles(DUInt32 count)
{
    _EnsureLoggerGlobals();
    DMutexLockGuard guard(g_logMutex);
    g_maxRotateFiles = (count == 0) ? 1 : count;
}

DVoid DLogger::EnableColor(DBool enable)
{
    _EnsureLoggerGlobals();
    DMutexLockGuard guard(g_logMutex);
    g_colorEnabled = enable;
}

DVoid DLogger::CloseLogFile()
{
    _EnsureLoggerGlobals();
    _DrainAsyncRing();
    DMutexLockGuard guard(g_logMutex);
    if (g_logFile != D_INVALID_FILE)
    {
        DFile file;
        file.Attach(g_logFile);
        file.Close();
        file.Detach();
    }
    g_logFile = D_INVALID_FILE;
    g_logSize = 0;
    g_logPath = DStringA();
}

DFileHandle DLogger::GetLogFile()
{
    if (!s_loggerGlobalsAlive || t_inDispatch) return g_logFile;
    DMutexLockGuard guard(g_logMutex);
    return g_logFile;
}

DVoid DLogger::Flush()
{
    _EnsureLoggerGlobals();
    _DrainAsyncRing();
    DMutexLockGuard guard(g_logMutex);
    if (g_logFile != D_INVALID_FILE)
    {
        DFile file;
        file.Attach(g_logFile);
        file.Flush();
        file.Detach();
    }
}

DVoid DLogger::WaitBreak()
{
    // 钩子：调试器可在此 break；release 不做事。
}

DVoid DLogger::SetAsyncMode(DBool on, DUInt32 capacity)
{
    _EnsureLoggerGlobals();
    if (on)
    {
        DMutexLockGuard g(g_asyncMtx);
        if (DAtomLoad32(&g_asyncOn) != 0 || g_asyncWorkerAlive) return;
        if (capacity == 0) capacity = 1024;
        if (capacity > 65536) capacity = 65536;
        g_asyncRing = (AsyncLogEntry*)DALLOC(sizeof(AsyncLogEntry) * (DSizeT)capacity);
        if (g_asyncRing == NULL) return;
        g_asyncCap = capacity;
        g_asyncHead = 0;
        g_asyncCount = 0;
        g_asyncDoneSeq = g_asyncEnqSeq;
        g_asyncStop = false;
        if (g_asyncCv == NULL)
        {
            DVoid* cvMem = DALLOC(sizeof(DCondVar));
            if (cvMem != NULL) g_asyncCv = DNewAt(cvMem) DCondVar(g_asyncMtx);
        }
        if (g_asyncCv == NULL)
        {
            DFREE(g_asyncRing);
            g_asyncRing = NULL;
            g_asyncCap = 0;
            return;
        }
        DUInt32 tid = 0;
        DAtomStore32(&g_asyncWorkerRunning, 1);  // 先记再起
        if (DThread::Create(&_AsyncFlushWorker, NULL, &tid))
        {
            g_asyncWorkerTid = tid;
            g_asyncWorkerAlive = true;
            DAtomStore32(&g_asyncOn, 1);
        }
        else
        {
            DAtomStore32(&g_asyncWorkerRunning, 0);
            DFREE(g_asyncRing);
            g_asyncRing = NULL;
            if (g_asyncCv != NULL)
            {
                g_asyncCv->~DCondVar();
                DFREE(g_asyncCv);
                g_asyncCv = NULL;
            }
            g_asyncCap = 0;
            g_asyncCount = 0;
            g_asyncHead = 0;
        }
    }
    else
    {
        ShutdownAsync();
    }
}

DVoid DLogger::ShutdownAsync()
{
    _EnsureLoggerGlobals();
    DUInt32 tid = 0;
    {
        DMutexLockGuard g(g_asyncMtx);
        if (!g_asyncWorkerAlive) return;
        g_asyncStop = true;
        DAtomStore32(&g_asyncOn, 0);
        tid = g_asyncWorkerTid;
        if (g_asyncCv != NULL) g_asyncCv->NotifyAll();
    }
    if (tid != 0) DThread::WaitFinish(tid, D_INFINITE);
    while (DAtomLoad32(&g_asyncWorkerRunning) != 0)
        DThread::SleepMs(1);

    DMutexLockGuard g(g_asyncMtx);
    if (g_asyncRing != NULL)
    {
        DFREE(g_asyncRing);
        g_asyncRing = NULL;
    }
    if (g_asyncCv != NULL)
    {
        g_asyncCv->~DCondVar();
        DFREE(g_asyncCv);
        g_asyncCv = NULL;
    }
    g_asyncCap = 0;
    g_asyncCount = 0;
    g_asyncHead = 0;
    g_asyncWorkerAlive = false;
    g_asyncWorkerTid = 0;
    g_asyncDrainCv.NotifyAll();
}


/////////////////////////////////////////////////////////////////////////////
// 写入路径

static DCStr ShortFile(DCStr file)
{
    if (file == NULL) return "";
    DCStr last = file;
    for (DCStr p = file; *p; ++p)
    {
        if (*p == '/' || *p == '\\') last = p + 1;
    }
    return last;
}

static inline DVoid _LinePut(DChar* out, DInt32 cap, DInt32& n, DCStr s)
{
    if (s == NULL) return;
    while (*s != 0 && n < cap - 1)
        out[n++] = *s++;
}
static inline DVoid _LinePutU(DChar* out, DInt32 cap, DInt32& n, DUInt32 v)
{
    DChar tmp[12];
    DInt32 k = 0;
    do
    {
        tmp[k++] = (DChar)('0' + v % 10);
        v /= 10;
    } while (v != 0);
    while (k > 0 && n < cap - 1)
        out[n++] = tmp[--k];
}

static DInt32 FormatLine(DChar* outBuf, DInt32 bufSize, DInt32 level, DCStr mod, DCStr file, DInt32 line, DCStr body)
{
    if (outBuf == NULL || bufSize <= 0) return 0;
    DChar t[16];
    DTime::GetLogTimeMs(t, (DInt32)sizeof(t));
    DInt32 n = 0;
    _LinePut(outBuf, bufSize, n, "[");
    _LinePut(outBuf, bufSize, n, t);
    _LinePut(outBuf, bufSize, n, "][T:");
    _LinePutU(outBuf, bufSize, n, DThread::GetCurThreadID());
    _LinePut(outBuf, bufSize, n, "][");
    _LinePut(outBuf, bufSize, n, LevelChar(level));
    if (mod && mod[0])
    {
        _LinePut(outBuf, bufSize, n, "][");
        _LinePut(outBuf, bufSize, n, mod);
    }
    _LinePut(outBuf, bufSize, n, "] ");
    _LinePut(outBuf, bufSize, n, body);
    _LinePut(outBuf, bufSize, n, " (");
    _LinePut(outBuf, bufSize, n, ShortFile(file));
    _LinePut(outBuf, bufSize, n, ":");
    if (line < 0)
    {
        _LinePut(outBuf, bufSize, n, "-");
        _LinePutU(outBuf, bufSize, n, (DUInt32)0 - (DUInt32)line);
    }
    else
    {
        _LinePutU(outBuf, bufSize, n, (DUInt32)line);
    }
    _LinePut(outBuf, bufSize, n, ")\n");
    // 若超长消息在 2048 字节缓冲上限处截断导致末尾 '\n' 未能写入, 强制将 NUL 前一字节置为 '\n',
    // 防止截断行与下一条日志记录粘连在同一行。
    if (n >= 1 && bufSize >= 2 && outBuf[n - 1] != '\n')
    {
        outBuf[bufSize - 2] = '\n';
        n = bufSize - 1;
    }
    outBuf[n] = 0;
    return n;
}

static DVoid WriteToConsole(DInt32 level, DCStr line, DInt32 lineLen)
{
    if (lineLen <= 0) return;
    DBool isErr = (level >= DLogLevel_Error);
    DInt32 fd = isErr ? DBaseAPI::GetStderrFd() : DBaseAPI::GetStdoutFd();
    if (g_colorEnabled)
    {
#if defined(BUILD_FOR_WINDOWS)
        HANDLE hOut = (HANDLE)(uintptr_t)(DUInt32)fd;  // 零扩展, 修复高位置 1 控制台句柄被符号扩展的问题
        static WORD s_origAttr[2];
        static HANDLE s_cachedHandle[2] = { INVALID_HANDLE_VALUE, INVALID_HANDLE_VALUE };
        static DBool s_isConsole[2] = { false, false };
        DInt32 idx = isErr ? 1 : 0;
        if (s_cachedHandle[idx] != hOut)
        {
            DWORD mode = 0;
            s_isConsole[idx] = ::GetConsoleMode(hOut, &mode) ? true : false;
            CONSOLE_SCREEN_BUFFER_INFO info = {};
            DBool got = s_isConsole[idx] && DWinAPI_GetConsoleScreenBufferInfo(hOut, &info);
            s_origAttr[idx] = got ? info.wAttributes : (FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE);
            s_cachedHandle[idx] = hOut;
        }
        if (!s_isConsole[idx])
        {
            DBaseAPI::FileWriteRaw(fd, line, (DUInt32)lineLen);
            return;
        }
        DWinAPI_SetConsoleTextAttribute(hOut, GetWinColorAttr(level));
        DBaseAPI::FileWriteRaw(fd, line, (DUInt32)lineLen);
        DWinAPI_SetConsoleTextAttribute(hOut, s_origAttr[idx]);
        return;
#else
        if (!DBaseAPI::IsTerminalFd(fd))
        {
            DBaseAPI::FileWriteRaw(fd, line, (DUInt32)lineLen);
            return;
        }
        const char* col = GetAnsiColor(level);
        DSizeT colLen = DStdLib::strlen(col);
        DSizeT rstLen = DStdLib::strlen(kAnsiReset);
        DChar combined[2112];
        if (colLen + (DSizeT)lineLen + rstLen <= sizeof(combined))
        {
            DStdLib::memcpy(combined, col, colLen);
            DStdLib::memcpy(combined + colLen, line, (DSizeT)lineLen);
            DStdLib::memcpy(combined + colLen + (DSizeT)lineLen, kAnsiReset, rstLen);
            DBaseAPI::FileWriteRaw(fd, combined, (DUInt32)(colLen + (DSizeT)lineLen + rstLen));
        }
        else
        {
            DBaseAPI::FileWriteRaw(fd, col, (DUInt32)colLen);
            DBaseAPI::FileWriteRaw(fd, line, (DUInt32)lineLen);
            DBaseAPI::FileWriteRaw(fd, kAnsiReset, (DUInt32)rstLen);
        }
        return;
#endif
    }
    DBaseAPI::FileWriteRaw(fd, line, (DUInt32)lineLen);
}

static DVoid WriteToFile(DCStr line, DInt32 lineLen)
{
    if (g_logFile == D_INVALID_FILE || lineLen <= 0) return;
    DInt32 wrote = DBaseAPI::FileWriteRaw((DInt32)(DSizeT)g_logFile, line, (DUInt32)lineLen);
    if (wrote > 0)
    {
        g_logSize += (DUInt64)wrote;
        RotateIfNeeded();
    }
}

static DVoid DispatchLine(DInt32 level, DCStr line, DInt32 len)
{
    if ((g_logMode & DLogDest_Console) != 0)
    {
        WriteToConsole(level, line, len);
    }
    if ((g_logMode & DLogDest_File) != 0)
    {
        WriteToFile(line, len);
    }
    if (level >= DLogLevel_Error && g_logFile != D_INVALID_FILE)
    {
        DFile file;
        file.Attach(g_logFile);
        file.Flush();
        file.Detach();
    }
}

DVoid DLogger::Log(DInt32 level, DCStr mod, DCStr file, DInt32 line, DCStr msg, ...)
{
    if (level < DAtomLoad32(&g_logLevel) || level >= DLogLevel_Off) return;
    if (t_inLogger) return;
    _LogRecursionScope recGuard;
    _LogSavedErrorScope errGuard;

    DChar bodyStack[1024];
    DChar* body = bodyStack;
    DChar* bodyHeap = NULL;
    DVAList va;
    D_VA_Start(va, msg);
    DPrintNode* pList = DStrFmt::FmtStr2ListVA(msg, va);
    D_VA_End(va);
    if (pList == NULL) return;
    DUInt32 nLen = (DUInt32)pList->nStrLen;
    if (nLen + 1 > sizeof(bodyStack))
    {
        bodyHeap = (DChar*)DALLOC(nLen + 1);
        body = bodyHeap;
    }
    if (body == NULL)
    {
        DStrFmt::FreeNodeList(pList);
        return;
    }
    DStrFmt::PList2Buffer(pList, body, nLen + 1);
    body[nLen] = 0;
    DStrFmt::FreeNodeList(pList);

    DChar lineStack[2048];
    DInt32 lineLen = FormatLine(lineStack, sizeof(lineStack), level, mod, file, line, body);

    _EnsureLoggerGlobals();
    if (DAtomLoad32(&g_asyncOn) != 0 && level < DLogLevel_Error && _AsyncEnqueue(level, lineStack, lineLen))
    {
        // dispatched to ring, fast return.
    }
    else
    {
        if (DAtomLoad32(&g_asyncOn) != 0)
        {
            _DrainAsyncRing();
        }
        DMutexLockGuard guard(g_logMutex);
        _LogDispatchScope dispGuard;
        DispatchLine(level, lineStack, lineLen);
    }

    if (level >= DLogLevel_Error)
    {
        WaitBreak();
    }
    if (bodyHeap) DFREE(bodyHeap);
}

DVoid DLogger::LogStr(DInt32 level, DCStr mod, DCStr msg)
{
    if (level < DAtomLoad32(&g_logLevel) || level >= DLogLevel_Off) return;
    if (t_inLogger) return;
    _LogRecursionScope recGuard;
    _LogSavedErrorScope errGuard;

    DChar lineStack[2048];
    DInt32 lineLen = FormatLine(lineStack, sizeof(lineStack), level, mod, "", 0, msg ? msg : "");

    _EnsureLoggerGlobals();
    if (DAtomLoad32(&g_asyncOn) != 0 && level < DLogLevel_Error && _AsyncEnqueue(level, lineStack, lineLen))
    {
        // dispatched to ring, fast return.
    }
    else
    {
        if (DAtomLoad32(&g_asyncOn) != 0)
        {
            _DrainAsyncRing();
        }
        DMutexLockGuard guard(g_logMutex);
        _LogDispatchScope dispGuard;
        DispatchLine(level, lineStack, lineLen);
    }

    if (level >= DLogLevel_Error)
    {
        WaitBreak();
    }
}
