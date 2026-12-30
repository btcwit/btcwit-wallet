//
//  DAPI_Fs.cpp
//
//  DBaseAPI 的文件系统补充 (2026-09, review R3.6 / R3.8):
//    FileTruncateFd / CopyFileByPath —— DAsyncFile 路径级异步操作缺的两块基础能力;
//    FsWatch* —— 文件系统事件监视的三平台后端 (Linux inotify / Mac kqueue EVFILT_VNODE /
//                Windows ReadDirectoryChangesW). Async/DAsyncFsEvent 只调这组静态函数, 平台头全留在这里.
//  前导头必须第一个 include (mac 的 _XOPEN_SOURCE 时机, 见 DAPI_Prologue.h).
//
#include "Base/DAPI_Prologue.h"
#include "Base/DStdLib.h"
#include "Base/DBuffer.h"
#if !defined(BUILD_FOR_WINDOWS)
#include <limits.h>  // Native path capacity, kept inside the OS facade.
#endif

#if !defined(BUILD_FOR_WINDOWS)
DBool _DWritePrivateFileAtomic(DCStr path, const DVoid* data, DInt32 size)
{
    if (!path || !*path || !data || size <= 0) return false;
    return DBaseAPI::FileWriteAtomic(path, data, (DSizeT)size, true);
}
#endif

// ============================================================================
// FileTruncateFd / CopyFileByPath / FileWriteAtomic
// ============================================================================

DBool DBaseAPI::FileTruncateFd(DInt32 fd, DInt64 size)
{
    if (D_FD_INVALID(fd) || size < 0) return false;
#if defined(BUILD_FOR_WINDOWS)
    HANDLE h = (HANDLE)(uintptr_t)(DUInt32)fd;
    LARGE_INTEGER pos;
    pos.QuadPart = size;
    if (!::SetFilePointerEx(h, pos, nullptr, FILE_BEGIN)) return false;
    return ::SetEndOfFile(h) != 0;  // 文件指针位置无所谓: 本库的读写全走 FilePRead/FilePWrite 的显式 offset
#else
    int rc;
    do
    {
        rc = ::ftruncate((int)fd, (off_t)size);
    } while (rc < 0 && errno == EINTR);
    return rc == 0;
#endif
}

DBool DBaseAPI::FileWriteAtomic(const char* path, const DVoid* data, DSizeT size, DBool privatePerm)
{
    if (path == nullptr || path[0] == '\0' || (size > 0 && data == nullptr)) return false;
    const DSizeT plen = DStdLib::strlen(path);
    if (plen > (DSizeT)D_INT_MAX - 64) return false;

    // 提取父目录供 RenamePath 之后的 SyncDir 使用。
    DInt32 lastSep = -1;
    for (DSizeT i = 0; i < plen; i++)
    {
        if (path[i] == '/'
#if defined(BUILD_FOR_WINDOWS)
            || path[i] == '\\'
#endif
        )
        {
            lastSep = (DInt32)i;
        }
    }
    char stackDir[512];
    DBuffer heapDir;
    const char* parentDir = ".";
    if (lastSep == 0)
    {
#if defined(BUILD_FOR_WINDOWS)
        parentDir = (path[0] == '\\') ? "\\" : "/";
#else
        parentDir = "/";
#endif
    }
#if defined(BUILD_FOR_WINDOWS)
    else if (lastSep == 2 && path[1] == ':')
    {
        stackDir[0] = path[0];
        stackDir[1] = ':';
        stackDir[2] = path[2];
        stackDir[3] = '\0';
        parentDir = stackDir;
    }
#endif
    else if (lastSep > 0)
    {
        if ((DSizeT)lastSep < sizeof(stackDir))
        {
            DStdLib::memcpy(stackDir, path, (DSizeT)lastSep);
            stackDir[lastSep] = '\0';
            parentDir = stackDir;
        }
        else
        {
            if (!heapDir.Reserve(lastSep + 1)) return false;
            char* d = (char*)heapDir.GetBuf();
            DStdLib::memcpy(d, path, (DSizeT)lastSep);
            d[lastSep] = '\0';
            parentDir = d;
        }
    }

    // 构造同目录临时路径 <path>.tmp.<pid>.<tid>.<seq>
    const DSizeT tmpCap = plen + 64;
    char stackTmp[576];
    DBuffer heapTmp;
    char* tmpPath = stackTmp;
    if (tmpCap > sizeof(stackTmp))
    {
        if (!heapTmp.Reserve((DInt32)tmpCap)) return false;
        tmpPath = (char*)heapTmp.GetBuf();
    }

    static DAtomInt32 s_atomicSeq;
#if defined(BUILD_FOR_WINDOWS)
    (void)privatePerm;
    const DUInt32 pid = (DUInt32)::GetCurrentProcessId();
    const DUInt32 tid = (DUInt32)::GetCurrentThreadId();
    HANDLE h = INVALID_HANDLE_VALUE;
    for (DInt32 attempt = 0; attempt < 8; ++attempt)
    {
        const DUInt32 seq = (DUInt32)DAtomFetchAdd32(&s_atomicSeq, 1) + 1u;
        const DInt32 n = DStdLib::snprintf(tmpPath, (DInt32)tmpCap, "%s.tmp.%u.%u.%u", path, pid, tid, seq);
        if (n <= 0 || (DSizeT)n >= tmpCap) return false;
        _WPath wtmp;
        if (!_Utf8ToWPath(tmpPath, wtmp)) return false;
        h = ::CreateFileW(wtmp.Get(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) break;
        const DWORD err = ::GetLastError();
        if (err != ERROR_FILE_EXISTS && err != ERROR_ALREADY_EXISTS) return false;
    }
    if (h == INVALID_HANDLE_VALUE) return false;

    DBool ok = true;
    const DByte* p = (const DByte*)data;
    DSizeT done = 0;
    while (done < size)
    {
        const DSizeT rem = size - done;
        const DWORD chunk = (rem > (DSizeT)(64u * 1024u * 1024u)) ? (DWORD)(64u * 1024u * 1024u) : (DWORD)rem;
        DWORD wrote = 0;
        if (!::WriteFile(h, p + done, chunk, &wrote, nullptr) || wrote == 0)
        {
            ok = false;
            break;
        }
        done += (DSizeT)wrote;
    }
    if (ok && !::FlushFileBuffers(h)) ok = false;
    if (!::CloseHandle(h)) ok = false;
    if (!ok)
    {
        DBaseAPI::DeleteFileByPath(tmpPath);
        return false;
    }
    if (!DBaseAPI::RenamePath(tmpPath, path))
    {
        DBaseAPI::DeleteFileByPath(tmpPath);
        return false;
    }
    if (!DBaseAPI::SyncDir(parentDir)) return false;
    return true;
#else
    const DUInt32 pid = (DUInt32)::getpid();
    const DUInt32 tid = DUnixAPI::thread_self_id();
    int oflags = O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC;
#ifdef O_NOFOLLOW
    oflags |= O_NOFOLLOW;
#endif
    const mode_t createMode = privatePerm ? (mode_t)0600 : (mode_t)0644;
    int fd = -1;
    for (DInt32 attempt = 0; attempt < 8; ++attempt)
    {
        const DUInt32 seq = (DUInt32)DAtomFetchAdd32(&s_atomicSeq, 1) + 1u;
        const DInt32 n = DStdLib::snprintf(tmpPath, (DInt32)tmpCap, "%s.tmp.%u.%u.%u", path, pid, tid, seq);
        if (n <= 0 || (DSizeT)n >= tmpCap) return false;
        do
        {
            fd = ::open(tmpPath, oflags, createMode);
        } while (fd < 0 && errno == EINTR);
        if (fd >= 0) break;
        if (errno != EEXIST) return false;
    }
    if (fd < 0) return false;

    DBool ok = true;
    if (privatePerm && ::fchmod(fd, (mode_t)0600) != 0) ok = false;

    const DByte* p = (const DByte*)data;
    DSizeT done = 0;
    while (ok && done < size)
    {
        const DSizeT rem = size - done;
        const size_t chunk = (rem > (DSizeT)(64u * 1024u * 1024u)) ? (size_t)(64u * 1024u * 1024u) : (size_t)rem;
        ssize_t n = ::write(fd, p + done, chunk);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0)
        {
            ok = false;
            break;
        }
        done += (DSizeT)n;
    }
    if (ok && !DBaseAPI::FileSync((DInt32)fd)) ok = false;
    // A failed close may already have released the fd; never retry it.
    if (::close(fd) != 0) ok = false;
    if (!ok)
    {
        DBaseAPI::DeleteFileByPath(tmpPath);
        return false;
    }
    if (!DBaseAPI::RenamePath(tmpPath, path))
    {
        DBaseAPI::DeleteFileByPath(tmpPath);
        return false;
    }
    if (!DBaseAPI::SyncDir(parentDir)) return false;
    return true;
#endif
}

DBool DBaseAPI::CopyFileByPath(const char* from, const char* to, DBool overwrite)
{
    if (from == nullptr || to == nullptr || from[0] == 0 || to[0] == 0) return false;
#if defined(BUILD_FOR_WINDOWS)
    _WPath wf, wt;
    if (!_Utf8ToWPath(from, wf)) return false;
    if (!_Utf8ToWPath(to, wt)) return false;
    return ::CopyFileW(wf.Get(), wt.Get(), overwrite ? FALSE : TRUE) != 0;
#else
    int in;
    do
    {
        in = ::open(from, O_RDONLY | O_CLOEXEC);
    } while (in < 0 && errno == EINTR);
    if (in < 0) return false;
    struct stat st;
    if (::fstat(in, &st) != 0)
    {
        int e = errno;
        ::close(in);
        errno = e;
        return false;
    }
    if (!S_ISREG(st.st_mode))
    {
        ::close(in);
        errno = S_ISDIR(st.st_mode) ? EISDIR : EINVAL;
        return false;
    }

#if defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    // APFS CoW 快路径: 目标不存在时 clonefile 零拷贝且原子保留权限与时间戳。
    // 目标已存在时不调 clonefile (它报 EEXIST, 且同文件如大小写不敏感的 A.txt→a.txt 必须走下方 dev/ino 守卫)。
    if (!overwrite)
    {
        if (::clonefile(from, to, 0) == 0)
        {
            ::close(in);
            return true;
        }
    }
    else
    {
        struct stat preDst;
        if (::lstat(to, &preDst) != 0 && errno == ENOENT)
        {
            if (::clonefile(from, to, 0) == 0)
            {
                ::close(in);
                return true;
            }
        }
    }
#endif

    // 先分配用户态缓冲, 再打开/截断目标文件 —— 防止 OOM 时误把已有目标清空并 unlink 删除!
    const DSizeT kChunk = 64 * 1024;
    DByte* buf = (DByte*)DALLOC(kChunk);
    if (buf == nullptr)
    {
        ::close(in);
        errno = ENOMEM;
        return false;
    }

    // 目标先不带 O_TRUNC 打开, 比过 dev / ino 再截断 (Base review 2026-09-25 D7): 源和目标是同一文件时
    // (同一路径、"./x" 与 "x"、硬链接、APFS 大小写不敏感下的 "A.txt" → "a.txt") 失败返 EINVAL, 源不动。
    int oflags = O_WRONLY | O_CREAT | O_CLOEXEC | (overwrite ? 0 : O_EXCL);
    int out;
    do
    {
        out = ::open(to, oflags, (int)(st.st_mode & 0777));
    } while (out < 0 && errno == EINTR);
    if (out < 0)
    {
        int e = errno;
        DFREE(buf);
        ::close(in);
        errno = e;
        return false;
    }
    struct stat dstSt;
    DBool sameFile = false;
    int statErr = 0;
    if (::fstat(out, &dstSt) != 0)
        statErr = errno;
    else
        sameFile = (dstSt.st_dev == st.st_dev && dstSt.st_ino == st.st_ino);
    int truncRc = 0;
    if (!sameFile && statErr == 0)
    {
        do
        {
            truncRc = ::ftruncate(out, 0);
        } while (truncRc < 0 && errno == EINTR);
    }
    if (sameFile || statErr != 0 || truncRc != 0)
    {
        int e = sameFile ? EINVAL : (statErr != 0 ? statErr : errno);
        DFREE(buf);
        ::close(out);
        ::close(in);
        errno = e;
        return false;
    }

    // 同步源文件权限位: overwrite=true 覆盖已有文件时 open 忽略 mode 参数, 必须显式 fchmod。
    if (::fchmod(out, (mode_t)(st.st_mode & 07777)) != 0)
    {
        (void)::fchmod(out, (mode_t)(st.st_mode & 0777));
    }

    DBool ok = true;
    int err = 0;
    DBool needReadLoop = true;

#if (defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)) && defined(SYS_copy_file_range)
    // Linux 内核态零拷贝快路径; 遇跨挂载点 EXDEV / 老内核 ENOSYS / 特殊文件系统 EINVAL 无缝回退 read/write 循环
    // (off_in/off_out 传 nullptr 使内核同步推进两端文件偏移, 半程回退亦不丢不重)。
    DBool copiedAny = false;
    while (ok)
    {
        const size_t kRangeChunk = 16u * 1024u * 1024u;
        ssize_t r = ::syscall(SYS_copy_file_range, in, nullptr, out, nullptr, kRangeChunk, 0u);
        if (r > 0)
        {
            copiedAny = true;
            continue;
        }
        if (r == 0)
        {
            // 若已拷贝过数据且返 0, 已达 EOF; 若首调返 0 (可能是 0 字节文件, 也可能是 /proc 等 st_size==0 伪文件),
            // 落入下方 read 探一次即可 (真 0 字节文件一次 read 返 0 结束, 伪文件正常拷完)。
            if (copiedAny) needReadLoop = false;
            break;
        }
        if (errno == EINTR) continue;
        if (errno == EXDEV || errno == ENOSYS || errno == EINVAL || errno == EOPNOTSUPP || errno == EBADF)
        {
            break;  // 回退用户态 read/write
        }
        err = errno;
        ok = false;
        break;
    }
#endif

    while (ok && needReadLoop)
    {
        ssize_t n = ::read(in, buf, kChunk);
        if (n == 0) break;
        if (n < 0)
        {
            if (errno == EINTR) continue;
            err = errno;
            ok = false;
            break;
        }
        ssize_t done = 0;
        while (done < n)
        {
            ssize_t m = ::write(out, buf + done, (size_t)(n - done));
            if (m < 0)
            {
                if (errno == EINTR) continue;
                err = errno;
                ok = false;
                break;
            }
            done += m;
        }
    }
    if (ok)
    {
        // 台账 §4.9: 把源文件的 atime / mtime 带过去 (Win 的 CopyFileW 本来就保留, 两端对齐)。设不上不算复制失败 ——
        // 内容已经完整写好了。
        struct timespec ts[2];
#if defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
        ts[0] = st.st_atimespec;
        ts[1] = st.st_mtimespec;
#else
        ts[0] = st.st_atim;
        ts[1] = st.st_mtim;
#endif
        int tr = ::futimens(out, ts);
        (void)tr;
    }
    DFREE(buf);
    ::close(in);
    if (::close(out) != 0 && ok)
    {
        err = errno;
        ok = false;
    }
    if (!ok)
    {
        ::unlink(to);  // 不留半截
        errno = err;
    }
    return ok;
#endif
}

// ============================================================================
// FsWatch — 文件系统事件监视. 三平台共用一个"解析好的事件队列", 后端只管往里推.
// ============================================================================
namespace _DAPI_Fs
{
struct EvNode
{
    EvNode* next;
    DUInt32 events;
    DBool isDir;
    char name[1];  // 变长, NUL 结尾
};

struct EvQueue
{
    EvNode* head;
    EvNode* tail;
};

static DInt32 _StrLen(const char* s)
{
    DInt32 n = 0;
    if (s != nullptr)
        while (s[n] != 0)
            n++;
    return n;
}

#if !defined(BUILD_FOR_WINDOWS)  // Win 后端存的是 wchar_t 串, 用不到 (MSVC /W4 C4505 未引用的内部函数)
static char* _StrDup(const char* s)
{
    DInt32 n = _StrLen(s);
    char* d = (char*)DALLOC((DSizeT)n + 1);
    if (d == nullptr) return nullptr;
    if (n > 0) DStdLib::memcpy(d, s, (DSizeT)n);
    d[n] = 0;
    return d;
}
#endif

// out = a + "/" + b. a / b 任一为空就不加分隔符. 放不下返 false (out 置空串).
static DBool _JoinPath(char* out, DInt32 cap, const char* a, const char* b)
{
    DInt32 la = _StrLen(a), lb = _StrLen(b);
    DInt32 need = la + lb + ((la > 0 && lb > 0) ? 1 : 0);
    if (cap <= 0) return false;
    if (need + 1 > cap)
    {
        out[0] = 0;
        return false;
    }
    DInt32 p = 0;
    if (la > 0)
    {
        DStdLib::memcpy(out, a, (DSizeT)la);
        p = la;
    }
    if (la > 0 && lb > 0) out[p++] = '/';
    if (lb > 0)
    {
        DStdLib::memcpy(out + p, b, (DSizeT)lb);
        p += lb;
    }
    out[p] = 0;
    return true;
}

// name = rel + "/" + leaf (rel 可空 = 根下直接子项; leaf 可空 = rel 本身).
static DVoid _QueuePush(EvQueue* q, DUInt32 events, DBool isDir, const char* rel, const char* leaf)
{
    char name[1024];
    if (!_JoinPath(name, (DInt32)sizeof(name), rel, leaf)) return;  // 超长: 丢 (DFsWatchEvent::name 上限)
    DInt32 len = _StrLen(name);
    EvNode* n = (EvNode*)DALLOC(sizeof(EvNode) + (DSizeT)len);
    if (n == nullptr) return;
    n->next = nullptr;
    n->events = events;
    n->isDir = isDir;
    DStdLib::memcpy(n->name, name, (DSizeT)len + 1);
    if (q->tail != nullptr)
        q->tail->next = n;
    else
        q->head = n;
    q->tail = n;
}

static DBool _QueuePop(EvQueue* q, DBaseAPI::DFsWatchEvent* out)
{
    EvNode* n = q->head;
    if (n == nullptr) return false;
    q->head = n->next;
    if (q->head == nullptr) q->tail = nullptr;
    out->events = n->events;
    out->isDir = n->isDir;
    DInt32 len = _StrLen(n->name);
    if (len >= (DInt32)sizeof(out->name)) len = (DInt32)sizeof(out->name) - 1;
    DStdLib::memcpy(out->name, n->name, (DSizeT)len);
    out->name[len] = 0;
    DFREE(n);
    return true;
}

static DVoid _QueueClear(EvQueue* q)
{
    while (q->head != nullptr)
    {
        EvNode* n = q->head;
        q->head = n->next;
        DFREE(n);
    }
    q->tail = nullptr;
}
}  // namespace _DAPI_Fs

#if defined(BUILD_FOR_WINDOWS)

// ----------------------------------------------------------------------------
// Windows: ReadDirectoryChangesW (overlapped) + watcher 线程.
//
// 线程只做三件事: 发 RDCW → 等 (完成事件 | 停止事件) → 解析 FILE_NOTIFY_INFORMATION 链推进队列并
// IOWakeFire. loop 线程那边 wake socket 可读 → FsWatchNext 弹队列 (锁) → 空了 IOWakeDrain.
// 单文件监视: RDCW 只认目录, 所以监视父目录再按最后一段文件名过滤 (NTFS 不分大小写, lstrcmpiW).
// ----------------------------------------------------------------------------
struct DFsWatch
{
    HANDLE hDir;
    HANDLE hThread;
    HANDLE hStop;   // manual-reset: Destroy 通知线程退出
    HANDLE hEvent;  // overlapped 完成事件 (auto-reset)
    OVERLAPPED ov;
    DIOWake* wake;
    CRITICAL_SECTION lock;
    _DAPI_Fs::EvQueue queue;
    DByte* buf;
    DWORD bufSize;
    BOOL recursive;
    wchar_t* wdir;   // 监视的目录 (W, 不带尾分隔符)
    wchar_t* wfile;  // 单文件监视: 文件名 (W); 目录监视为 NULL
    DUInt32 testDelayMs;  // 测试钩子: 线程起来先睡这么久 (Create 时从 g_fsWatchTestDelayMs 抄一份, 不和线程抢读全局)
};

namespace _DAPI_Fs
{
static DVoid _WinPush(DFsWatch* w, DUInt32 events, DBool isDir, const char* name)
{
    ::EnterCriticalSection(&w->lock);
    _QueuePush(&w->queue, events, isDir, name, nullptr);
    ::LeaveCriticalSection(&w->lock);
}

// wdir + '\\' + name(定长) 是否目录 (对象还在时才有意义).
// 若 wdir 为短路径未带 \\?\ 前缀, 拼上子项名后长度 >= 246 时自动补 \\?\ 长路径前缀, 防止超 MAX_PATH 漏判目录。
static DBool _WinIsDir(DFsWatch* w, const wchar_t* name, int nameLen)
{
    wchar_t full[2048];
    const int cap = (int)(sizeof(full) / sizeof(full[0]));
    int dl = ::lstrlenW(w->wdir);
    const DBool hasPrefix = (dl >= 4 && w->wdir[0] == L'\\' && w->wdir[1] == L'\\' &&
                             (w->wdir[2] == L'?' || w->wdir[2] == L'.') && w->wdir[3] == L'\\');
    if (!hasPrefix && (dl + 1 + nameLen >= 246))
    {
        if (dl >= 2 && w->wdir[1] == L':')
        {
            if (4 + dl + 1 + nameLen + 1 > cap) return false;
            DStdLib::memcpy(full, L"\\\\?\\", 4 * sizeof(wchar_t));
            DStdLib::memcpy(full + 4, w->wdir, (DSizeT)dl * sizeof(wchar_t));
            full[4 + dl] = L'\\';
            if (nameLen > 0) DStdLib::memcpy(full + 4 + dl + 1, name, (DSizeT)nameLen * sizeof(wchar_t));
            full[4 + dl + 1 + nameLen] = 0;
            DWORD a = ::GetFileAttributesW(full);
            return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) != 0;
        }
        if (dl >= 2 && w->wdir[0] == L'\\' && w->wdir[1] == L'\\')
        {
            if (8 + (dl - 2) + 1 + nameLen + 1 > cap) return false;
            DStdLib::memcpy(full, L"\\\\?\\UNC\\", 8 * sizeof(wchar_t));
            DStdLib::memcpy(full + 8, w->wdir + 2, (DSizeT)(dl - 2) * sizeof(wchar_t));
            full[8 + (dl - 2)] = L'\\';
            if (nameLen > 0) DStdLib::memcpy(full + 8 + (dl - 2) + 1, name, (DSizeT)nameLen * sizeof(wchar_t));
            full[8 + (dl - 2) + 1 + nameLen] = 0;
            DWORD a = ::GetFileAttributesW(full);
            return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) != 0;
        }
    }
    if (dl + 1 + nameLen + 1 > cap) return false;
    DStdLib::memcpy(full, w->wdir, (DSizeT)dl * sizeof(wchar_t));
    full[dl] = L'\\';
    if (nameLen > 0) DStdLib::memcpy(full + dl + 1, name, (DSizeT)nameLen * sizeof(wchar_t));
    full[dl + 1 + nameLen] = 0;
    DWORD a = ::GetFileAttributesW(full);
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

static const DWORD kWinFilter = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME |
                                FILE_NOTIFY_CHANGE_ATTRIBUTES | FILE_NOTIFY_CHANGE_SIZE |
                                FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_CREATION;
static DUInt32 g_fsWatchTestDelayMs = 0;  // FsWatchSetTestThreadDelay 设的值, FsWatchCreate 时抄进 watch

// 发一次 overlapped RDCW. 系统从对这个句柄的第一次调用起才开始记变化; 之后两次调用之间的变化进句柄自带的
// 缓冲, 下一次调用一并返回 —— 所以会丢的只有"第一次调用之前"那一段.
static DBool _WinArm(DFsWatch* w)
{
    DStdLib::memset(&w->ov, 0, sizeof(w->ov));
    w->ov.hEvent = w->hEvent;
    return ::ReadDirectoryChangesW(w->hDir, w->buf, w->bufSize, w->recursive, kWinFilter, nullptr, &w->ov, nullptr) !=
           FALSE;
}

static DWORD WINAPI _FsWatchThread(LPVOID arg)
{
    DFsWatch* w = (DFsWatch*)arg;
    if (w->testDelayMs != 0) ::Sleep(w->testDelayMs);  // 测试钩子: 模拟线程被晚调度
    DBool inFlight = true;  // 第一次 RDCW 已在 FsWatchCreate 里发出; 之后每轮处理完, 下一轮开头重发
    for (;;)
    {
        if (::WaitForSingleObject(w->hStop, 0) == WAIT_OBJECT_0)
        {
            if (inFlight)
            {
                ::CancelIoEx(w->hDir, &w->ov);
                DWORD dummy = 0;
                ::GetOverlappedResult(w->hDir, &w->ov, &dummy, TRUE);
            }
            break;
        }
        if (!inFlight && !_WinArm(w))
        {
            _WinPush(w, DBaseAPI::D_FSEV_ERROR, false, "");
            DBaseAPI::IOWakeFire(w->wake);
            break;
        }
        inFlight = false;  // 在途的这一次本轮用掉; 下一轮开头重发
        HANDLE hs[2] = { w->hStop, w->hEvent };
        DWORD r = ::WaitForMultipleObjects(2, hs, FALSE, INFINITE);
        if (r != WAIT_OBJECT_0 + 1)
        {
            // 停止 (或等待本身失败): 撤掉在途的 RDCW 再走, 否则它完成时会往已释放的 buf 里写.
            ::CancelIoEx(w->hDir, &w->ov);
            DWORD dummy = 0;
            ::GetOverlappedResult(w->hDir, &w->ov, &dummy, TRUE);
            break;
        }
        DWORD n = 0;
        if (!::GetOverlappedResult(w->hDir, &w->ov, &n, FALSE))
        {
            if (::GetLastError() == ERROR_OPERATION_ABORTED) break;  // Destroy 里的 CancelIoEx
            _WinPush(w, DBaseAPI::D_FSEV_ERROR, false, "");
            DBaseAPI::IOWakeFire(w->wake);
            break;
        }
        if (n == 0)
        {
            // 变化太多, 系统放弃了缓冲: 报一条 "" MODIFY 让上层全量重扫, 继续监视.
            _WinPush(w, DBaseAPI::D_FSEV_MODIFY, false, "");
            DBaseAPI::IOWakeFire(w->wake);
            continue;
        }
        DByte* p = w->buf;
        for (;;)
        {
            FILE_NOTIFY_INFORMATION* fni = (FILE_NOTIFY_INFORMATION*)p;
            DUInt32 ev = 0;
            switch (fni->Action)
            {
                case FILE_ACTION_ADDED:
                    ev = DBaseAPI::D_FSEV_CREATE;
                    break;
                case FILE_ACTION_REMOVED:
                    ev = DBaseAPI::D_FSEV_DELETE;
                    break;
                case FILE_ACTION_MODIFIED:
                    ev = DBaseAPI::D_FSEV_MODIFY;
                    break;
                case FILE_ACTION_RENAMED_OLD_NAME:
                case FILE_ACTION_RENAMED_NEW_NAME:
                    ev = DBaseAPI::D_FSEV_RENAME;
                    break;
                default:
                    break;
            }
            int wl = (int)(fni->FileNameLength / sizeof(wchar_t));
            DBool keep = (ev != 0);
            if (keep && w->wfile != nullptr)
            {
                // 单文件监视: 只留最后一段等于文件名的 (监视的是父目录, 非递归, 所以整个 name 就是最后一段)
                wchar_t tmp[1024];
                if (wl >= (int)(sizeof(tmp) / sizeof(tmp[0])))
                {
                    keep = false;
                }
                else
                {
                    if (wl > 0) DStdLib::memcpy(tmp, fni->FileName, (DSizeT)wl * sizeof(wchar_t));
                    tmp[wl] = 0;
                    keep = (::lstrcmpiW(tmp, w->wfile) == 0);
                }
            }
            if (keep)
            {
                char nm[1024];
                int nl = 0;
                if (wl > 0)
                    nl =
                        ::WideCharToMultiByte(CP_UTF8, 0, fni->FileName, wl, nm, (int)sizeof(nm) - 1, nullptr, nullptr);
                if (wl == 0 || nl > 0)
                {
                    nm[nl] = 0;
                    for (int i = 0; i < nl; i++)
                        if (nm[i] == '\\') nm[i] = '/';
                    DBool isDir = false;
                    if (fni->Action != FILE_ACTION_REMOVED && fni->Action != FILE_ACTION_RENAMED_OLD_NAME)
                        isDir = _WinIsDir(w, fni->FileName, wl);
                    _WinPush(w, ev, isDir, nm);
                }
            }
            if (fni->NextEntryOffset == 0) break;
            p += fni->NextEntryOffset;
        }
        DBaseAPI::IOWakeFire(w->wake);
    }
    return 0;
}

// 线程已退出 (或从未起) 之后的收尾.
static DVoid _WinFree(DFsWatch* w)
{
    if (w->hDir != nullptr && w->hDir != INVALID_HANDLE_VALUE) ::CloseHandle(w->hDir);
    if (w->hEvent != nullptr) ::CloseHandle(w->hEvent);
    if (w->hStop != nullptr) ::CloseHandle(w->hStop);
    ::DeleteCriticalSection(&w->lock);
    _QueueClear(&w->queue);
    if (w->wake != nullptr) DBaseAPI::IOWakeDestroy(w->wake);
    if (w->buf != nullptr) DFREE(w->buf);
    if (w->wdir != nullptr) DFREE(w->wdir);
    if (w->wfile != nullptr) DFREE(w->wfile);
    DFREE(w);
}
}  // namespace _DAPI_Fs

DFsWatch* DBaseAPI::FsWatchCreate(const char* path, DBool recursive)
{
    if (path == nullptr || path[0] == 0) return nullptr;
    _WPath wp;
    if (!_Utf8ToWPath(path, wp)) return nullptr;
    wchar_t* wpath = wp.Buf();
    DWORD attr = ::GetFileAttributesW(wpath);
    if (attr == INVALID_FILE_ATTRIBUTES) return nullptr;
    // 去掉尾部分隔符 (盘根 "C:\" 除外)
    int plen = ::lstrlenW(wpath);
    while (plen > 1 && (wpath[plen - 1] == L'\\' || wpath[plen - 1] == L'/') && !(plen == 3 && wpath[1] == L':'))
        wpath[--plen] = 0;

    wchar_t* wfile = nullptr;
    if (!(attr & FILE_ATTRIBUTE_DIRECTORY))
    {
        // 单文件: 监视父目录, 按名过滤
        int cut = plen;
        while (cut > 0 && wpath[cut - 1] != L'\\' && wpath[cut - 1] != L'/')
            cut--;
        int flen = plen - cut;
        if (flen == 0) return nullptr;
        wfile = (wchar_t*)DALLOC(((DSizeT)flen + 1) * sizeof(wchar_t));
        if (wfile == nullptr) return nullptr;
        DStdLib::memcpy(wfile, wpath + cut, (DSizeT)flen * sizeof(wchar_t));
        wfile[flen] = 0;
        if (cut == 0)
        {
            wpath[0] = L'.';
            wpath[1] = 0;
        }
        else
        {
            wpath[cut] = 0;
            int dl = cut;
            while (dl > 1 && (wpath[dl - 1] == L'\\' || wpath[dl - 1] == L'/') && !(dl == 3 && wpath[1] == L':'))
                wpath[--dl] = 0;
        }
        recursive = false;
    }

    HANDLE hDir = ::CreateFileW(wpath, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, nullptr);
    if (hDir == INVALID_HANDLE_VALUE)
    {
        if (wfile != nullptr) DFREE(wfile);
        return nullptr;
    }
    DFsWatch* w = (DFsWatch*)DALLOC(sizeof(DFsWatch));
    if (w == nullptr)
    {
        ::CloseHandle(hDir);
        if (wfile != nullptr) DFREE(wfile);
        return nullptr;
    }
    DStdLib::memset(w, 0, sizeof(*w));
    w->hDir = hDir;
    w->recursive = recursive ? TRUE : FALSE;
    w->wfile = wfile;
    int dl = ::lstrlenW(wpath);
    w->wdir = (wchar_t*)DALLOC(((DSizeT)dl + 1) * sizeof(wchar_t));
    if (w->wdir != nullptr) DStdLib::memcpy(w->wdir, wpath, ((DSizeT)dl + 1) * sizeof(wchar_t));
    w->bufSize = 64 * 1024;  // RDCW 一次的变化上限; 溢出时报 "" MODIFY (见线程)
    w->buf = (DByte*)DALLOC(w->bufSize);
    w->wake = IOWakeCreate();
    w->hStop = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
    w->hEvent = ::CreateEventW(nullptr, FALSE, FALSE, nullptr);
    ::InitializeCriticalSection(&w->lock);
    w->testDelayMs = _DAPI_Fs::g_fsWatchTestDelayMs;
    // 第一次 RDCW 在这里、返回之前就发出去 (overlapped, 哪个线程发都行), 不留给 watcher 线程. 以前由线程发,
    // 这里起完线程就返回 —— 调用方紧接着做的文件操作可能落在线程真正发出 RDCW 之前, 静默丢失 (机器一忙线程
    // 晚调度, CI 上 DTestAsyncFsEvent::TestDirEvents 丢过第一个 CREATE). 现在 Create 一返回监视就生效; 发不出去
    // 就直接失败 (与 inotify / kqueue 挂不上时一样), 而不是等线程再报一条 ERROR.
    DBool armed = false;
    if (w->wdir != nullptr && w->buf != nullptr && w->wake != nullptr && w->hStop != nullptr && w->hEvent != nullptr)
    {
        armed = _DAPI_Fs::_WinArm(w);
        if (armed) w->hThread = ::CreateThread(nullptr, 0, _DAPI_Fs::_FsWatchThread, w, 0, nullptr);
    }
    if (w->hThread == nullptr)
    {
        if (armed)
        {
            // RDCW 已在途: 先撤掉并等它完成, 否则它完成时会往要释放的 buf 里写
            ::CancelIoEx(w->hDir, &w->ov);
            DWORD dummy = 0;
            ::GetOverlappedResult(w->hDir, &w->ov, &dummy, TRUE);
        }
        _DAPI_Fs::_WinFree(w);
        return nullptr;
    }
    return w;
}

DVoid DBaseAPI::FsWatchDestroy(DFsWatch* w)
{
    if (w == nullptr) return;
    if (w->hThread != nullptr)
    {
        ::SetEvent(w->hStop);
        ::CancelIoEx(w->hDir, nullptr);
        ::WaitForSingleObject(w->hThread, INFINITE);
        ::CloseHandle(w->hThread);
        w->hThread = nullptr;
    }
    _DAPI_Fs::_WinFree(w);
}

DInt32 DBaseAPI::FsWatchReadFd(DFsWatch* w)
{
    if (w == nullptr) return -1;
    return IOWakeReadFd(w->wake);
}

DInt32 DBaseAPI::FsWatchNext(DFsWatch* w, DFsWatchEvent* out)
{
    if (w == nullptr || out == nullptr) return 0;
    ::EnterCriticalSection(&w->lock);
    DBool got = _DAPI_Fs::_QueuePop(&w->queue, out);
    ::LeaveCriticalSection(&w->lock);
    if (got) return 1;
    // 队列空: 把唤醒字节吃掉, 再看一眼 (线程可能在两步之间又推了一条并 Fire 过 —— 那次 Fire 被这里
    // drain 掉了, 所以必须再 pop 一次, 否则那条事件要等下一次唤醒才出来).
    IOWakeDrain(w->wake);
    ::EnterCriticalSection(&w->lock);
    got = _DAPI_Fs::_QueuePop(&w->queue, out);
    ::LeaveCriticalSection(&w->lock);
    return got ? 1 : 0;
}

#elif defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)

// ----------------------------------------------------------------------------
// Linux / Android: inotify. 一个 inotify fd, 每个目录一个 watch (wd → 相对路径表).
// ----------------------------------------------------------------------------
namespace _DAPI_Fs
{
struct WdEntry
{
    int wd;
    char* rel;  // 相对根的路径; "" = 根
};
const DInt32 kMaxWatches = 4096;
const DUInt32 kDirMask = IN_CREATE | IN_DELETE | IN_MODIFY | IN_ATTRIB | IN_MOVED_FROM | IN_MOVED_TO | IN_DELETE_SELF |
                         IN_MOVE_SELF | IN_ONLYDIR;
const DUInt32 kSingleParentMask = IN_CREATE | IN_DELETE | IN_MODIFY | IN_ATTRIB | IN_MOVED_FROM | IN_MOVED_TO;
}  // namespace _DAPI_Fs

struct DFsWatch
{
    int fd;
    _DAPI_Fs::WdEntry* wds;
    DInt32 nwds;
    DInt32 capwds;
    char* root;      // 监视根 (目录; 单文件时是父目录路径), 不带尾 '/'
    char* fileName;  // 单文件监视: 文件名 (事件 name); 目录监视 NULL
    DBool recursive;
    _DAPI_Fs::EvQueue queue;
    char buf[16384];
};

namespace _DAPI_Fs
{
static const char* _FindRel(DFsWatch* w, int wd)
{
    for (DInt32 i = 0; i < w->nwds; i++)
        if (w->wds[i].wd == wd) return w->wds[i].rel;
    return nullptr;
}

static DVoid _RemoveWd(DFsWatch* w, int wd)
{
    for (DInt32 i = 0; i < w->nwds; i++)
    {
        if (w->wds[i].wd != wd) continue;
        DFREE(w->wds[i].rel);
        w->wds[i] = w->wds[w->nwds - 1];
        w->nwds--;
        return;
    }
}

// 被监视子目录移出监视根外时, 拆除它及所有后代目录的 inotify watch。
static DVoid _RemoveSubtreeWds(DFsWatch* w, const char* rel)
{
    if (rel == nullptr || rel[0] == 0) return;
    const DInt32 rl = _StrLen(rel);
    char prefix[1024];
    if (rl + 1 > (DInt32)sizeof(prefix)) return;
    DStdLib::memcpy(prefix, rel, (DSizeT)rl + 1);
    DInt32 i = 0;
    while (i < w->nwds)
    {
        const char* cur = w->wds[i].rel;
        const DBool hit =
            (DStdLib::strcmp(cur, prefix) == 0) || (DStdLib::strncmp(cur, prefix, (DSizeT)rl) == 0 && cur[rl] == '/');
        if (hit)
        {
            const int deadWd = w->wds[i].wd;
            (void)::inotify_rm_watch(w->fd, deadWd);
            DFREE(w->wds[i].rel);
            w->wds[i] = w->wds[w->nwds - 1];
            w->nwds--;
            continue;
        }
        i++;
    }
}

// 已监视子目录在树内改名 (oldRel -> newRel) 时, 同步更新该目录及所有后代目录的 rel 前缀。
static DVoid _RenameSubtreeRel(DFsWatch* w, const char* oldRel, const char* newRel)
{
    if (oldRel == nullptr || newRel == nullptr || oldRel[0] == 0) return;
    if (DStdLib::strcmp(oldRel, newRel) == 0) return;
    const DInt32 ol = _StrLen(oldRel);
    char oldCopy[1024];
    if (ol + 1 > (DInt32)sizeof(oldCopy)) return;
    DStdLib::memcpy(oldCopy, oldRel, (DSizeT)ol + 1);

    for (DInt32 i = 0; i < w->nwds; i++)
    {
        const char* cur = w->wds[i].rel;
        if (DStdLib::strcmp(cur, oldCopy) == 0)
        {
            char* nr = _StrDup(newRel);
            if (nr != nullptr)
            {
                DFREE(w->wds[i].rel);
                w->wds[i].rel = nr;
            }
        }
        else if (DStdLib::strncmp(cur, oldCopy, (DSizeT)ol) == 0 && cur[ol] == '/')
        {
            char rebuilt[1024];
            if (_JoinPath(rebuilt, (DInt32)sizeof(rebuilt), newRel, cur + ol + 1))
            {
                char* nr = _StrDup(rebuilt);
                if (nr != nullptr)
                {
                    DFREE(w->wds[i].rel);
                    w->wds[i].rel = nr;
                }
            }
        }
    }
}

static DBool _RecordWd(DFsWatch* w, int wd, const char* rel, DBool* outExisted = nullptr)
{
    if (outExisted != nullptr) *outExisted = false;
    const char* existingRel = _FindRel(w, wd);
    if (existingRel != nullptr)
    {
        if (outExisted != nullptr) *outExisted = true;
        // 同一 inode 目录在树内改名后 inotify_add_watch 返回既有 wd: 刷新自身与子孙目录的 rel 前缀!
        if (DStdLib::strcmp(existingRel, rel) != 0)
        {
            _RenameSubtreeRel(w, existingRel, rel);
        }
        return true;
    }
    if (w->nwds >= w->capwds)
    {
        DInt32 ncap = (w->capwds == 0) ? 16 : w->capwds * 2;
        WdEntry* nw = (WdEntry*)DALLOC(sizeof(WdEntry) * (DSizeT)ncap);
        if (nw == nullptr) return false;
        if (w->nwds > 0) DStdLib::memcpy(nw, w->wds, sizeof(WdEntry) * (DSizeT)w->nwds);
        if (w->wds != nullptr) DFREE(w->wds);
        w->wds = nw;
        w->capwds = ncap;
    }
    w->wds[w->nwds].wd = wd;
    w->wds[w->nwds].rel = _StrDup(rel);
    if (w->wds[w->nwds].rel == nullptr) return false;
    w->nwds++;
    return true;
}

static DVoid _AddWatchDir(DFsWatch* w, const char* rel, DBool recurse, DBool synth);

struct AddCtx
{
    DFsWatch* w;
    const char* rel;
    DBool recurse;
    DBool synth;
};

static DVoid _AddWatchDirCb(const char* name, DBool isDir, DVoid* ud)
{
    AddCtx* c = (AddCtx*)ud;
    if (c->synth) _QueuePush(&c->w->queue, DBaseAPI::D_FSEV_CREATE, isDir, c->rel, name);
    if (!isDir || !c->recurse) return;
    // 不跟符号链接进目录 (链接回父目录会无限递归); ListDir 的 isDir 是 stat 出来的, 这里补一次 lstat.
    char sub[1024];
    if (!_JoinPath(sub, (DInt32)sizeof(sub), c->rel, name)) return;
    char full[PATH_MAX];
    if (!_JoinPath(full, (DInt32)sizeof(full), c->w->root, sub)) return;
    struct stat st;
    if (::lstat(full, &st) == 0 && S_ISLNK(st.st_mode)) return;
    _AddWatchDir(c->w, sub, true, c->synth);
}

// 给 rel (相对根; "" = 根) 挂 watch. recurse: 顺着子目录往下挂; synth: 把目录里已有的条目当 CREATE 报
// (监视途中新出现的子目录用: 挂上之前落进去的东西 inotify 不会再告诉我们).
static DVoid _AddWatchDir(DFsWatch* w, const char* rel, DBool recurse, DBool synth)
{
    if (w->nwds >= kMaxWatches) return;
    char full[PATH_MAX];
    if (!_JoinPath(full, (DInt32)sizeof(full), w->root, rel)) return;
    int wd = ::inotify_add_watch(w->fd, full, kDirMask);
    if (wd < 0) return;
    DBool existed = false;
    if (!_RecordWd(w, wd, rel, &existed))
    {
        ::inotify_rm_watch(w->fd, wd);
        return;
    }
    const DBool effSynth = synth && !existed;
    if (!recurse && !effSynth) return;
    AddCtx c;
    c.w = w;
    c.rel = rel;
    c.recurse = recurse;
    c.synth = effSynth;
    DBaseAPI::ListDir(full, _AddWatchDirCb, &c);
}

static DVoid _HandleInotify(DFsWatch* w, const struct inotify_event* e)
{
    if (e->mask & IN_Q_OVERFLOW)
    {
        _QueuePush(&w->queue, DBaseAPI::D_FSEV_MODIFY, false, "", nullptr);  // 丢过事件: 让上层全量重扫
        return;
    }
    const char* rel = _FindRel(w, e->wd);
    if (e->mask & IN_IGNORED)
    {
        _RemoveWd(w, e->wd);  // watch 被内核撤了 (对象删除 / umount)
        return;
    }
    if (rel == nullptr) return;
    DBool isDir = (e->mask & IN_ISDIR) != 0;
    const char* name = (e->len > 0 && e->name[0] != 0) ? e->name : nullptr;

    if (w->fileName != nullptr)
    {
        // 单文件监视: 与 Windows 对齐监视父目录并按文件名过滤 —— 既能在仍有打开 fd 时立即捕获 unlink(IN_DELETE),
        // 又能在 rename(tmp, target) 原子替换保存后持续跟踪新 inode 而不失联。
        if (name == nullptr || DStdLib::strcmp(name, w->fileName) != 0) return;
        DUInt32 ev = 0;
        if (e->mask & IN_CREATE) ev |= DBaseAPI::D_FSEV_CREATE;
        if (e->mask & IN_DELETE) ev |= DBaseAPI::D_FSEV_DELETE;
        if (e->mask & (IN_MODIFY | IN_ATTRIB)) ev |= DBaseAPI::D_FSEV_MODIFY;
        if (e->mask & (IN_MOVED_FROM | IN_MOVED_TO)) ev |= DBaseAPI::D_FSEV_RENAME;
        if (ev != 0) _QueuePush(&w->queue, ev, isDir, w->fileName, nullptr);
        return;
    }
    if (e->mask & (IN_DELETE_SELF | IN_MOVE_SELF))
    {
        // 根目录自身没了 / 被移走: 报 name "". 子目录的自身事件由父目录的 IN_DELETE / IN_MOVED_FROM 报, 不重复;
        // 若子目录被移出监视根外 (root/rel 已不存在), 拆除其子树 watch 防止根外事件串入。
        if (rel[0] == 0)
        {
            _QueuePush(&w->queue, (e->mask & IN_DELETE_SELF) ? DBaseAPI::D_FSEV_DELETE : DBaseAPI::D_FSEV_RENAME, true,
                       "", nullptr);
        }
        else if (e->mask & IN_MOVE_SELF)
        {
            char full[PATH_MAX];
            struct stat st;
            if (!_JoinPath(full, (DInt32)sizeof(full), w->root, rel) || ::lstat(full, &st) != 0 || !S_ISDIR(st.st_mode))
            {
                _RemoveSubtreeWds(w, rel);
            }
        }
        return;
    }
    if (name == nullptr) return;
    DUInt32 ev = 0;
    if (e->mask & IN_CREATE) ev |= DBaseAPI::D_FSEV_CREATE;
    if (e->mask & IN_DELETE) ev |= DBaseAPI::D_FSEV_DELETE;
    if (e->mask & (IN_MODIFY | IN_ATTRIB)) ev |= DBaseAPI::D_FSEV_MODIFY;
    if (e->mask & (IN_MOVED_FROM | IN_MOVED_TO)) ev |= DBaseAPI::D_FSEV_RENAME;
    if (ev == 0) return;
    _QueuePush(&w->queue, ev, isDir, rel, name);
    if (w->recursive && isDir && (e->mask & (IN_CREATE | IN_MOVED_TO)))
    {
        // 新出现 (或树内改名) 的子目录: 补挂 watch 或更新既有 wd 的 rel 前缀; 仅未监视过的新目录补报 CREATE。
        char sub[1024];
        if (_JoinPath(sub, (DInt32)sizeof(sub), rel, name)) _AddWatchDir(w, sub, true, true);
    }
}

static DVoid _LinuxFree(DFsWatch* w)
{
    if (w->fd >= 0) ::close(w->fd);
    for (DInt32 i = 0; i < w->nwds; i++)
        DFREE(w->wds[i].rel);
    if (w->wds != nullptr) DFREE(w->wds);
    if (w->root != nullptr) DFREE(w->root);
    if (w->fileName != nullptr) DFREE(w->fileName);
    _QueueClear(&w->queue);
    DFREE(w);
}
}  // namespace _DAPI_Fs

DFsWatch* DBaseAPI::FsWatchCreate(const char* path, DBool recursive)
{
    if (path == nullptr || path[0] == 0) return nullptr;
    struct stat st;
    if (::stat(path, &st) != 0) return nullptr;
    DFsWatch* w = (DFsWatch*)DALLOC(sizeof(DFsWatch));
    if (w == nullptr) return nullptr;
    DStdLib::memset(w, 0, sizeof(*w));
    w->fd = ::inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (w->fd < 0)
    {
        DFREE(w);
        return nullptr;
    }
    w->root = _DAPI_Fs::_StrDup(path);
    if (w->root == nullptr)
    {
        _DAPI_Fs::_LinuxFree(w);
        return nullptr;
    }
    DInt32 plen = _DAPI_Fs::_StrLen(w->root);
    while (plen > 1 && w->root[plen - 1] == '/')
        w->root[--plen] = 0;
    if (S_ISDIR(st.st_mode))
    {
        w->recursive = recursive;
        _DAPI_Fs::_AddWatchDir(w, "", recursive, false);
    }
    else
    {
        DInt32 cut = plen;
        while (cut > 0 && w->root[cut - 1] != '/')
            cut--;
        w->fileName = _DAPI_Fs::_StrDup(w->root + cut);
        if (w->fileName != nullptr && w->fileName[0] != 0)
        {
            const char* parentDir = ".";
            if (cut == 1 && w->root[0] == '/')
            {
                w->root[1] = 0;
                parentDir = w->root;
            }
            else if (cut > 1)
            {
                DInt32 dl = cut - 1;
                while (dl > 1 && w->root[dl - 1] == '/')
                    dl--;
                w->root[dl] = 0;
                parentDir = w->root;
            }
            int wd = ::inotify_add_watch(w->fd, parentDir, _DAPI_Fs::kSingleParentMask);
            if (wd >= 0 && !_DAPI_Fs::_RecordWd(w, wd, ""))
            {
                ::inotify_rm_watch(w->fd, wd);
            }
        }
    }
    if (w->nwds == 0)
    {
        _DAPI_Fs::_LinuxFree(w);
        return nullptr;
    }
    return w;
}

DVoid DBaseAPI::FsWatchDestroy(DFsWatch* w)
{
    if (w == nullptr) return;
    _DAPI_Fs::_LinuxFree(w);
}

DInt32 DBaseAPI::FsWatchReadFd(DFsWatch* w)
{
    return (w != nullptr) ? w->fd : -1;
}

DInt32 DBaseAPI::FsWatchNext(DFsWatch* w, DFsWatchEvent* out)
{
    if (w == nullptr || out == nullptr) return 0;
    if (_DAPI_Fs::_QueuePop(&w->queue, out)) return 1;
    for (;;)
    {
        ssize_t n = ::read(w->fd, w->buf, sizeof(w->buf));
        if (n < 0)
        {
            if (errno == EINTR) continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK)
                _DAPI_Fs::_QueuePush(&w->queue, DBaseAPI::D_FSEV_ERROR, false, "", nullptr);
            break;
        }
        if (n == 0) break;
        DInt32 off = 0;
        while (off + (DInt32)sizeof(struct inotify_event) <= (DInt32)n)
        {
            const struct inotify_event* e = (const struct inotify_event*)(w->buf + off);
            DInt32 evLen = (DInt32)sizeof(struct inotify_event) + (DInt32)e->len;
            if (off + evLen > (DInt32)n) break;
            _DAPI_Fs::_HandleInotify(w, e);
            off += evLen;
        }
        break;  // 一次 read 一批; 队列弹空后下一次 Next 再 read
    }
    return _DAPI_Fs::_QueuePop(&w->queue, out) ? 1 : 0;
}

#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)

// ----------------------------------------------------------------------------
// Mac / iOS: kqueue EVFILT_VNODE.
//
// kqueue 只告诉你"这个 vnode 变了", 不给名字, 所以:
//   - 每个被监视的目录一个 fd + 一份快照 (name / isDir / inode / mtime / size). 目录事件 → 重扫差分:
//     新名字 = CREATE (老快照里有同 inode 的失踪条目 = RENAME 老名 + RENAME 新名), 失踪 = DELETE,
//     同名但 mtime/size 变 = MODIFY.
//   - 目录里每个常规文件也各挂一个 fd (NOTE_WRITE/EXTEND/ATTRIB → MODIFY), 否则内容修改无从得知
//     (目录 vnode 只在目录项增删改名时动). fd 总数封顶 kMaxNodes, 超出的文件只由目录重扫报 CREATE/DELETE.
//   - kqueue fd 本身交给上层 poller (kqueue 可被 kqueue 监视: 有待取事件时可读).
// 不用 FSEvents: 要链 CoreServices 框架 + 一条 CFRunLoop 线程, Base 不往里拽框架.
// ----------------------------------------------------------------------------
namespace _DAPI_Fs
{
struct SnapEntry
{
    char* name;
    DBool isDir;
    DBool seen;  // 差分时的临时标记
    DUInt64 ino;
    DInt64 mtime;
    DInt64 size;
};
struct Snapshot
{
    SnapEntry* items;
    DInt32 n;
    DInt32 cap;
};
struct Node
{
    DUIntPtr id;  // 单调递增唯一 ID (放入 kevent.udata, 避免同批 close+alloc 指针复用 ABA)
    int fd;
    DBool isDir;
    char* rel;  // 相对根; "" = 根
    Snapshot snap;
    Node* next;
};
const DInt32 kMaxNodes = 2048;
const DUInt32 kDirNotes = NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB | NOTE_LINK | NOTE_DELETE | NOTE_RENAME | NOTE_REVOKE;
const DUInt32 kFileNotes = NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB | NOTE_DELETE | NOTE_RENAME | NOTE_REVOKE;
}  // namespace _DAPI_Fs

struct DFsWatch
{
    int kq;
    int singleParentFd;  // 单文件监视: 父目录 vnode fd (捕获 rename 原子替换重建); 目录监视为 -1
    DUInt64 singleIno;   // 单文件监视当前追踪的 inode
    DUIntPtr nextNodeId;
    _DAPI_Fs::Node* nodes;
    DInt32 nodeCount;
    char* root;      // 不带尾 '/'
    char* fileName;  // 单文件监视: 文件名; 目录监视 NULL
    DBool recursive;
    _DAPI_Fs::EvQueue queue;
};

namespace _DAPI_Fs
{
static DVoid _SnapFree(Snapshot* s)
{
    for (DInt32 i = 0; i < s->n; i++)
        DFREE(s->items[i].name);
    if (s->items != nullptr) DFREE(s->items);
    s->items = nullptr;
    s->n = 0;
    s->cap = 0;
}

struct ScanCtx
{
    Snapshot* snap;
    const char* dirFull;
};

static DVoid _SnapScanCb(const char* name, DBool isDir, DVoid* ud)
{
    ScanCtx* c = (ScanCtx*)ud;
    Snapshot* s = c->snap;
    char full[PATH_MAX];
    if (!_JoinPath(full, (DInt32)sizeof(full), c->dirFull, name)) return;
    struct stat st;
    if (::lstat(full, &st) != 0) return;
    if (s->n >= s->cap)
    {
        DInt32 ncap = (s->cap == 0) ? 32 : s->cap * 2;
        SnapEntry* ni = (SnapEntry*)DALLOC(sizeof(SnapEntry) * (DSizeT)ncap);
        if (ni == nullptr) return;
        if (s->n > 0) DStdLib::memcpy(ni, s->items, sizeof(SnapEntry) * (DSizeT)s->n);
        if (s->items != nullptr) DFREE(s->items);
        s->items = ni;
        s->cap = ncap;
    }
    SnapEntry& e = s->items[s->n];
    e.name = _StrDup(name);
    if (e.name == nullptr) return;
    e.isDir = isDir && !S_ISLNK(st.st_mode);  // 符号链接不当目录 (不跟进去, 避免环)
    e.seen = false;
    e.ino = (DUInt64)st.st_ino;
    e.mtime = (DInt64)st.st_mtimespec.tv_sec * 1000000000LL + (DInt64)st.st_mtimespec.tv_nsec;
    e.size = (DInt64)st.st_size;
    s->n++;
}

static DVoid _SnapBuild(Snapshot* s, const char* dirFull)
{
    s->items = nullptr;
    s->n = 0;
    s->cap = 0;
    ScanCtx c;
    c.snap = s;
    c.dirFull = dirFull;
    DBaseAPI::ListDir(dirFull, _SnapScanCb, &c);
}

static DInt32 _SnapFind(const Snapshot* s, const char* name)
{
    for (DInt32 i = 0; i < s->n; i++)
        if (DStdLib::strcmp(s->items[i].name, name) == 0) return i;
    return -1;
}

static Node* _MacFindNode(DFsWatch* w, const char* rel)
{
    for (Node* n = w->nodes; n != nullptr; n = n->next)
        if (DStdLib::strcmp(n->rel, rel) == 0) return n;
    return nullptr;
}

static Node* _MacFindById(DFsWatch* w, DUIntPtr id)
{
    for (Node* n = w->nodes; n != nullptr; n = n->next)
        if (n->id == id) return n;
    return nullptr;
}

static DVoid _MacCloseNode(DFsWatch* w, Node* node)
{
    Node** pp = &w->nodes;
    while (*pp != nullptr && *pp != node)
        pp = &(*pp)->next;
    if (*pp == nullptr) return;
    *pp = node->next;
    w->nodeCount--;
    if (node->fd >= 0) ::close(node->fd);  // close 即自动从 kqueue 撤掉
    _SnapFree(&node->snap);
    DFREE(node->rel);
    DFREE(node);
}

// 关掉 rel 本身及其下所有节点 (rel 目录被删 / 改名后, 它们的相对路径全都失效).
static DVoid _MacCloseSubtree(DFsWatch* w, const char* rel)
{
    DInt32 rl = _StrLen(rel);
    Node* n = w->nodes;
    while (n != nullptr)
    {
        Node* next = n->next;
        DBool hit = (DStdLib::strcmp(n->rel, rel) == 0) ||
                    (rl > 0 && DStdLib::strncmp(n->rel, rel, (DSizeT)rl) == 0 && n->rel[rl] == '/');
        if (hit) _MacCloseNode(w, n);
        n = next;
    }
}

static Node* _MacOpenNode(DFsWatch* w, const char* rel, DBool isDir, DBool synth);

static DVoid _MacAttachChildren(DFsWatch* w, Node* dir, DBool synth)
{
    // 快照里的条目: 目录 (递归时) / 常规文件各挂节点; synth 时把已有条目当 CREATE 报.
    for (DInt32 i = 0; i < dir->snap.n; i++)
    {
        SnapEntry& e = dir->snap.items[i];
        if (synth) _QueuePush(&w->queue, DBaseAPI::D_FSEV_CREATE, e.isDir, dir->rel, e.name);
        char sub[1024];
        if (!_JoinPath(sub, (DInt32)sizeof(sub), dir->rel, e.name)) continue;
        if (e.isDir)
        {
            if (w->recursive) _MacOpenNode(w, sub, true, synth);
        }
        else
        {
            _MacOpenNode(w, sub, false, false);
        }
    }
}

static Node* _MacOpenNode(DFsWatch* w, const char* rel, DBool isDir, DBool synth)
{
    Node* existing = _MacFindNode(w, rel);
    if (existing != nullptr) return existing;
    if (w->nodeCount >= kMaxNodes) return nullptr;
    char full[PATH_MAX];
    if (!_JoinPath(full, (DInt32)sizeof(full), w->root, rel)) return nullptr;
#if defined(O_EVTONLY)
    int oflags = O_EVTONLY;  // 只为事件持有 vnode, 不算"文件在用" (卸载卷时不挡道)
#else
    int oflags = O_RDONLY;
#endif
    int fd = ::open(full, oflags | O_CLOEXEC);
    if (fd < 0) return nullptr;
    Node* node = (Node*)DALLOC(sizeof(Node));
    if (node == nullptr)
    {
        ::close(fd);
        return nullptr;
    }
    DStdLib::memset(node, 0, sizeof(*node));
    if (++w->nextNodeId == 0) ++w->nextNodeId;  // 0 保留给 singleParentFd
    node->id = w->nextNodeId;
    node->fd = fd;
    node->isDir = isDir;
    node->rel = _StrDup(rel);
    if (node->rel == nullptr)
    {
        ::close(fd);
        DFREE(node);
        return nullptr;
    }
    struct kevent kev;
    EV_SET(&kev, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, isDir ? kDirNotes : kFileNotes, 0, (void*)node->id);
    if (::kevent(w->kq, &kev, 1, nullptr, 0, nullptr) < 0)
    {
        ::close(fd);
        DFREE(node->rel);
        DFREE(node);
        return nullptr;
    }
    node->next = w->nodes;
    w->nodes = node;
    w->nodeCount++;
    if (isDir)
    {
        _SnapBuild(&node->snap, full);
        _MacAttachChildren(w, node, synth);
    }
    return node;
}

// 目录 vnode 动了: 重扫 + 与旧快照差分.
static DVoid _MacRescan(DFsWatch* w, Node* node)
{
    char full[PATH_MAX];
    if (!_JoinPath(full, (DInt32)sizeof(full), w->root, node->rel)) return;
    Snapshot fresh;
    _SnapBuild(&fresh, full);
    Snapshot& old = node->snap;
    for (DInt32 k = 0; k < old.n; k++)
        old.items[k].seen = false;
    // 1. 两边都有的名字: 内容/属性变了 → MODIFY
    for (DInt32 j = 0; j < fresh.n; j++)
    {
        DInt32 k = _SnapFind(&old, fresh.items[j].name);
        if (k < 0) continue;
        old.items[k].seen = true;
        fresh.items[j].seen = true;
        if (!fresh.items[j].isDir &&
            (fresh.items[j].mtime != old.items[k].mtime || fresh.items[j].size != old.items[k].size))
            _QueuePush(&w->queue, DBaseAPI::D_FSEV_MODIFY, false, node->rel, fresh.items[j].name);
    }
    // 2. 新名字: 老快照里有同 inode 的失踪条目 = 改名, 否则 = 新建
    for (DInt32 j = 0; j < fresh.n; j++)
    {
        if (fresh.items[j].seen) continue;
        SnapEntry& ne = fresh.items[j];
        DInt32 match = -1;
        for (DInt32 k = 0; k < old.n; k++)
        {
            if (old.items[k].seen || old.items[k].ino != ne.ino || old.items[k].isDir != ne.isDir) continue;
            match = k;
            break;
        }
        char sub[1024];
        DBool subOk = _JoinPath(sub, (DInt32)sizeof(sub), node->rel, ne.name);
        if (match >= 0)
        {
            old.items[match].seen = true;
            _QueuePush(&w->queue, DBaseAPI::D_FSEV_RENAME, ne.isDir, node->rel, old.items[match].name);
            _QueuePush(&w->queue, DBaseAPI::D_FSEV_RENAME, ne.isDir, node->rel, ne.name);
            char oldSub[1024];
            if (_JoinPath(oldSub, (DInt32)sizeof(oldSub), node->rel, old.items[match].name))
                _MacCloseSubtree(w, oldSub);
        }
        else
        {
            _QueuePush(&w->queue, DBaseAPI::D_FSEV_CREATE, ne.isDir, node->rel, ne.name);
        }
        if (!subOk) continue;
        if (ne.isDir)
        {
            // 新目录 (或改名来的目录): 递归时挂上, 里面已有的条目补报 CREATE (改名来的目录内容对本监视也是"新出现")
            if (w->recursive) _MacOpenNode(w, sub, true, true);
        }
        else
        {
            _MacOpenNode(w, sub, false, false);
        }
    }
    // 3. 失踪且没配上对的老名字: 删除
    for (DInt32 k = 0; k < old.n; k++)
    {
        if (old.items[k].seen) continue;
        _QueuePush(&w->queue, DBaseAPI::D_FSEV_DELETE, old.items[k].isDir, node->rel, old.items[k].name);
        char sub[1024];
        if (_JoinPath(sub, (DInt32)sizeof(sub), node->rel, old.items[k].name)) _MacCloseSubtree(w, sub);
    }
    _SnapFree(&old);
    node->snap = fresh;
}

static DVoid _MacHandle(DFsWatch* w, Node* node, DUInt32 ff)
{
    DBool isRoot = (node->rel[0] == 0);
    if (!node->isDir)
    {
        if (w->fileName != nullptr && isRoot)
        {
            // 单文件监视的根
            DUInt32 ev = 0;
            if (ff & (NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB)) ev |= DBaseAPI::D_FSEV_MODIFY;
            if (ff & (NOTE_DELETE | NOTE_REVOKE)) ev |= DBaseAPI::D_FSEV_DELETE;
            if (ff & NOTE_RENAME) ev |= DBaseAPI::D_FSEV_RENAME;
            if (ev != 0) _QueuePush(&w->queue, ev, false, w->fileName, nullptr);
            if (ff & (NOTE_DELETE | NOTE_REVOKE)) _MacCloseNode(w, node);
            return;
        }
        // 目录里的文件节点: 删除 / 改名由父目录重扫报 (那里才知道新名字), 这里只收节点
        if (ff & (NOTE_DELETE | NOTE_RENAME | NOTE_REVOKE))
        {
            _MacCloseNode(w, node);
            return;
        }
        if (ff & (NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB))
            _QueuePush(&w->queue, DBaseAPI::D_FSEV_MODIFY, false, node->rel, nullptr);
        return;
    }
    // 目录节点
    if (ff & (NOTE_DELETE | NOTE_REVOKE))
    {
        if (isRoot) _QueuePush(&w->queue, DBaseAPI::D_FSEV_DELETE, true, "", nullptr);
        char rel[1024];
        if (_JoinPath(rel, (DInt32)sizeof(rel), node->rel, nullptr)) _MacCloseSubtree(w, rel);
        return;
    }
    if (ff & NOTE_RENAME)
    {
        if (isRoot)
        {
            _QueuePush(&w->queue, DBaseAPI::D_FSEV_RENAME, true, "", nullptr);  // 根被移走: 继续盯着它的 vnode
            return;
        }
        char rel[1024];
        if (_JoinPath(rel, (DInt32)sizeof(rel), node->rel, nullptr)) _MacCloseSubtree(w, rel);  // 父目录重扫会报
        return;
    }
    _MacRescan(w, node);
}

static DVoid _MacFree(DFsWatch* w)
{
    while (w->nodes != nullptr)
        _MacCloseNode(w, w->nodes);
    if (w->singleParentFd >= 0) ::close(w->singleParentFd);
    if (w->kq >= 0) ::close(w->kq);
    if (w->root != nullptr) DFREE(w->root);
    if (w->fileName != nullptr) DFREE(w->fileName);
    _QueueClear(&w->queue);
    DFREE(w);
}
}  // namespace _DAPI_Fs

DFsWatch* DBaseAPI::FsWatchCreate(const char* path, DBool recursive)
{
    if (path == nullptr || path[0] == 0) return nullptr;
    struct stat st;
    if (::stat(path, &st) != 0) return nullptr;
    DFsWatch* w = (DFsWatch*)DALLOC(sizeof(DFsWatch));
    if (w == nullptr) return nullptr;
    DStdLib::memset(w, 0, sizeof(*w));
    w->singleParentFd = -1;
    w->kq = ::kqueue();
    if (w->kq < 0)
    {
        DFREE(w);
        return nullptr;
    }
    (void)::fcntl(w->kq, F_SETFD, FD_CLOEXEC);
    w->root = _DAPI_Fs::_StrDup(path);
    if (w->root == nullptr)
    {
        _DAPI_Fs::_MacFree(w);
        return nullptr;
    }
    DInt32 plen = _DAPI_Fs::_StrLen(w->root);
    while (plen > 1 && w->root[plen - 1] == '/')
        w->root[--plen] = 0;
    if (S_ISDIR(st.st_mode))
    {
        w->recursive = recursive;
        _DAPI_Fs::_MacOpenNode(w, "", true, false);
    }
    else
    {
        DInt32 cut = plen;
        while (cut > 0 && w->root[cut - 1] != '/')
            cut--;
        w->fileName = _DAPI_Fs::_StrDup(w->root + cut);
        if (w->fileName != nullptr)
        {
            w->singleIno = (DUInt64)st.st_ino;
            _DAPI_Fs::_MacOpenNode(w, "", false, false);
            // 轻量挂载父目录 vnode (不扫描兄弟节点, 仅占 1 个 fd, udata = nullptr):
            // 目标文件被 rename(tmp, target) 原子替换或删后重建时自动重新绑定新 inode。
            char parentDir[PATH_MAX];
            if (cut == 0)
            {
                parentDir[0] = '.';
                parentDir[1] = 0;
            }
            else if (cut == 1 && w->root[0] == '/')
            {
                parentDir[0] = '/';
                parentDir[1] = 0;
            }
            else if (cut < (DInt32)sizeof(parentDir))
            {
                DInt32 dl = cut - 1;
                while (dl > 1 && w->root[dl - 1] == '/')
                    dl--;
                DStdLib::memcpy(parentDir, w->root, (DSizeT)dl);
                parentDir[dl] = 0;
            }
            else
            {
                parentDir[0] = 0;
            }
            if (parentDir[0] != 0)
            {
#if defined(O_EVTONLY)
                const int pflags = O_EVTONLY | O_CLOEXEC;
#else
                const int pflags = O_RDONLY | O_CLOEXEC;
#endif
                const int pfd = ::open(parentDir, pflags);
                if (pfd >= 0)
                {
                    struct kevent pkev;
                    EV_SET(&pkev, pfd, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_WRITE | NOTE_RENAME | NOTE_ATTRIB, 0,
                           nullptr);
                    if (::kevent(w->kq, &pkev, 1, nullptr, 0, nullptr) == 0)
                        w->singleParentFd = pfd;
                    else
                        ::close(pfd);
                }
            }
        }
    }
    if (w->nodes == nullptr)
    {
        _DAPI_Fs::_MacFree(w);
        return nullptr;
    }
    return w;
}

DVoid DBaseAPI::FsWatchDestroy(DFsWatch* w)
{
    if (w == nullptr) return;
    _DAPI_Fs::_MacFree(w);
}

DInt32 DBaseAPI::FsWatchReadFd(DFsWatch* w)
{
    return (w != nullptr) ? w->kq : -1;
}

DInt32 DBaseAPI::FsWatchNext(DFsWatch* w, DFsWatchEvent* out)
{
    if (w == nullptr || out == nullptr) return 0;
    if (_DAPI_Fs::_QueuePop(&w->queue, out)) return 1;
    struct kevent evs[32];
    struct timespec zero;
    zero.tv_sec = 0;
    zero.tv_nsec = 0;
    int n = ::kevent(w->kq, nullptr, 0, evs, 32, &zero);
    if (n < 0)
    {
        if (errno != EINTR) _DAPI_Fs::_QueuePush(&w->queue, DBaseAPI::D_FSEV_ERROR, false, "", nullptr);
    }
    DBool checkSingleRebind = false;
    for (int i = 0; i < n; i++)
    {
        if (evs[i].flags & EV_ERROR) continue;
        const DUIntPtr nodeId = (DUIntPtr)evs[i].udata;
        if (nodeId == 0)
        {
            if (w->fileName != nullptr) checkSingleRebind = true;
            continue;
        }
        // 同一批里前面的事件可能已把这个节点关掉并复用其地址 (目录重扫 / 文件删除), 按唯一 ID 查活避免 ABA
        _DAPI_Fs::Node* node = _DAPI_Fs::_MacFindById(w, nodeId);
        if (node == nullptr) continue;
        _DAPI_Fs::_MacHandle(w, node, (DUInt32)evs[i].fflags);
    }
    if (checkSingleRebind && w->fileName != nullptr)
    {
        struct stat st;
        if (::stat(w->root, &st) == 0)
        {
            const DUInt64 curIno = (DUInt64)st.st_ino;
            if (w->nodes == nullptr || curIno != w->singleIno)
            {
                const DUInt32 rebindEv = (w->nodes != nullptr) ? DBaseAPI::D_FSEV_RENAME : DBaseAPI::D_FSEV_CREATE;
                while (w->nodes != nullptr)
                    _DAPI_Fs::_MacCloseNode(w, w->nodes);
                w->singleIno = curIno;
                _DAPI_Fs::_MacOpenNode(w, "", false, false);
                _DAPI_Fs::_QueuePush(&w->queue, rebindEv, false, w->fileName, nullptr);
            }
        }
    }
    return _DAPI_Fs::_QueuePop(&w->queue, out) ? 1 : 0;
}

#else

// 无后端的平台: 建不起来.
struct DFsWatch
{
    DInt32 dummy;
};

DFsWatch* DBaseAPI::FsWatchCreate(const char* path, DBool recursive)
{
    (void)path;
    (void)recursive;
    return nullptr;
}

DVoid DBaseAPI::FsWatchDestroy(DFsWatch* w)
{
    (void)w;
}

DInt32 DBaseAPI::FsWatchReadFd(DFsWatch* w)
{
    (void)w;
    return -1;
}

DInt32 DBaseAPI::FsWatchNext(DFsWatch* w, DFsWatchEvent* out)
{
    (void)w;
    (void)out;
    return 0;
}

#endif

// 测试钩子 (见 DAPI.h): 只有 Windows 后端有 watcher 线程; inotify / kqueue 在 Create 里同步挂好, 无操作.
DVoid DBaseAPI::FsWatchSetTestThreadDelay(DUInt32 ms)
{
#if defined(BUILD_FOR_WINDOWS)
    _DAPI_Fs::g_fsWatchTestDelayMs = ms;
#else
    (void)ms;
#endif
}
