//
//  DAsyncFile.cpp — 异步文件 IO. thread-pool offload + EventLoop post-back.
//

#include "Base/DIOErr.h"
#include "DAsyncFile.h"
#include "Async/DThreadPool.h"
#include "DCoroutine.h"
#include "DCoIOCancel.h"  // Phase 197
#include "DCoPreparedPost.h"
#include "Base/DAPI.h"  // DBaseAPI::File* / Mkdir / ListDir / ... 平台分支全在 Base
#include "Base/DMemAlloc.h"
#include "Base/DThread.h"
#include "Base/DStdLib.h"
#include "Base/DNew.h"

// Positioned file I/O (POSIX pread/pwrite, Win OVERLAPPED ReadFile/WriteFile)
// 抽象在 DBaseAPI::FilePRead / FilePWrite. EINTR 重试对 Win 无害 (文件 IO 不会返 WSAEINTR),
// 所以本文件不再有平台分支.
#define DFILE_PREAD(fd, buf, sz, off) DBaseAPI::FilePRead(fd, buf, sz, off)
#define DFILE_PWRITE(fd, buf, sz, off) DBaseAPI::FilePWrite(fd, (const DByte*)(buf), sz, off)


// ============================================================================
// DAsyncDirList
// ============================================================================
DAsyncDirList::DAsyncDirList() : m_items(NULL), m_count(0), m_cap(0), m_oom(false) {}

DAsyncDirList::~DAsyncDirList()
{
    Clear();
    if (m_items != NULL) DFREE(m_items);
}

const char* DAsyncDirList::Name(DInt32 i) const
{
    if (m_items == NULL || i < 0 || i >= m_count) return "";
    return m_items[i].name != NULL ? m_items[i].name : "";
}

DBool DAsyncDirList::IsDir(DInt32 i) const
{
    if (m_items == NULL || i < 0 || i >= m_count) return false;
    return m_items[i].isDir;
}

DInt32 DAsyncDirList::Find(const char* name) const
{
    if (m_items == NULL || name == NULL) return -1;
    for (DInt32 i = 0; i < m_count; i++)
        if (m_items[i].name != NULL && DStdLib::strcmp(m_items[i].name, name) == 0) return i;
    return -1;
}

DVoid DAsyncDirList::Clear()
{
    if (m_items != NULL)
    {
        for (DInt32 i = 0; i < m_count; i++)
        {
            if (m_items[i].name != NULL)
            {
                DFREE(m_items[i].name);
                m_items[i].name = NULL;
            }
        }
    }
    m_count = 0;
    m_oom = false;
}

DVoid DAsyncDirList::_Add(const char* name, DBool isDir)
{
    if (name == NULL || m_oom) return;
    if (m_count >= m_cap)
    {
        if (m_cap > 0x3FFFFFFF / 2)
        {
            m_oom = true;
            return;
        }
        DInt32 ncap = (m_cap == 0) ? 32 : m_cap * 2;
        Entry* ni = (Entry*)DALLOC(DSizeOf(Entry) * (DSizeT)ncap);
        if (ni == NULL)
        {
            m_oom = true;
            return;
        }
        if (m_count > 0 && m_items != NULL) DStdLib::memcpy(ni, m_items, DSizeOf(Entry) * (DSizeT)m_count);
        if (m_items != NULL) DFREE(m_items);
        m_items = ni;
        m_cap = ncap;
    }
    DUInt32 n = DStdLib::strlen(name);
    char* d = (char*)DALLOC((DSizeT)n + 1);
    if (d == NULL)
    {
        m_oom = true;
        return;
    }
    DStdLib::memcpy(d, name, (DSizeT)n + 1);
    m_items[m_count].name = d;
    m_items[m_count].isDir = isDir;
    m_count++;
}


// ============================================================================
// 内部 worker 池 — 进程内单例, lazy-init, DThreadPool 复用 (定容 DefaultWorkerCount).
//
// Job 是一次文件操作 (read / write / open / close / sync / truncate / stat / mkdir / rmdir /
// rename / unlink / readdir / copy). worker 跑 blocking 系统调用, 完成时 loop->Post 把回调
// hop 回 loop 线程.
// ============================================================================
namespace
{

enum FileJobType
{
    FJOB_READ,
    FJOB_WRITE,
    FJOB_OPEN,
    FJOB_CLOSE,
    FJOB_SYNC,
    FJOB_TRUNCATE,
    FJOB_STAT,
    FJOB_MKDIR,
    FJOB_RMDIR,
    FJOB_RENAME,
    FJOB_UNLINK,
    FJOB_READDIR,
    FJOB_COPY,
    FJOB_FALLOCATE
};

}  // namespace

struct DFileJob
{
    FileJobType type;
    DInt32 fd;
    DByte* rbuf;        // read 目标 (read 用)
    const DByte* wbuf;  // write 源 (write 用)
    DInt32 size;
    DInt64 offset;           // read / write / fallocate 的 offset; truncate 的目标长度
    DInt64 allocLen;         // fallocate 的预分配长度
    char* path1;             // 路径 (DALLOC 拷贝; open / 路径级操作)
    char* path2;             // rename / copy 的目标路径
    DUInt32 flags;           // open flags
    DBool overwrite;         // copy
    DFileStat* statOut;      // stat 输出
    DAsyncDirList* dirOut;   // readdir 输出
    DInt32 result;           // worker 填: read/write 字节数 / open 的 fd / readdir 条目数 / 0; <0 -errno
    DEventLoop* loop;        // post 回这个 loop
    DTaskCallback onDone;    // loop 线程里执行的完成 hook (参数即 self FileJob*)
    DVoid* userUd;           // 透传给 onDone
    DFileReadCallback rcb;   // 用户回调 (read)
    DFileWriteCallback wcb;  // 用户回调 (write)
    DFileOpCallback ocb;     // 用户回调 (其它)
    DAsyncFile* file;        // 用户回调 self 参数 / 异步 open 挂 fd 的对象
    DFileJob* ownerNext;     // file 的 pending 链 (仅 loop 线程访问)
    DBool cancelled;         // file 已 Close/析构时置 true (仅 loop 线程访问)
    // 台账 §8.5: 协程式「谁先到」的 CAS 字放在 job 里, 不在协程栈上 —— 取消先把协程唤醒走、
    // worker 之后才做完时, 完成回调抢输了只放手 job, 不碰已经失效的协程栈.
    DAtomInt32 refs;     // 回调式 1 (完成方); 协程式 2 (+ 等待的协程, 醒来收完尾才放)
    DCoIOWaiter waiter;  // 协程式: 完成 / 取消两路抢的 CAS 字
    DBool testHold;      // 测试钩子 TestHoldNextJob 扣住的那一个
    DUInt32 testCompletionAllocator;
    DVoid* completionPost;       // 提交前预留, 完成投递不再分配.
    DFileJob* fdActiveNext;      // 正在使用 fd 的在途 worker/io_uring 作业链
    DBool fdCloseAfter;          // Close() 时在途, 最后一个完成的作业负责关闭 fd
    DInt32 ioDone;               // Linux io_uring 短读写续传已累计字节数
    struct DFileRing* fileRing;  // 非 NULL 表示本作业正由 Linux 原生 io_uring 文件环直通驱动
};

namespace
{

typedef DFileJob FileJob;

// R3.11: 统一错误码 (Base/DIOErr.h) —— 之前直接返 -errno / -GetLastError, 于是同一种
// 失败在两个平台上是不同数字 (权限: EACCES=13 vs ERROR_ACCESS_DENIED=5), 调用方没法
// 跨平台判断原因。现在一律映射进统一空间。拿不到时 -1.
DInt32 _LastErr()
{
    // 不在这里写 #if BUILD_FOR_*: 平台分支只许出现在 Base (分层铁律, check_layers R6)。
    // DIOErrFromNative 就是干这个的 —— Windows 查 Win32/WSA 表, 其它平台查 errno 表。
    return DIOErrFromNative(DNetAPI::GetLastError());
}

char* _DupPath(const char* s)
{
    if (s == NULL) return NULL;
    DUInt32 n = DStdLib::strlen(s);
    char* d = (char*)DALLOC((DSizeT)n + 1);
    if (d != NULL) DStdLib::memcpy(d, s, (DSizeT)n + 1);
    return d;
}

FileJob* _NewJob(FileJobType t)
{
    FileJob* j = (FileJob*)DALLOC(DSizeOf(FileJob));
    if (j == NULL) return NULL;
    DStdLib::memset(j, 0, DSizeOf(FileJob));
    j->type = t;
    j->fd = -1;
    j->result = -1;
    DAtomStore32(&j->refs, 1);  // 完成方那一份; 协程式在 _CoRunJob 里再加协程那一份
    return j;
}

DVoid _TrackFdJobFinish(FileJob* j);

DVoid _FreeJob(FileJob* j)
{
    _TrackFdJobFinish(j);
    DCoPreparedPost::Discard(j->completionPost);
    if (j->path1 != NULL) DFREE(j->path1);
    if (j->path2 != NULL) DFREE(j->path2);
    DFREE(j);
}

// 放手一份引用, 最后一份放手时释放 (台账 §8.5).
DVoid _ReleaseJob(FileJob* j)
{
    if (DAtomFetchSub32(&j->refs, 1) == 1) _FreeJob(j);
}

DVoid _ReadDirCb(const char* name, DBool isDir, DVoid* ud)
{
    if (ud == NULL || name == NULL) return;
    ((DAsyncDirList*)ud)->_Add(name, isDir);
}

// 测试钩子 (台账 §8.5): 扣住下一个提交的作业 —— worker 取到它先等放行, 做完 (完成回调已投出) 再置 s_testHeldDone.
DAtomInt32 s_testHoldArm = 0;      // 1 = 下一个 Submit 的作业要扣住
DAtomInt32 s_testHoldRelease = 0;  // 1 = 放行
DAtomInt32 s_testHeldDone = 0;     // 1 = 被扣的作业已做完
DAtomInt32 s_testCompletionAllocator = DUSE_MAIN;

// 阻塞式文件操作工作池。独立于通用计算池 —— blocking IO 不能跟 compute
// 抢同一批 worker —— 但线程/队列/CV 机器整体复用 DThreadPool, 这里只剩
// job 执行体 (EINTR 重试 + 完成 hook)。
// Windows no-CRT 关闭局部 static 的线程安全初始化; 锁在单线程启动阶段构造.
DMutexLock s_filePoolInitLock;
DMutexLock s_activeFdLock;
FileJob* s_activeFdHead = NULL;

DBool _IsFdOpJob(const FileJob* j)
{
    if (j == NULL || j->fd < 0) return false;
    return j->type == FJOB_READ || j->type == FJOB_WRITE || j->type == FJOB_SYNC || j->type == FJOB_TRUNCATE ||
           j->type == FJOB_FALLOCATE;
}

DVoid _TrackFdJobBegin(FileJob* j, DBool closeAfter = false)
{
    if (!_IsFdOpJob(j)) return;
    DMutexLockGuard g(s_activeFdLock);
    j->fdCloseAfter = closeAfter;
    j->fdActiveNext = s_activeFdHead;
    s_activeFdHead = j;
}

DVoid _TrackFdJobAbort(FileJob* j)
{
    if (!_IsFdOpJob(j)) return;
    DMutexLockGuard g(s_activeFdLock);
    FileJob** pp = &s_activeFdHead;
    while (*pp != NULL)
    {
        if (*pp == j)
        {
            *pp = j->fdActiveNext;
            j->fdActiveNext = NULL;
            j->fdCloseAfter = false;
            break;
        }
        pp = &(*pp)->fdActiveNext;
    }
}

DVoid _TrackFdJobFinish(FileJob* j)
{
    if (!_IsFdOpJob(j)) return;
    DInt32 fdToClose = -1;
    {
        DMutexLockGuard g(s_activeFdLock);
        DBool removed = false;
        FileJob** pp = &s_activeFdHead;
        while (*pp != NULL)
        {
            if (*pp == j)
            {
                *pp = j->fdActiveNext;
                j->fdActiveNext = NULL;
                removed = true;
                break;
            }
            pp = &(*pp)->fdActiveNext;
        }
        if (removed && j->fdCloseAfter)
        {
            DBool stillActive = false;
            for (FileJob* cur = s_activeFdHead; cur != NULL; cur = cur->fdActiveNext)
            {
                if (cur->fd == j->fd && cur->fdCloseAfter)
                {
                    stillActive = true;
                    break;
                }
            }
            if (!stillActive) fdToClose = j->fd;
        }
    }
    if (fdToClose >= 0) DBaseAPI::FileCloseFd(fdToClose);
}

DBool _HasActiveFdJobs(DInt32 fd)
{
    if (fd < 0) return false;
    DMutexLockGuard g(s_activeFdLock);
    for (FileJob* cur = s_activeFdHead; cur != NULL; cur = cur->fdActiveNext)
    {
        if (cur->fd == fd) return true;
    }
    return false;
}

DVoid _CloseOrDeferFd(DInt32 fd)
{
    if (fd < 0) return;
    DBool defer = false;
    {
        DMutexLockGuard g(s_activeFdLock);
        for (FileJob* cur = s_activeFdHead; cur != NULL; cur = cur->fdActiveNext)
        {
            if (cur->fd == fd)
            {
                cur->fdCloseAfter = true;
                defer = true;
            }
        }
    }
    if (!defer) DBaseAPI::FileCloseFd(fd);
}

class FileWorkerPool
{
public:
    FileWorkerPool() : m_pool(DThreadPool::DefaultWorkerCount()), m_started(false)
    {
        m_started = m_pool.Start();
    }
    ~FileWorkerPool()
    {
        if (m_started) m_pool.Stop();
    }

    DBool Submit(FileJob* j, DBool preserveCloseAfter = false)
    {
        if (j->onDone != NULL)
        {
            if (j->loop == NULL) return false;
            j->completionPost = DCoPreparedPost::Prepare(j->onDone, j);
            if (j->completionPost == NULL) return false;
        }
        j->testHold = (DAtomExchange32(&s_testHoldArm, 0) != 0);
        j->testCompletionAllocator = (DUInt32)DAtomLoad32(&s_testCompletionAllocator);
        _TrackFdJobBegin(j, preserveCloseAfter);
        if (!m_pool.TryPost(&FileWorkerPool::_RunJob, j))
        {
            _TrackFdJobAbort(j);
            if (j->completionPost != NULL)
            {
                DCoPreparedPost::Discard(j->completionPost);
                j->completionPost = NULL;
            }
            return false;
        }
        return true;
    }

    static FileWorkerPool* Instance()
    {
        // 实例的读取和发布都守同一把锁, 包括初始化后的访问.
        DMutexLockGuard g(s_filePoolInitLock);
        if (s_instance == NULL)
        {
            FileWorkerPool* pool = ::new (DNewNothrow) FileWorkerPool();
            if (pool == NULL) return NULL;
            if (!pool->m_started)
            {
                delete pool;
                return NULL;
            }
            s_instance = pool;
            DAtomStoreRelease32(&s_hasInstance, 1);
            DCoPreparedPost::RegisterPoolShutdown(&FileWorkerPool::Shutdown);
        }
        return s_instance;
    }

    static DVoid Shutdown()
    {
        if (DAtomLoad32(&s_hasInstance) == 0) return;
        FileWorkerPool* pool = NULL;
        {
            DMutexLockGuard g(s_filePoolInitLock);
            pool = s_instance;
            s_instance = NULL;
            DAtomStoreRelease32(&s_hasInstance, 0);
        }
        delete pool;
    }

private:
    static FileWorkerPool* s_instance;
    static DAtomInt32 s_hasInstance;
    DThreadPool m_pool;
    DBool m_started;

    D_DISALLOW_COPY_AND_ASSIGN(FileWorkerPool)

    static DVoid _RunRead(FileJob* j)
    {
        DInt32 done = (j->ioDone > 0 && j->ioDone <= j->size) ? j->ioDone : 0;
        while (done < j->size)
        {
            DInt32 n = (DInt32)DFILE_PREAD(j->fd, j->rbuf + done, j->size - done, j->offset + done);
            if (n > 0)
            {
                done += n;
                continue;
            }
            if (n == 0) break;  // EOF
            DInt32 e = DNetAPI::GetLastError();
            if (e == DNET_E_INTR) continue;
            j->result = (done > 0) ? done : DIOErrFromNative(e);
            return;
        }
        j->result = done;
    }

    static DVoid _RunWrite(FileJob* j)
    {
        DInt32 done = (j->ioDone > 0 && j->ioDone <= j->size) ? j->ioDone : 0;
        while (done < j->size)
        {
            DInt32 n = (DInt32)DFILE_PWRITE(j->fd, j->wbuf + done, j->size - done, j->offset + done);
            if (n > 0)
            {
                done += n;
                continue;
            }
            DInt32 e = DNetAPI::GetLastError();
            if (n < 0 && e == DNET_E_INTR) continue;
            j->result = DIOErrFromNative(e);
            return;
        }
        j->result = done;
    }

    // 跑 blocking IO, 完成时 post 回 loop 线程 (或直接释放).
    static DVoid* DX86_CCALL _RunJob(DVoid* arg)
    {
        FileJob* j = (FileJob*)arg;
        DBool held = j->testHold;  // 先取出来: 投出去之后 j 可能已被 loop 线程释放
        while (held && DAtomLoad32(&s_testHoldRelease) == 0)
            DThread::SleepMs(1);
        switch (j->type)
        {
            case FJOB_READ:
                _RunRead(j);
                break;
            case FJOB_WRITE:
                _RunWrite(j);
                break;
            case FJOB_OPEN:
            {
                DInt32 fd = DBaseAPI::FileOpenRW(j->path1, j->flags);
                j->result = (fd >= 0) ? fd : _LastErr();
                break;
            }
            case FJOB_CLOSE:
                _CloseOrDeferFd(j->fd);
                j->result = 0;
                break;
            case FJOB_SYNC:
                j->result = DBaseAPI::FileSync(j->fd) ? 0 : _LastErr();
                break;
            case FJOB_TRUNCATE:
                j->result = DBaseAPI::FileTruncateFd(j->fd, j->offset) ? 0 : _LastErr();
                break;
            case FJOB_STAT:
                j->result = DBaseAPI::FileStatByPath(j->path1, j->statOut) ? 0 : _LastErr();
                break;
            case FJOB_MKDIR:
                j->result = DBaseAPI::Mkdir(j->path1) ? 0 : _LastErr();
                break;
            case FJOB_RMDIR:
                j->result = DBaseAPI::Rmdir(j->path1) ? 0 : _LastErr();
                break;
            case FJOB_RENAME:
                j->result = DBaseAPI::RenamePath(j->path1, j->path2) ? 0 : _LastErr();
                break;
            case FJOB_UNLINK:
                j->result = DBaseAPI::DeleteFileByPath(j->path1) ? 0 : _LastErr();
                break;
            case FJOB_READDIR:
            {
                j->dirOut->Clear();
                DInt32 n = DBaseAPI::ListDir(j->path1, _ReadDirCb, j->dirOut);
                if (n < 0)
                    j->result = _LastErr();
                else if (j->dirOut->HasOOM())
                    j->result = D_IOERR_NOMEM;
                else
                    j->result = j->dirOut->Count();
                break;
            }
            case FJOB_COPY:
                j->result = DBaseAPI::CopyFileByPath(j->path1, j->path2, j->overwrite) ? 0 : _LastErr();
                break;
            case FJOB_FALLOCATE:
                j->result = DBaseAPI::FileAllocate(j->fd, j->offset, j->allocLen) ? 0 : _LastErr();
                break;
            default:
                j->result = -1;
                break;
        }
        _TrackFdJobFinish(j);

        // 投完成 hook 回 loop 线程. loop 可能已析构 (取消抢先唤醒协程之后, loop 先于本 worker 做完被销毁):
        // TryPost 在 live-loop 注册表锁内校验存活再投, 死了就当没人接 —— 同 DAsyncResolver 的 worker
        // (台账 §8.5; 以前直接 Post, 投进已经析构的 loop).
        if (held) DMemAlloc::SetCurrentAllocator(j->testCompletionAllocator);
        DVoid* completionPost = j->completionPost;
        j->completionPost = NULL;  // 发布后 loop 可以立即释放 job.
        if (!DCoPreparedPost::TryPost(j->loop, completionPost))
        {
            DCoPreparedPost::Discard(completionPost);
            if (j->type == FJOB_OPEN && j->result >= 0) DBaseAPI::FileCloseFd(j->result);  // 没人接的 fd
            _ReleaseJob(j);
        }
        if (held)
        {
            DMemAlloc::SetCurrentAllocator(DUSE_MAIN);
            DAtomStore32(&s_testHeldDone, 1);
        }
        return NULL;
    }
};

FileWorkerPool* FileWorkerPool::s_instance = NULL;
DAtomInt32 FileWorkerPool::s_hasInstance = 0;
struct _FileWorkerPoolReaper
{
    _FileWorkerPoolReaper() = default;
    ~_FileWorkerPoolReaper()
    {
        FileWorkerPool::Shutdown();
    }
    D_DISALLOW_COPY_AND_ASSIGN(_FileWorkerPoolReaper)
};
static _FileWorkerPoolReaper s_filePoolReaper;

// ============================================================================
// Linux 原生 io_uring 异步文件直通路径 (Read/Write/Sync/Stat/Open/Close/Unlink/Mkdir/Rmdir/Rename; 零 worker 线程)
// 平台系统调用全封装在 Base/DAPI_IO.cpp (DBaseAPI::FileRing*), 此处严格平台中立.
// ============================================================================
DBool _SubmitRingChunk(struct DFileRing* ring, FileJob* j)
{
    if (ring == NULL || j == NULL) return false;
    if (j->type == FJOB_READ)
    {
        DInt32 rem = j->size - j->ioDone;
        if (rem <= 0) return false;
        return DBaseAPI::FileRingSubmitRead(ring, j->fd, j->rbuf + j->ioDone, (DUInt32)rem,
                                            j->offset + (DInt64)j->ioDone, j);
    }
    if (j->type == FJOB_WRITE)
    {
        DInt32 rem = j->size - j->ioDone;
        if (rem <= 0) return false;
        return DBaseAPI::FileRingSubmitWrite(ring, j->fd, j->wbuf + j->ioDone, (DUInt32)rem,
                                             j->offset + (DInt64)j->ioDone, j);
    }
    if (j->type == FJOB_SYNC)
    {
        return DBaseAPI::FileRingSubmitFsync(ring, j->fd, j);
    }
    if (j->type == FJOB_STAT)
    {
        return DBaseAPI::FileRingSubmitStat(ring, j->path1, j->statOut, j);
    }
    if (j->type == FJOB_OPEN)
    {
        return DBaseAPI::FileRingSubmitOpenAt(ring, j->path1, j->flags, j);
    }
    if (j->type == FJOB_CLOSE)
    {
        return DBaseAPI::FileRingSubmitClose(ring, j->fd, j);
    }
    if (j->type == FJOB_UNLINK)
    {
        return DBaseAPI::FileRingSubmitUnlinkAt(ring, j->path1, false, j);
    }
    if (j->type == FJOB_RMDIR)
    {
        return DBaseAPI::FileRingSubmitUnlinkAt(ring, j->path1, true, j);
    }
    if (j->type == FJOB_MKDIR)
    {
        return DBaseAPI::FileRingSubmitMkdirAt(ring, j->path1, j);
    }
    if (j->type == FJOB_RENAME)
    {
        return DBaseAPI::FileRingSubmitRenameAt(ring, j->path1, j->path2, j);
    }
    if (j->type == FJOB_FALLOCATE)
    {
        return DBaseAPI::FileRingSubmitFallocate(ring, j->fd, j->offset, j->allocLen, j);
    }
    return false;
}

DBool _HandoffRingJobToPool(FileJob* j)
{
    if (j == NULL) return false;
    FileWorkerPool* pool = FileWorkerPool::Instance();
    if (pool == NULL) return false;

    DBool closeAfter = false;
    if (_IsFdOpJob(j))
    {
        DMutexLockGuard g(s_activeFdLock);
        closeAfter = j->fdCloseAfter;
        FileJob** pp = &s_activeFdHead;
        while (*pp != NULL)
        {
            if (*pp == j)
            {
                *pp = j->fdActiveNext;
                j->fdActiveNext = NULL;
                j->fdCloseAfter = false;
                break;
            }
            pp = &(*pp)->fdActiveNext;
        }
    }
    j->fileRing = NULL;
    if (!pool->Submit(j, closeAfter))
    {
        if (_IsFdOpJob(j))
        {
            DMutexLockGuard g(s_activeFdLock);
            j->fdCloseAfter = closeAfter;
            j->fdActiveNext = s_activeFdHead;
            s_activeFdHead = j;
        }
        return false;
    }
    return true;
}

DVoid _OnFileRingReady(struct DFileRing* ring, DVoid* ud)
{
    (void)ud;
    if (ring == NULL) return;
    DBaseAPI::DFileRingEvent evs[64];
    for (;;)
    {
        DInt32 n = DBaseAPI::FileRingReap(ring, evs, 64);
        if (n <= 0) break;
        for (DInt32 i = 0; i < n; ++i)
        {
            FileJob* j = (FileJob*)evs[i].ud;
            if (j == NULL) continue;
            DInt32 res = evs[i].res;
            DBool done = true;
            if (j->type == FJOB_READ)
            {
                if (res == D_IOERR_INTR && !j->cancelled)
                {
                    if (_SubmitRingChunk(ring, j) || _HandoffRingJobToPool(j))
                        done = false;
                    else
                        j->result = D_IOERR_INTR;
                }
                else if (res > 0)
                {
                    j->ioDone += res;
                    if (j->ioDone < j->size && !j->cancelled)
                    {
                        if (_SubmitRingChunk(ring, j) || _HandoffRingJobToPool(j))
                            done = false;
                        else
                            j->result = j->ioDone;
                    }
                    else
                    {
                        j->result = j->ioDone;
                    }
                }
                else if (res == 0)
                {
                    j->result = j->ioDone;  // EOF
                }
                else
                {
                    j->result = (j->ioDone > 0) ? j->ioDone : res;
                }
            }
            else if (j->type == FJOB_WRITE)
            {
                if (res == D_IOERR_INTR && !j->cancelled)
                {
                    if (_SubmitRingChunk(ring, j) || _HandoffRingJobToPool(j))
                        done = false;
                    else
                        j->result = D_IOERR_INTR;
                }
                else if (res > 0)
                {
                    j->ioDone += res;
                    if (j->ioDone < j->size && !j->cancelled)
                    {
                        if (_SubmitRingChunk(ring, j) || _HandoffRingJobToPool(j))
                            done = false;
                        else
                            j->result = D_IOERR_NOMEM;
                    }
                    else
                    {
                        j->result = j->ioDone;
                    }
                }
                else if (res == 0)
                {
                    j->result = j->ioDone;
                }
                else
                {
                    j->result = res;
                }
            }
            else if (j->type == FJOB_OPEN)
            {
                if (res == D_IOERR_INTR && !j->cancelled && (_SubmitRingChunk(ring, j) || _HandoffRingJobToPool(j)))
                    done = false;
                else
                    j->result = res;
            }
            else if (j->type == FJOB_SYNC || j->type == FJOB_STAT || j->type == FJOB_CLOSE || j->type == FJOB_UNLINK ||
                     j->type == FJOB_RMDIR || j->type == FJOB_MKDIR || j->type == FJOB_RENAME ||
                     j->type == FJOB_FALLOCATE)
            {
                if (res == D_IOERR_INTR && !j->cancelled && (_SubmitRingChunk(ring, j) || _HandoffRingJobToPool(j)))
                    done = false;
                else
                    j->result = (res >= 0) ? 0 : res;
            }
            else
            {
                j->result = res;
            }

            if (!done) continue;
            j->fileRing = NULL;
            _TrackFdJobFinish(j);
            if (j->onDone != NULL)
                j->onDone(j);
            else
                _ReleaseJob(j);
        }
        if (n < 64) break;
    }
}

DVoid _OnFileRingDestroy(struct DFileRing* ring, DVoid* ud)
{
    (void)ud;
    if (ring == NULL) return;
    DBaseAPI::DFileRingEvent evs[32];
    while (DBaseAPI::FileRingPendingCount(ring) > 0u)
    {
        DInt32 n = DBaseAPI::FileRingWaitReap(ring, evs, 32);
        if (n <= 0) break;
        for (DInt32 i = 0; i < n; ++i)
        {
            FileJob* j = (FileJob*)evs[i].ud;
            if (j == NULL) continue;
            if (j->type == FJOB_OPEN && evs[i].res >= 0) DBaseAPI::FileCloseFd(evs[i].res);
            j->fileRing = NULL;
            _TrackFdJobFinish(j);
            _ReleaseJob(j);
        }
    }
}

DBool _TrySubmitIoUring(FileJob* j)
{
    if (j == NULL || j->loop == NULL) return false;
    // Only use the loop's single-threaded io_uring ring from the loop thread itself
    // (or during single-threaded pre-Run setup when not inside another loop's Run()).
    if (j->loop->IsRunning() ? (DEventLoop::Current() != j->loop) : (DEventLoop::Current() != NULL)) return false;
    if (DAtomLoad32(&s_testHoldArm) != 0) return false;  // 保留 TestHoldNextJob 的 worker 故障注入语义
    switch (j->type)
    {
        case FJOB_READ:
        case FJOB_WRITE:
            if (j->offset < 0 || j->size <= 0) return false;
            break;
        case FJOB_SYNC:
            if (j->fd < 0) return false;
            break;
        case FJOB_STAT:
            if (j->path1 == NULL || j->path1[0] == 0 || j->statOut == NULL) return false;
            break;
        case FJOB_OPEN:
        case FJOB_UNLINK:
        case FJOB_RMDIR:
        case FJOB_MKDIR:
            if (j->path1 == NULL || j->path1[0] == 0) return false;
            break;
        case FJOB_RENAME:
            if (j->path1 == NULL || j->path1[0] == 0 || j->path2 == NULL || j->path2[0] == 0) return false;
            break;
        case FJOB_CLOSE:
            if (j->fd < 0 || _HasActiveFdJobs(j->fd)) return false;  // 有在途 fd 作业时回退 _CloseOrDeferFd 延迟关闭
            break;
        case FJOB_FALLOCATE:
            if (j->fd < 0 || j->offset < 0 || j->allocLen <= 0) return false;
            break;
        default:
            return false;
    }

    struct DFileRing* ring = j->loop->_EnsureFileRing(&_OnFileRingReady, &_OnFileRingDestroy, j->loop);
    if (ring == NULL) return false;

    j->ioDone = 0;
    j->fileRing = ring;
    _TrackFdJobBegin(j);
    if (!_SubmitRingChunk(ring, j))
    {
        j->fileRing = NULL;
        _TrackFdJobAbort(j);
        return false;
    }
    return true;
}

// loop 线程里执行的 callback-API 完成 hook.
DVoid _OnFileJobDoneCallback(DVoid* arg)
{
    if (arg == NULL) return;
    FileJob* j = (FileJob*)arg;
    DAsyncFile* file = j->file;
    if (file != NULL) file->_Unlink(j);
    if (j->cancelled)
    {
        if (j->type == FJOB_OPEN && j->result >= 0) DBaseAPI::FileCloseFd(j->result);
        _ReleaseJob(j);
        return;
    }
    switch (j->type)
    {
        case FJOB_READ:
            if (j->rcb != NULL) j->rcb(file, j->result, j->userUd);
            break;
        case FJOB_WRITE:
            if (j->wcb != NULL) j->wcb(file, j->result, j->userUd);
            break;
        case FJOB_OPEN:
            if (j->result >= 0)
            {
                if (file != NULL && !file->IsOpen())
                {
                    file->_AttachFd(j->result);  // 先挂 fd 再回调: 回调里 IsOpen() 已是 true
                    if (j->ocb != NULL) j->ocb(0, j->userUd);
                }
                else
                {
                    DBaseAPI::FileCloseFd(j->result);
                    if (j->ocb != NULL) j->ocb(-1, j->userUd);
                }
            }
            else if (j->ocb != NULL)
            {
                j->ocb(j->result, j->userUd);
            }
            break;
        default:
            if (j->ocb != NULL) j->ocb(j->result, j->userUd);
            break;
    }
    _ReleaseJob(j);
}

// Co* API 用的完成 hook — 唤醒挂起协程. 结果槽在等待的协程栈上: 只有抢到 j->waiter 才写 (那时协程一定还挂着);
// 抢输 = 取消先把协程唤醒走了, 一个字节都不碰它的栈 (台账 §8.5).
struct FileCoState
{
    DCoroutine* coro;
    DInt32 result;
    DBool done;
};

DVoid _OnFileJobDoneCoro(DVoid* arg)
{
    if (arg == NULL) return;
    FileJob* j = (FileJob*)arg;
    if (DCoIOWaiterClaim(&j->waiter))
    {
        FileCoState* s = (FileCoState*)j->userUd;
        if (s != NULL)
        {
            s->result = j->result;
            s->done = true;
            if (s->coro != NULL && !s->coro->IsDone()) s->coro->Resume();
        }
    }
    else
    {
        // 输给取消: 协程已经走了. 异步 open 打开的 fd 没人接 → 这里关掉, 不漏句柄.
        if (j->type == FJOB_OPEN && j->result >= 0) DBaseAPI::FileCloseFd(j->result);
    }
    _ReleaseJob(j);
}

// 回调形态的提交: 填 loop / hook / 用户回调后交给 worker. j 为 NULL (OOM) 时同步回调 -1.
DVoid _SubmitCallbackJob(FileJob* j, DEventLoop* loop, DFileOpCallback cb, DVoid* ud, DAsyncFile* file,
                         DInt32* closeFd = NULL)
{
    if (j == NULL)
    {
        if (cb != NULL) cb(-1, ud);
        return;
    }
    if (loop == NULL)
    {
        if (cb != NULL) cb(-1, ud);
        _ReleaseJob(j);
        return;
    }
    j->loop = loop;
    j->onDone = &_OnFileJobDoneCallback;
    j->ocb = cb;
    j->userUd = ud;
    j->file = file;
    if (file != NULL) file->_Link(j);
    if (_TrySubmitIoUring(j))
    {
        if (closeFd != NULL) *closeFd = -1;
        return;
    }
    FileWorkerPool* pool = FileWorkerPool::Instance();
    if (pool == NULL || !pool->Submit(j))
    {
        j->result = -1;
        _OnFileJobDoneCallback(j);
        return;
    }
    if (closeFd != NULL) *closeFd = -1;
}

// 协程形态: 提交 job, yield 等 worker 完成. 返 job 的 result; 不在协程里 / 没有 loop / 被取消 / OOM 返 -1.
//
// 取消 (台账 §8.5): 提交前已取消 → 不提交, 返 -1. 提交后只有不碰调用方内存的操作 (open / close / sync / truncate /
// mkdir / rmdir / rename / unlink / copy: 输入是 job 自己的路径拷贝, 输出在 job 里) 让取消抢先唤醒; read / write /
// stat / readdir 的 worker 直接读写调用方的 buf / DFileStat / DAsyncDirList —— 协程先返回的话, 调用方随后释放或
// 复用那块内存, worker 还在写 —— 所以这四种交给 worker 之后就等它做完, 这一次的结果照常返回.
DInt32 _CoRunJob(DEventLoop* loop, FileJob* j, DInt32* closeFd = NULL)
{
    DCoroutine* co = DCoroutine::Current();
    if (j == NULL) return -1;
    if (co == NULL || loop == NULL)
    {
        _FreeJob(j);
        return -1;
    }
    if (co->IsCancelled())
    {
        _FreeJob(j);
        return D_IOERR_CANCELED;
    }
    DBool preemptible =
        !(j->type == FJOB_READ || j->type == FJOB_WRITE || j->type == FJOB_STAT || j->type == FJOB_READDIR);

    FileCoState s;
    s.coro = co;
    s.result = -1;
    s.done = false;
    DCoIOWaiterInit(&j->waiter, co, DScheduler::Current(), loop);
    DCoIOCancelReservation cancel(&j->waiter, preemptible);
    if (!cancel.IsReady())
    {
        _FreeJob(j);
        return -1;
    }

    j->loop = loop;
    j->onDone = &_OnFileJobDoneCoro;
    j->userUd = &s;
    DAtomStore32(&j->refs, 2);  // 完成回调一份 + 本协程一份 (醒来收完尾才放)
    // 提交前的拒绝仍由文件对象持有 fd; 提交后由 close job 负责, 取消也不能收回.
    if (!_TrySubmitIoUring(j))
    {
        FileWorkerPool* pool = FileWorkerPool::Instance();
        if (pool == NULL || !pool->Submit(j))
        {
            _FreeJob(j);
            return -1;
        }
    }
    if (closeFd != NULL) *closeFd = -1;

    // Phase 197: arm cancel listener —— 只给可抢占的操作.
    DCancelListenerNode listener;
    DBool listener_added = preemptible ? DCoIOWaiterArmCancel(&j->waiter, co, &listener) : false;

    if (!s.done) DCoroutine::Yield();

    DCoIOWaiterDisarmCancel(co, &listener, listener_added);
    _ReleaseJob(j);  // 此后不再碰 j: 取消先到时完成回调还没跑, 由它放最后一份
    // done = 完成 hook 赢了 CAS, 结果可信 (哪怕之后 token 也被 cancel 了); 否则是被 cancel 抢先唤醒的.
    if (!s.done) return D_IOERR_CANCELED;
    return s.result;
}

// 单路径 job (stat / mkdir / rmdir / unlink / readdir). 路径拷贝失败返 NULL.
FileJob* _NewPathJob(FileJobType t, const char* path)
{
    if (path == NULL) return NULL;
    FileJob* j = _NewJob(t);
    if (j == NULL) return NULL;
    j->path1 = _DupPath(path);
    if (j->path1 == NULL)
    {
        _FreeJob(j);
        return NULL;
    }
    return j;
}

// 双路径 job (rename / copy).
FileJob* _NewPath2Job(FileJobType t, const char* from, const char* to)
{
    if (to == NULL) return NULL;
    FileJob* j = _NewPathJob(t, from);
    if (j == NULL) return NULL;
    j->path2 = _DupPath(to);
    if (j->path2 == NULL)
    {
        _FreeJob(j);
        return NULL;
    }
    return j;
}

}  // namespace


// ============================================================================
// DAsyncFile
// ============================================================================
DVoid DAsyncFile::TestHoldNextJob(DBool hold, DUInt32 completionAllocator)
{
    if (hold)
    {
        DAtomStore32(&s_testHeldDone, 0);
        DAtomStore32(&s_testCompletionAllocator, (DInt32)completionAllocator);
        DAtomStore32(&s_testHoldRelease, 0);
        DAtomStore32(&s_testHoldArm, 1);
    }
    else
    {
        DAtomStore32(&s_testHoldArm, 0);
        DAtomStore32(&s_testHoldRelease, 1);
    }
}

DBool DAsyncFile::TestHeldJobFinished()
{
    return DAtomLoad32(&s_testHeldDone) != 0;
}

DAsyncFile::DAsyncFile(DEventLoop* loop) : m_loop(loop), m_fd(-1), m_pending(NULL) {}

DBool DAsyncFile::IsIoUringActive() const
{
    if (m_loop == NULL) return false;
    if (m_loop->IsRunning() && DEventLoop::Current() != m_loop) return m_loop->HasAsyncFileRing();
    return m_loop->_EnsureFileRing(&_OnFileRingReady, &_OnFileRingDestroy, m_loop) != NULL;
}

DAsyncFile::~DAsyncFile()
{
    Close();
}

DVoid DAsyncFile::_Link(DFileJob* j)
{
    if (j == NULL) return;
    DAtomFetchAdd32(&j->refs, 1);
    j->file = this;
    j->ownerNext = m_pending;
    m_pending = j;
}

DVoid DAsyncFile::_Unlink(DFileJob* j)
{
    if (j == NULL) return;
    DBool found = false;
    DFileJob** pp = &m_pending;
    while (*pp != NULL)
    {
        if (*pp == j)
        {
            *pp = j->ownerNext;
            found = true;
            break;
        }
        pp = &(*pp)->ownerNext;
    }
    j->file = NULL;
    j->ownerNext = NULL;
    if (found) _ReleaseJob(j);
}

DVoid DAsyncFile::_CancelPending()
{
    DFileJob* j = m_pending;
    m_pending = NULL;
    while (j != NULL)
    {
        DFileJob* nx = j->ownerNext;
        j->cancelled = true;
        j->file = NULL;
        j->ownerNext = NULL;
        _ReleaseJob(j);
        j = nx;
    }
}

DBool DAsyncFile::Open(const char* path, DUInt32 flags)
{
    if (m_fd >= 0) return false;
    if (path == NULL) return false;
    DInt32 fd = DBaseAPI::FileOpenRW(path, flags);
    if (fd < 0) return false;
    m_fd = fd;
    return true;
}

DVoid DAsyncFile::Close()
{
    _CancelPending();
    if (m_fd >= 0)
    {
        DInt32 fd = m_fd;
        m_fd = -1;
        _CloseOrDeferFd(fd);
    }
}

DVoid DAsyncFile::Read(DByte* buf, DInt32 size, DInt64 offset, DFileReadCallback cb, DVoid* ud)
{
    if (m_fd < 0 || buf == NULL || size < 0 || cb == NULL || m_loop == NULL) return;
    if (size == 0)
    {
        cb(this, 0, ud);
        return;
    }
    FileJob* j = _NewJob(FJOB_READ);
    if (j == NULL)
    {
        cb(this, -1, ud);
        return;
    }
    j->fd = m_fd;
    j->rbuf = buf;
    j->size = size;
    j->offset = offset;
    j->loop = m_loop;
    j->onDone = &_OnFileJobDoneCallback;
    j->rcb = cb;
    j->userUd = ud;
    _Link(j);
    if (!_TrySubmitIoUring(j))
    {
        FileWorkerPool* pool = FileWorkerPool::Instance();
        if (pool == NULL || !pool->Submit(j)) _OnFileJobDoneCallback(j);
    }
}

DVoid DAsyncFile::Write(const DByte* buf, DInt32 size, DInt64 offset, DFileWriteCallback cb, DVoid* ud)
{
    if (m_fd < 0 || buf == NULL || size < 0 || cb == NULL || m_loop == NULL) return;
    if (size == 0)
    {
        cb(this, 0, ud);
        return;
    }
    FileJob* j = _NewJob(FJOB_WRITE);
    if (j == NULL)
    {
        cb(this, -1, ud);
        return;
    }
    j->fd = m_fd;
    j->wbuf = buf;
    j->size = size;
    j->offset = offset;
    j->loop = m_loop;
    j->onDone = &_OnFileJobDoneCallback;
    j->wcb = cb;
    j->userUd = ud;
    _Link(j);
    if (!_TrySubmitIoUring(j))
    {
        FileWorkerPool* pool = FileWorkerPool::Instance();
        if (pool == NULL || !pool->Submit(j)) _OnFileJobDoneCallback(j);
    }
}

DInt32 DAsyncFile::CoRead(DByte* buf, DInt32 size, DInt64 offset)
{
    if (m_fd < 0 || size < 0 || m_loop == NULL) return -1;
    if (size == 0) return 0;
    if (buf == NULL) return -1;
    FileJob* j = _NewJob(FJOB_READ);
    if (j == NULL) return -1;
    j->fd = m_fd;
    j->rbuf = buf;
    j->size = size;
    j->offset = offset;
    j->file = this;
    return _CoRunJob(m_loop, j);
}

DInt32 DAsyncFile::CoWrite(const DByte* buf, DInt32 size, DInt64 offset)
{
    if (m_fd < 0 || size < 0 || m_loop == NULL) return -1;
    if (size == 0) return 0;
    if (buf == NULL) return -1;
    FileJob* j = _NewJob(FJOB_WRITE);
    if (j == NULL) return -1;
    j->fd = m_fd;
    j->wbuf = buf;
    j->size = size;
    j->offset = offset;
    j->file = this;
    return _CoRunJob(m_loop, j);
}

DBool DAsyncFile::Sync()
{
    if (m_fd < 0) return false;
    return DBaseAPI::FileSync(m_fd);
}

DInt64 DAsyncFile::Size()
{
    if (m_fd < 0) return -1;
    return DBaseAPI::FileSizeFd(m_fd);
}

DBool DAsyncFile::Truncate(DInt64 size)
{
    if (m_fd < 0 || size < 0) return false;
    return DBaseAPI::FileTruncateFd(m_fd, size);
}


// ---- fd 级操作: 回调版 ----

DVoid DAsyncFile::Open(const char* path, DUInt32 flags, DFileOpCallback cb, DVoid* ud)
{
    if (m_fd >= 0 || path == NULL)
    {
        if (cb != NULL) cb(-1, ud);
        return;
    }
    FileJob* j = _NewPathJob(FJOB_OPEN, path);
    if (j != NULL) j->flags = flags;
    _SubmitCallbackJob(j, m_loop, cb, ud, this);
}

DVoid DAsyncFile::Close(DFileOpCallback cb, DVoid* ud)
{
    _CancelPending();
    if (m_fd < 0)
    {
        if (cb != NULL) cb(-1, ud);
        return;
    }
    FileJob* j = _NewJob(FJOB_CLOSE);
    if (j != NULL) j->fd = m_fd;
    _SubmitCallbackJob(j, m_loop, cb, ud, this, &m_fd);
}

DVoid DAsyncFile::Sync(DFileOpCallback cb, DVoid* ud)
{
    if (m_fd < 0)
    {
        if (cb != NULL) cb(-1, ud);
        return;
    }
    FileJob* j = _NewJob(FJOB_SYNC);
    if (j != NULL) j->fd = m_fd;
    _SubmitCallbackJob(j, m_loop, cb, ud, this);
}

DVoid DAsyncFile::Truncate(DInt64 size, DFileOpCallback cb, DVoid* ud)
{
    if (m_fd < 0 || size < 0)
    {
        if (cb != NULL) cb(-1, ud);
        return;
    }
    FileJob* j = _NewJob(FJOB_TRUNCATE);
    if (j != NULL)
    {
        j->fd = m_fd;
        j->offset = size;
    }
    _SubmitCallbackJob(j, m_loop, cb, ud, this);
}

DVoid DAsyncFile::Preallocate(DInt64 offset, DInt64 len, DFileOpCallback cb, DVoid* ud)
{
    if (m_fd < 0 || offset < 0 || len <= 0)
    {
        if (cb != NULL) cb(-1, ud);
        return;
    }
    FileJob* j = _NewJob(FJOB_FALLOCATE);
    if (j != NULL)
    {
        j->fd = m_fd;
        j->offset = offset;
        j->allocLen = len;
    }
    _SubmitCallbackJob(j, m_loop, cb, ud, this);
}


// ---- fd 级操作: 协程版 ----

DBool DAsyncFile::CoOpen(const char* path, DUInt32 flags)
{
    if (m_fd >= 0 || path == NULL) return false;
    FileJob* j = _NewPathJob(FJOB_OPEN, path);
    if (j == NULL) return false;
    j->flags = flags;
    j->file = this;
    DInt32 r = _CoRunJob(m_loop, j);
    if (r < 0) return false;
    if (m_fd >= 0)
    {
        DBaseAPI::FileCloseFd(r);
        return false;
    }
    m_fd = r;
    return true;
}

DBool DAsyncFile::CoClose()
{
    _CancelPending();
    if (m_fd < 0) return false;
    FileJob* j = _NewJob(FJOB_CLOSE);
    if (j == NULL) return false;
    j->fd = m_fd;
    return _CoRunJob(m_loop, j, &m_fd) == 0;
}

DBool DAsyncFile::CoSync()
{
    if (m_fd < 0) return false;
    FileJob* j = _NewJob(FJOB_SYNC);
    if (j == NULL) return false;
    j->fd = m_fd;
    return _CoRunJob(m_loop, j) == 0;
}

DBool DAsyncFile::CoTruncate(DInt64 size)
{
    if (m_fd < 0 || size < 0) return false;
    FileJob* j = _NewJob(FJOB_TRUNCATE);
    if (j == NULL) return false;
    j->fd = m_fd;
    j->offset = size;
    return _CoRunJob(m_loop, j) == 0;
}

DBool DAsyncFile::CoPreallocate(DInt64 offset, DInt64 len)
{
    if (m_fd < 0 || offset < 0 || len <= 0) return false;
    FileJob* j = _NewJob(FJOB_FALLOCATE);
    if (j == NULL) return false;
    j->fd = m_fd;
    j->offset = offset;
    j->allocLen = len;
    return _CoRunJob(m_loop, j) == 0;
}


// ---- 路径级操作: 回调版 ----

DVoid DAsyncFile::Stat(DEventLoop* loop, const char* path, DFileStat* out, DFileOpCallback cb, DVoid* ud)
{
    FileJob* j = (out != NULL) ? _NewPathJob(FJOB_STAT, path) : NULL;
    if (j != NULL) j->statOut = out;
    _SubmitCallbackJob(j, loop, cb, ud, NULL);
}

DVoid DAsyncFile::Mkdir(DEventLoop* loop, const char* path, DFileOpCallback cb, DVoid* ud)
{
    _SubmitCallbackJob(_NewPathJob(FJOB_MKDIR, path), loop, cb, ud, NULL);
}

DVoid DAsyncFile::Rmdir(DEventLoop* loop, const char* path, DFileOpCallback cb, DVoid* ud)
{
    _SubmitCallbackJob(_NewPathJob(FJOB_RMDIR, path), loop, cb, ud, NULL);
}

DVoid DAsyncFile::Rename(DEventLoop* loop, const char* from, const char* to, DFileOpCallback cb, DVoid* ud)
{
    _SubmitCallbackJob(_NewPath2Job(FJOB_RENAME, from, to), loop, cb, ud, NULL);
}

DVoid DAsyncFile::Unlink(DEventLoop* loop, const char* path, DFileOpCallback cb, DVoid* ud)
{
    _SubmitCallbackJob(_NewPathJob(FJOB_UNLINK, path), loop, cb, ud, NULL);
}

DVoid DAsyncFile::ReadDir(DEventLoop* loop, const char* path, DAsyncDirList* out, DFileOpCallback cb, DVoid* ud)
{
    FileJob* j = (out != NULL) ? _NewPathJob(FJOB_READDIR, path) : NULL;
    if (j != NULL) j->dirOut = out;
    _SubmitCallbackJob(j, loop, cb, ud, NULL);
}

DVoid DAsyncFile::CopyFileTo(DEventLoop* loop, const char* from, const char* to, DBool overwrite, DFileOpCallback cb,
                             DVoid* ud)
{
    FileJob* j = _NewPath2Job(FJOB_COPY, from, to);
    if (j != NULL) j->overwrite = overwrite;
    _SubmitCallbackJob(j, loop, cb, ud, NULL);
}


// ---- 路径级操作: 协程版 ----

DInt32 DAsyncFile::CoStat(DEventLoop* loop, const char* path, DFileStat* out)
{
    if (out == NULL) return -1;
    FileJob* j = _NewPathJob(FJOB_STAT, path);
    if (j != NULL) j->statOut = out;
    return _CoRunJob(loop, j);
}

DInt32 DAsyncFile::CoMkdir(DEventLoop* loop, const char* path)
{
    return _CoRunJob(loop, _NewPathJob(FJOB_MKDIR, path));
}

DInt32 DAsyncFile::CoRmdir(DEventLoop* loop, const char* path)
{
    return _CoRunJob(loop, _NewPathJob(FJOB_RMDIR, path));
}

DInt32 DAsyncFile::CoRename(DEventLoop* loop, const char* from, const char* to)
{
    return _CoRunJob(loop, _NewPath2Job(FJOB_RENAME, from, to));
}

DInt32 DAsyncFile::CoUnlink(DEventLoop* loop, const char* path)
{
    return _CoRunJob(loop, _NewPathJob(FJOB_UNLINK, path));
}

DInt32 DAsyncFile::CoReadDir(DEventLoop* loop, const char* path, DAsyncDirList* out)
{
    if (out == NULL) return -1;
    FileJob* j = _NewPathJob(FJOB_READDIR, path);
    if (j != NULL) j->dirOut = out;
    return _CoRunJob(loop, j);
}

DInt32 DAsyncFile::CoCopyFile(DEventLoop* loop, const char* from, const char* to, DBool overwrite)
{
    FileJob* j = _NewPath2Job(FJOB_COPY, from, to);
    if (j != NULL) j->overwrite = overwrite;
    return _CoRunJob(loop, j);
}
