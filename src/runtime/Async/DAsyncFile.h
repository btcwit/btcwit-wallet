//
//  DAsyncFile.h — 异步文件 IO. thread-pool offload + EventLoop post-back.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Async/DEventLoop.h"
#include "Base/DAPI.h"  // DFileStat


class DAsyncFile;
class DCoroutine;


// 异步 read 完成回调. n >= 0 是字节数; < 0 是 `Base/DIOErr.h` 的统一错误码 (R3.11)。
typedef DVoid (*DFileReadCallback)(DAsyncFile* f, DInt32 n, DVoid* ud);

// 异步 write 完成回调. n >= 0 是字节数; < 0 是 `Base/DIOErr.h` 的统一错误码 (R3.11)。
typedef DVoid (*DFileWriteCallback)(DAsyncFile* f, DInt32 n, DVoid* ud);

// 其它异步文件操作的完成回调 (open/close/sync/truncate/stat/mkdir/rmdir/rename/unlink/readdir/copy).
// result >= 0 成功 (ReadDir 是条目数, 其它 0); < 0 是 `Base/DIOErr.h` 的统一错误码 (R3.11;
// 之前是 -errno / -GetLastError, 两个平台同一种失败给不同数字)。
typedef DVoid (*DFileOpCallback)(DInt32 result, DVoid* ud);


// 打开模式 — 跨平台抽象, 内部映成 POSIX open flags / Win CreateFile.
enum DFileOpenMode
{
    DFILE_RDONLY = 0x01,
    DFILE_WRONLY = 0x02,
    DFILE_RDWR = 0x04,
    DFILE_CREAT = 0x10,
    DFILE_TRUNC = 0x20,
    DFILE_APPEND = 0x40,
    DFILE_EXCL = 0x80,  // 配 DFILE_CREAT: 已存在则失败 (O_EXCL / CREATE_NEW)
};


// ----------------------------------------------------------------------------
// DAsyncDirList — ReadDir / CoReadDir 的结果: 目录直接子项的名字 + 是否目录 ("." / ".." 已滤).
// worker 线程填 (完成回调之前), 之后归调用方读. 顺序 = 平台枚举顺序, 不排序.
// ----------------------------------------------------------------------------
class DAPI DAsyncDirList
{
public:
    DAsyncDirList();
    ~DAsyncDirList();

    DInt32 Count() const
    {
        return m_count;
    }
    DBool HasOOM() const
    {
        return m_oom;
    }
    const char* Name(DInt32 i) const;  // UTF-8; 越界返 ""
    DBool IsDir(DInt32 i) const;
    DInt32 Find(const char* name) const;  // 下标; 没有返 -1
    DVoid Clear();

    // 内部 — worker 线程填充.
    DVoid _Add(const char* name, DBool isDir);

private:
    struct Entry
    {
        char* name;
        DBool isDir;
    };
    Entry* m_items;
    DInt32 m_count;
    DInt32 m_cap;
    DBool m_oom;

    DAsyncDirList(const DAsyncDirList&);
    DAsyncDirList& operator=(const DAsyncDirList&);
};


// ----------------------------------------------------------------------------
// DAsyncFile — 异步文件 IO. 跟 DAsyncTcp/DAsyncUdp/DAsyncPipe 对齐风格.
//
// 模型 (libuv / Boost.Asio 同款):
//   - 文件 IO 在 Linux 上没有真正的 non-blocking (常规文件 O_NONBLOCK 无效);
//   - 用 thread-pool offload — worker 线程跑 blocking pread/pwrite 及各路径操作;
//   - 完成时 worker 调 loop->Post(...) 把回调 hop 到 loop 线程, 业务回调
//     永远在 loop 线程里被调, 跟其他 Async/* 一致.
//
// 工作线程池:
//   - 进程内共享单例 (lazy-init, DThreadPool::DefaultWorkerCount 个 worker), 不销毁 (process exit).
//
// 两种形态 (每个操作都有):
//   - 回调版:  f.Read(buf, n, off, cb, ud) / DAsyncFile::Stat(loop, path, &st, cb, ud) ...
//   - 协程版:  n = f.CoRead(buf, n, off) / rc = DAsyncFile::CoStat(loop, path, &st) ... (协程内调, yield 等完成)
// 2026-09 (review R3.8) 之前只有 read/write 是异步的, open/close/sync/size 同步阻塞, 路径级操作没有;
// 现在 fd 级的 open/close/sync/truncate 与路径级的 stat/mkdir/rmdir/rename/unlink/readdir/copyfile 都走
// 同一个 worker 池 (libuv uv_fs_* 的对应子集). 同步版 Open/Close/Sync/Size/Truncate 保留 (open(2)
// 本身多半是 fast syscall; 网络盘 / 冷盘才需要异步版).
//
// 例:
//   DAsyncFile f(&loop);
//   f.Open("/tmp/x", DFILE_RDWR | DFILE_CREAT | DFILE_TRUNC);
//   f.Write(buf, 4096, 0, &OnWritten, ud);   // 异步
//   ...
//   // 协程:
//   if (f.CoOpen("/tmp/x", DFILE_RDONLY)) { DInt32 n = f.CoRead(buf, 4096, 0); f.CoClose(); }
//   DFileStat st; if (DAsyncFile::CoStat(loop, "/tmp/x", &st) == 0) { ... st.size ... }
//
// 注:
//   - Linux: 走 pread/pwrite (offset 不动 fd 内部 pos); Win: OVERLAPPED 显式 offset.
//   - 单 DAsyncFile 不要并发同一 op (UB) — 多 ops 排队序列化业务自己做;
//   - Cancel (协程挂着 DCancelToken 时): 提交前已取消 → Co* 立返 -1. 提交后只抢占不碰调用方内存的操作 (open /
//     close / sync / truncate / mkdir / rmdir / rename / unlink / copy → 立返 -1; CoOpen 被取消时打开的 fd 会在
//     完成时关掉); CoRead / CoWrite / CoStat / CoReadDir 的 worker 直接读写调用方的内存, 交给 worker 之后就等
//     它做完、照常返回结果 (台账 §8.5; 以前也立返 -1, 调用方随后释放那块内存, worker 还在写).
//   - 路径一律 UTF-8 (Win 侧 Base 内部转 W 版 API).
// ----------------------------------------------------------------------------
class DAPI DAsyncFile
{
public:
    DAsyncFile(DEventLoop* loop);
    ~DAsyncFile();

    // 同步打开 (open(2) 本身是 fast syscall, 不上 worker). flags 是
    // DFILE_* bitwise-or. mode 0644 默认 (用 DFILE_CREAT 时生效).
    DBool Open(const char* path, DUInt32 flags);

    DVoid Close();

    DBool IsOpen() const
    {
        return m_fd >= 0;
    }
    DInt32 Fd() const
    {
        return m_fd;
    }
    // 诊断: 当前关联的 DEventLoop 是否启用了 Linux 原生 io_uring 异步文件直通 (零线程池)
    DBool IsIoUringActive() const;

    // 异步 read at offset. cb 在 loop 线程里调.
    // 不要在同一 DAsyncFile 上并发 issue 多个 Read.
    DVoid Read(DByte* buf, DInt32 size, DInt64 offset, DFileReadCallback cb, DVoid* ud);

    // 异步 write at offset. 同上.
    DVoid Write(const DByte* buf, DInt32 size, DInt64 offset, DFileWriteCallback cb, DVoid* ud);

    // 协程化版 — 协程内调, yield 等 worker 完成. 返字节数 (≥0) 或 <0 (统一错误码; 被取消 = D_IOERR_CANCELED).
    DInt32 CoRead(DByte* buf, DInt32 size, DInt64 offset);
    DInt32 CoWrite(const DByte* buf, DInt32 size, DInt64 offset);

    // 同步 fsync (offload 到 worker 也行, 但单线程业务直接调省事).
    DBool Sync();

    // 取文件大小. 同步 (fstat / GetFileSizeEx).
    DInt64 Size();

    // 同步截断 / 扩展到 size 字节.
    DBool Truncate(DInt64 size);

    // ==== fd 级操作的异步版 (R3.8): worker 线程跑, cb 在 loop 线程 ====
    // Open: 成功后 IsOpen() 为 true (在 cb 之前置好); 已打开 / 参数错时 cb 立即 (同步) 收到 -1.
    DVoid Open(const char* path, DUInt32 flags, DFileOpCallback cb, DVoid* ud);
    // Close: 提交后 IsOpen() 立即为 false (真正的 close 在 worker 上跑; 网络盘 close 可能阻塞).
    DVoid Close(DFileOpCallback cb, DVoid* ud);
    DVoid Sync(DFileOpCallback cb, DVoid* ud);
    DVoid Truncate(DInt64 size, DFileOpCallback cb, DVoid* ud);
    DVoid Preallocate(DInt64 offset, DInt64 len, DFileOpCallback cb, DVoid* ud);

    // ==== fd 级操作的协程版: 协程内调, 成功 true ====
    DBool CoOpen(const char* path, DUInt32 flags);
    DBool CoClose();
    DBool CoSync();
    DBool CoTruncate(DInt64 size);
    DBool CoPreallocate(DInt64 offset, DInt64 len);

    // ==== 路径级操作 (静态; 传 loop 决定回调 / 协程唤醒落在哪条 loop) ====
    // 回调版: cb(result, ud), result 0 = 成功 (ReadDir 是条目数), <0 = 统一错误码.
    // out 参数 (DFileStat* / DAsyncDirList*) 由 worker 填, 在 cb 之前完成; 期间调用方不要碰.
    static DVoid Stat(DEventLoop* loop, const char* path, DFileStat* out, DFileOpCallback cb, DVoid* ud);
    static DVoid Mkdir(DEventLoop* loop, const char* path, DFileOpCallback cb, DVoid* ud);
    static DVoid Rmdir(DEventLoop* loop, const char* path, DFileOpCallback cb, DVoid* ud);
    static DVoid Rename(DEventLoop* loop, const char* from, const char* to, DFileOpCallback cb, DVoid* ud);
    static DVoid Unlink(DEventLoop* loop, const char* path, DFileOpCallback cb, DVoid* ud);
    static DVoid ReadDir(DEventLoop* loop, const char* path, DAsyncDirList* out, DFileOpCallback cb, DVoid* ud);
    // 复制文件 (整块, 非原子). 名字带 To 是躲 <windows.h> 的 CopyFile→CopyFileW 宏 (方法名会被改写).
    static DVoid CopyFileTo(DEventLoop* loop, const char* from, const char* to, DBool overwrite, DFileOpCallback cb,
                            DVoid* ud);

    // 协程版: 返 0 成功 (CoReadDir 返条目数), <0 = 统一错误码 (被取消 = D_IOERR_CANCELED).
    static DInt32 CoStat(DEventLoop* loop, const char* path, DFileStat* out);
    static DInt32 CoMkdir(DEventLoop* loop, const char* path);
    static DInt32 CoRmdir(DEventLoop* loop, const char* path);
    static DInt32 CoRename(DEventLoop* loop, const char* from, const char* to);
    static DInt32 CoUnlink(DEventLoop* loop, const char* path);
    static DInt32 CoReadDir(DEventLoop* loop, const char* path, DAsyncDirList* out);
    static DInt32 CoCopyFile(DEventLoop* loop, const char* from, const char* to, DBool overwrite);

    // 测试钩子 (台账 §8.5, 只给 DTest 用): hold=true 扣住下一个提交给 worker 的作业 —— worker 取到它先等,
    // hold=false 放行; TestHeldJobFinished() = 被扣的那个已做完, 完成回调已投出 (或 loop 已死而丢弃).
    // completionAllocator 只影响被扣作业的 worker 完成阶段, 用于故障注入.
    static DVoid TestHoldNextJob(DBool hold, DUInt32 completionAllocator = 0);
    static DBool TestHeldJobFinished();

    // 内部 — 异步 Open 完成后挂 fd / 回调式作业挂链与摘链.
    DVoid _AttachFd(DInt32 fd)
    {
        m_fd = fd;
    }
    DVoid _Link(struct DFileJob* j);
    DVoid _Unlink(struct DFileJob* j);

private:
    DEventLoop* m_loop;
    DInt32 m_fd;
    struct DFileJob* m_pending;

    DVoid _CancelPending();

    DAsyncFile(const DAsyncFile&);
    DAsyncFile& operator=(const DAsyncFile&);
};
