//
//  DAPI_IO.cpp
//
//  DBaseAPI::IOPoller* / IOWake*: reactor 轮询器 (epoll / kqueue / select) + 唤醒 fd.
//  (2026-09 从 DAPI.cpp 拆出; 前导头必须第一个 include.)
//
#include "Base/DAPI_Prologue.h"
#include "Base/DAtomic.h"
#include "Base/DIOErr.h"

#if defined(BUILD_FOR_WINDOWS)
#include "Base/DAPI_IOCP.h"  // R3.1: IOCP + \Device\Afd 后端 (select 之外的另一条)
#endif
#if defined(BUILD_FOR_LINUX) && !defined(BUILD_FOR_ANDROID)
#include <linux/io_uring.h>
#include <linux/stat.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#if defined(__NR_io_uring_setup) && defined(__NR_io_uring_enter)
#define D_HAVE_LINUX_IO_URING 1
#if defined(__NR_io_uring_register)
#define D_HAVE_LINUX_IO_URING_FILE 1
#endif
#endif
#endif

////////////////////////////////////////////////////////////////////////////////
//
// Reactor IO poller + wake-up fd — Phase 3 把 DEventLoop.cpp 的 epoll /
// kqueue / select / eventfd / pipe / WinSock socketpair 全搬进 DAPI.
//
////////////////////////////////////////////////////////////////////////////////

#if defined(BUILD_FOR_WINDOWS)
namespace _DAPI_Poll
{
struct WinFdEntry
{
    DInt32 fd;
    DUInt32 events;
    DVoid* ud;
    WinFdEntry* next;
};

static DVoid _EnsureWinSock()
{
    static DAtomInt32 s_wsa = 0;
    if (DAtomLoad32(&s_wsa) != 2)
    {
        if (DAtomCAS32(&s_wsa, 0, 1))
        {
            WSADATA wsa;
            if (::WSAStartup(MAKEWORD(2, 2), &wsa) == 0)
                DAtomStoreRelease32(&s_wsa, 2);
            else
                DAtomStoreRelease32(&s_wsa, 0);
        }
        else
        {
            while (DAtomLoad32(&s_wsa) == 1)
                DAtomSpinPause();
        }
    }
}
}  // namespace _DAPI_Poll
#endif

#if defined(D_HAVE_LINUX_IO_URING)
namespace _DAPI_IoUring
{

struct Slot
{
    DInt32 fd;
    DUInt32 events;
    DVoid* ud;
    DUInt32 gen;
    DBool active;
    DBool armed;
};

// Linux io_uring IORING_OP_TIMEOUT ABI 结构体 (与 <linux/time_types.h> 的 struct __kernel_timespec 逐字节等价,
// 兼容旧版 ARM64/Linux 内核头文件未由 <linux/io_uring.h> 间接引入 __kernel_timespec 的环境)
struct IoUringTimespec
{
    DInt64 tv_sec;
    DInt64 tv_nsec;
};

struct Ring
{
    int ringFd;
    DByte* sqRingPtr;
    DSizeT sqRingSize;
    DByte* cqRingPtr;
    DSizeT cqRingSize;
    DBool singleMmap;
    struct io_uring_sqe* sqes;
    DSizeT sqesSize;

    DUInt32* sqHead;
    DUInt32* sqTail;
    DUInt32 sqMask;
    DUInt32 sqEntries;
    DUInt32* sqArray;
    DUInt32 sqTailLocal;

    DUInt32* cqHead;
    DUInt32* cqTail;
    DUInt32 cqMask;
    struct io_uring_cqe* cqes;

    Slot* slots;
    DInt32 slotCap;
    DUInt64 timeoutGen;
    IoUringTimespec timeoutTs;
    DBool multishotWake;
};

static const DUInt64 kTagShift = 62;
static const DUInt64 kTagPoll = 0ULL;
static const DUInt64 kTagCancel = 1ULL;
static const DUInt64 kTagTimeout = 2ULL;
static const DUInt64 kTagTimeoutRemove = 3ULL;

static DUInt64 _MakePollUserData(DInt32 slotIdx, DUInt32 gen)
{
    return (kTagPoll << kTagShift) | (((DUInt64)(gen & 0x3FFFFFFFu)) << 32) | (DUInt64)(DUInt32)slotIdx;
}

static DUInt16 _ToPollMask(DUInt32 events)
{
    DUInt16 mask = (DUInt16)(POLLERR | POLLHUP);
    if (events & DBaseAPI::D_IO_READ) mask = (DUInt16)(mask | POLLIN);
    if (events & DBaseAPI::D_IO_WRITE) mask = (DUInt16)(mask | POLLOUT);
    if (events & DBaseAPI::D_IO_OOB) mask = (DUInt16)(mask | POLLPRI);
    return mask;
}

static DInt32 _Submit(Ring* r, DUInt32 minComplete, DBool getEvents)
{
    DUInt32 head = __atomic_load_n(r->sqHead, __ATOMIC_ACQUIRE);
    DUInt32 toSubmit = r->sqTailLocal - head;
    if (toSubmit > 0u)
    {
        __atomic_store_n(r->sqTail, r->sqTailLocal, __ATOMIC_RELEASE);
        toSubmit = r->sqTailLocal - __atomic_load_n(r->sqHead, __ATOMIC_ACQUIRE);
    }
    DUInt32 flags = getEvents ? IORING_ENTER_GETEVENTS : 0u;
    if (toSubmit == 0u && !getEvents) return 0;

    long rc = ::syscall(__NR_io_uring_enter, r->ringFd, toSubmit, minComplete, flags, nullptr, (size_t)0);
    if (rc < 0)
    {
        if (errno == EINTR) return -2;
        return -1;
    }
    return (DInt32)rc;
}

static struct io_uring_sqe* _GetSqe(Ring* r)
{
    DUInt32 head = __atomic_load_n(r->sqHead, __ATOMIC_ACQUIRE);
    if ((r->sqTailLocal - head) >= r->sqEntries)
    {
        if (_Submit(r, 0u, false) < 0) return nullptr;
        head = __atomic_load_n(r->sqHead, __ATOMIC_ACQUIRE);
        if ((r->sqTailLocal - head) >= r->sqEntries) return nullptr;
    }
    DUInt32 idx = r->sqTailLocal & r->sqMask;
    struct io_uring_sqe* sqe = &r->sqes[idx];
    DStdLib::memset(sqe, 0, sizeof(*sqe));
    r->sqArray[idx] = idx;
    r->sqTailLocal++;
    return sqe;
}

static DBool _QueuePollAdd(Ring* r, DInt32 slotIdx)
{
    Slot& s = r->slots[slotIdx];
    struct io_uring_sqe* sqe = _GetSqe(r);
    if (sqe == nullptr) return false;
    sqe->opcode = IORING_OP_POLL_ADD;
    sqe->fd = s.fd;
    sqe->poll_events = _ToPollMask(s.events);
#if defined(IORING_POLL_ADD_MULTI)
    // wake eventfd (s.ud == nullptr) 每次唤醒均被 IOWakeDrain 彻底排空, 启用 multishot 免每轮重挂 SQE
    if (s.ud == nullptr && r->multishotWake) sqe->len = IORING_POLL_ADD_MULTI;
#endif
    sqe->user_data = _MakePollUserData(slotIdx, s.gen);
    s.armed = true;
    return true;
}

static DVoid _QueuePollRemove(Ring* r, DInt32 slotIdx, DUInt32 oldGen)
{
    struct io_uring_sqe* sqe = _GetSqe(r);
    if (sqe == nullptr) return;
    sqe->opcode = IORING_OP_POLL_REMOVE;
    sqe->fd = -1;
    sqe->addr = _MakePollUserData(slotIdx, oldGen);
    sqe->user_data = (kTagCancel << kTagShift) | (DUInt64)(DUInt32)slotIdx;
}

static DVoid Destroy(Ring* r)
{
    if (r == nullptr) return;
    if (r->sqes != nullptr && r->sqes != MAP_FAILED) ::munmap(r->sqes, r->sqesSize);
    if (!r->singleMmap && r->cqRingPtr != nullptr && r->cqRingPtr != MAP_FAILED) ::munmap(r->cqRingPtr, r->cqRingSize);
    if (r->sqRingPtr != nullptr && r->sqRingPtr != MAP_FAILED) ::munmap(r->sqRingPtr, r->sqRingSize);
    if (r->ringFd >= 0) ::close(r->ringFd);
    if (r->slots != nullptr) DFREE(r->slots);
    DFREE(r);
}

static Ring* Create()
{
    struct io_uring_params params;
    DStdLib::memset(&params, 0, sizeof(params));
    int fd = (int)::syscall(__NR_io_uring_setup, 256u, &params);
    if (fd < 0) return nullptr;
    (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);

    Ring* r = (Ring*)DALLOC(sizeof(Ring));
    if (r == nullptr)
    {
        ::close(fd);
        return nullptr;
    }
    DStdLib::memset(r, 0, sizeof(*r));
    r->ringFd = fd;
    r->sqRingPtr = (DByte*)MAP_FAILED;
    r->cqRingPtr = (DByte*)MAP_FAILED;
    r->sqes = (struct io_uring_sqe*)MAP_FAILED;

    DSizeT sringSz = (DSizeT)params.sq_off.array + (DSizeT)params.sq_entries * sizeof(DUInt32);
    DSizeT cringSz = (DSizeT)params.cq_off.cqes + (DSizeT)params.cq_entries * sizeof(struct io_uring_cqe);
    if (params.features & IORING_FEAT_SINGLE_MMAP)
    {
        if (cringSz > sringSz) sringSz = cringSz;
        cringSz = sringSz;
        r->singleMmap = true;
    }
    r->sqRingSize = sringSz;
    r->cqRingSize = cringSz;
    r->sqRingPtr = (DByte*)::mmap(nullptr, sringSz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd,
                                  (off_t)IORING_OFF_SQ_RING);
    if (r->sqRingPtr == MAP_FAILED)
    {
        Destroy(r);
        return nullptr;
    }
    if (r->singleMmap)
    {
        r->cqRingPtr = r->sqRingPtr;
    }
    else
    {
        r->cqRingPtr = (DByte*)::mmap(nullptr, cringSz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd,
                                      (off_t)IORING_OFF_CQ_RING);
        if (r->cqRingPtr == MAP_FAILED)
        {
            Destroy(r);
            return nullptr;
        }
    }

    r->sqesSize = (DSizeT)params.sq_entries * sizeof(struct io_uring_sqe);
    r->sqes = (struct io_uring_sqe*)::mmap(nullptr, r->sqesSize, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd,
                                           (off_t)IORING_OFF_SQES);
    if (r->sqes == MAP_FAILED)
    {
        Destroy(r);
        return nullptr;
    }

    r->sqHead = (DUInt32*)(r->sqRingPtr + params.sq_off.head);
    r->sqTail = (DUInt32*)(r->sqRingPtr + params.sq_off.tail);
    r->sqMask = *(DUInt32*)(r->sqRingPtr + params.sq_off.ring_mask);
    r->sqEntries = *(DUInt32*)(r->sqRingPtr + params.sq_off.ring_entries);
    r->sqArray = (DUInt32*)(r->sqRingPtr + params.sq_off.array);
    r->sqTailLocal = *r->sqTail;

    r->cqHead = (DUInt32*)(r->cqRingPtr + params.cq_off.head);
    r->cqTail = (DUInt32*)(r->cqRingPtr + params.cq_off.tail);
    r->cqMask = *(DUInt32*)(r->cqRingPtr + params.cq_off.ring_mask);
    r->cqes = (struct io_uring_cqe*)(r->cqRingPtr + params.cq_off.cqes);

    r->slotCap = 64;
    r->slots = (Slot*)DALLOC(sizeof(Slot) * (DSizeT)r->slotCap);
    if (r->slots == nullptr)
    {
        Destroy(r);
        return nullptr;
    }
    DStdLib::memset(r->slots, 0, sizeof(Slot) * (DSizeT)r->slotCap);
    for (DInt32 i = 0; i < r->slotCap; ++i)
        r->slots[i].fd = -1;
#if defined(IORING_POLL_ADD_MULTI)
    r->multishotWake = true;
#else
    r->multishotWake = false;
#endif
    return r;
}

static DInt32 _FindSlotByFd(const Ring* r, DInt32 fd)
{
    for (DInt32 i = 0; i < r->slotCap; ++i)
    {
        if (r->slots[i].active && r->slots[i].fd == fd) return i;
    }
    return -1;
}

static DBool Add(Ring* r, DInt32 fd, DUInt32 events, DVoid* ud)
{
    if (::fcntl(fd, F_GETFD) < 0) return false;
    if (_FindSlotByFd(r, fd) >= 0) return false;

    DInt32 freeIdx = -1;
    for (DInt32 i = 0; i < r->slotCap; ++i)
    {
        if (!r->slots[i].active)
        {
            freeIdx = i;
            break;
        }
    }
    if (freeIdx < 0)
    {
        if (r->slotCap >= 65536) return false;
        DInt32 newCap = r->slotCap * 2;
        if (newCap > 65536) newCap = 65536;
        Slot* ns = (Slot*)DALLOC(sizeof(Slot) * (DSizeT)newCap);
        if (ns == nullptr) return false;
        DStdLib::memcpy(ns, r->slots, sizeof(Slot) * (DSizeT)r->slotCap);
        DStdLib::memset(ns + r->slotCap, 0, sizeof(Slot) * (DSizeT)(newCap - r->slotCap));
        for (DInt32 i = r->slotCap; i < newCap; ++i)
            ns[i].fd = -1;
        DFREE(r->slots);
        r->slots = ns;
        freeIdx = r->slotCap;
        r->slotCap = newCap;
    }

    Slot& s = r->slots[freeIdx];
    s.gen = (s.gen + 1u) & 0x3FFFFFFFu;
    if (s.gen == 0u) s.gen = 1u;
    s.fd = fd;
    s.events = events;
    s.ud = ud;
    s.active = true;
    s.armed = false;
    if (events != 0u && !_QueuePollAdd(r, freeIdx))
    {
        s.active = false;
        s.fd = -1;
        return false;
    }
    return true;
}

static DBool Mod(Ring* r, DInt32 fd, DUInt32 events, DVoid* ud)
{
    DInt32 idx = _FindSlotByFd(r, fd);
    if (idx < 0) return false;
    Slot& s = r->slots[idx];
    if (s.armed)
    {
        _QueuePollRemove(r, idx, s.gen);
        s.armed = false;
    }
    s.gen = (s.gen + 1u) & 0x3FFFFFFFu;
    if (s.gen == 0u) s.gen = 1u;
    s.events = events;
    s.ud = ud;
    if (events != 0u && !_QueuePollAdd(r, idx)) return false;
    return true;
}

static DBool Del(Ring* r, DInt32 fd)
{
    DInt32 idx = _FindSlotByFd(r, fd);
    if (idx < 0) return false;
    Slot& s = r->slots[idx];
    if (s.armed)
    {
        _QueuePollRemove(r, idx, s.gen);
        s.armed = false;
    }
    s.gen = (s.gen + 1u) & 0x3FFFFFFFu;
    if (s.gen == 0u) s.gen = 1u;
    s.active = false;
    s.fd = -1;
    s.events = 0u;
    s.ud = nullptr;
    return true;
}

static DInt32 _HarvestCqes(Ring* r, DBaseAPI::DIOPollEvent* out, DInt32 maxOut, DUInt64 watchTimeoutGen,
                           DBool* outTimedOut)
{
    DUInt32 head = *r->cqHead;
    DUInt32 tail = __atomic_load_n(r->cqTail, __ATOMIC_ACQUIRE);
    DInt32 n = 0;

    while (head != tail && n < maxOut)
    {
        const struct io_uring_cqe& cqe = r->cqes[head & r->cqMask];
        DUInt64 udata = cqe.user_data;
        DInt32 res = cqe.res;
        DUInt32 cqeFlags = cqe.flags;
        head++;

        DUInt64 tag = udata >> kTagShift;
        if (tag == kTagTimeout)
        {
            DUInt64 tgen = udata & ((1ULL << kTagShift) - 1ULL);
            if (watchTimeoutGen != 0ULL && tgen == watchTimeoutGen && outTimedOut != nullptr) *outTimedOut = true;
            continue;
        }
        if (tag != kTagPoll) continue;

        DInt32 slotIdx = (DInt32)(udata & 0xFFFFFFFFULL);
        DUInt32 gen = (DUInt32)((udata >> 32) & 0x3FFFFFFFu);
        if (slotIdx < 0 || slotIdx >= r->slotCap) continue;
        Slot& s = r->slots[slotIdx];
        if (!s.active || s.gen != gen) continue;

#if defined(IORING_CQE_F_MORE)
        if (s.ud == nullptr && res == -EINVAL && r->multishotWake)
        {
            r->multishotWake = false;
            s.armed = false;
            (void)_QueuePollAdd(r, slotIdx);
            continue;
        }
        s.armed = ((cqeFlags & IORING_CQE_F_MORE) != 0u);
#else
        (void)cqeFlags;
        s.armed = false;
#endif
        if (res < 0) continue;  // ECANCELED 等正常取消回执忽略

        DUInt32 ev = 0u;
        if (res & POLLIN) ev |= DBaseAPI::D_IO_READ;
        if (res & POLLOUT) ev |= DBaseAPI::D_IO_WRITE;
        if (res & POLLPRI) ev |= DBaseAPI::D_IO_OOB;
        if (res & (POLLERR | POLLNVAL)) ev |= DBaseAPI::D_IO_ERROR;
        if (res & POLLHUP) ev |= DBaseAPI::D_IO_HANGUP;
        if (ev != 0u)
        {
            out[n].fd = -1;
            out[n].events = ev;
            out[n].ud = s.ud;
            n++;
        }
    }
    __atomic_store_n(r->cqHead, head, __ATOMIC_RELEASE);
    return n;
}

static DInt32 Wait(Ring* r, DBaseAPI::DIOPollEvent* out, DInt32 maxOut, DInt32 timeoutMs)
{
    // 重挂所有上一轮已触发但仍活跃的 fd (精确对齐 epoll 水平触发语义)
    for (DInt32 i = 0; i < r->slotCap; ++i)
    {
        if (r->slots[i].active && r->slots[i].events != 0u && !r->slots[i].armed)
        {
            (void)_QueuePollAdd(r, i);
        }
    }

    // 先提交挂起 SQE 并收割已就绪 CQE; 若已有业务事件直接返回, 零无谓阻塞
    if (r->sqTailLocal != __atomic_load_n(r->sqHead, __ATOMIC_ACQUIRE))
    {
        DInt32 sr = _Submit(r, 0u, false);
        if (sr < 0 && sr != -2) return -1;
    }
    DInt32 n = _HarvestCqes(r, out, maxOut, 0ULL, nullptr);
    if (n > 0 || timeoutMs == 0) return n;

    // 需要阻塞等待: timeoutMs > 0 挂接内核 IORING_OP_TIMEOUT (off=0, 仅超时到期时触发)
    DUInt64 activeTimeoutGen = 0ULL;
    DBool timedOut = false;
    if (timeoutMs > 0)
    {
        r->timeoutGen = (r->timeoutGen + 1ULL) & ((1ULL << kTagShift) - 1ULL);
        if (r->timeoutGen == 0ULL) r->timeoutGen = 1ULL;
        activeTimeoutGen = r->timeoutGen;
        r->timeoutTs.tv_sec = (DInt64)(timeoutMs / 1000);
        r->timeoutTs.tv_nsec = (DInt64)(timeoutMs % 1000) * 1000000LL;
        struct io_uring_sqe* sqe = _GetSqe(r);
        if (sqe == nullptr) return -1;
        sqe->opcode = IORING_OP_TIMEOUT;
        sqe->fd = -1;
        sqe->addr = (DUInt64)(DSizeT)&r->timeoutTs;
        sqe->len = 1u;
        sqe->off = 0ULL;
        sqe->user_data = (kTagTimeout << kTagShift) | activeTimeoutGen;
    }

    for (;;)
    {
        DInt32 sr = _Submit(r, 1u, true);
        n = _HarvestCqes(r, out, maxOut, activeTimeoutGen, &timedOut);
        if (n > 0 || timedOut) break;
        if (sr == -2) continue;  // EINTR: 继续等 (同 epoll_wait)
        if (sr < 0)
        {
            n = -1;
            break;
        }
    }

    // 若业务事件先于超时唤醒, 及时撤销内核定时器避免陈旧超时 CQE 堆积
    if (activeTimeoutGen != 0ULL && !timedOut)
    {
        struct io_uring_sqe* sqe = _GetSqe(r);
        if (sqe != nullptr)
        {
            sqe->opcode = IORING_OP_TIMEOUT_REMOVE;
            sqe->fd = -1;
            sqe->addr = (kTagTimeout << kTagShift) | activeTimeoutGen;
            sqe->user_data = (kTagTimeoutRemove << kTagShift) | activeTimeoutGen;
            (void)_Submit(r, 0u, false);
        }
    }
    return n;
}

}  // namespace _DAPI_IoUring
#endif

#if defined(D_HAVE_LINUX_IO_URING_FILE)
namespace _DAPI_FileRing
{

#ifndef IORING_SQ_CQ_OVERFLOW
#define IORING_SQ_CQ_OVERFLOW (1U << 1)
#endif

struct Ring
{
    DInt32 ringFd;
    DInt32 efd;
    DVoid* sqRingPtr;
    DSizeT sqRingSz;
    DVoid* cqRingPtr;
    DSizeT cqRingSz;
    DBool singleMmap;
    struct io_uring_sqe* sqes;
    DSizeT sqesSz;

    DUInt32* sqHead;
    DUInt32* sqTail;
    DUInt32* sqMask;
    DUInt32* sqEntries;
    DUInt32* sqFlags;
    DUInt32* sqArray;

    DUInt32* cqHead;
    DUInt32* cqTail;
    DUInt32* cqMask;
    struct io_uring_cqe* cqes;

    DUInt32 sqRingMask;
    DUInt32 sqRingEntries;
    DUInt32 cqRingMask;
    DUInt32 cqRingEntries;
    DUInt32 inFlight;
    DUInt32 supportedOps;
};

enum
{
    FR_OP_STATX = 1u << 0,
    FR_OP_OPENAT = 1u << 1,
    FR_OP_CLOSE = 1u << 2,
    FR_OP_UNLINKAT = 1u << 3,
    FR_OP_MKDIRAT = 1u << 4,
    FR_OP_RENAMEAT = 1u << 5,
    FR_OP_FALLOCATE = 1u << 6,
    FR_OP_READ = 1u << 7,
    FR_OP_WRITE = 1u << 8,
    FR_OP_FSYNC = 1u << 9,
};

static DVoid _Unmap(Ring* r)
{
    if (!r) return;
    if (r->sqes != nullptr && r->sqes != MAP_FAILED)
    {
        ::munmap(r->sqes, r->sqesSz);
        r->sqes = nullptr;
    }
    if (r->cqRingPtr != nullptr && r->cqRingPtr != MAP_FAILED && !r->singleMmap)
    {
        ::munmap(r->cqRingPtr, r->cqRingSz);
        r->cqRingPtr = nullptr;
    }
    if (r->sqRingPtr != nullptr && r->sqRingPtr != MAP_FAILED)
    {
        ::munmap(r->sqRingPtr, r->sqRingSz);
        r->sqRingPtr = nullptr;
        r->cqRingPtr = nullptr;
    }
    if (r->efd >= 0)
    {
        ::close(r->efd);
        r->efd = -1;
    }
    if (r->ringFd >= 0)
    {
        ::close(r->ringFd);
        r->ringFd = -1;
    }
}

static Ring* Create()
{
    const char* env = ::getenv("DREAM_IO_URING_FILE");
    if (env != nullptr && (DStdLib::strcmp(env, "0") == 0 || DStdLib::strcmp(env, "off") == 0)) return nullptr;

    struct io_uring_params params;
    DStdLib::memset(&params, 0, sizeof(params));
    DInt32 fd = (DInt32)::syscall(__NR_io_uring_setup, 128u, &params);
    if (fd < 0) return nullptr;
    (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);

    Ring* r = (Ring*)DALLOC(sizeof(Ring));
    if (!r)
    {
        ::close(fd);
        return nullptr;
    }
    DStdLib::memset(r, 0, sizeof(*r));
    r->ringFd = fd;
    r->efd = -1;

    DSizeT sqSz = (DSizeT)params.sq_off.array + (DSizeT)params.sq_entries * sizeof(DUInt32);
    DSizeT cqSz = (DSizeT)params.cq_off.cqes + (DSizeT)params.cq_entries * sizeof(struct io_uring_cqe);
    if (params.features & IORING_FEAT_SINGLE_MMAP)
    {
        if (cqSz > sqSz) sqSz = cqSz;
        cqSz = sqSz;
        r->singleMmap = true;
    }
    r->sqRingSz = sqSz;
    r->cqRingSz = cqSz;

    r->sqRingPtr = ::mmap(nullptr, sqSz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQ_RING);
    if (r->sqRingPtr == MAP_FAILED)
    {
        r->sqRingPtr = nullptr;
        _Unmap(r);
        DFREE(r);
        return nullptr;
    }
    if (r->singleMmap)
    {
        r->cqRingPtr = r->sqRingPtr;
    }
    else
    {
        r->cqRingPtr = ::mmap(nullptr, cqSz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_CQ_RING);
        if (r->cqRingPtr == MAP_FAILED)
        {
            r->cqRingPtr = nullptr;
            _Unmap(r);
            DFREE(r);
            return nullptr;
        }
    }

    r->sqesSz = (DSizeT)params.sq_entries * sizeof(struct io_uring_sqe);
    r->sqes = (struct io_uring_sqe*)::mmap(nullptr, r->sqesSz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd,
                                           IORING_OFF_SQES);
    if (r->sqes == MAP_FAILED)
    {
        r->sqes = nullptr;
        _Unmap(r);
        DFREE(r);
        return nullptr;
    }

    DByte* sqBase = (DByte*)r->sqRingPtr;
    DByte* cqBase = (DByte*)r->cqRingPtr;
    r->sqHead = (DUInt32*)(sqBase + params.sq_off.head);
    r->sqTail = (DUInt32*)(sqBase + params.sq_off.tail);
    r->sqMask = (DUInt32*)(sqBase + params.sq_off.ring_mask);
    r->sqEntries = (DUInt32*)(sqBase + params.sq_off.ring_entries);
    r->sqFlags = (DUInt32*)(sqBase + params.sq_off.flags);
    r->sqArray = (DUInt32*)(sqBase + params.sq_off.array);

    r->cqHead = (DUInt32*)(cqBase + params.cq_off.head);
    r->cqTail = (DUInt32*)(cqBase + params.cq_off.tail);
    r->cqMask = (DUInt32*)(cqBase + params.cq_off.ring_mask);
    r->cqes = (struct io_uring_cqe*)(cqBase + params.cq_off.cqes);

    r->sqRingMask = *r->sqMask;
    r->sqRingEntries = *r->sqEntries;
    r->cqRingMask = *r->cqMask;
    r->cqRingEntries = *(DUInt32*)(cqBase + params.cq_off.ring_entries);
    if (r->sqRingEntries == 0u || r->cqRingEntries == 0u)
    {
        _Unmap(r);
        DFREE(r);
        return nullptr;
    }

    r->efd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (r->efd < 0)
    {
        _Unmap(r);
        DFREE(r);
        return nullptr;
    }
    int regFd = r->efd;
    if (::syscall(__NR_io_uring_register, r->ringFd, IORING_REGISTER_EVENTFD, &regFd, 1u) < 0)
    {
        _Unmap(r);
        DFREE(r);
        return nullptr;
    }

    // 探测当前内核实际支持的 io_uring 文件系统操作码 (兼容 Linux 5.6..6.18+; 必须探测成功且支持 READ/WRITE, 否则回退线程池)
    {
        const DUInt32 kProbeOps = 64u;
        DSizeT probeSz = sizeof(struct io_uring_probe) + kProbeOps * sizeof(struct io_uring_probe_op);
        struct io_uring_probe* pr = (struct io_uring_probe*)DALLOC(probeSz);
        if (pr == nullptr)
        {
            _Unmap(r);
            DFREE(r);
            return nullptr;
        }
        DStdLib::memset(pr, 0, probeSz);
        long probeRc = ::syscall(__NR_io_uring_register, r->ringFd, IORING_REGISTER_PROBE, pr, kProbeOps);
        if (probeRc == 0)
        {
            auto hasOp = [&](DUInt32 op) -> DBool
            {
                return (op < kProbeOps && op <= (DUInt32)pr->last_op &&
                        (pr->ops[op].flags & IO_URING_OP_SUPPORTED) != 0u);
            };
            if (hasOp(IORING_OP_READ)) r->supportedOps |= FR_OP_READ;
            if (hasOp(IORING_OP_WRITE)) r->supportedOps |= FR_OP_WRITE;
            if (hasOp(IORING_OP_FSYNC)) r->supportedOps |= FR_OP_FSYNC;
            if (hasOp(IORING_OP_STATX)) r->supportedOps |= FR_OP_STATX;
            if (hasOp(IORING_OP_OPENAT)) r->supportedOps |= FR_OP_OPENAT;
            if (hasOp(IORING_OP_CLOSE)) r->supportedOps |= FR_OP_CLOSE;
            if (hasOp(IORING_OP_UNLINKAT)) r->supportedOps |= FR_OP_UNLINKAT;
            if (hasOp(IORING_OP_MKDIRAT)) r->supportedOps |= FR_OP_MKDIRAT;
            if (hasOp(IORING_OP_RENAMEAT)) r->supportedOps |= FR_OP_RENAMEAT;
            if (hasOp(IORING_OP_FALLOCATE)) r->supportedOps |= FR_OP_FALLOCATE;
        }
        DFREE(pr);
        if (probeRc != 0 || (r->supportedOps & (FR_OP_READ | FR_OP_WRITE)) != (FR_OP_READ | FR_OP_WRITE))
        {
            _Unmap(r);
            DFREE(r);
            return nullptr;
        }
    }
    return r;
}

static DBool _SubmitOne(Ring* r, DByte opcode, DInt32 fd, DUInt64 addr, DUInt32 len, DUInt64 off, DVoid* ud)
{
    if (!r || fd < 0) return false;
    if (r->inFlight >= r->cqRingEntries) return false;
    DUInt32 head = __atomic_load_n(r->sqHead, __ATOMIC_ACQUIRE);
    DUInt32 tail = *r->sqTail;
    if (tail - head >= r->sqRingEntries) return false;

    DUInt32 idx = tail & r->sqRingMask;
    struct io_uring_sqe* sqe = &r->sqes[idx];
    DStdLib::memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = opcode;
    sqe->fd = fd;
    sqe->off = off;
    sqe->addr = addr;
    sqe->len = len;
    sqe->user_data = (DUInt64)(DSizeT)ud;

    r->sqArray[idx] = idx;
    __atomic_store_n(r->sqTail, tail + 1u, __ATOMIC_RELEASE);

    for (;;)
    {
        DUInt32 curHead = __atomic_load_n(r->sqHead, __ATOMIC_ACQUIRE);
        DUInt32 toSubmit = (tail + 1u) - curHead;
        if (toSubmit == 0u) break;
        long ret = ::syscall(__NR_io_uring_enter, r->ringFd, toSubmit, 0u, 0u, nullptr, 0u);
        if (ret >= 0) break;
        if (errno == EINTR) continue;
        // 罕见 EBUSY / EAGAIN: SQE 已在内核可见尾中, 仍计入 inFlight 并让下轮收割
        if (errno == EBUSY || errno == EAGAIN) break;
        curHead = __atomic_load_n(r->sqHead, __ATOMIC_ACQUIRE);
        if (curHead == tail + 1u) break;  // 内核已消费本次 SQE, 交给 CQE 收割
        __atomic_store_n(r->sqTail, tail, __ATOMIC_RELEASE);
        return false;
    }
    r->inFlight++;
    return true;
}

struct StatOp
{
    struct statx stx;
    struct DFileStat* out;
    DVoid* userUd;
};

static DBool _SubmitStat(Ring* r, const char* path, struct DFileStat* out, DVoid* ud)
{
    if (!r || (r->supportedOps & FR_OP_STATX) == 0u || !path || !path[0] || !out) return false;
    if (r->inFlight >= r->cqRingEntries) return false;
    DUInt32 head = __atomic_load_n(r->sqHead, __ATOMIC_ACQUIRE);
    DUInt32 tail = *r->sqTail;
    if (tail - head >= r->sqRingEntries) return false;

    StatOp* op = (StatOp*)DALLOC(sizeof(StatOp));
    if (!op) return false;
    DStdLib::memset(op, 0, sizeof(*op));
    op->out = out;
    op->userUd = ud;

    DUInt32 idx = tail & r->sqRingMask;
    struct io_uring_sqe* sqe = &r->sqes[idx];
    DStdLib::memset(sqe, 0, sizeof(*sqe));
    sqe->opcode = IORING_OP_STATX;
    sqe->fd = AT_FDCWD;
    sqe->addr = (DUInt64)(DSizeT)path;
    sqe->statx_flags = 0u;
    sqe->len = STATX_BASIC_STATS;
    sqe->off = (DUInt64)(DSizeT)&op->stx;
    sqe->user_data = ((DUInt64)(DSizeT)op) | 1ULL;  // bit 0 标记 StatOp*

    r->sqArray[idx] = idx;
    __atomic_store_n(r->sqTail, tail + 1u, __ATOMIC_RELEASE);

    for (;;)
    {
        DUInt32 curHead = __atomic_load_n(r->sqHead, __ATOMIC_ACQUIRE);
        DUInt32 toSubmit = (tail + 1u) - curHead;
        if (toSubmit == 0u) break;
        long ret = ::syscall(__NR_io_uring_enter, r->ringFd, toSubmit, 0u, 0u, nullptr, 0u);
        if (ret >= 0) break;
        if (errno == EINTR) continue;
        if (errno == EBUSY || errno == EAGAIN) break;
        curHead = __atomic_load_n(r->sqHead, __ATOMIC_ACQUIRE);
        if (curHead == tail + 1u) break;  // 内核已消费本次 SQE, 严禁提前释放 op
        __atomic_store_n(r->sqTail, tail, __ATOMIC_RELEASE);
        DFREE(op);
        return false;
    }
    r->inFlight++;
    return true;
}

static DBool _SubmitFsSqe(Ring* r, const struct io_uring_sqe& proto)
{
    if (!r) return false;
    if (r->inFlight >= r->cqRingEntries) return false;
    DUInt32 head = __atomic_load_n(r->sqHead, __ATOMIC_ACQUIRE);
    DUInt32 tail = *r->sqTail;
    if (tail - head >= r->sqRingEntries) return false;

    DUInt32 idx = tail & r->sqRingMask;
    r->sqes[idx] = proto;
    r->sqArray[idx] = idx;
    __atomic_store_n(r->sqTail, tail + 1u, __ATOMIC_RELEASE);

    for (;;)
    {
        DUInt32 curHead = __atomic_load_n(r->sqHead, __ATOMIC_ACQUIRE);
        DUInt32 toSubmit = (tail + 1u) - curHead;
        if (toSubmit == 0u) break;
        long ret = ::syscall(__NR_io_uring_enter, r->ringFd, toSubmit, 0u, 0u, nullptr, 0u);
        if (ret >= 0) break;
        if (errno == EINTR) continue;
        if (errno == EBUSY || errno == EAGAIN) break;
        curHead = __atomic_load_n(r->sqHead, __ATOMIC_ACQUIRE);
        if (curHead == tail + 1u) break;  // 内核已消费本次 SQE, 交给 CQE 收割
        __atomic_store_n(r->sqTail, tail, __ATOMIC_RELEASE);
        return false;
    }
    r->inFlight++;
    return true;
}

static DBool _SubmitOpenAt(Ring* r, const char* path, DUInt32 dflags, DVoid* ud)
{
    if (!r || (r->supportedOps & FR_OP_OPENAT) == 0u || !path || !path[0]) return false;
    int oflags = O_CLOEXEC;
    if (dflags & 0x01u) oflags |= O_RDONLY;
    if (dflags & 0x02u) oflags |= O_WRONLY;
    if (dflags & 0x04u) oflags |= O_RDWR;
    if (dflags & 0x10u) oflags |= O_CREAT;
    if (dflags & 0x20u) oflags |= O_TRUNC;
    if (dflags & 0x40u) oflags |= O_APPEND;
    if (dflags & 0x80u) oflags |= O_EXCL;

    struct io_uring_sqe sqe;
    DStdLib::memset(&sqe, 0, sizeof(sqe));
    sqe.opcode = IORING_OP_OPENAT;
    sqe.fd = AT_FDCWD;
    sqe.addr = (DUInt64)(DSizeT)path;
    sqe.len = 0644u;
    sqe.open_flags = (DUInt32)oflags;
    sqe.user_data = (DUInt64)(DSizeT)ud;
    return _SubmitFsSqe(r, sqe);
}

static DBool _SubmitClose(Ring* r, DInt32 fd, DVoid* ud)
{
    if (!r || (r->supportedOps & FR_OP_CLOSE) == 0u || fd < 0) return false;
    struct io_uring_sqe sqe;
    DStdLib::memset(&sqe, 0, sizeof(sqe));
    sqe.opcode = IORING_OP_CLOSE;
    sqe.fd = fd;
    sqe.user_data = (DUInt64)(DSizeT)ud;
    return _SubmitFsSqe(r, sqe);
}

static DBool _SubmitUnlinkAt(Ring* r, const char* path, DBool isDir, DVoid* ud)
{
    if (!r || (r->supportedOps & FR_OP_UNLINKAT) == 0u || !path || !path[0]) return false;
    struct io_uring_sqe sqe;
    DStdLib::memset(&sqe, 0, sizeof(sqe));
    sqe.opcode = IORING_OP_UNLINKAT;
    sqe.fd = AT_FDCWD;
    sqe.addr = (DUInt64)(DSizeT)path;
    sqe.unlink_flags = isDir ? (DUInt32)AT_REMOVEDIR : 0u;
    sqe.user_data = (DUInt64)(DSizeT)ud;
    return _SubmitFsSqe(r, sqe);
}

static DBool _SubmitMkdirAt(Ring* r, const char* path, DVoid* ud)
{
    if (!r || (r->supportedOps & FR_OP_MKDIRAT) == 0u || !path || !path[0]) return false;
    struct io_uring_sqe sqe;
    DStdLib::memset(&sqe, 0, sizeof(sqe));
    sqe.opcode = IORING_OP_MKDIRAT;
    sqe.fd = AT_FDCWD;
    sqe.addr = (DUInt64)(DSizeT)path;
    sqe.len = 0755u;
    sqe.user_data = (DUInt64)(DSizeT)ud;
    return _SubmitFsSqe(r, sqe);
}

static DBool _SubmitRenameAt(Ring* r, const char* oldPath, const char* newPath, DVoid* ud)
{
    if (!r || (r->supportedOps & FR_OP_RENAMEAT) == 0u || !oldPath || !oldPath[0] || !newPath || !newPath[0])
        return false;
    struct io_uring_sqe sqe;
    DStdLib::memset(&sqe, 0, sizeof(sqe));
    sqe.opcode = IORING_OP_RENAMEAT;
    sqe.fd = AT_FDCWD;
    sqe.addr = (DUInt64)(DSizeT)oldPath;
    sqe.len = (DUInt32)AT_FDCWD;
    sqe.addr2 = (DUInt64)(DSizeT)newPath;
    sqe.rename_flags = 0u;
    sqe.user_data = (DUInt64)(DSizeT)ud;
    return _SubmitFsSqe(r, sqe);
}

static DBool _SubmitFallocate(Ring* r, DInt32 fd, DInt64 offset, DInt64 len, DVoid* ud)
{
    if (!r || (r->supportedOps & FR_OP_FALLOCATE) == 0u || fd < 0 || offset < 0 || len <= 0) return false;
    struct io_uring_sqe sqe;
    DStdLib::memset(&sqe, 0, sizeof(sqe));
    sqe.opcode = IORING_OP_FALLOCATE;
    sqe.fd = fd;
    sqe.len = 0u;  // mode = 0 (default allocate & extend size)
    sqe.off = (DUInt64)offset;
    sqe.addr = (DUInt64)len;
    sqe.user_data = (DUInt64)(DSizeT)ud;
    return _SubmitFsSqe(r, sqe);
}

static DInt32 _Harvest(Ring* r, DBaseAPI::DFileRingEvent* out, DInt32 maxOut, DBool drainEventFd)
{
    if (!r || !out || maxOut <= 0) return 0;
    if (drainEventFd && r->efd >= 0)
    {
        DUInt64 val = 0;
        while (::read(r->efd, &val, sizeof(val)) == (ssize_t)sizeof(val))
        {
        }
    }

    if (r->sqFlags != nullptr && (__atomic_load_n(r->sqFlags, __ATOMIC_ACQUIRE) & IORING_SQ_CQ_OVERFLOW) != 0u)
    {
        (void)::syscall(__NR_io_uring_enter, r->ringFd, 0u, 0u, IORING_ENTER_GETEVENTS, nullptr, 0u);
    }

    DUInt32 head = *r->cqHead;
    DUInt32 tail = __atomic_load_n(r->cqTail, __ATOMIC_ACQUIRE);
    DInt32 n = 0;
    while (head != tail && n < maxOut)
    {
        struct io_uring_cqe* cqe = &r->cqes[head & r->cqRingMask];
        head++;
        DInt32 cqeRes = (DInt32)cqe->res;
        if ((cqe->user_data & 1ULL) != 0ULL)
        {
            StatOp* op = (StatOp*)(DSizeT)(cqe->user_data & ~1ULL);
            if (op != nullptr)
            {
                if (op->out != nullptr)
                {
                    op->out->isDir = false;
                    op->out->isReg = false;
                    op->out->isLink = false;
                    op->out->isHidden = false;
                    op->out->size = 0;
                    op->out->ctimeSec = 0;
                    op->out->atimeSec = 0;
                    op->out->mtimeSec = 0;
                    if (cqeRes == 0)
                    {
                        op->out->isDir = S_ISDIR(op->stx.stx_mode);
                        op->out->isReg = S_ISREG(op->stx.stx_mode);
                        op->out->size = (DUInt64)op->stx.stx_size;
                        op->out->ctimeSec = (DUInt64)op->stx.stx_ctime.tv_sec;
                        op->out->atimeSec = (DUInt64)op->stx.stx_atime.tv_sec;
                        op->out->mtimeSec = (DUInt64)op->stx.stx_mtime.tv_sec;
                    }
                }
                out[n].ud = op->userUd;
                out[n].res = (cqeRes < 0) ? DIOErrFromPosix(-cqeRes) : 0;
                DFREE(op);
            }
            else
            {
                out[n].ud = nullptr;
                out[n].res = D_IOERR_UNKNOWN;
            }
        }
        else
        {
            out[n].ud = (DVoid*)(DSizeT)cqe->user_data;
            out[n].res = (cqeRes < 0) ? DIOErrFromPosix(-cqeRes) : cqeRes;
        }
        if (r->inFlight > 0u) r->inFlight--;
        n++;
    }
    __atomic_store_n(r->cqHead, head, __ATOMIC_RELEASE);

    if (r->sqFlags != nullptr && (__atomic_load_n(r->sqFlags, __ATOMIC_ACQUIRE) & IORING_SQ_CQ_OVERFLOW) != 0u)
    {
        (void)::syscall(__NR_io_uring_enter, r->ringFd, 0u, 0u, IORING_ENTER_GETEVENTS, nullptr, 0u);
    }

    // 若一次收割达上限且 CQ 中仍有未处理事件 (或存在溢出待冲刷), 主动重触发 eventfd 确保下一轮事件循环继续收割不丢唤醒
    if (drainEventFd && r->efd >= 0 &&
        (head != __atomic_load_n(r->cqTail, __ATOMIC_ACQUIRE) ||
         (r->sqFlags != nullptr && (__atomic_load_n(r->sqFlags, __ATOMIC_ACQUIRE) & IORING_SQ_CQ_OVERFLOW) != 0u)))
    {
        DUInt64 one = 1ULL;
        ssize_t wr = ::write(r->efd, &one, sizeof(one));
        (void)wr;
    }
    return n;
}

static DInt32 WaitReap(Ring* r, DBaseAPI::DFileRingEvent* out, DInt32 maxOut)
{
    if (!r || !out || maxOut <= 0) return 0;
    DInt32 n = _Harvest(r, out, maxOut, true);
    if (n > 0 || r->inFlight == 0u) return n;
    for (;;)
    {
        DUInt32 pending = __atomic_load_n(r->sqTail, __ATOMIC_ACQUIRE) - __atomic_load_n(r->sqHead, __ATOMIC_ACQUIRE);
        long ret = ::syscall(__NR_io_uring_enter, r->ringFd, pending, 1u, IORING_ENTER_GETEVENTS, nullptr, 0u);
        if (ret < 0 && errno == EINTR) continue;
        break;
    }
    return _Harvest(r, out, maxOut, true);
}

static DVoid Destroy(Ring* r)
{
    if (!r) return;
    // 兜底等待所有残留内核在途文件操作完成, 防止环销毁后内核继续碰调用方缓冲区
    while (r->inFlight > 0u)
    {
        DBaseAPI::DFileRingEvent tmp[16];
        DInt32 n = WaitReap(r, tmp, 16);
        if (n <= 0) break;
    }
    _Unmap(r);
    DFREE(r);
}

}  // namespace _DAPI_FileRing
#endif

struct DIOPoller
{
#if defined(BUILD_FOR_WINDOWS)
    // R3.1: Windows 上有两个后端。afd 非 NULL = 走 IOCP + \Device\Afd (规模无关,
    // 见 DAPI_IOCP.h); NULL = WSAPoll 堆缓冲回退后端 (支持最多 65536 fd, 零大栈帧).
    DVoid* afd;
    _DAPI_Poll::WinFdEntry* fds;  // 链表; Wait 时遍历填充堆上 WSAPOLLFD 数组
    DInt32 nfds;                  // 链表长度 (上限 65536)
    WSAPOLLFD* pollFds;
    _DAPI_Poll::WinFdEntry** pollEntries;
    DInt32 pollCap;
#elif defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
#if defined(D_HAVE_LINUX_IO_URING)
    _DAPI_IoUring::Ring* uring;  // 非 NULL 时走 Linux 原生 io_uring 后端 (DREAM_IO_BACKEND=io_uring)
#endif
    DInt32 epollFd;
#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    DInt32 kqueueFd;
#else
    DInt32 dummy;  // 无 backend (Android NDK 无 kqueue / epoll 罕见)
#endif
};

struct DIOWake
{
#if defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
    DInt32 efd;  // eventfd (read+write 同 fd)
#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    DInt32 readFd;
    DInt32 writeFd;  // pipe(2): read=[0], write=[1]
#elif defined(BUILD_FOR_WINDOWS)
    DInt32 readFd;
    DInt32 writeFd;  // UDP socketpair: w connects to r 的 port
#endif
};

DIOPoller* DBaseAPI::IOPollerCreate()
{
    DIOPoller* p = (DIOPoller*)DALLOC(sizeof(DIOPoller));
    if (!p) return nullptr;
    DStdLib::memset(p, 0, sizeof(*p));
#if defined(BUILD_FOR_WINDOWS)
    p->fds = nullptr;
    p->afd = nullptr;
    _DAPI_Poll::_EnsureWinSock();
    // R3.1: 试着起 IOCP + AFD 后端。起不来 (设备打不开 / 挂不上完成端口) 就悄悄
    // 回退 select —— 最坏情况是"没变快", 不会是"坏了"。
    // 环境变量 DREAM_IO_BACKEND 选后端。默认走 IOCP (起不来自动退 select)。
    //   不设     = 优先 IOCP; Create 失败或第一个 fd 就挂不上 -> 自动退回 select
    //   "select" = 强制老后端 (出问题时的逃生口, 无需改代码重编)
    //   "iocp"   = 强制新后端; 起不来直接让 Create 失败, 测试据此确认它真的在跑
    {
        wchar_t env[16];
        DWORD n = ::GetEnvironmentVariableW(L"DREAM_IO_BACKEND", env, (DWORD)(sizeof(env) / sizeof(env[0])));
        DBool forceSelect = (n > 0 && n < 16 && ::lstrcmpW(env, L"select") == 0);
        DBool forceIocp = (n > 0 && n < 16 && ::lstrcmpW(env, L"iocp") == 0);
        if (!forceSelect)
        {
            p->afd = _DAPI_Afd::Create();
            if (p->afd == nullptr && forceIocp)
            {
                DFREE(p);
                return nullptr;
            }
        }
    }
    return p;
#elif defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
    p->epollFd = -1;
#if defined(D_HAVE_LINUX_IO_URING)
    p->uring = nullptr;
    {
        const char* env = ::getenv("DREAM_IO_BACKEND");
        if (env != nullptr && (DStdLib::strcmp(env, "io_uring") == 0 || DStdLib::strcmp(env, "iouring") == 0))
        {
            p->uring = _DAPI_IoUring::Create();
            if (p->uring != nullptr) return p;
        }
    }
#endif
    p->epollFd = ::epoll_create1(EPOLL_CLOEXEC);
    if (p->epollFd < 0)
    {
        DFREE(p);
        return nullptr;
    }
    return p;
#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    p->kqueueFd = ::kqueue();
    if (p->kqueueFd < 0)
    {
        DFREE(p);
        return nullptr;
    }
    (void)::fcntl(p->kqueueFd, F_SETFD, FD_CLOEXEC);
    return p;
#else
    DFREE(p);
    return nullptr;
#endif
}

DVoid DBaseAPI::IOPollerDestroy(DIOPoller* p)
{
    if (!p) return;
#if defined(BUILD_FOR_WINDOWS)
    if (p->afd != nullptr)
    {
        _DAPI_Afd::Destroy(p->afd);
        p->afd = nullptr;
    }
    while (p->fds)
    {
        _DAPI_Poll::WinFdEntry* n = p->fds->next;
        DFREE(p->fds);
        p->fds = n;
    }
    if (p->pollFds != nullptr)
    {
        DFREE(p->pollFds);
        p->pollFds = nullptr;
        p->pollEntries = nullptr;
        p->pollCap = 0;
    }
#elif defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
#if defined(D_HAVE_LINUX_IO_URING)
    if (p->uring != nullptr)
    {
        _DAPI_IoUring::Destroy(p->uring);
        p->uring = nullptr;
    }
#endif
    if (p->epollFd >= 0) ::close(p->epollFd);
#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    if (p->kqueueFd >= 0) ::close(p->kqueueFd);
#endif
    DFREE(p);
}

#if defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
// 一次提交多条 kqueue 改动, 每条都要回执 (Base review 2026-09-25 D4): 不给事件缓冲时, 内核 (XNU / FreeBSD) 在第一条出错的
// 改动处就返回 -1, 后面的改动根本不执行 —— 只注册了 WRITE 的 fd 做 Del: 删 READ 报 ENOENT, 删 WRITE 那条就没跑, kqueue 里
// 留着指向已释放 FdEntry 的注册, 下一轮 _PollOnce 拿到就是 use-after-free (DEventLoop.h 推荐的 "先 DelFd 再 AddFd" 正是
// 这个序列); Mod(fd, 0) 同理删不掉 WRITE, loop 空转。EV_RECEIPT 让每条改动都处理, 结果 (data = errno, 0 = 成功) 逐条写进回执。
// 返回: 除 ENOENT (本来就没注册) 之外全部成功。
static DBool _KqApply(int kq, struct kevent* kevs, int n)
{
    struct kevent out[4];
    if (n <= 0) return true;
    if (n > 4) n = 4;
    for (int i = 0; i < n; i++)
        kevs[i].flags |= EV_RECEIPT;
    int r = ::kevent(kq, kevs, n, out, n, nullptr);
    if (r < 0) return false;
    DBool ok = true;
    for (int i = 0; i < r; i++)
    {
        if ((out[i].flags & EV_ERROR) && out[i].data != 0 && out[i].data != ENOENT) ok = false;
    }
    return ok;
}
#endif

DBool DBaseAPI::IOPollerAdd(DIOPoller* p, DInt32 fd, DUInt32 events, DVoid* ud)
{
    if (!p || D_FD_INVALID(fd)) return false;
#if defined(BUILD_FOR_WINDOWS)
    if (p->afd != nullptr)
    {
        if (_DAPI_Afd::Add(p->afd, fd, events, ud)) return true;
        // 挂不上。若此刻一个 fd 都还没挂上, 说明这台机器上 AFD 根本用不了 (LSP 把
        // socket 包成了非 IFS 句柄之类) —— 整个 poller 退回 select, 而不是把一个
        // "网络全废"的 loop 交给调用方。已经挂上过 fd 的就只是这一个 fd 的问题
        // (比如传了个非 socket), 照实返 false, 跟 select 后端一个口径。
        if (_DAPI_Afd::Count(p->afd) == 0)
        {
            _DAPI_Afd::Destroy(p->afd);
            p->afd = nullptr;  // 往下落到 select 路径
        }
        else
        {
            return false;
        }
    }
    // duplicate check 由 caller (DEventLoop) 自管 — 这里直接 prepend.
    if (p->nfds >= 65536) return false;  // 软上限 65536 FDs (WSAPoll 动态堆数组后端)
    _DAPI_Poll::WinFdEntry* e = (_DAPI_Poll::WinFdEntry*)DALLOC(sizeof(_DAPI_Poll::WinFdEntry));
    if (!e) return false;
    e->fd = fd;
    e->events = events;
    e->ud = ud;
    e->next = p->fds;
    p->fds = e;
    p->nfds++;
    return true;
#elif defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
#if defined(D_HAVE_LINUX_IO_URING)
    if (p->uring != nullptr) return _DAPI_IoUring::Add(p->uring, fd, events, ud);
#endif
    struct epoll_event ev;
    DStdLib::memset(&ev, 0, sizeof(ev));
    ev.events = 0;
    if (events & D_IO_READ) ev.events |= EPOLLIN;
    if (events & D_IO_WRITE) ev.events |= EPOLLOUT;
    if (events & D_IO_OOB) ev.events |= EPOLLPRI;
    ev.data.ptr = ud;
    return ::epoll_ctl(p->epollFd, EPOLL_CTL_ADD, fd, &ev) == 0;
#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    struct kevent kevs[3];
    int nch = 0;
    if (events & D_IO_READ)
    {
        EV_SET(&kevs[nch], fd, EVFILT_READ, EV_ADD, 0, 0, ud);
        ++nch;
    }
    if (events & D_IO_WRITE)
    {
        EV_SET(&kevs[nch], fd, EVFILT_WRITE, EV_ADD, 0, 0, ud);
        ++nch;
    }
    if (events & D_IO_OOB)
    {
        // libuv 1.53.0: Darwin 带外事件使用 EVFILT_EXCEPT + NOTE_OOB (替代已弃用的 EV_OOBAND)
        EV_SET(&kevs[nch], fd, EVFILT_EXCEPT, EV_ADD, NOTE_OOB, 0, ud);
        ++nch;
    }
    if (nch == 0) return true;
    return _KqApply(p->kqueueFd, kevs, nch);
#else
    (void)fd;
    (void)events;
    (void)ud;
    return false;
#endif
}

DBool DBaseAPI::IOPollerMod(DIOPoller* p, DInt32 fd, DUInt32 events, DVoid* ud)
{
    if (!p || D_FD_INVALID(fd)) return false;
#if defined(BUILD_FOR_WINDOWS)
    if (p->afd != nullptr) return _DAPI_Afd::Mod(p->afd, fd, events, ud);
    for (_DAPI_Poll::WinFdEntry* e = p->fds; e; e = e->next)
    {
        if (e->fd == fd)
        {
            e->events = events;
            e->ud = ud;
            return true;
        }
    }
    return false;
#elif defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
#if defined(D_HAVE_LINUX_IO_URING)
    if (p->uring != nullptr) return _DAPI_IoUring::Mod(p->uring, fd, events, ud);
#endif
    struct epoll_event ev;
    DStdLib::memset(&ev, 0, sizeof(ev));
    ev.events = 0;
    if (events & D_IO_READ) ev.events |= EPOLLIN;
    if (events & D_IO_WRITE) ev.events |= EPOLLOUT;
    if (events & D_IO_OOB) ev.events |= EPOLLPRI;
    // EPOLL_CTL_MOD 整体替换 data union — 必须重新带上 ud. 旧版写 data.fd:
    // Add 时存的指针被 fd 编号覆盖, Wait 读 data.ptr 拿到 fd 值 (如 0x6) 当
    // FdEntry* 解引用 → SIGSEGV (CI 全量崩溃的根因, UBSan misaligned-access
    // 在 DEventLoop._PollOnce 报出).
    ev.data.ptr = ud;
    return ::epoll_ctl(p->epollFd, EPOLL_CTL_MOD, fd, &ev) == 0;
#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    struct kevent kevs[4];
    int nch = 0;
    // EV_ADD 对已注册 filter 是"更新", udata 同样被替换 — 旧版传 nullptr 会把
    // Add 时的 ud 抹掉, 事件回来 ud==NULL 被 DEventLoop 当 wake 哨兵静默丢弃.
    EV_SET(&kevs[nch++], fd, EVFILT_READ, (events & D_IO_READ) ? EV_ADD : EV_DELETE, 0, 0, ud);
    EV_SET(&kevs[nch++], fd, EVFILT_WRITE, (events & D_IO_WRITE) ? EV_ADD : EV_DELETE, 0, 0, ud);
    EV_SET(&kevs[nch++], fd, EVFILT_EXCEPT, (events & D_IO_OOB) ? EV_ADD : EV_DELETE,
           (events & D_IO_OOB) ? NOTE_OOB : 0, 0, ud);
    (void)_KqApply(p->kqueueFd, kevs, nch);  // 逐条执行 (D4); EV_DELETE 在 filter 没注册时 ENOENT, 忽略
    return true;
#else
    (void)fd;
    (void)events;
    (void)ud;
    return false;
#endif
}

DBool DBaseAPI::IOPollerDel(DIOPoller* p, DInt32 fd)
{
    if (!p || D_FD_INVALID(fd)) return false;
#if defined(BUILD_FOR_WINDOWS)
    if (p->afd != nullptr) return _DAPI_Afd::Del(p->afd, fd);
    _DAPI_Poll::WinFdEntry** pp = &p->fds;
    while (*pp)
    {
        if ((*pp)->fd == fd)
        {
            _DAPI_Poll::WinFdEntry* v = *pp;
            *pp = v->next;
            DFREE(v);
            p->nfds--;
            return true;
        }
        pp = &(*pp)->next;
    }
    return false;
#elif defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
#if defined(D_HAVE_LINUX_IO_URING)
    if (p->uring != nullptr) return _DAPI_IoUring::Del(p->uring, fd);
#endif
    return ::epoll_ctl(p->epollFd, EPOLL_CTL_DEL, fd, nullptr) == 0;
#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    struct kevent kevs[3];
    EV_SET(&kevs[0], fd, EVFILT_READ, EV_DELETE, 0, 0, nullptr);
    EV_SET(&kevs[1], fd, EVFILT_WRITE, EV_DELETE, 0, 0, nullptr);
    EV_SET(&kevs[2], fd, EVFILT_EXCEPT, EV_DELETE, 0, 0, nullptr);
    (void)_KqApply(p->kqueueFd, kevs, 3);  // 逐条执行 (D4); 部分 filter 没注册返 ENOENT, 忽略
    return true;
#else
    (void)fd;
    return false;
#endif
}

DInt32 DBaseAPI::IOPollerWait(DIOPoller* p, DIOPollEvent* out, DInt32 maxOut, DInt32 timeoutMs)
{
    if (!p || !out || maxOut <= 0) return -1;
#if defined(BUILD_FOR_WINDOWS)
    if (p->afd != nullptr) return _DAPI_Afd::Wait(p->afd, out, maxOut, timeoutMs);
    if (p->nfds <= 0 || p->fds == nullptr)
    {
        if (timeoutMs == 0) return 0;
        if (timeoutMs < 0) return -1;
        DBaseAPI::SleepMs((DUInt32)timeoutMs);
        return 0;
    }
    WSAPOLLFD stackPfds[32];
    _DAPI_Poll::WinFdEntry* stackEntries[32];
    WSAPOLLFD* pfds = stackPfds;
    _DAPI_Poll::WinFdEntry** entries = stackEntries;
    DInt32 cap = 32;
    if (p->nfds > 32)
    {
        if (p->nfds > p->pollCap || p->pollFds == nullptr)
        {
            DInt32 newCap = p->pollCap > 0 ? p->pollCap : 128;
            while (newCap < p->nfds)
                newCap *= 2;
            if (newCap > 65536) newCap = 65536;
            DByte* blk = (DByte*)DALLOC((sizeof(WSAPOLLFD) + sizeof(_DAPI_Poll::WinFdEntry*)) * (DSizeT)newCap);
            if (!blk) return -1;
            if (p->pollFds != nullptr) DFREE(p->pollFds);
            p->pollFds = (WSAPOLLFD*)blk;
            p->pollEntries = (_DAPI_Poll::WinFdEntry**)(blk + sizeof(WSAPOLLFD) * (DSizeT)newCap);
            p->pollCap = newCap;
        }
        pfds = p->pollFds;
        entries = p->pollEntries;
        cap = p->pollCap;
    }
    DInt32 count = 0;
    for (_DAPI_Poll::WinFdEntry* e = p->fds; e != nullptr && count < cap; e = e->next)
    {
        pfds[count].fd = (SOCKET)e->fd;
        short pe = 0;
        if (e->events & D_IO_READ) pe |= POLLRDNORM;
        if (e->events & D_IO_WRITE) pe |= POLLWRNORM;
        if (e->events & D_IO_OOB) pe |= POLLRDBAND;
        pfds[count].events = pe;
        pfds[count].revents = 0;
        entries[count] = e;
        ++count;
    }
    if (count == 0)
    {
        if (timeoutMs == 0) return 0;
        if (timeoutMs < 0) return -1;
        DBaseAPI::SleepMs((DUInt32)timeoutMs);
        return 0;
    }
    int rc = ::WSAPoll(pfds, (ULONG)count, timeoutMs);
    if (rc <= 0) return rc < 0 ? -1 : 0;
    DInt32 n = 0;
    for (DInt32 i = 0; i < count && n < maxOut; ++i)
    {
        short rev = pfds[i].revents;
        if (rev == 0) continue;
        _DAPI_Poll::WinFdEntry* e = entries[i];
        DUInt32 ev = 0;
        if (rev & (POLLRDNORM | POLLRDBAND | POLLPRI | POLLHUP | POLLERR))
        {
            if (e->events & D_IO_READ) ev |= D_IO_READ;
        }
        if (rev & (POLLRDBAND | POLLPRI))
        {
            if (e->events & D_IO_OOB) ev |= D_IO_OOB;
        }
        if (rev & (POLLWRNORM | POLLHUP | POLLERR))
        {
            if (e->events & D_IO_WRITE) ev |= D_IO_WRITE;
        }
        if (rev & (POLLERR | POLLNVAL)) ev |= D_IO_ERROR;
        if (rev & POLLHUP) ev |= D_IO_HANGUP;
        if (ev != 0)
        {
            out[n].fd = -1;  // 三端统一 (这里本来拿得到 e->fd, 故意不给 —— 见 DAPI.h)
            out[n].events = ev;
            out[n].ud = e->ud;
            ++n;
        }
    }
    return n;
#elif defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
#if defined(D_HAVE_LINUX_IO_URING)
    if (p->uring != nullptr) return _DAPI_IoUring::Wait(p->uring, out, maxOut, timeoutMs);
#endif
    struct epoll_event evs[64];
    DInt32 cap = maxOut < 64 ? maxOut : 64;
    const DUInt64 deadline = (timeoutMs > 0) ? (DBaseAPI::MonotonicMs() + (DUInt64)timeoutMs) : 0;
    DInt32 n;
    for (;;)
    {
        DInt32 waitMs = timeoutMs;
        if (timeoutMs > 0)
        {
            const DUInt64 now = DBaseAPI::MonotonicMs();
            waitMs = (now >= deadline) ? 0 : (DInt32)(deadline - now);
        }
        n = ::epoll_wait(p->epollFd, evs, cap, waitMs);
        if (n < 0 && errno == EINTR)
        {
            if (timeoutMs == 0) return 0;
            continue;
        }
        break;
    }
    if (n < 0) return -1;
    for (DInt32 i = 0; i < n; ++i)
    {
        DUInt32 ev = 0;
        if (evs[i].events & EPOLLIN) ev |= D_IO_READ;
        if (evs[i].events & EPOLLOUT) ev |= D_IO_WRITE;
        if (evs[i].events & EPOLLPRI) ev |= D_IO_OOB;
        if (evs[i].events & EPOLLERR) ev |= D_IO_ERROR;
        if (evs[i].events & EPOLLHUP) ev |= D_IO_HANGUP;
        out[i].fd = -1;  // 三端统一 -1, 见 DAPI.h 里 DIOPollEvent::fd 的说明; wake 靠 ud==nullptr 识别
        out[i].events = ev;
        out[i].ud = evs[i].data.ptr;
    }
    return n;
#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    struct kevent evs[64];
    DInt32 cap = maxOut < 64 ? maxOut : 64;
    const DUInt64 deadline = (timeoutMs > 0) ? (DBaseAPI::MonotonicMs() + (DUInt64)timeoutMs) : 0;
    DInt32 n;
    for (;;)
    {
        struct timespec ts;
        struct timespec* pts = nullptr;
        if (timeoutMs >= 0)
        {
            DInt32 waitMs = timeoutMs;
            if (timeoutMs > 0)
            {
                const DUInt64 now = DBaseAPI::MonotonicMs();
                waitMs = (now >= deadline) ? 0 : (DInt32)(deadline - now);
            }
            ts.tv_sec = waitMs / 1000;
            ts.tv_nsec = (waitMs % 1000) * 1000000L;
            pts = &ts;
        }
        n = ::kevent(p->kqueueFd, nullptr, 0, evs, cap, pts);
        if (n < 0 && errno == EINTR)
        {
            if (timeoutMs == 0) return 0;
            continue;
        }
        break;
    }
    if (n < 0) return -1;

    // **kqueue 的读/写是两个独立 filter**: 一个 fd 同时可读可写会回两条 kevent,
    // 而 epoll/select 那边是一条里两个 bit。不合并的后果是同一个回调在 Mac 上
    // 被叫两次、在 Linux/Win 上只被叫一次 —— 这种差异只会在某个写得不够
    // 幂等的 handler 上暴露, 而那时候很难想到是 poller 层的事。按 ident 合并。
    // m <= 64, O(m²) 在这个规模下比建表便宜。
    DInt32 idents[64];
    DInt32 m = 0;
    for (DInt32 i = 0; i < n; ++i)
    {
        DUInt32 ev = 0;
        if (evs[i].filter == EVFILT_READ) ev |= D_IO_READ;
        if (evs[i].filter == EVFILT_WRITE) ev |= D_IO_WRITE;
        if (evs[i].filter == EVFILT_EXCEPT) ev |= D_IO_OOB;
        if (evs[i].flags & EV_ERROR) ev |= D_IO_ERROR;
        if (evs[i].flags & EV_EOF) ev |= D_IO_HANGUP;

        DInt32 id = (DInt32)evs[i].ident;
        DInt32 j = 0;
        for (; j < m; ++j)
            if (idents[j] == id) break;
        if (j < m)
        {
            out[j].events |= ev;
            continue;
        }
        idents[m] = id;
        out[m].fd = -1;  // 三端统一, 见 DAPI.h
        out[m].events = ev;
        out[m].ud = evs[i].udata;
        ++m;
    }
    return m;
#else
    (void)out;
    (void)maxOut;
    (void)timeoutMs;
    return -1;
#endif
}

DCStr DBaseAPI::IOPollerBackendName(const DIOPoller* p)
{
    if (!p) return "none";
#if defined(BUILD_FOR_WINDOWS)
    return (p->afd != nullptr) ? "iocp" : "wsapoll";
#elif defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
#if defined(D_HAVE_LINUX_IO_URING)
    if (p->uring != nullptr) return "io_uring";
#endif
    return (p->epollFd >= 0) ? "epoll" : "none";
#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    return (p->kqueueFd >= 0) ? "kqueue" : "none";
#else
    return "none";
#endif
}

// ----------------------------------------------------------------------------
// DFileRing — Linux 原生 io_uring 异步文件直通环 (零 liburing 依赖)
// ----------------------------------------------------------------------------

struct DFileRing
{
#if defined(D_HAVE_LINUX_IO_URING_FILE)
    _DAPI_FileRing::Ring* ring;
#else
    DInt32 dummy;
#endif
};

DFileRing* DBaseAPI::FileRingCreate()
{
#if defined(D_HAVE_LINUX_IO_URING_FILE)
    _DAPI_FileRing::Ring* ring = _DAPI_FileRing::Create();
    if (!ring) return nullptr;
    DFileRing* fr = (DFileRing*)DALLOC(sizeof(DFileRing));
    if (!fr)
    {
        _DAPI_FileRing::Destroy(ring);
        return nullptr;
    }
    fr->ring = ring;
    return fr;
#else
    return nullptr;
#endif
}

DVoid DBaseAPI::FileRingDestroy(DFileRing* r)
{
    if (!r) return;
#if defined(D_HAVE_LINUX_IO_URING_FILE)
    if (r->ring)
    {
        _DAPI_FileRing::Destroy(r->ring);
        r->ring = nullptr;
    }
#endif
    DFREE(r);
}

DInt32 DBaseAPI::FileRingWakeFd(const DFileRing* r)
{
#if defined(D_HAVE_LINUX_IO_URING_FILE)
    if (!r || !r->ring) return -1;
    return r->ring->efd;
#else
    (void)r;
    return -1;
#endif
}

DBool DBaseAPI::FileRingSubmitRead(DFileRing* r, DInt32 fd, DByte* buf, DUInt32 len, DInt64 offset, DVoid* ud)
{
#if defined(D_HAVE_LINUX_IO_URING_FILE)
    // offset < 0 拒绝直通: io_uring 将 (uint64_t)-1 视为"当前文件位置", 而 pread 语义要求返 EINVAL.
    if (!r || !r->ring || (r->ring->supportedOps & _DAPI_FileRing::FR_OP_READ) == 0u || fd < 0 || !buf || len == 0u ||
        offset < 0)
        return false;
    return _DAPI_FileRing::_SubmitOne(r->ring, IORING_OP_READ, fd, (DUInt64)(DSizeT)buf, len, (DUInt64)offset, ud);
#else
    (void)r;
    (void)fd;
    (void)buf;
    (void)len;
    (void)offset;
    (void)ud;
    return false;
#endif
}

DBool DBaseAPI::FileRingSubmitWrite(DFileRing* r, DInt32 fd, const DByte* buf, DUInt32 len, DInt64 offset, DVoid* ud)
{
#if defined(D_HAVE_LINUX_IO_URING_FILE)
    if (!r || !r->ring || (r->ring->supportedOps & _DAPI_FileRing::FR_OP_WRITE) == 0u || fd < 0 || !buf || len == 0u ||
        offset < 0)
        return false;
    return _DAPI_FileRing::_SubmitOne(r->ring, IORING_OP_WRITE, fd, (DUInt64)(DSizeT)buf, len, (DUInt64)offset, ud);
#else
    (void)r;
    (void)fd;
    (void)buf;
    (void)len;
    (void)offset;
    (void)ud;
    return false;
#endif
}

DBool DBaseAPI::FileRingSubmitFsync(DFileRing* r, DInt32 fd, DVoid* ud)
{
#if defined(D_HAVE_LINUX_IO_URING_FILE)
    if (!r || !r->ring || (r->ring->supportedOps & _DAPI_FileRing::FR_OP_FSYNC) == 0u || fd < 0) return false;
    return _DAPI_FileRing::_SubmitOne(r->ring, IORING_OP_FSYNC, fd, 0ULL, 0u, 0ULL, ud);
#else
    (void)r;
    (void)fd;
    (void)ud;
    return false;
#endif
}

DBool DBaseAPI::FileRingSubmitStat(DFileRing* r, const char* path, struct DFileStat* out, DVoid* ud)
{
#if defined(D_HAVE_LINUX_IO_URING_FILE)
    if (!r || !r->ring || !path || !path[0] || !out) return false;
    return _DAPI_FileRing::_SubmitStat(r->ring, path, out, ud);
#else
    (void)r;
    (void)path;
    (void)out;
    (void)ud;
    return false;
#endif
}

DBool DBaseAPI::FileRingSubmitOpenAt(DFileRing* r, const char* path, DUInt32 dflags, DVoid* ud)
{
#if defined(D_HAVE_LINUX_IO_URING_FILE)
    if (!r || !r->ring || !path || !path[0]) return false;
    return _DAPI_FileRing::_SubmitOpenAt(r->ring, path, dflags, ud);
#else
    (void)r;
    (void)path;
    (void)dflags;
    (void)ud;
    return false;
#endif
}

DBool DBaseAPI::FileRingSubmitClose(DFileRing* r, DInt32 fd, DVoid* ud)
{
#if defined(D_HAVE_LINUX_IO_URING_FILE)
    if (!r || !r->ring || fd < 0) return false;
    return _DAPI_FileRing::_SubmitClose(r->ring, fd, ud);
#else
    (void)r;
    (void)fd;
    (void)ud;
    return false;
#endif
}

DBool DBaseAPI::FileRingSubmitUnlinkAt(DFileRing* r, const char* path, DBool isDir, DVoid* ud)
{
#if defined(D_HAVE_LINUX_IO_URING_FILE)
    if (!r || !r->ring || !path || !path[0]) return false;
    return _DAPI_FileRing::_SubmitUnlinkAt(r->ring, path, isDir, ud);
#else
    (void)r;
    (void)path;
    (void)isDir;
    (void)ud;
    return false;
#endif
}

DBool DBaseAPI::FileRingSubmitMkdirAt(DFileRing* r, const char* path, DVoid* ud)
{
#if defined(D_HAVE_LINUX_IO_URING_FILE)
    if (!r || !r->ring || !path || !path[0]) return false;
    return _DAPI_FileRing::_SubmitMkdirAt(r->ring, path, ud);
#else
    (void)r;
    (void)path;
    (void)ud;
    return false;
#endif
}

DBool DBaseAPI::FileRingSubmitRenameAt(DFileRing* r, const char* oldPath, const char* newPath, DVoid* ud)
{
#if defined(D_HAVE_LINUX_IO_URING_FILE)
    if (!r || !r->ring || !oldPath || !oldPath[0] || !newPath || !newPath[0]) return false;
    return _DAPI_FileRing::_SubmitRenameAt(r->ring, oldPath, newPath, ud);
#else
    (void)r;
    (void)oldPath;
    (void)newPath;
    (void)ud;
    return false;
#endif
}

DBool DBaseAPI::FileRingSubmitFallocate(DFileRing* r, DInt32 fd, DInt64 offset, DInt64 len, DVoid* ud)
{
#if defined(D_HAVE_LINUX_IO_URING_FILE)
    if (!r || !r->ring || fd < 0 || offset < 0 || len <= 0) return false;
    return _DAPI_FileRing::_SubmitFallocate(r->ring, fd, offset, len, ud);
#else
    (void)r;
    (void)fd;
    (void)offset;
    (void)len;
    (void)ud;
    return false;
#endif
}

DInt32 DBaseAPI::FileRingReap(DFileRing* r, DFileRingEvent* out, DInt32 maxOut)
{
#if defined(D_HAVE_LINUX_IO_URING_FILE)
    if (!r || !r->ring) return 0;
    return _DAPI_FileRing::_Harvest(r->ring, out, maxOut, true);
#else
    (void)r;
    (void)out;
    (void)maxOut;
    return 0;
#endif
}

DInt32 DBaseAPI::FileRingWaitReap(DFileRing* r, DFileRingEvent* out, DInt32 maxOut)
{
#if defined(D_HAVE_LINUX_IO_URING_FILE)
    if (!r || !r->ring) return 0;
    return _DAPI_FileRing::WaitReap(r->ring, out, maxOut);
#else
    (void)r;
    (void)out;
    (void)maxOut;
    return 0;
#endif
}

DUInt32 DBaseAPI::FileRingPendingCount(const DFileRing* r)
{
#if defined(D_HAVE_LINUX_IO_URING_FILE)
    if (!r || !r->ring) return 0u;
    return r->ring->inFlight;
#else
    (void)r;
    return 0u;
#endif
}

// ----------------------------------------------------------------------------
// IOWake — eventfd / pipe / UDP socketpair 统一抽象
// ----------------------------------------------------------------------------

DIOWake* DBaseAPI::IOWakeCreate()
{
    DIOWake* w = (DIOWake*)DALLOC(sizeof(DIOWake));
    if (!w) return nullptr;
    DStdLib::memset(w, 0, sizeof(*w));
#if defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
    w->efd = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (w->efd < 0)
    {
        DFREE(w);
        return nullptr;
    }
    return w;
#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    int fds[2];
    if (::pipe(fds) != 0)
    {
        DFREE(w);
        return nullptr;
    }
    (void)::fcntl(fds[0], F_SETFD, FD_CLOEXEC);
    (void)::fcntl(fds[1], F_SETFD, FD_CLOEXEC);
    (void)::fcntl(fds[0], F_SETFL, O_NONBLOCK);
    (void)::fcntl(fds[1], F_SETFL, O_NONBLOCK);
#if defined(F_SETNOSIGPIPE)
    // 拆除时读端先关、别的线程还在 IOWakeFire 的话, 这一写返 EPIPE, 不给整个进程发 SIGPIPE (台账 §2.21)。
    (void)::fcntl(fds[1], F_SETNOSIGPIPE, 1);
#endif
    w->readFd = fds[0];
    w->writeFd = fds[1];
    return w;
#elif defined(BUILD_FOR_WINDOWS)
    _DAPI_Poll::_EnsureWinSock();
#ifndef WSA_FLAG_NO_HANDLE_INHERIT
#define WSA_FLAG_NO_HANDLE_INHERIT 0x80
#endif
    SOCKET r =
        ::WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
    if (r == INVALID_SOCKET)
    {
        r = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (r != INVALID_SOCKET) ::SetHandleInformation((HANDLE)r, HANDLE_FLAG_INHERIT, 0);
    }
    SOCKET wsock =
        ::WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
    if (wsock == INVALID_SOCKET)
    {
        wsock = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (wsock != INVALID_SOCKET) ::SetHandleInformation((HANDLE)wsock, HANDLE_FLAG_INHERIT, 0);
    }
    if (r == INVALID_SOCKET || wsock == INVALID_SOCKET)
    {
        if (r != INVALID_SOCKET) ::closesocket(r);
        if (wsock != INVALID_SOCKET) ::closesocket(wsock);
        DFREE(w);
        return nullptr;
    }
    struct sockaddr_in addr;
    DStdLib::memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (::bind(r, (struct sockaddr*)&addr, sizeof(addr)) != 0 ||
        ::bind(wsock, (struct sockaddr*)&addr, sizeof(addr)) != 0)
    {
        ::closesocket(r);
        ::closesocket(wsock);
        DFREE(w);
        return nullptr;
    }
    struct sockaddr_in raddr, waddr;
    int rlen = (int)sizeof(raddr);
    int wlen = (int)sizeof(waddr);
    if (::getsockname(r, (struct sockaddr*)&raddr, &rlen) != 0 ||
        ::getsockname(wsock, (struct sockaddr*)&waddr, &wlen) != 0 ||
        ::connect(wsock, (struct sockaddr*)&raddr, sizeof(raddr)) != 0 ||
        ::connect(r, (struct sockaddr*)&waddr, sizeof(waddr)) != 0)
    {
        ::closesocket(r);
        ::closesocket(wsock);
        DFREE(w);
        return nullptr;
    }
    u_long nb = 1;
    ::ioctlsocket(r, FIONBIO, &nb);
    ::ioctlsocket(wsock, FIONBIO, &nb);
    w->readFd = (DInt32)r;
    w->writeFd = (DInt32)wsock;
    return w;
#else
    DFREE(w);
    return nullptr;
#endif
}

DVoid DBaseAPI::IOWakeDestroy(DIOWake* w)
{
    if (!w) return;
#if defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
    if (w->efd >= 0) ::close(w->efd);
#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    if (w->readFd >= 0) ::close(w->readFd);
    if (w->writeFd >= 0) ::close(w->writeFd);
#elif defined(BUILD_FOR_WINDOWS)
    if (!D_FD_INVALID(w->readFd)) ::closesocket((SOCKET)w->readFd);
    if (!D_FD_INVALID(w->writeFd)) ::closesocket((SOCKET)w->writeFd);
#endif
    DFREE(w);
}

DInt32 DBaseAPI::IOWakeReadFd(DIOWake* w)
{
    if (!w) return -1;
#if defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
    return w->efd;
#else
    return w->readFd;
#endif
}

DVoid DBaseAPI::IOWakeCloseReadForTest(DIOWake* w)
{
    if (!w) return;
#if defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    if (w->readFd >= 0) ::close(w->readFd);
    w->readFd = -1;  // IOWakeDestroy 看到 -1 就不再关第二次
#elif defined(BUILD_FOR_WINDOWS)
    if (!D_FD_INVALID(w->readFd)) ::closesocket((SOCKET)w->readFd);
    w->readFd = -1;
#endif
    // Linux / Android: eventfd 读写同一个 fd, 没有"只关读端"这回事, 不做事
}

DVoid DBaseAPI::IOWakeFire(DIOWake* w)
{
    if (!w) return;
#if defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
    DUInt64 v = 1;
    if (::write(w->efd, &v, sizeof(v)) < 0) { /* best-effort wake; 忽略 */ }
#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    char one = 1;
    (void)::write(w->writeFd, &one, 1);
#elif defined(BUILD_FOR_WINDOWS)
    char one = 1;
    (void)::send((SOCKET)w->writeFd, &one, 1, 0);
#endif
}

DVoid DBaseAPI::IOWakeDrain(DIOWake* w)
{
    if (!w) return;
#if defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
    DUInt64 v;
    if (::read(w->efd, &v, sizeof(v)) < 0) { /* drain eventfd; 忽略 */ }
#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    char buf[64];
    while (::read(w->readFd, buf, sizeof(buf)) > 0)
    {
    }
#elif defined(BUILD_FOR_WINDOWS)
    char buf[64];
    while (::recv((SOCKET)w->readFd, buf, sizeof(buf), 0) > 0)
    {
    }
#endif
}

// ----------------------------------------------------------------------------
// SignalWatch / SignalUnwatch — 进程级信号监视 (DEventLoop::AddSignal 的平台后端).
//
// POSIX: 就是 signal_register (::signal); 额外记住首次 Watch 前的处置, Unwatch 恢复.
// Win:   没有 POSIX 信号. (1) 同样登记进 signal_register 的表 —— raise_signal(sig)
//        (软件触发 / 测试) 能到达 handler; (2) SetConsoleCtrlHandler 把控制台事件
//        映射成信号编号: Ctrl-C → SIGINT, Ctrl-Break → SIGBREAK(21), 关闭窗口 /
//        注销 / 关机 → SIGTERM. 控制台 handler 跑在系统另起的线程上, 不是主线程.
// handler 只许做 async-signal-safe 的事 (写旗标 + IOWakeFire).
// ----------------------------------------------------------------------------
namespace _DAPI_Sig
{
const DInt32 kMax = 64;
struct Slot
{
    DAtomPtr handler;    // 当前 Watch 的 handler (NULL = 没 Watch)
    DAtomPtr prev;       // 首次 Watch 前的处置, Unwatch 恢复
    DAtomInt32 watched;  // 0 = 未监听, 1 = 监听中
};
static Slot g_slots[kMax];

#if defined(BUILD_FOR_WINDOWS)
static SRWLOCK g_sigSrw = SRWLOCK_INIT;
static DBool g_ctrlInstalled = false;

static BOOL WINAPI _ConsoleCtrl(DWORD type)
{
    DInt32 sig;
    switch (type)
    {
        case CTRL_C_EVENT:
            sig = SIGINT;
            break;
        case CTRL_BREAK_EVENT:
            sig = 21;  // SIGBREAK (MSVC CRT 编号; NO_CRT 路径没有该宏)
            break;
        case CTRL_CLOSE_EVENT:
        case CTRL_LOGOFF_EVENT:
        case CTRL_SHUTDOWN_EVENT:
            sig = SIGTERM;
            break;
        default:
            return FALSE;
    }
    ::AcquireSRWLockShared(&g_sigSrw);
    DBaseAPI::DSignalHandler h = (DAtomLoad32(&g_slots[sig].watched) != 0)
                                     ? (DBaseAPI::DSignalHandler)DAtomLoadPtr(&g_slots[sig].handler)
                                     : nullptr;
    if (h == nullptr)
    {
        ::ReleaseSRWLockShared(&g_sigSrw);
        return FALSE;  // 没人监听 → 交给下一个 handler / 系统默认 (结束进程)
    }
    h(sig);
    ::ReleaseSRWLockShared(&g_sigSrw);
    if (type != CTRL_C_EVENT && type != CTRL_BREAK_EVENT)
    {
        // 关窗 / 注销 / 关机: handler 一返回系统就结束进程. 把这条 (系统另起的) 线程
        // 挂住, 系统给的宽限期 (关窗 5s / 关机 20s) 留给 loop 线程收尾; loop 退出后
        // main 返回 → ExitProcess 连这条线程一起收. libuv uv__signal_control_handler
        // 同款. 注意必须在释放 g_sigSrw 之后 Sleep, 否则主线程析构 Unwatch 会死锁.
        ::Sleep(INFINITE);
    }
    return TRUE;
}
#endif
}  // namespace _DAPI_Sig

DBool DBaseAPI::SignalWatch(DInt32 sig, DSignalHandler handler)
{
    if (sig <= 0 || sig >= _DAPI_Sig::kMax || handler == nullptr) return false;
    _DAPI_Sig::Slot& s = _DAPI_Sig::g_slots[sig];
#if defined(BUILD_FOR_WINDOWS)
    ::AcquireSRWLockExclusive(&_DAPI_Sig::g_sigSrw);
    DSignalHandler prev = signal_register(sig, handler);
    if (DAtomLoad32(&s.watched) == 0) DAtomStorePtr(&s.prev, (DVoid*)prev);
    DAtomStorePtr(&s.handler, (DVoid*)handler);
    DAtomStore32(&s.watched, 1);
    if (!_DAPI_Sig::g_ctrlInstalled)
    {
        ::SetConsoleCtrlHandler(_DAPI_Sig::_ConsoleCtrl, TRUE);
        _DAPI_Sig::g_ctrlInstalled = true;
    }
    ::ReleaseSRWLockExclusive(&_DAPI_Sig::g_sigSrw);
    return true;
#else
    sigset_t mask, oldMask;
    sigemptyset(&mask);
    sigaddset(&mask, (int)sig);
    ::pthread_sigmask(SIG_BLOCK, &mask, &oldMask);
    DSignalHandler prev = signal_register(sig, handler);
    if (prev == (DSignalHandler)SIG_ERR)
    {
        ::pthread_sigmask(SIG_SETMASK, &oldMask, nullptr);
        return false;  // 该信号装不上 (SIGKILL/SIGSTOP / 编号无效)
    }
    if (DAtomLoad32(&s.watched) == 0) DAtomStorePtr(&s.prev, (DVoid*)prev);
    DAtomStorePtr(&s.handler, (DVoid*)handler);
    DAtomStore32(&s.watched, 1);
    ::pthread_sigmask(SIG_SETMASK, &oldMask, nullptr);
    return true;
#endif
}

DVoid DBaseAPI::SignalUnwatch(DInt32 sig)
{
    if (sig <= 0 || sig >= _DAPI_Sig::kMax) return;
    _DAPI_Sig::Slot& s = _DAPI_Sig::g_slots[sig];
#if defined(BUILD_FOR_WINDOWS)
    ::AcquireSRWLockExclusive(&_DAPI_Sig::g_sigSrw);
    if (DAtomLoad32(&s.watched) != 0)
    {
        signal_register(sig, (DSignalHandler)DAtomLoadPtr(&s.prev));
        DAtomStore32(&s.watched, 0);
        DAtomStorePtr(&s.handler, nullptr);
        DAtomStorePtr(&s.prev, nullptr);
    }
    ::ReleaseSRWLockExclusive(&_DAPI_Sig::g_sigSrw);
    // Win 的控制台 handler 留着: 没 watched 的事件它返 FALSE, 系统照旧处理.
#else
    sigset_t mask, oldMask;
    sigemptyset(&mask);
    sigaddset(&mask, (int)sig);
    ::pthread_sigmask(SIG_BLOCK, &mask, &oldMask);
    if (DAtomLoad32(&s.watched) != 0)
    {
        signal_register(sig, (DSignalHandler)DAtomLoadPtr(&s.prev));  // 先恢复原处置再清槽位
        DAtomStore32(&s.watched, 0);
        DAtomStorePtr(&s.handler, nullptr);
        DAtomStorePtr(&s.prev, nullptr);
    }
    ::pthread_sigmask(SIG_SETMASK, &oldMask, nullptr);
#endif
}

// 其它常用信号编号 — 本平台没有的信号是 -1 (DEventLoop::AddSignal 直接拒).
#if defined(BUILD_FOR_WINDOWS)
const DInt32 DBaseAPI::D_SIGHUP = -1;
const DInt32 DBaseAPI::D_SIGBREAK = 21;  // Ctrl-Break (MSVC CRT SIGBREAK 同值)
const DInt32 DBaseAPI::D_SIGUSR1 = -1;
const DInt32 DBaseAPI::D_SIGUSR2 = -1;
#else
const DInt32 DBaseAPI::D_SIGHUP = SIGHUP;
const DInt32 DBaseAPI::D_SIGBREAK = -1;  // POSIX 没有 (21 是 SIGTTIN, 别拿去用)
const DInt32 DBaseAPI::D_SIGUSR1 = SIGUSR1;
const DInt32 DBaseAPI::D_SIGUSR2 = SIGUSR2;
#endif
