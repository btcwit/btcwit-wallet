//
//  DAPI_IOCP.cpp — Windows 的 IOCP + \Device\Afd 轮询后端 (R3.1)。
//
//  设计与取舍见 DAPI_IOCP.h 的抬头。这里只记实现上的几个关键点:
//
//  1) AFD poll 是**一次性**的: 提交一次, 条件成立时完成一次。而 DEventLoop 期待的是
//     select/epoll 那样的**水平触发**。做法是"派发完再武装" —— 完成后只打标记, 下一次
//     Wait 进来的开头才重新提交。不能在派发前就武装: 回调多半会把 socket 读干净,
//     而武装动作发生在读之前的话, 内核看到的还是"可读", 于是白白多一次唤醒。
//
//  2) 摘 fd (Del) 时可能有一个 poll 还挂在内核里。CancelIoEx 之后那条完成**仍会回来**
//     (带 STATUS_CANCELLED), 而它携带的 OVERLAPPED 指向 entry —— 所以 entry 不能立刻
//     释放, 先挂到 dying 链, 等它的完成回来再放。这跟 DEventLoop 自己那套延迟释放
//     FdEntry 的理由是一样的。
//
//  3) 句柄必须是 socket 的**基础句柄**: LSP (分层服务提供者, 常见于 VPN/杀软) 包过的
//     socket, 用户态句柄不是内核的 AFD 端点。SIO_BASE_HANDLE 取不到时再试
//     SIO_BSP_HANDLE_POLL, 都不行就拒绝 Add (Windows 的 select 同样只收 socket,
//     不算能力倒退)。
//
#include "Base/DAPI_Prologue.h"

#if defined(BUILD_FOR_WINDOWS)

#include "Base/DAPI_IOCP.h"
#include "Base/DStdLib.h"
#include "Base/DMemAlloc.h"

namespace
{
// ---------------------------------------------------------------------------
// ntdll 私有声明 —— 公开 SDK 里没有这些。名字/布局与 ntifs.h 一致。
// ---------------------------------------------------------------------------
typedef LONG D_NTSTATUS;
#define D_NT_SUCCESS(s) ((D_NTSTATUS)(s) >= 0)
#define D_STATUS_PENDING ((D_NTSTATUS)0x00000103L)
#define D_STATUS_CANCELLED ((D_NTSTATUS)0xC0000120L)
#define D_FILE_OPEN 0x00000001

struct D_UNICODE_STRING
{
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
};

struct D_OBJECT_ATTRIBUTES
{
    ULONG Length;
    HANDLE RootDirectory;
    D_UNICODE_STRING* ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
};

struct D_IO_STATUS_BLOCK
{
    union
    {
        D_NTSTATUS Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
};

typedef D_NTSTATUS(NTAPI* fnNtCreateFile)(PHANDLE, ACCESS_MASK, D_OBJECT_ATTRIBUTES*, D_IO_STATUS_BLOCK*,
                                          PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef D_NTSTATUS(NTAPI* fnNtDeviceIoControlFile)(HANDLE, HANDLE, PVOID, PVOID, D_IO_STATUS_BLOCK*, ULONG, PVOID,
                                                   ULONG, PVOID, ULONG);

// ---------------------------------------------------------------------------
// AFD poll —— IOCTL 码由 AFD 自己的宏推出:
//   _AFD_CONTROL_CODE(op, method) = (FILE_DEVICE_NETWORK(0x12) << 12) | (op << 2) | method
//   AFD_POLL 的 op = 9, METHOD_BUFFERED = 0  ->  0x12000 | 0x24 = 0x12024
// ---------------------------------------------------------------------------
#define D_IOCTL_AFD_POLL 0x00012024

#define D_AFD_POLL_RECEIVE 0x0001
#define D_AFD_POLL_RECEIVE_EXPEDITED 0x0002
#define D_AFD_POLL_SEND 0x0004
#define D_AFD_POLL_DISCONNECT 0x0008
#define D_AFD_POLL_ABORT 0x0010
#define D_AFD_POLL_LOCAL_CLOSE 0x0020
#define D_AFD_POLL_ACCEPT 0x0080
#define D_AFD_POLL_CONNECT_FAIL 0x0100

struct D_AFD_POLL_HANDLE_INFO
{
    HANDLE Handle;
    ULONG Events;
    D_NTSTATUS Status;
};

struct D_AFD_POLL_INFO
{
    LARGE_INTEGER Timeout;
    ULONG NumberOfHandles;
    ULONG Exclusive;
    D_AFD_POLL_HANDLE_INFO Handles[1];
};

#ifndef D_SIO_BASE_HANDLE
#define D_SIO_BASE_HANDLE 0x48000022
#endif
#ifndef D_SIO_BSP_HANDLE_POLL
#define D_SIO_BSP_HANDLE_POLL 0x4800001D
#endif

// ---------------------------------------------------------------------------
// 内部状态
// ---------------------------------------------------------------------------
const DInt32 kBuckets = 256;
const DInt32 kAfdPoolSize = 32;  // 分片 32 个 AFD 设备端点句柄, 消除单 FILE_OBJECT 下 CancelIoEx O(N) 内核自旋锁竞争

struct AfdEntry
{
    OVERLAPPED ov;  // 必须能从完成里的 lpOverlapped 反推回 entry
    D_AFD_POLL_INFO info;
    AfdEntry* next;       // 桶内链 / dying 链
    AfdEntry* rearmNext;  // 待重新武装链 (见下面 needRearm 的注释)
    HANDLE afd;           // 本 entry 绑定的分片 AFD 句柄
    DInt32 fd;            // 调用方给的 fd (= SOCKET)
    SOCKET base;          // 基础句柄 (AFD 认的那个)
    DUInt32 events;       // 请求的 D_IO_* 位
    DVoid* ud;            // 透传给调用方
    DBool pending;        // 内核里挂着一个未完成的 poll
    // 上一轮报过事件, 下一轮 Wait 开头要重新武装。**必须挂在显式链表上**: 早先的
    // 写法是每轮 Wait 遍历所有 entry 找这个标记, 那等于把刚从 select 那里省下来的
    // O(N) 又请回来 —— 实测 N=1000 时派发成本从 8 µs 上翘到 12.8 µs。
    DBool needRearm;
    DBool onRearm;  // 已经在 rearm 链上 (防重复入链)
    DBool dead;     // 已 Del, 等最后一条完成回来就释放
};

// ov 必须是第一个成员: 完成通知只给回 OVERLAPPED*, 我们靠"它就是 entry 首地址"
// 反推。以后有人往前面插字段, 这条断言会先炸, 不会变成运行期的野指针。
static_assert(offsetof(AfdEntry, ov) == 0, "AfdEntry::ov must be the first member");

struct AfdState
{
    HANDLE iocp;
    HANDLE afds[kAfdPoolSize];
    AfdEntry* buckets[kBuckets];
    AfdEntry* dying;
    AfdEntry* rearm;  // 待重新武装链
    DInt32 count;
    fnNtCreateFile ntCreateFile;
    fnNtDeviceIoControlFile ntDeviceIoControlFile;
};

HANDLE _OpenAfdDevice(AfdState* st)
{
    // \Device\Afd\<任意后缀>: 后缀只是给这个 endpoint 起个名, 内核不校验。
    static WCHAR kName[] = L"\\Device\\Afd\\Dream";
    D_UNICODE_STRING us;
    us.Buffer = kName;
    us.Length = (USHORT)(sizeof(kName) - sizeof(WCHAR));  // 不含结尾 NUL
    us.MaximumLength = us.Length;

    D_OBJECT_ATTRIBUTES oa;
    DStdLib::memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    oa.ObjectName = &us;

    D_IO_STATUS_BLOCK iosb;
    DStdLib::memset(&iosb, 0, sizeof(iosb));
    HANDLE h = NULL;
    D_NTSTATUS s = st->ntCreateFile(&h, SYNCHRONIZE, &oa, &iosb, NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    D_FILE_OPEN, 0, NULL, 0);
    if (!D_NT_SUCCESS(s) || h == NULL) return NULL;
    if (::CreateIoCompletionPort(h, st->iocp, 0, 0) == NULL)
    {
        ::CloseHandle(h);
        return NULL;
    }
    // 完成直接进端口, 不去 set handle 上的 event —— 省一次内核对象操作。
    ::SetFileCompletionNotificationModes(h, FILE_SKIP_SET_EVENT_ON_HANDLE);
    return h;
}

HANDLE _SelectAfdShard(AfdState* st, DInt32 fd)
{
    const DInt32 idx = (DInt32)(((DUInt32)fd >> 2) & (DUInt32)(kAfdPoolSize - 1));
    if (st->afds[idx] != NULL) return st->afds[idx];
    HANDLE h = _OpenAfdDevice(st);
    if (h != NULL)
    {
        st->afds[idx] = h;
        return h;
    }
    return st->afds[0];
}

DInt32 _Bucket(DInt32 fd)
{
    // Windows 的 SOCKET 值通常是 4 的倍数, 直接取低位会撞得厉害 —— 先散一下。
    DUInt32 h = (DUInt32)fd;
    h ^= h >> 8;
    h *= 0x9E3779B1u;
    return (DInt32)((h >> 16) & (kBuckets - 1));
}

AfdEntry* _Find(AfdState* st, DInt32 fd)
{
    for (AfdEntry* e = st->buckets[_Bucket(fd)]; e != NULL; e = e->next)
    {
        if (e->fd == fd) return e;
    }
    return NULL;
}

// D_IO_* -> AFD 事件位。
// DISCONNECT/ABORT/LOCAL_CLOSE 无论要不要读写都订上: 对端关闭要能立刻叫醒调用方,
// 否则一条已断的连接会永远停在"没事件"。
ULONG _ToAfdEvents(DUInt32 ev)
{
    ULONG a = D_AFD_POLL_DISCONNECT | D_AFD_POLL_ABORT | D_AFD_POLL_LOCAL_CLOSE;
    if (ev & DBaseAPI::D_IO_READ) a |= D_AFD_POLL_RECEIVE | D_AFD_POLL_RECEIVE_EXPEDITED | D_AFD_POLL_ACCEPT;
    if (ev & DBaseAPI::D_IO_WRITE) a |= D_AFD_POLL_SEND | D_AFD_POLL_CONNECT_FAIL;
    if (ev & DBaseAPI::D_IO_OOB) a |= D_AFD_POLL_RECEIVE_EXPEDITED;
    return a;
}

// AFD 事件位 -> D_IO_*。
DUInt32 _FromAfdEvents(ULONG a)
{
    DUInt32 ev = 0;
    if (a & (D_AFD_POLL_RECEIVE | D_AFD_POLL_RECEIVE_EXPEDITED | D_AFD_POLL_ACCEPT)) ev |= DBaseAPI::D_IO_READ;
    if (a & D_AFD_POLL_RECEIVE_EXPEDITED) ev |= DBaseAPI::D_IO_OOB;
    if (a & D_AFD_POLL_SEND) ev |= DBaseAPI::D_IO_WRITE;
    if (a & D_AFD_POLL_DISCONNECT) ev |= DBaseAPI::D_IO_READ | DBaseAPI::D_IO_HANGUP;
    if (a & D_AFD_POLL_LOCAL_CLOSE) ev |= DBaseAPI::D_IO_HANGUP;
    if (a & (D_AFD_POLL_ABORT | D_AFD_POLL_CONNECT_FAIL))
    {
        // 连接失败/被 RST: select 会把它同时放进 writefds 与 exceptfds, 上层是靠
        // "可写了 -> 去 getsockopt(SO_ERROR)" 判成败的。这里照同样口径给出 WRITE,
        // 否则一次失败的 connect 会没人来收。
        ev |= DBaseAPI::D_IO_ERROR | DBaseAPI::D_IO_WRITE;
    }
    return ev;
}

// 取基础句柄: LSP 包过的 socket, 用户态句柄不是内核的 AFD 端点。
SOCKET _BaseHandle(SOCKET s)
{
    SOCKET base = INVALID_SOCKET;
    DWORD got = 0;
    if (::WSAIoctl(s, D_SIO_BASE_HANDLE, NULL, 0, &base, sizeof(base), &got, NULL, NULL) == 0 && base != INVALID_SOCKET)
        return base;
    base = INVALID_SOCKET;
    got = 0;
    if (::WSAIoctl(s, D_SIO_BSP_HANDLE_POLL, NULL, 0, &base, sizeof(base), &got, NULL, NULL) == 0 &&
        base != INVALID_SOCKET)
        return base;
    // 两个 ioctl 都不认: 多数 LSP 是 IFS 的, 原句柄本身就是内核端点, 直接拿它试。
    // 真不行的话 _Submit 会失败, Add 返 false, 由 DAPI_IO.cpp 决定退回 select。
    return s;
}

// 往内核提交一次 poll。失败返 false (entry 保持 pending=false)。
DBool _Submit(AfdState* st, AfdEntry* e)
{
    DStdLib::memset(&e->ov, 0, sizeof(e->ov));
    e->info.Timeout.QuadPart = 0x7FFFFFFFFFFFFFFFLL;  // 无限, 超时由 IOCP 那侧控
    e->info.NumberOfHandles = 1;
    e->info.Exclusive = 0;
    e->info.Handles[0].Handle = (HANDLE)e->base;
    e->info.Handles[0].Events = _ToAfdEvents(e->events);
    e->info.Handles[0].Status = 0;

    D_IO_STATUS_BLOCK* iosb = (D_IO_STATUS_BLOCK*)&e->ov.Internal;
    iosb->Status = D_STATUS_PENDING;
    D_NTSTATUS s = st->ntDeviceIoControlFile(e->afd, NULL, NULL, &e->ov, iosb, D_IOCTL_AFD_POLL, &e->info,
                                             sizeof(e->info), &e->info, sizeof(e->info));
    if (s == D_STATUS_PENDING || D_NT_SUCCESS(s))
    {
        e->pending = true;
        e->needRearm = false;
        return true;
    }
    e->pending = false;
    return false;
}

DVoid _MarkRearm(AfdState* st, AfdEntry* e)
{
    e->needRearm = true;
    if (e->onRearm) return;
    e->onRearm = true;
    e->rearmNext = st->rearm;
    st->rearm = e;
}

// 从 rearm 链上摘掉 (Del/Destroy 释放 entry 之前必须做, 否则链上留野指针)。
DVoid _UnlinkRearm(AfdState* st, AfdEntry* e)
{
    if (!e->onRearm) return;
    AfdEntry** pp = &st->rearm;
    while (*pp != NULL)
    {
        if (*pp == e)
        {
            *pp = e->rearmNext;
            break;
        }
        pp = &(*pp)->rearmNext;
    }
    e->onRearm = false;
    e->rearmNext = NULL;
}

DVoid _ReapDying(AfdState* st, AfdEntry* e)
{
    AfdEntry** pp = &st->dying;
    while (*pp != NULL)
    {
        if (*pp == e)
        {
            *pp = e->next;
            DFREE(e);
            return;
        }
        pp = &(*pp)->next;
    }
}
}  // namespace

namespace _DAPI_Afd
{
DVoid* Create()
{
    HMODULE nt = ::GetModuleHandleW(L"ntdll.dll");
    if (nt == NULL) return NULL;
    fnNtCreateFile create = (fnNtCreateFile)::GetProcAddress(nt, "NtCreateFile");
    fnNtDeviceIoControlFile ioctl = (fnNtDeviceIoControlFile)::GetProcAddress(nt, "NtDeviceIoControlFile");
    if (create == NULL || ioctl == NULL) return NULL;

    AfdState* st = (AfdState*)DALLOC(sizeof(AfdState));
    if (st == NULL) return NULL;
    DStdLib::memset(st, 0, sizeof(*st));
    st->ntCreateFile = create;
    st->ntDeviceIoControlFile = ioctl;

    st->iocp = ::CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    if (st->iocp == NULL)
    {
        DFREE(st);
        return NULL;
    }
    st->afds[0] = _OpenAfdDevice(st);
    if (st->afds[0] == NULL)
    {
        ::CloseHandle(st->iocp);
        DFREE(st);
        return NULL;
    }
    return st;
}

DVoid Destroy(DVoid* stv)
{
    AfdState* st = (AfdState*)stv;
    if (st == NULL) return;
    st->rearm = NULL;
    for (DInt32 i = 0; i < kBuckets; ++i)
    {
        AfdEntry* e = st->buckets[i];
        while (e != NULL)
        {
            AfdEntry* n = e->next;
            e->onRearm = false;
            e->rearmNext = NULL;
            if (e->pending)
            {
                e->dead = true;
                e->next = st->dying;
                st->dying = e;
            }
            else
            {
                DFREE(e);
            }
            e = n;
        }
        st->buckets[i] = NULL;
    }
    st->count = 0;
    // 直接关闭各分片 AFD 句柄: 内核一次性取消该 FILE_OBJECT 上的全部挂起 IRP 并投递完成包, 无需 N 次 CancelIoEx!
    for (DInt32 s = 0; s < kAfdPoolSize; ++s)
    {
        if (st->afds[s] != NULL)
        {
            ::CloseHandle(st->afds[s]);
            st->afds[s] = NULL;
        }
    }
    // 批量排干已回来的完成包, 再关闭 IOCP 并释放剩余 dying 项。
    for (DInt32 guard = 0; st->dying != NULL && guard < 4096; ++guard)
    {
        OVERLAPPED_ENTRY ents[64];
        ULONG got = 0;
        if (!::GetQueuedCompletionStatusEx(st->iocp, ents, 64, &got, 50, FALSE) || got == 0) break;
        for (ULONG j = 0; j < got; ++j)
        {
            if (ents[j].lpOverlapped == NULL) continue;
            _ReapDying(st, (AfdEntry*)ents[j].lpOverlapped);
        }
    }
    if (st->iocp != NULL) ::CloseHandle(st->iocp);
    while (st->dying != NULL)
    {
        AfdEntry* n = st->dying->next;
        DFREE(st->dying);
        st->dying = n;
    }
    DFREE(st);
}

DBool Add(DVoid* stv, DInt32 fd, DUInt32 events, DVoid* ud)
{
    AfdState* st = (AfdState*)stv;
    if (st == NULL || D_FD_INVALID(fd)) return false;
    if (_Find(st, fd) != NULL) return false;  // 重复 Add: 与 epoll_ctl(ADD) 同样拒
    SOCKET base = _BaseHandle((SOCKET)fd);
    if (base == INVALID_SOCKET) return false;  // 不是 socket / LSP 不给基础句柄

    AfdEntry* e = (AfdEntry*)DALLOC(sizeof(AfdEntry));
    if (e == NULL) return false;
    DStdLib::memset(e, 0, sizeof(*e));
    e->afd = _SelectAfdShard(st, fd);
    e->fd = fd;
    e->base = base;
    e->events = events;
    e->ud = ud;
    if (!_Submit(st, e))
    {
        DFREE(e);
        return false;
    }
    DInt32 b = _Bucket(fd);
    e->next = st->buckets[b];
    st->buckets[b] = e;
    st->count++;
    return true;
}

DBool Mod(DVoid* stv, DInt32 fd, DUInt32 events, DVoid* ud)
{
    AfdState* st = (AfdState*)stv;
    if (st == NULL || D_FD_INVALID(fd)) return false;
    AfdEntry* e = _Find(st, fd);
    if (e == NULL) return false;
    e->events = events;
    e->ud = ud;
    // 已挂在内核里的那次 poll 订的是旧事件集 —— 撤掉重发。撤销的完成稍后回来,
    // Wait 里按 pending/needRearm 状态识别, 不会重复派发。
    if (e->pending)
    {
        // 撤掉旧的。**不能在这里把 pending 清掉** —— 那条完成 (带 STATUS_CANCELLED)
        // 还在队列里没被收走, 清了之后若紧接着来一次 Del, 就会按"没有未决 IO"把
        // entry 直接释放, 完成回来时踩空。让 Wait 收到那条完成时再翻 pending,
        // 顺带按 needRearm 重发。
        ::CancelIoEx(e->afd, &e->ov);
        _MarkRearm(st, e);
        return true;
    }
    return _Submit(st, e);
}

DBool Del(DVoid* stv, DInt32 fd)
{
    AfdState* st = (AfdState*)stv;
    if (st == NULL || D_FD_INVALID(fd)) return false;
    DInt32 b = _Bucket(fd);
    AfdEntry** pp = &st->buckets[b];
    while (*pp != NULL)
    {
        if ((*pp)->fd == fd)
        {
            AfdEntry* e = *pp;
            *pp = e->next;
            st->count--;
            _UnlinkRearm(st, e);
            if (e->pending)
            {
                // 完成还会回来一次 (STATUS_CANCELLED), 它带着指向 e 的 OVERLAPPED,
                // 所以不能现在释放 —— 挂 dying 链, 等那条完成到了再放。
                ::CancelIoEx(e->afd, &e->ov);
                e->dead = true;
                e->next = st->dying;
                st->dying = e;
            }
            else
            {
                DFREE(e);
            }
            return true;
        }
        pp = &(*pp)->next;
    }
    return false;
}

DInt32 Wait(DVoid* stv, DBaseAPI::DIOPollEvent* out, DInt32 maxOut, DInt32 timeoutMs)
{
    AfdState* st = (AfdState*)stv;
    if (st == NULL || out == NULL || maxOut <= 0) return -1;

    DInt64 deadline = (timeoutMs > 0) ? (DBaseAPI::MonotonicMs() + (DInt64)timeoutMs) : 0;
    for (;;)
    {
        // 1) 先给上一轮报过事件的 fd 重新武装。放在这里而不是派发前, 是因为调用方的
        //    回调此刻已经跑完 (它多半把 socket 读干净了), 这时武装才不会立刻空转一次。
        //    只走 rearm 链 —— 成本跟"上一轮有几个就绪"成正比, 跟总共挂了多少 fd 无关。
        DInt32 syncErrCount = 0;
        {
            AfdEntry* e = st->rearm;
            st->rearm = NULL;
            while (e != NULL)
            {
                AfdEntry* next = e->rearmNext;
                e->onRearm = false;
                e->rearmNext = NULL;
                if (!e->pending && e->needRearm && !e->dead)
                {
                    if (!_Submit(st, e))
                    {
                        // 同步重武装失败 (句柄失效或内核资源不足): 显式上报 D_IO_ERROR, 防止静默丢事件卡死连接!
                        if (syncErrCount < maxOut)
                        {
                            out[syncErrCount].fd = -1;
                            out[syncErrCount].events = DBaseAPI::D_IO_ERROR;
                            out[syncErrCount].ud = e->ud;
                            ++syncErrCount;
                            e->needRearm = false;
                        }
                        else
                        {
                            _MarkRearm(st, e);
                        }
                    }
                }
                e = next;
            }
        }
        if (syncErrCount > 0) return syncErrCount;

        // 2) 收完成。一次取一批 —— 这是相对 select 的关键: 成本只跟"就绪的个数"有关,
        //    跟挂了多少 fd 无关。
        const DInt32 kMaxBatch = 64;
        OVERLAPPED_ENTRY ents[kMaxBatch];
        ULONG got = 0;
        DInt32 want = maxOut < kMaxBatch ? maxOut : kMaxBatch;
        DWORD to = INFINITE;
        if (timeoutMs == 0)
        {
            to = 0;
        }
        else if (timeoutMs > 0)
        {
            DInt64 rem = deadline - DBaseAPI::MonotonicMs();
            if (rem < 0) rem = 0;
            to = (DWORD)rem;
        }
        if (!::GetQueuedCompletionStatusEx(st->iocp, ents, (ULONG)want, &got, to, FALSE))
        {
            DWORD err = ::GetLastError();
            if (err == WAIT_TIMEOUT) return 0;
            return -1;
        }

        DInt32 n = 0;
        for (ULONG i = 0; i < got; ++i)
        {
            if (ents[i].lpOverlapped == NULL) continue;
            AfdEntry* e = (AfdEntry*)ents[i].lpOverlapped;
            e->pending = false;

            if (e->dead)
            {
                _ReapDying(st, e);  // Del 撤掉的那条完成回来了, 现在才能安全释放
                continue;
            }

            D_IO_STATUS_BLOCK* iosb = (D_IO_STATUS_BLOCK*)&e->ov.Internal;
            if (iosb->Status == D_STATUS_CANCELLED)
            {
                // Mod 撤掉的那条。pending 上面刚翻成 false, 此刻 entry 是"干净"的,
                // 挂入 rearm 链由下一轮循环开头按新事件集重发。本轮不报事件。
                _MarkRearm(st, e);
                continue;
            }
            if (!D_NT_SUCCESS(iosb->Status))
            {
                // poll 本身失败: 当成错误报给调用方, 让它自己去关 fd。
                out[n].fd = -1;
                out[n].events = DBaseAPI::D_IO_ERROR;
                out[n].ud = e->ud;
                ++n;
                e->needRearm = false;  // 不再武装, 等调用方 Del
                continue;
            }
            if (e->info.NumberOfHandles == 0)
            {
                _MarkRearm(st, e);  // 没事件 (理论上不该出现), 重新挂上
                continue;
            }
            DUInt32 ev = _FromAfdEvents(e->info.Handles[0].Events);
            ev &= (e->events | DBaseAPI::D_IO_ERROR | DBaseAPI::D_IO_HANGUP);
            if (ev == 0)
            {
                _MarkRearm(st, e);
                continue;
            }
            out[n].fd = -1;
            out[n].events = ev;
            out[n].ud = e->ud;
            ++n;
            _MarkRearm(st, e);  // 水平触发: 派发完再武装 (见文件抬头 1))
        }
        if (n > 0 || got == 0) return n;
        // 整批完成全是内部撤销 (Mod/Del 的 STATUS_CANCELLED), 回顶重发并按剩余超时继续等
    }
}

DInt32 Count(DVoid* stv)
{
    AfdState* st = (AfdState*)stv;
    return (st != NULL) ? st->count : 0;
}
}  // namespace _DAPI_Afd

#endif  // BUILD_FOR_WINDOWS
