//
//  DAPI_IOCP.h — Windows 的 IOCP + \Device\Afd 轮询后端 (R3.1) 的私有接口。
//
//  **只给 Base/DAPI_IO.cpp 包含**, 不进 PublicHeaders.list, 不对外。
//
//  为什么存在: Windows 没有 epoll。原来的后端是 select(), 每轮要重建三个 fd_set
//  (O(N) 写) + 内核线性扫 (O(N)) + 回来再线性扫找就绪位 (O(N))。实测挂 1000 个
//  空闲 fd 时派发一个事件要 443 µs, 同机 Linux/epoll 是 2.5 µs 且与 N 无关
//  (见 runtime design notes 的 dispatch1 @N=k)。这不是常数因子问题, 换数据结构改不
//  了量级, 只能换 API。
//
//  为什么不是 WSAPoll: 它内核侧仍是 O(N), 只省掉用户态重建 fd_set; 而且 Win10
//  2004 之前不上报失败的 connect —— CLI HTTP client 连不上时会从"立刻退出码 7"变成"挂到超时"。
//
//  为什么是 \Device\Afd: 这是 Windows 上唯一能拿到"就绪通知 + IOCP 规模"的路子,
//  libuv / Rust 的 mio / Go 的 netpoll 在 Windows 上走的都是它。代价是用了 ntdll
//  的未公开接口 (NtCreateFile 开 \Device\Afd + NtDeviceIoControlFile 发
//  IOCTL_AFD_POLL)。开工前先用独立探针在本机验过四件事: 设备能开并挂上 IOCP、
//  SIO_BASE_HANDLE 能取基础句柄、对端发数据能收到 AFD_POLL_RECEIVE、连不存在的端口
//  能收到 AFD_POLL_CONNECT_FAIL (WSAPoll 漏的正是最后这个)。
//
//  失败即回退: Create() 返 NULL 时 DAPI_IO.cpp 继续用 select 后端。最坏情况是
//  "没变快", 不会是"坏了"。
//
#pragma once

#include "DConfig.h"
#include "DTypes.h"

#if defined(BUILD_FOR_WINDOWS)

#include "Base/DAPI.h"

namespace _DAPI_Afd
{
// 建后端。NULL = 本机用不了 (设备打不开 / 挂不上完成端口), 调用方回退 select。
DVoid* Create();
DVoid Destroy(DVoid* st);

// 语义与 epoll_ctl 一致: Add 关联 ud, Mod 整体替换 events 与 ud, Del 摘掉。
// fd 必须是 socket —— AFD 只认 socket (Windows 的 select 同样只收 socket, 故无回退)。
DBool Add(DVoid* st, DInt32 fd, DUInt32 events, DVoid* ud);
DBool Mod(DVoid* st, DInt32 fd, DUInt32 events, DVoid* ud);
DBool Del(DVoid* st, DInt32 fd);

// 与 DBaseAPI::IOPollerWait 同语义: timeoutMs <0 阻塞, 0 立即返, >0 毫秒。
// 返填进 out 的事件数; <0 = 失败。
DInt32 Wait(DVoid* st, DBaseAPI::DIOPollEvent* out, DInt32 maxOut, DInt32 timeoutMs);

// 当前挂着多少 fd (给 DAPI_IO.cpp 的容量守卫用; AFD 后端本身没有 FD_SETSIZE 上限)。
DInt32 Count(DVoid* st);
}  // namespace _DAPI_Afd

#endif  // BUILD_FOR_WINDOWS
