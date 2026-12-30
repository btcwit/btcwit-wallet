//
//  DIOErr.h — 异步 IO 的统一错误码空间 (R3.11)。
//
//  Author: BTCWit Contributors
//
//  为什么要有这个: 之前树上三套语义并存 ——
//    · `DAsyncTcpConn::CoRead`  返 字节数 / 0=FIN / -1=错 / -2=超时  (说不出错在哪)
//    · `DAsyncFile::CoRead`     返 字节数 / -errno (Windows 上是 -GetLastError())
//    · `CoConnect*`             返 DBool, 细节要另找地方问
//  调用方要么只能判"失败了", 要么得自己分平台翻译 errno。libuv 早就把这件事收成
//  一个负数空间 (uv_errno), 这里做同一件事。
//
//  约定:
//    · **≥ 0 永远是成功** (字节数 / 条目数 / 0)。所有错误都是负数。
//    · **与老代码天然兼容**: -1 = 未归类的错误, -2 = 超时 —— 这两个正是历史上
//      `CoRead` 的返回值, 值不变。其余具体错误一律 ≤ -3。于是既有的
//      `if (n < 0)` / `if (n == -2)` 判断继续成立, 新代码才需要去区分具体码。
//      (这不是巧合, 是照着老约定挑的编号 —— 换错误码不该逼着所有调用方一起改。)
//    · 平台错误 (errno / GetLastError / WSAGetLastError) 一律经 `DIOErrFromPosix`
//      / `DIOErrFromWin32` 映射进来, 上层不再直接读平台错误号。
//
#pragma once

#include "DConfig.h"
#include "DTypes.h"

// ----------------------------------------------------------------------------
// 统一错误码。数值本身是公开契约 (会被存进结构体 / 打进日志), 只许在末尾追加,
// 不许改已有的值。
// ----------------------------------------------------------------------------
enum
{
    D_IOERR_OK = 0,

    D_IOERR_UNKNOWN = -1,   // 没归类的失败 (也是老 CoRead 的 "-1 = 错")
    D_IOERR_TIMEDOUT = -2,  // 超时 (老 CoRead 的 "-2 = 超时", 值特意不变)

    // ---- 连接相关 ----
    D_IOERR_CANCELED = -3,       // 被主动取消 / loop 停了
    D_IOERR_CONNREFUSED = -4,    // ECONNREFUSED
    D_IOERR_CONNRESET = -5,      // ECONNRESET
    D_IOERR_CONNABORTED = -6,    // ECONNABORTED
    D_IOERR_HOSTUNREACH = -7,    // EHOSTUNREACH
    D_IOERR_NETUNREACH = -8,     // ENETUNREACH
    D_IOERR_NETDOWN = -9,        // ENETDOWN
    D_IOERR_NOTCONN = -10,       // ENOTCONN
    D_IOERR_ISCONN = -11,        // EISCONN
    D_IOERR_ALREADY = -12,       // EALREADY
    D_IOERR_SHUTDOWN = -13,      // ESHUTDOWN / 本端已 shutdown
    D_IOERR_PIPE = -14,          // EPIPE — 往已关闭的对端写
    D_IOERR_ADDRINUSE = -15,     // EADDRINUSE
    D_IOERR_ADDRNOTAVAIL = -16,  // EADDRNOTAVAIL
    D_IOERR_AFNOSUPPORT = -17,   // EAFNOSUPPORT
    D_IOERR_NOTSOCK = -18,       // ENOTSOCK
    D_IOERR_MSGSIZE = -19,       // EMSGSIZE

    // ---- 文件 / 通用 ----
    D_IOERR_AGAIN = -20,        // EAGAIN / EWOULDBLOCK (非阻塞下没数据)
    D_IOERR_INTR = -21,         // EINTR
    D_IOERR_INVAL = -22,        // EINVAL
    D_IOERR_ACCES = -23,        // EACCES
    D_IOERR_PERM = -24,         // EPERM
    D_IOERR_NOENT = -25,        // ENOENT
    D_IOERR_EXIST = -26,        // EEXIST
    D_IOERR_ISDIR = -27,        // EISDIR
    D_IOERR_NOTDIR = -28,       // ENOTDIR
    D_IOERR_NOTEMPTY = -29,     // ENOTEMPTY
    D_IOERR_MFILE = -30,        // EMFILE / ENFILE — 句柄用尽
    D_IOERR_NOMEM = -31,        // ENOMEM
    D_IOERR_NOSPC = -32,        // ENOSPC — 磁盘满
    D_IOERR_ROFS = -33,         // EROFS
    D_IOERR_BUSY = -34,         // EBUSY
    D_IOERR_NAMETOOLONG = -35,  // ENAMETOOLONG
    D_IOERR_LOOP = -36,         // ELOOP
    D_IOERR_XDEV = -37,         // EXDEV
    D_IOERR_FBIG = -38,         // EFBIG
    D_IOERR_IO = -39,           // EIO
    D_IOERR_BADF = -40,         // EBADF
    D_IOERR_RANGE = -41,        // ERANGE

    // ---- 没有对应 errno 的, Dream 自己的 ----
    D_IOERR_DNS = -50,    // 域名解析失败
    D_IOERR_TLS = -51,    // TLS 握手 / 证书校验失败
    D_IOERR_PROXY = -52,  // 代理协商失败 (SOCKS / CONNECT)
    D_IOERR_PROTO = -53,  // 协议层解析失败 (对端发的东西不合规)
    D_IOERR_EOF = -54,    // 需要更多数据却已到末尾 (注意: socket 的正常 FIN 是返 0, 不是这个)
};

// 平台错误 → 统一码。认不出的一律 D_IOERR_UNKNOWN。
// 传 0 (即"其实没出错") 也返 D_IOERR_UNKNOWN —— 调用方不该拿一个没错的错误号来问。
DAPI DInt32 DIOErrFromPosix(DInt32 posixErrno);
DAPI DInt32 DIOErrFromWin32(DUInt32 win32OrWsaError);

// 平台**原生**错误号 (SO_ERROR / errno / GetLastError / WSAGetLastError 拿到的那个)
// -> 统一码。Windows 走 Win32/WSA 表, 其它平台走 errno 表。
// 存在的理由: 调用方常常只是"手上有个平台错误号", 不该由它去分平台挑映射函数 ——
// 挑错了就静默变成 EUNKNOWN (Windows 上的 WSAECONNREFUSED 是 10061, 拿 errno 表查
// 当然查不到)。
DAPI DInt32 DIOErrFromNative(DInt32 nativeErr);

// 取当前平台的"最后一次错误"并映射 (Win: WSAGetLastError 优先, 为 0 时用
// GetLastError; POSIX: errno)。socket 调用失败后直接用这个。
DAPI DInt32 DIOErrFromLast();

// "ECONNREFUSED" 这样的短名, 给日志 / 断言用。未知码返 "EUNKNOWN"。
DAPI const char* DIOErrName(DInt32 err);
// 一句人话。未知码返 "unknown error"。
DAPI const char* DIOErrStr(DInt32 err);
