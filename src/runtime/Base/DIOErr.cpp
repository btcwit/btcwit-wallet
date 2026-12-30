//
//  DIOErr.cpp — 统一错误码的平台映射与名字表 (R3.11)。
//
//  Author: BTCWit Contributors
//
//  两张表: POSIX errno → 统一码, Win32/WSA → 统一码。写成 switch 而不是数组,
//  因为两边的错误号都是稀疏且平台相关的 (Windows 的 WSAE* 在 10000+)。
//
#include "Base/DIOErr.h"
// 两边的错误号常量 (Win: WSAE* / ERROR_*; POSIX: <errno.h> 的 E* 与 errno) 都从 DAPI 平台门面取,
// 不直接 include 系统头 (Base 三大目标 ①②, check_layers.sh R8)。
#include "Base/DAPI_Native.h"

DInt32 DIOErrFromPosix(DInt32 e)
{
    if (e == 0) return D_IOERR_UNKNOWN;
#if !defined(BUILD_FOR_WINDOWS)
    switch (e)
    {
        case ECONNREFUSED:
            return D_IOERR_CONNREFUSED;
        case ECONNRESET:
            return D_IOERR_CONNRESET;
        case ECONNABORTED:
            return D_IOERR_CONNABORTED;
        case EHOSTUNREACH:
            return D_IOERR_HOSTUNREACH;
        case ENETUNREACH:
            return D_IOERR_NETUNREACH;
        case ENETDOWN:
            return D_IOERR_NETDOWN;
        case ENOTCONN:
            return D_IOERR_NOTCONN;
        case EISCONN:
            return D_IOERR_ISCONN;
        case EALREADY:
            return D_IOERR_ALREADY;
        case EINPROGRESS:
            return D_IOERR_ALREADY;
#if defined(ENETRESET)
        case ENETRESET:
            return D_IOERR_CONNRESET;
#endif
#if defined(ENOBUFS)
        case ENOBUFS:
            return D_IOERR_NOMEM;
#endif
        case EPIPE:
            return D_IOERR_PIPE;
        case EADDRINUSE:
            return D_IOERR_ADDRINUSE;
        case EADDRNOTAVAIL:
            return D_IOERR_ADDRNOTAVAIL;
        case EAFNOSUPPORT:
            return D_IOERR_AFNOSUPPORT;
        case ENOTSOCK:
            return D_IOERR_NOTSOCK;
        case EMSGSIZE:
            return D_IOERR_MSGSIZE;
        case ETIMEDOUT:
            return D_IOERR_TIMEDOUT;
        case ECANCELED:
            return D_IOERR_CANCELED;
        case EAGAIN:
            return D_IOERR_AGAIN;
#if defined(EWOULDBLOCK) && EWOULDBLOCK != EAGAIN
        case EWOULDBLOCK:
            return D_IOERR_AGAIN;
#endif
        case EINTR:
            return D_IOERR_INTR;
        case EINVAL:
            return D_IOERR_INVAL;
        case EACCES:
            return D_IOERR_ACCES;
        case EPERM:
            return D_IOERR_PERM;
        case ENOENT:
            return D_IOERR_NOENT;
        case EEXIST:
            return D_IOERR_EXIST;
        case EISDIR:
            return D_IOERR_ISDIR;
        case ENOTDIR:
            return D_IOERR_NOTDIR;
        case ENOTEMPTY:
            return D_IOERR_NOTEMPTY;
        case EMFILE:
            return D_IOERR_MFILE;
        case ENFILE:
            return D_IOERR_MFILE;
        case ENOMEM:
            return D_IOERR_NOMEM;
        case ENOSPC:
            return D_IOERR_NOSPC;
        case EROFS:
            return D_IOERR_ROFS;
        case EBUSY:
            return D_IOERR_BUSY;
        case ENAMETOOLONG:
            return D_IOERR_NAMETOOLONG;
        case ELOOP:
            return D_IOERR_LOOP;
        case EXDEV:
            return D_IOERR_XDEV;
        case EFBIG:
            return D_IOERR_FBIG;
        case EIO:
            return D_IOERR_IO;
        case EBADF:
            return D_IOERR_BADF;
        case ERANGE:
            return D_IOERR_RANGE;
#if defined(ESHUTDOWN)
        case ESHUTDOWN:
            return D_IOERR_SHUTDOWN;
#endif
        default:
            return D_IOERR_UNKNOWN;
    }
#else
    // Windows 上也可能拿到 CRT errno (少数走 C 语义的路径)。只映射两边同号的那几个。
    switch (e)
    {
        case 1:
            return D_IOERR_PERM;  // EPERM
        case 2:
            return D_IOERR_NOENT;  // ENOENT
        case 4:
            return D_IOERR_INTR;  // EINTR
        case 5:
            return D_IOERR_IO;  // EIO
        case 9:
            return D_IOERR_BADF;  // EBADF
        case 11:
            return D_IOERR_AGAIN;  // EAGAIN
        case 12:
            return D_IOERR_NOMEM;  // ENOMEM
        case 13:
            return D_IOERR_ACCES;  // EACCES
        case 16:
            return D_IOERR_BUSY;  // EBUSY
        case 17:
            return D_IOERR_EXIST;  // EEXIST
        case 18:
            return D_IOERR_XDEV;  // EXDEV
        case 20:
            return D_IOERR_NOTDIR;  // ENOTDIR
        case 21:
            return D_IOERR_ISDIR;  // EISDIR
        case 22:
            return D_IOERR_INVAL;  // EINVAL
        case 23:
            return D_IOERR_MFILE;  // ENFILE
        case 24:
            return D_IOERR_MFILE;  // EMFILE
        case 27:
            return D_IOERR_FBIG;  // EFBIG
        case 28:
            return D_IOERR_NOSPC;  // ENOSPC
        case 30:
            return D_IOERR_ROFS;  // EROFS
        case 32:
            return D_IOERR_PIPE;  // EPIPE
        case 34:
            return D_IOERR_RANGE;  // ERANGE
        case 38:
            return D_IOERR_NAMETOOLONG;  // ENAMETOOLONG (MSVC)
        case 41:
            return D_IOERR_NOTEMPTY;  // ENOTEMPTY (MSVC)
        case 100:
            return D_IOERR_ADDRINUSE;  // EADDRINUSE
        case 101:
            return D_IOERR_ADDRNOTAVAIL;  // EADDRNOTAVAIL
        case 102:
            return D_IOERR_AFNOSUPPORT;  // EAFNOSUPPORT
        case 103:
            return D_IOERR_ALREADY;  // EALREADY
        case 105:
            return D_IOERR_CANCELED;  // ECANCELED
        case 106:
            return D_IOERR_CONNABORTED;  // ECONNABORTED
        case 107:
            return D_IOERR_CONNREFUSED;  // ECONNREFUSED
        case 108:
            return D_IOERR_CONNRESET;  // ECONNRESET
        case 110:
            return D_IOERR_HOSTUNREACH;  // EHOSTUNREACH
        case 112:
            return D_IOERR_ALREADY;  // EINPROGRESS
        case 113:
            return D_IOERR_ISCONN;  // EISCONN
        case 114:
            return D_IOERR_LOOP;  // ELOOP
        case 115:
            return D_IOERR_MSGSIZE;  // EMSGSIZE
        case 116:
            return D_IOERR_NETDOWN;  // ENETDOWN
        case 117:
            return D_IOERR_CONNRESET;  // ENETRESET
        case 118:
            return D_IOERR_NETUNREACH;  // ENETUNREACH
        case 119:
            return D_IOERR_NOMEM;  // ENOBUFS
        case 126:
            return D_IOERR_NOTCONN;  // ENOTCONN
        case 128:
            return D_IOERR_NOTSOCK;  // ENOTSOCK
        case 138:
            return D_IOERR_TIMEDOUT;  // ETIMEDOUT
        case 140:
            return D_IOERR_AGAIN;  // EWOULDBLOCK
        default:
            return D_IOERR_UNKNOWN;
    }
#endif
}

DInt32 DIOErrFromWin32(DUInt32 e)
{
    if (e == 0) return D_IOERR_UNKNOWN;
#if defined(BUILD_FOR_WINDOWS)
    switch (e)
    {
        // ---- WinSock (10000+) ----
        case WSAEINTR:
            return D_IOERR_INTR;
        case WSAEBADF:
            return D_IOERR_BADF;
        case WSAEACCES:
            return D_IOERR_ACCES;
        case WSAEINVAL:
            return D_IOERR_INVAL;
        case WSAEMFILE:
            return D_IOERR_MFILE;
        case WSAEWOULDBLOCK:
            return D_IOERR_AGAIN;
        case WSAEINPROGRESS:
            return D_IOERR_ALREADY;
        case WSAEALREADY:
            return D_IOERR_ALREADY;
        case WSAENOTSOCK:
            return D_IOERR_NOTSOCK;
        case WSAEMSGSIZE:
            return D_IOERR_MSGSIZE;
        case WSAEAFNOSUPPORT:
            return D_IOERR_AFNOSUPPORT;
        case WSAEADDRINUSE:
            return D_IOERR_ADDRINUSE;
        case WSAEADDRNOTAVAIL:
            return D_IOERR_ADDRNOTAVAIL;
        case WSAENETDOWN:
            return D_IOERR_NETDOWN;
        case WSAENETUNREACH:
            return D_IOERR_NETUNREACH;
        case WSAENETRESET:
            return D_IOERR_CONNRESET;
        case WSAECONNABORTED:
            return D_IOERR_CONNABORTED;
        case WSAECONNRESET:
            return D_IOERR_CONNRESET;
        case WSAENOBUFS:
            return D_IOERR_NOMEM;
        case WSAEISCONN:
            return D_IOERR_ISCONN;
        case WSAENOTCONN:
            return D_IOERR_NOTCONN;
        case WSAESHUTDOWN:
            return D_IOERR_SHUTDOWN;
        case WSAETIMEDOUT:
            return D_IOERR_TIMEDOUT;
        case WSAECONNREFUSED:
            return D_IOERR_CONNREFUSED;
        case WSAELOOP:
            return D_IOERR_LOOP;
        case WSAENAMETOOLONG:
            return D_IOERR_NAMETOOLONG;
        case WSAEHOSTUNREACH:
            return D_IOERR_HOSTUNREACH;
        case WSAENOTEMPTY:
            return D_IOERR_NOTEMPTY;
        case WSAECANCELLED:
            return D_IOERR_CANCELED;
        case WSAHOST_NOT_FOUND:
            return D_IOERR_DNS;
        case WSATRY_AGAIN:
            return D_IOERR_DNS;
        case WSANO_RECOVERY:
            return D_IOERR_DNS;
        case WSANO_DATA:
            return D_IOERR_DNS;

        // ---- Win32 (文件族) ----
        case ERROR_FILE_NOT_FOUND:
            return D_IOERR_NOENT;
        case ERROR_PATH_NOT_FOUND:
            return D_IOERR_NOENT;
        case ERROR_TOO_MANY_OPEN_FILES:
            return D_IOERR_MFILE;
        case ERROR_ACCESS_DENIED:
            return D_IOERR_ACCES;
        case ERROR_INVALID_HANDLE:
            return D_IOERR_BADF;
        case ERROR_NOT_ENOUGH_MEMORY:
            return D_IOERR_NOMEM;
        case ERROR_OUTOFMEMORY:
            return D_IOERR_NOMEM;
        case ERROR_WRITE_PROTECT:
            return D_IOERR_ROFS;
        case ERROR_SHARING_VIOLATION:
            return D_IOERR_BUSY;
        case ERROR_LOCK_VIOLATION:
            return D_IOERR_BUSY;
        case ERROR_HANDLE_DISK_FULL:
            return D_IOERR_NOSPC;
        case ERROR_DISK_FULL:
            return D_IOERR_NOSPC;
        case ERROR_FILE_EXISTS:
            return D_IOERR_EXIST;
        case ERROR_ALREADY_EXISTS:
            return D_IOERR_EXIST;
        case ERROR_DIR_NOT_EMPTY:
            return D_IOERR_NOTEMPTY;
        case ERROR_DIRECTORY:
            return D_IOERR_NOTDIR;
        case ERROR_INVALID_PARAMETER:
            return D_IOERR_INVAL;
        case ERROR_BROKEN_PIPE:
            return D_IOERR_PIPE;
        case ERROR_NO_DATA:
            return D_IOERR_PIPE;
        case ERROR_OPERATION_ABORTED:
            return D_IOERR_CANCELED;
        case ERROR_NOT_SAME_DEVICE:
            return D_IOERR_XDEV;
        case ERROR_BUFFER_OVERFLOW:
            return D_IOERR_NAMETOOLONG;
        case ERROR_FILENAME_EXCED_RANGE:
            return D_IOERR_NAMETOOLONG;
        case ERROR_HANDLE_EOF:
            return D_IOERR_EOF;
        case ERROR_INVALID_DRIVE:
            return D_IOERR_NOENT;
        case ERROR_BAD_NETPATH:
            return D_IOERR_NOENT;
        case ERROR_BAD_NET_NAME:
            return D_IOERR_NOENT;
        case ERROR_INVALID_NAME:
            return D_IOERR_INVAL;
        case ERROR_BAD_PATHNAME:
            return D_IOERR_INVAL;
        case ERROR_NEGATIVE_SEEK:
            return D_IOERR_INVAL;
        case ERROR_PRIVILEGE_NOT_HELD:
            return D_IOERR_PERM;
#if defined(ERROR_ELEVATION_REQUIRED)
        case ERROR_ELEVATION_REQUIRED:
            return D_IOERR_PERM;
#endif
        case ERROR_CRC:
            return D_IOERR_IO;
        case ERROR_GEN_FAILURE:
            return D_IOERR_IO;
        case ERROR_IO_DEVICE:
            return D_IOERR_IO;
#if defined(ERROR_CANT_RESOLVE_FILENAME)
        case ERROR_CANT_RESOLVE_FILENAME:
            return D_IOERR_LOOP;
#endif
        case ERROR_INSUFFICIENT_BUFFER:
            return D_IOERR_RANGE;
        case ERROR_MORE_DATA:
            return D_IOERR_MSGSIZE;
        case ERROR_PIPE_BUSY:
            return D_IOERR_BUSY;
        case ERROR_PIPE_NOT_CONNECTED:
            return D_IOERR_PIPE;

        // ---- Win32 网络错误码: WSA* 的**孪生码** ----
        //
        // 同一种网络失败在 Windows 上有两套编号, 拿到哪一套**取决于你走哪个 API**:
        //   普通 socket 调用 (send/recv/WSAGetLastError) → WSAE* (10054 之类)
        //   重叠 I/O / IOCP 完成包 → **Win32 码** (64 / 121 / 1236 之类)
        // 这张表原本只有前一套, 于是走重叠路径的失败全落进 D_IOERR_UNKNOWN,
        // 上层区分不出“连接被重置”跟“不知道为什么挂了”。
        //
        // **这条链是活的**: DAsyncTcp.cpp (:495 / :586 / :620 / :1217 / :1819) 与
        // DAsyncFile.cpp:141 记 m_lastErr 走的就是 DIOErrFromNative / DIOErrFromLast,
        // 而它俩在 Windows 上转手给本函数。
        //
        // 取值逐个对过 Windows SDK 的 shared/winerror.h, 每条的目标码跟它的 WSA
        // 孪生码保持一致 (孪生码已在上面的 WSA 段里)。
        case ERROR_NETNAME_DELETED:  //   64  同 WSAECONNRESET
            return D_IOERR_CONNRESET;
        case ERROR_SEM_TIMEOUT:  //  121  同 WSAETIMEDOUT
            return D_IOERR_TIMEDOUT;
        case ERROR_CONNECTION_REFUSED:  // 1225  同 WSAECONNREFUSED
            return D_IOERR_CONNREFUSED;
        case ERROR_NETWORK_UNREACHABLE:  // 1231  同 WSAENETUNREACH
            return D_IOERR_NETUNREACH;
        case ERROR_HOST_UNREACHABLE:  // 1232  同 WSAEHOSTUNREACH
            return D_IOERR_HOSTUNREACH;
        case ERROR_REQUEST_ABORTED:  // 1235  同 ERROR_OPERATION_ABORTED / WSAECANCELLED
            return D_IOERR_CANCELED;
        case ERROR_CONNECTION_ABORTED:  // 1236  同 WSAECONNABORTED
            return D_IOERR_CONNABORTED;

            // **故意不映射的三个** (宁可落 UNKNOWN, 也不猜):
            //   ERROR_GRACEFUL_DISCONNECT (1226) —— 算 D_IOERR_EOF 还是 D_IOERR_SHUTDOWN?
            //     这是个语义决定, 不是查表得来的, 得先想清楚上层怎么用。
            //   ERROR_PORT_UNREACHABLE    (1234) —— UDP 收到 ICMP 不可达; POSIX 那边是
            //     ECONNREFUSED, 但 Win 上它从 recv 出来跟“连接被拒”不是一回事。
            //   ERROR_NO_SYSTEM_RESOURCES (1450) —— 跟 WSAENOBUFS(→NOMEM) 像, 但它也用于
            //     非内存的内核资源耗尽, 映成 NOMEM 会误导排查。
            // 三条都是“映错了比不映更坏”的类型 —— 要动请先把上层语义想清楚。

        default:
            return D_IOERR_UNKNOWN;
    }
#else
    (DVoid) e;
    return D_IOERR_UNKNOWN;
#endif
}

DInt32 DIOErrFromNative(DInt32 e)
{
    if (e <= 0) return D_IOERR_UNKNOWN;
#if defined(BUILD_FOR_WINDOWS)
    return DIOErrFromWin32((DUInt32)e);
#else
    return DIOErrFromPosix(e);
#endif
}

DInt32 DIOErrFromLast()
{
#if defined(BUILD_FOR_WINDOWS)
    DUInt32 e = (DUInt32)DWinAPI_WSAGetLastError();
    if (e == 0) e = (DUInt32)DWinAPI_GetLastError();
    return DIOErrFromWin32(e);
#else
    return DIOErrFromPosix((DInt32)*DUNIX_API_errno_ptr());
#endif
}

const char* DIOErrName(DInt32 err)
{
    switch (err)
    {
        case D_IOERR_OK:
            return "OK";
        case D_IOERR_UNKNOWN:
            return "EUNKNOWN";
        case D_IOERR_TIMEDOUT:
            return "ETIMEDOUT";
        case D_IOERR_CANCELED:
            return "ECANCELED";
        case D_IOERR_CONNREFUSED:
            return "ECONNREFUSED";
        case D_IOERR_CONNRESET:
            return "ECONNRESET";
        case D_IOERR_CONNABORTED:
            return "ECONNABORTED";
        case D_IOERR_HOSTUNREACH:
            return "EHOSTUNREACH";
        case D_IOERR_NETUNREACH:
            return "ENETUNREACH";
        case D_IOERR_NETDOWN:
            return "ENETDOWN";
        case D_IOERR_NOTCONN:
            return "ENOTCONN";
        case D_IOERR_ISCONN:
            return "EISCONN";
        case D_IOERR_ALREADY:
            return "EALREADY";
        case D_IOERR_SHUTDOWN:
            return "ESHUTDOWN";
        case D_IOERR_PIPE:
            return "EPIPE";
        case D_IOERR_ADDRINUSE:
            return "EADDRINUSE";
        case D_IOERR_ADDRNOTAVAIL:
            return "EADDRNOTAVAIL";
        case D_IOERR_AFNOSUPPORT:
            return "EAFNOSUPPORT";
        case D_IOERR_NOTSOCK:
            return "ENOTSOCK";
        case D_IOERR_MSGSIZE:
            return "EMSGSIZE";
        case D_IOERR_AGAIN:
            return "EAGAIN";
        case D_IOERR_INTR:
            return "EINTR";
        case D_IOERR_INVAL:
            return "EINVAL";
        case D_IOERR_ACCES:
            return "EACCES";
        case D_IOERR_PERM:
            return "EPERM";
        case D_IOERR_NOENT:
            return "ENOENT";
        case D_IOERR_EXIST:
            return "EEXIST";
        case D_IOERR_ISDIR:
            return "EISDIR";
        case D_IOERR_NOTDIR:
            return "ENOTDIR";
        case D_IOERR_NOTEMPTY:
            return "ENOTEMPTY";
        case D_IOERR_MFILE:
            return "EMFILE";
        case D_IOERR_NOMEM:
            return "ENOMEM";
        case D_IOERR_NOSPC:
            return "ENOSPC";
        case D_IOERR_ROFS:
            return "EROFS";
        case D_IOERR_BUSY:
            return "EBUSY";
        case D_IOERR_NAMETOOLONG:
            return "ENAMETOOLONG";
        case D_IOERR_LOOP:
            return "ELOOP";
        case D_IOERR_XDEV:
            return "EXDEV";
        case D_IOERR_FBIG:
            return "EFBIG";
        case D_IOERR_IO:
            return "EIO";
        case D_IOERR_BADF:
            return "EBADF";
        case D_IOERR_RANGE:
            return "ERANGE";
        case D_IOERR_DNS:
            return "EDNS";
        case D_IOERR_TLS:
            return "ETLS";
        case D_IOERR_PROXY:
            return "EPROXY";
        case D_IOERR_PROTO:
            return "EPROTO";
        case D_IOERR_EOF:
            return "EEOF";
        default:
            return "EUNKNOWN";
    }
}

const char* DIOErrStr(DInt32 err)
{
    switch (err)
    {
        case D_IOERR_OK:
            return "success";
        case D_IOERR_UNKNOWN:
            return "unknown error";
        case D_IOERR_TIMEDOUT:
            return "operation timed out";
        case D_IOERR_CANCELED:
            return "operation canceled";
        case D_IOERR_CONNREFUSED:
            return "connection refused";
        case D_IOERR_CONNRESET:
            return "connection reset by peer";
        case D_IOERR_CONNABORTED:
            return "software caused connection abort";
        case D_IOERR_HOSTUNREACH:
            return "host is unreachable";
        case D_IOERR_NETUNREACH:
            return "network is unreachable";
        case D_IOERR_NETDOWN:
            return "network is down";
        case D_IOERR_NOTCONN:
            return "socket is not connected";
        case D_IOERR_ISCONN:
            return "socket is already connected";
        case D_IOERR_ALREADY:
            return "connection already in progress";
        case D_IOERR_SHUTDOWN:
            return "cannot send after socket shutdown";
        case D_IOERR_PIPE:
            return "broken pipe";
        case D_IOERR_ADDRINUSE:
            return "address already in use";
        case D_IOERR_ADDRNOTAVAIL:
            return "address not available";
        case D_IOERR_AFNOSUPPORT:
            return "address family not supported";
        case D_IOERR_NOTSOCK:
            return "socket operation on non-socket";
        case D_IOERR_MSGSIZE:
            return "message too long";
        case D_IOERR_AGAIN:
            return "resource temporarily unavailable";
        case D_IOERR_INTR:
            return "interrupted system call";
        case D_IOERR_INVAL:
            return "invalid argument";
        case D_IOERR_ACCES:
            return "permission denied";
        case D_IOERR_PERM:
            return "operation not permitted";
        case D_IOERR_NOENT:
            return "no such file or directory";
        case D_IOERR_EXIST:
            return "file already exists";
        case D_IOERR_ISDIR:
            return "is a directory";
        case D_IOERR_NOTDIR:
            return "not a directory";
        case D_IOERR_NOTEMPTY:
            return "directory not empty";
        case D_IOERR_MFILE:
            return "too many open files";
        case D_IOERR_NOMEM:
            return "not enough memory";
        case D_IOERR_NOSPC:
            return "no space left on device";
        case D_IOERR_ROFS:
            return "read-only file system";
        case D_IOERR_BUSY:
            return "resource busy or locked";
        case D_IOERR_NAMETOOLONG:
            return "name too long";
        case D_IOERR_LOOP:
            return "too many symbolic links";
        case D_IOERR_XDEV:
            return "cross-device link not permitted";
        case D_IOERR_FBIG:
            return "file too large";
        case D_IOERR_IO:
            return "i/o error";
        case D_IOERR_BADF:
            return "bad file descriptor";
        case D_IOERR_RANGE:
            return "result out of range";
        case D_IOERR_DNS:
            return "name resolution failed";
        case D_IOERR_TLS:
            return "TLS handshake or certificate failure";
        case D_IOERR_PROXY:
            return "proxy negotiation failed";
        case D_IOERR_PROTO:
            return "protocol error";
        case D_IOERR_EOF:
            return "unexpected end of data";
        default:
            return "unknown error";
    }
}
