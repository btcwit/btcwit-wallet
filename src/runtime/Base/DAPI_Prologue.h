//
//  DAPI_Prologue.h — DAPI_*.cpp 共用的私有前导: 平台头 / #pragma / D_CHECK_* 宏 / 错误检查开关.
//
//  **只许 Base/DAPI*.cpp 包含, 且必须是 TU 的第一个 include** (mac 上 _XOPEN_SOURCE 必须早于任何系统头,
//  见下面的长注释). 2026-09 把 7300 行的 DAPI.cpp 按段拆成 DAPI.cpp (DBaseAPI) / DAPI_Win.cpp (DWinAPI) /
//  DAPI_Unix.cpp (DUnixAPI) / DAPI_Net.cpp (DSockAddr/DNetAPI) / DAPI_SysInfo.cpp / DAPI_Co.cpp (协程原语) /
//  DAPI_IO.cpp (reactor poller + IOWake) 时, 原文件头 218 行原样落到这里.
//
#pragma once

// macOS/iOS: 必须在 *任何* include 之前让 _XOPEN_SOURCE 生效。本文件下方为
// DBaseAPI::Co* 协程原语用 <ucontext.h>，而 ucontext_t 的真实布局取决于
// 第一次处理 <sys/_types/_ucontext.h> 时 _XOPEN_SOURCE 是否已定义：
//   - 已定义 → struct 含内嵌 __mcontext_data，sizeof(ucontext_t)=880(arm64)，
//     与 libsystem 编译期一致；getcontext/swapcontext 写 uc_mcontext(=&uc+64)
//     的 816B 寄存器块落在结构体自己的内嵌区里，安全。
//   - 未定义 → 小布局 sizeof=56(无 __mcontext_data)，但 libsystem 仍按 880
//     布局写 816B → 溢出 DCoCtx，把后面的 entry 字段及邻接堆冲掉 → 协程
//     trampoline 读到 entry=NULL 直接空跑返回 → _ctx_done 拿野 uc_link 调
//     setcontext → EXC_BAD_ACCESS。
// 历史 bug：早先把 #define 放到下面 <ucontext.h> 紧邻处，但第 31 行的
// <signal.h> 早已把 ucontext 结构以小布局锁进 include guard，define 来不及。
// 故提到文件最顶端。_DARWIN_C_SOURCE 与之并存：单独 _XOPEN_SOURCE 会把
// __DARWIN_C_LEVEL 从默认 FULL 降级、藏掉 arc4random_buf 等 BSD 扩展，补上
// _DARWIN_C_SOURCE 拉回 FULL（= 默认 struct 布局，无 ABI 错配）同时保留扩展。
// __APPLE__ 是编译器内建，此处 BUILD_FOR_* 宏尚未由 DConfig 引入，故用它。
#if defined(__APPLE__)
#if !defined(_XOPEN_SOURCE)
#define _XOPEN_SOURCE 600
#endif
#if !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#elif defined(__linux__) || defined(__ANDROID__)
#if !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif
#endif

#include "Base/DAPI_Native.h"
#include "Base/DAtomic.h"
#include "Base/DError.h"
#include "Base/DLog.h"
#include "Base/DMemAlloc.h"  // DALLOC / DFREE (DNetAPI dynamic buffers)

// macOS 把 getcontext/makecontext/swapcontext 标 deprecated(10.6) 但仍可用, 是
// POSIX 协程 (DCoroutine) 的底层实现; clang-only 静音 -Wdeprecated-declarations
// (本文件唯一的 deprecated 用法即此 ucontext).
#if defined(__clang__)
#    pragma clang diagnostic ignored "-Wdeprecated-declarations"
#endif

// DAPI.cpp 包含原则:
//   1. 纯 C 库 utility 头 (<stdio.h> <stdlib.h> <string.h> <ctype.h> <math.h>):
//      不 include — 已用 Dream native impl (DStdLib::strtol_n / printf / DStrFmt)
//      替代 ::strtol / ::vsnprintf / 等.
//   2. 系统集成头 (<errno.h> <time.h> <signal.h> <unistd.h> <pthread.h>
//      <sys/*>): 必需 — errno / timespec / clockid_t / pthread_t 等是 POSIX
//      syscall 接口, 没法离开这些头声明; 只在 DAPI.cpp 这一处 include.
//   3. C++ stdlib (<atomic>): inline 模板必需, 由 DAtomic.h 单独负责.
#if defined(BUILD_FOR_WINDOWS)
#if !defined(DREAM_NO_CRT)
#include <errno.h>     // E* 常量 + Win _errno() (DError 取错误码用)
#include <signal.h>    // SIG* 常量 + ::signal / ::raise (DBaseAPI 用)
#else
// DREAM_NO_CRT 路径: 自定义 SIG* 常量 (跟 UCRT signal.h 同值). 这些是 ABI
// 编号, DAPI 内部 switch / 比较用. ::signal/::raise 在 NO_CRT 路径不调,
// 走 SetUnhandledExceptionFilter / RaiseException 实装 (见下).
#define SIGINT   2
#define SIGILL   4
#define SIGFPE   8
#define SIGSEGV 11
#define SIGTERM 15
#define SIGABRT 22
#endif
#include <psapi.h>     // 给 DBaseAPI::GetWorkingSetBytes (::GetProcessMemoryInfo / PROCESS_MEMORY_COUNTERS)
// select() 后端的 fd_set 容量. Winsock 默认 64: 第 64 个 socket 起 FD_SET 静默丢弃 (2026-09 review R1.1 查出;
// 之前的 1024 define 在把 poller 搬进 DAPI_IO.cpp 时丢了). 1024 = 每个 fd_set 8KB; 再大要走 IOCP (另立项).
// 必须在 winsock2.h 之前定义. 超限时 IOPollerAdd 显式返 false (DAPI_IO.cpp), 不再静默.
// NOTE: cmake/DreamPlatform.cmake defines FD_SETSIZE=1024 for every TU (authoritative); this guard is only a fallback,
// because <windows.h> pulled in earlier already brings winsock.h with the default 64 and a define here comes too late.
#ifndef FD_SETSIZE
#define FD_SETSIZE 1024
#endif
#include <winsock2.h>  // WSAStartup / socket / connect / send / recv (DNetAPI)
#include <ws2tcpip.h>  // InetPtonA / getaddrinfo (Win)
#include <afunix.h>  // sockaddr_un / UNIX_PATH_MAX — AF_UNIX 流 socket (Win10 1803+; DNetAPI::SocketUnix / DSockAddr::Unix)
#include <iphlpapi.h>  // GetNetworkParams + GetIpAddrTable (DNetAPI::GetDnsServers / ListIPv4Interfaces)
#include <bcrypt.h>    // BCryptGenRandom (DBaseAPI::SecureRandom)
#include <wincrypt.h>  // CertGetCertificateChain (DBaseAPI::VerifySystemCertChain)
#include <dbghelp.h>   // CaptureStackBackTrace (DBaseAPI::CaptureBacktrace)
#include <lmcons.h>    // UNLEN (DBaseAPI::GetCurrentUserName via GetUserNameA)
#include <intrin.h>    // __cpuid (DBaseAPI::GetCpuBrandString)
#include <winioctl.h>  // IOCTL_STORAGE_QUERY_PROPERTY / STORAGE_DEVICE_DESCRIPTOR
                       // (DBaseAPI::WinReadDiskSerial / WinReadDiskProductId)
// SENDCMDINPARAMS / SENDCMDOUTPARAMS / IDE 寄存器结构 — 旧版 inline 定义这些
// 是因为某些早期 SDK 缺 <ntdddisk.h>; 这里依旧 inline 保险 (见
// DAPI.cpp 末 _DSysInfo_PhysDrive 命名空间).
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "dbghelp.lib")
#else
#include <sys/socket.h>
#include <sys/uio.h>    // struct iovec / readv / writev (DNetAPI::SendV / RecvV)
#include <limits.h>     // PATH_MAX / IOV_MAX
#include <sys/stat.h>   // stat (DBaseAPI::FileStatByPath)
#include <utime.h>      // utime / struct utimbuf (DBaseAPI::SetFileMTimeByPath)
#include <arpa/inet.h>  // inet_pton (DSockAddr::Parse)
#include <fcntl.h>      // fcntl + O_NONBLOCK (DUnixAPI::fcntl)
#include <unistd.h>     // getuid + read/write/close (DBaseAPI / DUnixAPI)
#include <pwd.h>        // getpwuid (DBaseAPI::GetCurrentUserHomeDir)
#include <dirent.h>     // opendir/readdir (DBaseAPI::ListDir)
#if !defined(BUILD_FOR_ANDROID)
#include <execinfo.h>  // backtrace / backtrace_symbols_fd (DBaseAPI::CaptureBacktrace)
#endif
#if defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
#include <sys/random.h>  // getrandom (DBaseAPI::SecureRandom)
#if defined(__aarch64__)
#include <sys/auxv.h>   // getauxval (DBaseAPI::HasArmCryptoFeature)
#include <asm/hwcap.h>  // HWCAP_AES / HWCAP_SHA* / HWCAP_PMULL
#endif
#endif
#if defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
#include <stdlib.h>  // arc4random_buf (DBaseAPI::SecureRandom; libsystem 在 stdlib.h)
#include <mach-o/dyld.h>  // _NSGetExecutablePath (DBaseAPI::GetExePathDarwin)
#include <Security/Security.h>  // SecTrust / SecPolicyCreateSSL (DBaseAPI::VerifySystemCertChain); C API
#include <CoreFoundation/CoreFoundation.h>  // CFLocaleCopyPreferredLanguages (DBaseAPI::GetUILanguage); C API, .cpp 里可用
#include <sys/sysctl.h>                     // sysctlbyname (DBaseAPI::GetCpuBrandString / HasArmCryptoFeature)
#include <sys/clonefile.h>                  // clonefile (DBaseAPI::CopyFileByPath APFS CoW 快路径)
#endif
#if defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
#include <sys/epoll.h>    // DBaseAPI::IOPoller* epoll backend
#include <sys/eventfd.h>  // DBaseAPI::IOWake* (eventfd)
#include <sys/inotify.h>  // DBaseAPI::FsWatch* (inotify 文件系统事件, DAPI_Fs.cpp)
#include <sys/prctl.h>    // DBaseAPI::ApplyProcessSandbox (PR_SET_NO_NEW_PRIVS / PR_SET_DUMPABLE / PR_SET_SECCOMP)
#if defined(BUILD_FOR_LINUX)
#include <stddef.h>         // offsetof (seccomp_data)
#include <sys/syscall.h>    // __NR_*
#include <linux/audit.h>    // AUDIT_ARCH_*
#include <linux/filter.h>   // sock_filter / sock_fprog / BPF_*
#include <linux/seccomp.h>  // SECCOMP_MODE_FILTER / SECCOMP_RET_*
#endif
#endif
#include <sys/un.h>  // sockaddr_un — AF_UNIX 流 socket (DNetAPI::SocketUnix / DSockAddr::Unix)
#if defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
#include <sys/event.h>  // DBaseAPI::IOPoller* kqueue backend (kevent / EV_*)
#include <sys/time.h>   // struct timespec
#endif
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>  // TCP_NODELAY (DNetAPI::SetTcpNoDelay)
#include <arpa/inet.h>
#include <sys/wait.h>      // wait / waitpid / WIFEXITED / WEXITSTATUS (DBaseAPI::RunCommand)
#include <sys/resource.h>  // 给 DBaseAPI::GetCPUTimeMs (::getrusage / RUSAGE_SELF / struct rusage)
#include <time.h>          // clock_gettime / nanosleep (DBaseAPI::RunCommand timeout poll)
#include <sys/mman.h>      // 给 DUnixAPI::mmap / munmap / msync (DFileMap) + Co* guarded stack
// <ucontext.h> 在 macOS SDK 里被 `#error The deprecated ucontext routines
// require _XOPEN_SOURCE to be defined` 守住; 必须在 include 前 define.
// macOS/iOS 已在文件最顶端定义 _XOPEN_SOURCE(+_DARWIN_C_SOURCE) —— 那里才是
// 正确时机 (ucontext_t 布局取决于首次处理结构头时的 _XOPEN_SOURCE, 而 signal.h
// 早就把它拉进来了; 详见顶部注释)。这里的兜底只为 Linux glibc / BSD：它们的
// ucontext_t 内嵌 mcontext, 何时 define 都不影响布局, 跨平台无副作用。
#if !defined(_XOPEN_SOURCE)
#define _XOPEN_SOURCE 600
#endif
#include <ucontext.h>  // ucontext_t / makecontext / swapcontext (DBaseAPI::Co*)
#include <errno.h>     // POSIX errno + E* 常量 (DError / strerror_msg 用)

// ::rename 是 POSIX (declared in <stdio.h>). DAPI.cpp 是 Dream 平台抽象层,
// 我们故意不 include <stdio.h> 防它 transitive 进 consumer; 改用 forward
// declaration 拿到 link symbol. Apple clang + libc++ 不 leak rename via
// 其它 header, glibc 偶尔会; 显式 forward decl 让代码不依赖 header 链路.
// 用 extern "C" 因为 rename 是 C 函数, 跟 explicit_bzero forward decl
// (DStdLib.h) 同模式.
extern "C" int rename(const char* old_path, const char* new_path);

#if (defined(BUILD_FOR_IOS) && (BUILD_FOR_IOS == 1)) || (defined(BUILD_FOR_MAC) && (BUILD_FOR_MAC == 1))
#include <mach/mach.h>  // for mach_thread_self / pthread_mach_thread_np
#endif
#if defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
#include <sys/syscall.h>  // for SYS_gettid
#endif
#if defined(BUILD_FOR_ANDROID)
#include <sys/system_properties.h>  // __system_property_get (DNetAPI::GetDnsServers)
#endif
#if !defined(BUILD_FOR_ANDROID)
#include <ifaddrs.h>  // getifaddrs (DNetAPI::ListIPv4Interfaces, DBaseAPI::GetFirstNormalMac)
#include <net/if.h>   // IFF_LOOPBACK / IFF_UP / if_nametoindex
#endif
#include <sys/utsname.h>  // uname (DBaseAPI::GetOSReleaseString)
#if defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
#include <netpacket/packet.h>  // sockaddr_ll (DBaseAPI::GetFirstNormalMac)
#endif
#if defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
#include <net/if_dl.h>  // sockaddr_dl / LLADDR (DBaseAPI::GetFirstNormalMac)
#endif
#endif

extern const char* modname;         // 定义在 DAPI.cpp
extern DAtomInt32 g_DAPI_CheckApi;  // 定义在 DAPI.cpp (EnableErrorCheck 原子开关)
DVoid _DAPICheckLogFail(const char* funcname);

// 失败日志先存后还线程 last-error / WSA error / errno, 内含 thread_local 重入守卫并全程使用栈缓冲格式化错误串,
// 避免 HeapAlloc / VirtualAlloc OOM 时因 DStringA / DError 再次触发分配而无限递归爆栈。
#define D_CHECK_LOG_FAIL(funcname)   \
    do                               \
    {                                \
        _DAPICheckLogFail(funcname); \
    } while (0)

#define D_CHECK_BOOL(funcname, x)                       \
    do                                                  \
    {                                                   \
        if (!(x) && DAtomLoad32(&g_DAPI_CheckApi) != 0) \
        {                                               \
            _DAPICheckLogFail(funcname);                \
        }                                               \
    } while (0)

#define D_CHECK_HANDLE(funcname, x)                                              \
    do                                                                           \
    {                                                                            \
        if (((x) == INVALID_HANDLE_VALUE) && DAtomLoad32(&g_DAPI_CheckApi) != 0) \
        {                                                                        \
            _DAPICheckLogFail(funcname);                                         \
        }                                                                        \
    } while (0)

#define D_CHECK_NOT_NULL(funcname, x)                            \
    do                                                           \
    {                                                            \
        if (((x) == NULL) && DAtomLoad32(&g_DAPI_CheckApi) != 0) \
        {                                                        \
            _DAPICheckLogFail(funcname);                         \
        }                                                        \
    } while (0)

#define D_CHECK_IS_NULL(funcname, x)                             \
    do                                                           \
    {                                                            \
        if (((x) != NULL) && DAtomLoad32(&g_DAPI_CheckApi) != 0) \
        {                                                        \
            _DAPICheckLogFail(funcname);                         \
        }                                                        \
    } while (0)

#define D_CHECK_NOT_ZERO(funcname, x)                         \
    do                                                        \
    {                                                         \
        if (((x) == 0) && DAtomLoad32(&g_DAPI_CheckApi) != 0) \
        {                                                     \
            _DAPICheckLogFail(funcname);                      \
        }                                                     \
    } while (0)

#define D_CHECK_EQUAL(funcname, x, y)                           \
    do                                                          \
    {                                                           \
        if (((x) != (y)) && DAtomLoad32(&g_DAPI_CheckApi) != 0) \
        {                                                       \
            _DAPICheckLogFail(funcname);                        \
        }                                                       \
    } while (0)

#define D_CHECK_NOT_EQUAL(funcname, x, y)                       \
    do                                                          \
    {                                                           \
        if (((x) == (y)) && DAtomLoad32(&g_DAPI_CheckApi) != 0) \
        {                                                       \
            _DAPICheckLogFail(funcname);                        \
        }                                                       \
    } while (0)

// ---- "这个 fd 无效吗" 两端不是同一条规则 ----
//
// POSIX: fd 是非负小整数, 任何负值都无效。
// Win:   DBaseAPI 的 fd 其实是 HANDLE 截成的 32 位值。截断本身是安全的 ——
//        微软明文保证内核句柄只有低 32 位有效
//        ("Interprocess Communication Between 32-bit and 64-bit Applications") ——
//        **但那 32 位的最高位可以是 1**, 那样存进 DInt32 就是个负数。
//        用 `fd < 0` 当错会把一个**合法句柄**当成"打开失败",
//        而 FileCloseFd 同样拒绝关它 → 句柄泄漏。
//        Win 上唯一的失败值是 FileOpenRW 返的 -1 (INVALID_HANDLE_VALUE)。
//
// 现实里 Windows 发的句柄值都是小的 4 的倍数, 要撞到 2^31 得同时开五亿个句柄;
// 所以这条不是在修一个会发生的 bug, 而是把 `DAPI.cpp` 里那句"注: 高位 HANDLE
// 在 64-bit Win 上理论可能截断"的自认变成代码里不可能发生的事。
// 换句柄型别 (改成 intptr_t 一类) 要动整个文件 API 族与所有调用方,
// 代价跟收益不成比例 —— 只把判定改对。
#if defined(BUILD_FOR_WINDOWS)
#define D_FD_INVALID(fd) ((fd) == -1 || (fd) == 0)
#else
#define D_FD_INVALID(fd) ((fd) < 0)
#endif


#if defined(BUILD_FOR_WINDOWS)
// 路径 W 缓冲长度。跟 ListDir 里的搜索模式缓冲取齐。
#define _D_WPATH_CAP 1024

// ---- 超过 MAX_PATH 的路径 ----
//
// Win32 的 A/W 函数默认都卡在 MAX_PATH(260); 要穿过去必须给路径加
// "\\?\" 前缀 (UNC 是 "\\?\UNC\")。而那个前缀会**关掉 Win32 的路径规范化**:
// 相对路径、'.'/'..'、正斜杠全不再被识别, 会当成普通文件名字符。
// 所以不能直接拼前缀, 得先用 GetFullPathNameW 规范化成绝对路径。
//
// **只在 >= MAX_PATH 时才走这条路**。短路径走跟以前逐字节一致的快路径 ——
// 这不是优化而是风险控制: 长路径分支只接管那些**改动前必然失败**的输入,
// 怎么走都不可能把原本能用的东西弄坏。
//
// 注: Component/DDirScan.cpp 里另有一份 `_ToWideLong` —— 那份是**无条件**加前缀的,
// 因为它的输入恒是扫描根 (必定绝对路径)。这里的输入是任意调用方给的
// (可能是相对路径), 两者不是同一个函数, 别合。

// 路径 W 缓冲: 栈上定长 + 超长时退到堆。
//
// **不走 DALLOC** —— 这是全库最底层的文件门面, 每次开文件都过。走 Dream
// 自己的分配器等于给每个文件操作接上一条通向分配器锁的路 (2026-09-08 那个
// DPoolAllocator 自锁就是这条形状)。HeapAlloc 是 DDefAllocator 在 Win 上本来就用的。
// 纯堆缓冲 (只在长路径分支用到, 不占栈)。
struct _WHeap
{
    wchar_t* p;

    _WHeap()
    {
        p = nullptr;
    }
    ~_WHeap()
    {
        if (p != nullptr) ::HeapFree(::GetProcessHeap(), 0, p);
    }
    wchar_t* Alloc(DSizeT n)
    {
        p = (wchar_t*)::HeapAlloc(::GetProcessHeap(), 0, n * sizeof(wchar_t));
        return p;
    }

    D_DISALLOW_COPY_AND_ASSIGN(_WHeap);
};

struct _WPath
{
    wchar_t fixed[_D_WPATH_CAP];
    wchar_t* big;

    _WPath()
    {
        fixed[0] = 0;
        big = nullptr;
    }
    ~_WPath()
    {
        if (big != nullptr) ::HeapFree(::GetProcessHeap(), 0, big);
    }
    // n = wchar 个数 (含结尾 NUL)
    wchar_t* Alloc(DSizeT n)
    {
        if (big != nullptr) ::HeapFree(::GetProcessHeap(), 0, big);
        big = (wchar_t*)::HeapAlloc(::GetProcessHeap(), 0, n * sizeof(wchar_t));
        return big;
    }
    const wchar_t* Get() const
    {
        return (big != nullptr) ? big : fixed;
    }
    // 可写视图: 给需要就地拼后缀的调用方 (ListDir 的 "\*")。缓冲尾部留了 16
    // 个 wchar 的余量, 拼几个字符是安全的。
    wchar_t* Buf()
    {
        return (big != nullptr) ? big : fixed;
    }

    D_DISALLOW_COPY_AND_ASSIGN(_WPath);
};

// UTF-8 路径 → 可直接交给 Win32 W 函数的宽字串 (必要时带 \\?\ 前缀)。
// path 为 nullptr / 非法 UTF-8 / 转换失败 / 堆要不到 → 返 false。
// 快路径阈值收紧到 < 246 (MAX_PATH - 14): 避开 CreateDirectoryW 的 248 上限死区与 ListDir 追加 "\*" 的 258..259 死区,
// 且单遍直写栈缓冲免去二次 MultiByteToWideChar 调用; 传入 MB_ERR_INVALID_CHARS 拒绝非法 UTF-8 静默映射 U+FFFD。
inline DBool _Utf8ToWPath(const char* path, _WPath& wp)
{
    if (path == nullptr) return false;

    const wchar_t* rp = nullptr;
    _WHeap raw;

    int n = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wp.fixed, _D_WPATH_CAP);  // 含 NUL
    if (n > 0)
    {
        // 已经是 \\?\ 或 \\.\ 设备/长路径命名空间且留够 16 宽字符尾余量: 原样直通, 绝不误改写成 \\?\UNC\.\...
        if (wp.fixed[0] == L'\\' && wp.fixed[1] == L'\\' && (wp.fixed[2] == L'?' || wp.fixed[2] == L'.') &&
            wp.fixed[3] == L'\\' && n <= _D_WPATH_CAP - 16)
        {
            return true;
        }
        // 短路径快路径 (< 246 wchar, 不含 NUL):
        //   - 盘符绝对路径 ("C:\..." / "C:/...") 或短 UNC ("\\srv\..."): 全长即自身长度 < 246;
        //   - 相对路径: 加上当前工作目录长度仍 < 246 时走快路径 (保留 "NUL"/"COM1" 等短名原语义),
        //     深 CWD 下拼接后 >= 246 则落入下方 GetFullPathNameW + \\?\ 慢路径。
        if (n - 1 < 246)
        {
            const wchar_t c0 = wp.fixed[0];
            const DBool isDriveAbs = (((c0 >= L'A' && c0 <= L'Z') || (c0 >= L'a' && c0 <= L'z')) &&
                                      wp.fixed[1] == L':' && (wp.fixed[2] == L'\\' || wp.fixed[2] == L'/'));
            const DBool isUnc = (c0 == L'\\' && wp.fixed[1] == L'\\');
            if (isDriveAbs || isUnc) return true;
            if (c0 != L'\\' && c0 != L'/')
            {
                DWORD cwdLen = ::GetCurrentDirectoryW(0, nullptr);  // 含结尾 NUL
                if (cwdLen > 0 && cwdLen + (DWORD)n < 246) return true;
            }
        }
        rp = wp.fixed;
    }
    else
    {
        if (::GetLastError() != ERROR_INSUFFICIENT_BUFFER) return false;
        int needW = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, nullptr, 0);
        if (needW <= 0) return false;
        wchar_t* buf = raw.Alloc((DSizeT)needW);
        if (buf == nullptr) return false;
        if (::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, buf, needW) <= 0) return false;
        rp = buf;
    }

    DWORD need = ::GetFullPathNameW(rp, 0, nullptr, nullptr);  // 含 NUL
    if (need == 0) return false;

    // 前缀最长是 L"\\?\UNC\" (8 个 wchar)。多留 16 是因为调用方可能还要在
    // 尾巴上拼一小段 (ListDir 要加 "\*") —— 那点余量在这里一次留够, 免得
    // 每个调用方各自算一遍。
    wchar_t* out = wp.Alloc((DSizeT)need + 16);
    if (out == nullptr) return false;
    wchar_t* full = out + 8;  // 先把规范化结果放到留出前缀空间之后
    DWORD got = ::GetFullPathNameW(rp, need, full, nullptr);
    if (got == 0 || got >= need) return false;

    // 下面三条全是**向前**拷贝 (写下标 < 读下标), 重叠安全。
    DSizeT i = 0;
    if (full[0] == L'\\' && full[1] == L'\\' && (full[2] == L'?' || full[2] == L'.') && full[3] == L'\\')
    {
        while ((out[i] = full[i]) != 0)
            i++;  // 已经是 \\?\ 或 \\.\ 设备路径, 不重复加或改写为 UNC
        return true;
    }
    const wchar_t* pre;
    const wchar_t* body;
    if (full[0] == L'\\' && full[1] == L'\\')
    {
        pre = L"\\\\?\\UNC\\";
        body = full + 2;
    }
    else
    {
        pre = L"\\\\?\\";
        body = full;
    }
    DSizeT pl = 0;
    while (pre[pl] != 0)
    {
        out[pl] = pre[pl];
        pl++;
    }
    while ((out[pl + i] = body[i]) != 0)
        i++;
    return true;
}
#endif  // BUILD_FOR_WINDOWS
