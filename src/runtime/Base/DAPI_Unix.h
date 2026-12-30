//
//  DAPI_Unix.h — POSIX 平台 API facade (从 DAPI.h 拆出)
//
//  目标1 收尾 (纯度): 把 DUnixAPI + Unix DScopedHook_* 从公共 DAPI.h 移出, 这样
//  DAPI.h 的 ~60 个 includer 不再被动看到 POSIX 平台类型。只有真正调 DUnixAPI:: 的
//  .cpp (DAPI/DFile/DThread/DAsyncFile) include 本头。详见
//  runtime design notes。
//

#pragma once

#include "DAPI.h"

#if !defined(BUILD_FOR_WINDOWS)

// ── POSIX / C 库系统头集中点 (从 DConfig_Linux/Mac/iOS/Android.h 迁来) ──
// 目标1 纯度: 只有真正调 POSIX API 的 .cpp (经 DAPI_Native.h include 本头) 才看到这些,
// 不再经 DConfig.h → DTypes.h 漏给每个翻译单元。
#if defined(BUILD_FOR_MAC)
#include <AvailabilityMacros.h>
#elif defined(BUILD_FOR_IOS)
#include <Availability.h>
#elif defined(BUILD_FOR_ANDROID)
#include <android/ndk-version.h>
#include <android/log.h>
#endif
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <unistd.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/select.h>
#include <sys/syscall.h>
#include <signal.h>
#include <pthread.h>
#include <sched.h>
#include <time.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>   // FILE* (部分 .cpp 直接用)
#include <stdlib.h>  // malloc/free (部分 .cpp 直接用)
#include <stddef.h>  // offsetof
#include <string.h>  // memcpy/strlen (部分 .cpp 直接用)
#include <dlfcn.h>   // dlopen / dlsym / dlclose / dlerror + RTLD_* (DDynLib)
#include <sys/statvfs.h>  // statvfs + ST_RDONLY (DVolume)
#include <sys/wait.h>     // waitpid + WIFEXITED / WEXITSTATUS / WIFSIGNALED / WTERMSIG (DChildProcess)
#if defined(BUILD_FOR_MAC) || defined(BUILD_FOR_LINUX) || \
    (defined(BUILD_FOR_ANDROID) && defined(__ANDROID_API__) && __ANDROID_API__ >= 28)
#include <spawn.h>  // posix_spawn (libuv 1.53.0 零页表拷贝进程启动快路径)
#endif
#if defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
#include <termios.h>
#include <sys/ioctl.h>
#include <sys/epoll.h>  // epoll (Linux/Android)
#endif
#if defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
#include <sys/event.h>  // kqueue / kevent (BSD/Darwin)
#include <crt_externs.h>  // _NSGetEnviron: dylib 里用不了 environ (DChildProcess 子进程侧)
#endif


// ----------------------------------------------------------------------------
// DUnixAPI — POSIX API 的 1:1 包装. ~40 个方法分组:
//   - Process: wait / kill / getpid / getppid
//   - File: open / read / write / close / lseek / pread / pwrite
//   - Filesystem: unlink / rename / readlink / fsync / fdatasync / ftruncate
//   - IO multiplexing: select / pselect / poll / ppoll / epoll_*
//   - Memory: mmap / munmap
//   - Pthread: pthread_create / pthread_join / pthread_mutex_* / pthread_cond_*
//   - Time hook: SetHook_clock_gettime / SetHook_nanosleep / ClearAllHooks
// 实现: 每个方法内部直接 ::posix_call + check errno + log.
//
// 与 DWinAPI 同样的 SetHook_* + DScopedHook_* 机制做单测 mock.
// **只在 Debug 生效**: NDEBUG 下 DUNIX_API_* 宏直通 libc (见下方 #if defined(NDEBUG) 块),
// 根本不经 DUnixAPI:: 包装, 装了 hook 也不会被查。依赖 hook 生效的断言必须
// 包在 #if !defined(NDEBUG) 里 (范式见 DTestTime / DTestTimer)。CI 的 linux-arm64
// 是 Release —— 2026-09-10 DTestUnixAPI 就是漏了这层在那里全红的。
// (DWinAPI 同理: DAPI_Win.h 也是 #if defined(NDEBUG) 直通 Win32。)
// ----------------------------------------------------------------------------
class DAPI DUnixAPI
{
public:
    //Unix Style
    static pid_t wait(int* status);
    static int kill(pid_t pid, int signum);  // 返 ::kill 的结果 (0 / -1+errno), 之前是 void 拿不到失败
    static pid_t getpid();
    static pid_t getppid();
    static char* getcwd(char* buf, size_t size);

    // 动态库 (DDynLib 用)。纯转发 —— dlerror 读一次就清空, 包装里绝不能先读。
    static void* dlopen(const char* path, int flags);
    static void* dlsym(void* handle, const char* name);
    static int dlclose(void* handle);
    static const char* dlerror();

    // 文件系统容量 (DVolume 用)。成员名与 struct statvfs 同名, 参数里得写 struct 关键字。
    static int statvfs(const char* path, struct statvfs* buf);

    // 子进程 (DChildProcess 父进程侧用). 纯转发; fork 之后子进程也会从 fork 包装里返回 —— 包装除了重置子进程 TLS tid 与 return
    // 什么都不做 (子进程侧到 exec 之前只许 async-signal-safe 的调用).
    static pid_t fork();
    // libuv 1.53.0 posix_spawn 快路径: 1 = 启动成功(*outPid 有效); 0 = 当前参数/平台需回退 fork+exec;
    // -1 = posix_spawnp 明确失败(*outErr 为 errno)。
    static int posix_spawn_child(pid_t* outPid, const int childFd[3], DBool mergeStderrToStdout, const char* cwd,
                                 char* const* argv, char* const* envp, DBool detached, int* outErr);
    static pid_t waitpid(pid_t pid, int* status, int options);
    static int pipe2(int fds[2], int flags);  // Linux / Android; Darwin 没有 pipe2, 返 -1 + ENOSYS
    static char* realpath(const char* path, char* resolved);
    static int isatty(int fd);  // 纯转发 ::isatty(fd), 返 0 时绝不写错误日志
    // fork 后子进程侧 async-signal-safe 关闭 >= minFd (保留 keepFd) 的全部继承描述字 (零堆分配 / 零日志).
    static void close_inherited_fds_async_safe(int minFd, int keepFd);

    // SIGPIPE 屏蔽 / 恢复 (DChildProcess::WriteStdin 用): 往对端可能已关的管道写之前 sigpipe_block 屏蔽本线程的
    // SIGPIPE; 写完 sigpipe_restore —— 若这次写因 EPIPE 失败、且屏蔽前没有已挂起的 SIGPIPE, 就把这次写引起的那个
    // sigwait 消化掉, 再恢复原屏蔽字. 不替宿主全局 SIG_IGN; 屏蔽前就挂起的 SIGPIPE 不是我们的, 不动.
    struct SigpipeState
    {
        sigset_t oldMask;
        int wasPending;
    };
    static void sigpipe_block(SigpipeState* st);
    static void sigpipe_restore(SigpipeState* st, int gotEpipe);

public:
    static int open(const char* name, int flags);
    static int open(const char* name, int flags, mode_t mode);
    static int creat(const char* name, mode_t mode);
    static ssize_t read(int fd, void* buf, size_t len);
    static ssize_t write(int fd, const void* buf, size_t count);
    static ssize_t readlink(const char* path, char* buf, size_t bufsize);
    static int unlink(const char* path);
    static int rename(const char* old_path, const char* new_path);
    static int fsync(int fd);
    static int fdatasync(int fd);
    static void sync();
    static int close(int fd);
    static off_t lseek(int fd, off_t pos, int otigin);
    static ssize_t pread(int fd, void* buf, size_t count, off_t pos);
    static ssize_t pwrite(int fd, const void* buf, size_t count, off_t pos);
    static int ftruncate(int fd, off_t len);
    static int truncate(const char* path, off_t len);
    static int select(int n, fd_set* readfds, fd_set* writefds, fd_set* exceptfds, struct timeval* timeout);
    static int pselect(int n, fd_set* readfds, fd_set* writefds, fd_set* exceptfds, const struct timespec* timeout,
                       const sigset_t* sigmask);
    static int poll(struct pollfd* fds, nfds_t nfds, int timeout);
    static int ppoll(struct pollfd* fds, nfds_t nfds, const struct timespec* timeout, const sigset_t* sigmask);

    static int epoll_create1(int flags);
    static int epoll_ctl(int epfd, int op, int fd, struct epoll_event* event);
    static int epoll_wait(int epfd, struct epoll_event* events, int maxevents, int timeout);
    // BSD/macOS kqueue — DEventLoop macOS 路径用. struct kevent / timespec
    // 类型由 DConfig_Mac.h / DConfig_iOS.h 透传 <sys/event.h>.
    static int kqueue();
    static int kevent(int kq, const struct kevent* changes, int nchanges, struct kevent* events, int nevents,
                      const struct timespec* timeout);

    static void* mmap(void* addr, size_t len, int prot, int flags, int fd, off_t offset);
    static int munmap(void* addr, size_t len);
    // POSIX msync — flush mmap 区域. DFileMap::Flush 用.
    static int msync(void* addr, size_t len, int flags);
    // pipe/fcntl — 给 DEventLoop wake-up pipe + non-blocking fd 设置.
    static int pipe(int fds[2]);
    static int fcntl(int fd, int cmd, int arg);

    //Posix Style — pthread family
    static int pthread_create(pthread_t* thread, const pthread_attr_t* attr, void* (*start)(void*), void* arg);
    static int pthread_attr_init(pthread_attr_t* attr);
    static int pthread_attr_destroy(pthread_attr_t* attr);
    static int pthread_attr_setstacksize(pthread_attr_t* attr, size_t stacksize);
    static int pthread_join(pthread_t thread, void** retval);
    static void pthread_detach(pthread_t tid);
    // 取消 / 信号. cancel 注意: 跨平台行为不一致 (POSIX cancellation points),
    // Dream 使用方应优先靠 flag + 协作退出, cancel 只当 last-resort.
    // pthread_kill(tid, 0) 当 "alive probe" 用 — 返 0 = 还活着.
    static int pthread_cancel(pthread_t thread);
    static int pthread_kill(pthread_t thread, int sig);

    // Cross-platform "kernel thread id" abstraction. Hides Mac/iOS
    // mach_thread_self / pthread_mach_thread_np / pthread_from_mach_thread_np
    // and Linux/Android syscall(SYS_gettid) inside DAPI, so DThread.cpp
    // doesn't need <mach/*.h> or <sys/syscall.h> any more.
    static DUInt32 thread_self_id();                    // current thread's kernel id
    static DUInt32 pthread_to_thread_id(pthread_t t);   // pthread_t -> kernel id
    static pthread_t thread_id_to_pthread(DUInt32 id);  // inverse

    //pthread mutex
    static int pthread_mutex_init(pthread_mutex_t* mutex, const pthread_mutexattr_t* attr);
    static int pthread_mutex_destroy(pthread_mutex_t* mutex);
    static int pthread_mutex_lock(pthread_mutex_t* mutex);
    static int pthread_mutex_trylock(pthread_mutex_t* mutex);
    static int pthread_mutex_unlock(pthread_mutex_t* mutex);
    static int pthread_mutexattr_init(pthread_mutexattr_t* attr);
    static int pthread_mutexattr_destroy(pthread_mutexattr_t* attr);
    static int pthread_mutexattr_settype(pthread_mutexattr_t* attr, int type);

    //pthread cond
    static int pthread_cond_init(pthread_cond_t* cond, const pthread_condattr_t* attr);
    static int pthread_cond_init_monotonic(pthread_cond_t* cond);
    static int pthread_cond_destroy(pthread_cond_t* cond);
    static int pthread_cond_wait(pthread_cond_t* cond, pthread_mutex_t* mutex);
    static int pthread_cond_timedwait(pthread_cond_t* cond, pthread_mutex_t* mutex, const struct timespec* abstime);
    static int pthread_cond_timedwait_rel_ns(pthread_cond_t* cond, pthread_mutex_t* mutex, DUInt64 relNs);
    static int pthread_cond_signal(pthread_cond_t* cond);
    static int pthread_cond_broadcast(pthread_cond_t* cond);

    //pthread rwlock
    static int pthread_rwlock_init(pthread_rwlock_t* rwlock, const pthread_rwlockattr_t* attr);
    static int pthread_rwlock_destroy(pthread_rwlock_t* rwlock);
    static int pthread_rwlock_rdlock(pthread_rwlock_t* rwlock);
    static int pthread_rwlock_tryrdlock(pthread_rwlock_t* rwlock);
    static int pthread_rwlock_wrlock(pthread_rwlock_t* rwlock);
    static int pthread_rwlock_trywrlock(pthread_rwlock_t* rwlock);
    static int pthread_rwlock_unlock(pthread_rwlock_t* rwlock);
    static int pthread_rwlockattr_init(pthread_rwlockattr_t* attr);
    static int pthread_rwlockattr_destroy(pthread_rwlockattr_t* attr);

    //GAI Style
    static int getaddrinfo(const char* node, const char* service, const struct addrinfo* hints, struct addrinfo** res);

    //Time
    static int clock_gettime(int clk_id, struct timespec* tp);
    static int nanosleep(const struct timespec* req, struct timespec* rem);
    static int sched_yield();

    //CRT errno location (platform primitive)
    static int* errno_ptr();

    //Process control
    static void _exit(int code);

public:
    // ---------------------------------------------------------------
    // Test hooks — let单测 inject custom syscall behavior without
    // patching the real OS. Hooks fire only when DUnixAPI:: is the
    // dispatch target, i.e. only in non-NDEBUG builds (NDEBUG的宏直通
    // ::xxx，零开销)。所以生产构建一行代码都不变。
    //
    // 用法（直接函数指针）：
    //   DUnixAPI::SetHook_clock_gettime([](int, struct timespec* tp){
    //       tp->tv_sec = 1700000000; tp->tv_nsec = 0; return 0;
    //   });
    //   ... 测试 ...
    //   DUnixAPI::SetHook_clock_gettime(nullptr);
    //
    // 用法（RAII）：见 DScopedHook_* 类。
    // ---------------------------------------------------------------
    typedef int (*hook_clock_gettime_t)(int clk_id, struct timespec* tp);
    typedef int (*hook_nanosleep_t)(const struct timespec* req, struct timespec* rem);
    typedef int* (*hook_errno_ptr_t)();
    typedef ssize_t (*hook_read_t)(int fd, void* buf, size_t len);
    typedef ssize_t (*hook_write_t)(int fd, const void* buf, size_t count);
    typedef int (*hook_open_t)(const char* name, int flags, mode_t mode);
    typedef int (*hook_close_t)(int fd);
    typedef off_t (*hook_lseek_t)(int fd, off_t pos, int origin);
    typedef int (*hook_ftruncate_t)(int fd, off_t len);

    static void SetHook_clock_gettime(hook_clock_gettime_t hook);
    static void SetHook_nanosleep(hook_nanosleep_t hook);
    static void SetHook_errno_ptr(hook_errno_ptr_t hook);
    static void SetHook_read(hook_read_t hook);
    static void SetHook_write(hook_write_t hook);
    static void SetHook_open(hook_open_t hook);
    static void SetHook_close(hook_close_t hook);
    static void SetHook_lseek(hook_lseek_t hook);
    static void SetHook_ftruncate(hook_ftruncate_t hook);
    static void ClearAllHooks();

    D_DISALLOW_ALL_DEFAULT(DUnixAPI)
};

// RAII guards for tests. 构造时安装 hook，析构时恢复为 nullptr。
class DAPI DScopedHook_clock_gettime
{
public:
    explicit DScopedHook_clock_gettime(DUnixAPI::hook_clock_gettime_t h)
    {
        DUnixAPI::SetHook_clock_gettime(h);
    }
    ~DScopedHook_clock_gettime()
    {
        DUnixAPI::SetHook_clock_gettime(nullptr);
    }
    D_DISALLOW_COPY_AND_ASSIGN(DScopedHook_clock_gettime)
};

class DAPI DScopedHook_nanosleep
{
public:
    explicit DScopedHook_nanosleep(DUnixAPI::hook_nanosleep_t h)
    {
        DUnixAPI::SetHook_nanosleep(h);
    }
    ~DScopedHook_nanosleep()
    {
        DUnixAPI::SetHook_nanosleep(nullptr);
    }
    D_DISALLOW_COPY_AND_ASSIGN(DScopedHook_nanosleep)
};

#if defined(NDEBUG)
#define DUNIX_API_wait ::wait
#define DUNIX_API_kill ::kill
#define DUNIX_API_getpid ::getpid
#define DUNIX_API_getppid ::getppid
#define DUNIX_API_getcwd ::getcwd
#define DUNIX_API_dlopen ::dlopen
#define DUNIX_API_dlsym ::dlsym
#define DUNIX_API_dlclose ::dlclose
#define DUNIX_API_dlerror ::dlerror
#define DUNIX_API_statvfs ::statvfs
#define DUNIX_API_fork DUnixAPI::fork
#define DUNIX_API_posix_spawn_child DUnixAPI::posix_spawn_child
#define DUNIX_API_waitpid ::waitpid
#define DUNIX_API_pipe2 DUnixAPI::pipe2
#define DUNIX_API_realpath ::realpath
#define DUNIX_API_isatty ::isatty
#define DUNIX_API_close_inherited_fds_async_safe DUnixAPI::close_inherited_fds_async_safe
#define DUNIX_API_poll ::poll
#define DUNIX_API_ppoll DUnixAPI::ppoll
#define DUNIX_API_select ::select
#define DUNIX_API_pselect ::pselect
#define DUNIX_API_sigpipe_block DUnixAPI::sigpipe_block
#define DUNIX_API_sigpipe_restore DUnixAPI::sigpipe_restore
#define DUNIX_API_getaddrinfo ::getaddrinfo
#define DUNIX_API_open ::open
#define DUNIX_API_creat ::creat
#define DUNIX_API_close ::close
#define DUNIX_API_read ::read
#define DUNIX_API_write ::write
#define DUNIX_API_readlink ::readlink
#define DUNIX_API_unlink ::unlink
#define DUNIX_API_rename ::rename
#define DUNIX_API_lseek ::lseek
#define DUNIX_API_ftruncate ::ftruncate
#define DUNIX_API_truncate ::truncate
#define DUNIX_API_fsync ::fsync
#define DUNIX_API_fdatasync DUnixAPI::fdatasync
#define DUNIX_API_sync ::sync
#define DUNIX_API_pread ::pread
#define DUNIX_API_pwrite ::pwrite
#define DUNIX_API_clock_gettime ::clock_gettime
#define DUNIX_API_nanosleep ::nanosleep
#define DUNIX_API_sched_yield ::sched_yield
#define DUNIX_API_errno_ptr DUnixAPI::errno_ptr
#define DUNIX_API__exit ::_exit
#define DUNIX_API_pthread_create ::pthread_create
#define DUNIX_API_pthread_attr_init ::pthread_attr_init
#define DUNIX_API_pthread_attr_destroy ::pthread_attr_destroy
#define DUNIX_API_pthread_attr_setstacksize ::pthread_attr_setstacksize
#define DUNIX_API_pthread_join ::pthread_join
#define DUNIX_API_pthread_detach ::pthread_detach
#define DUNIX_API_pthread_cancel DUnixAPI::pthread_cancel
#define DUNIX_API_pthread_kill ::pthread_kill
#define DUNIX_API_thread_self_id DUnixAPI::thread_self_id
#define DUNIX_API_pthread_to_thread_id DUnixAPI::pthread_to_thread_id
#define DUNIX_API_thread_id_to_pthread DUnixAPI::thread_id_to_pthread
#define DUNIX_API_pthread_mutex_init ::pthread_mutex_init
#define DUNIX_API_pthread_mutex_destroy ::pthread_mutex_destroy
#define DUNIX_API_pthread_mutex_lock ::pthread_mutex_lock
#define DUNIX_API_pthread_mutex_trylock ::pthread_mutex_trylock
#define DUNIX_API_pthread_mutex_unlock ::pthread_mutex_unlock
#define DUNIX_API_pthread_mutexattr_init ::pthread_mutexattr_init
#define DUNIX_API_pthread_mutexattr_destroy ::pthread_mutexattr_destroy
#define DUNIX_API_pthread_mutexattr_settype ::pthread_mutexattr_settype
#define DUNIX_API_pthread_cond_init ::pthread_cond_init
#define DUNIX_API_pthread_cond_init_monotonic DUnixAPI::pthread_cond_init_monotonic
#define DUNIX_API_pthread_cond_destroy ::pthread_cond_destroy
#define DUNIX_API_pthread_cond_wait ::pthread_cond_wait
#define DUNIX_API_pthread_cond_timedwait ::pthread_cond_timedwait
#define DUNIX_API_pthread_cond_timedwait_rel_ns DUnixAPI::pthread_cond_timedwait_rel_ns
#define DUNIX_API_pthread_cond_signal ::pthread_cond_signal
#define DUNIX_API_pthread_cond_broadcast ::pthread_cond_broadcast
#define DUNIX_API_pthread_rwlock_init ::pthread_rwlock_init
#define DUNIX_API_pthread_rwlock_destroy ::pthread_rwlock_destroy
#define DUNIX_API_pthread_rwlock_rdlock ::pthread_rwlock_rdlock
#define DUNIX_API_pthread_rwlock_tryrdlock ::pthread_rwlock_tryrdlock
#define DUNIX_API_pthread_rwlock_wrlock ::pthread_rwlock_wrlock
#define DUNIX_API_pthread_rwlock_trywrlock ::pthread_rwlock_trywrlock
#define DUNIX_API_pthread_rwlock_unlock ::pthread_rwlock_unlock
#define DUNIX_API_pthread_rwlockattr_init ::pthread_rwlockattr_init
#define DUNIX_API_pthread_rwlockattr_destroy ::pthread_rwlockattr_destroy
// mmap/事件循环族 — Debug 分支有, Release 这边曾漏配 → DFile.cpp (DFileMap)
// Release 编不过. 宏只在展开点求值, epoll(Linux)/kqueue(Mac) 平台专属符号
// 定义在这无害 (使用方都有平台 guard).
#define DUNIX_API_mmap ::mmap
#define DUNIX_API_munmap ::munmap
#define DUNIX_API_msync ::msync
#define DUNIX_API_epoll_create1 ::epoll_create1
#define DUNIX_API_epoll_ctl ::epoll_ctl
#define DUNIX_API_epoll_wait ::epoll_wait
#define DUNIX_API_kqueue ::kqueue
#define DUNIX_API_kevent ::kevent
#define DUNIX_API_pipe ::pipe
#define DUNIX_API_fcntl ::fcntl
#else
#define DUNIX_API_wait DUnixAPI::wait
#define DUNIX_API_kill DUnixAPI::kill
#define DUNIX_API_getpid DUnixAPI::getpid
#define DUNIX_API_getppid DUnixAPI::getppid
#define DUNIX_API_getcwd DUnixAPI::getcwd
#define DUNIX_API_dlopen DUnixAPI::dlopen
#define DUNIX_API_dlsym DUnixAPI::dlsym
#define DUNIX_API_dlclose DUnixAPI::dlclose
#define DUNIX_API_dlerror DUnixAPI::dlerror
#define DUNIX_API_statvfs DUnixAPI::statvfs
#define DUNIX_API_fork DUnixAPI::fork
#define DUNIX_API_posix_spawn_child DUnixAPI::posix_spawn_child
#define DUNIX_API_waitpid DUnixAPI::waitpid
#define DUNIX_API_pipe2 DUnixAPI::pipe2
#define DUNIX_API_realpath DUnixAPI::realpath
#define DUNIX_API_isatty DUnixAPI::isatty
#define DUNIX_API_close_inherited_fds_async_safe DUnixAPI::close_inherited_fds_async_safe
#define DUNIX_API_poll DUnixAPI::poll
#define DUNIX_API_ppoll DUnixAPI::ppoll
#define DUNIX_API_select DUnixAPI::select
#define DUNIX_API_pselect DUnixAPI::pselect
#define DUNIX_API_sigpipe_block DUnixAPI::sigpipe_block
#define DUNIX_API_sigpipe_restore DUnixAPI::sigpipe_restore
#define DUNIX_API_getaddrinfo DUnixAPI::getaddrinfo
#define DUNIX_API_open DUnixAPI::open
#define DUNIX_API_creat DUnixAPI::creat
#define DUNIX_API_close DUnixAPI::close
#define DUNIX_API_read DUnixAPI::read
#define DUNIX_API_write DUnixAPI::write
#define DUNIX_API_readlink DUnixAPI::readlink
#define DUNIX_API_unlink DUnixAPI::unlink
#define DUNIX_API_rename DUnixAPI::rename
#define DUNIX_API_lseek DUnixAPI::lseek
#define DUNIX_API_ftruncate DUnixAPI::ftruncate
#define DUNIX_API_truncate DUnixAPI::truncate
#define DUNIX_API_fsync DUnixAPI::fsync
#define DUNIX_API_fdatasync DUnixAPI::fdatasync
#define DUNIX_API_sync DUnixAPI::sync
#define DUNIX_API_pread DUnixAPI::pread
#define DUNIX_API_pwrite DUnixAPI::pwrite
#define DUNIX_API_clock_gettime DUnixAPI::clock_gettime
#define DUNIX_API_nanosleep DUnixAPI::nanosleep
#define DUNIX_API_sched_yield DUnixAPI::sched_yield
#define DUNIX_API_errno_ptr DUnixAPI::errno_ptr
#define DUNIX_API__exit DUnixAPI::_exit
#define DUNIX_API_pthread_create DUnixAPI::pthread_create
#define DUNIX_API_pthread_attr_init DUnixAPI::pthread_attr_init
#define DUNIX_API_pthread_attr_destroy DUnixAPI::pthread_attr_destroy
#define DUNIX_API_pthread_attr_setstacksize DUnixAPI::pthread_attr_setstacksize
#define DUNIX_API_pthread_join DUnixAPI::pthread_join
#define DUNIX_API_pthread_detach DUnixAPI::pthread_detach
#define DUNIX_API_pthread_cancel DUnixAPI::pthread_cancel
#define DUNIX_API_pthread_kill DUnixAPI::pthread_kill
#define DUNIX_API_thread_self_id DUnixAPI::thread_self_id
#define DUNIX_API_pthread_to_thread_id DUnixAPI::pthread_to_thread_id
#define DUNIX_API_thread_id_to_pthread DUnixAPI::thread_id_to_pthread
#define DUNIX_API_pthread_mutex_init DUnixAPI::pthread_mutex_init
#define DUNIX_API_pthread_mutex_destroy DUnixAPI::pthread_mutex_destroy
#define DUNIX_API_pthread_mutex_lock DUnixAPI::pthread_mutex_lock
#define DUNIX_API_pthread_mutex_trylock DUnixAPI::pthread_mutex_trylock
#define DUNIX_API_pthread_mutex_unlock DUnixAPI::pthread_mutex_unlock
#define DUNIX_API_pthread_mutexattr_init DUnixAPI::pthread_mutexattr_init
#define DUNIX_API_pthread_mutexattr_destroy DUnixAPI::pthread_mutexattr_destroy
#define DUNIX_API_pthread_mutexattr_settype DUnixAPI::pthread_mutexattr_settype
#define DUNIX_API_pthread_cond_init DUnixAPI::pthread_cond_init
#define DUNIX_API_pthread_cond_init_monotonic DUnixAPI::pthread_cond_init_monotonic
#define DUNIX_API_pthread_cond_destroy DUnixAPI::pthread_cond_destroy
#define DUNIX_API_pthread_cond_wait DUnixAPI::pthread_cond_wait
#define DUNIX_API_pthread_cond_timedwait DUnixAPI::pthread_cond_timedwait
#define DUNIX_API_pthread_cond_timedwait_rel_ns DUnixAPI::pthread_cond_timedwait_rel_ns
#define DUNIX_API_pthread_cond_signal DUnixAPI::pthread_cond_signal
#define DUNIX_API_pthread_cond_broadcast DUnixAPI::pthread_cond_broadcast
#define DUNIX_API_pthread_rwlock_init DUnixAPI::pthread_rwlock_init
#define DUNIX_API_pthread_rwlock_destroy DUnixAPI::pthread_rwlock_destroy
#define DUNIX_API_pthread_rwlock_rdlock DUnixAPI::pthread_rwlock_rdlock
#define DUNIX_API_pthread_rwlock_tryrdlock DUnixAPI::pthread_rwlock_tryrdlock
#define DUNIX_API_pthread_rwlock_wrlock DUnixAPI::pthread_rwlock_wrlock
#define DUNIX_API_pthread_rwlock_trywrlock DUnixAPI::pthread_rwlock_trywrlock
#define DUNIX_API_pthread_rwlock_unlock DUnixAPI::pthread_rwlock_unlock
#define DUNIX_API_pthread_rwlockattr_init DUnixAPI::pthread_rwlockattr_init
#define DUNIX_API_pthread_rwlockattr_destroy DUnixAPI::pthread_rwlockattr_destroy
#define DUNIX_API_mmap DUnixAPI::mmap
#define DUNIX_API_munmap DUnixAPI::munmap
#define DUNIX_API_msync DUnixAPI::msync
#define DUNIX_API_epoll_create1 DUnixAPI::epoll_create1
#define DUNIX_API_epoll_ctl DUnixAPI::epoll_ctl
#define DUNIX_API_epoll_wait DUnixAPI::epoll_wait
#define DUNIX_API_kqueue DUnixAPI::kqueue
#define DUNIX_API_kevent DUnixAPI::kevent
#define DUNIX_API_pipe DUnixAPI::pipe
#define DUNIX_API_fcntl DUnixAPI::fcntl
#endif


#endif  // !BUILD_FOR_WINDOWS

