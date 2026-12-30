//
//  DAPI_Unix.cpp
//
//  DUnixAPI: POSIX 系统调用包装 (+ 测试钩子).
//  (2026-09 从 DAPI.cpp 拆出; 前导头必须第一个 include.)
//
#include "Base/DAPI_Prologue.h"

#if !defined(BUILD_FOR_WINDOWS)


pid_t DUnixAPI::wait(int* status)
{
    pid_t pid = ::wait(status);
    if (pid < 0)
    {
        // 失败时调用方应通过 DError::GetLastAPIError() 取 errno；
        // 这里不主动报错以保持透明转发语义。
    }
    return pid;
}

int DUnixAPI::kill(pid_t pid, int signum)
{
    return ::kill(pid, signum);  // 透明转发, 调用方看返回值 + errno
}

pid_t DUnixAPI::getpid()
{
    return ::getpid();
}

pid_t DUnixAPI::getppid()
{
    return ::getppid();
}

char* DUnixAPI::getcwd(char* buf, size_t size)
{
    return ::getcwd(buf, size);
}

// 动态库 (DDynLib 用)。四个都是纯转发 —— 尤其 dlerror: 它读一次就清空,
// 包装里要是先读了 (比如想在 Debug 下记一条日志), DDynLib 拿到的错误信息就成了 NULL。
void* DUnixAPI::dlopen(const char* path, int flags)
{
    return ::dlopen(path, flags);
}

void* DUnixAPI::dlsym(void* handle, const char* name)
{
    return ::dlsym(handle, name);
}

int DUnixAPI::dlclose(void* handle)
{
    return ::dlclose(handle);
}

const char* DUnixAPI::dlerror()
{
    return ::dlerror();  // glibc / Darwin 返 char*, 个别平台返 const char* —— 统一成 const char*
}

// 文件系统容量 (DVolume 用)。纯转发; 成员名与 struct statvfs 同名, 参数里得写 struct 关键字。
int DUnixAPI::statvfs(const char* path, struct statvfs* buf)
{
    return ::statvfs(path, buf);
}

static __thread DUInt32 g_tls_tid = 0;
#if !defined(BUILD_FOR_IOS)
static pthread_once_t g_tid_atfork_once = PTHREAD_ONCE_INIT;

static void _ResetChildTid()
{
    g_tls_tid = 0;
}

static void _RegisterTidAtfork()
{
    ::pthread_atfork(nullptr, nullptr, _ResetChildTid);
}
#endif

// 子进程 (DChildProcess 父进程侧用). 纯转发 —— fork 子进程返回分支顺带清零 TLS tid 缓存 (async-signal-safe).
pid_t DUnixAPI::fork()
{
#if defined(BUILD_FOR_IOS)
    errno = ENOSYS;
    return -1;
#else
    pid_t pid = ::fork();
    if (pid == 0)
    {
        g_tls_tid = 0;
    }
    return pid;
#endif
}

int DUnixAPI::posix_spawn_child(pid_t* outPid, const int childFd[3], DBool mergeStderrToStdout, const char* cwd,
                                char* const* argv, char* const* envp, DBool detached, int* outErr)
{
    if (outErr != nullptr) *outErr = 0;
    if (outPid == nullptr || childFd == nullptr || argv == nullptr || argv[0] == nullptr)
    {
        if (outErr != nullptr) *outErr = EINVAL;
        return -1;
    }

#if defined(BUILD_FOR_IOS)
    (void)mergeStderrToStdout;
    (void)cwd;
    (void)envp;
    (void)detached;
    return 0;
#elif defined(BUILD_FOR_MAC) || \
    (defined(BUILD_FOR_LINUX) && defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 34)))
    // 1) 父进程若关闭了 0/1/2 使某个 childFd 落在 0..2 内, 回退 fork 路径以防 adddup2 互相覆盖。
    for (int i = 0; i < 3; ++i)
    {
        if (childFd[i] >= 0 && childFd[i] < 3) return 0;
    }
    // 2) 若自定义 envp 改写了 PATH 且 argv[0] 不含 '/', 回退 fork+execvp 以按子进程新 PATH 搜索。
    if (envp != nullptr)
    {
        bool hasSlash = false;
        for (const char* p = argv[0]; *p != '\0'; ++p)
        {
            if (*p == '/')
            {
                hasSlash = true;
                break;
            }
        }
        if (!hasSlash)
        {
            for (int k = 0; envp[k] != nullptr; ++k)
            {
                if (DStdLib::strncmp(envp[k], "PATH=", 5) == 0) return 0;
            }
        }
    }
#if !defined(POSIX_SPAWN_SETSID)
    if (detached) return 0;
#endif

    posix_spawn_file_actions_t fa;
    if (::posix_spawn_file_actions_init(&fa) != 0) return 0;

    posix_spawnattr_t attr;
    if (::posix_spawnattr_init(&attr) != 0)
    {
        ::posix_spawn_file_actions_destroy(&fa);
        return 0;
    }

    int rc = 0;
    for (int i = 0; i < 3 && rc == 0; ++i)
    {
        if (childFd[i] >= 0)
        {
            rc = ::posix_spawn_file_actions_adddup2(&fa, childFd[i], i);
        }
#if defined(BUILD_FOR_MAC)
        else if (!(i == 2 && mergeStderrToStdout))
        {
            rc = ::posix_spawn_file_actions_addinherit_np(&fa, i);
        }
#endif
    }
    if (rc == 0 && mergeStderrToStdout)
    {
        rc = ::posix_spawn_file_actions_adddup2(&fa, 1, 2);
    }
    if (rc == 0 && cwd != nullptr && cwd[0] != '\0')
    {
        rc = ::posix_spawn_file_actions_addchdir_np(&fa, cwd);
    }
#if defined(BUILD_FOR_LINUX)
    if (rc == 0)
    {
        // glibc >= 2.34: 在子进程内关闭 >= 3 的全部继承 fd (含已复制完的管道子端与任何外部非 CLOEXEC fd)
        rc = ::posix_spawn_file_actions_addclosefrom_np(&fa, 3);
    }
#endif

    short flags = POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK;
#if defined(BUILD_FOR_MAC)
    flags = (short)(flags | POSIX_SPAWN_CLOEXEC_DEFAULT);
#endif
#if defined(POSIX_SPAWN_SETSID)
    if (detached) flags = (short)(flags | POSIX_SPAWN_SETSID);
#endif

    sigset_t allSigs;
    sigset_t emptySigs;
    sigfillset(&allSigs);
    sigemptyset(&emptySigs);
    if (rc == 0) rc = ::posix_spawnattr_setsigdefault(&attr, &allSigs);
    if (rc == 0) rc = ::posix_spawnattr_setsigmask(&attr, &emptySigs);
    if (rc == 0) rc = ::posix_spawnattr_setflags(&attr, flags);

    if (rc != 0)
    {
        ::posix_spawnattr_destroy(&attr);
        ::posix_spawn_file_actions_destroy(&fa);
        return 0;
    }

#if defined(BUILD_FOR_MAC)
    char** useEnv = (envp != nullptr) ? (char**)envp : (*_NSGetEnviron());
#else
    extern char** environ;
    char** useEnv = (envp != nullptr) ? (char**)envp : environ;
#endif

    pid_t pid = -1;
    int err = ::posix_spawnp(&pid, argv[0], &fa, &attr, argv, useEnv);
    ::posix_spawnattr_destroy(&attr);
    ::posix_spawn_file_actions_destroy(&fa);

    if (err == 0)
    {
        *outPid = pid;
        return 1;
    }
    if (outErr != nullptr) *outErr = err;
    return -1;
#else
    (void)mergeStderrToStdout;
    (void)cwd;
    (void)envp;
    (void)detached;
    return 0;
#endif
}

pid_t DUnixAPI::waitpid(pid_t pid, int* status, int options)
{
    return ::waitpid(pid, status, options);
}

int DUnixAPI::pipe2(int fds[2], int flags)
{
#if defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
    return ::pipe2(fds, flags);
#else
    (void)fds;
    (void)flags;
    errno = ENOSYS;  // Darwin 没有 pipe2: 调用方走 pipe + fcntl(FD_CLOEXEC) 两步 (见 DProcess.cpp)
    return -1;
#endif
}

char* DUnixAPI::realpath(const char* path, char* resolved)
{
    return ::realpath(path, resolved);
}

int DUnixAPI::isatty(int fd)
{
    return ::isatty(fd);
}

void DUnixAPI::close_inherited_fds_async_safe(int minFd, int keepFd)
{
    const int savedErr = errno;
    if (minFd < 0) minFd = 0;

#if (defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)) && defined(SYS_close_range)
    if (keepFd < minFd)
    {
        if (::syscall(SYS_close_range, (unsigned int)minFd, ~0U, 0U) == 0)
        {
            errno = savedErr;
            return;
        }
    }
    else
    {
        bool ok = true;
        if (keepFd > minFd)
        {
            ok = (::syscall(SYS_close_range, (unsigned int)minFd, (unsigned int)(keepFd - 1), 0U) == 0);
        }
        if (ok && (unsigned int)keepFd < ~0U)
        {
            ok = (::syscall(SYS_close_range, (unsigned int)(keepFd + 1), ~0U, 0U) == 0);
        }
        if (ok)
        {
            errno = savedErr;
            return;
        }
    }
#endif

#if (defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)) && defined(SYS_getdents64)
    struct _DLinuxDirent64
    {
        DUInt64 d_ino;
        DInt64 d_off;
        unsigned short d_reclen;
        unsigned char d_type;
        char d_name[1];
    };
    int dirFd = ::open("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirFd >= 0)
    {
        alignas(8) char buf[1024];
        for (;;)
        {
            long nread = ::syscall(SYS_getdents64, dirFd, buf, sizeof(buf));
            if (nread <= 0) break;
            long bpos = 0;
            while (bpos < nread)
            {
                const _DLinuxDirent64* d = (const _DLinuxDirent64*)(buf + bpos);
                if (d->d_reclen == 0) break;
                const char* s = d->d_name;
                if (s[0] >= '0' && s[0] <= '9')
                {
                    long v = 0;
                    bool digitsOnly = true;
                    for (int k = 0; s[k] != '\0'; ++k)
                    {
                        if (s[k] < '0' || s[k] > '9' || v > 214748364L)
                        {
                            digitsOnly = false;
                            break;
                        }
                        v = v * 10 + (s[k] - '0');
                    }
                    int fd = (int)v;
                    if (digitsOnly && fd >= minFd && fd != keepFd && fd != dirFd)
                    {
                        ::close(fd);
                    }
                }
                bpos += d->d_reclen;
            }
        }
        ::close(dirFd);
        errno = savedErr;
        return;
    }
#endif

    int maxFd = 4096;
    for (int fd = minFd; fd < maxFd; ++fd)
    {
        if (fd != keepFd)
        {
            ::close(fd);
        }
    }
    errno = savedErr;
}

// SIGPIPE 屏蔽 / 恢复 —— 语义见 DAPI_Unix.h (原 DChildProcess::WriteStdin 里那段, 原样搬来).
void DUnixAPI::sigpipe_block(SigpipeState* st)
{
    const int savedErr = errno;
    sigset_t pipeMask, pending;
    sigemptyset(&pipeMask);
    sigaddset(&pipeMask, SIGPIPE);
    sigemptyset(&pending);
    ::sigpending(&pending);
    st->wasPending = (sigismember(&pending, SIGPIPE) == 1) ? 1 : 0;
    ::pthread_sigmask(SIG_BLOCK, &pipeMask, &st->oldMask);
    errno = savedErr;
}

void DUnixAPI::sigpipe_restore(SigpipeState* st, int gotEpipe)
{
    const int savedErr = errno;
    if (gotEpipe && !st->wasPending)
    {
        sigset_t pipeMask, pending;
        sigemptyset(&pipeMask);
        sigaddset(&pipeMask, SIGPIPE);
        sigemptyset(&pending);
        ::sigpending(&pending);
        if (sigismember(&pending, SIGPIPE) == 1)
        {
#if defined(BUILD_FOR_LINUX) || (defined(BUILD_FOR_ANDROID) && defined(__ANDROID_API__) && __ANDROID_API__ >= 23)
            // 非阻塞消化: 避免多线程竞争同一进程级挂起 SIGPIPE 时阻塞在 sigwait 死锁.
            struct timespec zeroTs = { 0, 0 };
            (void)::sigtimedwait(&pipeMask, nullptr, &zeroTs);
#else
            int sig = 0;
            (void)::sigwait(&pipeMask, &sig);
#endif
        }
    }
    ::pthread_sigmask(SIG_SETMASK, &st->oldMask, NULL);
    errno = savedErr;
}

// mmap/munmap/msync — DFileMap (mmap-based file map) 包装. Win 走
// CreateFileMappingW/MapViewOfFile/UnmapViewOfFile, POSIX 走这三个.
void* DUnixAPI::mmap(void* addr, size_t len, int prot, int flags, int fd, off_t offset)
{
    return ::mmap(addr, len, prot, flags, fd, offset);
}

int DUnixAPI::munmap(void* addr, size_t len)
{
    return ::munmap(addr, len);
}

int DUnixAPI::msync(void* addr, size_t len, int flags)
{
    return ::msync(addr, len, flags);
}

// epoll family — DEventLoop / DIOPoller 用. macOS 没有 epoll (走 kqueue 路径),
// 这里 Linux/Android 走 ::epoll_*, 其它平台 stub 出错并设 ENOSYS.
int DUnixAPI::epoll_create1(int flags)
{
#if defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
    return ::epoll_create1(flags);
#else
    (void)flags;
    errno = ENOSYS;
    return -1;
#endif
}

int DUnixAPI::epoll_ctl(int epfd, int op, int fd, struct epoll_event* event)
{
#if defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
    return ::epoll_ctl(epfd, op, fd, event);
#else
    (void)epfd;
    (void)op;
    (void)fd;
    (void)event;
    errno = ENOSYS;
    return -1;
#endif
}

int DUnixAPI::epoll_wait(int epfd, struct epoll_event* events, int maxevents, int timeout)
{
#if defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
    return ::epoll_wait(epfd, events, maxevents, timeout);
#else
    (void)epfd;
    (void)events;
    (void)maxevents;
    (void)timeout;
    errno = ENOSYS;
    return -1;
#endif
}

// kqueue/kevent — BSD/macOS/iOS 路径. 其它平台 stub.
int DUnixAPI::kqueue()
{
#if defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    return ::kqueue();
#else
    errno = ENOSYS;
    return -1;
#endif
}

int DUnixAPI::kevent(int kq, const struct kevent* changes, int nchanges, struct kevent* events, int nevents,
                     const struct timespec* timeout)
{
#if defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    return ::kevent(kq, changes, nchanges, events, nevents, timeout);
#else
    (void)kq;
    (void)changes;
    (void)nchanges;
    (void)events;
    (void)nevents;
    (void)timeout;
    errno = ENOSYS;
    return -1;
#endif
}

// pipe/fcntl — pipe(2) 创建一对 fd, fcntl 设 O_NONBLOCK / FD_CLOEXEC.
int DUnixAPI::pipe(int fds[2])
{
    return ::pipe(fds);
}

int DUnixAPI::fcntl(int fd, int cmd, int arg)
{
    return ::fcntl(fd, cmd, arg);
}


int DUnixAPI::pthread_create(pthread_t* thread, const pthread_attr_t* attr, void* (*start)(void*), void* arg)
{
    return ::pthread_create(thread, attr, start, arg);
}

int DUnixAPI::pthread_attr_init(pthread_attr_t* attr)
{
    return ::pthread_attr_init(attr);
}

int DUnixAPI::pthread_attr_destroy(pthread_attr_t* attr)
{
    return ::pthread_attr_destroy(attr);
}

int DUnixAPI::pthread_attr_setstacksize(pthread_attr_t* attr, size_t stacksize)
{
    return ::pthread_attr_setstacksize(attr, stacksize);
}

int DUnixAPI::pthread_join(pthread_t thread, void** retval)
{
    return ::pthread_join(thread, retval);
}

void DUnixAPI::pthread_detach(pthread_t tid)
{
    ::pthread_detach(tid);
}

int DUnixAPI::pthread_cancel(pthread_t thread)
{
#if defined(BUILD_FOR_ANDROID)
    (void)thread;
    return ENOSYS;
#else
    return ::pthread_cancel(thread);
#endif
}

int DUnixAPI::pthread_kill(pthread_t thread, int sig)
{
    return ::pthread_kill(thread, sig);
}

DUInt32 DUnixAPI::thread_self_id()
{
    // TLS 缓存 (优化): 线程 id 对一个线程恒定, 但取它是一次 syscall (Linux
    // SYS_gettid / mach 调用) — 而 DMutexLock::Lock/Unlock 每次加解锁、DLog
    // 每条日志都调一次. 首查后存 __thread 变量, 热路径降为一次 TLS 读;
    // pthread_atfork 在 fork 子进程中自动重置 g_tls_tid = 0.
    if (g_tls_tid != 0) return g_tls_tid;
#if !defined(BUILD_FOR_IOS)
    ::pthread_once(&g_tid_atfork_once, _RegisterTidAtfork);
#endif
#if (defined(BUILD_FOR_IOS) && (BUILD_FOR_IOS == 1)) || (defined(BUILD_FOR_MAC) && (BUILD_FOR_MAC == 1))
    // 不用 mach_thread_self() — 它每次调用给 port 加一个引用, 不配对
    // mach_port_deallocate 就泄漏内核对象. pthread_mach_thread_np 返回
    // 同一个 port 编号但不取引用, 也与 pthread_to_thread_id 同源 (审计).
    g_tls_tid = (DUInt32)::pthread_mach_thread_np(::pthread_self());
#elif defined(BUILD_FOR_ANDROID) || defined(BUILD_FOR_LINUX)
    g_tls_tid = (DUInt32)::syscall(SYS_gettid);
#endif
    return g_tls_tid;
}

DUInt32 DUnixAPI::pthread_to_thread_id(pthread_t t)
{
#if (defined(BUILD_FOR_IOS) && (BUILD_FOR_IOS == 1)) || (defined(BUILD_FOR_MAC) && (BUILD_FOR_MAC == 1))
    return (DUInt32)::pthread_mach_thread_np(t);
#else
    if (::pthread_equal(t, ::pthread_self())) return thread_self_id();
    DUInt64 raw = (DUInt64)t;
    return (DUInt32)(raw ^ (raw >> 32));
#endif
}

pthread_t DUnixAPI::thread_id_to_pthread(DUInt32 id)
{
#if (defined(BUILD_FOR_IOS) && (BUILD_FOR_IOS == 1)) || (defined(BUILD_FOR_MAC) && (BUILD_FOR_MAC == 1))
    return ::pthread_from_mach_thread_np((mach_port_t)id);
#else
    // Linux/Android 64 位下 pthread_t 是指向线程控制块的指针, 不能把 32 位整数强转为野指针!
    if (id != 0 && id == thread_self_id()) return ::pthread_self();
    return (pthread_t)0;
#endif
}

int DUnixAPI::pthread_mutex_init(pthread_mutex_t* mutex, const pthread_mutexattr_t* attr)
{
    return ::pthread_mutex_init(mutex, attr);
}
int DUnixAPI::pthread_mutex_destroy(pthread_mutex_t* mutex)
{
    return ::pthread_mutex_destroy(mutex);
}
int DUnixAPI::pthread_mutex_lock(pthread_mutex_t* mutex)
{
    return ::pthread_mutex_lock(mutex);
}
int DUnixAPI::pthread_mutex_trylock(pthread_mutex_t* mutex)
{
    // EBUSY 属正常锁竞争返回, 纯转发不记错误日志.
    return ::pthread_mutex_trylock(mutex);
}
int DUnixAPI::pthread_mutex_unlock(pthread_mutex_t* mutex)
{
    return ::pthread_mutex_unlock(mutex);
}
int DUnixAPI::pthread_mutexattr_init(pthread_mutexattr_t* attr)
{
    return ::pthread_mutexattr_init(attr);
}
int DUnixAPI::pthread_mutexattr_destroy(pthread_mutexattr_t* attr)
{
    return ::pthread_mutexattr_destroy(attr);
}
int DUnixAPI::pthread_mutexattr_settype(pthread_mutexattr_t* attr, int type)
{
    return ::pthread_mutexattr_settype(attr, type);
}

int DUnixAPI::pthread_cond_init(pthread_cond_t* cond, const pthread_condattr_t* attr)
{
    return ::pthread_cond_init(cond, attr);
}
int DUnixAPI::pthread_cond_init_monotonic(pthread_cond_t* cond)
{
#if defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
    pthread_condattr_t attr;
    if (::pthread_condattr_init(&attr) == 0)
    {
        ::pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
        int rc = ::pthread_cond_init(cond, &attr);
        ::pthread_condattr_destroy(&attr);
        return rc;
    }
#endif
    return ::pthread_cond_init(cond, nullptr);
}
int DUnixAPI::pthread_cond_destroy(pthread_cond_t* cond)
{
    return ::pthread_cond_destroy(cond);
}
int DUnixAPI::pthread_cond_wait(pthread_cond_t* cond, pthread_mutex_t* mutex)
{
    return ::pthread_cond_wait(cond, mutex);
}
int DUnixAPI::pthread_cond_timedwait(pthread_cond_t* cond, pthread_mutex_t* mutex, const struct timespec* abs)
{
    return ::pthread_cond_timedwait(cond, mutex, abs);
}
int DUnixAPI::pthread_cond_timedwait_rel_ns(pthread_cond_t* cond, pthread_mutex_t* mutex, DUInt64 relNs)
{
#if defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    struct timespec rel;
    rel.tv_sec = (time_t)(relNs / 1000000000ULL);
    rel.tv_nsec = (long)(relNs % 1000000000ULL);
    return ::pthread_cond_timedwait_relative_np(cond, mutex, &rel);
#else
    struct timespec abs;
    DUNIX_API_clock_gettime(CLOCK_MONOTONIC, &abs);
    DUInt64 ns = (DUInt64)abs.tv_nsec + relNs;
    abs.tv_sec += (time_t)(ns / 1000000000ULL);
    abs.tv_nsec = (long)(ns % 1000000000ULL);
    return ::pthread_cond_timedwait(cond, mutex, &abs);
#endif
}
int DUnixAPI::pthread_cond_signal(pthread_cond_t* cond)
{
    return ::pthread_cond_signal(cond);
}
int DUnixAPI::pthread_cond_broadcast(pthread_cond_t* cond)
{
    return ::pthread_cond_broadcast(cond);
}

int DUnixAPI::pthread_rwlock_init(pthread_rwlock_t* rwlock, const pthread_rwlockattr_t* attr)
{
    return ::pthread_rwlock_init(rwlock, attr);
}
int DUnixAPI::pthread_rwlock_destroy(pthread_rwlock_t* rwlock)
{
    return ::pthread_rwlock_destroy(rwlock);
}
int DUnixAPI::pthread_rwlock_rdlock(pthread_rwlock_t* rwlock)
{
    return ::pthread_rwlock_rdlock(rwlock);
}
int DUnixAPI::pthread_rwlock_tryrdlock(pthread_rwlock_t* rwlock)
{
    // EBUSY 属正常锁竞争返回, 纯转发不记错误日志.
    return ::pthread_rwlock_tryrdlock(rwlock);
}
int DUnixAPI::pthread_rwlock_wrlock(pthread_rwlock_t* rwlock)
{
    return ::pthread_rwlock_wrlock(rwlock);
}
int DUnixAPI::pthread_rwlock_trywrlock(pthread_rwlock_t* rwlock)
{
    // EBUSY 属正常锁竞争返回, 纯转发不记错误日志.
    return ::pthread_rwlock_trywrlock(rwlock);
}
int DUnixAPI::pthread_rwlock_unlock(pthread_rwlock_t* rwlock)
{
    return ::pthread_rwlock_unlock(rwlock);
}
int DUnixAPI::pthread_rwlockattr_init(pthread_rwlockattr_t* attr)
{
    return ::pthread_rwlockattr_init(attr);
}
int DUnixAPI::pthread_rwlockattr_destroy(pthread_rwlockattr_t* attr)
{
    return ::pthread_rwlockattr_destroy(attr);
}

int DUnixAPI::sched_yield()
{
    return ::sched_yield();
}

int DUnixAPI::getaddrinfo(const char* node, const char* service, const struct addrinfo* hints, struct addrinfo** res)
{
    return ::getaddrinfo(node, service, hints, res);
}

// 测试 hooks：原子读写避免后台线程并发调用时的 TOCTOU 空函数指针解引用。
static DAtomPtr g_hook_clock_gettime;
static DAtomPtr g_hook_nanosleep;
static DAtomPtr g_hook_errno_ptr;
static DAtomPtr g_hook_read;
static DAtomPtr g_hook_write;
static DAtomPtr g_hook_open;
static DAtomPtr g_hook_close;
static DAtomPtr g_hook_lseek;
static DAtomPtr g_hook_ftruncate;

void DUnixAPI::SetHook_clock_gettime(hook_clock_gettime_t h)
{
    DAtomStorePtr(&g_hook_clock_gettime, (DVoid*)h);
}
void DUnixAPI::SetHook_nanosleep(hook_nanosleep_t h)
{
    DAtomStorePtr(&g_hook_nanosleep, (DVoid*)h);
}
void DUnixAPI::SetHook_errno_ptr(hook_errno_ptr_t h)
{
    DAtomStorePtr(&g_hook_errno_ptr, (DVoid*)h);
}
void DUnixAPI::SetHook_read(hook_read_t h)
{
    DAtomStorePtr(&g_hook_read, (DVoid*)h);
}
void DUnixAPI::SetHook_write(hook_write_t h)
{
    DAtomStorePtr(&g_hook_write, (DVoid*)h);
}
void DUnixAPI::SetHook_open(hook_open_t h)
{
    DAtomStorePtr(&g_hook_open, (DVoid*)h);
}
void DUnixAPI::SetHook_close(hook_close_t h)
{
    DAtomStorePtr(&g_hook_close, (DVoid*)h);
}
void DUnixAPI::SetHook_lseek(hook_lseek_t h)
{
    DAtomStorePtr(&g_hook_lseek, (DVoid*)h);
}
void DUnixAPI::SetHook_ftruncate(hook_ftruncate_t h)
{
    DAtomStorePtr(&g_hook_ftruncate, (DVoid*)h);
}
void DUnixAPI::ClearAllHooks()
{
    DAtomStorePtr(&g_hook_clock_gettime, nullptr);
    DAtomStorePtr(&g_hook_nanosleep, nullptr);
    DAtomStorePtr(&g_hook_errno_ptr, nullptr);
    DAtomStorePtr(&g_hook_read, nullptr);
    DAtomStorePtr(&g_hook_write, nullptr);
    DAtomStorePtr(&g_hook_open, nullptr);
    DAtomStorePtr(&g_hook_close, nullptr);
    DAtomStorePtr(&g_hook_lseek, nullptr);
    DAtomStorePtr(&g_hook_ftruncate, nullptr);
}

int DUnixAPI::open(const char* name, int flags)
{
    hook_open_t fn = (hook_open_t)DAtomLoadPtr(&g_hook_open);
    if (fn) return fn(name, flags, 0);
    return ::open(name, flags);
}

int DUnixAPI::open(const char* name, int flags, mode_t mode)
{
    hook_open_t fn = (hook_open_t)DAtomLoadPtr(&g_hook_open);
    if (fn) return fn(name, flags, mode);
    return ::open(name, flags, mode);
}

int DUnixAPI::close(int fd)
{
    hook_close_t fn = (hook_close_t)DAtomLoadPtr(&g_hook_close);
    if (fn) return fn(fd);
    return ::close(fd);
}

ssize_t DUnixAPI::read(int fd, void* buf, size_t len)
{
    hook_read_t fn = (hook_read_t)DAtomLoadPtr(&g_hook_read);
    if (fn) return fn(fd, buf, len);
    return ::read(fd, buf, len);
}

ssize_t DUnixAPI::write(int fd, const void* buf, size_t count)
{
    hook_write_t fn = (hook_write_t)DAtomLoadPtr(&g_hook_write);
    if (fn) return fn(fd, buf, count);
    return ::write(fd, buf, count);
}

ssize_t DUnixAPI::readlink(const char* path, char* buf, size_t bufsize)
{
    return ::readlink(path, buf, bufsize);
}

int DUnixAPI::unlink(const char* path)
{
    return ::unlink(path);
}

int DUnixAPI::rename(const char* old_path, const char* new_path)
{
    // POSIX rename: atomic 同 filesystem 时, 跨 fs 失败 (errno=EXDEV).
    // 调用方需要跨 fs 移动时改用 copy + unlink. DLog log rotation 同
    // 分区, 这里简单包装够用.
    return ::rename(old_path, new_path);
}

off_t DUnixAPI::lseek(int fd, off_t pos, int origin)
{
    hook_lseek_t fn = (hook_lseek_t)DAtomLoadPtr(&g_hook_lseek);
    if (fn) return fn(fd, pos, origin);
    return ::lseek(fd, pos, origin);
}

int DUnixAPI::ftruncate(int fd, off_t len)
{
    hook_ftruncate_t fn = (hook_ftruncate_t)DAtomLoadPtr(&g_hook_ftruncate);
    if (fn) return fn(fd, len);
    return ::ftruncate(fd, len);
}

int DUnixAPI::fsync(int fd)
{
    return ::fsync(fd);
}

ssize_t DUnixAPI::pread(int fd, void* buf, size_t count, off_t pos)
{
    return ::pread(fd, buf, count, pos);
}

ssize_t DUnixAPI::pwrite(int fd, const void* buf, size_t count, off_t pos)
{
    return ::pwrite(fd, buf, count, pos);
}

int DUnixAPI::fdatasync(int fd)
{
#if defined(BUILD_FOR_LINUX) || (defined(__GLIBC__) && !defined(__APPLE__))
    return ::fdatasync(fd);
#else
    return ::fsync(fd);  // macOS / iOS 没 fdatasync, fall back to full fsync
#endif
}

void DUnixAPI::sync()
{
    ::sync();
}

int DUnixAPI::clock_gettime(int clk_id, struct timespec* tp)
{
    hook_clock_gettime_t fn = (hook_clock_gettime_t)DAtomLoadPtr(&g_hook_clock_gettime);
    if (fn) return fn(clk_id, tp);
    // macOS clockid_t 是 enum, 不能从 int 隐式转; Linux 是 int. 显式 cast 兼容两边.
    return ::clock_gettime((clockid_t)clk_id, tp);
}

int DUnixAPI::nanosleep(const struct timespec* req, struct timespec* rem)
{
    hook_nanosleep_t fn = (hook_nanosleep_t)DAtomLoadPtr(&g_hook_nanosleep);
    if (fn) return fn(req, rem);
    return ::nanosleep(req, rem);
}

int* DUnixAPI::errno_ptr()
{
    hook_errno_ptr_t fn = (hook_errno_ptr_t)DAtomLoadPtr(&g_hook_errno_ptr);
    if (fn) return fn();
    // 不直接展开 `errno` 宏（它在 <errno.h> 里就是 *__errno_location()），
    // 这样实现既屏蔽了平台差异（glibc/Bionic/Darwin/MSVC CRT），
    // 又把唯一的访问点收敛到 DAPI 里。
    return &errno;
}

void DUnixAPI::_exit(int code)
{
    ::_exit(code);
}

int DUnixAPI::poll(struct pollfd* fds, nfds_t nfds, int timeout)
{
    return ::poll(fds, nfds, timeout);  // (审计 R3.15: 之前只有声明, 调它直接链接失败)
}

// (R3.15) creat / truncate / select / pselect / ppoll were declared in DAPI_Unix.h but never defined:
// any caller failed at link time. Transparent forwards, same as the rest of this file.
int DUnixAPI::creat(const char* name, mode_t mode)
{
    return ::creat(name, mode);
}

int DUnixAPI::truncate(const char* path, off_t len)
{
    return ::truncate(path, len);
}

int DUnixAPI::select(int n, fd_set* readfds, fd_set* writefds, fd_set* exceptfds, struct timeval* timeout)
{
    return ::select(n, readfds, writefds, exceptfds, timeout);
}

int DUnixAPI::pselect(int n, fd_set* readfds, fd_set* writefds, fd_set* exceptfds, const struct timespec* timeout,
                      const sigset_t* sigmask)
{
    return ::pselect(n, readfds, writefds, exceptfds, timeout, sigmask);
}

int DUnixAPI::ppoll(struct pollfd* fds, nfds_t nfds, const struct timespec* timeout, const sigset_t* sigmask)
{
#if defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    // Darwin has no ppoll(): degrade to poll() with a millisecond timeout. The signal mask is NOT applied
    // atomically (callers needing that must use pselect / kqueue EVFILT_SIGNAL); documented limitation.
    (void)sigmask;
    int ms = -1;
    if (timeout != NULL)
    {
        if (timeout->tv_sec < 0)
        {
            ms = 0;
        }
        else if ((DInt64)timeout->tv_sec > (DInt64)(D_INT_MAX / 1000 - 2))
        {
            ms = D_INT_MAX;
        }
        else
        {
            DInt64 totalMs = (DInt64)timeout->tv_sec * 1000LL + ((DInt64)timeout->tv_nsec + 999999LL) / 1000000LL;
            ms = (totalMs > (DInt64)D_INT_MAX) ? D_INT_MAX : (int)totalMs;
        }
    }
    return ::poll(fds, nfds, ms);
#else
    return ::ppoll(fds, nfds, timeout, sigmask);
#endif
}

#endif  // #if !defined(BUILD_FOR_WINDOWS)
