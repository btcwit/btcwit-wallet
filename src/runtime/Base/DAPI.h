//
//  DAPI.h
//
//  Created by BTCWit Contributors on 07/11/2018 for Dream.
//  Copyright 2018. All rights reserved.
//
//  Dream 跨平台 API 抽象层 — Goal 1 的核心:
//    "所有平台依赖都收敛于 DAPI, 其它 Base 文件不直接调系统 API."
//
//  分为 3 个类:
//    DBaseAPI — 跨平台 portable API (RealtimeSec / Sleep / Signal / Fenv 等),
//               每个方法内部按平台分派到 DWinAPI_* 或 DUNIX_API_*. 这是上层
//               (Base 其它类) 应该调的层.
//    DWinAPI  — Win32 API 1:1 包装. ~50 方法. 内含 hook 机制 (SetHook_*) 给
//               测试 mock 时钟 / sleep / 文件读写用.
//    DUnixAPI — POSIX API 1:1 包装. ~40 方法.
//
//  设计要点:
//    1. 看看有哪些系统 API — 一目了然.
//    2. 每个 API 的返回值检查, 失败 log + 错误码归档.
//    3. NDEBUG 区分 — Release 下检查被宏 strip.
//    4. SetHook_* / DScopedHook_* 机制方便单测 mock.
//
//  典型用法 (上层只用 DBaseAPI):
//    DUInt64 t0 = DBaseAPI::MonotonicMs();
//    DBaseAPI::SleepMs(50);
//    DUInt64 elapsed = DBaseAPI::MonotonicMs() - t0;
//

#pragma once

#include "DTypes.h"

///////////////////////////////////////////////////////////////////////////////
// Classes in this file:
//
// DBaseAPI - 基本检查控制
// DWinAPI - Windows下的API
// DUnixAPI - Unix下的API
//
// 使用此类的一些好处
// 1.看看有哪些系统API
// 2.每个API的返回值检查, 如有不对的, 及时报告
// 3.NDEBUG 区分, release下效率不受损失
// 4.方便做 API Hook

class DAPI DBaseAPI
{
public:
    static DVoid EnableErrorCheck(DBool bEnable);

    // 跨平台时间/睡眠原语：内部按平台分派到 DWinAPI_* / DUNIX_API_*。
    // 调用方不再需要 timespec / FILETIME 等系统类型。
    static DUInt64 RealtimeSec();  // 1970-01-01 UTC 起的秒
    static DUInt64 RealtimeNs();   // 同上, 纳秒。**秒与亚秒来自同一次读数** ——
                                   // 想要单调时间戳时别把秒和亚秒从两个时钟拼
    static DUInt64 RealtimeMs();   // 1970-01-01 UTC 起的毫秒（含 sub-秒精度）
    static DUInt64 MonotonicNs();  // 单调纳秒计数（CLOCK_MONOTONIC / QPC）
    static DUInt64 MonotonicMs();  // 单调毫秒计数
    static DVoid SleepSec(DUInt32 sec);
    static DVoid SleepMs(DUInt32 ms);

    // 进程级资源读取: 内部按平台分派 (Win: GetProcessMemoryInfo /
    // GetProcessTimes; POSIX: /proc/self/statm + getrusage). DProcess 等
    // 上层只看 DUInt64 标量, 不需要 PROCESS_MEMORY_COUNTERS / struct rusage.
    static DUInt64 GetWorkingSetBytes();  // 当前进程常驻内存 (字节); 失败返 0
    static DUInt64 GetCPUTimeMs();        // 累计 user+kernel CPU 时间 (毫秒); 失败返 0

    // 跨平台进程资源统计与系统运行时遥测 (对标 libuv uv_getrusage / uv_uptime / uv_loadavg / uv_available_parallelism).
    struct DAPI DProcessRUsage
    {
        DUInt64 userTimeUs;       // 用户态 CPU 时间 (微秒)
        DUInt64 systemTimeUs;     // 内核态 CPU 时间 (微秒)
        DUInt64 maxRssBytes;      // 峰值常驻内存 (字节)
        DUInt64 currentRssBytes;  // 当前常驻内存 (字节)
        DUInt64 pageFaults;       // 缺页次数 (Win PageFaultCount / POSIX ru_majflt)
    };
    static DBool GetProcessRUsage(DProcessRUsage* out);
    static DDouble GetSystemUptimeSec();      // 系统开机以来运行秒数 (>= 0.0)
    static DBool GetLoadAvg(DDouble out[3]);  // 1/5/15 分钟系统平均负载 (Win 填 0 返 true, 同 libuv)
    static DUInt32
    GetAvailableParallelism();  // 进程可用并行核数 (Linux 尊重 sched_getaffinity, Win 尊重处理器组; >= 1)

    // 逻辑 CPU 核数 (含超线程)。Win: GetSystemInfo.dwNumberOfProcessors;
    // POSIX: sysconf(_SC_NPROCESSORS_ONLN)。失败/未知返 1, 调用方按 1 核兜底。
    // 典型用途: worker 池默认定容 (Async/DThreadPool::DefaultWorkerCount)。
    static DUInt32 GetCPUCount();

    // 系统界面语言, 形如 "zh-CN" / "en-US" (BCP-47 风格, 至少带主语言那一段)。
    // Win: GetUserDefaultLocaleName; Mac / iOS: 系统首选语言列表第一项 (CFLocaleCopyPreferredLanguages,
    // 如 "zh-Hans-CN" —— GUI 程序从 Finder 起时环境里没有 LANG, 不能靠环境变量), 取不到再看环境变量;
    // 其它 POSIX: LC_ALL / LC_MESSAGES / LANG 里取, 并把 "zh_CN.UTF-8" 这种规整成 "zh-CN"。
    // 取不到写 "en" 并返 false。
    // 上层 (DreamUI 的 i18n) 只看这个字符串, 不碰任何平台类型。
    static DBool GetUILanguage(char* out, DInt32 cap);

    // errno -> 静态消息表. 跨平台 #ifdef 包了 ~50 个 errno 值.
    static const char* strerror_msg(DInt32 errnum);

    // 环境变量读取 (DStdLib::getenv 走这条). 不存在返 nullptr. 名字与值都是 UTF-8。
    // Win: GetEnvironmentVariableW 转 UTF-8, 不限长度, 返回的指针一直有效 (进程级留存, 不会被下一次调用覆盖;
    // 2026-09-25 以前是 A 版 + 1 KB 线程缓冲: GBK 字节、超长当没设、下次调用覆盖), 不改调用方的 last-error。
    // POSIX: ::getenv。
    static const char* getenv_native(const char* name);

    // POSIX 当前用户 home 目录 (getpwuid_r(getuid())->pw_dir). 写入 buf,
    // 返写入字节数 (不含 NUL). 失败 / Win / 截断返 0. 用于 $HOME 不存在时
    // 的 fallback (见 DPath::GetHomeDir 的 Linux/Mac 分支).
    static DInt32 GetCurrentUserHomeDir(char* buf, DInt32 cap);

    // 用户 Downloads 目录 (UTF-8). Win: SHGetKnownFolderPath(FOLDERID_Downloads) 动态解析,
    // 写入 buf, 返字节长度 (不含 NUL); 失败 / 截断 / 非 Windows 平台置空串并返 0.
    static DInt32 GetUserDownloadsDir(char* buf, DInt32 cap);

    // 设置当前线程调试名称 (UTF-8).
    // Win: SetThreadDescription (截断至 63 宽字符); Linux/Android: pthread_setname_np (15 字节);
    // Mac/iOS: pthread_setname_np (63 字节). 成功返 true.
    static DBool SetCurrentThreadName(const char* name);

    // 父进程 PID. Win: Toolhelp32 快照查询当前进程 th32ParentProcessID; POSIX: getppid(). 失败返 0.
    static DUInt32 GetParentPid();

    // 判断 fd 是否关联交互终端 (Win: GetConsoleMode; POSIX: isatty).
    // 失败静默返 false, 绝不写日志、不污染线程 last-error / errno (供 DLog 安全调用).
    static DBool IsTerminalFd(DInt32 fd);

    // 对当前子进程施加 OS 级沙箱资源限制与特权降级 (供浏览器隔离渲染进程调用):
    //   Win  : Job Object (进程内存上限 + ActiveProcessLimit=1 + KILL_ON_JOB_CLOSE + UI 隔离限制)
    //          + Process Mitigation Policies (ASLR/StrictHandle/ExtensionPointDisable/ImageLoad/ChildProcess)
    //   Linux: prctl(PR_SET_NO_NEW_PRIVS + PR_SET_DUMPABLE=0) + setrlimit(CORE/CPU/DATA/FSIZE/NOFILE)
    //          + seccomp-bpf 危险系统调用拦截滤器
    //   macOS: setrlimit(RLIMIT_CORE=0 / RLIMIT_CPU / RLIMIT_FSIZE / RLIMIT_NOFILE)
    // 成功返回 true；容器/嵌套环境不支持某项时尽力降级不崩溃。
    static DBool ApplyProcessSandbox(DUInt64 maxMemoryBytes, DUInt32 maxCpuSeconds, DBool disallowChildSpawn);

    // 查询本进程已成功生效的 OS 沙箱层位掩码 (Milestone 24 审计用):
    //   bit 0 (0x01): JobObject (Win) / RLIMIT_CORE+CPU (POSIX)
    //   bit 1 (0x02): UI Restrictions (Win) / PR_SET_NO_NEW_PRIVS (Linux)
    //   bit 2 (0x04): Process Mitigation Policies (Win) / PR_SET_DUMPABLE=0 (Linux)
    //   bit 3 (0x08): Child-Process Block (Win NoChildProcess / ActiveProcessLimit=1)
    //   bit 4 (0x10): seccomp-bpf filter active (Linux)
    //   bit 5 (0x20): RLIMIT_FSIZE / RLIMIT_NOFILE applied (POSIX) / ImageLoad NoRemote (Win)
    static DUInt32 GetProcessSandboxFlags();

    // 禁用进程核心转储 (不限制子进程或文件描述符, 适合钱包等 GUI 敏感应用):
    //   Linux/Android: RLIMIT_CORE=0 + prctl(PR_SET_DUMPABLE=0)
    //   macOS/iOS    : RLIMIT_CORE=0
    //   Windows      : SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX)
    static DBool DisableCoreDumps();

    // 敏感内存锁页防换出到 swap/pagefile (best-effort: 权限/配额不足时返 false, 调用方仍应正常继续并 DSecureZero)
    static DBool LockMemory(DVoid* ptr, DSizeT len);
    static DBool UnlockMemory(DVoid* ptr, DSizeT len);

    // 跨平台零 CRT 二进制安全 stdin/stdout 管道读写 (供多进程 IPC 帧收发使用)。
    // StdioRead 返 >0 实际读字节数, 0=EOF, -1=错; StdioWrite 阻塞写满 len 字节返 len, 失败返 -1。
    static DInt32 StdioRead(DByte* buf, DInt32 cap);
    static DInt32 StdioWrite(const DByte* buf, DInt32 len);

#if (defined(BUILD_FOR_MAC) && (BUILD_FOR_MAC == 1)) || (defined(BUILD_FOR_IOS) && (BUILD_FOR_IOS == 1))
    // 当前可执行文件绝对路径 (_NSGetExecutablePath, <mach-o/dyld.h>). 写入 buf,
    // 返字符串长度 (>0); buf 为空 / 太小返 0. 仅 Darwin —— 取代旧 OCBridge 的
    // NSBundle.executablePath, 去掉 Base→OCBridge 依赖 (Win/Linux 在 DPath 内
    // 各走 GetModuleFileName / /proc/self/exe).
    static DInt32 GetExePathDarwin(char* buf, DInt32 bufSize);
#endif

    // RFC 7231 HTTP-date (IMF-fixdate): "Sun, 06 Nov 1994 08:49:37 GMT"
    // 固定 29 字符 + NUL = 30 byte. cap < 30 → 返 0, 不写. 内部走 gmtime_s
    // (Win) / gmtime_r (POSIX), 把 <time.h> 隔在 DAPI 这一层. caller 用
    // DBaseAPI::UnixTimeToHttpDate 不再需要 #include <time.h>.
    // 返写入字符数 (不含 NUL); 失败返 0.
    static DInt32 UnixTimeToHttpDate(DInt64 unixSec, char* out, DInt32 cap);

    // Positioned file I/O (POSIX pread/pwrite; Win ReadFile/WriteFile +
    // OVERLAPPED). fd 是 DUnixAPI::open 返的整数 / Win 上的 HANDLE
    // cast 到 DInt32. 返实际读写字节数; <0 错; 读到 EOF 返 0.
    static DInt32 FilePRead(DInt32 fd, DByte* buf, DInt32 size, DInt64 offset);
    static DInt32 FilePWrite(DInt32 fd, const DByte* buf, DInt32 size, DInt64 offset);

    // ★ 本组所有 path 参数一律是 **UTF-8**。Win 侧内部转 UTF-16 走 W 版 API ——
    //   调用方不需要 (也不该) 在 exe manifest 里配 <activeCodePage>UTF-8, 中文
    //   路径开箱即用。详见 DAPI.cpp 里 _Utf8ToW 的注释。

    // 跨平台 file open / close / sync / size. flags 是 DAsyncFile.h DFILE_* 位或:
    //   DFILE_RDONLY/WRONLY/RDWR/CREAT/TRUNC/APPEND
    // POSIX: open(); Win: CreateFileW. 返 fd / HANDLE-cast; <0 失败.
    static DInt32 FileOpenRW(const char* path, DUInt32 dflags);
    // 原子只读打开普通文件且拒绝跟随符号链接/重解析点 (消除 lstat+open TOCTOU 窗口与 FIFO/设备阻塞):
    //   POSIX: open(O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC) + fstat 校验 S_ISREG
    //   Win  : CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT) + GetFileType(FILE_TYPE_DISK)
    //          + FILE_ATTRIBUTE_TAG_INFO 仅拒绝名称代理重解析点 (Symlink/Junction/MountPoint, 兼容 WOF/OneDrive 普通文件)
    // 成功返回可用 fd (供 FilePRead / FileSizeFd / FileCloseFd 使用; outStat 非空时填充打开句柄元数据);
    // 失败 (不存在 / 符号链接 / 目录 / 非普通文件) 返回 -1 (调用方用 FileFdValid(fd) 判有效性)。
    static DInt32 FileOpenReadNoFollow(const char* path, struct DFileStat* outStat = nullptr);
    // 原子只读打开 rootDir 下的相对路径 relPath 且全程禁止目录/目标符号链接逃逸:
    //   POSIX: open(rootDir, O_DIRECTORY) + 逐段 openat(O_DIRECTORY|O_NOFOLLOW) + 末段 openat(O_NOFOLLOW|O_NONBLOCK) + fstat(S_ISREG)
    //   Win  : FileOpenReadNoFollow + GetFinalPathNameByHandleW 校验已打开句柄的真实路径严格位于 rootDir 之下
    // relPath 允许带或不带前导 '/'，拒绝 "." / ".." / '\\' / ':' / 控制字符；失败返回 -1 (用 FileFdValid 判定)。
    static DInt32 FileOpenReadBeneathNoFollow(const char* rootDir, const char* relPath,
                                              struct DFileStat* outStat = nullptr);
    // 沙箱内 stat rootDir 下相对路径 relPath (允许 relPath == "" 表示 rootDir 自身), 全程不跟随符号链接/重解析点:
    // 遇到符号链接/名称代理重解析点时将 out->isLink 置 true 并返回 false (fail-closed); 非普通文件且非目录亦返回 false。
    static DBool FileStatBeneathNoFollow(const char* rootDir, const char* relPath, struct DFileStat* out);
    // 沙箱内以读写模式打开 rootDir 下相对路径 relPath 且全程禁止符号链接/重解析点逃逸:
    // 先校验已打开句柄为普通文件且位于 rootDir 之下, 仅在校验全部通过后才按 truncate 执行截断 (绝不在校验前 O_TRUNC/CREATE_ALWAYS)。
    // 返回可用 fd (供 FilePRead / FilePWrite / FileCloseFd 使用), 失败返回 -1 (用 FileFdValid 判定)。
    static DInt32 FileOpenWriteBeneathNoFollow(const char* rootDir, const char* relPath, DBool createIfMissing,
                                               DBool truncate);
    // 沙箱内在 rootDir 下创建子目录 relPath (拒绝空 relPath), 全程禁止父目录符号链接/重解析点逃逸。
    static DBool MkdirBeneathNoFollow(const char* rootDir, const char* relPath);
    // 沙箱内删除 rootDir 下的文件 (isDir=false) 或空目录 (isDir=true), 拒绝空 relPath 与符号链接/重解析点逃逸。
    static DBool UnlinkBeneathNoFollow(const char* rootDir, const char* relPath, DBool isDir);
    // 沙箱内枚举 rootDir 下相对目录 relPath (允许 "" 表示 rootDir 自身), 跳过 "."/".." 以及符号链接/名称代理重解析点与非普通/非目录项。
    // 返回回调访问条目数, 失败返回 -1。
    static DInt32 ListDirBeneathNoFollow(const char* rootDir, const char* relPath,
                                         DVoid (*cb)(const char* name, DBool isDir, DVoid* ud), DVoid* ud);
    // 跨平台判定 FileOpenRW / FileOpenReadNoFollow 返回的 fd 是否有效 (Win 句柄可能为负值, 不可用 fd < 0 判断)。
    static DBool FileFdValid(DInt32 fd);
    static DVoid FileCloseFd(DInt32 fd);
    static DBool FileSync(DInt32 fd);
    static DInt64 FileSizeFd(DInt32 fd);  // <0 错

    // Path-based stat (POSIX stat / Win GetFileAttributesExW). 不暴露
    // struct stat / WIN32_FILE_ATTRIBUTE_DATA.
    //
    // **非普通文件在两端的表现不一样, 写跨平台代码要心里有数**:
    //   POSIX: stat("/dev/null") **成功**, 给出 isDir=false && isReg=false。
    //          FIFO / socket / 设备节点都落在这一档 (S_ISREG 为假)。
    //   Win:   stat("NUL") **直接返 false** —— GetFileAttributesExW 对 DOS 保留设备名
    //          与 \\.\ 设备路径一律失败。能 stat 到的东西非目录即普通文件。
    // 换句话: `isDir==false && isReg==false` **只在 POSIX 上出现**; Win 上同样的输入
    // 拿到的是 "返回 false"。两端都要正确的写法: 先看返值, 再用 `isReg`
    // 判能不能当普通文件读写 —— 别用 `!isDir` 代替 `isReg`。
    // 失败时 out 的字段已全部置零/置 false (不会留上一次的值)。
    static DBool FileStatByPath(const char* path, struct DFileStat* out);
    static DBool FileLStatByPath(const char* path, struct DFileStat* out);

    // 设文件最后修改时间 (mtime) 到 mtimeSec (Unix epoch 秒). atime 也一并设。
    // Win: CreateFileW(FILE_WRITE_ATTRIBUTES) + SetFileTime (Unix→FILETIME);
    // POSIX: utime(). 给 curl -R/--remote-time (按 Last-Modified 设本地文件时间)。
    static DBool SetFileMTimeByPath(const char* path, DUInt64 mtimeSec);

    // 设文件/目录的完整时间戳 (ctime / atime / mtime, Unix epoch 秒; 0 表示该项不修改).
    // Win: SetFileTime (支持文件与目录); POSIX: utime (atime + mtime).
    static DBool SetFileTimesByPath(const char* path, DUInt64 ctimeSec, DUInt64 atimeSec, DUInt64 mtimeSec);

    // 跨平台创建符号链接 (Win: CreateSymbolicLinkW 优先无特权标志; POSIX: symlink).
    static DBool CreateSymlinkByPath(const char* linkPath, const char* targetPath, DBool isDir = false);

    // 跨平台读取符号链接目标路径 (UTF-8, 不含 NUL 字节数写入返回值, 失败返 -1).
    static DInt32 ReadSymlinkByPath(const char* linkPath, char* outTarget, DInt32 cap);

    // 给文件加上 / 去掉可执行位。POSIX: chmod —— 有读权限的那几档跟着加 x
    // (0644 → 0755, 0600 → 0700), 去掉时三档 x 全清, 其它位不动。
    // Win: 没有可执行位 (能不能跑看扩展名), 无事可做, 路径非空即返 true。
    // 给升级包解包用: ZIP 里 Unix 上打的条目带着 st_mode, 不还原的话 .app 的主程序
    // 落盘是 0644 —— 代码签名照样验得过 (签名不管权限位), 换上去却启动不了。
    static DBool SetFileExecutable(const char* path, DBool executable);

    // 目录遍历 (POSIX opendir+readdir+closedir / Win FindFirstFileW+
    // FindNextFileW). 回调每条 entry; 返实际 visit 个数; -1 = 路径错.
    // 回调拿到的 name 是 **UTF-8** (Win 侧由 cFileName 转出), 可直接回喂本组
    // 其它 API (FileStatByPath / FileOpenRW / ...)。
    // path 为 NULL 或空串一律返 -1 (空串在 Win 会被拼成整盘根 pattern, 拒之).
    // entry 名字传给 cb; "." 和 ".." 已过滤. isDir 字段由本函数 stat 确认.
    static DInt32 ListDir(const char* path, DVoid (*cb)(const char* name, DBool isDir, DVoid* ud), DVoid* ud);

    // 跨平台目录 / 文件创建删除 (POSIX mkdir/rmdir/unlink, Win
    // CreateDirectoryW/RemoveDirectoryW/DeleteFileW). 返 true 成功.
    static DBool Mkdir(const char* path);
    static DBool Rmdir(const char* path);
    static DBool DeleteFileByPath(const char* path);

    // 改名 (覆盖已存在的目标)。"先写临时文件再改名"要的就是这一步 ——
    // 崩在中间时目标要么旧内容、要么新内容, 不会是半截。
    // 同卷内原子, 跨卷不是: 临时文件放目标同目录即可。
    static DBool RenamePath(const char* from, const char* to);

    // fsync 整个目录 entry. POSIX: open(O_RDONLY) dir, fsync(fd), close.
    // Win: CreateFile + FlushFileBuffers (Win 不严格要求 dir-fsync 但兼容).
    // 关键场景: atomic rename(MANIFEST.tmp, MANIFEST) 之后必须 dir-fsync,
    // 否则 crash 后 dir entry 可能没刷盘 → rename 看似成功实则丢.
    static DBool SyncDir(const char* dirPath);

    // 文件锁 — 阻塞另一进程开同一文件. POSIX: fcntl(F_SETLK, F_WRLCK), 进程
    // 退出自动释放. Win: LockFileEx(LOCKFILE_EXCLUSIVE_LOCK).
    // FileLockTryExclusive: 已被锁 → 立即返 false (不阻塞).
    // FileUnlock: 释放锁 (fd close 也会自动释放, 这里显式).
    static DBool FileLockTryExclusive(DInt32 fd);
    static DBool FileUnlock(DInt32 fd);

    // 把文件截断 / 扩展到 size 字节 (POSIX ftruncate / Win SetFilePointerEx + SetEndOfFile). fd 是 FileOpenRW
    // 返的 (需要写权限打开). 扩展出来的部分读到 0. 实现在 DAPI_Fs.cpp.
    static DBool FileTruncateFd(DInt32 fd, DInt64 size);
    // 预分配文件磁盘空间 [offset, offset + len) (Linux fallocate / macOS F_PREALLOCATE / Win 扩展文件尾).
    static DBool FileAllocate(DInt32 fd, DInt64 offset, DInt64 len);

    // 复制文件 (Win CopyFileW / POSIX clonefile / copy_file_range / read+write). 保留权限位与 atime / mtime (POSIX 复制完用 futimens 设上,
    // 与 CopyFileW 一致; 台账 §4.9 之前 POSIX 上 mtime 是复制时刻; 设时间失败不算复制失败).
    // overwrite=false 且目标已存在 → 失败.
    // 不是原子的: 中途失败目标可能是半截 —— 要原子语义先复制到目标同目录的临时名再 RenamePath.
    static DBool CopyFileByPath(const char* from, const char* to, DBool overwrite);

    // 同目录临时文件写入 + fsync + close + 原子改名覆盖目标 + 目录同步.
    // privatePerm=true 时临时文件以 0600 权限创建 (默认 0644); 支持 0 字节空文件.
    // 任一步骤失败均清理临时文件并返 false, 原目标文件保持完好.
    static DBool FileWriteAtomic(const char* path, const DVoid* data, DSizeT size, DBool privatePerm = false);

    // OS-native cryptographically-secure RNG. 走系统 CSPRNG (Win
    // BCryptGenRandom / Linux getrandom(2) → /dev/urandom fallback / Mac
    // arc4random_buf). 用户态不再二次混合 — 同 DCSPRNG 的设计.
    // 返 true 成功; n<=0 或 buf 空时返 false.
    static DBool SecureRandom(DVoid* buf, DInt32 n);

    // 用 OS 系统信任根校验一条 server 证书链 (TLS secure 模式)。平台委托:
    // Win 走 CertGetCertificateChain + CERT_CHAIN_POLICY_SSL (系统 ROOT store
    // 建链 + 有效期 + hostname + 吊销); Mac / iOS 走 SecTrust + SecPolicyCreateSSL
    // (系统 + 用户钥匙串的信任根 / 信任设置、有效期、hostname; 吊销只到系统默认那一档,
    // 不主动联网查 OCSP / CRL); Linux / Android 返 -1 (调用方用系统 CA bundle 建的
    // 信任库)。可能联网 (缺中间证书等), 别在 UI 线程上调。
    //   chain/lens/nChain: DER 证书数组, leaf 在 [0], 其后是 server 发的
    //                      intermediates (root 不必含, OS store 里找)。
    //   host:              期望 hostname (做链策略的 hostname 校验)。
    //   返回 1 = 受信任; 0 = 明确不受信任 (拒); -1 = 本平台无系统信任根支持
    //        (caller 自行决定 fallback, 不应据此放行)。
    static DInt32 VerifySystemCertChain(const DByte* const* chain, const DInt32* lens, DInt32 nChain, const char* host);

    // System identity / environment 查询. 全部走 char buf + cap 模型, caller
    // 包成 DStringA 自决. 返 true 成功 + buf NUL-term; false 时 buf 不可信.
    //
    // GetHostname:        POSIX gethostname / Win GetComputerNameA.
    // GetCurrentUserName: POSIX getpwuid(getuid())->pw_name → getenv("USER")
    //                     fallback / Win GetUserNameA.
    // GetOSReleaseString: POSIX uname → "<sysname> <release>" / Win
    //                     RtlGetVersion → "<maj>.<min>.<build>".
    // GetCpuBrandString:  Mac sysctlbyname("machdep.cpu.brand_string") /
    //                     Linux /proc/cpuinfo "model name" line / Win cpuid
    //                     0x80000002..0x80000004 拼.
    // GetFirstNormalMac:  POSIX getifaddrs 找首个 UP + 非 loopback link-layer
    //                     地址 (Linux AF_PACKET / Mac AF_LINK) / Win
    //                     GetAdaptersInfo 找首个非 PPP/loopback. out 写 6
    //                     字节 mac, true=找到.
    static DBool GetHostname(char* buf, DInt32 cap);
    static DBool GetCurrentUserName(char* buf, DInt32 cap);
    static DBool GetOSReleaseString(char* buf, DInt32 cap);
    static DBool GetCpuBrandString(char* buf, DInt32 cap);
    static DBool GetFirstNormalMac(DByte out[6]);

    // 枚举所有 "normal" 网卡 (UP + 非 loopback + 非 PPP/SLIP/OTHER).
    // cb(name, mac[6], ud) — name 是接口描述/名字 (Win Description / POSIX
    // ifa_name); mac 总写 6 字节. 返实际 visit 个数; -1 = enumeration failed.
    // Android NDK 26+ getifaddrs 被 ban, 返 0.
    static DInt32 EnumNormalMacs(DVoid (*cb)(const char* name, const DByte mac[6], DVoid* ud), DVoid* ud);

    // 富网卡信息枚举 (DAdapterInfo struct 见下). Win 走 IP_ADAPTER_INFO 链;
    // POSIX 暂不实装 (caller 用 EnumNormalMacs + DNetAPI::ListIPv4Interfaces
    // 拼出近似数据). 返实际 visit 个数; -1 = 枚举失败; POSIX 返 0.
    static DInt32 EnumAdapterInfo(DVoid (*cb)(const struct DAdapterInfo* info, DVoid* ud), DVoid* ud);

    // Reactor IO poller — Phase 3 把 epoll (Linux/Android) / kqueue (Mac/iOS) /
    // select (Win) 平台头吃进 DAPI. DEventLoop 走这套 opaque DIOPoller, 自己
    // 不再 include <sys/epoll.h> / <sys/event.h> / <winsock2.h>.
    //
    // 事件 bit (跟 DIOEvent.h DIO_EVENT_* 数值一致, 这里复制避免 Async
    // header 反向依赖 DAPI):
    enum
    {
        D_IO_READ = 1,
        D_IO_WRITE = 2,
        D_IO_ERROR = 4,
        D_IO_HANGUP = 8,
        D_IO_OOB = 16,  // 带外紧急数据 (macOS EVFILT_EXCEPT+NOTE_OOB / Linux EPOLLPRI / Win AFD_POLL_RECEIVE_EXPEDITED)
    };

    // wait 返回的事件 — ud 是 IOPollerAdd 时存的 caller user-data; DEventLoop
    // 把 FdEntry* 当 ud, 在 wait 后直接拿到对应 callback (省 m_fdHead linear
    // scan).
    struct DAPI DIOPollEvent
    {
        // **fd 恒为 -1, 不要用它**。三个后端里只有 select/kqueue 天然带得回 fd,
        // epoll 的 data 是个 union —— ud 占了它, fd 就取不到。与其让这个字段在
        // 两个平台有值、第三个平台是 -1 (在 Win/Mac 上写对了、一上 Linux 就静默坏掉),
        // 不如三端统一置 -1, 把"不要依赖它"从约定变成事实。
        // 要 fd 请自己放进 ud 指向的结构 (DEventLoop 的 FdEntry 就是这么干的)。
        DInt32 fd;
        DUInt32 events;
        DVoid* ud;
    };

    // IOPollerCreate: Win 哨兵句柄 (内部维护 fd 链表给 select); POSIX 走
    //                 epoll_create1 / kqueue. 失败返 nullptr.
    // Add/Mod/Del:    Win 改 fd 链表; POSIX kernel-side epoll_ctl / kevent.
    //                 Add 时把 ud 跟 fd 关联, Wait 时透传到 DIOPollEvent::ud.
    // Wait:           timeoutMs <0 = 阻塞无限; 0 = 立即返; >0 = 毫秒 timeout.
    //                 返填到 out 的事件数; <0 = 失败. wake-up 通常配 IOWake.
    //                 **一个 fd 一轮最多一条事件**: 同时可读可写就是一条里两个 bit,
    //                 不是两条。(kqueue 本来按 filter 分发会给两条, 已在后端里合并 ——
    //                 否则同一个回调在 Mac 上被叫两次、在 Linux/Win 上只被叫一次。)
    static struct DIOPoller* IOPollerCreate();
    static DVoid IOPollerDestroy(struct DIOPoller* p);
    static DBool IOPollerAdd(struct DIOPoller* p, DInt32 fd, DUInt32 events, DVoid* ud);
    // MOD 会整体替换内核侧的 user data (epoll data union / kqueue udata),
    // 必须重新传 ud (与 Add 时同一个指针), 否则旧值被抹掉.
    static DBool IOPollerMod(struct DIOPoller* p, DInt32 fd, DUInt32 events, DVoid* ud);
    static DBool IOPollerDel(struct DIOPoller* p, DInt32 fd);
    static DInt32 IOPollerWait(struct DIOPoller* p, DIOPollEvent* out, DInt32 maxOut, DInt32 timeoutMs);
    // 诊断: 返回当前 poller 实际生效的底层后端名 ("io_uring" / "epoll" / "kqueue" / "iocp" / "wsapoll" / "none")
    static DCStr IOPollerBackendName(const struct DIOPoller* p);

    // 异步文件 io_uring 直通环 (Linux 5.6+ 原生 IORING_OP_READ/WRITE/FSYNC/STATX/OPENAT/CLOSE/UNLINKAT/MKDIRAT/RENAMEAT
    // + IORING_REGISTER_EVENTFD, 零外部库). 非 Linux 平台、内核受限或设 DREAM_IO_URING_FILE=0 时返 nullptr/false, 上层无缝退回线程池.
    struct DAPI DFileRingEvent
    {
        DVoid* ud;   // 提交时携带的上下文指针
        DInt32 res;  // >= 0: 读写字节数、openat 新 fd 或 0; < 0: 已映射到 Base/DIOErr.h 的统一错误码
    };
    static struct DFileRing* FileRingCreate();
    static DVoid FileRingDestroy(struct DFileRing* r);
    static DInt32 FileRingWakeFd(const struct DFileRing* r);
    static DBool FileRingSubmitRead(struct DFileRing* r, DInt32 fd, DByte* buf, DUInt32 len, DInt64 offset, DVoid* ud);
    static DBool FileRingSubmitWrite(struct DFileRing* r, DInt32 fd, const DByte* buf, DUInt32 len, DInt64 offset,
                                     DVoid* ud);
    static DBool FileRingSubmitFsync(struct DFileRing* r, DInt32 fd, DVoid* ud);
    // Linux IORING_OP_STATX / OPENAT / CLOSE / UNLINKAT / MKDIRAT / RENAMEAT 直通异步提交
    // (path 指针生命周期须保持到 CQE 收割完毕; 不支持或非 Linux 返 false 退回线程池)
    static DBool FileRingSubmitStat(struct DFileRing* r, const char* path, struct DFileStat* out, DVoid* ud);
    static DBool FileRingSubmitOpenAt(struct DFileRing* r, const char* path, DUInt32 dflags, DVoid* ud);
    static DBool FileRingSubmitClose(struct DFileRing* r, DInt32 fd, DVoid* ud);
    static DBool FileRingSubmitUnlinkAt(struct DFileRing* r, const char* path, DBool isDir, DVoid* ud);
    static DBool FileRingSubmitMkdirAt(struct DFileRing* r, const char* path, DVoid* ud);
    static DBool FileRingSubmitRenameAt(struct DFileRing* r, const char* oldPath, const char* newPath, DVoid* ud);
    static DBool FileRingSubmitFallocate(struct DFileRing* r, DInt32 fd, DInt64 offset, DInt64 len, DVoid* ud);
    // 非阻塞收割已完成的 CQE (并排空 eventfd); 若还有未收完的 CQE 自动再触发 eventfd 保证不漏唤醒.
    static DInt32 FileRingReap(struct DFileRing* r, DFileRingEvent* out, DInt32 maxOut);
    // 阻塞等待并收割最多 maxOut 条在途 CQE (用于 loop 析构时排空所有在途内核 DMA/page-cache I/O 防 UAF/泄漏).
    static DInt32 FileRingWaitReap(struct DFileRing* r, DFileRingEvent* out, DInt32 maxOut);
    static DUInt32 FileRingPendingCount(const struct DFileRing* r);

    // Wake-up fd — DEventLoop 跨线程 Post / 信号 handler 唤醒 reactor 用.
    // Linux: eventfd (8-byte counter, 单 fd 读+写).
    // Mac/BSD: pipe(2) (2 fd, byte stream).
    // Win: 127.0.0.1 自连接 UDP socketpair (2 fd) — pipe(2) 在 Win 不能塞进
    //      select.
    //
    // ReadFd: 给 IOPollerAdd / select FD_SET 用 (read 端).
    // Fire:   写 1 字节/事件 — async-signal-safe (single write syscall).
    // Drain:  reactor 唤醒后清空 read 端 (read 到 EAGAIN).
    static struct DIOWake* IOWakeCreate();
    static DVoid IOWakeDestroy(struct DIOWake* w);
    static DInt32 IOWakeReadFd(struct DIOWake* w);
    static DVoid IOWakeFire(struct DIOWake* w);
    static DVoid IOWakeDrain(struct DIOWake* w);
    // 测试用: 关掉唤醒通道的读端并记成已关 (IOWakeDestroy 不再关第二次), 用来验"读端已关时 IOWakeFire 不会招来
    // SIGPIPE 把进程杀掉" (台账 §2.21)。Linux 的 eventfd 读写同一个 fd, 没有"只关读端", 不做事。生产代码不要调。
    static DVoid IOWakeCloseReadForTest(struct DIOWake* w);

    // 文件系统事件监视 — Async/DAsyncFsEvent 的平台后端 (实现在 DAPI_Fs.cpp). 三平台同一套接口:
    //   Linux/Android: inotify —— inotify fd 直接进 poller; recursive 时预先遍历子目录各挂一个 watch,
    //                  之后新建的子目录补挂 (挂上前已落进去的条目当 CREATE 补报, 可能与随后真实事件重复但不漏).
    //   Mac/iOS:       kqueue EVFILT_VNODE —— kqueue fd 本身进 poller. 目录每个一个 fd + 目录快照 (name/inode/
    //                  mtime/size), 目录变动时重扫快照差分出 CREATE/DELETE/RENAME (inode 相同 = 改名); 目录里
    //                  每个常规文件也各挂一个 fd 才能拿到 MODIFY (kqueue 目录事件不含内容修改). fd 总数封顶 2048,
    //                  超出的文件只报 CREATE/DELETE 不报 MODIFY. 选 kqueue 而非 FSEvents: 后者要链 CoreServices
    //                  框架 + CFRunLoop 线程, Base 不往里拽框架 (同 GetPowerStatus 不碰 IOKit 的理由).
    //   Windows:       ReadDirectoryChangesW (overlapped) —— 一条 watcher 线程等完成, 解析后的事件进队列并
    //                  IOWakeFire, 唤醒 socket 的读端进 poller (与 DEventLoop 跨线程唤醒同一机制). 第一次
    //                  RDCW 在 FsWatchCreate 里就发出, 不等线程 —— 三个后端都是 Create 一返回监视就生效,
    //                  紧接着发生的变化不会丢 (以前 Win 由线程发第一次, 线程晚调度时开头的变化会丢).
    // path 可以是目录或单个文件 (单文件: Win 监视父目录按名过滤; POSIX 直接 watch 文件, 事件 name = 文件名).
    // 事件 name 是相对 path 的 UTF-8 路径 ('/' 分隔; 根自身的事件 name 为 ""); RENAME 老名 / 新名各报一条;
    // events 为 D_FSEV_MODIFY 且 name 为 "" 表示后端丢过事件 (队列溢出), 调用方应全量重扫.
    // 用法: Create → ReadFd 交给 IOPollerAdd(READ) → 可读时循环 Next 直到返 0 → Destroy (Win 会 join 线程).
    enum
    {
        D_FSEV_CREATE = 1,
        D_FSEV_DELETE = 2,
        D_FSEV_RENAME = 4,
        D_FSEV_MODIFY = 8,
        D_FSEV_ERROR = 16,  // 后端不可恢复 (监视句柄失效 / 线程读失败): name "", 之后不再有事件
    };
    struct DAPI DFsWatchEvent
    {
        DUInt32 events;   // D_FSEV_* 位或
        DBool isDir;      // 事件对象是目录 (DELETE / 老名 RENAME 时对象已不在, 尽力而为)
        char name[1024];  // 相对 path 的 UTF-8 路径, NUL 结尾
    };
    static struct DFsWatch* FsWatchCreate(const char* path, DBool recursive);
    static DVoid FsWatchDestroy(struct DFsWatch* w);
    static DInt32 FsWatchReadFd(struct DFsWatch* w);                    // 可读 = 有事件; <0 无效
    static DInt32 FsWatchNext(struct DFsWatch* w, DFsWatchEvent* out);  // 1 = 取到一条; 0 = 暂无
    // 测试钩子: 之后创建的 watch, 其 watcher 线程起来后先睡 ms 毫秒 (0 = 不睡), 把"线程被晚调度"变成必然 ——
    // 用来证明 FsWatchCreate 返回时监视已经生效. 只有 Windows 后端有 watcher 线程; inotify / kqueue 无操作.
    // 生产代码不要调.
    static DVoid FsWatchSetTestThreadDelay(DUInt32 ms);

    // Stackful coroutine 原语. DCoroutine.cpp 走 ucontext (POSIX) / Fiber
    // (Win), Phase 3 把这套搬到 DAPI.
    //
    // CoCtxCurrent: 拿当前执行上下文 (Win 首次 ConvertThreadToFiber, POSIX 分
    //               配 empty ucontext_t — 首次 CoSwap 时由 swapcontext 自动
    //               填). 返 opaque DCoCtx*; 多次调用同一线程返同一个 logical
    //               ctx (Win fiber-handle 透传; POSIX 分配 once).
    // CoCreateEntry: 创建带 entry 函数的协程上下文. stackSize 字节 (Win 给
    //                CreateFiber; POSIX 内部 mmap + PROT_NONE guard page 低端).
    //                第一次 CoSwap 到此 ctx 时 entry(arg) 被调用; entry 返回
    //                后 ctx 在 trampoline 里死循环 yield 直到 destroy.
    // CoDestroy:    释放 ctx (Win DeleteFiber / POSIX munmap + free).
    //                注意 Caller ctx (来自 CoCtxCurrent) 不要 destroy — Win
    //                上是 thread 自己的 fiber, destroy 会杀线程.
    // CoSwap:       from → to. 切回时 from 视角 "无事发生", to 视角"刚回来".
    static struct DCoCtx* CoCtxCurrent();
    static struct DCoCtx* CoCreateEntry(DVoid (*entry)(DVoid* arg), DVoid* arg, DUInt32 stackSize);
    static DVoid CoDestroy(struct DCoCtx* ctx);
    static DVoid CoSwap(struct DCoCtx* from, struct DCoCtx* to);

    // Win-only 硬件 ID 查询 — 走 IOCTL_STORAGE_QUERY_PROPERTY + ATA
    // IDENTIFY_DEVICE 链. POSIX 永返 false (无对应概念; LAN app 用
    // GetFirstNormalMac 当 unique ID 即可).
    //
    // WinReadDiskSerial: 物理硬盘序列号 (PhysicalDrive0 IOCTL → SCSI
    //                    MINIPORT IDENTIFY fallback). 需要管理员权限.
    //                    旧 DSysInfo::GetPhysicsSerial 内嵌的 450 行 IDE/SCSI
    //                    端口 IOCTL chain, Phase 3.4c 全搬进 DAPI.
    // WinReadDiskProductId: 厂商 + 型号字符串 (IOCTL_STORAGE_QUERY_PROPERTY
    //                       StorageDeviceProperty).
    static DBool WinReadDiskSerial(char* buf, DInt32 cap);
    static DBool WinReadDiskProductId(char* buf, DInt32 cap);
    // DEPRECATED(2026-09): 改用 GetMachineID (Windows 上结果一样; 这个名字在非 Windows 恒返 false)。
    static DBool WinGetMachineID(char* buf, DInt32 cap);

    // 本机的稳定 ID (装一次系统不变, 跟网卡 / 主机名无关)。取不到返 false、buf 置空串。
    //   Win:   "<系统盘卷序列号 hex>-<MachineGuid>"; 卷序列号走 GetVolumeInformationA, MachineGuid
    //          走注册表 HKLM\SOFTWARE\Microsoft\Cryptography (跟 2026-09 以前的 WinGetMachineID 一字不差)。
    //   Linux: /etc/machine-id (退 /var/lib/dbus/machine-id), 32 位小写十六进制; cap 至少 33。
    //   Mac:   硬件 UUID (gethostuuid, 即 IOPlatformUUID), "XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX"; cap 至少 37。
    //   iOS / Android: false。
    // 这是标识, 不是秘密: machine-id 普通用户可读, 别拿它当密钥或授权凭据。
    static DBool GetMachineID(char* buf, DInt32 cap);

    // Async-signal-safe raw I/O — crash handler / signal handler 上下文用.
    // GetStderrFd: Win = (DInt32)(intptr_t)GetStdHandle(STD_ERROR_HANDLE) 转型;
    //              POSIX = 2. fd 透传给 FileWriteRaw 即可, 不要跟 FileOpenRW
    //              返的 fd 混在一起当文件 IO 跑.
    // FileWriteRaw: Win WriteFile (HANDLE), POSIX ::write — 不走 stdio buffering,
    //               不 malloc.
    // ProcessExitImmediate: 不跑 atexit / static dtors — POSIX _exit / Win
    //                       ExitProcess. signal-handler 安全, 跟 ::exit() 区分.
    static DInt32 GetStderrFd();
    static DInt32 GetStdoutFd();  // 对称 stdout: Win = STD_OUTPUT_HANDLE 转型; POSIX = 1
    static DInt32 FileWriteRaw(DInt32 fd, const DVoid* buf, DUInt32 len);
    static DVoid ProcessExitImmediate(DInt32 code);

    // Crash backtrace — async-signal-safe.
    // CaptureBacktrace: Win CaptureStackBackTrace / POSIX backtrace(3). Android
    //                   NDK 无 execinfo.h → 返 0.
    // DumpBacktraceToFd: POSIX backtrace_symbols_fd (does 'write', not 'malloc').
    //                    Win: 没有 async-safe symbol resolve, 只 hex-print 每帧地址.
    //                    返实际打印帧数.
    static DInt32 CaptureBacktrace(DVoid** frames, DInt32 maxFrames);
    static DInt32 DumpBacktraceToFd(DInt32 fd, DVoid** frames, DInt32 n);

    // Spawn shell / exe command, capture stdout+stderr, optionally enforce
    // timeout. 输出通过 onChunk 回调给出 (caller 决定如何收集 — DStringA
    // append / fwrite to file / forward to socket 等).
    // 注意 (Backlog 1.14 契约订正): POSIX 分支边读边回调 (流式); Windows 分支
    // 走临时文件, **子进程退出后一次性回放** — 依赖"逐段实时收到"的 caller
    // (进度条 / 逐行提前 kill) 在两端行为不同, 不要这么用.
    //
    // 参数:
    //   exePath  : 可空. 非空时:
    //              - Win: 当 CreateProcessA 的 lpApplicationName 用; cmdLine
    //                是 lpCommandLine (含完整命令行).
    //              - POSIX: 跟 cmdLine 拼成 "<exePath> <cmdLine>" 后走 shell.
    //              空时:
    //              - Win: cmd.exe /c <cmdLine>
    //              - POSIX: /bin/sh -c <cmdLine>
    //   cmdLine  : 命令行字符串. 不空.
    //   timeoutMs: 0 = wait 无 timeout (WaitForSingleObject(INFINITE) / 阻塞读).
    //              非 0: 子进程超时 SIGKILL / TerminateProcess.
    //   onChunk  : 可空. 子进程 stdout/stderr 每收到一段就回调; 子进程退出后
    //              不再回调. 不能 throw / signal-handler-unsafe (在父进程
    //              normal context 调).
    //   exitCode : 可空. 写子进程退出码; timeout/spawn-fail/被信号杀掉时写 -1.
    //
    // 返 true = 子进程正常启动 + wait 到结果 (无论 exit 还是 timeout 都返 true).
    // 返 false = spawn 失败 (fork/CreateProcess 错).
    //
    // 安全: cmdLine 经 shell 解释 (exePath 空时). caller 必须自己防 shell
    // injection — 不要把不可信用户输入直接拼进去.
    static DBool RunCommand(const char* exePath, const char* cmdLine, DUInt32 timeoutMs,
                            DVoid (*onChunk)(const char* p, DUInt32 n, DVoid* ud), DVoid* ud, DInt32* exitCode);

    // ---- 分离式进程启动与等待 ----
    //
    // RunCommand 是"跑完再回来"的同步模型。有些场景要的正好相反: 启动一个
    // 独立进程, 然后**自己退出**, 让它接着干。自动升级就是典型 —— 主 App
    // 启动 Updater 之后必须退出, 否则 Updater 没法替换正在运行的可执行文件。
    //
    // SpawnDetached: 启动一个不继承 stdio、不随父进程死掉的子进程。
    //   argv 是参数数组 (argv[0] 由本函数按 exePath 填, 调用方**不要**自己带),
    //   每个参数原样传给子进程 —— 不经过 shell, 所以不存在 shell 注入。
    //   Win: CreateProcessW + DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,
    //        参数按 MSVCRT 的 argv 规则加引号转义。
    //   POSIX: fork + setsid + execv, 中间再 fork 一次让孙进程被 init 收养
    //        (否则父进程一退, 子进程就变僵尸没人收)。exec 的成败经 close-on-exec 管道报回来 ——
    //        路径不存在 / 没有执行权限 / 架构不对都返 0 并设 errno (2026-09-25 以前返回那个已经死掉的 pid)。
    //   返子进程 pid; 失败返 0。
    static DUInt32 SpawnDetached(const char* exePath, const char* const* argv, DInt32 argc);

    // 进程是否还活着。不要求是本进程的子进程。
    //   Win: OpenProcess + GetExitCodeProcess != STILL_ACTIVE
    //   POSIX: kill(pid, 0) (EPERM 也算活着 —— 存在但不归我们管)
    // pid 复用是这类查询的固有问题: 只能当"等待条件", 不能当授权依据。
    static DBool ProcessAlive(DUInt32 pid);

    // 等一个进程退出, 最多 timeoutMs 毫秒。退出了返 true, 超时返 false。
    //   Win: WaitForSingleObject
    //   POSIX: 轮询 kill(pid,0) —— 非子进程没法 waitpid, 只能轮询。
    //          等的是人类尺度的事件 (§20.3 默认 120 秒), 轮询完全够用。
    static DBool WaitProcessExit(DUInt32 pid, DUInt32 timeoutMs);

    // 强制终止指定 pid 的进程 (Win: TerminateProcess, POSIX: SIGKILL)。
    static DBool KillProcess(DUInt32 pid);

    // 电源状态。onAc = 是否接着外部电源; batteryPercent = 0..100, 没有电池
    // (台式机) 写 -1。查不到返 false, 此时两个出参都不可信。
    //   Win: GetSystemPowerStatus
    //   Linux: /sys/class/power_supply/
    //   Mac: 返 false —— IOKit 的 IOPowerSources 要链 framework, 不往 Base 里
    //        拽; Mac 侧走 OCBridge 的 DMacSysStat::Power (平台适配层覆盖)。
    static DBool GetPowerStatus(DBool* onAc, DInt32* batteryPercent);

    // ARMv8 crypto extension runtime detection.
    // Linux/Android: getauxval(AT_HWCAP) & HWCAP_*
    // macOS/iOS:     sysctlbyname("hw.optional.arm.FEAT_*")
    // Windows ARM64: IsProcessorFeaturePresent(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE)
    //                 (覆盖 AES + PMULL + SHA1/256; SHA512/SHA3 在 Win ARM64 无独立 PF 标志, 安全返 false)
    // 非 ARM 平台或不支持的 feature 一律返 false.
    // 首次调用探测一次并原子缓存位掩码 — 多次调用零系统调用开销.
    static DBool HasArmCryptoFeature(DInt32 feat);  // DArmCryptoFeat enum below

    // x86 / x64 CPU 特性运行时检测 (台账 §2.23)。首次调用时探测一次并缓存 (线程安全), 之后每次只是一次原子读。
    // MSVC 用 __cpuid, GCC / Clang 用 __builtin_cpu_supports; 非 x86 平台、未知的特性号一律返 false。
    // x86-64 基线只到 SSE2: 用 SSSE3 / SSE4.2 指令的路径必须先问这里 (AMD K8/K10 没有 SSSE3, 却能跑 Windows 10)。
    static DBool HasX86Feature(DInt32 feat);  // DX86Feat enum below

    // <signal.h> — signal handler 注册 / 抛信号. C99 §7.14 + POSIX. 经
    // DAPI 包是因为 SIG_* 常量 + 函数原型都在 <signal.h>, 这是 Base 唯一
    // 允许 include 该头的文件.
    typedef void (*DSignalHandler)(DInt32 sig);
    static DSignalHandler signal_register(DInt32 sig, DSignalHandler handler);
    static DInt32 raise_signal(DInt32 sig);
    // 常用信号编号 (C99 6 个标准 + POSIX 扩展); 跨平台数值跟 POSIX 一致.
    static const DInt32 D_SIGABRT;
    static const DInt32 D_SIGFPE;
    static const DInt32 D_SIGILL;
    static const DInt32 D_SIGINT;
    static const DInt32 D_SIGSEGV;
    static const DInt32 D_SIGTERM;

    // 进程级信号监视 — DEventLoop::AddSignal 的平台后端 (实现在 DAPI_IO.cpp).
    // handler 在信号上下文被调 (POSIX: 收到信号的那条线程的 signal handler; Win:
    // 系统另起的控制台线程), 只许 async-signal-safe 动作 (写旗标 + IOWakeFire).
    //   POSIX: signal_register(sig, handler) (::signal, BSD 语义装上不复位); 首次
    //          Watch 记住原处置, Unwatch 时恢复.
    //   Win:   没有 POSIX 信号. SetConsoleCtrlHandler 把控制台事件映射成信号编号交
    //          给 handler: Ctrl-C → D_SIGINT, Ctrl-Break → D_SIGBREAK, 关闭窗口 /
    //          注销 / 关机 → D_SIGTERM (后三种 handler 一返回系统就结束进程, 所以
    //          派发后把那条系统线程 Sleep 住, 把系统给的宽限期留给 loop 收尾 ——
    //          libuv 同款). 同时登记进 signal_register 的表, raise_signal(sig) 也
    //          能到达 handler (软件触发 / 测试用).
    // 返 false = sig 无效 / 平台装不上. 一个 sig 一个 handler, 重复 Watch 换 handler.
    static DBool SignalWatch(DInt32 sig, DSignalHandler handler);
    static DVoid SignalUnwatch(DInt32 sig);
    // 其它常用编号 (SignalWatch / DEventLoop::AddSignal 用). 本平台没有的信号 = -1
    // (AddSignal 直接返 false): D_SIGBREAK 只 Win 有 (Ctrl-Break); D_SIGHUP /
    // D_SIGUSR1 / D_SIGUSR2 只 POSIX 有.
    static const DInt32 D_SIGHUP;
    static const DInt32 D_SIGBREAK;
    static const DInt32 D_SIGUSR1;
    static const DInt32 D_SIGUSR2;

    // <setjmp.h> — 非局部跳转. setjmp 必须是 macro (会 \"return twice\"),
    // 真正实现在 DStdLib.h 的宏里 (GCC __builtin_setjmp / Win _setjmp);
    // longjmp 可以是函数. DJmpBuf 在 DTypes.h 暴露 (512 byte opaque buffer,
    // 容纳 GCC builtin 的 5*ptr 和 MSVC _setjmp 的 ~256 byte).

    // <fenv.h> — 浮点 round 模式 + 异常 (C99 §7.6). Dream 走 \"实现存在但
    // 默认 round-to-nearest, exceptions 一律返 0\" stub; 上层基本不依赖这些
    // 精细 FPU 控制.
    static DInt32 fegetround_native();              // 当前 round 模式 (D_FE_TONEAREST 等常量见下)
    static DInt32 fesetround_native(DInt32 rmode);  // 设 round 模式, 返 0 成功
    static DInt32 feclearexcept_native(DInt32 except_mask);
    static DInt32 fetestexcept_native(DInt32 except_mask);
    static const DInt32 D_FE_TONEAREST;
    static const DInt32 D_FE_DOWNWARD;
    static const DInt32 D_FE_UPWARD;
    static const DInt32 D_FE_TOWARDZERO;
    static const DInt32 D_FE_DIVBYZERO;
    static const DInt32 D_FE_INEXACT;
    static const DInt32 D_FE_INVALID;
    static const DInt32 D_FE_OVERFLOW;
    static const DInt32 D_FE_UNDERFLOW;
    static const DInt32 D_FE_ALL_EXCEPT;
};

class DStringA;  // for DSockAddr::ToString

// 文件 open flags (DBaseAPI::FileOpenRW). 跟 DAsyncFile.h DFILE_* 数值一致;
// 这里复制一份避免高层 header 反向依赖. Caller 用 DFILE_* (DAsyncFile.h)
// 或这里的 D_FILE_* (Component / Misc 模块).
enum DFileOpenFlags
{
    D_FILE_RDONLY = 0x01,
    D_FILE_WRONLY = 0x02,
    D_FILE_RDWR = 0x04,
    D_FILE_CREAT = 0x10,
    D_FILE_TRUNC = 0x20,
    D_FILE_APPEND = 0x40,
    D_FILE_EXCL = 0x80,  // 配 D_FILE_CREAT 用; 已存在则 fail (POSIX O_EXCL / Win CREATE_NEW)
};

// ARMv8 crypto extension 标识 (DBaseAPI::HasArmCryptoFeature 入参).
enum DArmCryptoFeat
{
    D_ARM_FEAT_AES = 1,     // AES inst
    D_ARM_FEAT_SHA1 = 2,    // SHA1 ext
    D_ARM_FEAT_SHA256 = 3,  // SHA256 ext
    D_ARM_FEAT_SHA512 = 4,  // SHA512 ext (ARMv8.2+)
    D_ARM_FEAT_SHA3 = 5,    // SHA3 ext (ARMv8.2+)
    D_ARM_FEAT_PMULL = 6,   // Polynomial mul (GCM)
};

// x86 CPU 特性标识 (DBaseAPI::HasX86Feature 入参)。值是缓存位掩码里的位号 (位 0 留作「已探测」)。
enum DX86Feat
{
    D_X86_FEAT_SSSE3 = 1,      // pshufb 等 (Core 2 / Bulldozer 起; AMD K8/K10 没有)
    D_X86_FEAT_SSE42 = 2,      // crc32 / pcmpistri 等 (Nehalem / Bulldozer 起)
    D_X86_FEAT_AVX2 = 3,       // 256-bit SIMD (Haswell / Excavator 起, 含 OS XSAVE/YMM 校验)
    D_X86_FEAT_PCLMUL = 4,     // pclmulqdq 无进位乘法 (Westmere / Bulldozer 起)
    D_X86_FEAT_SSE41 = 5,      // pblendw / pmuldq 等 (Penryn / Bulldozer 起)
    D_X86_FEAT_AES = 6,        // AES-NI (Westmere / Bulldozer 起)
    D_X86_FEAT_SHA = 7,        // Intel/AMD SHA-NI (Goldmont / Zen 1 起)
    D_X86_FEAT_AVX = 8,        // AVX 256-bit (Sandy Bridge 起, 含 OS XSAVE/YMM 校验)
    D_X86_FEAT_AVX512F = 9,    // AVX-512 Foundation (含 OS XSAVE/ZMM 校验)
    D_X86_FEAT_AVX512BW = 10,  // AVX-512 Byte/Word
    D_X86_FEAT_AVX512VL = 11,  // AVX-512 Vector Length
    D_X86_FEAT_VAES = 12,      // Vector AES (Ice Lake / Zen 4 起, 含 OS YMM 校验)
    D_X86_FEAT_VPCLMUL = 13,   // Vector PCLMULQDQ (Ice Lake / Zen 4 起, 含 OS YMM 校验)
    D_X86_FEAT_BMI2 = 14,      // MULX / RORX / PDEP / PEXT (Haswell / Excavator 起)
    D_X86_FEAT_ADX = 15,       // ADCX / ADOX 双进位链 (Broadwell / Zen 1 起)
    D_X86_FEAT_MAX = 15,
};

// 文件 stat 结果 (DBaseAPI::FileStatByPath). 跨平台合一字段.
struct DAPI DFileStat
{
    DBool isDir;       // POSIX S_ISDIR / Win FILE_ATTRIBUTE_DIRECTORY
    DBool isReg;       // POSIX S_ISREG / Win 不是 dir
    DBool isLink;      // POSIX S_ISLNK (FileLStatByPath) / Win FILE_ATTRIBUTE_REPARSE_POINT
    DBool isHidden;    // POSIX: 0 (caller 自判 name 起首 '.'); Win: FILE_ATTRIBUTE_HIDDEN
    DUInt64 size;      // 字节数
    DUInt64 ctimeSec;  // 创建/状态变更时间 (POSIX st_ctime), Unix epoch 秒
    DUInt64 atimeSec;  // 最后访问时间, Unix epoch 秒
    DUInt64 mtimeSec;  // 最后修改时间, Unix epoch 秒
};

// ----------------------------------------------------------------------------
// DSockAddr — 跨平台 socket 地址. 替代 sockaddr_in / sockaddr_in6 /
// sockaddr_storage. 字段全 Dream 类型, 不依赖 <sys/socket.h>.
//
// 字节序约定:
//   m_port — host byte order (建造 / 读取无需手动 htons/ntohs).
//   m_addr — network byte order (跟 sockaddr_in.sin_addr 的存储方式一致).
//            IPv4 用 m_addr[0..3]; IPv6 用全 16 字节.
//
// 例:
//   DSockAddr a = DSockAddr::V4(0x7F000001, 6379);       // 127.0.0.1:6379
//   DSockAddr b = DSockAddr::Parse("::1", 80);           // [::1]:80
// ----------------------------------------------------------------------------
class DAPI DSockAddr
{
public:
    DSockAddr();
    static DSockAddr V4(DUInt32 ipHost, DUInt16 portHost);
    static DSockAddr V6(const DUInt8 ip6[16], DUInt16 portHost);
    // 解析数字 IP 文字 (不做 DNS). 非合法返 m_family=0 (IsValid()==false).
    // 接受 "[::1]" 这种带方括号的 v6 字面量 (URL 写法), 也接受 "fe80::1%eth0" 的 scope 后缀 (忽略 zone).
    static DSockAddr Parse(DCStr ipText, DUInt16 portHost);
    // 通配 / 回环 (R3.3): Any(false)=0.0.0.0, Any(true)=::; Loopback(false)=127.0.0.1, Loopback(true)=::1.
    static DSockAddr Any(DBool ipv6, DUInt16 portHost);
    static DSockAddr Loopback(DBool ipv6, DUInt16 portHost);

    DBool IsValid() const
    {
        return m_family != 0;
    }
    DBool IsV4() const
    {
        return m_family == 4;
    }
    DBool IsV6() const
    {
        return m_family == 6;
    }
    DBool IsLoopback() const;     // 127.0.0.0/8 或 ::1
    DBool IsMulticast() const;    // 224.0.0.0/4 或 ff00::/8
    DBool IsUnspecified() const;  // 0.0.0.0 或 ::
    // 族 + 地址字节相同 (不比端口).
    DBool SameIP(const DSockAddr& o) const;
    // V4 整数 (host byte order; 非 V4 返 0).
    DUInt32 V4() const;
    // 16-byte IPv6 (network byte order; 非 V6 返 nullptr).
    const DUInt8* V6() const;
    DUInt16 Port() const
    {
        return m_port;
    }
    // "1.2.3.4:80" / "[::1]:80" (v6 按 RFC 5952 压缩).
    DStringA ToString() const;
    // 只 IP (不含 :port; V6 不含 [], RFC 5952 最长零段压缩, 如 "::1") —— 给 Async 拿 peer/local IP
    // 字符串用, 免去依赖 Net 的 DIP。
    DStringA IPString() const;

    DUInt8 m_family;    // 0=invalid, 4=IPv4, 6=IPv6, 1=Unix domain (AF_UNIX 的值, 路径在 m_path)
    DUInt16 m_port;     // host byte order
    DUInt8 m_addr[16];  // network byte order

    // ---- Unix domain socket 路径形态 (R3.7 + libuv 1.53.0 长路径扩展) ----
    // 文件系统路径 (UTF-8, Win 内部按系统 ANSI 代码页交给 bind —— afunix.h 的 sun_path 是 char[], 无 W 版).
    // Linux/Android 上超过 sockaddr_un::sun_path (108B) 的长路径 (最长 511B) 通过 O_DIRECTORY + /proc/self/fd/<dirFd>/<base>
    // 无锁安全绑定/连接 (不修改进程 cwd); 抽象命名空间 ("@name", 仅 Linux/Android) 仍受 sun_path 107B 限制.
    // GetLocalAddr / GetRemoteAddr 对 AF_UNIX socket 返 false (路径由调用方自己记), Bind / Connect 认这个形态;
    // Socket() 不认 —— 用 DNetAPI::SocketUnix() 建 socket.
    static DSockAddr Unix(const char* path);
    DBool IsUnix() const
    {
        return m_family == 1;
    }
    const char* UnixPath() const;  // 非 Unix 形态返 ""
    char m_path[512];              // NUL 结尾; 非 Unix 形态为 ""
};

// ----------------------------------------------------------------------------
// DAddrInfo — getaddrinfo() 候选链表的 Dream-native 版.
// caller 用完 delete 头节点; 析构递归 delete next.
// ----------------------------------------------------------------------------
class DAPI DAddrInfo
{
public:
    DSockAddr addr;
    DAddrInfo* next;

    DAddrInfo();
    ~DAddrInfo();

private:
    D_DISALLOW_COPY_AND_ASSIGN(DAddrInfo)
};

// Socket type tag (避免暴露 SOCK_STREAM / SOCK_DGRAM / SOCK_RAW 等
// <sys/socket.h> 宏给 caller).
enum DSocketType
{
    DSOCK_TCP = 1,
    DSOCK_UDP = 2,
    DSOCK_RAW = 3,
};

// 中央 invalid-socket / error 哨值. 替代各 Net/Socket/*.cpp 重复定义的
// #define DBadSocket / DSockError. Win: INVALID_SOCKET (~0) / SOCKET_ERROR
// (-1); POSIX: -1 / -1.
extern DAPI const DSocket DBadSocket;
extern DAPI const DInt32 DSockError;

// Scatter-gather I/O 向量段 (DNetAPI::SendV / RecvV).
struct DAPI DIOVec
{
    DVoid* base;
    DUInt32 len;
};

// 批量 UDP 数据报项 (DNetAPI::SendToBatch / RecvFromBatch; Linux 走 sendmmsg/recvmmsg 单系统调用).
struct DAPI DUdpPacket
{
    DByte* buf;        // 发送载荷缓冲或接收目标缓冲
    DUInt32 len;       // 发送字节数 / 接收缓冲容量
    DSockAddr addr;    // 目标地址 (发) / 来源地址 (收)
    DInt32 resultLen;  // 实际发送或接收字节数 (<0 = 失败/未执行)

    DUdpPacket() : buf(nullptr), len(0), resultLen(-1) {}
};

// ----------------------------------------------------------------------------
// DNetAPI — 跨平台 socket 抽象 (POSIX socket / Win winsock2 都走这里).
// 调用方完全无需 #include <sys/socket.h> / <winsock2.h>.
// 调 SyncConnect 等 high-level 时 Init 会被懒触发.
// ----------------------------------------------------------------------------
class DAPI DNetAPI
{
public:
    static DBool Init();  // Idempotent. Win: WSAStartup; 其它: noop.

    // Socket lifecycle.
    static DSocket Socket(DBool bIPv6, DInt32 type);  // type ∈ DSocketType
    static DVoid CloseSocket(DSocket s);

    // Endpoint ops.
    static DBool Bind(DSocket s, const DSockAddr& addr);
    static DBool Connect(DSocket s, const DSockAddr& addr);
    // 带真实连接建立超时 (FIONBIO/O_NONBLOCK + select) 与可选协作取消标志 (每 20ms 轮询).
    static DBool ConnectTimeout(DSocket s, const DSockAddr& addr, DUInt32 timeoutMs,
                                const volatile DBool* cancelFlag = nullptr);
    // 批量并发探测多个 TCP 目标端口是否开放 (单次至多 32 个非阻塞 socket 并行 select).
    // openOut[i] = 1 表示 targets[i] 端口开放, 0 表示不可达/拒绝. 返开放端口数.
    static DInt32 ProbeTcpPorts(const DSockAddr* targets, DInt32 count, DUInt8* openOut, DUInt32 timeoutMs,
                                const volatile DBool* cancelFlag = nullptr);
    static DBool Listen(DSocket s, DInt32 backlog);
    static DSocket Accept(DSocket listenSock, DSockAddr* outPeer);
    static DBool Shutdown(DSocket s, DInt32 how);  // 0=关闭读, 1=关闭写, 2=关闭双向; 其它值返 false
    static DBool ShutdownBoth(DSocket s);          // shutdown(s, SHUT_RDWR / SD_BOTH)

    // I/O. 返实际字节; -1 错, 0 EOF (TCP).
    static DInt32 Send(DSocket s, const DByte* buf, DUInt32 len);
    static DInt32 Recv(DSocket s, DByte* buf, DUInt32 len);
    static DInt32 SendV(DSocket s, const DIOVec* iov, DInt32 iovcnt);
    static DInt32 RecvV(DSocket s, DIOVec* iov, DInt32 iovcnt);
    static DInt32 SendTo(DSocket s, const DByte* buf, DUInt32 len, const DSockAddr& to);
    static DInt32 RecvFrom(DSocket s, DByte* buf, DUInt32 len, DSockAddr* outFrom);
    // 批量 UDP 收发 (对标 libuv/Linux sendmmsg/recvmmsg; 其它平台走非阻塞循环).
    // 返成功处理的数据报条数 (0 = EAGAIN/无可读; -1 = 入参错或首包致命错); 每条字节数写入 pkts[i].resultLen.
    static DInt32 SendToBatch(DSocket s, DUdpPacket* pkts, DInt32 count);
    static DInt32 RecvFromBatch(DSocket s, DUdpPacket* pkts, DInt32 maxCount);
    static DInt32 SendFileChunk(DSocket s, DFileHandle hFile, DUInt64 offset, DUInt32 count,
                                DBool* outWouldBlock = nullptr);

    // Options.
    static DBool SetTimeout(DSocket s, DUInt32 timeoutMs);  // SO_RCV/SNDTIMEO
    static DBool GetLocalAddr(DSocket s, DSockAddr* out);
    static DBool GetRemoteAddr(DSocket s, DSockAddr* out);

    // 同步 DNS. 阻塞 (可能秒级). 失败返 nullptr. caller delete 链表头.
    // 结果保持 getaddrinfo 的顺序 (系统按 RFC 6724 排好, v4 / v6 混排).
    static DAddrInfo* Resolve(DCStr host, DUInt16 portHost);
    // family: 0 = 不限 (AF_UNSPEC), 4 = 只 IPv4, 6 = 只 IPv6 (R3.10, curl -4/-6).
    static DAddrInfo* Resolve(DCStr host, DUInt16 portHost, DInt32 family);
    // 反向解析 (getnameinfo): addr → 主机名, 写 hostOut (NUL 结尾, 截断到 cap-1). 阻塞.
    // nameRequired=true 时没有 PTR / hosts 记录就返 false (NI_NAMEREQD); false 时退回数字串 (总能成功).
    static DBool ReverseLookup(const DSockAddr& addr, char* hostOut, DInt32 cap, DBool nameRequired);
    // 本机是否有可用的 IPv6 出口路由 (AF_INET6 UDP socket connect 到一个全局单播地址只查路由表, 不发包).
    // happy eyeballs (RFC 8305) 决定先起哪个族用: 没有 v6 路由时先起 v4, 免得每次都白等 250 ms.
    static DBool HasIPv6Route();

    // 本机 hostname (POSIX gethostname / Win GetComputerNameA). 写 buf,
    // 返写入字节数 (不含 NUL). 失败 / 截断返 0.
    static DInt32 GetHostname(char* buf, DInt32 cap);

    // 系统 DNS 服务器列表 (resolv.conf / Win iphlpapi / Android system_property).
    // 写最多 maxCount 个 IP 字面串到 out[], 返实际个数. 失败返 0.
    // DStringA[] 由 caller 预分配 (不是 DAPI 持有).
    static DInt32 GetDnsServers(DStringA* outIPs, DInt32 maxCount);

    // IPv4 本机网卡列表. Linux/Mac/iOS: getifaddrs(). Win: GetIpAddrTable.
    // Android: 旧 NDK 无 getifaddrs, 返 0. 写最多 maxCount 个 DNetInterface
    // 到 out[]; 返实际个数. ip/netmask/broadcast 是 network byte order
    // (跟 sockaddr_in.sin_addr 一致); ifindex 是平台 if-index 数值.
    static DInt32 ListIPv4Interfaces(struct DNetInterface* out, DInt32 maxCount);

    // ARP 表读取. Win: GetIpNetTable; Linux/Android: parse /proc/net/arp;
    // Mac/iOS: 暂未实装, 返 0 (需 sysctl(CTL_NET, AF_ROUTE)). 写最多 maxCount
    // 个 DArpEntry 到 out[]; 返实际个数.
    static DInt32 GetArpTable(struct DArpEntry* out, DInt32 maxCount);

    // 添加 / 删除 ARP 静态条目. Win: SetIpNetEntry / DeleteIpNetEntry.
    // POSIX: 需 root 权限 + ioctl(SIOCSARP), 暂返 false (未实装).
    static DBool SetArpEntry(DUInt32 ifindex, DUInt32 ipNBO, const DUInt8 mac[6]);
    static DBool DeleteArpEntry(DUInt32 ifindex, DUInt32 ipNBO);

    // 多 socket 可读等待 (跨平台 select 封装). 不暴露 fd_set / timeval.
    //   fdArray   — 待检查的 fd 数组
    //   count     — 长度
    //   readyOut  — 输出 (与 fdArray 同长). readyOut[i]=1 表示该 fd 可读
    //   timeoutMs — 0 即不等; (DUInt32)-1 永等
    // 返 ready 的 fd 个数; 0 = timeout; -1 = error.
    static DInt32 WaitReadable(const DSocket* fdArray, DInt32 count, DUInt8* readyOut, DUInt32 timeoutMs);

    // SO_REUSEADDR — 仅放行 TIME_WAIT 快速 rebind, 活动 listener 仍独占端口.
    // (不再顺手设 SO_REUSEPORT — 共享语义走 SetReusePort, 否则默认 Listen
    // 的端口独占在 Linux 失效.)
    static DBool SetReuseAddr(DSocket s, DBool on);
    // SO_REUSEPORT — 多 socket/进程共享同端口 (mDNS 5353 / 多 worker).
    // Win 无此选项, 用 SO_REUSEADDR 表达同语义.
    static DBool SetReusePort(DSocket s, DBool on);
    // SO_EXCLUSIVEADDRUSE (仅 Win): 严格独占端口, 防止其它进程用 SO_REUSEADDR 劫持.
    // POSIX 默认即独占 (未设 SO_REUSEADDR 时), 此处为 no-op 返 true.
    static DBool SetExclusiveAddr(DSocket s, DBool on);
    // 默认 Listen 的"端口独占"策略 — 一站式跨平台, 调用方不再写 #if BUILD_FOR_*:
    //   Win   → SO_EXCLUSIVEADDRUSE (防 SO_REUSEADDR 端口劫持);
    //   POSIX → SO_REUSEADDR (仅放行 TIME_WAIT 快速 rebind, 活动 listener 仍独占).
    static DBool SetListenExclusive(DSocket s);
    // FIONBIO / fcntl O_NONBLOCK. 关时返阻塞模式.
    static DBool SetNonBlocking(DSocket s, DBool on);
    // Multicast TTL (IP_MULTICAST_TTL). 1=本机, 255=link-local cap (mDNS).
    static DBool SetMulticastTTL(DSocket s, DInt32 ttl);
    // IP_ADD_MEMBERSHIP / IP_DROP_MEMBERSHIP. group/iface 是数字 IP 字面;
    // iface NULL/"" 等价 INADDR_ANY (kernel 默认 iface).
    static DBool JoinMulticastV4(DSocket s, DCStr groupIp, DCStr ifaceIp);
    static DBool LeaveMulticastV4(DSocket s, DCStr groupIp, DCStr ifaceIp);
    // ---- R3.9: UDP / TCP 选项 (平台差异全收在 DAPI_Net.cpp, Async 层只调这些) ----
    // IPV6_JOIN_GROUP / IPV6_LEAVE_GROUP (Win 叫 IPV6_ADD/DROP_MEMBERSHIP). group 16 字节网络序; ifIndex 0 = 内核默认接口.
    static DBool JoinMulticastV6(DSocket s, const DUInt8 group[16], DUInt32 ifIndex);
    static DBool LeaveMulticastV6(DSocket s, const DUInt8 group[16], DUInt32 ifIndex);
    // 组播 TTL / hop limit: v4 IP_MULTICAST_TTL, v6 IPV6_MULTICAST_HOPS (ipv6 = socket 的族).
    static DBool SetMulticastHops(DSocket s, DBool ipv6, DInt32 hops);
    // 组播回环 (本机也收自己发的组播): IP_MULTICAST_LOOP / IPV6_MULTICAST_LOOP. 默认 OS 一般开.
    static DBool SetMulticastLoop(DSocket s, DBool ipv6, DBool on);
    // 组播出接口: v4 用接口 IP (IP_MULTICAST_IF), v6 用接口 index (IPV6_MULTICAST_IF).
    static DBool SetMulticastIfV4(DSocket s, DCStr ifaceIp);
    static DBool SetMulticastIfV6(DSocket s, DUInt32 ifIndex);
    // SO_BROADCAST — 允许发到 255.255.255.255 / 子网广播 (仅 v4 有意义).
    static DBool SetBroadcast(DSocket s, DBool on);
    // 单播 TTL / hop limit: IP_TTL / IPV6_UNICAST_HOPS.
    static DBool SetTTL(DSocket s, DBool ipv6, DInt32 ttl);
    // IPV6_V6ONLY — v6 socket 是否拒收 v4-mapped (::ffff:a.b.c.d). Linux/mac 默认 off (双栈), Win 默认 on.
    static DBool SetIPv6Only(DSocket s, DBool on);
    // SO_LINGER — on=true 时 close 阻塞至多 seconds 秒等发送队列排空; on=true + 0 秒 = close 直接 RST (丢队列).
    static DBool SetLinger(DSocket s, DBool on, DInt32 seconds);
    // TCP keepalive 参数 (顺便打开 SO_KEEPALIVE): 空闲 idleSec 后开始探测, 每 intervalSec 一次, count 次无应答判死.
    //   Linux/Android: TCP_KEEPIDLE / TCP_KEEPINTVL / TCP_KEEPCNT;  mac/iOS: TCP_KEEPALIVE / TCP_KEEPINTVL / TCP_KEEPCNT;
    //   Windows: WSAIoctl(SIO_KEEPALIVE_VALS) (毫秒) + TCP_KEEPCNT (Win10 1709+; 老系统固定 10 次, 该项失败不算错).
    // count <= 0 = 不改探测次数.
    static DBool SetKeepAliveParams(DSocket s, DInt32 idleSec, DInt32 intervalSec, DInt32 count);

    // 常用 SO_* / TCP_* socket option wrappers.
    static DBool SetSendBuf(DSocket s, DInt32 bytes);  // SO_SNDBUF
    static DBool SetRecvBuf(DSocket s, DInt32 bytes);  // SO_RCVBUF
    static DInt32 GetSendBuf(DSocket s);               // getsockopt SO_SNDBUF, 失败返 -1
    static DInt32 GetRecvBuf(DSocket s);               // getsockopt SO_RCVBUF, 失败返 -1
    static DBool SetTcpNoDelay(DSocket s, DBool on);   // TCP_NODELAY
    static DBool SetKeepAlive(DSocket s, DBool on);    // SO_KEEPALIVE
    static DBool SetTcpQuickAck(DSocket s, DBool on);  // TCP_QUICKACK (Linux/Android only; 其它平台 noop 返 false)

    // 最近一次 socket call 的错误码 (errno on POSIX, WSAGetLastError on Win).
    // 跟 DNET_E* 常量比较, 避免下游代码碰 <errno.h> / WSA*.
    static DInt32 GetLastError();

    // SO_ERROR — 异步 connect 完成时检查结果 (0 = 成功).
    static DInt32 GetSocketError(DSocket s);

    // 跨平台 byte-pipe IPC. POSIX 走 pipe(2), Win 走 TCP loopback 字节流.
    // out[0] = read fd, out[1] = write fd. 两端都设 nonblocking. 失败返 false.
    // 读端已关时 WriteBytePipe 返 -1 (EPIPE), 不会招来 SIGPIPE 把进程杀掉 (Darwin: 写端设 F_SETNOSIGPIPE;
    // Linux: 写的时候本线程临时屏蔽 SIGPIPE)。
    static DBool MakeBytePipe(DInt32 out[2]);
    static DVoid CloseBytePipe(DInt32 fd);  // POSIX close / Win closesocket
    static DInt32 ReadBytePipe(DInt32 fd, DByte* buf, DInt32 maxLen);
    static DInt32 WriteBytePipe(DInt32 fd, const DByte* buf, DInt32 len);

    // AF_UNIX 流 socket (R3.7, 2026-09). POSIX 原生; Windows 10 1803+ 也支持 (afunix.h), 更早的系统
    // socket() 返 WSAEAFNOSUPPORT → DBadSocket. 配 DSockAddr::Unix(path) 走 Bind / Connect / Listen /
    // Accept / Send / Recv 同一套; select / epoll / kqueue 都能收. 不碰 Win 命名管道 API.
    static DSocket SocketUnix();
    // 本机是否能建 AF_UNIX socket (试建一次并缓存结果). 测试 / 功能探测用.
    static DBool UnixSocketSupported();
};

// 跨平台 socket error code 常量 (避免 <errno.h> / Win WSA* 漏到下游).
extern DAPI const DInt32 DNET_E_AGAIN;       // EAGAIN / WSAEWOULDBLOCK
extern DAPI const DInt32 DNET_E_WOULDBLOCK;  // EWOULDBLOCK / WSAEWOULDBLOCK
extern DAPI const DInt32 DNET_E_INTR;        // EINTR / WSAEINTR
extern DAPI const DInt32 DNET_E_INPROGRESS;  // EINPROGRESS / WSAEWOULDBLOCK (Win 连接 in-progress)

// IPv4 网卡条目 (DNetAPI::ListIPv4Interfaces 输出).
struct DAPI DNetInterface
{
    DUInt32 ip;         // IPv4 address, network byte order
    DUInt32 netmask;    // IPv4 netmask, network byte order
    DUInt32 broadcast;  // IPv4 broadcast (0 if none), network byte order
    DUInt32 ifindex;    // platform interface index
    DBool isLoopback;   // 127.0.0.0/8
};

// ARP 表条目 (DNetAPI::GetArpTable 输出).
// 跨平台合一字段: ifindex (Win MIB) + ifname (Linux /proc) 同时存在,
// 平台没有的字段填 0 / 空串.
struct DAPI DArpEntry
{
    DUInt32 ip;       // network byte order
    DUInt32 ifindex;  // Win iface index; 0 on POSIX (反查 ifname 自取)
    DUInt8 mac[6];    // 6-byte MAC
    DUInt32 type;     // MIB_IPNET_TYPE_*: 3=dynamic, 4=static
    char ifname[16];  // POSIX ifname (eth0/wlan0/...); "" on Win
};

// 富网卡条目 (DBaseAPI::EnumAdapterInfo 回调入参). Win-only 字段全集
// 镜像 IP_ADAPTER_INFO; POSIX 没实装 EnumAdapterInfo, struct 在此存在
// 只为 ABI 完整.
struct DAPI DAdapterInfo
{
    char name[260];           // AdapterName (Win GUID-like)
    char description[256];    // Description (Win human-readable)
    DByte mac[6];             // 物理地址 (前 6 字节, 没用的尾置 0)
    DUInt32 type;             // MIB_IF_TYPE_* (Win) / 0 (POSIX)
    DBool dhcpEnabled;        // DhcpEnabled
    char primaryIp[16];       // 首个 IpAddressList 条目 (IPv4 dotted)
    char primaryMask[16];     // 首个 IpAddressList 的 netmask
    char gateway[16];         // GatewayList 头条目
    char dhcpServer[16];      // DhcpServer (IPv4 dotted)
    char primaryWins[16];     // PrimaryWinsServer
    char secondaryWins[16];   // SecondaryWinsServer
    DUInt64 leaseObtainedTs;  // DHCP 租约获取时间 (Unix epoch 秒)
    DUInt64 leaseExpiresTs;   // DHCP 租约到期时间 (Unix epoch 秒)
};
