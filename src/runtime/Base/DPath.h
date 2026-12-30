//
//  DPath.h
//
//  Created by BTCWit Contributors on 06/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//
//  跨平台路径工具. 同时提供 UTF-8 (DStringA) 和 UCS-2 (DString) 两个接口
//  系列, 同后缀 'U' 表示 Unicode 版.
//
//  All In UTF-8 (路径全部按 UTF-8 处理, Win 上调 API 时内部转 UCS-2).
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"

// ----------------------------------------------------------------------------
// DPath — 跨平台路径操作 + 平台标准目录定位.
//
// 字符串工具 (Normalize/Join/GetExt 等) 是纯字符串处理, 不戳文件系统.
// 平台目录 (GetSystemDir / GetHomeDir 等) 调 OS API 拿目录路径.
// ----------------------------------------------------------------------------
class DAPI DPath
{
public:
    // 返父目录路径 (保留到最后一个分隔符, 含): "a/b/c.txt" → "a/b/"; 无分隔符 → "".
    // 认 '/' 与 '\\' 双分隔符 (取更靠后者), 故与 Join (恒输出 '/') 组合在 Win
    // (D_PATH_SLASH='\\') 上也能正确取父目录. const& → 可直接吃 Join(...) 临时值.
    static DStringA GetParent(const DStringA& path);
    // GetParent 的 UCS-2 版.
    static DString GetParentU(const DString& path);

    // 返上级目录路径 (先剥离非根末尾分隔符再取父目录):
    //   "a/b/"        → "a/"
    //   "a/b/c.txt"   → "a/b/"
    //   "/"           → "/"
    //   "C:\\Users\\" → "C:\\"
    static DStringA GetParentDir(const DStringA& path);
    static DString GetParentDirU(const DString& path);

    // 跨平台路径工具 — 不分 Win / Unix, 内部根据 platform 处理 \ vs /.
    //
    // IsAbsolute: 判断 path 是绝对路径.
    //   Windows: "C:\..." or "C:/..." or "\\server\..." or starts with /
    //   Unix:    starts with /
    static DBool IsAbsolute(const DStringA& path);

    // 跨平台相对路径安全校验 (防 Zip Slip / Tar Slip 路径穿越):
    // 拒绝对路径、UNC 共享、Windows 盘符 (全平台统一拒)、NTFS ADS 冒号、
    // 以及经规范化后逃逸出当前目录的 ".." 路径。
    static DBool IsSafeRelativePath(const DStringA& path);

    // 判断单个路径分量或文件名是否命中 Windows 保留设备名 (忽略大小写、截断至首个 '.' 前并去尾部空格):
    // CON / PRN / AUX / NUL / COM1..9 / LPT1..9 (含 CON.mp4、nul .txt、COM1.tar.gz 等变体)。
    // len < 0 时按 strlen(name) 计算长度。
    static DBool IsWindowsReservedName(DCStr name, DInt32 len = -1);

    // 本地路径安全前置校验 (在任何 Exists/IsDir/OpenFileRead/CreateFileW 等文件系统探测前调用):
    // 拒绝空串、超长 (>4096)、UNC/网络共享 (\\、//、\/、/\)、URI scheme (://)、非盘符冒号 (NTFS ADS)、
    // 控制字符 (<0x20 / 0x7F)、通配/非法字符 (* ? " < > |)、任一路径段命中 Windows 保留设备名，
    // 以及 rejectDotDot=true 时的 ".." 路径段。
    static DBool IsUnsafeLocalPath(DCStr path, DBool rejectDotDot = true);

    // 跨平台单文件名安全消毒 (从不可信的标题/URL/上传名生成可安全落盘的单文件名):
    // 剥除前导路径目录与尾随分隔符、替换控制/非法字符为 '_'、剥除首尾空格与首尾 '.'、
    // UTF-8 边界安全截断至 maxLen 字节 (钳制在 1..1024)、空结果退回 fallbackName、
    // 命中 Windows 保留设备名时自动加 '_' 前缀。
    static DStringA SanitizeFileName(DCStr rawName, DCStr fallbackName = "file", DInt32 maxLen = 240);

    // Normalize: 规范化路径分隔符 + 折叠 . / .. / 多斜杠.
    //   "a/b/../c"  → "a/c"
    //   "a//b/./c"  → "a/b/c"
    //   "/a/b/../"  → "/a/"
    //   Windows backslash 全部转 forward slash.
    static DStringA Normalize(const DStringA& path);

    // GetRelativePath: 返回 from base 到 target 的相对路径.
    //   base = "/a/b/c", target = "/a/b/d/e" → "../d/e"
    //   若 base 与 target 不在同 root → 返回 target 不变 (无法相对化).
    static DStringA GetRelativePath(const DStringA& base, const DStringA& target);

    // Join: 路径拼接, 自动处理分隔符 (避免双 // 或缺 /).
    //   ("/a/b", "c/d") → "/a/b/c/d"
    //   ("/a/b/", "c")  → "/a/b/c"
    //   target 为绝对路径时直接 return target.
    static DStringA Join(const DStringA& base, const DStringA& sub);

    // GetExtension / GetStem / GetFileName 路径分解 helpers.
    //   "a/b/c.txt" → ext = ".txt", stem = "c", filename = "c.txt"
    //   "a/b/c"     → ext = "", stem = "c", filename = "c"
    static DStringA GetExtension(const DStringA& path);  // 含 "." 前缀, 无扩展返 ""
    static DStringA GetStem(const DStringA& path);       // filename 去 ext
    static DStringA GetFileName(const DStringA& path);   // last segment

    // 当前 exe 完整路径, UTF-8 (例: "/usr/bin/myapp")。2026-09-11 以前误返 GBK (台账 §1.4)。
    static DStringA GetExePath();
    static DString GetExePathU();

    // 当前 exe 所在目录 (末尾带分隔符), UTF-8。
    static DStringA GetExeDir();
    static DString GetExeDirU();

    // 测试 / 自检用 (internal issue tracker): 把整个进程的应用数据目录 —— GetAppDataDir / GetLocalAppDataDir (Windows
    // 另有 GetAppDataDirU) —— 改指到 dir (UTF-8 绝对路径); 传 NULL 或 "" 恢复系统目录。App 的 --selftest 用它在
    // 临时目录里跑存储往返, 不碰用户真实的配置 (SDK/LPSelfTest.h 包了建沙箱 / 删沙箱)。不加锁: 在起任何线程之前
    // 设、所有线程停了之后恢复。dir 不短于 1024 字节时返回 false、不改。
    static DBool SetAppDataDirOverride(DCStr dir);

#if defined(BUILD_FOR_WINDOWS)
    // --- Windows 标准目录 ---
    // %WINDIR%\System32 (Win API GetSystemDirectoryA).
    static DStringA GetSystemDir();
    static DString GetSystemDirU();

    // %WINDIR% (例: C:\Windows).
    static DStringA GetWindowsDir();
    static DString GetWindowsDirU();

    // 用户主目录 (%USERPROFILE% / CSIDL_PROFILE).
    static DStringA GetHomeDir();
    static DString GetHomeDirU();

    // 用户 "我的文档" (CSIDL_PERSONAL).
    static DStringA GetMyDocumentDir();
    static DString GetMyDocumentDirU();

    // 用户桌面 (CSIDL_DESKTOP).
    static DStringA GetDesktopDir();
    static DString GetDesktopDirU();

    // 系统字体目录 (CSIDL_FONTS).
    static DStringA GetFontDir();
    static DString GetFontDirU();

    // 用户 AppData\Roaming (CSIDL_APPDATA).
    static DStringA GetAppDataDir();
    static DString GetAppDataDirU();

    // %LocalAppData% (CSIDL_LOCAL_APPDATA)。
    //
    // 跟 GetAppDataDir (Roaming) 的区别很实在: **漫游配置文件会把 Roaming 同步
    // 到用户登录的每一台机器上**。所以凡是"只对这台机器有意义"的东西都必须放
    // Local —— 缓存、下载到一半的安装包、进程锁、指向本机绝对路径的记录。
    // 放错了不会报错, 只会让用户在另一台机器上拿到一堆无意义的状态, 以及让
    // 几百 MB 的升级包跟着漫游同步。
    //
    // 非 Windows 没有 roaming 这个概念, 返回值与 GetAppDataDir 相同。
    static DStringA GetLocalAppDataDir();

    // 用户缓存目录 (%LOCALAPPDATA%\Cache\).
    static DStringA GetCacheDir();

    // 用户下载目录 (FOLDERID_Downloads, 回退 %USERPROFILE%\Downloads\).
    static DStringA GetDownloadDir();

    // 与非 Windows 对齐的文档目录同义接口.
    static DStringA GetDocDir()
    {
        return GetMyDocumentDir();
    }

    // 临时目录 (%TEMP%).
    static DStringA GetTempDir();


#elif defined(BUILD_FOR_IOS) && (BUILD_FOR_IOS == 1)
    // --- iOS sandbox 目录 (NSBundle / NSSearchPath) ---
    static DStringA GetHomeDir();   // ~/
    static DStringA GetDocDir();    // ~/Documents
    static DStringA GetCacheDir();  // ~/Library/Caches
    static DStringA GetTempDir();   // ~/tmp
    static DStringA GetMoivesDir();
    static DStringA GetMoviesDir()
    {
        return GetMoivesDir();
    }
    static DStringA GetMusicDir();
    static DStringA GetPicDir();
    static DStringA GetDownloadDir();
    static DStringA GetDesktopDir();
    static DStringA GetFontDir();
    static DStringA GetAppDataDir();
    static DStringA GetLocalAppDataDir();
#elif defined(BUILD_FOR_ANDROID) && (BUILD_FOR_ANDROID == 1)
    // --- Android — Java side 提供 Context.getFilesDir 等; 这里给 POSIX
    //     fallback (XDG / HOME 风格). Caller 想要 app-private 目录走 JNI.
    static DStringA GetSystemDir();  // /usr/bin
    static DString GetSystemDirU();
    static DStringA GetWindowsDir();  // /etc (代理)
    static DString GetWindowsDirU();
    static DStringA GetHomeDir();  // $HOME 或 getpwuid
    static DStringA GetDocDir();
    static DStringA GetCacheDir();  // XDG_CACHE_HOME 或 ~/.cache
    static DStringA GetTempDir();   // $TMPDIR 或 /tmp
    static DStringA GetMusicDir();
    static DStringA GetPicDir();
    static DStringA GetDownloadDir();
    static DStringA GetMyDocumentDir();
    static DStringA GetDesktopDir();
    static DStringA GetFontDir();
    static DStringA GetAppDataDir();
    static DStringA GetLocalAppDataDir();
#elif defined(BUILD_FOR_MAC) && (BUILD_FOR_MAC == 1)
    // --- macOS 标准目录 (NSSearchPathForDirectoriesInDomains) ---
    static DStringA GetHomeDir();
    static DStringA GetDocDir();
    static DStringA GetCacheDir();
    static DStringA GetTempDir();
    static DStringA GetMoivesDir();
    static DStringA GetMoviesDir()
    {
        return GetMoivesDir();
    }
    static DStringA GetMusicDir();
    static DStringA GetPicDir();
    static DStringA GetDownloadDir();
    static DStringA GetDesktopDir();
    static DStringA GetFontDir();
    // 应用自己的数据落这儿 (~/Library/Application Support) —— Win 的
    // %APPDATA% / Linux 的 XDG_DATA_HOME 在 macOS 上的对偶。
    // **不要往 .app 里写**: 装到 /Applications 之后那是只读的, 而且会破坏签名。
    static DStringA GetAppDataDir();
    static DStringA GetLocalAppDataDir();  // 同上 (mac 无 roaming 概念)
#elif defined(BUILD_FOR_LINUX) && (BUILD_FOR_LINUX == 1)
    // --- Linux — XDG Base Directory + sensible defaults. ---
    // 旧版完全无 Linux 路径 API. LAN 文件传输 app 跑 Linux 需要这些.
    static DStringA GetSystemDir();  // /usr/bin
    static DString GetSystemDirU();
    static DStringA GetWindowsDir();  // /etc (代理 — Linux 无对应概念)
    static DString GetWindowsDirU();
    static DStringA GetHomeDir();   // $HOME 或 getpwuid
    static DStringA GetDocDir();    // XDG_DOCUMENTS_DIR 或 ~/Documents
    static DStringA GetCacheDir();  // XDG_CACHE_HOME 或 ~/.cache
    static DStringA GetTempDir();   // $TMPDIR 或 /tmp
    static DStringA GetMusicDir();
    static DStringA GetPicDir();
    static DStringA GetDownloadDir();
    static DStringA GetMyDocumentDir();    // = GetDocDir
    static DStringA GetDesktopDir();       // XDG_DESKTOP_DIR 或 ~/Desktop
    static DStringA GetFontDir();          // /usr/share/fonts
    static DStringA GetAppDataDir();       // XDG_DATA_HOME 或 ~/.local/share
    static DStringA GetLocalAppDataDir();  // 同上 (Linux 无 roaming 概念)
#endif

protected:
#if defined(BUILD_FOR_WINDOWS)
    // Win shell folder helper — SHGetFolderPathA(CSIDL_*). nKind = CSIDL_*.
    static DStringA GetSHDir(DInt32 nKind);
    static DString GetSHDirU(DInt32 nKind);
#endif

    D_DISALLOW_ALL_DEFAULT(DPath)
};
