//
//  DPath.cpp
//
//  Created by BTCWit Contributors on 06/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//

#include "DPath.h"
#include "DMemAlloc.h"
#include "DStdLib.h"
#include "DUTF8.h"
#include "Base/DAPI_Native.h"

// Win Shell folder API (SHGetSpecialFolderLocation / SHGetPathFromIDListW /
// LPITEMIDLIST 类型) 由 DConfig_Win.h 透传 <shlobj.h> 提供; 这里不再重复
// include. 平台 OS API 调用走 DWinAPI_* 包装.
// macOS/iOS 路径不再走 OCBridge/OCPath (ObjC NSBundle/NSSearchPath); 改用 C API
// (_NSGetExecutablePath + getenv("HOME"/"TMPDIR") + 拼接), 见下方 Mac/iOS 分支。


DStringA DPath::GetParent(const DStringA& path)
{
    // 认 '/' 与 '\\' 双分隔符: Join 恒输出 '/', 但 D_PATH_SLASH 在 Win/Mac 是 '\\';
    // 若只按 D_PATH_SLASH 反查, GetParent(Join(dir,name)) 找不到分隔符 → Left(-1+1)
    // = Left(0) = "" 静默丢目录. 取两种分隔符里更靠后者, 与 Join 组合恒成立.
    DInt32 fwd = path.ReverseFind('/');
    DInt32 bwd = path.ReverseFind('\\');
    return path.Left(DMax(fwd, bwd) + 1);
}

DString DPath::GetParentU(const DString& path)
{
    // 同 GetParent: 双分隔符 ('/' 与 '\\') 反查取更靠后者 (u'..' 即 DWChar/char16_t).
    DInt32 fwd = path.ReverseFind(u'/');
    DInt32 bwd = path.ReverseFind(u'\\');
    return path.Left(DMax(fwd, bwd) + 1);
}

namespace
{
static inline DBool _IsSepChar(DChar c)
{
    return c == '/' || c == '\\';
}
static inline DBool _IsSepWChar(DWChar c)
{
    return c == u'/' || c == u'\\';
}
static inline DBool _IsAsciiAlpha(DChar c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}
static inline DBool _IsAsciiAlphaW(DWChar c)
{
    return (c >= u'A' && c <= u'Z') || (c >= u'a' && c <= u'z');
}
static inline DChar _AsciiLower(DChar c)
{
    return (c >= 'A' && c <= 'Z') ? (DChar)(c - 'A' + 'a') : c;
}
}  // namespace

DStringA DPath::GetParentDir(const DStringA& path)
{
    DInt32 n = path.GetDataLength();
    if (n <= 0) return DStringA();
    DCStr s = path;

    DInt32 minLen = 0;
    if (n >= 4 && s[0] == '\\' && s[1] == '\\' && s[2] == '?' && s[3] == '\\')
    {
        if (n >= 7 && _IsAsciiAlpha(s[4]) && s[5] == ':' && _IsSepChar(s[6]))
            minLen = 7;  // "\\?\C:\"
        else
            minLen = 4;
    }
    else if (n >= 2 && _IsSepChar(s[0]) && _IsSepChar(s[1]) && !(n >= 3 && _IsSepChar(s[2])))
    {
        // UNC "//server/share" (含可选的 share 后首个分隔符)
        DInt32 i = 2;
        DInt32 segs = 0;
        while (i < n && segs < 2)
        {
            while (i < n && _IsSepChar(s[i]))
                i++;
            if (i >= n) break;
            while (i < n && !_IsSepChar(s[i]))
                i++;
            segs++;
        }
        if (i < n && _IsSepChar(s[i])) i++;
        minLen = i;
    }
    else if (n >= 3 && _IsAsciiAlpha(s[0]) && s[1] == ':' && _IsSepChar(s[2]))
    {
        minLen = 3;  // "C:/" 或 "C:\"
    }
    else if (_IsSepChar(s[0]))
    {
        minLen = 1;  // "/" 或 "\"
    }

    DInt32 end = n;
    while (end > minLen && _IsSepChar(s[end - 1]))
        end--;

    if (end <= minLen && minLen > 0)
    {
        return path.Left(minLen);
    }
    return GetParent(path.Left(end));
}

DString DPath::GetParentDirU(const DString& path)
{
    DInt32 n = path.GetDataLength();
    if (n <= 0) return DString();
    DCWStr s = path.GetStr();

    DInt32 minLen = 0;
    if (n >= 4 && s[0] == u'\\' && s[1] == u'\\' && s[2] == u'?' && s[3] == u'\\')
    {
        if (n >= 7 && _IsAsciiAlphaW(s[4]) && s[5] == u':' && _IsSepWChar(s[6]))
            minLen = 7;
        else
            minLen = 4;
    }
    else if (n >= 2 && _IsSepWChar(s[0]) && _IsSepWChar(s[1]) && !(n >= 3 && _IsSepWChar(s[2])))
    {
        DInt32 i = 2;
        DInt32 segs = 0;
        while (i < n && segs < 2)
        {
            while (i < n && _IsSepWChar(s[i]))
                i++;
            if (i >= n) break;
            while (i < n && !_IsSepWChar(s[i]))
                i++;
            segs++;
        }
        if (i < n && _IsSepWChar(s[i])) i++;
        minLen = i;
    }
    else if (n >= 3 && _IsAsciiAlphaW(s[0]) && s[1] == u':' && _IsSepWChar(s[2]))
    {
        minLen = 3;
    }
    else if (_IsSepWChar(s[0]))
    {
        minLen = 1;
    }

    DInt32 end = n;
    while (end > minLen && _IsSepWChar(s[end - 1]))
        end--;

    if (end <= minLen && minLen > 0)
    {
        return path.Left(minLen);
    }
    return GetParentU(path.Left(end));
}

#if !defined(BUILD_FOR_WINDOWS)
// POSIX: 系统 (readlink /proc/self/exe / _NSGetExecutablePath) 给的就是 UTF-8 字节。窄版原样返回,
// 不绕 UTF-16 走一圈 (U 版按 UTF-8 解, UTF8ToUTF16 认代理对; 增补平面用户名
// 自台账 §5.6 起全链路正确, 旧注释"ToUTF8 会写 U+FFFD"已过时, 2026-09-22 删)。
// 以前 U 版用的是 DStringA::ToUnicode (按 GBK 解): 含中文的 UTF-8 路径要么被当成非法 GBK 返空,
// 要么解成乱码 (台账 §1.4)。
static DStringA _ExePathUtf8()
{
    char buf[4096];
#if (defined(BUILD_FOR_LINUX) && (BUILD_FOR_LINUX == 1)) || (defined(BUILD_FOR_ANDROID) && (BUILD_FOR_ANDROID == 1))
    // /proc/self/exe 是符号链接指向当前进程的可执行文件
    ssize_t n = DUNIX_API_readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n <= 0) return DStringA();
    buf[n] = '\0';
#elif (defined(BUILD_FOR_MAC) && (BUILD_FOR_MAC == 1)) || (defined(BUILD_FOR_IOS) && (BUILD_FOR_IOS == 1))
    // _NSGetExecutablePath (Darwin C API, 经 DAPI) 取代旧 OCBridge NSBundle.executablePath。
    DInt32 n = DBaseAPI::GetExePathDarwin(buf, (DInt32)sizeof(buf));
    if (n <= 0) return DStringA();
#else
    buf[0] = '\0';
#endif
    return DStringA(buf);
}
#endif

// 返回 **UTF-8** (DPath.h 的约定)。以前全平台走 ToAnsi() —— Dream 自研 GBK 码表 —— 装在含中文的
// 目录下, App 拿 GetExeDir() 拼 web/index.html 交给按 UTF-8 解路径的 DFile, 就找不到自己的页面 (台账 §1.4)。
DStringA DPath::GetExePath()
{
#if defined(BUILD_FOR_WINDOWS)
    return GetExePathU().ToUTF8();
#else
    return _ExePathUtf8();
#endif
}

DString DPath::GetExePathU()
{
#if defined(BUILD_FOR_WINDOWS)
    DWChar szStack[MAX_PATH] = { 0 };
    DWORD nLen = DWinAPI_GetModuleFileNameW(NULL, (LPWSTR)szStack, MAX_PATH);
    if (nLen > 0 && nLen < MAX_PATH - 1) return DString(szStack);
    if (nLen == 0) return DString();

    for (DWORD cap = MAX_PATH * 2; cap <= 32768; cap *= 2)
    {
        DString strLong;
        LPWSTR pBuf = (LPWSTR)strLong.GetBuffer((DInt32)cap);
        if (pBuf == NULL) return DString(szStack);
        DWORD n = DWinAPI_GetModuleFileNameW(NULL, pBuf, cap);
        if (n == 0)
        {
            strLong.ReleaseBuffer(0);
            return DString(szStack);
        }
        if (n < cap - 1)
        {
            strLong.ReleaseBuffer((DInt32)n);
            return strLong;
        }
    }
    return DString(szStack);
#else
    DStringA a = _ExePathUtf8();
    return DUTF8::UTF8ToUTF16((DByte*)a.GetStr(), (DUInt32)a.GetDataLength());
#endif
}

DStringA DPath::GetExeDir()
{
    // 从 UTF-8 的 GetExePath 取父目录 (GetParent 双识别 '/' 与 '\\', 同 GetExeDirU)。
    return GetParent(GetExePath());
}

// Backlog 1.2: 进程级的应用数据目录覆盖 (空串 = 没覆盖)。静态字符数组而不是 DStringA: 没有构造函数, 不依赖
// 全局对象的构造顺序。
static DChar g_appDataOverride[1024];

DBool DPath::SetAppDataDirOverride(DCStr dir)
{
    if (dir == NULL || dir[0] == 0)
    {
        g_appDataOverride[0] = 0;
        return true;
    }
    DSizeT n = DStdLib::strlen(dir);
    if (n >= sizeof(g_appDataOverride)) return false;
    DStdLib::memcpy(g_appDataOverride, dir, n + 1);
    return true;
}

DString DPath::GetExeDirU()
{
    DString strRet = GetExePathU();
    // 取最后一个路径分隔符, 双识别 '/' 与 '\\': Mac/iOS 的 DW_PATH_SLASH 被误
    // 定义为 '\\' (Apple 路径实际用 '/'), 直接 ReverseFind(DW_PATH_SLASH) 会在
    // 正斜杠 exe 路径上返 -1 → Left(0) → 空串 (GetExeDir/GetExeDirU 在 Mac/iOS
    // 静默返空)。与本文件 GetFileName/GetExtension 等跨平台工具统一, 按两种分隔
    // 符取靠后者。
    DInt32 fwd = strRet.ReverseFind(u'/');
    DInt32 bwd = strRet.ReverseFind(u'\\');
    strRet = strRet.Left(DMax(fwd, bwd) + 1);
    return strRet;
}


#if defined(BUILD_FOR_WINDOWS)

DStringA DPath::GetSystemDir()
{
    return GetSystemDirU().ToUTF8();  // UTF-8, 同 GetExePath (台账 §1.4)
}

DString DPath::GetSystemDirU()
{
    DString strRet;
    LPWSTR pstr = (LPWSTR)strRet.GetBuffer(MAX_PATH);
    if (pstr != NULL)
    {
        DWinAPI_GetSystemDirectoryW(pstr, MAX_PATH);
        strRet.ReleaseBuffer();
        if (strRet.Right(1) != DW_PATH_SLASHS) strRet += DW_PATH_SLASHS;
    }
    return strRet;
}

DStringA DPath::GetWindowsDir()
{
    return GetWindowsDirU().ToUTF8();
}

DString DPath::GetWindowsDirU()
{
    DString strRet;
    DUInt32 nRet = 0;
    LPWSTR pstr = (LPWSTR)strRet.GetBuffer(MAX_PATH);
    if (pstr != NULL)
    {
        nRet = DWinAPI_GetWindowsDirectoryW(pstr, MAX_PATH);
        strRet.ReleaseBuffer();
    }
    if (nRet != 0)
    {
        if (strRet.Right(1) != DW_PATH_SLASHS) strRet += DW_PATH_SLASHS;
    }
    return strRet;
}

DStringA DPath::GetHomeDir()
{
    return GetSHDir(CSIDL_PROFILE);
}

DString DPath::GetHomeDirU()
{
    return GetSHDirU(CSIDL_PROFILE);
}

DStringA DPath::GetMyDocumentDir()
{
    return GetSHDir(CSIDL_PERSONAL);
}

DString DPath::GetMyDocumentDirU()
{
    return GetSHDirU(CSIDL_PERSONAL);
}

DStringA DPath::GetFontDir()
{
    return GetSHDir(CSIDL_FONTS);
}

DString DPath::GetFontDirU()
{
    return GetSHDirU(CSIDL_FONTS);
}

DStringA DPath::GetAppDataDir()
{
    if (g_appDataOverride[0]) return DStringA(g_appDataOverride);  // SetAppDataDirOverride (Backlog 1.2)
    return GetSHDir(CSIDL_APPDATA);
}

DStringA DPath::GetLocalAppDataDir()
{
    if (g_appDataOverride[0]) return DStringA(g_appDataOverride);  // SetAppDataDirOverride (Backlog 1.2)
    return GetSHDir(CSIDL_LOCAL_APPDATA);
}

DString DPath::GetAppDataDirU()
{
    if (g_appDataOverride[0])  // SetAppDataDirOverride (Backlog 1.2)
        return DUTF8::UTF8ToUTF16((DByte*)g_appDataOverride, (DUInt32)DStdLib::strlen(g_appDataOverride));
    return GetSHDirU(CSIDL_APPDATA);
}

DStringA DPath::GetDesktopDir()
{
    return GetSHDir(CSIDL_DESKTOP);
}

DString DPath::GetDesktopDirU()
{
    return GetSHDirU(CSIDL_DESKTOP);
}

DStringA DPath::GetCacheDir()
{
    DStringA base = GetLocalAppDataDir();
    if (base.IsEmpty()) return GetTempDir();
    DChar last = base[base.GetDataLength() - 1];
    if (last != '\\' && last != '/') base += '\\';
    base += "Cache\\";
    return base;
}

DStringA DPath::GetDownloadDir()
{
    char dlBuf[1024] = { 0 };
    DInt32 n = DBaseAPI::GetUserDownloadsDir(dlBuf, (DInt32)sizeof(dlBuf));
    if (n > 0 && dlBuf[0] != 0)
    {
        DStringA ret(dlBuf);
        DChar last = ret[ret.GetDataLength() - 1];
        if (last != '\\' && last != '/') ret += '\\';
        return ret;
    }
    DStringA home = GetHomeDir();
    if (home.IsEmpty()) return DStringA();
    DChar last = home[home.GetDataLength() - 1];
    if (last != '\\' && last != '/') home += '\\';
    home += "Downloads\\";
    return home;
}

// 历史: DPath.h 早就声明了 GetTempDir, 但 Windows 分支一直没实现 →
// 任何 DTest 写死 "/tmp/..." 在 Win 上落到不存在的 C:\tmp\, FileOpen
// 直接失败 (e.g. DTestLevelDB 整片). 补齐时结尾保留 Windows 风格反斜杠
// (跟其他 Win 实现一致).
//
// 用 W 版而非 GetTempPathA: DStringA 按 Dream 约定装的是 **UTF-8**, 而 A 版返回
// 的是**系统 ANSI 代码页**字节。用户名含中文时 (C:\Users\张三\AppData\Local\Temp\)
// A 版给的是 GBK 串, 当 UTF-8 传下去就成了非法字节序列 → 拿它拼出来的路径全废。
DStringA DPath::GetTempDir()
{
    wchar_t wbuf[MAX_PATH] = { 0 };
    DWORD n = DWinAPI_GetTempPathW(MAX_PATH, wbuf);
    if (n == 0) return DStringA("");
    if (n >= MAX_PATH)
    {
        wchar_t* dynBuf = (wchar_t*)DALLOC(((DSizeT)n + 1) * sizeof(wchar_t));
        if (dynBuf == NULL) return DStringA("");
        DWORD n2 = DWinAPI_GetTempPathW(n + 1, dynBuf);
        if (n2 == 0 || n2 > n)
        {
            DFREE(dynBuf);
            return DStringA("");
        }
        DString s((DWStr)dynBuf);
        DFREE(dynBuf);
        return s.ToUTF8();
    }
    DString s((DWStr)wbuf);
    return s.ToUTF8();
}

/*
CSIDL_BITBUCKET
CSIDL_CONTROLS
CSIDL_DESKTOP
CSIDL_DESKTOPDIRECTORY
CSIDL_DRIVES
CSIDL_FONTS
CSIDL_NETHOOD
CSIDL_NETWORK
CSIDL_PERSONAL
CSIDL_PRINTERS
CSIDL_PROGRAMS
CSIDL_RECENT
CSIDL_SENDTO
CSIDL_STARTMENU
CSIDL_STARTUP
CSIDL_TEMPLATES
*/

DStringA DPath::GetSHDir(DInt32 nKind)
{
    // UTF-8 (台账 §1.4)。GetMyDocumentDir / GetFontDir / GetAppDataDir / GetLocalAppDataDir / GetDesktopDir 都经这里。
    return GetSHDirU(nKind).ToUTF8();
}

DString DPath::GetSHDirU(DInt32 nKind)
{
    DString strRet;
    DWChar szDocument[MAX_PATH] = { 0 };

    LPITEMIDLIST pidl = NULL;
    HRESULT hRes = DWinAPI_SHGetSpecialFolderLocation(NULL, nKind, &pidl);
    if (FAILED(hRes))
    {
        return strRet;
    }

    // 台账 §4.13: 这里原来取到路径后还调一次 GetShortPathNameW, 把 8.3 短名写进另一块缓冲, 可那块缓冲从来没人读
    // (返回的一直是长名 szDocument) —— 白付一次系统调用。删掉。
    if (pidl) DWinAPI_SHGetPathFromIDListW(pidl, (LPWSTR)szDocument);
    // SHGetSpecialFolderLocation 分配的 PIDL 必须由 caller 用 CoTaskMemFree 释放;
    // 旧代码从不释放 → 每次 GetMyDocumentDir/GetFontDir/GetDesktopDir/GetAppDataDir
    // 调用都泄漏一块 shell 内存 (审计)。
    // 裸调 ::CoTaskMemFree 是 Base 目标2 的 **COM 豁免** (COM 分配器配套函数,
    // 与 Shell COM 接口同进退, 不走 DWinAPI 包装).
    if (pidl != NULL) ::CoTaskMemFree(pidl);
    strRet = szDocument;

    if (strRet.Right(1) != DW_PATH_SLASHS) strRet += DW_PATH_SLASHS;
    return strRet;
}

#elif (defined(BUILD_FOR_IOS) && (BUILD_FOR_IOS == 1)) || (defined(BUILD_FOR_MAC) && (BUILD_FOR_MAC == 1))
//
// macOS / iOS — 用 C API (getenv + 路径拼接) 取代旧 OCBridge/OCPath 的
// NSHomeDirectory / NSSearchPathForDirectoriesInDomains / NSTemporaryDirectory,
// 去掉 Base→OCBridge 依赖。映射与 NSSearchPath 一致:
//   macOS: $HOME/Documents、$HOME/Library/Caches、$HOME/Movies… 即原 NS* 值;
//   iOS:   $HOME 是 app 沙盒根, $HOME/Documents、$HOME/Library/Caches、$TMPDIR
//          即沙盒对应目录。
// getenv 走 DBaseAPI::getenv_native; $HOME 缺失时 fallback getpwuid (GetCurrentUserHomeDir)。
//
DStringA DPath::GetHomeDir()
{
    const char* home = DBaseAPI::getenv_native("HOME");
    if (home != NULL && home[0] != 0) return DStringA(home);
    char buf[1024];
    DInt32 n = DBaseAPI::GetCurrentUserHomeDir(buf, (DInt32)sizeof(buf));
    if (n > 0) return DStringA(buf);
    return DStringA("/");
}

static DStringA _HomeSub(const char* sub)
{
    DStringA path = DPath::GetHomeDir();
    path += sub;
    return path;
}

DStringA DPath::GetDocDir()
{
    return _HomeSub("/Documents");
}

DStringA DPath::GetCacheDir()
{
    return _HomeSub("/Library/Caches");
}

DStringA DPath::GetTempDir()
{
    // Darwin 为每个进程设 TMPDIR (= NSTemporaryDirectory 同值); 缺失 fallback /tmp。
    const char* v = DBaseAPI::getenv_native("TMPDIR");
    if (v != NULL && v[0] != 0) return DStringA(v);
    return DStringA("/tmp");
}

DStringA DPath::GetMoivesDir()
{
    return _HomeSub("/Movies");
}

DStringA DPath::GetMusicDir()
{
    return _HomeSub("/Music");
}

DStringA DPath::GetPicDir()
{
    return _HomeSub("/Pictures");
}

DStringA DPath::GetDownloadDir()
{
    return _HomeSub("/Downloads");
}

DStringA DPath::GetDesktopDir()
{
    return _HomeSub("/Desktop");
}

DStringA DPath::GetFontDir()
{
    return DStringA("/System/Library/Fonts");
}

DStringA DPath::GetAppDataDir()
{
    // macOS: ~/Library/Application Support; iOS: <sandbox>/Library/Application Support
    if (g_appDataOverride[0]) return DStringA(g_appDataOverride);  // SetAppDataDirOverride (Backlog 1.2)
    return _HomeSub("/Library/Application Support");
}

DStringA DPath::GetLocalAppDataDir()
{
    // macOS / iOS 无 roaming 概念 —— Application Support 本来就是本机的。
    return GetAppDataDir();
}

#elif defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
//
// Linux / Android — XDG Base Directory Specification + sensible defaults.
// 旧版完全无此分支, GetHomeDir / GetTempDir / GetCacheDir / ... 在 Linux/
// Android 都是 link error. 这里补全 5 个 + 2 个 Win-only stub (Linux 无对
// 应概念返空).
//
// getenv goes through DBaseAPI::getenv_native (DAPI.h)
// getuid / pwd lookup go through DBaseAPI::GetCurrentUserHomeDir

static DStringA _PathFromEnv(const char* envName, const char* fallback)
{
    const char* v = DBaseAPI::getenv_native(envName);
    if (v != NULL && v[0] != 0) return DStringA(v);
    return DStringA(fallback);
}

DStringA DPath::GetSystemDir()
{
    return DStringA("/usr/bin");
}
DString DPath::GetSystemDirU()
{
    return GetSystemDir().UTF8ToUnicode();
}

DStringA DPath::GetWindowsDir()
{
    // Linux 无等价 — 返 /etc 作为系统配置目录代理.
    return DStringA("/etc");
}
DString DPath::GetWindowsDirU()
{
    return GetWindowsDir().UTF8ToUnicode();
}

DStringA DPath::GetHomeDir()
{
    // 优先 $HOME, fallback getpwuid; 都失败返 "/".
    const char* home = DBaseAPI::getenv_native("HOME");
    if (home != NULL && home[0] != 0) return DStringA(home);
    char buf[1024];
    DInt32 n = DBaseAPI::GetCurrentUserHomeDir(buf, (DInt32)sizeof(buf));
    if (n > 0) return DStringA(buf);
    return DStringA("/");
}

DStringA DPath::GetTempDir()
{
    return _PathFromEnv("TMPDIR", "/tmp");
}

DStringA DPath::GetCacheDir()
{
    // XDG_CACHE_HOME 或 ~/.cache.
    const char* v = DBaseAPI::getenv_native("XDG_CACHE_HOME");
    if (v != NULL && v[0] != 0) return DStringA(v);
    DStringA home = GetHomeDir();
    home += "/.cache";
    return home;
}

DStringA DPath::GetAppDataDir()
{
    // XDG_DATA_HOME 或 ~/.local/share.
    if (g_appDataOverride[0]) return DStringA(g_appDataOverride);  // SetAppDataDirOverride (Backlog 1.2)
    const char* v = DBaseAPI::getenv_native("XDG_DATA_HOME");
    if (v != NULL && v[0] != 0) return DStringA(v);
    DStringA home = GetHomeDir();
    home += "/.local/share";
    return home;
}

DStringA DPath::GetLocalAppDataDir()
{
    // XDG 里没有 roaming 的对应物, 同 GetAppDataDir。
    return GetAppDataDir();
}

DStringA DPath::GetDesktopDir()
{
    // XDG_DESKTOP_DIR 或 ~/Desktop.
    const char* v = DBaseAPI::getenv_native("XDG_DESKTOP_DIR");
    if (v != NULL && v[0] != 0) return DStringA(v);
    DStringA home = GetHomeDir();
    home += "/Desktop";
    return home;
}

DStringA DPath::GetDocDir()
{
    const char* v = DBaseAPI::getenv_native("XDG_DOCUMENTS_DIR");
    if (v != NULL && v[0] != 0) return DStringA(v);
    DStringA home = GetHomeDir();
    home += "/Documents";
    return home;
}

DStringA DPath::GetMusicDir()
{
    const char* v = DBaseAPI::getenv_native("XDG_MUSIC_DIR");
    if (v != NULL && v[0] != 0) return DStringA(v);
    DStringA home = GetHomeDir();
    home += "/Music";
    return home;
}

DStringA DPath::GetPicDir()
{
    const char* v = DBaseAPI::getenv_native("XDG_PICTURES_DIR");
    if (v != NULL && v[0] != 0) return DStringA(v);
    DStringA home = GetHomeDir();
    home += "/Pictures";
    return home;
}

DStringA DPath::GetDownloadDir()
{
    const char* v = DBaseAPI::getenv_native("XDG_DOWNLOAD_DIR");
    if (v != NULL && v[0] != 0) return DStringA(v);
    DStringA home = GetHomeDir();
    home += "/Downloads";
    return home;
}

DStringA DPath::GetMyDocumentDir()
{
    return GetDocDir();
}

DStringA DPath::GetFontDir()
{
    return DStringA("/usr/share/fonts");
}

#endif

// ============================================================================
// 跨平台路径工具 (DPath::IsAbsolute / Normalize / GetRelativePath / ...)
// ============================================================================

DBool DPath::IsAbsolute(const DStringA& path)
{
    DInt32 len = path.GetDataLength();
    if (len == 0) return false;
    DCStr s = path;

    if (s[0] == '/' || s[0] == '\\') return true;

#if defined(BUILD_FOR_WINDOWS)
    if (len >= 3 && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) && s[1] == ':' &&
        (s[2] == '\\' || s[2] == '/'))
        return true;
#endif
    return false;
}

DStringA DPath::Normalize(const DStringA& path)
{
    DInt32 n = path.GetDataLength();
    // `n <= 0` 而不是 `n == 0`: GetDataLength 返的是有符号 DInt32。负值现实中不会
    // 出现, 但不拦的话 `new DByte[n + 1]` 会要到一块小于预期的内存, 而下面
    // `work[n] = 0` 就是负下标写 —— 真 UB。
    //
    // 这不是纯防御: gcc 13.3 在 **-O3** 下算得出这个区间并报
    // `-Werror=stringop-overflow` (“writing 1 byte into a region of size 0”),
    // 第九批改完 Normalize 之后就编不过了。CI 没拓到是因为
    // linux-x64 是 Debug、arm64 的 Release 档是 **-O2**, 而 CMake 的默认
    // `CMAKE_BUILD_TYPE=Release` 是 -O3 —— 也就是说这个配置没人守。
    if (n <= 0) return DStringA();
    DCStr s = path;

    DByte stackWork[256];
    DInt32 stackOff[132];
    DInt32 stackSz[132];

    DInt32 segCap = n / 2 + 2;
    const DBool useStack = (n < (DInt32)sizeof(stackWork)) && (segCap <= (DInt32)D_DIM_OF(stackOff));
    DByte* work = stackWork;
    DInt32* segOff = stackOff;
    DInt32* segSz = stackSz;
    DByte* heapBuf = NULL;

    if (!useStack)
    {
        DUInt64 workBytes64 = (DUInt64)(DUInt32)n + 1ULL;
        DUInt64 alignWork64 = (workBytes64 + sizeof(DInt32) - 1ULL) & ~(DUInt64)(sizeof(DInt32) - 1ULL);
        DUInt64 totalBytes64 = alignWork64 + 2ULL * (DUInt64)(DUInt32)segCap * (DUInt64)sizeof(DInt32);
        if (totalBytes64 > (DUInt64)(~(DSizeT)0)) return DStringA();
        DSizeT alignWork = (DSizeT)alignWork64;
        DSizeT totalBytes = (DSizeT)totalBytes64;
        heapBuf = (DByte*)DALLOC(totalBytes);
        if (heapBuf == NULL) return DStringA();
        work = heapBuf;
        segOff = (DInt32*)(heapBuf + alignWork);
        segSz = segOff + segCap;
    }

    for (DInt32 i = 0; i < n; i++)
    {
        work[i] = (s[i] == '\\') ? (DByte)'/' : (DByte)s[i];
    }
    work[n] = 0;

    DBool isWinExt = (n >= 4 && s[0] == '\\' && s[1] == '\\' && s[2] == '?' && s[3] == '\\');
    DBool isExtDrive = false;
    DChar outSep = isWinExt ? '\\' : '/';
    DBool hadLeadingSlash = (work[0] == '/');
    DBool isUNC = false;
    DBool hasDrive = false;
    DInt32 startIdx = 0;
    DInt32 minPopDepth = 0;

    if (isWinExt)
    {
        hadLeadingSlash = true;
        if (n >= 6 && _IsAsciiAlpha((DChar)work[4]) && work[5] == ':')
        {
            isExtDrive = true;
            startIdx = (n > 6 && work[6] == '/') ? 7 : 6;
            minPopDepth = 0;
        }
        else if (n >= 8 && _AsciiLower((DChar)work[4]) == 'u' && _AsciiLower((DChar)work[5]) == 'n' &&
                 _AsciiLower((DChar)work[6]) == 'c' && work[7] == '/')
        {
            startIdx = 4;
            minPopDepth = 3;  // 锁定 "UNC\server\share"
        }
        else
        {
            startIdx = 4;
            minPopDepth = 1;  // 锁定 Volume{...} 等首段设备名
        }
    }
    else if (n >= 2 && work[0] == '/' && work[1] == '/' && !(n >= 3 && work[2] == '/'))
    {
        isUNC = true;
        startIdx = 2;
        minPopDepth = 2;  // 锁定 UNC 根 "//server/share", 严禁 ".." 弹出共享名或服务器名
    }
    else if (n >= 2 && _IsAsciiAlpha((DChar)work[0]) && work[1] == ':')
    {
        hasDrive = true;
        startIdx = 2;
        if (n > 2 && work[2] == '/')
        {
            hadLeadingSlash = true;
            startIdx = 3;
        }
        else
        {
            hadLeadingSlash = false;
        }
    }
    else if (hadLeadingSlash)
    {
        startIdx = 1;
    }

    DInt32 segCount = 0;
    DInt32 cur = startIdx;
    while (cur < n)
    {
        while (cur < n && work[cur] == '/')
            cur++;
        if (cur >= n) break;
        DInt32 segStart = cur;
        while (cur < n && work[cur] != '/')
            cur++;
        DInt32 segLen = cur - segStart;
        if (segLen > 0)
        {
            const DByte* sp = work + segStart;
            DBool isDot = (segLen == 1 && sp[0] == '.');
            DBool isDotDot = (segLen == 2 && sp[0] == '.' && sp[1] == '.');
            if (isDot)
            {
                // skip
            }
            else if (isDotDot)
            {
                DBool prevIsDotDot = (segCount > 0 && segSz[segCount - 1] == 2 && work[segOff[segCount - 1]] == '.' &&
                                      work[segOff[segCount - 1] + 1] == '.');
                if (segCount > minPopDepth && !prevIsDotDot)
                {
                    segCount--;
                }
                else if (!hadLeadingSlash)
                {
                    segOff[segCount] = segStart;
                    segSz[segCount] = segLen;
                    segCount++;
                }
            }
            else
            {
                segOff[segCount] = segStart;
                segSz[segCount] = segLen;
                segCount++;
            }
        }
    }

    DInt32 prefixLen = 0;
    if (isWinExt)
        prefixLen = isExtDrive ? 7 : 4;
    else if (hasDrive)
        prefixLen = hadLeadingSlash ? 3 : 2;
    else if (isUNC)
        prefixLen = 2;
    else if (hadLeadingSlash)
        prefixLen = 1;

    DBool needDot = (!isWinExt && !isUNC && !hadLeadingSlash && segCount == 0);
    DBool addTrailingSlash = (n > 1 && _IsSepChar(s[n - 1]) && (segCount > 0 || needDot));

    DInt32 expectedLen = prefixLen;
    for (DInt32 i = 0; i < segCount; i++)
    {
        if (i > 0) expectedLen++;
        expectedLen += segSz[i];
    }
    if (needDot) expectedLen++;
    if (addTrailingSlash) expectedLen++;

    DStringA out;
    DChar* dst = out.GetBufferSetLength(expectedLen);
    if (dst == NULL)
    {
        if (heapBuf != NULL) DFREE(heapBuf);
        return DStringA();
    }

    DInt32 pos = 0;
    if (isWinExt)
    {
        dst[pos++] = '\\';
        dst[pos++] = '\\';
        dst[pos++] = '?';
        dst[pos++] = '\\';
        if (isExtDrive)
        {
            dst[pos++] = (DChar)work[4];
            dst[pos++] = ':';
            dst[pos++] = '\\';
        }
    }
    else if (hasDrive)
    {
        dst[pos++] = (DChar)work[0];
        dst[pos++] = ':';
        if (hadLeadingSlash) dst[pos++] = '/';
    }
    else if (isUNC)
    {
        dst[pos++] = '/';
        dst[pos++] = '/';
    }
    else if (hadLeadingSlash)
    {
        dst[pos++] = '/';
    }
    for (DInt32 i = 0; i < segCount; i++)
    {
        if (i > 0) dst[pos++] = outSep;
        DStdLib::memcpy(dst + pos, work + segOff[i], (DSizeT)segSz[i]);
        pos += segSz[i];
    }
    if (needDot) dst[pos++] = '.';
    if (addTrailingSlash) dst[pos++] = outSep;
    dst[pos] = '\0';

    if (heapBuf != NULL) DFREE(heapBuf);
    return out;
}

namespace
{
static DBool _AreSegmentsPortableSafe(DCStr s, DInt32 len, DBool allowDotDot)
{
    DInt32 cur = 0;
    while (cur < len)
    {
        while (cur < len && _IsSepChar(s[cur]))
            cur++;
        if (cur >= len) break;
        DInt32 segStart = cur;
        while (cur < len && !_IsSepChar(s[cur]))
            cur++;
        DInt32 segLen = cur - segStart;
        DCStr seg = s + segStart;
        if (segLen == 1 && seg[0] == '.') continue;
        if (segLen == 2 && seg[0] == '.' && seg[1] == '.')
        {
            if (allowDotDot) continue;
            return false;
        }
        DChar tail = seg[segLen - 1];
        if (tail == '.' || tail == ' ') return false;
        if (DPath::IsWindowsReservedName(seg, segLen)) return false;
    }
    return true;
}

static DInt32 _TruncateUtf8Boundary(const DChar* buf, DInt32 len, DInt32 maxLen)
{
    if (len <= maxLen) return len;
    DInt32 w = maxLen;
    DInt32 trail = 0;
    while (w > 0 && (((DByte)buf[w - 1]) & 0xC0u) == 0x80u)
    {
        w--;
        trail++;
    }
    if (w > 0)
    {
        DByte lead = (DByte)buf[w - 1];
        DInt32 expected = 0;
        if ((lead & 0x80u) == 0)
            expected = 1;
        else if ((lead & 0xE0u) == 0xC0u)
            expected = 2;
        else if ((lead & 0xF0u) == 0xE0u)
            expected = 3;
        else if ((lead & 0xF8u) == 0xF0u)
            expected = 4;
        if (expected == 0 || (1 + trail) < expected)
        {
            w--;
        }
        else
        {
            w += (expected - 1);
        }
    }
    return w;
}
}  // namespace

DBool DPath::IsWindowsReservedName(DCStr name, DInt32 len)
{
    if (name == NULL) return false;
    DInt32 n = (len < 0) ? (DInt32)DStdLib::strlen(name) : len;
    if (n <= 0) return false;

    DInt32 stemLen = n;
    for (DInt32 i = 0; i < n; ++i)
    {
        if (name[i] == '.')
        {
            stemLen = i;
            break;
        }
    }
    while (stemLen > 0 && (name[stemLen - 1] == ' ' || name[stemLen - 1] == '.'))
        stemLen--;

    if (stemLen == 3)
    {
        DChar c0 = _AsciiLower(name[0]);
        DChar c1 = _AsciiLower(name[1]);
        DChar c2 = _AsciiLower(name[2]);
        if (c0 == 'c' && c1 == 'o' && c2 == 'n') return true;
        if (c0 == 'p' && c1 == 'r' && c2 == 'n') return true;
        if (c0 == 'a' && c1 == 'u' && c2 == 'x') return true;
        if (c0 == 'n' && c1 == 'u' && c2 == 'l') return true;
    }
    else if (stemLen == 4)
    {
        DChar c0 = _AsciiLower(name[0]);
        DChar c1 = _AsciiLower(name[1]);
        DChar c2 = _AsciiLower(name[2]);
        DChar c3 = name[3];
        if (c3 >= '1' && c3 <= '9')
        {
            if (c0 == 'c' && c1 == 'o' && c2 == 'm') return true;
            if (c0 == 'l' && c1 == 'p' && c2 == 't') return true;
        }
    }
    else if (stemLen == 6)
    {
        DChar lo[6];
        for (DInt32 i = 0; i < 6; ++i)
            lo[i] = _AsciiLower(name[i]);
        if (DStdLib::memcmp(lo, "conin$", 6) == 0 || DStdLib::memcmp(lo, "clock$", 6) == 0) return true;
    }
    else if (stemLen == 7)
    {
        DChar lo[7];
        for (DInt32 i = 0; i < 7; ++i)
            lo[i] = _AsciiLower(name[i]);
        if (DStdLib::memcmp(lo, "conout$", 7) == 0) return true;
    }
    return false;
}

DBool DPath::IsUnsafeLocalPath(DCStr path, DBool rejectDotDot)
{
    if (path == NULL || path[0] == '\0') return true;
    const DSizeT len = DStdLib::strlen(path);
    if (len == 0 || len > 4096U) return true;

    // 拒绝 UNC / 网络共享 (\\, //, \/, /\)
    if (len >= 2U && _IsSepChar(path[0]) && _IsSepChar(path[1])) return true;

    const DBool hasWinDrive = (len >= 3U && _IsAsciiAlpha(path[0]) && path[1] == ':' && _IsSepChar(path[2]));
    for (DSizeT i = 0; i < len; ++i)
    {
        const DUInt8 uc = (DUInt8)path[i];
        if (uc < 0x20U || uc == 0x7FU) return true;
        // 拒绝 URI scheme (://)
        if (uc == ':' && i + 2U < len && path[i + 1U] == '/' && path[i + 2U] == '/') return true;
        // 仅允许盘符位置 (index 1) 出现冒号, 拒绝 NTFS ADS 与盘符相对路径
        if (uc == ':' && !(i == 1U && hasWinDrive)) return true;
        if (uc == '*' || uc == '?' || uc == '"' || uc == '<' || uc == '>' || uc == '|') return true;
    }

    DSizeT cur = hasWinDrive ? 3U : 0U;
    while (cur < len)
    {
        while (cur < len && _IsSepChar(path[cur]))
            cur++;
        if (cur >= len) break;
        const DSizeT segStart = cur;
        while (cur < len && !_IsSepChar(path[cur]))
            cur++;
        const DInt32 segLen = (DInt32)(cur - segStart);
        DCStr seg = path + segStart;
        if (rejectDotDot && segLen == 2 && seg[0] == '.' && seg[1] == '.') return true;
        if (IsWindowsReservedName(seg, segLen)) return true;
    }
    return false;
}

DStringA DPath::SanitizeFileName(DCStr rawName, DCStr fallbackName, DInt32 maxLen)
{
    DStringA fallback = (fallbackName != NULL) ? DStringA(fallbackName) : DStringA("file");
    if (rawName == NULL || rawName[0] == '\0') return fallback;

    DInt32 limit = maxLen;
    if (limit < 1) limit = 1;
    if (limit > 1024) limit = 1024;

    DSizeT rawLen64 = DStdLib::strlen(rawName);
    if (rawLen64 == 0) return fallback;
    DInt32 len = (rawLen64 > 65536U) ? 65536 : (DInt32)rawLen64;
    DCStr s = rawName;

    // 剥除首尾空白与尾随路径分隔符
    while (len > 0 && ((DByte)s[0] <= 0x20u))
    {
        s++;
        len--;
    }
    while (len > 0 && ((DByte)s[len - 1] <= 0x20u || _IsSepChar(s[len - 1])))
        len--;
    if (len <= 0) return fallback;

    // 仅取最后一个路径分隔符后的文件名分量
    DInt32 lastSep = -1;
    for (DInt32 i = 0; i < len; ++i)
    {
        if (_IsSepChar(s[i])) lastSep = i;
    }
    if (lastSep >= 0)
    {
        s += (lastSep + 1);
        len -= (lastSep + 1);
    }
    if (len <= 0) return fallback;

    // 单次 O(N) 清洗 (限幅 1024 + 少量缓冲余量)
    DChar buf[1028];
    DInt32 cap = (limit < 1024) ? (limit + 4) : 1024;
    DInt32 w = 0;
    for (DInt32 i = 0; i < len && w < cap; ++i)
    {
        DByte ch = (DByte)s[i];
        if (ch < 0x20u || ch == 0x7Fu || ch == '<' || ch == '>' || ch == ':' || ch == '"' || ch == '/' || ch == '\\' ||
            ch == '|' || ch == '?' || ch == '*')
        {
            buf[w++] = '_';
        }
        else
        {
            buf[w++] = (DChar)ch;
        }
    }

    // UTF-8 边界安全截断
    w = _TruncateUtf8Boundary(buf, w, limit);

    // O(N) 剥除前导空格/'.' 与尾随空格/'.' (防隐藏文件、"."、".." 与 Windows 尾点静默截断)
    DInt32 start = 0;
    while (start < w && (buf[start] == ' ' || buf[start] == '.'))
        start++;
    while (w > start && (buf[w - 1] == ' ' || buf[w - 1] == '.'))
        w--;

    DInt32 outLen = w - start;
    if (outLen <= 0) return fallback;

    DCStr outPtr = buf + start;
    if (IsWindowsReservedName(outPtr, outLen))
    {
        if (limit == 1) return DStringA("_");
        DInt32 keepLen = _TruncateUtf8Boundary(outPtr, outLen, limit - 1);
        while (keepLen > 0 && (outPtr[keepLen - 1] == ' ' || outPtr[keepLen - 1] == '.'))
            keepLen--;
        if (keepLen <= 0) return fallback;
        DStringA prefixed("_");
        prefixed.Append(outPtr, keepLen);
        return prefixed;
    }
    return DStringA(outPtr, outLen);
}

DBool DPath::IsSafeRelativePath(const DStringA& path)
{
    DInt32 len = path.GetDataLength();
    if (len <= 0) return false;
    DCStr s = path;

    for (DInt32 i = 0; i < len; ++i)
    {
        DByte uc = (DByte)s[i];
        if (uc < 0x20u) return false;
        if (uc == ':' || uc == '<' || uc == '>' || uc == '"' || uc == '|' || uc == '?' || uc == '*') return false;
    }

    if (s[0] == '/' || s[0] == '\\') return false;
    if (len >= 2 && _IsAsciiAlpha(s[0]) && s[1] == ':') return false;

    if (!_AreSegmentsPortableSafe(s, len, true)) return false;

    DStringA norm = DPath::Normalize(path);
    DInt32 nlen = norm.GetDataLength();
    if (nlen <= 0) return false;
    DCStr ns = norm;

    if (ns[0] == '/' || ns[0] == '\\') return false;
    if (nlen == 2 && ns[0] == '.' && ns[1] == '.') return false;
    if (nlen >= 3 && ns[0] == '.' && ns[1] == '.' && _IsSepChar(ns[2])) return false;
    if (nlen >= 2 && _IsAsciiAlpha(ns[0]) && ns[1] == ':') return false;

    return _AreSegmentsPortableSafe(ns, nlen, false);
}

DStringA DPath::Join(const DStringA& base, const DStringA& sub)
{
    if (sub.GetDataLength() == 0) return base;
    if (IsAbsolute(sub)) return sub;
    if (base.GetDataLength() == 0) return sub;

    DStringA out = base;
    DInt32 baseLen = out.GetDataLength();
    DChar last = out[baseLen - 1];
    if (last != '/' && last != '\\')
    {
        out += '/';
    }
    out += sub;
    return out;
}

DStringA DPath::GetExtension(const DStringA& path)
{
    DInt32 n = path.GetDataLength();
    if (n <= 0) return DStringA("");
    DCStr s = path;
    DInt32 dotIdx = -1;
    for (DInt32 i = n - 1; i >= 0; i--)
    {
        if (s[i] == '/' || s[i] == '\\') break;
        if (s[i] == '.')
        {
            dotIdx = i;
            break;
        }
    }
    if (dotIdx < 0) return DStringA("");
    DInt32 nameStart = dotIdx;
    while (nameStart > 0 && s[nameStart - 1] != '/' && s[nameStart - 1] != '\\')
        nameStart--;
    if (dotIdx == nameStart) return DStringA("");
    return DStringA(s + dotIdx, n - dotIdx);
}

DStringA DPath::GetFileName(const DStringA& path)
{
    DInt32 n = path.GetDataLength();
    if (n <= 0) return DStringA("");
    DCStr s = path;
    DInt32 sep = -1;
    for (DInt32 i = n - 1; i >= 0; i--)
    {
        if (s[i] == '/' || s[i] == '\\')
        {
            sep = i;
            break;
        }
    }
    return DStringA(s + sep + 1, n - (sep + 1));
}

DStringA DPath::GetStem(const DStringA& path)
{
    DStringA fn = GetFileName(path);
    DStringA ext = GetExtension(fn);
    if (ext.GetDataLength() == 0) return fn;
    return fn.Left(fn.GetDataLength() - ext.GetDataLength());
}

namespace
{
enum DPathRootKind
{
    DROOT_REL = 0,
    DROOT_POSIX_ABS = 1,
    DROOT_DRIVE_ABS = 2,
    DROOT_DRIVE_REL = 3,
    DROOT_UNC = 4,
    DROOT_WIN_EXT = 5,
    DROOT_INVALID = 6
};

struct DPathRootInfo
{
    DPathRootKind kind;
    DChar driveLower;
    DInt32 prefixEnd;
    DInt32 uncEnd;
};

static DBool _AsciiSliceEqIgnoreCase(DCStr a, DInt32 aLen, DCStr b, DInt32 bLen)
{
    if (aLen != bLen) return false;
    for (DInt32 i = 0; i < aLen; ++i)
    {
        if (_AsciiLower(a[i]) != _AsciiLower(b[i])) return false;
    }
    return true;
}

static DPathRootInfo _ParseNormalizedRoot(const DStringA& p)
{
    DPathRootInfo info = { DROOT_REL, 0, 0, 0 };
    DInt32 n = p.GetDataLength();
    if (n <= 0) return info;
    DCStr s = p;

    if (n >= 4 && s[0] == '\\' && s[1] == '\\' && s[2] == '?' && s[3] == '\\')
    {
        info.kind = DROOT_WIN_EXT;
        if (n >= 7 && _IsAsciiAlpha(s[4]) && s[5] == ':' && _IsSepChar(s[6]))
        {
            info.driveLower = _AsciiLower(s[4]);
            info.prefixEnd = 7;
            info.uncEnd = 7;
        }
        else
        {
            info.kind = DROOT_INVALID;
        }
        return info;
    }

    if (n >= 2 && s[0] == '/' && s[1] == '/')
    {
        DInt32 i = 2;
        while (i < n && s[i] != '/')
            i++;
        if (i == 2 || i >= n)
        {
            info.kind = DROOT_INVALID;
            return info;
        }
        i++;
        DInt32 shareStart = i;
        while (i < n && s[i] != '/')
            i++;
        if (i == shareStart)
        {
            info.kind = DROOT_INVALID;
            return info;
        }
        info.kind = DROOT_UNC;
        info.uncEnd = i;
        info.prefixEnd = (i < n && s[i] == '/') ? (i + 1) : i;
        return info;
    }

    if (n >= 2 && _IsAsciiAlpha(s[0]) && s[1] == ':')
    {
        if (n >= 3 && s[2] == '/')
        {
            info.kind = DROOT_DRIVE_ABS;
            info.driveLower = _AsciiLower(s[0]);
            info.prefixEnd = 3;
        }
        else
        {
            info.kind = DROOT_DRIVE_REL;
        }
        return info;
    }

    if (s[0] == '/')
    {
        info.kind = DROOT_POSIX_ABS;
        info.prefixEnd = 1;
        return info;
    }

    info.kind = DROOT_REL;
    info.prefixEnd = 0;
    return info;
}

static DBool _SameRoot(const DStringA& b, const DPathRootInfo& rb, const DStringA& t, const DPathRootInfo& rt)
{
    if (rb.kind != rt.kind) return false;
    if (rb.kind == DROOT_DRIVE_REL || rb.kind == DROOT_INVALID) return false;
    if (rb.kind == DROOT_DRIVE_ABS || rb.kind == DROOT_WIN_EXT)
    {
        return rb.driveLower == rt.driveLower;
    }
    if (rb.kind == DROOT_UNC)
    {
        return _AsciiSliceEqIgnoreCase((DCStr)b + 2, rb.uncEnd - 2, (DCStr)t + 2, rt.uncEnd - 2);
    }
    return true;
}

static DInt32 _SplitSpans(DCStr s, DInt32 n, DInt32 startIdx, DInt32* outOff, DInt32* outLen, DInt32 cap)
{
    if (n == 1 && s[0] == '.') return 0;
    DInt32 cnt = 0;
    DInt32 cur = startIdx;
    while (cur < n && cnt < cap)
    {
        while (cur < n && _IsSepChar(s[cur]))
            cur++;
        if (cur >= n) break;
        DInt32 segStart = cur;
        while (cur < n && !_IsSepChar(s[cur]))
            cur++;
        DInt32 segLen = cur - segStart;
        if (segLen > 0 && !(segLen == 1 && s[segStart] == '.'))
        {
            outOff[cnt] = segStart;
            outLen[cnt] = segLen;
            cnt++;
        }
    }
    return cnt;
}
}  // namespace

DStringA DPath::GetRelativePath(const DStringA& base, const DStringA& target)
{
    DStringA b = Normalize(base);
    DStringA t = Normalize(target);
    if (b.IsEmpty() || t.IsEmpty()) return target;

    DPathRootInfo rb = _ParseNormalizedRoot(b);
    DPathRootInfo rt = _ParseNormalizedRoot(t);
    if (!_SameRoot(b, rb, t, rt))
    {
        return target;
    }

    DInt32 bcap = b.GetDataLength() / 2 + 2;
    DInt32 tcap = t.GetDataLength() / 2 + 2;
    DInt32 stackBOff[128], stackBLen[128], stackTOff[128], stackTLen[128];
    const DBool useStack = (bcap <= 128 && tcap <= 128);
    DInt32* bOff = stackBOff;
    DInt32* bLen = stackBLen;
    DInt32* tOff = stackTOff;
    DInt32* tLen = stackTLen;
    DInt32* heapSpans = NULL;

    if (!useStack)
    {
        DUInt64 totalSpans64 = 2ULL * ((DUInt64)(DUInt32)bcap + (DUInt64)(DUInt32)tcap) * (DUInt64)sizeof(DInt32);
        if (totalSpans64 > (DUInt64)(~(DSizeT)0)) return target;
        heapSpans = (DInt32*)DALLOC((DSizeT)totalSpans64);
        if (heapSpans == NULL) return target;
        bOff = heapSpans;
        bLen = bOff + bcap;
        tOff = bLen + bcap;
        tLen = tOff + tcap;
    }

    DCStr bs = b;
    DCStr ts = t;
    DInt32 bn = _SplitSpans(bs, b.GetDataLength(), rb.prefixEnd, bOff, bLen, bcap);
    DInt32 tn = _SplitSpans(ts, t.GetDataLength(), rt.prefixEnd, tOff, tLen, tcap);

    DInt32 common = 0;
    while (common < bn && common < tn && bLen[common] == tLen[common] &&
           DStdLib::memcmp(bs + bOff[common], ts + tOff[common], (DSizeT)bLen[common]) == 0)
    {
        common++;
    }

    for (DInt32 i = common; i < bn; i++)
    {
        if (bLen[i] == 2 && bs[bOff[i]] == '.' && bs[bOff[i] + 1] == '.')
        {
            if (heapSpans != NULL) DFREE(heapSpans);
            return target;
        }
    }

    DStringA out;
    for (DInt32 i = common; i < bn; i++)
    {
        if (out.GetDataLength() > 0) out += '/';
        out += "..";
    }
    for (DInt32 i = common; i < tn; i++)
    {
        if (out.GetDataLength() > 0) out += '/';
        out.Append(ts + tOff[i], tLen[i]);
    }
    if (out.GetDataLength() == 0) out = ".";

    if (heapSpans != NULL) DFREE(heapSpans);
    return out;
}
