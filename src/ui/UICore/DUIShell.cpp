//
//  DUIShell.cpp — 跨平台桌面外壳能力实现 (纯逻辑 + Win/Linux 后端; macOS 在 OCBridge/DUIShellMac.mm)
//

#include "DUIShell.h"
#include "DUIWindow.h"
#include "Base/DAPI.h"
#include "Base/DNew.h"
#include "Base/DPath.h"
#include "Base/DStdLib.h"
#include "Component/DFileMgr.h"


namespace
{
static inline DChar _ShellLower(DChar c)
{
    return (c >= 'A' && c <= 'Z') ? (DChar)(c - 'A' + 'a') : c;
}

static DBool _StartsWithNoCase(DCStr s, DCStr pfx)
{
    if (!s || !pfx) return false;
    while (*pfx)
    {
        if (*s == '\0') return false;
        if (_ShellLower(*s) != _ShellLower(*pfx)) return false;
        ++s;
        ++pfx;
    }
    return true;
}
}  // namespace


DBool DUIShell::IsAllowedExternalUrl(DCStr url)
{
    if (url == NULL || url[0] == '\0') return false;
    const DSizeT len = DStdLib::strlen(url);
    if (len == 0 || len > 4096U) return false;

    DSizeT bodyStart = 0;
    if (_StartsWithNoCase(url, "https://"))
    {
        bodyStart = 8U;
    }
    else if (_StartsWithNoCase(url, "http://"))
    {
        bodyStart = 7U;
    }
    else if (_StartsWithNoCase(url, "mailto:"))
    {
        bodyStart = 7U;
    }
    else
    {
        return false;
    }

    if (bodyStart >= len) return false;

    for (DSizeT i = 0; i < len; ++i)
    {
        const DByte ch = (DByte)url[i];
        // 拒绝控制字符 (含 \r \n \t) 及空白字符
        if (ch <= 0x20U || ch == 0x7FU) return false;
    }

    // host / mailto 目标首字符不能是斜杠或问号/井号
    const DChar firstBody = url[bodyStart];
    if (firstBody == '/' || firstBody == '\\' || firstBody == '?' || firstBody == '#') return false;
    return true;
}


DStringA DUISingleInstance::SanitizeAppKey(DCStr appKey)
{
    if (appKey == NULL || appKey[0] == '\0') return DStringA();
    DChar buf[68];
    DInt32 w = 0;
    for (DInt32 i = 0; appKey[i] != '\0' && w < 64; ++i)
    {
        DChar c = appKey[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' ||
            c == '.')
        {
            buf[w++] = c;
        }
    }
    buf[w] = '\0';
    return (w > 0) ? DStringA(buf, w) : DStringA();
}


#if defined(BUILD_FOR_WINDOWS)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <objbase.h>
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")

namespace
{
static const ULONG_PTR kSingleInstCopyDataMagic = 0x42575349U;  // 'BWSI'
static const WCHAR* kSingleInstCtxProp = L"BTCWit_DUISingleInst_Ctx_V1";

static DBool _ShellU8ToW(DCStr u8, WCHAR* out, DInt32 cap)
{
    if (!out || cap < 2) return false;
    DStdLib::memset(out, 0, (DSizeT)cap * sizeof(WCHAR));
    if (!u8 || u8[0] == '\0') return false;
    int n = ::MultiByteToWideChar(CP_UTF8, 0, u8, -1, out, cap);
    if (n <= 0 || n > cap)
    {
        out[0] = 0;
        return false;
    }
    out[cap - 1] = 0;
    return true;
}

static DVoid _BuildPropNameW(const DStringA& cleanKey, WCHAR* out, DInt32 cap)
{
    DStringA prop("BTCWit_SI_Wnd_");
    prop += cleanKey;
    _ShellU8ToW(prop.GetStr(), out, cap);
}

struct _FindWndCtx
{
    const WCHAR* propName;
    HWND found;
};

static BOOL CALLBACK _FindPrimaryWndProc(HWND hw, LPARAM lp)
{
    _FindWndCtx* ctx = (_FindWndCtx*)lp;
    if (ctx && ctx->propName && ::GetPropW(hw, ctx->propName) != NULL)
    {
        ctx->found = hw;
        return FALSE;
    }
    return TRUE;
}
}  // namespace


DBool DUIShell::OpenUrl(DCStr url)
{
    if (!IsAllowedExternalUrl(url)) return false;
    WCHAR w[4096];
    if (!_ShellU8ToW(url, w, (DInt32)(sizeof(w) / sizeof(WCHAR)))) return false;
    HINSTANCE h = ::ShellExecuteW(NULL, L"open", w, NULL, NULL, SW_SHOWNORMAL);
    return ((DIntPtr)h > 32);
}

DBool DUIShell::RevealInFolder(DCStr localPath)
{
    if (DPath::IsUnsafeLocalPath(localPath)) return false;
    for (DCStr p = localPath; *p; ++p)
    {
        unsigned char uc = (unsigned char)*p;
        if (uc < 0x20u || uc == 0x7Fu || *p == '"') return false;
    }
    WCHAR w[4096];
    if (!_ShellU8ToW(localPath, w, (DInt32)(sizeof(w) / sizeof(WCHAR)))) return false;
    for (WCHAR* p = w; *p; ++p)
    {
        if (*p < 0x20 || *p == 0x7F || *p == L'"') return false;
        if (*p == L'/') *p = L'\\';
    }

    // 优先使用 SHOpenFolderAndSelectItems: 不受路径空格/逗号/引号命令行解析影响
    HRESULT hrInit = ::CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    DBool needUninit = (hrInit == S_OK || hrInit == S_FALSE);
    DBool ok = false;
    if (SUCCEEDED(hrInit))
    {
        PIDLIST_ABSOLUTE pidl = ::ILCreateFromPathW(w);
        if (pidl != NULL)
        {
            ok = SUCCEEDED(::SHOpenFolderAndSelectItems(pidl, 0, NULL, 0));
            ::ILFree(pidl);
        }
        if (needUninit) ::CoUninitialize();
    }
    if (ok) return true;

    // 兜底: explorer /select,"<path>"
    WCHAR args[4200];
    DStdLib::memset(args, 0, sizeof(args));
    lstrcpynW(args, L"/select,\"", 16);
    if (lstrlenW(w) < 4080)
    {
        lstrcatW(args, w);
        lstrcatW(args, L"\"");
        HINSTANCE h = ::ShellExecuteW(NULL, L"open", L"explorer.exe", args, NULL, SW_SHOWNORMAL);
        return ((DIntPtr)h > 32);
    }
    return false;
}

DBool DUIShell::OpenLocalPath(DCStr localPath)
{
    if (DPath::IsUnsafeLocalPath(localPath)) return false;
    WCHAR w[4096];
    if (!_ShellU8ToW(localPath, w, (DInt32)(sizeof(w) / sizeof(WCHAR)))) return false;
    for (WCHAR* p = w; *p; ++p)
    {
        if (*p == L'/') *p = L'\\';
    }
    HINSTANCE h = ::ShellExecuteW(NULL, L"open", w, NULL, NULL, SW_SHOWNORMAL);
    return ((DIntPtr)h > 32);
}

DBool DUIShell::SetKeepAwake(DBool keepDisplayOn)
{
    EXECUTION_STATE flags = keepDisplayOn ? (ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED) : ES_CONTINUOUS;
    return ::SetThreadExecutionState(flags) != 0;
}

DBool DUIShell::SetTaskbarProgress(DUIWindow* win, DUITaskbarState state, DUInt64 completed, DUInt64 total)
{
    if (!win) return false;
    HWND hw = (HWND)win->NativeHandle();
    if (!hw || !::IsWindow(hw)) return false;

    TBPFLAG flag = TBPF_NOPROGRESS;
    switch (state)
    {
        case DUI_TASKBAR_NONE:
            flag = TBPF_NOPROGRESS;
            break;
        case DUI_TASKBAR_INDETERMINATE:
            flag = TBPF_INDETERMINATE;
            break;
        case DUI_TASKBAR_NORMAL:
            flag = TBPF_NORMAL;
            break;
        case DUI_TASKBAR_ERROR:
            flag = TBPF_ERROR;
            break;
        case DUI_TASKBAR_PAUSED:
            flag = TBPF_PAUSED;
            break;
        default:
            return false;
    }

    HRESULT hrInit = ::CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    DBool needUninit = (hrInit == S_OK || hrInit == S_FALSE);
    DBool ok = false;
    if (SUCCEEDED(hrInit) || hrInit == RPC_E_CHANGED_MODE)
    {
        ITaskbarList3* tb = NULL;
        if (SUCCEEDED(::CoCreateInstance(CLSID_TaskbarList, NULL, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&tb))) && tb)
        {
            if (SUCCEEDED(tb->HrInit()))
            {
                HRESULT hr = tb->SetProgressState(hw, flag);
                if (SUCCEEDED(hr))
                {
                    if (state == DUI_TASKBAR_NORMAL || state == DUI_TASKBAR_ERROR || state == DUI_TASKBAR_PAUSED)
                    {
                        ULONGLONG tot = (ULONGLONG)total;
                        ULONGLONG cur = (ULONGLONG)completed;
                        if (tot == 0ULL) tot = 1ULL;
                        if (cur > tot) cur = tot;
                        hr = tb->SetProgressValue(hw, cur, tot);
                    }
                    ok = SUCCEEDED(hr);
                }
            }
            tb->Release();
        }
        if (needUninit) ::CoUninitialize();
    }
    return ok;
}

struct _DUISingleInstImpl
{
    HANDLE hMutex;
    HWND attachedHwnd;
    WNDPROC origWndProc;
    WCHAR propName[128];
    DUISingleInstance::ArgFn onArg;
    DVoid* ud;
    DBool primary;

    _DUISingleInstImpl() : hMutex(NULL), attachedHwnd(NULL), origWndProc(NULL), onArg(NULL), ud(NULL), primary(false)
    {
        propName[0] = 0;
    }
};

static LRESULT CALLBACK _SingleInstSubWndProc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    _DUISingleInstImpl* impl = (_DUISingleInstImpl*)::GetPropW(hw, kSingleInstCtxProp);
    WNDPROC orig = impl ? impl->origWndProc : NULL;

    if (msg == WM_COPYDATA && lp != 0 && impl != NULL)
    {
        const COPYDATASTRUCT* cds = (const COPYDATASTRUCT*)lp;
        if (cds && cds->dwData == kSingleInstCopyDataMagic)
        {
            if (cds->lpData && cds->cbData > 0 && cds->cbData <= 65536U)
            {
                const DChar* raw = (const DChar*)cds->lpData;
                DInt32 len = (DInt32)cds->cbData;
                if (len > 0 && raw[len - 1] == '\0') len--;
                DBool unsafeArg = false;
                for (DInt32 i = 0; i < len; ++i)
                {
                    unsigned char uc = (unsigned char)raw[i];
                    if (uc < 0x20u || uc == 0x7Fu)
                    {
                        unsafeArg = true;
                        break;
                    }
                }
                if (!unsafeArg && len > 0 && impl->onArg)
                {
                    DStringA arg(raw, len);
                    DCStr trimmed = arg.GetStr();
                    while (*trimmed == ' ')
                        ++trimmed;
                    DBool isUncOrUri = (trimmed[0] == '\\' && trimmed[1] == '\\') ||
                                       (trimmed[0] == '/' && trimmed[1] == '/') ||
                                       (DStdLib::strstr(trimmed, "://") != NULL);
                    if (!isUncOrUri)
                    {
                        impl->onArg(arg.GetStr(), impl->ud);
                    }
                }
            }
            if (!::IsWindowVisible(hw)) ::ShowWindow(hw, SW_SHOW);
            if (::IsIconic(hw)) ::ShowWindow(hw, SW_RESTORE);
            ::SetForegroundWindow(hw);
            return TRUE;
        }
    }
    else if (msg == WM_DESTROY && impl != NULL)
    {
        if (impl->propName[0]) ::RemovePropW(hw, impl->propName);
        ::RemovePropW(hw, kSingleInstCtxProp);
        if (orig) ::SetWindowLongPtrW(hw, GWLP_WNDPROC, (LONG_PTR)orig);
        impl->attachedHwnd = NULL;
        impl->origWndProc = NULL;
    }

    if (orig) return ::CallWindowProcW(orig, hw, msg, wp, lp);
    return ::DefWindowProcW(hw, msg, wp, lp);
}

DUISingleInstance::DUISingleInstance() : m_impl(NULL) {}

DUISingleInstance::~DUISingleInstance()
{
    Release();
}

DBool DUISingleInstance::Acquire(DCStr appKey, DCStr argToForward)
{
    Release();
    DStringA cleanKey = SanitizeAppKey(appKey);
    if (cleanKey.IsEmpty()) return true;

    _DUISingleInstImpl* impl = ::new (DNewNothrow) _DUISingleInstImpl();
    if (!impl) return true;

    DStringA mutexName("Local\\BTCWit_SI_Mutex_");
    mutexName += cleanKey;
    WCHAR wMutex[160];
    if (!_ShellU8ToW(mutexName.GetStr(), wMutex, (DInt32)(sizeof(wMutex) / sizeof(WCHAR))))
    {
        delete impl;
        return true;
    }
    _BuildPropNameW(cleanKey, impl->propName, (DInt32)(sizeof(impl->propName) / sizeof(WCHAR)));

    HANDLE hm = ::CreateMutexW(NULL, FALSE, wMutex);
    if (hm == NULL)
    {
        delete impl;
        return true;
    }
    DWORD lastErr = ::GetLastError();
    if (lastErr == ERROR_ALREADY_EXISTS)
    {
        // 查找已运行的首实例主窗口并转发参数 + 置前
        _FindWndCtx fctx = { impl->propName, NULL };
        ::EnumWindows(_FindPrimaryWndProc, (LPARAM)&fctx);
        if (fctx.found != NULL)
        {
            COPYDATASTRUCT cds;
            cds.dwData = kSingleInstCopyDataMagic;
            if (argToForward && argToForward[0] != '\0')
            {
                DSizeT n = DStdLib::strlen(argToForward);
                if (n <= 65535U)
                {
                    cds.cbData = (DWORD)(n + 1U);
                    cds.lpData = (PVOID)argToForward;
                }
                else
                {
                    cds.cbData = 0;
                    cds.lpData = NULL;
                }
            }
            else
            {
                cds.cbData = 0;
                cds.lpData = NULL;
            }
            DWORD_PTR res = 0;
            ::SendMessageTimeoutW(fctx.found, WM_COPYDATA, 0, (LPARAM)&cds, SMTO_ABORTIFHUNG, 3000, &res);
        }
        ::CloseHandle(hm);
        delete impl;
        return false;
    }

    impl->hMutex = hm;
    impl->primary = true;
    m_impl = impl;
    return true;
}

DBool DUISingleInstance::AttachWindow(DUIWindow* win, ArgFn onArg, DVoid* ud)
{
    _DUISingleInstImpl* impl = (_DUISingleInstImpl*)m_impl;
    if (!impl || !impl->primary || !win) return false;
    HWND hw = (HWND)win->NativeHandle();
    if (!hw || !::IsWindow(hw)) return false;

    if (impl->attachedHwnd != NULL)
    {
        if (::IsWindow(impl->attachedHwnd))
        {
            if (impl->propName[0]) ::RemovePropW(impl->attachedHwnd, impl->propName);
            ::RemovePropW(impl->attachedHwnd, kSingleInstCtxProp);
            if (impl->origWndProc) ::SetWindowLongPtrW(impl->attachedHwnd, GWLP_WNDPROC, (LONG_PTR)impl->origWndProc);
        }
        impl->attachedHwnd = NULL;
        impl->origWndProc = NULL;
    }

    impl->onArg = onArg;
    impl->ud = ud;
    impl->attachedHwnd = hw;
    if (impl->propName[0]) ::SetPropW(hw, impl->propName, (HANDLE)1);
    ::SetPropW(hw, kSingleInstCtxProp, (HANDLE)impl);
    impl->origWndProc = (WNDPROC)::SetWindowLongPtrW(hw, GWLP_WNDPROC, (LONG_PTR)_SingleInstSubWndProc);
    return true;
}

DVoid DUISingleInstance::Release()
{
    _DUISingleInstImpl* impl = (_DUISingleInstImpl*)m_impl;
    if (!impl) return;
    if (impl->attachedHwnd != NULL && ::IsWindow(impl->attachedHwnd))
    {
        if (impl->propName[0]) ::RemovePropW(impl->attachedHwnd, impl->propName);
        ::RemovePropW(impl->attachedHwnd, kSingleInstCtxProp);
        if (impl->origWndProc) ::SetWindowLongPtrW(impl->attachedHwnd, GWLP_WNDPROC, (LONG_PTR)impl->origWndProc);
    }
    if (impl->hMutex != NULL) ::CloseHandle(impl->hMutex);
    delete impl;
    m_impl = NULL;
}

DBool DUISingleInstance::IsPrimary() const
{
    const _DUISingleInstImpl* impl = (const _DUISingleInstImpl*)m_impl;
    return (impl != NULL && impl->primary);
}

#elif defined(BUILD_FOR_MAC)

// macOS 的 OpenUrl / RevealInFolder / OpenLocalPath / SetKeepAwake 在 OCBridge/DUIShellMac.mm 实现。
// macOS 应用层由 LaunchServices / NSApplication 天然单实例管理，此处提供幂等轻量实现。
struct _DUISingleInstImpl
{
    DBool primary;
    _DUISingleInstImpl() : primary(true) {}
};

DUISingleInstance::DUISingleInstance() : m_impl(NULL) {}
DUISingleInstance::~DUISingleInstance()
{
    Release();
}

DBool DUISingleInstance::Acquire(DCStr appKey, DCStr)
{
    Release();
    if (SanitizeAppKey(appKey).IsEmpty()) return true;
    m_impl = ::new (DNewNothrow) _DUISingleInstImpl();
    return true;
}

DBool DUISingleInstance::AttachWindow(DUIWindow*, ArgFn, DVoid*)
{
    return (m_impl != NULL);
}

DVoid DUISingleInstance::Release()
{
    delete (_DUISingleInstImpl*)m_impl;
    m_impl = NULL;
}

DBool DUISingleInstance::IsPrimary() const
{
    const _DUISingleInstImpl* impl = (const _DUISingleInstImpl*)m_impl;
    return (impl != NULL && impl->primary);
}

#elif defined(BUILD_FOR_LINUX)

DBool DUIShell::OpenUrl(DCStr url)
{
    if (!IsAllowedExternalUrl(url)) return false;
    DCStr argv[1] = { url };
    return DBaseAPI::SpawnDetached("/usr/bin/xdg-open", argv, 1) != 0;
}

DBool DUIShell::RevealInFolder(DCStr localPath)
{
    if (DPath::IsUnsafeLocalPath(localPath)) return false;
    DStringA target(localPath);
    if (!DFileMgr::IsDir(localPath))
    {
        DStringA parent = DPath::GetParentDir(target);
        if (!parent.IsEmpty()) target = parent;
    }
    DCStr argv[1] = { target.GetStr() };
    return DBaseAPI::SpawnDetached("/usr/bin/xdg-open", argv, 1) != 0;
}

DBool DUIShell::OpenLocalPath(DCStr localPath)
{
    if (DPath::IsUnsafeLocalPath(localPath)) return false;
    DCStr argv[1] = { localPath };
    return DBaseAPI::SpawnDetached("/usr/bin/xdg-open", argv, 1) != 0;
}

DBool DUIShell::SetKeepAwake(DBool)
{
    return false;
}

DBool DUIShell::SetTaskbarProgress(DUIWindow*, DUITaskbarState, DUInt64, DUInt64)
{
    return false;
}

struct _DUISingleInstImpl
{
    DBool primary;
    _DUISingleInstImpl() : primary(true) {}
};

DUISingleInstance::DUISingleInstance() : m_impl(NULL) {}
DUISingleInstance::~DUISingleInstance()
{
    Release();
}

DBool DUISingleInstance::Acquire(DCStr appKey, DCStr)
{
    Release();
    if (SanitizeAppKey(appKey).IsEmpty()) return true;
    m_impl = ::new (DNewNothrow) _DUISingleInstImpl();
    return true;
}

DBool DUISingleInstance::AttachWindow(DUIWindow*, ArgFn, DVoid*)
{
    return (m_impl != NULL);
}

DVoid DUISingleInstance::Release()
{
    delete (_DUISingleInstImpl*)m_impl;
    m_impl = NULL;
}

DBool DUISingleInstance::IsPrimary() const
{
    const _DUISingleInstImpl* impl = (const _DUISingleInstImpl*)m_impl;
    return (impl != NULL && impl->primary);
}

#else

DBool DUIShell::OpenUrl(DCStr)
{
    return false;
}
DBool DUIShell::RevealInFolder(DCStr)
{
    return false;
}
DBool DUIShell::OpenLocalPath(DCStr)
{
    return false;
}
DBool DUIShell::SetKeepAwake(DBool)
{
    return false;
}
DBool DUIShell::SetTaskbarProgress(DUIWindow*, DUITaskbarState, DUInt64, DUInt64)
{
    return false;
}

struct _DUISingleInstImpl
{
    DBool primary;
    _DUISingleInstImpl() : primary(true) {}
};

DUISingleInstance::DUISingleInstance() : m_impl(NULL) {}
DUISingleInstance::~DUISingleInstance()
{
    Release();
}
DBool DUISingleInstance::Acquire(DCStr, DCStr)
{
    return true;
}
DBool DUISingleInstance::AttachWindow(DUIWindow*, ArgFn, DVoid*)
{
    return false;
}
DVoid DUISingleInstance::Release()
{
    delete (_DUISingleInstImpl*)m_impl;
    m_impl = NULL;
}
DBool DUISingleInstance::IsPrimary() const
{
    const _DUISingleInstImpl* impl = (const _DUISingleInstImpl*)m_impl;
    return (impl != NULL && impl->primary);
}

#endif
