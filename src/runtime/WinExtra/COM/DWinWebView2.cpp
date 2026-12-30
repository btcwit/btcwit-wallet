//
//  DWinWebView2.cpp
//
//  ============================ 这份文件的两处"非官方" ============================
//
//  1) 加载方式。官方做法是链 NuGet 包里的 WebView2Loader.dll —— 那是要 vendoring
//     的第三方二进制, 本仓不收。而那个 loader 干的只有两件事: 从注册表找到运行时
//     目录, 然后 LoadLibrary 引擎 DLL 调它唯一的导出。这两件我们自己做。
//
//  2) 那个导出的调用约定。CreateWebViewEnvironmentWithOptionsInternal 是**未公开**
//     的内部入口, 微软没有承诺兼容。签名不是猜的 —— 反汇编现成的 WebView2Loader.dll,
//     从导出的 CreateCoreWebView2EnvironmentWithOptions 跟到最内层 shim 读出来的:
//         ecx=1, edx=<是否显式指定浏览器目录>, r8=userDataFolder,
//         r9=environmentOptions, [rsp+20h]=completedHandler
//     browserExecutableFolder **不进**内部函数 —— 它只决定 LoadLibrary 哪个目录。
//     自检探针在 Tools/wv2probe.cpp; 当初的实测记录: git show 00db69b0c:runtime design notes (§4.1)。
//
//  失败即 ok=false, caller 退回自绘 UI, 不崩。运行时哪天把这个导出改了, 表现是
//  "WebView 起不来"而不是"崩", 且探针会立刻告诉我们。
//
//  另外: 下面那些 ICoreWebView2* 接口是**按 vtable 顺序自声明**的 (不引 WebView2.h)。
//  用不到的方法也必须原样占位 —— 少一个后面全部错位。顺序对不对有个便宜的自检:
//  get_BrowserVersionString 拿到的字符串应当与注册表里的 pv 一致 (实测一致)。
//

#include "DWinWebView2.h"

#if defined(BUILD_FOR_WINDOWS)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <objbase.h>
#include <shellapi.h>   // DragAcceptFiles
#include <shlobj.h>     // SHGetKnownFolderPath

#include "Base/DStdLib.h"
#include "Base/DMemAlloc.h"
#include "Base/DFile.h"
#include "Base/DBuffer.h"
#include "Base/DNew.h"

// ------------------------------------------------------------------ 接口声明

#define _WV_IFACE struct __declspec(novtable)
#define _WV_SLOT(n) virtual HRESULT STDMETHODCALLTYPE _slot##n() = 0

typedef struct { INT64 value; } _WVToken;

_WV_IFACE ICoreWebView2Environment;
_WV_IFACE ICoreWebView2Controller;
_WV_IFACE ICoreWebView2;
_WV_IFACE ICoreWebView2Settings;
_WV_IFACE ICoreWebView2WebMessageReceivedEventArgs;
_WV_IFACE ICoreWebView2WebResourceResponse;
_WV_IFACE ICoreWebView2WebResourceRequest;
_WV_IFACE ICoreWebView2WebResourceRequestedEventArgs;
_WV_IFACE ICoreWebView2WebResourceRequestedEventHandler;
_WV_IFACE ICoreWebView2PermissionRequestedEventArgs;
_WV_IFACE ICoreWebView2PermissionRequestedEventHandler;

static const GUID _IID_WebResHandler = {
    0xab00b74c, 0x15f1, 0x4646, { 0x80, 0xe8, 0xe7, 0x63, 0x41, 0xd2, 0x5d, 0x71 }
};
static const GUID _IID_PermHandler = { 0x15e1c6a3, 0xc72a, 0x4df3, { 0x91, 0xd7, 0xd0, 0x97, 0xfb, 0xec, 0x6b, 0xfd } };

static const GUID _IID_EnvCompleted =
  {0x4e8a3389,0xc9d8,0x4bd2,{0xb6,0xb5,0x12,0x4f,0xee,0x6c,0xc1,0x4d}};
static const GUID _IID_CtrlCompleted =
  {0x6c4819f3,0xc9b7,0x4260,{0x81,0x27,0xc9,0xf5,0xbd,0xe7,0xf6,0x8c}};
static const GUID _IID_WebMsgHandler =
  {0x57213f19,0x00e6,0x49fa,{0x8e,0x07,0x89,0x8e,0xa0,0x1e,0xcb,0xd2}};
static const GUID _IID_AddScriptDone =
  {0xb99369f5,0x9b53,0x427d,{0x85,0xd3,0xd2,0xe7,0xac,0xaf,0x0f,0x41}};
// ICoreWebView2NavigationStartingEventHandler —— 我们自己实现的对象, 引擎会拿这个
// IID 来 QueryInterface, 所以它必须准 (填错的表现是 add_NavigationStarting 直接失败)。
static const GUID _IID_NavStartHandler =
  {0x9adbe429,0xf36d,0x432b,{0x9d,0xdc,0xf8,0x88,0x1f,0xbd,0x76,0xe3}};

// ICoreWebView2Controller4 —— 只为了 put_AllowExternalDrop 一个方法。
// 老一点的 Runtime 没有这个接口, QueryInterface 会失败, 那就退回"引擎自己处理拖放"。
static const GUID _IID_Controller4 =
  {0x97d418d5,0xa426,0x4e49,{0xa1,0x51,0xe1,0xa1,0x0f,0x32,0x7d,0x9e}};

_WV_IFACE ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler : public IUnknown
{ virtual HRESULT STDMETHODCALLTYPE Invoke(HRESULT, ICoreWebView2Environment*) = 0; };

_WV_IFACE ICoreWebView2CreateCoreWebView2ControllerCompletedHandler : public IUnknown
{ virtual HRESULT STDMETHODCALLTYPE Invoke(HRESULT, ICoreWebView2Controller*) = 0; };

_WV_IFACE ICoreWebView2WebMessageReceivedEventHandler : public IUnknown
{ virtual HRESULT STDMETHODCALLTYPE Invoke(ICoreWebView2*,
                                           ICoreWebView2WebMessageReceivedEventArgs*) = 0; };

_WV_IFACE ICoreWebView2AddScriptToExecuteOnDocumentCreatedCompletedHandler : public IUnknown
{ virtual HRESULT STDMETHODCALLTYPE Invoke(HRESULT, LPCWSTR) = 0; };

// 导航开始事件。args 是引擎给我们的对象, 直接照 vtable 顺序调, 不需要 QI ——
// 所以这个接口的 IID 用不上, 只有上面那个 handler 的 IID 要准。
_WV_IFACE ICoreWebView2NavigationStartingEventArgs : public IUnknown
{
    virtual HRESULT STDMETHODCALLTYPE get_Uri(LPWSTR*) = 0;
    _WV_SLOT(2);  _WV_SLOT(3);  _WV_SLOT(4);      // IsUserInitiated / IsRedirected / RequestHeaders
    _WV_SLOT(5);                                   // get_Cancel
    virtual HRESULT STDMETHODCALLTYPE put_Cancel(BOOL) = 0;
    _WV_SLOT(7);                                   // get_NavigationId
};

_WV_IFACE ICoreWebView2NavigationStartingEventHandler : public IUnknown
{ virtual HRESULT STDMETHODCALLTYPE Invoke(ICoreWebView2*,
                                           ICoreWebView2NavigationStartingEventArgs*) = 0; };

_WV_IFACE ICoreWebView2ExecuteScriptCompletedHandler : public IUnknown
{ virtual HRESULT STDMETHODCALLTYPE Invoke(HRESULT, LPCWSTR) = 0; };

// CapturePreview 完成回调 (整页抓图). 引擎只 AddRef/Release/Invoke 这个对象; 我们的 QueryInterface 对任何 IID 都给自己,
// 不赌 IID 抄没抄对 (这个接口的 GUID 在 SDK 头里, 这里手抄一份仅作标识).
_WV_IFACE ICoreWebView2CapturePreviewCompletedHandler : public IUnknown
{ virtual HRESULT STDMETHODCALLTYPE Invoke(HRESULT) = 0; };
static const GUID _IID_CaptureDone =
  {0x697e05e9,0x3d8f,0x45fa,{0x96,0xf4,0x8f,0xfe,0x1e,0xde,0xda,0xf5}};

_WV_IFACE ICoreWebView2WebResourceResponse : public IUnknown
{
    _WV_SLOT(1);
};

_WV_IFACE ICoreWebView2WebResourceRequest : public IUnknown
{
    virtual HRESULT STDMETHODCALLTYPE get_Uri(LPWSTR*) = 0;
};

_WV_IFACE ICoreWebView2WebResourceRequestedEventArgs : public IUnknown
{
    virtual HRESULT STDMETHODCALLTYPE get_Request(ICoreWebView2WebResourceRequest**) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_Response(ICoreWebView2WebResourceResponse**) = 0;
    virtual HRESULT STDMETHODCALLTYPE put_Response(ICoreWebView2WebResourceResponse*) = 0;
};

_WV_IFACE ICoreWebView2WebResourceRequestedEventHandler : public IUnknown
{
    virtual HRESULT STDMETHODCALLTYPE Invoke(ICoreWebView2*, ICoreWebView2WebResourceRequestedEventArgs*) = 0;
};

_WV_IFACE ICoreWebView2PermissionRequestedEventArgs : public IUnknown
{
    virtual HRESULT STDMETHODCALLTYPE get_Uri(LPWSTR*) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_PermissionKind(int*) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_IsUserInitiated(BOOL*) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_State(int*) = 0;
    virtual HRESULT STDMETHODCALLTYPE put_State(int) = 0;
};

_WV_IFACE ICoreWebView2PermissionRequestedEventHandler : public IUnknown
{
    virtual HRESULT STDMETHODCALLTYPE Invoke(ICoreWebView2*, ICoreWebView2PermissionRequestedEventArgs*) = 0;
};

_WV_IFACE ICoreWebView2Environment : public IUnknown
{
    virtual HRESULT STDMETHODCALLTYPE CreateCoreWebView2Controller(
        HWND, ICoreWebView2CreateCoreWebView2ControllerCompletedHandler*) = 0;
    virtual HRESULT STDMETHODCALLTYPE CreateWebResourceResponse(IStream*, int, LPCWSTR, LPCWSTR,
                                                                ICoreWebView2WebResourceResponse**) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_BrowserVersionString(LPWSTR*) = 0;
    _WV_SLOT(4); _WV_SLOT(5);                          // add/remove_NewBrowserVersionAvailable
};

_WV_IFACE ICoreWebView2Controller : public IUnknown
{
    _WV_SLOT(1);                                       // get_IsVisible
    virtual HRESULT STDMETHODCALLTYPE put_IsVisible(BOOL) = 0;
    _WV_SLOT(3);                                       // get_Bounds
    virtual HRESULT STDMETHODCALLTYPE put_Bounds(RECT) = 0;
    _WV_SLOT(5);  _WV_SLOT(6);  _WV_SLOT(7);  _WV_SLOT(8);  _WV_SLOT(9);
    _WV_SLOT(10); _WV_SLOT(11); _WV_SLOT(12); _WV_SLOT(13); _WV_SLOT(14);
    _WV_SLOT(15); _WV_SLOT(16); _WV_SLOT(17); _WV_SLOT(18); _WV_SLOT(19);
    _WV_SLOT(20);
    _WV_SLOT(21);
    virtual HRESULT STDMETHODCALLTYPE Close() = 0;
    virtual HRESULT STDMETHODCALLTYPE get_CoreWebView2(ICoreWebView2**) = 0;
};

// Controller4 的 vtable = Controller(23) + Controller2(2) + Controller3(8) + 自己(2)。
// 这里不继承 Controller 而是重新铺一遍槽位: 继承会让编译器按 C++ 的规则拼 vtable,
// 而我们要的是跟 MIDL 生成的二进制布局逐槽对齐 —— 数错一个就调到别的方法上去了。
_WV_IFACE ICoreWebView2Controller4 : public IUnknown
{
    _WV_SLOT(1);  _WV_SLOT(2);  _WV_SLOT(3);  _WV_SLOT(4);  _WV_SLOT(5);
    _WV_SLOT(6);  _WV_SLOT(7);  _WV_SLOT(8);  _WV_SLOT(9);  _WV_SLOT(10);
    _WV_SLOT(11); _WV_SLOT(12); _WV_SLOT(13); _WV_SLOT(14); _WV_SLOT(15);
    _WV_SLOT(16); _WV_SLOT(17); _WV_SLOT(18); _WV_SLOT(19); _WV_SLOT(20);
    _WV_SLOT(21); _WV_SLOT(22); _WV_SLOT(23);            // ← Controller 到此
    _WV_SLOT(24); _WV_SLOT(25);                          // ← Controller2 (背景色)
    _WV_SLOT(26); _WV_SLOT(27); _WV_SLOT(28); _WV_SLOT(29);
    _WV_SLOT(30); _WV_SLOT(31); _WV_SLOT(32); _WV_SLOT(33);  // ← Controller3
    _WV_SLOT(34);                                        // get_AllowExternalDrop
    virtual HRESULT STDMETHODCALLTYPE put_AllowExternalDrop(BOOL) = 0;
};

_WV_IFACE ICoreWebView2 : public IUnknown
{
    virtual HRESULT STDMETHODCALLTYPE get_Settings(ICoreWebView2Settings**) = 0;
    virtual HRESULT STDMETHODCALLTYPE get_Source(LPWSTR*) = 0;
    virtual HRESULT STDMETHODCALLTYPE Navigate(LPCWSTR) = 0;
    virtual HRESULT STDMETHODCALLTYPE NavigateToString(LPCWSTR) = 0;
    virtual HRESULT STDMETHODCALLTYPE add_NavigationStarting(
        ICoreWebView2NavigationStartingEventHandler*, _WVToken*) = 0;
    _WV_SLOT(6);  _WV_SLOT(7);  _WV_SLOT(8);  _WV_SLOT(9);  _WV_SLOT(10);
    _WV_SLOT(11); _WV_SLOT(12); _WV_SLOT(13); _WV_SLOT(14); _WV_SLOT(15); _WV_SLOT(16);
    _WV_SLOT(17);
    _WV_SLOT(18);
    _WV_SLOT(19);
    _WV_SLOT(20);
    virtual HRESULT STDMETHODCALLTYPE add_PermissionRequested(ICoreWebView2PermissionRequestedEventHandler*,
                                                              _WVToken*) = 0;
    _WV_SLOT(22);
    _WV_SLOT(23); _WV_SLOT(24);
    virtual HRESULT STDMETHODCALLTYPE AddScriptToExecuteOnDocumentCreated(
        LPCWSTR, ICoreWebView2AddScriptToExecuteOnDocumentCreatedCompletedHandler*) = 0;
    _WV_SLOT(26);
    virtual HRESULT STDMETHODCALLTYPE ExecuteScript(
        LPCWSTR, ICoreWebView2ExecuteScriptCompletedHandler*) = 0;
    // 28 = CapturePreview(imageFormat: 0 PNG / 1 JPEG, IStream*, handler)
    virtual HRESULT STDMETHODCALLTYPE CapturePreview(
        int, IStream*, ICoreWebView2CapturePreviewCompletedHandler*) = 0;
    _WV_SLOT(29); _WV_SLOT(30); _WV_SLOT(31);
    virtual HRESULT STDMETHODCALLTYPE add_WebMessageReceived(
        ICoreWebView2WebMessageReceivedEventHandler*, _WVToken*) = 0;
    _WV_SLOT(33); _WV_SLOT(34); _WV_SLOT(35); _WV_SLOT(36); _WV_SLOT(37);
    _WV_SLOT(38); _WV_SLOT(39); _WV_SLOT(40); _WV_SLOT(41); _WV_SLOT(42);
    _WV_SLOT(43); _WV_SLOT(44); _WV_SLOT(45);
    virtual HRESULT STDMETHODCALLTYPE get_DocumentTitle(LPWSTR*) = 0;
    _WV_SLOT(47); _WV_SLOT(48); _WV_SLOT(49); _WV_SLOT(50); _WV_SLOT(51); _WV_SLOT(52);
    virtual HRESULT STDMETHODCALLTYPE add_WebResourceRequested(ICoreWebView2WebResourceRequestedEventHandler*,
                                                               _WVToken*) = 0;
    _WV_SLOT(54);
    virtual HRESULT STDMETHODCALLTYPE AddWebResourceRequestedFilter(LPCWSTR, int) = 0;
    _WV_SLOT(56);
    _WV_SLOT(57);
    _WV_SLOT(58);
};

_WV_IFACE ICoreWebView2Settings : public IUnknown
{
    _WV_SLOT(1); _WV_SLOT(2); _WV_SLOT(3);
    virtual HRESULT STDMETHODCALLTYPE put_IsWebMessageEnabled(BOOL) = 0;
    _WV_SLOT(5); _WV_SLOT(6); _WV_SLOT(7); _WV_SLOT(8); _WV_SLOT(9);
    virtual HRESULT STDMETHODCALLTYPE put_AreDevToolsEnabled(BOOL) = 0;
    _WV_SLOT(11);
    virtual HRESULT STDMETHODCALLTYPE put_AreDefaultContextMenusEnabled(BOOL) = 0;
    _WV_SLOT(13); _WV_SLOT(14); _WV_SLOT(15); _WV_SLOT(16); _WV_SLOT(17); _WV_SLOT(18);
};

_WV_IFACE ICoreWebView2WebMessageReceivedEventArgs : public IUnknown
{
    virtual HRESULT STDMETHODCALLTYPE get_Source(LPWSTR*) = 0;
    _WV_SLOT(2);                                       // get_WebMessageAsJson
    virtual HRESULT STDMETHODCALLTYPE TryGetWebMessageAsString(LPWSTR*) = 0;
};

typedef HRESULT (STDMETHODCALLTYPE *_PFN_CreateInternal)(
    UINT32, UINT32, PCWSTR, void*,
    ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler*);

// ------------------------------------------------------------------ 小工具
// DClasses 在 Windows 上是 no-CRT, 这里只用 Win32 + 自己的小循环, 不碰 CRT 字符串函数。

static DInt32 _WLen(const WCHAR* s) { DInt32 n = 0; while (s && s[n]) n++; return n; }

static DVoid _WCat(WCHAR* dst, DInt32 cap, const WCHAR* src)
{
    DInt32 n = _WLen(dst);
    for (DInt32 i = 0; src && src[i] && n < cap - 1; i++) dst[n++] = src[i];
    if (n < cap) dst[n] = 0;
}

static DVoid _AppendU32W(WCHAR* dst, DInt32 cap, DWORD val)
{
    WCHAR rev[16];
    DInt32 n = 0;
    if (val == 0)
    {
        rev[n++] = L'0';
    }
    else
    {
        while (val > 0 && n < 15)
        {
            rev[n++] = (WCHAR)(L'0' + (val % 10));
            val /= 10;
        }
    }
    WCHAR buf[16];
    for (DInt32 i = 0; i < n; i++)
        buf[i] = rev[n - 1 - i];
    buf[n] = 0;
    _WCat(dst, cap, buf);
}

static DBool _IsUdfLockedByAnotherProcess(const WCHAR* udf)
{
    WCHAR lockPath[MAX_PATH * 2] = { 0 };
    _WCat(lockPath, MAX_PATH * 2, udf);
    _WCat(lockPath, MAX_PATH * 2, L"\\EBWebView\\lockfile");
    DWORD attr = ::GetFileAttributesW(lockPath);
    if (attr == INVALID_FILE_ATTRIBUTES) return false;
    HANDLE hf =
        ::CreateFileW(lockPath, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE)
    {
        DWORD err = ::GetLastError();
        return (err == ERROR_SHARING_VIOLATION || err == ERROR_LOCK_VIOLATION);
    }
    ::CloseHandle(hf);
    return false;
}

static DVoid _ResolveDefaultUdf(WCHAR* out, DInt32 cap)
{
    static WCHAR s_processUdf[MAX_PATH * 2] = { 0 };
    if (s_processUdf[0])
    {
        out[0] = 0;
        _WCat(out, cap, s_processUdf);
        return;
    }

    WCHAR base[MAX_PATH * 2] = { 0 };
    ::GetTempPathW(MAX_PATH, base);
    _WCat(base, MAX_PATH * 2, L"DreamWebView");

    WCHAR exePath[MAX_PATH] = { 0 };
    DWORD exeLen = ::GetModuleFileNameW(NULL, exePath, MAX_PATH);
    if (exeLen > 0 && exeLen < MAX_PATH)
    {
        DInt32 lastSlash = -1;
        DInt32 lastDot = -1;
        for (DInt32 i = 0; exePath[i]; i++)
        {
            if (exePath[i] == L'\\' || exePath[i] == L'/')
            {
                lastSlash = i;
                lastDot = -1;
            }
            else if (exePath[i] == L'.')
            {
                lastDot = i;
            }
        }
        DInt32 start = lastSlash + 1;
        DInt32 end = (lastDot > start) ? lastDot : (DInt32)exeLen;
        if (end > start)
        {
            WCHAR stem[128] = { 0 };
            DInt32 k = 0;
            for (DInt32 i = start; i < end && k < 120; i++)
            {
                WCHAR c = exePath[i];
                if ((c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9') || c == L'_' ||
                    c == L'-')
                {
                    stem[k++] = c;
                }
            }
            stem[k] = 0;
            if (k > 0)
            {
                _WCat(base, MAX_PATH * 2, L"_");
                _WCat(base, MAX_PATH * 2, stem);
            }
        }
    }

    if (_IsUdfLockedByAnotherProcess(base))
    {
        _WCat(base, MAX_PATH * 2, L"_");
        _AppendU32W(base, MAX_PATH * 2, ::GetCurrentProcessId());
    }

    s_processUdf[0] = 0;
    _WCat(s_processUdf, MAX_PATH * 2, base);
    out[0] = 0;
    _WCat(out, cap, base);
}

static DStringA _W2U(const WCHAR* w)
{
    if (!w || !w[0]) return DStringA();
    int n = ::WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    if (n <= 1) return DStringA();
    DChar* buf = (DChar*)DMemAlloc::DAlloc_R((DSizeT)n);
    if (!buf) return DStringA();
    ::WideCharToMultiByte(CP_UTF8, 0, w, -1, buf, n, NULL, NULL);
    DStringA r(buf);
    DSecureZero(buf, (DSizeT)n);
    DMemAlloc::DFree_R(buf);
    return r;
}

// UTF-8 → 一段 caller 必须 Free 的 UTF-16
static WCHAR* _U2W(DCStr u)
{
    if (!u) return NULL;
    int n = ::MultiByteToWideChar(CP_UTF8, 0, u, -1, NULL, 0);
    if (n <= 0) return NULL;
    WCHAR* w = (WCHAR*)DMemAlloc::DAlloc_R((DSizeT)n * sizeof(WCHAR));
    if (!w) return NULL;
    ::MultiByteToWideChar(CP_UTF8, 0, u, -1, w, n);
    return w;
}

// 从注册表拿运行时版本。装了返 true 并填 pv。
static const GUID _FOLDERID_ProgramFilesX86 = {
    0x7c5a40ef, 0xa0fb, 0x4bfc, { 0x87, 0x4a, 0xc0, 0xf2, 0xe0, 0xb9, 0xfa, 0x8e }
};
static const GUID _FOLDERID_ProgramFiles = {
    0x905e63b6, 0xc1bf, 0x494e, { 0xb2, 0x9c, 0x65, 0xb7, 0x32, 0xd3, 0xd2, 0x1a }
};
static const GUID _FOLDERID_LocalAppData = {
    0xf1b32785, 0x6fba, 0x4fcf, { 0x9d, 0x55, 0x7b, 0x8e, 0x7f, 0x15, 0x70, 0x91 }
};

static DBool _IsValidPv(const WCHAR* pv)
{
    if (!pv || !pv[0]) return false;
    // EdgeUpdate 未装好时可能留下 "0.0.0.0"
    if (pv[0] == L'0' && pv[1] == L'.' && pv[2] == L'0' && pv[3] == L'.' && pv[4] == L'0' && pv[5] == L'.' &&
        pv[6] == L'0' && pv[7] == 0)
        return false;
    return true;
}

static DBool _FileExistsW(const WCHAR* p)
{
    if (!p || !p[0]) return false;
    DWORD a = ::GetFileAttributesW(p);
    return (a != INVALID_FILE_ATTRIBUTES) && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

static DBool _QueryKnownFolder(const GUID& rfid, WCHAR* out, DInt32 cap)
{
    if (!out || cap <= 1) return false;
    out[0] = 0;
    PWSTR p = NULL;
    if (FAILED(::SHGetKnownFolderPath(rfid, 0, NULL, &p)) || !p) return false;
    _WCat(out, cap, p);
    ::CoTaskMemFree(p);
    return out[0] != 0;
}

static DVoid _BuildEngineDllCandidate(WCHAR* out, DInt32 cap, const WCHAR* verDir)
{
    out[0] = 0;
    _WCat(out, cap, verDir);
    DInt32 n = _WLen(out);
    if (n > 0 && out[n - 1] != L'\\' && out[n - 1] != L'/') _WCat(out, cap, L"\\");
#if defined(_M_ARM64) || defined(__aarch64__)
    _WCat(out, cap, L"EBWebView\\arm64\\EmbeddedBrowserWebView.dll");
#elif defined(TARGET_64BIT)
    _WCat(out, cap, L"EBWebView\\x64\\EmbeddedBrowserWebView.dll");
#else
    _WCat(out, cap, L"EBWebView\\x86\\EmbeddedBrowserWebView.dll");
#endif
}

static DBool _QueryRuntimePv(WCHAR* pv, DWORD pvBytes)
{
    if (!pv || pvBytes < sizeof(WCHAR)) return false;
    static const WCHAR* kKeys[2] = {
        L"SOFTWARE\\WOW6432Node\\Microsoft\\EdgeUpdate\\ClientState\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        L"SOFTWARE\\Microsoft\\EdgeUpdate\\ClientState\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
    };
    for (DInt32 i = 0; i < 2; i++)
        for (DInt32 hive = 0; hive < 2; hive++)
        {
            HKEY root = hive ? HKEY_CURRENT_USER : HKEY_LOCAL_MACHINE;
            HKEY k;
            if (::RegOpenKeyExW(root, kKeys[i], 0, KEY_READ, &k) != ERROR_SUCCESS) continue;
            DWORD cb = pvBytes - sizeof(WCHAR), type = 0;
            pv[0] = 0;
            LONG r = ::RegQueryValueExW(k, L"pv", 0, &type, (LPBYTE)pv, &cb);
            ::RegCloseKey(k);
            if (r == ERROR_SUCCESS && (type == REG_SZ || type == REG_EXPAND_SZ))
            {
                pv[cb / sizeof(WCHAR)] = L'\0';
                if (_IsValidPv(pv)) return true;
            }
        }
    return false;
}

static DBool _IsSafeLocalDirPathW(const WCHAR* p)
{
    if (!p || !p[0] || !p[1] || !p[2]) return false;
    DBool isAlpha = (p[0] >= L'A' && p[0] <= L'Z') || (p[0] >= L'a' && p[0] <= L'z');
    if (!isAlpha || p[1] != L':' || (p[2] != L'\\' && p[2] != L'/')) return false;
    WCHAR driveRoot[4] = { p[0], L':', L'\\', L'\0' };
    UINT dt = ::GetDriveTypeW(driveRoot);
    if (dt == DRIVE_UNKNOWN || dt == DRIVE_NO_ROOT_DIR || dt == DRIVE_REMOTE) return false;
    DInt32 segStart = 3;
    for (DInt32 i = 3;; ++i)
    {
        WCHAR c = p[i];
        if (c != L'\0' && (c < 0x20 || c == 0x7F || c == L':')) return false;
        if (c == L'\0' || c == L'\\' || c == L'/')
        {
            DInt32 segLen = i - segStart;
            if (segLen == 2 && p[segStart] == L'.' && p[segStart + 1] == L'.') return false;
            if (c == L'\0') break;
            segStart = i + 1;
        }
    }
    return true;
}

// 拼出引擎 DLL 的完整路径 (优先读注册表 EBWebView, 再走 SHGetKnownFolderPath 查系统级与用户级目录, 绝不信任可篡改环境变量)。
static DBool _EngineDllPath(WCHAR* out, DInt32 cap)
{
    if (!out || cap <= 1) return false;
    out[0] = 0;
    static const WCHAR* kKeys[2] = {
        L"SOFTWARE\\WOW6432Node\\Microsoft\\EdgeUpdate\\ClientState\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        L"SOFTWARE\\Microsoft\\EdgeUpdate\\ClientState\\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
    };
    for (DInt32 i = 0; i < 2; i++)
    {
        for (DInt32 hive = 0; hive < 2; hive++)
        {
            HKEY root = hive ? HKEY_CURRENT_USER : HKEY_LOCAL_MACHINE;
            HKEY k;
            if (::RegOpenKeyExW(root, kKeys[i], 0, KEY_READ, &k) != ERROR_SUCCESS) continue;

            WCHAR eb[MAX_PATH * 2] = { 0 };
            DWORD cbEb = sizeof(eb) - sizeof(WCHAR), typeEb = 0;
            LONG rEb = ::RegQueryValueExW(k, L"EBWebView", 0, &typeEb, (LPBYTE)eb, &cbEb);
            if (rEb == ERROR_SUCCESS && typeEb == REG_SZ)
                eb[cbEb / sizeof(WCHAR)] = L'\0';
            else
                eb[0] = 0;

            WCHAR pv[128] = { 0 };
            DWORD cbPv = sizeof(pv) - sizeof(WCHAR), typePv = 0;
            LONG rPv = ::RegQueryValueExW(k, L"pv", 0, &typePv, (LPBYTE)pv, &cbPv);
            if (rPv == ERROR_SUCCESS && typePv == REG_SZ)
                pv[cbPv / sizeof(WCHAR)] = L'\0';
            else
                pv[0] = 0;

            ::RegCloseKey(k);

            if (eb[0] && _IsSafeLocalDirPathW(eb))
            {
                _BuildEngineDllCandidate(out, cap, eb);
                if (_IsSafeLocalDirPathW(out) && _FileExistsW(out)) return true;
            }

            if (!_IsValidPv(pv)) continue;

            const GUID* folders[3];
            if (hive == 1)
            {
                folders[0] = &_FOLDERID_LocalAppData;
                folders[1] = &_FOLDERID_ProgramFilesX86;
                folders[2] = &_FOLDERID_ProgramFiles;
            }
            else
            {
                folders[0] = &_FOLDERID_ProgramFilesX86;
                folders[1] = &_FOLDERID_ProgramFiles;
                folders[2] = &_FOLDERID_LocalAppData;
            }

            for (DInt32 fi = 0; fi < 3; fi++)
            {
                WCHAR kf[MAX_PATH * 2] = { 0 };
                if (!_QueryKnownFolder(*folders[fi], kf, MAX_PATH * 2)) continue;
                if (!_IsSafeLocalDirPathW(kf)) continue;
                WCHAR verDir[MAX_PATH * 2] = { 0 };
                _WCat(verDir, MAX_PATH * 2, kf);
                _WCat(verDir, MAX_PATH * 2, L"\\Microsoft\\EdgeWebView\\Application\\");
                _WCat(verDir, MAX_PATH * 2, pv);
                _BuildEngineDllCandidate(out, cap, verDir);
                if (_IsSafeLocalDirPathW(out) && _FileExistsW(out)) return true;
            }
        }
    }
    out[0] = 0;
    return false;
}

// ------------------------------------------------------------------ Impl

struct DWinWebView2::Impl
{
    HWND host;
    HWND msgHwnd;
    ICoreWebView2Environment* env;
    ICoreWebView2Controller* ctrl;
    ICoreWebView2* web;
    DBool virtualHooksInstalled;
    DStringA virtualOriginUrl;
    DStringA virtualPageUrl;
    DStringA registeredFilterOrigin;
    DStringA virtualHtml;
    DWinWebView2::MessageFn msgFn;  DVoid* msgUd;
    DWinWebView2::ReadyFn   rdyFn;  DVoid* rdyUd;
    DBool creating;
    DBool ready;
    DBool destroyed;
    DBool devTools;
    DBool nonPersistent;
    DBool extDrop;      // 引擎自己收拖放? false = 让给宿主窗口 (走 WM_DROPFILES)
    DBool oleInited;
    DBool comInited;
    DWinWebView2::NavFn navFn;  DVoid* navUd;
    DStringA bootstrap;
    DStringA lastError;
    DInt32 x, y, w, h;
    LONG refCount;
    DUInt32 createGen;
    CRITICAL_SECTION uiTaskCs;

    Impl()
        : host(NULL),
          msgHwnd(NULL),
          env(NULL),
          ctrl(NULL),
          web(NULL),
          virtualHooksInstalled(false),
          msgFn(NULL),
          msgUd(NULL),
          rdyFn(NULL),
          rdyUd(NULL),
          creating(false),
          ready(false),
          destroyed(false),
          devTools(false),
          nonPersistent(false),
          extDrop(true),
          oleInited(false),
          comInited(false),
          navFn(NULL),
          navUd(NULL),
          x(0),
          y(0),
          w(0),
          h(0),
          refCount(1),
          createGen(0)
    {
        ::InitializeCriticalSection(&uiTaskCs);
    }

    ~Impl()
    {
        ::DeleteCriticalSection(&uiTaskCs);
    }

    DVoid AddRef()
    {
        ::InterlockedIncrement(&refCount);
    }
    DVoid Release()
    {
        if (::InterlockedDecrement(&refCount) == 0) delete this;
    }
};

// 这几个 handler 是 COM 对象。生命周期跟 Impl 走 —— 引擎在回调完成后会 Release,
// 所以它们必须是堆对象且自己数引用, 不能放栈上。
namespace {

template <class I> struct _WVObj : public I
{
    LONG rc;
    const GUID* iid;
    _WVObj(const GUID* g) : rc(1), iid(g) {}
    virtual ~_WVObj() {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID r, void** p) override
    {
        if (!p) return E_POINTER;
        if (::IsEqualGUID(r, IID_IUnknown) || ::IsEqualGUID(r, *iid))
        { *p = this; ::InterlockedIncrement(&rc); return S_OK; }
        *p = NULL; return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return (ULONG)::InterlockedIncrement(&rc); }
    ULONG STDMETHODCALLTYPE Release() override
    {
        LONG n = ::InterlockedDecrement(&rc);
        if (n == 0) delete this;
        return (ULONG)n;
    }
    D_DISALLOW_COPY_AND_ASSIGN(_WVObj)
};

static DBool _Wv2AsciiStartsWithCI(DCStr s, DCStr pfx)
{
    if (!s || !pfx) return false;
    while (*pfx)
    {
        DChar a = *s++;
        DChar b = *pfx++;
        if (a >= 'A' && a <= 'Z') a = (DChar)(a + ('a' - 'A'));
        if (b >= 'A' && b <= 'Z') b = (DChar)(b + ('a' - 'A'));
        if (a != b) return false;
    }
    return true;
}

static DBool _Wv2ParseOrigin(DCStr url, DStringA& outScheme, DStringA& outHost, DUInt16& outPort,
                             DStringA& outNormOriginSlash)
{
    outScheme.Empty();
    outHost.Empty();
    outPort = 0;
    outNormOriginSlash.Empty();
    if (!url || !url[0]) return false;

    DCStr sep = DStdLib::strstr(url, "://");
    if (!sep || sep == url) return false;
    DInt32 schLen = (DInt32)(sep - url);
    if (schLen <= 0 || schLen > 16) return false;
    for (DInt32 i = 0; i < schLen; ++i)
    {
        DChar c = url[i];
        DBool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (i > 0 && ((c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.'));
        if (!ok) return false;
    }
    outScheme = DStringA(url, schLen);
    outScheme.MakeLower();

    DCStr hostStart = sep + 3;
    DCStr authEnd = hostStart;
    while (*authEnd && *authEnd != '/' && *authEnd != '?' && *authEnd != '#')
    {
        DByte ch = (DByte)*authEnd;
        if (ch == '@' || ch == '\\' || ch == '%' || ch <= 0x20 || ch == 0x7F) return false;
        ++authEnd;
    }
    if (authEnd <= hostStart) return false;

    DCStr hostEnd = hostStart;
    if (*hostStart == '[')
    {
        hostEnd = hostStart + 1;
        while (hostEnd < authEnd && *hostEnd != ']')
            ++hostEnd;
        if (hostEnd >= authEnd || *hostEnd != ']') return false;
        ++hostEnd;
    }
    else
    {
        while (hostEnd < authEnd && *hostEnd != ':')
            ++hostEnd;
    }
    DInt32 hLen = (DInt32)(hostEnd - hostStart);
    if (hLen <= 0 || hLen > 253) return false;

    DUInt16 defPort = 0;
    if (outScheme == "http")
        defPort = 80;
    else if (outScheme == "https")
        defPort = 443;
    DUInt16 port = defPort;
    if (hostEnd < authEnd)
    {
        if (*hostEnd != ':') return false;
        DCStr p = hostEnd + 1;
        if (p >= authEnd) return false;
        DUInt32 pv = 0;
        DInt32 digits = 0;
        while (p < authEnd)
        {
            if (*p < '0' || *p > '9') return false;
            pv = pv * 10u + (DUInt32)(*p - '0');
            if (++digits > 5 || pv > 65535u) return false;
            ++p;
        }
        if (pv == 0u) return false;
        port = (DUInt16)pv;
    }

    outHost = DStringA(hostStart, hLen);
    outHost.MakeLower();
    outPort = port;
    outNormOriginSlash = outScheme + "://" + outHost;
    if (port != 0 && port != defPort)
    {
        char pb[16];
        DStdLib::snprintf(pb, sizeof(pb), ":%u", (unsigned int)port);
        outNormOriginSlash += pb;
    }
    outNormOriginSlash += "/";
    return true;
}

static DBool _Wv2IsSameOrigin(DCStr urlA, DCStr urlB)
{
    DStringA sA, hA, nA, sB, hB, nB;
    DUInt16 pA = 0, pB = 0;
    if (!_Wv2ParseOrigin(urlA, sA, hA, pA, nA) || !_Wv2ParseOrigin(urlB, sB, hB, pB, nB)) return false;
    return sA == sB && hA == hB && pA == pB;
}

static DBool _IsTrustedWv2Origin(DCStr url)
{
    if (!url || !url[0]) return false;
    if (_Wv2AsciiStartsWithCI(url, "about:blank"))
    {
        DChar next = url[11];
        return next == '\0' || next == '?' || next == '#';
    }
    if (_Wv2AsciiStartsWithCI(url, "file://"))
    {
        DCStr after = url + 7;
        if (_Wv2AsciiStartsWithCI(after, "localhost") && after[9] == '/')
        {
            after += 9;
        }
        if (after[0] != '/') return false;
        // 拒绝远程 UNC 形式: file:////host, file:///\\host, file://localhost//host, file://localhost/\host 及 %2f/%5c 绕过
        DCStr p = after + 1;
        if (*p == '/' || *p == '\\') return false;
        if (*p == '%' && p[1] && p[2])
        {
            DChar h1 = p[1], h2 = p[2];
            if (h1 >= 'A' && h1 <= 'Z') h1 = (DChar)(h1 + ('a' - 'A'));
            if (h2 >= 'A' && h2 <= 'Z') h2 = (DChar)(h2 + ('a' - 'A'));
            if ((h1 == '2' && h2 == 'f') || (h1 == '5' && h2 == 'c') || (h1 == '0' && h2 == '0')) return false;
        }
        for (DCStr q = after; *q && *q != '?' && *q != '#'; ++q)
        {
            if ((DByte)*q < 0x20 || (DByte)*q == 0x7F) return false;
            if (*q == '%' && q[1] == '0' && q[2] == '0') return false;
        }
        return true;
    }
    if (_Wv2AsciiStartsWithCI(url, "app://") || _Wv2AsciiStartsWithCI(url, "dream://"))
    {
        DStringA sc, hst, norm;
        DUInt16 prt = 0;
        return _Wv2ParseOrigin(url, sc, hst, prt, norm);
    }
    DCStr hostStart = NULL;
    if (_Wv2AsciiStartsWithCI(url, "http://"))
        hostStart = url + 7;
    else if (_Wv2AsciiStartsWithCI(url, "https://"))
        hostStart = url + 8;
    if (!hostStart) return false;

    DCStr authEnd = hostStart;
    while (*authEnd && *authEnd != '/' && *authEnd != '?' && *authEnd != '#')
    {
        DByte ch = (DByte)*authEnd;
        if (ch == '@' || ch == '\\' || ch == '%' || ch <= 0x20 || ch == 0x7F) return false;
        authEnd++;
    }
    if (authEnd <= hostStart) return false;

    DCStr hostEnd = hostStart;
    if (*hostStart == '[')
    {
        hostEnd = hostStart + 1;
        while (hostEnd < authEnd && *hostEnd != ']')
            hostEnd++;
        if (hostEnd >= authEnd || *hostEnd != ']') return false;
        hostEnd++;
    }
    else
    {
        while (hostEnd < authEnd && *hostEnd != ':')
            hostEnd++;
    }
    if (hostEnd < authEnd)
    {
        if (*hostEnd != ':') return false;
        DCStr portP = hostEnd + 1;
        if (portP >= authEnd) return false;
        DUInt32 portVal = 0;
        DInt32 digits = 0;
        while (portP < authEnd)
        {
            if (*portP < '0' || *portP > '9') return false;
            portVal = portVal * 10u + (DUInt32)(*portP - '0');
            if (++digits > 5 || portVal > 65535u) return false;
            portP++;
        }
        if (portVal == 0u) return false;
    }
    DInt32 hLen = (DInt32)(hostEnd - hostStart);
    if (hLen <= 0) return false;
    DStringA host(hostStart, hLen);
    return host.CompareNoCase("127.0.0.1") == 0 || host.CompareNoCase("localhost") == 0 ||
           host.CompareNoCase("[::1]") == 0;
}

struct _MsgH : _WVObj<ICoreWebView2WebMessageReceivedEventHandler>
{
    DWinWebView2::Impl* im;
    _MsgH(DWinWebView2::Impl* i) : _WVObj(&_IID_WebMsgHandler), im(i)
    {
        if (im) im->AddRef();
    }
    virtual ~_MsgH() override
    {
        if (im) im->Release();
    }
    HRESULT STDMETHODCALLTYPE Invoke(ICoreWebView2* sender, ICoreWebView2WebMessageReceivedEventArgs* a) override
    {
        if (!a || !im || im->destroyed || !im->msgFn) return S_OK;
        LPWSTR src = NULL;
        if (FAILED(a->get_Source(&src)) || !src) return S_OK;
        DStringA srcU = _W2U(src);
        ::CoTaskMemFree(src);
        if (!_IsTrustedWv2Origin(srcU.GetStr())) return S_OK;
        if (sender)
        {
            LPWSTR topSrc = NULL;
            if (FAILED(sender->get_Source(&topSrc)) || !topSrc) return S_OK;
            DStringA topU = _W2U(topSrc);
            ::CoTaskMemFree(topSrc);
            if (!_IsTrustedWv2Origin(topU.GetStr())) return S_OK;
        }
        LPWSTR s = NULL;
        if (SUCCEEDED(a->TryGetWebMessageAsString(&s)) && s)
        {
            DStringA u = _W2U(s);
            DInt32 wlen = _WLen(s);
            if (wlen > 0) DSecureZero(s, (DSizeT)wlen * sizeof(WCHAR));
            ::CoTaskMemFree(s);
            im->msgFn(u.GetStr(), im->msgUd);
            u.Zero();
            u.Empty();
        }
        return S_OK;
    }

    D_DISALLOW_COPY_AND_ASSIGN(_MsgH)
};

// 导航拦截。回调返回 true = 拦下 (取消这次导航)。
// 用途: 扫码登录的成功页会 <meta refresh> 到 myapp://callback?token=...,
// 在这里截下来就不必去注册系统协议、也不必做单实例转发, 票据全程不出本进程。
struct _NavH : _WVObj<ICoreWebView2NavigationStartingEventHandler>
{
    DWinWebView2::Impl* im;
    _NavH(DWinWebView2::Impl* i) : _WVObj(&_IID_NavStartHandler), im(i)
    {
        if (im) im->AddRef();
    }
    virtual ~_NavH() override
    {
        if (im) im->Release();
    }
    HRESULT STDMETHODCALLTYPE Invoke(ICoreWebView2*,
                                     ICoreWebView2NavigationStartingEventArgs* args) override;

    D_DISALLOW_COPY_AND_ASSIGN(_NavH)
};

struct _AddScriptH : _WVObj<ICoreWebView2AddScriptToExecuteOnDocumentCreatedCompletedHandler>
{
    _AddScriptH() : _WVObj(&_IID_AddScriptDone) {}
    HRESULT STDMETHODCALLTYPE Invoke(HRESULT, LPCWSTR) override { return S_OK; }
};

// 整页抓图完成: 把内存流 (HGLOBAL) 落成文件, 再通知调方
struct _CapH : _WVObj<ICoreWebView2CapturePreviewCompletedHandler>
{
    DWinWebView2::Impl* im;
    DUInt32 gen;
    IStream* st;
    DStringA path;
    DWinWebView2::CaptureFn fn;
    DVoid* ud;
    _CapH(DWinWebView2::Impl* i, DUInt32 g, IStream* s, DCStr p, DWinWebView2::CaptureFn f, DVoid* u)
        : _WVObj(&_IID_CaptureDone), im(i), gen(g), st(s), path(p ? p : ""), fn(f), ud(u)
    {
        if (im) im->AddRef();
        if (st) st->AddRef();
    }
    virtual ~_CapH() override
    {
        if (st)
        {
            st->Release();
            st = NULL;
        }
        if (im)
        {
            im->Release();
            im = NULL;
        }
    }
    HRESULT STDMETHODCALLTYPE Invoke(HRESULT hr) override
    {
        DBool ok = false;
        DBool alive = (im && !im->destroyed && im->createGen == gen);
        HGLOBAL h = NULL;
        if (alive && SUCCEEDED(hr) && st && SUCCEEDED(::GetHGlobalFromStream(st, &h)) && h)
        {
            SIZE_T cap = ::GlobalSize(h);
            SIZE_T n = cap;
            STATSTG stat = {};
            if (SUCCEEDED(st->Stat(&stat, STATFLAG_NONAME)))
            {
                if (stat.cbSize.QuadPart <= (ULONGLONG)cap) n = (SIZE_T)stat.cbSize.QuadPart;
            }
            void* mem = ::GlobalLock(h);
            if (mem && n > 0 && (DUInt64)n <= 0x7FFFFFFFULL)
            {
                DFile f;
                if (f.OpenFileWrite(path.GetStr(), DFILE_CREATE_ALWAYS))
                {
                    DBuffer b(mem, (DUInt32)n);
                    if (b.GetSize() == (DUInt32)n) ok = f.Write(b);
                    f.Close();
                }
            }
            if (mem) ::GlobalUnlock(h);
        }
        if (st) { st->Release(); st = NULL; }
        if (alive && fn) fn(ok, ud);
        return S_OK;
    }

    D_DISALLOW_COPY_AND_ASSIGN(_CapH)
};

// ---------------------------------------------------------------- 拖放转发
//
// WebView2 会在宿主窗口里铺一个盖满整个 client 区的子窗口
// (Chrome_RenderWidgetHostHWND)。OLE 找放置目标**只认光标正下方那个窗口, 不会
// 往父窗口上找** —— 所以宿主窗口上的 DragAcceptFiles 一辈子收不到东西, 文件全都
// 拖在这个子窗口上 (实测: 连窗口最角上那 3 个像素都是它)。
//
// 所以给这些子窗口注册我们自己的 IDropTarget (而不是指望 WS_EX_ACCEPTFILES
// 那条老兜底 —— 它依赖 shell 的默认放置目标, 在这条路径上不该指望)。
// 收到 CF_HDROP 就复制一份 HDROP 同步发给宿主, 宿主原有的 WM_DROPFILES 逻辑
// (DUIWindow 的 DUI_EVT_FILE_DROP) 照常跑, 调用方什么都不用改。
static const wchar_t* _kPropOld = L"DWV2DropOldProc";
static const wchar_t* _kPropTgt = L"DWV2DropTarget";
static const wchar_t* _kPropOrigTgt = L"DWV2OrigDropTarget";

// 拖进来的东西里有没有文件
static DBool _HasFiles(IDataObject* d)
{
    if (!d) return false;
    FORMATETC fe;
    fe.cfFormat = CF_HDROP; fe.ptd = NULL; fe.dwAspect = DVASPECT_CONTENT;
    fe.lindex = -1; fe.tymed = TYMED_HGLOBAL;
    return d->QueryGetData(&fe) == S_OK;
}

struct _DropTgt : public IDropTarget
{
    LONG  rc;
    HWND  host;
    DBool ok;      // 本次拖动里有没有文件 (DragEnter 判一次, DragOver 复用)

    _DropTgt(HWND h) : rc(1), host(h), ok(false) {}

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID r, void** p) override
    {
        if (!p) return E_POINTER;
        if (::IsEqualGUID(r, IID_IUnknown) || ::IsEqualGUID(r, IID_IDropTarget))
        { *p = this; AddRef(); return S_OK; }
        *p = NULL; return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return (ULONG)::InterlockedIncrement(&rc); }
    ULONG STDMETHODCALLTYPE Release() override
    {
        LONG n = ::InterlockedDecrement(&rc);
        if (n == 0) delete this;
        return (ULONG)n;
    }

    HRESULT STDMETHODCALLTYPE DragEnter(IDataObject* d, DWORD, POINTL, DWORD* eff) override
    {
        ok = _HasFiles(d);
        if (eff) *eff = ok ? DROPEFFECT_COPY : DROPEFFECT_NONE;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE DragOver(DWORD, POINTL, DWORD* eff) override
    {
        if (eff) *eff = ok ? DROPEFFECT_COPY : DROPEFFECT_NONE;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE DragLeave() override { ok = false; return S_OK; }

    HRESULT STDMETHODCALLTYPE Drop(IDataObject* d, DWORD, POINTL, DWORD* eff) override
    {
        if (eff) *eff = DROPEFFECT_NONE;
        if (!d || !host) return S_OK;
        FORMATETC fe;
        fe.cfFormat = CF_HDROP; fe.ptd = NULL; fe.dwAspect = DVASPECT_CONTENT;
        fe.lindex = -1; fe.tymed = TYMED_HGLOBAL;
        STGMEDIUM sm;
        ::ZeroMemory(&sm, sizeof(sm));
        if (FAILED(d->GetData(&fe, &sm))) return S_OK;
        // 复制一份再发: 宿主那边处理完会 DragFinish (=GlobalFree), 不能让它去
        // 释放数据对象的那块 —— 那块归 ReleaseStgMedium 管, 两边都释放就是二次释放。
        SIZE_T n = ::GlobalSize(sm.hGlobal);
        void*  src = ::GlobalLock(sm.hGlobal);
        if (src && n > 0)
        {
            HGLOBAL dup = ::GlobalAlloc(GMEM_MOVEABLE, n);
            void*   dst = dup ? ::GlobalLock(dup) : NULL;
            if (dst)
            {
                ::CopyMemory(dst, src, n);
                ::GlobalUnlock(dup);
                // 同步发 —— 宿主要在我们返回前把 HDROP 用掉并释放
                ::SendMessageW(host, WM_DROPFILES, (WPARAM)dup, 0);
                if (eff) *eff = DROPEFFECT_COPY;
            }
            else if (dup) ::GlobalFree(dup);
        }
        if (src) ::GlobalUnlock(sm.hGlobal);
        ::ReleaseStgMedium(&sm);
        ok = false;
        return S_OK;
    }
};

static LRESULT CALLBACK _DropChildProc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    WNDPROC old = (WNDPROC)::GetPropW(h, _kPropOld);
    if (m == WM_NCDESTROY)
    {
        // 窗口没了要撤销注册, 否则 OLE 那边留着一个指向死窗口的目标
        ::RevokeDragDrop(h);
        if (old) ::SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)old);
        ::RemovePropW(h, _kPropOld);
        ::RemovePropW(h, _kPropTgt);
        IDropTarget* origTgt = (IDropTarget*)::RemovePropW(h, _kPropOrigTgt);
        if (origTgt) origTgt->Release();
    }
    return old ? ::CallWindowProcW(old, h, m, wp, lp) : ::DefWindowProcW(h, m, wp, lp);
}

static BOOL CALLBACK _HookOneChild(HWND h, LPARAM lp)
{
    if (::GetPropW(h, _kPropTgt)) return TRUE;          // 挂过了
    HWND host = (HWND)lp;
    IDropTarget* origTgt = NULL;
    HANDLE hOleTgt = ::GetPropW(h, L"OleDropTargetInterface");
    if (hOleTgt)
    {
        IUnknown* unk = (IUnknown*)hOleTgt;
        if (FAILED(unk->QueryInterface(IID_IDropTarget, (void**)&origTgt))) origTgt = NULL;
    }
    ::RevokeDragDrop(h);                                // 引擎自己那份 (如果还在) 先撤掉
    _DropTgt* t = ::new (DNewNothrow) _DropTgt(host);
    if (!t)
    {
        if (origTgt)
        {
            ::RegisterDragDrop(h, origTgt);
            origTgt->Release();
        }
        return TRUE;
    }
    if (FAILED(::RegisterDragDrop(h, t)))
    {
        t->Release();
        if (origTgt)
        {
            ::RegisterDragDrop(h, origTgt);
            origTgt->Release();
        }
        return TRUE;
    }
    t->Release();  // RegisterDragDrop 已 AddRef, 交由 OLE 独占持有直至 RevokeDragDrop
    ::SetPropW(h, _kPropTgt, (HANDLE)t);
    if (origTgt) ::SetPropW(h, _kPropOrigTgt, (HANDLE)origTgt);
    WNDPROC old = (WNDPROC)::SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)_DropChildProc);
    ::SetPropW(h, _kPropOld, (HANDLE)old);
    return TRUE;
}

static BOOL CALLBACK _UnhookOneChild(HWND h, LPARAM)
{
    if (!::GetPropW(h, _kPropTgt)) return TRUE;
    ::RevokeDragDrop(h);
    WNDPROC old = (WNDPROC)::RemovePropW(h, _kPropOld);
    ::RemovePropW(h, _kPropTgt);
    if (old && (WNDPROC)::GetWindowLongPtrW(h, GWLP_WNDPROC) == _DropChildProc)
    {
        ::SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)old);
    }
    IDropTarget* origTgt = (IDropTarget*)::RemovePropW(h, _kPropOrigTgt);
    if (origTgt)
    {
        ::RegisterDragDrop(h, origTgt);
        origTgt->Release();
    }
    return TRUE;
}

// 子窗口是引擎按需建的 (导航、崩溃恢复都可能重建), 所以这个要能反复调 ——
// 已经挂过的会自己跳过。
static DVoid _HookDropChildren(DWinWebView2::Impl* im)
{
    if (!im || !im->host) return;
    // RegisterDragDrop 要求 OLE 子系统起来了 (光 CoInitializeEx 不够)。
    // 这里按实例追踪 oleInited, 只在首次成功时计数, Destroy 时配对 OleUninitialize。
    if (!im->oleInited && SUCCEEDED(::OleInitialize(NULL)))
    {
        im->oleInited = true;
    }
    ::EnumChildWindows(im->host, _HookOneChild, (LPARAM)im->host);
}

static DVoid _UnhookDropChildren(DWinWebView2::Impl* im)
{
    if (!im || !im->host) return;
    ::EnumChildWindows(im->host, _UnhookOneChild, 0);
}

// 关掉引擎自己的外部拖放。关掉之后 WebView2 不再注册 IDropTarget, OLE 找放置
// 目标时就会往上走到宿主窗口, 宿主的 DragAcceptFiles 才收得到 WM_DROPFILES。
// 不关的话: 往页面上拖一个 mp3, 引擎会直接把页面导航到那个文件 —— 界面就没了。
static DBool _ApplyExtDrop(ICoreWebView2Controller* c, DBool allow)
{
    if (!c) return false;
    ICoreWebView2Controller4* c4 = NULL;
    if (FAILED(c->QueryInterface(_IID_Controller4, (void**)&c4)) || !c4) return false;
    HRESULT hr = c4->put_AllowExternalDrop(allow ? TRUE : FALSE);
    c4->Release();
    return SUCCEEDED(hr);
}

struct _CtrlH : _WVObj<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler>
{
    DWinWebView2::Impl* im;
    DUInt32 gen;
    _CtrlH(DWinWebView2::Impl* i, DUInt32 g) : _WVObj(&_IID_CtrlCompleted), im(i), gen(g)
    {
        if (im) im->AddRef();
    }
    virtual ~_CtrlH() override
    {
        if (im) im->Release();
    }
    HRESULT STDMETHODCALLTYPE Invoke(HRESULT hr, ICoreWebView2Controller* c) override
    {
        if (!im || im->destroyed || im->createGen != gen)
        {
            if (c) c->Close();
            return S_OK;
        }
        im->creating = false;
        if (FAILED(hr) || !c)
        {
            im->lastError = DStringA("CreateCoreWebView2Controller failed");
            if (im->rdyFn) im->rdyFn(false, im->rdyUd);
            return S_OK;
        }
        c->AddRef();
        im->ctrl = c;
        if (FAILED(c->get_CoreWebView2(&im->web)) || !im->web)
        {
            im->ctrl->Close();
            im->ctrl->Release();
            im->ctrl = NULL;
            im->lastError = DStringA("get_CoreWebView2 failed");
            if (im->rdyFn) im->rdyFn(false, im->rdyUd);
            return S_OK;
        }
        ICoreWebView2Settings* st = NULL;
        if (SUCCEEDED(im->web->get_Settings(&st)) && st)
        {
            st->put_IsWebMessageEnabled(TRUE);
            st->put_AreDevToolsEnabled(im->devTools ? TRUE : FALSE);
            st->put_AreDefaultContextMenusEnabled(FALSE);   // 右键菜单自己做
            st->Release();
        }
        _WVToken tok;
        _MsgH* mh = ::new (DNewNothrow) _MsgH(im);
        if (mh)
        {
            im->web->add_WebMessageReceived(mh, &tok);
            mh->Release();
        }
        _WVToken navTok;
        _NavH* nh = ::new (DNewNothrow) _NavH(im);
        if (nh)
        {
            im->web->add_NavigationStarting(nh, &navTok);
            nh->Release();
        }
        if (im->bootstrap.GetDataLength() > 0)
        {
            WCHAR* w = _U2W(im->bootstrap.GetStr());
            if (w)
            {
                _AddScriptH* sh = ::new (DNewNothrow) _AddScriptH();
                if (sh)
                {
                    im->web->AddScriptToExecuteOnDocumentCreated(w, sh);
                    sh->Release();
                }
                DMemAlloc::DFree_R(w);
            }
        }
        // 变量名避开基类的 rc (引用计数) —— /W4 下遮蔽成员会被当错误
        RECT box; box.left = im->x; box.top = im->y;
        box.right = im->x + im->w; box.bottom = im->y + im->h;
        if (im->w <= 0 || im->h <= 0) ::GetClientRect(im->host, &box);
        c->put_Bounds(box);
        c->put_IsVisible(TRUE);
        if (!im->extDrop)
        {
            _ApplyExtDrop(c, false);
            _HookDropChildren(im);
        }
        im->ready = true;
        if (im->rdyFn) im->rdyFn(true, im->rdyUd);
        return S_OK;
    }

    D_DISALLOW_COPY_AND_ASSIGN(_CtrlH)
};

static DStringA _Wv2UrlPathBase(DCStr url)
{
    if (!url || !url[0]) return DStringA("/");
    DCStr sep = DStdLib::strstr(url, "://");
    DCStr p = sep ? (sep + 3) : url;
    while (*p && *p != '/' && *p != '?' && *p != '#')
        ++p;
    if (*p != '/') return DStringA("/");
    DCStr end = p;
    while (*end && *end != '?' && *end != '#')
        ++end;
    return DStringA(p, (DInt32)(end - p));
}

struct _WebResH : _WVObj<ICoreWebView2WebResourceRequestedEventHandler>
{
    DWinWebView2::Impl* im;
    _WebResH(DWinWebView2::Impl* i) : _WVObj(&_IID_WebResHandler), im(i)
    {
        if (im) im->AddRef();
    }
    virtual ~_WebResH() override
    {
        if (im) im->Release();
    }
    HRESULT STDMETHODCALLTYPE Invoke(ICoreWebView2*, ICoreWebView2WebResourceRequestedEventArgs* a) override
    {
        if (!a || !im || im->destroyed || !im->env || im->virtualOriginUrl.IsEmpty()) return S_OK;
        ICoreWebView2WebResourceRequest* req = NULL;
        if (FAILED(a->get_Request(&req)) || !req) return S_OK;
        LPWSTR uriW = NULL;
        HRESULT hr = req->get_Uri(&uriW);
        req->Release();
        if (FAILED(hr) || !uriW) return S_OK;
        DStringA uriU = _W2U(uriW);
        ::CoTaskMemFree(uriW);

        if (!_Wv2IsSameOrigin(uriU.GetStr(), im->virtualOriginUrl.GetStr())) return S_OK;

        IStream* st = NULL;
        if (FAILED(::CreateStreamOnHGlobal(NULL, TRUE, &st)) || !st) return S_OK;
        const DStringA reqPath = _Wv2UrlPathBase(uriU.GetStr());
        const DStringA pagePath = _Wv2UrlPathBase(
            !im->virtualPageUrl.IsEmpty() ? im->virtualPageUrl.GetStr() : im->virtualOriginUrl.GetStr());
        const DBool isMainPage = (reqPath == pagePath);
        if (isMainPage)
        {
            const DInt32 htmlLen = im->virtualHtml.GetDataLength();
            if (htmlLen > 0)
            {
                ULONG written = 0;
                st->Write(im->virtualHtml.GetStr(), (ULONG)htmlLen, &written);
                LARGE_INTEGER zero;
                zero.QuadPart = 0;
                st->Seek(zero, STREAM_SEEK_SET, NULL);
            }
        }
        ICoreWebView2WebResourceResponse* resp = NULL;
        if (isMainPage)
        {
            if (SUCCEEDED(im->env->CreateWebResourceResponse(
                    st, 200, L"OK", L"Content-Type: text/html; charset=utf-8\r\nCache-Control: no-store", &resp)) &&
                resp)
            {
                a->put_Response(resp);
                resp->Release();
            }
        }
        else
        {
            if (SUCCEEDED(im->env->CreateWebResourceResponse(st, 404, L"Not Found", L"Cache-Control: no-store",
                                                             &resp)) &&
                resp)
            {
                a->put_Response(resp);
                resp->Release();
            }
        }
        st->Release();
        return S_OK;
    }
    D_DISALLOW_COPY_AND_ASSIGN(_WebResH)
};

struct _PermH : _WVObj<ICoreWebView2PermissionRequestedEventHandler>
{
    DWinWebView2::Impl* im;
    _PermH(DWinWebView2::Impl* i) : _WVObj(&_IID_PermHandler), im(i)
    {
        if (im) im->AddRef();
    }
    virtual ~_PermH() override
    {
        if (im) im->Release();
    }
    HRESULT STDMETHODCALLTYPE Invoke(ICoreWebView2*, ICoreWebView2PermissionRequestedEventArgs* a) override
    {
        if (!a || !im || im->destroyed || im->virtualOriginUrl.IsEmpty()) return S_OK;
        LPWSTR uriW = NULL;
        int kind = 0;
        if (FAILED(a->get_Uri(&uriW)) || !uriW) return S_OK;
        DStringA uriU = _W2U(uriW);
        ::CoTaskMemFree(uriW);
        if (FAILED(a->get_PermissionKind(&kind))) return S_OK;
        // 仅对宿主注册的安全虚拟源放行摄像头 (COREWEBVIEW2_PERMISSION_KIND_CAMERA = 2), 其余权限均拒绝
        if (kind == 2 && _Wv2IsSameOrigin(uriU.GetStr(), im->virtualOriginUrl.GetStr()))
            a->put_State(1 /* COREWEBVIEW2_PERMISSION_STATE_ALLOW */);
        else
            a->put_State(2 /* COREWEBVIEW2_PERMISSION_STATE_DENY */);
        return S_OK;
    }
    D_DISALLOW_COPY_AND_ASSIGN(_PermH)
};

struct _EnvH : _WVObj<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler>
{
    DWinWebView2::Impl* im;
    DUInt32 gen;
    _EnvH(DWinWebView2::Impl* i, DUInt32 g) : _WVObj(&_IID_EnvCompleted), im(i), gen(g)
    {
        if (im) im->AddRef();
    }
    virtual ~_EnvH() override
    {
        if (im) im->Release();
    }
    HRESULT STDMETHODCALLTYPE Invoke(HRESULT hr, ICoreWebView2Environment* e) override
    {
        if (!im || im->destroyed || im->createGen != gen) return S_OK;
        if (FAILED(hr) || !e)
        {
            im->creating = false;
            im->lastError = DStringA("create environment failed");
            if (im->rdyFn) im->rdyFn(false, im->rdyUd);
            return S_OK;
        }
        e->AddRef();
        if (im->env) im->env->Release();
        im->env = e;
        _CtrlH* ch = ::new (DNewNothrow) _CtrlH(im, gen);
        if (!ch)
        {
            im->creating = false;
            im->lastError = DStringA("out of memory");
            if (im->rdyFn) im->rdyFn(false, im->rdyUd);
            return S_OK;
        }
        e->CreateCoreWebView2Controller(im->host, ch);
        ch->Release();
        return S_OK;
    }

    D_DISALLOW_COPY_AND_ASSIGN(_EnvH)
};

}  // namespace

// ------------------------------------------------------------------ 公共实现

static const UINT _WM_WV2_UI_TASK = WM_APP + 0x57;

struct _Wv2UiTask
{
    DVoid (*fn)(DVoid*);
    DVoid* ud;
};

static LRESULT CALLBACK _Wv2MsgWndProc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == _WM_WV2_UI_TASK)
    {
        _Wv2UiTask* t = (_Wv2UiTask*)lp;
        if (t)
        {
            if (t->fn) t->fn(t->ud);
            delete t;
        }
        return 0;
    }
    return ::DefWindowProcW(h, m, wp, lp);
}

static HWND _CreateWv2MsgHwnd()
{
    static const WCHAR* kCls = L"DreamWV2AsyncMsg";
    HINSTANCE hInst = ::GetModuleHandleW(NULL);
    WNDCLASSEXW wc;
    ::ZeroMemory(&wc, sizeof(wc));
    if (!::GetClassInfoExW(hInst, kCls, &wc))
    {
        ::ZeroMemory(&wc, sizeof(wc));
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = _Wv2MsgWndProc;
        wc.hInstance = hInst;
        wc.lpszClassName = kCls;
        ::RegisterClassExW(&wc);
    }
    return ::CreateWindowExW(0, kCls, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, hInst, NULL);
}

static DVoid _DestroyWv2MsgHwnd(HWND* ioHwnd)
{
    if (!ioHwnd || !*ioHwnd) return;
    HWND mh = *ioHwnd;
    *ioHwnd = NULL;
    MSG msg;
    while (::PeekMessageW(&msg, mh, _WM_WV2_UI_TASK, _WM_WV2_UI_TASK, PM_REMOVE))
    {
        _Wv2UiTask* t = (_Wv2UiTask*)msg.lParam;
        if (t)
        {
            if (t->fn) t->fn(t->ud);
            delete t;
        }
    }
    ::DestroyWindow(mh);
}

DWinWebView2::DWinWebView2()
{
    m_impl = ::new (DNewNothrow) Impl();
}
DWinWebView2::~DWinWebView2()
{
    Destroy();
    if (m_impl) m_impl->Release();
}

DBool DWinWebView2::IsRuntimeAvailable()
{
    WCHAR dll[1024];
    if (!_EngineDllPath(dll, 1024)) return false;
    DWORD a = ::GetFileAttributesW(dll);
    return (a != INVALID_FILE_ATTRIBUTES) && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

DStringA DWinWebView2::GetRuntimeVersion()
{
    WCHAR pv[128] = { 0 };
    if (!_QueryRuntimePv(pv, sizeof(pv))) return DStringA();
    return _W2U(pv);
}

DBool DWinWebView2::Create(DVoid* parentHwnd, DCStr userDataDir, DCStr bootstrapJs)
{
    if (!m_impl) return false;
    if (!parentHwnd) { m_impl->lastError = DStringA("null parent hwnd"); return false; }
    if (m_impl->creating || m_impl->ctrl || m_impl->web) return false;
    m_impl->createGen++;
    m_impl->destroyed = false;
    m_impl->host = (HWND)parentHwnd;
    if (bootstrapJs) m_impl->bootstrap = DStringA(bootstrapJs);

    if (!m_impl->comInited)
    {
        HRESULT hrCom = ::CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
        if (hrCom == S_OK || hrCom == S_FALSE)
        {
            m_impl->comInited = true;
        }
        else if (hrCom == RPC_E_CHANGED_MODE)
        {
            m_impl->lastError = DStringA("COM thread must be STA (RPC_E_CHANGED_MODE)");
            return false;
        }
        else
        {
            m_impl->lastError = DStringA("CoInitializeEx failed");
            return false;
        }
    }

    static HMODULE s_hEngineDll = NULL;
    HMODULE h = s_hEngineDll;
    if (!h)
    {
        WCHAR dll[1024];
        if (!_EngineDllPath(dll, 1024))
        {
            if (m_impl->comInited)
            {
                ::CoUninitialize();
                m_impl->comInited = false;
            }
            m_impl->lastError = DStringA("WebView2 runtime not installed");
            return false;
        }
#ifndef LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR
#define LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR 0x00000100
#endif
#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800
#endif
        h = ::LoadLibraryExW(dll, NULL, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!h)
        {
            if (m_impl->comInited)
            {
                ::CoUninitialize();
                m_impl->comInited = false;
            }
            m_impl->lastError = DStringA("LoadLibrary(EmbeddedBrowserWebView.dll) failed");
            return false;
        }
        s_hEngineDll = h;
    }
    _PFN_CreateInternal fn = (_PFN_CreateInternal)::GetProcAddress(
        h, "CreateWebViewEnvironmentWithOptionsInternal");
    if (!fn)
    {
        // 运行时把那个内部导出改名/去掉了 —— 正是文档里写明的风险点。
        m_impl->lastError = DStringA("engine export missing (runtime changed?)");
        if (s_hEngineDll == h) s_hEngineDll = NULL;
        ::FreeLibrary(h);
        if (m_impl->comInited)
        {
            ::CoUninitialize();
            m_impl->comInited = false;
        }
        return false;
    }

    WCHAR udf[MAX_PATH * 2] = { 0 };
    if (userDataDir && userDataDir[0])
    {
        WCHAR* w = _U2W(userDataDir);
        if (w) { _WCat(udf, MAX_PATH * 2, w); DMemAlloc::DFree_R(w); }
    }
    if (!udf[0])
    {
        _ResolveDefaultUdf(udf, MAX_PATH * 2);
        if (m_impl->nonPersistent)
        {
            _WCat(udf, MAX_PATH * 2, L"_ephem_");
            _AppendU32W(udf, MAX_PATH * 2, ::GetCurrentProcessId());
        }
    }
    ::CreateDirectoryW(udf, NULL);

    m_impl->creating = true;
    {
        ::EnterCriticalSection(&m_impl->uiTaskCs);
        if (!m_impl->msgHwnd) m_impl->msgHwnd = _CreateWv2MsgHwnd();
        ::LeaveCriticalSection(&m_impl->uiTaskCs);
    }
    _EnvH* eh = ::new (DNewNothrow) _EnvH(m_impl, m_impl->createGen);
    if (!eh)
    {
        HWND oldMsgHwnd = NULL;
        ::EnterCriticalSection(&m_impl->uiTaskCs);
        oldMsgHwnd = m_impl->msgHwnd;
        m_impl->msgHwnd = NULL;
        ::LeaveCriticalSection(&m_impl->uiTaskCs);
        m_impl->creating = false;
        _DestroyWv2MsgHwnd(&oldMsgHwnd);
        if (m_impl->comInited)
        {
            ::CoUninitialize();
            m_impl->comInited = false;
        }
        m_impl->lastError = DStringA("out of memory");
        return false;
    }
    HRESULT hr = fn(1, 0, udf, NULL, eh);
    eh->Release();
    if (FAILED(hr))
    {
        HWND oldMsgHwnd = NULL;
        ::EnterCriticalSection(&m_impl->uiTaskCs);
        oldMsgHwnd = m_impl->msgHwnd;
        m_impl->msgHwnd = NULL;
        ::LeaveCriticalSection(&m_impl->uiTaskCs);
        m_impl->creating = false;
        _DestroyWv2MsgHwnd(&oldMsgHwnd);
        if (m_impl->comInited)
        {
            ::CoUninitialize();
            m_impl->comInited = false;
        }
        m_impl->lastError = DStringA("CreateWebViewEnvironmentWithOptionsInternal failed");
        return false;
    }
    return true;
}

DVoid DWinWebView2::Destroy()
{
    if (!m_impl) return;
    HWND oldMsgHwnd = NULL;
    ::EnterCriticalSection(&m_impl->uiTaskCs);
    m_impl->destroyed = true;
    m_impl->createGen++;
    oldMsgHwnd = m_impl->msgHwnd;
    m_impl->msgHwnd = NULL;
    ::LeaveCriticalSection(&m_impl->uiTaskCs);
    m_impl->creating = false;
    _DestroyWv2MsgHwnd(&oldMsgHwnd);
    _UnhookDropChildren(m_impl);
    if (m_impl->web) { m_impl->web->Release(); m_impl->web = NULL; }
    if (m_impl->env)
    {
        m_impl->env->Release();
        m_impl->env = NULL;
    }
    m_impl->virtualHooksInstalled = false;
    m_impl->virtualHtml.Empty();
    m_impl->virtualOriginUrl.Empty();
    m_impl->virtualPageUrl.Empty();
    m_impl->registeredFilterOrigin.Empty();
    if (m_impl->ctrl)
    {
        m_impl->ctrl->Close();
        m_impl->ctrl->Release();
        m_impl->ctrl = NULL;
    }
    if (m_impl->oleInited)
    {
        ::OleUninitialize();
        m_impl->oleInited = false;
    }
    if (m_impl->comInited)
    {
        ::CoUninitialize();
        m_impl->comInited = false;
    }
    m_impl->ready = false;
}

DBool DWinWebView2::IsReady() const
{
    return m_impl ? m_impl->ready : false;
}

DVoid DWinWebView2::SetBounds(DInt32 x, DInt32 y, DInt32 w, DInt32 h)
{
    if (!m_impl) return;
    m_impl->x = x; m_impl->y = y; m_impl->w = w; m_impl->h = h;
    if (!m_impl->ctrl) return;
    RECT rc; rc.left = x; rc.top = y; rc.right = x + w; rc.bottom = y + h;
    m_impl->ctrl->put_Bounds(rc);
    // 引擎可能刚重建过子窗口 (导航/崩溃恢复), 顺手补挂 —— 挂过的会跳过, 很便宜
    if (!m_impl->extDrop) _HookDropChildren(m_impl);
}

DVoid DWinWebView2::Navigate(DCStr utf8Url)
{
    if (!m_impl || !m_impl->web || !utf8Url) return;
    WCHAR* w = _U2W(utf8Url);
    if (w) { m_impl->web->Navigate(w); DMemAlloc::DFree_R(w); }
}

DVoid DWinWebView2::NavigateToString(DCStr utf8Html)
{
    if (!m_impl || !m_impl->web || !utf8Html) return;
    WCHAR* w = _U2W(utf8Html);
    if (w) { m_impl->web->NavigateToString(w); DMemAlloc::DFree_R(w); }
}

DVoid DWinWebView2::NavigateToHtmlAtOrigin(DCStr utf8Html, DCStr secureOriginUrl)
{
    if (!m_impl || !m_impl->web || !utf8Html) return;
    DStringA sch, hst, normOriginSlash;
    DUInt16 prt = 0;
    if (!m_impl->env || !secureOriginUrl || !secureOriginUrl[0] || !_IsTrustedWv2Origin(secureOriginUrl) ||
        !_Wv2ParseOrigin(secureOriginUrl, sch, hst, prt, normOriginSlash))
    {
        NavigateToString(utf8Html);
        return;
    }
    DStringA targetNavUrl(normOriginSlash);
    DCStr sep = DStdLib::strstr(secureOriginUrl, "://");
    if (sep)
    {
        DCStr p = sep + 3;
        while (*p && *p != '/' && *p != '?' && *p != '#')
            ++p;
        if (*p == '/' && p[1] != '\0')
        {
            targetNavUrl.Append(p + 1);
        }
        else if (*p == '?' || *p == '#')
        {
            targetNavUrl.Append(p);
        }
    }
    m_impl->virtualOriginUrl = normOriginSlash;
    m_impl->virtualPageUrl = targetNavUrl;
    m_impl->virtualHtml = DStringA(utf8Html);

    DBool needFilterReg =
        !m_impl->virtualHooksInstalled || m_impl->registeredFilterOrigin.CompareNoCase(normOriginSlash.GetStr()) != 0;
    if (needFilterReg)
    {
        DStringA filterPattern(normOriginSlash);
        filterPattern.Append("*");
        WCHAR* wFilt = _U2W(filterPattern.GetStr());
        DBool filtOk = false;
        if (wFilt)
        {
            filtOk = SUCCEEDED(m_impl->web->AddWebResourceRequestedFilter(wFilt, 0 /* ALL */));
            DMemAlloc::DFree_R(wFilt);
        }
        if (filtOk)
        {
            m_impl->registeredFilterOrigin = normOriginSlash;
        }
        if (!m_impl->virtualHooksInstalled)
        {
            _WebResH* wrh = filtOk ? (::new (DNewNothrow) _WebResH(m_impl)) : NULL;
            _PermH* pmh = filtOk ? (::new (DNewNothrow) _PermH(m_impl)) : NULL;
            if (wrh && pmh)
            {
                _WVToken t1, t2;
                const DBool h1 = SUCCEEDED(m_impl->web->add_WebResourceRequested(wrh, &t1));
                const DBool h2 = SUCCEEDED(m_impl->web->add_PermissionRequested(pmh, &t2));
                wrh->Release();
                pmh->Release();
                if (h1 && h2) m_impl->virtualHooksInstalled = true;
            }
            else
            {
                if (wrh) wrh->Release();
                if (pmh) pmh->Release();
            }
        }
    }

    if (!m_impl->virtualHooksInstalled)
    {
        NavigateToString(utf8Html);
        return;
    }
    Navigate(targetNavUrl.GetStr());
}

DVoid DWinWebView2::Eval(DCStr utf8Js)
{
    if (!m_impl || !m_impl->web || !utf8Js) return;
    WCHAR* w = _U2W(utf8Js);
    if (w)
    {
        m_impl->web->ExecuteScript(w, NULL);
        DInt32 wlen = _WLen(w);
        if (wlen > 0) DSecureZero(w, (DSizeT)wlen * sizeof(WCHAR));
        DMemAlloc::DFree_R(w);
    }
}

DBool DWinWebView2::CapturePng(DCStr utf8Path, CaptureFn fn, DVoid* ud)
{
    if (!m_impl || !m_impl->web || !utf8Path || !utf8Path[0]) return false;
    IStream* st = NULL;
    if (FAILED(::CreateStreamOnHGlobal(NULL, TRUE, &st)) || !st) return false;
    _CapH* h = ::new (DNewNothrow) _CapH(m_impl, m_impl->createGen, st, utf8Path, fn,
                                         ud);  // _CapH 构造时已 AddRef(st), 析构/Invoke 负责 Release
    st->Release();
    if (!h) return false;
    HRESULT hr = m_impl->web->CapturePreview(0 /* PNG */, st, h);
    h->Release();
    if (FAILED(hr)) return false;
    return true;
}

DVoid DWinWebView2::SetMessageFn(MessageFn fn, DVoid* ud)
{
    if (!m_impl) return;
    m_impl->msgFn = fn;
    m_impl->msgUd = ud;
}
DVoid DWinWebView2::SetReadyFn(ReadyFn fn, DVoid* ud)
{
    if (!m_impl) return;
    m_impl->rdyFn = fn;
    m_impl->rdyUd = ud;
}
// _NavH 的实现放在这儿 —— 它要用 Impl 的字段, 而 Impl 的完整定义在上面
HRESULT STDMETHODCALLTYPE _NavH::Invoke(ICoreWebView2*,
                                        ICoreWebView2NavigationStartingEventArgs* args)
{
    if (!im || im->destroyed || !im->navFn || !args) return S_OK;
    LPWSTR uri = NULL;
    if (FAILED(args->get_Uri(&uri)) || !uri) return S_OK;
    DStringA u = _W2U(uri);
    ::CoTaskMemFree(uri);
    if (im->navFn(u.GetStr(), im->navUd)) args->put_Cancel(TRUE);
    return S_OK;
}

DVoid DWinWebView2::SetNavFn(NavFn fn, DVoid* ud)
{
    if (!m_impl) return;
    m_impl->navFn = fn; m_impl->navUd = ud;
}

DVoid DWinWebView2::SetDevTools(DBool on)
{
    if (!m_impl) return;
    m_impl->devTools = on;
}

DVoid DWinWebView2::SetNonPersistentDataStore(DBool on)
{
    if (!m_impl) return;
    m_impl->nonPersistent = on;
}

DBool DWinWebView2::SetAllowExternalDrop(DBool allow)
{
    if (!m_impl) return false;
    m_impl->extDrop = allow;
    // 控制器还没建就先记着, 建好时在 _CtrlH 里应用
    if (!m_impl->ctrl) return true;
    if (allow)
    {
        _UnhookDropChildren(m_impl);
        return _ApplyExtDrop(m_impl->ctrl, true);
    }
    DBool ok = _ApplyExtDrop(m_impl->ctrl, false);
    _HookDropChildren(m_impl);
    return ok;
}

DBool DWinWebView2::PostUiTask(DVoid (*fn)(DVoid*), DVoid* ud)
{
    if (!m_impl || !fn) return false;
    ::EnterCriticalSection(&m_impl->uiTaskCs);
    if (m_impl->destroyed || !m_impl->msgHwnd)
    {
        ::LeaveCriticalSection(&m_impl->uiTaskCs);
        return false;
    }
    _Wv2UiTask* t = ::new (DNewNothrow) _Wv2UiTask();
    if (!t)
    {
        ::LeaveCriticalSection(&m_impl->uiTaskCs);
        return false;
    }
    t->fn = fn;
    t->ud = ud;
    BOOL posted = ::PostMessageW(m_impl->msgHwnd, _WM_WV2_UI_TASK, 0, (LPARAM)t);
    ::LeaveCriticalSection(&m_impl->uiTaskCs);
    if (!posted)
    {
        delete t;
        return false;
    }
    return true;
}

DStringA DWinWebView2::GetLastError() const
{
    return m_impl ? m_impl->lastError : DStringA();
}

#endif  // BUILD_FOR_WINDOWS
