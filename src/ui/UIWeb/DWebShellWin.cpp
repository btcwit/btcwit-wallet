//
//  DWebShellWin.cpp — 见 DWebShellWin.h. 正文来自四个 win/main.cpp 逐字相同的段落.
//
#include "DWebShellWin.h"

#if defined(BUILD_FOR_WINDOWS)
#include "DWebView.h"
#include "UICore/DUIWindow.h"
#include "Base/DAPI.h"
#include "Base/DAtomic.h"
#include "Base/DFile.h"
#include "Base/DNew.h"
#include "Base/DPath.h"
#include "Base/DStdLib.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

static DAtomInt32 g_shotQuitAtomic = 0;

struct _WSShotCtx
{
    DStringA path;
};

DBool DWebShellWin::PumpMessages(MsgFn onMsg, DVoid* ud)
{
    MSG m;
    DBool quit = (DAtomExchange32(&g_shotQuitAtomic, 0) != 0);
    while (::PeekMessageW(&m, NULL, 0, 0, PM_REMOVE))
    {
        if (m.message == WM_QUIT) { quit = true; break; }
        if (onMsg) onMsg(&m, ud);
        ::TranslateMessage(&m);
        ::DispatchMessageW(&m);
    }
    if (DAtomExchange32(&g_shotQuitAtomic, 0) != 0) quit = true;
    return quit;
}

DVoid DWebShellWin::FollowWindow(DUIWindow* win, DWebView* web, DInt32* lastW, DInt32* lastH)
{
    if (!win || !web || !lastW || !lastH) return;
    DInt32 w = 0, h = 0;
    win->GetSize(&w, &h);
    if (w > 0 && h > 0 && (w != *lastW || h != *lastH))
    {
        *lastW = w;
        *lastH = h;
        web->SetBounds(0, 0, w, h);
    }
}

DBool DWebShellWin::NavigateOnce(DWebView* web, DBool ready, DBool* navigated, const DStringA& page, DCStr missingHtml)
{
    if (!web || !ready || !navigated || *navigated) return false;
    *navigated = true;
    if (page.GetDataLength() > 0)
    {
        DStringA u = ToFileUrl(page);
        DChar q[48];
        DStdLib::snprintf(q, 48, "?v=%llu", (unsigned long long)DBaseAPI::MonotonicMs());
        u += q;
        web->Navigate(u.GetStr());
    }
    else web->LoadHTML(missingHtml ? missingHtml : "<body style='font:14px sans-serif;padding:40px'>web/index.html not found</body>");
    return true;
}

static DVoid _OnShotDone(DBool ok, DVoid* ud)
{
    _WSShotCtx* ctx = (_WSShotCtx*)ud;
    DPrintf("shot: %s (%s)\n", ctx ? ctx->path.GetStr() : "", ok ? "ok" : "failed");
    delete ctx;
    DAtomStoreRelease32(&g_shotQuitAtomic, 1);
    ::PostQuitMessage(0);
}

DVoid DWebShellWin::TakeShotAndQuit(DWebView* web, DCStr path, DBool* quitFlag)
{
    DAtomStoreRelease32(&g_shotQuitAtomic, 0);
    _WSShotCtx* ctx = ::new (DNewNothrow) _WSShotCtx();
    if (ctx) ctx->path = DStringA(path ? path : "");
    if (!ctx || !web || !web->CapturePng(ctx->path.GetStr(), _OnShotDone, ctx))
    {
        DPrintf("shot: capture not started (%s)\n", path ? path : "");
        delete ctx;
        DAtomStoreRelease32(&g_shotQuitAtomic, 1);
        if (quitFlag) *quitFlag = true;
        ::PostQuitMessage(0);
    }
}

DStringA DWebShellWin::ToFileUrl(const DStringA& path)
{
    DStringA u("file:///");
    DCStr s = path.GetStr();
    static const DChar hex[] = "0123456789ABCDEF";
    for (DInt32 i = 0; s[i]; i++)
    {
        DByte c = (DByte)s[i];
        if (c == '\\') { u += "/"; continue; }
        DBool keep = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                     c == '/' || c == ':' || c == '-' || c == '_' || c == '.' || c == '~';
        if (keep) { DChar b[2] = { (DChar)c, 0 }; u += b; }
        else { DChar b[4] = { '%', hex[c >> 4], hex[c & 15], 0 }; u += b; }
    }
    return u;
}

DBool DWebShellWin::Exists(const DStringA& path)
{
    if (path.IsEmpty()) return false;
    DFile f;
    if (!f.OpenFileRead(path.GetStr())) return false;
    f.Close();
    return true;
}

DStringA DWebShellWin::FindPage(DCStr devDir, DCStr name)
{
    DCStr pageName = (name && name[0]) ? name : "index.html";
    if (devDir && devDir[0])
    {
        DStringA dev = DPath::Join(DStringA(devDir), DStringA(pageName));
        if (Exists(dev)) return dev;
    }
    DStringA rel("web/");
    rel += pageName;
    DStringA p = DPath::Join(DPath::GetExeDir(), rel);
    if (Exists(p)) return p;
    return DStringA();
}

DVoid DWebShellWin::ApplyDefaultIcon(DUIWindow* win, DVoid** outBigIcon, DVoid** outSmallIcon)
{
    if (outBigIcon) *outBigIcon = NULL;
    if (outSmallIcon) *outSmallIcon = NULL;
    if (!win) return;
    HWND hw = (HWND)win->NativeHandle();
    if (!hw) return;
    HINSTANCE hinst = ::GetModuleHandleW(NULL);
    HICON hBig = (HICON)::LoadImageW(hinst, MAKEINTRESOURCEW(1), IMAGE_ICON, ::GetSystemMetrics(SM_CXICON),
                                     ::GetSystemMetrics(SM_CYICON), 0);
    HICON hSml = (HICON)::LoadImageW(hinst, MAKEINTRESOURCEW(1), IMAGE_ICON, ::GetSystemMetrics(SM_CXSMICON),
                                     ::GetSystemMetrics(SM_CYSMICON), 0);
    if (hBig) ::SendMessageW(hw, WM_SETICON, ICON_BIG, (LPARAM)hBig);
    if (hSml) ::SendMessageW(hw, WM_SETICON, ICON_SMALL, (LPARAM)hSml);
    if (outBigIcon)
        *outBigIcon = (DVoid*)hBig;
    else if (hBig)
        ::DestroyIcon(hBig);
    if (outSmallIcon)
        *outSmallIcon = (DVoid*)hSml;
    else if (hSml)
        ::DestroyIcon(hSml);
}

DVoid DWebShellWin::DestroyIcons(DVoid* bigIcon, DVoid* smallIcon)
{
    if (bigIcon) ::DestroyIcon((HICON)bigIcon);
    if (smallIcon) ::DestroyIcon((HICON)smallIcon);
}

static DBool _WSQueryRegDword(HKEY hk, const WCHAR* name, DWORD* outVal)
{
    DWORD type = 0;
    DWORD cb = sizeof(DWORD);
    DWORD v = 0;
    if (::RegQueryValueExW(hk, name, NULL, &type, (LPBYTE)&v, &cb) != ERROR_SUCCESS) return false;
    if (type != REG_DWORD || cb != sizeof(DWORD)) return false;
    if (outVal) *outVal = v;
    return true;
}

DVoid DWebShellWin::SaveWindowPlacement(DUIWindow* win, DCStr regSubkey)
{
    if (!win || !regSubkey || !regSubkey[0]) return;
    HWND hw = (HWND)win->NativeHandle();
    if (!hw || !::IsWindow(hw)) return;
    WINDOWPLACEMENT wp;
    DStdLib::memset(&wp, 0, sizeof(wp));
    wp.length = sizeof(wp);
    if (!::GetWindowPlacement(hw, &wp)) return;

    WCHAR wKey[256];
    DStdLib::memset(wKey, 0, sizeof(wKey));
    if (::MultiByteToWideChar(CP_UTF8, 0, regSubkey, -1, wKey, 255) <= 0) return;

    HKEY hk = NULL;
    if (::RegCreateKeyExW(HKEY_CURRENT_USER, wKey, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) != ERROR_SUCCESS) return;
    DWORD x = (DWORD)wp.rcNormalPosition.left;
    DWORD y = (DWORD)wp.rcNormalPosition.top;
    DWORD w = (DWORD)(wp.rcNormalPosition.right - wp.rcNormalPosition.left);
    DWORD h = (DWORD)(wp.rcNormalPosition.bottom - wp.rcNormalPosition.top);
    DWORD maxed = (::IsZoomed(hw) || wp.showCmd == SW_SHOWMAXIMIZED) ? 1U : 0U;
    if (w >= 480U && h >= 320U && w <= 16384U && h <= 16384U)
    {
        ::RegSetValueExW(hk, L"WinX", 0, REG_DWORD, (const BYTE*)&x, sizeof(DWORD));
        ::RegSetValueExW(hk, L"WinY", 0, REG_DWORD, (const BYTE*)&y, sizeof(DWORD));
        ::RegSetValueExW(hk, L"WinW", 0, REG_DWORD, (const BYTE*)&w, sizeof(DWORD));
        ::RegSetValueExW(hk, L"WinH", 0, REG_DWORD, (const BYTE*)&h, sizeof(DWORD));
    }
    ::RegSetValueExW(hk, L"WinMax", 0, REG_DWORD, (const BYTE*)&maxed, sizeof(DWORD));
    ::RegCloseKey(hk);
}

DBool DWebShellWin::LoadWindowPlacement(DCStr regSubkey, DInt32* outX, DInt32* outY, DInt32* outW, DInt32* outH,
                                        DBool* outMax)
{
    if (!regSubkey || !regSubkey[0]) return false;
    WCHAR wKey[256];
    DStdLib::memset(wKey, 0, sizeof(wKey));
    if (::MultiByteToWideChar(CP_UTF8, 0, regSubkey, -1, wKey, 255) <= 0) return false;

    HKEY hk = NULL;
    if (::RegOpenKeyExW(HKEY_CURRENT_USER, wKey, 0, KEY_READ, &hk) != ERROR_SUCCESS) return false;
    DWORD x = 0, y = 0, w = 0, h = 0, maxed = 0;
    DBool okW = _WSQueryRegDword(hk, L"WinW", &w);
    DBool okH = _WSQueryRegDword(hk, L"WinH", &h);
    DBool okX = _WSQueryRegDword(hk, L"WinX", &x);
    DBool okY = _WSQueryRegDword(hk, L"WinY", &y);
    _WSQueryRegDword(hk, L"WinMax", &maxed);
    ::RegCloseKey(hk);

    if (!okW || !okH || !okX || !okY) return false;
    if ((DInt32)w < 480 || (DInt32)h < 320 || (DInt32)w > 16384 || (DInt32)h > 16384) return false;
    RECT rc;
    rc.left = (LONG)(DInt32)x;
    rc.top = (LONG)(DInt32)y;
    rc.right = rc.left + (LONG)(DInt32)w;
    rc.bottom = rc.top + (LONG)(DInt32)h;
    if (::MonitorFromRect(&rc, MONITOR_DEFAULTTONULL) == NULL) return false;
    if (outX) *outX = (DInt32)x;
    if (outY) *outY = (DInt32)y;
    if (outW) *outW = (DInt32)w;
    if (outH) *outH = (DInt32)h;
    if (outMax) *outMax = (maxed != 0);
    return true;
}

#endif
