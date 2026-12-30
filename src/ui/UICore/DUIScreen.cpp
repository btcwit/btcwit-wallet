//
//  DUIScreen.cpp
//

#include "DUIScreen.h"


#if defined(BUILD_FOR_WINDOWS)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <dwmapi.h>
#include "Base/DAPI.h"
#include "Base/DFile.h"
#include "Base/DStdLib.h"

DInt32 DUIScreen::PrimaryWidth() { return GetSystemMetrics(SM_CXSCREEN); }
DInt32 DUIScreen::PrimaryHeight() { return GetSystemMetrics(SM_CYSCREEN); }
DFloat DUIScreen::PrimaryDPI()
{
    HDC hdc = GetDC(NULL);
    if (!hdc) return 96.0f;
    DInt32 dpi = GetDeviceCaps(hdc, LOGPIXELSX);
    ReleaseDC(NULL, hdc);
    return (DFloat)dpi;
}
DFloat DUIScreen::PrimaryDpiScale()
{
    DFloat dpi = PrimaryDPI();
    return dpi > 0 ? dpi / 96.0f : 1.0f;
}
DFloat DUIScreen::DpiScaleForWindow(DVoid* hwnd)
{
    // Win10 1607+: GetDpiForWindow 返窗口当前所在 monitor 的 DPI. 比
    // PrimaryDPI 准 — per-monitor 模式下不同屏不同值.
    if (!hwnd) return PrimaryDpiScale();
    typedef UINT(WINAPI * PFN_GetDpiForWindow)(HWND);
    static PFN_GetDpiForWindow s_fn = NULL;
    static DBool s_inited = false;
    if (!s_inited)
    {
        s_inited = true;
        HMODULE u = GetModuleHandleA("user32.dll");
        if (u) s_fn = (PFN_GetDpiForWindow)GetProcAddress(u, "GetDpiForWindow");
    }
    if (s_fn)
    {
        UINT dpi = s_fn((HWND)hwnd);
        if (dpi > 0) return (DFloat)dpi / 96.0f;
    }
    return PrimaryDpiScale();
}
DFloat DUIScreen::LayoutScale() { return PrimaryDpiScale(); }
DInt32 DUIScreen::Count() { return GetSystemMetrics(SM_CMONITORS); }

DVoid DUIScreen::WorkAreaAt(DInt32 sx, DInt32 sy, DInt32* outX, DInt32* outY, DInt32* outW,
                            DInt32* outH)
{
    POINT pt; pt.x = sx; pt.y = sy;
    HMONITOR hm = ::MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST);
    MONITORINFO mi; mi.cbSize = sizeof(mi);
    if (hm && ::GetMonitorInfo(hm, &mi))
    {
        // rcWork 已经扣掉任务栏 —— 菜单不该被压在任务栏下面.
        if (outX) *outX = (DInt32)mi.rcWork.left;
        if (outY) *outY = (DInt32)mi.rcWork.top;
        if (outW) *outW = (DInt32)(mi.rcWork.right - mi.rcWork.left);
        if (outH) *outH = (DInt32)(mi.rcWork.bottom - mi.rcWork.top);
        return;
    }
    if (outX) *outX = 0;
    if (outY) *outY = 0;
    if (outW) *outW = PrimaryWidth();
    if (outH) *outH = PrimaryHeight();
}

static DBool _WinQueryDwmTiming(DInt64* outPeriodUs, DInt64* outLastVBlankUs, DDouble* outRefreshHz)
{
    typedef HRESULT(WINAPI * PFN_DwmGetCompositionTimingInfo)(HWND, DWM_TIMING_INFO*);
    static PFN_DwmGetCompositionTimingInfo s_fn = NULL;
    static DBool s_inited = false;
    if (!s_inited)
    {
        s_inited = true;
        HMODULE h = ::LoadLibraryExW(L"dwmapi.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (h) s_fn = (PFN_DwmGetCompositionTimingInfo)::GetProcAddress(h, "DwmGetCompositionTimingInfo");
    }
    if (!s_fn) return false;

    DWM_TIMING_INFO ti;
    DStdLib::memset(&ti, 0, sizeof(ti));
    ti.cbSize = sizeof(ti);
    if (FAILED(s_fn(NULL, &ti))) return false;

    LARGE_INTEGER qpf;
    if (!::QueryPerformanceFrequency(&qpf) || qpf.QuadPart <= 0) return false;

    DDouble hz = 0.0;
    if (ti.rateRefresh.uiDenominator > 0 && ti.rateRefresh.uiNumerator > 0)
    {
        hz = (DDouble)ti.rateRefresh.uiNumerator / (DDouble)ti.rateRefresh.uiDenominator;
    }
    else if (ti.qpcRefreshPeriod > 0)
    {
        hz = (DDouble)qpf.QuadPart / (DDouble)ti.qpcRefreshPeriod;
    }
    if (hz < 23.0 || hz > 480.0) return false;

    if (outRefreshHz) *outRefreshHz = hz;
    if (outPeriodUs)
    {
        if (ti.qpcRefreshPeriod > 0)
            *outPeriodUs = (DInt64)((DDouble)ti.qpcRefreshPeriod * 1000000.0 / (DDouble)qpf.QuadPart + 0.5);
        else
            *outPeriodUs = (DInt64)(1000000.0 / hz + 0.5);
    }
    if (outLastVBlankUs)
    {
        *outLastVBlankUs = (DInt64)((DDouble)ti.qpcVBlank * 1000000.0 / (DDouble)qpf.QuadPart);
    }
    return true;
}

DDouble DUIScreen::GetRefreshRateHz(DVoid* hwnd)
{
    if (hwnd && ::IsWindow((HWND)hwnd))
    {
        HMONITOR hm = ::MonitorFromWindow((HWND)hwnd, MONITOR_DEFAULTTONEAREST);
        MONITORINFOEXW mi;
        DStdLib::memset(&mi, 0, sizeof(mi));
        mi.cbSize = sizeof(mi);
        if (hm && ::GetMonitorInfoW(hm, &mi))
        {
            DEVMODEW dm;
            DStdLib::memset(&dm, 0, sizeof(dm));
            dm.dmSize = sizeof(dm);
            if (::EnumDisplaySettingsW(mi.szDevice, ENUM_CURRENT_SETTINGS, &dm) && dm.dmDisplayFrequency >= 23 &&
                dm.dmDisplayFrequency <= 480)
            {
                DDouble dwmHz = 0.0;
                if (_WinQueryDwmTiming(NULL, NULL, &dwmHz) &&
                    ((dwmHz - (DDouble)dm.dmDisplayFrequency) > -1.0 && (dwmHz - (DDouble)dm.dmDisplayFrequency) < 1.0))
                {
                    return dwmHz;
                }
                return (DDouble)dm.dmDisplayFrequency;
            }
        }
    }
    DDouble dwmHz = 0.0;
    if (_WinQueryDwmTiming(NULL, NULL, &dwmHz)) return dwmHz;
    return 60.0;
}

DBool DUIScreen::QueryVBlankTiming(DVoid* hwnd, DInt64* outPeriodUs, DInt64* outLastVBlankUs)
{
    DInt64 per = 0, lastVb = 0;
    if (_WinQueryDwmTiming(&per, &lastVb, NULL))
    {
        if (outPeriodUs) *outPeriodUs = per;
        if (outLastVBlankUs) *outLastVBlankUs = lastVb;
        return true;
    }
    DDouble hz = GetRefreshRateHz(hwnd);
    if (outPeriodUs) *outPeriodUs = (DInt64)(1000000.0 / (hz > 1.0 ? hz : 60.0) + 0.5);
    if (outLastVBlankUs) *outLastVBlankUs = DBaseAPI::MonotonicMs() * 1000LL;
    return false;
}

DBool DUIScreen::GetMonitorIccProfile(DVoid* hwnd, DBuffer* outIccBytes, DStringA* outProfileName)
{
    if (!outIccBytes) return false;
    *outIccBytes = DBuffer();
    if (outProfileName) *outProfileName = DStringA();

    HMONITOR hm = (hwnd && ::IsWindow((HWND)hwnd)) ? ::MonitorFromWindow((HWND)hwnd, MONITOR_DEFAULTTONEAREST)
                                                   : ::MonitorFromPoint(POINT{ 0, 0 }, MONITOR_DEFAULTTOPRIMARY);
    if (!hm) return false;
    MONITORINFOEXW mi;
    DStdLib::memset(&mi, 0, sizeof(mi));
    mi.cbSize = sizeof(mi);
    if (!::GetMonitorInfoW(hm, &mi)) return false;

    HDC hdc = ::CreateDCW(L"DISPLAY", mi.szDevice, NULL, NULL);
    if (!hdc) return false;

    WCHAR pathW[512] = { 0 };
    DWORD pathLen = 512;
    BOOL got = ::GetICMProfileW(hdc, &pathLen, pathW);
    ::DeleteDC(hdc);
    if (!got || pathW[0] == 0) return false;

    char pathUtf8[1024] = { 0 };
    int n = ::WideCharToMultiByte(CP_UTF8, 0, pathW, -1, pathUtf8, (int)sizeof(pathUtf8) - 1, NULL, NULL);
    if (n <= 0 || !pathUtf8[0]) return false;

    DFile f;
    if (!f.OpenFileRead(pathUtf8)) return false;
    DInt64 fsz = f.GetSize();
    if (fsz < 128 || fsz > 16LL * 1024LL * 1024LL)
    {
        f.Close();
        return false;
    }
    DBuffer raw = f.Read((DInt32)fsz);
    f.Close();
    if (raw.GetSize() != (DUInt32)fsz) return false;

    *outIccBytes = raw;
    if (outProfileName)
    {
        const char* base = pathUtf8;
        for (const char* p = pathUtf8; *p; p++)
        {
            if (*p == '\\' || *p == '/') base = p + 1;
        }
        *outProfileName = DStringA(base);
    }
    return true;
}


#elif defined(BUILD_FOR_LINUX) && !defined(UICORE_HEADLESS)

#include <X11/Xlib.h>
#include "Base/DAPI.h"
#include "Base/DStdLib.h"

DInt32 DUIScreen::PrimaryWidth()
{
    XInitThreads();  // 见 DUIClipboardX11.cpp 抬头: 每处开连接前都调, 保证它先于进程里第一个 Xlib 调用
    Display* dpy = XOpenDisplay(NULL);
    if (!dpy) return 0;
    int scr = DefaultScreen(dpy);
    DInt32 w = DisplayWidth(dpy, scr);
    XCloseDisplay(dpy);
    return w;
}
DInt32 DUIScreen::PrimaryHeight()
{
    XInitThreads();  // 见 DUIClipboardX11.cpp 抬头: 每处开连接前都调, 保证它先于进程里第一个 Xlib 调用
    Display* dpy = XOpenDisplay(NULL);
    if (!dpy) return 0;
    int scr = DefaultScreen(dpy);
    DInt32 h = DisplayHeight(dpy, scr);
    XCloseDisplay(dpy);
    return h;
}
// X11 的 DPI 按**桌面的缩放设置**算, 不按屏幕物理尺寸。
//
// 桌面设了 200% 时, GNOME (gsd-xsettings) / KDE / XFCE 都把它写进 X 资源库的 "Xft.dpi" (200% → 192;
// "放大字体" 也折算进去), GTK / Qt / Chromium 在 X11 上都照这个值缩放 —— 这就是"用户选的倍率"。
// Wayland 会话里的 XWayland 程序同样读得到 (gsd-xsettings 照写)。
//
// 以前拿 DisplayWidth / DisplayWidthMM 算物理 DPI: 用户设的倍率完全不起作用; 多数 Xorg 核心协议恒报 96
// (4K 屏上界面小得看不清), 报真实尺寸的又算出 1.04 / 1.7 这种任意小数倍率 (界面发虚、跟别的程序不一致)。
// 没有 Xft.dpi = 桌面没设缩放 = 96 (1.0)。
//
// 测试钩子 (不进公开头): _DUIX11ParseXftDpi 把解析单独拿出来测。
DFloat _DUIX11ParseXftDpi(const char* rm)
{
    // 资源串是一行一条 "名字:\t值"; 找 "Xft.dpi:" 开头的行
    const char* p = rm;
    DFloat found = -1.0f;
    while (p && *p)
    {
        if (DStdLib::strncmp(p, "Xft.dpi:", 8) == 0)
        {
            const char* v = p + 8;
            while (*v == ' ' || *v == '\t')
                v++;
            DFloat val = 0.0f, frac = 0.0f, div = 1.0f;
            DBool any = false, dot = false;
            for (; *v && *v != '\n'; v++)
            {
                if (*v >= '0' && *v <= '9')
                {
                    any = true;
                    if (dot)
                    {
                        div *= 10.0f;
                        frac += (DFloat)(*v - '0') / div;
                    }
                    else
                        val = val * 10.0f + (DFloat)(*v - '0');
                }
                else if (*v == '.' && !dot)
                    dot = true;
                else
                    break;
            }
            val += frac;
            // 合理范围才认 (设成 0 / 乱写的当没设); 同名多行时以最后一条为准, 跟 Xrm 一样
            found = (any && val >= 24.0f && val <= 960.0f) ? val : -1.0f;
        }
        const char* nl = DStdLib::strchr(p, '\n');
        p = nl ? nl + 1 : NULL;
    }
    return found;
}

DFloat DUIScreen::PrimaryDPI()
{
    XInitThreads();  // 见 DUIClipboardX11.cpp 抬头: 每处开连接前都调, 保证它先于进程里第一个 Xlib 调用
    Display* dpy = XOpenDisplay(NULL);
    if (!dpy) return -1.0f;
    DFloat dpi = _DUIX11ParseXftDpi(XResourceManagerString(dpy));  // 串归 Xlib 管, 不释放
    XCloseDisplay(dpy);
    return dpi > 0 ? dpi : 96.0f;
}
DFloat DUIScreen::PrimaryDpiScale()
{
    DFloat dpi = PrimaryDPI();
    return dpi > 0 ? dpi / 96.0f : 1.0f;
}
DFloat DUIScreen::DpiScaleForWindow(DVoid* /*hwnd*/)
{
    // X11 没每窗口 DPI 概念, 退回 Primary. Wayland 后续可接 wl_surface
    // 的 preferred_buffer_scale.
    return PrimaryDpiScale();
}
DFloat DUIScreen::LayoutScale() { return PrimaryDpiScale(); }
DInt32 DUIScreen::Count()
{
    XInitThreads();  // 见 DUIClipboardX11.cpp 抬头: 每处开连接前都调, 保证它先于进程里第一个 Xlib 调用
    Display* dpy = XOpenDisplay(NULL);
    if (!dpy) return 0;
    DInt32 n = ScreenCount(dpy);
    XCloseDisplay(dpy);
    return n;
}
DVoid DUIScreen::WorkAreaAt(DInt32 /*sx*/, DInt32 /*sy*/, DInt32* outX, DInt32* outY, DInt32* outW,
                            DInt32* outH)
{
    // X11: 精确工作区要读 _NET_WORKAREA (EWMH) 且多屏下要配 Xinerama/RandR 才准。
    // 当前退回整个主屏 —— 弹出窗最多是压到面板 (panel) 上, 不会跑丢。要精确时
    // 再接 XGetWindowProperty(_NET_WORKAREA)。
    if (outX) *outX = 0;
    if (outY) *outY = 0;
    if (outW) *outW = PrimaryWidth();
    if (outH) *outH = PrimaryHeight();
}
DDouble DUIScreen::GetRefreshRateHz(DVoid*)
{
    return 60.0;
}
DBool DUIScreen::QueryVBlankTiming(DVoid*, DInt64* outPeriodUs, DInt64* outLastVBlankUs)
{
    if (outPeriodUs) *outPeriodUs = 16667;
    if (outLastVBlankUs) *outLastVBlankUs = DBaseAPI::MonotonicMs() * 1000LL;
    return false;
}
DBool DUIScreen::GetMonitorIccProfile(DVoid*, DBuffer* outIccBytes, DStringA* outProfileName)
{
    if (outIccBytes) *outIccBytes = DBuffer();
    if (outProfileName) *outProfileName = DStringA();
    return false;
}


#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)

// Mac / iOS 走 OCBridge/DUIWindowMac.mm 提供. 本 .cpp 无符号.

#else

#include "Base/DAPI.h"

DInt32 DUIScreen::PrimaryWidth() { return 0; }
DInt32 DUIScreen::PrimaryHeight() { return 0; }
DFloat DUIScreen::PrimaryDPI() { return -1.0f; }
DFloat DUIScreen::PrimaryDpiScale() { return 1.0f; }
DFloat DUIScreen::DpiScaleForWindow(DVoid*) { return 1.0f; }
DFloat DUIScreen::LayoutScale() { return PrimaryDpiScale(); }
DInt32 DUIScreen::Count() { return 0; }
DVoid DUIScreen::WorkAreaAt(DInt32, DInt32, DInt32* outX, DInt32* outY, DInt32* outW, DInt32* outH)
{
    if (outX) *outX = 0;
    if (outY) *outY = 0;
    if (outW) *outW = PrimaryWidth();
    if (outH) *outH = PrimaryHeight();
}
DDouble DUIScreen::GetRefreshRateHz(DVoid*)
{
    return 60.0;
}
DBool DUIScreen::QueryVBlankTiming(DVoid*, DInt64* outPeriodUs, DInt64* outLastVBlankUs)
{
    if (outPeriodUs) *outPeriodUs = 16667;
    if (outLastVBlankUs) *outLastVBlankUs = DBaseAPI::MonotonicMs() * 1000LL;
    return false;
}
DBool DUIScreen::GetMonitorIccProfile(DVoid*, DBuffer* outIccBytes, DStringA* outProfileName)
{
    if (outIccBytes) *outIccBytes = DBuffer();
    if (outProfileName) *outProfileName = DStringA();
    return false;
}

#endif
