//
//  DWebShellApp.cpp — 声明式 H5 桌面壳统一启动实现 (跨平台纯逻辑 + Windows 后端; macOS 在 OCBridge/DWebShellAppMac.mm)
//

#include "DWebShellApp.h"
#include "Dream.h"
#include "Base/DAPI.h"
#include "Base/DFile.h"
#include "Base/DMemAlloc.h"
#include "Base/DPath.h"
#include "Base/DStdLib.h"
#include "Base/DThread.h"
#include "Component/DI18N.h"
#include "Net/Base/DNet.h"
#include "UICore/DUIScreen.h"
#include "UICore/DUIShell.h"
#include "UICore/DUIWindow.h"
#include "UIWeb/DWebShellWin.h"


namespace
{
static inline DChar _NavLower(DChar c)
{
    return (c >= 'A' && c <= 'Z') ? (DChar)(c - 'A' + 'a') : c;
}

static DInt32 _UrlBaseLen(DCStr u)
{
    if (!u) return 0;
    DInt32 n = 0;
    while (u[n] && u[n] != '?' && u[n] != '#')
        n++;
    return n;
}
}  // namespace


DWebShellDefaultHost::DWebShellDefaultHost()
    : m_win(NULL), m_web(NULL), m_nativeChrome(false), m_shown(false), m_onQuit(NULL), m_quitUd(NULL)
{
}

DVoid DWebShellDefaultHost::Attach(DUIWindow* win, DWebView* web, DBool nativeChrome, QuitFn onQuit, DVoid* quitUd)
{
    m_win = win;
    m_web = web;
    m_nativeChrome = nativeChrome;
    m_shown = false;
    m_onQuit = onQuit;
    m_quitUd = quitUd;
}

DVoid DWebShellDefaultHost::Detach()
{
    m_win = NULL;
    m_web = NULL;
    m_onQuit = NULL;
    m_quitUd = NULL;
}

DVoid DWebShellDefaultHost::Drag(DInt32 edge)
{
    if (m_win) m_win->BeginSystemDrag((DUIWindow::DragEdge)edge);
}

DVoid DWebShellDefaultHost::Minimize()
{
    if (m_win) m_win->Minimize();
}

DVoid DWebShellDefaultHost::ToggleMaximize()
{
    if (!m_win) return;
    if (m_win->IsMaximized())
        m_win->Restore();
    else
        m_win->Maximize();
}

DVoid DWebShellDefaultHost::Close()
{
    RequestQuit();
}

DVoid DWebShellDefaultHost::PageReady()
{
    if (!m_shown && m_win)
    {
        m_shown = true;
        m_win->Show();
        if (m_web && m_web->IsReady())
        {
            DInt32 w = 0, h = 0;
            m_win->GetSize(&w, &h);
            if (w > 0 && h > 0) m_web->SetBounds(0, 0, w, h);
        }
    }
}

DBool DWebShellDefaultHost::NativeChrome()
{
    return m_nativeChrome;
}

DBool DWebShellDefaultHost::OpenUrl(DCStr url)
{
    return DUIShell::OpenUrl(url);
}

DBool DWebShellDefaultHost::RevealInFolder(DCStr localPath)
{
    return DUIShell::RevealInFolder(localPath);
}

DVoid DWebShellDefaultHost::RequestQuit()
{
    if (m_onQuit) m_onQuit(m_quitUd);
}


DBool DWebShellApp::IsAllowedLocalNavUrl(DCStr targetUrl, DCStr expectedPageUrl)
{
    if (targetUrl == NULL || targetUrl[0] == '\0') return false;
    // 允许 about:blank / about:srcdoc (WebView 初始空白文档与 LoadHTML 内嵌文档)
    if (DStdLib::stricmp(targetUrl, "about:blank") == 0 || DStdLib::stricmp(targetUrl, "about:srcdoc") == 0)
        return true;
    if (expectedPageUrl == NULL || expectedPageUrl[0] == '\0') return false;

    DInt32 expLen = _UrlBaseLen(expectedPageUrl);
    DInt32 tgtLen = _UrlBaseLen(targetUrl);
    if (expLen <= 0 || tgtLen != expLen) return false;

    // 放行内嵌安全虚拟源 (仅限 https://localhost/... 且与 expectedPageUrl 完全一致)
    if (expLen >= 18)
    {
        static const DChar kHttpsLocal[19] = "https://localhost/";
        DBool bothHttpsLocal = true;
        for (DInt32 i = 0; i < 18; ++i)
        {
            if (_NavLower(targetUrl[i]) != kHttpsLocal[i] || _NavLower(expectedPageUrl[i]) != kHttpsLocal[i])
            {
                bothHttpsLocal = false;
                break;
            }
        }
        if (bothHttpsLocal)
        {
            for (DInt32 i = 18; i < expLen; ++i)
            {
                if (targetUrl[i] != expectedPageUrl[i]) return false;
            }
            return true;
        }
    }

    // 必须为 file:// 本地协议
    if (expLen < 7) return false;
    for (DInt32 i = 0; i < 7; ++i)
    {
        static const DChar kFileScheme[8] = "file://";
        if (_NavLower(targetUrl[i]) != kFileScheme[i] || _NavLower(expectedPageUrl[i]) != kFileScheme[i]) return false;
    }

    for (DInt32 i = 7; i < expLen; ++i)
    {
        DChar a = targetUrl[i];
        DChar b = expectedPageUrl[i];
        if (a == '\\') a = '/';
        if (b == '\\') b = '/';
        // Windows 盘符 ("file:///C:/...") 忽略大小写
        if (i == 8 && expLen > 10 && targetUrl[7] == '/' && targetUrl[9] == ':')
        {
            if (_NavLower(a) != _NavLower(b)) return false;
        }
        else if (a != b)
        {
            return false;
        }
    }
    return true;
}


#if defined(BUILD_FOR_WINDOWS)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <objbase.h>
#include <windows.h>

namespace
{
struct _WinAppRuntime
{
    DUIWindow* win;
    DWebView* web;
    DBool ready;
    DBool quit;
    DStringA expectedUrl;
};

static DVoid _WinAppOnReady(DBool ok, DVoid* ud)
{
    _WinAppRuntime* rt = (_WinAppRuntime*)ud;
    if (rt) rt->ready = ok;
    if (!ok) DPrintf("DWebView: backend failed\n");
}

static DVoid _WinAppOnResized(DVoid* ud)
{
    _WinAppRuntime* rt = (_WinAppRuntime*)ud;
    if (!rt || !rt->win || !rt->web || !rt->ready) return;
    DInt32 w = 0, h = 0;
    rt->win->GetSize(&w, &h);
    if (w > 0 && h > 0) rt->web->SetBounds(0, 0, w, h);
}

static DVoid _WinAppOnQuit(DVoid* ud)
{
    _WinAppRuntime* rt = (_WinAppRuntime*)ud;
    if (rt) rt->quit = true;
}

static DBool _WinAppDefaultNavLock(DCStr utf8Url, DVoid* ud)
{
    _WinAppRuntime* rt = (_WinAppRuntime*)ud;
    DCStr exp = rt ? rt->expectedUrl.GetStr() : NULL;
    // 返回 true = 拦截导航
    return !DWebShellApp::IsAllowedLocalNavUrl(utf8Url, exp);
}
}  // namespace


DInt32 DWebShellApp::Run(DInt32 argc, char** argv, const DWebShellAppConfig& cfg)
{
    DMemAlloc::Init();
    DThread::Init();
    Dream::Init();
    if (cfg.initNet) DNet::Init();

    if (cfg.onInit && !cfg.onInit(argc, argv, cfg.ud))
    {
        DThread::ClearThreadData();
        if (cfg.initNet) DNet::UnInit();
        return 1;
    }

    DBool devTools = false;
    DBool useDlpEngine = false;
    DBool forceNativeEngine = false;
    DStringA shotPath;
    DStringA firstArg;

    for (DInt32 i = 1; i < argc; ++i)
    {
        if (DStdLib::strcmp(argv[i], "--devtools") == 0)
        {
#if defined(_DEBUG) || defined(DEBUG)
            devTools = true;
#else
            if (!cfg.disableDevToolsInRelease) devTools = true;
#endif
        }
        else if (DStdLib::strcmp(argv[i], "--dlp-engine") == 0)
        {
            useDlpEngine = true;
        }
        else if (DStdLib::strcmp(argv[i], "--native-engine") == 0)
        {
            forceNativeEngine = true;
        }
        else if (DStdLib::strcmp(argv[i], "--shot") == 0)
        {
            DCStr defShot = (cfg.defaultShotFile && cfg.defaultShotFile[0]) ? cfg.defaultShotFile : "shot.png";
            shotPath = DStringA((i + 1 < argc) ? argv[++i] : defShot);
        }
        else if (DStdLib::strcmp(argv[i], "--selftest") == 0)
        {
            DInt32 rc = 0;
            if (cfg.onSelfTest)
            {
                DCStr defRep =
                    (cfg.defaultSelfTestFile && cfg.defaultSelfTestFile[0]) ? cfg.defaultSelfTestFile : "selftest.txt";
                DCStr rep = (i + 1 < argc && argv[i + 1][0] != '-') ? argv[++i] : defRep;
                rc = cfg.onSelfTest(rep, cfg.ud);
            }
            DThread::ClearThreadData();
            if (cfg.initNet) DNet::UnInit();
            return rc;
        }
        else if (firstArg.IsEmpty() && argv[i][0] != '-')
        {
            firstArg = DStringA(argv[i]);
        }
    }

    DUISingleInstance singleInst;
    if (cfg.singleInstanceKey && cfg.singleInstanceKey[0] && shotPath.IsEmpty())
    {
        if (!singleInst.Acquire(cfg.singleInstanceKey, firstArg.IsEmpty() ? NULL : firstArg.GetStr()))
        {
            DThread::ClearThreadData();
            if (cfg.initNet) DNet::UnInit();
            return 0;
        }
    }

    ::OleInitialize(NULL);

    if (useDlpEngine)
        DWebView::SetDefaultBackendMode(DWEB_BACKEND_DLP);
    else if (forceNativeEngine)
        DWebView::SetDefaultBackendMode(DWEB_BACKEND_NATIVE);

    if (!DWebView::IsAvailable())
    {
        DPrintf("WebView runtime not found.\n");
        singleInst.Release();
        DThread::ClearThreadData();
        if (cfg.initNet) DNet::UnInit();
        ::OleUninitialize();
        return 2;
    }

    DUIWindow::EnableHighDpiAwareness();
    DFloat ui = DUIScreen::LayoutScale();
    if (ui < 1.0f) ui = 1.0f;

    DInt32 initW = (DInt32)((cfg.width > 0 ? cfg.width : 1280) * ui);
    DInt32 initH = (DInt32)((cfg.height > 0 ? cfg.height : 800) * ui);
    DInt32 savedX = 0, savedY = 0, savedW = 0, savedH = 0;
    DBool savedMax = false;
    DBool hasSavedPos = false;
    if (cfg.placementRegSubkey && cfg.placementRegSubkey[0] && shotPath.IsEmpty())
    {
        hasSavedPos =
            DWebShellWin::LoadWindowPlacement(cfg.placementRegSubkey, &savedX, &savedY, &savedW, &savedH, &savedMax);
        if (hasSavedPos)
        {
            initW = savedW;
            initH = savedH;
        }
    }

    _WinAppRuntime rt;
    rt.win = NULL;
    rt.web = NULL;
    rt.ready = false;
    rt.quit = false;

    DWebShellDefaultHost host;
    if (cfg.onPreWindowBind) cfg.onPreWindowBind(NULL, &host, cfg.ud);

    DUIWindow win;
    DCStr titleKey = (cfg.appName && cfg.appName[0]) ? cfg.appName : "DreamApp";
    DCStr title = D_TR(titleKey);
    DUInt32 winFlags = DUI_WIN_FRAMELESS | DUI_WIN_RESIZABLE;
    if (DWebView::WillUseDlpBackend()) winFlags |= DUI_WIN_GL;
    if (!win.Create(DStringA(title), initW, initH, winFlags))
    {
        if (cfg.onShutdown) cfg.onShutdown(cfg.ud);
        DWebShellBase::Shutdown();
        singleInst.Release();
        DThread::ClearThreadData();
        if (cfg.initNet) DNet::UnInit();
        ::OleUninitialize();
        return 1;
    }
    rt.win = &win;

    if (hasSavedPos)
    {
        HWND hw = (HWND)win.NativeHandle();
        if (hw) ::SetWindowPos(hw, NULL, savedX, savedY, savedW, savedH, SWP_NOZORDER | SWP_NOACTIVATE);
    }
    if (cfg.protectScreenCapture && shotPath.IsEmpty())
    {
        HWND hw = (HWND)win.NativeHandle();
        if (hw)
        {
            // WDA_EXCLUDEFROMCAPTURE (0x11, Win10 2004+); 老版本系统回退 WDA_MONITOR (0x01)
            if (!::SetWindowDisplayAffinity(hw, 0x00000011U)) ::SetWindowDisplayAffinity(hw, 0x00000001U);
        }
    }

    DVoid* hIconBig = NULL;
    DVoid* hIconSml = NULL;
    DWebShellWin::ApplyDefaultIcon(&win, &hIconBig, &hIconSml);

    win.SetBackColor(cfg.backColorRGB);
    win.SetPaintCallback(_WinAppOnResized, &rt);
    DInt32 minW = (DInt32)((cfg.minWidth > 0 ? cfg.minWidth : 900) * ui);
    DInt32 minH = (DInt32)((cfg.minHeight > 0 ? cfg.minHeight : 600) * ui);
    win.SetMinSize(minW, minH);

    if (singleInst.IsPrimary())
    {
        singleInst.AttachWindow(&win, cfg.onArg, cfg.ud);
    }

    DStringA builtEmbeddedHtml;
    if (cfg.onBuildEmbeddedHtml) builtEmbeddedHtml = cfg.onBuildEmbeddedHtml(cfg.ud);
    DCStr embeddedHtmlPtr = !builtEmbeddedHtml.IsEmpty() ? builtEmbeddedHtml.GetStr() : cfg.embeddedHtml;
    const DBool hasEmbedded = (embeddedHtmlPtr != NULL && embeddedHtmlPtr[0] != '\0');
    DStringA page;
    if (!hasEmbedded)
    {
        page = DWebShellWin::FindPage(cfg.devWebDir, cfg.indexPage);
    }
    else if (cfg.devWebDir != NULL && cfg.devWebDir[0] != '\0')
    {
        // 内嵌模式在 Debug 下只认开发源码树 devWebDir 里的热重载页, 忽略 exe 旁遗留 web/
        DCStr pageName = (cfg.indexPage && cfg.indexPage[0]) ? cfg.indexPage : "index.html";
        DStringA devPage = DPath::Join(DStringA(cfg.devWebDir), DStringA(pageName));
        if (DWebShellWin::Exists(devPage)) page = devPage;
    }
    if (!page.IsEmpty())
        rt.expectedUrl = DWebShellWin::ToFileUrl(page);
    else if (hasEmbedded && cfg.secureVirtualOrigin && cfg.secureVirtualOrigin[0])
        rt.expectedUrl = DStringA(cfg.secureVirtualOrigin);

    DWebView web;
    rt.web = &web;
    host.Attach(&win, &web, false, _WinAppOnQuit, &rt);
    web.SetReadyFn(_WinAppOnReady, &rt);
    web.SetDevTools(devTools);
    web.SetNonPersistentDataStore(cfg.nonPersistentWebData);
    web.SetAllowExternalDrop(cfg.allowExternalDrop);
    if (cfg.customNavFn)
    {
        web.SetNavFn(cfg.customNavFn, cfg.customNavUd);
    }
    else if (cfg.lockLocalNavigation && (!rt.expectedUrl.IsEmpty() || hasEmbedded))
    {
        web.SetNavFn(_WinAppDefaultNavLock, &rt);
    }

    if (cfg.onBind) cfg.onBind(&web, &host, cfg.ud);

    if (!web.Create(&win))
    {
        DPrintf("DWebView create failed: %s\n", web.GetLastError().GetStr());
        win.SetPaintCallback(NULL, NULL);
        if (cfg.onShutdown) cfg.onShutdown(cfg.ud);
        DWebShellBase::Shutdown();
        host.Detach();
        singleInst.Release();
        DWebShellWin::DestroyIcons(hIconBig, hIconSml);
        builtEmbeddedHtml.Empty();
        DThread::ClearThreadData();
        if (cfg.initNet) DNet::UnInit();
        ::OleUninitialize();
        return 3;
    }

    if (!firstArg.IsEmpty() && cfg.onArg) cfg.onArg(firstArg.GetStr(), cfg.ud);

    DInt64 t0 = (DInt64)DBaseAPI::MonotonicMs();
    DInt64 navMs = t0;
    DInt64 lastFrameMs = t0;
    DBool navigated = false;
    DBool shotFired = false;
    DInt32 lastW = 0, lastH = 0;
    const DInt32 shotDelay = (cfg.shotDelayMs > 0) ? cfg.shotDelayMs : 2500;
    const DInt32 showFallback = (cfg.showFallbackMs > 0) ? cfg.showFallbackMs : 4000;

    while (!rt.quit && win.IsAlive())
    {
        if (DWebShellWin::PumpMessages()) rt.quit = true;
        DUIEvent e;
        while (win.PollEvent(&e))
        {
            if (e.type == DUI_EVT_CLOSE)
                rt.quit = true;
            else if (e.type == DUI_EVT_FILE_DROP && cfg.onFileDrop && !e.path.IsEmpty())
                cfg.onFileDrop(e.path.GetStr(), cfg.ud);
            else if (web.IsUsingDlpBackend())
                web.DispatchDlpEvent(e);
        }

        DWebShellWin::FollowWindow(&win, &web, &lastW, &lastH);
        DCStr htmlFallback = hasEmbedded ? embeddedHtmlPtr : cfg.missingHtml;
        if (!navigated && rt.ready && page.IsEmpty() && hasEmbedded && cfg.secureVirtualOrigin &&
            cfg.secureVirtualOrigin[0])
        {
            navigated = true;
            web.LoadHTMLWithOrigin(embeddedHtmlPtr, cfg.secureVirtualOrigin);
            navMs = (DInt64)DBaseAPI::MonotonicMs();
        }
        else if (DWebShellWin::NavigateOnce(&web, rt.ready, &navigated, page, htmlFallback))
        {
            navMs = (DInt64)DBaseAPI::MonotonicMs();
        }

        if (cfg.onTick) cfg.onTick(&web, rt.ready, cfg.ud);

        if (web.IsUsingDlpBackend())
        {
            DInt64 nowMs = (DInt64)DBaseAPI::MonotonicMs();
            DInt32 dt = (DInt32)(nowMs - lastFrameMs);
            lastFrameMs = nowMs;
            web.PumpDlpFrame(dt > 0 ? dt : 16);
        }

        if (!shotPath.IsEmpty() && navigated && !shotFired && (DInt64)DBaseAPI::MonotonicMs() - navMs > shotDelay)
        {
            shotFired = true;
            DWebShellWin::TakeShotAndQuit(&web, shotPath.GetStr(), &rt.quit);
        }

        if (!host.IsShown() && (DInt64)DBaseAPI::MonotonicMs() - t0 > showFallback)
        {
            host.PageReady();
            if (savedMax) win.Maximize();
        }

        DBaseAPI::SleepMs(8);
    }

    if (cfg.placementRegSubkey && cfg.placementRegSubkey[0] && shotPath.IsEmpty() && win.IsAlive())
    {
        DWebShellWin::SaveWindowPlacement(&win, cfg.placementRegSubkey);
    }

    // 严格遵守 A+ §6.2 析构顺序
    win.SetPaintCallback(NULL, NULL);
    if (cfg.onShutdown) cfg.onShutdown(cfg.ud);
    DWebShellBase::Shutdown();
    web.Destroy();
    host.Detach();
    singleInst.Release();
    DWebShellWin::DestroyIcons(hIconBig, hIconSml);
    builtEmbeddedHtml.Empty();
    DThread::ClearThreadData();
    if (cfg.initNet) DNet::UnInit();
    ::OleUninitialize();
    return 0;
}

#elif !defined(BUILD_FOR_MAC) && !defined(BTCWIT_LINUX_GTK_WEBKIT)

namespace
{
struct _LinuxAppRuntime
{
    DUIWindow* win;
    DWebView* web;
    DBool ready;
    DBool quit;
    DStringA expectedUrl;
};

static DBool _LinuxFileExists(const DStringA& p)
{
    if (p.IsEmpty()) return false;
    DFile f;
    if (!f.OpenFileRead(p.GetStr())) return false;
    f.Close();
    return true;
}

static DStringA _LinuxToFileUrl(const DStringA& path)
{
    DStringA u("file://");
    DCStr s = path.GetStr();
    if (s[0] != '/') u += "/";
    static const DChar hex[] = "0123456789ABCDEF";
    for (DInt32 i = 0; s[i]; ++i)
    {
        DByte c = (DByte)s[i];
        DBool keep = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '/' ||
                     c == '-' || c == '_' || c == '.' || c == '~';
        if (keep)
        {
            DChar b[2] = { (DChar)c, 0 };
            u += b;
        }
        else
        {
            DChar b[4] = { '%', hex[c >> 4], hex[c & 15], 0 };
            u += b;
        }
    }
    return u;
}

static DVoid _LinuxAppOnReady(DBool ok, DVoid* ud)
{
    _LinuxAppRuntime* rt = (_LinuxAppRuntime*)ud;
    if (rt) rt->ready = ok;
}

static DVoid _LinuxAppOnQuit(DVoid* ud)
{
    _LinuxAppRuntime* rt = (_LinuxAppRuntime*)ud;
    if (rt) rt->quit = true;
}

static DBool _LinuxAppDefaultNavLock(DCStr utf8Url, DVoid* ud)
{
    _LinuxAppRuntime* rt = (_LinuxAppRuntime*)ud;
    DCStr exp = rt ? rt->expectedUrl.GetStr() : NULL;
    return !DWebShellApp::IsAllowedLocalNavUrl(utf8Url, exp);
}
}  // namespace

DInt32 DWebShellApp::Run(DInt32 argc, char** argv, const DWebShellAppConfig& cfg)
{
    DMemAlloc::Init();
    DThread::Init();
    Dream::Init();
    if (cfg.initNet) DNet::Init();

    if (cfg.onInit && !cfg.onInit(argc, argv, cfg.ud))
    {
        DThread::ClearThreadData();
        if (cfg.initNet) DNet::UnInit();
        return 1;
    }

    DBool devTools = false;
    DBool useDlpEngine = false;
    DBool forceNativeEngine = false;
    DStringA shotPath;
    DStringA firstArg;

    for (DInt32 i = 1; i < argc; ++i)
    {
        if (DStdLib::strcmp(argv[i], "--devtools") == 0)
        {
#if defined(_DEBUG) || defined(DEBUG)
            devTools = true;
#else
            if (!cfg.disableDevToolsInRelease) devTools = true;
#endif
        }
        else if (DStdLib::strcmp(argv[i], "--dlp-engine") == 0)
        {
            useDlpEngine = true;
        }
        else if (DStdLib::strcmp(argv[i], "--native-engine") == 0)
        {
            forceNativeEngine = true;
        }
        else if (DStdLib::strcmp(argv[i], "--shot") == 0)
        {
            DCStr defShot = (cfg.defaultShotFile && cfg.defaultShotFile[0]) ? cfg.defaultShotFile : "shot.png";
            shotPath = DStringA((i + 1 < argc) ? argv[++i] : defShot);
        }
        else if (DStdLib::strcmp(argv[i], "--selftest") == 0)
        {
            DInt32 rc = 0;
            if (cfg.onSelfTest)
            {
                DCStr defRep =
                    (cfg.defaultSelfTestFile && cfg.defaultSelfTestFile[0]) ? cfg.defaultSelfTestFile : "selftest.txt";
                DCStr rep = (i + 1 < argc && argv[i + 1][0] != '-') ? argv[++i] : defRep;
                rc = cfg.onSelfTest(rep, cfg.ud);
            }
            DThread::ClearThreadData();
            if (cfg.initNet) DNet::UnInit();
            return rc;
        }
        else if (firstArg.IsEmpty() && argv[i][0] != '-')
        {
            firstArg = DStringA(argv[i]);
        }
    }

    if (useDlpEngine)
        DWebView::SetDefaultBackendMode(DWEB_BACKEND_DLP);
    else if (forceNativeEngine)
        DWebView::SetDefaultBackendMode(DWEB_BACKEND_NATIVE);

    if (!DWebView::IsAvailable())
    {
        DPrintf("DWebView not available on this platform.\n");
        DThread::ClearThreadData();
        if (cfg.initNet) DNet::UnInit();
        return 2;
    }

    _LinuxAppRuntime rt;
    rt.win = NULL;
    rt.web = NULL;
    rt.ready = false;
    rt.quit = false;

    DWebShellDefaultHost host;
    if (cfg.onPreWindowBind) cfg.onPreWindowBind(NULL, &host, cfg.ud);

    DUIWindow win;
    DUIWindow* winPtr = NULL;
    DCStr titleKey = (cfg.appName && cfg.appName[0]) ? cfg.appName : "DreamApp";
    DCStr title = D_TR(titleKey);
    DInt32 initW = (cfg.width > 0) ? cfg.width : 1280;
    DInt32 initH = (cfg.height > 0) ? cfg.height : 800;
    if (win.Create(DStringA(title), initW, initH, DUI_WIN_GL | DUI_WIN_RESIZABLE))
    {
        winPtr = &win;
        rt.win = winPtr;
        win.SetBackColor(cfg.backColorRGB);
        win.SetMinSize((cfg.minWidth > 0) ? cfg.minWidth : 900, (cfg.minHeight > 0) ? cfg.minHeight : 600);
    }
    else if (shotPath.IsEmpty())
    {
        DPrintf("DUIWindow create failed on Linux (no display).\n");
        if (cfg.onShutdown) cfg.onShutdown(cfg.ud);
        DWebShellBase::Shutdown();
        DThread::ClearThreadData();
        if (cfg.initNet) DNet::UnInit();
        return 1;
    }

    DCStr pageName = (cfg.indexPage && cfg.indexPage[0]) ? cfg.indexPage : "index.html";
    DStringA builtEmbeddedHtml;
    if (cfg.onBuildEmbeddedHtml) builtEmbeddedHtml = cfg.onBuildEmbeddedHtml(cfg.ud);
    DCStr embeddedHtmlPtr = !builtEmbeddedHtml.IsEmpty() ? builtEmbeddedHtml.GetStr() : cfg.embeddedHtml;
    const DBool hasEmbedded = (embeddedHtmlPtr != NULL && embeddedHtmlPtr[0] != '\0');
    DStringA page;
    if (cfg.devWebDir && cfg.devWebDir[0])
    {
        DStringA devPage = DPath::Join(DStringA(cfg.devWebDir), DStringA(pageName));
        if (_LinuxFileExists(devPage)) page = devPage;
    }
    if (page.IsEmpty() && !hasEmbedded)
    {
        DStringA rel("web/");
        rel += pageName;
        DStringA exePage = DPath::Join(DPath::GetExeDir(), rel);
        if (_LinuxFileExists(exePage)) page = exePage;
    }
    if (!page.IsEmpty()) rt.expectedUrl = _LinuxToFileUrl(page);

    DWebView web;
    rt.web = &web;
    host.Attach(winPtr, &web, false, _LinuxAppOnQuit, &rt);
    web.SetReadyFn(_LinuxAppOnReady, &rt);
    web.SetDevTools(devTools);
    web.SetNonPersistentDataStore(cfg.nonPersistentWebData);
    web.SetAllowExternalDrop(cfg.allowExternalDrop);
    if (cfg.customNavFn)
        web.SetNavFn(cfg.customNavFn, cfg.customNavUd);
    else if (cfg.lockLocalNavigation && (!rt.expectedUrl.IsEmpty() || hasEmbedded))
        web.SetNavFn(_LinuxAppDefaultNavLock, &rt);

    if (cfg.onBind) cfg.onBind(&web, &host, cfg.ud);

    if (!web.Create(winPtr))
    {
        DPrintf("DWebView create failed: %s\n", web.GetLastError().GetStr());
        if (cfg.onShutdown) cfg.onShutdown(cfg.ud);
        DWebShellBase::Shutdown();
        host.Detach();
        builtEmbeddedHtml.Empty();
        DThread::ClearThreadData();
        if (cfg.initNet) DNet::UnInit();
        return 3;
    }
    web.SetBounds(0, 0, initW, initH);

    if (!firstArg.IsEmpty() && cfg.onArg) cfg.onArg(firstArg.GetStr(), cfg.ud);

    if (!page.IsEmpty())
    {
        web.Navigate(rt.expectedUrl.GetStr());
    }
    else
    {
        DCStr htmlFallback = hasEmbedded ? embeddedHtmlPtr : cfg.missingHtml;
        web.LoadHTML(htmlFallback ? htmlFallback
                                  : "<body style='font:14px sans-serif;padding:40px'>web/index.html not found</body>");
    }

    if (!shotPath.IsEmpty() && winPtr == NULL)
    {
        for (DInt32 step = 0; step < 5; ++step)
        {
            if (cfg.onTick) cfg.onTick(&web, rt.ready, cfg.ud);
            web.PumpDlpFrame(16);
        }
        web.CapturePng(shotPath.GetStr(), NULL, NULL);
    }
    else if (winPtr != NULL)
    {
        win.Show();
        DInt64 lastFrameMs = (DInt64)DBaseAPI::MonotonicMs();
        DInt64 navMs = lastFrameMs;
        DBool shotFired = false;
        const DInt32 shotDelay = (cfg.shotDelayMs > 0) ? cfg.shotDelayMs : 1200;
        while (!rt.quit && win.IsAlive())
        {
            DUIEvent e;
            while (win.PollEvent(&e))
            {
                if (e.type == DUI_EVT_CLOSE)
                    rt.quit = true;
                else if (e.type == DUI_EVT_FILE_DROP && cfg.onFileDrop && !e.path.IsEmpty())
                    cfg.onFileDrop(e.path.GetStr(), cfg.ud);
                else if (web.IsUsingDlpBackend())
                    web.DispatchDlpEvent(e);
            }
            if (cfg.onTick) cfg.onTick(&web, rt.ready, cfg.ud);
            DInt64 nowMs = (DInt64)DBaseAPI::MonotonicMs();
            DInt32 dt = (DInt32)(nowMs - lastFrameMs);
            lastFrameMs = nowMs;
            web.PumpDlpFrame(dt > 0 ? dt : 16);

            if (!shotPath.IsEmpty() && !shotFired && nowMs - navMs > shotDelay)
            {
                shotFired = true;
                web.CapturePng(shotPath.GetStr(), NULL, NULL);
                rt.quit = true;
            }
            DBaseAPI::SleepMs(16);
        }
    }

    if (cfg.onShutdown) cfg.onShutdown(cfg.ud);
    DWebShellBase::Shutdown();
    web.Destroy();
    host.Detach();
    builtEmbeddedHtml.Empty();
    DThread::ClearThreadData();
    if (cfg.initNet) DNet::UnInit();
    return 0;
}

#endif
