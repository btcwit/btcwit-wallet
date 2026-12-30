//
//  DWebShellAppMac.mm — DWebShellApp 的 macOS Cocoa / WKWebView 启动与生命周期实现
//

#include "DConfig.h"
#if defined(BUILD_FOR_MAC)

#include "UIWeb/DWebShellApp.h"
#include "Dream.h"
#include "Base/DFile.h"
#include "Base/DMemAlloc.h"
#include "Base/DNew.h"
#include "Base/DPath.h"
#include "Base/DStdLib.h"
#include "Base/DThread.h"
#include "Component/DI18N.h"
#include "Net/Base/DNet.h"
#include "UICore/DUIWindow.h"
#include "UIWeb/DWebShellMac.h"

#import <Cocoa/Cocoa.h>
#import <WebKit/WebKit.h>

namespace
{
struct _MacAppRuntime
{
    DUIWindow* win;
    DWebView* web;
    DWebShellDefaultHost* host;
    const DWebShellAppConfig* cfg;
    DVoid* heartbeat;
    DBool ready;
    DBool shutDown;
    DStringA expectedUrl;
};

static _MacAppRuntime* g_macRt = NULL;

static DVoid _MacAppDoShutdown(_MacAppRuntime* rt)
{
    if (!rt || rt->shutDown) return;
    rt->shutDown = true;
    if (rt->heartbeat)
    {
        DWebShellMac::StopHeartbeat(rt->heartbeat);
        rt->heartbeat = NULL;
    }
    if (rt->win) rt->win->SetPaintCallback(NULL, NULL);
    if (rt->cfg && rt->cfg->onShutdown) rt->cfg->onShutdown(rt->cfg->ud);
    DWebShellBase::Shutdown();
    if (rt->win && rt->win->IsAlive()) rt->win->Hide();
    if (rt->web) rt->web->Destroy();
    if (rt->host) rt->host->Detach();
}

static DVoid _MacAppOnReady(DBool ok, DVoid* ud)
{
    _MacAppRuntime* rt = (_MacAppRuntime*)ud;
    if (rt) rt->ready = ok;
    if (!ok) DPrintf("DWebView: backend failed\n");
}

static DVoid _MacAppOnResized(DVoid* ud)
{
    _MacAppRuntime* rt = (_MacAppRuntime*)ud;
    if (!rt || !rt->win || !rt->web || !rt->ready) return;
    DInt32 w = 0, h = 0;
    rt->win->GetSize(&w, &h);
    if (w > 0 && h > 0) rt->web->SetBounds(0, 0, w, h);
}

static DVoid _MacAppOnQuit(DVoid*)
{
    [NSApp terminate:nil];
}

static DBool _MacAppDefaultNavLock(DCStr utf8Url, DVoid* ud)
{
    _MacAppRuntime* rt = (_MacAppRuntime*)ud;
    DCStr exp = rt ? rt->expectedUrl.GetStr() : NULL;
    return !DWebShellApp::IsAllowedLocalNavUrl(utf8Url, exp);
}

static DVoid _MacAppOnHeartbeat(DVoid* ud)
{
    _MacAppRuntime* rt = (_MacAppRuntime*)ud;
    if (!rt || rt->shutDown) return;
    if (rt->win)
    {
        DUIEvent e;
        while (rt->win->PollEvent(&e))
        {
            if (e.type == DUI_EVT_FILE_DROP && rt->cfg && rt->cfg->onFileDrop && !e.path.IsEmpty())
                rt->cfg->onFileDrop(e.path.GetStr(), rt->cfg->ud);
            else if (rt->web && rt->web->IsUsingDlpBackend())
                rt->web->DispatchDlpEvent(e);
        }
    }
    if (rt->cfg && rt->cfg->onTick && rt->web) rt->cfg->onTick(rt->web, rt->ready, rt->cfg->ud);
    if (rt->web && rt->web->IsUsingDlpBackend()) rt->web->PumpDlpFrame(16);
}
}  // namespace

@interface DWebShellMacDelegate : NSObject <NSApplicationDelegate, NSWindowDelegate>
@end

@implementation DWebShellMacDelegate
- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication*)app
{
    (void)app;
    return YES;
}
- (NSApplicationTerminateReply)applicationShouldTerminate:(NSApplication*)app
{
    (void)app;
    _MacAppDoShutdown(g_macRt);
    return NSTerminateNow;
}
- (BOOL)windowShouldClose:(NSWindow*)sender
{
    (void)sender;
    return YES;
}
- (BOOL)application:(NSApplication*)sender openFile:(NSString*)filename
{
    (void)sender;
    if (g_macRt && g_macRt->cfg && g_macRt->cfg->onArg && filename)
    {
        const char* p = [filename UTF8String];
        if (p && p[0]) g_macRt->cfg->onArg(p, g_macRt->cfg->ud);
        return YES;
    }
    return NO;
}
@end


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
        DPrintf("WebView runtime not available.\n");
        DThread::ClearThreadData();
        if (cfg.initNet) DNet::UnInit();
        return 2;
    }

    DUIWindow* win = ::new (DNewNothrow) DUIWindow();
    if (!win)
    {
        DThread::ClearThreadData();
        if (cfg.initNet) DNet::UnInit();
        return 1;
    }

    DWebShellDefaultHost host;
    if (cfg.onPreWindowBind) cfg.onPreWindowBind(NULL, &host, cfg.ud);

    DCStr titleKey = (cfg.appName && cfg.appName[0]) ? cfg.appName : "DreamApp";
    DCStr title = D_TR(titleKey);
    DInt32 initW = (cfg.width > 0) ? cfg.width : 1280;
    DInt32 initH = (cfg.height > 0) ? cfg.height : 800;
    DUInt32 winFlags = DUI_WIN_FRAMELESS | DUI_WIN_RESIZABLE;
    if (DWebView::WillUseDlpBackend()) winFlags |= DUI_WIN_GL;
    if (!win->Create(DStringA(title), initW, initH, winFlags))
    {
        if (cfg.onShutdown) cfg.onShutdown(cfg.ud);
        DWebShellBase::Shutdown();
        delete win;
        DThread::ClearThreadData();
        if (cfg.initNet) DNet::UnInit();
        return 1;
    }

    _MacAppRuntime rt;
    rt.win = win;
    rt.web = NULL;
    rt.host = &host;
    rt.cfg = &cfg;
    rt.heartbeat = NULL;
    rt.ready = false;
    rt.shutDown = false;
    g_macRt = &rt;

    win->SetBackColor(cfg.backColorRGB);
    win->SetPaintCallback(_MacAppOnResized, &rt);

    DWebShellMacDelegate* delegate = [[DWebShellMacDelegate alloc] init];
    [NSApp setDelegate:delegate];
    NSWindow* nsw = (__bridge NSWindow*)win->NativeHandle();
    [nsw setDelegate:delegate];
    if (cfg.protectScreenCapture && shotPath.IsEmpty())
    {
        [nsw setSharingType:NSWindowSharingNone];
    }
    DFloat br = (DFloat)((cfg.backColorRGB >> 16) & 0xFFU) / 255.0f;
    DFloat bg = (DFloat)((cfg.backColorRGB >> 8) & 0xFFU) / 255.0f;
    DFloat bb = (DFloat)(cfg.backColorRGB & 0xFFU) / 255.0f;
    DWebShellMac::StyleWindow((__bridge DVoid*)nsw, (cfg.minWidth > 0) ? cfg.minWidth : 900,
                              (cfg.minHeight > 0) ? cfg.minHeight : 600, br, bg, bb, cfg.macFrameless);
    if (cfg.macTitlebarDragHeight > 0) win->SetTitlebarDragHeight(cfg.macTitlebarDragHeight);
    DWebShellMac::BuildStandardMenu(title);

    DWebView* web = ::new (DNewNothrow) DWebView();
    if (!web)
    {
        _MacAppDoShutdown(&rt);
        g_macRt = NULL;
        [nsw setDelegate:nil];
        [NSApp setDelegate:nil];
        [delegate release];
        delete win;
        DThread::ClearThreadData();
        if (cfg.initNet) DNet::UnInit();
        return 3;
    }
    rt.web = web;
    host.Attach(win, web, true, _MacAppOnQuit, &rt);

    DCStr pageName = (cfg.indexPage && cfg.indexPage[0]) ? cfg.indexPage : "index.html";
    DStringA builtEmbeddedHtml;
    if (cfg.onBuildEmbeddedHtml) builtEmbeddedHtml = cfg.onBuildEmbeddedHtml(cfg.ud);
    DCStr embeddedHtmlPtr = !builtEmbeddedHtml.IsEmpty() ? builtEmbeddedHtml.GetStr() : cfg.embeddedHtml;
    const DBool hasEmbedded = (embeddedHtmlPtr != NULL && embeddedHtmlPtr[0] != '\0');
    DStringA page;
    if (!hasEmbedded)
    {
        page = DWebShellMac::FindPage(cfg.devWebDir, pageName);
    }
    else if (cfg.devWebDir != NULL && cfg.devWebDir[0] != '\0')
    {
        DStringA devPage = DPath::Join(DStringA(cfg.devWebDir), DStringA(pageName));
        DFile f;
        if (f.OpenFileRead(devPage.GetStr()))
        {
            f.Close();
            page = devPage;
        }
    }
    if (!page.IsEmpty())
        rt.expectedUrl = DWebShellMac::ToFileUrl(page);
    else if (hasEmbedded && cfg.secureVirtualOrigin && cfg.secureVirtualOrigin[0])
        rt.expectedUrl = DStringA(cfg.secureVirtualOrigin);

    web->SetReadyFn(_MacAppOnReady, &rt);
    web->SetDevTools(devTools);
    web->SetNonPersistentDataStore(cfg.nonPersistentWebData);
    web->SetAllowExternalDrop(cfg.allowExternalDrop);
    if (cfg.customNavFn)
    {
        web->SetNavFn(cfg.customNavFn, cfg.customNavUd);
    }
    else if (cfg.lockLocalNavigation && (!rt.expectedUrl.IsEmpty() || hasEmbedded))
    {
        web->SetNavFn(_MacAppDefaultNavLock, &rt);
    }

    if (cfg.onBind) cfg.onBind(web, &host, cfg.ud);

    if (!web->Create(win))
    {
        _MacAppDoShutdown(&rt);
        g_macRt = NULL;
        [nsw setDelegate:nil];
        [NSApp setDelegate:nil];
        [delegate release];
        delete web;
        delete win;
        builtEmbeddedHtml.Empty();
        DThread::ClearThreadData();
        if (cfg.initNet) DNet::UnInit();
        return 3;
    }

    if (!firstArg.IsEmpty() && cfg.onArg) cfg.onArg(firstArg.GetStr(), cfg.ud);

    if (!page.IsEmpty())
    {
        web->Navigate(rt.expectedUrl.GetStr());
    }
    else if (hasEmbedded && cfg.secureVirtualOrigin && cfg.secureVirtualOrigin[0])
    {
        web->LoadHTMLWithOrigin(embeddedHtmlPtr, cfg.secureVirtualOrigin);
    }
    else
    {
        DCStr htmlFallback = hasEmbedded ? embeddedHtmlPtr : cfg.missingHtml;
        web->LoadHTML(htmlFallback ? htmlFallback
                                   : "<body style='background:#0d1117;color:#e6edf3;font:14px "
                                     "-apple-system;padding:40px'>web/index.html not found</body>");
    }

    if (cfg.onTick || cfg.onFileDrop || web->IsUsingDlpBackend())
    {
        rt.heartbeat = DWebShellMac::StartHeartbeat(0.016, 0.005, _MacAppOnHeartbeat, &rt);
    }

    const DDouble fallbackSec = (cfg.showFallbackMs > 0) ? ((DDouble)cfg.showFallbackMs / 1000.0) : 4.0;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(fallbackSec * NSEC_PER_SEC)), dispatch_get_main_queue(),
                   ^{
                       if (g_macRt && !g_macRt->shutDown && g_macRt->host && !g_macRt->host->IsShown())
                       {
                           g_macRt->host->PageReady();
                       }
                   });

    if (!shotPath.IsEmpty())
    {
        const DDouble shotSec = (cfg.shotDelayMs > 0) ? ((DDouble)cfg.shotDelayMs / 1000.0) : 2.5;
        DStringA keepShot = shotPath;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(shotSec * NSEC_PER_SEC)), dispatch_get_main_queue(),
                       ^{
                           if (g_macRt && !g_macRt->shutDown && g_macRt->web)
                           {
                               if (g_macRt->web->IsUsingDlpBackend())
                               {
                                   g_macRt->web->CapturePng(keepShot.GetStr(), NULL, NULL);
                                   [NSApp terminate:nil];
                               }
                               else
                               {
                                   DWebShellMac::TakeShotAndQuit(g_macRt->web, keepShot.GetStr());
                               }
                           }
                       });
    }

    [NSApp run];

    _MacAppDoShutdown(&rt);
    g_macRt = NULL;
    [nsw setDelegate:nil];
    [NSApp setDelegate:nil];
    [delegate release];
    delete web;
    delete win;
    builtEmbeddedHtml.Empty();
    DThread::ClearThreadData();
    if (cfg.initNet) DNet::UnInit();
    return 0;
}

#endif
