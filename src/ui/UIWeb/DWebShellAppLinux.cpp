//
//  DWebShellAppLinux.cpp -- Native Linux GTK3 + WebKit2GTK application shell lifecycle
//
#include "DConfig.h"

#if defined(BUILD_FOR_LINUX) && defined(BTCWIT_LINUX_GTK_WEBKIT)

#include "UIWeb/DWebShellApp.h"
#include "Dream.h"
#include "Base/DAPI.h"
#include "Base/DFile.h"
#include "Base/DMemAlloc.h"
#include "Base/DPath.h"
#include "Base/DStdLib.h"
#include "Base/DThread.h"
#include "Component/DI18N.h"
#include "Net/Base/DNet.h"
#include "UICore/DUIShell.h"

#include <fcntl.h>
#include <stdlib.h>
#include <sys/file.h>
#include <unistd.h>

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#include <gtk/gtk.h>
#pragma GCC diagnostic pop

namespace
{
class _LinuxGtkShellHost : public DWebShellDefaultHost
{
public:
    _LinuxGtkShellHost() : m_gtkWin(NULL), m_maximized(false) {}

    DVoid SetGtkWindow(GtkWidget* win)
    {
        m_gtkWin = win;
    }

    DVoid Drag(DInt32) override {}

    DVoid Minimize() override
    {
        if (m_gtkWin) gtk_window_iconify(GTK_WINDOW(m_gtkWin));
    }

    DVoid ToggleMaximize() override
    {
        if (!m_gtkWin) return;
        if (m_maximized)
        {
            gtk_window_unmaximize(GTK_WINDOW(m_gtkWin));
            m_maximized = false;
        }
        else
        {
            gtk_window_maximize(GTK_WINDOW(m_gtkWin));
            m_maximized = true;
        }
    }

    DVoid Close() override
    {
        RequestQuit();
    }

    DVoid PageReady() override
    {
        if (!IsShown() && m_gtkWin)
        {
            MarkShown();
            gtk_widget_show_all(m_gtkWin);
        }
    }

    DBool NativeChrome() override
    {
        return true;
    }

    DVoid SetMaximizedState(DBool m)
    {
        m_maximized = m;
    }

private:
    GtkWidget* m_gtkWin;
    DBool m_maximized;
};

struct _LinuxGtkAppRuntime
{
    GtkWidget* win;
    DWebView* web;
    _LinuxGtkShellHost* host;
    const DWebShellAppConfig* cfg;
    DBool ready;
    DBool quit;
    DStringA expectedUrl;
};

static DVoid _LinuxGtkOnReady(DBool ok, DVoid* ud)
{
    _LinuxGtkAppRuntime* rt = (_LinuxGtkAppRuntime*)ud;
    if (rt) rt->ready = ok;
}

static DVoid _LinuxGtkOnQuit(DVoid* ud)
{
    _LinuxGtkAppRuntime* rt = (_LinuxGtkAppRuntime*)ud;
    if (rt && !rt->quit)
    {
        rt->quit = true;
        if (rt->win) gtk_widget_destroy(rt->win);
    }
}

static DBool _LinuxGtkDefaultNavLock(DCStr utf8Url, DVoid* ud)
{
    _LinuxGtkAppRuntime* rt = (_LinuxGtkAppRuntime*)ud;
    DCStr exp = rt ? rt->expectedUrl.GetStr() : NULL;
    return !DWebShellApp::IsAllowedLocalNavUrl(utf8Url, exp);
}

static void _OnGtkWindowDestroy(GtkWidget*, gpointer ud)
{
    _LinuxGtkAppRuntime* rt = (_LinuxGtkAppRuntime*)ud;
    if (rt)
    {
        rt->quit = true;
        rt->win = NULL;
    }
    gtk_main_quit();
}

static gboolean _OnGtkWindowState(GtkWidget*, GdkEventWindowState* ev, gpointer ud)
{
    _LinuxGtkAppRuntime* rt = (_LinuxGtkAppRuntime*)ud;
    if (rt && rt->host && ev)
    {
        rt->host->SetMaximizedState((ev->new_window_state & GDK_WINDOW_STATE_MAXIMIZED) != 0);
    }
    return FALSE;
}

static gboolean _OnGtkPumpTick(gpointer ud)
{
    _LinuxGtkAppRuntime* rt = (_LinuxGtkAppRuntime*)ud;
    if (!rt || rt->quit) return G_SOURCE_REMOVE;
    if (rt->cfg && rt->cfg->onTick && rt->web)
    {
        rt->cfg->onTick(rt->web, rt->ready, rt->cfg->ud);
    }
    return G_SOURCE_CONTINUE;
}

static gboolean _OnGtkShowFallback(gpointer ud)
{
    _LinuxGtkAppRuntime* rt = (_LinuxGtkAppRuntime*)ud;
    if (rt && !rt->quit && rt->host && !rt->host->IsShown())
    {
        rt->host->PageReady();
    }
    return G_SOURCE_REMOVE;
}

static int _AcquireLinuxSingleInstanceLock(DCStr appKey)
{
    DStringA clean = DUISingleInstance::SanitizeAppKey(appKey);
    if (clean.IsEmpty()) return -1;
    const char* runtimeDir = getenv("XDG_RUNTIME_DIR");
    DStringA lockPath = (runtimeDir && runtimeDir[0] == '/') ? DStringA(runtimeDir) : DStringA("/tmp");
    lockPath += "/.";
    lockPath += clean;
    lockPath += ".lock";
    int fd = open(lockPath.GetStr(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    if (flock(fd, LOCK_EX | LOCK_NB) != 0)
    {
        close(fd);
        return -2;
    }
    return fd;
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

    int lockFd = -1;
    if (cfg.singleInstanceKey && cfg.singleInstanceKey[0])
    {
        lockFd = _AcquireLinuxSingleInstanceLock(cfg.singleInstanceKey);
        if (lockFd == -2)
        {
            DPrintf("Another instance of %s is already running.\n", cfg.appName ? cfg.appName : "BTCWit Wallet");
            DThread::ClearThreadData();
            if (cfg.initNet) DNet::UnInit();
            return 0;
        }
    }

    if (!gtk_init_check(&argc, &argv))
    {
        DPrintf("GTK display initialization failed (no X11/Wayland display available).\n");
        if (lockFd >= 0) close(lockFd);
        if (cfg.onShutdown) cfg.onShutdown(cfg.ud);
        DWebShellBase::Shutdown();
        DThread::ClearThreadData();
        if (cfg.initNet) DNet::UnInit();
        return 1;
    }

    _LinuxGtkAppRuntime rt;
    rt.win = NULL;
    rt.web = NULL;
    rt.host = NULL;
    rt.cfg = &cfg;
    rt.ready = false;
    rt.quit = false;

    _LinuxGtkShellHost host;
    rt.host = &host;
    if (cfg.onPreWindowBind) cfg.onPreWindowBind(NULL, &host, cfg.ud);

    GtkWidget* gtkWin = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    if (!gtkWin)
    {
        if (lockFd >= 0) close(lockFd);
        if (cfg.onShutdown) cfg.onShutdown(cfg.ud);
        DWebShellBase::Shutdown();
        DThread::ClearThreadData();
        if (cfg.initNet) DNet::UnInit();
        return 1;
    }
    rt.win = gtkWin;
    host.SetGtkWindow(gtkWin);

    DCStr titleKey = (cfg.appName && cfg.appName[0]) ? cfg.appName : "BTCWit Wallet";
    DCStr title = D_TR(titleKey);
    gtk_window_set_title(GTK_WINDOW(gtkWin), title);
    gtk_window_set_icon_name(GTK_WINDOW(gtkWin), "btcwit-wallet");
    gtk_window_set_default_size(GTK_WINDOW(gtkWin), (cfg.width > 0) ? cfg.width : 1040,
                                (cfg.height > 0) ? cfg.height : 700);
    gtk_window_set_position(GTK_WINDOW(gtkWin), GTK_WIN_POS_CENTER);

    GdkGeometry geom;
    DStdLib::memset(&geom, 0, sizeof(geom));
    geom.min_width = (cfg.minWidth > 0) ? cfg.minWidth : 820;
    geom.min_height = (cfg.minHeight > 0) ? cfg.minHeight : 560;
    gtk_window_set_geometry_hints(GTK_WINDOW(gtkWin), NULL, &geom, GDK_HINT_MIN_SIZE);

    // Apply dark window background matching the wallet UI so there is no white flash on startup
    {
        GtkCssProvider* css = gtk_css_provider_new();
        if (css)
        {
            char cssBuf[128];
            DStdLib::snprintf(cssBuf, (DInt32)sizeof(cssBuf), "window { background-color: #%06X; }",
                              (unsigned)(cfg.backColorRGB & 0xFFFFFFu));
            gtk_css_provider_load_from_data(css, cssBuf, -1, NULL);
            gtk_style_context_add_provider(gtk_widget_get_style_context(gtkWin), GTK_STYLE_PROVIDER(css),
                                           GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
            g_object_unref(css);
        }
    }

    g_signal_connect(gtkWin, "destroy", G_CALLBACK(_OnGtkWindowDestroy), &rt);
    g_signal_connect(gtkWin, "window-state-event", G_CALLBACK(_OnGtkWindowState), &rt);

    DStringA builtEmbeddedHtml;
    if (cfg.onBuildEmbeddedHtml) builtEmbeddedHtml = cfg.onBuildEmbeddedHtml(cfg.ud);
    DCStr embeddedHtmlPtr = !builtEmbeddedHtml.IsEmpty() ? builtEmbeddedHtml.GetStr() : cfg.embeddedHtml;
    const DBool hasEmbedded = (embeddedHtmlPtr != NULL && embeddedHtmlPtr[0] != '\0');
    if (hasEmbedded && cfg.secureVirtualOrigin && cfg.secureVirtualOrigin[0])
    {
        rt.expectedUrl = DStringA(cfg.secureVirtualOrigin);
    }

    DWebView web;
    rt.web = &web;
    host.Attach(NULL, &web, true, _LinuxGtkOnQuit, &rt);
    web.SetReadyFn(_LinuxGtkOnReady, &rt);
    web.SetDevTools(devTools);
    web.SetNonPersistentDataStore(cfg.nonPersistentWebData);
    web.SetAllowExternalDrop(cfg.allowExternalDrop);
    if (cfg.customNavFn)
    {
        web.SetNavFn(cfg.customNavFn, cfg.customNavUd);
    }
    else if (cfg.lockLocalNavigation && (!rt.expectedUrl.IsEmpty() || hasEmbedded))
    {
        web.SetNavFn(_LinuxGtkDefaultNavLock, &rt);
    }

    if (cfg.onBind) cfg.onBind(&web, &host, cfg.ud);

    if (!web.CreateNative((DVoid*)gtkWin))
    {
        DPrintf("DWebView create failed: %s\n", web.GetLastError().GetStr());
        gtk_widget_destroy(gtkWin);
        if (cfg.onShutdown) cfg.onShutdown(cfg.ud);
        DWebShellBase::Shutdown();
        host.Detach();
        if (lockFd >= 0) close(lockFd);
        builtEmbeddedHtml.Empty();
        DThread::ClearThreadData();
        if (cfg.initNet) DNet::UnInit();
        return 3;
    }

    if (!firstArg.IsEmpty() && cfg.onArg) cfg.onArg(firstArg.GetStr(), cfg.ud);

    DCStr htmlFallback = hasEmbedded ? embeddedHtmlPtr : cfg.missingHtml;
    if (hasEmbedded && cfg.secureVirtualOrigin && cfg.secureVirtualOrigin[0])
    {
        web.LoadHTMLWithOrigin(embeddedHtmlPtr, cfg.secureVirtualOrigin);
    }
    else
    {
        web.LoadHTML(htmlFallback ? htmlFallback
                                  : "<body style='font:14px sans-serif;padding:40px'>Embedded UI not found</body>");
    }

    const guint pumpId = g_timeout_add(16, _OnGtkPumpTick, &rt);
    const guint fallbackMs = (guint)((cfg.showFallbackMs > 0) ? cfg.showFallbackMs : 3000);
    const guint showId = g_timeout_add(fallbackMs, _OnGtkShowFallback, &rt);

    gtk_widget_show_all(gtkWin);
    host.MarkShown();

    gtk_main();

    g_source_remove(pumpId);
    g_source_remove(showId);

    if (cfg.onShutdown) cfg.onShutdown(cfg.ud);
    DWebShellBase::Shutdown();
    web.Destroy();
    host.Detach();
    if (lockFd >= 0) close(lockFd);
    builtEmbeddedHtml.Empty();
    DThread::ClearThreadData();
    if (cfg.initNet) DNet::UnInit();
    return 0;
}

#endif  // BUILD_FOR_LINUX && BTCWIT_LINUX_GTK_WEBKIT
