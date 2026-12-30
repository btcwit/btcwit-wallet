//
//  DLinuxWebView.cpp -- Native Linux GTK3 + WebKit2GTK 4.1 WebView backend
//
#include "DLinuxWebView.h"

#if defined(BUILD_FOR_LINUX) && defined(BTCWIT_LINUX_GTK_WEBKIT)

#include "Base/DNew.h"
#include "Base/DStdLib.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#include <gtk/gtk.h>
#include <webkit2/webkit2.h>
#pragma GCC diagnostic pop

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"

struct DLinuxWebView::Impl
{
    GtkWidget* parentWin;
    WebKitWebView* webView;
    WebKitUserContentManager* ucm;
    WebKitWebContext* webCtx;
    DLinuxWebView::MessageFn msgFn;
    DVoid* msgUd;
    DLinuxWebView::ReadyFn rdyFn;
    DVoid* rdyUd;
    DLinuxWebView::NavFn navFn;
    DVoid* navUd;
    DBool ready;
    DBool destroyed;
    DBool devTools;
    DBool nonPersistent;
    DBool allowExtDrop;
    DStringA lastError;

    Impl()
        : parentWin(NULL),
          webView(NULL),
          ucm(NULL),
          webCtx(NULL),
          msgFn(NULL),
          msgUd(NULL),
          rdyFn(NULL),
          rdyUd(NULL),
          navFn(NULL),
          navUd(NULL),
          ready(false),
          destroyed(false),
          devTools(false),
          nonPersistent(false),
          allowExtDrop(false)
    {
    }
};

namespace
{
static void _OnScriptMessage(WebKitUserContentManager*, WebKitJavascriptResult* res, gpointer ud)
{
    DLinuxWebView::Impl* impl = (DLinuxWebView::Impl*)ud;
    if (!impl || impl->destroyed || !impl->msgFn || !res) return;
    JSCValue* val = webkit_javascript_result_get_js_value(res);
    if (!val || !jsc_value_is_string(val)) return;
    gchar* utf8 = jsc_value_to_string(val);
    if (utf8)
    {
        impl->msgFn(utf8, impl->msgUd);
        g_free(utf8);
    }
}

static gboolean _OnDecidePolicy(WebKitWebView*, WebKitPolicyDecision* decision, WebKitPolicyDecisionType type,
                                gpointer ud)
{
    DLinuxWebView::Impl* impl = (DLinuxWebView::Impl*)ud;
    if (!impl || impl->destroyed || !decision) return FALSE;
    if (type == WEBKIT_POLICY_DECISION_TYPE_NEW_WINDOW_ACTION)
    {
        webkit_policy_decision_ignore(decision);
        return TRUE;
    }
    if (type == WEBKIT_POLICY_DECISION_TYPE_NAVIGATION_ACTION)
    {
        WebKitNavigationPolicyDecision* navDec = WEBKIT_NAVIGATION_POLICY_DECISION(decision);
        WebKitNavigationAction* action = webkit_navigation_policy_decision_get_navigation_action(navDec);
        WebKitURIRequest* req = action ? webkit_navigation_action_get_request(action) : NULL;
        const gchar* uri = req ? webkit_uri_request_get_uri(req) : NULL;
        if (impl->navFn && uri && impl->navFn(uri, impl->navUd))
        {
            webkit_policy_decision_ignore(decision);
            return TRUE;
        }
    }
    return FALSE;
}

static gboolean _OnContextMenu(WebKitWebView*, WebKitContextMenu*, GdkEvent*, WebKitHitTestResult*, gpointer ud)
{
    DLinuxWebView::Impl* impl = (DLinuxWebView::Impl*)ud;
    if (impl && impl->devTools) return FALSE;
    return TRUE;
}

struct _LinuxUiTask
{
    DVoid (*fn)(DVoid*);
    DVoid* ud;
};

static gboolean _RunLinuxUiTask(gpointer data)
{
    _LinuxUiTask* task = (_LinuxUiTask*)data;
    if (task && task->fn) task->fn(task->ud);
    delete task;
    return G_SOURCE_REMOVE;
}
}  // namespace

DBool _DLinuxWebViewPostUiTask(DVoid (*fn)(DVoid*), DVoid* ud)
{
    if (!fn) return false;
    _LinuxUiTask* task = ::new (DNewNothrow) _LinuxUiTask();
    if (!task) return false;
    task->fn = fn;
    task->ud = ud;
    g_idle_add(_RunLinuxUiTask, task);
    return true;
}

DBool _DLinuxGtkSetClipboardText(DCStr utf8)
{
    if (!gdk_display_get_default()) return false;
    GtkClipboard* cb = gtk_clipboard_get(GDK_SELECTION_CLIPBOARD);
    if (!cb) return false;
    gtk_clipboard_set_text(cb, utf8 ? utf8 : "", -1);
    gtk_clipboard_store(cb);
    return true;
}

DBool _DLinuxGtkGetClipboardText(DStringA& out)
{
    out.Empty();
    if (!gdk_display_get_default()) return false;
    GtkClipboard* cb = gtk_clipboard_get(GDK_SELECTION_CLIPBOARD);
    if (!cb) return false;
    gchar* txt = gtk_clipboard_wait_for_text(cb);
    if (!txt) return true;
    out = DStringA(txt);
    g_free(txt);
    return true;
}

DLinuxWebView::DLinuxWebView()
{
    m_impl = ::new (DNewNothrow) Impl();
}

DLinuxWebView::~DLinuxWebView()
{
    Destroy();
    delete m_impl;
    m_impl = NULL;
}

DBool DLinuxWebView::IsRuntimeAvailable()
{
    return true;
}

DStringA DLinuxWebView::GetRuntimeVersion()
{
    char buf[64];
    DStdLib::snprintf(buf, (DInt32)sizeof(buf), "WebKitGTK %u.%u.%u", webkit_get_major_version(),
                      webkit_get_minor_version(), webkit_get_micro_version());
    return DStringA(buf);
}

DBool DLinuxWebView::Create(DVoid* parentGtkWindow, DCStr, DCStr bootstrapJs)
{
    if (!m_impl) return false;
    if (!parentGtkWindow)
    {
        m_impl->lastError = DStringA("null parent GtkWindow");
        return false;
    }

    Destroy();
    m_impl->destroyed = false;
    m_impl->parentWin = GTK_WIDGET(parentGtkWindow);

    m_impl->ucm = webkit_user_content_manager_new();
    if (!m_impl->ucm)
    {
        m_impl->lastError = DStringA("failed to allocate WebKitUserContentManager");
        return false;
    }
    webkit_user_content_manager_register_script_message_handler(m_impl->ucm, "dream");
    g_signal_connect(m_impl->ucm, "script-message-received::dream", G_CALLBACK(_OnScriptMessage), m_impl);

    if (bootstrapJs && bootstrapJs[0])
    {
        WebKitUserScript* script = webkit_user_script_new(bootstrapJs, WEBKIT_USER_CONTENT_INJECT_TOP_FRAME,
                                                          WEBKIT_USER_SCRIPT_INJECT_AT_DOCUMENT_START, NULL, NULL);
        if (script)
        {
            webkit_user_content_manager_add_script(m_impl->ucm, script);
            webkit_user_script_unref(script);
        }
    }

    if (m_impl->nonPersistent)
    {
        m_impl->webCtx = webkit_web_context_new_ephemeral();
    }
    else
    {
        m_impl->webCtx = webkit_web_context_get_default();
        if (m_impl->webCtx) g_object_ref(m_impl->webCtx);
    }

    GtkWidget* wvWidget = GTK_WIDGET(
        g_object_new(WEBKIT_TYPE_WEB_VIEW, "web-context", m_impl->webCtx, "user-content-manager", m_impl->ucm, NULL));
    if (!wvWidget)
    {
        m_impl->lastError = DStringA("failed to create WebKitWebView");
        Destroy();
        return false;
    }
    m_impl->webView = WEBKIT_WEB_VIEW(wvWidget);

    WebKitSettings* settings = webkit_web_view_get_settings(m_impl->webView);
    if (settings)
    {
        webkit_settings_set_enable_javascript(settings, TRUE);
        webkit_settings_set_enable_developer_extras(settings, m_impl->devTools ? TRUE : FALSE);
        webkit_settings_set_allow_file_access_from_file_urls(settings, FALSE);
        webkit_settings_set_allow_universal_access_from_file_urls(settings, FALSE);
    }

    GdkRGBA bg = { 11.0 / 255.0, 17.0 / 255.0, 32.0 / 255.0, 1.0 };
    webkit_web_view_set_background_color(m_impl->webView, &bg);

    g_signal_connect(m_impl->webView, "decide-policy", G_CALLBACK(_OnDecidePolicy), m_impl);
    g_signal_connect(m_impl->webView, "context-menu", G_CALLBACK(_OnContextMenu), m_impl);

    gtk_container_add(GTK_CONTAINER(m_impl->parentWin), wvWidget);
    gtk_widget_show(wvWidget);

    m_impl->ready = true;
    if (m_impl->rdyFn) m_impl->rdyFn(true, m_impl->rdyUd);
    return true;
}

DVoid DLinuxWebView::Destroy()
{
    if (!m_impl) return;
    m_impl->destroyed = true;
    m_impl->ready = false;
    if (m_impl->ucm)
    {
        g_signal_handlers_disconnect_by_data(m_impl->ucm, m_impl);
        webkit_user_content_manager_unregister_script_message_handler(m_impl->ucm, "dream");
        g_object_unref(m_impl->ucm);
        m_impl->ucm = NULL;
    }
    if (m_impl->webView)
    {
        g_signal_handlers_disconnect_by_data(m_impl->webView, m_impl);
        m_impl->webView = NULL;
    }
    if (m_impl->webCtx)
    {
        g_object_unref(m_impl->webCtx);
        m_impl->webCtx = NULL;
    }
    m_impl->parentWin = NULL;
}

DBool DLinuxWebView::IsReady() const
{
    return m_impl ? m_impl->ready : false;
}

DVoid DLinuxWebView::SetBounds(DInt32, DInt32, DInt32, DInt32)
{
    // GtkWindow automatically resizes its single WebKitWebView child widget.
}

DVoid DLinuxWebView::Navigate(DCStr utf8Url)
{
    if (!m_impl || !m_impl->webView || !utf8Url || !utf8Url[0]) return;
    webkit_web_view_load_uri(m_impl->webView, utf8Url);
}

DVoid DLinuxWebView::NavigateToString(DCStr utf8Html)
{
    if (!m_impl || !m_impl->webView) return;
    webkit_web_view_load_html(m_impl->webView, utf8Html ? utf8Html : "", "about:blank");
}

DVoid DLinuxWebView::NavigateToHtmlAtOrigin(DCStr utf8Html, DCStr secureOriginUrl)
{
    if (!m_impl || !m_impl->webView) return;
    DCStr baseUri = (secureOriginUrl && secureOriginUrl[0]) ? secureOriginUrl : "about:blank";
    webkit_web_view_load_html(m_impl->webView, utf8Html ? utf8Html : "", baseUri);
}

DVoid DLinuxWebView::Eval(DCStr utf8Js)
{
    if (!m_impl || !m_impl->webView || !utf8Js || !utf8Js[0]) return;
#if WEBKIT_CHECK_VERSION(2, 40, 0)
    webkit_web_view_evaluate_javascript(m_impl->webView, utf8Js, -1, NULL, NULL, NULL, NULL, NULL);
#else
    webkit_web_view_run_javascript(m_impl->webView, utf8Js, NULL, NULL, NULL);
#endif
}

DBool DLinuxWebView::CapturePng(DCStr, CaptureFn, DVoid*)
{
    return false;
}

DVoid DLinuxWebView::SetMessageFn(MessageFn fn, DVoid* ud)
{
    if (!m_impl) return;
    m_impl->msgFn = fn;
    m_impl->msgUd = ud;
}

DVoid DLinuxWebView::SetReadyFn(ReadyFn fn, DVoid* ud)
{
    if (!m_impl) return;
    m_impl->rdyFn = fn;
    m_impl->rdyUd = ud;
}

DVoid DLinuxWebView::SetNavFn(NavFn fn, DVoid* ud)
{
    if (!m_impl) return;
    m_impl->navFn = fn;
    m_impl->navUd = ud;
}

DVoid DLinuxWebView::SetDevTools(DBool on)
{
    if (!m_impl) return;
    m_impl->devTools = on;
    if (m_impl->webView)
    {
        WebKitSettings* settings = webkit_web_view_get_settings(m_impl->webView);
        if (settings) webkit_settings_set_enable_developer_extras(settings, on ? TRUE : FALSE);
    }
}

DVoid DLinuxWebView::SetNonPersistentDataStore(DBool on)
{
    if (!m_impl) return;
    m_impl->nonPersistent = on;
}

DBool DLinuxWebView::SetAllowExternalDrop(DBool allow)
{
    if (!m_impl) return false;
    m_impl->allowExtDrop = allow;
    return true;
}

DVoid* DLinuxWebView::NativeView() const
{
    return m_impl ? (DVoid*)m_impl->webView : NULL;
}

DStringA DLinuxWebView::GetLastError() const
{
    return m_impl ? m_impl->lastError : DStringA();
}

#pragma GCC diagnostic pop

#endif  // BUILD_FOR_LINUX && BTCWIT_LINUX_GTK_WEBKIT
