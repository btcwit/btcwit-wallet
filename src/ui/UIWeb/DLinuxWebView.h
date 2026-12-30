//
//  DLinuxWebView.h -- Native Linux GTK3 + WebKit2GTK WebView backend
//
#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"

#if defined(BUILD_FOR_LINUX) && defined(BTCWIT_LINUX_GTK_WEBKIT)

class DAPI DLinuxWebView
{
public:
    typedef DVoid (*MessageFn)(DCStr utf8, DVoid* ud);
    typedef DVoid (*ReadyFn)(DBool ok, DVoid* ud);
    typedef DBool (*NavFn)(DCStr utf8Url, DVoid* ud);
    typedef DVoid (*CaptureFn)(DBool ok, DVoid* ud);

    DLinuxWebView();
    ~DLinuxWebView();

    static DBool IsRuntimeAvailable();
    static DStringA GetRuntimeVersion();

    DBool Create(DVoid* parentGtkWindow, DCStr userDataDir, DCStr bootstrapJs);
    DVoid Destroy();
    DBool IsReady() const;

    DVoid SetBounds(DInt32 x, DInt32 y, DInt32 w, DInt32 h);
    DVoid Navigate(DCStr utf8Url);
    DVoid NavigateToString(DCStr utf8Html);
    DVoid NavigateToHtmlAtOrigin(DCStr utf8Html, DCStr secureOriginUrl);
    DVoid Eval(DCStr utf8Js);
    DBool CapturePng(DCStr utf8Path, CaptureFn fn, DVoid* ud);

    DVoid SetMessageFn(MessageFn fn, DVoid* ud);
    DVoid SetReadyFn(ReadyFn fn, DVoid* ud);
    DVoid SetNavFn(NavFn fn, DVoid* ud);
    DVoid SetDevTools(DBool on);
    DVoid SetNonPersistentDataStore(DBool on);
    DBool SetAllowExternalDrop(DBool allow);

    DVoid* NativeView() const;
    DStringA GetLastError() const;

    struct Impl;

private:
    Impl* m_impl;

    D_DISALLOW_COPY_AND_ASSIGN(DLinuxWebView)
};

DBool _DLinuxWebViewPostUiTask(DVoid (*fn)(DVoid*), DVoid* ud);
DBool _DLinuxGtkSetClipboardText(DCStr utf8);
DBool _DLinuxGtkGetClipboardText(DStringA& out);

#endif  // BUILD_FOR_LINUX && BTCWIT_LINUX_GTK_WEBKIT
