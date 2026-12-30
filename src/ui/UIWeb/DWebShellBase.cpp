//
//  DWebShellBase.cpp — Window-control RPC bindings for DreamUI WebShell (zero-telemetry edition)
//

#include "DWebShellBase.h"
#include "UIWeb/DWebView.h"
#include "Base/DStdLib.h"
#include "UICore/DUIWindow.h"

DWebShellHost* DWebShellBase::s_shellHost = NULL;

DInt32 DWebShellBase::ParseResizeEdge(DCStr args)
{
    DStringA e;
    DCStr p = args ? DStdLib::strstr(args, "\"edge\":\"") : NULL;
    if (p)
    {
        p += 8;
        for (DInt32 i = 0; p[i] && p[i] != '"' && i < 3; i++)
        {
            DChar b[2] = { p[i], 0 };
            e += b;
        }
    }
    if (e == DStringA("l")) return DUIWindow::DRAG_LEFT;
    if (e == DStringA("r")) return DUIWindow::DRAG_RIGHT;
    if (e == DStringA("t")) return DUIWindow::DRAG_TOP;
    if (e == DStringA("b")) return DUIWindow::DRAG_BOTTOM;
    if (e == DStringA("tl")) return DUIWindow::DRAG_TOPLEFT;
    if (e == DStringA("tr")) return DUIWindow::DRAG_TOPRIGHT;
    if (e == DStringA("bl")) return DUIWindow::DRAG_BOTTOMLEFT;
    if (e == DStringA("br")) return DUIWindow::DRAG_BOTTOMRIGHT;
    return -1;
}

static inline DWebShellHost* _ResolveShellHost(DVoid* ud)
{
    return ud ? (DWebShellHost*)ud : DWebShellBase::s_shellHost;
}

static DVoid _OnDrag(DCStr, DWebReply rep, DVoid* ud)
{
    DWebShellHost* h = _ResolveShellHost(ud);
    if (h) h->Drag(DUIWindow::DRAG_MOVE);
    rep.Resolve("true");
}

static DVoid _OnMin(DCStr, DWebReply rep, DVoid* ud)
{
    DWebShellHost* h = _ResolveShellHost(ud);
    if (h) h->Minimize();
    rep.Resolve("true");
}

static DVoid _OnMax(DCStr, DWebReply rep, DVoid* ud)
{
    DWebShellHost* h = _ResolveShellHost(ud);
    if (h) h->ToggleMaximize();
    rep.Resolve("true");
}

static DVoid _OnClose(DCStr, DWebReply rep, DVoid* ud)
{
    DWebShellHost* h = _ResolveShellHost(ud);
    if (h) h->Close();
    rep.Resolve("true");
}

static DVoid _OnResize(DCStr args, DWebReply rep, DVoid* ud)
{
    DInt32 edge = DWebShellBase::ParseResizeEdge(args);
    if (edge < 0)
    {
        rep.Reject("EBADEDGE", "unknown edge");
        return;
    }
    DWebShellHost* h = _ResolveShellHost(ud);
    if (h) h->Drag(edge);
    rep.Resolve("true");
}

static DVoid _OnPageReady(DCStr, DWebReply rep, DVoid* ud)
{
    DWebShellHost* h = _ResolveShellHost(ud);
    if (h) h->PageReady();
    rep.Resolve("true");
}

static DVoid _OnChrome(DCStr, DWebReply rep, DVoid* ud)
{
    DWebShellHost* h = _ResolveShellHost(ud);
    DBool native = h ? h->NativeChrome() : false;
    rep.Resolve(native ? "{\"native\":true}" : "{\"native\":false}");
}

DVoid DWebShellBase::Shutdown()
{
}

DVoid DWebShellBase::Bind(DWebView* web, DWebShellHost* host, DUInt32 skipMask)
{
    if (!web) return;
    s_shellHost = host;

    web->Bind("win.drag", _OnDrag, host);
    web->Bind("win.min", _OnMin, host);
    if (!(skipMask & SKIP_MAX)) web->Bind("win.max", _OnMax, host);
    web->Bind("win.close", _OnClose, host);
    web->Bind("win.resize", _OnResize, host);
    if (!(skipMask & SKIP_READY)) web->Bind("win.ready", _OnPageReady, host);
    web->Bind("win.chrome", _OnChrome, host);
}
