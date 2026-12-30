//
//  DUIDialogLinux.cpp — DUIDialog 的 Linux 后端: XDG 桌面门户 (xdg-desktop-portal) 的 FileChooser, 走 D-Bus。
//
//  门户是桌面自带的服务 (GNOME / KDE / XFCE 等都有自己的门户后端), 弹的就是这个桌面自己的原生文件对话框
//  (GNOME 上是 GTK 的, KDE 上是 KDE 的), Flatpak 沙箱里也照样能用。我们不链 GTK / Qt —— 只是在会话总线上
//  调门户, 走自研的 Net/Protocol/DDBus。
//
//  === 协议 (org.freedesktop.portal.FileChooser) ===
//    OpenFile(s 父窗口, s 标题, a{sv} 选项) / SaveFile(同上) → o 请求句柄。结果**不在回复里**, 而是随后在
//    句柄路径上发的 org.freedesktop.portal.Request.Response(u 结果, a{sv} 结果集) 信号: 0 = 选好了, 1 = 用户
//    取消, 2 = 别的原因结束; 结果集的 "uris" (as) 是 file:// URI。
//    句柄路径可预知: /org/freedesktop/portal/desktop/request/<唯一名去掉 ':' 且 '.' 换 '_'>/<handle_token>。
//    **先订阅这个路径的 Response 再发调用** —— 否则门户回得快时信号会在订阅前发出、丢掉 (门户规范原话)。
//    老门户返回的句柄跟预期不一样时再补订一次。
//    选项: handle_token、modal = true、multiple = false、directory = true (选目录)、current_name (保存的建议
//    文件名)、filters = a(sa(us)) —— 每项 (显示名, [(0, "*.png"), …]), 0 表示 glob。
//    父窗口: X11 下 "x11:<窗口号十六进制>", 对话框就摆在它上面、跟它模态; 没有 owner 给空串。
//
//  === 同步 ===
//    本接口是同步的 (同 Win 的 GetOpenFileName、Mac 的 runModal): 调用线程阻塞到用户关掉对话框。等的时候只泵
//    这条 D-Bus 连接, 应用窗口不重画 (Win / Mac 的模态也一样)。没有会话总线 / 没有门户 (连不上、
//    ServiceUnknown) 立刻按"用户取消"返回。
//
//  PickColor: 门户只有"在屏幕上取一个像素的颜色" (Screenshot.PickColor), 没有取色对话框 —— 对不上本接口,
//  仍按取消返回。
//
//  测试钩子 (不进公开头): _DUIDialogSetBusAddress —— 连私有总线 (dreamui_test 自己扮门户)。
//

#include "DConfig.h"
#if defined(BUILD_FOR_LINUX)

#include "DUIDialog.h"
#include "DUIWindow.h"
#include "DUITheme.h"  // DUIColor
#include "Net/Protocol/DDBus.h"
#include "Base/DPath.h"
#include "Base/DStdLib.h"
#include "Base/DProcess.h"

static DStringA _g_dlgBus;  // 测试钩子: 非空就连这个地址

DVoid _DUIDialogSetBusAddress(const char* addr)
{
    _g_dlgBus = addr ? DStringA(addr) : DStringA();
}

static DInt32 _Hex(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// file:///a%20b/c → /a b/c; 不是 file:// 的 (门户对本地文件总给 file://) 返空
static DStringA _UriToPath(const DStringA& uri)
{
    const char* p = uri.GetStr();
    if (DStdLib::strncmp(p, "file://", 7) != 0) return DStringA();
    p += 7;
    if (*p != '/')  // file://host/... : 只认本机 (空主机或 localhost)
    {
        if (DStdLib::strncmp(p, "localhost/", 10) != 0) return DStringA();
        p += 9;
    }
    DStringA out;
    for (; *p; p++)
    {
        if (*p == '%' && _Hex(p[1]) >= 0 && _Hex(p[2]) >= 0)
        {
            out += (DChar)(_Hex(p[1]) * 16 + _Hex(p[2]));
            p += 2;
        }
        else
            out += *p;
    }
    return out;
}

// filter ("Images\0*.png;*.jpg\0All\0*.*\0") → a(sa(us))。"*.*" 写成 "*" (glob 里 "*.*" 要求有点)。
static DVoid _Filters(DDBusWriter& w, const DStringA& filter)
{
    w.BeginArray("(sa(us))");
    const char* p = filter.GetStr();
    DInt32 n = filter.GetDataLength();
    DInt32 i = 0;
    while (i < n)
    {
        DInt32 a = i;
        while (i < n && p[i])
            i++;
        DStringA label(p + a, i - a);
        i++;
        if (i > n || label.IsEmpty()) break;
        DInt32 b = i;
        while (i < n && p[i])
            i++;
        DStringA pats(p + b, i - b);
        i++;
        w.BeginStruct();
        w.String(label);
        w.BeginArray("(us)");
        const char* q = pats.GetStr();
        DInt32 m = pats.GetDataLength();
        DInt32 k = 0;
        while (k <= m)
        {
            DInt32 s = k;
            while (k < m && q[k] != ';')
                k++;
            DStringA g(q + s, k - s);
            g.Trim();
            if (g == "*.*") g = "*";
            if (!g.IsEmpty())
            {
                w.BeginStruct();
                w.UInt32(0);  // 0 = glob, 1 = MIME 类型
                w.String(g);
                w.EndStruct();
            }
            k++;
        }
        w.EndArray();
        w.EndStruct();
    }
    w.EndArray();
}

static DVoid _OptBool(DDBusWriter& w, DCStr key, DBool v)
{
    w.BeginDictEntry();
    w.String(key);
    w.BeginVariant("b");
    w.Bool(v);
    w.EndVariant();
    w.EndDictEntry();
}

static DVoid _OptStr(DDBusWriter& w, DCStr key, const DStringA& v)
{
    w.BeginDictEntry();
    w.String(key);
    w.BeginVariant("s");
    w.String(v);
    w.EndVariant();
    w.EndDictEntry();
}

static DStringA _MatchRule(const DStringA& path)
{
    return DStringA("type='signal',interface='org.freedesktop.portal.Request',member='Response',path='") + path + "'";
}

// 调门户, 等 Response。选好了返路径 (multiple=true 时 '\n' 分隔), 取消 / 没门户 / 出错返空。
static DStringA _Portal(DUIWindow* owner, DCStr method, const DStringA& title, const DStringA& filter, DBool directory,
                        const DStringA& currentName, DBool multiple = false)
{
    DDBusConnection c;
    DBool ok = _g_dlgBus.IsEmpty() ? c.ConnectSession(3000) : c.Connect(_g_dlgBus, 3000);
    if (!ok) return DStringA();

    // 请求句柄的路径: 唯一名 ":1.42" → "1_42"
    static DUInt32 s_seq = 0;
    DStringA token("dream");
    token.Append((DInt32)DProcess::MyPid());
    token += "_";
    token.Append((DInt32)++s_seq);
    DStringA sender;
    DStringA uniq = c.GetUniqueName();
    const char* u = uniq.GetStr();
    for (const char* p = (*u == ':') ? u + 1 : u; *p; p++)
        sender += (*p == '.') ? '_' : *p;
    DStringA handle = DStringA("/org/freedesktop/portal/desktop/request/") + sender + "/" + token;
    if (!c.AddMatch(_MatchRule(handle).GetStr())) return DStringA();

    DStringA parent;
    if (owner)
    {
        DUIWindow::PlatformInternal pi;
        DStdLib::memset(&pi, 0, sizeof(pi));
        owner->GetPlatformInternal(&pi);
        if (pi.win)
        {
            char buf[32];
            DStdLib::snprintf(buf, sizeof(buf), "x11:%llx", (unsigned long long)pi.win);
            parent = buf;
        }
    }

    DDBusMessage call = DDBusMessage::MethodCall("org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop",
                                                 "org.freedesktop.portal.FileChooser", method);
    DDBusWriter w;
    w.String(parent);
    w.String(title);
    w.BeginArray("{sv}");
    _OptStr(w, "handle_token", token);
    _OptBool(w, "modal", true);
    if (DStdLib::strcmp(method, "OpenFile") == 0)
    {
        _OptBool(w, "multiple", multiple);
        if (directory) _OptBool(w, "directory", true);
    }
    if (!currentName.IsEmpty())
    {
        if (currentName.Find('/') >= 0)
        {
            DStringA folder = DPath::GetParent(currentName);
            DStringA base = DPath::GetFileName(currentName);
            if (!base.IsEmpty()) _OptStr(w, "current_name", base);
            if (!folder.IsEmpty())
            {
                w.BeginDictEntry();
                w.String("current_folder");
                w.BeginVariant("ay");
                w.BeginArray("y");
                const char* fp = folder.GetStr();
                DInt32 fn = folder.GetDataLength();
                for (DInt32 fi = 0; fi < fn; fi++)
                    w.Byte((DUInt8)fp[fi]);
                w.Byte(0);
                w.EndArray();
                w.EndVariant();
                w.EndDictEntry();
            }
        }
        else
        {
            _OptStr(w, "current_name", currentName);
        }
    }
    if (!directory && filter.GetDataLength() > 0)
    {
        w.BeginDictEntry();
        w.String("filters");
        w.BeginVariant("a(sa(us))");
        _Filters(w, filter);
        w.EndVariant();
        w.EndDictEntry();
    }
    w.EndArray();
    if (!call.SetBody(w)) return DStringA();
    DDBusMessage reply;
    if (!c.Call(call, &reply, 10000) || reply.type != DDBUS_MSG_METHOD_RETURN) return DStringA();  // 没有门户
    {
        DDBusReader r;
        reply.BodyReader(&r);
        DStringA got;
        if (r.ObjectPath(&got) && !got.IsEmpty() && got != handle)  // 老门户: 句柄不按规矩来, 补订
        {
            handle = got;
            c.AddMatch(_MatchRule(handle).GetStr());
        }
    }
    // 等用户关对话框。不设超时: 用户开着对话框想多久是他的事; 门户 / 总线没了 Read 返 -1 就结束
    for (;;)
    {
        DDBusMessage m;
        DInt32 rr = c.Read(&m, 1000);
        if (rr < 0) return DStringA();
        if (rr == 0) continue;
        if (m.type != DDBUS_MSG_SIGNAL || m.member != "Response" || m.path != handle) continue;
        DDBusReader r;
        m.BodyReader(&r);
        DUInt32 code = 2;
        if (!r.UInt32(&code) || code != 0) return DStringA();  // 1 = 用户取消, 2 = 别的原因
        if (!r.EnterArray()) return DStringA();
        while (r.PeekType() == '{')
        {
            DStringA key;
            if (!r.EnterDictEntry() || !r.String(&key)) return DStringA();
            if (key == "uris")
            {
                DStringA vs;
                if (!r.EnterVariant(&vs) || vs != "as" || !r.EnterArray()) return DStringA();
                if (!multiple)
                {
                    DStringA uri;
                    if (r.PeekType() == 's' && r.String(&uri)) return _UriToPath(uri);
                    return DStringA();
                }
                DStringA joined;
                DStringA uri;
                while (r.PeekType() == 's' && r.String(&uri))
                {
                    DStringA one = _UriToPath(uri);
                    if (!one.IsEmpty())
                    {
                        if (!joined.IsEmpty()) joined += "\n";
                        joined += one;
                    }
                }
                return joined;
            }
            if (!r.Leave()) return DStringA();  // 别的键跳过
        }
        return DStringA();
    }
}

DStringA DUIDialog::OpenFile(DUIWindow* owner, DStringA title, DStringA filter)
{
    return _Portal(owner, "OpenFile", title, filter, false, DStringA(), false);
}

DStringA DUIDialog::OpenFiles(DUIWindow* owner, DStringA title, DStringA filter)
{
    return _Portal(owner, "OpenFile", title, filter, false, DStringA(), true);
}

DStringA DUIDialog::SaveFile(DUIWindow* owner, DStringA title, DStringA filter, DStringA defaultName)
{
    return _Portal(owner, "SaveFile", title, filter, false, defaultName);
}

DStringA DUIDialog::SelectFolder(DUIWindow* owner, DStringA title)
{
    return _Portal(owner, "OpenFile", title, DStringA(), true, DStringA());
}

DVoid DUIDialog::PickColor(DUIWindow*, const DUIColor& initial, DUIColor* out, DBool* ok)
{
    if (out) *out = initial;
    if (ok) *ok = false;
}

#endif  // BUILD_FOR_LINUX
