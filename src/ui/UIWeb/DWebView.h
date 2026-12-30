//
//  DWebView.h
//
//  跨平台门面: 把系统 web 引擎嵌进 DUIWindow, 并在 C++ 与页面 JS 之间架一条
//  "像调普通异步函数"的桥。平台细节在下面这层:
//      Win : DClasses/WinExtra/COM/DWinWebView2   (WebView2 / Chromium)
//      Mac : DClasses/OCBridge/DMacWebView        (WKWebView)
//      其它: 不支持, IsAvailable() 返 false, caller 退回 DreamUI 自绘界面
//
//  页面侧 (bootstrap 自动注入, 不需要页面 import 任何东西):
//      const r = await dream.invoke("echo", { n: 42 });   // → Promise
//      dream.on("tick", d => { ... });                    // ← C++ 主动推
//
//  C++ 侧:
//      web.Bind("echo", [](DCStr argsJson, DWebReply rep, DVoid*) {
//          rep.Resolve("{\"n\":42}");
//      }, NULL);
//      web.Emit("tick", "{\"t\":123}");
//
//  报文:
//      JS →C++  {"t":"req","id":N,"m":"名字","a":{...}}
//      C++→JS   {"t":"res","id":N,"r":{...}}
//               {"t":"err","id":N,"c":"错误码","e":"给人看的"}
//               {"t":"evt","n":"事件名","d":{...}}
//
//  M1 的范围与不做的:
//    - 参数/返回值目前是**原始 JSON 字符串**。结构化访问器 (走 DJson) 是下一步。
//    - DWebReply 目前只能在 UI 线程兑现。跨线程延迟兑现是 M2 —— 在那之前
//      handler 里别做重活, 否则会卡界面。
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"

class DUIWindow;
class DWebView;
class DLPWebView;
struct DUIEvent;

enum DWebBackendMode
{
    DWEB_BACKEND_AUTO =
        0,  // 默认: Win/Mac 优先原生 WebView2/WKWebView，不可用时回退 DLPWebView；Linux 自动走 DLPWebView
    DWEB_BACKEND_NATIVE = 1,  // 强制仅使用系统原生引擎 (WebView2 / WKWebView)
    DWEB_BACKEND_DLP = 2      // 强制使用自研跨平台 DLPWebView 内核 (零 WebView2/WKWebView 依赖)
};


// 一次调用的"答复凭据"。只能兑现一次; 没兑现就析构 → 自动回 EDROPPED,
// 免得页面那边的 Promise 永远悬着 (悬着的 await 比报错难查得多)。
class DAPI DWebReply
{
public:
    DWebReply();
    DWebReply(DWebView* owner, DInt64 id);
    DWebReply(const DWebReply& o);
    DWebReply& operator=(const DWebReply& o);
    ~DWebReply();

    DVoid Resolve(DCStr resultJson);                 // {"t":"res",...}
    DVoid ResolveSensitive(DCStr resultJson);        // 同 Resolve, 但安全擦除内部响应与脚本文本缓冲
    DVoid Reject(DCStr code, DCStr message);         // {"t":"err",...}
    DBool IsSettled() const;

private:
    struct Shared;
    Shared* m_s;
};


class DAPI DWebView
{
public:
    typedef DVoid (*InvokeFn)(DCStr argsJson, DWebReply reply, DVoid* ud);
    typedef DVoid (*ReadyFn)(DBool ok, DVoid* ud);
    // 每次导航开始时调一次。返回 true = 拦下这次导航。
    typedef DBool (*NavFn)(DCStr utf8Url, DVoid* ud);

    DWebView();
    ~DWebView();

    // 本机能不能用 (Win/Mac 原生引擎或自研 DLPWebView 后端)。false → 退回 DreamUI。
    static DBool IsAvailable();
    static DStringA GetEngineVersion();

    // 后端引擎模式控制 (也可通过环境变量 DREAM_WEBVIEW_ENGINE=dlp|native 或 CLI --dlp-engine 指定)
    static DVoid SetDefaultBackendMode(DWebBackendMode mode);
    static DWebBackendMode GetDefaultBackendMode();
    static DBool WillUseDlpBackend(DWebBackendMode instanceMode = DWEB_BACKEND_AUTO);

    DVoid SetBackendMode(DWebBackendMode mode);
    DWebBackendMode GetBackendMode() const;
    DBool IsUsingDlpBackend() const;
    DLPWebView* GetDlpView() const;
    // DLPWebView 后端模式下的事件派发与每帧渲染推进 (原生模式下为安全空操作)
    DBool DispatchDlpEvent(const DUIEvent& e);
    DVoid PumpDlpFrame(DInt32 elapsedMs = 16);

    // 铺满宿主窗的 client 区。异步 —— 真正可用要等 ReadyFn。
    DBool Create(DUIWindow* host);
    DBool CreateNative(DVoid* nativeHost);
    DVoid Destroy();
    DBool IsReady() const;
    DVoid SetBounds(DInt32 x, DInt32 y, DInt32 w, DInt32 h);

    DVoid Navigate(DCStr url);                       // file:///... 或 app://...
    DVoid LoadHTML(DCStr html);
    DVoid LoadHTMLWithOrigin(DCStr html, DCStr secureOriginUrl);
    DVoid Eval(DCStr js);
    // 整页抓成 PNG 写到 path (自验证/回归截图用; 异步, 完成后 fn(ok, ud) 在 UI 线程被调).
    // 目前只有 Windows 后端 (WebView2 CapturePreview) 有; mac 壳走 DWebShellMac::TakeShotAndQuit. 返 false = 没起来.
    typedef DVoid (*CaptureFn)(DBool ok, DVoid* ud);
    DBool CapturePng(DCStr path, CaptureFn fn, DVoid* ud);

    DVoid Bind(DCStr name, InvokeFn fn, DVoid* ud);  // 只有注册过的名字可被调用
    DVoid Emit(DCStr name, DCStr dataJson);          // C++ → 页面

    DVoid SetReadyFn(ReadyFn fn, DVoid* ud);

    // 拦导航。典型用途是截自定义 scheme —— 比如扫码登录成功页会跳
    // `myapp://callback?token=...`, 截下来就不用注册系统协议,
    // 票据也不出本进程。返回 true 表示这次导航别放行。
    DVoid SetNavFn(NavFn fn, DVoid* ud);
    DVoid SetDevTools(DBool on);
    DVoid SetNonPersistentDataStore(DBool on);

    // 拖文件进来时, 是引擎自己收, 还是让给宿主窗口。
    // 传 false → 宿主窗口收 DUI_EVT_FILE_DROP, 能拿到**绝对路径**;
    // 保持 true → 页面拿到 HTML5 drop, 只有文件名没有路径, 而且默认会把页面
    // 导航到那个文件。要用拖放做事的, 基本都得传 false。
    // 返回 false = 当前 WebView2 Runtime 没有这个能力 (太老)。
    DBool SetAllowExternalDrop(DBool allow);

    // 引擎那个原生 view/窗口。**只给必须直接跟引擎打交道的平台代码用** ——
    // 目前只有 Mac 有 (WKWebView 的 NSView*, 自动化抓图要它); Win 返 NULL。
    // 正常业务不该碰这个: 碰了就等于绕开了上面这套跨平台约定。
    DVoid* NativeView() const;

    DStringA GetLastError() const;
    DBool IsTrustedOrigin() const;

    // 内部: 平台层回调进来的两个入口 (静态回调够不到私有 Impl, 故走公共内部方法,
    // 与 _SendRaw 同一风格。名字带下划线表示"不是给 App 用的")。
    DVoid _SendRaw(DCStr json);
    DVoid _SendRawSensitive(DCStr json);
    DVoid _EvalInternal(DCStr js, DBool sensitive);
    DVoid _FlushAsyncQueue();
    DVoid _OnReady(DBool ok);
    DVoid _OnMessage(DCStr utf8);
    DVoid _OnDlpInvoke(DCStr method, DCStr argsJson, DInt32 reqId);
    DBool _OnNavigate(DCStr utf8Url);

private:
    struct Impl;
    Impl* m_impl;

    D_DISALLOW_COPY_AND_ASSIGN(DWebView)
};
