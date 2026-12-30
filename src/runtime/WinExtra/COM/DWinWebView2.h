//
//  DWinWebView2.h
//
//  纯平台层 (WinExtra/COM): 把系统的 WebView2 (Edge/Chromium) 嵌成一个子窗口。
//  只认 HWND 和裸 UTF-8 字符串回调 —— 不碰 DJson / DUIControl / DreamUI。
//  桥接协议、方法注册表、JSON 编解码都在上层 DreamUI/UIWeb/DWebView 里做,
//  与 DWinDSCamera(原始采集) + RTC::DCamera(建模) 是同一条分工。
//
//  **不引 NuGet 的 WebView2.h, 也不带 WebView2Loader.dll。**
//  运行时定位 + 引擎 DLL 加载 + COM 接口声明全部自研, 见 .cpp 顶部的说明
//  (当初的实测记录: git show 00db69b0c:runtime design notes §4.1)。
//
//  异步: Create() 只是"开始创建", 真正可用要等 ReadyFn 回调 —— 期间调用方必须
//  在跑 Windows 消息循环, 否则回调永远不来。
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"

#if defined(BUILD_FOR_WINDOWS)

class DAPI DWinWebView2
{
public:
    // 页面 postMessage 过来的一条原始字符串 (UTF-8)。
    typedef DVoid (*MessageFn)(DCStr utf8, DVoid* ud);
    // 创建完成; ok=false 表示运行时缺失 / 版本不兼容 —— caller 应退回自绘 UI。
    typedef DVoid (*ReadyFn)(DBool ok, DVoid* ud);
    // 每次导航开始时调一次。返回 true = 拦下这次导航 (页面不会跳过去)。
    typedef DBool (*NavFn)(DCStr utf8Url, DVoid* ud);

    DWinWebView2();
    ~DWinWebView2();

    // 运行时在不在。**不会**加载引擎, 只查注册表 + 文件存在性, 很轻。
    static DBool IsRuntimeAvailable();
    // 运行时版本 (如 "151.0.4129.93"); 没装返空串。
    static DStringA GetRuntimeVersion();

    // 开始创建。parentHwnd 是宿主窗口的 HWND (void* 避免头里出现 windows.h)。
    //   userDataDir: WebView2 的用户数据目录 (UTF-8); 空 → 用 %TEMP%\<exe>_wv2
    //   bootstrapJs: 每个文档创建前注入的脚本 (UTF-8); 可空
    // 返 false = 连启动都没成功 (运行时缺失等), ReadyFn 不会被调。
    DBool Create(DVoid* parentHwnd, DCStr userDataDir, DCStr bootstrapJs);
    DVoid Destroy();
    DBool IsReady() const;

    DVoid SetBounds(DInt32 x, DInt32 y, DInt32 w, DInt32 h);
    DVoid Navigate(DCStr utf8Url);
    DVoid NavigateToString(DCStr utf8Html);
    // 将内嵌 HTML 以本地纯内存安全虚拟源 (如 https://localhost/index.html) 拦截返回,
    // 零磁盘落地、零网络发出, 解锁浏览器 Secure Context (如 getUserMedia 摄像头扫码),
    // 且仅对该安全虚拟源自动授权摄像头权限。
    DVoid NavigateToHtmlAtOrigin(DCStr utf8Html, DCStr secureOriginUrl);
    DVoid Eval(DCStr utf8Js);            // 在页面里跑一段脚本 (C++ → JS 的通道)
    // 整页抓成 PNG 写到 utf8Path (CapturePreview, 异步; 完成后 fn(ok, ud) 在 UI 线程被调). 返 false = 没起来 (引擎未就绪).
    typedef DVoid (*CaptureFn)(DBool ok, DVoid* ud);
    DBool CapturePng(DCStr utf8Path, CaptureFn fn, DVoid* ud);

    DVoid SetMessageFn(MessageFn fn, DVoid* ud);
    DVoid SetReadyFn(ReadyFn fn, DVoid* ud);

    // 拦导航。典型用途是截自定义 scheme (如 myapp://...) —— 引擎处理不了
    // 这类地址, 默认会甩给操作系统去找注册的处理程序; 截下来就不必注册协议,
    // 参数也不出本进程。
    DVoid SetNavFn(NavFn fn, DVoid* ud);
    DVoid SetDevTools(DBool on);         // Release 默认关
    DVoid SetNonPersistentDataStore(DBool on);  // 隔离本次进程专用临时 UDF (Create 前调用生效)

    // 引擎要不要自己处理"从 Explorer 拖进来的文件"。默认 true (引擎处理, 页面拿到
    // HTML5 drop 事件, 但**拿不到真实路径**, 而且默认行为是把页面导航到那个文件)。
    // 传 false 让给宿主窗口 —— 宿主才能通过 WM_DROPFILES 拿到绝对路径。
    // 返回 false = 当前 Runtime 太老没有这个接口 (调用方该自己兜底)。
    DBool SetAllowExternalDrop(DBool allow);
    DBool PostUiTask(DVoid (*fn)(DVoid*), DVoid* ud);

    DStringA GetLastError() const;

    // Impl 是公开的**不透明**类型: .cpp 里那几个 COM 回调对象 (引擎持有、在 UI 线程
    // 回调进来) 需要按名字持有它。放 private 的话它们够不到 —— 这不是设计缺陷,
    // 是 COM 回调必然在类外的结果。外部拿不到定义, 等同不可用。
    struct Impl;

private:
    Impl* m_impl;

    D_DISALLOW_COPY_AND_ASSIGN(DWinWebView2)
};

#endif  // BUILD_FOR_WINDOWS
