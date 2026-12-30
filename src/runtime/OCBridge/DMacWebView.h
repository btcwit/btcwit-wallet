//
//  DMacWebView.h
//
//  Created by BTCWit Contributors for Dream.
//
//  纯平台层 (OCBridge): 把系统的 WKWebView 嵌成宿主 NSWindow 的一个子 view。
//  只认 NSWindow* 和裸 UTF-8 字符串回调 —— 不碰 DJson / DUIControl / DreamUI。
//  桥接协议、方法注册表、JSON 编解码都在上层 DreamUI/UIWeb/DWebView 里做,
//  跟 DWinWebView2(Win) 是同一份分工。
//
//  **零第三方**: WebKit 是系统框架 (跟 MacCamera 走 AVFoundation、DMacAAC 走
//  AudioToolbox 同一条路线), 不 vendoring 任何源, 也不需要装运行时 —— 这一点
//  比 Windows 那边省心: 那边还得自己去注册表里找 WebView2 Runtime。
//
//  与 Windows 后端的四点差异 (写在这儿, 免得上层瞎猜):
//    1. WKWebView 是**同步**创建的, 没有 WebView2 那种"等浏览器进程组起来"的
//       异步阶段。ReadyFn 在 Create() 返回**前**就被调一次, 语义不变 (调完才
//       能用), 但调用方不能指望"先返回再回调"。
//    2. userDataDir 无效。WebKit 的落盘位置由 bundle id 决定
//       (~/Library/WebKit/<bundle-id>), 没有公开 API 能改 —— 传进来的路径直接
//       忽略, 不假装支持。
//    3. SetAllowExternalDrop(false) 靠注销 WKWebView 自己的拖放类型实现: 文件落到宿主窗口的内容视图
//       (DUIWindow 在 mac 上接 Finder 文件, 发 DUI_EVT_FILE_DROP)。
//    4. 加载 file:// 必须显式授权一个可读目录 (见 .mm 里 Navigate 的注释),
//       这是 WKWebView 独有的坑, 已在本层内部处理掉。
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"

#if defined(BUILD_FOR_MAC)

class DAPI DMacWebView
{
public:
    // 页面 postMessage 过来的一条原始字符串 (UTF-8)。
    typedef DVoid (*MessageFn)(DCStr utf8, DVoid* ud);
    // 创建完成; ok=false 表示这台机器起不来 —— caller 应退回自绘 UI。
    typedef DVoid (*ReadyFn)(DBool ok, DVoid* ud);
    // 每次导航开始时调一次。返回 true = 拦下这次导航 (页面不会跳过去)。
    typedef DBool (*NavFn)(DCStr utf8Url, DVoid* ud);

    DMacWebView();
    ~DMacWebView();

    // WebKit 是系统框架, 正常机器上恒 true。留这个接口是为了跟 Win 对齐 ——
    // 上层那句 "IsAvailable() 为假就退回 DreamUI" 两边写法一致。
    static DBool IsRuntimeAvailable();
    // WebKit.framework 的 CFBundleVersion (如 "621.1.15"); 取不到返系统版本。
    static DStringA GetRuntimeVersion();

    // 开始创建。parentNSWindow 是宿主窗口的 NSWindow* (DVoid* 避免头里出现 Cocoa)。
    //   userDataDir: **忽略** (见文件头 2)
    //   bootstrapJs: 每个文档创建前注入的脚本 (UTF-8); 可空
    // 返 false = 没建起来 (parent 为空 / WebKit 缺失), 此时 ReadyFn 不会被调。
    DBool Create(DVoid* parentNSWindow, DCStr userDataDir, DCStr bootstrapJs);
    DVoid Destroy();
    DBool IsReady() const;

    // 宿主 client 坐标, **左上原点** (跟 Win 对齐)。宿主 view 若不是 flipped 的,
    // 本层自己翻。铺满宿主时其实不用调 —— Create 里已经挂了 autoresizing。
    DVoid SetBounds(DInt32 x, DInt32 y, DInt32 w, DInt32 h);
    DVoid Navigate(DCStr utf8Url);           // file:///... 或 http(s)://...
    DVoid NavigateToString(DCStr utf8Html);
    DVoid NavigateToHtmlAtOrigin(DCStr utf8Html, DCStr secureOriginUrl);
    DVoid Eval(DCStr utf8Js);                // 在页面里跑一段脚本 (C++ → JS 的通道)
    typedef DVoid (*CaptureFn)(DBool ok, DVoid* ud);
    DBool CapturePng(DCStr utf8Path, CaptureFn fn, DVoid* ud);

    DVoid SetMessageFn(MessageFn fn, DVoid* ud);
    DVoid SetReadyFn(ReadyFn fn, DVoid* ud);

    // 拦导航。典型用途是截自定义 scheme (如 myapp://...) 与外链 ——
    // 截下来自己处理, 就不必把页面导航出去, 参数也不出本进程。
    DVoid SetNavFn(NavFn fn, DVoid* ud);
    // Web Inspector (右键 → 检查元素)。Create 前后都能调; Create 前调的会在
    // 建 configuration 时一起生效。Release 默认关。
    DVoid SetDevTools(DBool on);
    // 无痕内存存储 (WKWebsiteDataStore nonPersistentDataStore, Create 前调用生效)。
    DVoid SetNonPersistentDataStore(DBool on);

    // 拖文件进来时引擎自己收 (true, 默认) 还是让给宿主窗口 (false) —— 同 Win。false 靠注销 WKWebView
    // 注册的拖放类型实现; true 照原样注册回去。Create 前后调都行。返 true (本平台支持)。
    DBool SetAllowExternalDrop(DBool allow);

    // WKWebView 那个 NSView*。给必须直接跟引擎打交道的平台代码用 —— 例如
    // 自动化抓图 (takeSnapshotWithConfiguration:, 见 WeChatMacDemo --shot)。
    // Create 之前返 NULL。**不转移所有权**。
    DVoid* NativeView() const;

    DStringA GetLastError() const;

    // Impl 是公开的**不透明**类型: .mm 里那个 ObjC 桥对象 (引擎持有、在主线程
    // 回调进来) 要按名字持有它。放 private 的话它够不到 —— 跟 DWinWebView2
    // 里 COM 回调对象的处境一样, 不是设计缺陷。外部拿不到定义, 等同不可用。
    struct Impl;

private:
    Impl* m_impl;

    D_DISALLOW_COPY_AND_ASSIGN(DMacWebView)
};

#endif  // BUILD_FOR_MAC
