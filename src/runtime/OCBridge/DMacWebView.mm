//
//  DMacWebView.mm
//
//  Created by BTCWit Contributors for Dream.
//
//  WKWebView 后端 —— DWinWebView2 的 Apple 对偶。纯平台层: 建 view / 收发裸
//  字符串 / 拦导航, 不认识 JSON 也不认识 DreamUI。
//
//  非 ARC (工程没开 -fobjc-arc, 跟 DUIWindowMac.mm / MacCamera.mm 一致):
//  凡是 alloc 出来的都在 Destroy 里显式 release, 临时对象用完就放。
//

#include "DMacWebView.h"
#include "Base/DNew.h"

#if defined(BUILD_FOR_MAC)

#include "Base/DStdLib.h"

#import <Cocoa/Cocoa.h>
#import <WebKit/WebKit.h>


@class DMacWebBridge;

struct DMacWebView::Impl
{
    WKWebView*     web;
    WKUserContentController* ucc;   // 自己攥一份: [wv configuration] 返的是**拷贝**
    DMacWebBridge* bridge;
    DMacWebView::MessageFn msgFn;  DVoid* msgUd;
    DMacWebView::ReadyFn   rdyFn;  DVoid* rdyUd;
    DMacWebView::NavFn     navFn;  DVoid* navUd;
    DBool    ready;
    DBool    devTools;
    DBool nonPersistent;
    DBool allowDrop;           // SetAllowExternalDrop: false = 拖进来的文件让给宿主窗口
    NSArray* engineDragTypes;  // WKWebView 自己注册的拖放类型 (让出去时存下, 要回来时照原样注册)
    DStringA lastError;
    Impl()
        : web(nil),
          ucc(nil),
          bridge(nil),
          msgFn(NULL),
          msgUd(NULL),
          rdyFn(NULL),
          rdyUd(NULL),
          navFn(NULL),
          navUd(NULL),
          ready(false),
          devTools(false),
          nonPersistent(false),
          allowDrop(true),
          engineDragTypes(nil)
    {
    }
};


// ============================ ObjC 侧的桥 ============================
//
// 三顶帽子一起戴 (消息 / 导航 / UI 委托): 它们都只是"把引擎的回调转成 C 函数
// 指针", 拆成三个类只会多两份 owner 指针。
@interface DMacWebBridge : NSObject <WKScriptMessageHandler, WKNavigationDelegate, WKUIDelegate>
{
@public
    DMacWebView::Impl* owner;
    NSAlert* activeAlert;
    NSWindow* activeSheetHost;
}
- (void)dismissActiveSheet;
@end

static DBool _MacAsciiStartsWithCI(const char* s, const char* pfx)
{
    if (!s || !pfx) return false;
    while (*pfx)
    {
        char a = *s++;
        char b = *pfx++;
        if (a >= 'A' && a <= 'Z') a = (char)(a + ('a' - 'A'));
        if (b >= 'A' && b <= 'Z') b = (char)(b + ('a' - 'A'));
        if (a != b) return false;
    }
    return true;
}

static DBool _MacIsTrustedBridgeUrl(const char* url)
{
    if (!url || !url[0]) return false;
    if (_MacAsciiStartsWithCI(url, "about:blank"))
    {
        char next = url[11];
        return next == '\0' || next == '?' || next == '#';
    }
    if (_MacAsciiStartsWithCI(url, "file://"))
    {
        const char* after = url + 7;
        if (_MacAsciiStartsWithCI(after, "localhost") && after[9] == '/')
        {
            after += 9;
        }
        if (after[0] != '/') return false;
        // Reject UNC/SMB variants: file:////host, file:///\\host, file://localhost//host, file://localhost/\host,
        // and percent-encoded %2f / %5c / %00 bypasses
        const char* p = after + 1;
        if (*p == '/' || *p == '\\') return false;
        if (*p == '%' && p[1] && p[2])
        {
            char h1 = p[1], h2 = p[2];
            if (h1 >= 'A' && h1 <= 'Z') h1 = (char)(h1 + ('a' - 'A'));
            if (h2 >= 'A' && h2 <= 'Z') h2 = (char)(h2 + ('a' - 'A'));
            if ((h1 == '2' && h2 == 'f') || (h1 == '5' && h2 == 'c') || (h1 == '0' && h2 == '0')) return false;
        }
        for (const char* q = after; *q && *q != '?' && *q != '#'; ++q)
        {
            if ((unsigned char)*q < 0x20 || (unsigned char)*q == 0x7F) return false;
            if (*q == '%' && q[1] == '0' && q[2] == '0') return false;
        }
        return true;
    }
    if (_MacAsciiStartsWithCI(url, "app://") || _MacAsciiStartsWithCI(url, "dream://"))
    {
        return true;
    }
    const char* hostStart = NULL;
    if (_MacAsciiStartsWithCI(url, "http://"))
        hostStart = url + 7;
    else if (_MacAsciiStartsWithCI(url, "https://"))
        hostStart = url + 8;
    if (!hostStart) return false;

    const char* authEnd = hostStart;
    while (*authEnd && *authEnd != '/' && *authEnd != '?' && *authEnd != '#')
    {
        unsigned char ch = (unsigned char)*authEnd;
        if (ch == '@' || ch == '\\' || ch == '%' || ch <= 0x20 || ch == 0x7F) return false;
        authEnd++;
    }
    if (authEnd <= hostStart) return false;

    const char* hostEnd = hostStart;
    if (*hostStart == '[')
    {
        hostEnd = hostStart + 1;
        while (hostEnd < authEnd && *hostEnd != ']')
            hostEnd++;
        if (hostEnd >= authEnd || *hostEnd != ']') return false;
        hostEnd++;
    }
    else
    {
        while (hostEnd < authEnd && *hostEnd != ':')
            hostEnd++;
    }
    if (hostEnd < authEnd)
    {
        if (*hostEnd != ':') return false;
        const char* portP = hostEnd + 1;
        if (portP >= authEnd) return false;
        DUInt32 portVal = 0;
        DInt32 digits = 0;
        while (portP < authEnd)
        {
            if (*portP < '0' || *portP > '9') return false;
            portVal = portVal * 10u + (DUInt32)(*portP - '0');
            if (++digits > 5 || portVal > 65535u) return false;
            portP++;
        }
        if (portVal == 0u) return false;
    }
    DInt32 hLen = (DInt32)(hostEnd - hostStart);
    if (hLen <= 0) return false;
    DStringA host(hostStart, hLen);
    return host.CompareNoCase("127.0.0.1") == 0 || host.CompareNoCase("localhost") == 0 ||
           host.CompareNoCase("[::1]") == 0;
}

@implementation DMacWebBridge

- (void)dismissActiveSheet
{
    if (activeAlert && activeSheetHost)
    {
        NSWindow* sheetWin = [activeAlert window];
        NSWindow* host = activeSheetHost;
        activeAlert = nil;
        activeSheetHost = nil;
        if (sheetWin) [host endSheet:sheetWin returnCode:NSModalResponseCancel];
    }
}

// 页面: window.webkit.messageHandlers.dream.postMessage(s)
- (void)userContentController:(WKUserContentController*)ucc
      didReceiveScriptMessage:(WKScriptMessage*)msg
{
    (void)ucc;
    if (!owner || !owner->msgFn) return;
    // 只接受主框架且来源可信的桥接消息, 防止跨源/沙箱 iframe 越权调原生绑定。
    if (!msg.frameInfo || ![msg.frameInfo isMainFrame]) return;
    NSString* srcStr = msg.frameInfo.request.URL ? [msg.frameInfo.request.URL absoluteString] : nil;
    const char* srcUtf8 = srcStr ? [srcStr UTF8String] : NULL;
    if (!_MacIsTrustedBridgeUrl(srcUtf8)) return;
    // 只收字符串。页面要是发了个对象过来, 这层不做隐式序列化 —— 报文格式是
    // 上层定的, 这儿多一次自作主张的转换只会把问题藏起来。
    if (![msg.body isKindOfClass:[NSString class]]) return;
    const char* s = [(NSString*)msg.body UTF8String];
    if (s) owner->msgFn(s, owner->msgUd);
}

// 每次导航前问一次。上层返 true → 这次不放行 (它自己去处理那个 URL)。
- (void)webView:(WKWebView*)wv
    decidePolicyForNavigationAction:(WKNavigationAction*)act
                    decisionHandler:(void (^)(WKNavigationActionPolicy))handler
{
    (void)wv;
    // 只向主框架导航回调 navFn, 避免 iframe 子框架导航污染上层的 isTrustedOrigin。
    if (owner && owner->navFn && act.request.URL && act.targetFrame != nil && act.targetFrame.isMainFrame)
    {
        const char* u = [[act.request.URL absoluteString] UTF8String];
        if (u && owner->navFn(u, owner->navUd)) { handler(WKNavigationActionPolicyCancel); return; }
    }
    handler(WKNavigationActionPolicyAllow);
}

// target="_blank" / window.open: WKWebView 默认**什么都不做** (返 nil 就没了),
// 于是页面里的外链点着像坏了。这里把它转成一次普通导航请求交给 NavFn ——
// 上层要么拦下丢给系统浏览器, 要么放行成同页导航, 至少不是"点了没反应"。
- (WKWebView*)webView:(WKWebView*)wv
    createWebViewWithConfiguration:(WKWebViewConfiguration*)cfg
               forNavigationAction:(WKNavigationAction*)act
                    windowFeatures:(WKWindowFeatures*)feat
{
    (void)cfg; (void)feat;
    if (owner && owner->navFn && act.request.URL)
    {
        const char* u = [[act.request.URL absoluteString] UTF8String];
        if (u && owner->navFn(u, owner->navUd)) return nil;
    }
    if (act.request.URL) [wv loadRequest:act.request];
    return nil;
}

// ---- JS 的三个弹框 ----
// **不实现这三个方法的话, 页面里的 alert()/confirm()/prompt() 是死的** ——
// WebKit 的默认行为是直接忽略 (confirm 恒返 false), 没有任何报错。Windows 的
// WebView2 默认会自己弹, 两边行为不一致会让"在 Win 上好好的"变成 Mac 上的谜题。
// 一律做成 sheet 挂在宿主窗上, 不用独立弹窗: 独立弹窗在多显示器下会跑到别的屏。
- (void)webView:(WKWebView*)wv runJavaScriptAlertPanelWithMessage:(NSString*)msg
    initiatedByFrame:(WKFrameInfo*)frame completionHandler:(void (^)(void))handler
{
    (void)frame;
    [self dismissActiveSheet];
    NSAlert* a = [[NSAlert alloc] init];
    [a setMessageText:msg ? msg : @""];
    [a addButtonWithTitle:@"好"];
    NSWindow* host = [wv window];
    if (host)
    {
        activeAlert = a;
        activeSheetHost = host;
        [a beginSheetModalForWindow:host
                  completionHandler:^(NSModalResponse r) {
                      (void)r;
                      if (self->activeAlert == a)
                      {
                          self->activeAlert = nil;
                          self->activeSheetHost = nil;
                      }
                      handler();
                      [a release];
                  }];
    }
    else { [a runModal]; handler(); [a release]; }
}

- (void)webView:(WKWebView*)wv runJavaScriptConfirmPanelWithMessage:(NSString*)msg
    initiatedByFrame:(WKFrameInfo*)frame completionHandler:(void (^)(BOOL))handler
{
    (void)frame;
    [self dismissActiveSheet];
    NSAlert* a = [[NSAlert alloc] init];
    [a setMessageText:msg ? msg : @""];
    [a addButtonWithTitle:@"确定"];
    [a addButtonWithTitle:@"取消"];
    NSWindow* host = [wv window];
    if (host)
    {
        activeAlert = a;
        activeSheetHost = host;
        [a beginSheetModalForWindow:host
                  completionHandler:^(NSModalResponse r) {
                      if (self->activeAlert == a)
                      {
                          self->activeAlert = nil;
                          self->activeSheetHost = nil;
                      }
                      handler(r == NSAlertFirstButtonReturn);
                      [a release];
                  }];
    }
    else { NSModalResponse r = [a runModal]; handler(r == NSAlertFirstButtonReturn); [a release]; }
}

- (void)webView:(WKWebView*)wv runJavaScriptTextInputPanelWithPrompt:(NSString*)prompt
    defaultText:(NSString*)def initiatedByFrame:(WKFrameInfo*)frame
    completionHandler:(void (^)(NSString*))handler
{
    (void)frame;
    [self dismissActiveSheet];
    NSAlert* a = [[NSAlert alloc] init];
    [a setMessageText:prompt ? prompt : @""];
    [a addButtonWithTitle:@"好"];
    [a addButtonWithTitle:@"取消"];
    NSTextField* input = [[NSTextField alloc] initWithFrame:NSMakeRect(0, 0, 280, 24)];
    [input setStringValue:def ? def : @""];
    [a setAccessoryView:input];
    NSWindow* host = [wv window];
    void (^done)(NSModalResponse) = ^(NSModalResponse r) {
        if (self->activeAlert == a)
        {
            self->activeAlert = nil;
            self->activeSheetHost = nil;
        }
        handler(r == NSAlertFirstButtonReturn ? [input stringValue] : nil);
        [input release];
        [a release];
    };
    if (host)
    {
        activeAlert = a;
        activeSheetHost = host;
        [a beginSheetModalForWindow:host completionHandler:done];
    }
    else done([a runModal]);
}

// 加载失败: 记下来。**白屏最难查**, 有这条至少 GetLastError() 能说出人话。
- (void)webView:(WKWebView*)wv
    didFailProvisionalNavigation:(WKNavigation*)nav
                       withError:(NSError*)err
{
    (void)wv; (void)nav;
    if (!owner || !err) return;
    const char* d = [[err localizedDescription] UTF8String];
    owner->lastError = DStringA(d ? d : "navigation failed");
}

- (void)webView:(WKWebView*)wv didFailNavigation:(WKNavigation*)nav withError:(NSError*)err
{
    [self webView:wv didFailProvisionalNavigation:nav withError:err];
}

#if defined(MAC_OS_VERSION_12_0) && __MAC_OS_X_VERSION_MAX_ALLOWED >= MAC_OS_VERSION_12_0
// 摄像头 / 麦克风授权 (macOS 12+): 拒绝非主框架 (第三方 iframe) 静默采集,
// 主框架默认走系统/WebKit 授权提示 (WKPermissionDecisionPrompt), 绝不无条件静默放行。
- (void)webView:(WKWebView*)wv
    requestMediaCapturePermissionForOrigin:(WKSecurityOrigin*)origin
                          initiatedByFrame:(WKFrameInfo*)frame
                                      type:(WKMediaCaptureType)type
                           decisionHandler:(void (^)(WKPermissionDecision decision))decisionHandler
    API_AVAILABLE(macos(12.0))
{
    (void)wv;
    (void)origin;
    (void)type;
    if (!frame || ![frame isMainFrame])
    {
        decisionHandler(WKPermissionDecisionDeny);
        return;
    }
    decisionHandler(WKPermissionDecisionPrompt);
}
#endif

@end


// ============================ DMacWebView ============================

DMacWebView::DMacWebView()
{
    m_impl = ::new (DNewNothrow) Impl();
}

DMacWebView::~DMacWebView()
{
    Destroy();
    delete m_impl;
}

DBool DMacWebView::IsRuntimeAvailable()
{
    return NSClassFromString(@"WKWebView") != nil;
}

DStringA DMacWebView::GetRuntimeVersion()
{
    DStringA out;
    @autoreleasepool
    {
        NSBundle* b = [NSBundle bundleWithIdentifier:@"com.apple.WebKit"];
        NSString* v = b ? [[b infoDictionary] objectForKey:@"CFBundleVersion"] : nil;
        if (!v)   // 取不到就退回系统版本 —— 总比空串有用
            v = [[NSProcessInfo processInfo] operatingSystemVersionString];
        const char* s = v ? [v UTF8String] : NULL;
        if (s) out = DStringA(s);
    }
    return out;
}

DBool DMacWebView::Create(DVoid* parentNSWindow, DCStr userDataDir, DCStr bootstrapJs)
{
    (void)userDataDir;      // 见头文件 §2: WebKit 的落盘位置不可指定, 不假装支持
    if (!m_impl) return false;
    if (m_impl->web) { m_impl->lastError = DStringA("already created"); return false; }
    if (!parentNSWindow) { m_impl->lastError = DStringA("null parent window"); return false; }
    if (!IsRuntimeAvailable()) { m_impl->lastError = DStringA("WebKit not available"); return false; }

    NSWindow* win = (__bridge NSWindow*)parentNSWindow;
    NSView* host = [win contentView];
    if (!host) { m_impl->lastError = DStringA("parent window has no content view"); return false; }

    @autoreleasepool
    {
        WKWebViewConfiguration* cfg = [[WKWebViewConfiguration alloc] init];
        WKUserContentController* ucc = [[WKUserContentController alloc] init];
        DMacWebBridge* br = [[DMacWebBridge alloc] init];
        if (!cfg || !ucc || !br)
        {
            [cfg release];
            [ucc release];
            [br release];
            m_impl->lastError = DStringA("WKWebView config alloc failed");
            return false;
        }
        br->owner = m_impl;
        // 注意: addScriptMessageHandler 会**强引用** handler, 不解注册就是个环。
        // Destroy 里配对的 removeScriptMessageHandlerForName: 不能省。
        [ucc addScriptMessageHandler:br name:@"dream"];

        if (bootstrapJs && bootstrapJs[0])
        {
            NSString* src = [NSString stringWithUTF8String:bootstrapJs];
            if (src)
            {
                // documentStart: 页面自己的脚本跑之前 window.dream 就已经在了,
                // 页面因此不需要 import / 等待任何东西。
                WKUserScript* us = [[WKUserScript alloc] initWithSource:src
                                            injectionTime:WKUserScriptInjectionTimeAtDocumentStart
                                         forMainFrameOnly:YES];
                if (us)
                {
                    [ucc addUserScript:us];
                    [us release];
                }
            }
        }
        [cfg setUserContentController:ucc];
        if (m_impl->nonPersistent) [cfg setWebsiteDataStore:[WKWebsiteDataStore nonPersistentDataStore]];
        if (m_impl->devTools)
            [[cfg preferences] setValue:@YES forKey:@"developerExtrasEnabled"];

        WKWebView* wv = [[WKWebView alloc] initWithFrame:[host bounds] configuration:cfg];
        [cfg release];
        if (!wv)
        {
            [ucc removeScriptMessageHandlerForName:@"dream"];
            [ucc release];
            [br release];
            m_impl->lastError = DStringA("WKWebView alloc failed");
            return false;
        }
        [wv setNavigationDelegate:br];
        [wv setUIDelegate:br];
        // 宿主窗一 resize 就自己跟着长 —— macOS 的 resize 是系统自己的模态循环,
        // 靠应用在主循环里"发现尺寸变了再 SetBounds"必然慢一拍 (Win 那边就得
        // 专门挂个 paint 回调绕这件事)。这里交给 autoresizing, 一行的事。
        [wv setAutoresizingMask:NSViewWidthSizable | NSViewHeightSizable];
        // 拖放: 先存下引擎自己注册的类型 (本机 macOS 27 上是 17 种), 要让给宿主就注销 —— 拖放目标是
        // "光标下注册了该类型的最深那个视图", 引擎不认了就落到宿主窗口的内容视图, 那里发 DUI_EVT_FILE_DROP。
        // 实测注销之后换页面 / 显示窗口 / 重新挂到父视图都不会自己加回来, 所以只在这里做一次。
        m_impl->engineDragTypes = [[wv registeredDraggedTypes] retain];
        if (!m_impl->allowDrop) [wv unregisterDraggedTypes];
        [host addSubview:wv];
        [win makeFirstResponder:wv];        // 不做这步页面里敲不进字
        // macOS 13.3+: 没有这句, Release 构建的 App 在 Safari 的开发菜单里看不到,
        // 右键"检查元素"也不出来 (developerExtrasEnabled 只管菜单项在不在)。
        if ([wv respondsToSelector:@selector(setInspectable:)])
            [wv setValue:(m_impl->devTools ? @YES : @NO) forKey:@"inspectable"];

        m_impl->web    = wv;
        m_impl->ucc    = ucc;       // Destroy 时要拿它解注册 (见下)
        m_impl->bridge = br;
        m_impl->ready  = true;
    }

    // WKWebView 是同步建起来的, 没有"等引擎进程"这一段。仍然回一次 ReadyFn:
    // 上层 (DWebView) 是照 WebView2 的异步形状写的, 两边保持同一条路径。
    if (m_impl->rdyFn) m_impl->rdyFn(true, m_impl->rdyUd);
    return true;
}

DVoid DMacWebView::Destroy()
{
    if (!m_impl || !m_impl->web) return;
    @autoreleasepool
    {
        if (m_impl->bridge)
        {
            [m_impl->bridge dismissActiveSheet];
        }
        WKWebView* wv = m_impl->web;
        [wv setNavigationDelegate:nil];
        [wv setUIDelegate:nil];
        // 配对解注册 —— 见 Create 里那条注释 (不解就是引用环, WKWebView 连同
        // 它背后那个 web content 进程都不会走)。
        // 用**自己存的**那个 controller: [wv configuration] 返回的是配置的拷贝,
        // 拿它去解注册属于"看起来对但不保证"的写法。
        if (m_impl->ucc)
        {
            [m_impl->ucc removeScriptMessageHandlerForName:@"dream"];
            [m_impl->ucc removeAllUserScripts];
            [m_impl->ucc release];
            m_impl->ucc = nil;
        }
        [wv removeFromSuperview];
        [wv release];
        m_impl->web = nil;
        [m_impl->engineDragTypes release];
        m_impl->engineDragTypes = nil;
        if (m_impl->bridge)
        {
            m_impl->bridge->owner = NULL;
            [m_impl->bridge release];
            m_impl->bridge = nil;
        }
    }
    m_impl->ready = false;
}

DBool DMacWebView::IsReady() const
{
    return m_impl ? m_impl->ready : false;
}

DVoid DMacWebView::SetBounds(DInt32 x, DInt32 y, DInt32 w, DInt32 h)
{
    if (!m_impl || !m_impl->web) return;
    NSView* host = [m_impl->web superview];
    NSRect r = NSMakeRect((CGFloat)x, (CGFloat)y, (CGFloat)w, (CGFloat)h);
    // 入参是"左上原点"(跟 Win 一致)。宿主 view 不是 flipped 的话, Cocoa 的
    // 原点在左下, 得翻一下 —— DUIWindow 的 Mac view 是 flipped 的, 但这层
    // 不该假设宿主一定来自 DreamUI。
    if (host && ![host isFlipped])
        r.origin.y = [host bounds].size.height - (CGFloat)y - (CGFloat)h;
    [m_impl->web setFrame:r];
}

DVoid DMacWebView::Navigate(DCStr utf8Url)
{
    if (!m_impl || !m_impl->web || !utf8Url || !utf8Url[0]) return;
    @autoreleasepool
    {
        NSString* s = [NSString stringWithUTF8String:utf8Url];
        if (!s) return;
        if ([s hasPrefix:@"file:"])
        {
            // **WKWebView 加载本地文件必须显式授权一个可读目录。** 走
            // loadRequest: 的话会被安全策略直接挡下, 症状是白屏 + 没有任何报错
            // (delegate 连 didFail 都不给) —— 这是本平台最坑的一条。
            // 另外 loadFileURL: 不认查询串 (?v=123 会被当成文件名的一部分),
            // 所以先把 query 摘掉。
            NSURL* u = [NSURL URLWithString:s];
            NSString* path = [u path];
            if (!path || [path length] == 0) return;
            NSURL* f = [NSURL fileURLWithPath:path];
            NSURL* dir = [f URLByDeletingLastPathComponent];

            // **本地页面一律绕开缓存。** loadFileURL: 会走正常的缓存策略, 于是
            // 主文档每次都是新的 (它是显式 load 的), 而 <script src="app.js">
            // 这类子资源会命中上一次的缓存 —— 症状是"改了 JS 重开没生效, 改
            // HTML 却生效", 排查起来极其费劲 (踩过整整一轮)。
            // 而"改前端不用重编"正是这套方案最大的日常收益, 缓存把它废掉了。
            //
            // loadFileRequest:allowingReadAccessToURL: (macOS 12+) 既能给读权限,
            // 又能带 cachePolicy; 老系统退回 loadFileURL:。
            // 本地文件读盘本来就快, 这里不缓存没有任何代价。
            if ([m_impl->web respondsToSelector:@selector(loadFileRequest:allowingReadAccessToURL:)])
            {
                NSURLRequest* req = [NSURLRequest requestWithURL:f
                                                    cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
                                                timeoutInterval:30.0];
                [m_impl->web loadFileRequest:req allowingReadAccessToURL:dir];
            }
            else
            {
                [m_impl->web loadFileURL:f allowingReadAccessToURL:dir];
            }
            return;
        }
        NSURL* u = [NSURL URLWithString:s];
        if (u) [m_impl->web loadRequest:[NSURLRequest requestWithURL:u]];
    }
}

DVoid DMacWebView::NavigateToString(DCStr utf8Html)
{
    if (!m_impl || !m_impl->web || !utf8Html) return;
    @autoreleasepool
    {
        NSString* h = [NSString stringWithUTF8String:utf8Html];
        if (h) [m_impl->web loadHTMLString:h baseURL:nil];
    }
}

DVoid DMacWebView::NavigateToHtmlAtOrigin(DCStr utf8Html, DCStr secureOriginUrl)
{
    if (!m_impl || !m_impl->web || !utf8Html) return;
    @autoreleasepool
    {
        NSString* h = [NSString stringWithUTF8String:utf8Html];
        if (!h) return;
        NSURL* base = nil;
        if (secureOriginUrl && secureOriginUrl[0])
        {
            NSString* u = [NSString stringWithUTF8String:secureOriginUrl];
            if (u) base = [NSURL URLWithString:u];
        }
        [m_impl->web loadHTMLString:h baseURL:base];
    }
}

DVoid DMacWebView::Eval(DCStr utf8Js)
{
    if (!m_impl || !m_impl->web || !utf8Js || !utf8Js[0]) return;
    @autoreleasepool
    {
        NSString* js = [NSString stringWithUTF8String:utf8Js];
        // completionHandler 传 nil: 这条通道是"发出去就不管"的 (上层的回包走
        // 报文, 不走 JS 返回值)。页面没加载完时这里会静默失败, 跟 Win 一致。
        if (js) [m_impl->web evaluateJavaScript:js completionHandler:nil];
    }
}

DBool DMacWebView::CapturePng(DCStr utf8Path, CaptureFn fn, DVoid* ud)
{
    @autoreleasepool
    {
        if (!m_impl || !m_impl->web || !m_impl->ready || !utf8Path || !utf8Path[0]) return false;
        NSString* path = [NSString stringWithUTF8String:utf8Path];
        if (!path) return false;
        [path retain];
        DMacWebBridge* br = m_impl->bridge ? [m_impl->bridge retain] : nil;
        WKSnapshotConfiguration* cfg = [[WKSnapshotConfiguration alloc] init];
        [cfg setAfterScreenUpdates:YES];
        [m_impl->web
            takeSnapshotWithConfiguration:cfg
                        completionHandler:^(NSImage* img, NSError* err) {
                            (void)err;
                            DBool ok = false;
                            DBool alive = (br != nil && br->owner != NULL);
                            if (alive && img)
                            {
                                CGImageRef cg = [img CGImageForProposedRect:NULL context:nil hints:nil];
                                NSBitmapImageRep* rep = cg ? [[NSBitmapImageRep alloc] initWithCGImage:cg] : nil;
                                NSData* png =
                                    rep ? [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}] : nil;
                                if (png)
                                {
                                    ok = [png writeToFile:path atomically:YES] ? true : false;
                                }
                                if (rep) [rep release];
                            }
                            [path release];
                            [cfg release];
                            if (alive && fn) fn(ok, ud);
                            if (br) [br release];
                        }];
        return true;
    }
}

DVoid DMacWebView::SetMessageFn(MessageFn fn, DVoid* ud)
{
    if (!m_impl) return;
    m_impl->msgFn = fn;
    m_impl->msgUd = ud;
}
DVoid DMacWebView::SetReadyFn(ReadyFn fn, DVoid* ud)
{
    if (!m_impl) return;
    m_impl->rdyFn = fn;
    m_impl->rdyUd = ud;
}
DVoid DMacWebView::SetNavFn(NavFn fn, DVoid* ud)
{
    if (!m_impl) return;
    m_impl->navFn = fn;
    m_impl->navUd = ud;
}

DVoid DMacWebView::SetDevTools(DBool on)
{
    if (!m_impl) return;
    m_impl->devTools = on;
    // Create 之后调也生效 (inspectable 是 view 上的属性); Create 之前调的会在
    // 建 configuration 时一起吃掉 (developerExtrasEnabled 只能在建之前设)。
    if (m_impl->web && [m_impl->web respondsToSelector:@selector(setInspectable:)])
        [m_impl->web setValue:(on ? @YES : @NO) forKey:@"inspectable"];
}

DVoid DMacWebView::SetNonPersistentDataStore(DBool on)
{
    if (!m_impl) return;
    m_impl->nonPersistent = on;
}

DBool DMacWebView::SetAllowExternalDrop(DBool allow)
{
    // false: 注销 WKWebView 自己的拖放类型, 拖进来的文件落到宿主窗口 (DUIWindow 的内容视图接 Finder 文件,
    // 发 DUI_EVT_FILE_DROP, 带绝对路径)。不让的话引擎自己收: 页面只拿得到文件名, 而且默认把整页导航到那个
    // 文件 —— 界面直接没了。Create 之前调的在 Create 时生效。
    if (!m_impl) return false;
    m_impl->allowDrop = allow;
    if (m_impl->web)
    {
        if (!allow)
            [m_impl->web unregisterDraggedTypes];
        else if (m_impl->engineDragTypes)
            [m_impl->web registerForDraggedTypes:m_impl->engineDragTypes];
    }
    return true;
}

DVoid* DMacWebView::NativeView() const
{
    return m_impl ? (__bridge DVoid*)m_impl->web : NULL;
}

DStringA DMacWebView::GetLastError() const
{
    return m_impl ? m_impl->lastError : DStringA();
}

DBool _DMacWebViewPostUiTask(DVoid (*fn)(DVoid*), DVoid* ud)
{
    if (!fn) return false;
    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool
        {
            fn(ud);
        }
    });
    return true;
}

#endif  // BUILD_FOR_MAC
