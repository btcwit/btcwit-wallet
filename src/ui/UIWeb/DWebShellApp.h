//
//  DWebShellApp.h — 声明式 H5 桌面壳统一启动与生命周期骨架
//
//  从 31 款 WebShell App 逐字重复的 win/main.cpp + mac/main.mm 收敛而来：
//    - 统一命令行解析 (--devtools / --shot <png> / --selftest <report>) 及早退清理
//    - 可选单实例互斥与命令行参数转发 (DUISingleInstance) + 窗口位置持久化
//    - 默认内建 A+ 安全基线: SetNavFn 本地页白名单导航锁 + SetAllowExternalDrop(false)
//    - 严格按 A+ §6.2 逆序析构: 停回调 → onShutdown → DWebShellBase::Shutdown → web.Destroy →
//      win 销毁 → DThread::ClearThreadData → DNet::UnInit → OleUninitialize
//  不依赖 Dream::SDK (遵守 check_layers.sh R7); App 特有初始化 (如 LPCrash::Install / Bridge::BindAll)
//  通过回调注入。本头不暴露任何平台头或 BUILD_FOR_* 宏。
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"
#include "UIWeb/DWebShellBase.h"
#include "UIWeb/DWebView.h"

class DUIWindow;


// 默认跨平台 H5 宿主实现: 收拢 Drag/Minimize/ToggleMaximize/Close/PageReady/NativeChrome +
// DUIShell::OpenUrl / RevealInFolder。App 自己的 Bridge Host 可直接组合或转发到它。
class DAPI DWebShellDefaultHost : public DWebShellHost
{
public:
    typedef DVoid (*QuitFn)(DVoid* ud);

    DWebShellDefaultHost();
    virtual ~DWebShellDefaultHost() {}

    DVoid Attach(DUIWindow* win, DWebView* web, DBool nativeChrome, QuitFn onQuit, DVoid* quitUd);
    DVoid Detach();

    DVoid Drag(DInt32 edge) override;
    DVoid Minimize() override;
    DVoid ToggleMaximize() override;
    DVoid Close() override;
    DVoid PageReady() override;
    DBool NativeChrome() override;

    DBool OpenUrl(DCStr url);
    DBool RevealInFolder(DCStr localPath);
    DUIWindow* MainWindow() const
    {
        return m_win;
    }
    DWebView* WebView() const
    {
        return m_web;
    }
    DBool IsShown() const
    {
        return m_shown;
    }
    DVoid MarkShown()
    {
        m_shown = true;
    }
    DVoid RequestQuit();

private:
    DUIWindow* m_win;
    DWebView* m_web;
    DBool m_nativeChrome;
    DBool m_shown;
    QuitFn m_onQuit;
    DVoid* m_quitUd;
};


struct DAPI DWebShellAppConfig
{
    DCStr appName;              // 窗口与菜单栏标题 (已过 D_TR 或原始键, 非空)
    DCStr devWebDir;            // 开发期源码树 web/ 目录 (无则 NULL)
    DCStr indexPage;            // 入口文件名, NULL 默认 "index.html"
    DCStr defaultShotFile;      // --shot 未跟参数时的默认文件名, NULL 默认 "shot.png"
    DCStr defaultSelfTestFile;  // --selftest 未跟参数时的默认报告名, NULL 默认 "selftest.txt"
    DCStr embeddedHtml;         // 编译期内嵌单页 HTML (非空且无 devWebDir 页面时优先走 LoadHTML, 无需外部 web/ 目录)
    DCStr secureVirtualOrigin;  // Optional secure virtual origin (e.g. "https://localhost/btcwitwallet.html")
    DCStr missingHtml;          // 找不到 web/index.html 时的兜底 HTML (NULL 用默认提示)
    DCStr singleInstanceKey;    // 非空时启用 DUISingleInstance 互斥锁与二次启动参数转发
    DCStr placementRegSubkey;   // Windows HKCU 窗口位置保存子键 (NULL 不保存)

    DInt32 width;                  // 逻辑初始宽 (默认 1280)
    DInt32 height;                 // 逻辑初始高 (默认 800)
    DInt32 minWidth;               // 逻辑最小宽 (默认 900)
    DInt32 minHeight;              // 逻辑最小高 (默认 600)
    DUInt32 backColorRGB;          // 背景色 0xRRGGBB (默认 0x0D1117)
    DInt32 macTitlebarDragHeight;  // macOS 标题栏拖动区高度 (默认 36)
    DBool macFrameless;            // macOS StyleWindow frameless 标志 (默认 false)
    DBool initNet;                 // 是否自动调 DNet::Init / UnInit (默认 true)
    DBool lockLocalNavigation;     // 是否自动装 SetNavFn 仅允许本应用本地页与 about:blank (默认 true)
    DBool allowExternalDrop;       // DWebView::SetAllowExternalDrop (默认 false, 遵守 A+ §5.2)
    DBool
        protectScreenCapture;  // 正常交互模式启用系统级防截屏/录屏 (Win WDA_EXCLUDEFROMCAPTURE / Mac NSWindowSharingNone, --shot 自动豁免)
    DBool disableDevToolsInRelease;  // 非 Debug 构建忽略 --devtools 命令行开关 (钱包等敏感应用建议 true)
    DBool nonPersistentWebData;    // WebView 启用无痕/隔离数据存储 (Mac nonPersistentDataStore / Win 进程私有临时 UDF)
    DInt32 shotDelayMs;            // --shot 导航后延迟抓图毫秒 (默认 2500)
    DInt32 showFallbackMs;         // PageReady 未触发时兜底亮窗毫秒 (默认 4000)

    // 生命周期回调 (全可选)
    typedef DInt32 (*SelfTestFn)(DCStr reportPath, DVoid* ud);
    typedef DBool (*InitFn)(DInt32 argc, char** argv, DVoid* ud);
    typedef DVoid (*BindFn)(DWebView* web, DWebShellDefaultHost* host, DVoid* ud);
    typedef DVoid (*TickFn)(DWebView* web, DBool ready, DVoid* ud);
    typedef DVoid (*StrEventFn)(DCStr str, DVoid* ud);
    typedef DVoid (*ShutdownFn)(DVoid* ud);
    typedef DStringA (*EmbeddedHtmlFn)(DVoid* ud);

    SelfTestFn onSelfTest;               // 命中 --selftest 时调用 (返回进程退出码)
    InitFn onInit;                       // Dream/DNet Init 之后调用 (如 LPCrash::Install), 返 false 中止启动
    BindFn onPreWindowBind;              // 建窗前调用 (如部分 Bridge::BindAll(NULL, host) 提前设语言)
    BindFn onBind;                       // web.Create 前调用, 绑定全部 JS RPC 与 DWebShellBase::Bind
    TickFn onTick;                       // 主循环 / 心跳每拍调用 (如 Bridge::Pump / HABridge::Pump)
    StrEventFn onArg;                    // CLI 首个非选项参数或单实例转发参数到达时调用
    StrEventFn onFileDrop;               // DUI_EVT_FILE_DROP 到达时调用 (仅 allowExternalDrop=false 时生效)
    EmbeddedHtmlFn onBuildEmbeddedHtml;  // 可选: 在 Dream::Init 之后按需组装编译期内嵌 HTML (跳过 --selftest)
    DWebView::NavFn customNavFn;         // 自定义导航拦截器 (非空时覆盖默认本地导航锁)
    DVoid* customNavUd;
    ShutdownFn onShutdown;  // 退出时先于 DWebShellBase::Shutdown 与 web.Destroy 调用
    DVoid* ud;

    DWebShellAppConfig()
        : appName("DreamApp"),
          devWebDir(NULL),
          indexPage("index.html"),
          defaultShotFile("shot.png"),
          defaultSelfTestFile("selftest.txt"),
          embeddedHtml(NULL),
          secureVirtualOrigin(NULL),
          missingHtml(NULL),
          singleInstanceKey(NULL),
          placementRegSubkey(NULL),
          width(1280),
          height(800),
          minWidth(900),
          minHeight(600),
          backColorRGB(0x0D1117U),
          macTitlebarDragHeight(36),
          macFrameless(false),
          initNet(true),
          lockLocalNavigation(true),
          allowExternalDrop(false),
          protectScreenCapture(false),
          disableDevToolsInRelease(false),
          nonPersistentWebData(false),
          shotDelayMs(2500),
          showFallbackMs(4000),
          onSelfTest(NULL),
          onInit(NULL),
          onPreWindowBind(NULL),
          onBind(NULL),
          onTick(NULL),
          onArg(NULL),
          onFileDrop(NULL),
          onBuildEmbeddedHtml(NULL),
          customNavFn(NULL),
          customNavUd(NULL),
          onShutdown(NULL),
          ud(NULL)
    {
    }
};


class DAPI DWebShellApp
{
public:
    // 导航锁白名单纯逻辑 (全平台编译可单测):
    // 仅允许 about:blank 以及与 expectedPageUrl 路径一致 (忽略 ?query/#hash, Windows 盘符大小写不敏感)
    // 的本地页 URL, 拒绝 http(s)/javascript/data 及任意外部 file:// 文档接管主框架。
    static DBool IsAllowedLocalNavUrl(DCStr targetUrl, DCStr expectedPageUrl);

    // 跨平台主入口: 完整驱动初始化、窗口/WebView、消息循环、截图与 A+ 安全析构。
    static DInt32 Run(DInt32 argc, char** argv, const DWebShellAppConfig& cfg);
};
