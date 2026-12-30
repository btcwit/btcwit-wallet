//
//  DUIWindow.h
//
//  跨平台窗口抽象 — Phase 0 平台适配层. 提供开窗 / 接事件 / 上屏位图三件
//  最小能力. GPU 渲染留 Phase 1; 控件树留 Phase 3.
//
//  使用模式 (single-window 主循环):
//    DUIWindow w;
//    w.Create("Hello", 800, 600);
//    w.Show();
//    DUIEvent ev;
//    while (w.IsAlive()) {
//        if (w.WaitEvent(&ev)) {
//            if (ev.type == DUI_EVT_CLOSE) break;
//            // ... handle ...
//            if (ev.type == DUI_EVT_REPAINT) {
//                // 准备 ARGB32 buffer, 调 Blit 上屏
//                w.Blit(argb, stride, w_, h_);
//            }
//        }
//    }
//
//  线程模型: 同 platform GUI 规则, 所有 DUIWindow API 在创窗那个线程调.
//

#pragma once

#include "DUIEvent.h"
#include "Base/DString.h"

// Win32 winuser.h 把 IsMaximized 当宏 (#define IsMaximized(h) IsZoomed(h)),
// 会和我们的 DUIWindow::IsMaximized 方法名冲突 (扩成 IsZoomed() 参数缺失).
// 这里 undef 掉, 让方法名通过 — 极少 caller 会真的需要 Win32 那个宏.
#ifdef IsMaximized
#undef IsMaximized
#endif
#ifdef IsMinimized
#undef IsMinimized
#endif


// Create flags — 控创窗 capability.
enum DUIWindowFlags
{
    DUI_WIN_DEFAULT = 0,        // 默认 — CPU Blit 路径
    DUI_WIN_GL = 1 << 0,        // GL-capable framebuffer (RGBA8 + Depth24)
    DUI_WIN_RESIZABLE = 1 << 1,
    DUI_WIN_FRAMELESS = 1 << 2, // 无 OS 边框 (DUILib 风格自绘 caption + 边)
    DUI_WIN_TOPMOST = 1 << 3,   // 始终顶 (悬浮工具 / 桌面挂件)
    DUI_WIN_POPUP = 1 << 4,     // Popup 风 — 无 caption, 不进 taskbar, 不抢焦点.
                                // 自动合并 FRAMELESS + TOPMOST + 隐藏 taskbar 项.
                                // 用作 menu / combo dropdown / tooltip overlay
                                // 走独立 native window 实现 (而非 in-window paint).
};


class DAPI DUIWindow
{
public:
    DUIWindow();
    ~DUIWindow();

    // 进程级 High-DPI 感知 (幂等). Create 内部会调; 应用若要在建窗前按真 DPI
    // 尺寸建窗 (HiDPI 屏等比放大), 先自行调一次 —— 未 aware 时 DPI 查询返 96。
    static DVoid EnableHighDpiAwareness();

    // 圆角窗 (无边框窗用). radiusPx=0 关。Win11 走 DWM 圆角 (平滑, 自动跟 resize);
    // 老系统 fallback 硬 region (锯齿)。region 不随 resize 自更新, 应用在尺寸变化时
    // 重调一次。maximized 时应传 0 (全屏不圆)。
    DVoid SetRoundedCorners(DInt32 radiusPx);

    // 标题栏与系统边框深浅色 (Win10 1809+/Win11 DWMWA_USE_IMMERSIVE_DARK_MODE = 20, 旧版 fallback 19;
    // Mac NSWindow.appearance). 深色主题下消除浅色系统给窗口套上的 1px 亮白 DWM 边框光晕或白底原生标题栏。
    DVoid SetDarkMode(DBool dark);

    // 创窗. flags 影响 framebuffer / pixel format.
    DBool Create(DStringA title, DInt32 width, DInt32 height, DInt32 flags = DUI_WIN_DEFAULT);

    // Show/Hide — 控制可见性. Show 默认在 Create 后被显式调用.
    DVoid Show();
    DVoid Hide();

    // 关窗 — 主动销毁 native 窗口. 之后 IsAlive 返 false.
    DVoid Close();

    // 最小化 / 最大化 / 还原 — 配合自绘标题栏的 min/max/restore 按钮.
    // Restore 同 Windows 的 SW_RESTORE: 最小化着就还原成最小化之前的样子 (之前最大化就仍是最大化), 否则取消最大化。
    // Linux/X11 上这些由窗口管理器执行 (EWMH / ICCCM), 是**异步**的: Maximize() 之后要等 WM 处理完
    // (事件循环里会收到 DUI_EVT_RESIZE) IsMaximized() 才读得到 true。Show() 之前调也有效 (作为初始状态)。
    DVoid Minimize();
    DVoid Maximize();
    DVoid Restore();
    DBool IsMaximized() const;

    // 由页面 / 自绘控件发起的"拖窗"与"拖边缩放" —— 交给系统自己的窗口移动/缩放
    // 循环去做 (贴边吸附、多显示器、双击最大化这些全是白拿的)。
    //
    // **这个调用是延后生效的 —— 这正是它存在的理由。**
    // 无边框窗口过去都是就地来一句
    //     ReleaseCapture(); SendMessage(hwnd, WM_NCLBUTTONDOWN, HTCAPTION, 0);
    // 从自绘控件里这么写没问题; 但从 **WebView 的消息回调里**这么写会崩:
    // 那句 SendMessage 会当场进系统的模态移动循环, 而那个循环会一直派发消息 ——
    // 包括派给 WebView 自己的窗口 —— 于是浏览器在自己的事件还没返回时被重入,
    // 崩在 EmbeddedBrowserWebView.dll 里。WebView2 明确不支持在事件处理函数里
    // 跑嵌套消息循环。
    // 这里改成 Post 一条自用消息, 等当前这条消息处理完、回到应用自己的消息循环
    // 之后才真正开始拖 —— 那时浏览器已经不在调用栈上了。
    //
    // Windows 与 Linux/X11 实装。X11 走 EWMH 的 _NET_WM_MOVERESIZE, 由窗口管理器接手 (没有 WM 或 WM
    // 不支持时返 false); 那边发一条消息是异步的, 不需要像 Windows 那样推迟。
    // Mac 返 false (Mac 无边框窗走 SetTitlebarDragHeight)。
    enum DragEdge
    {
        DRAG_MOVE = 0,      // 拖整个窗口 (标题栏)
        DRAG_LEFT, DRAG_RIGHT, DRAG_TOP, DRAG_BOTTOM,
        DRAG_TOPLEFT, DRAG_TOPRIGHT, DRAG_BOTTOMLEFT, DRAG_BOTTOMRIGHT
    };
    DBool BeginSystemDrag(DragEdge edge);

    // 真全屏 —— 铺满**整个显示器**, 连任务栏都盖掉。
    // 跟 Maximize 不是一回事: 最大化只占工作区, 任务栏还在, 而看片/看图要的是
    // 屏幕上一点别的都没有。off 时回到进全屏之前的位置和大小 (包括当时是不是
    // 最大化)。多显示器: 按窗口当前所在那块屏算。
    // 已经是目标状态时是空操作。返 true = 成功 (没实现该能力的平台返 false)。
    DBool SetFullscreen(DBool on);
    DBool IsFullscreen() const;

    DBool IsAlive() const;
    DBool IsVisible() const;
    DBool IsFrameless() const;     // Create 时传了 DUI_WIN_FRAMELESS 即 true
    DStringA GetError() const;

    // 当前 client-area 尺寸 (px).
    DVoid GetSize(DInt32* outW, DInt32* outH) const;

    // 把窗口左上角挪到屏幕坐标 (sx, sy), 不改大小。
    // 给弹出窗 (菜单 / 气泡) 用 —— 它们的位置是按锚点算出来的屏幕坐标, 跟父窗
    // 的 client 坐标系无关, 而且**可以落在父窗之外**。
    DVoid MoveTo(DInt32 screenX, DInt32 screenY);

    // 改成 w x h 的 **client** 尺寸 (跟 GetSize 同一坐标系), 不挪左上角。
    // 给"程序自己想换个形态"的场景用 —— 迷你播放器、折叠面板之类。
    // 注意 SetMinSize 会拦住比它更小的尺寸, 要缩得更小得先把下限放开。
    DVoid Resize(DInt32 w, DInt32 h);

    // 置顶 (总在其它窗口之上)。迷你播放器/悬浮工具条要的就是这个 ——
    // (Linux/X11: EWMH _NET_WM_STATE_ABOVE; Show() 之前调也有效。)
    // 缩小的意义本来就是"边干别的边看着它", 不置顶等于白缩。
    // 不改焦点: 调它不会把窗口抢到前台。
    DVoid SetTopMost(DBool on);

    // client 坐标 → 屏幕坐标。算弹出窗位置的必经一步: 菜单锚点 (某个控件的
    // 绝对 bounds) 是 client 坐标, 而弹出窗要的是屏幕坐标。
    DVoid ClientToScreen(DInt32 cx, DInt32 cy, DInt32* outSX, DInt32* outSY) const;

    // 窗口在屏幕上的 client 矩形 (屏幕坐标). 判"点是否落在本窗内"用。
    DVoid GetScreenRect(DInt32* outX, DInt32* outY, DInt32* outW, DInt32* outH) const;

    // ===== 全局输入状态 (不依赖任何窗口) =====
    // 弹出窗**故意不抢焦点** (原生菜单也不抢), 所以它收不到"失去激活"的消息,
    // 没法靠常规事件判断"用户点到别处了"。只能主动查全局鼠标状态。
    static DVoid GetGlobalCursorPos(DInt32* outX, DInt32* outY);
    static DBool IsMouseButtonDownGlobal();   // 左键或右键按下中
    DVoid SetTitle(DStringA title);

    // 非阻塞取一条事件. 队列空返 false (outEvent 未触).
    DBool PollEvent(DUIEvent* outEvent);

    // 阻塞直到下一条事件 (或窗口关闭). 关后返 false.
    DBool WaitEvent(DUIEvent* outEvent);

    // 阻塞等"有输入可处理"或超时 —— **不消费事件**, 返回后照常 PollEvent 排空。
    //   timeoutMs < 0 : 一直等 (纯静止界面, 直到用户动一下才醒)
    //   timeoutMs = 0 : 立刻返 (等价 poll)
    //   timeoutMs > 0 : 最多等这么久 (动画进行中 → 传到下一帧的剩余时间)
    // 返 true = 有输入到了; false = 超时 / 窗口已关。
    //
    // 为什么要它: 主循环原本是
    //     while (running) { while (PollEvent) dispatch; Paint(); }
    // PollEvent 走 PeekMessage 非阻塞 → 整个循环**空转占满一个核**, 而且以不
    // 受控的帧率狂画 (开了 vsync 才被 SwapBuffers 挡住, 没开就是纯浪费)。
    // 改成 "没活干就 WaitForInput 睡着" 之后, 静止界面的 CPU 占用 ≈ 0。
    DBool WaitForInput(DInt32 timeoutMs);

    // 把 ARGB32 像素 (top-left origin, BGRA byte order on Win-friendly) 直接
    // 上屏. 用于 Phase 0 CPU 绘制路径 (没 GPU 后端时的 fallback).
    //   argb:   pixel buffer
    //   stride: byte 跨度 (一般 = width * 4; 但允许 align padding)
    //   w/h:    blit 区域尺寸; <=0 走窗口 client size
    // 大小不匹配 → 简单 src-copy, 不缩放. 缩放交给 caller (Phase 1 GPU 来).
    DVoid Blit(const DByte* argb, DInt32 stride, DInt32 w, DInt32 h);

    // 在窗口顶部铺一条**透明的可拖动条** (px 是点; 0 = 撤掉)。
    //
    // 只有 macOS 需要它, 而且是必需的: 无边框/内容顶到标题栏的窗口
    // (NSWindowStyleMaskFullSizeContentView) 语义是"内容盖到标题栏底下并接管
    // 点击" —— 于是标题栏那一条谁也拖不动了。实测命中测试确认: 顶部 15px 命中
    // 的是内容里的 WKWebView, 不是 NSTitlebarContainerView。
    //
    // 这条 view 插在**内容之上、标题栏之下**: 红黄绿三个灯照常可点, 其余部分
    // 交给系统的窗口拖动 (贴边吸附/多显示器/双击缩放全都白拿)。代价是这条
    // 带子里的页面内容点不到 —— 所以页面要给它留出同样高度的空位。
    //
    // Win/Linux 是 no-op: 那边无边框窗的拖动走各自的老路 (Win 把按下转交
    // WM_NCLBUTTONDOWN HTCAPTION), 不需要这层。
    DVoid SetTitlebarDragHeight(DInt32 px);

    // Native handle: HWND on Win, Window (XID) on X11, NSWindow* on Mac.
    // Caller 拿了能直接和 platform API 互通. 不要 leak ownership.
    DVoid* NativeHandle() const;

    // IME: 设候选框出现位置 (client coords, top-left). Edit 控件焦点变 /
    // caret 位置变时调一次 — 候选窗口跟 caret 走, 不会飘出去. x/y < 0
    // 视作 "无效, 还原默认". 一般不用自己调: DUIControlTree 绑了窗口 (SetWindow) 时,
    // 焦点控件有文本光标 (DUIControl::GetCaretRect) 就自动调, 放在光标正下方。
    // Win: ImmSetCompositionWindow + ImmSetCandidateWindow; Linux/X11: XIM 的 XNSpotLocation;
    // Mac: NSTextInputClient 的 firstRectForCharacterRange: 按它回答。
    DVoid SetIMECandidatePos(DInt32 x, DInt32 y);

    // 鼠标 cursor 形状 enum — caller 在 hot widget 变化时调 SetCursor 同步.
    // 平台映射: Win 走 LoadCursor(IDC_xxx); X11 走 XCreateFontCursor; Mac 走
    // NSCursor.
    enum CursorShape
    {
        CURSOR_ARROW = 0,  // 默认
        CURSOR_HAND,       // 手指 (button / link hover)
        CURSOR_IBEAM,      // I-beam (text edit)
        CURSOR_SIZE_WE,    // 左右拉伸 (vertical splitter)
        CURSOR_SIZE_NS,    // 上下拉伸 (horizontal splitter)
        CURSOR_CROSS,      // 十字
        CURSOR_WAIT,       // 沙漏 / 转圈
        CURSOR_GRAB,       // 张开的抓手 ✋ (可平移的图/画布 hover — 非"手指")
        CURSOR_GRABBING,   // 握紧的拳 ✊ (正在拖动平移)
        CURSOR_NONE        // 隐藏系统光标 (供游戏 GPU 自绘 War3 铁手套/红色目标圈光标，移出客户区自动恢复)
    };
    DVoid SetCursor(CursorShape s);

    // 最小窗口尺寸 — 拖角 resize 不会缩到比这更小. 0/0 = 无限制.
    // (Win32: 走 WM_GETMINMAXINFO 限 ptMinTrackSize.)
    DVoid SetMinSize(DInt32 w, DInt32 h);

    // ===== 窗口背景色 =====
    // 默认: 窗口**不画**自己的背景。这是给 GL 应用和"托管子窗口"应用留的 ——
    // 它们 (GL 的 Clear / WebView / 视频 / 原生控件) 自己盖满整个 client 区,
    // 系统再刷一遍只会闪 (resize 的模态循环里尤其明显, 会整窗反复刷白)。
    // 代价是: 一旦盖不住 —— 还没初始化完、正在拆、尺寸没跟上 —— 露出来的就是
    // 一片没人画过的像素, 看上去是一种不属于应用的底色。
    // 设了背景色就改成"由窗口填这个色", 那些瞬间露的至少是应用自己的颜色。
    // rgb 是 0x00RRGGBB。ClearBackColor 恢复默认的"不画"。
    // 各平台: Win / Linux(X11) 已实现; Mac / iOS / Android 目前只记录, 不影响绘制。
    DVoid SetBackColor(DUInt32 rgb);
    DVoid ClearBackColor();
    DBool GetBackColor(DUInt32* outRgb) const;   // 返回"设过没有"; outRgb 可为 NULL

    // ===== Frameless 窗口 hit-test 回调 =====
    // 自绘标题栏时 (DUI_WIN_FRAMELESS), 系统不知道"哪块是 caption 哪块是 close 按钮",
    // 需要 app 提供回调. 鼠标 hover 任何 client 内坐标都会 query 一次, 返回值
    // 告诉 Win32 这块是什么 → 系统自动驱动 drag-window / min/max/close.
    //
    // 注: 4 边/4 角 8px 的 resize 区域 window 内部已硬编, 不走回调; 回调只
    // 决定 "caption 拖窗 vs 按钮 vs 普通 client".
    enum HitTest
    {
        HIT_CLIENT = 0,         // 普通 widget — 鼠标事件正常分派
        HIT_CAPTION,            // 拖窗区 — 按下后系统 move-loop (跟系统标题栏一致)
        HIT_MIN_BUTTON,         // 最小化按钮 — 系统 release 时调 ShowWindow(SW_MINIMIZE)
        HIT_MAX_BUTTON,         // 最大化 / 还原按钮 — 系统切换 maximize/restore
        HIT_CLOSE_BUTTON        // 关闭按钮 — 系统 post WM_CLOSE
    };
    // 回调签名: 输入 client-area 坐标 (top-left 原点), 输出 HitTest 类型.
    typedef HitTest (*HitTestFn)(DInt32 clientX, DInt32 clientY, DVoid* userData);
    DVoid SetHitTestFn(HitTestFn fn, DVoid* userData);

    // Paint callback — Win32 模态 resize/move 循环期间, app 主 loop 不跑, 帧
    // 没法更新, 窗口看到 stale / 残影像素. WM_SIZE/WM_MOVE/WM_PAINT 内会同步
    // 调一次本回调, 让 app "再画一帧" 跟上当前 client size. 回调里 caller 应:
    //   1. read 新 client size (GetSize), 重 layout root + 各 widget
    //   2. r.Begin() / r.Clear() / tree.PaintAll() / r.End() 跑一遍
    // 不 set 也行 — 那样 resize 会有残影, 拖完才追上.
    typedef DVoid (*PaintFn)(DVoid* userData);
    DVoid SetPaintCallback(PaintFn fn, DVoid* userData);
    // 显式触发已注册的 paint callback (DUIApp 多窗 loop 用; 没注册 → no-op).
    DVoid InvokePaintCallback();

    // 给"窗口由系统提供"的平台用 (Android NativeActivity / iOS UIApplication).
    // 把外部传入的 native window 接管, 不自起窗口.
    //   Android: nativeHandle = ANativeWindow* (caller 应 ANativeWindow_acquire'd)
    //   iOS:     nativeHandle = UIWindow*
    //   Mac/Win/Linux: 不需要 (本接口 no-op 返 false).
    DBool NativeAttach(DVoid* nativeHandle, DInt32 width, DInt32 height);

    // 由外部 push 事件入队 (Android JNI / iOS bridge 用 — 平台事件不走 native loop).
    // PC 平台一般用不到; 如果调了, 等价于在 native 事件之外加塞一条 synthetic event.
    DVoid PushEvent(const DUIEvent& e);

    // 给 DUIGLContext 等内部子系统的 platform-specific 内部状态 accessor.
    // 用 void* + opaque-id 字段避免泄露平台 native 类型 (X11/HWND/...) 到 caller.
    // Linux: dpy=(Display*), win=(Window), aux=(XVisualInfo*) — 仅 DUI_WIN_GL 有效.
    // Win:   dpy=(HWND), win=0,           aux=NULL.
    // Mac:   dpy=(NSWindow*), win=0,      aux=(NSView*).
    // 其它平台 全 0/NULL.
    struct PlatformInternal
    {
        DVoid* dpy;
        DUInt64 win;
        DVoid* aux;
    };
    DVoid GetPlatformInternal(PlatformInternal* out) const;

    // Forward 声明 — 公开为让 platform-specific 自由函数 (WndProc / NSView 等)
    // 能 cast 用. 实际 layout 仍 .cpp 私有 (各 backend 自己定义).
    struct Impl;

private:
    // 背景色存在类里而不是各平台的 Impl 里 —— 存取是纯数据, 没必要五份平台代码
    // 各写一遍。各平台只需实现 _ApplyBackColor (真正"怎么画")。
    DVoid _ApplyBackColor();

    DUInt32 m_backRgb = 0;
    DBool   m_hasBack = false;

    Impl* m_impl;

    D_DISALLOW_COPY_AND_ASSIGN(DUIWindow)
};


// =====================================================================
// DUITrayIcon — 系统托盘图标 (Mac: 菜单栏右侧的状态栏图标) + 菜单 + 气泡通知.
//
// Win32 走 Shell_NotifyIcon (NIM_ADD/MODIFY/DELETE); Mac 走 NSStatusItem; Linux 走 D-Bus 上的
// StatusNotifierItem (KDE / GNOME 的 AppIndicator 扩展 / XFCE、MATE 插件都认) + dbusmenu 菜单 + 桌面通知。
// Linux 没有 SNI 宿主的桌面 (老式 XEmbed 托盘) 后续接 —— 在那之前那种桌面上 Show 返 false。
//
// 用法:
//   DUITrayIcon tray;
//   tray.Attach(&parentWin);                  // 绑 owner window (Win 需要, 托盘消息走它的窗口过程)
//   tray.SetTooltip("My App");
//   tray.SetIcon(px, 32, 32, true);           // 单色图标, 系统按任务栏 / 菜单栏明暗着色
//   tray.AddMenuItem("显示", onShow, ud);      // 有菜单: Win 右键弹菜单, Mac 点一下弹菜单
//   tray.AddMenuSeparator();
//   tray.AddMenuItem("退出", onQuit, ud);
//   tray.SetOnLeftClick(fn, ud);              // 没菜单时 (或 Win 的左键) 走回调
//   tray.Show();
//   // 退出前 tray.Hide() 不留垃圾.
//
// 同一时刻只支持一个托盘对象 (Win 的托盘消息路由按单实例写)。所有调用都在 UI 线程。
// =====================================================================

class DAPI DUITrayIcon
{
public:
    typedef DVoid (*ClickFn)(DVoid* userData);

    DUITrayIcon();
    ~DUITrayIcon();

    // 绑 owner window. Win 必须先 Create 过 (拿 HWND), 托盘回调走它; Mac 不需要 (调了也无害)。
    DVoid Attach(DUIWindow* owner);
    DVoid SetTooltip(DStringA s);  // UTF-8; Win 上最多 127 个 UTF-16 码元, 超长截断
    // 图标像素: BGRA (同 DUIClipboard 的图片约定), 非预乘 alpha, 行从上到下, 紧密排列 (行宽 w*4)。
    // 16 / 32 px 见方最常用 (Win 托盘按 DPI 取 16~32; Mac 菜单栏按 18pt 高缩放), 最大 256。
    // monochrome = true: 单色图标, 只用 alpha —— Mac 当 template image (系统按菜单栏明暗着色, 深色模式下
    // 不会黑字看不见); Win 按任务栏明暗涂成白 / 黑。颜色通道被忽略。
    // 不设 = Win: exe 自带的第一个图标, 没有就是系统的通用程序图标; Mac: App 图标。显示中调也立即换。
    DBool SetIcon(const DByte* bgra, DInt32 w, DInt32 h, DBool monochrome = false);
    // 没有图标文件的 App 用一个字当托盘图标 (乐悉词典的 "乐"): 用系统字体把 codepoint 光栅成 size×size 的
    // BGRA —— 白色 + 字形 alpha, 字居中、占满 88% (菜单栏 / 托盘的图标都这么留边), 配 SetIcon(..., true)。
    // 字体里没有这个字 / size 不在 1..256 返 false。纯函数, 不碰托盘状态。
    static DBool RenderGlyphIcon(DUInt32 codepoint, DInt32 size, DByte* outBGRA);
    DVoid SetOnLeftClick(ClickFn fn, DVoid* ud) { m_onLeft = fn; m_leftUd = ud; }
    DVoid SetOnRightClick(ClickFn fn, DVoid* ud) { m_onRight = fn; m_rightUd = ud; }

    // 托盘菜单 (UTF-8 文字)。有菜单时: Win 右键弹菜单 (不再调右键回调, 左键回调照旧); Mac 左右键都弹菜单
    // (系统惯例, 两个回调都不调)。选中某项调它的回调。最多 32 项 (含分隔线), 满了 AddMenuItem 返 -1。
    // 显示中改菜单立即生效。
    DInt32 AddMenuItem(DStringA label, ClickFn fn, DVoid* ud);  // 返这一项的序号
    DVoid AddMenuSeparator();
    DVoid ClearMenu();
    DInt32 GetMenuItemCount() const
    {
        return m_menuCount;
    }  // 含分隔线

    // Win: NIM_ADD。返回这次加没加上; 加不上 (开机自启时 Explorer 还没起来) 也记着"要显示",
    // Explorer 起来 / 重启后 (TaskbarCreated) 自动再加, Hide 之前一直如此。Mac: 在菜单栏加状态栏图标。
    DBool Show();
    DVoid Hide();
    DBool IsVisible() const { return m_visible; }

    // 气泡通知 — Win 走 NIF_INFO; Linux 走 org.freedesktop.Notifications (没有通知服务返 false);
    // Mac 暂未实现 (要签名的 App 包 + 用户授权), 返 false. 都要先 Show 成功.
    DBool ShowNotification(DStringA title, DStringA body);

    // 内部 — Win WndProc 收到 tray callback (WM_APP+1) 时调.
    DVoid _HandleTrayMessage(DUInt32 mouseMsg);
    // 内部 — 按当前状态 (重新) 加到托盘; Show 与 Explorer 重启 (TaskbarCreated) 时调.
    DBool _Recreate();
    // 内部 — 平台实现用 (Linux 的 SNI 要读提示、按宿主在不在改可见状态、主循环泵它的连接)
    const DStringA& _Tooltip() const
    {
        return m_tooltip;
    }
    DVoid _SetVisible(DBool v)
    {
        m_visible = v;
    }
    // 内部 — 平台层收到点击 / 选中菜单项时调 (按上面的规则分给回调).
    DVoid _OnClick(DBool right);
    DVoid _OnMenuItem(DInt32 index);
    // 内部 — 菜单项读取 (平台层建原生菜单用). 分隔线: label 空且 fn 为 NULL.
    DBool _GetMenuItem(DInt32 index, DStringA* label, DBool* separator) const;
    struct Impl;
    Impl* _LinuxImpl() const
    {
        return m_impl;
    }  // 内部 — Linux 的主循环接入 (DUITrayLinux.cpp) 用

private:
    enum
    {
        kMaxMenu = 32
    };
    struct MenuItem
    {
        DStringA label;
        ClickFn fn;
        DVoid* ud;
        DBool separator;
    };
    DVoid _MenuChanged();  // 平台层: 显示中就重建原生菜单

    DUIWindow* m_owner;
    DStringA m_tooltip;
    DBool m_visible;
    ClickFn m_onLeft;
    DVoid* m_leftUd;
    ClickFn m_onRight;
    DVoid* m_rightUd;
    MenuItem m_menu[kMaxMenu];
    DInt32 m_menuCount;
    Impl* m_impl;

    D_DISALLOW_COPY_AND_ASSIGN(DUITrayIcon)
};


// =====================================================================
// DUIApp — 多窗口主循环 helper.
//
// 单窗口场景 caller 自己写 while(win.IsAlive()) { Poll+Paint } 即可. 多窗口
// (主窗 + popup / 多 doc 窗) 走 DUIApp 省事:
//
//   DUIApp app;
//   app.AddWindow(&mainWin);
//   app.AddWindow(&popupWin);
//   app.Run();   // 任一活窗口活着就继续, 全死退出
//
// 每帧: PeekMessage 一次 (它给所有 HWND drain → WndProc 路由), 然后调每个
// window 的 paint callback (caller 在 win.SetPaintCallback 注册过). 没 paint
// callback 的 window 不画 (caller 自己负责).
// =====================================================================

class DAPI DUIApp
{
public:
    DUIApp();
    ~DUIApp();
    DVoid AddWindow(DUIWindow* w);
    DVoid RemoveWindow(DUIWindow* w);
    DInt32 GetWindowCount() const;
    DUIWindow* GetWindow(DInt32 idx) const;
    DBool HasAliveWindow() const;
    DVoid Run();    // 直到 HasAliveWindow == false
    DVoid Tick();   // 单次 poll + paint 全部 windows (caller 想自己控 loop 用)

private:
    DUIWindow* m_wins[16];  // 上限 16 (一般足) — 超了直接 ignore
    DInt32 m_count;

    D_DISALLOW_COPY_AND_ASSIGN(DUIApp)
};
