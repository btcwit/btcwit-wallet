//
//  DUIWindow.cpp
//
//  Phase 0 跨平台窗口实装. 分平台条件编译:
//    BUILD_FOR_WINDOWS — Win32 (user32 + gdi32)
//    BUILD_FOR_LINUX   — Xlib (X11)
//    其它               — stub (Create 直接返 false, 标 lastError)
//

#include "DUIWindow.h"
#include "DUIScreen.h"
#include "DUITheme.h"
#include "Base/DStdLib.h"
#include "Base/DMemAlloc.h"
#include "Base/DNew.h"
#include "Base/DUTF8.h"  // X11 上屏文字 UTF-8 → UTF-16 码元 (DUI_EVT_CHAR)


// 环形事件队列 — 各 backend WndProc / X11 event handler push, PollEvent pop.
// 容量 256 够 60fps 几秒积压.
#define _DUIEV_CAP 256
struct _DUIEvQ
{
    DUIEvent buf[_DUIEV_CAP];
    DInt32 head;
    DInt32 tail;
    _DUIEvQ() : head(0), tail(0) {}
    DBool Push(const DUIEvent& e)
    {
        DInt32 next = (tail + 1) % _DUIEV_CAP;
        if (next == head) return false;  // 满, 丢弃
        buf[tail] = e;
        tail = next;
        return true;
    }
    DBool Pop(DUIEvent* out)
    {
        if (head == tail) return false;
        *out = buf[head];
        head = (head + 1) % _DUIEV_CAP;
        return true;
    }
    DBool IsEmpty() const
    {
        return head == tail;
    }
};


#if defined(BUILD_FOR_WINDOWS)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shellapi.h>  // HDROP / DragQueryPoint / DragFinish (旧由 DConfig 透传 shellapi.h)
#include <imm.h>       // IMM API — IME composition / candidate window 控制
#include <oleacc.h>    // IAccessible / CreateStdAccessibleObject (a11y)
#pragma comment(lib, "oleacc.lib")
#pragma comment(lib, "imm32.lib")

struct DUIWindow::Impl
{
    HWND hwnd;
    DBool alive;
    DBool visible;
    DBool frameless;  // DUI_WIN_FRAMELESS — 自绘 caption
    DBool resizable;  // DUI_WIN_RESIZABLE — 未置时禁最大化/缩放
    DBool tracking;   // TrackMouseEvent(TME_LEAVE) 已武装?
    DBool leftBtnDown;  // 左键正在 client 区内按下 (配对 SetCapture/ReleaseCapture)
    DInt32 width;
    DInt32 height;
    DStringA lastError;
    _DUIEvQ q;
    HCURSOR cursor;              // 当前 hover cursor — WM_SETCURSOR 用它
    DBool hideCursor;            // CURSOR_NONE 态: 客户区内隐藏系统光标，非客户区自动恢复
    DUIWindow::HitTestFn hitFn;  // frameless 模式查 caption / 按钮区
    DVoid* hitUd;
    DUIWindow::PaintFn paintFn;  // WM_SIZE/MOVE 期间同步重绘 — 避免 stale 像素
    DVoid* paintUd;
    DInt32 minW, minH;           // SetMinSize — 0 = 无限制
    HBRUSH backBrush;            // SetBackColor 的画刷; NULL = 不画背景 (默认)
    DBool fullscreen;            // SetFullscreen 状态
    WINDOWPLACEMENT savedPlace;  // 进全屏前的窗口位置 (退出时原样放回)
    DInt32 pendingDrag;          // BeginSystemDrag 排队中的边 (-1 = 没有)
    DInt32 dwmCornerPref;        // Win11 DWM 圆角偏好缓存 (-1 = 未设, 1 = 直角, 2 = 圆角)
    DInt32 dwmDarkMode;          // Win10/11 DWM 沉浸式深色模式缓存 (-1 = 未设, 0 = 浅色, 1 = 深色)
    DBool hasWinRgn;             // Win10 fallback 是否挂了圆角 HRGN
    Impl()
        : hwnd(NULL),
          alive(false),
          visible(false),
          frameless(false),
          resizable(false),
          tracking(false),
          leftBtnDown(false),
          width(0),
          height(0),
          cursor(NULL),
          hideCursor(false),
          hitFn(NULL),
          hitUd(NULL),
          paintFn(NULL),
          paintUd(NULL),
          minW(0),
          minH(0),
          backBrush(NULL),
          fullscreen(false),
          pendingDrag(-1),
          dwmCornerPref(-1),
          dwmDarkMode(-1),
          hasWinRgn(false)
    {
        savedPlace.length = sizeof(savedPlace);
    }
    ~Impl()
    {
        if (backBrush) DeleteObject(backBrush);
    }
    D_DISALLOW_COPY_AND_ASSIGN(Impl)
};

// Tray icon dispatch — DUITrayIcon 实装段会 set 这个 fn pointer; WndProc 收到
// WM_APP+1 时 fwd 给它. 走 fn pointer 避免 WndProc 直接依赖 DUITrayIcon 完整
// 定义 (定义在文件后面).
static DVoid (*_g_trayDispatchFn)(DUInt32 mouseMsg) = NULL;
// Explorer 重启 (崩溃 / 手动结束再开) 后广播的 "TaskbarCreated" —— 注册消息, id 运行时才知道, 所以不能写进
// switch。收到时托盘图标全没了, 要重新 NIM_ADD。DUITrayIcon::Attach 注册并 set 这两个。
static UINT _g_taskbarCreatedMsg = 0;
static DVoid (*_g_trayRecreateFn)() = NULL;
// 系统切深浅色 (WM_SETTINGCHANGE "ImmersiveColorSet"): 单色托盘图标要按新的任务栏颜色重涂
static DVoid (*_g_trayThemeFn)() = NULL;

// BeginSystemDrag 用的自用消息 —— 把"进系统拖动循环"推迟到当前这条消息处理完。
// 托盘占了 WM_APP+1。
static const UINT _DUI_BEGINDRAG_MSG = WM_APP + 2;

static LRESULT CALLBACK _DUIWndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    DUIWindow::Impl* self = (DUIWindow::Impl*)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
    if (!self) return DefWindowProcW(hwnd, msg, wp, lp);
    DUIEvent e;
    DInt32 mods = 0;
    if (GetKeyState(VK_SHIFT) & 0x8000) mods |= DUI_MOD_SHIFT;
    if (GetKeyState(VK_CONTROL) & 0x8000) mods |= DUI_MOD_CTRL;
    if (GetKeyState(VK_MENU) & 0x8000) mods |= DUI_MOD_ALT;
    if ((GetKeyState(VK_LWIN) | GetKeyState(VK_RWIN)) & 0x8000) mods |= DUI_MOD_SUPER;
    if (GetKeyState(VK_CAPITAL) & 0x0001) mods |= DUI_MOD_CAPS_LOCK;
    e.modifiers = mods;
    if (msg == _g_taskbarCreatedMsg && _g_taskbarCreatedMsg != 0)
    {
        if (_g_trayRecreateFn) _g_trayRecreateFn();
        return DefWindowProcW(hwnd, msg, wp, lp);
    }
    switch (msg)
    {
        case WM_CLOSE:
            e.type = DUI_EVT_CLOSE;
            self->q.Push(e);
            return 0;  // 不调 DefWindowProc, caller 决定关不关
        case WM_DESTROY:
            self->alive = false;
            return 0;
        case WM_ERASEBKGND:
            // 默认什么都不画: GL 自己 Clear() 整窗, 不让 Win32 默认刷 COLOR_WINDOW
            // 白底 — 否则 resize drag modal loop 期间整窗会被反复刷白 (app 主 loop
            // 没机会跑 GL Begin/End), 看起来就是 "白屏闪"。
            // 但"什么都不画"意味着盖不住的时候会露出没人画过的像素 (子窗口还没建好 /
            // 正在拆 / 尺寸没跟上)。SetBackColor 设过就填那个色, 至少露的是应用自己的
            // 底色。返 1 = 已处理, 不让 DefWindowProc 跑默认 erase。
            if (self->backBrush)
            {
                RECT rcb;
                GetClientRect(hwnd, &rcb);
                FillRect((HDC)wp, &rcb, self->backBrush);
            }
            return 1;
        case WM_GETMINMAXINFO:
            // 限最小 track 尺寸 — 拖角往里收时不让窗口比这小. 0 = 不设 (走默认).
            if (self->minW > 0 || self->minH > 0)
            {
                MINMAXINFO* mmi = (MINMAXINFO*)lp;
                if (self->minW > 0) mmi->ptMinTrackSize.x = self->minW;
                if (self->minH > 0) mmi->ptMinTrackSize.y = self->minH;
                return 0;
            }
            break;
        case WM_SETCURSOR:
            // 鼠标进 client 区 → 用 app cached cursor (DUIControlTree hot 切换时
            // 调 DUIWindow::SetCursor 同步过来). 非 client 区 (标题栏/border)
            // 走 DefWindowProc 显示标准缩放/移动光标.
            if (LOWORD(lp) == HTCLIENT)
            {
                if (self->hideCursor)
                {
                    ::SetCursor(NULL);
                    return TRUE;
                }
                if (self->cursor)
                {
                    ::SetCursor(self->cursor);
                    return TRUE;
                }
            }
            break;  // 落到 DefWindowProc
        case WM_NCCALCSIZE:
            // Frameless: 让 client 区域 = 整个窗口 (没 caption 也没 border 占位).
            // 无论 wp 是 TRUE 还是 FALSE 都一律返 0 (保留所有 client 空间, Electron /
            // Chromium HWNDMessageHandler 同款), 绝不落回 DefWindowProc 留出原生标题栏高度。
            if (self->frameless) return 0;
            break;
        case WM_NCACTIVATE:
            // Frameless: 激活/失活 (含拖窗、切焦点、截图工具切窗) 时绝不能在非最小化态下
            // 调 DefWindowProcA —— OpenGL 整窗 client 下 uxtheme!ThemeDefWindowProc 会无视
            // lp=-1 强行把 Win7 Basic 原生标题栏和浅蓝边框画到窗口 DC 上盖住自绘界面!
            // 直接返 TRUE (与 DUILib DMainFrameWindow 同款) 并立即触发 GL 重绘。
            if (self->frameless)
            {
                if (self->paintFn) self->paintFn(self->paintUd);
                e.type = DUI_EVT_REPAINT;
                self->q.Push(e);
                if (!::IsIconic(hwnd)) return (wp == 0) ? TRUE : FALSE;
                return DefWindowProcW(hwnd, WM_NCACTIVATE, wp, -1);
            }
            break;
        case WM_NCPAINT:
        case 0x00AE:  // WM_NCUAHDRAWCAPTION
        case 0x00AF:  // WM_NCUAHDRAWFRAME
            // Frameless: 拦截标准 WM_NCPAINT 以及非 DWM/OpenGL 下 uxtheme/user32 的
            // UAH 标题栏与边框绘制消息, 彻底阻止系统画出原生标题栏或边框。
            if (self->frameless) return 0;
            break;
        case WM_SETTEXT:
        case WM_SETICON:
            if (self->frameless)
            {
                // 临时摘掉 WS_VISIBLE 再调 DefWindowProc, 让系统只更新内部标题/图标而
                // 不触发 user32!xxxRedrawTitle 在窗口 DC 上重画原生标题栏 (Chromium ScopedRedrawLock 同款)。
                LONG_PTR oldSt = GetWindowLongPtrW(hwnd, GWL_STYLE);
                if (oldSt & WS_VISIBLE) SetWindowLongPtrW(hwnd, GWL_STYLE, oldSt & ~(LONG_PTR)WS_VISIBLE);
                LRESULT lr = DefWindowProcW(hwnd, msg, wp, lp);
                if (oldSt & WS_VISIBLE) SetWindowLongPtrW(hwnd, GWL_STYLE, oldSt);
                return lr;
            }
            break;
        case WM_ACTIVATE:
        case WM_EXITSIZEMOVE:
            if (self->paintFn) self->paintFn(self->paintUd);
            e.type = DUI_EVT_REPAINT;
            self->q.Push(e);
            break;
        case WM_NCLBUTTONDOWN:
            if (self->frameless)
            {
                LRESULT lr = DefWindowProcW(hwnd, msg, wp, lp);
                // 模态拖动/单击标题栏结束后立刻补绘一帧 OpenGL, 防止单击未移动时无 WM_MOVE 导致漏刷
                if (self->paintFn) self->paintFn(self->paintUd);
                e.type = DUI_EVT_REPAINT;
                self->q.Push(e);
                return lr;
            }
            break;
        case WM_NCLBUTTONDBLCLK:
            // 不可缩放的窗口 (没传 DUI_WIN_RESIZABLE) 双击标题栏不该最大化。
            // 自绘 caption 的窗返回 HTCAPTION 之后, 系统默认就会把双击当"最大化/
            // 还原", 框架原来没拦 —— 于是固定尺寸的登录框一双击就被拉满屏。
            if (self && !self->resizable) return 0;
            break;
        case WM_SYSCOMMAND:
            // 同理挡住来自其它路径的改尺寸 (系统菜单的"大小"/"最大化", Win+↑,
            // Aero snap). hit-test 只挡住鼠标拖边这一条路, 这些是另几条。
            if (self && !self->resizable)
            {
                DUInt32 sc = (DUInt32)(wp & 0xFFF0);
                if (sc == SC_MAXIMIZE || sc == SC_SIZE) return 0;
            }
            break;
        case WM_NCHITTEST:
            // Frameless 时全窗都是 client (WM_NCCALCSIZE 返 0), 系统不知道哪是
            // caption 哪是 resize 边. 这里手动 hit-test:
            //   1. 4 边 / 4 角 8px → HTLEFT/HTRIGHT/HTTOP/.../HTBOTTOMRIGHT
            //      (系统拿到这些值就驱动 native resize-loop, 拖角 = 拉伸窗口)
            //   2. 中间区 → 走 app hitFn 回调 — 返 caption / 按钮 / 普通 client
            // 不开 frameless → break, 走 DefWindowProc (有 native caption 自己 hit-test).
            if (self->frameless)
            {
                POINT pt;
                pt.x = (DInt16)(LOWORD(lp));
                pt.y = (DInt16)(HIWORD(lp));
                ScreenToClient(hwnd, &pt);
                RECT rc;
                GetClientRect(hwnd, &rc);
                // 最大化态: 边缘 hit-test 不要触发 (那样会出现"拉一下就还原")
                // — 仅在非 max 状态 enable resize 边.
                WINDOWPLACEMENT wp_ = { sizeof(wp_) };
                GetWindowPlacement(hwnd, &wp_);
                DBool maxed = (wp_.showCmd == SW_SHOWMAXIMIZED);
                // DPI-aware resize 命中区: 固定 8px 物理边在 2x 屏只有 4 逻辑 px,
                // 加上圆角吃掉一块, 几乎抓不住。按窗口 DPI 缩放, 且四角给更大的
                // 斜向抓取方块 (角比边好用 —— 一次锁定两轴做对角缩放)。
                // GetDpiForWindow 需 Win10 1607+, 取不到 (返 0) 退回 96。
                UINT ncDpi = GetDpiForWindow(hwnd);
                if (ncDpi == 0) ncDpi = 96;
                const DInt32 side = MulDiv(6, ncDpi, 96);     // 四边: 细
                const DInt32 corner = MulDiv(18, ncDpi, 96);  // 四角: 大方块 (斜向缩放)
                // **必须同时判 resizable** —— 这段 8px/18px 的缩放边命中区原来
                // 只看 maxed, 不看 DUI_WIN_RESIZABLE, 于是**所有** frameless 窗都
                // 是可缩放的, 哪怕调用方压根没要。固定尺寸的窗 (登录框/对话框)
                // 被拖动时, 自绘内容来不及跟上 client 尺寸, 就会露出撕裂/变形的
                // 中间态。不给缩放边 = 从源头上拖不动。
                if (!maxed && self->resizable)
                {
                    DBool cL = pt.x < corner, cR = pt.x >= rc.right - corner;
                    DBool cT = pt.y < corner, cB = pt.y >= rc.bottom - corner;
                    // 先判四角 (对角) — 命中即返斜向 HT, 系统自动给 ↖↗↙↘ 光标 + 缩放.
                    if (cT && cL) return HTTOPLEFT;
                    if (cT && cR) return HTTOPRIGHT;
                    if (cB && cL) return HTBOTTOMLEFT;
                    if (cB && cR) return HTBOTTOMRIGHT;
                    // 再判四边 (细).
                    if (pt.x < side) return HTLEFT;
                    if (pt.x >= rc.right - side) return HTRIGHT;
                    if (pt.y < side) return HTTOP;
                    if (pt.y >= rc.bottom - side) return HTBOTTOM;
                }
                // App 回调决定剩余区 — 默认 client (widget 接管事件).
                if (self->hitFn)
                {
                    DUIWindow::HitTest h = self->hitFn(pt.x, pt.y, self->hitUd);
                    switch (h)
                    {
                        case DUIWindow::HIT_CAPTION:
                            return HTCAPTION;
                        case DUIWindow::HIT_MIN_BUTTON:
                            return HTMINBUTTON;
                        case DUIWindow::HIT_MAX_BUTTON:
                            return HTMAXBUTTON;
                        case DUIWindow::HIT_CLOSE_BUTTON:
                            return HTCLOSE;
                        case DUIWindow::HIT_CLIENT:
                        default:
                            return HTCLIENT;
                    }
                }
                return HTCLIENT;
            }
            break;
        case WM_SIZE:
            self->width = LOWORD(lp);
            self->height = HIWORD(lp);
            e.type = DUI_EVT_RESIZE;
            e.width = self->width;
            e.height = self->height;
            self->q.Push(e);
            // 拖窗时同步重绘 — 模态 resize loop 不让主 loop 跑, 没这步 → 残影.
            if (self->paintFn) self->paintFn(self->paintUd);
            return 0;
        case WM_MOVE:
        {
            // 纯拖动 (只移动不 resize) 时 WM_SIZE 不发, 而模态 move 循环又阻塞主
            // loop → 不补这步窗口不重绘, 会露原生边框/残影 (跟 resize 同款坑)。
            // 注意: 从左/上边缘缩放窗口 (HTLEFT/HTTOP/HTTOPLEFT/HTBOTTOMLEFT) 时,
            // SetWindowPos 同时改变位置与尺寸, DefWindowProc(WM_WINDOWPOSCHANGED)
            // 会先派发 WM_MOVE 再派发 WM_SIZE。此时 HWND 客户区与 GL 帧缓冲已是新尺寸,
            // 但 self->width / self->height 尚未更新 (仍为上一步旧尺寸); 若在 WM_MOVE
            // 里用旧尺寸抢先重绘并 SwapBuffers, 会导致每步缩放都连刷"旧尺寸帧 + 新尺寸帧"
            // 两帧, 造成画面在缩放时上下抖动。因此当客户区尺寸已变时跳过 WM_MOVE 重绘,
            // 交由紧随其后的 WM_SIZE 同步新尺寸后单次重绘。
            RECT rc;
            if (GetClientRect(hwnd, &rc) &&
                ((DInt32)(rc.right - rc.left) != self->width || (DInt32)(rc.bottom - rc.top) != self->height))
            {
                break;
            }
            if (self->paintFn) self->paintFn(self->paintUd);
            break;
        }
        case WM_PAINT:
        {
            PAINTSTRUCT ps;
            BeginPaint(hwnd, &ps);
            EndPaint(hwnd, &ps);
            e.type = DUI_EVT_REPAINT;
            self->q.Push(e);
            return 0;
        }
        case WM_LBUTTONDOWN:
        case WM_RBUTTONDOWN:
        case WM_MBUTTONDOWN:
            e.type = DUI_EVT_MOUSE_DOWN;
            e.x = (DInt16)LOWORD(lp);
            e.y = (DInt16)HIWORD(lp);
            e.button = (msg == WM_LBUTTONDOWN)   ? DUI_BTN_LEFT
                       : (msg == WM_RBUTTONDOWN) ? DUI_BTN_RIGHT
                                                 : DUI_BTN_MIDDLE;
            if (msg == WM_LBUTTONDOWN)
            {
                self->leftBtnDown = true;
                SetCapture(hwnd);
            }
            self->q.Push(e);
            return 0;
        case WM_LBUTTONUP:
        case WM_RBUTTONUP:
        case WM_MBUTTONUP:
            e.type = DUI_EVT_MOUSE_UP;
            e.x = (DInt16)LOWORD(lp);
            e.y = (DInt16)HIWORD(lp);
            e.button = (msg == WM_LBUTTONUP) ? DUI_BTN_LEFT : (msg == WM_RBUTTONUP) ? DUI_BTN_RIGHT : DUI_BTN_MIDDLE;
            if (msg == WM_LBUTTONUP)
            {
                self->leftBtnDown = false;
                if (GetCapture() == hwnd) ReleaseCapture();
            }
            self->q.Push(e);
            if (msg == WM_LBUTTONUP && (e.x < 0 || e.y < 0 || e.x >= self->width || e.y >= self->height))
            {
                DUIEvent le;
                le.type = DUI_EVT_MOUSE_LEAVE;
                le.x = D_UI_FAR_AWAY;
                le.y = D_UI_FAR_AWAY;
                le.modifiers = e.modifiers;
                self->q.Push(le);
            }
            return 0;
        case WM_CAPTURECHANGED:
            if (self->leftBtnDown && (HWND)lp != hwnd)
            {
                self->leftBtnDown = false;
                e.type = DUI_EVT_MOUSE_UP;
                e.button = DUI_BTN_LEFT;
                e.x = D_UI_FAR_AWAY;
                e.y = D_UI_FAR_AWAY;
                self->q.Push(e);
            }
            return 0;
        case WM_LBUTTONDBLCLK:
            // 左键双击 (CS_DBLCLKS 才有)。序列是 DOWN→UP→DBLCLK→UP, 前面的 DOWN/UP
            // 照常派发 (拖动/点击不受影响), 这里补一条 DBLCLICK 给控件 (看图双击切缩放)。
            e.type = DUI_EVT_MOUSE_DBLCLICK;
            e.x = (DInt16)LOWORD(lp);
            e.y = (DInt16)HIWORD(lp);
            e.button = DUI_BTN_LEFT;
            self->q.Push(e);
            return 0;
        case WM_XBUTTONDOWN:
        case WM_XBUTTONUP:
        case WM_XBUTTONDBLCLK:
            e.type = (msg == WM_XBUTTONDOWN) ? DUI_EVT_MOUSE_DOWN
                     : (msg == WM_XBUTTONUP) ? DUI_EVT_MOUSE_UP
                                             : DUI_EVT_MOUSE_DBLCLICK;
            e.x = (DInt16)LOWORD(lp);
            e.y = (DInt16)HIWORD(lp);
            e.button = (HIWORD(wp) == XBUTTON2) ? DUI_BTN_X2 : DUI_BTN_X1;
            self->q.Push(e);
            return TRUE;  // Win32 规范: 处理 WM_XBUTTON* 必须返 TRUE, 避免鼠标驱动补发重复 APPCOMMAND
        case WM_MOUSEMOVE:
        {
            // 每次进 client 区都重新武装一次离开通知。Win32 的 TME_LEAVE 是
            // **一次性**的: 发过一条 WM_MOUSELEAVE 就自动解除, 所以必须在每条
            // MOUSEMOVE 上重挂, 不能只在 ENTER 时挂一次。
            // 没有这个: 鼠标直接从控件上滑出窗口后, Win32 不再发 MOUSEMOVE,
            // 最后一次的 hover 状态就永远留在那 —— 高亮不消。
            if (!self->tracking)
            {
                TRACKMOUSEEVENT tme;
                tme.cbSize = sizeof(tme);
                tme.dwFlags = TME_LEAVE;
                tme.hwndTrack = hwnd;
                tme.dwHoverTime = 0;
                if (TrackMouseEvent(&tme)) self->tracking = true;
            }
            e.type = DUI_EVT_MOUSE_MOVE;
            e.x = (DInt16)LOWORD(lp);
            e.y = (DInt16)HIWORD(lp);
            DInt32 btnMask = 0;
            if (wp & MK_LBUTTON) btnMask |= DUI_BTN_LEFT;
            if (wp & MK_RBUTTON) btnMask |= DUI_BTN_RIGHT;
            if (wp & MK_MBUTTON) btnMask |= DUI_BTN_MIDDLE;
            if (wp & MK_XBUTTON1) btnMask |= DUI_BTN_X1;
            if (wp & MK_XBUTTON2) btnMask |= DUI_BTN_X2;
            e.button = btnMask;
            self->q.Push(e);
            return 0;
        }
        case WM_MOUSELEAVE:
            self->tracking = false;
            e.type = DUI_EVT_MOUSE_LEAVE;
            e.x = D_UI_FAR_AWAY;
            e.y = D_UI_FAR_AWAY;
            self->q.Push(e);
            return 0;
        case WM_NCMOUSEMOVE:
            // 鼠标进了非客户区 (自绘窗里 hit-test 返 HTCAPTION 的那条标题带) ——
            // 人已经不在 client 上了, 但这**不算** MOUSELEAVE (还在同一个窗口里),
            // Win32 也不会为此发 MOUSEMOVE。标题栏按钮旁边一格就是 caption:
            // 从按钮平移到 caption, 按钮的 hover 会一直亮着。当"离开 client"处理。
            //
            // tracking 在这儿一物两用 —— 它为真就说明"上一次指针还在 client 里",
            // 于是这条 NC move 才是真正的那次跨越; 在 caption 上继续晃动时它已经
            // 是假, 不会每动一下就广播一轮。
            if (self->tracking)
            {
                self->tracking = false;
                e.type = DUI_EVT_MOUSE_LEAVE;
                e.x = D_UI_FAR_AWAY;
                e.y = D_UI_FAR_AWAY;
                self->q.Push(e);
            }
            // Frameless 窗绝不能把 WM_NCMOUSEMOVE 交给 DefWindowProc:
            // 拖动和双击由 WM_NCLBUTTONDOWN / WM_NCLBUTTONDBLCLK 触发, 与 NCMOUSEMOVE 无关;
            // 若把 NCMOUSEMOVE 落到 DefWindowProc, uxtheme/user32 会在右上角自绘原生 [_][□][X] 盖穿 OpenGL 界面!
            if (self->frameless) return 0;
            break;
        case WM_NCMOUSELEAVE:
            if (self->frameless) return 0;
            break;
        case WM_MOUSEWHEEL:
        {
            POINT pt = { (DInt16)LOWORD(lp), (DInt16)HIWORD(lp) };
            ScreenToClient(hwnd, &pt);
            e.type = DUI_EVT_MOUSE_WHEEL;
            e.x = pt.x;
            e.y = pt.y;
            // delta 是 SHORT, 精密触摸板会给 < 120 增量 (smooth scroll),
            // 不量化原样传, 上层自己累加触发"一格".
            e.wheelDelta = (DInt16)HIWORD(wp);
            self->q.Push(e);
            return 0;
        }
        case WM_MOUSEHWHEEL:
        {
            // 横向滚轮 (Win Vista+). 给宽 list / canvas 编辑器用. 注意
            // Win 横滚正向 = 右, 跟 wheelDelta (竖滚正 = 上) 一样直觉.
            POINT pt = { (DInt16)LOWORD(lp), (DInt16)HIWORD(lp) };
            ScreenToClient(hwnd, &pt);
            e.type = DUI_EVT_MOUSE_WHEEL;
            e.x = pt.x;
            e.y = pt.y;
            e.wheelDeltaX = (DInt16)HIWORD(wp);
            self->q.Push(e);
            return 0;
        }
        case WM_KEYDOWN:
        case WM_SYSKEYDOWN:
            if (msg == WM_SYSKEYDOWN && wp == VK_F4) break;
            e.type = DUI_EVT_KEY_DOWN;
            e.button = (DInt32)wp;
            self->q.Push(e);
            return 0;
        case WM_KEYUP:
        case WM_SYSKEYUP:
            e.type = DUI_EVT_KEY_UP;
            e.button = (DInt32)wp;
            self->q.Push(e);
            return 0;
        case WM_CHAR:
            e.type = DUI_EVT_CHAR;
            e.charCode = (DUInt32)wp;
            self->q.Push(e);
            return 0;
        case WM_SETFOCUS:
            e.type = DUI_EVT_FOCUS_IN;
            self->q.Push(e);
            return 0;
        case WM_KILLFOCUS:
            if (self->leftBtnDown)
            {
                self->leftBtnDown = false;
                if (GetCapture() == hwnd) ReleaseCapture();
                DUIEvent ue;
                ue.type = DUI_EVT_MOUSE_UP;
                ue.button = DUI_BTN_LEFT;
                ue.x = D_UI_FAR_AWAY;
                ue.y = D_UI_FAR_AWAY;
                ue.modifiers = e.modifiers;
                self->q.Push(ue);
            }
            e.type = DUI_EVT_FOCUS_OUT;
            self->q.Push(e);
            return 0;
        case WM_IME_COMPOSITION:
        {
            // IME 打字过程 — 用户在 IME 候选框里拼写, 还没确认.
            // lp 的 bit-mask 描述哪个 buffer 更新了:
            //   GCS_RESULTSTR  最终确认串 (用户按 Enter / 选了候选)
            //   GCS_COMPSTR    当前 preedit (composing) 串
            // Win 同时还会发 WM_CHAR (最终结果) — 这里 push 的两条事件给
            // 想看 preedit / 想看 commit 整段的 app. 不想用的话也无害.
            HIMC imc = ImmGetContext(hwnd);
            if (!imc) break;
            if (lp & GCS_RESULTSTR)
            {
                LONG nb = ImmGetCompositionStringW(imc, GCS_RESULTSTR, NULL, 0);
                if (nb > 0)
                {
                    wchar_t* wbuf = (wchar_t*)DALLOC(nb + (DInt32)sizeof(wchar_t));
                    if (wbuf)
                    {
                        ImmGetCompositionStringW(imc, GCS_RESULTSTR, wbuf, nb);
                        wbuf[nb / sizeof(wchar_t)] = 0;
                        DString ws(wbuf);
                        e.type = DUI_EVT_IME_COMMIT;
                        e.path = ws.ToUTF8();
                        self->q.Push(e);
                        DFREE(wbuf);
                    }
                }
            }
            if (lp & GCS_COMPSTR)
            {
                LONG nb = ImmGetCompositionStringW(imc, GCS_COMPSTR, NULL, 0);
                if (nb >= 0)
                {
                    wchar_t* wbuf = (wchar_t*)DALLOC((DUInt32)nb + (DUInt32)sizeof(wchar_t));
                    if (wbuf)
                    {
                        if (nb > 0) ImmGetCompositionStringW(imc, GCS_COMPSTR, wbuf, nb);
                        wbuf[nb > 0 ? nb / sizeof(wchar_t) : 0] = 0;
                        DString ws(wbuf);
                        DUIEvent pe;
                        pe.type = DUI_EVT_IME_PREEDIT;
                        pe.modifiers = mods;
                        pe.path = ws.ToUTF8();
                        self->q.Push(pe);
                        DFREE(wbuf);
                    }
                }
            }
            ImmReleaseContext(hwnd, imc);
            // 注: 不 return — 让 Win 走 DefWindowProc 完成 IME 默认行为
            // (绘候选框 / 接键盘等), 不然 IME 不工作.
            break;
        }
        case WM_IME_STARTCOMPOSITION:
            // 拼写开始. 让 OS 走默认 (候选框按上次 SetIMECandidatePos 的位置画).
            // 应用想感知开始可在收到首个 PREEDIT 事件时反应.
            break;
        case WM_IME_ENDCOMPOSITION:
            // 拼写结束 (上屏 / Esc 取消 / 删光拼音 / 失焦). 取消与删光时没有一条 GCS_COMPSTR 为空的
            // WM_IME_COMPOSITION, 不在这里补一条空 PREEDIT 的话, 编辑框里会一直挂着最后那段拼音。
            e.type = DUI_EVT_IME_PREEDIT;
            self->q.Push(e);
            break;
        case WM_IME_SETCONTEXT:
            // 拼写串由编辑框自己画在光标处 (DUIEdit / DUITextArea 收 IME_PREEDIT), 所以关掉输入法自己的
            // 组合浮窗, 不然同一段拼音画两份; 候选框 (ISC_SHOWUICANDIDATEWINDOW) 照旧由输入法画。
            // 必须接着交给 DefWindowProc —— 输入法的 UI 窗口靠它激活。
            return DefWindowProcW(hwnd, msg, wp, lp & ~(LPARAM)ISC_SHOWUICOMPOSITIONWINDOW);
        case WM_APP + 2:  // _DUI_BEGINDRAG_MSG —— 见 DUIWindow::BeginSystemDrag
        {
            if (!self) return 0;
            DInt32 edge = self->pendingDrag;
            self->pendingDrag = -1;
            if (edge < 0) return 0;
            static const int kHt[] = { HTCAPTION, HTLEFT,     HTRIGHT,      HTTOP,        HTBOTTOM,
                                       HTTOPLEFT, HTTOPRIGHT, HTBOTTOMLEFT, HTBOTTOMRIGHT };
            if (edge >= (DInt32)(sizeof(kHt) / sizeof(kHt[0]))) return 0;
            // 左键已经松了就别拖了。
            // 延后执行带来的唯一新风险就在这儿: 如果用户在这条消息被处理之前
            // 就松了手, 系统的移动循环等不到 WM_LBUTTONUP —— 窗口会一直粘着
            // 鼠标走, 直到用户再点一下。用物理键态挡掉 (GetAsyncKeyState 读的
            // 是此刻的真实状态, GetKeyState 读的是消息入队那会儿的)。
            if ((GetAsyncKeyState(VK_LBUTTON) & 0x8000) == 0) return 0;
            // 到这里已经回到应用自己的消息循环了, 进模态拖动循环是安全的。
            ReleaseCapture();
            SendMessageW(hwnd, WM_NCLBUTTONDOWN, (WPARAM)kHt[edge], 0);
            return 0;
        }
        case WM_APP + 1:
            // Tray callback (DUITrayIcon 注册的). lp 低 16 = 鼠标动作.
            if (_g_trayDispatchFn)
            {
                _g_trayDispatchFn((DUInt32)LOWORD(lp));
                return 0;
            }
            break;
        case WM_GETOBJECT:
        {
            // Accessibility — 屏读 (Narrator / NVDA) 通过 WM_GETOBJECT + OBJID_CLIENT
            // 拿 IAccessible. 我们目前给 CreateStdAccessibleObject 的标准 impl,
            // 它能让 屏读 看到窗口本身 (caption / size / focus). Widget tree 级
            // a11y (按钮/Edit/CheckBox 等用 DUIControl::GetAccessibilityRole/Name)
            // 需自定义 IAccessible 走 widget tree — 留 follow-up; 当前接入 OS
            // 路径让 Narrator 至少 announce "App, focused".
            if ((LONG)lp == (LONG)OBJID_CLIENT)
            {
                IAccessible* acc = NULL;
                HRESULT hr = CreateStdAccessibleObject(hwnd, OBJID_CLIENT, IID_IAccessible, (void**)&acc);
                if (SUCCEEDED(hr) && acc)
                {
                    LRESULT res = LresultFromObject(IID_IAccessible, wp, acc);
                    acc->Release();
                    return res;
                }
            }
            break;
        }
        case WM_DROPFILES:
        {
            // Explorer 拖文件进窗口. wp = HDROP, 用 DragQueryFile 拿文件
            // 个数 + 路径. 每个文件 push 一条 DUI_EVT_FILE_DROP, button=批次内序号, width=批次总数.
            HDROP hdrop = (HDROP)wp;
            POINT pt;
            DragQueryPoint(hdrop, &pt);                           // 相对 client 区
            UINT n = DragQueryFileW(hdrop, 0xFFFFFFFF, NULL, 0);  // 文件数
            DInt32 batchIdx = 0;
            for (UINT k = 0; k < n; k++)
            {
                UINT need = DragQueryFileW(hdrop, k, NULL, 0);  // 所需 wchar 长度
                if (need == 0) continue;
                wchar_t* wbuf = (wchar_t*)DALLOC((need + 1) * sizeof(wchar_t));
                if (!wbuf) continue;
                DragQueryFileW(hdrop, k, wbuf, need + 1);
                // UTF-16 → UTF-8 用 DString 桥接.
                DString ws(wbuf);
                DUIEvent dropE;
                dropE.type = DUI_EVT_FILE_DROP;
                dropE.x = pt.x;
                dropE.y = pt.y;
                dropE.width = (DInt32)n;
                dropE.button = batchIdx++;
                dropE.modifiers = mods;
                dropE.path = ws.ToUTF8();
                self->q.Push(dropE);
                DFREE(wbuf);
            }
            DragFinish(hdrop);
            return 0;
        }
        case WM_TOUCH:
        {
            // Win7+ 多点触摸. wp 低 16 位 = 输入点数, lp = HTOUCHINPUT.
            UINT nInputs = LOWORD(wp);
            if (nInputs == 0) break;
            TOUCHINPUT inputs[16];
            if (nInputs > 16) nInputs = 16;
            if (GetTouchInputInfo((HTOUCHINPUT)lp, nInputs, inputs, sizeof(TOUCHINPUT)))
            {
                for (UINT k = 0; k < nInputs; k++)
                {
                    DUIEvent te;
                    // TOUCHINPUT.x/y 是 0.01 像素单位的屏幕坐标 → 转 client px.
                    POINT pt = { (LONG)(inputs[k].x / 100), (LONG)(inputs[k].y / 100) };
                    ScreenToClient(hwnd, &pt);
                    te.x = pt.x;
                    te.y = pt.y;
                    te.touchId = (DInt32)inputs[k].dwID;
                    te.modifiers = mods;
                    if (inputs[k].dwFlags & TOUCHEVENTF_DOWN)
                        te.type = DUI_EVT_TOUCH_DOWN;
                    else if (inputs[k].dwFlags & TOUCHEVENTF_UP)
                        te.type = DUI_EVT_TOUCH_UP;
                    else
                        te.type = DUI_EVT_TOUCH_MOVE;
                    self->q.Push(te);
                    // 单指触摸也合成一条 mouse 事件 (向后兼容老 widget — 它们
                    // 只听 mouse). primary 触点 (TOUCHEVENTF_PRIMARY 在 dwFlags
                    // 里) 才合成, 多指不合成防止双触.
                    if (inputs[k].dwFlags & TOUCHEVENTF_PRIMARY)
                    {
                        DUIEvent me = te;
                        me.button = DUI_BTN_LEFT;
                        if (te.type == DUI_EVT_TOUCH_DOWN)
                            me.type = DUI_EVT_MOUSE_DOWN;
                        else if (te.type == DUI_EVT_TOUCH_UP)
                            me.type = DUI_EVT_MOUSE_UP;
                        else
                            me.type = DUI_EVT_MOUSE_MOVE;
                        self->q.Push(me);
                    }
                }
                CloseTouchInputHandle((HTOUCHINPUT)lp);
                return 0;
            }
            break;
        }
        case WM_SETTINGCHANGE:
            // Win10/11 用户在 Settings > Colors 切 light/dark 时 OS 给
            // WM_SETTINGCHANGE, lParam 指 "ImmersiveColorSet" 字串 (其它
            // setting change 不带这个值 — UI 不感兴趣过滤掉).
            if (lp && (DStdLib::strcmp((const char*)lp, "ImmersiveColorSet") == 0 ||
                       (((const char*)lp)[0] == 'I' && DStdLib::wcscmp((DCWStr)lp, (DCWStr)L"ImmersiveColorSet") == 0)))
            {
                if (_g_trayThemeFn) _g_trayThemeFn();
                e.type = DUI_EVT_THEME_CHANGED;
                self->q.Push(e);
            }
            return 0;
        case WM_DPICHANGED:
            // 跨屏拖动 (e.g. 100% → 150%) OS 给 WM_DPICHANGED, wp 高低位
            // 是新 DPI X/Y, lp 指 RECT 是建议新窗口位置/大小. 不响应窗口
            // 不动 → 内容仍按旧 scale 绘 → bilinear 拉伸糊. 这里按建议
            // 矩形 reposition + push DPI_CHANGED 事件给应用层 (后续应用
            // 可重 LoadFromMemory rasterize 字体 + relayout 控件).
            {
                RECT* suggested = (RECT*)lp;
                if (suggested)
                {
                    SetWindowPos(hwnd, NULL, suggested->left, suggested->top, suggested->right - suggested->left,
                                 suggested->bottom - suggested->top, SWP_NOZORDER | SWP_NOACTIVATE);
                }
                e.type = DUI_EVT_DPI_CHANGED;
                // wp 高 16-bit = DPI Y, 低 16-bit = DPI X. 取 X (一般一致).
                e.charCode = LOWORD(wp);  // 复用 charCode 字段传 DPI raw 值
                self->q.Push(e);
            }
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

DUIWindow::DUIWindow()
{
    m_impl = ::new (DNewNothrow) Impl();
}

DUIWindow::~DUIWindow()
{
    Close();
    delete m_impl;
}

// UTF-8 (DreamUI 内部窄串统一 UTF-8) → UTF-16 再喂 Win32 W-API 设窗口标题。
// 旧版把 UTF-8 字节直接喂 CreateWindowExA/SetWindowTextA, 中文 Windows 按 ANSI
// 代码页 (GBK/936) 解这些 UTF-8 字节 → 标题栏/任务栏乱码 (desktop app → 鑻滄儢鐪嬪浘)。
// Windows 内部窗口文本本就是 Unicode 存储, 给正确 UTF-16 即正常显示 (与窗口类的
// A/W 无关)。
static DVoid _DUISetWindowTitleUtf8(HWND hwnd, const char* utf8)
{
    if (hwnd == NULL) return;
    WCHAR wbuf[512];
    wbuf[0] = 0;
    if (utf8 != NULL && utf8[0] != 0)
    {
        int n = MultiByteToWideChar(CP_UTF8, 0, utf8, -1, wbuf, 512);
        if (n <= 0) wbuf[0] = 0;  // 非法 UTF-8 / 超长 → 退空标题, 绝不喂乱码
    }
    SetWindowTextW(hwnd, wbuf);
}

DBool DUIWindow::Create(DStringA title, DInt32 width, DInt32 height, DInt32 flags)
{
    if (!m_impl) return false;
    if (m_impl->alive)
    {
        m_impl->lastError = "already created";
        return false;
    }
    // POPUP 自动 imply FRAMELESS + TOPMOST.
    if (flags & DUI_WIN_POPUP) flags |= DUI_WIN_FRAMELESS | DUI_WIN_TOPMOST;
    m_impl->frameless = (flags & DUI_WIN_FRAMELESS) != 0;
    m_impl->resizable = (flags & DUI_WIN_RESIZABLE) != 0;
    // High-DPI 感知 (幂等). 应用若要在 Create 前拿到真 DPI 尺寸建窗, 可先自行
    // 调 DUIWindow::EnableHighDpiAwareness() —— 未 aware 时 DPI 查询返 96。
    EnableHighDpiAwareness();
    HINSTANCE hi = GetModuleHandleW(NULL);
    static DBool s_classRegistered = false;
    const wchar_t* CLASS_NAME = L"DUIWindowCls";
    if (!s_classRegistered)
    {
        WNDCLASSEXW wc = { 0 };
        wc.cbSize = sizeof(wc);
        // 不要 CS_HREDRAW | CS_VREDRAW — 那样 WM_SIZE 都会 invalidate 全窗口,
        // 配 hbrBackground=NULL + WM_ERASEBKGND 吃掉之后, 仅靠 GL 自己重画
        // 就能压制白屏 flicker.
        wc.style = CS_OWNDC | CS_DBLCLKS;  // GL ctx 需 private DC; CS_DBLCLKS 让系统发 WM_LBUTTONDBLCLK
        wc.lpfnWndProc = _DUIWndProc;
        wc.hInstance = hi;
        wc.hIcon = (HICON)LoadImageW(hi, MAKEINTRESOURCEW(1), IMAGE_ICON, GetSystemMetrics(SM_CXICON),
                                     GetSystemMetrics(SM_CYICON), LR_SHARED);
        wc.hIconSm = (HICON)LoadImageW(hi, MAKEINTRESOURCEW(1), IMAGE_ICON, GetSystemMetrics(SM_CXSMICON),
                                       GetSystemMetrics(SM_CYSMICON), LR_SHARED);
        wc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
        wc.hbrBackground = NULL;  // GL 自管 background, sys 默认 brush 会刷白
        wc.lpszClassName = CLASS_NAME;
        if (!RegisterClassExW(&wc))
        {
            m_impl->lastError = "RegisterClassEx failed";
            return false;
        }
        s_classRegistered = true;
    }
    RECT r = { 0, 0, width, height };
    DWORD exStyle = 0;
    if (flags & DUI_WIN_TOPMOST) exStyle |= WS_EX_TOPMOST;
    // POPUP 走 WS_POPUP + tool window (不进 taskbar) + 不抢焦点.
    DWORD style;
    if (flags & DUI_WIN_POPUP)
    {
        style = WS_POPUP;
        exStyle |= WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE;
    }
    else
    {
        // Frameless 普通: 保 WS_OVERLAPPEDWINDOW (Aero snap / drop shadow /
        // resize 动画仍工作), 但用 WM_NCCALCSIZE 把 client 撑满整窗 → 等于"无 OS
        // caption / border", 仍由系统驱动 drag/resize. 这条路 = VSCode 同款.
        style = WS_OVERLAPPEDWINDOW;
        // 没要 DUI_WIN_RESIZABLE 就把"能改尺寸"的两个样式位摘掉。这是治本的一刀:
        // 少了 WS_THICKFRAME, 系统根本不会进 WM_SIZING 那个 modal resize loop, 也就
        // 不会出现"拖动过程中 client 尺寸已变、自绘内容还没跟上"的撕裂/变形中间态,
        // 更不会露出原生边框。WM_NCHITTEST / WM_SYSCOMMAND 那两处只是补上键盘和
        // 系统菜单的旁路。
        if (!m_impl->resizable) style &= ~(WS_THICKFRAME | WS_MAXIMIZEBOX);
        if (!m_impl->frameless)
        {
            // 有 OS caption + border, 要把 client size 反算成 outer window size.
            AdjustWindowRect(&r, style, FALSE);
        }
    }
    // 标题传 NULL, 建窗后用 _DUISetWindowTitleUtf8 走 W-API 设正确 UTF-16 标题
    // (窗口类与消息循环统一走 W-API, 确保 WM_CHAR 收到完整 UTF-16 code unit 而不被按 ANSI 折损)。
    HWND hwnd = CreateWindowExW(exStyle, CLASS_NAME, NULL, style, CW_USEDEFAULT, CW_USEDEFAULT, r.right - r.left,
                                r.bottom - r.top, NULL, NULL, hi, NULL);
    if (!hwnd)
    {
        m_impl->lastError = "CreateWindowEx failed";
        return false;
    }
    SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)m_impl);
    m_impl->hwnd = hwnd;
    if (!(flags & DUI_WIN_POPUP))
    {
        HICON hBig = (HICON)LoadImageW(hi, MAKEINTRESOURCEW(1), IMAGE_ICON, GetSystemMetrics(SM_CXICON),
                                       GetSystemMetrics(SM_CYICON), LR_SHARED);
        HICON hSmall = (HICON)LoadImageW(hi, MAKEINTRESOURCEW(1), IMAGE_ICON, GetSystemMetrics(SM_CXSMICON),
                                         GetSystemMetrics(SM_CYSMICON), LR_SHARED);
        if (hBig) SendMessageW(hwnd, WM_SETICON, ICON_BIG, (LPARAM)hBig);
        if (hSmall) SendMessageW(hwnd, WM_SETICON, ICON_SMALL, (LPARAM)hSmall);
    }
    _DUISetWindowTitleUtf8(hwnd, title.GetStr());
    m_impl->alive = true;
    m_impl->width = width;
    m_impl->height = height;
    if (m_impl->frameless)
    {
        // OpenGL + WM_NCCALCSIZE=0 组合下, 若不通过 DwmExtendFrameIntoClientArea 留 1px
        // DWM 合成边距, Windows DWM 会把整窗 OpenGL 判定为旧式非合成窗并退回 Win7 Basic
        // 浅蓝标题栏/边框 (uxtheme Basic CThemeWnd)。动态调 dwmapi 保住 DWM 硬件合成与阴影。
        if (!(flags & DUI_WIN_POPUP))
        {
            HMODULE dwm = ::LoadLibraryExW(L"dwmapi.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
            if (dwm)
            {
                struct _DuiMargins
                {
                    int cxLeftWidth, cxRightWidth, cyTopHeight, cyBottomHeight;
                };
                typedef long(WINAPI * PFN_DwmExtendFrameIntoClientArea)(HWND, const _DuiMargins*);
                typedef long(WINAPI * PFN_DwmSetWindowAttribute)(HWND, DWORD, LPCVOID, DWORD);
                PFN_DwmSetWindowAttribute fnAttr =
                    (PFN_DwmSetWindowAttribute)GetProcAddress(dwm, "DwmSetWindowAttribute");
                if (fnAttr)
                {
                    DWORD policy = 2;  // DWMNCRP_ENABLED = 2 (DWMWA_NCRENDERING_POLICY = 2)
                    fnAttr(hwnd, 2, &policy, sizeof(policy));
                }
                PFN_DwmExtendFrameIntoClientArea fnExt =
                    (PFN_DwmExtendFrameIntoClientArea)GetProcAddress(dwm, "DwmExtendFrameIntoClientArea");
                if (fnExt)
                {
                    _DuiMargins m = { 0, 0, 0, 1 };
                    fnExt(hwnd, &m);
                }
                FreeLibrary(dwm);
            }
        }
        // 强制重算 NC 区域 — Create 时 self 还没绑 GWLP_USERDATA, 第一次
        // WM_NCCALCSIZE 走 DefWindowProc (留了 caption 高度). SWP_FRAMECHANGED
        // 触发再发一次, 这次 self 已绑, 走我们的 frameless 路径返 0.
        SetWindowPos(hwnd, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED);
    }
    // 开启 file drop — Explorer 拖文件进来时 WM_DROPFILES 触发. OLE
    // IDropTarget 那条路径功能更全 (能拖任意 IDataObject), 但 WM_DROPFILES
    // 对单纯接 Explorer 文件已足够, 而且不要求 OleInitialize.
    DragAcceptFiles(hwnd, TRUE);
    {
        // UIPI 放行 WM_DROPFILES (0x0233) 与 WM_COPYGLOBALDATA (0x0049), 保证提权运行仍可接收普通权限 Explorer 拖放.
        HMODULE u32 = GetModuleHandleA("user32.dll");
        if (u32)
        {
            typedef BOOL(WINAPI * PFN_ChangeWindowMessageFilterEx)(HWND, UINT, DWORD, void*);
            PFN_ChangeWindowMessageFilterEx fnFlt =
                (PFN_ChangeWindowMessageFilterEx)GetProcAddress(u32, "ChangeWindowMessageFilterEx");
            if (fnFlt)
            {
                fnFlt(hwnd, 0x0233, 1 /* MSGFLT_ALLOW */, NULL);
                fnFlt(hwnd, 0x0049, 1 /* MSGFLT_ALLOW */, NULL);
            }
        }
    }
    // 当前主题为深色时同步开启 Win10/11 DWM 沉浸式深色模式, 消除浅色系统下的 1px 白色边框光晕与白色原生标题栏.
    if (!(flags & DUI_WIN_POPUP))
    {
        const DUITheme* th = DUITheme::Current();
        if (th && (th->windowBg.r + th->windowBg.g + th->windowBg.b) < 1.5f) SetDarkMode(true);
    }
    // 注册多点触摸 — 收 WM_TOUCH. 失败 (设备不支持 / 太老 Win) 静默忽略.
    // TWF_WANTPALM = 接受手掌误触 (让 app 自己过滤); 不传 = 系统帮过滤.
    RegisterTouchWindow(hwnd, 0);
    return true;
}

DVoid DUIWindow::Show()
{
    if (m_impl && m_impl->hwnd)
    {
        ShowWindow(m_impl->hwnd, SW_SHOW);
        m_impl->visible = true;
    }
}

DVoid DUIWindow::Hide()
{
    if (m_impl && m_impl->hwnd)
    {
        ShowWindow(m_impl->hwnd, SW_HIDE);
        m_impl->visible = false;
    }
}

DVoid DUIWindow::Close()
{
    if (m_impl && m_impl->hwnd)
    {
        HWND hwnd = m_impl->hwnd;
        m_impl->hwnd = NULL;
        m_impl->alive = false;
        m_impl->visible = false;
        m_impl->paintFn = NULL;
        m_impl->paintUd = NULL;
        m_impl->hitFn = NULL;
        m_impl->hitUd = NULL;
        m_impl->dwmCornerPref = -1;
        m_impl->dwmDarkMode = -1;
        m_impl->hasWinRgn = false;
        DestroyWindow(hwnd);
    }
}

DBool DUIWindow::IsAlive() const
{
    return m_impl && m_impl->alive;
}
DBool DUIWindow::IsVisible() const
{
    return m_impl && m_impl->visible;
}
DBool DUIWindow::IsFrameless() const
{
    return m_impl && m_impl->frameless;
}
DStringA DUIWindow::GetError() const
{
    return m_impl ? m_impl->lastError : DStringA();
}

DVoid DUIWindow::Minimize()
{
    if (m_impl && m_impl->hwnd) ShowWindow(m_impl->hwnd, SW_MINIMIZE);
}
DVoid DUIWindow::Maximize()
{
    if (m_impl && m_impl->hwnd) ShowWindow(m_impl->hwnd, SW_MAXIMIZE);
}
DVoid DUIWindow::Restore()
{
    if (m_impl && m_impl->hwnd) ShowWindow(m_impl->hwnd, SW_RESTORE);
}
DBool DUIWindow::IsMaximized() const
{
    if (!m_impl || !m_impl->hwnd) return false;
    WINDOWPLACEMENT wp = { sizeof(wp) };
    GetWindowPlacement(m_impl->hwnd, &wp);
    return wp.showCmd == SW_SHOWMAXIMIZED;
}

// 全屏 = 把窗口撑到 rcMonitor (整块屏, 不是 rcWork)。Windows 认出"窗口正好
// 盖满一整块屏"就会自动让任务栏躲开, 不需要额外去改任务栏状态。
//
// 有边框的窗口进全屏还得先摘掉 WS_OVERLAPPEDWINDOW 那套边框位, 否则标题栏和
// 边框会占掉几十像素并把内容挤出屏幕。frameless 窗没有这个问题。
// 退出时用 SetWindowPlacement 把**进去之前**那份 placement 整个放回去 ——
// 它连"当时是不是最大化"都记着, 比自己存一个 rect 再摆回去准。
DBool DUIWindow::SetFullscreen(DBool on)
{
    if (!m_impl || !m_impl->hwnd) return false;
    if (m_impl->fullscreen == (on ? true : false)) return true;

    if (on)
    {
        m_impl->savedPlace.length = sizeof(m_impl->savedPlace);
        if (!GetWindowPlacement(m_impl->hwnd, &m_impl->savedPlace)) return false;
        HMONITOR mon = MonitorFromWindow(m_impl->hwnd, MONITOR_DEFAULTTONEAREST);
        MONITORINFO mi;
        mi.cbSize = sizeof(mi);
        if (!GetMonitorInfoW(mon, &mi)) return false;
        if (!m_impl->frameless)
        {
            LONG_PTR st = GetWindowLongPtrW(m_impl->hwnd, GWL_STYLE);
            m_impl->savedPlace.flags |= 0x8000;  // 借一位记"进来时是带边框的"
            SetWindowLongPtrW(m_impl->hwnd, GWL_STYLE, st & ~(LONG_PTR)WS_OVERLAPPEDWINDOW);
        }
        // SetMinSize 只管 WM_GETMINMAXINFO (用户拖出来的尺寸), 这里是程序设的,
        // 不经过那条路, 所以不用先松开下限。
        if (!SetWindowPos(m_impl->hwnd, HWND_TOP, mi.rcMonitor.left, mi.rcMonitor.top,
                          mi.rcMonitor.right - mi.rcMonitor.left, mi.rcMonitor.bottom - mi.rcMonitor.top,
                          SWP_NOOWNERZORDER | SWP_FRAMECHANGED))
            return false;
        m_impl->fullscreen = true;
        return true;
    }

    if (!m_impl->frameless && (m_impl->savedPlace.flags & 0x8000))
    {
        LONG_PTR st = GetWindowLongPtrW(m_impl->hwnd, GWL_STYLE);
        SetWindowLongPtrW(m_impl->hwnd, GWL_STYLE, st | (LONG_PTR)WS_OVERLAPPEDWINDOW);
        m_impl->savedPlace.flags &= ~(UINT)0x8000;
    }
    BOOL ok = SetWindowPlacement(m_impl->hwnd, &m_impl->savedPlace);
    SetWindowPos(m_impl->hwnd, NULL, 0, 0, 0, 0,
                 SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
    m_impl->fullscreen = false;
    return ok != FALSE;
}

DBool DUIWindow::IsFullscreen() const
{
    return m_impl && m_impl->fullscreen;
}

// 只 Post 不 Send —— 理由写在头文件里: 从 WebView 的事件回调里当场进模态拖动
// 循环会把浏览器重入到崩。Post 出去, 等回到应用自己的消息循环再拖。
DBool DUIWindow::BeginSystemDrag(DragEdge edge)
{
    if (!m_impl || !m_impl->hwnd) return false;
    if (m_impl->fullscreen) return false;  // 全屏时拖窗没有意义
    m_impl->pendingDrag = (DInt32)edge;
    if (!PostMessageW(m_impl->hwnd, _DUI_BEGINDRAG_MSG, 0, 0))
    {
        m_impl->pendingDrag = -1;
        return false;
    }
    return true;
}
DVoid DUIWindow::SetHitTestFn(HitTestFn fn, DVoid* userData)
{
    if (!m_impl) return;
    m_impl->hitFn = fn;
    m_impl->hitUd = userData;
}
DVoid DUIWindow::SetPaintCallback(PaintFn fn, DVoid* userData)
{
    if (!m_impl) return;
    m_impl->paintFn = fn;
    m_impl->paintUd = userData;
}
DVoid DUIWindow::InvokePaintCallback()
{
    if (m_impl && m_impl->paintFn) m_impl->paintFn(m_impl->paintUd);
}
// COLORREF 是 0x00BBGGRR, 而 API 收的是 0x00RRGGBB — 别把红蓝弄反了。
DVoid DUIWindow::_ApplyBackColor()
{
    if (!m_impl) return;
    if (m_impl->backBrush)
    {
        DeleteObject(m_impl->backBrush);
        m_impl->backBrush = NULL;
    }
    if (m_hasBack)
    {
        m_impl->backBrush = CreateSolidBrush(RGB((m_backRgb >> 16) & 0xFF, (m_backRgb >> 8) & 0xFF, m_backRgb & 0xFF));
    }
    if (m_impl->hwnd) InvalidateRect(m_impl->hwnd, NULL, TRUE);
}

DVoid DUIWindow::SetMinSize(DInt32 w, DInt32 h)
{
    if (!m_impl) return;
    m_impl->minW = w > 0 ? w : 0;
    m_impl->minH = h > 0 ? h : 0;
}

DVoid DUIWindow::GetSize(DInt32* outW, DInt32* outH) const
{
    if (outW) *outW = m_impl ? m_impl->width : 0;
    if (outH) *outH = m_impl ? m_impl->height : 0;
}

DVoid DUIWindow::MoveTo(DInt32 screenX, DInt32 screenY)
{
    if (!m_impl || !m_impl->hwnd) return;
    // SWP_NOSIZE 只挪不改大小; NOACTIVATE + NOZORDER 让弹出窗不抢焦点也不乱层序.
    ::SetWindowPos(m_impl->hwnd, NULL, screenX, screenY, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
}

DVoid DUIWindow::Resize(DInt32 w, DInt32 h)
{
    if (!m_impl || !m_impl->hwnd || w <= 0 || h <= 0) return;
    // 传进来的是 **client** 尺寸 (跟 GetSize 一个坐标系), SetWindowPos 要的是外框,
    // 得加上非客户区那一圈。**不能用 AdjustWindowRectEx**: 无边框窗的 WM_NCCALCSIZE
    // 已经把 client 撑成整个窗口, 按样式反推会凭空多算一圈边框, 结果是窗口比要的
    // 大一圈、内容底部空出一条 (踩过)。直接量当前两者的实际差值才对, 有边框没边框
    // 都成立。
    RECT wr, cr;
    ::GetWindowRect(m_impl->hwnd, &wr);
    ::GetClientRect(m_impl->hwnd, &cr);
    DInt32 dw = (DInt32)((wr.right - wr.left) - cr.right);
    DInt32 dh = (DInt32)((wr.bottom - wr.top) - cr.bottom);
    ::SetWindowPos(m_impl->hwnd, NULL, 0, 0, w + dw, h + dh, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
}

DVoid DUIWindow::SetTopMost(DBool on)
{
    if (!m_impl || !m_impl->hwnd) return;
    // NOACTIVATE: 置顶不该顺手把窗口抢到前台 —— 用户可能正在别的窗口里打字。
    ::SetWindowPos(m_impl->hwnd, on ? HWND_TOPMOST : HWND_NOTOPMOST, 0, 0, 0, 0,
                   SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
}

DVoid DUIWindow::ClientToScreen(DInt32 cx, DInt32 cy, DInt32* outSX, DInt32* outSY) const
{
    POINT pt;
    pt.x = cx;
    pt.y = cy;
    if (m_impl && m_impl->hwnd) ::ClientToScreen(m_impl->hwnd, &pt);
    if (outSX) *outSX = (DInt32)pt.x;
    if (outSY) *outSY = (DInt32)pt.y;
}

DVoid DUIWindow::GetScreenRect(DInt32* outX, DInt32* outY, DInt32* outW, DInt32* outH) const
{
    RECT rc;
    rc.left = rc.top = rc.right = rc.bottom = 0;
    if (m_impl && m_impl->hwnd)
    {
        ::GetClientRect(m_impl->hwnd, &rc);
        POINT tl;
        tl.x = rc.left;
        tl.y = rc.top;
        ::ClientToScreen(m_impl->hwnd, &tl);
        rc.left = tl.x;
        rc.top = tl.y;
    }
    if (outX) *outX = (DInt32)rc.left;
    if (outY) *outY = (DInt32)rc.top;
    if (outW) *outW = (DInt32)(rc.right);
    if (outH) *outH = (DInt32)(rc.bottom);
}

DVoid DUIWindow::GetGlobalCursorPos(DInt32* outX, DInt32* outY)
{
    POINT p;
    p.x = p.y = 0;
    ::GetCursorPos(&p);
    if (outX) *outX = (DInt32)p.x;
    if (outY) *outY = (DInt32)p.y;
}

DBool DUIWindow::IsMouseButtonDownGlobal()
{
    // 高位 = 当前按下. 用 GetAsyncKeyState 而不是 GetKeyState —— 后者反映的是
    // 本线程消息队列的状态, 弹出窗不抢焦点时拿不到别处的点击.
    return ((::GetAsyncKeyState(VK_LBUTTON) & 0x8000) != 0) || ((::GetAsyncKeyState(VK_RBUTTON) & 0x8000) != 0);
}


DVoid DUIWindow::SetTitle(DStringA title)
{
    if (m_impl && m_impl->hwnd) _DUISetWindowTitleUtf8(m_impl->hwnd, title.GetStr());  // UTF-16, 避免 ANSI 乱码
}

// Win 实现 — 用 PeekMessage 抽 message; 跑完 dispatch 让 WndProc 入队.
// Caller 看 q 拿事件.
static DVoid _DUIPumpWin(DUIWindow::Impl* self)
{
    if (!self->hwnd) return;
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE))
    {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

DBool DUIWindow::PollEvent(DUIEvent* outEvent)
{
    if (!m_impl) return false;
    _DUIPumpWin(m_impl);
    return m_impl->q.Pop(outEvent);
}

DBool DUIWindow::WaitEvent(DUIEvent* outEvent)
{
    if (!m_impl) return false;
    while (m_impl->alive)
    {
        if (m_impl->q.Pop(outEvent)) return true;
        MSG msg;
        if (!GetMessageW(&msg, NULL, 0, 0)) return false;
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return false;
}

DBool DUIWindow::WaitForInput(DInt32 timeoutMs)
{
    if (!m_impl || !m_impl->alive) return false;
    // 队列里还有没处理完的 → 立刻返, 别睡.
    if (!m_impl->q.IsEmpty()) return true;
    if (timeoutMs == 0) return false;
    DWORD to = (timeoutMs < 0) ? INFINITE : (DWORD)timeoutMs;
    // QS_ALLINPUT: 任何输入/消息到达都唤醒. 不取消息 —— 交给后面的 PollEvent
    // 走正常的 PeekMessage 路径, 保持只有一处 pump.
    DWORD rc = ::MsgWaitForMultipleObjectsEx(0, NULL, to, QS_ALLINPUT, 0);
    return rc != WAIT_TIMEOUT;
}

DVoid DUIWindow::Blit(const DByte* argb, DInt32 stride, DInt32 w, DInt32 h)
{
    if (!m_impl || !m_impl->hwnd || !argb) return;
    if (w <= 0) w = m_impl->width;
    if (h <= 0) h = m_impl->height;
    if (w <= 0 || h <= 0) return;
    HDC hdc = GetDC(m_impl->hwnd);
    BITMAPINFO bi = { 0 };
    bi.bmiHeader.biSize = sizeof(bi.bmiHeader);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;  // top-down
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    (void)stride;  // Win API 不支持 padded stride; caller 应传连续 buf
    SetDIBitsToDevice(hdc, 0, 0, w, h, 0, 0, 0, h, argb, &bi, DIB_RGB_COLORS);
    ReleaseDC(m_impl->hwnd, hdc);
}

DVoid* DUIWindow::NativeHandle() const
{
    return m_impl ? (DVoid*)m_impl->hwnd : NULL;
}

DVoid DUIWindow::SetTitlebarDragHeight(DInt32) {
}  // 只有 macOS 需要这条 (见 DUIWindow.h): 别处的无边框窗拖动走各自的老路
// (Win 走 WM_NCLBUTTONDOWN HTCAPTION)

DVoid DUIWindow::SetIMECandidatePos(DInt32 x, DInt32 y)
{
    if (!m_impl || !m_impl->hwnd) return;
    HIMC imc = ImmGetContext(m_impl->hwnd);
    if (!imc) return;
    if (x < 0 || y < 0)
    {
        // 头文件约定: 负数 = 还原默认 (焦点移到没有文本光标的控件时 DUIControlTree 会这么调)。以前这里没处理,
        // (-1, -1) 会原样当成位置交给输入法 —— 那时全仓没人调这个函数, 所以没暴露。
        COMPOSITIONFORM def = { 0 };
        def.dwStyle = CFS_DEFAULT;
        ImmSetCompositionWindow(imc, &def);
        ImmReleaseContext(m_impl->hwnd, imc);
        return;
    }
    COMPOSITIONFORM cf = { 0 };
    cf.dwStyle = CFS_POINT;
    cf.ptCurrentPos.x = x;
    cf.ptCurrentPos.y = y;
    ImmSetCompositionWindow(imc, &cf);
    // CANDIDATEFORM 也设一下 — IME 候选框跟 composition 位置. 0 = 主候选.
    CANDIDATEFORM caf = { 0 };
    caf.dwIndex = 0;
    caf.dwStyle = CFS_CANDIDATEPOS;
    caf.ptCurrentPos.x = x;
    caf.ptCurrentPos.y = y;
    ImmSetCandidateWindow(imc, &caf);
    ImmReleaseContext(m_impl->hwnd, imc);
}

DBool DUIWindow::NativeAttach(DVoid*, DInt32, DInt32)
{
    return false;
}
DVoid DUIWindow::PushEvent(const DUIEvent& e)
{
    if (m_impl) m_impl->q.Push(e);
}

// ===== 抓手光标合成 =====
// Win32 无内置 grab/grabbing hand (IDC_HAND 是"手指"), 这里自绘: 32x32, 4x 超采样
// AA, 纯平方距离 (无 sqrt / 无 CRT), 白填充 + 深色描边 + alpha 软边。几何数值在
// scratchpad 里目视调好 (张手 ✋ / 握拳 ✊)。函数级 static 会引入 no-CRT 缺的线程
// 安全 guard, 故缓存用命名空间零初始化全局 (仅 UI 线程调, 无竞争)。
namespace
{

struct _HandCap
{
    DFloat ax, ay, bx, by, r;
};

static DFloat _SegDist2(DFloat px, DFloat py, DFloat ax, DFloat ay, DFloat bx, DFloat by)
{
    DFloat vx = bx - ax, vy = by - ay, wx = px - ax, wy = py - ay;
    DFloat c1 = vx * wx + vy * wy;
    if (c1 <= 0.0f) return wx * wx + wy * wy;
    DFloat c2 = vx * vx + vy * vy;
    if (c2 <= c1)
    {
        DFloat dx = px - bx, dy = py - by;
        return dx * dx + dy * dy;
    }
    DFloat t = c1 / c2, dx = px - (ax + t * vx), dy = py - (ay + t * vy);
    return dx * dx + dy * dy;
}

// 任一 capsule 满足 segDist <= r+T  ⟺  segDist2 <= (r+T)^2 (免 sqrt)。
static DBool _HandHit(const _HandCap* c, DInt32 n, DFloat px, DFloat py, DFloat T)
{
    for (DInt32 i = 0; i < n; i++)
    {
        DFloat rr = c[i].r + T;
        if (rr <= 0.0f) continue;
        if (_SegDist2(px, py, c[i].ax, c[i].ay, c[i].bx, c[i].by) <= rr * rr) return true;
    }
    return false;
}

static const _HandCap kOpenHand[] = {
    { 11, 15, 11, 5, 2.0f },                                                            // 食指
    { 15, 15, 15, 3, 2.0f },                                                            // 中指
    { 19, 15, 19, 4, 2.0f },                                                            // 无名指
    { 22.5f, 16, 23.5f, 8, 1.8f },                                                      // 小指
    { 10, 18, 4, 14, 2.2f },                                                            // 拇指
    { 16, 20, 16, 20, 7.0f },                                                           // 掌
    { 13, 19, 13, 19, 6.0f },      { 19, 20, 19, 20, 6.0f }, { 11, 15, 22, 15, 3.0f },  // 指根横档
};
static const _HandCap kFistHand[] = {
    { 12, 20, 22, 20, 5.0f },               // 拳身 (扁圆角矩形)
    { 14, 24, 20, 24, 3.2f },               // 圆底
    { 10.5f, 15.5f, 10.5f, 13.2f, 2.05f },  // 4 指关节凸起
    { 14.8f, 15.5f, 14.8f, 12.6f, 2.05f },
    { 19.1f, 15.5f, 19.1f, 13.2f, 2.05f },
    { 23.0f, 16.2f, 23.0f, 14.2f, 1.9f },
    { 8.5f, 20, 15, 17.5f, 2.5f },  // 拇指横搭
};

static HCURSOR _MakeHandCursor(DBool grabbing)
{
    const DInt32 N = 32, SS = 4;
    const DFloat edgeW = 1.15f;  // 描边半宽 (勿用 OUT: windows.h 宏)
    const _HandCap* caps = grabbing ? kFistHand : kOpenHand;
    DInt32 nc =
        grabbing ? (DInt32)(sizeof(kFistHand) / sizeof(_HandCap)) : (DInt32)(sizeof(kOpenHand) / sizeof(_HandCap));

    BITMAPINFO bi;
    DByte* bip = (DByte*)&bi;
    for (DInt32 z = 0; z < (DInt32)sizeof(bi); z++)
        bip[z] = 0;  // no memset (no-CRT)
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = N;
    bi.bmiHeader.biHeight = -N;  // top-down
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;

    DVoid* bits = NULL;
    HDC hdc = GetDC(NULL);
    HBITMAP color = CreateDIBSection(hdc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    ReleaseDC(NULL, hdc);
    if (!color || !bits)
    {
        if (color) DeleteObject(color);
        return NULL;
    }

    DByte* px = (DByte*)bits;  // BGRA, top-down
    for (DInt32 y = 0; y < N; y++)
        for (DInt32 x = 0; x < N; x++)
        {
            DInt32 cov = 0, fill = 0;
            for (DInt32 sy = 0; sy < SS; sy++)
                for (DInt32 sx = 0; sx < SS; sx++)
                {
                    DFloat fx = x + (sx + 0.5f) / SS, fy = y + (sy + 0.5f) / SS;
                    if (_HandHit(caps, nc, fx, fy, edgeW)) cov++;
                    if (_HandHit(caps, nc, fx, fy, 0.0f)) fill++;
                }
            DFloat tot = (DFloat)(SS * SS);
            DFloat a = cov / tot;                                 // 轮廓 alpha
            DFloat wf = (cov > 0) ? (fill / (DFloat)cov) : 0.0f;  // 覆盖区里白占比
            DFloat lum = wf * 255.0f + (1.0f - wf) * 30.0f;       // 白填充 / 深描边
            DByte L = (DByte)(lum + 0.5f), A = (DByte)(a * 255.0f + 0.5f);
            DByte* q = px + (y * N + x) * 4;
            q[0] = L;
            q[1] = L;
            q[2] = L;
            q[3] = A;  // B G R A
        }

    // AND mask 必须全 0 (0 = 用彩色位; 逐像素透明交给 alpha 通道)。NULL 会留未定义
    // 位, 可能反色/挖洞。1bpp 32px 每行 4 字节 (WORD 对齐), 共 32 行 = 128 字节。
    DByte maskBits[32 * 4];
    for (DInt32 z = 0; z < (DInt32)sizeof(maskBits); z++)
        maskBits[z] = 0;
    HBITMAP mask = CreateBitmap(N, N, 1, 1, maskBits);
    ICONINFO ii;
    ii.fIcon = FALSE;  // 光标 (非图标)
    ii.xHotspot = 16;
    ii.yHotspot = 18;  // 掌心
    ii.hbmMask = mask;
    ii.hbmColor = color;
    HCURSOR hc = (HCURSOR)CreateIconIndirect(&ii);
    if (mask) DeleteObject(mask);
    if (color) DeleteObject(color);
    return hc;
}

static HCURSOR g_hGrab = NULL, g_hGrabbing = NULL;  // 零初始化 (无 CRT guard)

static HCURSOR _HandCursor(DBool grabbing)
{
    HCURSOR* slot = grabbing ? &g_hGrabbing : &g_hGrab;
    if (!*slot) *slot = _MakeHandCursor(grabbing);
    return *slot;
}

}  // namespace

DVoid DUIWindow::SetCursor(CursorShape s)
{
    if (!m_impl) return;
    if (s == CURSOR_NONE)
    {
        if (m_impl->hideCursor) return;
        m_impl->hideCursor = true;
        ::SetCursor(NULL);
        return;
    }
    DBool wasHidden = m_impl->hideCursor;
    m_impl->hideCursor = false;
    HCURSOR hc = NULL;
    if (s == CURSOR_GRAB || s == CURSOR_GRABBING) hc = _HandCursor(s == CURSOR_GRABBING);  // 自绘抓手
    if (!hc)
    {
        LPCSTR id = (LPCSTR)IDC_ARROW;
        switch (s)
        {
            case CURSOR_HAND:
                id = (LPCSTR)IDC_HAND;
                break;
            case CURSOR_IBEAM:
                id = (LPCSTR)IDC_IBEAM;
                break;
            case CURSOR_SIZE_WE:
                id = (LPCSTR)IDC_SIZEWE;
                break;
            case CURSOR_SIZE_NS:
                id = (LPCSTR)IDC_SIZENS;
                break;
            case CURSOR_CROSS:
                id = (LPCSTR)IDC_CROSS;
                break;
            case CURSOR_WAIT:
                id = (LPCSTR)IDC_WAIT;
                break;
            case CURSOR_GRAB:  // 合成失败兜底 → 手型
            case CURSOR_GRABBING:
                id = (LPCSTR)IDC_HAND;
                break;
            case CURSOR_ARROW:
            default:
                id = (LPCSTR)IDC_ARROW;
                break;
        }
        hc = LoadCursorA(NULL, id);
    }
    if (!wasHidden && hc == m_impl->cursor) return;  // 没变就别 set, 省 syscall
    m_impl->cursor = hc;
    // 立即应用 — 不等下次 WM_SETCURSOR (那要鼠标移动才触发, 用户拖
    // splitter 不动鼠标的话光标就不会跟着 orientation 切换).
    ::SetCursor(hc);
}

DVoid DUIWindow::GetPlatformInternal(PlatformInternal* out) const
{
    if (!out) return;
    out->dpy = m_impl ? (DVoid*)m_impl->hwnd : NULL;
    out->win = 0;
    out->aux = NULL;
}


#elif defined(BUILD_FOR_LINUX) && !defined(UICORE_HEADLESS)

#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/keysym.h>
#include <GL/glx.h>          // GLX FBConfig 用于 GL-aware window creation
#include <X11/cursorfont.h>  // XC_* 光标字形 (SetCursor)
#include <X11/Xatom.h>       // XA_ATOM (BeginSystemDrag 读 _NET_SUPPORTED)
#include <locale.h>          // setlocale (开输入法前, 见 _X11EnsureLocale)
// X.h 把 CursorShape 定义成宏 (#define CursorShape 0, XQueryBestSize 的 class 参数),
// 跟 DUIWindow::CursorShape 撞名 —— 下面 SetCursor 的定义会被展开成 SetCursor(0)。
// 这个文件用不到那个 X 常量, 直接 undef。
#undef CursorShape

struct DUIWindow::Impl
{
    Display* dpy;
    Window win;
    GC gc;
    Atom wmDelete;
    DBool alive;
    DBool visible;
    DInt32 flags;
    DInt32 width;
    DInt32 height;
    XVisualInfo* glVisInfo;  // 若 DUI_WIN_GL, 这里存 GLX 选出的 VisualInfo; DUIGLContext 读
    Colormap cmap;           // 若 DUI_WIN_GL, 这里存 XCreateColormap 建的 colormap; Close 释放
    DStringA lastError;
    _DUIEvQ q;
    Cursor cursors[16];  // SetCursor 按形状懒建、缓存到 Close (同一形状反复 set 不重复建)
    DInt32 curShape;     // 当前 XDefineCursor 的形状, -1 = 还没设过 (继承父窗 / root)
    DBool frameless;     // DUI_WIN_FRAMELESS (DUI_WIN_POPUP 隐含) —— 请 WM 别画边框, 标题栏 App 自绘
    DBool popup;         // DUI_WIN_POPUP —— override-redirect, 窗口管理器完全不管 (见 Create)
    DBool fullscreen;    // SetFullscreen 请求的状态 (WM 异步执行)
    XIM xim;             // 输入法连接 (XMODIFIERS 指的输入法, 没有就是 Xlib 内置的 —— 负责死键 / Compose)
    XIC xic;             // 本窗口的输入上下文: 按键先过它, 上屏文字由它给 (Xutf8LookupString)
    // Xdnd 拖放 (接收端, 见 _X11Dnd*): 拖进来的源窗口、它给不给 text/uri-list、最近一次落点 (client 坐标)
    Window dndSource;
    DBool dndAccept;
    DInt32 dndVersion;
    DInt32 dndX, dndY;
    Impl()
        : dpy(NULL),
          win(0),
          gc(NULL),
          wmDelete(0),
          alive(false),
          visible(false),
          flags(0),
          width(0),
          height(0),
          glVisInfo(NULL),
          cmap(0),
          curShape(-1),
          frameless(false),
          popup(false),
          fullscreen(false),
          xim(NULL),
          xic(NULL),
          dndSource(0),
          dndAccept(false),
          dndVersion(0),
          dndX(0),
          dndY(0)
    {
        for (DInt32 i = 0; i < 16; i++)
            cursors[i] = 0;
    }
};


static DInt32 _XKeysymToDUI(KeySym ks)
{
    if (ks >= '0' && ks <= '9') return (DInt32)ks;
    if (ks >= 'a' && ks <= 'z') return (DInt32)ks - ('a' - 'A');
    if (ks >= 'A' && ks <= 'Z') return (DInt32)ks;
    switch (ks)
    {
        case XK_Escape:
            return DUI_KEY_ESCAPE;
        case XK_Tab:
            return DUI_KEY_TAB;
        case XK_BackSpace:
            return DUI_KEY_BACKSPACE;
        case XK_Return:
            return DUI_KEY_ENTER;
        case XK_space:
            return DUI_KEY_SPACE;
        case XK_Left:
            return DUI_KEY_LEFT;
        case XK_Up:
            return DUI_KEY_UP;
        case XK_Right:
            return DUI_KEY_RIGHT;
        case XK_Down:
            return DUI_KEY_DOWN;
        case XK_Home:
            return DUI_KEY_HOME;
        case XK_End:
            return DUI_KEY_END;
        case XK_Page_Up:
            return DUI_KEY_PAGE_UP;
        case XK_Page_Down:
            return DUI_KEY_PAGE_DOWN;
        case XK_Insert:
            return DUI_KEY_INSERT;
        case XK_Delete:
            return DUI_KEY_DELETE;
        case XK_Shift_L:
        case XK_Shift_R:
            return DUI_KEY_SHIFT;
        case XK_Control_L:
        case XK_Control_R:
            return DUI_KEY_CTRL;
        case XK_Alt_L:
        case XK_Alt_R:
            return DUI_KEY_ALT;
    }
    if (ks >= XK_F1 && ks <= XK_F12) return DUI_KEY_F1 + (ks - XK_F1);
    return DUI_KEY_UNKNOWN;
}

static DInt32 _XStateToDUI(unsigned int state)
{
    DInt32 m = 0;
    if (state & ShiftMask) m |= DUI_MOD_SHIFT;
    if (state & ControlMask) m |= DUI_MOD_CTRL;
    if (state & Mod1Mask) m |= DUI_MOD_ALT;
    if (state & Mod4Mask) m |= DUI_MOD_SUPER;
    if (state & LockMask) m |= DUI_MOD_CAPS_LOCK;
    return m;
}

// ---- EWMH 窗口状态 (_NET_WM_STATE) ----
//
// 最大化 / 全屏 / 置顶都是窗口管理器的事, 应用只能"请求"。EWMH 规定两条路:
//   · 窗口已经被 WM 管着 (映射过): 给根窗口发 _NET_WM_STATE client message, WM 执行并回写属性;
//   · 还没映射: 直接写窗口上的 _NET_WM_STATE 属性, WM 接管它时照这个初始状态来。
// 映射后再直接改属性 WM 不理, 映射前发消息 WM 也不理 —— 两条路必须按时机选。
static DBool _X11WMSupports(Display* d, Atom what)
{
    Atom type = None;
    int fmt = 0;
    unsigned long n = 0, after = 0;
    unsigned char* data = NULL;
    DBool yes = false;
    Atom aSupported = XInternAtom(d, "_NET_SUPPORTED", False);
    if (XGetWindowProperty(d, DefaultRootWindow(d), aSupported, 0, 4096, False, XA_ATOM, &type, &fmt, &n, &after,
                           &data) == Success &&
        data)
    {
        const Atom* a = (const Atom*)data;  // format 32 在客户端是 long 数组
        for (unsigned long i = 0; i < n; i++)
            if (a[i] == what) yes = true;
        XFree(data);
    }
    return yes;
}

// 窗口上 _NET_WM_STATE 里有没有 a (a2 非 0 时两个都要有)
static DBool _X11HasNetState(Display* d, Window w, Atom a, Atom a2)
{
    Atom type = None;
    int fmt = 0;
    unsigned long n = 0, after = 0;
    unsigned char* data = NULL;
    DBool has1 = false, has2 = (a2 == 0);
    Atom aState = XInternAtom(d, "_NET_WM_STATE", False);
    if (XGetWindowProperty(d, w, aState, 0, 1024, False, XA_ATOM, &type, &fmt, &n, &after, &data) == Success && data)
    {
        const Atom* s = (const Atom*)data;
        for (unsigned long i = 0; i < n; i++)
        {
            if (s[i] == a) has1 = true;
            if (a2 && s[i] == a2) has2 = true;
        }
        XFree(data);
    }
    return has1 && has2;
}

static DVoid _X11SetNetState(Display* d, Window w, DBool managed, DBool add, Atom a1, Atom a2)
{
    Atom aState = XInternAtom(d, "_NET_WM_STATE", False);
    if (managed)
    {
        XEvent e;
        DStdLib::memset(&e, 0, sizeof(e));
        e.xclient.type = ClientMessage;
        e.xclient.window = w;
        e.xclient.message_type = aState;
        e.xclient.format = 32;
        e.xclient.data.l[0] = add ? 1 : 0;  // _NET_WM_STATE_ADD / _REMOVE
        e.xclient.data.l[1] = (long)a1;
        e.xclient.data.l[2] = (long)a2;
        e.xclient.data.l[3] = 1;  // 来源: 普通应用
        XSendEvent(d, DefaultRootWindow(d), False, SubstructureRedirectMask | SubstructureNotifyMask, &e);
        XFlush(d);
        return;
    }
    // 还没映射: 读出现有列表, 增删后整份写回
    long list[32];
    int cnt = 0;
    {
        Atom type = None;
        int fmt = 0;
        unsigned long n = 0, after = 0;
        unsigned char* data = NULL;
        if (XGetWindowProperty(d, w, aState, 0, 32, False, XA_ATOM, &type, &fmt, &n, &after, &data) == Success && data)
        {
            const Atom* s = (const Atom*)data;
            for (unsigned long i = 0; i < n && cnt < 30; i++)
                if (s[i] != a1 && s[i] != a2) list[cnt++] = (long)s[i];
            XFree(data);
        }
    }
    if (add)
    {
        list[cnt++] = (long)a1;
        if (a2) list[cnt++] = (long)a2;
    }
    XChangeProperty(d, w, aState, XA_ATOM, 32, PropModeReplace, (unsigned char*)list, cnt);
    XFlush(d);
}

// ---- 文本输入 (XIM) ----
//
// X11 上"按了哪个键"和"打出了什么字"是两回事: 前者看 keysym, 后者要过输入法 (XIM) —— 死键 / Compose
// (´ + e → é)、非拉丁布局、中文输入法都在那里。每个窗口开一个输入上下文 (XIC), 事件循环里先 XFilterEvent
// (输入法要吃的键就吃掉), KeyPress 再用 Xutf8LookupString 取上屏文字, 逐个 UTF-16 码元发 DUI_EVT_CHAR ——
// 跟 Windows 的 WM_CHAR 一个口径 (增补平面拆成代理对, 由 DUIEdit::AccumCharUnit 拼回; 控制字符照发, 编辑框
// 自己过滤)。
//
// 输入法选法同 GTK / Qt: 先按环境 (XMODIFIERS, 比如 @im=ibus) 开; 开不了退回 Xlib 内置的 (@im=none,
// 只做死键 / Compose)。都开不了就只有 KEY_DOWN / KEY_UP、没有 CHAR —— 跟改动前一样。
// Xlib 的输入法按当前 LC_CTYPE 工作 (Xlib 文档要求开输入法之前先 setlocale)。进程还停在默认的 "C" locale
// 时, 真输入法 (ibus 等, 走 XIM) 连得上、却一个字都不上屏 —— 实测 Xvfb + ibus + 拼音: 设了 locale 打 nihao
// 空格上屏"你好", 不设什么都不出 (Xlib 内置的那个在 C 下倒是正常, 所以只测它时看不出来)。
// GTK / Qt 初始化时都会 setlocale; 我们在第一次开输入法前补上: 只动 LC_CTYPE (不碰数字格式等类别), 只在应用
// 自己没设过 (还是 "C" / "POSIX") 时按环境设; 环境给的不是 UTF-8 (比如 LANG 没设) 就用 C.UTF-8。
static DVoid _X11EnsureLocale()
{
    static DBool done = false;
    if (done) return;
    done = true;
    const char* cur = setlocale(LC_CTYPE, NULL);
    if (cur && DStdLib::strcmp(cur, "C") != 0 && DStdLib::strcmp(cur, "POSIX") != 0) return;  // 应用自己设过
    const char* got = setlocale(LC_CTYPE, "");
    DBool utf8 = got && (DStdLib::strstr(got, "UTF-8") || DStdLib::strstr(got, "utf8") || DStdLib::strstr(got, "UTF8"));
    if (!utf8 && !setlocale(LC_CTYPE, "C.UTF-8")) setlocale(LC_CTYPE, "C");
    if (!XSupportsLocale()) setlocale(LC_CTYPE, "C");
}

// 测试钩子: 指定输入法修饰串 (如 "@im=ibus") 代替环境里的 XMODIFIERS; NULL / "" 恢复按环境。
// 非 static 自由函数, 不进公开头 (同 DUIClipboardX11 的测试钩子) —— dreamui_test 里 extern 一次。
static char g_x11ImMods[64] = { 0 };
DVoid _DUIX11SetIMModifiers(const char* mods)
{
    DInt32 n = 0;
    if (mods)
        for (; mods[n] && n < (DInt32)sizeof(g_x11ImMods) - 1; n++)
            g_x11ImMods[n] = mods[n];
    g_x11ImMods[n] = 0;
}

static XIM _X11OpenIM(Display* d)
{
    _X11EnsureLocale();
    XSetLocaleModifiers(g_x11ImMods);
    XIM im = XOpenIM(d, NULL, NULL, NULL);
    if (!im)
    {
        XSetLocaleModifiers("@im=none");
        im = XOpenIM(d, NULL, NULL, NULL);
    }
    return im;
}

static XIC _X11CreateIC(XIM im, Window w)
{
    if (!im) return NULL;
    // 这一版只要"上屏文字", 不管预编辑显示: PreeditNothing | StatusNothing (输入法自己画预编辑 / 候选窗)。
    // 候选框跟着光标走 (SetIMECandidatePos) 要换 PreeditPosition, 见台账 X4。
    XIMStyles* styles = NULL;
    XIMStyle want = XIMPreeditNothing | XIMStatusNothing;
    DBool ok = false;
    if (!XGetIMValues(im, XNQueryInputStyle, &styles, NULL) && styles)
    {
        for (unsigned short i = 0; i < styles->count_styles; i++)
            if (styles->supported_styles[i] == want) ok = true;
        XFree(styles);
    }
    if (!ok) return NULL;
    return XCreateIC(im, XNInputStyle, want, XNClientWindow, w, XNFocusWindow, w, NULL);
}

// UTF-8 → 逐个 UTF-16 码元推 DUI_EVT_CHAR (同 Windows WM_CHAR)
static DVoid _X11PushText(_DUIEvQ& q, const char* p, DInt32 n, DInt32 mods)
{
    DInt32 i = 0;
    while (i < n)
    {
        DUInt32 cp = 0;
        DInt32 k = DUTF8::UTF8DecodeBounded((const DByte*)p + i, n - i, &cp);
        if (k <= 0) break;
        i += k;
        DUIEvent e;
        e.type = DUI_EVT_CHAR;
        e.modifiers = mods;
        if (cp >= 0x10000)
        {
            cp -= 0x10000;
            e.charCode = 0xD800 + (cp >> 10);
            q.Push(e);
            e.charCode = 0xDC00 + (cp & 0x3FF);
            q.Push(e);
        }
        else
        {
            e.charCode = cp;
            q.Push(e);
        }
    }
}

DUIWindow::DUIWindow()
{
    m_impl = ::new (DNewNothrow) Impl();
}

DUIWindow::~DUIWindow()
{
    Close();
    delete m_impl;
}

DBool DUIWindow::Create(DStringA title, DInt32 width, DInt32 height, DInt32 flags)
{
    if (!m_impl) return false;
    if (m_impl->alive)
    {
        m_impl->lastError = "already created";
        return false;
    }
    if (flags & DUI_WIN_POPUP) flags |= DUI_WIN_FRAMELESS | DUI_WIN_TOPMOST;  // 同 Windows 的约定
    DBool frameless = (flags & DUI_WIN_FRAMELESS) != 0;
    DBool popup = (flags & DUI_WIN_POPUP) != 0;
    XInitThreads();  // 见 DUIClipboardX11.cpp 抬头: 每处开连接前都调, 保证它先于进程里第一个 Xlib 调用
    Display* dpy = XOpenDisplay(NULL);
    if (!dpy)
    {
        m_impl->lastError = "XOpenDisplay failed (no $DISPLAY?)";
        return false;
    }
    int scr = DefaultScreen(dpy);
    Window root = RootWindow(dpy, scr);
    Window w = 0;
    XVisualInfo* glVis = NULL;
    Colormap cmap = 0;
    if (flags & DUI_WIN_GL)
    {
        // GL-aware: 选 GLX FBConfig + 创窗用对应 Visual.
        int attrs[] = {
            GLX_RGBA, GLX_DOUBLEBUFFER, GLX_RED_SIZE, 8,   GLX_GREEN_SIZE, 8, GLX_BLUE_SIZE, 8, GLX_ALPHA_SIZE,
            8,        GLX_DEPTH_SIZE,   24,           None
        };
        glVis = glXChooseVisual(dpy, scr, attrs);
        if (!glVis)
        {
            XCloseDisplay(dpy);
            m_impl->lastError = "glXChooseVisual failed";
            return false;
        }
        cmap = XCreateColormap(dpy, root, glVis->visual, AllocNone);
        XSetWindowAttributes swa;
        swa.colormap = cmap;
        swa.background_pixel = BlackPixel(dpy, scr);
        swa.border_pixel = BlackPixel(dpy, scr);
        swa.event_mask = 0;
        w = XCreateWindow(dpy, root, 0, 0, width, height, 0, glVis->depth, InputOutput, glVis->visual,
                          CWColormap | CWBackPixel | CWBorderPixel, &swa);
    }
    else
    {
        // 无边框窗连 X 自己那 1 像素的窗口边框也不要 —— 自绘标题栏贴边画
        w = XCreateSimpleWindow(dpy, root, 0, 0, width, height, frameless ? 0 : 1, BlackPixel(dpy, scr),
                                WhitePixel(dpy, scr));
    }
    if (!w)
    {
        if (cmap) XFreeColormap(dpy, cmap);
        if (glVis) XFree(glVis);
        XCloseDisplay(dpy);
        m_impl->lastError = "XCreateWindow failed";
        return false;
    }
    XStoreName(dpy, w, title.GetStr());
    // 没要 DUI_WIN_RESIZABLE → 用 WM size hints 把 min == max 钉死, 让 WM 不给
    // resize 手柄 (X11 上这是"固定尺寸窗"的标准说法, 与 Win 上摘 WS_THICKFRAME 同义)。
    if ((flags & DUI_WIN_RESIZABLE) == 0)
    {
        XSizeHints* sh = XAllocSizeHints();
        if (sh)
        {
            sh->flags = PMinSize | PMaxSize;
            sh->min_width = sh->max_width = width;
            sh->min_height = sh->max_height = height;
            XSetWMNormalHints(dpy, w, sh);
            XFree(sh);
        }
    }
    if (popup)
    {
        // 菜单 / 下拉 / 提示框: override-redirect —— 窗口管理器完全不管它: 不加框、不进任务栏、不抢焦点、
        // 位置就是 MoveTo 给的 (WM 不会再挪)、映射时就在最上面。GTK / Qt 的菜单也是这么做的。
        XSetWindowAttributes a;
        a.override_redirect = True;
        XChangeWindowAttributes(dpy, w, CWOverrideRedirect, &a);
    }
    else if (flags & DUI_WIN_TOPMOST)
    {
        // 还没映射: 直接写初始状态 (见 _X11SetNetState)
        _X11SetNetState(dpy, w, false, true, XInternAtom(dpy, "_NET_WM_STATE_ABOVE", False), 0);
    }
    if (frameless && !popup)
    {
        // _MOTIF_WM_HINTS 的 decorations = 0: 请 WM 不画标题栏和边框。这是 X11 上事实标准的"无边框"
        // 说法 (没有 EWMH 等价物), GNOME / KDE / Xfce / openbox 都认; 移动 / 拉伸照样由 WM 管
        // (见 BeginSystemDrag)。format 32 的属性在客户端是 long 数组。
        long hints[5] = { 2 /* MWM_HINTS_DECORATIONS */, 0, 0 /* decorations */, 0, 0 };
        Atom mwm = XInternAtom(dpy, "_MOTIF_WM_HINTS", False);
        XChangeProperty(dpy, w, mwm, mwm, 32, PropModeReplace, (unsigned char*)hints, 5);
    }
    Atom wmDelete = XInternAtom(dpy, "WM_DELETE_WINDOW", False);
    XSetWMProtocols(dpy, w, &wmDelete, 1);
    if (!popup)
    {
        // 接收文件拖放 (Xdnd): 声明支持协议第 5 版 —— 拖动源 (文件管理器) 看到这个属性才会给我们发 XdndEnter。
        // Win (DragAcceptFiles) / Mac (registerForDraggedTypes) 也都是一建窗口就接。
        Atom ver = 5;
        XChangeProperty(dpy, w, XInternAtom(dpy, "XdndAware", False), XA_ATOM, 32, PropModeReplace,
                        (unsigned char*)&ver, 1);
    }
    long eventMask = ExposureMask | KeyPressMask | KeyReleaseMask | ButtonPressMask | ButtonReleaseMask |
                     PointerMotionMask | StructureNotifyMask | FocusChangeMask | EnterWindowMask | LeaveWindowMask;
    XIM xim = popup ? NULL : _X11OpenIM(dpy);  // popup (菜单) 不接键盘焦点, 不要输入法
    XIC xic = _X11CreateIC(xim, w);
    if (xic)
    {
        long imMask = 0;
        XGetICValues(xic, XNFilterEvents, &imMask, NULL);
        eventMask |= imMask;  // 输入法要看的事件也得选上, 不然它收不到
    }
    XSelectInput(dpy, w, eventMask);
    GC gc = XCreateGC(dpy, w, 0, NULL);
    m_impl->dpy = dpy;
    m_impl->win = w;
    m_impl->gc = gc;
    m_impl->wmDelete = wmDelete;
    m_impl->alive = true;
    m_impl->flags = flags;
    m_impl->width = width;
    m_impl->height = height;
    m_impl->glVisInfo = glVis;
    m_impl->cmap = cmap;
    m_impl->frameless = frameless;
    m_impl->popup = popup;
    m_impl->xim = xim;
    m_impl->xic = xic;
    m_impl->fullscreen = false;
    return true;
}

DVoid DUIWindow::Show()
{
    if (m_impl && m_impl->dpy && m_impl->win)
    {
        XMapWindow(m_impl->dpy, m_impl->win);
        XFlush(m_impl->dpy);
        m_impl->visible = true;
    }
}

DVoid DUIWindow::Hide()
{
    if (m_impl && m_impl->dpy && m_impl->win)
    {
        XUnmapWindow(m_impl->dpy, m_impl->win);
        XFlush(m_impl->dpy);
        m_impl->visible = false;
    }
}

DVoid DUIWindow::Close()
{
    if (m_impl && m_impl->dpy)
    {
        if (m_impl->glVisInfo)
        {
            XFree(m_impl->glVisInfo);
            m_impl->glVisInfo = NULL;
        }
        for (DInt32 i = 0; i < 16; i++)
        {
            if (m_impl->cursors[i]) XFreeCursor(m_impl->dpy, m_impl->cursors[i]);
            m_impl->cursors[i] = 0;
        }
        m_impl->curShape = -1;
        if (m_impl->xic) XDestroyIC(m_impl->xic);
        if (m_impl->xim) XCloseIM(m_impl->xim);
        m_impl->xic = NULL;
        m_impl->xim = NULL;
        if (m_impl->gc) XFreeGC(m_impl->dpy, m_impl->gc);
        if (m_impl->win) XDestroyWindow(m_impl->dpy, m_impl->win);
        if (m_impl->cmap)
        {
            XFreeColormap(m_impl->dpy, m_impl->cmap);
            m_impl->cmap = 0;
        }
        XCloseDisplay(m_impl->dpy);
        m_impl->dpy = NULL;
        m_impl->win = 0;
        m_impl->gc = NULL;
        m_impl->alive = false;
        m_impl->visible = false;
    }
}

DBool DUIWindow::IsAlive() const
{
    return m_impl && m_impl->alive;
}
DBool DUIWindow::IsVisible() const
{
    return m_impl && m_impl->visible;
}
DBool DUIWindow::IsFrameless() const
{
    return m_impl && m_impl->frameless;
}
DStringA DUIWindow::GetError() const
{
    return m_impl ? m_impl->lastError : DStringA();
}

// 最小化: ICCCM 的 WM_CHANGE_STATE (XIconifyWindow 替我们发)。还没显示时改 WM_HINTS 的初始状态。
DVoid DUIWindow::Minimize()
{
    if (!m_impl) return;
    Display* d = m_impl->dpy;
    if (!d || !m_impl->win || m_impl->popup) return;
    if (m_impl->visible)
    {
        XIconifyWindow(d, m_impl->win, DefaultScreen(d));
    }
    else
    {
        XWMHints* h = XGetWMHints(d, m_impl->win);
        XWMHints local;
        if (!h)
        {
            DStdLib::memset(&local, 0, sizeof(local));
            h = &local;
        }
        h->flags |= StateHint;
        h->initial_state = IconicState;
        XSetWMHints(d, m_impl->win, h);
        if (h != &local) XFree(h);
    }
    XFlush(d);
}

DVoid DUIWindow::Maximize()
{
    if (!m_impl) return;
    Display* d = m_impl->dpy;
    if (!d || !m_impl->win || m_impl->popup) return;
    _X11SetNetState(d, m_impl->win, m_impl->visible, true, XInternAtom(d, "_NET_WM_STATE_MAXIMIZED_VERT", False),
                    XInternAtom(d, "_NET_WM_STATE_MAXIMIZED_HORZ", False));
}

// 同 Windows 的 SW_RESTORE: 最小化着就还原成最小化之前的样子 (之前是最大化就还是最大化); 否则取消最大化。
DVoid DUIWindow::Restore()
{
    if (!m_impl) return;
    Display* d = m_impl->dpy;
    if (!d || !m_impl->win || m_impl->popup) return;
    // ICCCM WM_STATE: 1 = Normal, 3 = Iconic。最小化着 → 重新映射就是 ICCCM 规定的"从图标还原"。
    long st = 0;
    {
        Atom type = None;
        int fmt = 0;
        unsigned long n = 0, after = 0;
        unsigned char* data = NULL;
        Atom aWMState = XInternAtom(d, "WM_STATE", False);
        if (XGetWindowProperty(d, m_impl->win, aWMState, 0, 2, False, aWMState, &type, &fmt, &n, &after, &data) ==
                Success &&
            data)
        {
            if (n >= 1) st = ((const long*)data)[0];
            XFree(data);
        }
    }
    if (st == 3)
    {
        XMapRaised(d, m_impl->win);
        XFlush(d);
        return;
    }
    _X11SetNetState(d, m_impl->win, m_impl->visible, false, XInternAtom(d, "_NET_WM_STATE_MAXIMIZED_VERT", False),
                    XInternAtom(d, "_NET_WM_STATE_MAXIMIZED_HORZ", False));
}

// 读 WM 回写的 _NET_WM_STATE —— 横竖两个方向都最大化才算 (只竖向拉满的是"竖向最大化", 不算)。
// WM 执行是异步的: Maximize() 之后要等 WM 处理完 (下一轮事件里会收到 RESIZE) 才读得到 true。
DBool DUIWindow::IsMaximized() const
{
    if (!m_impl) return false;
    Display* d = m_impl->dpy;
    if (!d || !m_impl->win) return false;
    return _X11HasNetState(d, m_impl->win, XInternAtom(d, "_NET_WM_STATE_MAXIMIZED_VERT", False),
                           XInternAtom(d, "_NET_WM_STATE_MAXIMIZED_HORZ", False));
}

// 全屏: EWMH _NET_WM_STATE_FULLSCREEN —— WM 把窗口铺满所在显示器、盖过面板; 退出时由 WM 还原进去之前的
// 位置和大小 (最大化状态是另一个 _NET_WM_STATE 位, 本来就不受影响)。WM 不声明支持时返 false。
DBool DUIWindow::SetFullscreen(DBool on)
{
    if (!m_impl) return false;
    Display* d = m_impl->dpy;
    if (!d || !m_impl->win || m_impl->popup) return false;
    if (m_impl->fullscreen == (on ? true : false)) return true;
    Atom fs = XInternAtom(d, "_NET_WM_STATE_FULLSCREEN", False);
    if (!_X11WMSupports(d, fs)) return false;
    _X11SetNetState(d, m_impl->win, m_impl->visible, on, fs, 0);
    m_impl->fullscreen = on ? true : false;
    return true;
}
// X11: EWMH 的 _NET_WM_MOVERESIZE —— 把"从现在的指针位置开始移动 / 拉伸"交给 WM, 跟用户按住系统
// 标题栏或边框拖一模一样 (吸附、多屏、键盘取消都归 WM)。要点:
//  · 先放掉我们的指针抓取: 按下鼠标那一刻 X 给了本窗口一个隐式抓取, 不放的话 WM 抓不到指针, 拖不起来。
//  · 起点用服务器上指针此刻的根坐标 (XQueryPointer), 按钮填当前按着的那个 (没按着填 0 = 由 WM 定)。
//  · 发给根窗口、带 SubstructureRedirect|Notify, 这是 EWMH 规定的收件方式。
//  · 没有 WM 或 WM 不声明支持 _NET_WM_MOVERESIZE 时返 false (消息发出去也没人理)。
// 跟 Windows 不同, 这里不用推迟: 发一条 ClientMessage 是异步的, 不会在调用栈上跑嵌套事件循环。
DBool DUIWindow::BeginSystemDrag(DragEdge edge)
{
    if (!m_impl) return false;
    Display* d = m_impl->dpy;
    if (!d || !m_impl->win || m_impl->popup) return false;
    if (m_impl->fullscreen) return false;  // 全屏时拖窗没有意义 (同 Windows)
    // DragEdge → _NET_WM_MOVERESIZE 的方向号 (EWMH: 0 左上 1 上 2 右上 3 右 4 右下 5 下 6 左下 7 左 8 移动)
    long dir;
    switch (edge)
    {
        case DRAG_MOVE:
            dir = 8;
            break;
        case DRAG_LEFT:
            dir = 7;
            break;
        case DRAG_RIGHT:
            dir = 3;
            break;
        case DRAG_TOP:
            dir = 1;
            break;
        case DRAG_BOTTOM:
            dir = 5;
            break;
        case DRAG_TOPLEFT:
            dir = 0;
            break;
        case DRAG_TOPRIGHT:
            dir = 2;
            break;
        case DRAG_BOTTOMLEFT:
            dir = 6;
            break;
        case DRAG_BOTTOMRIGHT:
            dir = 4;
            break;
        default:
            return false;
    }
    Window root = DefaultRootWindow(d);
    Atom aMoveResize = XInternAtom(d, "_NET_WM_MOVERESIZE", False);

    // WM 声明支持了才发 (_NET_SUPPORTED 列表)
    if (!_X11WMSupports(d, aMoveResize)) return false;

    Window rr = 0, cr = 0;
    int rx = 0, ry = 0, wx = 0, wy = 0;
    unsigned int mask = 0;
    if (!XQueryPointer(d, root, &rr, &cr, &rx, &ry, &wx, &wy, &mask)) return false;
    long button = (mask & Button1Mask) ? 1 : (mask & Button2Mask) ? 2 : (mask & Button3Mask) ? 3 : 0;

    XUngrabPointer(d, CurrentTime);
    XEvent ev;
    DStdLib::memset(&ev, 0, sizeof(ev));
    ev.xclient.type = ClientMessage;
    ev.xclient.window = m_impl->win;
    ev.xclient.message_type = aMoveResize;
    ev.xclient.format = 32;
    ev.xclient.data.l[0] = rx;
    ev.xclient.data.l[1] = ry;
    ev.xclient.data.l[2] = dir;
    ev.xclient.data.l[3] = button;
    ev.xclient.data.l[4] = 1;  // 来源: 普通应用
    XSendEvent(d, root, False, SubstructureRedirectMask | SubstructureNotifyMask, &ev);
    XFlush(d);
    return true;
}
DBool DUIWindow::IsFullscreen() const
{
    return m_impl && m_impl->fullscreen;
}
DVoid DUIWindow::SetHitTestFn(HitTestFn, DVoid*) {}
DVoid DUIWindow::SetPaintCallback(PaintFn, DVoid*) {}
DVoid DUIWindow::InvokePaintCallback() {}
DVoid DUIWindow::SetMinSize(DInt32, DInt32) {}
// X11: 交给 server 做背景 — 下次 expose 由它填, 不跟 app 自己的绘制抢时序。
// 24/32 位 TrueColor visual 下 pixel 值就是 0xRRGGBB。
DVoid DUIWindow::_ApplyBackColor()
{
    if (!m_impl || !m_impl->dpy || !m_impl->win) return;
    if (m_hasBack)
        XSetWindowBackground(m_impl->dpy, m_impl->win, (unsigned long)m_backRgb);
    else
        XSetWindowBackgroundPixmap(m_impl->dpy, m_impl->win, None);
}

DVoid DUIWindow::GetSize(DInt32* outW, DInt32* outH) const
{
    if (outW) *outW = m_impl ? m_impl->width : 0;
    if (outH) *outH = m_impl ? m_impl->height : 0;
}

DVoid DUIWindow::MoveTo(DInt32 screenX, DInt32 screenY)
{
    if (m_impl && m_impl->dpy && m_impl->win) XMoveWindow(m_impl->dpy, m_impl->win, screenX, screenY);
}

DVoid DUIWindow::Resize(DInt32 w, DInt32 h)
{
    if (m_impl && m_impl->dpy && m_impl->win && w > 0 && h > 0)
        XResizeWindow(m_impl->dpy, m_impl->win, (unsigned)w, (unsigned)h);
}

DVoid DUIWindow::SetTopMost(DBool on)
{
    if (!m_impl) return;
    Display* d = m_impl->dpy;
    if (!d || !m_impl->win) return;
    if (m_impl->popup)
    {
        // override-redirect 窗不归 WM 管, 没有"置顶状态"这回事; 要在上面就自己抬一下
        if (on) XRaiseWindow(d, m_impl->win);
        XFlush(d);
        return;
    }
    // EWMH _NET_WM_STATE_ABOVE。以前只发消息 —— 窗口还没显示时 WM 不理消息, Show() 之前调就白调了;
    // 现在按时机选路 (见 _X11SetNetState)。
    _X11SetNetState(d, m_impl->win, m_impl->visible, on, XInternAtom(d, "_NET_WM_STATE_ABOVE", False), 0);
}

DVoid DUIWindow::ClientToScreen(DInt32 cx, DInt32 cy, DInt32* outSX, DInt32* outSY) const
{
    DInt32 rx = cx, ry = cy;
    if (m_impl && m_impl->dpy && m_impl->win)
    {
        int tx = 0, ty = 0;
        Window child = 0;
        if (XTranslateCoordinates(m_impl->dpy, m_impl->win, DefaultRootWindow(m_impl->dpy), cx, cy, &tx, &ty, &child))
        {
            rx = (DInt32)tx;
            ry = (DInt32)ty;
        }
    }
    if (outSX) *outSX = rx;
    if (outSY) *outSY = ry;
}

DVoid DUIWindow::GetScreenRect(DInt32* outX, DInt32* outY, DInt32* outW, DInt32* outH) const
{
    DInt32 sx = 0, sy = 0;
    ClientToScreen(0, 0, &sx, &sy);
    if (outX) *outX = sx;
    if (outY) *outY = sy;
    if (outW) *outW = m_impl ? m_impl->width : 0;
    if (outH) *outH = m_impl ? m_impl->height : 0;
}

DVoid DUIWindow::GetGlobalCursorPos(DInt32* outX, DInt32* outY)
{
    DInt32 rx = 0, ry = 0;
    XInitThreads();  // 见 DUIClipboardX11.cpp 抬头: 每处开连接前都调, 保证它先于进程里第一个 Xlib 调用
    Display* dpy = XOpenDisplay(NULL);
    if (dpy)
    {
        Window root = DefaultRootWindow(dpy), rr = 0, cr = 0;
        int rxi = 0, ryi = 0, wxi = 0, wyi = 0;
        unsigned int mask = 0;
        if (XQueryPointer(dpy, root, &rr, &cr, &rxi, &ryi, &wxi, &wyi, &mask))
        {
            rx = (DInt32)rxi;
            ry = (DInt32)ryi;
        }
        XCloseDisplay(dpy);
    }
    if (outX) *outX = rx;
    if (outY) *outY = ry;
}

DBool DUIWindow::IsMouseButtonDownGlobal()
{
    DBool down = false;
    XInitThreads();  // 见 DUIClipboardX11.cpp 抬头: 每处开连接前都调, 保证它先于进程里第一个 Xlib 调用
    Display* dpy = XOpenDisplay(NULL);
    if (dpy)
    {
        Window root = DefaultRootWindow(dpy), rr = 0, cr = 0;
        int rxi = 0, ryi = 0, wxi = 0, wyi = 0;
        unsigned int mask = 0;
        if (XQueryPointer(dpy, root, &rr, &cr, &rxi, &ryi, &wxi, &wyi, &mask))
            down = (mask & (Button1Mask | Button3Mask)) != 0;
        XCloseDisplay(dpy);
    }
    return down;
}


DVoid DUIWindow::SetTitle(DStringA title)
{
    if (m_impl && m_impl->dpy && m_impl->win) XStoreName(m_impl->dpy, m_impl->win, title.GetStr());
}

// Translate one XEvent → DUIEvent. 返 false 表 X 事件无对应 (caller 跳过).
// 不直接拿 Impl* (Impl 在 .h private), 用单独输入避免可见性问题.
static DBool _XEvToDUI(Atom wmDelete, DInt32& cachedW, DInt32& cachedH, const XEvent& xe, DUIEvent* e)
{
    switch (xe.type)
    {
        case ClientMessage:
            if ((Atom)xe.xclient.data.l[0] == wmDelete)
            {
                e->type = DUI_EVT_CLOSE;
                return true;
            }
            return false;
        case ConfigureNotify:
            if (xe.xconfigure.width != cachedW || xe.xconfigure.height != cachedH)
            {
                cachedW = xe.xconfigure.width;
                cachedH = xe.xconfigure.height;
                e->type = DUI_EVT_RESIZE;
                e->width = cachedW;
                e->height = cachedH;
                return true;
            }
            return false;
        case Expose:
            e->type = DUI_EVT_REPAINT;
            return true;
        case ButtonPress:
        case ButtonRelease:
            e->type = (xe.type == ButtonPress) ? DUI_EVT_MOUSE_DOWN : DUI_EVT_MOUSE_UP;
            e->x = xe.xbutton.x;
            e->y = xe.xbutton.y;
            e->modifiers = _XStateToDUI(xe.xbutton.state);
            switch (xe.xbutton.button)
            {
                case Button1:
                    e->button = DUI_BTN_LEFT;
                    break;
                case Button2:
                    e->button = DUI_BTN_MIDDLE;
                    break;
                case Button3:
                    e->button = DUI_BTN_RIGHT;
                    break;
                case Button4:  // wheel up
                    if (xe.type != ButtonPress) return false;
                    e->type = DUI_EVT_MOUSE_WHEEL;
                    e->wheelDelta = 120;
                    return true;
                case Button5:  // wheel down
                    if (xe.type != ButtonPress) return false;
                    e->type = DUI_EVT_MOUSE_WHEEL;
                    e->wheelDelta = -120;
                    return true;
                case 8:  // 侧键后退 (XButton1)
                    e->button = DUI_BTN_X1;
                    break;
                case 9:  // 侧键前进 (XButton2)
                    e->button = DUI_BTN_X2;
                    break;
                default:
                    e->button = 0;
            }
            return true;
        case MotionNotify:
            e->type = DUI_EVT_MOUSE_MOVE;
            e->x = xe.xmotion.x;
            e->y = xe.xmotion.y;
            e->modifiers = _XStateToDUI(xe.xmotion.state);
            if (xe.xmotion.state & Button1Mask)
                e->button = DUI_BTN_LEFT;
            else if (xe.xmotion.state & Button3Mask)
                e->button = DUI_BTN_RIGHT;
            else if (xe.xmotion.state & Button2Mask)
                e->button = DUI_BTN_MIDDLE;
            return true;
        case KeyPress:
        case KeyRelease:
        {
            KeySym ks = XLookupKeysym((XKeyEvent*)&xe.xkey, 0);
            e->type = (xe.type == KeyPress) ? DUI_EVT_KEY_DOWN : DUI_EVT_KEY_UP;
            e->button = _XKeysymToDUI(ks);
            e->modifiers = _XStateToDUI(xe.xkey.state);
            return true;
        }
        case FocusIn:
            e->type = DUI_EVT_FOCUS_IN;
            return true;
        case FocusOut:
            e->type = DUI_EVT_FOCUS_OUT;
            return true;
        case EnterNotify:
            e->type = DUI_EVT_MOUSE_ENTER;
            return true;
        case LeaveNotify:
            // 坐标给"天边" —— 跟 Win 分支一致, 让 DUIControlTree 能把它合成一条
            // 必然落空的 MOUSE_MOVE 广播下去, 各控件自行取消 hover。
            e->type = DUI_EVT_MOUSE_LEAVE;
            e->x = D_UI_FAR_AWAY;
            e->y = D_UI_FAR_AWAY;
            return true;
    }
    return false;
}

// 一条 X 事件 → 零到多条 DUIEvent 进队列。先给输入法过 (XFilterEvent 返 True = 它吃了, 比如拼写中的键、
// 死键); KeyPress 发完 KEY_DOWN 再按上屏文字发 CHAR (先后同 Windows: WM_KEYDOWN 在前、WM_CHAR 在后)。
// ---- Xdnd 拖放 (接收端, freedesktop XDND 协议第 5 版) ----
//
// 拖动源 (文件管理器等) 看我们窗口上的 XdndAware 属性, 然后依次发 ClientMessage:
//   XdndEnter    源窗口 + 版本 + 它能给的数据类型 (最多 3 个直接给, 更多的在源窗口的 XdndTypeList 属性里)
//   XdndPosition 指针的根窗口坐标 → 我们回 XdndStatus (收不收、用什么动作)
//   XdndLeave    拖走了
//   XdndDrop     松手 → 我们按 text/uri-list 转换 XdndSelection, 收到 SelectionNotify 后读属性、
//                每个 file:// 推一条 DUI_EVT_FILE_DROP (x / y = 落点, client 坐标; 同 Win 的 WM_DROPFILES),
//                最后回 XdndFinished。
// 只收 text/uri-list 里的本机文件 (file://…, 百分号解码); 别的类型 (纯文本等) 回"不收"。

static DVoid _X11DndSend(Display* d, Window to, Atom type, long l0, long l1, long l2, long l3, long l4)
{
    XEvent ev;
    DStdLib::memset(&ev, 0, sizeof(ev));
    ev.xclient.type = ClientMessage;
    ev.xclient.display = d;
    ev.xclient.window = to;
    ev.xclient.message_type = type;
    ev.xclient.format = 32;
    ev.xclient.data.l[0] = l0;
    ev.xclient.data.l[1] = l1;
    ev.xclient.data.l[2] = l2;
    ev.xclient.data.l[3] = l3;
    ev.xclient.data.l[4] = l4;
    XSendEvent(d, to, False, NoEventMask, &ev);
    XFlush(d);
}

static DInt32 _X11Hex(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// text/uri-list 的一行 → 本机路径; 不是本机文件返空
static DStringA _X11FileUri(const char* p, DInt32 n)
{
    if (n < 7 || DStdLib::strncmp(p, "file://", 7) != 0) return DStringA();
    DInt32 i = 7;
    if (i < n && p[i] != '/')  // file://host/… : 只认 localhost
    {
        if (n - i < 10 || DStdLib::strncmp(p + i, "localhost/", 10) != 0) return DStringA();
        i += 9;
    }
    DStringA out;
    for (; i < n; i++)
    {
        if (p[i] == '%' && i + 2 < n && _X11Hex(p[i + 1]) >= 0 && _X11Hex(p[i + 2]) >= 0)
        {
            out += (DChar)(_X11Hex(p[i + 1]) * 16 + _X11Hex(p[i + 2]));
            i += 2;
        }
        else
            out += p[i];
    }
    return out;
}

// 测试钩子 (不进公开头): 解析一段 text/uri-list, 返第 idx 个本机文件路径 (没有返空)
DStringA _DUIX11ParseUriList(const char* list, DInt32 idx)
{
    DInt32 n = list ? (DInt32)DStdLib::strlen(list) : 0;
    DInt32 i = 0, k = 0;
    while (i < n)
    {
        DInt32 a = i;
        while (i < n && list[i] != '\r' && list[i] != '\n')
            i++;
        DInt32 len = i - a;
        while (i < n && (list[i] == '\r' || list[i] == '\n'))
            i++;
        if (len == 0 || list[a] == '#') continue;  // 空行 / 注释
        DStringA path = _X11FileUri(list + a, len);
        if (path.IsEmpty()) continue;
        if (k == idx) return path;
        k++;
    }
    return DStringA();
}

// 源给的类型里有没有 text/uri-list
static DBool _X11DndOffersUris(Display* d, const XClientMessageEvent& c, Atom uriList)
{
    if (c.data.l[1] & 1)  // 类型多于 3 个: 读源窗口的 XdndTypeList
    {
        Atom actual;
        int fmt;
        unsigned long n = 0, rest = 0;
        unsigned char* data = NULL;
        DBool found = false;
        if (XGetWindowProperty(d, (Window)c.data.l[0], XInternAtom(d, "XdndTypeList", False), 0, 1024, False, XA_ATOM,
                               &actual, &fmt, &n, &rest, &data) == Success &&
            data && fmt == 32)
        {
            for (unsigned long i = 0; i < n; i++)
                if (((Atom*)data)[i] == uriList) found = true;
        }
        if (data) XFree(data);
        return found;
    }
    for (DInt32 i = 2; i <= 4; i++)
        if ((Atom)c.data.l[i] == uriList) return true;
    return false;
}

// 处理 Xdnd 的 ClientMessage 与 XdndSelection 的 SelectionNotify; 是 Xdnd 的事件返 true (调用方不再处理)
static DBool _X11DndEvent(DUIWindow::Impl* m, XEvent& xe)
{
    Display* d = m->dpy;
    if (xe.type == ClientMessage)
    {
        Atom t = xe.xclient.message_type;
        Atom aEnter = XInternAtom(d, "XdndEnter", False);
        Atom aPosition = XInternAtom(d, "XdndPosition", False);
        Atom aLeave = XInternAtom(d, "XdndLeave", False);
        Atom aDrop = XInternAtom(d, "XdndDrop", False);
        Atom aUris = XInternAtom(d, "text/uri-list", False);
        Atom aCopy = XInternAtom(d, "XdndActionCopy", False);
        if (t == aEnter)
        {
            m->dndSource = (Window)xe.xclient.data.l[0];
            m->dndVersion = (DInt32)((unsigned long)xe.xclient.data.l[1] >> 24);
            m->dndAccept = _X11DndOffersUris(d, xe.xclient, aUris);
            return true;
        }
        if (t == aPosition)
        {
            Window src = (Window)xe.xclient.data.l[0];
            int rx = (int)(DInt16)(((unsigned long)xe.xclient.data.l[2] >> 16) & 0xFFFF);
            int ry = (int)(DInt16)((unsigned long)xe.xclient.data.l[2] & 0xFFFF);
            int wx = 0, wy = 0;
            Window child;
            XTranslateCoordinates(d, DefaultRootWindow(d), m->win, rx, ry, &wx, &wy, &child);
            m->dndX = wx;
            m->dndY = wy;
            // XdndStatus: l[1] bit0 = 收, bit1 = 移动时一直给我发 Position (矩形给空)
            _X11DndSend(d, src, XInternAtom(d, "XdndStatus", False), (long)m->win, m->dndAccept ? 3 : 2, 0, 0,
                        m->dndAccept ? (long)aCopy : 0);
            return true;
        }
        if (t == aLeave)
        {
            m->dndSource = 0;
            m->dndAccept = false;
            return true;
        }
        if (t == aDrop)
        {
            Window src = (Window)xe.xclient.data.l[0];
            if (!m->dndAccept)
            {
                _X11DndSend(d, src, XInternAtom(d, "XdndFinished", False), (long)m->win, 0, 0, 0, 0);
                m->dndSource = 0;
                return true;
            }
            Time when = m->dndVersion >= 1 ? (Time)xe.xclient.data.l[2] : CurrentTime;
            XConvertSelection(d, XInternAtom(d, "XdndSelection", False), aUris,
                              XInternAtom(d, "DREAM_XDND_DATA", False), m->win, when);
            XFlush(d);
            return true;
        }
        return false;
    }
    if (xe.type == SelectionNotify && xe.xselection.selection == XInternAtom(d, "XdndSelection", False))
    {
        Window src = m->dndSource;
        DBool ok = false;
        if (xe.xselection.property != None)
        {
            Atom actual;
            int fmt;
            unsigned long n = 0, rest = 0;
            unsigned char* data = NULL;
            if (XGetWindowProperty(d, m->win, xe.xselection.property, 0, 4 * 1024 * 1024, True, AnyPropertyType,
                                   &actual, &fmt, &n, &rest, &data) == Success &&
                data && fmt == 8)
            {
                DStringA list((const char*)data, (DInt32)n);
                DInt32 totalDrops = 0;
                for (; !_DUIX11ParseUriList(list.GetStr(), totalDrops).IsEmpty(); totalDrops++)
                {
                }
                for (DInt32 k = 0; k < totalDrops; k++)
                {
                    DStringA path = _DUIX11ParseUriList(list.GetStr(), k);
                    if (path.IsEmpty()) break;
                    DUIEvent e;
                    e.type = DUI_EVT_FILE_DROP;
                    e.x = m->dndX;
                    e.y = m->dndY;
                    e.width = totalDrops;
                    e.button = k;
                    e.path = path;
                    m->q.Push(e);
                    ok = true;
                }
            }
            if (data) XFree(data);
        }
        if (src)
            _X11DndSend(d, src, XInternAtom(d, "XdndFinished", False), (long)m->win, ok ? 1 : 0,
                        ok ? (long)XInternAtom(d, "XdndActionCopy", False) : 0, 0, 0);
        m->dndSource = 0;
        m->dndAccept = false;
        return true;
    }
    return false;
}

static DVoid _X11Dispatch(DUIWindow::Impl* m, XEvent& xe)
{
    // 键盘布局变了 (用户切布局 / setxkbmap / xmodmap, 以及 xdotool 这类工具临时改键): 刷新 Xlib 缓存的
    // 键码表, 否则还按旧布局把键码翻成 keysym —— 换了布局打出来的仍是原来的字, 新映射上的字打不出来。
    if (xe.type == MappingNotify)
    {
        XRefreshKeyboardMapping(&xe.xmapping);
        return;
    }
    if (XFilterEvent(&xe, None)) return;
    if (_X11DndEvent(m, xe)) return;
    if (m->xic)
    {
        if (xe.type == FocusIn) XSetICFocus(m->xic);
        if (xe.type == FocusOut) XUnsetICFocus(m->xic);
    }
    DUIEvent e;
    if (_XEvToDUI(m->wmDelete, m->width, m->height, xe, &e)) m->q.Push(e);
    if (xe.type != KeyPress || !m->xic) return;
    char buf[64];
    char* p = buf;
    KeySym ks = 0;
    Status st = 0;
    int n = Xutf8LookupString(m->xic, &xe.xkey, p, (int)sizeof(buf) - 1, &ks, &st);
    char* big = NULL;
    if (st == XBufferOverflow)  // 输入法一次上屏一长串 (整句中文) 时会超
    {
        big = (char*)DALLOC(n + 1);
        if (!big) return;
        p = big;
        n = Xutf8LookupString(m->xic, &xe.xkey, p, n, &ks, &st);
    }
    if ((st == XLookupChars || st == XLookupBoth) && n > 0) _X11PushText(m->q, p, n, _XStateToDUI(xe.xkey.state));
    if (big) DFREE(big);
}

// 托盘 (DUITrayLinux.cpp: StatusNotifierItem over D-Bus + XEmbed fallback) 挂进 X11 主循环: 等输入时一起等它的
// socket, 取事件前先泵它 —— 不然宿主发来的点击 / 属性读取要等到下一个 X 事件才处理 (鼠标不动就一直不响应)。
extern DInt32 _DUITrayLinuxFd();
extern DInt32 _DUITrayLinuxX11Fd();
extern DVoid _DUITrayLinuxPump();

DBool DUIWindow::PollEvent(DUIEvent* outEvent)
{
    if (!m_impl) return false;
    _DUITrayLinuxPump();
    // 先 pump native (若 window 已 Create), 然后 drain queue.
    // 未 Create 时只 drain queue — 让 PushEvent + PollEvent 仍可跑.
    if (m_impl->dpy)
    {
        while (XPending(m_impl->dpy) > 0)
        {
            XEvent xe;
            XNextEvent(m_impl->dpy, &xe);
            _X11Dispatch(m_impl, xe);
        }
    }
    return m_impl->q.Pop(outEvent);
}

DBool DUIWindow::WaitEvent(DUIEvent* outEvent)
{
    if (!m_impl) return false;
    while (m_impl->alive)
    {
        if (m_impl->q.Pop(outEvent)) return true;
        if (!m_impl->dpy) return false;
        if (XPending(m_impl->dpy) > 0)
        {
            XEvent xe;
            XNextEvent(m_impl->dpy, &xe);
            _X11Dispatch(m_impl, xe);
            continue;
        }
        // 没有 X 事件: 连托盘的 D-Bus socket 一起等 (以前阻塞在 XNextEvent 上, 托盘点击要等到下一个 X 事件)
        WaitForInput(-1);
        _DUITrayLinuxPump();
    }
    return false;
}

DBool DUIWindow::WaitForInput(DInt32 timeoutMs)
{
    if (!m_impl || !m_impl->alive) return false;
    if (!m_impl->q.IsEmpty()) return true;
    if (!m_impl->dpy) return false;
    // XPending 会 flush 输出队列并读已到的事件 —— 先问一次, 有就不睡.
    if (XPending(m_impl->dpy) > 0) return true;
    if (timeoutMs == 0) return false;
    // 托盘连接里已经收下 (缓冲 / 排队) 的消息 select 看不见, 先处理掉
    _DUITrayLinuxPump();
    // select 在 X 连接的 fd (和托盘的 D-Bus / XEmbed socket) 上等. 不取事件 —— 交给后面的 PollEvent 走正常路径.
    int fd = ConnectionNumber(m_impl->dpy);
    int tfd = _DUITrayLinuxFd();
    int xfd = _DUITrayLinuxX11Fd();
    fd_set fds;
    FD_ZERO(&fds);
    int maxfd = -1;
    if (fd >= 0 && fd < FD_SETSIZE)
    {
        FD_SET(fd, &fds);
        maxfd = fd;
    }
    if (tfd >= 0 && tfd < FD_SETSIZE)
    {
        FD_SET(tfd, &fds);
        if (tfd > maxfd) maxfd = tfd;
    }
    if (xfd >= 0 && xfd < FD_SETSIZE)
    {
        FD_SET(xfd, &fds);
        if (xfd > maxfd) maxfd = xfd;
    }
    if (maxfd < 0) return false;
    int nfds = maxfd + 1;
    if (timeoutMs < 0) return ::select(nfds, &fds, NULL, NULL, NULL) > 0;
    struct timeval tv;
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;
    return ::select(nfds, &fds, NULL, NULL, &tv) > 0;
}

DVoid DUIWindow::Blit(const DByte* argb, DInt32 stride, DInt32 w, DInt32 h)
{
    if (!m_impl || !m_impl->dpy || !m_impl->win || !argb) return;
    if (w <= 0) w = m_impl->width;
    if (h <= 0) h = m_impl->height;
    if (w <= 0 || h <= 0) return;
    if (stride <= 0) stride = w * 4;
    if (stride < w * 4) return;
    DInt64 totalBytes = (DInt64)w * (DInt64)h * 4;
    if (totalBytes <= 0 || totalBytes > 256LL * 1024 * 1024) return;
    DInt32 imgStride = w * 4;
    char* imgData = (char*)DALLOC((DUInt32)totalBytes);
    if (!imgData) return;
    if (stride == imgStride)
    {
        DStdLib::memcpy(imgData, argb, (DUInt32)totalBytes);
    }
    else
    {
        for (DInt32 row = 0; row < h; row++)
        {
            DStdLib::memcpy(imgData + (DSizeT)row * (DSizeT)imgStride, argb + (DSizeT)row * (DSizeT)stride,
                            (DUInt32)imgStride);
        }
    }
    Visual* vis = DefaultVisual(m_impl->dpy, DefaultScreen(m_impl->dpy));
    XImage* img = XCreateImage(m_impl->dpy, vis, 24, ZPixmap, 0, imgData, w, h, 32, imgStride);
    if (!img)
    {
        DFREE(imgData);
        return;
    }
    XPutImage(m_impl->dpy, m_impl->win, m_impl->gc, img, 0, 0, 0, 0, w, h);
    img->data = NULL;
    XDestroyImage(img);
    DFREE(imgData);
    XFlush(m_impl->dpy);
}

DVoid* DUIWindow::NativeHandle() const
{
    // 返 (XID*)&m_impl->win — caller cast 回 Window. 暴露 Window 直接 cast 为
    // 指针不安全跨 LP64; 这里包成指针让 caller 知道是 platform-specific.
    return m_impl ? (DVoid*)(unsigned long)m_impl->win : NULL;
}

DVoid DUIWindow::SetTitlebarDragHeight(DInt32) {
}  // 只有 macOS 需要这条 (见 DUIWindow.h): 别处的无边框窗拖动走各自的老路
// X11: 输入上下文的 XNSpotLocation (窗口 client 坐标)。输入法 (ibus 等) 据此把候选框放到这个点 —— 实测 ibus 收到的
// 光标位置 = 窗口在屏幕上的原点 + spot。我们的 IC 风格是 PreeditNothing (预编辑由输入法自己画), 这个风格下照样能设
// spot, 不必换 PreeditPosition (那个风格 Xlib 要求配字体集, 没有核心字体的机器上连 IC 都建不出来)。
// x / y < 0: 还原默认 —— spot (0, 0), ibus 视作"没给", 退回窗口左下角。
DVoid DUIWindow::SetIMECandidatePos(DInt32 x, DInt32 y)
{
    if (!m_impl || !m_impl->xic) return;
    XPoint spot;
    spot.x = (short)((x < 0 || y < 0) ? 0 : x);
    spot.y = (short)((x < 0 || y < 0) ? 0 : y);
    XVaNestedList attr = XVaCreateNestedList(0, XNSpotLocation, &spot, NULL);
    if (!attr) return;
    XSetICValues(m_impl->xic, XNPreeditAttributes, attr, NULL);
    XFree(attr);
    XFlush(m_impl->dpy);
}

// X11: 核心光标字体 (XCreateFontCursor)。装了 libXcursor 的桌面上 libX11 会按字形名自动换成
// 当前主题的光标 (left_ptr / hand2 / xterm ... 都是主题里的标准名), 所以不必自己链 libXcursor。
// 张开 / 握紧的手在核心字体里没有: GRAB 用 hand1 (多数主题把它画成张开的手), GRABBING 用
// fleur (四向移动, 语义是"正在拖着移动")。要真正的 grab / grabbing 主题光标得链 libXcursor, 暂不引入。
DVoid DUIWindow::SetCursor(CursorShape s)
{
    if (!m_impl || !m_impl->dpy || !m_impl->win) return;
    DInt32 idx = (DInt32)s;
    if (idx < 0 || idx >= 16) idx = CURSOR_ARROW;
    if (idx == m_impl->curShape) return;  // 没变就别发请求
    if (!m_impl->cursors[idx])
    {
        if (idx == CURSOR_NONE)
        {
            char zero = 0;
            Pixmap bm = XCreateBitmapFromData(m_impl->dpy, m_impl->win, &zero, 1, 1);
            if (bm)
            {
                XColor black;
                DStdLib::memset(&black, 0, sizeof(black));
                m_impl->cursors[idx] = XCreatePixmapCursor(m_impl->dpy, bm, bm, &black, &black, 0, 0);
                XFreePixmap(m_impl->dpy, bm);
            }
            if (!m_impl->cursors[idx]) return;
        }
        else
        {
            unsigned int glyph = XC_left_ptr;
            switch (idx)
            {
                case CURSOR_HAND:
                    glyph = XC_hand2;
                    break;
                case CURSOR_IBEAM:
                    glyph = XC_xterm;
                    break;
                case CURSOR_SIZE_WE:
                    glyph = XC_sb_h_double_arrow;
                    break;
                case CURSOR_SIZE_NS:
                    glyph = XC_sb_v_double_arrow;
                    break;
                case CURSOR_CROSS:
                    glyph = XC_crosshair;
                    break;
                case CURSOR_WAIT:
                    glyph = XC_watch;
                    break;
                case CURSOR_GRAB:
                    glyph = XC_hand1;
                    break;
                case CURSOR_GRABBING:
                    glyph = XC_fleur;
                    break;
                default:
                    glyph = XC_left_ptr;
                    break;
            }
            m_impl->cursors[idx] = XCreateFontCursor(m_impl->dpy, glyph);
            if (!m_impl->cursors[idx]) return;
        }
    }
    XDefineCursor(m_impl->dpy, m_impl->win, m_impl->cursors[idx]);
    // 立即送出 —— 同 Win 那边的理由: 拖 splitter 时鼠标不动也要马上换形状, 不能等下一轮 PumpEvents 顺带 flush。
    XFlush(m_impl->dpy);
    m_impl->curShape = idx;
}

DBool DUIWindow::NativeAttach(DVoid*, DInt32, DInt32)
{
    return false;
}
DVoid DUIWindow::PushEvent(const DUIEvent& e)
{
    if (m_impl) m_impl->q.Push(e);
}

DVoid DUIWindow::GetPlatformInternal(PlatformInternal* out) const
{
    if (!out) return;
    out->dpy = m_impl ? (DVoid*)m_impl->dpy : NULL;
    out->win = m_impl ? (DUInt64)m_impl->win : 0;
    out->aux = m_impl ? (DVoid*)m_impl->glVisInfo : NULL;
}


#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)

// Mac / iOS 走 Objective-C++ 实现, 在 OCBridge/DUIWindowMac.mm. 这里不出
// 任何符号 (.cpp 上空), Mac/iOS link 时由 .mm provide.

#elif defined(BUILD_FOR_ANDROID)

#include <android/native_window.h>
#include <android/input.h>
#include <jni.h>

// Android 模型: caller 通过 NativeAttach 注入 ANativeWindow* (来自 NativeActivity
// onNativeWindowCreated 回调或 Surface JNI). 不自己开窗, 只 wrap.
//
// Phase 0.5 简化: Create 不开窗, 而是接受 nativeWindow handle 走 NativeAttach
// 注入. PollEvent 暂返空 (input 走 AInputQueue, 留 Phase 0.6 拼).
struct DUIWindow::Impl
{
    ANativeWindow* nativeWin;
    DBool alive;
    DInt32 width;
    DInt32 height;
    DStringA lastError;
    _DUIEvQ q;
    Impl() : nativeWin(NULL), alive(false), width(0), height(0) {}
};

DUIWindow::DUIWindow()
{
    m_impl = ::new (DNewNothrow) Impl();
}
DUIWindow::~DUIWindow()
{
    Close();
    delete m_impl;
}

DBool DUIWindow::Create(DStringA title, DInt32 width, DInt32 height, DInt32 flags)
{
    (void)title;
    (void)width;
    (void)height;
    (void)flags;
    if (m_impl) m_impl->lastError = "Android: use NativeAttach(ANativeWindow*) — Create unsupported";
    return false;
}

DVoid DUIWindow::Show() {}
DVoid DUIWindow::Hide() {}
DVoid DUIWindow::Close()
{
    if (!m_impl) return;
    if (m_impl->nativeWin)
    {
        ANativeWindow_release(m_impl->nativeWin);
        m_impl->nativeWin = NULL;
    }
    m_impl->alive = false;
}

DBool DUIWindow::IsAlive() const
{
    return m_impl && m_impl->alive;
}
DBool DUIWindow::IsVisible() const
{
    return m_impl && m_impl->alive;
}
DBool DUIWindow::IsFrameless() const
{
    return false;
}
DStringA DUIWindow::GetError() const
{
    return m_impl ? m_impl->lastError : DStringA();
}
DVoid DUIWindow::Minimize() {}
DVoid DUIWindow::Maximize() {}
DVoid DUIWindow::Restore() {}
DBool DUIWindow::IsMaximized() const
{
    return false;
}
DBool DUIWindow::SetFullscreen(DBool)
{
    return false;
}
DBool DUIWindow::BeginSystemDrag(DragEdge)
{
    return false;
}
DBool DUIWindow::IsFullscreen() const
{
    return false;
}
DVoid DUIWindow::SetHitTestFn(HitTestFn, DVoid*) {}
DVoid DUIWindow::SetPaintCallback(PaintFn, DVoid*) {}
DVoid DUIWindow::InvokePaintCallback() {}
DVoid DUIWindow::SetMinSize(DInt32, DInt32) {}
DVoid DUIWindow::_ApplyBackColor() {}  // 只记录颜色, 这个 backend 不参与绘制
DVoid DUIWindow::GetSize(DInt32* outW, DInt32* outH) const
{
    if (outW) *outW = m_impl ? m_impl->width : 0;
    if (outH) *outH = m_impl ? m_impl->height : 0;
}

// 该平台暂无窗口定位 (Android 全屏 / headless stub) —— no-op + 原样返回.
DVoid DUIWindow::MoveTo(DInt32, DInt32) {}
DVoid DUIWindow::Resize(DInt32, DInt32) {}
DVoid DUIWindow::SetTopMost(DBool) {}
DVoid DUIWindow::ClientToScreen(DInt32 cx, DInt32 cy, DInt32* outSX, DInt32* outSY) const
{
    if (outSX) *outSX = cx;
    if (outSY) *outSY = cy;
}

// 该平台无多窗口弹出场景 —— 给出安全默认 (矩形取本窗尺寸, 全局输入恒静).
DVoid DUIWindow::GetScreenRect(DInt32* outX, DInt32* outY, DInt32* outW, DInt32* outH) const
{
    if (outX) *outX = 0;
    if (outY) *outY = 0;
    GetSize(outW, outH);
}
DVoid DUIWindow::GetGlobalCursorPos(DInt32* outX, DInt32* outY)
{
    if (outX) *outX = 0;
    if (outY) *outY = 0;
}
DBool DUIWindow::IsMouseButtonDownGlobal()
{
    return false;
}


DVoid DUIWindow::SetTitle(DStringA) {}  // Android 无 title 概念

DBool DUIWindow::PollEvent(DUIEvent* outEvent)
{
    return m_impl && m_impl->q.Pop(outEvent);
}
DBool DUIWindow::WaitEvent(DUIEvent* outEvent)
{
    // 真实 Android 走 ALooper_pollAll + AInputQueue, 留 Phase 0.6.
    return m_impl && m_impl->q.Pop(outEvent);
}
// 同上 —— Android 侧真实现要走 ALooper_pollAll(timeoutMs). 当前不睡, 直接返
// 队列状态 (调用方退化成原来的 poll 行为, 不会挂死).
DBool DUIWindow::WaitForInput(DInt32)
{
    return m_impl && !m_impl->q.IsEmpty();
}

DVoid DUIWindow::Blit(const DByte* argb, DInt32 stride, DInt32 w, DInt32 h)
{
    if (!m_impl || !m_impl->nativeWin || !argb) return;
    if (w <= 0) w = m_impl->width;
    if (h <= 0) h = m_impl->height;
    if (w <= 0 || h <= 0) return;
    if (stride <= 0) stride = w * 4;
    if (stride < w * 4) return;
    ANativeWindow_Buffer ab;
    if (ANativeWindow_lock(m_impl->nativeWin, &ab, NULL) != 0) return;
    DInt32 cw = w < ab.width ? w : ab.width;
    DInt32 ch = h < ab.height ? h : ab.height;
    for (DInt32 row = 0; row < ch; row++)
    {
        DStdLib::memcpy((DByte*)ab.bits + (DSizeT)row * (DSizeT)ab.stride * 4, argb + (DSizeT)row * (DSizeT)stride,
                        (DUInt32)(cw * 4));
    }
    ANativeWindow_unlockAndPost(m_impl->nativeWin);
}

DVoid* DUIWindow::NativeHandle() const
{
    return m_impl ? (DVoid*)m_impl->nativeWin : NULL;
}

DBool DUIWindow::NativeAttach(DVoid* nativeHandle, DInt32 width, DInt32 height)
{
    if (!m_impl) return false;
    if (m_impl->alive)
    {
        m_impl->lastError = "already attached";
        return false;
    }
    if (!nativeHandle)
    {
        m_impl->lastError = "null native handle";
        return false;
    }
    m_impl->nativeWin = (ANativeWindow*)nativeHandle;
    // 不调 ANativeWindow_acquire — 假定 caller 已 acquire'd.
    m_impl->width = width;
    m_impl->height = height;
    m_impl->alive = true;
    return true;
}

DVoid DUIWindow::SetTitlebarDragHeight(DInt32) {
}  // 只有 macOS 需要这条 (见 DUIWindow.h): 别处的无边框窗拖动走各自的老路
DVoid DUIWindow::SetIMECandidatePos(DInt32, DInt32) {}  // Android/iOS — 系统 IME 自决定
DVoid DUIWindow::SetCursor(CursorShape) {}              // Android/iOS — 无传统鼠标

DVoid DUIWindow::PushEvent(const DUIEvent& e)
{
    if (m_impl) m_impl->q.Push(e);
}

DVoid DUIWindow::GetPlatformInternal(PlatformInternal* out) const
{
    if (!out) return;
    out->dpy = m_impl ? (DVoid*)m_impl->nativeWin : NULL;
    out->win = 0;
    out->aux = NULL;
}

#else

// ===== Stub: headless / 未接 platform. Create 失败但 PushEvent + PollEvent
// (基于内部 _DUIEvQ) 仍能跑 — 给 caller 一个最小可单测的事件接口.

struct DUIWindow::Impl
{
    DStringA lastError;
    _DUIEvQ q;
};

DUIWindow::DUIWindow()
{
    m_impl = ::new (DNewNothrow) Impl();
}
DUIWindow::~DUIWindow()
{
    delete m_impl;
}

DBool DUIWindow::Create(DStringA title, DInt32 width, DInt32 height, DInt32 flags)
{
    (void)title;
    (void)width;
    (void)height;
    (void)flags;
    if (m_impl) m_impl->lastError = "DUIWindow: platform not implemented (headless build)";
    return false;
}

DVoid DUIWindow::Show() {}
DVoid DUIWindow::Hide() {}
DVoid DUIWindow::Close() {}
DBool DUIWindow::IsAlive() const
{
    return false;
}
DBool DUIWindow::IsVisible() const
{
    return false;
}
DBool DUIWindow::IsFrameless() const
{
    return false;
}
DStringA DUIWindow::GetError() const
{
    return m_impl ? m_impl->lastError : DStringA();
}
DVoid DUIWindow::Minimize() {}
DVoid DUIWindow::Maximize() {}
DVoid DUIWindow::Restore() {}
DBool DUIWindow::IsMaximized() const
{
    return false;
}
DBool DUIWindow::SetFullscreen(DBool)
{
    return false;
}
DBool DUIWindow::BeginSystemDrag(DragEdge)
{
    return false;
}
DBool DUIWindow::IsFullscreen() const
{
    return false;
}
DVoid DUIWindow::SetHitTestFn(HitTestFn, DVoid*) {}
DVoid DUIWindow::SetPaintCallback(PaintFn, DVoid*) {}
DVoid DUIWindow::InvokePaintCallback() {}
DVoid DUIWindow::SetMinSize(DInt32, DInt32) {}
DVoid DUIWindow::_ApplyBackColor() {}  // 只记录颜色, 这个 backend 不参与绘制
DVoid DUIWindow::GetSize(DInt32* outW, DInt32* outH) const
{
    if (outW) *outW = 0;
    if (outH) *outH = 0;
}

// 该平台暂无窗口定位 (Android 全屏 / headless stub) —— no-op + 原样返回.
DVoid DUIWindow::MoveTo(DInt32, DInt32) {}
DVoid DUIWindow::Resize(DInt32, DInt32) {}
DVoid DUIWindow::SetTopMost(DBool) {}
DVoid DUIWindow::ClientToScreen(DInt32 cx, DInt32 cy, DInt32* outSX, DInt32* outSY) const
{
    if (outSX) *outSX = cx;
    if (outSY) *outSY = cy;
}

// 该平台无多窗口弹出场景 —— 给出安全默认 (矩形取本窗尺寸, 全局输入恒静).
DVoid DUIWindow::GetScreenRect(DInt32* outX, DInt32* outY, DInt32* outW, DInt32* outH) const
{
    if (outX) *outX = 0;
    if (outY) *outY = 0;
    GetSize(outW, outH);
}
DVoid DUIWindow::GetGlobalCursorPos(DInt32* outX, DInt32* outY)
{
    if (outX) *outX = 0;
    if (outY) *outY = 0;
}
DBool DUIWindow::IsMouseButtonDownGlobal()
{
    return false;
}


DVoid DUIWindow::SetTitle(DStringA) {}
DBool DUIWindow::PollEvent(DUIEvent* outEvent)
{
    return m_impl && m_impl->q.Pop(outEvent);
}
DBool DUIWindow::WaitEvent(DUIEvent* outEvent)
{
    return m_impl && m_impl->q.Pop(outEvent);
}
// Stub / headless: 不睡 (没有真 event source 可等), 返队列状态.
DBool DUIWindow::WaitForInput(DInt32)
{
    return m_impl && !m_impl->q.IsEmpty();
}
DVoid DUIWindow::Blit(const DByte*, DInt32, DInt32, DInt32) {}
DVoid* DUIWindow::NativeHandle() const
{
    return NULL;
}

DVoid DUIWindow::SetTitlebarDragHeight(DInt32) {
}  // 只有 macOS 需要这条 (见 DUIWindow.h): 别处的无边框窗拖动走各自的老路
DVoid DUIWindow::SetIMECandidatePos(DInt32, DInt32) {}  // headless stub
DVoid DUIWindow::SetCursor(CursorShape) {}              // headless stub

DBool DUIWindow::NativeAttach(DVoid*, DInt32, DInt32)
{
    return false;
}
DVoid DUIWindow::PushEvent(const DUIEvent& e)
{
    if (m_impl) m_impl->q.Push(e);
}
DVoid DUIWindow::GetPlatformInternal(PlatformInternal* out) const
{
    if (!out) return;
    out->dpy = NULL;
    out->win = 0;
    out->aux = NULL;
}

#endif


// =====================================================================
// DUIWindow 背景色 — 存取部分全 backend 通用, 不进 platform #if。
// 真正"怎么画"是 _ApplyBackColor, 那个在各平台块里各有一份。
// =====================================================================
DVoid DUIWindow::SetBackColor(DUInt32 rgb)
{
    m_backRgb = rgb;
    m_hasBack = true;
    _ApplyBackColor();
}

DVoid DUIWindow::ClearBackColor()
{
    m_hasBack = false;
    _ApplyBackColor();
}

DBool DUIWindow::GetBackColor(DUInt32* outRgb) const
{
    if (outRgb) *outRgb = m_backRgb;
    return m_hasBack;
}


// =====================================================================
// DUIApp — 跨平台多窗口主循环 (impl 用 DUIWindow::PollEvent — 它平台自处理).
// 全 backend 通用, 不进 platform #if.
// =====================================================================

// =====================================================================
// DUITrayIcon — Win32 impl (Shell_NotifyIcon).
// 非 Win 平台 stub (Attach 仍可 set 状态, Show/ShowNotification 返 false).
// =====================================================================

#if defined(BUILD_FOR_WINDOWS)
// 走 W 版 (NOTIFYICONDATAW): 以前用 A 版直接塞 UTF-8, 系统按 ANSI 代码页 (GBK) 解 → 中文提示 / 通知全是乱码
// (乐悉词典的托盘提示 "乐悉词典 Lexi" 就是)。
struct DUITrayIcon::Impl
{
    HWND hwnd;   // tray callback 走它 (owner window)
    UINT msgId;  // tray callback message id (WM_APP+1)
    NOTIFYICONDATAW nid;
    HICON icon;        // SetIcon 建的图标 (归我们 DestroyIcon); NULL = 用默认
    HICON defIcon;     // 默认图标: exe 自带的第一个图标 (ExtractIconEx 建的, 归我们销毁), 没有就是系统的通用程序图标
    DBool defOwned;    // defIcon 要不要 DestroyIcon (系统共享图标不能销毁)
    DByte* monoAlpha;  // 单色图标 (SetIcon monochrome) 的 alpha, 换深浅色时按它重涂; NULL = 不是单色
    DInt32 monoW, monoH;
    DBool wanted;     // 应用要它显示 (Show 过、没 Hide) —— Explorer 重启后按这个重新加
    DInt32 addCount;  // NIM_ADD 调过几次 (测试钩子用)
    Impl()
        : hwnd(NULL),
          msgId(0),
          icon(NULL),
          defIcon(NULL),
          defOwned(false),
          monoAlpha(NULL),
          monoW(0),
          monoH(0),
          wanted(false),
          addCount(0)
    {
        DStdLib::memset(&nid, 0, sizeof(nid));
        nid.cbSize = sizeof(nid);
    }
};

static const UINT _DUI_TRAY_MSG = WM_APP + 1;
static DUITrayIcon* _g_trayInstance = NULL;    // 单 tray 简化; 多 tray 走 hash 路径
static DUITrayIcon::Impl* _g_trayImpl = NULL;  // 同一个 tray 的 Impl (测试钩子读)

// 注册 WndProc dispatch — 走 fn pointer 把 tray 消息路由回当前 tray instance.
static DVoid _TrayDispatchImpl(DUInt32 mouseMsg)
{
    if (_g_trayInstance) _g_trayInstance->_HandleTrayMessage(mouseMsg);
}

static DVoid _TrayRecreateImpl()
{
    if (_g_trayInstance) _g_trayInstance->_Recreate();
}

static DInt32 _g_trayThemeOverride = -1;  // 测试钩子: -1 读注册表, 0 深色任务栏, 1 浅色

// 任务栏是不是浅色 (Win10 1903+ 的 "SystemUsesLightTheme"; 读不到 = 深色, 老系统的任务栏就是深色)
static DBool _TrayTaskbarLight()
{
    if (_g_trayThemeOverride >= 0) return _g_trayThemeOverride == 1;
    DWORD v = 0, sz = sizeof(v);
    if (RegGetValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                     L"SystemUsesLightTheme", RRF_RT_REG_DWORD, NULL, &v, &sz) != ERROR_SUCCESS)
        return false;
    return v != 0;
}

// BGRA 像素 → HICON (32bpp DIB + 全 0 AND mask, 逐像素透明交给 alpha)
static HICON _TrayMakeIcon(const DByte* bgra, DInt32 w, DInt32 h)
{
    BITMAPV5HEADER bi;
    DStdLib::memset(&bi, 0, sizeof(bi));
    bi.bV5Size = sizeof(bi);
    bi.bV5Width = w;
    bi.bV5Height = -h;  // top-down, 同输入
    bi.bV5Planes = 1;
    bi.bV5BitCount = 32;
    bi.bV5Compression = BI_BITFIELDS;
    bi.bV5RedMask = 0x00FF0000;
    bi.bV5GreenMask = 0x0000FF00;
    bi.bV5BlueMask = 0x000000FF;
    bi.bV5AlphaMask = 0xFF000000;
    DVoid* bits = NULL;
    HDC hdc = GetDC(NULL);
    HBITMAP color = CreateDIBSection(hdc, (BITMAPINFO*)&bi, DIB_RGB_COLORS, &bits, NULL, 0);
    ReleaseDC(NULL, hdc);
    if (!color || !bits)
    {
        if (color) DeleteObject(color);
        return NULL;
    }
    DStdLib::memcpy(bits, bgra, (DSizeT)w * (DSizeT)h * 4);
    DInt32 stride = ((w + 15) / 16) * 2;  // 1bpp mask 每行按 WORD 对齐
    DByte* maskBits = (DByte*)DALLOC(stride * h);
    if (!maskBits)
    {
        DeleteObject(color);
        return NULL;
    }
    DStdLib::memset(maskBits, 0, (DSizeT)(stride * h));
    HBITMAP mask = CreateBitmap(w, h, 1, 1, maskBits);
    DFREE(maskBits);
    ICONINFO ii;
    ii.fIcon = TRUE;
    ii.xHotspot = 0;
    ii.yHotspot = 0;
    ii.hbmMask = mask;
    ii.hbmColor = color;
    HICON hi = CreateIconIndirect(&ii);
    if (mask) DeleteObject(mask);
    DeleteObject(color);
    return hi;
}

// 单色图标按当前任务栏明暗涂色: 深色任务栏涂白, 浅色涂黑, alpha 不动
static HICON _TrayMakeMonoIcon(const DByte* alpha, DInt32 w, DInt32 h)
{
    DByte* px = (DByte*)DALLOC(w * h * 4);
    if (!px) return NULL;
    DByte c = _TrayTaskbarLight() ? 0 : 255;
    for (DInt32 i = 0; i < w * h; i++)
    {
        px[i * 4 + 0] = c;
        px[i * 4 + 1] = c;
        px[i * 4 + 2] = c;
        px[i * 4 + 3] = alpha[i];
    }
    HICON hi = _TrayMakeIcon(px, w, h);
    DFREE(px);
    return hi;
}

// 换上新图标 (显示中就通知系统), 再销毁旧的
static DVoid _TraySwapIcon(DUITrayIcon::Impl* m, HICON hi, DBool visible)
{
    HICON old = m->icon;
    m->icon = hi;
    if (visible && m->hwnd)
    {
        m->nid.uFlags = NIF_ICON;
        m->nid.hIcon = hi;
        Shell_NotifyIconW(NIM_MODIFY, &m->nid);
    }
    if (old) DestroyIcon(old);  // 系统已换成新图标再销毁旧的
}

static DVoid _TrayThemeImpl()
{
    DUITrayIcon::Impl* m = _g_trayImpl;
    if (!m || !m->monoAlpha || !_g_trayInstance) return;
    HICON hi = _TrayMakeMonoIcon(m->monoAlpha, m->monoW, m->monoH);
    if (hi) _TraySwapIcon(m, hi, _g_trayInstance->IsVisible());
}

// UTF-8 → 定长 WCHAR 缓冲 (NOTIFYICONDATAW 的 szTip 128 / szInfoTitle 64 / szInfo 256)。超长截断, 不把代理对
// 劈开; 非法 UTF-8 → 空串 (绝不喂乱码)。
static DVoid _TrayUtf8ToW(const char* utf8, WCHAR* out, int cap)
{
    out[0] = 0;
    if (!utf8 || !utf8[0] || cap <= 1) return;
    int need = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, -1, NULL, 0);
    if (need <= 0) return;
    WCHAR* tmp = (WCHAR*)DALLOC(need * (DInt32)sizeof(WCHAR));
    if (!tmp) return;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, -1, tmp, need) > 0)
    {
        int n = need - 1;  // 不含结尾 0
        if (n > cap - 1) n = cap - 1;
        if (n > 0 && tmp[n - 1] >= 0xD800 && tmp[n - 1] <= 0xDBFF) n--;  // 截断点落在代理对中间 → 连高代理一起丢
        for (int i = 0; i < n; i++)
            out[i] = tmp[i];
        out[n] = 0;
    }
    DFREE(tmp);
}

// 当前该用的图标: SetIcon 设过的, 否则默认
static HICON _TrayCurrentIcon(DUITrayIcon::Impl* m)
{
    if (m->icon) return m->icon;
    if (!m->defIcon)
    {
        WCHAR exe[MAX_PATH];
        HICON smallIcon = NULL;  // 不能叫 small: Windows SDK 的 rpcndr.h 把它 #define 成 char
        if (GetModuleFileNameW(NULL, exe, MAX_PATH) > 0) ExtractIconExW(exe, 0, NULL, &smallIcon, 1);
        m->defOwned = smallIcon != NULL;
        m->defIcon = smallIcon ? smallIcon : LoadIconW(NULL, (LPCWSTR)IDI_APPLICATION);
    }
    return m->defIcon;
}

// 测试钩子 (不进公开头, DTest 里 extern 声明): 读出托盘的 Windows 侧状态。
// 读的是当前 Attach 着的那个托盘; 没有返 false。
DBool _DUITrayIconWinState(const DVoid** tipW, DVoid** hicon, DInt32* addCount, DVoid** current)
{
    if (current) *current = _g_trayInstance;
    DUITrayIcon::Impl* m = _g_trayImpl;
    if (!m) return false;
    if (tipW) *tipW = m->nid.szTip;
    if (hicon) *hicon = (DVoid*)_TrayCurrentIcon(m);
    if (addCount) *addCount = m->addCount;
    return true;
}
DUInt32 _DUITrayIconWinTaskbarCreatedMsg()
{
    return (DUInt32)_g_taskbarCreatedMsg;
}
DVoid _DUITrayIconWinSetTheme(DInt32 light)
{
    _g_trayThemeOverride = light;
}

// 按托盘的菜单项建弹出菜单 (UTF-16 文字; 命令号 = 序号 + 1)。调用方 DestroyMenu。
static HMENU _TrayBuildMenu(const DUITrayIcon* t)
{
    HMENU m = CreatePopupMenu();
    if (!m) return NULL;
    for (DInt32 i = 0; i < t->GetMenuItemCount(); i++)
    {
        DStringA label;
        DBool sep = false;
        t->_GetMenuItem(i, &label, &sep);
        if (sep)
        {
            AppendMenuW(m, MF_SEPARATOR, 0, NULL);
            continue;
        }
        WCHAR w[256];
        _TrayUtf8ToW(label.GetStr(), w, (int)D_LengthOf(w));
        AppendMenuW(m, MF_STRING, (UINT_PTR)(i + 1), w);
    }
    return m;
}
DVoid* _DUITrayIconWinBuildMenu()
{
    return _g_trayInstance ? (DVoid*)_TrayBuildMenu(_g_trayInstance) : NULL;
}
#elif !defined(BUILD_FOR_MAC) && !defined(BUILD_FOR_LINUX)
struct DUITrayIcon::Impl
{
    int dummy;
    Impl() : dummy(0) {}
};
#endif

// Mac 的构造 / 析构与平台部分在 OCBridge/DUITrayMac.mm (NSStatusItem), Linux 的在 UICore/DUITrayLinux.cpp
// (StatusNotifierItem over D-Bus); 菜单数据与点击分派在文件后面, 各平台共用。
#if !defined(BUILD_FOR_MAC) && !defined(BUILD_FOR_LINUX)
DUITrayIcon::DUITrayIcon()
    : m_owner(NULL),
      m_visible(false),
      m_onLeft(NULL),
      m_leftUd(NULL),
      m_onRight(NULL),
      m_rightUd(NULL),
      m_menuCount(0),
      m_impl(::new (DNewNothrow) Impl())
{
}

DUITrayIcon::~DUITrayIcon()
{
    if (m_visible) Hide();
#if defined(BUILD_FOR_WINDOWS)
    // 以前不清: 托盘对象析构后窗口再收到托盘消息 / TaskbarCreated, 会调到已经释放的对象上
    if (_g_trayInstance == this)
    {
        _g_trayInstance = NULL;
        _g_trayImpl = NULL;
        _g_trayDispatchFn = NULL;
        _g_trayRecreateFn = NULL;
        _g_trayThemeFn = NULL;
    }
    if (m_impl)
    {
        if (m_impl->icon) DestroyIcon(m_impl->icon);
        if (m_impl->defIcon && m_impl->defOwned) DestroyIcon(m_impl->defIcon);
        if (m_impl->monoAlpha) DFREE(m_impl->monoAlpha);
    }
#endif
    delete m_impl;
}
#endif  // !BUILD_FOR_MAC && !BUILD_FOR_LINUX

// High-DPI 感知 (幂等, 进程级). 三级 fallback (新 → 旧):
//   1. SetProcessDpiAwarenessContext(PER_MONITOR_AWARE_V2)  Win10 1703+
//   2. SetProcessDpiAwareness(PROCESS_PER_MONITOR_DPI_AWARE) Win8.1
//   3. SetProcessDPIAware()                                  Vista
// 探针走 GetProcAddress 避 link 依赖, 老 Win 仍能跑 (只是 96 DPI)。
// 必须在任何 DPI 查询 / 窗口创建前调 —— 未 aware 时 GetDeviceCaps/GetDpiForWindow
// 返虚拟化的 96。DUIWindow::Create 内部会调一次; 应用若要在 Create 前按真 DPI
// 尺寸建窗 (HiDPI 屏等比放大 layout), 先自行调一次即可。
DVoid DUIWindow::EnableHighDpiAwareness()
{
    // 顺手把字体的光栅倍率对齐到这块屏 —— "HiDPI aware" 的另一半就是字要按
    // 设备分辨率光栅, 否则 Retina 上一律糊。
    //   Win/X11: 布局单位已经是物理像素 (LayoutScale = DpiScale), 比值 1.0,
    //            等于没开, 老行为逐字节不变。
    //   Mac:     布局是点、画布是 2 倍 backing store, 比值 2.0 → atlas 按 2 倍
    //            精细度光栅, 度量仍报点值, 布局代码不受影响。
    // 放这儿而不是让每个 App 自己调: 忘了调的后果 (字糊) 很难在 code review
    // 里看出来, 而每个 HiDPI App 建窗前都会走这一句。
    (void)DUIScreen::LayoutScale();
#if defined(BUILD_FOR_WINDOWS)
    static DBool s_dpiInited = false;
    if (s_dpiInited) return;
    s_dpiInited = true;
    // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (HANDLE)-4
    typedef HANDLE DPI_AWARENESS_CONTEXT_;
    typedef BOOL(WINAPI * PFN_SetProcessDpiAwarenessContext)(DPI_AWARENESS_CONTEXT_);
    typedef long(WINAPI * PFN_SetProcessDpiAwareness)(int);  // PROCESS_DPI_AWARENESS
    typedef BOOL(WINAPI * PFN_SetProcessDPIAware)(void);

    HMODULE user32 = GetModuleHandleA("user32.dll");
    HMODULE shcore = ::LoadLibraryExW(L"shcore.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    DBool done = false;
    if (user32)
    {
        PFN_SetProcessDpiAwarenessContext fnCtx =
            (PFN_SetProcessDpiAwarenessContext)GetProcAddress(user32, "SetProcessDpiAwarenessContext");
        if (fnCtx)
        {
            fnCtx((DPI_AWARENESS_CONTEXT_)(intptr_t)-4);
            done = true;
        }
    }
    if (!done && shcore)
    {
        PFN_SetProcessDpiAwareness fnA = (PFN_SetProcessDpiAwareness)GetProcAddress(shcore, "SetProcessDpiAwareness");
        if (fnA)
        {
            fnA(2);
            done = true;
        }  // PROCESS_PER_MONITOR_DPI_AWARE = 2
    }
    if (!done && user32)
    {
        PFN_SetProcessDPIAware fnOld = (PFN_SetProcessDPIAware)GetProcAddress(user32, "SetProcessDPIAware");
        if (fnOld) fnOld();
    }
    if (shcore) FreeLibrary(shcore);
#endif
}


DVoid DUIWindow::SetRoundedCorners(DInt32 radiusPx)
{
#if defined(BUILD_FOR_WINDOWS)
    if (!m_impl) return;
    HWND hwnd = (HWND)m_impl->hwnd;
    if (!hwnd) return;
    // Win11: DWM 圆角偏好 (平滑 AA, 自动跟随 resize/maximize)。无害于老系统。
    // DWMWA_WINDOW_CORNER_PREFERENCE = 33; DWMWCP_DEFAULT=0 / DONOTROUND=1 / ROUND=2 / ROUNDSMALL=3
    // 已成功设过相同 DWM 偏好且无旧式 HRGN 时直接返回, 避免 resize 每帧重复 LoadLibrary + DWM IPC + SetWindowRgn(bRedraw=TRUE)。
    DInt32 wantPref = (radiusPx > 0) ? 2 : 1;
    if (m_impl->dwmCornerPref == wantPref && !m_impl->hasWinRgn) return;
    typedef long(WINAPI * PFN_DwmSetWindowAttribute)(HWND, DWORD, LPCVOID, DWORD);
    HMODULE dwm = ::LoadLibraryExW(L"dwmapi.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    DBool dwmOk = false;
    if (dwm)
    {
        PFN_DwmSetWindowAttribute fn = (PFN_DwmSetWindowAttribute)GetProcAddress(dwm, "DwmSetWindowAttribute");
        if (fn)
        {
            DWORD pref = (DWORD)wantPref;
            dwmOk = (fn(hwnd, 33, &pref, sizeof(pref)) >= 0);
        }
        FreeLibrary(dwm);
    }
    if (dwmOk) m_impl->dwmCornerPref = wantPref;
    // 老系统 (Win10) fallback: 硬 region 圆角。Win11 DWM 生效时跳过 (避免锯齿 region
    // 盖掉平滑 DWM 圆角)。region 不随 resize 更新 → 应用尺寸变化时重调。
    if (!dwmOk || radiusPx <= 0)
    {
        if (radiusPx <= 0)
        {
            if (m_impl->hasWinRgn)
            {
                SetWindowRgn(hwnd, NULL, TRUE);
                m_impl->hasWinRgn = false;
            }
            return;
        }
        RECT rc;
        GetClientRect(hwnd, &rc);
        DInt32 w = rc.right - rc.left, h = rc.bottom - rc.top;
        if (w > 0 && h > 0)
        {
            HRGN rgn = CreateRoundRectRgn(0, 0, w + 1, h + 1, radiusPx * 2, radiusPx * 2);
            if (rgn)
            {
                if (SetWindowRgn(hwnd, rgn, TRUE))  // 窗口接管 region 生命期; 失败则自行释放
                    m_impl->hasWinRgn = true;
                else
                    DeleteObject(rgn);
            }
        }
    }
    else if (m_impl->hasWinRgn)
    {
        SetWindowRgn(hwnd, NULL, TRUE);  // DWM 生效 → 清掉可能存在的 region
        m_impl->hasWinRgn = false;
    }
#else
    (void)radiusPx;
#endif
}


#if defined(BUILD_FOR_MAC)
extern DVoid _DUIMacSetWindowDarkMode(DVoid* nsWin, DBool dark);
#endif

DVoid DUIWindow::SetDarkMode(DBool dark)
{
#if defined(BUILD_FOR_WINDOWS)
    if (!m_impl) return;
    HWND hwnd = (HWND)m_impl->hwnd;
    if (!hwnd) return;
    DInt32 want = dark ? 1 : 0;
    if (m_impl->dwmDarkMode == want) return;
    typedef long(WINAPI * PFN_DwmSetWindowAttribute)(HWND, DWORD, LPCVOID, DWORD);
    HMODULE dwm = ::LoadLibraryExW(L"dwmapi.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    DBool dwmOk = false;
    if (dwm)
    {
        PFN_DwmSetWindowAttribute fn = (PFN_DwmSetWindowAttribute)GetProcAddress(dwm, "DwmSetWindowAttribute");
        if (fn)
        {
            BOOL useDark = dark ? TRUE : FALSE;
            // Win10 20H1 (build 19041+) / Win11: DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
            // Win10 1809..1909 fallback: attribute 19.
            if (fn(hwnd, 20, &useDark, sizeof(useDark)) >= 0)
                dwmOk = true;
            else if (fn(hwnd, 19, &useDark, sizeof(useDark)) >= 0)
                dwmOk = true;
        }
        FreeLibrary(dwm);
    }
    if (dwmOk) m_impl->dwmDarkMode = want;
#elif defined(BUILD_FOR_MAC)
    _DUIMacSetWindowDarkMode(NativeHandle(), dark);
#else
    (void)dark;
#endif
}


#if !defined(BUILD_FOR_MAC) && !defined(BUILD_FOR_LINUX)
DVoid DUITrayIcon::Attach(DUIWindow* owner)
{
    m_owner = owner;
#if defined(BUILD_FOR_WINDOWS)
    if (!m_impl) return;
    if (owner)
    {
        m_impl->hwnd = (HWND)owner->NativeHandle();
        m_impl->msgId = _DUI_TRAY_MSG;
    }
    _g_trayInstance = this;
    _g_trayImpl = m_impl;
    _g_trayDispatchFn = _TrayDispatchImpl;  // wire WndProc → us
    _g_trayRecreateFn = _TrayRecreateImpl;
    _g_trayThemeFn = _TrayThemeImpl;
    if (!_g_taskbarCreatedMsg) _g_taskbarCreatedMsg = RegisterWindowMessageW(L"TaskbarCreated");
    // 以管理员身份运行时, UIPI 会挡掉 Explorer (普通权限) 发来的这条广播, 不放行就收不到
    if (m_impl->hwnd && _g_taskbarCreatedMsg)
        ChangeWindowMessageFilterEx(m_impl->hwnd, _g_taskbarCreatedMsg, MSGFLT_ALLOW, NULL);
#endif
}

DVoid DUITrayIcon::SetTooltip(DStringA s)
{
    m_tooltip = s;
#if defined(BUILD_FOR_WINDOWS)
    if (!m_impl) return;
    _TrayUtf8ToW(s.GetStr(), m_impl->nid.szTip, (int)D_LengthOf(m_impl->nid.szTip));
    if (m_visible && m_impl->hwnd)
    {
        m_impl->nid.uFlags = NIF_TIP;
        Shell_NotifyIconW(NIM_MODIFY, &m_impl->nid);
    }
#endif
}

DBool DUITrayIcon::Show()
{
#if defined(BUILD_FOR_WINDOWS)
    if (!m_impl || !m_impl->hwnd) return false;
    // 记下"要显示": 这次加不上 (开机自启时 Explorer 还没起来) 也不要紧, Explorer 起来会广播 TaskbarCreated,
    // 到时 _Recreate 再加。
    m_impl->wanted = true;
    return _Recreate();
#else
    return false;
#endif
}

DVoid DUITrayIcon::Hide()
{
#if defined(BUILD_FOR_WINDOWS)
    if (m_impl)
    {
        if (m_visible && m_impl->hwnd)
        {
            Shell_NotifyIconW(NIM_DELETE, &m_impl->nid);
        }
        m_impl->wanted = false;
    }
#endif
    m_visible = false;
}

DBool DUITrayIcon::ShowNotification(DStringA title, DStringA body)
{
#if defined(BUILD_FOR_WINDOWS)
    if (!m_impl || !m_visible || !m_impl->hwnd) return false;
    NOTIFYICONDATAW nid = m_impl->nid;
    nid.uFlags = NIF_INFO;
    _TrayUtf8ToW(title.GetStr(), nid.szInfoTitle, (int)D_LengthOf(nid.szInfoTitle));
    _TrayUtf8ToW(body.GetStr(), nid.szInfo, (int)D_LengthOf(nid.szInfo));
    nid.dwInfoFlags = NIIF_INFO;
    return Shell_NotifyIconW(NIM_MODIFY, &nid) ? true : false;
#else
    (void)title;
    (void)body;
    return false;
#endif
}

// NIM_ADD 当前状态 (提示 / 图标 / 回调)。Show 与 Explorer 重启 (TaskbarCreated) 共用。
DBool DUITrayIcon::_Recreate()
{
#if defined(BUILD_FOR_WINDOWS)
    if (!m_impl || !m_impl->wanted || !m_impl->hwnd) return false;
    m_impl->nid.hWnd = m_impl->hwnd;
    m_impl->nid.uID = 1;
    m_impl->nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    m_impl->nid.uCallbackMessage = m_impl->msgId;
    m_impl->nid.hIcon = _TrayCurrentIcon(m_impl);
    m_impl->addCount++;
    // Explorer 重启后旧图标已不在, NIM_ADD 直接加; 万一还在 (重复广播) NIM_ADD 失败, 退成 NIM_MODIFY
    DBool ok = Shell_NotifyIconW(NIM_ADD, &m_impl->nid) || Shell_NotifyIconW(NIM_MODIFY, &m_impl->nid);
    m_visible = ok;
    return ok;
#else
    return false;
#endif
}

DBool DUITrayIcon::SetIcon(const DByte* bgra, DInt32 w, DInt32 h, DBool monochrome)
{
#if defined(BUILD_FOR_WINDOWS)
    if (!m_impl || !bgra || w <= 0 || h <= 0 || w > 256 || h > 256) return false;
    DByte* alpha = NULL;
    HICON hi = NULL;
    if (monochrome)
    {
        alpha = (DByte*)DALLOC(w * h);
        if (!alpha) return false;
        for (DInt32 k = 0; k < w * h; k++)
            alpha[k] = bgra[k * 4 + 3];
        hi = _TrayMakeMonoIcon(alpha, w, h);
    }
    else
    {
        hi = _TrayMakeIcon(bgra, w, h);
    }
    if (!hi)
    {
        if (alpha) DFREE(alpha);
        return false;
    }
    if (m_impl->monoAlpha) DFREE(m_impl->monoAlpha);
    m_impl->monoAlpha = alpha;  // 单色才留着, 换深浅色时重涂
    m_impl->monoW = w;
    m_impl->monoH = h;
    _TraySwapIcon(m_impl, hi, m_visible);
    return true;
#else
    (void)bgra;
    (void)w;
    (void)h;
    (void)monochrome;
    return false;
#endif
}

DVoid DUITrayIcon::_HandleTrayMessage(DUInt32 mouseMsg)
{
#if defined(BUILD_FOR_WINDOWS)
    if (m_impl && mouseMsg == WM_RBUTTONUP && m_menuCount > 0 && m_impl->hwnd)
    {
        // 右键菜单。先把自己的窗口放到前台, 否则点菜单外面菜单不会消失; 弹完补一条 WM_NULL (MSDN 的
        // TrackPopupMenu 备注, 不然第二次右键菜单会一闪就没)。TPM_RETURNCMD: 直接拿选中的命令号。
        HMENU m = _TrayBuildMenu(this);
        if (!m) return;
        POINT pt;
        GetCursorPos(&pt);
        SetForegroundWindow(m_impl->hwnd);
        UINT cmd =
            (UINT)TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY, pt.x, pt.y, 0, m_impl->hwnd, NULL);
        PostMessageW(m_impl->hwnd, WM_NULL, 0, 0);
        DestroyMenu(m);
        if (cmd > 0) _OnMenuItem((DInt32)cmd - 1);
        return;
    }
    if (mouseMsg == WM_LBUTTONUP)
        _OnClick(false);
    else if (mouseMsg == WM_RBUTTONUP)
        _OnClick(true);
#else
    (void)mouseMsg;
#endif
}

DVoid DUITrayIcon::_MenuChanged() {}  // Win 每次右键现建菜单, 不用同步
#endif                                // !BUILD_FOR_MAC && !BUILD_FOR_LINUX

// ---- 各平台共用: 菜单数据 + 点击分派 ----

DInt32 DUITrayIcon::AddMenuItem(DStringA label, ClickFn fn, DVoid* ud)
{
    if (m_menuCount >= kMaxMenu) return -1;
    MenuItem& it = m_menu[m_menuCount];
    it.label = label;
    it.fn = fn;
    it.ud = ud;
    it.separator = false;
    m_menuCount++;
    _MenuChanged();
    return m_menuCount - 1;
}

DVoid DUITrayIcon::AddMenuSeparator()
{
    if (m_menuCount >= kMaxMenu) return;
    MenuItem& it = m_menu[m_menuCount];
    it.label = DStringA();
    it.fn = NULL;
    it.ud = NULL;
    it.separator = true;
    m_menuCount++;
    _MenuChanged();
}

DVoid DUITrayIcon::ClearMenu()
{
    for (DInt32 i = 0; i < m_menuCount; i++)
        m_menu[i].label = DStringA();
    m_menuCount = 0;
    _MenuChanged();
}

DBool DUITrayIcon::_GetMenuItem(DInt32 index, DStringA* label, DBool* separator) const
{
    if (index < 0 || index >= m_menuCount) return false;
    if (label) *label = m_menu[index].label;
    if (separator) *separator = m_menu[index].separator;
    return true;
}

DVoid DUITrayIcon::_OnClick(DBool right)
{
    if (right)
    {
        if (m_onRight) m_onRight(m_rightUd);
    }
    else if (m_onLeft)
    {
        m_onLeft(m_leftUd);
    }
}

DBool DUITrayIcon::RenderGlyphIcon(DUInt32, DInt32, DByte*)
{
    return false;
}

DVoid DUITrayIcon::_OnMenuItem(DInt32 index)
{
    if (index < 0 || index >= m_menuCount || m_menu[index].separator) return;
    // 先拷出来: 回调里可能 ClearMenu / 重建菜单
    ClickFn fn = m_menu[index].fn;
    DVoid* ud = m_menu[index].ud;
    if (fn) fn(ud);
}


// =====================================================================
// DUIApp — 多窗口主循环 helper.
// =====================================================================

DUIApp::DUIApp() : m_count(0)
{
    for (DInt32 i = 0; i < 16; i++)
        m_wins[i] = NULL;
}

DUIApp::~DUIApp() {}

DVoid DUIApp::AddWindow(DUIWindow* w)
{
    if (!w || m_count >= 16) return;
    for (DInt32 i = 0; i < m_count; i++)
        if (m_wins[i] == w) return;  // already added
    m_wins[m_count++] = w;
}

DVoid DUIApp::RemoveWindow(DUIWindow* w)
{
    for (DInt32 i = 0; i < m_count; i++)
    {
        if (m_wins[i] == w)
        {
            for (DInt32 j = i; j + 1 < m_count; j++)
                m_wins[j] = m_wins[j + 1];
            m_wins[--m_count] = NULL;
            return;
        }
    }
}

DInt32 DUIApp::GetWindowCount() const
{
    return m_count;
}

DUIWindow* DUIApp::GetWindow(DInt32 idx) const
{
    return (idx >= 0 && idx < m_count) ? m_wins[idx] : NULL;
}

DBool DUIApp::HasAliveWindow() const
{
    for (DInt32 i = 0; i < m_count; i++)
        if (m_wins[i] && m_wins[i]->IsAlive()) return true;
    return false;
}

DVoid DUIApp::Tick()
{
    // 各 window 调它的 paint callback — caller 应在 callback 内自己 drain
    // events (PollEvent) + dispatch + paint. Win32 path: PollEvent 内
    // PeekMessage 给整 process drain, WndProc 路由各 hwnd queue; 所以每个
    // window 调一次自己的 cb 等同于全部窗口都处理了 events.
    for (DInt32 i = 0; i < m_count; i++)
    {
        DUIWindow* w = m_wins[i];
        if (!w || !w->IsAlive()) continue;
        w->InvokePaintCallback();
    }
}

DVoid DUIApp::Run()
{
    while (HasAliveWindow())
        Tick();
}

#if !(defined(BUILD_FOR_LINUX) && !defined(UICORE_HEADLESS))
// 测试钩子的非 X11 版本 (dreamui_test 各平台都链): 空操作。X11 版见上面 _X11OpenIM。
DVoid _DUIX11SetIMModifiers(const char*) {}
#endif
