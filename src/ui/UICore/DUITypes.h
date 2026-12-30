//
//  DUITypes.h
//
//  Cross-platform UI 基础类型 / enum. Phase 0 平台适配层.
//
//  目标: 给上层 (DUIWindow / DUIEvent / DUIScreen) 提供平台无关的类型,
//  各平台具体 backend 把原生事件翻译到这套. UI framework 上层不必懂 Win
//  WM_xxx / X11 XEvent / Cocoa NSEvent 的差异.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"


// 事件类型. 跟现有 DreamUI 的 DUIEVENT_xxx 区分: 这层是 platform → framework
// 的 raw 事件; DreamUI 层是 framework → control 的 dispatched 事件.

// "肯定不在任何控件里"的坐标。指针离开窗口时框架会用它合成一条 MOUSE_MOVE
// 发给全树 —— 控件普遍是靠"这次 move 的坐标还在不在我 bounds 里"来维护 hover 的,
// 给一个必然落空的坐标, 每个控件就都会走自己原本的清除分支, 不必为了"鼠标离开"
// 再各自去认一种新事件 (那样每写一个控件就多一次漏掉的机会)。
// 取 -1e6 而不是 INT_MIN: 控件里 e.x - ax 之类的减法不会溢出。
#define D_UI_FAR_AWAY (-1000000)

enum DUIEventType
{
    DUI_EVT_NONE = 0,

    // Window lifecycle.
    DUI_EVT_CLOSE = 1,    // 用户点 close button / Alt+F4
    DUI_EVT_RESIZE = 2,   // 窗口大小变 (width/height 字段)
    DUI_EVT_REPAINT = 3,  // 区域 invalidate / WM_PAINT / Expose
    DUI_EVT_FOCUS_IN = 4,
    DUI_EVT_FOCUS_OUT = 5,
    DUI_EVT_SHOWN = 6,
    DUI_EVT_HIDDEN = 7,
    DUI_EVT_DPI_CHANGED = 8,  // 跨屏拖动到不同 DPI 屏 / 系统改 scale.
                              // charCode 字段携新 raw DPI (除 96 = scale).
    DUI_EVT_THEME_CHANGED = 9,  // OS 主题 light/dark 切换. App 应该
                                // DUITheme::ApplySystem() + Invalidate() 全树重绘.
    // 下面三条原来是 11/12/13 —— 跟 MOUSE_UP / MOUSE_MOVE / MOUSE_WHEEL **数值
    // 撞了**。同一个 enum 里两个名字同值, 收到事件就分不清是哪种: 拖文件的
    // FILE_DROP 判断会在每次抬起鼠标时也成立 (desktop app 靠 path 非空才没出事),
    // 而 IME 拼写中的 PREEDIT 会被当成一次鼠标移动 —— 中文输入时 hover 态会
    // 被打乱。挪到 40+ (30-32 是 touch 占的)。
    DUI_EVT_FILE_DROP = 40,     // 用户从 Explorer / Finder 拖文件进窗口.
                                // path 字段携文件绝对路径 (UTF-8), x/y 是
                                // drop 点 client coords. 多文件 push 多次.
    DUI_EVT_IME_PREEDIT = 41,   // IME 候选拼写中 (中日韩输入法). path 字
                                // 段携当前 preedit text (UTF-8), 焦点控件
                                // 应显示在 caret 后 (灰色 / 下划线 underline).
                                // 上层用 DUIWindow::SetIMECandidatePos 让
                                // 候选框跟 caret 走.
    DUI_EVT_IME_COMMIT = 42,    // IME 完成确认, path 携最终字串 (UTF-8).
                                // 等价于一次性收到一组 CHAR (但 path 是
                                // 整段 UTF-8, 不用 caller 自拼). Win 实际
                                // 仍会发 WM_CHAR, 这条算重复信号给那些
                                // 想统一处理 IME 的应用; 普通 app 处理
                                // WM_CHAR 即可.
    DUI_EVT_OPEN_FILE = 43,     // 系统要 App 打开一个文件 —— mac 上访达双击 / "打开方式" / `open -a`
                                // (即"打开文档"那个 Apple Event)。path 携绝对路径 (UTF-8), 多个文件
                                // push 多次, x/y 无意义; 进当前 key 窗口 (没有就第一个 DreamUI 窗口)
                                // 的队列。Win / Linux 从资源管理器打开文件是起新进程、路径在命令行
                                // 参数里, 不发这条。

    // Mouse.
    DUI_EVT_MOUSE_DOWN = 10,
    DUI_EVT_MOUSE_UP = 11,
    DUI_EVT_MOUSE_MOVE = 12,
    DUI_EVT_MOUSE_WHEEL = 13,
    DUI_EVT_MOUSE_ENTER = 14,
    // 指针离开了窗口 client 区 (滑出窗外 / 进了自绘标题栏那种非客户区)。
    // x/y = D_UI_FAR_AWAY —— 见下面那条注释, 这是**故意**的。
    DUI_EVT_MOUSE_LEAVE = 15,
    DUI_EVT_MOUSE_DBLCLICK = 16,  // 左键双击 (需窗口类 CS_DBLCLKS). x/y = client 坐标

    // Keyboard.
    DUI_EVT_KEY_DOWN = 20,
    DUI_EVT_KEY_UP = 21,
    DUI_EVT_CHAR = 22,  // 已 IME-翻译的 Unicode codepoint (DUIEvent::charCode)

    // Touch / gesture (Phase 4 启用; Phase 0 占位).
    DUI_EVT_TOUCH_DOWN = 30,
    DUI_EVT_TOUCH_MOVE = 31,
    DUI_EVT_TOUCH_UP = 32,
};


// 鼠标按键 bitmask. DUIEvent::button 字段在 mouse 事件里携带.
enum DUIMouseButton
{
    DUI_BTN_NONE = 0,
    DUI_BTN_LEFT = 1 << 0,
    DUI_BTN_MIDDLE = 1 << 1,
    DUI_BTN_RIGHT = 1 << 2,
    DUI_BTN_X1 = 1 << 3,  // 侧键
    DUI_BTN_X2 = 1 << 4,
};


// 修饰键 bitmask. DUIEvent::modifiers 字段在 key/mouse 事件里携带.
enum DUIModifier
{
    DUI_MOD_NONE = 0,
    DUI_MOD_SHIFT = 1 << 0,
    DUI_MOD_CTRL = 1 << 1,
    DUI_MOD_ALT = 1 << 2,
    DUI_MOD_SUPER = 1 << 3,  // Win key / Cmd / Meta
    DUI_MOD_CAPS_LOCK = 1 << 4,
};


// Virtual key codes — 跨平台统一. 各 backend 把原生 keycode (Win VK_*, X11
// KeySym, Mac NSKeyCode) 翻译过来. 数值参考 Win VK_* 但保持平台无关.
enum DUIKeyCode
{
    DUI_KEY_UNKNOWN = 0,

    // ASCII printable (大写). 跟 Win VK_* 一致 0x30..0x39, 0x41..0x5A.
    DUI_KEY_0 = 0x30,
    DUI_KEY_1 = 0x31,
    DUI_KEY_2 = 0x32,
    DUI_KEY_3 = 0x33,
    DUI_KEY_4 = 0x34,
    DUI_KEY_5 = 0x35,
    DUI_KEY_6 = 0x36,
    DUI_KEY_7 = 0x37,
    DUI_KEY_8 = 0x38,
    DUI_KEY_9 = 0x39,
    DUI_KEY_A = 0x41,
    DUI_KEY_B = 0x42,
    DUI_KEY_C = 0x43,
    DUI_KEY_D = 0x44,
    DUI_KEY_E = 0x45,
    DUI_KEY_F = 0x46,
    DUI_KEY_G = 0x47,
    DUI_KEY_H = 0x48,
    DUI_KEY_I = 0x49,
    DUI_KEY_J = 0x4A,
    DUI_KEY_K = 0x4B,
    DUI_KEY_L = 0x4C,
    DUI_KEY_M = 0x4D,
    DUI_KEY_N = 0x4E,
    DUI_KEY_O = 0x4F,
    DUI_KEY_P = 0x50,
    DUI_KEY_Q = 0x51,
    DUI_KEY_R = 0x52,
    DUI_KEY_S = 0x53,
    DUI_KEY_T = 0x54,
    DUI_KEY_U = 0x55,
    DUI_KEY_V = 0x56,
    DUI_KEY_W = 0x57,
    DUI_KEY_X = 0x58,
    DUI_KEY_Y = 0x59,
    DUI_KEY_Z = 0x5A,

    // 控制键.
    DUI_KEY_ESCAPE = 0x1B,
    DUI_KEY_TAB = 0x09,
    DUI_KEY_BACKSPACE = 0x08,
    DUI_KEY_ENTER = 0x0D,
    DUI_KEY_SPACE = 0x20,

    // 导航.
    DUI_KEY_LEFT = 0x25,
    DUI_KEY_UP = 0x26,
    DUI_KEY_RIGHT = 0x27,
    DUI_KEY_DOWN = 0x28,
    DUI_KEY_HOME = 0x24,
    DUI_KEY_END = 0x23,
    DUI_KEY_PAGE_UP = 0x21,
    DUI_KEY_PAGE_DOWN = 0x22,
    DUI_KEY_INSERT = 0x2D,
    DUI_KEY_DELETE = 0x2E,

    // 修饰键 (key down/up — 跟 modifier mask 互补; 用 DOWN 检测某瞬间按下).
    DUI_KEY_SHIFT = 0x10,
    DUI_KEY_CTRL = 0x11,
    DUI_KEY_ALT = 0x12,

    // F-keys.
    DUI_KEY_F1 = 0x70,
    DUI_KEY_F2 = 0x71,   // 常用: 重命名
    DUI_KEY_F5 = 0x74,   // 常用: 刷新 / 幻灯片放映
    DUI_KEY_F11 = 0x7A,  // 常用: 全屏切换
    DUI_KEY_F12 = 0x7B,
};
