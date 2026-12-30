//
//  DUIScreen.h
//
//  屏幕 / monitor 信息查询. Phase 0 单 monitor 简化, 后续可扩多 monitor.
//

#pragma once

#include "DUITypes.h"
#include "Base/DBuffer.h"
#include "Base/DString.h"


class DAPI DUIScreen
{
public:
    // Primary monitor 像素尺寸.
    static DInt32 PrimaryWidth();
    static DInt32 PrimaryHeight();

    // DPI scale factor: 96.0 = 标准; 192.0 = 200% scaling. -1 表 不支持查询.
    // 是"用户在桌面设置里选的缩放", 不是屏幕的物理 DPI: Win 取系统 DPI 设置; X11 取 X 资源库的 Xft.dpi
    // (GNOME / KDE / XFCE 设缩放时写的就是它, GTK / Qt 也照它), 没设 = 96。
    static DFloat PrimaryDPI();

    // 把 DPI 折算成 logical → physical 倍率 (96 DPI = 1.0, 144 = 1.5, 192 = 2.0).
    // logicalPx * scale = physicalPx. 查 fail 时返 1.0 (退化无 scale).
    static DFloat PrimaryDpiScale();

    // 给具体 window handle 查 DPI 倍率 — Win10+ per-monitor 下不同屏不同
    // scale, 必须按 hwnd 查. 不传 hwnd / 取不到时退 PrimaryDpiScale.
    // hwnd 类型: Win=HWND, Mac=NSWindow*, Linux=Window. void* 跨平台.
    static DFloat DpiScaleForWindow(DVoid* hwnd);

    // **应用自己的布局该乘多少** —— 跟 PrimaryDpiScale 不是一回事, 别混用。
    //
    // 分歧的根源是各家窗口尺寸的单位:
    //   Win / X11 — DUIWindow::Create(w,h) 和鼠标事件都是**物理像素**, 所以
    //                200% 屏上 App 得自己把 1400x900 的稿子放成 2800x1800,
    //                LayoutScale = PrimaryDpiScale = 2.0。
    //   Mac      — 一切逻辑坐标都是**点**: Create 收点, 鼠标事件给点, 2 倍
    //                backing store 由 DUIRender 自己在 glViewport 那层兜掉
    //                (见 DUIGLContext::GetDrawableSize)。App 再乘一次就成了
    //                双重放大 —— 窗口要 2800x1800 点被系统钳到屏幕大小, 控件
    //                坐标翻倍而鼠标没翻, 点哪儿都不对。所以这里恒 1.0。
    //
    // 结论: **布局/控件 SetBounds 用 LayoutScale, 别用 PrimaryDpiScale**。
    // 字号也传 LayoutScale 后的值 —— Retina 上的清晰度由 DUIFont 的
    // 全局光栅倍率负责 (见 DUIFont::SetGlobalRasterScale), 跟布局解耦。
    static DFloat LayoutScale();

    // monitor 个数. 0 表 headless / 无法查询.
    static DInt32 Count();

    // 含屏幕点 (sx, sy) 的那块显示器的**工作区** (扣掉任务栏/Dock)。
    // 弹出窗防出界要钳到这个矩形, 而不是父窗口 —— 菜单本来就该能超出父窗,
    // 但不该跑到任务栏底下或另一块屏幕上去。
    // 取不到时回落成主屏全尺寸 (0,0,PrimaryWidth,PrimaryHeight)。
    static DVoid WorkAreaAt(DInt32 sx, DInt32 sy, DInt32* outX, DInt32* outY, DInt32* outW,
                            DInt32* outH);

    // 查询窗口所在显示器的真实刷新率 (Hz, 如 59.94 / 60.0 / 120.0 / 144.0 / 240.0; 查不到返 60.0)。
    // Windows 优先走 DWM 合成定时 (DwmGetCompositionTimingInfo), macOS 走 CGDisplayMode / ProMotion。
    static DDouble GetRefreshRateHz(DVoid* hwnd = NULL);

    // 查询最近一次操作系统硬件 VBlank 垂直同步时刻与刷新周期 (微秒), 供 Display-Resample 锁相器使用。
    static DBool QueryVBlankTiming(DVoid* hwnd, DInt64* outPeriodUs, DInt64* outLastVBlankUs);

    // 读取窗口所在显示器在操作系统中绑定的原生 ICC 色彩配置文件原始字节 (Windows GetICMProfileW / macOS NSScreen.colorSpace)。
    static DBool GetMonitorIccProfile(DVoid* hwnd, DBuffer* outIccBytes, DStringA* outProfileName = NULL);
};
