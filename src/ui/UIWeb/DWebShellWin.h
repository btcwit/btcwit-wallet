//
//  DWebShellWin.h — Windows H5 壳主循环的公共骨架 (2026-09 从 CCChat/LPAudio/Lexi/LPSysOpt 的 win/main.cpp 收敛).
//
//  四个壳的主循环逐字相同的三件事收到这里: 泵 Win32 消息 (WM_QUIT → 退出)、WebView 跟窗口尺寸、
//  页面就绪后导航一次 (file URL + ?v=时间戳 防缓存, 找不到页面时 LoadHTML 一句提示)。
//  每帧各壳自己的活 (泵账号 / 推进度 / 拖放) 留在各壳。
//
#pragma once
#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"

#if defined(BUILD_FOR_WINDOWS)

class DUIWindow;
class DWebView;

class DAPI DWebShellWin
{
public:
    // 壳想看的消息 (如 WM_HOTKEY): msg 是 const MSG* (不在头里带 windows.h). 之后照常 Translate/Dispatch.
    typedef DVoid (*MsgFn)(const DVoid* msg, DVoid* ud);
    // 泵完当前队列里的消息. 返 true = 收到 WM_QUIT (壳该置 quit).
    static DBool PumpMessages(MsgFn onMsg = NULL, DVoid* ud = NULL);
    // WebView 跟窗口尺寸走 (尺寸没变不动). lastW/lastH 由壳持有 (初值 0).
    // **不能省** —— 窗口变大而 WebView 没跟上, 露出的那一圈就是原生窗口的背景/非客户区.
    static DVoid FollowWindow(DUIWindow* win, DWebView* web, DInt32* lastW, DInt32* lastH);
    // 页面就绪 (ready) 后导航一次: page 非空 → file URL (+ ?v=时间戳), 空 → LoadHTML(missingHtml).
    // 返 true = 这次刚导航 (壳可据此起计时).
    static DBool NavigateOnce(DWebView* web, DBool ready, DBool* navigated, const DStringA& page, DCStr missingHtml);
    // "C:\a b\x.html" → "file:///C:/a%20b/x.html" (空格 / % / # / ? / 非 ASCII 字节 → %XX)
    static DStringA ToFileUrl(const DStringA& path);
    // 自验证截图 (与 mac 的 DWebShellMac::TakeShotAndQuit 对等): 整页抓成 PNG 写到 path, 完成 (或失败) 后把 *quitFlag 置 true,
    // 壳的主循环据此退出. 抓不起来 (引擎未就绪) 立刻置退出并报错.
    static DVoid TakeShotAndQuit(DWebView* web, DCStr path, DBool* quitFlag);

    // 与 DWebShellMac::Exists / FindPage 对齐: devDir (开发期源码树 web/, 可 NULL) → exe 旁 web/<name>.
    static DBool Exists(const DStringA& path);
    static DStringA FindPage(DCStr devDir, DCStr name = "index.html");

    // 加载 exe 内嵌资源图标 (#1) 并应用到窗口 ICON_BIG / ICON_SMALL; 退出前调 DestroyIcons 释放句柄。
    static DVoid ApplyDefaultIcon(DUIWindow* win, DVoid** outBigIcon, DVoid** outSmallIcon);
    static DVoid DestroyIcons(DVoid* bigIcon, DVoid* smallIcon);

    // 窗口几何位置持久化 (HKCU\<regSubkey>, 强制 REG_DWORD 类型校验与多屏可见性验证)。
    static DVoid SaveWindowPlacement(DUIWindow* win, DCStr regSubkey);
    static DBool LoadWindowPlacement(DCStr regSubkey, DInt32* outX, DInt32* outY, DInt32* outW, DInt32* outH,
                                     DBool* outMax);
};

#endif
