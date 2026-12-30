//
//  DWebShellBase.h
//
//  H5 壳窗控公共基座 (台账 §3.6): CCBridge / LMBridge 各自手写一份 win.*
//  绑定 + 处理器 (近逐字重复), 收敛到这里。
//
//  App 的 Host 接口继承 DWebShellHost 拿到公共 6 动作; app 特有动作
//  (OpenUrl / PickFolder / mini 模式…) 留在自己的接口里, 处理器自己绑。
//  Bind() 一次绑齐 win.drag / win.min / win.max / win.close / win.resize /
//  win.ready / win.chrome; bindMax=false 供 max 带自家状态的壳 (如 LPAudio
//  的 g_maxed 跟踪) 自绑 win.max。
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"

class DWebView;


// shell 要提供的平台动作 (公共部分)。全部在 UI 线程上被调。
class DAPI DWebShellHost
{
public:
    virtual ~DWebShellHost() {}

    // 开始系统拖窗 / 拖边. edge 取 DUIWindow::DragEdge。
    virtual DVoid Drag(DInt32 edge) = 0;
    virtual DVoid Minimize() = 0;
    virtual DVoid ToggleMaximize() = 0;
    virtual DVoid Close() = 0;
    // 页面第一次报"我画好了" —— shell 在这儿把窗口亮出来。
    virtual DVoid PageReady() = 0;
    // 这台机器上窗控是不是系统给的 (Mac = true 三个灯; Win = false 页面自绘)。
    virtual DBool NativeChrome() = 0;
};


class DAPI DWebShellBase
{
public:
    // skip 掩码: 壳对某个 win.* 有自家实现时跳过 (自绑)。
    //   LPAudio: win.max 要跟自家 g_maxed 状态; win.ready 有 g_shown 守卫。
    enum Skip
    {
        SKIP_NONE = 0,
        SKIP_MAX = 1,
        SKIP_READY = 2,
    };

    // 绑公共窗控。host 生命周期 caller 保证 ≥ web。
    static DVoid Bind(DWebView* web, DWebShellHost* host, DUInt32 skipMask = SKIP_NONE);

    // 等待并回收仍在运行的在线更新检查工作线程 (退出前或进程清理时调用)。
    static DVoid Shutdown();

    // win.resize 的 args ("{\"edge\":\"tl\"}") → DUIWindow::DragEdge;
    // 非法 edge 返 -1。
    static DInt32 ParseResizeEdge(DCStr args);

    // 测试/外部用: 重定向 host (Bind 内部已调)。公共 处理器也在本 .cpp 用它。
    static DWebShellHost* s_shellHost;
};
