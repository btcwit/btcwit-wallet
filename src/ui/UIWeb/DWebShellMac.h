//
//  DWebShellMac.h — mac H5 壳的公共骨架助手 (2026-09 从 CCChat/LPAudio/Lexi/LPSysOpt 的 mac/main.mm 收敛).
//
//  四个壳各写一份 _Exists/_ResDir/_ToFileUrl/_TakeShotAndQuit, 逐字相同的收到这里 (2026-09 第六批 e);
//  _FindPage/_StyleWindow/_BuildMenu/_StartHeartbeat 四份内容各异的部分参数化后也收进来 (第六批 f):
//  开发期目录 / 最小尺寸与底色 / 应用名 / 心跳里泵什么, 都由壳传参.
//
#pragma once
#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"

class DWebView;

class DAPI DWebShellMac
{
public:
    static DBool Exists(const DStringA& path);          // 文件存在 (能只读打开)
    static DStringA ResDir(DCStr sub);                  // <bundle>/Contents/Resources/<sub>; 非 bundle 时退 exe 目录
    static DStringA ToFileUrl(const DStringA& path);    // "file://" + 路径 (空格转 %20)
    // 自验证截图: 把 web 视图整页 PNG 写到 path 后退出应用 (WKWebView takeSnapshot, 异步完成后 terminate).
    static DVoid TakeShotAndQuit(DWebView* web, DCStr path);

    // 找页面: devDir (开发期源码树 web/, Debug 由 CMake 注入的宏; 没有传 NULL) → <bundle>/Resources/web/ → exe 旁 web/.
    // 开发期直接读源码树, 改页面不用重编. 找不到返空串.
    static DStringA FindPage(DCStr devDir, DCStr name);
    // 窗口修饰: 最小内容尺寸 + 底色 (sRGB 0..1) + 居中; frameless = 标题栏透明 / 标题隐藏 / 内容铺满 (三个灯留给系统).
    static DVoid StyleWindow(DVoid* nsWindow, DInt32 minW, DInt32 minH, DFloat r, DFloat g, DFloat b, DBool frameless);
    // 标准菜单栏: 应用菜单 (关于 / 隐藏 / 退出) + 编辑 (撤销 / 重做 / 剪切 / 拷贝 / 粘贴 / 全选) + 窗口 (最小化 / 缩放).
    // 编辑菜单不是摆设: 没有它, 页面里的输入框连 ⌘V 都用不了 (Cocoa 的键等价物靠菜单栏分发). 文案过 D_TR.
    static DVoid BuildStandardMenu(DCStr appName);
    // 主线程心跳 (dispatch timer): 每 intervalSec 调一次 fn(ud). 返 dispatch_source_t (壳留着给 StopHeartbeat; 不停也行).
    typedef DVoid (*TickFn)(DVoid* ud);
    static DVoid* StartHeartbeat(DDouble intervalSec, DDouble leewaySec, TickFn fn, DVoid* ud);
    static DVoid StopHeartbeat(DVoid* source);
};
