//
//  DUIShell.h — 跨平台桌面外壳能力 (安全外链打开 / 文件管理器定位 / 防息屏 / 单实例锁与参数转发)
//
//  从全仓 31+ 个 App 重复手写的 OpenUrl / RevealInFolder / SingleInstance(CreateMutexW+WM_COPYDATA) /
//  SetThreadExecutionState 收敛而来，统一走 A+ 安全白名单与 DPath::IsUnsafeLocalPath 前置拦截。
//  本头不暴露任何平台头与 BUILD_FOR_* 宏。
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"

class DUIWindow;


enum DUITaskbarState
{
    DUI_TASKBAR_NONE = 0,
    DUI_TASKBAR_INDETERMINATE = 1,
    DUI_TASKBAR_NORMAL = 2,
    DUI_TASKBAR_ERROR = 3,
    DUI_TASKBAR_PAUSED = 4
};


class DAPI DUIShell
{
public:
    // 校验外链 URL 仅使用白名单 scheme (http:// / https:// / mailto:),
    // 拒绝空目标、超长 (>4096)、控制字符与换行，防止 file:/cmd:/ms-msdt: 等协议注入。
    static DBool IsAllowedExternalUrl(DCStr url);

    // 用系统默认浏览器或邮件客户端安全打开外链 (内部强制走 IsAllowedExternalUrl)。
    static DBool OpenUrl(DCStr url);

    // 在系统文件管理器 (Explorer / Finder / xdg-open) 中定位并选中本地文件或目录。
    // 内部强制走 DPath::IsUnsafeLocalPath 拦截 UNC/URI/保留设备名/非法路径。
    static DBool RevealInFolder(DCStr localPath);

    // 用系统默认关联程序打开本地文件或目录 (内部强制走 DPath::IsUnsafeLocalPath)。
    static DBool OpenLocalPath(DCStr localPath);

    // 阻止或恢复系统与显示器自动休眠 (播放器/录屏/直播/虚拟机用)。幂等调用安全。
    static DBool SetKeepAwake(DBool keepDisplayOn);

    // 设置窗口任务栏进度条状态与进度值 (Windows 走 ITaskbarList3; 其它平台安全降级为 false)。
    // completed / total 仅在 NORMAL / ERROR / PAUSED 状态下生效 (自动夹紧 completed <= total)。
    static DBool SetTaskbarProgress(DUIWindow* win, DUITaskbarState state, DUInt64 completed = 0, DUInt64 total = 0);
};


// 跨平台单实例锁与命令行参数转发 (Win: Local\ Named Mutex + WM_COPYDATA; 其它平台安全降级)
class DAPI DUISingleInstance
{
public:
    typedef DVoid (*ArgFn)(DCStr utf8Arg, DVoid* ud);

    DUISingleInstance();
    ~DUISingleInstance();

    // 清洗 appKey: 仅保留 ASCII 字母/数字/'_'/'-'/'.'，限长 64 (空或非法字符全剔除时返空串)。
    static DStringA SanitizeAppKey(DCStr appKey);

    // 尝试获取应用单实例锁。
    //   - appKey: 应用唯一标识 (如 "LPOffice")
    //   - argToForward: 若已有首实例运行且该串非空 (<=65536B 且无内嵌 NUL), 通过 IPC 转发给首实例
    // 返 true = 本进程为首实例; false = 已有首实例运行 (已尝试唤醒并转发参数, 调用方应优雅退出)。
    DBool Acquire(DCStr appKey, DCStr argToForward = NULL);

    // 首实例绑定主窗口以接收后续实例转发过来的 UTF-8 参数 (窗口销毁或 Release() 时自动解绑)。
    DBool AttachWindow(DUIWindow* win, ArgFn onArg, DVoid* ud);

    // 显式释放窗口挂钩与互斥锁 (析构函数自动调用, 幂等)。
    DVoid Release();

    DBool IsPrimary() const;

private:
    DVoid* m_impl;
    DUISingleInstance(const DUISingleInstance&);
    DUISingleInstance& operator=(const DUISingleInstance&);
};
