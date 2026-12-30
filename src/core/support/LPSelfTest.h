//
//  LPSelfTest.h — App 自检 (--selftest) 的临时数据目录 (internal issue tracker, 2026-09-20)
//
//  自检要验"写进数据目录再读回来", 以前直接读写用户真实的数据目录: Lexi 的自检会删掉真实的词库包, LPS3Browser
//  会改写真实的连接配置, CCChat 第一次跑会往真实目录写默认数据; mac CI 的 runner 用登录用户的身份跑, 改的是那台
//  Mac 上用户的目录。现在 --selftest 一开始 BeginSandbox: 在临时目录下建 <app>_selftest_<pid>, 用
//  DPath::SetAppDataDirOverride 把整个进程的数据目录改指过去 —— 所有 App 的数据路径 (连同 SDK 的账号模块) 都从
//  DPath::GetAppDataDir / GetLocalAppDataDir 派生, 一处生效; 跑完 EndSandbox: 恢复系统目录并删掉整个沙箱。
//  删的时候不跟重解析点: junction / symlink 只删链接本身, 不进去删它指向的东西。
//
//  不加锁 (同 SetAppDataDirOverride): 在起任何线程之前 Begin, 所有线程停了之后 End。
//
#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"

class DAPI LPSelfTest
{
public:
    // 建沙箱并把数据目录改指过去, 返回沙箱路径; 失败返回空串 (数据目录不变 —— 调用方应当中止自检, 别碰真实目录)。
    // 已经在沙箱里时再调, 直接返回当前沙箱。
    static DStringA BeginSandbox(DCStr app);

    // 恢复系统数据目录并删掉沙箱; 返回沙箱是否删干净 (没 Begin 过: 什么都不做, 返回 true)。
    static DBool EndSandbox();

    // 当前沙箱路径 (不在沙箱里时为空串)。
    static DStringA Current();
};
