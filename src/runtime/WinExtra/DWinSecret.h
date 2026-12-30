//
//  DWinSecret.h
//
//  Created by BTCWit Contributors for Dream.
//
//  Windows 数据保护 (DPAPI)。密钥由系统按**当前用户**派生并保管 ——
//  程序里没有任何密钥, 也就没有"密钥放哪儿"这个问题。
//
//  边界要说清楚: 它防的是"文件被拷走" (换台机器、换个账户都解不开),
//  防不了"同一个用户下运行的另一个程序" —— 那个程序调 CryptUnprotectData
//  一样能解开。要防那个得靠系统的进程隔离, 不是加密能解决的。
//
#pragma once

#include "DTypes.h"
#include "Base/DBuffer.h"

class DAPI DWinSecret
{
public:
    // 加密。desc 是给系统看的说明文字 (会出现在某些审计场景), 可为 NULL。
    static DBool Protect(const DByte* data, DInt32 len, DCStr desc, DBuffer& out);
    static DBool Unprotect(const DByte* data, DInt32 len, DBuffer& out);
};
