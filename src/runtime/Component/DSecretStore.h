//
//  DSecretStore.h
//
//  Created by BTCWit Contributors for Dream.
//
//  "把一小段秘密存到磁盘上"。典型是刷新令牌、API key 这类**必须活过重启**、
//  又不能明文躺着的东西。
//
//  加密绑当前用户, 由系统保管密钥 (Win: DPAPI; Mac: 钥匙串; Linux: Secret Service —— gnome-keyring /
//  KWallet / KeePassXC, 要会话总线上有这个服务, 没有就 IsAvailable() = false)。**没有后端的平台一律返回 false,
//  不退化成明文** —— 调用方该把"存不下"当成"没登上", 而不是降级。悄悄写明文
//  是最糟的那种妥协: 调用方以为它是安全的。
//  Linux 会话优先 DH / AES 加密传输; 仅服务明确不支持 DH 时兼容 plain, 此时总线传输是明文。
//
#pragma once

#include "DTypes.h"
#include "Base/DString.h"

class DAPI DSecretStore
{
public:
    // 这台机器上能不能用。false 时 Save/Load 一定失败
    static DBool IsAvailable();

    // 覆盖写。文件所在目录要已经存在
    static DBool Save(DCStr path, DCStr secret);

    // 读回来。文件不存在、解不开 (换了机器/换了用户) 都返回 false
    static DBool Load(DCStr path, DStringA& out);

    // 删掉。文件本来就不在也算成功
    static DBool Erase(DCStr path);
};
