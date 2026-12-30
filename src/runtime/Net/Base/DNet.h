//
//  DNet.h
//
//  Created by BTCWit Contributors on 01/23/2018 for Dream.
//  Copyright 2018. All rights reserved.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Data/Serialize/DData.h"
#include "Data/Array/DArray.h"

// 注: WSAStartup / WSACleanup 在 DAPI.cpp 内自动管 (socket/iphlpapi/bcrypt
// 用 socket 子系统时 ensure-once). Init/UnInit 保留 为兼容旧 demo 入口
// (LAN app 习惯调一次), 现内部为 noop 返 true.
class DAPI DNet
{
public:
    static DBool Init();
    static DBool UnInit();
    static DData* GetLastError();    // Win WSAGetLastError / POSIX errno → DData{code, reason}
    static DData* GetNetworkInfo();  // POSIX 返空; Win 旧版返 WSADATA 字段, Phase 3 后返空

public:
    static DUInt64 H2N(DUInt64 hll);
    static DUInt32 H2N(DUInt32 hl);
    static DUInt16 H2N(DUInt16 hs);
    static DUInt64 N2H(DUInt64 nll);
    static DUInt32 N2H(DUInt32 nl);
    static DUInt16 N2H(DUInt16 ns);

private:
    D_DISALLOW_ALL_DEFAULT(DNet);
};
