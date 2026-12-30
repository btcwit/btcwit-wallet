//
//  DNet.cpp
//
//  Phase 3 strict: 不 include <winsock2.h>. WSAStartup / WSAEnumProtocols /
//  WSAStringToAddress / WSAAddressToString 全删 — 前者由 DAPI 内部自动管,
//  后三个是 Win-only 死 API (无主代码 caller). 跨平台 IP↔string 走 DSockAddr.
//

#include "DNet.h"
#include "Base/DError.h"
#include "Base/DStdLib.h"

DBool DNet::Init()
{
    // 旧 Win: WSAStartup. 现 DAPI 内 socket/bcrypt/iphlpapi 用 socket 子系统
    // 时 ensure-once, 这里 noop.
    return true;
}

DBool DNet::UnInit()
{
    // 旧 Win: WSACleanup. 现进程退出时 OS 自动清理.
    return true;
}

DData* DNet::GetLastError()
{
    DUInt32 errCode = DError::GetLastNetError();
    DStringA strReasonA = DError::GetLastNetErrorStr();
    DData* pDataRet = DData::CreateDData(5);
    if (!pDataRet) return NULL;
    pDataRet->AddUInt32(0, errCode);
    pDataRet->AddStringA(1, strReasonA);
    return pDataRet;
}

DData* DNet::GetNetworkInfo()
{
    // 旧 Win: WSADATA 字段 (version / description / status). Phase 3 之后
    // WSAStartup 不显式 — 拿不到 WSADATA. 实际 caller 仅 DTestNet (没在 CI),
    // 退到空 DData (caller IsEmpty 自判).
    return DData::CreateDData(0);
}

DUInt64 DNet::H2N(DUInt64 hll)
{
    return DStdLib::Swap64(hll);
}

DUInt32 DNet::H2N(DUInt32 hl)
{
    return DStdLib::Swap32(hl);
}

DUInt16 DNet::H2N(DUInt16 hs)
{
    return DStdLib::Swap16(hs);
}

DUInt64 DNet::N2H(DUInt64 nll)
{
    return DStdLib::Swap64(nll);
}

DUInt32 DNet::N2H(DUInt32 nl)
{
    return DStdLib::Swap32(nl);
}

DUInt16 DNet::N2H(DUInt16 ns)
{
    return DStdLib::Swap16(ns);
}
