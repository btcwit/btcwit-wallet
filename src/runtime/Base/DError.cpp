//
//  DError.cpp
//
//  Created by BTCWit Contributors on 06/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//

#include "DError.h"
#include "Base/DAPI_Native.h"
#include "Base/DLog.h"
#include "Base/DStdLib.h"

// Win 网络错误信息走 DWinAPI_WSAGetLastError; ws2_32.lib 链接 pragma
// 已收敛到 DAPI.cpp, 这里不再 #include <WS2tcpip.h>.

// errno 是 Unix 的线程错误原语 (Windows 真错误码走 GetLastError, 不读 errno).
// 删掉 GetLastCError* 后, 只有 GetLastAPIError/GetLastNetError 的 Unix 分支用它,
// 故整个函数对 Windows 不可见 —— Windows 路径完全不碰 _errno, 对 freestanding
// 友好 (不依赖 CRT 的 errno TLS).
#if defined(BUILD_FOR_WINDOWS)
#ifndef LOAD_LIBRARY_AS_IMAGE_RESOURCE
#define LOAD_LIBRARY_AS_IMAGE_RESOURCE 0x00000020
#endif
#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800
#endif
#else
static inline DInt32 d_get_errno()
{
    return *DUNIX_API_errno_ptr();
}
#endif

static const char* modname = "DError";
#define DERROR_FMTSTR "%s: %u %s"

////////////////////////////////////////////////////////////////////////////
// DError

DError::DError()
{
    m_errCode = DError::GetLastAPIError();
}

DVoid DError::Print()
{
    DUInt32 savedErr = DError::GetLastAPIError();
    DStringA errStr = GetErrorStr(m_errCode);
    DLogInfo(modname, "%u: %s", (unsigned)m_errCode, errStr.GetStr());
    DError::SetLastAPIError(savedErr);
}


DUInt32 DError::GetLastAPIError()
{
#if defined(BUILD_FOR_WINDOWS)
    return DWinAPI_GetLastError();
#else
    return (DUInt32)d_get_errno();
#endif
}

DVoid DError::SetLastAPIError(DUInt32 errCode)
{
#if defined(BUILD_FOR_WINDOWS)
    DWinAPI_SetLastError(errCode);
#else
    *DUNIX_API_errno_ptr() = (DInt32)errCode;
#endif
}

DStringA DError::GetLastAPIErrorStr()
{
    return GetErrorStr(GetLastAPIError());
}

DStringA DError::GetErrorStr(DUInt32 errorCode)
{
#if defined(BUILD_FOR_WINDOWS)
    DWORD savedErr = DWinAPI_GetLastError();
    DWORD systemLocale = MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US);
    HLOCAL hlocal = NULL;
    BOOL fOk = DWinAPI_FormatMessageW(
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS | FORMAT_MESSAGE_ALLOCATE_BUFFER, NULL,
        (DWORD)errorCode, systemLocale, (PWSTR)&hlocal, 0, NULL);

    DString strRet;
    if (fOk && hlocal)
    {
        strRet = (DCWStr)DWinAPI_LocalLock(hlocal);
        DWinAPI_LocalFree(hlocal);
    }

    DStringA ret = strRet.ToUTF8();
    ret.TrimRight("\r\n");
    if (ret.IsEmpty())
    {
        DChar buf[64] = { 0 };
        DStdLib::snprintf(buf, sizeof(buf), "Unknown error: %u", (unsigned)errorCode);
        ret = DStringA(buf);
    }
    DWinAPI_SetLastError(savedErr);
    return ret;
#else
    DInt32 savedErr = d_get_errno();
    DStringA ret(DStdLib::strerror((DInt32)errorCode));
    ret.TrimRight("\r\n");
    if (ret.IsEmpty())
    {
        DChar buf[64] = { 0 };
        DStdLib::snprintf(buf, sizeof(buf), "Unknown error: %u", (unsigned)errorCode);
        ret = DStringA(buf);
    }
    *DUNIX_API_errno_ptr() = savedErr;
    return ret;
#endif
}

DVoid DError::ReportAPIError(DCStr msg)
{
    DUInt32 errCode = DError::GetLastAPIError();
    DStringA errStr = DError::GetErrorStr(errCode);
    DLogError(modname, DERROR_FMTSTR, msg ? msg : "(null)", (unsigned)errCode, errStr.GetStr());
    DError::SetLastAPIError(errCode);
}


DUInt32 DError::GetLastNetError()
{
#if defined(BUILD_FOR_WINDOWS)
    return DWinAPI_WSAGetLastError();
#else
    return (DUInt32)d_get_errno();
#endif
}

DStringA DError::GetLastNetErrorStr()
{
#if defined(BUILD_FOR_WINDOWS)
    DWORD savedErr = DWinAPI_GetLastError();
    DUInt32 errCode = GetLastNetError();
    DWORD systemLocale = MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US);
    HLOCAL hlocal = NULL;
    BOOL fOk = DWinAPI_FormatMessageW(
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS | FORMAT_MESSAGE_ALLOCATE_BUFFER, NULL,
        (DWORD)errCode, systemLocale, (PWSTR)&hlocal, 0, NULL);

    if (!fOk)
    {
        HMODULE hDll = DWinAPI_LoadLibraryExW(
            L"netmsg.dll", NULL,
            LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
        if (hDll == NULL && DWinAPI_GetLastError() == ERROR_INVALID_PARAMETER)
        {
            hDll =
                DWinAPI_LoadLibraryExW(L"netmsg.dll", NULL, LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE);
        }
        if (hDll)
        {
            fOk = DWinAPI_FormatMessageW(
                FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS | FORMAT_MESSAGE_ALLOCATE_BUFFER, hDll,
                errCode, systemLocale, (PWSTR)&hlocal, 0, NULL);
            DWinAPI_FreeLibrary(hDll);
        }
    }

    DString strRet;
    if (fOk && hlocal)
    {
        strRet = (DCWStr)DWinAPI_LocalLock(hlocal);
        DWinAPI_LocalFree(hlocal);
    }

    DStringA ret = strRet.ToUTF8();
    ret.TrimRight("\r\n");
    if (ret.IsEmpty())
    {
        DChar buf[64] = { 0 };
        DStdLib::snprintf(buf, sizeof(buf), "Unknown error: %u", (unsigned)errCode);
        ret = DStringA(buf);
    }
    DWinAPI_SetLastError(savedErr);
    return ret;
#else
    return GetErrorStr(GetLastNetError());
#endif
}

DVoid DError::ReportNetError(DCStr msg)
{
    DUInt32 savedApiErr = DError::GetLastAPIError();
    DUInt32 errCode = DError::GetLastNetError();
    DStringA errStr = DError::GetLastNetErrorStr();
    DLogError(modname, DERROR_FMTSTR, msg ? msg : "(null)", (unsigned)errCode, errStr.GetStr());
    DError::SetLastAPIError(savedApiErr);
}

// 台账 §5.9: 真正的 thread_local。原来经 DThread 的线程表按 GetCurThreadID 查本线程那条记录 —— 没登记过的线程
// 设了就丢、读恒 0; Linux 上 DThread::Create 登记用 pthread_t 截断, 子线程里 GetCurThreadID 却是 gettid, DThread
// 建的子线程也查不到自己 (台账 §2.29, WSL 实测 3/3)。thread_local 与谁建的线程无关, 也不加锁扫表。
static thread_local DUInt32 t_dErrorCode = 0;

DVoid DError::SetErrorCode(DUInt32 error)
{
    t_dErrorCode = error;
}

DUInt32 DError::GetErrorCode()
{
    return t_dErrorCode;
}