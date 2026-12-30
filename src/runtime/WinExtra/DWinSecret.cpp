//
//  DWinSecret.cpp
//
#include "DWinSecret.h"

#if defined(BUILD_FOR_WINDOWS)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <dpapi.h>
#pragma comment(lib, "crypt32.lib")

#include "Base/DStdLib.h"
#include "Base/DMemAlloc.h"

// CRYPTPROTECT_UI_FORBIDDEN: 绝不弹任何界面。这些调用可能发生在没有交互界面的
// 时候 (启动时载入令牌), 弹出来的东西没人看得见, 只会表现为"卡住了"。
static const DWORD kFlags = CRYPTPROTECT_UI_FORBIDDEN;

DBool DWinSecret::Protect(const DByte* data, DInt32 len, DCStr desc, DBuffer& out)
{
    if (!data || len <= 0) return false;
    DATA_BLOB in;  in.pbData = (BYTE*)data; in.cbData = (DWORD)len;
    DATA_BLOB blob; blob.pbData = NULL; blob.cbData = 0;

    WCHAR wdesc[128] = { 0 };
    const WCHAR* pDesc = NULL;
    if (desc)
    {
        if (desc[0] == '\0')
        {
            pDesc = wdesc;
        }
        else
        {
            if (::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, desc, -1, wdesc, 127) > 0)
            {
                wdesc[127] = 0;
            }
            else if (::GetLastError() == ERROR_INSUFFICIENT_BUFFER)
            {
                // desc 仅作可选说明文字，超长时清为空串继续加密（遵循 DTestWinSecret 契约）
                wdesc[0] = 0;
            }
            else
            {
                return false;
            }
            pDesc = wdesc;
        }
    }

    if (!::CryptProtectData(&in, pDesc, NULL, NULL, NULL, kFlags, &blob)) return false;
    out = DBuffer(blob.pbData, blob.cbData);
    DWORD expected = blob.cbData;
    ::LocalFree(blob.pbData);
    return out.GetSize() == expected;
}

DBool DWinSecret::Unprotect(const DByte* data, DInt32 len, DBuffer& out)
{
    if (!data || len <= 0) return false;
    DATA_BLOB in;  in.pbData = (BYTE*)data; in.cbData = (DWORD)len;
    DATA_BLOB blob; blob.pbData = NULL; blob.cbData = 0;
    if (!::CryptUnprotectData(&in, NULL, NULL, NULL, NULL, kFlags, &blob))
        return false;
    out = DBuffer(blob.pbData, blob.cbData);
    DWORD expected = blob.cbData;
    // 明文擦掉再还给系统 —— 这块内存马上会被别的分配复用
    if (blob.pbData)
    {
        DSecureZero(blob.pbData, blob.cbData);
        ::LocalFree(blob.pbData);
    }
    return out.GetSize() == expected;
}

#endif  // BUILD_FOR_WINDOWS
