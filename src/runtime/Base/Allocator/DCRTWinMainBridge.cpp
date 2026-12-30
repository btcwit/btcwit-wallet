//
//  DCRTWinMainBridge.cpp
//
//  GUI 形态桥 — Windows freestanding (no-CRT) 下, exe 只定义 WinMain 没有 main 时,
//  /alternatename:main=Dream_FallbackMain 把 main 解析到这里 → 转调 WinMain.
//
//  ⚠ 必须独立成单独编译单元 (COFF 按 obj 粒度拉取, console exe 永远不碰本文件)。
//  本文件在 Dream::Init 之前执行, 直调 Win32 API (见 Scripts/scan_base_direct_calls.py WIN_ALLOW)。
//

#include "DConfig.h"
#include "DTypes.h"

#if defined(BUILD_FOR_WINDOWS) && defined(DREAM_NO_CRT)

#include "Base/DAPI_Native.h"

extern "C" int __stdcall WinMain(HINSTANCE, HINSTANCE, LPSTR, int);

// 按 UCRT _wincmdln 翻转引号状态机剥离 argv[0] (正确处理 "C:\Program Files\app.exe" 与 C:\dir\"sub dir"\app.exe)
static const WCHAR* _SkipProgramTokenW(const WCHAR* p) noexcept
{
    if (p == nullptr) return L"";
    bool inQuotes = false;
    while (*p != 0)
    {
        if (*p == L'"')
        {
            inQuotes = !inQuotes;
        }
        else if (!inQuotes && (*p == L' ' || *p == L'\t'))
        {
            break;
        }
        ++p;
    }
    while (*p == L' ' || *p == L'\t')
    {
        ++p;
    }
    return p;
}

extern "C" int Dream_FallbackMain(int /*argc*/, char** /*argv*/)
{
    const WCHAR* wtail = _SkipProgramTokenW(::GetCommandLineW());
    int wlen = 0;
    while (wtail[wlen] != 0)
        wlen++;

    char emptyCmd[1] = { '\0' };
    LPSTR utf8Cmd = emptyCmd;
    HANDLE heap = NULL;
    if (wlen > 0)
    {
        int n8 = ::WideCharToMultiByte(CP_UTF8, 0, wtail, wlen, nullptr, 0, nullptr, nullptr);
        if (n8 > 0)
        {
            heap = ::GetProcessHeap();
            char* buf = (char*)::HeapAlloc(heap, 0, (SIZE_T)n8 + 1);
            if (buf != nullptr)
            {
                int written = ::WideCharToMultiByte(CP_UTF8, 0, wtail, wlen, buf, n8, nullptr, nullptr);
                if (written < 0) written = 0;
                buf[written] = '\0';
                utf8Cmd = buf;
            }
        }
    }

    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    ::GetStartupInfoW(&si);
    const int nCmdShow = (si.dwFlags & STARTF_USESHOWWINDOW) ? (int)si.wShowWindow : SW_SHOWDEFAULT;

    const int rc = WinMain(::GetModuleHandleW(nullptr), nullptr, utf8Cmd, nCmdShow);
    if (utf8Cmd != emptyCmd && heap != NULL)
    {
        ::HeapFree(heap, 0, utf8Cmd);
    }
    return rc;
}

#endif  // BUILD_FOR_WINDOWS && DREAM_NO_CRT
