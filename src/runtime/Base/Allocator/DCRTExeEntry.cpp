//
//  DCRTExeEntry.cpp
//
//  Windows freestanding (no-CRT) 的 **exe** 入口 — 替 mainCRTStartup / WinMainCRTStartup。
//  linker /ENTRY:Dream_EntryPoint 指到这里。
//
//  ⚠ 必须独立成一个 obj, 不能并回 DCRTStubs.cpp (见 CMakeLists.txt 说明)。
//  这里的 Win32 调用故意直调、不走 DWinAPI 包装: 入口在 Dream::Init 之前跑
//  (Scripts/scan_base_direct_calls.py 的 WIN_ALLOW 登记)。
//

#include "DConfig.h"
#include "DTypes.h"

#if defined(BUILD_FOR_WINDOWS) && defined(DREAM_NO_CRT)

#include "Base/DAPI_Native.h"
#include "Base/DMemAlloc.h"
#include "Base/DProcess.h"

extern "C" int Dream_RunCInitializers();
extern "C" DVoid Dream_RunGlobalCtors();
extern "C" DVoid Dream_RunExitHandlers();
extern "C" DSizeT __security_cookie;
extern "C" BOOLEAN WINAPI SystemFunction036(PVOID RandomBuffer, ULONG RandomBufferLength);

extern "C" int main(int argc, char** argv);

#if defined(_M_IX86)
#pragma comment(linker, "/alternatename:_main=_Dream_FallbackMain")
#else
#pragma comment(linker, "/alternatename:main=Dream_FallbackMain")
#endif

static __declspec(noinline) __declspec(safebuffers) DVoid _Dream_InitSecurityCookie()
{
    DSizeT cookie = 0;
    if (!::SystemFunction036(&cookie, (ULONG)sizeof(cookie)) || cookie == 0)
    {
        LARGE_INTEGER qpc;
        qpc.QuadPart = 0;
        ::QueryPerformanceCounter(&qpc);
        cookie = (DSizeT)qpc.QuadPart ^ ((DSizeT)::GetCurrentProcessId() << 16) ^ (DSizeT)::GetCurrentThreadId() ^
                 (DSizeT)(DUIntPtr)&qpc;
    }
#if defined(_M_X64) || defined(__x86_64__) || defined(_M_ARM64) || defined(_M_ARM64EC)
    cookie &= 0x0000FFFFFFFFFFFFULL;
    if (cookie == 0 || cookie == 0x00002B992DDFA232ULL) cookie ^= 0x000047A913572468ULL;
#else
    if (cookie == 0 || cookie == 0xBB40E64EU) cookie ^= 0x47A91357U;
#endif
    __security_cookie = cookie;
}

static __declspec(noinline) int _Dream_RunProcess()
{
    // (a0) 先初始化 Dream 分配器, 供 C/C++ 全局初始化阶段使用.
    DMemAlloc::Init();

    // (a1) 先执行 MSVC C 预初始化表 (.CRT$XIA .. .CRT$XIZ), 返回非 0 立即退出 255.
    if (Dream_RunCInitializers() != 0)
    {
        ::ExitProcess(255u);
    }

    // (a2) 再执行 C++ 动态全局构造表 (.CRT$XCA .. .CRT$XCZ).
    Dream_RunGlobalCtors();

    // (b) 命令行宽串转 UTF-8 并按 MSVC CRT 规则拆分为 argc/argv.
    LPCWSTR wcmd = ::GetCommandLineW();
    int wlen = 0;
    if (wcmd != nullptr)
    {
        while (wcmd[wlen] != 0)
            wlen++;
    }
    int n8 = (wlen > 0) ? ::WideCharToMultiByte(CP_UTF8, 0, wcmd, wlen, nullptr, 0, nullptr, nullptr) : 0;
    if (n8 < 0) n8 = 0;
    HANDLE heap = ::GetProcessHeap();
    char* line = (char*)::HeapAlloc(heap, 0, (SIZE_T)n8 + 1);
    if (line == nullptr) ::ExitProcess(ERROR_NOT_ENOUGH_MEMORY);
    int written = (n8 > 0) ? ::WideCharToMultiByte(CP_UTF8, 0, wcmd, wlen, line, n8, nullptr, nullptr) : 0;
    if (written < 0) written = 0;
    line[written] = 0;

    DSizeT bufBytes = 0;
    int argc = DProcess::SplitCmdLineWin(line, nullptr, nullptr, &bufBytes);
    char** argv = (char**)::HeapAlloc(heap, 0, sizeof(char*) * ((SIZE_T)argc + 1) + bufBytes);
    if (argv == nullptr) ::ExitProcess(ERROR_NOT_ENOUGH_MEMORY);
    DProcess::SplitCmdLineWin(line, argv, (char*)(argv + argc + 1), &bufBytes);
    ::HeapFree(heap, 0, line);

    int retval = main(argc, argv);
    Dream_RunExitHandlers();
    ::HeapFree(heap, 0, argv);
    return retval;
}

extern "C" __declspec(safebuffers) int Dream_EntryPoint()
{
    _Dream_InitSecurityCookie();
    int retval = _Dream_RunProcess();
    ::ExitProcess((DUInt32)retval);
#if defined(__clang__) || defined(__GNUC__)
    __builtin_unreachable();
#else
    __assume(0);
#endif
}

#endif  // BUILD_FOR_WINDOWS && DREAM_NO_CRT
