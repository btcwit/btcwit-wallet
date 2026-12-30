//
//  DCRTStubs.cpp
//
//  Windows freestanding (no-CRT) 所需的 CRT 替代桩.
//  仅 Windows + DREAM_NO_CRT 编译时参与 (Win+MSVC 恒开), 其它平台空文件.
//
//  这里的 Win32 调用 (ExitProcess / Sleep / FileTimeToSystemTime / MultiByteToWideChar / DeleteFileW / 进程堆)
//  故意直调、不走 DWinAPI 包装: 本文件是 CRT 替身, DLog / 分配器都建在它上面, 包装的 Debug 版失败时写日志会绕回来
//  (Base.md 目标 2 豁免清单 + Scripts/scan_base_direct_calls.py 的 WIN_ALLOW 登记)。
//

#include "DConfig.h"
#include "DTypes.h"

#if defined(BUILD_FOR_WINDOWS) && defined(DREAM_NO_CRT)

#include "Base/DAPI_Native.h"
#include "Base/DMemAlloc.h"
#include "Base/DStdLib.h"
#include "Base/DAtomic.h"

extern "C" DVoid Dream_RunExitHandlers();

#if defined(D_EXPORT_DLL) || defined(DREAMDLL_EXPORTS)
#if defined(_M_IX86)
#pragma comment(linker, "/EXPORT:Dream_Setjmp=_Dream_Setjmp")
#pragma comment(linker, "/EXPORT:Dream_Longjmp=_Dream_Longjmp")
#elif defined(_M_X64) || defined(_M_AMD64) || defined(_M_ARM64) || defined(_M_ARM64EC)
#pragma comment(linker, "/EXPORT:Dream_Setjmp")
#pragma comment(linker, "/EXPORT:Dream_Longjmp")
#endif
#endif


// ============================================================================
// (1) C 预初始化表 (.CRT$XIA..$XIZ) 与 C++ 全局 ctor 表 (.CRT$XCA..$XCZ)
// ============================================================================
typedef int(__cdecl* _PIFV)(void);
typedef void (__cdecl* _PVFV)(void);

#pragma section(".CRT$XIA", read)
#pragma section(".CRT$XIZ", read)
#pragma section(".CRT$XCA", read)
#pragma section(".CRT$XCZ", read)
__declspec(allocate(".CRT$XIA")) static _PIFV __xi_a[] = { nullptr };
__declspec(allocate(".CRT$XIZ")) static _PIFV __xi_z[] = { nullptr };
__declspec(allocate(".CRT$XCA")) static _PVFV __xc_a[] = { nullptr };
__declspec(allocate(".CRT$XCZ")) static _PVFV __xc_z[] = { nullptr };
#pragma comment(linker, "/merge:.CRT=.rdata")

extern "C" int Dream_RunCInitializers()
{
    for (_PIFV* p = __xi_a; p < __xi_z; p++)
    {
        if (*p)
        {
            int rc = (**p)();
            if (rc != 0) return rc;
        }
    }
    return 0;
}

extern "C" DVoid Dream_RunGlobalCtors()
{
    for (_PVFV* p = __xc_a; p < __xc_z; p++)
        if (*p) (*p)();
}


// ============================================================================
// (2) DLL 入口点 — 替 _DllMainCRTStartup
// ============================================================================
extern "C" BOOL WINAPI Dream_DllEntryPoint(HINSTANCE /*hinst*/, DWORD reason, LPVOID reserved)
{
    if (reason == 1 /*DLL_PROCESS_ATTACH*/)
    {
        DMemAlloc::Init();
        if (Dream_RunCInitializers() != 0) return FALSE;
        Dream_RunGlobalCtors();
    }
    else if (reason == 0 /*DLL_PROCESS_DETACH*/ && reserved == NULL)
    {
        Dream_RunExitHandlers();
    }
    return TRUE;
}


// ============================================================================
// (3) operator new / delete — 走 Dream allocator (DALLOC/DFREE 宏).
// ============================================================================
void* operator new(DSizeT size)
{
    return DALLOC(size ? size : 1);
}
void* operator new[](DSizeT size)
{
    return DALLOC(size ? size : 1);
}
void  operator delete(void* p) noexcept { DFREE(p); }
void  operator delete[](void* p) noexcept { DFREE(p); }
void  operator delete(void* p, DSizeT) noexcept   { DFREE(p); }
void  operator delete[](void* p, DSizeT) noexcept { DFREE(p); }

namespace std { enum class align_val_t : DSizeT {}; }

static void* _DreamAlignedNew(DSizeT size, DSizeT align)
{
    if (align < sizeof(void*)) align = sizeof(void*);
    return DMallocAligned(size ? size : 1, align);
}
static void _DreamAlignedDelete(void* p) noexcept
{
    DFreeAligned(p);
}

void* operator new(DSizeT size, std::align_val_t al)        { return _DreamAlignedNew(size, (DSizeT)al); }
void* operator new[](DSizeT size, std::align_val_t al)      { return _DreamAlignedNew(size, (DSizeT)al); }
void  operator delete(void* p, std::align_val_t) noexcept   { _DreamAlignedDelete(p); }
void  operator delete[](void* p, std::align_val_t) noexcept { _DreamAlignedDelete(p); }
void  operator delete(void* p, DSizeT, std::align_val_t) noexcept   { _DreamAlignedDelete(p); }
void  operator delete[](void* p, DSizeT, std::align_val_t) noexcept { _DreamAlignedDelete(p); }


// ============================================================================
// (4) Compiler intrinsic 补 — 走 DStdLib.
// ============================================================================
#pragma function(memcpy, memset, memcmp, memmove)
extern "C" void* memcpy(void* dest, const void* src, DSizeT n)
{
    return DStdLib::memcpy(dest, src, n);
}
extern "C" void* memset(void* dest, int c, DSizeT n)
{
    return DStdLib::memset(dest, c, n);
}
extern "C" int memcmp(const void* a, const void* b, DSizeT n)
{
    return DStdLib::memcmp(a, b, n);
}
extern "C" void* memmove(void* dest, const void* src, DSizeT n)
{
    return DStdLib::memmove(dest, src, n);
}


// ============================================================================
// (5) Security cookie 校验与 _purecall 立即终止保护
// ============================================================================
#if defined(_M_IX86) || defined(__i386__)
extern "C" __declspec(selectany) DSizeT __security_cookie = 0xBB40E64EU;
extern "C" void __fastcall __security_check_cookie(DSizeT cookie)
{
    if (cookie != __security_cookie)
    {
        ::ExitProcess(0xC0000409u);  // STATUS_STACK_BUFFER_OVERRUN
    }
}
#else
extern "C" __declspec(selectany) DSizeT __security_cookie = 0x00002B992DDFA232ULL;
extern "C" __declspec(noreturn) void Dream_ReportGsFailure()
{
    ::TerminateProcess(::GetCurrentProcess(), 0xC0000409u);  // STATUS_STACK_BUFFER_OVERRUN
    ::ExitProcess(0xC0000409u);
}

extern "C" EXCEPTION_DISPOSITION __cdecl __GSHandlerCheck(
    struct _EXCEPTION_RECORD* /*ExceptionRecord*/,
    void* EstablisherFrame,
    struct _CONTEXT* /*ContextRecord*/,
    struct _DISPATCHER_CONTEXT* DispatcherContext)
{
    if (DispatcherContext && DispatcherContext->HandlerData)
    {
        const DUInt32 gsData = *(const DUInt32*)DispatcherContext->HandlerData;
        if ((gsData & 4u) == 0u)
        {
            const DUInt32 cookieOffset = gsData & ~7u;
            const DSizeT* cookiePtr = (const DSizeT*)((const DByte*)EstablisherFrame + cookieOffset);
#if defined(_M_ARM64) || defined(_M_ARM64EC)
            const DSizeT cookie = (DSizeT)EstablisherFrame - (*cookiePtr);
#else
            const DSizeT cookie = (*cookiePtr) ^ (DSizeT)EstablisherFrame;
#endif
            if (cookie != __security_cookie)
            {
                Dream_ReportGsFailure();
            }
        }
    }
    return ExceptionContinueSearch;
}
#endif

// _purecall: 纯虚函数被误调时立即以 STATUS_NONCONTINUABLE_EXCEPTION 终止进程
// (绝不能 return 0: x86 __thiscall 下返回会破坏调用方 ESP 引发不可控栈损坏).
extern "C" int __cdecl _purecall()
{
    ::ExitProcess(0xC0000025u);
#if defined(__clang__) || defined(__GNUC__)
    __builtin_unreachable();
#else
    __assume(0);
#endif
}


// ============================================================================
// (6) Compiler-emit 常见隐式符号桩
// ============================================================================
extern "C" int _fltused = 0x9875;

extern "C" void __report_rangecheckfailure()
{
    ::ExitProcess(0xC0000409u);  // STATUS_STACK_BUFFER_OVERRUN
}

extern "C" void _RTC_Initialize() {}
extern "C" void _RTC_Terminate() {}


// ============================================================================
// (7) C++11 thread-safe static initialization & implicit TLS 目录
// ============================================================================
extern "C" __declspec(selectany) int _Init_global_epoch = 0;
extern "C" __declspec(thread) int _Init_thread_epoch = 0;
extern "C" void __cdecl _Init_thread_header(int* pOnce)
{
    for (;;)
    {
        long prev = _InterlockedCompareExchange((volatile long*)pOnce, -1, 0);
        if (prev == 0) return;
        if (prev > 0) return;
        DAtomSpinPause();
        ::Sleep(0);
    }
}
extern "C" void __cdecl _Init_thread_footer(int* pOnce)
{
    _InterlockedExchange((volatile long*)pOnce, 1);
}
extern "C" void __cdecl _Init_thread_abort(int* pOnce)
{
    _InterlockedExchange((volatile long*)pOnce, 0);
}

#pragma section(".tls", long, read, write)
#pragma section(".tls$ZZZ", long, read, write)
__declspec(allocate(".tls")) static char _dream_tls_start = 0;
__declspec(allocate(".tls$ZZZ")) static char _dream_tls_end = 0;
#pragma section(".CRT$XLA", long, read)
#pragma section(".CRT$XLZ", long, read)
__declspec(allocate(".CRT$XLA")) static PIMAGE_TLS_CALLBACK _dream_xl_a = nullptr;
__declspec(allocate(".CRT$XLZ")) static PIMAGE_TLS_CALLBACK _dream_xl_z = nullptr;

extern "C" unsigned long _tls_index = 0;

#if defined(_M_X64) || defined(__x86_64__) || defined(_M_ARM64) || defined(_M_ARM64EC)
#pragma comment(linker, "/INCLUDE:_tls_used")
#else
#pragma comment(linker, "/INCLUDE:__tls_used")
#endif
extern "C" const IMAGE_TLS_DIRECTORY _tls_used = {
    (ULONG_PTR)&_dream_tls_start, (ULONG_PTR)&_dream_tls_end, (ULONG_PTR)&_tls_index, (ULONG_PTR)&_dream_xl_a, 0, 0
};


// ============================================================================
// 导入槽 —— 给 /MD 编的代码调这些替身用。
// ============================================================================
#if defined(_M_IX86)
#define D_CRT_IMPORT_SLOT(name, impl)                                       \
    extern "C" const void* const g_DreamImport_##name = (const void*)&impl; \
    __pragma(comment(linker, "/alternatename:__imp__" #name "=_g_DreamImport_" #name))
#else
#define D_CRT_IMPORT_SLOT(name, impl)                                       \
    extern "C" const void* const g_DreamImport_##name = (const void*)&impl; \
    __pragma(comment(linker, "/alternatename:__imp_" #name "=g_DreamImport_" #name))
#endif


// ============================================================================
// (8) atexit — 当前模块的 LIFO 退出表.
// ============================================================================
struct _DreamExitNode
{
    _PVFV fn;
    _DreamExitNode* next;
};
static _DreamExitNode* s_exitHead = NULL;
static DAtomInt32 s_exitLock = 0;
static DInt32 s_exitState = 0;  // 0: 开放, 1: 正在调用, 2: 已关闭; 锁内访问

static DVoid _DreamLockExitTable()
{
    DInt32 expected = 0;
    while (!DAtomCmpXchg32(&s_exitLock, &expected, 1))
    {
        expected = 0;
        DAtomSpinPause();
        ::Sleep(0);
    }
}

static int __cdecl _DreamAtexit(_PVFV fn)
{
    if (fn == NULL) return -1;
    HANDLE heap = ::GetProcessHeap();
    _DreamExitNode* node = (_DreamExitNode*)::HeapAlloc(heap, 0, sizeof(_DreamExitNode));
    if (node == NULL) return -1;
    node->fn = fn;
    _DreamLockExitTable();
    if (s_exitState == 2)
    {
        DAtomStoreRelease32(&s_exitLock, 0);
        ::HeapFree(heap, 0, node);
        return -1;
    }
    node->next = s_exitHead;
    s_exitHead = node;
    DAtomStoreRelease32(&s_exitLock, 0);
    return 0;
}

extern "C" DVoid Dream_RunExitHandlers()
{
    _DreamLockExitTable();
    if (s_exitState != 0)
    {
        DAtomStoreRelease32(&s_exitLock, 0);
        return;
    }
    s_exitState = 1;
    DAtomStoreRelease32(&s_exitLock, 0);
    for (;;)
    {
        _DreamLockExitTable();
        _DreamExitNode* node = s_exitHead;
        if (node == NULL)
        {
            s_exitState = 2;
            DAtomStoreRelease32(&s_exitLock, 0);
            return;
        }
        s_exitHead = node->next;
        DAtomStoreRelease32(&s_exitLock, 0);
        _PVFV fn = node->fn;
        ::HeapFree(::GetProcessHeap(), 0, node);
        fn();
    }
}
extern "C" int __cdecl atexit(void(__cdecl* fn)(void))
{
    return _DreamAtexit(fn);
}
D_CRT_IMPORT_SLOT(atexit, _DreamAtexit)


// ============================================================================
// (9) _errno / __doserrno
// ============================================================================
#pragma warning(push)
#pragma warning(disable : 4273)
static int* __cdecl _DreamErrno()
{
    static __declspec(thread) int dream_errno = 0;
    return &dream_errno;
}
extern "C" int* __cdecl _errno()
{
    return _DreamErrno();
}
D_CRT_IMPORT_SLOT(_errno, _DreamErrno)

static unsigned long* __cdecl _DreamDosErrno()
{
    static __declspec(thread) unsigned long dream_doserrno = 0;
    return &dream_doserrno;
}
extern "C" unsigned long* __cdecl __doserrno()
{
    return _DreamDosErrno();
}
D_CRT_IMPORT_SLOT(__doserrno, _DreamDosErrno)
#pragma warning(pop)


// ============================================================================
// (10) libc forwarders
// ============================================================================
#pragma warning(push)
#pragma warning(disable : 4273)

#pragma function(strlen)
extern "C" DSizeT strlen(const char* s)
{
    return (DSizeT)DStdLib::strlen(s);
}

static double __cdecl _DreamStrtod(const char* s, char** endptr)
{
    return DStdLib::strtod(s, endptr);
}
extern "C" double strtod(const char* s, char** endptr)
{
    return _DreamStrtod(s, endptr);
}
D_CRT_IMPORT_SLOT(strtod, _DreamStrtod)

struct dream_tm
{
    int tm_sec;
    int tm_min;
    int tm_hour;
    int tm_mday;
    int tm_mon;
    int tm_year;
    int tm_wday;
    int tm_yday;
    int tm_isdst;
};
static int __cdecl _DreamGmtime64s(struct dream_tm* result, const __int64* timep)
{
    if (!result || !timep) return 22;  // EINVAL
    if (*timep < -11644473600LL || *timep > (0x7FFFFFFFFFFFFFFFLL / 10000000LL) - 11644473600LL) return 22;
    LARGE_INTEGER li;
    li.QuadPart = (*timep + 11644473600LL) * 10000000LL;
    FILETIME ft;
    ft.dwLowDateTime = li.LowPart;
    ft.dwHighDateTime = (DWORD)li.HighPart;
    SYSTEMTIME st;
    if (!::FileTimeToSystemTime(&ft, &st)) return 22;

    static const int kMonthCumDays[12] = { 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334 };
    const int y = (int)st.wYear;
    const bool isLeap = ((y % 4 == 0) && (y % 100 != 0)) || (y % 400 == 0);
    int yday = 0;
    if (st.wMonth >= 1 && st.wMonth <= 12)
    {
        yday = kMonthCumDays[st.wMonth - 1] + (int)st.wDay - 1;
        if (isLeap && st.wMonth > 2) yday += 1;
    }

    result->tm_sec = st.wSecond;
    result->tm_min = st.wMinute;
    result->tm_hour = st.wHour;
    result->tm_mday = st.wDay;
    result->tm_mon = st.wMonth - 1;
    result->tm_year = st.wYear - 1900;
    result->tm_wday = st.wDayOfWeek;
    result->tm_yday = yday;
    result->tm_isdst = 0;
    return 0;
}
extern "C" int __cdecl _gmtime64_s(struct dream_tm* result, const __int64* timep)
{
    return _DreamGmtime64s(result, timep);
}
D_CRT_IMPORT_SLOT(_gmtime64_s, _DreamGmtime64s)

// remove — UTF-8 路径经 MultiByteToWideChar(CP_UTF8) 转宽串后调 DeleteFileW, 支持中文/非 ASCII 路径.
static int __cdecl _DreamRemove(const char* path)
{
    if (path == NULL || path[0] == '\0') return -1;
    int wlen = ::MultiByteToWideChar(CP_UTF8, 0, path, -1, NULL, 0);
    if (wlen <= 0) return -1;
    WCHAR stackBuf[260];
    WCHAR* wpath = stackBuf;
    HANDLE heap = NULL;
    if (wlen > (int)D_DIM_OF(stackBuf))
    {
        heap = ::GetProcessHeap();
        wpath = (WCHAR*)::HeapAlloc(heap, 0, (SIZE_T)wlen * sizeof(WCHAR));
        if (wpath == NULL) return -1;
    }
    int okConv = ::MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath, wlen);
    BOOL okDel = (okConv > 0) ? ::DeleteFileW(wpath) : FALSE;
    if (wpath != stackBuf) ::HeapFree(heap, 0, wpath);
    return okDel ? 0 : -1;
}
extern "C" int __cdecl remove(const char* path)
{
    return _DreamRemove(path);
}
D_CRT_IMPORT_SLOT(remove, _DreamRemove)

static void* __cdecl _DreamAcrtIobFunc(unsigned which)
{
    static char dummy_stdin[16] = { 0 };
    static char dummy_stdout[16] = { 1 };
    static char dummy_stderr[16] = { 2 };
    if (which == 0) return dummy_stdin;
    if (which == 1) return dummy_stdout;
    return dummy_stderr;
}
extern "C" void* __cdecl __acrt_iob_func(unsigned which)
{
    return _DreamAcrtIobFunc(which);
}
D_CRT_IMPORT_SLOT(__acrt_iob_func, _DreamAcrtIobFunc)

static int __cdecl _DreamVfprintf(unsigned __int64 /*options*/, void* stream, const char* format, void* /*locale*/,
                                  DVAList args)
{
    if (format == NULL) return -1;
    DVAList again = args;
    char buf[1024];
    DInt32 n = DStdLib::vsnprintf(buf, (DInt32)sizeof(buf), format, args);
    if (n <= 0) return n;
    char* out = buf;
    DInt32 len = n;
    if (n >= (DInt32)sizeof(buf))
    {
        out = (char*)DALLOC((DSizeT)n + 1);
        if (out != NULL)
            DStdLib::vsnprintf(out, n + 1, format, again);
        else
        {
            out = buf;
            len = (DInt32)sizeof(buf) - 1;
        }
    }
    // 比较哨兵指针地址而非直接解引用未知 void* stream
    DBool toErr = (stream == _DreamAcrtIobFunc(2));
    if (toErr)
        DStdLib::print_err_static(out, len);
    else
        DStdLib::print_static(out, len);
    if (out != buf) DFREE(out);
    return n;
}
extern "C" int __cdecl __stdio_common_vfprintf(unsigned __int64 options, void* stream, const char* format, void* locale,
                                               DVAList args)
{
    return _DreamVfprintf(options, stream, format, locale, args);
}
D_CRT_IMPORT_SLOT(__stdio_common_vfprintf, _DreamVfprintf)

static DInt32 _SecureFail(char* buffer)
{
    buffer[0] = 0;
    return -1;
}

static int __cdecl _DreamVsprintfS(unsigned __int64 /*options*/, char* buffer, DSizeT bufferCount, const char* format,
                                   void* /*locale*/, DVAList args)
{
    if (buffer == NULL || bufferCount == 0 || format == NULL) return -1;
    DInt32 cap = (bufferCount > 0x7FFFFFFFu) ? 0x7FFFFFFF : (DInt32)bufferCount;
    DInt32 n = DStdLib::vsnprintf(buffer, cap, format, args);
    if (n < 0 || n >= cap) return _SecureFail(buffer);
    return n;
}
extern "C" int __cdecl __stdio_common_vsprintf_s(unsigned __int64 options, char* buffer, DSizeT bufferCount,
                                                 const char* format, void* locale, DVAList args)
{
    return _DreamVsprintfS(options, buffer, bufferCount, format, locale, args);
}
D_CRT_IMPORT_SLOT(__stdio_common_vsprintf_s, _DreamVsprintfS)

// __stdio_common_vsnprintf_s — 严格对齐微软 UCRT 契约:
//   - buffer == NULL && bufferCount == 0 && maxCount == 0 -> 返回 0
//   - buffer == NULL || bufferCount == 0 -> 返回 -1 (绝不解引用 dst[0] 或 dst[-1])
//   - maxCount == 0 (且 buffer != NULL, bufferCount > 0) -> 写 buffer[0] = '\0' 并返回 0
static int __cdecl _DreamVsnprintfS(unsigned __int64 /*options*/, char* buffer, DSizeT bufferCount, DSizeT maxCount,
                                    const char* format, void* /*locale*/, DVAList args)
{
    if (format == NULL) return -1;
    if (maxCount == 0 && buffer == NULL && bufferCount == 0) return 0;
    if (buffer == NULL || bufferCount == 0) return -1;
    if (maxCount == 0)
    {
        buffer[0] = '\0';
        return 0;
    }

    const DBool isTruncate = (maxCount == (DSizeT)-1);
    const DBool countLimits = (!isTruncate && maxCount < bufferCount);
    const DSizeT lim = countLimits ? (maxCount + 1) : bufferCount;
    const DInt32 cap = (lim > 0x7FFFFFFFu) ? 0x7FFFFFFF : (DInt32)lim;
    DInt32 n = DStdLib::vsnprintf(buffer, cap, format, args);
    if (n < 0) return _SecureFail(buffer);
    if (n >= cap)
    {
        buffer[cap - 1] = '\0';
        if (countLimits || isTruncate) return -1;
        return _SecureFail(buffer);
    }
    return n;
}
extern "C" int __cdecl __stdio_common_vsnprintf_s(unsigned __int64 options, char* buffer, DSizeT bufferCount,
                                                  DSizeT maxCount, const char* format, void* locale, DVAList args)
{
    return _DreamVsnprintfS(options, buffer, bufferCount, maxCount, format, locale, args);
}
D_CRT_IMPORT_SLOT(__stdio_common_vsnprintf_s, _DreamVsnprintfS)

#pragma warning(pop)

#endif  // BUILD_FOR_WINDOWS && DREAM_NO_CRT
