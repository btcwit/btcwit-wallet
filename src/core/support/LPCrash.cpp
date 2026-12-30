//
//  LPCrash.cpp
//
//  Shared cross-platform exception capture and crash diagnostics implementation.
//

#include "core/support/LPCrash.h"
#include "core/support/HAJson.h"
#include "core/support/LPStore.h"
#include "Base/DAPI.h"
#include "Base/DAtomic.h"
#include "Base/DFile.h"
#include "Base/DPath.h"
#include "Base/DProcess.h"
#include "Base/DStdLib.h"
#include "Base/DThread.h"
#include "Component/DFileMgr.h"
#include "Component/Error/DCrashHandler.h"

#if defined(BUILD_FOR_WINDOWS)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include "Base/DAPI_Native.h"
#endif

namespace
{

static const DUInt32 kMaxBreadcrumbs = 32;

struct BreadcrumbSlot
{
    DAtomInt32 seq;
    DUInt32 tid;
    DUInt64 elapsedMs;
    DInt64 timestampMs;
    char category[24];
    char message[128];
    char action[64];
    char detail[160];
};

static DAtomInt32 g_installed = 0;
static DAtomInt32 g_minidumpEnabled = 1;
static DAtomInt32 g_inCrash = 0;
static DAtomInt32 g_inDiagReport = 0;
static DAtomInt32 g_bcWriteIdx = 0;
static DUInt64 g_installMonoMs = 0;
static BreadcrumbSlot g_breadcrumbs[kMaxBreadcrumbs];

static char g_appName[64] = "BTCWitWallet";
static char g_crashDir[512] = { 0 };
static char g_latestCrashPath[512] = { 0 };
static char g_diagCrashPath[512] = { 0 };

static DBool g_hasPrevCrash = false;
static char g_prevCrashReport[16384] = { 0 };
static char g_prevCrashPath[512] = { 0 };

#if defined(BUILD_FOR_WINDOWS)
static WCHAR g_crashDirW[512] = { 0 };
static WCHAR g_latestCrashPathW[512] = { 0 };
static WCHAR g_diagCrashPathW[512] = { 0 };
static PVOID g_vehHandle = NULL;
static LPTOP_LEVEL_EXCEPTION_FILTER g_prevUef = NULL;

// 动态加载 dbghelp.dll 符号解析与 Minidump 接口 (在 Install 阶段正常堆状态下预初始化, 避免链库依赖)
#pragma pack(push, 8)
struct DbgSymbolInfo
{
    ULONG SizeOfStruct;
    ULONG TypeIndex;
    ULONG64 Reserved[2];
    ULONG Index;
    ULONG Size;
    ULONG64 ModBase;
    ULONG Flags;
    ULONG64 Value;
    ULONG64 Address;
    ULONG Register;
    ULONG Scope;
    ULONG Tag;
    ULONG NameLen;
    ULONG MaxNameLen;
    CHAR Name[256];
};

struct DbgLineInfo64
{
    DWORD SizeOfStruct;
    PVOID Key;
    DWORD LineNumber;
    PCHAR FileName;
    DWORD64 Address;
};

struct DbgMinidumpExceptionInfo
{
    DWORD ThreadId;
    PEXCEPTION_POINTERS ExceptionPointers;
    BOOL ClientPointers;
};
#pragma pack(pop)

typedef DWORD(WINAPI* FnSymSetOptions)(DWORD);
typedef BOOL(WINAPI* FnSymInitialize)(HANDLE, PCSTR, BOOL);
typedef BOOL(WINAPI* FnSymFromAddr)(HANDLE, DWORD64, PDWORD64, DbgSymbolInfo*);
typedef BOOL(WINAPI* FnSymGetLineFromAddr64)(HANDLE, DWORD64, PDWORD, DbgLineInfo64*);
typedef BOOL(WINAPI* FnMiniDumpWriteDump)(HANDLE, DWORD, HANDLE, DWORD, DbgMinidumpExceptionInfo*, PVOID, PVOID);

static HMODULE g_hDbgHelp = NULL;
static FnSymFromAddr g_pSymFromAddr = NULL;
static FnSymGetLineFromAddr64 g_pSymGetLineFromAddr64 = NULL;
static FnMiniDumpWriteDump g_pMiniDumpWriteDump = NULL;
static DBool g_symReady = false;

static DVoid _InitDbgHelpOnce()
{
    if (g_hDbgHelp != NULL) return;
    g_hDbgHelp = ::LoadLibraryExW(L"dbghelp.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (g_hDbgHelp == NULL) return;

    FnSymSetOptions pSymSetOptions = (FnSymSetOptions)(DVoid*)::GetProcAddress(g_hDbgHelp, "SymSetOptions");
    FnSymInitialize pSymInitialize = (FnSymInitialize)(DVoid*)::GetProcAddress(g_hDbgHelp, "SymInitialize");
    g_pSymFromAddr = (FnSymFromAddr)(DVoid*)::GetProcAddress(g_hDbgHelp, "SymFromAddr");
    g_pSymGetLineFromAddr64 = (FnSymGetLineFromAddr64)(DVoid*)::GetProcAddress(g_hDbgHelp, "SymGetLineFromAddr64");
    g_pMiniDumpWriteDump = (FnMiniDumpWriteDump)(DVoid*)::GetProcAddress(g_hDbgHelp, "MiniDumpWriteDump");

    if (pSymSetOptions != NULL)
    {
        // SYMOPT_UNDNAME (0x02) | SYMOPT_DEFERRED_LOADS (0x04) | SYMOPT_LOAD_LINES (0x10)
        pSymSetOptions(0x00000002UL | 0x00000004UL | 0x00000010UL);
    }
    if (pSymInitialize != NULL)
    {
        g_symReady = (pSymInitialize(::GetCurrentProcess(), NULL, TRUE) != FALSE);
    }
}
#endif

// ----------------------------------------------------------------------------
// 零堆分配缓冲拼装器 (Crash handler 内严禁触发 malloc / DALLOC)
// ----------------------------------------------------------------------------

struct CrashBuf
{
    char data[16384];
    DUInt32 len;

    DVoid Reset()
    {
        len = 0;
        data[0] = 0;
    }

    DVoid PutChar(char c)
    {
        if (len + 1 < (DUInt32)sizeof(data))
        {
            data[len++] = c;
            data[len] = 0;
        }
    }

    DVoid PutStr(const char* s)
    {
        if (s == NULL) return;
        while (*s != 0 && len + 1 < (DUInt32)sizeof(data))
        {
            data[len++] = *s++;
        }
        data[len] = 0;
    }

    DVoid PutU64(DUInt64 v)
    {
        char tmp[24];
        DInt32 i = 23;
        tmp[i] = 0;
        if (v == 0)
        {
            tmp[--i] = '0';
        }
        else
        {
            while (v > 0 && i > 0)
            {
                tmp[--i] = (char)('0' + (v % 10));
                v /= 10;
            }
        }
        PutStr(&tmp[i]);
    }

    DVoid PutU32Pad2(DUInt32 v)
    {
        PutChar((char)('0' + ((v / 10) % 10)));
        PutChar((char)('0' + (v % 10)));
    }

    DVoid PutHex64(DUInt64 v, DInt32 minDigits = 1)
    {
        static const char kHex[] = "0123456789ABCDEF";
        char tmp[20];
        DInt32 i = 19;
        tmp[i] = 0;
        DInt32 digits = 0;
        while ((v > 0 || digits < minDigits) && i > 0)
        {
            tmp[--i] = kHex[v & 0x0F];
            v >>= 4;
            digits++;
        }
        PutStr("0x");
        PutStr(&tmp[i]);
    }

    DVoid PutHex32(DUInt32 v)
    {
        PutHex64((DUInt64)v, 8);
    }
};

struct CrashPathBuf
{
    char data[512];
    DUInt32 len;

    DVoid Reset()
    {
        len = 0;
        data[0] = 0;
    }

    DVoid PutChar(char c)
    {
        if (len + 1 < (DUInt32)sizeof(data))
        {
            data[len++] = c;
            data[len] = 0;
        }
    }

    DVoid PutStr(const char* s)
    {
        if (s == NULL) return;
        while (*s != 0 && len + 1 < (DUInt32)sizeof(data))
        {
            data[len++] = *s++;
        }
        data[len] = 0;
    }

    DVoid PutU64(DUInt64 v)
    {
        char tmp[24];
        DInt32 i = 23;
        tmp[i] = 0;
        if (v == 0)
        {
            tmp[--i] = '0';
        }
        else
        {
            while (v > 0 && i > 0)
            {
                tmp[--i] = (char)('0' + (v % 10));
                v /= 10;
            }
        }
        PutStr(&tmp[i]);
    }

    DVoid PutU32Pad2(DUInt32 v)
    {
        PutChar((char)('0' + ((v / 10) % 10)));
        PutChar((char)('0' + (v % 10)));
    }
};

static DVoid _CopySafe(char* dst, DUInt32 cap, const char* src)
{
    if (cap == 0) return;
    if (src == NULL)
    {
        dst[0] = 0;
        return;
    }
    DUInt32 i = 0;
    while (src[i] != 0 && i + 1 < cap)
    {
        char c = src[i];
        if (c == '\r' || c == '\n') c = ' ';
        dst[i] = c;
        i++;
    }
    dst[i] = 0;
}

// 检查字符串是否包含敏感密钥字段名 (不区分大小写子串匹配), 若命中则整段脱敏为 "<redacted>"
static DBool _ContainsSensitiveKey(const char* s)
{
    if (s == NULL) return false;
    static const char* const kSensitive[] = { "mnemonic",      "privatekey", "private_key", "passphrase", "password",
                                              "secret",        "keyhex",     "seed",        "apikey",     "api_key",
                                              "\"key\"",       "token",      "pin_code",    "pin",        "bearer",
                                              "authorization", "cookie",     "accesskey",   "access_key", "xprv",
                                              "wif",           "keystore" };
    for (DUInt32 k = 0; k < (DUInt32)(sizeof(kSensitive) / sizeof(kSensitive[0])); ++k)
    {
        const char* pat = kSensitive[k];
        DUInt32 patLen = (DUInt32)DStdLib::strlen(pat);
        for (DUInt32 i = 0; s[i] != 0; ++i)
        {
            DBool match = true;
            for (DUInt32 j = 0; j < patLen; ++j)
            {
                char c = s[i + j];
                if (c == 0)
                {
                    match = false;
                    break;
                }
                if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
                if (c != pat[j])
                {
                    match = false;
                    break;
                }
            }
            if (match) return true;
        }
    }
    return false;
}

static DVoid _SanitizeDetail(char* dst, DUInt32 cap, const char* src)
{
    if (cap == 0) return;
    if (src == NULL || src[0] == 0)
    {
        dst[0] = 0;
        return;
    }
    if (_ContainsSensitiveKey(src))
    {
        _CopySafe(dst, cap, "{...<sensitive-fields-redacted>...}");
        return;
    }
    _CopySafe(dst, cap, src);
}

static CrashBuf g_crashBuf;
static CrashBuf g_diagBuf;

static DVoid _AppendBreadcrumbsToBuf(CrashBuf& b)
{
    b.PutStr("Breadcrumbs (recent actions before crash):\n");
    DInt32 total = DAtomLoad32(&g_bcWriteIdx);
    if (total <= 0)
    {
        b.PutStr("  <none>\n");
        return;
    }
    DInt32 start = (total > (DInt32)kMaxBreadcrumbs) ? (total - (DInt32)kMaxBreadcrumbs) : 0;
    for (DInt32 idx = start; idx < total; ++idx)
    {
        BreadcrumbSlot& slot = g_breadcrumbs[(DUInt32)idx % kMaxBreadcrumbs];
        DInt32 seqVal = DAtomLoad32(&slot.seq);
        if (seqVal <= 0) continue;
        b.PutStr("  [#");
        b.PutU64((DUInt64)seqVal);
        b.PutStr(" +");
        b.PutU64(slot.elapsedMs);
        b.PutStr("ms tid=");
        b.PutU64((DUInt64)slot.tid);
        b.PutStr("] [");
        b.PutStr(slot.category);
        b.PutStr("] ");
        b.PutStr(slot.action);
        if (slot.detail[0] != 0)
        {
            b.PutStr(": ");
            b.PutStr(slot.detail);
        }
        b.PutChar('\n');
    }
}

#if defined(BUILD_FOR_WINDOWS)

static const char* _WinExceptionName(DWORD code)
{
    switch (code)
    {
        case 0xC0000005UL:
            return "EXCEPTION_ACCESS_VIOLATION";
        case 0xC0000006UL:
            return "EXCEPTION_IN_PAGE_ERROR";
        case 0xC000001DUL:
            return "EXCEPTION_ILLEGAL_INSTRUCTION";
        case 0xC0000025UL:
            return "EXCEPTION_NONCONTINUABLE_EXCEPTION";
        case 0xC000008CUL:
            return "EXCEPTION_ARRAY_BOUNDS_EXCEEDED";
        case 0xC000008DUL:
            return "EXCEPTION_FLT_DENORMAL_OPERAND";
        case 0xC000008EUL:
            return "EXCEPTION_FLT_DIVIDE_BY_ZERO";
        case 0xC0000090UL:
            return "EXCEPTION_FLT_INVALID_OPERATION";
        case 0xC0000094UL:
            return "EXCEPTION_INT_DIVIDE_BY_ZERO";
        case 0xC0000095UL:
            return "EXCEPTION_INT_OVERFLOW";
        case 0xC0000096UL:
            return "EXCEPTION_PRIV_INSTRUCTION";
        case 0xC00000FDUL:
            return "EXCEPTION_STACK_OVERFLOW";
        case 0xC0000374UL:
            return "STATUS_HEAP_CORRUPTION";
        case 0xC0000409UL:
            return "STATUS_STACK_BUFFER_OVERRUN";
        case 0x80000003UL:
            return "EXCEPTION_BREAKPOINT";
        default:
            return "WINDOWS_SEH_EXCEPTION";
    }
}

static DBool _IsFatalVectoredException(DWORD code)
{
    switch (code)
    {
        // VEH (first-chance) 仅拦截绕过 SetUnhandledExceptionFilter 的不可恢复系统级损坏异常。
        // 常规 SEH 异常 (如 0xC0000005 ACCESS_VIOLATION, 0xC00000FD STACK_OVERFLOW 等) 交由
        // _UnhandledExceptionFilter 处理, 避免误拦截 IsBadReadPtr、V8/WebView2 JIT 探针或被业务
        // __try/__except 合法捕获的 first-chance 异常。
        case 0xC0000025UL:  // EXCEPTION_NONCONTINUABLE_EXCEPTION
        case 0xC0000374UL:  // STATUS_HEAP_CORRUPTION (绕过 UnhandledExceptionFilter, 必须在 VEH 拦截)
        case 0xC0000409UL:  // STATUS_STACK_BUFFER_OVERRUN (同上)
            return true;
        default:
            return false;
    }
}

static WCHAR g_modPathW[MAX_PATH] = { 0 };
static WCHAR g_diagModPathW[MAX_PATH] = { 0 };
static char g_modUtf8[256] = { 0 };
static char g_diagModUtf8[256] = { 0 };
static char g_modNameScratch[128] = { 0 };
static char g_diagModNameScratch[128] = { 0 };
static CONTEXT g_unwindCtx;
static void* g_unwindFrames[48] = { 0 };
static void* g_diagUnwindFrames[48] = { 0 };
static void* g_capFrames[48] = { 0 };
static void* g_diagCapFrames[48] = { 0 };
static WCHAR g_tsLogPathW[512] = { 0 };
static WCHAR g_tsDmpPathW[512] = { 0 };
static CrashPathBuf g_nameBuf;
static CrashPathBuf g_logPathUtf8;
static CrashPathBuf g_dmpPathUtf8;
static DbgSymbolInfo g_symInfo;
static DbgSymbolInfo g_diagSymInfo;
static DbgLineInfo64 g_lineInfo;
static DbgLineInfo64 g_diagLineInfo;

static DVoid _FormatModuleAndOffset(const void* addr, char* modNameOut, DUInt32 modCap, DUInt64* offsetOut,
                                    DBool isDiag)
{
    modNameOut[0] = 0;
    *offsetOut = 0;
    if (addr == NULL) return;
    HMODULE mod = NULL;
    if (!::GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                              (LPCWSTR)addr, &mod) ||
        mod == NULL)
    {
        _CopySafe(modNameOut, modCap, "<unknown>");
        return;
    }
    *offsetOut = (DUInt64)((const DByte*)addr - (const DByte*)mod);
    WCHAR* modPathW = isDiag ? g_diagModPathW : g_modPathW;
    char* modUtf8 = isDiag ? g_diagModUtf8 : g_modUtf8;
    modPathW[0] = 0;
    DWORD n = ::GetModuleFileNameW(mod, modPathW, MAX_PATH - 1);
    if (n == 0)
    {
        _CopySafe(modNameOut, modCap, "<module>");
        return;
    }
    // 仅取文件名部分提升可读性
    const WCHAR* base = modPathW;
    for (DWORD i = 0; i < n; ++i)
    {
        if (modPathW[i] == L'\\' || modPathW[i] == L'/') base = &modPathW[i + 1];
    }
    modUtf8[0] = 0;
    ::WideCharToMultiByte(CP_UTF8, 0, base, -1, modUtf8, 255, NULL, NULL);
    _CopySafe(modNameOut, modCap, modUtf8);
}

#if defined(_M_X64) || defined(__x86_64__)
// Windows no-CRT (/NODEFAULTLIB) 下不可使用 __try/__except (会引入 __C_specific_handler 外部符号),
// 统一使用 VirtualQuery 校验内存页已提交且可读 (支持跨页边界)。
static DBool _IsReadableRange(const void* addr, DSizeT len)
{
    if (addr == NULL || len == 0) return false;
    const DByte* cur = (const DByte*)addr;
    const DByte* end = cur + len;
    if (end < cur) return false;
    while (cur < end)
    {
        MEMORY_BASIC_INFORMATION mbi;
        if (::VirtualQuery(cur, &mbi, sizeof(mbi)) != sizeof(mbi)) return false;
        if (mbi.State != MEM_COMMIT) return false;
        const DWORD badProt = PAGE_NOACCESS | PAGE_GUARD;
        if ((mbi.Protect & badProt) != 0) return false;
        const DWORD okProt = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ |
                             PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
        if ((mbi.Protect & okProt) == 0) return false;
        const DByte* regionEnd = (const DByte*)mbi.BaseAddress + mbi.RegionSize;
        if (regionEnd <= cur) return false;
        cur = regionEnd;
    }
    return true;
}

static DBool _SafeReadU64(const void* addr, DWORD64* outVal)
{
    if (addr == NULL || outVal == NULL) return false;
    if (!_IsReadableRange(addr, sizeof(DWORD64)))
    {
        *outVal = 0;
        return false;
    }
    *outVal = *(const DWORD64*)addr;
    return true;
}

static DBool _SafeVirtualUnwindX64(DWORD64 imageBase, DWORD64 rip, PRUNTIME_FUNCTION fn, CONTEXT* ctx)
{
    if (fn == NULL || ctx == NULL) return false;
    if (ctx->Rsp < 0x10000 || (ctx->Rsp & 0x7) != 0) return false;
    if (!_IsReadableRange(fn, sizeof(RUNTIME_FUNCTION))) return false;
    if (!_IsReadableRange((const void*)(DSizeT)(imageBase + fn->UnwindData), 4)) return false;
    if (!_IsReadableRange((const void*)(DSizeT)ctx->Rsp, sizeof(DWORD64))) return false;
    PVOID handlerData = NULL;
    DWORD64 establisherFrame = 0;
    ::RtlVirtualUnwind(UNW_FLAG_NHANDLER, imageBase, rip, fn, ctx, &handlerData, &establisherFrame, NULL);
    return true;
}
#endif

// 从 CONTEXT 使用 PE .pdata 表进行零堆分配虚拟栈展开 (x64, 经 VirtualQuery 校验防损坏 RSP 二次崩溃)
static DInt32 _UnwindContextFramesX64(const CONTEXT* origCtx, void** outFrames, DInt32 maxFrames)
{
#if defined(_M_X64) || defined(__x86_64__)
    if (origCtx == NULL || outFrames == NULL || maxFrames <= 0) return 0;
    g_unwindCtx = *origCtx;
    DInt32 count = 0;
    for (DInt32 frame = 0; frame < maxFrames; ++frame)
    {
        if (g_unwindCtx.Rip == 0) break;
        outFrames[count++] = (void*)(DSizeT)g_unwindCtx.Rip;

        DWORD64 imageBase = 0;
        PRUNTIME_FUNCTION fn = ::RtlLookupFunctionEntry(g_unwindCtx.Rip, &imageBase, NULL);
        if (fn == NULL)
        {
            if (g_unwindCtx.Rsp < 0x10000 || (g_unwindCtx.Rsp & 0x7) != 0) break;
            DWORD64 nextRip = 0;
            if (!_SafeReadU64((const void*)(DSizeT)g_unwindCtx.Rsp, &nextRip)) break;
            g_unwindCtx.Rip = nextRip;
            g_unwindCtx.Rsp += 8;
        }
        else
        {
            DWORD64 prevRsp = g_unwindCtx.Rsp;
            if (!_SafeVirtualUnwindX64(imageBase, g_unwindCtx.Rip, fn, &g_unwindCtx)) break;
            if (g_unwindCtx.Rsp < prevRsp) break;
        }
    }
    return count;
#else
    (void)origCtx;
    (void)outFrames;
    (void)maxFrames;
    return 0;
#endif
}

static DVoid _WriteRawHandle(HANDLE h, const char* data, DUInt32 len)
{
    if (h == NULL || h == INVALID_HANDLE_VALUE || data == NULL || len == 0) return;
    DWORD written = 0;
    ::WriteFile(h, data, (DWORD)len, &written, NULL);
}

static DVoid _WriteWinCrashReport(EXCEPTION_POINTERS* ep, const char* manualReason, DBool isDiagnosticSnapshot)
{
    SYSTEMTIME st;
    ::GetLocalTime(&st);
    DWORD pid = ::GetCurrentProcessId();
    DWORD tid = ::GetCurrentThreadId();

    // 先创建目标日志文件句柄 (保证即便后续栈展开异常, 核心头与面包屑也已安全落盘)
    g_tsLogPathW[0] = 0;
    g_tsDmpPathW[0] = 0;
    if (!isDiagnosticSnapshot && g_crashDirW[0] != 0)
    {
        ::CreateDirectoryW(g_crashDirW, NULL);
        g_nameBuf.Reset();
        g_nameBuf.PutStr(g_crashDir);
        g_nameBuf.PutStr("/crash-");
        g_nameBuf.PutU64((DUInt64)st.wYear);
        g_nameBuf.PutU32Pad2(st.wMonth);
        g_nameBuf.PutU32Pad2(st.wDay);
        g_nameBuf.PutChar('-');
        g_nameBuf.PutU32Pad2(st.wHour);
        g_nameBuf.PutU32Pad2(st.wMinute);
        g_nameBuf.PutU32Pad2(st.wSecond);
        g_nameBuf.PutChar('-');
        g_nameBuf.PutU64((DUInt64)pid);

        g_logPathUtf8 = g_nameBuf;
        g_logPathUtf8.PutStr(".log");
        ::MultiByteToWideChar(CP_UTF8, 0, g_logPathUtf8.data, -1, g_tsLogPathW, 511);

        g_dmpPathUtf8 = g_nameBuf;
        g_dmpPathUtf8.PutStr(".dmp");
        ::MultiByteToWideChar(CP_UTF8, 0, g_dmpPathUtf8.data, -1, g_tsDmpPathW, 511);
    }

    const WCHAR* primaryPathW = isDiagnosticSnapshot ? g_diagCrashPathW : g_latestCrashPathW;
    HANDLE hLatest = INVALID_HANDLE_VALUE;
    if (primaryPathW[0] != 0)
    {
        hLatest = ::CreateFileW(primaryPathW, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS,
                                FILE_ATTRIBUTE_NORMAL, NULL);
    }
    HANDLE hArchive = INVALID_HANDLE_VALUE;
    if (!isDiagnosticSnapshot && g_tsLogPathW[0] != 0)
    {
        hArchive = ::CreateFileW(g_tsLogPathW, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS,
                                 FILE_ATTRIBUTE_NORMAL, NULL);
    }
    HANDLE hErr = (!isDiagnosticSnapshot && ep != NULL) ? ::GetStdHandle(STD_ERROR_HANDLE) : INVALID_HANDLE_VALUE;

    CrashBuf& outBuf = isDiagnosticSnapshot ? g_diagBuf : g_crashBuf;
    void** unwindFrames = isDiagnosticSnapshot ? g_diagUnwindFrames : g_unwindFrames;
    void** capFrames = isDiagnosticSnapshot ? g_diagCapFrames : g_capFrames;
    char* modNameScratch = isDiagnosticSnapshot ? g_diagModNameScratch : g_modNameScratch;
    DbgSymbolInfo& symInfo = isDiagnosticSnapshot ? g_diagSymInfo : g_symInfo;
    DbgLineInfo64& lineInfo = isDiagnosticSnapshot ? g_diagLineInfo : g_lineInfo;

    outBuf.Reset();
    outBuf.PutStr("================================================================================\n");
    outBuf.PutStr("BTCWit Wallet Crash Diagnostic Report (LPCrash)\n");
    outBuf.PutStr("================================================================================\n");
    outBuf.PutStr("App        : ");
    outBuf.PutStr(g_appName);
    outBuf.PutChar('\n');
    outBuf.PutStr("Timestamp  : ");
    outBuf.PutU64((DUInt64)st.wYear);
    outBuf.PutChar('-');
    outBuf.PutU32Pad2(st.wMonth);
    outBuf.PutChar('-');
    outBuf.PutU32Pad2(st.wDay);
    outBuf.PutChar(' ');
    outBuf.PutU32Pad2(st.wHour);
    outBuf.PutChar(':');
    outBuf.PutU32Pad2(st.wMinute);
    outBuf.PutChar(':');
    outBuf.PutU32Pad2(st.wSecond);
    outBuf.PutChar('\n');
    outBuf.PutStr("Process ID : ");
    outBuf.PutU64((DUInt64)pid);
    outBuf.PutStr(" (Thread ID: ");
    outBuf.PutU64((DUInt64)tid);
    outBuf.PutStr(")\n");

    if (manualReason != NULL && manualReason[0] != 0)
    {
        outBuf.PutStr("Reason     : ");
        outBuf.PutStr(manualReason);
        outBuf.PutChar('\n');
    }

    if (ep != NULL && ep->ExceptionRecord != NULL)
    {
        DWORD code = ep->ExceptionRecord->ExceptionCode;
        const void* excAddr = ep->ExceptionRecord->ExceptionAddress;

        outBuf.PutStr("Exception  : ");
        outBuf.PutHex32((DUInt32)code);
        outBuf.PutStr(" (");
        outBuf.PutStr(_WinExceptionName(code));
        outBuf.PutStr(")\n");
        outBuf.PutStr("Fault Addr : ");
        outBuf.PutHex64((DUInt64)(DSizeT)excAddr, 16);
        outBuf.PutChar('\n');

        if (code == 0xC0000005UL && ep->ExceptionRecord->NumberParameters >= 2)
        {
            ULONG_PTR rw = ep->ExceptionRecord->ExceptionInformation[0];
            ULONG_PTR targetAddr = ep->ExceptionRecord->ExceptionInformation[1];
            outBuf.PutStr("Access Viol: ");
            outBuf.PutStr(rw == 0 ? "READ from " : (rw == 1 ? "WRITE to " : "EXECUTE at "));
            outBuf.PutHex64((DUInt64)targetAddr, 16);
            outBuf.PutChar('\n');
        }
    }

#if defined(_M_X64) || defined(__x86_64__)
    if (ep != NULL && ep->ContextRecord != NULL)
    {
        const CONTEXT* c = ep->ContextRecord;
        outBuf.PutStr("Registers  :\n");
        outBuf.PutStr("  RIP=");
        outBuf.PutHex64(c->Rip, 16);
        outBuf.PutStr(" RSP=");
        outBuf.PutHex64(c->Rsp, 16);
        outBuf.PutStr(" RBP=");
        outBuf.PutHex64(c->Rbp, 16);
        outBuf.PutChar('\n');
        outBuf.PutStr("  RAX=");
        outBuf.PutHex64(c->Rax, 16);
        outBuf.PutStr(" RBX=");
        outBuf.PutHex64(c->Rbx, 16);
        outBuf.PutStr(" RCX=");
        outBuf.PutHex64(c->Rcx, 16);
        outBuf.PutStr(" RDX=");
        outBuf.PutHex64(c->Rdx, 16);
        outBuf.PutChar('\n');
        outBuf.PutStr("  RSI=");
        outBuf.PutHex64(c->Rsi, 16);
        outBuf.PutStr(" RDI=");
        outBuf.PutHex64(c->Rdi, 16);
        outBuf.PutStr(" R8 =");
        outBuf.PutHex64(c->R8, 16);
        outBuf.PutStr(" R9 =");
        outBuf.PutHex64(c->R9, 16);
        outBuf.PutChar('\n');
    }
#elif defined(_M_ARM64) || defined(__aarch64__)
    if (ep != NULL && ep->ContextRecord != NULL)
    {
        const CONTEXT* c = ep->ContextRecord;
        outBuf.PutStr("Registers  :\n");
        outBuf.PutStr("  PC =");
        outBuf.PutHex64(c->Pc, 16);
        outBuf.PutStr(" SP =");
        outBuf.PutHex64(c->Sp, 16);
        outBuf.PutStr(" FP =");
        outBuf.PutHex64(c->Fp, 16);
        outBuf.PutStr(" LR =");
        outBuf.PutHex64(c->Lr, 16);
        outBuf.PutChar('\n');
        outBuf.PutStr("  X0 =");
        outBuf.PutHex64(c->X0, 16);
        outBuf.PutStr(" X1 =");
        outBuf.PutHex64(c->X1, 16);
        outBuf.PutStr(" X2 =");
        outBuf.PutHex64(c->X2, 16);
        outBuf.PutStr(" X3 =");
        outBuf.PutHex64(c->X3, 16);
        outBuf.PutChar('\n');
    }
#endif

    outBuf.PutChar('\n');
    _AppendBreadcrumbsToBuf(outBuf);
    outBuf.PutChar('\n');

    // 先把核心崩溃头 + 寄存器 + 面包屑落盘并 Flush (在任何栈展开读取之前完成)
    _WriteRawHandle(hLatest, outBuf.data, outBuf.len);
    if (hLatest != INVALID_HANDLE_VALUE) ::FlushFileBuffers(hLatest);
    _WriteRawHandle(hArchive, outBuf.data, outBuf.len);
    if (hArchive != INVALID_HANDLE_VALUE) ::FlushFileBuffers(hArchive);
    _WriteRawHandle(hErr, outBuf.data, outBuf.len);

    // 第一阶段: 零堆分配受保护栈回溯 (优先从 ContextRecord 展开, 再补充 RtlCaptureStackBackTrace)
    DInt32 nFrames = 0;
    if (ep != NULL && ep->ContextRecord != NULL)
    {
        nFrames = _UnwindContextFramesX64(ep->ContextRecord, unwindFrames, 48);
    }
    USHORT nCap = ::RtlCaptureStackBackTrace(0, 48, capFrames, NULL);
    if (nFrames < 4 && nCap > 0)
    {
        nFrames = (DInt32)nCap;
        for (DInt32 i = 0; i < nFrames; ++i)
            unwindFrames[i] = capFrames[i];
    }

    DUInt32 stage1Start = outBuf.len;
    if (ep != NULL && ep->ExceptionRecord != NULL)
    {
        DUInt64 faultModOff = 0;
        _FormatModuleAndOffset(ep->ExceptionRecord->ExceptionAddress, modNameScratch, 128, &faultModOff,
                               isDiagnosticSnapshot);
        outBuf.PutStr("Fault Mod  : ");
        outBuf.PutStr(modNameScratch);
        outBuf.PutChar('+');
        outBuf.PutHex64(faultModOff, 1);
        outBuf.PutChar('\n');
    }
    outBuf.PutStr("Stack Trace (Module + RVA):\n");
    for (DInt32 i = 0; i < nFrames; ++i)
    {
        DUInt64 modOff = 0;
        _FormatModuleAndOffset(unwindFrames[i], modNameScratch, 128, &modOff, isDiagnosticSnapshot);
        outBuf.PutStr("  #");
        outBuf.PutU32Pad2((DUInt32)i);
        outBuf.PutChar(' ');
        outBuf.PutHex64((DUInt64)(DSizeT)unwindFrames[i], 16);
        outBuf.PutStr(" (");
        outBuf.PutStr(modNameScratch);
        outBuf.PutChar('+');
        outBuf.PutHex64(modOff, 1);
        outBuf.PutStr(")\n");
    }
    _WriteRawHandle(hLatest, outBuf.data + stage1Start, outBuf.len - stage1Start);
    if (hLatest != INVALID_HANDLE_VALUE) ::FlushFileBuffers(hLatest);
    _WriteRawHandle(hArchive, outBuf.data + stage1Start, outBuf.len - stage1Start);
    if (hArchive != INVALID_HANDLE_VALUE) ::FlushFileBuffers(hArchive);
    _WriteRawHandle(hErr, outBuf.data + stage1Start, outBuf.len - stage1Start);

    // 第二阶段: 第一阶段已安全落盘并 Flush, 此处尽力追加符号表解析 (函数名 + 源码行号) 与 Minidump
    // 堆损坏 (0xC0000374) / 栈溢出 (0xC00000FD) 状态下禁止调用 dbghelp (内部会分配堆或耗尽栈)。
    DWORD stage2ExcCode = (ep != NULL && ep->ExceptionRecord != NULL) ? ep->ExceptionRecord->ExceptionCode : 0UL;
    DBool unsafeForStage2 = (stage2ExcCode == 0xC0000374UL || stage2ExcCode == 0xC00000FDUL);
    DUInt32 stage2Start = outBuf.len;
    if (!unsafeForStage2 && g_symReady && g_pSymFromAddr != NULL)
    {
        outBuf.PutStr("\nSymbolic Stack Trace:\n");
        HANDLE hProc = ::GetCurrentProcess();
        for (DInt32 i = 0; i < nFrames; ++i)
        {
            DWORD64 addr = (DWORD64)(DSizeT)unwindFrames[i];
            DStdLib::memset(&symInfo, 0, sizeof(symInfo));
            symInfo.SizeOfStruct = sizeof(DbgSymbolInfo) - sizeof(symInfo.Name);
            symInfo.MaxNameLen = 255;
            DWORD64 disp = 0;

            outBuf.PutStr("  #");
            outBuf.PutU32Pad2((DUInt32)i);
            outBuf.PutChar(' ');
            if (g_pSymFromAddr(hProc, addr, &disp, &symInfo))
            {
                outBuf.PutStr(symInfo.Name);
                outBuf.PutChar('+');
                outBuf.PutHex64((DUInt64)disp, 1);
            }
            else
            {
                outBuf.PutHex64((DUInt64)addr, 16);
            }

            if (g_pSymGetLineFromAddr64 != NULL)
            {
                DStdLib::memset(&lineInfo, 0, sizeof(lineInfo));
                lineInfo.SizeOfStruct = sizeof(lineInfo);
                DWORD lineDisp = 0;
                if (g_pSymGetLineFromAddr64(hProc, addr, &lineDisp, &lineInfo) && lineInfo.FileName != NULL)
                {
                    outBuf.PutStr(" [");
                    outBuf.PutStr(lineInfo.FileName);
                    outBuf.PutChar(':');
                    outBuf.PutU64((DUInt64)lineInfo.LineNumber);
                    outBuf.PutChar(']');
                }
            }
            outBuf.PutChar('\n');
        }
        outBuf.PutStr("================================================================================\n");
        _WriteRawHandle(hLatest, outBuf.data + stage2Start, outBuf.len - stage2Start);
        if (hLatest != INVALID_HANDLE_VALUE) ::FlushFileBuffers(hLatest);
        _WriteRawHandle(hArchive, outBuf.data + stage2Start, outBuf.len - stage2Start);
        if (hArchive != INVALID_HANDLE_VALUE) ::FlushFileBuffers(hArchive);
        _WriteRawHandle(hErr, outBuf.data + stage2Start, outBuf.len - stage2Start);
    }
    else
    {
        const char* footer = "================================================================================\n";
        outBuf.PutStr(footer);
        DUInt32 flen = (DUInt32)DStdLib::strlen(footer);
        _WriteRawHandle(hLatest, footer, flen);
        if (hLatest != INVALID_HANDLE_VALUE) ::FlushFileBuffers(hLatest);
        _WriteRawHandle(hArchive, footer, flen);
        if (hArchive != INVALID_HANDLE_VALUE) ::FlushFileBuffers(hArchive);
        _WriteRawHandle(hErr, footer, flen);
    }

    if (hLatest != INVALID_HANDLE_VALUE) ::CloseHandle(hLatest);
    if (hArchive != INVALID_HANDLE_VALUE) ::CloseHandle(hArchive);

    if (!unsafeForStage2 && !isDiagnosticSnapshot && DAtomLoad32(&g_minidumpEnabled) != 0 && ep != NULL &&
        g_pMiniDumpWriteDump != NULL && g_tsDmpPathW[0] != 0)
    {
        HANDLE hDmp = ::CreateFileW(g_tsDmpPathW, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS,
                                    FILE_ATTRIBUTE_NORMAL, NULL);
        if (hDmp != INVALID_HANDLE_VALUE)
        {
            DbgMinidumpExceptionInfo mei;
            mei.ThreadId = tid;
            mei.ExceptionPointers = ep;
            mei.ClientPointers = FALSE;
            // MiniDumpNormal = 0x00000000
            g_pMiniDumpWriteDump(::GetCurrentProcess(), pid, hDmp, 0, &mei, NULL, NULL);
            ::FlushFileBuffers(hDmp);
            ::CloseHandle(hDmp);
        }
    }
}

static LONG WINAPI _VectoredExceptionHandler(EXCEPTION_POINTERS* ep)
{
    if (ep == NULL || ep->ExceptionRecord == NULL) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (!_IsFatalVectoredException(code)) return EXCEPTION_CONTINUE_SEARCH;

    DInt32 expected = 0;
    if (DAtomCmpXchg32(&g_inCrash, &expected, 1))
    {
        _WriteWinCrashReport(ep, NULL, false);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static LONG WINAPI _UnhandledExceptionFilter(EXCEPTION_POINTERS* ep)
{
    DInt32 expected = 0;
    if (DAtomCmpXchg32(&g_inCrash, &expected, 1))
    {
        _WriteWinCrashReport(ep, NULL, false);
    }
    if (g_prevUef != NULL) return g_prevUef(ep);
    return EXCEPTION_EXECUTE_HANDLER;
}

#else  // !BUILD_FOR_WINDOWS

static DVoid* g_posixFrames[32] = { 0 };
static DVoid* g_diagPosixFrames[32] = { 0 };
static unsigned char g_sigAltStackBuf[65536] = { 0 };
static DBool g_sigAltStackInstalled = false;

static DVoid _WritePosixOrGenericReport(DInt32 sig, const char* manualReason, DBool isDiagnosticSnapshot)
{
    CrashBuf& outBuf = isDiagnosticSnapshot ? g_diagBuf : g_crashBuf;
    DVoid** frames = isDiagnosticSnapshot ? g_diagPosixFrames : g_posixFrames;
    outBuf.Reset();
    outBuf.PutStr("================================================================================\n");
    outBuf.PutStr("BTCWit Wallet Crash Diagnostic Report (LPCrash)\n");
    outBuf.PutStr("================================================================================\n");
    outBuf.PutStr("App        : ");
    outBuf.PutStr(g_appName);
    outBuf.PutChar('\n');
    outBuf.PutStr("Process ID : ");
    outBuf.PutU64((DUInt64)DProcess::GetPID());
    outBuf.PutStr(" (Thread ID: ");
    outBuf.PutU64((DUInt64)DThread::GetCurThreadID());
    outBuf.PutStr(")\n");
    if (sig != 0)
    {
        outBuf.PutStr("Signal     : ");
        outBuf.PutU64((DUInt64)(DUInt32)sig);
        outBuf.PutChar('\n');
    }
    if (manualReason != NULL && manualReason[0] != 0)
    {
        outBuf.PutStr("Reason     : ");
        outBuf.PutStr(manualReason);
        outBuf.PutChar('\n');
    }
    outBuf.PutChar('\n');
    _AppendBreadcrumbsToBuf(outBuf);

    const char* outPath = isDiagnosticSnapshot ? g_diagCrashPath : g_latestCrashPath;
    DInt32 fd = -1;
    if (outPath[0] != 0)
    {
        fd = DBaseAPI::FileOpenRW(outPath, D_FILE_WRONLY | D_FILE_CREAT | D_FILE_TRUNC);
        if (fd >= 0)
        {
            DBaseAPI::FileWriteRaw(fd, outBuf.data, outBuf.len);
            DBaseAPI::FileSync(fd);
        }
    }

    DInt32 errFd = (!isDiagnosticSnapshot && sig != 0) ? DBaseAPI::GetStderrFd() : -1;
    if (errFd >= 0)
    {
        DBaseAPI::FileWriteRaw(errFd, outBuf.data, outBuf.len);
    }

    DUInt32 stage1Start = outBuf.len;
    outBuf.PutStr("\nBacktrace:\n");
    DInt32 n = DBaseAPI::CaptureBacktrace(frames, 32);
    for (DInt32 i = 0; i < n; ++i)
    {
        outBuf.PutStr("  #");
        outBuf.PutU32Pad2((DUInt32)i);
        outBuf.PutChar(' ');
        outBuf.PutHex64((DUInt64)(DSizeT)frames[i], 16);
        outBuf.PutChar('\n');
    }
    outBuf.PutStr("================================================================================\n");

    if (errFd >= 0)
    {
        DBaseAPI::FileWriteRaw(errFd, outBuf.data + stage1Start, outBuf.len - stage1Start);
        if (n > 0) DBaseAPI::DumpBacktraceToFd(errFd, frames, n);
    }

    if (fd >= 0)
    {
        DBaseAPI::FileWriteRaw(fd, outBuf.data + stage1Start, outBuf.len - stage1Start);
        if (n > 0) DBaseAPI::DumpBacktraceToFd(fd, frames, n);
        DBaseAPI::FileSync(fd);
        DBaseAPI::FileCloseFd(fd);
    }
}

#endif  // BUILD_FOR_WINDOWS

static DVoid _SignalCrashHandler(DInt32 sig)
{
    DInt32 expected = 0;
    if (DAtomCmpXchg32(&g_inCrash, &expected, 1))
    {
#if defined(BUILD_FOR_WINDOWS)
        _WriteWinCrashReport(NULL, "Fatal signal (SIGABRT/SIGSEGV/SIGFPE/SIGILL)", false);
#else
        _WritePosixOrGenericReport(sig, NULL, false);
#endif
    }
    DBaseAPI::signal_register(sig, (DBaseAPI::DSignalHandler)0);
    DBaseAPI::raise_signal(sig);
}

}  // namespace

// ============================================================================
// LPCrash 公开接口实现
// ============================================================================

DVoid LPCrash::Install(DCStr appName, DCStr dataDirName)
{
    if (appName != NULL && appName[0] != 0)
    {
        _CopySafe(g_appName, sizeof(g_appName), appName);
    }

    DStringA baseDir;
    if (dataDirName != NULL && dataDirName[0] != 0)
    {
        baseDir = DPath::Join(DPath::GetAppDataDir(), DStringA(dataDirName));
        DFileMgr::MakeDir(baseDir.GetStr());
    }
    else
    {
        baseDir = DPath::GetExeDir();
        if (baseDir.IsEmpty()) baseDir = DStringA(".");
    }

    DStringA crashDir = DPath::Join(baseDir, DStringA("crashes"));
    DFileMgr::MakeDir(crashDir.GetStr());
    DStringA latestPath = DPath::Join(baseDir, DStringA("crash_latest.log"));
    DStringA diagPath = DPath::Join(baseDir, DStringA("diagnostic_latest.log"));

    _CopySafe(g_crashDir, sizeof(g_crashDir), crashDir.GetStr());
    _CopySafe(g_latestCrashPath, sizeof(g_latestCrashPath), latestPath.GetStr());
    _CopySafe(g_diagCrashPath, sizeof(g_diagCrashPath), diagPath.GetStr());

#if defined(BUILD_FOR_WINDOWS)
    ::MultiByteToWideChar(CP_UTF8, 0, g_crashDir, -1, g_crashDirW, 511);
    ::MultiByteToWideChar(CP_UTF8, 0, g_latestCrashPath, -1, g_latestCrashPathW, 511);
    ::MultiByteToWideChar(CP_UTF8, 0, g_diagCrashPath, -1, g_diagCrashPathW, 511);
#endif

    // 检查是否存在上一次会话遗留的崩溃报告
    g_hasPrevCrash = false;
    g_prevCrashReport[0] = 0;
    g_prevCrashPath[0] = 0;
    DStringA prev = LPStore::ReadTextFile(latestPath, (DUInt32)(sizeof(g_prevCrashReport) - 1));
    if (!prev.IsEmpty())
    {
        g_hasPrevCrash = true;
        DUInt32 copyLen = (DUInt32)prev.GetDataLength();
        if (copyLen >= (DUInt32)sizeof(g_prevCrashReport))
        {
            copyLen = (DUInt32)sizeof(g_prevCrashReport) - 1;
        }
        DStdLib::memcpy(g_prevCrashReport, prev.GetStr(), copyLen);
        g_prevCrashReport[copyLen] = 0;
        _CopySafe(g_prevCrashPath, sizeof(g_prevCrashPath), latestPath.GetStr());
    }

    g_installMonoMs = DBaseAPI::MonotonicMs();
    DAtomStore32(&g_inCrash, 0);
    DAtomStore32(&g_inDiagReport, 0);
    DAtomStore32(&g_bcWriteIdx, 0);
    DStdLib::memset(g_breadcrumbs, 0, sizeof(g_breadcrumbs));

    // 预热栈回溯机制, 避免 POSIX 下信号处理器内首次调用 backtrace() 触发动态库懒加载
    void* warmFrame[4] = { NULL, NULL, NULL, NULL };
    (void)DBaseAPI::CaptureBacktrace(warmFrame, 4);

    // 自动接入 DCrashHandler 的全局面包屑钩子 (使 DWebView::_OnMessage 等自动记录轨迹)
    DCrashHandler::SetBreadcrumbHook(static_cast<DCrashHandler::BreadcrumbHookFn>(&LPCrash::RecordBreadcrumb));
    RecordBreadcrumb("init", "LPCrash::Install", g_appName);

#if defined(BUILD_FOR_WINDOWS)
    ULONG stackGuarantee = 32768UL;
    (void)::SetThreadStackGuarantee(&stackGuarantee);
    _InitDbgHelpOnce();
    if (g_vehHandle == NULL)
    {
        g_vehHandle = ::AddVectoredExceptionHandler(1, _VectoredExceptionHandler);
    }
    g_prevUef = ::SetUnhandledExceptionFilter(_UnhandledExceptionFilter);

    DBaseAPI::signal_register(DBaseAPI::D_SIGSEGV, _SignalCrashHandler);
    DBaseAPI::signal_register(DBaseAPI::D_SIGABRT, _SignalCrashHandler);
    DBaseAPI::signal_register(DBaseAPI::D_SIGFPE, _SignalCrashHandler);
    DBaseAPI::signal_register(DBaseAPI::D_SIGILL, _SignalCrashHandler);
#else
    // 安装独立信号备用栈 (sigaltstack) + SA_ONSTACK, 确保栈溢出 SIGSEGV 也能安全取证
    stack_t ss;
    DStdLib::memset(&ss, 0, sizeof(ss));
    ss.ss_sp = g_sigAltStackBuf;
    ss.ss_size = sizeof(g_sigAltStackBuf);
    ss.ss_flags = 0;
    if (::sigaltstack(&ss, NULL) == 0)
    {
        g_sigAltStackInstalled = true;
    }

    struct sigaction sa;
    DStdLib::memset(&sa, 0, sizeof(sa));
    sa.sa_handler = _SignalCrashHandler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_ONSTACK | SA_RESETHAND;
    (void)::sigaction(SIGSEGV, &sa, NULL);
    (void)::sigaction(SIGABRT, &sa, NULL);
    (void)::sigaction(SIGFPE, &sa, NULL);
    (void)::sigaction(SIGILL, &sa, NULL);
#endif

    DAtomStore32(&g_installed, 1);
}

DVoid LPCrash::Uninstall()
{
    if (DAtomLoad32(&g_installed) == 0) return;

    DCrashHandler::SetBreadcrumbHook(NULL);
#if defined(BUILD_FOR_WINDOWS)
    DBaseAPI::signal_register(DBaseAPI::D_SIGSEGV, (DBaseAPI::DSignalHandler)0);
    DBaseAPI::signal_register(DBaseAPI::D_SIGABRT, (DBaseAPI::DSignalHandler)0);
    DBaseAPI::signal_register(DBaseAPI::D_SIGFPE, (DBaseAPI::DSignalHandler)0);
    DBaseAPI::signal_register(DBaseAPI::D_SIGILL, (DBaseAPI::DSignalHandler)0);

    if (g_vehHandle != NULL)
    {
        ::RemoveVectoredExceptionHandler(g_vehHandle);
        g_vehHandle = NULL;
    }
    ::SetUnhandledExceptionFilter(g_prevUef);
    g_prevUef = NULL;
#else
    struct sigaction sa;
    DStdLib::memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_DFL;
    sigemptyset(&sa.sa_mask);
    (void)::sigaction(SIGSEGV, &sa, NULL);
    (void)::sigaction(SIGABRT, &sa, NULL);
    (void)::sigaction(SIGFPE, &sa, NULL);
    (void)::sigaction(SIGILL, &sa, NULL);

    if (g_sigAltStackInstalled)
    {
        stack_t ss;
        DStdLib::memset(&ss, 0, sizeof(ss));
        ss.ss_flags = SS_DISABLE;
        (void)::sigaltstack(&ss, NULL);
        g_sigAltStackInstalled = false;
    }
#endif

    DAtomStore32(&g_installed, 0);
    DAtomStore32(&g_inCrash, 0);
    DAtomStore32(&g_inDiagReport, 0);
}

DBool LPCrash::IsInstalled()
{
    return DAtomLoad32(&g_installed) != 0;
}

DVoid LPCrash::SetMinidumpEnabled(DBool enabled)
{
    DAtomStore32(&g_minidumpEnabled, enabled ? 1 : 0);
}

DBool LPCrash::IsMinidumpEnabled()
{
    return DAtomLoad32(&g_minidumpEnabled) != 0;
}

DVoid LPCrash::RecordBreadcrumb(DCStr category, DCStr message)
{
    RecordBreadcrumb(category, message, NULL);
}

DVoid LPCrash::RecordBreadcrumb(DCStr category, DCStr action, DCStr detail)
{
    if (action == NULL || action[0] == 0) return;
    DInt32 idx = DAtomFetchAdd32(&g_bcWriteIdx, 1);
    BreadcrumbSlot& slot = g_breadcrumbs[(DUInt32)idx % kMaxBreadcrumbs];
    DAtomStore32(&slot.seq, 0);
    slot.tid = DThread::GetCurThreadID();
    DUInt64 nowMs = DBaseAPI::MonotonicMs();
    slot.elapsedMs = (nowMs >= g_installMonoMs) ? (nowMs - g_installMonoMs) : 0;
    slot.timestampMs = (DInt64)nowMs;
    _CopySafe(slot.category, sizeof(slot.category), (category != NULL && category[0] != 0) ? category : "app");
    _SanitizeDetail(slot.action, sizeof(slot.action), action);
    _SanitizeDetail(slot.detail, sizeof(slot.detail), detail);
    if (slot.detail[0] != 0)
    {
        char combined[128];
        DUInt32 pos = 0;
        for (DUInt32 i = 0; slot.action[i] != 0 && pos + 1u < sizeof(combined); ++i)
        {
            combined[pos++] = slot.action[i];
        }
        if (pos + 2u < sizeof(combined))
        {
            combined[pos++] = ':';
            combined[pos++] = ' ';
        }
        for (DUInt32 i = 0; slot.detail[i] != 0 && pos + 1u < sizeof(combined); ++i)
        {
            combined[pos++] = slot.detail[i];
        }
        combined[pos] = 0;
        _CopySafe(slot.message, sizeof(slot.message), combined);
    }
    else
    {
        _SanitizeDetail(slot.message, sizeof(slot.message), action);
    }
    DAtomStore32(&slot.seq, idx + 1);
}

DVoid LPCrash::SetBreadcrumb(DCStr action, DCStr detail)
{
    RecordBreadcrumb("app", action, detail);
}

DVoid LPCrash::ClearBreadcrumbs()
{
    DAtomStore32(&g_bcWriteIdx, 0);
    DStdLib::memset(g_breadcrumbs, 0, sizeof(g_breadcrumbs));
}

DInt32 LPCrash::GetBreadcrumbCount()
{
    DInt32 total = DAtomLoad32(&g_bcWriteIdx);
    if (total <= 0) return 0;
    return (total > (DInt32)kMaxBreadcrumbs) ? (DInt32)kMaxBreadcrumbs : total;
}

DStringA LPCrash::FormatBreadcrumbsJson()
{
    DStringA out = "[";
    DInt32 total = DAtomLoad32(&g_bcWriteIdx);
    if (total > 0)
    {
        DInt32 start = (total > (DInt32)kMaxBreadcrumbs) ? (total - (DInt32)kMaxBreadcrumbs) : 0;
        DBool first = true;
        for (DInt32 idx = start; idx < total; ++idx)
        {
            BreadcrumbSlot& slot = g_breadcrumbs[(DUInt32)idx % kMaxBreadcrumbs];
            DInt64 tsMs = 0;
            char catBuf[sizeof(slot.category)];
            char msgBuf[sizeof(slot.message)];
            DBool snapped = false;
            for (DInt32 attempt = 0; attempt < 4; ++attempt)
            {
                DInt32 seq1 = DAtomLoad32(&slot.seq);
                if (seq1 <= 0) break;
                tsMs = slot.timestampMs;
                DStdLib::memcpy(catBuf, slot.category, sizeof(catBuf));
                DStdLib::memcpy(msgBuf, slot.message, sizeof(msgBuf));
                catBuf[sizeof(catBuf) - 1] = 0;
                msgBuf[sizeof(msgBuf) - 1] = 0;
                DInt32 seq2 = DAtomLoad32(&slot.seq);
                if (seq1 == seq2 && seq2 > 0)
                {
                    snapped = true;
                    break;
                }
            }
            if (!snapped) continue;
            if (!first) out += ",";
            first = false;
            out += "{\"timestampMs\":";
            out += HAJson::Num(tsMs);
            out += ",\"category\":\"";
            out += HAJson::Esc(catBuf);
            out += "\",\"message\":\"";
            out += HAJson::Esc(msgBuf);
            out += "\"}";
        }
    }
    out += "]";
    return out;
}

DStringA LPCrash::WriteReportNow(DCStr reason)
{
    DStringA memCopy;
    DInt32 expected = 0;
    if (DAtomCmpXchg32(&g_inDiagReport, &expected, 1))
    {
#if defined(BUILD_FOR_WINDOWS)
        _WriteWinCrashReport(NULL, reason != NULL ? reason : "Manual diagnostic snapshot", true);
#else
        _WritePosixOrGenericReport(0, reason != NULL ? reason : "Manual diagnostic snapshot", true);
#endif
        memCopy = DStringA(g_diagBuf.data);
        DAtomStore32(&g_inDiagReport, 0);
    }
    if (g_diagCrashPath[0] != 0)
    {
        DStringA fromDisk = LPStore::ReadTextFile(DStringA(g_diagCrashPath), 256 * 1024);
        if (!fromDisk.IsEmpty()) return fromDisk;
    }
    return memCopy;
}

DStringA LPCrash::CrashDir()
{
    return DStringA(g_crashDir);
}

DStringA LPCrash::LatestCrashPath()
{
    return DStringA(g_latestCrashPath);
}

DBool LPCrash::HasPreviousCrash()
{
    return g_hasPrevCrash;
}

DStringA LPCrash::GetPreviousCrashReport()
{
    return DStringA(g_prevCrashReport);
}

DStringA LPCrash::GetPreviousCrashPath()
{
    return DStringA(g_prevCrashPath);
}

DVoid LPCrash::ClearPreviousCrash()
{
    g_hasPrevCrash = false;
    g_prevCrashReport[0] = 0;
    g_prevCrashPath[0] = 0;
    if (g_latestCrashPath[0] != 0)
    {
        DFileMgr::DelFile(g_latestCrashPath);
    }
}

DStringA LPCrash::BuildStatusJson()
{
    DStringA out = "{\"installed\":";
    out += IsInstalled() ? "true" : "false";
    out += ",\"hasCrash\":";
    out += g_hasPrevCrash ? "true" : "false";
    out += ",\"app\":\"";
    out += HAJson::Esc(g_appName);
    out += "\",\"crashDir\":\"";
    out += HAJson::Esc(g_crashDir);
    out += "\",\"latestPath\":\"";
    out += HAJson::Esc(g_latestCrashPath);
    out += "\",\"logPath\":\"";
    out += HAJson::Esc(g_latestCrashPath);
    out += "\",\"report\":\"";
    out += HAJson::Esc(g_prevCrashReport);
    out += "\"}";
    return out;
}
