//
//  DStdLib.cpp
//
//  Created by BTCWit Contributors on 06/27/2017 for Dream.
//  Copyright 2018. All rights reserved.
//

#include "DStdLib.h"
#include "Base/DAPI_Native.h"
#include "Base/DUTF16.h"


// strlen_q 用 SWAR (4-byte 一组 NUL 探测) 加速, 算法在最后那组可能多读
// 1-3 byte 越过 NUL 进入下一 page 边界. 实际 OS 上同 page 内访问安全
// (NUL 检测后立即停, 不再前进), 但 ASan 会把 globals 加 byte 级 redzone
// 报 global-buffer-overflow. 实际是 false positive — SWAR 的合法 over-read.
// 给 strlen_q 标 no_sanitize_address 让 ASan 别 instrument 这函数.
#if defined(__has_feature)
#if __has_feature(address_sanitizer)
#define D_NO_ASAN __attribute__((no_sanitize_address))
#define D_STDLIB_ASAN_ACTIVE 1
#elif __has_feature(thread_sanitizer)
#define D_STDLIB_ASAN_ACTIVE 1
#endif
#endif
#if !defined(D_NO_ASAN)
#if defined(_MSC_VER) && !defined(__clang__) && defined(__SANITIZE_ADDRESS__)
#define D_NO_ASAN __declspec(no_sanitize_address)
#define D_STDLIB_ASAN_ACTIVE 1
#elif defined(__SANITIZE_ADDRESS__)
#define D_NO_ASAN __attribute__((no_sanitize_address))
#define D_STDLIB_ASAN_ACTIVE 1
#else
#define D_NO_ASAN
#endif
#endif
#if defined(__SANITIZE_THREAD__) && !defined(D_STDLIB_ASAN_ACTIVE)
#define D_STDLIB_ASAN_ACTIVE 1
#endif
#include "Base/DMemAlloc.h"
#include "Base/DAtomic.h"  // rand() 的 LCG 状态推进走原子 (旧版裸写全局是 data race)
#include "Base/DNumConv.h"
#include "Base/DUTF16.h"
#include "Base/DStrFmt.h"

// R8 合规编译器 SIMD intrinsic 头 (x86_64/SSE2 与 ARM64/NEON 基线)
#if defined(_M_X64) || defined(__x86_64__) || defined(__SSE2__) || (defined(_M_IX86_FP) && _M_IX86_FP >= 2)
#include <emmintrin.h>
#define D_STDLIB_SSE2 1
#elif defined(_M_ARM64) || defined(__aarch64__)
#include <arm_neon.h>
#define D_STDLIB_NEON 1
#endif
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif
// 不再 #include 任何 <c-lib.h>: strtol 家族走 DBaseAPI::strtol_base 等,
// strerror E* 表搬到 DBaseAPI::strerror_msg, wide-printf 走 DWinAPI_vsnwprintf_s.
// 全部 C 库符号从 DAPI 拿; DAPI 是 Base 唯一允许 include 平台/C 库头的文件.

//#define D_TRIPLET_COMMA 64	//
//#define D_METRIC_SUFFIX 256 //
//#define D_METRIC_NOSPACE 1024
//#define D_METRIC_1024 2048
//#define D_METRIC_JEDEC 4096

const DUInt16 ctype_tab[257] = {
    0,  // EOF
    D_BB,  D_BB,  D_BB,  D_BB,  D_BB,  D_BB,  D_BB,  D_BB,  D_BB,  D_CN,  D_CN, D_CN, D_CN, D_CN, D_BB, D_BB,
    D_BB,  D_BB,  D_BB,  D_BB,  D_BB,  D_BB,  D_BB,  D_BB,  D_BB,  D_BB,  D_BB, D_BB, D_BB, D_BB, D_BB, D_BB,
    D_SP,  D_PU,  D_PU,  D_PU,  D_PU,  D_PU,  D_PU,  D_PU,  D_PU,  D_PU,  D_PU, D_PU, D_PU, D_PU, D_PU, D_PU,
    D_XDI, D_XON, D_XON, D_XON, D_XON, D_XON, D_XON, D_XON, D_XON, D_XON, D_PU, D_PU, D_PU, D_PU, D_PU, D_PU,
    D_PU,  D_XUP, D_XUP, D_XUP, D_XUP, D_XUP, D_XUP, D_UP,  D_UP,  D_UP,  D_UP, D_UP, D_UP, D_UP, D_UP, D_UP,
    D_UP,  D_UP,  D_UP,  D_UP,  D_UP,  D_UP,  D_UP,  D_UP,  D_UP,  D_UP,  D_UP, D_PU, D_PU, D_PU, D_PU, D_PU,
    D_PU,  D_XLO, D_XLO, D_XLO, D_XLO, D_XLO, D_XLO, D_LO,  D_LO,  D_LO,  D_LO, D_LO, D_LO, D_LO, D_LO, D_LO,
    D_LO,  D_LO,  D_LO,  D_LO,  D_LO,  D_LO,  D_LO,  D_LO,  D_LO,  D_LO,  D_LO, D_PU, D_PU, D_PU, D_PU, D_BB,
};

const DUInt16* _Ctype = &ctype_tab[1];

const DChar hexLetter[16] = { '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F' };
const DWChar hexwLetter[16] = { L'0', L'1', L'2', L'3', L'4', L'5', L'6', L'7',
                                L'8', L'9', L'A', L'B', L'C', L'D', L'E', L'F' };
const DChar hexTable[512] = {
    '0', '0', '0', '1', '0', '2', '0', '3', '0', '4', '0', '5', '0', '6', '0', '7', '0', '8', '0', '9', '0', 'A', '0',
    'B', '0', 'C', '0', 'D', '0', 'E', '0', 'F', '1', '0', '1', '1', '1', '2', '1', '3', '1', '4', '1', '5', '1', '6',
    '1', '7', '1', '8', '1', '9', '1', 'A', '1', 'B', '1', 'C', '1', 'D', '1', 'E', '1', 'F', '2', '0', '2', '1', '2',
    '2', '2', '3', '2', '4', '2', '5', '2', '6', '2', '7', '2', '8', '2', '9', '2', 'A', '2', 'B', '2', 'C', '2', 'D',
    '2', 'E', '2', 'F', '3', '0', '3', '1', '3', '2', '3', '3', '3', '4', '3', '5', '3', '6', '3', '7', '3', '8', '3',
    '9', '3', 'A', '3', 'B', '3', 'C', '3', 'D', '3', 'E', '3', 'F', '4', '0', '4', '1', '4', '2', '4', '3', '4', '4',
    '4', '5', '4', '6', '4', '7', '4', '8', '4', '9', '4', 'A', '4', 'B', '4', 'C', '4', 'D', '4', 'E', '4', 'F', '5',
    '0', '5', '1', '5', '2', '5', '3', '5', '4', '5', '5', '5', '6', '5', '7', '5', '8', '5', '9', '5', 'A', '5', 'B',
    '5', 'C', '5', 'D', '5', 'E', '5', 'F', '6', '0', '6', '1', '6', '2', '6', '3', '6', '4', '6', '5', '6', '6', '6',
    '7', '6', '8', '6', '9', '6', 'A', '6', 'B', '6', 'C', '6', 'D', '6', 'E', '6', 'F', '7', '0', '7', '1', '7', '2',
    '7', '3', '7', '4', '7', '5', '7', '6', '7', '7', '7', '8', '7', '9', '7', 'A', '7', 'B', '7', 'C', '7', 'D', '7',
    'E', '7', 'F', '8', '0', '8', '1', '8', '2', '8', '3', '8', '4', '8', '5', '8', '6', '8', '7', '8', '8', '8', '9',
    '8', 'A', '8', 'B', '8', 'C', '8', 'D', '8', 'E', '8', 'F', '9', '0', '9', '1', '9', '2', '9', '3', '9', '4', '9',
    '5', '9', '6', '9', '7', '9', '8', '9', '9', '9', 'A', '9', 'B', '9', 'C', '9', 'D', '9', 'E', '9', 'F', 'A', '0',
    'A', '1', 'A', '2', 'A', '3', 'A', '4', 'A', '5', 'A', '6', 'A', '7', 'A', '8', 'A', '9', 'A', 'A', 'A', 'B', 'A',
    'C', 'A', 'D', 'A', 'E', 'A', 'F', 'B', '0', 'B', '1', 'B', '2', 'B', '3', 'B', '4', 'B', '5', 'B', '6', 'B', '7',
    'B', '8', 'B', '9', 'B', 'A', 'B', 'B', 'B', 'C', 'B', 'D', 'B', 'E', 'B', 'F', 'C', '0', 'C', '1', 'C', '2', 'C',
    '3', 'C', '4', 'C', '5', 'C', '6', 'C', '7', 'C', '8', 'C', '9', 'C', 'A', 'C', 'B', 'C', 'C', 'C', 'D', 'C', 'E',
    'C', 'F', 'D', '0', 'D', '1', 'D', '2', 'D', '3', 'D', '4', 'D', '5', 'D', '6', 'D', '7', 'D', '8', 'D', '9', 'D',
    'A', 'D', 'B', 'D', 'C', 'D', 'D', 'D', 'E', 'D', 'F', 'E', '0', 'E', '1', 'E', '2', 'E', '3', 'E', '4', 'E', '5',
    'E', '6', 'E', '7', 'E', '8', 'E', '9', 'E', 'A', 'E', 'B', 'E', 'C', 'E', 'D', 'E', 'E', 'E', 'F', 'F', '0', 'F',
    '1', 'F', '2', 'F', '3', 'F', '4', 'F', '5', 'F', '6', 'F', '7', 'F', '8', 'F', '9', 'F', 'A', 'F', 'B', 'F', 'C',
    'F', 'D', 'F', 'E', 'F', 'F'
};


/////////////////////////////////////////////////////////////////////////////////////////
// assert.h

DVoid DStdLib::dassert(int expression)
{
    if (expression == 0)
    {
#if defined(BUILD_FOR_WINDOWS)
        DWinAPI_DebugBreak();
#else
        __builtin_trap();  // 编译器内置（GCC/Clang），非 libc
#endif
    }
}


/////////////////////////////////////////////////////////////////////////////////////////
// ctype.h

static const DUInt16 kWhitespaceTable16[] = { 160,  8232, 8233, 5760, 6158, 8192, 8193, 8194, 8195,  8196,
                                              8197, 8198, 8199, 8200, 8201, 8202, 8239, 8287, 12288, 65279 };
static const int kWhitespaceTable16Length = D_DIM_OF(kWhitespaceTable16);

DBool DStdLib::isspacew(DInt32 c)
{
    // 对于 ASCII 直接查表判断，这里可以替换之
    if (c < 128)
    {
        return DStdLib::isspace(c);
    }
    else
    {
        // UTF16 中的空白字符多一点
        for (int i = 0; i < kWhitespaceTable16Length; i++)
        {
            if (kWhitespaceTable16[i] == c) return true;
        }
    }
    return false;
}


/////////////////////////////////////////////////////////////////////////////////////////
// stdio.h

DInt32 DStdLib::printf(DCStr format, ...)
{
    DVAList va;
    D_VA_Start(va, format);

    // 单次解析 (优化): 旧版先 fmtlen 跑一遍格式引擎拿长度再丢弃, 又在 vsnprintf
    // 里把 FmtStr2ListVA 重跑一遍 — 整个引擎跑两次。这里只构建一次节点链表, 取长度、
    // PList2Buffer 渲染、释放。并省掉多余的 DMemZero (渲染 + 末尾 NUL 已定义每字节)。
    DStrFmtArena arena;
    DVAList vacopy;
    D_VA_Copy(vacopy, va);
    DPrintNode* pList = DStrFmt::FmtStr2ArenaVA(&arena, format, vacopy);
    D_VA_End(vacopy);
    D_VA_End(va);

    if (pList == NULL) return -1;
    DInt32 nLen = pList->nStrLen;
    DInt32 nWrite = 0;
    if (nLen == 0)
    {
        DStrFmt::PList2BufferTrunc(pList, nullptr, 0);  // 执行可能存在的 %n 写回
    }
    else if (nLen > 0)
    {
        DChar stackBuf[512];
        DChar* pBuf = (nLen < (DInt32)sizeof(stackBuf)) ? stackBuf : (DChar*)DALLOC((DSizeT)nLen + 1);
        if (pBuf != NULL)
        {
            DStrFmt::PList2Buffer(pList, pBuf, (DUInt32)nLen + 1);
            pBuf[nLen] = '\0';
            nWrite = DStdLib::print_static(pBuf, nLen);
            if (pBuf != stackBuf) DFREE(pBuf);
        }
        else
            nWrite = -1;
    }
    DStrFmt::FreeNodeList(pList);
    return nWrite;
}

DInt32 DStdLib::fmtlen(DCStr format, DVAList va)
{
    DStrFmtArena arena;
    DVAList vacopy;
    D_VA_Copy(vacopy, va);
    DPrintNode* pList = DStrFmt::FmtStr2ArenaVA(&arena, format, vacopy);
    D_VA_End(vacopy);
    if (pList == NULL) return -1;
    DInt32 totalLen = pList->nStrLen;
    DStrFmt::FreeNodeList(pList);
    return totalLen;
}

DInt32 DStdLib::snprintf(DChar* buffer, DInt32 bufSize, DCStr format, ...)
{
    DVAList va;
    D_VA_Start(va, format);
    DInt32 n = vsnprintf(buffer, bufSize, format, va);
    D_VA_End(va);
    return n;
}

DInt32 DStdLib::vsnprintf(DChar* buffer, DInt32 bufSize, DCStr format, DVAList va)
{
    DStrFmtArena arena;
    DVAList vacopy;
    D_VA_Copy(vacopy, va);
    DPrintNode* pList = DStrFmt::FmtStr2ArenaVA(&arena, format, vacopy);
    D_VA_End(vacopy);
    if (pList == NULL)
    {
        if (buffer != NULL && bufSize > 0) buffer[0] = '\0';
        return -1;
    }
    DInt32 nLen = pList->nStrLen;
    // buffer == NULL (即使 bufSize > 0) 或 bufSize <= 0 一律走安全探针路径:
    // 执行 %n 写回并返回所需完整长度, 绝不发生空指针解引用崩溃!
    if (buffer == NULL || bufSize <= 0)
    {
        DStrFmt::PList2BufferTrunc(pList, nullptr, 0);
        DStrFmt::FreeNodeList(pList);
        return nLen;
    }
    if (nLen >= bufSize)
    {
        // C99 truncation 路径: 写满 bufSize-1 + NUL (%n 写理论偏移).
        DStrFmt::PList2BufferTrunc(pList, buffer, (DUInt32)(bufSize - 1));
        buffer[bufSize - 1] = '\0';
        DStrFmt::FreeNodeList(pList);
        return nLen;
    }
    DStrFmt::PList2Buffer(pList, buffer, (DUInt32)bufSize);
    buffer[nLen] = '\0';  // C99 §7.19.6.5 强制 NUL terminate
    DStrFmt::FreeNodeList(pList);
    return nLen;
}

DInt32 DStdLib::print_static(DCStr buf, DInt32 size)
{
#if defined(BUILD_FOR_WINDOWS)
    DWORD nWrite = 0;
    BOOL bOK = DWinAPI_WriteFile(DWinAPI_GetStdHandle(STD_OUTPUT_HANDLE), buf, size, &nWrite, NULL);
    return bOK ? nWrite : 0;
#else
    DInt32 nWrite = (DInt32)DUNIX_API_write(1 /*STDOUT_FILENO*/, buf, size);
    return nWrite;
#endif
}

DInt32 DStdLib::print_err_static(DCStr buf, DInt32 size)
{
#if defined(BUILD_FOR_WINDOWS)
    DWORD nWrite = 0;
    BOOL bOK = DWinAPI_WriteFile(DWinAPI_GetStdHandle(STD_ERROR_HANDLE), buf, size, &nWrite, NULL);
    return bOK ? nWrite : 0;
#else
    DInt32 nWrite = (DInt32)DUNIX_API_write(2 /*STDERR_FILENO*/, buf, size);
    return nWrite;
#endif
}

DInt32 DStdLib::eprintf(DCStr format, ...)
{
    DVAList va;
    D_VA_Start(va, format);
    DStrFmtArena arena;
    DVAList vacopy;
    D_VA_Copy(vacopy, va);
    DPrintNode* pList = DStrFmt::FmtStr2ArenaVA(&arena, format, vacopy);
    D_VA_End(vacopy);
    D_VA_End(va);

    if (pList == NULL) return -1;
    DInt32 nLen = pList->nStrLen;
    DInt32 nWrite = 0;
    if (nLen == 0)
    {
        DStrFmt::PList2BufferTrunc(pList, nullptr, 0);
    }
    else if (nLen > 0)
    {
        DChar stackBuf[512];
        DChar* pBuf = (nLen < (DInt32)sizeof(stackBuf)) ? stackBuf : (DChar*)DALLOC((DSizeT)nLen + 1);
        if (pBuf != NULL)
        {
            DStrFmt::PList2Buffer(pList, pBuf, (DUInt32)nLen + 1);
            pBuf[nLen] = '\0';
            nWrite = DStdLib::print_err_static(pBuf, nLen);
            if (pBuf != stackBuf) DFREE(pBuf);
        }
        else
            nWrite = -1;
    }
    DStrFmt::FreeNodeList(pList);
    return nWrite;
}

DInt32 DStdLib::readinput(DVoid* buf, DInt32 bufSize)
{
#if defined(BUILD_FOR_WINDOWS)
    HANDLE mystdin = DWinAPI_GetStdHandle(STD_INPUT_HANDLE);
    DWORD nRead = 0;
    BOOL bOK = DWinAPI_ReadFile(mystdin, buf, bufSize, &nRead, NULL);
    if (bOK) return nRead;
#else
    DInt32 nRead = (DInt32)DUNIX_API_read(0 /*STDIN_FILENO*/, buf, bufSize);
    if (nRead > 0) return nRead;
#endif
    return 0;
}

DInt32 DStdLib::scanf(DCStr format, ...)
{
    //INPUT_RECORD buf;
    //DWORD nRead = 0;
    //BOOL bOK = ReadConsoleInput(GetStdHandle(STD_INPUT_HANDLE), &buf, 200, &nRead);
    return 0;
    //ReadConsole
}

// Dream-native sscanf — 不依赖 libc ::vsscanf.
//
// 覆盖: %d %i %u %o %x %X %b %s %c %[...] %[^...] %n %% + 宽度 + suppress (%*) +
//       长度修饰 hh/h/l/ll/L, 十进制浮点 %f/%g/%e (流式无长度截断, 精确识别 inf/infinity/nan 与 -nan 符号).

static inline DChar _Lower(DChar c)
{
    return (c >= 'A' && c <= 'Z') ? (DChar)(c + 32) : c;
}

// 流式无缓冲截断整数扫描: 支持任意长度前导零与超长数字, 识别 0x/0X (base 0/16) 与 0b/0B (base 0/2)
static DBool _ScanStreamInt(DCStr p, DInt32 width, DInt32 base, DBool isSigned, DInt64* outS, DUInt64* outU,
                            DInt32* outConsumed)
{
    const DInt32 maxChars = (width > 0) ? width : D_INT_MAX;
    DInt32 idx = 0;
    if (idx >= maxChars || p[idx] == '\0') return false;

    DBool neg = false;
    if (p[idx] == '+' || p[idx] == '-')
    {
        neg = (p[idx] == '-');
        idx++;
        if (idx >= maxChars || p[idx] == '\0') return false;
    }

    DInt32 afterZeroIdx = -1;
    if (base == 0)
    {
        if (p[idx] == '0')
        {
            idx++;
            afterZeroIdx = idx;
            if (idx < maxChars && (p[idx] == 'x' || p[idx] == 'X'))
            {
                base = 16;
                idx++;
            }
            else
            {
                base = 8;
            }
        }
        else
        {
            base = 10;
        }
    }
    else if (base == 16)
    {
        if (p[idx] == '0')
        {
            idx++;
            afterZeroIdx = idx;
            if (idx < maxChars && (p[idx] == 'x' || p[idx] == 'X'))
            {
                idx++;
            }
        }
    }
    else if (base == 2)
    {
        if (p[idx] == '0')
        {
            idx++;
            afterZeroIdx = idx;
            if (idx < maxChars && (p[idx] == 'b' || p[idx] == 'B'))
            {
                idx++;
            }
        }
    }

    const DUInt64 limit = isSigned ? (neg ? 0x8000000000000000ULL : 0x7FFFFFFFFFFFFFFFULL) : 0xFFFFFFFFFFFFFFFFULL;
    const DUInt64 ubase = (DUInt64)base;
    const DUInt64 limitDiv = limit / ubase;
    const DUInt64 limitMod = limit % ubase;

    DUInt64 acc = 0;
    DBool overflow = false;
    DBool anyDigit = false;
    while (idx < maxChars && p[idx] != '\0')
    {
        const DInt32 c = (DByte)p[idx];
        DInt32 digit = -1;
        if (c >= '0' && c <= '9')
            digit = c - '0';
        else if (c >= 'a' && c <= 'z')
            digit = c - 'a' + 10;
        else if (c >= 'A' && c <= 'Z')
            digit = c - 'A' + 10;
        if (digit < 0 || digit >= base) break;
        anyDigit = true;
        if (!overflow)
        {
            if (acc > limitDiv || (acc == limitDiv && (DUInt64)digit > limitMod))
                overflow = true;
            else
                acc = acc * ubase + (DUInt64)digit;
        }
        idx++;
    }

    if (!anyDigit)
    {
        if (afterZeroIdx < 0) return false;
        *outConsumed = afterZeroIdx;
        *outS = 0;
        *outU = 0;
        return true;
    }

    *outConsumed = idx;
    if (overflow)
    {
        if (isSigned)
            *outS = (DInt64)limit;
        else
            *outU = 0xFFFFFFFFFFFFFFFFULL;
    }
    else
    {
        const DUInt64 res = neg ? ((DUInt64)0 - acc) : acc;
        *outS = (DInt64)res;
        *outU = res;
    }
    return true;
}

static DBool _MatchAsciiNoCaseAt(DCStr p, DInt32 pos, DInt32 maxChars, DCStr pat, DInt32 patLen)
{
    if (pos + patLen > maxChars) return false;
    for (DInt32 i = 0; i < patLen; ++i)
    {
        if (p[pos + i] == '\0' || _Lower(p[pos + i]) != pat[i]) return false;
    }
    return true;
}

// 流式无截断浮点扫描:
//   1. 支持任意长度前导零 (如 0.000...0025) 与超 64/512 位有效数字而绝不丢位或残留尾字符;
//   2. 严格按 C99 仅匹配精确 "inf"/"infinity" 与 "nan" (含可选 (n-char-sequence)), 拒收 "in"/"na", "infinit" 仅吞 3 字符 "inf";
//   3. 完整保留 "-nan" 负符号位。
static DBool _ScanStreamFloat(DCStr p, DInt32 width, DDouble* outVal, DInt32* outConsumed)
{
    const DInt32 maxChars = (width > 0) ? width : D_INT_MAX;
    DInt32 idx = 0;
    if (idx >= maxChars || p[idx] == '\0') return false;

    DBool neg = false;
    if (p[idx] == '+' || p[idx] == '-')
    {
        neg = (p[idx] == '-');
        idx++;
        if (idx >= maxChars || p[idx] == '\0') return false;
    }

    // 1. 精确识别 inf / infinity
    if (_MatchAsciiNoCaseAt(p, idx, maxChars, "inf", 3))
    {
        DInt32 endIdx = idx + 3;
        if (_MatchAsciiNoCaseAt(p, endIdx, maxChars, "inity", 5))
        {
            endIdx += 5;
        }
        *outVal = neg ? -Double::Infinity() : Double::Infinity();
        *outConsumed = endIdx;
        return true;
    }

    // 2. 精确识别 nan 与 nan(n-char-sequence), 保持 -nan 符号位
    if (_MatchAsciiNoCaseAt(p, idx, maxChars, "nan", 3))
    {
        DInt32 endIdx = idx + 3;
        if (endIdx < maxChars && p[endIdx] == '(')
        {
            DInt32 t = endIdx + 1;
            while (t < maxChars && p[t] != '\0' && (DStdLib::isalnum((DByte)p[t]) || p[t] == '_'))
            {
                t++;
            }
            if (t < maxChars && p[t] == ')')
            {
                endIdx = t + 1;
            }
        }
        const DUInt64 nanBits = DFloatKit::double_to_uint64(Double::NaN()) | (neg ? Double::kSignMask : 0ULL);
        *outVal = DFloatKit::uint64_to_double(nanBits);
        *outConsumed = endIdx;
        return true;
    }

    // 3. 流式十进制浮点: 保留前 780 位有效数字 + 粘性尾数标记 + 精确十进制指数修正
    static const DInt32 kMaxSig = 780;
    DChar sig[kMaxSig + 4];
    DInt32 sigLen = 0;
    DInt32 decExp = 0;
    DBool sawDigit = false;
    DBool nonzeroTail = false;

    // 整数部分前导零
    while (idx < maxChars && p[idx] == '0')
    {
        sawDigit = true;
        idx++;
    }
    // 整数部分有效位
    while (idx < maxChars && p[idx] >= '0' && p[idx] <= '9')
    {
        sawDigit = true;
        if (sigLen < kMaxSig)
        {
            sig[sigLen++] = p[idx];
        }
        else
        {
            if (decExp < D_INT_MAX / 4) decExp++;
            if (p[idx] != '0') nonzeroTail = true;
        }
        idx++;
    }

    // 小数点与小数部分
    if (idx < maxChars && p[idx] == '.')
    {
        idx++;
        if (sigLen == 0)
        {
            while (idx < maxChars && p[idx] == '0')
            {
                sawDigit = true;
                if (decExp > -D_INT_MAX / 4) decExp--;
                idx++;
            }
        }
        while (idx < maxChars && p[idx] >= '0' && p[idx] <= '9')
        {
            sawDigit = true;
            if (sigLen < kMaxSig)
            {
                sig[sigLen++] = p[idx];
                if (decExp > -D_INT_MAX / 4) decExp--;
            }
            else
            {
                if (p[idx] != '0') nonzeroTail = true;
            }
            idx++;
        }
    }

    if (!sawDigit) return false;

    // 指数部分 [eE][+-]?digits (无数字则按 C99 主体序列规则回滚到 'e' 之前)
    if (idx < maxChars && (p[idx] == 'e' || p[idx] == 'E'))
    {
        const DInt32 expSave = idx;
        idx++;
        DBool expNeg = false;
        if (idx < maxChars && (p[idx] == '+' || p[idx] == '-'))
        {
            expNeg = (p[idx] == '-');
            idx++;
        }
        DBool sawExpDigit = false;
        DInt64 parsedExp = 0;
        while (idx < maxChars && p[idx] >= '0' && p[idx] <= '9')
        {
            sawExpDigit = true;
            if (parsedExp < 100000000LL)
            {
                parsedExp = parsedExp * 10 + (p[idx] - '0');
            }
            idx++;
        }
        if (!sawExpDigit)
        {
            idx = expSave;
        }
        else
        {
            const DInt64 totalExp = (DInt64)decExp + (expNeg ? -parsedExp : parsedExp);
            if (totalExp > 100000000LL)
                decExp = 100000000;
            else if (totalExp < -100000000LL)
                decExp = -100000000;
            else
                decExp = (DInt32)totalExp;
        }
    }

    if (sigLen == 0)
    {
        *outVal = neg ? -0.0 : 0.0;
        *outConsumed = idx;
        return true;
    }
    if (nonzeroTail)
    {
        sig[sigLen++] = '1';
        decExp--;
    }
    const DDouble mag = StringToDoubleConverter::Strtod(DVector<const char>(sig, sigLen), decExp);
    *outVal = neg ? -mag : mag;
    *outConsumed = idx;
    return true;
}

static D_FORCE_INLINE DVoid _ScansetSet(DByte (&table)[32], DByte c)
{
    table[c >> 3] |= (DByte)(1u << (c & 7u));
}

static D_FORCE_INLINE DBool _ScansetTest(const DByte (&table)[32], DByte c)
{
    return (table[c >> 3] & (DByte)(1u << (c & 7u))) != 0;
}

DInt32 DStdLib::vsscanf(DCStr buffer, DCStr format, DVAList va)
{
    if (buffer == NULL || format == NULL) return 0;
    DInt32 matched = 0;
    DCStr p = buffer;
    DCStr f = format;

    while (*f != 0)
    {
        if (DStdLib::isspace((DByte)*f))
        {
            // 格式里任意空白 → 跳输入里的连续空白 (含 0 个).
            f++;
            while (DStdLib::isspace((DByte)*p))
                p++;
            continue;
        }
        if (*f != '%')
        {
            // 字面字符必须匹配.
            if (*p != *f) return matched;
            p++;
            f++;
            continue;
        }

        // % 转义
        f++;
        DBool suppress = false;
        if (*f == '*')
        {
            suppress = true;
            f++;
        }
        DInt32 width = -1;  // -1 = 未指定
        if (DStdLib::isdigit((DByte)*f))
        {
            width = 0;
            while (DStdLib::isdigit((DByte)*f))
            {
                if (width > (D_INT_MAX - (*f - '0')) / 10) return matched;
                width = width * 10 + (*f - '0');
                f++;
            }
            if (width == 0) return matched;
        }
        // 长度修饰
        DInt32 lenMod = 0;  // 0=normal, 1=l, 2=ll, 3=L, 4=h, 5=hh
        if (*f == 'l')
        {
            f++;
            if (*f == 'l')
            {
                lenMod = 2;
                f++;
            }
            else
                lenMod = 1;
        }
        else if (*f == 'L')
        {
            lenMod = 3;
            f++;
        }
        else if (*f == 'h')
        {
            f++;
            lenMod = 4;
            if (*f == 'h')
            {
                f++;
                lenMod = 5;
            }
        }

        DChar spec = *f;
        if (spec == 0) return matched > 0 ? matched : -1;
        f++;

        // Never consume an argument using a different pointer type. Unsupported
        // wide scans and invalid modifier/specifier pairs fail before any write.
        DBool integerSpec = DStdLib::strchr("diuoxXbn", spec) != NULL;
        DBool floatSpec = DStdLib::strchr("feEgG", spec) != NULL;
        if ((integerSpec && lenMod == 3) || (floatSpec && lenMod != 0 && lenMod != 1 && lenMod != 3) ||
            (!integerSpec && !floatSpec && lenMod != 0))
            return matched;

        switch (spec)
        {
            case 'd':
            case 'i':
            case 'u':
            case 'o':
            case 'x':
            case 'X':
            case 'b':
            {
                while (DStdLib::isspace((DByte)*p))
                    p++;
                if (*p == 0) return matched > 0 ? matched : -1;
                DInt32 base = 10;
                if (spec == 'o')
                    base = 8;
                else if (spec == 'x' || spec == 'X')
                    base = 16;
                else if (spec == 'b')
                    base = 2;
                else if (spec == 'i')
                    base = 0;  // auto-detect 0x/0b/0
                DBool isSigned = (spec == 'd' || spec == 'i');
                DInt64 sval = 0;
                DUInt64 uval = 0;
                DInt32 consumed = 0;
                if (!_ScanStreamInt(p, width, base, isSigned, &sval, &uval, &consumed) || consumed <= 0) return matched;
                p += consumed;
                if (!suppress)
                {
                    if (isSigned)
                    {
                        if (lenMod == 2)
                            *D_VA_Arg(va, DInt64*) = sval;
                        else if (lenMod == 1)
                            *D_VA_Arg(va, long*) = (long)sval;
                        else if (lenMod == 4)
                            *D_VA_Arg(va, short*) = (short)sval;
                        else if (lenMod == 5)
                            *D_VA_Arg(va, signed char*) = (signed char)sval;
                        else
                            *D_VA_Arg(va, int*) = (int)sval;
                    }
                    else
                    {
                        if (lenMod == 2)
                            *D_VA_Arg(va, DUInt64*) = uval;
                        else if (lenMod == 1)
                            *D_VA_Arg(va, unsigned long*) = (unsigned long)uval;
                        else if (lenMod == 4)
                            *D_VA_Arg(va, unsigned short*) = (unsigned short)uval;
                        else if (lenMod == 5)
                            *D_VA_Arg(va, unsigned char*) = (unsigned char)uval;
                        else
                            *D_VA_Arg(va, unsigned*) = (unsigned)uval;
                    }
                    matched++;
                }
                break;
            }
            case 'f':
            case 'e':
            case 'E':
            case 'g':
            case 'G':
            {
                while (DStdLib::isspace((DByte)*p))
                    p++;
                if (*p == 0) return matched > 0 ? matched : -1;
                DDouble dval = 0.0;
                DInt32 consumed = 0;
                if (!_ScanStreamFloat(p, width, &dval, &consumed) || consumed <= 0) return matched;
                p += consumed;
                if (!suppress)
                {
                    // C99 §7.19.6.2: %f 默认 float*, %lf double*, %Lf long double*.
                    if (lenMod == 0)
                        *D_VA_Arg(va, DFloat*) = (DFloat)dval;
                    else if (lenMod == 1)
                        *D_VA_Arg(va, DDouble*) = dval;
                    else if (lenMod == 3)
                        *D_VA_Arg(va, DLDouble*) = (DLDouble)dval;
                    else
                        *D_VA_Arg(va, DDouble*) = dval;
                    matched++;
                }
                break;
            }
            case '[':
            {
                // C99 §7.19.6.2 scanset %[...] / %[^...]: 不跳过前导空白!
                DBool invert = false;
                if (*f == '^')
                {
                    invert = true;
                    f++;
                }
                DByte table[32];
                DStdLib::memset(table, 0, sizeof(table));
                DBool hasPrev = false;
                DByte prevChar = 0;
                if (*f == ']')
                {
                    _ScansetSet(table, (DByte)']');
                    prevChar = (DByte)']';
                    hasPrev = true;
                    f++;
                }
                while (*f != 0 && *f != ']')
                {
                    if (*f == '-' && hasPrev && f[1] != 0 && f[1] != ']')
                    {
                        const DByte endChar = (DByte)f[1];
                        if (prevChar <= endChar)
                        {
                            for (DUInt32 c = prevChar; c <= (DUInt32)endChar; ++c)
                                _ScansetSet(table, (DByte)c);
                        }
                        else
                        {
                            _ScansetSet(table, (DByte)'-');
                            _ScansetSet(table, endChar);
                        }
                        hasPrev = false;
                        f += 2;
                    }
                    else
                    {
                        const DByte ch = (DByte)*f;
                        _ScansetSet(table, ch);
                        prevChar = ch;
                        hasPrev = true;
                        f++;
                    }
                }
                if (*f != ']') return matched;  // 未闭合 '[' 格式错误
                f++;

                if (*p == 0) return matched > 0 ? matched : -1;
                DChar* dst = suppress ? NULL : D_VA_Arg(va, DChar*);
                DInt32 n = 0;
                while (*p != 0)
                {
                    if (width > 0 && n >= width) break;
                    const DBool inSet = _ScansetTest(table, (DByte)*p);
                    if (invert ? inSet : !inSet) break;
                    if (dst) dst[n] = *p;
                    n++;
                    p++;
                }
                if (n == 0) return matched;  // C99: scanset 至少匹配 1 个字符
                if (dst) dst[n] = '\0';
                if (!suppress) matched++;
                break;
            }
            case 's':
            {
                while (DStdLib::isspace((DByte)*p))
                    p++;
                if (*p == 0) return matched > 0 ? matched : -1;
                DChar* dst = suppress ? NULL : D_VA_Arg(va, DChar*);
                DInt32 n = 0;
                while (*p != 0 && !DStdLib::isspace((DByte)*p))
                {
                    if (width > 0 && n >= width) break;
                    if (dst) dst[n] = *p;
                    n++;
                    p++;
                }
                if (dst) dst[n] = '\0';
                if (n == 0) return matched > 0 ? matched : -1;
                if (!suppress) matched++;
                break;
            }
            case 'c':
            {
                DInt32 n = (width > 0) ? width : 1;
                DChar* dst = suppress ? NULL : D_VA_Arg(va, DChar*);
                DInt32 read = 0;
                while (*p != 0 && read < n)
                {
                    if (dst) dst[read] = *p;
                    read++;
                    p++;
                }
                if (read < n) return matched > 0 ? matched : -1;
                if (!suppress) matched++;
                break;
            }
            case '%':
            {
                while (DStdLib::isspace((DByte)*p))
                    p++;
                if (*p != '%') return matched > 0 ? matched : -1;
                p++;
                break;
            }
            case 'n':
            {
                if (!suppress)
                {
                    DInt64 count = (DInt64)(p - buffer);
                    if (lenMod == 2)
                        *D_VA_Arg(va, DInt64*) = count;
                    else if (lenMod == 1)
                        *D_VA_Arg(va, long*) = (long)count;
                    else if (lenMod == 4)
                        *D_VA_Arg(va, short*) = (short)count;
                    else if (lenMod == 5)
                        *D_VA_Arg(va, signed char*) = (signed char)count;
                    else
                        *D_VA_Arg(va, int*) = (int)count;
                }
                // %n 不算 conversion (C99 §7.19.6.2).
                break;
            }
            default:
                // 不识别的 spec → 停, 跟 libc 行为类似.
                return matched;
        }
    }
    return matched;
}

DInt32 DStdLib::sscanf(DCStr buffer, DCStr format, ...)
{
    DVAList args;
    D_VA_Start(args, format);
    DInt32 r = DStdLib::vsscanf(buffer, format, args);
    D_VA_End(args);
    return r;
}


/////////////////////////////////////////////////////////////////////////////////////
// stdlib.h

DVoid DStdLib::abort()
{
    //DStdLib::raise(D_SIGABRT);
    DStdLib::exit(D_EXIT_FAILURE);
}

DVoid DStdLib::exit(DUInt32 code)
{
    //1.Call all atexit functions
    //2.Close all open files
#if defined(BUILD_FOR_WINDOWS)
    DWinAPI_ExitProcess(code);
#else
    DUNIX_API__exit((int)code);
#endif
}

DInt32 DStdLib::abs(DInt32 n)
{
    return n >= 0 ? n : -n;
}

// C99 §7.22.6.1 - long long absolute. UB at LLONG_MIN, 与 abs 同.
DInt64 DStdLib::llabs(DInt64 n)
{
    return n >= 0 ? n : -n;
}

// C99 §7.20.6.2 - quot = trunc(numer/denom), rem = numer - quot*denom.
// 商向 0 截断 (C99 §6.5.5/6 自 C99 起强制).
DStdLib::Div_t DStdLib::div(DInt32 numer, DInt32 denom)
{
    Div_t r;
    r.quot = numer / denom;
    r.rem = numer - r.quot * denom;
    return r;
}

// C11 §7.22.6.2 - 64-bit 版本.
DStdLib::Div64_t DStdLib::lldiv(DInt64 numer, DInt64 denom)
{
    Div64_t r;
    r.quot = numer / denom;
    r.rem = numer - r.quot * denom;
    return r;
}


/////////////////////////////////////////////////////////////////////////////
// String -> Number

// C99 §7.20.1.3 的 strtod / strtof / atof 主体序列 (Base review 2026-09-25 C7/C8)。引擎 (DNumConv) 给宽松场景开着
// ALLOW_SPACES_AFTER_SIGN / ALLOW_TRAILING_SPACES, infinity / nan(...) 也只认前三个字母; 这里按 C99 收口:
//   - 符号后面紧跟空白 ("+ 1") 没有合法主体序列 → 返回 0、endptr = nptr (以前得 1.0);
//   - endptr 停在数字之后, 不吞尾随空白 ("1.5 x" 指向空格; 以前吞掉空格、指向 'x');
//   - "infinity" 整个吃掉 (以前停在 "inf" 之后, vimo 之类 `*ep != 0` 的校验把 DoubletoString 自己输出的 "Infinity" 拒掉),
//     "nan(n-char-seq)" 连括号吃掉;
//   - "0x" 后面没有十六进制位时主体序列是 "0", endptr 指向 'x' (以前退回 nptr);
//   - 没有主体序列时返回 0 且 endptr = nptr —— 以前只有 strtod 这么做, atof / strtof / strtold 直接把引擎的 NaN 交出去
//     (DDBValue::AsDouble、DMySQLRow::GetDouble 于是对非数字文本返回 NaN)。
static DBool _IsCSpace(DChar c)
{
    return c == ' ' || (c >= 0x09 && c <= 0x0D);
}

static DBool _StartsNoCase(DCStr s, DCStr lowerLit)
{
    for (; *lowerLit != 0; s++, lowerLit++)
    {
        if (DStdLib::tolower((DByte)*s) != (DInt32)(DByte)*lowerLit) return false;
    }
    return true;
}

static DDouble _C99StrToD(DCStr str, DChar** endptr, DBool asFloat)
{
    if (str == NULL)
    {
        if (endptr) *endptr = NULL;
        return 0.0;
    }
    DCStr p = str;
    while (_IsCSpace(*p))
        p++;
    DCStr q = p;  // 符号之后
    if (*q == '+' || *q == '-') q++;
    if (*q == 0 || _IsCSpace(*q))
    {
        if (endptr) *endptr = (DChar*)str;
        return 0.0;
    }
    DChar* end = nullptr;
    DDouble v = asFloat ? (DDouble)DNumConv::StringtoFloat(p, &end) : DNumConv::StringtoDouble(p, &end);
    if (end == p)
    {
        if (q[0] == '0' && (q[1] == 'x' || q[1] == 'X'))
        {
            if (endptr) *endptr = (DChar*)(q + 1);  // 主体序列是 "0"
            return (*p == '-') ? -0.0 : 0.0;
        }
        if (endptr) *endptr = (DChar*)str;
        return 0.0;
    }
    while (end > p && _IsCSpace(end[-1]))
        end--;
    if (end == q + 3 && _StartsNoCase(q, "inf") && _StartsNoCase(end, "inity"))
    {
        end += 5;
    }
    else if (end == q + 3 && _StartsNoCase(q, "nan") && *end == '(')
    {
        DCStr t = end + 1;
        while (DStdLib::isalnum((DByte)*t) || *t == '_')
            t++;
        if (*t == ')') end = (DChar*)(t + 1);
    }
    if (endptr) *endptr = end;
    return v;
}

DDouble DStdLib::atof(DCStr str)
{
    // C99: atof(str) == strtod(str, NULL), 必须走 double 引擎。
    // 旧实现走 StringtoFloat (float 引擎, 返回值经 float 再提升回 double),
    // atof("0.1") 得 0.10000000149..., 第 8 位有效数字起失真。
    return _C99StrToD(str, NULL, false);
}

DInt32 DStdLib::atoi(DCStr str)
{
    return DNumConv::StringtoInt32(str);
}

DInt32 DStdLib::atol(DCStr str)
{
    return DNumConv::StringtoInt32(str);
}

DInt64 DStdLib::atoll(DCStr str)
{
    return DNumConv::StringtoInt64(str);
}

DDouble DStdLib::strtod(DCStr str, DChar** endptr)
{
    // C99 §7.20.1.3 (Base review 2026-09-22 / 2026-09-25): 主体序列的收口见 _C99StrToD。
    return _C99StrToD(str, endptr, false);
}

DDouble DStdLib::strtod(DCStr str, DInt32 len, DChar** endptr)
{
    if (str == NULL || len <= 0)
    {
        if (endptr != NULL) *endptr = (DChar*)str;
        return 0.0;
    }
    DInt32 actualLen = 0;
    while (actualLen < len && str[actualLen] != '\0')
    {
        actualLen++;
    }
    DChar stackBuf[256];
    DChar* buf = stackBuf;
    if (actualLen >= (DInt32)sizeof(stackBuf))
    {
        buf = (DChar*)DALLOC((DSizeT)actualLen + 1);
        if (buf == NULL)
        {
            if (endptr != NULL) *endptr = (DChar*)str;
            return 0.0;
        }
    }
    if (actualLen > 0)
    {
        DMemCopy(buf, (DSizeT)actualLen + 1, str, (DSizeT)actualLen);
    }
    buf[actualLen] = '\0';
    DChar* endLocal = NULL;
    DDouble v = _C99StrToD(buf, &endLocal, false);
    if (endptr != NULL)
    {
        *endptr = (endLocal != NULL) ? (DChar*)(str + (endLocal - buf)) : (DChar*)str;
    }
    if (buf != stackBuf)
    {
        DFREE(buf);
    }
    return v;
}

DFloat DStdLib::strtof(DCStr str, DChar** endptr)
{
    return (DFloat)_C99StrToD(str, endptr, true);  // float 引擎算好的值, 提升再截回是精确的
}

// Dream native base-N integer parser (POSIX strtol 语义).
// 替代 ::strtol/::strtoll/::strtoul/::strtoull, 让 DAPI.cpp 不再 include
// <stdlib.h>. 行为符合 C99 §7.20.1.4:
//   - 跳过开头 whitespace
//   - 可选 +/- sign
//   - base==0: detect 0x→16 / 0→8 / else 10; base==16 接受可选 0x 前缀
//   - 解析 base 范围内 digit (0-9 a-z 大小写无关)
//   - 第一个无效字符停, 写 endptr
//   - 溢出饱和 (signed: max/min; unsigned: ULMAX)
//   - 没有任何转换: endptr == nptr, return 0
//
// 模板把 signed/unsigned + 32/64 bit 4 个 case 统一到一个实现.
// 用 DUInt64 累加, 最后再按 sign 与 max/min 边界饱和.
template <typename TResult, typename TUnsigned, TUnsigned MAX_POS, TUnsigned MAX_NEG>
static TResult parse_integer(DCStr str, DChar** endptr, DInt32 base)
{
    if (endptr) *endptr = (DChar*)str;
    if (str == NULL) return 0;
    const DChar* p = str;

    while (DStdLib::isspace((DUInt8)*p))
        p++;

    DBool neg = false;
    if (*p == '+')
        p++;
    else if (*p == '-')
    {
        neg = true;
        p++;
    }  // signed: -val; unsigned: modular (ULMAX-val+1)

    // 前缀里吃掉的那个 '0' 本身就是合法的主体序列 (Base review 2026-09-25 C3): 以前它不算 "读到了数字",
    // strtol("0", &e, 0) 的 e 退回原串 —— sscanf 的 %i 靠 endptr 判断有没有读到数, 于是 sscanf("0", "%i") 返回 0;
    // "0x" / "0xg" 后面没有十六进制位时, C99 的主体序列是 "0", e 应指向 'x'。
    const DChar* afterZero = NULL;
    if (base == 0)
    {
        if (*p == '0')
        {
            afterZero = p + 1;
            p++;
            if (*p == 'x' || *p == 'X')
            {
                base = 16;
                p++;
            }
            else
            {
                base = 8;
            }
        }
        else
        {
            base = 10;
        }
    }
    else if (base == 16)
    {
        if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))
        {
            afterZero = p + 1;
            p += 2;
        }
    }
    else if (base == 2)
    {
        if (p[0] == '0' && (p[1] == 'b' || p[1] == 'B'))
        {
            afterZero = p + 1;
            p += 2;
        }
    }

    if (base < 2 || base > 36)
    {
        if (endptr) *endptr = (DChar*)str;
        return 0;
    }

    TUnsigned limit = neg ? MAX_NEG : MAX_POS;
    TUnsigned limit_div = (TUnsigned)(limit / (TUnsigned)base);
    TUnsigned limit_mod = (TUnsigned)(limit % (TUnsigned)base);
    TUnsigned acc = 0;
    DBool overflow = false;
    DBool any_digit = false;

    while (true)
    {
        DInt32 c = (DUInt8)*p;
        DInt32 digit;
        if (c >= '0' && c <= '9')
            digit = c - '0';
        else if (c >= 'a' && c <= 'z')
            digit = c - 'a' + 10;
        else if (c >= 'A' && c <= 'Z')
            digit = c - 'A' + 10;
        else
            break;
        if (digit >= base) break;
        any_digit = true;
        if (acc > limit_div || (acc == limit_div && (TUnsigned)digit > limit_mod))
        {
            overflow = true;
        }
        else
        {
            acc = (TUnsigned)(acc * (TUnsigned)base + (TUnsigned)digit);
        }
        p++;
    }

    if (endptr) *endptr = any_digit ? (DChar*)p : (afterZero != NULL ? (DChar*)afterZero : (DChar*)str);

    if (overflow)
    {
        // POSIX: 溢出饱和到 max/min, errno=ERANGE (Dream 不设 errno).
        return (TResult)limit;
    }
    if (neg)
    {
        // 取负: signed/unsigned 统一走 unsigned 域 ((TUnsigned)0 - acc), 拿到
        // 两补码模 2^N. signed cast 回去等于 -acc; unsigned cast 是 modular
        // (POSIX strtoul 行为: strtoul(\"-1\") == ULMAX). 避免 MSVC C4146
        // (unary - on unsigned), 之前 `-(TResult)acc` 在 TResult=unsigned 时
        // /WX 当 error.
        TUnsigned neg_acc = (TUnsigned)0 - acc;
        return (TResult)neg_acc;
    }
    return (TResult)acc;
}

// Dream native strtol 家族 — 不依赖 <stdlib.h>; 替代 DBaseAPI::strtol_base
// 等的 libc fallback. POSIX 行为完整.
DInt32 DStdLib::strtol_n(DCStr str, DChar** endptr, DInt32 base)
{
    return parse_integer<DInt32, DUInt32, 0x7FFFFFFFu, 0x80000000u>(str, endptr, base);
}

DInt64 DStdLib::strtoll_n(DCStr str, DChar** endptr, DInt32 base)
{
    return parse_integer<DInt64, DUInt64, 0x7FFFFFFFFFFFFFFFULL, 0x8000000000000000ULL>(str, endptr, base);
}

DUInt32 DStdLib::strtoul_n(DCStr str, DChar** endptr, DInt32 base)
{
    return parse_integer<DUInt32, DUInt32, 0xFFFFFFFFu, 0xFFFFFFFFu>(str, endptr, base);
}

DUInt64 DStdLib::strtoull_n(DCStr str, DChar** endptr, DInt32 base)
{
    return parse_integer<DUInt64, DUInt64, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL>(str, endptr, base);
}


DInt32 DStdLib::strtol(DCStr str, DChar** endptr, DInt32 base)
{
    // [BUG] 旧码 D_UNUSED(base) 完全忽略 base 参数, 调用方 strtol(s, &e, 16)
    // 期待 hex parsing 但拿到 decimal. DNumConv::StringtoInt32 只支持
    // base 10, 用 libc 的 ::strtol 才支持任意 base.
    if (str == NULL)
    {
        if (endptr) *endptr = NULL;
        return 0;
    }
    if (base == 10) return DNumConv::StringtoInt32(str, endptr);
    return DStdLib::strtol_n(str, endptr, base);
}

DLDouble DStdLib::strtold(DCStr str, DChar** endptr)
{
    return (DLDouble)_C99StrToD(str, endptr, false);
}

DInt64 DStdLib::strtoll(DCStr str, DChar** endptr, DInt32 base)
{
    if (str == NULL)
    {
        if (endptr) *endptr = NULL;
        return 0;
    }
    if (base == 10) return DNumConv::StringtoInt64(str, endptr);
    return DStdLib::strtoll_n(str, endptr, base);
}

DUInt32 DStdLib::strtoul(DCStr str, DChar** endptr, DInt32 base)
{
    if (str == NULL)
    {
        if (endptr) *endptr = NULL;
        return 0;
    }
    if (base == 10) return DNumConv::StringtoUInt32(str, endptr);
    return DStdLib::strtoul_n(str, endptr, base);
}

DUInt64 DStdLib::strtoull(DCStr str, DChar** endptr, DInt32 base)
{
    if (str == NULL)
    {
        if (endptr) *endptr = NULL;
        return 0;
    }
    if (base == 10) return DNumConv::StringtoUInt64(str, endptr);
    return DStdLib::strtoull_n(str, endptr, base);
}

// PR-G：旧版 wcstod / wcstol / wcstoul 全部 `return 0;` 是 stub。这导致
// `DWinIniFile::GetInt / GetUInt / GetFloat / GetBool` 全部静默返回默认值，
// 整个 ini 文件解析功能 broken（DWinIniFile.cpp:159, 166, 180, 293, 814 是
// 实际生产代码 caller，不是死代码）。
//
// 修：把宽字符（DCWStr = const char16_t*）转换成窄字符（ASCII）后调对应
// 的窄版本。数字字面量（包括 hex / 科学计数 / 正负号）全是 ASCII，所以
// 直接 cast 是安全的；非 ASCII 的高字节 char 在合法数字串里不会出现，
// 遇到就用 '?' 占位让窄解析在那里 stop。
//
// 容量上限 64 字节够任何合法数字（DBL_MAX 科学计数也才 ~24 字节，留充足
// 余量）。endptr 当前签名是 DChar**（窄）实际不能正确指回宽字符位置，
// 调用方都传 NULL（DWinIniFile 全部 NULL），所以非 NULL 时写 NULL 兜底。
//
// 注意 wcstol / wcstoul 的 base 转给 ::strtol / ::strtoul（C 标准库），不
// 走 DStdLib::strtol（DStdLib::strtol 走 DNumConv 不支持 base）。这是 Win-
// IniFile hex 字节解析必需的，否则 base=16 退化成 base=10。
static DVoid WideToNarrowAscii(DCWStr wcstr, DChar* buf, DSizeT bufSize)
{
    DSizeT i;
    for (i = 0; i + 1 < bufSize && wcstr[i] != 0; i++)
    {
        DWChar wc = wcstr[i];
        buf[i] = (wc < 128) ? (DChar)wc : '?';
    }
    buf[i] = '\0';
}

DDouble DStdLib::wcstod(DCWStr wcstr, DChar** endptr)
{
    if (endptr) *endptr = NULL;
    if (wcstr == NULL) return 0;
    DChar buf[64];
    WideToNarrowAscii(wcstr, buf, DSizeOf(buf));
    return DStdLib::strtod(buf, NULL);  // strtod 已经支持 ALLOW_TRAILING_JUNK（PR-F 修过）
}

DInt32 DStdLib::wcstol(DCWStr wcstr, DChar** endptr, DInt32 base)
{
    if (endptr) *endptr = NULL;
    if (wcstr == NULL) return 0;
    DChar buf[64];
    WideToNarrowAscii(wcstr, buf, DSizeOf(buf));
    return DStdLib::strtol_n(buf, NULL, base);  // Dream native parser
}

DUInt32 DStdLib::wcstoul(DCWStr wcstr, DChar** endptr, DInt32 base)
{
    if (endptr) *endptr = NULL;
    if (wcstr == NULL) return 0;
    DChar buf[64];
    WideToNarrowAscii(wcstr, buf, DSizeOf(buf));
    return DStdLib::strtoul_n(buf, NULL, base);  // Dream native parser
}

// 十进制两位查表: 平铺 200 字符, g_dec2pairs[r*2] 是十位、[r*2+1] 是个位.
static const DChar g_dec2pairs[] =
    "00010203040506070809"
    "10111213141516171819"
    "20212223242526272829"
    "30313233343536373839"
    "40414243444546474849"
    "50515253545556575859"
    "60616263646566676869"
    "70717273747576777879"
    "80818283848586878889"
    "90919293949596979899";

DChar* DStdLib::U64ToDecChars(DChar* bufEnd, DUInt64 u, DInt32* outLen)
{
    DChar* p = bufEnd;
    // ≥100 的部分每次吃掉两位 (一次除法出两个 digit)。
    while (u >= 100)
    {
        DUInt32 r = (DUInt32)(u % 100);
        u /= 100;
        *(--p) = g_dec2pairs[r * 2 + 1];
        *(--p) = g_dec2pairs[r * 2];
    }
    if (u >= 10)
    {
        DUInt32 r = (DUInt32)u;
        *(--p) = g_dec2pairs[r * 2 + 1];
        *(--p) = g_dec2pairs[r * 2];
    }
    else
    {
        *(--p) = (DChar)('0' + (DChar)u);  // 含 u==0 → "0"
    }
    *outLen = (DInt32)(bufEnd - p);
    return p;
}

DChar* DStdLib::itoa(DInt32 value, DChar* str)
{
    // 栈上倒序直转 (优化): 旧版经 DNumConv::Int32toString 堆分配一个 DStringA
    // (负数路径还有两次拼接分配) 再拷回 — itoa 本应零分配. 输出同 "%d",
    // INT_MIN 走 unsigned 取负安全. digit 生成走 U64ToDecChars (两位查表).
    DChar tmp[16];
    DInt32 len = 0;
    DUInt32 u = (value < 0) ? (0u - (DUInt32)value) : (DUInt32)value;
    DChar* pDigits = U64ToDecChars(tmp + 16, u, &len);
    DChar* p = str;
    if (value < 0) *p++ = '-';
    for (DInt32 i = 0; i < len; ++i)
        *p++ = pDigits[i];
    *p = 0;
    return str;
}

DInt32 DStdLib::wcstombsz(DCWStr wcstr, DChar* mbstr, DSizeT count)
{
    if (wcstr == NULL || mbstr == NULL || count == 0) return 0;
    DSizeT maxW = (count > 0x3FFFFFFFu) ? 0x3FFFFFFFu : count;
    DSizeT dstCap = maxW * 2u;
    DSizeT out = 0;
    for (DSizeT i = 0; i < maxW; ++i)
    {
        const DUInt16 w = (DUInt16)wcstr[i];
        if (w == 0)
        {
            if (out < dstCap) mbstr[out++] = '\0';
            break;
        }
        DUInt32 cp = w;
        if (w >= 0xD800u && w <= 0xDBFFu && (i + 1) < maxW)
        {
            const DUInt16 w2 = (DUInt16)wcstr[i + 1];
            if (w2 >= 0xDC00u && w2 <= 0xDFFFu)
            {
                cp = 0x10000u + (((DUInt32)(w - 0xD800u) << 10) | (DUInt32)(w2 - 0xDC00u));
                ++i;
            }
            else
            {
                cp = 0xFFFDu;
            }
        }
        else if (w >= 0xDC00u && w <= 0xDFFFu)
        {
            cp = 0xFFFDu;
        }
        if (cp < 0x80u)
        {
            if (out + 1 > dstCap) break;
            mbstr[out++] = (DChar)cp;
        }
        else if (cp < 0x800u)
        {
            if (out + 2 > dstCap) break;
            mbstr[out++] = (DChar)(0xC0u | (cp >> 6));
            mbstr[out++] = (DChar)(0x80u | (cp & 0x3Fu));
        }
        else if (cp < 0x10000u)
        {
            if (out + 3 > dstCap) break;
            mbstr[out++] = (DChar)(0xE0u | (cp >> 12));
            mbstr[out++] = (DChar)(0x80u | ((cp >> 6) & 0x3Fu));
            mbstr[out++] = (DChar)(0x80u | (cp & 0x3Fu));
        }
        else
        {
            if (out + 4 > dstCap) break;
            mbstr[out++] = (DChar)(0xF0u | (cp >> 18));
            mbstr[out++] = (DChar)(0x80u | ((cp >> 12) & 0x3Fu));
            mbstr[out++] = (DChar)(0x80u | ((cp >> 6) & 0x3Fu));
            mbstr[out++] = (DChar)(0x80u | (cp & 0x3Fu));
        }
    }
    return (DInt32)out;
}

DInt32 DStdLib::mbstowcsz(DWChar* wcstr, DCStr mbstr, DSizeT count)
{
    if (count == 0 || wcstr == NULL || mbstr == NULL) return 0;
    DSizeT maxB = (count > 0x3FFFFFFFu) ? 0x3FFFFFFFu : count;
    DSizeT i = 0;
    DSizeT out = 0;
    while (i < maxB && out < maxB)
    {
        const DByte b0 = (DByte)mbstr[i];
        if (b0 == 0)
        {
            wcstr[out++] = 0;
            break;
        }
        if (b0 < 0x80u)
        {
            wcstr[out++] = (DWChar)b0;
            ++i;
        }
        else if ((b0 & 0xE0u) == 0xC0u && (i + 1) < maxB && ((DByte)mbstr[i + 1] & 0xC0u) == 0x80u)
        {
            wcstr[out++] = (DWChar)(((DUInt32)(b0 & 0x1Fu) << 6) | ((DByte)mbstr[i + 1] & 0x3Fu));
            i += 2;
        }
        else if ((b0 & 0xF0u) == 0xE0u && (i + 2) < maxB && ((DByte)mbstr[i + 1] & 0xC0u) == 0x80u &&
                 ((DByte)mbstr[i + 2] & 0xC0u) == 0x80u)
        {
            wcstr[out++] = (DWChar)(((DUInt32)(b0 & 0x0Fu) << 12) | ((DUInt32)((DByte)mbstr[i + 1] & 0x3Fu) << 6) |
                                    ((DByte)mbstr[i + 2] & 0x3Fu));
            i += 3;
        }
        else if ((b0 & 0xF8u) == 0xF0u && (i + 3) < maxB && ((DByte)mbstr[i + 1] & 0xC0u) == 0x80u &&
                 ((DByte)mbstr[i + 2] & 0xC0u) == 0x80u && ((DByte)mbstr[i + 3] & 0xC0u) == 0x80u)
        {
            DUInt32 cp = ((DUInt32)(b0 & 0x07u) << 18) | ((DUInt32)((DByte)mbstr[i + 1] & 0x3Fu) << 12) |
                         ((DUInt32)((DByte)mbstr[i + 2] & 0x3Fu) << 6) | ((DByte)mbstr[i + 3] & 0x3Fu);
            i += 4;
            if (cp >= 0x10000u && cp <= 0x10FFFFu && (out + 2) <= maxB)
            {
                cp -= 0x10000u;
                wcstr[out++] = (DWChar)(0xD800u | (cp >> 10));
                wcstr[out++] = (DWChar)(0xDC00u | (cp & 0x3FFu));
            }
            else
            {
                wcstr[out++] = (DWChar)0xFFFDu;
            }
        }
        else
        {
            wcstr[out++] = (DWChar)0xFFFDu;
            ++i;
        }
    }
    return (DInt32)out;
}

static DAtomInt32 g_RandSeed = 1;    // LCG 状态 (bit pattern; 推进用 unsigned 算, 见 rand)
static DAtomInt32 g_RandSeeded = 0;  // 0 = 尚未播种 → rand() 首用自动播种

// 首用自动播种的熵源: 单调纳秒 (QPC / CLOCK_MONOTONIC, 与进程启动时刻相关) 折叠
// 本静态的地址 (ASLR, 每进程不同)。LCG 本就不是加密强度 (加密走 DCSPRNG),
// 这里只要求跨进程/跨启动序列不重复 —— 旧版种子恒 1 且生产代码从不 srand,
// 每个进程的第一批输出逐位相同 (GenGUID / WebSocket Sec-WebSocket-Key 因此跨机器同值)。
static DUInt32 _RandAutoSeed()
{
    DUInt64 ns = DBaseAPI::MonotonicNs();
    DUInt32 h = (DUInt32)(ns >> 32) ^ (DUInt32)ns ^ (DUInt32)(DSizeT)&g_RandSeed;
    h ^= h >> 16;
    h *= 0x7FEB352Du;
    h ^= h >> 15;
    h *= 0x846CA68Bu;
    h ^= h >> 16;  // splitmix32 finalizer
    return h ? h : 1;
}

DVoid DStdLib::srand(DUInt32 seed)
{
    DAtomStore32(&g_RandSeed, (DInt32)seed);
    DAtomStore32(&g_RandSeeded, 1);
}

DUInt32 DStdLib::rand()
{
    if (DAtomLoad32(&g_RandSeeded) == 0)
    {
        DUInt32 s = _RandAutoSeed();
        DInt32 expectedSeed = 1;
        DAtomCmpXchg32(&g_RandSeed, &expectedSeed, (DInt32)s);
        DInt32 expectedFlag = 0;
        DAtomCmpXchg32(&g_RandSeeded, &expectedFlag, 1);
    }
    // 状态推进走 CAS: 旧版对普通全局的读-改-写是 data race (TSan 可报)。
    DInt32 cur = DAtomLoad32(&g_RandSeed);
    for (;;)
    {
        DUInt32 next = (DUInt32)cur * 1103515245u + 12345u;  // unsigned 回绕, 定义良好
        if (DAtomCmpXchg32(&g_RandSeed, &cur, (DInt32)next)) return (next >> 16) & D_RAND_MAX;
    }
}


///////////////////////////////////////////////////////////////////
// string.h — SIMD (SSE2 / NEON) + SWAR 加速实现

[[maybe_unused]] static D_FORCE_INLINE DUInt32 _DStdLibCtz32(DUInt32 x)
{
#if defined(__GNUC__) || defined(__clang__)
    return (DUInt32)__builtin_ctz(x);
#elif defined(_MSC_VER)
    unsigned long idx = 0;
    _BitScanForward(&idx, x);
    return (DUInt32)idx;
#else
    DUInt32 n = 0;
    while ((x & 1u) == 0)
    {
        x >>= 1;
        ++n;
    }
    return n;
#endif
}

[[maybe_unused]] static D_FORCE_INLINE DUInt32 _DStdLibBsr32(DUInt32 x)
{
#if defined(__GNUC__) || defined(__clang__)
    return 31u - (DUInt32)__builtin_clz(x);
#elif defined(_MSC_VER)
    unsigned long idx = 0;
    _BitScanReverse(&idx, x);
    return (DUInt32)idx;
#else
    DUInt32 n = 0;
    while (x >>= 1)
    {
        ++n;
    }
    return n;
#endif
}

[[maybe_unused]] static D_FORCE_INLINE DUInt32 _DStdLibCtz64(DUInt64 x)
{
#if defined(__GNUC__) || defined(__clang__)
    return (DUInt32)__builtin_ctzll(x);
#elif defined(_MSC_VER) && (defined(_M_X64) || defined(_M_ARM64))
    unsigned long idx = 0;
    _BitScanForward64(&idx, x);
    return (DUInt32)idx;
#else
    const DUInt32 lo = (DUInt32)x;
    return (lo != 0) ? _DStdLibCtz32(lo) : (32u + _DStdLibCtz32((DUInt32)(x >> 32)));
#endif
}

[[maybe_unused]] static D_FORCE_INLINE DUInt32 _DStdLibBsr64(DUInt64 x)
{
#if defined(__GNUC__) || defined(__clang__)
    return 63u - (DUInt32)__builtin_clzll(x);
#elif defined(_MSC_VER) && (defined(_M_X64) || defined(_M_ARM64))
    unsigned long idx = 0;
    _BitScanReverse64(&idx, x);
    return (DUInt32)idx;
#else
    const DUInt32 hi = (DUInt32)(x >> 32);
    return (hi != 0) ? (32u + _DStdLibBsr32(hi)) : _DStdLibBsr32((DUInt32)x);
#endif
}

DVoid* DStdLib::memchr(const DVoid* buf, DInt32 c, DSizeT count)
{
    if (buf == NULL || count == 0) return NULL;
    const DByte uc = (const DByte)c;
    const DByte* su = (const DByte*)buf;
#if !defined(D_STDLIB_ASAN_ACTIVE) && defined(D_STDLIB_SSE2)
    // 先逐字节推进到 16B 对齐边界: C99/POSIX 规定 memchr 命中首字节后不得继续读取后续未映射页 (如 count=SIZE_MAX),
    // 16B 对齐 _mm_load_si128 既严格落在 [su, su+count) 内又永不跨 4KB 页边界。
    while (count > 0 && (((DSizeT)su) & 15u) != 0)
    {
        if (*su == uc) return (DVoid*)su;
        ++su;
        --count;
    }
    if (count >= 16)
    {
        const __m128i vTarget = _mm_set1_epi8((char)uc);
        while (count >= 16)
        {
            const __m128i chunk = _mm_load_si128((const __m128i*)su);
            const int mask = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vTarget));
            if (mask != 0)
            {
                return (DVoid*)(su + _DStdLibCtz32((DUInt32)mask));
            }
            su += 16;
            count -= 16;
        }
    }
#elif !defined(D_STDLIB_ASAN_ACTIVE) && defined(D_STDLIB_NEON) && defined(D_LITTLE_ENDIAN)
    while (count > 0 && (((DSizeT)su) & 15u) != 0)
    {
        if (*su == uc) return (DVoid*)su;
        ++su;
        --count;
    }
    if (count >= 16)
    {
        const uint8x16_t vTarget = vdupq_n_u8(uc);
        while (count >= 16)
        {
            const uint8x16_t eq = vceqq_u8(vld1q_u8(su), vTarget);
            const uint8x8_t narrowed = vshrn_n_u16(vreinterpretq_u16_u8(eq), 4);
            const DUInt64 mask64 = vget_lane_u64(vreinterpret_u64_u8(narrowed), 0);
            if (mask64 != 0)
            {
                return (DVoid*)(su + (_DStdLibCtz64(mask64) >> 2));
            }
            su += 16;
            count -= 16;
        }
    }
#endif
    for (; 0 < count; ++su, --count)
    {
        if (*su == uc)
        {
            return (DVoid*)su;
        }
    }
    return NULL;
}

DVoid* DStdLib::memrchr(const DVoid* buf, DInt32 c, DSizeT count)
{
    if (buf == NULL || count == 0) return NULL;
    const DByte uc = (const DByte)c;
    const DByte* su = (const DByte*)buf;
#if defined(D_STDLIB_SSE2)
    if (count >= 16)
    {
        const __m128i vTarget = _mm_set1_epi8((char)uc);
        while (count >= 16)
        {
            const DByte* p = su + count - 16;
            const __m128i chunk = _mm_loadu_si128((const __m128i*)p);
            const int mask = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vTarget));
            if (mask != 0)
            {
                return (DVoid*)(p + _DStdLibBsr32((DUInt32)mask));
            }
            count -= 16;
        }
    }
#elif defined(D_STDLIB_NEON) && defined(D_LITTLE_ENDIAN)
    if (count >= 16)
    {
        const uint8x16_t vTarget = vdupq_n_u8(uc);
        while (count >= 16)
        {
            const DByte* p = su + count - 16;
            const uint8x16_t eq = vceqq_u8(vld1q_u8(p), vTarget);
            const uint8x8_t narrowed = vshrn_n_u16(vreinterpretq_u16_u8(eq), 4);
            const DUInt64 mask64 = vget_lane_u64(vreinterpret_u64_u8(narrowed), 0);
            if (mask64 != 0)
            {
                return (DVoid*)(p + (_DStdLibBsr64(mask64) >> 2));
            }
            count -= 16;
        }
    }
#endif
    while (count > 0)
    {
        --count;
        if (su[count] == uc)
        {
            return (DVoid*)(su + count);
        }
    }
    return NULL;
}

#ifndef D_FORCE_INLINE
#if defined(_MSC_VER)
#define D_FORCE_INLINE __forceinline
#elif defined(__GNUC__) || defined(__clang__)
#define D_FORCE_INLINE inline __attribute__((always_inline))
#else
#define D_FORCE_INLINE inline
#endif
#endif

// Portable unaligned u64 load/store. UBSan-clean (no strict-align violation),
// compiler emits single LDR/STR instruction on modern targets.
//   MSVC:        __unaligned 关键字
//   GCC/Clang:   __builtin_memcpy (8-byte inline'd to one load/store)
//   Fallback:    byte loop (慢但安全)
static D_FORCE_INLINE DUInt64 _DLoad64UA(const DByte* p)
{
#if defined(_MSC_VER)
    return *(__unaligned const DUInt64*)p;
#elif defined(__GNUC__) || defined(__clang__)
    DUInt64 v;
    __builtin_memcpy(&v, p, 8);
    return v;
#else
    DUInt64 v = 0;
    for (DInt32 i = 0; i < 8; i++)
        v |= ((DUInt64)p[i]) << (i * 8);
    return v;
#endif
}

static D_FORCE_INLINE DUInt32 _DLoad32UA(const DByte* p)
{
#if defined(_MSC_VER)
    return *(__unaligned const DUInt32*)p;
#elif defined(__GNUC__) || defined(__clang__)
    DUInt32 v;
    __builtin_memcpy(&v, p, 4);
    return v;
#else
    DUInt32 v = 0;
    for (DInt32 i = 0; i < 4; i++)
        v |= ((DUInt32)p[i]) << (i * 8);
    return v;
#endif
}

static D_FORCE_INLINE DVoid _DStore64UA(DByte* p, DUInt64 v)
{
#if defined(_MSC_VER)
    *(__unaligned DUInt64*)p = v;
#elif defined(__GNUC__) || defined(__clang__)
    __builtin_memcpy(p, &v, 8);
#else
    for (DInt32 i = 0; i < 8; i++)
        p[i] = (DByte)((v >> (i * 8)) & 0xFF);
#endif
}

static D_FORCE_INLINE DVoid _DStore32UA(DByte* p, DUInt32 v)
{
#if defined(_MSC_VER)
    *(__unaligned DUInt32*)p = v;
#elif defined(__GNUC__) || defined(__clang__)
    __builtin_memcpy(p, &v, 4);
#else
    for (DInt32 i = 0; i < 4; i++)
        p[i] = (DByte)((v >> (i * 8)) & 0xFF);
#endif
}

// ===========================================================================
// [FREESTANDING] mem* 自递归守卫 —— DREAM_NO_CRT (Windows/MSVC) 专属.
//
// 现象 (历史): no-CRT **Release** 下首个运行期奇数长度 memset (如字形位图 w*h
// 字节) 栈溢出 (0xC00000FD). Debug / CRT 模式正常.
//
// 根因: MSVC /O2 的 loop-idiom recognition 把 memset 尾部那段 `for(;i<count;++i)
// p[i]=uc;` 逐字节填充循环识别成 `call memset`. freestanding 下全局 `memset`
// 符号是 DCRTStubs.cpp 的转发桩 (`jmp DStdLib::memset`), 于是
//   DStdLib::memset --(尾循环被改写)--> call memset --(转发桩)--> DStdLib::memset
// 成环. 且 SWAR 头每轮吃 8 字节, 尾部 <8 字节, 递归时 count 不变 → 无限递归爆栈.
//
// 修法演进:
//   v1: `#pragma optimize("",off)` 包住整组 — 正确但让全库 memset/memcpy 在
//       no-CRT Release 跑 /Od 代码 (全局热路径, 代价大).
//       (实测 `#pragma function(memset)` 无效, 仍 emit call memset.)
//   v2 (现): memset/memcpy/memmove 在 NO_CRT+MSVC 下改用 __stosb/__movsb
//       intrinsic (rep stosb/movsb). intrinsic 是编译器眼里的"终态指令序列",
//       不参与 idiom recognition, 不可能再被改写成 call memset; 函数恢复 /O2.
//       ERMSB (Ivy Bridge+) 下 rep stosb/movsb 对中大块是微码优化路径, 性能
//       接近 SIMD memcpy. x86/x64 MSVC 都有这两个 intrinsic.
//   memcmp 无对应 intrinsic, 也无 MSVC idiom (返回值语义不可改写成库调用),
//   维持 SWAR + /O2 不动.
// ===========================================================================
#if defined(DREAM_NO_CRT) && defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
extern "C"
{
    void __stosb(unsigned char* Destination, unsigned char Data, size_t Count);
    void __movsb(unsigned char* Destination, unsigned char const* Source, size_t Count);
}
#pragma intrinsic(__stosb, __movsb)

// 小块 (<=32B) 拷贝: rep movsb 有约 20~30 周期的启动延迟 (Ice Lake 以前), 而 DString / DBuffer 头 / 日志里
// 8~32B 的拷贝最常见 (dream_perf 实测 memcpy 8~32B 各 ~7ns, 即全是启动开销)。这里用"先把头尾若干块都 load
// 进寄存器、再统一 store"的重叠写法: 无循环 (不会被 idiom recognition 改写成 call memcpy 成环), 且因为
// load 全在 store 之前, 源/目标重叠时同样正确 —— memmove 的小块也直接复用。
//   n==0 什么都不做; 1..3 用 s[0] / s[n>>1] / s[n-1] 三字节覆盖; 4..7 两个 32 位; 8..15 两个 64 位;
//   16..32 四个 64 位 (头 16 + 尾 16 覆盖整段)。
static D_FORCE_INLINE DVoid _DCopySmall(DByte* d, const DByte* s, DSizeT n)
{
    if (n >= 16)
    {
        const DUInt64 a = _DLoad64UA(s), b = _DLoad64UA(s + 8);
        const DUInt64 c = _DLoad64UA(s + n - 16), e = _DLoad64UA(s + n - 8);
        _DStore64UA(d, a);
        _DStore64UA(d + 8, b);
        _DStore64UA(d + n - 16, c);
        _DStore64UA(d + n - 8, e);
    }
    else if (n >= 8)
    {
        const DUInt64 a = _DLoad64UA(s), b = _DLoad64UA(s + n - 8);
        _DStore64UA(d, a);
        _DStore64UA(d + n - 8, b);
    }
    else if (n >= 4)
    {
        const DUInt32 a = _DLoad32UA(s), b = _DLoad32UA(s + n - 4);
        _DStore32UA(d, a);
        _DStore32UA(d + n - 4, b);
    }
    else if (n > 0)
    {
        const DByte x = s[0], y = s[n >> 1], z = s[n - 1];
        d[0] = x;
        d[n >> 1] = y;
        d[n - 1] = z;
    }
}
#endif

DInt32 DStdLib::memcmp(const DVoid* buf1, const DVoid* buf2, DSizeT count)
{
    if (count == 0 || buf1 == buf2) return 0;
    const DByte* su1 = (const DByte*)buf1;
    const DByte* su2 = (const DByte*)buf2;
#if defined(D_STDLIB_SSE2)
    while (count >= 16)
    {
        const __m128i a16 = _mm_loadu_si128((const __m128i*)su1);
        const __m128i b16 = _mm_loadu_si128((const __m128i*)su2);
        const int eqMask = _mm_movemask_epi8(_mm_cmpeq_epi8(a16, b16));
        if (eqMask != 0xFFFF)
        {
            const DUInt32 diffIdx = _DStdLibCtz32((DUInt32)(eqMask ^ 0xFFFF));
            return (su1[diffIdx] < su2[diffIdx]) ? -1 : +1;
        }
        su1 += 16;
        su2 += 16;
        count -= 16;
    }
#elif defined(D_STDLIB_NEON) && defined(D_LITTLE_ENDIAN)
    while (count >= 16)
    {
        const uint8x16_t eq = vceqq_u8(vld1q_u8(su1), vld1q_u8(su2));
        const uint8x8_t narrowed = vshrn_n_u16(vreinterpretq_u16_u8(eq), 4);
        const DUInt64 mask64 = vget_lane_u64(vreinterpret_u64_u8(narrowed), 0);
        if (mask64 != 0xFFFFFFFFFFFFFFFFULL)
        {
            const DUInt32 diffIdx = _DStdLibCtz64(~mask64) >> 2;
            return (su1[diffIdx] < su2[diffIdx]) ? -1 : +1;
        }
        su1 += 16;
        su2 += 16;
        count -= 16;
    }
#endif
    // SWAR 8-byte. unaligned 通过 _DLoad64UA 安全包装 (UBSan-clean).
    while (count >= 8)
    {
        DUInt64 a = _DLoad64UA(su1);
        DUInt64 b = _DLoad64UA(su2);
        if (a != b)
        {
            for (DInt32 i = 0; i < 8; i++)
                if (su1[i] != su2[i]) return (su1[i] < su2[i]) ? -1 : +1;
        }
        su1 += 8;
        su2 += 8;
        count -= 8;
    }
    for (; count > 0; ++su1, ++su2, --count)
    {
        if (*su1 != *su2) return (*su1 < *su2) ? -1 : +1;
    }
    return 0;
}

DVoid* DStdLib::memcpy(DVoid* dest, const DVoid* src, DSizeT count)
{
#if defined(DREAM_NO_CRT) && defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    // rep movsb intrinsic — 防 idiom recognition 改写成 call memcpy 回环
    // (见上方守卫注释); ERMSB 下中大块性能佳, 函数保持 /O2。
    // <=32B 走无循环的重叠 load/store (见 _DCopySmall), 绕开 rep movsb 的启动延迟。
    if (count <= 32)
    {
        _DCopySmall((DByte*)dest, (const DByte*)src, count);
        return dest;
    }
    __movsb((unsigned char*)dest, (const unsigned char*)src, count);
    return dest;
#elif defined(DREAM_NO_CRT) && defined(_MSC_VER) && (defined(_M_ARM64) || defined(_M_ARM64EC))
    // MSVC ARM64 no-CRT: use __iso_volatile_* so /O2 idiom recognition never emits recursive bl memcpy.
    volatile __int8* d = (volatile __int8*)dest;
    const volatile __int8* s = (const volatile __int8*)src;
    while (count >= 8)
    {
        __iso_volatile_store64((volatile __int64*)d, __iso_volatile_load64((const volatile __int64*)s));
        d += 8;
        s += 8;
        count -= 8;
    }
    while (count > 0)
    {
        __iso_volatile_store8(d++, __iso_volatile_load8(s++));
        --count;
    }
    return dest;
#else
    DByte* d = (DByte*)dest;
    const DByte* s = (const DByte*)src;
    while (count >= 8)
    {
        _DStore64UA(d, _DLoad64UA(s));
        d += 8;
        s += 8;
        count -= 8;
    }
    for (; count > 0; --count)
        *d++ = *s++;
    return dest;
#endif
}

DVoid* DStdLib::memmove(DVoid* dest, const DVoid* src, DSizeT count)
{
#if defined(DREAM_NO_CRT) && defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    unsigned char* d = (unsigned char*)dest;
    const unsigned char* s = (const unsigned char*)src;
    if (count <= 32)
    {
        // 头尾先 load 再 store, 前后重叠都正确 (见 _DCopySmall)。
        _DCopySmall(d, s, count);
        return dest;
    }
    if (s < d && d < s + count)
    {
        DSizeT delta = (DSizeT)(d - s);
        if (delta >= 64)
        {
            // 重叠且 dest 在后 — 不能直接前向 rep movsb. 按 delta = d-s (重叠偏移)
            // 分块**从尾往头**拷: 每块 chunk ≤ delta, 块内 src/dest 区间不相交
            // (dest 块起点 = src 块终点 + (delta-chunk) ≥ src 块终点), 且后块先拷
            // 保证源数据未被覆盖. 避免逐字节后向循环被 idiom recognition 盯上.
            while (count > 0)
            {
                DSizeT chunk = (count < delta) ? count : delta;
                count -= chunk;
                __movsb(d + count, s + count, chunk);
            }
        }
        else
        {
            // delta < 64: 上面按 delta 切块会退化成大量 1~63 字节的 rep movsb (dream_perf 实测 delta=1 的 4KB
            // memmove 只有 ~50MB/s, 即 4096 次 1 字节 rep movsb —— 而 DString::Insert/Delete 正是这个形状)。
            // 改成从尾往头每次 8 字节 load→store: 每次先 load 到寄存器再 store, store 区间 [s+i+delta, s+i+delta+8)
            // 只落在已经读走的高地址上, 不会踩到还没读的 [s, s+i); 对任意 delta>=1 都正确。无字节循环 ——
            // 头部不足 8 字节的零头走 _DCopySmall (straight-line), 不给 idiom recognition 留机会。
            DSizeT i = count;
            while (i >= 8)
            {
                i -= 8;
                _DStore64UA(d + i, _DLoad64UA(s + i));
            }
            if (i > 0) _DCopySmall(d, s, i);
        }
    }
    else
    {
        __movsb(d, s, count);
    }
    return dest;
#elif defined(DREAM_NO_CRT) && defined(_MSC_VER) && (defined(_M_ARM64) || defined(_M_ARM64EC))
    // MSVC ARM64 no-CRT: use __iso_volatile_* so /O2 idiom recognition never emits recursive bl memmove.
    volatile __int8* d = (volatile __int8*)dest;
    const volatile __int8* s = (const volatile __int8*)src;
    if (s < d && d < s + count)
    {
        while (count >= 8)
        {
            count -= 8;
            __iso_volatile_store64((volatile __int64*)(d + count),
                                   __iso_volatile_load64((const volatile __int64*)(s + count)));
        }
        while (count > 0)
        {
            --count;
            __iso_volatile_store8(d + count, __iso_volatile_load8(s + count));
        }
    }
    else
    {
        while (count >= 8)
        {
            __iso_volatile_store64((volatile __int64*)d, __iso_volatile_load64((const volatile __int64*)s));
            d += 8;
            s += 8;
            count -= 8;
        }
        while (count > 0)
        {
            __iso_volatile_store8(d++, __iso_volatile_load8(s++));
            --count;
        }
    }
    return dest;
#else
    DChar* sc1 = (DChar*)dest;
    const DChar* sc2 = (const DChar*)src;
    if (sc2 < sc1 && sc1 < sc2 + count)
    {
        for (sc1 += count, sc2 += count; 0 < count; --count)
        {
            *--sc1 = *--sc2;  // copy backwards
        }
    }
    else
    {
        for (; 0 < count; --count)
        {
            *sc1++ = *sc2++;  // copy forwards
        }
    }
    return dest;
#endif
}

DVoid* DStdLib::memcpy_s(DVoid* dest, DSizeT dstcap, const DVoid* src, DSizeT count)
{
    // count > dstcap 一定是调用方 bug (dlen 算错)。debug 断言抓现行，release 截断
    // 到 dstcap 以避免写穿目标缓冲 (把堆破坏降级为可控的截断)。
    if (count > dstcap)
    {
        DAssert(false);
        count = dstcap;
    }
    return DStdLib::memcpy(dest, src, count);
}

DVoid* DStdLib::memmove_s(DVoid* dest, DSizeT dstcap, const DVoid* src, DSizeT count)
{
    if (count > dstcap)
    {
        DAssert(false);
        count = dstcap;
    }
    return DStdLib::memmove(dest, src, count);
}

DVoid* DStdLib::memset(DVoid* dest, DInt32 c, DSizeT count)
{
#if defined(DREAM_NO_CRT) && defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))
    // rep stosb intrinsic — 这是当初自递归爆栈的肇事函数 (尾字节循环被 /O2
    // idiom recognition 改写成 call memset, 经 DCRTStubs 转发桩成环). intrinsic
    // 不参与 idiom recognition, 函数保持 /O2. 见上方守卫注释.
    __stosb((unsigned char*)dest, (unsigned char)c, count);
    return dest;
#elif defined(DREAM_NO_CRT) && defined(_MSC_VER) && (defined(_M_ARM64) || defined(_M_ARM64EC))
    // MSVC ARM64 no-CRT: use __iso_volatile_* so /O2 idiom recognition never emits recursive bl memset.
    const DByte uc = (DByte)c;
    const __int64 word = (__int64)((DUInt64)uc * 0x0101010101010101ULL);
    volatile __int8* p = (volatile __int8*)dest;
    while (count >= 8)
    {
        __iso_volatile_store64((volatile __int64*)p, word);
        p += 8;
        count -= 8;
    }
    while (count > 0)
    {
        __iso_volatile_store8(p++, (__int8)uc);
        --count;
    }
    return dest;
#else
    const DByte uc = (DByte)c;
    DByte* p = (DByte*)dest;
    // SWAR 8 字节 (优化): 把字节广播成 u64, 一次写 8 字节, 尾部逐字节。与 memcpy/
    // memcmp 的 8 字节步进对齐。DMemZero 极常用, 中大块收益明显。
    const DUInt64 word = (DUInt64)uc * 0x0101010101010101ULL;
    DSizeT i = 0;
    for (; i + 8 <= count; i += 8)
    {
        _DStore64UA(p + i, word);
    }
    for (; i < count; ++i)
    {
        p[i] = uc;
    }
    return dest;
#endif
}


DChar* DStdLib::strcat(DChar* strDest, DCStr strSource)
{
    DChar* s = strDest;
    for (; *s != '\0'; ++s)
        ;
    for (; (*s = *strSource) != '\0'; ++s, ++strSource)
        ;

    return strDest;
}

// 查找一个字符. C99 §7.21.5.2: 末尾的 '\0' 也算 string 的一部分,
// 必须能被 c=='\0' 找到 (即 strchr("", '\0') != NULL).
// 旧码 `if (str[0] == 0) return nullptr;` 早退导致 strchr("xxx", 0) 误返
// NULL, 跟 musl libc-test / glibc tst-strchr-1 不一致.
DChar* DStdLib::strchr(DCStr str, DInt32 c)
{
    if (str == nullptr) return nullptr;

    const DChar ch = (DChar)c;
    for (; *str != ch; ++str)
    {
        if (*str == '\0') return nullptr;
    }
    return (DChar*)str;
}

// 同 strchr (c 按 char 比; 末尾的 '\0' 也算串的一部分), 只是按对齐的 4 字节一组扫。
// 台账 §2.22 修了三处: 原来拿 char 跟 int c 直接比 —— char 带符号的平台 (x86/x64、苹果 arm64) 上
// c >= 0x80 按正数传永远对不上; 组判定掩码用 ~v 而不是 ~(v ^ 掩码), 整组都是高位字节
// (UTF-8 中文) 时判不出来; 空串找 '\0' 返 NULL。组读可能越过 NUL 读同组剩余字节 (不跨页), 同 strlen。
DChar* D_NO_ASAN DStdLib::strchr_q(DCStr str, DInt32 c)
{
    if (str == nullptr) return nullptr;
#if defined(D_STDLIB_ASAN_ACTIVE)
    return DStdLib::strchr(str, c);
#else

    const DByte* pCur = (const DByte*)str;
    const DByte ch = (DByte)c;
    const DUInt32 nMask = (DUInt32)ch * 0x01010101u;

    for (;;)
    {
        // 当地址不是4的倍数时，逐个看
        while (((DSizeT)pCur) & 3)
        {
        schk1:
            if (pCur[0] == ch) goto findtoken;
        schk2:
            if (pCur[0] == 0) goto notfindtoken;
            ++pCur;
        }
        // 否则每4字节一拷贝
        for (;;)
        {
            DUInt32 v = _DLoad32UA((const DByte*)pCur);
            DUInt32 x = v ^ nMask;  // 等于 ch 的字节在 x 里是 0
            // 组里有字节 == ch: 标准 haszero(x), 掩码要用 ~x
            if ((x - 0x01010101u) & (~x) & 0x80808080u) goto schk1;
            // 4个字节中有 0
            if ((v - 0x01010101u) & (~v) & 0x80808080u) goto schk2;
            pCur += 4;
        }
    }
findtoken:
    return (DChar*)pCur;
notfindtoken:
    return nullptr;
#endif
}

DInt32 DStdLib::strcmp(DCStr str1, DCStr str2)
{
    for (; *str1 == *str2; ++str1, ++str2)
    {
        if (*str1 == '\0') return 0;
    }
    return (*(DByte*)str1 < *(DByte*)str2) ? -1 : +1;
}

// setlocale 恒是 "C": C locale 下 strcoll 与 strcmp 同序 (C99 §7.21.4.3; 台账 §2.28 —— 原来恒返 0, 任何两个串都算相等)
DInt32 DStdLib::strcoll(DCStr string1, DCStr string2)
{
    return DStdLib::strcmp(string1, string2);
}

DChar* DStdLib::strcpy(DChar* strDest, DCStr strSource)
{
    DChar* s = strDest;
    for (s = strDest; (*s++ = *strSource++) != '\0';)
        ;
    return strDest;
}


DSizeT DStdLib::strcspn(DCStr str, DCStr strCharSet)
{
    const DChar* sc1 = str;
    for (; *sc1 != '\0'; ++sc1)
    {
        for (const DChar* sc2 = strCharSet; *sc2 != '\0'; ++sc2)
        {
            if (*sc1 == *sc2)
            {
                return (sc1 - str);
            }
        }
    }

    return (sc1 - str);
}

// errno -> 字符串表; 实现搬到 DBaseAPI::strerror_msg (DAPI.cpp 唯一允许 include
// <errno.h> 拿 E* 常量的地方). DStdLib 这里只做 const cast (历史 API 返非 const).
DChar* DStdLib::strerror(DInt32 errnum)
{
    return (DChar*)DBaseAPI::strerror_msg(errnum);
}

DUInt32 D_NO_ASAN DStdLib::strlen(DCStr str)
{
    if (str == nullptr) return 0;

#if defined(D_STDLIB_ASAN_ACTIVE)
    const DChar* p = str;
    while (*p != '\0')
        ++p;
    return (DUInt32)(p - str);
#elif defined(D_STDLIB_SSE2)
    // 16 字节对齐读取永不跨 4KB 页边界; 起始对齐块内的前导字节由右移掩掉。
    const DSizeT addr = (DSizeT)str;
    const DUInt32 misalign = (DUInt32)(addr & 15u);
    const DByte* pAligned = (const DByte*)(addr & ~(DSizeT)15u);
    const __m128i zero = _mm_setzero_si128();
    DUInt32 umask = (DUInt32)_mm_movemask_epi8(_mm_cmpeq_epi8(_mm_load_si128((const __m128i*)pAligned), zero));
    umask >>= misalign;
    if (umask != 0)
    {
        return _DStdLibCtz32(umask);
    }
    pAligned += 16;
    for (;;)
    {
        umask = (DUInt32)_mm_movemask_epi8(_mm_cmpeq_epi8(_mm_load_si128((const __m128i*)pAligned), zero));
        if (umask != 0)
        {
            return (DUInt32)((pAligned - (const DByte*)str) + _DStdLibCtz32(umask));
        }
        pAligned += 16;
    }
#elif defined(D_STDLIB_NEON) && defined(D_LITTLE_ENDIAN)
    const DSizeT addr = (DSizeT)str;
    const DUInt32 misalign = (DUInt32)(addr & 15u);
    const DByte* pAligned = (const DByte*)(addr & ~(DSizeT)15u);
    const uint8x16_t zero = vdupq_n_u8(0);
    uint8x16_t eq = vceqq_u8(vld1q_u8(pAligned), zero);
    uint8x8_t narrowed = vshrn_n_u16(vreinterpretq_u16_u8(eq), 4);
    DUInt64 mask64 = vget_lane_u64(vreinterpret_u64_u8(narrowed), 0);
    mask64 >>= (misalign * 4u);
    if (mask64 != 0)
    {
        return _DStdLibCtz64(mask64) >> 2;
    }
    pAligned += 16;
    for (;;)
    {
        eq = vceqq_u8(vld1q_u8(pAligned), zero);
        narrowed = vshrn_n_u16(vreinterpretq_u16_u8(eq), 4);
        mask64 = vget_lane_u64(vreinterpret_u64_u8(narrowed), 0);
        if (mask64 != 0)
        {
            return (DUInt32)((pAligned - (const DByte*)str) + (_DStdLibCtz64(mask64) >> 2));
        }
        pAligned += 16;
    }
#else
    // 三段式 SWAR 回退 (非 SSE2/NEON 目标): 先 4 对齐, 再补齐 8 对齐, 主体 8 字节组扫描。
    const char* pCur = str;

    while ((((DSizeT)pCur) & 3) != 0)
    {
        if (*pCur == 0) return (DUInt32)(pCur - str);
        ++pCur;
    }

    if ((((DSizeT)pCur) & 7) != 0)
    {
        DUInt32 v4 = _DLoad32UA((const DByte*)pCur);
        if ((v4 - 0x01010101u) & (~v4) & 0x80808080u)
        {
            while (*pCur != 0)
                ++pCur;
            return (DUInt32)(pCur - str);
        }
        pCur += 4;
    }

    for (;;)
    {
        DUInt64 v = _DLoad64UA((const DByte*)pCur);
        if ((v - 0x0101010101010101ULL) & (~v) & 0x8080808080808080ULL) break;
        pCur += 8;
    }

    while (*pCur != 0)
        ++pCur;
    return (DUInt32)(pCur - str);
#endif
}

DSizeT DStdLib::strnlen(DCStr str, DSizeT maxlen)
{
    if (str == nullptr || maxlen == 0) return 0;
#if !defined(D_STDLIB_ASAN_ACTIVE) && (defined(D_STDLIB_SSE2) || (defined(D_STDLIB_NEON) && defined(D_LITTLE_ENDIAN)))
    // strnlen 绝不可直接调非对齐 memchr(str, 0, maxlen): 当实际串短于 maxlen (如 maxlen=SIZE_MAX 或串贴近页尾) 时,
    // 非对齐 16B 读取会越过 '\0' 跨页触发段错误! 先逐字节对齐到 16B, 再仅在剩余 >=16 时做对齐块扫描, 尾部逐字节收口。
    const DByte* p = (const DByte*)str;
    DSizeT rem = maxlen;
    while (rem > 0 && (((DSizeT)p) & 15u) != 0)
    {
        if (*p == 0) return (DSizeT)((const DChar*)p - str);
        ++p;
        --rem;
    }
#if defined(D_STDLIB_SSE2)
    if (rem >= 16)
    {
        const __m128i zero = _mm_setzero_si128();
        while (rem >= 16)
        {
            const DUInt32 umask = (DUInt32)_mm_movemask_epi8(_mm_cmpeq_epi8(_mm_load_si128((const __m128i*)p), zero));
            if (umask != 0)
            {
                return (DSizeT)(((const DChar*)p - str) + _DStdLibCtz32(umask));
            }
            p += 16;
            rem -= 16;
        }
    }
#else
    if (rem >= 16)
    {
        const uint8x16_t zero = vdupq_n_u8(0);
        while (rem >= 16)
        {
            const uint8x16_t eq = vceqq_u8(vld1q_u8(p), zero);
            const uint8x8_t narrowed = vshrn_n_u16(vreinterpretq_u16_u8(eq), 4);
            const DUInt64 mask64 = vget_lane_u64(vreinterpret_u64_u8(narrowed), 0);
            if (mask64 != 0)
            {
                return (DSizeT)(((const DChar*)p - str) + (_DStdLibCtz64(mask64) >> 2));
            }
            p += 16;
            rem -= 16;
        }
    }
#endif
    while (rem > 0)
    {
        if (*p == 0) return (DSizeT)((const DChar*)p - str);
        ++p;
        --rem;
    }
    return maxlen;
#else
    for (DSizeT i = 0; i < maxlen; ++i)
    {
        if (str[i] == '\0') return i;
    }
    return maxlen;
#endif
}

DUInt32 D_NO_ASAN DStdLib::strlen_q(DCStr str, DUInt32 maxlen)
{
    if (str == nullptr || maxlen == 0) return 0;
    return (DUInt32)DStdLib::strnlen(str, (DSizeT)maxlen);
}

DChar* DStdLib::strncat(DChar* strDest, DCStr strSource, DSizeT count)
{
    DChar* s = strDest;
    for (; *s != '\0'; ++s)
        ;  // find end of s1[]

    for (; 0 < count && *strSource != '\0'; --count)
        *s++ = *strSource++;  // copy at most n chars from s2[]

    *s = '\0';
    return strDest;
}

DInt32 DStdLib::strncmp(DCStr string1, DCStr string2, DSizeT count)
{
    for (; 0 < count; ++string1, ++string2, --count)
    {
        if (*string1 != *string2)
        {
            return ((*(DByte*)string1 < *(DByte*)string2) ? -1 : +1);
        }
        else if (*string1 == '\0')
        {
            return 0;
        }
    }
    return 0;
}


DChar* DStdLib::strncpy(DChar* strDest, DCStr strSource, DSizeT count)
{
    DChar* s = strDest;
    for (; 0 < count && *strSource != '\0'; --count)
        *s++ = *strSource++;  // copy at most count chars from strSource[]
    for (; 0 < count; --count)
        *s++ = '\0';

    return strDest;
}

DChar* DStdLib::strpbrk(DCStr str, DCStr strCharSet)
{
    const DChar *sc1 = str, *sc2;
    for (sc1 = str; *sc1 != '\0'; ++sc1)
    {
        for (sc2 = strCharSet; *sc2 != '\0'; ++sc2)
        {
            if (*sc1 == *sc2) return (DChar*)sc1;
        }
    }
    return NULL;
}

DChar* DStdLib::strrchr(DCStr str, DInt32 c)
{
    if (str == nullptr) return nullptr;
    const DSizeT len = (DSizeT)DStdLib::strlen(str);
    if ((DChar)c == '\0') return (DChar*)(str + len);
    return (DChar*)DStdLib::memrchr(str, (DByte)(DChar)c, len);
}

DSizeT DStdLib::strspn(DCStr str, DCStr strCharSet)
{
    const DChar *sc1, *sc2;

    for (sc1 = str; *sc1 != '\0'; ++sc1)
    {
        for (sc2 = strCharSet;; ++sc2)
        {
            if (*sc2 == '\0')
                return (sc1 - str);
            else if (*sc1 == *sc2)
                break;
        }
    }
    return (sc1 - str);
}

// Crochemore-Perrin Critical Factorization: 计算按字典序 (< 或 >) 的最大后缀起点与周期, O(M) 时间 / O(1) 空间。
static DSizeT _TwoWayMaxSuffix(const DByte* n, DSizeT needleLen, DBool revCmp, DSizeT* pPeriod)
{
    DSizeT ms = ~(DSizeT)0;  // 无符号 -1 (ms + 1 == 0)
    DSizeT j = 0;
    DSizeT k = 1;
    DSizeT p = 1;
    while (j + k < needleLen)
    {
        const DByte a = n[j + k];
        const DByte b = n[ms + k];
        const DBool less = revCmp ? (b < a) : (a < b);
        if (less)
        {
            j += k;
            k = 1;
            p = j - ms;
        }
        else if (a == b)
        {
            if (k != p)
            {
                ++k;
            }
            else
            {
                j += p;
                k = 1;
            }
        }
        else
        {
            ms = j++;
            k = 1;
            p = 1;
        }
    }
    *pPeriod = p;
    return ms;
}

DVoid* DStdLib::memmem(const DVoid* haystack, DSizeT haystackLen, const DVoid* needle, DSizeT needleLen)
{
    if (needleLen == 0) return (DVoid*)haystack;
    if (haystack == nullptr || needle == nullptr || haystackLen < needleLen) return nullptr;

    const DByte* h = (const DByte*)haystack;
    const DByte* n = (const DByte*)needle;
    if (needleLen == 1)
    {
        return DStdLib::memchr(h, n[0], haystackLen);
    }
    if (needleLen == 2)
    {
        const DByte n0 = n[0];
        const DByte n1 = n[1];
        DSizeT rem = haystackLen - 1;
        const DByte* cur = h;
        while (rem > 0)
        {
            const DByte* hit = (const DByte*)DStdLib::memchr(cur, n0, rem);
            if (!hit) return nullptr;
            if (hit[1] == n1) return (DVoid*)hit;
            const DSizeT adv = (DSizeT)(hit - cur) + 1;
            cur += adv;
            rem -= adv;
        }
        return nullptr;
    }

    // Two-Way 算法 (Crochemore-Perrin 1991): 最坏 O(N+M) 时间, O(1) 额外空间, 结合 SIMD memchr 尾字节快跳。
    DSizeT p1 = 1, p2 = 1;
    const DSizeT ms1 = _TwoWayMaxSuffix(n, needleLen, false, &p1);
    const DSizeT ms2 = _TwoWayMaxSuffix(n, needleLen, true, &p2);
    DSizeT ell;
    DSizeT per;
    if (ms1 + 1 > ms2 + 1)
    {
        ell = ms1 + 1;
        per = p1;
    }
    else
    {
        ell = ms2 + 1;
        per = p2;
    }

    const DSizeT limit = haystackLen - needleLen;
    const DByte lastByte = n[needleLen - 1];
    if (ell + per <= needleLen && DStdLib::memcmp(n, n + per, ell) == 0)
    {
        // 周期模式串: 用 mem 记住已匹配的前缀长度, 避免重复比较已扫描字节
        DSizeT pos = 0;
        DSizeT mem = 0;
        while (pos <= limit)
        {
            if (mem == 0)
            {
                const DByte* hit = (const DByte*)DStdLib::memchr(h + pos + needleLen - 1, lastByte, limit - pos + 1);
                if (!hit) return nullptr;
                pos = (DSizeT)(hit - h) - (needleLen - 1);
            }
            DSizeT i = (ell > mem) ? ell : mem;
            while (i < needleLen && n[i] == h[pos + i])
            {
                ++i;
            }
            if (i < needleLen)
            {
                pos += i - ell + 1;
                mem = 0;
                continue;
            }
            DSizeT j = ell;
            while (j > mem && n[j - 1] == h[pos + j - 1])
            {
                --j;
            }
            if (j <= mem)
            {
                return (DVoid*)(h + pos);
            }
            pos += per;
            mem = needleLen - per;
        }
    }
    else
    {
        // 非周期模式串: 下界周期 max(ell, needleLen - ell) + 1
        per = ((ell > needleLen - ell) ? ell : (needleLen - ell)) + 1;
        DSizeT pos = 0;
        while (pos <= limit)
        {
            const DByte* hit = (const DByte*)DStdLib::memchr(h + pos + needleLen - 1, lastByte, limit - pos + 1);
            if (!hit) return nullptr;
            pos = (DSizeT)(hit - h) - (needleLen - 1);

            DSizeT i = ell;
            while (i < needleLen && n[i] == h[pos + i])
            {
                ++i;
            }
            if (i < needleLen)
            {
                pos += i - ell + 1;
                continue;
            }
            DSizeT j = ell;
            while (j > 0 && n[j - 1] == h[pos + j - 1])
            {
                --j;
            }
            if (j == 0)
            {
                return (DVoid*)(h + pos);
            }
            pos += per;
        }
    }
    return nullptr;
}

DChar* DStdLib::strstr(DCStr str, DCStr strSearch)
{
    if (str == nullptr || strSearch == nullptr) return nullptr;
    if (strSearch[0] == '\0') return (DChar*)str;
    if (str[0] == '\0') return nullptr;
    if (strSearch[1] == '\0') return DStdLib::strchr(str, (DByte)strSearch[0]);

    const DSizeT needleLen = (DSizeT)DStdLib::strlen(strSearch);
    // 渐进式窗口 strnlen + Two-Way memmem: 短命中无需预先 strlen 扫完整条长 haystack,
    // 恶意退化输入 (如 "aaa...ab" in "aaa...aa") 严格保持 O(N) 最坏时间。
    DSizeT step = (needleLen > 256u) ? needleLen : 256u;
    DSizeT hayLen = DStdLib::strnlen(str, needleLen + step);
    for (;;)
    {
        if (hayLen < needleLen) return nullptr;
        const DVoid* hit = DStdLib::memmem(str, hayLen, strSearch, needleLen);
        if (hit) return (DChar*)hit;
        if (str[hayLen] == '\0') return nullptr;

        str += hayLen - (needleLen - 1);
        if (step < 65536u)
        {
            step *= 2u;
            if (step < needleLen) step = needleLen;
        }
        hayLen = (needleLen - 1) + DStdLib::strnlen(str + needleLen - 1, step);
    }
}


DChar* DStdLib::strtok_r(DChar* strToken, DCStr strDelimit, DChar** context)
{
    if (strDelimit == nullptr || context == nullptr) return nullptr;
    DChar* sbegin = strToken ? strToken : *context;
    if (sbegin == nullptr) return nullptr;
    sbegin += DStdLib::strspn(sbegin, strDelimit);

    if (*sbegin == '\0')
    {
        *context = sbegin;
        return nullptr;
    }

    DChar* send = sbegin + DStdLib::strcspn(sbegin, strDelimit);
    if (*send != '\0') *send++ = '\0';

    *context = send;
    return sbegin;
}

// find next token in strToken[] delimited by strDelimit[] (线程安全: thread_local 状态)
DChar* DStdLib::strtok(DChar* strToken, DCStr strDelimit)
{
    static thread_local DChar* s_tlsSave = (DChar*)"";
    return DStdLib::strtok_r(strToken, strDelimit, &s_tlsSave);
}

// C locale 下的变换是恒等的 (C99 §7.21.4.5): 返回源串长度 (不含 NUL); count > 0 时拷 min(长度, count - 1) 个字符并补
// NUL —— 返回值 >= count 说明目标不够大 (C99 说这时目标内容不确定; 这里给补了 NUL 的截断前缀, glibc 不补)。
// count == 0 时 strDest 可以是 NULL, 只算长度。台账 §2.28: 原来恒返 0、不写目标。
DSizeT DStdLib::strxfrm(DChar* strDest, DCStr strSource, DSizeT count)
{
    DSizeT len = DStdLib::strlen(strSource);
    if (count > 0)
    {
        DSizeT n = (len < count - 1) ? len : count - 1;
        for (DSizeT i = 0; i < n; i++)
            strDest[i] = strSource[i];
        strDest[n] = '\0';
    }
    return len;
}


DChar* DStdLib::strrev(DChar* str)
{
    DInt32 n = (DInt32)DStdLib::strlen(str);
    // 换 n/2 对 (台账 §2.22: 原来上界 (n-1)/2, 偶数长度少换中间一对, "abcd" → "dbca")
    for (DInt32 i = 0; i < n / 2; i++)
    {
        DChar c = str[i];
        str[i] = str[n - i - 1];
        str[n - i - 1] = c;
    }
    return str;
}

DInt32 DStdLib::stricmp(DCStr string1, DCStr string2)
{
    DInt32 ch1, ch2;
    do
    {
        if (((ch1 = (DByte)(*(string1++))) >= 'A') && (ch1 <= 'Z')) ch1 += 0x20;
        if (((ch2 = (DByte)(*(string2++))) >= 'A') && (ch2 <= 'Z')) ch2 += 0x20;
    } while (ch1 && (ch1 == ch2));

    return (ch1 - ch2);
}


DChar* DStdLib::strdup(DCStr strSource)
{
    if (strSource == NULL) return NULL;
    DUInt32 nLen = DStdLib::strlen(strSource);
    DChar* pstrNew = (DChar*)DALLOC(nLen + 1);
    if (pstrNew == NULL)
    {
        return NULL;
    }
    DMemCopy(pstrNew, nLen, strSource, nLen);
    pstrNew[nLen] = 0;
    return pstrNew;
}

DByte* DStdLib::mbsdup(const DByte* strSource)
{
    return (DByte*)DStdLib::strdup((DCStr)strSource);
}

DChar* DStdLib::strchr_db(DChar* p, DChar ch1, DChar ch2)
{
    if (p == NULL) return NULL;
    DChar* lpsz = (DChar*)p;
    while (*lpsz != 0)
    {
        if (*lpsz == ch1 && *(lpsz + 1) == ch2)
        {
            break;
        }
        lpsz++;
    }
    return lpsz;
}

DChar* DStdLib::CharNextA(DChar* p)
{
    if (p == NULL) return p;

    DChar* pRet = p;
    DByte val = (DByte)(*p);
    if (val == '\0')
        return pRet;

    else if (val > 0 && val <= 0x7F)
    {
        return pRet + 1;
    }
    else if (val >= 0x81 && val <= 0xFE)
    {
        // 首字节后面紧跟 NUL (截断的双字节 / UTF-8 串尾) 只进 1: 旧版无条件 +2, 跨过串尾的 NUL
        // 接着读结尾之外的内存 (Base review 2026-09-25 A4)。
        return (pRet[1] != 0) ? pRet + 2 : pRet + 1;
    }
    else
    {
        //0x80 0xFF
        return pRet + 1;
    }
}

DChar* DStdLib::CharNextA(DCStr p)
{
    DChar* pRet = (DChar*)p;
    if (p == NULL) return pRet;

    DByte c = (DByte)*p;
    if (c == '\0')
        return pRet;
    else if (c > 0 && c <= 0x7F)
    {
        return pRet + 1;
    }
    else if (c >= 0x81 && c <= 0xFE)
    {
        return (pRet[1] != 0) ? pRet + 2 : pRet + 1;  // 同上: 不跨过串尾 NUL
    }
    else
    {
        //0x80 0xFF
        return pRet + 1;
    }
}

DVoid DStdLib::MakeUpperA(DChar* p)
{
    if (p == NULL) return;
    DInt32 i = 0;
    while (p[i])
    {
        if (DStdLib::islower(p[i]))
        {
            p[i] = p[i] - 'a' + 'A';
        }
        i++;
    }
}

DVoid DStdLib::MakeLowerA(DChar* p)
{
    if (p == NULL) return;
    DInt32 i = 0;
    while (p[i])
    {
        if (DStdLib::isupper(p[i]))
        {
            p[i] = p[i] - 'A' + 'a';
        }
        i++;
    }
}

DChar* DStdLib::CharNextU8(DChar* p)
{
    return (DChar*)DStdLib::CharNextU8((DCStr)p);
}

DChar* DStdLib::CharNextU8(DCStr p)
{
    if (p == NULL || *p == '\0') return (DChar*)p;

    DByte lead = (DByte)p[0];
    DInt32 maxBytes = 1;
    if (lead >= 0xC0u && lead < 0xE0u)
        maxBytes = 2;
    else if (lead >= 0xE0u && lead < 0xF0u)
        maxBytes = 3;
    else if (lead >= 0xF0u && lead < 0xF8u)
        maxBytes = 4;

    DInt32 step = 1;
    while (step < maxBytes && (((DByte)p[step]) & 0xC0u) == 0x80u)
    {
        ++step;
    }
    return (DChar*)(p + step);
}

///////////////////////////////////////////////////////////////////////////////////////
// Unicode

DWChar* DStdLib::wcscat(DWChar* strDest, DCWStr strSource)
{
    DWChar* s = strDest;
    for (; *s != L'\0'; ++s)
        ;
    for (; (*s = *strSource) != L'\0'; ++s, ++strSource)
        ;

    return strDest;
}

DWChar* DStdLib::wcschr(DWChar* p, DWChar c)
{
    if (p == NULL) return NULL;
    const DWChar ch = c;
    for (; *p != ch; ++p)
    {
        if (*p == L'\0') return NULL;
    }
    return (DWChar*)p;
}

DInt32 DStdLib::wcscmp(DCWStr pstrOne, DCWStr pstrOther)
{
    for (; *pstrOne == *pstrOther; ++pstrOne, ++pstrOther)
    {
        if (*pstrOne == L'\0') return 0;
    }
    return (*(DWChar*)pstrOne < *(DWChar*)pstrOther) ? -1 : +1;
}

// 同 strcoll: C locale 下与 wcscmp 同序 (台账 §2.28)
DInt32 DStdLib::wcscoll(DCWStr pstrOne, DCWStr pstrOther)
{
    return DStdLib::wcscmp(pstrOne, pstrOther);
}

DWChar* DStdLib::wcscpy(DWChar* strDest, DCWStr strSource)
{
    DWChar* s = strDest;
    for (s = strDest; (*s++ = *strSource++) != L'\0';)
        ;
    return strDest;
}


DInt32 DStdLib::wcscspn(DCWStr pStr, DCWStr pCharSet)
{
    const DWChar* sc1 = pStr;
    for (; *sc1 != L'\0'; ++sc1)
    {
        for (const DWChar* sc2 = pCharSet; *sc2 != L'\0'; ++sc2)
        {
            if (*sc1 == *sc2)
            {
                return (DUInt32)(sc1 - pStr);
            }
        }
    }

    return (DUInt32)(sc1 - pStr);
}

DWChar* DStdLib::wcserror(DInt32 errnum)
{
    return NULL;
}

DUInt32 D_NO_ASAN DStdLib::wcslen(DCWStr str)
{
    if (str == NULL) return 0;

    // 奇字节地址防御: 误对齐的 const DWChar* (如网络包/字节流强转) 若直接解引用或按步进 2 跑 & 3 循环会触发 UBSan 对齐异常或死循环。
    if (D_UNLIKELY((((DSizeT)str) & 1u) != 0))
    {
        const DByte* pb = (const DByte*)str;
        DSizeT n = 0;
        while (pb[0] != 0 || pb[1] != 0)
        {
            pb += 2;
            ++n;
        }
        return (DUInt32)n;
    }

#if defined(D_STDLIB_ASAN_ACTIVE)
    const DWChar* p = str;
    while (*p != 0)
        ++p;
    return (DUInt32)(p - str);
#else
    // SWAR (16-bit lane 版 strlen): 4 字节组 = 2 个 DWChar, lane 零探测用
    // (v-0x00010001)&~v&0x80008000. 低 lane 为 0 时借位可能让高 lane 误报,
    // 但误报只导致 break 后由第 3 段逐字符定位, 不影响正确性.
    // 已确认 2 字节对齐, 步进 2 字节最多一步落到 4 对齐.
    const DWChar* pCur = str;

    while ((((DSizeT)pCur) & 3) != 0)
    {
        if (*pCur == 0) return (DUInt32)(pCur - str);
        ++pCur;
    }

    for (;;)
    {
        DUInt32 v = _DLoad32UA((const DByte*)pCur);
        if ((v - 0x00010001u) & (~v) & 0x80008000u) break;  // 组内有 0 lane
        pCur += 2;
    }

    while (*pCur != 0)
        ++pCur;
    return (DUInt32)(pCur - str);
#endif
}

DSizeT DStdLib::wcsnlen(DCWStr str, DSizeT maxlen)
{
    if (str == NULL || maxlen == 0) return 0;
    if (D_UNLIKELY((((DSizeT)str) & 1u) != 0))
    {
        const DByte* pb = (const DByte*)str;
        for (DSizeT i = 0; i < maxlen; ++i, pb += 2)
        {
            if (pb[0] == 0 && pb[1] == 0) return i;
        }
        return maxlen;
    }
    for (DSizeT i = 0; i < maxlen; ++i)
    {
        if (str[i] == 0) return i;
    }
    return maxlen;
}

DWChar* DStdLib::wcsncat(DWChar* strDest, DCWStr strSource, DSizeT count)
{
    DWChar* s = strDest;
    for (; *s != L'\0'; ++s)
        ;

    for (; 0 < count && *strSource != L'\0'; --count)
        *s++ = *strSource++;

    *s = L'\0';
    return strDest;
}

DInt32 DStdLib::wcsncmp(DCWStr string1, DCWStr string2, DSizeT count)
{
    for (; 0 < count; ++string1, ++string2, --count)
    {
        if (*string1 != *string2)
        {
            return ((*(DWChar*)string1 < *(DWChar*)string2) ? -1 : +1);
        }
        else if (*string1 == L'\0')
        {
            return 0;
        }
    }
    return 0;
}


DWChar* DStdLib::wcsncpy(DWChar* strDest, DCWStr strSource, DSizeT count)
{
    DWChar* s = strDest;
    for (; 0 < count && *strSource != L'\0'; --count)
        *s++ = *strSource++;
    for (; 0 < count; --count)
        *s++ = L'\0';

    return strDest;
}

DCWStr DStdLib::wcspbrk(DCWStr p, DCWStr lpszCharSet)
{
    const DWChar *sc1 = p, *sc2;
    for (sc1 = p; *sc1 != L'\0'; ++sc1)
    {
        for (sc2 = lpszCharSet; *sc2 != L'\0'; ++sc2)
        {
            if (*sc1 == *sc2) return sc1;
        }
    }
    return NULL;
}

DWChar* DStdLib::wcsrchr(DWChar* p, DWChar c)
{
    if (p == NULL) return NULL;
    const DWChar ch = c;
    const DWChar* sc = NULL;
    for (;; ++p)
    {
        if (*p == ch) sc = p;
        if (*p == L'\0') return (DWChar*)sc;
    }
    // for(;;) 无限循环, '\0' 必命中并 return; 末尾 return 不可达 (MSVC C4702).
}

DInt32 DStdLib::wcsspn(DCWStr pStr, DCWStr pCharSet)
{
    const DWChar *sc1, *sc2;

    for (sc1 = pStr; *sc1 != L'\0'; ++sc1)
    {
        for (sc2 = pCharSet;; ++sc2)
        {
            if (*sc2 == L'\0')
                return (DInt32)(sc1 - pStr);
            else if (*sc1 == *sc2)
                break;
        }
    }
    return (DInt32)(sc1 - pStr);
}

DCWStr DStdLib::wcsstr(DCWStr pStr, DCWStr pCharSet)
{
    if (*pCharSet == L'\0') return (DWChar*)pStr;

    for (; (pStr = DStdLib::wcschr((DWChar*)pStr, *pCharSet)) != NULL; ++pStr)
    {
        const DWChar *sc1, *sc2;
        for (sc1 = pStr, sc2 = pCharSet;;)
        {
            if (*++sc2 == L'\0')
                return (DWChar*)pStr;
            else if (*++sc1 != *sc2)
                break;
        }
    }
    return NULL;
}


DWChar* DStdLib::wcstok(DWChar* strToken, DCWStr strDelimit)
{
    if (strDelimit == NULL) return NULL;
    DWChar *sbegin, *send;
    static thread_local const DWChar* ssave = u"";
    sbegin = strToken ? strToken : (DWChar*)ssave;
    sbegin += DStdLib::wcsspn(sbegin, strDelimit);

    if (*sbegin == u'\0')
    {
        ssave = u"";
        return NULL;
    }

    send = sbegin + DStdLib::wcscspn(sbegin, strDelimit);
    if (*send != u'\0') *send++ = u'\0';

    ssave = send;
    return sbegin;
}

// 同 strxfrm, 单位是 DWChar (台账 §2.28)
DSizeT DStdLib::wcsxfrm(DWChar* strDest, DCWStr strSource, DSizeT count)
{
    DSizeT wlen = DStdLib::wcslen(strSource);
    if (count > 0)
    {
        DSizeT n = (wlen < count - 1) ? wlen : count - 1;
        for (DSizeT i = 0; i < n; i++)
            strDest[i] = strSource[i];
        strDest[n] = 0;
    }
    return wlen;
}

DWChar* DStdLib::wcsrev(DWChar* pStr)
{
    DInt32 n = (DInt32)wcslen(pStr);
    // 换 n/2 对 (台账 §2.22: 原来上界 (n-1)/2, 偶数长度少换中间一对, "abcd" → "dbca")
    for (DInt32 i = 0; i < n / 2; i++)
    {
        DWChar c = pStr[i];
        pStr[i] = pStr[n - i - 1];
        pStr[n - i - 1] = c;
    }
    return pStr;
}

DInt32 DStdLib::wcsicmp(DCWStr pstrOne, DCWStr pstrOther)
{
    DInt32 ch1, ch2;
    do
    {
        if (((ch1 = (DWChar)(*(pstrOne++))) >= 'A') && (ch1 <= 'Z')) ch1 += 0x20;
        if (((ch2 = (DWChar)(*(pstrOther++))) >= 'A') && (ch2 <= 'Z')) ch2 += 0x20;
    } while (ch1 && (ch1 == ch2));

    return (ch1 - ch2);
}

DWChar* DStdLib::wcsdup(DCWStr strSource)
{
    if (strSource == NULL) return NULL;
    DUInt32 nLen = DStdLib::wcslen(strSource);
    DWChar* pstrNew = (DWChar*)DALLOC((nLen + 1) * sizeof(DWChar));
    if (pstrNew == NULL)
    {
        return NULL;
    }
    DMemCopy(pstrNew, nLen * sizeof(DWChar), strSource, nLen * sizeof(DWChar));
    pstrNew[nLen] = 0;
    return pstrNew;
}


DWChar* DStdLib::wcschr_db(DCWStr p, DWChar ch1, DWChar ch2)
{
    if (p == NULL) return NULL;
    DWChar* lpsz = (DWChar*)p;
    while (*lpsz != 0)
    {
        if (*lpsz == ch1 && *(lpsz + 1) == ch2)
        {
            return lpsz;
        }
        lpsz++;
    }
    return NULL;
}

DWChar* DStdLib::CharNextW(DWChar* p)
{
    if (p == NULL || *p == L'\0') return p;
    if (*p >= 0xD800 && *p <= 0xDBFF && *(p + 1) >= 0xDC00 && *(p + 1) <= 0xDFFF) return p + 2;
    return p + 1;
}

DWChar* DStdLib::CharNextW(DCWStr p)
{
    if (p == NULL || *p == L'\0') return (DWChar*)p;
    if (*p >= 0xD800 && *p <= 0xDBFF && *(p + 1) >= 0xDC00 && *(p + 1) <= 0xDFFF) return (DWChar*)p + 2;
    return (DWChar*)p + 1;
}

// 只动 ASCII: 走 iswlower / iswupper (c < 0x80 才查表)。旧版直接 islower(p[i]) —— ctype 表按低 8 位查,
// '年' (U+5E74, 低字节 't') 被当成小写字母改成 U+5E54, '子' (U+5B50) 被 MakeLower 改成 U+5B70
// (Base review 2026-09-25 A7)。
DVoid DStdLib::MakeUpperW(DWChar* p)
{
    if (p == NULL) return;
    DInt32 i = 0;
    while (p[i])
    {
        if (DStdLib::iswlower(p[i]))
        {
            p[i] = p[i] - 'a' + 'A';
        }
        i++;
    }
}

DVoid DStdLib::MakeLowerW(DWChar* p)
{
    if (p == NULL) return;
    DInt32 i = 0;
    while (p[i])
    {
        if (DStdLib::iswupper(p[i]))
        {
            p[i] = p[i] - 'A' + 'a';
        }
        i++;
    }
}


///////////////////////////////////////////////////////////////////
// Misc

// 字节序翻转 — 编译器 intrinsic 单指令 (x86 bswap / ARM rev), 替代旧的逐字节
// 搬运 (8 条赋值, byte-pointer 写法编译器识别不出 bswap 模式). Swap 在网络/
// 文件格式 IO 热路径高频使用. MSVC 下无头声明 (freestanding 不 include
// <stdlib.h>/<intrin.h>), 签名与内建一致, #pragma intrinsic 激活.
#if defined(_MSC_VER)
extern "C"
{
    unsigned short __cdecl _byteswap_ushort(unsigned short value);
    unsigned long __cdecl _byteswap_ulong(unsigned long value);
    unsigned __int64 __cdecl _byteswap_uint64(unsigned __int64 value);
}
#pragma intrinsic(_byteswap_ushort, _byteswap_ulong, _byteswap_uint64)
#endif

DUInt16 DStdLib::Swap16(DUInt16 h)
{
#if defined(_MSC_VER)
    return _byteswap_ushort(h);
#elif defined(__GNUC__) || defined(__clang__)
    return __builtin_bswap16(h);
#else
    return (DUInt16)((h >> 8) | (h << 8));
#endif
}

DUInt32 DStdLib::Swap32(DUInt32 h)
{
#if defined(_MSC_VER)
    return _byteswap_ulong(h);
#elif defined(__GNUC__) || defined(__clang__)
    return __builtin_bswap32(h);
#else
    return ((h >> 24) & 0x000000FFu) | ((h >> 8) & 0x0000FF00u) | ((h << 8) & 0x00FF0000u) | ((h << 24) & 0xFF000000u);
#endif
}

DUInt64 DStdLib::Swap64(DUInt64 h)
{
#if defined(_MSC_VER)
    return _byteswap_uint64(h);
#elif defined(__GNUC__) || defined(__clang__)
    return __builtin_bswap64(h);
#else
    return ((DUInt64)Swap32((DUInt32)(h & 0xFFFFFFFFu)) << 32) | Swap32((DUInt32)(h >> 32));
#endif
}

DUInt64 DStdLib::SignEx(DUInt8 h)
{
    DUInt64 t0 = 0xff;
    DUInt64 t1 = 0xffff;
    DUInt64 t2 = 0xffffffff;
    if ((h & 0x80) == 0x80)
    {
        return (t2 << 32) + (t1 << 16) + (t0 << 8) + h;
    }
    return h;
}

DUInt64 DStdLib::SignEx(DUInt16 h)
{
    DUInt64 t1 = 0xffff;
    DUInt64 t2 = 0xffffffff;
    if ((D_HIBYTE(h) & 0x80) == 0x80)
    {
        return (t2 << 32) + (t1 << 16) + h;
    }
    return h;
}

DUInt64 DStdLib::SignEx(DUInt32 h)
{
    DUInt64 t2 = 0xffffffff;
    if ((D_HIWORD(h) & 0x8000) == 0x8000)
    {
        return (t2 << 32) + h;
    }
    return h;
}

// Debug helpers — 走 DPrintf 让它跟其它库内 dump 一样, D_SOURCE_MODE 下
// 自动落到 DLogger Debug 级别 (默认被 Info filter 掉, CI 不噪音). 旧版
// 直接 ::printf 绕过宏, dream_test 里 "v32=42 / v64=42 / str=hello" 三行
// 就是栽这里.
DVoid DStdLib::Debug(DCStr name, DUInt32 val)
{
    DPrintf("%s=%u\n", name, val);
}

DVoid DStdLib::Debug(DCStr name, DUInt64 val)
{
    DPrintf("%s=%llu\n", name, val);
}

DVoid DStdLib::Debug(DCStr name, DChar* val)
{
    DPrintf("%s=%s\n", name, val);
}

DVoid DStdLib::Debug(DCStr name, DDouble val)
{
    DPrintf("%s=%g\n", name, val);
}


///////////////////////////////////////////////////////////////////////////////////////
// Wide Printf — 实现是 wide → narrow (ASCII zero-extend) bridge, 不依赖
// 平台 UCRT _vsnwprintf_s. 仅供受限 ASCII 格式化, 不支持宽字符串 %s 实参,
// 也不提供标准宽格式化完整语义. Unicode 输出使用窄格式化后显式转码.

static DInt32 dstdlib_wide_vsprintf(DWChar* buffer, DInt32 bufSize, DCWStr format, DVAList va)
{
    DBool bProbeOnly = (buffer == NULL);
    if (format == NULL || bufSize < 0 || (!bProbeOnly && bufSize == 0)) return 0;
    // 将宽格式串 (UTF-16) 转为 UTF-8 再送入 DStrFmt::FmtStr2ArenaVA:
    // 旧实现仅取低 8 位 ((DUInt16)format[i] & 0xFF), 导致 U+4E00 ('一') 低字节 0x00
    // 提前截断格式串, U+4E25 ('严') 低字节 0x25 ('%') 伪造格式占位符并越界吞参。
    // UTF-8 多字节序列所有字节均 >= 0x80, 绝不会与 NUL 或 '%' 冲突。
    DSizeT u8FmtLen = 0;
    for (DSizeT k = 0; format[k] != 0; k++)
    {
        DUInt16 c = (DUInt16)format[k];
        if (c >= 0xD800u && c <= 0xDBFFu && format[k + 1] != 0)
        {
            DUInt16 c2 = (DUInt16)format[k + 1];
            if (c2 >= 0xDC00u && c2 <= 0xDFFFu)
            {
                u8FmtLen += 4;
                k++;
                continue;
            }
        }
        u8FmtLen += (c < 0x80) ? 1 : ((c < 0x800) ? 2 : 3);
    }
    DChar stackFmt[1024];
    DChar* narrowFmt = stackFmt;
    if (u8FmtLen >= DSizeOf(stackFmt))
    {
        narrowFmt = (DChar*)DALLOC(u8FmtLen + 1);
        if (narrowFmt == NULL)
        {
            if (!bProbeOnly) buffer[0] = 0;
            return -1;
        }
    }
    DSizeT fpos = 0;
    for (DSizeT k = 0; format[k] != 0; k++)
    {
        DUInt16 c = (DUInt16)format[k];
        if (c < 0x80)
        {
            narrowFmt[fpos++] = (DChar)c;
        }
        else if (c < 0x800)
        {
            narrowFmt[fpos++] = (DChar)(0xC0 | (c >> 6));
            narrowFmt[fpos++] = (DChar)(0x80 | (c & 0x3F));
        }
        else if (c >= 0xD800u && c <= 0xDBFFu && format[k + 1] != 0)
        {
            DUInt16 c2 = (DUInt16)format[k + 1];
            if (c2 >= 0xDC00u && c2 <= 0xDFFFu)
            {
                DUInt32 cp = 0x10000u + (((DUInt32)(c - 0xD800u) << 10) | (DUInt32)(c2 - 0xDC00u));
                narrowFmt[fpos++] = (DChar)(0xF0 | (cp >> 18));
                narrowFmt[fpos++] = (DChar)(0x80 | ((cp >> 12) & 0x3F));
                narrowFmt[fpos++] = (DChar)(0x80 | ((cp >> 6) & 0x3F));
                narrowFmt[fpos++] = (DChar)(0x80 | (cp & 0x3F));
                k++;
            }
            else
            {
                narrowFmt[fpos++] = (DChar)(0xE0 | (c >> 12));
                narrowFmt[fpos++] = (DChar)(0x80 | ((c >> 6) & 0x3F));
                narrowFmt[fpos++] = (DChar)(0x80 | (c & 0x3F));
            }
        }
        else
        {
            narrowFmt[fpos++] = (DChar)(0xE0 | (c >> 12));
            narrowFmt[fpos++] = (DChar)(0x80 | ((c >> 6) & 0x3F));
            narrowFmt[fpos++] = (DChar)(0x80 | (c & 0x3F));
        }
    }
    narrowFmt[fpos] = 0;

    DStrFmtArena arena;
    DVAList vacopy;
    D_VA_Copy(vacopy, va);
    DPrintNode* pList = DStrFmt::FmtStr2ArenaVA(&arena, narrowFmt, vacopy);
    D_VA_End(vacopy);
    if (narrowFmt != stackFmt) DFREE(narrowFmt);
    if (pList == NULL)
    {
        if (!bProbeOnly) buffer[0] = 0;
        return -1;
    }

    DInt32 nUtf8Len = pList->nStrLen;
    if (nUtf8Len < 0)
    {
        DStrFmt::FreeNodeList(pList);
        if (!bProbeOnly) buffer[0] = 0;
        return -1;
    }
    DChar stackOut[2048];
    DChar* narrowOut = stackOut;
    if (nUtf8Len >= (DInt32)DSizeOf(stackOut))
    {
        narrowOut = (DChar*)DALLOC((DSizeT)nUtf8Len + 1);
        if (narrowOut == NULL)
        {
            DStrFmt::FreeNodeList(pList);
            if (!bProbeOnly) buffer[0] = 0;
            return -1;
        }
    }
    if (nUtf8Len > 0)
    {
        DStrFmt::PList2Buffer(pList, narrowOut, (DUInt32)nUtf8Len + 1u);
    }
    else
    {
        DStrFmt::PList2BufferTrunc(pList, nullptr, 0);
    }
    narrowOut[nUtf8Len] = 0;
    DStrFmt::FreeNodeList(pList);

    // UTF-8 → UTF-16 (DWChar)
    DInt32 j = 0;
    DInt32 limit = bProbeOnly ? 0x7FFFFFFF : (bufSize - 1);
    DInt32 pos = 0;
    while (pos < nUtf8Len && j < limit)
    {
        DUInt8 b0 = (DUInt8)narrowOut[pos];
        if (b0 < 0x80)
        {
            if (!bProbeOnly) buffer[j] = (DWChar)b0;
            j++;
            pos += 1;
        }
        else if ((b0 & 0xE0) == 0xC0 && pos + 1 < nUtf8Len && ((DUInt8)narrowOut[pos + 1] & 0xC0) == 0x80)
        {
            DUInt32 cp = ((DUInt32)(b0 & 0x1F) << 6) | (DUInt32)((DUInt8)narrowOut[pos + 1] & 0x3F);
            if (!bProbeOnly) buffer[j] = (DWChar)cp;
            j++;
            pos += 2;
        }
        else if ((b0 & 0xF0) == 0xE0 && pos + 2 < nUtf8Len && ((DUInt8)narrowOut[pos + 1] & 0xC0) == 0x80 &&
                 ((DUInt8)narrowOut[pos + 2] & 0xC0) == 0x80)
        {
            DUInt32 cp = ((DUInt32)(b0 & 0x0F) << 12) | ((DUInt32)((DUInt8)narrowOut[pos + 1] & 0x3F) << 6) |
                         (DUInt32)((DUInt8)narrowOut[pos + 2] & 0x3F);
            if (!bProbeOnly) buffer[j] = (DWChar)cp;
            j++;
            pos += 3;
        }
        else if ((b0 & 0xF8) == 0xF0 && pos + 3 < nUtf8Len && ((DUInt8)narrowOut[pos + 1] & 0xC0) == 0x80 &&
                 ((DUInt8)narrowOut[pos + 2] & 0xC0) == 0x80 && ((DUInt8)narrowOut[pos + 3] & 0xC0) == 0x80)
        {
            DUInt32 cp = ((DUInt32)(b0 & 0x07) << 18) | ((DUInt32)((DUInt8)narrowOut[pos + 1] & 0x3F) << 12) |
                         ((DUInt32)((DUInt8)narrowOut[pos + 2] & 0x3F) << 6) |
                         (DUInt32)((DUInt8)narrowOut[pos + 3] & 0x3F);
            if (cp >= 0x10000u && cp <= 0x10FFFFu)
            {
                if (j + 1 >= limit) break;
                cp -= 0x10000u;
                if (!bProbeOnly)
                {
                    buffer[j] = (DWChar)(0xD800u | (cp >> 10));
                    buffer[j + 1] = (DWChar)(0xDC00u | (cp & 0x3FFu));
                }
                j += 2;
            }
            else
            {
                if (!bProbeOnly) buffer[j] = (DWChar)0xFFFDu;
                j++;
            }
            pos += 4;
        }
        else
        {
            if (!bProbeOnly) buffer[j] = (DWChar)b0;
            j++;
            pos += 1;
        }
    }
    if (!bProbeOnly) buffer[j] = 0;
    if (narrowOut != stackOut) DFREE(narrowOut);
    return j;
}

DInt32 DStdLib::swnprintf(DWChar* buffer, DInt32 bufSize, DCWStr format, ...)
{
    DVAList va;
    D_VA_Start(va, format);
    DInt32 n = dstdlib_wide_vsprintf(buffer, bufSize, format, va);
    D_VA_End(va);
    return n;
}

DInt32 DStdLib::vswnprintf(DWChar* buffer, DInt32 bufSize, DCWStr format, DVAList va)
{
    return dstdlib_wide_vsprintf(buffer, bufSize, format, va);
}

// Legacy 无 size 入口 — 内部假定 buffer >= 256 DWChar (见 DStdLib.h 注释),
// 新代码用 swnprintf/vswnprintf 显式传容量.
DInt32 DStdLib::swprintf(DWChar* buffer, DCWStr format, ...)
{
    DVAList va;
    D_VA_Start(va, format);
    DInt32 n = dstdlib_wide_vsprintf(buffer, 256, format, va);
    D_VA_End(va);
    return n;
}

DInt32 DStdLib::vswprintf(DWChar* buffer, DCWStr format, DVAList va)
{
    return dstdlib_wide_vsprintf(buffer, 256, format, va);
}


/////////////////////////////////////////////////////////////////////////////
// <wctype.h> — "C" locale 语义: ASCII 范围用 DStdLib::isxxx (ctype_tab),
// 高位 (>= 0x80, Unicode) 一律返 0. 对应 C99 §7.25.

DInt32 DStdLib::iswalpha(DWChar c)
{
    return (c < 0x80) ? DStdLib::isalpha((DInt32)c) : 0;
}
DInt32 DStdLib::iswdigit(DWChar c)
{
    return (c < 0x80) ? DStdLib::isdigit((DInt32)c) : 0;
}
DInt32 DStdLib::iswxdigit(DWChar c)
{
    return (c < 0x80) ? DStdLib::isxdigit((DInt32)c) : 0;
}
DInt32 DStdLib::iswspace(DWChar c)
{
    return (c < 0x80) ? DStdLib::isspace((DInt32)c) : 0;
}
DInt32 DStdLib::iswupper(DWChar c)
{
    return (c < 0x80) ? DStdLib::isupper((DInt32)c) : 0;
}
DInt32 DStdLib::iswlower(DWChar c)
{
    return (c < 0x80) ? DStdLib::islower((DInt32)c) : 0;
}
DInt32 DStdLib::iswpunct(DWChar c)
{
    return (c < 0x80) ? DStdLib::ispunct((DInt32)c) : 0;
}
DInt32 DStdLib::iswprint(DWChar c)
{
    return (c < 0x80) ? DStdLib::isprint((DInt32)c) : 0;
}
DInt32 DStdLib::iswgraph(DWChar c)
{
    return (c < 0x80) ? DStdLib::isgraph((DInt32)c) : 0;
}
DInt32 DStdLib::iswcntrl(DWChar c)
{
    return (c < 0x80) ? DStdLib::iscntrl((DInt32)c) : 0;
}
DInt32 DStdLib::iswalnum(DWChar c)
{
    return (c < 0x80) ? DStdLib::isalnum((DInt32)c) : 0;
}
DWChar DStdLib::towlower(DWChar c)
{
    return (c < 0x80) ? (DWChar)DStdLib::tolower((DInt32)c) : c;
}
DWChar DStdLib::towupper(DWChar c)
{
    return (c < 0x80) ? (DWChar)DStdLib::toupper((DInt32)c) : c;
}

/////////////////////////////////////////////////////////////////////////////
// <wchar.h> wmem* — 宽字符数组的 mem ops. count 是 DWChar 元素数.

DWChar* DStdLib::wmemcpy(DWChar* dest, const DWChar* src, DSizeT count)
{
    if (count == 0 || dest == NULL || src == NULL) return dest;
    const DSizeT maxCount = (~(DSizeT)0) / sizeof(DWChar);
    if (count > maxCount)
    {
        DAssert(false);
        count = maxCount;
    }
    DStdLib::memcpy(dest, src, count * sizeof(DWChar));
    return dest;
}

DWChar* DStdLib::wmemmove(DWChar* dest, const DWChar* src, DSizeT count)
{
    if (count == 0 || dest == NULL || src == NULL) return dest;
    const DSizeT maxCount = (~(DSizeT)0) / sizeof(DWChar);
    if (count > maxCount)
    {
        DAssert(false);
        count = maxCount;
    }
    DStdLib::memmove(dest, src, count * sizeof(DWChar));
    return dest;
}

DWChar* DStdLib::wmemset(DWChar* dest, DWChar c, DSizeT count)
{
    if (count == 0 || dest == NULL) return dest;
    // SWAR (优化): 不能用 byte-fill 的 memset (DWChar 2 字节)。把 16-bit 值广播成
    // u64 (4 个宽字符), 一次写 8 字节, 尾部逐元素。对齐已做的窄字符 memset。
    const DUInt64 word = (DUInt64)c * 0x0001000100010001ULL;
    DByte* p = (DByte*)dest;
    DSizeT n = count;
    while (n >= 4)
    {
        _DStore64UA(p, word);
        p += 8;
        n -= 4;
    }
    DWChar* w = (DWChar*)p;
    while (n--)
        *w++ = c;
    return dest;
}

DInt32 DStdLib::wmemcmp(const DWChar* buf1, const DWChar* buf2, DSizeT count)
{
    for (DSizeT i = 0; i < count; i++)
    {
        if (buf1[i] != buf2[i]) return (buf1[i] < buf2[i]) ? -1 : 1;
    }
    return 0;
}

/////////////////////////////////////////////////////////////////////////////
// <stdlib.h> bsearch — C99 §7.20.5.1. 在 nmemb 个 size-字节元素的有序数组里
// 二分查找 key, cmp(key, elem) 返负/0/正.

DVoid* DStdLib::bsearch(const DVoid* key, const DVoid* base, DSizeT nmemb, DSizeT size,
                        DInt32 (*cmp)(const DVoid*, const DVoid*))
{
    if (!key || !base || !cmp || nmemb == 0 || size == 0) return nullptr;
    if (nmemb > (~(DSizeT)0) / size) return nullptr;
    const DByte* p = (const DByte*)base;
    DSizeT lo = 0, hi = nmemb;
    while (lo < hi)
    {
        DSizeT mid = lo + (hi - lo) / 2;
        const DVoid* elem = p + mid * size;
        DInt32 r = cmp(key, elem);
        if (r == 0) return (DVoid*)elem;
        if (r < 0)
            hi = mid;
        else
            lo = mid + 1;
    }
    return nullptr;
}

// <stdlib.h> qsort — C99 §7.20.5.2.
// Introsort: Tukey Ninther / Median-of-3 + 3-way Dutch National Flag partition + 小分区 (<=16) Insertion Sort
// + 深度超预算 (2*floor(log2(N))) 时 Heapsort 回退, 消除 O(N^2) killer 退化与栈溢出; 4/8 字节元素走字长交换快路。
// 不保证 stable.

static D_FORCE_INLINE DVoid d_qsort_swap(DByte* a, DByte* b, DSizeT size)
{
    if (a == b) return;
    if (size == 8)
    {
        const DUInt64 ta = _DLoad64UA(a);
        _DStore64UA(a, _DLoad64UA(b));
        _DStore64UA(b, ta);
        return;
    }
    if (size == 4)
    {
        const DUInt32 ta = _DLoad32UA(a);
        _DStore32UA(a, _DLoad32UA(b));
        _DStore32UA(b, ta);
        return;
    }
    while (size >= 8)
    {
        const DUInt64 ta = _DLoad64UA(a);
        _DStore64UA(a, _DLoad64UA(b));
        _DStore64UA(b, ta);
        a += 8;
        b += 8;
        size -= 8;
    }
    while (size--)
    {
        DByte t = *a;
        *a++ = *b;
        *b++ = t;
    }
}

static D_FORCE_INLINE DByte* d_qsort_med3(DByte* a, DByte* b, DByte* c, DInt32 (*cmp)(const DVoid*, const DVoid*))
{
    return (cmp(a, b) < 0) ? ((cmp(b, c) < 0) ? b : ((cmp(a, c) < 0) ? c : a))
                           : ((cmp(b, c) > 0) ? b : ((cmp(a, c) > 0) ? c : a));
}

static DVoid d_qsort_sift_down(DByte* base, DSizeT root, DSizeT count, DSizeT size,
                               DInt32 (*cmp)(const DVoid*, const DVoid*))
{
    const DSizeT half = count / 2;
    while (root < half)
    {
        DSizeT child = root * 2 + 1;
        if (child + 1 < count && cmp(base + child * size, base + (child + 1) * size) < 0)
        {
            ++child;
        }
        if (cmp(base + root * size, base + child * size) >= 0) break;
        d_qsort_swap(base + root * size, base + child * size, size);
        root = child;
    }
}

static DVoid d_qsort_heapsort(DByte* base, DSizeT nmemb, DSizeT size, DInt32 (*cmp)(const DVoid*, const DVoid*))
{
    for (DSizeT start = nmemb / 2; start > 0;)
    {
        --start;
        d_qsort_sift_down(base, start, nmemb, size, cmp);
    }
    for (DSizeT end = nmemb - 1; end > 0; --end)
    {
        d_qsort_swap(base, base + end * size, size);
        d_qsort_sift_down(base, 0, end, size, cmp);
    }
}

static DVoid d_qsort_introsort(DByte* base, DSizeT nmemb, DSizeT size, DInt32 (*cmp)(const DVoid*, const DVoid*),
                               DUInt32 depthLimit)
{
    while (nmemb > 16)
    {
        if (depthLimit == 0)
        {
            d_qsort_heapsort(base, nmemb, size, cmp);
            return;
        }
        --depthLimit;

        DByte* lo = base;
        DByte* mid = base + (nmemb / 2) * size;
        DByte* hi = base + (nmemb - 1) * size;
        DByte* piv;
        if (nmemb >= 128)
        {
            const DSizeT step = (nmemb / 8) * size;
            DByte* m1 = d_qsort_med3(lo, lo + step, lo + 2 * step, cmp);
            DByte* m2 = d_qsort_med3(mid - step, mid, mid + step, cmp);
            DByte* m3 = d_qsort_med3(hi - 2 * step, hi - step, hi, cmp);
            piv = d_qsort_med3(m1, m2, m3, cmp);
        }
        else
        {
            piv = d_qsort_med3(lo, mid, hi, cmp);
        }

        // 3-way Dutch National Flag partition:
        // 将 pivot 放到 base[0], 划分 [0..lt-1] < pivot, [lt..gt] == pivot, [gt+1..nmemb-1] > pivot
        d_qsort_swap(base, piv, size);
        DSizeT lt = 0;
        DSizeT i = 1;
        DSizeT gt = nmemb - 1;
        while (i <= gt)
        {
            DInt32 r = cmp(base + i * size, base + lt * size);
            if (r < 0)
            {
                d_qsort_swap(base + lt * size, base + i * size, size);
                lt++;
                i++;
            }
            else if (r > 0)
            {
                d_qsort_swap(base + i * size, base + gt * size, size);
                gt--;
            }
            else
            {
                i++;
            }
        }
        DSizeT leftCount = lt;
        DSizeT rightCount = nmemb - 1 - gt;
        if (leftCount < rightCount)
        {
            if (leftCount > 1) d_qsort_introsort(base, leftCount, size, cmp, depthLimit);
            base = base + (gt + 1) * size;
            nmemb = rightCount;
        }
        else
        {
            if (rightCount > 1) d_qsort_introsort(base + (gt + 1) * size, rightCount, size, cmp, depthLimit);
            nmemb = leftCount;
        }
    }
    if (nmemb < 2) return;
    // insertion sort 小数组 (nmemb <= 16)
    for (DSizeT i = 1; i < nmemb; i++)
    {
        for (DSizeT j = i; j > 0 && cmp(base + j * size, base + (j - 1) * size) < 0; j--)
        {
            d_qsort_swap(base + j * size, base + (j - 1) * size, size);
        }
    }
}

DVoid DStdLib::qsort(DVoid* base, DSizeT nmemb, DSizeT size, DInt32 (*cmp)(const DVoid*, const DVoid*))
{
    if (!base || !cmp || nmemb < 2 || size == 0) return;
    if (nmemb > (~(DSizeT)0) / size) return;
    const DUInt32 depthLimit = 2u * _DStdLibBsr64((DUInt64)nmemb);
    d_qsort_introsort((DByte*)base, nmemb, size, cmp, depthLimit);
}

/////////////////////////////////////////////////////////////////////////////
// <stdlib.h> getenv — 走 DBaseAPI 平台包装.
DCStr DStdLib::getenv(DCStr name)
{
    return DBaseAPI::getenv_native(name);
}

/////////////////////////////////////////////////////////////////////////////
// <signal.h> — DBaseAPI 转发
DStdLib::DSignalHandler DStdLib::signal(DInt32 sig, DSignalHandler handler)
{
    return (DSignalHandler)DBaseAPI::signal_register(sig, (DBaseAPI::DSignalHandler)handler);
}

DInt32 DStdLib::raise(DInt32 sig)
{
    return DBaseAPI::raise_signal(sig);
}

/////////////////////////////////////////////////////////////////////////////
// <locale.h> — C99 §7.11. Dream 不走 locale, setlocale 永远返 "C".
// localeconv 返 C99 §7.11.2.1 表里 "C" locale 的固定默认值.
DCStr DStdLib::setlocale(DInt32 /*category*/, DCStr /*locale*/)
{
    return (DCStr) "C";  // 任何请求都报 "C" locale (即 setlocale 仅支持 "C")
}

static const DStdLib::DLConv g_c_lconv = { (DCStr) ".",  // decimal_point
                                           (DCStr) "",   // thousands_sep
                                           (DCStr) "",   // grouping
                                           (DCStr) "",   // mon_decimal_point
                                           (DCStr) "",   // mon_thousands_sep
                                           (DCStr) "",   // mon_grouping
                                           (DCStr) "",   // positive_sign
                                           (DCStr) "",   // negative_sign
                                           (DCStr) "",   // currency_symbol
                                           (DChar)-1,   (DChar)-1, (DChar)-1, (DChar)-1,
                                           (DChar)-1,   (DChar)-1, (DChar)-1,
                                           (DCStr) "",  // int_curr_symbol
                                           (DChar)-1,   (DChar)-1, (DChar)-1, (DChar)-1,
                                           (DChar)-1,   (DChar)-1, (DChar)-1 };

const DStdLib::DLConv* DStdLib::localeconv()
{
    return &g_c_lconv;
}

/////////////////////////////////////////////////////////////////////////////
// <fenv.h> — DBaseAPI 转发 (stub 实现, 只记 round 模式不实际改 FPU)
DInt32 DStdLib::fegetround()
{
    return DBaseAPI::fegetround_native();
}
DInt32 DStdLib::fesetround(DInt32 r)
{
    return DBaseAPI::fesetround_native(r);
}
DInt32 DStdLib::feclearexcept(DInt32 mask)
{
    return DBaseAPI::feclearexcept_native(mask);
}
DInt32 DStdLib::fetestexcept(DInt32 mask)
{
    return DBaseAPI::fetestexcept_native(mask);
}

// <setjmp.h> 的 DSetjmp/DLongjmp 在 Base/DSetjmp.h, 此处不实现 (旧
// DStdLib::longjmp 已删 — setjmp 必须宏直调, longjmp 也跟它一起放).
