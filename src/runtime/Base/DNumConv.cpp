//
//  DNumConv.cpp
//
//  Created by BTCWit Contributors on 09/06/2021 for Dream.
//  Copyright 2021. All rights reserved.
//

#include "DNumConv.h"
#include "Base/DBigNumDC.h"
#include "Base/DStdLib.h"
#include "Base/DError.h"
#include "Base/DMemAlloc.h"
#include "Base/DAtomic.h"
#include "Base/DNew.h"
// 之前 #include <climits> 仅为拿 INT_MAX (StringToDoubleConverter::
// max_exponent 用), 现已替换为 DTypes.h 的 D_INT_MAX, include 不再需要.

//////////////////////////////////////////////////////////////////////////////////////////
//
// 浮点数的定义
// From K&R
// Floating-point constants contain a decimal point (123.4) or an exponent (1e-2) or both;
// their type is double, unless suffixed.
// The suffixes f or F indicate a float constant;
// l or L indicate a long double.
// float eps = 1.0e-5;
// const double e = 2.71828182845905
//

// ---- strtod 精确快路径的架构开关 + 常量表 ----
// 必须在 DoubleStrtod (使用方) 之前定义: 这块曾放在文件末尾, DoubleStrtod
// 里 #if !defined(D_CORRECT_DOUBLE_OPERATIONS) 恒真 → 快路径整体死代码,
// ≤15 位有效数字的常见输入 (如 JSON 数字) 全部落到 DiyFp/bignum 慢路径;
// 常量表则被 [[maybe_unused]] 压掉警告, 一直没暴露 (审计).
//
// FP 运算需是真 IEEE double 语义快路径才正确: x87 80 位扩展精度会双舍入,
// 故 i386 非 Windows (Linux 默认 x87) 关闭; SSE2/软浮点/64 位架构开启.
#if defined(_M_X64) || defined(__x86_64__) || defined(__ARMEL__) || defined(__avr32__) || defined(_M_ARM) ||      \
    defined(_M_ARM64) || defined(__hppa__) || defined(__ia64__) || defined(__mips__) || defined(__loongarch__) || \
    defined(__nios2__) || defined(__ghs) || defined(__powerpc__) || defined(__ppc__) || defined(__ppc64__) ||     \
    defined(_POWER) || defined(_ARCH_PPC) || defined(_ARCH_PPC64) || defined(__sparc__) || defined(__sparc) ||    \
    defined(__s390__) || defined(__SH4__) || defined(__alpha__) || defined(_MIPS_ARCH_MIPS32R2) ||                \
    defined(__ARMEB__) || defined(__AARCH64EL__) || defined(__aarch64__) || defined(__AARCH64EB__) ||             \
    defined(__riscv) || defined(__e2k__) || defined(__or1k__) || defined(__arc__) || defined(__microblaze__) ||   \
    defined(__XTENSA__) || defined(__EMSCRIPTEN__) || defined(__wasm32__)
#define D_CORRECT_DOUBLE_OPERATIONS 1
#elif defined(__mc68000__) || defined(__pnacl__) || defined(__native_client__)
#undef D_CORRECT_DOUBLE_OPERATIONS
#elif defined(_M_IX86) || defined(__i386__) || defined(__i386)
#if defined(_WIN32)
#define D_CORRECT_DOUBLE_OPERATIONS 1
#else
#undef D_CORRECT_DOUBLE_OPERATIONS
#endif  // _WIN32
#else
#error Target architecture was not detected as supported.
#endif

#if defined(D_CORRECT_DOUBLE_OPERATIONS)
// 2^53 = 9007199254740992.
// Any integer with at most 15 decimal digits will hence fit into a double
// (which has a 53bit significand) without loss of precision.
static const int kMaxExactDoubleIntegerDecimalDigits = 15;

static const double exact_powers_of_ten[] = { 1.0,  // 10^0
                                              10.0, 100.0, 1000.0, 10000.0, 100000.0, 1000000.0, 10000000.0,
                                              100000000.0, 1000000000.0,
                                              10000000000.0,  // 10^10
                                              100000000000.0, 1000000000000.0, 10000000000000.0, 100000000000000.0,
                                              1000000000000000.0, 10000000000000000.0, 100000000000000000.0,
                                              1000000000000000000.0, 10000000000000000000.0,
                                              100000000000000000000.0,  // 10^20
                                              1000000000000000000000.0,
                                              // 10^22 = 0x21e19e0c9bab2400000 = 0x878678326eac9 * 2^22
                                              10000000000000000000000.0 };
static const int kExactPowersOfTenSize = D_DIM_OF(exact_powers_of_ten);
#endif  // #if defined(D_CORRECT_DOUBLE_OPERATIONS)

// const + extern: 进只读段 (.rodata, 可跨进程共享页, 防误写); extern 保持
// 外部链接给 DDump.cpp 的 extern 声明用 (C++ 的 const 全局默认内部链接).
extern const DChar hexarr[257][3] = {
    "00", "01", "02", "03", "04", "05", "06", "07", "08", "09", "0A", "0B", "0C", "0D", "0E", "0F", "10", "11", "12",
    "13", "14", "15", "16", "17", "18", "19", "1A", "1B", "1C", "1D", "1E", "1F", "20", "21", "22", "23", "24", "25",
    "26", "27", "28", "29", "2A", "2B", "2C", "2D", "2E", "2F", "30", "31", "32", "33", "34", "35", "36", "37", "38",
    "39", "3A", "3B", "3C", "3D", "3E", "3F", "40", "41", "42", "43", "44", "45", "46", "47", "48", "49", "4A", "4B",
    "4C", "4D", "4E", "4F", "50", "51", "52", "53", "54", "55", "56", "57", "58", "59", "5A", "5B", "5C", "5D", "5E",
    "5F", "60", "61", "62", "63", "64", "65", "66", "67", "68", "69", "6A", "6B", "6C", "6D", "6E", "6F", "70", "71",
    "72", "73", "74", "75", "76", "77", "78", "79", "7A", "7B", "7C", "7D", "7E", "7F", "80", "81", "82", "83", "84",
    "85", "86", "87", "88", "89", "8A", "8B", "8C", "8D", "8E", "8F", "90", "91", "92", "93", "94", "95", "96", "97",
    "98", "99", "9A", "9B", "9C", "9D", "9E", "9F", "A0", "A1", "A2", "A3", "A4", "A5", "A6", "A7", "A8", "A9", "AA",
    "AB", "AC", "AD", "AE", "AF", "B0", "B1", "B2", "B3", "B4", "B5", "B6", "B7", "B8", "B9", "BA", "BB", "BC", "BD",
    "BE", "BF", "C0", "C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8", "C9", "CA", "CB", "CC", "CD", "CE", "CF", "D0",
    "D1", "D2", "D3", "D4", "D5", "D6", "D7", "D8", "D9", "DA", "DB", "DC", "DD", "DE", "DF", "E0", "E1", "E2", "E3",
    "E4", "E5", "E6", "E7", "E8", "E9", "EA", "EB", "EC", "ED", "EE", "EF", "F0", "F1", "F2", "F3", "F4", "F5", "F6",
    "F7", "F8", "F9", "FA", "FB", "FC", "FD", "FE", "FF"
};

extern const DChar binarr[16][5] = { "0000", "0001", "0010", "0011", "0100", "0101", "0110", "0111",
                        "1000", "1001", "1010", "1011", "1100", "1101", "1110", "1111" };

///////////////////////////////////////////////////////////////////////////////////////////////////
// DNumConv
// 需要 模10 操作
// 优化1：可以使用 DIV 指令，可以同时求得余数与模数，应该能加速
// 优化2：增加 mode 参数，可以做3位一个逗号的格式化输出
DStringA DNumConv::UInt32toString(DUInt32 u)
{
    // u32 max = 4294967295 = 10 digits. digit 生成走 DStdLib::U64ToDecChars
    // (两位查表, 全库唯一十进制实现)。栈缓冲 16: 10 位 + 4 char 余量, 后人改不踩雷.
    DChar buf[16];
    DInt32 len = 0;
    DChar* pHead = DStdLib::U64ToDecChars(buf + 16, u, &len);
    return DStringA(pHead, len);
}

// -2147483648 - 2147483647
DStringA DNumConv::Int32toString(DInt32 i)
{
    // 负数一次成型 ('-' 前缀同栈缓冲, 单次构造 DStringA) — 旧版 "-"+str 拼接
    // 是 2~3 次分配+两次内容搬运。INT32_MIN 的 -i 会溢出 int32; 走 unsigned
    // 取负保留 0x80000000。
    DChar buf[16];   // sign + 10 digits + 余量
    DInt32 len = 0;
    DUInt32 u = (i < 0) ? ((DUInt32)0 - (DUInt32)i) : (DUInt32)i;
    DChar* pHead = DStdLib::U64ToDecChars(buf + 16, u, &len);
    if (i < 0)
    {
        *(--pHead) = '-';
        len++;
    }
    return DStringA(pHead, len);
}

DStringA DNumConv::UInt64toString(DUInt64 u)
{
    // u64 range 0 - 18446744073709551615 = 20 digits. 栈缓冲 28 留余量。
    DChar buf[28];
    DInt32 len = 0;
    DChar* pHead = DStdLib::U64ToDecChars(buf + 28, u, &len);
    return DStringA(pHead, len);
}

// -9223372036854775808 - 9223372036854775807
DStringA DNumConv::Int64toString(DInt64 i)
{
    // 同 Int32toString: 符号与 digit 同缓冲一次成型。INT64_MIN 走 unsigned 取负。
    DChar buf[24];   // sign + 20 digits + 余量
    DInt32 len = 0;
    DUInt64 u = (i < 0) ? ((DUInt64)0 - (DUInt64)i) : (DUInt64)i;
    DChar* pHead = DStdLib::U64ToDecChars(buf + 24, u, &len);
    if (i < 0)
    {
        *(--pHead) = '-';
        len++;
    }
    return DStringA(pHead, len);
}

DStringA DNumConv::FloattoString(DFloat f)
{
    // Use DoubleToStringConverter to Shortest
    const int kBufferSize = 128;
    char buffer[kBufferSize];
    DStringABuilder builder(buffer, kBufferSize);

    int flags = DoubleToStringConverter::UNIQUE_ZERO | DoubleToStringConverter::EMIT_POSITIVE_EXPONENT_SIGN;
    DoubleToStringConverter dc(flags, "Infinity", "NaN", 'e', -6, 21, 6, 0, 2);
    dc.ToShortestSingle(f, &builder);

    int nLen = builder.position();
    if (nLen == 0)
    {
        return DStringA();
    }

    DStringA strRet(builder.Finalize(), nLen);
    return strRet;
}

DStringA DNumConv::DoubletoString(DDouble d)
{
    // Use DoubleToStringConverter to Shortest
    const int kBufferSize = 1024;
    char buffer[kBufferSize];
    DStringABuilder builder(buffer, kBufferSize);
    DoubleToStringConverter::EcmaScriptConverter().ToShortest(d, &builder);

    int nLen = builder.position();
    if (nLen == 0)
    {
        return DStringA();
    }

    DStringA strRet(builder.Finalize(), nLen);
    return strRet;
}

DStringA DNumConv::DoubletoStringG(DDouble d)
{
    DChar buffer[1024];
    DStringABuilder builder(buffer, 1024);

    int flags = DoubleToStringConverter::UNIQUE_ZERO | DoubleToStringConverter::EMIT_POSITIVE_EXPONENT_SIGN;
    DoubleToStringConverter converter(flags, "Infinity", "NaN", 'E', -6, 21, 6, 0, 2);

    converter.ToShortest(d, &builder);

    int nLen = builder.position();
    if (nLen == 0)
    {
        return DStringA();
    }

    DStringA strRet(builder.Finalize(), nLen);
    return strRet;
}

// 台账 §2.27: %f / %e 的精度不再有上限 —— 输出装不进栈上的 1 KB 时在堆上按需分配。extra 是精度以外最多还要的字节数:
// %f 是符号 + 整数部分 (最多 309 位, 台账 §2.30) + 小数点 + '\0'; %e 是符号 + 首位 + 小数点 + "e+308" + '\0'。
// 精度大到输出超出 DInt32、或者分配失败时 ok() 为假, 调用方返空串。
static thread_local DBool s_failNextLongBuffer = false;  // DNumConv::TestFailNextLongBuffer 设, 下一次上堆时消费

struct _DtoaBuf
{
    DChar local[1024];
    DChar* p;
    DInt32 n;
    _DtoaBuf(DUInt32 prec, DInt32 extra) : p(local), n((DInt32)sizeof(local))
    {
        // 需要的长度按 64 位算 (Base review 2026-09-25 C1): 以前 (DInt32)prec + extra 在 prec ∈ [0x7FFFFEC0, 0x7FFFFF00]
        // 时有符号溢出成负数, 比较为假, 留在上面 1 KB 的栈缓冲上, ToFixed 接着往里写约 2^31 字节。超过 DInt32 的输出
        // 本来就装不进 DStringA, 一律当失败 (调用方返空串)。
        DInt64 need = (DInt64)prec + extra;
        if (prec > 0x7FFFFF00u || need > (DInt64)D_INT_MAX)
        {
            p = nullptr;
            n = 0;
        }
        else if (need > n)
        {
            n = (DInt32)need;
            p = s_failNextLongBuffer ? nullptr : (DChar*)DALLOC(n);  // 测试钩子: 当作分配失败 (台账 §2.30)
            s_failNextLongBuffer = false;
        }
    }
    ~_DtoaBuf()
    {
        if (p != nullptr && p != local) DFREE(p);
    }
    DBool ok() const
    {
        return p != nullptr;
    }

    D_DISALLOW_COPY_AND_ASSIGN(_DtoaBuf)
};

DVoid DNumConv::TestFailNextLongBuffer()
{
    s_failNextLongBuffer = true;
}

DStringA DNumConv::DoubletoStringe(DDouble d, DUInt32 prec)
{
    _DtoaBuf buf(prec, 16);
    if (!buf.ok()) return DStringA();
    DStringABuilder builder(buf.p, buf.n);

    int flags = DoubleToStringConverter::UNIQUE_ZERO | DoubleToStringConverter::EMIT_POSITIVE_EXPONENT_SIGN;
    DoubleToStringConverter converter(flags, "Infinity", "NaN", 'e', -6, 21, 6, 0, 2);
    converter.ToExponential(d, prec, &builder);

    int nLen = builder.position();
    if (nLen == 0)
    {
        return DStringA();
    }

    DStringA strRet(builder.Finalize(), nLen);
    return strRet;
}

DStringA DNumConv::DoubletoStringE(DDouble d, DUInt32 prec)
{
    _DtoaBuf buf(prec, 16);
    if (!buf.ok()) return DStringA();
    DStringABuilder builder(buf.p, buf.n);

    int flags = DoubleToStringConverter::UNIQUE_ZERO | DoubleToStringConverter::EMIT_POSITIVE_EXPONENT_SIGN;
    DoubleToStringConverter converter(flags, "Infinity", "NaN", 'E', -6, 21, 6, 0, 2);
    converter.ToExponential(d, prec, &builder);

    int nLen = builder.position();
    if (nLen == 0)
    {
        return DStringA();
    }

    DStringA strRet(builder.Finalize(), nLen);
    return strRet;
}

DStringA DNumConv::DoubletoStringF(DDouble d, DUInt32 prec)
{
    _DtoaBuf buf(prec, 320);  // 符号 + 309 位整数 + 小数点 + '\0', 留点余量 (台账 §2.30)
    if (!buf.ok()) return DStringA();
    DStringABuilder builder(buf.p, buf.n);
    DoubleToStringConverter::EcmaScriptConverter().ToFixed(d, prec, &builder);

    int nLen = builder.position();
    if (nLen == 0)
    {
        return DStringA();
    }

    DStringA strRet(builder.Finalize(), nLen);
    return strRet;
}


// 字符串转整数，需要乘以10与加法的操作
// Int32 可以用 Int64 来实现
DUInt32 DNumConv::StringtoUInt32(DCStr str, DChar** endptr)
{
    if (str == NULL)
    {
        if (endptr != NULL) *endptr = NULL;
        return 0;
    }
    // C99 §7.20.1.4 conformance:
    //  - 接受 '+' / '-' sign. '-' 做 modular 取负 (strtoul("-1") = ULMAX).
    //  - 没解析到任何 digit 时 endptr = nptr (原始 str).
    DChar* pStart = (DChar*)str;
    DChar* pCur = pStart;
    DBool bNeg = false;
    DBool bAnyDigit = false;

    DUInt64 num = 0;
    DUInt64 numMax = D_UINT_MAX;

    // 跳过开头的空格
    while (DStdLib::isspace(*pCur))
        pCur++;

    // 正号 / 负号 (C99: strtoul 接受 '-', 解析后做 modular)
    if (*pCur == '+')
    {
        pCur++;
    }
    else if (*pCur == '-')
    {
        bNeg = true;
        pCur++;
    }

    // 跳过开头的 0 (这些算 "any digit consumed")
    while (*pCur == '0')
    {
        pCur++;
        bAnyDigit = true;
    }

    // 第一个非 0 数字 (1-9)
    if (DStdLib::isdigit1_9(*pCur))
    {
        num = (DUInt64)(*pCur) - '0';
        pCur++;
        bAnyDigit = true;
    }

    // 后面的数字, 可以是 0-9
    while (DStdLib::isdigit(*pCur))
    {
        // 越界之后只吃数字、不再累积: endptr 要停在整个数字之后 (C99 strtoul / strtol), 不能停在数字中间 (台账 §5.6)
        if (num < numMax)
        {
            num *= 10;
            num += (DUInt64)(*pCur) - '0';
        }
        pCur++;
    }

    // 没解析到任何 digit (例如 "+", "-abc", "  "): endptr 回到 nptr
    if (!bAnyDigit)
    {
        if (endptr) *endptr = pStart;
        return 0;
    }

    if (endptr) *endptr = pCur;

    // 溢出判断
    if (num >= numMax) return D_UINT_MAX;

    // C99 modular negation: strtoul("-N") = ULMAX - N + 1 (2^32 - N)
    if (bNeg) return (DUInt32)(0 - (DUInt32)num);
    return (DUInt32)num;
}

// 多处理一个符号
DInt32 DNumConv::StringtoInt32(DCStr str, DChar** endptr)
{
    if (str == NULL)
    {
        if (endptr != NULL) *endptr = NULL;
        return 0;
    }
    // C99 §7.20.1.4 conformance: 没 digit consumed → endptr = nptr (原始 str).
    DChar* pStart = (DChar*)str;
    DChar* pCur = pStart;
    DBool bSign = false;
    DBool bAnyDigit = false;
    DUInt64 num = 0;
    DUInt64 numMax;
    numMax = 2147483648;

    // 跳过开头的空格
    while (DStdLib::isspace(*pCur))
        pCur++;

    // 负号 / 正号 (二选一)
    if (*pCur == '-')
    {
        bSign = true;
        pCur++;
    }
    else if (*pCur == '+')
    {
        pCur++;
    }

    // 跳过开头的 0 (算 any digit consumed)
    while (*pCur == '0')
    {
        pCur++;
        bAnyDigit = true;
    }

    // 第一个非 0 数字 (1-9)
    if (DStdLib::isdigit1_9(*pCur))
    {
        num = (DUInt64)(*pCur) - '0';
        pCur++;
        bAnyDigit = true;
    }

    // 后面的数字, 可以是 0-9
    while (DStdLib::isdigit(*pCur))
    {
        // 越界之后只吃数字、不再累积: endptr 要停在整个数字之后 (C99 strtoul / strtol), 不能停在数字中间 (台账 §5.6)
        if (num < numMax)
        {
            num *= 10;
            num += (DUInt64)(*pCur) - '0';
        }
        pCur++;
    }

    // 没解析到任何 digit (例如 "+", "-abc", " "): C99 要求 endptr = nptr
    if (!bAnyDigit)
    {
        if (endptr) *endptr = pStart;
        return 0;
    }

    // 写回扫描结束位置 (成功 / 溢出路径都需要写)
    if (endptr) *endptr = pCur;

    // 溢出判断
    if (num >= numMax)
    {
        if (bSign)
        {
            return D_INT_MIN;
        }
        else
        {
            return D_INT_MAX;
        }
    }

    if (bSign)
    {
        return (DInt32)(0 - num);
    }
    else
    {
        return (DInt32)num;
    }
}

// 纯 64 位累积 (优化): 旧版每读一位做 DBigNumDC Times10 + AddUInt64 + 全大数
// Compare, 外加两个 512B 的 DBigNumDC 构造 — 解析一个 int64 数千周期. 改用
// UInt32 版同款 "预乘溢出检查" (num > (MAX-d)/10 ⟺ num*10+d 会越过 MAX),
// 精确 MAX 输入 / '-' 不参与溢出返回值, 与旧版一致; 越界时 endptr 改成停在整个数字之后 (台账 §5.6; 原来
// 消费完越界那一位就停, endptr 停在数字中间).
DUInt64 DNumConv::StringtoUInt64(DCStr str, DChar** endptr)
{
    if (str == NULL)
    {
        if (endptr != NULL) *endptr = NULL;
        return 0;
    }
    // C99 §7.22.1.4 conformance — 同 StringtoUInt32: '-' modular + 没 digit
    // 时 endptr 回 nptr.
    DChar* pStart = (DChar*)str;
    DChar* pCur = pStart;
    DBool bNeg = false;
    DBool bAnyDigit = false;
    DBool bOverflow = false;
    DUInt64 num = 0;

    while (DStdLib::isspace(*pCur))
        pCur++;

    if (*pCur == '+')
    {
        pCur++;
    }
    else if (*pCur == '-')
    {
        bNeg = true;
        pCur++;
    }

    while (*pCur == '0')
    {
        pCur++;
        bAnyDigit = true;
    }

    while (DStdLib::isdigit(*pCur))
    {
        DUInt32 d = (DUInt32)(*pCur - '0');
        pCur++;
        bAnyDigit = true;
        if (bOverflow) continue;  // 越界之后只吃数字、不再累积: endptr 停在整个数字之后 (台账 §5.6)
        if (num > (D_UINT64_MAX - d) / 10)
        {
            bOverflow = true;  // num*10+d 会越过 UINT64_MAX
            continue;
        }
        num = num * 10 + d;
    }

    if (!bAnyDigit)
    {
        if (endptr) *endptr = pStart;
        return 0;
    }

    if (endptr) *endptr = pCur;

    // 溢出判断 (含恰好 == MAX 的输入, 与旧版 Compare >= 0 一致: 不做负号处理)
    if (bOverflow || num == D_UINT64_MAX)
    {
        return D_UINT64_MAX;
    }

    // C99 modular negation: strtoull("-N") = ULLMAX - N + 1 = 2^64 - N
    if (bNeg) return (DUInt64)(0 - num);
    return num;
}

// 纯 64 位累积 (优化) — 同 StringtoUInt64 的说明. 上界 2^63: 越过之后只吃数字不累积 (endptr 停在整个数字
// 之后), 溢出返回 MIN/MAX, "-9223372036854775808" 恰返 INT64_MIN.
DInt64 DNumConv::StringtoInt64(DCStr str, DChar** endptr)
{
    if (str == NULL)
    {
        if (endptr != NULL) *endptr = NULL;
        return 0;
    }
    // C99 §7.22.1.4 conformance — 没 digit 时 endptr 回 nptr.
    const DUInt64 kLimit = 9223372036854775808ull;  // 2^63
    DChar* pStart = (DChar*)str;
    DChar* pCur = pStart;
    DBool bSign = false;
    DBool bAnyDigit = false;
    DBool bOverflow = false;
    DUInt64 num = 0;

    while (DStdLib::isspace(*pCur))
        pCur++;

    if (*pCur == '-')
    {
        bSign = true;
        pCur++;
    }
    else if (*pCur == '+')
    {
        pCur++;
    }

    while (*pCur == '0')
    {
        pCur++;
        bAnyDigit = true;
    }

    while (DStdLib::isdigit(*pCur))
    {
        DUInt32 d = (DUInt32)(*pCur - '0');
        pCur++;
        bAnyDigit = true;
        if (bOverflow) continue;  // 越界之后只吃数字、不再累积 (台账 §5.6)
        if (num > (kLimit - d) / 10)
        {
            bOverflow = true;
            continue;
        }
        num = num * 10 + d;
    }

    if (!bAnyDigit)
    {
        if (endptr) *endptr = pStart;
        return 0;
    }

    if (endptr) *endptr = pCur;

    // 溢出判断 (>= 2^63)
    if (bOverflow || num >= kLimit)
    {
        return bSign ? D_INT64_MIN : D_INT64_MAX;
    }

    if (bSign)
    {
        return 0 - (DInt64)num;
    }
    return (DInt64)num;
}

// 字符串转浮点数
//
// PR-F：之前只设了 ALLOW_LEADING_SPACES / ALLOW_SPACES_AFTER_SIGN /
// ALLOW_TRAILING_SPACES，没设 ALLOW_TRAILING_JUNK。结果 strtod("30}", NULL)
// 返回 NaN（C 语义应当返回 30 + endptr 指向 '}'）。这把 DJson::Parse_number
// 整套数字解析打成 NaN：parse "{"a":30}" 后 a 的值是 NaN，attacker 视角下不
// 是漏洞但是 corruption — JSON 数字值在 array/object 内全部变成 NaN，
// stringify 又输出 "NaN" 不是合法 JSON。已有 TestStringifyShortestFloat 漏掉
// 了因为 stringify 后字符串是纯 "30" / "0.5"（无 trailing），strlen 正好截到
// 数字尾，converter 不见 junk 所以走对了路径；新加的 TestNumberTypes /
// TestStringify 走 object/array 路径才暴露。修法是加 ALLOW_TRAILING_JUNK 让
// converter 看到非法字符就停下并报告 processed 字节数（同 std::strtod 语义）。
DFloat DNumConv::StringtoFloat(DCStr str, DChar** endptr)
{
    if (str == NULL)
    {
        if (endptr != NULL) *endptr = NULL;
        return 0.0f;
    }
    const DSizeT rawLen = DStdLib::strlen(str);
    const int safeLen = (rawLen > (DSizeT)D_INT_MAX) ? D_INT_MAX : (int)rawLen;
    // CASE_INSENSITIVITY + HEX/HEX_FLOATS (Base review 2026-09-22): C99 strtof
    // 接受 INF/INFINITY/NAN 任意大小写与 0x 十六进制 (整型/浮点) — 旧版全不开,
    // "%f" 输出小写 "inf" 后 round-trip 回来得 NaN。
    int flags = StringToDoubleConverter::ALLOW_LEADING_SPACES | StringToDoubleConverter::ALLOW_SPACES_AFTER_SIGN |
                StringToDoubleConverter::ALLOW_TRAILING_SPACES | StringToDoubleConverter::ALLOW_TRAILING_JUNK |
                StringToDoubleConverter::ALLOW_CASE_INSENSITIVITY | StringToDoubleConverter::ALLOW_HEX |
                StringToDoubleConverter::ALLOW_HEX_FLOATS;

    char separator = StringToDoubleConverter::kNoSeparator;
    StringToDoubleConverter converter(flags, 0.0, Double::NaN(), "Inf", "Nan", separator);
    int processed = 0;
    float result = converter.StringToFloat(str, safeLen, &processed);

    if (endptr)
    {
        *endptr = (DChar*)str + processed;
    }

    return result;
}

DDouble DNumConv::StringtoDouble(DCStr str, DChar** endptr)
{
    if (str == NULL)
    {
        if (endptr != NULL) *endptr = NULL;
        return 0.0;
    }
    const DSizeT rawLen = DStdLib::strlen(str);
    const DInt32 safeLen = (rawLen > (DSizeT)D_INT_MAX) ? D_INT_MAX : (DInt32)rawLen;
    return StringtoDouble(str, safeLen, endptr);
}

DDouble DNumConv::StringtoDouble(DCStr str, DInt32 len, DChar** endptr)
{
    if (str == NULL)
    {
        if (endptr != NULL) *endptr = NULL;
        return 0.0;
    }
    if (len < 0)
    {
        if (endptr != NULL) *endptr = (DChar*)str;
        return 0.0;
    }
    // 同 StringtoFloat: 补 CASE_INSENSITIVITY + HEX/HEX_FLOATS (C99 strtod 语法)。
    // 注意 junk 输入 (无有效 subject sequence) 本入口按 NaN 报告 — C99 的
    // "返 0.0 + endptr=nptr" 由 DStdLib::strtod 包装层负责 (见彼处注释)。
    int flags = StringToDoubleConverter::ALLOW_LEADING_SPACES | StringToDoubleConverter::ALLOW_SPACES_AFTER_SIGN |
                StringToDoubleConverter::ALLOW_TRAILING_SPACES | StringToDoubleConverter::ALLOW_TRAILING_JUNK |
                StringToDoubleConverter::ALLOW_CASE_INSENSITIVITY | StringToDoubleConverter::ALLOW_HEX |
                StringToDoubleConverter::ALLOW_HEX_FLOATS;

    char separator = StringToDoubleConverter::kNoSeparator;
    StringToDoubleConverter converter(flags, 0.0, Double::NaN(), "Inf", "Nan", separator);
    int processed = 0;
    double result = converter.StringToDouble(str, len, &processed);

    if (endptr)
    {
        *endptr = (DChar*)str + processed;
    }

    return result;
}

DStringA DNumConv::UCharToBinStr(DByte uc)
{
    DChar retCharBin[9] = { 0 };
    DMemZero(retCharBin, 9);
    DByte* pStart = (DByte*)retCharBin;
    DMemCopy(pStart, 4, binarr[uc >> 4], 4);
    DMemCopy(pStart + 4, 4, binarr[uc & 0x0F], 4);
    return retCharBin;
}

DStringA DNumConv::UInt16ToBinStr(DUInt16 ui)
{
    return UInt64ToBinStr(ui);
}

DStringA DNumConv::UInt32ToBinStr(DUInt32 ui)
{
    return UInt64ToBinStr(ui);
}

DStringA DNumConv::UInt64ToBinStr(DUInt64 ui)
{
    DChar buf[73] = { 0 };
    DChar* pHead = buf + 68;
    DInt32 buflen = 0;
    if (ui == 0)
    {
        return "0";
    }
    else
    {
        while (ui)
        {
            DUInt32 t = ui % 16;
            DMemCopy(pHead, 4, binarr[t], 4);
            pHead -= 4;
            ui >>= 4;
            buflen += 4;
        }
    }
    // Trim leading 0
    DChar* pBegin = pHead + 4;
    while (*pBegin == '0')
    {
        pBegin++;
        buflen--;
    }
    DStringA strRet(pBegin, buflen);
    return strRet;
}

DStringA DNumConv::UCharToOctStr(DByte uc)
{
    return UInt64ToOctStr(uc);
}

DStringA DNumConv::UInt16ToOctStr(DUInt16 ui)
{
    return UInt64ToOctStr(ui);
}

DStringA DNumConv::UInt32ToOctStr(DUInt32 ui)
{
    return UInt64ToOctStr(ui);
}

DStringA DNumConv::UInt64ToOctStr(DUInt64 ui)
{
    // u64 八进制最多 22 位 (0xFFFFFFFFFFFFFFFF = 1777777777777777777777).
    // 旧码 buf[16] / pHead=buf+15 对 > 16 位的值会从缓冲区头部越界写 (栈下溢,
    // 最多 6 字节) → 踩坏栈金丝雀 / 相邻变量, Debug /RTC 触发 0x80000003.
    // 修: 缓冲区按真实上限 (22 位 + null) 给足.
    DChar buf[24] = { 0 };
    DChar* pHead = buf + 22;  // 最多 22 位, 向前写
    DInt32 buflen = 0;
    if (ui == 0)
    {
        *(pHead--) = '0';
        buflen++;
    }
    else
    {
        while (ui)
        {
            DUInt32 t = ui % 8;
            *(pHead--) = (DChar)(t + '0');
            ui >>= 3;
            buflen++;
        }
    }
    DStringA strRet(pHead + 1, buflen);
    return strRet;
}

DStringA DNumConv::UCharToHexStr(DByte uc)
{
    return hexarr[uc];
}

DStringA DNumConv::UInt16ToHexStr(DUInt16 ui)
{
    return UInt64ToHexStr(ui);
}

DStringA DNumConv::UInt32ToHexStr(DUInt32 ui)
{
    return UInt64ToHexStr(ui);
}

DStringA DNumConv::UInt64ToHexStr(DUInt64 ui)
{
    DChar buf[73] = { 0 };
    DChar* pHead = buf + 68;
    DInt32 buflen = 0;
    if (ui == 0)
    {
        return "0";
    }
    else
    {
        while (ui)
        {
            DUInt32 t = ui % 256;
            DMemCopy(pHead, 2, hexarr[t], 2);
            pHead -= 2;
            ui >>= 8;
            buflen += 2;
        }
    }
    // Trim leading 0
    DChar* pBegin = pHead + 2;
    while (*pBegin == '0')
    {
        pBegin++;
        buflen--;
    }
    DStringA strRet(pBegin, buflen);
    return strRet;
}

//////////////////////////////////////////////////////////////////////////
// DoubleToStringConverter

DoubleToStringConverter::DoubleToStringConverter(int flags, const char* infinity_symbol, const char* nan_symbol,
                                                 char exponent_character, int decimal_in_shortest_low,
                                                 int decimal_in_shortest_high,
                                                 int max_leading_padding_zeroes_in_precision_mode,
                                                 int max_trailing_padding_zeroes_in_precision_mode,
                                                 int min_exponent_width)
    : flags_(flags),
      infinity_symbol_(infinity_symbol),
      nan_symbol_(nan_symbol),
      exponent_character_(exponent_character),
      decimal_in_shortest_low_(decimal_in_shortest_low),
      decimal_in_shortest_high_(decimal_in_shortest_high),
      max_leading_padding_zeroes_in_precision_mode_(max_leading_padding_zeroes_in_precision_mode),
      max_trailing_padding_zeroes_in_precision_mode_(max_trailing_padding_zeroes_in_precision_mode),
      min_exponent_width_(min_exponent_width)
{
    DAssert(((flags & EMIT_TRAILING_DECIMAL_POINT) != 0) || !((flags & EMIT_TRAILING_ZERO_AFTER_POINT) != 0));
}

const DoubleToStringConverter& DoubleToStringConverter::EcmaScriptConverter()
{
    alignas(DoubleToStringConverter) static DByte s_storage[sizeof(DoubleToStringConverter)];
    static DAtomInt32 s_initState = 0;
    if (DAtomLoadAcquire32(&s_initState) != 2)
    {
        for (;;)
        {
            DInt32 expected = 0;
            if (DAtomCmpXchg32(&s_initState, &expected, 1))
            {
                int flags = UNIQUE_ZERO | EMIT_POSITIVE_EXPONENT_SIGN;
                DNewAt(s_storage) DoubleToStringConverter(flags, "Infinity", "NaN", 'e', -6, 21, 6, 0);
                DAtomStoreRelease32(&s_initState, 2);
                break;
            }
            if (expected == 2) break;
            DAtomSpinPause();
        }
    }
    return *(const DoubleToStringConverter*)s_storage;
}

bool DoubleToStringConverter::ToShortest(double value, DStringABuilder* result_builder) const
{
    return ToShortestIeeeNumber(value, result_builder, SHORTEST);
}

bool DoubleToStringConverter::ToShortestSingle(float value, DStringABuilder* result_builder) const
{
    return ToShortestIeeeNumber(value, result_builder, SHORTEST_SINGLE);
}

// 台账 §2.27: 位数不设上限。double 的十进制展开是有限的 —— 小数点后最多 1074 位 (最小的次正规数 2^-1074), 有效数字最多
// 767 位 (最大的次正规数) —— 再往后全是 0。所以 ToFixed / ToExponential 最多精确算这么多位, 其余补 0。
static const int kMaxExactFractionDigits = 1074;
static const int kMaxExactSignificantDigits = 767;
// 台账 §2.30: double 的整数部分最多 309 位 (DBL_MAX ≈ 1.8e308)。|d| >= 1e60 的 ToFixed 走堆, 按这个留位置。
static const int kMaxDoubleIntegerDigits = 309;

bool DoubleToStringConverter::ToFixed(double value, int requested_digits, DStringABuilder* result_builder) const
{
    // 整数部分最多60位
    DAssert(kMaxFixedDigitsBeforePoint == 60);
    const double kFirstNonFixed = 1e60;

    // 处理特殊值
    if (Double(value).IsSpecial())
    {
        return HandleSpecialValues(value, result_builder);
    }

    // 整数部分: |d| < 1e60 最多 60 位, 放得进栈上的缓冲; 更大的 (到 DBL_MAX, 309 位) 连同小数一起走堆 (台账 §2.30;
    // 原来直接返 false → %f 整段输出为空)。bignum 定点模式本来就能算: 分子 < 2^1024、分母 10^308, 都在 DBigNumDC 的
    // 3584 位里。
    bool big = (value >= kFirstNonFixed || value <= -kFirstNonFixed);
    if (requested_digits < 0 || requested_digits > 0x7FFFFF00) return false;

    // 小数位数不设上限 (台账 §2.27; 原版超过 kMaxFixedDigitsAfterPoint (100) 就返 false, 格式化整段输出为空): 小数点后
    // 第 1074 位以后全是 0, 最多精确算这么多位, 其余由 CreateDecimalRepresentation 补 0。装不进栈上的缓冲就在堆上分配。
    int exact_digits = DMin(requested_digits, kMaxExactFractionDigits);
    const int kDecimalRepCapacity = kMaxFixedDigitsBeforePoint + kMaxFixedDigitsAfterPoint + 1;  // 末尾多一个 '\0'
    char stack_rep[kDecimalRepCapacity] = {};
    char* decimal_rep = stack_rep;
    int rep_capacity = kDecimalRepCapacity;
    if (big || exact_digits > kMaxFixedDigitsAfterPoint)
    {
        rep_capacity = (big ? kMaxDoubleIntegerDigits : kMaxFixedDigitsBeforePoint) + exact_digits + 1;
        decimal_rep = (char*)DALLOC(rep_capacity);
        if (decimal_rep == nullptr) return false;
    }
    bool sign = 0;
    int decimal_rep_length = 0;
    int decimal_point = 0;

    // 做底层转换
    DoubleToAscii(value, FIXED, exact_digits, decimal_rep, rep_capacity, &sign, &decimal_rep_length, &decimal_point);

    bool unique_zero = ((flags_ & UNIQUE_ZERO) != 0);

    // 是否添加负号
    if (sign && (value != 0.0 || !unique_zero))
    {
        result_builder->AddCharacter('-');
    }

    // 创建一个十进制的表示 (小数补 0 到 requested_digits 位)
    CreateDecimalRepresentation(decimal_rep, decimal_rep_length, decimal_point, requested_digits, result_builder);
    if (decimal_rep != stack_rep) DFREE(decimal_rep);
    return true;
}

bool DoubleToStringConverter::ToExponential(double value, int requested_digits, DStringABuilder* result_builder) const
{
    // 先处理特殊值
    if (Double(value).IsSpecial())
    {
        return HandleSpecialValues(value, result_builder);
    }

    // 请求范围的检查。有效数字不设上限 (台账 §2.27; 原版超过 kMaxExponentialDigits (120) 就返 false, 格式化整段输出
    // 为空): 第 767 位有效数字以后全是 0, 最多精确算这么多位, 其余补 0。装不进栈上的缓冲就在堆上分配 (补的 0 也写在
    // decimal_rep 里, 所以按 requested_digits 分配)。
    if (requested_digits < -1 || requested_digits > 0x7FFFFF00) return false;

    const int kDecimalRepCapacity = kMaxExponentialDigits + 2;
    DAssert(kDecimalRepCapacity > kBase10MaximalLength);
    char stack_rep[kDecimalRepCapacity] = {};
    char* decimal_rep = stack_rep;
    int rep_capacity = kDecimalRepCapacity;
    if (requested_digits > kMaxExponentialDigits)
    {
        rep_capacity = requested_digits + 2;
        decimal_rep = (char*)DALLOC(rep_capacity);
        if (decimal_rep == nullptr) return false;
    }
    bool sign = 0;
    int decimal_rep_length = 0;
    int decimal_point = 0;

    if (requested_digits == -1)
    {
        DoubleToAscii(value, SHORTEST, 0, decimal_rep, rep_capacity, &sign, &decimal_rep_length, &decimal_point);
    }
    else
    {
        int exact_digits = DMin(requested_digits + 1, kMaxExactSignificantDigits);
        DoubleToAscii(value, PRECISION, exact_digits, decimal_rep, rep_capacity, &sign, &decimal_rep_length,
                      &decimal_point);
        DAssert(decimal_rep_length <= exact_digits);

        for (int i = decimal_rep_length; i < requested_digits + 1; ++i)
        {
            decimal_rep[i] = '0';
        }
        decimal_rep_length = requested_digits + 1;
        decimal_rep[decimal_rep_length] = '\0';  // 堆上的缓冲没清零, CreateExponentialRepresentation 当 C 串用
    }

    // 处理负号
    bool unique_zero = ((flags_ & UNIQUE_ZERO) != 0);
    if (sign && (value != 0.0 || !unique_zero))
    {
        result_builder->AddCharacter('-');
    }

    // 返回指数表示
    int exponent = decimal_point - 1;
    CreateExponentialRepresentation(decimal_rep, decimal_rep_length, exponent, result_builder);
    if (decimal_rep != stack_rep) DFREE(decimal_rep);
    return true;
}

bool DoubleToStringConverter::ToPrecision(double value, int precision, DStringABuilder* result_builder) const
{
    if (Double(value).IsSpecial())
    {
        return HandleSpecialValues(value, result_builder);
    }

    if (precision < kMinPrecisionDigits || precision > kMaxPrecisionDigits)
    {
        return false;
    }

    const int kDecimalRepCapacity = kMaxPrecisionDigits + 1;
    char decimal_rep[kDecimalRepCapacity] = {};
    bool sign;
    int decimal_rep_length;
    int decimal_point;

    DoubleToAscii(value, PRECISION, precision, decimal_rep, kDecimalRepCapacity, &sign, &decimal_rep_length,
                  &decimal_point);
    DAssert(decimal_rep_length <= precision);

    bool unique_zero = ((flags_ & UNIQUE_ZERO) != 0);
    if (sign && (value != 0.0 || !unique_zero))
    {
        result_builder->AddCharacter('-');
    }

    // The exponent if we print the number as x.xxeyyy. That is with the
    // decimal point after the first digit.
    int exponent = decimal_point - 1;

    int extra_zero = ((flags_ & EMIT_TRAILING_ZERO_AFTER_POINT) != 0) ? 1 : 0;
    bool as_exponential = (-decimal_point + 1 > max_leading_padding_zeroes_in_precision_mode_) ||
                          (decimal_point - precision + extra_zero > max_trailing_padding_zeroes_in_precision_mode_);

    if ((flags_ & NO_TRAILING_ZERO) != 0)
    {
        // Truncate trailing zeros that occur after the decimal point (if exponential,
        // that is everything after the first digit).
        int stop = as_exponential ? 1 : DMax(1, decimal_point);
        while (decimal_rep_length > stop && decimal_rep[decimal_rep_length - 1] == '0')
        {
            --decimal_rep_length;
        }
        // Clamp precision to avoid the code below re-adding the zeros.
        precision = DMin(precision, decimal_rep_length);
    }

    if (as_exponential)
    {
        // Fill buffer to contain 'precision' digits.
        // Usually the buffer is already at the correct length, but 'DoubleToAscii'
        // is allowed to return less characters.
        for (int i = decimal_rep_length; i < precision; ++i)
        {
            decimal_rep[i] = '0';
        }

        CreateExponentialRepresentation(decimal_rep, precision, exponent, result_builder);
    }
    else
    {
        CreateDecimalRepresentation(decimal_rep, decimal_rep_length, decimal_point, DMax(0, precision - decimal_point),
                                    result_builder);
    }
    return true;
}

static DDoubleConv::BignumDtoaMode DtoaToBignumDtoaMode(DoubleToStringConverter::DtoaMode dtoa_mode)
{
    // 二者是一一对应的
    switch (dtoa_mode)
    {
        case DoubleToStringConverter::SHORTEST:
            return DDoubleConv::BIGNUM_DTOA_SHORTEST;
        case DoubleToStringConverter::SHORTEST_SINGLE:
            return DDoubleConv::BIGNUM_DTOA_SHORTEST_SINGLE;
        case DoubleToStringConverter::FIXED:
            return DDoubleConv::BIGNUM_DTOA_FIXED;
        case DoubleToStringConverter::PRECISION:
            return DDoubleConv::BIGNUM_DTOA_PRECISION;
        default:
            DAssert(0);
    }
    return DDoubleConv::BIGNUM_DTOA_SHORTEST;
}

void DoubleToStringConverter::DoubleToAscii(double v, DtoaMode mode, int requested_digits, char* buffer,
                                            int buffer_length, bool* sign, int* length, int* point)
{
    DVector<char> vector(buffer, buffer_length);

    DAssert(!Double(v).IsSpecial());
    DAssert(mode == SHORTEST || mode == SHORTEST_SINGLE || requested_digits >= 0);

    if (Double(v).Sign() < 0)
    {
        *sign = true;
        v = -v;
    }
    else
    {
        *sign = false;
    }

    if (mode == PRECISION && requested_digits == 0)
    {
        vector[0] = '\0';
        *length = 0;
        return;
    }

    if (v == 0)
    {
        vector[0] = '0';
        vector[1] = '\0';
        *length = 1;
        *point = 1;
        return;
    }

    // 先使用 Fast 版本
    bool fast_worked;
    switch (mode)
    {
        case SHORTEST:
            fast_worked = DDoubleConv::FastDtoa(v, DDoubleConv::FAST_DTOA_SHORTEST, 0, vector, length, point);
            break;
        case SHORTEST_SINGLE:
            fast_worked = DDoubleConv::FastDtoa(v, DDoubleConv::FAST_DTOA_SHORTEST_SINGLE, 0, vector, length, point);
            break;
        case FIXED:
            fast_worked = DDoubleConv::FastFixedDtoa(v, requested_digits, vector, length, point);
            break;
        case PRECISION:
            fast_worked =
                DDoubleConv::FastDtoa(v, DDoubleConv::FAST_DTOA_PRECISION, requested_digits, vector, length, point);
            break;
        default:
            fast_worked = false;
            DAssert(0);
    }
    if (fast_worked) return;

    // 不行再用 Bignum 的版本兜底
    DDoubleConv::BignumDtoaMode bignum_mode = DtoaToBignumDtoaMode(mode);
    DDoubleConv::BignumDtoa(v, bignum_mode, requested_digits, vector, length, point);
    vector[*length] = '\0';
}


DBool DoubleToStringConverter::HandleSpecialValues(DDouble value, DStringABuilder* result_builder) const
{
    // 主要处理 Inf or NaN
    Double double_inspect(value);
    if (double_inspect.IsInfinite())
    {
        // Infinity or -Infinity
        if (infinity_symbol_ == NULL) return false;
        if (value < 0)
        {
            result_builder->AddCharacter('-');
        }
        result_builder->AddString(infinity_symbol_);
        return true;
    }
    if (double_inspect.IsNan())
    {
        // NaN
        if (nan_symbol_ == NULL) return false;
        result_builder->AddString(nan_symbol_);
        return true;
    }
    return false;
}

DBool DoubleToStringConverter::ToShortestIeeeNumber(DDouble value, DStringABuilder* result_builder,
                                                    DoubleToStringConverter::DtoaMode mode) const
{
    DAssert(mode == SHORTEST || mode == SHORTEST_SINGLE);

    if (Double(value).IsSpecial())
    {
        return HandleSpecialValues(value, result_builder);
    }

    int decimal_point;
    bool sign;
    const int kDecimalRepCapacity = kBase10MaximalLength + 1;
    char decimal_rep[kDecimalRepCapacity];
    int decimal_rep_length;

    DoubleToAscii(value, mode, 6, decimal_rep, kDecimalRepCapacity, &sign, &decimal_rep_length, &decimal_point);

    bool unique_zero = (flags_ & UNIQUE_ZERO) != 0;
    if (sign && (value != 0.0 || !unique_zero))
    {
        result_builder->AddCharacter('-');
    }

    int exponent = decimal_point - 1;
    if ((decimal_in_shortest_low_ <= exponent) && (exponent < decimal_in_shortest_high_))
    {
        CreateDecimalRepresentation(decimal_rep, decimal_rep_length, decimal_point,
                                    DMax(0, decimal_rep_length - decimal_point), result_builder);
    }
    else
    {
        CreateExponentialRepresentation(decimal_rep, decimal_rep_length, exponent, result_builder);
    }
    return true;
}


void DoubleToStringConverter::CreateExponentialRepresentation(const char* decimal_digits, int length, int exponent,
                                                              DStringABuilder* result_builder) const
{
    DAssert(length != 0);
    result_builder->AddCharacter(decimal_digits[0]);
    if (length != 1)
    {
        result_builder->AddCharacter('.');
        result_builder->AddSubstring(&decimal_digits[1], length - 1);
    }
    result_builder->AddCharacter(exponent_character_);
    if (exponent < 0)
    {
        result_builder->AddCharacter('-');
        exponent = -exponent;
    }
    else
    {
        if ((flags_ & EMIT_POSITIVE_EXPONENT_SIGN) != 0)
        {
            result_builder->AddCharacter('+');
        }
    }
    DAssert(exponent < 1e4);
    // Changing this constant requires updating the comment of DoubleToStringConverter constructor
    const int kMaxExponentLength = 5;
    char buffer[kMaxExponentLength + 1];
    buffer[kMaxExponentLength] = '\0';
    int first_char_pos = kMaxExponentLength;
    if (exponent == 0)
    {
        buffer[--first_char_pos] = '0';
    }
    else
    {
        while (exponent > 0)
        {
            buffer[--first_char_pos] = '0' + (exponent % 10);
            exponent /= 10;
        }
    }
    // Add prefix '0' to make exponent width >= min(min_exponent_with_, kMaxExponentLength)
    // For example: convert 1e+9 -> 1e+09, if min_exponent_with_ is set to 2
    while (kMaxExponentLength - first_char_pos < DMin(min_exponent_width_, kMaxExponentLength))
    {
        buffer[--first_char_pos] = '0';
    }
    result_builder->AddSubstring(&buffer[first_char_pos], kMaxExponentLength - first_char_pos);
}


void DoubleToStringConverter::CreateDecimalRepresentation(const char* decimal_digits, int length, int decimal_point,
                                                          int digits_after_point, DStringABuilder* result_builder) const
{
    // Create a representation that is padded with zeros if needed.
    if (decimal_point <= 0)
    {
        // "0.00000decimal_rep" or "0.000decimal_rep00".
        result_builder->AddCharacter('0');
        if (digits_after_point > 0)
        {
            result_builder->AddCharacter('.');
            result_builder->AddPadding('0', -decimal_point);
            DAssert(length <= digits_after_point - (-decimal_point));
            result_builder->AddSubstring(decimal_digits, length);
            int remaining_digits = digits_after_point - (-decimal_point) - length;
            result_builder->AddPadding('0', remaining_digits);
        }
    }
    else if (decimal_point >= length)
    {
        // "decimal_rep0000.00000" or "decimal_rep.0000".
        result_builder->AddSubstring(decimal_digits, length);
        result_builder->AddPadding('0', decimal_point - length);
        if (digits_after_point > 0)
        {
            result_builder->AddCharacter('.');
            result_builder->AddPadding('0', digits_after_point);
        }
    }
    else
    {
        // "decima.l_rep000".
        DAssert(digits_after_point > 0);
        result_builder->AddSubstring(decimal_digits, decimal_point);
        result_builder->AddCharacter('.');
        DAssert(length - decimal_point <= digits_after_point);
        result_builder->AddSubstring(&decimal_digits[decimal_point], length - decimal_point);
        int remaining_digits = digits_after_point - (length - decimal_point);
        result_builder->AddPadding('0', remaining_digits);
    }
    if (digits_after_point == 0)
    {
        if ((flags_ & EMIT_TRAILING_DECIMAL_POINT) != 0)
        {
            result_builder->AddCharacter('.');
        }
        if ((flags_ & EMIT_TRAILING_ZERO_AFTER_POINT) != 0)
        {
            result_builder->AddCharacter('0');
        }
    }
}


///////////////////////////////////////////////////////////////////////////
// StringToDoubleConverter

StringToDoubleConverter::StringToDoubleConverter(int flags, double empty_string_value, double junk_string_value,
                                                 const char* infinity_symbol, const char* nan_symbol, char separator)
    : flags_(flags),
      empty_string_value_(empty_string_value),
      junk_string_value_(junk_string_value),
      infinity_symbol_(infinity_symbol),
      nan_symbol_(nan_symbol),
      separator_(separator)
{
}

double StringToDoubleConverter::StringToDouble(const char* buffer, int length, int* processed_characters_count) const
{
    return StringToIeee(buffer, length, true, processed_characters_count);
}

float StringToDoubleConverter::StringToFloat(const char* buffer, int length, int* processed_characters_count) const
{
    return static_cast<float>(StringToIeee(buffer, length, false, processed_characters_count));
}

// Maximum number of significant digits in the decimal representation.
// In fact the value is 772 (see conversions.cc), but to give us some margin we round up to 780.
static const int kMaxSignificantDecimalDigits = 780;

double StringToDoubleConverter::Strtod(DVector<const char> buffer, int exponent)
{
    char copy_buffer[kMaxSignificantDecimalDigits];
    DVector<const char> trimmed;
    int updated_exponent;
    TrimAndCut(buffer, exponent, copy_buffer, kMaxSignificantDecimalDigits, &trimmed, &updated_exponent);
    return StrtodTrimmed(trimmed, updated_exponent);
}

float StringToDoubleConverter::Strtof(DVector<const char> buffer, int exponent)
{
    char copy_buffer[kMaxSignificantDecimalDigits];
    DVector<const char> trimmed;
    int updated_exponent;
    TrimAndCut(buffer, exponent, copy_buffer, kMaxSignificantDecimalDigits, &trimmed, &updated_exponent);
    exponent = updated_exponent;
    return StrtofTrimmed(trimmed, exponent);
}

// 去除头部的0
DVector<const char> StringToDoubleConverter::TrimLeadingZeros(DVector<const char> buffer)
{
    for (int i = 0; i < buffer.length(); i++)
    {
        if (buffer[i] != '0')
        {
            return buffer.SubVector(i, buffer.length());
        }
    }
    return DVector<const char>(buffer.start(), 0);
}

// 去除尾部的0
DVector<const char> StringToDoubleConverter::TrimTrailingZeros(DVector<const char> buffer)
{
    for (int i = buffer.length() - 1; i >= 0; --i)
    {
        if (buffer[i] != '0')
        {
            return buffer.SubVector(0, i + 1);
        }
    }
    return DVector<const char>(buffer.start(), 0);
}

DVoid StringToDoubleConverter::CutToMaxSignificantDigits(DVector<const char> buffer, int exponent,
                                                         char* significant_buffer, int* significant_exponent)
{
    for (int i = 0; i < kMaxSignificantDecimalDigits - 1; ++i)
    {
        significant_buffer[i] = buffer[i];
    }
    // The input buffer has been trimmed. Therefore the last digit must be
    // different from '0'.
    DAssert(buffer[buffer.length() - 1] != '0');
    // Set the last digit to be non-zero. This is sufficient to guarantee
    // correct rounding.
    significant_buffer[kMaxSignificantDecimalDigits - 1] = '1';
    *significant_exponent = exponent + (buffer.length() - kMaxSignificantDecimalDigits);
}

// 最多保留 780 位字符串
// 如果有截断的话，则需要拷贝
DVoid StringToDoubleConverter::TrimAndCut(DVector<const char> buffer, int exponent, char* buffer_copy_space,
                                          int space_size, DVector<const char>* trimmed, int* updated_exponent)
{
    // Trim 掉字符串中左右的 0
    DVector<const char> left_trimmed = TrimLeadingZeros(buffer);
    DVector<const char> right_trimmed = TrimTrailingZeros(left_trimmed);

    // 右边的0要对指数产生影响
    exponent += left_trimmed.length() - right_trimmed.length();
    if (right_trimmed.length() > kMaxSignificantDecimalDigits)
    {
        D_UNUSED(space_size);
        DAssert(space_size >= kMaxSignificantDecimalDigits);
        CutToMaxSignificantDigits(right_trimmed, exponent, buffer_copy_space, updated_exponent);
        *trimmed = DVector<const char>(buffer_copy_space, kMaxSignificantDecimalDigits);
    }
    else
    {
        *trimmed = right_trimmed;
        *updated_exponent = exponent;
    }
}

DBool StringToDoubleConverter::AssertTrimmedDigits(const DVector<const char>& buffer)
{
    // 每一位都必须是数字，且头尾都不为0
    for (int i = 0; i < buffer.length(); ++i)
    {
        if (!DStdLib::isdigit(buffer[i]))
        {
            return false;
        }
    }
    return (buffer.length() == 0) ||
           (DStdLib::isdigit1_9(buffer[0]) && DStdLib::isdigit1_9(buffer[buffer.length() - 1]));
}

double StringToDoubleConverter::StrtodTrimmed(DVector<const char> trimmed, int exponent)
{
    // 须小于 780 个字符
    DAssert(trimmed.length() <= kMaxSignificantDecimalDigits);
    // 每一位都必须是数字，且头尾都不为0
    DAssert(AssertTrimmedDigits(trimmed));

    //
    double guess;
    const bool is_correct = ComputeGuess(trimmed, exponent, &guess);
    if (is_correct)
    {
        return guess;
    }
    // 根据计算修正
    DDiyFloat upper_boundary = Double(guess).UpperBoundary();
    int comparison = CompareBufferWithDiyFp(trimmed, exponent, upper_boundary);
    if (comparison < 0)
    {
        return guess;
    }
    else if (comparison > 0)
    {
        return Double(guess).NextDouble();
    }
    else if ((Double(guess).Significand() & 1) == 0)
    {
        // Round towards even.
        return guess;
    }
    else
    {
        return Double(guess).NextDouble();
    }
}

float StringToDoubleConverter::StrtofTrimmed(DVector<const char> trimmed, int exponent)
{
    DAssert(trimmed.length() <= kMaxSignificantDecimalDigits);
    DAssert(AssertTrimmedDigits(trimmed));

    double double_guess;
    bool is_correct = ComputeGuess(trimmed, exponent, &double_guess);

    float float_guess = SanitizedDoubletof(double_guess);
    if (float_guess == double_guess)
    {
        // This shortcut triggers for integer values.
        return float_guess;
    }

    // We must catch double-rounding. Say the double has been rounded up, and is
    // now a boundary of a float, and rounds up again. This is why we have to
    // look at previous too.
    // Example (in decimal numbers):
    //    input: 12349
    //    high-precision (4 digits): 1235
    //    low-precision (3 digits):
    //       when read from input: 123
    //       when rounded from high precision: 124.
    // To do this we simply look at the neighbors of the correct result and see
    // if they would round to the same float. If the guess is not correct we have
    // to look at four values (since two different doubles could be the correct
    // double).

    double double_next = Double(double_guess).NextDouble();
    double double_previous = Double(double_guess).PreviousDouble();

    float f1 = SanitizedDoubletof(double_previous);
    float f2 = float_guess;
    float f3 = SanitizedDoubletof(double_next);
    float f4;
    if (is_correct)
    {
        f4 = f3;
    }
    else
    {
        double double_next2 = Double(double_next).NextDouble();
        f4 = SanitizedDoubletof(double_next2);
    }
    (void)f2;  // Mark variable as used.
    DAssert(f1 <= f2 && f2 <= f3 && f3 <= f4);

    // If the guess doesn't lie near a single-precision boundary we can simply
    // return its float-value.
    if (f1 == f4)
    {
        return float_guess;
    }

    DAssert((f1 != f2 && f2 == f3 && f3 == f4) || (f1 == f2 && f2 != f3 && f3 == f4) ||
            (f1 == f2 && f2 == f3 && f3 != f4));

    // guess and next are the two possible candidates (in the same way that
    // double_guess was the lower candidate for a double-precision guess).
    float guess = f1;
    float next = f4;
    DDiyFloat upper_boundary;
    if (guess == 0.0f)
    {
        float min_float = 1e-45f;
        upper_boundary = Double(static_cast<double>(min_float) / 2).AsDiyFp();
    }
    else
    {
        upper_boundary = Single(guess).UpperBoundary();
    }
    int comparison = CompareBufferWithDiyFp(trimmed, exponent, upper_boundary);
    if (comparison < 0)
    {
        return guess;
    }
    else if (comparison > 0)
    {
        return next;
    }
    else if ((Single(guess).Significand() & 1) == 0)
    {
        // Round towards even.
        return guess;
    }
    else
    {
        return next;
    }
}

// 2^64 = 18446744073709551616 > 10^19
static const int kMaxUint64DecimalDigits = 19;

// Max double: 1.7976931348623157 x 10^308
// Min non-zero double: 4.9406564584124654 x 10^-324
// Any x >= 10^309 is interpreted as +infinity.
// Any x <= 10^-324 is interpreted as 0.
// Note that 2.5e-324 (despite being smaller than the min double) will be read
// as non-zero (equal to the min non-zero double).
static const int kMaxDecimalPower = 309;
static const int kMinDecimalPower = -324;

// Returns true if the guess is the correct double.
// Returns false, when guess is either correct or the next-lower double.
bool StringToDoubleConverter::ComputeGuess(DVector<const char> trimmed, int exponent, double* guess)
{
    // 猜测值为 0
    if (trimmed.length() == 0)
    {
        *guess = 0.0;
        return true;
    }
    // >=10^309 则猜测值为 Inf
    if (exponent + trimmed.length() - 1 >= kMaxDecimalPower)
    {
        *guess = Double::Infinity();
        return true;
    }
    // <=10^-324 则猜测值为 0
    if (exponent + trimmed.length() <= kMinDecimalPower)
    {
        *guess = 0.0;
        return true;
    }

    // 尝试使用 DoubleStrtod or DiyFpStrtod 转换
    if (DoubleStrtod(trimmed, exponent, guess) || DiyFpStrtod(trimmed, exponent, guess))
    {
        return true;
    }

    if (*guess == Double::Infinity())
    {
        return true;
    }
    return false;
}

bool StringToDoubleConverter::DoubleStrtod(DVector<const char> trimmed, int exponent, double* result)
{
#if !defined(D_CORRECT_DOUBLE_OPERATIONS)
    // Avoid "unused parameter" warnings
    (void)trimmed;
    (void)exponent;
    (void)result;
    // On x86 the floating-point stack can be 64 or 80 bits wide. If it is
    // 80 bits wide (as is the case on Linux) then double-rounding occurs and the
    // result is not accurate.
    // We know that Windows32 uses 64 bits and is therefore accurate.
    return false;
#else
    if (trimmed.length() <= kMaxExactDoubleIntegerDecimalDigits)
    {
        int read_digits;
        // The trimmed input fits into a double.
        // If the 10^exponent (resp. 10^-exponent) fits into a double too then we
        // can compute the result-double simply by multiplying (resp. dividing) the
        // two numbers.
        // This is possible because IEEE guarantees that floating-point operations
        // return the best possible approximation.
        if (exponent < 0 && -exponent < kExactPowersOfTenSize)
        {
            // 10^-exponent fits into a double.
            *result = static_cast<double>(ReadUint64(trimmed, &read_digits));
            DAssert(read_digits == trimmed.length());
            *result /= exact_powers_of_ten[-exponent];
            return true;
        }
        if (0 <= exponent && exponent < kExactPowersOfTenSize)
        {
            // 10^exponent fits into a double.
            *result = static_cast<double>(ReadUint64(trimmed, &read_digits));
            DAssert(read_digits == trimmed.length());
            *result *= exact_powers_of_ten[exponent];
            return true;
        }
        int remaining_digits = kMaxExactDoubleIntegerDecimalDigits - trimmed.length();
        if ((0 <= exponent) && (exponent - remaining_digits < kExactPowersOfTenSize))
        {
            // The trimmed string was short and we can multiply it with
            // 10^remaining_digits. As a result the remaining exponent now fits
            // into a double too.
            *result = static_cast<double>(ReadUint64(trimmed, &read_digits));
            DAssert(read_digits == trimmed.length());
            *result *= exact_powers_of_ten[remaining_digits];
            *result *= exact_powers_of_ten[exponent - remaining_digits];
            return true;
        }
    }
    return false;
#endif
}

// If the function returns true then the result is the correct double.
// Otherwise it is either the correct double or the double that is just below
// the correct double.
bool StringToDoubleConverter::DiyFpStrtod(DVector<const char> buffer, int exponent, double* result)
{
    DDiyFloat input;
    int remaining_decimals;
    ReadDiyFp(buffer, &input, &remaining_decimals);
    // Since we may have dropped some digits the input is not accurate.
    // If remaining_decimals is different than 0 than the error is at most
    // .5 ulp (unit in the last place).
    // We don't want to deal with fractions and therefore keep a common
    // denominator.
    const int kDenominatorLog = 3;
    const int kDenominator = 1 << kDenominatorLog;
    // Move the remaining decimals into the exponent.
    exponent += remaining_decimals;
    DUInt64 error = (remaining_decimals == 0 ? 0 : kDenominator / 2);

    int old_e = input.e();
    input.Normalize();
    error <<= (DUInt64)old_e - input.e();

    DAssert(exponent <= DPowersOfTenCache::kMaxDecimalExponent);
    if (exponent < DPowersOfTenCache::kMinDecimalExponent)
    {
        *result = 0.0;
        return true;
    }
    DDiyFloat cached_power;
    int cached_decimal_exponent;
    DPowersOfTenCache::GetCachedPowerForDecimalExponent(exponent, &cached_power, &cached_decimal_exponent);

    if (cached_decimal_exponent != exponent)
    {
        int adjustment_exponent = exponent - cached_decimal_exponent;
        DDiyFloat adjustment_power = AdjustmentPowerOfTen(adjustment_exponent);
        input.Multiply(adjustment_power);
        if (kMaxUint64DecimalDigits - buffer.length() >= adjustment_exponent)
        {
            // The product of input with the adjustment power fits into a 64 bit
            // integer.
            DAssert(DDiyFloat::kSignificandSize == 64);
        }
        else
        {
            // The adjustment power is exact. There is hence only an error of 0.5.
            error += kDenominator / 2;
        }
    }

    input.Multiply(cached_power);
    // The error introduced by a multiplication of a*b equals
    //   error_a + error_b + error_a*error_b/2^64 + 0.5
    // Substituting a with 'input' and b with 'cached_power' we have
    //   error_b = 0.5  (all cached powers have an error of less than 0.5 ulp),
    //   error_ab = 0 or 1 / kDenominator > error_a*error_b/ 2^64
    int error_b = kDenominator / 2;
    int error_ab = (error == 0 ? 0 : 1);  // We round up to 1.
    int fixed_error = kDenominator / 2;
    error += (DUInt64)error_b + error_ab + fixed_error;

    old_e = input.e();
    input.Normalize();
    error <<= (DUInt64)old_e - input.e();

    // See if the double's significand changes if we add/subtract the error.
    int order_of_magnitude = DDiyFloat::kSignificandSize + input.e();
    int effective_significand_size = Double::SignificandSizeForOrderOfMagnitude(order_of_magnitude);
    int precision_digits_count = DDiyFloat::kSignificandSize - effective_significand_size;
    if (precision_digits_count + kDenominatorLog >= DDiyFloat::kSignificandSize)
    {
        // This can only happen for very small denormals. In this case the
        // half-way multiplied by the denominator exceeds the range of an uint64.
        // Simply shift everything to the right.
        int shift_amount = (precision_digits_count + kDenominatorLog) - DDiyFloat::kSignificandSize + 1;
        input.set_f(input.f() >> shift_amount);
        input.set_e(input.e() + shift_amount);
        // We add 1 for the lost precision of error, and kDenominator for
        // the lost precision of input.f().
        error = (error >> shift_amount) + 1 + kDenominator;
        precision_digits_count -= shift_amount;
    }
    // We use uint64_ts now. This only works if the DDiyFloat uses uint64_ts too.
    DAssert(DDiyFloat::kSignificandSize == 64);
    DAssert(precision_digits_count < 64);
    DUInt64 one64 = 1;
    DUInt64 precision_bits_mask = (one64 << precision_digits_count) - 1;
    DUInt64 precision_bits = input.f() & precision_bits_mask;
    DUInt64 half_way = one64 << (precision_digits_count - 1);
    precision_bits *= kDenominator;
    half_way *= kDenominator;
    DDiyFloat rounded_input(input.f() >> precision_digits_count, input.e() + precision_digits_count);
    if (precision_bits >= half_way + error)
    {
        rounded_input.set_f(rounded_input.f() + 1);
    }
    // If the last_bits are too close to the half-way case than we are too
    // inaccurate and round down. In this case we return false so that we can
    // fall back to a more precise algorithm.

    *result = Double(rounded_input).value();
    if (half_way - error < precision_bits && precision_bits < half_way + error)
    {
        // Too imprecise. The caller will have to fall back to a slower version.
        // However the returned number is guaranteed to be either the correct
        // double, or the next-lower double.
        return false;
    }
    else
    {
        return true;
    }
}

// Returns
//   - -1 if buffer*10^exponent < diy_fp.
//   -  0 if buffer*10^exponent == diy_fp.
//   - +1 if buffer*10^exponent > diy_fp.
// Preconditions:
//   buffer.length() + exponent <= kMaxDecimalPower + 1
//   buffer.length() + exponent > kMinDecimalPower
//   buffer.length() <= kMaxDecimalSignificantDigits
int StringToDoubleConverter::CompareBufferWithDiyFp(DVector<const char> buffer, int exponent, DDiyFloat diy_fp)
{
    DAssert(buffer.length() + exponent <= kMaxDecimalPower + 1);
    DAssert(buffer.length() + exponent > kMinDecimalPower);
    DAssert(buffer.length() <= kMaxSignificantDecimalDigits);
    // Make sure that the DBigNumDC will be able to hold all our numbers.
    // Our DBigNumDC implementation has a separate field for exponents. Shifts will
    // consume at most one bigit (< 64 bits).
    // ln(10) == 3.3219...
    DAssert(((kMaxDecimalPower + 1) * 333 / 100) < DBigNumDC::kMaxSignificantBits);
    DBigNumDC buffer_bignum;
    DBigNumDC diy_fp_bignum;
    buffer_bignum.AssignDecimalString(buffer);
    diy_fp_bignum.AssignUInt64(diy_fp.f());
    if (exponent >= 0)
    {
        buffer_bignum.MultiplyByPowerOfTen(exponent);
    }
    else
    {
        diy_fp_bignum.MultiplyByPowerOfTen(-exponent);
    }
    if (diy_fp.e() > 0)
    {
        diy_fp_bignum.ShiftLeft(diy_fp.e());
    }
    else
    {
        buffer_bignum.ShiftLeft(-diy_fp.e());
    }
    return DBigNumDC::Compare(buffer_bignum, diy_fp_bignum);
}

float StringToDoubleConverter::SanitizedDoubletof(double d)
{
    DAssert(d >= 0.0);
    // ASAN has a sanitize check that disallows casting doubles to floats if
    // they are too big.
    // https://clang.llvm.org/docs/UndefinedBehaviorSanitizer.html#available-checks
    // The behavior should be covered by IEEE 754, but some projects use this
    // flag, so work around it.
    float max_finite = 3.4028234663852885981170418348451692544e+38;
    // The half-way point between the max-finite and infinity value.
    // Since infinity has an even significand everything equal or greater than
    // this value should become infinity.
    double half_max_finite_infinity = 3.40282356779733661637539395458142568448e+38;
    if (d >= max_finite)
    {
        if (d >= half_max_finite_infinity)
        {
            return Single::Infinity();
        }
        else
        {
            return max_finite;
        }
    }
    else
    {
        return static_cast<float>(d);
    }
}


// Maximum number of significant digits in decimal representation.
// The longest possible double in decimal representation is (2^53 - 1) * 2 ^ -1074
// that is (2 ^ 53 - 1) * 5 ^ 1074 / 10 ^ 1074 (768 digits).
// If we parse a number whose first digits are equal to a mean of 2 adjacent doubles (that could have up to 769 digits)
// the result must be rounded to the bigger one unless the tail consists of zeros
// so we don't need to preserve all the digits.
const int kMaxSignificantDigits = 772;

double StringToDoubleConverter::StringToIeee(const char* input, int length, bool read_as_double,
                                             int* processed_characters_count) const
{
    char* current = (char*)input;
    const char* end = input + length;

    *processed_characters_count = 0;

    const bool allow_trailing_junk = (flags_ & ALLOW_TRAILING_JUNK) != 0;
    const bool allow_leading_spaces = (flags_ & ALLOW_LEADING_SPACES) != 0;
    const bool allow_trailing_spaces = (flags_ & ALLOW_TRAILING_SPACES) != 0;
    const bool allow_spaces_after_sign = (flags_ & ALLOW_SPACES_AFTER_SIGN) != 0;
    const bool allow_case_insensitivity = (flags_ & ALLOW_CASE_INSENSITIVITY) != 0;

    // To make sure that iterator dereferencing is valid the following
    // convention is used:
    // 1. Each '++current' statement is followed by check for equality to 'end'.
    // 2. If AdvanceToNonspace returned false then current == end.
    // 3. If 'current' becomes equal to 'end' the function returns or goes to
    // 'parsing_done'.
    // 4. 'current' is not dereferenced after the 'parsing_done' label.
    // 5. Code before 'parsing_done' may rely on 'current != end'.
    if (current == end) return empty_string_value_;

    if (allow_leading_spaces || allow_trailing_spaces)
    {
        if (!AdvanceToNonspace((char**)&current, end))
        {
            *processed_characters_count = static_cast<int>(current - input);
            return empty_string_value_;
        }
        if (!allow_leading_spaces && (input != current))
        {
            // No leading spaces allowed, but AdvanceToNonspace moved forward.
            return junk_string_value_;
        }
    }

    // Exponent will be adjusted if insignificant digits of the integer part
    // or insignificant leading zeros of the fractional part are dropped.
    int exponent = 0;
    int significant_digits = 0;
    int insignificant_digits = 0;
    bool nonzero_digit_dropped = false;

    bool sign = false;

    if (*current == '+' || *current == '-')
    {
        sign = (*current == '-');
        ++current;
        char* next_non_space = current;
        // Skip following spaces (if allowed).
        if (!AdvanceToNonspace((char**)&next_non_space, end)) return junk_string_value_;
        if (!allow_spaces_after_sign && (current != next_non_space))
        {
            return junk_string_value_;
        }
        current = next_non_space;
    }

    if (infinity_symbol_ != NULL)
    {
        if (ConsumeFirstCharacter((char)*current, infinity_symbol_, allow_case_insensitivity))
        {
            if (!ConsumeSubString((const char**)&current, end, infinity_symbol_, allow_case_insensitivity))
            {
                return junk_string_value_;
            }

            if (!(allow_trailing_spaces || allow_trailing_junk) && (current != end))
            {
                return junk_string_value_;
            }
            if (!allow_trailing_junk && AdvanceToNonspace((char**)&current, end))
            {
                return junk_string_value_;
            }

            *processed_characters_count = static_cast<int>(current - input);
            return sign ? -Double::Infinity() : Double::Infinity();
        }
    }

    if (nan_symbol_ != NULL)
    {
        if (ConsumeFirstCharacter((char)*current, nan_symbol_, allow_case_insensitivity))
        {
            if (!ConsumeSubString((const char**)&current, end, nan_symbol_, allow_case_insensitivity))
            {
                return junk_string_value_;
            }

            if (!(allow_trailing_spaces || allow_trailing_junk) && (current != end))
            {
                return junk_string_value_;
            }
            if (!allow_trailing_junk && AdvanceToNonspace((char**)&current, end))
            {
                return junk_string_value_;
            }

            *processed_characters_count = static_cast<int>(current - input);
            const DUInt64 nanBits = DFloatKit::double_to_uint64(Double::NaN()) | (sign ? Double::kSignMask : 0ULL);
            return DFloatKit::uint64_to_double(nanBits);
        }
    }

    bool leading_zero = false;
    if (*current == '0')
    {
        if (Advance(&current, separator_, 10, end))
        {
            *processed_characters_count = static_cast<int>(current - input);
            return SignedZero(sign);
        }

        leading_zero = true;

        // It could be hexadecimal value.
        if (((flags_ & ALLOW_HEX) || (flags_ & ALLOW_HEX_FLOATS)) && (*current == 'x' || *current == 'X'))
        {
            ++current;

            if (current == end) return junk_string_value_;  // "0x"

            bool parse_as_hex_float =
                (flags_ & ALLOW_HEX_FLOATS) && IsHexFloatString(current, end, separator_, allow_trailing_junk);

            if (!parse_as_hex_float && !isDigit(*current, 16))
            {
                return junk_string_value_;
            }

            bool result_is_junk;
            double result =
                RadixStringToIeee((char**)&current, end, sign, separator_, parse_as_hex_float, allow_trailing_junk,
                                  junk_string_value_, read_as_double, 4, &result_is_junk);

            if (!result_is_junk)
            {
                if (allow_trailing_spaces) AdvanceToNonspace((char**)&current, end);
                *processed_characters_count = static_cast<int>(current - input);
            }
            return result;
        }

        // Ignore leading zeros in the integer part.
        while (*current == '0')
        {
            if (Advance(&current, separator_, 10, end))
            {
                *processed_characters_count = static_cast<int>(current - input);
                return SignedZero(sign);
            }
        }
    }

    bool octal = leading_zero && (flags_ & ALLOW_OCTALS) != 0;

    // The longest form of simplified number is: "-<significant digits>.1eXXX\0".
    const int kBufferSize = kMaxSignificantDigits + 10;
    char buffer[kBufferSize];  // NOLINT: size is known at compile time.
    int buffer_pos = 0;

    // Copy significant digits of the integer part (if any) to the buffer.
    while (*current >= '0' && *current <= '9')
    {
        if (significant_digits < kMaxSignificantDigits)
        {
            DAssert(buffer_pos < kBufferSize);
            buffer[buffer_pos++] = static_cast<char>(*current);
            significant_digits++;
            // Will later check if it's an octal in the buffer.
        }
        else
        {
            if (insignificant_digits < D_INT_MAX / 4)
            {
                insignificant_digits++;  // Move the digit into the exponential part.
            }
            nonzero_digit_dropped = nonzero_digit_dropped || *current != '0';
        }
        octal = octal && *current < '8';
        if (Advance(&current, separator_, 10, end)) goto parsing_done;
    }

    if (significant_digits == 0)
    {
        octal = false;
    }

    if (*current == '.')
    {
        if (octal && !allow_trailing_junk) return junk_string_value_;
        if (octal) goto parsing_done;

        if (Advance(&current, separator_, 10, end))
        {
            if (significant_digits == 0 && !leading_zero)
            {
                return junk_string_value_;
            }
            else
            {
                goto parsing_done;
            }
        }

        if (significant_digits == 0)
        {
            // octal = false;
            // Integer part consists of 0 or is absent. Significant digits start after
            // leading zeros (if any).
            while (*current == '0')
            {
                if (Advance(&current, separator_, 10, end))
                {
                    *processed_characters_count = static_cast<int>(current - input);
                    return SignedZero(sign);
                }
                if (exponent > -D_INT_MAX / 4)
                {
                    exponent--;  // Move this 0 into the exponent.
                }
            }
        }

        // There is a fractional part.
        // We don't emit a '.', but adjust the exponent instead.
        while (*current >= '0' && *current <= '9')
        {
            if (significant_digits < kMaxSignificantDigits)
            {
                DAssert(buffer_pos < kBufferSize);
                buffer[buffer_pos++] = static_cast<char>(*current);
                significant_digits++;
                exponent--;
            }
            else
            {
                // Ignore insignificant digits in the fractional part.
                nonzero_digit_dropped = nonzero_digit_dropped || *current != '0';
            }
            if (Advance(&current, separator_, 10, end)) goto parsing_done;
        }
    }

    if (!leading_zero && exponent == 0 && significant_digits == 0)
    {
        // If leading_zeros is true then the string contains zeros.
        // If exponent < 0 then string was [+-]\.0*...
        // If significant_digits != 0 the string is not equal to 0.
        // Otherwise there are no digits in the string.
        return junk_string_value_;
    }

    // Parse exponential part.
    if (*current == 'e' || *current == 'E')
    {
        if (octal && !allow_trailing_junk) return junk_string_value_;
        if (octal) goto parsing_done;
        char* junk_begin = current;
        ++current;
        if (current == end)
        {
            if (allow_trailing_junk)
            {
                current = junk_begin;
                goto parsing_done;
            }
            else
            {
                return junk_string_value_;
            }
        }
        char exponen_sign = '+';
        if (*current == '+' || *current == '-')
        {
            exponen_sign = static_cast<char>(*current);
            ++current;
            if (current == end)
            {
                if (allow_trailing_junk)
                {
                    current = junk_begin;
                    goto parsing_done;
                }
                else
                {
                    return junk_string_value_;
                }
            }
        }

        if (current == end || *current < '0' || *current > '9')
        {
            if (allow_trailing_junk)
            {
                current = junk_begin;
                goto parsing_done;
            }
            else
            {
                return junk_string_value_;
            }
        }

        const int max_exponent = D_INT_MAX / 2;  // <climits> 替换
        DAssert(-max_exponent / 2 <= exponent && exponent <= max_exponent / 2);
        int num = 0;
        do
        {
            // Check overflow.
            int digit = *current - '0';
            if (num >= max_exponent / 10 && !(num == max_exponent / 10 && digit <= max_exponent % 10))
            {
                num = max_exponent;
            }
            else
            {
                num = num * 10 + digit;
            }
            ++current;
        } while (current != end && *current >= '0' && *current <= '9');

        exponent += (exponen_sign == '-' ? -num : num);
    }

    if (!(allow_trailing_spaces || allow_trailing_junk) && (current != end))
    {
        return junk_string_value_;
    }
    if (!allow_trailing_junk && AdvanceToNonspace((char**)&current, end))
    {
        return junk_string_value_;
    }
    if (allow_trailing_spaces)
    {
        AdvanceToNonspace((char**)&current, end);
    }

parsing_done:
    exponent += insignificant_digits;

    if (octal)
    {
        double result;
        bool result_is_junk;
        char* start = buffer;
        result = RadixStringToIeee(&start, buffer + buffer_pos, sign, separator_,
                                   false,  // Don't parse as hex_float.
                                   allow_trailing_junk, junk_string_value_, read_as_double, 3, &result_is_junk);
        DAssert(!result_is_junk);
        *processed_characters_count = static_cast<int>(current - input);
        return result;
    }

    if (nonzero_digit_dropped)
    {
        buffer[buffer_pos++] = '1';
        exponent--;
    }

    DAssert(buffer_pos < kBufferSize);
    buffer[buffer_pos] = '\0';

    // Code above ensures there are no leading zeros and the buffer has fewer than
    // kMaxSignificantDecimalDigits characters. Trim trailing zeros.
    DVector<const char> chars(buffer, buffer_pos);
    chars = TrimTrailingZeros(chars);
    exponent += buffer_pos - chars.length();

    double converted;
    if (read_as_double)
    {
        converted = StringToDoubleConverter::StrtodTrimmed(chars, exponent);
    }
    else
    {
        converted = StringToDoubleConverter::StrtofTrimmed(chars, exponent);
    }
    *processed_characters_count = static_cast<int>(current - input);
    return sign ? -converted : converted;
}

/////////////////////////////////////////////////////////////////////////////
// private statics

bool StringToDoubleConverter::ConsumeFirstCharacter(char ch, const char* str, bool case_insensitivity)
{
    // 首字符也要把符号侧 tolower — 旧版只 lower 输入侧 ("i" vs "Inf" 的 'I' 永远
    // 不等), CASE_INSENSITIVITY 从未打开所以休眠至今 (Backlog 1.11 打开时暴露)。
    // 统一先转 DByte 防有符号 char 负扩展。
    return case_insensitivity ? (DStdLib::tolower((DByte)ch) == DStdLib::tolower((DByte)str[0])) : ch == str[0];
}

bool StringToDoubleConverter::ConsumeSubString(const char** current, const char* end, const char* substring,
                                               bool allow_case_insensitivity)
{
    // 大小写不敏感则使用 tolower 函数比较，否则直接比较
    if (allow_case_insensitivity)
    {
        for (substring++; *substring != '\0'; substring++)
        {
            ++*current;
            if (*current == end || DStdLib::tolower((DByte) * *current) != DStdLib::tolower((DByte)*substring))
            {
                return false;
            }
        }
        ++*current;
        return true;
    }
    else
    {
        for (substring++; *substring != '\0'; substring++)
        {
            ++*current;
            if (*current == end || **current != *substring)
            {
                return false;
            }
        }
        ++*current;
        return true;
    }
}

bool StringToDoubleConverter::isDigit(int x, int radix)
{
    return (x >= '0' && x <= '9' && x < '0' + radix) || (radix > 10 && x >= 'a' && x < 'a' + radix - 10) ||
           (radix > 10 && x >= 'A' && x < 'A' + radix - 10);
}

bool StringToDoubleConverter::Advance(char** it, char separator, int base, const char*& end)
{
    if (separator == StringToDoubleConverter::kNoSeparator)
    {
        ++(*it);
        return *it == end;
    }
    if (!isDigit((DByte) * *it, base))
    {
        ++(*it);
        return *it == end;
    }
    ++(*it);
    if (*it == end) return true;
    if (*it + 1 == end) return false;
    if (**it == separator && isDigit((DByte) * (*it + 1), base))
    {
        ++(*it);
    }
    return *it == end;
}

bool StringToDoubleConverter::AdvanceToNonspace(char** current, const char* end)
{
    // 统一按无符号字节 (DByte)**current 匹配 C-locale ASCII 空白 (0x09..0x0D, 0x20):
    // 彻底消除 x86_64 (有符号 char: 0xA0 -> -96) 与 Linux ARM64 (无符号 char: 0xA0 -> 160 误中 UTF-16 NBSP)
    // 的跨平台行为分叉，并保证 UTF-8 高字节 (>= 0x80) 绝不负下标越界或误吞。
    while (*current != end)
    {
        const DByte c = (DByte) * *current;
        if (!(c == ' ' || (c >= 0x09 && c <= 0x0D))) return true;
        ++*current;
    }
    return false;
}

bool StringToDoubleConverter::IsDecimalDigitForRadix(int c, int radix)
{
    return '0' <= c && c <= '9' && (c - '0') < radix;
}

bool StringToDoubleConverter::IsCharacterDigitForRadix(int c, int radix, char a_character)
{
    return radix > 10 && c >= a_character && c < a_character + radix - 10;
}

// p 后面是不是真有指数 ([+-]? 十进制数字)。没有的话那个 p 不属于 C99 的主体序列 ("0x1.8p" 读 1.5、停在 p 上)。
// p 与符号都不是数字, Advance 对它们就是 ++ 加判尾, 这里直接走指针。
static bool _HexExponentFollows(const char* p, const char* end)
{
    ++p;  // 'p' / 'P'
    if (p != end && (*p == '+' || *p == '-')) ++p;
    return p != end && *p >= '0' && *p <= '9';
}

// Checks whether the string in the range start-end is a hex-float string.
// This function assumes that the leading '0x'/'0X' is already consumed.
//
// C99 §7.20.1.3 的形状 (Base review 2026-09-25 C4): 十六进制位串 (至少一位, 可含一个小数点) + 可选的二进制指数:
//   - hex_digits+ ('.' hex_digits*)? ('p' ('+'|'-')? exponent_digits+)?
//   - '.' hex_digits+ ('p' ('+'|'-')? exponent_digits+)?
// 以前 p 指数是必需的: "0x1.8" 被当成十六进制整数 1 停在 '.' 上, "0x.8" 整个当 junk。p 后面没有指数数字时
// ("0x1.8p", "0x1.8p+") 那个 p 不属于主体序列, 算没有指数 —— 允许尾随垃圾时照样是 hex float。
bool StringToDoubleConverter::IsHexFloatString(const char* start, const char* end, char separator,
                                               bool allow_trailing_junk)
{
    DAssert(start != end);

    char* current = (char*)start;

    bool saw_digit = false;
    while (isDigit(*current, 16))
    {
        saw_digit = true;
        if (Advance(&current, separator, 16, end)) return true;
    }
    if (*current == '.')
    {
        if (Advance(&current, separator, 16, end)) return saw_digit;  // "0x1." 合法, "0x." 不合法
        while (isDigit(*current, 16))
        {
            saw_digit = true;
            if (Advance(&current, separator, 16, end)) return true;
        }
    }
    if (!saw_digit) return false;
    if ((*current == 'p' || *current == 'P') && _HexExponentFollows(current, end))
    {
        Advance(&current, separator, 16, end);
        if (*current == '+' || *current == '-') Advance(&current, separator, 16, end);
        DAssert(isDigit(*current, 10));
        if (Advance(&current, separator, 16, end)) return true;
        while (isDigit(*current, 10))
        {
            if (Advance(&current, separator, 16, end)) return true;
        }
    }
    return allow_trailing_junk || !AdvanceToNonspace((char**)&current, end);
}

// Parsing integers with radix 2, 4, 8, 16, 32. Assumes current != end.
// If parse_as_hex_float is true, then the string must be a valid hex-float.
double StringToDoubleConverter::RadixStringToIeee(char** current, const char* end, bool sign, char separator,
                                                  bool parse_as_hex_float, bool allow_trailing_junk,
                                                  double junk_string_value, bool read_as_double, int radix_log_2,
                                                  bool* result_is_junk)
{
    DAssert(*current != end);
    DAssert(!parse_as_hex_float || IsHexFloatString(*current, end, separator, allow_trailing_junk));

    const int kDoubleSize = Double::kSignificandSize;
    const int kSingleSize = Single::kSignificandSize;
    const int kSignificandSize = read_as_double ? kDoubleSize : kSingleSize;

    *result_is_junk = true;

    DInt64 number = 0;
    int exponent = 0;
    const int radix = (1 << radix_log_2);
    // Whether we have encountered a '.' and are parsing the decimal digits.
    // Only relevant if parse_as_hex_float is true.
    bool post_decimal = false;
    // 位数超过有效位时那次舍入的方向 (下面次正规区还要再舍一次, 恰好一半时靠它定): 0 精确, +1 真值比 number 大
    // (往下舍了), -1 真值比 number 小 (往上进了)。
    int lost = 0;

    // Skip leading 0s.
    while (**current == '0')
    {
        if (Advance((char**)current, separator, radix, end))
        {
            *result_is_junk = false;
            return SignedZero(sign);
        }
    }

    while (true)
    {
        int digit;
        if (IsDecimalDigitForRadix(**current, radix))
        {
            digit = static_cast<char>(**current) - '0';
            if (post_decimal) exponent -= radix_log_2;
        }
        else if (IsCharacterDigitForRadix(**current, radix, 'a'))
        {
            digit = static_cast<char>(**current) - 'a' + 10;
            if (post_decimal) exponent -= radix_log_2;
        }
        else if (IsCharacterDigitForRadix(**current, radix, 'A'))
        {
            digit = static_cast<char>(**current) - 'A' + 10;
            if (post_decimal) exponent -= radix_log_2;
        }
        else if (parse_as_hex_float && !post_decimal && **current == '.')
        {
            // 只认一个小数点 ("0x1.8.5" 停在第二个点上); 点后面可以直接结束 ("0x1.", C4)。
            post_decimal = true;
            if (Advance(current, separator, radix, end)) break;
            continue;
        }
        else if (parse_as_hex_float && (**current == 'p' || **current == 'P'))
        {
            break;
        }
        else
        {
            if (allow_trailing_junk || !AdvanceToNonspace(current, end))
            {
                break;
            }
            else
            {
                return junk_string_value;
            }
        }

        number = number * radix + digit;
        int overflow = static_cast<int>(number >> kSignificandSize);
        if (overflow != 0)
        {
            // Overflow occurred. Need to determine which direction to round the
            // result.
            int overflow_bits_count = 1;
            while (overflow > 1)
            {
                overflow_bits_count++;
                overflow >>= 1;
            }

            int dropped_bits_mask = ((1 << overflow_bits_count) - 1);
            int dropped_bits = static_cast<int>(number) & dropped_bits_mask;
            number >>= overflow_bits_count;
            exponent += overflow_bits_count;

            bool zero_tail = true;
            for (;;)
            {
                if (Advance(current, separator, radix, end)) break;
                if (parse_as_hex_float && !post_decimal && **current == '.')
                {
                    // Just run over the '.'. We are just trying to see whether there is
                    // a non-zero digit somewhere.
                    post_decimal = true;
                    if (Advance(current, separator, radix, end)) break;
                }
                if (!isDigit(**current, radix)) break;
                zero_tail = zero_tail && **current == '0';
                if (!post_decimal) exponent += radix_log_2;
            }

            if (!parse_as_hex_float && !allow_trailing_junk && AdvanceToNonspace(current, end))
            {
                return junk_string_value;
            }

            int middle_value = (1 << (overflow_bits_count - 1));
            if (dropped_bits > middle_value)
            {
                number++;  // Rounding up.
                lost = -1;
            }
            else if (dropped_bits == middle_value)
            {
                // Rounding to even to consistency with decimals: half-way case rounds
                // up if significant part is odd and down otherwise.
                if ((number & 1) != 0 || !zero_tail)
                {
                    number++;  // Rounding up.
                    lost = -1;
                }
                else
                {
                    lost = 1;
                }
            }
            else if (dropped_bits != 0 || !zero_tail)
            {
                lost = 1;
            }

            // Rounding up may cause overflow.
            if ((number & ((DInt64)1 << kSignificandSize)) != 0)
            {
                exponent++;
                number >>= 1;
            }
            break;
        }
        if (Advance(current, separator, radix, end)) break;
    }

    DAssert(number < ((DInt64)1 << kSignificandSize));
    DAssert(static_cast<DInt64>(static_cast<double>(number)) == number);

    *result_is_junk = false;

    // p 指数可选 (C4): 读到结尾、停在别的字符上、或者 p 后面没有指数数字 ("0x1.8p") 都按没有指数处理。
    if (parse_as_hex_float && *current != end && (**current == 'p' || **current == 'P') &&
        _HexExponentFollows(*current, end))
    {
        Advance(current, separator, radix, end);
        DAssert(*current != end);
        bool is_negative = false;
        if (**current == '+')
        {
            Advance(current, separator, radix, end);
            DAssert(*current != end);
        }
        else if (**current == '-')
        {
            is_negative = true;
            Advance(current, separator, radix, end);
            DAssert(*current != end);
        }
        int written_exponent = 0;
        while (IsDecimalDigitForRadix(**current, 10))
        {
            // No need to read exponents if they are too big. That could potentially overflow
            // the `written_exponent` variable.
            // DStdLib::abs (非 ::abs) — freestanding (DREAM_NO_CRT) 下没有 UCRT abs.
            if (DStdLib::abs(written_exponent) <= 100 * Double::kMaxExponent)
            {
                written_exponent = 10 * written_exponent + **current - '0';
            }
            if (Advance(current, separator, radix, end)) break;
        }
        if (is_negative) written_exponent = -written_exponent;
        exponent += written_exponent;
    }

    if (exponent == 0 || number == 0)
    {
        if (sign)
        {
            if (number == 0) return -0.0;
            number = -number;
        }
        return static_cast<double>(number);
    }

    DAssert(number != 0);
    // 次正规区: Double(DDiyFloat) 对 exponent < -1074 直接给 0, 不管 number 有多宽 —— "0x1.8p-1073" (= 3 × 2^-1074,
    // 精确可表示) 会得 0。这里先把 number 右移到目标类型最小次正规数的格子上 (double 2^-1074, float 2^-149), 按最近偶数
    // 舍入; 恰好一半时看前面那次舍入的方向 (lost), 不然 "先进到恰好一半、再按偶数舍" 会差一格。float 也必须在这里一次
    // 舍到位: 留给后面 double -> float 的强转再舍一次就是二次舍入 ("0x2.ffffffp-150" 会得 2^-148, 应为 2^-149)。
    const int kDenormalExponent = read_as_double ? -1074 : -149;  // DFloatKit.h 里 Double 的同名常量是 private
    if (exponent < kDenormalExponent)
    {
        const int shift = kDenormalExponent - exponent;
        DInt64 kept = 0;
        if (shift <= kSignificandSize)  // 移得更多时 number < 2^有效位数 <= 半格, 舍成 0
        {
            const DInt64 half = (DInt64)1 << (shift - 1);
            const DInt64 rest = number & ((half << 1) - 1);
            kept = number >> shift;
            bool up = rest > half;
            if (rest == half) up = (lost != 0) ? (lost > 0) : ((kept & 1) != 0);
            if (up) kept++;
        }
        if (kept == 0) return SignedZero(sign);
        number = kept;  // 进位到 2^(有效位数 - 1) 时就是最小正规数
        exponent = kDenormalExponent;
    }
    // 规格化到 53 位再交出去: Double(DDiyFloat) 先拿没规格化的指数判上溢 (exponent >= 972) 再左移 —— 有效位少、指数大的
    // "0x1p1023" 会被误判成 Inf (真值 8.99e307)。十进制那条路交进来的有效数本来就是规格化的, 只有这里会撞上。
    while (number < ((DInt64)1 << (kDoubleSize - 1)) && exponent > -1074)
    {
        number <<= 1;
        exponent--;
    }
    double result = Double(DDiyFloat(number, exponent)).value();
    return sign ? -result : result;
}


// 2^64 = 18446744073709551616
static const DUInt64 kMaxUint64 = D_MAKE_UINT64(0xFFFFFFFF, FFFFFFFF);


// Reads digits from the buffer and converts them to a uint64.
// Reads in as many digits as fit into a uint64.
// When the string starts with "1844674407370955161" no further digit is read.
// Since 2^64 = 18446744073709551616 it would still be possible read another
// digit if it was less or equal than 6, but this would complicate the code.
DUInt64 StringToDoubleConverter::ReadUint64(DVector<const char> buffer, int* number_of_read_digits)
{
    DUInt64 result = 0;
    int i = 0;
    while (i < buffer.length() && result <= (kMaxUint64 / 10 - 1))
    {
        int digit = buffer[i++] - '0';
        DAssert(0 <= digit && digit <= 9);
        result = 10 * result + digit;
    }
    *number_of_read_digits = i;
    return result;
}

// Reads a DDiyFloat from the buffer.
// The returned DDiyFloat is not necessarily normalized.
// If remaining_decimals is zero then the returned DDiyFloat is accurate.
// Otherwise it has been rounded and has error of at most 1/2 ulp.
DVoid StringToDoubleConverter::ReadDiyFp(DVector<const char> buffer, DDiyFloat* result, int* remaining_decimals)
{
    int read_digits;
    DUInt64 significand = ReadUint64(buffer, &read_digits);
    if (buffer.length() == read_digits)
    {
        *result = DDiyFloat(significand, 0);
        *remaining_decimals = 0;
    }
    else
    {
        // Round the significand.
        if (buffer[read_digits] >= '5')
        {
            significand++;
        }
        // Compute the binary exponent.
        int exponent = 0;
        *result = DDiyFloat(significand, exponent);
        *remaining_decimals = buffer.length() - read_digits;
    }
}

// Returns 10^exponent as an exact DDiyFloat.
// The given exponent must be in the range [1; kDecimalExponentDistance[.
DDiyFloat StringToDoubleConverter::AdjustmentPowerOfTen(int exponent)
{
    DAssert(0 < exponent);
    DAssert(exponent < DPowersOfTenCache::kDecimalExponentDistance);
    // Simply hardcode the remaining powers for the given decimal exponent
    // distance.
    DAssert(DPowersOfTenCache::kDecimalExponentDistance == 8);
    switch (exponent)
    {
        case 1:
            return DDiyFloat(D_MAKE_UINT64(0xa0000000, 00000000), -60);
        case 2:
            return DDiyFloat(D_MAKE_UINT64(0xc8000000, 00000000), -57);
        case 3:
            return DDiyFloat(D_MAKE_UINT64(0xfa000000, 00000000), -54);
        case 4:
            return DDiyFloat(D_MAKE_UINT64(0x9c400000, 00000000), -50);
        case 5:
            return DDiyFloat(D_MAKE_UINT64(0xc3500000, 00000000), -47);
        case 6:
            return DDiyFloat(D_MAKE_UINT64(0xf4240000, 00000000), -44);
        case 7:
            return DDiyFloat(D_MAKE_UINT64(0x98968000, 00000000), -40);
        default:
            DAssert(0);
    }
    return DDiyFloat(D_MAKE_UINT64(00000000, 00000000), 0);
}


/////////////////////////////////////////////////////////////////////////////
// DPowersOfTenCache

struct CachedPower
{
    DUInt64 significand;
    DInt16 binary_exponent;
    DInt16 decimal_exponent;
};

static const CachedPower kCachedPowers[] = {
    { D_MAKE_UINT64(0xfa8fd5a0, 081c0288), -1220, -348 }, { D_MAKE_UINT64(0xbaaee17f, a23ebf76), -1193, -340 },
    { D_MAKE_UINT64(0x8b16fb20, 3055ac76), -1166, -332 }, { D_MAKE_UINT64(0xcf42894a, 5dce35ea), -1140, -324 },
    { D_MAKE_UINT64(0x9a6bb0aa, 55653b2d), -1113, -316 }, { D_MAKE_UINT64(0xe61acf03, 3d1a45df), -1087, -308 },
    { D_MAKE_UINT64(0xab70fe17, c79ac6ca), -1060, -300 }, { D_MAKE_UINT64(0xff77b1fc, bebcdc4f), -1034, -292 },
    { D_MAKE_UINT64(0xbe5691ef, 416bd60c), -1007, -284 }, { D_MAKE_UINT64(0x8dd01fad, 907ffc3c), -980, -276 },
    { D_MAKE_UINT64(0xd3515c28, 31559a83), -954, -268 },  { D_MAKE_UINT64(0x9d71ac8f, ada6c9b5), -927, -260 },
    { D_MAKE_UINT64(0xea9c2277, 23ee8bcb), -901, -252 },  { D_MAKE_UINT64(0xaecc4991, 4078536d), -874, -244 },
    { D_MAKE_UINT64(0x823c1279, 5db6ce57), -847, -236 },  { D_MAKE_UINT64(0xc2109436, 4dfb5637), -821, -228 },
    { D_MAKE_UINT64(0x9096ea6f, 3848984f), -794, -220 },  { D_MAKE_UINT64(0xd77485cb, 25823ac7), -768, -212 },
    { D_MAKE_UINT64(0xa086cfcd, 97bf97f4), -741, -204 },  { D_MAKE_UINT64(0xef340a98, 172aace5), -715, -196 },
    { D_MAKE_UINT64(0xb23867fb, 2a35b28e), -688, -188 },  { D_MAKE_UINT64(0x84c8d4df, d2c63f3b), -661, -180 },
    { D_MAKE_UINT64(0xc5dd4427, 1ad3cdba), -635, -172 },  { D_MAKE_UINT64(0x936b9fce, bb25c996), -608, -164 },
    { D_MAKE_UINT64(0xdbac6c24, 7d62a584), -582, -156 },  { D_MAKE_UINT64(0xa3ab6658, 0d5fdaf6), -555, -148 },
    { D_MAKE_UINT64(0xf3e2f893, dec3f126), -529, -140 },  { D_MAKE_UINT64(0xb5b5ada8, aaff80b8), -502, -132 },
    { D_MAKE_UINT64(0x87625f05, 6c7c4a8b), -475, -124 },  { D_MAKE_UINT64(0xc9bcff60, 34c13053), -449, -116 },
    { D_MAKE_UINT64(0x964e858c, 91ba2655), -422, -108 },  { D_MAKE_UINT64(0xdff97724, 70297ebd), -396, -100 },
    { D_MAKE_UINT64(0xa6dfbd9f, b8e5b88f), -369, -92 },   { D_MAKE_UINT64(0xf8a95fcf, 88747d94), -343, -84 },
    { D_MAKE_UINT64(0xb9447093, 8fa89bcf), -316, -76 },   { D_MAKE_UINT64(0x8a08f0f8, bf0f156b), -289, -68 },
    { D_MAKE_UINT64(0xcdb02555, 653131b6), -263, -60 },   { D_MAKE_UINT64(0x993fe2c6, d07b7fac), -236, -52 },
    { D_MAKE_UINT64(0xe45c10c4, 2a2b3b06), -210, -44 },   { D_MAKE_UINT64(0xaa242499, 697392d3), -183, -36 },
    { D_MAKE_UINT64(0xfd87b5f2, 8300ca0e), -157, -28 },   { D_MAKE_UINT64(0xbce50864, 92111aeb), -130, -20 },
    { D_MAKE_UINT64(0x8cbccc09, 6f5088cc), -103, -12 },   { D_MAKE_UINT64(0xd1b71758, e219652c), -77, -4 },
    { D_MAKE_UINT64(0x9c400000, 00000000), -50, 4 },      { D_MAKE_UINT64(0xe8d4a510, 00000000), -24, 12 },
    { D_MAKE_UINT64(0xad78ebc5, ac620000), 3, 20 },       { D_MAKE_UINT64(0x813f3978, f8940984), 30, 28 },
    { D_MAKE_UINT64(0xc097ce7b, c90715b3), 56, 36 },      { D_MAKE_UINT64(0x8f7e32ce, 7bea5c70), 83, 44 },
    { D_MAKE_UINT64(0xd5d238a4, abe98068), 109, 52 },     { D_MAKE_UINT64(0x9f4f2726, 179a2245), 136, 60 },
    { D_MAKE_UINT64(0xed63a231, d4c4fb27), 162, 68 },     { D_MAKE_UINT64(0xb0de6538, 8cc8ada8), 189, 76 },
    { D_MAKE_UINT64(0x83c7088e, 1aab65db), 216, 84 },     { D_MAKE_UINT64(0xc45d1df9, 42711d9a), 242, 92 },
    { D_MAKE_UINT64(0x924d692c, a61be758), 269, 100 },    { D_MAKE_UINT64(0xda01ee64, 1a708dea), 295, 108 },
    { D_MAKE_UINT64(0xa26da399, 9aef774a), 322, 116 },    { D_MAKE_UINT64(0xf209787b, b47d6b85), 348, 124 },
    { D_MAKE_UINT64(0xb454e4a1, 79dd1877), 375, 132 },    { D_MAKE_UINT64(0x865b8692, 5b9bc5c2), 402, 140 },
    { D_MAKE_UINT64(0xc83553c5, c8965d3d), 428, 148 },    { D_MAKE_UINT64(0x952ab45c, fa97a0b3), 455, 156 },
    { D_MAKE_UINT64(0xde469fbd, 99a05fe3), 481, 164 },    { D_MAKE_UINT64(0xa59bc234, db398c25), 508, 172 },
    { D_MAKE_UINT64(0xf6c69a72, a3989f5c), 534, 180 },    { D_MAKE_UINT64(0xb7dcbf53, 54e9bece), 561, 188 },
    { D_MAKE_UINT64(0x88fcf317, f22241e2), 588, 196 },    { D_MAKE_UINT64(0xcc20ce9b, d35c78a5), 614, 204 },
    { D_MAKE_UINT64(0x98165af3, 7b2153df), 641, 212 },    { D_MAKE_UINT64(0xe2a0b5dc, 971f303a), 667, 220 },
    { D_MAKE_UINT64(0xa8d9d153, 5ce3b396), 694, 228 },    { D_MAKE_UINT64(0xfb9b7cd9, a4a7443c), 720, 236 },
    { D_MAKE_UINT64(0xbb764c4c, a7a44410), 747, 244 },    { D_MAKE_UINT64(0x8bab8eef, b6409c1a), 774, 252 },
    { D_MAKE_UINT64(0xd01fef10, a657842c), 800, 260 },    { D_MAKE_UINT64(0x9b10a4e5, e9913129), 827, 268 },
    { D_MAKE_UINT64(0xe7109bfb, a19c0c9d), 853, 276 },    { D_MAKE_UINT64(0xac2820d9, 623bf429), 880, 284 },
    { D_MAKE_UINT64(0x80444b5e, 7aa7cf85), 907, 292 },    { D_MAKE_UINT64(0xbf21e440, 03acdd2d), 933, 300 },
    { D_MAKE_UINT64(0x8e679c2f, 5e44ff8f), 960, 308 },    { D_MAKE_UINT64(0xd433179d, 9c8cb841), 986, 316 },
    { D_MAKE_UINT64(0x9e19db92, b4e31ba9), 1013, 324 },   { D_MAKE_UINT64(0xeb96bf6e, badf77d9), 1039, 332 },
    { D_MAKE_UINT64(0xaf87023b, 9bf0ee6b), 1066, 340 },
};

static const int kCachedPowersOffset = 348;              // -1 * the first decimal_exponent.
static const double kD_1_LOG2_10 = 0.30102999566398114;  //  1 / lg(10)

void DPowersOfTenCache::GetCachedPowerForBinaryExponentRange(int min_exponent, int max_exponent, DDiyFloat* power,
                                                             int* decimal_exponent)
{
    int kQ = DDiyFloat::kSignificandSize;
    double k = DFloatKit::ceil((min_exponent + kQ - 1) * kD_1_LOG2_10);
    int foo = kCachedPowersOffset;
    int index = (foo + static_cast<int>(k) - 1) / kDecimalExponentDistance + 1;
    DAssert(0 <= index && index < static_cast<int>(D_DIM_OF(kCachedPowers)));
    CachedPower cached_power = kCachedPowers[index];
    DAssert(min_exponent <= cached_power.binary_exponent);
    (void)max_exponent;  // Mark variable as used.
    DAssert(cached_power.binary_exponent <= max_exponent);
    *decimal_exponent = cached_power.decimal_exponent;
    *power = DDiyFloat(cached_power.significand, cached_power.binary_exponent);
}

void DPowersOfTenCache::GetCachedPowerForDecimalExponent(int requested_exponent, DDiyFloat* power, int* found_exponent)
{
    DAssert(kMinDecimalExponent <= requested_exponent);
    DAssert(requested_exponent < kMaxDecimalExponent + kDecimalExponentDistance);
    int index = (requested_exponent + kCachedPowersOffset) / kDecimalExponentDistance;
    CachedPower cached_power = kCachedPowers[index];
    *power = DDiyFloat(cached_power.significand, cached_power.binary_exponent);
    *found_exponent = cached_power.decimal_exponent;
    DAssert(*found_exponent <= requested_exponent);
    DAssert(requested_exponent < *found_exponent + kDecimalExponentDistance);
}

///////////////////////////////////////////////////////////////////////////////////////////////////
// DNumConv::ToChars / FromChars — 零分配半开区间 [first, last) 转换

static const DInt32 kNumConvEinval = 22;
static const DInt32 kNumConvErange = 34;

static DToCharsResult _U64ToCharsImpl(DChar* first, DChar* last, DUInt64 u, DBool neg, DInt32 base)
{
    if (first == nullptr || last == nullptr || first > last || base < 2 || base > 36)
    {
        return { last, kNumConvEinval };
    }
    DChar tmp[68];
    DChar* pHead = nullptr;
    DInt32 digitLen = 0;
    if (base == 10)
    {
        pHead = DStdLib::U64ToDecChars(tmp + sizeof(tmp), u, &digitLen);
    }
    else
    {
        static const DChar kBaseDigits[] = "0123456789abcdefghijklmnopqrstuvwxyz";
        DChar* p = tmp + sizeof(tmp);
        if (u == 0)
        {
            *(--p) = '0';
            digitLen = 1;
        }
        else
        {
            const DUInt32 ub = (DUInt32)base;
            while (u != 0)
            {
                *(--p) = kBaseDigits[u % ub];
                u /= ub;
                ++digitLen;
            }
        }
        pHead = p;
    }
    const DPtrDiff need = (DPtrDiff)digitLen + (neg ? 1 : 0);
    if ((last - first) < need)
    {
        return { last, kNumConvErange };
    }
    DChar* out = first;
    if (neg)
    {
        *out++ = '-';
    }
    DStdLib::memcpy(out, pHead, (DSizeT)digitLen);
    return { out + digitLen, 0 };
}

DToCharsResult DNumConv::ToChars(DChar* first, DChar* last, DInt32 value, DInt32 base)
{
    const DBool neg = (value < 0);
    const DUInt32 u = neg ? ((DUInt32)0 - (DUInt32)value) : (DUInt32)value;
    return _U64ToCharsImpl(first, last, (DUInt64)u, neg, base);
}

DToCharsResult DNumConv::ToChars(DChar* first, DChar* last, DUInt32 value, DInt32 base)
{
    return _U64ToCharsImpl(first, last, (DUInt64)value, false, base);
}

DToCharsResult DNumConv::ToChars(DChar* first, DChar* last, DInt64 value, DInt32 base)
{
    const DBool neg = (value < 0);
    const DUInt64 u = neg ? ((DUInt64)0 - (DUInt64)value) : (DUInt64)value;
    return _U64ToCharsImpl(first, last, u, neg, base);
}

DToCharsResult DNumConv::ToChars(DChar* first, DChar* last, DUInt64 value, DInt32 base)
{
    return _U64ToCharsImpl(first, last, value, false, base);
}

DToCharsResult DNumConv::ToChars(DChar* first, DChar* last, DDouble value)
{
    if (first == nullptr || last == nullptr || first > last)
    {
        return { last, kNumConvEinval };
    }
    if (Double(value).IsNan())
    {
        const DBool negNan = (DFloatKit::double_to_uint64(value) & Double::kSignMask) != 0;
        const DCStr s = negNan ? "-nan" : "nan";
        const DPtrDiff len = negNan ? 4 : 3;
        if ((last - first) < len) return { last, kNumConvErange };
        DStdLib::memcpy(first, s, (DSizeT)len);
        return { first + len, 0 };
    }
    DChar buf[64];
    DStringABuilder builder(buf, (int)sizeof(buf));
    const DoubleToStringConverter converter(DoubleToStringConverter::EMIT_POSITIVE_EXPONENT_SIGN, "inf", "nan", 'e', -6,
                                            21, 6, 0, 0);
    if (!converter.ToShortest(value, &builder))
    {
        return { last, kNumConvEinval };
    }
    const DInt32 nLen = builder.position();
    if ((last - first) < (DPtrDiff)nLen)
    {
        return { last, kNumConvErange };
    }
    DStdLib::memcpy(first, buf, (DSizeT)nLen);
    return { first + nLen, 0 };
}

DToCharsResult DNumConv::ToChars(DChar* first, DChar* last, DFloat value)
{
    if (first == nullptr || last == nullptr || first > last)
    {
        return { last, kNumConvEinval };
    }
    if (Single(value).IsNan())
    {
        const DBool negNan = (DFloatKit::float_to_uint32(value) & Single::kSignMask) != 0;
        const DCStr s = negNan ? "-nan" : "nan";
        const DPtrDiff len = negNan ? 4 : 3;
        if ((last - first) < len) return { last, kNumConvErange };
        DStdLib::memcpy(first, s, (DSizeT)len);
        return { first + len, 0 };
    }
    DChar buf[64];
    DStringABuilder builder(buf, (int)sizeof(buf));
    const DoubleToStringConverter converter(DoubleToStringConverter::EMIT_POSITIVE_EXPONENT_SIGN, "inf", "nan", 'e', -6,
                                            21, 6, 0, 0);
    if (!converter.ToShortestSingle(value, &builder))
    {
        return { last, kNumConvEinval };
    }
    const DInt32 nLen = builder.position();
    if ((last - first) < (DPtrDiff)nLen)
    {
        return { last, kNumConvErange };
    }
    DStdLib::memcpy(first, buf, (DSizeT)nLen);
    return { first + nLen, 0 };
}

static DInt32 _CharToDigit(DByte c)
{
    if (c >= '0' && c <= '9') return (DInt32)(c - '0');
    if (c >= 'a' && c <= 'z') return (DInt32)(c - 'a' + 10);
    if (c >= 'A' && c <= 'Z') return (DInt32)(c - 'A' + 10);
    return -1;
}

static DFromCharsResult _FromCharsIntImpl(DCStr first, DCStr last, DInt32 base, DBool allowSign, DUInt64 posMax,
                                          DUInt64 negMax, DUInt64* outMag, DBool* outNeg)
{
    if (first == nullptr || last == nullptr || first > last || base < 2 || base > 36)
    {
        return { first, kNumConvEinval };
    }
    if (first == last)
    {
        return { first, kNumConvEinval };
    }
    DCStr p = first;
    DBool neg = false;
    if (allowSign && *p == '-')
    {
        neg = true;
        ++p;
        if (p == last)
        {
            return { first, kNumConvEinval };
        }
    }
    const DUInt64 limit = neg ? negMax : posMax;
    const DUInt64 ubase = (DUInt64)base;
    const DUInt64 cutoff = limit / ubase;
    const DUInt64 cutlim = limit % ubase;

    DUInt64 acc = 0;
    DBool anyDigits = false;
    DBool overflow = false;
    while (p != last)
    {
        const DInt32 d = _CharToDigit((DByte)*p);
        if (d < 0 || d >= base) break;
        anyDigits = true;
        if (!overflow)
        {
            const DUInt64 ud = (DUInt64)d;
            if (acc > cutoff || (acc == cutoff && ud > cutlim))
            {
                overflow = true;
            }
            else
            {
                acc = acc * ubase + ud;
            }
        }
        ++p;
    }
    if (!anyDigits)
    {
        return { first, kNumConvEinval };
    }
    if (overflow)
    {
        return { p, kNumConvErange };
    }
    *outMag = acc;
    *outNeg = neg;
    return { p, 0 };
}

DFromCharsResult DNumConv::FromChars(DCStr first, DCStr last, DInt32& value, DInt32 base)
{
    DUInt64 mag = 0;
    DBool neg = false;
    const DFromCharsResult res =
        _FromCharsIntImpl(first, last, base, true, (DUInt64)D_INT_MAX, (DUInt64)D_INT_MAX + 1ULL, &mag, &neg);
    if (res.ec == 0)
    {
        value = neg ? (DInt32)((DUInt32)0 - (DUInt32)mag) : (DInt32)mag;
    }
    return res;
}

DFromCharsResult DNumConv::FromChars(DCStr first, DCStr last, DUInt32& value, DInt32 base)
{
    DUInt64 mag = 0;
    DBool neg = false;
    const DFromCharsResult res = _FromCharsIntImpl(first, last, base, false, (DUInt64)D_UINT_MAX, 0ULL, &mag, &neg);
    if (res.ec == 0)
    {
        value = (DUInt32)mag;
    }
    return res;
}

DFromCharsResult DNumConv::FromChars(DCStr first, DCStr last, DInt64& value, DInt32 base)
{
    DUInt64 mag = 0;
    DBool neg = false;
    const DFromCharsResult res =
        _FromCharsIntImpl(first, last, base, true, (DUInt64)D_INT64_MAX, (DUInt64)D_INT64_MAX + 1ULL, &mag, &neg);
    if (res.ec == 0)
    {
        value = neg ? (DInt64)((DUInt64)0 - mag) : (DInt64)mag;
    }
    return res;
}

DFromCharsResult DNumConv::FromChars(DCStr first, DCStr last, DUInt64& value, DInt32 base)
{
    DUInt64 mag = 0;
    DBool neg = false;
    const DFromCharsResult res = _FromCharsIntImpl(first, last, base, false, D_UINT64_MAX, 0ULL, &mag, &neg);
    if (res.ec == 0)
    {
        value = mag;
    }
    return res;
}

static DBool _MatchPrefixNoCaseBounded(DCStr p, DCStr last, DCStr pat, DInt32 patLen)
{
    if ((last - p) < (DPtrDiff)patLen) return false;
    for (DInt32 i = 0; i < patLen; ++i)
    {
        if (DStdLib::tolower((DByte)p[i]) != DStdLib::tolower((DByte)pat[i])) return false;
    }
    return true;
}

static DBool _HasNonZeroSignificandDigit(DCStr first, DCStr end)
{
    DBool hex = false;
    DCStr p = first;
    if (p < end && *p == '-') ++p;
    if ((end - p) >= 2 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))
    {
        hex = true;
        p += 2;
    }
    for (; p < end; ++p)
    {
        const DByte c = (DByte)*p;
        if (!hex && (c == 'e' || c == 'E')) break;
        if (hex && (c == 'p' || c == 'P')) break;
        if (c >= '1' && c <= '9') return true;
        if (hex && ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return true;
    }
    return false;
}

static DFromCharsResult _FromCharsFloatImpl(DCStr first, DCStr last, DBool asSingle, DDouble* outDouble,
                                            DFloat* outSingle)
{
    if (first == nullptr || last == nullptr || first >= last)
    {
        return { first, kNumConvEinval };
    }
    const DByte c0 = (DByte)*first;
    if (c0 == '+' || c0 == ' ' || (c0 >= 0x09 && c0 <= 0x0D))
    {
        return { first, kNumConvEinval };
    }
    DCStr q = first;
    DBool neg = false;
    if (*q == '-')
    {
        neg = true;
        ++q;
        if (q == last) return { first, kNumConvEinval };
        const DByte cq = (DByte)*q;
        if (cq == '+' || cq == '-' || cq == ' ' || (cq >= 0x09 && cq <= 0x0D))
        {
            return { first, kNumConvEinval };
        }
    }

    if (_MatchPrefixNoCaseBounded(q, last, "inf", 3))
    {
        DCStr end = q + 3;
        if (_MatchPrefixNoCaseBounded(end, last, "inity", 5))
        {
            end += 5;
        }
        if (asSingle)
            *outSingle = neg ? -Single::Infinity() : Single::Infinity();
        else
            *outDouble = neg ? -Double::Infinity() : Double::Infinity();
        return { end, 0 };
    }
    if (_MatchPrefixNoCaseBounded(q, last, "nan", 3))
    {
        DCStr end = q + 3;
        if (end < last && *end == '(')
        {
            DCStr t = end + 1;
            while (t < last && (DStdLib::isalnum((DByte)*t) || *t == '_'))
            {
                ++t;
            }
            if (t < last && *t == ')')
            {
                end = t + 1;
            }
        }
        if (asSingle)
        {
            const DUInt32 bits = DFloatKit::float_to_uint32(Single::NaN()) | (neg ? Single::kSignMask : 0u);
            *outSingle = DFloatKit::uint32_to_float(bits);
        }
        else
        {
            const DUInt64 bits = DFloatKit::double_to_uint64(Double::NaN()) | (neg ? Double::kSignMask : 0ULL);
            *outDouble = DFloatKit::uint64_to_double(bits);
        }
        return { end, 0 };
    }

    const DPtrDiff rawLen = last - first;
    const int safeLen = (rawLen > (DPtrDiff)D_INT_MAX) ? D_INT_MAX : (int)rawLen;
    const int flags = StringToDoubleConverter::ALLOW_TRAILING_JUNK | StringToDoubleConverter::ALLOW_CASE_INSENSITIVITY |
                      StringToDoubleConverter::ALLOW_HEX_FLOATS;
    const StringToDoubleConverter converter(flags, 0.0, Double::NaN(), nullptr, nullptr);
    int processed = 0;
    if (asSingle)
    {
        const float f = converter.StringToFloat(first, safeLen, &processed);
        if (processed == 0)
        {
            if (q < last && q[0] == '0' && (q + 1 < last) && (q[1] == 'x' || q[1] == 'X'))
            {
                *outSingle = neg ? -0.0f : 0.0f;
                return { q + 1, 0 };
            }
            return { first, kNumConvEinval };
        }
        const DCStr end = first + processed;
        if (Single(f).IsInfinite() || (f == 0.0f && _HasNonZeroSignificandDigit(first, end)))
        {
            return { end, kNumConvErange };
        }
        *outSingle = f;
        return { end, 0 };
    }
    else
    {
        const double d = converter.StringToDouble(first, safeLen, &processed);
        if (processed == 0)
        {
            if (q < last && q[0] == '0' && (q + 1 < last) && (q[1] == 'x' || q[1] == 'X'))
            {
                *outDouble = neg ? -0.0 : 0.0;
                return { q + 1, 0 };
            }
            return { first, kNumConvEinval };
        }
        const DCStr end = first + processed;
        if (Double(d).IsInfinite() || (d == 0.0 && _HasNonZeroSignificandDigit(first, end)))
        {
            return { end, kNumConvErange };
        }
        *outDouble = d;
        return { end, 0 };
    }
}

DFromCharsResult DNumConv::FromChars(DCStr first, DCStr last, DDouble& value)
{
    return _FromCharsFloatImpl(first, last, false, &value, nullptr);
}

DFromCharsResult DNumConv::FromChars(DCStr first, DCStr last, DFloat& value)
{
    return _FromCharsFloatImpl(first, last, true, nullptr, &value);
}
