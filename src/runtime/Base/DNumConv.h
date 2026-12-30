//
//  DNumConv.h
//
//  Created by BTCWit Contributors on 09/06/2021 for Dream.
//  Copyright 2021. All rights reserved.
//
//  数值 ↔ 字符串转换. 高精度 Grisu2/Dragon4 双 fallback 路径, 跨平台位精度
//  保证.
//
//  分层 (从上到下越底层):
//    DNumConv               — Dream-typed 顶层 API (Int32toString / StringtoInt32 等)
//    DoubleToStringConverter / StringToDoubleConverter — 仿 V8 / Chromium 风格
//    DDoubleConv            — FastDtoa (Grisu2) + BignumDtoa (Dragon4) 算法层
//    DPowersOfTenCache      — 10^N 预计算表 (给 Grisu2 用)
//
//  典型用法:
//    DStringA s = DNumConv::Int32toString(-42);   // "-42"
//    DStringA d = DNumConv::DoubletoString(3.14); // "3.14"
//    DUInt32 u = DNumConv::StringtoUInt32("255");  // 255 (注: 只认十进制)
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"
#include "Base/DFloatKit.h"
#include "Base/DStdLib.h"

// 零堆分配半开区间 [first, last) 数值转换返回结构 (对齐 C++17 <charconv>)
struct DAPI DToCharsResult
{
    enum
    {
        kOk = 0,
        kInvalidArgument = 22,
        kResultOutOfRange = 34
    };
    DChar* ptr;
    DInt32 ec;  // 0 = 成功, 22 (EINVAL) = 非法参数/进制, 34 (ERANGE) = 缓冲区容量不足
    DBool ok() const
    {
        return ec == 0;
    }
    explicit operator bool() const
    {
        return ec == 0;
    }
};

struct DAPI DFromCharsResult
{
    enum
    {
        kOk = 0,
        kInvalidArgument = 22,
        kResultOutOfRange = 34
    };
    DCStr ptr;
    DInt32 ec;  // 0 = 成功, 22 (EINVAL) = 无合法数字前缀/非法进制, 34 (ERANGE) = 数值越界
    DBool ok() const
    {
        return ec == 0;
    }
    explicit operator bool() const
    {
        return ec == 0;
    }
};

// ----------------------------------------------------------------------------
// DNumConv — 顶层数值转换 API. 全静态.
//
// 整数族用循环除法实现 (Int*toString) / parse_integer 模板 (Stringto*).
// 浮点族走 DoubleToStringConverter / StringToDoubleConverter 引擎.
// 进制族 (Bin/Oct/Hex) 用位移 + 查表.
// ----------------------------------------------------------------------------
class DAPI DNumConv
{
public:
    // 整数转十进制字符串. 例: Int32toString(-42) → "-42".
    static DStringA UInt32toString(DUInt32 u);
    static DStringA Int32toString(DInt32 i);
    static DStringA UInt64toString(DUInt64 u);
    static DStringA Int64toString(DInt64 i);

    // 浮点数转字符串. Doubleto*:
    //   String   — 默认最短 (Grisu2 / Dragon4)
    //   StringG  — %g 风格 (e 和 f 选短)
    //   Stringe  — %e 小写指数
    //   StringE  — %E 大写指数
    //   StringF  — %f 定点, prec 是小数位数
    // 精度不设上限 (台账 §2.27; 之前 Stringe / StringE 的 prec > 120、StringF 的 prec > 100 返空串): double 的
    // 十进制展开有限, 精确部分之后补 0 (与 glibc 逐字一致); 输出装不进栈上的 1 KB 时在堆上分配。
    // 失败返空串 (格式化成功不会是空串, 所以空串就是失败): prec 大到输出 (prec 加符号、整数位、指数等, StringF 按
    // prec + 320 算) 超出 DInt32, 或分配失败。
    // StringF 的整数部分最多 309 位 (台账 §2.30 之前 |d| >= 1e60 返空串); snprintf 见到空串就整段输出为空。
    // 舍入: Stringe / StringE / StringF 在恰好一半时舍入到偶数 (0.25 → "0.2", 2.5 → "2"), 与 C99 / glibc 的 printf 一致
    // (台账 §2.25; 之前照 JS 的 toFixed 往远离 0 进)。
    static DStringA FloattoString(DFloat f);
    static DStringA DoubletoString(DDouble d);
    static DStringA DoubletoStringG(DDouble d);
    static DStringA DoubletoStringe(DDouble d, DUInt32 prec);
    static DStringA DoubletoStringE(DDouble d, DUInt32 prec);
    static DStringA DoubletoStringF(DDouble d, DUInt32 prec);
    // 测试钩子 (台账 §2.30 的用例用): 让本线程下一次需要在堆上分配输出缓冲的 Stringe / StringE / StringF (精度大到
    // 装不进栈上 1 KB) 当作分配失败、返空串。只影响下一次, 用完自动复位; 产品代码别调。
    static DVoid TestFailNextLongBuffer();

    // 字符串转整数 (C99 §7.20.1.4 strtol 行为).
    // - 跳前置空格
    // - 可选 + / - 符号
    // - **纯十进制**。此前本行写 "0x/0X 前缀触发 hex", 但实现里没有 hex 分支
    //   (2026-09 Base review §1.7 核实), 喂 "0xFF" 只会解析出 0 并把 endptr
    //   停在 'x' 处。需要十六进制请自行预处理或用 DStdLib 的对应接口。
    // - 转换失败时 endptr 指向 str 起点, 返 0
    // - 越界时饱和: UInt 返 MAX, Int 返 INT_MAX / INT_MIN; '-' 号对 UInt 是 modular 取负 ("-1" → MAX, 同 strtoul)
    // - 越界时照样把数字吃完, endptr 停在整个数字之后 (同 strtoul / strtol; 台账 §5.6 之前停在数字中间)
    static DUInt32 StringtoUInt32(DCStr str, DChar** endptr = nullptr);
    static DInt32 StringtoInt32(DCStr str, DChar** endptr = nullptr);
    static DUInt64 StringtoUInt64(DCStr str, DChar** endptr = nullptr);
    static DInt64 StringtoInt64(DCStr str, DChar** endptr = nullptr);

    // 字符串转浮点数. endptr 同 strtol 语义.
    // 例: StringtoDouble("3.14e2", NULL) = 314.0
    static DFloat StringtoFloat(DCStr str, DChar** endptr = nullptr);
    static DDouble StringtoDouble(DCStr str, DChar** endptr = nullptr);
    // 带显式长度的重载: str 不要求 NUL 终止, 只看 [str, str+len)。给已知数字
    // 段长的调用方用 (如 DJson 已验完 number 语法) — 无长度版每次对剩余输入
    // 整段 strlen, 指针指向大文档中段时是 O(文档长) 的扫描。
    static DDouble StringtoDouble(DCStr str, DInt32 len, DChar** endptr);

    // 整数转二进制字符串 (无前缀). 例: UInt32ToBinStr(5) → "101".
    // 位宽 (台账 §5.12, 用例钉住): UCharToBinStr 定宽 8 位、补前导 0 (5 → "00000101"); 16 / 32 / 64 位版
    // 去掉前导 0 (5 → "101", 0 → "0")。
    static DStringA UCharToBinStr(DByte uc);
    static DStringA UInt16ToBinStr(DUInt16 ui);
    static DStringA UInt32ToBinStr(DUInt32 ui);
    static DStringA UInt64ToBinStr(DUInt64 ui);

    // 整数转八进制. 例: UInt32ToOctStr(8) → "10".
    // 全族都去前导 0 (UCharToOctStr(8) → "10", 0 → "0")。
    static DStringA UCharToOctStr(DByte uc);
    static DStringA UInt16ToOctStr(DUInt16 ui);
    static DStringA UInt32ToOctStr(DUInt32 ui);
    static DStringA UInt64ToOctStr(DUInt64 ui);

    // 整数转十六进制 (大写). 例: UInt32ToHexStr(255) → "FF".
    // 位宽同二进制: UCharToHexStr 定宽 2 位 (0x0A → "0A"); 16 / 32 / 64 位版去掉前导 0 (0x0A → "A",
    // 0 → "0")。
    static DStringA UCharToHexStr(DByte uc);
    static DStringA UInt16ToHexStr(DUInt16 ui);
    static DStringA UInt32ToHexStr(DUInt32 ui);
    static DStringA UInt64ToHexStr(DUInt64 ui);

    // 零堆分配半开区间 [first, last) 格式化 (不写结尾 NUL, 缓冲区精确等长即可)。
    // base 支持 [2, 36], 默认 10 (10 进制走两位查表快路径; >10 使用小写 'a'..'z')。
    static DToCharsResult ToChars(DChar* first, DChar* last, DInt32 value, DInt32 base = 10);
    static DToCharsResult ToChars(DChar* first, DChar* last, DUInt32 value, DInt32 base = 10);
    static DToCharsResult ToChars(DChar* first, DChar* last, DInt64 value, DInt32 base = 10);
    static DToCharsResult ToChars(DChar* first, DChar* last, DUInt64 value, DInt32 base = 10);
    static DToCharsResult ToChars(DChar* first, DChar* last, DDouble value);
    static DToCharsResult ToChars(DChar* first, DChar* last, DFloat value);

    // 零堆分配半开区间 [first, last) 解析 (不要求 NUL 终止, 不跳前导空白, 不接受前导 '+')。
    static DFromCharsResult FromChars(DCStr first, DCStr last, DInt32& value, DInt32 base = 10);
    static DFromCharsResult FromChars(DCStr first, DCStr last, DUInt32& value, DInt32 base = 10);
    static DFromCharsResult FromChars(DCStr first, DCStr last, DInt64& value, DInt32 base = 10);
    static DFromCharsResult FromChars(DCStr first, DCStr last, DUInt64& value, DInt32 base = 10);
    static DFromCharsResult FromChars(DCStr first, DCStr last, DDouble& value);
    static DFromCharsResult FromChars(DCStr first, DCStr last, DFloat& value);

    D_DISALLOW_ALL_DEFAULT(DNumConv)
};


// ----------------------------------------------------------------------------
// DoubleToStringConverter — 仿 Google double-conversion 的 double→string.
//
// 作用: 把 IEEE-754 double 转字符串, 支持 ECMAScript 默认 / FIXED / EXPONENTIAL
//   / PRECISION 几种模式. Round-trip 保证 (转出去再转回来 bit 精确).
//   FIXED / EXPONENTIAL / PRECISION 在恰好一半时舍入到偶数 (C99 语义, 台账 §2.25) —— 与原版 double-conversion /
//   JS 的 toFixed 不同 (那边往远离 0 进)。
// 使用: DNumConv::Doubleto* 系列是它的薄包装, 上层不直接用.
// ----------------------------------------------------------------------------
class DAPI DoubleToStringConverter
{
public:
    static const int kMaxFixedDigitsBeforePoint = 60;
    static const int kMaxFixedDigitsAfterPoint = 100;
    static const int kMaxExponentialDigits = 120;
    static const int kMinPrecisionDigits = 1;
    static const int kMaxPrecisionDigits = 120;
    static const int kBase10MaximalLength = 17;
    static const int kBase10MaximalLengthSingle = 9;
    static const int kMaxCharsEcmaScriptShortest = 25;

    enum Flags
    {
        NO_FLAGS = 0,
        EMIT_POSITIVE_EXPONENT_SIGN = 1,     //忽略正指数的正号
        EMIT_TRAILING_DECIMAL_POINT = 2,     //忽略尾部的小数点
        EMIT_TRAILING_ZERO_AFTER_POINT = 4,  //忽略小数点之后末尾的0
        UNIQUE_ZERO = 8,                     // 只有一种0，正0
        NO_TRAILING_ZERO = 16                //没有末尾的0
    };

    // 构造某种规格的转换器
    DoubleToStringConverter(int flags,  // 上面定义的 默认 UNIQUE_ZERO | EMIT_POSITIVE_EXPONENT_SIGN;
                            const char* infinity_symbol,                        // "Infinity"
                            const char* nan_symbol,                             // "NaN"
                            char exponent_character,                            // 'e'
                            int decimal_in_shortest_low,                        // -6
                            int decimal_in_shortest_high,                       // 21
                            int max_leading_padding_zeroes_in_precision_mode,   // 6
                            int max_trailing_padding_zeroes_in_precision_mode,  // 0
                            int min_exponent_width = 0);

    // EMCA 定义的默认转换器参数
    static const DoubleToStringConverter& EcmaScriptConverter();

    // 对外转换函数，会处理特殊值，符号，表现形式(十进制 or 指数)
    // 底层调用 DoubleToAscii 做核心转换
    // ToFixed 的小数位数、ToExponential 的有效数字不设上限 (台账 §2.27; 原版超过 kMaxFixedDigitsAfterPoint /
    // kMaxExponentialDigits 返 false): 超过时在堆上分配, 精确部分之后补 0; 分配失败返 false。
    bool ToShortest(double value, DStringABuilder* result_builder) const;
    bool ToShortestSingle(float value, DStringABuilder* result_builder) const;
    bool ToFixed(double value, int requested_digits, DStringABuilder* result_builder) const;
    bool ToExponential(double value, int requested_digits, DStringABuilder* result_builder) const;
    bool ToPrecision(double value, int precision, DStringABuilder* result_builder) const;

    enum DtoaMode
    {
        SHORTEST,         // %g 做的事，最短形式，针对 double
        SHORTEST_SINGLE,  // %g 做的事，最短形式，针对 float
        FIXED,            // %f 做的事，使用十进制表示 12.34
        PRECISION         // %e 做的事，使用指数形式 1.234e1
    };

    // 先用 FAST 版本，不行再用大整数版本兜底，底层是 DDoubleConv
    static void DoubleToAscii(double v, DtoaMode mode, int requested_digits, char* buffer, int buffer_length,
                              bool* sign, int* length, int* point);

private:
    DBool HandleSpecialValues(DDouble value, DStringABuilder* result_builder) const;
    DBool ToShortestIeeeNumber(DDouble value, DStringABuilder* result_builder, DtoaMode mode) const;

    void CreateExponentialRepresentation(const char* decimal_digits, int length, int exponent,
                                         DStringABuilder* result_builder) const;
    void CreateDecimalRepresentation(const char* decimal_digits, int length, int decimal_point, int digits_after_point,
                                     DStringABuilder* result_builder) const;

    const int flags_;
    const char* const infinity_symbol_;
    const char* const nan_symbol_;
    const char exponent_character_;
    const int decimal_in_shortest_low_;
    const int decimal_in_shortest_high_;
    const int max_leading_padding_zeroes_in_precision_mode_;
    const int max_trailing_padding_zeroes_in_precision_mode_;
    const int min_exponent_width_;

    D_DISALLOW_COPY_AND_ASSIGN(DoubleToStringConverter)
};


// ----------------------------------------------------------------------------
// StringToDoubleConverter — 仿 Google double-conversion 的 string→double.
//
// 作用: 解析字符串到 IEEE-754 double, 支持 hex / 八进制 / 各种 trailing junk
//   / 大小写 inf/nan 等 ECMAScript 风格 flag. 也是 round-trip 严格.
// 使用: DNumConv::Stringto* 系列是它的薄包装.
// ----------------------------------------------------------------------------
class DAPI StringToDoubleConverter
{
public:
    enum Flags
    {
        NO_FLAGS = 0,
        ALLOW_HEX = 1,            // 允许 16 进制
        ALLOW_OCTALS = 2,         // 允许 8 进制
        ALLOW_TRAILING_JUNK = 4,  //
        ALLOW_LEADING_SPACES = 8,
        ALLOW_TRAILING_SPACES = 16,
        ALLOW_SPACES_AFTER_SIGN = 32,
        ALLOW_CASE_INSENSITIVITY = 64,
        ALLOW_HEX_FLOATS = 128,
    };

    static const char kNoSeparator = '\0';

    StringToDoubleConverter(int flags, double empty_string_value, double junk_string_value, const char* infinity_symbol,
                            const char* nan_symbol, char separator = kNoSeparator);

public:
    double StringToDouble(const char* buffer, int length, int* processed_characters_count) const;
    float StringToFloat(const char* buffer, int length, int* processed_characters_count) const;

public:
    static double Strtod(DVector<const char> buffer, int exponent);
    static float Strtof(DVector<const char> buffer, int exponent);

    // TrimAndCut
    static DVector<const char> TrimLeadingZeros(DVector<const char> buffer);
    static DVector<const char> TrimTrailingZeros(DVector<const char> buffer);
    static DVoid CutToMaxSignificantDigits(DVector<const char> buffer, int exponent, char* significant_buffer,
                                           int* significant_exponent);
    static DVoid TrimAndCut(DVector<const char> buffer, int exponent, char* buffer_copy_space, int space_size,
                            DVector<const char>* trimmed, int* updated_exponent);
    static DBool AssertTrimmedDigits(const DVector<const char>& buffer);

    static double StrtodTrimmed(DVector<const char> trimmed, int exponent);
    static float StrtofTrimmed(DVector<const char> trimmed, int exponent);

    static bool ComputeGuess(DVector<const char> trimmed, int exponent, double* guess);
    static bool DoubleStrtod(DVector<const char> trimmed, int exponent, double* result);
    static bool DiyFpStrtod(DVector<const char> buffer, int exponent, double* result);
    static int CompareBufferWithDiyFp(DVector<const char> buffer, int exponent, DDiyFloat diy_fp);
    static float SanitizedDoubletof(double d);

private:
    const int flags_;
    const double empty_string_value_;
    const double junk_string_value_;
    const char* const infinity_symbol_;
    const char* const nan_symbol_;
    const char separator_;
    // 主要转换函数，最终会调用 StrtodTrimmed
    double StringToIeee(const char* start_pointer, int length, bool read_as_double,
                        int* processed_characters_count) const;

private:
    static bool ConsumeFirstCharacter(char ch, const char* str, bool case_insensitivity);
    static bool ConsumeSubString(const char** current, const char* end, const char* substring,
                                 bool allow_case_insensitivity);

    static bool isDigit(int x, int radix);
    static bool Advance(char** it, char separator, int base, const char*& end);
    static bool AdvanceToNonspace(char** current, const char* end);

    static bool inline IsDecimalDigitForRadix(int c, int radix);
    static bool IsCharacterDigitForRadix(int c, int radix, char a_character);
    static bool IsHexFloatString(const char* start, const char* end, char separator, bool allow_trailing_junk);
    static double RadixStringToIeee(char** current, const char* end, bool sign, char separator, bool parse_as_hex_float,
                                    bool allow_trailing_junk, double junk_string_value, bool read_as_double,
                                    int radix_log_2, bool* result_is_junk);

    static DUInt64 ReadUint64(DVector<const char> buffer, int* number_of_read_digits);
    static DVoid ReadDiyFp(DVector<const char> buffer, DDiyFloat* result, int* remaining_decimals);
    static DDiyFloat AdjustmentPowerOfTen(int exponent);
    static inline double SignedZero(bool sign)
    {
        return sign ? -0.0 : 0.0;
    }

    D_DISALLOW_COPY_AND_ASSIGN(StringToDoubleConverter)
};


// ----------------------------------------------------------------------------
// DPowersOfTenCache — Grisu2 算法的 10^N 查找表.
//
// 作用: dtoa 算法需要快速查 "最接近某个 2^E 的 10^N" — 用预计算表代替运行时
//   pow. 表覆盖 [-348, 340] 范围, 每 8 一档.
// ----------------------------------------------------------------------------
class DAPI DPowersOfTenCache
{
public:
    static const int kDecimalExponentDistance = 8;
    static const int kMinDecimalExponent = -348;
    static const int kMaxDecimalExponent = 340;

    static void GetCachedPowerForBinaryExponentRange(int min_exponent, int max_exponent, DDiyFloat* power,
                                                     int* decimal_exponent);
    static void GetCachedPowerForDecimalExponent(int requested_exponent, DDiyFloat* power, int* found_exponent);

    D_DISALLOW_ALL_DEFAULT(DPowersOfTenCache)
};


// ----------------------------------------------------------------------------
// DDoubleConv — Grisu2 (FastDtoa) + Dragon4 (BignumDtoa) 算法层.
//
// Grisu2 是 "快路径" — 95% 的 double 用它 O(1) 算出. 失败 fallback 到 Dragon4
// 大整数算法 (慢但 100% 正确).
// 上层 DoubleToStringConverter 自动选: 先 FastDtoa, 失败再 BignumDtoa.
// ----------------------------------------------------------------------------
class DAPI DDoubleConv
{
public:
    // 使用 Grisu2 算法，快速转换
    // 算法实现于 DNumConv_fast.cpp
    static const int kFastDtoaMaximalLength = 17;
    static const int kFastDtoaMaximalSingleLength = 9;
    enum FastDtoaMode
    {
        FAST_DTOA_SHORTEST,
        FAST_DTOA_SHORTEST_SINGLE,
        FAST_DTOA_PRECISION
    };
    static bool FastDtoa(double d, FastDtoaMode mode, int requested_digits, DVector<char> buffer, int* length,
                         int* decimal_point);

    // 算法实现于 DNumConv_fixed.cpp
    static bool FastFixedDtoa(double v, int fractional_count, DVector<char> buffer, int* length, int* decimal_point);

    // 使用 Dragon4 算法，大整数，将 v 按设置的 Mode，转换到 buffer 中，并返回小数点的位置
    // 算法实现于 DNumConv_bignum.cpp，用于Fast不支持时候的兜底
    enum BignumDtoaMode
    {
        BIGNUM_DTOA_SHORTEST,
        BIGNUM_DTOA_SHORTEST_SINGLE,
        BIGNUM_DTOA_FIXED,
        BIGNUM_DTOA_PRECISION
    };
    static DVoid BignumDtoa(DDouble v, BignumDtoaMode mode, DInt32 requested_digits, DVector<DChar> buffer,
                            DInt32* length, DInt32* point);
};
