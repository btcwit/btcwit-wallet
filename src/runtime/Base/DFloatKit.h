//
//  DFloatKit.h
//
//  Created by BTCWit Contributors on 09/23/2018 for Dream.
//  Copyright 2018. All rights reserved.
//
//  IEEE-754 浮点数解析 / 构造 / 工具集. 实现 Dragon4 / Grisu3 高精度 dtoa
//  所需的基础设施 (DDiyFloat / Double / Single 类参考 Google double-conversion).
//
//  分组:
//    DFloatKit  — 拆分/合成 / 类型判断 (NaN/Inf/Denormal) / bit-level 互转
//    DDiyFloat  — 64-bit significand + 32-bit exponent 的扩展浮点 (做高精度算术)
//    Double     — IEEE-754 double 的字段访问 + 边界 / NextDouble / PreviousDouble
//    Single     — 同 Double, 但 32-bit float
//
//  各种常量 (D_FLT_*, D_DBL_*, D_*_EPSILON, D_INFINITY) 与 <float.h> 对齐.
//
//  典型用法:
//    DDouble d = 1.5;
//    DFloatType t = DFloatKit::GetDoubleType(d);    // NORMAL
//    DUInt64 bits = DFloatKit::double_to_uint64(d); // 0x3FF8000000000000
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"
#include "Base/DMisc.h"
#include "Base/DMath.h"

#if defined(_MSC_VER) && !defined(__clang__) && (defined(_M_X64) || defined(_M_ARM64))
#include <intrin.h>
#endif

// float 的位数
#define D_FLOAT_SIGN_BITS 1  //[0,1]
#define D_FLOAT_EXP_BITS 8   //[0,255]
#define D_FLOAT_EXP_MAX 255
#define D_FLOAT_FRAC_BITS 23  //[0,8388607]

// double 的位数
#define D_DOUBLE_SIGN_BITS 1  //[0,1]
#define D_DOUBLE_EXP_BITS 11  //[0,2047]
#define D_DOUBLE_EXP_MAX 2047
#define D_DOUBLE_FRAC_BITS 52  //[0,4503599627370495]

// long double 的位数 (按目标 ABI 匹配实际位宽)
#define D_LDOUBLE_SIGN_BITS 1  //[0,1]
#if defined(BUILD_FOR_WINDOWS) || (defined(__APPLE__) && defined(__aarch64__))
#define D_LDOUBLE_EXP_BITS 11  //[0,2047]
#define D_LDOUBLE_EXP_MAX 2047
#define D_LDOUBLE_FRAC_BITS 52  //[0,4503599627370495]
#elif defined(__aarch64__) && defined(__linux__)
#define D_LDOUBLE_EXP_BITS 15  //[0,32767]
#define D_LDOUBLE_EXP_MAX 32767
#define D_LDOUBLE_FRAC_BITS 112
#else
#define D_LDOUBLE_EXP_BITS 15  //[0,32767]
#define D_LDOUBLE_EXP_MAX 32767
#define D_LDOUBLE_FRAC_BITS 64  //[0,18446744073709551615]
#endif


// IEEE 浮点数 的几种类型
enum class DFloatType
{
    FINITE = -1,   // 有限数，包含 D_ZERO or D_DENORMAL or D_NORMAL 三类
    ZERO = 0,      // 0, exp=0 frac=0 for float
    DENORMAL = 1,  // 非规则化数，exp=0 frac=[1,8388607] for float
    NORMAL = 2,    // 规格化数，exp=[1,254] frac=[0,8388607] for float
    INF = 3,       // 无穷大，exp=255 frac=0 for float
    NANUM = 4      // Not a Number 不是一个数，exp=255 frac=[1,8388607] for float
};

// 用于快速表示的写法，共用同一个内存地址
typedef union
{
    DFloat f;
    DUInt32 u;
} DFloatT;

typedef union
{
    DDouble d;
    DUInt64 u;
} DDoubleT;

// 浮点数用整数来表示，为了计算精度
// value = man*2^exp
class f32Int
{
public:
    DBool sign;   // 1
    DInt32 exp;   // 8
    DUInt32 man;  // 23
    f32Int() : sign(false), exp(0), man(0) {}
};

class f64Int
{
public:
    DBool sign;   // 1
    DInt32 exp;   // 11
    DUInt64 man;  // 52
    f64Int() : sign(false), exp(0), man(0) {}
};

// ----------------------------------------------------------------------------
// DFloatKit — IEEE-754 浮点的位级解析 / 构造 / 类型判断.
//
// 作用: 给 dtoa / strtod / 序列化 / 调试器视图 用. 不依赖 libm.
// 例:
//   DDouble d = 3.14;
//   DUInt16 exp; DUInt64 frac;
//   DFloatKit::SplitDouble(d, &exp, &frac);
//   // exp = 1024, frac = 4614253070214989824 等
//
//   DDouble nan = DFloatKit::MakeDouble("0 11111111111 1000000000000000000000000000000000000000000000000000");
//   DFloatKit::GetDoubleType(nan); // NANUM
// ----------------------------------------------------------------------------
class DAPI DFloatKit
{
public:
    // 机械的拆分成各个部分, 不做运算. 输出 11-bit exp + 52-bit frac.
    static DBool SplitFloat(DFloat value, DUInt16* exp, DUInt32* frac);
    static DBool SplitDouble(DDouble value, DUInt16* exp, DUInt64* frac);

    // 判断一个浮点数的类型 (NORMAL/DENORMAL/ZERO/INF/NAN).
    static DFloatType GetFloatType(DFloat value);
    static DFloatType GetDoubleType(DDouble value);

    // 浮点数转为整数对, 需要做运算, 使得 value = man*2^exp. 给 dtoa 用.
    static DVoid ConvertFloatToIntPair(DFloat value, f32Int* pair);
    static DVoid ConvertDoubleToIntPair(DDouble value, f64Int* pair);

public:
    // 从 sign/exp/frac 三段构造 float. exp 是 biased (0..255).
    // exp=[0,255] frac=[0,8388607]
    static DFloat MakeFloat(DBool sign, DByte exp, DUInt32 frac);
    // 从位串字符串构造. 格式: "S EEEEEEEE FFFFFFFFFFFFFFFFFFFFFFF" (1+8+23 bits).
    // 例: MakeFloat("0 01111111 00000000000000000000000") = 1.0
    // '0'/'1' 以外的字符 (空格等) 跳过; **不足 32 个二进制位 → 返 0** (NULL 同)。
    static DFloat MakeFloat(DCStr strBit);  //Using "1 00000000 00000000000000000000000"

    // 同上, double 版.
    //exp=[0,2047] frac=[0,4503599627370495]
    static DDouble MakeDouble(DBool sign, DUInt16 exp, DUInt64 frac);
    // 1+11+52 bits 位串. 同上: 不足 64 个二进制位 → 返 0 (NULL 同)。
    static DDouble MakeDouble(
        DCStr strBit);  //Using "1 00000000000 0000000000000000000000000000000000000000000000000000"

public:
    static inline DDouble ceil(DDouble dval)
    {
        return DMath::ceil(dval);
    }

public:
    // 标准合规位转换 (零严格别名 UB / 字节序无关): GCC/Clang 走 __builtin_memcpy,
    // MSVC C++17+ 走 __builtin_bit_cast, 在优化下均编译为单条寄存器直传指令。
    static D_FORCE_INLINE DUInt64 double_to_uint64(DDouble d)
    {
#if defined(__GNUC__) || defined(__clang__)
        DUInt64 u;
        __builtin_memcpy(&u, &d, sizeof(u));
        return u;
#elif defined(_MSC_VER) && (_MSC_VER >= 1926)
        return __builtin_bit_cast(DUInt64, d);
#else
        DDoubleT dt;
        dt.d = d;
        return dt.u;
#endif
    }
    static D_FORCE_INLINE DDouble uint64_to_double(DUInt64 d64)
    {
#if defined(__GNUC__) || defined(__clang__)
        DDouble d;
        __builtin_memcpy(&d, &d64, sizeof(d));
        return d;
#elif defined(_MSC_VER) && (_MSC_VER >= 1926)
        return __builtin_bit_cast(DDouble, d64);
#else
        DDoubleT dt;
        dt.u = d64;
        return dt.d;
#endif
    }
    static D_FORCE_INLINE DUInt32 float_to_uint32(DFloat f)
    {
#if defined(__GNUC__) || defined(__clang__)
        DUInt32 u;
        __builtin_memcpy(&u, &f, sizeof(u));
        return u;
#elif defined(_MSC_VER) && (_MSC_VER >= 1926)
        return __builtin_bit_cast(DUInt32, f);
#else
        DFloatT ft;
        ft.f = f;
        return ft.u;
#endif
    }
    static D_FORCE_INLINE DFloat uint32_to_float(DUInt32 d32)
    {
#if defined(__GNUC__) || defined(__clang__)
        DFloat f;
        __builtin_memcpy(&f, &d32, sizeof(f));
        return f;
#elif defined(_MSC_VER) && (_MSC_VER >= 1926)
        return __builtin_bit_cast(DFloat, d32);
#else
        DFloatT ft;
        ft.u = d32;
        return ft.f;
#endif
    }

    D_DISALLOW_ALL_DEFAULT(DFloatKit)
};

// 使用两个整数来模拟浮点数
class DAPI DDiyFloat
{
public:
    // 64位有效数字，32位指数
    static const int kSignificandSize = 64;

    // 构造函数
    DDiyFloat() : f_(0), e_(0) {}
    DDiyFloat(const DUInt64 significand, const DInt32 exponent) : f_(significand), e_(exponent) {}

    // 减法，必须指数相等，有效数字相减
    void Subtract(const DDiyFloat& other)
    {
        DAssert(e_ == other.e_);
        DAssert(f_ >= other.f_);
        f_ -= other.f_;
    }

    // 指数相等，有效数字相减，结果没有标准化
    static DDiyFloat Minus(const DDiyFloat& a, const DDiyFloat& b)
    {
        DDiyFloat result = a;
        result.Subtract(b);
        return result;
    }

    // 64x64 -> 128 位乘法并按 bit 63 舍入取高 64 位。
    // 64 位平台直接走硬件 128 位乘法 (__uint128_t / _umul128 / __umulh), 与 32 位便携路径逐位恒等。
    void Multiply(const DDiyFloat& other)
    {
#if defined(__SIZEOF_INT128__)
        const __uint128_t p = static_cast<__uint128_t>(f_) * static_cast<__uint128_t>(other.f_);
        e_ += other.e_ + 64;
        f_ = static_cast<DUInt64>((p >> 64) + ((p >> 63) & 1U));
#elif defined(_MSC_VER) && !defined(__clang__) && defined(_M_X64)
        unsigned __int64 hi = 0;
        const unsigned __int64 lo = _umul128(f_, other.f_, &hi);
        e_ += other.e_ + 64;
        f_ = static_cast<DUInt64>(hi + (lo >> 63));
#elif defined(_MSC_VER) && !defined(__clang__) && defined(_M_ARM64)
        const unsigned __int64 lo = f_ * other.f_;
        const unsigned __int64 hi = __umulh(f_, other.f_);
        e_ += other.e_ + 64;
        f_ = static_cast<DUInt64>(hi + (lo >> 63));
#else
        const DUInt64 kM32 = 0xFFFFFFFFU;
        const DUInt64 a = f_ >> 32;
        const DUInt64 b = f_ & kM32;
        const DUInt64 c = other.f_ >> 32;
        const DUInt64 d = other.f_ & kM32;
        const DUInt64 ac = a * c;
        const DUInt64 bc = b * c;
        const DUInt64 ad = a * d;
        const DUInt64 bd = b * d;
        // By adding 1U << 31 to tmp we round the final result.
        // Halfway cases will be rounded up.
        const DUInt64 tmp = (bd >> 32) + (ad & kM32) + (bc & kM32) + (1U << 31);
        e_ += other.e_ + 64;
        f_ = ac + (ad >> 32) + (bc >> 32) + (tmp >> 32);
#endif
    }

    static DDiyFloat Times(const DDiyFloat& a, const DDiyFloat& b)
    {
        DDiyFloat result = a;
        result.Multiply(b);
        return result;
    }

    // 标准化 (硬件前导零计数一步到位, 保留便携循环回退; f_==0 安全无操作返回)
    void Normalize()
    {
        if (f_ == 0) return;
#if defined(__GNUC__) || defined(__clang__)
        const DInt32 lz = __builtin_clzll(f_);
        f_ <<= lz;
        e_ -= lz;
#elif defined(_MSC_VER) && !defined(__clang__) && (defined(_M_X64) || defined(_M_ARM64))
        unsigned long idx = 0;
        _BitScanReverse64(&idx, f_);
        const DInt32 lz = 63 - static_cast<DInt32>(idx);
        f_ <<= lz;
        e_ -= lz;
#else
        DUInt64 significand = f_;
        DInt32 exponent = e_;

        // This method is mainly called for normalizing boundaries.
        // In general, boundaries need to be shifted by 10 bits, and we optimize for this case.
        static const DUInt64 k10MSBits = D_MAKE_UINT64(0xFFC00000, 00000000);
        while ((significand & k10MSBits) == 0)
        {
            significand <<= 10;
            exponent -= 10;
        }

        static const DUInt64 kUint64MSB = D_MAKE_UINT64(0x80000000, 00000000);
        while ((significand & kUint64MSB) == 0)
        {
            significand <<= 1;
            exponent--;
        }

        f_ = significand;
        e_ = exponent;
#endif
    }

    static DDiyFloat Normalize(const DDiyFloat& a)
    {
        DDiyFloat result = a;
        result.Normalize();
        return result;
    }

    DUInt64 f() const
    {
        return f_;
    }
    DInt32 e() const
    {
        return e_;
    }

    void set_f(DUInt64 new_value)
    {
        f_ = new_value;
    }
    void set_e(DInt32 new_value)
    {
        e_ = new_value;
    }

private:
    DUInt64 f_;
    DInt32 e_;
};


class DAPI Double
{
public:
    static const DUInt64 kSignMask = D_MAKE_UINT64(0x80000000, 00000000);
    static const DUInt64 kExponentMask = D_MAKE_UINT64(0x7FF00000, 00000000);
    static const DUInt64 kSignificandMask = D_MAKE_UINT64(0x000FFFFF, FFFFFFFF);
    static const DUInt64 kHiddenBit = D_MAKE_UINT64(0x00100000, 00000000);
    static const DUInt64 kQuietNanBit = D_MAKE_UINT64(0x00080000, 00000000);
    static const int kPhysicalSignificandSize = 52;  // Excludes the hidden bit.
    static const int kSignificandSize = 53;
    static const int kExponentBias = 0x3FF + kPhysicalSignificandSize;
    static const int kMaxExponent = 0x7FF - kExponentBias;

    Double() : d64_(0) {}
    explicit Double(double d) : d64_(DFloatKit::double_to_uint64(d)) {}
    explicit Double(DUInt64 d64) : d64_(d64) {}
    explicit Double(DDiyFloat diy_fp) : d64_(DiyFpToUint64(diy_fp)) {}

    // The value encoded by this Double must be greater or equal to +0.0.
    // It must not be special (infinity, or NaN).
    DDiyFloat AsDiyFp() const
    {
        DAssert(Sign() > 0);
        DAssert(!IsSpecial());
        return DDiyFloat(Significand(), Exponent());
    }

    // The value encoded by this Double must be strictly greater than 0.
    DDiyFloat AsNormalizedDiyFp() const
    {
        DAssert(value() > 0.0);
        DDiyFloat res(Significand(), Exponent());
        res.Normalize();
        return res;
    }

    // Returns the double's bit as uint64.
    DUInt64 AsUint64() const
    {
        return d64_;
    }

    // Returns the next greater double. Returns +infinity on input +infinity.
    double NextDouble() const
    {
        if (d64_ == kInfinity) return Double(kInfinity).value();
        if (Sign() < 0 && Significand() == 0)
        {
            // -0.0
            return 0.0;
        }
        if (Sign() < 0)
        {
            return Double(d64_ - 1).value();
        }
        else
        {
            return Double(d64_ + 1).value();
        }
    }

    double PreviousDouble() const
    {
        if (d64_ == (kInfinity | kSignMask)) return -Infinity();
        if (Sign() < 0)
        {
            return Double(d64_ + 1).value();
        }
        else
        {
            if (Significand() == 0) return -0.0;
            return Double(d64_ - 1).value();
        }
    }

    int Exponent() const
    {
        if (IsDenormal()) return kDenormalExponent;

        DUInt64 d64 = AsUint64();
        int biased_e = static_cast<int>((d64 & kExponentMask) >> kPhysicalSignificandSize);
        return biased_e - kExponentBias;
    }

    DUInt64 Significand() const
    {
        DUInt64 d64 = AsUint64();
        DUInt64 significand = d64 & kSignificandMask;
        if (!IsDenormal())
        {
            return significand + kHiddenBit;
        }
        else
        {
            return significand;
        }
    }

    // Returns true if the double is a denormal.
    bool IsDenormal() const
    {
        DUInt64 d64 = AsUint64();
        return (d64 & kExponentMask) == 0;
    }

    // 只有 Nan Inf 为特殊值，非规格化数不是
    bool IsSpecial() const
    {
        DUInt64 d64 = AsUint64();
        return (d64 & kExponentMask) == kExponentMask;
    }

    bool IsNan() const
    {
        DUInt64 d64 = AsUint64();
        return ((d64 & kExponentMask) == kExponentMask) && ((d64 & kSignificandMask) != 0);
    }

    bool IsQuietNan() const
    {
        return IsNan() && ((AsUint64() & kQuietNanBit) != 0);
    }

    bool IsSignalingNan() const
    {
        return IsNan() && ((AsUint64() & kQuietNanBit) == 0);
    }


    bool IsInfinite() const
    {
        DUInt64 d64 = AsUint64();
        return ((d64 & kExponentMask) == kExponentMask) && ((d64 & kSignificandMask) == 0);
    }

    int Sign() const
    {
        DUInt64 d64 = AsUint64();
        return (d64 & kSignMask) == 0 ? 1 : -1;
    }

    // Precondition: the value encoded by this Double must be greater or equal
    // than +0.0.
    DDiyFloat UpperBoundary() const
    {
        DAssert(Sign() > 0);
        return DDiyFloat(Significand() * 2 + 1, Exponent() - 1);
    }

    // Computes the two boundaries of this.
    // The bigger boundary (m_plus) is normalized. The lower boundary has the same
    // exponent as m_plus.
    // Precondition: the value encoded by this Double must be greater than 0.
    void NormalizedBoundaries(DDiyFloat* out_m_minus, DDiyFloat* out_m_plus) const
    {
        DAssert(value() > 0.0);
        DDiyFloat v = this->AsDiyFp();
        DDiyFloat m_plus = DDiyFloat::Normalize(DDiyFloat((v.f() << 1) + 1, v.e() - 1));
        DDiyFloat m_minus;
        if (LowerBoundaryIsCloser())
        {
            m_minus = DDiyFloat((v.f() << 2) - 1, v.e() - 2);
        }
        else
        {
            m_minus = DDiyFloat((v.f() << 1) - 1, v.e() - 1);
        }
        m_minus.set_f(m_minus.f() << (m_minus.e() - m_plus.e()));
        m_minus.set_e(m_plus.e());
        *out_m_plus = m_plus;
        *out_m_minus = m_minus;
    }

    bool LowerBoundaryIsCloser() const
    {
        // The boundary is closer if the significand is of the form f == 2^p-1 then
        // the lower boundary is closer.
        // Think of v = 1000e10 and v- = 9999e9.
        // Then the boundary (== (v - v-)/2) is not just at a distance of 1e9 but
        // at a distance of 1e8.
        // The only exception is for the smallest normal: the largest denormal is
        // at the same distance as its successor.
        // Note: denormals have the same exponent as the smallest normals.
        bool physical_significand_is_zero = ((AsUint64() & kSignificandMask) == 0);
        return physical_significand_is_zero && (Exponent() != kDenormalExponent);
    }

    double value() const
    {
        return DFloatKit::uint64_to_double(d64_);
    }

    // Returns the significand size for a given order of magnitude.
    // If v = f*2^e with 2^p-1 <= f <= 2^p then p+e is v's order of magnitude.
    // This function returns the number of significant binary digits v will have
    // once it's encoded into a double. In almost all cases this is equal to
    // kSignificandSize. The only exceptions are denormals. They start with
    // leading zeroes and their effective significand-size is hence smaller.
    static int SignificandSizeForOrderOfMagnitude(int order)
    {
        if (order >= (kDenormalExponent + kSignificandSize))
        {
            return kSignificandSize;
        }
        if (order <= kDenormalExponent) return 0;
        return order - kDenormalExponent;
    }

    static double Infinity()
    {
        return Double(kInfinity).value();
    }

    static double NaN()
    {
        return Double(kNaN).value();
    }

    static DUInt64 DiyFpToUint64(DDiyFloat diy_fp)
    {
        DUInt64 significand = diy_fp.f();
        int exponent = diy_fp.e();
        while (significand > kHiddenBit + kSignificandMask)
        {
            significand >>= 1;
            exponent++;
        }
        if (exponent >= kMaxExponent)
        {
            return kInfinity;
        }
        if (exponent < kDenormalExponent)
        {
            return 0;
        }
        while (exponent > kDenormalExponent && (significand & kHiddenBit) == 0)
        {
            significand <<= 1;
            exponent--;
        }
        DUInt64 biased_exponent;
        if (exponent == kDenormalExponent && (significand & kHiddenBit) == 0)
        {
            biased_exponent = 0;
        }
        else
        {
            biased_exponent = static_cast<DUInt64>((DUInt64)exponent + kExponentBias);
        }
        return (significand & kSignificandMask) | (biased_exponent << kPhysicalSignificandSize);
    }

private:
    static const int kDenormalExponent = -kExponentBias + 1;
    static const DUInt64 kInfinity = D_MAKE_UINT64(0x7FF00000, 00000000);
    static const DUInt64 kNaN = D_MAKE_UINT64(0x7FF80000, 00000000);

    const DUInt64 d64_;

    D_DISALLOW_COPY_AND_ASSIGN(Double)
};


class DAPI Single
{
public:
    static const DUInt32 kSignMask = 0x80000000;
    static const DUInt32 kExponentMask = 0x7F800000;
    static const DUInt32 kSignificandMask = 0x007FFFFF;
    static const DUInt32 kHiddenBit = 0x00800000;
    static const DUInt32 kQuietNanBit = 0x00400000;
    static const int kPhysicalSignificandSize = 23;  // Excludes the hidden bit.
    static const int kSignificandSize = 24;

    Single() : d32_(0) {}
    explicit Single(float f) : d32_(DFloatKit::float_to_uint32(f)) {}
    explicit Single(DUInt32 d32) : d32_(d32) {}

    // The value encoded by this Single must be greater or equal to +0.0.
    // It must not be special (infinity, or NaN).
    DDiyFloat AsDiyFp() const
    {
        DAssert(Sign() > 0);
        DAssert(!IsSpecial());
        return DDiyFloat(Significand(), Exponent());
    }

    // Returns the single's bit as uint64.
    DUInt32 AsUint32() const
    {
        return d32_;
    }

    int Exponent() const
    {
        if (IsDenormal()) return kDenormalExponent;

        DUInt32 d32 = AsUint32();
        int biased_e = static_cast<int>((d32 & kExponentMask) >> kPhysicalSignificandSize);
        return biased_e - kExponentBias;
    }

    DUInt32 Significand() const
    {
        DUInt32 d32 = AsUint32();
        DUInt32 significand = d32 & kSignificandMask;
        if (!IsDenormal())
        {
            return significand + kHiddenBit;
        }
        else
        {
            return significand;
        }
    }

    // Returns true if the single is a denormal.
    bool IsDenormal() const
    {
        DUInt32 d32 = AsUint32();
        return (d32 & kExponentMask) == 0;
    }

    // We consider denormals not to be special.
    // Hence only Infinity and NaN are special.
    bool IsSpecial() const
    {
        DUInt32 d32 = AsUint32();
        return (d32 & kExponentMask) == kExponentMask;
    }

    bool IsNan() const
    {
        DUInt32 d32 = AsUint32();
        return ((d32 & kExponentMask) == kExponentMask) && ((d32 & kSignificandMask) != 0);
    }

    bool IsQuietNan() const
    {
        return IsNan() && ((AsUint32() & kQuietNanBit) != 0);
    }

    bool IsSignalingNan() const
    {
        return IsNan() && ((AsUint32() & kQuietNanBit) == 0);
    }


    bool IsInfinite() const
    {
        DUInt32 d32 = AsUint32();
        return ((d32 & kExponentMask) == kExponentMask) && ((d32 & kSignificandMask) == 0);
    }

    int Sign() const
    {
        DUInt32 d32 = AsUint32();
        return (d32 & kSignMask) == 0 ? 1 : -1;
    }

    // Computes the two boundaries of this.
    // The bigger boundary (m_plus) is normalized. The lower boundary has the same
    // exponent as m_plus.
    // Precondition: the value encoded by this Single must be greater than 0.
    void NormalizedBoundaries(DDiyFloat* out_m_minus, DDiyFloat* out_m_plus) const
    {
        DAssert(value() > 0.0);
        DDiyFloat v = this->AsDiyFp();
        DDiyFloat m_plus = DDiyFloat::Normalize(DDiyFloat((v.f() << 1) + 1, v.e() - 1));
        DDiyFloat m_minus;
        if (LowerBoundaryIsCloser())
        {
            m_minus = DDiyFloat((v.f() << 2) - 1, v.e() - 2);
        }
        else
        {
            m_minus = DDiyFloat((v.f() << 1) - 1, v.e() - 1);
        }
        m_minus.set_f(m_minus.f() << (m_minus.e() - m_plus.e()));
        m_minus.set_e(m_plus.e());
        *out_m_plus = m_plus;
        *out_m_minus = m_minus;
    }

    // Precondition: the value encoded by this Single must be greater or equal
    // than +0.0.
    DDiyFloat UpperBoundary() const
    {
        DAssert(Sign() > 0);
        return DDiyFloat((DUInt64)Significand() * 2 + 1, Exponent() - 1);
    }

    bool LowerBoundaryIsCloser() const
    {
        // The boundary is closer if the significand is of the form f == 2^p-1 then
        // the lower boundary is closer.
        // Think of v = 1000e10 and v- = 9999e9.
        // Then the boundary (== (v - v-)/2) is not just at a distance of 1e9 but
        // at a distance of 1e8.
        // The only exception is for the smallest normal: the largest denormal is
        // at the same distance as its successor.
        // Note: denormals have the same exponent as the smallest normals.
        bool physical_significand_is_zero = ((AsUint32() & kSignificandMask) == 0);
        return physical_significand_is_zero && (Exponent() != kDenormalExponent);
    }

    float value() const
    {
        return DFloatKit::uint32_to_float(d32_);
    }

    static float Infinity()
    {
        return Single(kInfinity).value();
    }

    static float NaN()
    {
        return Single(kNaN).value();
    }

private:
    static const int kExponentBias = 0x7F + kPhysicalSignificandSize;
    static const int kDenormalExponent = -kExponentBias + 1;
    static const int kMaxExponent = 0xFF - kExponentBias;
    static const DUInt32 kInfinity = 0x7F800000;
    static const DUInt32 kNaN = 0x7FC00000;

    const DUInt32 d32_;

    D_DISALLOW_COPY_AND_ASSIGN(Single)
};


//float.h
#define D_FLT_RADIX 2

#define D_FLT_DIG 6
#define D_FLT_MANT_DIG 24
#define D_FLT_MAX_EXP 128
#define D_FLT_MAX_10_EXP 38
#define D_FLT_MIN_EXP (-125)
#define D_FLT_MIN_10_EXP (-37)
#define D_FLT_MAX 3.402823466e+38F
#define D_FLT_MIN 1.175494351e-38F
#define D_FLT_EPSILON 1.192092896e-07F

#define D_DBL_DIG 15
#define D_DBL_MANT_DIG 53
#define D_DBL_MAX_EXP 1024
#define D_DBL_MAX_10_EXP 308
#define D_DBL_MIN_EXP (-1021)
#define D_DBL_MIN_10_EXP (-307)
#define D_DBL_MAX 1.7976931348623158e+308
#define D_DBL_MIN 2.2250738585072014e-308
#define D_DBL_EPSILON 2.2204460492503131e-016

#define D_LDBL_DIG D_DBL_DIG
#define D_LDBL_MANT_DIG D_DBL_MANT_DIG
#define D_LDBL_MAX_EXP D_DBL_MAX_EXP
#define D_LDBL_MAX_10_EXP D_DBL_MAX_10_EXP
#define D_LDBL_MIN_EXP D_DBL_MIN_EXP
#define D_LDBL_MIN_10_EXP D_DBL_MIN_10_EXP
#define D_LDBL_MAX D_DBL_MAX
#define D_LDBL_MIN D_DBL_MIN
#define D_LDBL_EPSILON D_DBL_EPSILON


#define D_FLOAT_EQ(x, v) ((((v) - D_FLT_EPSILON) < (x)) && ((x) < ((v) + D_FLT_EPSILON)))
#define D_DOUBLE_EQ(x, v) ((((v) - D_DBL_EPSILON) < (x)) && ((x) < ((v) + D_DBL_EPSILON)))

#ifndef D_HUGE_ENUF
#define D_HUGE_ENUF 1e+300  // _HUGE_ENUF*_HUGE_ENUF must overflow
#endif
#define D_INFINITY ((float)(D_HUGE_ENUF * D_HUGE_ENUF))
#define D_HUGE_VAL ((double)D_INFINITY)

#define D_IS_HUGEVAL(x) (((x) == D_HUGE_VAL) || ((x) == -D_HUGE_VAL))
