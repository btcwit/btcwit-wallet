//
//  DMath.h
//
//  Created by BTCWit Contributors on 06/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//
//  Dream 自带数学库 — 覆盖 C99 <math.h> 主要 API + 常用工具 + 复数算术.
//  全部静态方法; 实现参考 fdlibm 思路 (不依赖 libm).
//
//  精度 (2026-09-25 实测: x86-64 上各随机采样 20-40 万点, 对照 glibc 的最大 ULP 距离; 不是逐位正确舍入):
//    - exp / atan / atan2 / log / log2 / sin / cos / tan: 1;  asin / acos / log10 / sinh / cosh: 2 (|x| > 709 时 3);
//      tanh: 3。sin / cos / tan 对任何有限的 x 都是这个精度, 零点附近 (x 近 k*pi/2) 也一样: |x| < 2^20 用四段
//      Cody-Waite 归约, 更大的用 Payne-Hanek (2/pi 取到小数点后 1200 多位)。
//    - pow: 走 exp(y*log(x)), log(x) 的 1 ulp 被 |y*log(x)| 放大 —— x∈[0.1, 100]、y∈[-50, 50] 上实测最大 161 ulp。
//  同一份代码各平台结果一致, 只有 arm64 上编译器把 a*b+c 合成 fma 时末位可能差 1。
//  需要严格 IEEE 语义的场合请勿依赖本类。
//
//  分组:
//    DMath::sin/cos/tan/asin/acos/atan/atan2 — 三角
//    DMath::cosh/sinh/tanh                   — 双曲
//    DMath::exp/log/log10/log2/pow/hypot     — 指数/对数
//    DMath::sqrt/fabs/ceil/floor             — 基础
//    DMath::frexp/ldexp                      — 浮点拆分/合成
//    DMath::Min/Max/Clamp/Sign/Lerp          — 工具
//    DMath::XorShift32                       — 快 PRNG (非加密)
//    DMath::div_round_up/round_up            — 整数除法上取整
//    DComplex                                — 复数 (struct + 静态方法)
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"


// ----------------------------------------------------------------------------
// DMath — C99 <math.h> 数学函数与分类套件的纯自包含 Dream 实现 + 工具.
//
// 全部静态, 零 libm / <math.h> 依赖 (R8 合规).
// 支持 IEEE-754 double (DDouble) 与 float (DFloat / *f 后缀) 全套函数及分类判断.
// ----------------------------------------------------------------------------
class DAPI DMath
{
private:
    static D_FORCE_INLINE DUInt64 _d2u64(DDouble x) noexcept
    {
#if defined(__clang__) || (defined(__GNUC__) && __GNUC__ >= 11) || (defined(_MSC_VER) && _MSC_VER >= 1926)
        return __builtin_bit_cast(DUInt64, x);
#elif defined(__GNUC__)
        DUInt64 u = 0;
        __builtin_memcpy(&u, &x, sizeof(u));
        return u;
#else
        union
        {
            DDouble d;
            DUInt64 u;
        } v = { x };
        return v.u;
#endif
    }
    static D_FORCE_INLINE DDouble _u642d(DUInt64 u) noexcept
    {
#if defined(__clang__) || (defined(__GNUC__) && __GNUC__ >= 11) || (defined(_MSC_VER) && _MSC_VER >= 1926)
        return __builtin_bit_cast(DDouble, u);
#elif defined(__GNUC__)
        DDouble x = 0.0;
        __builtin_memcpy(&x, &u, sizeof(x));
        return x;
#else
        union
        {
            DUInt64 u;
            DDouble d;
        } v = { u };
        return v.d;
#endif
    }
    static D_FORCE_INLINE DUInt32 _f2u32(DFloat x) noexcept
    {
#if defined(__clang__) || (defined(__GNUC__) && __GNUC__ >= 11) || (defined(_MSC_VER) && _MSC_VER >= 1926)
        return __builtin_bit_cast(DUInt32, x);
#elif defined(__GNUC__)
        DUInt32 u = 0;
        __builtin_memcpy(&u, &x, sizeof(u));
        return u;
#else
        union
        {
            DFloat f;
            DUInt32 u;
        } v = { x };
        return v.u;
#endif
    }
    static D_FORCE_INLINE DFloat _u322f(DUInt32 u) noexcept
    {
#if defined(__clang__) || (defined(__GNUC__) && __GNUC__ >= 11) || (defined(_MSC_VER) && _MSC_VER >= 1926)
        return __builtin_bit_cast(DFloat, u);
#elif defined(__GNUC__)
        DFloat x = 0.0f;
        __builtin_memcpy(&x, &u, sizeof(x));
        return x;
#else
        union
        {
            DUInt32 u;
            DFloat f;
        } v = { u };
        return v.f;
#endif
    }

public:
    // --- IEEE-754 浮点分类与符号位操作 (inline, 纯位级, 零分支/零 libm) ---
    static D_FORCE_INLINE DBool isnan(DDouble x)
    {
        return (_d2u64(x) & D_MAKE_UINT64(0x7FFFFFFF, FFFFFFFF)) > D_MAKE_UINT64(0x7FF00000, 00000000);
    }
    static D_FORCE_INLINE DBool isnan(DFloat x)
    {
        return (_f2u32(x) & 0x7FFFFFFFu) > 0x7F800000u;
    }

    static D_FORCE_INLINE DBool isinf(DDouble x)
    {
        return (_d2u64(x) & D_MAKE_UINT64(0x7FFFFFFF, FFFFFFFF)) == D_MAKE_UINT64(0x7FF00000, 00000000);
    }
    static D_FORCE_INLINE DBool isinf(DFloat x)
    {
        return (_f2u32(x) & 0x7FFFFFFFu) == 0x7F800000u;
    }

    static D_FORCE_INLINE DBool isfinite(DDouble x)
    {
        return (_d2u64(x) & D_MAKE_UINT64(0x7FF00000, 00000000)) != D_MAKE_UINT64(0x7FF00000, 00000000);
    }
    static D_FORCE_INLINE DBool isfinite(DFloat x)
    {
        return (_f2u32(x) & 0x7F800000u) != 0x7F800000u;
    }

    static D_FORCE_INLINE DBool isnormal(DDouble x)
    {
        const DUInt64 expBits = _d2u64(x) & D_MAKE_UINT64(0x7FF00000, 00000000);
        return expBits != 0ULL && expBits != D_MAKE_UINT64(0x7FF00000, 00000000);
    }
    static D_FORCE_INLINE DBool isnormal(DFloat x)
    {
        const DUInt32 expBits = _f2u32(x) & 0x7F800000u;
        return expBits != 0u && expBits != 0x7F800000u;
    }

    static D_FORCE_INLINE DBool signbit(DDouble x)
    {
        return (_d2u64(x) >> 63) != 0;
    }
    static D_FORCE_INLINE DBool signbit(DFloat x)
    {
        return (_f2u32(x) >> 31) != 0;
    }

    static D_FORCE_INLINE DDouble copysign(DDouble x, DDouble y)
    {
        return _u642d((_d2u64(x) & D_MAKE_UINT64(0x7FFFFFFF, FFFFFFFF)) |
                      (_d2u64(y) & D_MAKE_UINT64(0x80000000, 00000000)));
    }
    static D_FORCE_INLINE DFloat copysign(DFloat x, DFloat y)
    {
        return _u322f((_f2u32(x) & 0x7FFFFFFFu) | (_f2u32(y) & 0x80000000u));
    }
    static D_FORCE_INLINE DFloat copysignf(DFloat x, DFloat y)
    {
        return copysign(x, y);
    }

    static D_FORCE_INLINE DFloat fabsf(DFloat x)
    {
        return _u322f(_f2u32(x) & 0x7FFFFFFFu);
    }

    static D_FORCE_INLINE DDouble fmin(DDouble x, DDouble y)
    {
        if (isnan(x)) return y;
        if (isnan(y)) return x;
        if (x == y) return signbit(x) ? x : y;
        return (x < y) ? x : y;
    }
    static D_FORCE_INLINE DFloat fminf(DFloat x, DFloat y)
    {
        if (isnan(x)) return y;
        if (isnan(y)) return x;
        if (x == y) return signbit(x) ? x : y;
        return (x < y) ? x : y;
    }

    static D_FORCE_INLINE DDouble fmax(DDouble x, DDouble y)
    {
        if (isnan(x)) return y;
        if (isnan(y)) return x;
        if (x == y) return signbit(x) ? y : x;
        return (x > y) ? x : y;
    }
    static D_FORCE_INLINE DFloat fmaxf(DFloat x, DFloat y)
    {
        if (isnan(x)) return y;
        if (isnan(y)) return x;
        if (x == y) return signbit(x) ? y : x;
        return (x > y) ? x : y;
    }

    static D_FORCE_INLINE DDouble fdim(DDouble x, DDouble y)
    {
        if (isnan(x)) return x;
        if (isnan(y)) return y;
        return (x > y) ? (x - y) : 0.0;
    }
    static D_FORCE_INLINE DFloat fdimf(DFloat x, DFloat y)
    {
        if (isnan(x)) return x;
        if (isnan(y)) return y;
        return (x > y) ? (x - y) : 0.0f;
    }

    // --- 三角函数 ---
    // 弧度制, 与 C99 一致. NaN / Inf 走 IEEE-754 行为.
    static DDouble sin(DDouble dv);  // sin(x), x 为弧度
    static DDouble cos(DDouble dv);  // cos(x)
    static DDouble tan(DDouble x);   // tan(x); 没有哪个 double 恰好是 π/2, 最接近的那个得 1.633e16 (不是 Inf)
    static DDouble acos(DDouble x);  // arccos, |x|>1 返 NaN
    static DDouble asin(DDouble x);  // arcsin, |x|>1 返 NaN
    static DDouble atan(DDouble x);  // arctan, 全 R 都有定义

    // 二参 arctan, 返 [-π, π]. 用 atan2(y, x) 取代 atan(y/x) 可避免 x=0 / 象限歧义.
    // 例: atan2(1, 0) = π/2, atan2(-1, -1) = -3π/4
    static DDouble atan2(DDouble y, DDouble x);
    // 绝对值. |x|. NaN → NaN.
    static DDouble fabs(DDouble dv);
    // √x. x<0 返 NaN. 硬件 sqrtsd/fsqrt (IEEE 正确舍入), 无硬件目标回退 subnormal-safe Newton.
    static DDouble sqrt(DDouble dv);
    static DDouble cbrt(DDouble x);  // 立方根 x^(1/3), 含负数与次正规数
    // x^y. 含特殊值 (0^0=1, 1^Inf=1, etc.) 按 C99 §7.12.7.4 行为.
    static DDouble pow(DDouble dv, DDouble dy);

    // --- 双曲与反双曲函数 ---
    static DDouble cosh(DDouble x);   // (e^x + e^-x) / 2
    static DDouble sinh(DDouble x);   // (e^x - e^-x) / 2
    static DDouble tanh(DDouble x);   // sinh/cosh
    static DDouble asinh(DDouble x);  // ln(x + sqrt(x^2 + 1))
    static DDouble acosh(DDouble x);  // ln(x + sqrt(x^2 - 1)), x < 1 返 NaN
    static DDouble atanh(DDouble x);  // 0.5 * ln((1+x)/(1-x)), |x| > 1 返 NaN, ±1 返 ±Inf

    // --- 指数 / 对数族 ---
    static DDouble exp(DDouble x);    // e^x
    static DDouble expm1(DDouble x);  // e^x - 1, 小 |x| 无抵消损失
    static DDouble log(DDouble x);    // ln(x), x<=0 返 -Inf / NaN
    static DDouble log10(DDouble x);  // log_10(x), C99 §7.12.6.10
    static DDouble log2(DDouble x);   // log_2(x), C99 §7.12.6.11
    static DDouble log1p(DDouble x);  // ln(1 + x), 小 |x| 无抵消损失
    // sqrt(x² + y²), 但避免中间值溢出 (大数平方会 Inf, hypot 重排避免).
    static DDouble hypot(DDouble x, DDouble y);  // sqrt(x*x + y*y), C99 §7.12.7.3

    // --- 误差函数与 Gamma 函数 (C99 §7.12.8) ---
    static DDouble erf(DDouble x);
    static DDouble erfc(DDouble x);
    static DDouble lgamma(DDouble x);
    static DDouble tgamma(DDouble x);

    // --- 浮点拆分 / 合成 / 邻接值 / FMA ---
    static DDouble frexp(DDouble x, int* exp);
    static DFloat frexpf(DFloat x, int* exp);
    static DDouble ldexp(DDouble x, int exp);  // x * 2^exp
    static DFloat ldexpf(DFloat x, int exp);
    static DDouble scalbn(DDouble x, int n);
    static DFloat scalbnf(DFloat x, int n);
    static DDouble modf(DDouble x, DDouble* iptr);
    static DFloat modff(DFloat x, DFloat* iptr);
    static DDouble nextafter(DDouble x, DDouble y);
    static DFloat nextafterf(DFloat x, DFloat y);
    static DDouble fma(DDouble x, DDouble y, DDouble z);
    static DFloat fmaf(DFloat x, DFloat y, DFloat z);

    // --- 取整与余数 (C99 §7.12.9 / §7.12.10) ---
    static DDouble ceil(DDouble x);
    static DDouble floor(DDouble x);
    static DDouble trunc(DDouble x);
    static DDouble round(DDouble x);
    static long lround(DDouble x);
    static DInt64 llround(DDouble x);
    static DDouble rint(DDouble x);
    static DDouble fmod(DDouble x, DDouble y);
    static DDouble remainder(DDouble x, DDouble y);

    // --- 单精度 (float / *f) 包装套件 ---
    static DFloat sinf(DFloat x);
    static DFloat cosf(DFloat x);
    static DFloat tanf(DFloat x);
    static DFloat asinf(DFloat x);
    static DFloat acosf(DFloat x);
    static DFloat atanf(DFloat x);
    static DFloat atan2f(DFloat y, DFloat x);
    static DFloat sinhf(DFloat x);
    static DFloat coshf(DFloat x);
    static DFloat tanhf(DFloat x);
    static DFloat asinhf(DFloat x);
    static DFloat acoshf(DFloat x);
    static DFloat atanhf(DFloat x);
    static DFloat expf(DFloat x);
    static DFloat expm1f(DFloat x);
    static DFloat logf(DFloat x);
    static DFloat log10f(DFloat x);
    static DFloat log2f(DFloat x);
    static DFloat log1pf(DFloat x);
    static DFloat powf(DFloat x, DFloat y);
    static DFloat sqrtf(DFloat x);
    static DFloat cbrtf(DFloat x);
    static DFloat hypotf(DFloat x, DFloat y);
    static DFloat ceilf(DFloat x);
    static DFloat floorf(DFloat x);
    static DFloat truncf(DFloat x);
    static DFloat roundf(DFloat x);
    static long lroundf(DFloat x);
    static DInt64 llroundf(DFloat x);
    static DFloat rintf(DFloat x);
    static DFloat fmodf(DFloat x, DFloat y);
    static DFloat remainderf(DFloat x, DFloat y);
    static DFloat erff(DFloat x);
    static DFloat erfcf(DFloat x);
    static DFloat lgammaf(DFloat x);
    static DFloat tgammaf(DFloat x);

public:
    // 角度 (度) → 弧度. n * π / 180.
    // 例: DMath::sin(DMath::N2Arc(90)) == 1.0
    static DDouble N2Arc(DDouble n);

public:
    // 向上取整除法: ⌈a/b⌉, 防溢出. b>0 必须 (b<=0 返 0).
    // 例: div_round_up(10, 3) = 4
    static DInt32 div_round_up(DInt32 a, DInt32 b);
    static DInt64 div_round_up(DInt64 a, DInt64 b);
    static DUInt64 div_round_up(DUInt64 a, DUInt64 b);
    // 把 a 向上对齐到 b 的倍数: ⌈a/b⌉ × b, 上溢时饱和而不产生 UB.
    // 例: round_up(13, 8) = 16
    static DInt32 round_up(DInt32 a, DInt32 b);
    static DInt64 round_up(DInt64 a, DInt64 b);
    static DUInt64 round_up(DUInt64 a, DUInt64 b);

    // ---- Generic min/max/clamp helpers (non-template, fixed types) ----
    static inline DInt32 Min(DInt32 a, DInt32 b)
    {
        return (a < b) ? a : b;
    }
    static inline DInt32 Max(DInt32 a, DInt32 b)
    {
        return (a > b) ? a : b;
    }
    static inline DUInt32 Min(DUInt32 a, DUInt32 b)
    {
        return (a < b) ? a : b;
    }
    static inline DUInt32 Max(DUInt32 a, DUInt32 b)
    {
        return (a > b) ? a : b;
    }
    static inline DInt64 Min(DInt64 a, DInt64 b)
    {
        return (a < b) ? a : b;
    }
    static inline DInt64 Max(DInt64 a, DInt64 b)
    {
        return (a > b) ? a : b;
    }
    static inline DUInt64 Min(DUInt64 a, DUInt64 b)
    {
        return (a < b) ? a : b;
    }
    static inline DUInt64 Max(DUInt64 a, DUInt64 b)
    {
        return (a > b) ? a : b;
    }
    static inline DDouble Min(DDouble a, DDouble b)
    {
        return fmin(a, b);
    }
    static inline DDouble Max(DDouble a, DDouble b)
    {
        return fmax(a, b);
    }

    // Clamp(v, lo, hi): 钳位到 [lo, hi] 区间. lo > hi 行为未定义 (caller 责任).
    static inline DInt32 Clamp(DInt32 v, DInt32 lo, DInt32 hi)
    {
        return v < lo ? lo : (v > hi ? hi : v);
    }
    static inline DUInt32 Clamp(DUInt32 v, DUInt32 lo, DUInt32 hi)
    {
        return v < lo ? lo : (v > hi ? hi : v);
    }
    static inline DInt64 Clamp(DInt64 v, DInt64 lo, DInt64 hi)
    {
        return v < lo ? lo : (v > hi ? hi : v);
    }
    static inline DDouble Clamp(DDouble v, DDouble lo, DDouble hi)
    {
        return v < lo ? lo : (v > hi ? hi : v);
    }

    // Sign: -1 / 0 / +1.
    static inline DInt32 Sign(DInt32 v)
    {
        return (v > 0) ? 1 : ((v < 0) ? -1 : 0);
    }
    static inline DInt32 Sign(DDouble v)
    {
        return (v > 0) ? 1 : ((v < 0) ? -1 : 0);
    }

    // Lerp: 线性插值 a + t*(b-a). t 通常 [0,1] 但不强制.
    static inline DDouble Lerp(DDouble a, DDouble b, DDouble t)
    {
        return a + t * (b - a);
    }

    // ---- xorshift32 PRNG: deterministic, fast, NOT crypto. ----
    // seed=0 → 用 1 (xorshift 不能从 0 开始). 调用方持有 state 并多次推进.
    // 用途: hash 测试 / 模拟 / shuffle 种子. 安全场景必须用 DCSPRNG.
    static inline DUInt32 XorShift32(DUInt32* state)
    {
        DUInt32 x = *state ? *state : 1u;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        *state = x;
        return x;
    }

    D_DISALLOW_ALL_DEFAULT(DMath)
};

// C99 <complex.h> — 复数算术. Dream 用 struct + static 方法风格 (不引入
// C99 _Complex 扩展, 跟仓库 D-typed 风格一致).
//
// 用法:
//   DComplex z(3.0, 4.0);
//   DDouble r = DComplex::Abs(z);                // → 5.0
//   DComplex w = DComplex::Mul(z, DComplex(0, 1)); // 乘 i
struct DAPI DComplex
{
    DDouble re;
    DDouble im;

    DComplex() : re(0), im(0) {}
    DComplex(DDouble r) : re(r), im(0) {}
    DComplex(DDouble r, DDouble i) : re(r), im(i) {}

    // C99 §7.3 函数 (Dream 命名首字母大写)
    static DDouble Real(const DComplex& z);
    static DDouble Imag(const DComplex& z);
    static DDouble Abs(const DComplex& z);  // |z| = sqrt(re² + im²)
    static DDouble Arg(const DComplex& z);  // atan2(im, re)
    static DComplex Conj(const DComplex& z);
    static DComplex Add(const DComplex& a, const DComplex& b);
    static DComplex Sub(const DComplex& a, const DComplex& b);
    static DComplex Mul(const DComplex& a, const DComplex& b);
    static DComplex Div(const DComplex& a, const DComplex& b);
    static DComplex Exp(const DComplex& z);
    static DComplex Log(const DComplex& z);
    static DComplex Sqrt(const DComplex& z);
    static DComplex Pow(const DComplex& a, const DComplex& b);
    static DComplex Sin(const DComplex& z);
    static DComplex Cos(const DComplex& z);
};
