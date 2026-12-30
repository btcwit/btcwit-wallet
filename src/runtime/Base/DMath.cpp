//
//  DMath.cpp
//
//  Created by BTCWit Contributors on 06/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//
//  Pure bit/polynomial implementation; no libm/libc dependency.
//

#include "DMath.h"
#include "Base/DStdLib.h"
#include "Base/DFloatKit.h"

#if defined(_MSC_VER)
#include <intrin.h>
#endif
#if (defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))) || defined(__SSE2__)
#include <emmintrin.h>  // SSE2 sqrtsd (intrinsic 头, 非 CRT)
#endif
#if defined(__SSE4_1__)
#include <smmintrin.h>  // SSE4.1 roundsd / floorsd / ceilsd
#endif
#if defined(__FMA__)
#include <immintrin.h>  // FMA3 fmadd_sd / fmadd_ss
#endif
#if defined(__aarch64__) || defined(_M_ARM64)
#include <arm_neon.h>  // ARM64 NEON fsqrt / frint* / fma
#endif

#define D_MATH_PI 3.14159265358979323846
#define D_MATH_PI_2 1.57079632679489661923  // pi/2
#define D_MATH_PI_4 0.78539816339744830962  // pi/4
#define D_MATH_2_PI 0.63661977236758134308  // 2/pi
#define D_MATH_LN2 0.69314718055994530942
#define D_MATH_LOG2E 1.44269504088896340736
#define D_MATH_SQRT2 1.41421356237309504880

#define D_MATH_BITS_INF D_MAKE_UINT64(0x7FF00000, 00000000)
#define D_MATH_BITS_NAN D_MAKE_UINT64(0x7FF80000, 00000000)
#define D_MATH_BITS_EXP D_MAKE_UINT64(0x7FF00000, 00000000)
#define D_MATH_BITS_SIGN D_MAKE_UINT64(0x80000000, 00000000)
#define D_MATH_BITS_FRAC D_MAKE_UINT64(0x000FFFFF, FFFFFFFF)
#define D_MATH_BITS_NSGN D_MAKE_UINT64(0x7FFFFFFF, FFFFFFFF)
#define D_MATH_BITS_ONES D_MAKE_UINT64(0xFFFFFFFF, FFFFFFFF)

static inline DDouble d_inf()
{
    return DFloatKit::uint64_to_double(D_MATH_BITS_INF);
}
static inline DDouble d_ninf()
{
    return DFloatKit::uint64_to_double(D_MATH_BITS_INF | D_MATH_BITS_SIGN);
}
static inline DDouble d_nan()
{
    return DFloatKit::uint64_to_double(D_MATH_BITS_NAN);
}
static inline DFloat d_nanf()
{
    return DFloatKit::uint32_to_float(0x7FC00000u);
}

static D_FORCE_INLINE DInt32 _MathClz64(DUInt64 x)
{
#if defined(__GNUC__) || defined(__clang__)
    return __builtin_clzll(x);
#elif defined(_MSC_VER) && (defined(_M_X64) || defined(_M_ARM64))
    unsigned long idx = 0;
    _BitScanReverse64(&idx, x);
    return 63 - (DInt32)idx;
#else
    DInt32 n = 0;
    while ((x & D_MAKE_UINT64(0x80000000, 00000000)) == 0)
    {
        x <<= 1;
        ++n;
    }
    return n;
#endif
}


////////////////////////////////////////////////////////////
// fabs / floor / ceil / trunc / round / rint — SIMD fast path + pure IEEE-754 bit manipulation

DDouble DMath::fabs(DDouble dv)
{
    DUInt64 u = DFloatKit::double_to_uint64(dv);
    return DFloatKit::uint64_to_double(u & D_MATH_BITS_NSGN);
}

DDouble DMath::floor(DDouble x)
{
#if defined(__SSE4_1__)
    __m128d v = _mm_set_sd(x);
    return _mm_cvtsd_f64(_mm_floor_sd(v, v));
#elif defined(__aarch64__) || defined(_M_ARM64)
    return vget_lane_f64(vrndm_f64(vdup_n_f64(x)), 0);
#else
    DUInt64 u = DFloatKit::double_to_uint64(x);
    DInt32 e = (DInt32)((u >> 52) & 0x7FF) - 1023;

    if (e < 0)
    {
        if (u & D_MATH_BITS_SIGN) return ((u << 1) != 0) ? -1.0 : -0.0;
        return 0.0;
    }
    if (e >= 52)
    {
        return x;
    }

    DUInt64 mask = D_MATH_BITS_ONES >> (12 + e);
    if ((u & mask) == 0) return x;

    if (u & D_MATH_BITS_SIGN)
    {
        u += mask;
    }
    u &= ~mask;
    return DFloatKit::uint64_to_double(u);
#endif
}

DDouble DMath::ceil(DDouble x)
{
#if defined(__SSE4_1__)
    __m128d v = _mm_set_sd(x);
    return _mm_cvtsd_f64(_mm_ceil_sd(v, v));
#elif defined(__aarch64__) || defined(_M_ARM64)
    return vget_lane_f64(vrndp_f64(vdup_n_f64(x)), 0);
#else
    DUInt64 u = DFloatKit::double_to_uint64(x);
    DInt32 e = (DInt32)((u >> 52) & 0x7FF) - 1023;

    if (e < 0)
    {
        if (u & D_MATH_BITS_SIGN) return -0.0;
        return ((u << 1) != 0) ? 1.0 : 0.0;
    }
    if (e >= 52)
    {
        return x;
    }

    DUInt64 mask = D_MATH_BITS_ONES >> (12 + e);
    if ((u & mask) == 0) return x;

    if ((u & D_MATH_BITS_SIGN) == 0)
    {
        u += mask;
    }
    u &= ~mask;
    return DFloatKit::uint64_to_double(u);
#endif
}

DDouble DMath::trunc(DDouble x)
{
#if defined(__SSE4_1__)
    __m128d v = _mm_set_sd(x);
    return _mm_cvtsd_f64(_mm_round_sd(v, v, _MM_FROUND_TO_ZERO | _MM_FROUND_NO_EXC));
#elif defined(__aarch64__) || defined(_M_ARM64)
    return vget_lane_f64(vrnd_f64(vdup_n_f64(x)), 0);
#else
    DUInt64 u = DFloatKit::double_to_uint64(x);
    DInt32 e = (DInt32)((u >> 52) & 0x7FF) - 1023;
    if (e < 0)
    {
        return DFloatKit::uint64_to_double(u & D_MATH_BITS_SIGN);
    }
    if (e >= 52)
    {
        return x;
    }
    DUInt64 mask = D_MATH_BITS_ONES >> (12 + e);
    return DFloatKit::uint64_to_double(u & ~mask);
#endif
}

DDouble DMath::round(DDouble x)
{
#if defined(__aarch64__) || defined(_M_ARM64)
    return vget_lane_f64(vrnda_f64(vdup_n_f64(x)), 0);
#else
    DUInt64 u = DFloatKit::double_to_uint64(x);
    DInt32 e = (DInt32)((u >> 52) & 0x7FF) - 1023;
    if (e < -1)
    {
        return DFloatKit::uint64_to_double(u & D_MATH_BITS_SIGN);
    }
    if (e == -1)
    {
        return DFloatKit::uint64_to_double((u & D_MATH_BITS_SIGN) | D_MAKE_UINT64(0x3FF00000, 00000000));
    }
    if (e >= 52)
    {
        return x;
    }
    DUInt64 half = 1ULL << (51 - e);
    DUInt64 mask = D_MATH_BITS_ONES >> (12 + e);
    u += half;
    u &= ~mask;
    return DFloatKit::uint64_to_double(u);
#endif
}

DInt64 DMath::llround(DDouble x)
{
    DDouble r = DMath::round(x);
    if (DMath::isnan(r)) return 0;
    if (r >= 9223372036854775808.0) return D_INT64_MAX;
    if (r <= -9223372036854775808.0) return D_INT64_MIN;
    return (DInt64)r;
}

long DMath::lround(DDouble x)
{
    DInt64 v = DMath::llround(x);
    if (sizeof(long) == 4)
    {
        if (v > (DInt64)D_INT_MAX) return (long)D_INT_MAX;
        if (v < (DInt64)D_INT_MIN) return (long)D_INT_MIN;
    }
    return (long)v;
}

DDouble DMath::rint(DDouble x)
{
#if defined(__SSE4_1__)
    __m128d v = _mm_set_sd(x);
    return _mm_cvtsd_f64(_mm_round_sd(v, v, _MM_FROUND_TO_NEAREST_INT | _MM_FROUND_NO_EXC));
#elif defined(__aarch64__) || defined(_M_ARM64)
    return vget_lane_f64(vrndn_f64(vdup_n_f64(x)), 0);
#else
    DUInt64 u = DFloatKit::double_to_uint64(x);
    DInt32 e = (DInt32)((u >> 52) & 0x7FF) - 1023;
    if (e < -1)
    {
        return DFloatKit::uint64_to_double(u & D_MATH_BITS_SIGN);
    }
    if (e == -1)
    {
        if ((u & D_MATH_BITS_FRAC) == 0ULL)
        {
            return DFloatKit::uint64_to_double(u & D_MATH_BITS_SIGN);
        }
        return DFloatKit::uint64_to_double((u & D_MATH_BITS_SIGN) | D_MAKE_UINT64(0x3FF00000, 00000000));
    }
    if (e >= 52)
    {
        return x;
    }
    DUInt64 mask = D_MATH_BITS_ONES >> (12 + e);
    DUInt64 half = 1ULL << (51 - e);
    DUInt64 intLsb = 1ULL << (52 - e);
    DUInt64 rem = u & mask;
    u &= ~mask;
    if (rem > half || (rem == half && (u & intLsb) != 0ULL))
    {
        u += intLsb;
    }
    return DFloatKit::uint64_to_double(u);
#endif
}


////////////////////////////////////////////////////////////
// frexp / ldexp / scalbn / modf / nextafter — pure IEEE-754 bit manipulation

DDouble DMath::ldexp(DDouble x, int n)
{
    if (x == 0.0 || n == 0) return x;
    DUInt64 u = DFloatKit::double_to_uint64(x);
    DInt32 e = (DInt32)((u >> 52) & 0x7FF);
    if (e == 0x7FF) return x;  // Inf / NaN
    DInt64 n64 = n;
    if (e == 0)
    {
        DDouble sx = x * 18014398509481984.0;  // 2^54
        u = DFloatKit::double_to_uint64(sx);
        e = (DInt32)((u >> 52) & 0x7FF);
        n64 -= 54;
        x = sx;
        if (e == 0) return x;
    }
    DInt64 ne64 = (DInt64)e + n64;
    if (ne64 >= 0x7FF)
    {
        return (u & D_MATH_BITS_SIGN) ? d_ninf() : d_inf();
    }
    if (ne64 <= 0)
    {
        const DInt64 s64 = 1 - ne64;
        if (s64 >= 54) return (u & D_MATH_BITS_SIGN) ? -0.0 : 0.0;
        const DInt32 s = (DInt32)s64;
        DUInt64 m0 = (u & D_MATH_BITS_FRAC) | D_MAKE_UINT64(0x00100000, 00000000);
        DUInt64 res = m0 >> s;
        DUInt64 rem = m0 & ((1ULL << s) - 1);
        DUInt64 half = 1ULL << (s - 1);
        if (rem > half || (rem == half && (res & 1))) res += 1;
        DDouble r = DFloatKit::uint64_to_double(res);
        return (u & D_MATH_BITS_SIGN) ? -r : r;
    }
    u = (u & ~D_MATH_BITS_EXP) | ((DUInt64)ne64 << 52);
    return DFloatKit::uint64_to_double(u);
}

DFloat DMath::ldexpf(DFloat x, int n)
{
    if (x == 0.0f || n == 0 || !DMath::isfinite(x)) return x;
    int clamped = (n > 300) ? 300 : ((n < -300) ? -300 : n);
    // 24 位 float 在 double 中平移 [-300, 300] 指数全程处于 double 正规区且 0 舍入,
    // 单次转型回 float 即由硬件执行精确 IEEE-754 单次舍入 (含 float 次正规渐进下溢与 ±Inf 上溢)。
    return (DFloat)DMath::ldexp((DDouble)x, clamped);
}

DDouble DMath::scalbn(DDouble x, int n)
{
    return DMath::ldexp(x, n);
}

DFloat DMath::scalbnf(DFloat x, int n)
{
    return DMath::ldexpf(x, n);
}

DDouble DMath::frexp(DDouble x, int* exp)
{
    DUInt64 u = DFloatKit::double_to_uint64(x);
    DInt32 e = (DInt32)((u >> 52) & 0x7FF);
    if (e == 0)
    {
        if (x == 0.0)
        {
            if (exp) *exp = 0;
            return x;
        }
        DDouble sx = x * 18014398509481984.0;  // 2^54
        DUInt64 su = DFloatKit::double_to_uint64(sx);
        DInt32 se = (DInt32)((su >> 52) & 0x7FF);
        if (exp) *exp = se - 1022 - 54;
        su = (su & ~D_MATH_BITS_EXP) | D_MAKE_UINT64(0x3FE00000, 00000000);
        return DFloatKit::uint64_to_double(su);
    }
    if (e == 0x7FF)
    {
        if (exp) *exp = 0;
        return x;  // Inf / NaN
    }
    if (exp) *exp = e - 1022;
    u = (u & ~D_MATH_BITS_EXP) | D_MAKE_UINT64(0x3FE00000, 00000000);
    return DFloatKit::uint64_to_double(u);
}

DFloat DMath::frexpf(DFloat x, int* exp)
{
    DUInt32 u = DFloatKit::float_to_uint32(x);
    DInt32 e = (DInt32)((u >> 23) & 0xFFu);
    if (e == 0)
    {
        if (x == 0.0f)
        {
            if (exp) *exp = 0;
            return x;
        }
        DFloat sx = x * 16777216.0f;  // 2^24
        DUInt32 su = DFloatKit::float_to_uint32(sx);
        DInt32 se = (DInt32)((su >> 23) & 0xFFu);
        if (exp) *exp = se - 126 - 24;
        su = (su & ~0x7F800000u) | 0x3F000000u;
        return DFloatKit::uint32_to_float(su);
    }
    if (e == 0xFF)
    {
        if (exp) *exp = 0;
        return x;
    }
    if (exp) *exp = e - 126;
    u = (u & ~0x7F800000u) | 0x3F000000u;
    return DFloatKit::uint32_to_float(u);
}

DDouble DMath::modf(DDouble x, DDouble* iptr)
{
    if (DMath::isnan(x))
    {
        if (iptr) *iptr = x;
        return x;
    }
    if (DMath::isinf(x))
    {
        if (iptr) *iptr = x;
        return DMath::copysign(0.0, x);
    }
    DDouble i = DMath::trunc(x);
    if (iptr) *iptr = i;
    return DMath::copysign(x - i, x);
}

DFloat DMath::modff(DFloat x, DFloat* iptr)
{
    if (DMath::isnan(x))
    {
        if (iptr) *iptr = x;
        return x;
    }
    if (DMath::isinf(x))
    {
        if (iptr) *iptr = x;
        return DMath::copysignf(0.0f, x);
    }
    DFloat i = DMath::truncf(x);
    if (iptr) *iptr = i;
    return DMath::copysignf(x - i, x);
}

DDouble DMath::nextafter(DDouble x, DDouble y)
{
    if (DMath::isnan(x)) return x;
    if (DMath::isnan(y)) return y;
    if (x == y) return y;  // C99 §7.12.11.3: nextafter(+0.0, -0.0) == -0.0
    if (x == 0.0)
    {
        return DFloatKit::uint64_to_double((DFloatKit::double_to_uint64(y) & D_MATH_BITS_SIGN) | 1ULL);
    }
    DUInt64 ux = DFloatKit::double_to_uint64(x);
    if ((x > 0.0) ? (y > x) : (y < x))
        ++ux;
    else
        --ux;
    return DFloatKit::uint64_to_double(ux);
}

DFloat DMath::nextafterf(DFloat x, DFloat y)
{
    if (DMath::isnan(x)) return x;
    if (DMath::isnan(y)) return y;
    if (x == y) return y;
    if (x == 0.0f)
    {
        return DFloatKit::uint32_to_float((DFloatKit::float_to_uint32(y) & 0x80000000u) | 1u);
    }
    DUInt32 ux = DFloatKit::float_to_uint32(x);
    if ((x > 0.0f) ? (y > x) : (y < x))
        ++ux;
    else
        --ux;
    return DFloatKit::uint32_to_float(ux);
}


////////////////////////////////////////////////////////////
// sqrt — 硬件 sqrtsd/fsqrt 单指令 (IEEE-754 正确舍入), 无硬件目标回退次正规安全 Newton-Raphson

DDouble DMath::sqrt(DDouble dv)
{
    if (dv < 0.0) return d_nan();
    if (dv == 0.0) return dv;
    DUInt64 u = DFloatKit::double_to_uint64(dv);
    if ((u >> 52) == 0x7FF) return dv;  // Inf / NaN

#if (defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86)))
    __m128d v = _mm_set_sd(dv);
    return _mm_cvtsd_f64(_mm_sqrt_sd(v, v));
#elif defined(__x86_64__) || (defined(__i386__) && defined(__SSE2__))
    DDouble r;
    __asm__("sqrtsd %1, %0" : "=x"(r) : "x"(dv));
    return r;
#elif defined(__aarch64__)
    DDouble r;
    __asm__("fsqrt %d0, %d1" : "=w"(r) : "w"(dv));
    return r;
#elif defined(_M_ARM64)
    return vget_lane_f64(vsqrt_f64(vdup_n_f64(dv)), 0);
#else
    // 软件回退: 次正规数 (0 < dv < 2^-1022) 先乘 2^54 进入正规区再开方, 结果乘 2^-27.
    DDouble scale = 1.0;
    DInt32 expBits = (DInt32)((u >> 52) & 0x7FF);
    if (expBits == 0)
    {
        dv *= 18014398509481984.0;  // 2^54
        u = DFloatKit::double_to_uint64(dv);
        expBits = (DInt32)((u >> 52) & 0x7FF);
        scale = 1.0 / 134217728.0;  // 2^-27
    }
    DInt32 e = expBits - 1023;
    DInt32 he = e >> 1;
    DUInt64 init = ((DUInt64)(he + 1023) << 52) | ((u & D_MATH_BITS_FRAC) >> 1);
    DDouble y = DFloatKit::uint64_to_double(init);

    y = 0.5 * (y + dv / y);
    y = 0.5 * (y + dv / y);
    y = 0.5 * (y + dv / y);
    y = 0.5 * (y + dv / y);
    y = 0.5 * (y + dv / y);
    y = 0.5 * (y + dv / y);
    return y * scale;
#endif
}


////////////////////////////////////////////////////////////
// exp / expm1 / log / log1p

// ln2 拆成两段: hi 只留 33 位有效位 (0x3FE62E42FEF00000), 与 |k| < 2^20 相乘精确; lo = ln2 - hi (mpmath 算的)。
static const DDouble s_ln2Hi = 0.6931471804855391;
static const DDouble s_ln2Lo = 7.440617110012397e-11;

static inline DDouble _Expm1Kern(DDouble r)
{
    DDouble r2 = r * r;
    DDouble hxs = 0.5 * r2;
    return r +
           (hxs +
            r * r2 *
                (1.0 / 6.0 +
                 r * (1.0 / 24.0 +
                      r * (1.0 / 120.0 +
                           r * (1.0 / 720.0 +
                                r * (1.0 / 5040.0 + r * (1.0 / 40320.0 +
                                                         r * (1.0 / 362880.0 +
                                                              r * (1.0 / 3628800.0 +
                                                                   r * (1.0 / 39916800.0 +
                                                                        r * (1.0 / 479001600.0 +
                                                                             r * (1.0 / 6227020800.0 +
                                                                                  r * (1.0 / 87178291200.0)))))))))))));
}

DDouble DMath::exp(DDouble x)
{
    if (x != x) return x;  // NaN
    if (x > 710.0) return d_inf();
    if (x < -745.13) return 0.0;

    DDouble kf = floor(x * D_MATH_LOG2E + 0.5);
    DInt32 k = (DInt32)kf;
    DDouble r = (x - kf * s_ln2Hi) - kf * s_ln2Lo;

    DDouble er = 1.0 + _Expm1Kern(r);
    return ldexp(er, k);
}

DDouble DMath::expm1(DDouble x)
{
    if (DMath::isnan(x)) return x;
    if (x == 0.0) return x;  // 保 ±0.0
    if (x > 709.78271289338397) return d_inf();
    if (x < -38.0) return -1.0;

    DDouble ax = DMath::fabs(x);
    if (ax < 3.725290298461914e-09) return x;  // |x| < 2^-28: x^2/2 < 0.5 ulp, 保次正规与符号
    if (ax <= 0.34657359027997264)             // <= ln(2)/2
    {
        return _Expm1Kern(x);
    }
    if (x < 0.0)
    {
        // x < -ln(2)/2 时 e^x <= 1/sqrt(2) ≈ 0.7071, e^x - 1 无有效位抵消
        return DMath::exp(x) - 1.0;
    }

    DDouble kf = DMath::floor(x * D_MATH_LOG2E + 0.5);
    DInt32 k = (DInt32)kf;
    DDouble r = (x - kf * s_ln2Hi) - kf * s_ln2Lo;
    DDouble y = _Expm1Kern(r);  // e^r - 1
    if (k >= 54)
    {
        return DMath::ldexp(1.0 + y, k);
    }
    // 1 <= k <= 53: 2^k(1 + y) - 1 = 2^k((1 - 2^-k) + y), 1 - 2^-k >= 0.5 精确无抵消
    DDouble twomk = DMath::ldexp(1.0, -k);
    return DMath::ldexp((1.0 - twomk) + y, k);
}

DDouble DMath::log(DDouble x)
{
    if (x != x) return x;
    if (x < 0.0) return d_nan();
    if (x == 0.0) return d_ninf();
    DUInt64 u = DFloatKit::double_to_uint64(x);
    if ((u & D_MATH_BITS_EXP) == D_MATH_BITS_EXP) return x;  // Inf

    // x = 2^k * m, m in [1, 2)
    DInt32 k = (DInt32)((u >> 52) & 0x7FF) - 1023;
    if (k == -1023)
    {
        DDouble sx = x * 18014398509481984.0;  // 2^54
        u = DFloatKit::double_to_uint64(sx);
        k = (DInt32)((u >> 52) & 0x7FF) - 1023 - 54;
    }
    DUInt64 mu = (u & ~D_MATH_BITS_EXP) | D_MAKE_UINT64(0x3FF00000, 00000000);
    DDouble m = DFloatKit::uint64_to_double(mu);

    // 把 m 缩放到 [sqrt(0.5), sqrt(2)] 提升收敛
    if (m > D_MATH_SQRT2)
    {
        m *= 0.5;
        k++;
    }

    // 以前 log(m) = 2 atanh((m-1)/(m+1)) 的级数截在 y^13 (|y| <= 0.1716 时相对误差约 1e-12), 再把 k*ln2 整个加上去。
    // 现在: f = m - 1 精确 (Sterbenz), s = f / (2 + f), log(1 + f) = 2 atanh(s) = 2s + s R(s^2)。又因为 2s = f - s f,
    // 所以 log(1 + f) = f - (hfsq - s (hfsq + R)), hfsq = f^2 / 2 —— 主项 f 精确, 括号里只是小修正, 它的舍入误差是小数
    // 的小比例。R(z) = 2z/3 + 2z^2/5 + ... + 2z^10/21 (z = s^2 <= 0.0295, 截断相对 < 2^-60)。k*ln2 分 s_ln2Hi / s_ln2Lo
    // 两段加 (见 exp 上面)。
    DDouble f = m - 1.0;
    DDouble s = f / (2.0 + f);
    DDouble z = s * s;
    DDouble R =
        z * (2.0 / 3.0 +
             z * (2.0 / 5.0 +
                  z * (2.0 / 7.0 +
                       z * (2.0 / 9.0 +
                            z * (2.0 / 11.0 +
                                 z * (2.0 / 13.0 +
                                      z * (2.0 / 15.0 + z * (2.0 / 17.0 + z * (2.0 / 19.0 + z * (2.0 / 21.0))))))))));
    DDouble hfsq = 0.5 * f * f;
    DDouble dk = (DDouble)k;
    return dk * s_ln2Hi - ((hfsq - (s * (hfsq + R) + dk * s_ln2Lo)) - f);
}


////////////////////////////////////////////////////////////
// log10 / log2 — 走 log() 除常数. 比直接专用 algorithm 略损精度
// (1-2 ulp), 对 Dream 用例够用.

DDouble DMath::log10(DDouble x)
{
    // log10(x) = ln(x) / ln(10) = ln(x) * 0.43429448190325182765
    return DMath::log(x) * 0.43429448190325182765;
}

DDouble DMath::log2(DDouble x)
{
    // log2(x) = ln(x) / ln(2) = ln(x) * 1.4426950408889634074
    return DMath::log(x) * 1.4426950408889634074;
}

////////////////////////////////////////////////////////////
// hypot — sqrt(x*x + y*y), 防中间溢出: 先按 max 缩放再开方.
// C99 §7.12.7.3: NaN propagation + Inf 行为.

DDouble DMath::hypot(DDouble x, DDouble y)
{
    x = DMath::fabs(x);
    y = DMath::fabs(y);
    // Infinity dominates NaN for hypot; inf/inf must not enter the ratio.
    if (x == d_inf() || y == d_inf()) return d_inf();
    if (x != x || y != y) return d_nan();
    if (x < y)
    {
        DDouble t = x;
        x = y;
        y = t;
    }
    if (x == 0.0) return 0.0;
    DDouble r = y / x;
    return x * DMath::sqrt(1.0 + r * r);
}

////////////////////////////////////////////////////////////
// pow — 整数指数走快速幂确保精确，否则 exp(y*log(x))

DDouble DMath::pow(DDouble x, DDouble y)
{
    if (y == 0.0) return 1.0;
    if (x == 1.0) return 1.0;
    if (y == 1.0) return x;
    if (y != y || x != x) return d_nan();

    DDouble ax = fabs(x);
    if (fabs(y) == d_inf())
    {
        if (ax == 1.0) return 1.0;
        return ((ax > 1.0) == (y > 0.0)) ? d_inf() : 0.0;
    }
    DDouble fy = floor(y);
    DBool odd = fy == y && fabs(y) < 9007199254740992.0 && floor(y * 0.5) * 2.0 != y;
    DBool negative = (DFloatKit::double_to_uint64(x) >> 63) != 0 && odd;
    if (ax == d_inf() || ax == 0.0)
    {
        DDouble result = ((ax == d_inf()) == (y > 0.0)) ? d_inf() : 0.0;
        return negative ? -result : result;
    }

    // 整数 y 快速幂（精确）
    // 按 (尾数, 指数) 累乘、每步 frexp 归一 (Base review 2026-09-25 C5): 以前直接累乘 x^|y|, 负指数时先溢出成 Inf 再取
    // 倒数得 0 —— pow(2,-1024) / pow(10,-310) / pow(1e10,-31) 都是有限的 (次正规) 值却返回 0。frexp / ldexp 都是精确的,
    // 乘法次数不变, 精度与原来一样; 最后由 ldexp 负责上溢成 Inf / 下溢进次正规区并舍入。
    if (fy == y && y >= -1024.0 && y <= 1024.0)
    {
        DInt64 iy = (DInt64)y;
        DBool neg = false;
        if (iy < 0)
        {
            neg = true;
            iy = -iy;
        }
        int t = 0;
        DDouble m = 1.0;  // 结果 = m × 2^e
        DInt64 e = 0;
        DDouble b = frexp(x, &t);  // 底 = b × 2^be
        DInt64 be = t;
        while (iy > 0)
        {
            if (iy & 1)
            {
                m = frexp(m * b, &t);
                e += be + t;
            }
            iy >>= 1;
            if (iy)
            {
                b = frexp(b * b, &t);
                be = be * 2 + t;
            }
        }
        if (neg)
        {
            m = frexp(1.0 / m, &t);
            e = -e + t;
        }
        return ldexp(m, (int)e);  // |e| ≤ 1024 × 1075, 装得下 int
    }

    if (x < 0.0 && fy != y)
    {
        // 负底数 + 非整数指数 -> NaN
        return d_nan();
    }
    DDouble result = exp(y * log(ax));
    return negative ? -result : result;
}


////////////////////////////////////////////////////////////
// 三角函数: 先把 x 归约成 x = n * (pi/2) + y, |y| 不超过 pi/4 (多一点点也行), y 用高低两个 double (yh + yl) 表示;
// 再按 n mod 4 选 sin / cos 的核函数。以前是单常数归约 r = x - q * (pi/2 舍入到 double): pi/2 的舍入误差被 |q| 放大,
// 零点附近 (x 近 k*pi/2) 相对误差几十万到几百万 ulp, |x| 越大越糟, |x| >= 2^52 干脆返回 0。

// pi/2 分四段: 前三段只有 31 / 32 / 28 位有效位, 与 n < 2^20 相乘都精确; 第四段是余下部分舍入到 double,
// 四段之后的余量约 7.4e-49。都是 mpmath 3000 位算的。
static const DDouble kPio2_1 = 1.5707963267341256;      // 0x3FF921FB54400000
static const DDouble kPio2_2 = 6.077100506303966e-11;   // 0x3DD0B4611A600000
static const DDouble kPio2_3 = 2.0222662487111665e-21;  // 0x3BA3198A2E000000
static const DDouble kPio2_4 = 8.4784276603689e-32;     // 0x397B839A252049C1
static const DDouble kPio2Hi = 1.5707963267948966;      // pi/2 舍入到 double
static const DDouble kPio2Lo = 6.123233995736766e-17;   // pi/2 - kPio2Hi

// 2/pi 的二进制展开 (mpmath 3000 位算的), 前面补 64 个 0 位: 第 k 位 (k 从 0 数, 每个字最高位在前) 是小数点后第
// k - 63 位。Payne-Hanek 归约按 x 的指数从这里截 192 位; 最大的 double 用到第 1224 位 (第 38 个字)。
static const DUInt32 k2OverPiBits[40] = {
    0x00000000, 0x00000000, 0xA2F9836E, 0x4E441529, 0xFC2757D1, 0xF534DDC0, 0xDB629599, 0x3C439041,
    0xFE5163AB, 0xDEBBC561, 0xB7246E3A, 0x424DD2E0, 0x06492EEA, 0x09D1921C, 0xFE1DEB1C, 0xB129A73E,
    0xE88235F5, 0x2EBB4484, 0xE99C7026, 0xB45F7E41, 0x3991D639, 0x835339F4, 0x9C845F8B, 0xBDF9283B,
    0x1FF897FF, 0xDE05980F, 0xEF2F118B, 0x5A0A6D1F, 0x6D367ECF, 0x27CB09B7, 0x4F463F66, 0x9E5FEA2D,
    0x7527BAC7, 0xEBE5F17B, 0x3D0739F7, 0x8A5292EA, 0x6BFB5FB1, 0x1F8D5D08, 0x56033046, 0xFC7B6BAB,
};

// a 的高 26 位 (把尾数低 27 位清零); a 减去它精确, 剩下的不超过 27 位有效位。用位操作拆, 不用 Veltkamp 那种
// c = a * (2^27 + 1) 的拆法 —— 后者在允许把乘加合成 fma 的编译选项下会被改坏。
static inline DDouble _HiHalf(DDouble a)
{
    return DFloatKit::uint64_to_double(DFloatKit::double_to_uint64(a) & D_MAKE_UINT64(0xFFFFFFFF, F8000000));
}

// a * b = 返回值 + *err: 返回值是舍入后的积, *err 是它的舍入误差 (四个部分积里只有最后一个会舍入, 相对积小于 2^-100)
static inline DDouble _TwoProd(DDouble a, DDouble b, DDouble* err)
{
    const DDouble p = a * b;
    const DDouble ah = _HiHalf(a), al = a - ah;
    const DDouble bh = _HiHalf(b), bl = b - bh;
    *err = ((ah * bh - p) + ah * bl + al * bh) + al * bl;
    return p;
}

// a + b = 返回值 + *err, 精确 (不要求 |a| >= |b|)
static inline DDouble _TwoSum(DDouble a, DDouble b, DDouble* err)
{
    const DDouble s = a + b;
    const DDouble bb = s - a;
    *err = (a - (s - bb)) + (b - bb);
    return s;
}

// |x| < 2^20 的归约 (Cody-Waite, pi/2 分四段): n = round(x * 2/pi), y = x - n * pi/2, 每一步的舍入误差都拿回来。
// x - n * kPio2_1 精确 (积精确; n >= 1 时两数相差不到一半, Sterbenz); n * kPio2_2、n * kPio2_3 精确, 两次相减用
// TwoSum 拿回误差; 只有 n * kPio2_4 (约 2^-83) 与最后几个小量的加法会舍入 —— 结果的绝对误差在 2^-130 量级。
static DInt32 _RemPio2Medium(DDouble ax, DDouble* yh, DDouble* yl)
{
    const DDouble fn = DMath::floor(ax * D_MATH_2_PI + 0.5);
    const DDouble t1 = ax - fn * kPio2_1;
    DDouble e2, e3, lo;
    const DDouble s2 = _TwoSum(t1, -(fn * kPio2_2), &e2);
    const DDouble s3 = _TwoSum(s2, -(fn * kPio2_3), &e3);
    const DDouble tail = (e2 + e3) - fn * kPio2_4;
    *yh = _TwoSum(s3, tail, &lo);
    *yl = lo;
    return (DInt32)fn;
}

// |x| >= 2^20 的归约 (Payne-Hanek)。x = m * 2^e (m 是 53 位整数)。2/pi 的第 i 位对 x * 2/pi 的贡献是 m * 2^(e-i),
// e - i >= 2 时是 4 的倍数, 对 n mod 4 没影响 —— 所以只取 2/pi 从第 e-1 位起的 192 位 (记作整数 W):
// x * 2/pi ≡ m * W / 2^190 (mod 4)。积 P = m * W 的第 191、190 位就是 n mod 4, 往下 190 位是小数;
// 窗口后面的位合起来贡献不到 2^-137。离 pi/2 的整数倍最近的 double (6381956970095103 * 2^797) 余下约 2^-61,
// 小数前面最多 62 个 0, 后面还有 128 位, 取其中 64 位就够。
// 小数 >= 1/2 时进位: n + 1, 小数变成 (小数 - 1)。最后 y = 小数 * pi/2, 乘法按 hi + lo 做。
static DInt32 _RemPio2Large(DDouble ax, DDouble* yh, DDouble* yl)
{
    const DUInt64 u = DFloatKit::double_to_uint64(ax);
    const DInt32 e = (DInt32)(u >> 52) - 1075;  // ax = m * 2^e; ax >= 2^20 时 e >= -32
    const DUInt64 m = (u & D_MATH_BITS_FRAC) | D_MAKE_UINT64(0x00100000, 00000000);

    // 窗口: 2/pi 小数点后第 e-1 位起的 192 位 = 表里第 k0 = e - 1 + 63 位起。win[0] 是最低的 32 位。
    const DInt32 k0 = e + 62;
    const DInt32 w0 = k0 >> 5, sh = k0 & 31;
    DUInt32 win[6];
    for (DInt32 j = 0; j < 6; j++)
    {
        const DUInt32 a = k2OverPiBits[w0 + j];
        const DUInt32 b = k2OverPiBits[w0 + j + 1];
        win[5 - j] = sh ? ((a << sh) | (b >> (32 - sh))) : a;
    }

    // P = m * W, 32 位一段, r[0] 最低
    const DUInt32 mw[2] = { (DUInt32)m, (DUInt32)(m >> 32) };
    DUInt32 r[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
    for (DInt32 i = 0; i < 2; i++)
    {
        DUInt64 carry = 0;
        for (DInt32 j = 0; j < 6; j++)
        {
            const DUInt64 t = (DUInt64)mw[i] * win[j] + r[i + j] + carry;
            r[i + j] = (DUInt32)t;
            carry = t >> 32;
        }
        r[i + 6] = (DUInt32)carry;
    }

    DInt32 n = (DInt32)(r[5] >> 30);
    DUInt32 f[6] = { r[0], r[1], r[2], r[3], r[4], r[5] & 0x3FFFFFFFu };  // 190 位小数, f[0] 最低
    DBool negFrac = false;
    if (f[5] & 0x20000000u)  // 小数 >= 1/2: n 进一, 小数取 1 - f (190 位里的补码), 结果变号
    {
        n++;
        negFrac = true;
        DUInt32 c = 1;
        for (DInt32 i = 0; i < 6; i++)
        {
            const DUInt32 v = ~f[i] + c;
            c = (c != 0 && v == 0) ? 1u : 0u;
            f[i] = v;
        }
        f[5] &= 0x3FFFFFFFu;
    }

    DInt32 top = 5;
    while (top >= 0 && f[top] == 0)
        top--;
    if (top < 0)  // 小数恰好为 0: 没有 double 是 pi/2 的整数倍 (pi 是无理数), 走不到这里
    {
        *yh = 0.0;
        *yl = 0.0;
        return n;
    }
    DInt32 lz = 0;
    for (DUInt32 w = f[top]; (w & 0x80000000u) == 0; w <<= 1)
        lz++;
    DUInt64 v = ((DUInt64)f[top] << 32) | (top >= 1 ? f[top - 1] : 0u);
    const DUInt32 next = top >= 2 ? f[top - 2] : 0u;
    if (lz != 0) v = (v << lz) | (next >> (32 - lz));
    // v 的最高位是小数的第 32*top + 31 - lz 位: 小数 = v * 2^s (舍掉 v 后面的位, 相对不到 2^-63)
    const DInt32 s = 32 * top + 31 - lz - 63 - 190;
    const DDouble fh = DMath::ldexp((DDouble)(DInt64)(v >> 11), s + 11);  // 高 53 位, 精确
    const DDouble fl = DMath::ldexp((DDouble)(DInt64)(v & 0x7FF), s);     // 低 11 位, 精确

    // y = (fh + fl) * (kPio2Hi + kPio2Lo)
    DDouble pe;
    const DDouble p = _TwoProd(fh, kPio2Hi, &pe);
    const DDouble tail = pe + (fh * kPio2Lo + fl * kPio2Hi);
    DDouble h = p + tail;
    DDouble l = tail - (h - p);
    if (negFrac)
    {
        h = -h;
        l = -l;
    }
    *yh = h;
    *yl = l;
    return n;
}

// x - n * pi/2 = *yh + *yl, |*yh| 约不超过 pi/4; 返回 n (只有 n mod 4 有用)。调用方保证 x 有限且 |x| > pi/4。
static DInt32 _RemPio2(DDouble x, DDouble* yh, DDouble* yl)
{
    const DBool neg = (DFloatKit::double_to_uint64(x) >> 63) != 0;
    const DDouble ax = neg ? -x : x;
    DInt32 n = ax < 1048576.0 ? _RemPio2Medium(ax, yh, yl) : _RemPio2Large(ax, yh, yl);
    if (neg)
    {
        n = -n;
        *yh = -*yh;
        *yl = -*yl;
    }
    return n;
}

// sin(y + yl), |y| <= pi/4 (略超也行), yl 是 y 的低位。sin(y + yl) ≈ y + y^3 (S1 + y^2 S(y^2)) + yl (1 - y^2/2):
// 主项 y 精确, 其余是 |y|^3/6 量级的小修正, 先加好再加到 y 上 —— 小修正里的舍入误差只占结果的一小部分。
// Taylor 到 y^17 (|y| <= pi/4 时截断相对小于 2^-62)。*lo 收最后一次加法的舍入误差 (tan 要用)。
static DDouble _SinKern(DDouble y, DDouble yl, DDouble* lo)
{
    const DDouble z = y * y;
    const DDouble v = z * y;
    const DDouble r =
        1.0 / 120.0 +
        z * (-1.0 / 5040.0 +
             z * (1.0 / 362880.0 +
                  z * (-1.0 / 39916800.0 +
                       z * (1.0 / 6227020800.0 + z * (-1.0 / 1307674368000.0 + z * (1.0 / 355687428096000.0))))));
    const DDouble small = v * (-1.0 / 6.0 + z * r) + (yl - 0.5 * z * yl);
    const DDouble hi = y + small;
    *lo = small - (hi - y);
    return hi;
}

// cos(y + yl) ≈ 1 - y^2/2 + y^4 C(y^2) - y yl。y^2 按高低两半精确算 (zh + zl), zh/2 精确; 1 - zh/2 的舍入误差用
// Fast2Sum 精确拿回来 (zh/2 <= 0.31 < 1)。Taylor 到 y^18 (截断相对小于 2^-66)。*lo 同上。
static DDouble _CosKern(DDouble y, DDouble yl, DDouble* lo)
{
    const DDouble a = _HiHalf(y), b = y - a;
    const DDouble zh = y * y;
    const DDouble zl = ((a * a - zh) + 2.0 * a * b) + b * b;
    const DDouble hz = 0.5 * zh;
    const DDouble w = 1.0 - hz;
    const DDouble werr = (1.0 - w) - hz;  // w + werr = 1 - hz, 精确
    const DDouble z = zh;
    const DDouble r =
        z * z *
        (1.0 / 24.0 +
         z * (-1.0 / 720.0 +
              z * (1.0 / 40320.0 +
                   z * (-1.0 / 3628800.0 + z * (1.0 / 479001600.0 +
                                                z * (-1.0 / 87178291200.0 + z * (1.0 / 20922789888000.0 +
                                                                                 z * (-1.0 / 6402373705728000.0))))))));
    const DDouble small = werr + ((r - 0.5 * zl) - y * yl);
    const DDouble hi = w + small;
    *lo = small - (hi - w);
    return hi;
}

// (ah + al) / (bh + bl): q = ah / bh, 余数 ah - q * bh 用 TwoProd 精确算出来 ((ah - p) 两数相近, 精确), 再修正一步
static DDouble _DivDD(DDouble ah, DDouble al, DDouble bh, DDouble bl)
{
    const DDouble q = ah / bh;
    DDouble pe;
    const DDouble p = _TwoProd(q, bh, &pe);
    return q + ((((ah - p) - pe) + al) - q * bl) / bh;
}

DDouble DMath::sin(DDouble x)
{
    if (x != x) return x;
    const DUInt64 ab = DFloatKit::double_to_uint64(x) & D_MATH_BITS_NSGN;
    if (ab == D_MATH_BITS_INF) return d_nan();
    if (ab < D_MAKE_UINT64(0x3E400000, 00000000)) return x;  // |x| < 2^-27: x^3/6 不到半个 ulp; ±0 与次正规原样
    DDouble lo, yh, yl;
    if (ab <= D_MAKE_UINT64(0x3FE921FB, 54442D18)) return _SinKern(x, 0.0, &lo);  // |x| <= pi/4
    switch (_RemPio2(x, &yh, &yl) & 3)
    {
        case 0:
            return _SinKern(yh, yl, &lo);
        case 1:
            return _CosKern(yh, yl, &lo);
        case 2:
            return -_SinKern(yh, yl, &lo);
        default:
            return -_CosKern(yh, yl, &lo);
    }
}

DDouble DMath::cos(DDouble x)
{
    if (x != x) return x;
    const DUInt64 ab = DFloatKit::double_to_uint64(x) & D_MATH_BITS_NSGN;
    if (ab == D_MATH_BITS_INF) return d_nan();
    if (ab < D_MAKE_UINT64(0x3E400000, 00000000)) return 1.0;  // |x| < 2^-27: x^2/2 不到半个 ulp
    DDouble lo, yh, yl;
    if (ab <= D_MAKE_UINT64(0x3FE921FB, 54442D18)) return _CosKern(x, 0.0, &lo);
    switch (_RemPio2(x, &yh, &yl) & 3)
    {
        case 0:
            return _CosKern(yh, yl, &lo);
        case 1:
            return -_SinKern(yh, yl, &lo);
        case 2:
            return -_CosKern(yh, yl, &lo);
        default:
            return _SinKern(yh, yl, &lo);
    }
}

// tan = sin / cos (n 为奇数时 -cos / sin), 两个核都带着低位做双字除法 —— 以前是 sin(x) / cos(x) 各自舍入后再除,
// 又各做一遍归约。最接近 pi/2 的 double 得 1.633123935319537e16 (真值; 没有哪个 double 恰好是 pi/2, 所以不会是 Inf)。
DDouble DMath::tan(DDouble x)
{
    if (x != x) return x;
    const DUInt64 ab = DFloatKit::double_to_uint64(x) & D_MATH_BITS_NSGN;
    if (ab == D_MATH_BITS_INF) return d_nan();
    if (ab < D_MAKE_UINT64(0x3E400000, 00000000)) return x;  // |x| < 2^-27: x^3/3 不到半个 ulp
    DDouble yh = x, yl = 0.0;
    DInt32 n = 0;
    if (ab > D_MAKE_UINT64(0x3FE921FB, 54442D18)) n = _RemPio2(x, &yh, &yl);
    DDouble sl, cl;
    const DDouble sh = _SinKern(yh, yl, &sl);
    const DDouble ch = _CosKern(yh, yl, &cl);
    return (n & 1) ? -_DivDD(ch, cl, sh, sl) : _DivDD(sh, sl, ch, cl);
}


////////////////////////////////////////////////////////////
// 反三角

// atan 的查表归约: 以前在 [0, tan(pi/8)] 上用 Taylor 截在 t^15, 只有约 8 位有效
// 数字 (atan(0.4) 差 8.8e-9)。现在取离 |x| 最近的格点 c = k/32, atan(x) = atan(c) + atan(t), t = (x - c) / (1 + x c),
// |t| <= 1/64, atan(t) 的 Taylor 到 t^11 就远低于 2^-60; atan(c) 存成 hi + lo 两个 double。|x| > 1 时 c ≈ 1/|x|,
// atan(x) = (pi/2 - atan(c)) - atan(t), t = (1 - c x) / (x + c) —— 不先算 1/x (它的舍入会带进最多 0.64 ulp)。
// 表是 mpmath 100 位算的 (hi = 真值舍入到 double, lo = 余下部分舍入到 double)。
static const DDouble kAtanHi[33] = {
    0.0,
    0.031239833430268277,
    0.06241880999595735,
    0.09347678115858947,
    0.12435499454676144,
    0.15499674192394097,
    0.18534794999569476,
    0.21535769969773805,
    0.24497866312686414,
    0.2741674511196588,
    0.3028848683749714,
    0.3310960767041321,
    0.35877067027057225,
    0.38588266939807375,
    0.4124104415973873,
    0.43833655985795783,
    0.4636476090008061,
    0.48833395105640554,
    0.5123894603107377,
    0.5358112379604637,
    0.5585993153435624,
    0.5807563535676704,
    0.6022873461349642,
    0.6231993299340659,
    0.6435011087932844,
    0.6632029927060933,
    0.6823165548747481,
    0.7008544078844502,
    0.7188299996216245,
    0.7362574289814281,
    0.7531512809621944,
    0.7695264804056583,
    0.7853981633974483,
};
static const DDouble kAtanLo[33] = {
    0.0,
    -1.188442711587748e-18,
    -1.5490756308295046e-18,
    -6.2844725995420954e-18,
    -3.1253241424539383e-18,
    9.585415594114324e-18,
    4.180692268843079e-18,
    4.738160130078733e-19,
    1.0698755618734451e-17,
    8.261353575163773e-18,
    -1.1010827903001369e-17,
    -7.952610375793799e-18,
    -2.4623815582638635e-17,
    2.378822732491941e-17,
    -1.587652227770689e-17,
    -2.494277030626541e-17,
    2.2698777452961687e-17,
    -1.1373236189329585e-17,
    -2.5462781472855804e-17,
    -4.0637956834825575e-18,
    -5.4556305485916264e-18,
    -1.441464378193067e-17,
    2.950430737228402e-17,
    2.672403885140095e-17,
    1.5834785051444286e-17,
    -3.076054864429649e-17,
    6.943223671560008e-18,
    -1.987626234335816e-17,
    -2.1478388444456983e-17,
    3.473937648299457e-17,
    -2.4256934659182068e-17,
    -3.704991905602721e-17,
    3.061616997868383e-17,
};
// pi/2 - atan(k/32)
static const DDouble kAtanCoHi[33] = {
    1.5707963267948966, 1.5395564933646284, 1.5083775167989393, 1.477319545636307,  1.446441332248135,
    1.4157995848709557, 1.3854483767992019, 1.3554386270971586, 1.3258176636680326, 1.2966288756752378,
    1.2679114584199251, 1.2397002500907646, 1.2120256565243244, 1.1849136573968229, 1.1583858851975093,
    1.1324597669369387, 1.1071487177940904, 1.082462375738491,  1.0584068664841588, 1.034985088834433,
    1.0121970114513341, 0.9900399732272263, 0.9685089806599324, 0.9475969968608307, 0.9272952180016122,
    0.9075933340888034, 0.8884797719201485, 0.8699419189104465, 0.8519663271732721, 0.8345388978134685,
    0.8176450458327023, 0.8012698463892384, 0.7853981633974483,
};
static const DDouble kAtanCoLo[33] = {
    6.123233995736766e-17,  -6.594875455332831e-17,  -6.6075234508751206e-18, 8.139460036472421e-17,
    9.211323971545052e-17,  -5.937537809926233e-17,  1.540496457266753e-18,   5.247372713101959e-18,
    -8.824429373951136e-17, 5.297098638220389e-17,   7.224316786036903e-17,   -4.18373521293542e-17,
    3.034500430874847e-17,  -1.8067038598809578e-17, 2.1597711003816724e-17,  8.617511026363307e-17,
    9.40447137356638e-17,   7.260557614669724e-17,   8.669512143022346e-17,   -4.572616682166544e-17,
    6.668797050595929e-17,  -3.537531872321733e-17,  3.172803258508363e-17,   3.450830110596671e-17,
    4.5397554905923374e-17, -1.9029413860851504e-17, 5.428911628580765e-17,   -2.991370016178983e-17,
    -2.831157406069101e-17, 2.649296347437309e-17,   -2.553302784596593e-17,  -1.2740043449120782e-17,
    3.061616997868383e-17,
};

// atan(t) - t, |t| <= 1/64: t^3 起到 t^11 (截断 < t^13/13, 相对 t 小于 2^-70)
static DDouble _AtanTail(DDouble t)
{
    DDouble z = t * t;
    return t * z * (-1.0 / 3.0 + z * (1.0 / 5.0 + z * (-1.0 / 7.0 + z * (1.0 / 9.0 + z * (-1.0 / 11.0)))));
}

// atan(x), 0 <= x < 7/64 (直接级数, 到 x^19; 截断 < x^21/21, 相对 x 小于 2^-65)
static DDouble _AtanSmall(DDouble x)
{
    DDouble z = x * x;
    DDouble p =
        z * (-1.0 / 3.0 +
             z * (1.0 / 5.0 +
                  z * (-1.0 / 7.0 +
                       z * (1.0 / 9.0 +
                            z * (-1.0 / 11.0 +
                                 z * (1.0 / 13.0 + z * (-1.0 / 15.0 + z * (1.0 / 17.0 + z * (-1.0 / 19.0)))))))));
    return x + x * p;
}

DDouble DMath::atan(DDouble x)
{
    if (x != x) return x;
    const DBool neg = (DFloatKit::double_to_uint64(x) >> 63) != 0;
    const DDouble ax = neg ? -x : x;
    DDouble r;
    if (ax < 7.450580596923828e-09)  // 2^-27: x^2/3 < 2^-55, 舍入后就是 x (连同 ±0、次正规, 保号)
    {
        return x;
    }
    else if (ax < 0.109375)  // 7/64
    {
        r = _AtanSmall(ax);
    }
    else if (ax <= 1.0)
    {
        const int k = (int)(ax * 32.0 + 0.5);  // 4..32
        const DDouble c = (DDouble)k * 0.03125;
        const DDouble t = (ax - c) / (1.0 + ax * c);  // ax - c 精确 (Sterbenz: c 在 [ax/2, 2ax] 内)
        r = kAtanHi[k] + (kAtanLo[k] + (t + _AtanTail(t)));
    }
    else if (ax < 9.142857142857142)  // 64/7: 1/ax > 7/64
    {
        const int k = (int)(32.0 / ax + 0.5);  // 4..32
        const DDouble c = (DDouble)k * 0.03125;
        // t = (1 - c ax) / (ax + c)。c 只有 6 位有效位: ax 拆成高 26 位 + 低 27 位, c 乘两段都精确; c * axHi 离 1 不到
        // 1/7, 1 - c * axHi 也精确 —— 整个分子只舍一次。
        const DDouble axHi =
            DFloatKit::uint64_to_double(DFloatKit::double_to_uint64(ax) & D_MAKE_UINT64(0xFFFFFFFF, F8000000));
        const DDouble axLo = ax - axHi;
        const DDouble t = ((1.0 - c * axHi) - c * axLo) / (ax + c);
        r = kAtanCoHi[k] + (kAtanCoLo[k] - (t + _AtanTail(t)));
    }
    else  // 含 Inf: 1/Inf = 0, 结果 pi/2
    {
        r = kPio2Hi + (kPio2Lo - _AtanSmall(1.0 / ax));
    }
    return neg ? -r : r;
}

DDouble DMath::atan2(DDouble y, DDouble x)
{
    if (x != x || y != y) return d_nan();
    DBool negX = (DFloatKit::double_to_uint64(x) >> 63) != 0;
    DBool negY = (DFloatKit::double_to_uint64(y) >> 63) != 0;
    if (y == 0.0) return negX ? (negY ? -D_MATH_PI : D_MATH_PI) : y;
    if (x == 0.0) return negY ? -D_MATH_PI_2 : D_MATH_PI_2;
    if (fabs(y) == d_inf())
    {
        DDouble angle = fabs(x) == d_inf() ? (negX ? 3.0 * D_MATH_PI_4 : D_MATH_PI_4) : D_MATH_PI_2;
        return negY ? -angle : angle;
    }
    if (fabs(x) == d_inf())
    {
        DDouble angle = negX ? D_MATH_PI : 0.0;
        return negY ? -angle : angle;
    }
    if (x > 0.0) return atan(y / x);
    if (x < 0.0)
    {
        if (y >= 0.0) return atan(y / x) + D_MATH_PI;
        return atan(y / x) - D_MATH_PI;
    }
    if (y > 0.0) return D_MATH_PI_2;
    if (y < 0.0) return -D_MATH_PI_2;
    return 0.0;
}

DDouble DMath::asin(DDouble x)
{
    if (x != x) return x;
    if (x > 1.0 || x < -1.0) return d_nan();
    if (x == 1.0) return D_MATH_PI_2;
    if (x == -1.0) return -D_MATH_PI_2;
    // 1 - x^2 写成 (1 - x)(1 + x): |x| 趋近 1 时 1 - x*x 的抵消把 x*x 的舍入放大成大段相对误差;
    // |x| >= 0.5 时 1 - |x| 精确 (Sterbenz)。
    return atan(x / sqrt((1.0 - x) * (1.0 + x)));
}

DDouble DMath::acos(DDouble x)
{
    if (x != x) return x;
    if (x > 1.0 || x < -1.0) return d_nan();
    // acos(x) = 2 atan(sqrt((1 - x) / (1 + x))): 以前是 pi/2 - asin(x), x 趋近 1 时结果很小而两项都约 pi/2,
    // 抵消把 asin 的 1 ulp 放大成上千 ulp。x = -1 时 (1 - x) / (1 + x) = +Inf, atan 给 pi/2, 结果 pi。
    return 2.0 * atan(sqrt((1.0 - x) / (1.0 + x)));
}


////////////////////////////////////////////////////////////
// 双曲

// |x| 大到 e^|x| 溢出、但 e^|x| / 2 还没溢出 (到 ln(2·DBL_MAX) ≈ 710.4758) 时的 e^|x| / 2 (Base review 2026-09-25 C5):
// 以前 sinh(710) / cosh(710) 直接拿 exp(710) = Inf, 真值 1.117e308 是有限的。拆成 (e^(|x|/2) / 2) × e^(|x|/2), 中间不溢出。
static DDouble _HalfExpBig(DDouble ax)
{
    DDouble t = DMath::exp(ax * 0.5);
    return (0.5 * t) * t;
}

// sinh 的 Taylor, |x| < 1: x + x^3/3! + ... + x^21/21! (截断 < x^23/23!, 相对 x 小于 2^-74)。奇函数, ±0 与次正规原样。
static DDouble _SinhSmall(DDouble x)
{
    DDouble z = x * x;
    DDouble p =
        z * (1.0 / 6.0 +
             z * (1.0 / 120.0 +
                  z * (1.0 / 5040.0 +
                       z * (1.0 / 362880.0 +
                            z * (1.0 / 39916800.0 +
                                 z * (1.0 / 6227020800.0 + z * (1.0 / 1307674368000.0 +
                                                                z * (1.0 / 355687428096000.0 +
                                                                     z * (1.0 / 121645100408832000.0 +
                                                                          z * (1.0 / 51090942171709440000.0))))))))));
    return x + x * p;
}

DDouble DMath::sinh(DDouble x)
{
    if (x != x) return x;
    // |x| < 1 走级数: 以前 0.5 (e - 1/e) 在 |x| 很小时两项抵消 —— sinh(1e-20) 得 0、sinh(-0) 得 +0,
    // |x| 在 1e-8 附近也只剩几位有效数字。
    if (x < 1.0 && x > -1.0) return _SinhSmall(x);
    if (x > 709.0) return _HalfExpBig(x);
    if (x < -709.0) return -_HalfExpBig(-x);
    DDouble e = exp(x);
    return 0.5 * (e - 1.0 / e);
}

DDouble DMath::cosh(DDouble x)
{
    if (x != x) return x;
    if (x > 709.0 || x < -709.0) return _HalfExpBig(fabs(x));
    DDouble e = exp(x);
    return 0.5 * (e + 1.0 / e);
}

DDouble DMath::tanh(DDouble x)
{
    if (x != x) return x;
    if (x > 22.0) return 1.0;
    if (x < -22.0) return -1.0;
    if (x < 0.5 && x > -0.5)
    {
        // tanh = sinh / cosh, cosh = sqrt(1 + sinh^2): 以前 (e^2x - 1) / (e^2x + 1) 在 |x| 很小时分子抵消,
        // tanh(1e-20) 得 0、tanh(-0) 得 +0。这里两项都没有抵消, ±0 与次正规原样。
        DDouble s = _SinhSmall(x);
        return s / sqrt(1.0 + s * s);
    }
    DDouble e2 = exp(x + x);
    return (e2 - 1.0) / (e2 + 1.0);
}


////////////////////////////////////////////////////////////
// log1p / cbrt / 反双曲 / fmod / remainder / fma / erf / erfc / lgamma / tgamma

static inline DDouble _Log1pPoly(DDouble z)
{
    return z *
           (2.0 / 3.0 +
            z * (2.0 / 5.0 +
                 z * (2.0 / 7.0 +
                      z * (2.0 / 9.0 +
                           z * (2.0 / 11.0 +
                                z * (2.0 / 13.0 +
                                     z * (2.0 / 15.0 + z * (2.0 / 17.0 + z * (2.0 / 19.0 + z * (2.0 / 21.0))))))))));
}

DDouble DMath::log1p(DDouble x)
{
    if (DMath::isnan(x)) return x;
    if (x < -1.0) return d_nan();
    if (x == -1.0) return d_ninf();
    if (DMath::isinf(x)) return d_inf();

    DDouble ax = DMath::fabs(x);
    if (ax < 7.450580596923828e-09) return x;  // |x| < 2^-27: x^2/2 < 0.5 ulp, 保 ±0.0 与次正规
    if (ax < 0.2928932188134524)               // |x| < 1 - 1/sqrt(2): 直接对 x 展开, 零 1+x 舍入损失
    {
        DDouble s = x / (2.0 + x);
        DDouble R = _Log1pPoly(s * s);
        DDouble hfsq = 0.5 * x * x;
        return x - (hfsq - s * (hfsq + R));
    }
    if (x > 9007199254740992.0)  // x > 2^53: 1 + x == x
    {
        return DMath::log(x);
    }

    // 1 + x = u + corr 精确拆解 (_TwoSum 找回 1.0 + x 丢掉的低位)
    DDouble corr = 0.0;
    DDouble uVal = _TwoSum(1.0, x, &corr);
    DUInt64 u = DFloatKit::double_to_uint64(uVal);
    DInt32 k = (DInt32)((u >> 52) & 0x7FF) - 1023;
    DUInt64 mu = (u & ~D_MATH_BITS_EXP) | D_MAKE_UINT64(0x3FF00000, 00000000);
    DDouble m = DFloatKit::uint64_to_double(mu);
    if (m > D_MATH_SQRT2)
    {
        m *= 0.5;
        k++;
    }
    DDouble corrScaled = DMath::ldexp(corr, -k);
    DDouble f = m - 1.0;
    DDouble s = f / (2.0 + f);
    DDouble R = _Log1pPoly(s * s);
    DDouble hfsq = 0.5 * f * f;
    DDouble dk = (DDouble)k;
    return dk * s_ln2Hi - ((hfsq - (s * (hfsq + R) + (dk * s_ln2Lo + corrScaled / m))) - f);
}

DDouble DMath::cbrt(DDouble x)
{
    if (x == 0.0 || !DMath::isfinite(x)) return x;  // 保 ±0.0, ±Inf, NaN
    DBool neg = DMath::signbit(x);
    DDouble ax = neg ? -x : x;
    DDouble scale = 1.0;
    if (ax < 2.2250738585072014e-308)  // 次正规: 乘 2^54 进入正规区, 开立方后乘 2^-18
    {
        ax *= 18014398509481984.0;
        scale = 1.0 / 262144.0;
    }

    int e = 0;
    DDouble m = DMath::frexp(ax, &e);  // m in [0.5, 1.0)
    int q = (e >= 0) ? (e / 3) : ((e - 2) / 3);
    int r = e - 3 * q;                                                  // r in {0, 1, 2}
    DDouble mStar = (r == 0) ? m : ((r == 1) ? (2.0 * m) : (4.0 * m));  // mStar in [0.5, 4.0)

    // 二次初值 + 3 步 Halley 迭代 (立方收敛) + 末步 _TwoProd 高精度残差修正 (立方整数 0 ULP)
    DDouble y = 0.4926596205289695 + m * (0.6975704602079228 - 0.1915021616787190 * m);
    if (r == 1)
        y *= 1.2599210498948732;  // 2^(1/3)
    else if (r == 2)
        y *= 1.5874010519681994;  // 2^(2/3)

    for (DInt32 i = 0; i < 3; ++i)
    {
        DDouble y3 = y * y * y;
        y *= (y3 + 2.0 * mStar) / (2.0 * y3 + mStar);
    }

    DDouble y2Lo = 0.0, y3Lo = 0.0;
    DDouble y2Hi = _TwoProd(y, y, &y2Lo);
    DDouble y3Hi = _TwoProd(y2Hi, y, &y3Lo);
    DDouble rem = (mStar - y3Hi) - (y2Lo * y + y3Lo);
    y += rem / (3.0 * y2Hi);

    DDouble res = DMath::ldexp(y, q) * scale;
    return neg ? -res : res;
}

DDouble DMath::asinh(DDouble x)
{
    if (DMath::isnan(x) || DMath::isinf(x)) return x;
    DBool neg = DMath::signbit(x);
    DDouble ax = neg ? -x : x;
    if (ax < 7.450580596923828e-09) return x;  // |x| < 2^-27
    DDouble r;
    if (ax > 268435456.0)  // > 2^28: sqrt(x^2 + 1) == x, 防 x^2 溢出
    {
        r = DMath::log(ax) + D_MATH_LN2;
    }
    else if (ax > 2.0)
    {
        r = DMath::log(2.0 * ax + 1.0 / (DMath::sqrt(ax * ax + 1.0) + ax));
    }
    else
    {
        DDouble t = ax * ax;
        r = DMath::log1p(ax + t / (1.0 + DMath::sqrt(1.0 + t)));
    }
    return neg ? -r : r;
}

DDouble DMath::acosh(DDouble x)
{
    if (DMath::isnan(x)) return x;
    if (x < 1.0) return d_nan();
    if (x == 1.0) return 0.0;
    if (DMath::isinf(x)) return d_inf();
    if (x > 268435456.0)  // > 2^28: 防 x^2 溢出
    {
        return DMath::log(x) + D_MATH_LN2;
    }
    if (x > 2.0)
    {
        return DMath::log(2.0 * x - 1.0 / (x + DMath::sqrt(x * x - 1.0)));
    }
    DDouble t = x - 1.0;
    return DMath::log1p(t + DMath::sqrt(2.0 * t + t * t));
}

DDouble DMath::atanh(DDouble x)
{
    if (DMath::isnan(x)) return x;
    DBool neg = DMath::signbit(x);
    DDouble ax = neg ? -x : x;
    if (ax > 1.0) return d_nan();
    if (ax == 1.0) return neg ? d_ninf() : d_inf();
    if (ax < 7.450580596923828e-09) return x;
    DDouble r;
    if (ax < 0.5)
    {
        DDouble t = ax + ax;
        r = 0.5 * DMath::log1p(t + t * ax / (1.0 - ax));
    }
    else
    {
        r = 0.5 * DMath::log1p((ax + ax) / (1.0 - ax));
    }
    return neg ? -r : r;
}

// 精确二进制长除法取模 (0 ULP, 含任意大指数跨度与次正规数)
DDouble DMath::fmod(DDouble x, DDouble y)
{
    if (DMath::isnan(x) || DMath::isnan(y) || DMath::isinf(x) || y == 0.0)
    {
        return d_nan();
    }
    DBool signX = DMath::signbit(x);
    DDouble ax = DMath::fabs(x);
    DDouble ay = DMath::fabs(y);
    if (ax < ay) return x;  // 含 ax == 0.0 与 isinf(ay), 原样保符号
    if (ax == ay) return signX ? -0.0 : 0.0;

    DUInt64 ux = DFloatKit::double_to_uint64(ax);
    DUInt64 uy = DFloatKit::double_to_uint64(ay);
    DInt32 ex = (DInt32)((ux >> 52) & 0x7FF);
    DInt32 ey = (DInt32)((uy >> 52) & 0x7FF);
    DUInt64 mx = ux & D_MATH_BITS_FRAC;
    DUInt64 my = uy & D_MATH_BITS_FRAC;

    if (ex == 0)
    {
        DInt32 sh = _MathClz64(mx) - 11;
        mx <<= sh;
        ex = 1 - sh;
    }
    else
    {
        mx |= D_MAKE_UINT64(0x00100000, 00000000);
    }

    if (ey == 0)
    {
        DInt32 sh = _MathClz64(my) - 11;
        my <<= sh;
        ey = 1 - sh;
    }
    else
    {
        my |= D_MAKE_UINT64(0x00100000, 00000000);
    }

    while (ex > ey)
    {
        if (mx >= my)
        {
            mx -= my;
            if (mx == 0ULL) return signX ? -0.0 : 0.0;
        }
        if (mx < D_MAKE_UINT64(0x00100000, 00000000))
        {
            DInt32 lz = _MathClz64(mx) - 11;
            DInt32 step = (lz < (ex - ey)) ? lz : (ex - ey);
            mx <<= step;
            ex -= step;
        }
        else
        {
            mx <<= 1;
            --ex;
            mx -= my;
            if (mx == 0ULL) return signX ? -0.0 : 0.0;
        }
    }
    if (mx >= my)
    {
        mx -= my;
        if (mx == 0ULL) return signX ? -0.0 : 0.0;
    }

    DDouble res = DMath::ldexp((DDouble)mx, ex - 1075);
    return signX ? -res : res;
}

// IEEE-754 舍入到最近偶数商余数 (C99 §7.12.10.2, 0 ULP)
DDouble DMath::remainder(DDouble x, DDouble y)
{
    if (DMath::isnan(x) || DMath::isnan(y) || DMath::isinf(x) || y == 0.0)
    {
        return d_nan();
    }
    DBool signX = DMath::signbit(x);
    DDouble ax = DMath::fabs(x);
    DDouble ay = DMath::fabs(y);
    if (DMath::isinf(ay)) return x;

    // 先折算到 [0, 2*ay)
    if (ay <= 8.9884656743115795e+307)  // 0.5 * DBL_MAX
    {
        ax = DMath::fmod(ax, ay + ay);
    }
    if (ax == 0.0) return signX ? -0.0 : 0.0;

    if (ay < 4.450147717014403e-308)  // 2 * DBL_MIN: 用 2*ax 与 ay 比以免 0.5*ay 下溢丢位
    {
        if (ax + ax > ay)
        {
            ax -= ay;
            if (ax + ax >= ay) ax -= ay;
        }
    }
    else
    {
        DDouble ayHalf = 0.5 * ay;
        if (ax > ayHalf)
        {
            ax -= ay;
            if (ax >= ayHalf) ax -= ay;
        }
    }
    if (ax == 0.0) return signX ? -0.0 : 0.0;
    return signX ? -ax : ax;
}

[[maybe_unused]] static inline DDouble _NudgeToOdd(DDouble hi, DDouble lo)
{
    if (lo == 0.0) return hi;
    DUInt64 u = DFloatKit::double_to_uint64(hi);
    if ((u & 1ULL) != 0ULL) return hi;
    if (hi == 0.0)
    {
        return DFloatKit::uint64_to_double((DFloatKit::double_to_uint64(lo) & D_MATH_BITS_SIGN) | 1ULL);
    }
    if (DMath::signbit(hi) == DMath::signbit(lo))
        ++u;
    else
        --u;
    return DFloatKit::uint64_to_double(u);
}

// IEEE-754 精确单次舍入乘加 x*y + z (硬件 FMA 或 Boldo-Melquiond round-to-odd 软件精确算法)
DDouble DMath::fma(DDouble x, DDouble y, DDouble z)
{
#if defined(__FMA__)
    return _mm_cvtsd_f64(_mm_fmadd_sd(_mm_set_sd(x), _mm_set_sd(y), _mm_set_sd(z)));
#elif defined(__aarch64__)
    DDouble r;
    __asm__("fmadd %d0, %d1, %d2, %d3" : "=w"(r) : "w"(x), "w"(y), "w"(z));
    return r;
#elif defined(_M_ARM64)
    return vget_lane_f64(vfma_f64(vdup_n_f64(z), vdup_n_f64(x), vdup_n_f64(y)), 0);
#else
    if (DMath::isnan(x) || DMath::isnan(y)) return d_nan();
    if (DMath::isinf(x) || DMath::isinf(y))
    {
        if (x == 0.0 || y == 0.0) return d_nan();
        DDouble p = x * y;
        if (DMath::isnan(z)) return d_nan();
        if (DMath::isinf(z) && DMath::signbit(p) != DMath::signbit(z)) return d_nan();
        return p;
    }
    if (DMath::isnan(z) || DMath::isinf(z)) return z;
    if (x == 0.0 || y == 0.0)
    {
        DBool prodNeg = DMath::signbit(x) != DMath::signbit(y);
        if (z == 0.0) return (prodNeg && DMath::signbit(z)) ? -0.0 : 0.0;
        return z;
    }
    if (z == 0.0) return x * y;

    int ex = 0, ey = 0, ez = 0;
    DDouble mx = DMath::frexp(x, &ex);
    DDouble my = DMath::frexp(y, &ey);
    DDouble mz = DMath::frexp(z, &ez);
    int ep = ex + ey;

    if (ez - ep > 60) return z;

    DDouble pl = 0.0;
    DDouble ph = _TwoProd(mx, my, &pl);
    DDouble sz = (ep - ez > 110) ? DMath::copysign(DMath::ldexp(1.0, -108), z) : DMath::ldexp(mz, ez - ep);

    DDouble sl = 0.0, el = 0.0;
    DDouble sh = _TwoSum(ph, sz, &sl);
    DDouble eh = _TwoSum(sl, pl, &el);
    sh = _TwoSum(sh, eh, &eh);
    if (sh == 0.0 && eh == 0.0 && el == 0.0) return 0.0;
    eh = _TwoSum(eh, el, &el);

    int esh = 0;
    DMath::frexp(sh, &esh);
    int targetExp = esh + ep;
    if (targetExp >= -1021)
    {
        DDouble ehOdd = _NudgeToOdd(eh, el);
        return DMath::ldexp(sh + ehOdd, ep);
    }
    if (targetExp < -1076)
    {
        return DMath::copysign(0.0, sh);
    }

    // 次正规区: 对齐最低位到 2^(-1074 - ep), 单次舍入避免二次舍入误差
    DDouble magic = DMath::copysign(DMath::ldexp(1.0, -1021 - ep), sh);
    DDouble msl = 0.0, mel = 0.0;
    DDouble msh = _TwoSum(magic, sh, &msl);
    DDouble meh = _TwoSum(msl, eh, &mel);
    meh = _NudgeToOdd(meh, mel + el);
    DDouble sub = (msh + meh) - magic;
    return DMath::copysign(DMath::ldexp(DMath::fabs(sub), ep), sh);
#endif
}

DFloat DMath::fmaf(DFloat x, DFloat y, DFloat z)
{
#if defined(__FMA__)
    return _mm_cvtss_f32(_mm_fmadd_ss(_mm_set_ss(x), _mm_set_ss(y), _mm_set_ss(z)));
#elif defined(__aarch64__)
    DFloat r;
    __asm__("fmadd %s0, %s1, %s2, %s3" : "=w"(r) : "w"(x), "w"(y), "w"(z));
    return r;
#elif defined(_M_ARM64)
    return vget_lane_f32(vfma_f32(vdup_n_f32(z), vdup_n_f32(x), vdup_n_f32(y)), 0);
#else
    if (DMath::isnan(x) || DMath::isnan(y)) return d_nanf();
    if (DMath::isinf(x) || DMath::isinf(y))
    {
        if (x == 0.0f || y == 0.0f) return d_nanf();
        DFloat p = x * y;
        if (DMath::isnan(z)) return d_nanf();
        if (DMath::isinf(z) && DMath::signbit(p) != DMath::signbit(z)) return d_nanf();
        return p;
    }
    if (DMath::isnan(z) || DMath::isinf(z)) return z;
    if (x == 0.0f || y == 0.0f)
    {
        DBool prodNeg = DMath::signbit(x) != DMath::signbit(y);
        if (z == 0.0f) return (prodNeg && DMath::signbit(z)) ? -0.0f : 0.0f;
        return z;
    }
    // 两个 24-bit float 的乘积在 53-bit double 中 100% 精确 (48 bits <= 53 bits);
    // 用 _TwoSum + _NudgeToOdd 将余项折入奇最低位, 转型 float 时保证无双舍入!
    DDouble p = (DDouble)x * (DDouble)y;
    DDouble lo = 0.0;
    DDouble s = _TwoSum(p, (DDouble)z, &lo);
    return (DFloat)_NudgeToOdd(s, lo);
#endif
}

// ---- erf / erfc ----
// 2 / sqrt(pi) 与 1 / sqrt(pi)
static const DDouble kTwoOverSqrtPi = 1.12837916709551257390;
static const DDouble kOneOverSqrtPi = 0.56418958354775628695;

// x >= 1.4 时的 erfc(x): Laplace 连分式 K_{k=1..120} ((k/2) / x), 全正项无抵消;
// x^2 用 _TwoProd 拆为 x2Hi + x2Lo, 并拆成两半 exp(-0.5*x2Hi) 防过早下溢与平方舍入放大。
static DDouble _ErfcLargePos(DDouble ax)
{
    if (ax > 27.3) return 0.0;
    DDouble cf = 0.0;
    for (DInt32 k = 120; k >= 1; --k)
    {
        cf = (0.5 * (DDouble)k) / (ax + cf);
    }
    DDouble x2Lo = 0.0;
    DDouble x2Hi = _TwoProd(ax, ax, &x2Lo);
    DDouble eh = DMath::exp(-0.5 * x2Hi);
    return (eh / (ax + cf)) * (eh * (kOneOverSqrtPi * (1.0 - x2Lo)));
}

// 0 <= ax < 1.4 时的 erf(ax): Kummer 全正项超几何级数 (2/sqrt(pi)) * exp(-ax^2) * ax * sum_{n>=0} (2*ax^2)^n / (2n+1)!!
static DDouble _ErfSmallPos(DDouble ax)
{
    if (ax < 3.725290298461914e-09)  // < 2^-28
    {
        return kTwoOverSqrtPi * ax;
    }
    DDouble x2Lo = 0.0;
    DDouble x2Hi = _TwoProd(ax, ax, &x2Lo);
    DDouble twoX2 = x2Hi + x2Hi;
    DDouble term = 1.0;
    DDouble sum = 1.0;
    for (DInt32 n = 1; n <= 36; ++n)
    {
        term *= twoX2 / (DDouble)(2 * n + 1);
        DDouble next = sum + term;
        if (next == sum) break;
        sum = next;
    }
    DDouble ex = DMath::exp(-x2Hi) * (1.0 - x2Lo);
    return (kTwoOverSqrtPi * ax) * (ex * sum);
}

DDouble DMath::erf(DDouble x)
{
    if (DMath::isnan(x)) return x;
    DBool neg = DMath::signbit(x);
    DDouble ax = neg ? -x : x;
    if (ax == 0.0) return x;  // 保 ±0.0
    if (ax >= 6.0) return neg ? -1.0 : 1.0;
    DDouble r = (ax < 1.4) ? _ErfSmallPos(ax) : (1.0 - _ErfcLargePos(ax));
    return neg ? -r : r;
}

DDouble DMath::erfc(DDouble x)
{
    if (DMath::isnan(x)) return x;
    if (DMath::isinf(x)) return DMath::signbit(x) ? 2.0 : 0.0;
    if (x == 0.0) return 1.0;
    if (x < 0.0)
    {
        DDouble ax = -x;
        if (ax >= 6.0) return 2.0;
        return (ax < 1.4) ? (1.0 + _ErfSmallPos(ax)) : (2.0 - _ErfcLargePos(ax));
    }
    return (x < 1.4) ? (1.0 - _ErfSmallPos(x)) : _ErfcLargePos(x);
}

// ---- lgamma / tgamma ----
// 双字精度 ln(x) (x > 0 正规数), 供 Stirling 级数消除 (z - 0.5)*ln(z) - z 在大 z 处的放大误差
static DVoid _LogDD(DDouble x, DDouble* outHi, DDouble* outLo)
{
    DUInt64 u = DFloatKit::double_to_uint64(x);
    DInt32 k = (DInt32)((u >> 52) & 0x7FF) - 1023;
    DUInt64 mu = (u & ~D_MATH_BITS_EXP) | D_MAKE_UINT64(0x3FF00000, 00000000);
    DDouble m = DFloatKit::uint64_to_double(mu);
    if (m > D_MATH_SQRT2)
    {
        m *= 0.5;
        k++;
    }
    DDouble f = m - 1.0;
    DDouble denom = 2.0 + f;
    DDouble sHi = f / denom;
    DDouble pe = 0.0;
    DDouble p = _TwoProd(sHi, denom, &pe);
    DDouble sLo = ((f - p) - pe) / denom;
    DDouble z = sHi * sHi;
    DDouble R =
        z * (2.0 / 3.0 +
             z * (2.0 / 5.0 +
                  z * (2.0 / 7.0 +
                       z * (2.0 / 9.0 +
                            z * (2.0 / 11.0 +
                                 z * (2.0 / 13.0 +
                                      z * (2.0 / 15.0 +
                                           z * (2.0 / 17.0 +
                                                z * (2.0 / 19.0 +
                                                     z * (2.0 / 21.0 + z * (2.0 / 23.0 + z * (2.0 / 25.0))))))))))));
    // ln(1 + f) = 2*(sHi + sLo) + (sHi + sLo)*R
    DDouble twoSHi = sHi + sHi;
    DDouble tail = (sLo + sLo) + sHi * R;
    DDouble dk = (DDouble)k;
    DDouble c1Lo = 0.0;
    DDouble c1Hi = _TwoSum(dk * s_ln2Hi, twoSHi, &c1Lo);
    DDouble lo = c1Lo + dk * s_ln2Lo + tail;
    *outHi = _TwoSum(c1Hi, lo, outLo);
}

// Stirling 级数余项 sum_{k=1..8} B_{2k} / (2k*(2k-1)*z^(2k-1)), z >= 12 时截断 < 8.1e-20
static inline DDouble _StirlingRem(DDouble z)
{
    DDouble invZ = 1.0 / z;
    DDouble invZ2 = invZ * invZ;
    return invZ *
           ((1.0 / 12.0) +
            invZ2 * ((-1.0 / 360.0) +
                     invZ2 * ((1.0 / 1260.0) +
                              invZ2 * ((-1.0 / 1680.0) +
                                       invZ2 * ((1.0 / 1188.0) +
                                                invZ2 * ((-691.0 / 360360.0) +
                                                         invZ2 * ((1.0 / 156.0) + invZ2 * (-3617.0 / 122400.0))))))));
}

// 精确 sin(pi * x), 供 Euler 反射公式 pi / (sin(pi*x) * Gamma(1-x)) 使用 (x 为非整数有限负数)
static DDouble _SinPiNonInt(DDouble x)
{
    DDouble ax = -x;
    DDouble n = DMath::floor(ax + 0.5);
    DDouble r = ax - n;  // [-0.5, 0.5], Sterbenz 精确
    DBool oddN = (DMath::floor(n * 0.5) * 2.0 != n);
    DDouble ar = DMath::fabs(r);
    DDouble lo = 0.0, s;
    const DDouble kPiHi = 3.1415926535897931;      // 2 * kPio2Hi
    const DDouble kPiLo = 1.2246467991473532e-16;  // 2 * kPio2Lo
    if (ar <= 0.25)
    {
        DDouble pe = 0.0;
        DDouble yh = _TwoProd(r, kPiHi, &pe);
        DDouble yl = pe + r * kPiLo;
        s = _SinKern(yh, yl, &lo);
    }
    else
    {
        DDouble r2 = 0.5 - ar;
        DDouble pe = 0.0;
        DDouble yh = _TwoProd(r2, kPiHi, &pe);
        DDouble yl = pe + r2 * kPiLo;
        s = _CosKern(yh, yl, &lo);
        if (r < 0.0) s = -s;
    }
    if (oddN) s = -s;
    return -s;  // sin(pi * x) = -sin(pi * ax)
}

// z >= 12.0 时的双字 ln(Gamma(z)) = (z - 0.5)*ln(z) - z + 0.5*ln(2*pi) + _StirlingRem(z)
static DVoid _LGammaLargeDD(DDouble z, DDouble* outHi, DDouble* outLo)
{
    static const DDouble kHalfLn2PiHi = 0.9189385332046727;
    static const DDouble kHalfLn2PiLo = 4.178032973640562e-17;

    DDouble lnHi = 0.0, lnLo = 0.0;
    _LogDD(z, &lnHi, &lnLo);
    DDouble zmh = z - 0.5;
    DDouble pLo = 0.0;
    DDouble pHi = _TwoProd(zmh, lnHi, &pLo);
    pLo += zmh * lnLo;

    DDouble s1Lo = 0.0, s2Lo = 0.0;
    DDouble s1Hi = _TwoSum(pHi, -z, &s1Lo);
    DDouble s2Hi = _TwoSum(s1Hi, kHalfLn2PiHi, &s2Lo);
    DDouble rem = _StirlingRem(z);
    DDouble totalLo = pLo + s1Lo + s2Lo + kHalfLn2PiLo + rem;
    *outHi = _TwoSum(s2Hi, totalLo, outLo);
}

DDouble DMath::tgamma(DDouble x)
{
    if (DMath::isnan(x)) return x;
    if (x == 0.0) return DMath::signbit(x) ? d_ninf() : d_inf();
    if (x < 0.0)
    {
        if (DMath::isinf(x) || DMath::floor(x) == x) return d_nan();
        DDouble sp = _SinPiNonInt(x);
        if (x < -180.0)
        {
            return (sp > 0.0) ? 0.0 : -0.0;
        }
        if (x < -170.0)
        {
            // 1 - x > 171 时直接用 lgamma 避免中间 Gamma(1-x) 上溢为 Inf 导致过早清零
            DDouble lg = DMath::lgamma(1.0 - x);
            DDouble mag = DMath::exp(1.1447298858494002 - DMath::log(DMath::fabs(sp)) - lg);
            return (sp < 0.0) ? -mag : mag;
        }
        return D_MATH_PI / (sp * DMath::tgamma(1.0 - x));
    }
    if (DMath::isinf(x)) return d_inf();

    // 正整数 1..21 阶乘快路 (1..18 在 IEEE-754 double 中 100% 精确 0 ULP)
    if (x <= 21.0 && DMath::floor(x) == x)
    {
        static const DDouble kFact[21] = {
            1.0,
            1.0,
            2.0,
            6.0,
            24.0,
            120.0,
            720.0,
            5040.0,
            40320.0,
            362880.0,
            3628800.0,
            39916800.0,
            479001600.0,
            6227020800.0,
            87178291200.0,
            1307674368000.0,
            20922789888000.0,
            355687428096000.0,
            6402373705728000.0,
            121645100408832000.0,
            2432902008176640000.0,
        };
        return kFact[(DInt32)x - 1];
    }

    if (x > 171.62437695630272) return d_inf();
    if (x < 5.551115123125783e-17) return 1.0 / x;  // < 2^-54: Gamma(x) = Gamma(1+x)/x ≈ 1/x

    DDouble z = x;
    DDouble prodHi = 1.0, prodLo = 0.0;
    while (z < 12.0)
    {
        DDouble pLo = 0.0;
        DDouble pHi = _TwoProd(prodHi, z, &pLo);
        prodLo = prodLo * z + pLo;
        prodHi = _TwoSum(pHi, prodLo, &prodLo);
        z += 1.0;
    }

    DDouble lgHi = 0.0, lgLo = 0.0;
    _LGammaLargeDD(z, &lgHi, &lgLo);
    if (lgHi > 709.0)
    {
        DDouble half = DMath::exp(0.5 * lgHi);
        return ((half / prodHi) * half) * (1.0 + lgLo);
    }
    DDouble eg = DMath::exp(lgHi);
    DDouble numHi = eg, numLo = eg * lgLo;
    return (prodHi == 1.0 && prodLo == 0.0) ? (numHi + numLo) : _DivDD(numHi, numLo, prodHi, prodLo);
}

DDouble DMath::lgamma(DDouble x)
{
    if (DMath::isnan(x)) return x;
    if (DMath::isinf(x)) return d_inf();  // C99 §7.12.8.3: lgamma(±Inf) == +Inf
    if (x <= 0.0 && DMath::floor(x) == x) return d_inf();
    if (x == 1.0 || x == 2.0) return 0.0;

    if (x < 0.0)
    {
        static const DDouble kLnPi = 1.14472988584940017414;
        DDouble sp = DMath::fabs(_SinPiNonInt(x));
        return kLnPi - DMath::log(sp) - DMath::lgamma(1.0 - x);
    }

    if (x > 2.55e+305) return d_inf();
    if (x < 1e-16) return -DMath::log(x);

    // x 位于零点 1 或 2 邻域 (|t| <= 0.125) 时直接展开 22 阶精确 (-1)^k * zeta(k)/k 幂级数，
    // 截断余项 < (1/8)^23 / 23 < 8e-23，彻底消除零点对数抵消与边界 ULP 跳变
    if (DMath::fabs(x - 1.0) <= 0.125)
    {
        static const DDouble kC1[22] = {
            -5.77215664901532866e-01,  // -gamma
            8.22467033424113203e-01,   // +zeta(2)/2
            -4.00685634386531431e-01,  // -zeta(3)/3
            2.70580808427784536e-01,   // +zeta(4)/4
            -2.07385551028673981e-01,  // -zeta(5)/5
            1.69557176997408188e-01,   // +zeta(6)/6
            -1.44049896768846108e-01,  // -zeta(7)/7
            1.25509669524743045e-01,   // +zeta(8)/8
            -1.11334265869564686e-01,  // -zeta(9)/9
            1.00099457512781806e-01,   // +zeta(10)/10
            -9.09540171458290414e-02,  // -zeta(11)/11
            8.33538405461090037e-02,   // +zeta(12)/12
            -7.69325164113521948e-02,  // -zeta(13)/13
            7.14329462953613298e-02,   // +zeta(14)/14
            -6.66687058824204648e-02,  // -zeta(15)/15
            6.25009551412130382e-02,   // +zeta(16)/16
            -5.88239786586845850e-02,  // -zeta(17)/17
            5.55557676274036141e-02,   // +zeta(18)/18
            -5.26316793796166582e-02,  // -zeta(19)/19
            5.00000476981016934e-02,   // +zeta(20)/20
            -4.76190703301422255e-02,  // -zeta(21)/21
            4.54545562932046690e-02,   // +zeta(22)/22
        };
        DDouble t = x - 1.0;
        DDouble p = kC1[21];
        for (DInt32 i = 20; i >= 0; --i)
        {
            p = p * t + kC1[i];
        }
        return t * p;
    }
    if (DMath::fabs(x - 2.0) <= 0.125)
    {
        static const DDouble kC2[22] = {
            4.22784335098467134e-01,   // 1 - gamma
            3.22467033424113203e-01,   // +(zeta(2)-1)/2
            -6.73523010531981020e-02,  // -(zeta(3)-1)/3
            2.05808084277845464e-02,   // +(zeta(4)-1)/4
            -7.38555102867398568e-03,  // -(zeta(5)-1)/5
            2.89051033074152336e-03,   // +(zeta(6)-1)/6
            -1.19275391170326102e-03,  // -(zeta(7)-1)/7
            5.09669524743042450e-04,   // +(zeta(8)-1)/8
            -2.23154758453579386e-04,  // -(zeta(9)-1)/9
            9.94575127818085310e-05,   // +(zeta(10)-1)/10
            -4.49262367381331420e-05,  // -(zeta(11)-1)/11
            2.05072127756706911e-05,   // +(zeta(12)-1)/12
            -9.43948827526839672e-06,  // -(zeta(13)-1)/13
            4.37486678990748817e-06,   // +(zeta(14)-1)/14
            -2.03921575380136619e-06,  // -(zeta(15)-1)/15
            9.55141213040741935e-07,   // +(zeta(16)-1)/16
            -4.49246919876456619e-07,  // -(zeta(17)-1)/17
            2.12071848055546646e-07,   // +(zeta(18)-1)/18
            -1.00432248239680991e-07,  // -(zeta(19)-1)/19
            4.76981016936398040e-08,   // +(zeta(20)-1)/20
            -2.27110946089431635e-08,  // -(zeta(21)-1)/21
            1.08386592148969546e-08,   // +(zeta(22)-1)/22
        };
        DDouble t = x - 2.0;
        DDouble p = kC2[21];
        for (DInt32 i = 20; i >= 0; --i)
        {
            p = p * t + kC2[i];
        }
        return t * p;
    }

    DDouble z = x;
    DDouble prodHi = 1.0, prodLo = 0.0;
    while (z < 12.0)
    {
        DDouble pLo = 0.0;
        DDouble pHi = _TwoProd(prodHi, z, &pLo);
        prodLo = prodLo * z + pLo;
        prodHi = _TwoSum(pHi, prodLo, &prodLo);
        z += 1.0;
    }

    DDouble lgHi = 0.0, lgLo = 0.0;
    _LGammaLargeDD(z, &lgHi, &lgLo);
    if (prodHi == 1.0 && prodLo == 0.0)
    {
        return lgHi + lgLo;
    }
    DDouble lpHi = 0.0, lpLo = 0.0;
    _LogDD(prodHi, &lpHi, &lpLo);
    lpLo += prodLo / prodHi;
    DDouble diffLo = 0.0;
    DDouble diffHi = _TwoSum(lgHi, -lpHi, &diffLo);
    return diffHi + (diffLo + lgLo - lpLo);
}


////////////////////////////////////////////////////////////
// 单精度 (float / *f) 包装套件

DFloat DMath::sinf(DFloat x)
{
    return (DFloat)DMath::sin((DDouble)x);
}
DFloat DMath::cosf(DFloat x)
{
    return (DFloat)DMath::cos((DDouble)x);
}
DFloat DMath::tanf(DFloat x)
{
    return (DFloat)DMath::tan((DDouble)x);
}
DFloat DMath::asinf(DFloat x)
{
    return (DFloat)DMath::asin((DDouble)x);
}
DFloat DMath::acosf(DFloat x)
{
    return (DFloat)DMath::acos((DDouble)x);
}
DFloat DMath::atanf(DFloat x)
{
    return (DFloat)DMath::atan((DDouble)x);
}
DFloat DMath::atan2f(DFloat y, DFloat x)
{
    return (DFloat)DMath::atan2((DDouble)y, (DDouble)x);
}
DFloat DMath::sinhf(DFloat x)
{
    return (DFloat)DMath::sinh((DDouble)x);
}
DFloat DMath::coshf(DFloat x)
{
    return (DFloat)DMath::cosh((DDouble)x);
}
DFloat DMath::tanhf(DFloat x)
{
    return (DFloat)DMath::tanh((DDouble)x);
}
DFloat DMath::asinhf(DFloat x)
{
    return (DFloat)DMath::asinh((DDouble)x);
}
DFloat DMath::acoshf(DFloat x)
{
    return (DFloat)DMath::acosh((DDouble)x);
}
DFloat DMath::atanhf(DFloat x)
{
    return (DFloat)DMath::atanh((DDouble)x);
}
DFloat DMath::expf(DFloat x)
{
    return (DFloat)DMath::exp((DDouble)x);
}
DFloat DMath::expm1f(DFloat x)
{
    return (DFloat)DMath::expm1((DDouble)x);
}
DFloat DMath::logf(DFloat x)
{
    return (DFloat)DMath::log((DDouble)x);
}
DFloat DMath::log10f(DFloat x)
{
    return (DFloat)DMath::log10((DDouble)x);
}
DFloat DMath::log2f(DFloat x)
{
    return (DFloat)DMath::log2((DDouble)x);
}
DFloat DMath::log1pf(DFloat x)
{
    return (DFloat)DMath::log1p((DDouble)x);
}
DFloat DMath::powf(DFloat x, DFloat y)
{
    return (DFloat)DMath::pow((DDouble)x, (DDouble)y);
}
DFloat DMath::sqrtf(DFloat x)
{
#if (defined(_MSC_VER) && (defined(_M_X64) || defined(_M_IX86))) || defined(__SSE2__)
    if (x < 0.0f) return d_nanf();
    if (x == 0.0f || !DMath::isfinite(x)) return x;
    __m128 v = _mm_set_ss(x);
    return _mm_cvtss_f32(_mm_sqrt_ss(v));
#elif defined(__aarch64__)
    if (x < 0.0f) return d_nanf();
    if (x == 0.0f || !DMath::isfinite(x)) return x;
    DFloat r;
    __asm__("fsqrt %s0, %s1" : "=w"(r) : "w"(x));
    return r;
#elif defined(_M_ARM64)
    if (x < 0.0f) return d_nanf();
    if (x == 0.0f || !DMath::isfinite(x)) return x;
    return vget_lane_f32(vsqrt_f32(vdup_n_f32(x)), 0);
#else
    return (DFloat)DMath::sqrt((DDouble)x);
#endif
}
DFloat DMath::cbrtf(DFloat x)
{
    return (DFloat)DMath::cbrt((DDouble)x);
}
DFloat DMath::hypotf(DFloat x, DFloat y)
{
    return (DFloat)DMath::hypot((DDouble)x, (DDouble)y);
}
DFloat DMath::ceilf(DFloat x)
{
    return (DFloat)DMath::ceil((DDouble)x);
}
DFloat DMath::floorf(DFloat x)
{
    return (DFloat)DMath::floor((DDouble)x);
}
DFloat DMath::truncf(DFloat x)
{
    return (DFloat)DMath::trunc((DDouble)x);
}
DFloat DMath::roundf(DFloat x)
{
    return (DFloat)DMath::round((DDouble)x);
}
long DMath::lroundf(DFloat x)
{
    return DMath::lround((DDouble)x);
}
DInt64 DMath::llroundf(DFloat x)
{
    return DMath::llround((DDouble)x);
}
DFloat DMath::rintf(DFloat x)
{
    return (DFloat)DMath::rint((DDouble)x);
}
DFloat DMath::fmodf(DFloat x, DFloat y)
{
    return (DFloat)DMath::fmod((DDouble)x, (DDouble)y);
}
DFloat DMath::remainderf(DFloat x, DFloat y)
{
    return (DFloat)DMath::remainder((DDouble)x, (DDouble)y);
}
DFloat DMath::erff(DFloat x)
{
    return (DFloat)DMath::erf((DDouble)x);
}
DFloat DMath::erfcf(DFloat x)
{
    return (DFloat)DMath::erfc((DDouble)x);
}
DFloat DMath::lgammaf(DFloat x)
{
    return (DFloat)DMath::lgamma((DDouble)x);
}
DFloat DMath::tgammaf(DFloat x)
{
    return (DFloat)DMath::tgamma((DDouble)x);
}


////////////////////////////////////////////////////////////
// 杂项

DDouble DMath::N2Arc(DDouble n)
{
    return n * D_MATH_PI / 180.0;
}

DInt32 DMath::div_round_up(DInt32 a, DInt32 b)
{
    if (b <= 0) return 0;
    if (a <= 0) return a / b;
    return a / b + ((a % b != 0) ? 1 : 0);
}

DInt64 DMath::div_round_up(DInt64 a, DInt64 b)
{
    if (b <= 0) return 0;
    if (a <= 0) return a / b;
    return a / b + ((a % b != 0) ? 1LL : 0LL);
}

DUInt64 DMath::div_round_up(DUInt64 a, DUInt64 b)
{
    if (b == 0ULL) return 0ULL;
    return a / b + ((a % b != 0ULL) ? 1ULL : 0ULL);
}

DInt32 DMath::round_up(DInt32 a, DInt32 b)
{
    if (b <= 0) return a;
    if (a < 0)
    {
        DInt64 q = (DInt64)a / (DInt64)b;
        return (DInt32)(q * (DInt64)b);
    }
    DInt64 r = (DInt64)a % (DInt64)b;
    if (r == 0) return a;
    DInt64 res = (DInt64)a + ((DInt64)b - r);
    return (res > (DInt64)D_INT_MAX) ? D_INT_MAX : (DInt32)res;
}

DInt64 DMath::round_up(DInt64 a, DInt64 b)
{
    if (b <= 0) return a;
    if (a < 0)
    {
        return (a / b) * b;
    }
    DInt64 r = a % b;
    if (r == 0) return a;
    DInt64 add = b - r;
    return (a <= D_INT64_MAX - add) ? (a + add) : D_INT64_MAX;
}

DUInt64 DMath::round_up(DUInt64 a, DUInt64 b)
{
    if (b == 0ULL) return a;
    DUInt64 r = a % b;
    if (r == 0ULL) return a;
    DUInt64 add = b - r;
    return (a <= D_UINT64_MAX - add) ? (a + add) : D_UINT64_MAX;
}


/////////////////////////////////////////////////////////////////////////////
// DComplex — C99 <complex.h> 等价. 推导自 DMath 已有的 sqrt/sin/cos/exp/
// log/atan2/hypot, 不引入新依赖.

DDouble DComplex::Real(const DComplex& z)
{
    return z.re;
}
DDouble DComplex::Imag(const DComplex& z)
{
    return z.im;
}
DDouble DComplex::Abs(const DComplex& z)
{
    return DMath::hypot(z.re, z.im);
}
DDouble DComplex::Arg(const DComplex& z)
{
    return DMath::atan2(z.im, z.re);
}
DComplex DComplex::Conj(const DComplex& z)
{
    return DComplex(z.re, -z.im);
}

DComplex DComplex::Add(const DComplex& a, const DComplex& b)
{
    return DComplex(a.re + b.re, a.im + b.im);
}

DComplex DComplex::Sub(const DComplex& a, const DComplex& b)
{
    return DComplex(a.re - b.re, a.im - b.im);
}

DComplex DComplex::Mul(const DComplex& a, const DComplex& b)
{
    // (a+bi)(c+di) = (ac-bd) + (ad+bc)i
    return DComplex(a.re * b.re - a.im * b.im, a.re * b.im + a.im * b.re);
}

static inline DDouble _ComplexDivByZero(DDouble num, DDouble zeroDenom)
{
    DUInt64 nu = DFloatKit::double_to_uint64(num);
    if ((nu & D_MATH_BITS_NSGN) > D_MATH_BITS_INF || (nu & D_MATH_BITS_NSGN) == 0)
    {
        return d_nan();
    }
    DUInt64 sgn = (nu ^ DFloatKit::double_to_uint64(zeroDenom)) & D_MATH_BITS_SIGN;
    return DFloatKit::uint64_to_double(D_MATH_BITS_INF | sgn);
}

DComplex DComplex::Div(const DComplex& a, const DComplex& b)
{
    // Smith's complex division algorithm: avoids premature overflow/underflow of b.re^2 + b.im^2.
    if (DMath::fabs(b.re) >= DMath::fabs(b.im))
    {
        if (b.re == 0.0)
        {
            return DComplex(_ComplexDivByZero(a.re, b.re), _ComplexDivByZero(a.im, b.re));
        }
        DDouble ratio = b.im / b.re;
        DDouble denom = b.re + b.im * ratio;
        return DComplex((a.re + a.im * ratio) / denom, (a.im - a.re * ratio) / denom);
    }
    else
    {
        DDouble ratio = b.re / b.im;
        DDouble denom = b.im + b.re * ratio;
        return DComplex((a.re * ratio + a.im) / denom, (a.im * ratio - a.re) / denom);
    }
}

DComplex DComplex::Exp(const DComplex& z)
{
    // e^(a+bi) = e^a (cos b + i sin b)
    DDouble ea = DMath::exp(z.re);
    return DComplex(ea * DMath::cos(z.im), ea * DMath::sin(z.im));
}

DComplex DComplex::Log(const DComplex& z)
{
    // log(z) = ln|z| + i*arg(z)
    return DComplex(DMath::log(DComplex::Abs(z)), DComplex::Arg(z));
}

DComplex DComplex::Sqrt(const DComplex& z)
{
    // C99 Annex G.6.4.2 特殊值 + 无灾难性抵消复平方根:
    // re < 0 且 |im| << |re| 时旧式 sqrt((|z| + re)/2) 因 |z| + re 有效位全灭退化为 0;
    // 改算主量 t = sqrt((|z| + |re|)/2), 另一分量由 |im| / (2*t) 反解, 同时缩放防 DBL_MAX 上溢与次正规下溢。
    if (DMath::isinf(z.im))
    {
        return DComplex(d_inf(), z.im);
    }
    if (DMath::isnan(z.re))
    {
        return DComplex(z.re, d_nan());
    }
    if (DMath::isnan(z.im))
    {
        return DMath::isinf(z.re) ? DComplex(d_inf(), z.im) : DComplex(d_nan(), d_nan());
    }
    if (DMath::isinf(z.re))
    {
        if (z.re < 0.0) return DComplex(0.0, DMath::copysign(d_inf(), z.im));
        return DComplex(d_inf(), DMath::copysign(0.0, z.im));
    }
    if (z.re == 0.0 && z.im == 0.0)
    {
        return DComplex(0.0, z.im);
    }

    DDouble ax = DMath::fabs(z.re);
    DDouble ay = DMath::fabs(z.im);
    DDouble scale = 1.0;
    if (ax > 4.4942328371557898e+307 || ay > 4.4942328371557898e+307)  // > 0.25 * DBL_MAX
    {
        ax *= 0.25;
        ay *= 0.25;
        scale = 2.0;
    }
    else if (ax < 8.900295434028806e-308 && ay < 8.900295434028806e-308)  // < 4 * DBL_MIN
    {
        ax *= 18014398509481984.0;  // 2^54
        ay *= 18014398509481984.0;
        scale = 1.0 / 134217728.0;  // 2^-27
    }

    DDouble r = DMath::hypot(ax, ay);
    DDouble t = DMath::sqrt(0.5 * ax + 0.5 * r);
    if (z.re >= 0.0)
    {
        DDouble u = t * scale;
        DDouble v = DMath::copysign((ay / (2.0 * t)) * scale, z.im);
        return DComplex(u, v);
    }
    else
    {
        DDouble u = (ay / (2.0 * t)) * scale;
        DDouble v = DMath::copysign(t * scale, z.im);
        return DComplex(u, v);
    }
}

DComplex DComplex::Pow(const DComplex& a, const DComplex& b)
{
    // a^b = exp(b * log(a)). |a|=0 时返 0.
    if (a.re == 0.0 && a.im == 0.0) return DComplex(0, 0);
    return DComplex::Exp(DComplex::Mul(b, DComplex::Log(a)));
}

DComplex DComplex::Sin(const DComplex& z)
{
    // sin(a+bi) = sin a cosh b + i cos a sinh b
    return DComplex(DMath::sin(z.re) * DMath::cosh(z.im), DMath::cos(z.re) * DMath::sinh(z.im));
}

DComplex DComplex::Cos(const DComplex& z)
{
    // cos(a+bi) = cos a cosh b - i sin a sinh b
    return DComplex(DMath::cos(z.re) * DMath::cosh(z.im), -DMath::sin(z.re) * DMath::sinh(z.im));
}
