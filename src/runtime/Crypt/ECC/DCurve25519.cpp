//
//  DCurve25519.cpp
//
//  X25519 (RFC 7748) — 64-bit 5x51-bit radix-2^51 constant-time Montgomery ladder.
//

#include "DCurve25519.h"
#include "Base/DByteOrder.h"
#include "Base/DStdLib.h"
#include "Crypt/ECC/DECCConstTime.h"
#include "Crypt/Misc/DCPUFeature.h"
#include "Crypt/Misc/DSecureCompare.h"

namespace
{

typedef DUInt64 fe[5];  // 5 x 51-bit limbs representing GF(2^255 - 19)

static constexpr DUInt64 kMask51 = (1ULL << 51) - 1ULL;

static D_FORCE_INLINE DVoid fe_zero(fe out) noexcept
{
    out[0] = out[1] = out[2] = out[3] = out[4] = 0ULL;
}

static D_FORCE_INLINE DVoid fe_one(fe out) noexcept
{
    out[0] = 1ULL;
    out[1] = out[2] = out[3] = out[4] = 0ULL;
}

static D_FORCE_INLINE DVoid fe_copy(fe out, const fe a) noexcept
{
    out[0] = a[0];
    out[1] = a[1];
    out[2] = a[2];
    out[3] = a[3];
    out[4] = a[4];
}

static D_FORCE_INLINE DVoid fe_carry(fe h) noexcept
{
    DUInt64 c0 = h[0] >> 51;
    h[0] &= kMask51;
    h[1] += c0;
    DUInt64 c1 = h[1] >> 51;
    h[1] &= kMask51;
    h[2] += c1;
    DUInt64 c2 = h[2] >> 51;
    h[2] &= kMask51;
    h[3] += c2;
    DUInt64 c3 = h[3] >> 51;
    h[3] &= kMask51;
    h[4] += c3;
    DUInt64 c4 = h[4] >> 51;
    h[4] &= kMask51;
    h[0] += c4 * 19ULL;
}

static D_FORCE_INLINE DVoid fe_frombytes(fe out, const DByte s[32]) noexcept
{
    const DUInt64 w0 = DByteOrder::LoadLE64(s + 0);
    const DUInt64 w1 = DByteOrder::LoadLE64(s + 8);
    const DUInt64 w2 = DByteOrder::LoadLE64(s + 16);
    const DUInt64 w3 = DByteOrder::LoadLE64(s + 24) & 0x7FFFFFFFFFFFFFFFULL;  // RFC 7748 §5: mask bit 255

    out[0] = w0 & kMask51;
    out[1] = ((w0 >> 51) | (w1 << 13)) & kMask51;
    out[2] = ((w1 >> 38) | (w2 << 26)) & kMask51;
    out[3] = ((w2 >> 25) | (w3 << 39)) & kMask51;
    out[4] = (w3 >> 12) & kMask51;
}

static DVoid fe_tobytes(DByte s[32], const fe h) noexcept
{
    fe t;
    fe_copy(t, h);
    fe_carry(t);
    fe_carry(t);

    // Canonical freeze mod p = 2^255 - 19: q = 1 iff t >= 2^255 - 19
    DUInt64 q = (t[0] + 19ULL) >> 51;
    q = (t[1] + q) >> 51;
    q = (t[2] + q) >> 51;
    q = (t[3] + q) >> 51;
    q = (t[4] + q) >> 51;
    q = DECCConstTime::ValueBarrier_U64(q);

    t[0] += 19ULL * q;
    DUInt64 c0 = t[0] >> 51;
    t[0] &= kMask51;
    t[1] += c0;
    DUInt64 c1 = t[1] >> 51;
    t[1] &= kMask51;
    t[2] += c1;
    DUInt64 c2 = t[2] >> 51;
    t[2] &= kMask51;
    t[3] += c2;
    DUInt64 c3 = t[3] >> 51;
    t[3] &= kMask51;
    t[4] += c3;
    t[4] &= kMask51;

    DByteOrder::StoreLE64(s + 0, t[0] | (t[1] << 51));
    DByteOrder::StoreLE64(s + 8, (t[1] >> 13) | (t[2] << 38));
    DByteOrder::StoreLE64(s + 16, (t[2] >> 26) | (t[3] << 25));
    DByteOrder::StoreLE64(s + 24, (t[3] >> 39) | (t[4] << 12));

    DSecureZero(t, sizeof(t));
}

static D_FORCE_INLINE DVoid fe_add(fe out, const fe a, const fe b) noexcept
{
    out[0] = a[0] + b[0];
    out[1] = a[1] + b[1];
    out[2] = a[2] + b[2];
    out[3] = a[3] + b[3];
    out[4] = a[4] + b[4];
}

static D_FORCE_INLINE DVoid fe_sub(fe out, const fe a, const fe b) noexcept
{
    // Add 2*p to prevent unsigned underflow (inputs from fe_mul/fe_sq are < 2^51 + 2^15 < 2*p)
    out[0] = (a[0] + 0x000FFFFFFFFFFFDAULL) - b[0];
    out[1] = (a[1] + 0x000FFFFFFFFFFFFEULL) - b[1];
    out[2] = (a[2] + 0x000FFFFFFFFFFFFEULL) - b[2];
    out[3] = (a[3] + 0x000FFFFFFFFFFFFEULL) - b[3];
    out[4] = (a[4] + 0x000FFFFFFFFFFFFEULL) - b[4];
}

#if defined(__SIZEOF_INT128__)
__extension__ typedef unsigned __int128 duint128_t;

#define D_DEFINE_X25519_INT128_OPS(SFX, TATTR)                                                            \
    static TATTR D_FORCE_INLINE DVoid fe_mul_##SFX(fe out, const fe f, const fe g) noexcept               \
    {                                                                                                     \
        const DUInt64 f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];                              \
        const DUInt64 g0 = g[0], g1 = g[1], g2 = g[2], g3 = g[3], g4 = g[4];                              \
        const DUInt64 g1_19 = 19ULL * g1;                                                                 \
        const DUInt64 g2_19 = 19ULL * g2;                                                                 \
        const DUInt64 g3_19 = 19ULL * g3;                                                                 \
        const DUInt64 g4_19 = 19ULL * g4;                                                                 \
                                                                                                          \
        duint128_t t = (duint128_t)f0 * g0 + (duint128_t)f1 * g4_19 + (duint128_t)f2 * g3_19 +            \
                       (duint128_t)f3 * g2_19 + (duint128_t)f4 * g1_19;                                   \
        DUInt64 r0 = (DUInt64)t & kMask51;                                                                \
        t = (DUInt64)(t >> 51) + (duint128_t)f0 * g1 + (duint128_t)f1 * g0 + (duint128_t)f2 * g4_19 +     \
            (duint128_t)f3 * g3_19 + (duint128_t)f4 * g2_19;                                              \
        DUInt64 r1 = (DUInt64)t & kMask51;                                                                \
        t = (DUInt64)(t >> 51) + (duint128_t)f0 * g2 + (duint128_t)f1 * g1 + (duint128_t)f2 * g0 +        \
            (duint128_t)f3 * g4_19 + (duint128_t)f4 * g3_19;                                              \
        DUInt64 r2 = (DUInt64)t & kMask51;                                                                \
        t = (DUInt64)(t >> 51) + (duint128_t)f0 * g3 + (duint128_t)f1 * g2 + (duint128_t)f2 * g1 +        \
            (duint128_t)f3 * g0 + (duint128_t)f4 * g4_19;                                                 \
        DUInt64 r3 = (DUInt64)t & kMask51;                                                                \
        t = (DUInt64)(t >> 51) + (duint128_t)f0 * g4 + (duint128_t)f1 * g3 + (duint128_t)f2 * g2 +        \
            (duint128_t)f3 * g1 + (duint128_t)f4 * g0;                                                    \
        DUInt64 r4 = (DUInt64)t & kMask51;                                                                \
        r0 += (DUInt64)(t >> 51) * 19ULL;                                                                 \
                                                                                                          \
        r1 += r0 >> 51;                                                                                   \
        r0 &= kMask51;                                                                                    \
                                                                                                          \
        out[0] = r0;                                                                                      \
        out[1] = r1;                                                                                      \
        out[2] = r2;                                                                                      \
        out[3] = r3;                                                                                      \
        out[4] = r4;                                                                                      \
    }                                                                                                     \
                                                                                                          \
    static TATTR D_FORCE_INLINE DVoid fe_sq_##SFX(fe out, const fe f) noexcept                            \
    {                                                                                                     \
        const DUInt64 f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];                              \
        const DUInt64 f0_2 = 2ULL * f0;                                                                   \
        const DUInt64 f1_2 = 2ULL * f1;                                                                   \
        const DUInt64 f1_38 = 38ULL * f1;                                                                 \
        const DUInt64 f2_38 = 38ULL * f2;                                                                 \
        const DUInt64 f3_38 = 38ULL * f3;                                                                 \
        const DUInt64 f3_19 = 19ULL * f3;                                                                 \
        const DUInt64 f4_19 = 19ULL * f4;                                                                 \
                                                                                                          \
        duint128_t t = (duint128_t)f0 * f0 + (duint128_t)f1_38 * f4 + (duint128_t)f2_38 * f3;             \
        DUInt64 r0 = (DUInt64)t & kMask51;                                                                \
        t = (DUInt64)(t >> 51) + (duint128_t)f0_2 * f1 + (duint128_t)f2_38 * f4 + (duint128_t)f3 * f3_19; \
        DUInt64 r1 = (DUInt64)t & kMask51;                                                                \
        t = (DUInt64)(t >> 51) + (duint128_t)f0_2 * f2 + (duint128_t)f1 * f1 + (duint128_t)f3_38 * f4;    \
        DUInt64 r2 = (DUInt64)t & kMask51;                                                                \
        t = (DUInt64)(t >> 51) + (duint128_t)f0_2 * f3 + (duint128_t)f1_2 * f2 + (duint128_t)f4 * f4_19;  \
        DUInt64 r3 = (DUInt64)t & kMask51;                                                                \
        t = (DUInt64)(t >> 51) + (duint128_t)f0_2 * f4 + (duint128_t)f1_2 * f3 + (duint128_t)f2 * f2;     \
        DUInt64 r4 = (DUInt64)t & kMask51;                                                                \
        r0 += (DUInt64)(t >> 51) * 19ULL;                                                                 \
                                                                                                          \
        r1 += r0 >> 51;                                                                                   \
        r0 &= kMask51;                                                                                    \
                                                                                                          \
        out[0] = r0;                                                                                      \
        out[1] = r1;                                                                                      \
        out[2] = r2;                                                                                      \
        out[3] = r3;                                                                                      \
        out[4] = r4;                                                                                      \
    }                                                                                                     \
                                                                                                          \
    static TATTR D_FORCE_INLINE DVoid fe_mul121666_##SFX(fe out, const fe f) noexcept                     \
    {                                                                                                     \
        constexpr DUInt64 kA24 = 121666ULL;                                                               \
        duint128_t t = (duint128_t)f[0] * kA24;                                                           \
        DUInt64 r0 = (DUInt64)t & kMask51;                                                                \
        t = (DUInt64)(t >> 51) + (duint128_t)f[1] * kA24;                                                 \
        DUInt64 r1 = (DUInt64)t & kMask51;                                                                \
        t = (DUInt64)(t >> 51) + (duint128_t)f[2] * kA24;                                                 \
        DUInt64 r2 = (DUInt64)t & kMask51;                                                                \
        t = (DUInt64)(t >> 51) + (duint128_t)f[3] * kA24;                                                 \
        DUInt64 r3 = (DUInt64)t & kMask51;                                                                \
        t = (DUInt64)(t >> 51) + (duint128_t)f[4] * kA24;                                                 \
        DUInt64 r4 = (DUInt64)t & kMask51;                                                                \
        r0 += (DUInt64)(t >> 51) * 19ULL;                                                                 \
                                                                                                          \
        r1 += r0 >> 51;                                                                                   \
        r0 &= kMask51;                                                                                    \
                                                                                                          \
        out[0] = r0;                                                                                      \
        out[1] = r1;                                                                                      \
        out[2] = r2;                                                                                      \
        out[3] = r3;                                                                                      \
        out[4] = r4;                                                                                      \
    }

D_DEFINE_X25519_INT128_OPS(gen, )

static D_FORCE_INLINE DVoid fe_mul(fe out, const fe f, const fe g) noexcept
{
    fe_mul_gen(out, f, g);
}
static D_FORCE_INLINE DVoid fe_sq(fe out, const fe f) noexcept
{
    fe_sq_gen(out, f);
}
static D_FORCE_INLINE DVoid fe_mul121666(fe out, const fe f) noexcept
{
    fe_mul121666_gen(out, f);
}

#if defined(D_ARCH_X64) && (defined(D_CC_GCC) || defined(D_CC_CLANG))
#define D_X25519_HAS_BMI2_ADX 1
#define D_TARGET_X25519_BMI2_ADX __attribute__((target("bmi2,adx")))
D_DEFINE_X25519_INT128_OPS(adx, D_TARGET_X25519_BMI2_ADX)
#else
#define D_X25519_HAS_BMI2_ADX 0
#endif

#undef D_DEFINE_X25519_INT128_OPS
#else
#define D_X25519_HAS_BMI2_ADX 0
struct U128Acc
{
    DUInt64 lo;
    DUInt64 hi;
};

static D_FORCE_INLINE DVoid acc_mul(U128Acc* acc, DUInt64 a, DUInt64 b) noexcept
{
    DUInt64 pHi = 0;
    const DUInt64 pLo = DECCConstTime::MulU64x64(a, b, &pHi);
    DUInt64 c = 0;
    acc->lo = DECCConstTime::AddCarryU64(acc->lo, pLo, 0ULL, &c);
    acc->hi += pHi + c;
}

static D_FORCE_INLINE DVoid acc_add_u64(U128Acc* acc, DUInt64 v) noexcept
{
    DUInt64 c = 0;
    acc->lo = DECCConstTime::AddCarryU64(acc->lo, v, 0ULL, &c);
    acc->hi += c;
}

static D_FORCE_INLINE DUInt64 acc_shr51(const U128Acc& acc) noexcept
{
    return (acc.lo >> 51) | (acc.hi << 13);
}

static DVoid fe_mul(fe out, const fe f, const fe g) noexcept
{
    const DUInt64 f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
    const DUInt64 g0 = g[0], g1 = g[1], g2 = g[2], g3 = g[3], g4 = g[4];
    const DUInt64 g1_19 = 19ULL * g1;
    const DUInt64 g2_19 = 19ULL * g2;
    const DUInt64 g3_19 = 19ULL * g3;
    const DUInt64 g4_19 = 19ULL * g4;

    U128Acc t0 = { 0, 0 }, t1 = { 0, 0 }, t2 = { 0, 0 }, t3 = { 0, 0 }, t4 = { 0, 0 };

    acc_mul(&t0, f0, g0);
    acc_mul(&t0, f1, g4_19);
    acc_mul(&t0, f2, g3_19);
    acc_mul(&t0, f3, g2_19);
    acc_mul(&t0, f4, g1_19);
    acc_mul(&t1, f0, g1);
    acc_mul(&t1, f1, g0);
    acc_mul(&t1, f2, g4_19);
    acc_mul(&t1, f3, g3_19);
    acc_mul(&t1, f4, g2_19);
    acc_mul(&t2, f0, g2);
    acc_mul(&t2, f1, g1);
    acc_mul(&t2, f2, g0);
    acc_mul(&t2, f3, g4_19);
    acc_mul(&t2, f4, g3_19);
    acc_mul(&t3, f0, g3);
    acc_mul(&t3, f1, g2);
    acc_mul(&t3, f2, g1);
    acc_mul(&t3, f3, g0);
    acc_mul(&t3, f4, g4_19);
    acc_mul(&t4, f0, g4);
    acc_mul(&t4, f1, g3);
    acc_mul(&t4, f2, g2);
    acc_mul(&t4, f3, g1);
    acc_mul(&t4, f4, g0);

    DUInt64 r0 = t0.lo & kMask51;
    acc_add_u64(&t1, acc_shr51(t0));
    DUInt64 r1 = t1.lo & kMask51;
    acc_add_u64(&t2, acc_shr51(t1));
    DUInt64 r2 = t2.lo & kMask51;
    acc_add_u64(&t3, acc_shr51(t2));
    DUInt64 r3 = t3.lo & kMask51;
    acc_add_u64(&t4, acc_shr51(t3));
    DUInt64 r4 = t4.lo & kMask51;
    r0 += acc_shr51(t4) * 19ULL;

    r1 += r0 >> 51;
    r0 &= kMask51;

    out[0] = r0;
    out[1] = r1;
    out[2] = r2;
    out[3] = r3;
    out[4] = r4;
}

static DVoid fe_sq(fe out, const fe f) noexcept
{
    const DUInt64 f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
    const DUInt64 f0_2 = 2ULL * f0;
    const DUInt64 f1_2 = 2ULL * f1;
    const DUInt64 f1_38 = 38ULL * f1;
    const DUInt64 f2_38 = 38ULL * f2;
    const DUInt64 f3_38 = 38ULL * f3;
    const DUInt64 f3_19 = 19ULL * f3;
    const DUInt64 f4_19 = 19ULL * f4;

    U128Acc t0 = { 0, 0 }, t1 = { 0, 0 }, t2 = { 0, 0 }, t3 = { 0, 0 }, t4 = { 0, 0 };

    acc_mul(&t0, f0, f0);
    acc_mul(&t0, f1_38, f4);
    acc_mul(&t0, f2_38, f3);
    acc_mul(&t1, f0_2, f1);
    acc_mul(&t1, f2_38, f4);
    acc_mul(&t1, f3, f3_19);
    acc_mul(&t2, f0_2, f2);
    acc_mul(&t2, f1, f1);
    acc_mul(&t2, f3_38, f4);
    acc_mul(&t3, f0_2, f3);
    acc_mul(&t3, f1_2, f2);
    acc_mul(&t3, f4, f4_19);
    acc_mul(&t4, f0_2, f4);
    acc_mul(&t4, f1_2, f3);
    acc_mul(&t4, f2, f2);

    DUInt64 r0 = t0.lo & kMask51;
    acc_add_u64(&t1, acc_shr51(t0));
    DUInt64 r1 = t1.lo & kMask51;
    acc_add_u64(&t2, acc_shr51(t1));
    DUInt64 r2 = t2.lo & kMask51;
    acc_add_u64(&t3, acc_shr51(t2));
    DUInt64 r3 = t3.lo & kMask51;
    acc_add_u64(&t4, acc_shr51(t3));
    DUInt64 r4 = t4.lo & kMask51;
    r0 += acc_shr51(t4) * 19ULL;

    r1 += r0 >> 51;
    r0 &= kMask51;

    out[0] = r0;
    out[1] = r1;
    out[2] = r2;
    out[3] = r3;
    out[4] = r4;
}

static DVoid fe_mul121666(fe out, const fe f) noexcept
{
    constexpr DUInt64 kA24 = 121666ULL;  // (486662 + 2) / 4 for BB + a24 * E = AA + 121665 * E
    U128Acc t0 = { 0, 0 }, t1 = { 0, 0 }, t2 = { 0, 0 }, t3 = { 0, 0 }, t4 = { 0, 0 };
    acc_mul(&t0, f[0], kA24);
    acc_mul(&t1, f[1], kA24);
    acc_mul(&t2, f[2], kA24);
    acc_mul(&t3, f[3], kA24);
    acc_mul(&t4, f[4], kA24);

    DUInt64 r0 = t0.lo & kMask51;
    acc_add_u64(&t1, acc_shr51(t0));
    DUInt64 r1 = t1.lo & kMask51;
    acc_add_u64(&t2, acc_shr51(t1));
    DUInt64 r2 = t2.lo & kMask51;
    acc_add_u64(&t3, acc_shr51(t2));
    DUInt64 r3 = t3.lo & kMask51;
    acc_add_u64(&t4, acc_shr51(t3));
    DUInt64 r4 = t4.lo & kMask51;
    r0 += acc_shr51(t4) * 19ULL;

    r1 += r0 >> 51;
    r0 &= kMask51;

    out[0] = r0;
    out[1] = r1;
    out[2] = r2;
    out[3] = r3;
    out[4] = r4;
}
#endif

static D_FORCE_INLINE DVoid fe_cswap2(DByte cond, fe a0, fe b0, fe a1, fe b1) noexcept
{
    DUInt64 mask = 0ULL - (DUInt64)(cond & 1u);
#if defined(D_CC_GCC) || defined(D_CC_CLANG)
    __asm__ volatile("" : "+r"(mask));
#else
    mask = DECCConstTime::ValueBarrier_U64(mask);
#endif
    for (DInt32 i = 0; i < 5; ++i)
    {
        DUInt64 d0 = mask & (a0[i] ^ b0[i]);
        a0[i] ^= d0;
        b0[i] ^= d0;
        DUInt64 d1 = mask & (a1[i] ^ b1[i]);
        a1[i] ^= d1;
        b1[i] ^= d1;
    }
}

// Addition-chain inversion: out = z^(2^255 - 21) mod p (254 squarings + 11 multiplications)
static DVoid fe_invert(fe out, const fe z) noexcept
{
    fe z2, z9, z11, z2_5_0, z2_10_0, z2_20_0, z2_50_0, z2_100_0, t;

    fe_sq(z2, z);           // 2
    fe_sq(t, z2);           // 4
    fe_sq(t, t);            // 8
    fe_mul(z9, t, z);       // 9
    fe_mul(z11, z9, z2);    // 11
    fe_sq(t, z11);          // 22
    fe_mul(z2_5_0, t, z9);  // 2^5 - 1

    fe_sq(t, z2_5_0);
    for (DInt32 i = 1; i < 5; i++)
        fe_sq(t, t);
    fe_mul(z2_10_0, t, z2_5_0);  // 2^10 - 1

    fe_sq(t, z2_10_0);
    for (DInt32 i = 1; i < 10; i++)
        fe_sq(t, t);
    fe_mul(z2_20_0, t, z2_10_0);  // 2^20 - 1

    fe_sq(t, z2_20_0);
    for (DInt32 i = 1; i < 20; i++)
        fe_sq(t, t);
    fe_mul(t, t, z2_20_0);  // 2^40 - 1
    for (DInt32 i = 0; i < 10; i++)
        fe_sq(t, t);
    fe_mul(z2_50_0, t, z2_10_0);  // 2^50 - 1

    fe_sq(t, z2_50_0);
    for (DInt32 i = 1; i < 50; i++)
        fe_sq(t, t);
    fe_mul(z2_100_0, t, z2_50_0);  // 2^100 - 1

    fe_sq(t, z2_100_0);
    for (DInt32 i = 1; i < 100; i++)
        fe_sq(t, t);
    fe_mul(t, t, z2_100_0);  // 2^200 - 1
    for (DInt32 i = 0; i < 50; i++)
        fe_sq(t, t);
    fe_mul(t, t, z2_50_0);  // 2^250 - 1

    for (DInt32 i = 0; i < 5; i++)
        fe_sq(t, t);
    fe_mul(out, t, z11);  // 2^255 - 21

    DSecureZero(z2, sizeof(z2));
    DSecureZero(z9, sizeof(z9));
    DSecureZero(z11, sizeof(z11));
    DSecureZero(z2_5_0, sizeof(z2_5_0));
    DSecureZero(z2_10_0, sizeof(z2_10_0));
    DSecureZero(z2_20_0, sizeof(z2_20_0));
    DSecureZero(z2_50_0, sizeof(z2_50_0));
    DSecureZero(z2_100_0, sizeof(z2_100_0));
    DSecureZero(t, sizeof(t));
}

#if D_X25519_HAS_BMI2_ADX
static D_TARGET_X25519_BMI2_ADX D_FORCE_INLINE DVoid fe_add_adx(fe out, const fe a, const fe b) noexcept
{
    out[0] = a[0] + b[0];
    out[1] = a[1] + b[1];
    out[2] = a[2] + b[2];
    out[3] = a[3] + b[3];
    out[4] = a[4] + b[4];
}

static D_TARGET_X25519_BMI2_ADX D_FORCE_INLINE DVoid fe_sub_adx(fe out, const fe a, const fe b) noexcept
{
    out[0] = (a[0] + 0x000FFFFFFFFFFFDAULL) - b[0];
    out[1] = (a[1] + 0x000FFFFFFFFFFFFEULL) - b[1];
    out[2] = (a[2] + 0x000FFFFFFFFFFFFEULL) - b[2];
    out[3] = (a[3] + 0x000FFFFFFFFFFFFEULL) - b[3];
    out[4] = (a[4] + 0x000FFFFFFFFFFFFEULL) - b[4];
}

static D_TARGET_X25519_BMI2_ADX D_FORCE_INLINE DVoid fe_cswap2_adx(DByte cond, fe a0, fe b0, fe a1, fe b1) noexcept
{
    DUInt64 mask = 0ULL - (DUInt64)(cond & 1u);
    __asm__ volatile("" : "+r"(mask));
    for (DInt32 i = 0; i < 5; ++i)
    {
        DUInt64 d0 = mask & (a0[i] ^ b0[i]);
        a0[i] ^= d0;
        b0[i] ^= d0;
        DUInt64 d1 = mask & (a1[i] ^ b1[i]);
        a1[i] ^= d1;
        b1[i] ^= d1;
    }
}

static D_TARGET_X25519_BMI2_ADX DVoid _ScalarMultBmi2Adx(const DByte z[32], const fe x1, fe outX) noexcept
{
    fe x2, z2, x3, z3, tmp0, tmp1;
    x2[0] = 1ULL;
    x2[1] = x2[2] = x2[3] = x2[4] = 0ULL;
    z2[0] = z2[1] = z2[2] = z2[3] = z2[4] = 0ULL;
    for (DInt32 i = 0; i < 5; ++i)
        x3[i] = x1[i];
    z3[0] = 1ULL;
    z3[1] = z3[2] = z3[3] = z3[4] = 0ULL;

    DByte swap = 0;
    for (DInt32 pos = 254; pos >= 0; pos--)
    {
        const DByte b = (DByte)((z[pos >> 3] >> (pos & 7)) & 1u);
        swap ^= b;
        fe_cswap2_adx(swap, x2, x3, z2, z3);
        swap = b;

        fe_sub_adx(tmp0, x3, z3);
        fe_sub_adx(tmp1, x2, z2);
        fe_add_adx(x2, x2, z2);
        fe_add_adx(z2, x3, z3);
        fe_mul_adx(z3, tmp0, x2);
        fe_mul_adx(z2, z2, tmp1);
        fe_sq_adx(tmp0, tmp1);
        fe_sq_adx(tmp1, x2);
        fe_add_adx(x3, z3, z2);
        fe_sub_adx(z2, z3, z2);
        fe_mul_adx(x2, tmp1, tmp0);
        fe_sub_adx(tmp1, tmp1, tmp0);
        fe_sq_adx(z2, z2);
        fe_mul121666_adx(z3, tmp1);
        fe_sq_adx(x3, x3);
        fe_add_adx(tmp0, tmp0, z3);
        fe_mul_adx(z3, x1, z2);
        fe_mul_adx(z2, tmp1, tmp0);
    }

    fe_cswap2_adx(swap, x2, x3, z2, z3);

    // Addition-chain inversion under BMI2+ADX
    fe z_2, z9, z11, z2_5_0, z2_10_0, z2_20_0, z2_50_0, z2_100_0, t;
    fe_sq_adx(z_2, z2);
    fe_sq_adx(t, z_2);
    fe_sq_adx(t, t);
    fe_mul_adx(z9, t, z2);
    fe_mul_adx(z11, z9, z_2);
    fe_sq_adx(t, z11);
    fe_mul_adx(z2_5_0, t, z9);

    fe_sq_adx(t, z2_5_0);
    for (DInt32 i = 1; i < 5; i++)
        fe_sq_adx(t, t);
    fe_mul_adx(z2_10_0, t, z2_5_0);

    fe_sq_adx(t, z2_10_0);
    for (DInt32 i = 1; i < 10; i++)
        fe_sq_adx(t, t);
    fe_mul_adx(z2_20_0, t, z2_10_0);

    fe_sq_adx(t, z2_20_0);
    for (DInt32 i = 1; i < 20; i++)
        fe_sq_adx(t, t);
    fe_mul_adx(t, t, z2_20_0);
    for (DInt32 i = 0; i < 10; i++)
        fe_sq_adx(t, t);
    fe_mul_adx(z2_50_0, t, z2_10_0);

    fe_sq_adx(t, z2_50_0);
    for (DInt32 i = 1; i < 50; i++)
        fe_sq_adx(t, t);
    fe_mul_adx(z2_100_0, t, z2_50_0);

    fe_sq_adx(t, z2_100_0);
    for (DInt32 i = 1; i < 100; i++)
        fe_sq_adx(t, t);
    fe_mul_adx(t, t, z2_100_0);
    for (DInt32 i = 0; i < 50; i++)
        fe_sq_adx(t, t);
    fe_mul_adx(t, t, z2_50_0);

    for (DInt32 i = 0; i < 5; i++)
        fe_sq_adx(t, t);
    fe_mul_adx(z2, t, z11);
    fe_mul_adx(outX, x2, z2);

    DSecureZero(x2, sizeof(x2));
    DSecureZero(z2, sizeof(z2));
    DSecureZero(x3, sizeof(x3));
    DSecureZero(z3, sizeof(z3));
    DSecureZero(tmp0, sizeof(tmp0));
    DSecureZero(tmp1, sizeof(tmp1));
    DSecureZero(z_2, sizeof(z_2));
    DSecureZero(z9, sizeof(z9));
    DSecureZero(z11, sizeof(z11));
    DSecureZero(z2_5_0, sizeof(z2_5_0));
    DSecureZero(z2_10_0, sizeof(z2_10_0));
    DSecureZero(z2_20_0, sizeof(z2_20_0));
    DSecureZero(z2_50_0, sizeof(z2_50_0));
    DSecureZero(z2_100_0, sizeof(z2_100_0));
    DSecureZero(t, sizeof(t));
}
#endif

}  // namespace

DVoid DCurve25519::ScalarMult(const DByte scalar[X25519_KEY_SIZE], const DByte basePoint[X25519_KEY_SIZE],
                              DByte out[X25519_KEY_SIZE])
{
    if (out == NULL) return;
    if (scalar == NULL || basePoint == NULL)
    {
        DStdLib::memset(out, 0, X25519_KEY_SIZE);
        return;
    }

    DByte z[32];
    DMemCopy(z, 32, scalar, 32);
    z[0] &= 248u;
    z[31] = (DByte)((z[31] & 127u) | 64u);

    fe x1, x2, z2, x3, z3, tmp0, tmp1;
    fe_frombytes(x1, basePoint);

#if D_X25519_HAS_BMI2_ADX
    if (DCPUFeature::HasBMI2() && DCPUFeature::HasADX())
    {
        _ScalarMultBmi2Adx(z, x1, x2);
        fe_tobytes(out, x2);
        DSecureZero(z, sizeof(z));
        DSecureZero(x1, sizeof(x1));
        DSecureZero(x2, sizeof(x2));
        return;
    }
#endif

    fe_one(x2);
    fe_zero(z2);
    fe_copy(x3, x1);
    fe_one(z3);

    DByte swap = 0;
    for (DInt32 pos = 254; pos >= 0; pos--)
    {
        const DByte b = (DByte)((z[pos >> 3] >> (pos & 7)) & 1u);
        swap ^= b;
        fe_cswap2(swap, x2, x3, z2, z3);
        swap = b;

        fe_sub(tmp0, x3, z3);
        fe_sub(tmp1, x2, z2);
        fe_add(x2, x2, z2);
        fe_add(z2, x3, z3);
        fe_mul(z3, tmp0, x2);
        fe_mul(z2, z2, tmp1);
        fe_sq(tmp0, tmp1);
        fe_sq(tmp1, x2);
        fe_add(x3, z3, z2);
        fe_sub(z2, z3, z2);
        fe_mul(x2, tmp1, tmp0);
        fe_sub(tmp1, tmp1, tmp0);
        fe_sq(z2, z2);
        fe_mul121666(z3, tmp1);
        fe_sq(x3, x3);
        fe_add(tmp0, tmp0, z3);
        fe_mul(z3, x1, z2);
        fe_mul(z2, tmp1, tmp0);
    }

    fe_cswap2(swap, x2, x3, z2, z3);

    fe_invert(z2, z2);
    fe_mul(x2, x2, z2);
    fe_tobytes(out, x2);

    DSecureZero(z, sizeof(z));
    DSecureZero(x1, sizeof(x1));
    DSecureZero(x2, sizeof(x2));
    DSecureZero(z2, sizeof(z2));
    DSecureZero(x3, sizeof(x3));
    DSecureZero(z3, sizeof(z3));
    DSecureZero(tmp0, sizeof(tmp0));
    DSecureZero(tmp1, sizeof(tmp1));
}

DVoid DCurve25519::DerivePublicKey(const DByte privKey[X25519_KEY_SIZE], DByte pubKey[X25519_KEY_SIZE])
{
    if (pubKey == NULL) return;
    if (privKey == NULL)
    {
        DStdLib::memset(pubKey, 0, X25519_KEY_SIZE);
        return;
    }
    DByte u9[X25519_KEY_SIZE] = { 0 };
    u9[0] = 9u;
    ScalarMult(privKey, u9, pubKey);
    DSecureZero(u9, sizeof(u9));
}

DBool DCurve25519::ComputeShared(const DByte privKey[X25519_KEY_SIZE], const DByte peerPub[X25519_KEY_SIZE],
                                 DByte shared[X25519_KEY_SIZE])
{
    if (shared == NULL) return false;
    if (privKey == NULL || peerPub == NULL)
    {
        DSecureZero(shared, X25519_KEY_SIZE);
        return false;
    }
    ScalarMult(privKey, peerPub, shared);

    // RFC 7748 §6.1: constant-time all-zero check (rejects all 8 low-order points and their p-aliases)
    if (DSecureCompare::IsZero(shared, X25519_KEY_SIZE) != 0)
    {
        DSecureZero(shared, X25519_KEY_SIZE);
        return false;
    }
    return true;
}

DBuffer DCurve25519::DerivePublicKey(const DBuffer& privKey)
{
    if (privKey.GetSize() != X25519_KEY_SIZE) return DBuffer();
    DBuffer pub((DUInt32)X25519_KEY_SIZE);
    if (pub.GetSize() != (DUInt32)X25519_KEY_SIZE) return DBuffer();
    DerivePublicKey(privKey.GetBuf(), pub.GetBuf());
    return pub;
}

DBuffer DCurve25519::ComputeShared(const DBuffer& privKey, const DBuffer& peerPub)
{
    if (privKey.GetSize() != X25519_KEY_SIZE || peerPub.GetSize() != X25519_KEY_SIZE) return DBuffer();
    DBuffer shared((DUInt32)X25519_KEY_SIZE);
    if (shared.GetSize() != (DUInt32)X25519_KEY_SIZE) return DBuffer();
    if (!ComputeShared(privKey.GetBuf(), peerPub.GetBuf(), shared.GetBuf()))
    {
        shared.SecureWipe();
        return DBuffer();
    }
    return shared;
}
