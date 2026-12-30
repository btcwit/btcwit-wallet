//
//  DGHASHARM.cpp
//
//  ARMv8 PMULL / PMULL2 accelerated GF(2^128) & 4-way aggregated GHASH.
//

#include "DGHASHARM.h"
#include "DSecureCompare.h"
#include "Base/DStdLib.h"

#if defined(D_ARCH_ARM64)
#include <arm_neon.h>
#define HAVE_ARMPMULL 1
#else
#define HAVE_ARMPMULL 0
#endif

#if HAVE_ARMPMULL

#if defined(D_CC_CLANG)
#define D_TARGET_CRYPTO __attribute__((target("aes")))
#elif defined(D_CC_GCC)
#define D_TARGET_CRYPTO __attribute__((target("+crypto")))
#else
#define D_TARGET_CRYPTO
#endif

[[maybe_unused]] static D_TARGET_CRYPTO uint64x2_t ReflectLoad(const DByte b[16])
{
    return vreinterpretq_u64_u8(vrbitq_u8(vld1q_u8(b)));
}

[[maybe_unused]] static D_TARGET_CRYPTO DVoid ReflectStore(DByte b[16], uint64x2_t v)
{
    vst1q_u8(b, vrbitq_u8(vreinterpretq_u8_u64(v)));
}

[[maybe_unused]] static D_TARGET_CRYPTO uint64x2_t pmull_lo(uint64x2_t a, uint64x2_t b)
{
    poly64_t a_lo = (poly64_t)vgetq_lane_u64(a, 0);
    poly64_t b_lo = (poly64_t)vgetq_lane_u64(b, 0);
    return vreinterpretq_u64_p128(vmull_p64(a_lo, b_lo));
}

[[maybe_unused]] static D_TARGET_CRYPTO uint64x2_t pmull_hi(uint64x2_t a, uint64x2_t b)
{
#if defined(D_CC_GCC) || defined(D_CC_CLANG)
    return vreinterpretq_u64_p128(vmull_high_p64(vreinterpretq_p64_u64(a), vreinterpretq_p64_u64(b)));
#else
    poly64_t a_hi = (poly64_t)vgetq_lane_u64(a, 1);
    poly64_t b_hi = (poly64_t)vgetq_lane_u64(b, 1);
    return vreinterpretq_u64_p128(vmull_p64(a_hi, b_hi));
#endif
}

// Karatsuba 128x128 -> 256 carry-less multiply (3 PMULLs instead of 4).
[[maybe_unused]] static D_TARGET_CRYPTO uint64x2_t Gf128MulStd_NoReduce_Lo(uint64x2_t a, uint64x2_t b,
                                                                           uint64x2_t* hi_out)
{
    uint64x2_t z = vdupq_n_u64(0);
    uint64x2_t lo = pmull_lo(a, b);
    uint64x2_t hi = pmull_hi(a, b);
    uint64x2_t a_xor = veorq_u64(a, vextq_u64(a, z, 1));
    uint64x2_t b_xor = veorq_u64(b, vextq_u64(b, z, 1));
    uint64x2_t mid = pmull_lo(a_xor, b_xor);
    mid = veorq_u64(mid, veorq_u64(lo, hi));

    uint64x2_t mid_shl = vextq_u64(z, mid, 1);
    uint64x2_t mid_shr = vextq_u64(mid, z, 1);
    lo = veorq_u64(lo, mid_shl);
    hi = veorq_u64(hi, mid_shr);
    *hi_out = hi;
    return lo;
}

[[maybe_unused]] static D_TARGET_CRYPTO uint64x2_t Gf128Reduce(uint64x2_t lo, uint64x2_t hi)
{
    const poly64_t k87 = (poly64_t)0x87;
    uint64x2_t z = vdupq_n_u64(0);

    uint64x2_t t1 = vreinterpretq_u64_p128(vmull_p64((poly64_t)vgetq_lane_u64(hi, 0), k87));
    lo = veorq_u64(lo, t1);

    uint64x2_t t2 = vreinterpretq_u64_p128(vmull_p64((poly64_t)vgetq_lane_u64(hi, 1), k87));
    uint64x2_t t2_lo = vextq_u64(z, t2, 1);
    uint64x2_t t2_hi = vextq_u64(t2, z, 1);
    lo = veorq_u64(lo, t2_lo);

    uint64x2_t t3 = vreinterpretq_u64_p128(vmull_p64((poly64_t)vgetq_lane_u64(t2_hi, 0), k87));
    lo = veorq_u64(lo, t3);
    return lo;
}

[[maybe_unused]] static D_TARGET_CRYPTO uint64x2_t Gf128MulStd(uint64x2_t a, uint64x2_t b)
{
    uint64x2_t hi;
    uint64x2_t lo = Gf128MulStd_NoReduce_Lo(a, b, &hi);
    return Gf128Reduce(lo, hi);
}

D_TARGET_CRYPTO DVoid DGHASHARM::Gf128Mul(const DByte x[16], const DByte y[16], DByte z[16])
{
    if (z == NULL) return;
    if (x == NULL || y == NULL)
    {
        DStdLib::memset(z, 0, 16);
        return;
    }
    uint64x2_t a = ReflectLoad(x);
    uint64x2_t b = ReflectLoad(y);
    uint64x2_t r = Gf128MulStd(a, b);
    ReflectStore(z, r);
    DSecureZero(&a, sizeof(a));
    DSecureZero(&b, sizeof(b));
    DSecureZero(&r, sizeof(r));
}

D_TARGET_CRYPTO DVoid DGHASHARM::PrecomputeH4(const DByte H[16], DByte hPowsOut[64])
{
    if (hPowsOut == NULL) return;
    if (H == NULL)
    {
        DStdLib::memset(hPowsOut, 0, 64);
        return;
    }
    uint64x2_t H1 = ReflectLoad(H);
    uint64x2_t H2 = Gf128MulStd(H1, H1);
    uint64x2_t H3 = Gf128MulStd(H2, H1);
    uint64x2_t H4 = Gf128MulStd(H3, H1);
    vst1q_u8(hPowsOut + 0, vreinterpretq_u8_u64(H4));
    vst1q_u8(hPowsOut + 16, vreinterpretq_u8_u64(H3));
    vst1q_u8(hPowsOut + 32, vreinterpretq_u8_u64(H2));
    vst1q_u8(hPowsOut + 48, vreinterpretq_u8_u64(H1));
    DSecureZero(&H1, sizeof(H1));
    DSecureZero(&H2, sizeof(H2));
    DSecureZero(&H3, sizeof(H3));
    DSecureZero(&H4, sizeof(H4));
}

D_TARGET_CRYPTO DVoid DGHASHARM::Ghash4(DByte Y[16], const DByte hPows[64], const DByte blocks[64])
{
    if (Y == NULL || hPows == NULL || blocks == NULL) return;
    GhashBlocks(Y, hPows, blocks, 4);
}

D_TARGET_CRYPTO DVoid DGHASHARM::GhashBlocks(DByte Y[16], const DByte hPows[64], const DByte* blocks, DInt32 numBlocks)
{
    if (Y == NULL || hPows == NULL || blocks == NULL || numBlocks <= 0) return;

    uint64x2_t H4 = vreinterpretq_u64_u8(vld1q_u8(hPows + 0));
    uint64x2_t H3 = vreinterpretq_u64_u8(vld1q_u8(hPows + 16));
    uint64x2_t H2 = vreinterpretq_u64_u8(vld1q_u8(hPows + 32));
    uint64x2_t H1 = vreinterpretq_u64_u8(vld1q_u8(hPows + 48));

    uint64x2_t y = ReflectLoad(Y);

    DInt32 idx = 0;
    while (idx + 4 <= numBlocks)
    {
        const DByte* p = blocks + (DSizeT)idx * 16;
        uint64x2_t x0 = veorq_u64(ReflectLoad(p + 0), y);
        uint64x2_t x1 = ReflectLoad(p + 16);
        uint64x2_t x2 = ReflectLoad(p + 32);
        uint64x2_t x3 = ReflectLoad(p + 48);

        uint64x2_t lo0, hi0, lo1, hi1, lo2, hi2, lo3, hi3;
        lo0 = Gf128MulStd_NoReduce_Lo(x0, H4, &hi0);
        lo1 = Gf128MulStd_NoReduce_Lo(x1, H3, &hi1);
        lo2 = Gf128MulStd_NoReduce_Lo(x2, H2, &hi2);
        lo3 = Gf128MulStd_NoReduce_Lo(x3, H1, &hi3);

        uint64x2_t lo = veorq_u64(veorq_u64(lo0, lo1), veorq_u64(lo2, lo3));
        uint64x2_t hi = veorq_u64(veorq_u64(hi0, hi1), veorq_u64(hi2, hi3));
        y = Gf128Reduce(lo, hi);
        idx += 4;
    }

    const DInt32 rem = numBlocks - idx;
    if (rem == 3)
    {
        const DByte* p = blocks + (DSizeT)idx * 16;
        uint64x2_t x0 = veorq_u64(ReflectLoad(p + 0), y);
        uint64x2_t x1 = ReflectLoad(p + 16);
        uint64x2_t x2 = ReflectLoad(p + 32);
        uint64x2_t lo0, hi0, lo1, hi1, lo2, hi2;
        lo0 = Gf128MulStd_NoReduce_Lo(x0, H3, &hi0);
        lo1 = Gf128MulStd_NoReduce_Lo(x1, H2, &hi1);
        lo2 = Gf128MulStd_NoReduce_Lo(x2, H1, &hi2);
        uint64x2_t lo = veorq_u64(veorq_u64(lo0, lo1), lo2);
        uint64x2_t hi = veorq_u64(veorq_u64(hi0, hi1), hi2);
        y = Gf128Reduce(lo, hi);
    }
    else if (rem == 2)
    {
        const DByte* p = blocks + (DSizeT)idx * 16;
        uint64x2_t x0 = veorq_u64(ReflectLoad(p + 0), y);
        uint64x2_t x1 = ReflectLoad(p + 16);
        uint64x2_t lo0, hi0, lo1, hi1;
        lo0 = Gf128MulStd_NoReduce_Lo(x0, H2, &hi0);
        lo1 = Gf128MulStd_NoReduce_Lo(x1, H1, &hi1);
        y = Gf128Reduce(veorq_u64(lo0, lo1), veorq_u64(hi0, hi1));
    }
    else if (rem == 1)
    {
        const DByte* p = blocks + (DSizeT)idx * 16;
        uint64x2_t x0 = veorq_u64(ReflectLoad(p + 0), y);
        y = Gf128MulStd(x0, H1);
    }

    ReflectStore(Y, y);
    DSecureZero(&H1, sizeof(H1));
    DSecureZero(&H2, sizeof(H2));
    DSecureZero(&H3, sizeof(H3));
    DSecureZero(&H4, sizeof(H4));
    DSecureZero(&y, sizeof(y));
}

#else  // !HAVE_ARMPMULL

DVoid DGHASHARM::Gf128Mul(const DByte[16], const DByte[16], DByte z[16])
{
    if (z == NULL) return;
    DStdLib::memset(z, 0, 16);
}
DVoid DGHASHARM::PrecomputeH4(const DByte[16], DByte hPowsOut[64])
{
    if (hPowsOut == NULL) return;
    DStdLib::memset(hPowsOut, 0, 64);
}
DVoid DGHASHARM::Ghash4(DByte[16], const DByte[64], const DByte[64]) {}
DVoid DGHASHARM::GhashBlocks(DByte[16], const DByte[64], const DByte*, DInt32) {}

#endif
