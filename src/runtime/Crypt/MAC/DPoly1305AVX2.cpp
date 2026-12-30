//
//  DPoly1305AVX2.cpp
//
//  Poly1305 4-lane independent-accumulator AVX2 main loop (zero horizontal sync
//  in hot loop; single r^4/r^3/r^2/r^1 fold at exit).
//

#include "DPoly1305AVX2.h"
#include "Base/DStdLib.h"
#include "Crypt/Misc/DCPUFeature.h"

#if defined(D_ARCH_X86_ANY)
#include <immintrin.h>
#define D_HAVE_POLY_AVX2 1
#else
#define D_HAVE_POLY_AVX2 0
#endif

#define D_POLY_MASK26 0x3FFFFFFu

#if D_HAVE_POLY_AVX2

namespace
{

[[maybe_unused]] static DVoid MulMod26(DUInt32 out[5], const DUInt32 a[5], const DUInt32 b[5]) noexcept
{
    const DUInt32 b1 = b[1] * 5u;
    const DUInt32 b2 = b[2] * 5u;
    const DUInt32 b3 = b[3] * 5u;
    const DUInt32 b4 = b[4] * 5u;

    const DUInt64 d0 =
        (DUInt64)a[0] * b[0] + (DUInt64)a[1] * b4 + (DUInt64)a[2] * b3 + (DUInt64)a[3] * b2 + (DUInt64)a[4] * b1;
    DUInt64 d1 =
        (DUInt64)a[0] * b[1] + (DUInt64)a[1] * b[0] + (DUInt64)a[2] * b4 + (DUInt64)a[3] * b3 + (DUInt64)a[4] * b2;
    DUInt64 d2 =
        (DUInt64)a[0] * b[2] + (DUInt64)a[1] * b[1] + (DUInt64)a[2] * b[0] + (DUInt64)a[3] * b4 + (DUInt64)a[4] * b3;
    DUInt64 d3 =
        (DUInt64)a[0] * b[3] + (DUInt64)a[1] * b[2] + (DUInt64)a[2] * b[1] + (DUInt64)a[3] * b[0] + (DUInt64)a[4] * b4;
    DUInt64 d4 = (DUInt64)a[0] * b[4] + (DUInt64)a[1] * b[3] + (DUInt64)a[2] * b[2] + (DUInt64)a[3] * b[1] +
                 (DUInt64)a[4] * b[0];

    DUInt64 c;
    c = d0 >> 26;
    DUInt64 o0 = d0 & D_POLY_MASK26;
    d1 += c;
    c = d1 >> 26;
    DUInt64 o1 = d1 & D_POLY_MASK26;
    d2 += c;
    c = d2 >> 26;
    DUInt64 o2 = d2 & D_POLY_MASK26;
    d3 += c;
    c = d3 >> 26;
    DUInt64 o3 = d3 & D_POLY_MASK26;
    d4 += c;
    c = d4 >> 26;
    DUInt64 o4 = d4 & D_POLY_MASK26;

    o0 += c * 5ULL;
    c = o0 >> 26;
    o0 &= D_POLY_MASK26;
    o1 += c;
    c = o1 >> 26;
    o1 &= D_POLY_MASK26;
    o2 += c;

    out[0] = (DUInt32)o0;
    out[1] = (DUInt32)o1;
    out[2] = (DUInt32)o2;
    out[3] = (DUInt32)o3;
    out[4] = (DUInt32)o4;
}

[[maybe_unused]]
#if defined(D_CC_CLANG) || defined(D_CC_GCC)
__attribute__((target("avx2")))
#endif
static inline DUInt64 HSumEpi64(__m256i v) noexcept
{
    const __m128i vlo = _mm256_castsi256_si128(v);
    const __m128i vhi = _mm256_extracti128_si256(v, 1);
    const __m128i s128 = _mm_add_epi64(vlo, vhi);
    const __m128i shuf = _mm_unpackhi_epi64(s128, s128);
    const __m128i tot = _mm_add_epi64(s128, shuf);
#if defined(D_ARCH_X64)
    return (DUInt64)_mm_cvtsi128_si64(tot);
#else
    DUInt64 out = 0;
    _mm_storel_epi64((__m128i*)&out, tot);
    return out;
#endif
}

[[maybe_unused]]
#if defined(D_CC_CLANG) || defined(D_CC_GCC)
__attribute__((target("avx2")))
#endif
static DSizeT Poly1305Blocks4Core(DUInt32 h[5], const DUInt32 r[5], const DByte* m, DSizeT groups) noexcept
{
    if (h == NULL || r == NULL || m == NULL || groups == 0) return 0;

    DUInt32 pr1[5], pr2[5], pr3[5], pr4[5];
    for (DInt32 i = 0; i < 5; i++)
        pr1[i] = r[i];
    MulMod26(pr2, pr1, pr1);  // r^2
    MulMod26(pr3, pr2, pr1);  // r^3
    MulMod26(pr4, pr2, pr2);  // r^4

    const __m256i mask26 = _mm256_set1_epi64x((DInt64)D_POLY_MASK26);
    const __m256i hibitVec = _mm256_set1_epi64x((DInt64)(1ULL << 24));

    // Load initial group (4 blocks) into 4 independent lane accumulators H0..H4, adding h into lane 0
    __m256i H0, H1, H2, H3, H4;
    {
        const __m256i v01 = _mm256_loadu_si256((const __m256i*)(m + 0));
        const __m256i v23 = _mm256_loadu_si256((const __m256i*)(m + 32));
        const __m256i lo = _mm256_permute4x64_epi64(_mm256_unpacklo_epi64(v01, v23), 0xD8);
        const __m256i hi = _mm256_permute4x64_epi64(_mm256_unpackhi_epi64(v01, v23), 0xD8);

        H0 = _mm256_add_epi64(_mm256_and_si256(lo, mask26), _mm256_set_epi64x(0, 0, 0, (DInt64)h[0]));
        H1 = _mm256_add_epi64(_mm256_and_si256(_mm256_srli_epi64(lo, 26), mask26),
                              _mm256_set_epi64x(0, 0, 0, (DInt64)h[1]));
        H2 = _mm256_add_epi64(
            _mm256_and_si256(_mm256_or_si256(_mm256_srli_epi64(lo, 52), _mm256_slli_epi64(hi, 12)), mask26),
            _mm256_set_epi64x(0, 0, 0, (DInt64)h[2]));
        H3 = _mm256_add_epi64(_mm256_and_si256(_mm256_srli_epi64(hi, 14), mask26),
                              _mm256_set_epi64x(0, 0, 0, (DInt64)h[3]));
        H4 = _mm256_add_epi64(_mm256_or_si256(_mm256_srli_epi64(hi, 40), hibitVec),
                              _mm256_set_epi64x(0, 0, 0, (DInt64)h[4]));
        m += 64;
    }

    // Main loop: 4 completely independent lane streams multiplied by r^4 (zero horizontal reduction!)
    if (groups > 1)
    {
        const __m256i R4_0 = _mm256_set1_epi64x((DInt64)pr4[0]);
        const __m256i R4_1 = _mm256_set1_epi64x((DInt64)pr4[1]);
        const __m256i R4_2 = _mm256_set1_epi64x((DInt64)pr4[2]);
        const __m256i R4_3 = _mm256_set1_epi64x((DInt64)pr4[3]);
        const __m256i R4_4 = _mm256_set1_epi64x((DInt64)pr4[4]);
        const __m256i S4_1 = _mm256_set1_epi64x((DInt64)(pr4[1] * 5u));
        const __m256i S4_2 = _mm256_set1_epi64x((DInt64)(pr4[2] * 5u));
        const __m256i S4_3 = _mm256_set1_epi64x((DInt64)(pr4[3] * 5u));
        const __m256i S4_4 = _mm256_set1_epi64x((DInt64)(pr4[4] * 5u));

        for (DSizeT g = 1; g < groups; g++)
        {
            const __m256i v01 = _mm256_loadu_si256((const __m256i*)(m + 0));
            const __m256i v23 = _mm256_loadu_si256((const __m256i*)(m + 32));
            const __m256i lo = _mm256_permute4x64_epi64(_mm256_unpacklo_epi64(v01, v23), 0xD8);
            const __m256i hi = _mm256_permute4x64_epi64(_mm256_unpackhi_epi64(v01, v23), 0xD8);

            __m256i d0 = _mm256_mul_epu32(H0, R4_0);
            d0 = _mm256_add_epi64(d0, _mm256_mul_epu32(H1, S4_4));
            d0 = _mm256_add_epi64(d0, _mm256_mul_epu32(H2, S4_3));
            d0 = _mm256_add_epi64(d0, _mm256_mul_epu32(H3, S4_2));
            d0 = _mm256_add_epi64(d0, _mm256_mul_epu32(H4, S4_1));

            __m256i d1 = _mm256_mul_epu32(H0, R4_1);
            d1 = _mm256_add_epi64(d1, _mm256_mul_epu32(H1, R4_0));
            d1 = _mm256_add_epi64(d1, _mm256_mul_epu32(H2, S4_4));
            d1 = _mm256_add_epi64(d1, _mm256_mul_epu32(H3, S4_3));
            d1 = _mm256_add_epi64(d1, _mm256_mul_epu32(H4, S4_2));

            __m256i d2 = _mm256_mul_epu32(H0, R4_2);
            d2 = _mm256_add_epi64(d2, _mm256_mul_epu32(H1, R4_1));
            d2 = _mm256_add_epi64(d2, _mm256_mul_epu32(H2, R4_0));
            d2 = _mm256_add_epi64(d2, _mm256_mul_epu32(H3, S4_4));
            d2 = _mm256_add_epi64(d2, _mm256_mul_epu32(H4, S4_3));

            __m256i d3 = _mm256_mul_epu32(H0, R4_3);
            d3 = _mm256_add_epi64(d3, _mm256_mul_epu32(H1, R4_2));
            d3 = _mm256_add_epi64(d3, _mm256_mul_epu32(H2, R4_1));
            d3 = _mm256_add_epi64(d3, _mm256_mul_epu32(H3, R4_0));
            d3 = _mm256_add_epi64(d3, _mm256_mul_epu32(H4, S4_4));

            __m256i d4 = _mm256_mul_epu32(H0, R4_4);
            d4 = _mm256_add_epi64(d4, _mm256_mul_epu32(H1, R4_3));
            d4 = _mm256_add_epi64(d4, _mm256_mul_epu32(H2, R4_2));
            d4 = _mm256_add_epi64(d4, _mm256_mul_epu32(H3, R4_1));
            d4 = _mm256_add_epi64(d4, _mm256_mul_epu32(H4, R4_0));

            // Full 64-bit 4-lane parallel carry propagation (zero scalar stalls)
            __m256i c = _mm256_srli_epi64(d0, 26);
            H0 = _mm256_and_si256(d0, mask26);
            d1 = _mm256_add_epi64(d1, c);
            c = _mm256_srli_epi64(d1, 26);
            H1 = _mm256_and_si256(d1, mask26);
            d2 = _mm256_add_epi64(d2, c);
            c = _mm256_srli_epi64(d2, 26);
            H2 = _mm256_and_si256(d2, mask26);
            d3 = _mm256_add_epi64(d3, c);
            c = _mm256_srli_epi64(d3, 26);
            H3 = _mm256_and_si256(d3, mask26);
            d4 = _mm256_add_epi64(d4, c);
            c = _mm256_srli_epi64(d4, 26);
            H4 = _mm256_and_si256(d4, mask26);

            // H0 += c * 5
            H0 = _mm256_add_epi64(H0, _mm256_add_epi64(c, _mm256_slli_epi64(c, 2)));
            c = _mm256_srli_epi64(H0, 26);
            H0 = _mm256_and_si256(H0, mask26);
            H1 = _mm256_add_epi64(H1, c);

            // Add next 4 message blocks directly into H0..H4
            H0 = _mm256_add_epi64(H0, _mm256_and_si256(lo, mask26));
            H1 = _mm256_add_epi64(H1, _mm256_and_si256(_mm256_srli_epi64(lo, 26), mask26));
            H2 = _mm256_add_epi64(
                H2, _mm256_and_si256(_mm256_or_si256(_mm256_srli_epi64(lo, 52), _mm256_slli_epi64(hi, 12)), mask26));
            H3 = _mm256_add_epi64(H3, _mm256_and_si256(_mm256_srli_epi64(hi, 14), mask26));
            H4 = _mm256_add_epi64(H4, _mm256_or_si256(_mm256_srli_epi64(hi, 40), hibitVec));

            m += 64;
        }
    }

    // Final single fold: lane 0..3 multiplied by (r^4, r^3, r^2, r^1) and summed ONCE
    __m256i PR[5], PS[5];
    for (DInt32 t = 0; t < 5; t++)
    {
        PR[t] = _mm256_set_epi64x((DInt64)pr1[t], (DInt64)pr2[t], (DInt64)pr3[t], (DInt64)pr4[t]);
        PS[t] = _mm256_set_epi64x((DInt64)(pr1[t] * 5u), (DInt64)(pr2[t] * 5u), (DInt64)(pr3[t] * 5u),
                                  (DInt64)(pr4[t] * 5u));
    }

    __m256i d0 = _mm256_mul_epu32(H0, PR[0]);
    d0 = _mm256_add_epi64(d0, _mm256_mul_epu32(H1, PS[4]));
    d0 = _mm256_add_epi64(d0, _mm256_mul_epu32(H2, PS[3]));
    d0 = _mm256_add_epi64(d0, _mm256_mul_epu32(H3, PS[2]));
    d0 = _mm256_add_epi64(d0, _mm256_mul_epu32(H4, PS[1]));

    __m256i d1 = _mm256_mul_epu32(H0, PR[1]);
    d1 = _mm256_add_epi64(d1, _mm256_mul_epu32(H1, PR[0]));
    d1 = _mm256_add_epi64(d1, _mm256_mul_epu32(H2, PS[4]));
    d1 = _mm256_add_epi64(d1, _mm256_mul_epu32(H3, PS[3]));
    d1 = _mm256_add_epi64(d1, _mm256_mul_epu32(H4, PS[2]));

    __m256i d2 = _mm256_mul_epu32(H0, PR[2]);
    d2 = _mm256_add_epi64(d2, _mm256_mul_epu32(H1, PR[1]));
    d2 = _mm256_add_epi64(d2, _mm256_mul_epu32(H2, PR[0]));
    d2 = _mm256_add_epi64(d2, _mm256_mul_epu32(H3, PS[4]));
    d2 = _mm256_add_epi64(d2, _mm256_mul_epu32(H4, PS[3]));

    __m256i d3 = _mm256_mul_epu32(H0, PR[3]);
    d3 = _mm256_add_epi64(d3, _mm256_mul_epu32(H1, PR[2]));
    d3 = _mm256_add_epi64(d3, _mm256_mul_epu32(H2, PR[1]));
    d3 = _mm256_add_epi64(d3, _mm256_mul_epu32(H3, PR[0]));
    d3 = _mm256_add_epi64(d3, _mm256_mul_epu32(H4, PS[4]));

    __m256i d4 = _mm256_mul_epu32(H0, PR[4]);
    d4 = _mm256_add_epi64(d4, _mm256_mul_epu32(H1, PR[3]));
    d4 = _mm256_add_epi64(d4, _mm256_mul_epu32(H2, PR[2]));
    d4 = _mm256_add_epi64(d4, _mm256_mul_epu32(H3, PR[1]));
    d4 = _mm256_add_epi64(d4, _mm256_mul_epu32(H4, PR[0]));

    DUInt64 dd0 = HSumEpi64(d0);
    DUInt64 dd1 = HSumEpi64(d1);
    DUInt64 dd2 = HSumEpi64(d2);
    DUInt64 dd3 = HSumEpi64(d3);
    DUInt64 dd4 = HSumEpi64(d4);

    DUInt64 c;
    c = dd0 >> 26;
    DUInt64 a0 = dd0 & D_POLY_MASK26;
    dd1 += c;
    c = dd1 >> 26;
    DUInt64 a1 = dd1 & D_POLY_MASK26;
    dd2 += c;
    c = dd2 >> 26;
    DUInt64 a2 = dd2 & D_POLY_MASK26;
    dd3 += c;
    c = dd3 >> 26;
    DUInt64 a3 = dd3 & D_POLY_MASK26;
    dd4 += c;
    c = dd4 >> 26;
    DUInt64 a4 = dd4 & D_POLY_MASK26;

    a0 += c * 5ULL;
    c = a0 >> 26;
    a0 &= D_POLY_MASK26;
    a1 += c;
    c = a1 >> 26;
    a1 &= D_POLY_MASK26;
    a2 += c;

    h[0] = (DUInt32)a0;
    h[1] = (DUInt32)a1;
    h[2] = (DUInt32)a2;
    h[3] = (DUInt32)a3;
    h[4] = (DUInt32)a4;

    DSecureZero(pr1, sizeof(pr1));
    DSecureZero(pr2, sizeof(pr2));
    DSecureZero(pr3, sizeof(pr3));
    DSecureZero(pr4, sizeof(pr4));
    DSecureZero(PR, sizeof(PR));
    DSecureZero(PS, sizeof(PS));
    _mm256_zeroupper();

    return groups * 64;
}

}  // namespace

DInt32 DPoly1305AVX2::Blocks4(DUInt32 h[5], const DUInt32 r[5], const DByte* m, DInt32 bytes)
{
    if (h == NULL || r == NULL || m == NULL || bytes < 64) return 0;
    if (!DCPUFeature::HasAVX2()) return 0;
    const DSizeT groups = (DSizeT)(bytes / 64);
    return (DInt32)Poly1305Blocks4Core(h, r, m, groups);
}

DSizeT DPoly1305AVX2::Blocks4Span(DUInt32 h[5], const DUInt32 r[5], const DByte* m, DSizeT bytes)
{
    if (h == NULL || r == NULL || m == NULL || bytes < 64) return 0;
    if (!DCPUFeature::HasAVX2()) return 0;
    const DSizeT groups = bytes / 64;
    return Poly1305Blocks4Core(h, r, m, groups);
}

#else  // !D_HAVE_POLY_AVX2

DInt32 DPoly1305AVX2::Blocks4(DUInt32*, const DUInt32*, const DByte*, DInt32)
{
    return 0;
}

DSizeT DPoly1305AVX2::Blocks4Span(DUInt32*, const DUInt32*, const DByte*, DSizeT)
{
    return 0;
}

#endif
