//
//  DGHASHNI.cpp
//
//  Intel PCLMULQDQ-accelerated GF(2^128) multiply & 4-way aggregated GHASH.
//  Uses Gueron/Kounavis SSSE3 pshufb bit-reflected domain + 2-PCLMUL reduction
//  when SSSE3 is present (15x fewer reflection ops), with pure SSE2 fallback.
//

#include "DGHASHNI.h"
#include "DCPUFeature.h"
#include "DSecureCompare.h"
#include "Base/DStdLib.h"

#if defined(D_ARCH_X86_ANY)
#include <wmmintrin.h>  // PCLMULQDQ
#include <tmmintrin.h>  // SSSE3 (pshufb)
#include <emmintrin.h>  // SSE2
#define HAVE_PCLMUL 1
#else
#define HAVE_PCLMUL 0
#endif

#if HAVE_PCLMUL

#if defined(D_CC_GCC) || defined(D_CC_CLANG)
#define D_TARGET_PCLMUL __attribute__((target("pclmul,sse2")))
#define D_TARGET_PCLMUL_SSSE3 __attribute__((target("pclmul,ssse3,sse2")))
#else
#define D_TARGET_PCLMUL
#define D_TARGET_PCLMUL_SSSE3
#endif

// ============================================================================
// Pure SSE2 + PCLMULQDQ fallback (no SSSE3 required)
// ============================================================================

[[maybe_unused]] static D_TARGET_PCLMUL __m128i ReflectBits128(__m128i v)
{
    v = _mm_or_si128(_mm_and_si128(_mm_srli_epi16(v, 4), _mm_set1_epi32((DInt32)0x0F0F0F0Fu)),
                     _mm_and_si128(_mm_slli_epi16(v, 4), _mm_set1_epi32((DInt32)0xF0F0F0F0u)));
    v = _mm_or_si128(_mm_and_si128(_mm_srli_epi16(v, 2), _mm_set1_epi32((DInt32)0x33333333u)),
                     _mm_and_si128(_mm_slli_epi16(v, 2), _mm_set1_epi32((DInt32)0xCCCCCCCCu)));
    v = _mm_or_si128(_mm_and_si128(_mm_srli_epi16(v, 1), _mm_set1_epi32((DInt32)0x55555555u)),
                     _mm_and_si128(_mm_slli_epi16(v, 1), _mm_set1_epi32((DInt32)0xAAAAAAAAu)));
    return v;
}

[[maybe_unused]] static D_TARGET_PCLMUL __m128i ReflectLoad(const DByte b[16])
{
    return ReflectBits128(_mm_loadu_si128((const __m128i*)b));
}

[[maybe_unused]] static D_TARGET_PCLMUL DVoid ReflectStore(DByte b[16], __m128i v)
{
    _mm_storeu_si128((__m128i*)b, ReflectBits128(v));
}

[[maybe_unused]] static D_TARGET_PCLMUL __m128i Gf128MulStd_NoReduce_Lo(__m128i a, __m128i b, __m128i* hi_out)
{
    __m128i lo = _mm_clmulepi64_si128(a, b, 0x00);
    __m128i hi = _mm_clmulepi64_si128(a, b, 0x11);
    __m128i a_xor = _mm_xor_si128(a, _mm_srli_si128(a, 8));
    __m128i b_xor = _mm_xor_si128(b, _mm_srli_si128(b, 8));
    __m128i mid = _mm_clmulepi64_si128(a_xor, b_xor, 0x00);
    mid = _mm_xor_si128(mid, _mm_xor_si128(lo, hi));
    lo = _mm_xor_si128(lo, _mm_slli_si128(mid, 8));
    hi = _mm_xor_si128(hi, _mm_srli_si128(mid, 8));
    *hi_out = hi;
    return lo;
}

[[maybe_unused]] static D_TARGET_PCLMUL __m128i Gf128Reduce(__m128i lo, __m128i hi)
{
    const __m128i poly = _mm_setr_epi32(0x87, 0, 0, 0);
    __m128i t1 = _mm_clmulepi64_si128(hi, poly, 0x00);
    __m128i t2 = _mm_clmulepi64_si128(hi, poly, 0x01);
    lo = _mm_xor_si128(lo, t1);
    __m128i t2_lo = _mm_slli_si128(t2, 8);
    __m128i t2_hi = _mm_srli_si128(t2, 8);
    lo = _mm_xor_si128(lo, t2_lo);
    __m128i t3 = _mm_clmulepi64_si128(t2_hi, poly, 0x00);
    lo = _mm_xor_si128(lo, t3);
    return lo;
}

[[maybe_unused]] static D_TARGET_PCLMUL __m128i Gf128MulStd(__m128i a, __m128i b)
{
    __m128i hi;
    __m128i lo = Gf128MulStd_NoReduce_Lo(a, b, &hi);
    return Gf128Reduce(lo, hi);
}

// ============================================================================
// Fast SSSE3 + PCLMULQDQ Gueron/Kounavis Reflected GHASH (1 pshufb + 2-PCLMUL reduce)
// ============================================================================

[[maybe_unused]] static D_TARGET_PCLMUL_SSSE3 __m128i Gf128ShiftLeft1Reflected(__m128i h)
{
    // Multiply reflected element by x mod (x^128 + x^127 + x^126 + x^121 + 1)
    __m128i carryMask = _mm_shuffle_epi32(_mm_srai_epi32(h, 31), 0xFF);
    __m128i loCarry = _mm_slli_si128(_mm_srli_epi64(h, 63), 8);
    __m128i shifted = _mm_or_si128(_mm_slli_epi64(h, 1), loCarry);
    __m128i polyFull = _mm_set_epi32((DInt32)0xC2000000u, 0, 0, 1);
    return _mm_xor_si128(shifted, _mm_and_si128(carryMask, polyFull));
}

[[maybe_unused]] static D_TARGET_PCLMUL_SSSE3 __m128i Gf128ReduceReflected(__m128i lo, __m128i hi)
{
    const __m128i poly = _mm_set_epi32((DInt32)0xC2000000u, 0, 0, 0);
    __m128i v0 = _mm_clmulepi64_si128(lo, poly, 0x10);
    lo = _mm_xor_si128(_mm_shuffle_epi32(lo, 0x4E), v0);
    __m128i v1 = _mm_clmulepi64_si128(lo, poly, 0x10);
    lo = _mm_shuffle_epi32(lo, 0x4E);
    return _mm_xor_si128(_mm_xor_si128(hi, lo), v1);
}

[[maybe_unused]] static D_TARGET_PCLMUL_SSSE3 __m128i Gf128MulReflected(__m128i a, __m128i b)
{
    __m128i lo = _mm_clmulepi64_si128(a, b, 0x00);
    __m128i hi = _mm_clmulepi64_si128(a, b, 0x11);
    __m128i ax = _mm_xor_si128(a, _mm_srli_si128(a, 8));
    __m128i bx = _mm_xor_si128(b, _mm_srli_si128(b, 8));
    __m128i mid = _mm_clmulepi64_si128(ax, bx, 0x00);
    mid = _mm_xor_si128(mid, _mm_xor_si128(lo, hi));
    lo = _mm_xor_si128(lo, _mm_slli_si128(mid, 8));
    hi = _mm_xor_si128(hi, _mm_srli_si128(mid, 8));
    return Gf128ReduceReflected(lo, hi);
}

[[maybe_unused]] static D_TARGET_PCLMUL_SSSE3 DVoid Gf128MulFast(const DByte x[16], const DByte y[16], DByte z[16])
{
    const __m128i bswap = _mm_setr_epi8(15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0);
    __m128i a = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)x), bswap);
    __m128i b = Gf128ShiftLeft1Reflected(_mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)y), bswap));
    __m128i r = Gf128MulReflected(a, b);
    _mm_storeu_si128((__m128i*)z, _mm_shuffle_epi8(r, bswap));
    DSecureZero(&a, sizeof(a));
    DSecureZero(&b, sizeof(b));
    DSecureZero(&r, sizeof(r));
}

[[maybe_unused]] static D_TARGET_PCLMUL_SSSE3 DVoid PrecomputeH4Fast(const DByte H[16], DByte hPowsOut[64])
{
    const __m128i bswap = _mm_setr_epi8(15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0);
    __m128i H1 = Gf128ShiftLeft1Reflected(_mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)H), bswap));
    __m128i H2 = Gf128MulReflected(H1, H1);
    __m128i H3 = Gf128MulReflected(H2, H1);
    __m128i H4 = Gf128MulReflected(H3, H1);
    _mm_storeu_si128((__m128i*)(hPowsOut + 0), H4);
    _mm_storeu_si128((__m128i*)(hPowsOut + 16), H3);
    _mm_storeu_si128((__m128i*)(hPowsOut + 32), H2);
    _mm_storeu_si128((__m128i*)(hPowsOut + 48), H1);
    DSecureZero(&H1, sizeof(H1));
    DSecureZero(&H2, sizeof(H2));
    DSecureZero(&H3, sizeof(H3));
    DSecureZero(&H4, sizeof(H4));
}

[[maybe_unused]] static D_TARGET_PCLMUL_SSSE3 DVoid GhashBlocksFast(DByte Y[16], const DByte hPows[64],
                                                                    const DByte* blocks, DInt32 numBlocks)
{
    const __m128i bswap = _mm_setr_epi8(15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0);
    const __m128i H4 = _mm_loadu_si128((const __m128i*)(hPows + 0));
    const __m128i H3 = _mm_loadu_si128((const __m128i*)(hPows + 16));
    const __m128i H2 = _mm_loadu_si128((const __m128i*)(hPows + 32));
    const __m128i H1 = _mm_loadu_si128((const __m128i*)(hPows + 48));
    const __m128i H4x = _mm_xor_si128(H4, _mm_srli_si128(H4, 8));
    const __m128i H3x = _mm_xor_si128(H3, _mm_srli_si128(H3, 8));
    const __m128i H2x = _mm_xor_si128(H2, _mm_srli_si128(H2, 8));
    const __m128i H1x = _mm_xor_si128(H1, _mm_srli_si128(H1, 8));

    __m128i y = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)Y), bswap);

    DInt32 idx = 0;
    while (idx + 4 <= numBlocks)
    {
        const DByte* p = blocks + (DSizeT)idx * 16;
        __m128i x0 = _mm_xor_si128(_mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(p + 0)), bswap), y);
        __m128i x1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(p + 16)), bswap);
        __m128i x2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(p + 32)), bswap);
        __m128i x3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(p + 48)), bswap);

        __m128i lo = _mm_clmulepi64_si128(x0, H4, 0x00);
        __m128i hi = _mm_clmulepi64_si128(x0, H4, 0x11);
        __m128i mid = _mm_clmulepi64_si128(_mm_xor_si128(x0, _mm_srli_si128(x0, 8)), H4x, 0x00);

        lo = _mm_xor_si128(lo, _mm_clmulepi64_si128(x1, H3, 0x00));
        hi = _mm_xor_si128(hi, _mm_clmulepi64_si128(x1, H3, 0x11));
        mid = _mm_xor_si128(mid, _mm_clmulepi64_si128(_mm_xor_si128(x1, _mm_srli_si128(x1, 8)), H3x, 0x00));

        lo = _mm_xor_si128(lo, _mm_clmulepi64_si128(x2, H2, 0x00));
        hi = _mm_xor_si128(hi, _mm_clmulepi64_si128(x2, H2, 0x11));
        mid = _mm_xor_si128(mid, _mm_clmulepi64_si128(_mm_xor_si128(x2, _mm_srli_si128(x2, 8)), H2x, 0x00));

        lo = _mm_xor_si128(lo, _mm_clmulepi64_si128(x3, H1, 0x00));
        hi = _mm_xor_si128(hi, _mm_clmulepi64_si128(x3, H1, 0x11));
        mid = _mm_xor_si128(mid, _mm_clmulepi64_si128(_mm_xor_si128(x3, _mm_srli_si128(x3, 8)), H1x, 0x00));

        mid = _mm_xor_si128(mid, _mm_xor_si128(lo, hi));
        lo = _mm_xor_si128(lo, _mm_slli_si128(mid, 8));
        hi = _mm_xor_si128(hi, _mm_srli_si128(mid, 8));
        y = Gf128ReduceReflected(lo, hi);
        idx += 4;
    }

    const DInt32 rem = numBlocks - idx;
    if (rem > 0)
    {
        const DByte* p = blocks + (DSizeT)idx * 16;
        __m128i lo = _mm_setzero_si128();
        __m128i hi = _mm_setzero_si128();
        __m128i mid = _mm_setzero_si128();
        const __m128i hp[3] = { H3, H2, H1 };
        const __m128i hpx[3] = { H3x, H2x, H1x };
        const DInt32 base = 3 - rem;
        for (DInt32 k = 0; k < rem; ++k)
        {
            __m128i xk = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(p + (DSizeT)k * 16)), bswap);
            if (k == 0) xk = _mm_xor_si128(xk, y);
            lo = _mm_xor_si128(lo, _mm_clmulepi64_si128(xk, hp[base + k], 0x00));
            hi = _mm_xor_si128(hi, _mm_clmulepi64_si128(xk, hp[base + k], 0x11));
            mid =
                _mm_xor_si128(mid, _mm_clmulepi64_si128(_mm_xor_si128(xk, _mm_srli_si128(xk, 8)), hpx[base + k], 0x00));
        }
        mid = _mm_xor_si128(mid, _mm_xor_si128(lo, hi));
        lo = _mm_xor_si128(lo, _mm_slli_si128(mid, 8));
        hi = _mm_xor_si128(hi, _mm_srli_si128(mid, 8));
        y = Gf128ReduceReflected(lo, hi);
    }

    _mm_storeu_si128((__m128i*)Y, _mm_shuffle_epi8(y, bswap));
    DSecureZero(&y, sizeof(y));
}

// ============================================================================
// Public DGHASHNI entry points
// ============================================================================

D_TARGET_PCLMUL DVoid DGHASHNI::Gf128Mul(const DByte x[16], const DByte y[16], DByte z[16])
{
    if (z == NULL) return;
    if (x == NULL || y == NULL)
    {
        DStdLib::memset(z, 0, 16);
        return;
    }
    if (DCPUFeature::HasSSSE3())
    {
        Gf128MulFast(x, y, z);
        return;
    }
    __m128i a = ReflectLoad(x);
    __m128i b = ReflectLoad(y);
    __m128i r = Gf128MulStd(a, b);
    ReflectStore(z, r);
    DSecureZero(&a, sizeof(a));
    DSecureZero(&b, sizeof(b));
    DSecureZero(&r, sizeof(r));
}

D_TARGET_PCLMUL DVoid DGHASHNI::PrecomputeH4(const DByte H[16], DByte hPowsOut[64])
{
    if (hPowsOut == NULL) return;
    if (H == NULL)
    {
        DStdLib::memset(hPowsOut, 0, 64);
        return;
    }
    if (DCPUFeature::HasSSSE3())
    {
        PrecomputeH4Fast(H, hPowsOut);
        return;
    }
    __m128i H1 = ReflectLoad(H);
    __m128i H2 = Gf128MulStd(H1, H1);
    __m128i H3 = Gf128MulStd(H2, H1);
    __m128i H4 = Gf128MulStd(H3, H1);
    _mm_storeu_si128((__m128i*)(hPowsOut + 0), H4);
    _mm_storeu_si128((__m128i*)(hPowsOut + 16), H3);
    _mm_storeu_si128((__m128i*)(hPowsOut + 32), H2);
    _mm_storeu_si128((__m128i*)(hPowsOut + 48), H1);
    DSecureZero(&H1, sizeof(H1));
    DSecureZero(&H2, sizeof(H2));
    DSecureZero(&H3, sizeof(H3));
    DSecureZero(&H4, sizeof(H4));
}

D_TARGET_PCLMUL DVoid DGHASHNI::Ghash4(DByte Y[16], const DByte hPows[64], const DByte blocks[64])
{
    if (Y == NULL || hPows == NULL || blocks == NULL) return;
    GhashBlocks(Y, hPows, blocks, 4);
}

D_TARGET_PCLMUL DVoid DGHASHNI::GhashBlocks(DByte Y[16], const DByte hPows[64], const DByte* blocks, DInt32 numBlocks)
{
    if (Y == NULL || hPows == NULL || blocks == NULL || numBlocks <= 0) return;

    if (DCPUFeature::HasSSSE3())
    {
        GhashBlocksFast(Y, hPows, blocks, numBlocks);
        return;
    }

    __m128i H4 = _mm_loadu_si128((const __m128i*)(hPows + 0));
    __m128i H3 = _mm_loadu_si128((const __m128i*)(hPows + 16));
    __m128i H2 = _mm_loadu_si128((const __m128i*)(hPows + 32));
    __m128i H1 = _mm_loadu_si128((const __m128i*)(hPows + 48));

    __m128i y = ReflectLoad(Y);

    DInt32 idx = 0;
    while (idx + 4 <= numBlocks)
    {
        const DByte* p = blocks + (DSizeT)idx * 16;
        __m128i x0 = _mm_xor_si128(ReflectLoad(p + 0), y);
        __m128i x1 = ReflectLoad(p + 16);
        __m128i x2 = ReflectLoad(p + 32);
        __m128i x3 = ReflectLoad(p + 48);

        __m128i lo0, hi0, lo1, hi1, lo2, hi2, lo3, hi3;
        lo0 = Gf128MulStd_NoReduce_Lo(x0, H4, &hi0);
        lo1 = Gf128MulStd_NoReduce_Lo(x1, H3, &hi1);
        lo2 = Gf128MulStd_NoReduce_Lo(x2, H2, &hi2);
        lo3 = Gf128MulStd_NoReduce_Lo(x3, H1, &hi3);

        __m128i lo = _mm_xor_si128(_mm_xor_si128(lo0, lo1), _mm_xor_si128(lo2, lo3));
        __m128i hi = _mm_xor_si128(_mm_xor_si128(hi0, hi1), _mm_xor_si128(hi2, hi3));
        y = Gf128Reduce(lo, hi);
        idx += 4;
    }

    const DInt32 rem = numBlocks - idx;
    if (rem == 3)
    {
        const DByte* p = blocks + (DSizeT)idx * 16;
        __m128i x0 = _mm_xor_si128(ReflectLoad(p + 0), y);
        __m128i x1 = ReflectLoad(p + 16);
        __m128i x2 = ReflectLoad(p + 32);
        __m128i lo0, hi0, lo1, hi1, lo2, hi2;
        lo0 = Gf128MulStd_NoReduce_Lo(x0, H3, &hi0);
        lo1 = Gf128MulStd_NoReduce_Lo(x1, H2, &hi1);
        lo2 = Gf128MulStd_NoReduce_Lo(x2, H1, &hi2);
        __m128i lo = _mm_xor_si128(_mm_xor_si128(lo0, lo1), lo2);
        __m128i hi = _mm_xor_si128(_mm_xor_si128(hi0, hi1), hi2);
        y = Gf128Reduce(lo, hi);
    }
    else if (rem == 2)
    {
        const DByte* p = blocks + (DSizeT)idx * 16;
        __m128i x0 = _mm_xor_si128(ReflectLoad(p + 0), y);
        __m128i x1 = ReflectLoad(p + 16);
        __m128i lo0, hi0, lo1, hi1;
        lo0 = Gf128MulStd_NoReduce_Lo(x0, H2, &hi0);
        lo1 = Gf128MulStd_NoReduce_Lo(x1, H1, &hi1);
        y = Gf128Reduce(_mm_xor_si128(lo0, lo1), _mm_xor_si128(hi0, hi1));
    }
    else if (rem == 1)
    {
        const DByte* p = blocks + (DSizeT)idx * 16;
        __m128i x0 = _mm_xor_si128(ReflectLoad(p + 0), y);
        y = Gf128MulStd(x0, H1);
    }

    ReflectStore(Y, y);
    DSecureZero(&H1, sizeof(H1));
    DSecureZero(&H2, sizeof(H2));
    DSecureZero(&H3, sizeof(H3));
    DSecureZero(&H4, sizeof(H4));
    DSecureZero(&y, sizeof(y));
}

#else  // !HAVE_PCLMUL

DVoid DGHASHNI::Gf128Mul(const DByte[16], const DByte[16], DByte z[16])
{
    if (z == NULL) return;
    DStdLib::memset(z, 0, 16);
}
DVoid DGHASHNI::PrecomputeH4(const DByte[16], DByte hPowsOut[64])
{
    if (hPowsOut == NULL) return;
    DStdLib::memset(hPowsOut, 0, 64);
}
DVoid DGHASHNI::Ghash4(DByte[16], const DByte[64], const DByte[64]) {}
DVoid DGHASHNI::GhashBlocks(DByte[16], const DByte[64], const DByte*, DInt32) {}

#endif
