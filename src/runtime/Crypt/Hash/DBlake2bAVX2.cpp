//
//  DBlake2bAVX2.cpp
//
//  AVX2 vectorized BLAKE2b compression (RFC 7693 §3.2).
//  Uses register-resident YMM message schedule shuffles (vpunpcklqdq / vpunpckhqdq /
//  vpblendd / vperm2i128), byte-shuffle 16/24/32-bit rotates, NULL guards, and
//  _mm256_zeroupper() on exit.
//

#include "DBlake2bAVX2.h"
#include "Base/DStdLib.h"

#if defined(D_ARCH_X86_ANY)
#include <immintrin.h>
#define HAVE_BLAKE2B_AVX2 1
#else
#define HAVE_BLAKE2B_AVX2 0
#endif

#if HAVE_BLAKE2B_AVX2

#if defined(D_CC_CLANG) || defined(D_CC_GCC)
#define D_TGT_AVX2 __attribute__((target("avx2")))
#else
#define D_TGT_AVX2
#endif

namespace
{

static D_FORCE_INLINE D_TGT_AVX2 __m256i _Rotr64_32(__m256i x) noexcept
{
    return _mm256_shuffle_epi32(x, _MM_SHUFFLE(2, 3, 0, 1));
}

static D_FORCE_INLINE D_TGT_AVX2 __m256i _Rotr64_24(__m256i x, __m256i mask24) noexcept
{
    return _mm256_shuffle_epi8(x, mask24);
}

static D_FORCE_INLINE D_TGT_AVX2 __m256i _Rotr64_16(__m256i x, __m256i mask16) noexcept
{
    return _mm256_shuffle_epi8(x, mask16);
}

static D_FORCE_INLINE D_TGT_AVX2 __m256i _Rotr64_63(__m256i x) noexcept
{
    return _mm256_or_si256(_mm256_srli_epi64(x, 63), _mm256_add_epi64(x, x));
}

#define BLAKE2B_G_VEC(r0, r1, r2, r3, m1, m2, mask24, mask16)        \
    do                                                               \
    {                                                                \
        (r0) = _mm256_add_epi64(_mm256_add_epi64((r0), (r1)), (m1)); \
        (r3) = _Rotr64_32(_mm256_xor_si256((r3), (r0)));             \
        (r2) = _mm256_add_epi64((r2), (r3));                         \
        (r1) = _Rotr64_24(_mm256_xor_si256((r1), (r2)), (mask24));   \
        (r0) = _mm256_add_epi64(_mm256_add_epi64((r0), (r1)), (m2)); \
        (r3) = _Rotr64_16(_mm256_xor_si256((r3), (r0)), (mask16));   \
        (r2) = _mm256_add_epi64((r2), (r3));                         \
        (r1) = _Rotr64_63(_mm256_xor_si256((r1), (r2)));             \
    } while (0)

#define BLAKE2B_DIAG(r1, r2, r3)                                        \
    do                                                                  \
    {                                                                   \
        (r1) = _mm256_permute4x64_epi64((r1), _MM_SHUFFLE(0, 3, 2, 1)); \
        (r2) = _mm256_permute4x64_epi64((r2), _MM_SHUFFLE(1, 0, 3, 2)); \
        (r3) = _mm256_permute4x64_epi64((r3), _MM_SHUFFLE(2, 1, 0, 3)); \
    } while (0)

#define BLAKE2B_UNDIAG(r1, r2, r3)                                      \
    do                                                                  \
    {                                                                   \
        (r1) = _mm256_permute4x64_epi64((r1), _MM_SHUFFLE(2, 1, 0, 3)); \
        (r2) = _mm256_permute4x64_epi64((r2), _MM_SHUFFLE(1, 0, 3, 2)); \
        (r3) = _mm256_permute4x64_epi64((r3), _MM_SHUFFLE(0, 3, 2, 1)); \
    } while (0)

// Samuel Neves' AVX2 register-only message word gather for BLAKE2b rounds 0..9 (10 == 0, 11 == 1):
// Given m0={w0,w1,w2,w3}, m1={w4,w5,w6,w7}, m2={w8,w9,w10,w11}, m3={w12,w13,w14,w15}:
// Notice _mm256_unpacklo_epi64(a, b) yields {a[0], b[0], a[2], b[2]} and unpackhi yields {a[1], b[1], a[3], b[3]}.
#define BLAKE2B_ROUND(r0, r1, r2, r3, b0, b1, b2, b3, mask24, mask16) \
    do                                                                \
    {                                                                 \
        BLAKE2B_G_VEC(r0, r1, r2, r3, b0, b1, mask24, mask16);        \
        BLAKE2B_DIAG(r1, r2, r3);                                     \
        BLAKE2B_G_VEC(r0, r1, r2, r3, b2, b3, mask24, mask16);        \
        BLAKE2B_UNDIAG(r1, r2, r3);                                   \
    } while (0)

// Construct { x_lo0, x_lo1, x_hi0, x_hi1 } from two 128-bit lanes
static D_FORCE_INLINE D_TGT_AVX2 __m256i _Pack128(__m128i lo, __m128i hi) noexcept
{
    return _mm256_inserti128_si256(_mm256_castsi128_si256(lo), hi, 1);
}

}  // namespace

D_TGT_AVX2
DVoid DBlake2bAVX2::Compress(DUInt64 h[8], const DByte block[128], const DUInt64 t[2], const DUInt64 f[2])
{
    if (h == NULL || block == NULL || t == NULL || f == NULL) return;

    const __m256i mask24 = _mm256_set_epi8(10, 9, 8, 15, 14, 13, 12, 11, 2, 1, 0, 7, 6, 5, 4, 3, 10, 9, 8, 15, 14, 13,
                                           12, 11, 2, 1, 0, 7, 6, 5, 4, 3);
    const __m256i mask16 = _mm256_set_epi8(9, 8, 15, 14, 13, 12, 11, 10, 1, 0, 7, 6, 5, 4, 3, 2, 9, 8, 15, 14, 13, 12,
                                           11, 10, 1, 0, 7, 6, 5, 4, 3, 2);

    // Load 8 × 128-bit message pairs q0..q7 where qk = { m[2*k], m[2*k+1] }.
    const __m128i q0 = _mm_loadu_si128((const __m128i*)(block + 0));    // m0, m1
    const __m128i q1 = _mm_loadu_si128((const __m128i*)(block + 16));   // m2, m3
    const __m128i q2 = _mm_loadu_si128((const __m128i*)(block + 32));   // m4, m5
    const __m128i q3 = _mm_loadu_si128((const __m128i*)(block + 48));   // m6, m7
    const __m128i q4 = _mm_loadu_si128((const __m128i*)(block + 64));   // m8, m9
    const __m128i q5 = _mm_loadu_si128((const __m128i*)(block + 80));   // m10, m11
    const __m128i q6 = _mm_loadu_si128((const __m128i*)(block + 96));   // m12, m13
    const __m128i q7 = _mm_loadu_si128((const __m128i*)(block + 112));  // m14, m15

    const __m256i h0 = _mm256_loadu_si256((const __m256i*)(h + 0));
    const __m256i h1 = _mm256_loadu_si256((const __m256i*)(h + 4));

    __m256i row0 = h0;
    __m256i row1 = h1;
    __m256i row2 = _mm256_set_epi64x((long long)0xa54ff53a5f1d36f1ULL, (long long)0x3c6ef372fe94f82bULL,
                                     (long long)0xbb67ae8584caa73bULL, (long long)0x6a09e667f3bcc908ULL);
    __m256i row3 =
        _mm256_set_epi64x((long long)(0x5be0cd19137e2179ULL ^ f[1]), (long long)(0x1f83d9abfb41bd6bULL ^ f[0]),
                          (long long)(0x9b05688c2b3e6c1fULL ^ t[1]), (long long)(0x510e527fade682d1ULL ^ t[0]));

    // Helper macro: given 4 64-bit word indices (a, b, c, d), build __m256i { m[a], m[b], m[c], m[d] }
    // using 128-bit SSE unpack/alignr/shuffle on q0..q7 (zero memory accesses!).
#define WPAIR_LO_LO(qa, qb) _mm_unpacklo_epi64((qa), (qb))     // { qa[0], qb[0] }
#define WPAIR_HI_HI(qa, qb) _mm_unpackhi_epi64((qa), (qb))     // { qa[1], qb[1] }
#define WPAIR_LO_HI(qa, qb) _mm_blend_epi32((qa), (qb), 0x0C)  // { qa[0], qb[1] }
#define WPAIR_HI_LO(qa, qb) _mm_alignr_epi8((qb), (qa), 8)     // { qa[1], qb[0] }

    // Round 0 (and 10): {0,1,2,3,4,5,6,7} / {8,9,10,11,12,13,14,15}
    //   m1={0,2,4,6}, m2={1,3,5,7}, m3={8,10,12,14}, m4={9,11,13,15}
    const __m256i r0_m1 = _Pack128(WPAIR_LO_LO(q0, q1), WPAIR_LO_LO(q2, q3));
    const __m256i r0_m2 = _Pack128(WPAIR_HI_HI(q0, q1), WPAIR_HI_HI(q2, q3));
    const __m256i r0_m3 = _Pack128(WPAIR_LO_LO(q4, q5), WPAIR_LO_LO(q6, q7));
    const __m256i r0_m4 = _Pack128(WPAIR_HI_HI(q4, q5), WPAIR_HI_HI(q6, q7));

    // Round 1 (and 11): {14,10,4,8,9,15,13,6} / {1,12,0,2,11,7,5,3}
    //   m1={14,4,9,13}, m2={10,8,15,6}, m3={1,0,11,5}, m4={12,2,7,3}
    const __m256i r1_m1 = _Pack128(WPAIR_LO_LO(q7, q2), WPAIR_HI_HI(q4, q6));
    const __m256i r1_m2 = _Pack128(WPAIR_LO_LO(q5, q4), WPAIR_HI_LO(q7, q3));
    const __m256i r1_m3 = _Pack128(WPAIR_HI_LO(q0, q0), WPAIR_HI_HI(q5, q2));
    const __m256i r1_m4 = _Pack128(WPAIR_LO_LO(q6, q1), WPAIR_HI_HI(q3, q1));

    BLAKE2B_ROUND(row0, row1, row2, row3, r0_m1, r0_m2, r0_m3, r0_m4, mask24, mask16);
    BLAKE2B_ROUND(row0, row1, row2, row3, r1_m1, r1_m2, r1_m3, r1_m4, mask24, mask16);

    // Round 2: {11,8,12,0,5,2,15,13} / {10,14,3,6,7,1,9,4}
    //   m1={11,12,5,15}, m2={8,0,2,13}, m3={10,3,7,9}, m4={14,6,1,4}
    BLAKE2B_ROUND(row0, row1, row2, row3, _Pack128(WPAIR_HI_LO(q5, q6), WPAIR_HI_HI(q2, q7)),
                  _Pack128(WPAIR_LO_LO(q4, q0), WPAIR_LO_HI(q1, q6)),
                  _Pack128(WPAIR_LO_HI(q5, q1), WPAIR_HI_HI(q3, q4)),
                  _Pack128(WPAIR_LO_LO(q7, q3), WPAIR_HI_LO(q0, q2)), mask24, mask16);

    // Round 3: {7,9,3,1,13,12,11,14} / {2,6,5,10,4,0,15,8}
    //   m1={7,3,13,11}, m2={9,1,12,14}, m3={2,5,4,15}, m4={6,10,0,8}
    BLAKE2B_ROUND(row0, row1, row2, row3, _Pack128(WPAIR_HI_HI(q3, q1), WPAIR_HI_HI(q6, q5)),
                  _Pack128(WPAIR_HI_HI(q4, q0), WPAIR_LO_LO(q6, q7)),
                  _Pack128(WPAIR_LO_HI(q1, q2), WPAIR_LO_HI(q2, q7)),
                  _Pack128(WPAIR_LO_LO(q3, q5), WPAIR_LO_LO(q0, q4)), mask24, mask16);

    // Round 4: {9,0,5,7,2,4,10,15} / {14,1,11,12,6,8,3,13}
    //   m1={9,5,2,10}, m2={0,7,4,15}, m3={14,11,6,3}, m4={1,12,8,13}
    BLAKE2B_ROUND(row0, row1, row2, row3, _Pack128(WPAIR_HI_HI(q4, q2), WPAIR_LO_LO(q1, q5)),
                  _Pack128(WPAIR_LO_HI(q0, q3), WPAIR_LO_HI(q2, q7)),
                  _Pack128(WPAIR_LO_HI(q7, q5), WPAIR_LO_HI(q3, q1)),
                  _Pack128(WPAIR_HI_LO(q0, q6), WPAIR_LO_HI(q4, q6)), mask24, mask16);

    // Round 5: {2,12,6,10,0,11,8,3} / {4,13,7,5,15,14,1,9}
    //   m1={2,6,0,8}, m2={12,10,11,3}, m3={4,7,15,1}, m4={13,5,14,9}
    BLAKE2B_ROUND(row0, row1, row2, row3, _Pack128(WPAIR_LO_LO(q1, q3), WPAIR_LO_LO(q0, q4)),
                  _Pack128(WPAIR_LO_LO(q6, q5), WPAIR_HI_HI(q5, q1)),
                  _Pack128(WPAIR_LO_HI(q2, q3), WPAIR_HI_HI(q7, q0)),
                  _Pack128(WPAIR_HI_HI(q6, q2), WPAIR_LO_HI(q7, q4)), mask24, mask16);

    // Round 6: {12,5,1,15,14,13,4,10} / {0,7,6,3,9,2,8,11}
    //   m1={12,1,14,4}, m2={5,15,13,10}, m3={0,6,9,8}, m4={7,3,2,11}
    BLAKE2B_ROUND(row0, row1, row2, row3, _Pack128(WPAIR_LO_HI(q6, q0), WPAIR_LO_LO(q7, q2)),
                  _Pack128(WPAIR_HI_HI(q2, q7), WPAIR_HI_LO(q6, q5)),
                  _Pack128(WPAIR_LO_LO(q0, q3), WPAIR_HI_LO(q4, q4)),
                  _Pack128(WPAIR_HI_HI(q3, q1), WPAIR_LO_HI(q1, q5)), mask24, mask16);

    // Round 7: {13,11,7,14,12,1,3,9} / {5,0,15,4,8,6,2,10}
    //   m1={13,7,12,3}, m2={11,14,1,9}, m3={5,15,8,2}, m4={0,4,6,10}
    BLAKE2B_ROUND(row0, row1, row2, row3, _Pack128(WPAIR_HI_HI(q6, q3), WPAIR_LO_HI(q6, q1)),
                  _Pack128(WPAIR_HI_LO(q5, q7), WPAIR_HI_HI(q0, q4)),
                  _Pack128(WPAIR_HI_HI(q2, q7), WPAIR_LO_LO(q4, q1)),
                  _Pack128(WPAIR_LO_LO(q0, q2), WPAIR_LO_LO(q3, q5)), mask24, mask16);

    // Round 8: {6,15,14,9,11,3,0,8} / {12,2,13,7,1,4,10,5}
    //   m1={6,14,11,0}, m2={15,9,3,8}, m3={12,13,1,10}, m4={2,7,4,5}
    BLAKE2B_ROUND(row0, row1, row2, row3, _Pack128(WPAIR_LO_LO(q3, q7), WPAIR_HI_LO(q5, q0)),
                  _Pack128(WPAIR_HI_HI(q7, q4), WPAIR_HI_LO(q1, q4)), _Pack128(q6, WPAIR_HI_LO(q0, q5)),
                  _Pack128(WPAIR_LO_HI(q1, q3), q2), mask24, mask16);

    // Round 9: {10,2,8,4,7,6,1,5} / {15,11,9,14,3,12,13,0}
    //   m1={10,8,7,1}, m2={2,4,6,5}, m3={15,9,3,13}, m4={11,14,12,0}
    BLAKE2B_ROUND(row0, row1, row2, row3, _Pack128(WPAIR_LO_LO(q5, q4), WPAIR_HI_HI(q3, q0)),
                  _Pack128(WPAIR_LO_LO(q1, q2), WPAIR_LO_HI(q3, q2)),
                  _Pack128(WPAIR_HI_HI(q7, q4), WPAIR_HI_HI(q1, q6)),
                  _Pack128(WPAIR_HI_LO(q5, q7), WPAIR_LO_LO(q6, q0)), mask24, mask16);

    // Rounds 10 & 11 (identical schedule to rounds 0 & 1)
    BLAKE2B_ROUND(row0, row1, row2, row3, r0_m1, r0_m2, r0_m3, r0_m4, mask24, mask16);
    BLAKE2B_ROUND(row0, row1, row2, row3, r1_m1, r1_m2, r1_m3, r1_m4, mask24, mask16);

#undef WPAIR_HI_LO
#undef WPAIR_LO_HI
#undef WPAIR_HI_HI
#undef WPAIR_LO_LO
#undef BLAKE2B_ROUND
#undef BLAKE2B_UNDIAG
#undef BLAKE2B_DIAG
#undef BLAKE2B_G_VEC

    const __m256i out0 = _mm256_xor_si256(h0, _mm256_xor_si256(row0, row2));
    const __m256i out1 = _mm256_xor_si256(h1, _mm256_xor_si256(row1, row3));
    _mm256_storeu_si256((__m256i*)(h + 0), out0);
    _mm256_storeu_si256((__m256i*)(h + 4), out1);

    _mm256_zeroupper();
}

#else  // !HAVE_BLAKE2B_AVX2

DVoid DBlake2bAVX2::Compress(DUInt64 h[8], const DByte block[128], const DUInt64 t[2], const DUInt64 f[2])
{
    (DVoid) h;
    (DVoid) block;
    (DVoid) t;
    (DVoid) f;
}

#endif
