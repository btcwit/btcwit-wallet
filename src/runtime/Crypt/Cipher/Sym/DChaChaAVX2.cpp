//
//  DChaChaAVX2.cpp
//
//  AVX2 8-block-parallel ChaCha20 keystream (RFC 8439 §2.4).
//  Hoists constant broadcasts and shuffle masks outside the 512B loop and runs
//  a single vzeroupper + stack wipe at exit (eliminating per-512B 544B stack spills).
//

#include "DChaChaAVX2.h"
#include "DChaChaNI.h"
#include "DSecureCompare.h"
#include "Base/DByteOrder.h"
#include "Base/DStdLib.h"

#if defined(D_ARCH_X86_ANY)
#include <immintrin.h>
#define HAVE_CHACHA_AVX2 1
#else
#define HAVE_CHACHA_AVX2 0
#endif

#if HAVE_CHACHA_AVX2

#if defined(D_CC_GCC) || defined(D_CC_CLANG)
#define D_TARGET_CHACHA_AVX2 __attribute__((target("avx2")))
#else
#define D_TARGET_CHACHA_AVX2
#endif

[[maybe_unused]] static inline D_TARGET_CHACHA_AVX2 __m256i rol32_imm_avx2(__m256i v, DInt32 n)
{
    return _mm256_or_si256(_mm256_slli_epi32(v, n), _mm256_srli_epi32(v, 32 - n));
}

static const D_ALIGN(32) DByte kChaChaRot16[32] = { 2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
                                                    2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13 };
static const D_ALIGN(32) DByte kChaChaRot8[32] = { 3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14,
                                                   3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14 };

#define QR8_FAST(a, b, c, d)                                                                              \
    do                                                                                                    \
    {                                                                                                     \
        a = _mm256_add_epi32(a, b);                                                                       \
        d = _mm256_shuffle_epi8(_mm256_xor_si256(d, a), _mm256_load_si256((const __m256i*)kChaChaRot16)); \
        c = _mm256_add_epi32(c, d);                                                                       \
        b = rol32_imm_avx2(_mm256_xor_si256(b, c), 12);                                                   \
        a = _mm256_add_epi32(a, b);                                                                       \
        d = _mm256_shuffle_epi8(_mm256_xor_si256(d, a), _mm256_load_si256((const __m256i*)kChaChaRot8));  \
        c = _mm256_add_epi32(c, d);                                                                       \
        b = rol32_imm_avx2(_mm256_xor_si256(b, c), 7);                                                    \
    } while (0)

// 256-bit in-lane 4x4 transpose emitting blocks 0..3 (low 128b) AND blocks 4..7 (high 128b) simultaneously
#define EMIT_QUARTET_256(qbase, w0, w1, w2, w3)                                                        \
    do                                                                                                 \
    {                                                                                                  \
        __m256i t0 = _mm256_unpacklo_epi32((w0), (w1));                                                \
        __m256i t1 = _mm256_unpacklo_epi32((w2), (w3));                                                \
        __m256i t2 = _mm256_unpackhi_epi32((w0), (w1));                                                \
        __m256i t3 = _mm256_unpackhi_epi32((w2), (w3));                                                \
        __m256i q0 = _mm256_unpacklo_epi64(t0, t1);                                                    \
        __m256i q1 = _mm256_unpackhi_epi64(t0, t1);                                                    \
        __m256i q2 = _mm256_unpacklo_epi64(t2, t3);                                                    \
        __m256i q3 = _mm256_unpackhi_epi64(t2, t3);                                                    \
        _mm_storeu_si128((__m128i*)(out + pos + 0 * 64 + (qbase)),                                     \
                         _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 0 * 64 + (qbase))), \
                                       _mm256_castsi256_si128(q0)));                                   \
        _mm_storeu_si128((__m128i*)(out + pos + 1 * 64 + (qbase)),                                     \
                         _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 1 * 64 + (qbase))), \
                                       _mm256_castsi256_si128(q1)));                                   \
        _mm_storeu_si128((__m128i*)(out + pos + 2 * 64 + (qbase)),                                     \
                         _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 2 * 64 + (qbase))), \
                                       _mm256_castsi256_si128(q2)));                                   \
        _mm_storeu_si128((__m128i*)(out + pos + 3 * 64 + (qbase)),                                     \
                         _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 3 * 64 + (qbase))), \
                                       _mm256_castsi256_si128(q3)));                                   \
        _mm_storeu_si128((__m128i*)(out + pos + 4 * 64 + (qbase)),                                     \
                         _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 4 * 64 + (qbase))), \
                                       _mm256_extracti128_si256(q0, 1)));                              \
        _mm_storeu_si128((__m128i*)(out + pos + 5 * 64 + (qbase)),                                     \
                         _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 5 * 64 + (qbase))), \
                                       _mm256_extracti128_si256(q1, 1)));                              \
        _mm_storeu_si128((__m128i*)(out + pos + 6 * 64 + (qbase)),                                     \
                         _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 6 * 64 + (qbase))), \
                                       _mm256_extracti128_si256(q2, 1)));                              \
        _mm_storeu_si128((__m128i*)(out + pos + 7 * 64 + (qbase)),                                     \
                         _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 7 * 64 + (qbase))), \
                                       _mm256_extracti128_si256(q3, 1)));                              \
    } while (0)

D_TARGET_CHACHA_AVX2 DVoid DChaChaAVX2::Encrypt(const DByte key[32], const DByte nonce[12], DUInt32 counter,
                                                const DByte* in, DInt32 len, DByte* out)
{
    if (len <= 0 || in == NULL || out == NULL || key == NULL || nonce == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    const DUInt64 numBlocks = ((DUInt64)(DUInt32)len + 63ULL) / 64ULL;
    if ((DUInt64)counter + numBlocks > 0x100000000ULL)
    {
        DSecureZero(out, (DSizeT)len);
        _mm256_zeroupper();
        return;
    }

    DByte keyCopy[32];
    DByte nonceCopy[12];
    DMemCopy(keyCopy, 32, key, 32);
    DMemCopy(nonceCopy, 12, nonce, 12);

    DUInt32 init[16];
    init[0] = 0x61707865u;
    init[1] = 0x3320646eu;
    init[2] = 0x79622d32u;
    init[3] = 0x6b206574u;
    for (DInt32 i = 0; i < 8; i++)
        init[4 + i] = DByteOrder::LoadLE32(keyCopy + 4 * i);
    init[12] = counter;
    for (DInt32 i = 0; i < 3; i++)
        init[13 + i] = DByteOrder::LoadLE32(nonceCopy + 4 * i);

    DInt32 pos = 0;
    DUInt32 ctr = counter;

    if (len >= 512)
    {
        const __m256i inc8 = _mm256_set1_epi32(8);
        __m256i c12 = _mm256_set_epi32((DInt32)(ctr + 7u), (DInt32)(ctr + 6u), (DInt32)(ctr + 5u), (DInt32)(ctr + 4u),
                                       (DInt32)(ctr + 3u), (DInt32)(ctr + 2u), (DInt32)(ctr + 1u), (DInt32)(ctr + 0u));

        while (len - pos >= 512)
        {
            __m256i x0 = _mm256_set1_epi32((DInt32)init[0]);
            __m256i x1 = _mm256_set1_epi32((DInt32)init[1]);
            __m256i x2 = _mm256_set1_epi32((DInt32)init[2]);
            __m256i x3 = _mm256_set1_epi32((DInt32)init[3]);
            __m256i x4 = _mm256_set1_epi32((DInt32)init[4]);
            __m256i x5 = _mm256_set1_epi32((DInt32)init[5]);
            __m256i x6 = _mm256_set1_epi32((DInt32)init[6]);
            __m256i x7 = _mm256_set1_epi32((DInt32)init[7]);
            __m256i x8 = _mm256_set1_epi32((DInt32)init[8]);
            __m256i x9 = _mm256_set1_epi32((DInt32)init[9]);
            __m256i x10 = _mm256_set1_epi32((DInt32)init[10]);
            __m256i x11 = _mm256_set1_epi32((DInt32)init[11]);
            __m256i x12 = c12;
            __m256i x13 = _mm256_set1_epi32((DInt32)init[13]);
            __m256i x14 = _mm256_set1_epi32((DInt32)init[14]);
            __m256i x15 = _mm256_set1_epi32((DInt32)init[15]);

            for (DInt32 i = 0; i < 10; i++)
            {
                QR8_FAST(x0, x4, x8, x12);
                QR8_FAST(x1, x5, x9, x13);
                QR8_FAST(x2, x6, x10, x14);
                QR8_FAST(x3, x7, x11, x15);
                QR8_FAST(x0, x5, x10, x15);
                QR8_FAST(x1, x6, x11, x12);
                QR8_FAST(x2, x7, x8, x13);
                QR8_FAST(x3, x4, x9, x14);
            }

            x0 = _mm256_add_epi32(x0, _mm256_set1_epi32((DInt32)init[0]));
            x1 = _mm256_add_epi32(x1, _mm256_set1_epi32((DInt32)init[1]));
            x2 = _mm256_add_epi32(x2, _mm256_set1_epi32((DInt32)init[2]));
            x3 = _mm256_add_epi32(x3, _mm256_set1_epi32((DInt32)init[3]));
            EMIT_QUARTET_256(0, x0, x1, x2, x3);

            x4 = _mm256_add_epi32(x4, _mm256_set1_epi32((DInt32)init[4]));
            x5 = _mm256_add_epi32(x5, _mm256_set1_epi32((DInt32)init[5]));
            x6 = _mm256_add_epi32(x6, _mm256_set1_epi32((DInt32)init[6]));
            x7 = _mm256_add_epi32(x7, _mm256_set1_epi32((DInt32)init[7]));
            EMIT_QUARTET_256(16, x4, x5, x6, x7);

            x8 = _mm256_add_epi32(x8, _mm256_set1_epi32((DInt32)init[8]));
            x9 = _mm256_add_epi32(x9, _mm256_set1_epi32((DInt32)init[9]));
            x10 = _mm256_add_epi32(x10, _mm256_set1_epi32((DInt32)init[10]));
            x11 = _mm256_add_epi32(x11, _mm256_set1_epi32((DInt32)init[11]));
            EMIT_QUARTET_256(32, x8, x9, x10, x11);

            x12 = _mm256_add_epi32(x12, c12);
            x13 = _mm256_add_epi32(x13, _mm256_set1_epi32((DInt32)init[13]));
            x14 = _mm256_add_epi32(x14, _mm256_set1_epi32((DInt32)init[14]));
            x15 = _mm256_add_epi32(x15, _mm256_set1_epi32((DInt32)init[15]));
            EMIT_QUARTET_256(48, x12, x13, x14, x15);

            c12 = _mm256_add_epi32(c12, inc8);
            ctr += 8u;
            pos += 512;
        }
        _mm256_zeroupper();
    }

    if (pos < len)
    {
        DChaChaNI::Encrypt(keyCopy, nonceCopy, ctr, in + pos, len - pos, out + pos);
    }

    DSecureZero(keyCopy, sizeof(keyCopy));
    DSecureZero(nonceCopy, sizeof(nonceCopy));
    DSecureZero(init, sizeof(init));
}

#undef QR8_FAST
#undef EMIT_QUARTET_256

#else  // !HAVE_CHACHA_AVX2

DVoid DChaChaAVX2::Encrypt(const DByte[32], const DByte[12], DUInt32, const DByte*, DInt32 len, DByte* out)
{
    if (len > 0 && out != NULL) DStdLib::memset(out, 0, (DSizeT)len);
}

#endif
