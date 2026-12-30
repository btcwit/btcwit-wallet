//
//  DChaChaNI.cpp
//
//  SSSE3 4-block-parallel ChaCha20 keystream (RFC 8439 §2.4).
//

#include "DChaChaNI.h"
#include "DSecureCompare.h"
#include "Base/DByteOrder.h"
#include "Base/DStdLib.h"

#if defined(D_ARCH_X86_ANY)
#include <emmintrin.h>  // SSE2
#include <tmmintrin.h>  // SSSE3
#define HAVE_CHACHA_SIMD 1
#else
#define HAVE_CHACHA_SIMD 0
#endif

#if HAVE_CHACHA_SIMD

#if defined(D_CC_GCC) || defined(D_CC_CLANG)
#define D_TARGET_CHACHA_SSSE3 __attribute__((target("ssse3,sse2")))
#else
#define D_TARGET_CHACHA_SSSE3
#endif

[[maybe_unused]] static inline D_TARGET_CHACHA_SSSE3 __m128i rol32_imm(__m128i v, DInt32 n)
{
    return _mm_or_si128(_mm_slli_epi32(v, n), _mm_srli_epi32(v, 32 - n));
}

[[maybe_unused]] static inline D_TARGET_CHACHA_SSSE3 __m128i rol32_16(__m128i v)
{
    const __m128i mask = _mm_set_epi8(13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2);
    return _mm_shuffle_epi8(v, mask);
}

[[maybe_unused]] static inline D_TARGET_CHACHA_SSSE3 __m128i rol32_8(__m128i v)
{
    const __m128i mask = _mm_set_epi8(14, 13, 12, 15, 10, 9, 8, 11, 6, 5, 4, 7, 2, 1, 0, 3);
    return _mm_shuffle_epi8(v, mask);
}

#define QR4(a, b, c, d)          \
    do                           \
    {                            \
        a = _mm_add_epi32(a, b); \
        d = _mm_xor_si128(d, a); \
        d = rol32_16(d);         \
        c = _mm_add_epi32(c, d); \
        b = _mm_xor_si128(b, c); \
        b = rol32_imm(b, 12);    \
        a = _mm_add_epi32(a, b); \
        d = _mm_xor_si128(d, a); \
        d = rol32_8(d);          \
        c = _mm_add_epi32(c, d); \
        b = _mm_xor_si128(b, c); \
        b = rol32_imm(b, 7);     \
    } while (0)

#define TRANSPOSE4(r0, r1, r2, r3)               \
    do                                           \
    {                                            \
        __m128i t0 = _mm_unpacklo_epi32(r0, r1); \
        __m128i t1 = _mm_unpacklo_epi32(r2, r3); \
        __m128i t2 = _mm_unpackhi_epi32(r0, r1); \
        __m128i t3 = _mm_unpackhi_epi32(r2, r3); \
        r0 = _mm_unpacklo_epi64(t0, t1);         \
        r1 = _mm_unpackhi_epi64(t0, t1);         \
        r2 = _mm_unpacklo_epi64(t2, t3);         \
        r3 = _mm_unpackhi_epi64(t2, t3);         \
    } while (0)

[[maybe_unused]] static D_TARGET_CHACHA_SSSE3 DVoid chacha20_4block(const DUInt32 init[16], DUInt32 base_counter,
                                                                    const DByte* in, DByte* out)
{
    __m128i x0 = _mm_set1_epi32((DInt32)init[0]);
    __m128i x1 = _mm_set1_epi32((DInt32)init[1]);
    __m128i x2 = _mm_set1_epi32((DInt32)init[2]);
    __m128i x3 = _mm_set1_epi32((DInt32)init[3]);
    __m128i x4 = _mm_set1_epi32((DInt32)init[4]);
    __m128i x5 = _mm_set1_epi32((DInt32)init[5]);
    __m128i x6 = _mm_set1_epi32((DInt32)init[6]);
    __m128i x7 = _mm_set1_epi32((DInt32)init[7]);
    __m128i x8 = _mm_set1_epi32((DInt32)init[8]);
    __m128i x9 = _mm_set1_epi32((DInt32)init[9]);
    __m128i x10 = _mm_set1_epi32((DInt32)init[10]);
    __m128i x11 = _mm_set1_epi32((DInt32)init[11]);
    __m128i x12 = _mm_set_epi32((DInt32)(base_counter + 3), (DInt32)(base_counter + 2), (DInt32)(base_counter + 1),
                                (DInt32)(base_counter + 0));
    __m128i x13 = _mm_set1_epi32((DInt32)init[13]);
    __m128i x14 = _mm_set1_epi32((DInt32)init[14]);
    __m128i x15 = _mm_set1_epi32((DInt32)init[15]);

    __m128i s0 = x0, s1 = x1, s2 = x2, s3 = x3, s4 = x4, s5 = x5, s6 = x6, s7 = x7;
    __m128i s8 = x8, s9 = x9, s10 = x10, s11 = x11, s12 = x12, s13 = x13, s14 = x14, s15 = x15;

    for (DInt32 r = 0; r < 10; r++)
    {
        QR4(x0, x4, x8, x12);
        QR4(x1, x5, x9, x13);
        QR4(x2, x6, x10, x14);
        QR4(x3, x7, x11, x15);
        QR4(x0, x5, x10, x15);
        QR4(x1, x6, x11, x12);
        QR4(x2, x7, x8, x13);
        QR4(x3, x4, x9, x14);
    }

    x0 = _mm_add_epi32(x0, s0);
    x1 = _mm_add_epi32(x1, s1);
    x2 = _mm_add_epi32(x2, s2);
    x3 = _mm_add_epi32(x3, s3);
    x4 = _mm_add_epi32(x4, s4);
    x5 = _mm_add_epi32(x5, s5);
    x6 = _mm_add_epi32(x6, s6);
    x7 = _mm_add_epi32(x7, s7);
    x8 = _mm_add_epi32(x8, s8);
    x9 = _mm_add_epi32(x9, s9);
    x10 = _mm_add_epi32(x10, s10);
    x11 = _mm_add_epi32(x11, s11);
    x12 = _mm_add_epi32(x12, s12);
    x13 = _mm_add_epi32(x13, s13);
    x14 = _mm_add_epi32(x14, s14);
    x15 = _mm_add_epi32(x15, s15);

    TRANSPOSE4(x0, x1, x2, x3);
    TRANSPOSE4(x4, x5, x6, x7);
    TRANSPOSE4(x8, x9, x10, x11);
    TRANSPOSE4(x12, x13, x14, x15);

#define XOR_STORE(blkIdx, lane0, lane1, lane2, lane3)                            \
    do                                                                           \
    {                                                                            \
        DInt32 base = (blkIdx) * 64;                                             \
        __m128i p0 = _mm_loadu_si128((const __m128i*)(in + base + 0));           \
        __m128i p1 = _mm_loadu_si128((const __m128i*)(in + base + 16));          \
        __m128i p2 = _mm_loadu_si128((const __m128i*)(in + base + 32));          \
        __m128i p3 = _mm_loadu_si128((const __m128i*)(in + base + 48));          \
        _mm_storeu_si128((__m128i*)(out + base + 0), _mm_xor_si128(lane0, p0));  \
        _mm_storeu_si128((__m128i*)(out + base + 16), _mm_xor_si128(lane1, p1)); \
        _mm_storeu_si128((__m128i*)(out + base + 32), _mm_xor_si128(lane2, p2)); \
        _mm_storeu_si128((__m128i*)(out + base + 48), _mm_xor_si128(lane3, p3)); \
    } while (0)
    XOR_STORE(0, x0, x4, x8, x12);
    XOR_STORE(1, x1, x5, x9, x13);
    XOR_STORE(2, x2, x6, x10, x14);
    XOR_STORE(3, x3, x7, x11, x15);
#undef XOR_STORE

    __m128i wipe[32] = { x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15,
                         s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15 };
    DSecureZero(wipe, sizeof(wipe));
    DSecureZero(&x0, sizeof(x0));
    DSecureZero(&x4, sizeof(x4));
    DSecureZero(&x8, sizeof(x8));
    DSecureZero(&x12, sizeof(x12));
    DSecureZero(&s4, sizeof(s4));
    DSecureZero(&s8, sizeof(s8));
}

#undef QR4
#undef TRANSPOSE4

D_TARGET_CHACHA_SSSE3 DVoid DChaChaNI::Encrypt(const DByte key[32], const DByte nonce[12], DUInt32 counter,
                                               const DByte* in, DInt32 len, DByte* out)
{
    if (len <= 0 || in == NULL || out == NULL || key == NULL || nonce == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    const DUInt64 numBlocks = ((DUInt64)(DUInt32)len + 63ULL) / 64ULL;
    if ((DUInt64)counter + numBlocks > 0x100000000ULL)
    {
        DSecureZero(out, (DSizeT)len);
        return;
    }

    DUInt32 init[16];
    init[0] = 0x61707865u;
    init[1] = 0x3320646eu;
    init[2] = 0x79622d32u;
    init[3] = 0x6b206574u;
    for (DInt32 i = 0; i < 8; i++)
        init[4 + i] = DByteOrder::LoadLE32(key + 4 * i);
    init[12] = counter;
    for (DInt32 i = 0; i < 3; i++)
        init[13 + i] = DByteOrder::LoadLE32(nonce + 4 * i);

    DInt32 pos = 0;
    DUInt32 ctr = counter;

    while (len - pos >= 256)
    {
        chacha20_4block(init, ctr, in + pos, out + pos);
        ctr += 4u;
        pos += 256;
    }

    while (pos < len)
    {
        DUInt32 x[16];
        for (DInt32 i = 0; i < 16; i++)
            x[i] = init[i];
        x[12] = ctr;
        for (DInt32 r = 0; r < 10; r++)
        {
#define QR(a, b, c, d)             \
    do                             \
    {                              \
        a += b;                    \
        d ^= a;                    \
        d = (d << 16) | (d >> 16); \
        c += d;                    \
        b ^= c;                    \
        b = (b << 12) | (b >> 20); \
        a += b;                    \
        d ^= a;                    \
        d = (d << 8) | (d >> 24);  \
        c += d;                    \
        b ^= c;                    \
        b = (b << 7) | (b >> 25);  \
    } while (0)
            QR(x[0], x[4], x[8], x[12]);
            QR(x[1], x[5], x[9], x[13]);
            QR(x[2], x[6], x[10], x[14]);
            QR(x[3], x[7], x[11], x[15]);
            QR(x[0], x[5], x[10], x[15]);
            QR(x[1], x[6], x[11], x[12]);
            QR(x[2], x[7], x[8], x[13]);
            QR(x[3], x[4], x[9], x[14]);
#undef QR
        }
        DByte ks[64];
        for (DInt32 i = 0; i < 16; i++)
        {
            DUInt32 v = x[i] + (i == 12 ? ctr : init[i]);
            DByteOrder::StoreLE32(ks + 4 * i, v);
        }
        DInt32 take = (len - pos < 64) ? (len - pos) : 64;
        for (DInt32 i = 0; i < take; i++)
            out[pos + i] = (DByte)(in[pos + i] ^ ks[i]);
        pos += take;
        ctr++;
        DSecureZero(ks, sizeof(ks));
        DSecureZero(x, sizeof(x));
    }

    DSecureZero(init, sizeof(init));
}

#else  // !HAVE_CHACHA_SIMD

DVoid DChaChaNI::Encrypt(const DByte[32], const DByte[12], DUInt32, const DByte*, DInt32 len, DByte* out)
{
    if (len > 0 && out != NULL) DStdLib::memset(out, 0, (DSizeT)len);
}

#endif
