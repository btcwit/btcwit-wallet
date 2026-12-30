//
//  DArgon2.cpp
//
//  Argon2d / Argon2i / Argon2id (RFC 9106) 工业级实现：
//    - 修复 32 位 DSizeT 下 m_prime * 1024 乘法溢出导致的堆越界漏洞
//    - 提升工作块暂存区并消除内层循环每块 2 KB volatile 清零开销
//    - 支持 x86 AVX2 / SSE2 与 ARM64 NEON 向量化 BlaMka G 轮压缩
//    - 支持标准 PHC 字符串 ($argon2id$v=19$m=...,t=...,p=...$<salt>$<tag>) 编解码与常时验密
//

#include "DArgon2.h"
#include "Crypt/Hash/DBlake2b.h"
#include "Crypt/Misc/DCPUFeature.h"
#include "Crypt/Misc/DSecureCompare.h"
#include "Base/DMemAlloc.h"
#include "Base/DStdLib.h"
#include "Base/DByteOrder.h"
#include "Base/DBuffer.h"
#include "Base/DString.h"

#if defined(D_ARCH_X86_ANY)
#include <immintrin.h>
#define D_ARGON2_X86 1
#else
#define D_ARGON2_X86 0
#endif

#if defined(D_ARCH_ARM64)
#include <arm_neon.h>
#define D_ARGON2_NEON 1
#else
#define D_ARGON2_NEON 0
#endif

namespace
{

static const DInt32 QWORDS_IN_BLOCK = 128;

struct D_ALIGN(32) Block
{
    DUInt64 v[QWORDS_IN_BLOCK];
};

static D_FORCE_INLINE DUInt64 Rotr64(DUInt64 x, DInt32 n) noexcept
{
    return (x >> n) | (x << (64 - n));
}

// fBlaMka(x, y) = x + y + 2 * (x_lo32 * y_lo32)   (RFC 9106 §3.6)
static D_FORCE_INLINE DUInt64 BlaMka(DUInt64 x, DUInt64 y) noexcept
{
    const DUInt64 m = 0xFFFFFFFFULL;
    const DUInt64 xy = (x & m) * (y & m);
    return x + y + 2ULL * xy;
}

#define G_ARGON_SCALAR(a, b, c, d) \
    do                             \
    {                              \
        a = BlaMka(a, b);          \
        d = Rotr64(d ^ a, 32);     \
        c = BlaMka(c, d);          \
        b = Rotr64(b ^ c, 24);     \
        a = BlaMka(a, b);          \
        d = Rotr64(d ^ a, 16);     \
        c = BlaMka(c, d);          \
        b = Rotr64(b ^ c, 63);     \
    } while (0)

#define ROUND_NOMSG_SCALAR(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15) \
    do                                                                                           \
    {                                                                                            \
        G_ARGON_SCALAR(v0, v4, v8, v12);                                                         \
        G_ARGON_SCALAR(v1, v5, v9, v13);                                                         \
        G_ARGON_SCALAR(v2, v6, v10, v14);                                                        \
        G_ARGON_SCALAR(v3, v7, v11, v15);                                                        \
        G_ARGON_SCALAR(v0, v5, v10, v15);                                                        \
        G_ARGON_SCALAR(v1, v6, v11, v12);                                                        \
        G_ARGON_SCALAR(v2, v7, v8, v13);                                                         \
        G_ARGON_SCALAR(v3, v4, v9, v14);                                                         \
    } while (0)

typedef DVoid (*FillBlockFn)(const Block* prev, const Block* ref, Block* next, DBool withXor, Block* blockR,
                             Block* blockTmp);

// 标量常时回退实现 (零内层 DSecureZero: 工作块 blockR / blockTmp 由外层统一擦除)
[[maybe_unused]] static DVoid FillBlockScalar(const Block* prev, const Block* ref, Block* next, DBool withXor,
                                              Block* blockR, Block* blockTmp) noexcept
{
    for (DInt32 i = 0; i < QWORDS_IN_BLOCK; i++)
        blockR->v[i] = prev->v[i] ^ ref->v[i];

    if (withXor)
    {
        for (DInt32 i = 0; i < QWORDS_IN_BLOCK; i++)
            blockTmp->v[i] = blockR->v[i] ^ next->v[i];
    }
    else
    {
        for (DInt32 i = 0; i < QWORDS_IN_BLOCK; i++)
            blockTmp->v[i] = blockR->v[i];
    }

    for (DInt32 i = 0; i < 8; i++)
    {
        DUInt64* v = blockR->v + 16 * i;
        ROUND_NOMSG_SCALAR(v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8], v[9], v[10], v[11], v[12], v[13],
                           v[14], v[15]);
    }

    for (DInt32 i = 0; i < 8; i++)
    {
        DUInt64 c0 = blockR->v[2 * i + 0], c1 = blockR->v[2 * i + 1];
        DUInt64 c2 = blockR->v[2 * i + 16], c3 = blockR->v[2 * i + 17];
        DUInt64 c4 = blockR->v[2 * i + 32], c5 = blockR->v[2 * i + 33];
        DUInt64 c6 = blockR->v[2 * i + 48], c7 = blockR->v[2 * i + 49];
        DUInt64 c8 = blockR->v[2 * i + 64], c9 = blockR->v[2 * i + 65];
        DUInt64 c10 = blockR->v[2 * i + 80], c11 = blockR->v[2 * i + 81];
        DUInt64 c12 = blockR->v[2 * i + 96], c13 = blockR->v[2 * i + 97];
        DUInt64 c14 = blockR->v[2 * i + 112], c15 = blockR->v[2 * i + 113];

        ROUND_NOMSG_SCALAR(c0, c1, c2, c3, c4, c5, c6, c7, c8, c9, c10, c11, c12, c13, c14, c15);

        blockR->v[2 * i + 0] = c0;
        blockR->v[2 * i + 1] = c1;
        blockR->v[2 * i + 16] = c2;
        blockR->v[2 * i + 17] = c3;
        blockR->v[2 * i + 32] = c4;
        blockR->v[2 * i + 33] = c5;
        blockR->v[2 * i + 48] = c6;
        blockR->v[2 * i + 49] = c7;
        blockR->v[2 * i + 64] = c8;
        blockR->v[2 * i + 65] = c9;
        blockR->v[2 * i + 80] = c10;
        blockR->v[2 * i + 81] = c11;
        blockR->v[2 * i + 96] = c12;
        blockR->v[2 * i + 97] = c13;
        blockR->v[2 * i + 112] = c14;
        blockR->v[2 * i + 113] = c15;
    }

    for (DInt32 i = 0; i < QWORDS_IN_BLOCK; i++)
        next->v[i] = blockR->v[i] ^ blockTmp->v[i];
}

#if D_ARGON2_X86

// ---------------- SSE2 2-way 128-bit BlaMka G-round ----------------
[[maybe_unused]] static D_FORCE_INLINE __m128i BlaMkaSSE2(__m128i x, __m128i y) noexcept
{
    const __m128i xy = _mm_mul_epu32(x, y);
    return _mm_add_epi64(_mm_add_epi64(x, y), _mm_add_epi64(xy, xy));
}

[[maybe_unused]] static D_FORCE_INLINE __m128i Rotr64_32_SSE2(__m128i x) noexcept
{
    return _mm_shuffle_epi32(x, _MM_SHUFFLE(2, 3, 0, 1));
}

[[maybe_unused]] static D_FORCE_INLINE __m128i Rotr64_24_SSE2(__m128i x) noexcept
{
    return _mm_or_si128(_mm_srli_epi64(x, 24), _mm_slli_epi64(x, 40));
}

[[maybe_unused]] static D_FORCE_INLINE __m128i Rotr64_16_SSE2(__m128i x) noexcept
{
    return _mm_or_si128(_mm_srli_epi64(x, 16), _mm_slli_epi64(x, 48));
}

[[maybe_unused]] static D_FORCE_INLINE __m128i Rotr64_63_SSE2(__m128i x) noexcept
{
    return _mm_or_si128(_mm_add_epi64(x, x), _mm_srli_epi64(x, 63));
}

#define G1_SSE2(a0, b0, c0, d0, a1, b1, c1, d1)     \
    do                                              \
    {                                               \
        a0 = BlaMkaSSE2(a0, b0);                    \
        a1 = BlaMkaSSE2(a1, b1);                    \
        d0 = Rotr64_32_SSE2(_mm_xor_si128(d0, a0)); \
        d1 = Rotr64_32_SSE2(_mm_xor_si128(d1, a1)); \
        c0 = BlaMkaSSE2(c0, d0);                    \
        c1 = BlaMkaSSE2(c1, d1);                    \
        b0 = Rotr64_24_SSE2(_mm_xor_si128(b0, c0)); \
        b1 = Rotr64_24_SSE2(_mm_xor_si128(b1, c1)); \
        a0 = BlaMkaSSE2(a0, b0);                    \
        a1 = BlaMkaSSE2(a1, b1);                    \
        d0 = Rotr64_16_SSE2(_mm_xor_si128(d0, a0)); \
        d1 = Rotr64_16_SSE2(_mm_xor_si128(d1, a1)); \
        c0 = BlaMkaSSE2(c0, d0);                    \
        c1 = BlaMkaSSE2(c1, d1);                    \
        b0 = Rotr64_63_SSE2(_mm_xor_si128(b0, c0)); \
        b1 = Rotr64_63_SSE2(_mm_xor_si128(b1, c1)); \
    } while (0)

#define BLAKE2_ROUND_SSE2(xy0, xy1, xy2, xy3, xy4, xy5, xy6, xy7)      \
    do                                                                 \
    {                                                                  \
        G1_SSE2(xy0, xy2, xy4, xy6, xy1, xy3, xy5, xy7);               \
        __m128i b0_ = _mm_unpacklo_epi64(_mm_srli_si128(xy2, 8), xy3); \
        __m128i b1_ = _mm_unpacklo_epi64(_mm_srli_si128(xy3, 8), xy2); \
        __m128i c0_ = xy5;                                             \
        __m128i c1_ = xy4;                                             \
        __m128i d0_ = _mm_unpacklo_epi64(_mm_srli_si128(xy7, 8), xy6); \
        __m128i d1_ = _mm_unpacklo_epi64(_mm_srli_si128(xy6, 8), xy7); \
        G1_SSE2(xy0, b0_, c0_, d0_, xy1, b1_, c1_, d1_);               \
        xy2 = _mm_unpacklo_epi64(_mm_srli_si128(b1_, 8), b0_);         \
        xy3 = _mm_unpacklo_epi64(_mm_srli_si128(b0_, 8), b1_);         \
        xy4 = c1_;                                                     \
        xy5 = c0_;                                                     \
        xy6 = _mm_unpacklo_epi64(_mm_srli_si128(d0_, 8), d1_);         \
        xy7 = _mm_unpacklo_epi64(_mm_srli_si128(d1_, 8), d0_);         \
    } while (0)

[[maybe_unused]] static DVoid FillBlockSSE2(const Block* prev, const Block* ref, Block* next, DBool withXor,
                                            Block* blockR, Block* blockTmp) noexcept
{
    (void)blockR;
    __m128i state[64];
    const __m128i* pPrev = (const __m128i*)prev->v;
    const __m128i* pRef = (const __m128i*)ref->v;
    __m128i* pNext = (__m128i*)next->v;
    __m128i* pTmp = (__m128i*)blockTmp->v;

    if (withXor)
    {
        for (DInt32 i = 0; i < 64; i++)
        {
            state[i] = _mm_xor_si128(_mm_loadu_si128(pPrev + i), _mm_loadu_si128(pRef + i));
            _mm_storeu_si128(pTmp + i, _mm_xor_si128(state[i], _mm_loadu_si128(pNext + i)));
        }
    }
    else
    {
        for (DInt32 i = 0; i < 64; i++)
        {
            state[i] = _mm_xor_si128(_mm_loadu_si128(pPrev + i), _mm_loadu_si128(pRef + i));
            _mm_storeu_si128(pTmp + i, state[i]);
        }
    }

    for (DInt32 i = 0; i < 8; i++)
    {
        BLAKE2_ROUND_SSE2(state[8 * i + 0], state[8 * i + 1], state[8 * i + 2], state[8 * i + 3], state[8 * i + 4],
                          state[8 * i + 5], state[8 * i + 6], state[8 * i + 7]);
    }

    for (DInt32 i = 0; i < 8; i++)
    {
        BLAKE2_ROUND_SSE2(state[8 * 0 + i], state[8 * 1 + i], state[8 * 2 + i], state[8 * 3 + i], state[8 * 4 + i],
                          state[8 * 5 + i], state[8 * 6 + i], state[8 * 7 + i]);
    }

    for (DInt32 i = 0; i < 64; i++)
    {
        _mm_storeu_si128(pNext + i, _mm_xor_si128(state[i], _mm_loadu_si128(pTmp + i)));
    }
}

// ---------------- AVX2 4-way 256-bit BlaMka G-round ----------------
[[maybe_unused]]
#if defined(D_CC_CLANG) || defined(D_CC_GCC)
__attribute__((target("avx2")))
#endif
static inline __m256i BlaMkaAVX2(__m256i x, __m256i y) noexcept
{
    const __m256i xy = _mm256_mul_epu32(x, y);
    return _mm256_add_epi64(_mm256_add_epi64(x, y), _mm256_add_epi64(xy, xy));
}

[[maybe_unused]]
#if defined(D_CC_CLANG) || defined(D_CC_GCC)
__attribute__((target("avx2")))
#endif
static inline __m256i Rotr64_32_AVX2(__m256i x) noexcept
{
    return _mm256_shuffle_epi32(x, _MM_SHUFFLE(2, 3, 0, 1));
}

[[maybe_unused]]
#if defined(D_CC_CLANG) || defined(D_CC_GCC)
__attribute__((target("avx2")))
#endif
static inline __m256i Rotr64_24_AVX2(__m256i x) noexcept
{
    const __m256i mask24 = _mm256_setr_epi8(3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10, 3, 4, 5, 6, 7, 0, 1,
                                            2, 11, 12, 13, 14, 15, 8, 9, 10);
    return _mm256_shuffle_epi8(x, mask24);
}

[[maybe_unused]]
#if defined(D_CC_CLANG) || defined(D_CC_GCC)
__attribute__((target("avx2")))
#endif
static inline __m256i Rotr64_16_AVX2(__m256i x) noexcept
{
    const __m256i mask16 = _mm256_setr_epi8(2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9, 2, 3, 4, 5, 6, 7, 0,
                                            1, 10, 11, 12, 13, 14, 15, 8, 9);
    return _mm256_shuffle_epi8(x, mask16);
}

[[maybe_unused]]
#if defined(D_CC_CLANG) || defined(D_CC_GCC)
__attribute__((target("avx2")))
#endif
static inline __m256i Rotr64_63_AVX2(__m256i x) noexcept
{
    return _mm256_or_si256(_mm256_add_epi64(x, x), _mm256_srli_epi64(x, 63));
}

#define G_AVX2_ONE(a, b, c, d)                      \
    do                                              \
    {                                               \
        a = BlaMkaAVX2(a, b);                       \
        d = Rotr64_32_AVX2(_mm256_xor_si256(d, a)); \
        c = BlaMkaAVX2(c, d);                       \
        b = Rotr64_24_AVX2(_mm256_xor_si256(b, c)); \
        a = BlaMkaAVX2(a, b);                       \
        d = Rotr64_16_AVX2(_mm256_xor_si256(d, a)); \
        c = BlaMkaAVX2(c, d);                       \
        b = Rotr64_63_AVX2(_mm256_xor_si256(b, c)); \
    } while (0)

#define BLAKE2_ROUND_ROW_AVX2(r0, r1, r2, r3)    \
    do                                           \
    {                                            \
        G_AVX2_ONE(r0, r1, r2, r3);              \
        r1 = _mm256_permute4x64_epi64(r1, 0x39); \
        r2 = _mm256_permute4x64_epi64(r2, 0x4E); \
        r3 = _mm256_permute4x64_epi64(r3, 0x93); \
        G_AVX2_ONE(r0, r1, r2, r3);              \
        r1 = _mm256_permute4x64_epi64(r1, 0x93); \
        r2 = _mm256_permute4x64_epi64(r2, 0x4E); \
        r3 = _mm256_permute4x64_epi64(r3, 0x39); \
    } while (0)

#define BLAKE2_ROUND_2COLS_AVX2(xy0, xy1, xy2, xy3, xy4, xy5, xy6, xy7) \
    do                                                                  \
    {                                                                   \
        G_AVX2_ONE(xy0, xy2, xy4, xy6);                                 \
        G_AVX2_ONE(xy1, xy3, xy5, xy7);                                 \
        __m256i b0_ = _mm256_alignr_epi8(xy3, xy2, 8);                  \
        __m256i b1_ = _mm256_alignr_epi8(xy2, xy3, 8);                  \
        __m256i c0_ = xy5;                                              \
        __m256i c1_ = xy4;                                              \
        __m256i d0_ = _mm256_alignr_epi8(xy6, xy7, 8);                  \
        __m256i d1_ = _mm256_alignr_epi8(xy7, xy6, 8);                  \
        G_AVX2_ONE(xy0, b0_, c0_, d0_);                                 \
        G_AVX2_ONE(xy1, b1_, c1_, d1_);                                 \
        xy2 = _mm256_alignr_epi8(b0_, b1_, 8);                          \
        xy3 = _mm256_alignr_epi8(b1_, b0_, 8);                          \
        xy4 = c1_;                                                      \
        xy5 = c0_;                                                      \
        xy6 = _mm256_alignr_epi8(d1_, d0_, 8);                          \
        xy7 = _mm256_alignr_epi8(d0_, d1_, 8);                          \
    } while (0)

[[maybe_unused]]
#if defined(D_CC_CLANG) || defined(D_CC_GCC)
__attribute__((target("avx2")))
#endif
static DVoid FillBlockAVX2(const Block* prev, const Block* ref, Block* next, DBool withXor, Block* blockR,
                           Block* blockTmp) noexcept
{
    (void)blockR;
    __m256i state[32];
    const __m256i* pPrev = (const __m256i*)prev->v;
    const __m256i* pRef = (const __m256i*)ref->v;
    __m256i* pNext = (__m256i*)next->v;
    __m256i* pTmp = (__m256i*)blockTmp->v;

    if (withXor)
    {
        for (DInt32 i = 0; i < 32; i++)
        {
            state[i] = _mm256_xor_si256(_mm256_loadu_si256(pPrev + i), _mm256_loadu_si256(pRef + i));
            _mm256_storeu_si256(pTmp + i, _mm256_xor_si256(state[i], _mm256_loadu_si256(pNext + i)));
        }
    }
    else
    {
        for (DInt32 i = 0; i < 32; i++)
        {
            state[i] = _mm256_xor_si256(_mm256_loadu_si256(pPrev + i), _mm256_loadu_si256(pRef + i));
            _mm256_storeu_si256(pTmp + i, state[i]);
        }
    }

    for (DInt32 i = 0; i < 8; i++)
    {
        BLAKE2_ROUND_ROW_AVX2(state[4 * i + 0], state[4 * i + 1], state[4 * i + 2], state[4 * i + 3]);
    }

    for (DInt32 i = 0; i < 4; i++)
    {
        BLAKE2_ROUND_2COLS_AVX2(state[4 * 0 + i], state[4 * 1 + i], state[4 * 2 + i], state[4 * 3 + i],
                                state[4 * 4 + i], state[4 * 5 + i], state[4 * 6 + i], state[4 * 7 + i]);
    }

    for (DInt32 i = 0; i < 32; i++)
    {
        _mm256_storeu_si256(pNext + i, _mm256_xor_si256(state[i], _mm256_loadu_si256(pTmp + i)));
    }
}

#endif  // D_ARGON2_X86

#if D_ARGON2_NEON

[[maybe_unused]] static D_FORCE_INLINE uint64x2_t BlaMkaNEON(uint64x2_t x, uint64x2_t y) noexcept
{
    const uint64x2_t xy = vmull_u32(vmovn_u64(x), vmovn_u64(y));
    return vaddq_u64(vaddq_u64(x, y), vshlq_n_u64(xy, 1));
}

[[maybe_unused]] static D_FORCE_INLINE uint64x2_t Rotr64_32_NEON(uint64x2_t x) noexcept
{
    return vreinterpretq_u64_u32(vrev64q_u32(vreinterpretq_u32_u64(x)));
}

[[maybe_unused]] static D_FORCE_INLINE uint64x2_t Rotr64_24_NEON(uint64x2_t x) noexcept
{
    return vorrq_u64(vshrq_n_u64(x, 24), vshlq_n_u64(x, 40));
}

[[maybe_unused]] static D_FORCE_INLINE uint64x2_t Rotr64_16_NEON(uint64x2_t x) noexcept
{
    return vorrq_u64(vshrq_n_u64(x, 16), vshlq_n_u64(x, 48));
}

[[maybe_unused]] static D_FORCE_INLINE uint64x2_t Rotr64_63_NEON(uint64x2_t x) noexcept
{
    return vorrq_u64(vaddq_u64(x, x), vshrq_n_u64(x, 63));
}

#define G1_NEON(a0, b0, c0, d0, a1, b1, c1, d1) \
    do                                          \
    {                                           \
        a0 = BlaMkaNEON(a0, b0);                \
        a1 = BlaMkaNEON(a1, b1);                \
        d0 = Rotr64_32_NEON(veorq_u64(d0, a0)); \
        d1 = Rotr64_32_NEON(veorq_u64(d1, a1)); \
        c0 = BlaMkaNEON(c0, d0);                \
        c1 = BlaMkaNEON(c1, d1);                \
        b0 = Rotr64_24_NEON(veorq_u64(b0, c0)); \
        b1 = Rotr64_24_NEON(veorq_u64(b1, c1)); \
        a0 = BlaMkaNEON(a0, b0);                \
        a1 = BlaMkaNEON(a1, b1);                \
        d0 = Rotr64_16_NEON(veorq_u64(d0, a0)); \
        d1 = Rotr64_16_NEON(veorq_u64(d1, a1)); \
        c0 = BlaMkaNEON(c0, d0);                \
        c1 = BlaMkaNEON(c1, d1);                \
        b0 = Rotr64_63_NEON(veorq_u64(b0, c0)); \
        b1 = Rotr64_63_NEON(veorq_u64(b1, c1)); \
    } while (0)

#define BLAKE2_ROUND_NEON(xy0, xy1, xy2, xy3, xy4, xy5, xy6, xy7) \
    do                                                            \
    {                                                             \
        G1_NEON(xy0, xy2, xy4, xy6, xy1, xy3, xy5, xy7);          \
        uint64x2_t b0_ = vextq_u64(xy2, xy3, 1);                  \
        uint64x2_t b1_ = vextq_u64(xy3, xy2, 1);                  \
        uint64x2_t c0_ = xy5;                                     \
        uint64x2_t c1_ = xy4;                                     \
        uint64x2_t d0_ = vextq_u64(xy7, xy6, 1);                  \
        uint64x2_t d1_ = vextq_u64(xy6, xy7, 1);                  \
        G1_NEON(xy0, b0_, c0_, d0_, xy1, b1_, c1_, d1_);          \
        xy2 = vextq_u64(b1_, b0_, 1);                             \
        xy3 = vextq_u64(b0_, b1_, 1);                             \
        xy4 = c1_;                                                \
        xy5 = c0_;                                                \
        xy6 = vextq_u64(d0_, d1_, 1);                             \
        xy7 = vextq_u64(d1_, d0_, 1);                             \
    } while (0)

[[maybe_unused]] static DVoid FillBlockNEON(const Block* prev, const Block* ref, Block* next, DBool withXor,
                                            Block* blockR, Block* blockTmp) noexcept
{
    (void)blockR;
    uint64x2_t state[64];
    const uint64_t* pPrev = (const uint64_t*)prev->v;
    const uint64_t* pRef = (const uint64_t*)ref->v;
    uint64_t* pNext = (uint64_t*)next->v;
    uint64_t* pTmp = (uint64_t*)blockTmp->v;

    if (withXor)
    {
        for (DInt32 i = 0; i < 64; i++)
        {
            state[i] = veorq_u64(vld1q_u64(pPrev + 2 * i), vld1q_u64(pRef + 2 * i));
            vst1q_u64(pTmp + 2 * i, veorq_u64(state[i], vld1q_u64(pNext + 2 * i)));
        }
    }
    else
    {
        for (DInt32 i = 0; i < 64; i++)
        {
            state[i] = veorq_u64(vld1q_u64(pPrev + 2 * i), vld1q_u64(pRef + 2 * i));
            vst1q_u64(pTmp + 2 * i, state[i]);
        }
    }

    for (DInt32 i = 0; i < 8; i++)
    {
        BLAKE2_ROUND_NEON(state[8 * i + 0], state[8 * i + 1], state[8 * i + 2], state[8 * i + 3], state[8 * i + 4],
                          state[8 * i + 5], state[8 * i + 6], state[8 * i + 7]);
    }

    for (DInt32 i = 0; i < 8; i++)
    {
        BLAKE2_ROUND_NEON(state[8 * 0 + i], state[8 * 1 + i], state[8 * 2 + i], state[8 * 3 + i], state[8 * 4 + i],
                          state[8 * 5 + i], state[8 * 6 + i], state[8 * 7 + i]);
    }

    for (DInt32 i = 0; i < 64; i++)
    {
        vst1q_u64(pNext + 2 * i, veorq_u64(state[i], vld1q_u64(pTmp + 2 * i)));
    }
}

#endif  // D_ARGON2_NEON

static FillBlockFn SelectFillBlockFn(DBool* outUsedAVX2) noexcept
{
    *outUsedAVX2 = false;
#if D_ARGON2_X86
    if (DCPUFeature::HasAVX2())
    {
        *outUsedAVX2 = true;
        return &FillBlockAVX2;
    }
    return &FillBlockSSE2;
#elif D_ARGON2_NEON
    if (DCPUFeature::HasARMNEON())
    {
        return &FillBlockNEON;
    }
    return &FillBlockScalar;
#else
    return &FillBlockScalar;
#endif
}

// Variable-length BLAKE2b H' (RFC 9106 §3.2)
static DBool HPrime(const DByte* in, DInt32 inLen, DByte* out, DUInt32 outLen)
{
    DByte lenLE[4];
    DByteOrder::StoreLE32(lenLE, outLen);

    if (outLen <= 64)
    {
        DBlake2b::Ctx ctx;
        if (!DBlake2b::Init(&ctx, (DInt32)outLen)) return false;
        DBlake2b::Update(&ctx, lenLE, 4);
        DBlake2b::Update(&ctx, in, inLen);
        DBlake2b::Final(&ctx, out);
        DBlake2b::Cleanup(&ctx);
        return true;
    }

    DByte V[64];
    {
        DBlake2b::Ctx ctx;
        if (!DBlake2b::Init(&ctx, 64)) return false;
        DBlake2b::Update(&ctx, lenLE, 4);
        DBlake2b::Update(&ctx, in, inLen);
        DBlake2b::Final(&ctx, V);
        DBlake2b::Cleanup(&ctx);
    }

    DUInt32 produced = 0;
    DStdLib::memcpy(out, V, 32);
    produced += 32;

    while (outLen - produced > 64)
    {
        DByte Vnew[64];
        DBlake2b::Hash(NULL, 0, V, 64, Vnew, 64);
        DStdLib::memcpy(out + produced, Vnew, 32);
        DStdLib::memcpy(V, Vnew, 64);
        DSecureZero(Vnew, sizeof(Vnew));
        produced += 32;
    }

    const DUInt32 remaining = outLen - produced;
    DByte tail[64] = { 0 };
    DBlake2b::Hash(NULL, 0, V, 64, tail, (DInt32)remaining);
    DStdLib::memcpy(out + produced, tail, (DSizeT)remaining);

    DSecureZero(V, sizeof(V));
    DSecureZero(tail, sizeof(tail));
    return true;
}

static DVoid InitialBlock(const DByte H0[64], DUInt32 blockIdx, DUInt32 lane, Block* outBlock,
                          DByte scratchBytes[ARGON2_BLOCK_BYTES])
{
    DByte buf[72];
    DStdLib::memcpy(buf, H0, 64);
    DByteOrder::StoreLE32(buf + 64, blockIdx);
    DByteOrder::StoreLE32(buf + 68, lane);

    HPrime(buf, 72, scratchBytes, ARGON2_BLOCK_BYTES);
    for (DInt32 i = 0; i < QWORDS_IN_BLOCK; i++)
    {
        outBlock->v[i] = DByteOrder::LoadLE64(scratchBytes + i * 8);
    }

    DSecureZero(buf, sizeof(buf));
}

static DUInt32 IndexAlpha(DUInt32 r, DUInt32 slice, DUInt32 idx_in_slice, DUInt32 J1, DUInt32 segLen, DUInt32 laneLen,
                          DBool sameLane) noexcept
{
    DUInt32 referenceAreaSize;
    if (r == 0)
    {
        if (slice == 0)
        {
            referenceAreaSize = idx_in_slice - 1;
        }
        else
        {
            if (sameLane)
                referenceAreaSize = slice * segLen + idx_in_slice - 1;
            else
                referenceAreaSize = slice * segLen + ((idx_in_slice == 0) ? (DUInt32)-1 : 0);
        }
    }
    else
    {
        if (sameLane)
            referenceAreaSize = laneLen - segLen + idx_in_slice - 1;
        else
            referenceAreaSize = laneLen - segLen + ((idx_in_slice == 0) ? (DUInt32)-1 : 0);
    }

    DUInt64 relPos = J1;
    relPos = (relPos * relPos) >> 32;
    relPos = referenceAreaSize - 1 - ((referenceAreaSize * relPos) >> 32);

    DUInt32 startPos = 0;
    if (r != 0)
    {
        startPos = (slice == 3) ? 0 : (slice + 1) * segLen;
    }

    return (DUInt32)((startPos + relPos) % laneLen);
}

static DVoid NextAddresses(Block* addressBlock, Block* inputBlock, const Block* zeroBlock, Block* blockR,
                           Block* blockTmp, FillBlockFn fillFn) noexcept
{
    inputBlock->v[6]++;
    fillFn(zeroBlock, inputBlock, addressBlock, false, blockR, blockTmp);
    fillFn(zeroBlock, addressBlock, addressBlock, false, blockR, blockTmp);
}

static DBool argon2_core_hash(DInt32 argon2_type, const DByte* password, DInt32 passwordLen, const DByte* salt,
                              DInt32 saltLen, const DByte* secret, DInt32 secretLen, const DByte* ad, DInt32 adLen,
                              DUInt32 t, DUInt32 m, DUInt32 p, DByte* tag, DUInt32 tagLen)
{
    if (tag == NULL) return false;

    const auto failClosed = [&]() -> DBool
    {
        if (tagLen >= 4 && tagLen <= (1u << 24)) DSecureZero(tag, (DSizeT)tagLen);
        return false;
    };

    if (argon2_type < 0 || argon2_type > 2) return failClosed();
    if (tagLen < 4 || tagLen > (1u << 24)) return false;

    // 严格拒绝 (ptr == NULL && len > 0) 以及负长度 (防止密码/pepper/AD 空指针静默退化)
    if (passwordLen < 0 || (password == NULL && passwordLen > 0)) return failClosed();
    if (salt == NULL || saltLen < 8) return failClosed();
    if (secretLen < 0 || (secret == NULL && secretLen > 0)) return failClosed();
    if (adLen < 0 || (ad == NULL && adLen > 0)) return failClosed();

    if (t < 1 || t > ARGON2_MAX_TIME || p < ARGON2_MIN_LANES || p > ARGON2_MAX_LANES) return failClosed();
    if ((DUInt64)m < 8ULL * (DUInt64)p || m > (1u << 22)) return failClosed();

    const DUInt32 fourP = 4u * p;
    const DUInt32 m_prime = (m / fourP) * fourP;
    if ((DUInt64)m_prime < 8ULL * (DUInt64)p) return failClosed();

    // P0 溢出守卫: 附加 5 个工作块 (zeroBlock, inputBlock, addressBlock, blockR, blockTmp) 统一对齐分配;
    // 同时防止 32 位 DSizeT 截断回绕与有符号 DInt32 上溢 (m >= 2,097,152 时 32 位安全拦截)
    const DUInt64 totalBlocks64 = (DUInt64)m_prime + 5ULL;
    const DSizeT maxSafeBlocks = ((~(DSizeT)0) >> 1) / (DSizeT)ARGON2_BLOCK_BYTES;
    if (totalBlocks64 > (DUInt64)maxSafeBlocks) return failClosed();

    const DSizeT totalBlockBytes = (DSizeT)totalBlocks64 * (DSizeT)ARGON2_BLOCK_BYTES;
    const DUInt32 laneLen = m_prime / p;
    const DUInt32 segLen = laneLen / 4u;

    // === Step 1: H_0 (RFC 9106 §3.2) ===
    DByte H0[64] = { 0 };
    {
        DBlake2b::Ctx ctx;
        if (!DBlake2b::Init(&ctx, 64)) return failClosed();

        DByte hdr[24];
        DByteOrder::StoreLE32(hdr + 0, p);
        DByteOrder::StoreLE32(hdr + 4, tagLen);
        DByteOrder::StoreLE32(hdr + 8, m);
        DByteOrder::StoreLE32(hdr + 12, t);
        DByteOrder::StoreLE32(hdr + 16, ARGON2_VERSION_13);
        DByteOrder::StoreLE32(hdr + 20, (DUInt32)argon2_type);
        DBlake2b::Update(&ctx, hdr, 24);

        DByte lenBuf[4];
        DByteOrder::StoreLE32(lenBuf, (DUInt32)passwordLen);
        DBlake2b::Update(&ctx, lenBuf, 4);
        if (passwordLen > 0) DBlake2b::Update(&ctx, password, passwordLen);

        DByteOrder::StoreLE32(lenBuf, (DUInt32)saltLen);
        DBlake2b::Update(&ctx, lenBuf, 4);
        DBlake2b::Update(&ctx, salt, saltLen);

        DByteOrder::StoreLE32(lenBuf, (DUInt32)secretLen);
        DBlake2b::Update(&ctx, lenBuf, 4);
        if (secretLen > 0) DBlake2b::Update(&ctx, secret, secretLen);

        DByteOrder::StoreLE32(lenBuf, (DUInt32)adLen);
        DBlake2b::Update(&ctx, lenBuf, 4);
        if (adLen > 0) DBlake2b::Update(&ctx, ad, adLen);

        DBlake2b::Final(&ctx, H0);
        DSecureZero(&ctx, sizeof(ctx));
    }

    // === Step 2: 32B 对齐分配内存矩阵 + 5 个工作暂存块 ===
    Block* B = (Block*)DALLOC_ALIGNED(totalBlockBytes, 32);
    if (B == NULL)
    {
        DSecureZero(H0, sizeof(H0));
        return failClosed();
    }

    Block* zeroBlock = &B[m_prime + 0];
    Block* inputBlock = &B[m_prime + 1];
    Block* addressBlock = &B[m_prime + 2];
    Block* blockR = &B[m_prime + 3];
    Block* blockTmp = &B[m_prime + 4];
    DStdLib::memset(zeroBlock, 0, sizeof(Block));

    // === Step 3: Initial blocks B[i][0], B[i][1] (复用 blockR 字节区作临时缓冲) ===
    DByte* scratchBytes = (DByte*)blockR->v;
    for (DUInt32 i = 0; i < p; i++)
    {
        InitialBlock(H0, 0, i, &B[i * laneLen + 0], scratchBytes);
        InitialBlock(H0, 1, i, &B[i * laneLen + 1], scratchBytes);
    }
    DSecureZero(H0, sizeof(H0));

    // === Step 4: Fill memory (RFC 9106 §3.4) ===
    DBool usedAVX2 = false;
    const FillBlockFn fillFn = SelectFillBlockFn(&usedAVX2);

    for (DUInt32 r = 0; r < t; r++)
    {
        for (DUInt32 slice = 0; slice < 4; slice++)
        {
            const DBool useDataIndep = (argon2_type == 0) ? false : ((argon2_type == 1) ? true : (r == 0 && slice < 2));

            for (DUInt32 i = 0; i < p; i++)
            {
                if (useDataIndep)
                {
                    DStdLib::memset(inputBlock, 0, sizeof(Block));
                    inputBlock->v[0] = r;
                    inputBlock->v[1] = i;
                    inputBlock->v[2] = slice;
                    inputBlock->v[3] = m_prime;
                    inputBlock->v[4] = t;
                    inputBlock->v[5] = (DUInt64)argon2_type;
                    inputBlock->v[6] = 0;
                }

                const DUInt32 startIdx = (r == 0 && slice == 0) ? 2u : 0u;
                if (useDataIndep && r == 0 && slice == 0)
                {
                    NextAddresses(addressBlock, inputBlock, zeroBlock, blockR, blockTmp, fillFn);
                }

                for (DUInt32 j = startIdx; j < segLen; j++)
                {
                    const DUInt32 colIdx = slice * segLen + j;
                    if (colIdx >= laneLen) break;

                    const DUInt32 prevColIdx = (colIdx == 0) ? (laneLen - 1) : (colIdx - 1);
                    const Block* prev = &B[i * laneLen + prevColIdx];

                    DUInt64 prng;
                    if (useDataIndep)
                    {
                        if (j % (DUInt32)QWORDS_IN_BLOCK == 0)
                        {
                            NextAddresses(addressBlock, inputBlock, zeroBlock, blockR, blockTmp, fillFn);
                        }
                        prng = addressBlock->v[j % (DUInt32)QWORDS_IN_BLOCK];
                    }
                    else
                    {
                        prng = prev->v[0];
                    }

                    const DUInt32 J1 = (DUInt32)(prng & 0xFFFFFFFFULL);
                    const DUInt32 J2 = (DUInt32)(prng >> 32);
                    const DUInt32 refLane = (r == 0 && slice == 0) ? i : (J2 % p);
                    const DBool sameLane = (refLane == i);
                    const DUInt32 refIdx = IndexAlpha(r, slice, j, J1, segLen, laneLen, sameLane);

                    const Block* refBlock = &B[refLane * laneLen + refIdx];
                    Block* nextBlock = &B[i * laneLen + colIdx];
                    fillFn(prev, refBlock, nextBlock, (r != 0), blockR, blockTmp);
                }
            }
        }
    }

    // === Step 5: Final block C = XOR of last block in each lane (复用 blockR 存 C, blockTmp 存序列化字节) ===
    for (DInt32 k = 0; k < QWORDS_IN_BLOCK; k++)
        blockR->v[k] = B[laneLen - 1].v[k];
    for (DUInt32 i = 1; i < p; i++)
    {
        const Block* laneLast = &B[i * laneLen + (laneLen - 1)];
        for (DInt32 k = 0; k < QWORDS_IN_BLOCK; k++)
            blockR->v[k] ^= laneLast->v[k];
    }

    // === Step 6: Tag = H'^tagLen(C) ===
    DByte* cBytes = (DByte*)blockTmp->v;
    for (DInt32 k = 0; k < QWORDS_IN_BLOCK; k++)
        DByteOrder::StoreLE64(cBytes + k * 8, blockR->v[k]);
    const DBool ok = HPrime(cBytes, ARGON2_BLOCK_BYTES, tag, tagLen);

    // 单次公开全零输入调用 fillFn 覆盖 SIMD 寄存器及栈溢出槽中的秘密残余, 随后清零 YMM 高位
    DStdLib::memset(zeroBlock, 0, sizeof(Block));
    fillFn(zeroBlock, zeroBlock, blockR, false, blockR, blockTmp);
#if D_ARGON2_X86
    if (usedAVX2)
    {
        struct ZeroupperHelper
        {
#if defined(D_CC_CLANG) || defined(D_CC_GCC)
            __attribute__((target("avx2")))
#endif
            static DVoid Run() noexcept
            {
                _mm256_zeroupper();
            }
        };
        ZeroupperHelper::Run();
    }
#else
    (void)usedAVX2;
#endif

    // 一次性安全擦除全部 m_prime + 5 个块并释放
    DSecureZero(B, totalBlockBytes);
    DFREE_ALIGNED(B);

    if (!ok) return failClosed();
    return true;
}

// ---------------- PHC 标准字符串严格无填充 Base64 与十进制解析辅助 ----------------

static const DChar kB64Table[65] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static DStringA EncodeB64NoPad(const DByte* src, DUInt32 len)
{
    DStringA out;
    DUInt32 i = 0;
    while (len - i >= 3)
    {
        const DUInt32 v = ((DUInt32)src[i] << 16) | ((DUInt32)src[i + 1] << 8) | (DUInt32)src[i + 2];
        DChar chunk[4];
        chunk[0] = kB64Table[(v >> 18) & 0x3Fu];
        chunk[1] = kB64Table[(v >> 12) & 0x3Fu];
        chunk[2] = kB64Table[(v >> 6) & 0x3Fu];
        chunk[3] = kB64Table[v & 0x3Fu];
        out.Append(chunk, 4);
        i += 3;
    }
    const DUInt32 rem = len - i;
    if (rem == 1)
    {
        const DUInt32 v = (DUInt32)src[i] << 16;
        DChar chunk[2];
        chunk[0] = kB64Table[(v >> 18) & 0x3Fu];
        chunk[1] = kB64Table[(v >> 12) & 0x3Fu];
        out.Append(chunk, 2);
    }
    else if (rem == 2)
    {
        const DUInt32 v = ((DUInt32)src[i] << 16) | ((DUInt32)src[i + 1] << 8);
        DChar chunk[3];
        chunk[0] = kB64Table[(v >> 18) & 0x3Fu];
        chunk[1] = kB64Table[(v >> 12) & 0x3Fu];
        chunk[2] = kB64Table[(v >> 6) & 0x3Fu];
        out.Append(chunk, 3);
    }
    return out;
}

static DInt32 B64CharVal(DChar c) noexcept
{
    if (c >= 'A' && c <= 'Z') return (DInt32)(c - 'A');
    if (c >= 'a' && c <= 'z') return (DInt32)(c - 'a') + 26;
    if (c >= '0' && c <= '9') return (DInt32)(c - '0') + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

// 严格 PHC Base64 解码: 禁止 '='、空白、URL-safe 字符与非零尾比特
static DBool DecodeB64NoPadStrict(DCStr p, DInt32 len, DBuffer& out)
{
    if (p == NULL || len < 0 || (len % 4) == 1) return false;
    if (len == 0)
    {
        out = DBuffer();
        return true;
    }
    const DUInt32 fullGroups = (DUInt32)(len / 4);
    const DUInt32 rem = (DUInt32)(len % 4);
    const DUInt32 outBytes = fullGroups * 3u + (rem == 2 ? 1u : (rem == 3 ? 2u : 0u));
    DBuffer buf(outBytes);
    if (buf.GetSize() != outBytes) return false;

    DByte* dst = buf.GetBuf();
    DInt32 si = 0;
    DUInt32 di = 0;
    for (DUInt32 g = 0; g < fullGroups; g++)
    {
        const DInt32 a = B64CharVal(p[si + 0]);
        const DInt32 b = B64CharVal(p[si + 1]);
        const DInt32 c = B64CharVal(p[si + 2]);
        const DInt32 d = B64CharVal(p[si + 3]);
        if ((a | b | c | d) < 0) return false;
        const DUInt32 v = ((DUInt32)a << 18) | ((DUInt32)b << 12) | ((DUInt32)c << 6) | (DUInt32)d;
        dst[di + 0] = (DByte)(v >> 16);
        dst[di + 1] = (DByte)(v >> 8);
        dst[di + 2] = (DByte)v;
        si += 4;
        di += 3;
    }
    if (rem == 2)
    {
        const DInt32 a = B64CharVal(p[si + 0]);
        const DInt32 b = B64CharVal(p[si + 1]);
        if ((a | b) < 0 || (b & 0x0F) != 0) return false;
        dst[di] = (DByte)((a << 2) | (b >> 4));
    }
    else if (rem == 3)
    {
        const DInt32 a = B64CharVal(p[si + 0]);
        const DInt32 b = B64CharVal(p[si + 1]);
        const DInt32 c = B64CharVal(p[si + 2]);
        if ((a | b | c) < 0 || (c & 0x03) != 0) return false;
        dst[di + 0] = (DByte)((a << 2) | (b >> 4));
        dst[di + 1] = (DByte)(((b & 0x0F) << 4) | (c >> 2));
    }
    out = static_cast<DBuffer&&>(buf);
    return true;
}

// 解析正整数十进制串 (拒绝前导 0、非数字、空串或 DUInt32 溢出)
static DBool ParseStrictU32(DCStr* cursor, DChar delim, DUInt32* outVal) noexcept
{
    DCStr s = *cursor;
    if (*s < '1' || *s > '9') return false;
    DUInt64 acc = 0;
    while (*s >= '0' && *s <= '9')
    {
        acc = acc * 10ULL + (DUInt64)(*s - '0');
        if (acc > 0xFFFFFFFFULL) return false;
        ++s;
    }
    if (*s != delim) return false;
    *outVal = (DUInt32)acc;
    *cursor = s + 1;
    return true;
}

}  // namespace

DBool DArgon2::HashId(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen, const DByte* secret,
                      DInt32 secretLen, const DByte* ad, DInt32 adLen, DUInt32 t, DUInt32 m, DUInt32 p, DByte* tag,
                      DUInt32 tagLen)
{
    return argon2_core_hash(Variant_Argon2id, password, passwordLen, salt, saltLen, secret, secretLen, ad, adLen, t, m,
                            p, tag, tagLen);
}

DBool DArgon2::HashD(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen, const DByte* secret,
                     DInt32 secretLen, const DByte* ad, DInt32 adLen, DUInt32 t, DUInt32 m, DUInt32 p, DByte* tag,
                     DUInt32 tagLen)
{
    return argon2_core_hash(Variant_Argon2d, password, passwordLen, salt, saltLen, secret, secretLen, ad, adLen, t, m,
                            p, tag, tagLen);
}

DBool DArgon2::HashI(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen, const DByte* secret,
                     DInt32 secretLen, const DByte* ad, DInt32 adLen, DUInt32 t, DUInt32 m, DUInt32 p, DByte* tag,
                     DUInt32 tagLen)
{
    return argon2_core_hash(Variant_Argon2i, password, passwordLen, salt, saltLen, secret, secretLen, ad, adLen, t, m,
                            p, tag, tagLen);
}

DBool DArgon2::HashIdSimple(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen, DUInt32 t,
                            DUInt32 m, DUInt32 p, DByte* tag, DUInt32 tagLen)
{
    return HashId(password, passwordLen, salt, saltLen, NULL, 0, NULL, 0, t, m, p, tag, tagLen);
}

DBool DArgon2::VerifyId(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                        const DByte* secret, DInt32 secretLen, const DByte* ad, DInt32 adLen, DUInt32 t, DUInt32 m,
                        DUInt32 p, const DByte* expectedTag, DUInt32 tagLen)
{
    if (expectedTag == NULL || tagLen < 4 || tagLen > (1u << 20)) return false;
    DBuffer derived(tagLen);
    if (derived.GetSize() != tagLen) return false;
    if (!HashId(password, passwordLen, salt, saltLen, secret, secretLen, ad, adLen, t, m, p, derived.GetBuf(), tagLen))
    {
        derived.SecureWipe();
        return false;
    }
    const DBool ok = DSecureCompare::EqualSpan(derived.GetBuf(), expectedTag, (DSizeT)tagLen);
    derived.SecureWipe();
    return ok;
}

static DBuffer HashBufferImpl(DInt32 variant, const DBuffer& password, const DBuffer& salt, const DBuffer& secret,
                              const DBuffer& ad, DUInt32 t, DUInt32 m, DUInt32 p, DUInt32 tagLen)
{
    if (tagLen < 4 || tagLen > (1u << 24)) return DBuffer();
    DBuffer out(tagLen);
    if (out.GetSize() != tagLen) return DBuffer();
    if (!argon2_core_hash(variant, (const DByte*)password.GetBuf(), (DInt32)password.GetSize(),
                          (const DByte*)salt.GetBuf(), (DInt32)salt.GetSize(), (const DByte*)secret.GetBuf(),
                          (DInt32)secret.GetSize(), (const DByte*)ad.GetBuf(), (DInt32)ad.GetSize(), t, m, p,
                          out.GetBuf(), tagLen))
    {
        out.SecureWipe();
        return DBuffer();
    }
    return out;
}

DBuffer DArgon2::HashId(const DBuffer& password, const DBuffer& salt, const DBuffer& secret, const DBuffer& ad,
                        DUInt32 t, DUInt32 m, DUInt32 p, DUInt32 tagLen)
{
    return HashBufferImpl(Variant_Argon2id, password, salt, secret, ad, t, m, p, tagLen);
}

DBuffer DArgon2::HashD(const DBuffer& password, const DBuffer& salt, const DBuffer& secret, const DBuffer& ad,
                       DUInt32 t, DUInt32 m, DUInt32 p, DUInt32 tagLen)
{
    return HashBufferImpl(Variant_Argon2d, password, salt, secret, ad, t, m, p, tagLen);
}

DBuffer DArgon2::HashI(const DBuffer& password, const DBuffer& salt, const DBuffer& secret, const DBuffer& ad,
                       DUInt32 t, DUInt32 m, DUInt32 p, DUInt32 tagLen)
{
    return HashBufferImpl(Variant_Argon2i, password, salt, secret, ad, t, m, p, tagLen);
}

DBuffer DArgon2::HashIdSimple(const DBuffer& password, const DBuffer& salt, DUInt32 t, DUInt32 m, DUInt32 p,
                              DUInt32 tagLen)
{
    DBuffer empty;
    return HashBufferImpl(Variant_Argon2id, password, salt, empty, empty, t, m, p, tagLen);
}

DBool DArgon2::VerifyId(const DBuffer& password, const DBuffer& salt, DUInt32 t, DUInt32 m, DUInt32 p,
                        const DBuffer& expectedTag)
{
    if (expectedTag.GetSize() < 4) return false;
    DBuffer derived = HashIdSimple(password, salt, t, m, p, expectedTag.GetSize());
    if (derived.GetSize() != expectedTag.GetSize())
    {
        derived.SecureWipe();
        return false;
    }
    const DBool ok = DSecureCompare::EqualSpan(derived.GetBuf(), expectedTag.GetBuf(), (DSizeT)expectedTag.GetSize());
    derived.SecureWipe();
    return ok;
}

DStringA DArgon2::FormatPHC(DInt32 variant, DUInt32 t, DUInt32 m, DUInt32 p, const DByte* salt, DInt32 saltLen,
                            const DByte* tag, DUInt32 tagLen)
{
    if (salt == NULL || saltLen < 8 || tag == NULL || tagLen < 4 || tagLen > 1024) return DStringA();
    if (t < 1 || t > ARGON2_MAX_TIME || p < ARGON2_MIN_LANES || p > ARGON2_MAX_LANES || (DUInt64)m < 8ULL * p)
        return DStringA();

    DCStr alg = NULL;
    if (variant == Variant_Argon2id)
        alg = "argon2id";
    else if (variant == Variant_Argon2i)
        alg = "argon2i";
    else if (variant == Variant_Argon2d)
        alg = "argon2d";
    else
        return DStringA();

    DChar header[128];
    const DInt32 nHdr = DStdLib::snprintf(header, (DInt32)sizeof(header), "$%s$v=19$m=%u,t=%u,p=%u$", alg, m, t, p);
    if (nHdr <= 0 || nHdr >= (DInt32)sizeof(header)) return DStringA();

    DStringA out(header, nHdr);
    out += EncodeB64NoPad(salt, (DUInt32)saltLen);
    out.Append("$", 1);
    out += EncodeB64NoPad(tag, tagLen);
    return out;
}

DStringA DArgon2::EncodePHC(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen, DUInt32 t,
                            DUInt32 m, DUInt32 p, DUInt32 tagLen, DInt32 variant)
{
    if (tagLen < 4 || tagLen > 1024) return DStringA();
    DBuffer tag(tagLen);
    if (tag.GetSize() != tagLen) return DStringA();
    if (!argon2_core_hash(variant, password, passwordLen, salt, saltLen, NULL, 0, NULL, 0, t, m, p, tag.GetBuf(),
                          tagLen))
    {
        tag.SecureWipe();
        return DStringA();
    }
    DStringA phc = FormatPHC(variant, t, m, p, salt, saltLen, tag.GetBuf(), tagLen);
    tag.SecureWipe();
    return phc;
}

DStringA DArgon2::EncodePHC(const DBuffer& password, const DBuffer& salt, DUInt32 t, DUInt32 m, DUInt32 p,
                            DUInt32 tagLen, DInt32 variant)
{
    return EncodePHC((const DByte*)password.GetBuf(), (DInt32)password.GetSize(), (const DByte*)salt.GetBuf(),
                     (DInt32)salt.GetSize(), t, m, p, tagLen, variant);
}

DBool DArgon2::VerifyPHC(DCStr phcStr, const DByte* password, DInt32 passwordLen, const DByte* secret, DInt32 secretLen,
                         const DByte* ad, DInt32 adLen)
{
    if (phcStr == NULL) return false;
    if (passwordLen < 0 || (password == NULL && passwordLen > 0)) return false;
    if (secretLen < 0 || (secret == NULL && secretLen > 0)) return false;
    if (adLen < 0 || (ad == NULL && adLen > 0)) return false;

    DInt32 variant = -1;
    DCStr cur = phcStr;
    if (DStdLib::strncmp(cur, "$argon2id$v=19$m=", 17) == 0)
    {
        variant = Variant_Argon2id;
        cur += 17;
    }
    else if (DStdLib::strncmp(cur, "$argon2i$v=19$m=", 16) == 0)
    {
        variant = Variant_Argon2i;
        cur += 16;
    }
    else if (DStdLib::strncmp(cur, "$argon2d$v=19$m=", 16) == 0)
    {
        variant = Variant_Argon2d;
        cur += 16;
    }
    else
    {
        return false;
    }

    DUInt32 m = 0, t = 0, p = 0;
    if (!ParseStrictU32(&cur, ',', &m)) return false;
    if (cur[0] != 't' || cur[1] != '=') return false;
    cur += 2;
    if (!ParseStrictU32(&cur, ',', &t)) return false;
    if (cur[0] != 'p' || cur[1] != '=') return false;
    cur += 2;
    if (!ParseStrictU32(&cur, '$', &p)) return false;

    const DChar* dollar = DStdLib::strchr(cur, '$');
    if (dollar == NULL) return false;
    const DInt32 saltB64Len = (DInt32)(dollar - cur);
    const DCStr tagB64 = dollar + 1;
    const DSizeT tagB64LenSz = DStdLib::strnlen(tagB64, 4096);
    if (tagB64LenSz == 0 || tagB64LenSz >= 4096) return false;

    DBuffer saltBuf;
    DBuffer expectedTag;
    if (!DecodeB64NoPadStrict(cur, saltB64Len, saltBuf)) return false;
    if (!DecodeB64NoPadStrict(tagB64, (DInt32)tagB64LenSz, expectedTag))
    {
        saltBuf.SecureWipe();
        return false;
    }

    const DUInt32 tagLen = expectedTag.GetSize();
    if (saltBuf.GetSize() < 8 || tagLen < 4 || tagLen > 1024)
    {
        saltBuf.SecureWipe();
        expectedTag.SecureWipe();
        return false;
    }

    DBuffer derived(tagLen);
    if (derived.GetSize() != tagLen)
    {
        saltBuf.SecureWipe();
        expectedTag.SecureWipe();
        return false;
    }

    const DBool hashed = argon2_core_hash(variant, password, passwordLen, saltBuf.GetBuf(), (DInt32)saltBuf.GetSize(),
                                          secret, secretLen, ad, adLen, t, m, p, derived.GetBuf(), tagLen);
    DBool ok = false;
    if (hashed)
    {
        ok = DSecureCompare::EqualSpan(derived.GetBuf(), expectedTag.GetBuf(), (DSizeT)tagLen);
    }

    derived.SecureWipe();
    saltBuf.SecureWipe();
    expectedTag.SecureWipe();
    return ok;
}

DBool DArgon2::VerifyPHC(const DStringA& phcStr, const DBuffer& password)
{
    if (phcStr.IsEmpty()) return false;
    // PHC 串内不得含内嵌 NUL
    if ((DInt32)DStdLib::strnlen(phcStr.GetStr(), (DSizeT)phcStr.GetLength() + 1) != phcStr.GetLength()) return false;
    return VerifyPHC(phcStr.GetStr(), (const DByte*)password.GetBuf(), (DInt32)password.GetSize());
}
