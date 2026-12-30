//
//  DScrypt.cpp
//
//  RFC 7914 scrypt KDF:
//    - Vectorized Salsa20/8 in diagonal word layout (SSE2 on D_ARCH_X86_ANY,
//      NEON on D_ARCH_ARM64, scalar fallback)
//    - Single 32-byte-aligned workspace allocation for ROMix (eliminating all
//      2 * N * p inner-loop DALLOC/DFREE and DSecureZero calls)
//    - Safe in-place aliasing (out overlapping password or salt) and strict
//      fail-closed validation on negative lengths and (NULL, len > 0)
//

#include "DScrypt.h"
#include "Crypt/KDF/DPBKDF2.h"
#include "Crypt/Misc/DCPUFeature.h"
#include "Crypt/Misc/DSecureCompare.h"
#include "Base/DStdLib.h"
#include "Base/DByteOrder.h"
#include "Base/DMemAlloc.h"
#include "Base/DBuffer.h"

#if defined(D_ARCH_X86_ANY)
#include <emmintrin.h>
#elif defined(D_ARCH_ARM64)
#include <arm_neon.h>
#endif

namespace
{

static D_FORCE_INLINE DUInt32 Rol32(DUInt32 x, DInt32 n) noexcept
{
    return (x << n) | (x >> (32 - n));
}

// Convert a 64-byte little-endian block into 16 diagonal-ordered DUInt32 words:
//   v0 = (x[ 0], x[ 5], x[10], x[15])
//   v1 = (x[ 4], x[ 9], x[14], x[ 3])
//   v2 = (x[ 8], x[13], x[ 2], x[ 7])
//   v3 = (x[12], x[ 1], x[ 6], x[11])
// Notice w[0] == x[0], so Integerify(X) simply reads word 0 of block (2r - 1).
static DVoid LoadBlockDiag(const DByte src[64], DUInt32 dst[16]) noexcept
{
    static const DByte kPerm[16] = { 0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11 };
    for (DInt32 i = 0; i < 16; i++)
    {
        dst[i] = DByteOrder::LoadLE32(src + (DSizeT)kPerm[i] * 4u);
    }
}

static DVoid StoreBlockDiag(const DUInt32 src[16], DByte dst[64]) noexcept
{
    static const DByte kPerm[16] = { 0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11 };
    for (DInt32 i = 0; i < 16; i++)
    {
        DByteOrder::StoreLE32(dst + (DSizeT)kPerm[i] * 4u, src[i]);
    }
}

[[maybe_unused]] static DVoid Salsa20_8_DiagScalar(DUInt32 B[16]) noexcept
{
    DUInt32 x0 = B[0], x5 = B[1], x10 = B[2], x15 = B[3];
    DUInt32 x4 = B[4], x9 = B[5], x14 = B[6], x3 = B[7];
    DUInt32 x8 = B[8], x13 = B[9], x2 = B[10], x7 = B[11];
    DUInt32 x12 = B[12], x1 = B[13], x6 = B[14], x11 = B[15];

    for (DInt32 round = 0; round < 4; round++)
    {
        // Column quarter-rounds
        x4 ^= Rol32(x0 + x12, 7);
        x9 ^= Rol32(x5 + x1, 7);
        x14 ^= Rol32(x10 + x6, 7);
        x3 ^= Rol32(x15 + x11, 7);

        x8 ^= Rol32(x4 + x0, 9);
        x13 ^= Rol32(x9 + x5, 9);
        x2 ^= Rol32(x14 + x10, 9);
        x7 ^= Rol32(x3 + x15, 9);

        x12 ^= Rol32(x8 + x4, 13);
        x1 ^= Rol32(x13 + x9, 13);
        x6 ^= Rol32(x2 + x14, 13);
        x11 ^= Rol32(x7 + x3, 13);

        x0 ^= Rol32(x12 + x8, 18);
        x5 ^= Rol32(x1 + x13, 18);
        x10 ^= Rol32(x6 + x2, 18);
        x15 ^= Rol32(x11 + x7, 18);

        // Row quarter-rounds
        x1 ^= Rol32(x0 + x3, 7);
        x6 ^= Rol32(x5 + x4, 7);
        x11 ^= Rol32(x10 + x9, 7);
        x12 ^= Rol32(x15 + x14, 7);

        x2 ^= Rol32(x1 + x0, 9);
        x7 ^= Rol32(x6 + x5, 9);
        x8 ^= Rol32(x11 + x10, 9);
        x13 ^= Rol32(x12 + x15, 9);

        x3 ^= Rol32(x2 + x1, 13);
        x4 ^= Rol32(x7 + x6, 13);
        x9 ^= Rol32(x8 + x11, 13);
        x14 ^= Rol32(x13 + x12, 13);

        x0 ^= Rol32(x3 + x2, 18);
        x5 ^= Rol32(x4 + x7, 18);
        x10 ^= Rol32(x9 + x8, 18);
        x15 ^= Rol32(x14 + x13, 18);
    }

    B[0] += x0;
    B[1] += x5;
    B[2] += x10;
    B[3] += x15;
    B[4] += x4;
    B[5] += x9;
    B[6] += x14;
    B[7] += x3;
    B[8] += x8;
    B[9] += x13;
    B[10] += x2;
    B[11] += x7;
    B[12] += x12;
    B[13] += x1;
    B[14] += x6;
    B[15] += x11;
}

#if defined(D_ARCH_X86_ANY)
#if defined(D_CC_GCC) || defined(D_CC_CLANG)
__attribute__((target("sse2")))
#endif
static D_FORCE_INLINE __m128i Rol32SSE2(__m128i v, int n) noexcept
{
    return _mm_or_si128(_mm_slli_epi32(v, n), _mm_srli_epi32(v, 32 - n));
}

#if defined(D_CC_GCC) || defined(D_CC_CLANG)
__attribute__((target("sse2")))
#endif
static DVoid BlockMixSSE2(const DUInt32* src, DUInt32* dst, DUInt32 r) noexcept
{
    const DUInt32 twoR = 2u * r;
    const DUInt32 lastOff = (twoR - 1u) * 16u;

    __m128i x0 = _mm_loadu_si128((const __m128i*)(src + lastOff + 0));
    __m128i x1 = _mm_loadu_si128((const __m128i*)(src + lastOff + 4));
    __m128i x2 = _mm_loadu_si128((const __m128i*)(src + lastOff + 8));
    __m128i x3 = _mm_loadu_si128((const __m128i*)(src + lastOff + 12));

    for (DUInt32 i = 0; i < twoR; i++)
    {
        const DUInt32 inOff = i * 16u;
        x0 = _mm_xor_si128(x0, _mm_loadu_si128((const __m128i*)(src + inOff + 0)));
        x1 = _mm_xor_si128(x1, _mm_loadu_si128((const __m128i*)(src + inOff + 4)));
        x2 = _mm_xor_si128(x2, _mm_loadu_si128((const __m128i*)(src + inOff + 8)));
        x3 = _mm_xor_si128(x3, _mm_loadu_si128((const __m128i*)(src + inOff + 12)));

        __m128i v0 = x0, v1 = x1, v2 = x2, v3 = x3;
        for (DInt32 round = 0; round < 4; round++)
        {
            v1 = _mm_xor_si128(v1, Rol32SSE2(_mm_add_epi32(v0, v3), 7));
            v2 = _mm_xor_si128(v2, Rol32SSE2(_mm_add_epi32(v1, v0), 9));
            v3 = _mm_xor_si128(v3, Rol32SSE2(_mm_add_epi32(v2, v1), 13));
            v0 = _mm_xor_si128(v0, Rol32SSE2(_mm_add_epi32(v3, v2), 18));

            __m128i r1 = _mm_shuffle_epi32(v3, _MM_SHUFFLE(0, 3, 2, 1));
            __m128i r2 = _mm_shuffle_epi32(v2, _MM_SHUFFLE(1, 0, 3, 2));
            __m128i r3 = _mm_shuffle_epi32(v1, _MM_SHUFFLE(2, 1, 0, 3));

            r1 = _mm_xor_si128(r1, Rol32SSE2(_mm_add_epi32(v0, r3), 7));
            r2 = _mm_xor_si128(r2, Rol32SSE2(_mm_add_epi32(r1, v0), 9));
            r3 = _mm_xor_si128(r3, Rol32SSE2(_mm_add_epi32(r2, r1), 13));
            v0 = _mm_xor_si128(v0, Rol32SSE2(_mm_add_epi32(r3, r2), 18));

            v3 = _mm_shuffle_epi32(r1, _MM_SHUFFLE(2, 1, 0, 3));
            v2 = _mm_shuffle_epi32(r2, _MM_SHUFFLE(1, 0, 3, 2));
            v1 = _mm_shuffle_epi32(r3, _MM_SHUFFLE(0, 3, 2, 1));
        }

        x0 = _mm_add_epi32(x0, v0);
        x1 = _mm_add_epi32(x1, v1);
        x2 = _mm_add_epi32(x2, v2);
        x3 = _mm_add_epi32(x3, v3);

        // Write directly to final rearranged slot: even i -> i/2, odd i -> r + i/2
        const DUInt32 outIdx = ((i & 1u) == 0u) ? (i >> 1) : (r + (i >> 1));
        const DUInt32 outOff = outIdx * 16u;
        _mm_storeu_si128((__m128i*)(dst + outOff + 0), x0);
        _mm_storeu_si128((__m128i*)(dst + outOff + 4), x1);
        _mm_storeu_si128((__m128i*)(dst + outOff + 8), x2);
        _mm_storeu_si128((__m128i*)(dst + outOff + 12), x3);
    }
}
#endif

#if defined(D_ARCH_ARM64)
static DVoid BlockMixNEON(const DUInt32* src, DUInt32* dst, DUInt32 r) noexcept
{
    const DUInt32 twoR = 2u * r;
    const DUInt32 lastOff = (twoR - 1u) * 16u;

    uint32x4_t x0 = vld1q_u32(src + lastOff + 0);
    uint32x4_t x1 = vld1q_u32(src + lastOff + 4);
    uint32x4_t x2 = vld1q_u32(src + lastOff + 8);
    uint32x4_t x3 = vld1q_u32(src + lastOff + 12);

    for (DUInt32 i = 0; i < twoR; i++)
    {
        const DUInt32 inOff = i * 16u;
        x0 = veorq_u32(x0, vld1q_u32(src + inOff + 0));
        x1 = veorq_u32(x1, vld1q_u32(src + inOff + 4));
        x2 = veorq_u32(x2, vld1q_u32(src + inOff + 8));
        x3 = veorq_u32(x3, vld1q_u32(src + inOff + 12));

        uint32x4_t v0 = x0, v1 = x1, v2 = x2, v3 = x3;
        for (DInt32 round = 0; round < 4; round++)
        {
            uint32x4_t s;
            s = vaddq_u32(v0, v3);
            v1 = veorq_u32(v1, vorrq_u32(vshlq_n_u32(s, 7), vshrq_n_u32(s, 25)));
            s = vaddq_u32(v1, v0);
            v2 = veorq_u32(v2, vorrq_u32(vshlq_n_u32(s, 9), vshrq_n_u32(s, 23)));
            s = vaddq_u32(v2, v1);
            v3 = veorq_u32(v3, vorrq_u32(vshlq_n_u32(s, 13), vshrq_n_u32(s, 19)));
            s = vaddq_u32(v3, v2);
            v0 = veorq_u32(v0, vorrq_u32(vshlq_n_u32(s, 18), vshrq_n_u32(s, 14)));

            uint32x4_t r1 = vextq_u32(v3, v3, 1);
            uint32x4_t r2 = vextq_u32(v2, v2, 2);
            uint32x4_t r3 = vextq_u32(v1, v1, 3);

            s = vaddq_u32(v0, r3);
            r1 = veorq_u32(r1, vorrq_u32(vshlq_n_u32(s, 7), vshrq_n_u32(s, 25)));
            s = vaddq_u32(r1, v0);
            r2 = veorq_u32(r2, vorrq_u32(vshlq_n_u32(s, 9), vshrq_n_u32(s, 23)));
            s = vaddq_u32(r2, r1);
            r3 = veorq_u32(r3, vorrq_u32(vshlq_n_u32(s, 13), vshrq_n_u32(s, 19)));
            s = vaddq_u32(r3, r2);
            v0 = veorq_u32(v0, vorrq_u32(vshlq_n_u32(s, 18), vshrq_n_u32(s, 14)));

            v3 = vextq_u32(r1, r1, 3);
            v2 = vextq_u32(r2, r2, 2);
            v1 = vextq_u32(r3, r3, 1);
        }

        x0 = vaddq_u32(x0, v0);
        x1 = vaddq_u32(x1, v1);
        x2 = vaddq_u32(x2, v2);
        x3 = vaddq_u32(x3, v3);

        const DUInt32 outIdx = ((i & 1u) == 0u) ? (i >> 1) : (r + (i >> 1));
        const DUInt32 outOff = outIdx * 16u;
        vst1q_u32(dst + outOff + 0, x0);
        vst1q_u32(dst + outOff + 4, x1);
        vst1q_u32(dst + outOff + 8, x2);
        vst1q_u32(dst + outOff + 12, x3);
    }
}
#endif

[[maybe_unused]] static DVoid BlockMixScalar(const DUInt32* src, DUInt32* dst, DUInt32 r) noexcept
{
    const DUInt32 twoR = 2u * r;
    DUInt32 X[16];
    DStdLib::memcpy(X, src + (twoR - 1u) * 16u, 64);

    for (DUInt32 i = 0; i < twoR; i++)
    {
        const DUInt32* bi = src + i * 16u;
        for (DInt32 k = 0; k < 16; k++)
        {
            X[k] ^= bi[k];
        }
        Salsa20_8_DiagScalar(X);

        const DUInt32 outIdx = ((i & 1u) == 0u) ? (i >> 1) : (r + (i >> 1));
        DStdLib::memcpy(dst + outIdx * 16u, X, 64);
    }
}

typedef DVoid (*BlockMixFn)(const DUInt32* src, DUInt32* dst, DUInt32 r);

static BlockMixFn SelectBlockMixFn() noexcept
{
#if defined(D_ARCH_X64)
    return &BlockMixSSE2;
#elif defined(D_ARCH_X86)
    if (DCPUFeature::HasSSSE3())
    {
        return &BlockMixSSE2;
    }
    return &BlockMixScalar;
#elif defined(D_ARCH_ARM64)
    if (DCPUFeature::HasARMNEON())
    {
        return &BlockMixNEON;
    }
    return &BlockMixScalar;
#else
    return &BlockMixScalar;
#endif
}

static DVoid XorWords(DUInt32* dst, const DUInt32* src, DSizeT wordCount) noexcept
{
    DUInt64* d64 = (DUInt64*)dst;
    const DUInt64* s64 = (const DUInt64*)src;
    const DSizeT pairs = wordCount >> 1;
    for (DSizeT i = 0; i < pairs; i++)
    {
        d64[i] ^= s64[i];
    }
}

// ROMix (RFC 7914 §5) operating entirely in preallocated 32B-aligned diagonal DUInt32 buffers
static DVoid ROMixFast(DByte* B, DUInt32 r, DUInt32 N, DUInt32* V, DUInt32* bufX, DUInt32* bufY,
                       BlockMixFn blockMix) noexcept
{
    const DUInt32 twoR = 2u * r;
    const DSizeT blockWords = (DSizeT)twoR * 16u;  // 32 * r words = 128 * r bytes
    const DSizeT blockBytes = blockWords * sizeof(DUInt32);
    const DSizeT intOffset = (DSizeT)(twoR - 1u) * 16u;  // word 0 of block (2r - 1) == x[0]

    for (DUInt32 blk = 0; blk < twoR; blk++)
    {
        LoadBlockDiag(B + (DSizeT)blk * 64u, bufX + (DSizeT)blk * 16u);
    }

    DUInt32* cur = bufX;
    DUInt32* nxt = bufY;

    // 1st loop: V[i] = X; X = BlockMix(X) (ping-pong cur <-> nxt without extra copy)
    for (DUInt32 i = 0; i < N; i++)
    {
        DStdLib::memcpy(V + (DSizeT)i * blockWords, cur, blockBytes);
        blockMix(cur, nxt, r);
        DUInt32* tmp = cur;
        cur = nxt;
        nxt = tmp;
    }

    // 2nd loop: j = Integerify(X) mod N; X = BlockMix(X ^ V[j])
    const DUInt32 mask = N - 1u;
    for (DUInt32 i = 0; i < N; i++)
    {
        const DUInt32 j = cur[intOffset] & mask;
        XorWords(cur, V + (DSizeT)j * blockWords, blockWords);
        blockMix(cur, nxt, r);
        DUInt32* tmp = cur;
        cur = nxt;
        nxt = tmp;
    }

    for (DUInt32 blk = 0; blk < twoR; blk++)
    {
        StoreBlockDiag(cur + (DSizeT)blk * 16u, B + (DSizeT)blk * 64u);
    }
}

}  // namespace

DBool DScrypt::Derive(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen, DUInt32 N,
                      DUInt32 r, DUInt32 p, DByte* out, DInt32 dkLen)
{
    if (out == NULL || dkLen <= 0) return false;
    if (dkLen > (1 << 24))
    {
        return false;
    }

    if (passwordLen < 0 || (password == NULL && passwordLen > 0) || saltLen < 0 || (salt == NULL && saltLen > 0))
    {
        DSecureZero(out, (DSizeT)dkLen);
        return false;
    }

    const DUInt64 kMaxRomBytes = 1024ULL * 1024ULL * 1024ULL;  // 1 GiB cap on V[]
    const DUInt64 kMaxBBytes = (1ULL << 24);                   // 16 MiB cap on B[] (matches DPBKDF2_MAX_SALT_LEN)
    const DSizeT maxSafeAlloc = ((~(DSizeT)0) >> 1);

    if (N < 2u || (N & (N - 1u)) != 0u || r == 0u || p == 0u || (DUInt64)r > kMaxRomBytes / 128ULL ||
        (DUInt64)N > kMaxRomBytes / (128ULL * (DUInt64)r) || (DUInt64)p > kMaxBBytes / (128ULL * (DUInt64)r))
    {
        DSecureZero(out, (DSizeT)dkLen);
        return false;
    }

    const DUInt64 blockBytes64 = 128ULL * (DUInt64)r;
    const DUInt64 vBytes64 = (DUInt64)N * blockBytes64;
    const DUInt64 xyBytes64 = 2ULL * blockBytes64;
    const DUInt64 bBytes64 = (DUInt64)p * blockBytes64;
    const DUInt64 totalWork64 = vBytes64 + xyBytes64 + bBytes64;

    if (totalWork64 > (DUInt64)maxSafeAlloc)
    {
        DSecureZero(out, (DSizeT)dkLen);
        return false;
    }

    const DSizeT vWords = (DSizeT)(vBytes64 / sizeof(DUInt32));
    const DSizeT blockWords = (DSizeT)(blockBytes64 / sizeof(DUInt32));
    const DSizeT totalSize = (DSizeT)bBytes64;
    const DSizeT totalWorkBytes = (DSizeT)totalWork64;

    DByte* workspace = (DByte*)DALLOC_ALIGNED(totalWorkBytes, 32);
    if (workspace == NULL)
    {
        DSecureZero(out, (DSizeT)dkLen);
        return false;
    }

    DUInt32* V = (DUInt32*)workspace;
    DUInt32* bufX = V + vWords;
    DUInt32* bufY = bufX + blockWords;
    DByte* B = (DByte*)(bufY + blockWords);

    // Snapshot password if out overlaps password (since Step 3 needs original password when writing out)
    DByte stackPass[256];
    DByte* heapPass = NULL;
    const DByte* safePass = password;
    if (passwordLen > 0 && DSecureCompare::BuffersOverlap(out, (DSizeT)dkLen, password, (DSizeT)passwordLen))
    {
        if (passwordLen <= (DInt32)sizeof(stackPass))
        {
            DStdLib::memcpy(stackPass, password, (DSizeT)passwordLen);
            safePass = stackPass;
        }
        else
        {
            heapPass = (DByte*)DALLOC((DSizeT)passwordLen);
            if (heapPass == NULL)
            {
                DSecureZero(workspace, totalWorkBytes);
                DFREE_ALIGNED(workspace);
                DSecureZero(out, (DSizeT)dkLen);
                return false;
            }
            DStdLib::memcpy(heapPass, password, (DSizeT)passwordLen);
            safePass = heapPass;
        }
    }

    // Step 1: (B[0]..B[p-1]) = PBKDF2-HMAC-SHA256(P, S, 1, p * 128 * r)
    if (!DPBKDF2::DeriveKey_SHA256(safePass, passwordLen, salt, saltLen, 1, B, (DInt32)totalSize))
    {
        if (safePass == stackPass) DSecureZero(stackPass, (DSizeT)passwordLen);
        if (heapPass != NULL)
        {
            DSecureZero(heapPass, (DSizeT)passwordLen);
            DFREE(heapPass);
        }
        DSecureZero(workspace, totalWorkBytes);
        DFREE_ALIGNED(workspace);
        DSecureZero(out, (DSizeT)dkLen);
        return false;
    }

    // Step 2: for i = 0..p-1: B[i] = ROMix(B[i], N)
    const BlockMixFn blockMix = SelectBlockMixFn();
    for (DUInt32 i = 0; i < p; i++)
    {
        ROMixFast(B + (DSizeT)i * (DSizeT)blockBytes64, r, N, V, bufX, bufY, blockMix);
    }

    // Step 3: DK = PBKDF2-HMAC-SHA256(P, B, 1, dkLen) (supports B up to 16 MiB)
    const DBool ok = DPBKDF2::DeriveKey_SHA256(safePass, passwordLen, B, (DInt32)totalSize, 1, out, dkLen);

    if (safePass == stackPass) DSecureZero(stackPass, (DSizeT)passwordLen);
    if (heapPass != NULL)
    {
        DSecureZero(heapPass, (DSizeT)passwordLen);
        DFREE(heapPass);
    }
    DSecureZero(workspace, totalWorkBytes);
    DFREE_ALIGNED(workspace);

    if (!ok)
    {
        DSecureZero(out, (DSizeT)dkLen);
    }
    return ok;
}

DBool DScrypt::Verify(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen, DUInt32 N,
                      DUInt32 r, DUInt32 p, const DByte* expectedDk, DInt32 dkLen)
{
    if (expectedDk == NULL || dkLen <= 0 || dkLen > (1 << 24)) return false;
    DBuffer derived((DUInt32)dkLen, false);
    if ((DInt32)derived.GetSize() != dkLen) return false;
    if (!Derive(password, passwordLen, salt, saltLen, N, r, p, derived.GetBuf(), dkLen))
    {
        derived.SecureWipe();
        return false;
    }
    const DBool ok = DSecureCompare::Equal(derived.GetBuf(), expectedDk, dkLen);
    derived.SecureWipe();
    return ok;
}

DBuffer DScrypt::Derive(const DBuffer& password, const DBuffer& salt, DUInt32 N, DUInt32 r, DUInt32 p, DInt32 dkLen)
{
    if (dkLen <= 0 || dkLen > (1 << 24)) return DBuffer();
    DBuffer out((DUInt32)dkLen, false);
    if ((DInt32)out.GetSize() != dkLen) return DBuffer();
    if (!Derive(password.GetBuf(), (DInt32)password.GetSize(), salt.GetBuf(), (DInt32)salt.GetSize(), N, r, p,
                out.GetBuf(), dkLen))
    {
        return DBuffer();
    }
    return out;
}

DBool DScrypt::Verify(const DBuffer& password, const DBuffer& salt, DUInt32 N, DUInt32 r, DUInt32 p,
                      const DBuffer& expectedDk)
{
    if (expectedDk.GetSize() == 0) return false;
    return Verify(password.GetBuf(), (DInt32)password.GetSize(), salt.GetBuf(), (DInt32)salt.GetSize(), N, r, p,
                  expectedDk.GetBuf(), (DInt32)expectedDk.GetSize());
}
