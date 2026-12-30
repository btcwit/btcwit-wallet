//
//  DAESGCMSIV.cpp
//
//  RFC 8452 AES-GCM-SIV with PCLMULQDQ / PMULL 2-CLMUL Montgomery POLYVAL,
//  4-way Polyval4 aggregation, constant-time Karatsuba software fallback,
//  and single-expansion parallel LE32 AES-CTR.
//

#include "DAESGCMSIV.h"
#include "Crypt/Cipher/Sym/DSymCrypt.h"
#include "Crypt/Misc/DCPUFeature.h"
#include "Crypt/Misc/DSecureCompare.h"
#include "Base/DStdLib.h"
#include "Base/DByteOrder.h"

#if defined(D_ARCH_X86_ANY)
#include <emmintrin.h>
#include <wmmintrin.h>
#define SIV_HAVE_PCLMUL 1
#else
#define SIV_HAVE_PCLMUL 0
#endif

#if defined(D_ARCH_ARM64)
#include <arm_neon.h>
#define SIV_HAVE_PMULL 1
#else
#define SIV_HAVE_PMULL 0
#endif

namespace
{

// ============================================================================
// Constant-Time 64-bit Karatsuba Software POLYVAL (Montgomery GF(2^128))
// dot(a, b) = a * b * x^-128 mod (x^128 + x^127 + x^126 + x^121 + 1)
// ============================================================================
static inline DUInt64 bmul32_ct(DUInt32 x, DUInt32 y)
{
    const DUInt64 m = 0x11111111ULL;
    const DUInt64 m64 = 0x1111111111111111ULL;
    DUInt64 x0 = (DUInt64)x & m;
    DUInt64 x1 = ((DUInt64)x >> 1) & m;
    DUInt64 x2 = ((DUInt64)x >> 2) & m;
    DUInt64 x3 = ((DUInt64)x >> 3) & m;
    DUInt64 y0 = (DUInt64)y & m;
    DUInt64 y1 = ((DUInt64)y >> 1) & m;
    DUInt64 y2 = ((DUInt64)y >> 2) & m;
    DUInt64 y3 = ((DUInt64)y >> 3) & m;

    DUInt64 z0 = ((x0 * y0) ^ (((x1 * y3) ^ (x2 * y2) ^ (x3 * y1)) << 4)) & m64;
    DUInt64 z1 = ((x0 * y1) ^ (x1 * y0) ^ (((x2 * y3) ^ (x3 * y2)) << 4)) & m64;
    DUInt64 z2 = ((x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ ((x3 * y3) << 4)) & m64;
    DUInt64 z3 = ((x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0)) & m64;
    return z0 | (z1 << 1) | (z2 << 2) | (z3 << 3);
}

static inline DVoid bmul64_ct(DUInt64 x, DUInt64 y, DUInt64& lo, DUInt64& hi)
{
    DUInt32 xl = (DUInt32)x, xh = (DUInt32)(x >> 32);
    DUInt32 yl = (DUInt32)y, yh = (DUInt32)(y >> 32);
    DUInt64 p0 = bmul32_ct(xl, yl);
    DUInt64 p1 = bmul32_ct(xh, yh);
    DUInt64 pm = bmul32_ct(xl ^ xh, yl ^ yh) ^ p0 ^ p1;
    lo = p0 ^ (pm << 32);
    hi = p1 ^ (pm >> 32);
}

// Multiply u * 0xC200000000000000 in GF(2)[x] using shifts only (x^63 + x^62 + x^57).
static inline DVoid mul_poly_c2_sw(DUInt64 u, DUInt64& lo, DUInt64& hi)
{
    lo = (u << 63) ^ (u << 62) ^ (u << 57);
    hi = (u >> 1) ^ (u >> 2) ^ (u >> 7);
}

static DVoid PolyvalDotSwCT(const DByte a[16], const DByte b[16], DByte out[16])
{
    DUInt64 a0 = DByteOrder::LoadLE64(a);
    DUInt64 a1 = DByteOrder::LoadLE64(a + 8);
    DUInt64 b0 = DByteOrder::LoadLE64(b);
    DUInt64 b1 = DByteOrder::LoadLE64(b + 8);

    DUInt64 l0, l1, h0, h1, m0, m1;
    bmul64_ct(a0, b0, l0, l1);
    bmul64_ct(a1, b1, h0, h1);
    bmul64_ct(a0 ^ a1, b0 ^ b1, m0, m1);
    m0 ^= l0 ^ h0;
    m1 ^= l1 ^ h1;

    DUInt64 d0 = l0;
    DUInt64 d1 = l1 ^ m0;
    DUInt64 d2 = h0 ^ m1;
    DUInt64 d3 = h1;

    // 2-step Montgomery reduction modulo x^128 + x^127 + x^126 + x^121 + 1
    DUInt64 t0_lo, t0_hi, t1_lo, t1_hi;
    mul_poly_c2_sw(d0, t0_lo, t0_hi);
    d1 ^= t0_lo;
    d2 ^= t0_hi ^ d0;

    mul_poly_c2_sw(d1, t1_lo, t1_hi);
    DUInt64 r0 = d2 ^ t1_lo;
    DUInt64 r1 = d3 ^ t1_hi ^ d1;

    DByteOrder::StoreLE64(out, r0);
    DByteOrder::StoreLE64(out + 8, r1);
    DSecureZero(&a0, sizeof(a0));
    DSecureZero(&a1, sizeof(a1));
    DSecureZero(&b0, sizeof(b0));
    DSecureZero(&b1, sizeof(b1));
}

// ============================================================================
// x86/x64 PCLMULQDQ Hardware POLYVAL (1-block & 4-way Polyval4)
// ============================================================================
#if SIV_HAVE_PCLMUL

#if defined(D_CC_GCC) || defined(D_CC_CLANG)
#define D_TARGET_SIV_PCLMUL __attribute__((target("pclmul,sse2")))
#else
#define D_TARGET_SIV_PCLMUL
#endif

[[maybe_unused]] static D_TARGET_SIV_PCLMUL __m128i PolyvalMulNoReduce_X86(__m128i a, __m128i b, __m128i* hi_out)
{
    __m128i lo = _mm_clmulepi64_si128(a, b, 0x00);
    __m128i hi = _mm_clmulepi64_si128(a, b, 0x11);
    __m128i ax = _mm_xor_si128(a, _mm_srli_si128(a, 8));
    __m128i bx = _mm_xor_si128(b, _mm_srli_si128(b, 8));
    __m128i mid = _mm_clmulepi64_si128(ax, bx, 0x00);
    mid = _mm_xor_si128(mid, _mm_xor_si128(lo, hi));
    lo = _mm_xor_si128(lo, _mm_slli_si128(mid, 8));
    hi = _mm_xor_si128(hi, _mm_srli_si128(mid, 8));
    *hi_out = hi;
    return lo;
}

[[maybe_unused]] static D_TARGET_SIV_PCLMUL __m128i PolyvalMontReduce_X86(__m128i lo, __m128i hi)
{
    // POLY = 0xC200000000000000 in low 64-bit lane
    const __m128i poly = _mm_setr_epi32(0, (DInt32)0xC2000000u, 0, 0);

    // Step 1: t0 = d0 * POLY; [d1', d2'] = [d1, d2] ^ [t0_lo, t0_hi] ^ [0, d0]
    __m128i t0 = _mm_clmulepi64_si128(lo, poly, 0x00);
    __m128i mid = _mm_xor_si128(_mm_srli_si128(lo, 8), _mm_slli_si128(hi, 8));  // [d1, d2]
    mid = _mm_xor_si128(mid, t0);
    mid = _mm_xor_si128(mid, _mm_slli_si128(lo, 8));  // [d1', d2']

    // Step 2: t1 = d1' * POLY; [r0, r1] = [d2', d3] ^ [t1_lo, t1_hi] ^ [0, d1']
    __m128i t1 = _mm_clmulepi64_si128(mid, poly, 0x00);
    __m128i res = _mm_xor_si128(_mm_srli_si128(mid, 8), _mm_and_si128(hi, _mm_setr_epi32(0, 0, -1, -1)));  // [d2', d3]
    res = _mm_xor_si128(res, t1);
    res = _mm_xor_si128(res, _mm_slli_si128(mid, 8));  // XOR [0, d1']
    return res;
}

[[maybe_unused]] static D_TARGET_SIV_PCLMUL __m128i PolyvalDot_X86(__m128i a, __m128i b)
{
    __m128i hi;
    __m128i lo = PolyvalMulNoReduce_X86(a, b, &hi);
    return PolyvalMontReduce_X86(lo, hi);
}

[[maybe_unused]] static D_TARGET_SIV_PCLMUL DVoid PolyvalBlocks_X86(DByte A[16], const DByte H[16], const DByte* data,
                                                                    DInt32 numBlocks)
{
    __m128i h1 = _mm_loadu_si128((const __m128i*)H);
    __m128i acc = _mm_loadu_si128((const __m128i*)A);

    DInt32 idx = 0;
    if (numBlocks >= 4)
    {
        __m128i h2 = PolyvalDot_X86(h1, h1);
        __m128i h3 = PolyvalDot_X86(h2, h1);
        __m128i h4 = PolyvalDot_X86(h3, h1);

        while (idx + 4 <= numBlocks)
        {
            const DByte* p = data + (DSizeT)idx * 16;
            __m128i x0 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(p + 0)), acc);
            __m128i x1 = _mm_loadu_si128((const __m128i*)(p + 16));
            __m128i x2 = _mm_loadu_si128((const __m128i*)(p + 32));
            __m128i x3 = _mm_loadu_si128((const __m128i*)(p + 48));

            __m128i lo0, hi0, lo1, hi1, lo2, hi2, lo3, hi3;
            lo0 = PolyvalMulNoReduce_X86(x0, h4, &hi0);
            lo1 = PolyvalMulNoReduce_X86(x1, h3, &hi1);
            lo2 = PolyvalMulNoReduce_X86(x2, h2, &hi2);
            lo3 = PolyvalMulNoReduce_X86(x3, h1, &hi3);

            __m128i lo = _mm_xor_si128(_mm_xor_si128(lo0, lo1), _mm_xor_si128(lo2, lo3));
            __m128i hi = _mm_xor_si128(_mm_xor_si128(hi0, hi1), _mm_xor_si128(hi2, hi3));
            acc = PolyvalMontReduce_X86(lo, hi);
            idx += 4;
        }
        DSecureZero(&h2, sizeof(h2));
        DSecureZero(&h3, sizeof(h3));
        DSecureZero(&h4, sizeof(h4));
    }

    while (idx < numBlocks)
    {
        __m128i x = _mm_loadu_si128((const __m128i*)(data + (DSizeT)idx * 16));
        acc = PolyvalDot_X86(_mm_xor_si128(acc, x), h1);
        idx++;
    }

    _mm_storeu_si128((__m128i*)A, acc);
    DSecureZero(&h1, sizeof(h1));
    DSecureZero(&acc, sizeof(acc));
}

#endif  // SIV_HAVE_PCLMUL

// ============================================================================
// ARM64 PMULL Hardware POLYVAL (1-block & 4-way Polyval4)
// ============================================================================
#if SIV_HAVE_PMULL

#if defined(D_CC_CLANG)
#define D_TARGET_SIV_PMULL __attribute__((target("aes")))
#elif defined(D_CC_GCC)
#define D_TARGET_SIV_PMULL __attribute__((target("+crypto")))
#else
#define D_TARGET_SIV_PMULL
#endif

[[maybe_unused]] static D_TARGET_SIV_PMULL uint64x2_t siv_pmull_u64(uint64_t a, uint64_t b)
{
#if defined(D_CC_MSVC)
    return vreinterpretq_u64_p128(vmull_p64(vcreate_p64(a), vcreate_p64(b)));
#else
    return vreinterpretq_u64_p128(vmull_p64((poly64_t)a, (poly64_t)b));
#endif
}

[[maybe_unused]] static D_TARGET_SIV_PMULL uint64x2_t siv_pmull_lo(uint64x2_t a, uint64x2_t b)
{
    return siv_pmull_u64(vgetq_lane_u64(a, 0), vgetq_lane_u64(b, 0));
}

[[maybe_unused]] static D_TARGET_SIV_PMULL uint64x2_t siv_pmull_hi(uint64x2_t a, uint64x2_t b)
{
#if defined(D_CC_GCC) || defined(D_CC_CLANG)
    return vreinterpretq_u64_p128(vmull_high_p64(vreinterpretq_p64_u64(a), vreinterpretq_p64_u64(b)));
#else
    return siv_pmull_u64(vgetq_lane_u64(a, 1), vgetq_lane_u64(b, 1));
#endif
}

[[maybe_unused]] static D_TARGET_SIV_PMULL uint64x2_t PolyvalMulNoReduce_ARM(uint64x2_t a, uint64x2_t b,
                                                                             uint64x2_t* hi_out)
{
    uint64x2_t z = vdupq_n_u64(0);
    uint64x2_t lo = siv_pmull_lo(a, b);
    uint64x2_t hi = siv_pmull_hi(a, b);
    uint64x2_t ax = veorq_u64(a, vextq_u64(a, z, 1));
    uint64x2_t bx = veorq_u64(b, vextq_u64(b, z, 1));
    uint64x2_t mid = siv_pmull_lo(ax, bx);
    mid = veorq_u64(mid, veorq_u64(lo, hi));
    lo = veorq_u64(lo, vextq_u64(z, mid, 1));
    hi = veorq_u64(hi, vextq_u64(mid, z, 1));
    *hi_out = hi;
    return lo;
}

[[maybe_unused]] static D_TARGET_SIV_PMULL uint64x2_t PolyvalMontReduce_ARM(uint64x2_t lo, uint64x2_t hi)
{
    const uint64_t kC2 = 0xC200000000000000ULL;
    uint64x2_t z = vdupq_n_u64(0);

    uint64x2_t t0 = siv_pmull_u64(vgetq_lane_u64(lo, 0), kC2);
    uint64x2_t mid = vextq_u64(lo, hi, 1);  // [d1, d2]
    mid = veorq_u64(mid, t0);
    mid = veorq_u64(mid, vextq_u64(z, lo, 1));  // [d1', d2']

    uint64x2_t t1 = siv_pmull_u64(vgetq_lane_u64(mid, 0), kC2);
    uint64x2_t d2_d3 = vsetq_lane_u64(vgetq_lane_u64(hi, 1), vextq_u64(mid, z, 1), 1);  // [d2', d3]
    uint64x2_t res = veorq_u64(d2_d3, t1);
    res = veorq_u64(res, vextq_u64(z, mid, 1));
    return res;
}

[[maybe_unused]] static D_TARGET_SIV_PMULL uint64x2_t PolyvalDot_ARM(uint64x2_t a, uint64x2_t b)
{
    uint64x2_t hi;
    uint64x2_t lo = PolyvalMulNoReduce_ARM(a, b, &hi);
    return PolyvalMontReduce_ARM(lo, hi);
}

[[maybe_unused]] static D_TARGET_SIV_PMULL DVoid PolyvalBlocks_ARM(DByte A[16], const DByte H[16], const DByte* data,
                                                                   DInt32 numBlocks)
{
    uint64x2_t h1 = vreinterpretq_u64_u8(vld1q_u8(H));
    uint64x2_t acc = vreinterpretq_u64_u8(vld1q_u8(A));

    DInt32 idx = 0;
    if (numBlocks >= 4)
    {
        uint64x2_t h2 = PolyvalDot_ARM(h1, h1);
        uint64x2_t h3 = PolyvalDot_ARM(h2, h1);
        uint64x2_t h4 = PolyvalDot_ARM(h3, h1);

        while (idx + 4 <= numBlocks)
        {
            const DByte* p = data + (DSizeT)idx * 16;
            uint64x2_t x0 = veorq_u64(vreinterpretq_u64_u8(vld1q_u8(p + 0)), acc);
            uint64x2_t x1 = vreinterpretq_u64_u8(vld1q_u8(p + 16));
            uint64x2_t x2 = vreinterpretq_u64_u8(vld1q_u8(p + 32));
            uint64x2_t x3 = vreinterpretq_u64_u8(vld1q_u8(p + 48));

            uint64x2_t lo0, hi0, lo1, hi1, lo2, hi2, lo3, hi3;
            lo0 = PolyvalMulNoReduce_ARM(x0, h4, &hi0);
            lo1 = PolyvalMulNoReduce_ARM(x1, h3, &hi1);
            lo2 = PolyvalMulNoReduce_ARM(x2, h2, &hi2);
            lo3 = PolyvalMulNoReduce_ARM(x3, h1, &hi3);

            uint64x2_t lo = veorq_u64(veorq_u64(lo0, lo1), veorq_u64(lo2, lo3));
            uint64x2_t hi = veorq_u64(veorq_u64(hi0, hi1), veorq_u64(hi2, hi3));
            acc = PolyvalMontReduce_ARM(lo, hi);
            idx += 4;
        }
        DSecureZero(&h2, sizeof(h2));
        DSecureZero(&h3, sizeof(h3));
        DSecureZero(&h4, sizeof(h4));
    }

    while (idx < numBlocks)
    {
        uint64x2_t x = vreinterpretq_u64_u8(vld1q_u8(data + (DSizeT)idx * 16));
        acc = PolyvalDot_ARM(veorq_u64(acc, x), h1);
        idx++;
    }

    vst1q_u8(A, vreinterpretq_u8_u64(acc));
    DSecureZero(&h1, sizeof(h1));
    DSecureZero(&acc, sizeof(acc));
}

#endif  // SIV_HAVE_PMULL

static DVoid PolyvalBlocks(DByte A[16], const DByte H[16], const DByte* data, DInt32 numBlocks)
{
    if (numBlocks <= 0 || data == NULL) return;
#if SIV_HAVE_PCLMUL
    if (DCPUFeature::HasPCLMULQDQ())
    {
        PolyvalBlocks_X86(A, H, data, numBlocks);
        return;
    }
#endif
#if SIV_HAVE_PMULL
    if (DCPUFeature::HasARMPMULL())
    {
        PolyvalBlocks_ARM(A, H, data, numBlocks);
        return;
    }
#endif
    for (DInt32 b = 0; b < numBlocks; b++)
    {
        const DByte* blk = data + (DSizeT)b * 16;
        for (DInt32 i = 0; i < 16; i++)
            A[i] ^= blk[i];
        PolyvalDotSwCT(A, H, A);
    }
}

static DVoid PolyvalUpdatePadded(DByte A[16], const DByte H[16], const DByte* data, DInt32 len)
{
    if (data == NULL || len <= 0) return;
    const DInt32 fullBlocks = len / 16;
    if (fullBlocks > 0)
    {
        PolyvalBlocks(A, H, data, fullBlocks);
    }
    const DInt32 rem = len - fullBlocks * 16;
    if (rem > 0)
    {
        DByte tail[16] = { 0 };
        DMemCopy(tail, (DSizeT)rem, data + (DSizeT)fullBlocks * 16, (DSizeT)rem);
        PolyvalBlocks(A, H, tail, 1);
        DSecureZero(tail, sizeof(tail));
    }
}

// RFC 8452 §4: Derive authKey(16) + encKey(16 or 32) using ONE key expansion + batch ECB!
static DBool DeriveKeys(const DByte* K, DInt32 keyLen, const DByte N[12], DByte authKey[16], DByte encKey[32])
{
    DSymCrypt::AESKey masterKs;
    if (!masterKs.InitEncrypt(K, keyLen)) return false;

    const DInt32 nBlocks = (keyLen == 32) ? 6 : 4;
    DByte inBlocks[6 * 16];
    DByte outBlocks[6 * 16];
    for (DInt32 b = 0; b < nBlocks; b++)
    {
        DByteOrder::StoreLE32(inBlocks + b * 16, (DUInt32)b);
        DMemCopy(inBlocks + b * 16 + 4, 12, N, 12);
    }

    masterKs.EncryptECB(inBlocks, nBlocks * 16, outBlocks);
    masterKs.Cleanup();

    DMemCopy(authKey + 0, 8, outBlocks + 0 * 16, 8);
    DMemCopy(authKey + 8, 8, outBlocks + 1 * 16, 8);
    DMemCopy(encKey + 0, 8, outBlocks + 2 * 16, 8);
    DMemCopy(encKey + 8, 8, outBlocks + 3 * 16, 8);
    if (keyLen == 32)
    {
        DMemCopy(encKey + 16, 8, outBlocks + 4 * 16, 8);
        DMemCopy(encKey + 24, 8, outBlocks + 5 * 16, 8);
    }

    DSecureZero(inBlocks, sizeof(inBlocks));
    DSecureZero(outBlocks, sizeof(outBlocks));
    return true;
}

static DVoid ComputeTagWithExpandedKey(const DByte authKey[16], const DByte N[12], const DByte* aad, DInt32 aadLen,
                                       const DByte* pt, DInt32 ptLen, const DSymCrypt::AESKey& encKs, DByte tag[16])
{
    DByte A[16] = { 0 };
    PolyvalUpdatePadded(A, authKey, aad, aadLen);
    PolyvalUpdatePadded(A, authKey, pt, ptLen);

    DByte lenBlock[16];
    DByteOrder::StoreLE64(lenBlock, (DUInt64)(DUInt32)aadLen * 8ULL);
    DByteOrder::StoreLE64(lenBlock + 8, (DUInt64)(DUInt32)ptLen * 8ULL);
    PolyvalBlocks(A, authKey, lenBlock, 1);

    for (DInt32 i = 0; i < 12; i++)
        A[i] ^= N[i];
    A[15] &= 0x7Fu;

    encKs.EncryptBlock(A, tag);
    DSecureZero(A, sizeof(A));
    DSecureZero(lenBlock, sizeof(lenBlock));
}

static DVoid EncryptCtrExpanded(const DSymCrypt::AESKey& encKs, const DByte tag[16], const DByte* in, DInt32 len,
                                DByte* out)
{
    if (len <= 0) return;
    DByte counter[16];
    DMemCopy(counter, 16, tag, 16);
    counter[15] |= 0x80u;
    encKs.EncryptCTR_LE32(counter, in, len, out);
    DSecureZero(counter, sizeof(counter));
}

static DVoid SealGeneric(const DByte* K, DInt32 keyLen, const DByte N[12], const DByte* aad, DInt32 aadLen,
                         const DByte* pt, DInt32 ptLen, DByte* ct, DByte tag[16])
{
    if (tag == NULL) return;
    if (K == NULL || N == NULL || aadLen < 0 || ptLen < 0 || (aadLen > 0 && aad == NULL) ||
        (ptLen > 0 && (pt == NULL || ct == NULL)))
    {
        DStdLib::memset(tag, 0, 16);
        return;
    }
    if (ptLen > 0)
    {
        const DSizeT n = (DSizeT)ptLen;
        if (DSecureCompare::BuffersPartialOverlap(ct, pt, n) ||
            DSecureCompare::BuffersOverlap(ct, n, K, (DSizeT)keyLen) || DSecureCompare::BuffersOverlap(ct, n, N, 12) ||
            (aadLen > 0 && DSecureCompare::BuffersOverlap(ct, n, aad, (DSizeT)aadLen)) ||
            DSecureCompare::BuffersOverlap(ct, n, tag, 16))
        {
            DStdLib::memset(tag, 0, 16);
            return;
        }
    }

    DByte authKey[16];
    DByte encKey[32] = { 0 };
    if (!DeriveKeys(K, keyLen, N, authKey, encKey))
    {
        DStdLib::memset(tag, 0, 16);
        return;
    }

    DSymCrypt::AESKey encKs;
    if (!encKs.InitEncrypt(encKey, keyLen))
    {
        DSecureZero(authKey, sizeof(authKey));
        DSecureZero(encKey, sizeof(encKey));
        DStdLib::memset(tag, 0, 16);
        return;
    }

    ComputeTagWithExpandedKey(authKey, N, aad, aadLen, pt, ptLen, encKs, tag);
    EncryptCtrExpanded(encKs, tag, pt, ptLen, ct);

    encKs.Cleanup();
    DSecureZero(authKey, sizeof(authKey));
    DSecureZero(encKey, sizeof(encKey));
}

static DBool OpenGeneric(const DByte* K, DInt32 keyLen, const DByte N[12], const DByte* aad, DInt32 aadLen,
                         const DByte* ct, DInt32 ctLen, const DByte tag[16], DByte* pt)
{
    if (K == NULL || N == NULL || tag == NULL || aadLen < 0 || ctLen < 0 || (aadLen > 0 && aad == NULL) ||
        (ctLen > 0 && (ct == NULL || pt == NULL)))
    {
        if (pt != NULL && ctLen > 0) DSecureZero(pt, (DSizeT)ctLen);
        return false;
    }
    if (ctLen > 0)
    {
        const DSizeT n = (DSizeT)ctLen;
        if (DSecureCompare::BuffersPartialOverlap(pt, ct, n) ||
            DSecureCompare::BuffersOverlap(pt, n, K, (DSizeT)keyLen) ||
            (aadLen > 0 && DSecureCompare::BuffersOverlap(pt, n, aad, (DSizeT)aadLen)))
        {
            if (!DSecureCompare::BuffersOverlap(pt, n, ct, n)) DSecureZero(pt, n);
            return false;
        }
    }

    DByte nonceCopy[12];
    DByte tagCopy[16];
    DMemCopy(nonceCopy, 12, N, 12);
    DMemCopy(tagCopy, 16, tag, 16);

    DByte authKey[16];
    DByte encKey[32] = { 0 };
    if (!DeriveKeys(K, keyLen, nonceCopy, authKey, encKey))
    {
        DSecureZero(nonceCopy, sizeof(nonceCopy));
        DSecureZero(tagCopy, sizeof(tagCopy));
        if (pt != NULL && ctLen > 0) DSecureZero(pt, (DSizeT)ctLen);
        return false;
    }

    DSymCrypt::AESKey encKs;
    if (!encKs.InitEncrypt(encKey, keyLen))
    {
        DSecureZero(nonceCopy, sizeof(nonceCopy));
        DSecureZero(tagCopy, sizeof(tagCopy));
        DSecureZero(authKey, sizeof(authKey));
        DSecureZero(encKey, sizeof(encKey));
        if (pt != NULL && ctLen > 0) DSecureZero(pt, (DSizeT)ctLen);
        return false;
    }

    EncryptCtrExpanded(encKs, tagCopy, ct, ctLen, pt);

    DByte expected[16];
    ComputeTagWithExpandedKey(authKey, nonceCopy, aad, aadLen, pt, ctLen, encKs, expected);

    const DBool ok = DSecureCompare::Equal(expected, tagCopy, 16);
    if (!ok && pt != NULL && ctLen > 0)
    {
        DSecureZero(pt, (DSizeT)ctLen);
    }

    encKs.Cleanup();
    DSecureZero(nonceCopy, sizeof(nonceCopy));
    DSecureZero(tagCopy, sizeof(tagCopy));
    DSecureZero(authKey, sizeof(authKey));
    DSecureZero(encKey, sizeof(encKey));
    DSecureZero(expected, sizeof(expected));
    return ok;
}

}  // namespace

DVoid DAESGCMSIV::Seal128(const DByte key[16], const DByte nonce[12], const DByte* aad, DInt32 aadLen, const DByte* pt,
                          DInt32 ptLen, DByte* ct, DByte tag[16])
{
    SealGeneric(key, 16, nonce, aad, aadLen, pt, ptLen, ct, tag);
}

DBool DAESGCMSIV::Open128(const DByte key[16], const DByte nonce[12], const DByte* aad, DInt32 aadLen, const DByte* ct,
                          DInt32 ctLen, const DByte tag[16], DByte* pt)
{
    return OpenGeneric(key, 16, nonce, aad, aadLen, ct, ctLen, tag, pt);
}

DVoid DAESGCMSIV::Seal256(const DByte key[32], const DByte nonce[12], const DByte* aad, DInt32 aadLen, const DByte* pt,
                          DInt32 ptLen, DByte* ct, DByte tag[16])
{
    SealGeneric(key, 32, nonce, aad, aadLen, pt, ptLen, ct, tag);
}

DBool DAESGCMSIV::Open256(const DByte key[32], const DByte nonce[12], const DByte* aad, DInt32 aadLen, const DByte* ct,
                          DInt32 ctLen, const DByte tag[16], DByte* pt)
{
    return OpenGeneric(key, 32, nonce, aad, aadLen, ct, ctLen, tag, pt);
}

DBuffer DAESGCMSIV::Seal(const DBuffer& key, const DBuffer& nonce, const DBuffer& aad, const DBuffer& pt)
{
    if ((key.GetSize() != 16 && key.GetSize() != 32) || nonce.GetSize() != AESGCMSIV_NONCE_SIZE ||
        aad.GetSize() > (DUInt32)D_INT_MAX || pt.GetSize() > (DUInt32)(D_INT_MAX - AESGCMSIV_TAG_SIZE))
        return DBuffer();

    DBuffer out(pt.GetSize() + AESGCMSIV_TAG_SIZE, false);
    if (out.GetSize() != pt.GetSize() + AESGCMSIV_TAG_SIZE) return DBuffer();

    SealGeneric(key.GetBuf(), (DInt32)key.GetSize(), nonce.GetBuf(), aad.GetSize() ? aad.GetBuf() : NULL,
                (DInt32)aad.GetSize(), pt.GetSize() ? pt.GetBuf() : NULL, (DInt32)pt.GetSize(),
                pt.GetSize() ? out.GetBuf() : NULL, out.GetBuf() + pt.GetSize());
    return out;
}

DBool DAESGCMSIV::Open(const DBuffer& key, const DBuffer& nonce, const DBuffer& aad, const DBuffer& ctAndTag,
                       DBuffer& ptOut)
{
    if ((key.GetSize() != 16 && key.GetSize() != 32) || nonce.GetSize() != AESGCMSIV_NONCE_SIZE ||
        aad.GetSize() > (DUInt32)D_INT_MAX || ctAndTag.GetSize() < AESGCMSIV_TAG_SIZE ||
        ctAndTag.GetSize() > (DUInt32)D_INT_MAX)
    {
        ptOut = DBuffer();
        return false;
    }

    const DUInt32 ctLen = ctAndTag.GetSize() - AESGCMSIV_TAG_SIZE;
    DBuffer pt(ctLen);
    if (pt.GetSize() != ctLen)
    {
        ptOut = DBuffer();
        return false;
    }

    if (!OpenGeneric(key.GetBuf(), (DInt32)key.GetSize(), nonce.GetBuf(), aad.GetSize() ? aad.GetBuf() : NULL,
                     (DInt32)aad.GetSize(), ctLen ? ctAndTag.GetBuf() : NULL, (DInt32)ctLen, ctAndTag.GetBuf() + ctLen,
                     ctLen ? pt.GetBuf() : NULL))
    {
        pt.SecureWipe();
        ptOut = DBuffer();
        return false;
    }
    ptOut = static_cast<DBuffer&&>(pt);
    return true;
}
