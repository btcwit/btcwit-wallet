//
//  DSHANI.cpp
//
//  Intel SHA Extensions accelerated SHA-1 / SHA-256 single & multi-block compression.
//

#include "DSHANI.h"
#include "Base/DByteOrder.h"
#include "Crypt/Misc/DCPUFeature.h"
#include "Crypt/Misc/DSecureCompare.h"

#if defined(D_ARCH_X86_ANY)
#include <immintrin.h>
#define HAVE_SHANI 1
#else
#define HAVE_SHANI 0
#endif

#if HAVE_SHANI

#if defined(D_CC_CLANG) || defined(D_CC_GCC)
#define D_TARGET_SHANI __attribute__((target("sha,sse4.1,ssse3")))
#define D_TARGET_SHAAVX2 __attribute__((target("avx2")))
#define D_TARGET_SHAAVX2_BMI2 __attribute__((target("avx2,bmi2")))
#define D_SHAAVX2_HAS_BMI2_VARIANT 1
#else
#define D_TARGET_SHANI
#define D_TARGET_SHAAVX2
#define D_TARGET_SHAAVX2_BMI2
#define D_SHAAVX2_HAS_BMI2_VARIANT 0
#endif

// ============================================================================
// SHA-256 (multi-block register-resident core + single-block wrapper)
// ============================================================================
//
// State packing (Intel SHA Extensions 搂3.4):
//   st0 holds {F, E, B, A} (lanes 0..3)
//   st1 holds {H, G, D, C} (lanes 0..3)
// Keeping st0/st1 in XMM registers across all blocks saves 12 shuffle/load/store
// instructions per 64-byte block on multi-block inputs.

D_TARGET_SHANI
DVoid DSHANI::SHA256_Blocks(const DByte* blocks, DSizeT numBlocks, DUInt32 hash[8])
{
    if (blocks == NULL || hash == NULL || numBlocks == 0) return;

    const __m128i bswap32 = _mm_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3);
    const __m128i be_mask = _mm_set_epi64x(0x0c0d0e0f08090a0bLL, 0x0405060700010203LL);

    // hash[] memory bytes are big-endian FIPS 180-4 order -> swap bytes of each 32-bit lane to LE host order.
    __m128i s0_natural = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)&hash[0]), bswap32);  // {A,B,C,D}
    __m128i s1_natural = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)&hash[4]), bswap32);  // {E,F,G,H}

    __m128i tmp = _mm_shuffle_epi32(s0_natural, 0xB1);  // {B,A,D,C}
    __m128i st1 = _mm_shuffle_epi32(s1_natural, 0x1B);  // {H,G,F,E}
    __m128i st0 = _mm_alignr_epi8(tmp, st1, 8);         // {F,E,B,A}
    st1 = _mm_blend_epi16(st1, tmp, 0xF0);              // {H,G,D,C}

    for (DSizeT blk = 0; blk < numBlocks; blk++, blocks += 64)
    {
        __m128i abef_save = st0;
        __m128i cdgh_save = st1;

        __m128i MSG, MSG0, MSG1, MSG2, MSG3;

        // Rounds 0-3
        MSG0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(blocks + 0)), be_mask);
        MSG = _mm_add_epi32(MSG0, _mm_set_epi64x(0xE9B5DBA5B5C0FBCFLL, 0x71374491428A2F98LL));
        st1 = _mm_sha256rnds2_epu32(st1, st0, MSG);
        MSG = _mm_shuffle_epi32(MSG, 0x0E);
        st0 = _mm_sha256rnds2_epu32(st0, st1, MSG);

        // Rounds 4-7
        MSG1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(blocks + 16)), be_mask);
        MSG = _mm_add_epi32(MSG1, _mm_set_epi64x(0xAB1C5ED5923F82A4LL, 0x59F111F13956C25BLL));
        st1 = _mm_sha256rnds2_epu32(st1, st0, MSG);
        MSG = _mm_shuffle_epi32(MSG, 0x0E);
        st0 = _mm_sha256rnds2_epu32(st0, st1, MSG);
        MSG0 = _mm_sha256msg1_epu32(MSG0, MSG1);

        // Rounds 8-11
        MSG2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(blocks + 32)), be_mask);
        MSG = _mm_add_epi32(MSG2, _mm_set_epi64x(0x550C7DC3243185BELL, 0x12835B01D807AA98LL));
        st1 = _mm_sha256rnds2_epu32(st1, st0, MSG);
        MSG = _mm_shuffle_epi32(MSG, 0x0E);
        st0 = _mm_sha256rnds2_epu32(st0, st1, MSG);
        MSG1 = _mm_sha256msg1_epu32(MSG1, MSG2);

        // Rounds 12-15
        MSG3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(blocks + 48)), be_mask);
        MSG = _mm_add_epi32(MSG3, _mm_set_epi64x(0xC19BF1749BDC06A7LL, 0x80DEB1FE72BE5D74LL));
        st1 = _mm_sha256rnds2_epu32(st1, st0, MSG);
        tmp = _mm_alignr_epi8(MSG3, MSG2, 4);
        MSG0 = _mm_add_epi32(MSG0, tmp);
        MSG0 = _mm_sha256msg2_epu32(MSG0, MSG3);
        MSG = _mm_shuffle_epi32(MSG, 0x0E);
        st0 = _mm_sha256rnds2_epu32(st0, st1, MSG);
        MSG2 = _mm_sha256msg1_epu32(MSG2, MSG3);

        // Rounds 16-19
        MSG = _mm_add_epi32(MSG0, _mm_set_epi64x(0x240CA1CC0FC19DC6LL, 0xEFBE4786E49B69C1LL));
        st1 = _mm_sha256rnds2_epu32(st1, st0, MSG);
        tmp = _mm_alignr_epi8(MSG0, MSG3, 4);
        MSG1 = _mm_add_epi32(MSG1, tmp);
        MSG1 = _mm_sha256msg2_epu32(MSG1, MSG0);
        MSG = _mm_shuffle_epi32(MSG, 0x0E);
        st0 = _mm_sha256rnds2_epu32(st0, st1, MSG);
        MSG3 = _mm_sha256msg1_epu32(MSG3, MSG0);

        // Rounds 20-23
        MSG = _mm_add_epi32(MSG1, _mm_set_epi64x(0x76F988DA5CB0A9DCLL, 0x4A7484AA2DE92C6FLL));
        st1 = _mm_sha256rnds2_epu32(st1, st0, MSG);
        tmp = _mm_alignr_epi8(MSG1, MSG0, 4);
        MSG2 = _mm_add_epi32(MSG2, tmp);
        MSG2 = _mm_sha256msg2_epu32(MSG2, MSG1);
        MSG = _mm_shuffle_epi32(MSG, 0x0E);
        st0 = _mm_sha256rnds2_epu32(st0, st1, MSG);
        MSG0 = _mm_sha256msg1_epu32(MSG0, MSG1);

        // Rounds 24-27
        MSG = _mm_add_epi32(MSG2, _mm_set_epi64x(0xBF597FC7B00327C8LL, 0xA831C66D983E5152LL));
        st1 = _mm_sha256rnds2_epu32(st1, st0, MSG);
        tmp = _mm_alignr_epi8(MSG2, MSG1, 4);
        MSG3 = _mm_add_epi32(MSG3, tmp);
        MSG3 = _mm_sha256msg2_epu32(MSG3, MSG2);
        MSG = _mm_shuffle_epi32(MSG, 0x0E);
        st0 = _mm_sha256rnds2_epu32(st0, st1, MSG);
        MSG1 = _mm_sha256msg1_epu32(MSG1, MSG2);

        // Rounds 28-31
        MSG = _mm_add_epi32(MSG3, _mm_set_epi64x(0x1429296706CA6351LL, 0xD5A79147C6E00BF3LL));
        st1 = _mm_sha256rnds2_epu32(st1, st0, MSG);
        tmp = _mm_alignr_epi8(MSG3, MSG2, 4);
        MSG0 = _mm_add_epi32(MSG0, tmp);
        MSG0 = _mm_sha256msg2_epu32(MSG0, MSG3);
        MSG = _mm_shuffle_epi32(MSG, 0x0E);
        st0 = _mm_sha256rnds2_epu32(st0, st1, MSG);
        MSG2 = _mm_sha256msg1_epu32(MSG2, MSG3);

        // Rounds 32-35
        MSG = _mm_add_epi32(MSG0, _mm_set_epi64x(0x53380D134D2C6DFCLL, 0x2E1B213827B70A85LL));
        st1 = _mm_sha256rnds2_epu32(st1, st0, MSG);
        tmp = _mm_alignr_epi8(MSG0, MSG3, 4);
        MSG1 = _mm_add_epi32(MSG1, tmp);
        MSG1 = _mm_sha256msg2_epu32(MSG1, MSG0);
        MSG = _mm_shuffle_epi32(MSG, 0x0E);
        st0 = _mm_sha256rnds2_epu32(st0, st1, MSG);
        MSG3 = _mm_sha256msg1_epu32(MSG3, MSG0);

        // Rounds 36-39
        MSG = _mm_add_epi32(MSG1, _mm_set_epi64x(0x92722C8581C2C92ELL, 0x766A0ABB650A7354LL));
        st1 = _mm_sha256rnds2_epu32(st1, st0, MSG);
        tmp = _mm_alignr_epi8(MSG1, MSG0, 4);
        MSG2 = _mm_add_epi32(MSG2, tmp);
        MSG2 = _mm_sha256msg2_epu32(MSG2, MSG1);
        MSG = _mm_shuffle_epi32(MSG, 0x0E);
        st0 = _mm_sha256rnds2_epu32(st0, st1, MSG);
        MSG0 = _mm_sha256msg1_epu32(MSG0, MSG1);

        // Rounds 40-43
        MSG = _mm_add_epi32(MSG2, _mm_set_epi64x(0xC76C51A3C24B8B70LL, 0xA81A664BA2BFE8A1LL));
        st1 = _mm_sha256rnds2_epu32(st1, st0, MSG);
        tmp = _mm_alignr_epi8(MSG2, MSG1, 4);
        MSG3 = _mm_add_epi32(MSG3, tmp);
        MSG3 = _mm_sha256msg2_epu32(MSG3, MSG2);
        MSG = _mm_shuffle_epi32(MSG, 0x0E);
        st0 = _mm_sha256rnds2_epu32(st0, st1, MSG);
        MSG1 = _mm_sha256msg1_epu32(MSG1, MSG2);

        // Rounds 44-47
        MSG = _mm_add_epi32(MSG3, _mm_set_epi64x(0x106AA070F40E3585LL, 0xD6990624D192E819LL));
        st1 = _mm_sha256rnds2_epu32(st1, st0, MSG);
        tmp = _mm_alignr_epi8(MSG3, MSG2, 4);
        MSG0 = _mm_add_epi32(MSG0, tmp);
        MSG0 = _mm_sha256msg2_epu32(MSG0, MSG3);
        MSG = _mm_shuffle_epi32(MSG, 0x0E);
        st0 = _mm_sha256rnds2_epu32(st0, st1, MSG);
        MSG2 = _mm_sha256msg1_epu32(MSG2, MSG3);

        // Rounds 48-51
        MSG = _mm_add_epi32(MSG0, _mm_set_epi64x(0x34B0BCB52748774CLL, 0x1E376C0819A4C116LL));
        st1 = _mm_sha256rnds2_epu32(st1, st0, MSG);
        tmp = _mm_alignr_epi8(MSG0, MSG3, 4);
        MSG1 = _mm_add_epi32(MSG1, tmp);
        MSG1 = _mm_sha256msg2_epu32(MSG1, MSG0);
        MSG = _mm_shuffle_epi32(MSG, 0x0E);
        st0 = _mm_sha256rnds2_epu32(st0, st1, MSG);
        MSG3 = _mm_sha256msg1_epu32(MSG3, MSG0);

        // Rounds 52-55
        MSG = _mm_add_epi32(MSG1, _mm_set_epi64x(0x682E6FF35B9CCA4FLL, 0x4ED8AA4A391C0CB3LL));
        st1 = _mm_sha256rnds2_epu32(st1, st0, MSG);
        tmp = _mm_alignr_epi8(MSG1, MSG0, 4);
        MSG2 = _mm_add_epi32(MSG2, tmp);
        MSG2 = _mm_sha256msg2_epu32(MSG2, MSG1);
        MSG = _mm_shuffle_epi32(MSG, 0x0E);
        st0 = _mm_sha256rnds2_epu32(st0, st1, MSG);

        // Rounds 56-59
        MSG = _mm_add_epi32(MSG2, _mm_set_epi64x(0x8CC7020884C87814LL, 0x78A5636F748F82EELL));
        st1 = _mm_sha256rnds2_epu32(st1, st0, MSG);
        tmp = _mm_alignr_epi8(MSG2, MSG1, 4);
        MSG3 = _mm_add_epi32(MSG3, tmp);
        MSG3 = _mm_sha256msg2_epu32(MSG3, MSG2);
        MSG = _mm_shuffle_epi32(MSG, 0x0E);
        st0 = _mm_sha256rnds2_epu32(st0, st1, MSG);

        // Rounds 60-63
        MSG = _mm_add_epi32(MSG3, _mm_set_epi64x(0xC67178F2BEF9A3F7LL, 0xA4506CEB90BEFFFALL));
        st1 = _mm_sha256rnds2_epu32(st1, st0, MSG);
        MSG = _mm_shuffle_epi32(MSG, 0x0E);
        st0 = _mm_sha256rnds2_epu32(st0, st1, MSG);

        st0 = _mm_add_epi32(st0, abef_save);
        st1 = _mm_add_epi32(st1, cdgh_save);
    }

    // Unpack ABEF / CDGH back to {A,B,C,D} / {E,F,G,H} and store in BE byte order.
    tmp = _mm_shuffle_epi32(st0, 0x1B);            // {A,B,E,F}
    st1 = _mm_shuffle_epi32(st1, 0xB1);            // {G,H,C,D}
    s0_natural = _mm_blend_epi16(tmp, st1, 0xF0);  // {A,B,C,D}
    s1_natural = _mm_alignr_epi8(st1, tmp, 8);     // {E,F,G,H}

    _mm_storeu_si128((__m128i*)&hash[0], _mm_shuffle_epi8(s0_natural, bswap32));
    _mm_storeu_si128((__m128i*)&hash[4], _mm_shuffle_epi8(s1_natural, bswap32));
}

D_TARGET_SHANI
DVoid DSHANI::SHA256_Block(const DByte block[64], DUInt32 hash[8])
{
    if (block == NULL || hash == NULL) return;
    SHA256_Blocks(block, 1, hash);
}

// ============================================================================
// SHA-1 (Intel SHA Extensions 搂3.3, strict-aliasing-free)
// ============================================================================
//
// Intel SHA1RNDS4 / SHA1NEXTE / SHA1MSG1 / SHA1MSG2 lane convention:
//   abcd holds {D, C, B, A} in lanes {0, 1, 2, 3} (A in bits [127:96])
//   e0   holds {0, 0, 0, E} in lanes {0, 1, 2, 3} (E in bits [127:96])
//   msg  holds {W[i+3], W[i+2], W[i+1], W[i]} in lanes {0, 1, 2, 3}
//        (produced from 16 BE bytes via full 16-byte reversal shuffle).

D_TARGET_SHANI
DVoid DSHANI::SHA1_Blocks(const DByte* blocks, DSizeT numBlocks, DUInt32 hash[5])
{
    if (blocks == NULL || hash == NULL || numBlocks == 0) return;

    const __m128i bswap32 = _mm_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3);
    const __m128i rev128 = _mm_set_epi64x(0x0001020304050607LL, 0x08090a0b0c0d0e0fLL);

    // Load ABCD from BE memory bytes -> natural {A,B,C,D} -> reverse to {D,C,B,A}.
    __m128i abcd = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)&hash[0]), bswap32);
    abcd = _mm_shuffle_epi32(abcd, 0x1B);

    // Load E without strict-aliasing violation, place in lane 3 ([127:96]).
    const DUInt32 e_init = DByteOrder::LoadBE32((const DByte*)&hash[4]);
    __m128i e0 = _mm_set_epi32((DInt32)e_init, 0, 0, 0);

    for (DSizeT blk = 0; blk < numBlocks; blk++, blocks += 64)
    {
        __m128i abcd_save = abcd;
        __m128i e_save = e0;

        __m128i msg0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(blocks + 0)), rev128);
        __m128i msg1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(blocks + 16)), rev128);
        __m128i msg2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(blocks + 32)), rev128);
        __m128i msg3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(blocks + 48)), rev128);

        __m128i e1;

        // Rounds 0-3
        e0 = _mm_add_epi32(e0, msg0);
        e1 = abcd;
        abcd = _mm_sha1rnds4_epu32(abcd, e0, 0);

        // Rounds 4-7
        e1 = _mm_sha1nexte_epu32(e1, msg1);
        e0 = abcd;
        abcd = _mm_sha1rnds4_epu32(abcd, e1, 0);
        msg0 = _mm_sha1msg1_epu32(msg0, msg1);

        // Rounds 8-11
        e0 = _mm_sha1nexte_epu32(e0, msg2);
        e1 = abcd;
        abcd = _mm_sha1rnds4_epu32(abcd, e0, 0);
        msg1 = _mm_sha1msg1_epu32(msg1, msg2);
        msg0 = _mm_xor_si128(msg0, msg2);

        // Rounds 12-15
        e1 = _mm_sha1nexte_epu32(e1, msg3);
        e0 = abcd;
        msg0 = _mm_sha1msg2_epu32(msg0, msg3);
        abcd = _mm_sha1rnds4_epu32(abcd, e1, 0);
        msg2 = _mm_sha1msg1_epu32(msg2, msg3);
        msg1 = _mm_xor_si128(msg1, msg3);

#define SHA1_GROUP(EOLD, ENEW, M_NEW, M_NEXT, M_PREV2, M_PREV1, FN) \
    do                                                              \
    {                                                               \
        ENEW = _mm_sha1nexte_epu32(EOLD, M_NEW);                    \
        EOLD = abcd;                                                \
        M_PREV1 = _mm_sha1msg2_epu32(M_PREV1, M_NEW);               \
        abcd = _mm_sha1rnds4_epu32(abcd, ENEW, FN);                 \
        M_PREV2 = _mm_sha1msg1_epu32(M_PREV2, M_NEW);               \
        M_NEXT = _mm_xor_si128(M_NEXT, M_NEW);                      \
    } while (0)

        SHA1_GROUP(e0, e1, msg0, msg2, msg3, msg1, 0);  // 16-19
        SHA1_GROUP(e1, e0, msg1, msg3, msg0, msg2, 1);  // 20-23
        SHA1_GROUP(e0, e1, msg2, msg0, msg1, msg3, 1);  // 24-27
        SHA1_GROUP(e1, e0, msg3, msg1, msg2, msg0, 1);  // 28-31
        SHA1_GROUP(e0, e1, msg0, msg2, msg3, msg1, 1);  // 32-35
        SHA1_GROUP(e1, e0, msg1, msg3, msg0, msg2, 2);  // 36-39
        SHA1_GROUP(e0, e1, msg2, msg0, msg1, msg3, 2);  // 40-43
        SHA1_GROUP(e1, e0, msg3, msg1, msg2, msg0, 2);  // 44-47
        SHA1_GROUP(e0, e1, msg0, msg2, msg3, msg1, 2);  // 48-51
        SHA1_GROUP(e1, e0, msg1, msg3, msg0, msg2, 2);  // 52-55
        SHA1_GROUP(e0, e1, msg2, msg0, msg1, msg3, 3);  // 56-59
        SHA1_GROUP(e1, e0, msg3, msg1, msg2, msg0, 3);  // 60-63
        SHA1_GROUP(e0, e1, msg0, msg2, msg3, msg1, 3);  // 64-67
        SHA1_GROUP(e1, e0, msg1, msg3, msg0, msg2, 3);  // 68-71
        SHA1_GROUP(e0, e1, msg2, msg0, msg1, msg3, 3);  // 72-75

#undef SHA1_GROUP

        // Rounds 76-79
        e1 = _mm_sha1nexte_epu32(e1, msg3);
        e0 = abcd;
        abcd = _mm_sha1rnds4_epu32(abcd, e1, 3);

        // Combine state: E_out in lane 3 ([127:96]), lanes 0..2 zeroed via e_save.
        e0 = _mm_sha1nexte_epu32(e0, e_save);
        abcd = _mm_add_epi32(abcd, abcd_save);
    }

    // Reverse {D,C,B,A} -> {A,B,C,D} and store as BE bytes.
    abcd = _mm_shuffle_epi32(abcd, 0x1B);
    _mm_storeu_si128((__m128i*)&hash[0], _mm_shuffle_epi8(abcd, bswap32));

    const DUInt32 e_final = (DUInt32)_mm_extract_epi32(e0, 3);
    DByteOrder::StoreBE32((DByte*)&hash[4], e_final);
}

D_TARGET_SHANI
DVoid DSHANI::SHA1_Block(const DByte block[64], DUInt32 hash[5])
{
    if (block == NULL || hash == NULL) return;
    SHA1_Blocks(block, 1, hash);
}

// ============================================================================
// AVX2 2-block-parallel SHA-256 & 4-lane-YMM SHA-512 (zero SHA-NI dependency)
// ============================================================================

namespace
{
static const DUInt32 kSha256KAvx[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static const DUInt64 kSha512KAvx[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL, 0x3956c25bf348b538ULL,
    0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL, 0xd807aa98a3030242ULL, 0x12835b0145706fbeULL,
    0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL, 0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL,
    0xc19bf174cf692694ULL, 0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL, 0x983e5152ee66dfabULL,
    0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL, 0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL, 0x142929670a0e6e70ULL, 0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL,
    0x53380d139d95b3dfULL, 0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL, 0xd192e819d6ef5218ULL,
    0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL, 0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL,
    0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL, 0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL,
    0x682e6ff3d6b2b8a3ULL, 0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL, 0xca273eceea26619cULL,
    0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL, 0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL,
    0x113f9804bef90daeULL, 0x1b710b35131c471bULL, 0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL,
    0x431d67c49c100d4cULL, 0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

#define D_ROR32_I(x, n) (((x) >> (n)) | ((x) << (32u - (n))))
#define D_ROR64_I(x, n) (((x) >> (n)) | ((x) << (64u - (n))))

// 4-cycle latency-hiding SHA-256 round (Guilford schedule: pre-add h+wk & d+h+wk,
// parallel Maj(a,b,c) = (b&c) ^ (a&(b^c)), BMI2 rorx when compiled with target("avx2,bmi2")).
#define D_SHA256_RND(a, b, c, d, e, f, g, h, wk_val)                                       \
    do                                                                                     \
    {                                                                                      \
        const DUInt32 _hwk = (h) + (wk_val);                                               \
        const DUInt32 _dhwk = (d) + _hwk;                                                  \
        const DUInt32 _ch = (g) ^ ((e) & ((f) ^ (g)));                                     \
        const DUInt32 _s1 = (D_ROR32_I((e), 6) ^ D_ROR32_I((e), 11)) ^ D_ROR32_I((e), 25); \
        const DUInt32 _t1 = (_hwk + _ch) + _s1;                                            \
        (d) = (_dhwk + _ch) + _s1;                                                         \
        const DUInt32 _maj = ((b) & (c)) ^ ((a) & ((b) ^ (c)));                            \
        const DUInt32 _s0 = (D_ROR32_I((a), 2) ^ D_ROR32_I((a), 13)) ^ D_ROR32_I((a), 22); \
        (h) = (_t1 + _maj) + _s0;                                                          \
    } while (0)

#define D_SHA256_RND4_A(wk, base)                           \
    D_SHA256_RND(a, b, c, d, e, f, g, h, (wk)[(base) + 0]); \
    D_SHA256_RND(h, a, b, c, d, e, f, g, (wk)[(base) + 1]); \
    D_SHA256_RND(g, h, a, b, c, d, e, f, (wk)[(base) + 2]); \
    D_SHA256_RND(f, g, h, a, b, c, d, e, (wk)[(base) + 3])

#define D_SHA256_RND4_B(wk, base)                           \
    D_SHA256_RND(e, f, g, h, a, b, c, d, (wk)[(base) + 0]); \
    D_SHA256_RND(d, e, f, g, h, a, b, c, (wk)[(base) + 1]); \
    D_SHA256_RND(c, d, e, f, g, h, a, b, (wk)[(base) + 2]); \
    D_SHA256_RND(b, c, d, e, f, g, h, a, (wk)[(base) + 3])

#define D_SHA256_RND8(wk, base)    \
    D_SHA256_RND4_A((wk), (base)); \
    D_SHA256_RND4_B((wk), (base) + 4)

#define D_SHA512_RND(a, b, c, d, e, f, g, h, wk_val)                                        \
    do                                                                                      \
    {                                                                                       \
        const DUInt64 _hwk = (h) + (wk_val);                                                \
        const DUInt64 _dhwk = (d) + _hwk;                                                   \
        const DUInt64 _ch = (g) ^ ((e) & ((f) ^ (g)));                                      \
        const DUInt64 _s1 = (D_ROR64_I((e), 14) ^ D_ROR64_I((e), 18)) ^ D_ROR64_I((e), 41); \
        const DUInt64 _t1 = (_hwk + _ch) + _s1;                                             \
        (d) = (_dhwk + _ch) + _s1;                                                          \
        const DUInt64 _maj = ((b) & (c)) ^ ((a) & ((b) ^ (c)));                             \
        const DUInt64 _s0 = (D_ROR64_I((a), 28) ^ D_ROR64_I((a), 34)) ^ D_ROR64_I((a), 39); \
        (h) = (_t1 + _maj) + _s0;                                                           \
    } while (0)

#define D_SHA512_RND4_A(wk, base)                           \
    D_SHA512_RND(a, b, c, d, e, f, g, h, (wk)[(base) + 0]); \
    D_SHA512_RND(h, a, b, c, d, e, f, g, (wk)[(base) + 1]); \
    D_SHA512_RND(g, h, a, b, c, d, e, f, (wk)[(base) + 2]); \
    D_SHA512_RND(f, g, h, a, b, c, d, e, (wk)[(base) + 3])

#define D_SHA512_RND4_B(wk, base)                           \
    D_SHA512_RND(e, f, g, h, a, b, c, d, (wk)[(base) + 0]); \
    D_SHA512_RND(d, e, f, g, h, a, b, c, (wk)[(base) + 1]); \
    D_SHA512_RND(c, d, e, f, g, h, a, b, (wk)[(base) + 2]); \
    D_SHA512_RND(b, c, d, e, f, g, h, a, (wk)[(base) + 3])

#define D_SHA512_RND8(wk, base)    \
    D_SHA512_RND4_A((wk), (base)); \
    D_SHA512_RND4_B((wk), (base) + 4)

#define D_DEFINE_SHA_AVX2_KERNELS(SFX, TATTR)                                                                          \
    static TATTR D_FORCE_INLINE __m256i _Sha256MsgStep256_##SFX(__m256i x0, __m256i x1, __m256i x2, __m256i x3)        \
    {                                                                                                                  \
        __m256i w1 = _mm256_alignr_epi8(x1, x0, 4);                                                                    \
        __m256i w9 = _mm256_alignr_epi8(x3, x2, 4);                                                                    \
        __m256i s0 = _mm256_xor_si256(_mm256_or_si256(_mm256_srli_epi32(w1, 7), _mm256_slli_epi32(w1, 25)),            \
                                      _mm256_or_si256(_mm256_srli_epi32(w1, 18), _mm256_slli_epi32(w1, 14)));          \
        s0 = _mm256_xor_si256(s0, _mm256_srli_epi32(w1, 3));                                                           \
        __m256i base = _mm256_add_epi32(_mm256_add_epi32(x0, w9), s0);                                                 \
                                                                                                                       \
        __m256i w14_lo = _mm256_srli_si256(x3, 8);                                                                     \
        __m256i s1_lo =                                                                                                \
            _mm256_xor_si256(_mm256_or_si256(_mm256_srli_epi32(w14_lo, 17), _mm256_slli_epi32(w14_lo, 15)),            \
                             _mm256_or_si256(_mm256_srli_epi32(w14_lo, 19), _mm256_slli_epi32(w14_lo, 13)));           \
        s1_lo = _mm256_xor_si256(s1_lo, _mm256_srli_epi32(w14_lo, 10));                                                \
        __m256i half = _mm256_add_epi32(base, s1_lo);                                                                  \
                                                                                                                       \
        __m256i w14_hi = _mm256_slli_si256(half, 8);                                                                   \
        __m256i s1_hi =                                                                                                \
            _mm256_xor_si256(_mm256_or_si256(_mm256_srli_epi32(w14_hi, 17), _mm256_slli_epi32(w14_hi, 15)),            \
                             _mm256_or_si256(_mm256_srli_epi32(w14_hi, 19), _mm256_slli_epi32(w14_hi, 13)));           \
        s1_hi = _mm256_xor_si256(s1_hi, _mm256_srli_epi32(w14_hi, 10));                                                \
        return _mm256_add_epi32(half, s1_hi);                                                                          \
    }                                                                                                                  \
                                                                                                                       \
    static TATTR D_FORCE_INLINE __m128i _Sha256MsgStep128_##SFX(__m128i x0, __m128i x1, __m128i x2, __m128i x3)        \
    {                                                                                                                  \
        __m128i w1 = _mm_alignr_epi8(x1, x0, 4);                                                                       \
        __m128i w9 = _mm_alignr_epi8(x3, x2, 4);                                                                       \
        __m128i s0 = _mm_xor_si128(_mm_or_si128(_mm_srli_epi32(w1, 7), _mm_slli_epi32(w1, 25)),                        \
                                   _mm_or_si128(_mm_srli_epi32(w1, 18), _mm_slli_epi32(w1, 14)));                      \
        s0 = _mm_xor_si128(s0, _mm_srli_epi32(w1, 3));                                                                 \
        __m128i base = _mm_add_epi32(_mm_add_epi32(x0, w9), s0);                                                       \
                                                                                                                       \
        __m128i w14_lo = _mm_srli_si128(x3, 8);                                                                        \
        __m128i s1_lo = _mm_xor_si128(_mm_or_si128(_mm_srli_epi32(w14_lo, 17), _mm_slli_epi32(w14_lo, 15)),            \
                                      _mm_or_si128(_mm_srli_epi32(w14_lo, 19), _mm_slli_epi32(w14_lo, 13)));           \
        s1_lo = _mm_xor_si128(s1_lo, _mm_srli_epi32(w14_lo, 10));                                                      \
        __m128i half = _mm_add_epi32(base, s1_lo);                                                                     \
                                                                                                                       \
        __m128i w14_hi = _mm_slli_si128(half, 8);                                                                      \
        __m128i s1_hi = _mm_xor_si128(_mm_or_si128(_mm_srli_epi32(w14_hi, 17), _mm_slli_epi32(w14_hi, 15)),            \
                                      _mm_or_si128(_mm_srli_epi32(w14_hi, 19), _mm_slli_epi32(w14_hi, 13)));           \
        s1_hi = _mm_xor_si128(s1_hi, _mm_srli_epi32(w14_hi, 10));                                                      \
        return _mm_add_epi32(half, s1_hi);                                                                             \
    }                                                                                                                  \
                                                                                                                       \
    static TATTR D_FORCE_INLINE __m256i _Sha512MsgStep256_##SFX(__m256i x0, __m256i x1, __m256i x2, __m256i x3)        \
    {                                                                                                                  \
        __m256i t01 = _mm256_permute2x128_si256(x0, x1, 0x21);                                                         \
        __m256i w1 = _mm256_alignr_epi8(t01, x0, 8);                                                                   \
        __m256i t23 = _mm256_permute2x128_si256(x2, x3, 0x21);                                                         \
        __m256i w9 = _mm256_alignr_epi8(t23, x2, 8);                                                                   \
                                                                                                                       \
        __m256i s0 = _mm256_xor_si256(_mm256_or_si256(_mm256_srli_epi64(w1, 1), _mm256_slli_epi64(w1, 63)),            \
                                      _mm256_or_si256(_mm256_srli_epi64(w1, 8), _mm256_slli_epi64(w1, 56)));           \
        s0 = _mm256_xor_si256(s0, _mm256_srli_epi64(w1, 7));                                                           \
        __m256i base = _mm256_add_epi64(_mm256_add_epi64(x0, w9), s0);                                                 \
                                                                                                                       \
        __m128i lo_in = _mm256_extracti128_si256(x3, 1);                                                               \
        __m128i s1_lo = _mm_xor_si128(_mm_or_si128(_mm_srli_epi64(lo_in, 19), _mm_slli_epi64(lo_in, 45)),              \
                                      _mm_or_si128(_mm_srli_epi64(lo_in, 61), _mm_slli_epi64(lo_in, 3)));              \
        s1_lo = _mm_xor_si128(s1_lo, _mm_srli_epi64(lo_in, 6));                                                        \
        __m128i new_lo = _mm_add_epi64(_mm256_castsi256_si128(base), s1_lo);                                           \
                                                                                                                       \
        __m128i s1_hi = _mm_xor_si128(_mm_or_si128(_mm_srli_epi64(new_lo, 19), _mm_slli_epi64(new_lo, 45)),            \
                                      _mm_or_si128(_mm_srli_epi64(new_lo, 61), _mm_slli_epi64(new_lo, 3)));            \
        s1_hi = _mm_xor_si128(s1_hi, _mm_srli_epi64(new_lo, 6));                                                       \
        __m128i new_hi = _mm_add_epi64(_mm256_extracti128_si256(base, 1), s1_hi);                                      \
        return _mm256_inserti128_si256(_mm256_castsi128_si256(new_lo), new_hi, 1);                                     \
    }                                                                                                                  \
                                                                                                                       \
    static TATTR DVoid _SHA256_Blocks_AVX2_##SFX(const DByte* blocks, DSizeT numBlocks, DUInt32 hash[8]) noexcept      \
    {                                                                                                                  \
        DUInt32 st[8];                                                                                                 \
        for (DInt32 i = 0; i < 8; ++i)                                                                                 \
            st[i] = DByteOrder::BEToHost32(hash[i]);                                                                   \
                                                                                                                       \
        const __m256i bswap256 = _mm256_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3, 12, 13, 14, 15, \
                                                 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3);                                \
        const __m128i bswap128 = _mm256_castsi256_si128(bswap256);                                                     \
                                                                                                                       \
        D_ALIGN(32) DUInt32 wk0[64];                                                                                   \
        D_ALIGN(32) DUInt32 wk1[64];                                                                                   \
                                                                                                                       \
        DSizeT blk = 0;                                                                                                \
        while (blk + 2 <= numBlocks)                                                                                   \
        {                                                                                                              \
            const DByte* b0 = blocks + blk * 64u;                                                                      \
            const DByte* b1 = b0 + 64u;                                                                                \
                                                                                                                       \
            __m256i x0 = _mm256_shuffle_epi8(                                                                          \
                _mm256_inserti128_si256(_mm256_castsi128_si256(_mm_loadu_si128((const __m128i*)(b0 + 0))),             \
                                        _mm_loadu_si128((const __m128i*)(b1 + 0)), 1),                                 \
                bswap256);                                                                                             \
            __m256i x1 = _mm256_shuffle_epi8(                                                                          \
                _mm256_inserti128_si256(_mm256_castsi128_si256(_mm_loadu_si128((const __m128i*)(b0 + 16))),            \
                                        _mm_loadu_si128((const __m128i*)(b1 + 16)), 1),                                \
                bswap256);                                                                                             \
            __m256i x2 = _mm256_shuffle_epi8(                                                                          \
                _mm256_inserti128_si256(_mm256_castsi128_si256(_mm_loadu_si128((const __m128i*)(b0 + 32))),            \
                                        _mm_loadu_si128((const __m128i*)(b1 + 32)), 1),                                \
                bswap256);                                                                                             \
            __m256i x3 = _mm256_shuffle_epi8(                                                                          \
                _mm256_inserti128_si256(_mm256_castsi128_si256(_mm_loadu_si128((const __m128i*)(b0 + 48))),            \
                                        _mm_loadu_si128((const __m128i*)(b1 + 48)), 1),                                \
                bswap256);                                                                                             \
                                                                                                                       \
            {                                                                                                          \
                __m256i s = _mm256_add_epi32(                                                                          \
                    x0, _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i*)(kSha256KAvx + 0))));              \
                _mm_store_si128((__m128i*)(wk0 + 0), _mm256_castsi256_si128(s));                                       \
                _mm_store_si128((__m128i*)(wk1 + 0), _mm256_extracti128_si256(s, 1));                                  \
                s = _mm256_add_epi32(x1,                                                                               \
                                     _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i*)(kSha256KAvx + 4)))); \
                _mm_store_si128((__m128i*)(wk0 + 4), _mm256_castsi256_si128(s));                                       \
                _mm_store_si128((__m128i*)(wk1 + 4), _mm256_extracti128_si256(s, 1));                                  \
                s = _mm256_add_epi32(x2,                                                                               \
                                     _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i*)(kSha256KAvx + 8)))); \
                _mm_store_si128((__m128i*)(wk0 + 8), _mm256_castsi256_si128(s));                                       \
                _mm_store_si128((__m128i*)(wk1 + 8), _mm256_extracti128_si256(s, 1));                                  \
                s = _mm256_add_epi32(                                                                                  \
                    x3, _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i*)(kSha256KAvx + 12))));             \
                _mm_store_si128((__m128i*)(wk0 + 12), _mm256_castsi256_si128(s));                                      \
                _mm_store_si128((__m128i*)(wk1 + 12), _mm256_extracti128_si256(s, 1));                                 \
            }                                                                                                          \
                                                                                                                       \
            DUInt32 a = st[0], b = st[1], c = st[2], d = st[3];                                                        \
            DUInt32 e = st[4], f = st[5], g = st[6], h = st[7];                                                        \
                                                                                                                       \
            for (DInt32 t = 0; t < 48; t += 16)                                                                        \
            {                                                                                                          \
                x0 = _Sha256MsgStep256_##SFX(x0, x1, x2, x3);                                                          \
                {                                                                                                      \
                    __m256i s = _mm256_add_epi32(                                                                      \
                        x0, _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i*)(kSha256KAvx + t + 16))));     \
                    _mm_store_si128((__m128i*)(wk0 + t + 16), _mm256_castsi256_si128(s));                              \
                    _mm_store_si128((__m128i*)(wk1 + t + 16), _mm256_extracti128_si256(s, 1));                         \
                }                                                                                                      \
                D_SHA256_RND4_A(wk0, t + 0);                                                                           \
                                                                                                                       \
                x1 = _Sha256MsgStep256_##SFX(x1, x2, x3, x0);                                                          \
                {                                                                                                      \
                    __m256i s = _mm256_add_epi32(                                                                      \
                        x1, _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i*)(kSha256KAvx + t + 20))));     \
                    _mm_store_si128((__m128i*)(wk0 + t + 20), _mm256_castsi256_si128(s));                              \
                    _mm_store_si128((__m128i*)(wk1 + t + 20), _mm256_extracti128_si256(s, 1));                         \
                }                                                                                                      \
                D_SHA256_RND4_B(wk0, t + 4);                                                                           \
                                                                                                                       \
                x2 = _Sha256MsgStep256_##SFX(x2, x3, x0, x1);                                                          \
                {                                                                                                      \
                    __m256i s = _mm256_add_epi32(                                                                      \
                        x2, _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i*)(kSha256KAvx + t + 24))));     \
                    _mm_store_si128((__m128i*)(wk0 + t + 24), _mm256_castsi256_si128(s));                              \
                    _mm_store_si128((__m128i*)(wk1 + t + 24), _mm256_extracti128_si256(s, 1));                         \
                }                                                                                                      \
                D_SHA256_RND4_A(wk0, t + 8);                                                                           \
                                                                                                                       \
                x3 = _Sha256MsgStep256_##SFX(x3, x0, x1, x2);                                                          \
                {                                                                                                      \
                    __m256i s = _mm256_add_epi32(                                                                      \
                        x3, _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i*)(kSha256KAvx + t + 28))));     \
                    _mm_store_si128((__m128i*)(wk0 + t + 28), _mm256_castsi256_si128(s));                              \
                    _mm_store_si128((__m128i*)(wk1 + t + 28), _mm256_extracti128_si256(s, 1));                         \
                }                                                                                                      \
                D_SHA256_RND4_B(wk0, t + 12);                                                                          \
            }                                                                                                          \
            D_SHA256_RND8(wk0, 48);                                                                                    \
            D_SHA256_RND8(wk0, 56);                                                                                    \
            st[0] += a;                                                                                                \
            st[1] += b;                                                                                                \
            st[2] += c;                                                                                                \
            st[3] += d;                                                                                                \
            st[4] += e;                                                                                                \
            st[5] += f;                                                                                                \
            st[6] += g;                                                                                                \
            st[7] += h;                                                                                                \
                                                                                                                       \
            a = st[0];                                                                                                 \
            b = st[1];                                                                                                 \
            c = st[2];                                                                                                 \
            d = st[3];                                                                                                 \
            e = st[4];                                                                                                 \
            f = st[5];                                                                                                 \
            g = st[6];                                                                                                 \
            h = st[7];                                                                                                 \
            D_SHA256_RND8(wk1, 0);                                                                                     \
            D_SHA256_RND8(wk1, 8);                                                                                     \
            D_SHA256_RND8(wk1, 16);                                                                                    \
            D_SHA256_RND8(wk1, 24);                                                                                    \
            D_SHA256_RND8(wk1, 32);                                                                                    \
            D_SHA256_RND8(wk1, 40);                                                                                    \
            D_SHA256_RND8(wk1, 48);                                                                                    \
            D_SHA256_RND8(wk1, 56);                                                                                    \
            st[0] += a;                                                                                                \
            st[1] += b;                                                                                                \
            st[2] += c;                                                                                                \
            st[3] += d;                                                                                                \
            st[4] += e;                                                                                                \
            st[5] += f;                                                                                                \
            st[6] += g;                                                                                                \
            st[7] += h;                                                                                                \
            blk += 2;                                                                                                  \
        }                                                                                                              \
                                                                                                                       \
        if (blk < numBlocks)                                                                                           \
        {                                                                                                              \
            const DByte* b0 = blocks + blk * 64u;                                                                      \
            __m128i x0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(b0 + 0)), bswap128);                        \
            __m128i x1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(b0 + 16)), bswap128);                       \
            __m128i x2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(b0 + 32)), bswap128);                       \
            __m128i x3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(b0 + 48)), bswap128);                       \
                                                                                                                       \
            _mm_store_si128((__m128i*)(wk0 + 0),                                                                       \
                            _mm_add_epi32(x0, _mm_loadu_si128((const __m128i*)(kSha256KAvx + 0))));                    \
            _mm_store_si128((__m128i*)(wk0 + 4),                                                                       \
                            _mm_add_epi32(x1, _mm_loadu_si128((const __m128i*)(kSha256KAvx + 4))));                    \
            _mm_store_si128((__m128i*)(wk0 + 8),                                                                       \
                            _mm_add_epi32(x2, _mm_loadu_si128((const __m128i*)(kSha256KAvx + 8))));                    \
            _mm_store_si128((__m128i*)(wk0 + 12),                                                                      \
                            _mm_add_epi32(x3, _mm_loadu_si128((const __m128i*)(kSha256KAvx + 12))));                   \
                                                                                                                       \
            DUInt32 a = st[0], b = st[1], c = st[2], d = st[3];                                                        \
            DUInt32 e = st[4], f = st[5], g = st[6], h = st[7];                                                        \
            for (DInt32 t = 0; t < 48; t += 16)                                                                        \
            {                                                                                                          \
                x0 = _Sha256MsgStep128_##SFX(x0, x1, x2, x3);                                                          \
                _mm_store_si128((__m128i*)(wk0 + t + 16),                                                              \
                                _mm_add_epi32(x0, _mm_loadu_si128((const __m128i*)(kSha256KAvx + t + 16))));           \
                D_SHA256_RND4_A(wk0, t + 0);                                                                           \
                x1 = _Sha256MsgStep128_##SFX(x1, x2, x3, x0);                                                          \
                _mm_store_si128((__m128i*)(wk0 + t + 20),                                                              \
                                _mm_add_epi32(x1, _mm_loadu_si128((const __m128i*)(kSha256KAvx + t + 20))));           \
                D_SHA256_RND4_B(wk0, t + 4);                                                                           \
                x2 = _Sha256MsgStep128_##SFX(x2, x3, x0, x1);                                                          \
                _mm_store_si128((__m128i*)(wk0 + t + 24),                                                              \
                                _mm_add_epi32(x2, _mm_loadu_si128((const __m128i*)(kSha256KAvx + t + 24))));           \
                D_SHA256_RND4_A(wk0, t + 8);                                                                           \
                x3 = _Sha256MsgStep128_##SFX(x3, x0, x1, x2);                                                          \
                _mm_store_si128((__m128i*)(wk0 + t + 28),                                                              \
                                _mm_add_epi32(x3, _mm_loadu_si128((const __m128i*)(kSha256KAvx + t + 28))));           \
                D_SHA256_RND4_B(wk0, t + 12);                                                                          \
            }                                                                                                          \
            D_SHA256_RND8(wk0, 48);                                                                                    \
            D_SHA256_RND8(wk0, 56);                                                                                    \
            st[0] += a;                                                                                                \
            st[1] += b;                                                                                                \
            st[2] += c;                                                                                                \
            st[3] += d;                                                                                                \
            st[4] += e;                                                                                                \
            st[5] += f;                                                                                                \
            st[6] += g;                                                                                                \
            st[7] += h;                                                                                                \
        }                                                                                                              \
                                                                                                                       \
        for (DInt32 i = 0; i < 8; ++i)                                                                                 \
            hash[i] = DByteOrder::HostToBE32(st[i]);                                                                   \
                                                                                                                       \
        DSecureCompare::Zero(wk0, sizeof(wk0));                                                                        \
        DSecureCompare::Zero(wk1, sizeof(wk1));                                                                        \
        _mm256_zeroupper();                                                                                            \
    }                                                                                                                  \
                                                                                                                       \
    static TATTR DVoid _SHA512_Blocks_AVX2_##SFX(const DByte* blocks, DSizeT numBlocks, DUInt64 hash[8]) noexcept      \
    {                                                                                                                  \
        DUInt64 st[8];                                                                                                 \
        for (DInt32 i = 0; i < 8; ++i)                                                                                 \
            st[i] = hash[i];                                                                                           \
                                                                                                                       \
        const __m256i bswap64 = _mm256_set_epi8(8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,    \
                                                12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7);                               \
                                                                                                                       \
        D_ALIGN(32) DUInt64 wk[80];                                                                                    \
                                                                                                                       \
        for (DSizeT blk = 0; blk < numBlocks; ++blk, blocks += 128)                                                    \
        {                                                                                                              \
            __m256i x0 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i*)(blocks + 0)), bswap64);               \
            __m256i x1 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i*)(blocks + 32)), bswap64);              \
            __m256i x2 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i*)(blocks + 64)), bswap64);              \
            __m256i x3 = _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i*)(blocks + 96)), bswap64);              \
                                                                                                                       \
            _mm256_store_si256((__m256i*)(wk + 0),                                                                     \
                               _mm256_add_epi64(x0, _mm256_loadu_si256((const __m256i*)(kSha512KAvx + 0))));           \
            _mm256_store_si256((__m256i*)(wk + 4),                                                                     \
                               _mm256_add_epi64(x1, _mm256_loadu_si256((const __m256i*)(kSha512KAvx + 4))));           \
            _mm256_store_si256((__m256i*)(wk + 8),                                                                     \
                               _mm256_add_epi64(x2, _mm256_loadu_si256((const __m256i*)(kSha512KAvx + 8))));           \
            _mm256_store_si256((__m256i*)(wk + 12),                                                                    \
                               _mm256_add_epi64(x3, _mm256_loadu_si256((const __m256i*)(kSha512KAvx + 12))));          \
                                                                                                                       \
            DUInt64 a = st[0], b = st[1], c = st[2], d = st[3];                                                        \
            DUInt64 e = st[4], f = st[5], g = st[6], h = st[7];                                                        \
                                                                                                                       \
            for (DInt32 t = 0; t < 64; t += 16)                                                                        \
            {                                                                                                          \
                x0 = _Sha512MsgStep256_##SFX(x0, x1, x2, x3);                                                          \
                _mm256_store_si256((__m256i*)(wk + t + 16),                                                            \
                                   _mm256_add_epi64(x0, _mm256_loadu_si256((const __m256i*)(kSha512KAvx + t + 16))));  \
                D_SHA512_RND4_A(wk, t + 0);                                                                            \
                                                                                                                       \
                x1 = _Sha512MsgStep256_##SFX(x1, x2, x3, x0);                                                          \
                _mm256_store_si256((__m256i*)(wk + t + 20),                                                            \
                                   _mm256_add_epi64(x1, _mm256_loadu_si256((const __m256i*)(kSha512KAvx + t + 20))));  \
                D_SHA512_RND4_B(wk, t + 4);                                                                            \
                                                                                                                       \
                x2 = _Sha512MsgStep256_##SFX(x2, x3, x0, x1);                                                          \
                _mm256_store_si256((__m256i*)(wk + t + 24),                                                            \
                                   _mm256_add_epi64(x2, _mm256_loadu_si256((const __m256i*)(kSha512KAvx + t + 24))));  \
                D_SHA512_RND4_A(wk, t + 8);                                                                            \
                                                                                                                       \
                x3 = _Sha512MsgStep256_##SFX(x3, x0, x1, x2);                                                          \
                _mm256_store_si256((__m256i*)(wk + t + 28),                                                            \
                                   _mm256_add_epi64(x3, _mm256_loadu_si256((const __m256i*)(kSha512KAvx + t + 28))));  \
                D_SHA512_RND4_B(wk, t + 12);                                                                           \
            }                                                                                                          \
            D_SHA512_RND8(wk, 64);                                                                                     \
            D_SHA512_RND8(wk, 72);                                                                                     \
            st[0] += a;                                                                                                \
            st[1] += b;                                                                                                \
            st[2] += c;                                                                                                \
            st[3] += d;                                                                                                \
            st[4] += e;                                                                                                \
            st[5] += f;                                                                                                \
            st[6] += g;                                                                                                \
            st[7] += h;                                                                                                \
        }                                                                                                              \
                                                                                                                       \
        for (DInt32 i = 0; i < 8; ++i)                                                                                 \
            hash[i] = st[i];                                                                                           \
                                                                                                                       \
        DSecureCompare::Zero(wk, sizeof(wk));                                                                          \
        _mm256_zeroupper();                                                                                            \
    }

D_DEFINE_SHA_AVX2_KERNELS(avx2, D_TARGET_SHAAVX2)
#if D_SHAAVX2_HAS_BMI2_VARIANT
D_DEFINE_SHA_AVX2_KERNELS(avx2_bmi2, D_TARGET_SHAAVX2_BMI2)
#endif

#undef D_DEFINE_SHA_AVX2_KERNELS
#undef D_SHA512_RND8
#undef D_SHA512_RND4_B
#undef D_SHA512_RND4_A
#undef D_SHA512_RND
#undef D_SHA256_RND8
#undef D_SHA256_RND4_B
#undef D_SHA256_RND4_A
#undef D_SHA256_RND
#undef D_ROR64_I
#undef D_ROR32_I
}  // namespace

DVoid DSHANI::SHA256_Blocks_AVX2(const DByte* blocks, DSizeT numBlocks, DUInt32 hash[8])
{
    if (blocks == NULL || hash == NULL || numBlocks == 0) return;
#if D_SHAAVX2_HAS_BMI2_VARIANT
    if (DCPUFeature::HasBMI2())
    {
        _SHA256_Blocks_AVX2_avx2_bmi2(blocks, numBlocks, hash);
        return;
    }
#endif
    _SHA256_Blocks_AVX2_avx2(blocks, numBlocks, hash);
}

DVoid DSHANI::SHA512_Blocks_AVX2(const DByte* blocks, DSizeT numBlocks, DUInt64 hash[8])
{
    if (blocks == NULL || hash == NULL || numBlocks == 0) return;
#if D_SHAAVX2_HAS_BMI2_VARIANT
    if (DCPUFeature::HasBMI2())
    {
        _SHA512_Blocks_AVX2_avx2_bmi2(blocks, numBlocks, hash);
        return;
    }
#endif
    _SHA512_Blocks_AVX2_avx2(blocks, numBlocks, hash);
}

#else  // !HAVE_SHANI

// Non-x86 stubs: leave caller state untouched if accidentally invoked.
DVoid DSHANI::SHA1_Block(const DByte[64], DUInt32 hash[5])
{
    (DVoid) hash;
}

DVoid DSHANI::SHA1_Blocks(const DByte*, DSizeT, DUInt32 hash[5])
{
    (DVoid) hash;
}

DVoid DSHANI::SHA256_Block(const DByte[64], DUInt32 hash[8])
{
    (DVoid) hash;
}

DVoid DSHANI::SHA256_Blocks(const DByte*, DSizeT, DUInt32 hash[8])
{
    (DVoid) hash;
}

DVoid DSHANI::SHA256_Blocks_AVX2(const DByte*, DSizeT, DUInt32 hash[8])
{
    (DVoid) hash;
}

DVoid DSHANI::SHA512_Blocks_AVX2(const DByte*, DSizeT, DUInt64 hash[8])
{
    (DVoid) hash;
}

#endif
