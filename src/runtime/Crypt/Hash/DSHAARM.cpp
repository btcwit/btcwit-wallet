//
//  DSHAARM.cpp
//
//  ARMv8 / ARMv8.2 Crypto Extensions accelerated SHA-1, SHA-256, and SHA-512
//  single-block and multi-block compression.
//

#include "DSHAARM.h"
#include "DDigest.h"
#include "Base/DByteOrder.h"
#include "Base/DStdLib.h"

#if defined(D_ARCH_ARM64)
#include <arm_neon.h>
#define HAVE_ARMSHA 1
#else
#define HAVE_ARMSHA 0
#endif

#if HAVE_ARMSHA

#if defined(D_CC_CLANG)
#define D_TARGET_CRYPTO __attribute__((target("sha2")))
#elif defined(D_CC_GCC)
#define D_TARGET_CRYPTO __attribute__((target("+crypto")))
#else
#define D_TARGET_CRYPTO
#endif

// ARMv8.2 FEAT_SHA512 intrinsics (vsha512hq_u64 / vsha512h2q_u64 / vsha512su0q_u64 / vsha512su1q_u64):
//   - Always exposed when __ARM_FEATURE_SHA512 is active at include time (e.g. Apple Silicon / -march=armv8.2-a+sha3).
//   - Exposed on GCC 11+ AArch64 even under default -march=armv8-a when caller carries target("arch=armv8.2-a+sha3").
//   - On toolchains whose <arm_neon.h> omits vsha512* under -march=armv8-a, fall back cleanly to ScalarSHA512Blocks
//     so compilation never fails and runtime HasARMSHA512()==true still computes exact FIPS 180-4 SHA-512.
#if defined(__ARM_FEATURE_SHA512)
#define HAVE_ARMSHA512_INTRIN 1
#define D_TARGET_SHA512
#elif defined(D_CC_GCC) && (__GNUC__ >= 11)
#define HAVE_ARMSHA512_INTRIN 1
#define D_TARGET_SHA512 __attribute__((target("arch=armv8.2-a+sha3")))
#else
#define HAVE_ARMSHA512_INTRIN 0
#endif

namespace
{

[[maybe_unused]] static const DUInt32 K256[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

[[maybe_unused]] static const DUInt64 K512[80] = {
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

}  // namespace

// ============================================================================
// ARMv8 FEAT_SHA1
// ============================================================================

D_TARGET_CRYPTO
DVoid DSHAARM::SHA1_Blocks(const DByte* blocks, DSizeT numBlocks, DUInt32 hash[5])
{
    if (blocks == NULL || hash == NULL || numBlocks == 0) return;

    uint32x4_t abcd = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8((const DUInt8*)&hash[0])));
    uint32_t e0 = DByteOrder::LoadBE32((const DByte*)&hash[4]);

    const uint32x4_t k0 = vdupq_n_u32(0x5A827999u);
    const uint32x4_t k1 = vdupq_n_u32(0x6ED9EBA1u);
    const uint32x4_t k2 = vdupq_n_u32(0x8F1BBCDCu);
    const uint32x4_t k3 = vdupq_n_u32(0xCA62C1D6u);

    for (DSizeT blk = 0; blk < numBlocks; blk++, blocks += 64)
    {
        uint32x4_t abcd_save = abcd;
        uint32_t e_save = e0;

        uint32x4_t w0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blocks + 0)));
        uint32x4_t w1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blocks + 16)));
        uint32x4_t w2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blocks + 32)));
        uint32x4_t w3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blocks + 48)));

        uint32_t e1;
        uint32x4_t tmp;

#define ARM_SHA1_R4(OP, K, W_CUR)                 \
    do                                            \
    {                                             \
        tmp = vaddq_u32((W_CUR), (K));            \
        e1 = vsha1h_u32(vgetq_lane_u32(abcd, 0)); \
        abcd = OP(abcd, e0, tmp);                 \
        e0 = e1;                                  \
    } while (0)

#define ARM_SHA1_SCHED(W0, W1, W2, W3) (W0) = vsha1su1q_u32(vsha1su0q_u32((W0), (W1), (W2)), (W3))

        // Rounds 0..19
        ARM_SHA1_R4(vsha1cq_u32, k0, w0);
        ARM_SHA1_SCHED(w0, w1, w2, w3);
        ARM_SHA1_R4(vsha1cq_u32, k0, w1);
        ARM_SHA1_SCHED(w1, w2, w3, w0);
        ARM_SHA1_R4(vsha1cq_u32, k0, w2);
        ARM_SHA1_SCHED(w2, w3, w0, w1);
        ARM_SHA1_R4(vsha1cq_u32, k0, w3);
        ARM_SHA1_SCHED(w3, w0, w1, w2);
        ARM_SHA1_R4(vsha1cq_u32, k0, w0);
        ARM_SHA1_SCHED(w0, w1, w2, w3);

        // Rounds 20..39
        ARM_SHA1_R4(vsha1pq_u32, k1, w1);
        ARM_SHA1_SCHED(w1, w2, w3, w0);
        ARM_SHA1_R4(vsha1pq_u32, k1, w2);
        ARM_SHA1_SCHED(w2, w3, w0, w1);
        ARM_SHA1_R4(vsha1pq_u32, k1, w3);
        ARM_SHA1_SCHED(w3, w0, w1, w2);
        ARM_SHA1_R4(vsha1pq_u32, k1, w0);
        ARM_SHA1_SCHED(w0, w1, w2, w3);
        ARM_SHA1_R4(vsha1pq_u32, k1, w1);
        ARM_SHA1_SCHED(w1, w2, w3, w0);

        // Rounds 40..59
        ARM_SHA1_R4(vsha1mq_u32, k2, w2);
        ARM_SHA1_SCHED(w2, w3, w0, w1);
        ARM_SHA1_R4(vsha1mq_u32, k2, w3);
        ARM_SHA1_SCHED(w3, w0, w1, w2);
        ARM_SHA1_R4(vsha1mq_u32, k2, w0);
        ARM_SHA1_SCHED(w0, w1, w2, w3);
        ARM_SHA1_R4(vsha1mq_u32, k2, w1);
        ARM_SHA1_SCHED(w1, w2, w3, w0);
        ARM_SHA1_R4(vsha1mq_u32, k2, w2);
        ARM_SHA1_SCHED(w2, w3, w0, w1);

        // Rounds 60..79
        ARM_SHA1_R4(vsha1pq_u32, k3, w3);
        ARM_SHA1_SCHED(w3, w0, w1, w2);
        ARM_SHA1_R4(vsha1pq_u32, k3, w0);
        ARM_SHA1_R4(vsha1pq_u32, k3, w1);
        ARM_SHA1_R4(vsha1pq_u32, k3, w2);
        ARM_SHA1_R4(vsha1pq_u32, k3, w3);

#undef ARM_SHA1_SCHED
#undef ARM_SHA1_R4

        abcd = vaddq_u32(abcd, abcd_save);
        e0 += e_save;
    }

    vst1q_u8((DUInt8*)&hash[0], vrev32q_u8(vreinterpretq_u8_u32(abcd)));
    DByteOrder::StoreBE32((DByte*)&hash[4], (DUInt32)e0);
}

D_TARGET_CRYPTO
DVoid DSHAARM::SHA1_Block(const DByte block[64], DUInt32 hash[5])
{
    if (block == NULL || hash == NULL) return;
    SHA1_Blocks(block, 1, hash);
}

// ============================================================================
// ARMv8 FEAT_SHA256
// ============================================================================

D_TARGET_CRYPTO
DVoid DSHAARM::SHA256_Blocks(const DByte* blocks, DSizeT numBlocks, DUInt32 hash[8])
{
    if (blocks == NULL || hash == NULL || numBlocks == 0) return;

    uint32x4_t state0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8((const DUInt8*)&hash[0])));
    uint32x4_t state1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8((const DUInt8*)&hash[4])));

    for (DSizeT blk = 0; blk < numBlocks; blk++, blocks += 64)
    {
        uint32x4_t save0 = state0;
        uint32x4_t save1 = state1;

        uint32x4_t msg0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blocks + 0)));
        uint32x4_t msg1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blocks + 16)));
        uint32x4_t msg2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blocks + 32)));
        uint32x4_t msg3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blocks + 48)));

        uint32x4_t tmp;
        uint32x4_t prev_state0;

#define ARM_SHA256_R4(M, K_OFF)                            \
    do                                                     \
    {                                                      \
        tmp = vaddq_u32((M), vld1q_u32(&K256[K_OFF]));     \
        prev_state0 = state0;                              \
        state0 = vsha256hq_u32(state0, state1, tmp);       \
        state1 = vsha256h2q_u32(state1, prev_state0, tmp); \
    } while (0)

#define ARM_SHA256_SCHED_R4(M0, M1, M2, M3, K_OFF) \
    do                                             \
    {                                              \
        (M0) = vsha256su0q_u32((M0), (M1));        \
        (M0) = vsha256su1q_u32((M0), (M2), (M3));  \
        ARM_SHA256_R4((M0), (K_OFF));              \
    } while (0)

        ARM_SHA256_R4(msg0, 0);
        ARM_SHA256_R4(msg1, 4);
        ARM_SHA256_R4(msg2, 8);
        ARM_SHA256_R4(msg3, 12);

        ARM_SHA256_SCHED_R4(msg0, msg1, msg2, msg3, 16);
        ARM_SHA256_SCHED_R4(msg1, msg2, msg3, msg0, 20);
        ARM_SHA256_SCHED_R4(msg2, msg3, msg0, msg1, 24);
        ARM_SHA256_SCHED_R4(msg3, msg0, msg1, msg2, 28);
        ARM_SHA256_SCHED_R4(msg0, msg1, msg2, msg3, 32);
        ARM_SHA256_SCHED_R4(msg1, msg2, msg3, msg0, 36);
        ARM_SHA256_SCHED_R4(msg2, msg3, msg0, msg1, 40);
        ARM_SHA256_SCHED_R4(msg3, msg0, msg1, msg2, 44);
        ARM_SHA256_SCHED_R4(msg0, msg1, msg2, msg3, 48);
        ARM_SHA256_SCHED_R4(msg1, msg2, msg3, msg0, 52);
        ARM_SHA256_SCHED_R4(msg2, msg3, msg0, msg1, 56);
        ARM_SHA256_SCHED_R4(msg3, msg0, msg1, msg2, 60);

#undef ARM_SHA256_SCHED_R4
#undef ARM_SHA256_R4

        state0 = vaddq_u32(state0, save0);
        state1 = vaddq_u32(state1, save1);
    }

    vst1q_u8((DUInt8*)&hash[0], vrev32q_u8(vreinterpretq_u8_u32(state0)));
    vst1q_u8((DUInt8*)&hash[4], vrev32q_u8(vreinterpretq_u8_u32(state1)));
}

D_TARGET_CRYPTO
DVoid DSHAARM::SHA256_Block(const DByte block[64], DUInt32 hash[8])
{
    if (block == NULL || hash == NULL) return;
    SHA256_Blocks(block, 1, hash);
}

// ============================================================================
// ARMv8.2 FEAT_SHA512
// ============================================================================

#if HAVE_ARMSHA512_INTRIN

D_TARGET_SHA512
DVoid DSHAARM::SHA512_Blocks(const DByte* blocks, DSizeT numBlocks, DUInt64 hash[8])
{
    if (blocks == NULL || hash == NULL || numBlocks == 0) return;

    // hash[0..7] is stored in host-endian DUInt64 words in DDigest.
    uint64x2_t ab = vld1q_u64((const uint64_t*)&hash[0]);
    uint64x2_t cd = vld1q_u64((const uint64_t*)&hash[2]);
    uint64x2_t ef = vld1q_u64((const uint64_t*)&hash[4]);
    uint64x2_t gh = vld1q_u64((const uint64_t*)&hash[6]);

    for (DSizeT blk = 0; blk < numBlocks; blk++, blocks += 128)
    {
        uint64x2_t s_ab = ab;
        uint64x2_t s_cd = cd;
        uint64x2_t s_ef = ef;
        uint64x2_t s_gh = gh;

        uint64x2_t w0 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(blocks + 0)));
        uint64x2_t w1 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(blocks + 16)));
        uint64x2_t w2 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(blocks + 32)));
        uint64x2_t w3 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(blocks + 48)));
        uint64x2_t w4 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(blocks + 64)));
        uint64x2_t w5 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(blocks + 80)));
        uint64x2_t w6 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(blocks + 96)));
        uint64x2_t w7 = vreinterpretq_u64_u8(vrev64q_u8(vld1q_u8(blocks + 112)));

#define ARM_SHA512_R2(W_CUR, K_OFF)                                                                         \
    do                                                                                                      \
    {                                                                                                       \
        uint64x2_t kw = vaddq_u64((W_CUR), vld1q_u64((const uint64_t*)&K512[K_OFF]));                       \
        uint64x2_t t1 =                                                                                     \
            vsha512hq_u64(vaddq_u64(gh, vextq_u64(kw, kw, 1)), vextq_u64(ef, gh, 1), vextq_u64(cd, ef, 1)); \
        gh = ef;                                                                                            \
        ef = vaddq_u64(cd, t1);                                                                             \
        uint64x2_t ab_next = vsha512h2q_u64(t1, cd, ab);                                                    \
        cd = ab;                                                                                            \
        ab = ab_next;                                                                                       \
    } while (0)

#define ARM_SHA512_SCHED_R2(W0, W1, W4, W5, W7, K_OFF)                                       \
    do                                                                                       \
    {                                                                                        \
        ARM_SHA512_R2((W0), (K_OFF));                                                        \
        (W0) = vsha512su1q_u64(vsha512su0q_u64((W0), (W1)), (W7), vextq_u64((W4), (W5), 1)); \
    } while (0)

        // Rounds 0..63 (with schedule expansion for 16..79)
        for (DInt32 r = 0; r < 64; r += 16)
        {
            ARM_SHA512_SCHED_R2(w0, w1, w4, w5, w7, r + 0);
            ARM_SHA512_SCHED_R2(w1, w2, w5, w6, w0, r + 2);
            ARM_SHA512_SCHED_R2(w2, w3, w6, w7, w1, r + 4);
            ARM_SHA512_SCHED_R2(w3, w4, w7, w0, w2, r + 6);
            ARM_SHA512_SCHED_R2(w4, w5, w0, w1, w3, r + 8);
            ARM_SHA512_SCHED_R2(w5, w6, w1, w2, w4, r + 10);
            ARM_SHA512_SCHED_R2(w6, w7, w2, w3, w5, r + 12);
            ARM_SHA512_SCHED_R2(w7, w0, w3, w4, w6, r + 14);
        }

        // Rounds 64..79 (final 16 rounds, no further schedule needed)
        ARM_SHA512_R2(w0, 64);
        ARM_SHA512_R2(w1, 66);
        ARM_SHA512_R2(w2, 68);
        ARM_SHA512_R2(w3, 70);
        ARM_SHA512_R2(w4, 72);
        ARM_SHA512_R2(w5, 74);
        ARM_SHA512_R2(w6, 76);
        ARM_SHA512_R2(w7, 78);

#undef ARM_SHA512_SCHED_R2
#undef ARM_SHA512_R2

        ab = vaddq_u64(ab, s_ab);
        cd = vaddq_u64(cd, s_cd);
        ef = vaddq_u64(ef, s_ef);
        gh = vaddq_u64(gh, s_gh);
    }

    vst1q_u64((uint64_t*)&hash[0], ab);
    vst1q_u64((uint64_t*)&hash[2], cd);
    vst1q_u64((uint64_t*)&hash[4], ef);
    vst1q_u64((uint64_t*)&hash[6], gh);
}

D_TARGET_SHA512
DVoid DSHAARM::SHA512_Block(const DByte block[128], DUInt64 hash[8])
{
    if (block == NULL || hash == NULL) return;
    SHA512_Blocks(block, 1, hash);
}

#else  // ARM64 toolchain without vsha512* intrinsics in <arm_neon.h>: safe scalar fallback

DVoid DSHAARM::SHA512_Blocks(const DByte* blocks, DSizeT numBlocks, DUInt64 hash[8])
{
    DDigest::ScalarSHA512Blocks(blocks, numBlocks, hash);
}

DVoid DSHAARM::SHA512_Block(const DByte block[128], DUInt64 hash[8])
{
    DDigest::ScalarSHA512Block(block, hash);
}

#endif  // HAVE_ARMSHA512_INTRIN

#else  // !HAVE_ARMSHA

// Non-ARM64 stubs: leave caller state untouched so accidental calls never corrupt state.
DVoid DSHAARM::SHA1_Block(const DByte[64], DUInt32 hash[5])
{
    (DVoid) hash;
}

DVoid DSHAARM::SHA1_Blocks(const DByte*, DSizeT, DUInt32 hash[5])
{
    (DVoid) hash;
}

DVoid DSHAARM::SHA256_Block(const DByte[64], DUInt32 hash[8])
{
    (DVoid) hash;
}

DVoid DSHAARM::SHA256_Blocks(const DByte*, DSizeT, DUInt32 hash[8])
{
    (DVoid) hash;
}

DVoid DSHAARM::SHA512_Block(const DByte[128], DUInt64 hash[8])
{
    (DVoid) hash;
}

DVoid DSHAARM::SHA512_Blocks(const DByte*, DSizeT, DUInt64 hash[8])
{
    (DVoid) hash;
}

#endif
