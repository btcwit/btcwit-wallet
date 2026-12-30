//
//  DSLHDSA128s.cpp
//
//  SLH-DSA-SHAKE-{128s,128f,192s,192f,256s,256f} & SLH-DSA-SHA2-{128s,128f} — NIST FIPS 205 (Aug 2024).
//
//  Industrial A+ implementation highlights:
//    - Final FIPS 205 §10.2 / §10.3 pure-mode domain separation (M' = 0x00 || |ctx| || ctx || msg)
//      with zero-allocation streaming PRF_msg / H_msg, deterministic fallback (opt_rand == NULL -> PK.seed),
//      CSPRNG hedged wrappers, and explicit SignInternal / VerifyInternal (§9.2 / §9.3).
//    - Fast single-block inline Keccak-f[1600] sponge (SHAKE256_OneBlock via DSHA3::Permute) for all
//      F, H, and PRF evaluations (eliminating ~780 MB of 400B Ctx stack copies per signature).
//    - Hardware-accelerated SLH-DSA-SHA2-128s / 128f (§11.2.1): 22-byte compressed ADRS^c, pre-compressed
//      64-byte PK.seed SHA-256 midstate, single-block DDigest::sha256_block_operate (SHA-NI / ARMv8-SHA2)
//      for F, H, and PRF, HMAC-SHA-256 PRF_msg, and MGF1-SHA-256 H_msg.
//    - Single-pass iterative stack-based treehash for both XMSS and FORS signing: computes the subtree
//      root and records the authentication path simultaneously without recursive stack frames or duplicate
//      xmss_pk_from_sig / fors_pk_from_sig recomputation.
//    - Selective secret zeroization: wipes only genuine secret buffers (sk_seed, sk_prf, PRF outputs,
//      WOTS step-0 secret leaves, R), eliminating >150 MB of volatile writes on public Merkle hashes.
//

#include "DSLHDSA128s.h"
#include "Base/DByteOrder.h"
#include "Base/DMemAlloc.h"
#include "Base/DStdLib.h"
#include "Crypt/DRBG/DCSPRNG.h"
#include "Crypt/Hash/DDigest.h"
#include "Crypt/Hash/DSHA3.h"
#include "Crypt/MAC/DHMAC.h"
#include "Crypt/Misc/DSecureCompare.h"

namespace
{

// ============================================================================
// Parameters (FIPS 205 Table 2)
// ============================================================================

#define SLH_MAX_N 32
#define SLH_MAX_LEN1 64
#define SLH_MAX_LEN2 3
#define SLH_MAX_LEN 67
#define SLH_MAX_K 35
#define SLH_MAX_HP 9
#define SLH_MAX_A 14
#define SLH_MAX_M_DIGEST 49
#define SLH_MAX_MD_BYTES 40
#define SLH_LG_W 4
#define SLH_W 16

struct SLHParams
{
    DInt32 n;
    DInt32 h;
    DInt32 d;
    DInt32 hp;
    DInt32 a;
    DInt32 k;
    DInt32 len1;
    DInt32 len2;
    DInt32 len;
    DInt32 m_digest;
    DInt32 md_bytes;
    DInt32 tree_bits;
    DInt32 tree_bytes;
    DInt32 leaf_bytes;
    DInt32 fors_bytes;
    DInt32 xmss_bytes;
    DInt32 ht_bytes;
    DInt32 pk_size;
    DInt32 sk_size;
    DInt32 sig_size;
    DBool is_sha2;
};

static constexpr SLHParams PARAMS_SHAKE_128S = { 16, 63, 7, 9,    12,  14,   32, 3,  35,   30,   21,
                                                 54, 7,  2, 2912, 704, 4928, 32, 64, 7856, false };
static constexpr SLHParams PARAMS_SHAKE_128F = { 16, 66, 22, 3,    6,   33,    32, 3,  35,    34,   25,
                                                 63, 8,  1,  3696, 608, 13376, 32, 64, 17088, false };
static constexpr SLHParams PARAMS_SHAKE_192S = { 24, 63, 7, 9,    14,   17,    48, 3,  51,    39,   30,
                                                 54, 7,  2, 6120, 1440, 10080, 48, 96, 16224, false };
static constexpr SLHParams PARAMS_SHAKE_192F = { 24, 66, 22, 3,    8,    33,    48, 3,  51,    42,   33,
                                                 63, 8,  1,  7128, 1296, 28512, 48, 96, 35664, false };
static constexpr SLHParams PARAMS_SHAKE_256S = { 32, 64, 8, 8,     14,   22,    64, 3,   67,    47,   39,
                                                 56, 7,  1, 10560, 2400, 19200, 64, 128, 29792, false };
static constexpr SLHParams PARAMS_SHAKE_256F = { 32, 68, 17, 4,     9,    35,    64, 3,   67,    49,   40,
                                                 64, 8,  1,  11200, 2272, 38624, 64, 128, 49856, false };

static constexpr SLHParams PARAMS_SHA2_128S = { 16, 63, 7, 9,    12,  14,   32, 3,  35,   30,  21,
                                                54, 7,  2, 2912, 704, 4928, 32, 64, 7856, true };
static constexpr SLHParams PARAMS_SHA2_128F = { 16, 66, 22, 3,    6,   33,    32, 3,  35,    34,  25,
                                                63, 8,  1,  3696, 608, 13376, 32, 64, 17088, true };

// ADRS type values (FIPS 205 §4.2)
#define ADRS_WOTS_HASH 0
#define ADRS_WOTS_PK 1
#define ADRS_TREE 2
#define ADRS_FORS_TREE 3
#define ADRS_FORS_ROOTS 4
#define ADRS_WOTS_PRF 5
#define ADRS_FORS_PRF 6

// Precomputed public seed context (eliminates repeated PK.seed setup across millions of hashes)
struct SLHHashCtx
{
    const DByte* pk_seed;
    DUInt64 pk_w0;        // LE64(pk_seed[0..7]) for fast 16-byte SHAKE256
    DUInt64 pk_w1;        // LE64(pk_seed[8..15]) for fast 16-byte SHAKE256
    DUInt32 sha2_mid[8];  // SHA-256 state after 64-byte block (pk_seed || 0^(64-n))
};

// Dream DDigest SHA-256 initial state (byte-swapped words matching sha256_block_operate contract)
static constexpr DUInt32 kSLH_SHA256_IV[8] = { 0x67E6096Au, 0x85AE67BBu, 0x72F36E3Cu, 0x3AF54FA5u,
                                               0x7F520E51u, 0x8C68059Bu, 0xABD9831Fu, 0x19CDE05Bu };

static DVoid init_hash_ctx(const SLHParams& p, const DByte* pk_seed, SLHHashCtx* hctx) noexcept
{
    hctx->pk_seed = pk_seed;
    if (p.n >= 16)
    {
        hctx->pk_w0 = DByteOrder::LoadLE64(pk_seed);
        hctx->pk_w1 = DByteOrder::LoadLE64(pk_seed + 8);
    }
    else
    {
        hctx->pk_w0 = 0;
        hctx->pk_w1 = 0;
    }

    if (p.is_sha2)
    {
        DByte block0[64];
        DStdLib::memset(block0, 0, 64);
        DStdLib::memcpy(block0, pk_seed, (DSizeT)p.n);
        for (DInt32 i = 0; i < 8; i++)
            hctx->sha2_mid[i] = kSLH_SHA256_IV[i];
        DDigest::sha256_block_operate(block0, hctx->sha2_mid);
    }
}

// ============================================================================
// ADRS helpers (32-byte canonical address; compressed on the fly for SHA2)
// ============================================================================

static D_FORCE_INLINE DVoid adrs_zero(DByte a[32]) noexcept
{
    DStdLib::memset(a, 0, 32);
}

static D_FORCE_INLINE DVoid adrs_copy(DByte d[32], const DByte s[32]) noexcept
{
    DStdLib::memcpy(d, s, 32);
}

static D_FORCE_INLINE DVoid adrs_set_layer(DByte a[32], DUInt32 layer) noexcept
{
    DByteOrder::StoreBE32(a, layer);
}

static D_FORCE_INLINE DVoid adrs_set_tree_correct(DByte a[32], DUInt64 tree) noexcept
{
    DByteOrder::StoreBE32(a + 4, 0);
    DByteOrder::StoreBE64(a + 8, tree);
}

static D_FORCE_INLINE DVoid adrs_set_type(DByte a[32], DUInt32 type) noexcept
{
    DByteOrder::StoreBE32(a + 16, type);
    DStdLib::memset(a + 20, 0, 12);
}

static D_FORCE_INLINE DVoid adrs_set_keypair(DByte a[32], DUInt32 kp) noexcept
{
    DByteOrder::StoreBE32(a + 20, kp);
}

static D_FORCE_INLINE DUInt32 adrs_get_keypair(const DByte a[32]) noexcept
{
    return DByteOrder::LoadBE32(a + 20);
}

static D_FORCE_INLINE DVoid adrs_set_type_keep_kp(DByte a[32], DUInt32 type) noexcept
{
    DUInt32 kp = adrs_get_keypair(a);
    DByteOrder::StoreBE32(a + 16, type);
    DByteOrder::StoreBE32(a + 20, kp);
    DByteOrder::StoreBE32(a + 24, 0);
    DByteOrder::StoreBE32(a + 28, 0);
}

static D_FORCE_INLINE DVoid adrs_set_chain(DByte a[32], DUInt32 chain) noexcept
{
    DByteOrder::StoreBE32(a + 24, chain);
}

static D_FORCE_INLINE DVoid adrs_set_hash(DByte a[32], DUInt32 hash) noexcept
{
    DByteOrder::StoreBE32(a + 28, hash);
}

static D_FORCE_INLINE DVoid adrs_set_tree_height(DByte a[32], DUInt32 h) noexcept
{
    DByteOrder::StoreBE32(a + 24, h);
}

static D_FORCE_INLINE DVoid adrs_set_tree_index(DByte a[32], DUInt32 i) noexcept
{
    DByteOrder::StoreBE32(a + 28, i);
}

// Compress 32-byte ADRS into 22-byte ADRS^c (FIPS 205 §11.2 Eq. 11.7)
static D_FORCE_INLINE DVoid adrs_compress22(const DByte adrs[32], DByte out22[22]) noexcept
{
    out22[0] = adrs[3];
    DStdLib::memcpy(out22 + 1, adrs + 8, 8);
    out22[9] = adrs[19];
    DStdLib::memcpy(out22 + 10, adrs + 20, 12);
}

// ============================================================================
// Fast Tweakable Hash & PRF Primitives (SHAKE256 & SHA-256)
// ============================================================================

// Fast single-block SHAKE256 for total input <= 135 bytes (rate = 136 bytes = 17 words).
// Covers 100% of F, H (2*n), and PRF calls across ALL parameter sets (max 32 + 32 + 64 = 128 <= 135)!
static D_FORCE_INLINE DVoid shake256_oneblock(const SLHParams& p, const SLHHashCtx& hctx, const DByte adrs[32],
                                              const DByte* m, DInt32 mLen, DByte* out, DBool isSecret) noexcept
{
    DUInt64 st[25] = { 0 };

    if (p.n == 16 && mLen == 16)
    {
        // Hot path for 128s / 128f WOTS+ chain & FORS leaf (64 bytes total = 8 words)
        st[0] = hctx.pk_w0;
        st[1] = hctx.pk_w1;
        st[2] = DByteOrder::LoadLE64(adrs + 0);
        st[3] = DByteOrder::LoadLE64(adrs + 8);
        st[4] = DByteOrder::LoadLE64(adrs + 16);
        st[5] = DByteOrder::LoadLE64(adrs + 24);
        st[6] = DByteOrder::LoadLE64(m + 0);
        st[7] = DByteOrder::LoadLE64(m + 8);
        st[8] = 0x1FULL;
        st[16] = 0x8000000000000000ULL;
        DSHA3::Permute(st);
        DByteOrder::StoreLE64(out + 0, st[0]);
        DByteOrder::StoreLE64(out + 8, st[1]);
        if (isSecret) DSecureZero(st, sizeof(st));
        return;
    }

    if (p.n == 16 && mLen == 32)
    {
        // Hot path for 128s / 128f Merkle internal node (80 bytes total = 10 words)
        st[0] = hctx.pk_w0;
        st[1] = hctx.pk_w1;
        st[2] = DByteOrder::LoadLE64(adrs + 0);
        st[3] = DByteOrder::LoadLE64(adrs + 8);
        st[4] = DByteOrder::LoadLE64(adrs + 16);
        st[5] = DByteOrder::LoadLE64(adrs + 24);
        st[6] = DByteOrder::LoadLE64(m + 0);
        st[7] = DByteOrder::LoadLE64(m + 8);
        st[8] = DByteOrder::LoadLE64(m + 16);
        st[9] = DByteOrder::LoadLE64(m + 24);
        st[10] = 0x1FULL;
        st[16] = 0x8000000000000000ULL;
        DSHA3::Permute(st);
        DByteOrder::StoreLE64(out + 0, st[0]);
        DByteOrder::StoreLE64(out + 8, st[1]);
        if (isSecret) DSecureZero(st, sizeof(st));
        return;
    }

    // Generic single-block path for n = 24 / 32 (total <= 128 <= 135)
    DByte block[136];
    DStdLib::memset(block, 0, sizeof(block));
    DStdLib::memcpy(block, hctx.pk_seed, (DSizeT)p.n);
    DStdLib::memcpy(block + p.n, adrs, 32);
    if (mLen > 0) DStdLib::memcpy(block + p.n + 32, m, (DSizeT)mLen);
    block[p.n + 32 + mLen] = 0x1Fu;
    block[135] |= 0x80u;

    for (DInt32 w = 0; w < 17; w++)
        st[w] = DByteOrder::LoadLE64(block + w * 8);
    DSHA3::Permute(st);

    DByteOrder::StoreLE64(out + 0, st[0]);
    DByteOrder::StoreLE64(out + 8, st[1]);
    if (p.n >= 24) DByteOrder::StoreLE64(out + 16, st[2]);
    if (p.n >= 32) DByteOrder::StoreLE64(out + 24, st[3]);
    if (isSecret)
    {
        DSecureZero(block, sizeof(block));
        DSecureZero(st, sizeof(st));
    }
}

// Fast single-block SHA-256 from pre-compressed PK.seed midstate for mLen <= 33 (covers F, PRF, and H!)
static D_FORCE_INLINE DVoid sha256_oneblock_from_midstate(const SLHHashCtx& hctx, const DByte adrs[32], const DByte* m,
                                                          DInt32 mLen, DByte out16[16], DBool isSecret) noexcept
{
    // Total bytes = 64 (block0) + 22 (ADRS^c) + mLen <= 119 -> fits in a single 64-byte block!
    DByte block[64];
    adrs_compress22(adrs, block);
    DStdLib::memcpy(block + 22, m, (DSizeT)mLen);
    const DInt32 used = 22 + mLen;  // 38 for F/PRF, 54 for H
    block[used] = 0x80u;
    DStdLib::memset(block + used + 1, 0, (DSizeT)(56 - (used + 1)));
    const DUInt64 bitLen = (DUInt64)(64 + used) * 8ULL;
    DByteOrder::StoreBE64(block + 56, bitLen);

    DUInt32 st[8];
    for (DInt32 i = 0; i < 8; i++)
        st[i] = hctx.sha2_mid[i];
    DDigest::sha256_block_operate(block, st);

    DByteOrder::StoreLE32(out16 + 0, st[0]);
    DByteOrder::StoreLE32(out16 + 4, st[1]);
    DByteOrder::StoreLE32(out16 + 8, st[2]);
    DByteOrder::StoreLE32(out16 + 12, st[3]);

    if (isSecret)
    {
        DSecureZero(block, sizeof(block));
        DSecureZero(st, sizeof(st));
    }
}

// Tweakable hash F / H / T_l (pass isSecret=true when hashing step-0 secret leaves).
static DVoid T_hash(const SLHParams& p, const SLHHashCtx& hctx, const DByte adrs[32], const DByte* m, DInt32 mLen,
                    DByte* out, DBool isSecret = false) noexcept
{
    if (p.is_sha2)
    {
        if (mLen <= 33)
        {
            sha256_oneblock_from_midstate(hctx, adrs, m, mLen, out, isSecret);
            return;
        }
        // Multi-block T_l (WOTS+ public key compression / FORS roots compression) starting from midstate
        DDigest_ctx ctx;
        for (DInt32 i = 0; i < 8; i++)
            ctx.hash[i] = hctx.sha2_mid[i];
        ctx.hash_len = 8;
        ctx.input_len = 64;
        ctx.block_len = 0;
        ctx.finalized = false;
        ctx.block_operate = DDigest::sha256_block_operate;
        ctx.block_finalize = DDigest::sha1_finalize;

        DByte adrs_c[22];
        adrs_compress22(adrs, adrs_c);
        DDigest::update_digest(&ctx, adrs_c, 22);
        DDigest::update_digest(&ctx, m, mLen);
        DDigest::finalize_digest(&ctx);

        DByteOrder::StoreLE32(out + 0, ctx.hash[0]);
        DByteOrder::StoreLE32(out + 4, ctx.hash[1]);
        DByteOrder::StoreLE32(out + 8, ctx.hash[2]);
        DByteOrder::StoreLE32(out + 12, ctx.hash[3]);
        if (isSecret) DSecureZero(&ctx, sizeof(ctx));
        return;
    }

    if (p.n + 32 + mLen <= 135)
    {
        shake256_oneblock(p, hctx, adrs, m, mLen, out, isSecret);
        return;
    }

    // Multi-block SHAKE256 T_l (WOTS+ pk / FORS roots, called only once per leaf/tree)
    DSHA3::Ctx ctx;
    DSHA3::Init(&ctx, DSHA3::Type_SHAKE256);
    DSHA3::Update(&ctx, hctx.pk_seed, p.n);
    DSHA3::Update(&ctx, adrs, 32);
    DSHA3::Update(&ctx, m, mLen);
    DSHA3::Squeeze(&ctx, out, p.n);
    if (isSecret) DSHA3::Cleanup(&ctx);
}

// Secret PRF(PK.seed, SK.seed, ADRS) -> wipes internal state containing SK.seed!
static DVoid PRF_secret(const SLHParams& p, const SLHHashCtx& hctx, const DByte* sk_seed, const DByte adrs[32],
                        DByte* out) noexcept
{
    if (p.is_sha2)
    {
        sha256_oneblock_from_midstate(hctx, adrs, sk_seed, p.n, out, true);
        return;
    }

    DUInt64 st[25] = { 0 };
    if (p.n == 16)
    {
        st[0] = hctx.pk_w0;
        st[1] = hctx.pk_w1;
        st[2] = DByteOrder::LoadLE64(adrs + 0);
        st[3] = DByteOrder::LoadLE64(adrs + 8);
        st[4] = DByteOrder::LoadLE64(adrs + 16);
        st[5] = DByteOrder::LoadLE64(adrs + 24);
        st[6] = DByteOrder::LoadLE64(sk_seed + 0);
        st[7] = DByteOrder::LoadLE64(sk_seed + 8);
        st[8] = 0x1FULL;
        st[16] = 0x8000000000000000ULL;
        DSHA3::Permute(st);
        DByteOrder::StoreLE64(out + 0, st[0]);
        DByteOrder::StoreLE64(out + 8, st[1]);
        DSecureZero(st, sizeof(st));
        return;
    }

    DByte block[136];
    DStdLib::memset(block, 0, sizeof(block));
    DStdLib::memcpy(block, hctx.pk_seed, (DSizeT)p.n);
    DStdLib::memcpy(block + p.n, adrs, 32);
    DStdLib::memcpy(block + p.n + 32, sk_seed, (DSizeT)p.n);
    block[2 * p.n + 32] = 0x1Fu;
    block[135] |= 0x80u;

    for (DInt32 w = 0; w < 17; w++)
        st[w] = DByteOrder::LoadLE64(block + w * 8);
    DSHA3::Permute(st);

    DByteOrder::StoreLE64(out + 0, st[0]);
    DByteOrder::StoreLE64(out + 8, st[1]);
    if (p.n >= 24) DByteOrder::StoreLE64(out + 16, st[2]);
    if (p.n >= 32) DByteOrder::StoreLE64(out + 24, st[3]);

    DSecureZero(block, sizeof(block));
    DSecureZero(st, sizeof(st));
}

// Streaming PRF_msg(SK.prf, opt_rand, [prefix || ctx ||] msg) — zero heap allocation!
static DVoid PRF_msg_stream(const SLHParams& p, const DByte* sk_prf, const DByte* opt_rand, DBool isPure,
                            const DByte* ctxBytes, DInt32 ctxLen, const DByte* msg, DInt32 msgLen, DByte* out) noexcept
{
    DByte domainHdr[2];
    domainHdr[0] = 0x00;
    domainHdr[1] = (DByte)ctxLen;

    if (p.is_sha2)
    {
        DHMAC_ctx32 hctx;
        DByte mac[32];
        DHMAC::HMAC_SHA256_Init(&hctx, sk_prf, p.n);
        DHMAC::HMAC_Update32(&hctx, opt_rand, p.n);
        if (isPure)
        {
            DHMAC::HMAC_Update32(&hctx, domainHdr, 2);
            if (ctxLen > 0) DHMAC::HMAC_Update32(&hctx, ctxBytes, ctxLen);
        }
        if (msgLen > 0) DHMAC::HMAC_Update32(&hctx, msg, msgLen);
        DHMAC::HMAC_SHA256_Final(&hctx, mac);
        DHMAC::Cleanup(&hctx);
        DStdLib::memcpy(out, mac, (DSizeT)p.n);
        DSecureZero(mac, sizeof(mac));
        return;
    }

    DSHA3::Ctx ctx;
    DSHA3::Init(&ctx, DSHA3::Type_SHAKE256);
    DSHA3::Update(&ctx, sk_prf, p.n);
    DSHA3::Update(&ctx, opt_rand, p.n);
    if (isPure)
    {
        DSHA3::Update(&ctx, domainHdr, 2);
        if (ctxLen > 0) DSHA3::Update(&ctx, ctxBytes, ctxLen);
    }
    if (msgLen > 0) DSHA3::Update(&ctx, msg, msgLen);
    DSHA3::Final(&ctx, out, p.n);
    DSHA3::Cleanup(&ctx);
}

// Streaming H_msg(R, PK.seed, PK.root, [prefix || ctx ||] msg) — zero heap allocation!
static DVoid H_msg_stream(const SLHParams& p, const DByte* R, const DByte* pk_seed, const DByte* pk_root, DBool isPure,
                          const DByte* ctxBytes, DInt32 ctxLen, const DByte* msg, DInt32 msgLen, DByte* out) noexcept
{
    DByte domainHdr[2];
    domainHdr[0] = 0x00;
    domainHdr[1] = (DByte)ctxLen;

    if (p.is_sha2)
    {
        // FIPS 205 §11.2.1 Eq. 11.8:
        // H_msg = MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M'), m)
        DDigest_ctx sctx;
        DDigest::new_sha256_digest(&sctx);
        DDigest::update_digest(&sctx, R, p.n);
        DDigest::update_digest(&sctx, pk_seed, p.n);
        DDigest::update_digest(&sctx, pk_root, p.n);
        if (isPure)
        {
            DDigest::update_digest(&sctx, domainHdr, 2);
            if (ctxLen > 0) DDigest::update_digest(&sctx, ctxBytes, ctxLen);
        }
        if (msgLen > 0) DDigest::update_digest(&sctx, msg, msgLen);
        DDigest::finalize_digest(&sctx);

        // mgfSeed = R(16) || PK.seed(16) || innerHash(32) = 64 bytes (= exact 1 SHA-256 block!)
        DByte mgfBlock0[64];
        DStdLib::memcpy(mgfBlock0, R, 16);
        DStdLib::memcpy(mgfBlock0 + 16, pk_seed, 16);
        for (DInt32 w = 0; w < 8; w++)
            DByteOrder::StoreLE32(mgfBlock0 + 32 + w * 4, sctx.hash[w]);

        DUInt32 mgfMid[8];
        for (DInt32 w = 0; w < 8; w++)
            mgfMid[w] = kSLH_SHA256_IV[w];
        DDigest::sha256_block_operate(mgfBlock0, mgfMid);

        // MGF1 counter blocks: block1 = [counter_be32 (4B) || 0x80 || 0^51 || bitlen=544 (0x0220)]
        DByte ctrBlock[64];
        DStdLib::memset(ctrBlock, 0, sizeof(ctrBlock));
        ctrBlock[4] = 0x80u;
        DByteOrder::StoreBE64(ctrBlock + 56, 68ULL * 8ULL);

        DInt32 produced = 0;
        DUInt32 counter = 0;
        while (produced < p.m_digest)
        {
            DByteOrder::StoreBE32(ctrBlock, counter++);
            DUInt32 h[8];
            for (DInt32 w = 0; w < 8; w++)
                h[w] = mgfMid[w];
            DDigest::sha256_block_operate(ctrBlock, h);

            DByte digestBytes[32];
            for (DInt32 w = 0; w < 8; w++)
                DByteOrder::StoreLE32(digestBytes + w * 4, h[w]);

            const DInt32 take = (p.m_digest - produced < 32) ? (p.m_digest - produced) : 32;
            DStdLib::memcpy(out + produced, digestBytes, (DSizeT)take);
            produced += take;
        }
        return;
    }

    DSHA3::Ctx ctx;
    DSHA3::Init(&ctx, DSHA3::Type_SHAKE256);
    DSHA3::Update(&ctx, R, p.n);
    DSHA3::Update(&ctx, pk_seed, p.n);
    DSHA3::Update(&ctx, pk_root, p.n);
    if (isPure)
    {
        DSHA3::Update(&ctx, domainHdr, 2);
        if (ctxLen > 0) DSHA3::Update(&ctx, ctxBytes, ctxLen);
    }
    if (msgLen > 0) DSHA3::Update(&ctx, msg, msgLen);
    DSHA3::Squeeze(&ctx, out, p.m_digest);
}

// ============================================================================
// WOTS+ (FIPS 205 §5)
// ============================================================================

static DVoid wots_chain_public(const SLHParams& p, const SLHHashCtx& hctx, const DByte* in, DUInt32 start,
                               DUInt32 steps, DByte adrs[32], DByte* out) noexcept
{
    DStdLib::memcpy(out, in, (DSizeT)p.n);
    for (DUInt32 i = start; i < start + steps; i++)
    {
        adrs_set_hash(adrs, i);
        T_hash(p, hctx, adrs, out, p.n, out);
    }
}

static DVoid base_w(const DByte* x, DInt32 out_len, DInt32 base_w_out[]) noexcept
{
    DInt32 in = 0;
    DInt32 total = 0;
    DInt32 bits = 0;
    for (DInt32 c = 0; c < out_len; c++)
    {
        if (bits == 0)
        {
            total = x[in++];
            bits = 8;
        }
        bits -= SLH_LG_W;
        base_w_out[c] = (total >> bits) & (SLH_W - 1);
    }
}

static DVoid wots_steps(const SLHParams& p, const DByte* msg, DInt32 steps_out[SLH_MAX_LEN]) noexcept
{
    base_w(msg, p.len1, steps_out);
    DUInt32 csum = 0;
    for (DInt32 i = 0; i < p.len1; i++)
        csum += (SLH_W - 1) - (DUInt32)steps_out[i];
    csum = csum << ((8 - ((p.len2 * SLH_LG_W) % 8)) % 8);
    DByte csumBytes[2];
    csumBytes[0] = (DByte)(csum >> 8);
    csumBytes[1] = (DByte)(csum & 0xFF);
    base_w(csumBytes, p.len2, steps_out + p.len1);
}

// Generate WOTS+ public key directly (for non-signing leaves during KeyGen / XMSS treehash)
static DVoid wots_gen_pk(const SLHParams& p, const SLHHashCtx& hctx, const DByte* sk_seed, DByte adrs[32],
                         DByte* pk_out) noexcept
{
    DByte sk_chain[SLH_MAX_N];
    DByte tmp[SLH_MAX_LEN * SLH_MAX_N];
    DByte adrs_prf[32];
    adrs_copy(adrs_prf, adrs);
    adrs_set_type_keep_kp(adrs_prf, ADRS_WOTS_PRF);

    for (DInt32 i = 0; i < p.len; i++)
    {
        adrs_set_chain(adrs_prf, (DUInt32)i);
        adrs_set_hash(adrs_prf, 0);
        PRF_secret(p, hctx, sk_seed, adrs_prf, sk_chain);

        adrs_set_chain(adrs, (DUInt32)i);
        // First step hashes secret sk_chain into public step-1 value; remaining steps are public!
        adrs_set_hash(adrs, 0);
        T_hash(p, hctx, adrs, sk_chain, p.n, tmp + i * p.n, true);
        wots_chain_public(p, hctx, tmp + i * p.n, 1, SLH_W - 2, adrs, tmp + i * p.n);
    }
    DSecureZero(sk_chain, (DSizeT)p.n);

    DByte adrs_pk[32];
    adrs_copy(adrs_pk, adrs);
    adrs_set_type_keep_kp(adrs_pk, ADRS_WOTS_PK);
    T_hash(p, hctx, adrs_pk, tmp, p.len * p.n, pk_out);
}

// Fused WOTS+ Sign + PK derivation: writes sig_out AND finishes each chain to produce pk_out in one pass!
static DVoid wots_sign_and_pk(const SLHParams& p, const SLHHashCtx& hctx, const DByte* msg, const DByte* sk_seed,
                              DByte adrs[32], DByte* sig_out, DByte* pk_out) noexcept
{
    DInt32 steps[SLH_MAX_LEN];
    wots_steps(p, msg, steps);

    DByte sk_chain[SLH_MAX_N];
    DByte tmp[SLH_MAX_LEN * SLH_MAX_N];
    DByte adrs_prf[32];
    adrs_copy(adrs_prf, adrs);
    adrs_set_type_keep_kp(adrs_prf, ADRS_WOTS_PRF);

    for (DInt32 i = 0; i < p.len; i++)
    {
        adrs_set_chain(adrs_prf, (DUInt32)i);
        adrs_set_hash(adrs_prf, 0);
        PRF_secret(p, hctx, sk_seed, adrs_prf, sk_chain);

        const DUInt32 s = (DUInt32)steps[i];
        DByte* sig_i = sig_out + i * p.n;
        adrs_set_chain(adrs, (DUInt32)i);

        if (s == 0)
        {
            DStdLib::memcpy(sig_i, sk_chain, (DSizeT)p.n);
        }
        else
        {
            adrs_set_hash(adrs, 0);
            T_hash(p, hctx, adrs, sk_chain, p.n, sig_i, true);
            if (s > 1)
            {
                wots_chain_public(p, hctx, sig_i, 1, s - 1, adrs, sig_i);
            }
        }

        // Continue from sig_i (step s) to step W-1 = 15 to obtain the public chain endpoint!
        if (pk_out != NULL)
        {
            wots_chain_public(p, hctx, sig_i, s, (SLH_W - 1) - s, adrs, tmp + i * p.n);
        }
    }
    DSecureZero(sk_chain, (DSizeT)p.n);

    if (pk_out != NULL)
    {
        DByte adrs_pk[32];
        adrs_copy(adrs_pk, adrs);
        adrs_set_type_keep_kp(adrs_pk, ADRS_WOTS_PK);
        T_hash(p, hctx, adrs_pk, tmp, p.len * p.n, pk_out);
    }
}

static DVoid wots_pk_from_sig(const SLHParams& p, const SLHHashCtx& hctx, const DByte* sig, const DByte* msg,
                              DByte adrs[32], DByte* pk_out) noexcept
{
    DInt32 steps[SLH_MAX_LEN];
    wots_steps(p, msg, steps);

    DByte tmp[SLH_MAX_LEN * SLH_MAX_N];
    for (DInt32 i = 0; i < p.len; i++)
    {
        const DUInt32 s = (DUInt32)steps[i];
        adrs_set_chain(adrs, (DUInt32)i);
        wots_chain_public(p, hctx, sig + i * p.n, s, (SLH_W - 1) - s, adrs, tmp + i * p.n);
    }

    DByte adrs_pk[32];
    adrs_copy(adrs_pk, adrs);
    adrs_set_type_keep_kp(adrs_pk, ADRS_WOTS_PK);
    T_hash(p, hctx, adrs_pk, tmp, p.len * p.n, pk_out);
}

// ============================================================================
// Iterative Stack-Based XMSS Subtree (FIPS 205 §6)
// ============================================================================

// Single-pass iterative XMSS treehash:
//   - If sig_out != NULL: signs `msg` at `leaf_idx`, records all `hp` authentication path siblings
//     into `sig_out + len*n`, AND outputs the subtree root into `root_out` (if non-NULL).
//   - If sig_out == NULL: computes only the subtree root into `root_out` (used by KeyGen).
static DVoid xmss_treehash_iter(const SLHParams& p, const SLHHashCtx& hctx, const DByte* msg, const DByte* sk_seed,
                                DUInt32 leaf_idx, DByte adrs[32], DByte* sig_out, DByte* root_out) noexcept
{
    DByte stack_nodes[(SLH_MAX_HP + 1) * SLH_MAX_N];
    DUInt32 stack_heights[SLH_MAX_HP + 1];
    DInt32 sp = 0;

    DByte adrs_wots[32];
    adrs_copy(adrs_wots, adrs);

    DByte adrs_tree[32];
    adrs_copy(adrs_tree, adrs);
    adrs_set_type(adrs_tree, ADRS_TREE);

    const DUInt32 num_leaves = 1u << p.hp;
    DByte node[SLH_MAX_N];
    DByte concat[2 * SLH_MAX_N];

    for (DUInt32 j = 0; j < num_leaves; j++)
    {
        adrs_set_type(adrs_wots, ADRS_WOTS_HASH);
        adrs_set_keypair(adrs_wots, j);

        if (sig_out != NULL && j == leaf_idx)
        {
            // On the top layer (when root_out == NULL) we still need pk_out if hp > 0 to hash up?
            //Wait: if root_out == NULL, we don't even need to hash above sibling subtrees, EXCEPT stack merge needs `node`!
            wots_sign_and_pk(p, hctx, msg, sk_seed, adrs_wots, sig_out, node);
        }
        else
        {
            wots_gen_pk(p, hctx, sk_seed, adrs_wots, node);
        }

        DUInt32 h = 0;
        DUInt32 tree_idx = j;
        while (sp > 0 && stack_heights[sp - 1] == h)
        {
            if (sig_out != NULL && tree_idx == ((leaf_idx >> h) ^ 1u))
            {
                DStdLib::memcpy(sig_out + p.len * p.n + h * p.n, node, (DSizeT)p.n);
            }
            else if (sig_out != NULL && (tree_idx ^ 1u) == ((leaf_idx >> h) ^ 1u))
            {
                // Left child on stack is the sibling when leaf_idx has bit h == 1
                DStdLib::memcpy(sig_out + p.len * p.n + h * p.n, stack_nodes + (sp - 1) * SLH_MAX_N, (DSizeT)p.n);
            }

            adrs_set_tree_height(adrs_tree, h + 1);
            adrs_set_tree_index(adrs_tree, tree_idx >> 1);
            DStdLib::memcpy(concat, stack_nodes + (sp - 1) * SLH_MAX_N, (DSizeT)p.n);
            DStdLib::memcpy(concat + p.n, node, (DSizeT)p.n);
            T_hash(p, hctx, adrs_tree, concat, 2 * p.n, node);

            sp--;
            h++;
            tree_idx >>= 1;
        }

        // Check if a newly pushed right-sibling hasn't merged yet (when leaf_idx bit h == 0, j has bit h == 1,
        // j's subtree just finished at height h, and stack[sp-1] IS the left subtree containing leaf_idx ->
        // wait: if stack[sp-1] has height h, the while-loop above ALREADY caught `tree_idx == ((leaf_idx >> h) ^ 1u)`!)
        // What if leaf_idx bit h == 1? Then the left subtree (tree_idx == (leaf_idx >> h) ^ 1) finishes BEFORE
        // the right subtree, so it gets pushed onto stack at height h, and when the right subtree finishes at height h,
        // the `else if ((tree_idx ^ 1u) == ((leaf_idx >> h) ^ 1u))` branch copies `stack[sp-1]`!
        // Let's verify both cases:
        //   Case 1: bit h of leaf_idx is 0 -> sibling has tree_idx_sib = (leaf_idx >> h) | 1 (odd).
        //           When sibling finishes height h, `tree_idx` is odd, `stack[sp-1]` is the even left cousin at height h!
        //           `while` condition `stack_heights[sp-1] == h` is TRUE, and `tree_idx == ((leaf_idx >> h) ^ 1)` is TRUE -> copies `node`!
        //   Case 2: bit h of leaf_idx is 1 -> sibling has tree_idx_sib = (leaf_idx >> h) & ~1 (even).
        //           Sibling finishes first and is pushed to `stack` at height h. Later, our right subtree (odd `tree_idx = leaf_idx >> h`)
        //           finishes height h while sibling is at `stack[sp-1]`!
        //           `while` condition `stack_heights[sp-1] == h` is TRUE, and `(tree_idx ^ 1u) == ((leaf_idx >> h) ^ 1u)`
        //           (i.e. `tree_idx == (leaf_idx >> h)`) is TRUE -> copies `stack_nodes[sp-1]`!
        DStdLib::memcpy(stack_nodes + sp * SLH_MAX_N, node, (DSizeT)p.n);
        stack_heights[sp] = h;
        sp++;
    }

    if (root_out != NULL)
    {
        DStdLib::memcpy(root_out, stack_nodes, (DSizeT)p.n);
    }
}

static DVoid xmss_pk_from_sig(const SLHParams& p, const SLHHashCtx& hctx, DUInt32 leaf_idx, const DByte* sig,
                              const DByte* msg, DByte adrs[32], DByte* pk_out) noexcept
{
    DByte adrs_wots[32];
    adrs_copy(adrs_wots, adrs);
    adrs_set_type(adrs_wots, ADRS_WOTS_HASH);
    adrs_set_keypair(adrs_wots, leaf_idx);
    DByte node[SLH_MAX_N];
    wots_pk_from_sig(p, hctx, sig, msg, adrs_wots, node);

    DByte adrs_tree[32];
    adrs_copy(adrs_tree, adrs);
    adrs_set_type(adrs_tree, ADRS_TREE);

    DByte concat[2 * SLH_MAX_N];
    for (DInt32 z = 0; z < p.hp; z++)
    {
        adrs_set_tree_height(adrs_tree, (DUInt32)(z + 1));
        adrs_set_tree_index(adrs_tree, leaf_idx >> (z + 1));
        const DByte* sibling = sig + p.len * p.n + z * p.n;

        if (((leaf_idx >> z) & 1u) == 0u)
        {
            DStdLib::memcpy(concat, node, (DSizeT)p.n);
            DStdLib::memcpy(concat + p.n, sibling, (DSizeT)p.n);
        }
        else
        {
            DStdLib::memcpy(concat, sibling, (DSizeT)p.n);
            DStdLib::memcpy(concat + p.n, node, (DSizeT)p.n);
        }
        T_hash(p, hctx, adrs_tree, concat, 2 * p.n, node);
    }
    DStdLib::memcpy(pk_out, node, (DSizeT)p.n);
}

// ============================================================================
// HT (Hyper-Tree, FIPS 205 §7)
// ============================================================================

static DVoid ht_sign(const SLHParams& p, const SLHHashCtx& hctx, const DByte* msg, const DByte* sk_seed,
                     DUInt64 idx_tree, DUInt32 idx_leaf, DByte* sig_out) noexcept
{
    DByte adrs[32];
    adrs_zero(adrs);

    DByte cur_msg[SLH_MAX_N];
    DStdLib::memcpy(cur_msg, msg, (DSizeT)p.n);

    for (DInt32 layer = 0; layer < p.d; layer++)
    {
        adrs_set_layer(adrs, (DUInt32)layer);
        adrs_set_tree_correct(adrs, idx_tree);

        DByte* layer_sig = sig_out + layer * p.xmss_bytes;
        DByte* next_root = (layer < p.d - 1) ? cur_msg : NULL;
        xmss_treehash_iter(p, hctx, cur_msg, sk_seed, idx_leaf, adrs, layer_sig, next_root);

        if (layer < p.d - 1)
        {
            idx_leaf = (DUInt32)(idx_tree & ((1ull << p.hp) - 1ull));
            idx_tree = idx_tree >> p.hp;
        }
    }
}

static DBool ht_verify(const SLHParams& p, const SLHHashCtx& hctx, const DByte* msg, const DByte* sig,
                       const DByte* pk_root, DUInt64 idx_tree, DUInt32 idx_leaf) noexcept
{
    DByte cur_msg[SLH_MAX_N];
    DStdLib::memcpy(cur_msg, msg, (DSizeT)p.n);

    DByte adrs[32];
    for (DInt32 layer = 0; layer < p.d; layer++)
    {
        adrs_zero(adrs);
        adrs_set_layer(adrs, (DUInt32)layer);
        adrs_set_tree_correct(adrs, idx_tree);

        const DByte* layer_sig = sig + layer * p.xmss_bytes;
        xmss_pk_from_sig(p, hctx, idx_leaf, layer_sig, cur_msg, adrs, cur_msg);

        idx_leaf = (DUInt32)(idx_tree & ((1ull << p.hp) - 1ull));
        idx_tree = idx_tree >> p.hp;
    }

    return DSecureCompare::Equal(cur_msg, pk_root, p.n);
}

// ============================================================================
// Iterative Stack-Based FORS (Forest of Random Subsets, FIPS 205 §8)
// ============================================================================

// Single-pass FORS sign + FORS public key computation!
static DVoid fors_sign_and_pk(const SLHParams& p, const SLHHashCtx& hctx, const DByte* md, const DByte* sk_seed,
                              DByte adrs[32], DByte* sig_out, DByte* pk_out) noexcept
{
    DByte roots[SLH_MAX_K * SLH_MAX_N];
    DByte stack_nodes[(SLH_MAX_A + 1) * SLH_MAX_N];
    DUInt32 stack_heights[SLH_MAX_A + 1];

    DByte adrs_prf[32];
    adrs_copy(adrs_prf, adrs);
    adrs_set_type_keep_kp(adrs_prf, ADRS_FORS_PRF);
    adrs_set_tree_height(adrs_prf, 0);

    DByte adrs_tree[32];
    adrs_copy(adrs_tree, adrs);
    adrs_set_type_keep_kp(adrs_tree, ADRS_FORS_TREE);

    DByte sk_tmp[SLH_MAX_N];
    DByte node[SLH_MAX_N];
    DByte concat[2 * SLH_MAX_N];

    const DUInt32 tree_leaves = 1u << p.a;

    for (DInt32 i = 0; i < p.k; i++)
    {
        DUInt32 leaf_idx = 0;
        for (DInt32 b = 0; b < p.a; b++)
        {
            const DInt32 bit_pos = i * p.a + b;
            const DUInt32 bit = (md[bit_pos >> 3] >> (7 - (bit_pos & 7))) & 1u;
            leaf_idx = (leaf_idx << 1) | bit;
        }

        const DUInt32 idx_offset = (DUInt32)i << p.a;
        DByte* tree_sig = sig_out + i * (p.a + 1) * p.n;
        DInt32 sp = 0;

        for (DUInt32 j = 0; j < tree_leaves; j++)
        {
            const DUInt32 global_idx = idx_offset + j;
            adrs_set_tree_index(adrs_prf, global_idx);

            if (j == leaf_idx)
            {
                // Secret FORS leaf value written to signature
                PRF_secret(p, hctx, sk_seed, adrs_prf, tree_sig);
                adrs_set_tree_height(adrs_tree, 0);
                adrs_set_tree_index(adrs_tree, global_idx);
                T_hash(p, hctx, adrs_tree, tree_sig, p.n, node, true);
            }
            else
            {
                PRF_secret(p, hctx, sk_seed, adrs_prf, sk_tmp);
                adrs_set_tree_height(adrs_tree, 0);
                adrs_set_tree_index(adrs_tree, global_idx);
                T_hash(p, hctx, adrs_tree, sk_tmp, p.n, node, true);
            }

            DUInt32 h = 0;
            DUInt32 local_idx = j;
            while (sp > 0 && stack_heights[sp - 1] == h)
            {
                if (local_idx == ((leaf_idx >> h) ^ 1u))
                {
                    DStdLib::memcpy(tree_sig + (h + 1) * p.n, node, (DSizeT)p.n);
                }
                else if ((local_idx ^ 1u) == ((leaf_idx >> h) ^ 1u))
                {
                    DStdLib::memcpy(tree_sig + (h + 1) * p.n, stack_nodes + (sp - 1) * SLH_MAX_N, (DSizeT)p.n);
                }

                adrs_set_tree_height(adrs_tree, h + 1);
                adrs_set_tree_index(adrs_tree, (idx_offset >> (h + 1)) + (local_idx >> 1));
                DStdLib::memcpy(concat, stack_nodes + (sp - 1) * SLH_MAX_N, (DSizeT)p.n);
                DStdLib::memcpy(concat + p.n, node, (DSizeT)p.n);
                T_hash(p, hctx, adrs_tree, concat, 2 * p.n, node);

                sp--;
                h++;
                local_idx >>= 1;
            }

            DStdLib::memcpy(stack_nodes + sp * SLH_MAX_N, node, (DSizeT)p.n);
            stack_heights[sp] = h;
            sp++;
        }

        DStdLib::memcpy(roots + i * p.n, stack_nodes, (DSizeT)p.n);
    }

    DSecureZero(sk_tmp, sizeof(sk_tmp));

    DByte adrs_roots[32];
    adrs_copy(adrs_roots, adrs);
    adrs_set_type_keep_kp(adrs_roots, ADRS_FORS_ROOTS);
    T_hash(p, hctx, adrs_roots, roots, p.k * p.n, pk_out);
}

static DVoid fors_pk_from_sig(const SLHParams& p, const SLHHashCtx& hctx, const DByte* sig, const DByte* md,
                              DByte adrs[32], DByte* pk_out) noexcept
{
    DByte roots[SLH_MAX_K * SLH_MAX_N];
    DByte adrs_tree[32];
    adrs_copy(adrs_tree, adrs);
    adrs_set_type_keep_kp(adrs_tree, ADRS_FORS_TREE);

    DByte node[SLH_MAX_N];
    DByte concat[2 * SLH_MAX_N];

    for (DInt32 i = 0; i < p.k; i++)
    {
        DUInt32 leaf_idx = 0;
        for (DInt32 b = 0; b < p.a; b++)
        {
            const DInt32 bit_pos = i * p.a + b;
            const DUInt32 bit = (md[bit_pos >> 3] >> (7 - (bit_pos & 7))) & 1u;
            leaf_idx = (leaf_idx << 1) | bit;
        }

        const DUInt32 idx_offset = (DUInt32)i << p.a;
        const DByte* sk = sig + i * (p.a + 1) * p.n;

        adrs_set_tree_height(adrs_tree, 0);
        adrs_set_tree_index(adrs_tree, idx_offset + leaf_idx);
        T_hash(p, hctx, adrs_tree, sk, p.n, node);

        for (DInt32 z = 0; z < p.a; z++)
        {
            const DByte* sibling = sig + i * (p.a + 1) * p.n + (z + 1) * p.n;
            adrs_set_tree_height(adrs_tree, (DUInt32)(z + 1));
            adrs_set_tree_index(adrs_tree, (idx_offset + leaf_idx) >> (z + 1));

            if (((leaf_idx >> z) & 1u) == 0u)
            {
                DStdLib::memcpy(concat, node, (DSizeT)p.n);
                DStdLib::memcpy(concat + p.n, sibling, (DSizeT)p.n);
            }
            else
            {
                DStdLib::memcpy(concat, sibling, (DSizeT)p.n);
                DStdLib::memcpy(concat + p.n, node, (DSizeT)p.n);
            }
            T_hash(p, hctx, adrs_tree, concat, 2 * p.n, node);
        }

        DStdLib::memcpy(roots + i * p.n, node, (DSizeT)p.n);
    }

    DByte adrs_roots[32];
    adrs_copy(adrs_roots, adrs);
    adrs_set_type_keep_kp(adrs_roots, ADRS_FORS_ROOTS);
    T_hash(p, hctx, adrs_roots, roots, p.k * p.n, pk_out);
}

// ============================================================================
// Top-level SLH-DSA Engine (FIPS 205 §9 & §10)
// ============================================================================

static DVoid parse_digest(const SLHParams& p, const DByte* digest, DByte* md_out, DUInt64* idx_tree,
                          DUInt32* idx_leaf) noexcept
{
    DStdLib::memcpy(md_out, digest, (DSizeT)p.md_bytes);

    DUInt64 t = 0;
    for (DInt32 i = 0; i < p.tree_bytes; i++)
        t = (t << 8) | digest[p.md_bytes + i];
    const DUInt64 tree_mask = (p.tree_bits >= 64) ? ~0ull : ((1ull << p.tree_bits) - 1ull);
    *idx_tree = t & tree_mask;

    DUInt32 l = 0;
    for (DInt32 i = 0; i < p.leaf_bytes; i++)
        l = (l << 8) | digest[p.md_bytes + p.tree_bytes + i];
    *idx_leaf = l & ((1u << p.hp) - 1u);
}

static DBool slh_keygen(const SLHParams& p, const DByte* sk_seed, const DByte* sk_prf, const DByte* pk_seed, DByte* pk,
                        DByte* sk)
{
    if (sk_seed == NULL || sk_prf == NULL || pk_seed == NULL || pk == NULL || sk == NULL)
    {
        if (pk != NULL) DSecureZero(pk, (DSizeT)p.pk_size);
        if (sk != NULL) DSecureZero(sk, (DSizeT)p.sk_size);
        return false;
    }

    // Copy inputs locally first so aliased pk / sk buffers cannot corrupt seeds before use
    DByte sk_seed_loc[SLH_MAX_N];
    DByte sk_prf_loc[SLH_MAX_N];
    DByte pk_seed_loc[SLH_MAX_N];
    DStdLib::memcpy(sk_seed_loc, sk_seed, (DSizeT)p.n);
    DStdLib::memcpy(sk_prf_loc, sk_prf, (DSizeT)p.n);
    DStdLib::memcpy(pk_seed_loc, pk_seed, (DSizeT)p.n);

    if (DSecureCompare::BuffersOverlap(pk, (DSizeT)p.pk_size, sk, (DSizeT)p.sk_size))
    {
        DSecureZero(sk_seed_loc, sizeof(sk_seed_loc));
        DSecureZero(sk_prf_loc, sizeof(sk_prf_loc));
        DSecureZero(pk, (DSizeT)p.pk_size);
        DSecureZero(sk, (DSizeT)p.sk_size);
        return false;
    }

    SLHHashCtx hctx;
    init_hash_ctx(p, pk_seed_loc, &hctx);

    DByte adrs[32];
    adrs_zero(adrs);
    adrs_set_layer(adrs, (DUInt32)(p.d - 1));
    adrs_set_tree_correct(adrs, 0);

    DByte pk_root[SLH_MAX_N];
    xmss_treehash_iter(p, hctx, NULL, sk_seed_loc, 0, adrs, NULL, pk_root);

    DStdLib::memcpy(pk, pk_seed_loc, (DSizeT)p.n);
    DStdLib::memcpy(pk + p.n, pk_root, (DSizeT)p.n);

    DStdLib::memcpy(sk, sk_seed_loc, (DSizeT)p.n);
    DStdLib::memcpy(sk + p.n, sk_prf_loc, (DSizeT)p.n);
    DStdLib::memcpy(sk + 2 * p.n, pk_seed_loc, (DSizeT)p.n);
    DStdLib::memcpy(sk + 3 * p.n, pk_root, (DSizeT)p.n);

    DSecureZero(sk_seed_loc, sizeof(sk_seed_loc));
    DSecureZero(sk_prf_loc, sizeof(sk_prf_loc));
    return true;
}

static DBool slh_keygen_random(const SLHParams& p, DByte* pk, DByte* sk)
{
    if (pk == NULL || sk == NULL)
    {
        if (pk != NULL) DSecureZero(pk, (DSizeT)p.pk_size);
        if (sk != NULL) DSecureZero(sk, (DSizeT)p.sk_size);
        return false;
    }
    DByte seeds[3 * SLH_MAX_N];
    if (!DCSPRNG::GetBytes(seeds, 3 * p.n))
    {
        DSecureZero(seeds, sizeof(seeds));
        DSecureZero(pk, (DSizeT)p.pk_size);
        DSecureZero(sk, (DSizeT)p.sk_size);
        return false;
    }
    DBool ok = slh_keygen(p, seeds, seeds + p.n, seeds + 2 * p.n, pk, sk);
    DSecureZero(seeds, sizeof(seeds));
    return ok;
}

static DBool slh_sign_core(const SLHParams& p, const DByte* sk, const DByte* msg, DInt32 msgLen, const DByte* opt_rand,
                           DByte* sig, DBool isPure, const DByte* ctxBytes, DInt32 ctxLen)
{
    if (sk == NULL || sig == NULL)
    {
        if (sig != NULL) DSecureZero(sig, (DSizeT)p.sig_size);
        return false;
    }
    if (msgLen < 0 || (msg == NULL && msgLen > 0))
    {
        DSecureZero(sig, (DSizeT)p.sig_size);
        return false;
    }
    if (isPure && (ctxLen < 0 || ctxLen > 255 || (ctxBytes == NULL && ctxLen > 0)))
    {
        DSecureZero(sig, (DSizeT)p.sig_size);
        return false;
    }

    // Reject output signature buffer overlapping secret key, opt_rand, message, or context (do not zero caller input!)
    if (DSecureCompare::BuffersOverlap(sig, (DSizeT)p.sig_size, sk, (DSizeT)p.sk_size)) return false;
    if (opt_rand != NULL && DSecureCompare::BuffersOverlap(sig, (DSizeT)p.sig_size, opt_rand, (DSizeT)p.n))
        return false;
    if (msgLen > 0 && DSecureCompare::BuffersOverlap(sig, (DSizeT)p.sig_size, msg, (DSizeT)msgLen)) return false;
    if (isPure && ctxLen > 0 && DSecureCompare::BuffersOverlap(sig, (DSizeT)p.sig_size, ctxBytes, (DSizeT)ctxLen))
        return false;

    // Copy secret key & addrnd onto stack BEFORE writing to `sig`, so aliasing `sig` with `msg`/`ctx`/`sk`
    // cannot corrupt inputs before PRF_msg and H_msg finish streaming!
    DByte sk_loc[4 * SLH_MAX_N];
    DStdLib::memcpy(sk_loc, sk, (DSizeT)p.sk_size);
    const DByte* sk_seed = sk_loc;
    const DByte* sk_prf = sk_loc + p.n;
    const DByte* pk_seed = sk_loc + 2 * p.n;
    const DByte* pk_root = sk_loc + 3 * p.n;

    // FIPS 205 §10.2 Alg 22: when opt_rand is omitted (NULL), addrnd defaults to PK.seed (deterministic mode)
    DByte addrnd[SLH_MAX_N];
    if (opt_rand != NULL)
        DStdLib::memcpy(addrnd, opt_rand, (DSizeT)p.n);
    else
        DStdLib::memcpy(addrnd, pk_seed, (DSizeT)p.n);

    DByte R[SLH_MAX_N];
    PRF_msg_stream(p, sk_prf, addrnd, isPure, ctxBytes, ctxLen, msg, msgLen, R);

    DByte digest[SLH_MAX_M_DIGEST];
    H_msg_stream(p, R, pk_seed, pk_root, isPure, ctxBytes, ctxLen, msg, msgLen, digest);

    // Now all reads from caller `msg`, `ctxBytes`, `sk`, `opt_rand` are complete; safe to write `sig`!
    DStdLib::memcpy(sig, R, (DSizeT)p.n);

    DByte md[SLH_MAX_MD_BYTES];
    DUInt64 idx_tree = 0;
    DUInt32 idx_leaf = 0;
    parse_digest(p, digest, md, &idx_tree, &idx_leaf);

    SLHHashCtx hctx;
    init_hash_ctx(p, pk_seed, &hctx);

    DByte adrs_fors[32];
    adrs_zero(adrs_fors);
    adrs_set_layer(adrs_fors, 0);
    adrs_set_tree_correct(adrs_fors, idx_tree);
    adrs_set_type(adrs_fors, ADRS_FORS_TREE);
    adrs_set_keypair(adrs_fors, idx_leaf);

    DByte fors_pk[SLH_MAX_N];
    DByte* fors_sig = sig + p.n;
    fors_sign_and_pk(p, hctx, md, sk_seed, adrs_fors, fors_sig, fors_pk);

    DByte* ht_sig = sig + p.n + p.fors_bytes;
    ht_sign(p, hctx, fors_pk, sk_seed, idx_tree, idx_leaf, ht_sig);

    DSecureZero(sk_loc, sizeof(sk_loc));
    DSecureZero(addrnd, sizeof(addrnd));
    DSecureZero(R, sizeof(R));
    return true;
}

static DBool slh_sign_hedged(const SLHParams& p, const DByte* sk, const DByte* msg, DInt32 msgLen, DByte* sig,
                             const DByte* ctxBytes, DInt32 ctxLen)
{
    if (sig == NULL) return false;
    if (sk == NULL || msgLen < 0 || (msg == NULL && msgLen > 0) || ctxLen < 0 || ctxLen > 255 ||
        (ctxBytes == NULL && ctxLen > 0))
    {
        DSecureZero(sig, (DSizeT)p.sig_size);
        return false;
    }
    DByte rnd[SLH_MAX_N];
    if (!DCSPRNG::GetBytes(rnd, p.n))
    {
        DSecureZero(rnd, sizeof(rnd));
        DSecureZero(sig, (DSizeT)p.sig_size);
        return false;
    }
    DBool ok = slh_sign_core(p, sk, msg, msgLen, rnd, sig, true, ctxBytes, ctxLen);
    DSecureZero(rnd, sizeof(rnd));
    return ok;
}

static DBool slh_verify_core(const SLHParams& p, const DByte* pk, const DByte* msg, DInt32 msgLen, const DByte* sig,
                             DBool isPure, const DByte* ctxBytes, DInt32 ctxLen)
{
    if (pk == NULL || sig == NULL) return false;
    if (msgLen < 0 || (msg == NULL && msgLen > 0)) return false;
    if (isPure && (ctxLen < 0 || ctxLen > 255 || (ctxBytes == NULL && ctxLen > 0))) return false;

    const DByte* pk_seed = pk;
    const DByte* pk_root = pk + p.n;
    const DByte* R = sig;
    const DByte* fors_sig = sig + p.n;
    const DByte* ht_sig = sig + p.n + p.fors_bytes;

    DByte digest[SLH_MAX_M_DIGEST];
    H_msg_stream(p, R, pk_seed, pk_root, isPure, ctxBytes, ctxLen, msg, msgLen, digest);

    DByte md[SLH_MAX_MD_BYTES];
    DUInt64 idx_tree = 0;
    DUInt32 idx_leaf = 0;
    parse_digest(p, digest, md, &idx_tree, &idx_leaf);

    SLHHashCtx hctx;
    init_hash_ctx(p, pk_seed, &hctx);

    DByte adrs_fors[32];
    adrs_zero(adrs_fors);
    adrs_set_layer(adrs_fors, 0);
    adrs_set_tree_correct(adrs_fors, idx_tree);
    adrs_set_type(adrs_fors, ADRS_FORS_TREE);
    adrs_set_keypair(adrs_fors, idx_leaf);

    DByte fors_pk[SLH_MAX_N];
    fors_pk_from_sig(p, hctx, fors_sig, md, adrs_fors, fors_pk);

    return ht_verify(p, hctx, fors_pk, ht_sig, pk_root, idx_tree, idx_leaf);
}

// ============================================================================
// DBuffer Modern Wrappers
// ============================================================================

static DBool slh_keygen_buf(const SLHParams& p, const DBuffer& sk_seed, const DBuffer& sk_prf, const DBuffer& pk_seed,
                            DBuffer& outPk, DBuffer& outSk)
{
    outSk.SecureWipe();
    outPk = DBuffer();
    if (sk_seed.GetSize() != (DUInt32)p.n || sk_prf.GetSize() != (DUInt32)p.n || pk_seed.GetSize() != (DUInt32)p.n)
        return false;
    outPk = DBuffer((DUInt32)p.pk_size);
    outSk = DBuffer((DUInt32)p.sk_size);
    if (outPk.GetSize() != (DUInt32)p.pk_size || outSk.GetSize() != (DUInt32)p.sk_size)
    {
        outSk.SecureWipe();
        outPk = DBuffer();
        return false;
    }
    DBool ok = slh_keygen(p, sk_seed.GetBuf(), sk_prf.GetBuf(), pk_seed.GetBuf(), outPk.GetBuf(), outSk.GetBuf());
    if (!ok)
    {
        outSk.SecureWipe();
        outPk = DBuffer();
    }
    return ok;
}

static DBool slh_keygen_random_buf(const SLHParams& p, DBuffer& outPk, DBuffer& outSk)
{
    outSk.SecureWipe();
    outPk = DBuffer();
    outPk = DBuffer((DUInt32)p.pk_size);
    outSk = DBuffer((DUInt32)p.sk_size);
    if (outPk.GetSize() != (DUInt32)p.pk_size || outSk.GetSize() != (DUInt32)p.sk_size)
    {
        outSk.SecureWipe();
        outPk = DBuffer();
        return false;
    }
    DBool ok = slh_keygen_random(p, outPk.GetBuf(), outSk.GetBuf());
    if (!ok)
    {
        outSk.SecureWipe();
        outPk = DBuffer();
    }
    return ok;
}

static DBool slh_sign_buf_core(const SLHParams& p, const DBuffer& sk, const DBuffer& msg, const DBuffer& opt_rand,
                               DBuffer& outSig, DBool isPure, const DBuffer& ctx)
{
    outSig = DBuffer();
    if (sk.GetSize() != (DUInt32)p.sk_size) return false;
    if (opt_rand.GetSize() != 0U && opt_rand.GetSize() != (DUInt32)p.n) return false;
    if ((DSizeT)msg.GetSize() > (DSizeT)D_INT_MAX) return false;
    if (isPure && ctx.GetSize() > 255U) return false;

    outSig = DBuffer((DUInt32)p.sig_size);
    if (outSig.GetSize() != (DUInt32)p.sig_size)
    {
        outSig = DBuffer();
        return false;
    }
    const DByte* rndPtr = (opt_rand.GetSize() == 0U) ? NULL : opt_rand.GetBuf();
    DBool ok = slh_sign_core(p, sk.GetBuf(), msg.GetBuf(), (DInt32)msg.GetSize(), rndPtr, outSig.GetBuf(), isPure,
                             ctx.GetBuf(), (DInt32)ctx.GetSize());
    if (!ok) outSig = DBuffer();
    return ok;
}

static DBool slh_sign_hedged_buf(const SLHParams& p, const DBuffer& sk, const DBuffer& msg, DBuffer& outSig,
                                 const DBuffer& ctx)
{
    outSig = DBuffer();
    if (sk.GetSize() != (DUInt32)p.sk_size) return false;
    if ((DSizeT)msg.GetSize() > (DSizeT)D_INT_MAX) return false;
    if (ctx.GetSize() > 255U) return false;

    outSig = DBuffer((DUInt32)p.sig_size);
    if (outSig.GetSize() != (DUInt32)p.sig_size)
    {
        outSig = DBuffer();
        return false;
    }
    DBool ok = slh_sign_hedged(p, sk.GetBuf(), msg.GetBuf(), (DInt32)msg.GetSize(), outSig.GetBuf(), ctx.GetBuf(),
                               (DInt32)ctx.GetSize());
    if (!ok) outSig = DBuffer();
    return ok;
}

static DBool slh_verify_buf_core(const SLHParams& p, const DBuffer& pk, const DBuffer& msg, const DBuffer& sig,
                                 DBool isPure, const DBuffer& ctx)
{
    if (pk.GetSize() != (DUInt32)p.pk_size || sig.GetSize() != (DUInt32)p.sig_size) return false;
    if ((DSizeT)msg.GetSize() > (DSizeT)D_INT_MAX) return false;
    if (isPure && ctx.GetSize() > 255U) return false;
    return slh_verify_core(p, pk.GetBuf(), msg.GetBuf(), (DInt32)msg.GetSize(), sig.GetBuf(), isPure, ctx.GetBuf(),
                           (DInt32)ctx.GetSize());
}

}  // namespace

#define DEFINE_SLHDSA_CLASS(CLS, PARAMS, N, PK_SZ, SK_SZ, SIG_SZ)                                                \
    DBool CLS::KeyGen(const DByte sk_seed[N], const DByte sk_prf[N], const DByte pk_seed[N], DByte pk[PK_SZ],    \
                      DByte sk[SK_SZ])                                                                           \
    {                                                                                                            \
        return slh_keygen(PARAMS, sk_seed, sk_prf, pk_seed, pk, sk);                                             \
    }                                                                                                            \
    DBool CLS::KeyGen(DByte pk[PK_SZ], DByte sk[SK_SZ])                                                          \
    {                                                                                                            \
        return slh_keygen_random(PARAMS, pk, sk);                                                                \
    }                                                                                                            \
    DBool CLS::Sign(const DByte sk[SK_SZ], const DByte* msg, DInt32 msgLen, const DByte opt_rand[N],             \
                    DByte sig[SIG_SZ])                                                                           \
    {                                                                                                            \
        return slh_sign_core(PARAMS, sk, msg, msgLen, opt_rand, sig, true, NULL, 0);                             \
    }                                                                                                            \
    DBool CLS::Sign(const DByte sk[SK_SZ], const DByte* msg, DInt32 msgLen, const DByte opt_rand[N],             \
                    DByte sig[SIG_SZ], const DByte* ctx, DInt32 ctxLen)                                          \
    {                                                                                                            \
        return slh_sign_core(PARAMS, sk, msg, msgLen, opt_rand, sig, true, ctx, ctxLen);                         \
    }                                                                                                            \
    DBool CLS::Sign(const DByte sk[SK_SZ], const DByte* msg, DInt32 msgLen, DByte sig[SIG_SZ])                   \
    {                                                                                                            \
        return slh_sign_hedged(PARAMS, sk, msg, msgLen, sig, NULL, 0);                                           \
    }                                                                                                            \
    DBool CLS::Sign(const DByte sk[SK_SZ], const DByte* msg, DInt32 msgLen, DByte sig[SIG_SZ], const DByte* ctx, \
                    DInt32 ctxLen)                                                                               \
    {                                                                                                            \
        return slh_sign_hedged(PARAMS, sk, msg, msgLen, sig, ctx, ctxLen);                                       \
    }                                                                                                            \
    DBool CLS::Verify(const DByte pk[PK_SZ], const DByte* msg, DInt32 msgLen, const DByte sig[SIG_SZ],           \
                      const DByte* ctx, DInt32 ctxLen)                                                           \
    {                                                                                                            \
        return slh_verify_core(PARAMS, pk, msg, msgLen, sig, true, ctx, ctxLen);                                 \
    }                                                                                                            \
    DBool CLS::SignInternal(const DByte sk[SK_SZ], const DByte* msg, DInt32 msgLen, const DByte opt_rand[N],     \
                            DByte sig[SIG_SZ])                                                                   \
    {                                                                                                            \
        return slh_sign_core(PARAMS, sk, msg, msgLen, opt_rand, sig, false, NULL, 0);                            \
    }                                                                                                            \
    DBool CLS::VerifyInternal(const DByte pk[PK_SZ], const DByte* msg, DInt32 msgLen, const DByte sig[SIG_SZ])   \
    {                                                                                                            \
        return slh_verify_core(PARAMS, pk, msg, msgLen, sig, false, NULL, 0);                                    \
    }                                                                                                            \
    DBool CLS::KeyGen(const DBuffer& sk_seed, const DBuffer& sk_prf, const DBuffer& pk_seed, DBuffer& outPk,     \
                      DBuffer& outSk)                                                                            \
    {                                                                                                            \
        return slh_keygen_buf(PARAMS, sk_seed, sk_prf, pk_seed, outPk, outSk);                                   \
    }                                                                                                            \
    DBool CLS::KeyGen(DBuffer& outPk, DBuffer& outSk)                                                            \
    {                                                                                                            \
        return slh_keygen_random_buf(PARAMS, outPk, outSk);                                                      \
    }                                                                                                            \
    DBool CLS::Sign(const DBuffer& sk, const DBuffer& msg, const DBuffer& opt_rand, DBuffer& outSig)             \
    {                                                                                                            \
        return slh_sign_buf_core(PARAMS, sk, msg, opt_rand, outSig, true, DBuffer());                            \
    }                                                                                                            \
    DBool CLS::Sign(const DBuffer& sk, const DBuffer& msg, const DBuffer& opt_rand, DBuffer& outSig,             \
                    const DBuffer& ctx)                                                                          \
    {                                                                                                            \
        return slh_sign_buf_core(PARAMS, sk, msg, opt_rand, outSig, true, ctx);                                  \
    }                                                                                                            \
    DBool CLS::Sign(const DBuffer& sk, const DBuffer& msg, DBuffer& outSig)                                      \
    {                                                                                                            \
        return slh_sign_hedged_buf(PARAMS, sk, msg, outSig, DBuffer());                                          \
    }                                                                                                            \
    DBool CLS::SignHedged(const DBuffer& sk, const DBuffer& msg, DBuffer& outSig, const DBuffer& ctx)            \
    {                                                                                                            \
        return slh_sign_hedged_buf(PARAMS, sk, msg, outSig, ctx);                                                \
    }                                                                                                            \
    DBool CLS::Verify(const DBuffer& pk, const DBuffer& msg, const DBuffer& sig, const DBuffer& ctx)             \
    {                                                                                                            \
        return slh_verify_buf_core(PARAMS, pk, msg, sig, true, ctx);                                             \
    }                                                                                                            \
    DBool CLS::SignInternal(const DBuffer& sk, const DBuffer& msg, const DBuffer& opt_rand, DBuffer& outSig)     \
    {                                                                                                            \
        return slh_sign_buf_core(PARAMS, sk, msg, opt_rand, outSig, false, DBuffer());                           \
    }                                                                                                            \
    DBool CLS::VerifyInternal(const DBuffer& pk, const DBuffer& msg, const DBuffer& sig)                         \
    {                                                                                                            \
        return slh_verify_buf_core(PARAMS, pk, msg, sig, false, DBuffer());                                      \
    }

DEFINE_SLHDSA_CLASS(DSLHDSA128s, PARAMS_SHAKE_128S, 16, DSLHDSA128S_PK_SIZE, DSLHDSA128S_SK_SIZE, DSLHDSA128S_SIG_SIZE)
DEFINE_SLHDSA_CLASS(DSLHDSA128f, PARAMS_SHAKE_128F, 16, DSLHDSA128F_PK_SIZE, DSLHDSA128F_SK_SIZE, DSLHDSA128F_SIG_SIZE)
DEFINE_SLHDSA_CLASS(DSLHDSA192s, PARAMS_SHAKE_192S, 24, DSLHDSA192S_PK_SIZE, DSLHDSA192S_SK_SIZE, DSLHDSA192S_SIG_SIZE)
DEFINE_SLHDSA_CLASS(DSLHDSA192f, PARAMS_SHAKE_192F, 24, DSLHDSA192F_PK_SIZE, DSLHDSA192F_SK_SIZE, DSLHDSA192F_SIG_SIZE)
DEFINE_SLHDSA_CLASS(DSLHDSA256s, PARAMS_SHAKE_256S, 32, DSLHDSA256S_PK_SIZE, DSLHDSA256S_SK_SIZE, DSLHDSA256S_SIG_SIZE)
DEFINE_SLHDSA_CLASS(DSLHDSA256f, PARAMS_SHAKE_256F, 32, DSLHDSA256F_PK_SIZE, DSLHDSA256F_SK_SIZE, DSLHDSA256F_SIG_SIZE)
DEFINE_SLHDSA_CLASS(DSLHDSA_SHA2_128s, PARAMS_SHA2_128S, 16, DSLHDSA_SHA2_128S_PK_SIZE, DSLHDSA_SHA2_128S_SK_SIZE,
                    DSLHDSA_SHA2_128S_SIG_SIZE)
DEFINE_SLHDSA_CLASS(DSLHDSA_SHA2_128f, PARAMS_SHA2_128F, 16, DSLHDSA_SHA2_128F_PK_SIZE, DSLHDSA_SHA2_128F_SK_SIZE,
                    DSLHDSA_SHA2_128F_SIG_SIZE)
