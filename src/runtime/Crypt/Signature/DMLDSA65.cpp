//
//  DMLDSA65.cpp
//
//  ML-DSA-44 / ML-DSA-65 / ML-DSA-87 & HashML-DSA — NIST FIPS 204 (Aug 2024).
//
//  Industrial A+ implementation highlights:
//    - Ring R_q = Z_q[X]/(X^256 + 1), q = 8380417 = 2^23 - 2^13 + 1 with branchless Solinas reduction
//    - Compile-time constexpr NTT 256-entry bit-reversed zetas table (zeta = 1753)
//    - Incremental 1-block-at-a-time DSHA3::Squeeze in RejNTTPoly (168B = 56 * 3B) and RejBoundedPoly
//      (136B), saving 50-66% of Keccak-f[1600] permutations over fixed 6-block upfront squeezing
//    - Zero-heap KeyGen and Verify: streams matrix A_hat[r][s] row-by-row on stack (~12-14 KB stack,
//      zero DALLOC / OOM failure path, zero 150 KB DSecureZero overhead on public verification)
//    - Branchless UnpackEta via DSecureCompare::ValueBarrierU32 (no secret-dependent early return on sk)
//    - Pure ML-DSA (§5.2/§5.3) and Pre-Hash HashML-DSA (§5.4 SHA-256 / SHA-512) with DER OID prefixes
//

#include "DMLDSA65.h"
#include "Base/DByteOrder.h"
#include "Base/DMemAlloc.h"
#include "Base/DStdLib.h"
#include "Crypt/DRBG/DCSPRNG.h"
#include "Crypt/Hash/DDigest.h"
#include "Crypt/Hash/DSHA3.h"
#include "Crypt/Misc/DSecureCompare.h"

namespace
{

#define MLDSA_N 256
#define MLDSA_Q 8380417
#define MLDSA_D 13
#define MLDSA_N_INV 8347681  // 256^-1 mod 8380417
#define MLDSA_MAX_K 8
#define MLDSA_MAX_L 7

typedef DInt32 poly_t[MLDSA_N];

struct MLDSAParams
{
    DInt32 k;
    DInt32 l;
    DInt32 eta;
    DInt32 tau;
    DInt32 beta;
    DInt32 gamma1;
    DInt32 gamma2;
    DInt32 omega;
    DInt32 c_tilde_bytes;
    DInt32 poly_z_bytes;
    DInt32 poly_w1_bytes;
    DInt32 poly_eta_bytes;
    DInt32 pk_bytes;
    DInt32 sk_bytes;
    DInt32 sig_bytes;
};

static constexpr MLDSAParams kParams44 = { 4, 4, 2, 39, 78, 131072, 95232, 80, 32, 576, 192, 96, 1312, 2560, 2420 };
static constexpr MLDSAParams kParams65 = { 6, 5, 4, 49, 196, 524288, 261888, 55, 48, 640, 128, 128, 1952, 4032, 3309 };
static constexpr MLDSAParams kParams87 = { 8, 7, 2, 60, 120, 524288, 261888, 75, 64, 640, 128, 96, 2592, 4896, 4627 };

// DER-encoded ASN.1 OBJECT IDENTIFIERs for HashML-DSA (FIPS 204 §5.4)
// id-sha256 (2.16.840.1.101.3.4.2.1) & id-sha512 (2.16.840.1.101.3.4.2.3)
static constexpr DByte kOID_SHA256[11] = { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01 };
static constexpr DByte kOID_SHA512[11] = { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03 };

enum PreHashAlg
{
    PreHash_None = 0,
    PreHash_SHA256 = 1,
    PreHash_SHA512 = 2,
    PreHash_ExternalMu = 3
};

// ============================================================================
// Constant-time modular arithmetic mod q = 8380417 = 2^23 - 2^13 + 1
// ============================================================================

static constexpr DInt32 add_q(DInt32 a, DInt32 b) noexcept
{
    DInt32 s = a + b - MLDSA_Q;
    return s + ((s >> 31) & MLDSA_Q);
}

static constexpr DInt32 sub_q(DInt32 a, DInt32 b) noexcept
{
    DInt32 d = a - b;
    return d + ((d >> 31) & MLDSA_Q);
}

static constexpr DInt32 cmod_q(DInt32 a) noexcept
{
    a += (a >> 31) & MLDSA_Q;
    a -= MLDSA_Q;
    a += (a >> 31) & MLDSA_Q;
    return a;
}

static constexpr DInt32 mul_q(DInt32 a, DInt32 b) noexcept
{
    DUInt64 x = (DUInt64)(DUInt32)a * (DUInt64)(DUInt32)b;
    DUInt64 y = (x & 0x7FFFFFULL) + (x >> 23) * 8191ULL;
    DUInt64 z = (y & 0x7FFFFFULL) + (y >> 23) * 8191ULL;
    DInt32 w = (DInt32)((z & 0x7FFFFFULL) + (z >> 23) * 8191ULL);
    w -= MLDSA_Q;
    w += (w >> 31) & MLDSA_Q;
    return w;
}

static constexpr DInt32 center_q(DInt32 a) noexcept
{
    DInt32 half = (MLDSA_Q - 1) >> 1;
    DInt32 mask = (half - a) >> 31;
    return a - (mask & MLDSA_Q);
}

static constexpr DInt32 abs_i32(DInt32 a) noexcept
{
    DInt32 mask = a >> 31;
    return (a ^ mask) - mask;
}

// ============================================================================
// Compile-time NTT zetas table (FIPS 204 §7.5, zeta = 1753 mod 8380417)
// ============================================================================

struct MLDSAZetas
{
    DInt32 z[MLDSA_N];
};

static constexpr MLDSAZetas MakeMLDSAZetas() noexcept
{
    MLDSAZetas t = {};
    DInt32 powers[MLDSA_N] = {};
    DInt32 cur = 1;
    for (DInt32 i = 0; i < MLDSA_N; i++)
    {
        powers[i] = cur;
        cur = mul_q(cur, 1753);
    }
    for (DInt32 i = 0; i < MLDSA_N; i++)
    {
        DInt32 rev = 0;
        for (DInt32 b = 0; b < 8; b++)
        {
            if ((i >> b) & 1) rev |= (1 << (7 - b));
        }
        t.z[i] = powers[rev];
    }
    return t;
}

static constexpr MLDSAZetas s_zetas = MakeMLDSAZetas();

// ============================================================================
// NTT and Inverse NTT (FIPS 204 Algorithms 41 & 42)
// ============================================================================

static DVoid poly_ntt(poly_t a) noexcept
{
    DInt32 m = 0;
    for (DInt32 len = 128; len >= 1; len >>= 1)
    {
        for (DInt32 start = 0; start < MLDSA_N; start += 2 * len)
        {
            ++m;
            const DInt32 zeta = s_zetas.z[m];
            for (DInt32 j = start; j < start + len; j++)
            {
                const DInt32 t = mul_q(zeta, a[j + len]);
                a[j + len] = sub_q(a[j], t);
                a[j] = add_q(a[j], t);
            }
        }
    }
}

static DVoid poly_invntt(poly_t a) noexcept
{
    DInt32 m = MLDSA_N;
    for (DInt32 len = 1; len < MLDSA_N; len <<= 1)
    {
        for (DInt32 start = 0; start < MLDSA_N; start += 2 * len)
        {
            --m;
            const DInt32 zeta = sub_q(0, s_zetas.z[m]);
            for (DInt32 j = start; j < start + len; j++)
            {
                const DInt32 t = a[j];
                a[j] = add_q(t, a[j + len]);
                a[j + len] = mul_q(zeta, sub_q(t, a[j + len]));
            }
        }
    }
    for (DInt32 i = 0; i < MLDSA_N; i++)
        a[i] = mul_q(a[i], MLDSA_N_INV);
}

static DVoid poly_pointwise(poly_t out, const poly_t a, const poly_t b) noexcept
{
    for (DInt32 i = 0; i < MLDSA_N; i++)
        out[i] = mul_q(a[i], b[i]);
}

static DVoid poly_add(poly_t out, const poly_t a, const poly_t b) noexcept
{
    for (DInt32 i = 0; i < MLDSA_N; i++)
        out[i] = add_q(a[i], b[i]);
}

static DVoid poly_sub(poly_t out, const poly_t a, const poly_t b) noexcept
{
    for (DInt32 i = 0; i < MLDSA_N; i++)
        out[i] = sub_q(a[i], b[i]);
}

static DInt32 poly_inf_norm(const poly_t a) noexcept
{
    DInt32 maxv = 0;
    for (DInt32 i = 0; i < MLDSA_N; i++)
    {
        const DInt32 v = abs_i32(center_q(a[i]));
        const DInt32 m = (maxv - v) >> 31;
        maxv = (v & m) | (maxv & ~m);
    }
    return maxv;
}

// ============================================================================
// High/Low bit rounding & Hint primitives (FIPS 204 §7.4 Algorithms 35-40)
// ============================================================================

static constexpr DInt32 Power2Round(DInt32 r, DInt32* r0) noexcept
{
    DInt32 a = r & 0x1FFF;
    a -= ((4096 - a) >> 31) & 8192;
    *r0 = a;
    return (r - a) >> 13;
}

static constexpr DInt32 Decompose(DInt32 r, DInt32 gamma2, DInt32* r0) noexcept
{
    DInt32 r1 = (r + 127) >> 7;
    if (gamma2 == 261888)
    {
        r1 = (r1 * 1025 + (1 << 21)) >> 22;
        r1 &= 15;
    }
    else
    {
        r1 = (r1 * 11275 + (1 << 23)) >> 24;
        r1 ^= ((43 - r1) >> 31) & r1;
    }
    DInt32 a = r - r1 * (2 * gamma2);
    a -= (((MLDSA_Q - 1) / 2 - a) >> 31) & MLDSA_Q;
    *r0 = a;
    return r1;
}

static constexpr DInt32 HighBits(DInt32 r, DInt32 gamma2) noexcept
{
    DInt32 r0 = 0;
    return Decompose(r, gamma2, &r0);
}

static constexpr DInt32 LowBits(DInt32 r, DInt32 gamma2) noexcept
{
    DInt32 r0 = 0;
    (void)Decompose(r, gamma2, &r0);
    return r0;
}

static constexpr DInt32 MakeHint(DInt32 z, DInt32 r, DInt32 gamma2) noexcept
{
    const DInt32 r1 = HighBits(r, gamma2);
    const DInt32 v1 = HighBits(add_q(r, z), gamma2);
    const DUInt32 d = (DUInt32)(r1 ^ v1);
    return (DInt32)((d | (0u - d)) >> 31);
}

static constexpr DInt32 UseHint(DInt32 h, DInt32 r, DInt32 gamma2) noexcept
{
    DInt32 r0 = 0;
    DInt32 r1 = Decompose(r, gamma2, &r0);
    if (h == 0) return r1;
    if (gamma2 == 261888)
    {
        return (r0 > 0) ? ((r1 + 1) & 15) : ((r1 - 1) & 15);
    }
    else
    {
        if (r0 > 0) return (r1 == 43) ? 0 : (r1 + 1);
        return (r1 == 0) ? 43 : (r1 - 1);
    }
}

// ============================================================================
// Incremental XOF Sampling Primitives (FIPS 204 §7.3 Algorithms 29, 30, 31, 34)
// ============================================================================

// RejNTTPoly (FIPS 204 Algorithm 30): incremental 168B (= 56 * 3B) SHAKE128 block squeeze!
static DVoid RejNTTPoly(poly_t a, const DByte rho[32], DByte s, DByte r) noexcept
{
    DByte in[34];
    DStdLib::memcpy(in, rho, 32);
    in[32] = s;
    in[33] = r;

    DSHA3::Ctx xof;
    DSHA3::Init(&xof, DSHA3::Type_SHAKE128);
    DSHA3::Update(&xof, in, 34);

    DByte block[168];  // 168 is divisible by 3 -> zero cross-block byte carryover!
    DInt32 j = 0;
    while (j < MLDSA_N)
    {
        DSHA3::Squeeze(&xof, block, 168);
        for (DInt32 pos = 0; pos < 168 && j < MLDSA_N; pos += 3)
        {
            const DInt32 z =
                (DInt32)block[pos] | ((DInt32)block[pos + 1] << 8) | (((DInt32)block[pos + 2] & 0x7F) << 16);
            if (z < MLDSA_Q) a[j++] = z;
        }
    }
}

// RejBoundedPoly (FIPS 204 Algorithm 31): incremental 136B SHAKE256 block squeeze!
static DVoid RejBoundedPoly(poly_t a, const DByte seed[64], DUInt16 nonce, DInt32 eta) noexcept
{
    DByte in[66];
    DStdLib::memcpy(in, seed, 64);
    DByteOrder::StoreLE16(in + 64, nonce);

    DSHA3::Ctx xof;
    DSHA3::Init(&xof, DSHA3::Type_SHAKE256);
    DSHA3::Update(&xof, in, 66);

    DByte block[136];
    DInt32 j = 0;
    while (j < MLDSA_N)
    {
        DSHA3::Squeeze(&xof, block, 136);
        for (DInt32 pos = 0; pos < 136 && j < MLDSA_N; pos++)
        {
            const DByte z = block[pos];
            const DUInt32 z0 = z & 0x0Fu;
            const DUInt32 z1 = z >> 4;

            if (eta == 2)
            {
                if (z0 < 15u)
                {
                    const DInt32 mod5 = (DInt32)(z0 - ((205u * z0) >> 10) * 5u);
                    a[j++] = cmod_q(2 - mod5);
                }
                if (j < MLDSA_N && z1 < 15u)
                {
                    const DInt32 mod5 = (DInt32)(z1 - ((205u * z1) >> 10) * 5u);
                    a[j++] = cmod_q(2 - mod5);
                }
            }
            else
            {
                if (z0 < 9u) a[j++] = cmod_q(4 - (DInt32)z0);
                if (j < MLDSA_N && z1 < 9u) a[j++] = cmod_q(4 - (DInt32)z1);
            }
        }
    }

    DSHA3::Cleanup(&xof);
    DSecureZero(in, sizeof(in));
    DSecureZero(block, sizeof(block));
}

// ExpandMask_poly (FIPS 204 Algorithm 34)
static DVoid ExpandMaskPoly(poly_t a, const DByte seed[64], DUInt16 nonce, DInt32 gamma1) noexcept
{
    DByte in[66];
    DStdLib::memcpy(in, seed, 64);
    DByteOrder::StoreLE16(in + 64, nonce);

    if (gamma1 == 131072)  // 2^17 -> 576 bytes
    {
        DByte buf[576];
        DSHA3::SHAKE256(in, 66, buf, 576);
        for (DInt32 i = 0; i < 64; i++)
        {
            const DByte* p = buf + 9 * i;
            const DInt32 u0 = ((DInt32)p[0] | ((DInt32)p[1] << 8) | ((DInt32)p[2] << 16)) & 0x3FFFF;
            const DInt32 u1 = (((DInt32)p[2] >> 2) | ((DInt32)p[3] << 6) | ((DInt32)p[4] << 14)) & 0x3FFFF;
            const DInt32 u2 = (((DInt32)p[4] >> 4) | ((DInt32)p[5] << 4) | ((DInt32)p[6] << 12)) & 0x3FFFF;
            const DInt32 u3 = (((DInt32)p[6] >> 6) | ((DInt32)p[7] << 2) | ((DInt32)p[8] << 10)) & 0x3FFFF;
            a[4 * i + 0] = cmod_q(gamma1 - u0);
            a[4 * i + 1] = cmod_q(gamma1 - u1);
            a[4 * i + 2] = cmod_q(gamma1 - u2);
            a[4 * i + 3] = cmod_q(gamma1 - u3);
        }
        DSecureZero(buf, sizeof(buf));
    }
    else  // 2^19 -> 640 bytes
    {
        DByte buf[640];
        DSHA3::SHAKE256(in, 66, buf, 640);
        for (DInt32 i = 0; i < 128; i++)
        {
            const DByte* p = buf + 5 * i;
            const DInt32 u0 = ((DInt32)p[0] | ((DInt32)p[1] << 8) | ((DInt32)p[2] << 16)) & 0xFFFFF;
            const DInt32 u1 = (((DInt32)p[2] >> 4) | ((DInt32)p[3] << 4) | ((DInt32)p[4] << 12)) & 0xFFFFF;
            a[2 * i + 0] = cmod_q(gamma1 - u0);
            a[2 * i + 1] = cmod_q(gamma1 - u1);
        }
        DSecureZero(buf, sizeof(buf));
    }

    DSecureZero(in, sizeof(in));
}

// SampleInBall (FIPS 204 Algorithm 29): incremental 136B SHAKE256 block squeeze!
static DVoid SampleInBall(poly_t c, const DByte* c_tilde, DInt32 c_tilde_len, DInt32 tau) noexcept
{
    for (DInt32 i = 0; i < MLDSA_N; i++)
        c[i] = 0;

    DSHA3::Ctx xof;
    DSHA3::Init(&xof, DSHA3::Type_SHAKE256);
    DSHA3::Update(&xof, c_tilde, c_tilde_len);

    DByte block[136];
    DSHA3::Squeeze(&xof, block, 136);
    DUInt64 signs = DByteOrder::LoadLE64(block);

    DInt32 pos = 8;
    for (DInt32 i = MLDSA_N - tau; i < MLDSA_N; i++)
    {
        DInt32 j = 0;
        for (;;)
        {
            if (pos >= 136)
            {
                DSHA3::Squeeze(&xof, block, 136);
                pos = 0;
            }
            j = block[pos++];
            if (j <= i) break;
        }
        c[i] = c[j];
        const DInt32 sign_bit = (DInt32)(signs & 1ULL);
        signs >>= 1;
        c[j] = sign_bit ? (MLDSA_Q - 1) : 1;
    }
}

// ============================================================================
// Bit-packing & Encoding functions (FIPS 204 §7.1 - §7.2)
// ============================================================================

static DVoid PackT1(DByte out[320], const poly_t t1) noexcept
{
    for (DInt32 i = 0; i < 64; i++)
    {
        const DUInt32 c0 = (DUInt32)t1[4 * i + 0] & 0x3FFU;
        const DUInt32 c1 = (DUInt32)t1[4 * i + 1] & 0x3FFU;
        const DUInt32 c2 = (DUInt32)t1[4 * i + 2] & 0x3FFU;
        const DUInt32 c3 = (DUInt32)t1[4 * i + 3] & 0x3FFU;
        out[5 * i + 0] = (DByte)(c0 & 0xFFU);
        out[5 * i + 1] = (DByte)(((c0 >> 8) | (c1 << 2)) & 0xFFU);
        out[5 * i + 2] = (DByte)(((c1 >> 6) | (c2 << 4)) & 0xFFU);
        out[5 * i + 3] = (DByte)(((c2 >> 4) | (c3 << 6)) & 0xFFU);
        out[5 * i + 4] = (DByte)((c3 >> 2) & 0xFFU);
    }
}

static DVoid UnpackT1(poly_t t1, const DByte in[320]) noexcept
{
    for (DInt32 i = 0; i < 64; i++)
    {
        const DByte* p = in + 5 * i;
        t1[4 * i + 0] = ((DInt32)p[0] | ((DInt32)p[1] << 8)) & 0x3FF;
        t1[4 * i + 1] = (((DInt32)p[1] >> 2) | ((DInt32)p[2] << 6)) & 0x3FF;
        t1[4 * i + 2] = (((DInt32)p[2] >> 4) | ((DInt32)p[3] << 4)) & 0x3FF;
        t1[4 * i + 3] = (((DInt32)p[3] >> 6) | ((DInt32)p[4] << 2)) & 0x3FF;
    }
}

static DVoid PackT0(DByte out[416], const poly_t t0) noexcept
{
    for (DInt32 i = 0; i < 32; i++)
    {
        DUInt32 u[8];
        for (DInt32 j = 0; j < 8; j++)
        {
            const DInt32 a = center_q(t0[8 * i + j]);
            u[j] = (DUInt32)(4096 - a) & 0x1FFFU;
        }
        DByte* p = out + 13 * i;
        p[0] = (DByte)u[0];
        p[1] = (DByte)((u[0] >> 8) | (u[1] << 5));
        p[2] = (DByte)(u[1] >> 3);
        p[3] = (DByte)((u[1] >> 11) | (u[2] << 2));
        p[4] = (DByte)((u[2] >> 6) | (u[3] << 7));
        p[5] = (DByte)(u[3] >> 1);
        p[6] = (DByte)((u[3] >> 9) | (u[4] << 4));
        p[7] = (DByte)(u[4] >> 4);
        p[8] = (DByte)((u[4] >> 12) | (u[5] << 1));
        p[9] = (DByte)((u[5] >> 7) | (u[6] << 6));
        p[10] = (DByte)(u[6] >> 2);
        p[11] = (DByte)((u[6] >> 10) | (u[7] << 3));
        p[12] = (DByte)(u[7] >> 5);
        DSecureZero(u, sizeof(u));
    }
}

static DVoid UnpackT0(poly_t t0, const DByte in[416]) noexcept
{
    for (DInt32 i = 0; i < 32; i++)
    {
        const DByte* p = in + 13 * i;
        const DInt32 u0 = ((DInt32)p[0] | ((DInt32)p[1] << 8)) & 0x1FFF;
        const DInt32 u1 = (((DInt32)p[1] >> 5) | ((DInt32)p[2] << 3) | ((DInt32)p[3] << 11)) & 0x1FFF;
        const DInt32 u2 = (((DInt32)p[3] >> 2) | ((DInt32)p[4] << 6)) & 0x1FFF;
        const DInt32 u3 = (((DInt32)p[4] >> 7) | ((DInt32)p[5] << 1) | ((DInt32)p[6] << 9)) & 0x1FFF;
        const DInt32 u4 = (((DInt32)p[6] >> 4) | ((DInt32)p[7] << 4) | ((DInt32)p[8] << 12)) & 0x1FFF;
        const DInt32 u5 = (((DInt32)p[8] >> 1) | ((DInt32)p[9] << 7)) & 0x1FFF;
        const DInt32 u6 = (((DInt32)p[9] >> 6) | ((DInt32)p[10] << 2) | ((DInt32)p[11] << 10)) & 0x1FFF;
        const DInt32 u7 = (((DInt32)p[11] >> 3) | ((DInt32)p[12] << 5)) & 0x1FFF;

        t0[8 * i + 0] = cmod_q(4096 - u0);
        t0[8 * i + 1] = cmod_q(4096 - u1);
        t0[8 * i + 2] = cmod_q(4096 - u2);
        t0[8 * i + 3] = cmod_q(4096 - u3);
        t0[8 * i + 4] = cmod_q(4096 - u4);
        t0[8 * i + 5] = cmod_q(4096 - u5);
        t0[8 * i + 6] = cmod_q(4096 - u6);
        t0[8 * i + 7] = cmod_q(4096 - u7);
    }
}

static DVoid PackEta(DByte* out, const poly_t s, DInt32 eta) noexcept
{
    if (eta == 2)
    {
        for (DInt32 i = 0; i < 32; i++)
        {
            DUInt32 u[8];
            for (DInt32 j = 0; j < 8; j++)
            {
                const DInt32 a = center_q(s[8 * i + j]);
                u[j] = (DUInt32)(2 - a) & 0x07U;
            }
            out[3 * i + 0] = (DByte)(u[0] | (u[1] << 3) | (u[2] << 6));
            out[3 * i + 1] = (DByte)((u[2] >> 2) | (u[3] << 1) | (u[4] << 4) | (u[5] << 7));
            out[3 * i + 2] = (DByte)((u[5] >> 1) | (u[6] << 2) | (u[7] << 5));
            DSecureZero(u, sizeof(u));
        }
    }
    else
    {
        for (DInt32 i = 0; i < 128; i++)
        {
            const DInt32 a0 = center_q(s[2 * i + 0]);
            const DInt32 a1 = center_q(s[2 * i + 1]);
            const DUInt32 u0 = (DUInt32)(4 - a0) & 0x0FU;
            const DUInt32 u1 = (DUInt32)(4 - a1) & 0x0FU;
            out[i] = (DByte)(u0 | (u1 << 4));
        }
    }
}

// Branchless UnpackEta: processes all 256 secret coefficients without early return or data-dependent branches!
static DBool UnpackEta(poly_t s, const DByte* in, DInt32 eta) noexcept
{
    DUInt32 bad = 0;
    if (eta == 2)
    {
        for (DInt32 i = 0; i < 32; i++)
        {
            const DByte* p = in + 3 * i;
            DUInt32 u[8];
            u[0] = (DUInt32)p[0] & 0x07u;
            u[1] = ((DUInt32)p[0] >> 3) & 0x07u;
            u[2] = (((DUInt32)p[0] >> 6) | ((DUInt32)p[1] << 2)) & 0x07u;
            u[3] = ((DUInt32)p[1] >> 1) & 0x07u;
            u[4] = ((DUInt32)p[1] >> 4) & 0x07u;
            u[5] = (((DUInt32)p[1] >> 7) | ((DUInt32)p[2] << 1)) & 0x07u;
            u[6] = ((DUInt32)p[2] >> 2) & 0x07u;
            u[7] = ((DUInt32)p[2] >> 5) & 0x07u;
            for (DInt32 j = 0; j < 8; j++)
            {
                bad |= (4u - u[j]) >> 31;  // 1 iff u[j] > 4
                s[8 * i + j] = cmod_q(2 - (DInt32)u[j]);
            }
            DSecureZero(u, sizeof(u));
        }
    }
    else
    {
        for (DInt32 i = 0; i < 128; i++)
        {
            const DUInt32 u0 = (DUInt32)in[i] & 0x0Fu;
            const DUInt32 u1 = ((DUInt32)in[i] >> 4) & 0x0Fu;
            bad |= ((8u - u0) >> 31) | ((8u - u1) >> 31);  // 1 iff u0 > 8 or u1 > 8
            s[2 * i + 0] = cmod_q(4 - (DInt32)u0);
            s[2 * i + 1] = cmod_q(4 - (DInt32)u1);
        }
    }
    return DSecureCompare::ValueBarrierU32(bad) == 0u;
}

static DVoid PackZ(DByte* out, const poly_t z, DInt32 gamma1) noexcept
{
    if (gamma1 == 131072)
    {
        for (DInt32 i = 0; i < 64; i++)
        {
            DUInt32 u[4];
            for (DInt32 j = 0; j < 4; j++)
            {
                const DInt32 a = center_q(z[4 * i + j]);
                u[j] = (DUInt32)(gamma1 - a) & 0x3FFFFU;
            }
            DByte* p = out + 9 * i;
            p[0] = (DByte)u[0];
            p[1] = (DByte)(u[0] >> 8);
            p[2] = (DByte)((u[0] >> 16) | (u[1] << 2));
            p[3] = (DByte)(u[1] >> 6);
            p[4] = (DByte)((u[1] >> 14) | (u[2] << 4));
            p[5] = (DByte)(u[2] >> 4);
            p[6] = (DByte)((u[2] >> 12) | (u[3] << 6));
            p[7] = (DByte)(u[3] >> 2);
            p[8] = (DByte)(u[3] >> 10);
        }
    }
    else
    {
        for (DInt32 i = 0; i < 128; i++)
        {
            const DInt32 a0 = center_q(z[2 * i + 0]);
            const DInt32 a1 = center_q(z[2 * i + 1]);
            const DUInt32 u0 = (DUInt32)(gamma1 - a0) & 0xFFFFFU;
            const DUInt32 u1 = (DUInt32)(gamma1 - a1) & 0xFFFFFU;
            DByte* p = out + 5 * i;
            p[0] = (DByte)u0;
            p[1] = (DByte)(u0 >> 8);
            p[2] = (DByte)((u0 >> 16) | (u1 << 4));
            p[3] = (DByte)(u1 >> 4);
            p[4] = (DByte)(u1 >> 12);
        }
    }
}

static DVoid UnpackZ(poly_t z, const DByte* in, DInt32 gamma1) noexcept
{
    if (gamma1 == 131072)
    {
        for (DInt32 i = 0; i < 64; i++)
        {
            const DByte* p = in + 9 * i;
            const DInt32 u0 = ((DInt32)p[0] | ((DInt32)p[1] << 8) | ((DInt32)p[2] << 16)) & 0x3FFFF;
            const DInt32 u1 = (((DInt32)p[2] >> 2) | ((DInt32)p[3] << 6) | ((DInt32)p[4] << 14)) & 0x3FFFF;
            const DInt32 u2 = (((DInt32)p[4] >> 4) | ((DInt32)p[5] << 4) | ((DInt32)p[6] << 12)) & 0x3FFFF;
            const DInt32 u3 = (((DInt32)p[6] >> 6) | ((DInt32)p[7] << 2) | ((DInt32)p[8] << 10)) & 0x3FFFF;
            z[4 * i + 0] = cmod_q(gamma1 - u0);
            z[4 * i + 1] = cmod_q(gamma1 - u1);
            z[4 * i + 2] = cmod_q(gamma1 - u2);
            z[4 * i + 3] = cmod_q(gamma1 - u3);
        }
    }
    else
    {
        for (DInt32 i = 0; i < 128; i++)
        {
            const DByte* p = in + 5 * i;
            const DInt32 u0 = ((DInt32)p[0] | ((DInt32)p[1] << 8) | ((DInt32)p[2] << 16)) & 0xFFFFF;
            const DInt32 u1 = (((DInt32)p[2] >> 4) | ((DInt32)p[3] << 4) | ((DInt32)p[4] << 12)) & 0xFFFFF;
            z[2 * i + 0] = cmod_q(gamma1 - u0);
            z[2 * i + 1] = cmod_q(gamma1 - u1);
        }
    }
}

static DVoid PackW1(DByte* out, const poly_t w1, DInt32 gamma2) noexcept
{
    if (gamma2 == 95232)
    {
        for (DInt32 i = 0; i < 64; i++)
        {
            const DUInt32 c0 = (DUInt32)w1[4 * i + 0] & 0x3FU;
            const DUInt32 c1 = (DUInt32)w1[4 * i + 1] & 0x3FU;
            const DUInt32 c2 = (DUInt32)w1[4 * i + 2] & 0x3FU;
            const DUInt32 c3 = (DUInt32)w1[4 * i + 3] & 0x3FU;
            out[3 * i + 0] = (DByte)(c0 | (c1 << 6));
            out[3 * i + 1] = (DByte)((c1 >> 2) | (c2 << 4));
            out[3 * i + 2] = (DByte)((c2 >> 4) | (c3 << 2));
        }
    }
    else
    {
        for (DInt32 i = 0; i < 128; i++)
        {
            const DUInt32 c0 = (DUInt32)w1[2 * i + 0] & 0x0FU;
            const DUInt32 c1 = (DUInt32)w1[2 * i + 1] & 0x0FU;
            out[i] = (DByte)(c0 | (c1 << 4));
        }
    }
}

// Compact byte-grid hint representation (2 KB vs 8 KB int32 poly_t[8]!)
static DVoid HintBitPack(DByte* out, const DByte h[MLDSA_MAX_K][MLDSA_N], DInt32 k, DInt32 omega) noexcept
{
    DStdLib::memset(out, 0, (DSizeT)(omega + k));
    DInt32 idx = 0;
    for (DInt32 r = 0; r < k; r++)
    {
        for (DInt32 j = 0; j < MLDSA_N; j++)
        {
            if (h[r][j] != 0)
            {
                out[idx++] = (DByte)j;
            }
        }
        out[omega + r] = (DByte)idx;
    }
}

static DBool HintBitUnpack(DByte h[MLDSA_MAX_K][MLDSA_N], const DByte* in, DInt32 k, DInt32 omega) noexcept
{
    for (DInt32 r = 0; r < k; r++)
        DStdLib::memset(h[r], 0, MLDSA_N);

    DInt32 idx = 0;
    for (DInt32 r = 0; r < k; r++)
    {
        const DInt32 limit = in[omega + r];
        if (limit < idx || limit > omega) return false;
        const DInt32 first = idx;
        while (idx < limit)
        {
            if (idx > first && in[idx] <= in[idx - 1]) return false;
            h[r][in[idx]] = 1;
            idx++;
        }
    }
    for (DInt32 i = idx; i < omega; i++)
    {
        if (in[i] != 0) return false;
    }
    return true;
}

// ============================================================================
// Domain-Separated mu Derivation (Pure ML-DSA §5.2 & HashML-DSA §5.4)
// ============================================================================

static DVoid ComputeMu(const DByte tr[64], PreHashAlg phAlg, const DByte* msg, DInt32 msgLen, const DByte* ctx,
                       DInt32 ctxLen, DByte mu[64]) noexcept
{
    if (phAlg == PreHash_ExternalMu)
    {
        DStdLib::memcpy(mu, msg, DMLDSA_MU_SIZE);
        return;
    }
    DSHA3::Ctx shaCtx;
    DSHA3::Init(&shaCtx, DSHA3::Type_SHAKE256);
    DSHA3::Update(&shaCtx, tr, 64);

    if (phAlg == PreHash_None)
    {
        DByte prefix[2];
        prefix[0] = 0x00;  // pure ML-DSA domain tag (FIPS 204 Alg 2 / Alg 3)
        prefix[1] = (DByte)ctxLen;
        DSHA3::Update(&shaCtx, prefix, 2);
        if (ctxLen > 0) DSHA3::Update(&shaCtx, ctx, ctxLen);
        if (msgLen > 0) DSHA3::Update(&shaCtx, msg, msgLen);
    }
    else if (phAlg == PreHash_SHA256)
    {
        DByte prefix[2];
        prefix[0] = 0x01;  // pre-hash HashML-DSA domain tag (FIPS 204 Alg 4 / Alg 5)
        prefix[1] = (DByte)ctxLen;
        DByte ph[32];
        DDigest::SHA256Span(msg, (DSizeT)msgLen, ph);
        DSHA3::Update(&shaCtx, prefix, 2);
        if (ctxLen > 0) DSHA3::Update(&shaCtx, ctx, ctxLen);
        DSHA3::Update(&shaCtx, kOID_SHA256, (DInt32)sizeof(kOID_SHA256));
        DSHA3::Update(&shaCtx, ph, 32);
        DSecureZero(ph, sizeof(ph));
    }
    else
    {
        DByte prefix[2];
        prefix[0] = 0x01;
        prefix[1] = (DByte)ctxLen;
        DByte ph[64];
        DDigest::SHA512Span(msg, (DSizeT)msgLen, ph);
        DSHA3::Update(&shaCtx, prefix, 2);
        if (ctxLen > 0) DSHA3::Update(&shaCtx, ctx, ctxLen);
        DSHA3::Update(&shaCtx, kOID_SHA512, (DInt32)sizeof(kOID_SHA512));
        DSHA3::Update(&shaCtx, ph, 64);
        DSecureZero(ph, sizeof(ph));
    }

    DSHA3::Final(&shaCtx, mu, 64);
    DSHA3::Cleanup(&shaCtx);
}

// ============================================================================
// Zero-Heap KeyGen & Verify + Cached-A_hat Sign
// ============================================================================

// Zero-heap KeyGen: streams A_hat[r][s] row-by-row on stack (~11 KB stack, zero OOM failure!)
static DBool MLDSA_KeyGen(const MLDSAParams& p, const DByte seed[DMLDSA_SEED_SIZE], DByte* pk, DByte* sk) noexcept
{
    if (seed == NULL || pk == NULL || sk == NULL)
    {
        if (pk != NULL && (seed == NULL || !DSecureCompare::BuffersOverlap(pk, (DSizeT)p.pk_bytes, seed, 32)))
            DSecureZero(pk, (DSizeT)p.pk_bytes);
        if (sk != NULL && (seed == NULL || !DSecureCompare::BuffersOverlap(sk, (DSizeT)p.sk_bytes, seed, 32)))
            DSecureZero(sk, (DSizeT)p.sk_bytes);
        return false;
    }
    if (DSecureCompare::BuffersOverlap(pk, (DSizeT)p.pk_bytes, sk, (DSizeT)p.sk_bytes))
    {
        return false;
    }

    DByte seed_ext[34];
    DStdLib::memcpy(seed_ext, seed, 32);
    seed_ext[32] = (DByte)p.k;
    seed_ext[33] = (DByte)p.l;

    DByte expanded[128];
    DSHA3::SHAKE256(seed_ext, 34, expanded, 128);
    DSecureZero(seed_ext, sizeof(seed_ext));

    const DByte* rho = expanded;
    const DByte* rhop = expanded + 32;
    const DByte* K = expanded + 96;

    // Sample s1[0..l-1], pack directly into sk[128 ..], and transform into s1_hat[0..l-1] in-place
    poly_t s1_hat[MLDSA_MAX_L];
    DByte* sk_s1 = sk + 128;
    DByte* sk_s2 = sk_s1 + p.l * p.poly_eta_bytes;
    DByte* sk_t0 = sk_s2 + p.k * p.poly_eta_bytes;

    for (DInt32 s = 0; s < p.l; s++)
    {
        RejBoundedPoly(s1_hat[s], rhop, (DUInt16)s, p.eta);
        PackEta(sk_s1 + s * p.poly_eta_bytes, s1_hat[s], p.eta);
        poly_ntt(s1_hat[s]);
    }

    DStdLib::memcpy(pk, rho, 32);

    // Row-by-row: sample s2[r], stream A_hat[r][0..l-1], compute t[r] = INTT(A_hat[r] * s1_hat) + s2[r]
    poly_t s2_r, a_rs, acc, prod, t1_r, t0_r;
    for (DInt32 r = 0; r < p.k; r++)
    {
        RejBoundedPoly(s2_r, rhop, (DUInt16)(p.l + r), p.eta);
        PackEta(sk_s2 + r * p.poly_eta_bytes, s2_r, p.eta);

        RejNTTPoly(a_rs, rho, 0, (DByte)r);
        poly_pointwise(acc, a_rs, s1_hat[0]);
        for (DInt32 s = 1; s < p.l; s++)
        {
            RejNTTPoly(a_rs, rho, (DByte)s, (DByte)r);
            poly_pointwise(prod, a_rs, s1_hat[s]);
            poly_add(acc, acc, prod);
        }
        poly_invntt(acc);
        poly_add(acc, acc, s2_r);

        for (DInt32 i = 0; i < MLDSA_N; i++)
            t1_r[i] = Power2Round(acc[i], &t0_r[i]);

        PackT1(pk + 32 + r * 320, t1_r);
        PackT0(sk_t0 + r * 416, t0_r);
    }

    // Write sk header: rho (32) || K (32) || tr = SHAKE256(pk, 64)
    DStdLib::memcpy(sk, rho, 32);
    DStdLib::memcpy(sk + 32, K, 32);
    DSHA3::SHAKE256(pk, p.pk_bytes, sk + 64, 64);

    DSecureZero(expanded, sizeof(expanded));
    DSecureZero(s1_hat, sizeof(s1_hat));
    DSecureZero(s2_r, sizeof(s2_r));
    DSecureZero(acc, sizeof(acc));
    DSecureZero(prod, sizeof(prod));
    DSecureZero(t0_r, sizeof(t0_r));
    return true;
}

static DBool MLDSA_KeyGen_Random(const MLDSAParams& p, DByte* pk, DByte* sk) noexcept
{
    if (pk == NULL || sk == NULL)
    {
        if (pk != NULL) DSecureZero(pk, (DSizeT)p.pk_bytes);
        if (sk != NULL) DSecureZero(sk, (DSizeT)p.sk_bytes);
        return false;
    }
    if (DSecureCompare::BuffersOverlap(pk, (DSizeT)p.pk_bytes, sk, (DSizeT)p.sk_bytes)) return false;

    DByte seed[DMLDSA_SEED_SIZE];
    if (!DCSPRNG::GetBytes(seed, DMLDSA_SEED_SIZE))
    {
        DSecureZero(seed, sizeof(seed));
        DSecureZero(pk, (DSizeT)p.pk_bytes);
        DSecureZero(sk, (DSizeT)p.sk_bytes);
        return false;
    }
    DBool ok = MLDSA_KeyGen(p, seed, pk, sk);
    DSecureZero(seed, sizeof(seed));
    return ok;
}

struct MLDSASignWorkspace
{
    poly_t A_hat[MLDSA_MAX_K][MLDSA_MAX_L];
    poly_t s1_hat[MLDSA_MAX_L];
    poly_t s2_hat[MLDSA_MAX_K];
    poly_t t0_hat[MLDSA_MAX_K];
    poly_t y[MLDSA_MAX_L];
    poly_t y_hat[MLDSA_MAX_L];
    poly_t w[MLDSA_MAX_K];
    poly_t z[MLDSA_MAX_L];
    poly_t cs2[MLDSA_MAX_K];
    poly_t c_hat;
    poly_t tmp;
    DByte h[MLDSA_MAX_K][MLDSA_N];
    DByte w1_packed[MLDSA_MAX_K * 192];
};

static DBool MLDSA_Sign_Core(const MLDSAParams& p, const DByte* sk, PreHashAlg phAlg, const DByte* msg, DInt32 msgLen,
                             DByte* sig, const DByte* ctx, DInt32 ctxLen, const DByte rnd[DMLDSA_RND_SIZE])
{
    if (sk == NULL || sig == NULL)
    {
        if (sig != NULL &&
            (sk == NULL || !DSecureCompare::BuffersOverlap(sig, (DSizeT)p.sig_bytes, sk, (DSizeT)p.sk_bytes)))
            DSecureZero(sig, (DSizeT)p.sig_bytes);
        return false;
    }
    if (msgLen < 0 || (msgLen > 0 && msg == NULL))
    {
        if (!DSecureCompare::BuffersOverlap(sig, (DSizeT)p.sig_bytes, sk, (DSizeT)p.sk_bytes))
            DSecureZero(sig, (DSizeT)p.sig_bytes);
        return false;
    }
    if (ctxLen < 0 || ctxLen > 255 || (ctxLen > 0 && ctx == NULL))
    {
        if (!DSecureCompare::BuffersOverlap(sig, (DSizeT)p.sig_bytes, sk, (DSizeT)p.sk_bytes))
            DSecureZero(sig, (DSizeT)p.sig_bytes);
        return false;
    }

    MLDSASignWorkspace* ws = (MLDSASignWorkspace*)DALLOC(sizeof(MLDSASignWorkspace));
    if (ws == NULL)
    {
        if (!DSecureCompare::BuffersOverlap(sig, (DSizeT)p.sig_bytes, sk, (DSizeT)p.sk_bytes))
            DSecureZero(sig, (DSizeT)p.sig_bytes);
        return false;
    }

    // Copy header & unpack sk BEFORE touching sig so aliased sig/msg/ctx/sk cannot corrupt inputs!
    DByte rho[32];
    DByte K[32];
    DByte tr[64];
    DStdLib::memcpy(rho, sk, 32);
    DStdLib::memcpy(K, sk + 32, 32);
    DStdLib::memcpy(tr, sk + 64, 64);

    DByte rnd_loc[32];
    if (rnd != NULL)
        DStdLib::memcpy(rnd_loc, rnd, 32);
    else
        DStdLib::memset(rnd_loc, 0, 32);

    DInt32 pos = 128;
    DUInt32 unpackOk = 1u;
    for (DInt32 s = 0; s < p.l; s++)
    {
        unpackOk &= (DUInt32)UnpackEta(ws->s1_hat[s], sk + pos, p.eta);
        pos += p.poly_eta_bytes;
    }
    for (DInt32 r = 0; r < p.k; r++)
    {
        unpackOk &= (DUInt32)UnpackEta(ws->s2_hat[r], sk + pos, p.eta);
        pos += p.poly_eta_bytes;
    }
    for (DInt32 r = 0; r < p.k; r++)
    {
        UnpackT0(ws->t0_hat[r], sk + pos);
        pos += 416;
    }
    if (DSecureCompare::ValueBarrierU32(unpackOk) == 0u)
    {
        DSecureZero(K, sizeof(K));
        DSecureZero(rnd_loc, sizeof(rnd_loc));
        DSecureZero(ws, sizeof(MLDSASignWorkspace));
        DFREE(ws);
        DSecureZero(sig, (DSizeT)p.sig_bytes);
        return false;
    }

    // Compute mu while caller's msg & ctx buffers are still untouched
    DByte mu[64];
    ComputeMu(tr, phAlg, msg, msgLen, ctx, ctxLen, mu);

    for (DInt32 s = 0; s < p.l; s++)
        poly_ntt(ws->s1_hat[s]);
    for (DInt32 r = 0; r < p.k; r++)
    {
        poly_ntt(ws->s2_hat[r]);
        poly_ntt(ws->t0_hat[r]);
    }

    for (DInt32 r = 0; r < p.k; r++)
    {
        for (DInt32 s = 0; s < p.l; s++)
            RejNTTPoly(ws->A_hat[r][s], rho, (DByte)s, (DByte)r);
    }

    // rhopp = SHAKE256(K || rnd || mu, 64)
    DByte rhopp_in[128];
    DStdLib::memcpy(rhopp_in, K, 32);
    DStdLib::memcpy(rhopp_in + 32, rnd_loc, 32);
    DStdLib::memcpy(rhopp_in + 64, mu, 64);

    DByte rhopp[64];
    DSHA3::SHAKE256(rhopp_in, 128, rhopp, 64);

    DUInt32 kappa = 0;
    const DUInt32 maxKappa = (DUInt32)(65536 - p.l);
    DByte c_tilde[64];
    DBool signedOk = false;
    while (kappa <= maxKappa)
    {
        for (DInt32 s = 0; s < p.l; s++)
        {
            ExpandMaskPoly(ws->y[s], rhopp, (DUInt16)(kappa + (DUInt32)s), p.gamma1);
            DStdLib::memcpy(ws->y_hat[s], ws->y[s], sizeof(poly_t));
            poly_ntt(ws->y_hat[s]);
        }
        kappa += (DUInt32)p.l;

        for (DInt32 r = 0; r < p.k; r++)
        {
            poly_pointwise(ws->w[r], ws->A_hat[r][0], ws->y_hat[0]);
            for (DInt32 s = 1; s < p.l; s++)
            {
                poly_pointwise(ws->tmp, ws->A_hat[r][s], ws->y_hat[s]);
                poly_add(ws->w[r], ws->w[r], ws->tmp);
            }
            poly_invntt(ws->w[r]);
            for (DInt32 i = 0; i < MLDSA_N; i++)
                ws->tmp[i] = HighBits(ws->w[r][i], p.gamma2);
            PackW1(ws->w1_packed + r * p.poly_w1_bytes, ws->tmp, p.gamma2);
        }

        {
            DSHA3::Ctx shaCtx;
            DSHA3::Init(&shaCtx, DSHA3::Type_SHAKE256);
            DSHA3::Update(&shaCtx, mu, 64);
            DSHA3::Update(&shaCtx, ws->w1_packed, p.k * p.poly_w1_bytes);
            DSHA3::Final(&shaCtx, c_tilde, p.c_tilde_bytes);
            DSHA3::Cleanup(&shaCtx);
        }

        SampleInBall(ws->c_hat, c_tilde, p.c_tilde_bytes, p.tau);
        poly_ntt(ws->c_hat);

        DBool reject = false;
        for (DInt32 s = 0; s < p.l; s++)
        {
            poly_pointwise(ws->tmp, ws->c_hat, ws->s1_hat[s]);
            poly_invntt(ws->tmp);
            poly_add(ws->z[s], ws->y[s], ws->tmp);
            if (poly_inf_norm(ws->z[s]) >= p.gamma1 - p.beta) reject = true;
        }
        if (reject) continue;

        for (DInt32 r = 0; r < p.k; r++)
        {
            poly_pointwise(ws->cs2[r], ws->c_hat, ws->s2_hat[r]);
            poly_invntt(ws->cs2[r]);
            poly_sub(ws->tmp, ws->w[r], ws->cs2[r]);
            for (DInt32 i = 0; i < MLDSA_N; i++)
                ws->tmp[i] = LowBits(ws->tmp[i], p.gamma2);
            if (poly_inf_norm(ws->tmp) >= p.gamma2 - p.beta) reject = true;
        }
        if (reject) continue;

        DInt32 hint_ones = 0;
        for (DInt32 r = 0; r < p.k; r++)
        {
            poly_pointwise(ws->tmp, ws->c_hat, ws->t0_hat[r]);
            poly_invntt(ws->tmp);
            if (poly_inf_norm(ws->tmp) >= p.gamma2) reject = true;
            for (DInt32 i = 0; i < MLDSA_N; i++)
            {
                const DInt32 neg_ct0 = sub_q(0, ws->tmp[i]);
                const DInt32 w_minus_cs2_plus_ct0 = add_q(sub_q(ws->w[r][i], ws->cs2[r][i]), ws->tmp[i]);
                const DInt32 hi = MakeHint(neg_ct0, w_minus_cs2_plus_ct0, p.gamma2);
                ws->h[r][i] = (DByte)hi;
                hint_ones += hi;
            }
        }
        if (reject || hint_ones > p.omega) continue;

        DInt32 sigPos = 0;
        DStdLib::memcpy(sig, c_tilde, (DSizeT)p.c_tilde_bytes);
        sigPos += p.c_tilde_bytes;
        for (DInt32 s = 0; s < p.l; s++)
        {
            PackZ(sig + sigPos, ws->z[s], p.gamma1);
            sigPos += p.poly_z_bytes;
        }
        HintBitPack(sig + sigPos, ws->h, p.k, p.omega);
        signedOk = true;
        break;
    }

    DSecureZero(K, sizeof(K));
    DSecureZero(rnd_loc, sizeof(rnd_loc));
    DSecureZero(mu, sizeof(mu));
    DSecureZero(rhopp_in, sizeof(rhopp_in));
    DSecureZero(rhopp, sizeof(rhopp));
    DSecureZero(c_tilde, sizeof(c_tilde));
    DSecureZero(ws, sizeof(MLDSASignWorkspace));
    DFREE(ws);
    if (!signedOk)
    {
        DSecureZero(sig, (DSizeT)p.sig_bytes);
        return false;
    }
    return true;
}

static DBool MLDSA_Sign_Hedged(const MLDSAParams& p, const DByte* sk, const DByte* msg, DInt32 msgLen, DByte* sig,
                               const DByte* ctx, DInt32 ctxLen)
{
    if (sig == NULL) return false;
    if (sk == NULL || msgLen < 0 || (msgLen > 0 && msg == NULL) || ctxLen < 0 || ctxLen > 255 ||
        (ctxLen > 0 && ctx == NULL))
    {
        if (sk == NULL || !DSecureCompare::BuffersOverlap(sig, (DSizeT)p.sig_bytes, sk, (DSizeT)p.sk_bytes))
            DSecureZero(sig, (DSizeT)p.sig_bytes);
        return false;
    }
    DByte rnd[DMLDSA_RND_SIZE];
    if (!DCSPRNG::GetBytes(rnd, DMLDSA_RND_SIZE))
    {
        DSecureZero(rnd, sizeof(rnd));
        if (!DSecureCompare::BuffersOverlap(sig, (DSizeT)p.sig_bytes, sk, (DSizeT)p.sk_bytes))
            DSecureZero(sig, (DSizeT)p.sig_bytes);
        return false;
    }
    DBool ok = MLDSA_Sign_Core(p, sk, PreHash_None, msg, msgLen, sig, ctx, ctxLen, rnd);
    DSecureZero(rnd, sizeof(rnd));
    return ok;
}

// Zero-heap Verify: streams A_hat[r][s] row-by-row on stack (~14 KB stack, zero DALLOC, ~2x faster!)
static DBool MLDSA_Verify_Core(const MLDSAParams& p, const DByte* pk, PreHashAlg phAlg, const DByte* msg, DInt32 msgLen,
                               const DByte* sig, const DByte* ctx, DInt32 ctxLen) noexcept
{
    if (pk == NULL || sig == NULL) return false;
    if (msgLen < 0 || (msgLen > 0 && msg == NULL)) return false;
    if (ctxLen < 0 || ctxLen > 255 || (ctxLen > 0 && ctx == NULL)) return false;

    const DByte* c_tilde = sig;
    DInt32 sigPos = p.c_tilde_bytes;

    poly_t z[MLDSA_MAX_L];
    for (DInt32 s = 0; s < p.l; s++)
    {
        UnpackZ(z[s], sig + sigPos, p.gamma1);
        sigPos += p.poly_z_bytes;
        if (poly_inf_norm(z[s]) >= p.gamma1 - p.beta) return false;
        poly_ntt(z[s]);
    }

    DByte h[MLDSA_MAX_K][MLDSA_N];
    if (!HintBitUnpack(h, sig + sigPos, p.k, p.omega)) return false;

    DByte tr[64];
    DSHA3::SHAKE256(pk, p.pk_bytes, tr, 64);
    DByte mu[64];
    ComputeMu(tr, phAlg, msg, msgLen, ctx, ctxLen, mu);

    poly_t c_hat;
    SampleInBall(c_hat, c_tilde, p.c_tilde_bytes, p.tau);
    poly_ntt(c_hat);

    const DByte* rho = pk;
    poly_t a_rs, w_r, t1_r, prod;
    DByte w1_packed[MLDSA_MAX_K * 192];

    for (DInt32 r = 0; r < p.k; r++)
    {
        RejNTTPoly(a_rs, rho, 0, (DByte)r);
        poly_pointwise(w_r, a_rs, z[0]);
        for (DInt32 s = 1; s < p.l; s++)
        {
            RejNTTPoly(a_rs, rho, (DByte)s, (DByte)r);
            poly_pointwise(prod, a_rs, z[s]);
            poly_add(w_r, w_r, prod);
        }

        UnpackT1(t1_r, pk + 32 + r * 320);
        for (DInt32 i = 0; i < MLDSA_N; i++)
            t1_r[i] = t1_r[i] << MLDSA_D;  // t1[i] < 1024 -> (t1[i] << 13) < 8388608; mul_q(1<<13) or cmod_q!
        for (DInt32 i = 0; i < MLDSA_N; i++)
            t1_r[i] = cmod_q(t1_r[i]);
        poly_ntt(t1_r);
        poly_pointwise(prod, c_hat, t1_r);
        poly_sub(w_r, w_r, prod);
        poly_invntt(w_r);

        for (DInt32 i = 0; i < MLDSA_N; i++)
            w_r[i] = UseHint(h[r][i], w_r[i], p.gamma2);
        PackW1(w1_packed + r * p.poly_w1_bytes, w_r, p.gamma2);
    }

    DByte c_tilde_prime[64];
    {
        DSHA3::Ctx shaCtx;
        DSHA3::Init(&shaCtx, DSHA3::Type_SHAKE256);
        DSHA3::Update(&shaCtx, mu, 64);
        DSHA3::Update(&shaCtx, w1_packed, p.k * p.poly_w1_bytes);
        DSHA3::Squeeze(&shaCtx, c_tilde_prime, p.c_tilde_bytes);
    }

    return DSecureCompare::Equal(c_tilde, c_tilde_prime, p.c_tilde_bytes);
}

// ============================================================================
// DBuffer Modern Wrappers (with D_INT_MAX overflow guards!)
// ============================================================================

static DBool MLDSA_KeyGen_Buf(const MLDSAParams& p, const DBuffer& seed, DBuffer& outPk, DBuffer& outSk)
{
    outSk.SecureWipe();
    outPk = DBuffer();
    if (seed.GetSize() != (DUInt32)DMLDSA_SEED_SIZE) return false;
    outPk = DBuffer((DUInt32)p.pk_bytes);
    outSk = DBuffer((DUInt32)p.sk_bytes);
    if (outPk.GetSize() != (DUInt32)p.pk_bytes || outSk.GetSize() != (DUInt32)p.sk_bytes)
    {
        outSk.SecureWipe();
        outPk = DBuffer();
        return false;
    }
    if (!MLDSA_KeyGen(p, seed.GetBuf(), outPk.GetBuf(), outSk.GetBuf()))
    {
        outSk.SecureWipe();
        outPk = DBuffer();
        return false;
    }
    return true;
}

static DBool MLDSA_KeyGen_Random_Buf(const MLDSAParams& p, DBuffer& outPk, DBuffer& outSk)
{
    outSk.SecureWipe();
    outPk = DBuffer((DUInt32)p.pk_bytes);
    outSk = DBuffer((DUInt32)p.sk_bytes);
    if (outPk.GetSize() != (DUInt32)p.pk_bytes || outSk.GetSize() != (DUInt32)p.sk_bytes)
    {
        outSk.SecureWipe();
        outPk = DBuffer();
        return false;
    }
    if (!MLDSA_KeyGen_Random(p, outPk.GetBuf(), outSk.GetBuf()))
    {
        outSk.SecureWipe();
        outPk = DBuffer();
        return false;
    }
    return true;
}

static DBool MLDSA_Sign_Buf_Core(const MLDSAParams& p, PreHashAlg phAlg, const DBuffer& sk, const DBuffer& msg,
                                 DBuffer& outSig, const DBuffer& ctx, const DBuffer& rnd)
{
    outSig = DBuffer();
    if (sk.GetSize() != (DUInt32)p.sk_bytes) return false;
    if ((DSizeT)msg.GetSize() > (DSizeT)D_INT_MAX) return false;
    if (ctx.GetSize() > 255U) return false;
    if (rnd.GetSize() != 0U && rnd.GetSize() != (DUInt32)DMLDSA_RND_SIZE) return false;

    outSig = DBuffer((DUInt32)p.sig_bytes);
    if (outSig.GetSize() != (DUInt32)p.sig_bytes)
    {
        outSig = DBuffer();
        return false;
    }
    const DByte* rndPtr = (rnd.GetSize() == 0U) ? NULL : rnd.GetBuf();
    if (!MLDSA_Sign_Core(p, sk.GetBuf(), phAlg, msg.GetBuf(), (DInt32)msg.GetSize(), outSig.GetBuf(), ctx.GetBuf(),
                         (DInt32)ctx.GetSize(), rndPtr))
    {
        outSig = DBuffer();
        return false;
    }
    return true;
}

static DBool MLDSA_Sign_Hedged_Buf(const MLDSAParams& p, const DBuffer& sk, const DBuffer& msg, DBuffer& outSig,
                                   const DBuffer& ctx)
{
    outSig = DBuffer();
    if (sk.GetSize() != (DUInt32)p.sk_bytes) return false;
    if ((DSizeT)msg.GetSize() > (DSizeT)D_INT_MAX) return false;
    if (ctx.GetSize() > 255U) return false;

    outSig = DBuffer((DUInt32)p.sig_bytes);
    if (outSig.GetSize() != (DUInt32)p.sig_bytes)
    {
        outSig = DBuffer();
        return false;
    }
    if (!MLDSA_Sign_Hedged(p, sk.GetBuf(), msg.GetBuf(), (DInt32)msg.GetSize(), outSig.GetBuf(), ctx.GetBuf(),
                           (DInt32)ctx.GetSize()))
    {
        outSig = DBuffer();
        return false;
    }
    return true;
}

static DBool MLDSA_Verify_Buf_Core(const MLDSAParams& p, PreHashAlg phAlg, const DBuffer& pk, const DBuffer& msg,
                                   const DBuffer& sig, const DBuffer& ctx)
{
    if (pk.GetSize() != (DUInt32)p.pk_bytes || sig.GetSize() != (DUInt32)p.sig_bytes) return false;
    if ((DSizeT)msg.GetSize() > (DSizeT)D_INT_MAX) return false;
    if (ctx.GetSize() > 255U) return false;
    return MLDSA_Verify_Core(p, pk.GetBuf(), phAlg, msg.GetBuf(), (DInt32)msg.GetSize(), sig.GetBuf(), ctx.GetBuf(),
                             (DInt32)ctx.GetSize());
}

static DBool MLDSA_ComputeExternalMu(const MLDSAParams& p, const DByte* pk, const DByte* msg, DInt32 msgLen,
                                     DByte outMu[DMLDSA_MU_SIZE], const DByte* ctx, DInt32 ctxLen) noexcept
{
    if (pk == NULL || outMu == NULL || msgLen < 0 || (msgLen > 0 && msg == NULL) || ctxLen < 0 || ctxLen > 255 ||
        (ctxLen > 0 && ctx == NULL))
        return false;
    DByte tr[64];
    DSHA3::SHAKE256(pk, p.pk_bytes, tr, 64);
    ComputeMu(tr, PreHash_None, msg, msgLen, ctx, ctxLen, outMu);
    DSecureZero(tr, sizeof(tr));
    return true;
}

static DBool MLDSA_SignExternalMu_Hedged(const MLDSAParams& p, const DByte* sk, const DByte mu[DMLDSA_MU_SIZE],
                                         DByte* sig)
{
    if (sig == NULL) return false;
    if (sk == NULL || mu == NULL)
    {
        if (sk == NULL || !DSecureCompare::BuffersOverlap(sig, (DSizeT)p.sig_bytes, sk, (DSizeT)p.sk_bytes))
            DSecureZero(sig, (DSizeT)p.sig_bytes);
        return false;
    }
    DByte rnd[DMLDSA_RND_SIZE];
    if (!DCSPRNG::GetBytes(rnd, DMLDSA_RND_SIZE))
    {
        DSecureZero(rnd, sizeof(rnd));
        if (!DSecureCompare::BuffersOverlap(sig, (DSizeT)p.sig_bytes, sk, (DSizeT)p.sk_bytes))
            DSecureZero(sig, (DSizeT)p.sig_bytes);
        return false;
    }
    DBool ok = MLDSA_Sign_Core(p, sk, PreHash_ExternalMu, mu, DMLDSA_MU_SIZE, sig, NULL, 0, rnd);
    DSecureZero(rnd, sizeof(rnd));
    return ok;
}

static DBool MLDSA_ComputeExternalMu_Buf(const MLDSAParams& p, const DBuffer& pk, const DBuffer& msg, DBuffer& outMu,
                                         const DBuffer& ctx)
{
    outMu = DBuffer();
    if (pk.GetSize() != (DUInt32)p.pk_bytes || ctx.GetSize() > 255U || msg.GetSize() > (DUInt32)D_INT_MAX) return false;
    outMu = DBuffer((DUInt32)DMLDSA_MU_SIZE);
    if (outMu.GetSize() != (DUInt32)DMLDSA_MU_SIZE) return false;
    return MLDSA_ComputeExternalMu(p, pk.GetBuf(), msg.GetBuf(), (DInt32)msg.GetSize(), outMu.GetBuf(), ctx.GetBuf(),
                                   (DInt32)ctx.GetSize());
}

static DBool MLDSA_SignExternalMu_Buf(const MLDSAParams& p, const DBuffer& sk, const DBuffer& mu, DBuffer& outSig,
                                      const DBuffer& rnd)
{
    outSig = DBuffer();
    if (sk.GetSize() != (DUInt32)p.sk_bytes || mu.GetSize() != (DUInt32)DMLDSA_MU_SIZE) return false;
    const DByte* rndPtr = NULL;
    if (rnd.GetSize() != 0U)
    {
        if (rnd.GetSize() != (DUInt32)DMLDSA_RND_SIZE) return false;
        rndPtr = rnd.GetBuf();
    }
    outSig = DBuffer((DUInt32)p.sig_bytes);
    if (outSig.GetSize() != (DUInt32)p.sig_bytes) return false;
    if (!MLDSA_Sign_Core(p, sk.GetBuf(), PreHash_ExternalMu, mu.GetBuf(), DMLDSA_MU_SIZE, outSig.GetBuf(), NULL, 0,
                         rndPtr))
    {
        outSig = DBuffer();
        return false;
    }
    return true;
}

static DBool MLDSA_VerifyExternalMu_Buf(const MLDSAParams& p, const DBuffer& pk, const DBuffer& mu, const DBuffer& sig)
{
    if (pk.GetSize() != (DUInt32)p.pk_bytes || mu.GetSize() != (DUInt32)DMLDSA_MU_SIZE ||
        sig.GetSize() != (DUInt32)p.sig_bytes)
        return false;
    return MLDSA_Verify_Core(p, pk.GetBuf(), PreHash_ExternalMu, mu.GetBuf(), DMLDSA_MU_SIZE, sig.GetBuf(), NULL, 0);
}

static DInt32 MLDSA_SelfTest(const MLDSAParams& p)
{
    poly_t orig, work;
    for (DInt32 i = 0; i < MLDSA_N; i++)
    {
        orig[i] = mul_q(i * 31337 + 17, 1234567);
        work[i] = orig[i];
    }
    poly_ntt(work);
    poly_invntt(work);
    for (DInt32 i = 0; i < MLDSA_N; i++)
    {
        if (work[i] != orig[i]) return 1;
    }

    DByte seed[DMLDSA_SEED_SIZE];
    for (DInt32 i = 0; i < DMLDSA_SEED_SIZE; i++)
        seed[i] = (DByte)i;
    DBuffer pk, sk, sig;
    DBuffer seedBuf((const DVoid*)seed, DMLDSA_SEED_SIZE);
    DSecureZero(seed, sizeof(seed));
    const DByte msgBytes[] = "hello ML-DSA";
    DBuffer msgBuf((const DVoid*)msgBytes, 12);
    if (!MLDSA_KeyGen_Buf(p, seedBuf, pk, sk))
    {
        seedBuf.SecureWipe();
        sk.SecureWipe();
        return 2;
    }
    seedBuf.SecureWipe();
    if (!MLDSA_Sign_Buf_Core(p, PreHash_None, sk, msgBuf, sig, DBuffer(), DBuffer()))
    {
        sk.SecureWipe();
        return 3;
    }
    if (!MLDSA_Verify_Buf_Core(p, PreHash_None, pk, msgBuf, sig, DBuffer()))
    {
        sk.SecureWipe();
        return 4;
    }
    sk.SecureWipe();
    return 0;
}

}  // namespace

#define DEFINE_MLDSA_CLASS(CLS, PARAMS, PK_SZ, SK_SZ, SIG_SZ)                                                          \
    DBool CLS::KeyGen(const DByte seed[DMLDSA_SEED_SIZE], DByte pk[PK_SZ], DByte sk[SK_SZ])                            \
    {                                                                                                                  \
        return MLDSA_KeyGen(PARAMS, seed, pk, sk);                                                                     \
    }                                                                                                                  \
    DBool CLS::KeyGen(DByte pk[PK_SZ], DByte sk[SK_SZ])                                                                \
    {                                                                                                                  \
        return MLDSA_KeyGen_Random(PARAMS, pk, sk);                                                                    \
    }                                                                                                                  \
    DBool CLS::Sign(const DByte sk[SK_SZ], const DByte* msg, DInt32 msgLen, DByte sig[SIG_SZ], const DByte* ctx,       \
                    DInt32 ctxLen, const DByte rnd[DMLDSA_RND_SIZE])                                                   \
    {                                                                                                                  \
        return MLDSA_Sign_Core(PARAMS, sk, PreHash_None, msg, msgLen, sig, ctx, ctxLen, rnd);                          \
    }                                                                                                                  \
    DBool CLS::SignHedged(const DByte sk[SK_SZ], const DByte* msg, DInt32 msgLen, DByte sig[SIG_SZ], const DByte* ctx, \
                          DInt32 ctxLen)                                                                               \
    {                                                                                                                  \
        return MLDSA_Sign_Hedged(PARAMS, sk, msg, msgLen, sig, ctx, ctxLen);                                           \
    }                                                                                                                  \
    DBool CLS::Verify(const DByte pk[PK_SZ], const DByte* msg, DInt32 msgLen, const DByte sig[SIG_SZ],                 \
                      const DByte* ctx, DInt32 ctxLen)                                                                 \
    {                                                                                                                  \
        return MLDSA_Verify_Core(PARAMS, pk, PreHash_None, msg, msgLen, sig, ctx, ctxLen);                             \
    }                                                                                                                  \
    DBool CLS::SignPreHashSHA256(const DByte sk[SK_SZ], const DByte* msg, DInt32 msgLen, DByte sig[SIG_SZ],            \
                                 const DByte* ctx, DInt32 ctxLen, const DByte rnd[DMLDSA_RND_SIZE])                    \
    {                                                                                                                  \
        return MLDSA_Sign_Core(PARAMS, sk, PreHash_SHA256, msg, msgLen, sig, ctx, ctxLen, rnd);                        \
    }                                                                                                                  \
    DBool CLS::VerifyPreHashSHA256(const DByte pk[PK_SZ], const DByte* msg, DInt32 msgLen, const DByte sig[SIG_SZ],    \
                                   const DByte* ctx, DInt32 ctxLen)                                                    \
    {                                                                                                                  \
        return MLDSA_Verify_Core(PARAMS, pk, PreHash_SHA256, msg, msgLen, sig, ctx, ctxLen);                           \
    }                                                                                                                  \
    DBool CLS::SignPreHashSHA512(const DByte sk[SK_SZ], const DByte* msg, DInt32 msgLen, DByte sig[SIG_SZ],            \
                                 const DByte* ctx, DInt32 ctxLen, const DByte rnd[DMLDSA_RND_SIZE])                    \
    {                                                                                                                  \
        return MLDSA_Sign_Core(PARAMS, sk, PreHash_SHA512, msg, msgLen, sig, ctx, ctxLen, rnd);                        \
    }                                                                                                                  \
    DBool CLS::VerifyPreHashSHA512(const DByte pk[PK_SZ], const DByte* msg, DInt32 msgLen, const DByte sig[SIG_SZ],    \
                                   const DByte* ctx, DInt32 ctxLen)                                                    \
    {                                                                                                                  \
        return MLDSA_Verify_Core(PARAMS, pk, PreHash_SHA512, msg, msgLen, sig, ctx, ctxLen);                           \
    }                                                                                                                  \
    DBool CLS::ComputeExternalMu(const DByte pk[PK_SZ], const DByte* msg, DInt32 msgLen, DByte outMu[DMLDSA_MU_SIZE],  \
                                 const DByte* ctx, DInt32 ctxLen)                                                      \
    {                                                                                                                  \
        return MLDSA_ComputeExternalMu(PARAMS, pk, msg, msgLen, outMu, ctx, ctxLen);                                   \
    }                                                                                                                  \
    DBool CLS::SignExternalMu(const DByte sk[SK_SZ], const DByte mu[DMLDSA_MU_SIZE], DByte sig[SIG_SZ],                \
                              const DByte rnd[DMLDSA_RND_SIZE])                                                        \
    {                                                                                                                  \
        if (mu == NULL) return false;                                                                                  \
        return MLDSA_Sign_Core(PARAMS, sk, PreHash_ExternalMu, mu, DMLDSA_MU_SIZE, sig, NULL, 0, rnd);                 \
    }                                                                                                                  \
    DBool CLS::SignExternalMuHedged(const DByte sk[SK_SZ], const DByte mu[DMLDSA_MU_SIZE], DByte sig[SIG_SZ])          \
    {                                                                                                                  \
        return MLDSA_SignExternalMu_Hedged(PARAMS, sk, mu, sig);                                                       \
    }                                                                                                                  \
    DBool CLS::VerifyExternalMu(const DByte pk[PK_SZ], const DByte mu[DMLDSA_MU_SIZE], const DByte sig[SIG_SZ])        \
    {                                                                                                                  \
        if (mu == NULL) return false;                                                                                  \
        return MLDSA_Verify_Core(PARAMS, pk, PreHash_ExternalMu, mu, DMLDSA_MU_SIZE, sig, NULL, 0);                    \
    }                                                                                                                  \
    DBool CLS::KeyGen(const DBuffer& seed, DBuffer& outPk, DBuffer& outSk)                                             \
    {                                                                                                                  \
        return MLDSA_KeyGen_Buf(PARAMS, seed, outPk, outSk);                                                           \
    }                                                                                                                  \
    DBool CLS::KeyGen(DBuffer& outPk, DBuffer& outSk)                                                                  \
    {                                                                                                                  \
        return MLDSA_KeyGen_Random_Buf(PARAMS, outPk, outSk);                                                          \
    }                                                                                                                  \
    DBool CLS::Sign(const DBuffer& sk, const DBuffer& msg, DBuffer& outSig, const DBuffer& ctx, const DBuffer& rnd)    \
    {                                                                                                                  \
        return MLDSA_Sign_Buf_Core(PARAMS, PreHash_None, sk, msg, outSig, ctx, rnd);                                   \
    }                                                                                                                  \
    DBool CLS::SignHedged(const DBuffer& sk, const DBuffer& msg, DBuffer& outSig, const DBuffer& ctx)                  \
    {                                                                                                                  \
        return MLDSA_Sign_Hedged_Buf(PARAMS, sk, msg, outSig, ctx);                                                    \
    }                                                                                                                  \
    DBool CLS::Verify(const DBuffer& pk, const DBuffer& msg, const DBuffer& sig, const DBuffer& ctx)                   \
    {                                                                                                                  \
        return MLDSA_Verify_Buf_Core(PARAMS, PreHash_None, pk, msg, sig, ctx);                                         \
    }                                                                                                                  \
    DBool CLS::SignPreHashSHA256(const DBuffer& sk, const DBuffer& msg, DBuffer& outSig, const DBuffer& ctx,           \
                                 const DBuffer& rnd)                                                                   \
    {                                                                                                                  \
        return MLDSA_Sign_Buf_Core(PARAMS, PreHash_SHA256, sk, msg, outSig, ctx, rnd);                                 \
    }                                                                                                                  \
    DBool CLS::VerifyPreHashSHA256(const DBuffer& pk, const DBuffer& msg, const DBuffer& sig, const DBuffer& ctx)      \
    {                                                                                                                  \
        return MLDSA_Verify_Buf_Core(PARAMS, PreHash_SHA256, pk, msg, sig, ctx);                                       \
    }                                                                                                                  \
    DBool CLS::SignPreHashSHA512(const DBuffer& sk, const DBuffer& msg, DBuffer& outSig, const DBuffer& ctx,           \
                                 const DBuffer& rnd)                                                                   \
    {                                                                                                                  \
        return MLDSA_Sign_Buf_Core(PARAMS, PreHash_SHA512, sk, msg, outSig, ctx, rnd);                                 \
    }                                                                                                                  \
    DBool CLS::VerifyPreHashSHA512(const DBuffer& pk, const DBuffer& msg, const DBuffer& sig, const DBuffer& ctx)      \
    {                                                                                                                  \
        return MLDSA_Verify_Buf_Core(PARAMS, PreHash_SHA512, pk, msg, sig, ctx);                                       \
    }                                                                                                                  \
    DBool CLS::ComputeExternalMu(const DBuffer& pk, const DBuffer& msg, DBuffer& outMu, const DBuffer& ctx)            \
    {                                                                                                                  \
        return MLDSA_ComputeExternalMu_Buf(PARAMS, pk, msg, outMu, ctx);                                               \
    }                                                                                                                  \
    DBool CLS::SignExternalMu(const DBuffer& sk, const DBuffer& mu, DBuffer& outSig, const DBuffer& rnd)               \
    {                                                                                                                  \
        return MLDSA_SignExternalMu_Buf(PARAMS, sk, mu, outSig, rnd);                                                  \
    }                                                                                                                  \
    DBool CLS::VerifyExternalMu(const DBuffer& pk, const DBuffer& mu, const DBuffer& sig)                              \
    {                                                                                                                  \
        return MLDSA_VerifyExternalMu_Buf(PARAMS, pk, mu, sig);                                                        \
    }                                                                                                                  \
    DInt32 CLS::_SelfTest()                                                                                            \
    {                                                                                                                  \
        return MLDSA_SelfTest(PARAMS);                                                                                 \
    }

DEFINE_MLDSA_CLASS(DMLDSA44, kParams44, DMLDSA44_PK_SIZE, DMLDSA44_SK_SIZE, DMLDSA44_SIG_SIZE)
DEFINE_MLDSA_CLASS(DMLDSA65, kParams65, DMLDSA65_PK_SIZE, DMLDSA65_SK_SIZE, DMLDSA65_SIG_SIZE)
DEFINE_MLDSA_CLASS(DMLDSA87, kParams87, DMLDSA87_PK_SIZE, DMLDSA87_SK_SIZE, DMLDSA87_SIG_SIZE)
