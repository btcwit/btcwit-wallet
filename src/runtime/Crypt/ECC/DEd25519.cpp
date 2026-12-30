//
//  DEd25519.cpp
//
//  Ed25519 / Ed25519ctx / Ed25519ph (RFC 8032 §5.1) —
//  64-bit 5x51-bit field arithmetic, zero-allocation streaming SHA-512,
//  strict torsion-point rejection, constant-time 4-bit basepoint table,
//  and Shamir's double-scalar verification.
//

#include "DEd25519.h"
#include "Base/DAtomic.h"
#include "Base/DByteOrder.h"
#include "Base/DStdLib.h"
#include "Crypt/DRBG/DCSPRNG.h"
#include "Crypt/ECC/DECCConstTime.h"
#include "Crypt/Hash/DDigest.h"
#include "Crypt/Misc/DCPUFeature.h"
#include "Crypt/Misc/DSecureCompare.h"

namespace
{

// ============================================================================
// GF(2^255 - 19) in 5 x 51-bit limbs
// ============================================================================

typedef DUInt64 fe[5];

static constexpr DUInt64 kMask51 = (1ULL << 51) - 1ULL;

struct FeConst
{
    DUInt64 v[5];
};

static constexpr FeConst make_fe(DUInt64 w0, DUInt64 w1, DUInt64 w2, DUInt64 w3) noexcept
{
    return { {
        w0 & kMask51,
        ((w0 >> 51) | (w1 << 13)) & kMask51,
        ((w1 >> 38) | (w2 << 26)) & kMask51,
        ((w2 >> 25) | (w3 << 39)) & kMask51,
        (w3 >> 12) & kMask51,
    } };
}

// d = -121665 / 121666 mod p
static constexpr FeConst FE_D =
    make_fe(0x75eb4dca135978a3ULL, 0x00700a4d4141d8abULL, 0x8cc740797779e898ULL, 0x52036cee2b6ffe73ULL);

// 2*d mod p
static constexpr FeConst FE_D2 =
    make_fe(0xebd69b9426b2f159ULL, 0x00e0149a8283b156ULL, 0x198e80f2eef3d130ULL, 0x2406d9dc56dffce7ULL);

// Basepoint B = (BX, BY), BY = 4/5 mod p
static constexpr FeConst FE_BX =
    make_fe(0xc9562d608f25d51aULL, 0x692cc7609525a7b2ULL, 0xc0a4e231fdd6dc5cULL, 0x216936d3cd6e53feULL);

static constexpr FeConst FE_BY =
    make_fe(0x6666666666666658ULL, 0x6666666666666666ULL, 0x6666666666666666ULL, 0x6666666666666666ULL);

// sqrt(-1) = 2^((p-1)/4) mod p
static constexpr FeConst FE_SQRT_M1 =
    make_fe(0xc4ee1b274a0ea0b0ULL, 0x2f431806ad2fe478ULL, 0x2b4d00993dfbd7a7ULL, 0x2b8324804fc1df0bULL);

static D_FORCE_INLINE DVoid fe_zero(fe out) noexcept
{
    out[0] = out[1] = out[2] = out[3] = out[4] = 0ULL;
}

static D_FORCE_INLINE DVoid fe_one(fe out) noexcept
{
    out[0] = 1ULL;
    out[1] = out[2] = out[3] = out[4] = 0ULL;
}

static D_FORCE_INLINE DVoid fe_copy(fe out, const fe a) noexcept
{
    out[0] = a[0];
    out[1] = a[1];
    out[2] = a[2];
    out[3] = a[3];
    out[4] = a[4];
}

static D_FORCE_INLINE DVoid fe_carry(fe h) noexcept
{
    DUInt64 c0 = h[0] >> 51;
    h[0] &= kMask51;
    h[1] += c0;
    DUInt64 c1 = h[1] >> 51;
    h[1] &= kMask51;
    h[2] += c1;
    DUInt64 c2 = h[2] >> 51;
    h[2] &= kMask51;
    h[3] += c2;
    DUInt64 c3 = h[3] >> 51;
    h[3] &= kMask51;
    h[4] += c3;
    DUInt64 c4 = h[4] >> 51;
    h[4] &= kMask51;
    h[0] += c4 * 19ULL;
}

static D_FORCE_INLINE DVoid fe_frombytes(fe out, const DByte s[32]) noexcept
{
    const DUInt64 w0 = DByteOrder::LoadLE64(s + 0);
    const DUInt64 w1 = DByteOrder::LoadLE64(s + 8);
    const DUInt64 w2 = DByteOrder::LoadLE64(s + 16);
    const DUInt64 w3 = DByteOrder::LoadLE64(s + 24) & 0x7FFFFFFFFFFFFFFFULL;

    out[0] = w0 & kMask51;
    out[1] = ((w0 >> 51) | (w1 << 13)) & kMask51;
    out[2] = ((w1 >> 38) | (w2 << 26)) & kMask51;
    out[3] = ((w2 >> 25) | (w3 << 39)) & kMask51;
    out[4] = (w3 >> 12) & kMask51;
}

static DVoid fe_tobytes(DByte s[32], const fe h) noexcept
{
    fe t;
    fe_copy(t, h);
    fe_carry(t);
    fe_carry(t);

    DUInt64 q = (t[0] + 19ULL) >> 51;
    q = (t[1] + q) >> 51;
    q = (t[2] + q) >> 51;
    q = (t[3] + q) >> 51;
    q = (t[4] + q) >> 51;
    q = DECCConstTime::ValueBarrier_U64(q);

    t[0] += 19ULL * q;
    DUInt64 c0 = t[0] >> 51;
    t[0] &= kMask51;
    t[1] += c0;
    DUInt64 c1 = t[1] >> 51;
    t[1] &= kMask51;
    t[2] += c1;
    DUInt64 c2 = t[2] >> 51;
    t[2] &= kMask51;
    t[3] += c2;
    DUInt64 c3 = t[3] >> 51;
    t[3] &= kMask51;
    t[4] += c3;
    t[4] &= kMask51;

    DByteOrder::StoreLE64(s + 0, t[0] | (t[1] << 51));
    DByteOrder::StoreLE64(s + 8, (t[1] >> 13) | (t[2] << 38));
    DByteOrder::StoreLE64(s + 16, (t[2] >> 26) | (t[3] << 25));
    DByteOrder::StoreLE64(s + 24, (t[3] >> 39) | (t[4] << 12));

    DSecureZero(t, sizeof(t));
}

static D_FORCE_INLINE DVoid fe_add(fe out, const fe a, const fe b) noexcept
{
    out[0] = a[0] + b[0];
    out[1] = a[1] + b[1];
    out[2] = a[2] + b[2];
    out[3] = a[3] + b[3];
    out[4] = a[4] + b[4];
    fe_carry(out);
}

static D_FORCE_INLINE DVoid fe_sub(fe out, const fe a, const fe b) noexcept
{
    out[0] = (a[0] + 0x001FFFFFFFFFFFB4ULL) - b[0];
    out[1] = (a[1] + 0x001FFFFFFFFFFFFCULL) - b[1];
    out[2] = (a[2] + 0x001FFFFFFFFFFFFCULL) - b[2];
    out[3] = (a[3] + 0x001FFFFFFFFFFFFCULL) - b[3];
    out[4] = (a[4] + 0x001FFFFFFFFFFFFCULL) - b[4];
    fe_carry(out);
}

// Carry-free add/sub for intermediate operands feeding directly into fe_mul/fe_sq
// (output limbs stay < 6 * 2^51 < 2^54, well within fe_mul's 64-bit pre-scale & 128-bit accumulator headroom).
static D_FORCE_INLINE DVoid fe_add_nc(fe out, const fe a, const fe b) noexcept
{
    out[0] = a[0] + b[0];
    out[1] = a[1] + b[1];
    out[2] = a[2] + b[2];
    out[3] = a[3] + b[3];
    out[4] = a[4] + b[4];
}

static D_FORCE_INLINE DVoid fe_sub_nc(fe out, const fe a, const fe b) noexcept
{
    out[0] = (a[0] + 0x001FFFFFFFFFFFB4ULL) - b[0];
    out[1] = (a[1] + 0x001FFFFFFFFFFFFCULL) - b[1];
    out[2] = (a[2] + 0x001FFFFFFFFFFFFCULL) - b[2];
    out[3] = (a[3] + 0x001FFFFFFFFFFFFCULL) - b[3];
    out[4] = (a[4] + 0x001FFFFFFFFFFFFCULL) - b[4];
}

static D_FORCE_INLINE DVoid fe_neg(fe out, const fe a) noexcept
{
    fe z;
    fe_zero(z);
    fe_sub(out, z, a);
}

#if defined(__SIZEOF_INT128__)
__extension__ typedef unsigned __int128 duint128_t;

static D_FORCE_INLINE DVoid fe_mul(fe out, const fe f, const fe g) noexcept
{
    const DUInt64 f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
    const DUInt64 g0 = g[0], g1 = g[1], g2 = g[2], g3 = g[3], g4 = g[4];
    const DUInt64 g1_19 = 19ULL * g1;
    const DUInt64 g2_19 = 19ULL * g2;
    const DUInt64 g3_19 = 19ULL * g3;
    const DUInt64 g4_19 = 19ULL * g4;

    duint128_t t0 = (duint128_t)f0 * g0 + (duint128_t)f1 * g4_19 + (duint128_t)f2 * g3_19 + (duint128_t)f3 * g2_19 +
                    (duint128_t)f4 * g1_19;
    duint128_t t1 = (duint128_t)f0 * g1 + (duint128_t)f1 * g0 + (duint128_t)f2 * g4_19 + (duint128_t)f3 * g3_19 +
                    (duint128_t)f4 * g2_19;
    duint128_t t2 = (duint128_t)f0 * g2 + (duint128_t)f1 * g1 + (duint128_t)f2 * g0 + (duint128_t)f3 * g4_19 +
                    (duint128_t)f4 * g3_19;
    duint128_t t3 =
        (duint128_t)f0 * g3 + (duint128_t)f1 * g2 + (duint128_t)f2 * g1 + (duint128_t)f3 * g0 + (duint128_t)f4 * g4_19;
    duint128_t t4 =
        (duint128_t)f0 * g4 + (duint128_t)f1 * g3 + (duint128_t)f2 * g2 + (duint128_t)f3 * g1 + (duint128_t)f4 * g0;

    DUInt64 r0 = (DUInt64)t0 & kMask51;
    t1 += (DUInt64)(t0 >> 51);
    DUInt64 r1 = (DUInt64)t1 & kMask51;
    t2 += (DUInt64)(t1 >> 51);
    DUInt64 r2 = (DUInt64)t2 & kMask51;
    t3 += (DUInt64)(t2 >> 51);
    DUInt64 r3 = (DUInt64)t3 & kMask51;
    t4 += (DUInt64)(t3 >> 51);
    DUInt64 r4 = (DUInt64)t4 & kMask51;
    r0 += (DUInt64)(t4 >> 51) * 19ULL;

    r1 += r0 >> 51;
    r0 &= kMask51;

    out[0] = r0;
    out[1] = r1;
    out[2] = r2;
    out[3] = r3;
    out[4] = r4;
}

static D_FORCE_INLINE DVoid fe_sq(fe out, const fe f) noexcept
{
    const DUInt64 f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
    const DUInt64 f0_2 = 2ULL * f0;
    const DUInt64 f1_2 = 2ULL * f1;
    const DUInt64 f1_38 = 38ULL * f1;
    const DUInt64 f2_38 = 38ULL * f2;
    const DUInt64 f3_38 = 38ULL * f3;
    const DUInt64 f3_19 = 19ULL * f3;
    const DUInt64 f4_19 = 19ULL * f4;

    duint128_t t0 = (duint128_t)f0 * f0 + (duint128_t)f1_38 * f4 + (duint128_t)f2_38 * f3;
    duint128_t t1 = (duint128_t)f0_2 * f1 + (duint128_t)f2_38 * f4 + (duint128_t)f3 * f3_19;
    duint128_t t2 = (duint128_t)f0_2 * f2 + (duint128_t)f1 * f1 + (duint128_t)f3_38 * f4;
    duint128_t t3 = (duint128_t)f0_2 * f3 + (duint128_t)f1_2 * f2 + (duint128_t)f4 * f4_19;
    duint128_t t4 = (duint128_t)f0_2 * f4 + (duint128_t)f1_2 * f3 + (duint128_t)f2 * f2;

    DUInt64 r0 = (DUInt64)t0 & kMask51;
    t1 += (DUInt64)(t0 >> 51);
    DUInt64 r1 = (DUInt64)t1 & kMask51;
    t2 += (DUInt64)(t1 >> 51);
    DUInt64 r2 = (DUInt64)t2 & kMask51;
    t3 += (DUInt64)(t2 >> 51);
    DUInt64 r3 = (DUInt64)t3 & kMask51;
    t4 += (DUInt64)(t3 >> 51);
    DUInt64 r4 = (DUInt64)t4 & kMask51;
    r0 += (DUInt64)(t4 >> 51) * 19ULL;

    r1 += r0 >> 51;
    r0 &= kMask51;

    out[0] = r0;
    out[1] = r1;
    out[2] = r2;
    out[3] = r3;
    out[4] = r4;
}
#else
struct U128Acc
{
    DUInt64 lo;
    DUInt64 hi;
};

static D_FORCE_INLINE DVoid acc_mul(U128Acc* acc, DUInt64 a, DUInt64 b) noexcept
{
    DUInt64 pHi = 0;
    const DUInt64 pLo = DECCConstTime::MulU64x64(a, b, &pHi);
    DUInt64 c = 0;
    acc->lo = DECCConstTime::AddCarryU64(acc->lo, pLo, 0ULL, &c);
    acc->hi += pHi + c;
}

static D_FORCE_INLINE DVoid acc_add_u64(U128Acc* acc, DUInt64 v) noexcept
{
    DUInt64 c = 0;
    acc->lo = DECCConstTime::AddCarryU64(acc->lo, v, 0ULL, &c);
    acc->hi += c;
}

static D_FORCE_INLINE DUInt64 acc_shr51(const U128Acc& acc) noexcept
{
    return (acc.lo >> 51) | (acc.hi << 13);
}

static DVoid fe_mul(fe out, const fe f, const fe g) noexcept
{
    const DUInt64 f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
    const DUInt64 g0 = g[0], g1 = g[1], g2 = g[2], g3 = g[3], g4 = g[4];
    const DUInt64 g1_19 = 19ULL * g1;
    const DUInt64 g2_19 = 19ULL * g2;
    const DUInt64 g3_19 = 19ULL * g3;
    const DUInt64 g4_19 = 19ULL * g4;

    U128Acc t0 = { 0, 0 }, t1 = { 0, 0 }, t2 = { 0, 0 }, t3 = { 0, 0 }, t4 = { 0, 0 };

    acc_mul(&t0, f0, g0);
    acc_mul(&t0, f1, g4_19);
    acc_mul(&t0, f2, g3_19);
    acc_mul(&t0, f3, g2_19);
    acc_mul(&t0, f4, g1_19);
    acc_mul(&t1, f0, g1);
    acc_mul(&t1, f1, g0);
    acc_mul(&t1, f2, g4_19);
    acc_mul(&t1, f3, g3_19);
    acc_mul(&t1, f4, g2_19);
    acc_mul(&t2, f0, g2);
    acc_mul(&t2, f1, g1);
    acc_mul(&t2, f2, g0);
    acc_mul(&t2, f3, g4_19);
    acc_mul(&t2, f4, g3_19);
    acc_mul(&t3, f0, g3);
    acc_mul(&t3, f1, g2);
    acc_mul(&t3, f2, g1);
    acc_mul(&t3, f3, g0);
    acc_mul(&t3, f4, g4_19);
    acc_mul(&t4, f0, g4);
    acc_mul(&t4, f1, g3);
    acc_mul(&t4, f2, g2);
    acc_mul(&t4, f3, g1);
    acc_mul(&t4, f4, g0);

    DUInt64 r0 = t0.lo & kMask51;
    acc_add_u64(&t1, acc_shr51(t0));
    DUInt64 r1 = t1.lo & kMask51;
    acc_add_u64(&t2, acc_shr51(t1));
    DUInt64 r2 = t2.lo & kMask51;
    acc_add_u64(&t3, acc_shr51(t2));
    DUInt64 r3 = t3.lo & kMask51;
    acc_add_u64(&t4, acc_shr51(t3));
    DUInt64 r4 = t4.lo & kMask51;
    r0 += acc_shr51(t4) * 19ULL;

    r1 += r0 >> 51;
    r0 &= kMask51;

    out[0] = r0;
    out[1] = r1;
    out[2] = r2;
    out[3] = r3;
    out[4] = r4;
}

static DVoid fe_sq(fe out, const fe f) noexcept
{
    const DUInt64 f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4];
    const DUInt64 f0_2 = 2ULL * f0;
    const DUInt64 f1_2 = 2ULL * f1;
    const DUInt64 f1_38 = 38ULL * f1;
    const DUInt64 f2_38 = 38ULL * f2;
    const DUInt64 f3_38 = 38ULL * f3;
    const DUInt64 f3_19 = 19ULL * f3;
    const DUInt64 f4_19 = 19ULL * f4;

    U128Acc t0 = { 0, 0 }, t1 = { 0, 0 }, t2 = { 0, 0 }, t3 = { 0, 0 }, t4 = { 0, 0 };

    acc_mul(&t0, f0, f0);
    acc_mul(&t0, f1_38, f4);
    acc_mul(&t0, f2_38, f3);
    acc_mul(&t1, f0_2, f1);
    acc_mul(&t1, f2_38, f4);
    acc_mul(&t1, f3, f3_19);
    acc_mul(&t2, f0_2, f2);
    acc_mul(&t2, f1, f1);
    acc_mul(&t2, f3_38, f4);
    acc_mul(&t3, f0_2, f3);
    acc_mul(&t3, f1_2, f2);
    acc_mul(&t3, f4, f4_19);
    acc_mul(&t4, f0_2, f4);
    acc_mul(&t4, f1_2, f3);
    acc_mul(&t4, f2, f2);

    DUInt64 r0 = t0.lo & kMask51;
    acc_add_u64(&t1, acc_shr51(t0));
    DUInt64 r1 = t1.lo & kMask51;
    acc_add_u64(&t2, acc_shr51(t1));
    DUInt64 r2 = t2.lo & kMask51;
    acc_add_u64(&t3, acc_shr51(t2));
    DUInt64 r3 = t3.lo & kMask51;
    acc_add_u64(&t4, acc_shr51(t3));
    DUInt64 r4 = t4.lo & kMask51;
    r0 += acc_shr51(t4) * 19ULL;

    r1 += r0 >> 51;
    r0 &= kMask51;

    out[0] = r0;
    out[1] = r1;
    out[2] = r2;
    out[3] = r3;
    out[4] = r4;
}
#endif

// Shared addition chain for z^(2^250 - 1) and z^11
static DVoid fe_pow_2_250_m1(fe out_2_250_0, fe out_z11, const fe z) noexcept
{
    fe z2, z9, z2_5_0, z2_10_0, z2_20_0, z2_50_0, z2_100_0, t;

    fe_sq(z2, z);
    fe_sq(t, z2);
    fe_sq(t, t);
    fe_mul(z9, t, z);
    fe_mul(out_z11, z9, z2);
    fe_sq(t, out_z11);
    fe_mul(z2_5_0, t, z9);

    fe_sq(t, z2_5_0);
    for (DInt32 i = 1; i < 5; i++)
        fe_sq(t, t);
    fe_mul(z2_10_0, t, z2_5_0);

    fe_sq(t, z2_10_0);
    for (DInt32 i = 1; i < 10; i++)
        fe_sq(t, t);
    fe_mul(z2_20_0, t, z2_10_0);

    fe_sq(t, z2_20_0);
    for (DInt32 i = 1; i < 20; i++)
        fe_sq(t, t);
    fe_mul(t, t, z2_20_0);
    for (DInt32 i = 0; i < 10; i++)
        fe_sq(t, t);
    fe_mul(z2_50_0, t, z2_10_0);

    fe_sq(t, z2_50_0);
    for (DInt32 i = 1; i < 50; i++)
        fe_sq(t, t);
    fe_mul(z2_100_0, t, z2_50_0);

    fe_sq(t, z2_100_0);
    for (DInt32 i = 1; i < 100; i++)
        fe_sq(t, t);
    fe_mul(t, t, z2_100_0);
    for (DInt32 i = 0; i < 50; i++)
        fe_sq(t, t);
    fe_mul(out_2_250_0, t, z2_50_0);

    DSecureZero(z2, sizeof(z2));
    DSecureZero(z9, sizeof(z9));
    DSecureZero(z2_5_0, sizeof(z2_5_0));
    DSecureZero(z2_10_0, sizeof(z2_10_0));
    DSecureZero(z2_20_0, sizeof(z2_20_0));
    DSecureZero(z2_50_0, sizeof(z2_50_0));
    DSecureZero(z2_100_0, sizeof(z2_100_0));
    DSecureZero(t, sizeof(t));
}

// out = z^(2^255 - 21) mod p
static DVoid fe_invert(fe out, const fe z) noexcept
{
    fe z2_250_0, z11, t;
    fe_pow_2_250_m1(z2_250_0, z11, z);
    fe_sq(t, z2_250_0);
    fe_sq(t, t);
    fe_sq(t, t);
    fe_sq(t, t);
    fe_sq(t, t);
    fe_mul(out, t, z11);
    DSecureZero(z2_250_0, sizeof(z2_250_0));
    DSecureZero(z11, sizeof(z11));
    DSecureZero(t, sizeof(t));
}

// out = z^(2^252 - 3) mod p
static DVoid fe_pow2523(fe out, const fe z) noexcept
{
    fe z2_250_0, z11, t;
    fe_pow_2_250_m1(z2_250_0, z11, z);
    fe_sq(t, z2_250_0);
    fe_sq(t, t);
    fe_mul(out, t, z);
    DSecureZero(z2_250_0, sizeof(z2_250_0));
    DSecureZero(z11, sizeof(z11));
    DSecureZero(t, sizeof(t));
}

static DBool fe_eq_ct(const fe a, const fe b) noexcept
{
    DByte ba[32], bb[32];
    fe_tobytes(ba, a);
    fe_tobytes(bb, b);
    const DBool eq = DSecureCompare::Equal(ba, bb, 32);
    DSecureZero(ba, sizeof(ba));
    DSecureZero(bb, sizeof(bb));
    return eq;
}

static DByte fe_isnegative(const fe a) noexcept
{
    DByte s[32];
    fe_tobytes(s, a);
    const DByte bit = (DByte)(s[0] & 1u);
    DSecureZero(s, sizeof(s));
    return bit;
}

// ============================================================================
// Extended Twisted Edwards Coordinates: (X : Y : Z : T) with X*Y = Z*T
// ============================================================================

struct EdPt
{
    fe x;
    fe y;
    fe z;
    fe t;
};

static D_FORCE_INLINE DVoid ed_set_neutral(EdPt* p) noexcept
{
    fe_zero(p->x);
    fe_one(p->y);
    fe_one(p->z);
    fe_zero(p->t);
}

static D_FORCE_INLINE DVoid ed_set_basepoint(EdPt* b) noexcept
{
    fe_copy(b->x, FE_BX.v);
    fe_copy(b->y, FE_BY.v);
    fe_one(b->z);
    fe_mul(b->t, b->x, b->y);
}

// Complete unified extended addition (Hisil-Wong-Carter-Dawson 2008 §3.1, 8M)
static DVoid ed_add(EdPt* r, const EdPt* p, const EdPt* q) noexcept
{
    fe a, b, c, d, e, f, g, h, t;
    fe_sub(a, p->y, p->x);
    fe_sub(t, q->y, q->x);
    fe_mul(a, a, t);
    fe_add(b, p->y, p->x);
    fe_add(t, q->y, q->x);
    fe_mul(b, b, t);
    fe_mul(c, p->t, q->t);
    fe_mul(c, c, FE_D2.v);
    fe_mul(d, p->z, q->z);
    fe_add(d, d, d);
    fe_sub(e, b, a);
    fe_sub(f, d, c);
    fe_add(g, d, c);
    fe_add(h, b, a);
    fe_mul(r->x, e, f);
    fe_mul(r->y, h, g);
    fe_mul(r->z, g, f);
    fe_mul(r->t, e, h);
    DSecureZero(a, sizeof(a));
    DSecureZero(b, sizeof(b));
    DSecureZero(c, sizeof(c));
    DSecureZero(d, sizeof(d));
    DSecureZero(e, sizeof(e));
    DSecureZero(f, sizeof(f));
    DSecureZero(g, sizeof(g));
    DSecureZero(h, sizeof(h));
    DSecureZero(t, sizeof(t));
}

// Dedicated extended doubling (dbl-2008-hwcd for a = -1: 4S + 4M)
static DVoid ed_double(EdPt* r, const EdPt* p) noexcept
{
    fe a0, b0, c0, e0, f0, g0, h0, xy;
    fe_sq(a0, p->x);
    fe_sq(b0, p->y);
    fe_sq(c0, p->z);
    fe_add(c0, c0, c0);
    fe_add(h0, a0, b0);
    fe_add(xy, p->x, p->y);
    fe_sq(e0, xy);
    fe_sub(e0, e0, h0);
    fe_sub(g0, b0, a0);
    fe_sub(f0, c0, g0);
    fe_mul(r->x, e0, f0);
    fe_mul(r->y, g0, h0);
    fe_mul(r->t, e0, h0);
    fe_mul(r->z, f0, g0);
    DSecureZero(a0, sizeof(a0));
    DSecureZero(b0, sizeof(b0));
    DSecureZero(c0, sizeof(c0));
    DSecureZero(e0, sizeof(e0));
    DSecureZero(f0, sizeof(f0));
    DSecureZero(g0, sizeof(g0));
    DSecureZero(h0, sizeof(h0));
    DSecureZero(xy, sizeof(xy));
}

static DVoid ed_pack(DByte out[32], const EdPt* p) noexcept
{
    fe zi, tx, ty;
    fe_invert(zi, p->z);
    fe_mul(tx, p->x, zi);
    fe_mul(ty, p->y, zi);
    fe_tobytes(out, ty);
    out[31] ^= (DByte)(fe_isnegative(tx) << 7);
    DSecureZero(zi, sizeof(zi));
    DSecureZero(tx, sizeof(tx));
    DSecureZero(ty, sizeof(ty));
}

// ============================================================================
// Precomputed 32x8 Signed Radix-16 Affine Comb Table for Basepoint B
// (Bernstein / RFC 8032 ref10: 64 mixed adds + 4 doublings instead of 252 doublings)
// ============================================================================

struct EdPrecomp
{
    fe yplusx;
    fe yminusx;
    fe xy2d;
};

static EdPrecomp g_edBaseTable[32][8];
static DAtomInt32 g_edBaseTableState = 0;  // 0=uninit, 1=initializing, 2=ready

static DVoid _InitEdBaseTable() noexcept
{
    if (DAtomLoadAcquire32(&g_edBaseTableState) == 2) return;
    if (DAtomCAS32(&g_edBaseTableState, 0, 1))
    {
        EdPt bi;
        ed_set_basepoint(&bi);
        for (DInt32 i = 0; i < 32; ++i)
        {
            EdPt cur = bi;
            for (DInt32 j = 0; j < 8; ++j)
            {
                fe zi, ax, ay, xy;
                fe_invert(zi, cur.z);
                fe_mul(ax, cur.x, zi);
                fe_mul(ay, cur.y, zi);
                fe_add(g_edBaseTable[i][j].yplusx, ay, ax);
                fe_sub(g_edBaseTable[i][j].yminusx, ay, ax);
                fe_mul(xy, ax, ay);
                fe_mul(g_edBaseTable[i][j].xy2d, xy, FE_D2.v);
                if (j < 7) ed_add(&cur, &cur, &bi);
            }
            if (i < 31)
            {
                for (DInt32 d = 0; d < 8; ++d)
                    ed_double(&bi, &bi);
            }
        }
        DAtomStoreRelease32(&g_edBaseTableState, 2);
    }
    else
    {
        while (DAtomLoadAcquire32(&g_edBaseTableState) != 2)
        {
            // Spin-wait (< 50 us once per process lifetime)
        }
    }
}

static D_FORCE_INLINE DUInt64 _EdBarrier64(DUInt64 v) noexcept
{
#if defined(D_CC_GCC) || defined(D_CC_CLANG)
    __asm__ volatile("" : "+r"(v));
    return v;
#else
    return DECCConstTime::ValueBarrier_U64(v);
#endif
}

static D_FORCE_INLINE DVoid _EdSelectPrecompCt(EdPrecomp* out, DInt32 pos, DInt8 b) noexcept
{
    // Constant-time |b| in [0, 8] and sign bit bneg in {0, 1}
    const DUInt32 ub = (DUInt32)(DUInt8)b;
    const DUInt32 bneg = (ub >> 7) & 1u;
    const DUInt64 negMask = _EdBarrier64(0ULL - (DUInt64)bneg);
    const DUInt32 negMask32 = (DUInt32)negMask;
    const DUInt64 absVal = (DUInt64)(((DUInt32)(DInt32)b ^ negMask32) - negMask32);

    // Neutral precomp element: (y+x=1, y-x=1, 2dxy=0)
    fe_one(out->yplusx);
    fe_one(out->yminusx);
    fe_zero(out->xy2d);

    for (DInt32 j = 0; j < 8; ++j)
    {
        const DUInt64 diff = absVal ^ (DUInt64)(j + 1);
        const DUInt64 nz = (diff | (0ULL - diff)) >> 63;
        const DUInt64 eqMask = _EdBarrier64(nz - 1ULL);  // ~0 iff absVal == j + 1
        const EdPrecomp& src = g_edBaseTable[pos][j];
        for (DInt32 k = 0; k < 5; ++k)
        {
            out->yplusx[k] = (out->yplusx[k] & ~eqMask) | (src.yplusx[k] & eqMask);
            out->yminusx[k] = (out->yminusx[k] & ~eqMask) | (src.yminusx[k] & eqMask);
            out->xy2d[k] = (out->xy2d[k] & ~eqMask) | (src.xy2d[k] & eqMask);
        }
    }

    // Constant-time negate when b < 0: swap (yplusx, yminusx) and negate xy2d
    fe negXy2d;
    fe_neg(negXy2d, out->xy2d);
    for (DInt32 k = 0; k < 5; ++k)
    {
        const DUInt64 sw = negMask & (out->yplusx[k] ^ out->yminusx[k]);
        out->yplusx[k] ^= sw;
        out->yminusx[k] ^= sw;
        out->xy2d[k] = (out->xy2d[k] & ~negMask) | (negXy2d[k] & negMask);
    }
    DSecureZero(negXy2d, sizeof(negXy2d));
}

// Mixed extended + affine-precomp addition (madd-2008-hwcd: 7M, 0S, carry-free intermediates)
static D_FORCE_INLINE DVoid ed_madd(EdPt* r, const EdPt* p, const EdPrecomp* q) noexcept
{
    fe ypx, ymx, a, b, c, d, e, f, g, h;
    fe_add_nc(ypx, p->y, p->x);
    fe_sub_nc(ymx, p->y, p->x);
    fe_mul(a, ypx, q->yplusx);
    fe_mul(b, ymx, q->yminusx);
    fe_mul(c, p->t, q->xy2d);
    fe_add_nc(d, p->z, p->z);
    fe_sub_nc(e, a, b);
    fe_sub_nc(f, d, c);
    fe_add_nc(g, d, c);
    fe_add_nc(h, a, b);
    fe_mul(r->x, e, f);
    fe_mul(r->y, g, h);
    fe_mul(r->z, f, g);
    fe_mul(r->t, e, h);
}

// Constant-time basepoint multiplication: out = [s]B
// Fast path (all RFC 8032 clamped keys & reduced scalars have s[31] < 128): 32x8 affine comb (64 madd + 4 dbl).
static DVoid ed_scalarbase_ct(EdPt* out, const DByte s[32]) noexcept
{
    if ((s[31] & 0x80u) == 0u)
    {
        _InitEdBaseTable();

        DInt8 e[64];
        for (DInt32 i = 0; i < 32; ++i)
        {
            e[2 * i + 0] = (DInt8)(s[i] & 15u);
            e[2 * i + 1] = (DInt8)((s[i] >> 4) & 15u);
        }
        DInt8 carry = 0;
        for (DInt32 i = 0; i < 63; ++i)
        {
            e[i] = (DInt8)(e[i] + carry);
            carry = (DInt8)((e[i] + 8) >> 4);
            e[i] = (DInt8)(e[i] - (carry << 4));
        }
        e[63] = (DInt8)(e[63] + carry);

        EdPt acc;
        ed_set_neutral(&acc);
        EdPrecomp t;

        for (DInt32 i = 1; i < 64; i += 2)
        {
            _EdSelectPrecompCt(&t, i >> 1, e[i]);
            ed_madd(&acc, &acc, &t);
        }
        ed_double(&acc, &acc);
        ed_double(&acc, &acc);
        ed_double(&acc, &acc);
        ed_double(&acc, &acc);
        for (DInt32 i = 0; i < 64; i += 2)
        {
            _EdSelectPrecompCt(&t, i >> 1, e[i]);
            ed_madd(&acc, &acc, &t);
        }

        *out = acc;
        DSecureZero(e, sizeof(e));
        DSecureZero(&t, sizeof(t));
        DSecureZero(&acc, sizeof(acc));
        return;
    }

    // General fallback for arbitrary 256-bit scalar with bit 255 set
    EdPt table[16];
    ed_set_neutral(&table[0]);
    ed_set_basepoint(&table[1]);
    ed_double(&table[2], &table[1]);
    for (DInt32 i = 3; i < 16; i++)
    {
        if ((i & 1) == 0)
            ed_double(&table[i], &table[i >> 1]);
        else
            ed_add(&table[i], &table[i - 1], &table[1]);
    }

    EdPt acc, picked;
    DECCConstTime::TableLookup4_U64((const DUInt64*)table, 20, (DByte)((s[31] >> 4) & 0x0Fu), (DUInt64*)&acc);

    for (DInt32 nib = 62; nib >= 0; nib--)
    {
        ed_double(&acc, &acc);
        ed_double(&acc, &acc);
        ed_double(&acc, &acc);
        ed_double(&acc, &acc);

        const DByte byteVal = s[nib >> 1];
        const DByte idx = (DByte)(((nib & 1) != 0) ? ((byteVal >> 4) & 0x0Fu) : (byteVal & 0x0Fu));
        DECCConstTime::TableLookup4_U64((const DUInt64*)table, 20, idx, (DUInt64*)&picked);
        ed_add(&acc, &acc, &picked);
    }

    *out = acc;
    DSecureZero(table, sizeof(table));
    DSecureZero(&acc, sizeof(acc));
    DSecureZero(&picked, sizeof(picked));
}

// Public verification Shamir's 2x2-bit double-scalar multiplication: out = [s]B + [h]negA
static DVoid ed_double_scalarmult_vartime(EdPt* out, const DByte s[32], const DByte h[32], const EdPt* negA) noexcept
{
    EdPt bMul[4], aMul[4], joint[16];
    ed_set_neutral(&bMul[0]);
    ed_set_basepoint(&bMul[1]);
    ed_double(&bMul[2], &bMul[1]);
    ed_add(&bMul[3], &bMul[2], &bMul[1]);

    ed_set_neutral(&aMul[0]);
    aMul[1] = *negA;
    ed_double(&aMul[2], &aMul[1]);
    ed_add(&aMul[3], &aMul[2], &aMul[1]);

    for (DInt32 j = 0; j < 4; j++)
    {
        for (DInt32 i = 0; i < 4; i++)
        {
            const DInt32 idx = i | (j << 2);
            if (i == 0)
                joint[idx] = aMul[j];
            else if (j == 0)
                joint[idx] = bMul[i];
            else
                ed_add(&joint[idx], &bMul[i], &aMul[j]);
        }
    }

    EdPt acc;
    ed_set_neutral(&acc);
    DBool started = false;

    for (DInt32 pairIdx = 127; pairIdx >= 0; pairIdx--)
    {
        if (started)
        {
            ed_double(&acc, &acc);
            ed_double(&acc, &acc);
        }
        const DInt32 bytePos = pairIdx >> 2;
        const DInt32 bitShift = (pairIdx & 3) * 2;
        const DInt32 sPair = (s[bytePos] >> bitShift) & 3;
        const DInt32 hPair = (h[bytePos] >> bitShift) & 3;
        const DInt32 idx = sPair | (hPair << 2);
        if (idx != 0)
        {
            if (!started)
            {
                acc = joint[idx];
                started = true;
            }
            else
            {
                ed_add(&acc, &acc, &joint[idx]);
            }
        }
    }

    *out = acc;
}

// Strict RFC 8032 §5.1.3 point decoding returning -P in outNeg:
//   - Rejects non-canonical y >= p = 2^255 - 19
//   - Rejects points not on the curve
//   - Rejects negative zero (x == 0 && sign == 1)
static DBool ed_unpack_neg(EdPt* outNeg, const DByte enc[32]) noexcept
{
    if ((enc[31] & 0x7Fu) == 0x7Fu)
    {
        DBool allFF = true;
        for (DInt32 i = 1; i <= 30; i++)
        {
            if (enc[i] != 0xFFu)
            {
                allFF = false;
                break;
            }
        }
        if (allFF && enc[0] >= 0xEDu) return false;
    }

    fe num, den, den2, den4, den6, t, chk;
    fe_one(outNeg->z);
    fe_frombytes(outNeg->y, enc);
    fe_sq(num, outNeg->y);        // y^2
    fe_mul(den, num, FE_D.v);     // d * y^2
    fe_sub(num, num, outNeg->z);  // u = y^2 - 1
    fe_add(den, outNeg->z, den);  // v = d * y^2 + 1

    // t = u * v^3 * (u * v^7)^((p - 5)/8)
    fe_sq(den2, den);
    fe_sq(den4, den2);
    fe_mul(den6, den4, den2);
    fe_mul(t, den6, num);
    fe_mul(t, t, den);

    fe_pow2523(t, t);
    fe_mul(t, t, num);
    fe_mul(t, t, den);
    fe_mul(t, t, den);
    fe_mul(outNeg->x, t, den);

    fe_sq(chk, outNeg->x);
    fe_mul(chk, chk, den);
    if (!fe_eq_ct(chk, num)) fe_mul(outNeg->x, outNeg->x, FE_SQRT_M1.v);

    fe_sq(chk, outNeg->x);
    fe_mul(chk, chk, den);
    if (!fe_eq_ct(chk, num)) return false;

    const DByte signBit = (DByte)((enc[31] >> 7) & 1u);
    if (signBit != 0)
    {
        DByte xBytes[32];
        fe_tobytes(xBytes, outNeg->x);
        if (DSecureCompare::IsZero(xBytes, 32)) return false;
    }

    // Negate X when parity already matches signBit so outNeg holds -P = (-X, Y)
    if (fe_isnegative(outNeg->x) == signBit) fe_neg(outNeg->x, outNeg->x);

    fe_mul(outNeg->t, outNeg->x, outNeg->y);
    return true;
}

// Returns true iff P is one of the 8 small-order torsion points ([8]P == O).
static DBool ed_is_small_order(const EdPt* p) noexcept
{
    EdPt q;
    ed_double(&q, p);   // [2]P
    ed_double(&q, &q);  // [4]P
    ed_double(&q, &q);  // [8]P

    DByte xb[32];
    fe_tobytes(xb, q.x);
    // On Edwards25519, x([8]P) == 0 iff [8]P == (0, 1) == O (since [8]P cannot be order-2 (0, -1)).
    // Check both X == 0 and Y == Z for defense in depth.
    return DSecureCompare::IsZero(xb, 32) && fe_eq_ct(q.y, q.z);
}

// ============================================================================
// Scalar arithmetic mod L = 2^252 + 27742317777372353535851937790883648493
// ============================================================================

static const DInt64 kOrderL[32] = { 0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7,
                                    0xa2, 0xde, 0xf9, 0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10 };

static DVoid sc_modL(DByte r[32], DInt64 x[64]) noexcept
{
    DInt64 carry, j, k;
    for (DInt32 i = 63; i >= 32; --i)
    {
        carry = 0;
        for (j = i - 32, k = i - 12; j < k; ++j)
        {
            x[j] += carry - 16 * x[i] * kOrderL[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= (DInt64)((DUInt64)carry << 8);
        }
        x[j] += carry;
        x[i] = 0;
    }
    carry = 0;
    for (DInt32 jj = 0; jj < 32; ++jj)
    {
        x[jj] += carry - (x[31] >> 4) * kOrderL[jj];
        carry = x[jj] >> 8;
        x[jj] &= 0xff;
    }
    for (DInt32 jj = 0; jj < 32; ++jj)
        x[jj] -= carry * kOrderL[jj];
    for (DInt32 i = 0; i < 32; ++i)
    {
        if (i < 31) x[i + 1] += x[i] >> 8;
        r[i] = (DByte)(x[i] & 0xff);
    }
}

static DVoid sc_reduce64(DByte r[64]) noexcept
{
    DInt64 x[64];
    for (DInt32 i = 0; i < 64; i++)
    {
        x[i] = (DInt64)r[i];
        r[i] = 0;
    }
    sc_modL(r, x);
    DSecureZero(x, sizeof(x));
}

static DBool sc_is_canonical_lt_L(const DByte s[32]) noexcept
{
    DUInt32 borrow = 0;
    for (DInt32 i = 0; i < 32; i++)
    {
        const DUInt32 diff = (DUInt32)s[i] - (DUInt32)kOrderL[i] - borrow;
        borrow = (diff >> 31) & 1u;
    }
    return borrow != 0u;
}

// ============================================================================
// Streaming SHA-512 & RFC 8032 §2 dom2(phflag, ctx) helpers (Zero Heap Allocs)
// ============================================================================

enum Ed25519Mode : DInt32
{
    Mode_Pure = -1,  // PureEd25519: dom2 is empty
    Mode_Ctx = 0,    // Ed25519ctx:  phflag = 0
    Mode_Ph = 1      // Ed25519ph:   phflag = 1
};

// Exact 32-byte ASCII tag from RFC 8032 §2: "SigEd25519 no Ed25519 collisions"
static const DByte kDom2Prefix[32] = { 'S', 'i', 'g', 'E', 'd', '2', '5', '5', '1', '9', ' ', 'n', 'o', ' ', 'E', 'd',
                                       '2', '5', '5', '1', '9', ' ', 'c', 'o', 'l', 'l', 'i', 's', 'i', 'o', 'n', 's' };

static DVoid sha512_oneshot(const DByte* in, DInt32 len, DByte out[64]) noexcept
{
    DDigest_sha512_ctx ctx;
    DDigest::new_sha512_digest(&ctx);
    if (len > 0 && in != NULL) DDigest::update_sha512_digest(&ctx, in, len);
    DDigest::finalize_sha512_digest(&ctx);
    DDigest::extract_sha512_bytes(&ctx, out, 64);
    DDigest::Cleanup(&ctx);
}

static DVoid sha512_update_dom2(DDigest_sha512_ctx* shaCtx, Ed25519Mode mode, const DByte* ctx, DInt32 ctxLen) noexcept
{
    if (mode == Mode_Pure) return;
    DByte hdr[2];
    hdr[0] = (DByte)((mode == Mode_Ph) ? 1u : 0u);
    hdr[1] = (DByte)(ctxLen & 0xFF);
    DDigest::update_sha512_digest(shaCtx, kDom2Prefix, 32);
    DDigest::update_sha512_digest(shaCtx, hdr, 2);
    if (ctxLen > 0 && ctx != NULL) DDigest::update_sha512_digest(shaCtx, ctx, ctxLen);
}

static DBool ed25519_sign_core(const DByte privKey[ED25519_PRIVKEY_SIZE], const DByte* msg, DInt32 msgLen,
                               Ed25519Mode mode, const DByte* ctx, DInt32 ctxLen, DByte sig[ED25519_SIG_SIZE]) noexcept
{
    if (sig == NULL) return false;
    if (privKey == NULL || msgLen < 0 || (msg == NULL && msgLen > 0))
    {
        DSecureZero(sig, ED25519_SIG_SIZE);
        return false;
    }
    if (mode != Mode_Pure && (ctxLen < 0 || ctxLen > ED25519_MAX_CTX_SIZE || (ctx == NULL && ctxLen > 0)))
    {
        DSecureZero(sig, ED25519_SIG_SIZE);
        return false;
    }

    // Copy seed and public key to stack upfront so sig aliasing privKey/msg/ctx is 100% safe.
    DByte seedCopy[32];
    DByte pubCopy[32];
    DMemCopy(seedCopy, 32, privKey, 32);
    DMemCopy(pubCopy, 32, privKey + 32, 32);

    DByte d[64];
    sha512_oneshot(seedCopy, 32, d);
    d[0] &= 248u;
    d[31] &= 127u;
    d[31] |= 64u;

    // r = SHA-512(dom2 || d[32..63] || msg) mod L (streaming, 0 heap allocs)
    DByte r[64];
    {
        DDigest_sha512_ctx shaCtx;
        DDigest::new_sha512_digest(&shaCtx);
        sha512_update_dom2(&shaCtx, mode, ctx, ctxLen);
        DDigest::update_sha512_digest(&shaCtx, d + 32, 32);
        if (msgLen > 0) DDigest::update_sha512_digest(&shaCtx, msg, msgLen);
        DDigest::finalize_sha512_digest(&shaCtx);
        DDigest::extract_sha512_bytes(&shaCtx, r, 64);
        DDigest::Cleanup(&shaCtx);
    }
    sc_reduce64(r);

    EdPt R_pt;
    ed_scalarbase_ct(&R_pt, r);
    DByte R_bytes[32];
    ed_pack(R_bytes, &R_pt);

    // k = SHA-512(dom2 || R_bytes || pubCopy || msg) mod L (streaming, 0 heap allocs)
    DByte k[64];
    {
        DDigest_sha512_ctx shaCtx;
        DDigest::new_sha512_digest(&shaCtx);
        sha512_update_dom2(&shaCtx, mode, ctx, ctxLen);
        DDigest::update_sha512_digest(&shaCtx, R_bytes, 32);
        DDigest::update_sha512_digest(&shaCtx, pubCopy, 32);
        if (msgLen > 0) DDigest::update_sha512_digest(&shaCtx, msg, msgLen);
        DDigest::finalize_sha512_digest(&shaCtx);
        DDigest::extract_sha512_bytes(&shaCtx, k, 64);
        DDigest::Cleanup(&shaCtx);
    }
    sc_reduce64(k);

    // S = (r + k * a) mod L
    DInt64 x[64];
    for (DInt32 i = 0; i < 64; i++)
        x[i] = 0;
    for (DInt32 i = 0; i < 32; i++)
        x[i] = (DInt64)r[i];
    for (DInt32 i = 0; i < 32; i++)
    {
        for (DInt32 j = 0; j < 32; j++)
            x[i + j] += (DInt64)k[i] * (DInt64)d[j];
    }

    DByte S_bytes[32];
    sc_modL(S_bytes, x);

    DMemCopy(sig, 32, R_bytes, 32);
    DMemCopy(sig + 32, 32, S_bytes, 32);

    DSecureZero(seedCopy, sizeof(seedCopy));
    DSecureZero(pubCopy, sizeof(pubCopy));
    DSecureZero(d, sizeof(d));
    DSecureZero(r, sizeof(r));
    DSecureZero(k, sizeof(k));
    DSecureZero(&R_pt, sizeof(R_pt));
    DSecureZero(R_bytes, sizeof(R_bytes));
    DSecureZero(S_bytes, sizeof(S_bytes));
    DSecureZero(x, sizeof(x));
    return true;
}

static DBool ed25519_verify_core(const DByte pubKey[ED25519_PUBKEY_SIZE], const DByte* msg, DInt32 msgLen,
                                 Ed25519Mode mode, const DByte* ctx, DInt32 ctxLen,
                                 const DByte sig[ED25519_SIG_SIZE]) noexcept
{
    if (pubKey == NULL || sig == NULL) return false;
    if (msgLen < 0 || (msg == NULL && msgLen > 0)) return false;
    if (mode != Mode_Pure && (ctxLen < 0 || ctxLen > ED25519_MAX_CTX_SIZE || (ctx == NULL && ctxLen > 0))) return false;

    // 1. Strict S < L check (RFC 8032 §5.1.7)
    if (!sc_is_canonical_lt_L(sig + 32)) return false;

    // 2. Unpack & validate public key A AND reject all 8 small-order torsion points on A
    EdPt negA;
    if (!ed_unpack_neg(&negA, pubKey)) return false;
    if (ed_is_small_order(&negA)) return false;

    // 3. Unpack & validate signature commitment R AND reject all 8 small-order torsion points on R
    EdPt negR;
    if (!ed_unpack_neg(&negR, sig)) return false;
    if (ed_is_small_order(&negR)) return false;

    // 4. Streaming SHA-512: h = SHA-512(dom2 || R_enc || pubKey || msg) mod L
    DByte h[64];
    {
        DDigest_sha512_ctx shaCtx;
        DDigest::new_sha512_digest(&shaCtx);
        sha512_update_dom2(&shaCtx, mode, ctx, ctxLen);
        DDigest::update_sha512_digest(&shaCtx, sig, 32);
        DDigest::update_sha512_digest(&shaCtx, pubKey, 32);
        if (msgLen > 0) DDigest::update_sha512_digest(&shaCtx, msg, msgLen);
        DDigest::finalize_sha512_digest(&shaCtx);
        DDigest::extract_sha512_bytes(&shaCtx, h, 64);
        DDigest::Cleanup(&shaCtx);
    }
    sc_reduce64(h);

    // 5. Shamir's double-scalar multiplication: R_calc = [S]B + [h](-A)
    EdPt rCalcPt;
    ed_double_scalarmult_vartime(&rCalcPt, sig + 32, h, &negA);

    DByte rCalcBytes[32];
    ed_pack(rCalcBytes, &rCalcPt);

    const DBool ok = DSecureCompare::Equal(sig, rCalcBytes, 32);
    DSecureZero(h, sizeof(h));
    return ok;
}

}  // namespace

// ============================================================================
// Public DEd25519 API
// ============================================================================

DBool DEd25519::SeedToPubKey(const DByte seed[ED25519_SEED_SIZE], DByte pubKey[ED25519_PUBKEY_SIZE])
{
    if (pubKey == NULL) return false;
    if (seed == NULL)
    {
        DSecureZero(pubKey, ED25519_PUBKEY_SIZE);
        return false;
    }
    DByte d[64];
    sha512_oneshot(seed, 32, d);
    d[0] &= 248u;
    d[31] &= 127u;
    d[31] |= 64u;

    EdPt p;
    ed_scalarbase_ct(&p, d);
    ed_pack(pubKey, &p);

    DSecureZero(d, sizeof(d));
    DSecureZero(&p, sizeof(p));
    return true;
}

DVoid DEd25519::KeyPair(const DByte seed[ED25519_SEED_SIZE], DByte pubKey[ED25519_PUBKEY_SIZE],
                        DByte privKey[ED25519_PRIVKEY_SIZE])
{
    if (pubKey == NULL || privKey == NULL) return;
    if (seed == NULL)
    {
        DSecureZero(pubKey, ED25519_PUBKEY_SIZE);
        DSecureZero(privKey, ED25519_PRIVKEY_SIZE);
        return;
    }
    DByte seedCopy[32];
    DMemCopy(seedCopy, 32, seed, 32);

    SeedToPubKey(seedCopy, pubKey);
    DMemCopy(privKey, 32, seedCopy, 32);
    DMemCopy(privKey + 32, 32, pubKey, 32);

    DSecureZero(seedCopy, sizeof(seedCopy));
}

DBool DEd25519::KeyGen(DByte pubKey[ED25519_PUBKEY_SIZE], DByte privKey[ED25519_PRIVKEY_SIZE])
{
    if (pubKey == NULL || privKey == NULL) return false;
    DByte seed[ED25519_SEED_SIZE];
    if (!DCSPRNG::GetBytes(seed, ED25519_SEED_SIZE))
    {
        DSecureZero(seed, sizeof(seed));
        DSecureZero(pubKey, ED25519_PUBKEY_SIZE);
        DSecureZero(privKey, ED25519_PRIVKEY_SIZE);
        return false;
    }
    KeyPair(seed, pubKey, privKey);
    DSecureZero(seed, sizeof(seed));
    return true;
}

DBool DEd25519::IsValidPublicKey(const DByte pubKey[ED25519_PUBKEY_SIZE])
{
    if (pubKey == NULL) return false;
    EdPt negA;
    if (!ed_unpack_neg(&negA, pubKey)) return false;
    return !ed_is_small_order(&negA);
}

DBool DEd25519::TrySign(const DByte privKey[ED25519_PRIVKEY_SIZE], const DByte* msg, DInt32 msgLen,
                        DByte sig[ED25519_SIG_SIZE])
{
    return ed25519_sign_core(privKey, msg, msgLen, Mode_Pure, NULL, 0, sig);
}

DVoid DEd25519::Sign(const DByte privKey[ED25519_PRIVKEY_SIZE], const DByte* msg, DInt32 msgLen,
                     DByte sig[ED25519_SIG_SIZE])
{
    (DVoid) ed25519_sign_core(privKey, msg, msgLen, Mode_Pure, NULL, 0, sig);
}

DBool DEd25519::SignWithSeed(const DByte seed[ED25519_SEED_SIZE], const DByte* msg, DInt32 msgLen,
                             DByte sig[ED25519_SIG_SIZE])
{
    if (sig == NULL) return false;
    if (seed == NULL)
    {
        DSecureZero(sig, ED25519_SIG_SIZE);
        return false;
    }
    DByte pubKey[ED25519_PUBKEY_SIZE];
    DByte privKey[ED25519_PRIVKEY_SIZE];
    KeyPair(seed, pubKey, privKey);
    const DBool ok = TrySign(privKey, msg, msgLen, sig);
    DSecureZero(pubKey, sizeof(pubKey));
    DSecureZero(privKey, sizeof(privKey));
    return ok;
}

DBool DEd25519::Verify(const DByte pubKey[ED25519_PUBKEY_SIZE], const DByte* msg, DInt32 msgLen,
                       const DByte sig[ED25519_SIG_SIZE])
{
    return ed25519_verify_core(pubKey, msg, msgLen, Mode_Pure, NULL, 0, sig);
}

DBool DEd25519::SignCtx(const DByte privKey[ED25519_PRIVKEY_SIZE], const DByte* msg, DInt32 msgLen, const DByte* ctx,
                        DInt32 ctxLen, DByte sig[ED25519_SIG_SIZE])
{
    return ed25519_sign_core(privKey, msg, msgLen, Mode_Ctx, ctx, ctxLen, sig);
}

DBool DEd25519::VerifyCtx(const DByte pubKey[ED25519_PUBKEY_SIZE], const DByte* msg, DInt32 msgLen, const DByte* ctx,
                          DInt32 ctxLen, const DByte sig[ED25519_SIG_SIZE])
{
    return ed25519_verify_core(pubKey, msg, msgLen, Mode_Ctx, ctx, ctxLen, sig);
}

DBool DEd25519::SignPhDigest(const DByte privKey[ED25519_PRIVKEY_SIZE], const DByte sha512Digest[64], const DByte* ctx,
                             DInt32 ctxLen, DByte sig[ED25519_SIG_SIZE])
{
    if (sha512Digest == NULL)
    {
        if (sig != NULL) DSecureZero(sig, ED25519_SIG_SIZE);
        return false;
    }
    return ed25519_sign_core(privKey, sha512Digest, 64, Mode_Ph, ctx, ctxLen, sig);
}

DBool DEd25519::VerifyPhDigest(const DByte pubKey[ED25519_PUBKEY_SIZE], const DByte sha512Digest[64], const DByte* ctx,
                               DInt32 ctxLen, const DByte sig[ED25519_SIG_SIZE])
{
    if (sha512Digest == NULL) return false;
    return ed25519_verify_core(pubKey, sha512Digest, 64, Mode_Ph, ctx, ctxLen, sig);
}

DBool DEd25519::SignPh(const DByte privKey[ED25519_PRIVKEY_SIZE], const DByte* msg, DInt32 msgLen, const DByte* ctx,
                       DInt32 ctxLen, DByte sig[ED25519_SIG_SIZE])
{
    if (sig == NULL) return false;
    if (msgLen < 0 || (msg == NULL && msgLen > 0))
    {
        DSecureZero(sig, ED25519_SIG_SIZE);
        return false;
    }
    DByte ph[64];
    sha512_oneshot(msg, msgLen, ph);
    const DBool ok = SignPhDigest(privKey, ph, ctx, ctxLen, sig);
    DSecureZero(ph, sizeof(ph));
    return ok;
}

DBool DEd25519::VerifyPh(const DByte pubKey[ED25519_PUBKEY_SIZE], const DByte* msg, DInt32 msgLen, const DByte* ctx,
                         DInt32 ctxLen, const DByte sig[ED25519_SIG_SIZE])
{
    if (msgLen < 0 || (msg == NULL && msgLen > 0)) return false;
    DByte ph[64];
    sha512_oneshot(msg, msgLen, ph);
    const DBool ok = VerifyPhDigest(pubKey, ph, ctx, ctxLen, sig);
    DSecureZero(ph, sizeof(ph));
    return ok;
}

DBool DEd25519::KeyPair(const DBuffer& seed, DBuffer& pubKey, DBuffer& privKey)
{
    if (seed.GetSize() != ED25519_SEED_SIZE) return false;
    DBuffer pk((DUInt32)ED25519_PUBKEY_SIZE);
    DBuffer sk((DUInt32)ED25519_PRIVKEY_SIZE);
    if (pk.GetSize() != ED25519_PUBKEY_SIZE || sk.GetSize() != ED25519_PRIVKEY_SIZE)
    {
        sk.SecureWipe();
        return false;
    }
    KeyPair(seed.GetBuf(), pk.GetBuf(), sk.GetBuf());
    pubKey = pk;
    privKey = sk;
    return true;
}

DBuffer DEd25519::Sign(const DBuffer& privKey, const DBuffer& msg)
{
    if (privKey.GetSize() != ED25519_PRIVKEY_SIZE) return DBuffer();
    DBuffer sig((DUInt32)ED25519_SIG_SIZE);
    if (sig.GetSize() != ED25519_SIG_SIZE) return DBuffer();
    if (!TrySign(privKey.GetBuf(), msg.GetBuf(), msg.GetSize(), sig.GetBuf())) return DBuffer();
    return sig;
}

DBool DEd25519::Verify(const DBuffer& pubKey, const DBuffer& msg, const DBuffer& sig)
{
    if (pubKey.GetSize() != ED25519_PUBKEY_SIZE || sig.GetSize() != ED25519_SIG_SIZE) return false;
    return Verify(pubKey.GetBuf(), msg.GetBuf(), msg.GetSize(), sig.GetBuf());
}

DBuffer DEd25519::SignCtx(const DBuffer& privKey, const DBuffer& msg, const DBuffer& ctx)
{
    if (privKey.GetSize() != ED25519_PRIVKEY_SIZE || ctx.GetSize() > ED25519_MAX_CTX_SIZE) return DBuffer();
    DBuffer sig((DUInt32)ED25519_SIG_SIZE);
    if (sig.GetSize() != ED25519_SIG_SIZE) return DBuffer();
    if (!SignCtx(privKey.GetBuf(), msg.GetBuf(), msg.GetSize(), ctx.GetBuf(), ctx.GetSize(), sig.GetBuf()))
        return DBuffer();
    return sig;
}

DBool DEd25519::VerifyCtx(const DBuffer& pubKey, const DBuffer& msg, const DBuffer& ctx, const DBuffer& sig)
{
    if (pubKey.GetSize() != ED25519_PUBKEY_SIZE || sig.GetSize() != ED25519_SIG_SIZE ||
        ctx.GetSize() > ED25519_MAX_CTX_SIZE)
        return false;
    return VerifyCtx(pubKey.GetBuf(), msg.GetBuf(), msg.GetSize(), ctx.GetBuf(), ctx.GetSize(), sig.GetBuf());
}

DBuffer DEd25519::SignPh(const DBuffer& privKey, const DBuffer& msg, const DBuffer& ctx)
{
    if (privKey.GetSize() != ED25519_PRIVKEY_SIZE || ctx.GetSize() > ED25519_MAX_CTX_SIZE) return DBuffer();
    DBuffer sig((DUInt32)ED25519_SIG_SIZE);
    if (sig.GetSize() != ED25519_SIG_SIZE) return DBuffer();
    if (!SignPh(privKey.GetBuf(), msg.GetBuf(), msg.GetSize(), ctx.GetBuf(), ctx.GetSize(), sig.GetBuf()))
        return DBuffer();
    return sig;
}

DBool DEd25519::VerifyPh(const DBuffer& pubKey, const DBuffer& msg, const DBuffer& sig, const DBuffer& ctx)
{
    if (pubKey.GetSize() != ED25519_PUBKEY_SIZE || sig.GetSize() != ED25519_SIG_SIZE ||
        ctx.GetSize() > ED25519_MAX_CTX_SIZE)
        return false;
    return VerifyPh(pubKey.GetBuf(), msg.GetBuf(), msg.GetSize(), ctx.GetBuf(), ctx.GetSize(), sig.GetBuf());
}
