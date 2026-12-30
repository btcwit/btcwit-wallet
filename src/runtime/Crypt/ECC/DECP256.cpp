//
//  DECP256.cpp
//
//  NIST P-256 / secp256r1 / prime256v1 — Constant-time ECDH, ECDSA (RFC 6979 & Hedged),
//  Shamir's double-scalar verification, and SEC1 0x02/0x03/0x04 point serialization.
//

#include "DECP256.h"
#include "Base/DByteOrder.h"
#include "Base/DStdLib.h"
#include "Crypt/DRBG/DCSPRNG.h"
#include "Crypt/DRBG/DHMACDRBG.h"
#include "Crypt/ECC/DECCConstTime.h"
#include "Crypt/Signature/DRFC6979.h"

namespace
{

typedef DUInt32 FE[8];

// ============================================================================
// Constants (FIPS 186-5 / SEC 2 §2.4.2)
// ============================================================================

static const FE P256_P = { 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x00000000u,
                           0x00000000u, 0x00000000u, 0x00000001u, 0xFFFFFFFFu };

static const FE P256_N = { 0xFC632551u, 0xF3B9CAC2u, 0xA7179E84u, 0xBCE6FAADu,
                           0xFFFFFFFFu, 0xFFFFFFFFu, 0x00000000u, 0xFFFFFFFFu };

static const DByte P256_N_BE[32] = { 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF,
                                     0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17,
                                     0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51 };

static constexpr DUInt32 P_N0 = 1u;
static const FE P_R2 = { 0x00000003u, 0x00000000u, 0xFFFFFFFFu, 0xFFFFFFFBu,
                         0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFDu, 0x00000004u };
static const FE P_ONE = { 0x00000001u, 0x00000000u, 0x00000000u, 0xFFFFFFFFu,
                          0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFEu, 0x00000000u };
static const FE P_B_MONT = { 0x29C4BDDFu, 0xD89CDF62u, 0x78843090u, 0xACF005CDu,
                             0xF7212ED6u, 0xE5A220ABu, 0x04874834u, 0xDC30061Du };
static const FE P_GX_MONT = { 0x18A9143Cu, 0x79E730D4u, 0x5FEDB601u, 0x75BA95FCu,
                              0x77622510u, 0x79FB732Bu, 0xA53755C6u, 0x18905F76u };
static const FE P_GY_MONT = { 0xCE95560Au, 0xDDF25357u, 0xBA19E45Cu, 0x8B4AB8E4u,
                              0xDD21F325u, 0xD2E88688u, 0x25885D85u, 0x8571FF18u };

static constexpr DUInt32 N_N0 = 0xEE00BC4Fu;
static const FE N_R2 = { 0xBE79EEA2u, 0x83244C95u, 0x49BD6FA6u, 0x4699799Cu,
                         0x2B6BEC59u, 0x2845B239u, 0xF3D95620u, 0x66E12D94u };
static const FE N_ONE = { 0x039CDAAFu, 0x0C46353Du, 0x58E8617Bu, 0x43190552u,
                          0x00000000u, 0x00000000u, 0xFFFFFFFFu, 0x00000000u };

static const FE P_P2 = { 0xFFFFFFFDu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x00000000u,
                         0x00000000u, 0x00000000u, 0x00000001u, 0xFFFFFFFFu };
static const FE P256_SQRT_EXP = { 0x00000000u, 0x00000000u, 0x40000000u, 0x00000000u,
                                  0x00000000u, 0x40000000u, 0xC0000000u, 0x3FFFFFFFu };
static const FE N_N2 = { 0xFC63254Fu, 0xF3B9CAC2u, 0xA7179E84u, 0xBCE6FAADu,
                         0xFFFFFFFFu, 0xFFFFFFFFu, 0x00000000u, 0xFFFFFFFFu };

// ============================================================================
// Limb & CIOS Montgomery Arithmetic
// ============================================================================

static D_FORCE_INLINE DVoid fe_set_zero(FE r) noexcept
{
    for (DInt32 i = 0; i < 8; i++)
        r[i] = 0;
}

static D_FORCE_INLINE DVoid fe_copy(FE r, const FE a) noexcept
{
    for (DInt32 i = 0; i < 8; i++)
        r[i] = a[i];
}

static D_FORCE_INLINE DVoid fe_one(FE r) noexcept
{
    fe_copy(r, P_ONE);
}

static D_FORCE_INLINE DUInt32 fe_is_zero(const FE a) noexcept
{
    DUInt32 acc = 0;
    for (DInt32 i = 0; i < 8; i++)
        acc |= a[i];
    return (DUInt32)DECCConstTime::CtEq_U32(acc, 0u);
}

static D_FORCE_INLINE DBool fe_eq(const FE a, const FE b) noexcept
{
    DUInt32 acc = 0;
    for (DInt32 i = 0; i < 8; i++)
        acc |= (a[i] ^ b[i]);
    return DECCConstTime::CtEq_U32(acc, 0u) != 0;
}

static DInt32 limb8_cmp(const DUInt32 a[8], const DUInt32 b[8]) noexcept
{
    for (DInt32 i = 7; i >= 0; i--)
    {
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return 1;
    }
    return 0;
}

static D_FORCE_INLINE DVoid sc_from_be32(FE r, const DByte b[32]) noexcept
{
    for (DInt32 i = 0; i < 8; i++)
        r[i] = DByteOrder::LoadBE32(b + (7 - i) * 4);
}

static D_FORCE_INLINE DVoid sc_to_be32(DByte b[32], const FE r) noexcept
{
    for (DInt32 i = 0; i < 8; i++)
        DByteOrder::StoreBE32(b + (7 - i) * 4, r[i]);
}

// FIPS 186-5 bits2int for 256-bit order: leftmost 256 bits if hashLen >= 32, zero-padded if hashLen < 32.
static DVoid hash_to_be32(DByte out32[32], const DByte* msgHash, DInt32 hashLen) noexcept
{
    if (hashLen >= 32)
    {
        DMemCopy(out32, 32, msgHash, 32);
    }
    else
    {
        const DInt32 pad = 32 - hashLen;
        DMemZero(out32, pad);
        if (hashLen > 0) DMemCopy(out32 + pad, hashLen, msgHash, hashLen);
    }
}

static D_FORCE_INLINE DUInt32 limb8_sub_borrow(DUInt32 r[8], const DUInt32 a[8], const DUInt32 b[8]) noexcept
{
    DUInt64 borrow = 0;
    for (DInt32 i = 0; i < 8; i++)
    {
        const DUInt64 d = (DUInt64)a[i] - (DUInt64)b[i] - borrow;
        r[i] = (DUInt32)d;
        borrow = (d >> 63) & 1ULL;
    }
    return (DUInt32)DECCConstTime::ValueBarrier_U64(borrow);
}

static DVoid limb8_add_mod(DUInt32 r[8], const DUInt32 a[8], const DUInt32 b[8], const DUInt32 m[8]) noexcept
{
    DUInt32 t[8], u[8];
    DUInt64 carry = 0;
    for (DInt32 i = 0; i < 8; i++)
    {
        const DUInt64 s = (DUInt64)a[i] + (DUInt64)b[i] + carry;
        t[i] = (DUInt32)s;
        carry = s >> 32;
    }
    const DUInt32 borrow = limb8_sub_borrow(u, t, m);
    DECCConstTime::CMov_U32_Array((DByte)((DUInt32)carry | (borrow ^ 1u)), r, u, t, 8);
    DSecureZero(t, sizeof(t));
    DSecureZero(u, sizeof(u));
}

static DVoid limb8_reduce_once(DUInt32 r[8], const DUInt32 a[8], const DUInt32 m[8]) noexcept
{
    DUInt32 u[8];
    const DUInt32 borrow = limb8_sub_borrow(u, a, m);
    DECCConstTime::CMov_U32_Array((DByte)(borrow ^ 1u), r, u, a, 8);
    DSecureZero(u, sizeof(u));
}

static DVoid mont_mul(DUInt32 r[8], const DUInt32 a[8], const DUInt32 b[8], const DUInt32 m[8], DUInt32 n0) noexcept
{
    DUInt32 t[10] = { 0 };
    for (DInt32 i = 0; i < 8; i++)
    {
        DUInt64 C = 0;
        for (DInt32 j = 0; j < 8; j++)
        {
            const DUInt64 s = (DUInt64)t[j] + (DUInt64)a[i] * (DUInt64)b[j] + C;
            t[j] = (DUInt32)s;
            C = s >> 32;
        }
        const DUInt64 s = (DUInt64)t[8] + C;
        t[8] = (DUInt32)s;
        t[9] = (DUInt32)(s >> 32);

        const DUInt32 u = (DUInt32)((DUInt64)t[0] * (DUInt64)n0);
        C = ((DUInt64)t[0] + (DUInt64)u * (DUInt64)m[0]) >> 32;
        for (DInt32 j = 1; j < 8; j++)
        {
            const DUInt64 s2 = (DUInt64)t[j] + (DUInt64)u * (DUInt64)m[j] + C;
            t[j - 1] = (DUInt32)s2;
            C = s2 >> 32;
        }
        const DUInt64 s3 = (DUInt64)t[8] + C;
        t[7] = (DUInt32)s3;
        t[8] = t[9] + (DUInt32)(s3 >> 32);
        t[9] = 0;
    }
    DUInt32 w[8];
    const DUInt32 borrow = limb8_sub_borrow(w, t, m);
    const DUInt32 sub = t[8] | (borrow ^ 1u);
    DECCConstTime::CMov_U32_Array((DByte)sub, r, w, t, 8);
    DSecureZero(t, sizeof(t));
    DSecureZero(w, sizeof(w));
}

// ----- Field operations (Montgomery domain mod p) -----

static DVoid fe_to_mont(FE r, const DUInt32 raw[8]) noexcept
{
    mont_mul(r, raw, P_R2, P256_P, P_N0);
}

static DVoid fe_from_mont(FE r, const FE a) noexcept
{
    static const DUInt32 ONE_LIT[8] = { 1u, 0, 0, 0, 0, 0, 0, 0 };
    DUInt32 t[8];
    mont_mul(t, a, ONE_LIT, P256_P, P_N0);
    limb8_reduce_once(r, t, P256_P);
    DSecureZero(t, sizeof(t));
}

static DVoid fe_to_be32(DByte b[32], const FE a) noexcept
{
    FE t;
    fe_from_mont(t, a);
    sc_to_be32(b, t);
    DSecureZero(t, sizeof(t));
}

static D_FORCE_INLINE DVoid fe_add(FE r, const FE a, const FE b) noexcept
{
    limb8_add_mod(r, a, b, P256_P);
}

static DVoid fe_sub(FE r, const FE a, const FE b) noexcept
{
    DUInt32 t[8];
    const DUInt32 m = 0u - DECCConstTime::ValueBarrier_U32(limb8_sub_borrow(t, a, b));
    DUInt64 carry = 0;
    for (DInt32 i = 0; i < 8; i++)
    {
        const DUInt64 s = (DUInt64)t[i] + (DUInt64)(P256_P[i] & m) + carry;
        r[i] = (DUInt32)s;
        carry = s >> 32;
    }
    DSecureZero(t, sizeof(t));
}

static D_FORCE_INLINE DVoid fe_mul(FE r, const FE a, const FE b) noexcept
{
    mont_mul(r, a, b, P256_P, P_N0);
}

static D_FORCE_INLINE DVoid fe_sqr(FE r, const FE a) noexcept
{
    fe_mul(r, a, a);
}

static DVoid fe_pow_public(FE r, const FE base, const FE e) noexcept
{
    FE acc, b;
    fe_one(acc);
    fe_copy(b, base);
    for (DInt32 limb = 0; limb < 8; limb++)
    {
        DUInt32 x = e[limb];
        for (DInt32 bit = 0; bit < 32; bit++)
        {
            if (x & 1u) fe_mul(acc, acc, b);
            fe_sqr(b, b);
            x >>= 1;
        }
    }
    fe_copy(r, acc);
    DSecureZero(acc, sizeof(acc));
    DSecureZero(b, sizeof(b));
}

static DVoid fe_inv(FE r, const FE a) noexcept
{
    fe_pow_public(r, a, P_P2);
}

// ============================================================================
// Complete Projective Point Arithmetic (Renes-Costello-Batina 2016, a = -3)
// ============================================================================

struct Pt
{
    FE x, y, z;
};

static D_FORCE_INLINE DVoid pt_set_inf(Pt* P) noexcept
{
    fe_set_zero(P->x);
    fe_one(P->y);
    fe_set_zero(P->z);
}

static D_FORCE_INLINE DVoid pt_set_affine(Pt* P, const FE x, const FE y) noexcept
{
    fe_copy(P->x, x);
    fe_copy(P->y, y);
    fe_one(P->z);
}

static D_FORCE_INLINE DUInt32 pt_is_inf(const Pt* P) noexcept
{
    return fe_is_zero(P->z);
}

static DVoid pt_add(Pt* R, const Pt* P, const Pt* Q) noexcept
{
    FE t0, t1, t2, t3, t4, X3, Y3, Z3;
    fe_mul(t0, P->x, Q->x);
    fe_mul(t1, P->y, Q->y);
    fe_mul(t2, P->z, Q->z);
    fe_add(t3, P->x, P->y);
    fe_add(t4, Q->x, Q->y);
    fe_mul(t3, t3, t4);
    fe_add(t4, t0, t1);
    fe_sub(t3, t3, t4);
    fe_add(t4, P->y, P->z);
    fe_add(X3, Q->y, Q->z);
    fe_mul(t4, t4, X3);
    fe_add(X3, t1, t2);
    fe_sub(t4, t4, X3);
    fe_add(X3, P->x, P->z);
    fe_add(Y3, Q->x, Q->z);
    fe_mul(X3, X3, Y3);
    fe_add(Y3, t0, t2);
    fe_sub(Y3, X3, Y3);
    fe_mul(Z3, P_B_MONT, t2);
    fe_sub(X3, Y3, Z3);
    fe_add(Z3, X3, X3);
    fe_add(X3, X3, Z3);
    fe_sub(Z3, t1, X3);
    fe_add(X3, t1, X3);
    fe_mul(Y3, P_B_MONT, Y3);
    fe_add(t1, t2, t2);
    fe_add(t2, t1, t2);
    fe_sub(Y3, Y3, t2);
    fe_sub(Y3, Y3, t0);
    fe_add(t1, Y3, Y3);
    fe_add(Y3, t1, Y3);
    fe_add(t1, t0, t0);
    fe_add(t0, t1, t0);
    fe_sub(t0, t0, t2);
    fe_mul(t1, t4, Y3);
    fe_mul(t2, t0, Y3);
    fe_mul(Y3, X3, Z3);
    fe_add(Y3, Y3, t2);
    fe_mul(X3, t3, X3);
    fe_sub(X3, X3, t1);
    fe_mul(Z3, t4, Z3);
    fe_mul(t1, t3, t0);
    fe_add(Z3, Z3, t1);
    fe_copy(R->x, X3);
    fe_copy(R->y, Y3);
    fe_copy(R->z, Z3);
    DSecureZero(t0, sizeof(t0));
    DSecureZero(t1, sizeof(t1));
    DSecureZero(t2, sizeof(t2));
    DSecureZero(t3, sizeof(t3));
    DSecureZero(t4, sizeof(t4));
    DSecureZero(X3, sizeof(X3));
    DSecureZero(Y3, sizeof(Y3));
    DSecureZero(Z3, sizeof(Z3));
}

static DVoid pt_double(Pt* R, const Pt* P) noexcept
{
    FE t0, t1, t2, t3, X3, Y3, Z3;
    fe_sqr(t0, P->x);
    fe_sqr(t1, P->y);
    fe_sqr(t2, P->z);
    fe_mul(t3, P->x, P->y);
    fe_add(t3, t3, t3);
    fe_mul(Z3, P->x, P->z);
    fe_add(Z3, Z3, Z3);
    fe_mul(Y3, P_B_MONT, t2);
    fe_sub(Y3, Y3, Z3);
    fe_add(X3, Y3, Y3);
    fe_add(Y3, X3, Y3);
    fe_sub(X3, t1, Y3);
    fe_add(Y3, t1, Y3);
    fe_mul(Y3, X3, Y3);
    fe_mul(X3, X3, t3);
    fe_add(t3, t2, t2);
    fe_add(t2, t2, t3);
    fe_mul(Z3, P_B_MONT, Z3);
    fe_sub(Z3, Z3, t2);
    fe_sub(Z3, Z3, t0);
    fe_add(t3, Z3, Z3);
    fe_add(Z3, Z3, t3);
    fe_add(t3, t0, t0);
    fe_add(t0, t3, t0);
    fe_sub(t0, t0, t2);
    fe_mul(t0, t0, Z3);
    fe_add(Y3, Y3, t0);
    fe_mul(t0, P->y, P->z);
    fe_add(t0, t0, t0);
    fe_mul(Z3, t0, Z3);
    fe_sub(X3, X3, Z3);
    fe_mul(Z3, t0, t1);
    fe_add(Z3, Z3, Z3);
    fe_add(Z3, Z3, Z3);
    fe_copy(R->x, X3);
    fe_copy(R->y, Y3);
    fe_copy(R->z, Z3);
    DSecureZero(t0, sizeof(t0));
    DSecureZero(t1, sizeof(t1));
    DSecureZero(t2, sizeof(t2));
    DSecureZero(t3, sizeof(t3));
    DSecureZero(X3, sizeof(X3));
    DSecureZero(Y3, sizeof(Y3));
    DSecureZero(Z3, sizeof(Z3));
}

static DVoid pt_store(DUInt32 row[24], const Pt* P) noexcept
{
    for (DInt32 i = 0; i < 8; i++)
    {
        row[i] = P->x[i];
        row[8 + i] = P->y[i];
        row[16 + i] = P->z[i];
    }
}

static DVoid pt_load(Pt* P, const DUInt32 row[24]) noexcept
{
    for (DInt32 i = 0; i < 8; i++)
    {
        P->x[i] = row[i];
        P->y[i] = row[8 + i];
        P->z[i] = row[16 + i];
    }
}

static DVoid pt_scalar_mul(Pt* R, const FE k, const FE Px, const FE Py) noexcept
{
    DUInt32 table[16 * 24];
    Pt P, T;
    pt_set_affine(&P, Px, Py);
    pt_set_inf(&T);
    for (DInt32 i = 0; i < 16; i++)
    {
        pt_store(table + i * 24, &T);
        if (i < 15) pt_add(&T, &T, &P);
    }
    Pt Q, S;
    DUInt32 row[24];
    pt_set_inf(&Q);
    for (DInt32 w = 63; w >= 0; w--)
    {
        for (DInt32 j = 0; j < 4; j++)
            pt_double(&Q, &Q);
        const DByte digit = (DByte)((k[w >> 3] >> ((w & 7) << 2)) & 0xFu);
        DECCConstTime::TableLookup4_U32(table, 24, digit, row);
        pt_load(&S, row);
        pt_add(&Q, &Q, &S);
    }
    *R = Q;
    DSecureZero(table, sizeof(table));
    DSecureZero(&P, sizeof(P));
    DSecureZero(&T, sizeof(T));
    DSecureZero(&Q, sizeof(Q));
    DSecureZero(row, sizeof(row));
    DSecureZero(&S, sizeof(S));
}

// Public verification Shamir's 2x2-bit joint scalar multiplication: R = [u1]G + [u2]Q
static DVoid pt_double_scalar_mul_vartime(Pt* R, const FE u1, const FE u2, const FE Qx, const FE Qy) noexcept
{
    Pt gMul[4], qMul[4], joint[16];
    pt_set_inf(&gMul[0]);
    pt_set_affine(&gMul[1], P_GX_MONT, P_GY_MONT);
    pt_double(&gMul[2], &gMul[1]);
    pt_add(&gMul[3], &gMul[2], &gMul[1]);

    pt_set_inf(&qMul[0]);
    pt_set_affine(&qMul[1], Qx, Qy);
    pt_double(&qMul[2], &qMul[1]);
    pt_add(&qMul[3], &qMul[2], &qMul[1]);

    for (DInt32 j = 0; j < 4; j++)
    {
        for (DInt32 i = 0; i < 4; i++)
        {
            const DInt32 idx = i | (j << 2);
            if (i == 0)
                joint[idx] = qMul[j];
            else if (j == 0)
                joint[idx] = gMul[i];
            else
                pt_add(&joint[idx], &gMul[i], &qMul[j]);
        }
    }

    Pt acc;
    pt_set_inf(&acc);
    DBool started = false;
    for (DInt32 pairIdx = 127; pairIdx >= 0; pairIdx--)
    {
        if (started)
        {
            pt_double(&acc, &acc);
            pt_double(&acc, &acc);
        }
        const DInt32 limbIdx = pairIdx >> 4;
        const DInt32 bitShift = (pairIdx & 15) << 1;
        const DInt32 d1 = (DInt32)((u1[limbIdx] >> bitShift) & 3u);
        const DInt32 d2 = (DInt32)((u2[limbIdx] >> bitShift) & 3u);
        const DInt32 idx = d1 | (d2 << 2);
        if (idx != 0)
        {
            if (!started)
            {
                acc = joint[idx];
                started = true;
            }
            else
            {
                pt_add(&acc, &acc, &joint[idx]);
            }
        }
    }
    *R = acc;
}

static DBool pt_to_affine(FE x_aff, FE y_aff, const Pt* P) noexcept
{
    if (pt_is_inf(P)) return false;
    FE zinv;
    fe_inv(zinv, P->z);
    fe_mul(x_aff, P->x, zinv);
    fe_mul(y_aff, P->y, zinv);
    DSecureZero(zinv, sizeof(zinv));
    return true;
}

static DBool point_on_curve(const FE x, const FE y) noexcept
{
    FE lhs, rhs, t;
    fe_sqr(lhs, y);
    fe_sqr(rhs, x);
    fe_mul(rhs, rhs, x);
    fe_add(t, x, x);
    fe_add(t, t, x);
    fe_sub(rhs, rhs, t);
    fe_add(rhs, rhs, P_B_MONT);
    return fe_eq(lhs, rhs);
}

static DBool load_and_validate_pubkey_mont(const DByte pk[64], FE QxMont, FE QyMont) noexcept
{
    if (pk == NULL) return false;
    FE QxRaw, QyRaw;
    sc_from_be32(QxRaw, pk);
    sc_from_be32(QyRaw, pk + 32);
    if (limb8_cmp(QxRaw, P256_P) >= 0 || limb8_cmp(QyRaw, P256_P) >= 0) return false;
    fe_to_mont(QxMont, QxRaw);
    fe_to_mont(QyMont, QyRaw);
    return point_on_curve(QxMont, QyMont);
}

static DUInt32 scalar_in_range(const FE k) noexcept
{
    DUInt32 t[8];
    const DUInt32 res = limb8_sub_borrow(t, k, P256_N) & (fe_is_zero(k) ^ 1u);
    DSecureZero(t, sizeof(t));
    return res;
}

// ----- Scalar mod-n Montgomery operations -----

static DVoid nm_to_mont(FE r, const FE a) noexcept
{
    mont_mul(r, a, N_R2, P256_N, N_N0);
}

static DVoid nm_from_mont(FE r, const FE a) noexcept
{
    static const DUInt32 ONE_LIT[8] = { 1u, 0, 0, 0, 0, 0, 0, 0 };
    DUInt32 t[8];
    mont_mul(t, a, ONE_LIT, P256_N, N_N0);
    limb8_reduce_once(r, t, P256_N);
    DSecureZero(t, sizeof(t));
}

static DVoid nm_mul(FE r, const FE a, const FE b) noexcept
{
    mont_mul(r, a, b, P256_N, N_N0);
}

static DVoid nm_add(FE r, const FE a, const FE b) noexcept
{
    limb8_add_mod(r, a, b, P256_N);
}

static DVoid nm_reduce(FE r, const FE a) noexcept
{
    limb8_reduce_once(r, a, P256_N);
}

static DVoid nm_inv(FE r, const FE a) noexcept
{
    FE acc, b;
    fe_copy(acc, N_ONE);
    fe_copy(b, a);
    for (DInt32 limb = 0; limb < 8; limb++)
    {
        DUInt32 x = N_N2[limb];
        for (DInt32 bit = 0; bit < 32; bit++)
        {
            if (x & 1u) nm_mul(acc, acc, b);
            nm_mul(b, b, b);
            x >>= 1;
        }
    }
    fe_copy(r, acc);
    DSecureZero(acc, sizeof(acc));
    DSecureZero(b, sizeof(b));
}

static DBool ecdsa_sign_core(const DByte sk[32], const DByte* msgHash, DInt32 hashLen, DBool hedged,
                             DByte sig[64]) noexcept
{
    if (sig == NULL) return false;
    if (sk == NULL || hashLen < 0 || (msgHash == NULL && hashLen > 0))
    {
        DSecureZero(sig, 64);
        return false;
    }

    FE d;
    sc_from_be32(d, sk);
    if (!scalar_in_range(d))
    {
        DSecureZero(d, sizeof(d));
        DSecureZero(sig, 64);
        return false;
    }

    DByte hAligned[32];
    hash_to_be32(hAligned, msgHash, hashLen);

    FE e, e_red, dM, eM;
    sc_from_be32(e, hAligned);
    nm_reduce(e_red, e);
    nm_to_mont(dM, d);
    nm_to_mont(eM, e_red);
    DSecureZero(e, sizeof(e));
    DSecureZero(e_red, sizeof(e_red));

    DByte hedgeSeed[32] = { 0 };
    if (hedged && !DCSPRNG::GetBytes(hedgeSeed, 32))
    {
        DSecureZero(d, sizeof(d));
        DSecureZero(dM, sizeof(dM));
        DSecureZero(eM, sizeof(eM));
        DSecureZero(hAligned, sizeof(hAligned));
        DSecureZero(sig, 64);
        return false;
    }

    const DByte dummy = 0;
    const DByte* hPtr = (hashLen > 0) ? msgHash : &dummy;

    DBool ok = false;
    DByte k_be[32];
    FE k;
    for (DInt32 attempt = 0; attempt < 32; attempt++)
    {
        DBool kOk = false;
        if (!hedged && attempt == 0)
        {
            kOk = DRFC6979::DeriveK(DHMACDRBG::Hash_SHA256, P256_N_BE, 32, sk, 32, hPtr, hashLen, k_be);
        }
        else
        {
            DByte pers[36];
            if (hedged)
            {
                DMemCopy(pers, 32, hedgeSeed, 32);
                DByteOrder::StoreBE32(pers + 32, (DUInt32)attempt);
                kOk = DRFC6979::GenerateK_Hedged(DHMACDRBG::Hash_SHA256, P256_N_BE, 32, sk, 32, hPtr, hashLen, pers,
                                                 (attempt == 0) ? 32 : 36, k_be);
            }
            else
            {
                DByteOrder::StoreBE32(pers, (DUInt32)attempt);
                kOk = DRFC6979::GenerateK_Hedged(DHMACDRBG::Hash_SHA256, P256_N_BE, 32, sk, 32, hPtr, hashLen, pers, 4,
                                                 k_be);
            }
            DSecureZero(pers, sizeof(pers));
        }
        if (!kOk) break;

        sc_from_be32(k, k_be);
        if (!scalar_in_range(k)) continue;

        Pt R;
        pt_scalar_mul(&R, k, P_GX_MONT, P_GY_MONT);
        FE Rx, Ry;
        if (!pt_to_affine(Rx, Ry, &R))
        {
            DSecureZero(&R, sizeof(R));
            continue;
        }

        FE rx_plain, r;
        fe_from_mont(rx_plain, Rx);
        nm_reduce(r, rx_plain);
        DSecureZero(&R, sizeof(R));
        DSecureZero(Rx, sizeof(Rx));
        DSecureZero(Ry, sizeof(Ry));
        DSecureZero(rx_plain, sizeof(rx_plain));
        if (fe_is_zero(r))
        {
            DSecureZero(r, sizeof(r));
            continue;
        }

        FE rM, rdM, e_plus_rdM, kM, k_invM, sM, s;
        nm_to_mont(rM, r);
        nm_mul(rdM, rM, dM);
        nm_add(e_plus_rdM, eM, rdM);
        nm_to_mont(kM, k);
        nm_inv(k_invM, kM);
        nm_mul(sM, k_invM, e_plus_rdM);
        nm_from_mont(s, sM);

        const DBool validS = !fe_is_zero(s);
        if (validS)
        {
            sc_to_be32(sig, r);
            sc_to_be32(sig + 32, s);
            ok = true;
        }

        DSecureZero(r, sizeof(r));
        DSecureZero(rM, sizeof(rM));
        DSecureZero(rdM, sizeof(rdM));
        DSecureZero(e_plus_rdM, sizeof(e_plus_rdM));
        DSecureZero(kM, sizeof(kM));
        DSecureZero(k_invM, sizeof(k_invM));
        DSecureZero(sM, sizeof(sM));
        DSecureZero(s, sizeof(s));
        if (ok) break;
    }

    DSecureZero(hedgeSeed, sizeof(hedgeSeed));
    DSecureZero(k_be, sizeof(k_be));
    DSecureZero(k, sizeof(k));
    DSecureZero(d, sizeof(d));
    DSecureZero(dM, sizeof(dM));
    DSecureZero(eM, sizeof(eM));
    DSecureZero(hAligned, sizeof(hAligned));
    if (!ok) DSecureZero(sig, 64);
    return ok;
}

}  // namespace

DBool DECP256::KeyGen(DByte sk[32], DByte pk[64])
{
    if (sk == NULL || pk == NULL) return false;
    for (DInt32 attempt = 0; attempt < 64; attempt++)
    {
        if (!DCSPRNG::GetBytes(sk, 32))
        {
            DSecureZero(sk, 32);
            DSecureZero(pk, 64);
            return false;
        }
        if (DerivePublicKey(sk, pk)) return true;
    }
    DSecureZero(sk, 32);
    DSecureZero(pk, 64);
    return false;
}

DBool DECP256::DerivePublicKey(const DByte sk[32], DByte pk[64])
{
    if (pk == NULL) return false;
    if (sk == NULL)
    {
        DSecureZero(pk, 64);
        return false;
    }

    FE d;
    sc_from_be32(d, sk);
    if (!scalar_in_range(d))
    {
        DSecureZero(d, sizeof(d));
        DSecureZero(pk, 64);
        return false;
    }

    Pt R;
    pt_scalar_mul(&R, d, P_GX_MONT, P_GY_MONT);

    FE x, y;
    const DBool ok = pt_to_affine(x, y, &R);
    if (ok)
    {
        fe_to_be32(pk, x);
        fe_to_be32(pk + 32, y);
    }
    else
    {
        DSecureZero(pk, 64);
    }
    DSecureZero(d, sizeof(d));
    DSecureZero(&R, sizeof(R));
    DSecureZero(x, sizeof(x));
    DSecureZero(y, sizeof(y));
    return ok;
}

DBool DECP256::IsValidPublicKey(const DByte pk[64])
{
    FE Qx, Qy;
    return load_and_validate_pubkey_mont(pk, Qx, Qy);
}

DBool DECP256::CompressPublicKey(const DByte pk[64], DByte out33[33])
{
    if (out33 == NULL) return false;
    FE Qx, Qy;
    if (!load_and_validate_pubkey_mont(pk, Qx, Qy))
    {
        DSecureZero(out33, 33);
        return false;
    }
    DByte xCopy[32];
    DMemCopy(xCopy, 32, pk, 32);
    out33[0] = (DByte)((pk[63] & 1u) ? 0x03u : 0x02u);
    DMemCopy(out33 + 1, 32, xCopy, 32);
    return true;
}

DBool DECP256::DecompressPublicKey(const DByte in33[33], DByte pk[64])
{
    if (pk == NULL) return false;
    if (in33 == NULL || (in33[0] != 0x02u && in33[0] != 0x03u))
    {
        DSecureZero(pk, 64);
        return false;
    }

    const DByte prefix = in33[0];
    DByte xCopy[32];
    DMemCopy(xCopy, 32, in33 + 1, 32);

    FE xRaw;
    sc_from_be32(xRaw, xCopy);
    if (limb8_cmp(xRaw, P256_P) >= 0)
    {
        DSecureZero(pk, 64);
        return false;
    }

    FE xM, rhs, t, yM, y2Chk, yPlain;
    fe_to_mont(xM, xRaw);
    fe_sqr(rhs, xM);
    fe_mul(rhs, rhs, xM);
    fe_add(t, xM, xM);
    fe_add(t, t, xM);
    fe_sub(rhs, rhs, t);
    fe_add(rhs, rhs, P_B_MONT);

    fe_pow_public(yM, rhs, P256_SQRT_EXP);
    fe_sqr(y2Chk, yM);
    if (!fe_eq(y2Chk, rhs))
    {
        DSecureZero(pk, 64);
        return false;
    }

    fe_from_mont(yPlain, yM);
    const DBool isOdd = (yPlain[0] & 1u) != 0;
    const DBool wantOdd = (prefix == 0x03u);
    if (isOdd != wantOdd) limb8_sub_borrow(yPlain, P256_P, yPlain);

    DMemCopy(pk, 32, xCopy, 32);
    sc_to_be32(pk + 32, yPlain);
    return true;
}

DBool DECP256::EncodeSEC1Uncompressed(const DByte pk[64], DByte out65[65])
{
    if (out65 == NULL) return false;
    FE Qx, Qy;
    if (!load_and_validate_pubkey_mont(pk, Qx, Qy))
    {
        DSecureZero(out65, 65);
        return false;
    }
    DByte tmp[64];
    DMemCopy(tmp, 64, pk, 64);
    out65[0] = 0x04u;
    DMemCopy(out65 + 1, 64, tmp, 64);
    return true;
}

DBool DECP256::ParseSEC1PublicKey(const DByte* sec1, DInt32 sec1Len, DByte pk[64])
{
    if (pk == NULL) return false;
    if (sec1 == NULL)
    {
        DSecureZero(pk, 64);
        return false;
    }
    if (sec1Len == 65 && sec1[0] == 0x04u)
    {
        DByte tmp[64];
        DMemCopy(tmp, 64, sec1 + 1, 64);
        FE Qx, Qy;
        if (!load_and_validate_pubkey_mont(tmp, Qx, Qy))
        {
            DSecureZero(pk, 64);
            return false;
        }
        DMemCopy(pk, 64, tmp, 64);
        return true;
    }
    if (sec1Len == 33 && (sec1[0] == 0x02u || sec1[0] == 0x03u)) return DecompressPublicKey(sec1, pk);

    DSecureZero(pk, 64);
    return false;
}

DBool DECP256::ECDH(const DByte sk[32], const DByte peerPk[64], DByte shared[32])
{
    if (shared == NULL) return false;
    if (sk == NULL || peerPk == NULL)
    {
        DSecureZero(shared, 32);
        return false;
    }

    FE d;
    sc_from_be32(d, sk);
    if (!scalar_in_range(d))
    {
        DSecureZero(d, sizeof(d));
        DSecureZero(shared, 32);
        return false;
    }

    FE Qx, Qy;
    if (!load_and_validate_pubkey_mont(peerPk, Qx, Qy))
    {
        DSecureZero(d, sizeof(d));
        DSecureZero(shared, 32);
        return false;
    }

    Pt R;
    pt_scalar_mul(&R, d, Qx, Qy);

    FE rx, ry;
    const DBool ok = pt_to_affine(rx, ry, &R);
    if (ok)
        fe_to_be32(shared, rx);
    else
        DSecureZero(shared, 32);

    DSecureZero(d, sizeof(d));
    DSecureZero(Qx, sizeof(Qx));
    DSecureZero(Qy, sizeof(Qy));
    DSecureZero(&R, sizeof(R));
    DSecureZero(rx, sizeof(rx));
    DSecureZero(ry, sizeof(ry));
    return ok;
}

DBool DECP256::ECDSA_Sign(const DByte sk[32], const DByte msgHash[32], DByte sig[64])
{
    if (msgHash == NULL)
    {
        if (sig != NULL) DSecureZero(sig, 64);
        return false;
    }
    return ecdsa_sign_core(sk, msgHash, 32, false, sig);
}

DBool DECP256::ECDSA_Sign(const DByte sk[32], const DByte* msgHash, DInt32 hashLen, DByte sig[64])
{
    return ecdsa_sign_core(sk, msgHash, hashLen, false, sig);
}

DBool DECP256::ECDSA_SignHedged(const DByte sk[32], const DByte msgHash[32], DByte sig[64])
{
    if (msgHash == NULL)
    {
        if (sig != NULL) DSecureZero(sig, 64);
        return false;
    }
    return ecdsa_sign_core(sk, msgHash, 32, true, sig);
}

DBool DECP256::ECDSA_SignHedged(const DByte sk[32], const DByte* msgHash, DInt32 hashLen, DByte sig[64])
{
    return ecdsa_sign_core(sk, msgHash, hashLen, true, sig);
}

DBool DECP256::ECDSA_Verify(const DByte pk[64], const DByte* msgHash, DInt32 hashLen, const DByte sig[64])
{
    if (pk == NULL || sig == NULL || hashLen < 0 || (msgHash == NULL && hashLen > 0)) return false;

    FE r, s;
    sc_from_be32(r, sig);
    sc_from_be32(s, sig + 32);
    if (fe_is_zero(r) || fe_is_zero(s)) return false;
    if (limb8_cmp(r, P256_N) >= 0 || limb8_cmp(s, P256_N) >= 0) return false;

    FE Qx, Qy;
    if (!load_and_validate_pubkey_mont(pk, Qx, Qy)) return false;

    DByte hAligned[32];
    hash_to_be32(hAligned, msgHash, hashLen);

    FE e, e_red;
    sc_from_be32(e, hAligned);
    nm_reduce(e_red, e);

    FE sM, wM, eM, rM, u1M, u2M, u1, u2;
    nm_to_mont(sM, s);
    nm_inv(wM, sM);
    nm_to_mont(eM, e_red);
    nm_to_mont(rM, r);
    nm_mul(u1M, eM, wM);
    nm_mul(u2M, rM, wM);
    nm_from_mont(u1, u1M);
    nm_from_mont(u2, u2M);

    Pt Rsum;
    pt_double_scalar_mul_vartime(&Rsum, u1, u2, Qx, Qy);

    FE Rx, Ry;
    if (!pt_to_affine(Rx, Ry, &Rsum)) return false;

    FE rx_plain, r_check;
    fe_from_mont(rx_plain, Rx);
    nm_reduce(r_check, rx_plain);
    return fe_eq(r_check, r);
}

DBool DECP256::ECDSA_Verify(const DByte pk[64], const DByte msgHash[32], const DByte sig[64])
{
    if (msgHash == NULL) return false;
    return ECDSA_Verify(pk, msgHash, 32, sig);
}

DBuffer DECP256::DerivePublicKey(const DBuffer& sk)
{
    if (sk.GetSize() != DECP256_KEY_SIZE) return DBuffer();
    DBuffer pk((DUInt32)DECP256_PUBKEY_SIZE);
    if (pk.GetSize() != (DUInt32)DECP256_PUBKEY_SIZE) return DBuffer();
    if (!DerivePublicKey(sk.GetBuf(), pk.GetBuf())) return DBuffer();
    return pk;
}

DBuffer DECP256::CompressPublicKey(const DBuffer& pk)
{
    if (pk.GetSize() != DECP256_PUBKEY_SIZE) return DBuffer();
    DBuffer out((DUInt32)DECP256_SEC1_COMPRESSED_SIZE);
    if (out.GetSize() != DECP256_SEC1_COMPRESSED_SIZE) return DBuffer();
    if (!CompressPublicKey(pk.GetBuf(), out.GetBuf())) return DBuffer();
    return out;
}

DBuffer DECP256::DecompressPublicKey(const DBuffer& in33)
{
    if (in33.GetSize() != DECP256_SEC1_COMPRESSED_SIZE) return DBuffer();
    DBuffer out((DUInt32)DECP256_PUBKEY_SIZE);
    if (out.GetSize() != DECP256_PUBKEY_SIZE) return DBuffer();
    if (!DecompressPublicKey(in33.GetBuf(), out.GetBuf())) return DBuffer();
    return out;
}

DBuffer DECP256::EncodeSEC1Uncompressed(const DBuffer& pk)
{
    if (pk.GetSize() != DECP256_PUBKEY_SIZE) return DBuffer();
    DBuffer out((DUInt32)DECP256_SEC1_UNCOMPRESSED_SIZE);
    if (out.GetSize() != DECP256_SEC1_UNCOMPRESSED_SIZE) return DBuffer();
    if (!EncodeSEC1Uncompressed(pk.GetBuf(), out.GetBuf())) return DBuffer();
    return out;
}

DBuffer DECP256::ParseSEC1PublicKey(const DBuffer& sec1)
{
    DBuffer out((DUInt32)DECP256_PUBKEY_SIZE);
    if (out.GetSize() != DECP256_PUBKEY_SIZE) return DBuffer();
    if (!ParseSEC1PublicKey(sec1.GetBuf(), sec1.GetSize(), out.GetBuf())) return DBuffer();
    return out;
}

DBuffer DECP256::ECDH(const DBuffer& sk, const DBuffer& peerPk)
{
    if (sk.GetSize() != DECP256_KEY_SIZE || peerPk.GetSize() != DECP256_PUBKEY_SIZE) return DBuffer();
    DBuffer shared((DUInt32)DECP256_KEY_SIZE);
    if (shared.GetSize() != (DUInt32)DECP256_KEY_SIZE) return DBuffer();
    if (!ECDH(sk.GetBuf(), peerPk.GetBuf(), shared.GetBuf()))
    {
        shared.SecureWipe();
        return DBuffer();
    }
    return shared;
}

DBuffer DECP256::ECDSA_Sign(const DBuffer& sk, const DBuffer& msgHash)
{
    if (sk.GetSize() != DECP256_KEY_SIZE || msgHash.GetSize() != DECP256_KEY_SIZE) return DBuffer();
    DBuffer sig((DUInt32)DECP256_SIG_SIZE);
    if (sig.GetSize() != (DUInt32)DECP256_SIG_SIZE) return DBuffer();
    if (!ECDSA_Sign(sk.GetBuf(), msgHash.GetBuf(), sig.GetBuf())) return DBuffer();
    return sig;
}

DBuffer DECP256::ECDSA_SignHedged(const DBuffer& sk, const DBuffer& msgHash)
{
    if (sk.GetSize() != DECP256_KEY_SIZE || msgHash.GetSize() != DECP256_KEY_SIZE) return DBuffer();
    DBuffer sig((DUInt32)DECP256_SIG_SIZE);
    if (sig.GetSize() != (DUInt32)DECP256_SIG_SIZE) return DBuffer();
    if (!ECDSA_SignHedged(sk.GetBuf(), msgHash.GetBuf(), sig.GetBuf())) return DBuffer();
    return sig;
}

DBool DECP256::ECDSA_Verify(const DBuffer& pk, const DBuffer& msgHash, const DBuffer& sig)
{
    if (pk.GetSize() != DECP256_PUBKEY_SIZE || msgHash.GetSize() != DECP256_KEY_SIZE ||
        sig.GetSize() != DECP256_SIG_SIZE)
        return false;
    return ECDSA_Verify(pk.GetBuf(), msgHash.GetBuf(), sig.GetBuf());
}
