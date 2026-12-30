//
//  DECP384.cpp
//
//  NIST P-384 / secp384r1 — Constant-time ECDH, ECDSA (RFC 6979 & Hedged),
//  Shamir's double-scalar verification, and SEC1 0x02/0x03/0x04 point serialization.
//

#include "DECP384.h"
#include "Base/DByteOrder.h"
#include "Base/DStdLib.h"
#include "Crypt/DRBG/DCSPRNG.h"
#include "Crypt/DRBG/DHMACDRBG.h"
#include "Crypt/ECC/DECCConstTime.h"
#include "Crypt/Signature/DRFC6979.h"

namespace
{

typedef DUInt32 FE[12];

// ============================================================================
// Constants (FIPS 186-5 / SEC 2 §2.5.1)
// ============================================================================

static const FE P384_P = { 0xFFFFFFFFu, 0x00000000u, 0x00000000u, 0xFFFFFFFFu, 0xFFFFFFFEu, 0xFFFFFFFFu,
                           0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu };

static const FE P384_N = { 0xCCC52973u, 0xECEC196Au, 0x48B0A77Au, 0x581A0DB2u, 0xF4372DDFu, 0xC7634D81u,
                           0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu };

static const DByte P384_N_BE[48] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                     0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                     0xC7, 0x63, 0x4D, 0x81, 0xF4, 0x37, 0x2D, 0xDF, 0x58, 0x1A, 0x0D, 0xB2,
                                     0x48, 0xB0, 0xA7, 0x7A, 0xEC, 0xEC, 0x19, 0x6A, 0xCC, 0xC5, 0x29, 0x73 };

static constexpr DUInt32 P_N0 = 1u;
static const FE P_R2 = { 0x00000001u, 0xFFFFFFFEu, 0x00000000u, 0x00000002u, 0x00000000u, 0xFFFFFFFEu,
                         0x00000000u, 0x00000002u, 0x00000001u, 0x00000000u, 0x00000000u, 0x00000000u };
static const FE P_ONE = { 0x00000001u, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x00000000u, 0x00000001u, 0x00000000u,
                          0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u };
static const FE P_B_MONT = { 0x9D412DCCu, 0x08118871u, 0x7A4C32ECu, 0xF729ADD8u, 0x1920022Eu, 0x77F2209Bu,
                             0x94938AE2u, 0xE3374BEEu, 0x1F022094u, 0xB62B21F4u, 0x604FBFF9u, 0xCD08114Bu };
static const FE P_GX_MONT = { 0x49C0B528u, 0x3DD07566u, 0xA0D6CE38u, 0x20E378E2u, 0x541B4D6Eu, 0x879C3AFCu,
                              0x59A30EFFu, 0x64548684u, 0x614EDE2Bu, 0x812FF723u, 0x299E1513u, 0x4D3AADC2u };
static const FE P_GY_MONT = { 0x4B03A4FEu, 0x23043DADu, 0x7BB4A9ACu, 0xA1BFA8BFu, 0x2E83B050u, 0x8BADE756u,
                              0x68F4FFD9u, 0xC6C35219u, 0x3969A840u, 0xDD800226u, 0x5A15C5E9u, 0x2B78ABC2u };

static constexpr DUInt32 N_N0 = 0xE88FDC45u;
static const FE N_R2 = { 0x19B409A9u, 0x2D319B24u, 0xDF1AA419u, 0xFF3D81E5u, 0xFCB82947u, 0xBC3E483Au,
                         0x4AAB1CC5u, 0xD40D4917u, 0x28266895u, 0x3FB05B7Au, 0x2B39BF21u, 0x0C84EE01u };
static const FE N_ONE = { 0x333AD68Du, 0x1313E695u, 0xB74F5885u, 0xA7E5F24Du, 0x0BC8D220u, 0x389CB27Eu,
                          0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u };

static const FE P_P2 = { 0xFFFFFFFDu, 0x00000000u, 0x00000000u, 0xFFFFFFFFu, 0xFFFFFFFEu, 0xFFFFFFFFu,
                         0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu };
static const FE P384_SQRT_EXP = { 0x40000000u, 0x00000000u, 0xC0000000u, 0xBFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu,
                                  0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x3FFFFFFFu };
static const FE N_N2 = { 0xCCC52971u, 0xECEC196Au, 0x48B0A77Au, 0x581A0DB2u, 0xF4372DDFu, 0xC7634D81u,
                         0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu };

// ============================================================================
// Limb & CIOS Montgomery Arithmetic (12 x 32-bit limbs)
// ============================================================================

static D_FORCE_INLINE DVoid fe_set_zero(FE r) noexcept
{
    for (DInt32 i = 0; i < 12; i++)
        r[i] = 0;
}

static D_FORCE_INLINE DVoid fe_copy(FE r, const FE a) noexcept
{
    for (DInt32 i = 0; i < 12; i++)
        r[i] = a[i];
}

static D_FORCE_INLINE DVoid fe_one(FE r) noexcept
{
    fe_copy(r, P_ONE);
}

static D_FORCE_INLINE DUInt32 fe_is_zero(const FE a) noexcept
{
    DUInt32 acc = 0;
    for (DInt32 i = 0; i < 12; i++)
        acc |= a[i];
    return (DUInt32)DECCConstTime::CtEq_U32(acc, 0u);
}

static D_FORCE_INLINE DBool fe_eq(const FE a, const FE b) noexcept
{
    DUInt32 acc = 0;
    for (DInt32 i = 0; i < 12; i++)
        acc |= (a[i] ^ b[i]);
    return DECCConstTime::CtEq_U32(acc, 0u) != 0;
}

static DInt32 limb12_cmp(const DUInt32 a[12], const DUInt32 b[12]) noexcept
{
    for (DInt32 i = 11; i >= 0; i--)
    {
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return 1;
    }
    return 0;
}

static D_FORCE_INLINE DVoid sc_from_be48(FE r, const DByte b[48]) noexcept
{
    for (DInt32 i = 0; i < 12; i++)
        r[i] = DByteOrder::LoadBE32(b + (11 - i) * 4);
}

static D_FORCE_INLINE DVoid sc_to_be48(DByte b[48], const FE r) noexcept
{
    for (DInt32 i = 0; i < 12; i++)
        DByteOrder::StoreBE32(b + (11 - i) * 4, r[i]);
}

static DVoid hash_to_be48(DByte out48[48], const DByte* msgHash, DInt32 hashLen) noexcept
{
    if (hashLen >= 48)
    {
        DMemCopy(out48, 48, msgHash, 48);
    }
    else
    {
        const DInt32 pad = 48 - hashLen;
        DMemZero(out48, pad);
        if (hashLen > 0) DMemCopy(out48 + pad, hashLen, msgHash, hashLen);
    }
}

static D_FORCE_INLINE DUInt32 limb12_sub_borrow(DUInt32 r[12], const DUInt32 a[12], const DUInt32 b[12]) noexcept
{
    DUInt64 borrow = 0;
    for (DInt32 i = 0; i < 12; i++)
    {
        const DUInt64 d = (DUInt64)a[i] - (DUInt64)b[i] - borrow;
        r[i] = (DUInt32)d;
        borrow = (d >> 63) & 1ULL;
    }
    return (DUInt32)DECCConstTime::ValueBarrier_U64(borrow);
}

static DVoid limb12_add_mod(DUInt32 r[12], const DUInt32 a[12], const DUInt32 b[12], const DUInt32 m[12]) noexcept
{
    DUInt32 t[12], u[12];
    DUInt64 carry = 0;
    for (DInt32 i = 0; i < 12; i++)
    {
        const DUInt64 s = (DUInt64)a[i] + (DUInt64)b[i] + carry;
        t[i] = (DUInt32)s;
        carry = s >> 32;
    }
    const DUInt32 borrow = limb12_sub_borrow(u, t, m);
    DECCConstTime::CMov_U32_Array((DByte)((DUInt32)carry | (borrow ^ 1u)), r, u, t, 12);
    DSecureZero(t, sizeof(t));
    DSecureZero(u, sizeof(u));
}

static DVoid limb12_reduce_once(DUInt32 r[12], const DUInt32 a[12], const DUInt32 m[12]) noexcept
{
    DUInt32 u[12];
    const DUInt32 borrow = limb12_sub_borrow(u, a, m);
    DECCConstTime::CMov_U32_Array((DByte)(borrow ^ 1u), r, u, a, 12);
    DSecureZero(u, sizeof(u));
}

static DVoid mont_mul(DUInt32 r[12], const DUInt32 a[12], const DUInt32 b[12], const DUInt32 m[12], DUInt32 n0) noexcept
{
    DUInt32 t[14] = { 0 };
    for (DInt32 i = 0; i < 12; i++)
    {
        DUInt64 C = 0;
        for (DInt32 j = 0; j < 12; j++)
        {
            const DUInt64 s = (DUInt64)t[j] + (DUInt64)a[i] * (DUInt64)b[j] + C;
            t[j] = (DUInt32)s;
            C = s >> 32;
        }
        const DUInt64 s = (DUInt64)t[12] + C;
        t[12] = (DUInt32)s;
        t[13] = (DUInt32)(s >> 32);

        const DUInt32 u = (DUInt32)((DUInt64)t[0] * (DUInt64)n0);
        C = ((DUInt64)t[0] + (DUInt64)u * (DUInt64)m[0]) >> 32;
        for (DInt32 j = 1; j < 12; j++)
        {
            const DUInt64 s2 = (DUInt64)t[j] + (DUInt64)u * (DUInt64)m[j] + C;
            t[j - 1] = (DUInt32)s2;
            C = s2 >> 32;
        }
        const DUInt64 s3 = (DUInt64)t[12] + C;
        t[11] = (DUInt32)s3;
        t[12] = t[13] + (DUInt32)(s3 >> 32);
        t[13] = 0;
    }
    DUInt32 w[12];
    const DUInt32 borrow = limb12_sub_borrow(w, t, m);
    const DUInt32 sub = t[12] | (borrow ^ 1u);
    DECCConstTime::CMov_U32_Array((DByte)sub, r, w, t, 12);
    DSecureZero(t, sizeof(t));
    DSecureZero(w, sizeof(w));
}

// ----- Field operations (Montgomery domain mod p) -----

static DVoid fe_to_mont(FE r, const DUInt32 raw[12]) noexcept
{
    mont_mul(r, raw, P_R2, P384_P, P_N0);
}

static DVoid fe_from_mont(FE r, const FE a) noexcept
{
    static const DUInt32 ONE_LIT[12] = { 1u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    DUInt32 t[12];
    mont_mul(t, a, ONE_LIT, P384_P, P_N0);
    limb12_reduce_once(r, t, P384_P);
    DSecureZero(t, sizeof(t));
}

static DVoid fe_to_be48(DByte b[48], const FE a) noexcept
{
    FE t;
    fe_from_mont(t, a);
    sc_to_be48(b, t);
    DSecureZero(t, sizeof(t));
}

static D_FORCE_INLINE DVoid fe_add(FE r, const FE a, const FE b) noexcept
{
    limb12_add_mod(r, a, b, P384_P);
}

static DVoid fe_sub(FE r, const FE a, const FE b) noexcept
{
    DUInt32 t[12];
    const DUInt32 m = 0u - DECCConstTime::ValueBarrier_U32(limb12_sub_borrow(t, a, b));
    DUInt64 carry = 0;
    for (DInt32 i = 0; i < 12; i++)
    {
        const DUInt64 s = (DUInt64)t[i] + (DUInt64)(P384_P[i] & m) + carry;
        r[i] = (DUInt32)s;
        carry = s >> 32;
    }
    DSecureZero(t, sizeof(t));
}

static D_FORCE_INLINE DVoid fe_mul(FE r, const FE a, const FE b) noexcept
{
    mont_mul(r, a, b, P384_P, P_N0);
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
    for (DInt32 limb = 0; limb < 12; limb++)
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

static DVoid pt_store(DUInt32 row[36], const Pt* P) noexcept
{
    for (DInt32 i = 0; i < 12; i++)
    {
        row[i] = P->x[i];
        row[12 + i] = P->y[i];
        row[24 + i] = P->z[i];
    }
}

static DVoid pt_load(Pt* P, const DUInt32 row[36]) noexcept
{
    for (DInt32 i = 0; i < 12; i++)
    {
        P->x[i] = row[i];
        P->y[i] = row[12 + i];
        P->z[i] = row[24 + i];
    }
}

static DVoid pt_scalar_mul(Pt* R, const FE k, const FE Px, const FE Py) noexcept
{
    DUInt32 table[16 * 36];
    Pt P, T;
    pt_set_affine(&P, Px, Py);
    pt_set_inf(&T);
    for (DInt32 i = 0; i < 16; i++)
    {
        pt_store(table + i * 36, &T);
        if (i < 15) pt_add(&T, &T, &P);
    }
    Pt Q, S;
    DUInt32 row[36];
    pt_set_inf(&Q);
    for (DInt32 w = 95; w >= 0; w--)
    {
        for (DInt32 j = 0; j < 4; j++)
            pt_double(&Q, &Q);
        const DByte digit = (DByte)((k[w >> 3] >> ((w & 7) << 2)) & 0xFu);
        DECCConstTime::TableLookup4_U32(table, 36, digit, row);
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
    for (DInt32 pairIdx = 191; pairIdx >= 0; pairIdx--)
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

static DBool load_and_validate_pubkey_mont(const DByte pk[96], FE QxMont, FE QyMont) noexcept
{
    if (pk == NULL) return false;
    FE QxRaw, QyRaw;
    sc_from_be48(QxRaw, pk);
    sc_from_be48(QyRaw, pk + 48);
    if (limb12_cmp(QxRaw, P384_P) >= 0 || limb12_cmp(QyRaw, P384_P) >= 0) return false;
    fe_to_mont(QxMont, QxRaw);
    fe_to_mont(QyMont, QyRaw);
    return point_on_curve(QxMont, QyMont);
}

static DUInt32 scalar_in_range(const FE k) noexcept
{
    DUInt32 t[12];
    const DUInt32 res = limb12_sub_borrow(t, k, P384_N) & (fe_is_zero(k) ^ 1u);
    DSecureZero(t, sizeof(t));
    return res;
}

// ----- Scalar mod-n Montgomery operations -----

static DVoid nm_to_mont(FE r, const FE a) noexcept
{
    mont_mul(r, a, N_R2, P384_N, N_N0);
}

static DVoid nm_from_mont(FE r, const FE a) noexcept
{
    static const DUInt32 ONE_LIT[12] = { 1u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    DUInt32 t[12];
    mont_mul(t, a, ONE_LIT, P384_N, N_N0);
    limb12_reduce_once(r, t, P384_N);
    DSecureZero(t, sizeof(t));
}

static DVoid nm_mul(FE r, const FE a, const FE b) noexcept
{
    mont_mul(r, a, b, P384_N, N_N0);
}

static DVoid nm_add(FE r, const FE a, const FE b) noexcept
{
    limb12_add_mod(r, a, b, P384_N);
}

static DVoid nm_reduce(FE r, const FE a) noexcept
{
    limb12_reduce_once(r, a, P384_N);
}

static DVoid nm_inv(FE r, const FE a) noexcept
{
    FE acc, b;
    fe_copy(acc, N_ONE);
    fe_copy(b, a);
    for (DInt32 limb = 0; limb < 12; limb++)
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

static DBool ecdsa_sign_core(const DByte sk[48], const DByte* msgHash, DInt32 hashLen, DBool hedged,
                             DByte sig[96]) noexcept
{
    if (sig == NULL) return false;
    if (sk == NULL || hashLen < 0 || (msgHash == NULL && hashLen > 0))
    {
        DSecureZero(sig, 96);
        return false;
    }

    FE d;
    sc_from_be48(d, sk);
    if (!scalar_in_range(d))
    {
        DSecureZero(d, sizeof(d));
        DSecureZero(sig, 96);
        return false;
    }

    DByte hAligned[48];
    hash_to_be48(hAligned, msgHash, hashLen);

    FE e, e_red, dM, eM;
    sc_from_be48(e, hAligned);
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
        DSecureZero(sig, 96);
        return false;
    }

    const DByte dummy = 0;
    const DByte* hPtr = (hashLen > 0) ? msgHash : &dummy;

    DBool ok = false;
    DByte k_be[48];
    FE k;
    for (DInt32 attempt = 0; attempt < 32; attempt++)
    {
        DBool kOk = false;
        if (!hedged && attempt == 0)
        {
            kOk = DRFC6979::DeriveK(DHMACDRBG::Hash_SHA384, P384_N_BE, 48, sk, 48, hPtr, hashLen, k_be);
        }
        else
        {
            DByte pers[36];
            if (hedged)
            {
                DMemCopy(pers, 32, hedgeSeed, 32);
                DByteOrder::StoreBE32(pers + 32, (DUInt32)attempt);
                kOk = DRFC6979::GenerateK_Hedged(DHMACDRBG::Hash_SHA384, P384_N_BE, 48, sk, 48, hPtr, hashLen, pers,
                                                 (attempt == 0) ? 32 : 36, k_be);
            }
            else
            {
                DByteOrder::StoreBE32(pers, (DUInt32)attempt);
                kOk = DRFC6979::GenerateK_Hedged(DHMACDRBG::Hash_SHA384, P384_N_BE, 48, sk, 48, hPtr, hashLen, pers, 4,
                                                 k_be);
            }
            DSecureZero(pers, sizeof(pers));
        }
        if (!kOk) break;

        sc_from_be48(k, k_be);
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
            sc_to_be48(sig, r);
            sc_to_be48(sig + 48, s);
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
    if (!ok) DSecureZero(sig, 96);
    return ok;
}

}  // namespace

DBool DECP384::KeyGen(DByte sk[48], DByte pk[96])
{
    if (sk == NULL || pk == NULL) return false;
    for (DInt32 attempt = 0; attempt < 64; attempt++)
    {
        if (!DCSPRNG::GetBytes(sk, 48))
        {
            DSecureZero(sk, 48);
            DSecureZero(pk, 96);
            return false;
        }
        if (DerivePublicKey(sk, pk)) return true;
    }
    DSecureZero(sk, 48);
    DSecureZero(pk, 96);
    return false;
}

DBool DECP384::DerivePublicKey(const DByte sk[48], DByte pk[96])
{
    if (pk == NULL) return false;
    if (sk == NULL)
    {
        DSecureZero(pk, 96);
        return false;
    }

    FE d;
    sc_from_be48(d, sk);
    if (!scalar_in_range(d))
    {
        DSecureZero(d, sizeof(d));
        DSecureZero(pk, 96);
        return false;
    }

    Pt R;
    pt_scalar_mul(&R, d, P_GX_MONT, P_GY_MONT);

    FE x, y;
    const DBool ok = pt_to_affine(x, y, &R);
    if (ok)
    {
        fe_to_be48(pk, x);
        fe_to_be48(pk + 48, y);
    }
    else
    {
        DSecureZero(pk, 96);
    }
    DSecureZero(d, sizeof(d));
    DSecureZero(&R, sizeof(R));
    DSecureZero(x, sizeof(x));
    DSecureZero(y, sizeof(y));
    return ok;
}

DBool DECP384::IsValidPublicKey(const DByte pk[96])
{
    FE Qx, Qy;
    return load_and_validate_pubkey_mont(pk, Qx, Qy);
}

DBool DECP384::CompressPublicKey(const DByte pk[96], DByte out49[49])
{
    if (out49 == NULL) return false;
    FE Qx, Qy;
    if (!load_and_validate_pubkey_mont(pk, Qx, Qy))
    {
        DSecureZero(out49, 49);
        return false;
    }
    DByte xCopy[48];
    DMemCopy(xCopy, 48, pk, 48);
    out49[0] = (DByte)((pk[95] & 1u) ? 0x03u : 0x02u);
    DMemCopy(out49 + 1, 48, xCopy, 48);
    return true;
}

DBool DECP384::DecompressPublicKey(const DByte in49[49], DByte pk[96])
{
    if (pk == NULL) return false;
    if (in49 == NULL || (in49[0] != 0x02u && in49[0] != 0x03u))
    {
        DSecureZero(pk, 96);
        return false;
    }

    const DByte prefix = in49[0];
    DByte xCopy[48];
    DMemCopy(xCopy, 48, in49 + 1, 48);

    FE xRaw;
    sc_from_be48(xRaw, xCopy);
    if (limb12_cmp(xRaw, P384_P) >= 0)
    {
        DSecureZero(pk, 96);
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

    fe_pow_public(yM, rhs, P384_SQRT_EXP);
    fe_sqr(y2Chk, yM);
    if (!fe_eq(y2Chk, rhs))
    {
        DSecureZero(pk, 96);
        return false;
    }

    fe_from_mont(yPlain, yM);
    const DBool isOdd = (yPlain[0] & 1u) != 0;
    const DBool wantOdd = (prefix == 0x03u);
    if (isOdd != wantOdd) limb12_sub_borrow(yPlain, P384_P, yPlain);

    DMemCopy(pk, 48, xCopy, 48);
    sc_to_be48(pk + 48, yPlain);
    return true;
}

DBool DECP384::EncodeSEC1Uncompressed(const DByte pk[96], DByte out97[97])
{
    if (out97 == NULL) return false;
    FE Qx, Qy;
    if (!load_and_validate_pubkey_mont(pk, Qx, Qy))
    {
        DSecureZero(out97, 97);
        return false;
    }
    DByte tmp[96];
    DMemCopy(tmp, 96, pk, 96);
    out97[0] = 0x04u;
    DMemCopy(out97 + 1, 96, tmp, 96);
    return true;
}

DBool DECP384::ParseSEC1PublicKey(const DByte* sec1, DInt32 sec1Len, DByte pk[96])
{
    if (pk == NULL) return false;
    if (sec1 == NULL)
    {
        DSecureZero(pk, 96);
        return false;
    }
    if (sec1Len == 97 && sec1[0] == 0x04u)
    {
        DByte tmp[96];
        DMemCopy(tmp, 96, sec1 + 1, 96);
        FE Qx, Qy;
        if (!load_and_validate_pubkey_mont(tmp, Qx, Qy))
        {
            DSecureZero(pk, 96);
            return false;
        }
        DMemCopy(pk, 96, tmp, 96);
        return true;
    }
    if (sec1Len == 49 && (sec1[0] == 0x02u || sec1[0] == 0x03u)) return DecompressPublicKey(sec1, pk);

    DSecureZero(pk, 96);
    return false;
}

DBool DECP384::ECDH(const DByte sk[48], const DByte peerPk[96], DByte shared[48])
{
    if (shared == NULL) return false;
    if (sk == NULL || peerPk == NULL)
    {
        DSecureZero(shared, 48);
        return false;
    }

    FE d;
    sc_from_be48(d, sk);
    if (!scalar_in_range(d))
    {
        DSecureZero(d, sizeof(d));
        DSecureZero(shared, 48);
        return false;
    }

    FE Qx, Qy;
    if (!load_and_validate_pubkey_mont(peerPk, Qx, Qy))
    {
        DSecureZero(d, sizeof(d));
        DSecureZero(shared, 48);
        return false;
    }

    Pt R;
    pt_scalar_mul(&R, d, Qx, Qy);

    FE rx, ry;
    const DBool ok = pt_to_affine(rx, ry, &R);
    if (ok)
        fe_to_be48(shared, rx);
    else
        DSecureZero(shared, 48);

    DSecureZero(d, sizeof(d));
    DSecureZero(Qx, sizeof(Qx));
    DSecureZero(Qy, sizeof(Qy));
    DSecureZero(&R, sizeof(R));
    DSecureZero(rx, sizeof(rx));
    DSecureZero(ry, sizeof(ry));
    return ok;
}

DBool DECP384::ECDSA_Sign(const DByte sk[48], const DByte msgHash[48], DByte sig[96])
{
    if (msgHash == NULL)
    {
        if (sig != NULL) DSecureZero(sig, 96);
        return false;
    }
    return ecdsa_sign_core(sk, msgHash, 48, false, sig);
}

DBool DECP384::ECDSA_Sign(const DByte sk[48], const DByte* msgHash, DInt32 hashLen, DByte sig[96])
{
    return ecdsa_sign_core(sk, msgHash, hashLen, false, sig);
}

DBool DECP384::ECDSA_SignHedged(const DByte sk[48], const DByte msgHash[48], DByte sig[96])
{
    if (msgHash == NULL)
    {
        if (sig != NULL) DSecureZero(sig, 96);
        return false;
    }
    return ecdsa_sign_core(sk, msgHash, 48, true, sig);
}

DBool DECP384::ECDSA_SignHedged(const DByte sk[48], const DByte* msgHash, DInt32 hashLen, DByte sig[96])
{
    return ecdsa_sign_core(sk, msgHash, hashLen, true, sig);
}

DBool DECP384::ECDSA_Verify(const DByte pk[96], const DByte* msgHash, DInt32 hashLen, const DByte sig[96])
{
    if (pk == NULL || sig == NULL || hashLen < 0 || (msgHash == NULL && hashLen > 0)) return false;

    FE r, s;
    sc_from_be48(r, sig);
    sc_from_be48(s, sig + 48);
    if (fe_is_zero(r) || fe_is_zero(s)) return false;
    if (limb12_cmp(r, P384_N) >= 0 || limb12_cmp(s, P384_N) >= 0) return false;

    FE Qx, Qy;
    if (!load_and_validate_pubkey_mont(pk, Qx, Qy)) return false;

    DByte hAligned[48];
    hash_to_be48(hAligned, msgHash, hashLen);

    FE e, e_red;
    sc_from_be48(e, hAligned);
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

DBool DECP384::ECDSA_Verify(const DByte pk[96], const DByte msgHash[48], const DByte sig[96])
{
    if (msgHash == NULL) return false;
    return ECDSA_Verify(pk, msgHash, 48, sig);
}

DBuffer DECP384::DerivePublicKey(const DBuffer& sk)
{
    if (sk.GetSize() != DECP384_KEY_SIZE) return DBuffer();
    DBuffer pk((DUInt32)DECP384_PUBKEY_SIZE);
    if (pk.GetSize() != (DUInt32)DECP384_PUBKEY_SIZE) return DBuffer();
    if (!DerivePublicKey(sk.GetBuf(), pk.GetBuf())) return DBuffer();
    return pk;
}

DBuffer DECP384::CompressPublicKey(const DBuffer& pk)
{
    if (pk.GetSize() != DECP384_PUBKEY_SIZE) return DBuffer();
    DBuffer out((DUInt32)DECP384_SEC1_COMPRESSED_SIZE);
    if (out.GetSize() != DECP384_SEC1_COMPRESSED_SIZE) return DBuffer();
    if (!CompressPublicKey(pk.GetBuf(), out.GetBuf())) return DBuffer();
    return out;
}

DBuffer DECP384::DecompressPublicKey(const DBuffer& in49)
{
    if (in49.GetSize() != DECP384_SEC1_COMPRESSED_SIZE) return DBuffer();
    DBuffer out((DUInt32)DECP384_PUBKEY_SIZE);
    if (out.GetSize() != DECP384_PUBKEY_SIZE) return DBuffer();
    if (!DecompressPublicKey(in49.GetBuf(), out.GetBuf())) return DBuffer();
    return out;
}

DBuffer DECP384::EncodeSEC1Uncompressed(const DBuffer& pk)
{
    if (pk.GetSize() != DECP384_PUBKEY_SIZE) return DBuffer();
    DBuffer out((DUInt32)DECP384_SEC1_UNCOMPRESSED_SIZE);
    if (out.GetSize() != DECP384_SEC1_UNCOMPRESSED_SIZE) return DBuffer();
    if (!EncodeSEC1Uncompressed(pk.GetBuf(), out.GetBuf())) return DBuffer();
    return out;
}

DBuffer DECP384::ParseSEC1PublicKey(const DBuffer& sec1)
{
    DBuffer out((DUInt32)DECP384_PUBKEY_SIZE);
    if (out.GetSize() != DECP384_PUBKEY_SIZE) return DBuffer();
    if (!ParseSEC1PublicKey(sec1.GetBuf(), sec1.GetSize(), out.GetBuf())) return DBuffer();
    return out;
}

DBuffer DECP384::ECDH(const DBuffer& sk, const DBuffer& peerPk)
{
    if (sk.GetSize() != DECP384_KEY_SIZE || peerPk.GetSize() != DECP384_PUBKEY_SIZE) return DBuffer();
    DBuffer shared((DUInt32)DECP384_KEY_SIZE);
    if (shared.GetSize() != (DUInt32)DECP384_KEY_SIZE) return DBuffer();
    if (!ECDH(sk.GetBuf(), peerPk.GetBuf(), shared.GetBuf()))
    {
        shared.SecureWipe();
        return DBuffer();
    }
    return shared;
}

DBuffer DECP384::ECDSA_Sign(const DBuffer& sk, const DBuffer& msgHash)
{
    if (sk.GetSize() != DECP384_KEY_SIZE || msgHash.GetSize() != DECP384_KEY_SIZE) return DBuffer();
    DBuffer sig((DUInt32)DECP384_SIG_SIZE);
    if (sig.GetSize() != (DUInt32)DECP384_SIG_SIZE) return DBuffer();
    if (!ECDSA_Sign(sk.GetBuf(), msgHash.GetBuf(), sig.GetBuf())) return DBuffer();
    return sig;
}

DBuffer DECP384::ECDSA_SignHedged(const DBuffer& sk, const DBuffer& msgHash)
{
    if (sk.GetSize() != DECP384_KEY_SIZE || msgHash.GetSize() != DECP384_KEY_SIZE) return DBuffer();
    DBuffer sig((DUInt32)DECP384_SIG_SIZE);
    if (sig.GetSize() != (DUInt32)DECP384_SIG_SIZE) return DBuffer();
    if (!ECDSA_SignHedged(sk.GetBuf(), msgHash.GetBuf(), sig.GetBuf())) return DBuffer();
    return sig;
}

DBool DECP384::ECDSA_Verify(const DBuffer& pk, const DBuffer& msgHash, const DBuffer& sig)
{
    if (pk.GetSize() != DECP384_PUBKEY_SIZE || msgHash.GetSize() != DECP384_KEY_SIZE ||
        sig.GetSize() != DECP384_SIG_SIZE)
        return false;
    return ECDSA_Verify(pk.GetBuf(), msgHash.GetBuf(), sig.GetBuf());
}
