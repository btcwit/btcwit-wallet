//
//  DECP521.cpp
//
//  NIST P-521 / secp521r1 — Constant-time ECDH, ECDSA (RFC 6979 & Hedged),
//  strict FIPS 186-5 explicit-length bits2int (supporting native 64B SHA-512),
//  Shamir's double-scalar verification, and SEC1 0x02/0x03/0x04 serialization.
//

#include "DECP521.h"
#include "Base/DByteOrder.h"
#include "Base/DStdLib.h"
#include "Crypt/DRBG/DCSPRNG.h"
#include "Crypt/DRBG/DHMACDRBG.h"
#include "Crypt/ECC/DECCConstTime.h"
#include "Crypt/Signature/DRFC6979.h"

namespace
{

typedef DUInt32 FE[17];

// ============================================================================
// Constants (FIPS 186-5 / SEC 2 §2.6.1)
// ============================================================================

static const FE P521_P = { 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu,
                           0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu,
                           0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x000001FFu };

static const FE P521_N = { 0x91386409u, 0xBB6FB71Eu, 0x899C47AEu, 0x3BB5C9B8u, 0xF709A5D0u, 0x7FCC0148u,
                           0xBF2F966Bu, 0x51868783u, 0xFFFFFFFAu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu,
                           0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x000001FFu };

static const DByte P521_N_BE[66] = { 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                     0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                     0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFA, 0x51, 0x86, 0x87, 0x83, 0xBF, 0x2F, 0x96, 0x6B,
                                     0x7F, 0xCC, 0x01, 0x48, 0xF7, 0x09, 0xA5, 0xD0, 0x3B, 0xB5, 0xC9, 0xB8, 0x89, 0x9C,
                                     0x47, 0xAE, 0xBB, 0x6F, 0xB7, 0x1E, 0x91, 0x38, 0x64, 0x09 };

static constexpr DUInt32 P_N0 = 1u;
static const FE P_R2 = { 0x00000000u, 0x00004000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
                         0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
                         0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u };
static const FE P_ONE = { 0x00800000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
                          0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u,
                          0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u };
static const FE P_B_MONT = { 0x8014654Fu, 0xEA35A81Fu, 0x78F7A28Fu, 0xC41E961Au, 0x839AB9EFu, 0x5E9DD8DFu,
                             0xBD8B2960u, 0xA8F63F49u, 0xF0AB0C9Cu, 0xC8C77884u, 0xF9DC5A44u, 0x2DCCD98Au,
                             0x77516D39u, 0xD05B42A0u, 0x0FC94D10u, 0xB0C70E4Du, 0x0000015Cu };
static const FE P_GX_MONT = { 0xB331A163u, 0x18E172DEu, 0x4DFCBF3Fu, 0xE0C2B521u, 0x6F19A459u, 0x93D17FD4u,
                              0x947F0EE0u, 0x3BF7F3ACu, 0xDD50A5AFu, 0xB035A69Eu, 0x90FC1457u, 0x9C829FDAu,
                              0x214E3240u, 0xB311CADAu, 0xE6CF1F65u, 0x5B820274u, 0x00000103u };
static const FE P_GY_MONT = { 0x28460E4Au, 0x3B4FE8B3u, 0x20445F4Au, 0x43513961u, 0xB09A9E38u, 0x809FD683u,
                              0x2062A85Cu, 0x4CAF7A13u, 0x164BF739u, 0x8B939F33u, 0x340BD7DEu, 0x24ABCDA2u,
                              0xECCC7AA2u, 0xDA163E8Du, 0x022E452Fu, 0x3C4D1DE0u, 0x000000B5u };

static constexpr DUInt32 N_N0 = 0x79A995C7u;
static const FE N_R2 = { 0x61C64CA7u, 0x1163115Au, 0x4374A642u, 0x18354A56u, 0x0791D9DCu, 0x5D4DD6D3u,
                         0xD3402705u, 0x4FB35B72u, 0xB7756E3Au, 0xCFF3D142u, 0xA8E567BCu, 0x5BCC6D61u,
                         0x492D0D45u, 0x2D8E03D1u, 0x8C44383Du, 0x5B5A3AFEu, 0x0000019Au };
static const FE N_ONE = { 0xFB800000u, 0x70B763CDu, 0x28A24824u, 0x23BB31DCu, 0x17E2251Bu, 0x5B847B2Du,
                          0xCA4019FFu, 0x3E206834u, 0x02D73CBCu, 0x00000000u, 0x00000000u, 0x00000000u,
                          0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u };
static const FE N_DELTA = { 0x6EC79BF7u, 0x449048E1u, 0x7663B851u, 0xC44A3647u, 0x08F65A2Fu, 0x8033FEB7u,
                            0x40D06994u, 0xAE79787Cu, 0x00000005u, 0x00000000u, 0x00000000u, 0x00000000u,
                            0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u };

static const FE P_P2 = { 0xFFFFFFFDu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu,
                         0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu,
                         0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x000001FFu };
static const FE N_N2 = { 0x91386407u, 0xBB6FB71Eu, 0x899C47AEu, 0x3BB5C9B8u, 0xF709A5D0u, 0x7FCC0148u,
                         0xBF2F966Bu, 0x51868783u, 0xFFFFFFFAu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu,
                         0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x000001FFu };

// ============================================================================
// Limb & CIOS Montgomery Arithmetic (17 x 32-bit limbs)
// ============================================================================

static D_FORCE_INLINE DVoid fe_set_zero(FE r) noexcept
{
    for (DInt32 i = 0; i < 17; i++)
        r[i] = 0;
}

static D_FORCE_INLINE DVoid fe_copy(FE r, const FE a) noexcept
{
    for (DInt32 i = 0; i < 17; i++)
        r[i] = a[i];
}

static D_FORCE_INLINE DVoid fe_one(FE r) noexcept
{
    fe_copy(r, P_ONE);
}

static D_FORCE_INLINE DUInt32 fe_is_zero(const FE a) noexcept
{
    DUInt32 acc = 0;
    for (DInt32 i = 0; i < 17; i++)
        acc |= a[i];
    return (DUInt32)DECCConstTime::CtEq_U32(acc, 0u);
}

static D_FORCE_INLINE DBool fe_eq(const FE a, const FE b) noexcept
{
    DUInt32 acc = 0;
    for (DInt32 i = 0; i < 17; i++)
        acc |= (a[i] ^ b[i]);
    return DECCConstTime::CtEq_U32(acc, 0u) != 0;
}

static DInt32 limb17_cmp(const DUInt32 a[17], const DUInt32 b[17]) noexcept
{
    for (DInt32 i = 16; i >= 0; i--)
    {
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return 1;
    }
    return 0;
}

static DVoid sc_from_be66(FE r, const DByte b[66]) noexcept
{
    r[16] = (((DUInt32)b[0] & 0x01u) << 8) | (DUInt32)b[1];
    for (DInt32 i = 0; i < 16; i++)
        r[i] = DByteOrder::LoadBE32(b + 2 + (15 - i) * 4);
}

static DVoid sc_from_be66_full(FE r, const DByte b[66]) noexcept
{
    r[16] = (((DUInt32)b[0]) << 8) | (DUInt32)b[1];
    for (DInt32 i = 0; i < 16; i++)
        r[i] = DByteOrder::LoadBE32(b + 2 + (15 - i) * 4);
}

static DVoid sc_to_be66(DByte b[66], const FE r) noexcept
{
    b[0] = (DByte)((r[16] >> 8) & 0x01u);
    b[1] = (DByte)(r[16]);
    for (DInt32 i = 0; i < 16; i++)
        DByteOrder::StoreBE32(b + 2 + (15 - i) * 4, r[i]);
}

// Strict FIPS 186-5 / RFC 6979 §2.3.2 bits2int for qlen = 521 bits:
//   - If hashLen <= 65 (hashLen * 8 <= 520 <= 521): left-pad with zero bytes into 66 bytes (no shift).
//   - If hashLen >= 66 (hashLen * 8 >= 528 > 521): take leftmost 66 bytes (528 bits) and right-shift by 7 bits
//     to retain the exact leftmost 521 bits!
static DVoid bits2int_p521(FE outE, const DByte* msgHash, DInt32 hashLen) noexcept
{
    DByte h66[66] = { 0 };
    if (hashLen >= 66)
    {
        h66[0] = (DByte)(msgHash[0] >> 7);
        for (DInt32 i = 1; i < 66; i++)
            h66[i] = (DByte)((msgHash[i - 1] << 1) | (msgHash[i] >> 7));
    }
    else if (hashLen > 0)
    {
        DMemCopy(h66 + (66 - hashLen), hashLen, msgHash, hashLen);
    }
    sc_from_be66(outE, h66);
    DSecureZero(h66, sizeof(h66));
}

static D_FORCE_INLINE DUInt32 limb17_sub_borrow(DUInt32 r[17], const DUInt32 a[17], const DUInt32 b[17]) noexcept
{
    DUInt64 borrow = 0;
    for (DInt32 i = 0; i < 17; i++)
    {
        const DUInt64 d = (DUInt64)a[i] - (DUInt64)b[i] - borrow;
        r[i] = (DUInt32)d;
        borrow = (d >> 63) & 1ULL;
    }
    return (DUInt32)DECCConstTime::ValueBarrier_U64(borrow);
}

static DVoid limb17_add_mod(DUInt32 r[17], const DUInt32 a[17], const DUInt32 b[17], const DUInt32 m[17]) noexcept
{
    DUInt32 t[17], u[17];
    DUInt64 carry = 0;
    for (DInt32 i = 0; i < 17; i++)
    {
        const DUInt64 s = (DUInt64)a[i] + (DUInt64)b[i] + carry;
        t[i] = (DUInt32)s;
        carry = s >> 32;
    }
    const DUInt32 borrow = limb17_sub_borrow(u, t, m);
    DECCConstTime::CMov_U32_Array((DByte)((DUInt32)carry | (borrow ^ 1u)), r, u, t, 17);
    DSecureZero(t, sizeof(t));
    DSecureZero(u, sizeof(u));
}

static DVoid limb17_reduce_once(DUInt32 r[17], const DUInt32 a[17], const DUInt32 m[17]) noexcept
{
    DUInt32 u[17];
    const DUInt32 borrow = limb17_sub_borrow(u, a, m);
    DECCConstTime::CMov_U32_Array((DByte)(borrow ^ 1u), r, u, a, 17);
    DSecureZero(u, sizeof(u));
}

static DVoid mont_mul(DUInt32 r[17], const DUInt32 a[17], const DUInt32 b[17], const DUInt32 m[17], DUInt32 n0) noexcept
{
    DUInt32 t[19] = { 0 };
    for (DInt32 i = 0; i < 17; i++)
    {
        DUInt64 C = 0;
        for (DInt32 j = 0; j < 17; j++)
        {
            const DUInt64 s = (DUInt64)t[j] + (DUInt64)a[i] * (DUInt64)b[j] + C;
            t[j] = (DUInt32)s;
            C = s >> 32;
        }
        const DUInt64 s = (DUInt64)t[17] + C;
        t[17] = (DUInt32)s;
        t[18] = (DUInt32)(s >> 32);

        const DUInt32 u = (DUInt32)((DUInt64)t[0] * (DUInt64)n0);
        C = ((DUInt64)t[0] + (DUInt64)u * (DUInt64)m[0]) >> 32;
        for (DInt32 j = 1; j < 17; j++)
        {
            const DUInt64 s2 = (DUInt64)t[j] + (DUInt64)u * (DUInt64)m[j] + C;
            t[j - 1] = (DUInt32)s2;
            C = s2 >> 32;
        }
        const DUInt64 s3 = (DUInt64)t[17] + C;
        t[16] = (DUInt32)s3;
        t[17] = t[18] + (DUInt32)(s3 >> 32);
        t[18] = 0;
    }
    DUInt32 w[17];
    const DUInt32 borrow = limb17_sub_borrow(w, t, m);
    const DUInt32 sub = t[17] | (borrow ^ 1u);
    DECCConstTime::CMov_U32_Array((DByte)sub, r, w, t, 17);
    DSecureZero(t, sizeof(t));
    DSecureZero(w, sizeof(w));
}

// ----- Field operations (Montgomery domain mod p = 2^521 - 1) -----

static DVoid fe_to_mont(FE r, const DUInt32 raw[17]) noexcept
{
    mont_mul(r, raw, P_R2, P521_P, P_N0);
}

static DVoid fe_from_mont(FE r, const FE a) noexcept
{
    static const DUInt32 ONE_LIT[17] = { 1u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    DUInt32 t[17];
    mont_mul(t, a, ONE_LIT, P521_P, P_N0);
    limb17_reduce_once(r, t, P521_P);
    DSecureZero(t, sizeof(t));
}

static DVoid fe_to_be66(DByte b[66], const FE a) noexcept
{
    FE t;
    fe_from_mont(t, a);
    sc_to_be66(b, t);
    DSecureZero(t, sizeof(t));
}

static D_FORCE_INLINE DVoid fe_add(FE r, const FE a, const FE b) noexcept
{
    limb17_add_mod(r, a, b, P521_P);
}

static DVoid fe_sub(FE r, const FE a, const FE b) noexcept
{
    DUInt32 t[17];
    const DUInt32 m = 0u - DECCConstTime::ValueBarrier_U32(limb17_sub_borrow(t, a, b));
    DUInt64 carry = 0;
    for (DInt32 i = 0; i < 17; i++)
    {
        const DUInt64 s = (DUInt64)t[i] + (DUInt64)(P521_P[i] & m) + carry;
        r[i] = (DUInt32)s;
        carry = s >> 32;
    }
    DSecureZero(t, sizeof(t));
}

static D_FORCE_INLINE DVoid fe_mul(FE r, const FE a, const FE b) noexcept
{
    mont_mul(r, a, b, P521_P, P_N0);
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
    for (DInt32 limb = 0; limb < 17; limb++)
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

// Since p = 2^521 - 1 == 3 (mod 4), (p + 1) / 4 = 2^519 -> exact square root is 519 squarings!
static DVoid fe_sqrt_mont(FE r, const FE zMont) noexcept
{
    FE t;
    fe_copy(t, zMont);
    for (DInt32 i = 0; i < 519; i++)
        fe_sqr(t, t);
    fe_copy(r, t);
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

static DVoid pt_store(DUInt32 row[51], const Pt* P) noexcept
{
    for (DInt32 i = 0; i < 17; i++)
    {
        row[i] = P->x[i];
        row[17 + i] = P->y[i];
        row[34 + i] = P->z[i];
    }
}

static DVoid pt_load(Pt* P, const DUInt32 row[51]) noexcept
{
    for (DInt32 i = 0; i < 17; i++)
    {
        P->x[i] = row[i];
        P->y[i] = row[17 + i];
        P->z[i] = row[34 + i];
    }
}

static DVoid pt_scalar_mul(Pt* R, const FE k, const FE Px, const FE Py) noexcept
{
    DUInt32 table[16 * 51];
    Pt P, T;
    pt_set_affine(&P, Px, Py);
    pt_set_inf(&T);
    for (DInt32 i = 0; i < 16; i++)
    {
        pt_store(table + i * 51, &T);
        if (i < 15) pt_add(&T, &T, &P);
    }
    Pt Q, S;
    DUInt32 row[51];
    pt_set_inf(&Q);
    for (DInt32 w = 130; w >= 0; w--)
    {
        for (DInt32 j = 0; j < 4; j++)
            pt_double(&Q, &Q);
        const DByte digit = (DByte)((k[w >> 3] >> ((w & 7) << 2)) & 0xFu);
        DECCConstTime::TableLookup4_U32(table, 51, digit, row);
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
// (261 2-bit windows covering 522 bits >= 521 bits)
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
    for (DInt32 pairIdx = 260; pairIdx >= 0; pairIdx--)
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

static DBool load_and_validate_pubkey_mont(const DByte pk[132], FE QxMont, FE QyMont) noexcept
{
    if (pk == NULL) return false;
    if ((pk[0] & 0xFEu) != 0 || (pk[66] & 0xFEu) != 0) return false;
    FE QxRaw, QyRaw;
    sc_from_be66(QxRaw, pk);
    sc_from_be66(QyRaw, pk + 66);
    if (limb17_cmp(QxRaw, P521_P) >= 0 || limb17_cmp(QyRaw, P521_P) >= 0) return false;
    fe_to_mont(QxMont, QxRaw);
    fe_to_mont(QyMont, QyRaw);
    return point_on_curve(QxMont, QyMont);
}

static DUInt32 scalar_in_range(const FE k) noexcept
{
    DUInt32 t[17];
    const DUInt32 res = limb17_sub_borrow(t, k, P521_N) & (fe_is_zero(k) ^ 1u);
    DSecureZero(t, sizeof(t));
    return res;
}

// ----- Scalar mod-n Montgomery operations -----

static DVoid nm_to_mont(FE r, const FE a) noexcept
{
    mont_mul(r, a, N_R2, P521_N, N_N0);
}

static DVoid nm_from_mont(FE r, const FE a) noexcept
{
    static const DUInt32 ONE_LIT[17] = { 1u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    DUInt32 t[17];
    mont_mul(t, a, ONE_LIT, P521_N, N_N0);
    limb17_reduce_once(r, t, P521_N);
    DSecureZero(t, sizeof(t));
}

static DVoid nm_mul(FE r, const FE a, const FE b) noexcept
{
    mont_mul(r, a, b, P521_N, N_N0);
}

static DVoid nm_add(FE r, const FE a, const FE b) noexcept
{
    limb17_add_mod(r, a, b, P521_N);
}

static DVoid nm_reduce(FE r, const FE a) noexcept
{
    const DUInt32 hi = a[16] >> 9;
    FE t;
    for (DInt32 i = 0; i < 16; i++)
        t[i] = a[i];
    t[16] = a[16] & 0x1FFu;
    DUInt64 carry = 0;
    for (DInt32 j = 0; j < 17; j++)
    {
        const DUInt64 s = (DUInt64)t[j] + (DUInt64)hi * (DUInt64)N_DELTA[j] + carry;
        t[j] = (DUInt32)s;
        carry = s >> 32;
    }
    limb17_reduce_once(r, t, P521_N);
    DSecureZero(t, sizeof(t));
}

static DVoid nm_inv(FE r, const FE a) noexcept
{
    FE acc, b;
    fe_copy(acc, N_ONE);
    fe_copy(b, a);
    for (DInt32 limb = 0; limb < 17; limb++)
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

static DBool ecdsa_sign_from_e(const DByte sk[66], const FE e_red, const DByte* rfc6979H, DInt32 rfc6979HLen,
                               DBool hedged, DByte sig[132]) noexcept
{
    FE d;
    sc_from_be66(d, sk);
    if (!scalar_in_range(d))
    {
        DSecureZero(d, sizeof(d));
        DSecureZero(sig, 132);
        return false;
    }

    FE dM, eM;
    nm_to_mont(dM, d);
    nm_to_mont(eM, e_red);

    DByte hedgeSeed[32] = { 0 };
    if (hedged && !DCSPRNG::GetBytes(hedgeSeed, 32))
    {
        DSecureZero(d, sizeof(d));
        DSecureZero(dM, sizeof(dM));
        DSecureZero(eM, sizeof(eM));
        DSecureZero(sig, 132);
        return false;
    }

    DByte sk_be[66];
    sc_to_be66(sk_be, d);

    const DByte dummy = 0;
    const DByte* hPtr = (rfc6979HLen > 0) ? rfc6979H : &dummy;

    DBool ok = false;
    DByte k_be[66];
    FE k;
    for (DInt32 attempt = 0; attempt < 32; attempt++)
    {
        DBool kOk = false;
        if (!hedged && attempt == 0)
        {
            kOk = DRFC6979::DeriveK(DHMACDRBG::Hash_SHA512, P521_N_BE, 66, sk_be, 66, hPtr, rfc6979HLen, k_be);
        }
        else
        {
            DByte pers[36];
            if (hedged)
            {
                DMemCopy(pers, 32, hedgeSeed, 32);
                DByteOrder::StoreBE32(pers + 32, (DUInt32)attempt);
                kOk = DRFC6979::GenerateK_Hedged(DHMACDRBG::Hash_SHA512, P521_N_BE, 66, sk_be, 66, hPtr, rfc6979HLen,
                                                 pers, (attempt == 0) ? 32 : 36, k_be);
            }
            else
            {
                DByteOrder::StoreBE32(pers, (DUInt32)attempt);
                kOk = DRFC6979::GenerateK_Hedged(DHMACDRBG::Hash_SHA512, P521_N_BE, 66, sk_be, 66, hPtr, rfc6979HLen,
                                                 pers, 4, k_be);
            }
            DSecureZero(pers, sizeof(pers));
        }
        if (!kOk) break;

        sc_from_be66(k, k_be);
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
        limb17_reduce_once(r, rx_plain, P521_N);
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

        if (!fe_is_zero(s))
        {
            sc_to_be66(sig, r);
            sc_to_be66(sig + 66, s);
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

    DSecureZero(sk_be, sizeof(sk_be));
    DSecureZero(hedgeSeed, sizeof(hedgeSeed));
    DSecureZero(k_be, sizeof(k_be));
    DSecureZero(k, sizeof(k));
    DSecureZero(d, sizeof(d));
    DSecureZero(dM, sizeof(dM));
    DSecureZero(eM, sizeof(eM));
    if (!ok) DSecureZero(sig, 132);
    return ok;
}

static DBool ecdsa_verify_from_e(const DByte pk[132], const FE e_red, const DByte sig[132]) noexcept
{
    if (pk == NULL || sig == NULL) return false;
    if ((sig[0] & 0xFEu) != 0 || (sig[66] & 0xFEu) != 0) return false;

    FE r, s;
    sc_from_be66(r, sig);
    sc_from_be66(s, sig + 66);
    if (fe_is_zero(r) || fe_is_zero(s)) return false;
    if (limb17_cmp(r, P521_N) >= 0 || limb17_cmp(s, P521_N) >= 0) return false;

    FE Qx, Qy;
    if (!load_and_validate_pubkey_mont(pk, Qx, Qy)) return false;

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
    limb17_reduce_once(r_check, rx_plain, P521_N);
    return fe_eq(r_check, r);
}

}  // namespace

DBool DECP521::KeyGen(DByte sk[66], DByte pk[132])
{
    if (sk == NULL || pk == NULL) return false;
    for (DInt32 attempt = 0; attempt < 64; attempt++)
    {
        if (!DCSPRNG::GetBytes(sk, 66))
        {
            DSecureZero(sk, 66);
            DSecureZero(pk, 132);
            return false;
        }
        sk[0] &= 0x01u;
        if (DerivePublicKey(sk, pk)) return true;
    }
    DSecureZero(sk, 66);
    DSecureZero(pk, 132);
    return false;
}

DBool DECP521::DerivePublicKey(const DByte sk[66], DByte pk[132])
{
    if (pk == NULL) return false;
    if (sk == NULL || (sk[0] & 0xFEu) != 0)
    {
        DSecureZero(pk, 132);
        return false;
    }
    FE d;
    sc_from_be66(d, sk);
    if (!scalar_in_range(d))
    {
        DSecureZero(d, sizeof(d));
        DSecureZero(pk, 132);
        return false;
    }

    Pt R;
    pt_scalar_mul(&R, d, P_GX_MONT, P_GY_MONT);

    FE x, y;
    const DBool ok = pt_to_affine(x, y, &R);
    if (ok)
    {
        fe_to_be66(pk, x);
        fe_to_be66(pk + 66, y);
    }
    else
    {
        DSecureZero(pk, 132);
    }
    DSecureZero(d, sizeof(d));
    DSecureZero(&R, sizeof(R));
    DSecureZero(x, sizeof(x));
    DSecureZero(y, sizeof(y));
    return ok;
}

DBool DECP521::IsValidPublicKey(const DByte pk[132])
{
    FE Qx, Qy;
    return load_and_validate_pubkey_mont(pk, Qx, Qy);
}

DBool DECP521::CompressPublicKey(const DByte pk[132], DByte out67[67])
{
    if (out67 == NULL) return false;
    FE Qx, Qy;
    if (!load_and_validate_pubkey_mont(pk, Qx, Qy))
    {
        DSecureZero(out67, 67);
        return false;
    }
    DByte xCopy[66];
    DMemCopy(xCopy, 66, pk, 66);
    out67[0] = (DByte)((pk[131] & 1u) ? 0x03u : 0x02u);
    DMemCopy(out67 + 1, 66, xCopy, 66);
    return true;
}

DBool DECP521::DecompressPublicKey(const DByte in67[67], DByte pk[132])
{
    if (pk == NULL) return false;
    if (in67 == NULL || (in67[0] != 0x02u && in67[0] != 0x03u) || ((in67[1] & 0xFEu) != 0))
    {
        DSecureZero(pk, 132);
        return false;
    }

    const DByte prefix = in67[0];
    DByte xCopy[66];
    DMemCopy(xCopy, 66, in67 + 1, 66);

    FE xRaw;
    sc_from_be66(xRaw, xCopy);
    if (limb17_cmp(xRaw, P521_P) >= 0)
    {
        DSecureZero(pk, 132);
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

    fe_sqrt_mont(yM, rhs);
    fe_sqr(y2Chk, yM);
    if (!fe_eq(y2Chk, rhs))
    {
        DSecureZero(pk, 132);
        return false;
    }

    fe_from_mont(yPlain, yM);
    const DBool isOdd = (yPlain[0] & 1u) != 0;
    const DBool wantOdd = (prefix == 0x03u);
    if (isOdd != wantOdd && !fe_is_zero(yPlain)) limb17_sub_borrow(yPlain, P521_P, yPlain);

    DMemCopy(pk, 66, xCopy, 66);
    sc_to_be66(pk + 66, yPlain);
    return true;
}

DBool DECP521::EncodeSEC1Uncompressed(const DByte pk[132], DByte out133[133])
{
    if (out133 == NULL) return false;
    FE Qx, Qy;
    if (!load_and_validate_pubkey_mont(pk, Qx, Qy))
    {
        DSecureZero(out133, 133);
        return false;
    }
    DByte tmp[132];
    DMemCopy(tmp, 132, pk, 132);
    out133[0] = 0x04u;
    DMemCopy(out133 + 1, 132, tmp, 132);
    return true;
}

DBool DECP521::ParseSEC1PublicKey(const DByte* sec1, DInt32 sec1Len, DByte pk[132])
{
    if (pk == NULL) return false;
    if (sec1 == NULL)
    {
        DSecureZero(pk, 132);
        return false;
    }
    if (sec1Len == 133 && sec1[0] == 0x04u)
    {
        DByte tmp[132];
        DMemCopy(tmp, 132, sec1 + 1, 132);
        FE Qx, Qy;
        if (!load_and_validate_pubkey_mont(tmp, Qx, Qy))
        {
            DSecureZero(pk, 132);
            return false;
        }
        DMemCopy(pk, 132, tmp, 132);
        return true;
    }
    if (sec1Len == 67 && (sec1[0] == 0x02u || sec1[0] == 0x03u)) return DecompressPublicKey(sec1, pk);

    DSecureZero(pk, 132);
    return false;
}

DBool DECP521::ECDH(const DByte sk[66], const DByte peerPk[132], DByte shared[66])
{
    if (shared == NULL) return false;
    if (sk == NULL || peerPk == NULL || (sk[0] & 0xFEu) != 0)
    {
        DSecureZero(shared, 66);
        return false;
    }
    FE d;
    sc_from_be66(d, sk);
    if (!scalar_in_range(d))
    {
        DSecureZero(d, sizeof(d));
        DSecureZero(shared, 66);
        return false;
    }

    FE Qx, Qy;
    if (!load_and_validate_pubkey_mont(peerPk, Qx, Qy))
    {
        DSecureZero(d, sizeof(d));
        DSecureZero(shared, 66);
        return false;
    }

    Pt R;
    pt_scalar_mul(&R, d, Qx, Qy);

    FE rx, ry;
    const DBool ok = pt_to_affine(rx, ry, &R);
    if (ok)
        fe_to_be66(shared, rx);
    else
        DSecureZero(shared, 66);

    DSecureZero(d, sizeof(d));
    DSecureZero(Qx, sizeof(Qx));
    DSecureZero(Qy, sizeof(Qy));
    DSecureZero(&R, sizeof(R));
    DSecureZero(rx, sizeof(rx));
    DSecureZero(ry, sizeof(ry));
    return ok;
}

// Explicit-length FIPS 186-5 / RFC 6979 ECDSA Sign & Verify
DBool DECP521::ECDSA_Sign(const DByte sk[66], const DByte* msgHash, DInt32 hashLen, DByte sig[132])
{
    if (sig == NULL) return false;
    if (sk == NULL || (sk[0] & 0xFEu) != 0 || hashLen < 0 || (msgHash == NULL && hashLen > 0))
    {
        DSecureZero(sig, 132);
        return false;
    }
    FE e, e_red;
    bits2int_p521(e, msgHash, hashLen);
    limb17_reduce_once(e_red, e, P521_N);
    DSecureZero(e, sizeof(e));

    const DBool ok = ecdsa_sign_from_e(sk, e_red, msgHash, hashLen, false, sig);
    DSecureZero(e_red, sizeof(e_red));
    return ok;
}

DBool DECP521::ECDSA_SignHedged(const DByte sk[66], const DByte* msgHash, DInt32 hashLen, DByte sig[132])
{
    if (sig == NULL) return false;
    if (sk == NULL || (sk[0] & 0xFEu) != 0 || hashLen < 0 || (msgHash == NULL && hashLen > 0))
    {
        DSecureZero(sig, 132);
        return false;
    }
    FE e, e_red;
    bits2int_p521(e, msgHash, hashLen);
    limb17_reduce_once(e_red, e, P521_N);
    DSecureZero(e, sizeof(e));

    const DBool ok = ecdsa_sign_from_e(sk, e_red, msgHash, hashLen, true, sig);
    DSecureZero(e_red, sizeof(e_red));
    return ok;
}

DBool DECP521::ECDSA_Verify(const DByte pk[132], const DByte* msgHash, DInt32 hashLen, const DByte sig[132])
{
    if (pk == NULL || sig == NULL || hashLen < 0 || (msgHash == NULL && hashLen > 0)) return false;
    FE e, e_red;
    bits2int_p521(e, msgHash, hashLen);
    limb17_reduce_once(e_red, e, P521_N);
    return ecdsa_verify_from_e(pk, e_red, sig);
}

// Legacy 3-argument pre-aligned 66-byte integer ECDSA Sign & Verify
DBool DECP521::ECDSA_Sign(const DByte sk[66], const DByte msgHash[66], DByte sig[132])
{
    if (sig == NULL) return false;
    if (sk == NULL || msgHash == NULL || (sk[0] & 0xFEu) != 0)
    {
        DSecureZero(sig, 132);
        return false;
    }
    FE e, e_red;
    sc_from_be66_full(e, msgHash);
    nm_reduce(e_red, e);
    DSecureZero(e, sizeof(e));

    DByte e_be[66], h_bs[66];
    sc_to_be66(e_be, e_red);
    for (DInt32 i = 0; i < 65; i++)
        h_bs[i] = (DByte)((e_be[i] << 7) | (e_be[i + 1] >> 1));
    h_bs[65] = (DByte)(e_be[65] << 7);
    DSecureZero(e_be, sizeof(e_be));

    const DBool ok = ecdsa_sign_from_e(sk, e_red, h_bs, 66, false, sig);
    DSecureZero(h_bs, sizeof(h_bs));
    DSecureZero(e_red, sizeof(e_red));
    return ok;
}

DBool DECP521::ECDSA_SignHedged(const DByte sk[66], const DByte msgHash[66], DByte sig[132])
{
    if (sig == NULL) return false;
    if (sk == NULL || msgHash == NULL || (sk[0] & 0xFEu) != 0)
    {
        DSecureZero(sig, 132);
        return false;
    }
    FE e, e_red;
    sc_from_be66_full(e, msgHash);
    nm_reduce(e_red, e);
    DSecureZero(e, sizeof(e));

    DByte e_be[66], h_bs[66];
    sc_to_be66(e_be, e_red);
    for (DInt32 i = 0; i < 65; i++)
        h_bs[i] = (DByte)((e_be[i] << 7) | (e_be[i + 1] >> 1));
    h_bs[65] = (DByte)(e_be[65] << 7);
    DSecureZero(e_be, sizeof(e_be));

    const DBool ok = ecdsa_sign_from_e(sk, e_red, h_bs, 66, true, sig);
    DSecureZero(h_bs, sizeof(h_bs));
    DSecureZero(e_red, sizeof(e_red));
    return ok;
}

DBool DECP521::ECDSA_Verify(const DByte pk[132], const DByte msgHash[66], const DByte sig[132])
{
    if (pk == NULL || msgHash == NULL || sig == NULL) return false;
    FE e, e_red;
    sc_from_be66_full(e, msgHash);
    nm_reduce(e_red, e);
    return ecdsa_verify_from_e(pk, e_red, sig);
}

// Modern DBuffer Overloads
DBuffer DECP521::DerivePublicKey(const DBuffer& sk)
{
    if (sk.GetSize() != DECP521_KEY_SIZE) return DBuffer();
    DBuffer pk((DUInt32)DECP521_PUBKEY_SIZE);
    if (pk.GetSize() != (DUInt32)DECP521_PUBKEY_SIZE) return DBuffer();
    if (!DerivePublicKey(sk.GetBuf(), pk.GetBuf())) return DBuffer();
    return pk;
}

DBuffer DECP521::CompressPublicKey(const DBuffer& pk)
{
    if (pk.GetSize() != DECP521_PUBKEY_SIZE) return DBuffer();
    DBuffer out((DUInt32)DECP521_SEC1_COMPRESSED_SIZE);
    if (out.GetSize() != DECP521_SEC1_COMPRESSED_SIZE) return DBuffer();
    if (!CompressPublicKey(pk.GetBuf(), out.GetBuf())) return DBuffer();
    return out;
}

DBuffer DECP521::DecompressPublicKey(const DBuffer& in67)
{
    if (in67.GetSize() != DECP521_SEC1_COMPRESSED_SIZE) return DBuffer();
    DBuffer out((DUInt32)DECP521_PUBKEY_SIZE);
    if (out.GetSize() != DECP521_PUBKEY_SIZE) return DBuffer();
    if (!DecompressPublicKey(in67.GetBuf(), out.GetBuf())) return DBuffer();
    return out;
}

DBuffer DECP521::EncodeSEC1Uncompressed(const DBuffer& pk)
{
    if (pk.GetSize() != DECP521_PUBKEY_SIZE) return DBuffer();
    DBuffer out((DUInt32)DECP521_SEC1_UNCOMPRESSED_SIZE);
    if (out.GetSize() != DECP521_SEC1_UNCOMPRESSED_SIZE) return DBuffer();
    if (!EncodeSEC1Uncompressed(pk.GetBuf(), out.GetBuf())) return DBuffer();
    return out;
}

DBuffer DECP521::ParseSEC1PublicKey(const DBuffer& sec1)
{
    DBuffer out((DUInt32)DECP521_PUBKEY_SIZE);
    if (out.GetSize() != DECP521_PUBKEY_SIZE) return DBuffer();
    if (!ParseSEC1PublicKey(sec1.GetBuf(), sec1.GetSize(), out.GetBuf())) return DBuffer();
    return out;
}

DBuffer DECP521::ECDH(const DBuffer& sk, const DBuffer& peerPk)
{
    if (sk.GetSize() != DECP521_KEY_SIZE || peerPk.GetSize() != DECP521_PUBKEY_SIZE) return DBuffer();
    DBuffer shared((DUInt32)DECP521_KEY_SIZE);
    if (shared.GetSize() != (DUInt32)DECP521_KEY_SIZE) return DBuffer();
    if (!ECDH(sk.GetBuf(), peerPk.GetBuf(), shared.GetBuf()))
    {
        shared.SecureWipe();
        return DBuffer();
    }
    return shared;
}

DBuffer DECP521::ECDSA_Sign(const DBuffer& sk, const DBuffer& msgHash)
{
    if (sk.GetSize() != DECP521_KEY_SIZE || msgHash.GetSize() == 0) return DBuffer();
    DBuffer sig((DUInt32)DECP521_SIG_SIZE);
    if (sig.GetSize() != (DUInt32)DECP521_SIG_SIZE) return DBuffer();
    DBool ok = false;
    if (msgHash.GetSize() == DECP521_KEY_SIZE)
        ok = ECDSA_Sign(sk.GetBuf(), msgHash.GetBuf(), sig.GetBuf());
    else
        ok = ECDSA_Sign(sk.GetBuf(), msgHash.GetBuf(), (DInt32)msgHash.GetSize(), sig.GetBuf());
    if (!ok) return DBuffer();
    return sig;
}

DBuffer DECP521::ECDSA_SignHedged(const DBuffer& sk, const DBuffer& msgHash)
{
    if (sk.GetSize() != DECP521_KEY_SIZE || msgHash.GetSize() == 0) return DBuffer();
    DBuffer sig((DUInt32)DECP521_SIG_SIZE);
    if (sig.GetSize() != (DUInt32)DECP521_SIG_SIZE) return DBuffer();
    DBool ok = false;
    if (msgHash.GetSize() == DECP521_KEY_SIZE)
        ok = ECDSA_SignHedged(sk.GetBuf(), msgHash.GetBuf(), sig.GetBuf());
    else
        ok = ECDSA_SignHedged(sk.GetBuf(), msgHash.GetBuf(), (DInt32)msgHash.GetSize(), sig.GetBuf());
    if (!ok) return DBuffer();
    return sig;
}

DBool DECP521::ECDSA_Verify(const DBuffer& pk, const DBuffer& msgHash, const DBuffer& sig)
{
    if (pk.GetSize() != DECP521_PUBKEY_SIZE || sig.GetSize() != DECP521_SIG_SIZE || msgHash.GetSize() == 0)
        return false;
    if (msgHash.GetSize() == DECP521_KEY_SIZE) return ECDSA_Verify(pk.GetBuf(), msgHash.GetBuf(), sig.GetBuf());
    return ECDSA_Verify(pk.GetBuf(), msgHash.GetBuf(), (DInt32)msgHash.GetSize(), sig.GetBuf());
}
