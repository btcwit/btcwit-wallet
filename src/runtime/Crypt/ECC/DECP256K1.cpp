//
//  DECP256K1.cpp
//
//  secp256k1 — Bitcoin / Ethereum 主曲线.
//
//  常数时间 (2026-09): 碰私钥 / nonce 的路径 (DerivePublicKey / ECDH / ECDSA_Sign(Recoverable) / SchnorrXOnlyPubKey /
//  SchnorrSign / PointAddScalarG 的标量) 不按秘密值分支、不按秘密值做下标:
//    - 域 (mod p) 与模 n 的加减、约简: 进位借位走算术, 条件减 p / n 用掩码选 (DECCConstTime), 不比较后分支;
//    - 点运算: 齐次射影坐标 (X : Y : Z) + Renes–Costello–Batina 2016 完备公式 (a = 0: 加法 Algorithm 7,
//      倍点 Algorithm 9) —— P == Q、P == -Q、无穷远点都走同一串域运算, 没有特例分支;
//    - 标量乘: 4 位定窗, 表 T[i] = i·P (T[0] = 无穷远点) 常数时间查表 (每次遍历 16 行) —— 与标量无关地
//      做 256 次倍点 + 64 次加法;
//    - 模 n 约简: 2^256 ≡ 2^256 - n (129 位) 折叠 4 次 + 一次条件减 (原来是逐位长除, 每位按数据分支);
//    - 求逆 / 开方用费马小定理, 指数是公开常数, 按指数位分支不泄密。
//  剩下的分支都在公开结论上 (私钥是否合法、结果是否无穷远点、签名分量是否为 0), 对任何合法私钥走同一边。
//  机械检查 (dream_test --ctime-k1, Scripts/ctime_run.sh): 插桩记录每条执行边与每次读写的地址, 不同私钥跑同一接口,
//  轨迹必须逐条相同。验签 / 恢复公钥 / 解压公钥只处理公开数据, 与签名共用同一套运算。
//

#include "DECP256K1.h"
#include "Base/DByteOrder.h"
#include "Base/DStdLib.h"
#include "Crypt/DRBG/DCSPRNG.h"
#include "Crypt/DRBG/DHMACDRBG.h"
#include "Crypt/ECC/DECCConstTime.h"
#include "Crypt/Hash/DDigest.h"
#include "Crypt/Signature/DRFC6979.h"

namespace
{

typedef DUInt32 FE[8];

// ============================================================================
// secp256k1 constants
// ============================================================================

// p = 2^256 - 2^32 - 977
// p[7..0] = FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFE FFFFFC2F
static const FE K1_P = { 0xFFFFFC2Fu, 0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFFu,
                         0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu };

// b = 7; 完备公式里用 3·b = 21
static const FE K1_B = { 0x00000007u, 0, 0, 0, 0, 0, 0, 0 };
static const FE K1_B3 = { 21u, 0, 0, 0, 0, 0, 0, 0 };

// G = (Gx, Gy)
// Gx = 79BE667E F9DCBBAC 55A06295 CE870B07 029BFCDB 2DCE28D9 59F2815B 16F81798
// Gy = 483ADA77 26A3C465 5DA4FBFC 0E1108A8 FD17B448 A6855419 9C47D08F FB10D4B8
static const FE K1_GX = { 0x16F81798u, 0x59F2815Bu, 0x2DCE28D9u, 0x029BFCDBu,
                          0xCE870B07u, 0x55A06295u, 0xF9DCBBACu, 0x79BE667Eu };
static const FE K1_GY = { 0xFB10D4B8u, 0x9C47D08Fu, 0xA6855419u, 0xFD17B448u,
                          0x0E1108A8u, 0x5DA4FBFCu, 0x26A3C465u, 0x483ADA77u };

// n = curve order
// n[7..0] = FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFE BAAEDCE6 AF48A03B BFD25E8C D0364141
static const FE K1_N = { 0xD0364141u, 0xBFD25E8Cu, 0xAF48A03Bu, 0xBAAEDCE6u,
                         0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu };

// 2^256 - n = 1 45512319 50B75FC4 402DA173 2FC9BEBF (129 位): 模 n 约简时 2^256 ≡ 它
static const DUInt32 K1_NC[5] = { 0x2FC9BEBFu, 0x402DA173u, 0x50B75FC4u, 0x45512319u, 0x00000001u };

// (n-1)/2: 低 S 的上界 (s ≤ 它就是 "低")
static const FE K1_N_HALF = { 0x681B20A0u, 0xDFE92F46u, 0x57A4501Du, 0x5D576E73u,
                              0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x7FFFFFFFu };

// ----- Field utilities -----
static DVoid fe_set_zero(FE r)
{
    for (DInt32 i = 0; i < 8; i++)
        r[i] = 0;
}
static DVoid fe_set_one(FE r)
{
    fe_set_zero(r);
    r[0] = 1;
}
static DVoid fe_copy(FE r, const FE a)
{
    for (DInt32 i = 0; i < 8; i++)
        r[i] = a[i];
}
// 1 = 全 0, 0 = 非 0 (无分支)
static DUInt32 fe_is_zero(const FE a)
{
    DUInt32 acc = 0;
    for (DInt32 i = 0; i < 8; i++)
        acc |= a[i];
    return ((acc | (0u - acc)) >> 31) ^ 1u;
}
static DBool fe_eq(const FE a, const FE b)
{
    DUInt32 acc = 0;
    for (DInt32 i = 0; i < 8; i++)
        acc |= (a[i] ^ b[i]);
    return acc == 0;
}
// 只用于公开数据的范围检查 (提前退出)
static DInt32 fe_cmp(const FE a, const FE b)
{
    for (DInt32 i = 7; i >= 0; i--)
    {
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return 1;
    }
    return 0;
}

// Big-endian byte conversion
static DVoid fe_from_be32(FE r, const DByte b[32])
{
    for (DInt32 i = 0; i < 8; i++)
    {
        DInt32 off = (7 - i) * 4;
        r[i] = ((DUInt32)b[off] << 24) | ((DUInt32)b[off + 1] << 16) | ((DUInt32)b[off + 2] << 8) | (DUInt32)b[off + 3];
    }
}
static DVoid fe_to_be32(DByte b[32], const FE r)
{
    for (DInt32 i = 0; i < 8; i++)
    {
        DInt32 off = (7 - i) * 4;
        b[off] = (DByte)(r[i] >> 24);
        b[off + 1] = (DByte)(r[i] >> 16);
        b[off + 2] = (DByte)(r[i] >> 8);
        b[off + 3] = (DByte)(r[i]);
    }
}

// r = a - b (256 位), 返回借位 0 / 1。借位取 64 位差的符号位, 不比较、不分支。r 可与 a / b 重叠。
static DUInt32 limb8_sub_borrow(DUInt32 r[8], const DUInt32 a[8], const DUInt32 b[8])
{
    DUInt64 borrow = 0;
    for (DInt32 i = 0; i < 8; i++)
    {
        DUInt64 d = (DUInt64)a[i] - b[i] - borrow;
        r[i] = (DUInt32)d;
        borrow = d >> 63;
    }
    return (DUInt32)borrow;
}
// 只用于公开数据的范围检查 (提前退出)
static DInt32 limb8_cmp(const DUInt32 a[8], const DUInt32 b[8])
{
    for (DInt32 i = 7; i >= 0; i--)
    {
        if (a[i] < b[i]) return -1;
        if (a[i] > b[i]) return 1;
    }
    return 0;
}

// r = (a + b) mod m, a、b < m。和 ≥ m 当且仅当 256 位加法进位, 或者减 m 不借位; 两个候选都算, 掩码选。
static DVoid limb8_add_mod(DUInt32 r[8], const DUInt32 a[8], const DUInt32 b[8], const DUInt32 m[8])
{
    DUInt32 t[8], u[8];
    DUInt64 carry = 0;
    for (DInt32 i = 0; i < 8; i++)
    {
        DUInt64 s = (DUInt64)a[i] + b[i] + carry;
        t[i] = (DUInt32)s;
        carry = s >> 32;
    }
    DUInt32 borrow = limb8_sub_borrow(u, t, m);
    DECCConstTime::CMov_U32_Array((DByte)((DUInt32)carry | (borrow ^ 1u)), r, u, t, 8);
    DSecureZero(t, sizeof(t));
    DSecureZero(u, sizeof(u));
}

// r = a mod m, a < 2^256 < 2m: 至多减一次 m。
static DVoid limb8_reduce_once(DUInt32 r[8], const DUInt32 a[8], const DUInt32 m[8])
{
    DUInt32 u[8];
    DUInt32 borrow = limb8_sub_borrow(u, a, m);
    DECCConstTime::CMov_U32_Array((DByte)(borrow ^ 1u), r, u, a, 8);
    DSecureZero(u, sizeof(u));
}

// ----- Field add/sub mod p -----
static DVoid fe_add(FE r, const FE a, const FE b)
{
    limb8_add_mod(r, a, b, K1_P);
}

// r = a - b mod p: 借位时加回 p (p 与掩码相与, 不分支)
static DVoid fe_sub(FE r, const FE a, const FE b)
{
    DUInt32 t[8];
    DUInt32 m = 0u - DECCConstTime::ValueBarrier_U32(limb8_sub_borrow(t, a, b));
    DUInt64 carry = 0;
    for (DInt32 i = 0; i < 8; i++)
    {
        DUInt64 s = (DUInt64)t[i] + (K1_P[i] & m) + carry;
        r[i] = (DUInt32)s;
        carry = s >> 32;
    }
    DSecureZero(t, sizeof(t));
}

// ----- Multiplication -----
static DVoid fe_mul_wide(DUInt32 c[16], const FE a, const FE b)
{
    for (DInt32 i = 0; i < 16; i++)
        c[i] = 0;
    for (DInt32 i = 0; i < 8; i++)
    {
        DUInt64 carry = 0;
        for (DInt32 j = 0; j < 8; j++)
        {
            DUInt64 t = (DUInt64)a[i] * b[j] + c[i + j] + carry;
            c[i + j] = (DUInt32)t;
            carry = t >> 32;
        }
        c[i + 8] = (DUInt32)carry;
    }
}

// secp256k1 fast reduction:
//   c = c_low + c_high * 2^256 ≡ c_low + c_high * R  (mod p), R = 2^32 + 977
// 折三次 (第三次无条件, 高位为 0 时加的是 0), 结果 < 2^256 < 2p, 再至多减一次 p。
static DVoid fe_reduce(FE r, const DUInt32 c[16])
{
    DUInt64 acc[10] = { 0 };
    for (DInt32 i = 0; i < 8; i++)
        acc[i] = c[i];
    // Fold high 8 limbs: each c[8+j] contributes c[8+j] * R at limb position j.
    //   c[8+j] * R = c[8+j] * 977 + c[8+j] * 2^32
    for (DInt32 j = 0; j < 8; j++)
    {
        DUInt64 hi = c[8 + j];
        DUInt64 prod977 = hi * 977u;
        acc[j] += prod977 & 0xFFFFFFFFu;
        acc[j + 1] += (prod977 >> 32) + hi;
    }
    // Propagate carries through acc[0..9]
    for (DInt32 i = 0; i < 9; i++)
    {
        acc[i + 1] += acc[i] >> 32;
        acc[i] &= 0xFFFFFFFFu;
    }

    // Now acc[0..7] holds 256 LSBs, acc[8..9] is the high overflow (< 2^34).
    // Fold acc[8..9] back: hi8 at limb position 0 (j=0), hi9 at limb position 1 (j=1).
    DUInt64 hi8 = acc[8];
    DUInt64 hi9 = acc[9];
    acc[8] = 0;
    acc[9] = 0;

    DUInt64 prod8 = hi8 * 977u;
    acc[0] += prod8 & 0xFFFFFFFFu;
    acc[1] += (prod8 >> 32) + hi8;
    DUInt64 prod9 = hi9 * 977u;
    acc[1] += prod9 & 0xFFFFFFFFu;
    acc[2] += (prod9 >> 32) + hi9;

    // Propagate
    for (DInt32 i = 0; i < 8; i++)
    {
        acc[i + 1] += acc[i] >> 32;
        acc[i] &= 0xFFFFFFFFu;
    }

    // acc[8] ∈ {0, 1}; 为 1 时低 256 位 < 2^68, 再加 R (< 2^33) 不会再进位。无条件折一次。
    DUInt64 hi = acc[8];
    DUInt64 prod = hi * 977u;
    acc[0] += prod & 0xFFFFFFFFu;
    acc[1] += (prod >> 32) + hi;
    for (DInt32 i = 0; i < 8; i++)
    {
        acc[i + 1] += acc[i] >> 32;
        acc[i] &= 0xFFFFFFFFu;
    }

    DUInt32 t[8];
    for (DInt32 i = 0; i < 8; i++)
        t[i] = (DUInt32)acc[i];
    limb8_reduce_once(r, t, K1_P);
    DSecureZero(acc, sizeof(acc));
    DSecureZero(t, sizeof(t));
}

static DVoid fe_mul(FE r, const FE a, const FE b)
{
    DUInt32 c[16];
    fe_mul_wide(c, a, b);
    fe_reduce(r, c);
    DSecureZero(c, sizeof(c));
}

static DVoid fe_sqr(FE r, const FE a)
{
    fe_mul(r, a, a);
}

// Field inversion via Fermat: a^(p-2) mod p (指数公开, 按指数位分支不泄密)
// p - 2 = FFFFFFFF...FFFFFFFE FFFFFC2D (LE limb order: limb0 = 0xFFFFFC2D, limb1 = 0xFFFFFFFE, rest = FF...)
static DVoid fe_inv(FE r, const FE a)
{
    static const DUInt32 PM2[8] = { 0xFFFFFC2Du, 0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFFu,
                                    0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu };
    FE result, base;
    fe_set_one(result);
    fe_copy(base, a);
    for (DInt32 limb = 0; limb < 8; limb++)
    {
        DUInt32 e = PM2[limb];
        for (DInt32 b = 0; b < 32; b++)
        {
            if (e & 1) fe_mul(result, result, base);
            fe_sqr(base, base);
            e >>= 1;
        }
    }
    fe_copy(r, result);
    DSecureZero(result, sizeof(result));
    DSecureZero(base, sizeof(base));
}

// ============================================================================
// 点运算: 齐次射影坐标 + 完备公式 (a = 0)
// ============================================================================

// (X : Y : Z), 仿射 x = X/Z, y = Y/Z; 无穷远点 = (0 : 1 : 0)
struct Pt
{
    FE x, y, z;
};

static DVoid pt_set_inf(Pt* P)
{
    fe_set_zero(P->x);
    fe_set_one(P->y);
    fe_set_zero(P->z);
}
static DVoid pt_set_affine(Pt* P, const FE x, const FE y)
{
    fe_copy(P->x, x);
    fe_copy(P->y, y);
    fe_set_one(P->z);
}
static DUInt32 pt_is_inf(const Pt* P)
{
    return fe_is_zero(P->z);
}

// R = P + Q, Renes–Costello–Batina 2016 Algorithm 7 (a = 0 的完备加法, 12M + 2·m_b3)。
// 对任意输入都对 (P == Q 即倍点、P == -Q 得无穷远点、任一方是无穷远点), 同一串运算, 不分支。R 可与 P / Q 重叠。
static DVoid pt_add(Pt* R, const Pt* P, const Pt* Q)
{
    FE t0, t1, t2, t3, t4, X3, Y3, Z3;
    fe_mul(t0, P->x, Q->x);
    fe_mul(t1, P->y, Q->y);
    fe_mul(t2, P->z, Q->z);
    fe_add(t3, P->x, P->y);
    fe_add(t4, Q->x, Q->y);
    fe_mul(t3, t3, t4);
    fe_add(t4, t0, t1);
    fe_sub(t3, t3, t4);  // t3 = X1·Y2 + X2·Y1
    fe_add(t4, P->y, P->z);
    fe_add(X3, Q->y, Q->z);
    fe_mul(t4, t4, X3);
    fe_add(X3, t1, t2);
    fe_sub(t4, t4, X3);  // t4 = Y1·Z2 + Y2·Z1
    fe_add(X3, P->x, P->z);
    fe_add(Y3, Q->x, Q->z);
    fe_mul(X3, X3, Y3);
    fe_add(Y3, t0, t2);
    fe_sub(Y3, X3, Y3);  // Y3 = X1·Z2 + X2·Z1
    fe_add(X3, t0, t0);
    fe_add(t0, X3, t0);  // t0 = 3·X1·X2
    fe_mul(t2, K1_B3, t2);
    fe_add(Z3, t1, t2);
    fe_sub(t1, t1, t2);
    fe_mul(Y3, K1_B3, Y3);
    fe_mul(X3, t4, Y3);
    fe_mul(t2, t3, t1);
    fe_sub(X3, t2, X3);
    fe_mul(Y3, Y3, t0);
    fe_mul(t1, t1, Z3);
    fe_add(Y3, t1, Y3);
    fe_mul(t0, t0, t3);
    fe_mul(Z3, Z3, t4);
    fe_add(Z3, Z3, t0);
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

// R = 2P, Renes–Costello–Batina 2016 Algorithm 9 (a = 0 的倍点, 6M + 2S + 1·m_b3)。无穷远点 → 无穷远点。R 可与 P 重叠。
static DVoid pt_double(Pt* R, const Pt* P)
{
    FE t0, t1, t2, X3, Y3, Z3;
    fe_sqr(t0, P->y);
    fe_add(Z3, t0, t0);
    fe_add(Z3, Z3, Z3);
    fe_add(Z3, Z3, Z3);  // Z3 = 8·Y^2
    fe_mul(t1, P->y, P->z);
    fe_sqr(t2, P->z);
    fe_mul(t2, K1_B3, t2);
    fe_mul(X3, t2, Z3);
    fe_add(Y3, t0, t2);
    fe_mul(Z3, t1, Z3);
    fe_add(t1, t2, t2);
    fe_add(t2, t1, t2);
    fe_sub(t0, t0, t2);
    fe_mul(Y3, t0, Y3);
    fe_add(Y3, X3, Y3);
    fe_mul(t1, P->x, P->y);
    fe_mul(X3, t0, t1);
    fe_add(X3, X3, X3);
    fe_copy(R->x, X3);
    fe_copy(R->y, Y3);
    fe_copy(R->z, Z3);
    DSecureZero(t0, sizeof(t0));
    DSecureZero(t1, sizeof(t1));
    DSecureZero(t2, sizeof(t2));
    DSecureZero(X3, sizeof(X3));
    DSecureZero(Y3, sizeof(Y3));
    DSecureZero(Z3, sizeof(Z3));
}

// 点 ↔ 查表行 (X, Y, Z 各 8 个 DUInt32)
static DVoid pt_store(DUInt32 row[24], const Pt* P)
{
    for (DInt32 i = 0; i < 8; i++)
    {
        row[i] = P->x[i];
        row[8 + i] = P->y[i];
        row[16 + i] = P->z[i];
    }
}
static DVoid pt_load(Pt* P, const DUInt32 row[24])
{
    for (DInt32 i = 0; i < 8; i++)
    {
        P->x[i] = row[i];
        P->y[i] = row[8 + i];
        P->z[i] = row[16 + i];
    }
}

// R = k·P (P 仿射)。4 位定窗: 表 T[i] = i·P (T[0] = 无穷远点), 从高到低每窗先倍点 4 次, 再常数时间查出 T[digit]
// 做一次完备加法。运算序列与 k 无关 (256 次倍点 + 64 次加法, 每次查表遍历全部 16 行); k 的位只进掩码, 不进分支和下标。
// k = 0 或 k·P = 无穷远点时得无穷远点。
static DVoid pt_scalar_mul(Pt* R, const FE k, const FE Px, const FE Py)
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
        DByte digit = (DByte)((k[w >> 3] >> ((w & 7) << 2)) & 0xFu);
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

// Constant-time Shamir's 2x2-bit joint scalar multiplication: R = [u1]G + [u2]Q
// (Used for SchnorrSign internal fault self-check so --ctime-k1 traces remain 100% invariant across sk)
static DVoid pt_double_scalar_mul_ct(Pt* R, const FE u1, const FE u2, const FE Qx, const FE Qy) noexcept
{
    Pt gMul[4], qMul[4], jointPt;
    DUInt32 table[16 * 24];

    pt_set_inf(&gMul[0]);
    pt_set_affine(&gMul[1], K1_GX, K1_GY);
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
                jointPt = qMul[j];
            else if (j == 0)
                jointPt = gMul[i];
            else
                pt_add(&jointPt, &gMul[i], &qMul[j]);
            pt_store(table + idx * 24, &jointPt);
        }
    }

    Pt acc, picked;
    DUInt32 row[24];
    pt_set_inf(&acc);
    for (DInt32 pairIdx = 127; pairIdx >= 0; pairIdx--)
    {
        pt_double(&acc, &acc);
        pt_double(&acc, &acc);
        const DInt32 limbIdx = pairIdx >> 4;
        const DInt32 bitShift = (pairIdx & 15) << 1;
        const DByte d1 = (DByte)((u1[limbIdx] >> bitShift) & 3u);
        const DByte d2 = (DByte)((u2[limbIdx] >> bitShift) & 3u);
        const DByte idx = (DByte)(d1 | (d2 << 2));
        DECCConstTime::TableLookup4_U32(table, 24, idx, row);
        pt_load(&picked, row);
        pt_add(&acc, &acc, &picked);
    }

    *R = acc;
    DSecureZero(gMul, sizeof(gMul));
    DSecureZero(qMul, sizeof(qMul));
    DSecureZero(&jointPt, sizeof(jointPt));
    DSecureZero(table, sizeof(table));
    DSecureZero(&acc, sizeof(acc));
    DSecureZero(&picked, sizeof(picked));
    DSecureZero(row, sizeof(row));
}

// Public verification Shamir's 2x2-bit joint scalar multiplication: R = [u1]G + [u2]Q
static DVoid pt_double_scalar_mul_vartime(Pt* R, const FE u1, const FE u2, const FE Qx, const FE Qy) noexcept
{
    Pt gMul[4], qMul[4], joint[16];
    pt_set_inf(&gMul[0]);
    pt_set_affine(&gMul[1], K1_GX, K1_GY);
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

// 射影 → 仿射。无穷远点返回 false (合法标量乘出来从不是, 这个分支对任何私钥都走同一边)。
static DBool pt_to_affine(FE x_aff, FE y_aff, const Pt* P)
{
    if (pt_is_inf(P)) return false;
    FE zinv;
    fe_inv(zinv, P->z);
    fe_mul(x_aff, P->x, zinv);
    fe_mul(y_aff, P->y, zinv);
    DSecureZero(zinv, sizeof(zinv));
    return true;
}

// y^2 = x^3 + b mod p   (a = 0)
static DBool point_on_curve(const FE x, const FE y)
{
    FE lhs, rhs;
    fe_sqr(lhs, y);
    fe_sqr(rhs, x);
    fe_mul(rhs, rhs, x);
    fe_add(rhs, rhs, K1_B);
    return fe_eq(lhs, rhs);
}

// 1 ≤ k < n → 1, 否则 0 (无分支: k - n 借位即 k < n)
static DUInt32 scalar_in_range(const FE k)
{
    DUInt32 t[8];
    DUInt32 res = limb8_sub_borrow(t, k, K1_N) & (fe_is_zero(k) ^ 1u);
    DSecureZero(t, sizeof(t));
    return res;
}

// ============================================================================
// Mod-n arithmetic for ECDSA (n = curve order)
// ============================================================================

static DVoid sc_reduce_once(FE r, const FE a)
{
    DUInt32 u[8];
    DUInt32 borrow = limb8_sub_borrow(u, a, K1_N);
    DECCConstTime::CMov_U32_Array((DByte)(borrow ^ 1u), r, u, a, 8);
    DSecureZero(u, sizeof(u));
}

static DVoid mod_n_add(FE r, const FE a, const FE b)
{
    DUInt32 t[8], u[8];
    DUInt64 carry = 0;
    for (DInt32 i = 0; i < 8; i++)
    {
        DUInt64 s = (DUInt64)a[i] + b[i] + carry;
        t[i] = (DUInt32)s;
        carry = s >> 32;
    }
    DUInt32 borrow = limb8_sub_borrow(u, t, K1_N);
    DECCConstTime::CMov_U32_Array((DByte)((DUInt32)carry | (borrow ^ 1u)), r, u, t, 8);
    DSecureZero(t, sizeof(t));
    DSecureZero(u, sizeof(u));
}

// out = in[0..8) + in[8..16)·(2^256 - n), 16 个字; in 与 out 不重叠。循环界固定, 与数值无关。
static DVoid mod_n_fold(DUInt32 out[16], const DUInt32 in[16])
{
    for (DInt32 i = 0; i < 16; i++)
        out[i] = (i < 8) ? in[i] : 0u;
    for (DInt32 i = 0; i < 8; i++)
    {
        DUInt64 carry = 0;
        for (DInt32 j = 0; j < 5; j++)
        {
            DUInt64 t = (DUInt64)in[8 + i] * K1_NC[j] + out[i + j] + carry;
            out[i + j] = (DUInt32)t;
            carry = t >> 32;
        }
        for (DInt32 m = i + 5; m < 16; m++)
        {
            DUInt64 t = (DUInt64)out[m] + carry;
            out[m] = (DUInt32)t;
            carry = t >> 32;
        }
    }
}

// r = c mod n (c: 512 位)。2^256 ≡ 2^256 - n (mod n), 每折一次高半截缩到原来的 129/256:
//   c < 2^512 → < 2^386 → < 2^260 → < 2^256 + 2^133 → 第四次后 < 2^256 (高位为 1 时低位 < 2^133, 加 2^256 - n 不再进位),
// 再至多减一次 n (2^256 < 2n)。
static DVoid mod_n_reduce_wide(FE r, const DUInt32 c[16])
{
    DUInt32 a[16], b[16];
    mod_n_fold(a, c);
    mod_n_fold(b, a);
    mod_n_fold(a, b);
    mod_n_fold(b, a);
    sc_reduce_once(r, b);
    DSecureZero(a, sizeof(a));
    DSecureZero(b, sizeof(b));
}

static DVoid mod_n_reduce_256(FE r, const FE a)
{
    sc_reduce_once(r, a);
}

static DVoid mod_n_mul(FE r, const FE a, const FE b)
{
    DUInt32 c[16];
    fe_mul_wide(c, a, b);
    mod_n_reduce_wide(r, c);
    DSecureZero(c, sizeof(c));
}

// Fermat: a^(n-2) mod n (指数公开)
// n - 2 = FFFFFFFF...FFFFFFFE BAAEDCE6 AF48A03B BFD25E8C D036413F
static DVoid mod_n_inv(FE r, const FE a)
{
    static const DUInt32 NM2[8] = { 0xD036413Fu, 0xBFD25E8Cu, 0xAF48A03Bu, 0xBAAEDCE6u,
                                    0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu };
    FE result, base;
    fe_set_one(result);
    fe_copy(base, a);
    for (DInt32 limb = 0; limb < 8; limb++)
    {
        DUInt32 e = NM2[limb];
        for (DInt32 b = 0; b < 32; b++)
        {
            if (e & 1) mod_n_mul(result, result, base);
            mod_n_mul(base, base, base);
            e >>= 1;
        }
    }
    fe_copy(r, result);
    DSecureZero(result, sizeof(result));
    DSecureZero(base, sizeof(base));
}

// r = odd ? n - a : a (常数时间; a < n)。BIP-340 按 y 的奇偶取负。
static DVoid mod_n_cond_negate(FE r, const FE a, DUInt32 odd)
{
    FE na;
    limb8_sub_borrow(na, K1_N, a);
    DECCConstTime::CMov_U32_Array((DByte)odd, r, na, a, 8);
    DSecureZero(na, sizeof(na));
}

// ============================================================================
// BIP-340 helpers (Schnorr over secp256k1)
// ============================================================================

// Field square root: r = a^((p+1)/4) mod p; valid because secp256k1 p ≡ 3 mod 4.
// (p+1)/4 = 2^254 - 2^30 - 244
//        = 0x3FFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF BFFFFF0C
static DVoid fe_sqrt(FE r, const FE a)
{
    static const DUInt32 EXP[8] = { 0xBFFFFF0Cu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu,
                                    0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x3FFFFFFFu };
    FE result, base;
    fe_set_one(result);
    fe_copy(base, a);
    for (DInt32 limb = 0; limb < 8; limb++)
    {
        DUInt32 e = EXP[limb];
        for (DInt32 b = 0; b < 32; b++)
        {
            if (e & 1) fe_mul(result, result, base);
            fe_sqr(base, base);
            e >>= 1;
        }
    }
    fe_copy(r, result);
    DSecureZero(result, sizeof(result));
    DSecureZero(base, sizeof(base));
}

static DBool fe_is_odd(const FE a)
{
    return (a[0] & 1u) != 0;
}

// Portable big-endian SHA-256 serialization (undo DDigest::sha256_hash Swap32 word pre-swap).
static DVoid sha256_be(const DByte* msg, DInt32 msgLen, DByte out[32])
{
    DUInt32 h[8];
    DDigest::sha256_hash((DByte*)msg, msgLen, h);
    for (DInt32 w = 0; w < 8; w++)
        DByteOrder::StoreBE32(out + w * 4, DByteOrder::Swap32(h[w]));
    DSecureZero(h, sizeof(h));
}

// BIP-340 tagged_hash(tag, x) = SHA256(SHA256(tag) || SHA256(tag) || x)
// Out is 32-byte big-endian. Uses streaming SHA-256 so arbitrary xLen is supported without truncation.
static DVoid tagged_hash(const DChar* tag, const DByte* x, DInt32 xLen, DByte out[32])
{
    if (out == NULL) return;
    if (tag == NULL || xLen < 0 || (x == NULL && xLen > 0))
    {
        DStdLib::memset(out, 0, 32);
        return;
    }
    DInt32 tagLen = 0;
    while (tag[tagLen])
        tagLen++;
    DByte tagHash[32];
    sha256_be((const DByte*)tag, tagLen, tagHash);

    DDigest_ctx ctx;
    DDigest::new_sha256_digest(&ctx);
    DDigest::update_digest(&ctx, tagHash, 32);
    DDigest::update_digest(&ctx, tagHash, 32);
    if (xLen > 0)
    {
        DDigest::update_digest(&ctx, x, xLen);
    }
    DDigest::finalize_digest(&ctx);
    DDigest::extract_digest_bytes(&ctx, out, 32);
    DDigest::Cleanup(&ctx);
    DSecureZero(tagHash, sizeof(tagHash));
}

// lift_x per BIP-340 §3.2: given 32-byte x, compute (x, y) on curve with y even.
// Returns false if x not in field or x not on curve.
static DBool lift_x(FE outX, FE outY, const DByte x_be[32])
{
    fe_from_be32(outX, x_be);
    if (fe_cmp(outX, K1_P) >= 0) return false;
    // c = x^3 + 7 mod p
    FE c, x2;
    fe_sqr(x2, outX);
    fe_mul(c, x2, outX);
    fe_add(c, c, K1_B);
    // y = c^((p+1)/4)
    FE y;
    fe_sqrt(y, c);
    // Verify y^2 == c
    FE y2;
    fe_sqr(y2, y);
    if (!fe_eq(y2, c)) return false;
    // y 取偶: 奇数时换成 p - y。只涉及公开数据, 但 SchnorrSign 末尾的自验会走到这里, 分支方向又随私钥变 ——
    // 做成掩码选择, 签名路径的执行轨迹就与私钥无关 (dream_test --ctime-k1 查的就是这个)
    FE ny;
    fe_sub(ny, K1_P, y);
    DECCConstTime::CMov_U32_Array((DByte)(y[0] & 1u), outY, ny, y, 8);
    return true;
}

static DBool load_and_validate_pubkey(const DByte pk[64], FE Qx, FE Qy) noexcept
{
    if (pk == NULL) return false;
    fe_from_be32(Qx, pk);
    fe_from_be32(Qy, pk + 32);
    if (fe_cmp(Qx, K1_P) >= 0 || fe_cmp(Qy, K1_P) >= 0) return false;
    return point_on_curve(Qx, Qy);
}

static DBool schnorr_verify_core(const DByte pkXOnly[32], const DByte msg[32], const DByte sig[64],
                                 DBool constantTimeTrace) noexcept
{
    if (pkXOnly == NULL || msg == NULL || sig == NULL) return false;
    FE Px, Py;
    if (!lift_x(Px, Py, pkXOnly)) return false;

    FE r;
    fe_from_be32(r, sig);
    if (fe_cmp(r, K1_P) >= 0) return false;

    FE s;
    fe_from_be32(s, sig + 32);
    if (limb8_cmp(s, K1_N) >= 0) return false;

    DByte chal_buf[96];
    DMemCopy(chal_buf, 32, sig, 32);
    DMemCopy(chal_buf + 32, 32, pkXOnly, 32);
    DMemCopy(chal_buf + 64, 32, msg, 32);
    DByte e_bytes[32];
    tagged_hash("BIP0340/challenge", chal_buf, 96, e_bytes);
    FE e_fe, e;
    fe_from_be32(e_fe, e_bytes);
    mod_n_reduce_256(e, e_fe);

    // R = s*G + e*(-P), where -P = (Px, p - Py) (Py is non-zero on y^2 = x^3 + 7 since -7 is non-QR or y != 0;
    // use fe_sub(negPy, zero, Py) so Py == 0 maps to 0 mod p safely).
    FE zero, negPy;
    fe_set_zero(zero);
    fe_sub(negPy, zero, Py);

    Pt R;
    if (constantTimeTrace)
        pt_double_scalar_mul_ct(&R, s, e, Px, negPy);
    else
        pt_double_scalar_mul_vartime(&R, s, e, Px, negPy);

    FE Rx, Ry;
    if (!pt_to_affine(Rx, Ry, &R)) return false;
    if (fe_is_odd(Ry)) return false;
    return fe_eq(Rx, r);
}

}  // namespace

DBool DECP256K1::KeyGen(DByte sk[32], DByte pk[64])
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

DBool DECP256K1::IsValidPublicKey(const DByte pk[64])
{
    FE Qx, Qy;
    return load_and_validate_pubkey(pk, Qx, Qy);
}

DBool DECP256K1::DerivePublicKey(const DByte sk[32], DByte pk[64])
{
    if (pk == NULL) return false;
    if (sk == NULL)
    {
        DSecureZero(pk, 64);
        return false;
    }
    FE d;
    fe_from_be32(d, sk);
    if (!scalar_in_range(d))
    {
        DSecureZero(d, sizeof(d));
        DSecureZero(pk, 64);
        return false;
    }
    Pt R;
    pt_scalar_mul(&R, d, K1_GX, K1_GY);
    FE x, y;
    DBool ok = pt_to_affine(x, y, &R);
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

DBool DECP256K1::ECDH(const DByte sk[32], const DByte peerPk[64], DByte shared[32])
{
    if (shared == NULL) return false;
    if (sk == NULL || peerPk == NULL)
    {
        DSecureZero(shared, 32);
        return false;
    }
    FE d;
    fe_from_be32(d, sk);
    if (!scalar_in_range(d))
    {
        DSecureZero(d, sizeof(d));
        DSecureZero(shared, 32);
        return false;
    }
    FE Qx, Qy;
    fe_from_be32(Qx, peerPk);
    fe_from_be32(Qy, peerPk + 32);
    if (fe_cmp(Qx, K1_P) >= 0 || fe_cmp(Qy, K1_P) >= 0)
    {
        DSecureZero(d, sizeof(d));
        DSecureZero(shared, 32);
        return false;
    }
    if (!point_on_curve(Qx, Qy))
    {
        DSecureZero(d, sizeof(d));
        DSecureZero(shared, 32);
        return false;
    }
    Pt R;
    pt_scalar_mul(&R, d, Qx, Qy);
    FE rx, ry;
    DBool ok = pt_to_affine(rx, ry, &R);
    if (ok)
    {
        fe_to_be32(shared, rx);
    }
    else
    {
        DSecureZero(shared, 32);
    }
    DSecureZero(d, sizeof(d));
    DSecureZero(&R, sizeof(R));
    DSecureZero(rx, sizeof(rx));
    DSecureZero(ry, sizeof(ry));
    return ok;
}

// 32-byte big-endian curve order n, exposed to RFC 6979.
static const DByte K1_N_BE[32] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                   0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48,
                                   0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41 };

// ECDSA 签名 (RFC 6979 确定性 nonce), s 归一到低半 (s ≤ (n-1)/2): (r, s) 与 (r, n-s) 都能验过, 只出低的那个 —— 同
// libsecp256k1 / 比特币 BIP-62 的 standardness / 以太坊 EIP-2, 杜绝签名可延展。recId 同 ECDSA_Recover 的约定:
// bit 0 = R.y 奇偶 (s 取负时 R 换成 -R, 奇偶跟着翻), bit 1 = R.x ≥ n (r 由 R.x mod n 截来, 概率约 2^-128)。
// 常数时间: 低 S 的比较与取负、recId 都是掩码运算, 不按 s / R 分支。
static DBool ecdsa_sign_impl(const DByte sk[32], const DByte msgHash[32], DBool hedged, DByte sig[64], DByte* recId)
{
    if (sig == NULL) return false;
    if (recId) *recId = 0;
    if (sk == NULL || msgHash == NULL)
    {
        DSecureZero(sig, 64);
        return false;
    }
    FE d, e, e_red;
    fe_from_be32(d, sk);
    if (!scalar_in_range(d))
    {
        DSecureZero(d, sizeof(d));
        DSecureZero(sig, 64);
        return false;
    }
    fe_from_be32(e, msgHash);
    mod_n_reduce_256(e_red, e);
    DSecureZero(e, sizeof(e));

    DByte hedgeSeed[32] = { 0 };
    if (hedged && !DCSPRNG::GetBytes(hedgeSeed, 32))
    {
        DSecureZero(d, sizeof(d));
        DSecureZero(e_red, sizeof(e_red));
        DSecureZero(sig, 64);
        return false;
    }

    DBool ok = false;
    DByte k_be[32];
    FE k;
    for (DInt32 attempt = 0; attempt < 32; attempt++)
    {
        DBool kOk = false;
        if (!hedged && attempt == 0)
        {
            kOk = DRFC6979::DeriveK(DHMACDRBG::Hash_SHA256, K1_N_BE, 32, sk, 32, msgHash, 32, k_be);
        }
        else
        {
            DByte pers[36];
            if (hedged)
            {
                DMemCopy(pers, 32, hedgeSeed, 32);
                DByteOrder::StoreBE32(pers + 32, (DUInt32)attempt);
                kOk = DRFC6979::GenerateK_Hedged(DHMACDRBG::Hash_SHA256, K1_N_BE, 32, sk, 32, msgHash, 32, pers,
                                                 (attempt == 0) ? 32 : 36, k_be);
            }
            else
            {
                DByteOrder::StoreBE32(pers, (DUInt32)attempt);
                kOk =
                    DRFC6979::GenerateK_Hedged(DHMACDRBG::Hash_SHA256, K1_N_BE, 32, sk, 32, msgHash, 32, pers, 4, k_be);
            }
            DSecureZero(pers, sizeof(pers));
        }
        if (!kOk) break;

        fe_from_be32(k, k_be);
        if (!scalar_in_range(k)) continue;

        Pt R;
        pt_scalar_mul(&R, k, K1_GX, K1_GY);
        FE Rx, Ry;
        if (!pt_to_affine(Rx, Ry, &R))
        {
            DSecureZero(&R, sizeof(R));
            continue;
        }

        FE r, tmp;
        mod_n_reduce_256(r, Rx);
        if (fe_is_zero(r))
        {
            DSecureZero(&R, sizeof(R));
            DSecureZero(Rx, sizeof(Rx));
            DSecureZero(Ry, sizeof(Ry));
            DSecureZero(r, sizeof(r));
            continue;
        }
        const DUInt32 xGeN = limb8_sub_borrow(tmp, Rx, K1_N) ^ 1u;
        const DUInt32 yOdd = Ry[0] & 1u;

        FE rd, e_plus_rd, k_inv, s;
        mod_n_mul(rd, r, d);
        mod_n_add(e_plus_rd, e_red, rd);
        mod_n_inv(k_inv, k);
        mod_n_mul(s, k_inv, e_plus_rd);
        DSecureZero(k_inv, sizeof(k_inv));
        DSecureZero(rd, sizeof(rd));
        DSecureZero(e_plus_rd, sizeof(e_plus_rd));

        if (!fe_is_zero(s))
        {
            const DUInt32 high = limb8_sub_borrow(tmp, K1_N_HALF, s);
            mod_n_cond_negate(s, s, high);

            fe_to_be32(sig, r);
            fe_to_be32(sig + 32, s);
            if (recId) *recId = (DByte)((yOdd ^ high) | (xGeN << 1));
            ok = true;
        }

        DSecureZero(&R, sizeof(R));
        DSecureZero(Rx, sizeof(Rx));
        DSecureZero(Ry, sizeof(Ry));
        DSecureZero(r, sizeof(r));
        DSecureZero(tmp, sizeof(tmp));
        DSecureZero(s, sizeof(s));
        if (ok) break;
    }

    DSecureZero(hedgeSeed, sizeof(hedgeSeed));
    DSecureZero(k_be, sizeof(k_be));
    DSecureZero(k, sizeof(k));
    DSecureZero(d, sizeof(d));
    DSecureZero(e_red, sizeof(e_red));
    if (!ok) DSecureZero(sig, 64);
    return ok;
}

DBool DECP256K1::ECDSA_Sign(const DByte sk[32], const DByte msgHash[32], DByte sig[64])
{
    return ecdsa_sign_impl(sk, msgHash, false, sig, NULL);
}

DBool DECP256K1::ECDSA_SignRecoverable(const DByte sk[32], const DByte msgHash[32], DByte sig[64], DByte* recoveryId)
{
    return ecdsa_sign_impl(sk, msgHash, false, sig, recoveryId);
}

DBool DECP256K1::ECDSA_SignHedged(const DByte sk[32], const DByte msgHash[32], DByte sig[64])
{
    return ecdsa_sign_impl(sk, msgHash, true, sig, NULL);
}

DBool DECP256K1::ECDSA_SignRecoverableHedged(const DByte sk[32], const DByte msgHash[32], DByte sig[64],
                                             DByte* recoveryId)
{
    return ecdsa_sign_impl(sk, msgHash, true, sig, recoveryId);
}

DBool DECP256K1::ECDSA_Verify(const DByte pk[64], const DByte msgHash[32], const DByte sig[64])
{
    if (pk == NULL || msgHash == NULL || sig == NULL) return false;
    FE r, s;
    fe_from_be32(r, sig);
    fe_from_be32(s, sig + 32);
    if (fe_is_zero(r) || fe_is_zero(s)) return false;
    if (limb8_cmp(r, K1_N) >= 0) return false;
    if (limb8_cmp(s, K1_N) >= 0) return false;

    FE Qx, Qy;
    if (!load_and_validate_pubkey(pk, Qx, Qy)) return false;

    FE e, e_red;
    fe_from_be32(e, msgHash);
    mod_n_reduce_256(e_red, e);

    FE w, u1, u2;
    mod_n_inv(w, s);
    mod_n_mul(u1, e_red, w);
    mod_n_mul(u2, r, w);

    Pt Rsum;
    pt_double_scalar_mul_vartime(&Rsum, u1, u2, Qx, Qy);

    FE Rx, Ry;
    if (!pt_to_affine(Rx, Ry, &Rsum)) return false;
    FE r_check;
    mod_n_reduce_256(r_check, Rx);
    return fe_eq(r_check, r);
}

DBool DECP256K1::ECDSA_VerifyLowS(const DByte pk[64], const DByte msgHash[32], const DByte sig[64])
{
    if (sig == NULL) return false;
    FE s;
    fe_from_be32(s, sig + 32);
    if (fe_is_zero(s) || limb8_cmp(s, K1_N_HALF) > 0) return false;
    return ECDSA_Verify(pk, msgHash, sig);
}

// ============================================================================
// BIP-340 Schnorr Sign / Verify
// ============================================================================

DBool DECP256K1::SchnorrXOnlyPubKey(const DByte sk[32], DByte pkXOnly[32])
{
    if (pkXOnly == NULL) return false;
    if (sk == NULL)
    {
        DSecureZero(pkXOnly, 32);
        return false;
    }
    FE d;
    fe_from_be32(d, sk);
    if (!scalar_in_range(d))
    {
        DSecureZero(d, sizeof(d));
        DSecureZero(pkXOnly, 32);
        return false;
    }
    Pt P;
    pt_scalar_mul(&P, d, K1_GX, K1_GY);
    FE Px, Py;
    DBool ok = pt_to_affine(Px, Py, &P);
    if (ok)
    {
        fe_to_be32(pkXOnly, Px);
    }
    else
    {
        DSecureZero(pkXOnly, 32);
    }
    DSecureZero(d, sizeof(d));
    DSecureZero(&P, sizeof(P));
    DSecureZero(Px, sizeof(Px));
    DSecureZero(Py, sizeof(Py));
    return ok;
}

DBool DECP256K1::SchnorrSign(const DByte sk[32], const DByte msg[32], const DByte aux[32], DByte sig[64])
{
    if (sig == NULL) return false;
    if (sk == NULL || msg == NULL || aux == NULL)
    {
        DSecureZero(sig, 64);
        return false;
    }
    FE d_input;
    fe_from_be32(d_input, sk);
    if (!scalar_in_range(d_input))
    {
        DSecureZero(d_input, sizeof(d_input));
        DSecureZero(sig, 64);
        return false;
    }

    // P = d_input * G; if P.y odd, d = n - d_input
    Pt P;
    pt_scalar_mul(&P, d_input, K1_GX, K1_GY);
    FE Px, Py;
    if (!pt_to_affine(Px, Py, &P))
    {
        DSecureZero(d_input, sizeof(d_input));
        DSecureZero(&P, sizeof(P));
        DSecureZero(sig, 64);
        return false;
    }

    FE d;
    mod_n_cond_negate(d, d_input, Py[0] & 1u);

    DByte d_be[32];
    fe_to_be32(d_be, d);
    DByte Px_be[32];
    fe_to_be32(Px_be, Px);

    // t = d_be XOR tagged_hash("BIP0340/aux", aux)
    DByte aux_hash[32];
    tagged_hash("BIP0340/aux", aux, 32, aux_hash);
    DByte t[32];
    for (DInt32 i = 0; i < 32; i++)
        t[i] = d_be[i] ^ aux_hash[i];

    // rand = tagged_hash("BIP0340/nonce", t || Px || msg)
    DByte nonce_buf[96];
    for (DInt32 i = 0; i < 32; i++)
        nonce_buf[i] = t[i];
    for (DInt32 i = 0; i < 32; i++)
        nonce_buf[32 + i] = Px_be[i];
    for (DInt32 i = 0; i < 32; i++)
        nonce_buf[64 + i] = msg[i];
    DByte rand[32];
    tagged_hash("BIP0340/nonce", nonce_buf, 96, rand);

    // k' = int(rand) mod n; reject if 0
    FE k_prime, rand_fe;
    fe_from_be32(rand_fe, rand);
    mod_n_reduce_256(k_prime, rand_fe);
    if (fe_is_zero(k_prime))
    {
        DSecureZero(d_input, sizeof(d_input));
        DSecureZero(d, sizeof(d));
        DSecureZero(d_be, sizeof(d_be));
        DSecureZero(aux_hash, sizeof(aux_hash));
        DSecureZero(t, sizeof(t));
        DSecureZero(nonce_buf, sizeof(nonce_buf));
        DSecureZero(rand, sizeof(rand));
        DSecureZero(&rand_fe, sizeof(rand_fe));
        DSecureZero(k_prime, sizeof(k_prime));
        DSecureZero(&P, sizeof(P));
        DSecureZero(Px, sizeof(Px));
        DSecureZero(Py, sizeof(Py));
        DSecureZero(Px_be, sizeof(Px_be));
        DSecureZero(sig, 64);
        return false;
    }

    // R = k' * G; if R.y odd, k = n - k'
    Pt R;
    pt_scalar_mul(&R, k_prime, K1_GX, K1_GY);
    FE Rx, Ry;
    if (!pt_to_affine(Rx, Ry, &R))
    {
        DSecureZero(d_input, sizeof(d_input));
        DSecureZero(d, sizeof(d));
        DSecureZero(d_be, sizeof(d_be));
        DSecureZero(aux_hash, sizeof(aux_hash));
        DSecureZero(t, sizeof(t));
        DSecureZero(nonce_buf, sizeof(nonce_buf));
        DSecureZero(rand, sizeof(rand));
        DSecureZero(&rand_fe, sizeof(rand_fe));
        DSecureZero(k_prime, sizeof(k_prime));
        DSecureZero(&P, sizeof(P));
        DSecureZero(Px, sizeof(Px));
        DSecureZero(Py, sizeof(Py));
        DSecureZero(Px_be, sizeof(Px_be));
        DSecureZero(&R, sizeof(R));
        DSecureZero(Rx, sizeof(Rx));
        DSecureZero(Ry, sizeof(Ry));
        DSecureZero(sig, 64);
        return false;
    }

    FE k;
    mod_n_cond_negate(k, k_prime, Ry[0] & 1u);

    // e = tagged_hash("BIP0340/challenge", Rx || Px || msg) mod n
    DByte Rx_be[32];
    fe_to_be32(Rx_be, Rx);
    DByte chal_buf[96];
    for (DInt32 i = 0; i < 32; i++)
        chal_buf[i] = Rx_be[i];
    for (DInt32 i = 0; i < 32; i++)
        chal_buf[32 + i] = Px_be[i];
    for (DInt32 i = 0; i < 32; i++)
        chal_buf[64 + i] = msg[i];
    DByte e_bytes[32];
    tagged_hash("BIP0340/challenge", chal_buf, 96, e_bytes);
    DSecureZero(chal_buf, sizeof(chal_buf));
    FE e_fe, e;
    fe_from_be32(e_fe, e_bytes);
    DSecureZero(e_bytes, sizeof(e_bytes));
    mod_n_reduce_256(e, e_fe);
    DSecureZero(e_fe, sizeof(e_fe));

    // s = (k + e*d) mod n
    FE ed, s;
    mod_n_mul(ed, e, d);
    DSecureZero(e, sizeof(e));
    mod_n_add(s, k, ed);

    // sig = Rx || s
    for (DInt32 i = 0; i < 32; i++)
        sig[i] = Rx_be[i];
    DSecureZero(Rx_be, sizeof(Rx_be));
    fe_to_be32(sig + 32, s);

    DSecureZero(d_input, sizeof(d_input));
    DSecureZero(d, sizeof(d));
    DSecureZero(d_be, sizeof(d_be));
    DSecureZero(aux_hash, sizeof(aux_hash));
    DSecureZero(t, sizeof(t));
    DSecureZero(nonce_buf, sizeof(nonce_buf));
    DSecureZero(rand, sizeof(rand));
    DSecureZero(&rand_fe, sizeof(rand_fe));
    DSecureZero(k_prime, sizeof(k_prime));
    DSecureZero(k, sizeof(k));
    DSecureZero(&ed, sizeof(ed));
    DSecureZero(&s, sizeof(s));
    DSecureZero(&P, sizeof(P));
    DSecureZero(Px, sizeof(Px));
    DSecureZero(Py, sizeof(Py));
    DSecureZero(&R, sizeof(R));
    DSecureZero(Rx, sizeof(Rx));
    DSecureZero(Ry, sizeof(Ry));

    // Self-check (BIP-340 recommends sign-then-verify to catch fault attacks; constant-time Shamir preserves --ctime-k1)
    DBool ok = schnorr_verify_core(Px_be, msg, sig, true);
    DSecureZero(Px_be, sizeof(Px_be));
    if (!ok)
    {
        DSecureZero(sig, 64);
    }
    return ok;
}

DBool DECP256K1::SchnorrVerify(const DByte pkXOnly[32], const DByte msg[32], const DByte sig[64])
{
    return schnorr_verify_core(pkXOnly, msg, sig, false);
}

DVoid DECP256K1::TaggedHash(const DChar* tag, const DByte* x, DInt32 xLen, DByte out[32])
{
    tagged_hash(tag, x, xLen, out);
}

// ============================================================================
// BIP-32 CKD-pub primitives — point ops + compressed pubkey serialization
// ============================================================================

DBool DECP256K1::PointAddScalarG(const DByte k_be[32], const DByte P_be[64], DByte Q_be[64])
{
    if (Q_be == NULL) return false;
    if (k_be == NULL || P_be == NULL)
    {
        DSecureZero(Q_be, 64);
        return false;
    }
    // 1. 解析 + 验证 scalar k ∈ [1, n-1]
    FE k;
    fe_from_be32(k, k_be);
    if (!scalar_in_range(k))
    {
        DSecureZero(k, sizeof(k));
        DSecureZero(Q_be, 64);
        return false;
    }

    // 2. 解析 + 验证 P ∈ E (X, Y < p, point on curve)
    FE Px, Py;
    fe_from_be32(Px, P_be);
    fe_from_be32(Py, P_be + 32);
    if (fe_cmp(Px, K1_P) >= 0 || fe_cmp(Py, K1_P) >= 0 || !point_on_curve(Px, Py))
    {
        DSecureZero(k, sizeof(k));
        DSecureZero(Q_be, 64);
        return false;
    }

    // 3. Q = k·G + P (完备加法: k·G == P 时即倍点, k·G == -P 时得无穷远点)
    Pt R, Pp, Q;
    pt_scalar_mul(&R, k, K1_GX, K1_GY);
    pt_set_affine(&Pp, Px, Py);
    pt_add(&Q, &R, &Pp);

    // 4. 输出 affine (X, Y); 无穷远点 (即 k·G == -P, 极小概率) 返回 false
    FE Qx, Qy;
    DBool ok = pt_to_affine(Qx, Qy, &Q);
    if (ok)
    {
        fe_to_be32(Q_be, Qx);
        fe_to_be32(Q_be + 32, Qy);
    }
    else
    {
        DSecureZero(Q_be, 64);
    }
    DSecureZero(k, sizeof(k));
    DSecureZero(&R, sizeof(R));
    DSecureZero(&Pp, sizeof(Pp));
    DSecureZero(&Q, sizeof(Q));
    DSecureZero(Qx, sizeof(Qx));
    DSecureZero(Qy, sizeof(Qy));
    return ok;
}

DBool DECP256K1::TryCompressPubKey(const DByte P_be[64], DByte out33[33])
{
    if (out33 == NULL) return false;
    FE Qx, Qy;
    if (!load_and_validate_pubkey(P_be, Qx, Qy))
    {
        DSecureZero(out33, 33);
        return false;
    }
    DByte xCopy[32];
    DMemCopy(xCopy, 32, P_be, 32);
    const DByte prefix = (DByte)((P_be[63] & 1u) ? 0x03u : 0x02u);
    out33[0] = prefix;
    DMemCopy(out33 + 1, 32, xCopy, 32);
    return true;
}

DBool DECP256K1::CompressPublicKey(const DByte P_be[64], DByte out33[33])
{
    return TryCompressPubKey(P_be, out33);
}

DVoid DECP256K1::CompressPubKey(const DByte P_be[64], DByte out33[33])
{
    (DVoid) TryCompressPubKey(P_be, out33);
}

DBool DECP256K1::DecompressPublicKey(const DByte in33[33], DByte P_be[64])
{
    return DecompressPubKey(in33, P_be);
}

DBool DECP256K1::EncodeSEC1Uncompressed(const DByte P_be[64], DByte out65[65])
{
    if (out65 == NULL) return false;
    FE Qx, Qy;
    if (!load_and_validate_pubkey(P_be, Qx, Qy))
    {
        DSecureZero(out65, 65);
        return false;
    }
    DByte tmp[64];
    DMemCopy(tmp, 64, P_be, 64);
    out65[0] = 0x04u;
    DMemCopy(out65 + 1, 64, tmp, 64);
    return true;
}

DBool DECP256K1::ParseSEC1PublicKey(const DByte* sec1, DInt32 sec1Len, DByte P_be[64])
{
    if (P_be == NULL) return false;
    if (sec1 == NULL)
    {
        DSecureZero(P_be, 64);
        return false;
    }
    if (sec1Len == 65 && sec1[0] == 0x04u)
    {
        DByte tmp[64];
        DMemCopy(tmp, 64, sec1 + 1, 64);
        FE Qx, Qy;
        if (!load_and_validate_pubkey(tmp, Qx, Qy))
        {
            DSecureZero(P_be, 64);
            return false;
        }
        DMemCopy(P_be, 64, tmp, 64);
        return true;
    }
    if (sec1Len == 33 && (sec1[0] == 0x02u || sec1[0] == 0x03u)) return DecompressPubKey(sec1, P_be);

    DSecureZero(P_be, 64);
    return false;
}

DBool DECP256K1::ECDSA_Recover(const DByte msgHash[32], const DByte sig[64], DByte recoveryId, DByte pk[64])
{
    if (pk == NULL) return false;
    if (msgHash == NULL || sig == NULL || recoveryId > 3)
    {
        DSecureZero(pk, 64);
        return false;
    }

    // 1. 解析 r, s, 范围检查
    FE r, s;
    fe_from_be32(r, sig);
    fe_from_be32(s, sig + 32);
    if (fe_is_zero(r) || fe_is_zero(s) || limb8_cmp(r, K1_N) >= 0 || limb8_cmp(s, K1_N) >= 0)
    {
        DSecureZero(pk, 64);
        return false;
    }

    // 2. 构造 R.x: 默认 = r; bit 1 set 时 += n (rare, secp256k1 几乎没 case)
    FE Rx;
    fe_copy(Rx, r);
    if (recoveryId & 2)
    {
        // Rx = r + n. 需要保证结果 < p (否则 R.x 超出 field, 不存在).
        // 简单加法 (r < n, n < p, 所以 r + n < 2*n < 2*p — 用 256-bit add).
        DUInt64 carry = 0;
        for (DInt32 i = 0; i < 8; i++)
        {
            DUInt64 sum = (DUInt64)Rx[i] + K1_N[i] + carry;
            Rx[i] = (DUInt32)sum;
            carry = sum >> 32;
        }
        // 若 carry 或 Rx >= p, 则无效
        if (carry || fe_cmp(Rx, K1_P) >= 0)
        {
            DSecureZero(pk, 64);
            return false;
        }
    }

    // 3. R.y² = R.x³ + 7 mod p
    FE x2, c;
    fe_sqr(x2, Rx);
    fe_mul(c, x2, Rx);
    fe_add(c, c, K1_B);

    // 4. R.y = sqrt(c); 验证 R.y² == c
    FE Ry;
    fe_sqrt(Ry, c);
    FE y2chk;
    fe_sqr(y2chk, Ry);
    if (!fe_eq(y2chk, c))
    {
        DSecureZero(pk, 64);
        return false;  // c 非 QR ⇒ R.x 不在曲线
    }

    // 5. 按 recoveryId bit 0 选 Y parity
    DBool need_odd = (recoveryId & 1) != 0;
    DBool y_is_odd = fe_is_odd(Ry);
    if (y_is_odd != need_odd)
    {
        FE neg_y;
        fe_sub(neg_y, K1_P, Ry);
        fe_copy(Ry, neg_y);
    }

    // 6. e = msgHash mod n; n_minus_e = (n - e) mod n
    FE e_raw, e;
    fe_from_be32(e_raw, msgHash);
    mod_n_reduce_256(e, e_raw);

    FE n_minus_e;
    if (fe_is_zero(e))
    {
        fe_set_zero(n_minus_e);
    }
    else
    {
        // n - e (e < n 已由 reduce 保证)
        limb8_sub_borrow(n_minus_e, K1_N, e);
    }

    // 7. r_inv = r^-1 mod n
    FE r_inv;
    mod_n_inv(r_inv, r);

    // 8. u1 = (-e) * r^-1 mod n;  u2 = s * r^-1 mod n
    FE u1, u2;
    mod_n_mul(u1, n_minus_e, r_inv);
    mod_n_mul(u2, s, r_inv);

    // 9. Q = u1 * G + u2 * R
    Pt Q;
    pt_double_scalar_mul_vartime(&Q, u1, u2, Rx, Ry);

    // 10. 输出 affine (X, Y); Q 是无穷远点 (极小概率) 返回 false
    FE Qx, Qy;
    if (!pt_to_affine(Qx, Qy, &Q))
    {
        DSecureZero(pk, 64);
        return false;
    }
    fe_to_be32(pk, Qx);
    fe_to_be32(pk + 32, Qy);
    return true;
}

DBool DECP256K1::DecompressPubKey(const DByte in33[33], DByte P_be[64])
{
    if (P_be == NULL) return false;
    if (in33 == NULL)
    {
        DSecureZero(P_be, 64);
        return false;
    }
    DByte prefix = in33[0];
    if (prefix != 0x02 && prefix != 0x03)
    {
        DSecureZero(P_be, 64);
        return false;
    }

    // 1. 解析 X, 验证 X < p
    FE x;
    fe_from_be32(x, in33 + 1);
    if (fe_cmp(x, K1_P) >= 0)
    {
        DSecureZero(P_be, 64);
        return false;
    }

    // 2. 计算 c = X³ + 7 mod p
    FE c, x2;
    fe_sqr(x2, x);
    fe_mul(c, x2, x);
    fe_add(c, c, K1_B);

    // 3. y = sqrt(c) via fe_sqrt; 验证 y² == c (即 c 是 QR / X 在曲线上)
    FE y;
    fe_sqrt(y, c);
    FE y2;
    fe_sqr(y2, y);
    if (!fe_eq(y2, c))
    {
        DSecureZero(P_be, 64);
        return false;
    }

    // 4. 按 prefix 选 Y 的 parity
    DBool y_is_odd = fe_is_odd(y);
    DBool need_odd = (prefix == 0x03);
    if (y_is_odd != need_odd)
    {
        FE neg_y;
        fe_sub(neg_y, K1_P, y);
        fe_copy(y, neg_y);
    }

    // 5. 输出 (X, Y)
    for (DInt32 i = 0; i < 32; i++)
        P_be[i] = in33[1 + i];
    fe_to_be32(P_be + 32, y);
    return true;
}

DBuffer DECP256K1::DerivePublicKey(const DBuffer& sk)
{
    if (sk.GetSize() != DECP256K1_KEY_SIZE) return DBuffer();
    DBuffer pk((DUInt32)DECP256K1_PUBKEY_SIZE);
    if (pk.GetSize() != (DUInt32)DECP256K1_PUBKEY_SIZE) return DBuffer();
    if (!DerivePublicKey(sk.GetBuf(), pk.GetBuf()))
    {
        return DBuffer();
    }
    return pk;
}

DBuffer DECP256K1::ECDH(const DBuffer& sk, const DBuffer& peerPk)
{
    if (sk.GetSize() != DECP256K1_KEY_SIZE || peerPk.GetSize() != DECP256K1_PUBKEY_SIZE) return DBuffer();
    DBuffer shared((DUInt32)DECP256K1_KEY_SIZE);
    if (shared.GetSize() != (DUInt32)DECP256K1_KEY_SIZE) return DBuffer();
    if (!ECDH(sk.GetBuf(), peerPk.GetBuf(), shared.GetBuf()))
    {
        shared.SecureWipe();
        return DBuffer();
    }
    return shared;
}

DBuffer DECP256K1::ECDSA_Sign(const DBuffer& sk, const DBuffer& msgHash)
{
    if (sk.GetSize() != DECP256K1_KEY_SIZE || msgHash.GetSize() != DECP256K1_KEY_SIZE) return DBuffer();
    DBuffer sig((DUInt32)DECP256K1_SIG_SIZE);
    if (sig.GetSize() != (DUInt32)DECP256K1_SIG_SIZE) return DBuffer();
    if (!ECDSA_Sign(sk.GetBuf(), msgHash.GetBuf(), sig.GetBuf()))
    {
        return DBuffer();
    }
    return sig;
}

DBuffer DECP256K1::ECDSA_SignHedged(const DBuffer& sk, const DBuffer& msgHash)
{
    if (sk.GetSize() != DECP256K1_KEY_SIZE || msgHash.GetSize() != DECP256K1_KEY_SIZE) return DBuffer();
    DBuffer sig((DUInt32)DECP256K1_SIG_SIZE);
    if (sig.GetSize() != (DUInt32)DECP256K1_SIG_SIZE) return DBuffer();
    if (!ECDSA_SignHedged(sk.GetBuf(), msgHash.GetBuf(), sig.GetBuf()))
    {
        return DBuffer();
    }
    return sig;
}

DBool DECP256K1::ECDSA_Verify(const DBuffer& pk, const DBuffer& msgHash, const DBuffer& sig)
{
    if (pk.GetSize() != DECP256K1_PUBKEY_SIZE || msgHash.GetSize() != DECP256K1_KEY_SIZE ||
        sig.GetSize() != DECP256K1_SIG_SIZE)
    {
        return false;
    }
    return ECDSA_Verify(pk.GetBuf(), msgHash.GetBuf(), sig.GetBuf());
}

DBool DECP256K1::ECDSA_VerifyLowS(const DBuffer& pk, const DBuffer& msgHash, const DBuffer& sig)
{
    if (pk.GetSize() != DECP256K1_PUBKEY_SIZE || msgHash.GetSize() != DECP256K1_KEY_SIZE ||
        sig.GetSize() != DECP256K1_SIG_SIZE)
    {
        return false;
    }
    return ECDSA_VerifyLowS(pk.GetBuf(), msgHash.GetBuf(), sig.GetBuf());
}

DBuffer DECP256K1::SchnorrXOnlyPubKey(const DBuffer& sk)
{
    if (sk.GetSize() != DECP256K1_KEY_SIZE) return DBuffer();
    DBuffer pkX((DUInt32)DECP256K1_KEY_SIZE);
    if (pkX.GetSize() != (DUInt32)DECP256K1_KEY_SIZE) return DBuffer();
    if (!SchnorrXOnlyPubKey(sk.GetBuf(), pkX.GetBuf()))
    {
        return DBuffer();
    }
    return pkX;
}

DBuffer DECP256K1::SchnorrSign(const DBuffer& sk, const DBuffer& msg, const DBuffer& aux)
{
    if (sk.GetSize() != DECP256K1_KEY_SIZE || msg.GetSize() != DECP256K1_KEY_SIZE) return DBuffer();
    // Fail-closed if caller passes a non-empty aux buffer whose length is not 32 bytes
    if (aux.GetSize() != 0 && aux.GetSize() != DECP256K1_KEY_SIZE) return DBuffer();

    DByte auxBuf[DECP256K1_KEY_SIZE] = { 0 };
    if (aux.GetSize() == DECP256K1_KEY_SIZE)
    {
        DMemCopy(auxBuf, DECP256K1_KEY_SIZE, aux.GetBuf(), DECP256K1_KEY_SIZE);
    }
    DBuffer sig((DUInt32)DECP256K1_SIG_SIZE);
    if (sig.GetSize() != (DUInt32)DECP256K1_SIG_SIZE)
    {
        DSecureZero(auxBuf, sizeof(auxBuf));
        return DBuffer();
    }
    DBool ok = SchnorrSign(sk.GetBuf(), msg.GetBuf(), auxBuf, sig.GetBuf());
    DSecureZero(auxBuf, sizeof(auxBuf));
    if (!ok) return DBuffer();
    return sig;
}

DBool DECP256K1::SchnorrVerify(const DBuffer& pkXOnly, const DBuffer& msg, const DBuffer& sig)
{
    if (pkXOnly.GetSize() != DECP256K1_KEY_SIZE || msg.GetSize() != DECP256K1_KEY_SIZE ||
        sig.GetSize() != DECP256K1_SIG_SIZE)
    {
        return false;
    }
    return SchnorrVerify(pkXOnly.GetBuf(), msg.GetBuf(), sig.GetBuf());
}

DBuffer DECP256K1::PointAddScalarG(const DBuffer& k, const DBuffer& P)
{
    if (k.GetSize() != DECP256K1_KEY_SIZE || P.GetSize() != DECP256K1_PUBKEY_SIZE) return DBuffer();
    DBuffer Q((DUInt32)DECP256K1_PUBKEY_SIZE);
    if (Q.GetSize() != (DUInt32)DECP256K1_PUBKEY_SIZE) return DBuffer();
    if (!PointAddScalarG(k.GetBuf(), P.GetBuf(), Q.GetBuf()))
    {
        return DBuffer();
    }
    return Q;
}

DBuffer DECP256K1::CompressPubKey(const DBuffer& P)
{
    if (P.GetSize() != DECP256K1_PUBKEY_SIZE) return DBuffer();
    DBuffer out((DUInt32)33);
    if (out.GetSize() != 33) return DBuffer();
    if (!TryCompressPubKey(P.GetBuf(), out.GetBuf())) return DBuffer();
    return out;
}

DBuffer DECP256K1::DecompressPubKey(const DBuffer& in33)
{
    if (in33.GetSize() != 33) return DBuffer();
    DBuffer P((DUInt32)DECP256K1_PUBKEY_SIZE);
    if (P.GetSize() != (DUInt32)DECP256K1_PUBKEY_SIZE) return DBuffer();
    if (!DecompressPubKey(in33.GetBuf(), P.GetBuf()))
    {
        return DBuffer();
    }
    return P;
}

DBuffer DECP256K1::EncodeSEC1Uncompressed(const DBuffer& P)
{
    if (P.GetSize() != DECP256K1_PUBKEY_SIZE) return DBuffer();
    DBuffer out((DUInt32)DECP256K1_SEC1_UNCOMPRESSED_SIZE);
    if (out.GetSize() != DECP256K1_SEC1_UNCOMPRESSED_SIZE) return DBuffer();
    if (!EncodeSEC1Uncompressed(P.GetBuf(), out.GetBuf())) return DBuffer();
    return out;
}

DBuffer DECP256K1::ParseSEC1PublicKey(const DBuffer& sec1)
{
    DBuffer out((DUInt32)DECP256K1_PUBKEY_SIZE);
    if (out.GetSize() != DECP256K1_PUBKEY_SIZE) return DBuffer();
    if (!ParseSEC1PublicKey(sec1.GetBuf(), sec1.GetSize(), out.GetBuf())) return DBuffer();
    return out;
}

DBuffer DECP256K1::ECDSA_Recover(const DBuffer& msgHash, const DBuffer& sig, DByte recoveryId)
{
    if (msgHash.GetSize() != DECP256K1_KEY_SIZE || sig.GetSize() != DECP256K1_SIG_SIZE) return DBuffer();
    DBuffer pk((DUInt32)DECP256K1_PUBKEY_SIZE);
    if (pk.GetSize() != (DUInt32)DECP256K1_PUBKEY_SIZE) return DBuffer();
    if (!ECDSA_Recover(msgHash.GetBuf(), sig.GetBuf(), recoveryId, pk.GetBuf()))
    {
        return DBuffer();
    }
    return pk;
}
