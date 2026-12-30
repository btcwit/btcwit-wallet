//
//  DBtcMusig2.cpp —— 比特币 Taproot MuSig2 (BIP-327) N-of-N 隐私聚合签名引擎
//  Created by BTCWit Contributors.
//

#include "DBtcMusig2.h"
#include "Base/DAPI.h"
#include "Base/DStdLib.h"
#include "Crypt/ECC/DECP256K1.h"

namespace
{
// secp256k1 素域 p = 2^256 - 2^32 - 977 (8 个 32 位小端 limb)
static const DUInt32 kP[8] = { 0xFFFFFC2Fu, 0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFFu,
                               0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu };
static const DUInt32 kPMinus2[8] = { 0xFFFFFC2Du, 0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFFu,
                                     0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu };
// secp256k1 群阶 n (8 个 32 位小端 limb)
static const DUInt32 kN[8] = { 0xD0364141u, 0xBFD25E8Cu, 0xAF48A03Bu, 0xBAAEDCE6u,
                               0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu };

struct U256
{
    DUInt32 w[8];
};

static DVoid _U256Zero(U256& a)
{
    DStdLib::memset(a.w, 0, sizeof(a.w));
}

static DBool _U256IsZero(const U256& a)
{
    DUInt32 r = 0;
    for (DInt32 i = 0; i < 8; ++i)
        r |= a.w[i];
    return r == 0u;
}

static DVoid _U256FromBE(const DByte be[32], U256& out)
{
    for (DInt32 i = 0; i < 8; ++i)
    {
        const DInt32 off = (7 - i) * 4;
        out.w[i] = ((DUInt32)be[off] << 24) | ((DUInt32)be[off + 1] << 16) | ((DUInt32)be[off + 2] << 8) |
                   (DUInt32)be[off + 3];
    }
}

static DVoid _U256ToBE(const U256& a, DByte be[32])
{
    for (DInt32 i = 0; i < 8; ++i)
    {
        const DInt32 off = (7 - i) * 4;
        be[off] = (DByte)((a.w[i] >> 24) & 0xFFu);
        be[off + 1] = (DByte)((a.w[i] >> 16) & 0xFFu);
        be[off + 2] = (DByte)((a.w[i] >> 8) & 0xFFu);
        be[off + 3] = (DByte)(a.w[i] & 0xFFu);
    }
}

static DInt32 _U256Cmp(const U256& a, const DUInt32 m[8])
{
    for (DInt32 i = 7; i >= 0; --i)
    {
        if (a.w[i] < m[i]) return -1;
        if (a.w[i] > m[i]) return 1;
    }
    return 0;
}

static DUInt32 _U256SubRaw(const U256& a, const DUInt32 b[8], U256& out)
{
    DUInt64 borrow = 0;
    for (DInt32 i = 0; i < 8; ++i)
    {
        DUInt64 av = (DUInt64)a.w[i];
        DUInt64 bv = (DUInt64)b[i] + borrow;
        if (av >= bv)
        {
            out.w[i] = (DUInt32)(av - bv);
            borrow = 0;
        }
        else
        {
            out.w[i] = (DUInt32)((1ULL << 32) + av - bv);
            borrow = 1;
        }
    }
    return (DUInt32)borrow;
}

static DUInt32 _U256AddRaw(const U256& a, const DUInt32 b[8], U256& out)
{
    DUInt64 carry = 0;
    for (DInt32 i = 0; i < 8; ++i)
    {
        DUInt64 s = (DUInt64)a.w[i] + (DUInt64)b[i] + carry;
        out.w[i] = (DUInt32)(s & 0xFFFFFFFFULL);
        carry = s >> 32;
    }
    return (DUInt32)carry;
}

// ── 素域 F_p 运算 (仅处理公开椭圆曲线点) ──

static DVoid _FeAdd(const U256& a, const U256& b, U256& out)
{
    U256 r;
    DUInt32 c = _U256AddRaw(a, b.w, r);
    if (c != 0u || _U256Cmp(r, kP) >= 0) _U256SubRaw(r, kP, r);
    out = r;
}

static DVoid _FeSub(const U256& a, const U256& b, U256& out)
{
    U256 r;
    DUInt32 br = _U256SubRaw(a, b.w, r);
    if (br != 0u) _U256AddRaw(r, kP, r);
    out = r;
}

static DVoid _FeMul(const U256& a, const U256& b, U256& out)
{
    DUInt32 t[16];
    DStdLib::memset(t, 0, sizeof(t));
    for (DInt32 i = 0; i < 8; ++i)
    {
        DUInt64 carry = 0;
        for (DInt32 j = 0; j < 8; ++j)
        {
            DUInt64 prod = (DUInt64)a.w[i] * (DUInt64)b.w[j] + (DUInt64)t[i + j] + carry;
            t[i + j] = (DUInt32)(prod & 0xFFFFFFFFULL);
            carry = prod >> 32;
        }
        t[i + 8] = (DUInt32)carry;
    }

    // 2^256 == 2^32 + 977 (mod p): 将高 8 limb 折叠进低 8 limb
    DUInt64 acc[10];
    for (DInt32 i = 0; i < 8; ++i)
        acc[i] = t[i];
    acc[8] = 0;
    acc[9] = 0;
    for (DInt32 i = 0; i < 8; ++i)
    {
        DUInt64 hi = t[8 + i];
        acc[i] += hi * 977ULL;
        acc[i + 1] += hi;
    }
    for (DInt32 i = 0; i < 9; ++i)
    {
        acc[i + 1] += acc[i] >> 32;
        acc[i] &= 0xFFFFFFFFULL;
    }
    // 再次折叠 acc[8..9]
    DUInt64 ov0 = acc[8];
    DUInt64 ov1 = acc[9];
    acc[8] = 0;
    acc[9] = 0;
    acc[0] += ov0 * 977ULL;
    acc[1] += ov0 + ov1 * 977ULL;
    acc[2] += ov1;
    for (DInt32 i = 0; i < 8; ++i)
    {
        acc[i + 1] += acc[i] >> 32;
        acc[i] &= 0xFFFFFFFFULL;
    }
    U256 r;
    for (DInt32 i = 0; i < 8; ++i)
        r.w[i] = (DUInt32)acc[i];
    DUInt64 topCarry = acc[8];
    while (topCarry > 0)
    {
        // 加 topCarry * (2^32 + 977)
        DUInt64 c0 = (DUInt64)r.w[0] + topCarry * 977ULL;
        r.w[0] = (DUInt32)(c0 & 0xFFFFFFFFULL);
        DUInt64 c1 = (DUInt64)r.w[1] + topCarry + (c0 >> 32);
        r.w[1] = (DUInt32)(c1 & 0xFFFFFFFFULL);
        DUInt64 c = c1 >> 32;
        for (DInt32 i = 2; i < 8 && c > 0; ++i)
        {
            DUInt64 s = (DUInt64)r.w[i] + c;
            r.w[i] = (DUInt32)(s & 0xFFFFFFFFULL);
            c = s >> 32;
        }
        topCarry = c;
    }
    while (_U256Cmp(r, kP) >= 0)
        _U256SubRaw(r, kP, r);
    out = r;
}

static DVoid _FeSqr(const U256& a, U256& out)
{
    _FeMul(a, a, out);
}

static DVoid _FeInv(const U256& a, U256& out)
{
    U256 res, base = a;
    _U256Zero(res);
    res.w[0] = 1u;
    for (DInt32 i = 0; i < 8; ++i)
    {
        for (DInt32 bit = 0; bit < 32; ++bit)
        {
            if (((kPMinus2[i] >> bit) & 1u) != 0u) _FeMul(res, base, res);
            _FeSqr(base, base);
        }
    }
    out = res;
}

// ── Jacobian 椭圆曲线点运算 (y^2 = x^3 + 7, a = 0) ──

struct JacPoint
{
    U256 x, y, z;
    DBool inf;
};

static DVoid _JacSetInf(JacPoint& p)
{
    _U256Zero(p.x);
    _U256Zero(p.y);
    _U256Zero(p.z);
    p.inf = true;
}

static DVoid _JacFromPub64(const DByte pub64[64], JacPoint& p)
{
    _U256FromBE(pub64, p.x);
    _U256FromBE(pub64 + 32, p.y);
    _U256Zero(p.z);
    p.z.w[0] = 1u;
    p.inf = false;
}

static DBool _JacToPub64(const JacPoint& p, DByte pub64[64])
{
    if (p.inf || _U256IsZero(p.z)) return false;
    U256 zi, zi2, zi3, ax, ay;
    _FeInv(p.z, zi);
    _FeSqr(zi, zi2);
    _FeMul(zi2, zi, zi3);
    _FeMul(p.x, zi2, ax);
    _FeMul(p.y, zi3, ay);
    _U256ToBE(ax, pub64);
    _U256ToBE(ay, pub64 + 32);
    return DECP256K1::IsValidPublicKey(pub64);
}

static DVoid _JacDouble(const JacPoint& p, JacPoint& r)
{
    if (p.inf || _U256IsZero(p.y))
    {
        _JacSetInf(r);
        return;
    }
    // 2009-bl formulas for a = 0:
    // A = X1^2, B = Y1^2, C = B^2, D = 2*((X1+B)^2 - A - C), E = 3*A, F = E^2
    // X3 = F - 2*D, Y3 = E*(D - X3) - 8*C, Z3 = 2*Y1*Z1
    U256 A, B, C, tmp, D, E, F, X3, Y3, Z3;
    _FeSqr(p.x, A);
    _FeSqr(p.y, B);
    _FeSqr(B, C);
    _FeAdd(p.x, B, tmp);
    _FeSqr(tmp, tmp);
    _FeSub(tmp, A, tmp);
    _FeSub(tmp, C, tmp);
    _FeAdd(tmp, tmp, D);
    _FeAdd(A, A, E);
    _FeAdd(E, A, E);
    _FeSqr(E, F);
    _FeAdd(D, D, tmp);
    _FeSub(F, tmp, X3);
    _FeSub(D, X3, tmp);
    _FeMul(E, tmp, Y3);
    _FeAdd(C, C, tmp);      // 2C
    _FeAdd(tmp, tmp, tmp);  // 4C
    _FeAdd(tmp, tmp, tmp);  // 8C
    _FeSub(Y3, tmp, Y3);
    _FeMul(p.y, p.z, Z3);
    _FeAdd(Z3, Z3, Z3);
    r.x = X3;
    r.y = Y3;
    r.z = Z3;
    r.inf = false;
}

static DVoid _JacAdd(const JacPoint& p, const JacPoint& q, JacPoint& r)
{
    if (p.inf)
    {
        r = q;
        return;
    }
    if (q.inf)
    {
        r = p;
        return;
    }
    U256 z1z1, z2z2, u1, u2, s1, s2, h, hh, hhh, rr, v, tmp, x3, y3, z3;
    _FeSqr(p.z, z1z1);
    _FeSqr(q.z, z2z2);
    _FeMul(p.x, z2z2, u1);
    _FeMul(q.x, z1z1, u2);
    _FeMul(q.z, z2z2, tmp);
    _FeMul(p.y, tmp, s1);
    _FeMul(p.z, z1z1, tmp);
    _FeMul(q.y, tmp, s2);
    _FeSub(u2, u1, h);
    _FeSub(s2, s1, rr);
    if (_U256IsZero(h))
    {
        if (_U256IsZero(rr))
            _JacDouble(p, r);
        else
            _JacSetInf(r);
        return;
    }
    _FeSqr(h, hh);
    _FeMul(h, hh, hhh);
    _FeMul(u1, hh, v);
    _FeSqr(rr, x3);
    _FeSub(x3, hhh, x3);
    _FeSub(x3, v, x3);
    _FeSub(x3, v, x3);
    _FeSub(v, x3, tmp);
    _FeMul(rr, tmp, y3);
    _FeMul(s1, hhh, tmp);
    _FeSub(y3, tmp, y3);
    _FeMul(p.z, q.z, z3);
    _FeMul(z3, h, z3);
    r.x = x3;
    r.y = y3;
    r.z = z3;
    r.inf = false;
}

static DVoid _JacMulPublic(const U256& scalar, const JacPoint& base, JacPoint& out)
{
    _JacSetInf(out);
    JacPoint acc = base;
    for (DInt32 i = 0; i < 8; ++i)
    {
        for (DInt32 bit = 0; bit < 32; ++bit)
        {
            if (((scalar.w[i] >> bit) & 1u) != 0u) _JacAdd(out, acc, out);
            _JacDouble(acc, acc);
        }
    }
}

static DVoid _U256SelectCT(U256& out, const U256& a, const U256& b, DUInt32 mask)
{
    for (DInt32 i = 0; i < 8; ++i)
        out.w[i] = (a.w[i] & ~mask) | (b.w[i] & mask);
}

static DUInt32 _U256SubRawCT(const U256& a, const DUInt32 b[8], U256& out)
{
    DUInt64 borrow = 0;
    for (DInt32 i = 0; i < 8; ++i)
    {
        const DUInt64 diff = (DUInt64)a.w[i] - (DUInt64)b[i] - borrow;
        out.w[i] = (DUInt32)(diff & 0xFFFFFFFFULL);
        borrow = (diff >> 63) & 1ULL;
    }
    return (DUInt32)borrow;
}

// ── 群阶 mod n 标量运算 (严格常数时间, 零秘密位分支/访存依赖) ──

static DVoid _ScReduce(U256& a)
{
    // secp256k1 群阶 n > 2^255 => 任意 256-bit a < 2*n, 单次条件减法即可常数时间归约
    U256 sub;
    const DUInt32 br = _U256SubRawCT(a, kN, sub);
    const DUInt32 mask = (DUInt32)0u - ((br ^ 1u) & 1u);
    _U256SelectCT(a, a, sub, mask);
    DSecureZero(&sub, sizeof(sub));
}

static DVoid _ScAdd(const U256& a, const U256& b, U256& out)
{
    U256 r, sub;
    const DUInt32 c = _U256AddRaw(a, b.w, r);
    const DUInt32 br = _U256SubRawCT(r, kN, sub);
    const DUInt32 doSub = (c | (br ^ 1u)) & 1u;
    const DUInt32 mask = (DUInt32)0u - doSub;
    _U256SelectCT(out, r, sub, mask);
    DSecureZero(&r, sizeof(r));
    DSecureZero(&sub, sizeof(sub));
}

static DVoid _ScNeg(const U256& a, U256& out)
{
    DUInt32 nz = 0;
    for (DInt32 i = 0; i < 8; ++i)
        nz |= a.w[i];
    const DUInt32 nzBit = (nz | ((DUInt32)0u - nz)) >> 31;
    const DUInt32 mask = (DUInt32)0u - nzBit;
    U256 nVal, neg, zero;
    DStdLib::memcpy(nVal.w, kN, sizeof(kN));
    _U256SubRawCT(nVal, a.w, neg);
    _U256Zero(zero);
    _U256SelectCT(out, zero, neg, mask);
    DSecureZero(&neg, sizeof(neg));
}

static DVoid _ScMul(const U256& a, const U256& b, U256& out)
{
    U256 res, add = a, tmp;
    _U256Zero(res);
    _ScReduce(add);
    for (DInt32 i = 0; i < 8; ++i)
    {
        for (DInt32 bit = 0; bit < 32; ++bit)
        {
            _ScAdd(res, add, tmp);
            const DUInt32 mask = (DUInt32)0u - ((b.w[i] >> bit) & 1u);
            _U256SelectCT(res, res, tmp, mask);
            _ScAdd(add, add, add);
        }
    }
    out = res;
    DSecureZero(&res, sizeof(res));
    DSecureZero(&add, sizeof(add));
    DSecureZero(&tmp, sizeof(tmp));
}

static DBool _HasEvenY(const DByte pub64[64])
{
    return (pub64[63] & 1u) == 0u;
}

static DVoid _NegatePub64Y(DByte pub64[64])
{
    U256 y, pVal, ny;
    _U256FromBE(pub64 + 32, y);
    DStdLib::memcpy(pVal.w, kP, sizeof(kP));
    _U256SubRaw(pVal, y.w, ny);
    _U256ToBE(ny, pub64 + 32);
}

static DBool _IsAllZero33(const DByte p[33])
{
    DByte r = 0;
    for (DInt32 i = 0; i < 33; ++i)
        r |= p[i];
    return r == 0u;
}

static DBool _ComputeSessionRAndChallenge(const DBtcMusig2KeyAgg& keyAgg, const DByte aggNonce66[66],
                                          const DByte msg32[32], U256& outB, U256& outE, DByte outR64[64])
{
    // b = TaggedHash("MuSig/noncecoef", aggNonce[66] || x(Q_out)[32] || msg[32]) mod n
    DByte bIn[66 + 32 + 32];
    DStdLib::memcpy(bIn, aggNonce66, 66);
    DStdLib::memcpy(bIn + 66, keyAgg.tweakedOutputXOnly, 32);
    DStdLib::memcpy(bIn + 98, msg32, 32);
    DByte bHash[32];
    DECP256K1::TaggedHash("MuSig/noncecoef", bIn, (DInt32)sizeof(bIn), bHash);
    _U256FromBE(bHash, outB);
    _ScReduce(outB);

    // R = AggR1 + b * AggR2 (若为空点按 BIP-327 取无穷远点, 若最终 R == O 则取 G)
    JacPoint jR1, jR2, jbR2, jR;
    if (_IsAllZero33(aggNonce66))
    {
        _JacSetInf(jR1);
    }
    else
    {
        DByte p1[64];
        if (!DECP256K1::DecompressPubKey(aggNonce66, p1)) return false;
        _JacFromPub64(p1, jR1);
    }
    if (_IsAllZero33(aggNonce66 + 33))
    {
        _JacSetInf(jR2);
    }
    else
    {
        DByte p2[64];
        if (!DECP256K1::DecompressPubKey(aggNonce66 + 33, p2)) return false;
        _JacFromPub64(p2, jR2);
    }
    _JacMulPublic(outB, jR2, jbR2);
    _JacAdd(jR1, jbR2, jR);
    if (!_JacToPub64(jR, outR64))
    {
        // BIP-327: R == infinity 时取 G
        DByte one[32] = { 0 };
        one[31] = 1u;
        if (!DECP256K1::DerivePublicKey(one, outR64)) return false;
    }

    // e = TaggedHash("BIP0340/challenge", x(R)[32] || x(Q_out)[32] || msg[32]) mod n
    DByte eIn[96];
    DStdLib::memcpy(eIn, outR64, 32);
    DStdLib::memcpy(eIn + 32, keyAgg.tweakedOutputXOnly, 32);
    DStdLib::memcpy(eIn + 64, msg32, 32);
    DByte eHash[32];
    DECP256K1::TaggedHash("BIP0340/challenge", eIn, 96, eHash);
    _U256FromBE(eHash, outE);
    _ScReduce(outE);
    return true;
}
}  // namespace

DBtcMusig2KeyAgg::DBtcMusig2KeyAgg() : ok(false), signerCount(0), internalNegated(false), outputNegated(false)
{
    DStdLib::memset(sortedPubKeys, 0, sizeof(sortedPubKeys));
    DStdLib::memset(keyCoeffs, 0, sizeof(keyCoeffs));
    DStdLib::memset(aggInternalPub, 0, sizeof(aggInternalPub));
    DStdLib::memset(tweakedOutputPub, 0, sizeof(tweakedOutputPub));
    DStdLib::memset(tweakedOutputXOnly, 0, sizeof(tweakedOutputXOnly));
    DStdLib::memset(tweakScalar, 0, sizeof(tweakScalar));
}

DBtcMusig2SecNonce::DBtcMusig2SecNonce() : consumed(false)
{
    DStdLib::memset(k1, 0, sizeof(k1));
    DStdLib::memset(k2, 0, sizeof(k2));
    DStdLib::memset(pubNonce, 0, sizeof(pubNonce));
}

DVoid DBtcMusig2SecNonce::Wipe()
{
    DSecureZero(k1, sizeof(k1));
    DSecureZero(k2, sizeof(k2));
    consumed = true;
}

DBool DBtcMusig2::AggregateKeys(const DByte pubKeys33[][33], DInt32 signerCount, DBool testnet, DBtcMusig2KeyAgg& out,
                                DStringA* errOut)
{
    out = DBtcMusig2KeyAgg();
    if (!pubKeys33 || signerCount < 2 || signerCount > DBTC_MUSIG2_MAX_SIGNERS)
    {
        if (errOut) *errOut = "MuSig2 signer count must be between 2 and 15";
        return false;
    }

    // 1. 校验并复制全部公钥
    for (DInt32 i = 0; i < signerCount; ++i)
    {
        DByte pk64[64];
        if ((pubKeys33[i][0] != 0x02u && pubKeys33[i][0] != 0x03u) || !DECP256K1::DecompressPubKey(pubKeys33[i], pk64))
        {
            if (errOut) *errOut = "MuSig2 contains an invalid compressed secp256k1 public key";
            return false;
        }
        DStdLib::memcpy(out.sortedPubKeys[i], pubKeys33[i], 33);
    }
    out.signerCount = signerCount;

    // 2. BIP-327 KeySort: 字典序排序 (确保任意输入顺序得出同一 Taproot 地址)
    for (DInt32 i = 0; i < signerCount - 1; ++i)
    {
        for (DInt32 j = i + 1; j < signerCount; ++j)
        {
            if (DStdLib::memcmp(out.sortedPubKeys[j], out.sortedPubKeys[i], 33) < 0)
            {
                DByte tmp[33];
                DStdLib::memcpy(tmp, out.sortedPubKeys[i], 33);
                DStdLib::memcpy(out.sortedPubKeys[i], out.sortedPubKeys[j], 33);
                DStdLib::memcpy(out.sortedPubKeys[j], tmp, 33);
            }
        }
    }
    // 防误填完全相同的两把公钥
    for (DInt32 i = 1; i < signerCount; ++i)
    {
        if (DStdLib::memcmp(out.sortedPubKeys[i], out.sortedPubKeys[i - 1], 33) == 0)
        {
            if (errOut) *errOut = "Duplicate public key found in MuSig2 cosigner list";
            return false;
        }
    }

    // 3. L = TaggedHash("KeyAgg list", pk_0 || ... || pk_{N-1})
    DByte listBuf[DBTC_MUSIG2_MAX_SIGNERS * 33];
    for (DInt32 i = 0; i < signerCount; ++i)
        DStdLib::memcpy(listBuf + i * 33, out.sortedPubKeys[i], 33);
    DByte L[32];
    DECP256K1::TaggedHash("KeyAgg list", listBuf, signerCount * 33, L);

    // 寻找第二唯一公钥 pk2 (BIP-327 系数优化: a_i = 1)
    DInt32 secondUniqueIdx = -1;
    for (DInt32 i = 1; i < signerCount; ++i)
    {
        if (DStdLib::memcmp(out.sortedPubKeys[i], out.sortedPubKeys[0], 33) != 0)
        {
            secondUniqueIdx = i;
            break;
        }
    }

    // 4. 计算聚合内部点 Q_int = sum(a_i * P_i)
    JacPoint qAcc;
    _JacSetInf(qAcc);
    for (DInt32 i = 0; i < signerCount; ++i)
    {
        U256 ai;
        if (secondUniqueIdx >= 0 && DStdLib::memcmp(out.sortedPubKeys[i], out.sortedPubKeys[secondUniqueIdx], 33) == 0)
        {
            _U256Zero(ai);
            ai.w[0] = 1u;
        }
        else
        {
            DByte cIn[65];
            DStdLib::memcpy(cIn, L, 32);
            DStdLib::memcpy(cIn + 32, out.sortedPubKeys[i], 33);
            DByte cHash[32];
            DECP256K1::TaggedHash("KeyAgg coefficient", cIn, 65, cHash);
            _U256FromBE(cHash, ai);
            _ScReduce(ai);
        }
        _U256ToBE(ai, out.keyCoeffs[i]);

        DByte pk64[64];
        DECP256K1::DecompressPubKey(out.sortedPubKeys[i], pk64);
        JacPoint jp, jTerm;
        _JacFromPub64(pk64, jp);
        _JacMulPublic(ai, jp, jTerm);
        _JacAdd(qAcc, jTerm, qAcc);
    }

    if (!_JacToPub64(qAcc, out.aggInternalPub))
    {
        if (errOut) *errOut = "MuSig2 public key aggregation resulted in point at infinity";
        return false;
    }

    // 5. BIP-86 / BIP-341 TapTweak: Q_even = even(Q_int), t = TaggedHash("TapTweak", x(Q_even)), Q_tw = Q_even + t*G
    DByte qIntEven[64];
    DStdLib::memcpy(qIntEven, out.aggInternalPub, 64);
    out.internalNegated = !_HasEvenY(qIntEven);
    if (out.internalNegated) _NegatePub64Y(qIntEven);

    DECP256K1::TaggedHash("TapTweak", qIntEven, 32, out.tweakScalar);
    DByte qTw[64];
    if (!DECP256K1::PointAddScalarG(out.tweakScalar, qIntEven, qTw))
    {
        if (errOut) *errOut = "Taproot TapTweak failed";
        return false;
    }
    out.outputNegated = !_HasEvenY(qTw);
    if (out.outputNegated) _NegatePub64Y(qTw);

    DStdLib::memcpy(out.tweakedOutputPub, qTw, 64);
    DStdLib::memcpy(out.tweakedOutputXOnly, qTw, 32);
    out.taprootAddress = DBtcAddress::ToBech32mP2TR(out.tweakedOutputXOnly, testnet);
    out.ok = !out.taprootAddress.IsEmpty();
    return out.ok;
}

DBool DBtcMusig2::NonceGen(const DByte sk32[32], const DByte msg32[32], DBtcMusig2SecNonce& outSec,
                           DByte outPubNonce66[66])
{
    outSec.Wipe();
    outSec.consumed = false;
    if (!sk32 || !msg32 || !outPubNonce66) return false;

    DByte rnd[64];
    if (!DBaseAPI::SecureRandom(rnd, sizeof(rnd)))
    {
        DSecureZero(rnd, sizeof(rnd));
        return false;
    }
    // Hedged nonce derivation: 混合 CSPRNG + sk + msg 防 RNG 退化
    DByte mix1[1 + 32 + 32 + 32];
    mix1[0] = 0x01u;
    DStdLib::memcpy(mix1 + 1, rnd, 32);
    DStdLib::memcpy(mix1 + 33, sk32, 32);
    DStdLib::memcpy(mix1 + 65, msg32, 32);
    DECP256K1::TaggedHash("MuSig/nonce", mix1, (DInt32)sizeof(mix1), outSec.k1);

    mix1[0] = 0x02u;
    DStdLib::memcpy(mix1 + 1, rnd + 32, 32);
    DECP256K1::TaggedHash("MuSig/nonce", mix1, (DInt32)sizeof(mix1), outSec.k2);
    DSecureZero(rnd, sizeof(rnd));
    DSecureZero(mix1, sizeof(mix1));

    // 使用常数时间 DECP256K1::DerivePublicKey 计算 R1 = k1*G, R2 = k2*G
    DByte r1Full[64], r2Full[64];
    if (!DECP256K1::DerivePublicKey(outSec.k1, r1Full) || !DECP256K1::DerivePublicKey(outSec.k2, r2Full))
    {
        outSec.Wipe();
        return false;
    }
    DECP256K1::CompressPubKey(r1Full, outSec.pubNonce);
    DECP256K1::CompressPubKey(r2Full, outSec.pubNonce + 33);
    DStdLib::memcpy(outPubNonce66, outSec.pubNonce, 66);
    return true;
}

DBool DBtcMusig2::AggregateNonces(const DByte pubNonces66[][66], DInt32 signerCount, DByte outAggNonce66[66],
                                  DStringA* errOut)
{
    if (!pubNonces66 || signerCount < 2 || signerCount > DBTC_MUSIG2_MAX_SIGNERS || !outAggNonce66)
    {
        if (errOut) *errOut = "Invalid nonce aggregation parameters";
        return false;
    }
    JacPoint acc1, acc2;
    _JacSetInf(acc1);
    _JacSetInf(acc2);
    for (DInt32 i = 0; i < signerCount; ++i)
    {
        DByte p1[64], p2[64];
        if (!DECP256K1::DecompressPubKey(pubNonces66[i], p1) || !DECP256K1::DecompressPubKey(pubNonces66[i] + 33, p2))
        {
            if (errOut) *errOut = "Invalid public nonce elliptic curve point";
            return false;
        }
        JacPoint j1, j2;
        _JacFromPub64(p1, j1);
        _JacFromPub64(p2, j2);
        _JacAdd(acc1, j1, acc1);
        _JacAdd(acc2, j2, acc2);
    }
    DByte r1[64], r2[64];
    if (_JacToPub64(acc1, r1))
        DECP256K1::CompressPubKey(r1, outAggNonce66);
    else
        DStdLib::memset(outAggNonce66, 0, 33);

    if (_JacToPub64(acc2, r2))
        DECP256K1::CompressPubKey(r2, outAggNonce66 + 33);
    else
        DStdLib::memset(outAggNonce66 + 33, 0, 33);
    return true;
}

DBool DBtcMusig2::PartialSign(DBtcMusig2SecNonce& secNonce, const DByte sk32[32], const DBtcMusig2KeyAgg& keyAgg,
                              const DByte aggNonce66[66], const DByte msg32[32], DByte outPartialSig32[32],
                              DStringA* errOut)
{
    if (secNonce.consumed)
    {
        if (errOut) *errOut = "Security block: MuSig2 secret nonce already consumed; reuse is forbidden to prevent private key leakage";
        return false;
    }
    if (!sk32 || !keyAgg.ok || !aggNonce66 || !msg32 || !outPartialSig32)
    {
        secNonce.Wipe();
        if (errOut) *errOut = "Invalid MuSig2 partial signing parameters";
        return false;
    }

    // 查找当前私钥对应的共签席位与系数 a_i
    DByte myPub64[64], myPub33[33];
    if (!DECP256K1::DerivePublicKey(sk32, myPub64))
    {
        secNonce.Wipe();
        if (errOut) *errOut = "Invalid private key";
        return false;
    }
    DECP256K1::CompressPubKey(myPub64, myPub33);
    DInt32 seat = -1;
    for (DInt32 i = 0; i < keyAgg.signerCount; ++i)
    {
        if (DStdLib::memcmp(keyAgg.sortedPubKeys[i], myPub33, 33) == 0)
        {
            seat = i;
            break;
        }
    }
    if (seat < 0)
    {
        secNonce.Wipe();
        if (errOut) *errOut = "Private key does not belong to this MuSig2 cosigner set";
        return false;
    }

    U256 b, e;
    DByte R64[64];
    if (!_ComputeSessionRAndChallenge(keyAgg, aggNonce66, msg32, b, e, R64))
    {
        secNonce.Wipe();
        if (errOut) *errOut = "Failed to compute MuSig2 session challenge";
        return false;
    }

    U256 k1, k2, d, a_i;
    _U256FromBE(secNonce.k1, k1);
    _U256FromBE(secNonce.k2, k2);
    _ScReduce(k1);
    _ScReduce(k2);
    // 消费并立即擦除一次性秘密 Nonce!
    secNonce.Wipe();

    if (!_HasEvenY(R64))
    {
        _ScNeg(k1, k1);
        _ScNeg(k2, k2);
    }

    _U256FromBE(sk32, d);
    _ScReduce(d);
    // 若 (internalNegated XOR outputNegated), 则私钥符号翻转一次
    if (keyAgg.internalNegated != keyAgg.outputNegated) _ScNeg(d, d);
    _U256FromBE(keyAgg.keyCoeffs[seat], a_i);

    // s_i = (k1 + b*k2 + e*a_i*d) mod n
    U256 bk2, ead, s_i;
    _ScMul(b, k2, bk2);
    _ScMul(e, a_i, ead);
    _ScMul(ead, d, ead);
    _ScAdd(k1, bk2, s_i);
    _ScAdd(s_i, ead, s_i);
    _U256ToBE(s_i, outPartialSig32);

    DSecureZero(&k1, sizeof(k1));
    DSecureZero(&k2, sizeof(k2));
    DSecureZero(&d, sizeof(d));
    DSecureZero(&bk2, sizeof(bk2));
    DSecureZero(&ead, sizeof(ead));
    return true;
}

DBool DBtcMusig2::PartialSigVerify(const DByte partialSig32[32], const DByte signerPubNonce66[66],
                                   const DByte signerPubKey33[33], const DBtcMusig2KeyAgg& keyAgg,
                                   const DByte aggNonce66[66], const DByte msg32[32])
{
    if (!partialSig32 || !signerPubNonce66 || !signerPubKey33 || !keyAgg.ok || !aggNonce66 || !msg32) return false;
    DInt32 seat = -1;
    for (DInt32 i = 0; i < keyAgg.signerCount; ++i)
    {
        if (DStdLib::memcmp(keyAgg.sortedPubKeys[i], signerPubKey33, 33) == 0)
        {
            seat = i;
            break;
        }
    }
    if (seat < 0) return false;

    U256 b, e, s_i, a_i;
    DByte R64[64];
    if (!_ComputeSessionRAndChallenge(keyAgg, aggNonce66, msg32, b, e, R64)) return false;

    _U256FromBE(partialSig32, s_i);
    if (_U256Cmp(s_i, kN) >= 0) return false;
    _U256FromBE(keyAgg.keyCoeffs[seat], a_i);

    // LHS = s_i * G
    DByte lhs64[64];
    if (!DECP256K1::DerivePublicKey(partialSig32, lhs64)) return false;

    // R_i = R_{i,1} + b * R_{i,2}, 若 R 为奇 Y 则取反 R_i
    DByte p1[64], p2[64], pk64[64];
    if (!DECP256K1::DecompressPubKey(signerPubNonce66, p1) || !DECP256K1::DecompressPubKey(signerPubNonce66 + 33, p2) ||
        !DECP256K1::DecompressPubKey(signerPubKey33, pk64))
        return false;

    JacPoint j1, j2, jb2, jRi, jPk, jTerm, jRhs;
    _JacFromPub64(p1, j1);
    _JacFromPub64(p2, j2);
    _JacMulPublic(b, j2, jb2);
    _JacAdd(j1, jb2, jRi);
    if (!_HasEvenY(R64))
    {
        DByte ri64[64];
        if (!_JacToPub64(jRi, ri64)) return false;
        _NegatePub64Y(ri64);
        _JacFromPub64(ri64, jRi);
    }

    U256 ea;
    _ScMul(e, a_i, ea);
    if (keyAgg.internalNegated != keyAgg.outputNegated) _ScNeg(ea, ea);
    _JacFromPub64(pk64, jPk);
    _JacMulPublic(ea, jPk, jTerm);
    _JacAdd(jRi, jTerm, jRhs);

    DByte rhs64[64];
    if (!_JacToPub64(jRhs, rhs64)) return false;
    return DStdLib::memcmp(lhs64, rhs64, 64) == 0;
}

DBool DBtcMusig2::PartialSigAggregate(const DByte partialSigs32[][32], DInt32 signerCount,
                                      const DBtcMusig2KeyAgg& keyAgg, const DByte aggNonce66[66], const DByte msg32[32],
                                      DByte outSchnorrSig64[64], DStringA* errOut)
{
    if (!partialSigs32 || !keyAgg.ok || signerCount != keyAgg.signerCount || !aggNonce66 || !msg32 || !outSchnorrSig64)
    {
        if (errOut) *errOut = "Invalid MuSig2 partial signature aggregation parameters (all N partial signatures required)";
        return false;
    }

    U256 b, e;
    DByte R64[64];
    if (!_ComputeSessionRAndChallenge(keyAgg, aggNonce66, msg32, b, e, R64))
    {
        if (errOut) *errOut = "Failed to compute session challenge";
        return false;
    }

    U256 sAcc;
    _U256Zero(sAcc);
    for (DInt32 i = 0; i < signerCount; ++i)
    {
        U256 si;
        _U256FromBE(partialSigs32[i], si);
        if (_U256Cmp(si, kN) >= 0)
        {
            if (errOut) *errOut = "Partial signature scalar out of range";
            return false;
        }
        _ScAdd(sAcc, si, sAcc);
    }

    // 加上 TapTweak 贡献项: e * g2 * t (若 outputNegated == true 则 g2 = -1)
    U256 t, et;
    _U256FromBE(keyAgg.tweakScalar, t);
    _ScReduce(t);
    if (keyAgg.outputNegated) _ScNeg(t, t);
    _ScMul(e, t, et);
    _ScAdd(sAcc, et, sAcc);

    // 最终 64B BIP-340 Schnorr 签名 = x(R)[32] || s[32]
    DStdLib::memcpy(outSchnorrSig64, R64, 32);
    _U256ToBE(sAcc, outSchnorrSig64 + 32);

    // 独立使用 BIP-340 SchnorrVerify 做最终密码学复核 (fail-closed!)
    if (!DECP256K1::SchnorrVerify(keyAgg.tweakedOutputXOnly, msg32, outSchnorrSig64))
    {
        DStdLib::memset(outSchnorrSig64, 0, 64);
        if (errOut) *errOut = "MuSig2 aggregate signature failed BIP-340 Schnorr verification (mismatched partial signature or nonce)";
        return false;
    }
    return true;
}

DBool DBtcMusig2::AssembleSignedTaprootTx(const DBtcUtxo* inputs, DInt32 inputCount, const DBtcOutput* outputs,
                                          DInt32 outputCount, const DByte schnorrSigs64[][64], DUInt32 txVersion,
                                          DUInt32 lockTime, DBtcSignedTx& out)
{
    out = DBtcSignedTx();
    if (txVersion == 0u) txVersion = 2u;
    if (!inputs || !outputs || !schnorrSigs64 || inputCount <= 0 || inputCount > DBTC_MAX_INPUTS || outputCount <= 0 ||
        outputCount > DBTC_MAX_OUTPUTS)
    {
        out.message = "Invalid Taproot MuSig2 transaction assembly parameters";
        return false;
    }

    DByte spks[DBTC_MAX_OUTPUTS][DBTC_MAX_SCRIPT_SIZE];
    DInt32 spkLens[DBTC_MAX_OUTPUTS];
    DUInt64 totalIn = 0, totalOut = 0;
    for (DInt32 i = 0; i < inputCount; ++i)
    {
        if (inputs[i].valueSats > ~0ULL - totalIn)
        {
            out.message = "Input amount sum overflow";
            return false;
        }
        totalIn += inputs[i].valueSats;
    }
    for (DInt32 i = 0; i < outputCount; ++i)
    {
        if (outputs[i].scriptPubKeyLen < 0 || outputs[i].scriptPubKeyLen > DBTC_MAX_SCRIPT_SIZE)
        {
            out.message = "Output script length is invalid or exceeds limit";
            return false;
        }
        if (outputs[i].scriptPubKeyLen > 0)
        {
            spkLens[i] = outputs[i].scriptPubKeyLen;
            DStdLib::memcpy(spks[i], outputs[i].scriptPubKey, (DSizeT)spkLens[i]);
        }
        else if (!DBtcTx::AddressToScriptPubKey(outputs[i].address.GetStr(), spks[i], &spkLens[i]) || spkLens[i] <= 0 ||
                 spkLens[i] > DBTC_MAX_SCRIPT_SIZE)
        {
            out.message = "Invalid recipient address";
            return false;
        }
        if (outputs[i].valueSats > ~0ULL - totalOut)
        {
            out.message = "Output amount sum overflow";
            return false;
        }
        totalOut += outputs[i].valueSats;
    }
    if (totalIn < totalOut)
    {
        out.message = "Total input amount is less than total output amount";
        return false;
    }

    auto putU32 = [](DByte* p, DUInt32 v)
    {
        p[0] = (DByte)(v & 0xFFu);
        p[1] = (DByte)((v >> 8) & 0xFFu);
        p[2] = (DByte)((v >> 16) & 0xFFu);
        p[3] = (DByte)((v >> 24) & 0xFFu);
    };
    auto putU64 = [](DByte* p, DUInt64 v)
    {
        for (DInt32 k = 0; k < 8; ++k)
            p[k] = (DByte)((v >> (k * 8)) & 0xFFu);
    };

    DByte baseBuf[8192];
    const DInt32 baseCap = (DInt32)sizeof(baseBuf);
    DInt32 bp = 0;
    if (bp + 4 > baseCap)
    {
        out.message = "Base transaction serialization buffer overflow";
        return false;
    }
    putU32(baseBuf + bp, txVersion);
    bp += 4;
    DInt32 cs = DBtcTx::EncodeCompactSize((DUInt64)inputCount, baseBuf + bp, baseCap - bp);
    if (cs <= 0)
    {
        out.message = "Transaction input count encoding overflow";
        return false;
    }
    bp += cs;
    for (DInt32 i = 0; i < inputCount; ++i)
    {
        if (bp + 41 > baseCap)
        {
            out.message = "Serialized transaction input exceeds buffer limit";
            return false;
        }
        for (DInt32 b = 0; b < 32; ++b)
            baseBuf[bp++] = inputs[i].txid[31 - b];
        putU32(baseBuf + bp, inputs[i].vout);
        bp += 4;
        baseBuf[bp++] = 0x00u;
        putU32(baseBuf + bp, inputs[i].sequence);
        bp += 4;
    }
    cs = DBtcTx::EncodeCompactSize((DUInt64)outputCount, baseBuf + bp, baseCap - bp);
    if (cs <= 0)
    {
        out.message = "Transaction output count encoding overflow";
        return false;
    }
    bp += cs;
    for (DInt32 i = 0; i < outputCount; ++i)
    {
        if (bp + 8 > baseCap)
        {
            out.message = "Serialized transaction output exceeds buffer limit";
            return false;
        }
        putU64(baseBuf + bp, outputs[i].valueSats);
        bp += 8;
        cs = DBtcTx::EncodeCompactSize((DUInt64)spkLens[i], baseBuf + bp, baseCap - bp);
        if (cs <= 0 || bp + cs + spkLens[i] > baseCap)
        {
            out.message = "Serialized output script exceeds buffer limit";
            return false;
        }
        bp += cs;
        DStdLib::memcpy(baseBuf + bp, spks[i], (DSizeT)spkLens[i]);
        bp += spkLens[i];
    }
    if (bp + 4 > baseCap)
    {
        out.message = "Serialized transaction lockTime exceeds buffer limit";
        return false;
    }
    putU32(baseBuf + bp, lockTime);
    bp += 4;
    if (bp < 8)
    {
        out.message = "Invalid base transaction length";
        return false;
    }

    DByte txidLE[32];
    DBtcTx::Hash256(baseBuf, bp, txidLE);
    for (DInt32 b = 0; b < 32; ++b)
        out.txid[b] = txidLE[31 - b];
    out.txidHex = DBtcTx::TxidToHex(out.txid);
    out.baseLen = bp;

    DInt32 wp = 0;
    DByte* w = out.rawBytes;
    const DInt32 rawCap = (DInt32)sizeof(out.rawBytes);
    const DInt32 mid = bp - 8;
    // 需要的最终见证交易总字节数: 4 (ver) + 2 (segwit flag) + mid + inputCount * 66 + 4 (lockTime)
    const DInt64 needRaw = 10LL + (DInt64)mid + (DInt64)inputCount * 66LL;
    if (needRaw > (DInt64)rawCap)
    {
        out.message = "Complete Taproot witness transaction exceeds buffer capacity";
        return false;
    }
    putU32(w + wp, txVersion);
    wp += 4;
    w[wp++] = 0x00u;
    w[wp++] = 0x01u;
    DStdLib::memcpy(w + wp, baseBuf + 4, (DSizeT)mid);
    wp += mid;
    for (DInt32 i = 0; i < inputCount; ++i)
    {
        w[wp++] = 0x01u;  // 1 witness item
        w[wp++] = 64u;    // 64B Schnorr sig
        DStdLib::memcpy(w + wp, schnorrSigs64[i], 64);
        wp += 64;
    }
    putU32(w + wp, lockTime);
    wp += 4;

    out.rawLen = wp;
    out.vsize = (DUInt32)((out.baseLen * 3 + out.rawLen + 3) / 4);
    out.totalInSats = totalIn;
    out.totalOutSats = totalOut;
    out.feeSats = totalIn - totalOut;
    out.usedInputCount = inputCount;
    out.finalOutputCount = outputCount;
    out.ok = true;
    return true;
}
