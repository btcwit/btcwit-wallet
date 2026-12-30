//
//  DBtcPrivacy.cpp —— 比特币高阶隐私协议引擎实现 (BIP-352 Silent Payments & Stonewall Solo CoinJoin)
//  Created by BTCWit Contributors.
//

#include "DBtcPrivacy.h"
#include "Base/DNew.h"
#include "Base/DStdLib.h"
#include "BitCoin/DBIP32.h"
#include "Crypt/Cipher/Sym/DChaChaPoly.h"
#include "Crypt/DRBG/DCSPRNG.h"
#include "Crypt/ECC/DCurve25519.h"
#include "Crypt/ECC/DECP256K1.h"
#include "Crypt/Hash/DDigest.h"
#include "Crypt/Hash/DRIPEMD160.h"
#include "Crypt/MAC/DHMAC.h"
#include "btc/DBtcPsbt.h"

namespace
{
// ============================================================================
// secp256k1 有限域 F_p、群阶 F_n 与 Jacobian 点运算 (BIP-352 点加与任意点标量乘)
// ============================================================================

struct _SpU256
{
    DUInt32 w[8];  // little-endian limbs
};

static const DUInt32 kP[8] = { 0xFFFFFC2Fu, 0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFFu,
                               0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu };
static const DUInt32 kN[8] = { 0xD0364141u, 0xBFD25E8Cu, 0xAF48A03Bu, 0xBAAEDCE6u,
                               0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu };

static DVoid _SpZero(_SpU256& a)
{
    DStdLib::memset(a.w, 0, sizeof(a.w));
}

static DBool _SpIsZero(const _SpU256& a)
{
    DUInt32 acc = 0;
    for (DInt32 i = 0; i < 8; ++i)
        acc |= a.w[i];
    return acc == 0u;
}

static DVoid _SpFromBE(const DByte be[32], _SpU256& out)
{
    for (DInt32 i = 0; i < 8; ++i)
    {
        const DInt32 o = (7 - i) * 4;
        out.w[i] = ((DUInt32)be[o] << 24) | ((DUInt32)be[o + 1] << 16) | ((DUInt32)be[o + 2] << 8) | (DUInt32)be[o + 3];
    }
}

static DVoid _SpToBE(const _SpU256& a, DByte be[32])
{
    for (DInt32 i = 0; i < 8; ++i)
    {
        const DInt32 o = (7 - i) * 4;
        be[o] = (DByte)((a.w[i] >> 24) & 0xFFu);
        be[o + 1] = (DByte)((a.w[i] >> 16) & 0xFFu);
        be[o + 2] = (DByte)((a.w[i] >> 8) & 0xFFu);
        be[o + 3] = (DByte)(a.w[i] & 0xFFu);
    }
}

static DBool _SpCmpGE(const _SpU256& a, const DUInt32 b[8])
{
    for (DInt32 i = 7; i >= 0; --i)
    {
        if (a.w[i] != b[i]) return a.w[i] > b[i];
    }
    return true;
}

static DUInt32 _SpAddRaw(const _SpU256& a, const DUInt32 b[8], _SpU256& out)
{
    DUInt64 c = 0;
    for (DInt32 i = 0; i < 8; ++i)
    {
        const DUInt64 s = (DUInt64)a.w[i] + (DUInt64)b[i] + c;
        out.w[i] = (DUInt32)(s & 0xFFFFFFFFULL);
        c = s >> 32;
    }
    return (DUInt32)c;
}

static DUInt32 _SpSubRaw(const _SpU256& a, const DUInt32 b[8], _SpU256& out)
{
    DUInt64 borrow = 0;
    for (DInt32 i = 0; i < 8; ++i)
    {
        const DUInt64 ai = a.w[i];
        const DUInt64 bi = (DUInt64)b[i] + borrow;
        borrow = (ai < bi) ? 1ULL : 0ULL;
        out.w[i] = (DUInt32)(ai - bi);
    }
    return (DUInt32)borrow;
}

static DVoid _FeAdd(const _SpU256& a, const _SpU256& b, _SpU256& out)
{
    const DUInt32 c = _SpAddRaw(a, b.w, out);
    if (c || _SpCmpGE(out, kP)) _SpSubRaw(out, kP, out);
}

static DVoid _FeSub(const _SpU256& a, const _SpU256& b, _SpU256& out)
{
    if (_SpSubRaw(a, b.w, out)) _SpAddRaw(out, kP, out);
}

static DVoid _FeMul(const _SpU256& a, const _SpU256& b, _SpU256& out)
{
    DUInt32 prod[16];
    DStdLib::memset(prod, 0, sizeof(prod));
    for (DInt32 i = 0; i < 8; ++i)
    {
        DUInt64 carry = 0;
        for (DInt32 j = 0; j < 8; ++j)
        {
            const DUInt64 cur = (DUInt64)prod[i + j] + (DUInt64)a.w[i] * (DUInt64)b.w[j] + carry;
            prod[i + j] = (DUInt32)(cur & 0xFFFFFFFFULL);
            carry = cur >> 32;
        }
        prod[i + 8] = (DUInt32)carry;
    }
    // 2^256 ≡ 2^32 + 977 (mod p)
    DUInt64 acc[9];
    for (DInt32 i = 0; i < 8; ++i)
        acc[i] = prod[i];
    acc[8] = 0;
    for (DInt32 i = 0; i < 8; ++i)
    {
        const DUInt64 hi = prod[i + 8];
        acc[i] += hi * 977ULL;
        acc[i + 1] += hi;
    }
    DUInt64 carry = 0;
    for (DInt32 i = 0; i < 8; ++i)
    {
        acc[i] += carry;
        out.w[i] = (DUInt32)(acc[i] & 0xFFFFFFFFULL);
        carry = acc[i] >> 32;
    }
    carry += acc[8];
    if (carry > 0)
    {
        DUInt64 c2 = carry * 977ULL;
        const DUInt64 s0 = (DUInt64)out.w[0] + (c2 & 0xFFFFFFFFULL);
        out.w[0] = (DUInt32)(s0 & 0xFFFFFFFFULL);
        DUInt64 c3 = (s0 >> 32) + (c2 >> 32) + carry;
        for (DInt32 i = 1; i < 8 && c3 > 0; ++i)
        {
            const DUInt64 si = (DUInt64)out.w[i] + c3;
            out.w[i] = (DUInt32)(si & 0xFFFFFFFFULL);
            c3 = si >> 32;
        }
        if (c3 > 0)
        {
            _SpU256 extra;
            _SpZero(extra);
            extra.w[0] = (DUInt32)(c3 * 977ULL);
            extra.w[1] = (DUInt32)c3;
            _FeAdd(out, extra, out);
        }
    }
    while (_SpCmpGE(out, kP))
        _SpSubRaw(out, kP, out);
}

static DVoid _FeSqr(const _SpU256& a, _SpU256& out)
{
    _FeMul(a, a, out);
}

static DVoid _FeInv(const _SpU256& a, _SpU256& out)
{
    // a^(p-2) mod p
    static const DUInt32 kPm2[8] = { 0xFFFFFC2Du, 0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFFu,
                                     0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu };
    _SpU256 base = a;
    _SpZero(out);
    out.w[0] = 1u;
    for (DInt32 i = 0; i < 8; ++i)
    {
        for (DInt32 bit = 0; bit < 32; ++bit)
        {
            if (((kPm2[i] >> bit) & 1u) != 0u) _FeMul(out, base, out);
            _FeSqr(base, base);
        }
    }
}

struct _JacPt
{
    _SpU256 X, Y, Z;
    DBool inf;
};

static DVoid _JacInf(_JacPt& p)
{
    _SpZero(p.X);
    _SpZero(p.Y);
    _SpZero(p.Z);
    p.inf = true;
}

static DVoid _JacFromPub64(const DByte pub64[64], _JacPt& p)
{
    _SpFromBE(pub64, p.X);
    _SpFromBE(pub64 + 32, p.Y);
    _SpZero(p.Z);
    p.Z.w[0] = 1u;
    p.inf = false;
}

static DBool _JacToPub64(const _JacPt& p, DByte pub64[64])
{
    if (p.inf || _SpIsZero(p.Z)) return false;
    _SpU256 zInv, zInv2, zInv3, ax, ay;
    _FeInv(p.Z, zInv);
    _FeSqr(zInv, zInv2);
    _FeMul(zInv2, zInv, zInv3);
    _FeMul(p.X, zInv2, ax);
    _FeMul(p.Y, zInv3, ay);
    _SpToBE(ax, pub64);
    _SpToBE(ay, pub64 + 32);
    return true;
}

static DVoid _JacDouble(const _JacPt& p, _JacPt& r)
{
    if (p.inf || _SpIsZero(p.Y))
    {
        _JacInf(r);
        return;
    }
    _JacPt outTmp;
    _SpU256 s, m, t, y2, y4, x2, m2, twoS;
    _FeSqr(p.Y, y2);
    _FeMul(p.X, y2, s);
    _FeAdd(s, s, s);
    _FeAdd(s, s, s);  // 4*X*Y^2
    _FeSqr(p.X, x2);
    _FeAdd(x2, x2, m);
    _FeAdd(m, x2, m);  // 3*X^2
    _FeSqr(m, m2);
    _FeAdd(s, s, twoS);
    _FeSub(m2, twoS, outTmp.X);
    _FeSqr(y2, y4);
    _FeAdd(y4, y4, y4);
    _FeAdd(y4, y4, y4);
    _FeAdd(y4, y4, y4);  // 8*Y^4
    _FeSub(s, outTmp.X, t);
    _FeMul(m, t, outTmp.Y);
    _FeSub(outTmp.Y, y4, outTmp.Y);
    _FeMul(p.Y, p.Z, outTmp.Z);
    _FeAdd(outTmp.Z, outTmp.Z, outTmp.Z);
    outTmp.inf = false;
    r = outTmp;
}

static DVoid _JacAdd(const _JacPt& p, const _JacPt& q, _JacPt& r)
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
    _JacPt outTmp;
    _SpU256 z1z1, z2z2, u1, u2, s1, s2, h, rr, hh, hhh, v, r2, twoV, t1, t2;
    _FeSqr(p.Z, z1z1);
    _FeSqr(q.Z, z2z2);
    _FeMul(p.X, z2z2, u1);
    _FeMul(q.X, z1z1, u2);
    _FeMul(p.Y, q.Z, t1);
    _FeMul(t1, z2z2, s1);
    _FeMul(q.Y, p.Z, t2);
    _FeMul(t2, z1z1, s2);
    _FeSub(u2, u1, h);
    _FeSub(s2, s1, rr);
    if (_SpIsZero(h))
    {
        if (_SpIsZero(rr))
            _JacDouble(p, r);
        else
            _JacInf(r);
        return;
    }
    _FeSqr(h, hh);
    _FeMul(h, hh, hhh);
    _FeMul(u1, hh, v);
    _FeSqr(rr, r2);
    _FeAdd(v, v, twoV);
    _FeSub(r2, hhh, outTmp.X);
    _FeSub(outTmp.X, twoV, outTmp.X);
    _FeSub(v, outTmp.X, t1);
    _FeMul(rr, t1, outTmp.Y);
    _FeMul(s1, hhh, t2);
    _FeSub(outTmp.Y, t2, outTmp.Y);
    _FeMul(p.Z, q.Z, t1);
    _FeMul(t1, h, outTmp.Z);
    outTmp.inf = false;
    r = outTmp;
}

static DVoid _SpSelectCT(_SpU256& out, const _SpU256& a, const _SpU256& b, DUInt32 mask)
{
    for (DInt32 i = 0; i < 8; ++i)
        out.w[i] = (a.w[i] & ~mask) | (b.w[i] & mask);
}

static DUInt32 _SpSubRawCT(const _SpU256& a, const DUInt32 b[8], _SpU256& out)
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

static DVoid _ScReduce(_SpU256& a)
{
    // secp256k1 群阶 n > 2^255 => 任意 256-bit a < 2*n, 单次条件减法常数时间归约
    _SpU256 sub;
    const DUInt32 br = _SpSubRawCT(a, kN, sub);
    const DUInt32 mask = (DUInt32)0u - ((br ^ 1u) & 1u);
    _SpSelectCT(a, a, sub, mask);
    DSecureZero(&sub, sizeof(sub));
}

static DVoid _ScAdd(const _SpU256& a, const _SpU256& b, _SpU256& out)
{
    _SpU256 r, sub;
    const DUInt32 c = _SpAddRaw(a, b.w, r);
    const DUInt32 br = _SpSubRawCT(r, kN, sub);
    const DUInt32 doSub = (c | (br ^ 1u)) & 1u;
    const DUInt32 mask = (DUInt32)0u - doSub;
    _SpSelectCT(out, r, sub, mask);
    DSecureZero(&r, sizeof(r));
    DSecureZero(&sub, sizeof(sub));
}

static DVoid _ScNeg(const _SpU256& a, _SpU256& out)
{
    DUInt32 nz = 0;
    for (DInt32 i = 0; i < 8; ++i)
        nz |= a.w[i];
    const DUInt32 nzBit = (nz | ((DUInt32)0u - nz)) >> 31;
    const DUInt32 mask = (DUInt32)0u - nzBit;
    _SpU256 nU, neg, zero;
    DStdLib::memcpy(nU.w, kN, sizeof(kN));
    _SpSubRawCT(nU, a.w, neg);
    _SpZero(zero);
    _SpSelectCT(out, zero, neg, mask);
    DSecureZero(&neg, sizeof(neg));
}

static DVoid _ScMul(const _SpU256& a, const _SpU256& b, _SpU256& out)
{
    _SpU256 res, aa = a, tmp;
    _SpZero(res);
    _ScReduce(aa);
    for (DInt32 i = 7; i >= 0; --i)
    {
        for (DInt32 bit = 31; bit >= 0; --bit)
        {
            _ScAdd(res, res, res);
            _ScAdd(res, aa, tmp);
            const DUInt32 mask = (DUInt32)0u - ((b.w[i] >> bit) & 1u);
            _SpSelectCT(res, res, tmp, mask);
        }
    }
    out = res;
    DSecureZero(&res, sizeof(res));
    DSecureZero(&aa, sizeof(aa));
    DSecureZero(&tmp, sizeof(tmp));
}

static DBool _FeEqual(const _SpU256& a, const _SpU256& b)
{
    DUInt32 diff = 0;
    for (DInt32 i = 0; i < 8; ++i)
        diff |= (a.w[i] ^ b.w[i]);
    return diff == 0u;
}

// 常数时间 secp256k1 任意点标量乘 (产出 33B SEC1 压缩点):
//   · 全部秘密标量点乘均委托给经 --ctime-k1 机械验证常数时间的 DECP256K1::ECDH;
//   · 通过同时计算 x1 = x(k*Q) 与 x2 = x((k+1)*Q) 并校验群律 (x2 + x1 + xQ)*(x1 - xQ)^2 == (y - yQ)^2 (mod p)
//     在素数阶曲线上唯一无歧义确定 Y 奇偶性 (0x02 / 0x03), 彻底消除任何非常数时间秘密点乘循环!
static DBool _EcdhCompressedCT(const _SpU256& scalarIn, const DByte peerPub64[64], DByte outCompressed33[33])
{
    if (!peerPub64 || !outCompressed33 || !DECP256K1::IsValidPublicKey(peerPub64)) return false;
    _SpU256 k = scalarIn;
    _ScReduce(k);
    if (_SpIsZero(k))
    {
        DSecureZero(&k, sizeof(k));
        return false;
    }

    // 处理极罕见边界 k == 1 与 k == n - 1
    _SpU256 one;
    _SpZero(one);
    one.w[0] = 1u;
    if (_FeEqual(k, one))
    {
        DSecureZero(&k, sizeof(k));
        return DECP256K1::TryCompressPubKey(peerPub64, outCompressed33);
    }

    _SpU256 kPlus1;
    _ScAdd(k, one, kPlus1);
    if (_SpIsZero(kPlus1))
    {
        // k == n - 1 => k*Q == -Q (X 相同, Y 取反)
        DSecureZero(&k, sizeof(k));
        DSecureZero(&kPlus1, sizeof(kPlus1));
        DByte negQ[64];
        DStdLib::memcpy(negQ, peerPub64, 32);
        _SpU256 yQ, pU, nyQ;
        _SpFromBE(peerPub64 + 32, yQ);
        DStdLib::memcpy(pU.w, kP, sizeof(kP));
        _SpSubRawCT(pU, yQ.w, nyQ);
        _SpToBE(nyQ, negQ + 32);
        const DBool ok = DECP256K1::TryCompressPubKey(negQ, outCompressed33);
        DSecureZero(negQ, sizeof(negQ));
        return ok;
    }

    DByte kBE[32], k1BE[32], x1[32], x2[32];
    _SpToBE(k, kBE);
    _SpToBE(kPlus1, k1BE);
    DSecureZero(&k, sizeof(k));
    DSecureZero(&kPlus1, sizeof(kPlus1));

    const DBool ok1 = DECP256K1::ECDH(kBE, peerPub64, x1);
    const DBool ok2 = ok1 && DECP256K1::ECDH(k1BE, peerPub64, x2);
    DSecureZero(kBE, sizeof(kBE));
    DSecureZero(k1BE, sizeof(k1BE));
    if (!ok2)
    {
        DSecureZero(x1, sizeof(x1));
        DSecureZero(x2, sizeof(x2));
        return false;
    }

    DByte even33[33], pEven64[64];
    even33[0] = 0x02u;
    DStdLib::memcpy(even33 + 1, x1, 32);
    if (!DECP256K1::DecompressPubKey(even33, pEven64))
    {
        DSecureZero(x1, sizeof(x1));
        DSecureZero(x2, sizeof(x2));
        DSecureZero(even33, sizeof(even33));
        return false;
    }

    _SpU256 x1F, yEF, x2F, xQF, yQF, dx, dx2, sumX, rhs, dyEven, lhsEven, pU, yOddF, dyOdd, lhsOdd;
    _SpFromBE(x1, x1F);
    _SpFromBE(pEven64 + 32, yEF);
    _SpFromBE(x2, x2F);
    _SpFromBE(peerPub64, xQF);
    _SpFromBE(peerPub64 + 32, yQF);
    DSecureZero(pEven64, sizeof(pEven64));
    DSecureZero(even33, sizeof(even33));

    _FeSub(x1F, xQF, dx);
    _FeSqr(dx, dx2);
    _FeAdd(x2F, x1F, sumX);
    _FeAdd(sumX, xQF, sumX);
    _FeMul(sumX, dx2, rhs);

    _FeSub(yEF, yQF, dyEven);
    _FeSqr(dyEven, lhsEven);

    DStdLib::memcpy(pU.w, kP, sizeof(kP));
    _SpSubRawCT(pU, yEF.w, yOddF);
    _FeSub(yOddF, yQF, dyOdd);
    _FeSqr(dyOdd, lhsOdd);

    const DBool isEven = _FeEqual(lhsEven, rhs);
    const DBool isOdd = _FeEqual(lhsOdd, rhs);
    DSecureZero(&x1F, sizeof(x1F));
    DSecureZero(&yEF, sizeof(yEF));
    DSecureZero(&x2F, sizeof(x2F));
    DSecureZero(&dx, sizeof(dx));
    DSecureZero(&dx2, sizeof(dx2));
    DSecureZero(&sumX, sizeof(sumX));
    DSecureZero(&rhs, sizeof(rhs));
    DSecureZero(&dyEven, sizeof(dyEven));
    DSecureZero(&lhsEven, sizeof(lhsEven));
    DSecureZero(&yOddF, sizeof(yOddF));
    DSecureZero(&dyOdd, sizeof(dyOdd));
    DSecureZero(&lhsOdd, sizeof(lhsOdd));
    DSecureZero(x2, sizeof(x2));

    if (!isEven && !isOdd)
    {
        DSecureZero(x1, sizeof(x1));
        return false;
    }
    outCompressed33[0] = isEven ? 0x02u : 0x03u;
    DStdLib::memcpy(outCompressed33 + 1, x1, 32);
    DSecureZero(x1, sizeof(x1));
    return true;
}

// ============================================================================
// BIP-352 扩展 Bech32m 编解码 (支持 117 字符 sp1q... / tsp1q...)
// ============================================================================

static const char kBech32Charset[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
static const DUInt32 kBech32mConst = 0x2bc830a3u;

static DUInt32 _Bech32Polymod(const DByte* vals, DInt32 len)
{
    static const DUInt32 kGen[5] = { 0x3b6a57b2u, 0x26508e6du, 0x1ea119fau, 0x3d4233ddu, 0x2a1462b3u };
    DUInt32 chk = 1u;
    for (DInt32 i = 0; i < len; ++i)
    {
        const DUInt32 top = chk >> 25;
        chk = ((chk & 0x1ffffffu) << 5) ^ vals[i];
        for (DInt32 j = 0; j < 5; ++j)
        {
            if (((top >> j) & 1u) != 0u) chk ^= kGen[j];
        }
    }
    return chk;
}

static DInt32 _Bech32CharVal(char c)
{
    if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    for (DInt32 i = 0; i < 32; ++i)
    {
        if (kBech32Charset[i] == c) return i;
    }
    return -1;
}

static DBool _ConvertBits(const DByte* in, DInt32 inLen, DInt32 fromBits, DInt32 toBits, DBool pad, DByte* out,
                          DInt32 outCap, DInt32& outLen)
{
    outLen = 0;
    DUInt32 acc = 0;
    DInt32 bits = 0;
    const DUInt32 maxv = (1u << toBits) - 1u;
    for (DInt32 i = 0; i < inLen; ++i)
    {
        const DUInt32 v = in[i];
        if ((v >> fromBits) != 0u) return false;
        acc = (acc << fromBits) | v;
        bits += fromBits;
        while (bits >= toBits)
        {
            bits -= toBits;
            if (outLen >= outCap) return false;
            out[outLen++] = (DByte)((acc >> bits) & maxv);
        }
    }
    if (pad)
    {
        if (bits > 0)
        {
            if (outLen >= outCap) return false;
            out[outLen++] = (DByte)((acc << (toBits - bits)) & maxv);
        }
    }
    else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) != 0u)
    {
        return false;
    }
    return true;
}

static DVoid _BuildSmallestOutpoint36(const DBtcUtxo* utxos, DInt32 count, DByte out36[36])
{
    DStdLib::memset(out36, 0xFF, 36);
    for (DInt32 i = 0; i < count; ++i)
    {
        DByte cur[36];
        // BIP-352: wire-order txid (little-endian) || vout (4B little-endian)
        for (DInt32 b = 0; b < 32; ++b)
            cur[b] = utxos[i].txid[31 - b];
        cur[32] = (DByte)(utxos[i].vout & 0xFFu);
        cur[33] = (DByte)((utxos[i].vout >> 8) & 0xFFu);
        cur[34] = (DByte)((utxos[i].vout >> 16) & 0xFFu);
        cur[35] = (DByte)((utxos[i].vout >> 24) & 0xFFu);
        if (i == 0 || DStdLib::memcmp(cur, out36, 36) < 0) DStdLib::memcpy(out36, cur, 36);
    }
}
}  // namespace

DBtcSilentPaymentIdentity::DBtcSilentPaymentIdentity() : network(DBTC_NET_MAINNET), accountIndex(0)
{
    DStdLib::memset(scanPrivKey, 0, sizeof(scanPrivKey));
    DStdLib::memset(scanPubKey, 0, sizeof(scanPubKey));
    DStdLib::memset(spendPubKey, 0, sizeof(spendPubKey));
}

DBtcSilentPaymentIdentity::~DBtcSilentPaymentIdentity()
{
    WipeSecrets();
}

DVoid DBtcSilentPaymentIdentity::WipeSecrets()
{
    DSecureZero(scanPrivKey, sizeof(scanPrivKey));
}

DBtcSilentPaymentOutput::DBtcSilentPaymentOutput() : outputIndexK(0)
{
    DStdLib::memset(outputXOnly, 0, sizeof(outputXOnly));
    DStdLib::memset(tweakScalar, 0, sizeof(tweakScalar));
}

DBtcStonewallResult::DBtcStonewallResult()
    : ok(false),
      paymentSats(0),
      decoyEqualSats(0),
      changeASats(0),
      changeBSats(0),
      feeSats(0),
      selectedInputCount(0),
      outputCount(0),
      entropyMilliBits(0)
{
}

DStringA DBtcPrivacy::EncodeSilentPaymentAddress(const DByte scanPub33[33], const DByte spendPub33[33],
                                                 DBtcNetwork network)
{
    if (!scanPub33 || !spendPub33) return DStringA();
    DByte p64[64];
    if (!DECP256K1::DecompressPubKey(scanPub33, p64) || !DECP256K1::DecompressPubKey(spendPub33, p64))
        return DStringA();
    DSecureZero(p64, sizeof(p64));

    DCStr hrp = DBtcAddress::IsTestNetwork(network) ? "tsp" : "sp";
    const DInt32 hrpLen = (DInt32)DStdLib::strlen(hrp);

    DByte payload66[66];
    DStdLib::memcpy(payload66, scanPub33, 33);
    DStdLib::memcpy(payload66 + 33, spendPub33, 33);

    DByte data5[120];
    data5[0] = 0u;  // BIP-352 version 0
    DInt32 convLen = 0;
    if (!_ConvertBits(payload66, 66, 8, 5, true, data5 + 1, 118, convLen)) return DStringA();
    const DInt32 dataLen = 1 + convLen;

    DByte polyBuf[160];
    DInt32 pLen = 0;
    for (DInt32 i = 0; i < hrpLen; ++i)
        polyBuf[pLen++] = (DByte)((DByte)hrp[i] >> 5);
    polyBuf[pLen++] = 0u;
    for (DInt32 i = 0; i < hrpLen; ++i)
        polyBuf[pLen++] = (DByte)((DByte)hrp[i] & 0x1Fu);
    for (DInt32 i = 0; i < dataLen; ++i)
        polyBuf[pLen++] = data5[i];
    for (DInt32 i = 0; i < 6; ++i)
        polyBuf[pLen++] = 0u;

    const DUInt32 mod = _Bech32Polymod(polyBuf, pLen) ^ kBech32mConst;
    DStringA out(hrp);
    out.Append("1");
    for (DInt32 i = 0; i < dataLen; ++i)
    {
        char ch[2] = { kBech32Charset[data5[i] & 0x1Fu], 0 };
        out.Append(ch);
    }
    for (DInt32 i = 0; i < 6; ++i)
    {
        char ch[2] = { kBech32Charset[(mod >> (5 * (5 - i))) & 0x1Fu], 0 };
        out.Append(ch);
    }
    return out;
}

DBool DBtcPrivacy::ParseSilentPaymentAddress(DCStr spAddr, DByte outScanPub33[33], DByte outSpendPub33[33],
                                             DBool* outIsTestnet, DStringA* errOut)
{
    if (errOut) errOut->Empty();
    if (outIsTestnet) *outIsTestnet = false;
    if (!spAddr || !outScanPub33 || !outSpendPub33)
    {
        if (errOut) *errOut = "Silent Payment address parameter is empty";
        return false;
    }
    DStringA s(spAddr);
    s.Trim();
    const DInt32 len = s.GetDataLength();
    if (len < 110 || len > 125)
    {
        if (errOut) *errOut = "Invalid BIP-352 Silent Payment address length";
        return false;
    }

    DBool hasUpper = false, hasLower = false;
    DInt32 sep = -1;
    for (DInt32 i = 0; i < len; ++i)
    {
        const char c = s.GetStr()[i];
        if (c >= 'A' && c <= 'Z') hasUpper = true;
        if (c >= 'a' && c <= 'z') hasLower = true;
        if (c == '1') sep = i;
    }
    if ((hasUpper && hasLower) || sep < 2 || sep > 4 || len - sep - 1 < 7)
    {
        if (errOut) *errOut = "Invalid BIP-352 Bech32m separator or mixed case";
        return false;
    }

    DStringA hrp;
    for (DInt32 i = 0; i < sep; ++i)
    {
        char c = s.GetStr()[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        char ch[2] = { c, 0 };
        hrp.Append(ch);
    }
    DBool isTest = false;
    if (hrp == "sp")
        isTest = false;
    else if (hrp == "tsp")
        isTest = true;
    else
    {
        if (errOut) *errOut = "BIP-352 prefix must be sp1... or tsp1...";
        return false;
    }

    const DInt32 dataPartLen = len - sep - 1;
    DByte vals[140];
    DByte polyBuf[160];
    DInt32 pLen = 0;
    for (DInt32 i = 0; i < hrp.GetDataLength(); ++i)
        polyBuf[pLen++] = (DByte)((DByte)hrp.GetStr()[i] >> 5);
    polyBuf[pLen++] = 0u;
    for (DInt32 i = 0; i < hrp.GetDataLength(); ++i)
        polyBuf[pLen++] = (DByte)((DByte)hrp.GetStr()[i] & 0x1Fu);
    for (DInt32 i = 0; i < dataPartLen; ++i)
    {
        const DInt32 v = _Bech32CharVal(s.GetStr()[sep + 1 + i]);
        if (v < 0)
        {
            if (errOut) *errOut = "BIP-352 contains illegal Bech32 character";
            return false;
        }
        vals[i] = (DByte)v;
        polyBuf[pLen++] = (DByte)v;
    }
    if (_Bech32Polymod(polyBuf, pLen) != kBech32mConst)
    {
        if (errOut) *errOut = "BIP-352 Bech32m checksum failed";
        return false;
    }
    if (vals[0] != 0u)
    {
        if (errOut) *errOut = "Only BIP-352 v0 Silent Payment addresses are supported";
        return false;
    }

    DByte payload[80];
    DInt32 payloadLen = 0;
    if (!_ConvertBits(vals + 1, dataPartLen - 7, 5, 8, false, payload, (DInt32)sizeof(payload), payloadLen) ||
        payloadLen != 66)
    {
        if (errOut) *errOut = "BIP-352 payload is not 66 bytes (B_scan || B_spend)";
        return false;
    }
    DByte tmp64[64];
    if (!DECP256K1::DecompressPubKey(payload, tmp64) || !DECP256K1::DecompressPubKey(payload + 33, tmp64))
    {
        DSecureZero(tmp64, sizeof(tmp64));
        if (errOut) *errOut = "BIP-352 scan or spend public key is not on the secp256k1 curve";
        return false;
    }
    DSecureZero(tmp64, sizeof(tmp64));

    DStdLib::memcpy(outScanPub33, payload, 33);
    DStdLib::memcpy(outSpendPub33, payload + 33, 33);
    if (outIsTestnet) *outIsTestnet = isTest;
    return true;
}

DBool DBtcPrivacy::DeriveSilentPaymentIdentity(const DByte seed64[64], DUInt32 accountIndex, DBtcNetwork network,
                                               DBtcSilentPaymentIdentity& outId, DStringA* errOut)
{
    outId.WipeSecrets();
    outId.spAddress.Empty();
    if (errOut) errOut->Empty();
    if (!seed64)
    {
        if (errOut) *errOut = "Seed is empty";
        return false;
    }

    DByte mPriv[32], mChain[32];
    if (!DBIP32::MasterFromSeed(seed64, 64, mPriv, mChain))
    {
        if (errOut) *errOut = "BIP-32 master key derivation failed";
        return false;
    }

    const DUInt32 coin = DBtcAddress::IsTestNetwork(network) ? 1u : 0u;
    DChar scanPath[64], spendPath[64];
    DStdLib::snprintf(scanPath, (DInt32)sizeof(scanPath), "m/352'/%u'/%u'/1'/0", coin, accountIndex);
    DStdLib::snprintf(spendPath, (DInt32)sizeof(spendPath), "m/352'/%u'/%u'/0'/0", coin, accountIndex);

    DByte scanSk[32], scanCh[32], spendSk[32], spendCh[32], p64[64];
    const DBool okScan = DBIP32::DerivePrivByPath(mPriv, mChain, scanPath, scanSk, scanCh);
    const DBool okSpend = DBIP32::DerivePrivByPath(mPriv, mChain, spendPath, spendSk, spendCh);
    DSecureZero(mPriv, sizeof(mPriv));
    DSecureZero(mChain, sizeof(mChain));
    DSecureZero(scanCh, sizeof(scanCh));
    DSecureZero(spendCh, sizeof(spendCh));
    if (!okScan || !okSpend)
    {
        DSecureZero(scanSk, sizeof(scanSk));
        DSecureZero(spendSk, sizeof(spendSk));
        if (errOut) *errOut = "BIP-352 m/352' path derivation failed";
        return false;
    }

    DBool ok = false;
    if (DECP256K1::DerivePublicKey(scanSk, p64))
    {
        DECP256K1::CompressPubKey(p64, outId.scanPubKey);
        if (DECP256K1::DerivePublicKey(spendSk, p64))
        {
            DECP256K1::CompressPubKey(p64, outId.spendPubKey);
            DStdLib::memcpy(outId.scanPrivKey, scanSk, 32);
            outId.network = network;
            outId.accountIndex = accountIndex;
            outId.spAddress = EncodeSilentPaymentAddress(outId.scanPubKey, outId.spendPubKey, network);
            ok = !outId.spAddress.IsEmpty();
        }
    }
    DSecureZero(scanSk, sizeof(scanSk));
    DSecureZero(spendSk, sizeof(spendSk));
    DSecureZero(p64, sizeof(p64));
    if (!ok)
    {
        outId.WipeSecrets();
        if (errOut) *errOut = "Failed to encode BIP-352 Silent Payment address";
    }
    return ok;
}

DBool DBtcPrivacy::CreateSilentPaymentOutput(const DByte (*inputPrivKeys32)[32], const DBtcUtxo* inputOutpoints,
                                             const DBool* inputIsTaproot, DInt32 inputCount, DCStr recipientSpAddr,
                                             DUInt32 outputK, DBtcNetwork network, DBtcSilentPaymentOutput& outOutput,
                                             DStringA* errOut)
{
    outOutput = DBtcSilentPaymentOutput();
    if (errOut) errOut->Empty();
    if (!inputPrivKeys32 || !inputOutpoints || inputCount <= 0 || inputCount > DBTC_MAX_INPUTS)
    {
        if (errOut) *errOut = "Invalid BIP-352 send parameters";
        return false;
    }
    DByte scanPub33[33], spendPub33[33];
    DBool spIsTest = false;
    if (!ParseSilentPaymentAddress(recipientSpAddr, scanPub33, spendPub33, &spIsTest, errOut)) return false;
    if (spIsTest != DBtcAddress::IsTestNetwork(network))
    {
        if (errOut) *errOut = "BIP-352 Silent Payment address network (sp1 / tsp1) does not match selected network";
        return false;
    }

    // 1. 聚合输入私钥 a_sum = sum(a_i) mod n (Taproot 输入若对应公钥 Y 为奇则取负 -a_i)
    _SpU256 aSum;
    _SpZero(aSum);
    for (DInt32 i = 0; i < inputCount; ++i)
    {
        _SpU256 ai;
        _SpFromBE(inputPrivKeys32[i], ai);
        if (_SpIsZero(ai) || _SpCmpGE(ai, kN))
        {
            DSecureZero(&aSum, sizeof(aSum));
            DSecureZero(&ai, sizeof(ai));
            if (errOut) *errOut = "Invalid input private key scalar (must satisfy 1 <= d < n)";
            return false;
        }
        if (inputIsTaproot && inputIsTaproot[i])
        {
            DByte p64[64];
            if (!DECP256K1::DerivePublicKey(inputPrivKeys32[i], p64))
            {
                DSecureZero(&aSum, sizeof(aSum));
                DSecureZero(&ai, sizeof(ai));
                if (errOut) *errOut = "Invalid input private key";
                return false;
            }
            if ((p64[63] & 1u) != 0u) _ScNeg(ai, ai);
            DSecureZero(p64, sizeof(p64));
        }
        _ScAdd(aSum, ai, aSum);
        DSecureZero(&ai, sizeof(ai));
    }
    if (_SpIsZero(aSum))
    {
        if (errOut) *errOut = "Aggregate input private key is zero; cannot derive silent output";
        return false;
    }

    DByte aSumBE[32], aSumPub64[64], aSumPub33[33];
    _SpToBE(aSum, aSumBE);
    if (!DECP256K1::DerivePublicKey(aSumBE, aSumPub64))
    {
        DSecureZero(aSumBE, sizeof(aSumBE));
        DSecureZero(&aSum, sizeof(aSum));
        return false;
    }
    DECP256K1::CompressPubKey(aSumPub64, aSumPub33);
    DSecureZero(aSumBE, sizeof(aSumBE));
    DSecureZero(aSumPub64, sizeof(aSumPub64));

    // 2. input_hash = TaggedHash("BIP0352/Inputs", smallest_outpoint[36] || A_sum[33])
    DByte hashIn[69];
    _BuildSmallestOutpoint36(inputOutpoints, inputCount, hashIn);
    DStdLib::memcpy(hashIn + 36, aSumPub33, 33);
    DByte inHash32[32];
    DECP256K1::TaggedHash("BIP0352/Inputs", hashIn, 69, inHash32);

    // 3. ecdh_shared = (input_hash * a_sum mod n) * B_scan
    _SpU256 inHashSc, ecdhSc;
    _SpFromBE(inHash32, inHashSc);
    _ScMul(inHashSc, aSum, ecdhSc);
    DSecureZero(&aSum, sizeof(aSum));

    DByte scanPub64[64], shared33[33];
    if (!DECP256K1::DecompressPubKey(scanPub33, scanPub64))
    {
        DSecureZero(&ecdhSc, sizeof(ecdhSc));
        return false;
    }
    const DBool ecdhOk = _EcdhCompressedCT(ecdhSc, scanPub64, shared33);
    DSecureZero(&ecdhSc, sizeof(ecdhSc));
    DSecureZero(scanPub64, sizeof(scanPub64));
    if (!ecdhOk)
    {
        DSecureZero(shared33, sizeof(shared33));
        if (errOut) *errOut = "Invalid BIP-352 ECDH shared point";
        return false;
    }

    // 4. t_k = TaggedHash("BIP0352/SharedSecret", shared33 || u32_be(k))
    DByte secIn[37];
    DStdLib::memcpy(secIn, shared33, 33);
    secIn[33] = (DByte)((outputK >> 24) & 0xFFu);
    secIn[34] = (DByte)((outputK >> 16) & 0xFFu);
    secIn[35] = (DByte)((outputK >> 8) & 0xFFu);
    secIn[36] = (DByte)(outputK & 0xFFu);
    DECP256K1::TaggedHash("BIP0352/SharedSecret", secIn, 37, outOutput.tweakScalar);
    DSecureZero(shared33, sizeof(shared33));
    DSecureZero(secIn, sizeof(secIn));

    // 5. P_k = B_spend + t_k * G -> x-only Taproot 输出地址
    DByte spendPub64[64], pk64[64];
    if (!DECP256K1::DecompressPubKey(spendPub33, spendPub64) ||
        !DECP256K1::PointAddScalarG(outOutput.tweakScalar, spendPub64, pk64))
    {
        if (errOut) *errOut = "BIP-352 Taproot output point derivation failed";
        return false;
    }
    DStdLib::memcpy(outOutput.outputXOnly, pk64, 32);
    outOutput.outputIndexK = outputK;
    outOutput.taprootAddress = DBtcAddress::ToBech32mP2TRNet(outOutput.outputXOnly, network);
    return !outOutput.taprootAddress.IsEmpty();
}

DBool DBtcPrivacy::ScanSilentPaymentOutput(const DByte scanPrivKey32[32], const DByte spendPubKey33[33],
                                           const DByte (*inputPubKeys33)[33], const DBtcUtxo* inputOutpoints,
                                           DInt32 inputCount, const DByte candidateOutputXOnly32[32], DUInt32 maxK,
                                           DByte outTweakScalar32[32], DUInt32* outMatchedK, DStringA* errOut)
{
    if (outTweakScalar32) DStdLib::memset(outTweakScalar32, 0, 32);
    if (outMatchedK) *outMatchedK = 0;
    if (errOut) errOut->Empty();
    if (!scanPrivKey32 || !spendPubKey33 || !inputPubKeys33 || !inputOutpoints || inputCount <= 0 ||
        inputCount > DBTC_MAX_INPUTS || !candidateOutputXOnly32)
    {
        if (errOut) *errOut = "Invalid BIP-352 scan parameters";
        return false;
    }
    if (maxK == 0u) maxK = 1u;
    if (maxK > 64u) maxK = 64u;

    _SpU256 scanSc;
    _SpFromBE(scanPrivKey32, scanSc);
    if (_SpIsZero(scanSc) || _SpCmpGE(scanSc, kN))
    {
        DSecureZero(&scanSc, sizeof(scanSc));
        if (errOut) *errOut = "Invalid BIP-352 scan private key scalar (must satisfy 1 <= b_scan < n)";
        return false;
    }

    // 1. 聚合输入公钥 A_sum = sum(A_i)
    _JacPt jSum;
    _JacInf(jSum);
    for (DInt32 i = 0; i < inputCount; ++i)
    {
        DByte p64[64];
        if (!DECP256K1::DecompressPubKey(inputPubKeys33[i], p64))
        {
            DSecureZero(&scanSc, sizeof(scanSc));
            if (errOut) *errOut = "Invalid compressed input public key point";
            return false;
        }
        _JacPt jCur;
        _JacFromPub64(p64, jCur);
        _JacAdd(jSum, jCur, jSum);
    }
    DByte aSum64[64], aSum33[33];
    if (!_JacToPub64(jSum, aSum64))
    {
        DSecureZero(&scanSc, sizeof(scanSc));
        if (errOut) *errOut = "Aggregate input public key is point at infinity";
        return false;
    }
    DECP256K1::CompressPubKey(aSum64, aSum33);

    // 2. input_hash = TaggedHash("BIP0352/Inputs", smallest_outpoint[36] || A_sum[33])
    DByte hashIn[69];
    _BuildSmallestOutpoint36(inputOutpoints, inputCount, hashIn);
    DStdLib::memcpy(hashIn + 36, aSum33, 33);
    DByte inHash32[32];
    DECP256K1::TaggedHash("BIP0352/Inputs", hashIn, 69, inHash32);

    // 3. ecdh_shared = (input_hash * b_scan mod n) * A_sum
    _SpU256 inHashSc, ecdhSc;
    _SpFromBE(inHash32, inHashSc);
    _ScMul(inHashSc, scanSc, ecdhSc);
    DSecureZero(&scanSc, sizeof(scanSc));

    DByte shared33[33];
    const DBool ecdhOk = _EcdhCompressedCT(ecdhSc, aSum64, shared33);
    DSecureZero(&ecdhSc, sizeof(ecdhSc));
    if (!ecdhOk)
    {
        DSecureZero(shared33, sizeof(shared33));
        return false;
    }

    DByte spendPub64[64];
    if (!DECP256K1::DecompressPubKey(spendPubKey33, spendPub64))
    {
        DSecureZero(shared33, sizeof(shared33));
        return false;
    }

    DByte secIn[37], tk[32], pk64[64];
    DStdLib::memcpy(secIn, shared33, 33);
    for (DUInt32 k = 0; k < maxK; ++k)
    {
        secIn[33] = (DByte)((k >> 24) & 0xFFu);
        secIn[34] = (DByte)((k >> 16) & 0xFFu);
        secIn[35] = (DByte)((k >> 8) & 0xFFu);
        secIn[36] = (DByte)(k & 0xFFu);
        DECP256K1::TaggedHash("BIP0352/SharedSecret", secIn, 37, tk);
        if (DECP256K1::PointAddScalarG(tk, spendPub64, pk64) && DStdLib::memcmp(pk64, candidateOutputXOnly32, 32) == 0)
        {
            if (outTweakScalar32) DStdLib::memcpy(outTweakScalar32, tk, 32);
            if (outMatchedK) *outMatchedK = k;
            DSecureZero(shared33, sizeof(shared33));
            DSecureZero(secIn, sizeof(secIn));
            DSecureZero(tk, sizeof(tk));
            return true;
        }
    }
    DSecureZero(shared33, sizeof(shared33));
    DSecureZero(secIn, sizeof(secIn));
    DSecureZero(tk, sizeof(tk));
    return false;
}

DBool DBtcPrivacy::DeriveSilentPaymentSpendKey(const DByte seed64[64], DUInt32 accountIndex, DBtcNetwork network,
                                               const DByte tweakScalar32[32], DByte outTweakedPrivKey32[32],
                                               DByte outOutputXOnly32[32], DStringA* errOut)
{
    if (outTweakedPrivKey32) DStdLib::memset(outTweakedPrivKey32, 0, 32);
    if (outOutputXOnly32) DStdLib::memset(outOutputXOnly32, 0, 32);
    if (errOut) errOut->Empty();
    if (!seed64 || !tweakScalar32 || !outTweakedPrivKey32 || !outOutputXOnly32)
    {
        if (errOut) *errOut = "BIP-352 spend key derivation parameters are empty";
        return false;
    }

    _SpU256 tSc;
    _SpFromBE(tweakScalar32, tSc);
    if (_SpIsZero(tSc) || _SpCmpGE(tSc, kN))
    {
        DSecureZero(&tSc, sizeof(tSc));
        if (errOut) *errOut = "Invalid BIP-352 tweak scalar t_k (must satisfy 1 <= t_k < n)";
        return false;
    }

    DByte mPriv[32], mChain[32];
    if (!DBIP32::MasterFromSeed(seed64, 64, mPriv, mChain))
    {
        DSecureZero(&tSc, sizeof(tSc));
        if (errOut) *errOut = "BIP-32 master key derivation failed";
        return false;
    }

    const DUInt32 coin = DBtcAddress::IsTestNetwork(network) ? 1u : 0u;
    DChar spendPath[64];
    DStdLib::snprintf(spendPath, (DInt32)sizeof(spendPath), "m/352'/%u'/%u'/0'/0", coin, accountIndex);

    DByte spendSk[32], spendCh[32];
    const DBool okSpend = DBIP32::DerivePrivByPath(mPriv, mChain, spendPath, spendSk, spendCh);
    DSecureZero(mPriv, sizeof(mPriv));
    DSecureZero(mChain, sizeof(mChain));
    DSecureZero(spendCh, sizeof(spendCh));
    if (!okSpend)
    {
        DSecureZero(&tSc, sizeof(tSc));
        DSecureZero(spendSk, sizeof(spendSk));
        if (errOut) *errOut = "BIP-352 spend private key path m/352'/.../0'/0 derivation failed";
        return false;
    }

    _SpU256 bSc, dSc;
    _SpFromBE(spendSk, bSc);
    DSecureZero(spendSk, sizeof(spendSk));
    if (_SpIsZero(bSc) || _SpCmpGE(bSc, kN))
    {
        DSecureZero(&tSc, sizeof(tSc));
        DSecureZero(&bSc, sizeof(bSc));
        if (errOut) *errOut = "Derived spend private key scalar is invalid";
        return false;
    }

    // d = (b_spend + t_k) mod n (常数时间标量加)
    _ScAdd(bSc, tSc, dSc);
    DSecureZero(&bSc, sizeof(bSc));
    DSecureZero(&tSc, sizeof(tSc));
    if (_SpIsZero(dSc))
    {
        DSecureZero(&dSc, sizeof(dSc));
        if (errOut) *errOut = "Derived BIP-352 spend private key is zero";
        return false;
    }

    DByte dBE[32], q64[64];
    _SpToBE(dSc, dBE);
    if (!DECP256K1::DerivePublicKey(dBE, q64))
    {
        DSecureZero(&dSc, sizeof(dSc));
        DSecureZero(dBE, sizeof(dBE));
        if (errOut) *errOut = "Failed to compute BIP-352 output public key";
        return false;
    }

    // BIP-340 偶 Y 对齐: 若 Q.y 为奇数则 d = n - d
    if ((q64[63] & 1u) != 0u)
    {
        _ScNeg(dSc, dSc);
        _SpToBE(dSc, dBE);
    }
    DStdLib::memcpy(outTweakedPrivKey32, dBE, 32);
    DStdLib::memcpy(outOutputXOnly32, q64, 32);

    DSecureZero(&dSc, sizeof(dSc));
    DSecureZero(dBE, sizeof(dBE));
    DSecureZero(q64, sizeof(q64));
    return true;
}

DBool DBtcPrivacy::BuildAndSignSilentPaymentSpend(const DByte seed64[64], DUInt32 accountIndex, DBtcNetwork network,
                                                  const DBtcUtxo* utxos, const DByte (*tweakScalars32)[32],
                                                  DInt32 utxoCount, DCStr toAddress, DUInt64 amountSats,
                                                  DCStr changeAddress, DUInt64 feeSats, DUInt32 lockTime,
                                                  DBtcSignedTx& outTx, DStringA* errOut)
{
    outTx = DBtcSignedTx();
    if (errOut) errOut->Empty();
    static const DUInt64 kMaxBtcSats = 2100000000000000ULL;
    if (!seed64 || !utxos || !tweakScalars32 || utxoCount <= 0 || utxoCount > DBTC_MAX_INPUTS || !toAddress ||
        !toAddress[0])
    {
        if (errOut) *errOut = "Invalid BIP-352 silent payment spend parameters";
        outTx.message = "invalid silent payment spend arguments";
        return false;
    }

    const DBool netIsTest = DBtcAddress::IsTestNetwork(network);
    DBool toIsTest = false;
    if (!DBtcAddress::Validate(toAddress, NULL, &toIsTest) || toIsTest != netIsTest)
    {
        if (errOut) *errOut = "Invalid recipient address format or network mismatch";
        outTx.message = "invalid recipient address or network mismatch";
        return false;
    }

    DUInt64 totalIn = 0;
    for (DInt32 i = 0; i < utxoCount; ++i)
    {
        for (DInt32 j = 0; j < i; ++j)
        {
            if (utxos[i].vout == utxos[j].vout && DStdLib::memcmp(utxos[i].txid, utxos[j].txid, DBTC_TXID_SIZE) == 0)
            {
                if (errOut) *errOut = "Duplicate input outpoint (txid:vout)";
                outTx.message = "duplicate input outpoint";
                return false;
            }
        }
        if (utxos[i].valueSats == 0ULL || utxos[i].valueSats > kMaxBtcSats - totalIn)
        {
            if (errOut) *errOut = "Silent payment input amount is invalid or overflows";
            outTx.message = "invalid input value";
            return false;
        }
        totalIn += utxos[i].valueSats;
    }

    if (feeSats == 0ULL || feeSats >= totalIn)
    {
        if (errOut) *errOut = "Miner fee must be greater than 0 and less than total input amount";
        outTx.message = "invalid feeSats";
        return false;
    }

    DBtcOutput outputs[2];
    DInt32 outputCount = 0;
    DUInt64 changeSats = 0;
    if (amountSats == 0ULL)
    {
        const DUInt64 sendSats = totalIn - feeSats;
        if (sendSats < DBTC_DUST_THRESHOLD_SATS)
        {
            if (errOut) *errOut = "Remaining amount after fee is below dust limit (546 sats)";
            outTx.message = "sweep output below dust threshold";
            return false;
        }
        outputs[0].address = toAddress;
        outputs[0].valueSats = sendSats;
        outputCount = 1;
    }
    else
    {
        if (amountSats < DBTC_DUST_THRESHOLD_SATS)
        {
            if (errOut) *errOut = "Transfer amount is below Bitcoin dust limit (546 sats)";
            outTx.message = "amount below dust threshold";
            return false;
        }
        if (amountSats > totalIn - feeSats)
        {
            if (errOut) *errOut = "Silent payment UTXO balance is insufficient to cover amount and fee";
            outTx.message = "insufficient silent payment UTXO balance";
            return false;
        }
        outputs[0].address = toAddress;
        outputs[0].valueSats = amountSats;
        outputCount = 1;
        const DUInt64 rem = totalIn - amountSats - feeSats;
        if (rem >= DBTC_DUST_THRESHOLD_SATS)
        {
            if (!changeAddress || !changeAddress[0])
            {
                if (errOut) *errOut = "Partial spend leaves change but no change address was provided (refusing to burn change as fee)";
                outTx.message = "change address required for non-dust remainder";
                return false;
            }
            DBool chgIsTest = false;
            if (!DBtcAddress::Validate(changeAddress, NULL, &chgIsTest) || chgIsTest != netIsTest)
            {
                if (errOut) *errOut = "Invalid change address or network mismatch";
                outTx.message = "invalid change address";
                return false;
            }
            outputs[1].address = changeAddress;
            outputs[1].valueSats = rem;
            outputCount = 2;
            changeSats = rem;
        }
    }

    DByte outSpks[2][DBTC_MAX_SCRIPT_SIZE];
    DInt32 outSpkLens[2] = { 0, 0 };
    DUInt64 totalOut = 0;
    for (DInt32 i = 0; i < outputCount; ++i)
    {
        if (!DBtcTx::AddressToScriptPubKey(outputs[i].address.GetStr(), outSpks[i], &outSpkLens[i]) ||
            outSpkLens[i] <= 0)
        {
            if (errOut) *errOut = "Failed to resolve recipient or change output scriptPubKey";
            outTx.message = "failed to resolve output scriptPubKey";
            return false;
        }
        totalOut += outputs[i].valueSats;
    }

    DByte tweakedSks[DBTC_MAX_INPUTS][32];
    DByte outXOnlys[DBTC_MAX_INPUTS][32];
    DByte inputSpks[DBTC_MAX_INPUTS][DBTC_MAX_SCRIPT_SIZE];
    DInt32 inputSpkLens[DBTC_MAX_INPUTS];
    DStdLib::memset(tweakedSks, 0, sizeof(tweakedSks));
    DStdLib::memset(outXOnlys, 0, sizeof(outXOnlys));
    DStdLib::memset(inputSpks, 0, sizeof(inputSpks));
    DStdLib::memset(inputSpkLens, 0, sizeof(inputSpkLens));

    for (DInt32 i = 0; i < utxoCount; ++i)
    {
        if (!DeriveSilentPaymentSpendKey(seed64, accountIndex, network, tweakScalars32[i], tweakedSks[i], outXOnlys[i],
                                         errOut))
        {
            DSecureZero(tweakedSks, sizeof(tweakedSks));
            outTx.message = (errOut && !errOut->IsEmpty()) ? *errOut : DStringA("failed to derive BIP-352 spend key");
            return false;
        }
        inputSpks[i][0] = 0x51u;
        inputSpks[i][1] = 0x20u;
        DStdLib::memcpy(inputSpks[i] + 2, outXOnlys[i], 32);
        inputSpkLens[i] = 34;
    }

    const DUInt32 txVersion = 2u;
    DByte sigs[DBTC_MAX_INPUTS][64];
    for (DInt32 i = 0; i < utxoCount; ++i)
    {
        DByte sighash[32];
        if (!DBtcTx::ComputeTaprootSighashMulti(txVersion, utxos, inputSpks, inputSpkLens, utxoCount, i, outputs,
                                                outputCount, lockTime, 0x00u, sighash) ||
            !DBtcTx::SchnorrSign(tweakedSks[i], sighash, NULL, sigs[i]) ||
            !DBtcTx::SchnorrVerify(outXOnlys[i], sighash, sigs[i]))
        {
            DSecureZero(tweakedSks, sizeof(tweakedSks));
            if (errOut) *errOut = "BIP-352 Taproot Schnorr signing or self-verification failed";
            outTx.message = "BIP-340 Schnorr sign/verify failed";
            return false;
        }
    }
    DSecureZero(tweakedSks, sizeof(tweakedSks));

    auto appendU32LE = [](DBuffer& buf, DUInt32 v)
    {
        DByte b[4] = { (DByte)(v & 0xFFu), (DByte)((v >> 8) & 0xFFu), (DByte)((v >> 16) & 0xFFu),
                       (DByte)((v >> 24) & 0xFFu) };
        buf.Append(b, 4);
    };
    auto appendU64LE = [](DBuffer& buf, DUInt64 v)
    {
        DByte b[8];
        for (DInt32 k = 0; k < 8; ++k)
            b[k] = (DByte)((v >> (k * 8)) & 0xFFu);
        buf.Append(b, 8);
    };
    auto appendCs = [](DBuffer& buf, DUInt64 v)
    {
        DByte cs[9];
        const DInt32 n = DBtcTx::EncodeCompactSize(v, cs, (DInt32)sizeof(cs));
        if (n > 0) buf.Append(cs, (DSizeT)n);
    };

    // 1. Base Tx (计算 txid 与 baseLen)
    DBuffer baseTx;
    appendU32LE(baseTx, txVersion);
    appendCs(baseTx, (DUInt64)utxoCount);
    for (DInt32 i = 0; i < utxoCount; ++i)
    {
        DByte prevLe[32];
        for (DInt32 b = 0; b < 32; ++b)
            prevLe[b] = utxos[i].txid[31 - b];
        baseTx.Append(prevLe, 32);
        appendU32LE(baseTx, utxos[i].vout);
        DByte z = 0x00u;
        baseTx.Append(&z, 1);
        appendU32LE(baseTx, utxos[i].sequence);
    }
    appendCs(baseTx, (DUInt64)outputCount);
    for (DInt32 i = 0; i < outputCount; ++i)
    {
        appendU64LE(baseTx, outputs[i].valueSats);
        appendCs(baseTx, (DUInt64)outSpkLens[i]);
        baseTx.Append(outSpks[i], (DSizeT)outSpkLens[i]);
    }
    appendU32LE(baseTx, lockTime);

    // 2. SegWit v1 Witness Tx
    DBuffer witTx;
    appendU32LE(witTx, txVersion);
    DByte segFlag[2] = { 0x00u, 0x01u };
    witTx.Append(segFlag, 2);
    appendCs(witTx, (DUInt64)utxoCount);
    for (DInt32 i = 0; i < utxoCount; ++i)
    {
        DByte prevLe[32];
        for (DInt32 b = 0; b < 32; ++b)
            prevLe[b] = utxos[i].txid[31 - b];
        witTx.Append(prevLe, 32);
        appendU32LE(witTx, utxos[i].vout);
        DByte z = 0x00u;
        witTx.Append(&z, 1);
        appendU32LE(witTx, utxos[i].sequence);
    }
    appendCs(witTx, (DUInt64)outputCount);
    for (DInt32 i = 0; i < outputCount; ++i)
    {
        appendU64LE(witTx, outputs[i].valueSats);
        appendCs(witTx, (DUInt64)outSpkLens[i]);
        witTx.Append(outSpks[i], (DSizeT)outSpkLens[i]);
    }
    for (DInt32 i = 0; i < utxoCount; ++i)
    {
        DByte hdr[2] = { 0x01u, 64u };
        witTx.Append(hdr, 2);
        witTx.Append(sigs[i], 64);
    }
    appendU32LE(witTx, lockTime);

    if (baseTx.GetSize() == 0 || witTx.GetSize() == 0 || witTx.GetSize() > sizeof(outTx.rawBytes))
    {
        if (errOut) *errOut = "Serialized silent payment spend transaction exceeds buffer limit";
        outTx.message = "serialized silent payment tx overflow";
        return false;
    }

    DByte txidLe[32];
    DBtcTx::Hash256(baseTx.GetBuf(), (DInt32)baseTx.GetSize(), txidLe);
    for (DInt32 b = 0; b < 32; ++b)
        outTx.txid[b] = txidLe[31 - b];
    outTx.txidHex = DBtcTx::TxidToHex(outTx.txid);
    DStdLib::memcpy(outTx.rawBytes, witTx.GetBuf(), witTx.GetSize());
    outTx.rawLen = (DInt32)witTx.GetSize();
    outTx.baseLen = (DInt32)baseTx.GetSize();
    outTx.vsize = (DUInt32)((outTx.baseLen * 3 + outTx.rawLen + 3) / 4);
    outTx.totalInSats = totalIn;
    outTx.totalOutSats = totalOut;
    outTx.feeSats = totalIn - totalOut;
    outTx.changeSats = changeSats;
    outTx.usedInputCount = utxoCount;
    outTx.finalOutputCount = outputCount;
    outTx.ok = true;
    return true;
}

// ============================================================================
// Stonewall 单人模拟 CoinJoin (双等额输出 + 双找零 + CSPRNG 随机乱序 + Boltzmann 熵)
// ============================================================================

DBool DBtcPrivacy::BuildStonewall(const DBtcUtxo* availableUtxos, const DBtcInputSpendKind* availableKinds,
                                  const DByte (*availablePrivKeys)[DBTC_PRIVKEY_SIZE], DInt32 utxoCount,
                                  DCStr recipientAddress, DUInt64 paymentSats, DCStr decoyOwnAddress,
                                  DCStr changeOwnAddressA, DCStr changeOwnAddressB, DUInt64 feeRateSatVb,
                                  DBtcStonewallResult& outResult, DStringA* errOut)
{
    outResult = DBtcStonewallResult();
    if (errOut) errOut->Empty();
    if (!availableUtxos || !availableKinds || !availablePrivKeys || utxoCount < 2)
    {
        if (errOut) *errOut = "Stonewall single-user privacy transaction requires at least 2 independent unspent UTXOs";
        outResult.message = "At least 2 independent UTXOs are required to simulate a 2-party CoinJoin";
        return false;
    }
    static const DUInt64 kMaxSafeFeeRateSatVb = 1000000ULL;
    if (paymentSats < DBTC_DUST_THRESHOLD_SATS || feeRateSatVb == 0ULL || feeRateSatVb > kMaxSafeFeeRateSatVb)
    {
        if (errOut) *errOut = "Payment amount is below dust threshold or fee rate exceeds safety limit (1000000 sat/vB)";
        return false;
    }
    if (!DBtcAddress::Validate(recipientAddress) || !DBtcAddress::Validate(decoyOwnAddress) ||
        !DBtcAddress::Validate(changeOwnAddressA) || !DBtcAddress::Validate(changeOwnAddressB))
    {
        if (errOut) *errOut = "Invalid recipient, decoy, or change address";
        return false;
    }

    // 找两组互不相交的 UTXO 集合 (组 A 支付收款人 + 找零A; 组 B 支付等额诱饵 + 找零B)
    DInt32 order[DBTC_MAX_INPUTS];
    const DInt32 cap = (utxoCount > DBTC_MAX_INPUTS) ? DBTC_MAX_INPUTS : utxoCount;
    for (DInt32 i = 0; i < cap; ++i)
        order[i] = i;
    // 按面额降序排列便于快速满足双等额门槛
    for (DInt32 i = 0; i < cap; ++i)
    {
        for (DInt32 j = i + 1; j < cap; ++j)
        {
            if (availableUtxos[order[j]].valueSats > availableUtxos[order[i]].valueSats)
            {
                const DInt32 tmp = order[i];
                order[i] = order[j];
                order[j] = tmp;
            }
        }
    }

    DInt32 grpA[DBTC_MAX_INPUTS], grpB[DBTC_MAX_INPUTS];
    DInt32 cntA = 0, cntB = 0;
    DUInt64 sumA = 0, sumB = 0;
    const DUInt64 halfFeeEst = 140ULL * feeRateSatVb;
    if (halfFeeEst > ~0ULL - paymentSats)
    {
        if (errOut) *errOut = "Stonewall target amount and fee sum overflow";
        return false;
    }
    const DUInt64 targetPerSide = paymentSats + halfFeeEst;

    for (DInt32 i = 0; i < cap; ++i)
    {
        const DInt32 idx = order[i];
        const DUInt64 v = availableUtxos[idx].valueSats;
        if (sumA < targetPerSide && (cntA == 0 || sumA <= sumB))
        {
            if (v > ~0ULL - sumA)
            {
                if (errOut) *errOut = "Stonewall total input amount overflow";
                return false;
            }
            grpA[cntA++] = idx;
            sumA += v;
        }
        else if (sumB < targetPerSide)
        {
            if (v > ~0ULL - sumB)
            {
                if (errOut) *errOut = "Stonewall total input amount overflow";
                return false;
            }
            grpB[cntB++] = idx;
            sumB += v;
        }
        else if (sumA < targetPerSide)
        {
            if (v > ~0ULL - sumA)
            {
                if (errOut) *errOut = "Stonewall total input amount overflow";
                return false;
            }
            grpA[cntA++] = idx;
            sumA += v;
        }
        if (sumA >= targetPerSide && sumB >= targetPerSide) break;
    }

    if (cntA <= 0 || cntB <= 0 || sumA < paymentSats || sumB < paymentSats)
    {
        if (errOut)
            *errOut =
                "Available UTXOs cannot be split into two independent sets each covering the payment (Stonewall needs at least 2x payment)";
        outResult.message = "Total UTXO balance is insufficient to build a dual equal-output Stonewall transaction";
        return false;
    }

    const DInt32 totalInCnt = cntA + cntB;
    DUInt32 estVb = 11u + 4u * 34u;
    for (DInt32 i = 0; i < cntA; ++i)
        estVb += (availableKinds[grpA[i]] == DBTC_SPEND_P2TR) ? 58u : 68u;
    for (DInt32 i = 0; i < cntB; ++i)
        estVb += (availableKinds[grpB[i]] == DBTC_SPEND_P2TR) ? 58u : 68u;
    if ((DUInt64)estVb > ~0ULL / feeRateSatVb)
    {
        if (errOut) *errOut = "Stonewall fee calculation overflow";
        return false;
    }
    const DUInt64 totalFee = (DUInt64)estVb * feeRateSatVb;
    const DUInt64 feeA = totalFee / 2ULL;
    const DUInt64 feeB = totalFee - feeA;

    if (feeA > ~0ULL - paymentSats || feeB > ~0ULL - paymentSats || sumA < paymentSats + feeA ||
        sumB < paymentSats + feeB)
    {
        if (errOut) *errOut = "One side of Stonewall UTXOs has insufficient balance after miner fee";
        return false;
    }

    const DUInt64 chgA = sumA - paymentSats - feeA;
    const DUInt64 chgB = sumB - paymentSats - feeB;
    const DBool emitChgA = (chgA >= DBTC_DUST_THRESHOLD_SATS);
    const DBool emitChgB = (chgB >= DBTC_DUST_THRESHOLD_SATS);

    DBtcOutput outs[4];
    DInt32 outCnt = 0;
    outs[outCnt].address = recipientAddress;
    outs[outCnt].valueSats = paymentSats;
    ++outCnt;

    outs[outCnt].address = decoyOwnAddress;
    outs[outCnt].valueSats = paymentSats;  // 与真实付款严格等额的己方诱饵输出!
    ++outCnt;

    if (emitChgA)
    {
        outs[outCnt].address = changeOwnAddressA;
        outs[outCnt].valueSats = chgA;
        ++outCnt;
    }
    if (emitChgB)
    {
        outs[outCnt].address = changeOwnAddressB;
        outs[outCnt].valueSats = chgB;
        ++outCnt;
    }

    // Fisher-Yates CSPRNG 打乱全部输出位置 (阻断位置启发式追踪)
    for (DInt32 i = outCnt - 1; i > 0; --i)
    {
        DUInt32 r = 0;
        if (DCSPRNG::TryGetUniform((DUInt32)(i + 1), &r) && (DInt32)r != i)
        {
            DBtcOutput tmp = outs[i];
            outs[i] = outs[r];
            outs[r] = tmp;
        }
    }

    DBtcUtxo selUtxos[DBTC_MAX_INPUTS];
    DBtcInputSpendKind selKinds[DBTC_MAX_INPUTS];
    DByte selKeys[DBTC_MAX_INPUTS][DBTC_PRIVKEY_SIZE];
    DStdLib::memset(selKeys, 0, sizeof(selKeys));
    DInt32 kPos = 0;
    for (DInt32 i = 0; i < cntA; ++i)
    {
        selUtxos[kPos] = availableUtxos[grpA[i]];
        selKinds[kPos] = availableKinds[grpA[i]];
        DStdLib::memcpy(selKeys[kPos], availablePrivKeys[grpA[i]], DBTC_PRIVKEY_SIZE);
        ++kPos;
    }
    for (DInt32 i = 0; i < cntB; ++i)
    {
        selUtxos[kPos] = availableUtxos[grpB[i]];
        selKinds[kPos] = availableKinds[grpB[i]];
        DStdLib::memcpy(selKeys[kPos], availablePrivKeys[grpB[i]], DBTC_PRIVKEY_SIZE);
        ++kPos;
    }

    const DBool signOk =
        DBtcTx::BuildAndSignMultiKey(selUtxos, selKinds, selKeys, totalInCnt, outs, outCnt, 2u, 0u, outResult.signedTx);
    DSecureZero(selKeys, sizeof(selKeys));
    if (!signOk)
    {
        if (errOut) *errOut = outResult.signedTx.message;
        outResult.message = outResult.signedTx.message;
        return false;
    }

    outResult.ok = true;
    outResult.paymentSats = paymentSats;
    outResult.decoyEqualSats = paymentSats;
    outResult.changeASats = emitChgA ? chgA : 0ULL;
    outResult.changeBSats = emitChgB ? chgB : 0ULL;
    outResult.feeSats = outResult.signedTx.feeSats;
    outResult.selectedInputCount = totalInCnt;
    outResult.outputCount = outCnt;
    // 2 个等额输出 + 2 个独立找零的理论最小 Boltzmann 熵: 1.000 bits (双等额无找零) ~ 1.492 bits (标准 4 输出双组)
    outResult.entropyMilliBits = (emitChgA && emitChgB) ? 1492 : ((emitChgA || emitChgB) ? 1150 : 1000);
    DChar buf[160];
    DStdLib::snprintf(buf, (DInt32)sizeof(buf),
                      "Stonewall privacy tx built: %d in, %d out (equal %llu sats x2, shuffled), Boltzmann entropy %.2f bits",
                      totalInCnt, outCnt, (unsigned long long)paymentSats, (double)outResult.entropyMilliBits / 1000.0);
    outResult.summary = buf;
    return true;
}

// ============================================================================
// 3. BIP-78 PayJoin (P2EP) URI 编解码、收款方 Proposal 构造与付款方安全门禁
// ============================================================================

DBtcPrivacy::PayJoinUri::PayJoinUri() : valid(false), hasAmount(false), amountSats(0), disableOutputSubstitution(false)
{
}

DBtcPrivacy::PayJoinCheckResult::PayJoinCheckResult()
    : ok(false), addedReceiverInputs(0), receiverAddedSats(0), feeDeltaSats(0), senderChangeDeltaSats(0)
{
}

static DStringA _UrlDecodeSimple(DCStr s, DInt32 len)
{
    DStringA out;
    out.Reserve((DUInt32)(len + 1));
    auto hv = [](char c) -> DInt32
    {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (DInt32 i = 0; i < len; ++i)
    {
        if (s[i] == '%' && i + 2 < len)
        {
            const DInt32 hi = hv(s[i + 1]);
            const DInt32 lo = hv(s[i + 2]);
            if (hi >= 0 && lo >= 0)
            {
                char ch[2] = { (char)((hi << 4) | lo), 0 };
                out.Append(ch);
                i += 2;
                continue;
            }
        }
        char ch[2] = { s[i], 0 };
        out.Append(ch);
    }
    return out;
}

static DStringA _UrlEncodeSimple(DCStr s)
{
    static const char kHex[] = "0123456789ABCDEF";
    DStringA out;
    if (!s) return out;
    for (DCStr p = s; *p != 0; ++p)
    {
        const DByte c = (DByte)*p;
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
            c == '.' || c == '~')
        {
            char ch[2] = { (char)c, 0 };
            out.Append(ch);
        }
        else
        {
            char esc[4] = { '%', kHex[(c >> 4) & 0x0Fu], kHex[c & 0x0Fu], 0 };
            out.Append(esc);
        }
    }
    return out;
}

static DBool _IsSafePayJoinEndpoint(const DStringA& url)
{
    const DInt32 len = url.GetDataLength();
    if (len < 10 || len > 512) return false;
    DCStr s = url.GetStr();
    for (DInt32 i = 0; i < len; ++i)
    {
        const DByte c = (DByte)s[i];
        if (c <= 0x20u || c >= 0x7Fu || c == '\\') return false;
    }

    DBool isHttps = false;
    DInt32 pos = 0;
    if (len >= 8 && DStdLib::stricmp(DStringA(s, 8).GetStr(), "https://") == 0)
    {
        isHttps = true;
        pos = 8;
    }
    else if (len >= 7 && DStdLib::stricmp(DStringA(s, 7).GetStr(), "http://") == 0)
    {
        isHttps = false;
        pos = 7;
    }
    else
    {
        return false;
    }

    // 严格抽取 authority (至首个 '/', '?', '#') 并拒绝 userinfo '@'
    DInt32 authEnd = pos;
    while (authEnd < len && s[authEnd] != '/' && s[authEnd] != '?' && s[authEnd] != '#')
        ++authEnd;
    const DInt32 authLen = authEnd - pos;
    if (authLen <= 0) return false;
    DStringA auth(s + pos, authLen);
    if (auth.Find('@') >= 0) return false;

    DStringA host;
    DStringA portStr;
    if (auth.GetStr()[0] == '[')
    {
        const DInt32 rb = auth.Find(']');
        if (rb <= 1) return false;
        host = DStringA(auth.GetStr(), rb + 1);  // 保留 "[...]"
        if (rb + 1 < authLen)
        {
            if (auth.GetStr()[rb + 1] != ':') return false;
            portStr = DStringA(auth.GetStr() + rb + 2, authLen - rb - 2);
        }
    }
    else
    {
        const DInt32 colon = auth.Find(':');
        if (colon >= 0)
        {
            host = DStringA(auth.GetStr(), colon);
            portStr = DStringA(auth.GetStr() + colon + 1, authLen - colon - 1);
            if (portStr.Find(':') >= 0) return false;
        }
        else
        {
            host = auth;
        }
    }

    if (host.IsEmpty()) return false;
    if (!portStr.IsEmpty())
    {
        DUInt32 pv = 0;
        for (DInt32 i = 0; i < portStr.GetDataLength(); ++i)
        {
            const char c = portStr.GetStr()[i];
            if (c < '0' || c > '9') return false;
            pv = pv * 10u + (DUInt32)(c - '0');
            if (pv > 65535u) return false;
        }
        if (pv == 0u) return false;
    }

    if (isHttps)
    {
        DStringA bare(host);
        bare.Trim();
        bare.MakeLower();
        if (bare.IsEmpty() || bare.GetStr()[0] == '.' || bare.Find("..") >= 0) return false;
        if (bare.GetStr()[0] == '[' && bare.GetStr()[bare.GetDataLength() - 1] == ']')
            bare = DStringA(bare.GetStr() + 1, bare.GetDataLength() - 2);
        while (bare.GetDataLength() > 0 && bare.GetStr()[bare.GetDataLength() - 1] == '.')
            bare = DStringA(bare.GetStr(), bare.GetDataLength() - 1);
        if (bare.IsEmpty()) return false;
        if (bare == "localhost" || bare.EndsWith(".localhost") || bare == "local" || bare.EndsWith(".local") ||
            bare.EndsWith(".localdomain") || bare.EndsWith(".internal") || bare.EndsWith(".lan") ||
            bare.EndsWith(".arpa") || bare == "metadata" || bare == "0" || bare == "::" || bare == "::1" ||
            bare == "0:0:0:0:0:0:0:0" || bare == "0:0:0:0:0:0:0:1")
            return false;
        if (bare.Find(':') >= 0)
        {
            // Reject IPv6 unspecified/loopback/IPv4-mapped/compatible, link-local (fe80::/10),
            // unique local (fc00::/7), multicast (ff00::/8), discard (100::/64), and doc (2001:db8::/32).
            if (bare.StartsWith("::") || bare.StartsWith("0:") || bare.StartsWith("fe8") || bare.StartsWith("fe9") ||
                bare.StartsWith("fea") || bare.StartsWith("feb") || bare.StartsWith("fc") || bare.StartsWith("fd") ||
                bare.StartsWith("ff") || bare.StartsWith("100:") || bare.StartsWith("2001:db8:"))
                return false;
            return true;
        }
        DInt32 lastDot = -1;
        DInt32 dots = 0;
        for (DInt32 i = 0; i < bare.GetDataLength(); ++i)
        {
            if (bare.GetStr()[i] == '.')
            {
                lastDot = i;
                ++dots;
            }
        }
        if (lastDot < 0 || lastDot + 1 >= bare.GetDataLength()) return false;
        const char tld0 = bare.GetStr()[lastDot + 1];
        if (tld0 >= '0' && tld0 <= '9')
        {
            // Numeric IPv4 literal (reject short/octal/hex forms and all private/reserved ranges)
            if (dots != 3) return false;
            DUInt32 oct[4] = { 0, 0, 0, 0 };
            DInt32 oi = 0;
            DCStr p = bare.GetStr();
            while (*p && oi < 4)
            {
                if (*p == '0' && p[1] >= '0' && p[1] <= '9') return false;
                DUInt32 v = 0;
                DInt32 d = 0;
                while (*p >= '0' && *p <= '9')
                {
                    v = v * 10u + (DUInt32)(*p - '0');
                    if (++d > 3 || v > 255u) return false;
                    ++p;
                }
                if (d == 0) return false;
                oct[oi++] = v;
                if (*p == '.') ++p;
            }
            if (oi != 4 || *p != '\0') return false;
            if (oct[0] == 0u || oct[0] == 10u || oct[0] == 127u) return false;
            if (oct[0] == 100u && oct[1] >= 64u && oct[1] <= 127u) return false;
            if (oct[0] == 169u && oct[1] == 254u) return false;
            if (oct[0] == 172u && oct[1] >= 16u && oct[1] <= 31u) return false;
            if (oct[0] == 192u && oct[1] == 0u && (oct[2] == 0u || oct[2] == 2u)) return false;
            if (oct[0] == 192u && oct[1] == 168u) return false;
            if (oct[0] == 198u && (oct[1] == 18u || oct[1] == 19u)) return false;
            if (oct[0] >= 224u) return false;
        }
        return true;
    }

    // Plaintext http:// is strictly permitted ONLY for valid Tor .onion hidden services (no localhost SSRF).
    const DInt32 hLen = host.GetDataLength();
    if (hLen > 6 && DStdLib::stricmp(host.GetStr() + hLen - 6, ".onion") == 0)
    {
        DCStr hs = host.GetStr();
        if (hs[0] == '.' || hs[hLen - 7] == '.') return false;
        for (DInt32 i = 0; i < hLen - 6; ++i)
        {
            const char c = hs[i];
            const DBool okC =
                (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.';
            if (!okC || (c == '.' && i > 0 && hs[i - 1] == '.')) return false;
        }
        return true;
    }
    return false;
}

DBool DBtcPrivacy::IsSafePayJoinEndpoint(DCStr pjEndpointUrl)
{
    if (!pjEndpointUrl || !pjEndpointUrl[0]) return false;
    DStringA u(pjEndpointUrl);
    u.Trim();
    return _IsSafePayJoinEndpoint(u);
}

static DBool _ParseBtcAmountToSats(DCStr s, DUInt64& outSats)
{
    outSats = 0;
    if (!s || !s[0]) return false;
    DUInt64 whole = 0, frac = 0;
    DInt32 fracDigits = 0;
    DBool seenDot = false, seenDigit = false;
    for (DCStr p = s; *p != 0; ++p)
    {
        if (*p == '.')
        {
            if (seenDot) return false;
            seenDot = true;
            continue;
        }
        if (*p < '0' || *p > '9') return false;
        seenDigit = true;
        const DUInt64 d = (DUInt64)(*p - '0');
        if (!seenDot)
        {
            if (whole > 21000000ULL) return false;
            whole = whole * 10ULL + d;
        }
        else
        {
            if (fracDigits >= 8) return false;
            frac = frac * 10ULL + d;
            ++fracDigits;
        }
    }
    if (!seenDigit || whole > 21000000ULL) return false;
    while (fracDigits < 8)
    {
        frac *= 10ULL;
        ++fracDigits;
    }
    outSats = whole * 100000000ULL + frac;
    return outSats <= 2100000000000000ULL;
}

static DBool _HasUnsafePayJoinUrlChars(const DStringA& u)
{
    const DInt32 len = u.GetDataLength();
    DCStr s = u.GetStr();
    for (DInt32 i = 0; i < len; ++i)
    {
        const DByte c = (DByte)s[i];
        if (c <= 0x20u || c >= 0x7Fu || c == '@' || c == '\\') return true;
    }
    return false;
}

static DBool _UrlDecodeStrictNoUnsafe(DCStr s, DInt32 len, DStringA& out)
{
    out.Empty();
    if (!s || len < 0) return false;
    out.Reserve((DUInt32)(len + 1));
    auto hv = [](char c) -> DInt32
    {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (DInt32 i = 0; i < len; ++i)
    {
        DByte ch = (DByte)s[i];
        if (ch == '%')
        {
            if (i + 2 >= len) return false;
            const DInt32 hi = hv(s[i + 1]);
            const DInt32 lo = hv(s[i + 2]);
            if (hi < 0 || lo < 0) return false;
            ch = (DByte)((hi << 4) | lo);
            i += 2;
        }
        if (ch <= 0x20u || ch >= 0x7Fu || ch == '@' || ch == '\\') return false;
        char cstr[2] = { (char)ch, 0 };
        out.Append(cstr);
    }
    return true;
}

DBool DBtcPrivacy::ParsePayJoinUri(DCStr uri, PayJoinUri& outUri, DStringA* errOut)
{
    outUri = PayJoinUri();
    if (errOut) errOut->Empty();
    if (!uri || !uri[0])
    {
        if (errOut) *errOut = "PayJoin URI is empty";
        return false;
    }
    DStringA s(uri);
    s.Trim();
    const DInt32 hashPos = s.Find('#');
    if (hashPos >= 0) s = s.Left(hashPos);
    DCStr body = s.GetStr();
    if (s.GetDataLength() > 8 && (body[0] == 'b' || body[0] == 'B') && (body[1] == 'i' || body[1] == 'I') &&
        (body[2] == 't' || body[2] == 'T') && (body[3] == 'c' || body[3] == 'C') &&
        (body[4] == 'o' || body[4] == 'O') && (body[5] == 'i' || body[5] == 'I') &&
        (body[6] == 'n' || body[6] == 'N') && body[7] == ':')
    {
        body += 8;
    }
    DCStr q = DStdLib::strchr(body, '?');
    DStringA addr = q ? DStringA(body, (DInt32)(q - body)) : DStringA(body);
    addr.Trim();
    if (!DBtcAddress::Validate(addr.GetStr(), NULL, NULL))
    {
        if (errOut) *errOut = "Invalid Bitcoin recipient address in BIP-78 URI";
        return false;
    }
    outUri.address = addr;
    if (!q)
    {
        if (errOut) *errOut = "BIP-21 URI does not contain a pj= PayJoin endpoint parameter";
        return false;
    }

    DCStr p = q + 1;
    while (*p != 0)
    {
        DCStr amp = DStdLib::strchr(p, '&');
        const DInt32 segLen = amp ? (DInt32)(amp - p) : (DInt32)DStdLib::strlen(p);
        DCStr eq = NULL;
        for (DInt32 i = 0; i < segLen; ++i)
        {
            if (p[i] == '=')
            {
                eq = p + i;
                break;
            }
        }
        if (eq)
        {
            DStringA key(p, (DInt32)(eq - p));
            const DInt32 valLen = segLen - (DInt32)(eq - p) - 1;
            if (key.CompareNoCase("pj") == 0)
            {
                DStringA decPj;
                if (!_UrlDecodeStrictNoUnsafe(eq + 1, valLen, decPj))
                {
                    if (errOut) *errOut = "BIP-78 pj= endpoint contains illegal escape, control characters, or unsafe symbols";
                    return false;
                }
                outUri.pjEndpoint = decPj;
            }
            else if (key.CompareNoCase("pjos") == 0)
            {
                DStringA val = _UrlDecodeSimple(eq + 1, valLen);
                outUri.disableOutputSubstitution = (val == "0");
            }
            else if (key.CompareNoCase("amount") == 0)
            {
                DStringA val = _UrlDecodeSimple(eq + 1, valLen);
                DUInt64 sats = 0;
                if (!_ParseBtcAmountToSats(val.GetStr(), sats))
                {
                    if (errOut) *errOut = "Invalid amount format in BIP-78 URI";
                    return false;
                }
                outUri.hasAmount = true;
                outUri.amountSats = sats;
            }
        }
        if (!amp) break;
        p = amp + 1;
    }

    if (outUri.pjEndpoint.IsEmpty() || _HasUnsafePayJoinUrlChars(outUri.pjEndpoint) ||
        !_IsSafePayJoinEndpoint(outUri.pjEndpoint))
    {
        if (errOut) *errOut = "BIP-78 pj= endpoint is missing or uses an unsafe scheme (only https:// or .onion allowed)";
        return false;
    }
    outUri.valid = true;
    outUri.message = "BIP-78 PayJoin URI parsed successfully";
    return true;
}

DStringA DBtcPrivacy::BuildPayJoinUri(DCStr address, DUInt64 amountSats, DCStr pjEndpointUrl,
                                      DBool allowOutputSubstitution)
{
    if (!address || !DBtcAddress::Validate(address, NULL, NULL)) return DStringA();
    DStringA ep(pjEndpointUrl ? pjEndpointUrl : "");
    ep.Trim();
    if (!_IsSafePayJoinEndpoint(ep)) return DStringA();

    DStringA out("bitcoin:");
    out.Append(address);
    out.Append("?");
    if (amountSats > 0ULL)
    {
        const DUInt64 whole = amountSats / 100000000ULL;
        const DUInt64 frac = amountSats % 100000000ULL;
        DChar amtBuf[48];
        DStdLib::snprintf(amtBuf, (DInt32)sizeof(amtBuf), "amount=%llu.%08llu&", (unsigned long long)whole,
                          (unsigned long long)frac);
        out.Append(amtBuf);
    }
    out.Append("pj=");
    out.Append(_UrlEncodeSimple(ep.GetStr()));
    if (!allowOutputSubstitution) out.Append("&pjos=0");
    return out;
}

DBool DBtcPrivacy::BuildPayJoinProposal(DCStr originalFallbackPsbtBase64, DCStr receiverAddress,
                                        const DBtcUtxo& receiverUtxo, DBtcInputSpendKind receiverKind,
                                        const DByte receiverPrivKey32[DBTC_PRIVKEY_SIZE], DUInt64 feeRateSatVb,
                                        DStringA& outProposalPsbtBase64, DStringA* errOut)
{
    outProposalPsbtBase64.Empty();
    if (errOut) errOut->Empty();
    if (!originalFallbackPsbtBase64 || !receiverAddress || !receiverPrivKey32 || receiverUtxo.valueSats < 1000ULL)
    {
        if (errOut) *errOut = "Invalid BIP-78 receiver parameters";
        return false;
    }
    static const DUInt64 kMaxSafeFeeRateSatVb = 1000000ULL;
    if (feeRateSatVb == 0ULL) feeRateSatVb = 2ULL;
    if (feeRateSatVb > kMaxSafeFeeRateSatVb)
    {
        if (errOut) *errOut = "BIP-78 fee rate exceeds safety limit (1000000 sat/vB)";
        return false;
    }
    if (receiverKind != DBTC_SPEND_P2WPKH && receiverKind != DBTC_SPEND_P2SH_P2WPKH && receiverKind != DBTC_SPEND_P2TR)
    {
        if (errOut) *errOut = "BIP-78 receiver only supports P2WPKH / P2SH-P2WPKH / P2TR input script types";
        return false;
    }

    DBtcPsbtDoc* doc = ::new (DNewNothrow) DBtcPsbtDoc();
    if (!doc)
    {
        if (errOut) *errOut = "Out of memory";
        return false;
    }
    if (!DBtcPsbt::FromBase64(originalFallbackPsbtBase64, *doc, errOut))
    {
        delete doc;
        return false;
    }
    if (doc->inputCount <= 0 || doc->inputCount >= DBTC_MAX_INPUTS || doc->outputCount <= 0)
    {
        delete doc;
        if (errOut) *errOut = "Original fallback PSBT has invalid input/output count";
        return false;
    }

    for (DInt32 i = 0; i < doc->inputCount; ++i)
    {
        if (DStdLib::memcmp(doc->txInputs[i].txid, receiverUtxo.txid, DBTC_TXID_SIZE) == 0 &&
            doc->txInputs[i].vout == receiverUtxo.vout)
        {
            delete doc;
            if (errOut) *errOut = "Receiver UTXO conflicts with sender input";
            return false;
        }
    }
    DBtcAddrInfo recAddrInfo;
    if (!DBtcAddress::ParseAddress(receiverAddress, recAddrInfo) || recAddrInfo.scriptPubKeyLen <= 0)
    {
        delete doc;
        if (errOut) *errOut = "Invalid receiver address script";
        return false;
    }
    const DByte* spk = recAddrInfo.scriptPubKey;
    const DInt32 spkLen = recAddrInfo.scriptPubKeyLen;

    DInt32 payOutIdx = -1;
    for (DInt32 o = 0; o < doc->outputCount; ++o)
    {
        if (doc->txOutputs[o].scriptPubKeyLen == spkLen &&
            DStdLib::memcmp(doc->txOutputs[o].scriptPubKey, spk, (DSizeT)spkLen) == 0)
        {
            payOutIdx = o;
            break;
        }
    }
    if (payOutIdx < 0)
    {
        delete doc;
        if (errOut) *errOut = "Original fallback PSBT contains no output paying to receiver address";
        return false;
    }

    // BIP-78 §Receiver: 清空付款方原输入的签名与见证
    for (DInt32 i = 0; i < doc->inputCount; ++i)
    {
        doc->inputs[i].partialSigCount = 0;
        doc->inputs[i].tapKeySigLen = 0;
        doc->inputs[i].tapScriptSigCount = 0;
        doc->inputs[i].finalScriptSig = DBuffer();
        doc->inputs[i].finalScriptWitness = DBuffer();
    }

    const DUInt64 extraVbytes =
        (receiverKind == DBTC_SPEND_P2TR) ? 58ULL : ((receiverKind == DBTC_SPEND_P2SH_P2WPKH) ? 91ULL : 68ULL);
    const DUInt64 extraFee = extraVbytes * feeRateSatVb;
    if (extraFee > ~0ULL - 546ULL || receiverUtxo.valueSats <= extraFee + 546ULL)
    {
        delete doc;
        if (errOut) *errOut = "Receiver contributed UTXO value is insufficient to cover additional input fee";
        return false;
    }

    const DUInt64 netAdd = receiverUtxo.valueSats - extraFee;
    if (netAdd > ~0ULL - doc->txOutputs[payOutIdx].valueSats)
    {
        delete doc;
        if (errOut) *errOut = "BIP-78 receiver output amount sum overflow";
        return false;
    }

    const DInt32 rIdx = doc->inputCount++;
    doc->txInputs[rIdx] = receiverUtxo;
    doc->inputs[rIdx] = DBtcPsbtInput();
    doc->inputs[rIdx].hasWitnessUtxo = true;
    doc->inputs[rIdx].witnessUtxoAmount = receiverUtxo.valueSats;
    DStdLib::memcpy(doc->inputs[rIdx].witnessUtxoScript, spk, (DSizeT)spkLen);
    doc->inputs[rIdx].witnessUtxoScriptLen = spkLen;

    doc->txOutputs[payOutIdx].valueSats += netAdd;

    if (receiverKind == DBTC_SPEND_P2WPKH)
    {
        if (spkLen != 22 || spk[0] != 0x00u || spk[1] != 0x14u)
        {
            delete doc;
            if (errOut) *errOut = "Receiver address script type is not P2WPKH";
            return false;
        }
        DInt32 added = 0;
        if (!DBtcPsbt::SignP2WPKHInputsWithKey(*doc, receiverPrivKey32, added, errOut) || added <= 0 ||
            doc->inputs[rIdx].partialSigCount <= 0)
        {
            delete doc;
            if (errOut && errOut->IsEmpty()) *errOut = "Receiver failed to sign PayJoin P2WPKH input";
            return false;
        }
        const DBtcPsbtPartialSig& ps = doc->inputs[rIdx].partialSigs[0];
        DBuffer wit;
        const DByte nItems = 2u;
        const DByte sLen = (DByte)ps.derSigLen;
        const DByte kLen = 33u;
        if (!wit.Append(&nItems, 1u) || !wit.Append(&sLen, 1u) || !wit.Append(ps.derSig, (DUInt32)ps.derSigLen) ||
            !wit.Append(&kLen, 1u) || !wit.Append(ps.pubKey, 33u))
        {
            delete doc;
            if (errOut) *errOut = "Out of memory building PayJoin witness";
            return false;
        }
        doc->inputs[rIdx].finalScriptWitness = wit;
        doc->inputs[rIdx].partialSigCount = 0;
    }
    else if (receiverKind == DBTC_SPEND_P2SH_P2WPKH)
    {
        if (spkLen != 23 || spk[0] != 0xA9u || spk[1] != 0x14u || spk[22] != 0x87u)
        {
            delete doc;
            if (errOut) *errOut = "Receiver address script type is not P2SH-P2WPKH";
            return false;
        }
        DByte pub64[64], pub33[33], pubH160[20], redeem[22], scriptH160[20];
        if (!DECP256K1::DerivePublicKey(receiverPrivKey32, pub64))
        {
            delete doc;
            if (errOut) *errOut = "Invalid receiver private key";
            return false;
        }
        DECP256K1::CompressPubKey(pub64, pub33);
        DSecureZero(pub64, sizeof(pub64));
        DRIPEMD160::Hash160(pub33, 33, pubH160);
        redeem[0] = 0x00u;
        redeem[1] = 0x14u;
        DStdLib::memcpy(redeem + 2, pubH160, 20);
        DRIPEMD160::Hash160(redeem, 22, scriptH160);
        if (DStdLib::memcmp(scriptH160, spk + 2, 20) != 0)
        {
            delete doc;
            if (errOut) *errOut = "Receiver private key does not match P2SH-P2WPKH script";
            return false;
        }
        DBtcUtxo inUtxos[DBTC_MAX_INPUTS];
        for (DInt32 i = 0; i < doc->inputCount; ++i)
        {
            inUtxos[i] = doc->txInputs[i];
            if (doc->inputs[i].witnessUtxoAmount > 0ULL) inUtxos[i].valueSats = doc->inputs[i].witnessUtxoAmount;
        }
        DByte sighash[32], sig64[64], derSig[73];
        if (!DBtcTx::ComputeBip143P2WPKHSigHash(doc->txVersion, inUtxos, doc->inputCount, rIdx, pubH160, doc->txOutputs,
                                                doc->outputCount, doc->lockTime, 0x01u, sighash) ||
            !DECP256K1::ECDSA_SignHedged(receiverPrivKey32, sighash, sig64))
        {
            DSecureZero(sighash, sizeof(sighash));
            DSecureZero(sig64, sizeof(sig64));
            delete doc;
            if (errOut) *errOut = "Receiver P2SH-P2WPKH PayJoin signing failed";
            return false;
        }
        const DInt32 derLen = DBtcTx::EncodeDerSigWithHashType(sig64, 0x01u, derSig);
        DSecureZero(sighash, sizeof(sighash));
        DSecureZero(sig64, sizeof(sig64));
        if (derLen <= 0)
        {
            delete doc;
            if (errOut) *errOut = "DER signature encoding failed";
            return false;
        }
        DBuffer fSig, fWit;
        const DByte push22 = 22u;
        const DByte nItems = 2u;
        const DByte sLen = (DByte)derLen;
        const DByte kLen = 33u;
        if (!fSig.Append(&push22, 1u) || !fSig.Append(redeem, 22u) || !fWit.Append(&nItems, 1u) ||
            !fWit.Append(&sLen, 1u) || !fWit.Append(derSig, (DUInt32)derLen) || !fWit.Append(&kLen, 1u) ||
            !fWit.Append(pub33, 33u))
        {
            delete doc;
            if (errOut) *errOut = "Out of memory building PayJoin witness";
            return false;
        }
        doc->inputs[rIdx].finalScriptSig = fSig;
        doc->inputs[rIdx].finalScriptWitness = fWit;
    }
    else if (receiverKind == DBTC_SPEND_P2TR)
    {
        if (spkLen != 34 || spk[0] != 0x51u || spk[1] != 0x20u)
        {
            delete doc;
            if (errOut) *errOut = "Receiver address script type is not P2TR";
            return false;
        }
        DByte twSk[32], twPubX[32];
        if (!DBtcTx::DeriveTaprootOutputKey(receiverPrivKey32, twSk, twPubX, NULL) ||
            DStdLib::memcmp(twPubX, spk + 2, 32) != 0)
        {
            DSecureZero(twSk, sizeof(twSk));
            delete doc;
            if (errOut) *errOut = "Receiver private key does not match P2TR address";
            return false;
        }
        DBtcUtxo inUtxos[DBTC_MAX_INPUTS];
        DByte inSpks[DBTC_MAX_INPUTS][DBTC_MAX_SCRIPT_SIZE];
        DInt32 inSpkLens[DBTC_MAX_INPUTS];
        for (DInt32 i = 0; i < doc->inputCount; ++i)
        {
            inUtxos[i] = doc->txInputs[i];
            if (doc->inputs[i].witnessUtxoAmount > 0ULL) inUtxos[i].valueSats = doc->inputs[i].witnessUtxoAmount;
            if (!doc->inputs[i].hasWitnessUtxo || doc->inputs[i].witnessUtxoScriptLen <= 0 ||
                doc->inputs[i].witnessUtxoScriptLen > DBTC_MAX_SCRIPT_SIZE)
            {
                DSecureZero(twSk, sizeof(twSk));
                delete doc;
                if (errOut) *errOut = "BIP-341 Taproot PayJoin requires valid witness_utxo scripts for all inputs";
                return false;
            }
            inSpkLens[i] = doc->inputs[i].witnessUtxoScriptLen;
            DStdLib::memcpy(inSpks[i], doc->inputs[i].witnessUtxoScript, (DSizeT)inSpkLens[i]);
        }
        DByte sighash[32], aux[32], sig64[64];
        if (!DCSPRNG::GetBytes(aux, 32)) DStdLib::memset(aux, 0, sizeof(aux));
        const DBool shOk =
            DBtcTx::ComputeTaprootSighashMulti(doc->txVersion, inUtxos, inSpks, inSpkLens, doc->inputCount, rIdx,
                                               doc->txOutputs, doc->outputCount, doc->lockTime, 0x00u, sighash);
        const DBool signOk = shOk && DECP256K1::SchnorrSign(twSk, sighash, aux, sig64) &&
                             DECP256K1::SchnorrVerify(twPubX, sighash, sig64);
        DSecureZero(twSk, sizeof(twSk));
        DSecureZero(aux, sizeof(aux));
        DSecureZero(sighash, sizeof(sighash));
        if (!signOk)
        {
            DSecureZero(sig64, sizeof(sig64));
            delete doc;
            if (errOut) *errOut = "Receiver BIP-341 Taproot PayJoin signing failed";
            return false;
        }
        DBuffer wit;
        const DByte hdr[2] = { 1u, 64u };
        if (!wit.Append(hdr, 2u) || !wit.Append(sig64, 64u))
        {
            DSecureZero(sig64, sizeof(sig64));
            delete doc;
            if (errOut) *errOut = "Out of memory building Taproot PayJoin witness";
            return false;
        }
        DSecureZero(sig64, sizeof(sig64));
        doc->inputs[rIdx].finalScriptWitness = wit;
    }
    else
    {
        delete doc;
        if (errOut) *errOut = "Unsupported BIP-78 receiver script type";
        return false;
    }

    const DBool ok = DBtcPsbt::ToBase64(*doc, outProposalPsbtBase64, errOut);
    delete doc;
    return ok;
}

DBool DBtcPrivacy::ValidatePayJoinProposal(DCStr originalFallbackPsbtBase64, DCStr proposalPsbtBase64,
                                           DCStr senderChangeAddress, DUInt64 maxAdditionalFeeSats,
                                           DBool disableOutputSubstitution, PayJoinCheckResult& outCheck,
                                           DStringA* errOut)
{
    outCheck = PayJoinCheckResult();
    if (errOut) errOut->Empty();
    if (!originalFallbackPsbtBase64 || !proposalPsbtBase64)
    {
        if (errOut) *errOut = "PayJoin validation parameters are empty";
        return false;
    }

    DBtcPsbtDoc* orig = ::new (DNewNothrow) DBtcPsbtDoc();
    DBtcPsbtDoc* prop = ::new (DNewNothrow) DBtcPsbtDoc();
    if (!orig || !prop)
    {
        delete orig;
        delete prop;
        if (errOut) *errOut = "Out of memory";
        return false;
    }
    if (!DBtcPsbt::FromBase64(originalFallbackPsbtBase64, *orig, errOut) ||
        !DBtcPsbt::FromBase64(proposalPsbtBase64, *prop, errOut))
    {
        delete orig;
        delete prop;
        return false;
    }

    auto fail = [&](DCStr msg) -> DBool
    {
        outCheck.ok = false;
        outCheck.message = msg;
        if (errOut) *errOut = msg;
        delete orig;
        delete prop;
        return false;
    };

    if (prop->txVersion != orig->txVersion || prop->lockTime != orig->lockTime)
        return fail("BIP-78 block: receiver modified transaction version or nLockTime");

    if (prop->inputCount <= orig->inputCount) return fail("BIP-78 block: receiver proposal did not add any inputs");

    auto isValidNonEmptyWitnessStack = [](const DBuffer& wit) -> DBool
    {
        const DByte* p = wit.GetBuf();
        const DInt32 len = (DInt32)wit.GetSize();
        if (!p || len < 2) return false;
        DUInt64 nItems = 0;
        DInt32 used = 0;
        if (!DBtcTx::DecodeCompactSize(p, len, nItems, &used) || nItems == 0ULL || nItems > 64ULL) return false;
        DInt32 pos = used;
        for (DUInt64 k = 0; k < nItems; ++k)
        {
            if (pos >= len) return false;
            DUInt64 itemLen = 0;
            DInt32 c = 0;
            if (!DBtcTx::DecodeCompactSize(p + pos, len - pos, itemLen, &c)) return false;
            pos += c;
            if (itemLen > (DUInt64)(len - pos)) return false;
            pos += (DInt32)itemLen;
        }
        return pos == len;
    };

    DBool matchedOrigIn[DBTC_MAX_INPUTS];
    DStdLib::memset(matchedOrigIn, 0, sizeof(matchedOrigIn));
    DUInt64 origInSum = 0, propInSum = 0, recvAddedSats = 0;
    DInt32 addedRecvInputs = 0;

    for (DInt32 i = 0; i < orig->inputCount; ++i)
    {
        const DUInt64 ov =
            orig->inputs[i].witnessUtxoAmount > 0 ? orig->inputs[i].witnessUtxoAmount : orig->txInputs[i].valueSats;
        if (ov == 0ULL || ov > ~0ULL - origInSum) return fail("BIP-78 block: original transaction input amount missing or overflows");
        origInSum += ov;
    }

    for (DInt32 pi = 0; pi < prop->inputCount; ++pi)
    {
        const DUInt64 v =
            prop->inputs[pi].witnessUtxoAmount > 0 ? prop->inputs[pi].witnessUtxoAmount : prop->txInputs[pi].valueSats;
        if (v == 0ULL) return fail("BIP-78 block: proposal contains an input missing UTXO amount");
        if (v > ~0ULL - propInSum) return fail("BIP-78 block: proposal total input amount overflow");
        propInSum += v;

        DInt32 origIdx = -1;
        for (DInt32 oi = 0; oi < orig->inputCount; ++oi)
        {
            if (DStdLib::memcmp(prop->txInputs[pi].txid, orig->txInputs[oi].txid, DBTC_TXID_SIZE) == 0 &&
                prop->txInputs[pi].vout == orig->txInputs[oi].vout)
            {
                origIdx = oi;
                break;
            }
        }
        if (origIdx >= 0)
        {
            if (matchedOrigIn[origIdx]) return fail("BIP-78 block: proposal contains duplicate sender input");
            matchedOrigIn[origIdx] = true;
            const DBtcPsbtInput& oIn = orig->inputs[origIdx];
            const DBtcPsbtInput& pIn = prop->inputs[pi];
            if (pIn.partialSigCount > 0 || pIn.tapKeySigLen > 0 || pIn.tapScriptSigCount > 0 ||
                pIn.finalScriptWitness.GetSize() > 0u || pIn.finalScriptSig.GetSize() > 0u)
            {
                return fail("BIP-78 block: sender original input has leftover signatures or injected witness");
            }
            // 严格要求收款方不得篡改付款方原输入的 witnessUtxo / sequence / sighashType / nonWitnessUtxo / 脚本元数据
            if (prop->txInputs[pi].sequence != orig->txInputs[origIdx].sequence)
            {
                return fail("BIP-78 block: receiver modified sender original input nSequence");
            }
            if (pIn.hasWitnessUtxo != oIn.hasWitnessUtxo || pIn.witnessUtxoAmount != oIn.witnessUtxoAmount ||
                pIn.witnessUtxoScriptLen != oIn.witnessUtxoScriptLen ||
                (oIn.witnessUtxoScriptLen > 0 &&
                 DStdLib::memcmp(pIn.witnessUtxoScript, oIn.witnessUtxoScript, (DSizeT)oIn.witnessUtxoScriptLen) != 0))
            {
                return fail("BIP-78 block: receiver modified sender original input witness_utxo amount or script");
            }
            if (pIn.hasSighashType != oIn.hasSighashType || (oIn.hasSighashType && pIn.sighashType != oIn.sighashType))
            {
                return fail("BIP-78 block: receiver modified sender original input sighash_type");
            }
            if (pIn.nonWitnessUtxo.GetSize() != oIn.nonWitnessUtxo.GetSize() ||
                (oIn.nonWitnessUtxo.GetSize() > 0u &&
                 DStdLib::memcmp(pIn.nonWitnessUtxo.GetBuf(), oIn.nonWitnessUtxo.GetBuf(),
                                 oIn.nonWitnessUtxo.GetSize()) != 0))
            {
                return fail("BIP-78 block: receiver modified sender original input non_witness_utxo");
            }
            if (pIn.redeemScriptLen != oIn.redeemScriptLen ||
                (oIn.redeemScriptLen > 0 &&
                 DStdLib::memcmp(pIn.redeemScript, oIn.redeemScript, (DSizeT)oIn.redeemScriptLen) != 0))
            {
                return fail("BIP-78 block: receiver modified or injected sender original input redeemScript");
            }
            if (pIn.witnessScriptLen != oIn.witnessScriptLen ||
                (oIn.witnessScriptLen > 0 &&
                 DStdLib::memcmp(pIn.witnessScript, oIn.witnessScript, (DSizeT)oIn.witnessScriptLen) != 0))
            {
                return fail("BIP-78 block: receiver modified or injected sender original input witnessScript");
            }
            if (pIn.hasTapInternalKey != oIn.hasTapInternalKey ||
                (oIn.hasTapInternalKey && DStdLib::memcmp(pIn.tapInternalKey, oIn.tapInternalKey, 32) != 0))
            {
                return fail("BIP-78 block: receiver modified or injected sender original input tapInternalKey");
            }
            if (pIn.hasTapMerkleRoot != oIn.hasTapMerkleRoot ||
                (oIn.hasTapMerkleRoot && DStdLib::memcmp(pIn.tapMerkleRoot, oIn.tapMerkleRoot, 32) != 0))
            {
                return fail("BIP-78 block: receiver modified or injected sender original input tapMerkleRoot");
            }
            if (pIn.tapLeafScriptCount != oIn.tapLeafScriptCount)
            {
                return fail("BIP-78 block: receiver modified or injected sender original input tapLeafScripts");
            }
            for (DInt32 tl = 0; tl < oIn.tapLeafScriptCount; ++tl)
            {
                const DBtcPsbtTapLeafScript& oLf = oIn.tapLeafScripts[tl];
                const DBtcPsbtTapLeafScript& pLf = pIn.tapLeafScripts[tl];
                if (pLf.leafVersion != oLf.leafVersion || pLf.controlBlock.GetSize() != oLf.controlBlock.GetSize() ||
                    pLf.script.GetSize() != oLf.script.GetSize() ||
                    (oLf.controlBlock.GetSize() > 0u &&
                     DStdLib::memcmp(pLf.controlBlock.GetBuf(), oLf.controlBlock.GetBuf(),
                                     oLf.controlBlock.GetSize()) != 0) ||
                    (oLf.script.GetSize() > 0u &&
                     DStdLib::memcmp(pLf.script.GetBuf(), oLf.script.GetBuf(), oLf.script.GetSize()) != 0))
                {
                    return fail("BIP-78 block: receiver modified sender original input tapLeafScript content");
                }
            }
        }
        else
        {
            const DBtcPsbtInput& rIn = prop->inputs[pi];
            const DBool isNativeSegwit = (rIn.witnessUtxoScriptLen == 22 && rIn.witnessUtxoScript[0] == 0x00u &&
                                          rIn.witnessUtxoScript[1] == 0x14u) ||
                                         (rIn.witnessUtxoScriptLen == 34 &&
                                          (rIn.witnessUtxoScript[0] == 0x00u || rIn.witnessUtxoScript[0] == 0x51u) &&
                                          rIn.witnessUtxoScript[1] == 0x20u);
            const DBool hasValidWit = isValidNonEmptyWitnessStack(rIn.finalScriptWitness);
            const DBool hasValidSig = (rIn.finalScriptSig.GetSize() >= 2u && rIn.finalScriptSig.GetBuf()[0] != 0x00u);
            if (isNativeSegwit && !hasValidWit)
            {
                return fail("BIP-78 block: receiver added SegWit/Taproot input missing valid non-empty witness stack");
            }
            if (!hasValidWit && !hasValidSig)
            {
                return fail("BIP-78 block: receiver added input missing valid signed final witness/scriptSig");
            }
            if (rIn.finalScriptWitness.GetSize() > 0u && !hasValidWit)
            {
                return fail("BIP-78 block: receiver added input has malformed or empty final witness stack");
            }
            ++addedRecvInputs;
            if (v > ~0ULL - recvAddedSats) return fail("BIP-78 block: receiver contributed amount overflow");
            recvAddedSats += v;
        }
    }
    for (DInt32 oi = 0; oi < orig->inputCount; ++oi)
    {
        if (!matchedOrigIn[oi]) return fail("BIP-78 block: receiver removed a sender original input");
    }
    if (addedRecvInputs <= 0) return fail("BIP-78 block: receiver did not contribute any valid new inputs");

    DUInt64 origOutSum = 0, propOutSum = 0;
    DUInt64 origChgSats = 0, propChgSats = 0;
    DBool hasOrigChg = false, hasPropChg = false;
    DBtcAddrInfo chgInfo;
    const DBool hasChgSpk = (senderChangeAddress && senderChangeAddress[0] &&
                             DBtcAddress::ParseAddress(senderChangeAddress, chgInfo) && chgInfo.scriptPubKeyLen > 0);
    auto isChangeOut = [&](const DBtcOutput& out) -> DBool
    {
        return hasChgSpk && out.scriptPubKeyLen == chgInfo.scriptPubKeyLen &&
               DStdLib::memcmp(out.scriptPubKey, chgInfo.scriptPubKey, (DSizeT)chgInfo.scriptPubKeyLen) == 0;
    };

    for (DInt32 o = 0; o < orig->outputCount; ++o)
    {
        const DUInt64 ov = orig->txOutputs[o].valueSats;
        if (ov > ~0ULL - origOutSum) return fail("BIP-78 block: original transaction output sum overflow");
        origOutSum += ov;
        if (isChangeOut(orig->txOutputs[o]))
        {
            hasOrigChg = true;
            if (ov > ~0ULL - origChgSats) return fail("BIP-78 block: original transaction change sum overflow");
            origChgSats += ov;
        }
    }
    for (DInt32 o = 0; o < prop->outputCount; ++o)
    {
        const DUInt64 pv = prop->txOutputs[o].valueSats;
        if (pv > ~0ULL - propOutSum) return fail("BIP-78 block: proposal output sum overflow");
        propOutSum += pv;
        if (isChangeOut(prop->txOutputs[o]))
        {
            hasPropChg = true;
            if (pv > ~0ULL - propChgSats) return fail("BIP-78 block: proposal change sum overflow");
            propChgSats += pv;
        }
    }
    if (propInSum < propOutSum || origInSum < origOutSum)
        return fail("BIP-78 block: total input amount is less than total output amount (negative fee)");

    const DUInt64 origFee = origInSum - origOutSum;
    const DUInt64 propFee = propInSum - propOutSum;
    DUInt64 maxAddFee = maxAdditionalFeeSats;
    if (maxAddFee == 0ULL)
    {
        if (origFee > (~0ULL - 2000ULL) / 2ULL)
            maxAddFee = ~0ULL;
        else
            maxAddFee = origFee * 2ULL + 2000ULL;
    }
    if (propFee < origFee) return fail("BIP-78 block: proposal fee is lower than original transaction (may fail broadcast)");
    // 无条件校验矿工费增量上限, 即使无找零输出 (!hasOrigChg) 亦严防收款方恶意抬费烧毁资金!
    const DUInt64 feeIncrease = propFee - origFee;
    if (feeIncrease > maxAddFee)
        return fail("BIP-78 block: proposal fee increase exceeds allowed cap (possible fee inflation or theft)");

    DInt64 chgDelta = 0;
    if (hasOrigChg)
    {
        if (!hasPropChg) return fail("BIP-78 block: receiver removed sender change output");
        if (propChgSats < origChgSats)
        {
            const DUInt64 chgLoss = origChgSats - propChgSats;
            if (chgLoss > feeIncrease || chgLoss > maxAddFee)
                return fail("BIP-78 block: sender change reduced by more than fee increase or cap (possible change theft)");
            chgDelta = (chgLoss <= 0x7FFFFFFFFFFFFFFFULL) ? -(DInt64)chgLoss : (-0x7FFFFFFFFFFFFFFFLL - 1LL);
        }
        else
        {
            const DUInt64 chgGain = propChgSats - origChgSats;
            chgDelta = (chgGain <= 0x7FFFFFFFFFFFFFFFULL) ? (DInt64)chgGain : 0x7FFFFFFFFFFFFFFFLL;
        }
    }

    if (disableOutputSubstitution)
    {
        DBool matchedPropOut[DBTC_MAX_OUTPUTS];
        DStdLib::memset(matchedPropOut, 0, sizeof(matchedPropOut));
        for (DInt32 o = 0; o < orig->outputCount; ++o)
        {
            if (isChangeOut(orig->txOutputs[o])) continue;
            DBool foundOut = false;
            for (DInt32 po = 0; po < prop->outputCount && po < DBTC_MAX_OUTPUTS; ++po)
            {
                if (matchedPropOut[po]) continue;
                if (prop->txOutputs[po].scriptPubKeyLen == orig->txOutputs[o].scriptPubKeyLen &&
                    DStdLib::memcmp(prop->txOutputs[po].scriptPubKey, orig->txOutputs[o].scriptPubKey,
                                    (DSizeT)orig->txOutputs[o].scriptPubKeyLen) == 0 &&
                    prop->txOutputs[po].valueSats >= orig->txOutputs[o].valueSats)
                {
                    matchedPropOut[po] = true;
                    foundOut = true;
                    break;
                }
            }
            if (!foundOut) return fail("BIP-78 block (pjos=0): receiver violated output substitution prohibition by changing address or reducing amount");
        }
    }

    outCheck.ok = true;
    outCheck.addedReceiverInputs = addedRecvInputs;
    outCheck.receiverAddedSats = recvAddedSats;
    outCheck.feeDeltaSats = (feeIncrease <= 0x7FFFFFFFFFFFFFFFULL) ? (DInt64)feeIncrease : 0x7FFFFFFFFFFFFFFFLL;
    outCheck.senderChangeDeltaSats = chgDelta;
    DChar sb[192];
    DStdLib::snprintf(sb, (DInt32)sizeof(sb),
                      "BIP-78 security checks passed: receiver added %d input(s) (+%llu sats), fee delta +%lld sats",
                      addedRecvInputs, (unsigned long long)recvAddedSats, (long long)outCheck.feeDeltaSats);
    outCheck.summary = sb;
    outCheck.message = outCheck.summary;
    delete orig;
    delete prop;
    return true;
}

// ============================================================================
// BIP-77 Async PayJoin v2 + RFC 9458 OHTTP (RFC 9180 HPKE-X25519-ChaCha20Poly1305)
// ============================================================================

namespace
{
static const DByte kHpkeKemSuite[5] = { 'K', 'E', 'M', 0x00u, 0x20u };
static const DByte kHpkeFullSuite[10] = { 'H', 'P', 'K', 'E', 0x00u, 0x20u, 0x00u, 0x01u, 0x00u, 0x03u };

static DVoid _HpkeHmacSha256(const DByte* key, DInt32 keyLen, const DByte* data, DInt32 dataLen, DByte out32[32])
{
    DHMAC_ctx32 ctx;
    DHMAC::HMAC_SHA256_Init(&ctx, key ? key : (const DByte*)"", (DUInt32)(keyLen > 0 ? keyLen : 0));
    if (data && dataLen > 0) DHMAC::HMAC_Update32(&ctx, data, (DUInt32)dataLen);
    DHMAC::HMAC_SHA256_Final(&ctx, out32);
    DSecureZero(&ctx, sizeof(ctx));
}

static DBool _HpkeHkdfExpand(const DByte prk[32], const DByte* info, DInt32 infoLen, DByte* out, DInt32 outLen)
{
    if (!prk || !out || outLen <= 0 || outLen > 255 * 32) return false;
    DByte prev[32];
    DInt32 prevLen = 0;
    DInt32 written = 0;
    DByte ctr = 1u;
    while (written < outLen)
    {
        DHMAC_ctx32 ctx;
        DHMAC::HMAC_SHA256_Init(&ctx, prk, 32u);
        if (prevLen > 0) DHMAC::HMAC_Update32(&ctx, prev, 32u);
        if (info && infoLen > 0) DHMAC::HMAC_Update32(&ctx, info, (DUInt32)infoLen);
        DHMAC::HMAC_Update32(&ctx, &ctr, 1u);
        DHMAC::HMAC_SHA256_Final(&ctx, prev);
        DSecureZero(&ctx, sizeof(ctx));
        prevLen = 32;
        const DInt32 take = (outLen - written < 32) ? (outLen - written) : 32;
        DStdLib::memcpy(out + written, prev, (DSizeT)take);
        written += take;
        ++ctr;
    }
    DSecureZero(prev, sizeof(prev));
    return true;
}

static DBool _HpkeLabeledExtract(const DByte* salt, DInt32 saltLen, const DByte* suiteId, DInt32 suiteLen, DCStr label,
                                 const DByte* ikm, DInt32 ikmLen, DByte outPrk[32])
{
    DByte zeroSalt[32];
    DStdLib::memset(zeroSalt, 0, sizeof(zeroSalt));
    const DByte* effSalt = (salt && saltLen > 0) ? salt : zeroSalt;
    const DInt32 effSaltLen = (salt && saltLen > 0) ? saltLen : 32;
    DHMAC_ctx32 ctx;
    DHMAC::HMAC_SHA256_Init(&ctx, effSalt, (DUInt32)effSaltLen);
    DHMAC::HMAC_Update32(&ctx, (const DByte*)"HPKE-v1", 7u);
    DHMAC::HMAC_Update32(&ctx, suiteId, (DUInt32)suiteLen);
    DHMAC::HMAC_Update32(&ctx, (const DByte*)label, (DUInt32)DStdLib::strlen(label));
    if (ikm && ikmLen > 0) DHMAC::HMAC_Update32(&ctx, ikm, (DUInt32)ikmLen);
    DHMAC::HMAC_SHA256_Final(&ctx, outPrk);
    DSecureZero(&ctx, sizeof(ctx));
    return true;
}

static DBool _HpkeLabeledExpand(const DByte prk[32], const DByte* suiteId, DInt32 suiteLen, DCStr label,
                                const DByte* info, DInt32 infoLen, DByte* out, DInt32 outLen)
{
    DBuffer labeled;
    const DByte lenBe[2] = { (DByte)((outLen >> 8) & 0xFFu), (DByte)(outLen & 0xFFu) };
    if (!labeled.Append(lenBe, 2u) || !labeled.Append((const DByte*)"HPKE-v1", 7u) ||
        !labeled.Append(suiteId, (DUInt32)suiteLen) ||
        !labeled.Append((const DByte*)label, (DUInt32)DStdLib::strlen(label)) ||
        (info && infoLen > 0 && !labeled.Append(info, (DUInt32)infoLen)))
    {
        return false;
    }
    const DBool ok = _HpkeHkdfExpand(prk, labeled.GetBuf(), (DInt32)labeled.GetSize(), out, outLen);
    DSecureZero(labeled.GetBuf(), labeled.GetSize());
    return ok;
}

static DBool _HpkeKeyScheduleBase(const DByte sharedSecret32[32], const DByte* info, DInt32 infoLen, DByte outKey32[32],
                                  DByte outNonce12[12], DByte outExporter32[32])
{
    DByte pskIdHash[32], infoHash[32], ksCtx[65], secret[32];
    _HpkeLabeledExtract(NULL, 0, kHpkeFullSuite, 10, "psk_id_hash", NULL, 0, pskIdHash);
    _HpkeLabeledExtract(NULL, 0, kHpkeFullSuite, 10, "info_hash", info, infoLen, infoHash);
    ksCtx[0] = 0x00u;  // mode_base
    DStdLib::memcpy(ksCtx + 1, pskIdHash, 32);
    DStdLib::memcpy(ksCtx + 33, infoHash, 32);
    _HpkeLabeledExtract(sharedSecret32, 32, kHpkeFullSuite, 10, "secret", NULL, 0, secret);
    const DBool ok = _HpkeLabeledExpand(secret, kHpkeFullSuite, 10, "key", ksCtx, 65, outKey32, 32) &&
                     _HpkeLabeledExpand(secret, kHpkeFullSuite, 10, "base_nonce", ksCtx, 65, outNonce12, 12) &&
                     _HpkeLabeledExpand(secret, kHpkeFullSuite, 10, "exp", ksCtx, 65, outExporter32, 32);
    DSecureZero(pskIdHash, sizeof(pskIdHash));
    DSecureZero(infoHash, sizeof(infoHash));
    DSecureZero(ksCtx, sizeof(ksCtx));
    DSecureZero(secret, sizeof(secret));
    return ok;
}

static DBool _ParseHex32Ohttp(DCStr hex, DByte out32[32])
{
    if (!hex || (DInt32)DStdLib::strlen(hex) != 64) return false;
    for (DInt32 i = 0; i < 32; ++i)
    {
        auto hv = [](char c) -> DInt32
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        const DInt32 hi = hv(hex[i * 2]);
        const DInt32 lo = hv(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        out32[i] = (DByte)((hi << 4) | lo);
    }
    return true;
}
}  // namespace

DBtcPrivacy::PayJoinV2Uri::PayJoinV2Uri()
    : valid(false),
      hasAmount(false),
      amountSats(0),
      ohttpKeyId(0),
      hasOhttpKey(false),
      expiresAtUnix(0),
      disableOutputSubstitution(false)
{
    DStdLib::memset(ohttpReceiverPub, 0, sizeof(ohttpReceiverPub));
}

DBool DBtcPrivacy::ParsePayJoinV2Uri(DCStr uri, PayJoinV2Uri& outUri, DStringA* errOut)
{
    outUri = PayJoinV2Uri();
    if (errOut) errOut->Empty();
    if (!uri || !uri[0])
    {
        if (errOut) *errOut = "BIP-77 PayJoin v2 URI is empty";
        return false;
    }

    DStringA raw(uri);
    raw.Trim();
    const DInt32 hashPos = raw.Find('#');
    if (hashPos < 0)
    {
        if (errOut) *errOut = "Not a BIP-77 PayJoin v2 URI (missing # fragment parameters)";
        return false;
    }
    DStringA basePart = raw.Left(hashPos);
    DStringA fragPart = raw.Mid(hashPos + 1, raw.GetDataLength() - hashPos - 1);

    PayJoinUri v1;
    if (!ParsePayJoinUri(basePart.GetStr(), v1, errOut)) return false;

    outUri.address = v1.address;
    outUri.hasAmount = v1.hasAmount;
    outUri.amountSats = v1.amountSats;
    outUri.mailboxUrl = v1.pjEndpoint;
    outUri.disableOutputSubstitution = v1.disableOutputSubstitution;

    if (_HasUnsafePayJoinUrlChars(outUri.mailboxUrl))
    {
        if (errOut) *errOut = "BIP-77 mailbox URL contains illegal control characters or unsafe symbols";
        return false;
    }

    // 解析 # 片段中的 BIP-77 参数 (支持 & 或 + 分隔: O=ohttpRelay, OH/OK=keyId+pubHex, E=exp, V=2)
    DCStr p = fragPart.GetStr();
    DBool sawV2Signal = false;
    while (*p != 0)
    {
        DCStr sep = p;
        while (*sep != 0 && *sep != '&' && *sep != '+')
            ++sep;
        DStringA kv(p, (DUInt32)(sep - p));
        const DInt32 eq = kv.Find('=');
        if (eq > 0)
        {
            DStringA k = kv.Left(eq);
            DStringA v = kv.Mid(eq + 1, kv.GetDataLength() - eq - 1);
            k.Trim();
            v.Trim();
            if (k == "v" || k == "V")
            {
                if (v != "2")
                {
                    if (errOut) *errOut = "Unsupported BIP-77 PayJoin version";
                    return false;
                }
                sawV2Signal = true;
            }
            else if (k == "ohttp" || k == "O" || k == "o")
            {
                DStringA dec;
                if (!_UrlDecodeStrictNoUnsafe(v.GetStr(), v.GetDataLength(), dec))
                {
                    if (errOut) *errOut = "BIP-77 OHTTP relay URL contains illegal escape, control characters, or unsafe symbols";
                    return false;
                }
                outUri.ohttpRelayUrl = dec;
                sawV2Signal = true;
            }
            else if (k == "oh" || k == "OH" || k == "ok" || k == "OK")
            {
                // 格式: 66 hex (2 hex keyId + 64 hex X25519 pub) 或 64 hex (默认 keyId=0)
                if (v.GetDataLength() == 66)
                {
                    DByte tmpPub[32];
                    DStdLib::memset(tmpPub, 0, sizeof(tmpPub));
                    auto hv = [](char c) -> DInt32
                    {
                        if (c >= '0' && c <= '9') return c - '0';
                        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                        return -1;
                    };
                    const DInt32 hi = hv(v.GetStr()[0]);
                    const DInt32 lo = hv(v.GetStr()[1]);
                    if (hi < 0 || lo < 0 || !_ParseHex32Ohttp(v.GetStr() + 2, tmpPub))
                    {
                        if (errOut) *errOut = "Invalid hex format for BIP-77 OHTTP gateway public key (oh=)";
                        return false;
                    }
                    outUri.ohttpKeyId = (DByte)((hi << 4) | lo);
                    DStdLib::memcpy(outUri.ohttpReceiverPub, tmpPub, 32);
                    outUri.hasOhttpKey = true;
                    sawV2Signal = true;
                }
                else if (v.GetDataLength() == 64 && _ParseHex32Ohttp(v.GetStr(), outUri.ohttpReceiverPub))
                {
                    outUri.ohttpKeyId = 0u;
                    outUri.hasOhttpKey = true;
                    sawV2Signal = true;
                }
                else
                {
                    if (errOut) *errOut = "Invalid length or hex format for BIP-77 OHTTP gateway public key (oh=)";
                    return false;
                }
            }
            else if (k == "e" || k == "E")
            {
                if (v.IsEmpty())
                {
                    if (errOut) *errOut = "BIP-77 expiry timestamp parameter (e=) is empty";
                    return false;
                }
                DUInt64 exp = 0;
                for (DInt32 i = 0; i < (DInt32)v.GetDataLength(); ++i)
                {
                    const char c = v.GetStr()[i];
                    if (c < '0' || c > '9')
                    {
                        if (errOut) *errOut = "BIP-77 expiry timestamp parameter (e=) contains non-digit characters";
                        return false;
                    }
                    const DUInt64 d = (DUInt64)(c - '0');
                    if (exp > (~0ULL - d) / 10ULL)
                    {
                        if (errOut) *errOut = "BIP-77 expiry timestamp parameter (e=) overflow";
                        return false;
                    }
                    exp = exp * 10ULL + d;
                }
                outUri.expiresAtUnix = exp;
                sawV2Signal = true;
            }
        }
        p = (*sep != 0) ? (sep + 1) : sep;
    }

    if (!sawV2Signal || outUri.ohttpRelayUrl.IsEmpty())
    {
        if (errOut) *errOut = "BIP-77 PayJoin v2 URI missing OHTTP relay endpoint (ohttp= / O=)";
        return false;
    }
    if (_HasUnsafePayJoinUrlChars(outUri.ohttpRelayUrl) || !IsSafePayJoinEndpoint(outUri.ohttpRelayUrl.GetStr()))
    {
        if (errOut) *errOut = "Unsafe BIP-77 OHTTP relay URL (only https://, .onion, or loopback allowed)";
        return false;
    }

    outUri.valid = true;
    outUri.message = "BIP-77 Async PayJoin v2 URI parsed successfully";
    return true;
}

DStringA DBtcPrivacy::BuildPayJoinV2Uri(DCStr address, DUInt64 amountSats, DCStr mailboxUrl, DCStr ohttpRelayUrl,
                                        DByte ohttpKeyId, const DByte ohttpReceiverPub32[32], DUInt64 expiresAtUnix,
                                        DBool allowOutputSubstitution)
{
    DStringA mb(mailboxUrl ? mailboxUrl : "");
    mb.Trim();
    DStringA relay(ohttpRelayUrl ? ohttpRelayUrl : "");
    relay.Trim();
    if (mb.IsEmpty() || relay.IsEmpty() || _HasUnsafePayJoinUrlChars(mb) || _HasUnsafePayJoinUrlChars(relay) ||
        !IsSafePayJoinEndpoint(mb.GetStr()) || !IsSafePayJoinEndpoint(relay.GetStr()))
        return DStringA();
    DStringA base = BuildPayJoinUri(address, amountSats, mb.GetStr(), allowOutputSubstitution);
    if (base.IsEmpty()) return DStringA();
    base.Append("#v=2&ohttp=");
    static const char kHexUp[] = "0123456789ABCDEF";
    for (DCStr p = relay.GetStr(); *p != 0; ++p)
    {
        const DByte c = (DByte)*p;
        if (c == ':' || c == '/' || c == '&' || c == '+' || c == '#' || c == '=' || c == '%')
        {
            char esc[4] = { '%', kHexUp[(c >> 4) & 0x0Fu], kHexUp[c & 0x0Fu], 0 };
            base.Append(esc);
        }
        else
        {
            base += *p;
        }
    }
    if (ohttpReceiverPub32)
    {
        static const char kH[] = "0123456789abcdef";
        base.Append("&oh=");
        char kb[3] = { kH[(ohttpKeyId >> 4) & 0x0Fu], kH[ohttpKeyId & 0x0Fu], 0 };
        base.Append(kb);
        for (DInt32 i = 0; i < 32; ++i)
        {
            char hb[3] = { kH[(ohttpReceiverPub32[i] >> 4) & 0x0Fu], kH[ohttpReceiverPub32[i] & 0x0Fu], 0 };
            base.Append(hb);
        }
    }
    if (expiresAtUnix > 0ULL)
    {
        DChar eb[32];
        DStdLib::snprintf(eb, (DInt32)sizeof(eb), "&e=%llu", (unsigned long long)expiresAtUnix);
        base.Append(eb);
    }
    return base;
}

DBool DBtcPrivacy::OhttpEncapsulateRequest(DByte keyId, const DByte receiverPub32[32], const DByte* plaintext,
                                           DInt32 plainLen, DBuffer& outEncapReq, DByte outExporterSecret32[32],
                                           DByte outEncPub32[32], DStringA* errOut)
{
    outEncapReq = DBuffer();
    if (outExporterSecret32) DSecureZero(outExporterSecret32, 32);
    if (errOut) errOut->Empty();
    if (!receiverPub32 || !outExporterSecret32 || !outEncPub32 || plainLen < 0 || (plainLen > 0 && !plaintext) ||
        plainLen > 256 * 1024)
    {
        if (errOut) *errOut = "Invalid OHTTP request encapsulation parameters";
        return false;
    }

    DByte skE[32], pkE[32], dh[32];
    if (!DCSPRNG::GetBytes(skE, 32))
    {
        if (errOut) *errOut = "OHTTP ephemeral key CSPRNG failed";
        return false;
    }
    DCurve25519::DerivePublicKey(skE, pkE);
    const DBool dhOk = DCurve25519::ComputeShared(skE, receiverPub32, dh);
    DSecureZero(skE, sizeof(skE));
    if (!dhOk)
    {
        DSecureZero(dh, sizeof(dh));
        if (errOut) *errOut = "OHTTP X25519 key agreement failed (invalid target public key)";
        return false;
    }

    // DHKEM(X25519, HKDF-SHA256) ExtractAndExpand
    DByte kemCtx[64], eaePrk[32], sharedSecret[32];
    DStdLib::memcpy(kemCtx, pkE, 32);
    DStdLib::memcpy(kemCtx + 32, receiverPub32, 32);
    _HpkeLabeledExtract(NULL, 0, kHpkeKemSuite, 5, "eae_prk", dh, 32, eaePrk);
    DSecureZero(dh, sizeof(dh));
    const DBool kemOk = _HpkeLabeledExpand(eaePrk, kHpkeKemSuite, 5, "shared_secret", kemCtx, 64, sharedSecret, 32);
    DSecureZero(eaePrk, sizeof(eaePrk));
    if (!kemOk)
    {
        DSecureZero(sharedSecret, sizeof(sharedSecret));
        return false;
    }

    // RFC 9458 Section 4.3: hdr[7] = key_id || 0x0020 || 0x0001 || 0x0003
    const DByte hdr[7] = { keyId, 0x00u, 0x20u, 0x00u, 0x01u, 0x00u, 0x03u };
    DByte info[22 + 7];
    DStdLib::memcpy(info, "message/bhttp request", 21);
    info[21] = 0x00u;
    DStdLib::memcpy(info + 22, hdr, 7);

    DByte key[32], nonce[12];
    const DBool ksOk = _HpkeKeyScheduleBase(sharedSecret, info, 29, key, nonce, outExporterSecret32);
    DSecureZero(sharedSecret, sizeof(sharedSecret));
    if (!ksOk)
    {
        DSecureZero(key, sizeof(key));
        DSecureZero(nonce, sizeof(nonce));
        DSecureZero(outExporterSecret32, 32);
        return false;
    }

    DBuffer ct((DUInt32)(plainLen > 0 ? plainLen : 0));
    if (plainLen > 0 && ct.GetSize() != (DUInt32)plainLen)
    {
        DSecureZero(key, sizeof(key));
        DSecureZero(nonce, sizeof(nonce));
        DSecureZero(outExporterSecret32, 32);
        return false;
    }
    DByte tag[16];
    DChaChaPoly::Seal(key, nonce, NULL, 0, plaintext, plainLen, plainLen > 0 ? ct.GetBuf() : NULL, tag);
    DSecureZero(key, sizeof(key));
    DSecureZero(nonce, sizeof(nonce));

    DStdLib::memcpy(outEncPub32, pkE, 32);
    if (!outEncapReq.Append(hdr, 7u) || !outEncapReq.Append(pkE, 32u) ||
        (plainLen > 0 && !outEncapReq.Append(ct.GetBuf(), (DUInt32)plainLen)) || !outEncapReq.Append(tag, 16u))
    {
        outEncapReq = DBuffer();
        DSecureZero(outExporterSecret32, 32);
        return false;
    }
    return true;
}

DBool DBtcPrivacy::OhttpDecapsulateRequest(const DByte receiverPriv32[32], const DByte* encapReq, DInt32 encapLen,
                                           DBuffer& outPlaintext, DByte outExporterSecret32[32], DByte outEncPub32[32],
                                           DStringA* errOut)
{
    outPlaintext = DBuffer();
    if (outExporterSecret32) DSecureZero(outExporterSecret32, 32);
    if (errOut) errOut->Empty();
    if (!receiverPriv32 || !encapReq || encapLen < 7 + 32 + 16 || encapLen > 256 * 1024 + 55 || !outExporterSecret32 ||
        !outEncPub32)
    {
        if (errOut) *errOut = "OHTTP encapsulated request truncated, oversized, or invalid parameters";
        return false;
    }
    const DByte* hdr = encapReq;
    if (hdr[1] != 0x00u || hdr[2] != 0x20u || hdr[3] != 0x00u || hdr[4] != 0x01u || hdr[5] != 0x00u || hdr[6] != 0x03u)
    {
        if (errOut) *errOut = "Unsupported OHTTP HPKE ciphersuite (only X25519 + HKDF-SHA256 + ChaCha20Poly1305 supported)";
        return false;
    }
    const DByte* pkE = encapReq + 7;
    const DByte* ct = encapReq + 39;
    const DInt32 ptLen = encapLen - 39 - 16;
    const DByte* tag = encapReq + encapLen - 16;

    DByte pkR[32], dh[32];
    DCurve25519::DerivePublicKey(receiverPriv32, pkR);
    if (!DCurve25519::ComputeShared(receiverPriv32, pkE, dh))
    {
        DSecureZero(dh, sizeof(dh));
        if (errOut) *errOut = "OHTTP decapsulation X25519 key agreement failed";
        return false;
    }

    DByte kemCtx[64], eaePrk[32], sharedSecret[32];
    DStdLib::memcpy(kemCtx, pkE, 32);
    DStdLib::memcpy(kemCtx + 32, pkR, 32);
    _HpkeLabeledExtract(NULL, 0, kHpkeKemSuite, 5, "eae_prk", dh, 32, eaePrk);
    DSecureZero(dh, sizeof(dh));
    const DBool kemOk = _HpkeLabeledExpand(eaePrk, kHpkeKemSuite, 5, "shared_secret", kemCtx, 64, sharedSecret, 32);
    DSecureZero(eaePrk, sizeof(eaePrk));
    if (!kemOk)
    {
        DSecureZero(sharedSecret, sizeof(sharedSecret));
        return false;
    }

    DByte info[29];
    DStdLib::memcpy(info, "message/bhttp request", 21);
    info[21] = 0x00u;
    DStdLib::memcpy(info + 22, hdr, 7);

    DByte key[32], nonce[12];
    const DBool ksOk = _HpkeKeyScheduleBase(sharedSecret, info, 29, key, nonce, outExporterSecret32);
    DSecureZero(sharedSecret, sizeof(sharedSecret));
    if (!ksOk)
    {
        DSecureZero(key, sizeof(key));
        DSecureZero(nonce, sizeof(nonce));
        DSecureZero(outExporterSecret32, 32);
        return false;
    }

    DBuffer pt((DUInt32)(ptLen > 0 ? ptLen : 0));
    if (ptLen > 0 && pt.GetSize() != (DUInt32)ptLen)
    {
        DSecureZero(key, sizeof(key));
        DSecureZero(nonce, sizeof(nonce));
        DSecureZero(outExporterSecret32, 32);
        return false;
    }
    const DBool openOk = DChaChaPoly::Open(key, nonce, NULL, 0, ct, ptLen, tag, ptLen > 0 ? pt.GetBuf() : NULL);
    DSecureZero(key, sizeof(key));
    DSecureZero(nonce, sizeof(nonce));
    if (!openOk)
    {
        if (pt.GetSize() > 0u) DSecureZero(pt.GetBuf(), pt.GetSize());
        DSecureZero(outExporterSecret32, 32);
        if (errOut) *errOut = "OHTTP request AEAD authenticated decryption failed (tampered ciphertext or key mismatch)";
        return false;
    }
    DStdLib::memcpy(outEncPub32, pkE, 32);
    const DBool appOk = (ptLen == 0) || outPlaintext.Append(pt.GetBuf(), (DUInt32)ptLen);
    if (pt.GetSize() > 0u) DSecureZero(pt.GetBuf(), pt.GetSize());
    if (!appOk)
    {
        outPlaintext = DBuffer();
        DSecureZero(outExporterSecret32, 32);
        return false;
    }
    return true;
}

DBool DBtcPrivacy::OhttpEncapsulateResponse(const DByte exporterSecret32[32], const DByte encPub32[32],
                                            const DByte* respPlain, DInt32 respLen, DBuffer& outEncapResp,
                                            DStringA* errOut)
{
    outEncapResp = DBuffer();
    if (errOut) errOut->Empty();
    if (!exporterSecret32 || !encPub32 || respLen < 0 || (respLen > 0 && !respPlain) || respLen > 256 * 1024)
    {
        if (errOut) *errOut = "Invalid OHTTP response encapsulation parameters";
        return false;
    }

    DByte secret[32], respNonce[32], salt[64], prk[32], aeadKey[32], aeadNonce[12];
    static const char kRespLabel[] = "message/bhttp response";
    if (!_HpkeLabeledExpand(exporterSecret32, kHpkeFullSuite, 10, "sec", (const DByte*)kRespLabel, 22, secret, 32) ||
        !DCSPRNG::GetBytes(respNonce, 32))
    {
        DSecureZero(secret, sizeof(secret));
        return false;
    }
    DStdLib::memcpy(salt, encPub32, 32);
    DStdLib::memcpy(salt + 32, respNonce, 32);
    _HpkeHmacSha256(salt, 64, secret, 32, prk);
    DSecureZero(secret, sizeof(secret));
    const DBool expOk = _HpkeHkdfExpand(prk, (const DByte*)"key", 3, aeadKey, 32) &&
                        _HpkeHkdfExpand(prk, (const DByte*)"nonce", 5, aeadNonce, 12);
    DSecureZero(prk, sizeof(prk));
    if (!expOk)
    {
        DSecureZero(aeadKey, sizeof(aeadKey));
        DSecureZero(aeadNonce, sizeof(aeadNonce));
        return false;
    }

    DBuffer ct((DUInt32)(respLen > 0 ? respLen : 0));
    if (respLen > 0 && ct.GetSize() != (DUInt32)respLen)
    {
        DSecureZero(aeadKey, sizeof(aeadKey));
        DSecureZero(aeadNonce, sizeof(aeadNonce));
        return false;
    }
    DByte tag[16];
    DChaChaPoly::Seal(aeadKey, aeadNonce, NULL, 0, respPlain, respLen, respLen > 0 ? ct.GetBuf() : NULL, tag);
    DSecureZero(aeadKey, sizeof(aeadKey));
    DSecureZero(aeadNonce, sizeof(aeadNonce));

    return outEncapResp.Append(respNonce, 32u) &&
           (respLen == 0 || outEncapResp.Append(ct.GetBuf(), (DUInt32)respLen)) && outEncapResp.Append(tag, 16u);
}

DBool DBtcPrivacy::OhttpDecapsulateResponse(const DByte exporterSecret32[32], const DByte encPub32[32],
                                            const DByte* encapResp, DInt32 encapLen, DBuffer& outRespPlain,
                                            DStringA* errOut)
{
    outRespPlain = DBuffer();
    if (errOut) errOut->Empty();
    if (!exporterSecret32 || !encPub32 || !encapResp || encapLen < 32 + 16 || encapLen > 256 * 1024 + 48)
    {
        if (errOut) *errOut = "OHTTP response ciphertext truncated, oversized, or invalid parameters";
        return false;
    }
    const DByte* respNonce = encapResp;
    const DByte* ct = encapResp + 32;
    const DInt32 ptLen = encapLen - 32 - 16;
    const DByte* tag = encapResp + encapLen - 16;

    DByte secret[32], salt[64], prk[32], aeadKey[32], aeadNonce[12];
    static const char kRespLabel[] = "message/bhttp response";
    if (!_HpkeLabeledExpand(exporterSecret32, kHpkeFullSuite, 10, "sec", (const DByte*)kRespLabel, 22, secret, 32))
    {
        return false;
    }
    DStdLib::memcpy(salt, encPub32, 32);
    DStdLib::memcpy(salt + 32, respNonce, 32);
    _HpkeHmacSha256(salt, 64, secret, 32, prk);
    DSecureZero(secret, sizeof(secret));
    const DBool expOk = _HpkeHkdfExpand(prk, (const DByte*)"key", 3, aeadKey, 32) &&
                        _HpkeHkdfExpand(prk, (const DByte*)"nonce", 5, aeadNonce, 12);
    DSecureZero(prk, sizeof(prk));
    if (!expOk)
    {
        DSecureZero(aeadKey, sizeof(aeadKey));
        DSecureZero(aeadNonce, sizeof(aeadNonce));
        return false;
    }

    DBuffer pt((DUInt32)(ptLen > 0 ? ptLen : 0));
    if (ptLen > 0 && pt.GetSize() != (DUInt32)ptLen)
    {
        DSecureZero(aeadKey, sizeof(aeadKey));
        DSecureZero(aeadNonce, sizeof(aeadNonce));
        return false;
    }
    const DBool openOk = DChaChaPoly::Open(aeadKey, aeadNonce, NULL, 0, ct, ptLen, tag, ptLen > 0 ? pt.GetBuf() : NULL);
    DSecureZero(aeadKey, sizeof(aeadKey));
    DSecureZero(aeadNonce, sizeof(aeadNonce));
    if (!openOk)
    {
        if (pt.GetSize() > 0u) DSecureZero(pt.GetBuf(), pt.GetSize());
        if (errOut) *errOut = "OHTTP response AEAD decryption failed (tampered response or context mismatch)";
        return false;
    }
    const DBool appOk = (ptLen == 0) || outRespPlain.Append(pt.GetBuf(), (DUInt32)ptLen);
    if (pt.GetSize() > 0u) DSecureZero(pt.GetBuf(), pt.GetSize());
    if (!appOk)
    {
        outRespPlain = DBuffer();
        return false;
    }
    return true;
}
