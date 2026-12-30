//
//  DPrimeGen.cpp
//
//  FIPS 186-5 probable-prime generation & Baillie-PSW (Miller-Rabin + Strong Lucas)
//  with 1024-odd-prime incremental sieve and constant-time Montgomery arithmetic.
//

#include "DPrimeGen.h"
#include "DCSPRNG.h"
#include "Crypt/ECC/DECCConstTime.h"
#include "Crypt/Misc/DSecureCompare.h"
#include "Base/DByteOrder.h"
#include "Base/DStdLib.h"

namespace
{

// ---- Compile-time table of the first 1024 odd primes (3 .. 8167) ----
struct OddPrimeTable1024
{
    DUInt16 p[1024];
    constexpr OddPrimeTable1024() : p{}
    {
        DInt32 count = 0;
        for (DUInt32 cand = 3; count < 1024; cand += 2)
        {
            DBool isP = true;
            for (DInt32 j = 0; j < count; j++)
            {
                DUInt32 q = p[j];
                if (q * q > cand) break;
                if ((cand % q) == 0)
                {
                    isP = false;
                    break;
                }
            }
            if (isP)
            {
                p[count++] = (DUInt16)cand;
            }
        }
    }
};

static constexpr OddPrimeTable1024 kOddPrimes{};
static constexpr DInt32 N_ODD_PRIMES = 1024;

static inline DUInt32 ModBytesSmall(const DByte* be, DInt32 byteLen, DUInt32 mod) noexcept
{
    DUInt64 rem = 0;
    for (DInt32 i = 0; i < byteLen; i++)
    {
        rem = ((rem << 8) | (DUInt64)be[i]) % (DUInt64)mod;
    }
    return (DUInt32)rem;
}

// Default minimum MR rounds per FIPS 186-5 Table B.1 when paired with Lucas test.
static inline DInt32 RecommendedRounds(DInt32 bitLen) noexcept
{
    if (bitLen >= 1536) return 4;
    if (bitLen >= 1024) return 5;
    if (bitLen >= 512) return 7;
    return 16;
}

// ============================================================================
// Fast 64-bit Deterministic Miller-Rabin (exact for all n < 2^64)
// ============================================================================

static inline DUInt64 MontMul64(DUInt64 a, DUInt64 b, DUInt64 n, DUInt64 n0Inv) noexcept
{
    DUInt64 tHi = 0;
    DUInt64 tLo = DECCConstTime::MulU64x64(a, b, &tHi);
    DUInt64 u = tLo * n0Inv;
    DUInt64 mHi = 0;
    DUInt64 mLo = DECCConstTime::MulU64x64(u, n, &mHi);
    DUInt64 c0 = 0, c1 = 0;
    (void)DECCConstTime::AddCarryU64(tLo, mLo, 0, &c0);
    DUInt64 res = DECCConstTime::AddCarryU64(tHi, mHi, c0, &c1);
    DUInt64 bw = 0;
    DUInt64 sub = DECCConstTime::SubBorrowU64(res, n, 0, &bw);
    DByte ge = (DByte)((c1 != 0 || bw == 0) ? 1 : 0);
    return DECCConstTime::CMov_U64(ge, sub, res);
}

static DBool IsPrimeU64(DUInt64 n) noexcept
{
    if (n < 2ULL) return false;
    if (n == 2ULL || n == 3ULL) return true;
    if ((n & 1ULL) == 0ULL) return false;

    for (DInt32 i = 0; i < 64; i++)
    {
        DUInt64 p = kOddPrimes.p[i];
        if (n == p) return true;
        if ((n % p) == 0ULL) return false;
    }

    // Compute -n^-1 mod 2^64
    DUInt64 inv = 1ULL;
    for (DInt32 i = 0; i < 6; i++)
        inv *= (2ULL - n * inv);
    const DUInt64 n0Inv = 0ULL - inv;

    // R mod n = (2^64 - n) mod n; R^2 mod n via 64 modular doublings
    const DUInt64 rModN = (0ULL - n) % n;
    DUInt64 r2ModN = rModN;
    for (DInt32 i = 0; i < 64; i++)
    {
        DUInt64 c = (r2ModN >> 63);
        r2ModN <<= 1;
        if (c != 0 || r2ModN >= n) r2ModN -= n;
    }

    const DUInt64 montOne = rModN;
    const DUInt64 montNegOne = n - rModN;

    DUInt64 d = n - 1ULL;
    DInt32 r = 0;
    while ((d & 1ULL) == 0ULL)
    {
        d >>= 1;
        r++;
    }

    // Sinclair's 7 deterministic bases (exact for all 64-bit unsigned integers)
    static const DUInt64 kBases[7] = { 2ULL, 325ULL, 9375ULL, 28178ULL, 450775ULL, 9780504ULL, 1795265022ULL };

    for (DInt32 bi = 0; bi < 7; bi++)
    {
        DUInt64 a = kBases[bi] % n;
        if (a == 0ULL) continue;

        DUInt64 baseM = MontMul64(a, r2ModN, n, n0Inv);
        DUInt64 xM = montOne;
        DUInt64 exp = d;
        while (exp > 0ULL)
        {
            DUInt64 prod = MontMul64(xM, baseM, n, n0Inv);
            xM = DECCConstTime::CMov_U64((DByte)(exp & 1ULL), prod, xM);
            baseM = MontMul64(baseM, baseM, n, n0Inv);
            exp >>= 1;
        }

        if (xM == montOne || xM == montNegOne) continue;

        DBool passed = false;
        for (DInt32 s = 1; s < r; s++)
        {
            xM = MontMul64(xM, xM, n, n0Inv);
            if (xM == montNegOne)
            {
                passed = true;
                break;
            }
            if (xM == montOne) return false;
        }
        if (!passed) return false;
    }
    return true;
}

// ============================================================================
// Stack Constant-Time Multi-Limb Montgomery Engine (up to 128 limbs = 8192 bits)
// ============================================================================

static constexpr DInt32 MAX_LIMBS = 128;

struct MontCtx
{
    DUInt64 m[MAX_LIMBS];
    DUInt64 rModM[MAX_LIMBS];
    DUInt64 r2ModM[MAX_LIMBS];
    DUInt64 n0Inv;
    DInt32 L;  // Active 64-bit limbs (1 .. 128)
};

static DVoid BytesToLimbsBE(const DByte* be, DInt32 byteLen, DUInt64* outLimbs, DInt32 L) noexcept
{
    DMemZero(outLimbs, (DSizeT)L * sizeof(DUInt64));
    DInt32 limbIdx = 0;
    DInt32 pos = byteLen;
    while (pos > 0 && limbIdx < L)
    {
        if (pos >= 8)
        {
            outLimbs[limbIdx++] = DByteOrder::LoadBE64(be + pos - 8);
            pos -= 8;
        }
        else
        {
            DUInt64 v = 0;
            for (DInt32 i = 0; i < pos; i++)
                v = (v << 8) | (DUInt64)be[i];
            outLimbs[limbIdx++] = v;
            pos = 0;
        }
    }
}

static DVoid LimbsToBytesBE(const DUInt64* limbs, DInt32 L, DByte* outBe, DInt32 byteLen) noexcept
{
    DMemZero(outBe, (DSizeT)byteLen);
    DInt32 pos = byteLen;
    for (DInt32 limbIdx = 0; limbIdx < L && pos > 0; limbIdx++)
    {
        DUInt64 v = limbs[limbIdx];
        if (pos >= 8)
        {
            DByteOrder::StoreBE64(outBe + pos - 8, v);
            pos -= 8;
        }
        else
        {
            for (DInt32 b = 0; b < pos; b++)
            {
                outBe[pos - 1 - b] = (DByte)(v & 0xFFu);
                v >>= 8;
            }
            pos = 0;
        }
    }
}

static DByte LimbsEqualCT(const DUInt64* a, const DUInt64* b, DInt32 L) noexcept
{
    DUInt64 diff = 0;
    for (DInt32 i = 0; i < L; i++)
        diff |= (a[i] ^ b[i]);
    return DECCConstTime::CtEq_U64(diff, 0ULL);
}

static DByte LimbsIsZeroCT(const DUInt64* a, DInt32 L) noexcept
{
    DUInt64 acc = 0;
    for (DInt32 i = 0; i < L; i++)
        acc |= a[i];
    return DECCConstTime::CtEq_U64(acc, 0ULL);
}

// out = (a + b) mod m (constant-time, assumes a, b < m)
static DVoid ModAddLimbsCT(const DUInt64* a, const DUInt64* b, const DUInt64* m, DInt32 L, DUInt64* out) noexcept
{
    DUInt64 sum[MAX_LIMBS] = {};
    DUInt64 diff[MAX_LIMBS] = {};
    DUInt64 c = 0;
    for (DInt32 i = 0; i < L; i++)
        sum[i] = DECCConstTime::AddCarryU64(a[i], b[i], c, &c);
    DUInt64 bw = 0;
    for (DInt32 i = 0; i < L; i++)
        diff[i] = DECCConstTime::SubBorrowU64(sum[i], m[i], bw, &bw);
    DByte ge = (DByte)(1u ^ (DByte)((c - bw) >> 63));
    DECCConstTime::CMov_U64_Array(ge, out, diff, sum, L);
    DSecureZero(sum, (DSizeT)L * sizeof(DUInt64));
    DSecureZero(diff, (DSizeT)L * sizeof(DUInt64));
}

// out = (a - b) mod m (constant-time, assumes a, b < m)
[[maybe_unused]] static DVoid ModSubLimbsCT(const DUInt64* a, const DUInt64* b, const DUInt64* m, DInt32 L,
                                            DUInt64* out) noexcept
{
    DUInt64 diff[MAX_LIMBS] = {};
    DUInt64 corr[MAX_LIMBS] = {};
    DUInt64 bw = 0;
    for (DInt32 i = 0; i < L; i++)
        diff[i] = DECCConstTime::SubBorrowU64(a[i], b[i], bw, &bw);
    DUInt64 c = 0;
    for (DInt32 i = 0; i < L; i++)
        corr[i] = DECCConstTime::AddCarryU64(diff[i], m[i], c, &c);
    DECCConstTime::CMov_U64_Array((DByte)bw, out, corr, diff, L);
    DSecureZero(diff, (DSizeT)L * sizeof(DUInt64));
    DSecureZero(corr, (DSizeT)L * sizeof(DUInt64));
}

// out = (a / 2) mod m for odd m (constant-time: if a is odd, (a + m) >> 1, else a >> 1)
static DVoid ModHalfLimbsCT(const DUInt64* a, const DUInt64* m, DInt32 L, DUInt64* out) noexcept
{
    if (L <= 0 || L > MAX_LIMBS) return;
    const DByte isOdd = (DByte)(a[0] & 1ULL);
    DUInt64 tmp[MAX_LIMBS] = {};
    DUInt64 c = 0;
    for (DInt32 i = 0; i < L; i++)
    {
        DUInt64 addend = DECCConstTime::CMov_U64(isOdd, m[i], 0ULL);
        tmp[i] = DECCConstTime::AddCarryU64(a[i], addend, c, &c);
    }
    for (DInt32 i = 0; i < L - 1; i++)
        out[i] = (tmp[i] >> 1) | (tmp[i + 1] << 63);
    out[L - 1] = (tmp[L - 1] >> 1) | (c << 63);
    DSecureZero(tmp, (DSizeT)L * sizeof(DUInt64));
}

// CIOS Montgomery multiplication: out = a * b * R^-1 mod m (100% constant-time).
static DVoid MontMulLimbsCT(const MontCtx& ctx, const DUInt64* a, const DUInt64* b, DUInt64* out) noexcept
{
    const DInt32 L = ctx.L;
    DUInt64 t[MAX_LIMBS + 2];
    DMemZero(t, (DSizeT)(L + 2) * sizeof(DUInt64));

    for (DInt32 i = 0; i < L; i++)
    {
        DUInt64 c = 0;
        for (DInt32 j = 0; j < L; j++)
        {
            DUInt64 hi = 0;
            DUInt64 lo = DECCConstTime::MulU64x64(a[i], b[j], &hi);
            DUInt64 c1 = 0, c2 = 0;
            DUInt64 s = DECCConstTime::AddCarryU64(t[j], lo, 0ULL, &c1);
            t[j] = DECCConstTime::AddCarryU64(s, c, 0ULL, &c2);
            c = hi + c1 + c2;
        }
        DUInt64 cTop = 0;
        t[L] = DECCConstTime::AddCarryU64(t[L], c, 0ULL, &cTop);
        t[L + 1] = cTop;

        DUInt64 u = t[0] * ctx.n0Inv;
        DUInt64 hi0 = 0;
        DUInt64 lo0 = DECCConstTime::MulU64x64(u, ctx.m[0], &hi0);
        DUInt64 c0 = 0;
        (void)DECCConstTime::AddCarryU64(t[0], lo0, 0ULL, &c0);
        c = hi0 + c0;

        for (DInt32 j = 1; j < L; j++)
        {
            DUInt64 hi = 0;
            DUInt64 lo = DECCConstTime::MulU64x64(u, ctx.m[j], &hi);
            DUInt64 c1 = 0, c2 = 0;
            DUInt64 s = DECCConstTime::AddCarryU64(t[j], lo, 0ULL, &c1);
            t[j - 1] = DECCConstTime::AddCarryU64(s, c, 0ULL, &c2);
            c = hi + c1 + c2;
        }
        DUInt64 cL = 0;
        t[L - 1] = DECCConstTime::AddCarryU64(t[L], c, 0ULL, &cL);
        t[L] = t[L + 1] + cL;
        t[L + 1] = 0ULL;
    }

    DUInt64 diff[MAX_LIMBS];
    DUInt64 bw = 0;
    for (DInt32 j = 0; j < L; j++)
        diff[j] = DECCConstTime::SubBorrowU64(t[j], ctx.m[j], bw, &bw);
    DByte ge = (DByte)(1u ^ (DByte)((t[L] - bw) >> 63));
    DECCConstTime::CMov_U64_Array(ge, out, diff, t, L);

    DSecureZero(t, (DSizeT)(L + 2) * sizeof(DUInt64));
    DSecureZero(diff, (DSizeT)L * sizeof(DUInt64));
}

static DBool MontInit(MontCtx& ctx, const DByte* nBe, DInt32 byteLen) noexcept
{
    DMemZero(&ctx, sizeof(ctx));
    while (byteLen > 0 && *nBe == 0)
    {
        nBe++;
        byteLen--;
    }
    if (byteLen <= 0 || byteLen > 1024 || (nBe[byteLen - 1] & 1u) == 0u) return false;

    const DInt32 L = (byteLen + 7) / 8;
    ctx.L = L;
    BytesToLimbsBE(nBe, byteLen, ctx.m, L);
    if (ctx.m[L - 1] == 0ULL) return false;

    // -m[0]^-1 mod 2^64
    DUInt64 inv = 1ULL;
    for (DInt32 i = 0; i < 6; i++)
        inv *= (2ULL - ctx.m[0] * inv);
    ctx.n0Inv = 0ULL - inv;

    // Find exact bit length of m (top limb m[L-1] != 0)
    DInt32 topBitInLimb = 63;
    while (topBitInLimb > 0 && ((ctx.m[L - 1] >> topBitInLimb) & 1ULL) == 0ULL)
        topBitInLimb--;
    const DInt32 bitLenM = (L - 1) * 64 + topBitInLimb + 1;

    // Compute R mod m = 2^(64*L) mod m starting from 2^(bitLenM - 1) < m (at most 64 doublings!)
    ctx.rModM[L - 1] = 1ULL << topBitInLimb;
    const DInt32 shiftsToR = 64 * L - (bitLenM - 1);
    for (DInt32 s = 0; s < shiftsToR; s++)
    {
        ModAddLimbsCT(ctx.rModM, ctx.rModM, ctx.m, L, ctx.rModM);
    }

    // Compute R^2 mod m = 2^(128*L) mod m in O(log(64*L)) <= 13 MontMul squarings!
    // X = 2^(64*L + 1) mod m; MontMul(X, X) doubles the excess exponent above 64*L.
    ModAddLimbsCT(ctx.rModM, ctx.rModM, ctx.m, L, ctx.r2ModM);
    const DUInt32 expR = (DUInt32)(64 * L);
    DInt32 msbE = 31;
    while (msbE > 0 && ((expR >> msbE) & 1u) == 0u)
        msbE--;
    for (DInt32 b = msbE - 1; b >= 0; b--)
    {
        MontMulLimbsCT(ctx, ctx.r2ModM, ctx.r2ModM, ctx.r2ModM);
        if (((expR >> b) & 1u) != 0u)
        {
            ModAddLimbsCT(ctx.r2ModM, ctx.r2ModM, ctx.m, L, ctx.r2ModM);
        }
    }
    return true;
}

// Constant-time modular exponentiation in Montgomery domain: outM = baseM^expLimbs mod m
static DVoid MontPowLimbsCT(const MontCtx& ctx, const DUInt64* baseM, const DUInt64* expLimbs, DInt32 expBits,
                            DUInt64* outM) noexcept
{
    const DInt32 L = ctx.L;
    DUInt64 acc[MAX_LIMBS];
    DUInt64 prod[MAX_LIMBS];
    for (DInt32 i = 0; i < L; i++)
        acc[i] = ctx.rModM[i];

    for (DInt32 bit = expBits - 1; bit >= 0; bit--)
    {
        MontMulLimbsCT(ctx, acc, acc, acc);
        MontMulLimbsCT(ctx, acc, baseM, prod);
        DByte b = (DByte)((expLimbs[bit >> 6] >> (bit & 63)) & 1ULL);
        DECCConstTime::CMov_U64_Array(b, acc, prod, acc, L);
    }

    for (DInt32 i = 0; i < L; i++)
        outM[i] = acc[i];
    DSecureZero(acc, (DSizeT)L * sizeof(DUInt64));
    DSecureZero(prod, (DSizeT)L * sizeof(DUInt64));
}

// Compute unbiased witness a in [2, n - 2] from (nByteLen + 8) CSPRNG bytes.
static DBool DrawUnbiasedWitnessLimbs(const MontCtx& ctx, DInt32 nByteLen, DUInt64* outALimbs) noexcept
{
    const DInt32 L = ctx.L;
    const DInt32 drawLen = nByteLen + 8;
    DByte rnd[1032];
    if (drawLen > (DInt32)sizeof(rnd)) return false;
    if (!DCSPRNG::GetBytes(rnd, drawLen)) return false;

    // Compute n - 3 in limbs (n >= 5 is odd)
    DUInt64 nm3[MAX_LIMBS];
    DUInt64 bw = 3ULL;
    for (DInt32 i = 0; i < L; i++)
        nm3[i] = DECCConstTime::SubBorrowU64(ctx.m[i], 0ULL, bw, &bw);

    // Reduce rnd[0..drawLen-1] modulo nm3 byte-by-byte via 8 constant-time doublings per byte
    // or DBigNumHD::Div? Wait: witness `a` is random mask, while `nm3 = p - 3` is secret during keygen!
    // Byte-by-byte shift-and-subtract in constant time takes 8 * drawLen limb additions (for 128B -> 1088
    // 16-limb adds = ~4 microseconds, 100% constant-time, zero heap alloc!).
    DUInt64 rem[MAX_LIMBS];
    DUInt64 sub[MAX_LIMBS];
    DMemZero(rem, (DSizeT)L * sizeof(DUInt64));

    for (DInt32 bi = 0; bi < drawLen; bi++)
    {
        DByte byteVal = rnd[bi];
        for (DInt32 bit = 7; bit >= 0; bit--)
        {
            DUInt64 carry = (DUInt64)((byteVal >> bit) & 1u);
            for (DInt32 j = 0; j < L; j++)
            {
                DUInt64 nextCarry = rem[j] >> 63;
                rem[j] = (rem[j] << 1) | carry;
                carry = nextCarry;
            }
            DUInt64 sbw = 0;
            for (DInt32 j = 0; j < L; j++)
                sub[j] = DECCConstTime::SubBorrowU64(rem[j], nm3[j], sbw, &sbw);
            DByte ge = (DByte)(1u ^ (DByte)((carry - sbw) >> 63));
            DECCConstTime::CMov_U64_Array(ge, rem, sub, rem, L);
        }
    }

    // Add 2 -> a in [2, n - 2]
    DUInt64 c = 2ULL;
    for (DInt32 j = 0; j < L; j++)
        outALimbs[j] = DECCConstTime::AddCarryU64(rem[j], 0ULL, c, &c);

    DSecureZero(rnd, sizeof(rnd));
    DSecureZero(nm3, (DSizeT)L * sizeof(DUInt64));
    DSecureZero(rem, (DSizeT)L * sizeof(DUInt64));
    DSecureZero(sub, (DSizeT)L * sizeof(DUInt64));
    return true;
}

static DBool MillerRabinRoundCT(const MontCtx& ctx, const DUInt64* dLimbs, DInt32 dBits, DInt32 r,
                                const DUInt64* aLimbs) noexcept
{
    const DInt32 L = ctx.L;
    DUInt64 aM[MAX_LIMBS];
    DUInt64 xM[MAX_LIMBS];
    DUInt64 negOneM[MAX_LIMBS];

    // negOneM = m - rModM
    DUInt64 bw = 0;
    for (DInt32 i = 0; i < L; i++)
        negOneM[i] = DECCConstTime::SubBorrowU64(ctx.m[i], ctx.rModM[i], bw, &bw);

    MontMulLimbsCT(ctx, aLimbs, ctx.r2ModM, aM);
    MontPowLimbsCT(ctx, aM, dLimbs, dBits, xM);

    DByte pass = (DByte)(LimbsEqualCT(xM, ctx.rModM, L) | LimbsEqualCT(xM, negOneM, L));
    for (DInt32 s = 1; s < r; s++)
    {
        MontMulLimbsCT(ctx, xM, xM, xM);
        pass |= LimbsEqualCT(xM, negOneM, L);
    }

    DSecureZero(aM, (DSizeT)L * sizeof(DUInt64));
    DSecureZero(xM, (DSizeT)L * sizeof(DUInt64));
    DSecureZero(negOneM, (DSizeT)L * sizeof(DUInt64));
    return pass != 0;
}

// ============================================================================
// Jacobi Symbol (D / n) for small signed Selfridge D and Integer Sqrt Check
// ============================================================================

// Compute Jacobi symbol (dSigned / n) where |dSigned| is odd >= 5 and n is odd >= 3.
// Returns -1, 0, or +1.
static DInt32 JacobiSmallSigned(DInt32 dSigned, const DByte* nBe, DInt32 nByteLen) noexcept
{
    DInt32 sign = 1;
    DUInt32 a = (dSigned < 0) ? (DUInt32)(-dSigned) : (DUInt32)dSigned;

    // (-1 / n) = -1 iff n == 3 (mod 4)
    const DByte lowByte = nBe[nByteLen - 1];
    if (dSigned < 0 && (lowByte & 3u) == 3u)
    {
        sign = -sign;
    }

    // Reduce n mod a first! By quadratic reciprocity for odd `a`:
    //   (a / n) = (-1)^(((a-1)/2)*((n-1)/2)) * (n / a) = ... * ((n mod a) / a)
    if ((a & 3u) == 3u && (lowByte & 3u) == 3u)
    {
        sign = -sign;
    }

    DUInt32 b = a;
    DUInt32 x = ModBytesSmall(nBe, nByteLen, b);
    while (x != 0u)
    {
        while ((x & 1u) == 0u)
        {
            x >>= 1;
            DUInt32 bMod8 = b & 7u;
            if (bMod8 == 3u || bMod8 == 5u) sign = -sign;
        }
        DUInt32 tmp = x;
        x = b;
        b = tmp;
        if ((x & 3u) == 3u && (b & 3u) == 3u) sign = -sign;
        x %= b;
    }
    return (b == 1u) ? sign : 0;
}

// Exact integer square root check via DBigNumHD binary search (only invoked if Selfridge D fails 6 times,
// which happens with probability 1/64 on random numbers and catches all perfect squares m^2!).
static DBool IsPerfectSquare(const DByte* nBe, DInt32 nByteLen)
{
    DBigNumHD n;
    if (!n.Load(nBe, (DUInt32)nByteLen) || n.IsNull()) return false;

    DInt32 bitLen = (nByteLen - 1) * 8;
    DByte b0 = nBe[0];
    while (b0 != 0)
    {
        bitLen++;
        b0 >>= 1;
    }
    if (bitLen < 2) return true;

    // Newton's method: x_{k+1} = (x_k + n / x_k) >> 1 starting from 2^((bitLen + 1) / 2)
    DInt32 startBit = (bitLen + 1) / 2;
    DInt32 startBytes = (startBit / 8) + 1;
    DByte initBuf[520];
    DMemZero(initBuf, sizeof(initBuf));
    initBuf[0] = (DByte)(1u << (startBit % 8));

    DBigNumHD x;
    if (!x.Load(initBuf, (DUInt32)startBytes)) return false;

    for (DInt32 iter = 0; iter < 32; iter++)
    {
        DBigNumHD rem, q;
        if (!rem.Copy(n)) return false;
        rem.Div(x, &q);
        if (q.IsNull()) return false;

        DBigNumHD nextX;
        if (!nextX.Copy(x)) return false;
        nextX.Add(q);
        nextX.RShift();

        if (nextX.Compare(x) >= 0)
        {
            DBigNumHD sq;
            if (!sq.Copy(x)) return false;
            sq.Mul(x);
            return sq.Compare(n) == 0;
        }
        if (!x.Copy(nextX)) return false;
    }

    DBigNumHD sq;
    if (!sq.Copy(x)) return false;
    sq.Mul(x);
    return sq.Compare(n) == 0;
}

// ============================================================================
// Strong Lucas Probable Prime Test (FIPS 186-5 Appendix B.3.3 / Baillie-PSW)
// ============================================================================

static DBool StrongLucasCore(const MontCtx& ctx, const DByte* nBe, DInt32 nByteLen)
{
    const DInt32 L = ctx.L;

    // Step 1-2: Selfridge Method A parameter search: D = 5, -7, 9, -11, 13, -15, ...
    DInt32 chosenD = 0;
    for (DInt32 k = 0; k < 128; k++)
    {
        if (k == 6 && IsPerfectSquare(nBe, nByteLen))
        {
            return false;
        }
        DInt32 absD = 2 * k + 5;
        DInt32 dCandidate = ((k & 1) == 0) ? absD : -absD;
        DInt32 jac = JacobiSmallSigned(dCandidate, nBe, nByteLen);
        if (jac == -1)
        {
            chosenD = dCandidate;
            break;
        }
        if (jac == 0)
        {
            // gcd(|D|, n) > 1: composite unless n == |D| (possible only for tiny 1-limb primes like 5, 7, 11, 13)
            if (L == 1 && ctx.m[0] == (DUInt64)absD) continue;
            return false;
        }
    }
    if (chosenD == 0) return false;

    // Convert D mod n into Montgomery domain: dModN = (chosenD >= 0) ? chosenD : (n - |chosenD|)
    DUInt64 dLimbs[MAX_LIMBS];
    DMemZero(dLimbs, (DSizeT)L * sizeof(DUInt64));
    if (chosenD > 0)
    {
        dLimbs[0] = (DUInt64)chosenD;
        // Handle tiny n <= chosenD (e.g. n = 5, chosenD = 9 -> 9 mod 5 = 4)
        if (L == 1 && dLimbs[0] >= ctx.m[0]) dLimbs[0] %= ctx.m[0];
    }
    else
    {
        DUInt64 absU = (DUInt64)(-chosenD);
        if (L == 1 && absU >= ctx.m[0]) absU %= ctx.m[0];
        if (absU == 0ULL) return false;
        DUInt64 bw = absU;
        for (DInt32 i = 0; i < L; i++)
            dLimbs[i] = DECCConstTime::SubBorrowU64(ctx.m[i], 0ULL, bw, &bw);
    }

    DUInt64 dM[MAX_LIMBS];
    MontMulLimbsCT(ctx, dLimbs, ctx.r2ModM, dM);

    // Decompose n + 1 = 2^s * u with u odd (since n is odd, n + 1 >= 4 is even; Note: if n == 2^(64L) - 1,
    // n + 1 = 2^(64L) so u = 1, s = 64*L!).
    DUInt64 np1[MAX_LIMBS];
    DUInt64 carry = 1ULL;
    for (DInt32 i = 0; i < L; i++)
        np1[i] = DECCConstTime::AddCarryU64(ctx.m[i], 0ULL, carry, &carry);

    DInt32 s = 0;
    DUInt64 uLimbs[MAX_LIMBS];
    DInt32 msbU = 0;
    if (carry != 0ULL)
    {
        // Exact Mersenne-aligned n = 2^(64*L) - 1 -> n + 1 = 2^(64*L), so s = 64*L, u = 1
        DMemZero(uLimbs, (DSizeT)L * sizeof(DUInt64));
        uLimbs[0] = 1ULL;
        s = 64 * L;
        msbU = 0;
    }
    else
    {
        for (DInt32 i = 0; i < L; i++)
            uLimbs[i] = np1[i];
        while ((uLimbs[0] & 1ULL) == 0ULL)
        {
            for (DInt32 i = 0; i < L - 1; i++)
                uLimbs[i] = (uLimbs[i] >> 1) | (uLimbs[i + 1] << 63);
            uLimbs[L - 1] >>= 1;
            s++;
        }
        msbU = 64 * L - 1;
        while (msbU > 0 && ((uLimbs[msbU >> 6] >> (msbU & 63)) & 1ULL) == 0ULL)
            msbU--;
    }

    // Initialize k = 1: U_1 = 1 (rModM), V_1 = 1 (rModM) in Montgomery domain!
    // Notice linear operations (+ and /2 mod n) commute with Montgomery representation (X * R mod n)!
    DUInt64 U[MAX_LIMBS];
    DUInt64 V[MAX_LIMBS];
    for (DInt32 i = 0; i < L; i++)
    {
        U[i] = ctx.rModM[i];
        V[i] = ctx.rModM[i];
    }

    DUInt64 U2[MAX_LIMBS], V2[MAX_LIMBS], DU2[MAX_LIMBS], nextU[MAX_LIMBS], nextV[MAX_LIMBS];
    DUInt64 stepU[MAX_LIMBS], stepV[MAX_LIMBS], DmulU[MAX_LIMBS];

    for (DInt32 bit = msbU - 1; bit >= 0; bit--)
    {
        // Doubling: U_{2k} = U_k * V_k; V_{2k} = (V_k^2 + D * U_k^2) / 2 mod n
        MontMulLimbsCT(ctx, U, V, nextU);
        MontMulLimbsCT(ctx, U, U, U2);
        MontMulLimbsCT(ctx, V, V, V2);
        MontMulLimbsCT(ctx, dM, U2, DU2);
        ModAddLimbsCT(V2, DU2, ctx.m, L, nextV);
        ModHalfLimbsCT(nextV, ctx.m, L, nextV);

        // Step +1: U_{2k+1} = (U_{2k} + V_{2k}) / 2; V_{2k+1} = (D * U_{2k} + V_{2k}) / 2
        ModAddLimbsCT(nextU, nextV, ctx.m, L, stepU);
        ModHalfLimbsCT(stepU, ctx.m, L, stepU);

        MontMulLimbsCT(ctx, dM, nextU, DmulU);
        ModAddLimbsCT(DmulU, nextV, ctx.m, L, stepV);
        ModHalfLimbsCT(stepV, ctx.m, L, stepV);

        DByte b = (DByte)((uLimbs[bit >> 6] >> (bit & 63)) & 1ULL);
        DECCConstTime::CMov_U64_Array(b, U, stepU, nextU, L);
        DECCConstTime::CMov_U64_Array(b, V, stepV, nextV, L);
    }

    // Strong Lucas condition: U_u == 0 OR V_{2^r * u} == 0 for some 0 <= r < s
    DByte passed = (DByte)(LimbsIsZeroCT(U, L) | LimbsIsZeroCT(V, L));
    for (DInt32 r = 1; r < s; r++)
    {
        MontMulLimbsCT(ctx, U, V, nextU);
        MontMulLimbsCT(ctx, U, U, U2);
        MontMulLimbsCT(ctx, V, V, V2);
        MontMulLimbsCT(ctx, dM, U2, DU2);
        ModAddLimbsCT(V2, DU2, ctx.m, L, nextV);
        ModHalfLimbsCT(nextV, ctx.m, L, V);
        for (DInt32 i = 0; i < L; i++)
            U[i] = nextU[i];
        passed |= LimbsIsZeroCT(V, L);
    }

    DSecureZero(dLimbs, (DSizeT)L * sizeof(DUInt64));
    DSecureZero(dM, (DSizeT)L * sizeof(DUInt64));
    DSecureZero(np1, (DSizeT)L * sizeof(DUInt64));
    DSecureZero(uLimbs, (DSizeT)L * sizeof(DUInt64));
    DSecureZero(U, (DSizeT)L * sizeof(DUInt64));
    DSecureZero(V, (DSizeT)L * sizeof(DUInt64));
    DSecureZero(U2, (DSizeT)L * sizeof(DUInt64));
    DSecureZero(V2, (DSizeT)L * sizeof(DUInt64));
    DSecureZero(DU2, (DSizeT)L * sizeof(DUInt64));
    DSecureZero(nextU, (DSizeT)L * sizeof(DUInt64));
    DSecureZero(nextV, (DSizeT)L * sizeof(DUInt64));
    DSecureZero(stepU, (DSizeT)L * sizeof(DUInt64));
    DSecureZero(stepV, (DSizeT)L * sizeof(DUInt64));
    DSecureZero(DmulU, (DSizeT)L * sizeof(DUInt64));
    return passed != 0;
}

// Full Baillie-PSW + `rounds` unbiased MR test on canonical big-endian bytes (top byte non-zero).
static DBool IsProbablePrimeBytesInternal(const DByte* nBe, DInt32 byteLen, DInt32 rounds, DBool skipSmallTrial)
{
    while (byteLen > 0 && *nBe == 0)
    {
        nBe++;
        byteLen--;
    }
    if (byteLen <= 0 || byteLen > 1024 || rounds <= 0) return false;
    if (rounds > 1000) rounds = 1000;

    // Fast exact 64-bit path
    if (byteLen <= 8)
    {
        DUInt64 val = 0;
        for (DInt32 i = 0; i < byteLen; i++)
            val = (val << 8) | (DUInt64)nBe[i];
        return IsPrimeU64(val);
    }

    // Even > 2 is composite
    if ((nBe[byteLen - 1] & 1u) == 0u) return false;

    if (!skipSmallTrial)
    {
        for (DInt32 i = 0; i < N_ODD_PRIMES; i++)
        {
            if (ModBytesSmall(nBe, byteLen, kOddPrimes.p[i]) == 0u) return false;
        }
    }

    MontCtx ctx;
    if (!MontInit(ctx, nBe, byteLen))
    {
        DSecureZero(&ctx, sizeof(ctx));
        return false;
    }
    const DInt32 L = ctx.L;

    // Decompose n - 1 = 2^r * d with d odd
    DUInt64 dLimbs[MAX_LIMBS];
    for (DInt32 i = 0; i < L; i++)
        dLimbs[i] = ctx.m[i];
    dLimbs[0] &= ~1ULL;  // m is odd -> m - 1 clears bit 0

    DInt32 r = 0;
    while ((dLimbs[0] & 1ULL) == 0ULL)
    {
        for (DInt32 i = 0; i < L - 1; i++)
            dLimbs[i] = (dLimbs[i] >> 1) | (dLimbs[i + 1] << 63);
        dLimbs[L - 1] >>= 1;
        r++;
    }
    DInt32 dBits = 64 * L;
    while (dBits > 1 && ((dLimbs[(dBits - 1) >> 6] >> ((dBits - 1) & 63)) & 1ULL) == 0ULL)
        dBits--;

    // Mandatory base-2 Miller-Rabin round (first half of Baillie-PSW, catches ~99.999% of composites immediately!)
    DUInt64 twoLimbs[MAX_LIMBS];
    DMemZero(twoLimbs, (DSizeT)L * sizeof(DUInt64));
    twoLimbs[0] = 2ULL;
    if (!MillerRabinRoundCT(ctx, dLimbs, dBits, r, twoLimbs))
    {
        DSecureZero(dLimbs, (DSizeT)L * sizeof(DUInt64));
        DSecureZero(&ctx, sizeof(ctx));
        return false;
    }

    // Additional `rounds` unbiased random witnesses a in [2, n - 2]
    DUInt64 aLimbs[MAX_LIMBS];
    for (DInt32 rndIdx = 0; rndIdx < rounds; rndIdx++)
    {
        if (!DrawUnbiasedWitnessLimbs(ctx, byteLen, aLimbs) || !MillerRabinRoundCT(ctx, dLimbs, dBits, r, aLimbs))
        {
            DSecureZero(aLimbs, (DSizeT)L * sizeof(DUInt64));
            DSecureZero(dLimbs, (DSizeT)L * sizeof(DUInt64));
            DSecureZero(&ctx, sizeof(ctx));
            return false;
        }
    }
    DSecureZero(aLimbs, (DSizeT)L * sizeof(DUInt64));

    // Second half of FIPS 186-5 Baillie-PSW: Strong Lucas Probable Prime Test
    if (!StrongLucasCore(ctx, nBe, byteLen))
    {
        DSecureZero(dLimbs, (DSizeT)L * sizeof(DUInt64));
        DSecureZero(&ctx, sizeof(ctx));
        return false;
    }

    // Cross-check Fermat witness 2^(n-1) == 1 mod n via DBigNumHD::ModPowFixed_CT (constant-time fixed-width check)
    DByte expNm1[1024];
    DByte fermatOut[1024];
    DByte expectedOne[1024];
    static const DByte kBase2[1] = { 2 };
    DMemCopy(expNm1, (DSizeT)byteLen, nBe, (DSizeT)byteLen);
    expNm1[byteLen - 1] &= 0xFEu;
    DMemZero(expectedOne, (DSizeT)byteLen);
    expectedOne[byteLen - 1] = 1u;

    DBool fermatOk =
        DBigNumHD::ModPowFixed_CT(kBase2, 1u, expNm1, (DUInt32)byteLen, nBe, (DUInt32)byteLen, fermatOut) &&
        DSecureCompare::Equal(fermatOut, expectedOne, byteLen);

    DSecureZero(expNm1, (DSizeT)byteLen);
    DSecureZero(fermatOut, (DSizeT)byteLen);
    DSecureZero(dLimbs, (DSizeT)L * sizeof(DUInt64));
    DSecureZero(&ctx, sizeof(ctx));
    return fermatOk;
}

// Incremental prime candidate generator (topTwoBits = false -> top 1 bit; true -> top 2 bits + RSA e check).
static DBool GeneratePrimeBytesCore(DInt32 bitLen, DInt32 rounds, DBool topTwoBits, DUInt32 rsaExp, DByte* outBytes)
{
    if (outBytes == NULL || bitLen < 8 || bitLen > 8192 || rounds < 1) return false;
    if (rounds > 1000) rounds = 1000;

    const DInt32 byteLen = (bitLen + 7) / 8;
    const DInt32 effRounds = (rounds < RecommendedRounds(bitLen)) ? RecommendedRounds(bitLen) : rounds;
    const DInt32 maxAttempts = (bitLen > 256) ? (32 * bitLen) : 8192;

    const DInt32 topBit = (bitLen - 1) % 8;  // 0..7 in buf[0]
    const DByte clearMask = (topBit == 7) ? 0xFFu : (DByte)((1u << (topBit + 1)) - 1u);
    const DByte top1Mask = (DByte)(1u << topBit);

    DByte buf[1024];
    DUInt16 rem[N_ODD_PRIMES];

    DInt32 attempt = 0;
    while (attempt < maxAttempts)
    {
        if (!DCSPRNG::GetBytes(buf, byteLen))
        {
            DSecureZero(buf, sizeof(buf));
            DSecureZero(rem, sizeof(rem));
            DSecureZero(outBytes, (DSizeT)byteLen);
            return false;
        }

        buf[0] &= clearMask;
        buf[0] |= top1Mask;
        if (topTwoBits)
        {
            if (topBit >= 1)
                buf[0] |= (DByte)(1u << (topBit - 1));
            else
                buf[1] |= 0x80u;  // bit_len >= 8 and topBit == 0 implies byteLen >= 2
        }
        buf[byteLen - 1] |= 0x01u;

        // Small bit_len <= 64: use exact 64-bit fast path directly
        if (byteLen <= 8)
        {
            DUInt64 cand64 = 0;
            for (DInt32 i = 0; i < byteLen; i++)
                cand64 = (cand64 << 8) | (DUInt64)buf[i];
            attempt++;
            if (rsaExp > 2u && ((cand64 - 1ULL) % (DUInt64)rsaExp) == 0ULL) continue;
            if (IsPrimeU64(cand64))
            {
                LimbsToBytesBE(&cand64, 1, outBytes, byteLen);
                DSecureZero(&cand64, sizeof(cand64));
                DSecureZero(buf, sizeof(buf));
                DSecureZero(rem, sizeof(rem));
                return true;
            }
            continue;
        }

        // Initialize incremental remainder table rem[i] = base mod prime[i] once per random draw
        for (DInt32 i = 0; i < N_ODD_PRIMES; i++)
        {
            rem[i] = (DUInt16)ModBytesSmall(buf, byteLen, kOddPrimes.p[i]);
        }
        DUInt32 remE = (rsaExp > 2u) ? ModBytesSmall(buf, byteLen, rsaExp) : 0u;

        // Walk up to 2048 odd steps (+2 each) in L1 cache before drawing a fresh random base
        const DInt32 maxSteps = 2048;
        for (DInt32 step = 0; step < maxSteps && attempt < maxAttempts; step++, attempt++)
        {
            DBool composite = false;
            for (DInt32 i = 0; i < N_ODD_PRIMES; i++)
            {
                if (rem[i] == 0u)
                {
                    composite = true;
                    break;
                }
            }
            if (!composite && rsaExp > 2u && remE == 1u)
            {
                composite = true;  // gcd(p - 1, rsaExp) != 1
            }

            if (!composite)
            {
                if (IsProbablePrimeBytesInternal(buf, byteLen, effRounds, /*skipSmallTrial=*/true))
                {
                    DMemCopy(outBytes, (DSizeT)byteLen, buf, (DSizeT)byteLen);
                    DSecureZero(buf, sizeof(buf));
                    DSecureZero(rem, sizeof(rem));
                    return true;
                }
            }

            // Increment candidate buf by +2 (big-endian); break to fresh CSPRNG draw if MSB would overflow bit_len
            DUInt32 carry = 2u;
            for (DInt32 k = byteLen - 1; k >= 0 && carry != 0u; k--)
            {
                DUInt32 s = (DUInt32)buf[k] + carry;
                buf[k] = (DByte)(s & 0xFFu);
                carry = s >> 8;
            }
            if (carry != 0u || (buf[0] & ~clearMask) != 0u)
            {
                break;
            }

            // Update remainder table in place: rem[i] = (rem[i] + 2) % prime[i]
            for (DInt32 i = 0; i < N_ODD_PRIMES; i++)
            {
                DUInt32 p = kOddPrimes.p[i];
                DUInt32 rNext = (DUInt32)rem[i] + 2u;
                if (rNext >= p) rNext -= p;
                rem[i] = (DUInt16)rNext;
            }
            if (rsaExp > 2u)
            {
                remE += 2u;
                if (remE >= rsaExp) remE -= rsaExp;
            }
        }
    }

    DSecureZero(buf, sizeof(buf));
    DSecureZero(rem, sizeof(rem));
    DSecureZero(outBytes, (DSizeT)byteLen);
    return false;
}

}  // namespace

DBool DPrimeGen::IsProbablePrime(const DBigNumHD& n, DInt32 rounds)
{
    if (n.IsNull() || n.GetSign() < 0 || n.GetDataLength() <= 0 || n.GetIntData() == NULL || rounds <= 0)
    {
        return false;
    }
    return IsProbablePrimeBytesInternal(n.GetIntData(), n.GetDataLength(), rounds, /*skipSmallTrial=*/false);
}

DBool DPrimeGen::IsProbablePrime(DBigNumHD& n, DInt32 rounds)
{
    return IsProbablePrime((const DBigNumHD&)n, rounds);
}

DBool DPrimeGen::IsStrongLucasProbablePrime(const DBigNumHD& n)
{
    if (n.IsNull() || n.GetSign() < 0 || n.GetDataLength() <= 0 || n.GetIntData() == NULL) return false;
    const DByte* nBe = n.GetIntData();
    DInt32 byteLen = n.GetDataLength();
    while (byteLen > 0 && *nBe == 0)
    {
        nBe++;
        byteLen--;
    }
    if (byteLen <= 0 || byteLen > 1024) return false;
    if (byteLen == 1 && nBe[0] < 2u) return false;
    if (byteLen == 1 && (nBe[0] == 2u || nBe[0] == 3u)) return true;
    if ((nBe[byteLen - 1] & 1u) == 0u) return false;

    MontCtx ctx;
    if (!MontInit(ctx, nBe, byteLen))
    {
        DSecureZero(&ctx, sizeof(ctx));
        return false;
    }
    DBool ok = StrongLucasCore(ctx, nBe, byteLen);
    DSecureZero(&ctx, sizeof(ctx));
    return ok;
}

DBool DPrimeGen::IsBailliePSWPrime(const DBigNumHD& n)
{
    if (n.IsNull() || n.GetSign() < 0 || n.GetDataLength() <= 0 || n.GetIntData() == NULL) return false;
    DInt32 bitLen = n.GetDataLength() * 8;
    return IsProbablePrime(n, RecommendedRounds(bitLen));
}

DBool DPrimeGen::GenerateProbablePrime(DInt32 bit_len, DInt32 rounds, DBigNumHD& out)
{
    if (bit_len < 8 || bit_len > 8192 || rounds < 1)
    {
        out.Set(0);
        return false;
    }
    const DInt32 byteLen = (bit_len + 7) / 8;
    DByte buf[1024];
    if (!GeneratePrimeBytesCore(bit_len, rounds, /*topTwoBits=*/false, 0u, buf))
    {
        DSecureZero(buf, sizeof(buf));
        out.Set(0);
        return false;
    }
    DBool loaded = out.Load(buf, (DUInt32)byteLen);
    DSecureZero(buf, sizeof(buf));
    if (!loaded)
    {
        out.Set(0);
        return false;
    }
    return true;
}

DBool DPrimeGen::GenerateProbablePrime(DInt32 bit_len, DInt32 rounds, DBuffer& outBuf)
{
    outBuf.SecureWipe();
    if (bit_len < 8 || bit_len > 8192 || rounds < 1) return false;

    const DInt32 byteLen = (bit_len + 7) / 8;
    DBuffer tmp((DUInt32)byteLen, false);
    if (tmp.GetSize() != (DUInt32)byteLen) return false;
    if (!GeneratePrimeBytesCore(bit_len, rounds, /*topTwoBits=*/false, 0u, tmp.GetBuf()))
    {
        tmp.SecureWipe();
        return false;
    }
    outBuf = (DBuffer&&)tmp;
    return true;
}

DBuffer DPrimeGen::GenerateProbablePrimeBuffer(DInt32 bit_len, DInt32 rounds)
{
    DBuffer b;
    if (!GenerateProbablePrime(bit_len, rounds, b))
    {
        b.SecureWipe();
        return DBuffer();
    }
    return b;
}

DBool DPrimeGen::GeneratePrime(DInt32 bit_len, DByte* out)
{
    if (out == NULL || bit_len < 8 || bit_len > 8192) return false;
    return GeneratePrimeBytesCore(bit_len, RecommendedRounds(bit_len), /*topTwoBits=*/false, 0u, out);
}

DBuffer DPrimeGen::GeneratePrime(DInt32 bit_len)
{
    if (bit_len < 8 || bit_len > 8192) return DBuffer();
    return GenerateProbablePrimeBuffer(bit_len, RecommendedRounds(bit_len));
}

DBool DPrimeGen::GenerateRSAPrime(DInt32 bit_len, DByte* out)
{
    if (out == NULL || bit_len < 8 || bit_len > 8192) return false;
    return GeneratePrimeBytesCore(bit_len, RecommendedRounds(bit_len), /*topTwoBits=*/true, 65537u, out);
}

DBuffer DPrimeGen::GenerateRSAPrime(DInt32 bit_len)
{
    if (bit_len < 8 || bit_len > 8192) return DBuffer();
    const DInt32 byteLen = (bit_len + 7) / 8;
    DBuffer out((DUInt32)byteLen, false);
    if (out.GetSize() != (DUInt32)byteLen) return DBuffer();
    if (!GenerateRSAPrime(bit_len, out.GetBuf()))
    {
        out.SecureWipe();
        return DBuffer();
    }
    return out;
}

DBool DPrimeGen::GenerateRSAPrime(DInt32 bit_len, DBigNumHD& out, DUInt32 pubExp)
{
    if (bit_len < 8 || bit_len > 8192 || (pubExp > 0u && (pubExp < 3u || (pubExp & 1u) == 0u)))
    {
        out.Set(0);
        return false;
    }
    const DInt32 byteLen = (bit_len + 7) / 8;
    DByte buf[1024];
    if (!GeneratePrimeBytesCore(bit_len, RecommendedRounds(bit_len), /*topTwoBits=*/true, pubExp, buf))
    {
        DSecureZero(buf, sizeof(buf));
        out.Set(0);
        return false;
    }
    DBool ok = out.Load(buf, (DUInt32)byteLen);
    DSecureZero(buf, sizeof(buf));
    if (!ok)
    {
        out.Set(0);
        return false;
    }
    return true;
}
