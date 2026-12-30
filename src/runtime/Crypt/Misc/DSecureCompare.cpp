//
//  DSecureCompare.cpp
//
//  Constant-time byte comparison, selection, wipe, and buffer aliasing primitives.
//

#include "DSecureCompare.h"
#include "Base/DByteOrder.h"
#include "Base/DStdLib.h"

#if defined(D_CC_MSVC)
D_NO_INLINE static DUInt64 _MsvcValueBarrier64(DUInt64 v) noexcept
{
    volatile DUInt64 slot = v;
    return slot;
}
#endif

DUInt32 DSecureCompare::ValueBarrierU32(DUInt32 v) noexcept
{
#if defined(D_CC_CLANG) || defined(D_CC_GCC)
    __asm__ __volatile__("" : "+r"(v) : :);
    return v;
#else
    return (DUInt32)_MsvcValueBarrier64((DUInt64)v);
#endif
}

DUInt64 DSecureCompare::ValueBarrierU64(DUInt64 v) noexcept
{
#if defined(D_CC_CLANG) || defined(D_CC_GCC)
    __asm__ __volatile__("" : "+r"(v) : :);
    return v;
#else
    return _MsvcValueBarrier64(v);
#endif
}

DByte DSecureCompare::ValueBarrierByte(DByte v) noexcept
{
    return (DByte)(ValueBarrierU32((DUInt32)v) & 0xFFu);
}

DBool DSecureCompare::EqualSpan(const DVoid* a, const DVoid* b, DSizeT n) noexcept
{
    if (n == 0) return true;
    if (a == NULL || b == NULL) return false;
    const DByte* pa = (const DByte*)a;
    const DByte* pb = (const DByte*)b;
    DUInt64 acc64 = 0;
    DSizeT i = 0;
    while (n - i >= 8)
    {
        acc64 |= DByteOrder::LoadLE64(pa + i) ^ DByteOrder::LoadLE64(pb + i);
        i += 8;
    }
    DUInt32 acc8 = (DUInt32)((acc64 >> 32) | (acc64 & 0xFFFFFFFFULL));
    acc8 = (acc8 >> 16) | (acc8 & 0xFFFFu);
    acc8 = (acc8 >> 8) | (acc8 & 0xFFu);
    for (; i < n; i++)
    {
        acc8 |= (DUInt32)(pa[i] ^ pb[i]);
    }
    acc8 = ValueBarrierU32(acc8);
    // acc8 == 0 -> ((0 - 1) >> 8) & 1 == 1; acc8 in [1..255] -> 0.
    return (((acc8 - 1u) >> 8) & 1u) != 0;
}

DBool DSecureCompare::Equal(const DByte* a, const DByte* b, DInt32 n) noexcept
{
    if (n < 0 || (n > 0 && (a == NULL || b == NULL))) return false;
    return EqualSpan((const DVoid*)a, (const DVoid*)b, (DSizeT)n);
}

DBool DSecureCompare::EqualVarLen(const DByte* a, DInt32 aLen, const DByte* b, DInt32 bLen) noexcept
{
    if (aLen < 0 || bLen < 0) return false;
    if ((aLen > 0 && a == NULL) || (bLen > 0 && b == NULL)) return false;
    DUInt32 diff = (DUInt32)aLen ^ (DUInt32)bLen;
    static const DByte kDummy = 0;
    const DByte* pa = (aLen > 0) ? a : &kDummy;
    const DUInt32 uALen = (DUInt32)aLen;
    for (DInt32 i = 0; i < bLen; i++)
    {
        // inRange = 1 when (DUInt32)i < uALen, else 0 (constant-time borrow)
        const DUInt32 inRange = (((DUInt32)i - uALen) >> 31) & 1u;
        const DUInt32 idxMask = ValueBarrierU32(0u - inRange);
        const DSizeT safeIdx = (DSizeT)((DUInt32)i & idxMask);
        const DByte ai = (DByte)(pa[safeIdx] & (DByte)idxMask);
        diff |= (DUInt32)(ai ^ b[i]);
    }
    diff = ValueBarrierU32(diff);
    return (diff == 0u);
}

DByte DSecureCompare::Mask(DByte cond) noexcept
{
    DUInt32 u = (DUInt32)cond;
    DUInt32 bit = ((u | (0u - u)) >> 31) & 1u;
    return (DByte)(ValueBarrierU32(0u - bit) & 0xFFu);
}

DByte DSecureCompare::Select(DByte cond, DByte a, DByte b) noexcept
{
    const DByte m = Mask(cond);
    const DByte mn = ValueBarrierByte((DByte)~m);
    return (DByte)((a & m) | (b & mn));
}

DVoid DSecureCompare::SelectBytes(DByte cond, const DByte* a, const DByte* b, DByte* out, DInt32 n) noexcept
{
    if (out == NULL || n <= 0) return;
    if (a == NULL || b == NULL)
    {
        DSecureZero(out, (DSizeT)n);
        return;
    }
    const DUInt32 bit = (((DUInt32)cond | (0u - (DUInt32)cond)) >> 31) & 1u;
    const DUInt64 m64 = ValueBarrierU64(0ULL - (DUInt64)bit);
    const DUInt64 mn64 = ValueBarrierU64(~m64);
    DInt32 i = 0;
    while (n - i >= 8)
    {
        const DUInt64 va = DByteOrder::LoadLE64(a + i);
        const DUInt64 vb = DByteOrder::LoadLE64(b + i);
        DByteOrder::StoreLE64(out + i, (va & m64) | (vb & mn64));
        i += 8;
    }
    const DByte m8 = (DByte)(m64 & 0xFFu);
    const DByte mn8 = (DByte)(mn64 & 0xFFu);
    for (; i < n; i++)
    {
        out[i] = (DByte)((a[i] & m8) | (b[i] & mn8));
    }
}

DVoid DSecureCompare::CSwapBytes(DByte cond, DByte* a, DByte* b, DInt32 n) noexcept
{
    if (a == NULL || b == NULL || n <= 0) return;
    const DUInt32 bit = (((DUInt32)cond | (0u - (DUInt32)cond)) >> 31) & 1u;
    const DUInt64 m64 = ValueBarrierU64(0ULL - (DUInt64)bit);
    DInt32 i = 0;
    while (n - i >= 8)
    {
        const DUInt64 va = DByteOrder::LoadLE64(a + i);
        const DUInt64 vb = DByteOrder::LoadLE64(b + i);
        const DUInt64 t = m64 & (va ^ vb);
        DByteOrder::StoreLE64(a + i, va ^ t);
        DByteOrder::StoreLE64(b + i, vb ^ t);
        i += 8;
    }
    const DByte m8 = (DByte)(m64 & 0xFFu);
    for (; i < n; i++)
    {
        const DByte t = (DByte)(m8 & (a[i] ^ b[i]));
        a[i] = (DByte)(a[i] ^ t);
        b[i] = (DByte)(b[i] ^ t);
    }
}

DVoid DSecureCompare::Zero(DVoid* p, DSizeT n) noexcept
{
    DSecureZero(p, n);
}

DByte DSecureCompare::LessThan(const DByte* a, const DByte* b, DInt32 n) noexcept
{
    if (n <= 0 || a == NULL || b == NULL) return 0;
    DUInt32 borrow = 0;
    for (DInt32 i = n - 1; i >= 0; i--)
    {
        const DUInt32 ai = (DUInt32)a[i];
        const DUInt32 bi = (DUInt32)b[i];
        const DUInt32 d = ai - bi - borrow;
        borrow = ValueBarrierU32((d >> 8) & 1u);
    }
    return (DByte)borrow;
}

DByte DSecureCompare::IsZeroSpan(const DVoid* a, DSizeT n) noexcept
{
    if (n == 0) return 1;
    if (a == NULL) return 0;
    const DByte* pa = (const DByte*)a;
    DUInt64 acc64 = 0;
    DSizeT i = 0;
    while (n - i >= 8)
    {
        acc64 |= DByteOrder::LoadLE64(pa + i);
        i += 8;
    }
    DUInt32 acc8 = (DUInt32)((acc64 >> 32) | (acc64 & 0xFFFFFFFFULL));
    acc8 = (acc8 >> 16) | (acc8 & 0xFFFFu);
    acc8 = (acc8 >> 8) | (acc8 & 0xFFu);
    for (; i < n; i++)
    {
        acc8 |= (DUInt32)pa[i];
    }
    acc8 = ValueBarrierU32(acc8);
    return (DByte)(((acc8 - 1u) >> 8) & 1u);
}

DByte DSecureCompare::IsZero(const DByte* a, DInt32 n) noexcept
{
    if (n < 0 || (n > 0 && a == NULL)) return 0;
    return IsZeroSpan((const DVoid*)a, (DSizeT)n);
}

DByte DSecureCompare::GreaterThan(const DByte* a, const DByte* b, DInt32 n) noexcept
{
    return LessThan(b, a, n);
}

DByte DSecureCompare::GreaterOrEqual(const DByte* a, const DByte* b, DInt32 n) noexcept
{
    if (n <= 0 || a == NULL || b == NULL) return 0;
    return (DByte)(LessThan(a, b, n) ^ 1u);
}

DByte DSecureCompare::LessOrEqual(const DByte* a, const DByte* b, DInt32 n) noexcept
{
    if (n <= 0 || a == NULL || b == NULL) return 0;
    return (DByte)(LessThan(b, a, n) ^ 1u);
}

DBool DSecureCompare::BuffersOverlap(const DVoid* a, DSizeT aLen, const DVoid* b, DSizeT bLen) noexcept
{
    if (a == NULL || b == NULL || aLen == 0 || bLen == 0) return false;
    const DUIntPtr ua = (DUIntPtr)a;
    const DUIntPtr ub = (DUIntPtr)b;
    // ua < ub + bLen && ub < ua + aLen (用无回绕比较: 若 ua <= ub 则检查 ub - ua < aLen)
    if (ua <= ub) return (ub - ua) < (DUIntPtr)aLen;
    return (ua - ub) < (DUIntPtr)bLen;
}

DBool DSecureCompare::BuffersPartialOverlap(const DVoid* out, const DVoid* in, DSizeT len) noexcept
{
    if (out == in || out == NULL || in == NULL || len == 0) return false;
    return BuffersOverlap(out, len, in, len);
}
