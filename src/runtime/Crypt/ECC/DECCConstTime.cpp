//
//  DECCConstTime.cpp
//
//  Constant-time primitives with compiler value barriers.
//

#include "DECCConstTime.h"
#include "Base/DByteOrder.h"
#include "Base/DStdLib.h"

#if defined(D_CC_MSVC)
D_NO_INLINE static DUInt64 _DECCValueBarrier64(DUInt64 v) noexcept
{
    volatile DUInt64 slot = v;
    return slot;
}
#endif

DUInt32 DECCConstTime::ValueBarrier_U32(DUInt32 v) noexcept
{
#if defined(D_CC_CLANG) || defined(D_CC_GCC)
    __asm__ __volatile__("" : "+r"(v) : :);
    return v;
#else
    return (DUInt32)_DECCValueBarrier64((DUInt64)v);
#endif
}

DUInt64 DECCConstTime::ValueBarrier_U64(DUInt64 v) noexcept
{
#if defined(D_CC_CLANG) || defined(D_CC_GCC)
    __asm__ __volatile__("" : "+r"(v) : :);
    return v;
#else
    return _DECCValueBarrier64(v);
#endif
}

static D_FORCE_INLINE DUInt32 mask_u32(DByte cond) noexcept
{
    const DUInt32 c = (DUInt32)cond;
    const DUInt32 m = ((c | (0u - c)) >> 31) & 1u;
    return DECCConstTime::ValueBarrier_U32(0u - m);
}

static D_FORCE_INLINE DUInt64 mask_u64(DByte cond) noexcept
{
    const DUInt64 c = (DUInt64)cond;
    const DUInt64 m = ((c | (0ULL - c)) >> 63) & 1ULL;
    return DECCConstTime::ValueBarrier_U64(0ULL - m);
}

DByte DECCConstTime::CtEq_U32(DUInt32 a, DUInt32 b) noexcept
{
    const DUInt32 d = a ^ b;
    const DUInt32 nz = ((d | (0u - d)) >> 31) & 1u;
    return (DByte)(ValueBarrier_U32(nz ^ 1u) & 1u);
}

DByte DECCConstTime::CtEq_U64(DUInt64 a, DUInt64 b) noexcept
{
    const DUInt64 d = a ^ b;
    const DUInt64 nz = ((d | (0ULL - d)) >> 63) & 1ULL;
    return (DByte)(ValueBarrier_U64(nz ^ 1ULL) & 1u);
}

DByte DECCConstTime::CtLt_U32(DUInt32 a, DUInt32 b) noexcept
{
    // Hacker's Delight 无符号借位公式: (~a & b) | ((~a | b) & (a - b)) 的最高位
    const DUInt32 borrow = ((~a & b) | ((~a | b) & (a - b))) >> 31;
    return (DByte)(ValueBarrier_U32(borrow) & 1u);
}

DByte DECCConstTime::CtLt_U64(DUInt64 a, DUInt64 b) noexcept
{
    const DUInt64 borrow = ((~a & b) | ((~a | b) & (a - b))) >> 63;
    return (DByte)(ValueBarrier_U64(borrow) & 1u);
}

DUInt32 DECCConstTime::CMov_U32(DByte cond, DUInt32 a, DUInt32 b) noexcept
{
    const DUInt32 m = mask_u32(cond);
    const DUInt32 nm = ValueBarrier_U32(~m);
    return (a & m) | (b & nm);
}

DUInt64 DECCConstTime::CMov_U64(DByte cond, DUInt64 a, DUInt64 b) noexcept
{
    const DUInt64 m = mask_u64(cond);
    const DUInt64 nm = ValueBarrier_U64(~m);
    return (a & m) | (b & nm);
}

DVoid DECCConstTime::CMov_U32_Array(DByte cond, DUInt32* out, const DUInt32* a, const DUInt32* b, DInt32 n) noexcept
{
    if (out == NULL || n <= 0) return;
    if (a == NULL || b == NULL)
    {
        DSecureZero(out, (DSizeT)n * sizeof(DUInt32));
        return;
    }
    const DUInt32 m = mask_u32(cond);
    const DUInt32 nm = ValueBarrier_U32(~m);
    for (DInt32 i = 0; i < n; i++)
    {
        out[i] = (a[i] & m) | (b[i] & nm);
    }
}

DVoid DECCConstTime::CMov_U64_Array(DByte cond, DUInt64* out, const DUInt64* a, const DUInt64* b, DInt32 n) noexcept
{
    if (out == NULL || n <= 0) return;
    if (a == NULL || b == NULL)
    {
        DSecureZero(out, (DSizeT)n * sizeof(DUInt64));
        return;
    }
    const DUInt64 m = mask_u64(cond);
    const DUInt64 nm = ValueBarrier_U64(~m);
    for (DInt32 i = 0; i < n; i++)
    {
        out[i] = (a[i] & m) | (b[i] & nm);
    }
}

DVoid DECCConstTime::CMov_Bytes(DByte cond, DByte* out, const DByte* a, const DByte* b, DInt32 n) noexcept
{
    if (out == NULL || n <= 0) return;
    if (a == NULL || b == NULL)
    {
        DSecureZero(out, (DSizeT)n);
        return;
    }
    const DUInt64 m64 = mask_u64(cond);
    const DUInt64 nm64 = ValueBarrier_U64(~m64);
    DInt32 i = 0;
    while (n - i >= 8)
    {
        const DUInt64 va = DByteOrder::LoadLE64(a + i);
        const DUInt64 vb = DByteOrder::LoadLE64(b + i);
        DByteOrder::StoreLE64(out + i, (va & m64) | (vb & nm64));
        i += 8;
    }
    const DByte m8 = (DByte)(m64 & 0xFFu);
    const DByte nm8 = (DByte)(nm64 & 0xFFu);
    for (; i < n; i++)
    {
        out[i] = (DByte)((a[i] & m8) | (b[i] & nm8));
    }
}

DVoid DECCConstTime::CSwap_U32_Array(DByte cond, DUInt32* a, DUInt32* b, DInt32 n) noexcept
{
    if (a == NULL || b == NULL || n <= 0) return;
    const DUInt32 m = mask_u32(cond);
    for (DInt32 i = 0; i < n; i++)
    {
        const DUInt32 t = m & (a[i] ^ b[i]);
        a[i] ^= t;
        b[i] ^= t;
    }
}

DVoid DECCConstTime::CSwap_U64_Array(DByte cond, DUInt64* a, DUInt64* b, DInt32 n) noexcept
{
    if (a == NULL || b == NULL || n <= 0) return;
    const DUInt64 m = mask_u64(cond);
    for (DInt32 i = 0; i < n; i++)
    {
        const DUInt64 t = m & (a[i] ^ b[i]);
        a[i] ^= t;
        b[i] ^= t;
    }
}

DVoid DECCConstTime::TableLookup4_Bytes(const DByte* table_flat, DInt32 n, DByte idx, DByte* out) noexcept
{
    if (out == NULL || n <= 0) return;
    DStdLib::memset(out, 0, (DSizeT)n);
    if (table_flat == NULL) return;
    idx = (DByte)(idx & 0x0Fu);
    for (DByte k = 0; k < 16; k++)
    {
        const DUInt64 m64 = mask_u64(CtEq_U32((DUInt32)idx, (DUInt32)k));
        const DByte* row = table_flat + (DSizeT)k * (DSizeT)n;
        DInt32 i = 0;
        while (n - i >= 8)
        {
            const DUInt64 vo = DByteOrder::LoadLE64(out + i);
            const DUInt64 vr = DByteOrder::LoadLE64(row + i);
            DByteOrder::StoreLE64(out + i, vo | (vr & m64));
            i += 8;
        }
        const DByte m8 = (DByte)(m64 & 0xFFu);
        for (; i < n; i++)
        {
            out[i] = (DByte)(out[i] | (row[i] & m8));
        }
    }
}

DVoid DECCConstTime::TableLookup4_U32(const DUInt32* table_flat, DInt32 n, DByte idx, DUInt32* out) noexcept
{
    if (out == NULL || n <= 0) return;
    for (DInt32 i = 0; i < n; i++)
        out[i] = 0;
    if (table_flat == NULL) return;
    idx = (DByte)(idx & 0x0Fu);
    for (DByte k = 0; k < 16; k++)
    {
        const DUInt32 m = mask_u32(CtEq_U32((DUInt32)idx, (DUInt32)k));
        const DUInt32* row = table_flat + (DSizeT)k * (DSizeT)n;
        for (DInt32 i = 0; i < n; i++)
        {
            out[i] |= row[i] & m;
        }
    }
}

DVoid DECCConstTime::TableLookup5_U32(const DUInt32* table_flat, DInt32 n, DByte idx, DUInt32* out) noexcept
{
    if (out == NULL || n <= 0) return;
    for (DInt32 i = 0; i < n; i++)
        out[i] = 0;
    if (table_flat == NULL) return;
    idx = (DByte)(idx & 0x1Fu);
    for (DByte k = 0; k < 32; k++)
    {
        const DUInt32 m = mask_u32(CtEq_U32((DUInt32)idx, (DUInt32)k));
        const DUInt32* row = table_flat + (DSizeT)k * (DSizeT)n;
        for (DInt32 i = 0; i < n; i++)
        {
            out[i] |= row[i] & m;
        }
    }
}

DVoid DECCConstTime::TableLookup4_U64(const DUInt64* table_flat, DInt32 n, DByte idx, DUInt64* out) noexcept
{
    if (out == NULL || n <= 0) return;
    for (DInt32 i = 0; i < n; i++)
        out[i] = 0;
    if (table_flat == NULL) return;
    idx = (DByte)(idx & 0x0Fu);
    for (DByte k = 0; k < 16; k++)
    {
        const DUInt64 m = mask_u64(CtEq_U32((DUInt32)idx, (DUInt32)k));
        const DUInt64* row = table_flat + (DSizeT)k * (DSizeT)n;
        for (DInt32 i = 0; i < n; i++)
        {
            out[i] |= row[i] & m;
        }
    }
}

DVoid DECCConstTime::TableLookup5_U64(const DUInt64* table_flat, DInt32 n, DByte idx, DUInt64* out) noexcept
{
    if (out == NULL || n <= 0) return;
    for (DInt32 i = 0; i < n; i++)
        out[i] = 0;
    if (table_flat == NULL) return;
    idx = (DByte)(idx & 0x1Fu);
    for (DByte k = 0; k < 32; k++)
    {
        const DUInt64 m = mask_u64(CtEq_U32((DUInt32)idx, (DUInt32)k));
        const DUInt64* row = table_flat + (DSizeT)k * (DSizeT)n;
        for (DInt32 i = 0; i < n; i++)
        {
            out[i] |= row[i] & m;
        }
    }
}
