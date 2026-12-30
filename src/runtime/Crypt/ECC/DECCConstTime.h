//
//  DECCConstTime.h
//
//  Constant-time primitives & 64x64->128 limb arithmetic for ECC / RSA / BigNum.
//  所有条件掩码均内置编译器不透明值屏障 (Value Barrier), 防止 -O2/-O3/LTO 合成秘密相关分支。
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

#if defined(D_CC_MSVC) && (defined(D_ARCH_X64) || defined(D_ARCH_ARM64))
#include <intrin.h>
#endif

class DAPI DECCConstTime
{
public:
    // 编译器不透明值屏障: 阻断优化器对掩码值域的静态分析。
    static DUInt32 ValueBarrier_U32(DUInt32 v) noexcept;
    static DUInt64 ValueBarrier_U64(DUInt64 v) noexcept;

    // 常数时间相等 / 小于判定 (返回 1 或 0).
    static DByte CtEq_U32(DUInt32 a, DUInt32 b) noexcept;
    static DByte CtEq_U64(DUInt64 a, DUInt64 b) noexcept;
    static DByte CtLt_U32(DUInt32 a, DUInt32 b) noexcept;
    static DByte CtLt_U64(DUInt64 a, DUInt64 b) noexcept;

    // 32-bit / 64-bit cmov: 返回 cond ? a : b. Cond 任何非零都视为 true.
    static DUInt32 CMov_U32(DByte cond, DUInt32 a, DUInt32 b) noexcept;
    static DUInt64 CMov_U64(DByte cond, DUInt64 a, DUInt64 b) noexcept;

    // 数组级 cmov: out[i] = cond ? a[i] : b[i] for i in [0, n).
    static DVoid CMov_U32_Array(DByte cond, DUInt32* out, const DUInt32* a, const DUInt32* b, DInt32 n) noexcept;
    static DVoid CMov_U64_Array(DByte cond, DUInt64* out, const DUInt64* a, const DUInt64* b, DInt32 n) noexcept;
    static DVoid CMov_Bytes(DByte cond, DByte* out, const DByte* a, const DByte* b, DInt32 n) noexcept;

    // 条件 swap: 若 cond != 0 则交换 a[] 和 b[]. 用 XOR-trick + value-barrier mask, 无分支, 自别名安全.
    static DVoid CSwap_U32_Array(DByte cond, DUInt32* a, DUInt32* b, DInt32 n) noexcept;
    static DVoid CSwap_U64_Array(DByte cond, DUInt64* a, DUInt64* b, DInt32 n) noexcept;

    // 4-bit (16-row) / 5-bit (32-row) 全表扫描常数时间查表 (内部对 idx 做 0x0F / 0x1F 掩码防护).
    static DVoid TableLookup4_Bytes(const DByte* table_flat, DInt32 n, DByte idx, DByte* out) noexcept;
    static DVoid TableLookup4_U32(const DUInt32* table_flat, DInt32 n, DByte idx, DUInt32* out) noexcept;
    static DVoid TableLookup5_U32(const DUInt32* table_flat, DInt32 n, DByte idx, DUInt32* out) noexcept;
    static DVoid TableLookup4_U64(const DUInt64* table_flat, DInt32 n, DByte idx, DUInt64* out) noexcept;
    static DVoid TableLookup5_U64(const DUInt64* table_flat, DInt32 n, DByte idx, DUInt64* out) noexcept;

    // 跨平台零 CRT 依赖的常数时间 64x64 -> 128 位无符号乘法及进位/借位加减辅助 (x64/ARM64 单指令, x86 32-bit 安全拆分).
    static D_FORCE_INLINE DUInt64 MulU64x64(DUInt64 a, DUInt64 b, DUInt64* outHi) noexcept
    {
#if defined(__SIZEOF_INT128__)
        __extension__ unsigned __int128 p = (unsigned __int128)a * (unsigned __int128)b;
        *outHi = (DUInt64)(p >> 64);
        return (DUInt64)p;
#elif defined(D_CC_MSVC) && defined(D_ARCH_X64)
        return _umul128(a, b, outHi);
#elif defined(D_CC_MSVC) && defined(D_ARCH_ARM64)
        *outHi = __umulh(a, b);
        return a * b;
#else
        const DUInt64 aLo = (DUInt32)a;
        const DUInt64 aHi = a >> 32;
        const DUInt64 bLo = (DUInt32)b;
        const DUInt64 bHi = b >> 32;
        const DUInt64 p0 = aLo * bLo;
        const DUInt64 p1 = aLo * bHi;
        const DUInt64 p2 = aHi * bLo;
        const DUInt64 p3 = aHi * bHi;
        const DUInt64 mid = (p0 >> 32) + (DUInt32)p1 + (DUInt32)p2;
        *outHi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
        return (mid << 32) | (DUInt32)p0;
#endif
    }

    static D_FORCE_INLINE DUInt64 AddCarryU64(DUInt64 a, DUInt64 b, DUInt64 carryIn, DUInt64* carryOut) noexcept
    {
#if defined(__SIZEOF_INT128__)
        __extension__ unsigned __int128 s = (unsigned __int128)a + (unsigned __int128)b + (unsigned __int128)carryIn;
        *carryOut = (DUInt64)(s >> 64);
        return (DUInt64)s;
#else
        const DUInt64 s1 = a + b;
        const DUInt64 c1 = (s1 < a) ? 1ULL : 0ULL;
        const DUInt64 s2 = s1 + carryIn;
        const DUInt64 c2 = (s2 < s1) ? 1ULL : 0ULL;
        *carryOut = c1 + c2;
        return s2;
#endif
    }

    static D_FORCE_INLINE DUInt64 SubBorrowU64(DUInt64 a, DUInt64 b, DUInt64 borrowIn, DUInt64* borrowOut) noexcept
    {
#if defined(__SIZEOF_INT128__)
        __extension__ unsigned __int128 d = (unsigned __int128)a - (unsigned __int128)b - (unsigned __int128)borrowIn;
        *borrowOut = (DUInt64)(d >> 127) & 1ULL;
        return (DUInt64)d;
#else
        const DUInt64 d1 = a - b;
        const DUInt64 bw1 = (a < b) ? 1ULL : 0ULL;
        const DUInt64 d2 = d1 - borrowIn;
        const DUInt64 bw2 = (d1 < borrowIn) ? 1ULL : 0ULL;
        *borrowOut = bw1 | bw2;
        return d2;
#endif
    }
};
