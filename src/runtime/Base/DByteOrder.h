//
//  DByteOrder.h
//
//  Created by BTCWit Contributors on 09/02/2026 for Dream.
//  Copyright 2026. All rights reserved.
//
//  字节序门面: 从字节流按大端/小端读写 16/24/32/48/64 位整数与 IEEE-754 浮点, 以及寄存器字节序翻转。
//  全部 constexpr / inline / noexcept, 不依赖目标机字节序、不做非对齐访问 UB。
//  有符号值请在调用处显式转换; 24 / 48 位 Store 时超出宽度的高位比特丢掉。
//
#pragma once
#include "DConfig.h"
#include "DTypes.h"

#if defined(BUILD_FOR_WINDOWS) && defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#pragma intrinsic(_byteswap_ushort, _byteswap_ulong, _byteswap_uint64)
#endif

class DByteOrder
{
public:
    // ---- 寄存器字节翻转原语 ----
    static constexpr inline DUInt16 Swap16(DUInt16 v) noexcept
    {
#if defined(__GNUC__) || defined(__clang__)
        return __builtin_bswap16(v);
#elif defined(_MSC_VER)
        if (!__builtin_is_constant_evaluated()) return _byteswap_ushort(v);
        return (DUInt16)((v << 8) | (v >> 8));
#else
        return (DUInt16)((v << 8) | (v >> 8));
#endif
    }
    static constexpr inline DUInt32 Swap32(DUInt32 v) noexcept
    {
#if defined(__GNUC__) || defined(__clang__)
        return __builtin_bswap32(v);
#elif defined(_MSC_VER)
        if (!__builtin_is_constant_evaluated()) return _byteswap_ulong(v);
        return ((v & 0x000000FFu) << 24) | ((v & 0x0000FF00u) << 8) | ((v & 0x00FF0000u) >> 8) |
               ((v & 0xFF000000u) >> 24);
#else
        return ((v & 0x000000FFu) << 24) | ((v & 0x0000FF00u) << 8) | ((v & 0x00FF0000u) >> 8) |
               ((v & 0xFF000000u) >> 24);
#endif
    }
    static constexpr inline DUInt64 Swap64(DUInt64 v) noexcept
    {
#if defined(__GNUC__) || defined(__clang__)
        return __builtin_bswap64(v);
#elif defined(_MSC_VER)
        if (!__builtin_is_constant_evaluated()) return _byteswap_uint64(v);
        return ((DUInt64)Swap32((DUInt32)v) << 32) | (DUInt64)Swap32((DUInt32)(v >> 32));
#else
        return ((DUInt64)Swap32((DUInt32)v) << 32) | (DUInt64)Swap32((DUInt32)(v >> 32));
#endif
    }

    // ---- 主机序 <-> 大端 / 小端 ----
    static constexpr inline DUInt16 HostToBE16(DUInt16 v) noexcept
    {
#if defined(D_BIG_ENDIAN)
        return v;
#else
        return Swap16(v);
#endif
    }
    static constexpr inline DUInt32 HostToBE32(DUInt32 v) noexcept
    {
#if defined(D_BIG_ENDIAN)
        return v;
#else
        return Swap32(v);
#endif
    }
    static constexpr inline DUInt64 HostToBE64(DUInt64 v) noexcept
    {
#if defined(D_BIG_ENDIAN)
        return v;
#else
        return Swap64(v);
#endif
    }
    static constexpr inline DUInt16 BEToHost16(DUInt16 v) noexcept
    {
        return HostToBE16(v);
    }
    static constexpr inline DUInt32 BEToHost32(DUInt32 v) noexcept
    {
        return HostToBE32(v);
    }
    static constexpr inline DUInt64 BEToHost64(DUInt64 v) noexcept
    {
        return HostToBE64(v);
    }

    static constexpr inline DUInt16 HostToLE16(DUInt16 v) noexcept
    {
#if defined(D_BIG_ENDIAN)
        return Swap16(v);
#else
        return v;
#endif
    }
    static constexpr inline DUInt32 HostToLE32(DUInt32 v) noexcept
    {
#if defined(D_BIG_ENDIAN)
        return Swap32(v);
#else
        return v;
#endif
    }
    static constexpr inline DUInt64 HostToLE64(DUInt64 v) noexcept
    {
#if defined(D_BIG_ENDIAN)
        return Swap64(v);
#else
        return v;
#endif
    }
    static constexpr inline DUInt16 LEToHost16(DUInt16 v) noexcept
    {
        return HostToLE16(v);
    }
    static constexpr inline DUInt32 LEToHost32(DUInt32 v) noexcept
    {
        return HostToLE32(v);
    }
    static constexpr inline DUInt64 LEToHost64(DUInt64 v) noexcept
    {
        return HostToLE64(v);
    }

    // ---- 大端 (网络序) ----
    static constexpr inline DUInt16 LoadBE16(const DByte* p) noexcept
    {
        return (DUInt16)(((DUInt16)p[0] << 8) | (DUInt16)p[1]);
    }
    static constexpr inline DUInt32 LoadBE32(const DByte* p) noexcept
    {
        return ((DUInt32)p[0] << 24) | ((DUInt32)p[1] << 16) | ((DUInt32)p[2] << 8) | (DUInt32)p[3];
    }
    static constexpr inline DUInt64 LoadBE64(const DByte* p) noexcept
    {
        return ((DUInt64)LoadBE32(p) << 32) | (DUInt64)LoadBE32(p + 4);
    }
    static constexpr inline DVoid StoreBE16(DByte* p, DUInt16 v) noexcept
    {
        p[0] = (DByte)(v >> 8);
        p[1] = (DByte)v;
    }
    static constexpr inline DVoid StoreBE32(DByte* p, DUInt32 v) noexcept
    {
        p[0] = (DByte)(v >> 24);
        p[1] = (DByte)(v >> 16);
        p[2] = (DByte)(v >> 8);
        p[3] = (DByte)v;
    }
    static constexpr inline DVoid StoreBE64(DByte* p, DUInt64 v) noexcept
    {
        StoreBE32(p, (DUInt32)(v >> 32));
        StoreBE32(p + 4, (DUInt32)v);
    }
    static constexpr inline DUInt32 LoadBE24(const DByte* p) noexcept
    {
        return ((DUInt32)p[0] << 16) | ((DUInt32)p[1] << 8) | (DUInt32)p[2];
    }
    static constexpr inline DVoid StoreBE24(DByte* p, DUInt32 v) noexcept
    {
        p[0] = (DByte)(v >> 16);
        p[1] = (DByte)(v >> 8);
        p[2] = (DByte)v;
    }
    static constexpr inline DUInt64 LoadBE48(const DByte* p) noexcept
    {
        return ((DUInt64)LoadBE16(p) << 32) | (DUInt64)LoadBE32(p + 2);
    }
    static constexpr inline DVoid StoreBE48(DByte* p, DUInt64 v) noexcept
    {
        StoreBE16(p, (DUInt16)(v >> 32));
        StoreBE32(p + 2, (DUInt32)v);
    }

    // ---- 小端 ----
    static constexpr inline DUInt16 LoadLE16(const DByte* p) noexcept
    {
        return (DUInt16)((DUInt16)p[0] | ((DUInt16)p[1] << 8));
    }
    static constexpr inline DUInt32 LoadLE32(const DByte* p) noexcept
    {
        return (DUInt32)p[0] | ((DUInt32)p[1] << 8) | ((DUInt32)p[2] << 16) | ((DUInt32)p[3] << 24);
    }
    static constexpr inline DUInt64 LoadLE64(const DByte* p) noexcept
    {
        return (DUInt64)LoadLE32(p) | ((DUInt64)LoadLE32(p + 4) << 32);
    }
    static constexpr inline DVoid StoreLE16(DByte* p, DUInt16 v) noexcept
    {
        p[0] = (DByte)v;
        p[1] = (DByte)(v >> 8);
    }
    static constexpr inline DVoid StoreLE32(DByte* p, DUInt32 v) noexcept
    {
        p[0] = (DByte)v;
        p[1] = (DByte)(v >> 8);
        p[2] = (DByte)(v >> 16);
        p[3] = (DByte)(v >> 24);
    }
    static constexpr inline DVoid StoreLE64(DByte* p, DUInt64 v) noexcept
    {
        StoreLE32(p, (DUInt32)v);
        StoreLE32(p + 4, (DUInt32)(v >> 32));
    }
    static constexpr inline DUInt32 LoadLE24(const DByte* p) noexcept
    {
        return (DUInt32)p[0] | ((DUInt32)p[1] << 8) | ((DUInt32)p[2] << 16);
    }
    static constexpr inline DVoid StoreLE24(DByte* p, DUInt32 v) noexcept
    {
        p[0] = (DByte)v;
        p[1] = (DByte)(v >> 8);
        p[2] = (DByte)(v >> 16);
    }
    static constexpr inline DUInt64 LoadLE48(const DByte* p) noexcept
    {
        return (DUInt64)LoadLE32(p) | ((DUInt64)LoadLE16(p + 4) << 32);
    }
    static constexpr inline DVoid StoreLE48(DByte* p, DUInt64 v) noexcept
    {
        StoreLE32(p, (DUInt32)v);
        StoreLE16(p + 4, (DUInt16)(v >> 32));
    }

    // ---- IEEE-754 浮点大端 / 小端读写 (零 UB 位重解释) ----
    static constexpr inline DFloat LoadBEFloat(const DByte* p) noexcept
    {
        return __builtin_bit_cast(DFloat, LoadBE32(p));
    }
    static constexpr inline DVoid StoreBEFloat(DByte* p, DFloat v) noexcept
    {
        StoreBE32(p, __builtin_bit_cast(DUInt32, v));
    }
    static constexpr inline DDouble LoadBEDouble(const DByte* p) noexcept
    {
        return __builtin_bit_cast(DDouble, LoadBE64(p));
    }
    static constexpr inline DVoid StoreBEDouble(DByte* p, DDouble v) noexcept
    {
        StoreBE64(p, __builtin_bit_cast(DUInt64, v));
    }
    static constexpr inline DFloat LoadLEFloat(const DByte* p) noexcept
    {
        return __builtin_bit_cast(DFloat, LoadLE32(p));
    }
    static constexpr inline DVoid StoreLEFloat(DByte* p, DFloat v) noexcept
    {
        StoreLE32(p, __builtin_bit_cast(DUInt32, v));
    }
    static constexpr inline DDouble LoadLEDouble(const DByte* p) noexcept
    {
        return __builtin_bit_cast(DDouble, LoadLE64(p));
    }
    static constexpr inline DVoid StoreLEDouble(DByte* p, DDouble v) noexcept
    {
        StoreLE64(p, __builtin_bit_cast(DUInt64, v));
    }

    D_DISALLOW_ALL_DEFAULT(DByteOrder)
};
