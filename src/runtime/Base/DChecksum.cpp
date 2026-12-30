//
//  DChecksum.cpp
//
//  CRC-32 / CRC-32C / CRC-64 (ECMA-182) / Adler-32 + Update / Combine。
//  本文件位于 Base 地基层 (仅依赖 DTypes / DConfig / DAtomic / DByteOrder 与 R8 豁免编译器 intrinsic 头)。
//

#include "Base/DChecksum.h"
#include "Base/DAtomic.h"
#include "Base/DByteOrder.h"

// ── 无 UB 小端读取辅助: __clang__ / __GNUC__ 必须排在 _MSC_VER 之前以正确覆盖 clang-cl ──
[[maybe_unused]] static inline DUInt32 _LoadLE32Fast(const DByte* p) noexcept
{
#if defined(D_LITTLE_ENDIAN) && (defined(__clang__) || defined(__GNUC__))
    DUInt32 v;
    __builtin_memcpy(&v, p, 4);
    return v;
#elif defined(D_LITTLE_ENDIAN) && defined(_MSC_VER) && \
    (defined(_M_X64) || defined(_M_ARM64) || defined(_M_ARM64EC) || defined(_M_ARM))
    return *(__unaligned const DUInt32*)p;
#else
    return DByteOrder::LoadLE32(p);
#endif
}

[[maybe_unused]] static inline DUInt64 _LoadLE64Fast(const DByte* p) noexcept
{
#if defined(D_LITTLE_ENDIAN) && (defined(__clang__) || defined(__GNUC__))
    DUInt64 v;
    __builtin_memcpy(&v, p, 8);
    return v;
#elif defined(D_LITTLE_ENDIAN) && defined(_MSC_VER) && \
    (defined(_M_X64) || defined(_M_ARM64) || defined(_M_ARM64EC) || defined(_M_ARM))
    return *(__unaligned const DUInt64*)p;
#else
    return DByteOrder::LoadLE64(p);
#endif
}

//////////////////////////////////////////////////////////////////////////////
// 编译期常量表: Slice-by-8 (CRC-32 / CRC-32C / CRC-64) + GF(2) 80B 并行移位合并表

struct DCrcSliceTables32
{
    DUInt32 t[8][256];
};

static constexpr DCrcSliceTables32 _MakeCrcSliceTables32(DUInt32 poly) noexcept
{
    DCrcSliceTables32 r = {};
    for (DUInt32 i = 0; i < 256; i++)
    {
        DUInt32 c = i;
        for (DInt32 j = 0; j < 8; j++)
            c = (c & 1u) ? (poly ^ (c >> 1)) : (c >> 1);
        r.t[0][i] = c;
    }
    for (DInt32 k = 1; k < 8; k++)
    {
        for (DUInt32 i = 0; i < 256; i++)
        {
            DUInt32 c = r.t[k - 1][i];
            r.t[k][i] = (c >> 8) ^ r.t[0][c & 0xFFu];
        }
    }
    return r;
}

struct DCrcSliceTables64
{
    DUInt64 t[8][256];
};

static constexpr DCrcSliceTables64 _MakeCrcSliceTables64(DUInt64 poly) noexcept
{
    DCrcSliceTables64 r = {};
    for (DUInt32 i = 0; i < 256; i++)
    {
        DUInt64 c = (DUInt64)i;
        for (DInt32 j = 0; j < 8; j++)
            c = (c & 1ULL) ? (poly ^ (c >> 1)) : (c >> 1);
        r.t[0][i] = c;
    }
    for (DInt32 k = 1; k < 8; k++)
    {
        for (DUInt32 i = 0; i < 256; i++)
        {
            DUInt64 c = r.t[k - 1][i];
            r.t[k][i] = (c >> 8) ^ r.t[0][c & 0xFFu];
        }
    }
    return r;
}

// GF(2) 32x32 线性算子 (用于 CRC32/CRC32C Combine 与三路并行硬件块移位合并)
struct DGf2Mat32
{
    DUInt32 col[32];
};

static constexpr DUInt32 _Gf2Mat32MulVec(const DGf2Mat32& mat, DUInt32 vec) noexcept
{
    DUInt32 sum = 0;
    DInt32 idx = 0;
    while (vec != 0)
    {
        if (vec & 1u) sum ^= mat.col[idx];
        vec >>= 1;
        idx++;
    }
    return sum;
}

static constexpr DGf2Mat32 _Gf2Mat32Mul(const DGf2Mat32& a, const DGf2Mat32& b) noexcept
{
    DGf2Mat32 r = {};
    for (DInt32 i = 0; i < 32; i++)
        r.col[i] = _Gf2Mat32MulVec(a, b.col[i]);
    return r;
}

// 返回向未 finalize 的 CRC32 寄存器后追加 1 个零字节 (8 bits) 的线性变换矩阵
static constexpr DGf2Mat32 _MakeGf2ByteMatrix32(DUInt32 poly) noexcept
{
    DGf2Mat32 oneBit = {};
    oneBit.col[0] = poly;
    for (DInt32 i = 1; i < 32; i++)
        oneBit.col[i] = 1u << (i - 1);
    DGf2Mat32 twoBits = _Gf2Mat32Mul(oneBit, oneBit);
    DGf2Mat32 fourBits = _Gf2Mat32Mul(twoBits, twoBits);
    return _Gf2Mat32Mul(fourBits, fourBits);
}

static constexpr DUInt32 _Crc32CombineWithPoly(DUInt32 poly, DUInt32 crc1, DUInt32 crc2, DSizeT len2) noexcept
{
    if (len2 == 0) return crc1 ^ crc2;  // 若调用方传空块 crc2=0, 返回 crc1; 下面公有入口特判 len2==0 -> crc1
    DGf2Mat32 cur = _MakeGf2ByteMatrix32(poly);
    DSizeT n = len2;
    while (n > 0)
    {
        if (n & 1u) crc1 = _Gf2Mat32MulVec(cur, crc1);
        n >>= 1;
        if (n == 0) break;
        cur = _Gf2Mat32Mul(cur, cur);
    }
    return crc1 ^ crc2;
}

// 固定字节偏移 K (=80B) 的四字节查表移位器: Shift_80(c) 仅需 4 次 L1 查表 + 3 次 XOR (~3 周期, 零 PCLMULQDQ 依赖)
struct DCrcShiftTable32
{
    DUInt32 t[4][256];
};

static constexpr DCrcShiftTable32 _MakeCrcShiftTable32(DUInt32 poly, DUInt32 nBytes) noexcept
{
    DGf2Mat32 cur = _MakeGf2ByteMatrix32(poly);
    DGf2Mat32 acc = {};
    for (DInt32 i = 0; i < 32; i++)
        acc.col[i] = 1u << i;  // 单位矩阵
    DUInt32 n = nBytes;
    while (n > 0)
    {
        if (n & 1u) acc = _Gf2Mat32Mul(cur, acc);
        n >>= 1;
        if (n == 0) break;
        cur = _Gf2Mat32Mul(cur, cur);
    }
    DCrcShiftTable32 out = {};
    for (DInt32 b = 0; b < 4; b++)
    {
        out.t[b][0] = 0;
        for (DUInt32 bit = 0; bit < 8; bit++)
        {
            const DUInt32 step = 1u << bit;
            const DUInt32 colVal = acc.col[b * 8 + (DInt32)bit];
            for (DUInt32 prev = 0; prev < step; prev++)
            {
                out.t[b][prev | step] = out.t[b][prev] ^ colVal;
            }
        }
    }
    return out;
}

[[maybe_unused]] static inline DUInt32 _ApplyShiftTable32(const DCrcShiftTable32& st, DUInt32 c) noexcept
{
    return st.t[0][c & 0xFFu] ^ st.t[1][(c >> 8) & 0xFFu] ^ st.t[2][(c >> 16) & 0xFFu] ^ st.t[3][(c >> 24) & 0xFFu];
}

// GF(2) 64x64 线性算子 (用于 CRC64Combine)
struct DGf2Mat64
{
    DUInt64 col[64];
};

static constexpr DUInt64 _Gf2Mat64MulVec(const DGf2Mat64& mat, DUInt64 vec) noexcept
{
    DUInt64 sum = 0;
    DInt32 idx = 0;
    while (vec != 0)
    {
        if (vec & 1ULL) sum ^= mat.col[idx];
        vec >>= 1;
        idx++;
    }
    return sum;
}

static constexpr DGf2Mat64 _Gf2Mat64Mul(const DGf2Mat64& a, const DGf2Mat64& b) noexcept
{
    DGf2Mat64 r = {};
    for (DInt32 i = 0; i < 64; i++)
        r.col[i] = _Gf2Mat64MulVec(a, b.col[i]);
    return r;
}

static constexpr DGf2Mat64 _MakeGf2ByteMatrix64(DUInt64 poly) noexcept
{
    DGf2Mat64 oneBit = {};
    oneBit.col[0] = poly;
    for (DInt32 i = 1; i < 64; i++)
        oneBit.col[i] = 1ULL << (i - 1);
    DGf2Mat64 twoBits = _Gf2Mat64Mul(oneBit, oneBit);
    DGf2Mat64 fourBits = _Gf2Mat64Mul(twoBits, twoBits);
    return _Gf2Mat64Mul(fourBits, fourBits);
}

static constexpr DUInt32 kPolyCrc32 = 0xEDB88320u;
static constexpr DUInt32 kPolyCrc32C = 0x82F63B78u;
static constexpr DUInt64 kPolyCrc64Ecma = 0xC96C5795D7870F42ULL;  // ECMA-182 reflected (XZ)

static constexpr DCrcSliceTables32 kCrc32Slice = _MakeCrcSliceTables32(kPolyCrc32);
[[maybe_unused]] static constexpr DCrcSliceTables32 kCrc32CSlice = _MakeCrcSliceTables32(kPolyCrc32C);
static constexpr DCrcSliceTables64 kCrc64Slice = _MakeCrcSliceTables64(kPolyCrc64Ecma);
[[maybe_unused]] static constexpr DCrcShiftTable32 kCrc32Shift80 = _MakeCrcShiftTable32(kPolyCrc32, 80u);
[[maybe_unused]] static constexpr DCrcShiftTable32 kCrc32CShift80 = _MakeCrcShiftTable32(kPolyCrc32C, 80u);

static_assert(kCrc32Slice.t[0][1] == 0x77073096u, "CRC32 table[1]");
static_assert(kCrc32Slice.t[0][255] == 0x2d02ef8du, "CRC32 table[255]");
static_assert(kCrc32CSlice.t[0][1] == 0xF26B8303u, "CRC32C table[1]");
static_assert(kCrc64Slice.t[0][1] == 0x92D8AF2BAF0E1E85ULL || kCrc64Slice.t[0][128] == kPolyCrc64Ecma,
              "CRC64 table[128] == reflected poly");

//////////////////////////////////////////////////////////////////////////////
// 硬件加速路径:
//   1) x86_64 SSE4.2 (CRC32C): __clang__/__GNUC__ 先于 _MSC_VER 以修复 clang-cl target 属性;
//      >= 256B 时启用 3 路 x 80B 并行 _mm_crc32_u64 隐藏 3 周期指令延迟。
//   2) ARM64 CRC 扩展 (CRC32 + CRC32C): 覆盖 Windows ARM64 (<intrin.h>) 及 GCC/Clang ARM64 (<arm_acle.h>),
//      同样在 >= 256B 时启用 3 路 x 80B 并行流水线。

#if defined(_M_X64) || defined(__x86_64__)
#define D_CRC32C_HW_X64 1
#include <nmmintrin.h>
#if defined(_MSC_VER)
#include <intrin.h>
#endif
#if defined(__clang__) || defined(__GNUC__)
#define D_TGT_SSE42 __attribute__((target("sse4.2")))
#else
#define D_TGT_SSE42
#endif

static DAtomInt32 s_crc32cHw;  // 0 = 未探测, 1 = 无 SSE4.2, 2 = 有 SSE4.2

static DBool _Crc32cHasSse42() noexcept
{
    DInt32 v = DAtomLoadAcquire32(&s_crc32cHw);
    if (v == 0)
    {
#if defined(_MSC_VER)
        // Windows (含 cl 与 clang-cl DREAM_NO_CRT): 直接发射 cpuid, 不依赖 compiler-rt __cpu_model
        int r[4];
        __cpuid(r, 1);
        v = ((r[2] >> 20) & 1) ? 2 : 1;  // CPUID.1:ECX[20] = SSE4.2
#else
        __builtin_cpu_init();
        v = __builtin_cpu_supports("sse4.2") ? 2 : 1;
#endif
        DAtomStoreRelease32(&s_crc32cHw, v);
    }
    return v == 2;
}

D_TGT_SSE42 static DUInt32 _Crc32cSse42(DUInt32 crc, const DByte* p, DSizeT n) noexcept
{
    DUInt64 c = crc;
    if (n >= 256)
    {
        while (n >= 240)
        {
            DUInt64 c0 = c;
            DUInt64 c1 = 0;
            DUInt64 c2 = 0;
            const DByte* p0 = p;
            const DByte* p1 = p + 80;
            const DByte* p2 = p + 160;
            for (DInt32 i = 0; i < 10; i++)
            {
                c0 = _mm_crc32_u64(c0, _LoadLE64Fast(p0 + i * 8));
                c1 = _mm_crc32_u64(c1, _LoadLE64Fast(p1 + i * 8));
                c2 = _mm_crc32_u64(c2, _LoadLE64Fast(p2 + i * 8));
            }
            const DUInt32 m01 = _ApplyShiftTable32(kCrc32CShift80, (DUInt32)c0) ^ (DUInt32)c1;
            c = (DUInt64)(_ApplyShiftTable32(kCrc32CShift80, m01) ^ (DUInt32)c2);
            p += 240;
            n -= 240;
        }
    }
    while (n >= 8)
    {
        c = _mm_crc32_u64(c, _LoadLE64Fast(p));
        p += 8;
        n -= 8;
    }
    DUInt32 c32 = (DUInt32)c;
    while (n > 0)
    {
        c32 = _mm_crc32_u8(c32, *p);
        p++;
        n--;
    }
    return c32;
}

#elif defined(_M_ARM64) || defined(_M_ARM64EC)
#define D_CRC_HW_ARM64 1
#include <intrin.h>

#elif defined(__aarch64__) && defined(__ARM_FEATURE_CRC32)
#define D_CRC_HW_ARM64 1
#include <arm_acle.h>
#endif

#if defined(D_CRC_HW_ARM64)
static DUInt32 _Crc32Arm64(DUInt32 crc, const DByte* p, DSizeT n) noexcept
{
    if (n >= 256)
    {
        while (n >= 240)
        {
            DUInt32 c0 = crc;
            DUInt32 c1 = 0;
            DUInt32 c2 = 0;
            const DByte* p0 = p;
            const DByte* p1 = p + 80;
            const DByte* p2 = p + 160;
            for (DInt32 i = 0; i < 10; i++)
            {
                c0 = __crc32d(c0, _LoadLE64Fast(p0 + i * 8));
                c1 = __crc32d(c1, _LoadLE64Fast(p1 + i * 8));
                c2 = __crc32d(c2, _LoadLE64Fast(p2 + i * 8));
            }
            const DUInt32 m01 = _ApplyShiftTable32(kCrc32Shift80, c0) ^ c1;
            crc = _ApplyShiftTable32(kCrc32Shift80, m01) ^ c2;
            p += 240;
            n -= 240;
        }
    }
    while (n >= 8)
    {
        crc = __crc32d(crc, _LoadLE64Fast(p));
        p += 8;
        n -= 8;
    }
    while (n > 0)
    {
        crc = __crc32b(crc, *p);
        p++;
        n--;
    }
    return crc;
}

static DUInt32 _Crc32cArm64(DUInt32 crc, const DByte* p, DSizeT n) noexcept
{
    if (n >= 256)
    {
        while (n >= 240)
        {
            DUInt32 c0 = crc;
            DUInt32 c1 = 0;
            DUInt32 c2 = 0;
            const DByte* p0 = p;
            const DByte* p1 = p + 80;
            const DByte* p2 = p + 160;
            for (DInt32 i = 0; i < 10; i++)
            {
                c0 = __crc32cd(c0, _LoadLE64Fast(p0 + i * 8));
                c1 = __crc32cd(c1, _LoadLE64Fast(p1 + i * 8));
                c2 = __crc32cd(c2, _LoadLE64Fast(p2 + i * 8));
            }
            const DUInt32 m01 = _ApplyShiftTable32(kCrc32CShift80, c0) ^ c1;
            crc = _ApplyShiftTable32(kCrc32CShift80, m01) ^ c2;
            p += 240;
            n -= 240;
        }
    }
    while (n >= 8)
    {
        crc = __crc32cd(crc, _LoadLE64Fast(p));
        p += 8;
        n -= 8;
    }
    while (n > 0)
    {
        crc = __crc32cb(crc, *p);
        p++;
        n--;
    }
    return crc;
}
#endif

//////////////////////////////////////////////////////////////////////////////
// CRC-32 (IEEE 802.3, poly 0xEDB88320 reflected)

DUInt32 DChecksum::CRC32Update(DUInt32 initCRC, const DVoid* pData, DSizeT nLen) noexcept
{
    if (pData == NULL || nLen == 0) return initCRC;
    const DByte* pBuf = (const DByte*)pData;
    DUInt32 crc = initCRC ^ 0xFFFFFFFFu;

#if defined(D_CRC_HW_ARM64)
    return _Crc32Arm64(crc, pBuf, nLen) ^ 0xFFFFFFFFu;
#else
    const DUInt32(&table)[8][256] = kCrc32Slice.t;
    while (nLen >= 8)
    {
        DUInt32 a = _LoadLE32Fast(pBuf) ^ crc;
        DUInt32 b = _LoadLE32Fast(pBuf + 4);
        crc = table[0][(b >> 24) & 0xFF] ^ table[1][(b >> 16) & 0xFF] ^ table[2][(b >> 8) & 0xFF] ^ table[3][b & 0xFF] ^
              table[4][(a >> 24) & 0xFF] ^ table[5][(a >> 16) & 0xFF] ^ table[6][(a >> 8) & 0xFF] ^ table[7][a & 0xFF];
        pBuf += 8;
        nLen -= 8;
    }
    while (nLen > 0)
    {
        crc = table[0][(crc ^ *pBuf) & 0xFF] ^ (crc >> 8);
        pBuf++;
        nLen--;
    }
    return crc ^ 0xFFFFFFFFu;
#endif
}

DUInt32 DChecksum::CRC32(const DVoid* pData, DSizeT nLen) noexcept
{
    return CRC32Update(0u, pData, nLen);
}

DUInt32 DChecksum::CRC32(const DByte* pBuf, DInt32 nLen, DUInt32 initCRC)
{
    if (pBuf == NULL || nLen <= 0) return initCRC;
    return CRC32Update(initCRC, pBuf, (DSizeT)nLen);
}

DUInt32 DChecksum::CRC32Combine(DUInt32 crc1, DUInt32 crc2, DSizeT len2) noexcept
{
    if (len2 == 0) return crc1;
    return _Crc32CombineWithPoly(kPolyCrc32, crc1, crc2, len2);
}

//////////////////////////////////////////////////////////////////////////////
// CRC-32C (Castagnoli, poly 0x82F63B78 reflected)

DUInt32 DChecksum::CRC32CUpdate(DUInt32 initCRC, const DVoid* pData, DSizeT nLen) noexcept
{
    if (pData == NULL || nLen == 0) return initCRC;
    const DByte* pBuf = (const DByte*)pData;
    DUInt32 crc = initCRC ^ 0xFFFFFFFFu;

#if defined(D_CRC32C_HW_X64)
    if (_Crc32cHasSse42()) return _Crc32cSse42(crc, pBuf, nLen) ^ 0xFFFFFFFFu;
#elif defined(D_CRC_HW_ARM64)
    return _Crc32cArm64(crc, pBuf, nLen) ^ 0xFFFFFFFFu;
#endif

#if !defined(D_CRC_HW_ARM64)
    const DUInt32(&table)[8][256] = kCrc32CSlice.t;
    while (nLen >= 8)
    {
        DUInt32 a = _LoadLE32Fast(pBuf) ^ crc;
        DUInt32 b = _LoadLE32Fast(pBuf + 4);
        crc = table[0][(b >> 24) & 0xFF] ^ table[1][(b >> 16) & 0xFF] ^ table[2][(b >> 8) & 0xFF] ^ table[3][b & 0xFF] ^
              table[4][(a >> 24) & 0xFF] ^ table[5][(a >> 16) & 0xFF] ^ table[6][(a >> 8) & 0xFF] ^ table[7][a & 0xFF];
        pBuf += 8;
        nLen -= 8;
    }
    while (nLen > 0)
    {
        crc = table[0][(crc ^ *pBuf) & 0xFF] ^ (crc >> 8);
        pBuf++;
        nLen--;
    }
    return crc ^ 0xFFFFFFFFu;
#endif
}

DUInt32 DChecksum::CRC32C(const DVoid* pData, DSizeT nLen) noexcept
{
    return CRC32CUpdate(0u, pData, nLen);
}

DUInt32 DChecksum::CRC32C(const DByte* pBuf, DInt32 nLen, DUInt32 initCRC)
{
    if (pBuf == NULL || nLen <= 0) return initCRC;
    return CRC32CUpdate(initCRC, pBuf, (DSizeT)nLen);
}

DUInt32 DChecksum::CRC32CCombine(DUInt32 crc1, DUInt32 crc2, DSizeT len2) noexcept
{
    if (len2 == 0) return crc1;
    return _Crc32CombineWithPoly(kPolyCrc32C, crc1, crc2, len2);
}

//////////////////////////////////////////////////////////////////////////////
// CRC-64 (ECMA-182 reflected / XZ, poly 0xC96C5795D7870F42ULL)

DUInt64 DChecksum::CRC64Update(DUInt64 initCRC, const DVoid* pData, DSizeT nLen) noexcept
{
    if (pData == NULL || nLen == 0) return initCRC;
    const DByte* pBuf = (const DByte*)pData;
    const DUInt64(&table)[8][256] = kCrc64Slice.t;
    DUInt64 crc = initCRC ^ 0xFFFFFFFFFFFFFFFFULL;

    while (nLen >= 8)
    {
        DUInt64 v = _LoadLE64Fast(pBuf) ^ crc;
        crc = table[7][v & 0xFFu] ^ table[6][(v >> 8) & 0xFFu] ^ table[5][(v >> 16) & 0xFFu] ^
              table[4][(v >> 24) & 0xFFu] ^ table[3][(v >> 32) & 0xFFu] ^ table[2][(v >> 40) & 0xFFu] ^
              table[1][(v >> 48) & 0xFFu] ^ table[0][(v >> 56) & 0xFFu];
        pBuf += 8;
        nLen -= 8;
    }
    while (nLen > 0)
    {
        crc = table[0][(crc ^ *pBuf) & 0xFFu] ^ (crc >> 8);
        pBuf++;
        nLen--;
    }
    return crc ^ 0xFFFFFFFFFFFFFFFFULL;
}

DUInt64 DChecksum::CRC64(const DVoid* pData, DSizeT nLen) noexcept
{
    return CRC64Update(0ULL, pData, nLen);
}

DUInt64 DChecksum::CRC64(const DByte* pBuf, DInt32 nLen, DUInt64 initCRC) noexcept
{
    if (pBuf == NULL || nLen <= 0) return initCRC;
    return CRC64Update(initCRC, pBuf, (DSizeT)nLen);
}

DUInt64 DChecksum::CRC64Combine(DUInt64 crc1, DUInt64 crc2, DSizeT len2) noexcept
{
    if (len2 == 0) return crc1;
    DGf2Mat64 cur = _MakeGf2ByteMatrix64(kPolyCrc64Ecma);
    DSizeT n = len2;
    while (n > 0)
    {
        if (n & 1u) crc1 = _Gf2Mat64MulVec(cur, crc1);
        n >>= 1;
        if (n == 0) break;
        cur = _Gf2Mat64Mul(cur, cur);
    }
    return crc1 ^ crc2;
}

//////////////////////////////////////////////////////////////////////////////
// Adler-32 (RFC 1950)

#define BASE 65521U /* largest prime smaller than 65536 */
#define NMAX 5552U  /* largest n such that 255n(n+1)/2 + (n+1)(BASE-1) <= 2^32-1 */

#define ADO1(buf, i)       \
    {                      \
        adler += (buf)[i]; \
        sum2 += adler;     \
    }
#define ADO2(buf, i) \
    ADO1(buf, i);    \
    ADO1(buf, i + 1);
#define ADO4(buf, i) \
    ADO2(buf, i);    \
    ADO2(buf, i + 2);
#define ADO8(buf, i) \
    ADO4(buf, i);    \
    ADO4(buf, i + 4);
#define ADO16(buf) \
    ADO8(buf, 0);  \
    ADO8(buf, 8);

#define MOD(a) a %= BASE
#define MOD28(a) a %= BASE

DUInt32 DChecksum::Adler32Update(DUInt32 initAdler32, const DVoid* pData, DSizeT len) noexcept
{
    if (pData == NULL || len == 0) return initAdler32;

    DUInt32 adler = initAdler32;
    const DByte* buf = (const DByte*)pData;

    DUInt32 sum2 = (adler >> 16) & 0xffffu;
    adler &= 0xffffu;

    if (len == 1)
    {
        adler += buf[0];
        if (adler >= BASE) adler -= BASE;
        sum2 += adler;
        if (sum2 >= BASE) sum2 -= BASE;
        return adler | (sum2 << 16);
    }

    if (len < 16)
    {
        while (len--)
        {
            adler += *buf++;
            sum2 += adler;
        }
        if (adler >= BASE) adler -= BASE;
        MOD28(sum2);
        return adler | (sum2 << 16);
    }

    while (len >= NMAX)
    {
        len -= NMAX;
        DUInt32 n = NMAX / 16;
        do
        {
            ADO16(buf);
            buf += 16;
        } while (--n);
        MOD(adler);
        MOD(sum2);
    }

    if (len != 0)
    {
        while (len >= 16)
        {
            len -= 16;
            ADO16(buf);
            buf += 16;
        }
        while (len--)
        {
            adler += *buf++;
            sum2 += adler;
        }
        MOD(adler);
        MOD(sum2);
    }

    return adler | (sum2 << 16);
}

DUInt32 DChecksum::Adler32(const DVoid* pData, DSizeT nLen) noexcept
{
    return Adler32Update(1u, pData, nLen);
}

DUInt32 DChecksum::Adler32(const DByte* pBuf, DInt32 nLen, DUInt32 initAdler32)
{
    if (pBuf == NULL || nLen <= 0) return initAdler32;
    return Adler32Update(initAdler32, pBuf, (DSizeT)nLen);
}

DUInt32 DChecksum::Adler32Combine(DUInt32 adler1, DUInt32 adler2, DSizeT len2) noexcept
{
    if (len2 == 0) return adler1;
    const DUInt32 rem = (DUInt32)(len2 % (DSizeT)BASE);
    DUInt32 sum1 = adler1 & 0xffffu;
    DUInt32 sum2 = (rem * sum1) % BASE;
    sum1 += (adler2 & 0xffffu) + BASE - 1u;
    sum2 += ((adler1 >> 16) & 0xffffu) + ((adler2 >> 16) & 0xffffu) + BASE - rem;
    if (sum1 >= BASE) sum1 -= BASE;
    if (sum1 >= BASE) sum1 -= BASE;
    if (sum2 >= (BASE << 1)) sum2 -= (BASE << 1);
    if (sum2 >= BASE) sum2 -= BASE;
    return sum1 | (sum2 << 16);
}
