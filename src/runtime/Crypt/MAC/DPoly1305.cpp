//
//  DPoly1305.cpp
//
//  Poly1305 MAC (RFC 8439 §2.5):
//    - 64 位架构 (D_ARCH_X64 / D_ARCH_ARM64): 3×44-bit limb + DECCConstTime::MulU64x64 128 位累加
//    - 32 位架构 (D_ARCH_X86 等): 5×26-bit limb 标量回退
//    - x86 AVX2: 大块自动调度 DPoly1305AVX2::Blocks4Span 4-way 并行计算
//

#include "DPoly1305.h"
#include "DPoly1305AVX2.h"
#include "Base/DStdLib.h"
#include "Base/DByteOrder.h"
#include "Base/DBuffer.h"
#include "Crypt/Misc/DSecureCompare.h"
#include "Crypt/Misc/DCPUFeature.h"
#include "Crypt/ECC/DECCConstTime.h"

namespace
{

enum : DInt32
{
    kPolyFlagFinalized = 1,
    kPolyFlagInvalid = 2
};

#if defined(D_ARCH_X64) || defined(D_ARCH_ARM64)
#define D_POLY_USE_64BIT 1
#else
#define D_POLY_USE_64BIT 0
#endif

#if D_POLY_USE_64BIT

struct UInt128Pair
{
    DUInt64 lo;
    DUInt64 hi;
};

[[maybe_unused]] static D_FORCE_INLINE UInt128Pair Mul64To128(DUInt64 a, DUInt64 b) noexcept
{
    UInt128Pair r;
    r.lo = DECCConstTime::MulU64x64(a, b, &r.hi);
    return r;
}

[[maybe_unused]] static D_FORCE_INLINE UInt128Pair Add128(UInt128Pair a, UInt128Pair b) noexcept
{
    UInt128Pair r;
    DUInt64 c = 0;
    r.lo = DECCConstTime::AddCarryU64(a.lo, b.lo, 0, &c);
    r.hi = a.hi + b.hi + c;
    return r;
}

[[maybe_unused]] static D_FORCE_INLINE UInt128Pair Add128U64(UInt128Pair a, DUInt64 b) noexcept
{
    UInt128Pair r;
    DUInt64 c = 0;
    r.lo = DECCConstTime::AddCarryU64(a.lo, b, 0, &c);
    r.hi = a.hi + c;
    return r;
}

// 64 位 3×44-bit (44 + 44 + 42 = 130) 标量主循环, 入口/出口与 Ctx 的 5×26-bit limb 精确无损互转
[[maybe_unused]] static DVoid BlocksSpan(DPoly1305::Ctx* ctx, const DByte* m, DSizeT bytes, DUInt32 hibit) noexcept
{
    const DUInt64 kMask44 = 0xFFFFFFFFFFFULL;
    const DUInt64 kMask42 = 0x3FFFFFFFFFFULL;

    const DUInt64 r0 = (DUInt64)ctx->r[0] | (((DUInt64)ctx->r[1] & 0x3FFFFULL) << 26);
    const DUInt64 r1 = ((DUInt64)ctx->r[1] >> 18) | ((DUInt64)ctx->r[2] << 8) | (((DUInt64)ctx->r[3] & 0x3FFULL) << 34);
    const DUInt64 r2 = ((DUInt64)ctx->r[3] >> 10) | ((DUInt64)ctx->r[4] << 16);

    const DUInt64 s1 = r1 * 20ULL;
    const DUInt64 s2 = r2 * 20ULL;

    DUInt64 h0 = (DUInt64)ctx->h[0] + (((DUInt64)ctx->h[1] & 0x3FFFFULL) << 26);
    DUInt64 h1 = ((DUInt64)ctx->h[1] >> 18) + ((DUInt64)ctx->h[2] << 8) + (((DUInt64)ctx->h[3] & 0x3FFULL) << 34);
    DUInt64 h2 = ((DUInt64)ctx->h[3] >> 10) + ((DUInt64)ctx->h[4] << 16);

    // 预归一一次, 确保 h0, h1 < 2^45 且 h2 < 2^43
    {
        DUInt64 c = h0 >> 44;
        h0 &= kMask44;
        h1 += c;
        c = h1 >> 44;
        h1 &= kMask44;
        h2 += c;
        c = h2 >> 42;
        h2 &= kMask42;
        h0 += c * 5ULL;
    }

    const DUInt64 hibit64 = (hibit != 0u) ? (1ULL << 40) : 0ULL;

    while (bytes >= POLY1305_BLOCK_SIZE)
    {
        const DUInt64 t0 = DByteOrder::LoadLE64(m + 0);
        const DUInt64 t1 = DByteOrder::LoadLE64(m + 8);

        h0 += t0 & kMask44;
        h1 += ((t0 >> 44) | (t1 << 20)) & kMask44;
        h2 += (t1 >> 24) | hibit64;

        UInt128Pair d0 = Add128(Add128(Mul64To128(h0, r0), Mul64To128(h1, s2)), Mul64To128(h2, s1));
        UInt128Pair d1 = Add128(Add128(Mul64To128(h0, r1), Mul64To128(h1, r0)), Mul64To128(h2, s2));
        UInt128Pair d2 = Add128(Add128(Mul64To128(h0, r2), Mul64To128(h1, r1)), Mul64To128(h2, r0));

        DUInt64 c = (d0.lo >> 44) | (d0.hi << 20);
        h0 = d0.lo & kMask44;

        d1 = Add128U64(d1, c);
        c = (d1.lo >> 44) | (d1.hi << 20);
        h1 = d1.lo & kMask44;

        d2 = Add128U64(d2, c);
        c = (d2.lo >> 42) | (d2.hi << 22);
        h2 = d2.lo & kMask42;

        h0 += c * 5ULL;
        c = h0 >> 44;
        h0 &= kMask44;
        h1 += c;

        m += POLY1305_BLOCK_SIZE;
        bytes -= POLY1305_BLOCK_SIZE;
    }

    // 出口归一后拆回 5×26-bit limb 存入 ctx->h
    {
        DUInt64 c = h1 >> 44;
        h1 &= kMask44;
        h2 += c;
        c = h2 >> 42;
        h2 &= kMask42;
        h0 += c * 5ULL;
        c = h0 >> 44;
        h0 &= kMask44;
        h1 += c;
        c = h1 >> 44;
        h1 &= kMask44;
        h2 += c;
    }

    ctx->h[0] = (DUInt32)(h0 & 0x3FFFFFFULL);
    ctx->h[1] = (DUInt32)((h0 >> 26) | ((h1 & 0xFFULL) << 18));
    ctx->h[2] = (DUInt32)((h1 >> 8) & 0x3FFFFFFULL);
    ctx->h[3] = (DUInt32)((h1 >> 34) | ((h2 & 0xFFFFULL) << 10));
    ctx->h[4] = (DUInt32)(h2 >> 16);
}

#else  // !D_POLY_USE_64BIT — 32-bit 5×26-bit limb 标量回退

[[maybe_unused]] static DVoid BlocksSpan(DPoly1305::Ctx* ctx, const DByte* m, DSizeT bytes, DUInt32 hibit) noexcept
{
    const DUInt32 r0 = ctx->r[0], r1 = ctx->r[1], r2 = ctx->r[2], r3 = ctx->r[3], r4 = ctx->r[4];
    const DUInt32 s1 = r1 * 5u, s2 = r2 * 5u, s3 = r3 * 5u, s4 = r4 * 5u;
    DUInt32 h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2], h3 = ctx->h[3], h4 = ctx->h[4];

    while (bytes >= POLY1305_BLOCK_SIZE)
    {
        h0 += (DByteOrder::LoadLE32(m + 0)) & 0x3FFFFFFu;
        h1 += (DByteOrder::LoadLE32(m + 3) >> 2) & 0x3FFFFFFu;
        h2 += (DByteOrder::LoadLE32(m + 6) >> 4) & 0x3FFFFFFu;
        h3 += (DByteOrder::LoadLE32(m + 9) >> 6) & 0x3FFFFFFu;
        h4 += (DByteOrder::LoadLE32(m + 12) >> 8) | hibit;

        const DUInt64 d0 =
            ((DUInt64)h0 * r0) + ((DUInt64)h1 * s4) + ((DUInt64)h2 * s3) + ((DUInt64)h3 * s2) + ((DUInt64)h4 * s1);
        DUInt64 d1 =
            ((DUInt64)h0 * r1) + ((DUInt64)h1 * r0) + ((DUInt64)h2 * s4) + ((DUInt64)h3 * s3) + ((DUInt64)h4 * s2);
        DUInt64 d2 =
            ((DUInt64)h0 * r2) + ((DUInt64)h1 * r1) + ((DUInt64)h2 * r0) + ((DUInt64)h3 * s4) + ((DUInt64)h4 * s3);
        DUInt64 d3 =
            ((DUInt64)h0 * r3) + ((DUInt64)h1 * r2) + ((DUInt64)h2 * r1) + ((DUInt64)h3 * r0) + ((DUInt64)h4 * s4);
        DUInt64 d4 =
            ((DUInt64)h0 * r4) + ((DUInt64)h1 * r3) + ((DUInt64)h2 * r2) + ((DUInt64)h3 * r1) + ((DUInt64)h4 * r0);

        DUInt64 c;
        c = d0 >> 26;
        h0 = (DUInt32)d0 & 0x3FFFFFFu;
        d1 += c;
        c = d1 >> 26;
        h1 = (DUInt32)d1 & 0x3FFFFFFu;
        d2 += c;
        c = d2 >> 26;
        h2 = (DUInt32)d2 & 0x3FFFFFFu;
        d3 += c;
        c = d3 >> 26;
        h3 = (DUInt32)d3 & 0x3FFFFFFu;
        d4 += c;
        c = d4 >> 26;
        h4 = (DUInt32)d4 & 0x3FFFFFFu;
        DUInt64 hh0 = (DUInt64)h0 + c * 5ULL;
        h0 = (DUInt32)hh0 & 0x3FFFFFFu;
        h1 += (DUInt32)(hh0 >> 26);

        m += POLY1305_BLOCK_SIZE;
        bytes -= POLY1305_BLOCK_SIZE;
    }

    ctx->h[0] = h0;
    ctx->h[1] = h1;
    ctx->h[2] = h2;
    ctx->h[3] = h3;
    ctx->h[4] = h4;
}

#endif  // D_POLY_USE_64BIT

}  // namespace

DVoid DPoly1305::Init(Ctx* ctx, const DByte key[POLY1305_KEY_SIZE])
{
    if (ctx == NULL) return;
    if (key == NULL)
    {
        DSecureZero(ctx, sizeof(Ctx));
        ctx->finalized = kPolyFlagInvalid;
        return;
    }

    // r &= 0xffffffc0ffffffc0ffffffc0fffffff —— split 成 5 个 26-bit limb
    const DUInt32 t0 = DByteOrder::LoadLE32(key + 0);
    const DUInt32 t1 = DByteOrder::LoadLE32(key + 4);
    const DUInt32 t2 = DByteOrder::LoadLE32(key + 8);
    const DUInt32 t3 = DByteOrder::LoadLE32(key + 12);

    ctx->r[0] = (t0) & 0x3FFFFFFu;
    ctx->r[1] = ((t0 >> 26) | (t1 << 6)) & 0x3FFFF03u;
    ctx->r[2] = ((t1 >> 20) | (t2 << 12)) & 0x3FFC0FFu;
    ctx->r[3] = ((t2 >> 14) | (t3 << 18)) & 0x3F03FFFu;
    ctx->r[4] = (t3 >> 8) & 0x00FFFFFu;

    ctx->h[0] = 0;
    ctx->h[1] = 0;
    ctx->h[2] = 0;
    ctx->h[3] = 0;
    ctx->h[4] = 0;

    ctx->pad[0] = DByteOrder::LoadLE32(key + 16);
    ctx->pad[1] = DByteOrder::LoadLE32(key + 20);
    ctx->pad[2] = DByteOrder::LoadLE32(key + 24);
    ctx->pad[3] = DByteOrder::LoadLE32(key + 28);

    DStdLib::memset(ctx->buffer, 0, POLY1305_BLOCK_SIZE);
    ctx->leftover = 0;
    ctx->finalized = 0;
}

DVoid DPoly1305::UpdateSpan(Ctx* ctx, const DByte* msg, DSizeT msgLen)
{
    if (ctx == NULL) return;
    if ((ctx->finalized & (kPolyFlagFinalized | kPolyFlagInvalid)) != 0)
    {
        ctx->finalized |= kPolyFlagInvalid;
        return;
    }
    if (msgLen == 0) return;
    if (msg == NULL)
    {
        ctx->finalized |= kPolyFlagInvalid;
        return;
    }
    if (ctx->leftover < 0 || ctx->leftover >= POLY1305_BLOCK_SIZE) ctx->leftover = 0;

    // 先把 leftover 凑满 16 字节
    if (ctx->leftover > 0)
    {
        DSizeT want = (DSizeT)(POLY1305_BLOCK_SIZE - ctx->leftover);
        if (want > msgLen) want = msgLen;
        DStdLib::memcpy(ctx->buffer + ctx->leftover, msg, want);
        msg += want;
        msgLen -= want;
        ctx->leftover += (DInt32)want;
        if (ctx->leftover < POLY1305_BLOCK_SIZE) return;
        BlocksSpan(ctx, ctx->buffer, POLY1305_BLOCK_SIZE, 1u << 24);
        ctx->leftover = 0;
    }

    if (msgLen >= POLY1305_BLOCK_SIZE)
    {
        const DSizeT want = msgLen & ~(DSizeT)(POLY1305_BLOCK_SIZE - 1);
        DSizeT done = 0;
        if (want >= 128 && DCPUFeature::HasAVX2())
        {
            done = DPoly1305AVX2::Blocks4Span(ctx->h, ctx->r, msg, want);
        }
        if (done < want)
        {
            BlocksSpan(ctx, msg + done, want - done, 1u << 24);
        }
        msg += want;
        msgLen -= want;
    }

    if (msgLen > 0)
    {
        DStdLib::memcpy(ctx->buffer, msg, msgLen);
        ctx->leftover = (DInt32)msgLen;
    }
}

DVoid DPoly1305::Update(Ctx* ctx, const DByte* msg, DInt32 msgLen)
{
    if (ctx == NULL) return;
    if (msgLen < 0 || (msg == NULL && msgLen > 0))
    {
        ctx->finalized |= kPolyFlagInvalid;
        return;
    }
    if (msgLen == 0) return;
    UpdateSpan(ctx, msg, (DSizeT)msgLen);
}

DVoid DPoly1305::Finish(Ctx* ctx, DByte tag[POLY1305_TAG_SIZE])
{
    if (tag == NULL)
    {
        if (ctx != NULL) DSecureZero(ctx, sizeof(Ctx));
        return;
    }
    if (ctx == NULL)
    {
        DSecureZero(tag, POLY1305_TAG_SIZE);
        return;
    }
    if ((ctx->finalized & (kPolyFlagFinalized | kPolyFlagInvalid)) != 0)
    {
        DSecureZero(tag, POLY1305_TAG_SIZE);
        DSecureZero(ctx, sizeof(Ctx));
        return;
    }
    if (ctx->leftover < 0 || ctx->leftover >= POLY1305_BLOCK_SIZE) ctx->leftover = 0;

    // 处理最后一个 partial block：补 0x01 + 0 padding，hibit = 0
    if (ctx->leftover > 0)
    {
        ctx->buffer[ctx->leftover++] = 1;
        for (; ctx->leftover < POLY1305_BLOCK_SIZE; ctx->leftover++)
            ctx->buffer[ctx->leftover] = 0;
        ctx->finalized = kPolyFlagFinalized;
        BlocksSpan(ctx, ctx->buffer, POLY1305_BLOCK_SIZE, 0);
    }

    // 全进位链 h %= p
    DUInt32 h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2], h3 = ctx->h[3], h4 = ctx->h[4];
    DUInt32 c;
    c = h0 >> 26;
    h0 &= 0x3FFFFFFu;
    h1 += c;
    c = h1 >> 26;
    h1 &= 0x3FFFFFFu;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x3FFFFFFu;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x3FFFFFFu;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x3FFFFFFu;
    h0 += c * 5u;
    c = h0 >> 26;
    h0 &= 0x3FFFFFFu;
    h1 += c;

    // g = h + 5 - 2^130; 若 g4 未下溢则 h >= p 选 g，否则选 h (经 ValueBarrier 防编译器合成条件分支)
    DUInt32 g0 = h0 + 5u;
    c = g0 >> 26;
    g0 &= 0x3FFFFFFu;
    DUInt32 g1 = h1 + c;
    c = g1 >> 26;
    g1 &= 0x3FFFFFFu;
    DUInt32 g2 = h2 + c;
    c = g2 >> 26;
    g2 &= 0x3FFFFFFu;
    DUInt32 g3 = h3 + c;
    c = g3 >> 26;
    g3 &= 0x3FFFFFFu;
    DUInt32 g4 = h4 + c - (1u << 26);

    DUInt32 mask = DSecureCompare::ValueBarrierU32((g4 >> 31) - 1u);
    g0 &= mask;
    g1 &= mask;
    g2 &= mask;
    g3 &= mask;
    g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    // 打包为 4 个 32-bit LE 字 (h mod 2^128)
    h0 = (h0 | (h1 << 26));
    h1 = ((h1 >> 6) | (h2 << 20));
    h2 = ((h2 >> 12) | (h3 << 14));
    h3 = ((h3 >> 18) | (h4 << 8));

    // mac = (h + s) mod 2^128
    DUInt64 f;
    f = (DUInt64)h0 + ctx->pad[0];
    h0 = (DUInt32)f;
    f = (DUInt64)h1 + ctx->pad[1] + (f >> 32);
    h1 = (DUInt32)f;
    f = (DUInt64)h2 + ctx->pad[2] + (f >> 32);
    h2 = (DUInt32)f;
    f = (DUInt64)h3 + ctx->pad[3] + (f >> 32);
    h3 = (DUInt32)f;

    DByteOrder::StoreLE32(tag + 0, h0);
    DByteOrder::StoreLE32(tag + 4, h1);
    DByteOrder::StoreLE32(tag + 8, h2);
    DByteOrder::StoreLE32(tag + 12, h3);

    DSecureZero(ctx, sizeof(Ctx));
}

DVoid DPoly1305::MACSpan(const DByte key[POLY1305_KEY_SIZE], const DByte* msg, DSizeT msgLen,
                         DByte tag[POLY1305_TAG_SIZE])
{
    if (tag == NULL) return;
    if (key == NULL || (msg == NULL && msgLen > 0))
    {
        DSecureZero(tag, POLY1305_TAG_SIZE);
        return;
    }
    Scope scope(key);
    if (msgLen > 0) UpdateSpan(&scope.ctx, msg, msgLen);
    Finish(&scope.ctx, tag);
}

DVoid DPoly1305::MAC(const DByte key[POLY1305_KEY_SIZE], const DByte* msg, DInt32 msgLen, DByte tag[POLY1305_TAG_SIZE])
{
    if (tag == NULL) return;
    if (key == NULL || msgLen < 0 || (msg == NULL && msgLen > 0))
    {
        DSecureZero(tag, POLY1305_TAG_SIZE);
        return;
    }
    MACSpan(key, msg, (DSizeT)msgLen, tag);
}

DVoid DPoly1305::Cleanup(Ctx* ctx)
{
    if (ctx == NULL) return;
    DSecureZero(ctx, sizeof(Ctx));
}

DBool DPoly1305::VerifyConstTime(const DByte* a, const DByte* b, DInt32 n)
{
    if (a == NULL || b == NULL || n <= 0) return false;
    return DSecureCompare::Equal(a, b, n);
}

DBool DPoly1305::VerifyConstTime(const DBuffer& a, const DBuffer& b)
{
    if (a.GetSize() == 0 || a.GetSize() != b.GetSize()) return false;
    return DSecureCompare::EqualSpan(a.GetBuf(), b.GetBuf(), (DSizeT)a.GetSize());
}

DBool DPoly1305::VerifySpan(const DByte key[POLY1305_KEY_SIZE], const DByte* msg, DSizeT msgLen,
                            const DByte tag[POLY1305_TAG_SIZE])
{
    if (key == NULL || tag == NULL || (msg == NULL && msgLen > 0)) return false;
    DByte expected[POLY1305_TAG_SIZE];
    MACSpan(key, msg, msgLen, expected);
    const DBool ok = VerifyConstTime(expected, tag, POLY1305_TAG_SIZE);
    DSecureZero(expected, sizeof(expected));
    return ok;
}

DBool DPoly1305::Verify(const DByte key[POLY1305_KEY_SIZE], const DByte* msg, DInt32 msgLen,
                        const DByte tag[POLY1305_TAG_SIZE])
{
    if (key == NULL || tag == NULL || msgLen < 0 || (msg == NULL && msgLen > 0)) return false;
    return VerifySpan(key, msg, (DSizeT)msgLen, tag);
}

DBuffer DPoly1305::MAC(const DBuffer& key, const DBuffer& msg)
{
    if (key.GetSize() != POLY1305_KEY_SIZE) return DBuffer();
    DBuffer out(POLY1305_TAG_SIZE);
    if (out.GetSize() != POLY1305_TAG_SIZE) return DBuffer();
    MACSpan(key.GetBuf(), (const DByte*)msg.GetBuf(), (DSizeT)msg.GetSize(), out.GetBuf());
    return out;
}

DBool DPoly1305::Verify(const DBuffer& key, const DBuffer& msg, const DBuffer& tag)
{
    if (key.GetSize() != POLY1305_KEY_SIZE || tag.GetSize() != POLY1305_TAG_SIZE) return false;
    return VerifySpan(key.GetBuf(), (const DByte*)msg.GetBuf(), (DSizeT)msg.GetSize(), tag.GetBuf());
}
