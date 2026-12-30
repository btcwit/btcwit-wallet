//
//  DChaChaNEON.cpp
//
//  ARMv8 NEON 4-block-parallel ChaCha20 keystream (RFC 8439 §2.4).
//

#include "DChaChaNEON.h"
#include "DSecureCompare.h"
#include "Base/DByteOrder.h"
#include "Base/DStdLib.h"

#if defined(D_ARCH_ARM64)
#include <arm_neon.h>
#define HAVE_CHACHA_NEON 1
#else
#define HAVE_CHACHA_NEON 0
#endif

#if HAVE_CHACHA_NEON

template <DInt32 N>
[[maybe_unused]] static inline uint32x4_t rol32_imm(uint32x4_t v)
{
    return vorrq_u32(vshlq_n_u32(v, N), vshrq_n_u32(v, 32 - N));
}

[[maybe_unused]] static inline uint32x4_t rol32_16(uint32x4_t v)
{
    return vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(v)));
}

[[maybe_unused]] static inline uint32x4_t rol32_8(uint32x4_t v)
{
    return vorrq_u32(vshlq_n_u32(v, 8), vshrq_n_u32(v, 24));
}

#define QR4(a, b, c, d)       \
    do                        \
    {                         \
        a = vaddq_u32(a, b);  \
        d = veorq_u32(d, a);  \
        d = rol32_16(d);      \
        c = vaddq_u32(c, d);  \
        b = veorq_u32(b, c);  \
        b = rol32_imm<12>(b); \
        a = vaddq_u32(a, b);  \
        d = veorq_u32(d, a);  \
        d = rol32_8(d);       \
        c = vaddq_u32(c, d);  \
        b = veorq_u32(b, c);  \
        b = rol32_imm<7>(b);  \
    } while (0)

#define TRANSPOSE4(r0, r1, r2, r3)                                                                    \
    do                                                                                                \
    {                                                                                                 \
        uint32x4_t t0 = vzip1q_u32(r0, r1);                                                           \
        uint32x4_t t1 = vzip1q_u32(r2, r3);                                                           \
        uint32x4_t t2 = vzip2q_u32(r0, r1);                                                           \
        uint32x4_t t3 = vzip2q_u32(r2, r3);                                                           \
        r0 = vreinterpretq_u32_u64(vzip1q_u64(vreinterpretq_u64_u32(t0), vreinterpretq_u64_u32(t1))); \
        r1 = vreinterpretq_u32_u64(vzip2q_u64(vreinterpretq_u64_u32(t0), vreinterpretq_u64_u32(t1))); \
        r2 = vreinterpretq_u32_u64(vzip1q_u64(vreinterpretq_u64_u32(t2), vreinterpretq_u64_u32(t3))); \
        r3 = vreinterpretq_u32_u64(vzip2q_u64(vreinterpretq_u64_u32(t2), vreinterpretq_u64_u32(t3))); \
    } while (0)

[[maybe_unused]] static DVoid chacha20_4block(const DUInt32 init[16], DUInt32 base_counter, const DByte* in, DByte* out)
{
    uint32x4_t x0 = vdupq_n_u32(init[0]);
    uint32x4_t x1 = vdupq_n_u32(init[1]);
    uint32x4_t x2 = vdupq_n_u32(init[2]);
    uint32x4_t x3 = vdupq_n_u32(init[3]);
    uint32x4_t x4 = vdupq_n_u32(init[4]);
    uint32x4_t x5 = vdupq_n_u32(init[5]);
    uint32x4_t x6 = vdupq_n_u32(init[6]);
    uint32x4_t x7 = vdupq_n_u32(init[7]);
    uint32x4_t x8 = vdupq_n_u32(init[8]);
    uint32x4_t x9 = vdupq_n_u32(init[9]);
    uint32x4_t x10 = vdupq_n_u32(init[10]);
    uint32x4_t x11 = vdupq_n_u32(init[11]);
    DUInt32 ctr_array[4] = { base_counter + 0, base_counter + 1, base_counter + 2, base_counter + 3 };
    uint32x4_t x12 = vld1q_u32(ctr_array);
    uint32x4_t x13 = vdupq_n_u32(init[13]);
    uint32x4_t x14 = vdupq_n_u32(init[14]);
    uint32x4_t x15 = vdupq_n_u32(init[15]);

    uint32x4_t s0 = x0, s1 = x1, s2 = x2, s3 = x3, s4 = x4, s5 = x5, s6 = x6, s7 = x7;
    uint32x4_t s8 = x8, s9 = x9, s10 = x10, s11 = x11, s12 = x12, s13 = x13, s14 = x14, s15 = x15;

    for (DInt32 r = 0; r < 10; r++)
    {
        QR4(x0, x4, x8, x12);
        QR4(x1, x5, x9, x13);
        QR4(x2, x6, x10, x14);
        QR4(x3, x7, x11, x15);
        QR4(x0, x5, x10, x15);
        QR4(x1, x6, x11, x12);
        QR4(x2, x7, x8, x13);
        QR4(x3, x4, x9, x14);
    }

    x0 = vaddq_u32(x0, s0);
    x1 = vaddq_u32(x1, s1);
    x2 = vaddq_u32(x2, s2);
    x3 = vaddq_u32(x3, s3);
    x4 = vaddq_u32(x4, s4);
    x5 = vaddq_u32(x5, s5);
    x6 = vaddq_u32(x6, s6);
    x7 = vaddq_u32(x7, s7);
    x8 = vaddq_u32(x8, s8);
    x9 = vaddq_u32(x9, s9);
    x10 = vaddq_u32(x10, s10);
    x11 = vaddq_u32(x11, s11);
    x12 = vaddq_u32(x12, s12);
    x13 = vaddq_u32(x13, s13);
    x14 = vaddq_u32(x14, s14);
    x15 = vaddq_u32(x15, s15);

    TRANSPOSE4(x0, x1, x2, x3);
    TRANSPOSE4(x4, x5, x6, x7);
    TRANSPOSE4(x8, x9, x10, x11);
    TRANSPOSE4(x12, x13, x14, x15);

#define XOR_STORE(blkIdx, lane0, lane1, lane2, lane3)                          \
    do                                                                         \
    {                                                                          \
        DInt32 base = (blkIdx) * 64;                                           \
        uint32x4_t p0 = vreinterpretq_u32_u8(vld1q_u8(in + base + 0));         \
        uint32x4_t p1 = vreinterpretq_u32_u8(vld1q_u8(in + base + 16));        \
        uint32x4_t p2 = vreinterpretq_u32_u8(vld1q_u8(in + base + 32));        \
        uint32x4_t p3 = vreinterpretq_u32_u8(vld1q_u8(in + base + 48));        \
        vst1q_u8(out + base + 0, vreinterpretq_u8_u32(veorq_u32(lane0, p0)));  \
        vst1q_u8(out + base + 16, vreinterpretq_u8_u32(veorq_u32(lane1, p1))); \
        vst1q_u8(out + base + 32, vreinterpretq_u8_u32(veorq_u32(lane2, p2))); \
        vst1q_u8(out + base + 48, vreinterpretq_u8_u32(veorq_u32(lane3, p3))); \
    } while (0)
    XOR_STORE(0, x0, x4, x8, x12);
    XOR_STORE(1, x1, x5, x9, x13);
    XOR_STORE(2, x2, x6, x10, x14);
    XOR_STORE(3, x3, x7, x11, x15);
#undef XOR_STORE

    uint32x4_t wipe[32] = { x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15,
                            s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15 };
    DSecureZero(wipe, sizeof(wipe));
    DSecureZero(ctr_array, sizeof(ctr_array));
}

#undef QR4
#undef TRANSPOSE4

DVoid DChaChaNEON::Encrypt(const DByte key[32], const DByte nonce[12], DUInt32 counter, const DByte* in, DInt32 len,
                           DByte* out)
{
    if (len <= 0 || in == NULL || out == NULL || key == NULL || nonce == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    const DUInt64 numBlocks = ((DUInt64)(DUInt32)len + 63ULL) / 64ULL;
    if ((DUInt64)counter + numBlocks > 0x100000000ULL)
    {
        DSecureZero(out, (DSizeT)len);
        return;
    }

    DUInt32 init[16];
    init[0] = 0x61707865u;
    init[1] = 0x3320646eu;
    init[2] = 0x79622d32u;
    init[3] = 0x6b206574u;
    for (DInt32 i = 0; i < 8; i++)
        init[4 + i] = DByteOrder::LoadLE32(key + 4 * i);
    init[12] = counter;
    for (DInt32 i = 0; i < 3; i++)
        init[13 + i] = DByteOrder::LoadLE32(nonce + 4 * i);

    DInt32 pos = 0;
    DUInt32 ctr = counter;

    while (len - pos >= 256)
    {
        chacha20_4block(init, ctr, in + pos, out + pos);
        ctr += 4u;
        pos += 256;
    }

    while (pos < len)
    {
        DUInt32 x[16];
        for (DInt32 i = 0; i < 16; i++)
            x[i] = init[i];
        x[12] = ctr;
        for (DInt32 r = 0; r < 10; r++)
        {
#define QR(a, b, c, d)             \
    do                             \
    {                              \
        a += b;                    \
        d ^= a;                    \
        d = (d << 16) | (d >> 16); \
        c += d;                    \
        b ^= c;                    \
        b = (b << 12) | (b >> 20); \
        a += b;                    \
        d ^= a;                    \
        d = (d << 8) | (d >> 24);  \
        c += d;                    \
        b ^= c;                    \
        b = (b << 7) | (b >> 25);  \
    } while (0)
            QR(x[0], x[4], x[8], x[12]);
            QR(x[1], x[5], x[9], x[13]);
            QR(x[2], x[6], x[10], x[14]);
            QR(x[3], x[7], x[11], x[15]);
            QR(x[0], x[5], x[10], x[15]);
            QR(x[1], x[6], x[11], x[12]);
            QR(x[2], x[7], x[8], x[13]);
            QR(x[3], x[4], x[9], x[14]);
#undef QR
        }
        DByte ks[64];
        for (DInt32 i = 0; i < 16; i++)
        {
            DUInt32 v = x[i] + (i == 12 ? ctr : init[i]);
            DByteOrder::StoreLE32(ks + 4 * i, v);
        }
        DInt32 take = (len - pos < 64) ? (len - pos) : 64;
        for (DInt32 i = 0; i < take; i++)
            out[pos + i] = (DByte)(in[pos + i] ^ ks[i]);
        pos += take;
        ctr++;
        DSecureZero(ks, sizeof(ks));
        DSecureZero(x, sizeof(x));
    }

    DSecureZero(init, sizeof(init));
}

#else  // !HAVE_CHACHA_NEON

DVoid DChaChaNEON::Encrypt(const DByte[32], const DByte[12], DUInt32, const DByte*, DInt32 len, DByte* out)
{
    if (len > 0 && out != NULL) DStdLib::memset(out, 0, (DSizeT)len);
}

#endif
