//
//  DAESARM.cpp
//
//  ARMv8 Crypto Extensions accelerated AES-128 / AES-192 / AES-256 single-block
//  primitives, pre-expanded round-key kernels, and 4/8-block pipelined bulk modes.
//
//  Gated strictly on D_ARCH_ARM64 (matching DCPUFeature::HasARMAES() so Windows
//  ARM64EC falls back cleanly to software AES instead of hitting zero stubs).
//

#include "DAESARM.h"
#include "Crypt/Misc/DSecureCompare.h"
#include "Base/DStdLib.h"
#include "Base/DByteOrder.h"

#if defined(D_ARCH_ARM64)
#include <arm_neon.h>
#define HAVE_ARMAES 1
#else
#define HAVE_ARMAES 0
#endif

#if HAVE_ARMAES

#if defined(D_CC_CLANG)
#define D_TARGET_CRYPTO __attribute__((target("aes")))
#elif defined(D_CC_GCC)
#define D_TARGET_CRYPTO __attribute__((target("+crypto")))
#else
#define D_TARGET_CRYPTO
#endif

namespace
{

[[maybe_unused]] static const DUInt8 kRcon[10] = { 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36 };

// Constant-time hardware SubWord via ARMv8 AESE with zero round key.
[[maybe_unused]] static D_TARGET_CRYPTO DVoid aes_subword4(DUInt8 t[4])
{
    DUInt32 w = (DUInt32)t[0] | ((DUInt32)t[1] << 8) | ((DUInt32)t[2] << 16) | ((DUInt32)t[3] << 24);
    uint8x16_t s = vaeseq_u8(vreinterpretq_u8_u32(vdupq_n_u32(w)), vdupq_n_u8(0));
    DUInt32 sw = vgetq_lane_u32(vreinterpretq_u32_u8(s), 0);
    t[0] = (DUInt8)(sw & 0xFFu);
    t[1] = (DUInt8)((sw >> 8) & 0xFFu);
    t[2] = (DUInt8)((sw >> 16) & 0xFFu);
    t[3] = (DUInt8)((sw >> 24) & 0xFFu);
}

[[maybe_unused]] static D_TARGET_CRYPTO DVoid aes128_expand(const DByte key[16], DUInt8 rk[11 * 16])
{
    for (DInt32 i = 0; i < 16; i++)
        rk[i] = key[i];
    for (DInt32 i = 1; i <= 10; i++)
    {
        DUInt8* prev = rk + (i - 1) * 16;
        DUInt8* curr = rk + i * 16;
        DUInt8 t[4] = { prev[13], prev[14], prev[15], prev[12] };
        aes_subword4(t);
        curr[0] = (DUInt8)(t[0] ^ kRcon[i - 1] ^ prev[0]);
        curr[1] = (DUInt8)(t[1] ^ prev[1]);
        curr[2] = (DUInt8)(t[2] ^ prev[2]);
        curr[3] = (DUInt8)(t[3] ^ prev[3]);
        DSecureZero(t, sizeof(t));
        for (DInt32 k = 4; k < 16; k++)
            curr[k] = (DUInt8)(prev[k] ^ curr[k - 4]);
    }
}

[[maybe_unused]] static D_TARGET_CRYPTO DVoid aes192_expand(const DByte key[24], DUInt8 rk[13 * 16])
{
    for (DInt32 i = 0; i < 24; i++)
        rk[i] = key[i];
    DInt32 rcon_idx = 0;
    for (DInt32 i = 24; i < 13 * 16; i += 4)
    {
        DUInt8 t[4] = { rk[i - 4], rk[i - 3], rk[i - 2], rk[i - 1] };
        if ((i % 24) == 0)
        {
            DUInt8 rot[4] = { t[1], t[2], t[3], t[0] };
            aes_subword4(rot);
            t[0] = (DUInt8)(rot[0] ^ kRcon[rcon_idx++]);
            t[1] = rot[1];
            t[2] = rot[2];
            t[3] = rot[3];
            DSecureZero(rot, sizeof(rot));
        }
        rk[i + 0] = (DUInt8)(rk[i - 24 + 0] ^ t[0]);
        rk[i + 1] = (DUInt8)(rk[i - 24 + 1] ^ t[1]);
        rk[i + 2] = (DUInt8)(rk[i - 24 + 2] ^ t[2]);
        rk[i + 3] = (DUInt8)(rk[i - 24 + 3] ^ t[3]);
        DSecureZero(t, sizeof(t));
    }
}

[[maybe_unused]] static D_TARGET_CRYPTO DVoid aes256_expand(const DByte key[32], DUInt8 rk[15 * 16])
{
    for (DInt32 i = 0; i < 32; i++)
        rk[i] = key[i];
    DInt32 rcon_idx = 0;
    for (DInt32 i = 32; i < 15 * 16; i += 4)
    {
        DUInt8 t[4] = { rk[i - 4], rk[i - 3], rk[i - 2], rk[i - 1] };
        if ((i % 32) == 0)
        {
            DUInt8 rot[4] = { t[1], t[2], t[3], t[0] };
            aes_subword4(rot);
            t[0] = (DUInt8)(rot[0] ^ kRcon[rcon_idx++]);
            t[1] = rot[1];
            t[2] = rot[2];
            t[3] = rot[3];
            DSecureZero(rot, sizeof(rot));
        }
        else if ((i % 32) == 16)
        {
            aes_subword4(t);
        }
        rk[i + 0] = (DUInt8)(rk[i - 32 + 0] ^ t[0]);
        rk[i + 1] = (DUInt8)(rk[i - 32 + 1] ^ t[1]);
        rk[i + 2] = (DUInt8)(rk[i - 32 + 2] ^ t[2]);
        rk[i + 3] = (DUInt8)(rk[i - 32 + 3] ^ t[3]);
        DSecureZero(t, sizeof(t));
    }
}

[[maybe_unused]] static D_TARGET_CRYPTO DVoid load_rk_vec(const DByte rkBytes[15 * 16], DInt32 rounds,
                                                          uint8x16_t rk[15])
{
    for (DInt32 i = 0; i <= rounds; i++)
        rk[i] = vld1q_u8(rkBytes + i * 16);
}

[[maybe_unused]] static inline DVoid ctr_inc32_be(DByte counter[16])
{
    DUInt32 c = DByteOrder::LoadBE32(counter + 12);
    c++;
    DByteOrder::StoreBE32(counter + 12, c);
}

[[maybe_unused]] static inline DVoid ctr_inc128_be(DByte counter[16])
{
    for (DInt32 i = 15; i >= 0; i--)
    {
        counter[i]++;
        if (counter[i] != 0) break;
    }
}

[[maybe_unused]] static inline DVoid ctr_inc_le32(DByte counter[16])
{
    DUInt32 c = DByteOrder::LoadLE32(counter);
    c++;
    DByteOrder::StoreLE32(counter, c);
}

// Pure NEON register-only XTS GF(2^128) multiply by alpha (x).
[[maybe_unused]] static D_TARGET_CRYPTO inline uint8x16_t xts_gf_shift(uint8x16_t T)
{
    uint64x2_t t64 = vreinterpretq_u64_u8(T);
    uint64x2_t shl = vshlq_n_u64(t64, 1);
    uint64x2_t c64 = vextq_u64(vdupq_n_u64(0), vshrq_n_u64(t64, 63), 1);
    uint64x2_t msb = vreinterpretq_u64_s64(vshrq_n_s64(vreinterpretq_s64_u64(t64), 63));
    uint64x2_t red = vandq_u64(vextq_u64(msb, vdupq_n_u64(0), 1), vdupq_n_u64(0x87ULL));
    return vreinterpretq_u8_u64(veorq_u64(vorrq_u64(shl, c64), red));
}

[[maybe_unused]] static D_TARGET_CRYPTO inline uint8x16_t aes_enc_vec(uint8x16_t s, const uint8x16_t* rk, DInt32 rounds)
{
    for (DInt32 r = 0; r < rounds - 1; r++)
        s = vaesmcq_u8(vaeseq_u8(s, rk[r]));
    return veorq_u8(vaeseq_u8(s, rk[rounds - 1]), rk[rounds]);
}

[[maybe_unused]] static D_TARGET_CRYPTO inline uint8x16_t aes_dec_vec(uint8x16_t s, const uint8x16_t* rk, DInt32 rounds)
{
    for (DInt32 r = 0; r < rounds - 1; r++)
        s = vaesimcq_u8(vaesdq_u8(s, rk[r]));
    return veorq_u8(vaesdq_u8(s, rk[rounds - 1]), rk[rounds]);
}

}  // namespace

// ------ Pre-expanded Round-Key Kernels ------

D_TARGET_CRYPTO DVoid DAESARM::ExpandEncryptKey(const DByte* key, DInt32 keyBytes, DByte rkEnc[15 * 16])
{
    if (rkEnc == NULL) return;
    DStdLib::memset(rkEnc, 0, 15 * 16);
    if (key == NULL) return;

    if (keyBytes == 16)
        aes128_expand(key, rkEnc);
    else if (keyBytes == 24)
        aes192_expand(key, rkEnc);
    else if (keyBytes == 32)
        aes256_expand(key, rkEnc);
}

D_TARGET_CRYPTO DVoid DAESARM::ExpandDecryptKey(const DByte rkEnc[15 * 16], DInt32 rounds, DByte rkDec[15 * 16])
{
    if (rkDec == NULL) return;
    DStdLib::memset(rkDec, 0, 15 * 16);
    if (rkEnc == NULL || (rounds != 10 && rounds != 12 && rounds != 14)) return;

    vst1q_u8(rkDec + 0, vld1q_u8(rkEnc + rounds * 16));
    for (DInt32 r = 1; r < rounds; r++)
        vst1q_u8(rkDec + r * 16, vaesimcq_u8(vld1q_u8(rkEnc + (rounds - r) * 16)));
    vst1q_u8(rkDec + rounds * 16, vld1q_u8(rkEnc + 0));
}

D_TARGET_CRYPTO DVoid DAESARM::BlockEncryptRK(const DByte rkEnc[15 * 16], DInt32 rounds, const DByte in[16],
                                              DByte out[16])
{
    if (out == NULL) return;
    if (rkEnc == NULL || in == NULL || (rounds != 10 && rounds != 12 && rounds != 14))
    {
        DStdLib::memset(out, 0, 16);
        return;
    }
    uint8x16_t s = vld1q_u8(in);
    for (DInt32 r = 0; r < rounds - 1; r++)
        s = vaesmcq_u8(vaeseq_u8(s, vld1q_u8(rkEnc + r * 16)));
    s = veorq_u8(vaeseq_u8(s, vld1q_u8(rkEnc + (rounds - 1) * 16)), vld1q_u8(rkEnc + rounds * 16));
    vst1q_u8(out, s);
}

D_TARGET_CRYPTO DVoid DAESARM::BlockDecryptRK(const DByte rkDec[15 * 16], DInt32 rounds, const DByte in[16],
                                              DByte out[16])
{
    if (out == NULL) return;
    if (rkDec == NULL || in == NULL || (rounds != 10 && rounds != 12 && rounds != 14))
    {
        DStdLib::memset(out, 0, 16);
        return;
    }
    uint8x16_t s = vld1q_u8(in);
    for (DInt32 r = 0; r < rounds - 1; r++)
        s = vaesimcq_u8(vaesdq_u8(s, vld1q_u8(rkDec + r * 16)));
    s = veorq_u8(vaesdq_u8(s, vld1q_u8(rkDec + (rounds - 1) * 16)), vld1q_u8(rkDec + rounds * 16));
    vst1q_u8(out, s);
}

D_TARGET_CRYPTO DVoid DAESARM::ECB_EncryptRK(const DByte rkEnc[15 * 16], DInt32 rounds, const DByte* in, DInt32 len,
                                             DByte* out)
{
    if (len <= 0 || (len % 16) != 0 || rkEnc == NULL || in == NULL || out == NULL) return;
    if (rounds != 10 && rounds != 12 && rounds != 14) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    uint8x16_t rk[15];
    load_rk_vec(rkEnc, rounds, rk);

    DInt32 pos = 0;
    while (len - pos >= 128)
    {
        uint8x16_t b0 = vld1q_u8(in + pos + 0);
        uint8x16_t b1 = vld1q_u8(in + pos + 16);
        uint8x16_t b2 = vld1q_u8(in + pos + 32);
        uint8x16_t b3 = vld1q_u8(in + pos + 48);
        uint8x16_t b4 = vld1q_u8(in + pos + 64);
        uint8x16_t b5 = vld1q_u8(in + pos + 80);
        uint8x16_t b6 = vld1q_u8(in + pos + 96);
        uint8x16_t b7 = vld1q_u8(in + pos + 112);
        for (DInt32 r = 0; r < rounds - 1; r++)
        {
            b0 = vaesmcq_u8(vaeseq_u8(b0, rk[r]));
            b1 = vaesmcq_u8(vaeseq_u8(b1, rk[r]));
            b2 = vaesmcq_u8(vaeseq_u8(b2, rk[r]));
            b3 = vaesmcq_u8(vaeseq_u8(b3, rk[r]));
            b4 = vaesmcq_u8(vaeseq_u8(b4, rk[r]));
            b5 = vaesmcq_u8(vaeseq_u8(b5, rk[r]));
            b6 = vaesmcq_u8(vaeseq_u8(b6, rk[r]));
            b7 = vaesmcq_u8(vaeseq_u8(b7, rk[r]));
        }
        vst1q_u8(out + pos + 0, veorq_u8(vaeseq_u8(b0, rk[rounds - 1]), rk[rounds]));
        vst1q_u8(out + pos + 16, veorq_u8(vaeseq_u8(b1, rk[rounds - 1]), rk[rounds]));
        vst1q_u8(out + pos + 32, veorq_u8(vaeseq_u8(b2, rk[rounds - 1]), rk[rounds]));
        vst1q_u8(out + pos + 48, veorq_u8(vaeseq_u8(b3, rk[rounds - 1]), rk[rounds]));
        vst1q_u8(out + pos + 64, veorq_u8(vaeseq_u8(b4, rk[rounds - 1]), rk[rounds]));
        vst1q_u8(out + pos + 80, veorq_u8(vaeseq_u8(b5, rk[rounds - 1]), rk[rounds]));
        vst1q_u8(out + pos + 96, veorq_u8(vaeseq_u8(b6, rk[rounds - 1]), rk[rounds]));
        vst1q_u8(out + pos + 112, veorq_u8(vaeseq_u8(b7, rk[rounds - 1]), rk[rounds]));
        pos += 128;
    }
    while (pos + 16 <= len)
    {
        vst1q_u8(out + pos, aes_enc_vec(vld1q_u8(in + pos), rk, rounds));
        pos += 16;
    }
    DSecureZero(rk, sizeof(rk));
}

D_TARGET_CRYPTO DVoid DAESARM::ECB_DecryptRK(const DByte rkDec[15 * 16], DInt32 rounds, const DByte* in, DInt32 len,
                                             DByte* out)
{
    if (len <= 0 || (len % 16) != 0 || rkDec == NULL || in == NULL || out == NULL) return;
    if (rounds != 10 && rounds != 12 && rounds != 14) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    uint8x16_t rk[15];
    load_rk_vec(rkDec, rounds, rk);

    DInt32 pos = 0;
    while (len - pos >= 128)
    {
        uint8x16_t b0 = vld1q_u8(in + pos + 0);
        uint8x16_t b1 = vld1q_u8(in + pos + 16);
        uint8x16_t b2 = vld1q_u8(in + pos + 32);
        uint8x16_t b3 = vld1q_u8(in + pos + 48);
        uint8x16_t b4 = vld1q_u8(in + pos + 64);
        uint8x16_t b5 = vld1q_u8(in + pos + 80);
        uint8x16_t b6 = vld1q_u8(in + pos + 96);
        uint8x16_t b7 = vld1q_u8(in + pos + 112);
        for (DInt32 r = 0; r < rounds - 1; r++)
        {
            b0 = vaesimcq_u8(vaesdq_u8(b0, rk[r]));
            b1 = vaesimcq_u8(vaesdq_u8(b1, rk[r]));
            b2 = vaesimcq_u8(vaesdq_u8(b2, rk[r]));
            b3 = vaesimcq_u8(vaesdq_u8(b3, rk[r]));
            b4 = vaesimcq_u8(vaesdq_u8(b4, rk[r]));
            b5 = vaesimcq_u8(vaesdq_u8(b5, rk[r]));
            b6 = vaesimcq_u8(vaesdq_u8(b6, rk[r]));
            b7 = vaesimcq_u8(vaesdq_u8(b7, rk[r]));
        }
        vst1q_u8(out + pos + 0, veorq_u8(vaesdq_u8(b0, rk[rounds - 1]), rk[rounds]));
        vst1q_u8(out + pos + 16, veorq_u8(vaesdq_u8(b1, rk[rounds - 1]), rk[rounds]));
        vst1q_u8(out + pos + 32, veorq_u8(vaesdq_u8(b2, rk[rounds - 1]), rk[rounds]));
        vst1q_u8(out + pos + 48, veorq_u8(vaesdq_u8(b3, rk[rounds - 1]), rk[rounds]));
        vst1q_u8(out + pos + 64, veorq_u8(vaesdq_u8(b4, rk[rounds - 1]), rk[rounds]));
        vst1q_u8(out + pos + 80, veorq_u8(vaesdq_u8(b5, rk[rounds - 1]), rk[rounds]));
        vst1q_u8(out + pos + 96, veorq_u8(vaesdq_u8(b6, rk[rounds - 1]), rk[rounds]));
        vst1q_u8(out + pos + 112, veorq_u8(vaesdq_u8(b7, rk[rounds - 1]), rk[rounds]));
        pos += 128;
    }
    while (pos + 16 <= len)
    {
        vst1q_u8(out + pos, aes_dec_vec(vld1q_u8(in + pos), rk, rounds));
        pos += 16;
    }
    DSecureZero(rk, sizeof(rk));
}

[[maybe_unused]] static D_TARGET_CRYPTO DVoid ctr_arm_common(const DByte rkEnc[15 * 16], DInt32 rounds,
                                                             DByte counter[16], const DByte* in, DInt32 len, DByte* out,
                                                             DInt32 ctrMode)
{
    if (len <= 0 || rkEnc == NULL || counter == NULL || in == NULL || out == NULL) return;
    if (rounds != 10 && rounds != 12 && rounds != 14) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    uint8x16_t rk[15];
    load_rk_vec(rkEnc, rounds, rk);

    auto stepCtr = [&](DByte c[16])
    {
        if (ctrMode == 0)
            ctr_inc32_be(c);
        else if (ctrMode == 1)
            ctr_inc128_be(c);
        else
            ctr_inc_le32(c);
    };

    DInt32 pos = 0;
    while (len - pos >= 128)
    {
        uint8x16_t b0 = vld1q_u8(counter);
        stepCtr(counter);
        uint8x16_t b1 = vld1q_u8(counter);
        stepCtr(counter);
        uint8x16_t b2 = vld1q_u8(counter);
        stepCtr(counter);
        uint8x16_t b3 = vld1q_u8(counter);
        stepCtr(counter);
        uint8x16_t b4 = vld1q_u8(counter);
        stepCtr(counter);
        uint8x16_t b5 = vld1q_u8(counter);
        stepCtr(counter);
        uint8x16_t b6 = vld1q_u8(counter);
        stepCtr(counter);
        uint8x16_t b7 = vld1q_u8(counter);
        stepCtr(counter);

        for (DInt32 r = 0; r < rounds - 1; r++)
        {
            b0 = vaesmcq_u8(vaeseq_u8(b0, rk[r]));
            b1 = vaesmcq_u8(vaeseq_u8(b1, rk[r]));
            b2 = vaesmcq_u8(vaeseq_u8(b2, rk[r]));
            b3 = vaesmcq_u8(vaeseq_u8(b3, rk[r]));
            b4 = vaesmcq_u8(vaeseq_u8(b4, rk[r]));
            b5 = vaesmcq_u8(vaeseq_u8(b5, rk[r]));
            b6 = vaesmcq_u8(vaeseq_u8(b6, rk[r]));
            b7 = vaesmcq_u8(vaeseq_u8(b7, rk[r]));
        }
        b0 = veorq_u8(vaeseq_u8(b0, rk[rounds - 1]), rk[rounds]);
        b1 = veorq_u8(vaeseq_u8(b1, rk[rounds - 1]), rk[rounds]);
        b2 = veorq_u8(vaeseq_u8(b2, rk[rounds - 1]), rk[rounds]);
        b3 = veorq_u8(vaeseq_u8(b3, rk[rounds - 1]), rk[rounds]);
        b4 = veorq_u8(vaeseq_u8(b4, rk[rounds - 1]), rk[rounds]);
        b5 = veorq_u8(vaeseq_u8(b5, rk[rounds - 1]), rk[rounds]);
        b6 = veorq_u8(vaeseq_u8(b6, rk[rounds - 1]), rk[rounds]);
        b7 = veorq_u8(vaeseq_u8(b7, rk[rounds - 1]), rk[rounds]);

        vst1q_u8(out + pos + 0, veorq_u8(b0, vld1q_u8(in + pos + 0)));
        vst1q_u8(out + pos + 16, veorq_u8(b1, vld1q_u8(in + pos + 16)));
        vst1q_u8(out + pos + 32, veorq_u8(b2, vld1q_u8(in + pos + 32)));
        vst1q_u8(out + pos + 48, veorq_u8(b3, vld1q_u8(in + pos + 48)));
        vst1q_u8(out + pos + 64, veorq_u8(b4, vld1q_u8(in + pos + 64)));
        vst1q_u8(out + pos + 80, veorq_u8(b5, vld1q_u8(in + pos + 80)));
        vst1q_u8(out + pos + 96, veorq_u8(b6, vld1q_u8(in + pos + 96)));
        vst1q_u8(out + pos + 112, veorq_u8(b7, vld1q_u8(in + pos + 112)));
        pos += 128;
    }

    while (len - pos >= 64)
    {
        uint8x16_t b0 = vld1q_u8(counter);
        stepCtr(counter);
        uint8x16_t b1 = vld1q_u8(counter);
        stepCtr(counter);
        uint8x16_t b2 = vld1q_u8(counter);
        stepCtr(counter);
        uint8x16_t b3 = vld1q_u8(counter);
        stepCtr(counter);

        for (DInt32 r = 0; r < rounds - 1; r++)
        {
            b0 = vaesmcq_u8(vaeseq_u8(b0, rk[r]));
            b1 = vaesmcq_u8(vaeseq_u8(b1, rk[r]));
            b2 = vaesmcq_u8(vaeseq_u8(b2, rk[r]));
            b3 = vaesmcq_u8(vaeseq_u8(b3, rk[r]));
        }
        b0 = veorq_u8(vaeseq_u8(b0, rk[rounds - 1]), rk[rounds]);
        b1 = veorq_u8(vaeseq_u8(b1, rk[rounds - 1]), rk[rounds]);
        b2 = veorq_u8(vaeseq_u8(b2, rk[rounds - 1]), rk[rounds]);
        b3 = veorq_u8(vaeseq_u8(b3, rk[rounds - 1]), rk[rounds]);

        vst1q_u8(out + pos + 0, veorq_u8(b0, vld1q_u8(in + pos + 0)));
        vst1q_u8(out + pos + 16, veorq_u8(b1, vld1q_u8(in + pos + 16)));
        vst1q_u8(out + pos + 32, veorq_u8(b2, vld1q_u8(in + pos + 32)));
        vst1q_u8(out + pos + 48, veorq_u8(b3, vld1q_u8(in + pos + 48)));
        pos += 64;
    }

    while (pos < len)
    {
        uint8x16_t s = aes_enc_vec(vld1q_u8(counter), rk, rounds);
        DByte ks[16];
        vst1q_u8(ks, s);
        DInt32 take = (len - pos < 16) ? (len - pos) : 16;
        for (DInt32 i = 0; i < take; i++)
            out[pos + i] = in[pos + i] ^ ks[i];
        stepCtr(counter);
        pos += take;
        DSecureZero(ks, sizeof(ks));
    }

    DSecureZero(rk, sizeof(rk));
}

D_TARGET_CRYPTO DVoid DAESARM::CTR32_RK(const DByte rkEnc[15 * 16], DInt32 rounds, DByte counter[16], const DByte* in,
                                        DInt32 len, DByte* out)
{
    ctr_arm_common(rkEnc, rounds, counter, in, len, out, 0);
}

D_TARGET_CRYPTO DVoid DAESARM::CTR128_RK(const DByte rkEnc[15 * 16], DInt32 rounds, DByte counter[16], const DByte* in,
                                         DInt32 len, DByte* out)
{
    ctr_arm_common(rkEnc, rounds, counter, in, len, out, 1);
}

D_TARGET_CRYPTO DVoid DAESARM::CTR_LE32_RK(const DByte rkEnc[15 * 16], DInt32 rounds, DByte counter[16],
                                           const DByte* in, DInt32 len, DByte* out)
{
    ctr_arm_common(rkEnc, rounds, counter, in, len, out, 2);
}

// ------ Single-block public wrappers ------

D_TARGET_CRYPTO DVoid DAESARM::AES128_BlockEncrypt(const DByte in[16], DByte out[16], const DByte key[16])
{
    if (out == NULL) return;
    if (in == NULL || key == NULL)
    {
        DStdLib::memset(out, 0, 16);
        return;
    }
    DByte rk[15 * 16];
    ExpandEncryptKey(key, 16, rk);
    BlockEncryptRK(rk, 10, in, out);
    DSecureZero(rk, sizeof(rk));
}

D_TARGET_CRYPTO DVoid DAESARM::AES128_BlockDecrypt(const DByte in[16], DByte out[16], const DByte key[16])
{
    if (out == NULL) return;
    if (in == NULL || key == NULL)
    {
        DStdLib::memset(out, 0, 16);
        return;
    }
    DByte rkEnc[15 * 16], rkDec[15 * 16];
    ExpandEncryptKey(key, 16, rkEnc);
    ExpandDecryptKey(rkEnc, 10, rkDec);
    BlockDecryptRK(rkDec, 10, in, out);
    DSecureZero(rkEnc, sizeof(rkEnc));
    DSecureZero(rkDec, sizeof(rkDec));
}

D_TARGET_CRYPTO DVoid DAESARM::AES192_BlockEncrypt(const DByte in[16], DByte out[16], const DByte key[24])
{
    if (out == NULL) return;
    if (in == NULL || key == NULL)
    {
        DStdLib::memset(out, 0, 16);
        return;
    }
    DByte rk[15 * 16];
    ExpandEncryptKey(key, 24, rk);
    BlockEncryptRK(rk, 12, in, out);
    DSecureZero(rk, sizeof(rk));
}

D_TARGET_CRYPTO DVoid DAESARM::AES192_BlockDecrypt(const DByte in[16], DByte out[16], const DByte key[24])
{
    if (out == NULL) return;
    if (in == NULL || key == NULL)
    {
        DStdLib::memset(out, 0, 16);
        return;
    }
    DByte rkEnc[15 * 16], rkDec[15 * 16];
    ExpandEncryptKey(key, 24, rkEnc);
    ExpandDecryptKey(rkEnc, 12, rkDec);
    BlockDecryptRK(rkDec, 12, in, out);
    DSecureZero(rkEnc, sizeof(rkEnc));
    DSecureZero(rkDec, sizeof(rkDec));
}

D_TARGET_CRYPTO DVoid DAESARM::AES256_BlockEncrypt(const DByte in[16], DByte out[16], const DByte key[32])
{
    if (out == NULL) return;
    if (in == NULL || key == NULL)
    {
        DStdLib::memset(out, 0, 16);
        return;
    }
    DByte rk[15 * 16];
    ExpandEncryptKey(key, 32, rk);
    BlockEncryptRK(rk, 14, in, out);
    DSecureZero(rk, sizeof(rk));
}

D_TARGET_CRYPTO DVoid DAESARM::AES256_BlockDecrypt(const DByte in[16], DByte out[16], const DByte key[32])
{
    if (out == NULL) return;
    if (in == NULL || key == NULL)
    {
        DStdLib::memset(out, 0, 16);
        return;
    }
    DByte rkEnc[15 * 16], rkDec[15 * 16];
    ExpandEncryptKey(key, 32, rkEnc);
    ExpandDecryptKey(rkEnc, 14, rkDec);
    BlockDecryptRK(rkDec, 14, in, out);
    DSecureZero(rkEnc, sizeof(rkEnc));
    DSecureZero(rkDec, sizeof(rkDec));
}

// ------ CTR public wrappers ------

D_TARGET_CRYPTO DVoid DAESARM::AES128_CTR(const DByte key[16], DByte counter[16], const DByte* in, DInt32 len,
                                          DByte* out)
{
    if (len <= 0 || key == NULL || counter == NULL || in == NULL || out == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;
    DByte rk[15 * 16];
    ExpandEncryptKey(key, 16, rk);
    CTR32_RK(rk, 10, counter, in, len, out);
    DSecureZero(rk, sizeof(rk));
}

D_TARGET_CRYPTO DVoid DAESARM::AES192_CTR(const DByte key[24], DByte counter[16], const DByte* in, DInt32 len,
                                          DByte* out)
{
    if (len <= 0 || key == NULL || counter == NULL || in == NULL || out == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;
    DByte rk[15 * 16];
    ExpandEncryptKey(key, 24, rk);
    CTR32_RK(rk, 12, counter, in, len, out);
    DSecureZero(rk, sizeof(rk));
}

D_TARGET_CRYPTO DVoid DAESARM::AES256_CTR(const DByte key[32], DByte counter[16], const DByte* in, DInt32 len,
                                          DByte* out)
{
    if (len <= 0 || key == NULL || counter == NULL || in == NULL || out == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;
    DByte rk[15 * 16];
    ExpandEncryptKey(key, 32, rk);
    CTR32_RK(rk, 14, counter, in, len, out);
    DSecureZero(rk, sizeof(rk));
}

D_TARGET_CRYPTO DVoid DAESARM::AES128_CTR128(const DByte key[16], DByte counter[16], const DByte* in, DInt32 len,
                                             DByte* out)
{
    if (len <= 0 || key == NULL || counter == NULL || in == NULL || out == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;
    DByte rk[15 * 16];
    ExpandEncryptKey(key, 16, rk);
    CTR128_RK(rk, 10, counter, in, len, out);
    DSecureZero(rk, sizeof(rk));
}

D_TARGET_CRYPTO DVoid DAESARM::AES192_CTR128(const DByte key[24], DByte counter[16], const DByte* in, DInt32 len,
                                             DByte* out)
{
    if (len <= 0 || key == NULL || counter == NULL || in == NULL || out == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;
    DByte rk[15 * 16];
    ExpandEncryptKey(key, 24, rk);
    CTR128_RK(rk, 12, counter, in, len, out);
    DSecureZero(rk, sizeof(rk));
}

D_TARGET_CRYPTO DVoid DAESARM::AES256_CTR128(const DByte key[32], DByte counter[16], const DByte* in, DInt32 len,
                                             DByte* out)
{
    if (len <= 0 || key == NULL || counter == NULL || in == NULL || out == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;
    DByte rk[15 * 16];
    ExpandEncryptKey(key, 32, rk);
    CTR128_RK(rk, 14, counter, in, len, out);
    DSecureZero(rk, sizeof(rk));
}

// ------ CBC / CFB / OFB / XTS parameterized kernels ------

[[maybe_unused]] static D_TARGET_CRYPTO DVoid cbc_encrypt_arm(const DByte* key, DInt32 keyBytes, DInt32 rounds,
                                                              DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    if (len <= 0 || (len % 16) != 0 || key == NULL || iv == NULL || in == NULL || out == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    DByte rkBytes[15 * 16];
    DAESARM::ExpandEncryptKey(key, keyBytes, rkBytes);
    uint8x16_t rk[15];
    load_rk_vec(rkBytes, rounds, rk);

    uint8x16_t prev = vld1q_u8(iv);
    for (DInt32 pos = 0; pos < len; pos += 16)
    {
        prev = aes_enc_vec(veorq_u8(vld1q_u8(in + pos), prev), rk, rounds);
        vst1q_u8(out + pos, prev);
    }
    vst1q_u8(iv, prev);
    DSecureZero(rk, sizeof(rk));
    DSecureZero(rkBytes, sizeof(rkBytes));
}

[[maybe_unused]] static D_TARGET_CRYPTO DVoid cbc_decrypt_arm(const DByte* key, DInt32 keyBytes, DInt32 rounds,
                                                              DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    if (len <= 0 || (len % 16) != 0 || key == NULL || iv == NULL || in == NULL || out == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    DByte rkEncBytes[15 * 16], rkDecBytes[15 * 16];
    DAESARM::ExpandEncryptKey(key, keyBytes, rkEncBytes);
    DAESARM::ExpandDecryptKey(rkEncBytes, rounds, rkDecBytes);
    uint8x16_t rk[15];
    load_rk_vec(rkDecBytes, rounds, rk);

    uint8x16_t prev = vld1q_u8(iv);
    DInt32 pos = 0;
    while (pos + 64 <= len)
    {
        uint8x16_t c0 = vld1q_u8(in + pos + 0);
        uint8x16_t c1 = vld1q_u8(in + pos + 16);
        uint8x16_t c2 = vld1q_u8(in + pos + 32);
        uint8x16_t c3 = vld1q_u8(in + pos + 48);

        uint8x16_t b0 = c0, b1 = c1, b2 = c2, b3 = c3;
        for (DInt32 r = 0; r < rounds - 1; r++)
        {
            b0 = vaesimcq_u8(vaesdq_u8(b0, rk[r]));
            b1 = vaesimcq_u8(vaesdq_u8(b1, rk[r]));
            b2 = vaesimcq_u8(vaesdq_u8(b2, rk[r]));
            b3 = vaesimcq_u8(vaesdq_u8(b3, rk[r]));
        }
        b0 = veorq_u8(vaesdq_u8(b0, rk[rounds - 1]), rk[rounds]);
        b1 = veorq_u8(vaesdq_u8(b1, rk[rounds - 1]), rk[rounds]);
        b2 = veorq_u8(vaesdq_u8(b2, rk[rounds - 1]), rk[rounds]);
        b3 = veorq_u8(vaesdq_u8(b3, rk[rounds - 1]), rk[rounds]);

        vst1q_u8(out + pos + 0, veorq_u8(b0, prev));
        vst1q_u8(out + pos + 16, veorq_u8(b1, c0));
        vst1q_u8(out + pos + 32, veorq_u8(b2, c1));
        vst1q_u8(out + pos + 48, veorq_u8(b3, c2));
        prev = c3;
        pos += 64;
    }
    while (pos + 16 <= len)
    {
        uint8x16_t c = vld1q_u8(in + pos);
        vst1q_u8(out + pos, veorq_u8(aes_dec_vec(c, rk, rounds), prev));
        prev = c;
        pos += 16;
    }
    vst1q_u8(iv, prev);
    DSecureZero(rk, sizeof(rk));
    DSecureZero(rkEncBytes, sizeof(rkEncBytes));
    DSecureZero(rkDecBytes, sizeof(rkDecBytes));
}

[[maybe_unused]] static D_TARGET_CRYPTO DVoid cfb_encrypt_arm(const DByte* key, DInt32 keyBytes, DInt32 rounds,
                                                              DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    if (len <= 0 || (len % 16) != 0 || key == NULL || iv == NULL || in == NULL || out == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    DByte rkBytes[15 * 16];
    DAESARM::ExpandEncryptKey(key, keyBytes, rkBytes);
    uint8x16_t rk[15];
    load_rk_vec(rkBytes, rounds, rk);

    uint8x16_t prev = vld1q_u8(iv);
    for (DInt32 pos = 0; pos < len; pos += 16)
    {
        uint8x16_t c = veorq_u8(aes_enc_vec(prev, rk, rounds), vld1q_u8(in + pos));
        vst1q_u8(out + pos, c);
        prev = c;
    }
    vst1q_u8(iv, prev);
    DSecureZero(rk, sizeof(rk));
    DSecureZero(rkBytes, sizeof(rkBytes));
}

[[maybe_unused]] static D_TARGET_CRYPTO DVoid cfb_decrypt_arm(const DByte* key, DInt32 keyBytes, DInt32 rounds,
                                                              DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    if (len <= 0 || (len % 16) != 0 || key == NULL || iv == NULL || in == NULL || out == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    DByte rkBytes[15 * 16];
    DAESARM::ExpandEncryptKey(key, keyBytes, rkBytes);
    uint8x16_t rk[15];
    load_rk_vec(rkBytes, rounds, rk);

    uint8x16_t prev = vld1q_u8(iv);
    DInt32 pos = 0;
    while (pos + 64 <= len)
    {
        uint8x16_t c0 = vld1q_u8(in + pos + 0);
        uint8x16_t c1 = vld1q_u8(in + pos + 16);
        uint8x16_t c2 = vld1q_u8(in + pos + 32);
        uint8x16_t c3 = vld1q_u8(in + pos + 48);

        uint8x16_t b0 = prev, b1 = c0, b2 = c1, b3 = c2;
        for (DInt32 r = 0; r < rounds - 1; r++)
        {
            b0 = vaesmcq_u8(vaeseq_u8(b0, rk[r]));
            b1 = vaesmcq_u8(vaeseq_u8(b1, rk[r]));
            b2 = vaesmcq_u8(vaeseq_u8(b2, rk[r]));
            b3 = vaesmcq_u8(vaeseq_u8(b3, rk[r]));
        }
        b0 = veorq_u8(vaeseq_u8(b0, rk[rounds - 1]), rk[rounds]);
        b1 = veorq_u8(vaeseq_u8(b1, rk[rounds - 1]), rk[rounds]);
        b2 = veorq_u8(vaeseq_u8(b2, rk[rounds - 1]), rk[rounds]);
        b3 = veorq_u8(vaeseq_u8(b3, rk[rounds - 1]), rk[rounds]);

        vst1q_u8(out + pos + 0, veorq_u8(b0, c0));
        vst1q_u8(out + pos + 16, veorq_u8(b1, c1));
        vst1q_u8(out + pos + 32, veorq_u8(b2, c2));
        vst1q_u8(out + pos + 48, veorq_u8(b3, c3));
        prev = c3;
        pos += 64;
    }
    while (pos + 16 <= len)
    {
        uint8x16_t c = vld1q_u8(in + pos);
        vst1q_u8(out + pos, veorq_u8(aes_enc_vec(prev, rk, rounds), c));
        prev = c;
        pos += 16;
    }
    vst1q_u8(iv, prev);
    DSecureZero(rk, sizeof(rk));
    DSecureZero(rkBytes, sizeof(rkBytes));
}

[[maybe_unused]] static D_TARGET_CRYPTO DVoid ofb_arm(const DByte* key, DInt32 keyBytes, DInt32 rounds, DByte iv[16],
                                                      const DByte* in, DInt32 len, DByte* out)
{
    if (len <= 0 || (len % 16) != 0 || key == NULL || iv == NULL || in == NULL || out == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    DByte rkBytes[15 * 16];
    DAESARM::ExpandEncryptKey(key, keyBytes, rkBytes);
    uint8x16_t rk[15];
    load_rk_vec(rkBytes, rounds, rk);

    uint8x16_t o = vld1q_u8(iv);
    for (DInt32 pos = 0; pos < len; pos += 16)
    {
        o = aes_enc_vec(o, rk, rounds);
        vst1q_u8(out + pos, veorq_u8(o, vld1q_u8(in + pos)));
    }
    vst1q_u8(iv, o);
    DSecureZero(rk, sizeof(rk));
    DSecureZero(rkBytes, sizeof(rkBytes));
}

[[maybe_unused]] static D_TARGET_CRYPTO DVoid xts_encrypt_arm(const DByte* k1, const DByte* k2, DInt32 keyBytes,
                                                              DInt32 rounds, const DByte tweak[16], const DByte* in,
                                                              DInt32 len, DByte* out)
{
    if (len < 16 || (len % 16) != 0 || k1 == NULL || k2 == NULL || tweak == NULL || in == NULL || out == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    DByte rk1Bytes[15 * 16], rk2Bytes[15 * 16];
    DAESARM::ExpandEncryptKey(k1, keyBytes, rk1Bytes);
    DAESARM::ExpandEncryptKey(k2, keyBytes, rk2Bytes);
    uint8x16_t rk1[15], rk2[15];
    load_rk_vec(rk1Bytes, rounds, rk1);
    load_rk_vec(rk2Bytes, rounds, rk2);

    uint8x16_t T = aes_enc_vec(vld1q_u8(tweak), rk2, rounds);
    DInt32 pos = 0;
    while (pos + 64 <= len)
    {
        uint8x16_t T0 = T;
        T = xts_gf_shift(T);
        uint8x16_t T1 = T;
        T = xts_gf_shift(T);
        uint8x16_t T2 = T;
        T = xts_gf_shift(T);
        uint8x16_t T3 = T;

        uint8x16_t b0 = veorq_u8(vld1q_u8(in + pos + 0), T0);
        uint8x16_t b1 = veorq_u8(vld1q_u8(in + pos + 16), T1);
        uint8x16_t b2 = veorq_u8(vld1q_u8(in + pos + 32), T2);
        uint8x16_t b3 = veorq_u8(vld1q_u8(in + pos + 48), T3);
        for (DInt32 r = 0; r < rounds - 1; r++)
        {
            b0 = vaesmcq_u8(vaeseq_u8(b0, rk1[r]));
            b1 = vaesmcq_u8(vaeseq_u8(b1, rk1[r]));
            b2 = vaesmcq_u8(vaeseq_u8(b2, rk1[r]));
            b3 = vaesmcq_u8(vaeseq_u8(b3, rk1[r]));
        }
        vst1q_u8(out + pos + 0, veorq_u8(veorq_u8(vaeseq_u8(b0, rk1[rounds - 1]), rk1[rounds]), T0));
        vst1q_u8(out + pos + 16, veorq_u8(veorq_u8(vaeseq_u8(b1, rk1[rounds - 1]), rk1[rounds]), T1));
        vst1q_u8(out + pos + 32, veorq_u8(veorq_u8(vaeseq_u8(b2, rk1[rounds - 1]), rk1[rounds]), T2));
        vst1q_u8(out + pos + 48, veorq_u8(veorq_u8(vaeseq_u8(b3, rk1[rounds - 1]), rk1[rounds]), T3));

        T = xts_gf_shift(T);
        pos += 64;
    }
    while (pos + 16 <= len)
    {
        uint8x16_t s = aes_enc_vec(veorq_u8(vld1q_u8(in + pos), T), rk1, rounds);
        vst1q_u8(out + pos, veorq_u8(s, T));
        T = xts_gf_shift(T);
        pos += 16;
    }

    DSecureZero(&T, sizeof(T));
    DSecureZero(rk1, sizeof(rk1));
    DSecureZero(rk2, sizeof(rk2));
    DSecureZero(rk1Bytes, sizeof(rk1Bytes));
    DSecureZero(rk2Bytes, sizeof(rk2Bytes));
}

[[maybe_unused]] static D_TARGET_CRYPTO DVoid xts_decrypt_arm(const DByte* k1, const DByte* k2, DInt32 keyBytes,
                                                              DInt32 rounds, const DByte tweak[16], const DByte* in,
                                                              DInt32 len, DByte* out)
{
    if (len < 16 || (len % 16) != 0 || k1 == NULL || k2 == NULL || tweak == NULL || in == NULL || out == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    DByte rk1EncBytes[15 * 16], rk1DecBytes[15 * 16], rk2Bytes[15 * 16];
    DAESARM::ExpandEncryptKey(k1, keyBytes, rk1EncBytes);
    DAESARM::ExpandDecryptKey(rk1EncBytes, rounds, rk1DecBytes);
    DAESARM::ExpandEncryptKey(k2, keyBytes, rk2Bytes);
    uint8x16_t rk1[15], rk2[15];
    load_rk_vec(rk1DecBytes, rounds, rk1);
    load_rk_vec(rk2Bytes, rounds, rk2);

    uint8x16_t T = aes_enc_vec(vld1q_u8(tweak), rk2, rounds);
    DInt32 pos = 0;
    while (pos + 64 <= len)
    {
        uint8x16_t T0 = T;
        T = xts_gf_shift(T);
        uint8x16_t T1 = T;
        T = xts_gf_shift(T);
        uint8x16_t T2 = T;
        T = xts_gf_shift(T);
        uint8x16_t T3 = T;

        uint8x16_t b0 = veorq_u8(vld1q_u8(in + pos + 0), T0);
        uint8x16_t b1 = veorq_u8(vld1q_u8(in + pos + 16), T1);
        uint8x16_t b2 = veorq_u8(vld1q_u8(in + pos + 32), T2);
        uint8x16_t b3 = veorq_u8(vld1q_u8(in + pos + 48), T3);
        for (DInt32 r = 0; r < rounds - 1; r++)
        {
            b0 = vaesimcq_u8(vaesdq_u8(b0, rk1[r]));
            b1 = vaesimcq_u8(vaesdq_u8(b1, rk1[r]));
            b2 = vaesimcq_u8(vaesdq_u8(b2, rk1[r]));
            b3 = vaesimcq_u8(vaesdq_u8(b3, rk1[r]));
        }
        vst1q_u8(out + pos + 0, veorq_u8(veorq_u8(vaesdq_u8(b0, rk1[rounds - 1]), rk1[rounds]), T0));
        vst1q_u8(out + pos + 16, veorq_u8(veorq_u8(vaesdq_u8(b1, rk1[rounds - 1]), rk1[rounds]), T1));
        vst1q_u8(out + pos + 32, veorq_u8(veorq_u8(vaesdq_u8(b2, rk1[rounds - 1]), rk1[rounds]), T2));
        vst1q_u8(out + pos + 48, veorq_u8(veorq_u8(vaesdq_u8(b3, rk1[rounds - 1]), rk1[rounds]), T3));

        T = xts_gf_shift(T);
        pos += 64;
    }
    while (pos + 16 <= len)
    {
        uint8x16_t s = aes_dec_vec(veorq_u8(vld1q_u8(in + pos), T), rk1, rounds);
        vst1q_u8(out + pos, veorq_u8(s, T));
        T = xts_gf_shift(T);
        pos += 16;
    }

    DSecureZero(&T, sizeof(T));
    DSecureZero(rk1, sizeof(rk1));
    DSecureZero(rk2, sizeof(rk2));
    DSecureZero(rk1EncBytes, sizeof(rk1EncBytes));
    DSecureZero(rk1DecBytes, sizeof(rk1DecBytes));
    DSecureZero(rk2Bytes, sizeof(rk2Bytes));
}

D_TARGET_CRYPTO DVoid DAESARM::AES128_CBC_Encrypt(const DByte key[16], DByte iv[16], const DByte* in, DInt32 len,
                                                  DByte* out)
{
    cbc_encrypt_arm(key, 16, 10, iv, in, len, out);
}
D_TARGET_CRYPTO DVoid DAESARM::AES192_CBC_Encrypt(const DByte key[24], DByte iv[16], const DByte* in, DInt32 len,
                                                  DByte* out)
{
    cbc_encrypt_arm(key, 24, 12, iv, in, len, out);
}
D_TARGET_CRYPTO DVoid DAESARM::AES256_CBC_Encrypt(const DByte key[32], DByte iv[16], const DByte* in, DInt32 len,
                                                  DByte* out)
{
    cbc_encrypt_arm(key, 32, 14, iv, in, len, out);
}

D_TARGET_CRYPTO DVoid DAESARM::AES128_CBC_Decrypt(const DByte key[16], DByte iv[16], const DByte* in, DInt32 len,
                                                  DByte* out)
{
    cbc_decrypt_arm(key, 16, 10, iv, in, len, out);
}
D_TARGET_CRYPTO DVoid DAESARM::AES192_CBC_Decrypt(const DByte key[24], DByte iv[16], const DByte* in, DInt32 len,
                                                  DByte* out)
{
    cbc_decrypt_arm(key, 24, 12, iv, in, len, out);
}
D_TARGET_CRYPTO DVoid DAESARM::AES256_CBC_Decrypt(const DByte key[32], DByte iv[16], const DByte* in, DInt32 len,
                                                  DByte* out)
{
    cbc_decrypt_arm(key, 32, 14, iv, in, len, out);
}

D_TARGET_CRYPTO DVoid DAESARM::AES128_CFB_Encrypt(const DByte key[16], DByte iv[16], const DByte* in, DInt32 len,
                                                  DByte* out)
{
    cfb_encrypt_arm(key, 16, 10, iv, in, len, out);
}
D_TARGET_CRYPTO DVoid DAESARM::AES192_CFB_Encrypt(const DByte key[24], DByte iv[16], const DByte* in, DInt32 len,
                                                  DByte* out)
{
    cfb_encrypt_arm(key, 24, 12, iv, in, len, out);
}
D_TARGET_CRYPTO DVoid DAESARM::AES256_CFB_Encrypt(const DByte key[32], DByte iv[16], const DByte* in, DInt32 len,
                                                  DByte* out)
{
    cfb_encrypt_arm(key, 32, 14, iv, in, len, out);
}

D_TARGET_CRYPTO DVoid DAESARM::AES128_CFB_Decrypt(const DByte key[16], DByte iv[16], const DByte* in, DInt32 len,
                                                  DByte* out)
{
    cfb_decrypt_arm(key, 16, 10, iv, in, len, out);
}
D_TARGET_CRYPTO DVoid DAESARM::AES192_CFB_Decrypt(const DByte key[24], DByte iv[16], const DByte* in, DInt32 len,
                                                  DByte* out)
{
    cfb_decrypt_arm(key, 24, 12, iv, in, len, out);
}
D_TARGET_CRYPTO DVoid DAESARM::AES256_CFB_Decrypt(const DByte key[32], DByte iv[16], const DByte* in, DInt32 len,
                                                  DByte* out)
{
    cfb_decrypt_arm(key, 32, 14, iv, in, len, out);
}

D_TARGET_CRYPTO DVoid DAESARM::AES128_OFB(const DByte key[16], DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    ofb_arm(key, 16, 10, iv, in, len, out);
}
D_TARGET_CRYPTO DVoid DAESARM::AES192_OFB(const DByte key[24], DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    ofb_arm(key, 24, 12, iv, in, len, out);
}
D_TARGET_CRYPTO DVoid DAESARM::AES256_OFB(const DByte key[32], DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    ofb_arm(key, 32, 14, iv, in, len, out);
}

D_TARGET_CRYPTO DVoid DAESARM::AES128_XTS_Encrypt(const DByte k1[16], const DByte k2[16], const DByte tweak[16],
                                                  const DByte* in, DInt32 len, DByte* out)
{
    xts_encrypt_arm(k1, k2, 16, 10, tweak, in, len, out);
}
D_TARGET_CRYPTO DVoid DAESARM::AES128_XTS_Decrypt(const DByte k1[16], const DByte k2[16], const DByte tweak[16],
                                                  const DByte* in, DInt32 len, DByte* out)
{
    xts_decrypt_arm(k1, k2, 16, 10, tweak, in, len, out);
}
D_TARGET_CRYPTO DVoid DAESARM::AES256_XTS_Encrypt(const DByte k1[32], const DByte k2[32], const DByte tweak[16],
                                                  const DByte* in, DInt32 len, DByte* out)
{
    xts_encrypt_arm(k1, k2, 32, 14, tweak, in, len, out);
}
D_TARGET_CRYPTO DVoid DAESARM::AES256_XTS_Decrypt(const DByte k1[32], const DByte k2[32], const DByte tweak[16],
                                                  const DByte* in, DInt32 len, DByte* out)
{
    xts_decrypt_arm(k1, k2, 32, 14, tweak, in, len, out);
}

#else  // !HAVE_ARMAES

static inline DVoid zero_stub_arm(DByte* out, DInt32 len)
{
    if (out != NULL && len > 0) DStdLib::memset(out, 0, (DSizeT)len);
}

DVoid DAESARM::ExpandEncryptKey(const DByte*, DInt32, DByte rkEnc[15 * 16])
{
    zero_stub_arm(rkEnc, 15 * 16);
}
DVoid DAESARM::ExpandDecryptKey(const DByte[15 * 16], DInt32, DByte rkDec[15 * 16])
{
    zero_stub_arm(rkDec, 15 * 16);
}
DVoid DAESARM::BlockEncryptRK(const DByte[15 * 16], DInt32, const DByte[16], DByte out[16])
{
    zero_stub_arm(out, 16);
}
DVoid DAESARM::BlockDecryptRK(const DByte[15 * 16], DInt32, const DByte[16], DByte out[16])
{
    zero_stub_arm(out, 16);
}
DVoid DAESARM::ECB_EncryptRK(const DByte[15 * 16], DInt32, const DByte*, DInt32 len, DByte* out)
{
    zero_stub_arm(out, len);
}
DVoid DAESARM::ECB_DecryptRK(const DByte[15 * 16], DInt32, const DByte*, DInt32 len, DByte* out)
{
    zero_stub_arm(out, len);
}
DVoid DAESARM::CTR32_RK(const DByte[15 * 16], DInt32, DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub_arm(out, len);
}
DVoid DAESARM::CTR128_RK(const DByte[15 * 16], DInt32, DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub_arm(out, len);
}
DVoid DAESARM::CTR_LE32_RK(const DByte[15 * 16], DInt32, DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub_arm(out, len);
}

DVoid DAESARM::AES128_BlockEncrypt(const DByte[16], DByte out[16], const DByte[16])
{
    zero_stub_arm(out, 16);
}
DVoid DAESARM::AES128_BlockDecrypt(const DByte[16], DByte out[16], const DByte[16])
{
    zero_stub_arm(out, 16);
}
DVoid DAESARM::AES192_BlockEncrypt(const DByte[16], DByte out[16], const DByte[24])
{
    zero_stub_arm(out, 16);
}
DVoid DAESARM::AES192_BlockDecrypt(const DByte[16], DByte out[16], const DByte[24])
{
    zero_stub_arm(out, 16);
}
DVoid DAESARM::AES256_BlockEncrypt(const DByte[16], DByte out[16], const DByte[32])
{
    zero_stub_arm(out, 16);
}
DVoid DAESARM::AES256_BlockDecrypt(const DByte[16], DByte out[16], const DByte[32])
{
    zero_stub_arm(out, 16);
}

DVoid DAESARM::AES128_CTR(const DByte[16], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub_arm(out, len);
}
DVoid DAESARM::AES192_CTR(const DByte[24], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub_arm(out, len);
}
DVoid DAESARM::AES256_CTR(const DByte[32], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub_arm(out, len);
}
DVoid DAESARM::AES128_CTR128(const DByte[16], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub_arm(out, len);
}
DVoid DAESARM::AES192_CTR128(const DByte[24], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub_arm(out, len);
}
DVoid DAESARM::AES256_CTR128(const DByte[32], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub_arm(out, len);
}

DVoid DAESARM::AES128_CBC_Encrypt(const DByte[16], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub_arm(out, len);
}
DVoid DAESARM::AES192_CBC_Encrypt(const DByte[24], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub_arm(out, len);
}
DVoid DAESARM::AES256_CBC_Encrypt(const DByte[32], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub_arm(out, len);
}
DVoid DAESARM::AES128_CBC_Decrypt(const DByte[16], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub_arm(out, len);
}
DVoid DAESARM::AES192_CBC_Decrypt(const DByte[24], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub_arm(out, len);
}
DVoid DAESARM::AES256_CBC_Decrypt(const DByte[32], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub_arm(out, len);
}

DVoid DAESARM::AES128_CFB_Encrypt(const DByte[16], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub_arm(out, len);
}
DVoid DAESARM::AES192_CFB_Encrypt(const DByte[24], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub_arm(out, len);
}
DVoid DAESARM::AES256_CFB_Encrypt(const DByte[32], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub_arm(out, len);
}
DVoid DAESARM::AES128_CFB_Decrypt(const DByte[16], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub_arm(out, len);
}
DVoid DAESARM::AES192_CFB_Decrypt(const DByte[24], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub_arm(out, len);
}
DVoid DAESARM::AES256_CFB_Decrypt(const DByte[32], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub_arm(out, len);
}

DVoid DAESARM::AES128_OFB(const DByte[16], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub_arm(out, len);
}
DVoid DAESARM::AES192_OFB(const DByte[24], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub_arm(out, len);
}
DVoid DAESARM::AES256_OFB(const DByte[32], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub_arm(out, len);
}

DVoid DAESARM::AES128_XTS_Encrypt(const DByte[16], const DByte[16], const DByte[16], const DByte*, DInt32 len,
                                  DByte* out)
{
    zero_stub_arm(out, len);
}
DVoid DAESARM::AES128_XTS_Decrypt(const DByte[16], const DByte[16], const DByte[16], const DByte*, DInt32 len,
                                  DByte* out)
{
    zero_stub_arm(out, len);
}
DVoid DAESARM::AES256_XTS_Encrypt(const DByte[32], const DByte[32], const DByte[16], const DByte*, DInt32 len,
                                  DByte* out)
{
    zero_stub_arm(out, len);
}
DVoid DAESARM::AES256_XTS_Decrypt(const DByte[32], const DByte[32], const DByte[16], const DByte*, DInt32 len,
                                  DByte* out)
{
    zero_stub_arm(out, len);
}

#endif
