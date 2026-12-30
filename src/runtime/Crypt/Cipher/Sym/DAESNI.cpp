//
//  DAESNI.cpp
//
//  Intel/AMD x86/x86_64 AES-NI + SSE2 accelerated AES-128 / AES-192 / AES-256
//  single-block primitives, pre-expanded round-key kernels, and bulk modes.
//
//  All functions use __attribute__((target("aes,sse2"))) on GCC/Clang (zero
//  SSSE3 instructions emitted) and D_ARCH_X86_ANY so both 64-bit x86_64 and
//  32-bit x86 builds get full hardware acceleration, while Windows ARM64EC
//  cleanly compiles the safe fallback stubs.
//

#include "DAESNI.h"
#include "Crypt/Misc/DSecureCompare.h"
#include "Base/DStdLib.h"
#include "Base/DByteOrder.h"

#if defined(D_ARCH_X86_ANY)
#include <wmmintrin.h>  // AES-NI + PCLMULQDQ
#include <tmmintrin.h>  // SSSE3 (used strictly inside D_TARGET_GCM_STITCHED)
#include <emmintrin.h>  // SSE2
#define HAVE_AESNI 1
#else
#define HAVE_AESNI 0
#endif

#if HAVE_AESNI

#if defined(D_CC_GCC) || defined(D_CC_CLANG)
#define D_TARGET_AESNI __attribute__((target("aes,sse2")))
#define D_TARGET_GCM_STITCHED __attribute__((target("aes,pclmul,ssse3,sse2")))
#else
#define D_TARGET_AESNI
#define D_TARGET_GCM_STITCHED
#endif

// ------ Key schedule helpers ------

[[maybe_unused]] D_TARGET_AESNI static __m128i aes128_keygen_step(__m128i rk, __m128i temp)
{
    temp = _mm_shuffle_epi32(temp, 0xff);
    rk = _mm_xor_si128(rk, _mm_slli_si128(rk, 4));
    rk = _mm_xor_si128(rk, _mm_slli_si128(rk, 4));
    rk = _mm_xor_si128(rk, _mm_slli_si128(rk, 4));
    return _mm_xor_si128(rk, temp);
}

[[maybe_unused]] D_TARGET_AESNI static DVoid aes128_expand_enc(const DByte key[16], __m128i rk[11])
{
    rk[0] = _mm_loadu_si128((const __m128i*)key);
    rk[1] = aes128_keygen_step(rk[0], _mm_aeskeygenassist_si128(rk[0], 0x01));
    rk[2] = aes128_keygen_step(rk[1], _mm_aeskeygenassist_si128(rk[1], 0x02));
    rk[3] = aes128_keygen_step(rk[2], _mm_aeskeygenassist_si128(rk[2], 0x04));
    rk[4] = aes128_keygen_step(rk[3], _mm_aeskeygenassist_si128(rk[3], 0x08));
    rk[5] = aes128_keygen_step(rk[4], _mm_aeskeygenassist_si128(rk[4], 0x10));
    rk[6] = aes128_keygen_step(rk[5], _mm_aeskeygenassist_si128(rk[5], 0x20));
    rk[7] = aes128_keygen_step(rk[6], _mm_aeskeygenassist_si128(rk[6], 0x40));
    rk[8] = aes128_keygen_step(rk[7], _mm_aeskeygenassist_si128(rk[7], 0x80));
    rk[9] = aes128_keygen_step(rk[8], _mm_aeskeygenassist_si128(rk[8], 0x1b));
    rk[10] = aes128_keygen_step(rk[9], _mm_aeskeygenassist_si128(rk[9], 0x36));
}

[[maybe_unused]] D_TARGET_AESNI static DVoid aes192_expand_enc(const DByte key[24], __m128i rk[13])
{
    DByte W[208];
    for (DInt32 i = 0; i < 24; i++)
        W[i] = key[i];
    DByte rcon = 0x01;
    for (DInt32 i = 6; i < 52; i++)
    {
        DByte t[4];
        for (DInt32 j = 0; j < 4; j++)
            t[j] = W[(i - 1) * 4 + j];
        if (i % 6 == 0)
        {
            DUInt32 rw = (DUInt32)t[1] | ((DUInt32)t[2] << 8) | ((DUInt32)t[3] << 16) | ((DUInt32)t[0] << 24);
            __m128i s = _mm_aesenclast_si128(_mm_set1_epi32((DInt32)rw), _mm_setzero_si128());
            DUInt32 sw = (DUInt32)_mm_cvtsi128_si32(s);
            t[0] = (DByte)((sw & 0xFFu) ^ rcon);
            t[1] = (DByte)((sw >> 8) & 0xFFu);
            t[2] = (DByte)((sw >> 16) & 0xFFu);
            t[3] = (DByte)((sw >> 24) & 0xFFu);
            rcon = (DByte)((rcon << 1) ^ (0x1Bu & (0u - (DUInt32)(rcon >> 7))));
        }
        for (DInt32 j = 0; j < 4; j++)
            W[i * 4 + j] = (DByte)(W[(i - 6) * 4 + j] ^ t[j]);
        DSecureZero(t, sizeof(t));
    }
    for (DInt32 i = 0; i < 13; i++)
        rk[i] = _mm_loadu_si128((const __m128i*)(W + i * 16));
    DSecureZero(W, sizeof(W));
}

[[maybe_unused]] D_TARGET_AESNI static DVoid aes256_keygen_high_assist(__m128i* rk_a, __m128i temp)
{
    temp = _mm_shuffle_epi32(temp, 0xff);
    __m128i a = *rk_a;
    a = _mm_xor_si128(a, _mm_slli_si128(a, 4));
    a = _mm_xor_si128(a, _mm_slli_si128(a, 4));
    a = _mm_xor_si128(a, _mm_slli_si128(a, 4));
    *rk_a = _mm_xor_si128(a, temp);
}

[[maybe_unused]] D_TARGET_AESNI static DVoid aes256_keygen_low(__m128i* rk_a, __m128i* rk_b)
{
    __m128i temp = _mm_aeskeygenassist_si128(*rk_a, 0x00);
    temp = _mm_shuffle_epi32(temp, 0xaa);
    __m128i b = *rk_b;
    b = _mm_xor_si128(b, _mm_slli_si128(b, 4));
    b = _mm_xor_si128(b, _mm_slli_si128(b, 4));
    b = _mm_xor_si128(b, _mm_slli_si128(b, 4));
    *rk_b = _mm_xor_si128(b, temp);
}

#define AES256_KS_PAIR(idx_a, idx_b, RCON)                                              \
    do                                                                                  \
    {                                                                                   \
        __m128i ta = rk[(idx_a)];                                                       \
        aes256_keygen_high_assist(&ta, _mm_aeskeygenassist_si128(rk[(idx_b)], (RCON))); \
        rk[(idx_a) + 2] = ta;                                                           \
        __m128i tb = rk[(idx_b)];                                                       \
        ta = rk[(idx_a) + 2];                                                           \
        aes256_keygen_low(&ta, &tb);                                                    \
        rk[(idx_b) + 2] = tb;                                                           \
    } while (0)

[[maybe_unused]] D_TARGET_AESNI static DVoid aes256_expand_enc(const DByte key[32], __m128i rk[15])
{
    rk[0] = _mm_loadu_si128((const __m128i*)(key + 0));
    rk[1] = _mm_loadu_si128((const __m128i*)(key + 16));
    AES256_KS_PAIR(0, 1, 0x01);
    AES256_KS_PAIR(2, 3, 0x02);
    AES256_KS_PAIR(4, 5, 0x04);
    AES256_KS_PAIR(6, 7, 0x08);
    AES256_KS_PAIR(8, 9, 0x10);
    AES256_KS_PAIR(10, 11, 0x20);
    __m128i ta = rk[12];
    aes256_keygen_high_assist(&ta, _mm_aeskeygenassist_si128(rk[13], 0x40));
    rk[14] = ta;
}

#undef AES256_KS_PAIR

[[maybe_unused]] D_TARGET_AESNI static DVoid aes_expand_dec_vec(const __m128i* enc_rk, DInt32 rounds, __m128i* dec_rk)
{
    dec_rk[0] = enc_rk[rounds];
    dec_rk[rounds] = enc_rk[0];
    for (DInt32 i = 1; i < rounds; i++)
        dec_rk[i] = _mm_aesimc_si128(enc_rk[rounds - i]);
}

[[maybe_unused]] D_TARGET_AESNI static DVoid load_rk_vec(const DByte rkBytes[15 * 16], DInt32 rounds, __m128i rk[15])
{
    for (DInt32 i = 0; i <= rounds; i++)
        rk[i] = _mm_loadu_si128((const __m128i*)(rkBytes + i * 16));
}

// ------ Counter & XTS pure-SSE2 helpers ------

[[maybe_unused]] D_TARGET_AESNI static inline DVoid ctr_inc32_be(DByte counter[16])
{
    DUInt32 c = DByteOrder::LoadBE32(counter + 12);
    c++;
    DByteOrder::StoreBE32(counter + 12, c);
}

[[maybe_unused]] D_TARGET_AESNI static inline DVoid ctr_inc128_be(DByte counter[16])
{
    for (DInt32 i = 15; i >= 0; i--)
    {
        counter[i]++;
        if (counter[i] != 0) break;
    }
}

[[maybe_unused]] D_TARGET_AESNI static inline DVoid ctr_inc_le32(DByte counter[16])
{
    DUInt32 c = DByteOrder::LoadLE32(counter);
    c++;
    DByteOrder::StoreLE32(counter, c);
}

// Pure SSE2 register-only XTS GF(2^128) multiply by alpha (x):
// shifts 128-bit LE polynomial left by 1 bit and XORs 0x87 into byte 0 on MSB carry.
[[maybe_unused]] D_TARGET_AESNI static inline DVoid xts_gf_shift(__m128i& T)
{
    __m128i c64 = _mm_srli_epi64(_mm_slli_si128(T, 8), 63);
    __m128i msb = _mm_srai_epi32(_mm_shuffle_epi32(T, 0xff), 31);
    __m128i red = _mm_and_si128(msb, _mm_set_epi32(0, 0, 0, 0x87));
    T = _mm_xor_si128(_mm_or_si128(_mm_add_epi64(T, T), c64), red);
}

// ------ Pre-expanded Round-Key Kernels ------

D_TARGET_AESNI DVoid DAESNI::ExpandEncryptKey(const DByte* key, DInt32 keyBytes, DByte rkEnc[15 * 16])
{
    if (rkEnc == NULL) return;
    DStdLib::memset(rkEnc, 0, 15 * 16);
    if (key == NULL) return;

    __m128i rk[15] = {};
    DInt32 rounds = 0;
    if (keyBytes == 16)
    {
        aes128_expand_enc(key, rk);
        rounds = 10;
    }
    else if (keyBytes == 24)
    {
        aes192_expand_enc(key, rk);
        rounds = 12;
    }
    else if (keyBytes == 32)
    {
        aes256_expand_enc(key, rk);
        rounds = 14;
    }
    else
    {
        return;
    }

    for (DInt32 i = 0; i <= rounds; i++)
        _mm_storeu_si128((__m128i*)(rkEnc + i * 16), rk[i]);
    DSecureZero(rk, sizeof(rk));
}

D_TARGET_AESNI DVoid DAESNI::ExpandDecryptKey(const DByte rkEnc[15 * 16], DInt32 rounds, DByte rkDec[15 * 16])
{
    if (rkDec == NULL) return;
    DStdLib::memset(rkDec, 0, 15 * 16);
    if (rkEnc == NULL || (rounds != 10 && rounds != 12 && rounds != 14)) return;

    __m128i enc[15] = {}, dec[15] = {};
    load_rk_vec(rkEnc, rounds, enc);
    aes_expand_dec_vec(enc, rounds, dec);
    for (DInt32 i = 0; i <= rounds; i++)
        _mm_storeu_si128((__m128i*)(rkDec + i * 16), dec[i]);
    DSecureZero(enc, sizeof(enc));
    DSecureZero(dec, sizeof(dec));
}

D_TARGET_AESNI DVoid DAESNI::BlockEncryptRK(const DByte rkEnc[15 * 16], DInt32 rounds, const DByte in[16],
                                            DByte out[16])
{
    if (out == NULL) return;
    if (rkEnc == NULL || in == NULL || (rounds != 10 && rounds != 12 && rounds != 14))
    {
        DStdLib::memset(out, 0, 16);
        return;
    }
    __m128i s = _mm_xor_si128(_mm_loadu_si128((const __m128i*)in), _mm_loadu_si128((const __m128i*)rkEnc));
    for (DInt32 r = 1; r < rounds; r++)
        s = _mm_aesenc_si128(s, _mm_loadu_si128((const __m128i*)(rkEnc + r * 16)));
    s = _mm_aesenclast_si128(s, _mm_loadu_si128((const __m128i*)(rkEnc + rounds * 16)));
    _mm_storeu_si128((__m128i*)out, s);
}

D_TARGET_AESNI DVoid DAESNI::BlockDecryptRK(const DByte rkDec[15 * 16], DInt32 rounds, const DByte in[16],
                                            DByte out[16])
{
    if (out == NULL) return;
    if (rkDec == NULL || in == NULL || (rounds != 10 && rounds != 12 && rounds != 14))
    {
        DStdLib::memset(out, 0, 16);
        return;
    }
    __m128i s = _mm_xor_si128(_mm_loadu_si128((const __m128i*)in), _mm_loadu_si128((const __m128i*)rkDec));
    for (DInt32 r = 1; r < rounds; r++)
        s = _mm_aesdec_si128(s, _mm_loadu_si128((const __m128i*)(rkDec + r * 16)));
    s = _mm_aesdeclast_si128(s, _mm_loadu_si128((const __m128i*)(rkDec + rounds * 16)));
    _mm_storeu_si128((__m128i*)out, s);
}

D_TARGET_AESNI DVoid DAESNI::ECB_EncryptRK(const DByte rkEnc[15 * 16], DInt32 rounds, const DByte* in, DInt32 len,
                                           DByte* out)
{
    if (len <= 0 || (len % 16) != 0 || rkEnc == NULL || in == NULL || out == NULL) return;
    if (rounds != 10 && rounds != 12 && rounds != 14) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    __m128i rk[15] = {};
    load_rk_vec(rkEnc, rounds, rk);

    DInt32 pos = 0;
    while (len - pos >= 128)
    {
        __m128i b0 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 0)), rk[0]);
        __m128i b1 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 16)), rk[0]);
        __m128i b2 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 32)), rk[0]);
        __m128i b3 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 48)), rk[0]);
        __m128i b4 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 64)), rk[0]);
        __m128i b5 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 80)), rk[0]);
        __m128i b6 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 96)), rk[0]);
        __m128i b7 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 112)), rk[0]);
        for (DInt32 r = 1; r < rounds; r++)
        {
            b0 = _mm_aesenc_si128(b0, rk[r]);
            b1 = _mm_aesenc_si128(b1, rk[r]);
            b2 = _mm_aesenc_si128(b2, rk[r]);
            b3 = _mm_aesenc_si128(b3, rk[r]);
            b4 = _mm_aesenc_si128(b4, rk[r]);
            b5 = _mm_aesenc_si128(b5, rk[r]);
            b6 = _mm_aesenc_si128(b6, rk[r]);
            b7 = _mm_aesenc_si128(b7, rk[r]);
        }
        _mm_storeu_si128((__m128i*)(out + pos + 0), _mm_aesenclast_si128(b0, rk[rounds]));
        _mm_storeu_si128((__m128i*)(out + pos + 16), _mm_aesenclast_si128(b1, rk[rounds]));
        _mm_storeu_si128((__m128i*)(out + pos + 32), _mm_aesenclast_si128(b2, rk[rounds]));
        _mm_storeu_si128((__m128i*)(out + pos + 48), _mm_aesenclast_si128(b3, rk[rounds]));
        _mm_storeu_si128((__m128i*)(out + pos + 64), _mm_aesenclast_si128(b4, rk[rounds]));
        _mm_storeu_si128((__m128i*)(out + pos + 80), _mm_aesenclast_si128(b5, rk[rounds]));
        _mm_storeu_si128((__m128i*)(out + pos + 96), _mm_aesenclast_si128(b6, rk[rounds]));
        _mm_storeu_si128((__m128i*)(out + pos + 112), _mm_aesenclast_si128(b7, rk[rounds]));
        pos += 128;
    }
    while (pos + 16 <= len)
    {
        __m128i s = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos)), rk[0]);
        for (DInt32 r = 1; r < rounds; r++)
            s = _mm_aesenc_si128(s, rk[r]);
        _mm_storeu_si128((__m128i*)(out + pos), _mm_aesenclast_si128(s, rk[rounds]));
        pos += 16;
    }
    DSecureZero(rk, sizeof(rk));
}

D_TARGET_AESNI DVoid DAESNI::ECB_DecryptRK(const DByte rkDec[15 * 16], DInt32 rounds, const DByte* in, DInt32 len,
                                           DByte* out)
{
    if (len <= 0 || (len % 16) != 0 || rkDec == NULL || in == NULL || out == NULL) return;
    if (rounds != 10 && rounds != 12 && rounds != 14) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    __m128i rk[15] = {};
    load_rk_vec(rkDec, rounds, rk);

    DInt32 pos = 0;
    while (len - pos >= 128)
    {
        __m128i b0 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 0)), rk[0]);
        __m128i b1 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 16)), rk[0]);
        __m128i b2 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 32)), rk[0]);
        __m128i b3 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 48)), rk[0]);
        __m128i b4 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 64)), rk[0]);
        __m128i b5 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 80)), rk[0]);
        __m128i b6 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 96)), rk[0]);
        __m128i b7 = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 112)), rk[0]);
        for (DInt32 r = 1; r < rounds; r++)
        {
            b0 = _mm_aesdec_si128(b0, rk[r]);
            b1 = _mm_aesdec_si128(b1, rk[r]);
            b2 = _mm_aesdec_si128(b2, rk[r]);
            b3 = _mm_aesdec_si128(b3, rk[r]);
            b4 = _mm_aesdec_si128(b4, rk[r]);
            b5 = _mm_aesdec_si128(b5, rk[r]);
            b6 = _mm_aesdec_si128(b6, rk[r]);
            b7 = _mm_aesdec_si128(b7, rk[r]);
        }
        _mm_storeu_si128((__m128i*)(out + pos + 0), _mm_aesdeclast_si128(b0, rk[rounds]));
        _mm_storeu_si128((__m128i*)(out + pos + 16), _mm_aesdeclast_si128(b1, rk[rounds]));
        _mm_storeu_si128((__m128i*)(out + pos + 32), _mm_aesdeclast_si128(b2, rk[rounds]));
        _mm_storeu_si128((__m128i*)(out + pos + 48), _mm_aesdeclast_si128(b3, rk[rounds]));
        _mm_storeu_si128((__m128i*)(out + pos + 64), _mm_aesdeclast_si128(b4, rk[rounds]));
        _mm_storeu_si128((__m128i*)(out + pos + 80), _mm_aesdeclast_si128(b5, rk[rounds]));
        _mm_storeu_si128((__m128i*)(out + pos + 96), _mm_aesdeclast_si128(b6, rk[rounds]));
        _mm_storeu_si128((__m128i*)(out + pos + 112), _mm_aesdeclast_si128(b7, rk[rounds]));
        pos += 128;
    }
    while (pos + 16 <= len)
    {
        __m128i s = _mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos)), rk[0]);
        for (DInt32 r = 1; r < rounds; r++)
            s = _mm_aesdec_si128(s, rk[r]);
        _mm_storeu_si128((__m128i*)(out + pos), _mm_aesdeclast_si128(s, rk[rounds]));
        pos += 16;
    }
    DSecureZero(rk, sizeof(rk));
}

// Generic 8-block / 4-block / tail CTR helper parameterized by counter increment flavor:
//   ctrMode: 0 = 32-bit BE (GCM), 1 = 128-bit BE (SP 800-38A), 2 = 32-bit LE (GCM-SIV)
[[maybe_unused]] D_TARGET_AESNI static DVoid ctr_rk_common(const DByte rkEnc[15 * 16], DInt32 rounds, DByte counter[16],
                                                           const DByte* in, DInt32 len, DByte* out, DInt32 ctrMode)
{
    if (len <= 0 || rkEnc == NULL || counter == NULL || in == NULL || out == NULL) return;
    if (rounds != 10 && rounds != 12 && rounds != 14) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    __m128i rk[15] = {};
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
        __m128i ctrs[8];
        for (DInt32 j = 0; j < 8; j++)
        {
            ctrs[j] = _mm_loadu_si128((const __m128i*)counter);
            stepCtr(counter);
        }

        __m128i b0 = _mm_xor_si128(ctrs[0], rk[0]);
        __m128i b1 = _mm_xor_si128(ctrs[1], rk[0]);
        __m128i b2 = _mm_xor_si128(ctrs[2], rk[0]);
        __m128i b3 = _mm_xor_si128(ctrs[3], rk[0]);
        __m128i b4 = _mm_xor_si128(ctrs[4], rk[0]);
        __m128i b5 = _mm_xor_si128(ctrs[5], rk[0]);
        __m128i b6 = _mm_xor_si128(ctrs[6], rk[0]);
        __m128i b7 = _mm_xor_si128(ctrs[7], rk[0]);

        for (DInt32 r = 1; r < rounds; r++)
        {
            b0 = _mm_aesenc_si128(b0, rk[r]);
            b1 = _mm_aesenc_si128(b1, rk[r]);
            b2 = _mm_aesenc_si128(b2, rk[r]);
            b3 = _mm_aesenc_si128(b3, rk[r]);
            b4 = _mm_aesenc_si128(b4, rk[r]);
            b5 = _mm_aesenc_si128(b5, rk[r]);
            b6 = _mm_aesenc_si128(b6, rk[r]);
            b7 = _mm_aesenc_si128(b7, rk[r]);
        }

        b0 = _mm_aesenclast_si128(b0, rk[rounds]);
        b1 = _mm_aesenclast_si128(b1, rk[rounds]);
        b2 = _mm_aesenclast_si128(b2, rk[rounds]);
        b3 = _mm_aesenclast_si128(b3, rk[rounds]);
        b4 = _mm_aesenclast_si128(b4, rk[rounds]);
        b5 = _mm_aesenclast_si128(b5, rk[rounds]);
        b6 = _mm_aesenclast_si128(b6, rk[rounds]);
        b7 = _mm_aesenclast_si128(b7, rk[rounds]);

        _mm_storeu_si128((__m128i*)(out + pos + 0), _mm_xor_si128(b0, _mm_loadu_si128((const __m128i*)(in + pos + 0))));
        _mm_storeu_si128((__m128i*)(out + pos + 16),
                         _mm_xor_si128(b1, _mm_loadu_si128((const __m128i*)(in + pos + 16))));
        _mm_storeu_si128((__m128i*)(out + pos + 32),
                         _mm_xor_si128(b2, _mm_loadu_si128((const __m128i*)(in + pos + 32))));
        _mm_storeu_si128((__m128i*)(out + pos + 48),
                         _mm_xor_si128(b3, _mm_loadu_si128((const __m128i*)(in + pos + 48))));
        _mm_storeu_si128((__m128i*)(out + pos + 64),
                         _mm_xor_si128(b4, _mm_loadu_si128((const __m128i*)(in + pos + 64))));
        _mm_storeu_si128((__m128i*)(out + pos + 80),
                         _mm_xor_si128(b5, _mm_loadu_si128((const __m128i*)(in + pos + 80))));
        _mm_storeu_si128((__m128i*)(out + pos + 96),
                         _mm_xor_si128(b6, _mm_loadu_si128((const __m128i*)(in + pos + 96))));
        _mm_storeu_si128((__m128i*)(out + pos + 112),
                         _mm_xor_si128(b7, _mm_loadu_si128((const __m128i*)(in + pos + 112))));
        pos += 128;
    }

    while (len - pos >= 64)
    {
        __m128i ctrs[4];
        for (DInt32 j = 0; j < 4; j++)
        {
            ctrs[j] = _mm_loadu_si128((const __m128i*)counter);
            stepCtr(counter);
        }

        __m128i b0 = _mm_xor_si128(ctrs[0], rk[0]);
        __m128i b1 = _mm_xor_si128(ctrs[1], rk[0]);
        __m128i b2 = _mm_xor_si128(ctrs[2], rk[0]);
        __m128i b3 = _mm_xor_si128(ctrs[3], rk[0]);

        for (DInt32 r = 1; r < rounds; r++)
        {
            b0 = _mm_aesenc_si128(b0, rk[r]);
            b1 = _mm_aesenc_si128(b1, rk[r]);
            b2 = _mm_aesenc_si128(b2, rk[r]);
            b3 = _mm_aesenc_si128(b3, rk[r]);
        }

        b0 = _mm_aesenclast_si128(b0, rk[rounds]);
        b1 = _mm_aesenclast_si128(b1, rk[rounds]);
        b2 = _mm_aesenclast_si128(b2, rk[rounds]);
        b3 = _mm_aesenclast_si128(b3, rk[rounds]);

        _mm_storeu_si128((__m128i*)(out + pos + 0), _mm_xor_si128(b0, _mm_loadu_si128((const __m128i*)(in + pos + 0))));
        _mm_storeu_si128((__m128i*)(out + pos + 16),
                         _mm_xor_si128(b1, _mm_loadu_si128((const __m128i*)(in + pos + 16))));
        _mm_storeu_si128((__m128i*)(out + pos + 32),
                         _mm_xor_si128(b2, _mm_loadu_si128((const __m128i*)(in + pos + 32))));
        _mm_storeu_si128((__m128i*)(out + pos + 48),
                         _mm_xor_si128(b3, _mm_loadu_si128((const __m128i*)(in + pos + 48))));
        pos += 64;
    }

    while (pos < len)
    {
        __m128i s = _mm_xor_si128(_mm_loadu_si128((const __m128i*)counter), rk[0]);
        for (DInt32 r = 1; r < rounds; r++)
            s = _mm_aesenc_si128(s, rk[r]);
        s = _mm_aesenclast_si128(s, rk[rounds]);

        DByte ks[16];
        _mm_storeu_si128((__m128i*)ks, s);
        DInt32 take = (len - pos < 16) ? (len - pos) : 16;
        for (DInt32 i = 0; i < take; i++)
            out[pos + i] = in[pos + i] ^ ks[i];
        stepCtr(counter);
        pos += take;
        DSecureZero(ks, sizeof(ks));
    }

    DSecureZero(rk, sizeof(rk));
}

D_TARGET_AESNI DVoid DAESNI::CTR32_RK(const DByte rkEnc[15 * 16], DInt32 rounds, DByte counter[16], const DByte* in,
                                      DInt32 len, DByte* out)
{
    ctr_rk_common(rkEnc, rounds, counter, in, len, out, 0);
}

D_TARGET_AESNI DVoid DAESNI::CTR128_RK(const DByte rkEnc[15 * 16], DInt32 rounds, DByte counter[16], const DByte* in,
                                       DInt32 len, DByte* out)
{
    ctr_rk_common(rkEnc, rounds, counter, in, len, out, 1);
}

D_TARGET_AESNI DVoid DAESNI::CTR_LE32_RK(const DByte rkEnc[15 * 16], DInt32 rounds, DByte counter[16], const DByte* in,
                                         DInt32 len, DByte* out)
{
    ctr_rk_common(rkEnc, rounds, counter, in, len, out, 2);
}

// ------ Single-block public wrappers ------

D_TARGET_AESNI DVoid DAESNI::AES128_BlockEncrypt(const DByte in[16], DByte out[16], const DByte key[16])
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

D_TARGET_AESNI DVoid DAESNI::AES128_BlockDecrypt(const DByte in[16], DByte out[16], const DByte key[16])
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

D_TARGET_AESNI DVoid DAESNI::AES192_BlockEncrypt(const DByte in[16], DByte out[16], const DByte key[24])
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

D_TARGET_AESNI DVoid DAESNI::AES192_BlockDecrypt(const DByte in[16], DByte out[16], const DByte key[24])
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

D_TARGET_AESNI DVoid DAESNI::AES256_BlockEncrypt(const DByte in[16], DByte out[16], const DByte key[32])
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

D_TARGET_AESNI DVoid DAESNI::AES256_BlockDecrypt(const DByte in[16], DByte out[16], const DByte key[32])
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

D_TARGET_AESNI DVoid DAESNI::AES128_CTR(const DByte key[16], DByte counter[16], const DByte* in, DInt32 len, DByte* out)
{
    if (len <= 0 || key == NULL || counter == NULL || in == NULL || out == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;
    DByte rk[15 * 16];
    ExpandEncryptKey(key, 16, rk);
    CTR32_RK(rk, 10, counter, in, len, out);
    DSecureZero(rk, sizeof(rk));
}

D_TARGET_AESNI DVoid DAESNI::AES192_CTR(const DByte key[24], DByte counter[16], const DByte* in, DInt32 len, DByte* out)
{
    if (len <= 0 || key == NULL || counter == NULL || in == NULL || out == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;
    DByte rk[15 * 16];
    ExpandEncryptKey(key, 24, rk);
    CTR32_RK(rk, 12, counter, in, len, out);
    DSecureZero(rk, sizeof(rk));
}

D_TARGET_AESNI DVoid DAESNI::AES256_CTR(const DByte key[32], DByte counter[16], const DByte* in, DInt32 len, DByte* out)
{
    if (len <= 0 || key == NULL || counter == NULL || in == NULL || out == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;
    DByte rk[15 * 16];
    ExpandEncryptKey(key, 32, rk);
    CTR32_RK(rk, 14, counter, in, len, out);
    DSecureZero(rk, sizeof(rk));
}

D_TARGET_AESNI DVoid DAESNI::AES128_CTR128(const DByte key[16], DByte counter[16], const DByte* in, DInt32 len,
                                           DByte* out)
{
    if (len <= 0 || key == NULL || counter == NULL || in == NULL || out == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;
    DByte rk[15 * 16];
    ExpandEncryptKey(key, 16, rk);
    CTR128_RK(rk, 10, counter, in, len, out);
    DSecureZero(rk, sizeof(rk));
}

D_TARGET_AESNI DVoid DAESNI::AES192_CTR128(const DByte key[24], DByte counter[16], const DByte* in, DInt32 len,
                                           DByte* out)
{
    if (len <= 0 || key == NULL || counter == NULL || in == NULL || out == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;
    DByte rk[15 * 16];
    ExpandEncryptKey(key, 24, rk);
    CTR128_RK(rk, 12, counter, in, len, out);
    DSecureZero(rk, sizeof(rk));
}

D_TARGET_AESNI DVoid DAESNI::AES256_CTR128(const DByte key[32], DByte counter[16], const DByte* in, DInt32 len,
                                           DByte* out)
{
    if (len <= 0 || key == NULL || counter == NULL || in == NULL || out == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;
    DByte rk[15 * 16];
    ExpandEncryptKey(key, 32, rk);
    CTR128_RK(rk, 14, counter, in, len, out);
    DSecureZero(rk, sizeof(rk));
}

// ------ CBC / CFB / OFB parameterized kernels ------

[[maybe_unused]] D_TARGET_AESNI static DVoid cbc_encrypt_common(const DByte* key, DInt32 keyBytes, DInt32 rounds,
                                                                DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    if (len <= 0 || (len % 16) != 0 || key == NULL || iv == NULL || in == NULL || out == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    DByte rkBytes[15 * 16];
    DAESNI::ExpandEncryptKey(key, keyBytes, rkBytes);
    __m128i rk[15] = {};
    load_rk_vec(rkBytes, rounds, rk);

    __m128i prev = _mm_loadu_si128((const __m128i*)iv);
    for (DInt32 pos = 0; pos < len; pos += 16)
    {
        __m128i s = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos)), prev), rk[0]);
        for (DInt32 r = 1; r < rounds; r++)
            s = _mm_aesenc_si128(s, rk[r]);
        s = _mm_aesenclast_si128(s, rk[rounds]);
        _mm_storeu_si128((__m128i*)(out + pos), s);
        prev = s;
    }
    _mm_storeu_si128((__m128i*)iv, prev);
    DSecureZero(rk, sizeof(rk));
    DSecureZero(rkBytes, sizeof(rkBytes));
}

[[maybe_unused]] D_TARGET_AESNI static DVoid cbc_decrypt_common(const DByte* key, DInt32 keyBytes, DInt32 rounds,
                                                                DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    if (len <= 0 || (len % 16) != 0 || key == NULL || iv == NULL || in == NULL || out == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    DByte rkEncBytes[15 * 16], rkDecBytes[15 * 16];
    DAESNI::ExpandEncryptKey(key, keyBytes, rkEncBytes);
    DAESNI::ExpandDecryptKey(rkEncBytes, rounds, rkDecBytes);
    __m128i rk[15] = {};
    load_rk_vec(rkDecBytes, rounds, rk);

    __m128i prev = _mm_loadu_si128((const __m128i*)iv);
    DInt32 pos = 0;
    while (pos + 64 <= len)
    {
        __m128i c0 = _mm_loadu_si128((const __m128i*)(in + pos + 0));
        __m128i c1 = _mm_loadu_si128((const __m128i*)(in + pos + 16));
        __m128i c2 = _mm_loadu_si128((const __m128i*)(in + pos + 32));
        __m128i c3 = _mm_loadu_si128((const __m128i*)(in + pos + 48));

        __m128i b0 = _mm_xor_si128(c0, rk[0]);
        __m128i b1 = _mm_xor_si128(c1, rk[0]);
        __m128i b2 = _mm_xor_si128(c2, rk[0]);
        __m128i b3 = _mm_xor_si128(c3, rk[0]);
        for (DInt32 r = 1; r < rounds; r++)
        {
            b0 = _mm_aesdec_si128(b0, rk[r]);
            b1 = _mm_aesdec_si128(b1, rk[r]);
            b2 = _mm_aesdec_si128(b2, rk[r]);
            b3 = _mm_aesdec_si128(b3, rk[r]);
        }
        b0 = _mm_aesdeclast_si128(b0, rk[rounds]);
        b1 = _mm_aesdeclast_si128(b1, rk[rounds]);
        b2 = _mm_aesdeclast_si128(b2, rk[rounds]);
        b3 = _mm_aesdeclast_si128(b3, rk[rounds]);

        _mm_storeu_si128((__m128i*)(out + pos + 0), _mm_xor_si128(b0, prev));
        _mm_storeu_si128((__m128i*)(out + pos + 16), _mm_xor_si128(b1, c0));
        _mm_storeu_si128((__m128i*)(out + pos + 32), _mm_xor_si128(b2, c1));
        _mm_storeu_si128((__m128i*)(out + pos + 48), _mm_xor_si128(b3, c2));
        prev = c3;
        pos += 64;
    }
    while (pos + 16 <= len)
    {
        __m128i c = _mm_loadu_si128((const __m128i*)(in + pos));
        __m128i s = _mm_xor_si128(c, rk[0]);
        for (DInt32 r = 1; r < rounds; r++)
            s = _mm_aesdec_si128(s, rk[r]);
        s = _mm_aesdeclast_si128(s, rk[rounds]);
        _mm_storeu_si128((__m128i*)(out + pos), _mm_xor_si128(s, prev));
        prev = c;
        pos += 16;
    }
    _mm_storeu_si128((__m128i*)iv, prev);
    DSecureZero(rk, sizeof(rk));
    DSecureZero(rkEncBytes, sizeof(rkEncBytes));
    DSecureZero(rkDecBytes, sizeof(rkDecBytes));
}

[[maybe_unused]] D_TARGET_AESNI static DVoid cfb_encrypt_common(const DByte* key, DInt32 keyBytes, DInt32 rounds,
                                                                DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    if (len <= 0 || (len % 16) != 0 || key == NULL || iv == NULL || in == NULL || out == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    DByte rkBytes[15 * 16];
    DAESNI::ExpandEncryptKey(key, keyBytes, rkBytes);
    __m128i rk[15] = {};
    load_rk_vec(rkBytes, rounds, rk);

    __m128i prev = _mm_loadu_si128((const __m128i*)iv);
    for (DInt32 pos = 0; pos < len; pos += 16)
    {
        __m128i s = _mm_xor_si128(prev, rk[0]);
        for (DInt32 r = 1; r < rounds; r++)
            s = _mm_aesenc_si128(s, rk[r]);
        s = _mm_aesenclast_si128(s, rk[rounds]);
        __m128i c = _mm_xor_si128(s, _mm_loadu_si128((const __m128i*)(in + pos)));
        _mm_storeu_si128((__m128i*)(out + pos), c);
        prev = c;
    }
    _mm_storeu_si128((__m128i*)iv, prev);
    DSecureZero(rk, sizeof(rk));
    DSecureZero(rkBytes, sizeof(rkBytes));
}

[[maybe_unused]] D_TARGET_AESNI static DVoid cfb_decrypt_common(const DByte* key, DInt32 keyBytes, DInt32 rounds,
                                                                DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    if (len <= 0 || (len % 16) != 0 || key == NULL || iv == NULL || in == NULL || out == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    DByte rkBytes[15 * 16];
    DAESNI::ExpandEncryptKey(key, keyBytes, rkBytes);
    __m128i rk[15] = {};
    load_rk_vec(rkBytes, rounds, rk);

    __m128i prev = _mm_loadu_si128((const __m128i*)iv);
    DInt32 pos = 0;
    while (pos + 64 <= len)
    {
        __m128i c0 = _mm_loadu_si128((const __m128i*)(in + pos + 0));
        __m128i c1 = _mm_loadu_si128((const __m128i*)(in + pos + 16));
        __m128i c2 = _mm_loadu_si128((const __m128i*)(in + pos + 32));
        __m128i c3 = _mm_loadu_si128((const __m128i*)(in + pos + 48));

        __m128i b0 = _mm_xor_si128(prev, rk[0]);
        __m128i b1 = _mm_xor_si128(c0, rk[0]);
        __m128i b2 = _mm_xor_si128(c1, rk[0]);
        __m128i b3 = _mm_xor_si128(c2, rk[0]);
        for (DInt32 r = 1; r < rounds; r++)
        {
            b0 = _mm_aesenc_si128(b0, rk[r]);
            b1 = _mm_aesenc_si128(b1, rk[r]);
            b2 = _mm_aesenc_si128(b2, rk[r]);
            b3 = _mm_aesenc_si128(b3, rk[r]);
        }
        b0 = _mm_aesenclast_si128(b0, rk[rounds]);
        b1 = _mm_aesenclast_si128(b1, rk[rounds]);
        b2 = _mm_aesenclast_si128(b2, rk[rounds]);
        b3 = _mm_aesenclast_si128(b3, rk[rounds]);

        _mm_storeu_si128((__m128i*)(out + pos + 0), _mm_xor_si128(b0, c0));
        _mm_storeu_si128((__m128i*)(out + pos + 16), _mm_xor_si128(b1, c1));
        _mm_storeu_si128((__m128i*)(out + pos + 32), _mm_xor_si128(b2, c2));
        _mm_storeu_si128((__m128i*)(out + pos + 48), _mm_xor_si128(b3, c3));
        prev = c3;
        pos += 64;
    }
    while (pos + 16 <= len)
    {
        __m128i s = _mm_xor_si128(prev, rk[0]);
        for (DInt32 r = 1; r < rounds; r++)
            s = _mm_aesenc_si128(s, rk[r]);
        s = _mm_aesenclast_si128(s, rk[rounds]);
        __m128i c = _mm_loadu_si128((const __m128i*)(in + pos));
        _mm_storeu_si128((__m128i*)(out + pos), _mm_xor_si128(s, c));
        prev = c;
        pos += 16;
    }
    _mm_storeu_si128((__m128i*)iv, prev);
    DSecureZero(rk, sizeof(rk));
    DSecureZero(rkBytes, sizeof(rkBytes));
}

[[maybe_unused]] D_TARGET_AESNI static DVoid ofb_common(const DByte* key, DInt32 keyBytes, DInt32 rounds, DByte iv[16],
                                                        const DByte* in, DInt32 len, DByte* out)
{
    if (len <= 0 || (len % 16) != 0 || key == NULL || iv == NULL || in == NULL || out == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    DByte rkBytes[15 * 16];
    DAESNI::ExpandEncryptKey(key, keyBytes, rkBytes);
    __m128i rk[15] = {};
    load_rk_vec(rkBytes, rounds, rk);

    __m128i o = _mm_loadu_si128((const __m128i*)iv);
    for (DInt32 pos = 0; pos < len; pos += 16)
    {
        o = _mm_xor_si128(o, rk[0]);
        for (DInt32 r = 1; r < rounds; r++)
            o = _mm_aesenc_si128(o, rk[r]);
        o = _mm_aesenclast_si128(o, rk[rounds]);
        _mm_storeu_si128((__m128i*)(out + pos), _mm_xor_si128(o, _mm_loadu_si128((const __m128i*)(in + pos))));
    }
    _mm_storeu_si128((__m128i*)iv, o);
    DSecureZero(rk, sizeof(rk));
    DSecureZero(rkBytes, sizeof(rkBytes));
}

D_TARGET_AESNI DVoid DAESNI::AES128_CBC_Encrypt(const DByte key[16], DByte iv[16], const DByte* in, DInt32 len,
                                                DByte* out)
{
    cbc_encrypt_common(key, 16, 10, iv, in, len, out);
}
D_TARGET_AESNI DVoid DAESNI::AES192_CBC_Encrypt(const DByte key[24], DByte iv[16], const DByte* in, DInt32 len,
                                                DByte* out)
{
    cbc_encrypt_common(key, 24, 12, iv, in, len, out);
}
D_TARGET_AESNI DVoid DAESNI::AES256_CBC_Encrypt(const DByte key[32], DByte iv[16], const DByte* in, DInt32 len,
                                                DByte* out)
{
    cbc_encrypt_common(key, 32, 14, iv, in, len, out);
}

D_TARGET_AESNI DVoid DAESNI::AES128_CBC_Decrypt(const DByte key[16], DByte iv[16], const DByte* in, DInt32 len,
                                                DByte* out)
{
    cbc_decrypt_common(key, 16, 10, iv, in, len, out);
}
D_TARGET_AESNI DVoid DAESNI::AES192_CBC_Decrypt(const DByte key[24], DByte iv[16], const DByte* in, DInt32 len,
                                                DByte* out)
{
    cbc_decrypt_common(key, 24, 12, iv, in, len, out);
}
D_TARGET_AESNI DVoid DAESNI::AES256_CBC_Decrypt(const DByte key[32], DByte iv[16], const DByte* in, DInt32 len,
                                                DByte* out)
{
    cbc_decrypt_common(key, 32, 14, iv, in, len, out);
}

D_TARGET_AESNI DVoid DAESNI::AES128_CFB_Encrypt(const DByte key[16], DByte iv[16], const DByte* in, DInt32 len,
                                                DByte* out)
{
    cfb_encrypt_common(key, 16, 10, iv, in, len, out);
}
D_TARGET_AESNI DVoid DAESNI::AES192_CFB_Encrypt(const DByte key[24], DByte iv[16], const DByte* in, DInt32 len,
                                                DByte* out)
{
    cfb_encrypt_common(key, 24, 12, iv, in, len, out);
}
D_TARGET_AESNI DVoid DAESNI::AES256_CFB_Encrypt(const DByte key[32], DByte iv[16], const DByte* in, DInt32 len,
                                                DByte* out)
{
    cfb_encrypt_common(key, 32, 14, iv, in, len, out);
}

D_TARGET_AESNI DVoid DAESNI::AES128_CFB_Decrypt(const DByte key[16], DByte iv[16], const DByte* in, DInt32 len,
                                                DByte* out)
{
    cfb_decrypt_common(key, 16, 10, iv, in, len, out);
}
D_TARGET_AESNI DVoid DAESNI::AES192_CFB_Decrypt(const DByte key[24], DByte iv[16], const DByte* in, DInt32 len,
                                                DByte* out)
{
    cfb_decrypt_common(key, 24, 12, iv, in, len, out);
}
D_TARGET_AESNI DVoid DAESNI::AES256_CFB_Decrypt(const DByte key[32], DByte iv[16], const DByte* in, DInt32 len,
                                                DByte* out)
{
    cfb_decrypt_common(key, 32, 14, iv, in, len, out);
}

D_TARGET_AESNI DVoid DAESNI::AES128_OFB(const DByte key[16], DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    ofb_common(key, 16, 10, iv, in, len, out);
}
D_TARGET_AESNI DVoid DAESNI::AES192_OFB(const DByte key[24], DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    ofb_common(key, 24, 12, iv, in, len, out);
}
D_TARGET_AESNI DVoid DAESNI::AES256_OFB(const DByte key[32], DByte iv[16], const DByte* in, DInt32 len, DByte* out)
{
    ofb_common(key, 32, 14, iv, in, len, out);
}

// ------ XTS parameterized kernels ------

[[maybe_unused]] D_TARGET_AESNI static DVoid xts_encrypt_common(const DByte* k1, const DByte* k2, DInt32 keyBytes,
                                                                DInt32 rounds, const DByte tweak[16], const DByte* in,
                                                                DInt32 len, DByte* out)
{
    if (len < 16 || (len % 16) != 0 || k1 == NULL || k2 == NULL || tweak == NULL || in == NULL || out == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    DByte rk1Bytes[15 * 16], rk2Bytes[15 * 16];
    DAESNI::ExpandEncryptKey(k1, keyBytes, rk1Bytes);
    DAESNI::ExpandEncryptKey(k2, keyBytes, rk2Bytes);
    __m128i rk1[15] = {}, rk2[15] = {};
    load_rk_vec(rk1Bytes, rounds, rk1);
    load_rk_vec(rk2Bytes, rounds, rk2);

    __m128i T = _mm_xor_si128(_mm_loadu_si128((const __m128i*)tweak), rk2[0]);
    for (DInt32 r = 1; r < rounds; r++)
        T = _mm_aesenc_si128(T, rk2[r]);
    T = _mm_aesenclast_si128(T, rk2[rounds]);

    DInt32 pos = 0;
    while (pos + 64 <= len)
    {
        __m128i T0 = T;
        xts_gf_shift(T);
        __m128i T1 = T;
        xts_gf_shift(T);
        __m128i T2 = T;
        xts_gf_shift(T);
        __m128i T3 = T;

        __m128i b0 = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 0)), T0), rk1[0]);
        __m128i b1 = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 16)), T1), rk1[0]);
        __m128i b2 = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 32)), T2), rk1[0]);
        __m128i b3 = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 48)), T3), rk1[0]);
        for (DInt32 r = 1; r < rounds; r++)
        {
            b0 = _mm_aesenc_si128(b0, rk1[r]);
            b1 = _mm_aesenc_si128(b1, rk1[r]);
            b2 = _mm_aesenc_si128(b2, rk1[r]);
            b3 = _mm_aesenc_si128(b3, rk1[r]);
        }
        _mm_storeu_si128((__m128i*)(out + pos + 0), _mm_xor_si128(_mm_aesenclast_si128(b0, rk1[rounds]), T0));
        _mm_storeu_si128((__m128i*)(out + pos + 16), _mm_xor_si128(_mm_aesenclast_si128(b1, rk1[rounds]), T1));
        _mm_storeu_si128((__m128i*)(out + pos + 32), _mm_xor_si128(_mm_aesenclast_si128(b2, rk1[rounds]), T2));
        _mm_storeu_si128((__m128i*)(out + pos + 48), _mm_xor_si128(_mm_aesenclast_si128(b3, rk1[rounds]), T3));

        xts_gf_shift(T);
        pos += 64;
    }
    while (pos + 16 <= len)
    {
        __m128i s = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos)), T), rk1[0]);
        for (DInt32 r = 1; r < rounds; r++)
            s = _mm_aesenc_si128(s, rk1[r]);
        _mm_storeu_si128((__m128i*)(out + pos), _mm_xor_si128(_mm_aesenclast_si128(s, rk1[rounds]), T));
        xts_gf_shift(T);
        pos += 16;
    }

    DSecureZero(&T, sizeof(T));
    DSecureZero(rk1, sizeof(rk1));
    DSecureZero(rk2, sizeof(rk2));
    DSecureZero(rk1Bytes, sizeof(rk1Bytes));
    DSecureZero(rk2Bytes, sizeof(rk2Bytes));
}

[[maybe_unused]] D_TARGET_AESNI static DVoid xts_decrypt_common(const DByte* k1, const DByte* k2, DInt32 keyBytes,
                                                                DInt32 rounds, const DByte tweak[16], const DByte* in,
                                                                DInt32 len, DByte* out)
{
    if (len < 16 || (len % 16) != 0 || k1 == NULL || k2 == NULL || tweak == NULL || in == NULL || out == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    DByte rk1EncBytes[15 * 16], rk1DecBytes[15 * 16], rk2Bytes[15 * 16];
    DAESNI::ExpandEncryptKey(k1, keyBytes, rk1EncBytes);
    DAESNI::ExpandDecryptKey(rk1EncBytes, rounds, rk1DecBytes);
    DAESNI::ExpandEncryptKey(k2, keyBytes, rk2Bytes);
    __m128i rk1[15] = {}, rk2[15] = {};
    load_rk_vec(rk1DecBytes, rounds, rk1);
    load_rk_vec(rk2Bytes, rounds, rk2);

    __m128i T = _mm_xor_si128(_mm_loadu_si128((const __m128i*)tweak), rk2[0]);
    for (DInt32 r = 1; r < rounds; r++)
        T = _mm_aesenc_si128(T, rk2[r]);
    T = _mm_aesenclast_si128(T, rk2[rounds]);

    DInt32 pos = 0;
    while (pos + 64 <= len)
    {
        __m128i T0 = T;
        xts_gf_shift(T);
        __m128i T1 = T;
        xts_gf_shift(T);
        __m128i T2 = T;
        xts_gf_shift(T);
        __m128i T3 = T;

        __m128i b0 = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 0)), T0), rk1[0]);
        __m128i b1 = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 16)), T1), rk1[0]);
        __m128i b2 = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 32)), T2), rk1[0]);
        __m128i b3 = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos + 48)), T3), rk1[0]);
        for (DInt32 r = 1; r < rounds; r++)
        {
            b0 = _mm_aesdec_si128(b0, rk1[r]);
            b1 = _mm_aesdec_si128(b1, rk1[r]);
            b2 = _mm_aesdec_si128(b2, rk1[r]);
            b3 = _mm_aesdec_si128(b3, rk1[r]);
        }
        _mm_storeu_si128((__m128i*)(out + pos + 0), _mm_xor_si128(_mm_aesdeclast_si128(b0, rk1[rounds]), T0));
        _mm_storeu_si128((__m128i*)(out + pos + 16), _mm_xor_si128(_mm_aesdeclast_si128(b1, rk1[rounds]), T1));
        _mm_storeu_si128((__m128i*)(out + pos + 32), _mm_xor_si128(_mm_aesdeclast_si128(b2, rk1[rounds]), T2));
        _mm_storeu_si128((__m128i*)(out + pos + 48), _mm_xor_si128(_mm_aesdeclast_si128(b3, rk1[rounds]), T3));

        xts_gf_shift(T);
        pos += 64;
    }
    while (pos + 16 <= len)
    {
        __m128i s = _mm_xor_si128(_mm_xor_si128(_mm_loadu_si128((const __m128i*)(in + pos)), T), rk1[0]);
        for (DInt32 r = 1; r < rounds; r++)
            s = _mm_aesdec_si128(s, rk1[r]);
        _mm_storeu_si128((__m128i*)(out + pos), _mm_xor_si128(_mm_aesdeclast_si128(s, rk1[rounds]), T));
        xts_gf_shift(T);
        pos += 16;
    }

    DSecureZero(&T, sizeof(T));
    DSecureZero(rk1, sizeof(rk1));
    DSecureZero(rk2, sizeof(rk2));
    DSecureZero(rk1EncBytes, sizeof(rk1EncBytes));
    DSecureZero(rk1DecBytes, sizeof(rk1DecBytes));
    DSecureZero(rk2Bytes, sizeof(rk2Bytes));
}

D_TARGET_AESNI DVoid DAESNI::AES128_XTS_Encrypt(const DByte k1[16], const DByte k2[16], const DByte tweak[16],
                                                const DByte* in, DInt32 len, DByte* out)
{
    xts_encrypt_common(k1, k2, 16, 10, tweak, in, len, out);
}

D_TARGET_AESNI DVoid DAESNI::AES128_XTS_Decrypt(const DByte k1[16], const DByte k2[16], const DByte tweak[16],
                                                const DByte* in, DInt32 len, DByte* out)
{
    xts_decrypt_common(k1, k2, 16, 10, tweak, in, len, out);
}

D_TARGET_AESNI DVoid DAESNI::AES256_XTS_Encrypt(const DByte k1[32], const DByte k2[32], const DByte tweak[16],
                                                const DByte* in, DInt32 len, DByte* out)
{
    xts_encrypt_common(k1, k2, 32, 14, tweak, in, len, out);
}

D_TARGET_AESNI DVoid DAESNI::AES256_XTS_Decrypt(const DByte k1[32], const DByte k2[32], const DByte tweak[16],
                                                const DByte* in, DInt32 len, DByte* out)
{
    xts_decrypt_common(k1, k2, 32, 14, tweak, in, len, out);
}

// ============================================================================
// Single-pass 8-way stitched AES-NI CTR32 + 8-way Reflected PCLMULQDQ GHASH
// ============================================================================

[[maybe_unused]] static D_TARGET_GCM_STITCHED inline __m128i gcm_shift_left1(__m128i h)
{
    __m128i carryMask = _mm_shuffle_epi32(_mm_srai_epi32(h, 31), 0xFF);
    __m128i loCarry = _mm_slli_si128(_mm_srli_epi64(h, 63), 8);
    __m128i shifted = _mm_or_si128(_mm_slli_epi64(h, 1), loCarry);
    __m128i polyFull = _mm_set_epi32((DInt32)0xC2000000u, 0, 0, 1);
    return _mm_xor_si128(shifted, _mm_and_si128(carryMask, polyFull));
}

[[maybe_unused]] static D_TARGET_GCM_STITCHED inline __m128i gcm_reduce(__m128i lo, __m128i hi)
{
    const __m128i poly = _mm_set_epi32((DInt32)0xC2000000u, 0, 0, 0);
    __m128i v0 = _mm_clmulepi64_si128(lo, poly, 0x10);
    lo = _mm_xor_si128(_mm_shuffle_epi32(lo, 0x4E), v0);
    __m128i v1 = _mm_clmulepi64_si128(lo, poly, 0x10);
    lo = _mm_shuffle_epi32(lo, 0x4E);
    return _mm_xor_si128(_mm_xor_si128(hi, lo), v1);
}

[[maybe_unused]] static D_TARGET_GCM_STITCHED inline __m128i gcm_mul(__m128i a, __m128i b)
{
    __m128i lo = _mm_clmulepi64_si128(a, b, 0x00);
    __m128i hi = _mm_clmulepi64_si128(a, b, 0x11);
    __m128i ax = _mm_xor_si128(a, _mm_srli_si128(a, 8));
    __m128i bx = _mm_xor_si128(b, _mm_srli_si128(b, 8));
    __m128i mid = _mm_clmulepi64_si128(ax, bx, 0x00);
    mid = _mm_xor_si128(mid, _mm_xor_si128(lo, hi));
    lo = _mm_xor_si128(lo, _mm_slli_si128(mid, 8));
    hi = _mm_xor_si128(hi, _mm_srli_si128(mid, 8));
    return gcm_reduce(lo, hi);
}

[[maybe_unused]] static D_TARGET_GCM_STITCHED inline __m128i gcm_aes_enc1(const __m128i rk[15], DInt32 rounds,
                                                                          __m128i v)
{
    v = _mm_xor_si128(v, rk[0]);
    v = _mm_aesenc_si128(v, rk[1]);
    v = _mm_aesenc_si128(v, rk[2]);
    v = _mm_aesenc_si128(v, rk[3]);
    v = _mm_aesenc_si128(v, rk[4]);
    v = _mm_aesenc_si128(v, rk[5]);
    v = _mm_aesenc_si128(v, rk[6]);
    v = _mm_aesenc_si128(v, rk[7]);
    v = _mm_aesenc_si128(v, rk[8]);
    v = _mm_aesenc_si128(v, rk[9]);
    if (rounds >= 12)
    {
        v = _mm_aesenc_si128(v, rk[10]);
        v = _mm_aesenc_si128(v, rk[11]);
        if (rounds == 14)
        {
            v = _mm_aesenc_si128(v, rk[12]);
            v = _mm_aesenc_si128(v, rk[13]);
        }
    }
    return _mm_aesenclast_si128(v, rk[rounds]);
}

[[maybe_unused]] static D_TARGET_GCM_STITCHED DVoid gcm_expand_key(const DByte* key, DInt32 keyBytes, __m128i rk[15],
                                                                   DInt32* outRounds)
{
    if (keyBytes == 16)
    {
        aes128_expand_enc(key, rk);
        *outRounds = 10;
    }
    else if (keyBytes == 24)
    {
        aes192_expand_enc(key, rk);
        *outRounds = 12;
    }
    else
    {
        aes256_expand_enc(key, rk);
        *outRounds = 14;
    }
}

[[maybe_unused]] static D_TARGET_GCM_STITCHED __m128i gcm_ghash_slice(__m128i y, const __m128i H[8],
                                                                      const __m128i Hx[8], __m128i bswap,
                                                                      const DByte* data, DInt32 len)
{
    DInt32 pos = 0;
    while (len - pos >= 128)
    {
        __m128i x0 = _mm_xor_si128(_mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(data + pos + 0)), bswap), y);
        __m128i x1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(data + pos + 16)), bswap);
        __m128i x2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(data + pos + 32)), bswap);
        __m128i x3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(data + pos + 48)), bswap);
        __m128i x4 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(data + pos + 64)), bswap);
        __m128i x5 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(data + pos + 80)), bswap);
        __m128i x6 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(data + pos + 96)), bswap);
        __m128i x7 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(data + pos + 112)), bswap);

        __m128i lo = _mm_clmulepi64_si128(x0, H[7], 0x00);
        __m128i hi = _mm_clmulepi64_si128(x0, H[7], 0x11);
        __m128i mid = _mm_clmulepi64_si128(_mm_xor_si128(x0, _mm_srli_si128(x0, 8)), Hx[7], 0x00);

        lo = _mm_xor_si128(lo, _mm_clmulepi64_si128(x1, H[6], 0x00));
        hi = _mm_xor_si128(hi, _mm_clmulepi64_si128(x1, H[6], 0x11));
        mid = _mm_xor_si128(mid, _mm_clmulepi64_si128(_mm_xor_si128(x1, _mm_srli_si128(x1, 8)), Hx[6], 0x00));

        lo = _mm_xor_si128(lo, _mm_clmulepi64_si128(x2, H[5], 0x00));
        hi = _mm_xor_si128(hi, _mm_clmulepi64_si128(x2, H[5], 0x11));
        mid = _mm_xor_si128(mid, _mm_clmulepi64_si128(_mm_xor_si128(x2, _mm_srli_si128(x2, 8)), Hx[5], 0x00));

        lo = _mm_xor_si128(lo, _mm_clmulepi64_si128(x3, H[4], 0x00));
        hi = _mm_xor_si128(hi, _mm_clmulepi64_si128(x3, H[4], 0x11));
        mid = _mm_xor_si128(mid, _mm_clmulepi64_si128(_mm_xor_si128(x3, _mm_srli_si128(x3, 8)), Hx[4], 0x00));

        lo = _mm_xor_si128(lo, _mm_clmulepi64_si128(x4, H[3], 0x00));
        hi = _mm_xor_si128(hi, _mm_clmulepi64_si128(x4, H[3], 0x11));
        mid = _mm_xor_si128(mid, _mm_clmulepi64_si128(_mm_xor_si128(x4, _mm_srli_si128(x4, 8)), Hx[3], 0x00));

        lo = _mm_xor_si128(lo, _mm_clmulepi64_si128(x5, H[2], 0x00));
        hi = _mm_xor_si128(hi, _mm_clmulepi64_si128(x5, H[2], 0x11));
        mid = _mm_xor_si128(mid, _mm_clmulepi64_si128(_mm_xor_si128(x5, _mm_srli_si128(x5, 8)), Hx[2], 0x00));

        lo = _mm_xor_si128(lo, _mm_clmulepi64_si128(x6, H[1], 0x00));
        hi = _mm_xor_si128(hi, _mm_clmulepi64_si128(x6, H[1], 0x11));
        mid = _mm_xor_si128(mid, _mm_clmulepi64_si128(_mm_xor_si128(x6, _mm_srli_si128(x6, 8)), Hx[1], 0x00));

        lo = _mm_xor_si128(lo, _mm_clmulepi64_si128(x7, H[0], 0x00));
        hi = _mm_xor_si128(hi, _mm_clmulepi64_si128(x7, H[0], 0x11));
        mid = _mm_xor_si128(mid, _mm_clmulepi64_si128(_mm_xor_si128(x7, _mm_srli_si128(x7, 8)), Hx[0], 0x00));

        mid = _mm_xor_si128(mid, _mm_xor_si128(lo, hi));
        lo = _mm_xor_si128(lo, _mm_slli_si128(mid, 8));
        hi = _mm_xor_si128(hi, _mm_srli_si128(mid, 8));
        y = gcm_reduce(lo, hi);
        pos += 128;
    }

    const DInt32 fullRem = (len - pos) / 16;
    if (fullRem > 0)
    {
        __m128i lo = _mm_setzero_si128();
        __m128i hi = _mm_setzero_si128();
        __m128i mid = _mm_setzero_si128();
        for (DInt32 k = 0; k < fullRem; ++k)
        {
            __m128i xk = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)(data + pos + (DSizeT)k * 16)), bswap);
            if (k == 0) xk = _mm_xor_si128(xk, y);
            const DInt32 hIdx = fullRem - 1 - k;
            lo = _mm_xor_si128(lo, _mm_clmulepi64_si128(xk, H[hIdx], 0x00));
            hi = _mm_xor_si128(hi, _mm_clmulepi64_si128(xk, H[hIdx], 0x11));
            mid = _mm_xor_si128(mid, _mm_clmulepi64_si128(_mm_xor_si128(xk, _mm_srli_si128(xk, 8)), Hx[hIdx], 0x00));
        }
        mid = _mm_xor_si128(mid, _mm_xor_si128(lo, hi));
        lo = _mm_xor_si128(lo, _mm_slli_si128(mid, 8));
        hi = _mm_xor_si128(hi, _mm_srli_si128(mid, 8));
        y = gcm_reduce(lo, hi);
        pos += fullRem * 16;
    }

    const DInt32 tail = len - pos;
    if (tail > 0)
    {
        DByte tb[16] = { 0 };
        DMemCopy(tb, (DSizeT)tail, data + pos, (DSizeT)tail);
        __m128i xt = _mm_xor_si128(_mm_shuffle_epi8(_mm_loadu_si128((const __m128i*)tb), bswap), y);
        y = gcm_mul(xt, H[0]);
        DSecureZero(tb, sizeof(tb));
    }
    return y;
}

#define D_GCM_AES8_ROUND(rIdx)             \
    b0 = _mm_aesenc_si128(b0, rk[(rIdx)]); \
    b1 = _mm_aesenc_si128(b1, rk[(rIdx)]); \
    b2 = _mm_aesenc_si128(b2, rk[(rIdx)]); \
    b3 = _mm_aesenc_si128(b3, rk[(rIdx)]); \
    b4 = _mm_aesenc_si128(b4, rk[(rIdx)]); \
    b5 = _mm_aesenc_si128(b5, rk[(rIdx)]); \
    b6 = _mm_aesenc_si128(b6, rk[(rIdx)]); \
    b7 = _mm_aesenc_si128(b7, rk[(rIdx)])

#define D_GCM_GHASH_STEP(xVec, hIdx)                                       \
    lo = _mm_xor_si128(lo, _mm_clmulepi64_si128((xVec), H[(hIdx)], 0x00)); \
    hi = _mm_xor_si128(hi, _mm_clmulepi64_si128((xVec), H[(hIdx)], 0x11)); \
    mid = _mm_xor_si128(mid, _mm_clmulepi64_si128(_mm_xor_si128((xVec), _mm_srli_si128((xVec), 8)), Hx[(hIdx)], 0x00))

D_TARGET_GCM_STITCHED DVoid DAESNI::GCM_Seal_Stitched(const DByte* key, DInt32 keyBytes, const DByte iv12[12],
                                                      const DByte* aad, DInt32 aadLen, const DByte* pt, DInt32 ptLen,
                                                      DByte* ct, DByte tag[16])
{
    __m128i rk[15];
    DInt32 rounds = 10;
    gcm_expand_key(key, keyBytes, rk, &rounds);

    const __m128i bswap = _mm_setr_epi8(15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0);
    const __m128i bswapCtr = _mm_setr_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 15, 14, 13, 12);
    const __m128i inc1 = _mm_setr_epi32(0, 0, 0, 1);

    // Precompute H^1..H^8 (H[k] = H^(k+1) in shifted reflected domain) and Hx[k] = lo^hi
    __m128i H[8], Hx[8];
    __m128i Hraw = gcm_aes_enc1(rk, rounds, _mm_setzero_si128());
    H[0] = gcm_shift_left1(_mm_shuffle_epi8(Hraw, bswap));
    H[1] = gcm_mul(H[0], H[0]);
    H[2] = gcm_mul(H[1], H[0]);
    H[3] = gcm_mul(H[1], H[1]);
    H[4] = gcm_mul(H[3], H[0]);
    H[5] = gcm_mul(H[3], H[1]);
    H[6] = gcm_mul(H[3], H[2]);
    H[7] = gcm_mul(H[3], H[3]);
    for (DInt32 i = 0; i < 8; ++i)
        Hx[i] = _mm_xor_si128(H[i], _mm_srli_si128(H[i], 8));

    // J0 = iv12 || 0x00000001 (BE), EJ0 = AES(J0)
    DByte j0Bytes[16];
    DMemCopy(j0Bytes, 12, iv12, 12);
    j0Bytes[12] = 0;
    j0Bytes[13] = 0;
    j0Bytes[14] = 0;
    j0Bytes[15] = 1;
    __m128i J0 = _mm_loadu_si128((const __m128i*)j0Bytes);
    __m128i EJ0 = gcm_aes_enc1(rk, rounds, J0);

    // Counter starts at 2 (stored LE in lane 3)
    j0Bytes[12] = 2;
    j0Bytes[13] = 0;
    j0Bytes[14] = 0;
    j0Bytes[15] = 0;
    __m128i ctrLe = _mm_loadu_si128((const __m128i*)j0Bytes);

    __m128i y = _mm_setzero_si128();
    if (aadLen > 0) y = gcm_ghash_slice(y, H, Hx, bswap, aad, aadLen);

    DInt32 pos = 0;
    if (ptLen >= 128)
    {
        // Prologue: encrypt first 8 blocks
        __m128i b0 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
        ctrLe = _mm_add_epi32(ctrLe, inc1);
        __m128i b1 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
        ctrLe = _mm_add_epi32(ctrLe, inc1);
        __m128i b2 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
        ctrLe = _mm_add_epi32(ctrLe, inc1);
        __m128i b3 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
        ctrLe = _mm_add_epi32(ctrLe, inc1);
        __m128i b4 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
        ctrLe = _mm_add_epi32(ctrLe, inc1);
        __m128i b5 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
        ctrLe = _mm_add_epi32(ctrLe, inc1);
        __m128i b6 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
        ctrLe = _mm_add_epi32(ctrLe, inc1);
        __m128i b7 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
        ctrLe = _mm_add_epi32(ctrLe, inc1);

        for (DInt32 r = 1; r < rounds; ++r)
        {
            D_GCM_AES8_ROUND(r);
        }
        __m128i c0 = _mm_xor_si128(_mm_aesenclast_si128(b0, rk[rounds]), _mm_loadu_si128((const __m128i*)(pt + 0)));
        __m128i c1 = _mm_xor_si128(_mm_aesenclast_si128(b1, rk[rounds]), _mm_loadu_si128((const __m128i*)(pt + 16)));
        __m128i c2 = _mm_xor_si128(_mm_aesenclast_si128(b2, rk[rounds]), _mm_loadu_si128((const __m128i*)(pt + 32)));
        __m128i c3 = _mm_xor_si128(_mm_aesenclast_si128(b3, rk[rounds]), _mm_loadu_si128((const __m128i*)(pt + 48)));
        __m128i c4 = _mm_xor_si128(_mm_aesenclast_si128(b4, rk[rounds]), _mm_loadu_si128((const __m128i*)(pt + 64)));
        __m128i c5 = _mm_xor_si128(_mm_aesenclast_si128(b5, rk[rounds]), _mm_loadu_si128((const __m128i*)(pt + 80)));
        __m128i c6 = _mm_xor_si128(_mm_aesenclast_si128(b6, rk[rounds]), _mm_loadu_si128((const __m128i*)(pt + 96)));
        __m128i c7 = _mm_xor_si128(_mm_aesenclast_si128(b7, rk[rounds]), _mm_loadu_si128((const __m128i*)(pt + 112)));
        _mm_storeu_si128((__m128i*)(ct + 0), c0);
        _mm_storeu_si128((__m128i*)(ct + 16), c1);
        _mm_storeu_si128((__m128i*)(ct + 32), c2);
        _mm_storeu_si128((__m128i*)(ct + 48), c3);
        _mm_storeu_si128((__m128i*)(ct + 64), c4);
        _mm_storeu_si128((__m128i*)(ct + 80), c5);
        _mm_storeu_si128((__m128i*)(ct + 96), c6);
        _mm_storeu_si128((__m128i*)(ct + 112), c7);

        __m128i g0 = _mm_shuffle_epi8(c0, bswap);
        __m128i g1 = _mm_shuffle_epi8(c1, bswap);
        __m128i g2 = _mm_shuffle_epi8(c2, bswap);
        __m128i g3 = _mm_shuffle_epi8(c3, bswap);
        __m128i g4 = _mm_shuffle_epi8(c4, bswap);
        __m128i g5 = _mm_shuffle_epi8(c5, bswap);
        __m128i g6 = _mm_shuffle_epi8(c6, bswap);
        __m128i g7 = _mm_shuffle_epi8(c7, bswap);
        pos = 128;

        // Stitched main loop: encrypt next 8 blocks while GHASHing previous 8 blocks
        while (ptLen - pos >= 128)
        {
            b0 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
            ctrLe = _mm_add_epi32(ctrLe, inc1);
            b1 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
            ctrLe = _mm_add_epi32(ctrLe, inc1);
            b2 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
            ctrLe = _mm_add_epi32(ctrLe, inc1);
            b3 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
            ctrLe = _mm_add_epi32(ctrLe, inc1);
            b4 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
            ctrLe = _mm_add_epi32(ctrLe, inc1);
            b5 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
            ctrLe = _mm_add_epi32(ctrLe, inc1);
            b6 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
            ctrLe = _mm_add_epi32(ctrLe, inc1);
            b7 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
            ctrLe = _mm_add_epi32(ctrLe, inc1);

            g0 = _mm_xor_si128(g0, y);
            __m128i lo = _mm_clmulepi64_si128(g0, H[7], 0x00);
            __m128i hi = _mm_clmulepi64_si128(g0, H[7], 0x11);
            __m128i mid = _mm_clmulepi64_si128(_mm_xor_si128(g0, _mm_srli_si128(g0, 8)), Hx[7], 0x00);

            D_GCM_AES8_ROUND(1);
            D_GCM_GHASH_STEP(g1, 6);
            D_GCM_AES8_ROUND(2);
            D_GCM_GHASH_STEP(g2, 5);
            D_GCM_AES8_ROUND(3);
            D_GCM_GHASH_STEP(g3, 4);
            D_GCM_AES8_ROUND(4);
            D_GCM_GHASH_STEP(g4, 3);
            D_GCM_AES8_ROUND(5);
            D_GCM_GHASH_STEP(g5, 2);
            D_GCM_AES8_ROUND(6);
            D_GCM_GHASH_STEP(g6, 1);
            D_GCM_AES8_ROUND(7);
            D_GCM_GHASH_STEP(g7, 0);

            D_GCM_AES8_ROUND(8);
            mid = _mm_xor_si128(mid, _mm_xor_si128(lo, hi));
            lo = _mm_xor_si128(lo, _mm_slli_si128(mid, 8));
            hi = _mm_xor_si128(hi, _mm_srli_si128(mid, 8));

            D_GCM_AES8_ROUND(9);
            y = gcm_reduce(lo, hi);

            if (rounds >= 12)
            {
                D_GCM_AES8_ROUND(10);
                D_GCM_AES8_ROUND(11);
                if (rounds == 14)
                {
                    D_GCM_AES8_ROUND(12);
                    D_GCM_AES8_ROUND(13);
                }
            }

            c0 = _mm_xor_si128(_mm_aesenclast_si128(b0, rk[rounds]), _mm_loadu_si128((const __m128i*)(pt + pos + 0)));
            c1 = _mm_xor_si128(_mm_aesenclast_si128(b1, rk[rounds]), _mm_loadu_si128((const __m128i*)(pt + pos + 16)));
            c2 = _mm_xor_si128(_mm_aesenclast_si128(b2, rk[rounds]), _mm_loadu_si128((const __m128i*)(pt + pos + 32)));
            c3 = _mm_xor_si128(_mm_aesenclast_si128(b3, rk[rounds]), _mm_loadu_si128((const __m128i*)(pt + pos + 48)));
            c4 = _mm_xor_si128(_mm_aesenclast_si128(b4, rk[rounds]), _mm_loadu_si128((const __m128i*)(pt + pos + 64)));
            c5 = _mm_xor_si128(_mm_aesenclast_si128(b5, rk[rounds]), _mm_loadu_si128((const __m128i*)(pt + pos + 80)));
            c6 = _mm_xor_si128(_mm_aesenclast_si128(b6, rk[rounds]), _mm_loadu_si128((const __m128i*)(pt + pos + 96)));
            c7 = _mm_xor_si128(_mm_aesenclast_si128(b7, rk[rounds]), _mm_loadu_si128((const __m128i*)(pt + pos + 112)));

            _mm_storeu_si128((__m128i*)(ct + pos + 0), c0);
            _mm_storeu_si128((__m128i*)(ct + pos + 16), c1);
            _mm_storeu_si128((__m128i*)(ct + pos + 32), c2);
            _mm_storeu_si128((__m128i*)(ct + pos + 48), c3);
            _mm_storeu_si128((__m128i*)(ct + pos + 64), c4);
            _mm_storeu_si128((__m128i*)(ct + pos + 80), c5);
            _mm_storeu_si128((__m128i*)(ct + pos + 96), c6);
            _mm_storeu_si128((__m128i*)(ct + pos + 112), c7);

            g0 = _mm_shuffle_epi8(c0, bswap);
            g1 = _mm_shuffle_epi8(c1, bswap);
            g2 = _mm_shuffle_epi8(c2, bswap);
            g3 = _mm_shuffle_epi8(c3, bswap);
            g4 = _mm_shuffle_epi8(c4, bswap);
            g5 = _mm_shuffle_epi8(c5, bswap);
            g6 = _mm_shuffle_epi8(c6, bswap);
            g7 = _mm_shuffle_epi8(c7, bswap);
            pos += 128;
        }

        // Epilogue: GHASH the final 8 ciphertext blocks
        g0 = _mm_xor_si128(g0, y);
        __m128i lo = _mm_clmulepi64_si128(g0, H[7], 0x00);
        __m128i hi = _mm_clmulepi64_si128(g0, H[7], 0x11);
        __m128i mid = _mm_clmulepi64_si128(_mm_xor_si128(g0, _mm_srli_si128(g0, 8)), Hx[7], 0x00);
        D_GCM_GHASH_STEP(g1, 6);
        D_GCM_GHASH_STEP(g2, 5);
        D_GCM_GHASH_STEP(g3, 4);
        D_GCM_GHASH_STEP(g4, 3);
        D_GCM_GHASH_STEP(g5, 2);
        D_GCM_GHASH_STEP(g6, 1);
        D_GCM_GHASH_STEP(g7, 0);
        mid = _mm_xor_si128(mid, _mm_xor_si128(lo, hi));
        lo = _mm_xor_si128(lo, _mm_slli_si128(mid, 8));
        hi = _mm_xor_si128(hi, _mm_srli_si128(mid, 8));
        y = gcm_reduce(lo, hi);
    }

    // Remaining 0..127 bytes
    const DInt32 tailStart = pos;
    while (ptLen - pos >= 16)
    {
        __m128i ks = gcm_aes_enc1(rk, rounds, _mm_shuffle_epi8(ctrLe, bswapCtr));
        ctrLe = _mm_add_epi32(ctrLe, inc1);
        __m128i c = _mm_xor_si128(ks, _mm_loadu_si128((const __m128i*)(pt + pos)));
        _mm_storeu_si128((__m128i*)(ct + pos), c);
        pos += 16;
    }
    if (pos < ptLen)
    {
        __m128i ks = gcm_aes_enc1(rk, rounds, _mm_shuffle_epi8(ctrLe, bswapCtr));
        DByte ksBytes[16];
        _mm_storeu_si128((__m128i*)ksBytes, ks);
        DInt32 rem = ptLen - pos;
        for (DInt32 i = 0; i < rem; ++i)
            ct[pos + i] = (DByte)(pt[pos + i] ^ ksBytes[i]);
        DSecureZero(ksBytes, sizeof(ksBytes));
    }
    if (ptLen > tailStart) y = gcm_ghash_slice(y, H, Hx, bswap, ct + tailStart, ptLen - tailStart);

    // Final length block (reflected: hi64 = aadBits, lo64 = ptBits)
    __m128i lenBlk =
        _mm_set_epi64x((DInt64)((DUInt64)(DUInt32)aadLen * 8ULL), (DInt64)((DUInt64)(DUInt32)ptLen * 8ULL));
    y = gcm_mul(_mm_xor_si128(y, lenBlk), H[0]);
    __m128i finalTag = _mm_xor_si128(_mm_shuffle_epi8(y, bswap), EJ0);
    _mm_storeu_si128((__m128i*)tag, finalTag);

    DSecureZero(rk, sizeof(rk));
    DSecureZero(H, sizeof(H));
    DSecureZero(Hx, sizeof(Hx));
    DSecureZero(j0Bytes, sizeof(j0Bytes));
    DSecureZero(&Hraw, sizeof(Hraw));
    DSecureZero(&EJ0, sizeof(EJ0));
    DSecureZero(&y, sizeof(y));
}

D_TARGET_GCM_STITCHED DBool DAESNI::GCM_Open_Stitched(const DByte* key, DInt32 keyBytes, const DByte iv12[12],
                                                      const DByte* aad, DInt32 aadLen, const DByte* ct, DInt32 ctLen,
                                                      const DByte tag[16], DByte* pt)
{
    __m128i rk[15];
    DInt32 rounds = 10;
    gcm_expand_key(key, keyBytes, rk, &rounds);

    const __m128i bswap = _mm_setr_epi8(15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0);
    const __m128i bswapCtr = _mm_setr_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 15, 14, 13, 12);
    const __m128i inc1 = _mm_setr_epi32(0, 0, 0, 1);

    __m128i H[8], Hx[8];
    __m128i Hraw = gcm_aes_enc1(rk, rounds, _mm_setzero_si128());
    H[0] = gcm_shift_left1(_mm_shuffle_epi8(Hraw, bswap));
    H[1] = gcm_mul(H[0], H[0]);
    H[2] = gcm_mul(H[1], H[0]);
    H[3] = gcm_mul(H[1], H[1]);
    H[4] = gcm_mul(H[3], H[0]);
    H[5] = gcm_mul(H[3], H[1]);
    H[6] = gcm_mul(H[3], H[2]);
    H[7] = gcm_mul(H[3], H[3]);
    for (DInt32 i = 0; i < 8; ++i)
        Hx[i] = _mm_xor_si128(H[i], _mm_srli_si128(H[i], 8));

    DByte j0Bytes[16];
    DMemCopy(j0Bytes, 12, iv12, 12);
    j0Bytes[12] = 0;
    j0Bytes[13] = 0;
    j0Bytes[14] = 0;
    j0Bytes[15] = 1;
    __m128i EJ0 = gcm_aes_enc1(rk, rounds, _mm_loadu_si128((const __m128i*)j0Bytes));

    j0Bytes[12] = 2;
    j0Bytes[13] = 0;
    j0Bytes[14] = 0;
    j0Bytes[15] = 0;
    __m128i ctrLe = _mm_loadu_si128((const __m128i*)j0Bytes);

    __m128i y = _mm_setzero_si128();
    if (aadLen > 0) y = gcm_ghash_slice(y, H, Hx, bswap, aad, aadLen);

    const DBool inPlace = (ctLen > 0 && pt == ct);
    if (inPlace)
    {
        // In-place: authenticate ct BEFORE modifying pt
        y = gcm_ghash_slice(y, H, Hx, bswap, ct, ctLen);
        __m128i lenBlk =
            _mm_set_epi64x((DInt64)((DUInt64)(DUInt32)aadLen * 8ULL), (DInt64)((DUInt64)(DUInt32)ctLen * 8ULL));
        y = gcm_mul(_mm_xor_si128(y, lenBlk), H[0]);
        DByte expected[16];
        _mm_storeu_si128((__m128i*)expected, _mm_xor_si128(_mm_shuffle_epi8(y, bswap), EJ0));
        const DBool ok = DSecureCompare::Equal(expected, tag, 16);
        DSecureZero(expected, sizeof(expected));
        if (!ok)
        {
            DSecureZero(rk, sizeof(rk));
            DSecureZero(H, sizeof(H));
            DSecureZero(Hx, sizeof(Hx));
            DSecureZero(j0Bytes, sizeof(j0Bytes));
            DSecureZero(&Hraw, sizeof(Hraw));
            DSecureZero(&EJ0, sizeof(EJ0));
            DSecureZero(&y, sizeof(y));
            return false;
        }
        DInt32 pos = 0;
        while (ctLen - pos >= 128)
        {
            __m128i b0 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
            ctrLe = _mm_add_epi32(ctrLe, inc1);
            __m128i b1 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
            ctrLe = _mm_add_epi32(ctrLe, inc1);
            __m128i b2 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
            ctrLe = _mm_add_epi32(ctrLe, inc1);
            __m128i b3 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
            ctrLe = _mm_add_epi32(ctrLe, inc1);
            __m128i b4 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
            ctrLe = _mm_add_epi32(ctrLe, inc1);
            __m128i b5 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
            ctrLe = _mm_add_epi32(ctrLe, inc1);
            __m128i b6 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
            ctrLe = _mm_add_epi32(ctrLe, inc1);
            __m128i b7 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
            ctrLe = _mm_add_epi32(ctrLe, inc1);
            for (DInt32 r = 1; r < rounds; ++r)
            {
                D_GCM_AES8_ROUND(r);
            }
            _mm_storeu_si128((__m128i*)(pt + pos + 0), _mm_xor_si128(_mm_aesenclast_si128(b0, rk[rounds]),
                                                                     _mm_loadu_si128((const __m128i*)(ct + pos + 0))));
            _mm_storeu_si128(
                (__m128i*)(pt + pos + 16),
                _mm_xor_si128(_mm_aesenclast_si128(b1, rk[rounds]), _mm_loadu_si128((const __m128i*)(ct + pos + 16))));
            _mm_storeu_si128(
                (__m128i*)(pt + pos + 32),
                _mm_xor_si128(_mm_aesenclast_si128(b2, rk[rounds]), _mm_loadu_si128((const __m128i*)(ct + pos + 32))));
            _mm_storeu_si128(
                (__m128i*)(pt + pos + 48),
                _mm_xor_si128(_mm_aesenclast_si128(b3, rk[rounds]), _mm_loadu_si128((const __m128i*)(ct + pos + 48))));
            _mm_storeu_si128(
                (__m128i*)(pt + pos + 64),
                _mm_xor_si128(_mm_aesenclast_si128(b4, rk[rounds]), _mm_loadu_si128((const __m128i*)(ct + pos + 64))));
            _mm_storeu_si128(
                (__m128i*)(pt + pos + 80),
                _mm_xor_si128(_mm_aesenclast_si128(b5, rk[rounds]), _mm_loadu_si128((const __m128i*)(ct + pos + 80))));
            _mm_storeu_si128(
                (__m128i*)(pt + pos + 96),
                _mm_xor_si128(_mm_aesenclast_si128(b6, rk[rounds]), _mm_loadu_si128((const __m128i*)(ct + pos + 96))));
            _mm_storeu_si128(
                (__m128i*)(pt + pos + 112),
                _mm_xor_si128(_mm_aesenclast_si128(b7, rk[rounds]), _mm_loadu_si128((const __m128i*)(ct + pos + 112))));
            pos += 128;
        }
        while (ctLen - pos >= 16)
        {
            __m128i ks = gcm_aes_enc1(rk, rounds, _mm_shuffle_epi8(ctrLe, bswapCtr));
            ctrLe = _mm_add_epi32(ctrLe, inc1);
            _mm_storeu_si128((__m128i*)(pt + pos), _mm_xor_si128(ks, _mm_loadu_si128((const __m128i*)(ct + pos))));
            pos += 16;
        }
        if (pos < ctLen)
        {
            __m128i ks = gcm_aes_enc1(rk, rounds, _mm_shuffle_epi8(ctrLe, bswapCtr));
            DByte ksBytes[16];
            _mm_storeu_si128((__m128i*)ksBytes, ks);
            for (DInt32 i = 0; i < ctLen - pos; ++i)
                pt[pos + i] = (DByte)(ct[pos + i] ^ ksBytes[i]);
            DSecureZero(ksBytes, sizeof(ksBytes));
        }
        DSecureZero(rk, sizeof(rk));
        DSecureZero(H, sizeof(H));
        DSecureZero(Hx, sizeof(Hx));
        DSecureZero(j0Bytes, sizeof(j0Bytes));
        DSecureZero(&Hraw, sizeof(Hraw));
        DSecureZero(&EJ0, sizeof(EJ0));
        DSecureZero(&y, sizeof(y));
        return true;
    }

    // Out-of-place: single-pass stitched 8-way decrypt + 8-way GHASH (zero pt on tag failure!)
    DInt32 pos = 0;
    while (ctLen - pos >= 128)
    {
        __m128i c0 = _mm_loadu_si128((const __m128i*)(ct + pos + 0));
        __m128i c1 = _mm_loadu_si128((const __m128i*)(ct + pos + 16));
        __m128i c2 = _mm_loadu_si128((const __m128i*)(ct + pos + 32));
        __m128i c3 = _mm_loadu_si128((const __m128i*)(ct + pos + 48));
        __m128i c4 = _mm_loadu_si128((const __m128i*)(ct + pos + 64));
        __m128i c5 = _mm_loadu_si128((const __m128i*)(ct + pos + 80));
        __m128i c6 = _mm_loadu_si128((const __m128i*)(ct + pos + 96));
        __m128i c7 = _mm_loadu_si128((const __m128i*)(ct + pos + 112));

        __m128i g0 = _mm_xor_si128(_mm_shuffle_epi8(c0, bswap), y);
        __m128i g1 = _mm_shuffle_epi8(c1, bswap);
        __m128i g2 = _mm_shuffle_epi8(c2, bswap);
        __m128i g3 = _mm_shuffle_epi8(c3, bswap);
        __m128i g4 = _mm_shuffle_epi8(c4, bswap);
        __m128i g5 = _mm_shuffle_epi8(c5, bswap);
        __m128i g6 = _mm_shuffle_epi8(c6, bswap);
        __m128i g7 = _mm_shuffle_epi8(c7, bswap);

        __m128i b0 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
        ctrLe = _mm_add_epi32(ctrLe, inc1);
        __m128i b1 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
        ctrLe = _mm_add_epi32(ctrLe, inc1);
        __m128i b2 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
        ctrLe = _mm_add_epi32(ctrLe, inc1);
        __m128i b3 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
        ctrLe = _mm_add_epi32(ctrLe, inc1);
        __m128i b4 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
        ctrLe = _mm_add_epi32(ctrLe, inc1);
        __m128i b5 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
        ctrLe = _mm_add_epi32(ctrLe, inc1);
        __m128i b6 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
        ctrLe = _mm_add_epi32(ctrLe, inc1);
        __m128i b7 = _mm_xor_si128(_mm_shuffle_epi8(ctrLe, bswapCtr), rk[0]);
        ctrLe = _mm_add_epi32(ctrLe, inc1);

        __m128i lo = _mm_clmulepi64_si128(g0, H[7], 0x00);
        __m128i hi = _mm_clmulepi64_si128(g0, H[7], 0x11);
        __m128i mid = _mm_clmulepi64_si128(_mm_xor_si128(g0, _mm_srli_si128(g0, 8)), Hx[7], 0x00);

        D_GCM_AES8_ROUND(1);
        D_GCM_GHASH_STEP(g1, 6);
        D_GCM_AES8_ROUND(2);
        D_GCM_GHASH_STEP(g2, 5);
        D_GCM_AES8_ROUND(3);
        D_GCM_GHASH_STEP(g3, 4);
        D_GCM_AES8_ROUND(4);
        D_GCM_GHASH_STEP(g4, 3);
        D_GCM_AES8_ROUND(5);
        D_GCM_GHASH_STEP(g5, 2);
        D_GCM_AES8_ROUND(6);
        D_GCM_GHASH_STEP(g6, 1);
        D_GCM_AES8_ROUND(7);
        D_GCM_GHASH_STEP(g7, 0);

        D_GCM_AES8_ROUND(8);
        mid = _mm_xor_si128(mid, _mm_xor_si128(lo, hi));
        lo = _mm_xor_si128(lo, _mm_slli_si128(mid, 8));
        hi = _mm_xor_si128(hi, _mm_srli_si128(mid, 8));

        D_GCM_AES8_ROUND(9);
        y = gcm_reduce(lo, hi);

        if (rounds >= 12)
        {
            D_GCM_AES8_ROUND(10);
            D_GCM_AES8_ROUND(11);
            if (rounds == 14)
            {
                D_GCM_AES8_ROUND(12);
                D_GCM_AES8_ROUND(13);
            }
        }

        _mm_storeu_si128((__m128i*)(pt + pos + 0), _mm_xor_si128(_mm_aesenclast_si128(b0, rk[rounds]), c0));
        _mm_storeu_si128((__m128i*)(pt + pos + 16), _mm_xor_si128(_mm_aesenclast_si128(b1, rk[rounds]), c1));
        _mm_storeu_si128((__m128i*)(pt + pos + 32), _mm_xor_si128(_mm_aesenclast_si128(b2, rk[rounds]), c2));
        _mm_storeu_si128((__m128i*)(pt + pos + 48), _mm_xor_si128(_mm_aesenclast_si128(b3, rk[rounds]), c3));
        _mm_storeu_si128((__m128i*)(pt + pos + 64), _mm_xor_si128(_mm_aesenclast_si128(b4, rk[rounds]), c4));
        _mm_storeu_si128((__m128i*)(pt + pos + 80), _mm_xor_si128(_mm_aesenclast_si128(b5, rk[rounds]), c5));
        _mm_storeu_si128((__m128i*)(pt + pos + 96), _mm_xor_si128(_mm_aesenclast_si128(b6, rk[rounds]), c6));
        _mm_storeu_si128((__m128i*)(pt + pos + 112), _mm_xor_si128(_mm_aesenclast_si128(b7, rk[rounds]), c7));
        pos += 128;
    }

    const DInt32 tailStart = pos;
    if (ctLen > tailStart) y = gcm_ghash_slice(y, H, Hx, bswap, ct + tailStart, ctLen - tailStart);
    while (ctLen - pos >= 16)
    {
        __m128i ks = gcm_aes_enc1(rk, rounds, _mm_shuffle_epi8(ctrLe, bswapCtr));
        ctrLe = _mm_add_epi32(ctrLe, inc1);
        _mm_storeu_si128((__m128i*)(pt + pos), _mm_xor_si128(ks, _mm_loadu_si128((const __m128i*)(ct + pos))));
        pos += 16;
    }
    if (pos < ctLen)
    {
        __m128i ks = gcm_aes_enc1(rk, rounds, _mm_shuffle_epi8(ctrLe, bswapCtr));
        DByte ksBytes[16];
        _mm_storeu_si128((__m128i*)ksBytes, ks);
        for (DInt32 i = 0; i < ctLen - pos; ++i)
            pt[pos + i] = (DByte)(ct[pos + i] ^ ksBytes[i]);
        DSecureZero(ksBytes, sizeof(ksBytes));
    }

    __m128i lenBlk =
        _mm_set_epi64x((DInt64)((DUInt64)(DUInt32)aadLen * 8ULL), (DInt64)((DUInt64)(DUInt32)ctLen * 8ULL));
    y = gcm_mul(_mm_xor_si128(y, lenBlk), H[0]);
    DByte expected[16];
    _mm_storeu_si128((__m128i*)expected, _mm_xor_si128(_mm_shuffle_epi8(y, bswap), EJ0));
    const DBool ok = DSecureCompare::Equal(expected, tag, 16);
    DSecureZero(expected, sizeof(expected));

    DSecureZero(rk, sizeof(rk));
    DSecureZero(H, sizeof(H));
    DSecureZero(Hx, sizeof(Hx));
    DSecureZero(j0Bytes, sizeof(j0Bytes));
    DSecureZero(&Hraw, sizeof(Hraw));
    DSecureZero(&EJ0, sizeof(EJ0));
    DSecureZero(&y, sizeof(y));

    if (!ok)
    {
        if (pt != NULL && ctLen > 0) DSecureZero(pt, (DSizeT)ctLen);
        return false;
    }
    return true;
}

#undef D_GCM_AES8_ROUND
#undef D_GCM_GHASH_STEP

#else  // !HAVE_AESNI

static inline DVoid zero_stub(DByte* out, DInt32 len)
{
    if (out != NULL && len > 0) DStdLib::memset(out, 0, (DSizeT)len);
}

DVoid DAESNI::ExpandEncryptKey(const DByte*, DInt32, DByte rkEnc[15 * 16])
{
    zero_stub(rkEnc, 15 * 16);
}
DVoid DAESNI::ExpandDecryptKey(const DByte[15 * 16], DInt32, DByte rkDec[15 * 16])
{
    zero_stub(rkDec, 15 * 16);
}
DVoid DAESNI::BlockEncryptRK(const DByte[15 * 16], DInt32, const DByte[16], DByte out[16])
{
    zero_stub(out, 16);
}
DVoid DAESNI::BlockDecryptRK(const DByte[15 * 16], DInt32, const DByte[16], DByte out[16])
{
    zero_stub(out, 16);
}
DVoid DAESNI::ECB_EncryptRK(const DByte[15 * 16], DInt32, const DByte*, DInt32 len, DByte* out)
{
    zero_stub(out, len);
}
DVoid DAESNI::ECB_DecryptRK(const DByte[15 * 16], DInt32, const DByte*, DInt32 len, DByte* out)
{
    zero_stub(out, len);
}
DVoid DAESNI::CTR32_RK(const DByte[15 * 16], DInt32, DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub(out, len);
}
DVoid DAESNI::CTR128_RK(const DByte[15 * 16], DInt32, DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub(out, len);
}
DVoid DAESNI::CTR_LE32_RK(const DByte[15 * 16], DInt32, DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub(out, len);
}

DVoid DAESNI::AES128_BlockEncrypt(const DByte[16], DByte out[16], const DByte[16])
{
    zero_stub(out, 16);
}
DVoid DAESNI::AES128_BlockDecrypt(const DByte[16], DByte out[16], const DByte[16])
{
    zero_stub(out, 16);
}
DVoid DAESNI::AES192_BlockEncrypt(const DByte[16], DByte out[16], const DByte[24])
{
    zero_stub(out, 16);
}
DVoid DAESNI::AES192_BlockDecrypt(const DByte[16], DByte out[16], const DByte[24])
{
    zero_stub(out, 16);
}
DVoid DAESNI::AES256_BlockEncrypt(const DByte[16], DByte out[16], const DByte[32])
{
    zero_stub(out, 16);
}
DVoid DAESNI::AES256_BlockDecrypt(const DByte[16], DByte out[16], const DByte[32])
{
    zero_stub(out, 16);
}

DVoid DAESNI::AES128_CTR(const DByte[16], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub(out, len);
}
DVoid DAESNI::AES192_CTR(const DByte[24], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub(out, len);
}
DVoid DAESNI::AES256_CTR(const DByte[32], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub(out, len);
}
DVoid DAESNI::AES128_CTR128(const DByte[16], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub(out, len);
}
DVoid DAESNI::AES192_CTR128(const DByte[24], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub(out, len);
}
DVoid DAESNI::AES256_CTR128(const DByte[32], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub(out, len);
}

DVoid DAESNI::AES128_CBC_Encrypt(const DByte[16], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub(out, len);
}
DVoid DAESNI::AES192_CBC_Encrypt(const DByte[24], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub(out, len);
}
DVoid DAESNI::AES256_CBC_Encrypt(const DByte[32], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub(out, len);
}
DVoid DAESNI::AES128_CBC_Decrypt(const DByte[16], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub(out, len);
}
DVoid DAESNI::AES192_CBC_Decrypt(const DByte[24], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub(out, len);
}
DVoid DAESNI::AES256_CBC_Decrypt(const DByte[32], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub(out, len);
}

DVoid DAESNI::AES128_CFB_Encrypt(const DByte[16], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub(out, len);
}
DVoid DAESNI::AES192_CFB_Encrypt(const DByte[24], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub(out, len);
}
DVoid DAESNI::AES256_CFB_Encrypt(const DByte[32], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub(out, len);
}
DVoid DAESNI::AES128_CFB_Decrypt(const DByte[16], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub(out, len);
}
DVoid DAESNI::AES192_CFB_Decrypt(const DByte[24], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub(out, len);
}
DVoid DAESNI::AES256_CFB_Decrypt(const DByte[32], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub(out, len);
}

DVoid DAESNI::AES128_OFB(const DByte[16], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub(out, len);
}
DVoid DAESNI::AES192_OFB(const DByte[24], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub(out, len);
}
DVoid DAESNI::AES256_OFB(const DByte[32], DByte[16], const DByte*, DInt32 len, DByte* out)
{
    zero_stub(out, len);
}

DVoid DAESNI::AES128_XTS_Encrypt(const DByte[16], const DByte[16], const DByte[16], const DByte*, DInt32 len,
                                 DByte* out)
{
    zero_stub(out, len);
}
DVoid DAESNI::AES128_XTS_Decrypt(const DByte[16], const DByte[16], const DByte[16], const DByte*, DInt32 len,
                                 DByte* out)
{
    zero_stub(out, len);
}
DVoid DAESNI::AES256_XTS_Encrypt(const DByte[32], const DByte[32], const DByte[16], const DByte*, DInt32 len,
                                 DByte* out)
{
    zero_stub(out, len);
}
DVoid DAESNI::AES256_XTS_Decrypt(const DByte[32], const DByte[32], const DByte[16], const DByte*, DInt32 len,
                                 DByte* out)
{
    zero_stub(out, len);
}

DVoid DAESNI::GCM_Seal_Stitched(const DByte*, DInt32, const DByte[12], const DByte*, DInt32, const DByte*, DInt32 len,
                                DByte* ct, DByte tag[16])
{
    zero_stub(ct, len);
    zero_stub(tag, 16);
}

DBool DAESNI::GCM_Open_Stitched(const DByte*, DInt32, const DByte[12], const DByte*, DInt32, const DByte*, DInt32 len,
                                const DByte[16], DByte* pt)
{
    zero_stub(pt, len);
    return false;
}

#endif
