//
//  DAESNI.h
//
//  AES-128 / AES-192 / AES-256 primitives and bulk modes accelerated by
//  x86/x86_64 AES-NI + SSE2 instructions (aesenc / aesenclast / aesdec /
//  aesdeclast / aesimc / aeskeygenassist).
//
//  Caller MUST check DCPUFeature::HasAESNI() before invoking — calling
//  on a CPU without AES-NI raises SIGILL. Zero SSSE3 instructions are
//  emitted in this module ("aes,sse2" only), making it 100% safe under
//  hypervisors that expose AES-NI without SSSE3.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

class DAPI DAESNI
{
public:
    // ---- Single-block primitives (expand key per call) ----
    static DVoid AES128_BlockEncrypt(const DByte in[16], DByte out[16], const DByte key[16]);
    static DVoid AES128_BlockDecrypt(const DByte in[16], DByte out[16], const DByte key[16]);

    static DVoid AES192_BlockEncrypt(const DByte in[16], DByte out[16], const DByte key[24]);
    static DVoid AES192_BlockDecrypt(const DByte in[16], DByte out[16], const DByte key[24]);

    static DVoid AES256_BlockEncrypt(const DByte in[16], DByte out[16], const DByte key[32]);
    static DVoid AES256_BlockDecrypt(const DByte in[16], DByte out[16], const DByte key[32]);

    // ---- Pre-expanded round-key schedule helpers (key expanded ONCE) ----
    // rkEnc / rkDec hold (rounds + 1) * 16 bytes (max 15 * 16 = 240 bytes).
    // rounds = 10 (AES-128), 12 (AES-192), or 14 (AES-256).
    static DVoid ExpandEncryptKey(const DByte* key, DInt32 keyBytes, DByte rkEnc[15 * 16]);
    static DVoid ExpandDecryptKey(const DByte rkEnc[15 * 16], DInt32 rounds, DByte rkDec[15 * 16]);

    static DVoid BlockEncryptRK(const DByte rkEnc[15 * 16], DInt32 rounds, const DByte in[16], DByte out[16]);
    static DVoid BlockDecryptRK(const DByte rkDec[15 * 16], DInt32 rounds, const DByte in[16], DByte out[16]);

    // 8-block pipelined ECB over pre-expanded round keys (len must be positive multiple of 16).
    static DVoid ECB_EncryptRK(const DByte rkEnc[15 * 16], DInt32 rounds, const DByte* in, DInt32 len, DByte* out);
    static DVoid ECB_DecryptRK(const DByte rkDec[15 * 16], DInt32 rounds, const DByte* in, DInt32 len, DByte* out);

    // 8-block pipelined CTR modes over pre-expanded round keys:
    //   CTR32_RK:    NIST GCM 32-bit big-endian counter in counter[12..15] (high 96 bits fixed)
    //   CTR128_RK:   NIST SP 800-38A full 128-bit big-endian counter
    //   CTR_LE32_RK: RFC 8452 AES-GCM-SIV 32-bit little-endian counter in counter[0..3]
    static DVoid CTR32_RK(const DByte rkEnc[15 * 16], DInt32 rounds, DByte counter[16], const DByte* in, DInt32 len,
                          DByte* out);
    static DVoid CTR128_RK(const DByte rkEnc[15 * 16], DInt32 rounds, DByte counter[16], const DByte* in, DInt32 len,
                           DByte* out);
    static DVoid CTR_LE32_RK(const DByte rkEnc[15 * 16], DInt32 rounds, DByte counter[16], const DByte* in, DInt32 len,
                             DByte* out);

    // ---- GCM-style CTR mode (32-bit BE counter in bytes 12..15) ----
    static DVoid AES128_CTR(const DByte key[16], DByte counter[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid AES192_CTR(const DByte key[24], DByte counter[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid AES256_CTR(const DByte key[32], DByte counter[16], const DByte* in, DInt32 len, DByte* out);

    // ---- NIST SP 800-38A §6.5 CTR mode (128-bit BE counter) ----
    static DVoid AES128_CTR128(const DByte key[16], DByte counter[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid AES192_CTR128(const DByte key[24], DByte counter[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid AES256_CTR128(const DByte key[32], DByte counter[16], const DByte* in, DInt32 len, DByte* out);

    // ---- NIST SP 800-38A §6.2 CBC mode (len must be positive multiple of 16) ----
    static DVoid AES128_CBC_Encrypt(const DByte key[16], DByte iv[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid AES192_CBC_Encrypt(const DByte key[24], DByte iv[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid AES256_CBC_Encrypt(const DByte key[32], DByte iv[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid AES128_CBC_Decrypt(const DByte key[16], DByte iv[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid AES192_CBC_Decrypt(const DByte key[24], DByte iv[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid AES256_CBC_Decrypt(const DByte key[32], DByte iv[16], const DByte* in, DInt32 len, DByte* out);

    // ---- NIST SP 800-38A §6.3 CFB-128 mode (len must be positive multiple of 16) ----
    static DVoid AES128_CFB_Encrypt(const DByte key[16], DByte iv[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid AES192_CFB_Encrypt(const DByte key[24], DByte iv[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid AES256_CFB_Encrypt(const DByte key[32], DByte iv[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid AES128_CFB_Decrypt(const DByte key[16], DByte iv[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid AES192_CFB_Decrypt(const DByte key[24], DByte iv[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid AES256_CFB_Decrypt(const DByte key[32], DByte iv[16], const DByte* in, DInt32 len, DByte* out);

    // ---- NIST SP 800-38A §6.4 OFB mode (len must be positive multiple of 16) ----
    static DVoid AES128_OFB(const DByte key[16], DByte iv[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid AES192_OFB(const DByte key[24], DByte iv[16], const DByte* in, DInt32 len, DByte* out);
    static DVoid AES256_OFB(const DByte key[32], DByte iv[16], const DByte* in, DInt32 len, DByte* out);

    // ---- IEEE 1619-2007 / NIST SP 800-38E XTS mode (block-aligned core: len >= 16, len % 16 == 0) ----
    static DVoid AES128_XTS_Encrypt(const DByte k1[16], const DByte k2[16], const DByte tweak[16], const DByte* in,
                                    DInt32 len, DByte* out);
    static DVoid AES128_XTS_Decrypt(const DByte k1[16], const DByte k2[16], const DByte tweak[16], const DByte* in,
                                    DInt32 len, DByte* out);
    static DVoid AES256_XTS_Encrypt(const DByte k1[32], const DByte k2[32], const DByte tweak[16], const DByte* in,
                                    DInt32 len, DByte* out);
    static DVoid AES256_XTS_Decrypt(const DByte k1[32], const DByte k2[32], const DByte tweak[16], const DByte* in,
                                    DInt32 len, DByte* out);

    // ---- Single-pass 8-way stitched AES-NI CTR32 + Reflected PCLMULQDQ GHASH (96-bit IV) ----
    // Caller MUST check DCPUFeature::HasAESNI() && DCPUFeature::HasPCLMULQDQ() && DCPUFeature::HasSSSE3().
    static DVoid GCM_Seal_Stitched(const DByte* key, DInt32 keyBytes, const DByte iv12[12], const DByte* aad,
                                   DInt32 aadLen, const DByte* pt, DInt32 ptLen, DByte* ct, DByte tag[16]);
    static DBool GCM_Open_Stitched(const DByte* key, DInt32 keyBytes, const DByte iv12[12], const DByte* aad,
                                   DInt32 aadLen, const DByte* ct, DInt32 ctLen, const DByte tag[16], DByte* pt);
};
