//
//  DSymCrypt.h
//
//  Created by BTCWit Contributors on 20/05/2018 for Dream.
//  Copyright 2018. All rights reserved.
//
//  T3.4 deprecation policy (2026-05):
//    The legacy block / stream ciphers below are kept for backward
//    compatibility but should not be used in new code:
//
//      DES / 3DES  — superseded by AES; FIPS 140-3 retired in 2023
//      RC4-40/128  — broken (RFC 7465 prohibits in TLS); IETF deprecated
//      TEA         — old game-format helper; cryptographically weak
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

#define D_DEPRECATED_LEGACY_CIPHER(msg) D_DEPRECATED(msg)

#define DES_BLOCK_SIZE 8  // 64 bits, defined in the standard
#define DES_KEY_SIZE 8    // 56 bits used, but must supply 64 (8 are ignored)
#define DES3_KEY_SIZE 24  // 192 bits

#define AES_BLOCK_SIZE 16  // 128 bits
#define AES128_KEYSIZE 16  // 128 bits
#define AES192_KEYSIZE 24  // 192 bits
#define AES256_KEYSIZE 32  // 256 bits

#define RC4_40_KEYSIZE 5    // 40  bits
#define RC4_128_KEYSIZE 16  // 128 bits

#define TEA_BLOCK_SIZE 8  // 64 bits
#define TEA_KEY_SIZE 16   // 128 bits

typedef enum
{
    OP_ENCRYPT,
    OP_DECRYPT
} op_type;

class DAPI DSymCrypt
{
public:
    // Reusable pre-expanded AES key schedule (dispatches to AES-NI, ARMv8-AESE,
    // or constant-time 2-block bitsliced tower-field software AES; auto-wiped on destruction).
    struct DAPI AESKey
    {
        D_ALIGN(16) DByte rkEnc[15 * 16];
        D_ALIGN(16) DByte rkDec[15 * 16];
        DUInt32 swRk[15][8];
        DInt32 rounds;
        DInt32 keyBytes;
        DByte backend;  // 0 = uninit, 1 = AES-NI, 2 = ARMv8-AESE, 3 = Bitsliced CT SW
        DByte hasDec;

        AESKey() noexcept;
        ~AESKey() noexcept;

        DBool InitEncrypt(const DByte* key, DInt32 keyLen) noexcept;
        DBool InitDecrypt(const DByte* key, DInt32 keyLen) noexcept;
        DBool InitSoftware(const DByte* key, DInt32 keyLen) noexcept;
        DVoid Cleanup() noexcept;

        DVoid EncryptBlock(const DByte in[16], DByte out[16]) const noexcept;
        DVoid DecryptBlock(const DByte in[16], DByte out[16]) const noexcept;

        // Multi-block ECB (len must be positive multiple of 16)
        DVoid EncryptECB(const DByte* in, DInt32 len, DByte* out) const noexcept;
        DVoid DecryptECB(const DByte* in, DInt32 len, DByte* out) const noexcept;

        // Multi-block CTR keystream XOR (arbitrary len >= 0; advances counter in place)
        DVoid EncryptCTR32(DByte counter[16], const DByte* in, DInt32 len, DByte* out) const noexcept;
        DVoid EncryptCTR128(DByte counter[16], const DByte* in, DInt32 len, DByte* out) const noexcept;
        DVoid EncryptCTR_LE32(DByte counter[16], const DByte* in, DInt32 len, DByte* out) const noexcept;
    };

    //DES — DEPRECATED (T3.4): superseded by AES; FIPS 140-3 retired 2023.
    D_DEPRECATED_LEGACY_CIPHER("DES is broken; use DAESModes::CBC or DAESGCM")
    static DVoid DES_Encrypt(const DByte* plaintext, const DInt32 plaintext_len, DByte* ciphertext, DVoid* iv,
                             const DByte* key);
    D_DEPRECATED_LEGACY_CIPHER("DES is broken; use DAESModes::CBC or DAESGCM")
    static DVoid DES_Decrypt(const unsigned char* ciphertext, const DInt32 ciphertext_len, DByte* plaintext, DVoid* iv,
                             const DByte* key);

    //3DES — DEPRECATED (T3.4): superseded by AES; NIST SP 800-131A retired 2023.
    D_DEPRECATED_LEGACY_CIPHER("3DES is retired; use DAESModes::CBC or DAESGCM")
    static DVoid DES3_Encrypt(const DByte* plaintext, const DInt32 plaintext_len, DByte* ciphertext, DVoid* iv,
                              const DByte* key);
    D_DEPRECATED_LEGACY_CIPHER("3DES is retired; use DAESModes::CBC or DAESGCM")
    static DVoid DES3_Decrypt(const DByte* ciphertext, const DInt32 ciphertext_len, DByte* plaintext, DVoid* iv,
                              const DByte* key);

    //RC2 — legacy PKCS#12 interop (RFC 2268)
    static DBool RC2_SetKey(DByte keySchedule[128], const DByte* key, DInt32 keyLen, DInt32 effectiveBits);
    static DVoid RC2_Encrypt(const DByte* plaintext, const DInt32 plaintext_len, DByte* ciphertext, DVoid* iv,
                             const DByte keySchedule[128]);
    static DVoid RC2_Decrypt(const DByte* ciphertext, const DInt32 ciphertext_len, DByte* plaintext, DVoid* iv,
                             const DByte keySchedule[128]);

    //AES128 CBC
    static DVoid AES128_Encrypt(const DByte* plaintext, const DInt32 plaintext_len, DByte ciphertext[], DVoid* iv,
                                const DByte* key);
    static DVoid AES128_Decrypt(DByte* ciphertext, DInt32 ciphertext_len, DByte plaintext[], DVoid* iv,
                                const DByte* key);
    static DVoid AES128_Decrypt(const DByte* ciphertext, DInt32 ciphertext_len, DByte plaintext[], DVoid* iv,
                                const DByte* key);

    //AES192 CBC
    static DVoid AES192_Encrypt(const DByte* plaintext, const DInt32 plaintext_len, DByte ciphertext[], DVoid* iv,
                                const DByte* key);
    static DVoid AES192_Decrypt(const DByte* ciphertext, const DInt32 ciphertext_len, DByte plaintext[], DVoid* iv,
                                const DByte* key);

    //AES256 CBC
    static DVoid AES256_Encrypt(const DByte* plaintext, const DInt32 plaintext_len, DByte ciphertext[], DVoid* iv,
                                const DByte* key);
    static DVoid AES256_Decrypt(const DByte* ciphertext, const DInt32 ciphertext_len, DByte plaintext[], DVoid* iv,
                                const DByte* key);

    // Single-block AES (dispatches AES-NI -> ARMv8-AESE -> constant-time bitsliced software AES)
    static DVoid AES_BlockEncrypt(const DByte in[16], DByte out[16], const DByte* key, DInt32 keyLen);
    static DVoid AES_BlockDecrypt(const DByte in[16], DByte out[16], const DByte* key, DInt32 keyLen);

    // Direct constant-time bitsliced software AES entry points (for cross-verification on HW-accelerated CPUs)
    static DVoid AES_SoftwareBlockEncrypt(const DByte in[16], DByte out[16], const DByte* key, DInt32 keyLen);
    static DVoid AES_SoftwareBlockDecrypt(const DByte in[16], DByte out[16], const DByte* key, DInt32 keyLen);

    //RC4 40 — DEPRECATED (T3.4): RFC 7465 prohibits RC4 in TLS.
    D_DEPRECATED_LEGACY_CIPHER("RC4 is broken (RFC 7465); use DChaCha20 or DAESCTR")
    static DVoid RC4_40_Encrypt(const DByte* plaintext, const DInt32 plaintext_len, DByte ciphertext[], DVoid* state,
                                const DByte* key);
    D_DEPRECATED_LEGACY_CIPHER("RC4 is broken (RFC 7465); use DChaCha20 or DAESCTR")
    static DVoid RC4_40_Decrypt(const DByte* ciphertext, const DInt32 ciphertext_len, DByte plaintext[], DVoid* state,
                                const DByte* key);

    //RC4 128 — DEPRECATED (T3.4): RFC 7465 prohibits RC4 in TLS.
    D_DEPRECATED_LEGACY_CIPHER("RC4 is broken (RFC 7465); use DChaCha20 or DAESCTR")
    static DVoid RC4_128_Encrypt(const DByte* plaintext, const DInt32 plaintext_len, DByte ciphertext[], DVoid* state,
                                 const DByte* key);
    D_DEPRECATED_LEGACY_CIPHER("RC4 is broken (RFC 7465); use DChaCha20 or DAESCTR")
    static DVoid RC4_128_Decrypt(const DByte* ciphertext, const DInt32 ciphertext_len, DByte plaintext[], DVoid* state,
                                 const DByte* key);

    //TEA — DEPRECATED (T3.4): cryptographically weak (related-key attack);
    // originally added for game-format compatibility. Use DChaCha20 instead.
    D_DEPRECATED_LEGACY_CIPHER("TEA is weak; use DChaCha20 for new code")
    static DInt32 TEA_Encrypt_len(DInt32 nInBufLen);
    D_DEPRECATED_LEGACY_CIPHER("TEA is weak; use DChaCha20 for new code")
    static DVoid TEA_Encrypt(const DByte* pInBuf, DInt32 nInBufLen, const DByte* pKey, DByte* pOutBuf,
                             DInt32* pOutBufLen);
    D_DEPRECATED_LEGACY_CIPHER("TEA is weak; use DChaCha20 for new code")
    static DVoid TEA_Block_Encrypt(const DByte* pInBuf, const DByte* pKey, DByte* pOutBuf);

    D_DEPRECATED_LEGACY_CIPHER("TEA is weak; use DChaCha20 for new code")
    static DInt32 TEA_Decrypt_len(const DByte* pInBuf, DInt32 nInBufLen, const DByte* pKey);
    D_DEPRECATED_LEGACY_CIPHER("TEA is weak; use DChaCha20 for new code")
    static DBool TEA_Decrypt(const DByte* pInBuf, DInt32 nInBufLen, const DByte* pKey, DByte* pOutBuf,
                             DInt32* pOutBufLen);
    D_DEPRECATED_LEGACY_CIPHER("TEA is weak; use DChaCha20 for new code")
    static DVoid TEA_Block_Decrypt(const DByte* pInBuf, const DByte* pKey, DByte* pOutBuf);
};
