//
//  DAESGCM.h
//
//  AES-GCM AEAD (NIST SP 800-38D / RFC 5116 / RFC 5288).
//
//  Features:
//    - Single AES key expansion per Seal/Open (8-block parallel GCTR on AES-NI & ARMv8-AESE).
//    - 4-way Karatsuba GHASH on PCLMULQDQ (DGHASHNI) & ARMv8 PMULL (DGHASHARM), plus
//      constant-time 64-bit Karatsuba software GHASH fallback.
//    - Standard 96-bit (12-byte) IV API + general variable-length IV NIST SP 800-38D §7.1 API.
//    - Streaming multi-chunk AEAD context (DAESGCM::Ctx).
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"
#include "DSymCrypt.h"

#define AESGCM_NONCE_SIZE 12
#define AESGCM_TAG_SIZE 16

class DAPI DAESGCM
{
public:
    // =========================================================================
    // Streaming AES-GCM Context (NIST SP 800-38D)
    // Call sequence:
    //   Encrypt: Init -> [UpdateAAD...] -> [UpdateEncrypt...] -> FinalSeal
    //   Decrypt: Init -> [UpdateAAD...] -> [UpdateDecrypt...] -> FinalOpen
    // Note: In streaming decryption, plaintext bytes emitted by UpdateDecrypt
    // MUST NOT be trusted or exposed by the caller until FinalOpen() returns true!
    // =========================================================================
    struct DAPI Ctx
    {
        DSymCrypt::AESKey ks;
        DByte H[16];
        DByte Y[16];
        DByte hPows[64];
        DByte J0[16];
        DByte counter[16];
        DByte ksBuf[16];
        DByte aadPartial[16];
        DByte ctPartial[16];
        DUInt64 totalAadBytes;
        DUInt64 totalDataBytes;
        DInt32 ksUsed;
        DInt32 aadPartialLen;
        DInt32 ctPartialLen;
        DInt32 ghashBackend;  // 0 = CT software, 1 = PCLMULQDQ, 2 = ARM PMULL
        DInt32 mode;          // 0 = AAD phase, 1 = Encrypting, 2 = Decrypting, 3 = Finalized
        DBool initialized;

        Ctx();
        ~Ctx();

        DBool Init(const DByte* key, DInt32 keyLen, const DByte* iv, DInt32 ivLen);
        DBool UpdateAAD(const DByte* aad, DInt32 aadLen);
        DBool UpdateEncrypt(const DByte* pt, DInt32 ptLen, DByte* ct);
        DBool UpdateDecrypt(const DByte* ct, DInt32 ctLen, DByte* pt);
        DBool FinalSeal(DByte tagOut[AESGCM_TAG_SIZE]);
        DBool FinalOpen(const DByte expectedTag[AESGCM_TAG_SIZE]);
        DVoid Cleanup();
    };

    // =========================================================================
    // Standard 96-bit (12-byte) Nonce One-Shot API
    // =========================================================================
    static DVoid Seal128(const DByte key[16], const DByte nonce[AESGCM_NONCE_SIZE], const DByte* aad, DInt32 aadLen,
                         const DByte* pt, DInt32 ptLen, DByte* ct, DByte tag[AESGCM_TAG_SIZE]);
    static DBool Open128(const DByte key[16], const DByte nonce[AESGCM_NONCE_SIZE], const DByte* aad, DInt32 aadLen,
                         const DByte* ct, DInt32 ctLen, const DByte tag[AESGCM_TAG_SIZE], DByte* pt);

    static DVoid Seal192(const DByte key[24], const DByte nonce[AESGCM_NONCE_SIZE], const DByte* aad, DInt32 aadLen,
                         const DByte* pt, DInt32 ptLen, DByte* ct, DByte tag[AESGCM_TAG_SIZE]);
    static DBool Open192(const DByte key[24], const DByte nonce[AESGCM_NONCE_SIZE], const DByte* aad, DInt32 aadLen,
                         const DByte* ct, DInt32 ctLen, const DByte tag[AESGCM_TAG_SIZE], DByte* pt);

    static DVoid Seal256(const DByte key[32], const DByte nonce[AESGCM_NONCE_SIZE], const DByte* aad, DInt32 aadLen,
                         const DByte* pt, DInt32 ptLen, DByte* ct, DByte tag[AESGCM_TAG_SIZE]);
    static DBool Open256(const DByte key[32], const DByte nonce[AESGCM_NONCE_SIZE], const DByte* aad, DInt32 aadLen,
                         const DByte* ct, DInt32 ctLen, const DByte tag[AESGCM_TAG_SIZE], DByte* pt);

    // =========================================================================
    // Variable-Length IV One-Shot API (NIST SP 800-38D §7.1; ivLen <= 0 rejected!)
    // =========================================================================
    static DBool Seal128_VarIV(const DByte key[16], const DByte* iv, DInt32 ivLen, const DByte* aad, DInt32 aadLen,
                               const DByte* pt, DInt32 ptLen, DByte* ct, DByte tag[AESGCM_TAG_SIZE]);
    static DBool Open128_VarIV(const DByte key[16], const DByte* iv, DInt32 ivLen, const DByte* aad, DInt32 aadLen,
                               const DByte* ct, DInt32 ctLen, const DByte tag[AESGCM_TAG_SIZE], DByte* pt);

    static DBool Seal192_VarIV(const DByte key[24], const DByte* iv, DInt32 ivLen, const DByte* aad, DInt32 aadLen,
                               const DByte* pt, DInt32 ptLen, DByte* ct, DByte tag[AESGCM_TAG_SIZE]);
    static DBool Open192_VarIV(const DByte key[24], const DByte* iv, DInt32 ivLen, const DByte* aad, DInt32 aadLen,
                               const DByte* ct, DInt32 ctLen, const DByte tag[AESGCM_TAG_SIZE], DByte* pt);

    static DBool Seal256_VarIV(const DByte key[32], const DByte* iv, DInt32 ivLen, const DByte* aad, DInt32 aadLen,
                               const DByte* pt, DInt32 ptLen, DByte* ct, DByte tag[AESGCM_TAG_SIZE]);
    static DBool Open256_VarIV(const DByte key[32], const DByte* iv, DInt32 ivLen, const DByte* aad, DInt32 aadLen,
                               const DByte* ct, DInt32 ctLen, const DByte tag[AESGCM_TAG_SIZE], DByte* pt);

    // =========================================================================
    // DBuffer Convenience Overloads (Seal returns ct || tag[16])
    // =========================================================================
    static DBuffer Seal(const DBuffer& key, const DBuffer& iv, const DBuffer& aad, const DBuffer& pt);
    static DBool Open(const DBuffer& key, const DBuffer& iv, const DBuffer& aad, const DBuffer& ctAndTag,
                      DBuffer& ptOut);
};
