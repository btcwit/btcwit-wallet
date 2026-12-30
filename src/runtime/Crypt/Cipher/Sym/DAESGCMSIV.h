//
//  DAESGCMSIV.h
//
//  AES-GCM-SIV (RFC 8452) — nonce-misuse-resistant authenticated encryption.
//
//  Hardware Acceleration:
//    - POLYVAL: 2-CLMUL Montgomery GF(2^128) reduction + 4-way aggregated Polyval4
//      on x86/x64 PCLMULQDQ and ARM64 PMULL, with constant-time 64-bit Karatsuba fallback.
//    - AES-CTR (LE32): single subkey expansion + 8-block parallel AES-NI / ARMv8-AESE.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"

#define AESGCMSIV_NONCE_SIZE 12
#define AESGCMSIV_TAG_SIZE 16

class DAPI DAESGCMSIV
{
public:
    // AES-128-GCM-SIV
    static DVoid Seal128(const DByte key[16], const DByte nonce[AESGCMSIV_NONCE_SIZE], const DByte* aad, DInt32 aadLen,
                         const DByte* pt, DInt32 ptLen, DByte* ct, DByte tag[AESGCMSIV_TAG_SIZE]);

    static DBool Open128(const DByte key[16], const DByte nonce[AESGCMSIV_NONCE_SIZE], const DByte* aad, DInt32 aadLen,
                         const DByte* ct, DInt32 ctLen, const DByte tag[AESGCMSIV_TAG_SIZE], DByte* pt);

    // AES-256-GCM-SIV
    static DVoid Seal256(const DByte key[32], const DByte nonce[AESGCMSIV_NONCE_SIZE], const DByte* aad, DInt32 aadLen,
                         const DByte* pt, DInt32 ptLen, DByte* ct, DByte tag[AESGCMSIV_TAG_SIZE]);

    static DBool Open256(const DByte key[32], const DByte nonce[AESGCMSIV_NONCE_SIZE], const DByte* aad, DInt32 aadLen,
                         const DByte* ct, DInt32 ctLen, const DByte tag[AESGCMSIV_TAG_SIZE], DByte* pt);

    // DBuffer convenience overloads (Seal returns ct || tag[16])
    static DBuffer Seal(const DBuffer& key, const DBuffer& nonce, const DBuffer& aad, const DBuffer& pt);
    static DBool Open(const DBuffer& key, const DBuffer& nonce, const DBuffer& aad, const DBuffer& ctAndTag,
                      DBuffer& ptOut);
};
