//
//  DChaChaPoly.h
//
//  ChaCha20-Poly1305 AEAD (RFC 8439 §2.8).
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Crypt/Cipher/Sym/DChaCha20.h"
#include "Crypt/MAC/DPoly1305.h"

#define CHACHAPOLY_KEY_SIZE CHACHA20_KEY_SIZE      // 32
#define CHACHAPOLY_NONCE_SIZE CHACHA20_NONCE_SIZE  // 12
#define CHACHAPOLY_TAG_SIZE POLY1305_TAG_SIZE      // 16

class DAPI DChaChaPoly
{
public:
    // RFC 8439 §2.8.1 AEAD Seal (supports in-place ct == pt; rejects partial/cross-input overlap)
    static DVoid Seal(const DByte key[CHACHAPOLY_KEY_SIZE], const DByte nonce[CHACHAPOLY_NONCE_SIZE], const DByte* aad,
                      DInt32 aadLen, const DByte* pt, DInt32 ptLen, DByte* ct, DByte tag[CHACHAPOLY_TAG_SIZE]);

    // RFC 8439 §2.8.1 AEAD Open (verifies Poly1305 tag in constant time BEFORE decrypting; fail-closed zeros pt)
    static DBool Open(const DByte key[CHACHAPOLY_KEY_SIZE], const DByte nonce[CHACHAPOLY_NONCE_SIZE], const DByte* aad,
                      DInt32 aadLen, const DByte* ct, DInt32 ctLen, const DByte tag[CHACHAPOLY_TAG_SIZE], DByte* pt);

    // DBuffer convenience overloads (Seal returns ct || tag[16])
    static DBuffer Seal(const DBuffer& key, const DBuffer& nonce, const DBuffer& aad, const DBuffer& pt);
    static DBool Open(const DBuffer& key, const DBuffer& nonce, const DBuffer& aad, const DBuffer& ctAndTag,
                      DBuffer& ptOut);
};
