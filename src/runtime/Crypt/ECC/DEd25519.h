//
//  DEd25519.h
//
//  Ed25519 / Ed25519ctx / Ed25519ph signature schemes (RFC 8032 §5.1) —
//  EdDSA over twisted Edwards Curve25519:
//    - 64-bit 5x51-bit radix-2^51 field arithmetic + 4-bit constant-time basepoint table
//    - Zero-allocation streaming SHA-512 (no heap copy of message or secret nonce prefix)
//    - Strict RFC 8032 / libsodium / Wycheproof validation: canonical y < p, S < L,
//      non-negative zero, and rejection of all 8 small-order torsion points on A and R
//    - Shamir's 2x2-bit double-scalar multiplication for fast public signature verification
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"

#define ED25519_SEED_SIZE 32
#define ED25519_PUBKEY_SIZE 32
#define ED25519_PRIVKEY_SIZE 64  // seed (32) || pubkey (32)
#define ED25519_SIG_SIZE 64      // R (32) || S (32)
#define ED25519_MAX_CTX_SIZE 255

class DAPI DEd25519
{
public:
    // Derive 32-byte public key + 64-byte private key (seed || pubkey) from 32-byte CSPRNG seed.
    static DVoid KeyPair(const DByte seed[ED25519_SEED_SIZE], DByte pubKey[ED25519_PUBKEY_SIZE],
                         DByte privKey[ED25519_PRIVKEY_SIZE]);

    // Derive only the 32-byte public key from a 32-byte seed.
    static DBool SeedToPubKey(const DByte seed[ED25519_SEED_SIZE], DByte pubKey[ED25519_PUBKEY_SIZE]);

    // Generate a fresh keypair using DCSPRNG.
    static DBool KeyGen(DByte pubKey[ED25519_PUBKEY_SIZE], DByte privKey[ED25519_PRIVKEY_SIZE]);

    // Validate that pubKey is a canonical, on-curve, non-torsion Ed25519 public key ([8]A != O).
    static DBool IsValidPublicKey(const DByte pubKey[ED25519_PUBKEY_SIZE]);

    // PureEd25519 Sign (legacy void API; writes 0^64 on invalid arguments) & fail-closed bool API.
    static DVoid Sign(const DByte privKey[ED25519_PRIVKEY_SIZE], const DByte* msg, DInt32 msgLen,
                      DByte sig[ED25519_SIG_SIZE]);
    static DBool TrySign(const DByte privKey[ED25519_PRIVKEY_SIZE], const DByte* msg, DInt32 msgLen,
                         DByte sig[ED25519_SIG_SIZE]);
    static DBool SignWithSeed(const DByte seed[ED25519_SEED_SIZE], const DByte* msg, DInt32 msgLen,
                              DByte sig[ED25519_SIG_SIZE]);

    // PureEd25519 Verify (strict canonical y < p, S < L, and small-order torsion rejection on A & R).
    static DBool Verify(const DByte pubKey[ED25519_PUBKEY_SIZE], const DByte* msg, DInt32 msgLen,
                        const DByte sig[ED25519_SIG_SIZE]);

    // RFC 8032 §5.1 Ed25519ctx (domain-separated with context ctx[0..ctxLen-1], 0 <= ctxLen <= 255;
    // note RFC 8032 §5.1 recommends non-empty context 1 <= ctxLen <= 255).
    static DBool SignCtx(const DByte privKey[ED25519_PRIVKEY_SIZE], const DByte* msg, DInt32 msgLen, const DByte* ctx,
                         DInt32 ctxLen, DByte sig[ED25519_SIG_SIZE]);
    static DBool VerifyCtx(const DByte pubKey[ED25519_PUBKEY_SIZE], const DByte* msg, DInt32 msgLen, const DByte* ctx,
                           DInt32 ctxLen, const DByte sig[ED25519_SIG_SIZE]);

    // RFC 8032 §5.1 Ed25519ph (prehashed PH(M) = SHA-512(M), optional context 0 <= ctxLen <= 255).
    static DBool SignPh(const DByte privKey[ED25519_PRIVKEY_SIZE], const DByte* msg, DInt32 msgLen, const DByte* ctx,
                        DInt32 ctxLen, DByte sig[ED25519_SIG_SIZE]);
    static DBool VerifyPh(const DByte pubKey[ED25519_PUBKEY_SIZE], const DByte* msg, DInt32 msgLen, const DByte* ctx,
                          DInt32 ctxLen, const DByte sig[ED25519_SIG_SIZE]);

    // Pre-computed SHA-512 digest entrypoints for Ed25519ph (for multi-GB streaming callers).
    static DBool SignPhDigest(const DByte privKey[ED25519_PRIVKEY_SIZE], const DByte sha512Digest[64], const DByte* ctx,
                              DInt32 ctxLen, DByte sig[ED25519_SIG_SIZE]);
    static DBool VerifyPhDigest(const DByte pubKey[ED25519_PUBKEY_SIZE], const DByte sha512Digest[64], const DByte* ctx,
                                DInt32 ctxLen, const DByte sig[ED25519_SIG_SIZE]);

    // Modern DBuffer Overloads
    static DBool KeyPair(const DBuffer& seed, DBuffer& pubKey, DBuffer& privKey);
    static DBuffer Sign(const DBuffer& privKey, const DBuffer& msg);
    static DBool Verify(const DBuffer& pubKey, const DBuffer& msg, const DBuffer& sig);
    static DBuffer SignCtx(const DBuffer& privKey, const DBuffer& msg, const DBuffer& ctx);
    static DBool VerifyCtx(const DBuffer& pubKey, const DBuffer& msg, const DBuffer& ctx, const DBuffer& sig);
    static DBuffer SignPh(const DBuffer& privKey, const DBuffer& msg, const DBuffer& ctx = DBuffer());
    static DBool VerifyPh(const DBuffer& pubKey, const DBuffer& msg, const DBuffer& sig,
                          const DBuffer& ctx = DBuffer());
};
