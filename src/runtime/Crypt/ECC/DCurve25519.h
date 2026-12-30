//
//  DCurve25519.h
//
//  X25519 — Diffie-Hellman key exchange on Curve25519 (RFC 7748).
//  64-bit 5x51-bit radix-2^51 constant-time Montgomery ladder with DECCConstTime value barriers.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"

#define X25519_KEY_SIZE 32  // private / public / shared are all 32 bytes

class DAPI DCurve25519
{
public:
    // X25519 scalar multiplication: out = scalar * basePoint (mod 2^255-19).
    // Performs RFC 7748 §5 scalar clamping and u[255] bit clearing internally.
    static DVoid ScalarMult(const DByte scalar[X25519_KEY_SIZE], const DByte basePoint[X25519_KEY_SIZE],
                            DByte out[X25519_KEY_SIZE]);

    // Derive 32-byte X25519 public key from 32-byte private key using base point u = 9.
    static DVoid DerivePublicKey(const DByte privKey[X25519_KEY_SIZE], DByte pubKey[X25519_KEY_SIZE]);

    // Compute 32-byte ECDH shared secret and reject all-zero output (low-order points) in constant time.
    static DBool ComputeShared(const DByte privKey[X25519_KEY_SIZE], const DByte peerPub[X25519_KEY_SIZE],
                               DByte shared[X25519_KEY_SIZE]);

    // Modern DBuffer Overloads
    static DBuffer DerivePublicKey(const DBuffer& privKey);
    static DBuffer ComputeShared(const DBuffer& privKey, const DBuffer& peerPub);
};
