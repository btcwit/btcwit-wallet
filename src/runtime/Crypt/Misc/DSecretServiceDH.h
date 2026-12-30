//
//  DSecretServiceDH.h
//
//  @internal Local IPC Key Agreement for D-Bus Secret Service
//            (`dh-ietf1024-sha256-aes128-cbc-pkcs7`, Secret Service Spec §7.3).
//
//  SCOPE WARNING:
//    1024-bit Oakley Group 2 is restricted exclusively to local D-Bus IPC
//    session-key establishment per the freedesktop.org specification and must
//    never be used for remote/network key exchange (use DCurve25519, DECP256,
//    DMLKEM768, or DFFDHE >= 2048-bit instead).
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"

class DAPI DSecretServiceDH
{
public:
    static constexpr DInt32 EXPONENT_SIZE = 32;
    static constexpr DInt32 PUBLIC_KEY_SIZE = 128;
    static constexpr DInt32 SESSION_KEY_SIZE = 16;

    static const DByte* GetOakleyGroup2Prime() noexcept;

    static DBool GenerateKeyPair(DByte exponentOut[EXPONENT_SIZE], DByte publicKeyOut[PUBLIC_KEY_SIZE]);
    static DBool GenerateKeyPair(DBuffer& exponentOut, DBuffer& publicKeyOut);

    static DBool DerivePublicKey(const DByte exponent[EXPONENT_SIZE], DByte publicKeyOut[PUBLIC_KEY_SIZE]);
    static DBool DerivePublicKey(const DBuffer& exponent, DBuffer& publicKeyOut);

    static DBool ComputeSessionKey(const DByte exponent[EXPONENT_SIZE], const DByte* peer, DInt32 peerLen,
                                   DByte keyOut[SESSION_KEY_SIZE]);
    static DBool ComputeSessionKey(const DBuffer& exponent, const DBuffer& peer, DBuffer& keyOut);
};

DAPI DBool _DSecretServiceDhPublic(const DByte exponent[32], DByte publicKey[128]);
DAPI DBool _DSecretServiceDhKey(const DByte exponent[32], const DByte* peer, DInt32 peerLen, DByte key[16]);

// Modern DBuffer overloads
DAPI DBool _DSecretServiceDhPublic(const DBuffer& exponent, DBuffer& outPublicKey);
DAPI DBool _DSecretServiceDhKey(const DBuffer& exponent, const DBuffer& peer, DBuffer& outKey);
