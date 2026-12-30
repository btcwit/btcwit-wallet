//
//  DECP256.h
//
//  secp256r1 / NIST P-256 / prime256v1 — Constant-time ECDH, ECDSA (RFC 6979 & Hedged),
//  and SEC1 uncompressed (0x04) / compressed (0x02/0x03) public key serialization.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"

#define DECP256_KEY_SIZE 32                // private key / ECDH shared X-coordinate
#define DECP256_PUBKEY_SIZE 64             // raw uncompressed (X || Y)
#define DECP256_SIG_SIZE 64                // raw r || s (32 + 32)
#define DECP256_SEC1_UNCOMPRESSED_SIZE 65  // 0x04 || X || Y
#define DECP256_SEC1_COMPRESSED_SIZE 33    // 0x02/0x03 || X

class DAPI DECP256
{
public:
    static DBool KeyGen(DByte sk[DECP256_KEY_SIZE], DByte pk[DECP256_PUBKEY_SIZE]);
    static DBool DerivePublicKey(const DByte sk[DECP256_KEY_SIZE], DByte pk[DECP256_PUBKEY_SIZE]);

    // SEC1 point validation & serialization
    static DBool IsValidPublicKey(const DByte pk[DECP256_PUBKEY_SIZE]);
    static DBool CompressPublicKey(const DByte pk[DECP256_PUBKEY_SIZE], DByte out33[DECP256_SEC1_COMPRESSED_SIZE]);
    static DBool DecompressPublicKey(const DByte in33[DECP256_SEC1_COMPRESSED_SIZE], DByte pk[DECP256_PUBKEY_SIZE]);
    static DBool EncodeSEC1Uncompressed(const DByte pk[DECP256_PUBKEY_SIZE],
                                        DByte out65[DECP256_SEC1_UNCOMPRESSED_SIZE]);
    static DBool ParseSEC1PublicKey(const DByte* sec1, DInt32 sec1Len, DByte pk[DECP256_PUBKEY_SIZE]);

    // ECDH: shared = (sk * peerPk).X
    static DBool ECDH(const DByte sk[DECP256_KEY_SIZE], const DByte peerPk[DECP256_PUBKEY_SIZE],
                      DByte shared[DECP256_KEY_SIZE]);

    // ECDSA Sign (RFC 6979 deterministic via HMAC-SHA-256 + retry loop; Hedged via CSPRNG + RFC 6979 §3.6)
    static DBool ECDSA_Sign(const DByte sk[DECP256_KEY_SIZE], const DByte msgHash[DECP256_KEY_SIZE],
                            DByte sig[DECP256_SIG_SIZE]);
    static DBool ECDSA_Sign(const DByte sk[DECP256_KEY_SIZE], const DByte* msgHash, DInt32 hashLen,
                            DByte sig[DECP256_SIG_SIZE]);
    static DBool ECDSA_SignHedged(const DByte sk[DECP256_KEY_SIZE], const DByte msgHash[DECP256_KEY_SIZE],
                                  DByte sig[DECP256_SIG_SIZE]);
    static DBool ECDSA_SignHedged(const DByte sk[DECP256_KEY_SIZE], const DByte* msgHash, DInt32 hashLen,
                                  DByte sig[DECP256_SIG_SIZE]);

    // ECDSA Verify (Shamir's u1*G + u2*Q joint scalar multiplication)
    static DBool ECDSA_Verify(const DByte pk[DECP256_PUBKEY_SIZE], const DByte msgHash[DECP256_KEY_SIZE],
                              const DByte sig[DECP256_SIG_SIZE]);
    static DBool ECDSA_Verify(const DByte pk[DECP256_PUBKEY_SIZE], const DByte* msgHash, DInt32 hashLen,
                              const DByte sig[DECP256_SIG_SIZE]);

    // Modern DBuffer Overloads
    static DBuffer DerivePublicKey(const DBuffer& sk);
    static DBuffer CompressPublicKey(const DBuffer& pk);
    static DBuffer DecompressPublicKey(const DBuffer& in33);
    static DBuffer EncodeSEC1Uncompressed(const DBuffer& pk);
    static DBuffer ParseSEC1PublicKey(const DBuffer& sec1);
    static DBuffer ECDH(const DBuffer& sk, const DBuffer& peerPk);
    static DBuffer ECDSA_Sign(const DBuffer& sk, const DBuffer& msgHash);
    static DBuffer ECDSA_SignHedged(const DBuffer& sk, const DBuffer& msgHash);
    static DBool ECDSA_Verify(const DBuffer& pk, const DBuffer& msgHash, const DBuffer& sig);
};
