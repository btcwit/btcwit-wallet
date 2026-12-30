//
//  DECP384.h
//
//  secp384r1 / NIST P-384 — Constant-time ECDH, ECDSA (RFC 6979 & Hedged),
//  Shamir's double-scalar verification, and SEC1 0x02/0x03/0x04 point serialization.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"

#define DECP384_KEY_SIZE 48                // private / shared / SHA-384 digest size
#define DECP384_PUBKEY_SIZE 96             // raw uncompressed (X || Y)
#define DECP384_SIG_SIZE 96                // raw r || s (48 + 48)
#define DECP384_SEC1_UNCOMPRESSED_SIZE 97  // 0x04 || X || Y
#define DECP384_SEC1_COMPRESSED_SIZE 49    // 0x02/0x03 || X

class DAPI DECP384
{
public:
    static DBool KeyGen(DByte sk[DECP384_KEY_SIZE], DByte pk[DECP384_PUBKEY_SIZE]);
    static DBool DerivePublicKey(const DByte sk[DECP384_KEY_SIZE], DByte pk[DECP384_PUBKEY_SIZE]);

    // SEC1 point validation & serialization
    static DBool IsValidPublicKey(const DByte pk[DECP384_PUBKEY_SIZE]);
    static DBool CompressPublicKey(const DByte pk[DECP384_PUBKEY_SIZE], DByte out49[DECP384_SEC1_COMPRESSED_SIZE]);
    static DBool DecompressPublicKey(const DByte in49[DECP384_SEC1_COMPRESSED_SIZE], DByte pk[DECP384_PUBKEY_SIZE]);
    static DBool EncodeSEC1Uncompressed(const DByte pk[DECP384_PUBKEY_SIZE],
                                        DByte out97[DECP384_SEC1_UNCOMPRESSED_SIZE]);
    static DBool ParseSEC1PublicKey(const DByte* sec1, DInt32 sec1Len, DByte pk[DECP384_PUBKEY_SIZE]);

    // ECDH: shared = (sk * peerPk).X
    static DBool ECDH(const DByte sk[DECP384_KEY_SIZE], const DByte peerPk[DECP384_PUBKEY_SIZE],
                      DByte shared[DECP384_KEY_SIZE]);

    // ECDSA Sign (RFC 6979 deterministic via HMAC-SHA-384 + retry loop; Hedged via CSPRNG + RFC 6979 §3.6)
    static DBool ECDSA_Sign(const DByte sk[DECP384_KEY_SIZE], const DByte msgHash[DECP384_KEY_SIZE],
                            DByte sig[DECP384_SIG_SIZE]);
    static DBool ECDSA_Sign(const DByte sk[DECP384_KEY_SIZE], const DByte* msgHash, DInt32 hashLen,
                            DByte sig[DECP384_SIG_SIZE]);
    static DBool ECDSA_SignHedged(const DByte sk[DECP384_KEY_SIZE], const DByte msgHash[DECP384_KEY_SIZE],
                                  DByte sig[DECP384_SIG_SIZE]);
    static DBool ECDSA_SignHedged(const DByte sk[DECP384_KEY_SIZE], const DByte* msgHash, DInt32 hashLen,
                                  DByte sig[DECP384_SIG_SIZE]);

    // ECDSA Verify (Shamir's u1*G + u2*Q joint scalar multiplication)
    static DBool ECDSA_Verify(const DByte pk[DECP384_PUBKEY_SIZE], const DByte msgHash[DECP384_KEY_SIZE],
                              const DByte sig[DECP384_SIG_SIZE]);
    static DBool ECDSA_Verify(const DByte pk[DECP384_PUBKEY_SIZE], const DByte* msgHash, DInt32 hashLen,
                              const DByte sig[DECP384_SIG_SIZE]);

    // Modern DBuffer Overloads
    static DBuffer DerivePublicKey(const DBuffer& sk);
    static DBuffer CompressPublicKey(const DBuffer& pk);
    static DBuffer DecompressPublicKey(const DBuffer& in49);
    static DBuffer EncodeSEC1Uncompressed(const DBuffer& pk);
    static DBuffer ParseSEC1PublicKey(const DBuffer& sec1);
    static DBuffer ECDH(const DBuffer& sk, const DBuffer& peerPk);
    static DBuffer ECDSA_Sign(const DBuffer& sk, const DBuffer& msgHash);
    static DBuffer ECDSA_SignHedged(const DBuffer& sk, const DBuffer& msgHash);
    static DBool ECDSA_Verify(const DBuffer& pk, const DBuffer& msgHash, const DBuffer& sig);
};
