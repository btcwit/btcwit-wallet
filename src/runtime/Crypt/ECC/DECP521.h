//
//  DECP521.h
//
//  secp521r1 / NIST P-521 — Constant-time ECDH, ECDSA (RFC 6979 & Hedged),
//  FIPS 186-5 explicit-length bits2int (supporting native 64B SHA-512 without
//  padding or out-of-bounds reads), Shamir's double-scalar verification, and
//  SEC1 uncompressed (0x04, 133B) / compressed (0x02/0x03, 67B) serialization.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"

#define DECP521_KEY_SIZE 66                 // 521-bit scalar/coord, right-aligned in 66 bytes
#define DECP521_PUBKEY_SIZE 132             // raw uncompressed (X || Y), 66 + 66 bytes
#define DECP521_SIG_SIZE 132                // raw r || s, 66 + 66 bytes
#define DECP521_SEC1_UNCOMPRESSED_SIZE 133  // 0x04 || X(66) || Y(66)
#define DECP521_SEC1_COMPRESSED_SIZE 67     // 0x02/0x03 || X(66)

class DAPI DECP521
{
public:
    static DBool KeyGen(DByte sk[DECP521_KEY_SIZE], DByte pk[DECP521_PUBKEY_SIZE]);
    static DBool DerivePublicKey(const DByte sk[DECP521_KEY_SIZE], DByte pk[DECP521_PUBKEY_SIZE]);

    // SEC1 point validation & serialization
    static DBool IsValidPublicKey(const DByte pk[DECP521_PUBKEY_SIZE]);
    static DBool CompressPublicKey(const DByte pk[DECP521_PUBKEY_SIZE], DByte out67[DECP521_SEC1_COMPRESSED_SIZE]);
    static DBool DecompressPublicKey(const DByte in67[DECP521_SEC1_COMPRESSED_SIZE], DByte pk[DECP521_PUBKEY_SIZE]);
    static DBool EncodeSEC1Uncompressed(const DByte pk[DECP521_PUBKEY_SIZE],
                                        DByte out133[DECP521_SEC1_UNCOMPRESSED_SIZE]);
    static DBool ParseSEC1PublicKey(const DByte* sec1, DInt32 sec1Len, DByte pk[DECP521_PUBKEY_SIZE]);

    // ECDH: shared = (sk * peerPk).X
    static DBool ECDH(const DByte sk[DECP521_KEY_SIZE], const DByte peerPk[DECP521_PUBKEY_SIZE],
                      DByte shared[DECP521_KEY_SIZE]);

    // Explicit-length FIPS 186-5 / RFC 6979 ECDSA Sign & Verify:
    //   Accepts raw SHA-512 (hashLen = 64) directly without caller zero-padding,
    //   and applies strict FIPS 186-5 leftmost-521-bit truncation when hashLen * 8 > 521.
    static DBool ECDSA_Sign(const DByte sk[DECP521_KEY_SIZE], const DByte* msgHash, DInt32 hashLen,
                            DByte sig[DECP521_SIG_SIZE]);
    static DBool ECDSA_SignHedged(const DByte sk[DECP521_KEY_SIZE], const DByte* msgHash, DInt32 hashLen,
                                  DByte sig[DECP521_SIG_SIZE]);
    static DBool ECDSA_Verify(const DByte pk[DECP521_PUBKEY_SIZE], const DByte* msgHash, DInt32 hashLen,
                              const DByte sig[DECP521_SIG_SIZE]);

    // Legacy 3-argument pre-aligned 66-byte integer ECDSA Sign / Verify (100% backward compatible
    // with DTLS13 [0x00, 0x00, sha512[64]] callers).
    static DBool ECDSA_Sign(const DByte sk[DECP521_KEY_SIZE], const DByte msgHash[DECP521_KEY_SIZE],
                            DByte sig[DECP521_SIG_SIZE]);
    static DBool ECDSA_SignHedged(const DByte sk[DECP521_KEY_SIZE], const DByte msgHash[DECP521_KEY_SIZE],
                                  DByte sig[DECP521_SIG_SIZE]);
    static DBool ECDSA_Verify(const DByte pk[DECP521_PUBKEY_SIZE], const DByte msgHash[DECP521_KEY_SIZE],
                              const DByte sig[DECP521_SIG_SIZE]);

    // Modern DBuffer Overloads (accept 64B SHA-512, 66B pre-aligned, or arbitrary digest lengths)
    static DBuffer DerivePublicKey(const DBuffer& sk);
    static DBuffer CompressPublicKey(const DBuffer& pk);
    static DBuffer DecompressPublicKey(const DBuffer& in67);
    static DBuffer EncodeSEC1Uncompressed(const DBuffer& pk);
    static DBuffer ParseSEC1PublicKey(const DBuffer& sec1);
    static DBuffer ECDH(const DBuffer& sk, const DBuffer& peerPk);
    static DBuffer ECDSA_Sign(const DBuffer& sk, const DBuffer& msgHash);
    static DBuffer ECDSA_SignHedged(const DBuffer& sk, const DBuffer& msgHash);
    static DBool ECDSA_Verify(const DBuffer& pk, const DBuffer& msgHash, const DBuffer& sig);
};
