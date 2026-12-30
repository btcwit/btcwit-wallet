//
//  DHybridKEM.h
//
//  Hybrid post-quantum / classical KEM:
//    1. X25519MLKEM768    (IETF TLS 1.3 NamedGroup 0x11ec — ML-KEM-768 || X25519)
//    2. SecP256r1MLKEM768 (IETF TLS 1.3 NamedGroup 0x11eb — P-256 || ML-KEM-768)
//    3. CombineXWing      (CFRG X-Wing SHA3-256 IND-CCA2 standalone combiner)
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"

#define DHYBRIDKEM_X25519_MLKEM768_EK_SIZE 1216  // 1184 (ek_pq) + 32 (pk_x)
#define DHYBRIDKEM_X25519_MLKEM768_DK_SIZE 2432  // 2400 (dk_pq) + 32 (sk_x)
#define DHYBRIDKEM_X25519_MLKEM768_CT_SIZE 1120  // 1088 (ct_pq) + 32 (pk_eph_x)
#define DHYBRIDKEM_X25519_MLKEM768_SS_SIZE 64    // 32 (ss_pq) + 32 (ss_x)

#define DHYBRIDKEM_P256_MLKEM768_EK_SIZE 1249  // 65 (0x04||X||Y P-256) + 1184 (ek_pq)
#define DHYBRIDKEM_P256_MLKEM768_DK_SIZE 2432  // 32 (sk_p256) + 2400 (dk_pq)
#define DHYBRIDKEM_P256_MLKEM768_CT_SIZE 1153  // 65 (0x04||X||Y P-256) + 1088 (ct_pq)
#define DHYBRIDKEM_P256_MLKEM768_SS_SIZE 64    // 32 (ss_p256) + 32 (ss_pq)

#define DHYBRIDKEM_XWING_SS_SIZE 32  // SHA3-256(ss_M || ss_X || ct_X || pk_X || "\.//^\")

class DAPI DHybridKEM
{
public:
    // ----- X25519 + ML-KEM-768 (TLS 1.3 X25519MLKEM768, 0x11ec) -----

    // Deterministic KeyGen from explicit seeds (KAT / fixture testing).
    static DBool X25519MLKEM768_KeyGen(const DByte d_pq[32], const DByte z_pq[32], const DByte sk_x[32],
                                       DByte ek[DHYBRIDKEM_X25519_MLKEM768_EK_SIZE],
                                       DByte dk[DHYBRIDKEM_X25519_MLKEM768_DK_SIZE]);

    // CSPRNG-seeded KeyGen (recommended for production).
    static DBool X25519MLKEM768_KeyGen(DByte ek[DHYBRIDKEM_X25519_MLKEM768_EK_SIZE],
                                       DByte dk[DHYBRIDKEM_X25519_MLKEM768_DK_SIZE]);

    // Deterministic Encapsulate from explicit randomness (KAT / fixture testing).
    static DBool X25519MLKEM768_Encapsulate(const DByte ek[DHYBRIDKEM_X25519_MLKEM768_EK_SIZE], const DByte m_pq[32],
                                            const DByte sk_eph_x[32], DByte ct[DHYBRIDKEM_X25519_MLKEM768_CT_SIZE],
                                            DByte ss[DHYBRIDKEM_X25519_MLKEM768_SS_SIZE]);

    // CSPRNG-seeded Encapsulate (recommended for production).
    static DBool X25519MLKEM768_Encapsulate(const DByte ek[DHYBRIDKEM_X25519_MLKEM768_EK_SIZE],
                                            DByte ct[DHYBRIDKEM_X25519_MLKEM768_CT_SIZE],
                                            DByte ss[DHYBRIDKEM_X25519_MLKEM768_SS_SIZE]);

    // Decapsulate (retains ML-KEM implicit rejection; rejects all-zero low-order X25519 share).
    static DBool X25519MLKEM768_Decapsulate(const DByte dk[DHYBRIDKEM_X25519_MLKEM768_DK_SIZE],
                                            const DByte ct[DHYBRIDKEM_X25519_MLKEM768_CT_SIZE],
                                            DByte ss[DHYBRIDKEM_X25519_MLKEM768_SS_SIZE]);

    // DBuffer Overloads for X25519MLKEM768
    static DBool X25519MLKEM768_KeyGen(DBuffer& outEk, DBuffer& outDk);
    static DBool X25519MLKEM768_Encapsulate(const DBuffer& ek, DBuffer& outCt, DBuffer& outSs);
    static DBool X25519MLKEM768_Decapsulate(const DBuffer& dk, const DBuffer& ct, DBuffer& outSs);

    // ----- SecP256r1 + ML-KEM-768 (TLS 1.3 SecP256r1MLKEM768, 0x11eb: P-256 first, ML-KEM-768 second) -----

    // Deterministic KeyGen from explicit seeds (sk_p256 must satisfy 1 <= sk_p256 < n).
    static DBool SecP256r1MLKEM768_KeyGen(const DByte sk_p256[32], const DByte d_pq[32], const DByte z_pq[32],
                                          DByte ek[DHYBRIDKEM_P256_MLKEM768_EK_SIZE],
                                          DByte dk[DHYBRIDKEM_P256_MLKEM768_DK_SIZE]);

    // CSPRNG-seeded KeyGen.
    static DBool SecP256r1MLKEM768_KeyGen(DByte ek[DHYBRIDKEM_P256_MLKEM768_EK_SIZE],
                                          DByte dk[DHYBRIDKEM_P256_MLKEM768_DK_SIZE]);

    // Deterministic Encapsulate from explicit randomness.
    static DBool SecP256r1MLKEM768_Encapsulate(const DByte ek[DHYBRIDKEM_P256_MLKEM768_EK_SIZE],
                                               const DByte sk_eph_p256[32], const DByte m_pq[32],
                                               DByte ct[DHYBRIDKEM_P256_MLKEM768_CT_SIZE],
                                               DByte ss[DHYBRIDKEM_P256_MLKEM768_SS_SIZE]);

    // CSPRNG-seeded Encapsulate.
    static DBool SecP256r1MLKEM768_Encapsulate(const DByte ek[DHYBRIDKEM_P256_MLKEM768_EK_SIZE],
                                               DByte ct[DHYBRIDKEM_P256_MLKEM768_CT_SIZE],
                                               DByte ss[DHYBRIDKEM_P256_MLKEM768_SS_SIZE]);

    // Decapsulate (validates peer SEC1 uncompressed P-256 point + ML-KEM-768 implicit rejection).
    static DBool SecP256r1MLKEM768_Decapsulate(const DByte dk[DHYBRIDKEM_P256_MLKEM768_DK_SIZE],
                                               const DByte ct[DHYBRIDKEM_P256_MLKEM768_CT_SIZE],
                                               DByte ss[DHYBRIDKEM_P256_MLKEM768_SS_SIZE]);

    // DBuffer Overloads for SecP256r1MLKEM768
    static DBool SecP256r1MLKEM768_KeyGen(DBuffer& outEk, DBuffer& outDk);
    static DBool SecP256r1MLKEM768_Encapsulate(const DBuffer& ek, DBuffer& outCt, DBuffer& outSs);
    static DBool SecP256r1MLKEM768_Decapsulate(const DBuffer& dk, const DBuffer& ct, DBuffer& outSs);

    // ----- CFRG X-Wing Standalone IND-CCA2 Combiner (draft-connolly-cfrg-xwing-kem) -----
    // Computes outSS[32] = SHA3-256(ss_pq(32) || ss_x(32) || ct_x(32) || pk_x(32) || "\.//^\"),
    // binding the classical X25519 ephemeral ciphertext & recipient public key for non-TLS standalone protocols.
    static DBool CombineXWing(const DByte ss64[DHYBRIDKEM_X25519_MLKEM768_SS_SIZE], const DByte ct_x[32],
                              const DByte pk_x[32], DByte outSS[DHYBRIDKEM_XWING_SS_SIZE]);

    static DBool X25519MLKEM768_CombineXWing(const DByte ss64[DHYBRIDKEM_X25519_MLKEM768_SS_SIZE],
                                             const DByte ct[DHYBRIDKEM_X25519_MLKEM768_CT_SIZE],
                                             const DByte ek[DHYBRIDKEM_X25519_MLKEM768_EK_SIZE],
                                             DByte outSS[DHYBRIDKEM_XWING_SS_SIZE]);
};
