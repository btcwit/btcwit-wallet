//
//  DTLS13Hybrid.h — TLS 1.3 post-quantum hybrid key exchange (X25519MLKEM768 & SecP256r1MLKEM768)
//
#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Crypt/KEM/DMLKEM768.h"

#define DTLS13_GRP_SECP256R1_MLKEM768 0x11EB
#define DTLS13_GRP_X25519_MLKEM768 0x11EC

#define DTLS13_HYBRID_CLIENT_SHARE_SIZE (DMLKEM768_EK_SIZE + 32)  // 1216
#define DTLS13_HYBRID_SERVER_SHARE_SIZE (DMLKEM768_CT_SIZE + 32)  // 1120
#define DTLS13_HYBRID_SHARED_SIZE 64

#define DTLS13_HYBRID_P256_MLKEM768_CLIENT_SHARE_SIZE (65 + DMLKEM768_EK_SIZE)  // 1249
#define DTLS13_HYBRID_P256_MLKEM768_SERVER_SHARE_SIZE (65 + DMLKEM768_CT_SIZE)  // 1153
#define DTLS13_HYBRID_P256_MLKEM768_SHARED_SIZE 64

#define DTLS13_HYBRID_MAX_CLIENT_SHARE_SIZE DTLS13_HYBRID_P256_MLKEM768_CLIENT_SHARE_SIZE
#define DTLS13_HYBRID_MAX_SERVER_SHARE_SIZE DTLS13_HYBRID_P256_MLKEM768_SERVER_SHARE_SIZE
#define DTLS13_HYBRID_MAX_SHARED_SIZE 64
#define DTLS13_HYBRID_MAX_DK_SIZE DMLKEM768_DK_SIZE

class DAPI DTLS13Hybrid
{
public:
    static DBool IsHybridGroup(DUInt16 group);
    static DInt32 ClientShareSize(DUInt16 group);
    static DInt32 ServerShareSize(DUInt16 group);
    static DInt32 SharedSecretSize(DUInt16 group);
    static DInt32 DecapKeySize(DUInt16 group);

    static DBool BuildClientShare(const DByte x25519_sk[32], const DByte mlkem_d[32], const DByte mlkem_z[32],
                                  DByte client_share_out[DTLS13_HYBRID_CLIENT_SHARE_SIZE],
                                  DByte mlkem_dk_out[DMLKEM768_DK_SIZE]);

    static DBool ClientProcess(const DByte server_share[DTLS13_HYBRID_SERVER_SHARE_SIZE],
                               const DByte x25519_client_sk[32], const DByte mlkem_client_dk[DMLKEM768_DK_SIZE],
                               DByte shared_out[DTLS13_HYBRID_SHARED_SIZE]);

    static DBool BuildClientShare_P256_MLKEM768(const DByte p256_sk[32], const DByte mlkem_d[32],
                                                const DByte mlkem_z[32],
                                                DByte client_share_out[DTLS13_HYBRID_P256_MLKEM768_CLIENT_SHARE_SIZE],
                                                DByte mlkem_dk_out[DMLKEM768_DK_SIZE]);

    static DBool ClientProcess_P256_MLKEM768(const DByte server_share[DTLS13_HYBRID_P256_MLKEM768_SERVER_SHARE_SIZE],
                                             const DByte p256_client_sk[32],
                                             const DByte mlkem_client_dk[DMLKEM768_DK_SIZE],
                                             DByte shared_out[DTLS13_HYBRID_P256_MLKEM768_SHARED_SIZE]);
};
