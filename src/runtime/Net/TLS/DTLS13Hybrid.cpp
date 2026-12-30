//
//  DTLS13Hybrid.cpp — TLS 1.3 post-quantum hybrid combiner (X25519MLKEM768 & SecP256r1MLKEM768)
//

#include "DTLS13Hybrid.h"
#include "Crypt/ECC/DCurve25519.h"
#include "Crypt/ECC/DECP256.h"
#include "Base/DStdLib.h"

DBool DTLS13Hybrid::IsHybridGroup(DUInt16 group)
{
    return group == DTLS13_GRP_X25519_MLKEM768 || group == DTLS13_GRP_SECP256R1_MLKEM768;
}

DInt32 DTLS13Hybrid::ClientShareSize(DUInt16 group)
{
    if (group == DTLS13_GRP_X25519_MLKEM768) return DTLS13_HYBRID_CLIENT_SHARE_SIZE;
    if (group == DTLS13_GRP_SECP256R1_MLKEM768) return DTLS13_HYBRID_P256_MLKEM768_CLIENT_SHARE_SIZE;
    return 0;
}

DInt32 DTLS13Hybrid::ServerShareSize(DUInt16 group)
{
    if (group == DTLS13_GRP_X25519_MLKEM768) return DTLS13_HYBRID_SERVER_SHARE_SIZE;
    if (group == DTLS13_GRP_SECP256R1_MLKEM768) return DTLS13_HYBRID_P256_MLKEM768_SERVER_SHARE_SIZE;
    return 0;
}

DInt32 DTLS13Hybrid::SharedSecretSize(DUInt16 group)
{
    if (group == DTLS13_GRP_X25519_MLKEM768 || group == DTLS13_GRP_SECP256R1_MLKEM768)
        return DTLS13_HYBRID_SHARED_SIZE;
    return 0;
}

DInt32 DTLS13Hybrid::DecapKeySize(DUInt16 group)
{
    if (group == DTLS13_GRP_X25519_MLKEM768 || group == DTLS13_GRP_SECP256R1_MLKEM768)
        return DMLKEM768_DK_SIZE;
    return 0;
}

DBool DTLS13Hybrid::BuildClientShare(const DByte x25519_sk[32], const DByte mlkem_d[32], const DByte mlkem_z[32],
                                     DByte client_share_out[DTLS13_HYBRID_CLIENT_SHARE_SIZE],
                                     DByte mlkem_dk_out[DMLKEM768_DK_SIZE])
{
    if (!x25519_sk || !mlkem_d || !mlkem_z || !client_share_out || !mlkem_dk_out) return false;
    if (!DMLKEM768::KeyGen(mlkem_d, mlkem_z, client_share_out, mlkem_dk_out)) return false;
    DCurve25519::DerivePublicKey(x25519_sk, client_share_out + DMLKEM768_EK_SIZE);
    return true;
}

DBool DTLS13Hybrid::ClientProcess(const DByte server_share[DTLS13_HYBRID_SERVER_SHARE_SIZE],
                                  const DByte x25519_client_sk[32], const DByte mlkem_client_dk[DMLKEM768_DK_SIZE],
                                  DByte shared_out[DTLS13_HYBRID_SHARED_SIZE])
{
    if (!server_share || !x25519_client_sk || !mlkem_client_dk || !shared_out) return false;
    DByte mlkem_ss[DMLKEM768_SS_SIZE];
    if (!DMLKEM768::Decapsulate(mlkem_client_dk, server_share, mlkem_ss)) return false;
    DByte x25519_ss[32];
    if (!DCurve25519::ComputeShared(x25519_client_sk, server_share + DMLKEM768_CT_SIZE, x25519_ss))
    {
        DSecureZero(mlkem_ss, sizeof(mlkem_ss));
        return false;
    }
    DStdLib::memcpy(shared_out, mlkem_ss, 32);
    DStdLib::memcpy(shared_out + 32, x25519_ss, 32);
    DSecureZero(mlkem_ss, sizeof(mlkem_ss));
    DSecureZero(x25519_ss, sizeof(x25519_ss));
    return true;
}

DBool DTLS13Hybrid::BuildClientShare_P256_MLKEM768(
    const DByte p256_sk[32], const DByte mlkem_d[32], const DByte mlkem_z[32],
    DByte client_share_out[DTLS13_HYBRID_P256_MLKEM768_CLIENT_SHARE_SIZE], DByte mlkem_dk_out[DMLKEM768_DK_SIZE])
{
    if (!p256_sk || !mlkem_d || !mlkem_z || !client_share_out || !mlkem_dk_out) return false;
    client_share_out[0] = 0x04;
    if (!DECP256::DerivePublicKey(p256_sk, client_share_out + 1)) return false;
    if (!DMLKEM768::KeyGen(mlkem_d, mlkem_z, client_share_out + 65, mlkem_dk_out)) return false;
    return true;
}

DBool DTLS13Hybrid::ClientProcess_P256_MLKEM768(const DByte server_share[DTLS13_HYBRID_P256_MLKEM768_SERVER_SHARE_SIZE],
                                                const DByte p256_client_sk[32],
                                                const DByte mlkem_client_dk[DMLKEM768_DK_SIZE],
                                                DByte shared_out[DTLS13_HYBRID_P256_MLKEM768_SHARED_SIZE])
{
    if (!server_share || !p256_client_sk || !mlkem_client_dk || !shared_out) return false;
    if (server_share[0] != 0x04) return false;
    DByte p256_ss[32];
    if (!DECP256::ECDH(p256_client_sk, server_share + 1, p256_ss)) return false;
    DByte mlkem_ss[DMLKEM768_SS_SIZE];
    if (!DMLKEM768::Decapsulate(mlkem_client_dk, server_share + 65, mlkem_ss))
    {
        DSecureZero(p256_ss, sizeof(p256_ss));
        return false;
    }
    DStdLib::memcpy(shared_out, p256_ss, 32);
    DStdLib::memcpy(shared_out + 32, mlkem_ss, 32);
    DSecureZero(p256_ss, sizeof(p256_ss));
    DSecureZero(mlkem_ss, sizeof(mlkem_ss));
    return true;
}
