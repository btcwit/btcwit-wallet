//
//  DHybridKEM.cpp
//
//  Hybrid post-quantum / classical KEM: X25519MLKEM768, SecP256r1MLKEM768, and X-Wing Combiner.
//

#include "DHybridKEM.h"
#include "Base/DStdLib.h"
#include "Crypt/DRBG/DCSPRNG.h"
#include "Crypt/ECC/DCurve25519.h"
#include "Crypt/ECC/DECP256.h"
#include "Crypt/Hash/DSHA3.h"
#include "Crypt/KEM/DMLKEM768.h"

namespace
{

static DBool _SampleP256PrivateKey(DByte skOut[32])
{
    DByte pubDummy[DECP256_PUBKEY_SIZE];
    for (DInt32 attempt = 0; attempt < 128; attempt++)
    {
        if (!DCSPRNG::GetBytes(skOut, 32))
        {
            DSecureZero(skOut, 32);
            return false;
        }
        if (DECP256::DerivePublicKey(skOut, pubDummy))
        {
            DSecureZero(pubDummy, sizeof(pubDummy));
            return true;
        }
    }
    DSecureZero(skOut, 32);
    DSecureZero(pubDummy, sizeof(pubDummy));
    return false;
}

}  // namespace

// ===========================================================================
//  X25519MLKEM768 (TLS 1.3 NamedGroup 0x11ec: ML-KEM-768 first, X25519 second)
// ===========================================================================

DBool DHybridKEM::X25519MLKEM768_KeyGen(const DByte d_pq[32], const DByte z_pq[32], const DByte sk_x[32],
                                        DByte ek[DHYBRIDKEM_X25519_MLKEM768_EK_SIZE],
                                        DByte dk[DHYBRIDKEM_X25519_MLKEM768_DK_SIZE])
{
    if (!d_pq || !z_pq || !sk_x || !ek || !dk) return false;

    // Copy input seeds to local stack buffers FIRST so caller aliasing (e.g. sk_x overlapping ek/dk) is 100% safe!
    DByte dLocal[32], zLocal[32], skLocal[32];
    DMemCopy(dLocal, 32, d_pq, 32);
    DMemCopy(zLocal, 32, z_pq, 32);
    DMemCopy(skLocal, 32, sk_x, 32);

    DByte ek_pq[DMLKEM768_EK_SIZE];
    DByte dk_pq[DMLKEM768_DK_SIZE];
    if (!DMLKEM768::KeyGen(dLocal, zLocal, ek_pq, dk_pq))
    {
        DSecureZero(dLocal, sizeof(dLocal));
        DSecureZero(zLocal, sizeof(zLocal));
        DSecureZero(skLocal, sizeof(skLocal));
        DSecureZero(ek_pq, sizeof(ek_pq));
        DSecureZero(dk_pq, sizeof(dk_pq));
        DStdLib::memset(ek, 0, DHYBRIDKEM_X25519_MLKEM768_EK_SIZE);
        DSecureZero(dk, DHYBRIDKEM_X25519_MLKEM768_DK_SIZE);
        return false;
    }

    DByte pk_x[32];
    DCurve25519::DerivePublicKey(skLocal, pk_x);

    DMemCopy(ek, DMLKEM768_EK_SIZE, ek_pq, DMLKEM768_EK_SIZE);
    DMemCopy(ek + DMLKEM768_EK_SIZE, 32, pk_x, 32);

    DMemCopy(dk, DMLKEM768_DK_SIZE, dk_pq, DMLKEM768_DK_SIZE);
    DMemCopy(dk + DMLKEM768_DK_SIZE, 32, skLocal, 32);

    DSecureZero(dLocal, sizeof(dLocal));
    DSecureZero(zLocal, sizeof(zLocal));
    DSecureZero(skLocal, sizeof(skLocal));
    DSecureZero(ek_pq, sizeof(ek_pq));
    DSecureZero(dk_pq, sizeof(dk_pq));
    DSecureZero(pk_x, sizeof(pk_x));
    return true;
}

DBool DHybridKEM::X25519MLKEM768_KeyGen(DByte ek[DHYBRIDKEM_X25519_MLKEM768_EK_SIZE],
                                        DByte dk[DHYBRIDKEM_X25519_MLKEM768_DK_SIZE])
{
    if (!ek || !dk) return false;
    DByte seeds[96];
    if (!DCSPRNG::GetBytes(seeds, sizeof(seeds)))
    {
        DSecureZero(seeds, sizeof(seeds));
        DStdLib::memset(ek, 0, DHYBRIDKEM_X25519_MLKEM768_EK_SIZE);
        DSecureZero(dk, DHYBRIDKEM_X25519_MLKEM768_DK_SIZE);
        return false;
    }
    const DBool ok = X25519MLKEM768_KeyGen(seeds, seeds + 32, seeds + 64, ek, dk);
    DSecureZero(seeds, sizeof(seeds));
    return ok;
}

DBool DHybridKEM::X25519MLKEM768_Encapsulate(const DByte ek[DHYBRIDKEM_X25519_MLKEM768_EK_SIZE], const DByte m_pq[32],
                                             const DByte sk_eph_x[32], DByte ct[DHYBRIDKEM_X25519_MLKEM768_CT_SIZE],
                                             DByte ss[DHYBRIDKEM_X25519_MLKEM768_SS_SIZE])
{
    if (!ek || !m_pq || !sk_eph_x || !ct || !ss) return false;

    DByte mLocal[32], skEphLocal[32], pkXPeer[32];
    DMemCopy(mLocal, 32, m_pq, 32);
    DMemCopy(skEphLocal, 32, sk_eph_x, 32);
    DMemCopy(pkXPeer, 32, ek + DMLKEM768_EK_SIZE, 32);

    DByte ct_pq[DMLKEM768_CT_SIZE];
    DByte ss_pq[DMLKEM768_SS_SIZE];
    if (!DMLKEM768::Encapsulate(ek, mLocal, ct_pq, ss_pq))
    {
        DSecureZero(mLocal, sizeof(mLocal));
        DSecureZero(skEphLocal, sizeof(skEphLocal));
        DSecureZero(ct_pq, sizeof(ct_pq));
        DSecureZero(ss_pq, sizeof(ss_pq));
        DStdLib::memset(ct, 0, DHYBRIDKEM_X25519_MLKEM768_CT_SIZE);
        DSecureZero(ss, DHYBRIDKEM_X25519_MLKEM768_SS_SIZE);
        return false;
    }

    DByte pk_eph_x[32];
    DCurve25519::DerivePublicKey(skEphLocal, pk_eph_x);
    DByte ss_x[32];
    const DBool x_ok = DCurve25519::ComputeShared(skEphLocal, pkXPeer, ss_x);

    DSecureZero(mLocal, sizeof(mLocal));
    DSecureZero(skEphLocal, sizeof(skEphLocal));

    if (!x_ok)
    {
        DSecureZero(ct_pq, sizeof(ct_pq));
        DSecureZero(pk_eph_x, sizeof(pk_eph_x));
        DSecureZero(ss_pq, sizeof(ss_pq));
        DSecureZero(ss_x, sizeof(ss_x));
        DStdLib::memset(ct, 0, DHYBRIDKEM_X25519_MLKEM768_CT_SIZE);
        DSecureZero(ss, DHYBRIDKEM_X25519_MLKEM768_SS_SIZE);
        return false;
    }

    DMemCopy(ct, DMLKEM768_CT_SIZE, ct_pq, DMLKEM768_CT_SIZE);
    DMemCopy(ct + DMLKEM768_CT_SIZE, 32, pk_eph_x, 32);

    DMemCopy(ss, 32, ss_pq, 32);
    DMemCopy(ss + 32, 32, ss_x, 32);

    DSecureZero(ct_pq, sizeof(ct_pq));
    DSecureZero(pk_eph_x, sizeof(pk_eph_x));
    DSecureZero(ss_pq, sizeof(ss_pq));
    DSecureZero(ss_x, sizeof(ss_x));
    return true;
}

DBool DHybridKEM::X25519MLKEM768_Encapsulate(const DByte ek[DHYBRIDKEM_X25519_MLKEM768_EK_SIZE],
                                             DByte ct[DHYBRIDKEM_X25519_MLKEM768_CT_SIZE],
                                             DByte ss[DHYBRIDKEM_X25519_MLKEM768_SS_SIZE])
{
    if (!ek || !ct || !ss) return false;
    DByte rnd[64];
    if (!DCSPRNG::GetBytes(rnd, sizeof(rnd)))
    {
        DSecureZero(rnd, sizeof(rnd));
        DStdLib::memset(ct, 0, DHYBRIDKEM_X25519_MLKEM768_CT_SIZE);
        DSecureZero(ss, DHYBRIDKEM_X25519_MLKEM768_SS_SIZE);
        return false;
    }
    const DBool ok = X25519MLKEM768_Encapsulate(ek, rnd, rnd + 32, ct, ss);
    DSecureZero(rnd, sizeof(rnd));
    return ok;
}

DBool DHybridKEM::X25519MLKEM768_Decapsulate(const DByte dk[DHYBRIDKEM_X25519_MLKEM768_DK_SIZE],
                                             const DByte ct[DHYBRIDKEM_X25519_MLKEM768_CT_SIZE],
                                             DByte ss[DHYBRIDKEM_X25519_MLKEM768_SS_SIZE])
{
    if (!dk || !ct || !ss) return false;

    DByte skXLocal[32], pkEphXLocal[32];
    DMemCopy(skXLocal, 32, dk + DMLKEM768_DK_SIZE, 32);
    DMemCopy(pkEphXLocal, 32, ct + DMLKEM768_CT_SIZE, 32);

    DByte ss_pq[DMLKEM768_SS_SIZE];
    if (!DMLKEM768::Decapsulate(dk, ct, ss_pq))
    {
        DSecureZero(skXLocal, sizeof(skXLocal));
        DSecureZero(ss_pq, sizeof(ss_pq));
        DSecureZero(ss, DHYBRIDKEM_X25519_MLKEM768_SS_SIZE);
        return false;
    }

    DByte ss_x[32];
    const DBool x_ok = DCurve25519::ComputeShared(skXLocal, pkEphXLocal, ss_x);
    DSecureZero(skXLocal, sizeof(skXLocal));

    if (!x_ok)
    {
        DSecureZero(ss_pq, sizeof(ss_pq));
        DSecureZero(ss_x, sizeof(ss_x));
        DSecureZero(ss, DHYBRIDKEM_X25519_MLKEM768_SS_SIZE);
        return false;
    }

    DMemCopy(ss, 32, ss_pq, 32);
    DMemCopy(ss + 32, 32, ss_x, 32);

    DSecureZero(ss_pq, sizeof(ss_pq));
    DSecureZero(ss_x, sizeof(ss_x));
    return true;
}

DBool DHybridKEM::X25519MLKEM768_KeyGen(DBuffer& outEk, DBuffer& outDk)
{
    if (!outEk.Reserve(DHYBRIDKEM_X25519_MLKEM768_EK_SIZE) || !outDk.Reserve(DHYBRIDKEM_X25519_MLKEM768_DK_SIZE))
        return false;
    outEk.Truncate(DHYBRIDKEM_X25519_MLKEM768_EK_SIZE);
    outDk.Truncate(DHYBRIDKEM_X25519_MLKEM768_DK_SIZE);
    if (!X25519MLKEM768_KeyGen(outEk.GetBuf(), outDk.GetBuf()))
    {
        outEk.SecureWipe();
        outDk.SecureWipe();
        return false;
    }
    return true;
}

DBool DHybridKEM::X25519MLKEM768_Encapsulate(const DBuffer& ek, DBuffer& outCt, DBuffer& outSs)
{
    if (ek.GetSize() != DHYBRIDKEM_X25519_MLKEM768_EK_SIZE) return false;
    if (!outCt.Reserve(DHYBRIDKEM_X25519_MLKEM768_CT_SIZE) || !outSs.Reserve(DHYBRIDKEM_X25519_MLKEM768_SS_SIZE))
        return false;
    outCt.Truncate(DHYBRIDKEM_X25519_MLKEM768_CT_SIZE);
    outSs.Truncate(DHYBRIDKEM_X25519_MLKEM768_SS_SIZE);
    if (!X25519MLKEM768_Encapsulate(ek.GetBuf(), outCt.GetBuf(), outSs.GetBuf()))
    {
        outCt.SecureWipe();
        outSs.SecureWipe();
        return false;
    }
    return true;
}

DBool DHybridKEM::X25519MLKEM768_Decapsulate(const DBuffer& dk, const DBuffer& ct, DBuffer& outSs)
{
    if (dk.GetSize() != DHYBRIDKEM_X25519_MLKEM768_DK_SIZE || ct.GetSize() != DHYBRIDKEM_X25519_MLKEM768_CT_SIZE)
        return false;
    if (!outSs.Reserve(DHYBRIDKEM_X25519_MLKEM768_SS_SIZE)) return false;
    outSs.Truncate(DHYBRIDKEM_X25519_MLKEM768_SS_SIZE);
    if (!X25519MLKEM768_Decapsulate(dk.GetBuf(), ct.GetBuf(), outSs.GetBuf()))
    {
        outSs.SecureWipe();
        return false;
    }
    return true;
}

// ===========================================================================
//  SecP256r1MLKEM768 (TLS 1.3 NamedGroup 0x11eb: P-256 first, ML-KEM-768 second)
// ===========================================================================

DBool DHybridKEM::SecP256r1MLKEM768_KeyGen(const DByte sk_p256[32], const DByte d_pq[32], const DByte z_pq[32],
                                           DByte ek[DHYBRIDKEM_P256_MLKEM768_EK_SIZE],
                                           DByte dk[DHYBRIDKEM_P256_MLKEM768_DK_SIZE])
{
    if (!sk_p256 || !d_pq || !z_pq || !ek || !dk) return false;

    DByte skLocal[32], dLocal[32], zLocal[32];
    DMemCopy(skLocal, 32, sk_p256, 32);
    DMemCopy(dLocal, 32, d_pq, 32);
    DMemCopy(zLocal, 32, z_pq, 32);

    DByte pkRaw64[DECP256_PUBKEY_SIZE];
    if (!DECP256::DerivePublicKey(skLocal, pkRaw64))
    {
        DSecureZero(skLocal, sizeof(skLocal));
        DSecureZero(dLocal, sizeof(dLocal));
        DSecureZero(zLocal, sizeof(zLocal));
        DStdLib::memset(ek, 0, DHYBRIDKEM_P256_MLKEM768_EK_SIZE);
        DSecureZero(dk, DHYBRIDKEM_P256_MLKEM768_DK_SIZE);
        return false;
    }

    DByte ek_pq[DMLKEM768_EK_SIZE];
    DByte dk_pq[DMLKEM768_DK_SIZE];
    if (!DMLKEM768::KeyGen(dLocal, zLocal, ek_pq, dk_pq))
    {
        DSecureZero(skLocal, sizeof(skLocal));
        DSecureZero(dLocal, sizeof(dLocal));
        DSecureZero(zLocal, sizeof(zLocal));
        DSecureZero(pkRaw64, sizeof(pkRaw64));
        DSecureZero(ek_pq, sizeof(ek_pq));
        DSecureZero(dk_pq, sizeof(dk_pq));
        DStdLib::memset(ek, 0, DHYBRIDKEM_P256_MLKEM768_EK_SIZE);
        DSecureZero(dk, DHYBRIDKEM_P256_MLKEM768_DK_SIZE);
        return false;
    }

    // ek = 0x04 || X(32) || Y(32) (65B) || ek_pq (1184B)
    ek[0] = 0x04u;
    DMemCopy(ek + 1, 64, pkRaw64, 64);
    DMemCopy(ek + 65, DMLKEM768_EK_SIZE, ek_pq, DMLKEM768_EK_SIZE);

    // dk = sk_p256 (32B) || dk_pq (2400B)
    DMemCopy(dk, 32, skLocal, 32);
    DMemCopy(dk + 32, DMLKEM768_DK_SIZE, dk_pq, DMLKEM768_DK_SIZE);

    DSecureZero(skLocal, sizeof(skLocal));
    DSecureZero(dLocal, sizeof(dLocal));
    DSecureZero(zLocal, sizeof(zLocal));
    DSecureZero(pkRaw64, sizeof(pkRaw64));
    DSecureZero(ek_pq, sizeof(ek_pq));
    DSecureZero(dk_pq, sizeof(dk_pq));
    return true;
}

DBool DHybridKEM::SecP256r1MLKEM768_KeyGen(DByte ek[DHYBRIDKEM_P256_MLKEM768_EK_SIZE],
                                           DByte dk[DHYBRIDKEM_P256_MLKEM768_DK_SIZE])
{
    if (!ek || !dk) return false;
    DByte skP256[32], pqSeeds[64];
    if (!_SampleP256PrivateKey(skP256) || !DCSPRNG::GetBytes(pqSeeds, sizeof(pqSeeds)))
    {
        DSecureZero(skP256, sizeof(skP256));
        DSecureZero(pqSeeds, sizeof(pqSeeds));
        DStdLib::memset(ek, 0, DHYBRIDKEM_P256_MLKEM768_EK_SIZE);
        DSecureZero(dk, DHYBRIDKEM_P256_MLKEM768_DK_SIZE);
        return false;
    }
    const DBool ok = SecP256r1MLKEM768_KeyGen(skP256, pqSeeds, pqSeeds + 32, ek, dk);
    DSecureZero(skP256, sizeof(skP256));
    DSecureZero(pqSeeds, sizeof(pqSeeds));
    return ok;
}

DBool DHybridKEM::SecP256r1MLKEM768_Encapsulate(const DByte ek[DHYBRIDKEM_P256_MLKEM768_EK_SIZE],
                                                const DByte sk_eph_p256[32], const DByte m_pq[32],
                                                DByte ct[DHYBRIDKEM_P256_MLKEM768_CT_SIZE],
                                                DByte ss[DHYBRIDKEM_P256_MLKEM768_SS_SIZE])
{
    if (!ek || !sk_eph_p256 || !m_pq || !ct || !ss) return false;
    if (ek[0] != 0x04u)
    {
        DStdLib::memset(ct, 0, DHYBRIDKEM_P256_MLKEM768_CT_SIZE);
        DSecureZero(ss, DHYBRIDKEM_P256_MLKEM768_SS_SIZE);
        return false;
    }

    DByte skEphLocal[32], mLocal[32], peerPubRaw[64];
    DMemCopy(skEphLocal, 32, sk_eph_p256, 32);
    DMemCopy(mLocal, 32, m_pq, 32);
    DMemCopy(peerPubRaw, 64, ek + 1, 64);

    DByte pkEphRaw[64];
    DByte ss_p256[32];
    if (!DECP256::DerivePublicKey(skEphLocal, pkEphRaw) || !DECP256::ECDH(skEphLocal, peerPubRaw, ss_p256))
    {
        DSecureZero(skEphLocal, sizeof(skEphLocal));
        DSecureZero(mLocal, sizeof(mLocal));
        DSecureZero(pkEphRaw, sizeof(pkEphRaw));
        DSecureZero(ss_p256, sizeof(ss_p256));
        DStdLib::memset(ct, 0, DHYBRIDKEM_P256_MLKEM768_CT_SIZE);
        DSecureZero(ss, DHYBRIDKEM_P256_MLKEM768_SS_SIZE);
        return false;
    }
    DSecureZero(skEphLocal, sizeof(skEphLocal));

    DByte ct_pq[DMLKEM768_CT_SIZE];
    DByte ss_pq[DMLKEM768_SS_SIZE];
    if (!DMLKEM768::Encapsulate(ek + 65, mLocal, ct_pq, ss_pq))
    {
        DSecureZero(mLocal, sizeof(mLocal));
        DSecureZero(pkEphRaw, sizeof(pkEphRaw));
        DSecureZero(ss_p256, sizeof(ss_p256));
        DSecureZero(ct_pq, sizeof(ct_pq));
        DSecureZero(ss_pq, sizeof(ss_pq));
        DStdLib::memset(ct, 0, DHYBRIDKEM_P256_MLKEM768_CT_SIZE);
        DSecureZero(ss, DHYBRIDKEM_P256_MLKEM768_SS_SIZE);
        return false;
    }
    DSecureZero(mLocal, sizeof(mLocal));

    // ct = 0x04 || pkEphRaw(64B) || ct_pq(1088B)
    ct[0] = 0x04u;
    DMemCopy(ct + 1, 64, pkEphRaw, 64);
    DMemCopy(ct + 65, DMLKEM768_CT_SIZE, ct_pq, DMLKEM768_CT_SIZE);

    // ss = ss_p256 (32B) || ss_pq (32B)
    DMemCopy(ss, 32, ss_p256, 32);
    DMemCopy(ss + 32, 32, ss_pq, 32);

    DSecureZero(pkEphRaw, sizeof(pkEphRaw));
    DSecureZero(ss_p256, sizeof(ss_p256));
    DSecureZero(ct_pq, sizeof(ct_pq));
    DSecureZero(ss_pq, sizeof(ss_pq));
    return true;
}

DBool DHybridKEM::SecP256r1MLKEM768_Encapsulate(const DByte ek[DHYBRIDKEM_P256_MLKEM768_EK_SIZE],
                                                DByte ct[DHYBRIDKEM_P256_MLKEM768_CT_SIZE],
                                                DByte ss[DHYBRIDKEM_P256_MLKEM768_SS_SIZE])
{
    if (!ek || !ct || !ss) return false;
    DByte skEph[32], mPq[32];
    if (!_SampleP256PrivateKey(skEph) || !DCSPRNG::GetBytes(mPq, sizeof(mPq)))
    {
        DSecureZero(skEph, sizeof(skEph));
        DSecureZero(mPq, sizeof(mPq));
        DStdLib::memset(ct, 0, DHYBRIDKEM_P256_MLKEM768_CT_SIZE);
        DSecureZero(ss, DHYBRIDKEM_P256_MLKEM768_SS_SIZE);
        return false;
    }
    const DBool ok = SecP256r1MLKEM768_Encapsulate(ek, skEph, mPq, ct, ss);
    DSecureZero(skEph, sizeof(skEph));
    DSecureZero(mPq, sizeof(mPq));
    return ok;
}

DBool DHybridKEM::SecP256r1MLKEM768_Decapsulate(const DByte dk[DHYBRIDKEM_P256_MLKEM768_DK_SIZE],
                                                const DByte ct[DHYBRIDKEM_P256_MLKEM768_CT_SIZE],
                                                DByte ss[DHYBRIDKEM_P256_MLKEM768_SS_SIZE])
{
    if (!dk || !ct || !ss) return false;
    if (ct[0] != 0x04u)
    {
        DSecureZero(ss, DHYBRIDKEM_P256_MLKEM768_SS_SIZE);
        return false;
    }

    DByte skP256Local[32], peerEphRaw[64];
    DMemCopy(skP256Local, 32, dk, 32);
    DMemCopy(peerEphRaw, 64, ct + 1, 64);

    DByte ss_p256[32];
    const DBool ecOk = DECP256::ECDH(skP256Local, peerEphRaw, ss_p256);
    DSecureZero(skP256Local, sizeof(skP256Local));
    if (!ecOk)
    {
        DSecureZero(ss_p256, sizeof(ss_p256));
        DSecureZero(ss, DHYBRIDKEM_P256_MLKEM768_SS_SIZE);
        return false;
    }

    DByte ss_pq[DMLKEM768_SS_SIZE];
    if (!DMLKEM768::Decapsulate(dk + 32, ct + 65, ss_pq))
    {
        DSecureZero(ss_p256, sizeof(ss_p256));
        DSecureZero(ss_pq, sizeof(ss_pq));
        DSecureZero(ss, DHYBRIDKEM_P256_MLKEM768_SS_SIZE);
        return false;
    }

    DMemCopy(ss, 32, ss_p256, 32);
    DMemCopy(ss + 32, 32, ss_pq, 32);

    DSecureZero(ss_p256, sizeof(ss_p256));
    DSecureZero(ss_pq, sizeof(ss_pq));
    return true;
}

DBool DHybridKEM::SecP256r1MLKEM768_KeyGen(DBuffer& outEk, DBuffer& outDk)
{
    if (!outEk.Reserve(DHYBRIDKEM_P256_MLKEM768_EK_SIZE) || !outDk.Reserve(DHYBRIDKEM_P256_MLKEM768_DK_SIZE))
        return false;
    outEk.Truncate(DHYBRIDKEM_P256_MLKEM768_EK_SIZE);
    outDk.Truncate(DHYBRIDKEM_P256_MLKEM768_DK_SIZE);
    if (!SecP256r1MLKEM768_KeyGen(outEk.GetBuf(), outDk.GetBuf()))
    {
        outEk.SecureWipe();
        outDk.SecureWipe();
        return false;
    }
    return true;
}

DBool DHybridKEM::SecP256r1MLKEM768_Encapsulate(const DBuffer& ek, DBuffer& outCt, DBuffer& outSs)
{
    if (ek.GetSize() != DHYBRIDKEM_P256_MLKEM768_EK_SIZE) return false;
    if (!outCt.Reserve(DHYBRIDKEM_P256_MLKEM768_CT_SIZE) || !outSs.Reserve(DHYBRIDKEM_P256_MLKEM768_SS_SIZE))
        return false;
    outCt.Truncate(DHYBRIDKEM_P256_MLKEM768_CT_SIZE);
    outSs.Truncate(DHYBRIDKEM_P256_MLKEM768_SS_SIZE);
    if (!SecP256r1MLKEM768_Encapsulate(ek.GetBuf(), outCt.GetBuf(), outSs.GetBuf()))
    {
        outCt.SecureWipe();
        outSs.SecureWipe();
        return false;
    }
    return true;
}

DBool DHybridKEM::SecP256r1MLKEM768_Decapsulate(const DBuffer& dk, const DBuffer& ct, DBuffer& outSs)
{
    if (dk.GetSize() != DHYBRIDKEM_P256_MLKEM768_DK_SIZE || ct.GetSize() != DHYBRIDKEM_P256_MLKEM768_CT_SIZE)
        return false;
    if (!outSs.Reserve(DHYBRIDKEM_P256_MLKEM768_SS_SIZE)) return false;
    outSs.Truncate(DHYBRIDKEM_P256_MLKEM768_SS_SIZE);
    if (!SecP256r1MLKEM768_Decapsulate(dk.GetBuf(), ct.GetBuf(), outSs.GetBuf()))
    {
        outSs.SecureWipe();
        return false;
    }
    return true;
}

// ===========================================================================
//  CFRG X-Wing Combiner (draft-connolly-cfrg-xwing-kem)
// ===========================================================================

DBool DHybridKEM::CombineXWing(const DByte ss64[DHYBRIDKEM_X25519_MLKEM768_SS_SIZE], const DByte ct_x[32],
                               const DByte pk_x[32], DByte outSS[DHYBRIDKEM_XWING_SS_SIZE])
{
    if (!ss64 || !ct_x || !pk_x || !outSS) return false;

    // XWingLabel = "\.//^\" = { 0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c }
    static const DByte kXWingLabel[6] = { 0x5Cu, 0x2Eu, 0x2Fu, 0x2Fu, 0x5Eu, 0x5Cu };

    DByte buf[134];  // 64 (ss_M || ss_X) + 32 (ct_X) + 32 (pk_X) + 6 (label)
    DMemCopy(buf, 64, ss64, 64);
    DMemCopy(buf + 64, 32, ct_x, 32);
    DMemCopy(buf + 96, 32, pk_x, 32);
    DMemCopy(buf + 128, 6, kXWingLabel, 6);

    DSHA3::SHA3_256(buf, (DInt32)sizeof(buf), outSS);
    DSecureZero(buf, sizeof(buf));
    return true;
}

DBool DHybridKEM::X25519MLKEM768_CombineXWing(const DByte ss64[DHYBRIDKEM_X25519_MLKEM768_SS_SIZE],
                                              const DByte ct[DHYBRIDKEM_X25519_MLKEM768_CT_SIZE],
                                              const DByte ek[DHYBRIDKEM_X25519_MLKEM768_EK_SIZE],
                                              DByte outSS[DHYBRIDKEM_XWING_SS_SIZE])
{
    if (!ss64 || !ct || !ek || !outSS) return false;
    return CombineXWing(ss64, ct + DMLKEM768_CT_SIZE, ek + DMLKEM768_EK_SIZE, outSS);
}
