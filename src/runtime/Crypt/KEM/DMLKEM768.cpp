//
//  DMLKEM768.cpp
//
//  ML-KEM-768 — NIST FIPS 203 (Aug 2024), instantiated via DMLKEMCore.h (K=3, ETA1=2, ETA2=2, DU=10, DV=4).
//

#include "DMLKEM768.h"
#include "DMLKEMCore.h"

namespace
{
using Engine768 = DMLKEMDetail::MLKEMEngine<3, 2, 2, 10, 4>;
static_assert(Engine768::kEkSize == DMLKEM768_EK_SIZE, "ML-KEM-768 ek size");
static_assert(Engine768::kDkSize == DMLKEM768_DK_SIZE, "ML-KEM-768 dk size");
static_assert(Engine768::kCtSize == DMLKEM768_CT_SIZE, "ML-KEM-768 ct size");
}  // namespace

DBool DMLKEM768::KeyGen(DByte ek[DMLKEM768_EK_SIZE], DByte dk[DMLKEM768_DK_SIZE])
{
    return Engine768::KeyGenRandom(ek, dk);
}

DBool DMLKEM768::KeyGen(const DByte d[32], const DByte z[32], DByte ek[DMLKEM768_EK_SIZE], DByte dk[DMLKEM768_DK_SIZE])
{
    return Engine768::KeyGen(d, z, ek, dk);
}

DBool DMLKEM768::Encapsulate(const DByte ek[DMLKEM768_EK_SIZE], DByte ct[DMLKEM768_CT_SIZE],
                             DByte ss[DMLKEM768_SS_SIZE])
{
    return Engine768::EncapsulateRandom(ek, ct, ss);
}

DBool DMLKEM768::Encapsulate(const DByte ek[DMLKEM768_EK_SIZE], const DByte m[32], DByte ct[DMLKEM768_CT_SIZE],
                             DByte ss[DMLKEM768_SS_SIZE])
{
    return Engine768::Encapsulate(ek, m, ct, ss);
}

DBool DMLKEM768::Decapsulate(const DByte dk[DMLKEM768_DK_SIZE], const DByte ct[DMLKEM768_CT_SIZE],
                             DByte ss[DMLKEM768_SS_SIZE])
{
    return Engine768::Decapsulate(dk, ct, ss);
}

DBool DMLKEM768::KeyGen(DBuffer& outEk, DBuffer& outDk)
{
    return Engine768::KeyGenRandomBuf(outEk, outDk);
}

DBool DMLKEM768::KeyGen(const DBuffer& d, const DBuffer& z, DBuffer& outEk, DBuffer& outDk)
{
    return Engine768::KeyGenBuf(d, z, outEk, outDk);
}

DBool DMLKEM768::Encapsulate(const DBuffer& ek, DBuffer& outCt, DBuffer& outSs)
{
    return Engine768::EncapsulateRandomBuf(ek, outCt, outSs);
}

DBool DMLKEM768::Encapsulate(const DBuffer& ek, const DBuffer& m, DBuffer& outCt, DBuffer& outSs)
{
    return Engine768::EncapsulateBuf(ek, m, outCt, outSs);
}

DBool DMLKEM768::Decapsulate(const DBuffer& dk, const DBuffer& ct, DBuffer& outSs)
{
    return Engine768::DecapsulateBuf(dk, ct, outSs);
}

DInt32 DMLKEM768::_SelfTest()
{
    return Engine768::SelfTest();
}
