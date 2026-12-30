//
//  DMLKEM768.h
//
//  ML-KEM-768 — NIST FIPS 203 (Aug 2024) Post-Quantum Key Encapsulation Mechanism (Category 3).
//
//  Parameters: n = 256, q = 3329, k = 3, eta1 = 2, eta2 = 2, du = 10, dv = 4.
//  Sizes:      ek = 1184 B, dk = 2400 B, ct = 1088 B, ss = 32 B.
//
//  Constant-time & side-channel profile:
//    - cmod_q uses branchless Barrett reduction; Compress_d uses exact 64-bit reciprocal
//      multiplication (ceil(2^36 / 3329) = 20642679, immune to KyberSlash1 division timing).
//    - poly_frommsg uses DSecureCompare::ValueBarrierU32 bit masking (immune to KyberSlash2
//      compiler branch synthesis during FO re-encryption).
//    - Noise sampling uses SWAR bit-sliced CBD; FO implicit rejection uses DSecureCompare::Equal
//      + SelectBytes.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"

#define DMLKEM768_EK_SIZE 1184
#define DMLKEM768_DK_SIZE 2400
#define DMLKEM768_CT_SIZE 1088
#define DMLKEM768_SS_SIZE 32

class DAPI DMLKEM768
{
public:
    // CSPRNG KeyGen (FIPS 203 §7.1 Algorithm 19) & Deterministic Seeded KeyGen (Algorithm 16)
    static DBool KeyGen(DByte ek[DMLKEM768_EK_SIZE], DByte dk[DMLKEM768_DK_SIZE]);
    static DBool KeyGen(const DByte d[32], const DByte z[32], DByte ek[DMLKEM768_EK_SIZE], DByte dk[DMLKEM768_DK_SIZE]);

    // CSPRNG Encapsulate (FIPS 203 §7.2 Algorithm 20) & Deterministic Encapsulate (Algorithm 17)
    static DBool Encapsulate(const DByte ek[DMLKEM768_EK_SIZE], DByte ct[DMLKEM768_CT_SIZE],
                             DByte ss[DMLKEM768_SS_SIZE]);
    static DBool Encapsulate(const DByte ek[DMLKEM768_EK_SIZE], const DByte m[32], DByte ct[DMLKEM768_CT_SIZE],
                             DByte ss[DMLKEM768_SS_SIZE]);

    // Decapsulate (FIPS 203 §7.3 Algorithm 21, with dk validation & constant-time implicit rejection)
    static DBool Decapsulate(const DByte dk[DMLKEM768_DK_SIZE], const DByte ct[DMLKEM768_CT_SIZE],
                             DByte ss[DMLKEM768_SS_SIZE]);

    // DBuffer modern overloads
    static DBool KeyGen(DBuffer& outEk, DBuffer& outDk);
    static DBool KeyGen(const DBuffer& d, const DBuffer& z, DBuffer& outEk, DBuffer& outDk);
    static DBool Encapsulate(const DBuffer& ek, DBuffer& outCt, DBuffer& outSs);
    static DBool Encapsulate(const DBuffer& ek, const DBuffer& m, DBuffer& outCt, DBuffer& outSs);
    static DBool Decapsulate(const DBuffer& dk, const DBuffer& ct, DBuffer& outSs);

    static DInt32 _SelfTest();
};
