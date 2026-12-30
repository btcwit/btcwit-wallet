//
//  DMLDSA65.h
//
//  ML-DSA (Crystal-Dilithium) — NIST FIPS 204 (Aug 2024) Post-Quantum Digital Signature.
//
//  本档完整实现 FIPS 204 §4 Table 1 全部三个参数集 (DMLDSA44, DMLDSA65, DMLDSA87):
//    - ML-DSA-44 (Category 2): pk = 1312 B, sk = 2560 B, sig = 2420 B
//    - ML-DSA-65 (Category 3): pk = 1952 B, sk = 4032 B, sig = 3309 B
//    - ML-DSA-87 (Category 5): pk = 2592 B, sk = 4896 B, sig = 4627 B
//
//  同时完整支持:
//    1. Pure ML-DSA (FIPS 204 §5.2 / §5.3): M' = 0x00 || |ctx| || ctx || M
//    2. Pre-Hash HashML-DSA (FIPS 204 §5.4 Algorithms 4 & 5):
//       M' = 0x01 || |ctx| || ctx || DER_OID(PH) || PH(M)
//       支持 SHA-256 (OID 2.16.840.1.101.3.4.2.1) 与 SHA-512 (OID 2.16.840.1.101.3.4.2.3)。
//    3. CSPRNG 随机密钥生成 KeyGen(pk, sk) 与 CSPRNG Hedged 签名 SignHedged(...)。
//    4. KeyGen 与 Verify 采用逐行流式展开矩阵 A_hat (零堆分配, 无 OOM 失败路径)。
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"

#define DMLDSA_SEED_SIZE 32
#define DMLDSA_RND_SIZE 32
#define DMLDSA_MU_SIZE 64  // FIPS 204 §6.2 external-mu (OpenSSL 4.0 ML-DSA-MU)

#define DMLDSA44_PK_SIZE 1312
#define DMLDSA44_SK_SIZE 2560
#define DMLDSA44_SIG_SIZE 2420

#define DMLDSA65_PK_SIZE 1952
#define DMLDSA65_SK_SIZE 4032
#define DMLDSA65_SIG_SIZE 3309

#define DMLDSA87_PK_SIZE 2592
#define DMLDSA87_SK_SIZE 4896
#define DMLDSA87_SIG_SIZE 4627

#define D_DECLARE_MLDSA_SUITE(CLS, PK_SZ, SK_SZ, SIG_SZ)                                                               \
    class DAPI CLS                                                                                                     \
    {                                                                                                                  \
    public:                                                                                                            \
        /* KeyGen: 确定性 32B 种子版 (FIPS 204 Alg 6) 与 CSPRNG 随机版 (FIPS 204 Alg 1) */                             \
        static DBool KeyGen(const DByte seed[DMLDSA_SEED_SIZE], DByte pk[PK_SZ], DByte sk[SK_SZ]);                     \
        static DBool KeyGen(DByte pk[PK_SZ], DByte sk[SK_SZ]);                                                         \
                                                                                                                       \
        /* Pure ML-DSA Sign / Verify (FIPS 204 §5.2 Alg 2 / §5.3 Alg 3; rnd == NULL 为确定性 0^32) */                  \
        static DBool Sign(const DByte sk[SK_SZ], const DByte* msg, DInt32 msgLen, DByte sig[SIG_SZ],                   \
                          const DByte* ctx = NULL, DInt32 ctxLen = 0, const DByte rnd[DMLDSA_RND_SIZE] = NULL);        \
        static DBool SignHedged(const DByte sk[SK_SZ], const DByte* msg, DInt32 msgLen, DByte sig[SIG_SZ],             \
                                const DByte* ctx = NULL, DInt32 ctxLen = 0);                                           \
        static DBool Verify(const DByte pk[PK_SZ], const DByte* msg, DInt32 msgLen, const DByte sig[SIG_SZ],           \
                            const DByte* ctx = NULL, DInt32 ctxLen = 0);                                               \
                                                                                                                       \
        /* Pre-Hash HashML-DSA (FIPS 204 §5.4 Alg 4 & Alg 5: SHA-256 / SHA-512) */                                     \
        static DBool SignPreHashSHA256(const DByte sk[SK_SZ], const DByte* msg, DInt32 msgLen, DByte sig[SIG_SZ],      \
                                       const DByte* ctx = NULL, DInt32 ctxLen = 0,                                     \
                                       const DByte rnd[DMLDSA_RND_SIZE] = NULL);                                       \
        static DBool VerifyPreHashSHA256(const DByte pk[PK_SZ], const DByte* msg, DInt32 msgLen,                       \
                                         const DByte sig[SIG_SZ], const DByte* ctx = NULL, DInt32 ctxLen = 0);         \
        static DBool SignPreHashSHA512(const DByte sk[SK_SZ], const DByte* msg, DInt32 msgLen, DByte sig[SIG_SZ],      \
                                       const DByte* ctx = NULL, DInt32 ctxLen = 0,                                     \
                                       const DByte rnd[DMLDSA_RND_SIZE] = NULL);                                       \
        static DBool VerifyPreHashSHA512(const DByte pk[PK_SZ], const DByte* msg, DInt32 msgLen,                       \
                                         const DByte sig[SIG_SZ], const DByte* ctx = NULL, DInt32 ctxLen = 0);         \
                                                                                                                       \
        /* External-Mu ML-DSA-MU (FIPS 204 §6.2 / OpenSSL 4.0): precomputed 64B mu = SHAKE256(tr || M', 64) */         \
        static DBool ComputeExternalMu(const DByte pk[PK_SZ], const DByte* msg, DInt32 msgLen,                         \
                                       DByte outMu[DMLDSA_MU_SIZE], const DByte* ctx = NULL, DInt32 ctxLen = 0);       \
        static DBool SignExternalMu(const DByte sk[SK_SZ], const DByte mu[DMLDSA_MU_SIZE], DByte sig[SIG_SZ],          \
                                    const DByte rnd[DMLDSA_RND_SIZE] = NULL);                                          \
        static DBool SignExternalMuHedged(const DByte sk[SK_SZ], const DByte mu[DMLDSA_MU_SIZE], DByte sig[SIG_SZ]);   \
        static DBool VerifyExternalMu(const DByte pk[PK_SZ], const DByte mu[DMLDSA_MU_SIZE], const DByte sig[SIG_SZ]); \
                                                                                                                       \
        /* DBuffer modern overloads */                                                                                 \
        static DBool KeyGen(const DBuffer& seed, DBuffer& outPk, DBuffer& outSk);                                      \
        static DBool KeyGen(DBuffer& outPk, DBuffer& outSk);                                                           \
        static DBool Sign(const DBuffer& sk, const DBuffer& msg, DBuffer& outSig, const DBuffer& ctx = DBuffer(),      \
                          const DBuffer& rnd = DBuffer());                                                             \
        static DBool SignHedged(const DBuffer& sk, const DBuffer& msg, DBuffer& outSig,                                \
                                const DBuffer& ctx = DBuffer());                                                       \
        static DBool Verify(const DBuffer& pk, const DBuffer& msg, const DBuffer& sig,                                 \
                            const DBuffer& ctx = DBuffer());                                                           \
        static DBool SignPreHashSHA256(const DBuffer& sk, const DBuffer& msg, DBuffer& outSig,                         \
                                       const DBuffer& ctx = DBuffer(), const DBuffer& rnd = DBuffer());                \
        static DBool VerifyPreHashSHA256(const DBuffer& pk, const DBuffer& msg, const DBuffer& sig,                    \
                                         const DBuffer& ctx = DBuffer());                                              \
        static DBool SignPreHashSHA512(const DBuffer& sk, const DBuffer& msg, DBuffer& outSig,                         \
                                       const DBuffer& ctx = DBuffer(), const DBuffer& rnd = DBuffer());                \
        static DBool VerifyPreHashSHA512(const DBuffer& pk, const DBuffer& msg, const DBuffer& sig,                    \
                                         const DBuffer& ctx = DBuffer());                                              \
        static DBool ComputeExternalMu(const DBuffer& pk, const DBuffer& msg, DBuffer& outMu,                          \
                                       const DBuffer& ctx = DBuffer());                                                \
        static DBool SignExternalMu(const DBuffer& sk, const DBuffer& mu, DBuffer& outSig,                             \
                                    const DBuffer& rnd = DBuffer());                                                   \
        static DBool VerifyExternalMu(const DBuffer& pk, const DBuffer& mu, const DBuffer& sig);                       \
                                                                                                                       \
        static DInt32 _SelfTest();                                                                                     \
    };

D_DECLARE_MLDSA_SUITE(DMLDSA44, DMLDSA44_PK_SIZE, DMLDSA44_SK_SIZE, DMLDSA44_SIG_SIZE)
D_DECLARE_MLDSA_SUITE(DMLDSA65, DMLDSA65_PK_SIZE, DMLDSA65_SK_SIZE, DMLDSA65_SIG_SIZE)
D_DECLARE_MLDSA_SUITE(DMLDSA87, DMLDSA87_PK_SIZE, DMLDSA87_SK_SIZE, DMLDSA87_SIG_SIZE)

#undef D_DECLARE_MLDSA_SUITE
