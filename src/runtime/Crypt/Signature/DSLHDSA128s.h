//
//  DSLHDSA128s.h
//
//  SLH-DSA (Stateless Hash-Based Digital Signature Algorithm) — NIST FIPS 205 (Aug 2024).
//
//  SLH-DSA (原 SPHINCS+) 完全基于密码学哈希函数的抗原像性与抗二次原像性构造, 不依赖任何
//  数论或格困难问题假设。适用于根证书签名、固件代码签名及超长期归档数字签名。
//
//  本档完整实现:
//    1. FIPS 205 §11.1 全部 6 个 SLH-DSA-SHAKE 参数集 (底层哈希 SHAKE256):
//       - SLH-DSA-SHAKE-128s: n=16, h=63, d=7,  h'=9, a=12, k=14, len=35, m=30 (pk=32, sk=64,  sig=7856)
//       - SLH-DSA-SHAKE-128f: n=16, h=66, d=22, h'=3, a=6,  k=33, len=35, m=34 (pk=32, sk=64,  sig=17088)
//       - SLH-DSA-SHAKE-192s: n=24, h=63, d=7,  h'=9, a=14, k=17, len=51, m=39 (pk=48, sk=96,  sig=16224)
//       - SLH-DSA-SHAKE-192f: n=24, h=66, d=22, h'=3, a=8,  k=33, len=51, m=42 (pk=48, sk=96,  sig=35664)
//       - SLH-DSA-SHAKE-256s: n=32, h=64, d=8,  h'=8, a=14, k=22, len=67, m=47 (pk=64, sk=128, sig=29792)
//       - SLH-DSA-SHAKE-256f: n=32, h=68, d=17, h'=4, a=9,  k=35, len=67, m=49 (pk=64, sk=128, sig=49856)
//    2. FIPS 205 §11.2.1 Category-1 SLH-DSA-SHA2 参数集 (22B 压缩 ADRS^c + PK.seed SHA-256 预计算中间态):
//       - SLH-DSA-SHA2-128s:  n=16, h=63, d=7,  h'=9, a=12, k=14, len=35, m=30 (pk=32, sk=64,  sig=7856)
//       - SLH-DSA-SHA2-128f:  n=16, h=66, d=22, h'=3, a=6,  k=33, len=35, m=34 (pk=32, sk=64,  sig=17088)
//
//  规范合规性 (FIPS 205 Final Aug 2024):
//    - Sign / Verify 实现标准外部 pure SLH-DSA (FIPS 205 §10.2 Algorithm 22 / §10.3 Algorithm 24),
//      流式前置域分离前缀 M' = 0x00 || (DByte)ctxLen || ctx[0..ctxLen-1] || msg (0 <= ctxLen <= 255, 零堆分配)。
//    - Sign 支持 opt_rand == NULL 确定性模式 (默认回退至 PK.seed, FIPS 205 Algorithm 22),
//      并提供自动注入 CSPRNG 随机熵的 hedged 重载 Sign(sk, msg, msgLen, sig [, ctx, ctxLen])。
//    - SignInternal / VerifyInternal 保留无前缀底层原语 (FIPS 205 §9.2 Algorithm 19 / §9.3 Algorithm 20),
//      仅供 NIST ACVP internal 测试向量与预计算 M' 协议层调用。
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"

#define DSLHDSA128S_PK_SIZE 32
#define DSLHDSA128S_SK_SIZE 64
#define DSLHDSA128S_SIG_SIZE 7856

#define DSLHDSA128F_PK_SIZE 32
#define DSLHDSA128F_SK_SIZE 64
#define DSLHDSA128F_SIG_SIZE 17088

#define DSLHDSA192S_PK_SIZE 48
#define DSLHDSA192S_SK_SIZE 96
#define DSLHDSA192S_SIG_SIZE 16224

#define DSLHDSA192F_PK_SIZE 48
#define DSLHDSA192F_SK_SIZE 96
#define DSLHDSA192F_SIG_SIZE 35664

#define DSLHDSA256S_PK_SIZE 64
#define DSLHDSA256S_SK_SIZE 128
#define DSLHDSA256S_SIG_SIZE 29792

#define DSLHDSA256F_PK_SIZE 64
#define DSLHDSA256F_SK_SIZE 128
#define DSLHDSA256F_SIG_SIZE 49856

#define DSLHDSA_SHA2_128S_PK_SIZE 32
#define DSLHDSA_SHA2_128S_SK_SIZE 64
#define DSLHDSA_SHA2_128S_SIG_SIZE 7856

#define DSLHDSA_SHA2_128F_PK_SIZE 32
#define DSLHDSA_SHA2_128F_SK_SIZE 64
#define DSLHDSA_SHA2_128F_SIG_SIZE 17088

#define D_DECLARE_SLHDSA_SUITE(CLS, N, PK_SZ, SK_SZ, SIG_SZ)                                                           \
    class DAPI CLS                                                                                                     \
    {                                                                                                                  \
    public:                                                                                                            \
        /* KeyGen: 确定性种子版 (FIPS 205 §9.1 Alg 18) 与 CSPRNG 随机版 (FIPS 205 §10.1 Alg 21) */                     \
        static DBool KeyGen(const DByte sk_seed[N], const DByte sk_prf[N], const DByte pk_seed[N], DByte pk[PK_SZ],    \
                            DByte sk[SK_SZ]);                                                                          \
        static DBool KeyGen(DByte pk[PK_SZ], DByte sk[SK_SZ]);                                                         \
                                                                                                                       \
        /* Pure SLH-DSA Sign (FIPS 205 §10.2 Alg 22): opt_rand == NULL 时使用确定性模式 (PK.seed) */                   \
        static DBool Sign(const DByte sk[SK_SZ], const DByte* msg, DInt32 msgLen, const DByte opt_rand[N],             \
                          DByte sig[SIG_SZ]);                                                                          \
        static DBool Sign(const DByte sk[SK_SZ], const DByte* msg, DInt32 msgLen, const DByte opt_rand[N],             \
                          DByte sig[SIG_SZ], const DByte* ctx, DInt32 ctxLen);                                         \
                                                                                                                       \
        /* Pure SLH-DSA Hedged Sign: 自动由 DCSPRNG 采样 N 字节 opt_rand */                                            \
        static DBool Sign(const DByte sk[SK_SZ], const DByte* msg, DInt32 msgLen, DByte sig[SIG_SZ]);                  \
        static DBool Sign(const DByte sk[SK_SZ], const DByte* msg, DInt32 msgLen, DByte sig[SIG_SZ], const DByte* ctx, \
                          DInt32 ctxLen);                                                                              \
                                                                                                                       \
        /* Pure SLH-DSA Verify (FIPS 205 §10.3 Alg 24) */                                                              \
        static DBool Verify(const DByte pk[PK_SZ], const DByte* msg, DInt32 msgLen, const DByte sig[SIG_SZ],           \
                            const DByte* ctx = NULL, DInt32 ctxLen = 0);                                               \
                                                                                                                       \
        /* Internal 无域分离原语 (FIPS 205 §9.2 Alg 19 / §9.3 Alg 20: slh_sign_internal / slh_verify_internal) */      \
        static DBool SignInternal(const DByte sk[SK_SZ], const DByte* msg, DInt32 msgLen, const DByte opt_rand[N],     \
                                  DByte sig[SIG_SZ]);                                                                  \
        static DBool VerifyInternal(const DByte pk[PK_SZ], const DByte* msg, DInt32 msgLen, const DByte sig[SIG_SZ]);  \
                                                                                                                       \
        /* DBuffer 现代重载 (opt_rand 为空 DBuffer() 时走确定性模式) */                                                \
        static DBool KeyGen(const DBuffer& sk_seed, const DBuffer& sk_prf, const DBuffer& pk_seed, DBuffer& outPk,     \
                            DBuffer& outSk);                                                                           \
        static DBool KeyGen(DBuffer& outPk, DBuffer& outSk);                                                           \
        static DBool Sign(const DBuffer& sk, const DBuffer& msg, const DBuffer& opt_rand, DBuffer& outSig);            \
        static DBool Sign(const DBuffer& sk, const DBuffer& msg, const DBuffer& opt_rand, DBuffer& outSig,             \
                          const DBuffer& ctx);                                                                         \
        static DBool Sign(const DBuffer& sk, const DBuffer& msg, DBuffer& outSig);                                     \
        static DBool SignHedged(const DBuffer& sk, const DBuffer& msg, DBuffer& outSig,                                \
                                const DBuffer& ctx = DBuffer());                                                       \
        static DBool Verify(const DBuffer& pk, const DBuffer& msg, const DBuffer& sig,                                 \
                            const DBuffer& ctx = DBuffer());                                                           \
        static DBool SignInternal(const DBuffer& sk, const DBuffer& msg, const DBuffer& opt_rand, DBuffer& outSig);    \
        static DBool VerifyInternal(const DBuffer& pk, const DBuffer& msg, const DBuffer& sig);                        \
    };

D_DECLARE_SLHDSA_SUITE(DSLHDSA128s, 16, DSLHDSA128S_PK_SIZE, DSLHDSA128S_SK_SIZE, DSLHDSA128S_SIG_SIZE)
D_DECLARE_SLHDSA_SUITE(DSLHDSA128f, 16, DSLHDSA128F_PK_SIZE, DSLHDSA128F_SK_SIZE, DSLHDSA128F_SIG_SIZE)
D_DECLARE_SLHDSA_SUITE(DSLHDSA192s, 24, DSLHDSA192S_PK_SIZE, DSLHDSA192S_SK_SIZE, DSLHDSA192S_SIG_SIZE)
D_DECLARE_SLHDSA_SUITE(DSLHDSA192f, 24, DSLHDSA192F_PK_SIZE, DSLHDSA192F_SK_SIZE, DSLHDSA192F_SIG_SIZE)
D_DECLARE_SLHDSA_SUITE(DSLHDSA256s, 32, DSLHDSA256S_PK_SIZE, DSLHDSA256S_SK_SIZE, DSLHDSA256S_SIG_SIZE)
D_DECLARE_SLHDSA_SUITE(DSLHDSA256f, 32, DSLHDSA256F_PK_SIZE, DSLHDSA256F_SK_SIZE, DSLHDSA256F_SIG_SIZE)
D_DECLARE_SLHDSA_SUITE(DSLHDSA_SHA2_128s, 16, DSLHDSA_SHA2_128S_PK_SIZE, DSLHDSA_SHA2_128S_SK_SIZE,
                       DSLHDSA_SHA2_128S_SIG_SIZE)
D_DECLARE_SLHDSA_SUITE(DSLHDSA_SHA2_128f, 16, DSLHDSA_SHA2_128F_PK_SIZE, DSLHDSA_SHA2_128F_SK_SIZE,
                       DSLHDSA_SHA2_128F_SIG_SIZE)

#undef D_DECLARE_SLHDSA_SUITE
