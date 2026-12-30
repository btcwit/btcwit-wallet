//
//  DPBKDF2.h
//
//  PBKDF2 — Password-Based Key Derivation Function 2 (RFC 8018 §5.2 / NIST SP 800-132)。
//
//  工程特性：
//    - 预计算 HMAC ipad / opad 双中间态，跳过每次迭代的 2 次密钥块压缩 (>2.2x–3x 核心加速)
//    - 流式喂入 salt || INT_32_BE(i)，零堆内存分配且支持最大 16 MiB 超长盐值 (兼容 DScrypt 大块输入)
//    - 原生防护 dk 与 password / salt 原地重叠污染，全路径 fail-closed
//

#pragma once

#include "DConfig.h"
#include "Base/DBuffer.h"

#define DPBKDF2_MAX_SALT_LEN (16 * 1024 * 1024)
#define DPBKDF2_MAX_DK_LEN (16 * 1024 * 1024)
#define DPBKDF2_MAX_ITERATIONS 16777216

// NIST SP 800-132 / OpenSSL 4.0 FIPS PBKDF2 lower-bound enforcement thresholds
#define DPBKDF2_FIPS_MIN_SALT_LEN 16
#define DPBKDF2_FIPS_MIN_ITERATIONS 1000
#define DPBKDF2_FIPS_MIN_DK_LEN 14  // 112 bits

class DAPI DPBKDF2
{
public:
    // PBKDF2 with HMAC-SHA-1 / SHA-224 / SHA-256 / SHA-384 / SHA-512
    static DBool DeriveKey_SHA1(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                                DInt32 iterations, DByte* dk, DInt32 dkLen);
    static DBool DeriveKey_SHA224(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                                  DInt32 iterations, DByte* dk, DInt32 dkLen);
    static DBool DeriveKey_SHA256(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                                  DInt32 iterations, DByte* dk, DInt32 dkLen);
    static DBool DeriveKey_SHA384(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                                  DInt32 iterations, DByte* dk, DInt32 dkLen);
    static DBool DeriveKey_SHA512(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                                  DInt32 iterations, DByte* dk, DInt32 dkLen);

    // 便捷别名 (TryDerive* 与 DeriveKey_* 语义完全一致，均返回 DBool 并在失败时安全清零 dk)
    static inline DBool TryDeriveSHA1(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                                      DInt32 iterations, DByte* dk, DInt32 dkLen)
    {
        return DeriveKey_SHA1(password, passwordLen, salt, saltLen, iterations, dk, dkLen);
    }
    static inline DBool TryDeriveSHA256(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                                        DInt32 iterations, DByte* dk, DInt32 dkLen)
    {
        return DeriveKey_SHA256(password, passwordLen, salt, saltLen, iterations, dk, dkLen);
    }
    static inline DBool TryDeriveSHA384(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                                        DInt32 iterations, DByte* dk, DInt32 dkLen)
    {
        return DeriveKey_SHA384(password, passwordLen, salt, saltLen, iterations, dk, dkLen);
    }
    static inline DBool TryDeriveSHA512(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                                        DInt32 iterations, DByte* dk, DInt32 dkLen)
    {
        return DeriveKey_SHA512(password, passwordLen, salt, saltLen, iterations, dk, dkLen);
    }

    // Constant-time verification
    static DBool Verify_SHA1(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                             DInt32 iterations, const DByte* expectedDk, DInt32 dkLen);
    static DBool Verify_SHA256(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                               DInt32 iterations, const DByte* expectedDk, DInt32 dkLen);
    static DBool Verify_SHA384(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                               DInt32 iterations, const DByte* expectedDk, DInt32 dkLen);
    static DBool Verify_SHA512(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                               DInt32 iterations, const DByte* expectedDk, DInt32 dkLen);

    // Modern DBuffer helpers
    static DBuffer DeriveKey_SHA1(const DBuffer& password, const DBuffer& salt, DInt32 iterations, DInt32 dkLen);
    static DBuffer DeriveKey_SHA224(const DBuffer& password, const DBuffer& salt, DInt32 iterations, DInt32 dkLen);
    static DBuffer DeriveKey_SHA256(const DBuffer& password, const DBuffer& salt, DInt32 iterations, DInt32 dkLen);
    static DBuffer DeriveKey_SHA384(const DBuffer& password, const DBuffer& salt, DInt32 iterations, DInt32 dkLen);
    static DBuffer DeriveKey_SHA512(const DBuffer& password, const DBuffer& salt, DInt32 iterations, DInt32 dkLen);

    static inline DBuffer DeriveSHA384(const DBuffer& password, const DBuffer& salt, DInt32 iterations, DInt32 dkLen)
    {
        return DeriveKey_SHA384(password, salt, iterations, dkLen);
    }

    static DBool Verify_SHA1(const DBuffer& password, const DBuffer& salt, DInt32 iterations,
                             const DBuffer& expectedDk);
    static DBool Verify_SHA256(const DBuffer& password, const DBuffer& salt, DInt32 iterations,
                               const DBuffer& expectedDk);
    static DBool Verify_SHA384(const DBuffer& password, const DBuffer& salt, DInt32 iterations,
                               const DBuffer& expectedDk);
    static DBool Verify_SHA512(const DBuffer& password, const DBuffer& salt, DInt32 iterations,
                               const DBuffer& expectedDk);

    // OpenSSL 4.0 FIPS PBKDF2 lower-bound enforcement (NIST SP 800-132):
    // Enforces passwordLen >= 1, saltLen >= 16 (128b), iterations >= 1000, dkLen >= 14 (112b).
    static DBool IsFipsCompliantParams(DInt32 passwordLen, DInt32 saltLen, DInt32 iterations, DInt32 dkLen);
    static DBool DeriveKey_SHA256_FIPS(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                                       DInt32 iterations, DByte* dk, DInt32 dkLen);
    static DBool DeriveKey_SHA512_FIPS(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                                       DInt32 iterations, DByte* dk, DInt32 dkLen);
};
