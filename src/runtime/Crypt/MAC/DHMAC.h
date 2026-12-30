//
//  DHMAC.h
//
//  HMAC (RFC 2104 / FIPS 198-1 / RFC 4231) — 基于哈希的消息认证码。
//  支持 MD5、SHA-1、SHA-224、SHA-256、SHA-384、SHA-512、SHA-512/224、SHA-512/256、
//  SHA3-256 与 SHA3-512 全系列变体，内置双中间态 (ipad/opad midstate) 加速与常数时间验证。
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

#define HMAC_BLOCK_SIZE 64       // MD5 / SHA-1 / SHA-224 / SHA-256 分组长度
#define HMAC_BLOCK_SIZE_512 128  // SHA-384 / SHA-512 / SHA-512/t 分组长度
#define HMAC_SHA3_256_BLOCK 136  // SHA3-256 sponge rate (1088 bits)
#define HMAC_SHA3_512_BLOCK 72   // SHA3-512 sponge rate (576 bits)

#define HMAC_MD5_LEN 16
#define HMAC_SHA1_LEN 20
#define HMAC_SHA224_LEN 28
#define HMAC_SHA256_LEN 32
#define HMAC_SHA384_LEN 48
#define HMAC_SHA512_LEN 64
#define HMAC_SHA512_224_LEN 28
#define HMAC_SHA512_256_LEN 32
#define HMAC_SHA3_256_LEN 32
#define HMAC_SHA3_512_LEN 64

// Streaming HMAC context — 32-bit hash 变体 (MD5 / SHA-1 / SHA-224 / SHA-256).
// k_opad 内部仅存储压缩首块后的 opad 链变量摘要态 (不保存明文异或密钥 K' ^ 0x5C); Final 自动擦除。
typedef struct
{
    DByte k_opad[HMAC_BLOCK_SIZE];
    DUInt32 inner_hash[8];
    DByte inner_block[HMAC_BLOCK_SIZE];
    DInt32 inner_block_len;
    DUInt64 inner_total_bits;
    DByte hash_id;  // 0=MD5, 1=SHA-1, 2=SHA-256, 7=SHA-224, 0xFF=Invalid
} DHMAC_ctx32;

// Streaming HMAC context — 64-bit hash 变体 (SHA-384 / SHA-512 / SHA-512/224 / SHA-512/256).
typedef struct
{
    DByte k_opad[HMAC_BLOCK_SIZE_512];
    DUInt64 inner_hash[8];
    DByte inner_block[HMAC_BLOCK_SIZE_512];
    DInt32 inner_block_len;
    DUInt64 inner_total_bits;
    DByte hash_id;  // 3=SHA-384, 4=SHA-512, 5=SHA-512/224, 6=SHA-512/256, 0xFF=Invalid
} DHMAC_ctx64;

class DBuffer;

class DAPI DHMAC
{
public:
    enum HashId : DByte
    {
        Hash_MD5 = 0,
        Hash_SHA1 = 1,
        Hash_SHA256 = 2,
        Hash_SHA384 = 3,
        Hash_SHA512 = 4,
        Hash_SHA512_224 = 5,
        Hash_SHA512_256 = 6,
        Hash_SHA224 = 7,
        Hash_Invalid = 0xFF
    };

    // 预计算双中间态：缓存 (K' ^ ipad) 与 (K' ^ opad) 压缩首块后的链变量，供 PBKDF2 / HKDF / 高频认证复用
    struct Midstate32
    {
        DUInt32 ipadState[8];
        DUInt32 opadState[8];
        DByte hashId;
        DByte outLen;
    };

    struct Midstate64
    {
        DUInt64 ipadState[8];
        DUInt64 opadState[8];
        DByte hashId;
        DByte outLen;
    };

    // RAII 作用域守护
    class Scope32
    {
    public:
        DHMAC_ctx32 ctx;
        Scope32() noexcept
        {
            ctx.hash_id = Hash_Invalid;
        }
        ~Scope32() noexcept
        {
            DHMAC::Cleanup(&ctx);
        }
        D_DISALLOW_COPY_AND_ASSIGN(Scope32)
    };

    class Scope64
    {
    public:
        DHMAC_ctx64 ctx;
        Scope64() noexcept
        {
            ctx.hash_id = Hash_Invalid;
        }
        ~Scope64() noexcept
        {
            DHMAC::Cleanup(&ctx);
        }
        D_DISALLOW_COPY_AND_ASSIGN(Scope64)
    };

    // ---------------- One-shot API ----------------
    static DVoid HMAC_MD5(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen, DByte out[HMAC_MD5_LEN]);
    static DVoid HMAC_SHA1(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen, DByte out[HMAC_SHA1_LEN]);
    static DVoid HMAC_SHA224(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                             DByte out[HMAC_SHA224_LEN]);
    static DVoid HMAC_SHA256(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                             DByte out[HMAC_SHA256_LEN]);
    static DVoid HMAC_SHA384(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                             DByte out[HMAC_SHA384_LEN]);
    static DVoid HMAC_SHA512(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                             DByte out[HMAC_SHA512_LEN]);
    static DVoid HMAC_SHA512_224(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                                 DByte out[HMAC_SHA512_224_LEN]);
    static DVoid HMAC_SHA512_256(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                                 DByte out[HMAC_SHA512_256_LEN]);
    static DVoid HMAC_SHA3_256(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                               DByte out[HMAC_SHA3_256_LEN]);
    static DVoid HMAC_SHA3_512(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                               DByte out[HMAC_SHA3_512_LEN]);

    // ---------------- Streaming API (32-bit ctx) ----------------
    static DVoid HMAC_MD5_Init(DHMAC_ctx32* ctx, const DByte* key, DInt32 keyLen);
    static DVoid HMAC_SHA1_Init(DHMAC_ctx32* ctx, const DByte* key, DInt32 keyLen);
    static DVoid HMAC_SHA224_Init(DHMAC_ctx32* ctx, const DByte* key, DInt32 keyLen);
    static DVoid HMAC_SHA256_Init(DHMAC_ctx32* ctx, const DByte* key, DInt32 keyLen);
    static DVoid HMAC_Update32(DHMAC_ctx32* ctx, const DByte* msg, DInt32 msgLen);
    static DVoid HMAC_MD5_Final(DHMAC_ctx32* ctx, DByte out[HMAC_MD5_LEN]);
    static DVoid HMAC_SHA1_Final(DHMAC_ctx32* ctx, DByte out[HMAC_SHA1_LEN]);
    static DVoid HMAC_SHA224_Final(DHMAC_ctx32* ctx, DByte out[HMAC_SHA224_LEN]);
    static DVoid HMAC_SHA256_Final(DHMAC_ctx32* ctx, DByte out[HMAC_SHA256_LEN]);
    static DVoid Cleanup(DHMAC_ctx32* ctx);

    // ---------------- Streaming API (64-bit ctx) ----------------
    static DVoid HMAC_SHA384_Init(DHMAC_ctx64* ctx, const DByte* key, DInt32 keyLen);
    static DVoid HMAC_SHA512_Init(DHMAC_ctx64* ctx, const DByte* key, DInt32 keyLen);
    static DVoid HMAC_SHA512_224_Init(DHMAC_ctx64* ctx, const DByte* key, DInt32 keyLen);
    static DVoid HMAC_SHA512_256_Init(DHMAC_ctx64* ctx, const DByte* key, DInt32 keyLen);
    static DVoid HMAC_Update64(DHMAC_ctx64* ctx, const DByte* msg, DInt32 msgLen);
    static DVoid HMAC_SHA384_Final(DHMAC_ctx64* ctx, DByte out[HMAC_SHA384_LEN]);
    static DVoid HMAC_SHA512_Final(DHMAC_ctx64* ctx, DByte out[HMAC_SHA512_LEN]);
    static DVoid HMAC_SHA512_224_Final(DHMAC_ctx64* ctx, DByte out[HMAC_SHA512_224_LEN]);
    static DVoid HMAC_SHA512_256_Final(DHMAC_ctx64* ctx, DByte out[HMAC_SHA512_256_LEN]);
    static DVoid Cleanup(DHMAC_ctx64* ctx);

    // ---------------- Dual-Midstate Fast Path (PBKDF2 / HKDF / KBKDF) ----------------
    static DBool InitMidstate32(Midstate32* mid, DByte hashId, const DByte* key, DInt32 keyLen);
    static DBool InitFromMidstate32(DHMAC_ctx32* ctx, const Midstate32* mid);
    // 单块快速 PRF: 要求 0 <= msgLen <= 55，全程仅执行 2 次 64B 块压缩且零内层 volatile 清零
    static DVoid PRFShortFromMidstate32(const Midstate32* mid, const DByte* msg, DInt32 msgLen, DByte* out);
    static DVoid CleanupMidstate32(Midstate32* mid);

    static DBool InitMidstate64(Midstate64* mid, DByte hashId, const DByte* key, DInt32 keyLen);
    static DBool InitFromMidstate64(DHMAC_ctx64* ctx, const Midstate64* mid);
    // 单块快速 PRF: 要求 0 <= msgLen <= 111，全程仅执行 2 次 128B 块压缩且零内层 volatile 清零
    static DVoid PRFShortFromMidstate64(const Midstate64* mid, const DByte* msg, DInt32 msgLen, DByte* out);
    static DVoid CleanupMidstate64(Midstate64* mid);

    // ---------------- Constant-time Verification ----------------
    static DBool Verify_MD5(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                            const DByte tag[HMAC_MD5_LEN]);
    static DBool Verify_SHA1(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                             const DByte tag[HMAC_SHA1_LEN]);
    static DBool Verify_SHA224(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                               const DByte tag[HMAC_SHA224_LEN]);
    static DBool Verify_SHA256(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                               const DByte tag[HMAC_SHA256_LEN]);
    static DBool Verify_SHA384(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                               const DByte tag[HMAC_SHA384_LEN]);
    static DBool Verify_SHA512(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                               const DByte tag[HMAC_SHA512_LEN]);
    static DBool Verify_SHA512_224(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                                   const DByte tag[HMAC_SHA512_224_LEN]);
    static DBool Verify_SHA512_256(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                                   const DByte tag[HMAC_SHA512_256_LEN]);
    static DBool Verify_SHA3_256(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                                 const DByte tag[HMAC_SHA3_256_LEN]);
    static DBool Verify_SHA3_512(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                                 const DByte tag[HMAC_SHA3_512_LEN]);

    // ---------------- Modern DBuffer Helpers ----------------
    static DBuffer HMAC_MD5(const DBuffer& key, const DBuffer& msg);
    static DBuffer HMAC_SHA1(const DBuffer& key, const DBuffer& msg);
    static DBuffer HMAC_SHA224(const DBuffer& key, const DBuffer& msg);
    static DBuffer HMAC_SHA256(const DBuffer& key, const DBuffer& msg);
    static DBuffer HMAC_SHA384(const DBuffer& key, const DBuffer& msg);
    static DBuffer HMAC_SHA512(const DBuffer& key, const DBuffer& msg);
    static DBuffer HMAC_SHA512_224(const DBuffer& key, const DBuffer& msg);
    static DBuffer HMAC_SHA512_256(const DBuffer& key, const DBuffer& msg);
    static DBuffer HMAC_SHA3_256(const DBuffer& key, const DBuffer& msg);
    static DBuffer HMAC_SHA3_512(const DBuffer& key, const DBuffer& msg);

    static DBool Verify_MD5(const DBuffer& key, const DBuffer& msg, const DBuffer& tag);
    static DBool Verify_SHA1(const DBuffer& key, const DBuffer& msg, const DBuffer& tag);
    static DBool Verify_SHA224(const DBuffer& key, const DBuffer& msg, const DBuffer& tag);
    static DBool Verify_SHA256(const DBuffer& key, const DBuffer& msg, const DBuffer& tag);
    static DBool Verify_SHA384(const DBuffer& key, const DBuffer& msg, const DBuffer& tag);
    static DBool Verify_SHA512(const DBuffer& key, const DBuffer& msg, const DBuffer& tag);
    static DBool Verify_SHA512_224(const DBuffer& key, const DBuffer& msg, const DBuffer& tag);
    static DBool Verify_SHA512_256(const DBuffer& key, const DBuffer& msg, const DBuffer& tag);
    static DBool Verify_SHA3_256(const DBuffer& key, const DBuffer& msg, const DBuffer& tag);
    static DBool Verify_SHA3_512(const DBuffer& key, const DBuffer& msg, const DBuffer& tag);
};
