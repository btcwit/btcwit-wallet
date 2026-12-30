//
//  DPoly1305.h
//
//  Poly1305 MAC (RFC 8439 §2.5) — one-time MAC by Daniel J. Bernstein 2005。
//  TLS 1.3 / WireGuard / OpenSSH / age 等用于 ChaCha20-Poly1305 AEAD 的 MAC。
//
//  关键性质：
//    - one-time MAC：每条消息必须用唯一的 32-byte key（实际部署中由 ChaCha20
//      产生 — 见 DChaChaPoly）。**绝对不能** 同一 key 给两条不同消息打 MAC，
//      否则攻击者可以恢复 key 并伪造任意 MAC（参 RFC 8439 §4）。
//    - 130-bit 模运算（mod p = 2^130 - 5），输出截到 16 字节。
//    - 64 位平台标量路径采用常数时间 3×44-bit limb + 64×64->128 乘法；
//      32 位平台回退至常数时间 5×26-bit limb；x86 AVX2 自动启用 4-block 并行。
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

class DBuffer;

#define POLY1305_KEY_SIZE 32
#define POLY1305_TAG_SIZE 16
#define POLY1305_BLOCK_SIZE 16

class DAPI DPoly1305
{
public:
    // 一键 MAC：直接 key + msg → tag (msg == NULL && msgLen > 0 或 msgLen < 0 时 fail-closed 清零 tag)
    static DVoid MAC(const DByte key[POLY1305_KEY_SIZE], const DByte* msg, DInt32 msgLen, DByte tag[POLY1305_TAG_SIZE]);
    static DVoid MACSpan(const DByte key[POLY1305_KEY_SIZE], const DByte* msg, DSizeT msgLen,
                         DByte tag[POLY1305_TAG_SIZE]);

    // 增量 API（POD 兼容布局，caller 栈分配；推荐使用 Scope 获得自动析构擦除）
    struct Ctx
    {
        DUInt32 r[5];    // clamped r, 5 个 26-bit limb
        DUInt32 h[5];    // accumulator, 5 个 26-bit limb
        DUInt32 pad[4];  // s（key 后 16 字节）作为 4 个 LE 32-bit 字
        DByte buffer[POLY1305_BLOCK_SIZE];
        DInt32 leftover;   // buffer 中未处理字节数 [0..15]
        DInt32 finalized;  // bit0 = finalized, bit1 = invalid (fail-closed)
    };

    // RAII 作用域守护：退出作用域自动 DSecureZero 擦除密钥与中间累加态
    class Scope
    {
    public:
        Ctx ctx;
        Scope() noexcept
        {
            DPoly1305::Init(&ctx, NULL);
        }
        explicit Scope(const DByte key[POLY1305_KEY_SIZE]) noexcept
        {
            DPoly1305::Init(&ctx, key);
        }
        ~Scope() noexcept
        {
            DPoly1305::Cleanup(&ctx);
        }
        Ctx* Get() noexcept
        {
            return &ctx;
        }
        const Ctx* Get() const noexcept
        {
            return &ctx;
        }
        D_DISALLOW_COPY_AND_ASSIGN(Scope)
    };

    static DVoid Init(Ctx* ctx, const DByte key[POLY1305_KEY_SIZE]);
    static DVoid Update(Ctx* ctx, const DByte* msg, DInt32 msgLen);
    static DVoid UpdateSpan(Ctx* ctx, const DByte* msg, DSizeT msgLen);
    static DVoid Finish(Ctx* ctx, DByte tag[POLY1305_TAG_SIZE]);
    static DVoid Cleanup(Ctx* ctx);

    // Constant-time tag 比较 — caller 验证 MAC 时必须用这个，不能用 memcmp。
    static DBool VerifyConstTime(const DByte* a, const DByte* b, DInt32 n);
    static DBool VerifyConstTime(const DBuffer& a, const DBuffer& b);

    // Direct verification with recomputed MAC (constant time)
    static DBool Verify(const DByte key[POLY1305_KEY_SIZE], const DByte* msg, DInt32 msgLen,
                        const DByte tag[POLY1305_TAG_SIZE]);
    static DBool VerifySpan(const DByte key[POLY1305_KEY_SIZE], const DByte* msg, DSizeT msgLen,
                            const DByte tag[POLY1305_TAG_SIZE]);

    // Modern DBuffer helpers
    static DBuffer MAC(const DBuffer& key, const DBuffer& msg);
    static DBool Verify(const DBuffer& key, const DBuffer& msg, const DBuffer& tag);
};
