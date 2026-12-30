//
//  DSHA3.h
//
//  SHA-3 + SHAKE (FIPS 202) — Keccak-f[1600] sponge construction.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

class DBuffer;

class DAPI DSHA3
{
public:
    static DVoid SHA3_224(const DByte* in, DInt32 inLen, DByte out[28]);
    static DVoid SHA3_256(const DByte* in, DInt32 inLen, DByte out[32]);
    static DVoid SHA3_384(const DByte* in, DInt32 inLen, DByte out[48]);
    static DVoid SHA3_512(const DByte* in, DInt32 inLen, DByte out[64]);

    static DVoid SHAKE128(const DByte* in, DInt32 inLen, DByte* out, DInt32 outLen);
    static DVoid SHAKE256(const DByte* in, DInt32 inLen, DByte* out, DInt32 outLen);

    static DVoid Keccak256(const DByte* in, DInt32 inLen, DByte out[32]);
    static DVoid Keccak512(const DByte* in, DInt32 inLen, DByte out[64]);

    // 64 位大缓冲重载 (支持 >= 2 GiB 数据)
    static DVoid SHA3_224Span(const DByte* in, DSizeT inLen, DByte out[28]);
    static DVoid SHA3_256Span(const DByte* in, DSizeT inLen, DByte out[32]);
    static DVoid SHA3_384Span(const DByte* in, DSizeT inLen, DByte out[48]);
    static DVoid SHA3_512Span(const DByte* in, DSizeT inLen, DByte out[64]);
    static DVoid Keccak256Span(const DByte* in, DSizeT inLen, DByte out[32]);
    static DVoid Keccak512Span(const DByte* in, DSizeT inLen, DByte out[64]);
    static DVoid SHAKE128Span(const DByte* in, DSizeT inLen, DByte* out, DSizeT outLen);
    static DVoid SHAKE256Span(const DByte* in, DSizeT inLen, DByte* out, DSizeT outLen);

    // 暴露高速 24 轮 Keccak-f[1600] 置换原语供 KMAC / TupleHash / ParallelHash / ML-KEM / ML-DSA / SLH-DSA 复用
    static DVoid Permute(DUInt64 state[25]) noexcept;

    enum HashType
    {
        Type_SHA3_224 = 0,
        Type_SHA3_256 = 1,
        Type_SHA3_384 = 2,
        Type_SHA3_512 = 3,
        Type_SHAKE128 = 4,
        Type_SHAKE256 = 5,
        Type_Keccak256 = 6,
        Type_Keccak512 = 7
    };

    enum Phase : DByte
    {
        Phase_Absorbing = 0,
        Phase_Squeezing = 1,
        Phase_Finalized = 2,
        Phase_Invalid = 3
    };

    struct Ctx
    {
        DUInt64 state[25];  // Keccak state (1600 bits)
        DInt32 rate;        // 字节: 144 / 136 / 104 / 72 / 168
        DInt32 bufPos;      // Absorbing: 已缓冲字节数; Squeezing: 当前输出块读取游标
        DByte buffer[168];  // Absorbing: 吸收缓冲; Squeezing: 当前挤压块缓存 (max rate = 168)
        DByte domain;       // padding byte: 0x06 SHA3 / 0x1F SHAKE / 0x04 cSHAKE / 0x01 Keccak
        DByte phase;        // Phase 状态机 (占用原结构体对齐空隙, 不改变 digestLen 偏移)
        DInt32 digestLen;   // 固定长度模式下为 28/32/48/64 (上限封顶防容量泄漏); XOF 时为 0
    };

    static DVoid Init(Ctx* ctx, DInt32 hashType);
    static DBool InitCustom(Ctx* ctx, DInt32 rateBytes, DByte domain, DInt32 digestLen = 0);
    static DVoid Clone(Ctx* dst, const Ctx* src);

    static DVoid Update(Ctx* ctx, const DByte* data, DInt32 len);
    static DVoid UpdateSpan(Ctx* ctx, const DByte* data, DSizeT len);

    // 增量多次挤压 (XOF 专用: 首次调用自动完成 padding + Permute 进入 Squeezing 态, 后续调用按需续挤)
    static DVoid Squeeze(Ctx* ctx, DByte* out, DInt32 outLen);
    static DVoid SqueezeSpan(Ctx* ctx, DByte* out, DSizeT outLen);

    // 一次性终结输出并安全擦除 ctx (对固定长度 SHA3-* 强制限制最多输出 digestLen 字节, 防止泄漏内部容量)
    static DVoid Final(Ctx* ctx, DByte* out, DInt32 outLen);
    static DVoid Cleanup(Ctx* ctx);

    // Modern DBuffer helpers
    static DBuffer SHA3_224(const DBuffer& in);
    static DBuffer SHA3_256(const DBuffer& in);
    static DBuffer SHA3_384(const DBuffer& in);
    static DBuffer SHA3_512(const DBuffer& in);
    static DBuffer Keccak256(const DBuffer& in);
    static DBuffer Keccak512(const DBuffer& in);
    static DBuffer SHAKE128(const DBuffer& in, DInt32 outLen);
    static DBuffer SHAKE256(const DBuffer& in, DInt32 outLen);
};
