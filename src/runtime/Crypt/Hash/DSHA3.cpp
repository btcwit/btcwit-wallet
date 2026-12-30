//
//  DSHA3.cpp
//
//  25 寄存器原地展开 Keccak-f[1600] 置换 + FIPS 202 SHA-3 / SHAKE / Keccak sponge 实现。
//

#include "DSHA3.h"
#include "Base/DBuffer.h"
#include "Base/DByteOrder.h"
#include "Base/DStdLib.h"
#include "Crypt/Misc/DCPUFeature.h"

namespace
{

static const DUInt64 kKeccakRC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL, 0x000000000000808bULL,
    0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL, 0x0000000000000088ULL,
    0x0000000080008009ULL, 0x000000008000000aULL, 0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
};

#define D_KECCAK_ROL64(x, n) (((x) << (n)) | ((x) >> (64 - (n))))

// 2-round unrolled, 5-row-streaming, lane-complemented Keccak-f[1600] (XKCP / Bertoni et al.):
//  - Lane complement set M = {1, 2, 8, 12, 17, 20} cuts NOT ops from 25 -> 7 per round.
//  - Fuses theta XOR into rho+pi loads and streams 5 rows at a time (<= 15 live regs on x86-64).
//  - Computes next-round c0..c4 incrementally while writing each output row.
#define D_KECCAK_HALF_ROUND(SRC, DST, RC)                  \
    do                                                     \
    {                                                      \
        const DUInt64 _d0 = c4 ^ D_KECCAK_ROL64(c1, 1);    \
        const DUInt64 _d1 = c0 ^ D_KECCAK_ROL64(c2, 1);    \
        const DUInt64 _d2 = c1 ^ D_KECCAK_ROL64(c3, 1);    \
        const DUInt64 _d3 = c2 ^ D_KECCAK_ROL64(c4, 1);    \
        const DUInt64 _d4 = c3 ^ D_KECCAK_ROL64(c0, 1);    \
                                                           \
        DUInt64 _b0 = (SRC)[0] ^ _d0;                      \
        DUInt64 _b1 = D_KECCAK_ROL64((SRC)[6] ^ _d1, 44);  \
        DUInt64 _b2 = D_KECCAK_ROL64((SRC)[12] ^ _d2, 43); \
        DUInt64 _b3 = D_KECCAK_ROL64((SRC)[18] ^ _d3, 21); \
        DUInt64 _b4 = D_KECCAK_ROL64((SRC)[24] ^ _d4, 14); \
        c0 = (DST)[0] = _b0 ^ (_b1 | _b2) ^ (RC);          \
        c1 = (DST)[1] = _b1 ^ ((~_b2) | _b3);              \
        c2 = (DST)[2] = _b2 ^ (_b3 & _b4);                 \
        c3 = (DST)[3] = _b3 ^ (_b4 | _b0);                 \
        c4 = (DST)[4] = _b4 ^ (_b0 & _b1);                 \
                                                           \
        _b0 = D_KECCAK_ROL64((SRC)[3] ^ _d3, 28);          \
        _b1 = D_KECCAK_ROL64((SRC)[9] ^ _d4, 20);          \
        _b2 = D_KECCAK_ROL64((SRC)[10] ^ _d0, 3);          \
        _b3 = D_KECCAK_ROL64((SRC)[16] ^ _d1, 45);         \
        _b4 = D_KECCAK_ROL64((SRC)[22] ^ _d2, 61);         \
        c0 ^= ((DST)[5] = _b0 ^ (_b1 | _b2));              \
        c1 ^= ((DST)[6] = _b1 ^ (_b2 & _b3));              \
        c2 ^= ((DST)[7] = _b2 ^ (_b3 | (~_b4)));           \
        c3 ^= ((DST)[8] = _b3 ^ (_b4 | _b0));              \
        c4 ^= ((DST)[9] = _b4 ^ (_b0 & _b1));              \
                                                           \
        _b0 = D_KECCAK_ROL64((SRC)[1] ^ _d1, 1);           \
        _b1 = D_KECCAK_ROL64((SRC)[7] ^ _d2, 6);           \
        _b2 = D_KECCAK_ROL64((SRC)[13] ^ _d3, 25);         \
        _b3 = D_KECCAK_ROL64((SRC)[19] ^ _d4, 8);          \
        _b4 = D_KECCAK_ROL64((SRC)[20] ^ _d0, 18);         \
        c0 ^= ((DST)[10] = _b0 ^ (_b1 | _b2));             \
        c1 ^= ((DST)[11] = _b1 ^ (_b2 & _b3));             \
        c2 ^= ((DST)[12] = _b2 ^ ((~_b3) & _b4));          \
        c3 ^= ((DST)[13] = _b3 ^ (~(_b4 | _b0)));          \
        c4 ^= ((DST)[14] = _b4 ^ (_b0 & _b1));             \
                                                           \
        _b0 = D_KECCAK_ROL64((SRC)[4] ^ _d4, 27);          \
        _b1 = D_KECCAK_ROL64((SRC)[5] ^ _d0, 36);          \
        _b2 = D_KECCAK_ROL64((SRC)[11] ^ _d1, 10);         \
        _b3 = D_KECCAK_ROL64((SRC)[17] ^ _d2, 15);         \
        _b4 = D_KECCAK_ROL64((SRC)[23] ^ _d3, 56);         \
        {                                                  \
            const DUInt64 _nb3 = ~_b3;                     \
            c0 ^= ((DST)[15] = _b0 ^ (_b1 & _b2));         \
            c1 ^= ((DST)[16] = _b1 ^ (_b2 | _b3));         \
            c2 ^= ((DST)[17] = _b2 ^ (_nb3 | _b4));        \
            c3 ^= ((DST)[18] = _nb3 ^ (_b4 & _b0));        \
            c4 ^= ((DST)[19] = _b4 ^ (_b0 | _b1));         \
        }                                                  \
                                                           \
        _b0 = D_KECCAK_ROL64((SRC)[2] ^ _d2, 62);          \
        _b1 = D_KECCAK_ROL64((SRC)[8] ^ _d3, 55);          \
        _b2 = D_KECCAK_ROL64((SRC)[14] ^ _d4, 39);         \
        _b3 = D_KECCAK_ROL64((SRC)[15] ^ _d0, 41);         \
        _b4 = D_KECCAK_ROL64((SRC)[21] ^ _d1, 2);          \
        c0 ^= ((DST)[20] = _b0 ^ ((~_b1) & _b2));          \
        c1 ^= ((DST)[21] = _b1 ^ (~(_b2 | _b3)));          \
        c2 ^= ((DST)[22] = _b2 ^ (_b3 & _b4));             \
        c3 ^= ((DST)[23] = _b3 ^ (_b4 | _b0));             \
        c4 ^= ((DST)[24] = _b4 ^ (_b0 & _b1));             \
    } while (0)

#define D_DEFINE_KECCAK_F1600(SFX, TATTR)                          \
    static TATTR DVoid _KeccakF1600_##SFX(DUInt64 st[25]) noexcept \
    {                                                              \
        DUInt64 e[25];                                             \
        st[1] = ~st[1];                                            \
        st[2] = ~st[2];                                            \
        st[8] = ~st[8];                                            \
        st[12] = ~st[12];                                          \
        st[17] = ~st[17];                                          \
        st[20] = ~st[20];                                          \
                                                                   \
        DUInt64 c0 = st[0] ^ st[5] ^ st[10] ^ st[15] ^ st[20];     \
        DUInt64 c1 = st[1] ^ st[6] ^ st[11] ^ st[16] ^ st[21];     \
        DUInt64 c2 = st[2] ^ st[7] ^ st[12] ^ st[17] ^ st[22];     \
        DUInt64 c3 = st[3] ^ st[8] ^ st[13] ^ st[18] ^ st[23];     \
        DUInt64 c4 = st[4] ^ st[9] ^ st[14] ^ st[19] ^ st[24];     \
                                                                   \
        for (DInt32 round = 0; round < 24; round += 2)             \
        {                                                          \
            D_KECCAK_HALF_ROUND(st, e, kKeccakRC[round]);          \
            D_KECCAK_HALF_ROUND(e, st, kKeccakRC[round + 1]);      \
        }                                                          \
                                                                   \
        st[1] = ~st[1];                                            \
        st[2] = ~st[2];                                            \
        st[8] = ~st[8];                                            \
        st[12] = ~st[12];                                          \
        st[17] = ~st[17];                                          \
        st[20] = ~st[20];                                          \
    }

D_DEFINE_KECCAK_F1600(scalar, )

#if defined(D_ARCH_X64) && (defined(D_CC_GCC) || defined(D_CC_CLANG))
#define D_KECCAK_HAS_BMI2 1
D_DEFINE_KECCAK_F1600(bmi2, __attribute__((target("bmi2"))))
#else
#define D_KECCAK_HAS_BMI2 0
#endif

#undef D_DEFINE_KECCAK_F1600
#undef D_KECCAK_HALF_ROUND
#undef D_KECCAK_ROL64

static D_FORCE_INLINE DVoid _KeccakF1600Dispatch(DUInt64 st[25]) noexcept
{
#if D_KECCAK_HAS_BMI2
    if (DCPUFeature::HasBMI2())
    {
        _KeccakF1600_bmi2(st);
        return;
    }
#endif
    _KeccakF1600_scalar(st);
}

static D_FORCE_INLINE DVoid _XorRateBlock(DUInt64 state[25], const DByte* block, DInt32 rateWords) noexcept
{
    for (DInt32 i = 0; i < rateWords; i++)
    {
        state[i] ^= DByteOrder::LoadLE64(block + i * 8);
    }
}

static D_FORCE_INLINE DVoid _DumpStateToBuffer(const DUInt64 state[25], DByte* buf, DInt32 rateWords) noexcept
{
    for (DInt32 i = 0; i < rateWords; i++)
    {
        DByteOrder::StoreLE64(buf + i * 8, state[i]);
    }
}

static DVoid _KeccakOneShotSpan(DInt32 rateBytes, DByte domain, const DByte* in, DSizeT inLen, DByte* out,
                                DSizeT outLen)
{
    if (out == NULL || outLen == 0 || rateBytes <= 0 || rateBytes > 168 || (rateBytes & 7) != 0) return;
    if (in == NULL && inLen > 0)
    {
        DSecureZero(out, outLen);
        return;
    }

    DUInt64 state[25] = { 0 };
    const DInt32 rateWords = rateBytes >> 3;
    const DSizeT uRate = (DSizeT)rateBytes;

    DSizeT pos = 0;
#if D_KECCAK_HAS_BMI2
    if (DCPUFeature::HasBMI2())
    {
        while (inLen - pos >= uRate)
        {
            _XorRateBlock(state, in + pos, rateWords);
            _KeccakF1600_bmi2(state);
            pos += uRate;
        }
    }
    else
#endif
    {
        while (inLen - pos >= uRate)
        {
            _XorRateBlock(state, in + pos, rateWords);
            _KeccakF1600_scalar(state);
            pos += uRate;
        }
    }

    DByte tail[168];
    DStdLib::memset(tail, 0, uRate);
    const DSizeT rem = inLen - pos;
    if (rem > 0) DStdLib::memcpy(tail, in + pos, rem);
    tail[rem] ^= domain;
    tail[uRate - 1] ^= 0x80u;
    _XorRateBlock(state, tail, rateWords);
    _KeccakF1600Dispatch(state);

    DSizeT written = 0;
    while (written < outLen)
    {
        const DSizeT left = outLen - written;
        const DSizeT take = (left < uRate) ? left : uRate;
        const DSizeT fullWords = take >> 3;
        for (DSizeT w = 0; w < fullWords; w++)
        {
            DByteOrder::StoreLE64(out + written + w * 8, state[w]);
        }
        const DSizeT tailBytes = take & 7u;
        if (tailBytes > 0)
        {
            DByte wordBuf[8];
            DByteOrder::StoreLE64(wordBuf, state[fullWords]);
            for (DSizeT b = 0; b < tailBytes; b++)
            {
                out[written + fullWords * 8 + b] = wordBuf[b];
            }
            DSecureZero(wordBuf, sizeof(wordBuf));
        }
        written += take;
        if (written < outLen) _KeccakF1600Dispatch(state);
    }

    DSecureZero(state, sizeof(state));
    DSecureZero(tail, sizeof(tail));
}

static DVoid _KeccakOneShot32(DInt32 rateBytes, DByte domain, const DByte* in, DInt32 inLen, DByte* out, DInt32 outLen)
{
    if (out == NULL || outLen <= 0) return;
    if (inLen < 0 || (in == NULL && inLen > 0))
    {
        DSecureZero(out, (DSizeT)outLen);
        return;
    }
    _KeccakOneShotSpan(rateBytes, domain, in, (DSizeT)inLen, out, (DSizeT)outLen);
}

}  // namespace

DVoid DSHA3::Permute(DUInt64 state[25]) noexcept
{
    if (state == NULL) return;
    _KeccakF1600Dispatch(state);
}

DVoid DSHA3::SHA3_224(const DByte* in, DInt32 inLen, DByte out[28])
{
    _KeccakOneShot32(144, 0x06, in, inLen, out, 28);
}

DVoid DSHA3::SHA3_256(const DByte* in, DInt32 inLen, DByte out[32])
{
    _KeccakOneShot32(136, 0x06, in, inLen, out, 32);
}

DVoid DSHA3::SHA3_384(const DByte* in, DInt32 inLen, DByte out[48])
{
    _KeccakOneShot32(104, 0x06, in, inLen, out, 48);
}

DVoid DSHA3::SHA3_512(const DByte* in, DInt32 inLen, DByte out[64])
{
    _KeccakOneShot32(72, 0x06, in, inLen, out, 64);
}

DVoid DSHA3::SHAKE128(const DByte* in, DInt32 inLen, DByte* out, DInt32 outLen)
{
    _KeccakOneShot32(168, 0x1f, in, inLen, out, outLen);
}

DVoid DSHA3::SHAKE256(const DByte* in, DInt32 inLen, DByte* out, DInt32 outLen)
{
    _KeccakOneShot32(136, 0x1f, in, inLen, out, outLen);
}

DVoid DSHA3::Keccak256(const DByte* in, DInt32 inLen, DByte out[32])
{
    _KeccakOneShot32(136, 0x01, in, inLen, out, 32);
}

DVoid DSHA3::Keccak512(const DByte* in, DInt32 inLen, DByte out[64])
{
    _KeccakOneShot32(72, 0x01, in, inLen, out, 64);
}

DVoid DSHA3::SHA3_224Span(const DByte* in, DSizeT inLen, DByte out[28])
{
    _KeccakOneShotSpan(144, 0x06, in, inLen, out, 28);
}

DVoid DSHA3::SHA3_256Span(const DByte* in, DSizeT inLen, DByte out[32])
{
    _KeccakOneShotSpan(136, 0x06, in, inLen, out, 32);
}

DVoid DSHA3::SHA3_384Span(const DByte* in, DSizeT inLen, DByte out[48])
{
    _KeccakOneShotSpan(104, 0x06, in, inLen, out, 48);
}

DVoid DSHA3::SHA3_512Span(const DByte* in, DSizeT inLen, DByte out[64])
{
    _KeccakOneShotSpan(72, 0x06, in, inLen, out, 64);
}

DVoid DSHA3::Keccak256Span(const DByte* in, DSizeT inLen, DByte out[32])
{
    _KeccakOneShotSpan(136, 0x01, in, inLen, out, 32);
}

DVoid DSHA3::Keccak512Span(const DByte* in, DSizeT inLen, DByte out[64])
{
    _KeccakOneShotSpan(72, 0x01, in, inLen, out, 64);
}

DVoid DSHA3::SHAKE128Span(const DByte* in, DSizeT inLen, DByte* out, DSizeT outLen)
{
    _KeccakOneShotSpan(168, 0x1f, in, inLen, out, outLen);
}

DVoid DSHA3::SHAKE256Span(const DByte* in, DSizeT inLen, DByte* out, DSizeT outLen)
{
    _KeccakOneShotSpan(136, 0x1f, in, inLen, out, outLen);
}

DBool DSHA3::InitCustom(Ctx* ctx, DInt32 rateBytes, DByte domain, DInt32 digestLen)
{
    if (ctx == NULL) return false;
    DStdLib::memset(ctx->state, 0, sizeof(ctx->state));
    ctx->bufPos = 0;
    DStdLib::memset(ctx->buffer, 0, sizeof(ctx->buffer));
    if (rateBytes <= 0 || rateBytes > 168 || (rateBytes & 7) != 0 || digestLen < 0 || digestLen > rateBytes)
    {
        ctx->rate = 0;
        ctx->domain = 0;
        ctx->phase = Phase_Invalid;
        ctx->digestLen = 0;
        return false;
    }
    ctx->rate = rateBytes;
    ctx->domain = domain;
    ctx->phase = Phase_Absorbing;
    ctx->digestLen = digestLen;
    return true;
}

DVoid DSHA3::Init(Ctx* ctx, DInt32 hashType)
{
    if (ctx == NULL) return;
    switch (hashType)
    {
        case Type_SHA3_224:
            (DVoid) InitCustom(ctx, 144, 0x06, 28);
            break;
        case Type_SHA3_256:
            (DVoid) InitCustom(ctx, 136, 0x06, 32);
            break;
        case Type_SHA3_384:
            (DVoid) InitCustom(ctx, 104, 0x06, 48);
            break;
        case Type_SHA3_512:
            (DVoid) InitCustom(ctx, 72, 0x06, 64);
            break;
        case Type_SHAKE128:
            (DVoid) InitCustom(ctx, 168, 0x1f, 0);
            break;
        case Type_SHAKE256:
            (DVoid) InitCustom(ctx, 136, 0x1f, 0);
            break;
        case Type_Keccak256:
            (DVoid) InitCustom(ctx, 136, 0x01, 32);
            break;
        case Type_Keccak512:
            (DVoid) InitCustom(ctx, 72, 0x01, 64);
            break;
        default:
            (DVoid) InitCustom(ctx, 0, 0, 0);
            break;
    }
}

DVoid DSHA3::Clone(Ctx* dst, const Ctx* src)
{
    if (dst == NULL || src == NULL || dst == src) return;
    DStdLib::memcpy(dst, src, sizeof(Ctx));
}

DVoid DSHA3::UpdateSpan(Ctx* ctx, const DByte* data, DSizeT len)
{
    if (ctx == NULL || data == NULL || len == 0) return;
    if (ctx->phase != Phase_Absorbing || ctx->rate <= 0 || ctx->rate > 168 || (ctx->rate & 7) != 0) return;
    if (ctx->bufPos < 0 || ctx->bufPos >= ctx->rate) ctx->bufPos = 0;

    const DSizeT uRate = (DSizeT)ctx->rate;
    const DInt32 rateWords = ctx->rate >> 3;
    DSizeT pos = 0;

    if (ctx->bufPos > 0)
    {
        const DSizeT need = uRate - (DSizeT)ctx->bufPos;
        const DSizeT take = (len < need) ? len : need;
        DStdLib::memcpy(ctx->buffer + ctx->bufPos, data, take);
        ctx->bufPos += (DInt32)take;
        pos += take;
        if ((DSizeT)ctx->bufPos == uRate)
        {
            _XorRateBlock(ctx->state, ctx->buffer, rateWords);
            _KeccakF1600Dispatch(ctx->state);
            ctx->bufPos = 0;
        }
    }

#if D_KECCAK_HAS_BMI2
    if (DCPUFeature::HasBMI2())
    {
        while (len - pos >= uRate)
        {
            _XorRateBlock(ctx->state, data + pos, rateWords);
            _KeccakF1600_bmi2(ctx->state);
            pos += uRate;
        }
    }
    else
#endif
    {
        while (len - pos >= uRate)
        {
            _XorRateBlock(ctx->state, data + pos, rateWords);
            _KeccakF1600_scalar(ctx->state);
            pos += uRate;
        }
    }

    const DSizeT rem = len - pos;
    if (rem > 0)
    {
        DStdLib::memcpy(ctx->buffer + ctx->bufPos, data + pos, rem);
        ctx->bufPos += (DInt32)rem;
    }
}

DVoid DSHA3::Update(Ctx* ctx, const DByte* data, DInt32 len)
{
    if (len <= 0) return;
    UpdateSpan(ctx, data, (DSizeT)len);
}

DVoid DSHA3::SqueezeSpan(Ctx* ctx, DByte* out, DSizeT outLen)
{
    if (out == NULL || outLen == 0) return;
    if (ctx == NULL || ctx->rate <= 0 || ctx->rate > 168 || (ctx->rate & 7) != 0 ||
        (ctx->phase != Phase_Absorbing && ctx->phase != Phase_Squeezing))
    {
        DSecureZero(out, outLen);
        return;
    }

    const DInt32 rateWords = ctx->rate >> 3;
    if (ctx->phase == Phase_Absorbing)
    {
        if (ctx->bufPos < 0 || ctx->bufPos >= ctx->rate) ctx->bufPos = 0;
        for (DInt32 i = ctx->bufPos; i < ctx->rate; i++)
            ctx->buffer[i] = 0;
        ctx->buffer[ctx->bufPos] ^= ctx->domain;
        ctx->buffer[ctx->rate - 1] ^= 0x80u;
        _XorRateBlock(ctx->state, ctx->buffer, rateWords);
        _KeccakF1600Dispatch(ctx->state);
        _DumpStateToBuffer(ctx->state, ctx->buffer, rateWords);
        ctx->bufPos = 0;
        ctx->phase = Phase_Squeezing;
    }

    DSizeT written = 0;
    while (written < outLen)
    {
        if (ctx->bufPos >= ctx->rate)
        {
            _KeccakF1600Dispatch(ctx->state);
            _DumpStateToBuffer(ctx->state, ctx->buffer, rateWords);
            ctx->bufPos = 0;
        }
        const DSizeT avail = (DSizeT)(ctx->rate - ctx->bufPos);
        const DSizeT need = outLen - written;
        const DSizeT take = (need < avail) ? need : avail;
        DStdLib::memcpy(out + written, ctx->buffer + ctx->bufPos, take);
        ctx->bufPos += (DInt32)take;
        written += take;
    }
}

DVoid DSHA3::Squeeze(Ctx* ctx, DByte* out, DInt32 outLen)
{
    if (out == NULL || outLen <= 0) return;
    SqueezeSpan(ctx, out, (DSizeT)outLen);
}

DVoid DSHA3::Final(Ctx* ctx, DByte* out, DInt32 outLen)
{
    if (out == NULL || outLen <= 0) return;
    if (ctx == NULL || ctx->rate <= 0 || ctx->rate > 168 || (ctx->rate & 7) != 0 ||
        (ctx->phase != Phase_Absorbing && ctx->phase != Phase_Squeezing))
    {
        DSecureZero(out, (DSizeT)outLen);
        return;
    }

    // 固定输出模式 (SHA3-* / Keccak*) 严禁挤压超过 digestLen 字节以防止泄漏内部容量!
    DInt32 actualLen = outLen;
    if (ctx->digestLen > 0 && actualLen > ctx->digestLen)
    {
        DSecureZero(out + ctx->digestLen, (DSizeT)(actualLen - ctx->digestLen));
        actualLen = ctx->digestLen;
    }

    SqueezeSpan(ctx, out, (DSizeT)actualLen);
    DSecureZero(ctx->state, sizeof(ctx->state));
    DSecureZero(ctx->buffer, sizeof(ctx->buffer));
    ctx->bufPos = 0;
    ctx->phase = Phase_Finalized;
}

DVoid DSHA3::Cleanup(Ctx* ctx)
{
    if (ctx != NULL)
    {
        DSecureZero(ctx, sizeof(*ctx));
        ctx->phase = Phase_Finalized;
    }
}

DBuffer DSHA3::SHA3_224(const DBuffer& in)
{
    DBuffer out(28);
    if (out.GetSize() != 28) return DBuffer();
    SHA3_224Span((const DByte*)in.GetBuf(), (DSizeT)in.GetSize(), out.GetBuf());
    return out;
}

DBuffer DSHA3::SHA3_256(const DBuffer& in)
{
    DBuffer out(32);
    if (out.GetSize() != 32) return DBuffer();
    SHA3_256Span((const DByte*)in.GetBuf(), (DSizeT)in.GetSize(), out.GetBuf());
    return out;
}

DBuffer DSHA3::SHA3_384(const DBuffer& in)
{
    DBuffer out(48);
    if (out.GetSize() != 48) return DBuffer();
    SHA3_384Span((const DByte*)in.GetBuf(), (DSizeT)in.GetSize(), out.GetBuf());
    return out;
}

DBuffer DSHA3::SHA3_512(const DBuffer& in)
{
    DBuffer out(64);
    if (out.GetSize() != 64) return DBuffer();
    SHA3_512Span((const DByte*)in.GetBuf(), (DSizeT)in.GetSize(), out.GetBuf());
    return out;
}

DBuffer DSHA3::Keccak256(const DBuffer& in)
{
    DBuffer out(32);
    if (out.GetSize() != 32) return DBuffer();
    Keccak256Span((const DByte*)in.GetBuf(), (DSizeT)in.GetSize(), out.GetBuf());
    return out;
}

DBuffer DSHA3::Keccak512(const DBuffer& in)
{
    DBuffer out(64);
    if (out.GetSize() != 64) return DBuffer();
    Keccak512Span((const DByte*)in.GetBuf(), (DSizeT)in.GetSize(), out.GetBuf());
    return out;
}

DBuffer DSHA3::SHAKE128(const DBuffer& in, DInt32 outLen)
{
    if (outLen <= 0) return DBuffer();
    DBuffer out((DUInt32)outLen);
    if (out.GetSize() != (DUInt32)outLen) return DBuffer();
    SHAKE128Span((const DByte*)in.GetBuf(), (DSizeT)in.GetSize(), out.GetBuf(), (DSizeT)outLen);
    return out;
}

DBuffer DSHA3::SHAKE256(const DBuffer& in, DInt32 outLen)
{
    if (outLen <= 0) return DBuffer();
    DBuffer out((DUInt32)outLen);
    if (out.GetSize() != (DUInt32)outLen) return DBuffer();
    SHAKE256Span((const DByte*)in.GetBuf(), (DSizeT)in.GetSize(), out.GetBuf(), (DSizeT)outLen);
    return out;
}
