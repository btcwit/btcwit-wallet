//
//  DChaCha20.cpp
//
//  RFC 8439 ChaCha20 with AVX2 / SSSE3 / NEON runtime dispatch, TryEncrypt
//  counter-overflow checking, and byte-granular streaming Ctx.
//

#include "DChaCha20.h"
#include "DCPUFeature.h"
#include "DChaChaNI.h"
#include "DChaChaNEON.h"
#include "DChaChaAVX2.h"
#include "DSecureCompare.h"
#include "Base/DByteOrder.h"
#include "Base/DStdLib.h"
#include "Base/DBuffer.h"

namespace
{

static inline DUInt32 ROL32(DUInt32 x, DInt32 n)
{
    return (x << n) | (x >> (32 - n));
}

#define QR(a, b, c, d)    \
    do                    \
    {                     \
        a += b;           \
        d ^= a;           \
        d = ROL32(d, 16); \
        c += d;           \
        b ^= c;           \
        b = ROL32(b, 12); \
        a += b;           \
        d ^= a;           \
        d = ROL32(d, 8);  \
        c += d;           \
        b ^= c;           \
        b = ROL32(b, 7);  \
    } while (0)

static DVoid ChaCha20BlockWords(const DUInt32 in[16], DUInt32 out[16])
{
    DUInt32 x[16];
    for (DInt32 i = 0; i < 16; i++)
        x[i] = in[i];

    for (DInt32 r = 0; r < 10; r++)
    {
        QR(x[0], x[4], x[8], x[12]);
        QR(x[1], x[5], x[9], x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8], x[13]);
        QR(x[3], x[4], x[9], x[14]);
    }

    for (DInt32 i = 0; i < 16; i++)
        out[i] = x[i] + in[i];
    DSecureZero(x, sizeof(x));
}

#undef QR

static DVoid InitState(DUInt32 state[16], const DByte key[32], const DByte nonce[12], DUInt32 counter)
{
    state[0] = 0x61707865u;
    state[1] = 0x3320646eu;
    state[2] = 0x79622d32u;
    state[3] = 0x6b206574u;

    for (DInt32 i = 0; i < 8; i++)
        state[4 + i] = DByteOrder::LoadLE32(key + i * 4);

    state[12] = counter;
    state[13] = DByteOrder::LoadLE32(nonce + 0);
    state[14] = DByteOrder::LoadLE32(nonce + 4);
    state[15] = DByteOrder::LoadLE32(nonce + 8);
}

static DVoid ScalarCryptCore(const DByte key[32], const DByte nonce[12], DUInt32 counter, const DByte* in, DInt32 len,
                             DByte* out)
{
    DUInt32 state[16];
    DUInt32 ks[16];
    DByte ksbytes[CHACHA20_BLOCK_SIZE];
    InitState(state, key, nonce, counter);

    DInt32 pos = 0;
    while (pos < len)
    {
        ChaCha20BlockWords(state, ks);
        for (DInt32 i = 0; i < 16; i++)
            DByteOrder::StoreLE32(ksbytes + i * 4, ks[i]);

        DInt32 take = (len - pos < CHACHA20_BLOCK_SIZE) ? (len - pos) : CHACHA20_BLOCK_SIZE;
        for (DInt32 i = 0; i < take; i++)
            out[pos + i] = (DByte)(in[pos + i] ^ ksbytes[i]);
        pos += take;
        state[12] += 1u;
    }

    DSecureZero(state, sizeof(state));
    DSecureZero(ks, sizeof(ks));
    DSecureZero(ksbytes, sizeof(ksbytes));
}

}  // namespace

// ============================================================================
// DChaCha20::Ctx Streaming Implementation
// ============================================================================

DChaCha20::Ctx::Ctx() : nextBlock(0), initialCounter(0), ksUsed(64), initialized(false)
{
    DStdLib::memset(key, 0, sizeof(key));
    DStdLib::memset(nonce, 0, sizeof(nonce));
    DStdLib::memset(ksBuf, 0, sizeof(ksBuf));
}

DChaCha20::Ctx::~Ctx()
{
    Cleanup();
}

DVoid DChaCha20::Ctx::Cleanup()
{
    DSecureZero(key, sizeof(key));
    DSecureZero(nonce, sizeof(nonce));
    DSecureZero(ksBuf, sizeof(ksBuf));
    nextBlock = 0;
    initialCounter = 0;
    ksUsed = 64;
    initialized = false;
}

DBool DChaCha20::Ctx::Init(const DByte keyIn[CHACHA20_KEY_SIZE], const DByte nonceIn[CHACHA20_NONCE_SIZE],
                           DUInt32 counter)
{
    Cleanup();
    if (keyIn == NULL || nonceIn == NULL) return false;
    DMemCopy(key, CHACHA20_KEY_SIZE, keyIn, CHACHA20_KEY_SIZE);
    DMemCopy(nonce, CHACHA20_NONCE_SIZE, nonceIn, CHACHA20_NONCE_SIZE);
    initialCounter = counter;
    nextBlock = (DUInt64)counter;
    ksUsed = 64;
    initialized = true;
    return true;
}

DBool DChaCha20::Ctx::Seek(DUInt64 byteOffset)
{
    if (!initialized) return false;
    const DUInt64 blockOffset = byteOffset / 64ULL;
    const DInt32 inBlock = (DInt32)(byteOffset % 64ULL);
    if ((DUInt64)initialCounter + blockOffset >= 0x100000000ULL) return false;

    const DUInt32 blk = initialCounter + (DUInt32)blockOffset;
    if (inBlock == 0)
    {
        DSecureZero(ksBuf, sizeof(ksBuf));
        ksUsed = 64;
        nextBlock = (DUInt64)blk;
    }
    else
    {
        Block(key, nonce, blk, ksBuf);
        DSecureZero(ksBuf, (DSizeT)inBlock);
        ksUsed = inBlock;
        nextBlock = (DUInt64)blk + 1ULL;
    }
    return true;
}

DBool DChaCha20::Ctx::Process(const DByte* in, DInt32 len, DByte* out)
{
    if (!initialized || len < 0 || (len > 0 && (in == NULL || out == NULL))) return false;
    if (len == 0) return true;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return false;

    // Pre-check 32-bit block counter budget before mutating output or state!
    const DInt32 buffered = 64 - ksUsed;
    if (len > buffered)
    {
        const DUInt64 extraBytes = (DUInt64)(len - buffered);
        const DUInt64 extraBlocks = (extraBytes + 63ULL) / 64ULL;
        if (nextBlock + extraBlocks > 0x100000000ULL) return false;
    }

    DInt32 pos = 0;
    while (ksUsed < 64 && pos < len)
    {
        out[pos] = (DByte)(in[pos] ^ ksBuf[ksUsed]);
        ksBuf[ksUsed] = 0;
        ksUsed++;
        pos++;
    }

    const DInt32 fullBlocks = (len - pos) / 64;
    if (fullBlocks > 0)
    {
        const DInt32 fullBytes = fullBlocks * 64;
        Encrypt(key, nonce, (DUInt32)nextBlock, in + pos, fullBytes, out + pos);
        nextBlock += (DUInt64)(DUInt32)fullBlocks;
        pos += fullBytes;
    }

    if (pos < len)
    {
        Block(key, nonce, (DUInt32)nextBlock, ksBuf);
        nextBlock += 1ULL;
        ksUsed = 0;
        while (pos < len)
        {
            out[pos] = (DByte)(in[pos] ^ ksBuf[ksUsed]);
            ksBuf[ksUsed] = 0;
            ksUsed++;
            pos++;
        }
    }
    return true;
}

// ============================================================================
// Block & One-Shot Encrypt / TryEncrypt / ScalarEncrypt
// ============================================================================

DVoid DChaCha20::Block(const DByte key[CHACHA20_KEY_SIZE], const DByte nonce[CHACHA20_NONCE_SIZE], DUInt32 counter,
                       DByte block[CHACHA20_BLOCK_SIZE])
{
    if (block == NULL) return;
    if (key == NULL || nonce == NULL)
    {
        DStdLib::memset(block, 0, CHACHA20_BLOCK_SIZE);
        return;
    }
    DUInt32 state[16];
    DUInt32 out[16];
    InitState(state, key, nonce, counter);
    ChaCha20BlockWords(state, out);
    for (DInt32 i = 0; i < 16; i++)
        DByteOrder::StoreLE32(block + i * 4, out[i]);
    DSecureZero(state, sizeof(state));
    DSecureZero(out, sizeof(out));
}

DVoid DChaCha20::ScalarEncrypt(const DByte key[CHACHA20_KEY_SIZE], const DByte nonce[CHACHA20_NONCE_SIZE],
                               DUInt32 counter, const DByte* in, DInt32 len, DByte* out)
{
    if (len <= 0 || in == NULL || out == NULL || key == NULL || nonce == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;
    const DUInt64 numBlocks = ((DUInt64)(DUInt32)len + 63ULL) / 64ULL;
    if ((DUInt64)counter + numBlocks > 0x100000000ULL)
    {
        DSecureZero(out, (DSizeT)len);
        return;
    }
    ScalarCryptCore(key, nonce, counter, in, len, out);
}

DBool DChaCha20::TryEncrypt(const DByte key[CHACHA20_KEY_SIZE], const DByte nonce[CHACHA20_NONCE_SIZE], DUInt32 counter,
                            const DByte* in, DInt32 len, DByte* out)
{
    if (key == NULL || nonce == NULL || len < 0 || (len > 0 && (in == NULL || out == NULL))) return false;
    if (len == 0) return true;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return false;

    const DUInt64 numBlocks = ((DUInt64)(DUInt32)len + 63ULL) / 64ULL;
    if ((DUInt64)counter + numBlocks > 0x100000000ULL)
    {
        DSecureZero(out, (DSizeT)len);
        return false;
    }

    if (len >= 512 && DCPUFeature::HasAVX2())
    {
        DChaChaAVX2::Encrypt(key, nonce, counter, in, len, out);
        return true;
    }
    if (len >= 256 && DCPUFeature::HasSSSE3())
    {
        DChaChaNI::Encrypt(key, nonce, counter, in, len, out);
        return true;
    }
    if (len >= 256 && DCPUFeature::HasARMNEON())
    {
        DChaChaNEON::Encrypt(key, nonce, counter, in, len, out);
        return true;
    }

    ScalarCryptCore(key, nonce, counter, in, len, out);
    return true;
}

DVoid DChaCha20::Encrypt(const DByte key[CHACHA20_KEY_SIZE], const DByte nonce[CHACHA20_NONCE_SIZE], DUInt32 counter,
                         const DByte* in, DInt32 len, DByte* out)
{
    if (len <= 0 || in == NULL || out == NULL || key == NULL || nonce == NULL) return;
    if (DSecureCompare::BuffersPartialOverlap(out, in, (DSizeT)len)) return;

    const DUInt64 numBlocks = ((DUInt64)(DUInt32)len + 63ULL) / 64ULL;
    if ((DUInt64)counter + numBlocks > 0x100000000ULL)
    {
        DSecureZero(out, (DSizeT)len);
        return;
    }

    TryEncrypt(key, nonce, counter, in, len, out);
}

DVoid DChaCha20::Decrypt(const DByte key[CHACHA20_KEY_SIZE], const DByte nonce[CHACHA20_NONCE_SIZE], DUInt32 counter,
                         const DByte* in, DInt32 len, DByte* out)
{
    Encrypt(key, nonce, counter, in, len, out);
}

DBuffer DChaCha20::Encrypt(const DBuffer& key, const DBuffer& nonce, DUInt32 counter, const DBuffer& in)
{
    if (key.GetSize() != CHACHA20_KEY_SIZE || nonce.GetSize() != CHACHA20_NONCE_SIZE || in.GetSize() == 0 ||
        in.GetSize() > (DUInt32)D_INT_MAX || in.GetBuf() == NULL)
    {
        return DBuffer();
    }
    const DUInt64 numBlocks = ((DUInt64)in.GetSize() + 63ULL) / 64ULL;
    if ((DUInt64)counter + numBlocks > 0x100000000ULL)
    {
        return DBuffer();
    }
    DBuffer out((DUInt32)in.GetSize(), false);
    if (out.GetSize() != in.GetSize())
    {
        return DBuffer();
    }
    if (!TryEncrypt(key.GetBuf(), nonce.GetBuf(), counter, in.GetBuf(), (DInt32)in.GetSize(), out.GetBuf()))
    {
        out.SecureWipe();
        return DBuffer();
    }
    return out;
}

DBuffer DChaCha20::Decrypt(const DBuffer& key, const DBuffer& nonce, DUInt32 counter, const DBuffer& in)
{
    return Encrypt(key, nonce, counter, in);
}
