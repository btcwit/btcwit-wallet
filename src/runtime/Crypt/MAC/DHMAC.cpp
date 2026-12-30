//
//  DHMAC.cpp
//
//  HMAC (RFC 2104 / FIPS 198-1 / RFC 4231) 工业级实现：
//    - 显式平台无关字节序序列化 (DByteOrder::HostToLE32 / HostToBE32 / StoreBE64)
//    - Fail-closed 防御：拒绝 (ptr == NULL && len > 0) 或 len < 0，置 hash_id = 0xFF 并在 Final 清零
//    - 预压缩双中间态 (ipadState / opadState)：不在 Ctx 中明文保留 k_opad，Final 自动擦除 Ctx
//    - 完整支持 MD5 / SHA-1 / SHA-224 / SHA-256 / SHA-384 / SHA-512 / SHA-512/224 / SHA-512/256 / SHA3-256 / SHA3-512
//

#include "DHMAC.h"
#include "Crypt/Hash/DDigest.h"
#include "Crypt/Hash/DSHA3.h"
#include "Crypt/Hash/DSHAARM.h"
#include "Crypt/Misc/DCPUFeature.h"
#include "Crypt/Misc/DSecureCompare.h"
#include "Base/DStdLib.h"
#include "Base/DByteOrder.h"
#include "Base/DBuffer.h"

namespace
{

// FIPS 180-4 / RFC 1321 标准自然序初始向量
static const DUInt32 kMd5IV[4] = { 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u };
static const DUInt32 kSha1NaturalIV[5] = { 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u };
static const DUInt32 kSha224NaturalIV[8] = { 0xC1059ED8u, 0x367CD507u, 0x3070DD17u, 0xF70E5939u,
                                             0xFFC00B31u, 0x68581511u, 0x64F98FA7u, 0xBEFA4FA4u };
static const DUInt32 kSha256NaturalIV[8] = { 0x6A09E667u, 0xBB67AE85u, 0x3C6EF372u, 0xA54FF53Au,
                                             0x510E527Fu, 0x9B05688Cu, 0x1F83D9ABu, 0x5BE0CD19u };

static const DUInt64 kSha384IV[8] = { 0xCBBB9D5DC1059ED8ULL, 0x629A292A367CD507ULL, 0x9159015A3070DD17ULL,
                                      0x152FECD8F70E5939ULL, 0x67332667FFC00B31ULL, 0x8EB44A8768581511ULL,
                                      0xDB0C2E0D64F98FA7ULL, 0x47B5481DBEFA4FA4ULL };
static const DUInt64 kSha512IV[8] = { 0x6A09E667F3BCC908ULL, 0xBB67AE8584CAA73BULL, 0x3C6EF372FE94F82BULL,
                                      0xA54FF53A5F1D36F1ULL, 0x510E527FADE682D1ULL, 0x9B05688C2B3E6C1FULL,
                                      0x1F83D9ABFB41BD6BULL, 0x5BE0CD19137E2179ULL };
static const DUInt64 kSha512_224IV[8] = { 0x8C3D37C819544DA2ULL, 0x73E1996689DCD4D6ULL, 0x1DFAB7AE32FF9C82ULL,
                                          0x679DD514582F9FCFULL, 0x0F6D2B697BD44DA8ULL, 0x77E36F7304C48942ULL,
                                          0x3F9D85A86A1D36C8ULL, 0x1112E6AD91D692A1ULL };
static const DUInt64 kSha512_256IV[8] = { 0x22312194FC2BF72CULL, 0x9F555FA3C84C64C2ULL, 0x2393B86B6F53B151ULL,
                                          0x963877195940EABDULL, 0x96283EE2A88EFFE3ULL, 0xBE5E1E2553863992ULL,
                                          0x2B0199FC2C85B8AAULL, 0x0EB72DDC81C52CA2ULL };

static const DUInt64 kSha512RoundK[80] = {
    0x428A2F98D728AE22ULL, 0x7137449123EF65CDULL, 0xB5C0FBCFEC4D3B2FULL, 0xE9B5DBA58189DBBCULL, 0x3956C25BF348B538ULL,
    0x59F111F1B605D019ULL, 0x923F82A4AF194F9BULL, 0xAB1C5ED5DA6D8118ULL, 0xD807AA98A3030242ULL, 0x12835B0145706FBEULL,
    0x243185BE4EE4B28CULL, 0x550C7DC3D5FFB4E2ULL, 0x72BE5D74F27B896FULL, 0x80DEB1FE3B1696B1ULL, 0x9BDC06A725C71235ULL,
    0xC19BF174CF692694ULL, 0xE49B69C19EF14AD2ULL, 0xEFBE4786384F25E3ULL, 0x0FC19DC68B8CD5B5ULL, 0x240CA1CC77AC9C65ULL,
    0x2DE92C6F592B0275ULL, 0x4A7484AA6EA6E483ULL, 0x5CB0A9DCBD41FBD4ULL, 0x76F988DA831153B5ULL, 0x983E5152EE66DFABULL,
    0xA831C66D2DB43210ULL, 0xB00327C898FB213FULL, 0xBF597FC7BEEF0EE4ULL, 0xC6E00BF33DA88FC2ULL, 0xD5A79147930AA725ULL,
    0x06CA6351E003826FULL, 0x142929670A0E6E70ULL, 0x27B70A8546D22FFCULL, 0x2E1B21385C26C926ULL, 0x4D2C6DFC5AC42AEDULL,
    0x53380D139D95B3DFULL, 0x650A73548BAF63DEULL, 0x766A0ABB3C77B2A8ULL, 0x81C2C92E47EDAEE6ULL, 0x92722C851482353BULL,
    0xA2BFE8A14CF10364ULL, 0xA81A664BBC423001ULL, 0xC24B8B70D0F89791ULL, 0xC76C51A30654BE30ULL, 0xD192E819D6EF5218ULL,
    0xD69906245565A910ULL, 0xF40E35855771202AULL, 0x106AA07032BBD1B8ULL, 0x19A4C116B8D2D0C8ULL, 0x1E376C085141AB53ULL,
    0x2748774CDF8EEB99ULL, 0x34B0BCB5E19B48A8ULL, 0x391C0CB3C5C95A63ULL, 0x4ED8AA4AE3418ACBULL, 0x5B9CCA4F7763E373ULL,
    0x682E6FF3D6B2B8A3ULL, 0x748F82EE5DEFB2FCULL, 0x78A5636F43172F60ULL, 0x84C87814A1F0AB72ULL, 0x8CC702081A6439ECULL,
    0x90BEFFFA23631E28ULL, 0xA4506CEBDE82BDE9ULL, 0xBEF9A3F7B2C67915ULL, 0xC67178F2E372532BULL, 0xCA273ECEEA26619CULL,
    0xD186B8C721C0C207ULL, 0xEADA7DD6CDE0EB1EULL, 0xF57D4F7FEE6ED178ULL, 0x06F067AA72176FBAULL, 0x0A637DC5A2C898A6ULL,
    0x113F9804BEF90DAEULL, 0x1B710B35131C471BULL, 0x28DB77F523047D84ULL, 0x32CAAB7B40C72493ULL, 0x3C9EBE0A15C9BEBCULL,
    0x431D67C49C100D4CULL, 0x4CC5D4BECB3E42B6ULL, 0x597F299CFC657E2AULL, 0x5FCB6FAB3AD6FAECULL, 0x6C44198C4A475817ULL
};

static D_FORCE_INLINE DUInt64 Rotr64(DUInt64 x, DInt32 n) noexcept
{
    return (x >> n) | (x << (64 - n));
}

// 128B SHA-512 块压缩 (硬件 ARMv8.2-SHA512 加速 + 标量回退; 不在每块末尾执行逐字节 volatile 清零, 由外层统一清理)
static DVoid Sha512CompressBlocks(const DByte* blocks, DSizeT numBlocks, DUInt64 state[8]) noexcept
{
    if (numBlocks == 0) return;
    if (DCPUFeature::HasARMSHA512())
    {
        DSHAARM::SHA512_Blocks(blocks, numBlocks, state);
        return;
    }

    DUInt64 W[80];
    for (DSizeT blk = 0; blk < numBlocks; blk++, blocks += SHA512_BLOCK_SIZE)
    {
        for (DInt32 t = 0; t < 16; t++)
            W[t] = DByteOrder::LoadBE64(blocks + t * 8);
        for (DInt32 t = 16; t < 80; t++)
        {
            const DUInt64 s0 = Rotr64(W[t - 15], 1) ^ Rotr64(W[t - 15], 8) ^ (W[t - 15] >> 7);
            const DUInt64 s1 = Rotr64(W[t - 2], 19) ^ Rotr64(W[t - 2], 61) ^ (W[t - 2] >> 6);
            W[t] = s1 + W[t - 7] + s0 + W[t - 16];
        }

        DUInt64 a = state[0], b = state[1], c = state[2], d = state[3];
        DUInt64 e = state[4], f = state[5], g = state[6], h = state[7];

        for (DInt32 t = 0; t < 80; t++)
        {
            const DUInt64 S1 = Rotr64(e, 14) ^ Rotr64(e, 18) ^ Rotr64(e, 41);
            const DUInt64 ch = (e & f) ^ (~e & g);
            const DUInt64 temp1 = h + S1 + ch + kSha512RoundK[t] + W[t];
            const DUInt64 S0 = Rotr64(a, 28) ^ Rotr64(a, 34) ^ Rotr64(a, 39);
            const DUInt64 maj = (a & b) ^ (a & c) ^ (b & c);
            const DUInt64 temp2 = S0 + maj;

            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        state[0] += a;
        state[1] += b;
        state[2] += c;
        state[3] += d;
        state[4] += e;
        state[5] += f;
        state[6] += g;
        state[7] += h;
    }
    DSecureZero(W, sizeof(W));
}

// 32-bit 变体元信息与单块压缩分发
static DBool GetInfo32(DByte hashId, DInt32* outBytes, DInt32* stateWords, DUInt32 initState[8]) noexcept
{
    for (DInt32 i = 0; i < 8; i++)
        initState[i] = 0;
    if (hashId == DHMAC::Hash_MD5)
    {
        *outBytes = HMAC_MD5_LEN;
        *stateWords = 4;
        for (DInt32 i = 0; i < 4; i++)
            initState[i] = kMd5IV[i];  // MD5: host-endian words
        return true;
    }
    if (hashId == DHMAC::Hash_SHA1)
    {
        *outBytes = HMAC_SHA1_LEN;
        *stateWords = 5;
        // DDigest::sha1_block_operate / DSHANI / DSHAARM 约定 hash[i] 存放 HostToBE32(natural_word)
        for (DInt32 i = 0; i < 5; i++)
            initState[i] = DByteOrder::HostToBE32(kSha1NaturalIV[i]);
        return true;
    }
    if (hashId == DHMAC::Hash_SHA224)
    {
        *outBytes = HMAC_SHA224_LEN;
        *stateWords = 8;
        for (DInt32 i = 0; i < 8; i++)
            initState[i] = DByteOrder::HostToBE32(kSha224NaturalIV[i]);
        return true;
    }
    if (hashId == DHMAC::Hash_SHA256)
    {
        *outBytes = HMAC_SHA256_LEN;
        *stateWords = 8;
        for (DInt32 i = 0; i < 8; i++)
            initState[i] = DByteOrder::HostToBE32(kSha256NaturalIV[i]);
        return true;
    }
    return false;
}

static inline DVoid CompressBlock32(DByte hashId, const DByte block[HMAC_BLOCK_SIZE], DUInt32 state[8])
{
    if (hashId == DHMAC::Hash_MD5)
    {
        DDigest::md5_block_operate(block, state);
    }
    else if (hashId == DHMAC::Hash_SHA1)
    {
        DDigest::sha1_block_operate(block, state);
    }
    else
    {
        // SHA-224 与 SHA-256 共享完全一致的 64 轮压缩函数 (自动走 SHA-NI / ARMv8-SHA256)
        DDigest::sha256_block_operate(block, state);
    }
}

// 平台字节序无关的 32-bit 摘要序列化:
//   - MD5: host word -> StoreLE32 (等价写入 HostToLE32)
//   - SHA-1 / SHA-224 / SHA-256: DDigest 内部字为 HostToBE32(word), 先 BEToHost32 还原自然字再 StoreBE32 写出
static inline DVoid SerializeDigest32(DByte hashId, const DUInt32 state[8], DByte* out, DInt32 outBytes) noexcept
{
    const DInt32 outWords = outBytes / 4;
    if (hashId == DHMAC::Hash_MD5)
    {
        for (DInt32 i = 0; i < outWords; i++)
            DByteOrder::StoreLE32(out + i * 4, state[i]);
    }
    else
    {
        for (DInt32 i = 0; i < outWords; i++)
        {
            const DUInt32 naturalWord = DByteOrder::BEToHost32(state[i]);
            DByteOrder::StoreBE32(out + i * 4, naturalWord);
        }
    }
}

static DVoid HashOneShot32(DByte hashId, const DByte* data, DInt32 len, DByte* out, DInt32 outBytes)
{
    DUInt32 state[8];
    DInt32 dummyOut = 0, dummyWords = 0;
    GetInfo32(hashId, &dummyOut, &dummyWords, state);

    const DUInt64 bitlen = (DUInt64)len * 8ULL;
    while (len >= HMAC_BLOCK_SIZE)
    {
        CompressBlock32(hashId, data, state);
        data += HMAC_BLOCK_SIZE;
        len -= HMAC_BLOCK_SIZE;
    }

    DByte blk[HMAC_BLOCK_SIZE] = { 0 };
    if (len > 0) DStdLib::memcpy(blk, data, (DSizeT)len);
    blk[len] = 0x80u;

    if (len >= 56)
    {
        CompressBlock32(hashId, blk, state);
        DStdLib::memset(blk, 0, HMAC_BLOCK_SIZE);
    }

    if (hashId == DHMAC::Hash_MD5)
        DByteOrder::StoreLE64(blk + 56, bitlen);
    else
        DByteOrder::StoreBE64(blk + 56, bitlen);

    CompressBlock32(hashId, blk, state);
    SerializeDigest32(hashId, state, out, outBytes);

    DSecureZero(state, sizeof(state));
    DSecureZero(blk, sizeof(blk));
}

// 在 DHMAC_ctx32.k_opad[0..31] 中存取预压缩的 opadState[8]
static inline DVoid StoreOpadState32(DByte slot[HMAC_BLOCK_SIZE], const DUInt32 opadState[8]) noexcept
{
    for (DInt32 i = 0; i < 8; i++)
        DByteOrder::StoreLE32(slot + i * 4, opadState[i]);
    DStdLib::memset(slot + 32, 0, HMAC_BLOCK_SIZE - 32);
}

static inline DVoid LoadOpadState32(const DByte slot[HMAC_BLOCK_SIZE], DUInt32 opadState[8]) noexcept
{
    for (DInt32 i = 0; i < 8; i++)
        opadState[i] = DByteOrder::LoadLE32(slot + i * 4);
}

// 64-bit 变体元信息与摘要序列化
static DBool GetInfo64(DByte hashId, DInt32* outBytes, DUInt64 initState[8]) noexcept
{
    const DUInt64* src = NULL;
    if (hashId == DHMAC::Hash_SHA384)
    {
        *outBytes = HMAC_SHA384_LEN;
        src = kSha384IV;
    }
    else if (hashId == DHMAC::Hash_SHA512)
    {
        *outBytes = HMAC_SHA512_LEN;
        src = kSha512IV;
    }
    else if (hashId == DHMAC::Hash_SHA512_224)
    {
        *outBytes = HMAC_SHA512_224_LEN;
        src = kSha512_224IV;
    }
    else if (hashId == DHMAC::Hash_SHA512_256)
    {
        *outBytes = HMAC_SHA512_256_LEN;
        src = kSha512_256IV;
    }
    else
    {
        return false;
    }
    for (DInt32 i = 0; i < 8; i++)
        initState[i] = src[i];
    return true;
}

static inline DVoid SerializeDigest64(const DUInt64 state[8], DByte* out, DInt32 outBytes) noexcept
{
    const DInt32 fullWords = outBytes / 8;
    for (DInt32 w = 0; w < fullWords; w++)
        DByteOrder::StoreBE64(out + w * 8, state[w]);
    if ((outBytes & 7) == 4)
    {
        DByteOrder::StoreBE32(out + fullWords * 8, (DUInt32)(state[fullWords] >> 32));
    }
}

static DVoid HashOneShot64(DByte hashId, const DByte* data, DInt32 len, DByte* out, DInt32 outBytes)
{
    DUInt64 state[8];
    DInt32 dummyOut = 0;
    GetInfo64(hashId, &dummyOut, state);

    const DUInt64 bitlen = (DUInt64)len * 8ULL;
    if (len >= HMAC_BLOCK_SIZE_512)
    {
        const DSizeT nBlocks = (DSizeT)(len / HMAC_BLOCK_SIZE_512);
        Sha512CompressBlocks(data, nBlocks, state);
        const DInt32 consumed = (DInt32)(nBlocks * HMAC_BLOCK_SIZE_512);
        data += consumed;
        len -= consumed;
    }

    DByte blk[HMAC_BLOCK_SIZE_512] = { 0 };
    if (len > 0) DStdLib::memcpy(blk, data, (DSizeT)len);
    blk[len] = 0x80u;

    if (len >= SHA512_INPUT_BLOCK_SIZE)
    {
        Sha512CompressBlocks(blk, 1, state);
        DStdLib::memset(blk, 0, HMAC_BLOCK_SIZE_512);
    }

    DByteOrder::StoreBE64(blk + 112, 0ULL);
    DByteOrder::StoreBE64(blk + 120, bitlen);
    Sha512CompressBlocks(blk, 1, state);

    SerializeDigest64(state, out, outBytes);
    DSecureZero(state, sizeof(state));
    DSecureZero(blk, sizeof(blk));
}

static inline DVoid StoreOpadState64(DByte slot[HMAC_BLOCK_SIZE_512], const DUInt64 opadState[8]) noexcept
{
    for (DInt32 i = 0; i < 8; i++)
        DByteOrder::StoreLE64(slot + i * 8, opadState[i]);
    DStdLib::memset(slot + 64, 0, HMAC_BLOCK_SIZE_512 - 64);
}

static inline DVoid LoadOpadState64(const DByte slot[HMAC_BLOCK_SIZE_512], DUInt64 opadState[8]) noexcept
{
    for (DInt32 i = 0; i < 8; i++)
        opadState[i] = DByteOrder::LoadLE64(slot + i * 8);
}

// HMAC-SHA3 (FIPS 198-1 + FIPS 202: rateBytes = 136 for SHA3-256, 72 for SHA3-512)
static DVoid HmacSha3Core(DInt32 sha3Type, DInt32 rateBytes, DInt32 outLen, const DByte* key, DInt32 keyLen,
                          const DByte* msg, DInt32 msgLen, DByte* out)
{
    if (out == NULL) return;
    if (keyLen < 0 || (key == NULL && keyLen > 0) || msgLen < 0 || (msg == NULL && msgLen > 0))
    {
        DSecureZero(out, (DSizeT)outLen);
        return;
    }

    DByte kpad[144] = { 0 };  // max SHA3 rate = 144
    if (keyLen > rateBytes)
    {
        DSHA3::Ctx kctx;
        DSHA3::Init(&kctx, sha3Type);
        DSHA3::Update(&kctx, key, keyLen);
        DSHA3::Final(&kctx, kpad, outLen);
    }
    else if (keyLen > 0)
    {
        DStdLib::memcpy(kpad, key, (DSizeT)keyLen);
    }

    DByte ipad[144];
    DByte opad[144];
    for (DInt32 i = 0; i < rateBytes; i++)
    {
        ipad[i] = (DByte)(kpad[i] ^ 0x36u);
        opad[i] = (DByte)(kpad[i] ^ 0x5Cu);
    }

    DByte innerDigest[64];
    {
        DSHA3::Ctx inner;
        DSHA3::Init(&inner, sha3Type);
        DSHA3::Update(&inner, ipad, rateBytes);
        if (msgLen > 0) DSHA3::Update(&inner, msg, msgLen);
        DSHA3::Final(&inner, innerDigest, outLen);
    }
    {
        DSHA3::Ctx outer;
        DSHA3::Init(&outer, sha3Type);
        DSHA3::Update(&outer, opad, rateBytes);
        DSHA3::Update(&outer, innerDigest, outLen);
        DSHA3::Final(&outer, out, outLen);
    }

    DSecureZero(kpad, sizeof(kpad));
    DSecureZero(ipad, sizeof(ipad));
    DSecureZero(opad, sizeof(opad));
    DSecureZero(innerDigest, sizeof(innerDigest));
}

}  // namespace

// ============================================================================
// Dual-Midstate 32-bit & 64-bit Fast Path
// ============================================================================

DBool DHMAC::InitMidstate32(Midstate32* mid, DByte hashId, const DByte* key, DInt32 keyLen)
{
    if (mid == NULL) return false;
    DInt32 outBytes = 0, stateWords = 0;
    DUInt32 iv[8];
    if (!GetInfo32(hashId, &outBytes, &stateWords, iv) || keyLen < 0 || (key == NULL && keyLen > 0))
    {
        DSecureZero(mid, sizeof(Midstate32));
        mid->hashId = Hash_Invalid;
        return false;
    }

    DByte K[HMAC_BLOCK_SIZE] = { 0 };
    if (keyLen > HMAC_BLOCK_SIZE)
    {
        HashOneShot32(hashId, key, keyLen, K, outBytes);
    }
    else if (keyLen > 0)
    {
        DStdLib::memcpy(K, key, (DSizeT)keyLen);
    }

    DByte padBlock[HMAC_BLOCK_SIZE];
    for (DInt32 i = 0; i < 8; i++)
    {
        mid->ipadState[i] = iv[i];
        mid->opadState[i] = iv[i];
    }

    for (DInt32 i = 0; i < HMAC_BLOCK_SIZE; i++)
        padBlock[i] = (DByte)(K[i] ^ 0x36u);
    CompressBlock32(hashId, padBlock, mid->ipadState);

    for (DInt32 i = 0; i < HMAC_BLOCK_SIZE; i++)
        padBlock[i] = (DByte)(K[i] ^ 0x5Cu);
    CompressBlock32(hashId, padBlock, mid->opadState);

    mid->hashId = hashId;
    mid->outLen = (DByte)outBytes;

    DSecureZero(K, sizeof(K));
    DSecureZero(padBlock, sizeof(padBlock));
    return true;
}

DBool DHMAC::InitFromMidstate32(DHMAC_ctx32* ctx, const Midstate32* mid)
{
    if (ctx == NULL) return false;
    if (mid == NULL || mid->hashId == Hash_Invalid)
    {
        DSecureZero(ctx, sizeof(DHMAC_ctx32));
        ctx->hash_id = Hash_Invalid;
        return false;
    }
    StoreOpadState32(ctx->k_opad, mid->opadState);
    for (DInt32 i = 0; i < 8; i++)
        ctx->inner_hash[i] = mid->ipadState[i];
    DStdLib::memset(ctx->inner_block, 0, HMAC_BLOCK_SIZE);
    ctx->inner_block_len = 0;
    ctx->inner_total_bits = (DUInt64)HMAC_BLOCK_SIZE * 8ULL;
    ctx->hash_id = mid->hashId;
    return true;
}

DVoid DHMAC::PRFShortFromMidstate32(const Midstate32* mid, const DByte* msg, DInt32 msgLen, DByte* out)
{
    if (out == NULL || mid == NULL || mid->hashId == Hash_Invalid) return;
    if (msgLen < 0 || msgLen > 55 || (msg == NULL && msgLen > 0))
    {
        DSecureZero(out, (DSizeT)mid->outLen);
        return;
    }

    const DInt32 outBytes = (DInt32)mid->outLen;
    if (outBytes <= 0 || outBytes > HMAC_SHA256_LEN) return;
    DUInt32 state[8];
    DByte blk[HMAC_BLOCK_SIZE];

    // Inner single-block compression: ipadState + pad(msg)
    for (DInt32 i = 0; i < 8; i++)
        state[i] = mid->ipadState[i];
    if (msgLen > 0) DStdLib::memcpy(blk, msg, (DSizeT)msgLen);
    blk[msgLen] = 0x80u;
    DStdLib::memset(blk + msgLen + 1, 0, (DSizeT)(55 - msgLen));
    const DUInt64 innerBits = (DUInt64)(HMAC_BLOCK_SIZE + msgLen) * 8ULL;
    if (mid->hashId == Hash_MD5)
        DByteOrder::StoreLE64(blk + 56, innerBits);
    else
        DByteOrder::StoreBE64(blk + 56, innerBits);
    CompressBlock32(mid->hashId, blk, state);

    // Outer single-block compression: opadState + pad(innerDigest)
    SerializeDigest32(mid->hashId, state, blk, outBytes);
    blk[outBytes] = 0x80u;
    DStdLib::memset(blk + outBytes + 1, 0, (DSizeT)(55 - outBytes));
    const DUInt64 outerBits = (DUInt64)(HMAC_BLOCK_SIZE + outBytes) * 8ULL;
    if (mid->hashId == Hash_MD5)
        DByteOrder::StoreLE64(blk + 56, outerBits);
    else
        DByteOrder::StoreBE64(blk + 56, outerBits);

    for (DInt32 i = 0; i < 8; i++)
        state[i] = mid->opadState[i];
    CompressBlock32(mid->hashId, blk, state);
    SerializeDigest32(mid->hashId, state, out, outBytes);
}

DVoid DHMAC::CleanupMidstate32(Midstate32* mid)
{
    if (mid == NULL) return;
    DSecureZero(mid, sizeof(Midstate32));
    mid->hashId = Hash_Invalid;
}

DBool DHMAC::InitMidstate64(Midstate64* mid, DByte hashId, const DByte* key, DInt32 keyLen)
{
    if (mid == NULL) return false;
    DInt32 outBytes = 0;
    DUInt64 iv[8];
    if (!GetInfo64(hashId, &outBytes, iv) || keyLen < 0 || (key == NULL && keyLen > 0))
    {
        DSecureZero(mid, sizeof(Midstate64));
        mid->hashId = Hash_Invalid;
        return false;
    }

    DByte K[HMAC_BLOCK_SIZE_512] = { 0 };
    if (keyLen > HMAC_BLOCK_SIZE_512)
    {
        HashOneShot64(hashId, key, keyLen, K, outBytes);
    }
    else if (keyLen > 0)
    {
        DStdLib::memcpy(K, key, (DSizeT)keyLen);
    }

    DByte padBlock[HMAC_BLOCK_SIZE_512];
    for (DInt32 i = 0; i < 8; i++)
    {
        mid->ipadState[i] = iv[i];
        mid->opadState[i] = iv[i];
    }

    for (DInt32 i = 0; i < HMAC_BLOCK_SIZE_512; i++)
        padBlock[i] = (DByte)(K[i] ^ 0x36u);
    Sha512CompressBlocks(padBlock, 1, mid->ipadState);

    for (DInt32 i = 0; i < HMAC_BLOCK_SIZE_512; i++)
        padBlock[i] = (DByte)(K[i] ^ 0x5Cu);
    Sha512CompressBlocks(padBlock, 1, mid->opadState);

    mid->hashId = hashId;
    mid->outLen = (DByte)outBytes;

    DSecureZero(K, sizeof(K));
    DSecureZero(padBlock, sizeof(padBlock));
    return true;
}

DBool DHMAC::InitFromMidstate64(DHMAC_ctx64* ctx, const Midstate64* mid)
{
    if (ctx == NULL) return false;
    if (mid == NULL || mid->hashId == Hash_Invalid)
    {
        DSecureZero(ctx, sizeof(DHMAC_ctx64));
        ctx->hash_id = Hash_Invalid;
        return false;
    }
    StoreOpadState64(ctx->k_opad, mid->opadState);
    for (DInt32 i = 0; i < 8; i++)
        ctx->inner_hash[i] = mid->ipadState[i];
    DStdLib::memset(ctx->inner_block, 0, HMAC_BLOCK_SIZE_512);
    ctx->inner_block_len = 0;
    ctx->inner_total_bits = (DUInt64)HMAC_BLOCK_SIZE_512 * 8ULL;
    ctx->hash_id = mid->hashId;
    return true;
}

DVoid DHMAC::PRFShortFromMidstate64(const Midstate64* mid, const DByte* msg, DInt32 msgLen, DByte* out)
{
    if (out == NULL || mid == NULL || mid->hashId == Hash_Invalid) return;
    if (msgLen < 0 || msgLen > 111 || (msg == NULL && msgLen > 0))
    {
        DSecureZero(out, (DSizeT)mid->outLen);
        return;
    }

    const DInt32 outBytes = (DInt32)mid->outLen;
    if (outBytes <= 0 || outBytes > HMAC_SHA512_LEN) return;
    DUInt64 state[8];
    DByte blk[HMAC_BLOCK_SIZE_512];

    for (DInt32 i = 0; i < 8; i++)
        state[i] = mid->ipadState[i];
    if (msgLen > 0) DStdLib::memcpy(blk, msg, (DSizeT)msgLen);
    blk[msgLen] = 0x80u;
    DStdLib::memset(blk + msgLen + 1, 0, (DSizeT)(119 - msgLen));
    DByteOrder::StoreBE64(blk + 120, (DUInt64)(HMAC_BLOCK_SIZE_512 + msgLen) * 8ULL);
    Sha512CompressBlocks(blk, 1, state);

    SerializeDigest64(state, blk, outBytes);
    blk[outBytes] = 0x80u;
    DStdLib::memset(blk + outBytes + 1, 0, (DSizeT)(119 - outBytes));
    DByteOrder::StoreBE64(blk + 120, (DUInt64)(HMAC_BLOCK_SIZE_512 + outBytes) * 8ULL);

    for (DInt32 i = 0; i < 8; i++)
        state[i] = mid->opadState[i];
    Sha512CompressBlocks(blk, 1, state);
    SerializeDigest64(state, out, outBytes);
}

DVoid DHMAC::CleanupMidstate64(Midstate64* mid)
{
    if (mid == NULL) return;
    DSecureZero(mid, sizeof(Midstate64));
    mid->hashId = Hash_Invalid;
}

// ============================================================================
// Streaming 32-bit API
// ============================================================================

static DVoid SetupCtx32(DHMAC_ctx32* ctx, DByte hashId, const DByte* key, DInt32 keyLen)
{
    if (ctx == NULL) return;
    DHMAC::Midstate32 mid;
    if (!DHMAC::InitMidstate32(&mid, hashId, key, keyLen))
    {
        DSecureZero(ctx, sizeof(DHMAC_ctx32));
        ctx->hash_id = DHMAC::Hash_Invalid;
        return;
    }
    DHMAC::InitFromMidstate32(ctx, &mid);
    DHMAC::CleanupMidstate32(&mid);
}

DVoid DHMAC::HMAC_MD5_Init(DHMAC_ctx32* ctx, const DByte* key, DInt32 keyLen)
{
    SetupCtx32(ctx, Hash_MD5, key, keyLen);
}

DVoid DHMAC::HMAC_SHA1_Init(DHMAC_ctx32* ctx, const DByte* key, DInt32 keyLen)
{
    SetupCtx32(ctx, Hash_SHA1, key, keyLen);
}

DVoid DHMAC::HMAC_SHA224_Init(DHMAC_ctx32* ctx, const DByte* key, DInt32 keyLen)
{
    SetupCtx32(ctx, Hash_SHA224, key, keyLen);
}

DVoid DHMAC::HMAC_SHA256_Init(DHMAC_ctx32* ctx, const DByte* key, DInt32 keyLen)
{
    SetupCtx32(ctx, Hash_SHA256, key, keyLen);
}

DVoid DHMAC::HMAC_Update32(DHMAC_ctx32* ctx, const DByte* msg, DInt32 msgLen)
{
    if (ctx == NULL || ctx->hash_id == Hash_Invalid) return;
    if (msgLen < 0 || (msg == NULL && msgLen > 0))
    {
        ctx->hash_id = Hash_Invalid;
        return;
    }
    if (msgLen == 0) return;
    if (ctx->inner_block_len < 0 || ctx->inner_block_len >= HMAC_BLOCK_SIZE) ctx->inner_block_len = 0;
    ctx->inner_total_bits += (DUInt64)msgLen * 8ULL;

    if (ctx->inner_block_len > 0)
    {
        const DInt32 need = HMAC_BLOCK_SIZE - ctx->inner_block_len;
        const DInt32 take = (msgLen < need) ? msgLen : need;
        DStdLib::memcpy(ctx->inner_block + ctx->inner_block_len, msg, (DSizeT)take);
        ctx->inner_block_len += take;
        msg += take;
        msgLen -= take;
        if (ctx->inner_block_len == HMAC_BLOCK_SIZE)
        {
            CompressBlock32(ctx->hash_id, ctx->inner_block, ctx->inner_hash);
            ctx->inner_block_len = 0;
        }
    }

    while (msgLen >= HMAC_BLOCK_SIZE)
    {
        CompressBlock32(ctx->hash_id, msg, ctx->inner_hash);
        msg += HMAC_BLOCK_SIZE;
        msgLen -= HMAC_BLOCK_SIZE;
    }

    if (msgLen > 0)
    {
        DStdLib::memcpy(ctx->inner_block, msg, (DSizeT)msgLen);
        ctx->inner_block_len = msgLen;
    }
}

static DVoid FinalizeCtx32(DHMAC_ctx32* ctx, DByte expectedHashId, DByte* out, DInt32 outLen)
{
    if (out == NULL || outLen <= 0) return;
    if (ctx == NULL)
    {
        DSecureZero(out, (DSizeT)outLen);
        return;
    }
    if (ctx->hash_id != expectedHashId)
    {
        DSecureZero(out, (DSizeT)outLen);
        DSecureZero(ctx, sizeof(DHMAC_ctx32));
        ctx->hash_id = DHMAC::Hash_Invalid;
        return;
    }
    if (ctx->inner_block_len < 0 || ctx->inner_block_len >= HMAC_BLOCK_SIZE) ctx->inner_block_len = 0;

    DByte* blk = ctx->inner_block;
    blk[ctx->inner_block_len++] = 0x80u;
    if (ctx->inner_block_len > 56)
    {
        DStdLib::memset(blk + ctx->inner_block_len, 0, (DSizeT)(HMAC_BLOCK_SIZE - ctx->inner_block_len));
        CompressBlock32(ctx->hash_id, blk, ctx->inner_hash);
        ctx->inner_block_len = 0;
    }
    DStdLib::memset(blk + ctx->inner_block_len, 0, (DSizeT)(56 - ctx->inner_block_len));

    if (ctx->hash_id == DHMAC::Hash_MD5)
        DByteOrder::StoreLE64(blk + 56, ctx->inner_total_bits);
    else
        DByteOrder::StoreBE64(blk + 56, ctx->inner_total_bits);
    CompressBlock32(ctx->hash_id, blk, ctx->inner_hash);

    DByte outerBlk[HMAC_BLOCK_SIZE] = { 0 };
    SerializeDigest32(ctx->hash_id, ctx->inner_hash, outerBlk, outLen);
    outerBlk[outLen] = 0x80u;
    const DUInt64 outerBits = (DUInt64)(HMAC_BLOCK_SIZE + outLen) * 8ULL;
    if (ctx->hash_id == DHMAC::Hash_MD5)
        DByteOrder::StoreLE64(outerBlk + 56, outerBits);
    else
        DByteOrder::StoreBE64(outerBlk + 56, outerBits);

    DUInt32 opadState[8];
    LoadOpadState32(ctx->k_opad, opadState);
    CompressBlock32(ctx->hash_id, outerBlk, opadState);
    SerializeDigest32(ctx->hash_id, opadState, out, outLen);

    DSecureZero(outerBlk, sizeof(outerBlk));
    DSecureZero(opadState, sizeof(opadState));
    DSecureZero(ctx, sizeof(DHMAC_ctx32));
}

DVoid DHMAC::HMAC_MD5_Final(DHMAC_ctx32* ctx, DByte out[HMAC_MD5_LEN])
{
    FinalizeCtx32(ctx, Hash_MD5, out, HMAC_MD5_LEN);
}

DVoid DHMAC::HMAC_SHA1_Final(DHMAC_ctx32* ctx, DByte out[HMAC_SHA1_LEN])
{
    FinalizeCtx32(ctx, Hash_SHA1, out, HMAC_SHA1_LEN);
}

DVoid DHMAC::HMAC_SHA224_Final(DHMAC_ctx32* ctx, DByte out[HMAC_SHA224_LEN])
{
    FinalizeCtx32(ctx, Hash_SHA224, out, HMAC_SHA224_LEN);
}

DVoid DHMAC::HMAC_SHA256_Final(DHMAC_ctx32* ctx, DByte out[HMAC_SHA256_LEN])
{
    FinalizeCtx32(ctx, Hash_SHA256, out, HMAC_SHA256_LEN);
}

DVoid DHMAC::Cleanup(DHMAC_ctx32* ctx)
{
    if (ctx == NULL) return;
    DSecureZero(ctx, sizeof(DHMAC_ctx32));
}

// ============================================================================
// Streaming 64-bit API (原地直接压缩 128B 块，彻底消除 208B 临时拷贝)
// ============================================================================

static DVoid SetupCtx64(DHMAC_ctx64* ctx, DByte hashId, const DByte* key, DInt32 keyLen)
{
    if (ctx == NULL) return;
    DHMAC::Midstate64 mid;
    if (!DHMAC::InitMidstate64(&mid, hashId, key, keyLen))
    {
        DSecureZero(ctx, sizeof(DHMAC_ctx64));
        ctx->hash_id = DHMAC::Hash_Invalid;
        return;
    }
    DHMAC::InitFromMidstate64(ctx, &mid);
    DHMAC::CleanupMidstate64(&mid);
}

DVoid DHMAC::HMAC_SHA384_Init(DHMAC_ctx64* ctx, const DByte* key, DInt32 keyLen)
{
    SetupCtx64(ctx, Hash_SHA384, key, keyLen);
}

DVoid DHMAC::HMAC_SHA512_Init(DHMAC_ctx64* ctx, const DByte* key, DInt32 keyLen)
{
    SetupCtx64(ctx, Hash_SHA512, key, keyLen);
}

DVoid DHMAC::HMAC_SHA512_224_Init(DHMAC_ctx64* ctx, const DByte* key, DInt32 keyLen)
{
    SetupCtx64(ctx, Hash_SHA512_224, key, keyLen);
}

DVoid DHMAC::HMAC_SHA512_256_Init(DHMAC_ctx64* ctx, const DByte* key, DInt32 keyLen)
{
    SetupCtx64(ctx, Hash_SHA512_256, key, keyLen);
}

DVoid DHMAC::HMAC_Update64(DHMAC_ctx64* ctx, const DByte* msg, DInt32 msgLen)
{
    if (ctx == NULL || ctx->hash_id == Hash_Invalid) return;
    if (msgLen < 0 || (msg == NULL && msgLen > 0))
    {
        ctx->hash_id = Hash_Invalid;
        return;
    }
    if (msgLen == 0) return;
    if (ctx->inner_block_len < 0 || ctx->inner_block_len >= HMAC_BLOCK_SIZE_512) ctx->inner_block_len = 0;
    ctx->inner_total_bits += (DUInt64)msgLen * 8ULL;

    if (ctx->inner_block_len > 0)
    {
        const DInt32 need = HMAC_BLOCK_SIZE_512 - ctx->inner_block_len;
        const DInt32 take = (msgLen < need) ? msgLen : need;
        DStdLib::memcpy(ctx->inner_block + ctx->inner_block_len, msg, (DSizeT)take);
        ctx->inner_block_len += take;
        msg += take;
        msgLen -= take;
        if (ctx->inner_block_len == HMAC_BLOCK_SIZE_512)
        {
            Sha512CompressBlocks(ctx->inner_block, 1, ctx->inner_hash);
            ctx->inner_block_len = 0;
        }
    }

    if (msgLen >= HMAC_BLOCK_SIZE_512)
    {
        const DSizeT nBlocks = (DSizeT)(msgLen / HMAC_BLOCK_SIZE_512);
        Sha512CompressBlocks(msg, nBlocks, ctx->inner_hash);
        const DInt32 consumed = (DInt32)(nBlocks * HMAC_BLOCK_SIZE_512);
        msg += consumed;
        msgLen -= consumed;
    }

    if (msgLen > 0)
    {
        DStdLib::memcpy(ctx->inner_block, msg, (DSizeT)msgLen);
        ctx->inner_block_len = msgLen;
    }
}

static DVoid FinalizeCtx64(DHMAC_ctx64* ctx, DByte expectedHashId, DByte* out, DInt32 outLen)
{
    if (out == NULL || outLen <= 0) return;
    if (ctx == NULL)
    {
        DSecureZero(out, (DSizeT)outLen);
        return;
    }
    if (ctx->hash_id != expectedHashId)
    {
        DSecureZero(out, (DSizeT)outLen);
        DSecureZero(ctx, sizeof(DHMAC_ctx64));
        ctx->hash_id = DHMAC::Hash_Invalid;
        return;
    }
    if (ctx->inner_block_len < 0 || ctx->inner_block_len >= HMAC_BLOCK_SIZE_512) ctx->inner_block_len = 0;

    DByte* blk = ctx->inner_block;
    blk[ctx->inner_block_len++] = 0x80u;
    if (ctx->inner_block_len > SHA512_INPUT_BLOCK_SIZE)
    {
        DStdLib::memset(blk + ctx->inner_block_len, 0, (DSizeT)(HMAC_BLOCK_SIZE_512 - ctx->inner_block_len));
        Sha512CompressBlocks(blk, 1, ctx->inner_hash);
        ctx->inner_block_len = 0;
    }
    DStdLib::memset(blk + ctx->inner_block_len, 0, (DSizeT)(120 - ctx->inner_block_len));
    DByteOrder::StoreBE64(blk + 120, ctx->inner_total_bits);
    Sha512CompressBlocks(blk, 1, ctx->inner_hash);

    DByte outerBlk[HMAC_BLOCK_SIZE_512] = { 0 };
    SerializeDigest64(ctx->inner_hash, outerBlk, outLen);
    outerBlk[outLen] = 0x80u;
    DByteOrder::StoreBE64(outerBlk + 120, (DUInt64)(HMAC_BLOCK_SIZE_512 + outLen) * 8ULL);

    DUInt64 opadState[8];
    LoadOpadState64(ctx->k_opad, opadState);
    Sha512CompressBlocks(outerBlk, 1, opadState);
    SerializeDigest64(opadState, out, outLen);

    DSecureZero(outerBlk, sizeof(outerBlk));
    DSecureZero(opadState, sizeof(opadState));
    DSecureZero(ctx, sizeof(DHMAC_ctx64));
}

DVoid DHMAC::HMAC_SHA384_Final(DHMAC_ctx64* ctx, DByte out[HMAC_SHA384_LEN])
{
    FinalizeCtx64(ctx, Hash_SHA384, out, HMAC_SHA384_LEN);
}

DVoid DHMAC::HMAC_SHA512_Final(DHMAC_ctx64* ctx, DByte out[HMAC_SHA512_LEN])
{
    FinalizeCtx64(ctx, Hash_SHA512, out, HMAC_SHA512_LEN);
}

DVoid DHMAC::HMAC_SHA512_224_Final(DHMAC_ctx64* ctx, DByte out[HMAC_SHA512_224_LEN])
{
    FinalizeCtx64(ctx, Hash_SHA512_224, out, HMAC_SHA512_224_LEN);
}

DVoid DHMAC::HMAC_SHA512_256_Final(DHMAC_ctx64* ctx, DByte out[HMAC_SHA512_256_LEN])
{
    FinalizeCtx64(ctx, Hash_SHA512_256, out, HMAC_SHA512_256_LEN);
}

DVoid DHMAC::Cleanup(DHMAC_ctx64* ctx)
{
    if (ctx == NULL) return;
    DSecureZero(ctx, sizeof(DHMAC_ctx64));
}

// ============================================================================
// One-shot Wrappers
// ============================================================================

DVoid DHMAC::HMAC_MD5(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen, DByte out[HMAC_MD5_LEN])
{
    if (out == NULL) return;
    Scope32 s;
    HMAC_MD5_Init(&s.ctx, key, keyLen);
    HMAC_Update32(&s.ctx, msg, msgLen);
    HMAC_MD5_Final(&s.ctx, out);
}

DVoid DHMAC::HMAC_SHA1(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen, DByte out[HMAC_SHA1_LEN])
{
    if (out == NULL) return;
    Scope32 s;
    HMAC_SHA1_Init(&s.ctx, key, keyLen);
    HMAC_Update32(&s.ctx, msg, msgLen);
    HMAC_SHA1_Final(&s.ctx, out);
}

DVoid DHMAC::HMAC_SHA224(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen, DByte out[HMAC_SHA224_LEN])
{
    if (out == NULL) return;
    Scope32 s;
    HMAC_SHA224_Init(&s.ctx, key, keyLen);
    HMAC_Update32(&s.ctx, msg, msgLen);
    HMAC_SHA224_Final(&s.ctx, out);
}

DVoid DHMAC::HMAC_SHA256(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen, DByte out[HMAC_SHA256_LEN])
{
    if (out == NULL) return;
    Scope32 s;
    HMAC_SHA256_Init(&s.ctx, key, keyLen);
    HMAC_Update32(&s.ctx, msg, msgLen);
    HMAC_SHA256_Final(&s.ctx, out);
}

DVoid DHMAC::HMAC_SHA384(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen, DByte out[HMAC_SHA384_LEN])
{
    if (out == NULL) return;
    Scope64 s;
    HMAC_SHA384_Init(&s.ctx, key, keyLen);
    HMAC_Update64(&s.ctx, msg, msgLen);
    HMAC_SHA384_Final(&s.ctx, out);
}

DVoid DHMAC::HMAC_SHA512(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen, DByte out[HMAC_SHA512_LEN])
{
    if (out == NULL) return;
    Scope64 s;
    HMAC_SHA512_Init(&s.ctx, key, keyLen);
    HMAC_Update64(&s.ctx, msg, msgLen);
    HMAC_SHA512_Final(&s.ctx, out);
}

DVoid DHMAC::HMAC_SHA512_224(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                             DByte out[HMAC_SHA512_224_LEN])
{
    if (out == NULL) return;
    Scope64 s;
    HMAC_SHA512_224_Init(&s.ctx, key, keyLen);
    HMAC_Update64(&s.ctx, msg, msgLen);
    HMAC_SHA512_224_Final(&s.ctx, out);
}

DVoid DHMAC::HMAC_SHA512_256(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                             DByte out[HMAC_SHA512_256_LEN])
{
    if (out == NULL) return;
    Scope64 s;
    HMAC_SHA512_256_Init(&s.ctx, key, keyLen);
    HMAC_Update64(&s.ctx, msg, msgLen);
    HMAC_SHA512_256_Final(&s.ctx, out);
}

DVoid DHMAC::HMAC_SHA3_256(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                           DByte out[HMAC_SHA3_256_LEN])
{
    HmacSha3Core(DSHA3::Type_SHA3_256, HMAC_SHA3_256_BLOCK, HMAC_SHA3_256_LEN, key, keyLen, msg, msgLen, out);
}

DVoid DHMAC::HMAC_SHA3_512(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                           DByte out[HMAC_SHA3_512_LEN])
{
    HmacSha3Core(DSHA3::Type_SHA3_512, HMAC_SHA3_512_BLOCK, HMAC_SHA3_512_LEN, key, keyLen, msg, msgLen, out);
}

// ============================================================================
// Constant-Time Verification
// ============================================================================

template <DInt32 TagLen, DInt32 BlockLen>
static DBool VerifyImpl(DVoid (*fn)(const DByte*, DInt32, const DByte*, DInt32, DByte*), const DByte* key,
                        DInt32 keyLen, const DByte* msg, DInt32 msgLen, const DByte* tag)
{
    if (tag == NULL || keyLen < 0 || (key == NULL && keyLen > 0) || msgLen < 0 || (msg == NULL && msgLen > 0) ||
        msgLen > D_INT_MAX - BlockLen)
    {
        return false;
    }
    DByte expected[TagLen];
    fn(key, keyLen, msg, msgLen, expected);
    const DBool ok = DSecureCompare::Equal(expected, tag, TagLen);
    DSecureZero(expected, sizeof(expected));
    return ok;
}

DBool DHMAC::Verify_MD5(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen, const DByte tag[HMAC_MD5_LEN])
{
    return VerifyImpl<HMAC_MD5_LEN, HMAC_BLOCK_SIZE>(&HMAC_MD5, key, keyLen, msg, msgLen, tag);
}

DBool DHMAC::Verify_SHA1(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                         const DByte tag[HMAC_SHA1_LEN])
{
    return VerifyImpl<HMAC_SHA1_LEN, HMAC_BLOCK_SIZE>(&HMAC_SHA1, key, keyLen, msg, msgLen, tag);
}

DBool DHMAC::Verify_SHA224(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                           const DByte tag[HMAC_SHA224_LEN])
{
    return VerifyImpl<HMAC_SHA224_LEN, HMAC_BLOCK_SIZE>(&HMAC_SHA224, key, keyLen, msg, msgLen, tag);
}

DBool DHMAC::Verify_SHA256(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                           const DByte tag[HMAC_SHA256_LEN])
{
    return VerifyImpl<HMAC_SHA256_LEN, HMAC_BLOCK_SIZE>(&HMAC_SHA256, key, keyLen, msg, msgLen, tag);
}

DBool DHMAC::Verify_SHA384(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                           const DByte tag[HMAC_SHA384_LEN])
{
    return VerifyImpl<HMAC_SHA384_LEN, HMAC_BLOCK_SIZE_512>(&HMAC_SHA384, key, keyLen, msg, msgLen, tag);
}

DBool DHMAC::Verify_SHA512(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                           const DByte tag[HMAC_SHA512_LEN])
{
    return VerifyImpl<HMAC_SHA512_LEN, HMAC_BLOCK_SIZE_512>(&HMAC_SHA512, key, keyLen, msg, msgLen, tag);
}

DBool DHMAC::Verify_SHA512_224(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                               const DByte tag[HMAC_SHA512_224_LEN])
{
    return VerifyImpl<HMAC_SHA512_224_LEN, HMAC_BLOCK_SIZE_512>(&HMAC_SHA512_224, key, keyLen, msg, msgLen, tag);
}

DBool DHMAC::Verify_SHA512_256(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                               const DByte tag[HMAC_SHA512_256_LEN])
{
    return VerifyImpl<HMAC_SHA512_256_LEN, HMAC_BLOCK_SIZE_512>(&HMAC_SHA512_256, key, keyLen, msg, msgLen, tag);
}

DBool DHMAC::Verify_SHA3_256(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                             const DByte tag[HMAC_SHA3_256_LEN])
{
    return VerifyImpl<HMAC_SHA3_256_LEN, HMAC_SHA3_256_BLOCK>(&HMAC_SHA3_256, key, keyLen, msg, msgLen, tag);
}

DBool DHMAC::Verify_SHA3_512(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                             const DByte tag[HMAC_SHA3_512_LEN])
{
    return VerifyImpl<HMAC_SHA3_512_LEN, HMAC_SHA3_512_BLOCK>(&HMAC_SHA3_512, key, keyLen, msg, msgLen, tag);
}

// ============================================================================
// Modern DBuffer Overloads
// ============================================================================

template <DInt32 TagLen>
static DBuffer ComputeBufferImpl(DVoid (*fn)(const DByte*, DInt32, const DByte*, DInt32, DByte*), const DBuffer& key,
                                 const DBuffer& msg)
{
    DBuffer out(TagLen);
    if (out.GetSize() != TagLen) return DBuffer();
    fn((const DByte*)key.GetBuf(), (DInt32)key.GetSize(), (const DByte*)msg.GetBuf(), (DInt32)msg.GetSize(),
       out.GetBuf());
    return out;
}

template <DInt32 TagLen>
static DBool VerifyBufferImpl(DBool (*fn)(const DByte*, DInt32, const DByte*, DInt32, const DByte*), const DBuffer& key,
                              const DBuffer& msg, const DBuffer& tag)
{
    if (tag.GetSize() != TagLen) return false;
    return fn((const DByte*)key.GetBuf(), (DInt32)key.GetSize(), (const DByte*)msg.GetBuf(), (DInt32)msg.GetSize(),
              (const DByte*)tag.GetBuf());
}

DBuffer DHMAC::HMAC_MD5(const DBuffer& key, const DBuffer& msg)
{
    return ComputeBufferImpl<HMAC_MD5_LEN>(&HMAC_MD5, key, msg);
}

DBuffer DHMAC::HMAC_SHA1(const DBuffer& key, const DBuffer& msg)
{
    return ComputeBufferImpl<HMAC_SHA1_LEN>(&HMAC_SHA1, key, msg);
}

DBuffer DHMAC::HMAC_SHA224(const DBuffer& key, const DBuffer& msg)
{
    return ComputeBufferImpl<HMAC_SHA224_LEN>(&HMAC_SHA224, key, msg);
}

DBuffer DHMAC::HMAC_SHA256(const DBuffer& key, const DBuffer& msg)
{
    return ComputeBufferImpl<HMAC_SHA256_LEN>(&HMAC_SHA256, key, msg);
}

DBuffer DHMAC::HMAC_SHA384(const DBuffer& key, const DBuffer& msg)
{
    return ComputeBufferImpl<HMAC_SHA384_LEN>(&HMAC_SHA384, key, msg);
}

DBuffer DHMAC::HMAC_SHA512(const DBuffer& key, const DBuffer& msg)
{
    return ComputeBufferImpl<HMAC_SHA512_LEN>(&HMAC_SHA512, key, msg);
}

DBuffer DHMAC::HMAC_SHA512_224(const DBuffer& key, const DBuffer& msg)
{
    return ComputeBufferImpl<HMAC_SHA512_224_LEN>(&HMAC_SHA512_224, key, msg);
}

DBuffer DHMAC::HMAC_SHA512_256(const DBuffer& key, const DBuffer& msg)
{
    return ComputeBufferImpl<HMAC_SHA512_256_LEN>(&HMAC_SHA512_256, key, msg);
}

DBuffer DHMAC::HMAC_SHA3_256(const DBuffer& key, const DBuffer& msg)
{
    return ComputeBufferImpl<HMAC_SHA3_256_LEN>(&HMAC_SHA3_256, key, msg);
}

DBuffer DHMAC::HMAC_SHA3_512(const DBuffer& key, const DBuffer& msg)
{
    return ComputeBufferImpl<HMAC_SHA3_512_LEN>(&HMAC_SHA3_512, key, msg);
}

DBool DHMAC::Verify_MD5(const DBuffer& key, const DBuffer& msg, const DBuffer& tag)
{
    return VerifyBufferImpl<HMAC_MD5_LEN>(&Verify_MD5, key, msg, tag);
}

DBool DHMAC::Verify_SHA1(const DBuffer& key, const DBuffer& msg, const DBuffer& tag)
{
    return VerifyBufferImpl<HMAC_SHA1_LEN>(&Verify_SHA1, key, msg, tag);
}

DBool DHMAC::Verify_SHA224(const DBuffer& key, const DBuffer& msg, const DBuffer& tag)
{
    return VerifyBufferImpl<HMAC_SHA224_LEN>(&Verify_SHA224, key, msg, tag);
}

DBool DHMAC::Verify_SHA256(const DBuffer& key, const DBuffer& msg, const DBuffer& tag)
{
    return VerifyBufferImpl<HMAC_SHA256_LEN>(&Verify_SHA256, key, msg, tag);
}

DBool DHMAC::Verify_SHA384(const DBuffer& key, const DBuffer& msg, const DBuffer& tag)
{
    return VerifyBufferImpl<HMAC_SHA384_LEN>(&Verify_SHA384, key, msg, tag);
}

DBool DHMAC::Verify_SHA512(const DBuffer& key, const DBuffer& msg, const DBuffer& tag)
{
    return VerifyBufferImpl<HMAC_SHA512_LEN>(&Verify_SHA512, key, msg, tag);
}

DBool DHMAC::Verify_SHA512_224(const DBuffer& key, const DBuffer& msg, const DBuffer& tag)
{
    return VerifyBufferImpl<HMAC_SHA512_224_LEN>(&Verify_SHA512_224, key, msg, tag);
}

DBool DHMAC::Verify_SHA512_256(const DBuffer& key, const DBuffer& msg, const DBuffer& tag)
{
    return VerifyBufferImpl<HMAC_SHA512_256_LEN>(&Verify_SHA512_256, key, msg, tag);
}

DBool DHMAC::Verify_SHA3_256(const DBuffer& key, const DBuffer& msg, const DBuffer& tag)
{
    return VerifyBufferImpl<HMAC_SHA3_256_LEN>(&Verify_SHA3_256, key, msg, tag);
}

DBool DHMAC::Verify_SHA3_512(const DBuffer& key, const DBuffer& msg, const DBuffer& tag)
{
    return VerifyBufferImpl<HMAC_SHA3_512_LEN>(&Verify_SHA3_512, key, msg, tag);
}
