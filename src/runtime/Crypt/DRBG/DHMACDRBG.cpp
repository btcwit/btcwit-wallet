//
//  DHMACDRBG.cpp
//
//  NIST SP 800-90A Rev. 1 §10.1.2 HMAC_DRBG with cached ipad/opad SHA midstates.
//

#include "DHMACDRBG.h"
#include "DCSPRNG.h"
#include "DDigest.h"
#include "Base/DByteOrder.h"
#include "Base/DStdLib.h"

namespace
{

// Byte-swapped SHA-256 initial state matching DDigest::sha256_block_operate convention.
static const DUInt32 kSha256IvSwapped[8] = { 0x67E6096Au, 0x85AE67BBu, 0x72F36E3Cu, 0x3AF54FA5u,
                                             0x7F520E51u, 0x8C68059Bu, 0xABD9831Fu, 0x19CDE05Bu };

static inline DBool IsValidHashType(DInt32 hashType) noexcept
{
    return hashType == DHMACDRBG::Hash_SHA256 || hashType == DHMACDRBG::Hash_SHA384 ||
           hashType == DHMACDRBG::Hash_SHA512;
}

static inline DInt32 DigestLenFor(DInt32 hashType) noexcept
{
    switch (hashType)
    {
        case DHMACDRBG::Hash_SHA256:
            return HMAC_SHA256_LEN;
        case DHMACDRBG::Hash_SHA384:
            return HMAC_SHA384_LEN;
        case DHMACDRBG::Hash_SHA512:
            return HMAC_SHA512_LEN;
        default:
            return 0;
    }
}

static inline DBool IsValidCtx(const DHMACDRBG::Ctx* ctx) noexcept
{
    if (ctx == NULL || ctx->instantiated == 0 || ctx->reseedCounter == 0) return false;
    DInt32 dlen = DigestLenFor(ctx->hashType);
    return dlen > 0 && ctx->digestLen == dlen;
}

// Recompute cached ipad and opad SHA compression midstates whenever ctx->K changes.
// Because ctx->digestLen (32 / 48 / 64) <= hash block size (64 / 128), K' is simply K zero-padded to block size.
static DVoid RefreshKeyMidstates(DHMACDRBG::Ctx* ctx) noexcept
{
    if (ctx->hashType == DHMACDRBG::Hash_SHA256)
    {
        DByte padBlk[64];
        for (DInt32 i = 0; i < 8; i++)
        {
            ctx->ipadState32[i] = kSha256IvSwapped[i];
            ctx->opadState32[i] = kSha256IvSwapped[i];
        }
        for (DInt32 i = 0; i < 32; i++)
            padBlk[i] = (DByte)(ctx->K[i] ^ 0x36u);
        for (DInt32 i = 32; i < 64; i++)
            padBlk[i] = 0x36u;
        DDigest::sha256_block_operate(padBlk, ctx->ipadState32);

        for (DInt32 i = 0; i < 32; i++)
            padBlk[i] = (DByte)(ctx->K[i] ^ 0x5Cu);
        for (DInt32 i = 32; i < 64; i++)
            padBlk[i] = 0x5Cu;
        DDigest::sha256_block_operate(padBlk, ctx->opadState32);

        DSecureZero(padBlk, sizeof(padBlk));
    }
    else
    {
        DByte padBlk[128];
        const DInt32 dlen = ctx->digestLen;

        DDigest_sha512_ctx sCtx;
        if (ctx->hashType == DHMACDRBG::Hash_SHA384)
            DDigest::new_sha384_digest(&sCtx);
        else
            DDigest::new_sha512_digest(&sCtx);
        for (DInt32 i = 0; i < dlen; i++)
            padBlk[i] = (DByte)(ctx->K[i] ^ 0x36u);
        for (DInt32 i = dlen; i < 128; i++)
            padBlk[i] = 0x36u;
        DDigest::update_sha512_digest(&sCtx, padBlk, 128);
        for (DInt32 i = 0; i < 8; i++)
            ctx->ipadState64[i] = sCtx.hash[i];

        if (ctx->hashType == DHMACDRBG::Hash_SHA384)
            DDigest::new_sha384_digest(&sCtx);
        else
            DDigest::new_sha512_digest(&sCtx);
        for (DInt32 i = 0; i < dlen; i++)
            padBlk[i] = (DByte)(ctx->K[i] ^ 0x5Cu);
        for (DInt32 i = dlen; i < 128; i++)
            padBlk[i] = 0x5Cu;
        DDigest::update_sha512_digest(&sCtx, padBlk, 128);
        for (DInt32 i = 0; i < 8; i++)
            ctx->opadState64[i] = sCtx.hash[i];

        DDigest::Cleanup(&sCtx);
        DSecureZero(padBlk, sizeof(padBlk));
    }
}

// Fast V = HMAC(K, V) using cached ipad/opad midstates (only 2 block compressions instead of 4!).
static DVoid HmacStepV(DHMACDRBG::Ctx* ctx) noexcept
{
    if (ctx->hashType == DHMACDRBG::Hash_SHA256)
    {
        // Both inner (64B ipad + 32B V = 96B = 768 bits) and outer (64B opad + 32B inner = 96B = 768 bits)
        // fit in a single 64-byte final block!
        DUInt32 st[8];
        DByte blk[64];

        for (DInt32 i = 0; i < 8; i++)
            st[i] = ctx->ipadState32[i];
        DMemCopy(blk, 32, ctx->V, 32);
        blk[32] = 0x80u;
        DMemZero(blk + 33, 23);
        DByteOrder::StoreBE64(blk + 56, 768ULL);
        DDigest::sha256_block_operate(blk, st);

        // Inner digest is (const DByte*)st; feed directly into outer single block.
        DMemCopy(blk, 32, (const DByte*)st, 32);
        // blk[32..63] already holds 0x80 || 0^23 || BE64(768)!
        for (DInt32 i = 0; i < 8; i++)
            st[i] = ctx->opadState32[i];
        DDigest::sha256_block_operate(blk, st);

        DMemCopy(ctx->V, 32, (const DByte*)st, 32);
        DSecureZero(st, sizeof(st));
        DSecureZero(blk, sizeof(blk));
    }
    else
    {
        const DInt32 dlen = ctx->digestLen;
        const DInt32 words = (ctx->hashType == DHMACDRBG::Hash_SHA384) ? 6 : 8;
        DDigest_sha512_ctx sCtx = {};

        // Inner from ipadState64 (total_bits = 1024 already compressed)
        for (DInt32 i = 0; i < 8; i++)
            sCtx.hash[i] = ctx->ipadState64[i];
        sCtx.total_bits = 1024ULL;
        sCtx.block_len = 0;
        sCtx.hash_len = words;
        DDigest::update_sha512_digest(&sCtx, ctx->V, dlen);
        DDigest::finalize_sha512_digest(&sCtx);

        DByte inner[64];
        for (DInt32 w = 0; w < words; w++)
            DByteOrder::StoreBE64(inner + w * 8, sCtx.hash[w]);

        // Outer from opadState64 (total_bits = 1024 already compressed)
        DMemZero(&sCtx, sizeof(sCtx));
        for (DInt32 i = 0; i < 8; i++)
            sCtx.hash[i] = ctx->opadState64[i];
        sCtx.total_bits = 1024ULL;
        sCtx.block_len = 0;
        sCtx.hash_len = words;
        DDigest::update_sha512_digest(&sCtx, inner, dlen);
        DDigest::finalize_sha512_digest(&sCtx);

        for (DInt32 w = 0; w < words; w++)
            DByteOrder::StoreBE64(ctx->V + w * 8, sCtx.hash[w]);

        DDigest::Cleanup(&sCtx);
        DSecureZero(inner, sizeof(inner));
    }
}

// Fast K = HMAC(K, V || sep || s1 || s2 || s3) using cached ipad/opad midstates.
static DVoid HmacUpdateKey3(DHMACDRBG::Ctx* ctx, DByte sep, const DByte* s1, DInt32 l1, const DByte* s2, DInt32 l2,
                            const DByte* s3, DInt32 l3) noexcept
{
    if (ctx->hashType == DHMACDRBG::Hash_SHA256)
    {
        DDigest_ctx innerCtx;
        DDigest::new_sha256_digest(&innerCtx);
        for (DInt32 i = 0; i < 8; i++)
            innerCtx.hash[i] = ctx->ipadState32[i];
        innerCtx.input_len = 64ULL;  // 64B ipad block already compressed

        DDigest::update_digest(&innerCtx, ctx->V, 32);
        DDigest::update_digest(&innerCtx, &sep, 1);
        if (s1 != NULL && l1 > 0) DDigest::update_digest(&innerCtx, s1, l1);
        if (s2 != NULL && l2 > 0) DDigest::update_digest(&innerCtx, s2, l2);
        if (s3 != NULL && l3 > 0) DDigest::update_digest(&innerCtx, s3, l3);
        DDigest::finalize_digest(&innerCtx);

        DUInt32 outerSt[8];
        for (DInt32 i = 0; i < 8; i++)
            outerSt[i] = ctx->opadState32[i];
        DByte blk[64];
        DMemCopy(blk, 32, (const DByte*)innerCtx.hash, 32);
        blk[32] = 0x80u;
        DMemZero(blk + 33, 23);
        DByteOrder::StoreBE64(blk + 56, 768ULL);
        DDigest::sha256_block_operate(blk, outerSt);

        DMemCopy(ctx->K, 32, (const DByte*)outerSt, 32);
        DDigest::Cleanup(&innerCtx);
        DSecureZero(outerSt, sizeof(outerSt));
        DSecureZero(blk, sizeof(blk));
    }
    else
    {
        const DInt32 dlen = ctx->digestLen;
        const DInt32 words = (ctx->hashType == DHMACDRBG::Hash_SHA384) ? 6 : 8;
        DDigest_sha512_ctx sCtx = {};

        for (DInt32 i = 0; i < 8; i++)
            sCtx.hash[i] = ctx->ipadState64[i];
        sCtx.total_bits = 1024ULL;
        sCtx.block_len = 0;
        sCtx.hash_len = words;

        DDigest::update_sha512_digest(&sCtx, ctx->V, dlen);
        DDigest::update_sha512_digest(&sCtx, &sep, 1);
        if (s1 != NULL && l1 > 0) DDigest::update_sha512_digest(&sCtx, s1, l1);
        if (s2 != NULL && l2 > 0) DDigest::update_sha512_digest(&sCtx, s2, l2);
        if (s3 != NULL && l3 > 0) DDigest::update_sha512_digest(&sCtx, s3, l3);
        DDigest::finalize_sha512_digest(&sCtx);

        DByte inner[64];
        for (DInt32 w = 0; w < words; w++)
            DByteOrder::StoreBE64(inner + w * 8, sCtx.hash[w]);

        DMemZero(&sCtx, sizeof(sCtx));
        for (DInt32 i = 0; i < 8; i++)
            sCtx.hash[i] = ctx->opadState64[i];
        sCtx.total_bits = 1024ULL;
        sCtx.block_len = 0;
        sCtx.hash_len = words;
        DDigest::update_sha512_digest(&sCtx, inner, dlen);
        DDigest::finalize_sha512_digest(&sCtx);

        for (DInt32 w = 0; w < words; w++)
            DByteOrder::StoreBE64(ctx->K + w * 8, sCtx.hash[w]);

        DDigest::Cleanup(&sCtx);
        DSecureZero(inner, sizeof(inner));
    }
    RefreshKeyMidstates(ctx);
}

// HMAC_DRBG_Update (NIST SP 800-90A §10.1.2.2) over up to 3 spans (s1 || s2 || s3).
static DVoid Update3(DHMACDRBG::Ctx* ctx, const DByte* s1, DInt32 l1, const DByte* s2, DInt32 l2, const DByte* s3,
                     DInt32 l3) noexcept
{
    if (l1 <= 0 || s1 == NULL)
    {
        s1 = NULL;
        l1 = 0;
    }
    if (l2 <= 0 || s2 == NULL)
    {
        s2 = NULL;
        l2 = 0;
    }
    if (l3 <= 0 || s3 == NULL)
    {
        s3 = NULL;
        l3 = 0;
    }
    const DBool hasData = (l1 + l2 + l3) > 0;

    HmacUpdateKey3(ctx, 0x00, s1, l1, s2, l2, s3, l3);
    HmacStepV(ctx);

    if (hasData)
    {
        HmacUpdateKey3(ctx, 0x01, s1, l1, s2, l2, s3, l3);
        HmacStepV(ctx);
    }
}

}  // namespace

DBool DHMACDRBG::InstantiateEx(Ctx* ctx, DInt32 hashType, const DByte* entropy, DInt32 entropyLen, const DByte* nonce,
                               DInt32 nonceLen, const DByte* pers, DInt32 persLen)
{
    if (ctx == NULL) return false;
    Cleanup(ctx);

    if (!IsValidHashType(hashType) || entropy == NULL || entropyLen <= 0) return false;
    if (nonceLen < 0 || (nonceLen > 0 && nonce == NULL)) return false;
    if (persLen < 0 || (persLen > 0 && pers == NULL)) return false;

    const DInt32 dlen = DigestLenFor(hashType);
    ctx->hashType = hashType;
    ctx->digestLen = dlen;

    // K = 0x00..00, V = 0x01..01 (NIST §10.1.2.3 steps 2-3)
    for (DInt32 i = 0; i < dlen; i++)
    {
        ctx->K[i] = 0x00;
        ctx->V[i] = 0x01;
    }
    RefreshKeyMidstates(ctx);

    Update3(ctx, entropy, entropyLen, nonce, nonceLen, pers, persLen);
    ctx->reseedCounter = 1;
    ctx->instantiated = 1;
    return true;
}

DBool DHMACDRBG::Instantiate(Ctx* ctx, DInt32 hashType, const DByte* seed, DInt32 seedLen)
{
    return InstantiateEx(ctx, hashType, seed, seedLen, NULL, 0, NULL, 0);
}

DBool DHMACDRBG::Instantiate(Ctx* ctx, DInt32 hashType, const DBuffer& seed)
{
    return Instantiate(ctx, hashType, seed.GetBuf(), (DInt32)seed.GetSize());
}

DBool DHMACDRBG::TryInstantiate(Ctx* ctx, DInt32 hashType, const DByte* entropy, DInt32 entropyLen, const DByte* nonce,
                                DInt32 nonceLen, const DByte* pers, DInt32 persLen)
{
    if (ctx == NULL) return false;
    Cleanup(ctx);
    if (entropy == NULL || entropyLen < HMACDRBG_MIN_ENTROPY_BYTES) return false;
    return InstantiateEx(ctx, hashType, entropy, entropyLen, nonce, nonceLen, pers, persLen);
}

DBool DHMACDRBG::TryInstantiate(Ctx* ctx, DInt32 hashType, const DBuffer& seed)
{
    if (ctx == NULL) return false;
    Cleanup(ctx);
    if (seed.GetSize() < (DUInt32)HMACDRBG_MIN_ENTROPY_BYTES) return false;
    return Instantiate(ctx, hashType, seed.GetBuf(), (DInt32)seed.GetSize());
}

DBool DHMACDRBG::InstantiateFromOS(Ctx* ctx, DInt32 hashType, const DByte* pers, DInt32 persLen)
{
    if (ctx == NULL) return false;
    Cleanup(ctx);
    if (!IsValidHashType(hashType)) return false;

    DByte osSeed[64];  // 48B entropy + 16B nonce
    if (!DCSPRNG::GetBytes(osSeed, (DInt32)sizeof(osSeed)))
    {
        DSecureZero(osSeed, sizeof(osSeed));
        return false;
    }
    DBool ok = InstantiateEx(ctx, hashType, osSeed, 48, osSeed + 48, 16, pers, persLen);
    DSecureZero(osSeed, sizeof(osSeed));
    return ok;
}

DBool DHMACDRBG::ReseedEx(Ctx* ctx, const DByte* entropy, DInt32 entropyLen, const DByte* additionalInput,
                          DInt32 addLen)
{
    if (ctx == NULL) return false;
    if (!IsValidCtx(ctx) || entropy == NULL || entropyLen <= 0 || addLen < 0 || (addLen > 0 && additionalInput == NULL))
    {
        Cleanup(ctx);
        return false;
    }

    Update3(ctx, entropy, entropyLen, additionalInput, addLen, NULL, 0);
    ctx->reseedCounter = 1;
    return true;
}

DBool DHMACDRBG::Reseed(Ctx* ctx, const DByte* seed, DInt32 seedLen)
{
    return ReseedEx(ctx, seed, seedLen, NULL, 0);
}

DBool DHMACDRBG::Reseed(Ctx* ctx, const DBuffer& seed)
{
    return ReseedEx(ctx, seed.GetBuf(), (DInt32)seed.GetSize(), NULL, 0);
}

DBool DHMACDRBG::Generate(Ctx* ctx, const DByte* additionalInput, DInt32 addLen, DByte* out, DInt32 nBytes)
{
    if (out == NULL || nBytes <= 0 || nBytes > HMACDRBG_MAX_BYTES_PER_REQUEST)
    {
        return false;
    }
    if (!IsValidCtx(ctx) || ctx->reseedCounter > HMACDRBG_RESEED_INTERVAL || addLen < 0 ||
        (addLen > 0 && additionalInput == NULL))
    {
        DSecureZero(out, (DSizeT)nBytes);
        return false;
    }

    const DInt32 dlen = ctx->digestLen;

    // Step 2: if additional_input != empty, Update(additional_input, K, V)
    if (additionalInput != NULL && addLen > 0)
    {
        Update3(ctx, additionalInput, addLen, NULL, 0, NULL, 0);
    }

    // Steps 3-5: produce nBytes of output via V = HMAC(K, V)
    DInt32 produced = 0;
    while (produced < nBytes)
    {
        HmacStepV(ctx);
        DInt32 take = (nBytes - produced < dlen) ? (nBytes - produced) : dlen;
        DMemCopy(out + produced, (DSizeT)take, ctx->V, (DSizeT)take);
        produced += take;
    }

    // Step 6: Update(additional_input, K, V)
    Update3(ctx, additionalInput, addLen, NULL, 0, NULL, 0);
    ctx->reseedCounter += 1;
    return true;
}

DBuffer DHMACDRBG::Generate(Ctx* ctx, DInt32 nBytes)
{
    if (nBytes <= 0 || nBytes > HMACDRBG_MAX_BYTES_PER_REQUEST) return DBuffer();
    DBuffer out((DUInt32)nBytes, false);
    if (out.GetSize() != (DUInt32)nBytes) return DBuffer();
    if (!Generate(ctx, NULL, 0, out.GetBuf(), nBytes))
    {
        out.SecureWipe();
        return DBuffer();
    }
    return out;
}

DBuffer DHMACDRBG::Generate(Ctx* ctx, const DBuffer& additionalInput, DInt32 nBytes)
{
    if (nBytes <= 0 || nBytes > HMACDRBG_MAX_BYTES_PER_REQUEST) return DBuffer();
    DBuffer out((DUInt32)nBytes, false);
    if (out.GetSize() != (DUInt32)nBytes) return DBuffer();
    if (!Generate(ctx, additionalInput.GetSize() > 0 ? additionalInput.GetBuf() : NULL,
                  (DInt32)additionalInput.GetSize(), out.GetBuf(), nBytes))
    {
        out.SecureWipe();
        return DBuffer();
    }
    return out;
}

DBool DHMACDRBG::GenerateLarge(Ctx* ctx, DByte* out, DSizeT totalBytes)
{
    if (out == NULL || totalBytes == 0 || totalBytes > ((DSizeT)1u << 28)) return false;
    DSizeT offset = 0;
    while (offset < totalBytes)
    {
        DSizeT rem = totalBytes - offset;
        DInt32 chunk = (rem > (DSizeT)HMACDRBG_MAX_BYTES_PER_REQUEST) ? HMACDRBG_MAX_BYTES_PER_REQUEST : (DInt32)rem;
        if (!Generate(ctx, NULL, 0, out + offset, chunk))
        {
            DSecureZero(out, totalBytes);
            return false;
        }
        offset += (DSizeT)chunk;
    }
    return true;
}

DVoid DHMACDRBG::Cleanup(Ctx* ctx)
{
    if (ctx == nullptr) return;
    DSecureZero(ctx, sizeof(*ctx));
}
