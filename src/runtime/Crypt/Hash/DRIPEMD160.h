//
//  DRIPEMD160.h
//
//  RIPEMD-160 (ISO/IEC 10118-3) — 160-bit hash, Bitcoin HASH160, and zero-alloc
//  HMAC-RIPEMD-160 with constant-time verification.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

#define DRIPEMD160_DIGEST_SIZE 20
#define DRIPEMD160_BLOCK_SIZE 64

class DBuffer;

class DAPI DRIPEMD160
{
public:
    struct Ctx
    {
        DUInt32 h[5];
        DUInt64 totalBits;
        DByte buf[DRIPEMD160_BLOCK_SIZE];
        DInt32 bufLen;
        DBool finalized = false;
    };

    // One-shot hash
    static DVoid Hash(const DByte* msg, DInt32 msgLen, DByte out[DRIPEMD160_DIGEST_SIZE]);
    static DVoid HashSpan(const DByte* msg, DSizeT msgLen, DByte out[DRIPEMD160_DIGEST_SIZE]);

    // Streaming API
    static DVoid Init(Ctx* ctx);
    static DVoid Update(Ctx* ctx, const DByte* data, DInt32 len);
    static DVoid UpdateSpan(Ctx* ctx, const DByte* data, DSizeT len);
    static DVoid Final(Ctx* ctx, DByte out[DRIPEMD160_DIGEST_SIZE]);
    static DVoid Cleanup(Ctx* ctx);

    // Bitcoin HASH160 = RIPEMD-160(SHA-256(msg)) — endian-clean 20-byte output
    static DVoid Hash160(const DByte* msg, DInt32 msgLen, DByte out[DRIPEMD160_DIGEST_SIZE]);
    static DVoid Hash160Span(const DByte* msg, DSizeT msgLen, DByte out[DRIPEMD160_DIGEST_SIZE]);

    // Zero-allocation HMAC-RIPEMD-160 (RFC 2104 / RFC 2286) + constant-time verification
    static DVoid HMAC(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                      DByte out[DRIPEMD160_DIGEST_SIZE]);
    static DVoid HMACSpan(const DByte* key, DSizeT keyLen, const DByte* msg, DSizeT msgLen,
                          DByte out[DRIPEMD160_DIGEST_SIZE]);
    static DBool VerifyHMAC(const DByte* key, DInt32 keyLen, const DByte* msg, DInt32 msgLen,
                            const DByte expectedTag[DRIPEMD160_DIGEST_SIZE]);

    // Modern DBuffer helpers
    static DBuffer Hash(const DBuffer& msg);
    static DBuffer Hash160(const DBuffer& msg);
    static DBuffer HMAC(const DBuffer& key, const DBuffer& msg);
    static DBool VerifyHMAC(const DBuffer& key, const DBuffer& msg, const DBuffer& expectedTag);
};
