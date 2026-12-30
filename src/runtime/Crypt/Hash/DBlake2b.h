//
//  DBlake2b.h
//
//  BLAKE2b (RFC 7693) — 64-bit cryptographic hash, MAC, and parameter-block PRF.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

#define DBLAKE2B_OUTLEN_MAX 64
#define DBLAKE2B_KEY_MAX 64
#define DBLAKE2B_BLOCK_SIZE 128
#define DBLAKE2B_SALT_SIZE 16
#define DBLAKE2B_PERSONAL_SIZE 16

class DBuffer;

class DAPI DBlake2b
{
public:
    struct Ctx
    {
        DUInt64 h[8];  // chained state
        DUInt64 t[2];  // total bytes counter (low, high)
        DUInt64 f[2];  // finalization flags
        DByte buf[DBLAKE2B_BLOCK_SIZE];
        DInt32 buflen;  // bytes in buf (0..128)
        DInt32 outlen;  // requested output length (1..64)
        DBool finalized = false;
    };

    // One-shot hash / keyed MAC (key == NULL && keyLen == 0 for unkeyed hash)
    static DBool Hash(const DByte* key, DInt32 keyLen, const DByte* input, DInt32 inputLen, DByte* out, DInt32 outLen);
    static DBool HashSpan(const DByte* key, DSizeT keyLen, const DByte* input, DSizeT inputLen, DByte* out,
                          DInt32 outLen);

    // One-shot RFC 7693 §2.5 parameterized hash (optional 16B salt and/or 16B personalization; NULL = all-zero)
    static DBool HashParams(const DByte* key, DInt32 keyLen, const DByte salt[DBLAKE2B_SALT_SIZE],
                            const DByte personal[DBLAKE2B_PERSONAL_SIZE], const DByte* input, DInt32 inputLen,
                            DByte* out, DInt32 outLen);

    // Constant-time MAC verification
    static DBool VerifyMAC(const DByte* key, DInt32 keyLen, const DByte* input, DInt32 inputLen, const DByte* expected,
                           DInt32 tagLen);

    // Streaming API
    static DBool Init(Ctx* ctx, DInt32 outLen);
    static DBool InitKey(Ctx* ctx, DInt32 outLen, const DByte* key, DInt32 keyLen);
    static DBool InitParams(Ctx* ctx, DInt32 outLen, const DByte* key, DInt32 keyLen,
                            const DByte salt[DBLAKE2B_SALT_SIZE], const DByte personal[DBLAKE2B_PERSONAL_SIZE]);
    static DVoid Update(Ctx* ctx, const DByte* input, DInt32 len);
    static DVoid UpdateSpan(Ctx* ctx, const DByte* input, DSizeT len);
    static DVoid Final(Ctx* ctx, DByte* out);
    static DVoid Cleanup(Ctx* ctx);

    // Explicit scalar compression primitive (RFC 7693 §3.2) for differential testing vs AVX2
    static DVoid CompressScalar(DUInt64 h[8], const DByte block[128], const DUInt64 t[2], const DUInt64 f[2]);

    // Modern DBuffer helpers
    static DBuffer Hash(const DBuffer& input, DInt32 outLen = 64);
    static DBuffer KeyedHash(const DBuffer& key, const DBuffer& input, DInt32 outLen = 64);
    static DBuffer MAC(const DBuffer& key, const DBuffer& input, DInt32 outLen = 64);
    static DBool VerifyMAC(const DBuffer& key, const DBuffer& input, const DBuffer& expectedTag);
};
