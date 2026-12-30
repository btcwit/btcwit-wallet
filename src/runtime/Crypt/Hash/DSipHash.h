//
//  DSipHash.h
//
//  SipHash — Aumasson + Bernstein 2012 "SipHash: a fast short-input PRF"
//  https://www.aumasson.jp/siphash/siphash.pdf
//
//  Keyed PRF designed for hash-table seed (HashMap DoS-resistance) and short-message MACs.
//    - Key: 16 bytes
//    - Output: 8 bytes (SipHash-c-d) or 16 bytes (SipHash-c-d-128)
//    - SipHash-2-4: recommended default (c=2 compression rounds, d=4 finalization rounds)
//    - SipHash-1-3: fast hash-table variant (c=1, d=3)
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

class DBuffer;

#define SIPHASH_KEY_SIZE 16
#define SIPHASH_OUT_SIZE 8
#define SIPHASH128_OUT_SIZE 16

class DAPI DSipHash
{
public:
    // ---- One-shot 64-bit PRF (returns 0 on invalid arguments) ----
    static DUInt64 SipHash24(const DByte key[SIPHASH_KEY_SIZE], const DByte* msg, DInt32 msgLen);
    static DUInt64 SipHash24Span(const DByte key[SIPHASH_KEY_SIZE], const DByte* msg, DSizeT msgLen);

    static DUInt64 SipHash13(const DByte key[SIPHASH_KEY_SIZE], const DByte* msg, DInt32 msgLen);
    static DUInt64 SipHash13Span(const DByte key[SIPHASH_KEY_SIZE], const DByte* msg, DSizeT msgLen);

    // ---- One-shot 128-bit PRF (zeros out[] on invalid arguments) ----
    static DVoid SipHash24_128(const DByte key[SIPHASH_KEY_SIZE], const DByte* msg, DInt32 msgLen,
                               DByte out[SIPHASH128_OUT_SIZE]);
    static DVoid SipHash24_128Span(const DByte key[SIPHASH_KEY_SIZE], const DByte* msg, DSizeT msgLen,
                                   DByte out[SIPHASH128_OUT_SIZE]);

    static DVoid SipHash13_128(const DByte key[SIPHASH_KEY_SIZE], const DByte* msg, DInt32 msgLen,
                               DByte out[SIPHASH128_OUT_SIZE]);
    static DVoid SipHash13_128Span(const DByte key[SIPHASH_KEY_SIZE], const DByte* msg, DSizeT msgLen,
                                   DByte out[SIPHASH128_OUT_SIZE]);

    // Generic SipHash-c-d: outBytes must be 8 or 16.
    static DVoid Compute(DInt32 cRounds, DInt32 dRounds, const DByte key[SIPHASH_KEY_SIZE], const DByte* msg,
                         DInt32 msgLen, DByte* out, DInt32 outBytes);
    static DVoid ComputeSpan(DInt32 cRounds, DInt32 dRounds, const DByte key[SIPHASH_KEY_SIZE], const DByte* msg,
                             DSizeT msgLen, DByte* out, DInt32 outBytes);

    // ---- Constant-time MAC verification ----
    static DBool Verify24(const DByte key[SIPHASH_KEY_SIZE], const DByte* msg, DInt32 msgLen, DUInt64 expectedTag);
    static DBool Verify24(const DByte key[SIPHASH_KEY_SIZE], const DByte* msg, DInt32 msgLen,
                          const DByte tag[SIPHASH_OUT_SIZE]);
    static DBool Verify24_128(const DByte key[SIPHASH_KEY_SIZE], const DByte* msg, DInt32 msgLen,
                              const DByte tag[SIPHASH128_OUT_SIZE]);

    // ---- Streaming API ----
    struct Ctx
    {
        DUInt64 v0;
        DUInt64 v1;
        DUInt64 v2;
        DUInt64 v3;
        DSizeT totalLen;
        DInt32 cRounds;
        DInt32 dRounds;
        DByte buf[8];
        DInt32 bufLen;
        DBool is128;
        DBool valid;
        DBool finalized;
    };

    static DVoid Init(Ctx* ctx, const DByte key[SIPHASH_KEY_SIZE], DInt32 cRounds = 2, DInt32 dRounds = 4,
                      DBool is128 = false);
    static DVoid Init24(Ctx* ctx, const DByte key[SIPHASH_KEY_SIZE]);
    static DVoid Init13(Ctx* ctx, const DByte key[SIPHASH_KEY_SIZE]);
    static DVoid Init24_128(Ctx* ctx, const DByte key[SIPHASH_KEY_SIZE]);
    static DVoid Init13_128(Ctx* ctx, const DByte key[SIPHASH_KEY_SIZE]);
    static DVoid Update(Ctx* ctx, const DByte* data, DInt32 len);
    static DVoid UpdateSpan(Ctx* ctx, const DByte* data, DSizeT len);
    static DUInt64 Final64(Ctx* ctx);
    static DVoid Final128(Ctx* ctx, DByte out[SIPHASH128_OUT_SIZE]);
    static DVoid Cleanup(Ctx* ctx);

    // ---- Modern DBuffer helpers ----
    static DUInt64 SipHash24(const DBuffer& key, const DBuffer& msg);
    static DUInt64 SipHash13(const DBuffer& key, const DBuffer& msg);
    static DBuffer SipHash24_128(const DBuffer& key, const DBuffer& msg);
    static DBuffer SipHash13_128(const DBuffer& key, const DBuffer& msg);
    static DBool Verify24(const DBuffer& key, const DBuffer& msg, DUInt64 expectedTag);
    static DBool Verify24(const DBuffer& key, const DBuffer& msg, const DBuffer& tag);
    static DBool Verify24_128(const DBuffer& key, const DBuffer& msg, const DBuffer& tag);
};
