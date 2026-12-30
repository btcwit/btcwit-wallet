//
//  DDigest.h
//
//  Created by BTCWit Contributors on 20/05/2018 for Dream.
//  Copyright 2018. All rights reserved.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

#define DIGEST_BLOCK_SIZE 64
#define INPUT_BLOCK_SIZE 56  // 64 - 8(len) = 56

typedef struct tagDDigest_ctx
{
    DUInt32 hash[8];  // 最大 8 个 32-bit word (SHA-256/224); MD5 用前 4, SHA-1 用前 5, SHA-224 输出前 7
    DInt32 hash_len;
    DUInt64 input_len;

    DVoid (*block_operate)(const DByte* input, DUInt32 hash[]);
    DVoid (*block_finalize)(DByte* block, DUInt64 length);

    // Temporary storage
    DByte block[DIGEST_BLOCK_SIZE];
    DInt32 block_len;
    DBool finalized = false;
} DDigest_ctx;

#define MD5_BLOCK_SIZE 64
#define MD5_INPUT_BLOCK_SIZE 56
#define MD5_RESULT_SIZE 4  // 128 bits
#define MD5_BYTE_SIZE 16

#define SHA1_BLOCK_SIZE 64
#define SHA1_INPUT_BLOCK_SIZE 56
#define SHA1_RESULT_SIZE 5  // 160 bits
#define SHA1_BYTE_SIZE 20

#define SHA224_BLOCK_SIZE 64
#define SHA224_INPUT_BLOCK_SIZE 56
#define SHA224_RESULT_SIZE 7  // 224 bits
#define SHA224_BYTE_SIZE 28

#define SHA256_BLOCK_SIZE 64
#define SHA256_INPUT_BLOCK_SIZE 56
#define SHA256_RESULT_SIZE 8  // 256 bits
#define SHA256_BYTE_SIZE 32

// SHA-384 / SHA-512 / SHA-512/256 / SHA-512/224 (FIPS 180-4).
#define SHA512_BLOCK_SIZE 128
#define SHA512_INPUT_BLOCK_SIZE 112  // 128 - 16(len) = 112, 128-bit length field
#define SHA512_RESULT_SIZE 8         // 8 个 DUInt64 = 64 字节
#define SHA512_BYTE_SIZE (SHA512_RESULT_SIZE * 8)
#define SHA384_RESULT_SIZE 6  // 6 个 DUInt64 = 48 字节
#define SHA384_BYTE_SIZE (SHA384_RESULT_SIZE * 8)

#define SHA512_256_RESULT_SIZE 4
#define SHA512_256_BYTE_SIZE 32
#define SHA512_224_RESULT_SIZE 4
#define SHA512_224_BYTE_SIZE 28

// SHA-512 family streaming ctx (FIPS 180-4 §6.4).
typedef struct tagDDigest_sha512_ctx
{
    DUInt64 hash[SHA512_RESULT_SIZE];  // 8 个 64-bit word (host-endian numeric values)
    DUInt64 total_bits;                // low 64 bits of 128-bit message bit count
    DByte block[SHA512_BLOCK_SIZE];    // 128-byte buffer
    DInt32 block_len;                  // pending bytes in buffer
    DInt32 hash_len;                   // active output words (8=512, 6=384, 4=512/256 & 512/224)
    DUInt64 total_bits_hi = 0;         // high 64 bits of 128-bit FIPS 180-4 bit count
    DBool finalized = false;           // idempotent double-finalize protection
    DInt32 digest_bytes = 0;           // exact output byte length (64 / 48 / 32 / 28)
} DDigest_sha512_ctx;

class DBuffer;

class DAPI DDigest
{
public:
    // Full buffer checksums & hashes (const-correct inputs, 100% call-compatible with DByte*)
    static DUInt32 GetChecksum(const DByte* pBuf, DInt32 nLen);
    static DUInt32 GetCRC32(const DByte* pBuf, DInt32 nLen, DUInt32 initCRC);
    static DUInt32 GetCRC32C(const DByte* pBuf, DInt32 nLen, DUInt32 initCRC);
    static DUInt32 GetAdler32(const DByte* pBuf, DInt32 nLen, DUInt32 initAdler32);

    static DVoid md5_hash(const DByte* input, DInt32 len, DUInt32 hash[MD5_RESULT_SIZE]);
    static DVoid sha1_hash(const DByte* input, DInt32 len, DUInt32 hash[SHA1_RESULT_SIZE]);
    static DVoid sha224_hash(const DByte* input, DInt32 len, DByte hashOut[SHA224_BYTE_SIZE]);
    static DVoid sha256_hash(const DByte* input, DInt32 len, DUInt32 hash[SHA256_RESULT_SIZE]);
    static DVoid sha512_hash(const DByte* input, DInt32 len, DUInt64 hash[SHA512_RESULT_SIZE]);
    static DVoid sha384_hash(const DByte* input, DInt32 len, DUInt64 hash[SHA384_RESULT_SIZE]);
    static DVoid sha512_256_hash(const DByte* input, DInt32 len, DByte hashOut[SHA512_256_BYTE_SIZE]);
    static DVoid sha512_224_hash(const DByte* input, DInt32 len, DByte hashOut[SHA512_224_BYTE_SIZE]);

    // 64-bit Span overloads (support >= 2 GiB buffers; standard byte-array outputs + word overloads)
    static DVoid MD5Span(const DByte* input, DSizeT len, DByte hashOut[MD5_BYTE_SIZE]);
    static DVoid MD5Span(const DByte* input, DSizeT len, DUInt32 hash[MD5_RESULT_SIZE]);
    static DVoid SHA1Span(const DByte* input, DSizeT len, DByte hashOut[SHA1_BYTE_SIZE]);
    static DVoid SHA1Span(const DByte* input, DSizeT len, DUInt32 hash[SHA1_RESULT_SIZE]);
    static DVoid SHA224Span(const DByte* input, DSizeT len, DByte hashOut[SHA224_BYTE_SIZE]);
    static DVoid SHA256Span(const DByte* input, DSizeT len, DByte hashOut[SHA256_BYTE_SIZE]);
    static DVoid SHA256Span(const DByte* input, DSizeT len, DUInt32 hash[SHA256_RESULT_SIZE]);
    static DVoid SHA384Span(const DByte* input, DSizeT len, DByte hashOut[SHA384_BYTE_SIZE]);
    static DVoid SHA384Span(const DByte* input, DSizeT len, DUInt64 hash[SHA384_RESULT_SIZE]);
    static DVoid SHA512Span(const DByte* input, DSizeT len, DByte hashOut[SHA512_BYTE_SIZE]);
    static DVoid SHA512Span(const DByte* input, DSizeT len, DUInt64 hash[SHA512_RESULT_SIZE]);
    static DVoid SHA512_256Span(const DByte* input, DSizeT len, DByte hashOut[SHA512_256_BYTE_SIZE]);
    static DVoid SHA512_224Span(const DByte* input, DSizeT len, DByte hashOut[SHA512_224_BYTE_SIZE]);

    // Full buffer hash template
    static DInt32 digest_hash(const DByte* input, DInt32 len, DUInt32* hash,
                              DVoid (*block_operate)(const DByte* input, DUInt32 hash[]),
                              DVoid (*block_finalize)(DByte* block, DUInt64 length));

public:
    // Block compression primitives (auto-dispatching HW when available)
    static DVoid md5_block_operate(const DByte* block, DUInt32 hash[MD5_RESULT_SIZE]);        // 64->16 bytes
    static DVoid sha1_block_operate(const DByte* block, DUInt32 hash[SHA1_RESULT_SIZE]);      // 64->20 bytes
    static DVoid sha256_block_operate(const DByte* block, DUInt32 hash[SHA256_RESULT_SIZE]);  // 64->32 bytes

    // Explicit scalar reference block compressors (for differential testing against SHA-NI / ARMv8 Crypto)
    static DVoid ScalarSHA1Block(const DByte block[64], DUInt32 hash[SHA1_RESULT_SIZE]);
    static DVoid ScalarSHA1Blocks(const DByte* blocks, DSizeT numBlocks, DUInt32 hash[SHA1_RESULT_SIZE]);
    static DVoid ScalarSHA256Block(const DByte block[64], DUInt32 hash[SHA256_RESULT_SIZE]);
    static DVoid ScalarSHA256Blocks(const DByte* blocks, DSizeT numBlocks, DUInt32 hash[SHA256_RESULT_SIZE]);
    static DVoid ScalarSHA512Block(const DByte block[128], DUInt64 hash[SHA512_RESULT_SIZE]);
    static DVoid ScalarSHA512Blocks(const DByte* blocks, DSizeT numBlocks, DUInt64 hash[SHA512_RESULT_SIZE]);

public:
    // Padding length helpers
    static DVoid md5_finalize(DByte* padded_block, DUInt64 length_in_bits);
    static DVoid sha1_finalize(DByte* padded_block, DUInt64 length_in_bits);

public:
    // 32-bit family streaming API (MD5 / SHA-1 / SHA-224 / SHA-256)
    static DVoid new_md5_digest(DDigest_ctx* context);
    static DVoid new_sha1_digest(DDigest_ctx* context);
    static DVoid new_sha224_digest(DDigest_ctx* context);
    static DVoid new_sha256_digest(DDigest_ctx* context);
    static DVoid update_digest(DDigest_ctx* context, const DByte* input, DInt32 input_len);
    static DVoid UpdateDigestSpan(DDigest_ctx* context, const DByte* input, DSizeT input_len);
    static DVoid finalize_digest(DDigest_ctx* context);
    static DVoid extract_digest_bytes(const DDigest_ctx* context, DByte* out, DInt32 maxBytes);

    // 64-bit family streaming API (SHA-384 / SHA-512 / SHA-512/256 / SHA-512/224)
    static DVoid new_sha384_digest(DDigest_sha512_ctx* ctx);
    static DVoid new_sha512_digest(DDigest_sha512_ctx* ctx);
    static DVoid new_sha512_256_digest(DDigest_sha512_ctx* ctx);
    static DVoid new_sha512_224_digest(DDigest_sha512_ctx* ctx);
    static DVoid update_sha512_digest(DDigest_sha512_ctx* ctx, const DByte* input, DInt32 input_len);
    static DVoid UpdateSHA512Span(DDigest_sha512_ctx* ctx, const DByte* input, DSizeT input_len);
    static DVoid finalize_sha512_digest(DDigest_sha512_ctx* ctx);
    static DVoid extract_sha512_bytes(const DDigest_sha512_ctx* ctx, DByte* out, DInt32 maxBytes);

    // Context cleanup
    static DVoid Cleanup(DDigest_ctx* context);
    static DVoid Cleanup(DDigest_sha512_ctx* ctx);

    // Modern DBuffer helpers (output in standard byte sequence)
    static DBuffer MD5(const DBuffer& input);
    static DBuffer SHA1(const DBuffer& input);
    static DBuffer SHA224(const DBuffer& input);
    static DBuffer SHA256(const DBuffer& input);
    static DBuffer SHA384(const DBuffer& input);
    static DBuffer SHA512(const DBuffer& input);
    static DBuffer SHA512_256(const DBuffer& input);
    static DBuffer SHA512_224(const DBuffer& input);
};
