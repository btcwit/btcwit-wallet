//
//  DChaCha20.h
//
//  ChaCha20 stream cipher (RFC 8439 §2.4) with AVX2 (8-block), SSSE3 (4-block),
//  ARMv8 NEON (4-block), and constant-time scalar backends + streaming Ctx.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

#define CHACHA20_KEY_SIZE 32
#define CHACHA20_NONCE_SIZE 12
#define CHACHA20_BLOCK_SIZE 64

class DBuffer;

class DAPI DChaCha20
{
public:
    // Byte-granular streaming ChaCha20 context with random-access Seek() and
    // strict RFC 8439 32-bit block-counter overflow enforcement.
    struct DAPI Ctx
    {
        DByte key[CHACHA20_KEY_SIZE];
        DByte nonce[CHACHA20_NONCE_SIZE];
        DByte ksBuf[CHACHA20_BLOCK_SIZE];
        DUInt64 nextBlock;  // next 64-byte block index (valid range 0..0x100000000)
        DUInt32 initialCounter;
        DInt32 ksUsed;  // 0..64 (64 = empty)
        DBool initialized;

        Ctx();
        ~Ctx();

        DBool Init(const DByte keyIn[CHACHA20_KEY_SIZE], const DByte nonceIn[CHACHA20_NONCE_SIZE], DUInt32 counter = 0);
        // Seek to byteOffset relative to initialCounter * 64. Fails if target block >= 2^32.
        DBool Seek(DUInt64 byteOffset);
        DBool Process(const DByte* in, DInt32 len, DByte* out);
        DVoid Cleanup();
    };

    // RFC 8439 §2.4 one-shot encrypt/decrypt (on counter overflow or invalid overlap, zeros out / no-op)
    static DVoid Encrypt(const DByte key[CHACHA20_KEY_SIZE], const DByte nonce[CHACHA20_NONCE_SIZE], DUInt32 counter,
                         const DByte* in, DInt32 len, DByte* out);
    static DVoid Decrypt(const DByte key[CHACHA20_KEY_SIZE], const DByte nonce[CHACHA20_NONCE_SIZE], DUInt32 counter,
                         const DByte* in, DInt32 len, DByte* out);

    // Checked RFC 8439 API: strictly rejects counter + ceil(len/64) > 2^32, NULL, or partial overlap
    static DBool TryEncrypt(const DByte key[CHACHA20_KEY_SIZE], const DByte nonce[CHACHA20_NONCE_SIZE], DUInt32 counter,
                            const DByte* in, DInt32 len, DByte* out);
    static DBool TryDecrypt(const DByte key[CHACHA20_KEY_SIZE], const DByte nonce[CHACHA20_NONCE_SIZE], DUInt32 counter,
                            const DByte* in, DInt32 len, DByte* out)
    {
        return TryEncrypt(key, nonce, counter, in, len, out);
    }

    // Pure scalar ChaCha20 path (exposed for SIMD differential KATs)
    static DVoid ScalarEncrypt(const DByte key[CHACHA20_KEY_SIZE], const DByte nonce[CHACHA20_NONCE_SIZE],
                               DUInt32 counter, const DByte* in, DInt32 len, DByte* out);

    // DBuffer convenience overloads
    static DBuffer Encrypt(const DBuffer& key, const DBuffer& nonce, DUInt32 counter, const DBuffer& in);
    static DBuffer Decrypt(const DBuffer& key, const DBuffer& nonce, DUInt32 counter, const DBuffer& in);

    // RFC 8439 §2.3.1 single 64-byte keystream block
    static DVoid Block(const DByte key[CHACHA20_KEY_SIZE], const DByte nonce[CHACHA20_NONCE_SIZE], DUInt32 counter,
                       DByte block[CHACHA20_BLOCK_SIZE]);
};
