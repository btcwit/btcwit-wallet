//
//  DHMACDRBG.h
//
//  HMAC_DRBG (NIST SP 800-90A Rev. 1 §10.1.2) — Deterministic Random Bit
//  Generator built on HMAC-SHA-256 / HMAC-SHA-384 / HMAC-SHA-512.
//
//  Security strength (per NIST SP 800-57 Part 1 Table 3):
//    HMAC-SHA-256 : up to 256-bit security strength
//    HMAC-SHA-384 : up to 256-bit security strength
//    HMAC-SHA-512 : up to 256-bit security strength
//
//  Performance & Safety:
//    - Precomputes and caches HMAC ipad/opad SHA compression midstates in Ctx
//      whenever K updates (~2.0x faster Generate & RFC 6979 nonce derivation).
//    - Enforces 0 < nBytes <= 65,536 (2^19 bits) and reseedCounter <= 2^48.
//    - Fail-closed on invalid hashType or NULL/empty seed (instantiated = 0).
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Base/DStdLib.h"
#include "Crypt/MAC/DHMAC.h"

#define HMACDRBG_RESEED_INTERVAL (1ULL << 48)
#define HMACDRBG_MAX_BYTES_PER_REQUEST 65536
#define HMACDRBG_MIN_ENTROPY_BYTES 32

class DAPI DHMACDRBG
{
public:
    enum HashType
    {
        Hash_SHA256 = 0,
        Hash_SHA384 = 1,
        Hash_SHA512 = 2
    };

    struct Ctx
    {
        DUInt64 ipadState64[8];  // Cached SHA-384/512 midstate after 128B (K' ^ 0x36)
        DUInt64 opadState64[8];  // Cached SHA-384/512 midstate after 128B (K' ^ 0x5C)
        DUInt32 ipadState32[8];  // Cached SHA-256 midstate after 64B (K' ^ 0x36)
        DUInt32 opadState32[8];  // Cached SHA-256 midstate after 64B (K' ^ 0x5C)
        DInt32 hashType;         // HashType
        DInt32 digestLen;        // 32 / 48 / 64
        DByte K[64];             // HMAC key
        DByte V[64];             // Current value
        DByte instantiated;      // 1 = valid instantiated state, 0 = invalid
        DUInt64 reseedCounter;   // Increments per Generate call (1 .. 2^48)
    };

    // Instantiate (§10.1.2.3):
    //   Fails closed (wipes ctx, instantiated = 0, returns false) if hashType is invalid
    //   or seed == NULL or seedLen <= 0.
    static DBool Instantiate(Ctx* ctx, DInt32 hashType, const DByte* seed, DInt32 seedLen);
    static DBool Instantiate(Ctx* ctx, DInt32 hashType, const DBuffer& seed);

    // Multi-span Instantiate (§10.1.2.3: seed_material = entropy_input || nonce || personalization_string).
    static DBool InstantiateEx(Ctx* ctx, DInt32 hashType, const DByte* entropy, DInt32 entropyLen,
                               const DByte* nonce = NULL, DInt32 nonceLen = 0, const DByte* pers = NULL,
                               DInt32 persLen = 0);

    // Strict FIPS/SP 800-90A Instantiate enforcing entropyLen >= HMACDRBG_MIN_ENTROPY_BYTES (32B).
    static DBool TryInstantiate(Ctx* ctx, DInt32 hashType, const DByte* entropy, DInt32 entropyLen,
                                const DByte* nonce = NULL, DInt32 nonceLen = 0, const DByte* pers = NULL,
                                DInt32 persLen = 0);
    static DBool TryInstantiate(Ctx* ctx, DInt32 hashType, const DBuffer& seed);

    // Convenience: seed from OS CSPRNG (DCSPRNG).
    static DBool InstantiateFromOS(Ctx* ctx, DInt32 hashType = Hash_SHA256, const DByte* pers = NULL,
                                   DInt32 persLen = 0);

    // Reseed (§10.1.2.4): fails closed if ctx is uninitialized or seed is NULL/empty.
    static DBool Reseed(Ctx* ctx, const DByte* seed, DInt32 seedLen);
    static DBool Reseed(Ctx* ctx, const DBuffer& seed);
    static DBool ReseedEx(Ctx* ctx, const DByte* entropy, DInt32 entropyLen, const DByte* additionalInput,
                          DInt32 addLen);

    // Generate (§10.1.2.5): enforces 0 < nBytes <= 65536 and reseedCounter <= 2^48.
    static DBool Generate(Ctx* ctx, const DByte* additionalInput, DInt32 addLen, DByte* out, DInt32 nBytes);
    static DBuffer Generate(Ctx* ctx, DInt32 nBytes);
    static DBuffer Generate(Ctx* ctx, const DBuffer& additionalInput, DInt32 nBytes);

    // Multi-chunk convenience wrapper for requests > 65536 bytes.
    static DBool GenerateLarge(Ctx* ctx, DByte* out, DSizeT totalBytes);

    // Securely wipe K, V, cached midstates, and counter.
    static DVoid Cleanup(Ctx* ctx);
};

// RAII helper ensuring HMAC-DRBG state is wiped cleanly upon scope exit
class DAPI DHMACDRBGScope
{
public:
    DHMACDRBG::Ctx ctx;
    DHMACDRBGScope()
    {
        DStdLib::memset(&ctx, 0, sizeof(ctx));
    }
    ~DHMACDRBGScope()
    {
        DHMACDRBG::Cleanup(&ctx);
    }

private:
    D_DISALLOW_COPY_AND_ASSIGN(DHMACDRBGScope)
};
