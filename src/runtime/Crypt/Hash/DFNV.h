//
//  DFNV.h
//
//  FNV-1a (Fowler-Noll-Vo) 32-bit and 64-bit non-cryptographic hash.
//  Spec: IETF draft-eastlake-fnv
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

class DBuffer;

class DAPI DFNV
{
public:
    static constexpr DUInt32 FNV_OFFSET_32 = 0x811c9dc5u;
    static constexpr DUInt32 FNV_PRIME_32 = 0x01000193u;
    static constexpr DUInt64 FNV_OFFSET_64 = 0xcbf29ce484222325ULL;
    static constexpr DUInt64 FNV_PRIME_64 = 0x00000100000001b3ULL;

    // ---- One-shot FNV-1a ----
    // Returns 0 on invalid arguments (len < 0 or (data == NULL && len > 0));
    // returns FNV_OFFSET_32 / FNV_OFFSET_64 for empty input (len == 0).
    static DUInt32 Hash32(const DByte* data, DInt32 len);
    static DUInt32 Hash32Span(const DByte* data, DSizeT len) noexcept;

    static DUInt64 Hash64(const DByte* data, DInt32 len);
    static DUInt64 Hash64Span(const DByte* data, DSizeT len) noexcept;

    // ---- Single-pass NUL-terminated C string FNV-1a (no strlen pass) ----
    // Returns 0 if str == NULL; returns FNV_OFFSET_32 / FNV_OFFSET_64 for "".
    static DUInt32 Hash32Str(DCStr str) noexcept;
    static DUInt64 Hash64Str(DCStr str) noexcept;

    // ---- Sentinel-free streaming FNV-1a (recommended) ----
    // Safely handles intermediate hash == 0 without resetting to FNV_OFFSET.
    static constexpr DUInt32 Init32() noexcept
    {
        return FNV_OFFSET_32;
    }
    static constexpr DUInt64 Init64() noexcept
    {
        return FNV_OFFSET_64;
    }
    static DUInt32 Update32(DUInt32 hash, const DByte* data, DInt32 len) noexcept;
    static DUInt32 Update32Span(DUInt32 hash, const DByte* data, DSizeT len) noexcept;
    static DUInt64 Update64(DUInt64 hash, const DByte* data, DInt32 len) noexcept;
    static DUInt64 Update64Span(DUInt64 hash, const DByte* data, DSizeT len) noexcept;

    // ---- Legacy streaming helpers (seed == 0 substitutes FNV_OFFSET_*) ----
    // Preserved for backward compatibility; prefer Init32/Update32 or Init64/Update64
    // when intermediate hash states could legitimately reach 0.
    static DUInt32 Hash32WithSeed(DUInt32 seed, const DByte* data, DInt32 len);
    static DUInt64 Hash64WithSeed(DUInt64 seed, const DByte* data, DInt32 len);

    // ---- Modern DBuffer helpers ----
    static DUInt32 Hash32(const DBuffer& data);
    static DUInt64 Hash64(const DBuffer& data);
};
