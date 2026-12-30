//
//  DCSPRNG.cpp
//
//  Cryptographically-secure RNG delegating to DBaseAPI::SecureRandom.
//  Stateless in userspace (100% fork-safe and lock-free across threads).
//

#include "DCSPRNG.h"
#include "Base/DAPI.h"
#include "Base/DByteOrder.h"
#include "Base/DStdLib.h"

namespace
{

// FIPS 140-3 continuous stuck-output sanity check on >= 16-byte draws (covers 128-bit keys & 12..24 word BIP-39):
// Probability of 16 truly random bytes all being identical is 256 * 2^-128 = 2^-120.
static DBool IsStuckConstantBlock(const DByte* buf, DInt32 n) noexcept
{
    if (n < 16) return false;
    DByte acc = 0;
    const DByte first = buf[0];
    for (DInt32 i = 1; i < n; i++)
    {
        acc |= (DByte)(buf[i] ^ first);
    }
    return acc == 0;
}

}  // namespace

DBool DCSPRNG::GetBytes(DByte* buf, DInt32 n)
{
    if (buf == NULL || n <= 0 || n > (1 << 30)) return false;
    if (!DBaseAPI::SecureRandom(buf, n))
    {
        DSecureZero(buf, (DSizeT)n);
        return false;
    }
    if (D_UNLIKELY(IsStuckConstantBlock(buf, n)))
    {
        // Retry once; if still stuck, fail closed.
        if (!DBaseAPI::SecureRandom(buf, n) || IsStuckConstantBlock(buf, n))
        {
            DSecureZero(buf, (DSizeT)n);
            return false;
        }
    }
    return true;
}

DBool DCSPRNG::GetBytes(DBuffer& out)
{
    DUInt32 sz = out.GetSize();
    if (sz == 0 || sz > (DUInt32)(1 << 30)) return false;
    // Allocate a detached buffer to prevent mutating COW-shared aliases of `out`.
    DBuffer fresh(sz, false);
    if (fresh.GetSize() != sz) return false;
    if (!GetBytes(fresh.GetBuf(), (DInt32)sz))
    {
        fresh.SecureWipe();
        out.SecureWipe();
        return false;
    }
    out = static_cast<DBuffer&&>(fresh);
    return true;
}

DBuffer DCSPRNG::GetBuffer(DInt32 n)
{
    if (n <= 0 || n > (1 << 24)) return DBuffer();
    DBuffer b((DUInt32)n, false);
    if (b.GetSize() != (DUInt32)n) return DBuffer();
    if (!GetBytes(b.GetBuf(), n))
    {
        b.SecureWipe();
        return DBuffer();
    }
    return b;
}

DBool DCSPRNG::FillNonZeroBytes(DByte* buf, DSizeT len)
{
    if (len == 0) return true;
    // Cap len at 256 MiB to reject negative-cast-to-DSizeT and absurd allocations.
    if (buf == NULL || len > ((DSizeT)1u << 28)) return false;

    DByte batch[32];
    DSizeT written = 0;
    // Allow generous refill budget; each 32-byte draw yields ~31.875 non-zero bytes on average.
    const DSizeT maxBatches = (len / 16) + 64;
    for (DSizeT bIdx = 0; bIdx < maxBatches && written < len; bIdx++)
    {
        if (!GetBytes(batch, (DInt32)sizeof(batch)))
        {
            DSecureZero(batch, sizeof(batch));
            DSecureZero(buf, len);
            return false;
        }
        for (DInt32 i = 0; i < (DInt32)sizeof(batch) && written < len; i++)
        {
            if (batch[i] != 0)
            {
                buf[written++] = batch[i];
            }
        }
    }
    DSecureZero(batch, sizeof(batch));
    if (written < len)
    {
        DSecureZero(buf, len);
        return false;
    }
    return true;
}

DByte DCSPRNG::GetNonZeroByte()
{
    // 32-byte stack refill buffer: 1 syscall fetches up to 32 candidates (P(all 0) = 2^-256 per batch),
    // avoiding 1-byte syscall storms while keeping zero cross-call state (fork-safe).
    DByte batch[32];
    for (DInt32 round = 0; round < 4; round++)
    {
        if (!GetBytes(batch, (DInt32)sizeof(batch)))
        {
            DSecureZero(batch, sizeof(batch));
            return 0;
        }
        for (DInt32 i = 0; i < (DInt32)sizeof(batch); i++)
        {
            if (batch[i] != 0)
            {
                DByte ret = batch[i];
                DSecureZero(batch, sizeof(batch));
                return ret;
            }
        }
    }
    DSecureZero(batch, sizeof(batch));
    return 0;
}

DBool DCSPRNG::TryGetUInt32(DUInt32* out)
{
    if (out == NULL) return false;
    DByte b[4];
    if (!GetBytes(b, 4))
    {
        *out = 0;
        return false;
    }
    *out = DByteOrder::LoadLE32(b);
    DSecureZero(b, sizeof(b));
    return true;
}

DBool DCSPRNG::TryGetUInt64(DUInt64* out)
{
    if (out == NULL) return false;
    DByte b[8];
    if (!GetBytes(b, 8))
    {
        *out = 0;
        return false;
    }
    *out = DByteOrder::LoadLE64(b);
    DSecureZero(b, sizeof(b));
    return true;
}

DBool DCSPRNG::TryGetUniform(DUInt32 bound, DUInt32* out)
{
    if (out == NULL) return false;
    *out = 0;
    if (bound == 0) return false;
    if (bound == 1) return true;

    // Exact unbiased rejection threshold: 2^32 mod bound = (0u - bound) % bound.
    // Range [threshold, 2^32 - 1] has cardinality 2^32 - threshold, an exact multiple of bound.
    const DUInt32 threshold = (0u - bound) % bound;
    for (DInt32 attempt = 0; attempt < 128; attempt++)
    {
        DUInt32 r = 0;
        if (!TryGetUInt32(&r))
        {
            *out = 0;
            return false;
        }
        if (r >= threshold)
        {
            *out = r % bound;
            return true;
        }
    }
    *out = 0;
    return false;
}

DBool DCSPRNG::TryGetUniform64(DUInt64 bound, DUInt64* out)
{
    if (out == NULL) return false;
    *out = 0;
    if (bound == 0) return false;
    if (bound == 1) return true;

    const DUInt64 threshold = (0ULL - bound) % bound;
    for (DInt32 attempt = 0; attempt < 128; attempt++)
    {
        DUInt64 r = 0;
        if (!TryGetUInt64(&r))
        {
            *out = 0;
            return false;
        }
        if (r >= threshold)
        {
            *out = r % bound;
            return true;
        }
    }
    *out = 0;
    return false;
}

DUInt32 DCSPRNG::GetUInt32()
{
    DUInt32 val = 0;
    if (!TryGetUInt32(&val)) return 0;
    return val;
}

DUInt64 DCSPRNG::GetUInt64()
{
    DUInt64 val = 0;
    if (!TryGetUInt64(&val)) return 0;
    return val;
}

DUInt32 DCSPRNG::GetUniform(DUInt32 bound)
{
    if (bound <= 1) return 0;
    DUInt32 val = 0;
    if (!TryGetUniform(bound, &val)) return 0;
    return val;
}

DUInt64 DCSPRNG::GetUniform64(DUInt64 bound)
{
    if (bound <= 1) return 0;
    DUInt64 val = 0;
    if (!TryGetUniform64(bound, &val)) return 0;
    return val;
}
