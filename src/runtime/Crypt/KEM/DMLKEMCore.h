//
//  DMLKEMCore.h
//
//  Shared parameterized FIPS 203 (Aug 2024) ML-KEM engine for ML-KEM-512, ML-KEM-768, and ML-KEM-1024.
//
//  Security & Performance Design:
//    - Compile-time constexpr NTT zetas table in .rdata (thread-safe, zero init lock).
//    - Branchless Barrett modular reduction mod q = 3329 and exact 64-bit reciprocal multiplication
//      for Compress_d (ceil(2^36 / 3329) = 20642679, immune to KyberSlash1 division timing leaks).
//    - Value-barrier masked message polynomial encoding in poly_frommsg (DSecureCompare::ValueBarrierU32,
//      immune to KyberSlash2 compiler branch synthesis during FO re-encryption).
//    - SWAR bit-sliced centered binomial samplers (cbd2 32-bit SWAR, cbd3 24-bit SWAR).
//    - Incremental 1-block (168B = 56 * 3B) SHAKE128 squeezing in SampleNTT (~40% fewer Keccak-f[1600]
//      permutations than fixed 5-block 840B upfront squeeze, with guaranteed termination) + on-the-fly
//      matrix A[i][j] streaming (no K*K polynomial matrix stack residency).
//    - Strict FIPS 203 §7.2 ek modulus check (< 3329), §7.3 dk hash/modulus check, constant-time FO
//      implicit rejection (DSecureCompare::Equal + SelectBytes), and output buffer overlap guards.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Base/DByteOrder.h"
#include "Base/DStdLib.h"
#include "Crypt/DRBG/DCSPRNG.h"
#include "Crypt/Hash/DSHA3.h"
#include "Crypt/Misc/DSecureCompare.h"

namespace DMLKEMDetail
{

static constexpr DInt32 kN = 256;
static constexpr DInt32 kQ = 3329;
static constexpr DInt32 kSymBytes = 32;
static constexpr DInt32 kPolyBytes = 384;

typedef DInt16 Poly[kN];

// Branchless Barrett reduction to [0, q) for |a| < 2^25.
static constexpr DInt16 CModQ(DInt32 a) noexcept
{
    const DInt32 V = 20159;  // round(2^26 / 3329)
    DInt64 t = ((DInt64)V * a) >> 26;
    DInt32 r = a - (DInt32)t * kQ;
    DInt32 m1 = r >> 31;
    r += m1 & kQ;
    DInt32 sub = r - kQ;
    DInt32 m2 = sub >> 31;
    r = (sub & ~m2) | (r & m2);
    return (DInt16)r;
}

static constexpr DInt16 MulModQ(DInt16 a, DInt16 b) noexcept
{
    return CModQ((DInt32)a * b);
}

struct KyberZetas
{
    DInt16 z[128];
};

static constexpr KyberZetas MakeZetas() noexcept
{
    KyberZetas r = {};
    DInt16 powers[128] = {};
    powers[0] = 1;
    for (DInt32 i = 1; i < 128; i++)
        powers[i] = MulModQ(powers[i - 1], 17);
    for (DInt32 i = 0; i < 128; i++)
    {
        DInt32 br = 0;
        DInt32 x = i;
        for (DInt32 b = 0; b < 7; b++)
        {
            br = (br << 1) | (x & 1);
            x >>= 1;
        }
        r.z[i] = powers[br];
    }
    return r;
}

inline constexpr KyberZetas kZetas = MakeZetas();
static_assert(kZetas.z[0] == 1 && kZetas.z[1] == 1729, "FIPS 203 zetas[1] == 1729");

static inline DVoid PolyAdd(Poly r, const Poly a, const Poly b) noexcept
{
    for (DInt32 i = 0; i < kN; i++)
        r[i] = CModQ((DInt32)a[i] + b[i]);
}

static inline DVoid PolySub(Poly r, const Poly a, const Poly b) noexcept
{
    for (DInt32 i = 0; i < kN; i++)
        r[i] = CModQ((DInt32)a[i] - b[i]);
}

// Cooley-Tukey NTT (FIPS 203 Algorithm 9)
static inline DVoid PolyNTT(Poly p) noexcept
{
    DInt32 k = 1;
    for (DInt32 len = 128; len >= 2; len >>= 1)
    {
        for (DInt32 start = 0; start < kN; start += 2 * len)
        {
            const DInt16 zeta = kZetas.z[k++];
            for (DInt32 j = start; j < start + len; j++)
            {
                const DInt16 t = MulModQ(zeta, p[j + len]);
                p[j + len] = CModQ((DInt32)p[j] - t);
                p[j] = CModQ((DInt32)p[j] + t);
            }
        }
    }
}

// Gentleman-Sande Inverse NTT (FIPS 203 Algorithm 10)
static inline DVoid PolyInvNTT(Poly p) noexcept
{
    DInt32 k = 127;
    for (DInt32 len = 2; len <= 128; len <<= 1)
    {
        for (DInt32 start = 0; start < kN; start += 2 * len)
        {
            const DInt16 zeta = kZetas.z[k--];
            for (DInt32 j = start; j < start + len; j++)
            {
                const DInt16 t = p[j];
                p[j] = CModQ((DInt32)t + p[j + len]);
                p[j + len] = MulModQ(zeta, CModQ((DInt32)p[j + len] - t));
            }
        }
    }
    for (DInt32 i = 0; i < kN; i++)
        p[i] = MulModQ(p[i], 3303);
}

// BaseCaseMultiply (FIPS 203 Algorithm 11)
static inline DVoid PolyBaseMul(Poly r, const Poly a, const Poly b) noexcept
{
    for (DInt32 i = 0; i < 64; i++)
    {
        const DInt16 zeta = kZetas.z[64 + i];
        const DInt16 a0 = a[4 * i + 0], a1 = a[4 * i + 1];
        const DInt16 b0 = b[4 * i + 0], b1 = b[4 * i + 1];
        r[4 * i + 0] = CModQ((DInt32)MulModQ(a1, b1) * zeta + (DInt32)MulModQ(a0, b0));
        r[4 * i + 1] = CModQ((DInt32)MulModQ(a0, b1) + (DInt32)MulModQ(a1, b0));

        const DInt16 a2 = a[4 * i + 2], a3 = a[4 * i + 3];
        const DInt16 b2 = b[4 * i + 2], b3 = b[4 * i + 3];
        r[4 * i + 2] = CModQ((DInt32)MulModQ(a3, b3) * (-zeta) + (DInt32)MulModQ(a2, b2));
        r[4 * i + 3] = CModQ((DInt32)MulModQ(a2, b3) + (DInt32)MulModQ(a3, b2));
    }
}

// Incremental SampleNTT (FIPS 203 Algorithm 6): squeezes 1 SHAKE128 block (168B = 56 * 3B) at a time!
static inline DVoid SampleNTTStream(Poly r, const DByte rho[32], DByte colJ, DByte rowI) noexcept
{
    DByte in[34];
    DStdLib::memcpy(in, rho, 32);
    in[32] = colJ;
    in[33] = rowI;

    DSHA3::Ctx xof;
    DSHA3::Init(&xof, DSHA3::Type_SHAKE128);
    DSHA3::Update(&xof, in, 34);

    DByte block[168];  // 168 is an exact multiple of 3 (56 * 3), so zero cross-block carryover!
    DInt32 j = 0;
    while (j < kN)
    {
        DSHA3::Squeeze(&xof, block, 168);
        for (DInt32 pos = 0; pos < 168 && j < kN; pos += 3)
        {
            const DUInt32 b0 = block[pos + 0];
            const DUInt32 b1 = block[pos + 1];
            const DUInt32 b2 = block[pos + 2];
            const DUInt32 d1 = b0 | ((b1 & 0x0Fu) << 8);
            const DUInt32 d2 = (b1 >> 4) | (b2 << 4);
            if (d1 < (DUInt32)kQ) r[j++] = (DInt16)d1;
            if (j < kN && d2 < (DUInt32)kQ) r[j++] = (DInt16)d2;
        }
    }
}

// SWAR bit-sliced CBD2 (eta = 2, 128 bytes -> 256 coeffs)
static inline DVoid SampleCBD2(Poly r, const DByte prfBuf[128]) noexcept
{
    for (DInt32 i = 0; i < kN / 8; i++)
    {
        const DUInt32 t = DByteOrder::LoadLE32(prfBuf + 4 * i);
        DUInt32 d = t & 0x55555555u;
        d += (t >> 1) & 0x55555555u;
        for (DInt32 j = 0; j < 8; j++)
        {
            const DInt32 a = (DInt32)((d >> (4 * j + 0)) & 0x3u);
            const DInt32 b = (DInt32)((d >> (4 * j + 2)) & 0x3u);
            r[8 * i + j] = CModQ(a - b);
        }
    }
}

// SWAR bit-sliced CBD3 (eta = 3, 192 bytes -> 256 coeffs)
static inline DVoid SampleCBD3(Poly r, const DByte prfBuf[192]) noexcept
{
    for (DInt32 i = 0; i < kN / 4; i++)
    {
        const DUInt32 t = DByteOrder::LoadLE24(prfBuf + 3 * i);
        DUInt32 d = t & 0x00249249u;
        d += (t >> 1) & 0x00249249u;
        d += (t >> 2) & 0x00249249u;
        for (DInt32 j = 0; j < 4; j++)
        {
            const DInt32 a = (DInt32)((d >> (6 * j + 0)) & 0x7u);
            const DInt32 b = (DInt32)((d >> (6 * j + 3)) & 0x7u);
            r[4 * i + j] = CModQ(a - b);
        }
    }
}

template <DInt32 ETA>
static inline DVoid SampleETA(Poly r, const DByte seed[32], DByte nonce) noexcept
{
    static_assert(ETA == 2 || ETA == 3, "Unsupported ML-KEM ETA");
    DByte in[33];
    DStdLib::memcpy(in, seed, 32);
    in[32] = nonce;

    DByte prfBuf[64 * ETA];
    DSHA3::SHAKE256(in, 33, prfBuf, 64 * ETA);
    if constexpr (ETA == 2)
    {
        SampleCBD2(r, prfBuf);
    }
    else
    {
        SampleCBD3(r, prfBuf);
    }
    DSecureZero(in, sizeof(in));
    DSecureZero(prfBuf, sizeof(prfBuf));
}

static inline DVoid PolyToBytes(DByte r[384], const Poly p) noexcept
{
    for (DInt32 i = 0; i < 128; i++)
    {
        const DUInt32 t0 = (DUInt32)CModQ(p[2 * i + 0]) & 0xFFFu;
        const DUInt32 t1 = (DUInt32)CModQ(p[2 * i + 1]) & 0xFFFu;
        r[3 * i + 0] = (DByte)(t0 & 0xFFu);
        r[3 * i + 1] = (DByte)((t0 >> 8) | ((t1 & 0x0Fu) << 4));
        r[3 * i + 2] = (DByte)(t1 >> 4);
    }
}

static inline DVoid PolyFromBytes(Poly p, const DByte r[384]) noexcept
{
    for (DInt32 i = 0; i < 128; i++)
    {
        const DUInt32 b0 = r[3 * i + 0];
        const DUInt32 b1 = r[3 * i + 1];
        const DUInt32 b2 = r[3 * i + 2];
        p[2 * i + 0] = (DInt16)((b0 | (b1 << 8)) & 0xFFFu);
        p[2 * i + 1] = (DInt16)(((b1 >> 4) | (b2 << 4)) & 0xFFFu);
    }
}

// Constant-time Compress_d (KyberSlash1 defense: exact 64-bit reciprocal ceil(2^36 / 3329) = 20642679)
static inline DUInt32 CompressD(DInt16 x, DInt32 d) noexcept
{
    const DUInt32 t = (DUInt32)CModQ(x);
    const DUInt64 val = ((DUInt64)t << d) + (kQ / 2);
    const DUInt32 mask = (1u << d) - 1u;
    return (DUInt32)(((val * 20642679ULL) >> 36) & mask);
}

static inline DInt16 DecompressD(DUInt32 y, DInt32 d) noexcept
{
    const DUInt64 val = (DUInt64)y * kQ + (1ULL << (d - 1));
    return (DInt16)(val >> d);
}

// Constant-time PolyFromMsg (KyberSlash2 defense: ValueBarrierU32 blocks compiler branch synthesis on m' bits)
static inline DVoid PolyFromMsg(Poly p, const DByte msg[32]) noexcept
{
    for (DInt32 i = 0; i < 32; i++)
    {
        const DUInt32 b = msg[i];
        for (DInt32 j = 0; j < 8; j++)
        {
            const DUInt32 bit = DSecureCompare::ValueBarrierU32((b >> j) & 1u);
            const DUInt32 mask = 0u - bit;
            p[8 * i + j] = (DInt16)(mask & ((kQ + 1) / 2));
        }
    }
}

static inline DVoid PolyToMsg(DByte msg[32], const Poly p) noexcept
{
    for (DInt32 i = 0; i < 32; i++)
    {
        DByte acc = 0;
        for (DInt32 j = 0; j < 8; j++)
        {
            const DUInt32 t = CompressD(p[8 * i + j], 1);
            acc |= (DByte)(t << j);
        }
        msg[i] = acc;
    }
}

template <DInt32 DU>
static inline DVoid PolyCompressDU(DByte* r, const Poly a) noexcept
{
    static_assert(DU == 10 || DU == 11, "Unsupported ML-KEM DU");
    if constexpr (DU == 10)
    {
        DInt32 pos = 0;
        for (DInt32 i = 0; i < kN / 4; i++)
        {
            DUInt32 t[4];
            for (DInt32 j = 0; j < 4; j++)
                t[j] = CompressD(a[4 * i + j], 10);
            r[pos + 0] = (DByte)(t[0] & 0xFFu);
            r[pos + 1] = (DByte)((t[0] >> 8) | ((t[1] & 0x3Fu) << 2));
            r[pos + 2] = (DByte)((t[1] >> 6) | ((t[2] & 0x0Fu) << 4));
            r[pos + 3] = (DByte)((t[2] >> 4) | ((t[3] & 0x03u) << 6));
            r[pos + 4] = (DByte)(t[3] >> 2);
            pos += 5;
        }
    }
    else
    {
        DInt32 pos = 0;
        for (DInt32 i = 0; i < kN / 8; i++)
        {
            DUInt32 t[8];
            for (DInt32 j = 0; j < 8; j++)
                t[j] = CompressD(a[8 * i + j], 11);
            r[pos + 0] = (DByte)(t[0] & 0xFFu);
            r[pos + 1] = (DByte)((t[0] >> 8) | ((t[1] & 0x1Fu) << 3));
            r[pos + 2] = (DByte)((t[1] >> 5) | ((t[2] & 0x03u) << 6));
            r[pos + 3] = (DByte)((t[2] >> 2) & 0xFFu);
            r[pos + 4] = (DByte)((t[2] >> 10) | ((t[3] & 0x7Fu) << 1));
            r[pos + 5] = (DByte)((t[3] >> 7) | ((t[4] & 0x0Fu) << 4));
            r[pos + 6] = (DByte)((t[4] >> 4) | ((t[5] & 0x01u) << 7));
            r[pos + 7] = (DByte)((t[5] >> 1) & 0xFFu);
            r[pos + 8] = (DByte)((t[5] >> 9) | ((t[6] & 0x3Fu) << 2));
            r[pos + 9] = (DByte)((t[6] >> 6) | ((t[7] & 0x07u) << 5));
            r[pos + 10] = (DByte)((t[7] >> 3) & 0xFFu);
            pos += 11;
        }
    }
}

template <DInt32 DU>
static inline DVoid PolyDecompressDU(Poly r, const DByte* a) noexcept
{
    static_assert(DU == 10 || DU == 11, "Unsupported ML-KEM DU");
    if constexpr (DU == 10)
    {
        DInt32 pos = 0;
        for (DInt32 i = 0; i < kN / 4; i++)
        {
            DUInt32 t[4];
            t[0] = (DUInt32)a[pos + 0] | ((DUInt32)(a[pos + 1] & 0x03u) << 8);
            t[1] = ((DUInt32)a[pos + 1] >> 2) | ((DUInt32)(a[pos + 2] & 0x0Fu) << 6);
            t[2] = ((DUInt32)a[pos + 2] >> 4) | ((DUInt32)(a[pos + 3] & 0x3Fu) << 4);
            t[3] = ((DUInt32)a[pos + 3] >> 6) | ((DUInt32)a[pos + 4] << 2);
            for (DInt32 j = 0; j < 4; j++)
                r[4 * i + j] = DecompressD(t[j] & 0x3FFu, 10);
            pos += 5;
        }
    }
    else
    {
        DInt32 pos = 0;
        for (DInt32 i = 0; i < kN / 8; i++)
        {
            DUInt32 t[8];
            t[0] = (DUInt32)a[pos + 0] | (((DUInt32)a[pos + 1] & 0x07u) << 8);
            t[1] = ((DUInt32)a[pos + 1] >> 3) | (((DUInt32)a[pos + 2] & 0x3Fu) << 5);
            t[2] = ((DUInt32)a[pos + 2] >> 6) | ((DUInt32)a[pos + 3] << 2) | (((DUInt32)a[pos + 4] & 0x01u) << 10);
            t[3] = ((DUInt32)a[pos + 4] >> 1) | (((DUInt32)a[pos + 5] & 0x0Fu) << 7);
            t[4] = ((DUInt32)a[pos + 5] >> 4) | (((DUInt32)a[pos + 6] & 0x7Fu) << 4);
            t[5] = ((DUInt32)a[pos + 6] >> 7) | ((DUInt32)a[pos + 7] << 1) | (((DUInt32)a[pos + 8] & 0x03u) << 9);
            t[6] = ((DUInt32)a[pos + 8] >> 2) | (((DUInt32)a[pos + 9] & 0x1Fu) << 6);
            t[7] = ((DUInt32)a[pos + 9] >> 5) | ((DUInt32)a[pos + 10] << 3);
            for (DInt32 j = 0; j < 8; j++)
                r[8 * i + j] = DecompressD(t[j] & 0x7FFu, 11);
            pos += 11;
        }
    }
}

template <DInt32 DV>
static inline DVoid PolyCompressDV(DByte* r, const Poly p) noexcept
{
    static_assert(DV == 4 || DV == 5, "Unsupported ML-KEM DV");
    if constexpr (DV == 4)
    {
        for (DInt32 i = 0; i < kN / 2; i++)
        {
            const DUInt32 t0 = CompressD(p[2 * i + 0], 4);
            const DUInt32 t1 = CompressD(p[2 * i + 1], 4);
            r[i] = (DByte)(t0 | (t1 << 4));
        }
    }
    else
    {
        for (DInt32 i = 0; i < kN / 8; i++)
        {
            DUInt32 t[8];
            for (DInt32 j = 0; j < 8; j++)
                t[j] = CompressD(p[8 * i + j], 5);
            r[5 * i + 0] = (DByte)(t[0] | (t[1] << 5));
            r[5 * i + 1] = (DByte)((t[1] >> 3) | (t[2] << 2) | (t[3] << 7));
            r[5 * i + 2] = (DByte)((t[3] >> 1) | (t[4] << 4));
            r[5 * i + 3] = (DByte)((t[4] >> 4) | (t[5] << 1) | (t[6] << 6));
            r[5 * i + 4] = (DByte)((t[6] >> 2) | (t[7] << 3));
        }
    }
}

template <DInt32 DV>
static inline DVoid PolyDecompressDV(Poly p, const DByte* r) noexcept
{
    static_assert(DV == 4 || DV == 5, "Unsupported ML-KEM DV");
    if constexpr (DV == 4)
    {
        for (DInt32 i = 0; i < kN / 2; i++)
        {
            p[2 * i + 0] = DecompressD(r[i] & 0x0Fu, 4);
            p[2 * i + 1] = DecompressD(r[i] >> 4, 4);
        }
    }
    else
    {
        for (DInt32 i = 0; i < kN / 8; i++)
        {
            DUInt32 t[8];
            t[0] = (DUInt32)r[5 * i + 0] & 0x1Fu;
            t[1] = ((DUInt32)r[5 * i + 0] >> 5) | (((DUInt32)r[5 * i + 1] & 0x03u) << 3);
            t[2] = ((DUInt32)r[5 * i + 1] >> 2) & 0x1Fu;
            t[3] = ((DUInt32)r[5 * i + 1] >> 7) | (((DUInt32)r[5 * i + 2] & 0x0Fu) << 1);
            t[4] = ((DUInt32)r[5 * i + 2] >> 4) | (((DUInt32)r[5 * i + 3] & 0x01u) << 4);
            t[5] = ((DUInt32)r[5 * i + 3] >> 1) & 0x1Fu;
            t[6] = ((DUInt32)r[5 * i + 3] >> 6) | (((DUInt32)r[5 * i + 4] & 0x07u) << 2);
            t[7] = ((DUInt32)r[5 * i + 4] >> 3) & 0x1Fu;
            for (DInt32 j = 0; j < 8; j++)
                p[8 * i + j] = DecompressD(t[j], 5);
        }
    }
}

template <DInt32 K, DInt32 ETA1, DInt32 ETA2, DInt32 DU, DInt32 DV>
struct MLKEMEngine
{
    static constexpr DInt32 kPolyVecBytes = K * kPolyBytes;
    static constexpr DInt32 kPolyCompressedDU = 32 * DU;
    static constexpr DInt32 kPolyVecCompressedDU = K * kPolyCompressedDU;
    static constexpr DInt32 kPolyCompressedDV = 32 * DV;

    static constexpr DInt32 kEkSize = kPolyVecBytes + kSymBytes;
    static constexpr DInt32 kSkPkeSize = kPolyVecBytes;
    static constexpr DInt32 kDkSize = kSkPkeSize + kEkSize + 32 + 32;
    static constexpr DInt32 kCtSize = kPolyVecCompressedDU + kPolyCompressedDV;
    static constexpr DInt32 kSsSize = 32;

    typedef Poly PolyVec[K];

    // Constant-time FIPS 203 §7.2 encapsulation key modulus check: every 12-bit coeff < 3329
    static DBool EkModulusCheck(const DByte ek[kEkSize]) noexcept
    {
        DUInt32 bad = 0;
        for (DInt32 i = 0; i < kPolyVecBytes / 3; i++)
        {
            const DUInt32 b0 = ek[3 * i + 0];
            const DUInt32 b1 = ek[3 * i + 1];
            const DUInt32 b2 = ek[3 * i + 2];
            const DUInt32 d0 = (b0 | (b1 << 8)) & 0xFFFu;
            const DUInt32 d1 = ((b1 >> 4) | (b2 << 4)) & 0xFFFu;
            bad |= ((d0 - (DUInt32)kQ) >> 31) ^ 1u;
            bad |= ((d1 - (DUInt32)kQ) >> 31) ^ 1u;
        }
        return DSecureCompare::ValueBarrierU32(bad) == 0u;
    }

    static DVoid KPKE_KeyGen(const DByte d[32], DByte ek[kEkSize], DByte sk[kSkPkeSize]) noexcept
    {
        DByte input[33];
        DStdLib::memcpy(input, d, 32);
        input[32] = (DByte)K;

        DByte rho_sigma[64];
        DSHA3::SHA3_512(input, 33, rho_sigma);
        DSecureZero(input, sizeof(input));

        const DByte* rho = rho_sigma;
        const DByte* sigma = rho_sigma + 32;

        PolyVec s_vec, e_vec;
        for (DInt32 i = 0; i < K; i++)
        {
            SampleETA<ETA1>(s_vec[i], sigma, (DByte)i);
            PolyNTT(s_vec[i]);
        }
        for (DInt32 i = 0; i < K; i++)
        {
            SampleETA<ETA1>(e_vec[i], sigma, (DByte)(K + i));
            PolyNTT(e_vec[i]);
        }

        // Stream matrix A[i][j] one polynomial at a time (saves K*K*512B stack!)
        Poly a_ij, prod, acc;
        for (DInt32 i = 0; i < K; i++)
        {
            SampleNTTStream(a_ij, rho, 0, (DByte)i);
            PolyBaseMul(acc, a_ij, s_vec[0]);
            for (DInt32 j = 1; j < K; j++)
            {
                SampleNTTStream(a_ij, rho, (DByte)j, (DByte)i);
                PolyBaseMul(prod, a_ij, s_vec[j]);
                PolyAdd(acc, acc, prod);
            }
            PolyAdd(acc, acc, e_vec[i]);
            PolyToBytes(ek + i * kPolyBytes, acc);
        }
        DStdLib::memcpy(ek + kPolyVecBytes, rho, 32);

        for (DInt32 i = 0; i < K; i++)
            PolyToBytes(sk + i * kPolyBytes, s_vec[i]);

        DSecureZero(rho_sigma, sizeof(rho_sigma));
        DSecureZero(s_vec, sizeof(s_vec));
        DSecureZero(e_vec, sizeof(e_vec));
        DSecureZero(prod, sizeof(prod));
        DSecureZero(acc, sizeof(acc));
    }

    static DVoid KPKE_Encrypt(const DByte ek[kEkSize], const DByte m[32], const DByte coins[32],
                              DByte ct[kCtSize]) noexcept
    {
        PolyVec t_vec;
        for (DInt32 i = 0; i < K; i++)
            PolyFromBytes(t_vec[i], ek + i * kPolyBytes);
        const DByte* rho = ek + kPolyVecBytes;

        PolyVec y_vec, e1_vec;
        for (DInt32 i = 0; i < K; i++)
        {
            SampleETA<ETA1>(y_vec[i], coins, (DByte)i);
            PolyNTT(y_vec[i]);
        }
        for (DInt32 i = 0; i < K; i++)
        {
            SampleETA<ETA2>(e1_vec[i], coins, (DByte)(K + i));
        }
        Poly e2_poly;
        SampleETA<ETA2>(e2_poly, coins, (DByte)(2 * K));

        // Stream A^T[i][j] = A[j][i] on the fly: u[i] = INTT(sum_j A[j][i] * y_hat[j]) + e1[i]
        Poly a_ji, prod, u_i;
        for (DInt32 i = 0; i < K; i++)
        {
            SampleNTTStream(a_ji, rho, (DByte)i, 0);
            PolyBaseMul(u_i, a_ji, y_vec[0]);
            for (DInt32 j = 1; j < K; j++)
            {
                SampleNTTStream(a_ji, rho, (DByte)i, (DByte)j);
                PolyBaseMul(prod, a_ji, y_vec[j]);
                PolyAdd(u_i, u_i, prod);
            }
            PolyInvNTT(u_i);
            PolyAdd(u_i, u_i, e1_vec[i]);
            PolyCompressDU<DU>(ct + i * kPolyCompressedDU, u_i);
        }

        // v = INTT(t_hat^T * y_hat) + e2 + Decompress_1(m)
        Poly v_poly, mu_poly;
        PolyBaseMul(v_poly, t_vec[0], y_vec[0]);
        for (DInt32 i = 1; i < K; i++)
        {
            PolyBaseMul(prod, t_vec[i], y_vec[i]);
            PolyAdd(v_poly, v_poly, prod);
        }
        PolyInvNTT(v_poly);
        PolyAdd(v_poly, v_poly, e2_poly);
        PolyFromMsg(mu_poly, m);
        PolyAdd(v_poly, v_poly, mu_poly);
        PolyCompressDV<DV>(ct + kPolyVecCompressedDU, v_poly);

        DSecureZero(y_vec, sizeof(y_vec));
        DSecureZero(e1_vec, sizeof(e1_vec));
        DSecureZero(e2_poly, sizeof(e2_poly));
        DSecureZero(prod, sizeof(prod));
        DSecureZero(u_i, sizeof(u_i));
        DSecureZero(v_poly, sizeof(v_poly));
        DSecureZero(mu_poly, sizeof(mu_poly));
    }

    static DVoid KPKE_Decrypt(const DByte sk[kSkPkeSize], const DByte ct[kCtSize], DByte m[32]) noexcept
    {
        Poly u_i, s_i, prod, acc, v_poly;
        PolyDecompressDU<DU>(u_i, ct);
        PolyNTT(u_i);
        PolyFromBytes(s_i, sk);
        PolyBaseMul(acc, s_i, u_i);

        for (DInt32 i = 1; i < K; i++)
        {
            PolyDecompressDU<DU>(u_i, ct + i * kPolyCompressedDU);
            PolyNTT(u_i);
            PolyFromBytes(s_i, sk + i * kPolyBytes);
            PolyBaseMul(prod, s_i, u_i);
            PolyAdd(acc, acc, prod);
        }

        PolyInvNTT(acc);
        PolyDecompressDV<DV>(v_poly, ct + kPolyVecCompressedDU);
        PolySub(acc, v_poly, acc);
        PolyToMsg(m, acc);

        DSecureZero(u_i, sizeof(u_i));
        DSecureZero(s_i, sizeof(s_i));
        DSecureZero(prod, sizeof(prod));
        DSecureZero(acc, sizeof(acc));
        DSecureZero(v_poly, sizeof(v_poly));
    }

    static DBool KeyGen(const DByte d[32], const DByte z[32], DByte ek[kEkSize], DByte dk[kDkSize]) noexcept
    {
        if (d == NULL || z == NULL || ek == NULL || dk == NULL)
        {
            if (ek != NULL && (d == NULL || !DSecureCompare::BuffersOverlap(ek, kEkSize, d, 32)) &&
                (z == NULL || !DSecureCompare::BuffersOverlap(ek, kEkSize, z, 32)))
            {
                DSecureZero(ek, kEkSize);
            }
            if (dk != NULL && (d == NULL || !DSecureCompare::BuffersOverlap(dk, kDkSize, d, 32)) &&
                (z == NULL || !DSecureCompare::BuffersOverlap(dk, kDkSize, z, 32)))
            {
                DSecureZero(dk, kDkSize);
            }
            return false;
        }
        if (DSecureCompare::BuffersOverlap(ek, kEkSize, dk, kDkSize))
        {
            return false;
        }

        DByte d_loc[32];
        DByte z_loc[32];
        DStdLib::memcpy(d_loc, d, 32);
        DStdLib::memcpy(z_loc, z, 32);

        KPKE_KeyGen(d_loc, ek, dk);
        DStdLib::memcpy(dk + kSkPkeSize, ek, kEkSize);
        DSHA3::SHA3_256(ek, kEkSize, dk + kSkPkeSize + kEkSize);
        DStdLib::memcpy(dk + kSkPkeSize + kEkSize + 32, z_loc, 32);

        DSecureZero(d_loc, sizeof(d_loc));
        DSecureZero(z_loc, sizeof(z_loc));
        return true;
    }

    static DBool KeyGenRandom(DByte ek[kEkSize], DByte dk[kDkSize]) noexcept
    {
        if (ek == NULL || dk == NULL)
        {
            if (ek != NULL) DSecureZero(ek, kEkSize);
            if (dk != NULL) DSecureZero(dk, kDkSize);
            return false;
        }
        if (DSecureCompare::BuffersOverlap(ek, kEkSize, dk, kDkSize)) return false;

        DByte dz[64];
        if (!DCSPRNG::GetBytes(dz, 64))
        {
            DSecureZero(dz, sizeof(dz));
            DSecureZero(ek, kEkSize);
            DSecureZero(dk, kDkSize);
            return false;
        }
        DBool ok = KeyGen(dz, dz + 32, ek, dk);
        DSecureZero(dz, sizeof(dz));
        return ok;
    }

    static DBool Encapsulate(const DByte ek[kEkSize], const DByte m[32], DByte ct[kCtSize], DByte ss[kSsSize]) noexcept
    {
        if (ek == NULL || m == NULL || ct == NULL || ss == NULL)
        {
            if (ct != NULL && (ek == NULL || !DSecureCompare::BuffersOverlap(ct, kCtSize, ek, kEkSize)) &&
                (m == NULL || !DSecureCompare::BuffersOverlap(ct, kCtSize, m, 32)))
            {
                DSecureZero(ct, kCtSize);
            }
            if (ss != NULL && (ek == NULL || !DSecureCompare::BuffersOverlap(ss, kSsSize, ek, kEkSize)) &&
                (m == NULL || !DSecureCompare::BuffersOverlap(ss, kSsSize, m, 32)))
            {
                DSecureZero(ss, kSsSize);
            }
            return false;
        }

        // Outputs ct and ss must not overlap each other, and partial overlaps with ek are rejected
        if (DSecureCompare::BuffersOverlap(ct, kCtSize, ss, kSsSize)) return false;
        if (DSecureCompare::BuffersOverlap(ct, kCtSize, ek, kEkSize) && ct != ek) return false;
        if (DSecureCompare::BuffersOverlap(ss, kSsSize, ek, kEkSize)) return false;

        if (!EkModulusCheck(ek))
        {
            if (ct != ek) DSecureZero(ct, kCtSize);
            DSecureZero(ss, kSsSize);
            return false;
        }

        DByte ek_loc[kEkSize];
        DStdLib::memcpy(ek_loc, ek, kEkSize);

        DByte g_in[64];
        DStdLib::memcpy(g_in, m, 32);
        DSHA3::SHA3_256(ek_loc, kEkSize, g_in + 32);

        DByte K_r[64];
        DSHA3::SHA3_512(g_in, 64, K_r);

        KPKE_Encrypt(ek_loc, g_in, K_r + 32, ct);
        DStdLib::memcpy(ss, K_r, 32);

        DSecureZero(g_in, sizeof(g_in));
        DSecureZero(K_r, sizeof(K_r));
        return true;
    }

    static DBool EncapsulateRandom(const DByte ek[kEkSize], DByte ct[kCtSize], DByte ss[kSsSize]) noexcept
    {
        if (ek == NULL || ct == NULL || ss == NULL)
        {
            if (ct != NULL && (ek == NULL || !DSecureCompare::BuffersOverlap(ct, kCtSize, ek, kEkSize)))
                DSecureZero(ct, kCtSize);
            if (ss != NULL && (ek == NULL || !DSecureCompare::BuffersOverlap(ss, kSsSize, ek, kEkSize)))
                DSecureZero(ss, kSsSize);
            return false;
        }
        if (DSecureCompare::BuffersOverlap(ct, kCtSize, ss, kSsSize)) return false;

        DByte m[32];
        if (!DCSPRNG::GetBytes(m, 32))
        {
            DSecureZero(m, sizeof(m));
            if (!DSecureCompare::BuffersOverlap(ct, kCtSize, ek, kEkSize)) DSecureZero(ct, kCtSize);
            if (!DSecureCompare::BuffersOverlap(ss, kSsSize, ek, kEkSize)) DSecureZero(ss, kSsSize);
            return false;
        }
        DBool ok = Encapsulate(ek, m, ct, ss);
        DSecureZero(m, sizeof(m));
        return ok;
    }

    static DBool Decapsulate(const DByte dk[kDkSize], const DByte ct[kCtSize], DByte ss[kSsSize]) noexcept
    {
        if (dk == NULL || ct == NULL || ss == NULL)
        {
            if (ss != NULL && (dk == NULL || !DSecureCompare::BuffersOverlap(ss, kSsSize, dk, kDkSize)) &&
                (ct == NULL || !DSecureCompare::BuffersOverlap(ss, kSsSize, ct, kCtSize)))
            {
                DSecureZero(ss, kSsSize);
            }
            return false;
        }

        // Reject output ss overlapping dk or ct
        if (DSecureCompare::BuffersOverlap(ss, kSsSize, dk, kDkSize)) return false;
        if (DSecureCompare::BuffersOverlap(ss, kSsSize, ct, kCtSize)) return false;

        const DByte* dk_pke = dk;
        const DByte* ek_pke = dk + kSkPkeSize;
        const DByte* h_ek = dk + kSkPkeSize + kEkSize;
        const DByte* z = dk + kSkPkeSize + kEkSize + 32;

        // FIPS 203 §7.3 Decapsulation key check: ek_PKE modulus check + H(ek_PKE) == h_ek
        if (!EkModulusCheck(ek_pke))
        {
            DSecureZero(ss, kSsSize);
            return false;
        }
        DByte h_ek_calc[32];
        DSHA3::SHA3_256(ek_pke, kEkSize, h_ek_calc);
        const DBool h_ok = DSecureCompare::Equal(h_ek_calc, h_ek, 32);
        DSecureZero(h_ek_calc, sizeof(h_ek_calc));
        if (!h_ok)
        {
            DSecureZero(ss, kSsSize);
            return false;
        }

        // m' = K-PKE.Decrypt(dk_PKE, ct)
        DByte g_in[64];
        KPKE_Decrypt(dk_pke, ct, g_in);
        DStdLib::memcpy(g_in + 32, h_ek, 32);

        // (K', r') = G(m' || h_ek)
        DByte K_r[64];
        DSHA3::SHA3_512(g_in, 64, K_r);

        // K_bar = J(z || ct) = SHAKE256(z || ct, 32) streamed without 1600B stack copy
        DByte K_bar[32];
        {
            DSHA3::Ctx jCtx;
            DSHA3::Init(&jCtx, DSHA3::Type_SHAKE256);
            DSHA3::Update(&jCtx, z, 32);
            DSHA3::Update(&jCtx, ct, kCtSize);
            DSHA3::Final(&jCtx, K_bar, 32);
            DSHA3::Cleanup(&jCtx);
        }

        // ct' = K-PKE.Encrypt(ek_PKE, m', r')
        DByte ctp[kCtSize];
        KPKE_Encrypt(ek_pke, g_in, K_r + 32, ctp);

        // Constant-time FO implicit rejection via DSecureCompare (value-barrier protected)
        const DBool match = DSecureCompare::Equal(ct, ctp, kCtSize);
        DSecureCompare::SelectBytes((DByte)match, K_r, K_bar, ss, 32);

        DSecureZero(g_in, sizeof(g_in));
        DSecureZero(K_r, sizeof(K_r));
        DSecureZero(K_bar, sizeof(K_bar));
        DSecureZero(ctp, sizeof(ctp));
        return true;
    }

    static DBool KeyGenBuf(const DBuffer& d, const DBuffer& z, DBuffer& outEk, DBuffer& outDk)
    {
        outDk.SecureWipe();
        outEk = DBuffer();
        if (d.GetSize() != 32 || z.GetSize() != 32) return false;
        outEk = DBuffer((DUInt32)kEkSize);
        outDk = DBuffer((DUInt32)kDkSize);
        if (outEk.GetSize() != (DUInt32)kEkSize || outDk.GetSize() != (DUInt32)kDkSize)
        {
            outDk.SecureWipe();
            outEk = DBuffer();
            return false;
        }
        if (!KeyGen(d.GetBuf(), z.GetBuf(), outEk.GetBuf(), outDk.GetBuf()))
        {
            outDk.SecureWipe();
            outEk = DBuffer();
            return false;
        }
        return true;
    }

    static DBool KeyGenRandomBuf(DBuffer& outEk, DBuffer& outDk)
    {
        outDk.SecureWipe();
        outEk = DBuffer((DUInt32)kEkSize);
        outDk = DBuffer((DUInt32)kDkSize);
        if (outEk.GetSize() != (DUInt32)kEkSize || outDk.GetSize() != (DUInt32)kDkSize)
        {
            outDk.SecureWipe();
            outEk = DBuffer();
            return false;
        }
        if (!KeyGenRandom(outEk.GetBuf(), outDk.GetBuf()))
        {
            outDk.SecureWipe();
            outEk = DBuffer();
            return false;
        }
        return true;
    }

    static DBool EncapsulateBuf(const DBuffer& ek, const DBuffer& m, DBuffer& outCt, DBuffer& outSs)
    {
        outSs.SecureWipe();
        outCt = DBuffer();
        if (ek.GetSize() != (DUInt32)kEkSize || m.GetSize() != 32) return false;
        outCt = DBuffer((DUInt32)kCtSize);
        outSs = DBuffer((DUInt32)kSsSize);
        if (outCt.GetSize() != (DUInt32)kCtSize || outSs.GetSize() != (DUInt32)kSsSize)
        {
            outSs.SecureWipe();
            outCt = DBuffer();
            return false;
        }
        if (!Encapsulate(ek.GetBuf(), m.GetBuf(), outCt.GetBuf(), outSs.GetBuf()))
        {
            outSs.SecureWipe();
            outCt = DBuffer();
            return false;
        }
        return true;
    }

    static DBool EncapsulateRandomBuf(const DBuffer& ek, DBuffer& outCt, DBuffer& outSs)
    {
        outSs.SecureWipe();
        outCt = DBuffer();
        if (ek.GetSize() != (DUInt32)kEkSize) return false;
        outCt = DBuffer((DUInt32)kCtSize);
        outSs = DBuffer((DUInt32)kSsSize);
        if (outCt.GetSize() != (DUInt32)kCtSize || outSs.GetSize() != (DUInt32)kSsSize)
        {
            outSs.SecureWipe();
            outCt = DBuffer();
            return false;
        }
        if (!EncapsulateRandom(ek.GetBuf(), outCt.GetBuf(), outSs.GetBuf()))
        {
            outSs.SecureWipe();
            outCt = DBuffer();
            return false;
        }
        return true;
    }

    static DBool DecapsulateBuf(const DBuffer& dk, const DBuffer& ct, DBuffer& outSs)
    {
        outSs.SecureWipe();
        if (dk.GetSize() != (DUInt32)kDkSize || ct.GetSize() != (DUInt32)kCtSize) return false;
        outSs = DBuffer((DUInt32)kSsSize);
        if (outSs.GetSize() != (DUInt32)kSsSize)
        {
            outSs.SecureWipe();
            return false;
        }
        if (!Decapsulate(dk.GetBuf(), ct.GetBuf(), outSs.GetBuf()))
        {
            outSs.SecureWipe();
            return false;
        }
        return true;
    }

    static DInt32 SelfTest() noexcept
    {
        // 1. NTT / INTT round-trip
        Poly p, p2;
        for (DInt32 i = 0; i < kN; i++)
        {
            p[i] = (DInt16)((i * 7 + 13) % kQ);
            p2[i] = p[i];
        }
        PolyNTT(p2);
        PolyInvNTT(p2);
        for (DInt32 i = 0; i < kN; i++)
        {
            if (p[i] != p2[i]) return 1;
        }

        // 2. BaseCaseMultiply vs schoolbook mod (X^256 + 1)
        Poly a, b, sch, aN, bN, cN;
        for (DInt32 i = 0; i < kN; i++)
        {
            a[i] = (DInt16)((i * 3 + 1) % kQ);
            b[i] = (DInt16)((i * 5 + 2) % kQ);
            sch[i] = 0;
            aN[i] = a[i];
            bN[i] = b[i];
        }
        for (DInt32 i = 0; i < kN; i++)
        {
            for (DInt32 j = 0; j < kN; j++)
            {
                DInt32 idx = i + j;
                DInt32 sgn = 1;
                if (idx >= kN)
                {
                    idx -= kN;
                    sgn = -1;
                }
                sch[idx] = CModQ((DInt32)sch[idx] + sgn * (DInt32)a[i] * b[j]);
            }
        }
        PolyNTT(aN);
        PolyNTT(bN);
        PolyBaseMul(cN, aN, bN);
        PolyInvNTT(cN);
        for (DInt32 i = 0; i < kN; i++)
        {
            if (cN[i] != sch[i]) return 2;
        }

        // 3. K-PKE round-trip
        DByte d[32], msg[32], coins[32], msg_out[32];
        for (DInt32 i = 0; i < 32; i++)
        {
            d[i] = (DByte)(0x11 + i);
            msg[i] = (DByte)(0xBB ^ i);
            coins[i] = (DByte)(0xCC ^ i);
        }
        DByte ek_pke[kEkSize];
        DByte sk_pke[kSkPkeSize];
        DByte ct_pke[kCtSize];
        KPKE_KeyGen(d, ek_pke, sk_pke);
        KPKE_Encrypt(ek_pke, msg, coins, ct_pke);
        KPKE_Decrypt(sk_pke, ct_pke, msg_out);

        DInt32 rc = DSecureCompare::Equal(msg, msg_out, 32) ? 0 : 3;
        DSecureZero(d, sizeof(d));
        DSecureZero(msg, sizeof(msg));
        DSecureZero(coins, sizeof(coins));
        DSecureZero(msg_out, sizeof(msg_out));
        DSecureZero(sk_pke, sizeof(sk_pke));
        return rc;
    }
};

}  // namespace DMLKEMDetail
