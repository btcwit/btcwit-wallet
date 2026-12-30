//
//  DMisc.cpp
//
//  Created by BTCWit Contributors on 06/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//

#include "DMisc.h"
#include "Base/DAPI_Native.h"
#include "Base/DBuffer.h"
#include "Base/DStdLib.h"
#include "Base/DTime.h"
#include "Base/DProcess.h"


namespace
{
struct _DMiscXoshiro256
{
    DUInt64 s[4];
    DBool seeded;
};

static thread_local _DMiscXoshiro256 s_tlsRng = { { 0ULL, 0ULL, 0ULL, 0ULL }, false };

static D_FORCE_INLINE DUInt64 _SplitMix64(DUInt64* state)
{
    DUInt64 z = (*state += D_MAKE_UINT64(0x9E3779B9, 7F4A7C15));
    z = (z ^ (z >> 30)) * D_MAKE_UINT64(0xBF58476D, 1CE4E5B9);
    z = (z ^ (z >> 27)) * D_MAKE_UINT64(0x94D049BB, 133111EB);
    return z ^ (z >> 31);
}

static D_FORCE_INLINE DUInt64 _Rotl64(DUInt64 x, DInt32 k)
{
    return (x << k) | (x >> (64 - k));
}

static DVoid _SeedTlsRngFallback(_DMiscXoshiro256& rng, DUInt64 seed)
{
    DUInt64 sm = seed;
    rng.s[0] = _SplitMix64(&sm);
    rng.s[1] = _SplitMix64(&sm);
    rng.s[2] = _SplitMix64(&sm);
    rng.s[3] = _SplitMix64(&sm);
    if ((rng.s[0] | rng.s[1] | rng.s[2] | rng.s[3]) == 0ULL)
    {
        rng.s[0] = 1ULL;
    }
    rng.seeded = true;
}

static D_FORCE_INLINE _DMiscXoshiro256& _GetTlsRng()
{
    _DMiscXoshiro256& rng = s_tlsRng;
    if (D_UNLIKELY(!rng.seeded))
    {
        if (!DBaseAPI::SecureRandom(rng.s, sizeof(rng.s)) || (rng.s[0] | rng.s[1] | rng.s[2] | rng.s[3]) == 0ULL)
        {
            DUInt64 entropy = DBaseAPI::MonotonicNs() ^ ((DUInt64)DProcess::MyPid() << 32) ^
                              (DUInt64)DTime::GetUnixTimeStamp32() ^ (DUInt64)(DSizeT)&rng;
            _SeedTlsRngFallback(rng, entropy);
        }
        else
        {
            rng.seeded = true;
        }
    }
    return rng;
}

static D_FORCE_INLINE DUInt64 _NextXoshiro256(_DMiscXoshiro256& rng)
{
    const DUInt64 result = _Rotl64(rng.s[1] * 5ULL, 7) * 9ULL;
    const DUInt64 t = rng.s[1] << 17;

    rng.s[2] ^= rng.s[0];
    rng.s[3] ^= rng.s[1];
    rng.s[1] ^= rng.s[2];
    rng.s[0] ^= rng.s[3];

    rng.s[2] ^= t;
    rng.s[3] = _Rotl64(rng.s[3], 45);
    return result;
}

static DStringA _FormatScaledBytes(DUInt64 bytes, DUInt64 unit, DCStr suffix)
{
    const DUInt64 whole = bytes / unit;
    const DUInt64 rem = bytes % unit;
    // unit 最大为 2^50 (PB), rem * 100 < 100 * 2^50 < 2^57 < 2^64, 绝不溢出。
    const DUInt64 frac = (rem * 100ULL) / unit;

    DChar numBuf[24];
    DInt32 numLenI = 0;
    DChar* numStart = DStdLib::U64ToDecChars(numBuf + sizeof(numBuf), whole, &numLenI);
    const DSizeT numLen = (DSizeT)numLenI;

    DChar out[48];
    DStdLib::memcpy(out, numStart, numLen);
    DSizeT pos = numLen;
    out[pos++] = '.';
    if (frac == 0ULL)
    {
        out[pos++] = '0';
    }
    else
    {
        out[pos++] = (DChar)('0' + (frac / 10ULL));
        out[pos++] = (DChar)('0' + (frac % 10ULL));
    }
    out[pos++] = ' ';
    for (DCStr s = suffix; *s != '\0'; ++s)
    {
        out[pos++] = *s;
    }
    out[pos] = '\0';
    return DStringA(out);
}
}  // namespace


DVoid DMisc::SRand(DUInt64 seed)
{
    _SeedTlsRngFallback(s_tlsRng, seed);
}

DUInt64 DMisc::RandUInt64()
{
    return _NextXoshiro256(_GetTlsRng());
}

DUInt32 DMisc::Rand()
{
    return (DUInt32)(_NextXoshiro256(_GetTlsRng()) >> 32);
}

DUInt32 DMisc::RandRange(DUInt32 bound)
{
    if (bound <= 1u) return 0u;
    // Lemire 无除法快速无偏区间映射: 仅在低 32 位落入 < threshold 小尾区时重抽, 严格 0 模偏差。
    DUInt64 m = (DUInt64)DMisc::Rand() * (DUInt64)bound;
    DUInt32 l = (DUInt32)m;
    if (D_UNLIKELY(l < bound))
    {
        const DUInt32 threshold = (0u - bound) % bound;
        while (l < threshold)
        {
            m = (DUInt64)DMisc::Rand() * (DUInt64)bound;
            l = (DUInt32)m;
        }
    }
    return (DUInt32)(m >> 32);
}

DDouble DMisc::RandDouble()
{
    // 取高 53 位乘 2^-53, 均匀覆盖 [0.0, 1.0) 内全部 2^53 个二进分数格点。
    return (DDouble)(DMisc::RandUInt64() >> 11) * (1.0 / 9007199254740992.0);
}

DUInt16 DMisc::Random16()
{
    return (DUInt16)(DMisc::Rand() >> 16);
}

DUInt32 DMisc::Random32()
{
    return DMisc::Rand();
}

DUInt64 DMisc::Random64()
{
    return DMisc::RandUInt64();
}

char DMisc::RandomChar()
{
    return (char)('a' + DMisc::RandRange(26u));
}

DStringA DMisc::RandomName(DUInt32 chlen)
{
    DStringA strRet;
    if (chlen == 0 || chlen > (DUInt32)D_INT_MAX) return strRet;
    DUInt32 nLetters = (chlen > 4) ? (chlen - 4) : 0;
    DStringA strName;
    if (nLetters > 0)
    {
        DChar* pBuf = strName.GetBufferSetLength((DInt32)nLetters);
        if (!pBuf) return strRet;
        for (DUInt32 i = 0; i < nLetters; i++)
        {
            strName.SetAt(i, DMisc::RandomChar());
        }
    }
    int num = (int)DMisc::RandRange(10000u);

    strRet.Format("%s%04d", strName.GetStr(), num);
    return strRet;
}

DStringA DMisc::RandomPwd(DUInt32 chlen)
{
    if (chlen == 0 || chlen > (DUInt32)(D_INT_MAX / 2)) return DStringA();
    DBuffer buf(chlen);
    if (buf.GetSize() != chlen) return DStringA();
    // 密码生成必须 fail-closed: 直接校验 OS CSPRNG, 绝不静默降级至可预测 LCG。
    if (!DBaseAPI::SecureRandom(buf.GetBuf(), chlen)) return DStringA();
    return buf.ToHexString();
}

DStringA DMisc::RandomStr(DUInt32 chlen)
{
    DStringA str;
    if (chlen == 0 || chlen > (DUInt32)D_INT_MAX) return str;
    DChar* pBuf = str.GetBufferSetLength((DInt32)chlen);
    if (!pBuf) return str;
    for (DUInt32 i = 0; i < chlen; i++)
    {
        str.SetAt(i, DMisc::RandomChar());
    }
    return str;
}

// 单位选择的门槛 (保持历史逐值等价门槛: 21 / 20972 / 21474837, 避免 bytes*100 溢出)。
DStringA DMisc::ByteToNiceString(DUInt64 bytes)
{
    const DUInt64 kKiB = 1024ULL;
    const DUInt64 kMiB = kKiB * 1024ULL;
    const DUInt64 kGiB = kMiB * 1024ULL;

    if (bytes >= (2 * kGiB + 99) / 100) return DMisc::ByteToGBString(bytes);
    if (bytes >= (2 * kMiB + 99) / 100) return DMisc::ByteToMBString(bytes);
    if (bytes >= (2 * kKiB + 99) / 100) return DMisc::ByteToKBString(bytes);

    DChar numBuf[24];
    DInt32 numLenI = 0;
    DChar* numStart = DStdLib::U64ToDecChars(numBuf + sizeof(numBuf), bytes, &numLenI);
    const DSizeT numLen = (DSizeT)numLenI;
    DChar out[32];
    DStdLib::memcpy(out, numStart, numLen);
    out[numLen] = ' ';
    out[numLen + 1] = 'B';
    out[numLen + 2] = '\0';
    return DStringA(out);
}

DStringA DMisc::FormatBytes(DUInt64 nBytes)
{
    const DUInt64 kKiB = 1024ULL;
    const DUInt64 kMiB = kKiB * 1024ULL;
    const DUInt64 kGiB = kMiB * 1024ULL;
    const DUInt64 kTiB = kGiB * 1024ULL;
    const DUInt64 kPiB = kTiB * 1024ULL;

    if (nBytes >= kPiB) return _FormatScaledBytes(nBytes, kPiB, "PB");
    if (nBytes >= kTiB) return _FormatScaledBytes(nBytes, kTiB, "TB");
    if (nBytes >= kGiB) return _FormatScaledBytes(nBytes, kGiB, "GB");
    if (nBytes >= kMiB) return _FormatScaledBytes(nBytes, kMiB, "MB");
    if (nBytes >= kKiB) return _FormatScaledBytes(nBytes, kKiB, "KB");

    DChar numBuf[24];
    DInt32 numLenI = 0;
    DChar* numStart = DStdLib::U64ToDecChars(numBuf + sizeof(numBuf), nBytes, &numLenI);
    const DSizeT numLen = (DSizeT)numLenI;
    DChar out[32];
    DStdLib::memcpy(out, numStart, numLen);
    out[numLen] = ' ';
    out[numLen + 1] = 'B';
    out[numLen + 2] = '\0';
    return DStringA(out);
}

DStringA DMisc::ByteToKBString(DUInt64 bytes)
{
    return _FormatScaledBytes(bytes, 1024ULL, "KB");
}

DStringA DMisc::ByteToMBString(DUInt64 bytes)
{
    return _FormatScaledBytes(bytes, 1024ULL * 1024ULL, "MB");
}

DStringA DMisc::ByteToGBString(DUInt64 bytes)
{
    return _FormatScaledBytes(bytes, 1024ULL * 1024ULL * 1024ULL, "GB");
}


static DUInt64 _AbsInt64ToU64(DInt64 v)
{
    return (v < 0) ? (0ULL - (DUInt64)v) : (DUInt64)v;
}

static DUInt64 _GcdU64(DUInt64 a, DUInt64 b)
{
    while (b != 0ULL)
    {
        DUInt64 t = a % b;
        a = b;
        b = t;
    }
    return a;
}

DInt32 DMisc::GCD(DInt32 x, DInt32 y)
{
    DUInt64 g = _GcdU64(_AbsInt64ToU64((DInt64)x), _AbsInt64ToU64((DInt64)y));
    if (g > (DUInt64)D_INT_MAX) return D_INT_MAX;
    return (DInt32)g;
}

DInt64 DMisc::GCD64(DInt64 x, DInt64 y)
{
    DUInt64 g = _GcdU64(_AbsInt64ToU64(x), _AbsInt64ToU64(y));
    if (g > (DUInt64)D_INT64_MAX) return D_INT64_MAX;
    return (DInt64)g;
}

DInt64 DMisc::LCM(DInt64 x, DInt64 y)
{
    if (x == 0 || y == 0) return 0;
    DUInt64 a = _AbsInt64ToU64(x);
    DUInt64 b = _AbsInt64ToU64(y);
    DUInt64 g = _GcdU64(a, b);
    DUInt64 q = a / g;
    if (q > (DUInt64)D_INT64_MAX / b) return D_INT64_MAX;
    return (DInt64)(q * b);
}

DBool DMisc::IsCoPrime(DInt32 x, DInt32 y)
{
    return (_GcdU64(_AbsInt64ToU64((DInt64)x), _AbsInt64ToU64((DInt64)y)) == 1ULL);
}
