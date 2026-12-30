//
//  DDigest.cpp
//
//  Created by BTCWit Contributors on 20/05/2018 for Dream.
//  Copyright 2018. All rights reserved.
//

#include "DDigest.h"
#include "DSHANI.h"
#include "DSHAARM.h"
#include "Base/DBuffer.h"
#include "Base/DByteOrder.h"
#include "Base/DChecksum.h"
#include "Base/DMemAlloc.h"
#include "Base/DStdLib.h"
#include "Crypt/Misc/DCPUFeature.h"

//////////////////////////////////////////////////////////////////////////////////////////
// CRC32 / CRC32C / Adler32 / Checksum

DUInt32 DDigest::GetCRC32(const DByte* pBuf, DInt32 nLen, DUInt32 initCRC)
{
    return DChecksum::CRC32(pBuf, nLen, initCRC);
}

DUInt32 DDigest::GetCRC32C(const DByte* pBuf, DInt32 nLen, DUInt32 initCRC)
{
    return DChecksum::CRC32C(pBuf, nLen, initCRC);
}

DUInt32 DDigest::GetAdler32(const DByte* pBuf, DInt32 nLen, DUInt32 initAdler32)
{
    return DChecksum::Adler32(pBuf, nLen, initAdler32);
}

DUInt32 DDigest::GetChecksum(const DByte* pBuf, DInt32 nLen)
{
    if (pBuf == NULL || nLen <= 0) return 0;
    DUInt32 sum = 0;
    for (DInt32 i = 0; i < nLen; i++)
    {
        sum += pBuf[i];
    }
    return sum;
}

/////////////////////////////////////////////////////////////////////////////////////////////
// Internal Helpers & Constants

namespace
{

static D_FORCE_INLINE DUInt32 _Rol32(DUInt32 x, DUInt32 n) noexcept
{
    return (x << n) | (x >> (32u - n));
}

static D_FORCE_INLINE DUInt32 _Ror32(DUInt32 x, DUInt32 n) noexcept
{
    return (x >> n) | (x << (32u - n));
}

static D_FORCE_INLINE DUInt64 _Ror64(DUInt64 x, DUInt32 n) noexcept
{
    return (x >> n) | (x << (64u - n));
}

// MD5 constants (RFC 1321)
static const DUInt32 kMD5K[64] = {
    0xD76AA478u, 0xE8C7B756u, 0x242070DBu, 0xC1BDCEEEu, 0xF57C0FAFu, 0x4787C62Au, 0xA8304613u, 0xFD469501u,
    0x698098D8u, 0x8B44F7AFu, 0xFFFF5BB1u, 0x895CD7BEu, 0x6B901122u, 0xFD987193u, 0xA679438Eu, 0x49B40821u,
    0xF61E2562u, 0xC040B340u, 0x265E5A51u, 0xE9B6C7AAu, 0xD62F105Du, 0x02441453u, 0xD8A1E681u, 0xE7D3FBC8u,
    0x21E1CDE6u, 0xC33707D6u, 0xF4D50D87u, 0x455A14EDu, 0xA9E3E905u, 0xFCEFA3F8u, 0x676F02D9u, 0x8D2A4C8Au,
    0xFFFA3942u, 0x8771F681u, 0x6D9D6122u, 0xFDE5380Cu, 0xA4BEEA44u, 0x4BDECFA9u, 0xF6BB4B60u, 0xBEBFBC70u,
    0x289B7EC6u, 0xEAA127FAu, 0xD4EF3085u, 0x04881D05u, 0xD9D4D039u, 0xE6DB99E5u, 0x1FA27CF8u, 0xC4AC5665u,
    0xF4292244u, 0x432AFF97u, 0xAB9423A7u, 0xFC93A039u, 0x655B59C3u, 0x8F0CCC92u, 0xFFEFF47Du, 0x85845DD1u,
    0x6FA87E4Fu, 0xFE2CE6E0u, 0xA3014314u, 0x4E0811A1u, 0xF7537E82u, 0xBD3AF235u, 0x2AD7D2BBu, 0xEB86D391u
};

// Stored via HostToLE32 so raw memory bytes of hash[0..3] match RFC 1321 LE digest bytes on both LE and BE hosts.
static constexpr DUInt32 kMD5Init[4] = { DByteOrder::HostToLE32(0x67452301u), DByteOrder::HostToLE32(0xefcdab89u),
                                         DByteOrder::HostToLE32(0x98badcfeu), DByteOrder::HostToLE32(0x10325476u) };

// Stored via HostToBE32 so raw memory bytes of hash[] match FIPS 180-4 BE digest bytes on both LE and BE hosts.
static constexpr DUInt32 kSHA1Init[5] = { DByteOrder::HostToBE32(0x67452301u), DByteOrder::HostToBE32(0xefcdab89u),
                                          DByteOrder::HostToBE32(0x98badcfeu), DByteOrder::HostToBE32(0x10325476u),
                                          DByteOrder::HostToBE32(0xc3d2e1f0u) };

// FIPS 180-4 §5.3.2 SHA-224 initial hash values (stored BE in memory).
static constexpr DUInt32 kSHA224Init[8] = { DByteOrder::HostToBE32(0xc1059ed8u), DByteOrder::HostToBE32(0x367cd507u),
                                            DByteOrder::HostToBE32(0x3070dd17u), DByteOrder::HostToBE32(0xf70e5939u),
                                            DByteOrder::HostToBE32(0xffc00b31u), DByteOrder::HostToBE32(0x68581511u),
                                            DByteOrder::HostToBE32(0x64f98fa7u), DByteOrder::HostToBE32(0xbefa4fa4u) };

// FIPS 180-4 §5.3.3 SHA-256 initial hash values (stored BE in memory).
static constexpr DUInt32 kSHA256Init[8] = { DByteOrder::HostToBE32(0x6a09e667u), DByteOrder::HostToBE32(0xbb67ae85u),
                                            DByteOrder::HostToBE32(0x3c6ef372u), DByteOrder::HostToBE32(0xa54ff53au),
                                            DByteOrder::HostToBE32(0x510e527fu), DByteOrder::HostToBE32(0x9b05688cu),
                                            DByteOrder::HostToBE32(0x1f83d9abu), DByteOrder::HostToBE32(0x5be0cd19u) };

static const DUInt32 kSHA256K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static const DUInt64 kSHA512Init[8] = { 0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
                                        0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
                                        0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL };

static const DUInt64 kSHA384Init[8] = { 0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL, 0x9159015a3070dd17ULL,
                                        0x152fecd8f70e5939ULL, 0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL,
                                        0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL };

static const DUInt64 kSHA512_256Init[8] = { 0x22312194FC2BF72CULL, 0x9F555FA3C84C64C2ULL, 0x2393B86B6F53B151ULL,
                                            0x963877195940EABDULL, 0x96283EE2A88EFFE3ULL, 0xBE5E1E2553863992ULL,
                                            0x2B0199FC2C85B8AAULL, 0x0EB72DDC81C52CA2ULL };

static const DUInt64 kSHA512_224Init[8] = { 0x8C3D37C819544DA2ULL, 0x73E1996689DCD4D6ULL, 0x1DFAB7AE32FF9C82ULL,
                                            0x679DD514582F9FCFULL, 0x0F6D2B697BD44DA8ULL, 0x77E36F7304C48942ULL,
                                            0x3F9D85A86A1D36C8ULL, 0x1112E6AD91D692A1ULL };

static const DUInt64 kSHA512K[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL, 0x3956c25bf348b538ULL,
    0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL, 0xd807aa98a3030242ULL, 0x12835b0145706fbeULL,
    0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL, 0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL,
    0xc19bf174cf692694ULL, 0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL, 0x983e5152ee66dfabULL,
    0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL, 0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL, 0x142929670a0e6e70ULL, 0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL,
    0x53380d139d95b3dfULL, 0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL, 0xd192e819d6ef5218ULL,
    0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL, 0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL,
    0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL, 0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL,
    0x682e6ff3d6b2b8a3ULL, 0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL, 0xca273eceea26619cULL,
    0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL, 0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL,
    0x113f9804bef90daeULL, 0x1b710b35131c471bULL, 0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL,
    0x431d67c49c100d4cULL, 0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

static D_FORCE_INLINE DUInt32 _MD5F(DUInt32 x, DUInt32 y, DUInt32 z) noexcept
{
    return z ^ (x & (y ^ z));
}
static D_FORCE_INLINE DUInt32 _MD5G(DUInt32 x, DUInt32 y, DUInt32 z) noexcept
{
    return y ^ (z & (x ^ y));
}
static D_FORCE_INLINE DUInt32 _MD5H(DUInt32 x, DUInt32 y, DUInt32 z) noexcept
{
    return x ^ y ^ z;
}
static D_FORCE_INLINE DUInt32 _MD5I(DUInt32 x, DUInt32 y, DUInt32 z) noexcept
{
    return y ^ (x | ~z);
}

static DVoid _MD5Blocks(const DByte* blocks, DSizeT numBlocks, DUInt32 hash[MD5_RESULT_SIZE])
{
    if (blocks == NULL || hash == NULL || numBlocks == 0) return;

    DUInt32 s0 = DByteOrder::LEToHost32(hash[0]);
    DUInt32 s1 = DByteOrder::LEToHost32(hash[1]);
    DUInt32 s2 = DByteOrder::LEToHost32(hash[2]);
    DUInt32 s3 = DByteOrder::LEToHost32(hash[3]);
    DUInt32 x[16];

#define MD5_R(FN, a, b, c, d, k, s, i)                    \
    do                                                    \
    {                                                     \
        (a) += FN((b), (c), (d)) + x[k] + kMD5K[(i) - 1]; \
        (a) = _Rol32((a), (s)) + (b);                     \
    } while (0)

    for (DSizeT blk = 0; blk < numBlocks; blk++, blocks += 64)
    {
        for (DInt32 j = 0; j < 16; j++)
            x[j] = DByteOrder::LoadLE32(blocks + j * 4);

        DUInt32 a = s0, b = s1, c = s2, d = s3;

        MD5_R(_MD5F, a, b, c, d, 0, 7, 1);
        MD5_R(_MD5F, d, a, b, c, 1, 12, 2);
        MD5_R(_MD5F, c, d, a, b, 2, 17, 3);
        MD5_R(_MD5F, b, c, d, a, 3, 22, 4);
        MD5_R(_MD5F, a, b, c, d, 4, 7, 5);
        MD5_R(_MD5F, d, a, b, c, 5, 12, 6);
        MD5_R(_MD5F, c, d, a, b, 6, 17, 7);
        MD5_R(_MD5F, b, c, d, a, 7, 22, 8);
        MD5_R(_MD5F, a, b, c, d, 8, 7, 9);
        MD5_R(_MD5F, d, a, b, c, 9, 12, 10);
        MD5_R(_MD5F, c, d, a, b, 10, 17, 11);
        MD5_R(_MD5F, b, c, d, a, 11, 22, 12);
        MD5_R(_MD5F, a, b, c, d, 12, 7, 13);
        MD5_R(_MD5F, d, a, b, c, 13, 12, 14);
        MD5_R(_MD5F, c, d, a, b, 14, 17, 15);
        MD5_R(_MD5F, b, c, d, a, 15, 22, 16);

        MD5_R(_MD5G, a, b, c, d, 1, 5, 17);
        MD5_R(_MD5G, d, a, b, c, 6, 9, 18);
        MD5_R(_MD5G, c, d, a, b, 11, 14, 19);
        MD5_R(_MD5G, b, c, d, a, 0, 20, 20);
        MD5_R(_MD5G, a, b, c, d, 5, 5, 21);
        MD5_R(_MD5G, d, a, b, c, 10, 9, 22);
        MD5_R(_MD5G, c, d, a, b, 15, 14, 23);
        MD5_R(_MD5G, b, c, d, a, 4, 20, 24);
        MD5_R(_MD5G, a, b, c, d, 9, 5, 25);
        MD5_R(_MD5G, d, a, b, c, 14, 9, 26);
        MD5_R(_MD5G, c, d, a, b, 3, 14, 27);
        MD5_R(_MD5G, b, c, d, a, 8, 20, 28);
        MD5_R(_MD5G, a, b, c, d, 13, 5, 29);
        MD5_R(_MD5G, d, a, b, c, 2, 9, 30);
        MD5_R(_MD5G, c, d, a, b, 7, 14, 31);
        MD5_R(_MD5G, b, c, d, a, 12, 20, 32);

        MD5_R(_MD5H, a, b, c, d, 5, 4, 33);
        MD5_R(_MD5H, d, a, b, c, 8, 11, 34);
        MD5_R(_MD5H, c, d, a, b, 11, 16, 35);
        MD5_R(_MD5H, b, c, d, a, 14, 23, 36);
        MD5_R(_MD5H, a, b, c, d, 1, 4, 37);
        MD5_R(_MD5H, d, a, b, c, 4, 11, 38);
        MD5_R(_MD5H, c, d, a, b, 7, 16, 39);
        MD5_R(_MD5H, b, c, d, a, 10, 23, 40);
        MD5_R(_MD5H, a, b, c, d, 13, 4, 41);
        MD5_R(_MD5H, d, a, b, c, 0, 11, 42);
        MD5_R(_MD5H, c, d, a, b, 3, 16, 43);
        MD5_R(_MD5H, b, c, d, a, 6, 23, 44);
        MD5_R(_MD5H, a, b, c, d, 9, 4, 45);
        MD5_R(_MD5H, d, a, b, c, 12, 11, 46);
        MD5_R(_MD5H, c, d, a, b, 15, 16, 47);
        MD5_R(_MD5H, b, c, d, a, 2, 23, 48);

        MD5_R(_MD5I, a, b, c, d, 0, 6, 49);
        MD5_R(_MD5I, d, a, b, c, 7, 10, 50);
        MD5_R(_MD5I, c, d, a, b, 14, 15, 51);
        MD5_R(_MD5I, b, c, d, a, 5, 21, 52);
        MD5_R(_MD5I, a, b, c, d, 12, 6, 53);
        MD5_R(_MD5I, d, a, b, c, 3, 10, 54);
        MD5_R(_MD5I, c, d, a, b, 10, 15, 55);
        MD5_R(_MD5I, b, c, d, a, 1, 21, 56);
        MD5_R(_MD5I, a, b, c, d, 8, 6, 57);
        MD5_R(_MD5I, d, a, b, c, 15, 10, 58);
        MD5_R(_MD5I, c, d, a, b, 6, 15, 59);
        MD5_R(_MD5I, b, c, d, a, 13, 21, 60);
        MD5_R(_MD5I, a, b, c, d, 4, 6, 61);
        MD5_R(_MD5I, d, a, b, c, 11, 10, 62);
        MD5_R(_MD5I, c, d, a, b, 2, 15, 63);
        MD5_R(_MD5I, b, c, d, a, 9, 21, 64);

        s0 += a;
        s1 += b;
        s2 += c;
        s3 += d;
    }

#undef MD5_R

    hash[0] = DByteOrder::HostToLE32(s0);
    hash[1] = DByteOrder::HostToLE32(s1);
    hash[2] = DByteOrder::HostToLE32(s2);
    hash[3] = DByteOrder::HostToLE32(s3);
    DSecureZero(x, sizeof(x));
}

static D_FORCE_INLINE DUInt32 _Ch32(DUInt32 x, DUInt32 y, DUInt32 z) noexcept
{
    return z ^ (x & (y ^ z));
}
static D_FORCE_INLINE DUInt32 _Parity32(DUInt32 x, DUInt32 y, DUInt32 z) noexcept
{
    return x ^ y ^ z;
}
static D_FORCE_INLINE DUInt32 _Maj32(DUInt32 x, DUInt32 y, DUInt32 z) noexcept
{
    return (x & y) | (z & (x | y));
}
static D_FORCE_INLINE DUInt32 _SHA256BigS0(DUInt32 x) noexcept
{
    return _Ror32(x, 2) ^ _Ror32(x, 13) ^ _Ror32(x, 22);
}
static D_FORCE_INLINE DUInt32 _SHA256BigS1(DUInt32 x) noexcept
{
    return _Ror32(x, 6) ^ _Ror32(x, 11) ^ _Ror32(x, 25);
}
static D_FORCE_INLINE DUInt32 _SHA256LitS0(DUInt32 x) noexcept
{
    return _Ror32(x, 7) ^ _Ror32(x, 18) ^ (x >> 3);
}
static D_FORCE_INLINE DUInt32 _SHA256LitS1(DUInt32 x) noexcept
{
    return _Ror32(x, 17) ^ _Ror32(x, 19) ^ (x >> 10);
}

static D_FORCE_INLINE DUInt64 _Ch64(DUInt64 x, DUInt64 y, DUInt64 z) noexcept
{
    return z ^ (x & (y ^ z));
}
static D_FORCE_INLINE DUInt64 _Maj64(DUInt64 x, DUInt64 y, DUInt64 z) noexcept
{
    return (x & y) | (z & (x | y));
}
static D_FORCE_INLINE DUInt64 _SHA512BigS0(DUInt64 x) noexcept
{
    return _Ror64(x, 28) ^ _Ror64(x, 34) ^ _Ror64(x, 39);
}
static D_FORCE_INLINE DUInt64 _SHA512BigS1(DUInt64 x) noexcept
{
    return _Ror64(x, 14) ^ _Ror64(x, 18) ^ _Ror64(x, 41);
}
static D_FORCE_INLINE DUInt64 _SHA512LitS0(DUInt64 x) noexcept
{
    return _Ror64(x, 1) ^ _Ror64(x, 8) ^ (x >> 7);
}
static D_FORCE_INLINE DUInt64 _SHA512LitS1(DUInt64 x) noexcept
{
    return _Ror64(x, 19) ^ _Ror64(x, 61) ^ (x >> 6);
}

static DVoid _DispatchSHA1Blocks(const DByte* blocks, DSizeT numBlocks, DUInt32 hash[SHA1_RESULT_SIZE])
{
    if (numBlocks == 0) return;
    if (DCPUFeature::HasSHAExt())
    {
        DSHANI::SHA1_Blocks(blocks, numBlocks, hash);
        return;
    }
    if (DCPUFeature::HasARMSHA1())
    {
        DSHAARM::SHA1_Blocks(blocks, numBlocks, hash);
        return;
    }
    DDigest::ScalarSHA1Blocks(blocks, numBlocks, hash);
}

static DVoid _DispatchSHA256Blocks(const DByte* blocks, DSizeT numBlocks, DUInt32 hash[SHA256_RESULT_SIZE])
{
    if (numBlocks == 0) return;
    if (DCPUFeature::HasSHAExt())
    {
        DSHANI::SHA256_Blocks(blocks, numBlocks, hash);
        return;
    }
    if (DCPUFeature::HasAVX2())
    {
        DSHANI::SHA256_Blocks_AVX2(blocks, numBlocks, hash);
        return;
    }
    if (DCPUFeature::HasARMSHA256())
    {
        DSHAARM::SHA256_Blocks(blocks, numBlocks, hash);
        return;
    }
    DDigest::ScalarSHA256Blocks(blocks, numBlocks, hash);
}

static DVoid _DispatchSHA512Blocks(const DByte* blocks, DSizeT numBlocks, DUInt64 hash[SHA512_RESULT_SIZE])
{
    if (numBlocks == 0) return;
    if (DCPUFeature::HasAVX2())
    {
        DSHANI::SHA512_Blocks_AVX2(blocks, numBlocks, hash);
        return;
    }
    if (DCPUFeature::HasARMSHA512())
    {
        DSHAARM::SHA512_Blocks(blocks, numBlocks, hash);
        return;
    }
    DDigest::ScalarSHA512Blocks(blocks, numBlocks, hash);
}

static DVoid _DispatchCtxBlocks(DDigest_ctx* ctx, const DByte* blocks, DSizeT numBlocks)
{
    if (numBlocks == 0 || ctx->block_operate == NULL) return;
    if (ctx->block_operate == DDigest::sha256_block_operate)
    {
        _DispatchSHA256Blocks(blocks, numBlocks, ctx->hash);
    }
    else if (ctx->block_operate == DDigest::sha1_block_operate)
    {
        _DispatchSHA1Blocks(blocks, numBlocks, ctx->hash);
    }
    else if (ctx->block_operate == DDigest::md5_block_operate)
    {
        _MD5Blocks(blocks, numBlocks, ctx->hash);
    }
    else
    {
        for (DSizeT i = 0; i < numBlocks; i++)
        {
            ctx->block_operate(blocks + i * DIGEST_BLOCK_SIZE, ctx->hash);
        }
    }
}

static DVoid _SHA256Or224Span(const DByte* input, DSizeT len, DUInt32 stateOut[8], const DUInt32 init[8])
{
    DUInt32 state[8];
    for (DInt32 i = 0; i < 8; i++)
        state[i] = init[i];

    const DUInt64 length_in_bits = (DUInt64)len * 8ULL;
    const DSizeT fullBlocks = len / 64u;
    if (fullBlocks > 0)
    {
        _DispatchSHA256Blocks(input, fullBlocks, state);
        input += fullBlocks * 64u;
        len -= fullBlocks * 64u;
    }

    DByte padded[128];
    DMemZero(padded, sizeof(padded));
    if (len > 0) DStdLib::memcpy(padded, input, len);
    padded[len] = 0x80u;

    if (len >= 56u)
    {
        DByteOrder::StoreBE64(padded + 120, length_in_bits);
        _DispatchSHA256Blocks(padded, 2, state);
    }
    else
    {
        DByteOrder::StoreBE64(padded + 56, length_in_bits);
        _DispatchSHA256Blocks(padded, 1, state);
    }

    for (DInt32 i = 0; i < 8; i++)
        stateOut[i] = state[i];

    DSecureZero(state, sizeof(state));
    DSecureZero(padded, sizeof(padded));
}

static DVoid _SHA512FamilySpan(const DByte* input, DSizeT len, DUInt64 stateOut[8], const DUInt64 init[8])
{
    DUInt64 state[8];
    for (DInt32 i = 0; i < 8; i++)
        state[i] = init[i];

    const DUInt64 bitsLo = ((DUInt64)len) << 3;
    const DUInt64 bitsHi = ((DUInt64)len) >> 61;

    const DSizeT fullBlocks = len / 128u;
    if (fullBlocks > 0)
    {
        _DispatchSHA512Blocks(input, fullBlocks, state);
        input += fullBlocks * 128u;
        len -= fullBlocks * 128u;
    }

    DByte padded[256];
    DMemZero(padded, sizeof(padded));
    if (len > 0) DStdLib::memcpy(padded, input, len);
    padded[len] = 0x80u;

    if (len >= 112u)
    {
        DByteOrder::StoreBE64(padded + 240, bitsHi);
        DByteOrder::StoreBE64(padded + 248, bitsLo);
        _DispatchSHA512Blocks(padded, 2, state);
    }
    else
    {
        DByteOrder::StoreBE64(padded + 112, bitsHi);
        DByteOrder::StoreBE64(padded + 120, bitsLo);
        _DispatchSHA512Blocks(padded, 1, state);
    }

    for (DInt32 i = 0; i < 8; i++)
        stateOut[i] = state[i];

    DSecureZero(state, sizeof(state));
    DSecureZero(padded, sizeof(padded));
}

static DVoid _InitSHA512Ctx(DDigest_sha512_ctx* ctx, const DUInt64 iv[8], DInt32 words, DInt32 bytes)
{
    if (ctx == NULL) return;
    for (DInt32 i = 0; i < 8; i++)
        ctx->hash[i] = iv[i];
    ctx->total_bits = 0;
    ctx->total_bits_hi = 0;
    DMemZero(ctx->block, SHA512_BLOCK_SIZE);
    ctx->block_len = 0;
    ctx->hash_len = words;
    ctx->finalized = false;
    ctx->digest_bytes = bytes;
}

}  // namespace

/////////////////////////////////////////////////////////////////////////////////////////////
// Scalar Reference Block Compressors (16-word sliding schedule + multi-block state residency)

DVoid DDigest::ScalarSHA1Blocks(const DByte* blocks, DSizeT numBlocks, DUInt32 hash[SHA1_RESULT_SIZE])
{
    if (blocks == NULL || hash == NULL || numBlocks == 0) return;

    DUInt32 s0 = DByteOrder::BEToHost32(hash[0]);
    DUInt32 s1 = DByteOrder::BEToHost32(hash[1]);
    DUInt32 s2 = DByteOrder::BEToHost32(hash[2]);
    DUInt32 s3 = DByteOrder::BEToHost32(hash[3]);
    DUInt32 s4 = DByteOrder::BEToHost32(hash[4]);

    DUInt32 W[16];

    for (DSizeT blk = 0; blk < numBlocks; blk++, blocks += 64)
    {
        DUInt32 a = s0, b = s1, c = s2, d = s3, e = s4;

        for (DInt32 t = 0; t < 16; t++)
        {
            const DUInt32 wt = DByteOrder::LoadBE32(blocks + t * 4);
            W[t] = wt;
            const DUInt32 T = _Rol32(a, 5) + _Ch32(b, c, d) + e + 0x5a827999u + wt;
            e = d;
            d = c;
            c = _Rol32(b, 30);
            b = a;
            a = T;
        }
        for (DInt32 t = 16; t < 20; t++)
        {
            const DUInt32 wt = _Rol32(W[(t - 3) & 15] ^ W[(t - 8) & 15] ^ W[(t - 14) & 15] ^ W[t & 15], 1);
            W[t & 15] = wt;
            const DUInt32 T = _Rol32(a, 5) + _Ch32(b, c, d) + e + 0x5a827999u + wt;
            e = d;
            d = c;
            c = _Rol32(b, 30);
            b = a;
            a = T;
        }
        for (DInt32 t = 20; t < 40; t++)
        {
            const DUInt32 wt = _Rol32(W[(t - 3) & 15] ^ W[(t - 8) & 15] ^ W[(t - 14) & 15] ^ W[t & 15], 1);
            W[t & 15] = wt;
            const DUInt32 T = _Rol32(a, 5) + _Parity32(b, c, d) + e + 0x6ed9eba1u + wt;
            e = d;
            d = c;
            c = _Rol32(b, 30);
            b = a;
            a = T;
        }
        for (DInt32 t = 40; t < 60; t++)
        {
            const DUInt32 wt = _Rol32(W[(t - 3) & 15] ^ W[(t - 8) & 15] ^ W[(t - 14) & 15] ^ W[t & 15], 1);
            W[t & 15] = wt;
            const DUInt32 T = _Rol32(a, 5) + _Maj32(b, c, d) + e + 0x8f1bbcdcu + wt;
            e = d;
            d = c;
            c = _Rol32(b, 30);
            b = a;
            a = T;
        }
        for (DInt32 t = 60; t < 80; t++)
        {
            const DUInt32 wt = _Rol32(W[(t - 3) & 15] ^ W[(t - 8) & 15] ^ W[(t - 14) & 15] ^ W[t & 15], 1);
            W[t & 15] = wt;
            const DUInt32 T = _Rol32(a, 5) + _Parity32(b, c, d) + e + 0xca62c1d6u + wt;
            e = d;
            d = c;
            c = _Rol32(b, 30);
            b = a;
            a = T;
        }

        s0 += a;
        s1 += b;
        s2 += c;
        s3 += d;
        s4 += e;
    }

    hash[0] = DByteOrder::HostToBE32(s0);
    hash[1] = DByteOrder::HostToBE32(s1);
    hash[2] = DByteOrder::HostToBE32(s2);
    hash[3] = DByteOrder::HostToBE32(s3);
    hash[4] = DByteOrder::HostToBE32(s4);
    DSecureZero(W, sizeof(W));
}

DVoid DDigest::ScalarSHA1Block(const DByte block[64], DUInt32 hash[SHA1_RESULT_SIZE])
{
    if (block == NULL || hash == NULL) return;
    ScalarSHA1Blocks(block, 1, hash);
}

DVoid DDigest::ScalarSHA256Blocks(const DByte* blocks, DSizeT numBlocks, DUInt32 hash[SHA256_RESULT_SIZE])
{
    if (blocks == NULL || hash == NULL || numBlocks == 0) return;

    DUInt32 s0 = DByteOrder::BEToHost32(hash[0]);
    DUInt32 s1 = DByteOrder::BEToHost32(hash[1]);
    DUInt32 s2 = DByteOrder::BEToHost32(hash[2]);
    DUInt32 s3 = DByteOrder::BEToHost32(hash[3]);
    DUInt32 s4 = DByteOrder::BEToHost32(hash[4]);
    DUInt32 s5 = DByteOrder::BEToHost32(hash[5]);
    DUInt32 s6 = DByteOrder::BEToHost32(hash[6]);
    DUInt32 s7 = DByteOrder::BEToHost32(hash[7]);

    DUInt32 W[16];

    for (DSizeT blk = 0; blk < numBlocks; blk++, blocks += 64)
    {
        DUInt32 a = s0, b = s1, c = s2, d = s3;
        DUInt32 e = s4, f = s5, g = s6, h = s7;

        for (DInt32 t = 0; t < 16; t++)
        {
            const DUInt32 wt = DByteOrder::LoadBE32(blocks + t * 4);
            W[t] = wt;
            const DUInt32 T1 = h + _SHA256BigS1(e) + _Ch32(e, f, g) + kSHA256K[t] + wt;
            const DUInt32 T2 = _SHA256BigS0(a) + _Maj32(a, b, c);
            h = g;
            g = f;
            f = e;
            e = d + T1;
            d = c;
            c = b;
            b = a;
            a = T1 + T2;
        }
        for (DInt32 t = 16; t < 64; t++)
        {
            const DUInt32 wt =
                _SHA256LitS1(W[(t - 2) & 15]) + W[(t - 7) & 15] + _SHA256LitS0(W[(t - 15) & 15]) + W[t & 15];
            W[t & 15] = wt;
            const DUInt32 T1 = h + _SHA256BigS1(e) + _Ch32(e, f, g) + kSHA256K[t] + wt;
            const DUInt32 T2 = _SHA256BigS0(a) + _Maj32(a, b, c);
            h = g;
            g = f;
            f = e;
            e = d + T1;
            d = c;
            c = b;
            b = a;
            a = T1 + T2;
        }

        s0 += a;
        s1 += b;
        s2 += c;
        s3 += d;
        s4 += e;
        s5 += f;
        s6 += g;
        s7 += h;
    }

    hash[0] = DByteOrder::HostToBE32(s0);
    hash[1] = DByteOrder::HostToBE32(s1);
    hash[2] = DByteOrder::HostToBE32(s2);
    hash[3] = DByteOrder::HostToBE32(s3);
    hash[4] = DByteOrder::HostToBE32(s4);
    hash[5] = DByteOrder::HostToBE32(s5);
    hash[6] = DByteOrder::HostToBE32(s6);
    hash[7] = DByteOrder::HostToBE32(s7);
    DSecureZero(W, sizeof(W));
}

DVoid DDigest::ScalarSHA256Block(const DByte block[64], DUInt32 hash[SHA256_RESULT_SIZE])
{
    if (block == NULL || hash == NULL) return;
    ScalarSHA256Blocks(block, 1, hash);
}

DVoid DDigest::ScalarSHA512Blocks(const DByte* blocks, DSizeT numBlocks, DUInt64 hash[SHA512_RESULT_SIZE])
{
    if (blocks == NULL || hash == NULL || numBlocks == 0) return;

    DUInt64 s0 = hash[0], s1 = hash[1], s2 = hash[2], s3 = hash[3];
    DUInt64 s4 = hash[4], s5 = hash[5], s6 = hash[6], s7 = hash[7];

    DUInt64 W[16];

    for (DSizeT blk = 0; blk < numBlocks; blk++, blocks += 128)
    {
        DUInt64 a = s0, b = s1, c = s2, d = s3;
        DUInt64 e = s4, f = s5, g = s6, h = s7;

        for (DInt32 t = 0; t < 16; t++)
        {
            const DUInt64 wt = DByteOrder::LoadBE64(blocks + t * 8);
            W[t] = wt;
            const DUInt64 T1 = h + _SHA512BigS1(e) + _Ch64(e, f, g) + kSHA512K[t] + wt;
            const DUInt64 T2 = _SHA512BigS0(a) + _Maj64(a, b, c);
            h = g;
            g = f;
            f = e;
            e = d + T1;
            d = c;
            c = b;
            b = a;
            a = T1 + T2;
        }
        for (DInt32 t = 16; t < 80; t++)
        {
            const DUInt64 wt =
                _SHA512LitS1(W[(t - 2) & 15]) + W[(t - 7) & 15] + _SHA512LitS0(W[(t - 15) & 15]) + W[t & 15];
            W[t & 15] = wt;
            const DUInt64 T1 = h + _SHA512BigS1(e) + _Ch64(e, f, g) + kSHA512K[t] + wt;
            const DUInt64 T2 = _SHA512BigS0(a) + _Maj64(a, b, c);
            h = g;
            g = f;
            f = e;
            e = d + T1;
            d = c;
            c = b;
            b = a;
            a = T1 + T2;
        }

        s0 += a;
        s1 += b;
        s2 += c;
        s3 += d;
        s4 += e;
        s5 += f;
        s6 += g;
        s7 += h;
    }

    hash[0] = s0;
    hash[1] = s1;
    hash[2] = s2;
    hash[3] = s3;
    hash[4] = s4;
    hash[5] = s5;
    hash[6] = s6;
    hash[7] = s7;
    DSecureZero(W, sizeof(W));
}

DVoid DDigest::ScalarSHA512Block(const DByte block[128], DUInt64 hash[SHA512_RESULT_SIZE])
{
    if (block == NULL || hash == NULL) return;
    ScalarSHA512Blocks(block, 1, hash);
}

/////////////////////////////////////////////////////////////////////////////////////////////
// Public Block Operate & Finalize Helpers

DVoid DDigest::md5_block_operate(const DByte* block, DUInt32 hash[MD5_RESULT_SIZE])
{
    if (block == NULL || hash == NULL) return;
    _MD5Blocks(block, 1, hash);
}

DVoid DDigest::sha1_block_operate(const DByte* block, DUInt32 hash[SHA1_RESULT_SIZE])
{
    if (block == NULL || hash == NULL) return;
    _DispatchSHA1Blocks(block, 1, hash);
}

DVoid DDigest::sha256_block_operate(const DByte* block, DUInt32 hash[SHA256_RESULT_SIZE])
{
    if (block == NULL || hash == NULL) return;
    _DispatchSHA256Blocks(block, 1, hash);
}

DVoid DDigest::md5_finalize(DByte* padded_block, DUInt64 length_in_bits)
{
    if (padded_block == NULL) return;
    DByteOrder::StoreLE64(padded_block + MD5_BLOCK_SIZE - 8, length_in_bits);
}

DVoid DDigest::sha1_finalize(DByte* padded_block, DUInt64 length_in_bits)
{
    if (padded_block == NULL) return;
    DByteOrder::StoreBE64(padded_block + SHA1_BLOCK_SIZE - 8, length_in_bits);
}

/////////////////////////////////////////////////////////////////////////////////////////////
// Generic Template & 32-bit Streaming API (MD5 / SHA-1 / SHA-224 / SHA-256)

DInt32 DDigest::digest_hash(const DByte* input, DInt32 len, DUInt32* hash,
                            DVoid (*block_operate)(const DByte* input, DUInt32 hash[]),
                            DVoid (*block_finalize)(DByte* block, DUInt64 length))
{
    if (hash == NULL || block_operate == NULL || block_finalize == NULL) return -1;
    if (len < 0 || (input == NULL && len > 0)) return -1;

    DByte padded_block[DIGEST_BLOCK_SIZE];
    const DUInt64 length_in_bits = (DUInt64)len * 8ULL;

    const DInt32 fullBlocks = len / DIGEST_BLOCK_SIZE;
    if (fullBlocks > 0)
    {
        if (block_operate == DDigest::sha256_block_operate)
            _DispatchSHA256Blocks(input, (DSizeT)fullBlocks, hash);
        else if (block_operate == DDigest::sha1_block_operate)
            _DispatchSHA1Blocks(input, (DSizeT)fullBlocks, hash);
        else if (block_operate == DDigest::md5_block_operate)
            _MD5Blocks(input, (DSizeT)fullBlocks, hash);
        else
        {
            for (DInt32 b = 0; b < fullBlocks; b++)
                block_operate(input + b * DIGEST_BLOCK_SIZE, hash);
        }
        input += fullBlocks * DIGEST_BLOCK_SIZE;
        len -= fullBlocks * DIGEST_BLOCK_SIZE;
    }

    DMemZero(padded_block, sizeof(padded_block));
    if (len > 0) DStdLib::memcpy(padded_block, input, (DSizeT)len);
    padded_block[len] = 0x80u;

    if (len >= INPUT_BLOCK_SIZE)
    {
        block_operate(padded_block, hash);
        DMemZero(padded_block, sizeof(padded_block));
    }

    block_finalize(padded_block, length_in_bits);
    block_operate(padded_block, hash);

    DSecureZero(padded_block, sizeof(padded_block));
    return 0;
}

DVoid DDigest::new_md5_digest(DDigest_ctx* context)
{
    if (context == NULL) return;
    DMemZero(context->hash, sizeof(context->hash));
    context->hash_len = MD5_RESULT_SIZE;
    context->input_len = 0;
    context->block_len = 0;
    context->finalized = false;
    DStdLib::memcpy(context->hash, kMD5Init, sizeof(kMD5Init));
    DMemZero(context->block, DIGEST_BLOCK_SIZE);
    context->block_operate = DDigest::md5_block_operate;
    context->block_finalize = DDigest::md5_finalize;
}

DVoid DDigest::new_sha1_digest(DDigest_ctx* context)
{
    if (context == NULL) return;
    DMemZero(context->hash, sizeof(context->hash));
    context->hash_len = SHA1_RESULT_SIZE;
    context->input_len = 0;
    context->block_len = 0;
    context->finalized = false;
    DStdLib::memcpy(context->hash, kSHA1Init, sizeof(kSHA1Init));
    DMemZero(context->block, DIGEST_BLOCK_SIZE);
    context->block_operate = DDigest::sha1_block_operate;
    context->block_finalize = DDigest::sha1_finalize;
}

DVoid DDigest::new_sha224_digest(DDigest_ctx* context)
{
    if (context == NULL) return;
    // SHA-224 uses all 8 state words internally during compression; final digest exposes first 7 words (28B).
    context->hash_len = SHA224_RESULT_SIZE;
    context->input_len = 0;
    context->block_len = 0;
    context->finalized = false;
    DStdLib::memcpy(context->hash, kSHA224Init, sizeof(kSHA224Init));
    DMemZero(context->block, DIGEST_BLOCK_SIZE);
    context->block_operate = DDigest::sha256_block_operate;
    context->block_finalize = DDigest::sha1_finalize;
}

DVoid DDigest::new_sha256_digest(DDigest_ctx* context)
{
    if (context == NULL) return;
    context->hash_len = SHA256_RESULT_SIZE;
    context->input_len = 0;
    context->block_len = 0;
    context->finalized = false;
    DStdLib::memcpy(context->hash, kSHA256Init, sizeof(kSHA256Init));
    DMemZero(context->block, DIGEST_BLOCK_SIZE);
    context->block_operate = DDigest::sha256_block_operate;
    context->block_finalize = DDigest::sha1_finalize;
}

DVoid DDigest::UpdateDigestSpan(DDigest_ctx* context, const DByte* input, DSizeT input_len)
{
    if (context == NULL || context->finalized || input == NULL || input_len == 0) return;
    if (context->block_len < 0 || context->block_len >= DIGEST_BLOCK_SIZE) context->block_len = 0;
    context->input_len += (DUInt64)input_len;

    if (context->block_len > 0)
    {
        const DSizeT need = (DSizeT)(DIGEST_BLOCK_SIZE - context->block_len);
        if (input_len < need)
        {
            DStdLib::memcpy(context->block + context->block_len, input, input_len);
            context->block_len += (DInt32)input_len;
            return;
        }
        DStdLib::memcpy(context->block + context->block_len, input, need);
        _DispatchCtxBlocks(context, context->block, 1);
        context->block_len = 0;
        input += need;
        input_len -= need;
    }

    const DSizeT fullBlocks = input_len / (DSizeT)DIGEST_BLOCK_SIZE;
    if (fullBlocks > 0)
    {
        _DispatchCtxBlocks(context, input, fullBlocks);
        input += fullBlocks * (DSizeT)DIGEST_BLOCK_SIZE;
        input_len -= fullBlocks * (DSizeT)DIGEST_BLOCK_SIZE;
    }

    if (input_len > 0)
    {
        DStdLib::memcpy(context->block, input, input_len);
        context->block_len = (DInt32)input_len;
    }
}

DVoid DDigest::update_digest(DDigest_ctx* context, const DByte* input, DInt32 input_len)
{
    if (input_len <= 0) return;
    UpdateDigestSpan(context, input, (DSizeT)input_len);
}

DVoid DDigest::finalize_digest(DDigest_ctx* context)
{
    if (context == NULL || context->finalized) return;
    if (context->block_len < 0 || context->block_len >= DIGEST_BLOCK_SIZE) context->block_len = 0;
    if (context->hash_len < 0 || context->hash_len > 8) context->hash_len = 8;

    DMemZero(context->block + context->block_len, (DSizeT)(DIGEST_BLOCK_SIZE - context->block_len));
    context->block[context->block_len] = 0x80u;

    if (context->block_len >= INPUT_BLOCK_SIZE)
    {
        _DispatchCtxBlocks(context, context->block, 1);
        context->block_len = 0;
        DMemZero(context->block, DIGEST_BLOCK_SIZE);
    }

    if (context->block_finalize != NULL)
    {
        context->block_finalize(context->block, context->input_len * 8ULL);
    }

    _DispatchCtxBlocks(context, context->block, 1);

    DSecureZero(context->block, DIGEST_BLOCK_SIZE);
    context->block_len = 0;
    context->finalized = true;
}

DVoid DDigest::extract_digest_bytes(const DDigest_ctx* context, DByte* out, DInt32 maxBytes)
{
    if (out == NULL || maxBytes <= 0) return;
    if (context == NULL)
    {
        DSecureZero(out, (DSizeT)maxBytes);
        return;
    }
    DInt32 avail = context->hash_len * 4;
    if (avail < 0) avail = 0;
    if (avail > 32) avail = 32;
    const DInt32 copyLen = (maxBytes < avail) ? maxBytes : avail;
    if (copyLen > 0) DStdLib::memcpy(out, (const DByte*)context->hash, (DSizeT)copyLen);
    if (maxBytes > copyLen) DSecureZero(out + copyLen, (DSizeT)(maxBytes - copyLen));
}

/////////////////////////////////////////////////////////////////////////////////////////////
// One-Shot & Span Hashes (MD5 / SHA-1 / SHA-224 / SHA-256)

DVoid DDigest::MD5Span(const DByte* input, DSizeT len, DUInt32 hash[MD5_RESULT_SIZE])
{
    if (hash == NULL) return;
    if (input == NULL && len > 0)
    {
        DSecureZero(hash, MD5_RESULT_SIZE * sizeof(DUInt32));
        return;
    }

    DUInt32 state[MD5_RESULT_SIZE];
    for (DInt32 i = 0; i < MD5_RESULT_SIZE; i++)
        state[i] = kMD5Init[i];

    const DUInt64 length_in_bits = (DUInt64)len * 8ULL;
    const DSizeT fullBlocks = len / 64u;
    if (fullBlocks > 0)
    {
        _MD5Blocks(input, fullBlocks, state);
        input += fullBlocks * 64u;
        len -= fullBlocks * 64u;
    }

    DByte padded[128];
    DMemZero(padded, sizeof(padded));
    if (len > 0) DStdLib::memcpy(padded, input, len);
    padded[len] = 0x80u;

    if (len >= 56u)
    {
        DByteOrder::StoreLE64(padded + 120, length_in_bits);
        _MD5Blocks(padded, 2, state);
    }
    else
    {
        DByteOrder::StoreLE64(padded + 56, length_in_bits);
        _MD5Blocks(padded, 1, state);
    }

    for (DInt32 i = 0; i < MD5_RESULT_SIZE; i++)
        hash[i] = state[i];

    DSecureZero(state, sizeof(state));
    DSecureZero(padded, sizeof(padded));
}

DVoid DDigest::MD5Span(const DByte* input, DSizeT len, DByte hashOut[MD5_BYTE_SIZE])
{
    if (hashOut == NULL) return;
    if (input == NULL && len > 0)
    {
        DSecureZero(hashOut, MD5_BYTE_SIZE);
        return;
    }
    DUInt32 h[MD5_RESULT_SIZE];
    MD5Span(input, len, h);
    DStdLib::memcpy(hashOut, (const DByte*)h, MD5_BYTE_SIZE);
    DSecureZero(h, sizeof(h));
}

DVoid DDigest::md5_hash(const DByte* input, DInt32 len, DUInt32 hash[MD5_RESULT_SIZE])
{
    if (hash == NULL) return;
    if (len < 0 || (input == NULL && len > 0))
    {
        DSecureZero(hash, MD5_RESULT_SIZE * sizeof(DUInt32));
        return;
    }
    MD5Span(input, (DSizeT)len, hash);
}

DVoid DDigest::SHA1Span(const DByte* input, DSizeT len, DUInt32 hash[SHA1_RESULT_SIZE])
{
    if (hash == NULL) return;
    if (input == NULL && len > 0)
    {
        DSecureZero(hash, SHA1_RESULT_SIZE * sizeof(DUInt32));
        return;
    }

    DUInt32 state[SHA1_RESULT_SIZE];
    for (DInt32 i = 0; i < SHA1_RESULT_SIZE; i++)
        state[i] = kSHA1Init[i];

    const DUInt64 length_in_bits = (DUInt64)len * 8ULL;
    const DSizeT fullBlocks = len / 64u;
    if (fullBlocks > 0)
    {
        _DispatchSHA1Blocks(input, fullBlocks, state);
        input += fullBlocks * 64u;
        len -= fullBlocks * 64u;
    }

    DByte padded[128];
    DMemZero(padded, sizeof(padded));
    if (len > 0) DStdLib::memcpy(padded, input, len);
    padded[len] = 0x80u;

    if (len >= 56u)
    {
        DByteOrder::StoreBE64(padded + 120, length_in_bits);
        _DispatchSHA1Blocks(padded, 2, state);
    }
    else
    {
        DByteOrder::StoreBE64(padded + 56, length_in_bits);
        _DispatchSHA1Blocks(padded, 1, state);
    }

    for (DInt32 i = 0; i < SHA1_RESULT_SIZE; i++)
        hash[i] = state[i];

    DSecureZero(state, sizeof(state));
    DSecureZero(padded, sizeof(padded));
}

DVoid DDigest::SHA1Span(const DByte* input, DSizeT len, DByte hashOut[SHA1_BYTE_SIZE])
{
    if (hashOut == NULL) return;
    if (input == NULL && len > 0)
    {
        DSecureZero(hashOut, SHA1_BYTE_SIZE);
        return;
    }
    DUInt32 h[SHA1_RESULT_SIZE];
    SHA1Span(input, len, h);
    DStdLib::memcpy(hashOut, (const DByte*)h, SHA1_BYTE_SIZE);
    DSecureZero(h, sizeof(h));
}

DVoid DDigest::sha1_hash(const DByte* input, DInt32 len, DUInt32 hash[SHA1_RESULT_SIZE])
{
    if (hash == NULL) return;
    if (len < 0 || (input == NULL && len > 0))
    {
        DSecureZero(hash, SHA1_RESULT_SIZE * sizeof(DUInt32));
        return;
    }
    SHA1Span(input, (DSizeT)len, hash);
}

DVoid DDigest::SHA224Span(const DByte* input, DSizeT len, DByte hashOut[SHA224_BYTE_SIZE])
{
    if (hashOut == NULL) return;
    if (input == NULL && len > 0)
    {
        DSecureZero(hashOut, SHA224_BYTE_SIZE);
        return;
    }
    DUInt32 full[8];
    _SHA256Or224Span(input, len, full, kSHA224Init);
    DStdLib::memcpy(hashOut, (const DByte*)full, SHA224_BYTE_SIZE);
    DSecureZero(full, sizeof(full));
}

DVoid DDigest::sha224_hash(const DByte* input, DInt32 len, DByte hashOut[SHA224_BYTE_SIZE])
{
    if (hashOut == NULL) return;
    if (len < 0 || (input == NULL && len > 0))
    {
        DSecureZero(hashOut, SHA224_BYTE_SIZE);
        return;
    }
    SHA224Span(input, (DSizeT)len, hashOut);
}

DVoid DDigest::SHA256Span(const DByte* input, DSizeT len, DUInt32 hash[SHA256_RESULT_SIZE])
{
    if (hash == NULL) return;
    if (input == NULL && len > 0)
    {
        DSecureZero(hash, SHA256_RESULT_SIZE * sizeof(DUInt32));
        return;
    }
    _SHA256Or224Span(input, len, hash, kSHA256Init);
}

DVoid DDigest::SHA256Span(const DByte* input, DSizeT len, DByte hashOut[SHA256_BYTE_SIZE])
{
    if (hashOut == NULL) return;
    if (input == NULL && len > 0)
    {
        DSecureZero(hashOut, SHA256_BYTE_SIZE);
        return;
    }
    DUInt32 h[SHA256_RESULT_SIZE];
    SHA256Span(input, len, h);
    DStdLib::memcpy(hashOut, (const DByte*)h, SHA256_BYTE_SIZE);
    DSecureZero(h, sizeof(h));
}

DVoid DDigest::sha256_hash(const DByte* input, DInt32 len, DUInt32 hash[SHA256_RESULT_SIZE])
{
    if (hash == NULL) return;
    if (len < 0 || (input == NULL && len > 0))
    {
        DSecureZero(hash, SHA256_RESULT_SIZE * sizeof(DUInt32));
        return;
    }
    SHA256Span(input, (DSizeT)len, hash);
}

/////////////////////////////////////////////////////////////////////////////////////////////
// SHA-512 Family One-Shot, Span & Streaming API (SHA-384 / 512 / 512-256 / 512-224)

DVoid DDigest::SHA512Span(const DByte* input, DSizeT len, DUInt64 hash[SHA512_RESULT_SIZE])
{
    if (hash == NULL) return;
    if (input == NULL && len > 0)
    {
        DSecureZero(hash, SHA512_RESULT_SIZE * sizeof(DUInt64));
        return;
    }
    _SHA512FamilySpan(input, len, hash, kSHA512Init);
}

DVoid DDigest::SHA512Span(const DByte* input, DSizeT len, DByte hashOut[SHA512_BYTE_SIZE])
{
    if (hashOut == NULL) return;
    if (input == NULL && len > 0)
    {
        DSecureZero(hashOut, SHA512_BYTE_SIZE);
        return;
    }
    DUInt64 full[8];
    _SHA512FamilySpan(input, len, full, kSHA512Init);
    for (DInt32 i = 0; i < 8; i++)
        DByteOrder::StoreBE64(hashOut + i * 8, full[i]);
    DSecureZero(full, sizeof(full));
}

DVoid DDigest::sha512_hash(const DByte* input, DInt32 len, DUInt64 hash[SHA512_RESULT_SIZE])
{
    if (hash == NULL) return;
    if (len < 0 || (input == NULL && len > 0))
    {
        DSecureZero(hash, SHA512_RESULT_SIZE * sizeof(DUInt64));
        return;
    }
    SHA512Span(input, (DSizeT)len, hash);
}

DVoid DDigest::SHA384Span(const DByte* input, DSizeT len, DUInt64 hash[SHA384_RESULT_SIZE])
{
    if (hash == NULL) return;
    if (input == NULL && len > 0)
    {
        DSecureZero(hash, SHA384_RESULT_SIZE * sizeof(DUInt64));
        return;
    }
    DUInt64 full[8];
    _SHA512FamilySpan(input, len, full, kSHA384Init);
    for (DInt32 i = 0; i < SHA384_RESULT_SIZE; i++)
        hash[i] = full[i];
    DSecureZero(full, sizeof(full));
}

DVoid DDigest::SHA384Span(const DByte* input, DSizeT len, DByte hashOut[SHA384_BYTE_SIZE])
{
    if (hashOut == NULL) return;
    if (input == NULL && len > 0)
    {
        DSecureZero(hashOut, SHA384_BYTE_SIZE);
        return;
    }
    DUInt64 full[8];
    _SHA512FamilySpan(input, len, full, kSHA384Init);
    for (DInt32 i = 0; i < SHA384_RESULT_SIZE; i++)
        DByteOrder::StoreBE64(hashOut + i * 8, full[i]);
    DSecureZero(full, sizeof(full));
}

DVoid DDigest::sha384_hash(const DByte* input, DInt32 len, DUInt64 hash[SHA384_RESULT_SIZE])
{
    if (hash == NULL) return;
    if (len < 0 || (input == NULL && len > 0))
    {
        DSecureZero(hash, SHA384_RESULT_SIZE * sizeof(DUInt64));
        return;
    }
    SHA384Span(input, (DSizeT)len, hash);
}

DVoid DDigest::SHA512_256Span(const DByte* input, DSizeT len, DByte hashOut[SHA512_256_BYTE_SIZE])
{
    if (hashOut == NULL) return;
    if (input == NULL && len > 0)
    {
        DSecureZero(hashOut, SHA512_256_BYTE_SIZE);
        return;
    }
    DUInt64 full[8];
    _SHA512FamilySpan(input, len, full, kSHA512_256Init);
    for (DInt32 i = 0; i < 4; i++)
        DByteOrder::StoreBE64(hashOut + i * 8, full[i]);
    DSecureZero(full, sizeof(full));
}

DVoid DDigest::sha512_256_hash(const DByte* input, DInt32 len, DByte hashOut[SHA512_256_BYTE_SIZE])
{
    if (hashOut == NULL) return;
    if (len < 0 || (input == NULL && len > 0))
    {
        DSecureZero(hashOut, SHA512_256_BYTE_SIZE);
        return;
    }
    SHA512_256Span(input, (DSizeT)len, hashOut);
}

DVoid DDigest::SHA512_224Span(const DByte* input, DSizeT len, DByte hashOut[SHA512_224_BYTE_SIZE])
{
    if (hashOut == NULL) return;
    if (input == NULL && len > 0)
    {
        DSecureZero(hashOut, SHA512_224_BYTE_SIZE);
        return;
    }
    DUInt64 full[8];
    _SHA512FamilySpan(input, len, full, kSHA512_224Init);
    for (DInt32 i = 0; i < 3; i++)
        DByteOrder::StoreBE64(hashOut + i * 8, full[i]);
    DByteOrder::StoreBE32(hashOut + 24, (DUInt32)(full[3] >> 32));
    DSecureZero(full, sizeof(full));
}

DVoid DDigest::sha512_224_hash(const DByte* input, DInt32 len, DByte hashOut[SHA512_224_BYTE_SIZE])
{
    if (hashOut == NULL) return;
    if (len < 0 || (input == NULL && len > 0))
    {
        DSecureZero(hashOut, SHA512_224_BYTE_SIZE);
        return;
    }
    SHA512_224Span(input, (DSizeT)len, hashOut);
}

DVoid DDigest::new_sha384_digest(DDigest_sha512_ctx* ctx)
{
    _InitSHA512Ctx(ctx, kSHA384Init, SHA384_RESULT_SIZE, SHA384_BYTE_SIZE);
}

DVoid DDigest::new_sha512_digest(DDigest_sha512_ctx* ctx)
{
    _InitSHA512Ctx(ctx, kSHA512Init, SHA512_RESULT_SIZE, SHA512_BYTE_SIZE);
}

DVoid DDigest::new_sha512_256_digest(DDigest_sha512_ctx* ctx)
{
    _InitSHA512Ctx(ctx, kSHA512_256Init, SHA512_256_RESULT_SIZE, SHA512_256_BYTE_SIZE);
}

DVoid DDigest::new_sha512_224_digest(DDigest_sha512_ctx* ctx)
{
    _InitSHA512Ctx(ctx, kSHA512_224Init, SHA512_224_RESULT_SIZE, SHA512_224_BYTE_SIZE);
}

DVoid DDigest::UpdateSHA512Span(DDigest_sha512_ctx* ctx, const DByte* input, DSizeT input_len)
{
    if (ctx == NULL || ctx->finalized || input == NULL || input_len == 0) return;
    if (ctx->block_len < 0 || ctx->block_len >= SHA512_BLOCK_SIZE) ctx->block_len = 0;

    // 128-bit bit length accumulation (total_bits_hi : total_bits)
    const DUInt64 addLo = ((DUInt64)input_len) << 3;
    const DUInt64 addHi = ((DUInt64)input_len) >> 61;
    const DUInt64 newLo = ctx->total_bits + addLo;
    const DUInt64 carry = (newLo < ctx->total_bits) ? 1ULL : 0ULL;
    ctx->total_bits = newLo;
    ctx->total_bits_hi += addHi + carry;

    if (ctx->block_len > 0)
    {
        const DSizeT need = (DSizeT)(SHA512_BLOCK_SIZE - ctx->block_len);
        const DSizeT take = (input_len < need) ? input_len : need;
        DStdLib::memcpy(ctx->block + ctx->block_len, input, take);
        ctx->block_len += (DInt32)take;
        input += take;
        input_len -= take;
        if (ctx->block_len == SHA512_BLOCK_SIZE)
        {
            _DispatchSHA512Blocks(ctx->block, 1, ctx->hash);
            ctx->block_len = 0;
        }
    }

    const DSizeT fullBlocks = input_len / (DSizeT)SHA512_BLOCK_SIZE;
    if (fullBlocks > 0)
    {
        _DispatchSHA512Blocks(input, fullBlocks, ctx->hash);
        input += fullBlocks * (DSizeT)SHA512_BLOCK_SIZE;
        input_len -= fullBlocks * (DSizeT)SHA512_BLOCK_SIZE;
    }

    if (input_len > 0)
    {
        DStdLib::memcpy(ctx->block + ctx->block_len, input, input_len);
        ctx->block_len += (DInt32)input_len;
    }
}

DVoid DDigest::update_sha512_digest(DDigest_sha512_ctx* ctx, const DByte* input, DInt32 input_len)
{
    if (input_len <= 0) return;
    UpdateSHA512Span(ctx, input, (DSizeT)input_len);
}

DVoid DDigest::finalize_sha512_digest(DDigest_sha512_ctx* ctx)
{
    if (ctx == NULL || ctx->finalized) return;
    if (ctx->block_len < 0 || ctx->block_len >= SHA512_BLOCK_SIZE) ctx->block_len = 0;

    const DUInt64 bitsLo = ctx->total_bits;
    const DUInt64 bitsHi = ctx->total_bits_hi;

    ctx->block[ctx->block_len++] = 0x80u;

    if (ctx->block_len > SHA512_INPUT_BLOCK_SIZE)
    {
        DMemZero(ctx->block + ctx->block_len, (DSizeT)(SHA512_BLOCK_SIZE - ctx->block_len));
        _DispatchSHA512Blocks(ctx->block, 1, ctx->hash);
        ctx->block_len = 0;
    }

    DMemZero(ctx->block + ctx->block_len, (DSizeT)(SHA512_INPUT_BLOCK_SIZE - ctx->block_len));
    DByteOrder::StoreBE64(ctx->block + SHA512_INPUT_BLOCK_SIZE, bitsHi);
    DByteOrder::StoreBE64(ctx->block + SHA512_INPUT_BLOCK_SIZE + 8, bitsLo);

    _DispatchSHA512Blocks(ctx->block, 1, ctx->hash);
    DSecureZero(ctx->block, SHA512_BLOCK_SIZE);
    ctx->block_len = 0;
    ctx->finalized = true;
}

DVoid DDigest::extract_sha512_bytes(const DDigest_sha512_ctx* ctx, DByte* out, DInt32 maxBytes)
{
    if (out == NULL || maxBytes <= 0) return;
    if (ctx == NULL)
    {
        DSecureZero(out, (DSizeT)maxBytes);
        return;
    }
    DInt32 avail = (ctx->digest_bytes > 0) ? ctx->digest_bytes : (ctx->hash_len * 8);
    if (avail < 0) avail = 0;
    if (avail > 64) avail = 64;

    DByte fullBytes[64];
    for (DInt32 i = 0; i < 8; i++)
        DByteOrder::StoreBE64(fullBytes + i * 8, ctx->hash[i]);

    const DInt32 copyLen = (maxBytes < avail) ? maxBytes : avail;
    if (copyLen > 0) DStdLib::memcpy(out, fullBytes, (DSizeT)copyLen);
    if (maxBytes > copyLen) DSecureZero(out + copyLen, (DSizeT)(maxBytes - copyLen));
    DSecureZero(fullBytes, sizeof(fullBytes));
}

/////////////////////////////////////////////////////////////////////////////////////////////
// Cleanup & DBuffer Helpers

DVoid DDigest::Cleanup(DDigest_ctx* context)
{
    if (context == NULL) return;
    DSecureZero(context, sizeof(*context));
    context->finalized = true;
}

DVoid DDigest::Cleanup(DDigest_sha512_ctx* ctx)
{
    if (ctx == NULL) return;
    DSecureZero(ctx, sizeof(*ctx));
    ctx->finalized = true;
}

DBuffer DDigest::MD5(const DBuffer& input)
{
    DBuffer out(MD5_BYTE_SIZE);
    if (out.GetSize() != MD5_BYTE_SIZE) return DBuffer();
    MD5Span((const DByte*)input.GetBuf(), (DSizeT)input.GetSize(), out.GetBuf());
    return out;
}

DBuffer DDigest::SHA1(const DBuffer& input)
{
    DBuffer out(SHA1_BYTE_SIZE);
    if (out.GetSize() != SHA1_BYTE_SIZE) return DBuffer();
    SHA1Span((const DByte*)input.GetBuf(), (DSizeT)input.GetSize(), out.GetBuf());
    return out;
}

DBuffer DDigest::SHA224(const DBuffer& input)
{
    DBuffer out(SHA224_BYTE_SIZE);
    if (out.GetSize() != SHA224_BYTE_SIZE) return DBuffer();
    SHA224Span((const DByte*)input.GetBuf(), (DSizeT)input.GetSize(), out.GetBuf());
    return out;
}

DBuffer DDigest::SHA256(const DBuffer& input)
{
    DBuffer out(SHA256_BYTE_SIZE);
    if (out.GetSize() != SHA256_BYTE_SIZE) return DBuffer();
    SHA256Span((const DByte*)input.GetBuf(), (DSizeT)input.GetSize(), out.GetBuf());
    return out;
}

DBuffer DDigest::SHA384(const DBuffer& input)
{
    DBuffer out(SHA384_BYTE_SIZE);
    if (out.GetSize() != SHA384_BYTE_SIZE) return DBuffer();
    SHA384Span((const DByte*)input.GetBuf(), (DSizeT)input.GetSize(), out.GetBuf());
    return out;
}

DBuffer DDigest::SHA512(const DBuffer& input)
{
    DBuffer out(SHA512_BYTE_SIZE);
    if (out.GetSize() != SHA512_BYTE_SIZE) return DBuffer();
    SHA512Span((const DByte*)input.GetBuf(), (DSizeT)input.GetSize(), out.GetBuf());
    return out;
}

DBuffer DDigest::SHA512_256(const DBuffer& input)
{
    DBuffer out(SHA512_256_BYTE_SIZE);
    if (out.GetSize() != SHA512_256_BYTE_SIZE) return DBuffer();
    SHA512_256Span((const DByte*)input.GetBuf(), (DSizeT)input.GetSize(), out.GetBuf());
    return out;
}

DBuffer DDigest::SHA512_224(const DBuffer& input)
{
    DBuffer out(SHA512_224_BYTE_SIZE);
    if (out.GetSize() != SHA512_224_BYTE_SIZE) return DBuffer();
    SHA512_224Span((const DByte*)input.GetBuf(), (DSizeT)input.GetSize(), out.GetBuf());
    return out;
}
