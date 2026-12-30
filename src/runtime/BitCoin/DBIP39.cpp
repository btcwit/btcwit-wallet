//
//  DBIP39.cpp
//  Created by BTCWit Contributors.
//

#include "DBIP39.h"
#include "Base/DAPI.h"
#include "Base/DMemAlloc.h"
#include "Base/DStdLib.h"
#include "Crypt/DRBG/DCSPRNG.h"
#include "Crypt/Hash/DDigest.h"
#include "Crypt/KDF/DPBKDF2.h"

#include "DBIP39Wordlist_en.inc"  // kBIP39English[2048][9]

static const DInt32 kSlot = 9;  // 词表每项定长: 最长 8 个字母 + NUL

// a == b 时全 1, 否则 0 (不分支)
static DUInt32 ct_eq(DUInt32 a, DUInt32 b)
{
    DUInt32 x = a ^ b;
    return (DUInt32)0 - (((x | ((DUInt32)0 - x)) >> 31) ^ 1u);
}

// 下标 → 词 (补 0 到 kSlot 字节)。扫全表按掩码选, 不按秘密下标取表项
static DVoid word_at(DUInt32 idx, char out[kSlot])
{
    for (DInt32 j = 0; j < kSlot; ++j)
        out[j] = 0;
    for (DUInt32 i = 0; i < 2048; ++i)
    {
        DByte m = (DByte)ct_eq(i, idx);
        for (DInt32 j = 0; j < kSlot; ++j)
            out[j] = (char)(out[j] | (kBIP39English[i][j] & m));
    }
}

// 词 (补 0 到 kSlot 字节) → 下标; *found = 1 表示在表里。扫全表, 不因内容提前退出
static DUInt32 index_of(const char w[kSlot], DUInt32* found)
{
    DUInt32 idx = 0, hit = 0;
    for (DUInt32 i = 0; i < 2048; ++i)
    {
        DUInt32 diff = 0;
        for (DInt32 j = 0; j < kSlot; ++j)
            diff |= (DUInt32)(DByte)(kBIP39English[i][j] ^ w[j]);
        DUInt32 m = ct_eq(diff, 0);
        idx |= i & m;
        hit |= m & 1u;
    }
    *found = hit;
    return idx;
}

static DBool ascii_only(DCStr s)
{
    for (const DByte* p = (const DByte*)s; *p != 0; ++p)
        if (*p >= 0x80) return false;
    return true;
}

DBool DBIP39::EntropyToMnemonic(const DByte* entropy, DInt32 len, DStringA& mnemonic)
{
    mnemonic.Zero();
    if (entropy == NULL || len < 16 || len > 32 || len % 4 != 0)
    {
        mnemonic = DStringA();
        return false;
    }
    // 比特串 = 熵 || SHA-256(熵) 的前 len/4 位; 取 11 位时会多读 2 个字节, buf 留够并补 0
    DByte buf[35];
    DStdLib::memset(buf, 0, sizeof(buf));
    DStdLib::memcpy(buf, entropy, (DSizeT)len);
    DUInt32 h[SHA256_RESULT_SIZE];
    DDigest::sha256_hash((DByte*)entropy, len, h);
    buf[len] = ((const DByte*)h)[0];  // 校验和最多 8 位 (32 字节熵时), 只用到前 len/4 位
    DInt32 words = (len * 8 + len / 4) / 11;
    char out[24 * kSlot];  // 最多 24 个词 × (8 个字母 + 空格)
    DInt32 n = 0;
    char w[kSlot];
    for (DInt32 k = 0; k < words; ++k)
    {
        DUInt32 bit = 11u * (DUInt32)k;
        DUInt32 win = ((DUInt32)buf[bit / 8] << 16) | ((DUInt32)buf[bit / 8 + 1] << 8) | buf[bit / 8 + 2];
        word_at((win >> (13 - bit % 8)) & 0x7FF, w);
        if (k > 0) out[n++] = ' ';
        for (DInt32 j = 0; j < kSlot - 1 && w[j] != 0; ++j)
            out[n++] = w[j];
    }
    mnemonic = DStringA(out, n);
    DSecureZero(buf, sizeof(buf));
    DSecureZero(h, sizeof(h));
    DSecureZero(out, sizeof(out));
    DSecureZero(w, sizeof(w));
    if (mnemonic.GetDataLength() != n) return false;
    return true;
}

DBool DBIP39::EntropyToMnemonic(const DBuffer& entropy, DStringA& mnemonic)
{
    if (entropy.IsNull() || entropy.GetSize() == 0 || entropy.GetSize() > DBIP39_MAX_ENTROPY)
    {
        mnemonic.Zero();
        mnemonic = DStringA();
        return false;
    }
    return EntropyToMnemonic(entropy.GetBuf(), (DInt32)entropy.GetSize(), mnemonic);
}

DBool DBIP39::MnemonicToEntropy(DCStr mnemonic, DByte* entropy, DInt32* len)
{
    if (mnemonic == NULL || entropy == NULL || len == NULL) return false;
    DUInt32 idx[24];
    DInt32 n = 0;
    DUInt32 allFound = 1;
    DBool ok = true;
    const char* p = mnemonic;
    // 规范写法: 小写字母组成的词, 词间恰一个空格, 首尾没有空白
    for (;;)
    {
        char w[kSlot];
        DStdLib::memset(w, 0, sizeof(w));
        DInt32 wl = 0;
        while (*p >= 'a' && *p <= 'z' && wl < 128)
        {
            if (wl < kSlot - 1) w[wl] = *p;
            ++wl;
            ++p;
        }
        DBool more = false;
        if (wl == 0 || wl > kSlot - 1 || n >= 24)
        {
            ok = false;
        }
        else
        {
            DUInt32 found = 0;
            idx[n++] = index_of(w, &found);
            allFound &= found;  // 不在表里也先记着、不提前退出 (不按哪个词不对分支)
            if (*p != 0)
            {
                if (*p != ' ' || p[1] == 0)
                    ok = false;  // 大写 / 其它字符 / 多余空白 / 末尾空格
                else
                {
                    ++p;
                    more = true;
                }
            }
        }
        DSecureZero(w, sizeof(w));
        if (!more || !ok) break;
    }
    if (ok && (n < 12 || n > 24 || n % 3 != 0 || !allFound)) ok = false;
    DByte buf[35];
    DStdLib::memset(buf, 0, sizeof(buf));
    DUInt32 h[SHA256_RESULT_SIZE];
    DStdLib::memset(h, 0, sizeof(h));
    if (ok)
    {
        // n * 11 位 = 熵 (n * 11 * 32 / 33 位) + 校验和 (熵的 1/32)
        DInt32 entBytes = n * 11 * 32 / 33 / 8;
        DInt32 csBits = entBytes * 8 / 32;
        for (DInt32 k = 0; k < n; ++k)
        {
            DUInt32 bit = 11u * (DUInt32)k;
            DUInt32 v = idx[k] << (13 - bit % 8);  // 11 位放到 24 位窗口里从 bit % 8 起的位置
            buf[bit / 8] = (DByte)(buf[bit / 8] | (v >> 16));
            buf[bit / 8 + 1] = (DByte)(buf[bit / 8 + 1] | ((v >> 8) & 0xFF));
            buf[bit / 8 + 2] = (DByte)(buf[bit / 8 + 2] | (v & 0xFF));
        }
        DDigest::sha256_hash(buf, entBytes, h);
        DUInt32 mask = (0xFFu << (8 - csBits)) & 0xFFu;
        if (ct_eq(((const DByte*)h)[0] & mask, buf[entBytes] & mask) == 0)
        {
            ok = false;
        }
        else
        {
            DStdLib::memcpy(entropy, buf, (DSizeT)entBytes);
            *len = entBytes;
        }
    }
    DSecureZero(idx, sizeof(idx));
    DSecureZero(buf, sizeof(buf));
    DSecureZero(h, sizeof(h));
    return ok;
}

DBool DBIP39::MnemonicToEntropy(DCStr mnemonic, DBuffer& outEntropy)
{
    outEntropy.SecureWipe();
    DByte ent[DBIP39_MAX_ENTROPY];
    DInt32 len = 0;
    if (!MnemonicToEntropy(mnemonic, ent, &len))
    {
        DSecureZero(ent, sizeof(ent));
        return false;
    }
    outEntropy = DBuffer(ent, (DUInt32)len);
    DSecureZero(ent, sizeof(ent));
    return outEntropy.GetSize() == (DUInt32)len;
}

DBool DBIP39::MnemonicToEntropy(const DStringA& mnemonic, DBuffer& outEntropy)
{
    return MnemonicToEntropy(mnemonic.GetStr(), outEntropy);
}

DBool DBIP39::Validate(DCStr mnemonic)
{
    DByte ent[DBIP39_MAX_ENTROPY];
    DInt32 len = 0;
    DBool ok = MnemonicToEntropy(mnemonic, ent, &len);
    DSecureZero(ent, sizeof(ent));
    return ok;
}

DBool DBIP39::Validate(const DStringA& mnemonic)
{
    return Validate(mnemonic.GetStr());
}

DBool DBIP39::MnemonicToSeed(DCStr mnemonic, DCStr passphrase, DByte seed[DBIP39_SEED_SIZE])
{
    if (mnemonic == NULL || seed == NULL) return false;
    if (passphrase == NULL) passphrase = "";
    if (!ascii_only(mnemonic) || !ascii_only(passphrase)) return false;  // 见头文件 "规范化"
    DInt32 ml = (DInt32)DStdLib::strlen(mnemonic);
    DInt32 pl = (DInt32)DStdLib::strlen(passphrase);
    if (ml <= 0 || ml > 4096 || pl < 0 || pl > 4096) return false;
    DInt32 sl = 8 + pl;  // salt = "mnemonic" + passphrase
    DByte* salt = (DByte*)DALLOC((DUInt32)sl);
    if (salt == NULL) return false;
    DStdLib::memcpy(salt, "mnemonic", 8);
    DStdLib::memcpy(salt + 8, passphrase, (DSizeT)pl);
    DBool ok = DPBKDF2::DeriveKey_SHA512((const DByte*)mnemonic, ml, salt, sl, 2048, seed, DBIP39_SEED_SIZE);
    DSecureZero(salt, (DSizeT)sl);
    DFREE(salt);
    return ok;
}

DBool DBIP39::MnemonicToSeed(DCStr mnemonic, DCStr passphrase, DBuffer& outSeed)
{
    outSeed.SecureWipe();
    DByte seed[DBIP39_SEED_SIZE];
    if (!MnemonicToSeed(mnemonic, passphrase, seed))
    {
        DSecureZero(seed, sizeof(seed));
        return false;
    }
    outSeed = DBuffer(seed, DBIP39_SEED_SIZE);
    DSecureZero(seed, sizeof(seed));
    return outSeed.GetSize() == DBIP39_SEED_SIZE;
}

DBool DBIP39::MnemonicToSeed(const DStringA& mnemonic, const DStringA& passphrase, DBuffer& outSeed)
{
    return MnemonicToSeed(mnemonic.GetStr(), passphrase.GetStr(), outSeed);
}

DBool DBIP39::Generate(DInt32 words, DStringA& mnemonic)
{
    mnemonic.Zero();
    mnemonic = DStringA();
    if (words < 12 || words > 24 || words % 3 != 0) return false;
    DInt32 len = words * 4 / 3;  // 12 → 16 字节 … 24 → 32 字节
    DByte ent[DBIP39_MAX_ENTROPY];
    DBool ok = DCSPRNG::GetBytes(ent, len) && EntropyToMnemonic(ent, len, mnemonic);
    DSecureZero(ent, sizeof(ent));
    return ok;
}
