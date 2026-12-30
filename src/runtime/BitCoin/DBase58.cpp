//
//  DBase58.cpp
//
//  Created by BTCWit Contributors on 09/12/2021 for Dream.
//  Copyright 2021. All rights reserved.
//

#include "DBase58.h"
#include "Base/DBuffer.h"
#include "Base/DFile.h"
#include "Base/DStdLib.h"
#include "Crypt/Hash/DDigest.h"
#include "Base/DNew.h"


///////////////////////////////////////////////////////////////////////////////
// DBase58
//
// guide https://learnmeabitcoin.com/guide/base58
// use this to verify http://lenschulwitz.com/base58
// bitcoin's code https://github.com/bitcoin/bitcoin/blob/0fea960ca917b73aff853fe88476174c8a313863/src/base58.cpp
// it is a libbase58 https://github.com/luke-jr/libbase58
// All alphanumeric characters except for "0", "I", "O", and "l"

static constexpr DChar base58[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
// Hard input cap (1 MiB) to eliminate O(N^2) CPU DoS in schoolbook base-58 conversion.
static constexpr DInt32 kBase58MaxInputLen = 1024 * 1024;

// 标准的 base58 计算方法，只能转换 UInt32
DStringA DBase58::GetBase58String(DUInt32 num)
{
    if (num == 0) return DStringA("1");
    char buf[12] = {};
    DInt32 index = 0;
    while (num != 0)
    {
        buf[index++] = base58[num % 58];
        num = num / 58;
    }
    DStringA strRet(buf);
    strRet.MakeReverse();
    return strRet;
}

//============================================================================
// Bytes-array Base58 + Base58Check (Bitcoin standard)
//============================================================================

// Encode arbitrary byte array as Base58.
DStringA DBase58::EncodeBytes(const DByte* data, DInt32 len)
{
    if (len <= 0 || len > kBase58MaxInputLen || data == NULL) return DStringA("");

    // 1. Count leading 0x00 bytes — each maps to one '1' in output.
    DInt32 zeroCount = 0;
    while (zeroCount < len && data[zeroCount] == 0)
        zeroCount++;

    // 2. Convert big-endian byte array to base-58 digits.
    //    每除一次 58, output buffer 长度 ≤ ceil(len * log_58(256)) ≈ len * 138/100 + 1
    DInt32 bufSize = (DInt32)((DInt64)len * 138 / 100 + 2);
    DByte* digits = ::new (DNewNothrow) DByte[bufSize];
    if (digits == NULL) return DStringA("");
    for (DInt32 i = 0; i < bufSize; i++)
        digits[i] = 0;

    DInt32 written = 0;
    for (DInt32 i = zeroCount; i < len; i++)
    {
        // 把 data[i] 加进当前累加器, 同时 *= 256
        DInt32 carry = data[i];
        for (DInt32 j = 0; j < written || carry; j++)
        {
            if (j >= bufSize)
            {
                DSecureZero(digits, (DSizeT)bufSize);
                delete[] digits;
                return DStringA("");
            }
            if (j == written)
            {
                digits[j] = 0;
                written++;
            }
            DInt32 cur = (DInt32)digits[j] * 256 + carry;
            digits[j] = (DByte)(cur % 58);
            carry = cur / 58;
        }
    }

    // 3. Output: zeroCount 个 '1' 前缀 + digits 反向映射字母表
    DInt32 outLen = zeroCount + written;
    char* out = ::new (DNewNothrow) char[outLen + 1];
    if (out == NULL)
    {
        DSecureZero(digits, (DSizeT)bufSize);
        delete[] digits;
        return DStringA("");
    }
    DInt32 p = 0;
    for (DInt32 i = 0; i < zeroCount; i++)
        out[p++] = '1';
    for (DInt32 i = written - 1; i >= 0; i--)
        out[p++] = base58[digits[i]];
    out[p] = '\0';

    DStringA strOut(out);
    DSecureZero(digits, (DSizeT)bufSize);  // 中间表示也是 payload 的拷贝, 用完擦 (payload 可能是私钥, 见 EncodeCheck)
    DSecureZero(out, (DSizeT)outLen);
    delete[] digits;
    delete[] out;
    return strOut;
}

// Reverse-lookup table for Base58 alphabet (255 = invalid).
// 编译期算好 (constexpr → 静态初始化): 原来是运行期 once-init 的普通静态变量,
// 首次并发调用 DecodeBytes 是数据竞争 (无原子/屏障, 另一线程可能看到半初始化的表)。
struct Base58DecodeTable
{
    DByte v[256];
};

constexpr Base58DecodeTable MakeBase58DecodeTable()
{
    Base58DecodeTable t = {};
    for (DInt32 i = 0; i < 256; i++)
        t.v[i] = 0xFF;
    for (DInt32 i = 0; i < 58; i++)
        t.v[(DByte)base58[i]] = (DByte)i;
    return t;
}

static constexpr Base58DecodeTable base58_decode_table = MakeBase58DecodeTable();

DInt32 DBase58::DecodeBytes(DCStr b58, DByte* out, DInt32 outCap)
{
    if (b58 == NULL || out == NULL || outCap <= 0) return -1;

    DSizeT rawLen = DStdLib::strlen(b58);
    if (rawLen > (DSizeT)D_INT_MAX) return -1;
    DInt32 b58Len = (DInt32)rawLen;
    if (b58Len <= 0)
        return 0;  // <=0 (而非 ==0): 让 new DByte[b58Len] 的 size 已知非负, 消 GCC -Walloc-size-larger-than
    if (b58Len > kBase58MaxInputLen) return -1;

    // 1. 计算 leading '1' count → leading zero bytes
    DInt32 zeroCount = 0;
    while (zeroCount < b58Len && b58[zeroCount] == '1')
        zeroCount++;

    // 2. base58 → 256 转换. output buffer 长度 ≤ b58Len (因为 256 > 58)
    DInt32 bufSize = b58Len;
    DByte* bytes = ::new (DNewNothrow) DByte[bufSize];
    if (bytes == NULL) return -1;
    for (DInt32 i = 0; i < bufSize; i++)
        bytes[i] = 0;

    DInt32 written = 0;
    for (DInt32 i = zeroCount; i < b58Len; i++)
    {
        DByte c = (DByte)b58[i];
        DByte digit = base58_decode_table.v[c];
        if (digit == 0xFF)
        {
            DSecureZero(bytes, (DSizeT)bufSize);
            delete[] bytes;
            return -1;
        }  // invalid char

        DInt32 carry = digit;
        for (DInt32 j = 0; j < written || carry; j++)
        {
            if (j >= bufSize)
            {
                DSecureZero(bytes, (DSizeT)bufSize);
                delete[] bytes;
                return -1;
            }
            if (j == written)
            {
                bytes[j] = 0;
                written++;
            }
            DInt32 cur = (DInt32)bytes[j] * 58 + carry;
            bytes[j] = (DByte)(cur & 0xFF);
            carry = cur >> 8;
        }
    }

    // 3. Output: zeroCount 个 0x00 + bytes 反向
    DInt32 outLen = zeroCount + written;
    if (outLen > outCap)
    {
        DSecureZero(bytes, (DSizeT)bufSize);
        delete[] bytes;
        return -1;
    }

    DInt32 p = 0;
    for (DInt32 i = 0; i < zeroCount; i++)
        out[p++] = 0;
    for (DInt32 i = written - 1; i >= 0; i--)
        out[p++] = bytes[i];
    DSecureZero(bytes, (DSizeT)bufSize);  // 解出的字节可能是私钥 (ParseWIF / ParseExtKey 路径), 用完擦
    delete[] bytes;
    return outLen;
}

// SHA-256 → BE bytes 的 helper. DDigest 已存 byte-swapped, memcpy 即得 BE.
static DVoid sha256_be(const DByte* msg, DInt32 msgLen, DByte out[32])
{
    DUInt32 h[8] = {};
    if (msg != NULL || msgLen == 0)
    {
        DDigest::sha256_hash((DByte*)msg, msgLen, h);
    }
    DStdLib::memcpy(out, (DByte*)h, 32);
    DSecureZero(h, sizeof(h));
}

DStringA DBase58::EncodeCheck(const DByte* data, DInt32 len)
{
    if (len < 0 || len > kBase58MaxInputLen - 4 || (len > 0 && data == NULL)) return DStringA("");

    // checksum = SHA-256(SHA-256(data))[0..3]
    DByte h1[32], h2[32];
    sha256_be(data, len, h1);
    sha256_be(h1, 32, h2);
    DSecureZero(h1, sizeof(h1));

    // payload || checksum
    DInt32 totalLen = len + 4;
    DByte* payload = ::new (DNewNothrow) DByte[totalLen];
    if (payload == NULL)
    {
        DSecureZero(h2, sizeof(h2));
        return DStringA("");
    }
    if (len > 0) DStdLib::memcpy(payload, (DByte*)data, len);
    payload[len + 0] = h2[0];
    payload[len + 1] = h2[1];
    payload[len + 2] = h2[2];
    payload[len + 3] = h2[3];
    DSecureZero(h2, sizeof(h2));

    DStringA out = EncodeBytes(payload, totalLen);
    DSecureZero(payload, (DSizeT)totalLen);  // payload 可能是私钥 (SerializeWIF / SerializeExtKey), 用完擦
    delete[] payload;
    return out;
}

DInt32 DBase58::DecodeCheck(DCStr b58, DByte* out, DInt32 outCap)
{
    if (b58 == NULL || out == NULL || outCap < 0) return -1;

    // Decode 到 temp buffer (≤ strlen(b58))
    DSizeT rawLen = DStdLib::strlen(b58);
    if (rawLen > (DSizeT)D_INT_MAX) return -1;
    DInt32 b58Len = (DInt32)rawLen;
    if (b58Len <= 0 || b58Len > kBase58MaxInputLen) return -1;
    DByte* tmp = ::new (DNewNothrow) DByte[b58Len + 4];
    if (tmp == NULL) return -1;
    DInt32 decLen = DecodeBytes(b58, tmp, b58Len + 4);
    if (decLen < 4)
    {
        DSecureZero(tmp, (DSizeT)(b58Len + 4));
        delete[] tmp;
        return -1;
    }

    DInt32 payloadLen = decLen - 4;

    // Verify checksum in constant-time
    DByte h1[32], h2[32];
    sha256_be(tmp, payloadLen, h1);
    sha256_be(h1, 32, h2);
    DUInt32 diff = ((DUInt32)h2[0] ^ tmp[payloadLen + 0]) | ((DUInt32)h2[1] ^ tmp[payloadLen + 1]) |
                   ((DUInt32)h2[2] ^ tmp[payloadLen + 2]) | ((DUInt32)h2[3] ^ tmp[payloadLen + 3]);
    DSecureZero(h1, sizeof(h1));
    DSecureZero(h2, sizeof(h2));
    if (diff != 0)
    {
        DSecureZero(tmp, (DSizeT)(b58Len + 4));  // payload 可能是私钥 (ParseWIF / ParseExtKey 路径), 用完擦
        delete[] tmp;
        return -1;
    }

    if (payloadLen > outCap)
    {
        DSecureZero(tmp, (DSizeT)(b58Len + 4));
        delete[] tmp;
        return -1;
    }
    if (payloadLen > 0) DStdLib::memcpy(out, tmp, payloadLen);
    DSecureZero(tmp, (DSizeT)(b58Len + 4));
    delete[] tmp;
    return payloadLen;
}

DStringA DBase58::EncodeBytes(const DBuffer& data)
{
    if (data.IsNull() || data.GetSize() == 0 || data.GetSize() > (DUInt32)D_INT_MAX) return DStringA("");
    return EncodeBytes(data.GetBuf(), (DInt32)data.GetSize());
}

DBuffer DBase58::DecodeBytes(DCStr b58)
{
    if (b58 == NULL) return DBuffer();
    DSizeT rawLen = DStdLib::strlen(b58);
    if (rawLen > (DSizeT)D_INT_MAX) return DBuffer();
    DInt32 b58Len = (DInt32)rawLen;
    if (b58Len <= 0 || b58Len > kBase58MaxInputLen) return DBuffer();
    DBuffer out((DUInt32)b58Len);
    if (out.GetSize() != (DUInt32)b58Len) return DBuffer();
    DInt32 decLen = DecodeBytes(b58, out.GetBuf(), b58Len);
    if (decLen < 0)
    {
        out.SecureWipe();
        return DBuffer();
    }
    out.TruncateSecure((DUInt32)decLen);
    return out;
}

DBuffer DBase58::DecodeBytes(const DStringA& b58)
{
    return DecodeBytes(b58.GetStr());
}

DStringA DBase58::EncodeCheck(const DBuffer& data)
{
    if (data.IsNull() || data.GetSize() == 0 || data.GetSize() > (DUInt32)D_INT_MAX) return DStringA("");
    return EncodeCheck(data.GetBuf(), (DInt32)data.GetSize());
}

DBuffer DBase58::DecodeCheck(DCStr b58)
{
    if (b58 == NULL) return DBuffer();
    DSizeT rawLen = DStdLib::strlen(b58);
    if (rawLen > (DSizeT)D_INT_MAX) return DBuffer();
    DInt32 b58Len = (DInt32)rawLen;
    if (b58Len < 4 || b58Len > kBase58MaxInputLen) return DBuffer();
    DBuffer out((DUInt32)b58Len);
    if (out.GetSize() != (DUInt32)b58Len) return DBuffer();
    DInt32 decLen = DecodeCheck(b58, out.GetBuf(), b58Len);
    if (decLen < 0)
    {
        out.SecureWipe();
        return DBuffer();
    }
    out.TruncateSecure((DUInt32)decLen);
    return out;
}

DBuffer DBase58::DecodeCheck(const DStringA& b58)
{
    return DecodeCheck(b58.GetStr());
}

DBool DBase58::IsValid(DCStr b58)
{
    if (b58 == NULL) return false;
    DSizeT rawLen = DStdLib::strlen(b58);
    if (rawLen == 0 || rawLen > (DSizeT)D_INT_MAX) return false;
    DInt32 len = (DInt32)rawLen;
    for (DInt32 i = 0; i < len; i++)
    {
        DByte c = (DByte)b58[i];
        if (base58_decode_table.v[c] == 0xFF) return false;
    }
    return true;
}

DBool DBase58::IsValid(const DStringA& b58)
{
    return IsValid(b58.GetStr());
}