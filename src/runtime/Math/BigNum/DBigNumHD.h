//
//  DBigNumHD.h
//
//  Created by BTCWit Contributors on 03/06/2018 for Dream.
//  Copyright 2018. All rights reserved.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"
#include "Base/DBuffer.h"


struct DBigNumHDData
{
    DInt32 nSign;
    DInt32 nDataLength;
    DInt32 nAllocLength;
};

class DAPI DBigNumHD
{
public:
    DBigNumHD();
    DBigNumHD(DUInt32 val);
    // Copies own independent storage. Allocation failure leaves a constructed copy empty;
    // assignment preserves the target. Use Copy for an explicit success result.
    DBigNumHD(const DBigNumHD& src);
    DBigNumHD(DBigNumHD&& other) noexcept;
    DBigNumHD& operator=(const DBigNumHD& src);
    DBigNumHD& operator=(DBigNumHD&& other) noexcept;
    DVoid Swap(DBigNumHD& other) noexcept;
    ~DBigNumHD();
    DBool Set(DUInt32 val);
    DVoid Free();
    DBool IsNull() const;
    DBool IsZero() const noexcept;
    DBool IsOdd() const noexcept;
    DUInt32 BitLength() const noexcept;
    DBool Copy(const DBigNumHD& src);

public:
    DBigNumHDData* GetBufData() const;
    DInt32 GetSign() const;
    DInt32 GetDataLength() const;
    DInt32 GetAllocLength() const;
    DByte* GetIntData() const;
    DStringA GetHexString() const;
    DVoid Dump() const;

public:
    // 调整分配容量并保留已有值; 空对象初始化为单字节零, 0 位至少保留一字节。
    // 容量小于当前数据长度或分配失败时返回 false, 原对象保持不变。
    DBool Resize(DUInt32 nBitSize);
    DBool Load(const DByte* bytes, DUInt32 byteLen);
    DVoid Unload(DByte* bytes, DUInt32 byteLen);
    DBool Load(const DBuffer& buf);
    DBuffer ToBuffer();

public:
    DBool Add(DBigNumHD& i2);
    DBool Sub(DBigNumHD& i2);
    DVoid Mul(DBigNumHD& i2);
    DVoid Div(DBigNumHD& divisor, DBigNumHD* quotient = nullptr);
    DVoid Exp(DBigNumHD& exp);
    DVoid ModPow(DBigNumHD& exp, DBigNumHD& n, DBigNumHD& i2);

    // CT-ish ModPow — RSA / DH 私钥操作用. 跟 ModPow 比少 Hamming-weight
    // timing leak (square-and-multiply 总走两路, bit=0 路径写 dummy 而非
    // skip). 仍依赖底层 Mul/Div constant-time (Dream schoolbook impl 操
    // 作数 limb 数固定 → exponent-independent timing satisfies).
    DVoid ModPow_CT(DBigNumHD& exp, DBigNumHD& n, DBigNumHD& i2);

    DVoid Inv(DBigNumHD& z, DBigNumHD& a);
    DVoid LShift();
    DVoid RShift();

public:
    DInt32 Compare(const DBigNumHD& i2) const;

public:
    static DBool AddMag(DBigNumHD& i1, DBigNumHD& i2);
    static DVoid SubMag(DBigNumHD& i1, DBigNumHD& i2);

    // Constant-time fixed-width modular exponentiation: outBytes[0..modLen-1] = base^exp mod mod (big-endian bytes).
    // Requires modLen > 0 and mod odd ((modBytes[modLen - 1] & 1) == 1). Never strips leading zeros of base, exp, or out.
    static DBool ModPowFixed_CT(const DByte* baseBytes, DUInt32 baseLen, const DByte* expBytes, DUInt32 expLen,
                                const DByte* modBytes, DUInt32 modLen, DByte* outBytes);

    // Constant-time fixed-width modular multiplication: outBytes[0..modLen-1] = (a * b) mod mod (big-endian bytes).
    // Requires modLen > 0 and mod odd ((modBytes[modLen - 1] & 1) == 1).
    static DBool ModMulFixed_CT(const DByte* aBytes, DUInt32 aLen, const DByte* bBytes, DUInt32 bLen,
                                const DByte* modBytes, DUInt32 modLen, DByte* outBytes);

    // Fast variable-time fixed-width modular exponentiation for public exponents (e.g. RSA Verify / Encrypt, e=65537 fast path).
    // Requires modLen > 0 and mod odd ((modBytes[modLen - 1] & 1) == 1). Writes fixed modLen big-endian bytes to outBytes.
    static DBool ModPowPublic(const DByte* baseBytes, DUInt32 baseLen, const DByte* expBytes, DUInt32 expLen,
                              const DByte* modBytes, DUInt32 modLen, DByte* outBytes);

private:
    // 进位前缀扩容; 失败保留进入本函数时的缓冲和数据, 不回滚调用方更早的运算.
    DBool Expand();
    DVoid Contract();

private:
    DBool ReserveValueBytes(DInt32 byteCount);
    DBigNumHDData* m_pBufData;
    DByte* m_pIntData;  // Base on DUInt8
};
