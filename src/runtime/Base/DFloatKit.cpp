//
//  DFloatKit.cpp
//
//  Created by BTCWit Contributors on 09/23/2018 for Dream.
//  Copyright 2018. All rights reserved.
//

#include "DFloatKit.h"
#include "Base/DStdLib.h"


//////////////////////////////////////////////////////////////////////
// DFloatKit

// [1 8 23]
// [sign exp man]
DBool DFloatKit::SplitFloat(DFloat value, DUInt16* exp, DUInt32* frac)
{
    const DUInt32 u = float_to_uint32(value);
    if (exp) *exp = static_cast<DUInt16>((u & 0x7fffffffU) >> D_FLOAT_FRAC_BITS);
    if (frac) *frac = (u & 0x007fffffU);
    return ((u & 0x80000000U) == 0x80000000U);
}

// [1 11 52]
// [sign exp man]
DBool DFloatKit::SplitDouble(DDouble value, DUInt16* exp, DUInt64* frac)
{
    const DUInt64 u = double_to_uint64(value);
    if (exp) *exp = static_cast<DUInt16>((u & 0x7ff0000000000000ULL) >> D_DOUBLE_FRAC_BITS);
    if (frac) *frac = (u & 0x000fffffffffffffULL);
    return ((u & 0x8000000000000000ULL) == 0x8000000000000000ULL);
}

DFloatType DFloatKit::GetFloatType(DFloat value)
{
    // 根据定义判断即可
    DUInt16 exp = 0;
    DUInt32 man = 0;
    DBool sign = SplitFloat(value, &exp, &man);
    D_UNUSED(sign);
    if (exp == 0 && man == 0)
        return DFloatType::ZERO;
    else if (exp == 0)
    {
        return DFloatType::DENORMAL;
    }
    else if (exp < D_FLOAT_EXP_MAX)
    {
        return DFloatType::NORMAL;
    }
    else
    {
        if (man == 0)
            return DFloatType::INF;
        else
        {
            return DFloatType::NANUM;
        }
    }
}

DFloatType DFloatKit::GetDoubleType(DDouble value)
{
    DUInt16 exp = 0;
    DUInt64 man = 0;
    DBool sign = SplitDouble(value, &exp, &man);
    D_UNUSED(sign);
    if (exp == 0 && man == 0)
        return DFloatType::ZERO;
    else if (exp == 0)
    {
        return DFloatType::DENORMAL;
    }
    else if (exp < D_DOUBLE_EXP_MAX)
    {
        return DFloatType::NORMAL;
    }
    else
    {
        if (man == 0)
            return DFloatType::INF;
        else
        {
            return DFloatType::NANUM;
        }
    }
}

DVoid DFloatKit::ConvertFloatToIntPair(DFloat value, f32Int* pair)
{
    if (pair == nullptr) return;
    DUInt16 exp = 0;
    DUInt32 man = 0;
    DBool sign = SplitFloat(value, &exp, &man);

    if (exp == 0 && man == 0)
    {
        pair->sign = sign;
        pair->man = 0;
        pair->exp = 0;
    }
    else if (exp == 0)
    {
        // 非规格化数
        pair->sign = sign;
        pair->man = man;
        pair->exp = -149;
    }
    else if (exp < D_FLOAT_EXP_MAX)
    {
        // 规格化数
        pair->sign = sign;
        pair->man = man + (1 << 23);
        pair->exp = exp - 150;
    }
    else
    {
        // Inf 与 Nan 暂时不处理
        pair->sign = sign;
        pair->man = 0;
        pair->exp = 0;
        return;
    }
}

DVoid DFloatKit::ConvertDoubleToIntPair(DDouble value, f64Int* pair)
{
    if (pair == NULL) return;
    DUInt16 exp = 0;
    DUInt64 man = 0;
    DBool sign = SplitDouble(value, &exp, &man);

    if (exp == 0 && man == 0)
    {
        pair->sign = sign;
        pair->man = 0;
        pair->exp = 0;
    }
    else if (exp == 0)
    {
        pair->sign = sign;
        pair->man = man;
        pair->exp = -1074;
    }
    else if (exp < D_DOUBLE_EXP_MAX)
    {
        pair->sign = sign;
        pair->man = man + ((DUInt64)1 << 52);
        pair->exp = exp - 1075;
    }
    else
    {
        // Inf 与 Nan 暂时不处理
        pair->sign = sign;
        pair->man = 0;
        pair->exp = 0;
        return;
    }
}


// [1 8 23]
// [sign exp man]
// exp=[0,255] frac=[0,8388607]
DFloat DFloatKit::MakeFloat(DBool sign, DByte exp, DUInt32 frac)
{
    DUInt32 u = frac & 0x007FFFFFu;
    u |= ((DUInt32)exp & 0xFFu) << D_FLOAT_FRAC_BITS;
    if (sign)
    {
        u |= 0x80000000u;
    }
    return uint32_to_float(u);
}

// Using "1 00000000 00000000000000000000000"
// 位串 → float。'0'/'1' 之外的字符 (空格等) 一律跳过, 取前 32 个二进制位。
// 直接累积到 DUInt32 后经 uint32_to_float 位转, 字节序完全无关且无严格别名隐患。
DFloat DFloatKit::MakeFloat(DCStr strBit)
{
    if (strBit == NULL) return 0.0f;
    const DSizeT nLen = DStdLib::strlen(strBit);
    if (nLen < 32) return 0.0f;

    DUInt32 u = 0;
    DInt32 bits = 0;
    for (DSizeT i = 0; i < nLen && bits < 32; ++i)
    {
        const DChar ch = strBit[i];
        if (ch == '0')
        {
            u <<= 1;
            ++bits;
        }
        else if (ch == '1')
        {
            u = (u << 1) | 1u;
            ++bits;
        }
    }
    if (bits < 32) return 0.0f;
    return uint32_to_float(u);
}

// [1 11 52]
// [sign exp man]
// exp=[0,2047] frac=[0,4503599627370495]
DDouble DFloatKit::MakeDouble(DBool sign, DUInt16 exp, DUInt64 frac)
{
    DUInt64 u = frac & 0x000FFFFFFFFFFFFFull;
    u |= ((DUInt64)exp & 0x7FFull) << D_DOUBLE_FRAC_BITS;
    if (sign)
    {
        u |= 0x8000000000000000ull;
    }
    return uint64_to_double(u);
}

// Using "0 00000000000 0000000000000000000000000000000000000000000000000001"
// 同 MakeFloat, 64 位字节序无关版。
DDouble DFloatKit::MakeDouble(DCStr strBit)
{
    if (strBit == NULL) return 0.0;
    const DSizeT nLen = DStdLib::strlen(strBit);
    if (nLen < 64) return 0.0;

    DUInt64 u = 0;
    DInt32 bits = 0;
    for (DSizeT i = 0; i < nLen && bits < 64; ++i)
    {
        const DChar ch = strBit[i];
        if (ch == '0')
        {
            u <<= 1;
            ++bits;
        }
        else if (ch == '1')
        {
            u = (u << 1) | 1ull;
            ++bits;
        }
    }
    if (bits < 64) return 0.0;
    return uint64_to_double(u);
}
