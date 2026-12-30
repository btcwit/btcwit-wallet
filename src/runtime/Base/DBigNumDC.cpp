//
//  DBigNumDC.h
//
//  Created by BTCWit Contributors on 09/06/2021 for Dream.
//  Copyright 2021. All rights reserved.
//

#include "DBigNumDC.h"
#include "Base/DStdLib.h"

/////////////////////////////////////////////////////////////////////////
// DBigNumDC 的大整数实现
// 使用 28 bits 的数组，这样可以使用 Comba 乘法，还有一个隐藏的 exponent_
// 最多有 128 * 28 位 DChunk
//
// 实现了基本的 读取显示 加减乘除 移位比较
// 减法要求 this > other
// 乘法要求 乘以 32 OR 64，没有 big * big，支持乘以10的幂，支持快速平方
// 除法要求 this/other < 16bit


DBigNumDC::DBigNumDC() : exponent_(0), used_bigits_(0), overflow_(false), sink_(0)
{
    // 不清零 512B bigits_buffer_ (优化, 对齐上游 double-conversion 的 Bignum
    // 构造): 不变量是 [0, used_bigits_) 之外的 bigit 不可读 — 所有写入路径
    // (AssignXxx 自填 / AddBignum 预置进位区 / Align 显式补 0) 都先写后读.
    // BignumDtoa 一次建 4 个 / strtod 校正路径建 2 个, 每次省 2-3KB memset.
    // 正确性护栏: DTestNumConv 5.2 万例 + DGayConformance 325 万例.
}

DVoid DBigNumDC::Zero()
{
    used_bigits_ = 0;
    exponent_ = 0;
    overflow_ = false;
}

DBool DBigNumDC::HasOverflow() const
{
    return overflow_;
}

// 容量不够时的统一收口。置成一个良定义的 0, 并留下 sticky 标志让调用方能发现。
// 之所以不是"截断保留低位": 截断出来的数看着像个正常结果, 更难发现。
DVoid DBigNumDC::_SetOverflow()
{
    used_bigits_ = 0;
    exponent_ = 0;
    overflow_ = true;
}

DVoid DBigNumDC::Clamp()
{
    while (used_bigits_ > 0 && RawBigit(used_bigits_ - 1) == 0)
    {
        used_bigits_--;
    }
    if (used_bigits_ == 0)
    {
        exponent_ = 0;
    }
}

DBool DBigNumDC::IsClamped() const
{
    return used_bigits_ == 0 || RawBigit(used_bigits_ - 1) != 0;
}

DVoid DBigNumDC::AssignUInt16(const DUInt16 value)
{
    Zero();
    if (value > 0)
    {
        // 置最低位为 value
        RawBigit(0) = value;
        used_bigits_ = 1;
    }
}

DVoid DBigNumDC::AssignUInt64(DUInt64 value)
{
    Zero();
    for (DInt32 i = 0; value > 0; ++i)
    {
        // 每28位为一段 依次放入 bigits_buffer_
        RawBigit(i) = value & kBigitMask;
        value >>= kBigitSize;
        ++used_bigits_;
    }
}

DVoid DBigNumDC::AssignBignum(const DBigNumDC& other)
{
    // 三个值均复制
    exponent_ = other.exponent_;
    for (DInt32 i = 0; i < other.used_bigits_; ++i)
    {
        RawBigit(i) = other.RawBigit(i);
    }
    used_bigits_ = other.used_bigits_;
    overflow_ = other.overflow_;
}

// 作用：从base与指数表达初始化 value = base ^ power_exponent
// base=2-32 一般为10
// bignum.AssignPowerUInt16(10, 1) => 0xA
// bignum.AssignPowerUInt16(10, 2) => 0x64
// 算法原理: 不详, 待分析
DVoid DBigNumDC::AssignPowerUInt16(DUInt16 base, const DInt32 power_exponent)
{
    // 入口护栏 (2026-09 Base review §2.6)。base==0 会让下面的 "除尽 2" 循环
    // (0>>1 恒为 0, 最低位恒为 0) 无限转; power_exponent 为负 / 过大则 final_size
    // 会算溢出。Release 下原来这两条都只有 DAssert, 等于没有。
    if (base == 0 || power_exponent < 0 || power_exponent > kMaxSignificantBits)
    {
        _SetOverflow();
        return;
    }

    if (power_exponent == 0)
    {
        // 指数为0的时候，就直接赋值UInt16就好
        AssignUInt16(1);
        return;
    }

    Zero();

    // 需要移位多少
    DInt32 shifts = 0;
    while ((base & 1) == 0)
    {
        base >>= 1;
        shifts++;
    }

    DInt32 bit_size = 0;
    DInt32 tmp_base = base;
    while (tmp_base != 0)
    {
        tmp_base >>= 1;
        bit_size++;
    }
    const DInt32 final_size = bit_size * power_exponent;
    // 1 extra bigit for the shifting, and one for rounded final_size.
    if (!EnsureCapacity(final_size / kBigitSize + 2))
    {
        _SetOverflow();
        return;
    }

    // Left to Right exponentiation.
    DInt32 mask = 1;
    while (power_exponent >= mask)
    {
        mask <<= 1;
    }

    // The mask is now pointing to the bit above the most significant 1-bit of power_exponent.
    // Get rid of first 1-bit;
    mask >>= 2;
    DUInt64 this_value = base;

    bool delayed_multiplication = false;
    const DUInt64 max_32bits = 0xFFFFFFFF;
    while (mask != 0 && this_value <= max_32bits)
    {
        this_value = this_value * this_value;
        // Verify that there is enough space in this_value to perform the
        // multiplication.  The first bit_size bits must be 0.
        if ((power_exponent & mask) != 0)
        {
            DAssert(bit_size > 0);
            const DUInt64 base_bits_mask = ~((static_cast<DUInt64>(1) << (64 - bit_size)) - 1);
            const bool high_bits_zero = (this_value & base_bits_mask) == 0;
            if (high_bits_zero)
            {
                this_value *= base;
            }
            else
            {
                delayed_multiplication = true;
            }
        }
        mask >>= 1;
    }
    AssignUInt64(this_value);
    if (delayed_multiplication)
    {
        MultiplyByUInt32(base);
    }

    // Now do the same thing as a bignum.
    while (mask != 0)
    {
        Square();
        if ((power_exponent & mask) != 0)
        {
            MultiplyByUInt32(base);
        }
        mask >>= 1;
    }

    // And finally add the saved shifts.
    ShiftLeft(shifts * power_exponent);
}

// 从一段字符串中读取一个 DUInt64 出来
DUInt64 DBigNumDC::ReadUInt64(const DVector<const char> buffer, const DInt32 from, const DInt32 digits_to_read)
{
    // 标准的3步：读1个，转换，乘10加它
    DUInt64 result = 0;
    for (DInt32 i = from; i < from + digits_to_read; ++i)
    {
        const DInt32 digit = (DInt32)(DByte)buffer[i] - '0';
        DAssert(0 <= digit && digit <= 9);
        if (digit < 0 || digit > 9)
        {
            return 0;
        }
        result = result * 10 + (DUInt64)digit;
    }
    return result;
}

// 从一个十进制字符串初始化
DVoid DBigNumDC::AssignDecimalString(const DVector<const char> value)
{
    // 2^64 = 18446744073709551616 > 10^19
    static const DInt32 kMaxUint64DecimalDigits = 19;
    Zero();
    DInt32 length = value.length();
    // 入口护栏 (2026-09 Base review §2.6): 128 bigit 只装得下 kMaxDecimalChars 位
    // 十进制。超了直接拒, 不进循环 —— 否则 MultiplyByPowerOfTen/AddUInt64 会一路
    // 把 RawBigit 的下标推出 bigits_buffer_。
    if (length < 0 || length > kMaxDecimalChars)
    {
        _SetOverflow();
        return;
    }
    for (DInt32 i = 0; i < length; ++i)
    {
        const DChar ch = value[i];
        if (ch < '0' || ch > '9')
        {
            _SetOverflow();
            return;
        }
    }
    DUInt32 pos = 0;
    // 字符串长度 >= 19 时，读取19个字符
    while (length >= kMaxUint64DecimalDigits)
    {
        // 得到一个 UInt64，每19个字符一读
        const DUInt64 digits = ReadUInt64(value, pos, kMaxUint64DecimalDigits);
        // 前进
        pos += kMaxUint64DecimalDigits;
        length -= kMaxUint64DecimalDigits;
        // 每次乘以 10^19
        MultiplyByPowerOfTen(kMaxUint64DecimalDigits);
        // 加上读到的数
        AddUInt64(digits);
    }
    // 最后再读一波
    const DUInt64 digits = ReadUInt64(value, pos, length);
    MultiplyByPowerOfTen(length);
    AddUInt64(digits);
    Clamp();
}

DUInt64 DBigNumDC::HexCharValue(const DInt32 c)
{
    if ('0' <= c && c <= '9')
    {
        return (DUInt64)(c - '0');
    }
    if ('a' <= c && c <= 'f')
    {
        return (DUInt64)(c + 10 - 'a');
    }
    if ('A' <= c && c <= 'F')
    {
        return (DUInt64)(c + 10 - 'A');
    }
    DAssert('A' <= c && c <= 'F');
    return 0;
}

// 从十六进制字符串初始化，只给UT用，效率低一点不要紧
DVoid DBigNumDC::AssignHexString(DVector<const char> value)
{
    Zero();

    // 入口护栏 (2026-09 Base review §2.6): 128 bigit 只装得下 kMaxHexChars 位十六进制。
    if (value.length() < 0 || value.length() > kMaxHexChars)
    {
        _SetOverflow();
        return;
    }
    for (DInt32 i = 0; i < value.length(); ++i)
    {
        const DChar ch = value[i];
        const DBool ok = ('0' <= ch && ch <= '9') || ('a' <= ch && ch <= 'f') || ('A' <= ch && ch <= 'F');
        if (!ok)
        {
            _SetOverflow();
            return;
        }
    }
    if (!EnsureCapacity(((value.length() * 4) + kBigitSize - 1) / kBigitSize))
    {
        _SetOverflow();
        return;
    }
    DAssert(sizeof(DUInt64) * 8 >= kBigitSize + 4);  // 64 >= 32

    // 依次复制，每28位一转
    DUInt64 tmp = 0;
    for (DInt32 cnt = 0; !value.is_empty(); value.pop_back())
    {
        // 每次取1个字符
        tmp |= (HexCharValue((DByte)value.last()) << cnt);
        // 如果满了28位
        if ((cnt += 4) >= kBigitSize)
        {
            // 我们就添加一个
            RawBigit(used_bigits_++) = (tmp & kBigitMask);
            cnt -= kBigitSize;
            tmp >>= kBigitSize;
        }
    }
    // 如果最后还有，就再加上 (掩码保证每个 bigit 严格 <= kBigitMask)
    if (tmp > 0)
    {
        RawBigit(used_bigits_++) = (DUInt32)(tmp & kBigitMask);
    }
    Clamp();
}

// 每4位1计数 统计需要多少个hex
template <typename S>
static DInt32 SizeInHexChars(S number)
{
    DAssert(number > 0);
    DInt32 result = 0;
    while (number != 0)
    {
        number >>= 4;
        result++;
    }
    return result;
}

// 输入0-15的值，输出16进制字符0-9A-F
DChar DBigNumDC::HexCharOfValue(const DInt32 value)
{
    DAssert(0 <= value && value <= 16);
    if (value < 10)
    {
        return static_cast<char>(value + '0');
    }
    return static_cast<char>(value - 10 + 'A');
}

DBool DBigNumDC::ToHexString(char* buffer, const DInt32 buffer_size) const
{
    DAssert(IsClamped());
    // Each bigit must be printable as separate hex-character.
    DAssert(kBigitSize % 4 == 0);
    static const DInt32 kHexCharsPerBigit = kBigitSize / 4;

    if (used_bigits_ == 0)
    {
        if (buffer_size < 2)
        {
            return false;
        }
        buffer[0] = '0';
        buffer[1] = '\0';
        return true;
    }
    // We add 1 for the terminating '\0' character.
    const DInt32 needed_chars =
        (BigitLength() - 1) * kHexCharsPerBigit + SizeInHexChars(RawBigit(used_bigits_ - 1)) + 1;
    if (needed_chars > buffer_size)
    {
        return false;
    }
    DInt32 string_index = needed_chars - 1;
    buffer[string_index--] = '\0';
    for (DInt32 i = 0; i < exponent_; ++i)
    {
        for (DInt32 j = 0; j < kHexCharsPerBigit; ++j)
        {
            buffer[string_index--] = '0';
        }
    }
    for (DInt32 i = 0; i < used_bigits_ - 1; ++i)
    {
        DChunk current_bigit = RawBigit(i);
        for (DInt32 j = 0; j < kHexCharsPerBigit; ++j)
        {
            buffer[string_index--] = HexCharOfValue(current_bigit & 0xF);
            current_bigit >>= 4;
        }
    }
    // And finally the last bigit.
    DChunk most_significant_bigit = RawBigit(used_bigits_ - 1);
    while (most_significant_bigit != 0)
    {
        buffer[string_index--] = HexCharOfValue(most_significant_bigit & 0xF);
        most_significant_bigit >>= 4;
    }
    return true;
}

DVoid DBigNumDC::Align(const DBigNumDC& other)
{
    if (overflow_ || other.overflow_)
    {
        _SetOverflow();
        return;
    }
    // 自己的指数比other大，有以下两种情况，都会调整自己，使得a和other的指数一样
    // 方法是在自己的buffer后加0，同时减少指数
    if (exponent_ > other.exponent_)
    {
        // If "X" represents a "hidden" bigit (by the exponent) then we are in the
        // following case (a == this, b == other):
        // a:  aaaaaaXXXX   or a:   aaaaaXXX
        // b:     bbbbbbX      b: bbbbbbbbXX
        // We replace some of the hidden digits (X) of a with 0 digits.
        // a:  aaaaaa000X   or a:   aaaaa0XX
        const DInt32 zero_bigits = exponent_ - other.exponent_;
        if (!EnsureCapacity(used_bigits_ + zero_bigits))
        {
            _SetOverflow();
            return;
        }

        for (DInt32 i = used_bigits_ - 1; i >= 0; --i)
        {
            // 左移
            RawBigit(i + zero_bigits) = RawBigit(i);
        }
        for (DInt32 i = 0; i < zero_bigits; ++i)
        {
            // 最后附加 0
            RawBigit(i) = 0;
        }
        used_bigits_ = (DInt16)(used_bigits_ + zero_bigits);
        exponent_ = (DInt16)(exponent_ - zero_bigits);

        DAssert(used_bigits_ >= 0);
        DAssert(exponent_ >= 0);
    }
}

// 加整数转换为加BigNum
DVoid DBigNumDC::AddUInt64(const DUInt64 operand)
{
    if (overflow_) return;
    if (operand == 0)
    {
        return;
    }
    DBigNumDC other;
    other.AssignUInt64(operand);
    AddBignum(other);
}

// BigNum 加法
//
DVoid DBigNumDC::AddBignum(const DBigNumDC& other)
{
    if (overflow_ || other.overflow_)
    {
        _SetOverflow();
        return;
    }
    DAssert(IsClamped());
    DAssert(other.IsClamped());

    // 调整完后，自己的指数 <= other的指数，有以下两种情况
    Align(other);
    if (overflow_) return;

    // There are two possibilities:
    //   aaaaaaaaaaa 0000  (where the 0s represent a's exponent)
    //     bbbbb 00000000
    //   ----------------
    //   ccccccccccc 0000
    // or
    //    aaaaaaaaaa 0000
    //  bbbbbbbbb 0000000
    //  -----------------
    //  cccccccccccc 0000
    // In both cases we might need a carry bigit.

    // 需要两者的大的+1
    if (!EnsureCapacity(1 + DMax(BigitLength(), other.BigitLength()) - exponent_))
    {
        _SetOverflow();
        return;
    }
    DInt32 bigit_pos = other.exponent_ - exponent_;
    DAssert(bigit_pos >= 0);

    // 把 a 的高位部分提前置0
    for (DInt32 i = used_bigits_; i < bigit_pos; ++i)
    {
        RawBigit(i) = 0;
    }

    // 带进位的加法，一项项处理
    DChunk carry = 0;
    for (DInt32 i = 0; i < other.used_bigits_; ++i)
    {
        const DChunk my = (bigit_pos < used_bigits_) ? RawBigit(bigit_pos) : 0;
        const DChunk sum = my + other.RawBigit(i) + carry;
        RawBigit(bigit_pos) = sum & kBigitMask;
        carry = sum >> kBigitSize;
        ++bigit_pos;
    }
    // 最后carry还有，就最后再加
    while (carry != 0)
    {
        const DChunk my = (bigit_pos < used_bigits_) ? RawBigit(bigit_pos) : 0;
        const DChunk sum = my + carry;
        RawBigit(bigit_pos) = sum & kBigitMask;
        carry = sum >> kBigitSize;
        ++bigit_pos;
    }
    // 调整最终的 used_bigits_
    used_bigits_ = (DInt16)DMax(bigit_pos, static_cast<int>(used_bigits_));
    DAssert(IsClamped());
}


// 需要 this >= other.
DVoid DBigNumDC::SubtractBignum(const DBigNumDC& other)
{
    if (overflow_ || other.overflow_)
    {
        _SetOverflow();
        return;
    }
    DAssert(IsClamped());
    DAssert(other.IsClamped());
    if (Less(*this, other))
    {
        _SetOverflow();
        return;
    }

    // 调整指数 = other
    Align(other);
    if (overflow_) return;

    // 带借位的减法
    const DInt32 offset = other.exponent_ - exponent_;
    DChunk borrow = 0;
    DInt32 i;
    for (i = 0; i < other.used_bigits_; ++i)
    {
        DAssert((borrow == 0) || (borrow == 1));
        const DChunk difference = RawBigit(i + offset) - other.RawBigit(i) - borrow;
        RawBigit(i + offset) = difference & kBigitMask;
        borrow = difference >> (kChunkSize - 1);
    }
    while (borrow != 0)
    {
        if (i + offset >= used_bigits_)
        {
            _SetOverflow();
            return;
        }
        const DChunk difference = RawBigit(i + offset) - borrow;
        RawBigit(i + offset) = difference & kBigitMask;
        borrow = difference >> (kChunkSize - 1);
        ++i;
    }

    // 调整 used_bigits_ 为正常
    Clamp();
}

// 减 other * factor
DVoid DBigNumDC::SubtractTimes(const DBigNumDC& other, const DInt32 factor)
{
    if (overflow_ || other.overflow_ || factor < 0)
    {
        _SetOverflow();
        return;
    }
    if (factor == 0)
    {
        return;
    }
    DAssert(exponent_ <= other.exponent_);

    // 1 or 2 的情景，直接减 factor 次
    if (factor < 3)
    {
        for (DInt32 i = 0; i < factor; ++i)
        {
            SubtractBignum(other);
            if (overflow_) return;
        }
        return;
    }

    if (exponent_ > other.exponent_)
    {
        Align(other);
        if (overflow_) return;
    }

    DChunk borrow = 0;
    const DInt32 exponent_diff = other.exponent_ - exponent_;
    for (DInt32 i = 0; i < other.used_bigits_; ++i)
    {
        if (i + exponent_diff >= used_bigits_)
        {
            _SetOverflow();
            return;
        }
        // 每一Chunk依次处理，不超过 DUInt64
        const DDoubleChunk product = static_cast<DDoubleChunk>(factor) * other.RawBigit(i);
        const DDoubleChunk remove = borrow + product;
        const DChunk difference = RawBigit(i + exponent_diff) - (remove & kBigitMask);
        RawBigit(i + exponent_diff) = difference & kBigitMask;
        borrow = static_cast<DChunk>((difference >> (kChunkSize - 1)) + (remove >> kBigitSize));
    }
    // 最后还有的话
    for (DInt32 i = other.used_bigits_ + exponent_diff; i < used_bigits_; ++i)
    {
        if (borrow == 0)
        {
            Clamp();
            return;
        }
        const DChunk difference = RawBigit(i) - borrow;
        RawBigit(i) = difference & kBigitMask;
        borrow = difference >> (kChunkSize - 1);
    }
    if (borrow != 0)
    {
        _SetOverflow();
        return;
    }
    Clamp();
}

// 小于 28 位的移动
DVoid DBigNumDC::BigitsShiftLeft(const DInt32 shift_amount)
{
    if (overflow_) return;
    DAssert(shift_amount < kBigitSize);
    DAssert(shift_amount >= 0);
    if (shift_amount < 0 || shift_amount >= kBigitSize)
    {
        _SetOverflow();
        return;
    }
    if (shift_amount == 0)
    {
        return;
    }

    DChunk carry = 0;
    for (DInt32 i = 0; i < used_bigits_; ++i)
    {
        // 逐个计算并平移
        const DChunk new_carry = RawBigit(i) >> (kBigitSize - shift_amount);
        RawBigit(i) = ((RawBigit(i) << shift_amount) + carry) & kBigitMask;
        carry = new_carry;
    }
    if (carry != 0)
    {
        if (!EnsureCapacity(used_bigits_ + 1))
        {
            _SetOverflow();
            return;
        }
        // 如果还有 carry, 则要进位了
        RawBigit(used_bigits_) = carry;
        used_bigits_++;
    }
}

// 左移，多于28位的都算到指数上
DVoid DBigNumDC::ShiftLeft(const DInt32 shift_amount)
{
    if (overflow_) return;
    if (shift_amount < 0)
    {
        _SetOverflow();
        return;
    }
    if (used_bigits_ == 0)
    {
        return;
    }
    const DInt32 bigit_shift = shift_amount / kBigitSize;
    const DInt32 local_shift = shift_amount % kBigitSize;
    if (bigit_shift > kBigitCapacity || (DInt32)exponent_ + bigit_shift > kBigitCapacity)
    {
        _SetOverflow();
        return;
    }
    // 整体左移 28 的时候，直接加到 exponent_ 上
    exponent_ = (DInt16)(exponent_ + bigit_shift);

    if (local_shift > 0)
    {
        // 需要多一个Chuck
        if (!EnsureCapacity(used_bigits_ + 1))
        {
            _SetOverflow();
            return;
        }

        // 左移小于 28 位的部分
        BigitsShiftLeft(local_shift);
    }
}

DVoid DBigNumDC::MultiplyByUInt32(const DUInt32 factor)
{
    if (overflow_) return;
    // 处理特殊的值
    if (factor == 1)
    {
        return;
    }
    if (factor == 0)
    {
        Zero();
        return;
    }
    if (used_bigits_ == 0)
    {
        return;
    }

    // The product of a bigit with the factor is of size kBigitSize + 32.
    // Assert that this number + 1 (for the carry) fits into double chunk.
    DAssert(kDoubleChunkSize >= kBigitSize + 32 + 1);  // 64 > (28 + 32 + 1) = 61

    // 乘以 DUInt32 可以一项项来，带进位即可，使用 DUInt64 保存乘法结果
    DDoubleChunk carry = 0;
    for (DInt32 i = 0; i < used_bigits_; ++i)
    {
        const DDoubleChunk product = static_cast<DDoubleChunk>(factor) * RawBigit(i) + carry;
        RawBigit(i) = static_cast<DChunk>(product & kBigitMask);
        carry = (product >> kBigitSize);
    }
    while (carry != 0)
    {
        // 保存进位
        if (!EnsureCapacity(used_bigits_ + 1))
        {
            _SetOverflow();
            return;
        }
        RawBigit(used_bigits_) = carry & kBigitMask;
        used_bigits_++;
        carry >>= kBigitSize;
    }
}

DVoid DBigNumDC::MultiplyByUInt64(const DUInt64 factor)
{
    if (overflow_) return;
    // 处理特殊的值
    if (factor == 1)
    {
        return;
    }
    if (factor == 0)
    {
        Zero();
        return;
    }
    if (used_bigits_ == 0)
    {
        return;
    }
    DAssert(kBigitSize < 32);  // 28 < 32

    // 乘以 DUInt64, 需要使用 2个 DUInt64 来保存中间结果
    DUInt64 carry = 0;  // carry 会要略大一些
    const DUInt64 low = factor & 0xFFFFFFFF;
    const DUInt64 high = factor >> 32;
    for (DInt32 i = 0; i < used_bigits_; ++i)
    {
        const DUInt64 product_low = low * RawBigit(i);
        const DUInt64 product_high = high * RawBigit(i);
        const DUInt64 tmp = (carry & kBigitMask) + product_low;
        RawBigit(i) = tmp & kBigitMask;
        carry = (carry >> kBigitSize) + (tmp >> kBigitSize) + (product_high << (32 - kBigitSize));
    }
    while (carry != 0)
    {
        if (!EnsureCapacity(used_bigits_ + 1))
        {
            _SetOverflow();
            return;
        }
        RawBigit(used_bigits_) = carry & kBigitMask;
        used_bigits_++;
        carry >>= kBigitSize;
    }
}

// 乘以 10^x 转换成 乘以 5^x + 左移 x 位
// 这里有 5 的 1-12 次方, 以及 5 的 27次方
DVoid DBigNumDC::MultiplyByPowerOfTen(const DInt32 exponent)
{
    static const DUInt64 kFive27 = D_MAKE_UINT64(0x6765c793, fa10079d);
    static const DUInt16 kFive1 = 5;
    static const DUInt16 kFive2 = kFive1 * 5;
    static const DUInt16 kFive3 = kFive2 * 5;
    static const DUInt16 kFive4 = kFive3 * 5;
    static const DUInt16 kFive5 = kFive4 * 5;
    static const DUInt16 kFive6 = kFive5 * 5;
    static const DUInt32 kFive7 = kFive6 * 5;
    static const DUInt32 kFive8 = kFive7 * 5;
    static const DUInt32 kFive9 = kFive8 * 5;
    static const DUInt32 kFive10 = kFive9 * 5;
    static const DUInt32 kFive11 = kFive10 * 5;
    static const DUInt32 kFive12 = kFive11 * 5;
    static const DUInt32 kFive13 = kFive12 * 5;
    static const DUInt32 kFive1_to_12[] = { kFive1, kFive2, kFive3, kFive4,  kFive5,  kFive6,
                                            kFive7, kFive8, kFive9, kFive10, kFive11, kFive12 };

    if (overflow_) return;
    if (exponent < 0 || exponent > kMaxSignificantBits)
    {
        _SetOverflow();
        return;
    }
    DAssert(exponent >= 0);

    // 处理特殊值
    if (exponent == 0)
    {
        return;
    }
    if (used_bigits_ == 0)
    {
        return;
    }

    DInt32 remaining_exponent = exponent;
    // 当指数大于27的时候，每次乘以 5^27
    while (remaining_exponent >= 27)
    {
        MultiplyByUInt64(kFive27);
        remaining_exponent -= 27;
    }
    // 当指数大于13时，每次乘以 5^13
    while (remaining_exponent >= 13)
    {
        MultiplyByUInt32(kFive13);
        remaining_exponent -= 13;
    }
    // 乘以剩下来的指数
    if (remaining_exponent > 0)
    {
        MultiplyByUInt32(kFive1_to_12[remaining_exponent - 1]);
    }
    // 移位，相当于乘以 2^x
    ShiftLeft(exponent);
}

// 快速平方, 使用 Comba 乘法
DVoid DBigNumDC::Square()
{
    if (overflow_) return;
    // 确保位置够
    DAssert(IsClamped());
    if ((DInt32)exponent_ * 2 > kBigitCapacity)
    {
        _SetOverflow();
        return;
    }
    const DInt32 product_length = 2 * used_bigits_;
    if (!EnsureCapacity(product_length))
    {
        _SetOverflow();
        return;
    }

    // Comba 乘法: compute each column separately.
    // 其实就是当做多项式之后的运算结果
    // Example: r = a2a1a0 * b2b1b0.
    //    r =  1    * a0b0 +
    //        10    * (a1b0 + a0b1) +
    //        100   * (a2b0 + a1b1 + a0b2) +
    //        1000  * (a2b1 + a1b2) +
    //        10000 * a2b2
    //
    // In the worst case we have to accumulate nb-digits products of digit*digit.
    // Assert that the additional number of bits in a DDoubleChunk are enough to sum up used_digits of Bigit*Bigit.

    if ((1 << (2 * (kChunkSize - kBigitSize))) <= used_bigits_)
    {
        DAssert(0);
    }

    DDoubleChunk accumulator = 0;
    // First shift the digits so we don't overwrite them.
    const DInt32 copy_offset = used_bigits_;
    for (DInt32 i = 0; i < used_bigits_; ++i)
    {
        RawBigit(copy_offset + i) = RawBigit(i);
    }

    // We have two loops to avoid some 'if's in the loop.
    for (DInt32 i = 0; i < used_bigits_; ++i)
    {
        // Process temporary digit i with power i.
        // The sum of the two indices must be equal to i.
        DInt32 bigit_index1 = i;
        DInt32 bigit_index2 = 0;
        // Sum all of the sub-products.
        while (bigit_index1 >= 0)
        {
            const DChunk chunk1 = RawBigit(copy_offset + bigit_index1);
            const DChunk chunk2 = RawBigit(copy_offset + bigit_index2);
            accumulator += static_cast<DDoubleChunk>(chunk1) * chunk2;
            bigit_index1--;
            bigit_index2++;
        }
        RawBigit(i) = static_cast<DChunk>(accumulator) & kBigitMask;
        accumulator >>= kBigitSize;
    }
    for (DInt32 i = used_bigits_; i < product_length; ++i)
    {
        DInt32 bigit_index1 = used_bigits_ - 1;
        DInt32 bigit_index2 = i - bigit_index1;
        // Invariant: sum of both indices is again equal to i.
        // Inner loop runs 0 times on last iteration, emptying accumulator.
        while (bigit_index2 < used_bigits_)
        {
            const DChunk chunk1 = RawBigit(copy_offset + bigit_index1);
            const DChunk chunk2 = RawBigit(copy_offset + bigit_index2);
            accumulator += static_cast<DDoubleChunk>(chunk1) * chunk2;
            bigit_index1--;
            bigit_index2++;
        }
        // The overwritten RawBigit(i) will never be read in further loop iterations,
        // because bigit_index1 and bigit_index2 are always greater
        // than i - used_bigits_.
        RawBigit(i) = static_cast<DChunk>(accumulator) & kBigitMask;
        accumulator >>= kBigitSize;
    }

    DAssert(accumulator == 0);

    // 更新自身的属性值
    used_bigits_ = (DInt16)product_length;
    exponent_ *= 2;
    Clamp();
}

DVoid DBigNumDC::Times10()
{
    // 直接乘
    return MultiplyByUInt32(10);
}

// 返回商，自己为余数
// DInt32 result = this / other;
// this = this % other;
// 前置条件是: this/other < 16bit.
DUInt16 DBigNumDC::DivideModuloIntBignum(const DBigNumDC& other)
{
    if (overflow_ || other.overflow_ || other.used_bigits_ <= 0)
    {
        _SetOverflow();
        return 0;
    }
    DAssert(IsClamped());
    DAssert(other.IsClamped());
    DAssert(other.used_bigits_ > 0);

    // 小的时候直接返回 0
    if (BigitLength() < other.BigitLength())
    {
        return 0;
    }

    Align(other);
    if (overflow_) return 0;

    DUInt16 result = 0;

    // 使用减法代替除法，减去一个值的倍数，同时加上该值
    while (BigitLength() > other.BigitLength())
    {
        // 如果商很大的话，这个方法是非常低效的
        // 给 doubleToString 函数的话，基本够了 (less than 10)
        DAssert(other.RawBigit(other.used_bigits_ - 1) >= ((1 << kBigitSize) / 16));

        // 每次最多减去 65535 倍，这是前置条件要求的
        DAssert(RawBigit(used_bigits_ - 1) < 0x10000);
        result += static_cast<DUInt16>(RawBigit(used_bigits_ - 1));

        // 把多的这个Chuck的值全部减掉
        SubtractTimes(other, RawBigit(used_bigits_ - 1));
    }

    // 二者的Chuck数一致了
    DAssert(BigitLength() == other.BigitLength());

    const DChunk this_bigit = RawBigit(used_bigits_ - 1);
    const DChunk other_bigit = other.RawBigit(other.used_bigits_ - 1);

    if (other.used_bigits_ == 1)
    {
        // Shortcut for easy (and common) case.
        DInt32 quotient = this_bigit / other_bigit;
        RawBigit(used_bigits_ - 1) = this_bigit - other_bigit * quotient;
        DAssert(quotient < 0x10000);
        result += static_cast<DUInt16>(quotient);
        Clamp();
        return result;
    }

    // 单精度除法能否解决问题
    const DInt32 division_estimate = this_bigit / (other_bigit + 1);
    DAssert(division_estimate < 0x10000);
    result += static_cast<DUInt16>(division_estimate);
    SubtractTimes(other, division_estimate);

    if (other_bigit * (division_estimate + 1) > this_bigit)
    {
        // 解决了就返回，不行就还要接着减
        return result;
    }

    // 不停的比较和做减法
    while (LessEqual(other, *this))
    {
        SubtractBignum(other);
        result++;
    }
    return result;
}
// 比如 10000/17=588 余 4
// 先减去 100 倍的 17 (1700) => 8300/17
// 然后 再减去 83倍的 17 (1411) => 6889/17
// 然后 再减去 68倍的 17 (1156) => 5733/17
// 然后 再减去 57倍的 17 (969) => 4764/17
// 然后 再减去 47倍的 17 (799) => 3965/17
// 然后 再减去 39倍的 17 (663) => 3302/17
// 然后 再减去 33倍的 17 (561) => 2741/17
// 然后 再减去 27倍的 17 (459) => 2282/17
// 然后 再减去 22倍的 17 (374) => 1908/17
// 然后 再减去 19倍的 17 (323) => 1585/17  总和 495
// 然后 再减去 15倍的 17 (255) => 1330/17
// 然后 再减去 13倍的 17 (221) => 1109/17
// 然后 再减去 11倍的 17 (187) => 922/17
// 然后 再减去  9倍的 17 (153) => 769/17
// 然后 再减去  7倍的 17 (119) => 650/17
// 然后 再减去  6倍的 17 (102) => 548/17
// 然后 再减去  5倍的 17 ( 85) => 463/17
// 然后 再减去  4倍的 17 ( 68) => 395/17
// 然后 再减去  3倍的 17 ( 51) => 344/17
// 然后 再减去  3倍的 17 ( 51) => 293/17  总和 571
// 然后 再减去  2倍的 17 ( 34) => 259/17
// 然后 再减去  2倍的 17 ( 34) => 225/17
// 然后 再减去  2倍的 17 ( 34) => 191/17
// 然后 再减去  1倍的 17 ( 17) => 174/17
// 然后 再减去  1倍的 17 ( 17) => 157/17
// 然后 再减去  1倍的 17 ( 17) => 140/17
// 然后 再减去  1倍的 17 ( 17) => 123/17
// 然后 再减去  1倍的 17 ( 17) => 106/17
// 然后 再减去  1倍的 17 ( 17) => 89/17   总和 583
// 以上的倍数相加等于 583
// 89/17=5 余 4 所以结果为 588 余 4

DInt32 DBigNumDC::Compare(const DBigNumDC& a, const DBigNumDC& b)
{
    DAssert(a.IsClamped());
    DAssert(b.IsClamped());

    const DInt32 bigit_length_a = a.BigitLength();
    const DInt32 bigit_length_b = b.BigitLength();
    if (bigit_length_a < bigit_length_b)
    {
        return -1;
    }
    if (bigit_length_a > bigit_length_b)
    {
        return +1;
    }
    for (DInt32 i = bigit_length_a - 1; i >= DMin(a.exponent_, b.exponent_); --i)
    {
        const DChunk bigit_a = a.BigitOrZero(i);
        const DChunk bigit_b = b.BigitOrZero(i);
        if (bigit_a < bigit_b)
        {
            return -1;
        }
        if (bigit_a > bigit_b)
        {
            return +1;
        }
        // Otherwise they are equal up to this digit. Try the next digit.
    }
    return 0;
}

DBool DBigNumDC::Equal(const DBigNumDC& a, const DBigNumDC& b)
{
    return Compare(a, b) == 0;
}

DBool DBigNumDC::LessEqual(const DBigNumDC& a, const DBigNumDC& b)
{
    return Compare(a, b) <= 0;
}

DBool DBigNumDC::Less(const DBigNumDC& a, const DBigNumDC& b)
{
    return Compare(a, b) < 0;
}

// Returns Compare(a + b, c);
DInt32 DBigNumDC::PlusCompare(const DBigNumDC& a, const DBigNumDC& b, const DBigNumDC& c)
{
    DAssert(a.IsClamped());
    DAssert(b.IsClamped());
    DAssert(c.IsClamped());
    if (a.BigitLength() < b.BigitLength())
    {
        return PlusCompare(b, a, c);
    }
    if (a.BigitLength() + 1 < c.BigitLength())
    {
        return -1;
    }
    if (a.BigitLength() > c.BigitLength())
    {
        return +1;
    }
    // The exponent encodes 0-bigits. So if there are more 0-digits in 'a' than
    // 'b' has digits, then the bigit-length of 'a'+'b' must be equal to the one
    // of 'a'.
    if (a.exponent_ >= b.BigitLength() && a.BigitLength() < c.BigitLength())
    {
        return -1;
    }

    DChunk borrow = 0;
    // Starting at min_exponent all digits are == 0. So no need to compare them.
    const DInt32 min_exponent = DMin(DMin(a.exponent_, b.exponent_), c.exponent_);
    for (DInt32 i = c.BigitLength() - 1; i >= min_exponent; --i)
    {
        const DChunk chunk_a = a.BigitOrZero(i);
        const DChunk chunk_b = b.BigitOrZero(i);
        const DChunk chunk_c = c.BigitOrZero(i);
        const DChunk sum = chunk_a + chunk_b;
        if (sum > chunk_c + borrow)
        {
            return +1;
        }
        else
        {
            borrow = chunk_c + borrow - sum;
            if (borrow > 1)
            {
                return -1;
            }
            borrow <<= kBigitSize;
        }
    }
    if (borrow == 0)
    {
        return 0;
    }
    return -1;
}

// Returns a + b == c
DBool DBigNumDC::PlusEqual(const DBigNumDC& a, const DBigNumDC& b, const DBigNumDC& c)
{
    return PlusCompare(a, b, c) == 0;
}

// Returns a + b <= c
DBool DBigNumDC::PlusLessEqual(const DBigNumDC& a, const DBigNumDC& b, const DBigNumDC& c)
{
    return PlusCompare(a, b, c) <= 0;
}

// Returns a + b < c
DBool DBigNumDC::PlusLess(const DBigNumDC& a, const DBigNumDC& b, const DBigNumDC& c)
{
    return PlusCompare(a, b, c) < 0;
}

// 越界写落到 sink_ 而不是写穿 bigits_buffer_。上面每个调用点都已先问过
// EnsureCapacity, 走到这里说明有路径漏了检查 —— Debug 下 assert 抓, Release 下
// 至少不破坏内存, 并留下 HasOverflow() 让调用方发现。
DBigNumDC::DChunk& DBigNumDC::RawBigit(const DInt32 index)
{
    DAssert(static_cast<unsigned>(index) < kBigitCapacity);  // index < 128
    if (static_cast<unsigned>(index) >= (unsigned)kBigitCapacity)
    {
        overflow_ = true;
        sink_ = 0;
        return sink_;
    }
    return bigits_buffer_[index];
}

const DBigNumDC::DChunk& DBigNumDC::RawBigit(const DInt32 index) const
{
    DAssert(static_cast<unsigned>(index) < kBigitCapacity);  // index < 128
    if (static_cast<unsigned>(index) >= (unsigned)kBigitCapacity)
    {
        static const DChunk kOutOfRange = 0;
        return kOutOfRange;
    }
    return bigits_buffer_[index];
}

DBigNumDC::DChunk DBigNumDC::BigitOrZero(const DInt32 index) const
{
    if (index >= BigitLength())
    {
        return 0;
    }
    if (index < exponent_)
    {
        return 0;
    }
    return RawBigit(index - exponent_);
}

DInt32 DBigNumDC::BigitLength() const
{
    return used_bigits_ + exponent_;
}

// 由于是静态分配, 这里只判 size 会不会超过 128; 超了返 false (Release 下同样生效),
// 由调用方走 _SetOverflow() 收口。
DBool DBigNumDC::EnsureCapacity(const DInt32 size)
{
    if (size > kBigitCapacity)  // size > 128
    {
        // 这里不 DAssert: 容量不够是一个**可被调用方处理**的结果 (返 false →
        // 调用方 _SetOverflow), 不是编程错误。真正的编程错误 (漏调 EnsureCapacity)
        // 会在 RawBigit 里被 assert 抓。
        overflow_ = true;
        return false;
    }
    return true;
}
