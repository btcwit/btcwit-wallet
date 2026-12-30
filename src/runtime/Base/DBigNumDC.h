//
//  DBigNumDC.h
//
//  Created by BTCWit Contributors on 09/06/2021 for Dream.
//  Copyright 2021. All rights reserved.
//
//  big-num for double-conversion — 给 Dragon4 / Grisu3 高精度 dtoa 用的大数库.
//  代码风格来自 Google double-conversion (V8 dtoa 的 reference impl).
//
//  存储模型: value = (bigits_buffer_) × 2^(exponent_ × 28). bigits 是 base-2^28
//  digits, 每个 DChunk (32-bit) 存一个 bigit. 128 个 bigit 上限 = 3584 bits >
//  10^1000, 足够覆盖 IEEE-754 double 的精确十进制表示.
//
//  典型用法 (内部):
//    DBigNumDC bn;
//    bn.AssignDecimalString(...);
//    bn.MultiplyByPowerOfTen(50);
//    bn.Compare(other);
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DVector.h"  // for DVector


// ----------------------------------------------------------------------------
// DBigNumDC — Dragon4/Grisu 专用大整数.
//
// 内部把数表示为 base-2^28 的 digit 数组 (bigits_buffer_) 乘以 2^(28 × exp).
// 28 是 sweet spot: 两个 28-bit 相乘是 56-bit, 装得下 DUInt64; 还有 8 bit
// 留 carry. Clamp 维护 used_bigits_ 让最高位非 0.
//
// 不重载运算符, 全用方法调 (Assign / Add / Sub / Mul / Divide / Compare).
// 因为是给 dtoa 用, 不暴露给上层应用直接做大数算术.
// ----------------------------------------------------------------------------
class DAPI DBigNumDC
{
public:
    // 构造 — 全 0, exp=0, used_bigits_=0.
    DBigNumDC();

    // 赋值
    // 清零. 等价 AssignUInt16(0) + 重置 exp.
    DVoid Zero();
    // 调整 used_bigits_, 使得最高的 0 都被消灭 (normalize).
    DVoid Clamp();  // 调整 used_bigits_, 使得最高的0都被消灭
    // 是否已 normalize (最高 bigit 非 0).
    DBool IsClamped() const;  // 判断最高的0有没有被消灭掉
    // 赋值小整数.
    DVoid AssignUInt16(const DUInt16 value);
    // 赋值 64-bit 整数.
    DVoid AssignUInt64(DUInt64 value);
    // 拷贝另一个 BigNum.
    DVoid AssignBignum(const DBigNumDC& other);
    // 计算 base^exponent 后赋值给 this. base 必须 <= UInt16.
    // 例: AssignPowerUInt16(10, 100) → this = 10^100
    // base==0 / exponent<0 / 结果超出 128 bigit → 值置 0 且 HasOverflow() 为 true。
    DVoid AssignPowerUInt16(DUInt16 base, const DInt32 exponent);

    // 读取与显示
    // 从 buffer[from..from+digits_to_read) 读十进制数返 UInt64. helper.
    static DUInt64 ReadUInt64(const DVector<const char> buffer, const DInt32 from, const DInt32 digits_to_read);
    // 从十进制字符串赋值. 例: AssignDecimalString("12345").
    DVoid AssignDecimalString(const DVector<const char> value);
    // hex char → 0..15.
    static DUInt64 HexCharValue(const DInt32 c);
    // 从十六进制字符串赋值.
    DVoid AssignHexString(const DVector<const char> value);
    // 0..15 → hex char.
    static DChar HexCharOfValue(const DInt32 value);
    // 写出十六进制表示到 buffer. 返成功 (buffer_size 不够返 false).
    DBool ToHexString(char* buffer, const DInt32 buffer_size) const;

    // 加法 — 之前需要 Align 对齐 exponent.
    // 调整 this.exponent_ <= other.exponent_ (左移 bigits 凑齐).
    DVoid Align(const DBigNumDC& other);  // 调整 exponent_ <= other.exponent_
    // this += operand.
    DVoid AddUInt64(const DUInt64 operand);
    // this += other.
    DVoid AddBignum(const DBigNumDC& other);

    // 减法 — 需要 this > other (调用方保证, 否则 underflow).
    DVoid SubtractBignum(const DBigNumDC& other);
    // this -= other * factor. 多倍减法, 用 Chunk 步进.
    DVoid SubtractTimes(const DBigNumDC& other, const DInt32 factor);  // 减多倍 也是Chuck依次处理

    // 乘法 — 没有乘以 BigNum 的 (只乘小数 / 10^N), Dragon4 用不到大乘大.
    // this *= factor (32-bit).
    DVoid MultiplyByUInt32(const DUInt32 factor);
    // this *= factor (64-bit).
    DVoid MultiplyByUInt64(const DUInt64 factor);
    // this *= 10^exponent. 给 dtoa 缩放 mantissa 用.
    DVoid MultiplyByPowerOfTen(const DInt32 exponent);
    // this *= this (Comba 算法).
    DVoid Square();  // Comba
    // this *= 10. 比 MultiplyByPowerOfTen(1) 快.
    DVoid Times10();

    // 除法 — 返商, 需要 this/other < 16bit (Grisu 步进商).
    DUInt16 DivideModuloIntBignum(const DBigNumDC& other);

    // 左移 < 28 位 (bigit 内). 单 bigit 处理.
    DVoid BigitsShiftLeft(const DInt32 shift_amount);  // 左移 < 28 位
    // 左移任意位数 — 充分利用 exponent_ 字段 (整 28 位时直接调 exp).
    DVoid ShiftLeft(const DInt32 shift_amount);  // 左移 充分利用 exponent_

    // 比较
    // a vs b: 返 -1/0/+1.
    static DInt32 Compare(const DBigNumDC& a, const DBigNumDC& b);
    static DBool Equal(const DBigNumDC& a, const DBigNumDC& b);
    static DBool LessEqual(const DBigNumDC& a, const DBigNumDC& b);
    static DBool Less(const DBigNumDC& a, const DBigNumDC& b);

    // (a+b) vs c. 用于 Dragon4 决定 rounding direction.
    static DInt32 PlusCompare(const DBigNumDC& a, const DBigNumDC& b, const DBigNumDC& c);
    static DBool PlusEqual(const DBigNumDC& a, const DBigNumDC& b, const DBigNumDC& c);
    static DBool PlusLessEqual(const DBigNumDC& a, const DBigNumDC& b, const DBigNumDC& c);
    static DBool PlusLess(const DBigNumDC& a, const DBigNumDC& b, const DBigNumDC& c);

    // 3584 = 128 * 28. We can represent 2^3584 > 10^1000 accurately.
    static const DInt32 kMaxSignificantBits = 3584;

    // 容量上限 — 存储是静态的 128 个 bigit, 装不下的输入一律被拒绝 (不截断、不越界)。
    // AssignHexString: 128 * 28 / 4 = 896 个 hex 字符。
    static const DInt32 kMaxHexChars = 896;
    // AssignDecimalString: 1070 个十进制字符。上限不是 floor(3584/log2(10))=1078 ——
    // AssignDecimalString 内部靠 AddBignum 拼接，而 AddBignum 要额外留一个进位 bigit
    // (EnsureCapacity(1 + BigitLength()))，实际可用 127 bigit = 3556 bit，
    // floor(3556/log2(10)) = 1070。
    static const DInt32 kMaxDecimalChars = 1070;

    // 溢出标志 (sticky)。任何一次运算或赋值超出 128 bigit 容量, 都会把本对象置成
    // 数值 0 并把这个标志置 true, 直到下一次 Zero() / Assign* 复位。
    // 注意: Release 下也生效 —— 旧实现只有 DAssert, NDEBUG 时是空语句, 越界会
    // 直接写穿 bigits_buffer_ (2026-09 Base review §2.6)。
    DBool HasOverflow() const;

    typedef DUInt32 DChunk;
    typedef DUInt64 DDoubleChunk;
    // 读/写 第 index 个 bigit (内部 storage 访问)。越界写落到 sink_ 并置溢出标志,
    // 越界读返 0 —— 两者都不碰 bigits_buffer_ 之外的内存。
    DChunk& RawBigit(const DInt32 index);
    const DChunk& RawBigit(const DInt32 index) const;
    // 同上, 越界返 0.
    DChunk BigitOrZero(const DInt32 index) const;
    // 总 bigit 数 (含 exponent 偏移).
    DInt32 BigitLength() const;  // used_bigits_ + exponent_;
    // 内部分配检查 — size > capacity 返 false 并置溢出标志 (Debug 下另加 assert)。
    DBool EnsureCapacity(const DInt32 size);

private:
    static const DInt32 kChunkSize = sizeof(DChunk) * 8;                    // 32
    static const DInt32 kDoubleChunkSize = sizeof(DDoubleChunk) * 8;        // 64
    static const DInt32 kBigitSize = 28;                                    // 每个 Bigit 28 位
    static const DChunk kBigitMask = (1 << kBigitSize) - 1;                 // 28位的Mask = 0x0fffffff
    static const DInt32 kBigitCapacity = kMaxSignificantBits / kBigitSize;  // 128

private:
    // 取值为 (bigits_buffer_) * 2 ^ (exponent_ * 28)
    // bigits_buffer_[0] 记录最低有效位
    DInt16 exponent_;                       // 指数，记录偏移了多少个 28 位，可以节省运算时间
    DChunk bigits_buffer_[kBigitCapacity];  // DUInt32 buf[128];
    DInt16 used_bigits_;                    // 当前使用了多少个 DChunk
    DBool overflow_;                        // 容量溢出标志 (sticky, Zero() 复位)
    DChunk sink_;                           // 越界写的去处 —— 保证不写穿 bigits_buffer_

private:
    // 容量不够时的统一收口: 值置 0 + 置溢出标志。
    DVoid _SetOverflow();

    D_DISALLOW_COPY_AND_ASSIGN(DBigNumDC)
};
