//
//  DMisc.h
//
//  Created by BTCWit Contributors on 06/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//
//  杂项工具集. 随机数 (非加密!) / 字节单位格式化 / 数论小函数.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"

// ----------------------------------------------------------------------------
// DMisc — 杂项工具静态接口.
//
// 三组功能:
//   1. 随机数 — 走 DStdLib::rand (LCG), 不是加密强度. 加密场景用 DCSPRNG.
//   2. 字节单位 — 把 64-bit byte 数转成人类可读 (B/KB/MB/GB) 字符串.
//   3. 数论 — GCD / 互质判断.
// ----------------------------------------------------------------------------
class DAPI DMisc
{
public:
    // 随机数 — 线程局部 xoshiro256** (周期 2^256 - 1, 首用由 OS CSPRNG 自动播种; 非密码学流, 密码学请用 RandomPwd / DBaseAPI::SecureRandom).

    // 为当前线程显式设定确定性种子 (经 SplitMix64 展开为 256-bit 状态, 适合可复现测试/模拟).
    static DVoid SRand(DUInt64 seed);
    // 随机 32-bit 无符号整数 (等价于 Random32).
    static DUInt32 Rand();
    // 随机 64-bit 无符号整数 (完整覆盖 2^64 值域, 等价于 Random64).
    static DUInt64 RandUInt64();
    // [0, bound) 无模偏差均匀随机整数 (Lemire 无偏拒绝采样; bound == 0 返 0).
    static DUInt32 RandRange(DUInt32 bound);
    // [0.0, 1.0) 53-bit 尾数均匀双精度浮点数.
    static DDouble RandDouble();

    // 随机小写字母 ('a'..'z', 无偏均匀分布).
    static DChar RandomChar();
    // 随机 16-bit.
    static DUInt16 Random16();
    // 随机 32-bit.
    static DUInt32 Random32();
    // 随机 64-bit (完整覆盖 2^64 值域).
    static DUInt64 Random64();
    // 随机 "名字" 风格字符串 (小写字母 + 4 位数字, 可读).
    static DStringA RandomName(DUInt32 chlen);
    // 密码学安全随机十六进制串 (chlen 个 OS CSPRNG 随机字节 → 2*chlen 个 [0-9A-F] 字符; CSPRNG 失败或超限时 fail-closed 返空串).
    static DStringA RandomPwd(DUInt32 chlen);
    // 随机小写字母串 ('a'-'z').
    static DStringA RandomStr(DUInt32 chlen);

    // 字符转换 — 字节计数 → 人类可读单位字符串.

    // 自动选最大单位 (历史兼容阈值: >=21474837 GB / >=20972 MB / >=21 KB / 否则 B).
    // 整倍数 (百分位 == 0) 输出 ".0" (如 "1.0 KB"), 非零百分位补齐两位 (如 1076 → "1.05 KB", 1536 → "1.50 KB").
    static DStringA ByteToNiceString(DUInt64 bytes);
    // 标准 1024 进制自适应单位格式化 (<1024 → "N B", >=1024 自动进 KB / MB / GB / TB / PB).
    static DStringA FormatBytes(DUInt64 nBytes);
    // 强制 KB. 例: 1024 → "1.0 KB", 1076 → "1.05 KB", 1536 → "1.50 KB"
    static DStringA ByteToKBString(DUInt64 bytes);
    // 强制 MB.
    static DStringA ByteToMBString(DUInt64 bytes);
    // 强制 GB.
    static DStringA ByteToGBString(DUInt64 bytes);

    // 最大公约数 — 迭代 Euclidean 算法. GCD(12, 18) = 6; GCD(D_INT_MIN, 0) 饱和返 D_INT_MAX.
    static DInt32 GCD(DInt32 x, DInt32 y);
    static DInt64 GCD64(DInt64 x, DInt64 y);
    // 最小公倍数 (非负; 含 0 返 0, 上溢饱和至 D_INT64_MAX).
    static DInt64 LCM(DInt64 x, DInt64 y);
    // 是否互质 (GCD == 1). IsCoPrime(7, 9) = true.
    static DBool IsCoPrime(DInt32 x, DInt32 y);

    D_DISALLOW_ALL_DEFAULT(DMisc)
};
