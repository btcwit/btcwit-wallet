//
//  DPoly1305AVX2.h
//
//  Poly1305 block processing accelerated by AVX2 (4-block parallel).
//  完成 ChaCha20-Poly1305 AEAD 的 AVX2 化 —— ChaCha20 那半已有 DChaChaAVX2,
//  这半是 Poly1305 的 h *= r 主循环。
//
//  调用方 MUST check DCPUFeature::HasAVX2()。数学与标量 DPoly1305 完全一致
//  (5 个 26-bit limb, poly1305-donna-32 风格), 用预计算的 r^1..r^4 一次并行
//  吃 4 个 block: h' = (h + m0)*r^4 + m1*r^3 + m2*r^2 + m3*r^1 (mod 2^130-5)。
//  仅处理完整块 (每块补 hibit = 1<<24); 最后的 partial block 仍走标量 Finish。
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

class DAPI DPoly1305AVX2
{
public:
    // 用 AVX2 处理 m 的前 floor(bytes/64) 组 (每组 4 个 16-byte block)。
    //   h[5]:  26-bit-limb 累加器 (in/out)
    //   r[5]:  clamped r 的 5 个 limb
    //   m:     消息
    //   bytes: 可用字节数
    // 返回实际消费的字节数 (64 的整数倍); 剩余 (< 64 字节) 由调用方用标量处理。
    static DInt32 Blocks4(DUInt32 h[5], const DUInt32 r[5], const DByte* m, DInt32 bytes);

    // 64 位大缓冲重载: 处理 blocks 个 16-byte 块中的前 (blocks / 4) * 4 块, 返回已处理的字节数。
    static DSizeT Blocks4Span(DUInt32 h[5], const DUInt32 r[5], const DByte* m, DSizeT bytes);
};
