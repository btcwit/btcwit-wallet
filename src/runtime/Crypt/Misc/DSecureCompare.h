//
//  DSecureCompare.h
//
//  Constant-time byte comparison, selection, wipe, and buffer aliasing utilities.
//
//  所有掩码与比较原语内部均注入跨平台编译器不透明值屏障 (Value Barrier),
//  阻断 Clang/GCC/MSVC 在 -O2/-O3 + LTO 下将位掩码选择还原为分支或单路缓存访问 (LoopUnswitch)。
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

class DAPI DSecureCompare
{
public:
    // 编译器不透明值屏障: 原样返回 v, 但阻断编译器对 v 值域 ({0, ~0} 等) 的静态推导与分支合成。
    static DUInt32 ValueBarrierU32(DUInt32 v) noexcept;
    static DUInt64 ValueBarrierU64(DUInt64 v) noexcept;
    static DByte ValueBarrierByte(DByte v) noexcept;

    // 常时比较两段 byte: 返回 true 当且仅当 a[0..n-1] == b[0..n-1] (n==0 且指针合法或为 NULL 时返回 true)。
    static DBool Equal(const DByte* a, const DByte* b, DInt32 n) noexcept;
    static DBool EqualSpan(const DVoid* a, const DVoid* b, DSizeT n) noexcept;

    // 变长秘密比较 (口令 / Bearer Token): 固定完整扫描 b[0..bLen-1], 不因长度不等早退。
    static DBool EqualVarLen(const DByte* a, DInt32 aLen, const DByte* b, DInt32 bLen) noexcept;

    // 常时 conditional select: returns (cond != 0 ? a : b) without branching on cond.
    static DByte Select(DByte cond, DByte a, DByte b) noexcept;

    // 常时 mask: 返回 0x00 (cond=0) 或 0xFF (cond!=0), 经编译器值屏障保护。
    static DByte Mask(DByte cond) noexcept;

    // 常时 byte-array select: out[i] = cond ? a[i] : b[i] for i in [0, n).
    static DVoid SelectBytes(DByte cond, const DByte* a, const DByte* b, DByte* out, DInt32 n) noexcept;

    // 常时原地条件交换: cond != 0 时交换 a[0..n-1] 与 b[0..n-1].
    static DVoid CSwapBytes(DByte cond, DByte* a, DByte* b, DInt32 n) noexcept;

    // 抗死存储消除 (DSE) 与 LTO 内存擦除 (带编译器内存屏障)。
    static DVoid Zero(DVoid* p, DSizeT n) noexcept;

    // 常时 big-endian 多字节 unsigned 比较: 返回 1 当且仅当 a < b.
    static DByte LessThan(const DByte* a, const DByte* b, DInt32 n) noexcept;

    // 常时 IsZero: 返回 1 当且仅当 a[0..n-1] 全为 0 (n < 0 或 (n > 0 && a == NULL) 返回 0).
    static DByte IsZero(const DByte* a, DInt32 n) noexcept;
    static DByte IsZeroSpan(const DVoid* a, DSizeT n) noexcept;

    // 常时 big-endian 多字节 unsigned 比较: 返回 1 当且仅当 a > b / a >= b / a <= b.
    static DByte GreaterThan(const DByte* a, const DByte* b, DInt32 n) noexcept;
    static DByte GreaterOrEqual(const DByte* a, const DByte* b, DInt32 n) noexcept;
    static DByte LessOrEqual(const DByte* a, const DByte* b, DInt32 n) noexcept;

    // 缓冲区重叠检查辅助 (公开指针边界检查, 非秘密数据):
    //   BuffersOverlap: 任意非空交集 [a, a+aLen) ∩ [b, b+bLen) != ∅ 时返回 true.
    //   BuffersPartialOverlap: 当 out != in 且 [out, out+len) 与 [in, in+len) 相交时返回 true
    //                          (允许完全不重叠或严格原地 out == in, 拒绝错位部分重叠!).
    static DBool BuffersOverlap(const DVoid* a, DSizeT aLen, const DVoid* b, DSizeT bLen) noexcept;
    static DBool BuffersPartialOverlap(const DVoid* out, const DVoid* in, DSizeT len) noexcept;
};
