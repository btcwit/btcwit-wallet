//
//  DUTF8.h
//
//  Created by BTCWit Contributors on 03/18/2018 for Dream.
//  Copyright 2018. All rights reserved.
//
//  UTF-8 编解码工具. UCS-2 / UCS-4 (Unicode code point) 跟 UTF-8 字节流互转.
//
//  Dream 自己实现, 不调 libc/Win 的 MultiByteToWideChar. perf:
//    Windows UCS2->UTF8      Using 2244117 ns
//    Dream UCS2->UTF8        Using 67279 ns   (~33x faster)
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"

// Windows UCS2->UTF8      Using 2244117 ns
// Dream UCS2->UTF8        Using 67279 ns

// ----------------------------------------------------------------------------
// DUTF8 — UTF-8 编解码 + 工具函数.
//
// 命名约定:
//   *16 = 处理 UCS-2 (16-bit code point, ≤ U+FFFF)
//   *32 = 处理 UCS-4 / Unicode 6.1 (≤ U+10FFFF, 包含 supplementary plane)
//
// 注意: uBufSize 在很多接口里是 *字节数*, 不是元素数. 例如:
//   UTF8Length16(p, 10): p 是 UCS-2 数组, 10 是字节数 (= 5 elements).
//   UCS2ToUTF8(p, 10):   同上.
// 这与 DString::GetDataLength() (返 UCS-2 字符数, 不是字节) 配合时要 *2.
// ----------------------------------------------------------------------------
class DAPI DUTF8
{
public:
    // 算 UCS-2 数组 (含 NUL 终止) 编 UTF-8 后的总字节数. uBufSize 是字节数,
    // 用于防越界 (input 不含 NUL 时按 uBufSize 截断). 超出 32 位上限时饱和到 D_UINT_MAX (防回绕).
    static DUInt32 UTF8Length16(const DUInt16* pUnicode, DUInt32 uBufSize);
    static DSizeT UTF8Length16Ex(const DUInt16* pUnicode, DSizeT uBufSize);
    // 算 UCS-4 数组编 UTF-8 后的字节数 (RFC 3629: 仅计合法标量 U+0001..U+10FFFF, 代理区与 >U+10FFFF 计 0).
    // 超出 32 位上限时饱和到 D_UINT_MAX.
    static DUInt32 UTF8Length32(const DUInt32* pUnicode61, DUInt32 uBufSize);
    static DSizeT UTF8Length32Ex(const DUInt32* pUnicode61, DSizeT uBufSize);

public:
    // UCS-2/UTF-16 数组 → UTF-8 string. uBufSize 是 input 字节数. 支持代理对合成 4 字节 UTF-8.
    static DStringA UCS2ToUTF8(const DUInt16* pUnicode, DUInt32 uBufSize);
    // UTF-8 byte stream → DString (UTF-16, 等价于 UTF8ToUTF16). uBufSize 是 input 字节数.
    static DString UTF8ToUCS2(const DByte* pUTF8Str, DUInt32 uBufSize);
    // UCS-4 数组 → UTF-8 (RFC 3629, ≤ U+10FFFF). 非法代理项或越界码点忽略.
    static DStringA UCS4ToUTF8(const DUInt32* pUnicode61, DUInt32 uBufSize);
    // UTF-8 byte stream → UCS-4 (DUInt32) 数组. uBufSize 是 input 字节数;
    // pDest 容量 nDestCap 个 DUInt32 (用 GetUTF8CharCount32 预估)。返回写入终点指针
    // (调用方按 end - pDest 计码点数; pDest==NULL 或满则停)。无 DStringU 类, 故走
    // caller-buffer + 返回终点契约 (同 GBKToUCS2 / UTF16ToUCS4)。
    static DUInt32* UTF8ToUCS4(const DByte* pUTF8Str, DUInt32 uBufSize, DUInt32* pDest, DUInt32 nDestCap);

public:
    // 判 UTF-8 lead byte 的字节数 (1..6). 返 0 表示非 lead byte (= continuation
    // 或非法).
    // 例: isUTF8Lead16(0xE4) = 3 (3-byte sequence start)
    static DUInt32 isUTF8Lead16(DByte c);
    // 同上, 但识别 4-byte plane 起始字节.
    static DUInt32 isUTF8Lead32(DByte c);
    // 是否为 UTF-8 continuation byte (高两位是 10).
    static DBool isUTF8Tail(DByte c);

    // 整个 buffer 是否 UTF-8 —— **严格良构校验** (Unicode Table 3-7):
    // overlong、编码的代理 (U+D800-DFFF)、> U+10FFFF、5/6 字节序列一律返 false; NULL 返 false。
    // - isUTF8(const DByte*, DUInt32 / DInt32): 历史 C 串/缓冲语义, 遇首个 0x00 停止校验, 空串返 true。
    // - isUTF8(const DVoid*, DSizeT) / isUTF8(DStringRefA): 显式定长 span 校验, **不要求 NUL 终止**,
    //   校验完整 [0..size) 区间 (允许合法内嵌 U+0000 并继续校验其后字节)。
    static DBool isUTF8(const DByte* pUTF8Str, DUInt32 uSize);
    static DBool isUTF8(const DByte* pUTF8Str, DInt32 nSize);
    static DBool isUTF8(const DVoid* pBuffer, DSizeT size);
    static DBool isUTF8(decltype(nullptr), DInt32 nSize)
    {
        D_UNUSED(nSize);
        return false;
    }
    static DBool isUTF8(decltype(nullptr), DUInt32 uSize)
    {
        D_UNUSED(uSize);
        return false;
    }
#if defined(TARGET_64BIT)
    static DBool isUTF8(decltype(nullptr), DSizeT size)
    {
        D_UNUSED(size);
        return false;
    }
#endif
    static DBool isUTF8(DStringRefA str);
    // 数 UTF-8 buffer 里有多少个字符 (不含 NUL). 走 _Utf8SeqLen 严格校验, 只认
    // BMP (1..3 byte): 良构的 4 字节 (非 BMP) 序列按历史语义判非法 → 整串返 0
    // (非 BMP 用 GetUTF8CharCount32 / UTF8ToUTF16)。任何非法序列 (overlong/代理/
    // 越界/截断) 同样返 0。
    // 例: GetUTF8CharCount("中a", 4) = 2
    static DUInt32 GetUTF8CharCount(const DByte* pUTF8Str, DUInt32 uBufSize);
    // 数 UTF-8 buffer 里有多少个 Unicode 标量码点 (含 supplementary plane 4-byte, 遇首个 NUL 停止).
    // 走严格良构校验 + SSE2/NEON SIMD 加速; 非法序列整串返 0。给 UTF8ToUCS4 / DStringA::GetUTF8CharCount 用。
    static DUInt32 GetUTF8CharCount32(const DByte* pUTF8Str, DUInt32 uBufSize);
    // 定长 span 码点计数 (不遇 NUL 提前停止, 允许内嵌 U+0000); pOutValid 非空时回写是否良构。
    static DSizeT GetUTF8CharCount32Span(const DVoid* pBuffer, DSizeT size, DBool* pOutValid = NULL);

    // 推进到下一个 UTF-8 字符的起始 byte (遇 NUL 停在 NUL; 残缺序列按 WHATWG 最大合法前缀推进, 不吞后续 ASCII).
    static DByte* UTF8CharNext(DByte* pUTF8Str);
    // 回退到上一个 UTF-8 字符起始. pBegin 是 buffer 起点, 用于防 underflow.
    static DByte* UTF8CharPrev(DByte* pUTF8Str, DByte* pBegin);

public:
    // 把一个 UCS-2 code point 编码到 pStr (1/2/3 byte; 代理项输出 U+FFFD). 返写入字节数.
    static DUInt32 UTF8Encode16(DUInt16 c, DByte* pStr);
    // 解码 UTF-8 序列起始 → BMP 码点 (1..3 byte, 严格按 Table 3-7 逐字节短路由, 绝不越过 NUL 偷读).
    // 非法 / 截断 / 4+ 字节序列返 0 (*c 置 0). 三参有界重载额外限制最多读 uAvail 字节 (无需 NUL 终止).
    static DUInt32 UTF8Decode16(const DByte* pUTF8Str, DUInt16* c);
    static DUInt32 UTF8Decode16(const DByte* pUTF8Str, DSizeT uAvail, DUInt16* c);
    // 编码 Unicode 标量值 (RFC 3629: U+0000..U+10FFFF, 含 U+0000 → 1 字节 0x00).
    // 拒绝代理项 (0xD800..0xDFFF) 及 > 0x10FFFF, 非法返 0.
    static DUInt32 UTF8Encode32(DUInt32 c, DByte* pStr);
    // UTF-8 → UTF-16 (非 BMP 出代理对, 非法序列按 WHATWG 最大合法前缀替换为 U+FFFD; UTF8ToUCS2 与本函数等价).
    static DString UTF8ToUTF16(const DByte* pUTF8Str, DUInt32 uBufSize);

    // 解码 UTF-8 → Unicode 标量值 (1..4 byte, 严格按 Table 3-7 逐字节短路由, 绝不越过 NUL 偷读).
    // 非法 / 截断返 0 (*c 置 0). 三参有界重载额外限制最多读 uAvail 字节 (无需 NUL 终止).
    static DUInt32 UTF8Decode32(const DByte* pStr, DUInt32* c);
    static DUInt32 UTF8Decode32(const DByte* pStr, DSizeT uAvail, DUInt32* c);

    // 有界解一个码点 (2026-09 加, 收敛 DreamUI 四份私有解码器): 从 p 读至多 maxLen 字节, 解出码点写 *outCp
    // (outCp 可 NULL), 返消耗字节数. maxLen<=0 → 返 0 (*outCp=0); 非法首字节 / 截断 / overlong / 代理项 /
    // > U+10FFFF → *outCp=0xFFFD 返 1 (跳一字节继续).
    static DInt32 UTF8DecodeBounded(const DByte* p, DInt32 maxLen, DUInt32* outCp);

    // 严格解一个码点 (2026-09-25 加, Base review B2): p[0..avail) 开头若是良构的 UTF-8 序列 (Unicode Table 3-7:
    // 拒 overlong、编码的代理、> U+10FFFF、截断、非法首字节 / 续字节) → *outCp = 码点 (outCp 可 NULL), 返 1..4;
    // 否则返 0、*outCp 不动。验证器 —— 给 "遇到非法序列就整串拒收" 的调用方 (DUnicodeNorm 的 UTF-8 入口)。
    static DUInt32 UTF8DecodeStrict(const DByte* p, DUInt32 avail, DUInt32* outCp);

    // 有界拷贝 UTF-8 串 (2026-09 加, 台账 §2.18): 把 src 拷进 dst (容量 cap 字节, 含结尾 NUL), 放不下时**按字符
    // 边界**截断 —— 不会把一个多字节序列切成半截留在结尾。返写入的字节数 (不含 NUL)。dst==NULL 或 cap<=0 什么都
    // 不写、返 0; src==NULL 当空串。不校验 src 是否良构, 只保证截断点不落在续字节 (10xxxxxx) 上。
    static DUInt32 CopyTruncated(DChar* dst, DInt32 cap, DCStr src);

    // UAX #29 扩展字形簇 (Extended Grapheme Cluster) 边界 (2026-10 加, 台账 §2.19):
    //   - GraphemeNext: 从字节偏移 i (0 <= i < n) 往后走一个完整字形簇, 返下一个簇的起始偏移 (<= n; i>=n 返 n)。
    //   - GraphemePrev: 从字节偏移 i (0 < i <= n) 往前退一个完整字形簇, 返该簇的起始偏移 (>= 0; i<=0 返 0)。
    // 覆盖: CRLF、组合附加符 (Mn/Me/Mc, 如 e+U+0301)、变体选择符 (U+FE00..FE0F / E0100..E01EF)、键帽 (1+FE0F+20E3)、
    // emoji 肤色修饰 (U+1F3FB..1F3FF)、ZWJ 表情序列 (👨‍👩‍👧 / 🙋🏽‍♀️)、国旗区域指示符成对 (🇨🇳🇺🇸 → 2 簇)、
    // 韩文初/中/终声连写 (Hangul L/V/T/LV/LVT); 非法 UTF-8 字节各自算 1 字节独立单元, 绝不卡死。
    static DInt32 GraphemeNext(const DByte* p, DInt32 i, DInt32 n);
    static DInt32 GraphemePrev(const DByte* p, DInt32 i, DInt32 n);

    D_DISALLOW_ALL_DEFAULT(DUTF8)
};
