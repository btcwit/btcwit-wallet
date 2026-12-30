//
//  DDeflate.cpp
//
//  Created by BTCWit Contributors on 02/14/2019 for Dream.
//  Copyright 2019. All rights reserved.
//

#include "DDeflate.h"
#include "DDeflateInternal.h"
#include "Base/DAPI.h"
#include "Base/DAtomic.h"
#include "Base/DMemAlloc.h"
#include "Base/DNew.h"
#include "Base/DStdLib.h"
#include "Base/DBitStream.h"
#include "Base/DString.h"
#include "Base/DThread.h"

//////////////////////////////////////////////////////////////////////
// DDeflate
//
// 解析攻略
// https://www.cnblogs.com/esingchan/p/3958962.html
// RFC详细文档
// https://datatracker.ietf.org/doc/rfc1951/
// ZLIB官网
// http://www.zlib.net/
// ZLIB Benchmark
// http://www.htslib.org/benchmarks/zlib.html

// 2019 版 UnZip (dynamic-Huffman-only, 靠一组外部链接的全局表 + init()/findmatch*() 工作,
// 非可重入, 且 `init` 这种名字在静态库里会跟用户代码撞符号) 于 2026-09 删除: 生产零调用方,
// 全部功能由下面自包含的 Inflate (BTYPE 00/01/10 + 多 block) 覆盖.
// 下面两张 length/distance 区间表是 RFC 1951 §3.2.5 的常量, Inflate/Deflate 共用.
// ============================================================================
// Phase 4 — stored block + zlib wrapper (decode + encode)
// ============================================================================

#include "Base/DChecksum.h"  // Adler-32 (zlib) — 校验和在 Base, Codec 不依赖 Crypt


// Canonical Huffman 表 — RFC 1951 §3.2.2 算法生成. 自包含, 不共享旧 DHuff/globals.
//   count[len]  = # codes of length len (len ∈ 1..15)
//   first[len]  = 该长度第一个 canonical code (numeric)
//   base[len]   = symbols[] 里该长度第一个 symbol 的 index
//   symbols[]   = sorted by (length asc, then symbol asc), 仅含 len>0 的 symbol
// 解码: 累 bits MSB-first, 每加 1 bit 试是否落在 [first[len], first[len]+count[len])
// 区间, 落进就取 symbols[base[len] + (code - first[len])].
// RFC 1951 §3.2.6 fixed Huffman 字面/长度码长 (144×8 + 112×9 + 24×7 + 8×8 = 288)。
// fixed 分支改走与 dynamic 同一个 _buildHuffTable (+LUT), 手写三层试探已删。
static const DUInt16 kDeflateFixedLens[288] = {
    8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,  // 0..15
    8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,  // 16..31
    8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,  // 32..47
    8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,  // 48..63
    8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,  // 64..79
    8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,  // 80..95
    8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,  // 96..111
    8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,  // 112..127
    8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,  // 128..143
    9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,  // 144..159
    9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,  // 160..175
    9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,  // 176..191
    9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,  // 192..207
    9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,  // 208..223
    9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,  // 224..239
    9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,  // 240..255
    7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,  // 256..271
    7, 7, 7, 7, 7, 7, 7, 7, 8, 8, 8, 8, 8, 8, 8, 8,  // 272..287
};

struct DDefHuffTable
{
    static const DInt32 kLutBits = 11;
    static const DInt32 kLutSize = 1 << kLutBits;
    static const DUInt16 kLutSymMask = 0x7FFu;
    DUInt16 count[16];
    DUInt32 first[16];
    DInt32 base[16];
    DUInt16 symbols[320];  // hlit 286 + hdist 30 < 320
    DInt32 maxLen;         // 最长非零码长 (用来界 decode 循环).
    // 11-bit LSB-first 预反转查找表 (4KB 常驻 L1d): 直接用 (bitBuf & 2047) 一步查出 (len<<11 | sym),
    // 覆盖 99%+ 动态 Huffman 码字! lut==0 表 miss → 落回逐位慢路 (>11bit 长码)。
    DUInt16 lut[kLutSize];
};

static inline DUInt32 _RevBits(DUInt32 code, DInt32 len)
{
    DUInt32 r = 0;
    for (DInt32 i = 0; i < len; i++)
    {
        r = (r << 1) | (code & 1u);
        code >>= 1;
    }
    return r;
}

static DBool _buildHuffTable(const DUInt16* lens, DInt32 nSyms, DDefHuffTable* ht)
{
    if (!lens || !ht || nSyms <= 0 || nSyms > 320) return false;
    for (DInt32 i = 0; i < 16; i++)
    {
        ht->count[i] = 0;
        ht->first[i] = 0;
        ht->base[i] = 0;
    }
    for (DInt32 i = 0; i < nSyms; i++)
    {
        if (lens[i] >= 16) return false;
        ht->count[lens[i]]++;
    }
    ht->count[0] = 0;

    // 算 first[] / base[].
    DUInt32 code = 0;
    DInt32 baseAcc = 0;
    ht->maxLen = 0;
    DInt32 offset[16];
    for (DInt32 len = 1; len < 16; len++)
    {
        code = (code + ht->count[len - 1]) << 1;
        ht->first[len] = code;
        ht->base[len] = baseAcc;
        offset[len] = baseAcc;
        baseAcc += ht->count[len];
        if (ht->count[len] > 0) ht->maxLen = len;
    }

    // 整 length-class 的最大 code 不能溢出 (即 code + count[len] - 1 < (1<<len)).
    DUInt32 codeCheck = 0;
    for (DInt32 len = 1; len < 16; len++)
    {
        codeCheck = (codeCheck + ht->count[len - 1]) << 1;
        if (ht->count[len] != 0 && codeCheck + ht->count[len] - 1 >= ((DUInt32)1 << len)) return false;
    }

    // Fill symbols[] sorted by (length, symbol).
    for (DInt32 sym = 0; sym < nSyms; sym++)
    {
        DUInt16 len = lens[sym];
        if (len != 0) ht->symbols[offset[len]++] = (DUInt16)sym;
    }

    // 11-bit LSB-first 预反转 LUT 展开: 码长 len 的第 k 个 canonical code 反转后落在低 len 位,
    // 高 (11-len) 位遍历所有填充组合, 解码期只需 lut[bitBuf & 2047u] 一次访存!
    DStdLib::memset(ht->lut, 0, sizeof(ht->lut));
    for (DInt32 len = 1; len <= ht->maxLen && len <= DDefHuffTable::kLutBits; len++)
    {
        if (ht->count[len] == 0) continue;
        DUInt32 step = ((DUInt32)1) << len;
        for (DUInt32 k = 0; k < ht->count[len]; ++k)
        {
            DUInt32 rev = _RevBits(ht->first[len] + k, len);
            DUInt16 symv = ht->symbols[(DInt32)ht->base[len] + (DInt32)k];
            DUInt16 packed = (DUInt16)(((DUInt32)len << DDefHuffTable::kLutBits) |
                                       ((DUInt32)symv & (DUInt32)DDefHuffTable::kLutSymMask));
            for (DUInt32 idx = rev; idx < (DUInt32)DDefHuffTable::kLutSize; idx += step)
                ht->lut[idx] = packed;
        }
    }

    // 空表 (全 0 lengths) 也是合法 (例如 distance 表 1 symbol 用不到).
    return true;
}


DBuffer DDeflate::Inflate(const DByte* buf, DInt32 len, DInt64 maxOut)
{
    if (buf == NULL && len > 0) return DBuffer();
    if (len < 0 || maxOut < 0) return DBuffer();
    DBool valid;
    return _DInflateChecked(buf, len, maxOut > 0 ? maxOut : -1, valid);
}

DBuffer DDeflate::Inflate(const DBuffer& raw, DInt64 maxOut)
{
    return Inflate(raw.GetBuf(), (DInt32)raw.GetSize(), maxOut);
}

DBuffer _DInflateChecked(const DBuffer& raw, DInt64 maxOut, DBool& valid)
{
    return _DInflateChecked(raw.GetBuf(), (DInt32)raw.GetSize(), maxOut, valid);
}

DBuffer _DInflateWithDict(const DByte* p, DInt32 totalLen, DInt64 maxOut, const DByte* dict, DInt32 dictLen,
                          DBool allowSyncFlush, DBool& valid, DBool deflate64)
{
    valid = false;
    // RFC 1951 — multi-block deflate stream. 每 block:
    //   bit0 (LSB): BFINAL
    //   bit1-2:     BTYPE (00=stored, 01=fixed Huffman, 10=dynamic, 11=reserved)
    //
    // Bit packing 规则 (RFC 1951 §3.1.1):
    //   - 普通 LSB-first 位流 (byte[0] bit 0 = bit 0 of stream)
    //   - Huffman 码 MSB-first (= 收到 bit 后高位先到位)
    if (p == NULL || totalLen <= 0 || totalLen > D_INT_MAX) return DBuffer();
    if (dictLen < 0 || (dictLen > 0 && dict == NULL)) return DBuffer();
    DInt32 bytePos = 0;  // next byte to pull into bitBuf

    // Buffered bit reader (LSB-first). bitBuf 低位 = 下一个待消费 bit。
    // 64-bit 一次填充 (branchless refill): 单条 8 字节非对齐读取装满 56..63 bits。
    DUInt64 bitBuf = 0;
    DInt32 bitCnt = 0;  // bitBuf 内有效 bit 数 (≤64)
    auto loadLE64 = [](const DByte* s) -> DUInt64
    {
        DUInt64 v = 0;
        DStdLib::memcpy(&v, s, 8);
        return v;
    };
    auto refill = [&]()
    {
        if (bytePos + 8 <= totalLen)
        {
            bitBuf |= loadLE64(p + bytePos) << bitCnt;
            bytePos += (63 - bitCnt) >> 3;
            bitCnt |= 56;
            return;
        }
        while (bitCnt <= 56 && bytePos < totalLen)
        {
            bitBuf |= (DUInt64)p[bytePos++] << bitCnt;
            bitCnt += 8;
        }
    };
    // 读 n(0..32) 位 LSB-first; 不够 (truncated) → 返 0xFFFFFFFF (overflow sentinel)。
    auto readBitsLSB = [&](DInt32 n) -> DUInt32
    {
        if (bitCnt < n) refill();
        if (bitCnt < n) return 0xFFFFFFFFu;
        DUInt32 v = (DUInt32)(bitBuf & (((DUInt64)1 << n) - 1));
        bitBuf >>= n;
        bitCnt -= n;
        return v;
    };

    DInt64 maxOutWithDict = (maxOut >= 0) ? (maxOut + (DInt64)dictLen) : -1;
    if (maxOutWithDict > D_INT_MAX) maxOutWithDict = D_INT_MAX;

    DBuffer out;
    // 保守预留, GetSub 截到真实长度. totalLen*4 在 DInt32 会溢出 (输入 >512MB),
    // 用 64 位算并卡 D_INT_MAX.
    DInt64 initCap = (DInt64)dictLen + (DInt64)totalLen * 4;
    if (initCap < (DInt64)dictLen + 256) initCap = (DInt64)dictLen + 256;
    if (initCap > D_INT_MAX) initCap = D_INT_MAX;
    if (maxOutWithDict >= 0 && initCap > maxOutWithDict) initCap = maxOutWithDict;
    if (initCap < (DInt64)dictLen) return DBuffer();
    if (!out.Reserve((DInt32)initCap)) return DBuffer();
    DUInt32 outCap = out.GetSize();
    DUInt32 outSize = 0;
    if (dictLen > 0)
    {
        DStdLib::memcpy(out.GetBuf(), dict, (DSizeT)dictLen);
        outSize = (DUInt32)dictLen;
    }
    // 扩容: 返 false = 分配失败 / need 超 2GB (解压炸弹). 调用方必须检查并提前
    // 返回 — 否则 out 仍是旧/null-singleton buffer, 后续 memcpy / 逐字节写就是
    // 堆越界. (newCap = outCap*2 在 DUInt32 会 wrap, 必须 64 位算.)
    DByte* outPtr = out.GetBuf();
    auto ensureCap = [&](DUInt32 need) -> DBool
    {
        if (maxOutWithDict >= 0 && (DUInt64)need > (DUInt64)maxOutWithDict) return false;  // 超过输出上限 → 停
        if (need <= outCap) return true;
        DUInt64 newCap = (DUInt64)outCap * 2;
        if (newCap < need) newCap = need;
        if (newCap > (DUInt64)D_INT_MAX) newCap = (DUInt64)D_INT_MAX;
        if (maxOutWithDict >= 0 && newCap > (DUInt64)maxOutWithDict) newCap = (DUInt64)maxOutWithDict;
        if (newCap < need) return false;  // need 本身 > 2GB, 放弃
        DBuffer bigger;
        if (!bigger.Reserve((DInt32)newCap)) return false;
        DByte* bigBuf = bigger.GetBuf();
        if (bigBuf == NULL) return false;
        if (outSize > 0) DStdLib::memcpy(bigBuf, outPtr, outSize);
        out = bigger;
        outPtr = bigBuf;
        outCap = (DUInt32)newCap;
        return true;
    };

    // ---- 共享 Huffman 解码器: 11-bit LSB 预反转 LUT 快路 + 逐位慢路 (>11bit 长码 / 流尾) ----
    auto decodeHuffGen = [&](const DDefHuffTable* ht) -> DInt32
    {
        if (bitCnt < DDefHuffTable::kLutBits) refill();
        if (bitCnt >= DDefHuffTable::kLutBits)
        {
            DUInt16 e = ht->lut[bitBuf & (DUInt64)(DDefHuffTable::kLutSize - 1)];
            if (e != 0)
            {
                DInt32 l = (DInt32)(e >> DDefHuffTable::kLutBits);
                bitBuf >>= l;
                bitCnt -= l;
                return (DInt32)(e & DDefHuffTable::kLutSymMask);
            }
        }
        DUInt32 code = 0;
        for (DInt32 len = 1; len <= ht->maxLen && len < 16; len++)
        {
            if (bitCnt < 1)
            {
                refill();
                if (bitCnt < 1) return -2;
            }
            DUInt32 b = (DUInt32)(bitBuf & 1);
            bitBuf >>= 1;
            bitCnt--;
            code = (code << 1) | b;
            if ((DInt32)(code - ht->first[len]) < (DInt32)ht->count[len])
            {
                return (DInt32)ht->symbols[(DInt32)ht->base[len] + (code - ht->first[len])];
            }
        }
        return -1;  // 不匹配
    };

    static const DUInt8 kRev5[32] = { 0, 16, 8, 24, 4, 20, 12, 28, 2, 18, 10, 26, 6, 22, 14, 30,
                                      1, 17, 9, 25, 5, 21, 13, 29, 3, 19, 11, 27, 7, 23, 15, 31 };

    // ---- 一个 Huffman 数据块的完整符号展开 (寄存器快路 + 边界安全慢路) ----
    auto runBlock = [&](const DDefHuffTable* litT, const DDefHuffTable* distT, DBool bPlainDist) -> DBool
    {
        const DUInt16* litLut = litT->lut;
        const DUInt16* distLut = distT->lut;
        const DUInt64 lutMask = (DUInt64)(DDefHuffTable::kLutSize - 1);
        for (;;)
        {
            // 热区寄存器快路: 输入余量 >= 16B 且输出余量 >= 266B 时零函数调用、零边界分支展开。
            if (!deflate64 && !bPlainDist)
            {
                DUInt32 safeOutEnd = outCap;
                if (maxOutWithDict >= 0 && (DUInt64)maxOutWithDict < (DUInt64)safeOutEnd)
                    safeOutEnd = (DUInt32)maxOutWithDict;
                if (bytePos + 16 <= totalLen && outSize + 266 <= safeOutEnd)
                {
                    DUInt64 bb = bitBuf;
                    DInt32 bc = bitCnt;
                    DInt32 bp = bytePos;
                    DUInt32 os = outSize;
                    const DInt32 bpLimit = totalLen - 16;
                    const DUInt32 osLimit = safeOutEnd - 266;
                    while (bp <= bpLimit && os <= osLimit)
                    {
                        if (bc < 32)
                        {
                            bb |= loadLE64(p + bp) << bc;
                            bp += (63 - bc) >> 3;
                            bc |= 56;
                        }
                        DUInt16 e = litLut[bb & lutMask];
                        if (e == 0) break;
                        DInt32 l = (DInt32)(e >> DDefHuffTable::kLutBits);
                        DUInt32 sym = (DUInt32)(e & DDefHuffTable::kLutSymMask);
                        bb >>= l;
                        bc -= l;
                        if (sym < 256u)
                        {
                            outPtr[os++] = (DByte)sym;
                            // 二连 literal 快展开: 4K PNG 常见连续像素残差
                            DUInt16 e2 = litLut[bb & lutMask];
                            if (e2 != 0 && (e2 & DDefHuffTable::kLutSymMask) < 256u)
                            {
                                DInt32 l2 = (DInt32)(e2 >> DDefHuffTable::kLutBits);
                                outPtr[os++] = (DByte)(e2 & 0xFFu);
                                bb >>= l2;
                                bc -= l2;
                            }
                            continue;
                        }
                        if (sym == 256u)
                        {
                            bitBuf = bb;
                            bitCnt = bc;
                            bytePos = bp;
                            outSize = os;
                            return true;
                        }
                        if (sym > 285u) return false;
                        DLengthRange lr = lenTable[sym - 257u];
                        DUInt32 length = lr.startlen;
                        if (lr.bit > 0)
                        {
                            length += (DUInt32)(bb & (((DUInt64)1 << lr.bit) - 1));
                            bb >>= lr.bit;
                            bc -= lr.bit;
                        }
                        if (bc < 26)
                        {
                            bb |= loadLE64(p + bp) << bc;
                            bp += (63 - bc) >> 3;
                            bc |= 56;
                        }
                        DUInt16 de = distLut[bb & lutMask];
                        if (de == 0)
                        {
                            // 退回慢路处理 >11bit 距离码: 还原已消费的 length 比较复杂, 直接在本地解长距码
                            bitBuf = bb;
                            bitCnt = bc;
                            bytePos = bp;
                            outSize = os;
                            DInt32 distCode = decodeHuffGen(distT);
                            if (distCode < 0 || distCode > 29) return false;
                            DDistRange dr = distTable[distCode];
                            DUInt32 distance = dr.start;
                            if (dr.bit > 0)
                            {
                                DUInt32 extra = readBitsLSB(dr.bit);
                                if (extra == 0xFFFFFFFFu) return false;
                                distance += extra;
                            }
                            if (distance == 0 || distance > outSize) return false;
                            DByte* dst = outPtr + outSize;
                            const DByte* src = dst - distance;
                            for (DUInt32 k = 0; k < length; k++)
                                dst[k] = src[k];
                            outSize += length;
                            bb = bitBuf;
                            bc = bitCnt;
                            bp = bytePos;
                            os = outSize;
                            continue;
                        }
                        DInt32 dl = (DInt32)(de >> DDefHuffTable::kLutBits);
                        DUInt32 dcode = (DUInt32)(de & DDefHuffTable::kLutSymMask);
                        bb >>= dl;
                        bc -= dl;
                        if (dcode > 29u) return false;
                        DDistRange dr = distTable[dcode];
                        DUInt32 distance = dr.start;
                        if (dr.bit > 0)
                        {
                            distance += (DUInt32)(bb & (((DUInt64)1 << dr.bit) - 1));
                            bb >>= dr.bit;
                            bc -= dr.bit;
                        }
                        if (distance == 0 || distance > os) return false;
                        DByte* dst = outPtr + os;
                        const DByte* src = dst - distance;
                        if (distance >= 8u)
                        {
                            // 8B 宽写 (outSize + 266 <= safeOutEnd, 最多多写 7B 在安全余量内)
                            DUInt32 k = 0;
                            do
                            {
                                DStdLib::memcpy(dst + k, src + k, 8);
                                k += 8;
                            } while (k < length);
                        }
                        else if (distance == 1u)
                        {
                            DByte v = src[0];
                            DUInt64 v8 = (DUInt64)v * 0x0101010101010101ULL;
                            DUInt32 k = 0;
                            do
                            {
                                DStdLib::memcpy(dst + k, &v8, 8);
                                k += 8;
                            } while (k < length);
                        }
                        else if (distance == 4u)
                        {
                            DUInt32 v4 = 0;
                            DStdLib::memcpy(&v4, src, 4);
                            DUInt64 v8 = (DUInt64)v4 | ((DUInt64)v4 << 32);
                            DUInt32 k = 0;
                            do
                            {
                                DStdLib::memcpy(dst + k, &v8, 8);
                                k += 8;
                            } while (k < length);
                        }
                        else
                        {
                            for (DUInt32 k = 0; k < length; k++)
                                dst[k] = src[k];
                        }
                        os += length;
                    }
                    bitBuf = bb;
                    bitCnt = bc;
                    bytePos = bp;
                    outSize = os;
                }
            }

            DInt32 symbol = decodeHuffGen(litT);
            if (symbol < 0) return false;
            if (symbol < 256)
            {
                if (outSize >= outCap)
                {
                    if (!ensureCap(outSize + 1)) return false;
                }
                else if (maxOutWithDict >= 0 && (DUInt64)(outSize + 1) > (DUInt64)maxOutWithDict)
                {
                    return false;
                }
                outPtr[outSize++] = (DByte)symbol;
            }
            else if (symbol == 256)
            {
                return true;
            }
            else if (symbol <= 285)
            {
                DLengthRange lr = lenTable[symbol - 257];
                if (deflate64 && symbol == 285)
                {
                    lr.bit = 16;
                    lr.startlen = 3;
                }
                DUInt32 length = lr.startlen;
                if (lr.bit > 0)
                {
                    DUInt32 extra = readBitsLSB(lr.bit);
                    if (extra == 0xFFFFFFFFu) return false;
                    length += extra;
                }
                DInt32 distCode;
                if (bPlainDist)
                {
                    DUInt32 raw5 = readBitsLSB(5);
                    if (raw5 == 0xFFFFFFFFu) return false;
                    distCode = (DInt32)kRev5[raw5 & 31u];
                }
                else
                {
                    distCode = decodeHuffGen(distT);
                    if (distCode < 0) return false;
                }
                DInt32 maxDistCode = deflate64 ? 31 : 29;
                if (distCode > maxDistCode) return false;
                DDistRange dr = distTable[distCode];
                DUInt32 distance = dr.start;
                if (dr.bit > 0)
                {
                    DUInt32 extra = readBitsLSB(dr.bit);
                    if (extra == 0xFFFFFFFFu) return false;
                    distance += extra;
                }
                if (distance == 0 || distance > outSize) return false;
                if (outSize + length > outCap ||
                    (maxOutWithDict >= 0 && (DUInt64)(outSize + length) > (DUInt64)maxOutWithDict))
                {
                    if (!ensureCap(outSize + length)) return false;
                }
                {
                    DByte* dst = outPtr + outSize;
                    const DByte* src = dst - distance;
                    if (distance == 1)
                    {
                        DStdLib::memset(dst, src[0], length);
                    }
                    else if (distance >= length)
                    {
                        DStdLib::memcpy(dst, src, length);
                    }
                    else if (distance >= 8)
                    {
                        DUInt32 k = 0;
                        while (k + 8 <= length)
                        {
                            DStdLib::memcpy(dst + k, src + k, 8);
                            k += 8;
                        }
                        for (; k < length; k++)
                            dst[k] = src[k];
                    }
                    else
                    {
                        for (DUInt32 k = 0; k < length; k++)
                            dst[k] = src[k];
                    }
                    outSize += length;
                }
            }
            else
            {
                return false;
            }
        }
    };

    DBool isFinal = false;
    while (!isFinal)
    {
        if (allowSyncFlush && bytePos >= totalLen && (bitCnt == 0 || (bitCnt < 8 && bitBuf == 0)))
        {
            break;
        }
        DUInt32 bfinal = readBitsLSB(1);
        DUInt32 btype = readBitsLSB(2);
        if (bfinal == 0xFFFFFFFFu || btype == 0xFFFFFFFFu) return DBuffer();
        isFinal = (bfinal != 0);

        if (btype == 0)
        {
            // ---- BTYPE=00 stored ----
            // byte-align: 丢掉缓冲里不足一字节的零头, 再把已预读但未消费的整字节
            // 退回 bytePos, 之后按字节直读 (stored block 字节对齐)。
            DInt32 drop = bitCnt & 7;
            bitBuf >>= drop;
            bitCnt -= drop;
            bytePos -= (bitCnt >> 3);
            bitBuf = 0;
            bitCnt = 0;
            if (bytePos + 4 > totalLen) return DBuffer();
            DUInt16 len = (DUInt16)p[bytePos] | ((DUInt16)p[bytePos + 1] << 8);
            DUInt16 nlen = (DUInt16)p[bytePos + 2] | ((DUInt16)p[bytePos + 3] << 8);
            if (((~(DUInt32)len) & 0xFFFFu) != (DUInt32)nlen) return DBuffer();
            bytePos += 4;
            if (bytePos + len > totalLen) return DBuffer();
            if (!ensureCap(outSize + len)) return DBuffer();
            DStdLib::memcpy(out.GetBuf() + outSize, p + bytePos, len);
            outSize += len;
            bytePos += len;
        }
        else if (btype == 1)
        {
            // ---- BTYPE=01 fixed Huffman (spec §3.2.6) ----
            DDefHuffTable fixT;
            if (!_buildHuffTable(kDeflateFixedLens, 288, &fixT)) return DBuffer();
            if (!runBlock(&fixT, &fixT, true)) return DBuffer();
        }
        else if (btype == 2)
        {
            // ---- BTYPE=10 dynamic Huffman (spec §3.2.7) ----
            //
            // 1. 读 HLIT/HDIST/HCLEN.
            // 2. 用 CCL_ORDER 顺序读 HCLEN 个 3-bit code length, 建 CCL Huffman 表.
            // 3. 用 CCL 表解 HLIT+257 个 literal/length lens + HDIST+1 个 distance lens.
            //    16/17/18 是 RLE 码 (重复前值 / 重复 0).
            // 4. 建 lit/length 表 + distance 表.
            // 5. 解 data: 跟 fixed Huffman 同 (literal/end/length+distance backref).
            DUInt32 hlitR = readBitsLSB(5);
            DUInt32 hdistR = readBitsLSB(5);
            DUInt32 hclenR = readBitsLSB(4);
            if (hlitR == 0xFFFFFFFFu || hdistR == 0xFFFFFFFFu || hclenR == 0xFFFFFFFFu) return DBuffer();
            DUInt32 hlit = hlitR + 257;
            DUInt32 hdist = hdistR + 1;
            DUInt32 hclen = hclenR + 4;
            DUInt32 maxHdist = deflate64 ? 32u : 30u;
            if (hlit > 286 || hdist > maxHdist || hclen > 19) return DBuffer();

            static const DByte CCL_ORDER[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };
            DUInt16 cclLens[19] = { 0 };
            for (DUInt32 i = 0; i < hclen; i++)
            {
                DUInt32 v = readBitsLSB(3);
                if (v == 0xFFFFFFFFu) return DBuffer();
                cclLens[CCL_ORDER[i]] = (DUInt16)v;
            }

            DDefHuffTable cclT;
            if (!_buildHuffTable(cclLens, 19, &cclT)) return DBuffer();

            // 单符号 Huffman 解码 lambda (累 MSB-first).
            // 读 lit + dist 联合 lengths (合并在一个数组里读, 后续切分).
            DUInt16 allLens[320];
            for (DInt32 i = 0; i < 320; i++)
                allLens[i] = 0;
            DUInt32 nTotal = hlit + hdist;
            DUInt32 lastLen = 0;  // 给 sym=16 复用
            DUInt32 i = 0;
            while (i < nTotal)
            {
                DInt32 sym = decodeHuffGen(&cclT);
                if (sym < 0) return DBuffer();
                if (sym <= 15)
                {
                    allLens[i++] = (DUInt16)sym;
                    lastLen = (DUInt32)sym;
                }
                else if (sym == 16)
                {
                    // 重复 lastLen 3-6 次.
                    DUInt32 r = readBitsLSB(2);
                    if (r == 0xFFFFFFFFu) return DBuffer();
                    r += 3;
                    if (i + r > nTotal || i == 0) return DBuffer();
                    for (DUInt32 j = 0; j < r; j++)
                        allLens[i++] = (DUInt16)lastLen;
                }
                else if (sym == 17)
                {
                    // 0 重复 3-10 次.
                    DUInt32 r = readBitsLSB(3);
                    if (r == 0xFFFFFFFFu) return DBuffer();
                    r += 3;
                    if (i + r > nTotal) return DBuffer();
                    for (DUInt32 j = 0; j < r; j++)
                        allLens[i++] = 0;
                    lastLen = 0;
                }
                else if (sym == 18)
                {
                    // 0 重复 11-138 次.
                    DUInt32 r = readBitsLSB(7);
                    if (r == 0xFFFFFFFFu) return DBuffer();
                    r += 11;
                    if (i + r > nTotal) return DBuffer();
                    for (DUInt32 j = 0; j < r; j++)
                        allLens[i++] = 0;
                    lastLen = 0;
                }
                else
                {
                    return DBuffer();
                }
            }

            DDefHuffTable litT, distT;
            if (!_buildHuffTable(allLens, (DInt32)hlit, &litT)) return DBuffer();
            if (!_buildHuffTable(allLens + hlit, (DInt32)hdist, &distT)) return DBuffer();

            // 解 data block — 与 fixed Huffman 共用 runBlock (LUT 快路在内)。
            if (!runBlock(&litT, &distT, false)) return DBuffer();
        }
        else
        {
            // BTYPE=11 reserved.
            return DBuffer();
        }
    }
    if (dictLen > 0)
    {
        DUInt32 newLen = (outSize >= (DUInt32)dictLen) ? (outSize - (DUInt32)dictLen) : 0;
        DBuffer sliced;
        if (newLen > 0)
        {
            if (!sliced.Reserve((DInt32)newLen)) return DBuffer();
            DStdLib::memcpy(sliced.GetBuf(), out.GetBuf() + dictLen, newLen);
            sliced.Truncate(newLen);
        }
        valid = true;
        return sliced;
    }
    out.Truncate((DUInt32)(outSize));
    valid = true;
    return out;
}

DBuffer _DInflateChecked(const DByte* p, DInt32 totalLen, DInt64 maxOut, DBool& valid)
{
    return _DInflateWithDict(p, totalLen, maxOut, NULL, 0, false, valid, false);
}

DBuffer DDeflate::Inflate64(const DByte* buf, DInt32 len, DInt64 maxOut)
{
    if (buf == NULL && len > 0) return DBuffer();
    if (len < 0 || maxOut < 0) return DBuffer();
    DBool valid = false;
    return _DInflateWithDict(buf, len, maxOut > 0 ? maxOut : -1, NULL, 0, false, valid, true);
}

DBuffer DDeflate::Inflate64(const DBuffer& raw, DInt64 maxOut)
{
    return Inflate64(raw.GetBuf(), (DInt32)raw.GetSize(), maxOut);
}


DBuffer DDeflate::InflateZlib(const DByte* p, DInt32 total, DInt64 maxOut)
{
    // RFC 1950 — zlib wrapper.
    //   byte 0: CMF — low 4 bits = compression method (8 = deflate),
    //                 high 4 bits = window size (CINFO 0..7 → 256..32K)
    //   byte 1: FLG — low 5 bits FCHECK (使 CMF*256+FLG 整除 31),
    //                 bit 5 FDICT (我们不支持 preset dict),
    //                 bit 6-7 FLEVEL (info, ignore)
    //   bytes 2..(n-4): raw deflate
    //   last 4 bytes: Adler-32 of uncompressed data (BIG-endian)
    if (p == NULL || total < 6 || maxOut < 0) return DBuffer();
    DByte cmf = p[0];
    DByte flg = p[1];

    if ((cmf & 0x0F) != 8) return DBuffer();                     // not deflate
    if ((cmf >> 4) > 7) return DBuffer();                        // RFC 1950 §2.2: CINFO > 7 is not allowed
    if (((DUInt32)cmf * 256 + flg) % 31 != 0) return DBuffer();  // FCHECK invalid
    if (flg & 0x20) return DBuffer();                            // FDICT 不支持

    DBool valid = false;
    DBuffer out = _DInflateChecked(p + 2, total - 6, maxOut > 0 ? maxOut : -1, valid);
    if (!valid) return DBuffer();

    // Adler-32 校验 (包括 0 字节解压输出).
    DUInt32 adler = DChecksum::Adler32(out.GetBuf(), (DInt32)out.GetSize(), 1);
    DUInt32 stored = ((DUInt32)p[total - 4] << 24) | ((DUInt32)p[total - 3] << 16) | ((DUInt32)p[total - 2] << 8) |
                     (DUInt32)p[total - 1];
    if (adler != stored) return DBuffer();
    return out;
}

DBuffer DDeflate::InflateZlib(const DBuffer& zlib, DInt64 maxOut)
{
    return InflateZlib(zlib.GetBuf(), (DInt32)zlib.GetSize(), maxOut);
}


DBuffer DDeflate::InflateGzip(const DByte* p, DInt32 total, DInt64 maxOut)
{
    // RFC 1952 — gzip wrapper.
    //   byte 0-1: magic 1f 8b
    //   byte 2:   CM (8 = deflate)
    //   byte 3:   FLG (bit1 FHCRC, bit2 FEXTRA, bit3 FNAME, bit4 FCOMMENT; bits 5..7 reserved must be 0)
    //   byte 4-7: MTIME, byte 8: XFL, byte 9: OS
    //   [FEXTRA: u16 XLEN(LE) + XLEN bytes]
    //   [FNAME: NUL-terminated] [FCOMMENT: NUL-terminated] [FHCRC: u16]
    //   ... deflate stream ...
    //   last 8 bytes: CRC32(LE) + ISIZE(LE)
    if (p == NULL || total < 18 || maxOut < 0) return DBuffer();  // 10 头 + ≥0 deflate + 8 trailer
    if (p[0] != 0x1F || p[1] != 0x8B || p[2] != 8) return DBuffer();
    DByte flg = p[3];
    if (flg & 0xE0) return DBuffer();  // RFC 1952 §2.3.1: reserved FLG bits 5..7 must be zero
    DInt32 pos = 10;

    if (flg & 0x04)  // FEXTRA
    {
        if (pos > total - 10) return DBuffer();
        DInt32 xlen = (DInt32)p[pos] | ((DInt32)p[pos + 1] << 8);
        if (xlen > (total - 8) - (pos + 2)) return DBuffer();
        pos += 2 + xlen;
    }
    if (flg & 0x08)  // FNAME
    {
        while (pos < total - 8 && p[pos] != 0)
            pos++;
        if (pos >= total - 8) return DBuffer();
        pos++;
    }
    if (flg & 0x10)  // FCOMMENT
    {
        while (pos < total - 8 && p[pos] != 0)
            pos++;
        if (pos >= total - 8) return DBuffer();
        pos++;
    }
    if (flg & 0x02)  // FHCRC
    {
        if (pos > total - 10) return DBuffer();
        pos += 2;
    }
    if (pos < 0 || pos > total - 8) return DBuffer();

    DBool valid = false;
    DBuffer out = _DInflateChecked(p + pos, (total - 8) - pos, maxOut > 0 ? maxOut : -1, valid);
    if (!valid) return DBuffer();

    // CRC32 (LE) 校验 (包括 0 字节解压输出).
    DUInt32 crc = DChecksum::CRC32(out.GetBuf(), (DInt32)out.GetSize(), 0);
    DUInt32 storedCrc = (DUInt32)p[total - 8] | ((DUInt32)p[total - 7] << 8) | ((DUInt32)p[total - 6] << 16) |
                        ((DUInt32)p[total - 5] << 24);
    if (crc != storedCrc) return DBuffer();

    // ISIZE (uncompressed size mod 2^32) 校验 — 防截断/损坏。
    DUInt32 isize = (DUInt32)p[total - 4] | ((DUInt32)p[total - 3] << 8) | ((DUInt32)p[total - 2] << 16) |
                    ((DUInt32)p[total - 1] << 24);
    if (((DUInt32)out.GetSize() & 0xFFFFFFFFu) != isize) return DBuffer();
    return out;
}

DBuffer DDeflate::InflateGzip(const DBuffer& gz, DInt64 maxOut)
{
    return InflateGzip(gz.GetBuf(), (DInt32)gz.GetSize(), maxOut);
}


DBuffer DDeflate::DeflateStored(const DByte* src, DInt32 srcLen)
{
    // 多 block stored (RFC 1951 §3.2.4).
    // 每 block:
    //   1 字节 header (BFINAL bit 0 + BTYPE=00)
    //   2 字节 LEN (LE), ≤ 65535
    //   2 字节 NLEN = ~LEN (LE)
    //   LEN 字节 raw data
    //
    // 数据超 65535 切多 block, 最后一个置 BFINAL=1. 空输入也产一个 EOF block
    // (BFINAL=1 LEN=0).
    if ((src == NULL && srcLen > 0) || srcLen < 0 || srcLen > 0x7FFD7FFC) return DBuffer();
    DUInt32 uLen = (DUInt32)srcLen;

    // 算 block 数: 1 if 0 字节, 否则 ceil(uLen / 65535).
    DUInt32 nBlocks = (uLen == 0) ? 1 : ((uLen + 65534) / 65535);
    if ((DUInt64)nBlocks * 5ULL + (DUInt64)uLen > 0x7FFFFFFFULL) return DBuffer();
    DUInt32 outLen = nBlocks * 5 + uLen;

    DBuffer out;
    if (!out.Reserve((DInt32)outLen) || out.GetBuf() == NULL) return DBuffer();
    DByte* p = out.GetBuf();
    DUInt32 off = 0;
    DUInt32 remaining = uLen;
    DUInt32 srcOff = 0;
    for (DUInt32 i = 0; i < nBlocks; i++)
    {
        DUInt32 blockLen = (remaining > 65535) ? 65535 : remaining;
        DBool isFinal = (i == nBlocks - 1);
        p[off++] = isFinal ? 0x01 : 0x00;  // BFINAL + BTYPE=00
        p[off++] = (DByte)(blockLen & 0xff);
        p[off++] = (DByte)((blockLen >> 8) & 0xff);
        DUInt16 nlen = (DUInt16)(~blockLen);
        p[off++] = (DByte)(nlen & 0xff);
        p[off++] = (DByte)((nlen >> 8) & 0xff);
        if (blockLen > 0)
        {
            DStdLib::memcpy(p + off, src + srcOff, blockLen);
            off += blockLen;
            srcOff += blockLen;
            remaining -= blockLen;
        }
    }
    out.Truncate((DUInt32)(outLen));
    return out;
}

DBuffer DDeflate::DeflateStored(const DBuffer& raw)
{
    return DeflateStored(raw.GetBuf(), (DInt32)raw.GetSize());
}


DBuffer DDeflate::DeflateZlibStored(const DByte* raw, DInt32 rawLen)
{
    // 包 stored block 进 zlib wrapper.
    // CMF = 0x78 (deflate, 32K window).
    // FLG 选 FCHECK 使 (0x78 * 256 + FLG) % 31 == 0:
    //   0x78 * 256 = 30720. 30720 % 31 = 30720 - 991*31 = 30720 - 30721 = -1 → 30.
    //   要 FLG 使总和 % 31 == 0, FLG 余数 = 1. 选 0x01 (FLEVEL=0 fastest).
    if ((raw == NULL && rawLen > 0) || rawLen < 0 || rawLen > 0x7FFFFFFF - 6) return DBuffer();
    DBuffer body = DeflateStored(raw, rawLen);
    if (body.GetSize() == 0 && rawLen > 0) return DBuffer();
    DUInt32 adler = DChecksum::Adler32(raw, rawLen, 1);

    DUInt32 outLen = 2 + body.GetSize() + 4;
    DBuffer out;
    if (!out.Reserve((DInt32)outLen) || out.GetBuf() == NULL) return DBuffer();
    DByte* p = out.GetBuf();
    p[0] = 0x78;
    p[1] = 0x01;
    if (body.GetSize() > 0) DStdLib::memcpy(p + 2, body.GetBuf(), body.GetSize());
    DUInt32 off = 2 + body.GetSize();
    p[off + 0] = (DByte)((adler >> 24) & 0xff);
    p[off + 1] = (DByte)((adler >> 16) & 0xff);
    p[off + 2] = (DByte)((adler >> 8) & 0xff);
    p[off + 3] = (DByte)(adler & 0xff);
    out.Truncate((DUInt32)(outLen));
    return out;
}

DBuffer DDeflate::DeflateZlibStored(const DBuffer& raw)
{
    return DeflateZlibStored(raw.GetBuf(), (DInt32)raw.GetSize());
}

// ============================================================================
// DDeflateInflateStream — 任意分片边界的增量流式 Inflate (raw / zlib / gzip / auto)
// ============================================================================

struct DDeflateInflateStream::Impl
{
    enum State
    {
        ST_AUTO_DETECT = 0,
        ST_ZLIB_HDR,
        ST_GZIP_HDR,
        ST_GZIP_FEXTRA_LEN,
        ST_GZIP_FEXTRA_DATA,
        ST_GZIP_FNAME,
        ST_GZIP_FCOMMENT,
        ST_GZIP_FHCRC,
        ST_BLOCK_HDR,
        ST_STORED_LEN,
        ST_STORED_DATA,
        ST_DYN_HDR,
        ST_DYN_CLENS,
        ST_DYN_LENS_SYM,
        ST_DYN_LENS_EXTRA,
        ST_LITLEN,
        ST_LEN_EXTRA,
        ST_DIST_SYM,
        ST_DIST_EXTRA,
        ST_TRAILER_ALIGN,
        ST_ZLIB_TRAILER,
        ST_GZIP_TRAILER,
        ST_DONE,
        ST_ERROR
    };

    enum
    {
        kWinSize = 32768,
        kWinMask = 32767,
        kStageSize = 16384
    };

    DInt32 reqFmt;
    DInt32 activeFmt;
    DInt64 maxOut;
    DInt64 totalOut;
    DInt64 memberOut;
    State state;
    DBool finished;
    DBool error;
    DBool aborted;
    DBool hitMaxOut;

    DUInt64 bitBuf;
    DInt32 bitCnt;

    DByte hdrBuf[16];
    DInt32 hdrPos;
    DByte gzFlags;
    DInt32 gzExtraRem;
    DInt32 gzSkipCnt;

    DBool bfinal;
    DInt32 storedRem;

    DUInt32 hlit;
    DUInt32 hdist;
    DUInt32 hclen;
    DUInt32 dynIdx;
    DUInt32 dynTotal;
    DUInt32 dynLastLen;
    DInt32 dynRepSym;
    DUInt16 cclLens[19];
    DUInt16 allLens[320];

    DUInt32 matchLenBase;
    DInt32 matchLenExtra;
    DUInt32 matchLen;
    DUInt32 matchDistBase;
    DInt32 matchDistExtra;

    DUInt32 crc;
    DUInt32 adler;

    DDefHuffTable clHuff;
    DDefHuffTable litHuff;
    DDefHuffTable distHuff;

    DByte window[kWinSize];
    DUInt32 winPos;
    DUInt32 winFilled;

    DByte stage[kStageSize];
    DInt32 stageLen;

    Impl()
    {
        ResetState(D_INFLATE_GZIP, 0);
    }

    DVoid ResetState(DInt32 format, DInt64 maxOutLimit)
    {
        reqFmt = format;
        activeFmt = format;
        maxOut = (maxOutLimit > 0) ? maxOutLimit : 0;
        totalOut = 0;
        memberOut = 0;
        finished = false;
        error = false;
        aborted = false;
        hitMaxOut = false;
        bitBuf = 0;
        bitCnt = 0;
        hdrPos = 0;
        gzFlags = 0;
        gzExtraRem = 0;
        gzSkipCnt = 0;
        bfinal = false;
        storedRem = 0;
        hlit = 0;
        hdist = 0;
        hclen = 0;
        dynIdx = 0;
        dynTotal = 0;
        dynLastLen = 0;
        dynRepSym = 0;
        matchLenBase = 0;
        matchLenExtra = 0;
        matchLen = 0;
        matchDistBase = 0;
        matchDistExtra = 0;
        crc = 0;
        adler = 1;
        winPos = 0;
        winFilled = 0;
        stageLen = 0;

        if (format == D_INFLATE_RAW)
            state = ST_BLOCK_HDR;
        else if (format == D_INFLATE_ZLIB)
            state = ST_ZLIB_HDR;
        else if (format == D_INFLATE_GZIP)
            state = ST_GZIP_HDR;
        else if (format == D_INFLATE_AUTO)
            state = ST_AUTO_DETECT;
        else
        {
            error = true;
            state = ST_ERROR;
        }
    }

    DVoid SetError()
    {
        error = true;
        state = ST_ERROR;
    }

    DVoid AdvanceGzipHeader()
    {
        if (gzFlags & 0x04)
        {
            gzFlags &= (DByte)(~0x04);
            hdrPos = 0;
            state = ST_GZIP_FEXTRA_LEN;
        }
        else if (gzFlags & 0x08)
        {
            gzFlags &= (DByte)(~0x08);
            gzSkipCnt = 0;
            state = ST_GZIP_FNAME;
        }
        else if (gzFlags & 0x10)
        {
            gzFlags &= (DByte)(~0x10);
            gzSkipCnt = 0;
            state = ST_GZIP_FCOMMENT;
        }
        else if (gzFlags & 0x02)
        {
            gzFlags &= (DByte)(~0x02);
            hdrPos = 0;
            state = ST_GZIP_FHCRC;
        }
        else
        {
            state = ST_BLOCK_HDR;
        }
    }

    DBool FlushStage(DDeflateInflateStream::OutputCb cb, DVoid* ud)
    {
        if (stageLen <= 0) return true;
        if (activeFmt == D_INFLATE_GZIP)
            crc = DChecksum::CRC32Update(crc, stage, (DSizeT)stageLen);
        else if (activeFmt == D_INFLATE_ZLIB)
            adler = DChecksum::Adler32Update(adler, stage, (DSizeT)stageLen);
        DInt32 n = stageLen;
        stageLen = 0;
        if (cb != NULL && !cb(stage, n, ud))
        {
            aborted = true;
            SetError();
            return false;
        }
        return true;
    }

    DBool EmitByte(DByte b, DDeflateInflateStream::OutputCb cb, DVoid* ud)
    {
        if (maxOut > 0 && totalOut >= maxOut)
        {
            hitMaxOut = true;
            SetError();
            return false;
        }
        window[winPos] = b;
        winPos = (winPos + 1u) & kWinMask;
        if (winFilled < kWinSize) winFilled++;
        totalOut++;
        memberOut++;
        stage[stageLen++] = b;
        if (stageLen >= kStageSize) return FlushStage(cb, ud);
        return true;
    }

    DBool EmitBytes(const DByte* data, DInt32 len, DDeflateInflateStream::OutputCb cb, DVoid* ud)
    {
        if (len <= 0) return true;
        if (maxOut > 0 && (DInt64)len > maxOut - totalOut)
        {
            hitMaxOut = true;
            SetError();
            return false;
        }
        DInt32 off = 0;
        while (off < len)
        {
            DInt32 avail = kStageSize - stageLen;
            DInt32 chunk = (len - off < avail) ? (len - off) : avail;
            DStdLib::memcpy(stage + stageLen, data + off, (DSizeT)chunk);
            stageLen += chunk;
            // 更新 32KB 滑动窗
            if (chunk >= kWinSize)
            {
                DStdLib::memcpy(window, data + off + (chunk - kWinSize), kWinSize);
                winPos = 0;
                winFilled = kWinSize;
            }
            else
            {
                DInt32 first = kWinSize - (DInt32)winPos;
                if (first > chunk) first = chunk;
                DStdLib::memcpy(window + winPos, data + off, (DSizeT)first);
                if (chunk > first) DStdLib::memcpy(window, data + off + first, (DSizeT)(chunk - first));
                winPos = (winPos + (DUInt32)chunk) & kWinMask;
                if (winFilled < kWinSize)
                {
                    DUInt32 nf = winFilled + (DUInt32)chunk;
                    winFilled = (nf > kWinSize) ? kWinSize : nf;
                }
            }
            totalOut += chunk;
            memberOut += chunk;
            off += chunk;
            if (stageLen >= kStageSize)
            {
                if (!FlushStage(cb, ud)) return false;
            }
        }
        return true;
    }

    DBool EmitCopy(DUInt32 len, DUInt32 dist, DDeflateInflateStream::OutputCb cb, DVoid* ud)
    {
        if (dist == 0 || dist > winFilled)
        {
            SetError();
            return false;
        }
        if (maxOut > 0 && (DInt64)len > maxOut - totalOut)
        {
            hitMaxOut = true;
            SetError();
            return false;
        }
        DUInt32 srcPos = (winPos - dist) & kWinMask;
        for (DUInt32 i = 0; i < len; ++i)
        {
            DByte b = window[srcPos];
            srcPos = (srcPos + 1u) & kWinMask;
            window[winPos] = b;
            winPos = (winPos + 1u) & kWinMask;
            if (winFilled < kWinSize) winFilled++;
            stage[stageLen++] = b;
            totalOut++;
            memberOut++;
            if (stageLen >= kStageSize)
            {
                if (!FlushStage(cb, ud)) return false;
            }
        }
        return true;
    }

    inline DVoid RefillBits(const DByte* inBuf, DInt32 inLen, DInt32& inPos)
    {
        while (bitCnt <= 56 && inPos < inLen)
        {
            bitBuf |= ((DUInt64)inBuf[inPos++]) << bitCnt;
            bitCnt += 8;
        }
    }

    inline DBool TakeAlignedByte(const DByte* inBuf, DInt32 inLen, DInt32& inPos, DByte& out)
    {
        if (bitCnt >= 8)
        {
            out = (DByte)(bitBuf & 0xFFu);
            bitBuf >>= 8;
            bitCnt -= 8;
            return true;
        }
        if (inPos < inLen)
        {
            out = inBuf[inPos++];
            return true;
        }
        return false;
    }

    // 返 1 = 成功解出并消费; 0 = 位不够 (零消费, 等下次 Feed); -1 = 非法码字
    inline DInt32 TryDecodeHuff(const DDefHuffTable* ht, const DByte* inBuf, DInt32 inLen, DInt32& inPos,
                                DInt32& outSym)
    {
        if (ht->maxLen <= 0) return -1;
        if (bitCnt < ht->maxLen && inPos < inLen) RefillBits(inBuf, inLen, inPos);
        if (bitCnt <= 0) return 0;

        DUInt16 e = ht->lut[bitBuf & (DUInt64)(DDefHuffTable::kLutSize - 1)];
        if (e != 0)
        {
            DInt32 l = (DInt32)(e >> DDefHuffTable::kLutBits);
            if (bitCnt >= l)
            {
                bitBuf >>= l;
                bitCnt -= l;
                outSym = (DInt32)(e & DDefHuffTable::kLutSymMask);
                return 1;
            }
            return 0;
        }

        DUInt32 code = 0;
        DInt32 lim = (ht->maxLen < bitCnt) ? ht->maxLen : bitCnt;
        for (DInt32 len = 1; len <= lim; ++len)
        {
            DUInt32 b = (DUInt32)((bitBuf >> (len - 1)) & 1u);
            code = (code << 1) | b;
            if (code >= ht->first[len] && (code - ht->first[len]) < (DUInt32)ht->count[len])
            {
                bitBuf >>= len;
                bitCnt -= len;
                outSym = (DInt32)ht->symbols[(DInt32)ht->base[len] + (DInt32)(code - ht->first[len])];
                return 1;
            }
        }
        if (bitCnt < ht->maxLen) return 0;
        return -1;
    }

    DBool BuildFixedTables()
    {
        if (!_buildHuffTable(kDeflateFixedLens, 288, &litHuff)) return false;
        DUInt16 fixDist[32];
        for (DInt32 i = 0; i < 32; ++i)
            fixDist[i] = 5;
        return _buildHuffTable(fixDist, 32, &distHuff);
    }

    DBool FeedImpl(const DByte* inBuf, DInt32 inLen, DDeflateInflateStream::OutputCb cb, DVoid* ud)
    {
        if (error) return false;
        if (inLen < 0 || (inLen > 0 && inBuf == NULL))
        {
            SetError();
            return false;
        }

        static const DByte kCclOrder[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };
        DInt32 inPos = 0;

        for (;;)
        {
            switch (state)
            {
                case ST_AUTO_DETECT:
                {
                    while (hdrPos < 2 && inPos < inLen)
                        hdrBuf[hdrPos++] = inBuf[inPos++];
                    if (hdrPos < 2) return FlushStage(cb, ud);
                    DByte cmf = hdrBuf[0];
                    DByte flg = hdrBuf[1];
                    DBool isZlib = ((cmf & 0x0F) == 8) && ((cmf >> 4) <= 7) &&
                                   ((((DUInt32)cmf * 256u + (DUInt32)flg) % 31u) == 0) && ((flg & 0x20) == 0);
                    if (isZlib)
                    {
                        activeFmt = D_INFLATE_ZLIB;
                        adler = 1;
                        state = ST_BLOCK_HDR;
                    }
                    else
                    {
                        activeFmt = D_INFLATE_RAW;
                        bitBuf = (DUInt64)hdrBuf[0] | ((DUInt64)hdrBuf[1] << 8);
                        bitCnt = 16;
                        state = ST_BLOCK_HDR;
                    }
                    break;
                }

                case ST_ZLIB_HDR:
                {
                    while (hdrPos < 2 && inPos < inLen)
                        hdrBuf[hdrPos++] = inBuf[inPos++];
                    if (hdrPos < 2) return FlushStage(cb, ud);
                    DByte cmf = hdrBuf[0];
                    DByte flg = hdrBuf[1];
                    if ((cmf & 0x0F) != 8 || (cmf >> 4) > 7 || (((DUInt32)cmf * 256u + (DUInt32)flg) % 31u) != 0 ||
                        (flg & 0x20) != 0)
                    {
                        SetError();
                        return false;
                    }
                    adler = 1;
                    state = ST_BLOCK_HDR;
                    break;
                }

                case ST_GZIP_HDR:
                {
                    DByte b = 0;
                    while (hdrPos < 10 && TakeAlignedByte(inBuf, inLen, inPos, b))
                        hdrBuf[hdrPos++] = b;
                    if (hdrPos < 10) return FlushStage(cb, ud);
                    if (hdrBuf[0] != 0x1F || hdrBuf[1] != 0x8B || hdrBuf[2] != 8 || (hdrBuf[3] & 0xE0) != 0)
                    {
                        SetError();
                        return false;
                    }
                    gzFlags = hdrBuf[3];
                    crc = 0;
                    memberOut = 0;
                    AdvanceGzipHeader();
                    break;
                }

                case ST_GZIP_FEXTRA_LEN:
                {
                    DByte b = 0;
                    while (hdrPos < 2 && TakeAlignedByte(inBuf, inLen, inPos, b))
                        hdrBuf[hdrPos++] = b;
                    if (hdrPos < 2) return FlushStage(cb, ud);
                    gzExtraRem = (DInt32)hdrBuf[0] | ((DInt32)hdrBuf[1] << 8);
                    if (gzExtraRem == 0)
                        AdvanceGzipHeader();
                    else
                        state = ST_GZIP_FEXTRA_DATA;
                    break;
                }

                case ST_GZIP_FEXTRA_DATA:
                {
                    DByte b = 0;
                    while (gzExtraRem > 0 && bitCnt >= 8)
                    {
                        TakeAlignedByte(inBuf, inLen, inPos, b);
                        gzExtraRem--;
                    }
                    if (gzExtraRem > 0 && inPos < inLen)
                    {
                        DInt32 avail = inLen - inPos;
                        DInt32 take = (avail < gzExtraRem) ? avail : gzExtraRem;
                        inPos += take;
                        gzExtraRem -= take;
                    }
                    if (gzExtraRem > 0) return FlushStage(cb, ud);
                    AdvanceGzipHeader();
                    break;
                }

                case ST_GZIP_FNAME:
                case ST_GZIP_FCOMMENT:
                {
                    DBool done = false;
                    DByte b = 0;
                    while (TakeAlignedByte(inBuf, inLen, inPos, b))
                    {
                        if (b == 0)
                        {
                            done = true;
                            break;
                        }
                        if (++gzSkipCnt > 65536)
                        {
                            SetError();
                            return false;
                        }
                    }
                    if (!done) return FlushStage(cb, ud);
                    AdvanceGzipHeader();
                    break;
                }

                case ST_GZIP_FHCRC:
                {
                    DByte b = 0;
                    while (hdrPos < 2 && TakeAlignedByte(inBuf, inLen, inPos, b))
                        hdrBuf[hdrPos++] = b;
                    if (hdrPos < 2) return FlushStage(cb, ud);
                    AdvanceGzipHeader();
                    break;
                }

                case ST_BLOCK_HDR:
                {
                    RefillBits(inBuf, inLen, inPos);
                    if (bitCnt < 3) return FlushStage(cb, ud);
                    DUInt32 hdr = (DUInt32)(bitBuf & 7u);
                    bitBuf >>= 3;
                    bitCnt -= 3;
                    bfinal = (hdr & 1u) != 0;
                    DUInt32 btype = (hdr >> 1) & 3u;
                    if (btype == 0u)
                    {
                        DInt32 drop = bitCnt & 7;
                        bitBuf >>= drop;
                        bitCnt -= drop;
                        hdrPos = 0;
                        state = ST_STORED_LEN;
                    }
                    else if (btype == 1u)
                    {
                        if (!BuildFixedTables())
                        {
                            SetError();
                            return false;
                        }
                        state = ST_LITLEN;
                    }
                    else if (btype == 2u)
                    {
                        state = ST_DYN_HDR;
                    }
                    else
                    {
                        SetError();
                        return false;
                    }
                    break;
                }

                case ST_STORED_LEN:
                {
                    DByte b = 0;
                    while (hdrPos < 4 && TakeAlignedByte(inBuf, inLen, inPos, b))
                        hdrBuf[hdrPos++] = b;
                    if (hdrPos < 4) return FlushStage(cb, ud);
                    DUInt16 len = (DUInt16)((DUInt16)hdrBuf[0] | ((DUInt16)hdrBuf[1] << 8));
                    DUInt16 nlen = (DUInt16)((DUInt16)hdrBuf[2] | ((DUInt16)hdrBuf[3] << 8));
                    if (((~(DUInt32)len) & 0xFFFFu) != (DUInt32)nlen)
                    {
                        SetError();
                        return false;
                    }
                    storedRem = (DInt32)len;
                    if (storedRem == 0)
                        state = bfinal ? ST_TRAILER_ALIGN : ST_BLOCK_HDR;
                    else
                        state = ST_STORED_DATA;
                    break;
                }

                case ST_STORED_DATA:
                {
                    DByte b = 0;
                    while (storedRem > 0 && bitCnt >= 8)
                    {
                        TakeAlignedByte(inBuf, inLen, inPos, b);
                        if (!EmitByte(b, cb, ud)) return false;
                        storedRem--;
                    }
                    if (storedRem > 0 && inPos < inLen)
                    {
                        DInt32 avail = inLen - inPos;
                        DInt32 take = (avail < storedRem) ? avail : storedRem;
                        if (!EmitBytes(inBuf + inPos, take, cb, ud)) return false;
                        inPos += take;
                        storedRem -= take;
                    }
                    if (storedRem > 0) return FlushStage(cb, ud);
                    state = bfinal ? ST_TRAILER_ALIGN : ST_BLOCK_HDR;
                    break;
                }

                case ST_DYN_HDR:
                {
                    RefillBits(inBuf, inLen, inPos);
                    if (bitCnt < 14) return FlushStage(cb, ud);
                    DUInt32 v = (DUInt32)(bitBuf & 0x3FFFu);
                    bitBuf >>= 14;
                    bitCnt -= 14;
                    hlit = (v & 0x1Fu) + 257u;
                    hdist = ((v >> 5) & 0x1Fu) + 1u;
                    hclen = ((v >> 10) & 0x0Fu) + 4u;
                    if (hlit > 286u || hdist > 30u || hclen > 19u)
                    {
                        SetError();
                        return false;
                    }
                    DStdLib::memset(cclLens, 0, sizeof(cclLens));
                    dynIdx = 0;
                    state = ST_DYN_CLENS;
                    break;
                }

                case ST_DYN_CLENS:
                {
                    while (dynIdx < hclen)
                    {
                        if (bitCnt < 3) RefillBits(inBuf, inLen, inPos);
                        if (bitCnt < 3) return FlushStage(cb, ud);
                        cclLens[kCclOrder[dynIdx++]] = (DUInt16)(bitBuf & 7u);
                        bitBuf >>= 3;
                        bitCnt -= 3;
                    }
                    if (!_buildHuffTable(cclLens, 19, &clHuff))
                    {
                        SetError();
                        return false;
                    }
                    DStdLib::memset(allLens, 0, sizeof(allLens));
                    dynTotal = hlit + hdist;
                    dynIdx = 0;
                    dynLastLen = 0;
                    state = ST_DYN_LENS_SYM;
                    break;
                }

                case ST_DYN_LENS_SYM:
                {
                    while (dynIdx < dynTotal)
                    {
                        DInt32 sym = 0;
                        DInt32 r = TryDecodeHuff(&clHuff, inBuf, inLen, inPos, sym);
                        if (r == 0) return FlushStage(cb, ud);
                        if (r < 0)
                        {
                            SetError();
                            return false;
                        }
                        if (sym <= 15)
                        {
                            allLens[dynIdx++] = (DUInt16)sym;
                            dynLastLen = (DUInt32)sym;
                        }
                        else if (sym == 16 || sym == 17 || sym == 18)
                        {
                            if (sym == 16 && dynIdx == 0)
                            {
                                SetError();
                                return false;
                            }
                            dynRepSym = sym;
                            state = ST_DYN_LENS_EXTRA;
                            break;
                        }
                        else
                        {
                            SetError();
                            return false;
                        }
                    }
                    if (state == ST_DYN_LENS_EXTRA) break;
                    if (!_buildHuffTable(allLens, (DInt32)hlit, &litHuff) ||
                        !_buildHuffTable(allLens + hlit, (DInt32)hdist, &distHuff))
                    {
                        SetError();
                        return false;
                    }
                    state = ST_LITLEN;
                    break;
                }

                case ST_DYN_LENS_EXTRA:
                {
                    DInt32 eb = (dynRepSym == 16) ? 2 : ((dynRepSym == 17) ? 3 : 7);
                    if (bitCnt < eb) RefillBits(inBuf, inLen, inPos);
                    if (bitCnt < eb) return FlushStage(cb, ud);
                    DUInt32 extra = (DUInt32)(bitBuf & (((DUInt64)1 << eb) - 1u));
                    bitBuf >>= eb;
                    bitCnt -= eb;
                    DUInt32 rep = extra + ((dynRepSym == 18) ? 11u : 3u);
                    if (dynIdx + rep > dynTotal)
                    {
                        SetError();
                        return false;
                    }
                    DUInt16 val = (dynRepSym == 16) ? (DUInt16)dynLastLen : (DUInt16)0;
                    for (DUInt32 j = 0; j < rep; ++j)
                        allLens[dynIdx++] = val;
                    if (dynRepSym != 16) dynLastLen = 0;
                    if (dynIdx >= dynTotal)
                    {
                        if (!_buildHuffTable(allLens, (DInt32)hlit, &litHuff) ||
                            !_buildHuffTable(allLens + hlit, (DInt32)hdist, &distHuff))
                        {
                            SetError();
                            return false;
                        }
                        state = ST_LITLEN;
                    }
                    else
                    {
                        state = ST_DYN_LENS_SYM;
                    }
                    break;
                }

                case ST_LITLEN:
                {
                    for (;;)
                    {
                        DInt32 sym = 0;
                        DInt32 r = TryDecodeHuff(&litHuff, inBuf, inLen, inPos, sym);
                        if (r == 0) return FlushStage(cb, ud);
                        if (r < 0)
                        {
                            SetError();
                            return false;
                        }
                        if (sym < 256)
                        {
                            if (!EmitByte((DByte)sym, cb, ud)) return false;
                            continue;
                        }
                        if (sym == 256)
                        {
                            state = bfinal ? ST_TRAILER_ALIGN : ST_BLOCK_HDR;
                            break;
                        }
                        if (sym > 285)
                        {
                            SetError();
                            return false;
                        }
                        DLengthRange lr = lenTable[sym - 257];
                        matchLenBase = lr.startlen;
                        matchLenExtra = lr.bit;
                        if (matchLenExtra == 0)
                        {
                            matchLen = matchLenBase;
                            state = ST_DIST_SYM;
                        }
                        else
                        {
                            state = ST_LEN_EXTRA;
                        }
                        break;
                    }
                    break;
                }

                case ST_LEN_EXTRA:
                {
                    if (bitCnt < matchLenExtra) RefillBits(inBuf, inLen, inPos);
                    if (bitCnt < matchLenExtra) return FlushStage(cb, ud);
                    DUInt32 extra = (DUInt32)(bitBuf & (((DUInt64)1 << matchLenExtra) - 1u));
                    bitBuf >>= matchLenExtra;
                    bitCnt -= matchLenExtra;
                    matchLen = matchLenBase + extra;
                    state = ST_DIST_SYM;
                    break;
                }

                case ST_DIST_SYM:
                {
                    DInt32 dsym = 0;
                    DInt32 r = TryDecodeHuff(&distHuff, inBuf, inLen, inPos, dsym);
                    if (r == 0) return FlushStage(cb, ud);
                    if (r < 0 || dsym > 29)
                    {
                        SetError();
                        return false;
                    }
                    DDistRange dr = distTable[dsym];
                    matchDistBase = dr.start;
                    matchDistExtra = dr.bit;
                    if (matchDistExtra == 0)
                    {
                        if (!EmitCopy(matchLen, matchDistBase, cb, ud)) return false;
                        state = ST_LITLEN;
                    }
                    else
                    {
                        state = ST_DIST_EXTRA;
                    }
                    break;
                }

                case ST_DIST_EXTRA:
                {
                    if (bitCnt < matchDistExtra) RefillBits(inBuf, inLen, inPos);
                    if (bitCnt < matchDistExtra) return FlushStage(cb, ud);
                    DUInt32 extra = (DUInt32)(bitBuf & (((DUInt64)1 << matchDistExtra) - 1u));
                    bitBuf >>= matchDistExtra;
                    bitCnt -= matchDistExtra;
                    DUInt32 dist = matchDistBase + extra;
                    if (!EmitCopy(matchLen, dist, cb, ud)) return false;
                    state = ST_LITLEN;
                    break;
                }

                case ST_TRAILER_ALIGN:
                {
                    DInt32 drop = bitCnt & 7;
                    bitBuf >>= drop;
                    bitCnt -= drop;
                    if (!FlushStage(cb, ud)) return false;
                    if (activeFmt == D_INFLATE_RAW)
                    {
                        finished = true;
                        state = ST_DONE;
                    }
                    else if (activeFmt == D_INFLATE_ZLIB)
                    {
                        hdrPos = 0;
                        state = ST_ZLIB_TRAILER;
                    }
                    else
                    {
                        hdrPos = 0;
                        state = ST_GZIP_TRAILER;
                    }
                    break;
                }

                case ST_ZLIB_TRAILER:
                {
                    DByte b = 0;
                    while (hdrPos < 4 && TakeAlignedByte(inBuf, inLen, inPos, b))
                        hdrBuf[hdrPos++] = b;
                    if (hdrPos < 4) return true;
                    DUInt32 stored = ((DUInt32)hdrBuf[0] << 24) | ((DUInt32)hdrBuf[1] << 16) |
                                     ((DUInt32)hdrBuf[2] << 8) | (DUInt32)hdrBuf[3];
                    if (stored != adler)
                    {
                        SetError();
                        return false;
                    }
                    finished = true;
                    state = ST_DONE;
                    break;
                }

                case ST_GZIP_TRAILER:
                {
                    DByte b = 0;
                    while (hdrPos < 8 && TakeAlignedByte(inBuf, inLen, inPos, b))
                        hdrBuf[hdrPos++] = b;
                    if (hdrPos < 8) return true;
                    DUInt32 storedCrc = (DUInt32)hdrBuf[0] | ((DUInt32)hdrBuf[1] << 8) | ((DUInt32)hdrBuf[2] << 16) |
                                        ((DUInt32)hdrBuf[3] << 24);
                    DUInt32 storedIsize = (DUInt32)hdrBuf[4] | ((DUInt32)hdrBuf[5] << 8) | ((DUInt32)hdrBuf[6] << 16) |
                                          ((DUInt32)hdrBuf[7] << 24);
                    if (storedCrc != crc || storedIsize != (DUInt32)(memberOut & 0xFFFFFFFFu))
                    {
                        SetError();
                        return false;
                    }
                    finished = true;
                    state = ST_DONE;
                    break;
                }

                case ST_DONE:
                {
                    DByte nextB = 0;
                    if (!TakeAlignedByte(inBuf, inLen, inPos, nextB)) return FlushStage(cb, ud);
                    if (activeFmt == D_INFLATE_GZIP && nextB == 0x1F)
                    {
                        // RFC 1952 concatenated gzip members
                        finished = false;
                        hdrBuf[0] = nextB;
                        hdrPos = 1;
                        winPos = 0;
                        winFilled = 0;
                        state = ST_GZIP_HDR;
                        break;
                    }
                    if (activeFmt == D_INFLATE_RAW)
                    {
                        // raw deflate 流结束后忽略多余填充字节 (与 DDeflate::Inflate 行为一致)
                        return FlushStage(cb, ud);
                    }
                    SetError();
                    return false;
                }

                default:
                    return false;
            }
        }
    }
};

struct _DInflateAppendCtx
{
    DBuffer* out;
    DByte* buf;
    DUInt32 size;
    DUInt32 cap;
    DBool oom;
};

static DBool _DInflateAppendCb(const DByte* data, DInt32 size, DVoid* ud)
{
    _DInflateAppendCtx* c = (_DInflateAppendCtx*)ud;
    if (size <= 0) return true;
    if ((DUInt64)c->size + (DUInt64)size > (DUInt64)D_INT_MAX)
    {
        c->oom = true;
        return false;
    }
    DUInt32 need = c->size + (DUInt32)size;
    if (need > c->cap)
    {
        DUInt64 ncap = (c->cap == 0) ? 1024ULL : (DUInt64)c->cap * 2ULL;
        while (ncap < (DUInt64)need)
            ncap *= 2ULL;
        if (ncap > (DUInt64)D_INT_MAX) ncap = (DUInt64)D_INT_MAX;
        DByte* nb = (DByte*)DALLOC((DSizeT)ncap);
        if (nb == NULL)
        {
            c->oom = true;
            return false;
        }
        if (c->size > 0 && c->buf != NULL) DStdLib::memcpy(nb, c->buf, c->size);
        if (c->buf != NULL) DFREE(c->buf);
        c->buf = nb;
        c->cap = (DUInt32)ncap;
    }
    DStdLib::memcpy(c->buf + c->size, data, (DSizeT)size);
    c->size += (DUInt32)size;
    return true;
}

DDeflateInflateStream::DDeflateInflateStream() : m_impl(NULL) {}

DDeflateInflateStream::~DDeflateInflateStream()
{
    if (m_impl != NULL)
    {
        delete m_impl;
        m_impl = NULL;
    }
}

DBool DDeflateInflateStream::Init(DInt32 format, DInt64 maxOut)
{
    if (m_impl == NULL)
    {
        m_impl = ::new (DNewNothrow) Impl();
        if (m_impl == NULL) return false;
    }
    m_impl->ResetState(format, maxOut);
    return !m_impl->error;
}

DVoid DDeflateInflateStream::Reset()
{
    if (m_impl != NULL)
    {
        m_impl->ResetState(m_impl->reqFmt, m_impl->maxOut);
    }
}

DBool DDeflateInflateStream::Feed(const DByte* inBuf, DInt32 inLen, OutputCb cb, DVoid* ud)
{
    if (m_impl == NULL) return false;
    return m_impl->FeedImpl(inBuf, inLen, cb, ud);
}

DBool DDeflateInflateStream::Feed(const DByte* inBuf, DInt32 inLen, DBuffer& outAppend)
{
    if (m_impl == NULL) return false;
    _DInflateAppendCtx ctx;
    ctx.out = &outAppend;
    ctx.buf = NULL;
    ctx.size = 0;
    ctx.cap = 0;
    ctx.oom = false;
    DBool ok = m_impl->FeedImpl(inBuf, inLen, _DInflateAppendCb, &ctx);
    if (ok && ctx.size > 0)
    {
        DUInt32 oldSz = outAppend.GetSize();
        if ((DUInt64)oldSz + (DUInt64)ctx.size > (DUInt64)D_INT_MAX)
        {
            ok = false;
        }
        else if (oldSz == 0)
        {
            outAppend = DBuffer(ctx.buf, ctx.size);
            if (outAppend.GetSize() != ctx.size) ok = false;
        }
        else
        {
            DBuffer merged(oldSz + ctx.size, false);
            if (merged.GetSize() != oldSz + ctx.size)
            {
                ok = false;
            }
            else
            {
                DStdLib::memcpy(merged.GetBuf(), outAppend.GetBuf(), oldSz);
                DStdLib::memcpy(merged.GetBuf() + oldSz, ctx.buf, ctx.size);
                outAppend = merged;
            }
        }
    }
    if (ctx.buf != NULL) DFREE(ctx.buf);
    if (ctx.oom)
    {
        m_impl->SetError();
        return false;
    }
    return ok;
}

DBool DDeflateInflateStream::Finish(OutputCb cb, DVoid* ud)
{
    if (m_impl == NULL || m_impl->error) return false;
    if (!m_impl->FlushStage(cb, ud)) return false;
    if (!m_impl->finished)
    {
        m_impl->SetError();
        return false;
    }
    return true;
}

DBool DDeflateInflateStream::Finish(DBuffer& outAppend)
{
    if (m_impl == NULL || m_impl->error) return false;
    _DInflateAppendCtx ctx;
    ctx.out = &outAppend;
    ctx.buf = NULL;
    ctx.size = 0;
    ctx.cap = 0;
    ctx.oom = false;
    DBool ok = Finish(_DInflateAppendCb, &ctx);
    if (ok && ctx.size > 0)
    {
        DUInt32 oldSz = outAppend.GetSize();
        if ((DUInt64)oldSz + (DUInt64)ctx.size > (DUInt64)D_INT_MAX)
        {
            ok = false;
        }
        else if (oldSz == 0)
        {
            outAppend = DBuffer(ctx.buf, ctx.size);
            if (outAppend.GetSize() != ctx.size) ok = false;
        }
        else
        {
            DBuffer merged(oldSz + ctx.size, false);
            if (merged.GetSize() != oldSz + ctx.size)
            {
                ok = false;
            }
            else
            {
                DStdLib::memcpy(merged.GetBuf(), outAppend.GetBuf(), oldSz);
                DStdLib::memcpy(merged.GetBuf() + oldSz, ctx.buf, ctx.size);
                outAppend = merged;
            }
        }
    }
    if (ctx.buf != NULL) DFREE(ctx.buf);
    return ok && !ctx.oom;
}

DBool DDeflateInflateStream::IsFinished() const
{
    return (m_impl != NULL) ? m_impl->finished : false;
}

DBool DDeflateInflateStream::HasError() const
{
    return (m_impl != NULL) ? m_impl->error : true;
}

DBool DDeflateInflateStream::WasAborted() const
{
    return (m_impl != NULL) ? m_impl->aborted : false;
}

DBool DDeflateInflateStream::HitMaxOut() const
{
    return (m_impl != NULL) ? m_impl->hitMaxOut : false;
}

DInt64 DDeflateInflateStream::GetTotalOut() const
{
    return (m_impl != NULL) ? m_impl->totalOut : 0;
}
