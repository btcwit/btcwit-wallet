//
//  DDeflate.h
//
//  Created by BTCWit Contributors on 02/14/2019 for Dream.
//  Copyright 2019. All rights reserved.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Base/DBitStream.h"

class DAPI DDeflate
{
public:
    // ---- inflate 入口 (2019 版 UnZip 已于 2026-09 删除, 其 dynamic-Huffman 功能被 Inflate 覆盖) ----
    //
    // Inflate: raw deflate stream (无 zlib wrapper). BTYPE=00 (stored) 完整,
    //   BTYPE=01 (fixed Huffman) + BTYPE=10 (dynamic) 留后续 Phase. 多 block
    //   支持 (BFINAL bit chain).
    //
    // InflateZlib: zlib stream (RFC 1950) = 2 字节 CMF/FLG + deflate +
    //   4 字节 Adler-32 BE trailer. 内部 strip wrapper → Inflate → 验 Adler.
    //
    // 失败返空 DBuffer (header 不对 / 不支持的 BTYPE / Adler 不匹配).
    // maxOut>0 时给输出定上限 (解压炸弹护栏): 解出的字节将超过它就失败返空, 不再继续分配。默认 0 = 不限。
    static DBuffer Inflate(const DByte* buf, DInt32 len, DInt64 maxOut = 0);
    static DBuffer Inflate(const DBuffer& raw, DInt64 maxOut = 0);
    // Inflate64: PKWARE Enhanced Deflate (ZIP Method 9, 64KB 窗口 + 16-bit 长度码 285 + 距离码 30/31)
    static DBuffer Inflate64(const DByte* buf, DInt32 len, DInt64 maxOut = 0);
    static DBuffer Inflate64(const DBuffer& raw, DInt64 maxOut = 0);
    static DBuffer InflateZlib(const DByte* buf, DInt32 len, DInt64 maxOut = 0);
    static DBuffer InflateZlib(const DBuffer& zlib, DInt64 maxOut = 0);

    // InflateGzip: gzip stream (RFC 1952) = 10 字节固定头 (magic 1f 8b, method
    //   08) + 可选 FEXTRA/FNAME/FCOMMENT/FHCRC 字段 + deflate + 8 字节 trailer
    //   (CRC32 + ISIZE). 内部 strip header → Inflate deflate 段。供 HTTP
    //   Content-Encoding: gzip 解压用。失败返空 DBuffer。maxOut>0 时给输出定上限 (同 Inflate)。
    static DBuffer InflateGzip(const DByte* buf, DInt32 len, DInt64 maxOut = 0);
    static DBuffer InflateGzip(const DBuffer& gz, DInt64 maxOut = 0);

    // 编码方向 — 只产 stored block (BTYPE=00, 无压缩). 适合 "Save 一次不在
    // 意 size" 场景 (e.g. DPngFile::Save 调试).
    static DBuffer DeflateStored(const DByte* buf, DInt32 len);
    static DBuffer DeflateStored(const DBuffer& raw);
    static DBuffer DeflateZlibStored(const DByte* buf, DInt32 len);
    static DBuffer DeflateZlibStored(const DBuffer& raw);

    // ---- 真压缩器 (LZ77 hash-chain + 动态/固定 Huffman, BTYPE=10/01/00 自适应择优) ----
    //
    // Deflate: raw deflate 流 (无 wrapper)。支持 level 0..9:
    //   level=0: Stored (BTYPE=00);
    //   level=1..3: 快速贪婪匹配 + 动态/固定 Huffman 择优;
    //   level=4..6: 标准哈希链 + Lazy 匹配 + 动态/固定 Huffman 择优 (默认 level=6);
    //   level=7..9: 深度哈希链 + 完整 Lazy 匹配 + 动态/固定 Huffman 择优。
    //   不可压块自动回退 Stored (保证 ≤ Stored 大小)。
    static DBuffer Deflate(const DByte* buf, DInt32 len);
    static DBuffer Deflate(const DBuffer& raw);
    static DBuffer Deflate(const DByte* buf, DInt32 len, DInt32 level);
    static DBuffer Deflate(const DBuffer& raw, DInt32 level);
    static DBuffer DeflateZlib(const DByte* buf, DInt32 len);
    static DBuffer DeflateZlib(const DBuffer& raw);
    static DBuffer DeflateZlib(const DByte* buf, DInt32 len, DInt32 level);
    static DBuffer DeflateZlib(const DBuffer& raw, DInt32 level);
    static DBuffer DeflateGzip(const DByte* buf, DInt32 len);
    static DBuffer DeflateGzip(const DBuffer& raw);
    static DBuffer DeflateGzip(const DByte* buf, DInt32 len, DInt32 level);
    static DBuffer DeflateGzip(const DBuffer& raw, DInt32 level);

    // ---- 单大文件多核并行 Deflate (pigz 风格: 512KB..1MB 分块 + 前序 32KB 预设字典 + SYNC_FLUSH + CRC32Combine) ----
    // 100% 标准 RFC 1951 / RFC 1952 字节流, 与 unzip / gzip / 7-Zip / zlib 完整互通.
    static DBuffer DeflateSliceWithDict(const DByte* dict, DInt32 dictLen, const DByte* in, DInt32 inLen,
                                        DInt32 level = 6, DBool isFinal = true);
    static DBuffer DeflateParallel(const DByte* buf, DInt32 len, DInt32 level = 6, DInt32 numThreads = 0);
    static DBuffer DeflateGzipParallel(const DByte* buf, DInt32 len, DInt32 level = 6, DInt32 numThreads = 0);
};

// ============================================================================
// DDeflateStream — 跨 chunk 保持 32KB 滑动字典的连续 zlib 流 (Z_SYNC_FLUSH)
//
// 用于 RFB/VNC 的 Zlib (Encoding 6) 与 ZRLE (Encoding 16) 等协议:
//   - 整条连接共享同一个 zlib 流, 首包带 2 字节 RFC 1950 CMF/FLG 头, 后续包不重发头;
//   - 每个矩形用 Z_SYNC_FLUSH 刷出 (以 BFINAL=0, BTYPE=00, LEN=0, NLEN=0xFFFF 收尾);
//   - 后续矩形的 LZ77 距离码可回溯引用前序矩形解压出的最近 32768 字节字典。
// ============================================================================
class DAPI DDeflateStream
{
public:
    enum
    {
        kWindowSize = 32768
    };

    DDeflateStream();
    ~DDeflateStream();

    DVoid Reset();

    // 解压一个 Z_SYNC_FLUSH 刷出的 zlib 片段, 追加并更新内部 32KB 滑动窗口字典。
    // 首包自动消费 2 字节 CMF/FLG 头; 失败返回 false。
    DBool InflateZlibSync(const DByte* inBuf, DInt32 inLen, DBuffer& out, DInt64 maxOut = 0);
    DBool InflateZlibSync(const DBuffer& inChunk, DBuffer& out, DInt64 maxOut = 0);

    // 压缩一个片段并以 Z_SYNC_FLUSH (00 00 FF FF) 对齐刷出; 首包自动写 2 字节 CMF/FLG 头。
    DBool DeflateZlibSync(const DByte* inBuf, DInt32 inLen, DBuffer& out);
    DBool DeflateZlibSync(const DBuffer& inChunk, DBuffer& out);

    DInt32 DictLength() const
    {
        return m_dictLen;
    }
    DBool IsHeaderParsed() const
    {
        return m_headerParsed;
    }

private:
    DVoid _AppendDict(const DByte* data, DInt32 len);

    DByte m_dict[kWindowSize];
    DInt32 m_dictLen;
    DBool m_headerParsed;
    DBool m_headerWritten;

    D_DISALLOW_COPY_AND_ASSIGN(DDeflateStream)
};

// ============================================================================
// DDeflateRawStream — 64位大文件流式分块原始 Deflate 压缩器 (恒定 ~1MB 内存)
//
// 适用于 ZIP64 (>4GB) 等超大单文件流式压缩:
//   - 每次 Update() 携带前序 32KB 滑动字典, 输出标准 RFC 1951 动态/固定 Huffman
//     非终结块 (BFINAL=0), 跨块无损保留 0..7 位残留位缓冲 (零同步刷出开销);
//   - Finish() 写出 BFINAL=1 终结块并刷齐尾字节;
//   - 输出与标准 Inflate / 7-Zip / WinZip / zlib 100% 互通。
// ============================================================================
class DAPI DDeflateRawStream
{
public:
    enum
    {
        kWindowSize = 32768
    };

    DDeflateRawStream();
    ~DDeflateRawStream();

    DVoid Init(DInt32 level = 6);
    DBool Update(const DByte* inBuf, DInt32 inLen, DBuffer& outChunk);
    DBool Finish(DBuffer& outChunk);

private:
    DVoid _AppendDict(const DByte* data, DInt32 len);

    DByte m_dict[kWindowSize];
    DInt32 m_dictLen;
    DInt32 m_level;
    DUInt32 m_bitAcc;
    DInt32 m_bitCnt;
    DBool m_finished;

    D_DISALLOW_COPY_AND_ASSIGN(DDeflateRawStream)
};

// ============================================================================
// DDeflateInflateStream — 任意分片边界的增量流式 Inflate 解压器 (raw / zlib / gzip / auto)
//
// 用于 HTTP 流式 Content-Encoding (gzip / deflate) 与大文件流式解压:
//   - 输入可按任意字节边界切分 (甚至逐字节 Feed), 恒定 ~64KB 堆内存 (32KB 滑动窗 + LUT + 16KB 输出暂存);
//   - 本体仅持 1 个 Pimpl 指针, 协程栈友好;
//   - 内置 maxOut 解压炸弹护栏 (超出前即止损返回 false) 与 RFC 1950 Adler-32 / RFC 1952 CRC32+ISIZE 严格校验;
//   - 支持 RFC 1952 多成员拼接 gzip 流 (concatenated gzip members)。
// ============================================================================
enum DDeflateInflateFormat
{
    D_INFLATE_RAW = 0,   // 原始 RFC 1951 deflate 流
    D_INFLATE_ZLIB = 1,  // RFC 1950 zlib (2B CMF/FLG + deflate + 4B Adler-32 BE)
    D_INFLATE_GZIP = 2,  // RFC 1952 gzip (10B 头 + 可选段 + deflate + 8B CRC32/ISIZE LE)
    D_INFLATE_AUTO = 3,  // 自动识别 zlib 与 raw deflate (HTTP Content-Encoding: deflate 兼容)
};

class DAPI DDeflateInflateStream
{
public:
    typedef DBool (*OutputCb)(const DByte* data, DInt32 size, DVoid* ud);

    DDeflateInflateStream();
    ~DDeflateInflateStream();

    // 初始化或重置解码器. maxOut > 0 为解压炸弹上限 (累计解出字节数不得超过); 0 = 不限.
    DBool Init(DInt32 format = D_INFLATE_GZIP, DInt64 maxOut = 0);
    DVoid Reset();

    // 喂入任意字节分片, 边解边通过 cb 输出 (或追加到 outAppend).
    // 返 false = 协议错误 / 校验失败 / 超过 maxOut / 回调返回 false.
    DBool Feed(const DByte* inBuf, DInt32 inLen, OutputCb cb, DVoid* ud);
    DBool Feed(const DByte* inBuf, DInt32 inLen, DBuffer& outAppend);

    // 确认流已到达终结块并校验完整 trailer (Adler-32 或 CRC32+ISIZE), 同时刷出残留输出.
    DBool Finish(OutputCb cb = NULL, DVoid* ud = NULL);
    DBool Finish(DBuffer& outAppend);

    DBool IsFinished() const;
    DBool HasError() const;
    DBool WasAborted() const;
    DBool HitMaxOut() const;
    DInt64 GetTotalOut() const;

private:
    struct Impl;
    Impl* m_impl;

    D_DISALLOW_COPY_AND_ASSIGN(DDeflateInflateStream)
};
