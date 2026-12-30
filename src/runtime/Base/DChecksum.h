//
//  DChecksum.h
//
//  非密码学校验和: CRC-32 / CRC-32C (Castagnoli) / CRC-64 (ECMA-182/XZ) / Adler-32,
//  支持 64 位长度流式更新 (Update) 与分块并行合并 (Combine)。
//
//  校验和是通用数据完整性原语 (zip / png / gzip / deflate / xz / 7z / snappy / iSCSI / SCTP
//  等用), **不属于密码学** —— 从 Crypt/Hash/DDigest 提到 Base, 让 Codec / Data /
//  Crypt 等任意层直接复用, 不必反向依赖 Crypt。
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

class DAPI DChecksum
{
public:
    // ---- CRC-32 (IEEE 802.3, poly 0xEDB88320 reflected; zlib / PNG / ZIP / gzip) ----
    // 传统兼容签名: initCRC = 0 起始; pBuf == NULL 或 nLen <= 0 时原样返回 initCRC。
    static DUInt32 CRC32(const DByte* pBuf, DInt32 nLen, DUInt32 initCRC);
    // 64 位大缓冲单次校验 (等效 initCRC = 0, 支持 > 2 GiB) 与流式续算。
    static DUInt32 CRC32(const DVoid* pData, DSizeT nLen) noexcept;
    static DUInt32 CRC32Update(DUInt32 initCRC, const DVoid* pData, DSizeT nLen) noexcept;
    // 合并两段独立校验值: CRC32(A || B) == CRC32Combine(CRC32(A), CRC32(B), len(B))。
    static DUInt32 CRC32Combine(DUInt32 crc1, DUInt32 crc2, DSizeT len2) noexcept;

    // ---- CRC-32C (Castagnoli, poly 0x82F63B78 reflected; iSCSI / SCTP / Snappy / RecordLog) ----
    // x64 SSE4.2 (含 >=256B 三路并行 ILP) 与 ARM64 硬件指令加速, 无硬件回退编译期常量表 slice-by-8。
    static DUInt32 CRC32C(const DByte* pBuf, DInt32 nLen, DUInt32 initCRC);
    static DUInt32 CRC32C(const DVoid* pData, DSizeT nLen) noexcept;
    static DUInt32 CRC32CUpdate(DUInt32 initCRC, const DVoid* pData, DSizeT nLen) noexcept;
    static DUInt32 CRC32CCombine(DUInt32 crc1, DUInt32 crc2, DSizeT len2) noexcept;

    // ---- Adler-32 (RFC 1950; zlib / DEFLATE) ----
    // 传统兼容签名: initAdler32 = 1 起始; pBuf == NULL 或 nLen <= 0 时原样返回 initAdler32。
    static DUInt32 Adler32(const DByte* pBuf, DInt32 nLen, DUInt32 initAdler32);
    static DUInt32 Adler32(const DVoid* pData, DSizeT nLen) noexcept;
    static DUInt32 Adler32Update(DUInt32 initAdler32, const DVoid* pData, DSizeT nLen) noexcept;
    // 合并两段独立 Adler-32 (均以 init=1 计算): Adler32(A || B) == Adler32Combine(Adler32(A), Adler32(B), len(B))。
    static DUInt32 Adler32Combine(DUInt32 adler1, DUInt32 adler2, DSizeT len2) noexcept;

    // ---- CRC-64 (ECMA-182 reflected / XZ, poly 0xC96C5795D7870F42ULL, initCRC = 0 起始) ----
    // 标准 check("123456789") == 0x995DC9BBDF1939FAULL。
    static DUInt64 CRC64(const DVoid* pData, DSizeT nLen) noexcept;
    static DUInt64 CRC64(const DByte* pBuf, DInt32 nLen, DUInt64 initCRC) noexcept;
    static DUInt64 CRC64Update(DUInt64 initCRC, const DVoid* pData, DSizeT nLen) noexcept;
    static DUInt64 CRC64Combine(DUInt64 crc1, DUInt64 crc2, DSizeT len2) noexcept;

    D_DISALLOW_ALL_DEFAULT(DChecksum)
};
