// Core 内部的有状态解压接口与 RFC 1951 共享表, 不属于公开头清单。
#pragma once
#include "Base/DBuffer.h"

typedef struct tagDistRange
{
    DUInt16 bit;
    DUInt16 start;
} DDistRange;

static const DDistRange distTable[32] = {
    { 0, 1 },     { 0, 2 },     { 0, 3 },     { 0, 4 },      { 1, 5 },      { 1, 7 },      { 2, 9 },      { 2, 13 },
    { 3, 17 },    { 3, 25 },    { 4, 33 },    { 4, 49 },     { 5, 65 },     { 5, 97 },     { 6, 129 },    { 6, 193 },
    { 7, 257 },   { 7, 385 },   { 8, 513 },   { 8, 769 },    { 9, 1025 },   { 9, 1537 },   { 10, 2049 },  { 10, 3073 },
    { 11, 4097 }, { 11, 6145 }, { 12, 8193 }, { 12, 12289 }, { 13, 16385 }, { 13, 24577 }, { 14, 32769 }, { 14, 49153 }
};

typedef struct tagLengthRange
{
    DUInt16 bit;
    DUInt16 startlen;
} DLengthRange;

static const DLengthRange lenTable[29] = { { 0, 3 },   { 0, 4 },   { 0, 5 },   { 0, 6 },   { 0, 7 },  { 0, 8 },
                                           { 0, 9 },   { 0, 10 },  { 1, 11 },  { 1, 13 },  { 1, 15 }, { 1, 17 },
                                           { 2, 19 },  { 2, 23 },  { 2, 27 },  { 2, 31 },  { 3, 35 }, { 3, 43 },
                                           { 3, 51 },  { 3, 59 },  { 4, 67 },  { 4, 83 },  { 4, 99 }, { 4, 115 },
                                           { 5, 131 }, { 5, 163 }, { 5, 195 }, { 5, 227 }, { 0, 258 } };

// maxOut>=0 为精确输出 / 分配上限 (0 只接受合法空流), <0 为不限。
// valid 区分成功的空输出与超限 / 畸形流 / 分配失败。
DBuffer _DInflateChecked(const DByte* buf, DInt32 len, DInt64 maxOut, DBool& valid);
DBuffer _DInflateChecked(const DBuffer& raw, DInt64 maxOut, DBool& valid);
DBuffer _DInflateWithDict(const DByte* p, DInt32 totalLen, DInt64 maxOut, const DByte* dict, DInt32 dictLen,
                          DBool allowSyncEnd, DBool& valid, DBool deflate64 = false);
