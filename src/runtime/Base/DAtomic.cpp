//
//  DAtomic.cpp
//
//  Created by BTCWit Contributors on 09/15/2021 for Dream.
//  Copyright 2017. All rights reserved.
//

#include "DAtomic.h"

////////////////////////////////////////////////////////////////////////////
// DAtomic 编译期布局与对齐守卫 (特别是 32 位 x86/ARM32 结构体成员 8B 对齐)

namespace
{
struct DAtomAlignCheck64
{
    DByte pad;
    DAtomInt64 atom64;
};
}  // namespace

static_assert(sizeof(DAtomInt32) == 4, "DAtomInt32 must be 4 bytes");
static_assert(sizeof(DAtomInt64) == 8, "DAtomInt64 must be 8 bytes");
static_assert(DAlignOf(DAtomInt64) >= 8, "DAtomInt64 must be at least 8-byte aligned");
static_assert((sizeof(DAtomAlignCheck64) >= 16) && (DAlignOf(DAtomAlignCheck64) >= 8),
              "DAtomInt64 inside structs must maintain 8-byte alignment on 32-bit and 64-bit targets");
static_assert(sizeof(DAtomPtr) == sizeof(DVoid*), "DAtomPtr must match pointer width");
