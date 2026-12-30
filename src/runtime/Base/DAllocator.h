//
//  DAllocator.h
//
//  Created by BTCWit Contributors on 24/03/2019 for Dream.
//  Copyright 2019. All rights reserved.
//

#pragma once

#include "DTypes.h"

///////////////////////////////////////////////////////////////////////////////
// DAllocator - public virtual base class interface
//
// Concrete allocator classes in dream/DClasses/Base/Allocator/:
//   DDefAllocator              Allocator/DDefAllocator.h
//   DWinOwnerHeapAllocator     Allocator/DWinOwnerHeapAllocator.h  (Windows)
//   DWinLowFragHeapAllocator   Allocator/DWinLowFragHeapAllocator.h (Windows)
//   DWinPageAllocator          Allocator/DWinPageAllocator.h        (Windows)
//   DDLPoolAllocator           Allocator/DDLPoolAllocator.h
//   DPoolAllocator             Allocator/DPoolAllocator.h

// 分配尺寸护栏:
//   - 32 位: < 0x7FFFF000u (~2 GiB - 4 KiB), 防止接近 4 GiB 的尺寸在堆块头加法中回绕.
//   - 64 位: <= (1ULL << 48) (256 TiB, 覆盖 48 位用户态地址空间并允许 > 2 GiB 合法大块分配,
//     同时在入口干净拦截 (DSizeT)-1 / kHugeAlloc 等负值回绕请求, 避免触发 DWinAPI 错误检查刷屏).
static constexpr inline DBool DAllocSizeSane(DSizeT nbytes) noexcept
{
#if defined(TARGET_64BIT)
    return (DUInt64)nbytes <= (1ULL << 48);
#else
    return nbytes < (DSizeT)0x7FFFF000u;
#endif
}

// Windows 分配器的 Debug 填充 (0xA5 毒化未初始化内存, Release 不清零也不填):
static inline DVoid* DAllocDebugFill(DVoid* p, DSizeT from, DSizeT to) noexcept
{
    if (p != nullptr)
    {
        for (DSizeT i = from; i < to; ++i)
        {
            ((DByte*)p)[i] = 0xA5;
        }
    }
    return p;
}

// Abstract base class for all allocators.
class DAPI DAllocator
{
public:
    virtual ~DAllocator();

    // 分配 nbytes 字节. 失败返 NULL.
    virtual DVoid* Alloc(DSizeT nbytes) = 0;
    // 调整 addr 的大小到 nbytes. addr=NULL 时等价 Alloc; addr!=NULL && nbytes==0 时释放并返 NULL.
    virtual DVoid* ReAlloc(DVoid* addr, DSizeT nbytes) = 0;
    // 分配 count*nbytes 并清 0.
    virtual DVoid* CAlloc(DInt32 count, DSizeT nbytes) = 0;
    // 释放 addr (NULL 安全).
    virtual DVoid Free(DVoid* addr) = 0;

    // 按指定对齐分配内存: 要求 nAlign 为 2 的幂且 nAlign >= sizeof(DVoid*).
    // 默认实现通过本分配器的 Alloc 超额分配并在对齐地址紧邻前一指针槽保存原始指针, 必须配对 FreeAligned 释放.
    virtual DVoid* AllocAligned(DSizeT nSize, DSizeT nAlign);
    virtual DVoid FreeAligned(DVoid* pMemory);
};
