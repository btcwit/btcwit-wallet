//
//  DWinPageAllocator.h
//
//  Copyright. All rights reserved.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DAllocator.h"

#if defined(BUILD_FOR_WINDOWS)

// Windows virtual-memory allocator (VirtualAlloc/VirtualFree).
// Allocations are rounded up to a page boundary; base address is 64 KB-aligned.
class DAPI DWinPageAllocator : public DAllocator
{
public:
    DWinPageAllocator() = default;
    ~DWinPageAllocator() = default;

public:
    DVoid* Alloc(DSizeT nbytes);
    DVoid* ReAlloc(DVoid* addr, DSizeT nbytes);
    DVoid* CAlloc(DInt32 count, DSizeT nbytes);
    DVoid Free(DVoid* addr);

    // Alloc with PAGE_EXECUTE_READWRITE (for JIT / self-modifying code); ReAlloc preserves page protection.
    DVoid* AllocEx(DSizeT nbytes);

    D_DISALLOW_COPY_AND_ASSIGN(DWinPageAllocator)
};

#endif  // BUILD_FOR_WINDOWS
