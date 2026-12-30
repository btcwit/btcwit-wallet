//
//  DDefAllocator.h
//
//  Copyright. All rights reserved.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DAllocator.h"

// Default allocator: Windows uses GetProcessHeap()/HeapAlloc; Unix uses malloc.
class DAPI DDefAllocator : public DAllocator
{
public:
    DDefAllocator() = default;
    ~DDefAllocator() = default;

public:
    DVoid* Alloc(DSizeT nbytes);
    DVoid* ReAlloc(DVoid* addr, DSizeT nbytes);
    DVoid* CAlloc(DInt32 count, DSizeT nbytes);
    DVoid Free(DVoid* addr);

    D_DISALLOW_COPY_AND_ASSIGN(DDefAllocator)
};
