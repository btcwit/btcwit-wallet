//
//  DAllocator.cpp
//
//  Created by BTCWit Contributors on 24/03/2019 for Dream.
//  Copyright 2019. All rights reserved.
//

#include "DAllocator.h"

DAllocator::~DAllocator() = default;

DVoid* DAllocator::AllocAligned(DSizeT nSize, DSizeT nAlign)
{
    // 校验 nAlign >= sizeof(DVoid*) 且为 2 的幂
    if (nAlign < sizeof(DVoid*) || (nAlign & (nAlign - 1)) != 0) return nullptr;
    const DSizeT reqSize = (nSize == 0) ? 1 : nSize;
    const DSizeT overhead = (nAlign - 1) + sizeof(DVoid*);
    if (reqSize > (~(DSizeT)0) - overhead) return nullptr;
    const DSizeT total = reqSize + overhead;
    if (!DAllocSizeSane(total)) return nullptr;

    DVoid* pRaw = this->Alloc(total);
    if (pRaw == nullptr) return nullptr;

    const DUIntPtr rawAddr = (DUIntPtr)pRaw + sizeof(DVoid*);
    const DUIntPtr alignedAddr = (rawAddr + (DUIntPtr)(nAlign - 1)) & ~(DUIntPtr)(nAlign - 1);
    ((DVoid**)alignedAddr)[-1] = pRaw;
    return (DVoid*)alignedAddr;
}

DVoid DAllocator::FreeAligned(DVoid* pMemory)
{
    if (pMemory == nullptr) return;
    DVoid* pRaw = ((DVoid**)pMemory)[-1];
    this->Free(pRaw);
}
