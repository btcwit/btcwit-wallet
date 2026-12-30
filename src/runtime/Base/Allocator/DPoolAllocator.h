//
//  DPoolAllocator.h
//
//  Copyright. All rights reserved.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DAllocator.h"
#include "Base/DAtomic.h"
#include "Base/Allocator/DDLPoolAllocator.h"

// Multi-size pool allocator backed by 8 independent DDLPoolAllocator buckets:
//   16, 32, 64, 128, 256, 512, 1024, 2048 bytes.
// Requests > 2048 bytes (or overflow from full buckets) delegate to m_pAllocator WITHOUT holding spinlocks.
#define POOL_COUNT 8

class DAPI DPoolAllocator : public DAllocator
{
public:
    DPoolAllocator();
    ~DPoolAllocator();
    DBool Create(DAllocator* pAllocator);
    DVoid Destroy();

public:
    DVoid* Alloc(DSizeT nbytes);
    DVoid* ReAlloc(DVoid* addr, DSizeT nbytes);
    DVoid* CAlloc(DInt32 count, DSizeT nbytes);
    DVoid Free(DVoid* addr);

public:
    DVoid Dump();
    DInt32 FindInPool(DVoid* addr);
    DUInt32 GetPoolUsed(DInt32 index) const noexcept
    {
        return (index >= 0 && index < POOL_COUNT) ? (DUInt32)DAtomLoadRelaxed32(&m_poolUsed[index]) : 0u;
    }
    DUInt32 GetAllocatedCount() const noexcept;
    DUInt32 GetFreeCount() const noexcept;
    DSizeT GetTotalMemory() const noexcept;

    static DInt32 GetPoolIndex(DSizeT size) noexcept;
    static DUInt32 Nearest_2N(DUInt32 n) noexcept;

    D_DISALLOW_COPY_AND_ASSIGN(DPoolAllocator)

private:
    DVoid _EnsureBucketBuiltLocked(DInt32 index);

    DAllocator* m_pAllocator;
    // 值成员桶数组 (避免 new 触发递归分配死锁), 每桶独立 TTAS DSpinLock 支持 8 路并发分配释放
    DDLPoolAllocator m_pool[POOL_COUNT];
    mutable DSpinLock m_bucketLocks[POOL_COUNT];
    DAtomInt32 m_bucketBuilt[POOL_COUNT];
    DAtomInt32 m_poolUsed[POOL_COUNT];
};
