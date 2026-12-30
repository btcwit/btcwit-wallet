//
//  DPoolAllocator.cpp
//
//  Copyright. All rights reserved.
//

#include "DPoolAllocator.h"
#include "Base/DStdLib.h"
#include "Base/DLog.h"

#if defined(BUILD_FOR_WINDOWS) && defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif

static constexpr DUInt32 kBucketUnits = 1024u;
static constexpr DUInt32 kBucketSizes[POOL_COUNT] = { 16u, 32u, 64u, 128u, 256u, 512u, 1024u, 2048u };

DPoolAllocator::DPoolAllocator()
{
    m_pAllocator = nullptr;
    for (int i = 0; i < POOL_COUNT; i++)
    {
        DAtomStoreRelaxed32(&m_bucketBuilt[i], 0);
        DAtomStoreRelaxed32(&m_poolUsed[i], 0);
    }
}

DPoolAllocator::~DPoolAllocator()
{
    Destroy();
}

DBool DPoolAllocator::Create(DAllocator* pAllocator)
{
    Destroy();
    m_pAllocator = pAllocator;
    return pAllocator != nullptr;
}

DVoid DPoolAllocator::_EnsureBucketBuiltLocked(DInt32 index)
{
    if (DAtomLoadRelaxed32(&m_bucketBuilt[index]) != 0) return;
    if (m_pAllocator != nullptr)
    {
        m_pool[index].Create(m_pAllocator, kBucketUnits, kBucketSizes[index]);
    }
    // Release 发布桶的 m_pMemBlock / m_ulBlockSize, 使读侧 LoadAcquire 后可直接安全判 InPool
    DAtomStoreRelease32(&m_bucketBuilt[index], 1);
}

DVoid DPoolAllocator::Destroy()
{
    for (int i = 0; i < POOL_COUNT; i++)
    {
        DSpinLockGuard guard(m_bucketLocks[i]);
        if (DAtomLoadRelaxed32(&m_bucketBuilt[i]) != 0)
        {
            m_pool[i].Destroy();
            DAtomStoreRelease32(&m_bucketBuilt[i], 0);
        }
        DAtomStoreRelaxed32(&m_poolUsed[i], 0);
    }
}

DVoid* DPoolAllocator::Alloc(DSizeT nbytes)
{
    if (m_pAllocator == nullptr) return nullptr;
    if (!DAllocSizeSane(nbytes)) return nullptr;

    const DSizeT reqBytes = (nbytes < 16) ? 16 : nbytes;
    if (reqBytes > 2048)
    {
        return m_pAllocator->Alloc(reqBytes);
    }

    const DInt32 cIndex = GetPoolIndex(reqBytes);
    if (cIndex < 0 || cIndex >= POOL_COUNT) return nullptr;

    DVoid* p = nullptr;
    {
        DSpinLockGuard guard(m_bucketLocks[cIndex]);
        _EnsureBucketBuiltLocked(cIndex);
        p = m_pool[cIndex].TryAllocFromPool(reqBytes);
        if (p != nullptr)
        {
            DAtomFetchAdd32(&m_poolUsed[cIndex], 1);
        }
    }
    if (p != nullptr) return p;

    // 桶已满或建池受限时, 在释放自旋锁之后再回退后备系统分配器
    return m_pAllocator->Alloc(reqBytes);
}

DVoid* DPoolAllocator::ReAlloc(DVoid* addr, DSizeT nbytes)
{
    if (addr == nullptr)
    {
        return DPoolAllocator::Alloc(nbytes);
    }
    if (nbytes == 0)
    {
        DPoolAllocator::Free(addr);
        return nullptr;
    }
    if (m_pAllocator == nullptr || !DAllocSizeSane(nbytes)) return nullptr;

    const DInt32 srcIdx = FindInPool(addr);
    if (srcIdx != -1)
    {
        DSizeT oldUnitSize = 0;
        {
            DSpinLockGuard guard(m_bucketLocks[srcIdx]);
            if (!m_pool[srcIdx].IsAllocatedUnit(addr))
            {
                return nullptr;
            }
            oldUnitSize = (DSizeT)m_pool[srcIdx].m_ulUnitSize;
        }

        // 同桶或缩容 (nbytes <= oldUnitSize): O(1) 原地返回 addr, 零分配零拷贝且满池缩容永不失败
        if (nbytes <= oldUnitSize)
        {
            return addr;
        }

        // 跨桶升级或升至后备大块: 锁外分配新块 -> 拷贝 DMin(oldUnitSize, nbytes) -> 释放旧池单元
        DVoid* pNew = DPoolAllocator::Alloc(nbytes);
        if (pNew == nullptr)
        {
            return nullptr;
        }
        const DSizeT copyBytes = (oldUnitSize < nbytes) ? oldUnitSize : nbytes;
        DMemCopy(pNew, nbytes, addr, copyBytes);
        DPoolAllocator::Free(addr);
        return pNew;
    }

    // 池外大块: 不持任何自旋锁直通后备分配器 ReAlloc
    return m_pAllocator->ReAlloc(addr, nbytes);
}

DVoid* DPoolAllocator::CAlloc(DInt32 count, DSizeT nbytes)
{
    if (count <= 0 || nbytes == 0) return nullptr;
    if ((DSizeT)count > (~(DSizeT)0) / nbytes) return nullptr;
    const DSizeT total = (DSizeT)count * nbytes;
    if (!DAllocSizeSane(total)) return nullptr;
    DVoid* pTemp = Alloc(total);
    if (pTemp != nullptr)
    {
        DMemZero(pTemp, total);
    }
    return pTemp;
}

DVoid DPoolAllocator::Free(DVoid* addr)
{
    if (addr == nullptr || m_pAllocator == nullptr) return;

    for (int i = 0; i < POOL_COUNT; i++)
    {
        if (DAtomLoadAcquire32(&m_bucketBuilt[i]) != 0 && m_pool[i].InPool(addr))
        {
            DSpinLockGuard guard(m_bucketLocks[i]);
            if (m_pool[i].InPool(addr))
            {
                const DBool wasUsed = m_pool[i].IsAllocatedUnit(addr);
                m_pool[i].Free(addr);
                if (wasUsed)
                {
                    DAtomFetchSub32(&m_poolUsed[i], 1);
                }
                return;
            }
        }
    }

    // 池外地址: 在锁外释放给后备分配器
    m_pAllocator->Free(addr);
}

DVoid DPoolAllocator::Dump()
{
    DUInt32 snap[POOL_COUNT];
    for (int i = 0; i < POOL_COUNT; i++)
    {
        snap[i] = GetPoolUsed(i);
    }
    for (int i = 0; i < POOL_COUNT; i++)
    {
        DLogInfo("DPoolAllocator", "%d[%d]: %u" D_LINES, i, 1 << (i + 4), snap[i]);
    }
}

DInt32 DPoolAllocator::FindInPool(DVoid* addr)
{
    if (addr == nullptr) return -1;
    for (int i = 0; i < POOL_COUNT; i++)
    {
        if (DAtomLoadAcquire32(&m_bucketBuilt[i]) != 0 && m_pool[i].InPool(addr))
        {
            return i;
        }
    }
    return -1;
}

DUInt32 DPoolAllocator::GetAllocatedCount() const noexcept
{
    DUInt32 total = 0;
    for (int i = 0; i < POOL_COUNT; i++)
    {
        total += (DUInt32)DAtomLoadRelaxed32(&m_poolUsed[i]);
    }
    return total;
}

DUInt32 DPoolAllocator::GetFreeCount() const noexcept
{
    DUInt32 total = 0;
    for (int i = 0; i < POOL_COUNT; i++)
    {
        if (DAtomLoadAcquire32(&m_bucketBuilt[i]) != 0)
        {
            DSpinLockGuard guard(m_bucketLocks[i]);
            total += m_pool[i].GetFreeCount();
        }
    }
    return total;
}

DSizeT DPoolAllocator::GetTotalMemory() const noexcept
{
    DSizeT total = 0;
    for (int i = 0; i < POOL_COUNT; i++)
    {
        if (DAtomLoadAcquire32(&m_bucketBuilt[i]) != 0)
        {
            DSpinLockGuard guard(m_bucketLocks[i]);
            total += (DSizeT)m_pool[i].m_ulBlockSize;
        }
    }
    return total;
}

DUInt32 DPoolAllocator::Nearest_2N(DUInt32 n) noexcept
{
    if (n == 0) return 0;
    if (n == 1) return 1;
    if (n > 0x80000000u) return 0;
#if defined(__clang__) || defined(__GNUC__)
    return 1u << (32 - __builtin_clz(n - 1u));
#elif defined(_MSC_VER)
    unsigned long idx = 0;
    _BitScanReverse(&idx, (unsigned long)(n - 1u));
    return 1u << (idx + 1u);
#else
    if ((n & (n - 1u)) == 0) return n;
    int c = 0;
    while (n)
    {
        n >>= 1;
        c++;
    }
    return 1u << c;
#endif
}

DInt32 DPoolAllocator::GetPoolIndex(DSizeT size) noexcept
{
    if (size > 2048) return -1;
    if (size <= 16) return 0;
#if defined(__clang__) || defined(__GNUC__)
    return (DInt32)(32 - __builtin_clz((DUInt32)(size - 1u))) - 4;
#elif defined(_MSC_VER)
    unsigned long idx = 0;
    _BitScanReverse(&idx, (unsigned long)(size - 1u));
    return (DInt32)idx - 3;
#else
    DUInt32 nIndexT = Nearest_2N((DUInt32)size) >> 4;
    DInt32 cIndex = -1;
    while (nIndexT)
    {
        nIndexT >>= 1;
        cIndex++;
    }
    return cIndex;
#endif
}
