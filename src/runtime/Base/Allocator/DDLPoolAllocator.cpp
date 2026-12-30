//
//  DDLPoolAllocator.cpp
//
//  Copyright. All rights reserved.
//

#include "DDLPoolAllocator.h"
#include "Base/DStdLib.h"

static_assert(sizeof(DDLinkNode) % 16 == 0, "DDLinkNode 的尺寸必须是 16 的倍数, 否则池载荷不再 16 字节对齐");

DDLPoolAllocator::DDLPoolAllocator()
{
    m_pAllocatedMemBlock = nullptr;
    m_pFreeMemBlock = nullptr;
    m_pAllocator = nullptr;
    m_ulUsedCount = 0;
    m_pMemBlock = nullptr;
    m_ulUnitSize = 0;
    m_ulBlockSize = 0;
    m_ulUnitNum = 0;
}

DDLPoolAllocator::~DDLPoolAllocator()
{
    Destroy();
}

DBool DDLPoolAllocator::Create(DAllocator* pAllocator, DUInt32 uUnitNum, DUInt32 uUnitSize)
{
    Destroy();
    m_pAllocator = pAllocator;
    if (pAllocator == nullptr || uUnitNum == 0 || uUnitSize == 0) return false;
    if (uUnitSize > 0xFFFFFFF0u) return false;

    // 强制将单元载荷尺寸向上取整至 16 的倍数 (>= 16), 杜绝非 16 倍数入参导致后续单元 DDLinkNode*
    // 未对齐访问 UB 及破坏 max_align_t / SIMD 16B 对齐承诺。
    const DUInt32 alignedUnitSize = (uUnitSize + 15u) & ~15u;
    const DUInt32 unitStride = alignedUnitSize + (DUInt32)sizeof(DDLinkNode);
    if (unitStride < alignedUnitSize) return false;
    if (uUnitNum > 0xFFFFFFFFu / unitStride) return false;

    m_ulBlockSize = uUnitNum * unitStride;
    m_ulUnitSize = alignedUnitSize;
    // 用 AllocAligned(..., 16) 确保 32 位 Windows (HeapAlloc 仅保证 8B 对齐) 下池底座也满足 16B 对齐
    m_pMemBlock = m_pAllocator->AllocAligned(m_ulBlockSize, 16);
    if (nullptr == m_pMemBlock)
    {
        m_ulBlockSize = 0;
        m_ulUnitSize = 0;
        return false;
    }

    m_ulUnitNum = uUnitNum;
    m_ulUsedCount = 0;
    for (DUInt32 i = 0; i < uUnitNum; i++)
    {
        DDLinkNode* pCurUnit = (DDLinkNode*)((DByte*)m_pMemBlock + (DSizeT)i * (DSizeT)unitStride);
        pCurUnit->pPrev = nullptr;
        pCurUnit->pNext = m_pFreeMemBlock;
        pCurUnit->uState = D_DLNODE_FREE;
        DMemZero(pCurUnit->uPad, sizeof(pCurUnit->uPad));
        if (nullptr != m_pFreeMemBlock)
        {
            m_pFreeMemBlock->pPrev = pCurUnit;
        }
        m_pFreeMemBlock = pCurUnit;
    }
    return true;
}

DDLinkNode* DDLPoolAllocator::_UnitOf(DVoid* addr) const noexcept
{
    if (m_pMemBlock == nullptr || addr == nullptr) return nullptr;
    const DUIntPtr base = (DUIntPtr)m_pMemBlock;
    const DUIntPtr p = (DUIntPtr)addr;
    const DUIntPtr diff = p - base;
    if (diff < sizeof(DDLinkNode) || diff >= (DUIntPtr)m_ulBlockSize) return nullptr;
    const DUIntPtr stride = (DUIntPtr)m_ulUnitSize + sizeof(DDLinkNode);
    const DUIntPtr off = diff - sizeof(DDLinkNode);
    if ((off % stride) != 0) return nullptr;
    return (DDLinkNode*)((DByte*)addr - sizeof(DDLinkNode));
}

DVoid DDLPoolAllocator::Destroy()
{
    if (m_pMemBlock != nullptr && m_pAllocator != nullptr)
    {
        m_pAllocator->FreeAligned(m_pMemBlock);
    }
    m_pMemBlock = nullptr;
    m_pAllocatedMemBlock = nullptr;
    m_pFreeMemBlock = nullptr;
    m_ulUsedCount = 0;
    m_ulUnitSize = 0;
    m_ulBlockSize = 0;
    m_ulUnitNum = 0;
}

DBool DDLPoolAllocator::InPool(DVoid* addr)
{
    if (m_pMemBlock == nullptr || addr == nullptr) return false;
    // 无符号整数差值判界: 消除不相关裸指针 `<` 比较 UB, 并包含池首址 `addr == m_pMemBlock`
    // (使误调 Free(m_pMemBlock) 被本池拦截并由 _UnitOf 安全拒绝, 不会把整块池底座交给后备堆释放造成 UAF)。
    return ((DUIntPtr)addr - (DUIntPtr)m_pMemBlock) < (DUIntPtr)m_ulBlockSize;
}

DBool DDLPoolAllocator::IsAllocatedUnit(DVoid* addr) const
{
    DDLinkNode* pCurUnit = _UnitOf(addr);
    return pCurUnit != nullptr && pCurUnit->uState == D_DLNODE_USED;
}

DVoid* DDLPoolAllocator::TryAllocFromPool(DSizeT nbytes) noexcept
{
    if (nbytes > m_ulUnitSize || nullptr == m_pMemBlock || nullptr == m_pFreeMemBlock)
    {
        return nullptr;
    }

    DDLinkNode* pCurUnit = m_pFreeMemBlock;
    m_pFreeMemBlock = pCurUnit->pNext;
    if (nullptr != m_pFreeMemBlock)
    {
        m_pFreeMemBlock->pPrev = nullptr;
    }

    pCurUnit->pPrev = nullptr;
    pCurUnit->pNext = m_pAllocatedMemBlock;
    if (nullptr != m_pAllocatedMemBlock)
    {
        m_pAllocatedMemBlock->pPrev = pCurUnit;
    }
    m_pAllocatedMemBlock = pCurUnit;
    pCurUnit->uState = D_DLNODE_USED;
    m_ulUsedCount++;

    return (DVoid*)((DByte*)pCurUnit + sizeof(DDLinkNode));
}

DVoid* DDLPoolAllocator::Alloc(DSizeT nbytes)
{
    if (!DAllocSizeSane(nbytes)) return nullptr;
    DVoid* p = TryAllocFromPool(nbytes);
    if (p != nullptr) return p;
    return (m_pAllocator != nullptr) ? m_pAllocator->Alloc(nbytes) : nullptr;
}

DVoid* DDLPoolAllocator::ReAlloc(DVoid* addr, DSizeT nbytes)
{
    if (addr == nullptr)
    {
        return DDLPoolAllocator::Alloc(nbytes);
    }
    if (nbytes == 0)
    {
        DDLPoolAllocator::Free(addr);
        return nullptr;
    }
    if (!DAllocSizeSane(nbytes)) return nullptr;

    if (InPool(addr))
    {
        if (!IsAllocatedUnit(addr))
        {
            return nullptr;
        }
        // 新尺寸仍在固定单元容量内: 原地返回
        if (nbytes <= m_ulUnitSize)
        {
            return addr;
        }
        // 升级到后备大块: 仅拷贝 DMin(m_ulUnitSize, nbytes) 防止越界读源单元
        DVoid* pTemp = Alloc(nbytes);
        if (pTemp != nullptr)
        {
            const DSizeT copyBytes = ((DSizeT)m_ulUnitSize < nbytes) ? (DSizeT)m_ulUnitSize : nbytes;
            DMemCopy(pTemp, nbytes, addr, copyBytes);
            Free(addr);
            return pTemp;
        }
        return nullptr;
    }

    return (m_pAllocator != nullptr) ? m_pAllocator->ReAlloc(addr, nbytes) : nullptr;
}

DVoid* DDLPoolAllocator::CAlloc(DInt32 count, DSizeT nbytes)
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

DVoid DDLPoolAllocator::Free(DVoid* addr)
{
    if (addr == nullptr) return;

    if (InPool(addr))
    {
        DDLinkNode* pCurUnit = _UnitOf(addr);
        if (pCurUnit == nullptr) return;
        if (pCurUnit->uState != D_DLNODE_USED) return;

        if (nullptr != pCurUnit->pPrev)
        {
            pCurUnit->pPrev->pNext = pCurUnit->pNext;
        }
        else
        {
            m_pAllocatedMemBlock = pCurUnit->pNext;
        }
        if (nullptr != pCurUnit->pNext)
        {
            pCurUnit->pNext->pPrev = pCurUnit->pPrev;
        }

        pCurUnit->pPrev = nullptr;
        pCurUnit->pNext = m_pFreeMemBlock;
        if (nullptr != m_pFreeMemBlock)
        {
            m_pFreeMemBlock->pPrev = pCurUnit;
        }
        m_pFreeMemBlock = pCurUnit;
        pCurUnit->uState = D_DLNODE_FREE;
        if (m_ulUsedCount > 0) m_ulUsedCount--;
    }
    else if (m_pAllocator != nullptr)
    {
        m_pAllocator->Free(addr);
    }
}
