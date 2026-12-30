//
//  DDLPoolAllocator.h
//
//  Copyright. All rights reserved.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DAllocator.h"

enum DDLinkNodeState : DUInt32
{
    D_DLNODE_FREE = 0x46524545u,  // 'FREE' — 在空闲链上
    D_DLNODE_USED = 0x55534544u,  // 'USED' — 已交给调用方
};

typedef struct tagDDLinkNode
{
    struct tagDDLinkNode* pPrev;
    struct tagDDLinkNode* pNext;
    DUInt32 uState;
    DUInt32 uPad[sizeof(DVoid*) == 8 ? 3 : 1];
} DDLinkNode;

// Fixed-unit doubly-linked pool allocator.
// uUnitSize 在 Create 中自动向上对齐为 16 的倍数 (>= 16), 底座通过 AllocAligned(..., 16)
// 分配, 严格保证 32/64 位下所有 DDLinkNode 头与用户载荷指针均满足 16 字节对齐。
class DAPI DDLPoolAllocator : public DAllocator
{
public:
    DDLPoolAllocator();
    ~DDLPoolAllocator();
    DBool Create(DAllocator* pAllocator, DUInt32 uUnitNum = 50, DUInt32 uUnitSize = 1024);
    DVoid Destroy();
    DBool InPool(DVoid* addr);
    DBool IsAllocatedUnit(DVoid* addr) const;

    // 仅尝试从本池空闲链弹出一个单元 (满池时不回退后备分配器, 供 DPoolAllocator 锁内快速路径调用)
    DVoid* TryAllocFromPool(DSizeT nbytes) noexcept;
    DUInt32 GetUsedCount() const noexcept
    {
        return m_ulUsedCount;
    }
    DUInt32 GetFreeCount() const noexcept
    {
        return (m_ulUnitNum >= m_ulUsedCount) ? (m_ulUnitNum - m_ulUsedCount) : 0;
    }

public:
    DVoid* Alloc(DSizeT nbytes);
    DVoid* ReAlloc(DVoid* addr, DSizeT nbytes);
    DVoid* CAlloc(DInt32 count, DSizeT nbytes);
    DVoid Free(DVoid* addr);

    D_DISALLOW_COPY_AND_ASSIGN(DDLPoolAllocator)

private:
    DDLinkNode* _UnitOf(DVoid* addr) const noexcept;

private:
    DDLinkNode* m_pAllocatedMemBlock;
    DDLinkNode* m_pFreeMemBlock;
    DAllocator* m_pAllocator;
    DUInt32 m_ulUsedCount;

public:
    DVoid* m_pMemBlock;
    DUInt32 m_ulUnitSize;
    DUInt32 m_ulBlockSize;
    DUInt32 m_ulUnitNum;
};
