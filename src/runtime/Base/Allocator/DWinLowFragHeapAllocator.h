//
//  DWinLowFragHeapAllocator.h
//
//  Copyright. All rights reserved.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DAllocator.h"

#if defined(BUILD_FOR_WINDOWS)

// Windows low-fragmentation heap allocator (HeapCreate + HeapCompatibilityInformation=2).
// 调试器挂载 (NT Debug Heap) 或参数不支持 LFH 时保留有效私有堆降级运行, 可通过 IsLFHActive() 查询。
// 头文件零 <windows.h> 泄漏 (m_hHeap 为不透明 DVoid*)。
class DAPI DWinLowFragHeapAllocator : public DAllocator
{
public:
    DWinLowFragHeapAllocator();
    ~DWinLowFragHeapAllocator();
    DBool Create(DUInt32 flOptions, DSizeT dwInitialSize, DSizeT dwMaximumSize);
    DBool Destroy();

    DBool IsLFHActive() const noexcept
    {
        return m_bLFHActive;
    }
    DVoid* GetHeapHandle() const noexcept
    {
        return m_hHeap;
    }

public:
    DVoid* Alloc(DSizeT nbytes);
    DVoid* ReAlloc(DVoid* addr, DSizeT nbytes);
    DVoid* CAlloc(DInt32 count, DSizeT nbytes);
    DVoid Free(DVoid* addr);

    D_DISALLOW_COPY_AND_ASSIGN(DWinLowFragHeapAllocator)

private:
    DVoid* m_hHeap;
    DBool m_bLFHActive;
};

#endif  // BUILD_FOR_WINDOWS
