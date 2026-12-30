//
//  DWinOwnerHeapAllocator.h
//
//  Copyright. All rights reserved.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DAllocator.h"

#if defined(BUILD_FOR_WINDOWS)

// Windows allocator backed by a privately created heap (HeapCreate/HeapAlloc).
// 头文件保持零 <windows.h> 污染 (m_hHeap 以不透明 DVoid* 存储, DAPI_Native.h 仅在 .cpp 引入).
class DAPI DWinOwnerHeapAllocator : public DAllocator
{
public:
    DWinOwnerHeapAllocator();
    ~DWinOwnerHeapAllocator();
    DBool Create(DUInt32 flOptions, DSizeT dwInitialSize, DSizeT dwMaximumSize);
    DBool Destroy();

    DVoid* GetHeapHandle() const noexcept
    {
        return m_hHeap;
    }

public:
    DVoid* Alloc(DSizeT nbytes);
    DVoid* ReAlloc(DVoid* addr, DSizeT nbytes);
    DVoid* CAlloc(DInt32 count, DSizeT nbytes);
    DVoid Free(DVoid* addr);

    D_DISALLOW_COPY_AND_ASSIGN(DWinOwnerHeapAllocator)

private:
    DVoid* m_hHeap;
};

#endif  // BUILD_FOR_WINDOWS
