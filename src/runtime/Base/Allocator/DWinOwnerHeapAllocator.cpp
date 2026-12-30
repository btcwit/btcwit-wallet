//
//  DWinOwnerHeapAllocator.cpp
//
//  Copyright. All rights reserved.
//

#include "DWinOwnerHeapAllocator.h"

#if defined(BUILD_FOR_WINDOWS)

#include "Base/DAPI_Native.h"

DWinOwnerHeapAllocator::DWinOwnerHeapAllocator()
{
    m_hHeap = nullptr;
}

DWinOwnerHeapAllocator::~DWinOwnerHeapAllocator()
{
    Destroy();
}

DBool DWinOwnerHeapAllocator::Create(DUInt32 flOptions, DSizeT dwInitialSize, DSizeT dwMaximumSize)
{
    if (m_hHeap != nullptr) Destroy();
    // 强制屏蔽 HEAP_GENERATE_EXCEPTIONS: 确保 OOM 严格返回 nullptr 而非抛 SEH 异常崩溃
    flOptions &= ~((DUInt32)HEAP_GENERATE_EXCEPTIONS);
    m_hHeap = (DVoid*)DWinAPI_HeapCreate(flOptions, dwInitialSize, dwMaximumSize);
    if (m_hHeap == nullptr) return false;

    // 尝试开启 LFH (2): 调试器挂载或固定上限堆拒绝时非致命, 故直调 ::HeapSetInformation (已在 WIN_ALLOW 豁免)
    ULONG heapClass = 2;
    ::HeapSetInformation((HANDLE)m_hHeap, HeapCompatibilityInformation, &heapClass, sizeof(heapClass));
    return true;
}

DBool DWinOwnerHeapAllocator::Destroy()
{
    if (m_hHeap == nullptr) return true;
    HANDLE h = (HANDLE)m_hHeap;
    m_hHeap = nullptr;
    return DWinAPI_HeapDestroy(h) ? true : false;
}

DVoid* DWinOwnerHeapAllocator::Alloc(DSizeT nbytes)
{
    if (m_hHeap == nullptr) return nullptr;
    if (!DAllocSizeSane(nbytes)) return nullptr;
#if defined(NDEBUG)
    return DWinAPI_HeapAlloc((HANDLE)m_hHeap, 0, nbytes);
#else
    return DAllocDebugFill(DWinAPI_HeapAlloc((HANDLE)m_hHeap, 0, nbytes), 0, nbytes);
#endif
}

DVoid* DWinOwnerHeapAllocator::ReAlloc(DVoid* addr, DSizeT nbytes)
{
    if (m_hHeap == nullptr) return nullptr;
    if (addr == NULL)
    {
        return DWinOwnerHeapAllocator::Alloc(nbytes);
    }
    if (nbytes == 0)
    {
        DWinOwnerHeapAllocator::Free(addr);
        return NULL;
    }
    if (!DAllocSizeSane(nbytes)) return nullptr;
#if defined(NDEBUG)
    return DWinAPI_HeapReAlloc((HANDLE)m_hHeap, 0, addr, nbytes);
#else
    SIZE_T oldSize = DWinAPI_HeapSize((HANDLE)m_hHeap, 0, addr);
    DVoid* p = DWinAPI_HeapReAlloc((HANDLE)m_hHeap, 0, addr, nbytes);
    return (oldSize != (SIZE_T)-1 && nbytes > oldSize) ? DAllocDebugFill(p, (DSizeT)oldSize, nbytes) : p;
#endif
}

DVoid* DWinOwnerHeapAllocator::CAlloc(DInt32 count, DSizeT nbytes)
{
    if (m_hHeap == nullptr) return nullptr;
    if (count <= 0 || nbytes == 0) return nullptr;
    if ((DSizeT)count > (~(DSizeT)0) / nbytes) return nullptr;
    const DSizeT total = (DSizeT)count * nbytes;
    if (!DAllocSizeSane(total)) return nullptr;
    return DWinAPI_HeapAlloc((HANDLE)m_hHeap, HEAP_ZERO_MEMORY, total);
}

DVoid DWinOwnerHeapAllocator::Free(DVoid* addr)
{
    if (m_hHeap == nullptr || addr == nullptr) return;
    DWinAPI_HeapFree((HANDLE)m_hHeap, 0, addr);
}

#endif  // BUILD_FOR_WINDOWS
