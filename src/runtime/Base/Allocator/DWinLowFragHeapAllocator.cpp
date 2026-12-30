//
//  DWinLowFragHeapAllocator.cpp
//
//  Copyright. All rights reserved.
//

#include "DWinLowFragHeapAllocator.h"

#if defined(BUILD_FOR_WINDOWS)

#include "Base/DAPI_Native.h"

DWinLowFragHeapAllocator::DWinLowFragHeapAllocator()
{
    m_hHeap = nullptr;
    m_bLFHActive = false;
}

DWinLowFragHeapAllocator::~DWinLowFragHeapAllocator()
{
    Destroy();
}

DBool DWinLowFragHeapAllocator::Create(DUInt32 flOptions, DSizeT dwInitialSize, DSizeT dwMaximumSize)
{
    if (m_hHeap != nullptr) Destroy();
    m_bLFHActive = false;
    // 强制屏蔽 HEAP_GENERATE_EXCEPTIONS, 保证 OOM 返 nullptr
    flOptions &= ~((DUInt32)HEAP_GENERATE_EXCEPTIONS);
    m_hHeap = (DVoid*)DWinAPI_HeapCreate(flOptions, dwInitialSize, dwMaximumSize);
    if (m_hHeap == nullptr) return false;

    // 调试器挂载时 NT 堆管理器会禁用 LFH (返回 FALSE / ERROR_INVALID_PARAMETER):
    // 此时直调 ::HeapSetInformation 避免 DWinAPI 错误日志刷屏, 并保留合法私有堆正常服务分配请求,
    // 仅将 m_bLFHActive 置为 false 供上层诊断查询。
    ULONG HeapInformationValue = 2;
    if (::HeapSetInformation((HANDLE)m_hHeap, HeapCompatibilityInformation, &HeapInformationValue,
                             sizeof(HeapInformationValue)) != FALSE)
    {
        m_bLFHActive = true;
    }
    return true;
}

DBool DWinLowFragHeapAllocator::Destroy()
{
    m_bLFHActive = false;
    if (m_hHeap == nullptr) return true;
    HANDLE h = (HANDLE)m_hHeap;
    m_hHeap = nullptr;
    return DWinAPI_HeapDestroy(h) ? true : false;
}

DVoid* DWinLowFragHeapAllocator::Alloc(DSizeT nbytes)
{
    if (m_hHeap == nullptr) return nullptr;
    if (!DAllocSizeSane(nbytes)) return nullptr;
#if defined(NDEBUG)
    return DWinAPI_HeapAlloc((HANDLE)m_hHeap, 0, nbytes);
#else
    return DAllocDebugFill(DWinAPI_HeapAlloc((HANDLE)m_hHeap, 0, nbytes), 0, nbytes);
#endif
}

DVoid* DWinLowFragHeapAllocator::ReAlloc(DVoid* addr, DSizeT nbytes)
{
    if (m_hHeap == nullptr) return nullptr;
    if (addr == NULL)
    {
        return DWinLowFragHeapAllocator::Alloc(nbytes);
    }
    if (nbytes == 0)
    {
        DWinLowFragHeapAllocator::Free(addr);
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

DVoid* DWinLowFragHeapAllocator::CAlloc(DInt32 count, DSizeT nbytes)
{
    if (m_hHeap == nullptr) return nullptr;
    if (count <= 0 || nbytes == 0) return nullptr;
    if ((DSizeT)count > (~(DSizeT)0) / nbytes) return nullptr;
    const DSizeT total = (DSizeT)count * nbytes;
    if (!DAllocSizeSane(total)) return nullptr;
    return DWinAPI_HeapAlloc((HANDLE)m_hHeap, HEAP_ZERO_MEMORY, total);
}

DVoid DWinLowFragHeapAllocator::Free(DVoid* p)
{
    if (m_hHeap == nullptr || p == nullptr) return;
    DWinAPI_HeapFree((HANDLE)m_hHeap, 0, p);
}

#endif  // BUILD_FOR_WINDOWS
