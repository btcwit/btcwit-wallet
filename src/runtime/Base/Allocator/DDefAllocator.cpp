//
//  DDefAllocator.cpp
//
//  Copyright. All rights reserved.
//

#include "DDefAllocator.h"
#include "Base/DAPI_Native.h"
#include "Base/DNew.h"
#if defined(DREAM_NO_CRT)
#include "Base/DMemAlloc.h"
#else
// 非 DREAM_NO_CRT: 标准 C++ nothrow operator new / delete (与系统 delete/delete[] 及 ASan 保持配对, R8 allow 已登记).
#include <new>
#endif
#if !defined(BUILD_FOR_WINDOWS)
// 非 Windows: malloc/free/realloc/calloc 来自 <stdlib.h> (分配器自举, R8 allow 已登记).
#include <stdlib.h>
#endif

DVoid* DDefAllocator::Alloc(DSizeT nbytes)
{
    if (!DAllocSizeSane(nbytes)) return NULL;
#if defined(BUILD_FOR_WINDOWS)
#if defined(NDEBUG)
    return DWinAPI_HeapAlloc(DWinAPI_GetProcessHeap(), 0, nbytes);
#else
    return DAllocDebugFill(DWinAPI_HeapAlloc(DWinAPI_GetProcessHeap(), 0, nbytes), 0, nbytes);
#endif
#else
    return malloc(nbytes ? nbytes : 1);
#endif
}

DVoid* DDefAllocator::ReAlloc(DVoid* addr, DSizeT nbytes)
{
    if (addr == NULL)
    {
        return DDefAllocator::Alloc(nbytes);
    }
    if (nbytes == 0)
    {
        DDefAllocator::Free(addr);
        return NULL;
    }
    if (!DAllocSizeSane(nbytes)) return NULL;
#if defined(BUILD_FOR_WINDOWS)
#if defined(NDEBUG)
    return DWinAPI_HeapReAlloc(DWinAPI_GetProcessHeap(), 0, addr, nbytes);
#else
    SIZE_T oldSize = DWinAPI_HeapSize(DWinAPI_GetProcessHeap(), 0, addr);
    DVoid* p = DWinAPI_HeapReAlloc(DWinAPI_GetProcessHeap(), 0, addr, nbytes);
    return (oldSize != (SIZE_T)-1 && nbytes > oldSize) ? DAllocDebugFill(p, (DSizeT)oldSize, nbytes) : p;
#endif
#else
    return realloc(addr, nbytes);
#endif
}

DVoid* DDefAllocator::CAlloc(DInt32 count, DSizeT nbytes)
{
    if (count <= 0 || nbytes == 0) return NULL;
    if ((DSizeT)count > (~(DSizeT)0) / nbytes) return NULL;
    const DSizeT total = (DSizeT)count * nbytes;
    if (!DAllocSizeSane(total)) return NULL;
#if defined(BUILD_FOR_WINDOWS)
    return DWinAPI_HeapAlloc(DWinAPI_GetProcessHeap(), HEAP_ZERO_MEMORY, total);
#else
    return calloc((size_t)count, (size_t)nbytes);
#endif
}

DVoid DDefAllocator::Free(DVoid* addr)
{
    if (addr == NULL) return;
#if defined(BUILD_FOR_WINDOWS)
    DWinAPI_HeapFree(DWinAPI_GetProcessHeap(), 0, addr);
#else
    free(addr);
#endif
}

DAPI DVoid* DNewNothrowAlloc(DSizeT nSize) noexcept
{
#if defined(DREAM_NO_CRT)
    return DMalloc(nSize);
#else
    return ::operator new(nSize, std::nothrow);
#endif
}

DAPI DVoid* DNewNothrowAllocArray(DSizeT nSize) noexcept
{
#if defined(DREAM_NO_CRT)
    return DMalloc(nSize);
#else
    return ::operator new[](nSize, std::nothrow);
#endif
}

DAPI DVoid DNewNothrowFree(DVoid* p) noexcept
{
#if defined(DREAM_NO_CRT)
    DFree(p);
#else
    ::operator delete(p);
#endif
}

DAPI DVoid DNewNothrowFreeArray(DVoid* p) noexcept
{
#if defined(DREAM_NO_CRT)
    DFree(p);
#else
    ::operator delete[](p);
#endif
}

DAPI DVoid* DNewNothrowAllocAligned(DSizeT nSize, DSizeT nAlign) noexcept
{
#if defined(DREAM_NO_CRT)
    if (nAlign < sizeof(void*)) nAlign = sizeof(void*);
    return DMallocAligned(nSize ? nSize : 1, nAlign);
#else
    return ::operator new(nSize, std::align_val_t(nAlign), std::nothrow);
#endif
}

DAPI DVoid* DNewNothrowAllocArrayAligned(DSizeT nSize, DSizeT nAlign) noexcept
{
#if defined(DREAM_NO_CRT)
    if (nAlign < sizeof(void*)) nAlign = sizeof(void*);
    return DMallocAligned(nSize ? nSize : 1, nAlign);
#else
    return ::operator new[](nSize, std::align_val_t(nAlign), std::nothrow);
#endif
}

DAPI DVoid DNewNothrowFreeAligned(DVoid* p, DSizeT nAlign) noexcept
{
#if defined(DREAM_NO_CRT)
    (DVoid) nAlign;
    DFreeAligned(p);
#else
    ::operator delete(p, std::align_val_t(nAlign));
#endif
}

DAPI DVoid DNewNothrowFreeArrayAligned(DVoid* p, DSizeT nAlign) noexcept
{
#if defined(DREAM_NO_CRT)
    (DVoid) nAlign;
    DFreeAligned(p);
#else
    ::operator delete[](p, std::align_val_t(nAlign));
#endif
}
