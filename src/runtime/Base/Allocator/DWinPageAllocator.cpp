//
//  DWinPageAllocator.cpp
//
//  Copyright. All rights reserved.
//

#include "DWinPageAllocator.h"

#if defined(BUILD_FOR_WINDOWS)

#include "Base/DAPI_Native.h"
#include "Base/DStdLib.h"

static inline DBool _IsPageProtectWritable(DWORD prot) noexcept
{
    const DWORD base = prot & 0xFFu;
    return (base == PAGE_READWRITE || base == PAGE_WRITECOPY || base == PAGE_EXECUTE_READWRITE ||
            base == PAGE_EXECUTE_WRITECOPY);
}

static inline DBool _IsPageProtectReadable(DWORD prot) noexcept
{
    const DWORD base = prot & 0xFFu;
    return (base != 0 && base != PAGE_NOACCESS) && ((prot & PAGE_GUARD) == 0);
}

DVoid* DWinPageAllocator::Alloc(DSizeT nbytes)
{
    if (nbytes == 0) nbytes = 1;
    if (!DAllocSizeSane(nbytes)) return nullptr;
    return DWinAPI_VirtualAlloc(nullptr, nbytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
}

DVoid* DWinPageAllocator::ReAlloc(DVoid* addr, DSizeT nbytes)
{
    if (addr == nullptr)
    {
        return DWinPageAllocator::Alloc(nbytes);
    }
    if (nbytes == 0)
    {
        DWinPageAllocator::Free(addr);
        return nullptr;
    }
    if (!DAllocSizeSane(nbytes)) return nullptr;

    // 先校验 addr 确为已提交虚拟区域基址并提取页面保护标志 (如 PAGE_READONLY / PAGE_EXECUTE_READWRITE),
    // 避免非法 addr 触发无谓的 VirtualAlloc+VirtualFree 内核往返, 并完整继承原块保护属性!
    MEMORY_BASIC_INFORMATION mbi = {};
    if (DWinAPI_VirtualQuery(addr, &mbi, DSizeOf(mbi)) == 0 || mbi.AllocationBase != addr || mbi.State != MEM_COMMIT)
    {
        return nullptr;
    }

    const DWORD targetProtect =
        (mbi.Protect != 0) ? mbi.Protect : ((mbi.AllocationProtect != 0) ? mbi.AllocationProtect : PAGE_READWRITE);
    const DBool directlyWritable = _IsPageProtectWritable(targetProtect) && ((targetProtect & PAGE_GUARD) == 0);
    const DWORD allocProtect = directlyWritable ? targetProtect : PAGE_READWRITE;

    // 统计同一 AllocationBase 下连续已提交总字节数 (防部分页曾做 VirtualProtect 拆分子区导致截断)
    DSizeT oldCommitted = (DSizeT)mbi.RegionSize;
    DBool allReadable = _IsPageProtectReadable(mbi.Protect);
    while (oldCommitted < nbytes)
    {
        MEMORY_BASIC_INFORMATION nextMbi = {};
        const DByte* nextAddr = (const DByte*)addr + oldCommitted;
        if (DWinAPI_VirtualQuery(nextAddr, &nextMbi, DSizeOf(nextMbi)) == 0 || nextMbi.AllocationBase != addr ||
            nextMbi.State != MEM_COMMIT)
        {
            break;
        }
        if (!_IsPageProtectReadable(nextMbi.Protect))
        {
            allReadable = false;
            break;
        }
        oldCommitted += (DSizeT)nextMbi.RegionSize;
    }

    DVoid* pTemp = DWinAPI_VirtualAlloc(nullptr, nbytes, MEM_RESERVE | MEM_COMMIT, allocProtect);
    if (pTemp == nullptr) return nullptr;

    if (allReadable)
    {
        const DSizeT copyLen = (oldCommitted < nbytes) ? oldCommitted : nbytes;
        DMemCopy(pTemp, nbytes, addr, copyLen);
    }

    if (!directlyWritable)
    {
        DWORD oldProt = 0;
        if (!DWinAPI_VirtualProtect(pTemp, nbytes, targetProtect, &oldProt))
        {
            DWinPageAllocator::Free(pTemp);
            return nullptr;
        }
    }

    DWinPageAllocator::Free(addr);
    return pTemp;
}

DVoid* DWinPageAllocator::CAlloc(DInt32 count, DSizeT nbytes)
{
    if (count <= 0 || nbytes == 0) return nullptr;
    if ((DSizeT)count > (~(DSizeT)0) / nbytes) return nullptr;
    const DSizeT total = (DSizeT)count * nbytes;
    if (!DAllocSizeSane(total)) return nullptr;

    // VirtualAlloc(MEM_RESERVE | MEM_COMMIT) 由 Windows 内核契约保证返回全零页,
    // 移除冗余 DMemZero 避免大块分配时立即触发全量软缺页风暴与物理内存占用。
    return DWinAPI_VirtualAlloc(nullptr, total, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
}

DVoid DWinPageAllocator::Free(DVoid* addr)
{
    if (addr == NULL) return;
    DWinAPI_VirtualFree(addr, 0, MEM_RELEASE);
}

DVoid* DWinPageAllocator::AllocEx(DSizeT nbytes)
{
    if (nbytes == 0) nbytes = 1;
    if (!DAllocSizeSane(nbytes)) return nullptr;
    return DWinAPI_VirtualAlloc(nullptr, nbytes, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
}

#endif  // BUILD_FOR_WINDOWS
