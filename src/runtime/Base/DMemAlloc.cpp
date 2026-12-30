//
//  DMemAlloc.cpp
//
//  Created by BTCWit Contributors on 06/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//

#include "DMemAlloc.h"
#include "Base/DLog.h"
#include "Base/DAllocator.h"
#include "Base/DStdLib.h"
#include "Base/DNew.h"
#include "Base/Allocator/DDefAllocator.h"
#include "Base/Allocator/DWinOwnerHeapAllocator.h"
#include "Base/Allocator/DPoolAllocator.h"

static const char* modname = "DMemAlloc";

DVoid DLogger_InitGlobals();
DVoid DLogger_FinalizeGlobals();
DVoid DThread_InitGlobals();
DVoid DThread_FinalizeGlobals();
#if !defined(BUILD_FOR_WINDOWS)
DVoid DTime_InitGlobals();
DVoid DTime_ClearTZCache();
#endif

#if defined(BUILD_FOR_WINDOWS) && defined(DREAM_NO_CRT)
extern "C" int __cdecl atexit(void(__cdecl* fn)(void));
#endif

struct _AllocatorTable
{
    DAllocatorInfo items[DUSE_MAX];
};
union _AllocatorTableStorage
{
    _AllocatorTable table;
    constexpr _AllocatorTableStorage() {}
    ~_AllocatorTableStorage() {}  // table 由 bootstrap 显式管理, 不参加普通 TU 全局析构排序.
};
static _AllocatorTableStorage s_allocatorTable;
DAllocatorInfo (&g_allocator)[DUSE_MAX] = s_allocatorTable.table.items;

// 原子状态机:
//   s_tableAlive     : 0=未构造 _AllocatorTable, 1=已构造 (仅在进程/DLL 终结时归零)
//   s_allocInitState : 0=未初始化, 1=正在初始化, 2=就绪 (支持多线程并发首次懒初始化及 Uninit->Init 重入)
static DAtomInt32 s_tableAlive = 0;
static DAtomInt32 s_allocInitState = 0;
static thread_local DBool s_inMemAllocInit = false;

#if defined(BUILD_FOR_WINDOWS)
alignas(DWinOwnerHeapAllocator) static char s_mainAllocStore[sizeof(DWinOwnerHeapAllocator)];
alignas(DWinOwnerHeapAllocator) static char s_watchAllocStore[sizeof(DWinOwnerHeapAllocator)];
#else
alignas(DDefAllocator) static char s_mainAllocStore[sizeof(DDefAllocator)];
alignas(DDefAllocator) static char s_watchAllocStore[sizeof(DDefAllocator)];
extern "C" int __cxa_atexit(void (*fn)(void*), void* arg, void* dso_handle);
extern "C" void* __dso_handle;
#endif
alignas(DPoolAllocator) static char s_poolAllocStore[sizeof(DPoolAllocator)];

#if defined(BUILD_FOR_WINDOWS) && defined(DREAM_NO_CRT)
static DVoid __cdecl FinalizeAllocatorTable()
{
    DMemAlloc::Uninit();
    DLogger_FinalizeGlobals();
    DThread_FinalizeGlobals();
    if (DAtomExchange32(&s_tableAlive, 0) == 1)
    {
        s_allocatorTable.table.~_AllocatorTable();
    }
}
#elif !defined(BUILD_FOR_WINDOWS)
#if defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
#define D_MEMALLOC_CTOR __attribute__((constructor(101)))
#define D_MEMALLOC_DTOR __attribute__((destructor(101)))
#else
#define D_MEMALLOC_CTOR __attribute__((constructor))
#define D_MEMALLOC_DTOR __attribute__((destructor))
#endif

static void FinalizeAllocatorTableUnix(void*)
{
    DMemAlloc::Uninit();
    // 若其它 TU 的静态析构晚于本回调执行, 保留零堆开销的静态 DDefAllocator 兜底,
    // 使晚到的 DFREE / DALLOC 仍能安全转发到系统 malloc/free 且不触发重新创建 DPoolAllocator。
    g_allocator[DUSE_MAIN].pAllocator = (DDefAllocator*)s_mainAllocStore;
    g_allocator[DUSE_FORWATCH].pAllocator = (DDefAllocator*)s_watchAllocStore;
    DAtomStoreRelease32(&s_allocInitState, 2);
}

D_MEMALLOC_CTOR static void BootstrapAllocatorTable()
{
    DMemAlloc::Init();
}

D_MEMALLOC_DTOR static void TeardownAllocatorTable()
{
    FinalizeAllocatorTableUnix(NULL);
}
#endif

static thread_local DUInt32 g_curAllocatorIndex = DUSE_MAIN;

static inline DUInt32 _WatchHash(DVoid* addr) noexcept
{
    DUIntPtr x = (DUIntPtr)addr;
    x = (x >> 4) ^ (x >> 14) ^ (x >> 24);
    return (DUInt32)(x & (D_WATCH_HASH_BUCKETS - 1));
}

static inline void InstallAllocator(DUInt32 idx, DAllocator* alloc, DUInt32 flag)
{
    g_allocator[idx].pAllocator = alloc;
    DAtomStore32((DAtomInt32*)&g_allocator[idx].uFlag, (DInt32)flag);
    DAtomStore64(&g_allocator[idx].nTotalAlloc, 0);
    g_allocator[idx].sMemWatchList = NULL;
    DStdLib::memset(g_allocator[idx].sMemWatchBuckets, 0, sizeof(g_allocator[idx].sMemWatchBuckets));
}

static inline void _EnsureMemAllocInitialized()
{
    if (D_UNLIKELY(DAtomLoadAcquire32(&s_allocInitState) != 2 && !s_inMemAllocInit))
    {
        DMemAlloc::Init();
    }
}

DVoid DMemAlloc::Init()
{
    if (DAtomLoadAcquire32(&s_allocInitState) == 2) return;
    if (s_inMemAllocInit) return;  // 本线程正在执行 Init 内部的子分配器构造

    for (;;)
    {
        DInt32 expected = 0;
        if (DAtomCmpXchg32(&s_allocInitState, &expected, 1)) break;
        if (expected == 2) return;
        DAtomSpinPause();
    }

    s_inMemAllocInit = true;

    if (DAtomLoadAcquire32(&s_tableAlive) == 0)
    {
        // 用默认初始化 (不加括号避免编译器对 1024 桶数组合成裸 ::memset), 显式走 DStdLib::memset 归零字段
        DNewAt(&s_allocatorTable.table) _AllocatorTable;
        for (DUInt32 i = 0; i < DUSE_MAX; ++i)
        {
            InstallAllocator(i, NULL, 0);
        }
        DAtomStoreRelease32(&s_tableAlive, 1);
#if defined(BUILD_FOR_WINDOWS) && defined(DREAM_NO_CRT)
        if (atexit(FinalizeAllocatorTable) != 0) DStdLib::exit(D_EXIT_FAILURE);
#elif !defined(BUILD_FOR_WINDOWS)
        __cxa_atexit(FinalizeAllocatorTableUnix, NULL, &__dso_handle);
#endif
    }

    DThread_InitGlobals();
    DLogger_InitGlobals();
#if !defined(BUILD_FOR_WINDOWS)
    DTime_InitGlobals();
#endif

    if (g_allocator[DUSE_MAIN].pAllocator != NULL && g_allocator[DUSE_POOL].pAllocator != NULL)
    {
        s_inMemAllocInit = false;
        DAtomStoreRelease32(&s_allocInitState, 2);
        return;
    }

#if defined(BUILD_FOR_WINDOWS)
    DWinOwnerHeapAllocator* pHeapAlloc = DNewAt(s_mainAllocStore) DWinOwnerHeapAllocator();
    if (pHeapAlloc != NULL) pHeapAlloc->Create(0, 0, 0);
    InstallAllocator(DUSE_MAIN, pHeapAlloc, DTYPE_OWNHEAP);

    DWinOwnerHeapAllocator* pHeapWatchAlloc = DNewAt(s_watchAllocStore) DWinOwnerHeapAllocator();
    if (pHeapWatchAlloc != NULL) pHeapWatchAlloc->Create(0, 4 * 1024, 0);
    InstallAllocator(DUSE_FORWATCH, pHeapWatchAlloc, DTYPE_OWNHEAP);
#else
    DDefAllocator* pHeapAlloc = DNewAt(s_mainAllocStore) DDefAllocator();
    InstallAllocator(DUSE_MAIN, pHeapAlloc, DTYPE_MALLOC);

    DDefAllocator* pHeapWatchAlloc = DNewAt(s_watchAllocStore) DDefAllocator();
    InstallAllocator(DUSE_FORWATCH, pHeapWatchAlloc, DTYPE_MALLOC);
#endif

    DPoolAllocator* pPoolAlloc = DNewAt(s_poolAllocStore) DPoolAllocator();
    if (pPoolAlloc != NULL && pHeapAlloc != NULL) pPoolAlloc->Create(pHeapAlloc);
    InstallAllocator(DUSE_POOL, pPoolAlloc, DTYPE_POOL);

    s_inMemAllocInit = false;
    DAtomStoreRelease32(&s_allocInitState, 2);
}

DVoid DMemAlloc::Uninit()
{
    if (DAtomLoadAcquire32(&s_tableAlive) == 0) return;

    DLogger::ShutdownAsync();
    DLogger::CloseLogFile();
#if !defined(BUILD_FOR_WINDOWS)
    DTime_ClearTZCache();
#endif
    DThread::ClearThreadData();

    for (DUInt32 i = 0; i < DUSE_MAX; i++)
    {
        EndCheck(i);
        ResetCheck(i);
    }

    DAllocator* pPool = g_allocator[DUSE_POOL].pAllocator;
    g_allocator[DUSE_POOL].pAllocator = NULL;
    if (pPool == (DAllocator*)s_poolAllocStore)
    {
        ((DPoolAllocator*)pPool)->~DPoolAllocator();
    }
    else
    {
        delete pPool;
    }
#if defined(BUILD_FOR_WINDOWS)
    DAllocator* pWatch = g_allocator[DUSE_FORWATCH].pAllocator;
    g_allocator[DUSE_FORWATCH].pAllocator = NULL;
    if (pWatch == (DAllocator*)s_watchAllocStore)
    {
        ((DWinOwnerHeapAllocator*)pWatch)->~DWinOwnerHeapAllocator();
    }
    else
    {
        delete pWatch;
    }
    DAllocator* pMain = g_allocator[DUSE_MAIN].pAllocator;
    g_allocator[DUSE_MAIN].pAllocator = NULL;
    if (pMain == (DAllocator*)s_mainAllocStore)
    {
        ((DWinOwnerHeapAllocator*)pMain)->~DWinOwnerHeapAllocator();
    }
    else
    {
        delete pMain;
    }
#else
    g_allocator[DUSE_FORWATCH].pAllocator = NULL;
    g_allocator[DUSE_MAIN].pAllocator = NULL;
#endif

    DAtomStoreRelease32(&s_allocInitState, 0);
}

DVoid DMemAlloc::SetCurrentAllocator(DUInt32 uIndex)
{
    if (uIndex >= DUSE_MAX) return;
    g_curAllocatorIndex = uIndex;
}

DVoid DMemAlloc::StartCheck(DUInt32 uIndex)
{
    if (uIndex >= DUSE_MAX) return;
    _EnsureMemAllocInitialized();
    DInt32 cur;
    do
    {
        cur = DAtomLoad32((DAtomInt32*)&g_allocator[uIndex].uFlag);
    } while (!DAtomCmpXchg32((DAtomInt32*)&g_allocator[uIndex].uFlag, &cur, cur | (DInt32)D_FLAG_NEED_RECORD));
}

DVoid DMemAlloc::EndCheck(DUInt32 uIndex)
{
    if (uIndex >= DUSE_MAX) return;
    if (DAtomLoadAcquire32(&s_tableAlive) == 0) return;
    DInt32 cur;
    do
    {
        cur = DAtomLoad32((DAtomInt32*)&g_allocator[uIndex].uFlag);
    } while (!DAtomCmpXchg32((DAtomInt32*)&g_allocator[uIndex].uFlag, &cur, cur & ~(DInt32)D_FLAG_NEED_RECORD));
}

DVoid DMemAlloc::ResetCheck(DUInt32 uIndex)
{
    if (uIndex >= DUSE_MAX) return;
    if (DAtomLoadAcquire32(&s_tableAlive) == 0) return;
    ClrWatchListItem(&g_allocator[uIndex]);
}

DVoid DMemAlloc::CheckLeak(DUInt32 uIndex)
{
    if (uIndex >= DUSE_MAX) return;
    if (DAtomLoadAcquire32(&s_tableAlive) == 0) return;
    if (DAtomLoad64(&g_allocator[uIndex].nTotalAlloc) == 0)
    {
        DLogInfo(modname, "No Memory Leaks!\n");
        return;
    }

    PrtWatchListItem(&g_allocator[uIndex]);
}

DInt64 DMemAlloc::GetLiveBytes(DUInt32 uIndex)
{
    if (uIndex >= DUSE_MAX) return 0;
    if (DAtomLoadAcquire32(&s_tableAlive) == 0) return 0;
    return DAtomLoad64(&g_allocator[uIndex].nTotalAlloc);
}

DVoid* DMemAlloc::DAlloc(DSizeT nbytes, DCStr file, DInt32 line)
{
    const DSizeT reqBytes = (nbytes == 0) ? 1 : nbytes;

    _EnsureMemAllocInitialized();
    DAllocator* pAlloc = g_allocator[g_curAllocatorIndex].pAllocator;
    if (pAlloc == NULL) return NULL;

    DVoid* ptr = pAlloc->Alloc(reqBytes);
    if (ptr == NULL)
    {
        static thread_local DBool s_inAllocFailLog = false;
        if (!s_inAllocFailLog)
        {
            s_inAllocFailLog = true;
            DLogError("DMemAlloc", "alloc %llu bytes failed at %s:%d", (unsigned long long)reqBytes, file ? file : "",
                      line);
            s_inAllocFailLog = false;
        }
        return NULL;
    }

    if (DAtomLoadRelaxed32((const DAtomInt32*)&g_allocator[g_curAllocatorIndex].uFlag) & D_FLAG_NEED_RECORD)
    {
        AddWatchListItem(&g_allocator[g_curAllocatorIndex], ptr, reqBytes, file, line);
    }
    return ptr;
}

DVoid* DMemAlloc::DRealloc(DVoid* addr, DSizeT nbytes, DCStr file, DInt32 line)
{
    if (addr == NULL)
    {
        return DAlloc(nbytes, file, line);
    }
    // realloc(p, 0) (p != NULL) 语义统一: 释放 addr (并同步摘除 watch 节点消除假泄漏与重址冲突) 并返回 NULL.
    if (nbytes == 0)
    {
        DFree(addr);
        return NULL;
    }

    _EnsureMemAllocInitialized();
    DAllocator* pAlloc = g_allocator[g_curAllocatorIndex].pAllocator;
    if (pAlloc == NULL) return NULL;

    DVoid* ptr = pAlloc->ReAlloc(addr, nbytes);
    if (ptr == NULL)
    {
        static thread_local DBool s_inReallocFailLog = false;
        if (!s_inReallocFailLog)
        {
            s_inReallocFailLog = true;
            DLogError("DMemAlloc", "realloc %llu bytes failed at %s:%d", (unsigned long long)nbytes, file ? file : "",
                      line);
            s_inReallocFailLog = false;
        }
        return NULL;
    }

    if (DAtomLoadRelaxed32((const DAtomInt32*)&g_allocator[g_curAllocatorIndex].uFlag) & D_FLAG_NEED_RECORD)
    {
        DelWatchListItem(&g_allocator[g_curAllocatorIndex], addr);
        AddWatchListItem(&g_allocator[g_curAllocatorIndex], ptr, nbytes, file, line);
    }

    return ptr;
}

DVoid* DMemAlloc::DCalloc(DInt32 count, DSizeT nbytes, DCStr file, DInt32 line)
{
    if (count <= 0 || nbytes == 0) return NULL;
    if ((DSizeT)count > (~(DSizeT)0) / nbytes) return NULL;

    _EnsureMemAllocInitialized();
    DAllocator* pAlloc = g_allocator[g_curAllocatorIndex].pAllocator;
    if (pAlloc == NULL) return NULL;

    DVoidPtr ptr = pAlloc->CAlloc(count, nbytes);
    if (ptr == NULL) return NULL;

    if (DAtomLoadRelaxed32((const DAtomInt32*)&g_allocator[g_curAllocatorIndex].uFlag) & D_FLAG_NEED_RECORD)
    {
        AddWatchListItem(&g_allocator[g_curAllocatorIndex], ptr, (DSizeT)count * nbytes, file, line);
    }

    return ptr;
}

DVoid DMemAlloc::DFree(DVoid* p)
{
    if (p == NULL) return;
    if (g_allocator[g_curAllocatorIndex].pAllocator == NULL) return;

    if (DAtomLoadRelaxed32((const DAtomInt32*)&g_allocator[g_curAllocatorIndex].uFlag) & D_FLAG_NEED_RECORD)
    {
        DelWatchListItem(&g_allocator[g_curAllocatorIndex], p);
    }

    g_allocator[g_curAllocatorIndex].pAllocator->Free(p);
}

DVoid* DMemAlloc::DAllocAligned(DSizeT nbytes, DSizeT nAlign, DCStr file, DInt32 line)
{
    const DSizeT reqBytes = (nbytes == 0) ? 1 : nbytes;

    _EnsureMemAllocInitialized();
    DAllocator* pAlloc = g_allocator[g_curAllocatorIndex].pAllocator;
    if (pAlloc == NULL) return NULL;

    DVoid* ptr = pAlloc->AllocAligned(reqBytes, nAlign);
    if (ptr == NULL)
    {
        static thread_local DBool s_inAlignedFailLog = false;
        if (!s_inAlignedFailLog)
        {
            s_inAlignedFailLog = true;
            DLogError("DMemAlloc", "alloc_aligned %llu bytes (align %llu) failed at %s:%d",
                      (unsigned long long)reqBytes, (unsigned long long)nAlign, file ? file : "", line);
            s_inAlignedFailLog = false;
        }
        return NULL;
    }

    if (DAtomLoadRelaxed32((const DAtomInt32*)&g_allocator[g_curAllocatorIndex].uFlag) & D_FLAG_NEED_RECORD)
    {
        AddWatchListItem(&g_allocator[g_curAllocatorIndex], ptr, reqBytes, file, line);
    }
    return ptr;
}

DVoid DMemAlloc::DFreeAligned(DVoid* p)
{
    if (p == NULL) return;
    if (g_allocator[g_curAllocatorIndex].pAllocator == NULL) return;

    if (DAtomLoadRelaxed32((const DAtomInt32*)&g_allocator[g_curAllocatorIndex].uFlag) & D_FLAG_NEED_RECORD)
    {
        DelWatchListItem(&g_allocator[g_curAllocatorIndex], p);
    }

    g_allocator[g_curAllocatorIndex].pAllocator->FreeAligned(p);
}

DVoid* DMemAlloc::DAlloc_R(DSizeT nbytes)
{
    const DSizeT reqBytes = (nbytes == 0) ? 1 : nbytes;
    _EnsureMemAllocInitialized();
    DAllocator* pAlloc = g_allocator[g_curAllocatorIndex].pAllocator;
    if (pAlloc == NULL) return NULL;
    return pAlloc->Alloc(reqBytes);
}

DVoid* DMemAlloc::DRealloc_R(DVoid* addr, DSizeT nbytes)
{
    if (addr == NULL)
    {
        return DAlloc_R(nbytes);
    }
    if (nbytes == 0)
    {
        DFree_R(addr);
        return NULL;
    }
    _EnsureMemAllocInitialized();
    DAllocator* pAlloc = g_allocator[g_curAllocatorIndex].pAllocator;
    if (pAlloc == NULL) return NULL;
    return pAlloc->ReAlloc(addr, nbytes);
}

DVoid* DMemAlloc::DCalloc_R(DInt32 count, DSizeT nbytes)
{
    if (count <= 0 || nbytes == 0) return NULL;
    if ((DSizeT)count > (~(DSizeT)0) / nbytes) return NULL;

    _EnsureMemAllocInitialized();
    DAllocator* pAlloc = g_allocator[g_curAllocatorIndex].pAllocator;
    if (pAlloc == NULL) return NULL;
    return pAlloc->CAlloc(count, nbytes);
}

DVoid DMemAlloc::DFree_R(DVoid* p)
{
    if (p == NULL) return;
    if (g_allocator[g_curAllocatorIndex].pAllocator == NULL) return;
    g_allocator[g_curAllocatorIndex].pAllocator->Free(p);
}

DVoid* DMemAlloc::DAllocAligned_R(DSizeT nbytes, DSizeT nAlign)
{
    const DSizeT reqBytes = (nbytes == 0) ? 1 : nbytes;
    _EnsureMemAllocInitialized();
    DAllocator* pAlloc = g_allocator[g_curAllocatorIndex].pAllocator;
    if (pAlloc == NULL) return NULL;
    return pAlloc->AllocAligned(reqBytes, nAlign);
}

DVoid DMemAlloc::DFreeAligned_R(DVoid* p)
{
    if (p == NULL) return;
    if (g_allocator[g_curAllocatorIndex].pAllocator == NULL) return;
    g_allocator[g_curAllocatorIndex].pAllocator->FreeAligned(p);
}

DAPI DVoid* DMalloc(DSizeT nSize) noexcept
{
    return DALLOC(nSize ? nSize : 1);
}

DAPI DVoid DFree(DVoid* p) noexcept
{
    DFREE(p);
}

DAPI DVoid* DMallocAligned(DSizeT nSize, DSizeT nAlign) noexcept
{
    return DALLOC_ALIGNED(nSize ? nSize : 1, nAlign);
}

DAPI DVoid DFreeAligned(DVoid* p) noexcept
{
    DFREE_ALIGNED(p);
}

static thread_local DBool s_inWatchPrt = false;

DVoid DMemAlloc::AddWatchListItem(DAllocatorInfo* pInfoItem, DVoid* addr, DSizeT nbytes, DCStr file, DInt32 line)
{
    if (s_inWatchPrt) return;
    DAllocator* pWatchAlloc = g_allocator[DUSE_FORWATCH].pAllocator;
    if (pWatchAlloc == NULL) return;
    DAllocItem* pNew = (DAllocItem*)pWatchAlloc->Alloc(sizeof(DAllocItem));
    if (pNew == NULL) return;

    pNew->addr = addr;
    pNew->length = (DInt64)nbytes;
    pNew->filename = (DChar*)((file != NULL) ? file : "");
    pNew->line = line;

    const DUInt32 bucket = _WatchHash(addr);

    pInfoItem->mutexWatch.Lock();
    pNew->pPrev = NULL;
    pNew->pNext = pInfoItem->sMemWatchList;
    if (pInfoItem->sMemWatchList != NULL)
    {
        pInfoItem->sMemWatchList->pPrev = pNew;
    }
    pInfoItem->sMemWatchList = pNew;

    pNew->pHashNext = pInfoItem->sMemWatchBuckets[bucket];
    pInfoItem->sMemWatchBuckets[bucket] = pNew;

    DAtomAdd64(&pInfoItem->nTotalAlloc, pNew->length);
    pInfoItem->mutexWatch.Unlock();
}

DVoid DMemAlloc::DelWatchListItem(DAllocatorInfo* pInfoItem, DVoid* addr)
{
    if (s_inWatchPrt || addr == NULL) return;
    DAllocator* pWatchAlloc = g_allocator[DUSE_FORWATCH].pAllocator;
    if (pWatchAlloc == NULL) return;

    const DUInt32 bucket = _WatchHash(addr);

    pInfoItem->mutexWatch.Lock();
    DAllocItem* pHashPrev = NULL;
    DAllocItem* pItem = pInfoItem->sMemWatchBuckets[bucket];
    while (pItem != NULL && pItem->addr != addr)
    {
        pHashPrev = pItem;
        pItem = pItem->pHashNext;
    }
    if (pItem != NULL)
    {
        // 1) O(1) 从哈希桶摘链
        if (pHashPrev == NULL)
            pInfoItem->sMemWatchBuckets[bucket] = pItem->pHashNext;
        else
            pHashPrev->pHashNext = pItem->pHashNext;

        // 2) O(1) 从双向遍历链表摘链
        if (pItem->pPrev != NULL)
            pItem->pPrev->pNext = pItem->pNext;
        else
            pInfoItem->sMemWatchList = pItem->pNext;
        if (pItem->pNext != NULL) pItem->pNext->pPrev = pItem->pPrev;

        DAtomAdd64(&pInfoItem->nTotalAlloc, -pItem->length);
    }
    pInfoItem->mutexWatch.Unlock();

    if (pItem != NULL) pWatchAlloc->Free(pItem);
}

DVoid DMemAlloc::PrtWatchListItem(DAllocatorInfo* pInfoItem)
{
    // 消除 ABBA 锁序反转 (DLogger 锁 -> mutexWatch vs mutexWatch -> DLogger 锁):
    // 先在 mutexWatch 锁内将泄漏快照拷入栈缓冲或 FORWATCH 临时数组, 完全释放 mutexWatch 后再打日志!
    s_inWatchPrt = true;

    struct _LeakSnapEntry
    {
        DVoid* addr;
        DInt64 length;
        DCStr filename;
        DInt32 line;
    };

    _LeakSnapEntry stackSnap[64];
    _LeakSnapEntry* pSnap = stackSnap;
    DAllocator* pWatchAlloc = g_allocator[DUSE_FORWATCH].pAllocator;
    DSizeT snapCount = 0;
    DSizeT totalCount = 0;
    DInt64 totalBytes = 0;
    DBool usedHeap = false;

    pInfoItem->mutexWatch.Lock();
    totalBytes = DAtomLoad64(&pInfoItem->nTotalAlloc);
    for (DAllocItem* p = pInfoItem->sMemWatchList; p != NULL; p = p->pNext)
    {
        totalCount++;
    }
    if (totalCount > D_DIM_OF(stackSnap) && pWatchAlloc != NULL &&
        totalCount <= ((~(DSizeT)0) / sizeof(_LeakSnapEntry)))
    {
        _LeakSnapEntry* pHeap = (_LeakSnapEntry*)pWatchAlloc->Alloc(totalCount * sizeof(_LeakSnapEntry));
        if (pHeap != NULL)
        {
            pSnap = pHeap;
            usedHeap = true;
        }
    }
    const DSizeT cap = usedHeap ? totalCount : D_DIM_OF(stackSnap);
    for (DAllocItem* p = pInfoItem->sMemWatchList; p != NULL && snapCount < cap; p = p->pNext)
    {
        pSnap[snapCount].addr = p->addr;
        pSnap[snapCount].length = p->length;
        pSnap[snapCount].filename = p->filename ? p->filename : "";
        pSnap[snapCount].line = p->line;
        snapCount++;
    }
    pInfoItem->mutexWatch.Unlock();

    for (DSizeT i = 0; i < snapCount; i++)
    {
        DLogInfo(modname, "%s(%d) %lld Bytes(%p)\n", pSnap[i].filename, pSnap[i].line, (long long)pSnap[i].length,
                 pSnap[i].addr);
    }
    if (totalCount > snapCount)
    {
        DLogInfo(modname, "... (%llu more leak entries omitted)\n", (unsigned long long)(totalCount - snapCount));
    }
    DLogInfo(modname, "%lld Bytes Leaks!\n", (long long)totalBytes);

    if (usedHeap && pWatchAlloc != NULL)
    {
        pWatchAlloc->Free(pSnap);
    }
    s_inWatchPrt = false;
}

DVoid DMemAlloc::ClrWatchListItem(DAllocatorInfo* pInfoItem)
{
    DAllocator* pWatchAlloc = g_allocator[DUSE_FORWATCH].pAllocator;
    pInfoItem->mutexWatch.Lock();
    DAllocItem* pElem = pInfoItem->sMemWatchList;
    pInfoItem->sMemWatchList = NULL;
    DStdLib::memset(pInfoItem->sMemWatchBuckets, 0, sizeof(pInfoItem->sMemWatchBuckets));
    DAtomExchange64(&pInfoItem->nTotalAlloc, 0);
    pInfoItem->mutexWatch.Unlock();

    if (pWatchAlloc == NULL) return;
    while (pElem != NULL)
    {
        DAllocItem* pElemNext = pElem->pNext;
        pWatchAlloc->Free(pElem);
        pElem = pElemNext;
    }
}
