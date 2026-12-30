//
//  DMemAlloc.h
//
//  Created by BTCWit Contributors on 06/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//
//  内存分配器抽象 + O(1) 哈希泄漏检测 + 对齐分配门面.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DAllocator.h"
#include "Base/DThread.h"

#if defined(NDEBUG)
#define DALLOC(nbytes) DMemAlloc::DAlloc_R(nbytes)
#define DREALLOC(addr, nbytes) DMemAlloc::DRealloc_R((addr), (nbytes))
#define DCALLOC(count, nbytes) DMemAlloc::DCalloc_R((count), (nbytes))
#define DFREE(p) DMemAlloc::DFree_R(p)
#define DALLOC_ALIGNED(nbytes, align) DMemAlloc::DAllocAligned_R((nbytes), (align))
#define DFREE_ALIGNED(p) DMemAlloc::DFreeAligned_R(p)
#define DNEW new
#define DDELETE delete
#else
#define DALLOC(nbytes) DMemAlloc::DAlloc((nbytes), __FILE__, __LINE__)
#define DREALLOC(addr, nbytes) DMemAlloc::DRealloc((addr), (nbytes), __FILE__, __LINE__)
#define DCALLOC(count, nbytes) DMemAlloc::DCalloc((count), (nbytes), __FILE__, __LINE__)
#define DFREE(p) DMemAlloc::DFree(p)
#define DALLOC_ALIGNED(nbytes, align) DMemAlloc::DAllocAligned((nbytes), (align), __FILE__, __LINE__)
#define DFREE_ALIGNED(p) DMemAlloc::DFreeAligned(p)
#define DNEW new (__FILE__, __LINE__)
#define DDELETE delete
#endif

// 固定 1024 桶侵入式指针哈希表 + 双向遍历链表 (使 DelWatchListItem 从 O(N) 降为 O(1))
#define D_WATCH_HASH_BUCKETS 1024

typedef struct tagDAllocItem
{
    DVoid* addr;      // 分配地址
    DInt64 length;    // 分配大小 (DInt64 — 支持单笔 > 2GB 分配)
    DChar* filename;  // 源代码文件名 (__FILE__ 静态字面量)
    DInt32 line;      // 行号
    struct tagDAllocItem* pPrev;      // 双向遍历链表前驱
    struct tagDAllocItem* pNext;      // 双向遍历链表后继
    struct tagDAllocItem* pHashNext;  // 指针哈希桶冲突链后继
} DAllocItem;

// 记录每一个分配器的总体信息
typedef struct tagAllocatorInfo
{
    DAllocator* pAllocator;     // 分配器对象
    DUInt32 uFlag;              // bit0 记录是否监视, 高位表示分配器类型
    DAtomInt64 nTotalAlloc;     // 该分配器当前已记录存活总字节数
    DAllocItem* sMemWatchList;  // 双向遍历链表表头
    DAllocItem* sMemWatchBuckets[D_WATCH_HASH_BUCKETS];  // 1024 桶指针哈希表
    DMutexLock mutexWatch;                               // 保护监视链表与哈希桶
} DAllocatorInfo;

// 不同业务场景，使用不同的 Allocator
enum DAllocator_Use
{
    DUSE_MAIN = 0,      // 主分配器, Windows 使用 DTYPE_OWNHEAP, UNIX 使用 DTYPE_MALLOC
    DUSE_FORWATCH = 1,  // 监视用分配器, Windows 使用 DTYPE_OWNHEAP, UNIX 使用 DTYPE_MALLOC
    DUSE_POOL = 2,      // 内存池分配器, 所有系统使用 DTYPE_POOL
    DUSE_MAX
};

#define D_FLAG_NEED_RECORD 0x1

enum DAllocator_Type
{
    DTYPE_MALLOC = 0x2,
    DTYPE_DEFHEAP = 0x4,
    DTYPE_OWNHEAP = 0x8,
    DTYPE_LOWHEAP = 0x10,
    DTYPE_DLPOOL = 0x20,
    DTYPE_POOL = 0x40,
};

static_assert((DTYPE_MALLOC | DTYPE_DEFHEAP | DTYPE_OWNHEAP | DTYPE_LOWHEAP | DTYPE_DLPOOL | DTYPE_POOL) ==
                  (DTYPE_MALLOC + DTYPE_DEFHEAP + DTYPE_OWNHEAP + DTYPE_LOWHEAP + DTYPE_DLPOOL + DTYPE_POOL),
              "DAllocator_Type 值必须互不重叠 (OR 等于 SUM)");
static_assert(((DTYPE_MALLOC | DTYPE_DEFHEAP | DTYPE_OWNHEAP | DTYPE_LOWHEAP | DTYPE_DLPOOL | DTYPE_POOL) &
               D_FLAG_NEED_RECORD) == 0,
              "DAllocator_Type 不得占用 D_FLAG_NEED_RECORD 位 (bit0)");

class DAPI DMemAlloc
{
public:
    static DVoid Init();
    static DVoid Uninit();
    static DVoid SetCurrentAllocator(DUInt32 uIndex);

public:
    static DVoid StartCheck(DUInt32 uIndex = 0);
    static DVoid EndCheck(DUInt32 uIndex = 0);
    static DVoid ResetCheck(DUInt32 uIndex = 0);
    static DVoid CheckLeak(DUInt32 uIndex = 0);
    static DInt64 GetLiveBytes(DUInt32 uIndex = 0);

private:
    static DVoid AddWatchListItem(DAllocatorInfo* pInfoItem, DVoid* addr, DSizeT nbytes, DCStr file, DInt32 line);
    static DVoid DelWatchListItem(DAllocatorInfo* pInfoItem, DVoid* addr);
    static DVoid PrtWatchListItem(DAllocatorInfo* pInfoItem);
    static DVoid ClrWatchListItem(DAllocatorInfo* pInfoItem);

public:
    // Debug Interface — 带 file/line 元数据
    static DVoid* DAlloc(DSizeT nbytes, DCStr file, DInt32 line);
    static DVoid* DRealloc(DVoid* addr, DSizeT nbytes, DCStr file, DInt32 line);
    static DVoid* DCalloc(DInt32 count, DSizeT nbytes, DCStr file, DInt32 line);
    static DVoid DFree(DVoid* p);
    static DVoid* DAllocAligned(DSizeT nbytes, DSizeT nAlign, DCStr file, DInt32 line);
    static DVoid DFreeAligned(DVoid* p);

    // Release Interface — 无 file/line 元数据
    static DVoid* DAlloc_R(DSizeT nbytes);
    static DVoid* DRealloc_R(DVoid* addr, DSizeT nbytes);
    static DVoid* DCalloc_R(DInt32 count, DSizeT nbytes);
    static DVoid DFree_R(DVoid* p);
    static DVoid* DAllocAligned_R(DSizeT nbytes, DSizeT nAlign);
    static DVoid DFreeAligned_R(DVoid* p);

    D_DISALLOW_ALL_DEFAULT(DMemAlloc)
};

// 全局便捷分配门面 (供 DNewNothrow / SIMD 对齐内存分配使用)
DAPI DVoid* DMalloc(DSizeT nSize) noexcept;
DAPI DVoid DFree(DVoid* p) noexcept;
DAPI DVoid* DMallocAligned(DSizeT nSize, DSizeT nAlign) noexcept;
DAPI DVoid DFreeAligned(DVoid* p) noexcept;

// Debug `DNEW` (`new (__FILE__, __LINE__)`) 非成员全局 operator new/delete 重载:
//   - Windows DREAM_NO_CRT: 全局 operator delete 已在 DCRTStubs.cpp 走 DFREE, 故此处走 DMemAlloc::DAlloc 完整记账;
//   - POSIX / 标准 CRT: 普通类 `DDELETE p` 走系统 `::operator delete(p)`, 此处配套走 `::operator new(size)`
//     确保 ASan alloc-dealloc-mismatch 零误报且不在 sMemWatchList 留下孤立节点 (自定义成员 operator new 的类如
//     DData / DArray 仍优先命中其类成员重载)。
//   - 若外部工程启用了 MFC / CRTDBG 宏则可定义 DREAM_DISABLE_DEBUG_NEW 避让。
#if !defined(DREAM_DISABLE_DEBUG_NEW) && !defined(_CRTDBG_MAP_ALLOC) && !defined(__AFX_H__)
inline void* operator new(decltype(sizeof(0)) size, const char* file, int line)
{
#if defined(BUILD_FOR_WINDOWS) && defined(DREAM_NO_CRT)
    return DMemAlloc::DAlloc(size ? (DSizeT)size : 1, file, (DInt32)line);
#else
    (void)file;
    (void)line;
    return ::operator new(size);
#endif
}

inline void* operator new[](decltype(sizeof(0)) size, const char* file, int line)
{
#if defined(BUILD_FOR_WINDOWS) && defined(DREAM_NO_CRT)
    return DMemAlloc::DAlloc(size ? (DSizeT)size : 1, file, (DInt32)line);
#else
    (void)file;
    (void)line;
    return ::operator new[](size);
#endif
}

inline void operator delete(void* p, const char*, int) noexcept
{
#if defined(BUILD_FOR_WINDOWS) && defined(DREAM_NO_CRT)
    DMemAlloc::DFree(p);
#else
    ::operator delete(p);
#endif
}

inline void operator delete[](void* p, const char*, int) noexcept
{
#if defined(BUILD_FOR_WINDOWS) && defined(DREAM_NO_CRT)
    DMemAlloc::DFree(p);
#else
    ::operator delete[](p);
#endif
}
#endif
