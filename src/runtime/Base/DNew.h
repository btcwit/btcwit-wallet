//
//  DNew.h
//
//  Created by BTCWit Contributors on 06/2026 for Dream.
//  Copyright 2026. All rights reserved.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

// Dream 自己的 placement new 与 nothrow new — 零系统头 include, 替代 <new>.
//
// 背景: placement new 的函数体本来就是 no-op (原样返回指针); 真正的工作 —
// 在该地址跑构造函数 / 装 vtable — 是编译器对 new 表达式的语义, 与 <new>
// 头无关. 我们只需给编译器一个签名合法的 operator new 入口.
//
// 为何不能直接自定义标准版: [new.delete.placement] 保留了 `(size_t, void*)`
// 这一精确签名, 用户重定义是 UB / 与 <new> 同现时 LNK2005 (踩过). 但**带额外
// 参数的自定义 placement 形式是标准明确允许的** ([expr.new]) — 加一个空 tag
// 参数把签名区分开, 即与 <new> 共存零冲突.
//
// 关键修复:
//   1. DNewAt 必须带全局作用域前缀 `::new`, 否则对重载了类成员 `operator new`
//      的类型 (如 DData / DArray / DPBInfo / DMathExpr) 会因名字查找遮蔽而编译失败.
//   2. placement / nothrow operator new 必须标 `noexcept`: C++ 标准规定唯有
//      noexcept 的 operator new 在返回 nullptr 时编译器才会生成判空分支跳过构造
//      函数调用; 非 noexcept 版本在无异常模式 (/EHs-c-) 下返回 NULL 会直接以
//      this=NULL 调构造函数导致空指针崩溃.
//
// 用法:
//   #include "Base/DNew.h"
//   DNewAt(buf) DStringA();                // 原地 placement 构造
//   Foo* p = ::new (DNewNothrow) Foo();    // 普通类型: OOM 安全返回 nullptr, 不跑构造
//   DData* d = new (DNewNothrow) DData();  // 重载了类成员 operator new/delete 的类型 (DData/DArray/DPBInfo/DMathExpr)
//                                          // 必须省略前导 :: 以命中类成员 DNewNothrow 重载, 避免 ASan alloc-dealloc-mismatch.

DAPI DVoid* DMalloc(DSizeT nSize) noexcept;
DAPI DVoid DFree(DVoid* p) noexcept;
DAPI DVoid* DNewNothrowAlloc(DSizeT nSize) noexcept;
DAPI DVoid* DNewNothrowAllocArray(DSizeT nSize) noexcept;
DAPI DVoid DNewNothrowFree(DVoid* p) noexcept;
DAPI DVoid DNewNothrowFreeArray(DVoid* p) noexcept;
DAPI DVoid* DNewNothrowAllocAligned(DSizeT nSize, DSizeT nAlign) noexcept;
DAPI DVoid* DNewNothrowAllocArrayAligned(DSizeT nSize, DSizeT nAlign) noexcept;
DAPI DVoid DNewNothrowFreeAligned(DVoid* p, DSizeT nAlign) noexcept;
DAPI DVoid DNewNothrowFreeArrayAligned(DVoid* p, DSizeT nAlign) noexcept;

namespace std
{
enum class align_val_t : decltype(sizeof(0));
}

struct DPlacementTag
{
};

struct DNewNothrowTag
{
};

constexpr DNewNothrowTag DNewNothrow = {};

inline void* operator new(decltype(sizeof(0)), DPlacementTag, void* p) noexcept
{
    return p;
}

inline void* operator new[](decltype(sizeof(0)), DPlacementTag, void* p) noexcept
{
    return p;
}

inline void operator delete(void*, DPlacementTag, void*) noexcept
{
}

inline void operator delete[](void*, DPlacementTag, void*) noexcept {}

inline void* operator new(decltype(sizeof(0)) size, const DNewNothrowTag&) noexcept
{
    return DNewNothrowAlloc((DSizeT)size);
}

inline void* operator new[](decltype(sizeof(0)) size, const DNewNothrowTag&) noexcept
{
    return DNewNothrowAllocArray((DSizeT)size);
}

inline void operator delete(void* p, const DNewNothrowTag&) noexcept
{
    DNewNothrowFree(p);
}

inline void operator delete[](void* p, const DNewNothrowTag&) noexcept
{
    DNewNothrowFreeArray(p);
}

inline void* operator new(decltype(sizeof(0)) size, std::align_val_t al, const DNewNothrowTag&) noexcept
{
    return DNewNothrowAllocAligned((DSizeT)size, (DSizeT)al);
}

inline void* operator new[](decltype(sizeof(0)) size, std::align_val_t al, const DNewNothrowTag&) noexcept
{
    return DNewNothrowAllocArrayAligned((DSizeT)size, (DSizeT)al);
}

inline void operator delete(void* p, std::align_val_t al, const DNewNothrowTag&) noexcept
{
    DNewNothrowFreeAligned(p, (DSizeT)al);
}

inline void operator delete[](void* p, std::align_val_t al, const DNewNothrowTag&) noexcept
{
    DNewNothrowFreeArrayAligned(p, (DSizeT)al);
}

template <typename T>
inline void DDeleteNothrow(T* p) noexcept
{
    delete p;
}

#define DNewAt(p) ::new (DPlacementTag{}, (void*)(p))
#define DNewNothrowExpr ::new (DNewNothrow)
