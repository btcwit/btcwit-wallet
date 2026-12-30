//
//  DVector.h
//
//  Created by BTCWit Contributors on 21/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//
//  数组/向量类家族:
//    DVector<T>     — 模板 ptr+length 包装. 不拥有数据, 只是 (start, len) 视图.
//    DIntArray      — 32-bit 整数动态数组. 支持 Sort / Reverse / BinarySearch.
//    DPtrArray      — void* 指针动态数组. 不管 element 的所有权.
//    DValArray      — 任意 element 大小的动态数组. 内部按 byte storage 管理.
//    DStrPairArray  — (key, val) 字符串对数组. 给 HTTP header / config 用.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DAtomic.h"
#include "Base/DStdLib.h"

// ----------------------------------------------------------------------------
// DVector<T> — 模板化 (ptr, length) 视图. 不拥有 buffer.
//
// 作用: 类似 std::span — 把现有数组段当成一个 array 看. 拷贝/赋值 O(1)
//   (只复制指针 + 长度). 没所有权语义.
// 例:
//   int arr[10];
//   DVector<int> v(arr, 10);
//   DVector<int> mid = v.SubVector(2, 6);   // 4 元素子段
//   for (int i=0; i<mid.length(); ++i) DPrintf("%d\n", mid[i]);
// ----------------------------------------------------------------------------
template <typename T>
class DVector
{
public:
    // 空视图.
    DVector() : m_pStart(nullptr), m_nLength(0) {}

    // 包装现有 buffer.
    DVector(T* data, DInt32 len)
        : m_pStart((len > 0 && data != nullptr) ? data : (len == 0 ? data : nullptr)),
          m_nLength((len > 0 && data != nullptr) ? len : 0)
    {
        DAssert(len == 0 || (len > 0 && data != nullptr));
    }

    // 子视图 [from, to). 允许空区间 from == to; 不拷数据, 只调整 (start, length).
    DVector<T> SubVector(DInt32 from, DInt32 to) const
    {
        DAssert(0 <= from && from <= to && to <= m_nLength);
        if (from < 0 || from > to || to > m_nLength) return DVector<T>();
        if (from == to) return DVector<T>(m_pStart != nullptr ? (m_pStart + from) : nullptr, 0);
        return DVector<T>(m_pStart + from, to - from);
    }

    DInt32 length() const
    {
        return m_nLength;
    }
    DBool is_empty() const
    {
        return m_nLength == 0;
    }
    T* start() const
    {
        return m_pStart;
    }
    // 越界 DAssert.
    T& operator[](DInt32 index) const
    {
        DAssert(0 <= index && index < m_nLength);
        return m_pStart[index];
    }
    T& first() const
    {
        DAssert(!is_empty());
        return m_pStart[0];
    }
    T& last() const
    {
        DAssert(!is_empty());
        return m_pStart[m_nLength - 1];
    }

    // 视图截短 (只调 length, 不释放 element).
    DVoid pop_back()
    {
        DAssert(!is_empty());
        if (m_nLength > 0) --m_nLength;
    }

private:
    // 一个指针和一个length的数组
    T* m_pStart;
    DInt32 m_nLength;
};

class DStringA;

// ----------------------------------------------------------------------------
// DIntArray — 32-bit int 动态数组.
//
// 作用: 给"一组 ID / index / 整数键"用. 比模板 std::vector 简单.
// 注 (2026-09 Base review §1.10): 拷贝是**深拷贝**, 不是 refcount 共享.
// 实现:
//   - 内部 m_pInt 指向 int 数组, m_nCount / m_nAllocated 维护逻辑长度与容量.
//   - Add 摊销 O(1), 满了 Realloc 2x.
//   - Sort 是 Introsort (median-of-three quicksort + 堆排序深度兜底 + 小段 insertion sort).
//   - BinarySearch 要求 ascending sorted, 严格 O(log n).
// ----------------------------------------------------------------------------
//4+4+4=12 (32 bit)
//8+4+4=16 (64 bit)
class DAPI DIntArray
{
public:
    explicit DIntArray();
    DIntArray(const DIntArray& src);
    DIntArray(DIntArray&& other) noexcept;
    // 深拷贝赋值。没有它时编译器合成的 operator= 会浅拷 m_pInt，导致两个对象
    // 析构时 double-free (审计发现)。
    DIntArray& operator=(const DIntArray& src);
    DIntArray& operator=(DIntArray&& other) noexcept;
    ~DIntArray();

    // O(1) 交换内部缓冲区, 无分配.
    DVoid Swap(DIntArray& other) noexcept;

    // 预分配 iPreallocSize 个 int 槽位 (后续 Add 不 realloc).
    DBool Create(DInt32 iPreallocSize);
    // 清空 (count=0, 不 free).
    DVoid Empty();
    // 强制 size = iSize. 增 zero-fill, 减仅改 count.
    DVoid Resize(DUInt32 iSize);
    DBool IsEmpty() const;
    // 线性查找, 返第一次出现 index. -1 没找到.
    DInt32 Find(DInt32 iValue) const;
    // 尾部追加. 满时 Realloc 2x.
    DBool Add(DInt32 iValue);
    // 写指定位置 (越界 false).
    DBool SetAt(DInt32 iIndex, DInt32 iValue);
    // 中间插入 (后面 element 后移 1).
    DBool InsertAt(DInt32 iIndex, DInt32 iValue);
    // 从 iIndex 开始删 iCount 个.
    DBool Remove(DInt32 iIndex, DUInt32 iCount = 1);
    // 交换两个 index.
    DBool Swap(DInt32 i, DInt32 j);
    DUInt32 GetSize() const;
    DUInt32 GetCount() const
    {
        return m_nCount;
    }
    // raw 数组指针 (修改不触发 COW, 慎用).
    DInt32* GetData();
    const DInt32* GetData() const;

    // O(n log n) worst-case in-place Introsort (median-of-three Hoare quicksort +
    // 2*log2(n) 堆排序深度兜底 + ≤16 元素 insertion sort). Default ascending; bAscending=false → 倒序. Stable: NO.
    DVoid Sort(DBool bAscending = true);

    // Reverse element order in-place, O(n).
    DVoid Reverse();

    // Binary search 假定 array 已 sorted (ascending). 返回 value 第一次出现
    // 的 index, 或 -1 如不存在. 严格 O(log n) lower-bound.
    //   ⚠️ 若 array 不是 ascending 排序的, 行为未定义.
    DInt32 BinarySearch(DInt32 iValue) const;

    // Fisher-Yates shuffle, O(n). 用 caller 传 seed 做 deterministic
    // (test 用); 生产可传 (DUInt32)::time(NULL) 之类.
    DVoid Shuffle(DUInt32 seed);

    DInt32 GetAt(DInt32 iIndex) const;
    DInt32 operator[](DUInt32 nIndex) const;

public:
    static DIntArray* Combine2(DIntArray* pArr1, DIntArray* pArr2, DBool bRelease = false);
    static DIntArray* Combine3(DIntArray* pArr1, DIntArray* pArr2, DIntArray* pArr3, DBool bRelease = false);
    static DIntArray* Combine4(DIntArray* pArr1, DIntArray* pArr2, DIntArray* pArr3, DIntArray* pArr4,
                               DBool bRelease = false);

    DVoid Dump() const;
    DStringA GetDumpString() const;

protected:
    DInt32* m_pInt;        // 指向分配的数组指针
    DUInt32 m_nCount;      // 当前使用了多少个
    DUInt32 m_nAllocated;  // 一共分配了多少个
};


// ----------------------------------------------------------------------------
// DPtrArray — void* 指针动态数组.
//
// 作用: 装一组 unowned pointer (回调列表 / 对象池索引). 不释放 element
//   (caller 自己管 lifetime).
// 例:
//   DPtrArray pa; pa.Create(8);
//   pa.Add(obj1); pa.Add(obj2);
//   for (DUInt32 i=0; i<pa.GetSize(); ++i) use(pa[i]);
// ----------------------------------------------------------------------------
//4+4+4=12 (32 bit)
//8+4+4=16 (64 bit)
class DAPI DPtrArray
{
public:
    explicit DPtrArray();
    DPtrArray(const DPtrArray& src);
    // 深拷贝赋值，理由同 DIntArray::operator= (防 double-free)。
    DPtrArray& operator=(const DPtrArray& src);
    ~DPtrArray();

    DBool Create(DInt32 iPreallocSize);
    DVoid Empty();
    DVoid Resize(DUInt32 iSize);
    DBool IsEmpty() const;
    DInt32 Find(DVoid* ptr) const;
    DBool Add(DVoid* pData);
    DBool SetAt(DInt32 iIndex, DVoid* pData);
    DBool InsertAt(DInt32 iIndex, DVoid* pData);
    DBool Remove(DVoid* ptr);
    DBool RemoveAt(DInt32 iIndex, DUInt32 iCount = 1);
    DBool Swap(DInt32 i, DInt32 j);
    DUInt32 GetSize() const;
    DUInt32 GetCount() const
    {
        return m_nCount;
    }
    DVoid** GetData();
    DVoid* const* GetData() const;

    DVoid* GetAt(DInt32 iIndex) const;
    DVoid* operator[](DInt32 nIndex) const;

    DVoid Dump() const;
    DStringA GetDumpString() const;

protected:
    DVoid** m_ppVoid;
    DUInt32 m_nCount;
    DUInt32 m_nAllocated;
};


// ----------------------------------------------------------------------------
// DValArray — 通用 byte-level 动态数组. element 大小由 Create 时指定.
//
// 作用: 给"任意 POD 结构体数组"用 (注意: 内部走 memcpy/memmove/DFREE, 仅适用于平凡可拷贝类型).
// 例:
//   DValArray va;
//   va.Create(sizeof(MyStruct), 16);   // 16 个 MyStruct 槽位
//   MyStruct s = {...};
//   va.Add(&s);     // 内部 memcpy
// ----------------------------------------------------------------------------
//4*4=16 (32 bit)
//8*3=24 (64 bit)
class DAPI DValArray
{
public:
    DValArray();
    ~DValArray();
    // C++11 move 语义。源类型 = 字节级 POD（DByte* m_pVoid + 三个 uint），
    // 直接接管指针、把 src 的 m_pVoid 置 NULL 让其析构变 noop。同 DStringA
    // / DBuffer 的 move ctor 风格（见 PR #22）。
    DValArray(DValArray&& src) noexcept;
    DValArray& operator=(DValArray&& src) noexcept;

    DBool Create(DUInt32 iElementSize, DUInt32 iPreallocSize);
    DVoid Empty();
    DBool IsEmpty() const;
    DUInt32 GetSize() const;
    DUInt32 GetCount() const
    {
        return m_nCount;
    }

    DBool Add(const DVoid* pData);
    DBool Remove(DInt32 iIndex, DUInt32 iCount = 1);
    DBool SetAt(DInt32 iIndex, const DVoid* pData);
    DVoid* GetAt(DInt32 iIndex) const;
    DVoid* operator[](DInt32 nIndex) const;
    DVoid* GetData();
    const DVoid* GetData() const;

public:
    DBool Swap(DInt32 i, DInt32 j);
    DVoid Dump() const;
    DStringA GetDumpString() const;

protected:
    DByte* m_pVoid;
    DUInt32 m_iElementSize;
    DUInt32 m_nCount;
    DUInt32 m_nAllocated;

    D_DISALLOW_COPY_AND_ASSIGN(DValArray)
};


// 单个 (key, val) 对 — 字符串引用 (不拥有, caller 保证 lifetime).
typedef struct tagStrPair
{
    const DChar* key;
    const DChar* val;
} DStrPair;

// ----------------------------------------------------------------------------
// DStrPairArray — 字符串对数组. 给 HTTP header / form / config map 用.
//
// 作用: 有顺序的 string→string 映射. 比 hash map 简单, query 是 O(n) 但
//   保留插入顺序; 数据量小 (< 50 entries) 时反而快.
// 例:
//   DStrPairArray headers;
//   headers.Add("Content-Type", "text/html");
//   headers.Add("X-Trace", "abc123");
//   DStringA all = headers.GetAllKV('&');   // "Content-Type=text/html&X-Trace=abc123"
// ----------------------------------------------------------------------------
//4+4+4=12 (32 bit)
//8+4+4=16 (64 bit)
class DAPI DStrPairArray
{
public:
    explicit DStrPairArray();
    // 拥有 m_pVoid 堆缓冲，必须自定义拷贝 (深拷 pair 缓冲), 否则编译器合成的
    // 浅拷贝会让两个对象析构时 double-free (审计发现)。pair 里的 key/val 指针
    // 仍是非拥有的, 由 caller 保证生命周期 (与原语义一致)。
    DStrPairArray(const DStrPairArray& src);
    DStrPairArray& operator=(const DStrPairArray& src);
    ~DStrPairArray();

    DBool Create(DUInt32 iPreallocSize);
    DVoid Empty();
    DBool IsEmpty() const;
    DUInt32 GetSize() const;
    DUInt32 GetCount() const
    {
        return m_nCount;
    }

    DBool Add(const DStrPair* pData);
    DBool Add(DCStr sKey, DCStr sVal);
    DBool Remove(DInt32 iIndex, DUInt32 iCount = 1);
    DBool SetAt(DInt32 iIndex, const DStrPair* pData);
    DStrPair* GetAt(DInt32 iIndex) const;
    DStrPair* operator[](DInt32 nIndex) const;

    // 按键查询与更新 (线性扫描, 保留插入顺序)
    DInt32 Find(DCStr key) const;
    DInt32 FindIgnoreCase(DCStr key) const;
    DCStr GetValue(DCStr key, DCStr defaultVal = "") const;
    DCStr GetValueIgnoreCase(DCStr key, DCStr defaultVal = "") const;
    DBool Set(DCStr key, DCStr value);
    DBool RemoveByKey(DCStr key);

public:
    DVoid* GetData();
    const DVoid* GetData() const;
    DBool Swap(DInt32 i, DInt32 j);
    DVoid Dump() const;
    DStringA GetDumpString() const;
    DStringA GetAllKV(DChar cCat) const;

protected:
    DByte* m_pVoid;
    DUInt32 m_nCount;
    DUInt32 m_nAllocated;
};
