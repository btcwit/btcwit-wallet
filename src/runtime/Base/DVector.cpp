//
//  DVector.cpp
//
//  Created by BTCWit Contributors on 22/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//

#include "DVector.h"
#include "Base/DStdLib.h"
#include "Base/DMemAlloc.h"
#include "Base/DNew.h"
#include "Base/DString.h"

#define DEFAULT_PREALLOC_SIZE 8

// 容量翻倍 + 溢出保护。返回新容量 (首次扩容到 minStart, 之后 2x)；当 DUInt32
// 翻倍回绕、或新容量 * 元素字节数 超过 INT_MAX 时返回 0 表示"无法安全扩容"。
// 旧代码用 `int nAllocated = m_nAllocated * 2` 在大数组时会溢出成负/小值, 进而
// 分配过小缓冲后写穿 (审计发现的堆溢出)。
static DUInt32 grow_capacity(DUInt32 cur, DUInt32 elemSize, DUInt32 minStart)
{
    DUInt32 nc = (cur == 0) ? minStart : cur * 2;
    if (nc <= cur) return 0;                              // DUInt32 翻倍回绕
    if ((DUInt64)nc * (DUInt64)elemSize > 0x7FFFFFFFu) return 0;  // 总字节超 INT_MAX
    return nc;
}

// count 个 elemSize 字节是否可安全分配 (非 0 且不超 INT_MAX)。
static DBool alloc_size_ok(DUInt64 count, DUInt32 elemSize)
{
    return count > 0 && count * (DUInt64)elemSize <= 0x7FFFFFFFu;
}

//////////////////////////////////////////////////////////////////////////////////////////////////
// DIntArray

DIntArray::DIntArray()
{
    m_pInt = nullptr;
    m_nCount = 0;
    m_nAllocated = 0;
}

DIntArray::DIntArray(const DIntArray& src) : m_pInt(NULL), m_nCount(0), m_nAllocated(0)
{
    // 一次分配 + 整块拷贝 (优化): 旧版逐元素 Add() 会 log n 次 realloc + 每次判断扩容。
    // 元素是 POD, 直接 DMemCopy 安全。
    DUInt32 n = src.m_nCount;
    if (n > 0 && src.m_pInt != NULL && alloc_size_ok(n, sizeof(DInt32)))
    {
        m_pInt = static_cast<DInt32*>(DALLOC(n * sizeof(DInt32)));
        if (m_pInt != NULL)
        {
            DMemCopy(m_pInt, n * sizeof(DInt32), src.m_pInt, n * sizeof(DInt32));
            m_nCount = n;
            m_nAllocated = n;
        }
    }
}

DIntArray& DIntArray::operator=(const DIntArray& src)
{
    if (this != &src)
    {
        Empty();
        DUInt32 n = src.m_nCount;
        if (n > 0 && src.m_pInt != NULL && alloc_size_ok(n, sizeof(DInt32)))
        {
            m_pInt = static_cast<DInt32*>(DALLOC(n * sizeof(DInt32)));
            if (m_pInt != NULL)
            {
                DMemCopy(m_pInt, n * sizeof(DInt32), src.m_pInt, n * sizeof(DInt32));
                m_nCount = n;
                m_nAllocated = n;
            }
        }
    }
    return *this;
}

DIntArray::~DIntArray()
{
    if (m_pInt != nullptr) DFREE(m_pInt);
}

DIntArray::DIntArray(DIntArray&& other) noexcept
    : m_pInt(other.m_pInt), m_nCount(other.m_nCount), m_nAllocated(other.m_nAllocated)
{
    other.m_pInt = nullptr;
    other.m_nCount = 0;
    other.m_nAllocated = 0;
}

DIntArray& DIntArray::operator=(DIntArray&& other) noexcept
{
    if (this != &other)
    {
        Empty();
        Swap(other);
    }
    return *this;
}

DVoid DIntArray::Swap(DIntArray& other) noexcept
{
    DInt32* pTmp = m_pInt;
    m_pInt = other.m_pInt;
    other.m_pInt = pTmp;

    DUInt32 nTmp = m_nCount;
    m_nCount = other.m_nCount;
    other.m_nCount = nTmp;

    nTmp = m_nAllocated;
    m_nAllocated = other.m_nAllocated;
    other.m_nAllocated = nTmp;
}

DBool DIntArray::Create(DInt32 iPreallocSize)
{
    if (m_pInt != nullptr) return false;
    if (iPreallocSize < 0) return false;

    if (iPreallocSize > 0)
    {
        if (!alloc_size_ok((DUInt32)iPreallocSize, sizeof(DInt32))) return false;  // 溢出保护
        m_pInt = static_cast<DInt32*>(DALLOC(iPreallocSize * sizeof(DInt32)));
        if (m_pInt == nullptr) return false;
    }
    // iPreallocSize == 0 是合法的"建空数组"请求, m_pInt 保持 nullptr。

    m_nAllocated = iPreallocSize;
    m_nCount = 0;

    return true;
}

DVoid DIntArray::Empty()
{
    if (m_pInt != nullptr) DFREE(m_pInt);
    m_pInt = nullptr;
    m_nCount = m_nAllocated = 0;
}

DVoid DIntArray::Resize(DUInt32 iSize)
{
    if (iSize <= m_nCount)
    {
        m_nCount = iSize;
        return;
    }
    if (!alloc_size_ok(iSize, sizeof(DInt32))) return;  // 超界: 保留既有元素不破坏
    if (iSize > m_nAllocated)
    {
        DInt32* pNew = static_cast<DInt32*>(DREALLOC(m_pInt, (DSizeT)iSize * sizeof(DInt32)));
        if (pNew == nullptr) return;  // OOM: 保留既有数据
        m_pInt = pNew;
        m_nAllocated = iSize;
    }
    DMemZero(m_pInt + m_nCount, (DSizeT)(iSize - m_nCount) * sizeof(DInt32));
    m_nCount = iSize;
}

DBool DIntArray::IsEmpty() const
{
    return m_nCount == 0;
}

DBool DIntArray::Add(DInt32 iValue)
{
    // 不再预 DALLOC: 旧版先分配但 m_nAllocated 仍为 0, 紧接 grow_capacity →
    // DREALLOC 同尺寸 = 首次 Add 双重分配; DREALLOC(nullptr) 即首配
    // (DPtrArray 等首次 Add 一直走此路径).
    if (++m_nCount > m_nAllocated)  // 容量 n 装满 n 个再扩 (旧 >= 提前一格白扩)
    {
        DUInt32 nAllocated = grow_capacity(m_nAllocated, sizeof(DInt32), DEFAULT_PREALLOC_SIZE);
        if (nAllocated == 0)  // 溢出/超界
        {
            --m_nCount;
            return false;
        }
        DInt32* pInt = static_cast<DInt32*>(DREALLOC(m_pInt, nAllocated * sizeof(DInt32)));
        if (pInt != NULL)
        {
            m_nAllocated = nAllocated;
            m_pInt = pInt;
        }
        else
        {
            --m_nCount;
            return false;
        }
    }
    if (m_pInt)
    {
        m_pInt[m_nCount - 1] = iValue;
    }
    return true;
}

DBool DIntArray::InsertAt(DInt32 iIndex, DInt32 iValue)
{
    if (iIndex == (int)m_nCount) return Add(iValue);
    if (iIndex < 0 || iIndex > (DInt32)m_nCount) return false;
    if (++m_nCount > m_nAllocated)  // 容量 n 装满 n 个再扩 (旧 >= 提前一格白扩)
    {
        DUInt32 nAllocated = grow_capacity(m_nAllocated, sizeof(DInt32), DEFAULT_PREALLOC_SIZE);
        if (nAllocated == 0)
        {
            --m_nCount;
            return false;
        }
        DInt32* pInt = static_cast<DInt32*>(DREALLOC(m_pInt, nAllocated * sizeof(DInt32)));
        if (pInt != NULL)
        {
            m_nAllocated = nAllocated;
            m_pInt = pInt;
        }
        else
        {
            --m_nCount;
            return false;
        }
    }
    DMemMove(&m_pInt[iIndex + 1], (m_nCount - iIndex - 1) * sizeof(DInt32), &m_pInt[iIndex],
             (m_nCount - iIndex - 1) * sizeof(DInt32));
    m_pInt[iIndex] = iValue;
    return true;
}

DBool DIntArray::SetAt(DInt32 iIndex, DInt32 iValue)
{
    if (iIndex < 0 || iIndex >= (DInt32)m_nCount) return false;
    m_pInt[iIndex] = iValue;
    return true;
}

DBool DIntArray::Remove(DInt32 iIndex, DUInt32 iCount)
{
    // 用 64 位算 iIndex+iCount, 避免 DInt32+DUInt32 混合回绕绕过越界检查 (审计)。
    if (iIndex < 0 || iCount == 0 || (DUInt64)iIndex + iCount > m_nCount) return false;
    if (iIndex + iCount < m_nCount)
    {
        DMemMove(m_pInt + iIndex, (m_nCount - iIndex - iCount) * sizeof(DInt32), m_pInt + iIndex + iCount,
                 (m_nCount - iIndex - iCount) * sizeof(DInt32));
    }
    m_nCount -= iCount;
    return true;
}

DBool DIntArray::Swap(DInt32 i, DInt32 j)
{
    if (i < 0 || i >= (DInt32)m_nCount || j < 0 || j >= (DInt32)m_nCount) return false;
    DInt32 pTemp = m_pInt[i];
    m_pInt[i] = m_pInt[j];
    m_pInt[j] = pTemp;
    return true;
}

DInt32 DIntArray::Find(DInt32 iValue) const
{
    for (int i = 0; i < (int)m_nCount; i++)
        if (m_pInt[i] == iValue) return i;
    return -1;
}

// ---- Sort / BinarySearch / Shuffle ----

namespace
{
// Insertion sort for small ranges (< 16 elements). Adapted to ascending /
// descending via template-style compare.
static inline DBool less_asc(DInt32 a, DInt32 b)
{
    return a < b;
}
static inline DBool less_desc(DInt32 a, DInt32 b)
{
    return a > b;
}

template <typename Cmp>
static DVoid insertion_sort(DInt32* arr, DInt32 lo, DInt32 hi, Cmp cmp)
{
    for (DInt32 i = lo + 1; i <= hi; i++)
    {
        DInt32 v = arr[i];
        DInt32 j = i;
        while (j > lo && cmp(v, arr[j - 1]))
        {
            arr[j] = arr[j - 1];
            j--;
        }
        arr[j] = v;
    }
}

template <typename Cmp>
static DVoid sift_down(DInt32* base, DInt32 root, DInt32 count, Cmp cmp)
{
    DInt32 val = base[root];
    while (root < count / 2)
    {
        DInt32 child = root * 2 + 1;
        if (child + 1 < count && cmp(base[child], base[child + 1]))
        {
            ++child;
        }
        if (!cmp(val, base[child]))
        {
            break;
        }
        base[root] = base[child];
        root = child;
    }
    base[root] = val;
}

template <typename Cmp>
static DVoid heapsort_range(DInt32* arr, DInt32 lo, DInt32 hi, Cmp cmp)
{
    DInt32 count = hi - lo + 1;
    if (count < 2) return;
    DInt32* base = arr + lo;
    for (DInt32 start = count / 2 - 1; start >= 0; --start)
    {
        sift_down(base, start, count, cmp);
    }
    for (DInt32 end = count - 1; end > 0; --end)
    {
        DInt32 tmp = base[0];
        base[0] = base[end];
        base[end] = tmp;
        sift_down(base, 0, end, cmp);
    }
}

static DInt32 introsort_depth_limit(DUInt32 n)
{
    DInt32 log2n = 0;
    while (n > 1u)
    {
        n >>= 1;
        ++log2n;
    }
    return log2n * 2;
}

template <typename Cmp>
static DVoid introsort(DInt32* arr, DInt32 lo, DInt32 hi, DInt32 depthLimit, Cmp cmp)
{
    while (lo < hi)
    {
        if (hi - lo < 16)
        {
            insertion_sort(arr, lo, hi, cmp);
            return;
        }
        if (depthLimit <= 0)
        {
            heapsort_range(arr, lo, hi, cmp);
            return;
        }
        --depthLimit;

        // Median-of-three pivot
        DInt32 mid = lo + (hi - lo) / 2;
        if (cmp(arr[hi], arr[lo]))
        {
            DInt32 t = arr[lo];
            arr[lo] = arr[hi];
            arr[hi] = t;
        }
        if (cmp(arr[mid], arr[lo]))
        {
            DInt32 t = arr[lo];
            arr[lo] = arr[mid];
            arr[mid] = t;
        }
        if (cmp(arr[hi], arr[mid]))
        {
            DInt32 t = arr[mid];
            arr[mid] = arr[hi];
            arr[hi] = t;
        }
        DInt32 pivot = arr[mid];

        DInt32 i = lo, j = hi;
        while (i <= j)
        {
            while (cmp(arr[i], pivot))
                i++;
            while (cmp(pivot, arr[j]))
                j--;
            if (i <= j)
            {
                DInt32 t = arr[i];
                arr[i] = arr[j];
                arr[j] = t;
                i++;
                j--;
            }
        }
        // Recurse smaller side, loop on larger (tail call elimination guarantees <= log2(N) stack frames)
        if (j - lo < hi - i)
        {
            introsort(arr, lo, j, depthLimit, cmp);
            lo = i;
        }
        else
        {
            introsort(arr, i, hi, depthLimit, cmp);
            hi = j;
        }
    }
}
}  // namespace

DVoid DIntArray::Sort(DBool bAscending)
{
    if (m_nCount < 2 || m_pInt == NULL) return;
    const DInt32 depthLimit = introsort_depth_limit(m_nCount);
    if (bAscending)
    {
        introsort(m_pInt, 0, (DInt32)m_nCount - 1, depthLimit, less_asc);
    }
    else
    {
        introsort(m_pInt, 0, (DInt32)m_nCount - 1, depthLimit, less_desc);
    }
}

DVoid DIntArray::Reverse()
{
    if (m_nCount < 2 || m_pInt == NULL) return;
    DInt32 i = 0, j = (DInt32)m_nCount - 1;
    while (i < j)
    {
        DInt32 t = m_pInt[i];
        m_pInt[i] = m_pInt[j];
        m_pInt[j] = t;
        i++;
        j--;
    }
}

DInt32 DIntArray::BinarySearch(DInt32 iValue) const
{
    if (m_nCount == 0 || m_pInt == NULL) return -1;
    DInt32 lo = 0, hi = (DInt32)m_nCount - 1;
    DInt32 ans = -1;
    while (lo <= hi)
    {
        DInt32 mid = lo + (hi - lo) / 2;
        DInt32 v = m_pInt[mid];
        if (v == iValue)
        {
            ans = mid;
            hi = mid - 1;  // 继续二分向左定位首次出现位置, 严格保证 O(log n)
        }
        else if (v < iValue)
        {
            lo = mid + 1;
        }
        else
        {
            hi = mid - 1;
        }
    }
    return ans;
}

DVoid DIntArray::Shuffle(DUInt32 seed)
{
    if (m_nCount < 2 || m_pInt == NULL) return;
    // xorshift32 PRNG (deterministic given seed; not crypto)
    DUInt32 state = seed ? seed : 1u;
    for (DInt32 i = (DInt32)m_nCount - 1; i > 0; i--)
    {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        DInt32 j = (DInt32)(state % (DUInt32)(i + 1));
        DInt32 t = m_pInt[i];
        m_pInt[i] = m_pInt[j];
        m_pInt[j] = t;
    }
}

DUInt32 DIntArray::GetSize() const
{
    return m_nCount;
}

DInt32* DIntArray::GetData()
{
    return m_pInt;
}

const DInt32* DIntArray::GetData() const
{
    return m_pInt;
}

DInt32 DIntArray::GetAt(DInt32 iIndex) const
{
    if (iIndex < 0 || iIndex >= (DInt32)m_nCount) return 0;
    return m_pInt[iIndex];
}

DInt32 DIntArray::operator[](DUInt32 iIndex) const
{
    DAssert(iIndex < m_nCount);
    if (iIndex >= m_nCount) return 0;  // release 越界保护 (debug 已断言)
    return m_pInt[iIndex];
}

static DVoid _ReleaseCombinedInputs(DIntArray* pArr1, DIntArray* pArr2, DIntArray* pArr3, DIntArray* pArr4)
{
    DIntArray* ptrs[4] = { pArr1, pArr2, pArr3, pArr4 };
    for (DInt32 i = 0; i < 4; ++i)
    {
        if (ptrs[i] == NULL) continue;
        DBool dup = false;
        for (DInt32 j = 0; j < i; ++j)
        {
            if (ptrs[j] == ptrs[i])
            {
                dup = true;
                break;
            }
        }
        if (!dup) delete ptrs[i];
    }
}

DIntArray* DIntArray::Combine2(DIntArray* pArr1, DIntArray* pArr2, DBool bRelease)
{
    if (pArr1 == NULL || pArr2 == NULL)
    {
        if (bRelease) _ReleaseCombinedInputs(pArr1, pArr2, NULL, NULL);
        return NULL;  // 防空指针解引用 (审计)
    }
    DUInt32 size1 = pArr1->m_nCount;
    DUInt32 size2 = pArr2->m_nCount;
    DUInt64 total64 = (DUInt64)size1 + (DUInt64)size2;
    if (total64 > 0x7FFFFFFFULL)
    {
        if (bRelease) _ReleaseCombinedInputs(pArr1, pArr2, NULL, NULL);
        return NULL;
    }
    DUInt32 total = (DUInt32)total64;
    DIntArray* pArr = ::new (DNewNothrow) DIntArray();
    if (pArr == NULL)
    {
        if (bRelease) _ReleaseCombinedInputs(pArr1, pArr2, NULL, NULL);
        return NULL;
    }
    // 整块拷贝 (优化): Create 一次性分配, 然后 DMemCopy 各源数组, 取代逐元素 Add。
    if (total > 0)
    {
        if (!pArr->Create((DInt32)total))
        {
            delete pArr;
            if (bRelease) _ReleaseCombinedInputs(pArr1, pArr2, NULL, NULL);
            return NULL;
        }
        DInt32* dst = pArr->m_pInt;
        if (size1 > 0 && pArr1->m_pInt) { DMemCopy(dst, total * sizeof(DInt32), pArr1->m_pInt, size1 * sizeof(DInt32)); dst += size1; }
        if (size2 > 0 && pArr2->m_pInt) { DMemCopy(dst, size2 * sizeof(DInt32), pArr2->m_pInt, size2 * sizeof(DInt32)); }
        pArr->m_nCount = total;
    }

    if (bRelease) _ReleaseCombinedInputs(pArr1, pArr2, NULL, NULL);
    return pArr;
}

DIntArray* DIntArray::Combine3(DIntArray* pArr1, DIntArray* pArr2, DIntArray* pArr3, DBool bRelease)
{
    if (pArr1 == NULL || pArr2 == NULL || pArr3 == NULL)
    {
        if (bRelease) _ReleaseCombinedInputs(pArr1, pArr2, pArr3, NULL);
        return NULL;  // 防空指针解引用
    }
    DUInt32 size1 = pArr1->m_nCount;
    DUInt32 size2 = pArr2->m_nCount;
    DUInt32 size3 = pArr3->m_nCount;
    DUInt64 total64 = (DUInt64)size1 + (DUInt64)size2 + (DUInt64)size3;
    if (total64 > 0x7FFFFFFFULL)
    {
        if (bRelease) _ReleaseCombinedInputs(pArr1, pArr2, pArr3, NULL);
        return NULL;
    }
    DUInt32 total = (DUInt32)total64;
    DIntArray* pArr = ::new (DNewNothrow) DIntArray();
    if (pArr == NULL)
    {
        if (bRelease) _ReleaseCombinedInputs(pArr1, pArr2, pArr3, NULL);
        return NULL;
    }
    // 整块拷贝 (优化), 取代逐元素 Add。
    if (total > 0)
    {
        if (!pArr->Create((DInt32)total))
        {
            delete pArr;
            if (bRelease) _ReleaseCombinedInputs(pArr1, pArr2, pArr3, NULL);
            return NULL;
        }
        DInt32* dst = pArr->m_pInt;
        if (size1 > 0 && pArr1->m_pInt) { DMemCopy(dst, total * sizeof(DInt32), pArr1->m_pInt, size1 * sizeof(DInt32)); dst += size1; }
        if (size2 > 0 && pArr2->m_pInt) { DMemCopy(dst, size2 * sizeof(DInt32), pArr2->m_pInt, size2 * sizeof(DInt32)); dst += size2; }
        if (size3 > 0 && pArr3->m_pInt) { DMemCopy(dst, size3 * sizeof(DInt32), pArr3->m_pInt, size3 * sizeof(DInt32)); }
        pArr->m_nCount = total;
    }

    if (bRelease) _ReleaseCombinedInputs(pArr1, pArr2, pArr3, NULL);
    return pArr;
}

DIntArray* DIntArray::Combine4(DIntArray* pArr1, DIntArray* pArr2, DIntArray* pArr3, DIntArray* pArr4, DBool bRelease)
{
    if (pArr1 == NULL || pArr2 == NULL || pArr3 == NULL || pArr4 == NULL)
    {
        if (bRelease) _ReleaseCombinedInputs(pArr1, pArr2, pArr3, pArr4);
        return NULL;  // 防空指针解引用
    }
    DUInt32 size1 = pArr1->m_nCount;
    DUInt32 size2 = pArr2->m_nCount;
    DUInt32 size3 = pArr3->m_nCount;
    DUInt32 size4 = pArr4->m_nCount;
    DUInt64 total64 = (DUInt64)size1 + (DUInt64)size2 + (DUInt64)size3 + (DUInt64)size4;
    if (total64 > 0x7FFFFFFFULL)
    {
        if (bRelease) _ReleaseCombinedInputs(pArr1, pArr2, pArr3, pArr4);
        return NULL;
    }
    DUInt32 total = (DUInt32)total64;
    DIntArray* pArr = ::new (DNewNothrow) DIntArray();
    if (pArr == NULL)
    {
        if (bRelease) _ReleaseCombinedInputs(pArr1, pArr2, pArr3, pArr4);
        return NULL;
    }
    // 整块拷贝 (优化), 取代逐元素 Add。
    if (total > 0)
    {
        if (!pArr->Create((DInt32)total))
        {
            delete pArr;
            if (bRelease) _ReleaseCombinedInputs(pArr1, pArr2, pArr3, pArr4);
            return NULL;
        }
        DInt32* dst = pArr->m_pInt;
        if (size1 > 0 && pArr1->m_pInt) { DMemCopy(dst, total * sizeof(DInt32), pArr1->m_pInt, size1 * sizeof(DInt32)); dst += size1; }
        if (size2 > 0 && pArr2->m_pInt) { DMemCopy(dst, size2 * sizeof(DInt32), pArr2->m_pInt, size2 * sizeof(DInt32)); dst += size2; }
        if (size3 > 0 && pArr3->m_pInt) { DMemCopy(dst, size3 * sizeof(DInt32), pArr3->m_pInt, size3 * sizeof(DInt32)); dst += size3; }
        if (size4 > 0 && pArr4->m_pInt) { DMemCopy(dst, size4 * sizeof(DInt32), pArr4->m_pInt, size4 * sizeof(DInt32)); }
        pArr->m_nCount = total;
    }

    if (bRelease) _ReleaseCombinedInputs(pArr1, pArr2, pArr3, pArr4);
    return pArr;
}

DVoid DIntArray::Dump() const
{
    DStringA strDump = GetDumpString();
    strDump.Print();
}

DStringA DIntArray::GetDumpString() const
{
    DStringA strRet, strTemp;
    strTemp.Format("DIntArray:%p nCount:%u nAlloc:%u\n", (const DVoid*)m_pInt, m_nCount, m_nAllocated);
    strRet += strTemp;
    for (int i = 0; i < (int)m_nCount; i++)
    {
        strTemp.Format("[%d]:%d ", i, m_pInt[i]);
        strRet += strTemp;
    }
    strRet += "\n";
    return strRet;
}


//////////////////////////////////////////////////////////////////////////////////////////////
// DPtrArray

DPtrArray::DPtrArray()
{
    m_ppVoid = nullptr;
    m_nCount = 0;
    m_nAllocated = 0;
}

DPtrArray::DPtrArray(const DPtrArray& src) : m_ppVoid(NULL), m_nCount(0), m_nAllocated(0)
{
    // 整块拷贝 (优化): 指针数组是 POD, 一次分配 + DMemCopy。
    DUInt32 n = src.m_nCount;
    if (n > 0 && src.m_ppVoid != NULL && alloc_size_ok(n, sizeof(DVoid*)))
    {
        m_ppVoid = static_cast<DVoid**>(DALLOC((DSizeT)n * sizeof(DVoid*)));
        if (m_ppVoid != NULL)
        {
            DMemCopy(m_ppVoid, (DSizeT)n * sizeof(DVoid*), src.m_ppVoid, (DSizeT)n * sizeof(DVoid*));
            m_nCount = n;
            m_nAllocated = n;
        }
    }
}

DPtrArray& DPtrArray::operator=(const DPtrArray& src)
{
    if (this != &src)
    {
        Empty();
        DUInt32 n = src.m_nCount;
        if (n > 0 && src.m_ppVoid != NULL && alloc_size_ok(n, sizeof(DVoid*)))
        {
            m_ppVoid = static_cast<DVoid**>(DALLOC((DSizeT)n * sizeof(DVoid*)));
            if (m_ppVoid != NULL)
            {
                DMemCopy(m_ppVoid, (DSizeT)n * sizeof(DVoid*), src.m_ppVoid, (DSizeT)n * sizeof(DVoid*));
                m_nCount = n;
                m_nAllocated = n;
            }
        }
    }
    return *this;
}

DPtrArray::~DPtrArray()
{
    if (m_ppVoid != NULL) DFREE(m_ppVoid);
}

DBool DPtrArray::Create(DInt32 iPreallocSize)
{
    if (m_ppVoid != nullptr) return false;
    if (iPreallocSize < 0) return false;
    if (iPreallocSize > 0)
    {
        if (!alloc_size_ok((DUInt32)iPreallocSize, sizeof(DVoid*))) return false;
        m_ppVoid = static_cast<DVoid**>(DALLOC((DSizeT)iPreallocSize * sizeof(DVoid*)));
        if (m_ppVoid == nullptr) return false;
    }

    m_nAllocated = iPreallocSize;
    m_nCount = 0;
    return true;
}

DVoid DPtrArray::Empty()
{
    if (m_ppVoid != NULL) DFREE(m_ppVoid);
    m_ppVoid = NULL;
    m_nCount = m_nAllocated = 0;
}

DVoid DPtrArray::Resize(DUInt32 iSize)
{
    if (iSize <= m_nCount)
    {
        m_nCount = iSize;
        return;
    }
    if (!alloc_size_ok(iSize, sizeof(DVoid*))) return;  // 超界: 保留既有元素不破坏
    if (iSize > m_nAllocated)
    {
        DVoid** ppNew = static_cast<DVoid**>(DREALLOC(m_ppVoid, (DSizeT)iSize * sizeof(DVoid*)));
        if (ppNew == nullptr) return;  // OOM: 保留既有数据
        m_ppVoid = ppNew;
        m_nAllocated = iSize;
    }
    DMemZero(m_ppVoid + m_nCount, (DSizeT)(iSize - m_nCount) * sizeof(DVoid*));
    m_nCount = iSize;
}

DBool DPtrArray::IsEmpty() const
{
    return m_nCount == 0;
}

DBool DPtrArray::Add(DVoid* pData)
{
    if (++m_nCount > m_nAllocated)  // 容量 n 装满 n 个再扩 (旧 >= 提前一格白扩)
    {
        DUInt32 nAllocated = grow_capacity(m_nAllocated, sizeof(DVoid*), DEFAULT_PREALLOC_SIZE);
        if (nAllocated == 0)
        {
            --m_nCount;
            return false;
        }
        DVoid** ppVoid = static_cast<DVoid**>(DREALLOC(m_ppVoid, (DSizeT)nAllocated * sizeof(DVoid*)));
        if (ppVoid != NULL)
        {
            m_nAllocated = nAllocated;
            m_ppVoid = ppVoid;
        }
        else
        {
            --m_nCount;
            return false;
        }
    }
    if (m_ppVoid)
    {
        m_ppVoid[m_nCount - 1] = pData;
    }
    return true;
}

DBool DPtrArray::InsertAt(DInt32 iIndex, DVoid* pData)
{
    if (iIndex == (int)m_nCount) return Add(pData);
    if (iIndex < 0 || iIndex > (DInt32)m_nCount) return false;
    if (++m_nCount > m_nAllocated)  // 容量 n 装满 n 个再扩 (旧 >= 提前一格白扩)
    {
        DUInt32 nAllocated = grow_capacity(m_nAllocated, sizeof(DVoid*), DEFAULT_PREALLOC_SIZE);
        if (nAllocated == 0)
        {
            --m_nCount;
            return false;
        }
        DVoid** ppVoid = static_cast<DVoid**>(DREALLOC(m_ppVoid, (DSizeT)nAllocated * sizeof(DVoid*)));
        if (ppVoid != NULL)
        {
            m_nAllocated = nAllocated;
            m_ppVoid = ppVoid;
        }
        else
        {
            --m_nCount;
            return false;
        }
    }
    DMemMove(&m_ppVoid[iIndex + 1], (DSizeT)(m_nCount - iIndex - 1) * sizeof(DVoid*), &m_ppVoid[iIndex],
             (DSizeT)(m_nCount - iIndex - 1) * sizeof(DVoid*));
    m_ppVoid[iIndex] = pData;
    return true;
}

DBool DPtrArray::SetAt(DInt32 iIndex, DVoid* pData)
{
    if (iIndex < 0 || iIndex >= (DInt32)m_nCount) return false;
    m_ppVoid[iIndex] = pData;
    return true;
}

DBool DPtrArray::RemoveAt(DInt32 iIndex, DUInt32 iCount)
{
    if (iIndex < 0 || iCount == 0 || (DUInt64)iIndex + iCount > m_nCount) return false;
    if (iIndex + iCount < m_nCount)
    {
        DMemMove(m_ppVoid + iIndex, (DSizeT)(m_nCount - iIndex - iCount) * sizeof(DVoid*), m_ppVoid + iIndex + iCount,
                 (DSizeT)(m_nCount - iIndex - iCount) * sizeof(DVoid*));
    }
    m_nCount -= iCount;
    return true;
}

DBool DPtrArray::Remove(DVoid* ptr)
{
    DInt32 index = Find(ptr);
    if (index != -1)
    {
        RemoveAt(index);
        return true;
    }
    return false;
}

DBool DPtrArray::Swap(DInt32 i, DInt32 j)
{
    if (i < 0 || i >= (DInt32)m_nCount || j < 0 || j >= (DInt32)m_nCount) return false;
    DVoid* pTemp = m_ppVoid[i];
    m_ppVoid[i] = m_ppVoid[j];
    m_ppVoid[j] = pTemp;
    return true;
}

DInt32 DPtrArray::Find(DVoid* pData) const
{
    for (int i = 0; i < (int)m_nCount; i++)
        if (m_ppVoid[i] == pData) return i;
    return -1;
}

DUInt32 DPtrArray::GetSize() const
{
    return m_nCount;
}

DVoid** DPtrArray::GetData()
{
    return m_ppVoid;
}

DVoid* const* DPtrArray::GetData() const
{
    return m_ppVoid;
}

DVoid* DPtrArray::GetAt(DInt32 iIndex) const
{
    if (iIndex < 0 || iIndex >= (DInt32)m_nCount) return NULL;
    return m_ppVoid[iIndex];
}

DVoid* DPtrArray::operator[](DInt32 iIndex) const
{
    DAssert(iIndex >= 0 && iIndex < (DInt32)m_nCount);
    if (iIndex < 0 || iIndex >= (DInt32)m_nCount) return NULL;  // release 越界保护
    return m_ppVoid[iIndex];
}

DVoid DPtrArray::Dump() const
{
    DStringA strDump = GetDumpString();
    strDump.Print();
}

DStringA DPtrArray::GetDumpString() const
{
    DStringA strRet, strTemp;
    strTemp.Format("DPtrArray:%p nCount:%u nAlloc:%u\n", (const DVoid*)m_ppVoid, m_nCount, m_nAllocated);
    strRet += strTemp;
    for (int i = 0; i < (int)m_nCount; i++)
    {
        strTemp.Format("[%d]:%p ", i, m_ppVoid[i]);
        strRet += strTemp;
    }
    strRet += "\n";
    return strRet;
}


/////////////////////////////////////////////////////////////////////////////////////////////
// DValArray

DValArray::DValArray()
{
    m_pVoid = nullptr;
    m_iElementSize = 0;
    m_nAllocated = 0;
    m_nCount = 0;
}

DValArray::~DValArray()
{
    if (m_pVoid != NULL) DFREE(m_pVoid);
}

// 来源：C++11 move semantics（N2027）+ Howard Hinnant idiom，同 DStringA。
// 接管 src 的 m_pVoid，src 进入"空且可析构"状态。
DValArray::DValArray(DValArray&& src) noexcept
    : m_pVoid(src.m_pVoid), m_iElementSize(src.m_iElementSize), m_nCount(src.m_nCount), m_nAllocated(src.m_nAllocated)
{
    src.m_pVoid = NULL;
    src.m_nCount = 0;
    src.m_nAllocated = 0;
    // src.m_iElementSize 留下不动 — 它是类型 schema，对空数组无害且
    // 让 src 复用 Create() 后行为一致。
}

DValArray& DValArray::operator=(DValArray&& src) noexcept
{
    if (this != &src)
    {
        if (m_pVoid != NULL) DFREE(m_pVoid);
        m_pVoid = src.m_pVoid;
        m_iElementSize = src.m_iElementSize;
        m_nCount = src.m_nCount;
        m_nAllocated = src.m_nAllocated;
        src.m_pVoid = NULL;
        src.m_nCount = 0;
        src.m_nAllocated = 0;
    }
    return *this;
}

DBool DValArray::Create(DUInt32 iElementSize, DUInt32 iPreallocSize)
{
    if (m_pVoid != nullptr) return false;
    if (iElementSize == 0) return false;

    // 先记下元素大小，即便预分配失败，对象也是「干净的空数组」状态，
    // 后续 Add() 可以用 0 计数 + 元素大小已知的状态自然走 realloc 路径。
    m_iElementSize = iElementSize;
    m_nAllocated = 0;
    m_nCount = 0;

    if (iPreallocSize > 0)
    {
        if (!alloc_size_ok(iPreallocSize, iElementSize)) return false;  // 溢出保护
        m_pVoid = static_cast<DByte*>(DALLOC((DSizeT)iPreallocSize * iElementSize));
        if (m_pVoid == nullptr) return false;  // 预分配失败但对象处于一致的空状态
        m_nAllocated = iPreallocSize;
    }
    return true;
}

DVoid DValArray::Empty()
{
    m_nCount = 0;  // NOTE: We keep the memory in place
}

DBool DValArray::IsEmpty() const
{
    return m_nCount == 0;
}

DUInt32 DValArray::GetSize() const
{
    return m_nCount;
}

DBool DValArray::Add(const DVoid* pData)
{
    if (m_iElementSize == 0) return false;  // 未 Create 或 Create 失败，拒绝 Add 而不是触发内部断言
    if (pData == NULL) return false;
    DBool bSelfAlias = (m_pVoid != NULL && (const DByte*)pData >= m_pVoid &&
                        (const DByte*)pData < m_pVoid + (DSizeT)m_nCount * m_iElementSize);
    DSizeT selfOff = bSelfAlias ? (DSizeT)((const DByte*)pData - m_pVoid) : 0;
    if (++m_nCount > m_nAllocated)  // 容量 n 装满 n 个再扩 (旧 >= 提前一格白扩)
    {
        DUInt32 nAllocated = grow_capacity(m_nAllocated, m_iElementSize, 5);  //Size*2 min=5
        if (nAllocated == 0)
        {
            --m_nCount;
            return false;
        }
        DByte* pVoid = static_cast<DByte*>(DREALLOC(m_pVoid, (DSizeT)nAllocated * m_iElementSize));
        if (pVoid == NULL)
        {
            --m_nCount;
            return false;
        }
        else
        {
            m_nAllocated = nAllocated;
            m_pVoid = pVoid;
            if (bSelfAlias) pData = m_pVoid + selfOff;
        }
    }
    DMemCopy(m_pVoid + ((DSizeT)(m_nCount - 1) * m_iElementSize), m_iElementSize, pData, m_iElementSize);
    return true;
}

DBool DValArray::Remove(DInt32 iIndex, DUInt32 iCount)
{
    if (iIndex < 0 || iCount == 0 || (DUInt64)iIndex + iCount > m_nCount) return false;
    if (iIndex + iCount < m_nCount)
    {
        DMemMove(m_pVoid + ((DSizeT)iIndex * m_iElementSize), (DSizeT)(m_nCount - iIndex - iCount) * m_iElementSize,
                 m_pVoid + ((DSizeT)(iIndex + iCount) * m_iElementSize),
                 (DSizeT)(m_nCount - iIndex - iCount) * m_iElementSize);
    }
    m_nCount -= iCount;
    return true;
}

DBool DValArray::SetAt(DInt32 iIndex, const DVoid* pData)
{
    if (iIndex < 0 || iIndex >= (DInt32)m_nCount) return false;
    if (pData == NULL) return false;  // 与 Add 一致, 拒绝 NULL 源 (防 DMemCopy from null)
    DMemMove(m_pVoid + ((DSizeT)iIndex * m_iElementSize), m_iElementSize, pData, m_iElementSize);
    return true;
}

DVoid* DValArray::GetAt(DInt32 iIndex) const
{
    if (iIndex < 0 || iIndex >= (DInt32)m_nCount) return NULL;
    return m_pVoid + ((DSizeT)iIndex * m_iElementSize);
}

DVoid* DValArray::operator[](DInt32 iIndex) const
{
    DAssert(iIndex >= 0 && iIndex < (DInt32)m_nCount);
    if (iIndex < 0 || iIndex >= (DInt32)m_nCount) return NULL;  // release 越界保护
    return m_pVoid + ((DSizeT)iIndex * m_iElementSize);
}

DVoid* DValArray::GetData()
{
    return static_cast<DVoid*>(m_pVoid);
}

const DVoid* DValArray::GetData() const
{
    return static_cast<const DVoid*>(m_pVoid);
}

DBool DValArray::Swap(DInt32 i, DInt32 j)
{
    if (i < 0 || i >= (DInt32)m_nCount || j < 0 || j >= (DInt32)m_nCount) return false;
    if (i == j) return true;
    // 栈缓冲分块轮换 (优化): 旧版为交换一个元素 DALLOC+DFREE 一次堆.
    DByte buftemp[64];
    DByte* pI = m_pVoid + ((DSizeT)i * m_iElementSize);
    DByte* pJ = m_pVoid + ((DSizeT)j * m_iElementSize);
    DUInt32 left = m_iElementSize;
    while (left > 0)
    {
        DUInt32 chunk = (left < (DUInt32)sizeof(buftemp)) ? left : (DUInt32)sizeof(buftemp);
        DMemCopy(buftemp, sizeof(buftemp), pI, chunk);
        DMemCopy(pI, chunk, pJ, chunk);
        DMemCopy(pJ, chunk, buftemp, chunk);
        pI += chunk;
        pJ += chunk;
        left -= chunk;
    }
    return true;
}

DVoid DValArray::Dump() const
{
    DStringA strDump = GetDumpString();
    strDump.Print();
}

DStringA DValArray::GetDumpString() const
{
    DStringA strRet, strTemp;
    strTemp.Format("DValArray:%p nCount:%u nAlloc:%u\n", (const DVoid*)m_pVoid, m_nCount, m_nAllocated);
    strRet += strTemp;
    return strRet;
}


/////////////////////////////////////////////////////////////////////////////////////////////////
// DStrPairArray

static DBool _StrPairKeyEqualsIgnoreCase(DCStr a, DCStr b)
{
    if (a == b) return true;
    if (a == nullptr || b == nullptr) return false;
    while (*a != '\0' && *b != '\0')
    {
        DUInt8 ca = (DUInt8)*a++;
        DUInt8 cb = (DUInt8)*b++;
        if (ca >= 'A' && ca <= 'Z') ca = (DUInt8)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z') cb = (DUInt8)(cb + ('a' - 'A'));
        if (ca != cb) return false;
    }
    return *a == *b;
}

DStrPairArray::DStrPairArray()
{
    m_pVoid = nullptr;
    m_nCount = 0;
    m_nAllocated = 0;
}

DStrPairArray::~DStrPairArray()
{
    if (m_pVoid != nullptr)
    {
        DFREE(m_pVoid);
        m_pVoid = nullptr;
    }
    m_nCount = 0;
    m_nAllocated = 0;
}

DStrPairArray::DStrPairArray(const DStrPairArray& src) : m_pVoid(nullptr), m_nCount(0), m_nAllocated(0)
{
    // 整块拷贝 (优化): DStrPair 是 POD (两个非拥有指针), 等价于 Add 的逐元素 memcpy。
    DUInt32 n = src.m_nCount;
    if (n > 0 && src.m_pVoid != NULL && alloc_size_ok(n, DSizeOf(DStrPair)))
    {
        m_pVoid = static_cast<DByte*>(DALLOC((DSizeT)n * DSizeOf(DStrPair)));
        if (m_pVoid != NULL)
        {
            DMemCopy(m_pVoid, (DSizeT)n * DSizeOf(DStrPair), src.m_pVoid, (DSizeT)n * DSizeOf(DStrPair));
            m_nCount = n;
            m_nAllocated = n;
        }
    }
}

DStrPairArray& DStrPairArray::operator=(const DStrPairArray& src)
{
    if (this != &src)
    {
        // Empty() 只置 count=0 不释放 buffer; 这里要重新分配, 必须先 DFREE 旧 buffer 防泄漏。
        if (m_pVoid != NULL) { DFREE(m_pVoid); m_pVoid = NULL; }
        m_nCount = 0;
        m_nAllocated = 0;
        DUInt32 n = src.m_nCount;
        if (n > 0 && src.m_pVoid != NULL && alloc_size_ok(n, DSizeOf(DStrPair)))
        {
            m_pVoid = static_cast<DByte*>(DALLOC((DSizeT)n * DSizeOf(DStrPair)));
            if (m_pVoid != NULL)
            {
                DMemCopy(m_pVoid, (DSizeT)n * DSizeOf(DStrPair), src.m_pVoid, (DSizeT)n * DSizeOf(DStrPair));
                m_nCount = n;
                m_nAllocated = n;
            }
        }
    }
    return *this;
}

DBool DStrPairArray::Create(DUInt32 iPreallocSize)
{
    if (m_pVoid != nullptr) return false;

    if (iPreallocSize > 0)
    {
        if (!alloc_size_ok(iPreallocSize, DSizeOf(DStrPair))) return false;  // 溢出保护
        m_pVoid = static_cast<DByte*>(DALLOC((DSizeT)iPreallocSize * DSizeOf(DStrPair)));
        if (m_pVoid == nullptr) return false;
    }
    // iPreallocSize == 0 是合法的"建空"请求, m_pVoid 保持 nullptr。
    m_nCount = 0;
    m_nAllocated = iPreallocSize;
    return true;
}

DVoid DStrPairArray::Empty()
{
    m_nCount = 0;  // NOTE: We keep the memory in place
}

DBool DStrPairArray::IsEmpty() const
{
    return m_nCount == 0;
}

DBool DStrPairArray::Add(const DStrPair* pData)
{
    if (pData == NULL) return false;
    DBool bSelfAlias = (m_pVoid != NULL && (const DByte*)pData >= m_pVoid &&
                        (const DByte*)pData < m_pVoid + (DSizeT)m_nCount * sizeof(DStrPair));
    DSizeT selfOff = bSelfAlias ? (DSizeT)((const DByte*)pData - m_pVoid) : 0;
    if (++m_nCount > m_nAllocated)  // 容量 n 装满 n 个再扩 (旧 >= 提前一格白扩)
    {
        DUInt32 nAllocated = grow_capacity(m_nAllocated, sizeof(DStrPair), 5);
        if (nAllocated == 0)
        {
            --m_nCount;
            return false;
        }
        DByte* pVoid = static_cast<DByte*>(DREALLOC(m_pVoid, (DSizeT)nAllocated * sizeof(DStrPair)));
        if (pVoid != NULL)
        {
            m_nAllocated = nAllocated;
            m_pVoid = pVoid;
            if (bSelfAlias) pData = (const DStrPair*)(m_pVoid + selfOff);
        }
        else
        {
            --m_nCount;
            return false;
        }
    }
    DMemCopy(m_pVoid + ((DSizeT)(m_nCount - 1) * sizeof(DStrPair)), sizeof(DStrPair), pData, sizeof(DStrPair));
    return true;
}

DBool DStrPairArray::Add(DCStr sKey, DCStr sVal)
{
    DStrPair sp;
    sp.key = sKey;
    sp.val = sVal;
    return Add(&sp);
}

DBool DStrPairArray::Remove(DInt32 iIndex, DUInt32 iCount)
{
    if (iIndex < 0 || iCount == 0 || (DUInt64)iIndex + iCount > m_nCount) return false;
    if (iIndex + iCount < m_nCount)
    {
        DMemMove(m_pVoid + ((DSizeT)iIndex * sizeof(DStrPair)), (DSizeT)(m_nCount - iIndex - iCount) * sizeof(DStrPair),
                 m_pVoid + ((DSizeT)(iIndex + iCount) * sizeof(DStrPair)),
                 (DSizeT)(m_nCount - iIndex - iCount) * sizeof(DStrPair));
    }
    m_nCount -= iCount;
    return true;
}

DUInt32 DStrPairArray::GetSize() const
{
    return m_nCount;
}

DVoid* DStrPairArray::GetData()
{
    return static_cast<DVoid*>(m_pVoid);
}

const DVoid* DStrPairArray::GetData() const
{
    return static_cast<const DVoid*>(m_pVoid);
}

DBool DStrPairArray::SetAt(DInt32 iIndex, const DStrPair* pData)
{
    if (pData == NULL || iIndex < 0 || iIndex >= (DInt32)m_nCount) return false;
    DMemMove(m_pVoid + ((DSizeT)iIndex * sizeof(DStrPair)), sizeof(DStrPair), pData, sizeof(DStrPair));
    return true;
}

DInt32 DStrPairArray::Find(DCStr key) const
{
    if (key == nullptr || m_pVoid == nullptr) return -1;
    const DStrPair* pairs = (const DStrPair*)m_pVoid;
    for (DUInt32 i = 0; i < m_nCount; ++i)
    {
        if (pairs[i].key != nullptr && DStdLib::strcmp(pairs[i].key, key) == 0)
        {
            return (DInt32)i;
        }
    }
    return -1;
}

DInt32 DStrPairArray::FindIgnoreCase(DCStr key) const
{
    if (key == nullptr || m_pVoid == nullptr) return -1;
    const DStrPair* pairs = (const DStrPair*)m_pVoid;
    for (DUInt32 i = 0; i < m_nCount; ++i)
    {
        if (pairs[i].key != nullptr && _StrPairKeyEqualsIgnoreCase(pairs[i].key, key))
        {
            return (DInt32)i;
        }
    }
    return -1;
}

DCStr DStrPairArray::GetValue(DCStr key, DCStr defaultVal) const
{
    DInt32 idx = Find(key);
    if (idx < 0) return defaultVal;
    const DStrPair* p = GetAt(idx);
    return (p != nullptr && p->val != nullptr) ? p->val : defaultVal;
}

DCStr DStrPairArray::GetValueIgnoreCase(DCStr key, DCStr defaultVal) const
{
    DInt32 idx = FindIgnoreCase(key);
    if (idx < 0) return defaultVal;
    const DStrPair* p = GetAt(idx);
    return (p != nullptr && p->val != nullptr) ? p->val : defaultVal;
}

DBool DStrPairArray::Set(DCStr key, DCStr value)
{
    if (key == nullptr) return false;
    DInt32 idx = Find(key);
    if (idx >= 0)
    {
        DStrPair* pairs = (DStrPair*)m_pVoid;
        pairs[idx].key = key;
        pairs[idx].val = value;
        // 压缩清理可能通过 Add 引入的同名后续重复项, 保证 Set 后键唯一且保留首次插入位置
        DUInt32 writeIdx = (DUInt32)idx + 1;
        for (DUInt32 readIdx = (DUInt32)idx + 1; readIdx < m_nCount; ++readIdx)
        {
            if (pairs[readIdx].key != nullptr && DStdLib::strcmp(pairs[readIdx].key, key) == 0)
            {
                continue;
            }
            if (writeIdx != readIdx)
            {
                pairs[writeIdx] = pairs[readIdx];
            }
            ++writeIdx;
        }
        m_nCount = writeIdx;
        return true;
    }
    return Add(key, value);
}

DBool DStrPairArray::RemoveByKey(DCStr key)
{
    if (key == nullptr || m_pVoid == nullptr || m_nCount == 0) return false;
    DStrPair* pairs = (DStrPair*)m_pVoid;
    DUInt32 writeIdx = 0;
    for (DUInt32 readIdx = 0; readIdx < m_nCount; ++readIdx)
    {
        if (pairs[readIdx].key != nullptr && DStdLib::strcmp(pairs[readIdx].key, key) == 0)
        {
            continue;
        }
        if (writeIdx != readIdx)
        {
            pairs[writeIdx] = pairs[readIdx];
        }
        ++writeIdx;
    }
    if (writeIdx == m_nCount) return false;
    m_nCount = writeIdx;
    return true;
}

DBool DStrPairArray::Swap(DInt32 i, DInt32 j)
{
    if (i < 0 || i >= (DInt32)m_nCount || j < 0 || j >= (DInt32)m_nCount) return false;
    if (i == j) return true;

    // 栈临时交换 (优化): DStrPair 固定 16B, 旧版竟为此 DALLOC+DFREE 一次堆.
    DStrPair tmp;
    DMemCopy(&tmp, sizeof(DStrPair), m_pVoid + ((DSizeT)i * sizeof(DStrPair)), sizeof(DStrPair));
    DMemCopy(m_pVoid + ((DSizeT)i * sizeof(DStrPair)), sizeof(DStrPair), m_pVoid + ((DSizeT)j * sizeof(DStrPair)),
             sizeof(DStrPair));
    DMemCopy(m_pVoid + ((DSizeT)j * sizeof(DStrPair)), sizeof(DStrPair), &tmp, sizeof(DStrPair));
    return true;
}

DStrPair* DStrPairArray::GetAt(DInt32 iIndex) const
{
    if (iIndex < 0 || iIndex >= (DInt32)m_nCount) return NULL;
    return (DStrPair*)(m_pVoid + ((DSizeT)iIndex * sizeof(DStrPair)));
}

DStrPair* DStrPairArray::operator[](DInt32 iIndex) const
{
    DAssert(iIndex >= 0 && iIndex < (DInt32)m_nCount);
    if (iIndex < 0 || iIndex >= (DInt32)m_nCount) return NULL;  // release 越界保护
    return (DStrPair*)(m_pVoid + ((DSizeT)iIndex * sizeof(DStrPair)));
}

DVoid DStrPairArray::Dump() const
{
    DStringA strDump = GetDumpString();
    strDump.Print();
}

DStringA DStrPairArray::GetDumpString() const
{
    DStringA strRet, strTemp;
    strTemp.Format("DStrPairArray:%p nCount:%u nAlloc:%u\n", (const DVoid*)m_pVoid, m_nCount, m_nAllocated);
    strRet += strTemp;
    for (int i = 0; i < (int)m_nCount; i++)
    {
        DStrPair* pPair = GetAt(i);
        if (pPair != NULL)
        {
            strTemp.Format("%s=%s\n", pPair->key ? pPair->key : "", pPair->val ? pPair->val : "");
            strRet += strTemp;
        }
    }
    return strRet;
}

DStringA DStrPairArray::GetAllKV(DChar cCat) const
{
    DStringA strRet, strTemp;
    for (int i = 0; i < (int)m_nCount; i++)
    {
        DStrPair* pPair = GetAt(i);
        if (pPair != NULL)
        {
            strTemp.Format("%s=%s", pPair->key ? pPair->key : "", pPair->val ? pPair->val : "");
            strRet += strTemp;
        }
        if (i != (int)m_nCount - 1)
        {
            strRet += cCat;
        }
    }
    return strRet;
}
