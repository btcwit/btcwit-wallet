//
//  DMap.cpp
//
//  Created by BTCWit Contributors on 19/01/2018 for Dream.
//  Copyright 2017. All rights reserved.
//

#include "DMap.h"
#include "Base/DMemAlloc.h"
#include "Base/DNew.h"
#include "Base/DStdLib.h"


//////////////////////////////////////////////////////////////////////////////
// DMap

DUInt32 DMap::HashStr(const DStringA& Key)
{
    return HashStrA_V1(Key);
}

DUInt32 DMap::HashKey(DChar* Key)
{
    if (Key == NULL) return 0;
    DUInt32 i = 0;
    DSizeT len = DStdLib::strlen(Key);
    while (len-- > 0)
        i = (i << 5) + i + Key[len];
    return i;
}

DUInt32 DMap::HashStrA(const DStringA& Key)
{
    DUInt32 i = 0;
    DInt32 len = Key.GetDataLength();
    while (len-- > 0)
        i = (i << 5) + i + Key[len];
    return i;
}

// BKDRHash
DUInt32 DMap::HashStrA_V1(const DStringA& Key)
{
    DUInt32 seed = 131;
    DUInt32 hash = 0;
    DUInt32 dwLen = Key.GetDataLength();
    for (DUInt32 i = 0; i < dwLen; ++i)
    {
        hash = hash * seed + (Key[i]);
    }
    return hash;
}

static DUInt32 _HashCStr(DCStr key)
{
    if (key == NULL) return 0;
    DUInt32 seed = 131;
    DUInt32 hash = 0;
    for (DUInt32 i = 0; key[i] != '\0'; ++i)
    {
        hash = hash * seed + key[i];
    }
    return hash;
}

DUInt32 DMap::HashInt(const DInt32 Key)
{
    return (DUInt32)Key;
}


/////////////////////////////////////////////////////////////////////
// DInt2VarMap

DInt2VarMap::DInt2VarMap()
{
    m_nCount = 0;
    m_nBuckets = 0;
    m_aT = nullptr;
}

DInt2VarMap::~DInt2VarMap()
{
    if (m_aT)
    {
        int len = m_nBuckets;
        while (len--)
        {
            DHashVarItem* pItem = m_aT[len];
            while (pItem)
            {
                DHashVarItem* pKill = pItem;
                pItem = pItem->pNext;
                DFREE(pKill);
            }
        }
        DFREE(m_aT);
        m_aT = NULL;
    }
}

// 负载超阈值时就地扩桶: 新桶数组逐节点重链, 不清数据。区别于 Resize(清空语义)。
// OOM 时返回 false, 表照常可用 (只是链变长), 由调用方决定是否忽略。
DBool DInt2VarMap::_Rehash(DInt32 nNewBuckets)
{
    if (nNewBuckets <= m_nBuckets) return true;
    if ((DUInt32)nNewBuckets > 0x3FFFFFFFu / (DUInt32)sizeof(DHashVarItem*)) return false;
    DHashVarItem** aNew = (DHashVarItem**)DALLOC((DUInt32)nNewBuckets * sizeof(DHashVarItem*));
    if (aNew == NULL) return false;
    DMemZero(aNew, (DUInt32)nNewBuckets * sizeof(DHashVarItem*));
    for (DInt32 i = 0; i < m_nBuckets; ++i)
    {
        DHashVarItem* pItem = m_aT[i];
        while (pItem)
        {
            DHashVarItem* pNext = pItem->pNext;
            DUInt32 slot = DMap::HashInt(pItem->Key) % (DUInt32)nNewBuckets;
            pItem->pPrev = NULL;
            pItem->pNext = aNew[slot];
            if (pItem->pNext) pItem->pNext->pPrev = pItem;
            aNew[slot] = pItem;
            pItem = pNext;
        }
    }
    DFREE(m_aT);
    m_aT = aNew;
    m_nBuckets = nNewBuckets;
    return true;
}

// 单桶扩桶上限 —— 到这里还没命中说明 key 分布有问题, 不再翻倍防地址空间耗尽。
static const DInt32 kDMapMaxBuckets = 1 << 26;

DBool DInt2VarMap::Create(DInt32 nSize)
{
    if (nSize < DHASH_SIZEMIN) nSize = DHASH_SIZEMIN;
    if ((DUInt32)nSize > 0x3FFFFFFFu / (DUInt32)DSizeOf(DHashVarItem*)) return false;
    DHashVarItem** aNew = (DHashVarItem**)DALLOC((DSizeT)nSize * DSizeOf(DHashVarItem*));
    if (aNew == nullptr)
    {
        if (m_aT == nullptr)
        {
            m_nBuckets = 0;
            m_nCount = 0;
        }
        return false;
    }
    Resize(0);
    DMemZero(aNew, (DSizeT)nSize * DSizeOf(DHashVarItem*));
    m_aT = aNew;
    m_nBuckets = nSize;
    m_nCount = 0;
    return true;
}

DVoid DInt2VarMap::Resize(DInt32 nSize)
{
    if (m_aT)
    {
        int len = m_nBuckets;
        while (len--)
        {
            DHashVarItem* pItem = m_aT[len];
            while (pItem)
            {
                DHashVarItem* pKill = pItem;
                pItem = pItem->pNext;
                DFREE(pKill);
            }
        }
        DFREE(m_aT);
        m_aT = NULL;
    }

    if (nSize < 0) nSize = 0;
    if (nSize > 0 && (DUInt32)nSize <= 0x3FFFFFFFu / (DUInt32)sizeof(DHashVarItem*))
    {
        m_aT = (DHashVarItem**)DALLOC((DSizeT)nSize * sizeof(DHashVarItem*));
        if (m_aT)
        {
            DMemZero(m_aT, (DSizeT)nSize * sizeof(DHashVarItem*));
        }
        else
        {
            nSize = 0;
        }
    }
    else
    {
        nSize = 0;
    }
    m_nBuckets = nSize;
    m_nCount = 0;
}

DBool DInt2VarMap::Find(DUInt32 key, DVariant* out) const
{
    if (m_nBuckets == 0 || m_aT == NULL || GetSize() == 0) return false;

    // 纯读 —— 旧版命中时做 move-to-front (把节点搬到桶首): Find 声明 const
    // 却在改共享链表结构, 只读并发下是数据竞争, 且每次查找多付一次摘链/回插。
    // 链上无顺序契约, 直接删。
    DUInt32 slot = DMap::HashInt(key) % m_nBuckets;
    for (DHashVarItem* pItem = m_aT[slot]; pItem; pItem = pItem->pNext)
    {
        if (pItem->Key == key)
        {
            if (out)
            {
                out->t = pItem->t;
                out->v = pItem->v;
            }
            return true;
        }
    }
    return false;
}

DBool DInt2VarMap::Contains(DUInt32 key) const
{
    return Find(key, nullptr);
}

DVariant DInt2VarMap::Find(DUInt32 key) const
{
    // 薄 wrapper (台账 §2.8尾注): 哨兵语义建立在新派 Find 之上 —— 命中则
    // v 被覆盖为存储值, 未命中保持 t=0 哨兵 (与老版逐字节一致)。
    DVariant v;
    v.t = 0;
    v.v = 0;
    Find(key, &v);
    return v;
}

DBool DInt2VarMap::Insert(DUInt32 key, DVariant& varData)
{
    if (m_nBuckets == 0 || m_aT == NULL) return false;
    // 存在性判定直接扫桶 —— 旧版拿 Find 的哨兵值判 (v.v!=0||v.t!=0), value
    // 合法为 0/t=0 时被误判"已存在", 这类键永远插不进去. 顺带免去 double-hash.
    DUInt32 slot = DMap::HashInt(key) % m_nBuckets;
    for (DHashVarItem* pExist = m_aT[slot]; pExist; pExist = pExist->pNext)
    {
        if (pExist->Key == key) return false;
    }

    // Add first in bucket
    DHashVarItem* pItem = (DHashVarItem*)DALLOC(sizeof(DHashVarItem));
    //4+4+8+4*2=24 (32 bit)
    //4+4+8+8*2=32 (64 bit)
    // 旧实现没检查 DALLOC 返回 NULL 直接 pItem->Key 解引用 → 段错。DStr2VarMap
    // 同款函数（line 400）有这条检查，DInt2VarMap 漏了。
    if (pItem == NULL) return false;
    pItem->Key = key;
    pItem->t = varData.t;
    pItem->v = varData.v;
    pItem->pPrev = NULL;
    pItem->pNext = m_aT[slot];
    if (pItem->pNext) pItem->pNext->pPrev = pItem;
    m_aT[slot] = pItem;
    m_nCount++;
    // 负载 ≥75% 就地扩桶 (旧版 83 桶定容终身不扩, 过百键退化成逐键扫链)。
    if ((DInt64)m_nCount * 100 >= (DInt64)m_nBuckets * 75 && m_nBuckets < kDMapMaxBuckets)
    {
        (void)_Rehash(m_nBuckets * 2);
    }
    return true;
}

DVariant DInt2VarMap::Set(DUInt32 key, DVariant& varData)
{
    DVariant v;
    v.t = 0;
    v.v = 0;
    if (m_nBuckets == 0 || m_aT == NULL) return v;

    if (GetSize() > 0)
    {
        DUInt32 slot = DMap::HashInt(key) % m_nBuckets;
        // Modify existing item
        for (DHashVarItem* pItem = m_aT[slot]; pItem; pItem = pItem->pNext)
        {
            if (pItem->Key == key)
            {
                v.t = pItem->t;
                v.v = pItem->v;
                pItem->t = varData.t;
                pItem->v = varData.v;
                return v;
            }
        }
    }

    // Set 的契约：返回 key 在被覆盖前的旧值（新插入则返回空 DVariant）。
    // 旧实现 DAssert(bOK) 在 Release 下被 strip 掉，Insert 失败（DALLOC OOM 时
    // 返回 false）会变成"看起来插入成功但其实数据丢了"。Set 签名不返回
    // 错误 bool，没法直接 propagate；明确语义为"alloc 失败时静默 no-op"，
    // 调用方有错误处理需求时直接走 Insert / Find。
    (void)Insert(key, varData);

    return v;
}

DBool DInt2VarMap::Remove(DUInt32 key)
{
    if (m_nBuckets == 0 || m_aT == NULL || GetSize() == 0) return false;

    DUInt32 slot = DMap::HashInt(key) % m_nBuckets;
    DHashVarItem** ppItem = &m_aT[slot];
    while (*ppItem)
    {
        if ((*ppItem)->Key == key)
        {
            DHashVarItem* pKill = *ppItem;
            *ppItem = (*ppItem)->pNext;
            if (*ppItem) (*ppItem)->pPrev = pKill->pPrev;
            DFREE(pKill);
            m_nCount--;
            return true;
        }
        ppItem = &((*ppItem)->pNext);
    }

    return false;
}

DVoid DInt2VarMap::RemoveAll()
{
    if (m_aT && m_nBuckets > 0)
    {
        for (DInt32 i = 0; i < m_nBuckets; ++i)
        {
            DHashVarItem* pItem = m_aT[i];
            while (pItem)
            {
                DHashVarItem* pKill = pItem;
                pItem = pItem->pNext;
                DFREE(pKill);
            }
            m_aT[i] = NULL;
        }
    }
    m_nCount = 0;
}

DInt32 DInt2VarMap::GetSize() const
{
    return m_nCount;
}

DUInt32 DInt2VarMap::GetAt(DInt32 iIndex) const
{
    if (iIndex < 0 || m_nBuckets == 0 || m_aT == NULL || iIndex >= m_nCount || GetSize() == 0) return 0;

    int pos = 0;
    int len = m_nBuckets;
    while (len--)
    {
        for (DHashVarItem* pItem = m_aT[len]; pItem; pItem = pItem->pNext)
        {
            if (pos++ == iIndex)
            {
                return pItem->Key;
            }
        }
    }

    return 0;
}

DUInt32 DInt2VarMap::operator[](DInt32 nIndex) const
{
    return GetAt(nIndex);
}

DVoid DInt2VarMap::Swap(DInt2VarMap& other)
{
    DHashVarItem** tmpT = m_aT;
    DInt32 tmpB = m_nBuckets;
    DInt32 tmpC = m_nCount;
    m_aT = other.m_aT;
    m_nBuckets = other.m_nBuckets;
    m_nCount = other.m_nCount;
    other.m_aT = tmpT;
    other.m_nBuckets = tmpB;
    other.m_nCount = tmpC;
}

DInt2VarMap::DInt2VarMap(DInt2VarMap&& other) : m_aT(other.m_aT), m_nBuckets(other.m_nBuckets), m_nCount(other.m_nCount)
{
    other.m_aT = nullptr;
    other.m_nBuckets = 0;
    other.m_nCount = 0;
}

DInt2VarMap& DInt2VarMap::operator=(DInt2VarMap&& other)
{
    if (this != &other)
    {
        RemoveAll();
        if (m_aT)
        {
            DFREE(m_aT);
            m_aT = NULL;
        }
        m_aT = other.m_aT;
        m_nBuckets = other.m_nBuckets;
        m_nCount = other.m_nCount;
        other.m_aT = nullptr;
        other.m_nBuckets = 0;
        other.m_nCount = 0;
    }
    return *this;
}

DVoid DInt2VarMap::Dump()
{
    if (m_aT == NULL) return;
    [[maybe_unused]] int nCount = 0;
    int len = m_nBuckets;
    while (len--)
    {
        DPrintf("%d ", len);
        for (const DHashVarItem* pItem = m_aT[len]; pItem; pItem = pItem->pNext)
        {
            DPrintf("[%u]->t:%u v:%llu", pItem->Key, pItem->t, pItem->v);
            nCount++;
        }
        DPrintf("\n");
    }
}


//////////////////////////////////////////////////////////////////////////
// DStr2VarMap

DStr2VarMap::DStr2VarMap()
{
    m_aT = nullptr;
    m_nCount = 0;
    m_nBuckets = 0;
}

DStr2VarMap::~DStr2VarMap()
{
    if (m_aT)
    {
        int len = m_nBuckets;
        while (len--)
        {
            DHashSVarItem* pItem = m_aT[len];
            while (pItem)
            {
                DHashSVarItem* pKill = pItem;
                pItem = pItem->pNext;
                pKill->Key.Release();  // 节点是 DALLOC 的裸内存, 键串得自己放 (台账 §2.31)
                DFREE(pKill);
            }
        }
        DFREE(m_aT);
        m_aT = NULL;
    }
}

DBool DStr2VarMap::Create(DInt32 nSize)
{
    if (nSize < DHASH_SIZEMIN) nSize = DHASH_SIZEMIN;
    if ((DUInt32)nSize > 0x3FFFFFFFu / (DUInt32)DSizeOf(DHashSVarItem*)) return false;
    DHashSVarItem** aNew = (DHashSVarItem**)DALLOC((DSizeT)nSize * DSizeOf(DHashSVarItem*));
    if (aNew == NULL)
    {
        if (m_aT == NULL)
        {
            m_nBuckets = 0;
            m_nCount = 0;
        }
        return false;
    }
    Resize(0);
    DMemZero(aNew, (DSizeT)nSize * DSizeOf(DHashSVarItem*));
    m_aT = aNew;
    m_nBuckets = nSize;
    m_nCount = 0;
    return true;
}

DVoid DStr2VarMap::Resize(DInt32 nSize)
{
    if (m_aT)
    {
        int len = m_nBuckets;
        while (len--)
        {
            DHashSVarItem* pItem = m_aT[len];
            while (pItem)
            {
                DHashSVarItem* pKill = pItem;
                pItem = pItem->pNext;
                pKill->Key.Release();  // 节点是 DALLOC 的裸内存, 键串得自己放 (台账 §2.31)
                DFREE(pKill);
            }
        }
        DFREE(m_aT);
        m_aT = NULL;
    }

    if (nSize < 0) nSize = 0;
    if (nSize > 0 && (DUInt32)nSize <= 0x3FFFFFFFu / (DUInt32)sizeof(DHashSVarItem*))
    {
        m_aT = (DHashSVarItem**)DALLOC((DSizeT)nSize * sizeof(DHashSVarItem*));
        if (m_aT != NULL)
        {
            DMemZero(m_aT, (DSizeT)nSize * sizeof(DHashSVarItem*));
        }
        else
        {
            nSize = 0;
        }
    }
    else
    {
        nSize = 0;
    }
    m_nBuckets = nSize;
    m_nCount = 0;
}

DBool DStr2VarMap::_Rehash(DInt32 nNewBuckets)
{
    if (nNewBuckets <= m_nBuckets) return true;
    if ((DUInt32)nNewBuckets > 0x3FFFFFFFu / (DUInt32)sizeof(DHashSVarItem*)) return false;
    DHashSVarItem** aNew = (DHashSVarItem**)DALLOC((DUInt32)nNewBuckets * sizeof(DHashSVarItem*));
    if (aNew == NULL) return false;
    DMemZero(aNew, (DUInt32)nNewBuckets * sizeof(DHashSVarItem*));
    for (DInt32 i = 0; i < m_nBuckets; ++i)
    {
        DHashSVarItem* pItem = m_aT[i];
        while (pItem)
        {
            DHashSVarItem* pNext = pItem->pNext;
            DUInt32 slot = DMap::HashStr(pItem->Key) % (DUInt32)nNewBuckets;
            pItem->pPrev = NULL;
            pItem->pNext = aNew[slot];
            if (pItem->pNext) pItem->pNext->pPrev = pItem;
            aNew[slot] = pItem;
            pItem = pNext;
        }
    }
    DFREE(m_aT);
    m_aT = aNew;
    m_nBuckets = nNewBuckets;
    return true;
}

DBool DStr2VarMap::Insert(DCStr key, DVariant& varData)
{
    if (key == NULL || m_nBuckets == 0 || m_aT == NULL) return false;
    // 同 DInt2VarMap::Insert — 存在性判定直接扫桶, 不靠 Find 的哨兵值.
    DUInt32 slot = _HashCStr(key) % m_nBuckets;
    for (DHashSVarItem* pExist = m_aT[slot]; pExist; pExist = pExist->pNext)
    {
        if (DStdLib::strcmp(pExist->Key, key) == 0) return false;
    }

    // Add first in bucket
    DHashSVarItem* pItem = (DHashSVarItem*)DALLOC(sizeof(DHashSVarItem));
    if (pItem == NULL) return false;

    pItem->Key.Init();
    pItem->Key = key;
    if (key[0] != '\0' && pItem->Key.IsEmpty())
    {
        pItem->Key.Release();
        DFREE(pItem);
        return false;
    }
    pItem->t = varData.t;
    pItem->v = varData.v;
    pItem->pPrev = NULL;
    pItem->pNext = m_aT[slot];
    if (pItem->pNext) pItem->pNext->pPrev = pItem;
    m_aT[slot] = pItem;
    m_nCount++;
    // 负载 ≥75% 就地扩桶 —— 同 DInt2VarMap::Insert。
    if ((DInt64)m_nCount * 100 >= (DInt64)m_nBuckets * 75 && m_nBuckets < kDMapMaxBuckets)
    {
        (void)_Rehash(m_nBuckets * 2);
    }
    return true;
}

DBool DStr2VarMap::Remove(DCStr key)
{
    if (key == NULL || m_nBuckets == 0 || m_aT == NULL || GetSize() == 0) return false;

    DUInt32 slot = _HashCStr(key) % m_nBuckets;
    DHashSVarItem** ppItem = &m_aT[slot];
    while (*ppItem)
    {
        if (DStdLib::strcmp((*ppItem)->Key, key) == 0)
        {
            DHashSVarItem* pKill = *ppItem;
            *ppItem = (*ppItem)->pNext;
            if (*ppItem) (*ppItem)->pPrev = pKill->pPrev;
            pKill->Key.Release();  // 同析构 (台账 §2.31)
            DFREE(pKill);
            m_nCount--;
            return true;
        }
        ppItem = &((*ppItem)->pNext);
    }

    return false;
}

DVoid DStr2VarMap::RemoveAll()
{
    if (m_aT && m_nBuckets > 0)
    {
        for (DInt32 i = 0; i < m_nBuckets; ++i)
        {
            DHashSVarItem* pItem = m_aT[i];
            while (pItem)
            {
                DHashSVarItem* pKill = pItem;
                pItem = pItem->pNext;
                pKill->Key.Release();
                DFREE(pKill);
            }
            m_aT[i] = NULL;
        }
    }
    m_nCount = 0;
}

DVariant DStr2VarMap::Set(DCStr key, DVariant& varData)
{
    DVariant v;
    v.t = 0;
    v.v = 0;
    if (key == NULL || m_nBuckets == 0 || m_aT == NULL) return v;

    if (GetSize() > 0)
    {
        DUInt32 slot = _HashCStr(key) % m_nBuckets;
        // Modify existing item
        for (DHashSVarItem* pItem = m_aT[slot]; pItem; pItem = pItem->pNext)
        {
            if (DStdLib::strcmp(pItem->Key, key) == 0)
            {
                v.t = pItem->t;
                v.v = pItem->v;
                pItem->t = varData.t;
                pItem->v = varData.v;
                return v;
            }
        }
    }

    // 同 DInt2VarMap::Set：alloc 失败时静默 no-op，调用方需要错误反馈直接走 Insert。
    (void)Insert(key, varData);
    return v;
}

DBool DStr2VarMap::Find(DCStr key, DVariant* out) const
{
    if (key == NULL || m_nBuckets == 0 || m_aT == NULL || GetSize() == 0) return false;

    DUInt32 slot = _HashCStr(key) % m_nBuckets;
    for (DHashSVarItem* pItem = m_aT[slot]; pItem; pItem = pItem->pNext)
    {
        if (DStdLib::strcmp(pItem->Key, key) == 0)
        {
            // 去 move-to-front: 同 DInt2VarMap::Find 的注释。
            if (out)
            {
                out->t = pItem->t;
                out->v = pItem->v;
            }
            return true;
        }
    }
    return false;
}

DBool DStr2VarMap::Contains(DCStr key) const
{
    return Find(key, nullptr);
}

DVariant DStr2VarMap::Find(DCStr key) const
{
    // 薄 wrapper: 哨兵语义建立在新派 Find 之上 (同 DInt2VarMap::Find)。
    DVariant v;
    v.t = 0;
    v.v = 0;
    Find(key, &v);
    return v;
}

DInt32 DStr2VarMap::GetSize() const
{
    return m_nCount;
}

DCStr DStr2VarMap::GetAt(DInt32 iIndex) const
{
    if (iIndex < 0 || m_nBuckets == 0 || m_aT == NULL || iIndex >= m_nCount || GetSize() == 0) return NULL;

    int pos = 0;
    int len = m_nBuckets;
    while (len--)
    {
        for (DHashSVarItem* pItem = m_aT[len]; pItem; pItem = pItem->pNext)
        {
            if (pos++ == iIndex)
            {
                return pItem->Key;
            }
        }
    }

    return NULL;
}

DCStr DStr2VarMap::operator[](int nIndex) const
{
    return GetAt(nIndex);
}

DVoid DStr2VarMap::Swap(DStr2VarMap& other)
{
    DHashSVarItem** tmpT = m_aT;
    int tmpB = m_nBuckets;
    int tmpC = m_nCount;
    m_aT = other.m_aT;
    m_nBuckets = other.m_nBuckets;
    m_nCount = other.m_nCount;
    other.m_aT = tmpT;
    other.m_nBuckets = tmpB;
    other.m_nCount = tmpC;
}

DStr2VarMap::DStr2VarMap(DStr2VarMap&& other) : m_aT(other.m_aT), m_nBuckets(other.m_nBuckets), m_nCount(other.m_nCount)
{
    other.m_aT = nullptr;
    other.m_nBuckets = 0;
    other.m_nCount = 0;
}

DStr2VarMap& DStr2VarMap::operator=(DStr2VarMap&& other)
{
    if (this != &other)
    {
        RemoveAll();
        if (m_aT)
        {
            DFREE(m_aT);
            m_aT = NULL;
        }
        m_aT = other.m_aT;
        m_nBuckets = other.m_nBuckets;
        m_nCount = other.m_nCount;
        other.m_aT = nullptr;
        other.m_nBuckets = 0;
        other.m_nCount = 0;
    }
    return *this;
}

DVoid DStr2VarMap::Dump()
{
    if (m_aT == NULL) return;
    [[maybe_unused]] int nCount = 0;
    int len = m_nBuckets;
    while (len--)
    {
        DPrintf("%d ", len);
        for (const DHashSVarItem* pItem = m_aT[len]; pItem; pItem = pItem->pNext)
        {
            DPrintf("[%s]->t:%u v:%llu", pItem->Key.GetStr(), pItem->t, pItem->v);
            nCount++;
        }
        DPrintf("\n");
    }
}


//////////////////////////////////////////////////////////////////////
//  DStrPtrMap

DStrPtrMap::DStrPtrMap(DInt32 nSize) : m_nCount(0)
{
    if (nSize < 16) nSize = 16;
    if ((DUInt32)nSize > 0x3FFFFFFFu / (DUInt32)sizeof(DStrPtrItem*))
    {
        m_nBuckets = 0;
        m_aT = NULL;
        return;
    }
    m_aT = (DStrPtrItem**)DALLOC((DSizeT)nSize * sizeof(DStrPtrItem*));
    if (m_aT != NULL)
    {
        DMemZero(m_aT, (DSizeT)nSize * sizeof(DStrPtrItem*));
        m_nBuckets = nSize;
    }
    else
    {
        m_nBuckets = 0;
    }
}

DStrPtrMap::~DStrPtrMap()
{
    if (m_aT)
    {
        DInt32 len = m_nBuckets;
        while (len--)
        {
            DStrPtrItem* pItem = m_aT[len];
            while (pItem)
            {
                DStrPtrItem* pKill = pItem;
                pItem = pItem->pNext;
                pKill->~DStrPtrItem();
                DFREE(pKill);
            }
        }
        DFREE(m_aT);
        m_aT = NULL;
    }
}

DVoid DStrPtrMap::Resize(DInt32 nSize)
{
    if (m_aT)
    {
        DInt32 len = m_nBuckets;
        while (len--)
        {
            DStrPtrItem* pItem = m_aT[len];
            while (pItem)
            {
                DStrPtrItem* pKill = pItem;
                pItem = pItem->pNext;
                pKill->~DStrPtrItem();
                DFREE(pKill);
            }
        }
        DFREE(m_aT);
        m_aT = NULL;
    }

    if (nSize < 0) nSize = 0;
    if (nSize > 0 && (DUInt32)nSize <= 0x3FFFFFFFu / (DUInt32)sizeof(DStrPtrItem*))
    {
        m_aT = (DStrPtrItem**)DALLOC((DSizeT)nSize * sizeof(DStrPtrItem*));
        if (m_aT != NULL)
        {
            DMemZero(m_aT, (DSizeT)nSize * sizeof(DStrPtrItem*));
        }
        else
        {
            nSize = 0;
        }
    }
    else
    {
        nSize = 0;
    }
    m_nBuckets = nSize;
    m_nCount = 0;
}

DBool DStrPtrMap::Find(DCStr key, DVoid** out) const
{
    if (key == NULL || m_nBuckets == 0 || m_aT == NULL || GetSize() == 0) return false;

    DUInt32 slot = DMap::HashKey((DChar*)key) % m_nBuckets;
    for (DStrPtrItem* pItem = m_aT[slot]; pItem; pItem = pItem->pNext)
    {
        if (DStdLib::strcmp(pItem->Key, key) == 0)
        {
            // 去 move-to-front: 同 DInt2VarMap::Find 的注释。
            if (out) *out = pItem->Data;
            return true;
        }
    }
    return false;
}

DBool DStrPtrMap::Contains(DCStr key) const
{
    return Find(key, nullptr);
}

DVoid* DStrPtrMap::Find(DCStr key) const
{
    // 薄 wrapper: 老版 "NULL = 未找到" 与 "存的 NULL" 不可分 —— 新派 Find
    // 用返回值区分, 老语义 (NULL 时返 NULL) 逐字节一致。
    DVoid* p = NULL;
    Find(key, &p);
    return p;
}

DBool DStrPtrMap::_Rehash(DInt32 nNewBuckets)
{
    if (nNewBuckets <= m_nBuckets) return true;
    if ((DUInt32)nNewBuckets > 0x3FFFFFFFu / (DUInt32)sizeof(DStrPtrItem*)) return false;
    DStrPtrItem** aNew = (DStrPtrItem**)DALLOC((DSizeT)nNewBuckets * sizeof(DStrPtrItem*));
    if (aNew == NULL) return false;
    DMemZero(aNew, (DUInt32)nNewBuckets * sizeof(DStrPtrItem*));
    for (DInt32 i = 0; i < m_nBuckets; ++i)
    {
        DStrPtrItem* pItem = m_aT[i];
        while (pItem)
        {
            DStrPtrItem* pNext = pItem->pNext;
            DUInt32 slot = DMap::HashKey(pItem->Key.GetStr()) % (DUInt32)nNewBuckets;
            pItem->pPrev = NULL;
            pItem->pNext = aNew[slot];
            if (pItem->pNext) pItem->pNext->pPrev = pItem;
            aNew[slot] = pItem;
            pItem = pNext;
        }
    }
    DFREE(m_aT);
    m_aT = aNew;
    m_nBuckets = nNewBuckets;
    return true;
}

DBool DStrPtrMap::Insert(DCStr key, DVoid* pData)
{
    if (key == NULL || m_nBuckets == 0 || m_aT == NULL) return false;
    // 存在性判定直接扫桶 —— 旧版 `if (Find(key))` 把 Data==NULL 的已存在键当成
    // 不存在, 同 key 二次插入会在链上挂两份.
    DUInt32 slot = DMap::HashKey((DChar*)key) % m_nBuckets;
    for (DStrPtrItem* pExist = m_aT[slot]; pExist; pExist = pExist->pNext)
    {
        if (DStdLib::strcmp(pExist->Key, key) == 0) return false;
    }

    DStrPtrItem* pItem = (DStrPtrItem*)DALLOC(sizeof(DStrPtrItem));
    if (pItem == NULL) return false;
    DNewAt(pItem) DStrPtrItem();
    pItem->Key = key;
    if (key[0] != '\0' && pItem->Key.IsEmpty())
    {
        pItem->~DStrPtrItem();
        DFREE(pItem);
        return false;
    }
    pItem->Data = pData;
    pItem->pPrev = NULL;
    pItem->pNext = m_aT[slot];
    if (pItem->pNext) pItem->pNext->pPrev = pItem;
    m_aT[slot] = pItem;
    m_nCount++;
    // 负载 ≥75% 就地扩桶 —— 同 DInt2VarMap::Insert。
    if ((DInt64)m_nCount * 100 >= (DInt64)m_nBuckets * 75 && m_nBuckets < kDMapMaxBuckets)
    {
        (void)_Rehash(m_nBuckets * 2);
    }
    return true;
}

DVoid* DStrPtrMap::Set(DCStr key, DVoid* pData)
{
    if (key == NULL || m_nBuckets == 0 || m_aT == NULL) return NULL;

    if (GetSize() > 0)
    {
        DUInt32 slot = DMap::HashKey((DChar*)key) % m_nBuckets;
        for (DStrPtrItem* pItem = m_aT[slot]; pItem; pItem = pItem->pNext)
        {
            if (DStdLib::strcmp(pItem->Key, key) == 0)
            {
                DVoid* pOldData = pItem->Data;
                pItem->Data = pData;
                return pOldData;
            }
        }
    }

    (void)Insert(key, pData);

    return NULL;
}

DBool DStrPtrMap::Remove(DCStr key)
{
    if (key == NULL || m_nBuckets == 0 || m_aT == NULL || GetSize() == 0) return false;

    DUInt32 slot = DMap::HashKey((DChar*)key) % m_nBuckets;
    DStrPtrItem** ppItem = &m_aT[slot];
    while (*ppItem)
    {
        if (DStdLib::strcmp((*ppItem)->Key, key) == 0)
        {
            DStrPtrItem* pKill = *ppItem;
            *ppItem = (*ppItem)->pNext;
            if (*ppItem) (*ppItem)->pPrev = pKill->pPrev;
            pKill->~DStrPtrItem();
            DFREE(pKill);
            m_nCount--;
            return true;
        }
        ppItem = &((*ppItem)->pNext);
    }

    return false;
}

DVoid DStrPtrMap::Swap(DStrPtrMap& other)
{
    DStrPtrItem** tmpT = m_aT;
    DInt32 tmpB = m_nBuckets;
    DInt32 tmpC = m_nCount;
    m_aT = other.m_aT;
    m_nBuckets = other.m_nBuckets;
    m_nCount = other.m_nCount;
    other.m_aT = tmpT;
    other.m_nBuckets = tmpB;
    other.m_nCount = tmpC;
}

DStrPtrMap::DStrPtrMap(DStrPtrMap&& other) : m_aT(other.m_aT), m_nBuckets(other.m_nBuckets), m_nCount(other.m_nCount)
{
    other.m_aT = nullptr;
    other.m_nBuckets = 0;
    other.m_nCount = 0;
}

DStrPtrMap& DStrPtrMap::operator=(DStrPtrMap&& other)
{
    if (this != &other)
    {
        RemoveAll();
        if (m_aT)
        {
            DFREE(m_aT);
            m_aT = NULL;
        }
        m_aT = other.m_aT;
        m_nBuckets = other.m_nBuckets;
        m_nCount = other.m_nCount;
        other.m_aT = nullptr;
        other.m_nBuckets = 0;
        other.m_nCount = 0;
    }
    return *this;
}

DVoid DStrPtrMap::RemoveAll()
{
    if (m_aT && m_nBuckets > 0)
    {
        for (DInt32 i = 0; i < m_nBuckets; ++i)
        {
            DStrPtrItem* pItem = m_aT[i];
            while (pItem)
            {
                DStrPtrItem* pKill = pItem;
                pItem = pItem->pNext;
                pKill->~DStrPtrItem();
                DFREE(pKill);
            }
            m_aT[i] = NULL;
        }
    }
    m_nCount = 0;
}

DUInt32 DStrPtrMap::GetSize() const
{
    return (DUInt32)m_nCount;
}

DCStr DStrPtrMap::GetAt(DInt32 iIndex) const
{
    if (iIndex < 0 || m_nBuckets == 0 || m_aT == NULL || iIndex >= (DInt32)m_nCount || GetSize() == 0) return NULL;

    DInt32 pos = 0;
    DInt32 len = m_nBuckets;
    while (len--)
    {
        for (DStrPtrItem* pItem = m_aT[len]; pItem; pItem = pItem->pNext)
        {
            if (pos++ == iIndex)
            {
                return pItem->Key;
            }
        }
    }

    return NULL;
}

DCStr DStrPtrMap::operator[](DInt32 nIndex) const
{
    return GetAt(nIndex);
}
