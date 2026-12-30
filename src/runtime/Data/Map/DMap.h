//
//  DMap.h
//
//  Created by BTCWit Contributors on 19/01/2018 for Dream.
//  Copyright 2017. All rights reserved.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"

#define DHASH_SIZEMIN 5
#define DHASH_SIZEDEFAULT 83


//1
class DAPI DMap
{
public:
    static DUInt32 HashInt(const DInt32 Key);
    static DUInt32 HashKey(DChar* Key);
    static DUInt32 HashStr(const DStringA& Key);

private:
    static DUInt32 HashStrA(const DStringA& Key);
    static DUInt32 HashStrA_V1(const DStringA& Key);
};


//4+4+8+4*2=24(32 bit)
//4+4+8+8*2=32(64 bit)
typedef struct tagDHashVarItem
{
    DUInt32 Key;
    DUInt32 t;
    DUInt64 v;
    struct tagDHashVarItem* pPrev;
    struct tagDHashVarItem* pNext;
} DHashVarItem;

//4+4+4=12 (32 bit)
//8+4+4=16 (64 bit)
class DAPI DInt2VarMap
{
public:
    explicit DInt2VarMap();
    ~DInt2VarMap();
    DBool Create(DInt32 nSize = DHASH_SIZEDEFAULT);
    DVoid Resize(DInt32 nSize = DHASH_SIZEDEFAULT);
    DVariant Find(DUInt32 key) const;
    // 新派四件套 (台账 §2.8尾注): 找到返 true 且值拷入 *out (out 可 NULL = 仅判存);
    // 不依赖 t=0 哨兵, 存过 t=0 的键也能正确命中。
    DBool Find(DUInt32 key, DVariant* out) const;
    DBool Contains(DUInt32 key) const;
    DBool Insert(DUInt32 key, DVariant& varData);
    DVariant Set(DUInt32 key, DVariant& varData);
    DBool Remove(DUInt32 key);
    DVoid RemoveAll();
    DInt32 GetSize() const;
    DUInt32 GetAt(DInt32 iIndex) const;
    DUInt32 operator[](DInt32 nIndex) const;
    DVoid Dump();

    // O(1) 交换两个容器的内部状态 (指针交换, 不拷贝数据)。
    DVoid Swap(DInt2VarMap& other);

    // move: 窃取源内部指针, 源变空壳。
    DInt2VarMap(DInt2VarMap&& other);
    DInt2VarMap& operator=(DInt2VarMap&& other);

protected:
    // 负载超阈值时就地扩桶: 新桶数组逐节点重链, 不清数据 (区别于 Resize 的
    // 清空语义)。Insert 内部自动触发。
    DBool _Rehash(DInt32 nNewBuckets);

    DHashVarItem** m_aT;
    DInt32 m_nBuckets;
    DInt32 m_nCount;

    D_DISALLOW_COPY_AND_ASSIGN(DInt2VarMap)
};


//8+8+4+4=24 (32 bit)
//8+8+8+8+8=40 (64 bit)
typedef struct tagDHashSVarItem
{
    DStringA Key;
    DUInt32 t;
    DUInt64 v;
    struct tagDHashSVarItem* pPrev;
    struct tagDHashSVarItem* pNext;
} DHashSVarItem;

class DAPI DStr2VarMap
{
public:
    explicit DStr2VarMap();
    ~DStr2VarMap();

    DBool Create(DInt32 nSize = DHASH_SIZEDEFAULT);
    DVoid Resize(DInt32 nSize = DHASH_SIZEDEFAULT);
    DBool Insert(DCStr key, DVariant& varData);
    DBool Remove(DCStr key);
    DVoid RemoveAll();
    DVariant Set(DCStr key, DVariant& varData);
    DVariant Find(DCStr key) const;
    // 新派四件套: 同 DInt2VarMap::Find(key, out) / Contains。
    DBool Find(DCStr key, DVariant* out) const;
    DBool Contains(DCStr key) const;

public:
    DInt32 GetSize() const;
    DCStr GetAt(DInt32 iIndex) const;
    DCStr operator[](int nIndex) const;
    DVoid Dump();

    // O(1) 交换 (同 DInt2VarMap::Swap)。
    DVoid Swap(DStr2VarMap& other);

    // move: 窃取源内部指针, 源变空壳。
    DStr2VarMap(DStr2VarMap&& other);
    DStr2VarMap& operator=(DStr2VarMap&& other);

protected:
    // 同 DInt2VarMap::_Rehash —— 就地非破坏扩桶, Insert 内部触发。
    DBool _Rehash(DInt32 nNewBuckets);

    DHashSVarItem** m_aT;
    int m_nBuckets;
    int m_nCount;

    D_DISALLOW_COPY_AND_ASSIGN(DStr2VarMap)
};


typedef struct tagDStrPtrItem
{
    DStringA Key;
    DVoid* Data;
    struct tagDStrPtrItem* pPrev;
    struct tagDStrPtrItem* pNext;
} DStrPtrItem;

class DAPI DStrPtrMap
{
public:
    explicit DStrPtrMap(DInt32 nSize = 83);
    ~DStrPtrMap();

    DVoid Resize(DInt32 nSize = 83);
    DVoid* Find(DCStr key) const;
    // 新派四件套: 找到返 true 且指针拷入 *out (out 可 NULL) —— 老版无法区分
    // "存的 NULL" 与 "未找到"。
    DBool Find(DCStr key, DVoid** out) const;
    DBool Contains(DCStr key) const;
    DBool Insert(DCStr key, DVoid* pData);
    DVoid* Set(DCStr key, DVoid* pData);
    DBool Remove(DCStr key);
    DVoid RemoveAll();
    DUInt32 GetSize() const;
    DCStr GetAt(DInt32 iIndex) const;
    DCStr operator[](DInt32 nIndex) const;

    // O(1) 交换 (同 DInt2VarMap::Swap)。
    DVoid Swap(DStrPtrMap& other);

    // move: 窃取源内部指针, 源变空壳。
    DStrPtrMap(DStrPtrMap&& other);
    DStrPtrMap& operator=(DStrPtrMap&& other);

protected:
    // 同 DInt2VarMap::_Rehash —— 就地非破坏扩桶, Insert 内部触发。
    DBool _Rehash(DInt32 nNewBuckets);

    DStrPtrItem** m_aT;
    DInt32 m_nBuckets;
    DInt32 m_nCount;

    D_DISALLOW_COPY_AND_ASSIGN(DStrPtrMap)
};
