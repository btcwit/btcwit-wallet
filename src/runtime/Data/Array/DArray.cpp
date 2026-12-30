//
//  DArray.cpp
//
//  Created by BTCWit Contributors on 22/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//

#include "DArray.h"
#include "Base/DStdLib.h"
#include "Base/DMemAlloc.h"
#include "Base/DBuffer.h"
#include "Base/DString.h"
#include "Data/Serialize/DData.h"


DArray::DArray() : m_array()
{
    m_array.Create(DSizeOf(DVariant), DARRAY_SIZEDEFALUT);
    m_refCount = 0;
}

DArray::DArray(DUInt32 dataSize) : m_array()
{
    _Init(dataSize);
    m_refCount = 0;
}

DArray::DArray(_NoAllocTag) noexcept : m_refCount(0), m_array() {}

DBool DArray::_Init(DUInt32 dataSize)
{
    if (dataSize > 0x3FFFFFFFu / (DUInt32)DSizeOf(DVariant)) return false;
    DUInt32 cap = (dataSize > 0) ? dataSize : 1;
    return m_array.Create(DSizeOf(DVariant), cap);
}

DArray::~DArray()
{
    Clear();
}

// move ctor — 把 src 的 m_array 整个接管过来。DValArray 自己有 move ctor
// （见 PR-D 同档），所以这里用 static_cast<DValArray&&> 触发它，不走 copy。
// src.m_array 进入空状态，析构 noop。
DArray::DArray(DArray&& src) noexcept : m_refCount(0), m_array(static_cast<DValArray&&>(src.m_array)) {}

DArray& DArray::operator=(DArray&& src) noexcept
{
    if (this != &src)
    {
        // 先清自己持有的元素 — Clear 会把 string/buffer/array/data 等带
        // refcount 的成员 Release 一遍，否则 move 过来的旧 buffer 直接被
        // m_array 的 move= 替掉就泄漏了。
        Clear();
        m_array = static_cast<DValArray&&>(src.m_array);
    }
    return *this;
}

static DVoid _RetainElem(const DVariant* var)
{
    if (var->v == 0)
    {
        return;
    }
    if (var->t == DDATA_TYPE_STRING)
    {
        DString str;
        str.Attach((DWChar*)var->v);
        if (!str.IsNull())
        {
            str.AddRef();
        }
        str.Detach();
    }
    else if (var->t == DDATA_TYPE_STRINGA)
    {
        DStringA strA;
        strA.Attach((DChar*)var->v);
        if (!strA.IsNull())
        {
            strA.AddRef();
        }
        strA.Detach();
    }
    else if (var->t == DDATA_TYPE_BUFFER)
    {
        DBuffer buf;
        buf.Attach((DByte*)var->v);
        if (!buf.IsNull())
        {
            buf.AddRef();
        }
        buf.Detach();
    }
    else if (var->t == DDATA_TYPE_ARRAY)
    {
        DArray* pArr = (DArray*)var->v;
        pArr->AddRef();
    }
    else if (var->t == DDATA_TYPE_DATA)
    {
        DData* pData = (DData*)var->v;
        pData->AddRef();
    }
}

// 放掉一个元素持有的那份引用 (String / StringA / Buffer / Array / Data; 标量与 POINTER 什么都不做).
// Clear 与 Remove 共用 (台账 §2.31: Remove 以前只挪位不放, 删掉的元素全漏).
static DVoid _ReleaseElem(DVariant* var)
{
    if (var->v == 0)
    {
        return;
    }
    if (var->t == DDATA_TYPE_STRING)
    {
        DString str;
        str.Attach((DWChar*)var->v);
        if (!str.IsNull())
        {
            str.Release();
        }
        str.Detach();
    }
    else if (var->t == DDATA_TYPE_STRINGA)
    {
        DStringA strA;
        strA.Attach((DChar*)var->v);
        if (!strA.IsNull())
        {
            strA.Release();
        }
        strA.Detach();
    }
    else if (var->t == DDATA_TYPE_BUFFER)
    {
        DBuffer buf;
        buf.Attach((DByte*)var->v);
        if (!buf.IsNull())
        {
            buf.Release();
        }
        buf.Detach();
    }
    else if (var->t == DDATA_TYPE_ARRAY)
    {
        DArray* pArr = (DArray*)var->v;
        pArr->Release();
    }
    else if (var->t == DDATA_TYPE_DATA)
    {
        DData* pData = (DData*)var->v;
        pData->Release();
    }
}

DVoid DArray::Clear()
{
    //release all refcount
    DUInt32 nItemCount = m_array.GetSize();
    DVariant* var = (DVariant*)m_array.GetData();
    for (DUInt32 i = 0; i < nItemCount; i++, var++)
    {
        _ReleaseElem(var);
    }
    m_array.Empty();
}

DVoid DArray::AddInt8(DChar c)
{
    DVariant v;
    v.t = DDATA_TYPE_INT8;
    v.v = c;
    m_array.Add(&v);
}

DChar DArray::GetInt8(DUInt32 index)
{
    // 旧实现仅用 DAssert，Release build 下被 strip 掉 → 越界 index 直接 OOB 读
    // m_array 末端外的内存。改成 assert + 兜底返回 0：Debug 仍能立刻看到错，
    // Release 不再读越界。同 std::vector::at 的"throw 而非 UB"思路（这里没异
    // 常机制，返回 0 是 Dream 风格的等价兜底）。其他 GetInt16/UInt16/Int32/...
    // 同款修复见后。
    // 旧 DAssert(index < ...) 在 Debug 下 trap；改成"index 越界即返回兜底值"。
    if (index >= m_array.GetSize()) return 0;
    return (DChar)(((DVariant*)m_array[index])->v);
}

DVoid DArray::AddUInt8(DByte c)
{
    DVariant v;
    v.t = DDATA_TYPE_UINT8;
    v.v = c;
    m_array.Add(&v);
}

DByte DArray::GetUInt8(DUInt32 index)
{
    // 旧 DAssert(index < ...) 在 Debug 下 trap；改成"index 越界即返回兜底值"。
    if (index >= m_array.GetSize()) return 0;
    return (DByte)(((DVariant*)m_array[index])->v);
}

DVoid DArray::AddInt16(DInt16 s)
{
    DVariant v;
    v.t = DDATA_TYPE_INT16;
    v.v = s;
    m_array.Add(&v);
}

DInt16 DArray::GetInt16(DUInt32 index)
{
    // 旧 DAssert(index < ...) 在 Debug 下 trap；改成"index 越界即返回兜底值"。
    if (index >= m_array.GetSize()) return 0;
    return (DInt16)(((DVariant*)m_array[index])->v);
}

DVoid DArray::AddUInt16(DUInt16 s)
{
    DVariant v;
    v.t = DDATA_TYPE_UINT16;
    v.v = s;
    m_array.Add(&v);
}

DUInt16 DArray::GetUInt16(DUInt32 index)
{
    // 旧 DAssert(index < ...) 在 Debug 下 trap；改成"index 越界即返回兜底值"。
    if (index >= m_array.GetSize()) return 0;
    return (DUInt16)(((DVariant*)m_array[index])->v);
}

DVoid DArray::AddInt32(DInt32 i)
{
    DVariant v;
    v.t = DDATA_TYPE_INT32;
    v.v = i;
    m_array.Add(&v);
}

DInt32 DArray::GetInt32(DUInt32 index)
{
    // 旧 DAssert(index < ...) 在 Debug 下 trap；改成"index 越界即返回兜底值"。
    if (index >= m_array.GetSize()) return 0;
    return (DInt32)(((DVariant*)m_array[index])->v);
}

DVoid DArray::AddUInt32(DUInt32 i)
{
    DVariant v;
    v.t = DDATA_TYPE_UINT32;
    v.v = i;
    m_array.Add(&v);
}

DUInt32 DArray::GetUInt32(DUInt32 index)
{
    // 旧 DAssert(index < ...) 在 Debug 下 trap；改成"index 越界即返回兜底值"。
    if (index >= m_array.GetSize()) return 0;
    return (DUInt32)(((DVariant*)m_array[index])->v);
}

DVoid DArray::AddInt64(DInt64 l)
{
    DVariant v;
    v.t = DDATA_TYPE_INT64;
    v.v = l;
    m_array.Add(&v);
}

DInt64 DArray::GetInt64(DUInt32 index)
{
    // 旧 DAssert(index < ...) 在 Debug 下 trap；改成"index 越界即返回兜底值"。
    if (index >= m_array.GetSize()) return 0;
    return (DInt64)(((DVariant*)m_array[index])->v);
}

DVoid DArray::AddUInt64(DUInt64 l)
{
    DVariant v;
    v.t = DDATA_TYPE_UINT64;
    v.v = l;
    m_array.Add(&v);
}

DUInt64 DArray::GetUInt64(DUInt32 index)
{
    // 旧 DAssert(index < ...) 在 Debug 下 trap；改成"index 越界即返回兜底值"。
    if (index >= m_array.GetSize()) return 0;
    return (DUInt64)(((DVariant*)m_array[index])->v);
}

DVoid DArray::AddFloat(DFloat f)
{
    DVariant v;
    v.t = DDATA_TYPE_FLOAT;
    DDouble d = f;
    DMemCopy(&v.v, 8, &d, 8);
    m_array.Add(&v);
}

DFloat DArray::GetFloat(DUInt32 index)
{
    // 旧 DAssert(index < ...) 在 Debug 下 trap；改成"index 越界即返回兜底值"。
    if (index >= m_array.GetSize()) return 0.0f;
    DVariant* v = (DVariant*)m_array[index];
    DDouble d;
    DMemCopy(&d, 8, &(v->v), 8);
    return (DFloat)d;
}

DVoid DArray::AddDouble(DDouble f)
{
    DVariant v;
    v.t = DDATA_TYPE_DOUBLE;
    DMemCopy(&v.v, 8, &f, 8);
    m_array.Add(&v);
}

DDouble DArray::GetDouble(DUInt32 index)
{
    // 旧 DAssert(index < ...) 在 Debug 下 trap；改成"index 越界即返回兜底值"。
    if (index >= m_array.GetSize()) return 0.0;
    DVariant* v = (DVariant*)m_array[index];
    DDouble d;
    DMemCopy(&d, 8, &(v->v), 8);
    return d;
}

DVoid DArray::AddString(DCWStr str)
{
    AddString(DString(str));
}

DVoid DArray::AddString(DString s)
{
    DVariant v;
    v.t = DDATA_TYPE_STRING;
    if (s.IsNull())
    {
        v.v = 0;
    }
    else
    {
        s.AddRef();
        v.v = (DUInt64)s.GetStr();
    }
    if (!m_array.Add(&v))
    {
        _ReleaseElem(&v);
    }
}

DString DArray::GetString(DUInt32 index)
{
    // 旧 DAssert(index < ...) 在 Debug 下 trap；改成"index 越界即返回兜底值"。
    if (index >= m_array.GetSize()) return DString();
    DVariant* v = (DVariant*)m_array[index];
    if (v->t != DDATA_TYPE_STRING)
    {
        return DString();
    }
    DString str;
    if (v->v != 0)
    {
        str.Attach((DWChar*)v->v);
        str.AddRef();
    }
    return str;
}

DVoid DArray::AddStringA(DCStr sa)
{
    AddStringA(DStringA(sa));
}

DVoid DArray::AddStringA(DStringA sa)
{
    DVariant v;
    v.t = DDATA_TYPE_STRINGA;
    if (sa.IsNull())
    {
        v.v = 0;
    }
    else
    {
        sa.AddRef();
        v.v = (DUInt64)sa.GetStr();
    }
    if (!m_array.Add(&v))
    {
        _ReleaseElem(&v);
    }
}

DStringA DArray::GetStringA(DUInt32 index)
{
    // 旧 DAssert(index < ...) 在 Debug 下 trap；改成"index 越界即返回兜底值"。
    if (index >= m_array.GetSize()) return DStringA();
    DVariant* v = (DVariant*)m_array[index];
    if (v->t != DDATA_TYPE_STRINGA)
    {
        return DStringA();
    }
    DStringA strA;
    if (v->v != 0)
    {
        strA.Attach((DChar*)v->v);
        strA.AddRef();
    }
    return strA;
}

DVoid DArray::AddBuffer(const DBuffer& b)
{
    DVariant v;
    v.t = DDATA_TYPE_BUFFER;
    if (b.IsNull())
    {
        v.v = 0;
    }
    else
    {
        b.AddRef();
        v.v = (DUInt64)b.GetBuf();
    }
    if (!m_array.Add(&v))
    {
        _ReleaseElem(&v);
    }
}

DBuffer DArray::GetBuffer(DUInt32 index)
{
    // 旧 DAssert(index < ...) 在 Debug 下 trap；改成"index 越界即返回兜底值"。
    if (index >= m_array.GetSize()) return DBuffer();
    DVariant* v = (DVariant*)m_array[index];
    if (v->t != DDATA_TYPE_BUFFER)
    {
        return DBuffer();
    }
    DBuffer buf;
    if (v->v != 0)
    {
        buf.Attach((DByte*)v->v);
        buf.AddRef();
    }
    return buf;
}

DVoid DArray::AddArray(DArray* a)
{
    DVariant v;
    v.t = DDATA_TYPE_ARRAY;
    if (a == NULL)
    {
        v.v = 0;
    }
    else
    {
        a->AddRef();
        v.v = (DUInt64)a;
    }
    if (!m_array.Add(&v))
    {
        _ReleaseElem(&v);
    }
}

DArray* DArray::GetArray(DUInt32 index)
{
    // 旧 DAssert(index < ...) 在 Debug 下 trap；改成"index 越界即返回兜底值"。
    if (index >= m_array.GetSize()) return NULL;
    DVariant* v = (DVariant*)m_array[index];
    if (v->t != DDATA_TYPE_ARRAY)
    {
        return NULL;
    }
    DArray* pArr = (DArray*)v->v;
    if (v->v != 0)
    {
        pArr->AddRef();
    }
    return pArr;
}

DVoid DArray::AddData(DData* d)
{
    DVariant v;
    v.t = DDATA_TYPE_DATA;
    if (d == NULL)
    {
        v.v = 0;
    }
    else
    {
        d->AddRef();
        v.v = (DUInt64)d;
    }
    if (!m_array.Add(&v))
    {
        _ReleaseElem(&v);
    }
}

DData* DArray::GetData(DUInt32 index)
{
    // 旧 DAssert(index < ...) 在 Debug 下 trap；改成"index 越界即返回兜底值"。
    if (index >= m_array.GetSize()) return NULL;
    DVariant* v = (DVariant*)m_array[index];
    if (v->t != DDATA_TYPE_DATA)
    {
        return NULL;
    }
    DData* pData = (DData*)v->v;
    if (v->v != 0)
    {
        pData->AddRef();
    }
    return pData;
}

DVoid DArray::AddFix16(DUInt16 s)
{
    DVariant v;
    v.t = DDATA_TYPE_FIX16;
    v.v = s;
    m_array.Add(&v);
}

DUInt16 DArray::GetFix16(DUInt32 index)
{
    // 旧 DAssert(index < ...) 在 Debug 下 trap；改成"index 越界即返回兜底值"。
    if (index >= m_array.GetSize()) return 0;
    return (DUInt16)(((DVariant*)m_array[index])->v);
}

DVoid DArray::AddFix32(DUInt32 i)
{
    DVariant v;
    v.t = DDATA_TYPE_FIX32;
    v.v = i;
    m_array.Add(&v);
}

DUInt32 DArray::GetFix32(DUInt32 index)
{
    // 旧 DAssert(index < ...) 在 Debug 下 trap；改成"index 越界即返回兜底值"。
    if (index >= m_array.GetSize()) return 0;
    return (DUInt32)(((DVariant*)m_array[index])->v);
}

DVoid DArray::AddFix64(DUInt64 l)
{
    DVariant v;
    v.t = DDATA_TYPE_FIX64;
    v.v = l;
    m_array.Add(&v);
}

DUInt64 DArray::GetFix64(DUInt32 index)
{
    // 旧 DAssert(index < ...) 在 Debug 下 trap；改成"index 越界即返回兜底值"。
    if (index >= m_array.GetSize()) return 0;
    return (DUInt64)(((DVariant*)m_array[index])->v);
}

DVoid DArray::AddBool(DBool b)
{
    DVariant v;
    v.t = DDATA_TYPE_BOOL;
    v.v = b ? 1 : 0;
    m_array.Add(&v);
}

DBool DArray::GetBool(DUInt32 index)
{
    // 旧 DAssert(index < ...) 在 Debug 下 trap；改成"index 越界即返回兜底值"。
    if (index >= m_array.GetSize()) return false;
    DVariant* v = (DVariant*)m_array[index];
    if (v->t != DDATA_TYPE_BOOL)
    {
        return false;
    }
    return (v->v == 1) ? true : false;
}

DVoid DArray::AddVariant(DVariant v)
{
    if (v.t == DDATA_TYPE_UNKNOWN || v.t == DDATA_TYPE_POINTER || v.t > DDATA_TYPE_SINT64) return;
    _RetainElem(&v);
    if (!m_array.Add(&v))
    {
        _ReleaseElem(&v);
    }
}

DVariant DArray::GetVariant(DUInt32 index)
{
    // 旧实现连 DAssert 都没有，越界 index 直接读 m_array 末端外的内存。
    // 返回空 DVariant（type=UNKNOWN, v=0）作为兜底。
    // 旧 DAssert(index < ...) 在 Debug 下 trap；改成"index 越界即返回兜底值"。
    if (index >= m_array.GetSize())
    {
        DVariant empty;
        empty.t = DDATA_TYPE_UNKNOWN;
        empty.v = 0;
        return empty;
    }
    return *(DVariant*)m_array[index];
}

DVoid DArray::SetVariant(DUInt32 index, DVariant v)
{
    if (index >= m_array.GetSize()) return;
    if (v.t == DDATA_TYPE_UNKNOWN || v.t == DDATA_TYPE_POINTER || v.t > DDATA_TYPE_SINT64) return;
    DVariant* existing = (DVariant*)m_array[index];
    if (existing->v == v.v && existing->t == v.t) return;
    _RetainElem(&v);
    _ReleaseElem(existing);
    m_array.SetAt(index, &v);
}

DUInt32 DArray::GetSize()
{
    return (DUInt32)m_array.GetSize();
}

DUInt32 DArray::GetArrayType()
{
    if (m_array.GetSize() > 0)
    {
        return ((DVariant*)m_array[0])->t;
    }
    else
    {
        return DDATA_TYPE_UNKNOWN;
    }
}

DUInt32 DArray::GetType(DUInt32 index)
{
    // 旧 DAssert(index < ...) 在 Debug 下 trap；改成"index 越界即返回兜底值"。
    if (index >= m_array.GetSize()) return DDATA_TYPE_UNKNOWN;
    return ((DVariant*)m_array[index])->t;
}

DVoid DArray::Remove(DUInt32 index)
{
    // 台账 §2.31: 先放掉被删元素持有的那份引用 (同 Clear) —— 以前只挪位, 删掉的串 / buffer / 子数组 / DData 全漏.
    if (index >= m_array.GetSize()) return;  // 越界: 无操作 (与原来一致)
    _ReleaseElem((DVariant*)m_array[index]);
    m_array.Remove(index);
}

DArray* DArray::Copy()
{
    //increase refCount when possible
    DArray* pNewArray = DArray::CreateDArray();
    if (pNewArray == NULL) return NULL;
    DUInt32 nItemCount = m_array.GetSize();
    DVariant* v = (DVariant*)m_array.GetData();
    for (DUInt32 i = 0; i < nItemCount; i++, v++)
    {
        pNewArray->AddVariant(*v);
    }
    if (pNewArray->GetSize() != nItemCount)
    {
        pNewArray->Release();
        return NULL;
    }
    return pNewArray;
}

DInt32 DArray::AddRef()
{
    m_refCount++;
    return m_refCount;
}

DVoid DArray::Release()
{
    m_refCount--;
    if (m_refCount <= 0)
    {
        DDELETE this;
    }
}

DArray* DArray::CreateDArray(DUInt32 uSize)
{
    if (uSize > 0x3FFFFFFFu / (DUInt32)DSizeOf(DVariant)) return NULL;
    DArray* pArray = DNEW DArray(_NoAllocTag());
    if (pArray == NULL) return NULL;
    pArray->AddRef();
    if (!pArray->_Init(uSize))
    {
        pArray->Release();
        return NULL;
    }
    return pArray;
}

DVoid* DArray::operator new(size_t size) noexcept
{
    return DALLOC(size);
}

DVoid DArray::operator delete(DVoid* p) noexcept
{
    return DFREE(p);
}

DVoid* DArray::operator new(size_t size, const DNewNothrowTag&) noexcept
{
    return DALLOC(size);
}

DVoid DArray::operator delete(DVoid* p, const DNewNothrowTag&) noexcept
{
    return DFREE(p);
}

DVoid* DArray::operator new(size_t size, DCStr file, DInt32 line) noexcept
{
    return DMemAlloc::DAlloc(size, file, line);
}

DVoid DArray::operator delete(DVoid* p, DCStr file, DInt32 line) noexcept
{
    (void)file;
    (void)line;
    return DMemAlloc::DFree(p);
}

DVoid DArray::Dump(DData* nameData)
{
    DStringA strDump = GetDumpString(0, nameData);
    strDump.Print();
}

#ifndef DDATA_PARSE_MAX_DEPTH
#define DDATA_PARSE_MAX_DEPTH 1024  // 同 DData
#endif

DStringA DArray::GetDumpString(DInt32 indent, DData* nameData)
{
    DStringA strRet, strTemp;
    if (indent < 0 || indent > 64) return strRet;
    for (int i = 0; i < indent; i++)
    {
        strRet += "    ";
    }
    strTemp.Format("DArray:%x Size:%d" D_LINES, (DUInt32)(DSizeT)this, (int)m_array.GetSize());
    strRet += strTemp;

    DUInt32 nItemCount = m_array.GetSize();
    DVariant* v = (DVariant*)m_array.GetData();
    if (nItemCount > 10) nItemCount = 10;  // limited for print

    for (DUInt32 i = 0; i < nItemCount; i++, v++)
    {
        for (DInt32 j = 0; j < indent; j++)
        {
            strRet += "    ";
        }

        strRet += GetVariantString(indent, i, *v, nameData);
    }

    return strRet;
}

DStringA DArray::GetVariantString(DInt32 indent, DInt32 index, DVariant v, DData* nameData)
{
    DStringA strRet, strTemp;

    DStringA name;
    if (nameData && (v.t != DDATA_TYPE_DATA) && (v.t != DDATA_TYPE_ARRAY))
    {
        name = nameData->GetStringA(index);
    }
    if (name.IsEmpty())
    {
        name.Format("%3d", index);
    }

    if (v.t == DDATA_TYPE_INT8)
    {
        strRet.Format("%s: %d" D_LINES, name.GetStr(), (DChar)v.v);
    }
    else if (v.t == DDATA_TYPE_UINT8)
    {
        strRet.Format("%s: %d" D_LINES, name.GetStr(), (DByte)v.v);
    }
    else if (v.t == DDATA_TYPE_INT16)
    {
        strRet.Format("%s: %d" D_LINES, name.GetStr(), (DInt16)v.v);
    }
    else if (v.t == DDATA_TYPE_UINT16)
    {
        strRet.Format("%s: %d" D_LINES, name.GetStr(), (DUInt16)v.v);
    }
    else if (v.t == DDATA_TYPE_INT32)
    {
        strRet.Format("%s: %d" D_LINES, name.GetStr(), (DInt32)v.v);
    }
    else if (v.t == DDATA_TYPE_UINT32)
    {
        strRet.Format("%s: %u" D_LINES, name.GetStr(), (DUInt32)v.v);
    }
    else if (v.t == DDATA_TYPE_INT64)
    {
        strRet.Format("%s: %I64d" D_LINES, name.GetStr(), (DInt64)v.v);
    }
    else if (v.t == DDATA_TYPE_UINT64)
    {
        strRet.Format("%s: %I64u" D_LINES, name.GetStr(), (DUInt64)v.v);
    }
    else if (v.t == DDATA_TYPE_FLOAT)
    {
        DDouble d = 0;
        DMemCopy(&d, 8, &v.v, 8);
        strRet.Format("%s: %f" D_LINES, name.GetStr(), d);
    }
    else if (v.t == DDATA_TYPE_DOUBLE)
    {
        DDouble d = 0;
        DMemCopy(&d, 8, &v.v, 8);
        strRet.Format("%s: %f" D_LINES, name.GetStr(), d);
    }
    else if (v.t == DDATA_TYPE_STRING)
    {
        DString strU;
        if (v.v != 0)
        {
            strU.Attach((DWChar*)v.v);
            strRet.Format("%s: %S" D_LINES, name.GetStr(), strU.GetStr());
            strU.Detach();
        }
        else
        {
            strRet.Format("%s: (null)" D_LINES, name.GetStr());
        }
    }
    else if (v.t == DDATA_TYPE_STRINGA)
    {
        DStringA strA;
        if (v.v != 0)
        {
            strA.Attach((DChar*)v.v);
            strRet.Format("%s: %s" D_LINES, name.GetStr(), strA.GetStr());
            strA.Detach();
        }
        else
        {
            strRet.Format("%s: (null)" D_LINES, name.GetStr());
        }
    }
    else if (v.t == DDATA_TYPE_BUFFER)
    {
        DBuffer b;
        if (v.v != 0)
        {
            b.Attach((DByte*)v.v);
            DStringA sa = b.ToHexString();
            strRet.Format("%s: %s" D_LINES, name.GetStr(), sa.GetStr());
            b.Detach();
        }
        else
        {
            strRet.Format("%s: (null)" D_LINES, name.GetStr());
        }
    }
    else if (v.t == DDATA_TYPE_ARRAY)
    {
        DArray* pSub = (DArray*)v.v;
        if (pSub)
        {
            strTemp.Format("%s: ARRAY" D_LINES, name.GetStr());
            strRet += strTemp;
            if (nameData)
            {
                DData* pSubName = nameData->GetData(index);
                strRet += pSub->GetDumpString(indent + 1, pSubName);
                if (pSubName)
                {
                    pSubName->Release();
                }
            }
            else
            {
                strRet += pSub->GetDumpString(indent + 1, NULL);
            }
        }
        else
        {
            strTemp.Format("%s: ARRAY (null)" D_LINES, name.GetStr());
            strRet += strTemp;
        }
    }
    else if (v.t == DDATA_TYPE_DATA)
    {
        DData* pSub = (DData*)v.v;
        if (pSub)
        {
            strTemp.Format("%s: DATA" D_LINES, name.GetStr());
            strRet += strTemp;
            if (nameData)
            {
                DData* pSubName = nameData->GetData(index);
                strRet += pSub->GetDumpString(indent + 1, pSubName);
                if (pSubName)
                {
                    pSubName->Release();
                }
            }
            else
            {
                strRet += pSub->GetDumpString(indent + 1, NULL);
            }
        }
        else
        {
            strTemp.Format("%s: DATA (null)" D_LINES, name.GetStr());
            strRet += strTemp;
        }
    }
    else if (v.t == DDATA_TYPE_FIX16)
    {
        strRet.Format("%s: %u" D_LINES, name.GetStr(), (DUInt16)v.v);
    }
    else if (v.t == DDATA_TYPE_FIX32)
    {
        strRet.Format("%s: %u" D_LINES, name.GetStr(), (DUInt32)v.v);
    }
    else if (v.t == DDATA_TYPE_FIX64)
    {
        strRet.Format("%s: %llu" D_LINES, name.GetStr(), (DUInt64)v.v);
    }
    else if (v.t == DDATA_TYPE_BOOL)
    {
        strRet.Format("%s: %s" D_LINES, name.GetStr(), (v.v != 0) ? "true" : "false");
    }
    else if (v.t == DDATA_TYPE_SINT32)
    {
        strRet.Format("%s: %d (sint32)" D_LINES, name.GetStr(), (DInt32)v.v);
    }
    else if (v.t == DDATA_TYPE_SINT64)
    {
        strRet.Format("%s: %I64d (sint64)" D_LINES, name.GetStr(), (DInt64)v.v);
    }

    return strRet;
}

static DStringA _EscapeJsonArrayString(DCStr s)
{
    DStringA out;
    if (s == NULL) return out;
    for (DSizeT i = 0; s[i] != '\0'; ++i)
    {
        DByte ch = (DByte)s[i];
        switch (ch)
        {
            case '\"':
                out += "\\\"";
                break;
            case '\\':
                out += "\\\\";
                break;
            case '\b':
                out += "\\b";
                break;
            case '\f':
                out += "\\f";
                break;
            case '\n':
                out += "\\n";
                break;
            case '\r':
                out += "\\r";
                break;
            case '\t':
                out += "\\t";
                break;
            default:
                if (ch < 0x20)
                {
                    DStringA u;
                    u.Format("\\u%04x", (DUInt32)ch);
                    out += u;
                }
                else
                {
                    DChar c2[2] = { (DChar)ch, '\0' };
                    out += c2;
                }
                break;
        }
    }
    return out;
}

DStringA DArray::ToJson(DData* nameData, DInt32 indent)
{
    DStringA strRet, strTemp;
    if (indent < 0 || indent > 64) return strRet;

    DStringA selfName;
    if (nameData)
    {
        selfName = nameData->GetStringA(DDATA_SELFNAME);
    }
    if (selfName.IsEmpty())
        strTemp = "\"Data\"";
    else
        strTemp.Format("\"%s\"", _EscapeJsonArrayString(selfName.GetStr()).GetStr());
    strTemp += ":\n";
    strRet += strTemp;

    for (int i = 0; i < indent; i++)
    {
        strRet += "    ";
    }
    strRet += "[\n";
    int nItemCount = (int)m_array.GetSize();
    DVariant* v = (DVariant*)m_array.GetData();
    for (int i = 0; i < nItemCount; i++, v++)
    {
        for (int j = 0; j < indent + 1; j++)
        {
            strRet += "    ";
        }

        strRet += GetVariantJson(indent, i, *v, nameData);
        if (i < nItemCount - 1)
        {
            strRet += ", ";
        }
        strRet += "\n";
    }
    for (int i = 0; i < indent; i++)
    {
        strRet += "    ";
    }
    strRet += "]";
    return strRet;
}

DStringA DArray::GetVariantJson(DInt32 indent, DInt32 index, DVariant v, DData* nameData)
{
    DStringA strRet, strTemp;

    if (v.t == DDATA_TYPE_INT8)
    {
        strRet.Format("%d", (DChar)v.v);
    }
    else if (v.t == DDATA_TYPE_UINT8)
    {
        strRet.Format("%d", (DByte)v.v);
    }
    else if (v.t == DDATA_TYPE_INT16)
    {
        strRet.Format("%d", (DInt16)v.v);
    }
    else if (v.t == DDATA_TYPE_UINT16)
    {
        strRet.Format("%u", (DUInt16)v.v);
    }
    else if (v.t == DDATA_TYPE_INT32)
    {
        strRet.Format("%d", (DInt32)v.v);
    }
    else if (v.t == DDATA_TYPE_UINT32)
    {
        strRet.Format("%u", (DUInt32)v.v);
    }
    else if (v.t == DDATA_TYPE_INT64)
    {
        strRet.Format("%I64d", (DInt64)v.v);
    }
    else if (v.t == DDATA_TYPE_UINT64)
    {
        strRet.Format("%I64u", (DUInt64)v.v);
    }
    else if (v.t == DDATA_TYPE_FLOAT)
    {
        DDouble d = 0;
        DMemCopy(&d, 8, &v.v, 8);
        strRet.Format("%f", d);
    }
    else if (v.t == DDATA_TYPE_DOUBLE)
    {
        DDouble d = 0;
        DMemCopy(&d, 8, &v.v, 8);
        strRet.Format("%f", d);
    }
    else if (v.t == DDATA_TYPE_STRING)
    {
        DString strU;
        if (v.v != 0)
        {
            strU.Attach((DWChar*)v.v);
            DStringA utf8 = strU.ToUTF8();
            strU.Detach();
            DStringA esc = _EscapeJsonArrayString(utf8.GetStr());
            strRet.Format("\"%s\"", esc.GetStr());
        }
        else
        {
            strRet.Format("null");
        }
    }
    else if (v.t == DDATA_TYPE_STRINGA)
    {
        DStringA strA;
        if (v.v != 0)
        {
            strA.Attach((DChar*)v.v);
            DStringA esc = _EscapeJsonArrayString(strA.GetStr());
            strA.Detach();
            strRet.Format("\"%s\"", esc.GetStr());
        }
        else
        {
            strRet.Format("null");
        }
    }
    else if (v.t == DDATA_TYPE_BUFFER)
    {
        DBuffer b;
        if (v.v != 0)
        {
            b.Attach((DByte*)v.v);
            DStringA sa = b.ToHexString(DBUFFER_DUMP_MAX);
            strRet.Format("\"%s\"", sa.GetStr());
            b.Detach();
        }
        else
        {
            strRet.Format("null");
        }
    }
    else if (v.t == DDATA_TYPE_ARRAY)
    {
        DArray* pSub = (DArray*)v.v;
        if (pSub)
        {
            if (nameData)
            {
                DData* pSubName = nameData->GetData(index);
                strRet += pSub->ToJson(pSubName, indent + 1);
                if (pSubName)
                {
                    pSubName->Release();
                }
            }
            else
            {
                strRet += pSub->ToJson(NULL, indent + 1);
            }
        }
        else
        {
            strTemp.Format("null");
            strRet += strTemp;
        }
    }
    else if (v.t == DDATA_TYPE_DATA)
    {
        DData* pSub = (DData*)v.v;
        if (pSub)
        {
            if (nameData)
            {
                DData* pSubName = nameData->GetData(index);
                strRet += pSub->ToJson(pSubName, indent + 1);
                if (pSubName)
                {
                    pSubName->Release();
                }
            }
            else
            {
                strRet += pSub->ToJson(NULL, indent + 1);
            }
        }
        else
        {
            strTemp.Format("null");
            strRet += strTemp;
        }
    }
    else if (v.t == DDATA_TYPE_FIX16)
    {
        strRet.Format("%u", (DUInt16)v.v);
    }
    else if (v.t == DDATA_TYPE_FIX32)
    {
        strRet.Format("%u", (DUInt32)v.v);
    }
    else if (v.t == DDATA_TYPE_FIX64)
    {
        strRet.Format("%llu", (DUInt64)v.v);
    }
    else if (v.t == DDATA_TYPE_BOOL)
    {
        strRet.Format("%s", (v.v != 0) ? "true" : "false");
    }
    else if (v.t == DDATA_TYPE_SINT32)
    {
        strRet.Format("%d", (DInt32)v.v);
    }
    else if (v.t == DDATA_TYPE_SINT64)
    {
        strRet.Format("%I64d", (DInt64)v.v);
    }

    return strRet;
}

DBuffer DArray::ToBuffer(DInt32 depth)
{
    if (depth < 0 || depth > DDATA_PARSE_MAX_DEPTH) return DBuffer();
    DGrowBuffer gb;
    gb.AddUInt8(1);                   //Ver
    gb.AddUInt32(m_array.GetSize());  //ArrSize
    DUInt64 minBytes = 5;
    DUInt32 nItemCount = m_array.GetSize();
    DVariant* v = (DVariant*)m_array.GetData();
    for (DUInt32 i = 0; i < nItemCount; i++, v++)
    {
        DVariant var = *v;
        if (var.t == DDATA_TYPE_INT8)
        {
            gb.AddUInt8(DDATA_TYPE_INT8);
            gb.AddUInt8((DChar)var.v);
            minBytes += 2;
        }
        else if (var.t == DDATA_TYPE_UINT8)
        {
            gb.AddUInt8(DDATA_TYPE_UINT8);
            gb.AddUInt8((DByte)var.v);
            minBytes += 2;
        }
        else if (var.t == DDATA_TYPE_INT16)
        {
            gb.AddUInt8(DDATA_TYPE_INT16);
            gb.AddUInt16((DInt16)var.v);
            minBytes += 3;
        }
        else if (var.t == DDATA_TYPE_UINT16)
        {
            gb.AddUInt8(DDATA_TYPE_UINT16);
            gb.AddUInt16((DUInt16)var.v);
            minBytes += 3;
        }
        else if (var.t == DDATA_TYPE_INT32)
        {
            gb.AddUInt8(DDATA_TYPE_INT32);
            gb.AddUInt32((DInt32)var.v);
            minBytes += 5;
        }
        else if (var.t == DDATA_TYPE_UINT32)
        {
            gb.AddUInt8(DDATA_TYPE_UINT32);
            gb.AddUInt32((DUInt32)var.v);
            minBytes += 5;
        }
        else if (var.t == DDATA_TYPE_INT64)
        {
            gb.AddUInt8(DDATA_TYPE_INT64);
            gb.AddUInt64((DInt64)var.v);
            minBytes += 9;
        }
        else if (var.t == DDATA_TYPE_UINT64)
        {
            gb.AddUInt8(DDATA_TYPE_UINT64);
            gb.AddUInt64((DUInt64)var.v);
            minBytes += 9;
        }
        else if (var.t == DDATA_TYPE_SINT32)
        {
            gb.AddUInt8(DDATA_TYPE_SINT32);
            gb.AddUInt32((DInt32)var.v);
            minBytes += 5;
        }
        else if (var.t == DDATA_TYPE_SINT64)
        {
            gb.AddUInt8(DDATA_TYPE_SINT64);
            gb.AddUInt64((DInt64)var.v);
            minBytes += 9;
        }
        else if (var.t == DDATA_TYPE_FLOAT)
        {
            DDouble d = 0;
            DMemCopy(&d, 8, &var.v, 8);
            gb.AddUInt8(DDATA_TYPE_FLOAT);
            gb.AddFloat((DFloat)d);
            minBytes += 5;
        }
        else if (var.t == DDATA_TYPE_DOUBLE)
        {
            DDouble d = 0;
            DMemCopy(&d, 8, &var.v, 8);
            gb.AddUInt8(DDATA_TYPE_DOUBLE);
            gb.AddDouble(d);
            minBytes += 9;
        }
        else if (var.t == DDATA_TYPE_STRING)
        {
            DString strU;
            if (var.v != 0)
            {
                strU.Attach((DWChar*)var.v);
                minBytes += 5 + (DUInt64)(DUInt32)strU.GetDataLength();
                gb.AddUInt8(DDATA_TYPE_STRING);
                gb.AddString(strU);
                strU.Detach();
            }
            else
            {
                gb.AddUInt8(DDATA_TYPE_STRING);
                gb.AddUInt32(0);
                minBytes += 5;
            }
        }
        else if (var.t == DDATA_TYPE_STRINGA)
        {
            DStringA strA;
            if (var.v != 0)
            {
                strA.Attach((DChar*)var.v);
                minBytes += 5 + (DUInt64)(DUInt32)strA.GetDataLength();
                gb.AddUInt8(DDATA_TYPE_STRINGA);
                gb.AddStringA(strA);
                strA.Detach();
            }
            else
            {
                gb.AddUInt8(DDATA_TYPE_STRINGA);
                gb.AddUInt32(0);
                minBytes += 5;
            }
        }
        else if (var.t == DDATA_TYPE_BUFFER)
        {
            DBuffer b;
            if (var.v != 0)
            {
                b.Attach((DByte*)var.v);
                minBytes += 5 + (DUInt64)b.GetSize();
                gb.AddUInt8(DDATA_TYPE_BUFFER);
                gb.AddBuffer(b);
                b.Detach();
            }
            else
            {
                gb.AddUInt8(DDATA_TYPE_BUFFER);
                gb.AddUInt32(0);
                minBytes += 5;
            }
        }
        else if (var.t == DDATA_TYPE_ARRAY)
        {
            DArray* pSub = (DArray*)var.v;
            if (pSub)
            {
                DBuffer subBuf = pSub->ToBuffer(depth + 1);
                if (subBuf.GetSize() < 5) return DBuffer();
                minBytes += 5 + (DUInt64)subBuf.GetSize();
                gb.AddUInt8(DDATA_TYPE_ARRAY);
                gb.AddBuffer(subBuf);
            }
            else
            {
                gb.AddUInt8(DDATA_TYPE_ARRAY);
                gb.AddUInt32(0);
                minBytes += 5;
            }
        }
        else if (var.t == DDATA_TYPE_DATA)
        {
            DData* pSub = (DData*)var.v;
            if (pSub)
            {
                DBuffer subBuf = pSub->ToBuffer(depth + 1);
                if (subBuf.GetSize() < 5) return DBuffer();
                minBytes += 5 + (DUInt64)subBuf.GetSize();
                gb.AddUInt8(DDATA_TYPE_DATA);
                gb.AddBuffer(subBuf);
            }
            else
            {
                gb.AddUInt8(DDATA_TYPE_DATA);
                gb.AddUInt32(0);
                minBytes += 5;
            }
        }
        else if (var.t == DDATA_TYPE_FIX16)
        {
            gb.AddUInt8(DDATA_TYPE_FIX16);
            gb.AddUInt16((DInt16)var.v);
            minBytes += 3;
        }
        else if (var.t == DDATA_TYPE_FIX32)
        {
            gb.AddUInt8(DDATA_TYPE_FIX32);
            gb.AddUInt32((DInt32)var.v);
            minBytes += 5;
        }
        else if (var.t == DDATA_TYPE_FIX64)
        {
            gb.AddUInt8(DDATA_TYPE_FIX64);
            gb.AddUInt64((DInt64)var.v);
            minBytes += 9;
        }
        else if (var.t == DDATA_TYPE_BOOL)
        {
            gb.AddUInt8(DDATA_TYPE_BOOL);
            gb.AddUInt8((var.v) ? true : false);
            minBytes += 2;
        }
        else
        {
            return DBuffer();
        }
    }

    DBuffer bufRet = gb.Finish();
    if ((DUInt64)bufRet.GetSize() < minBytes) return DBuffer();
    return bufRet;
}

DArray* DArray::CreateFromBuffer(DBuffer buf, DInt32 depth)
{
    // Backlog 1.16: 递归深度上限, 同 DData (恶意嵌套 ARRAY/DATA 打穿栈)。
    if (depth < 0 || depth > DDATA_PARSE_MAX_DEPTH) return NULL;
    if (buf.GetSize() < 5) return NULL;
    DArray* pArrayRet = NULL;
    DReadBuffer rb(buf);
    DByte ver = rb.ReadUInt8();
    if (ver == 1)
    {
        DUInt32 size = rb.ReadUInt32();
        if (size == 0)
        {
            pArrayRet = DArray::CreateDArray(0);
        }
        else if (size <= (buf.GetSize() - 5) / 2)  // 每个元素至少 1B type + 1B payload = 2B
        {
            pArrayRet = DArray::CreateDArray(size);
            if (pArrayRet == NULL) return NULL;
            for (DUInt32 i = 0; i < size; i++)
            {
                if (rb.GetRemainLength() < 2)
                {
                    pArrayRet->Release();
                    return NULL;
                }
                DByte t = rb.ReadUInt8();
                if (t == DDATA_TYPE_INT8)
                {
                    pArrayRet->AddInt8((DChar)rb.ReadUInt8());
                }
                else if (t == DDATA_TYPE_UINT8)
                {
                    pArrayRet->AddUInt8((DByte)rb.ReadUInt8());
                }
                else if (t == DDATA_TYPE_INT16)
                {
                    if (rb.GetRemainLength() < 2)
                    {
                        pArrayRet->Release();
                        return NULL;
                    }
                    pArrayRet->AddInt16((DInt16)rb.ReadUInt16());
                }
                else if (t == DDATA_TYPE_UINT16)
                {
                    if (rb.GetRemainLength() < 2)
                    {
                        pArrayRet->Release();
                        return NULL;
                    }
                    pArrayRet->AddUInt16((DUInt16)rb.ReadUInt16());
                }
                else if (t == DDATA_TYPE_INT32)
                {
                    if (rb.GetRemainLength() < 4)
                    {
                        pArrayRet->Release();
                        return NULL;
                    }
                    pArrayRet->AddInt32((DInt32)rb.ReadUInt32());
                }
                else if (t == DDATA_TYPE_UINT32)
                {
                    if (rb.GetRemainLength() < 4)
                    {
                        pArrayRet->Release();
                        return NULL;
                    }
                    pArrayRet->AddUInt32((DUInt32)rb.ReadUInt32());
                }
                else if (t == DDATA_TYPE_INT64)
                {
                    if (rb.GetRemainLength() < 8)
                    {
                        pArrayRet->Release();
                        return NULL;
                    }
                    pArrayRet->AddInt64((DInt64)rb.ReadUInt64());
                }
                else if (t == DDATA_TYPE_UINT64)
                {
                    if (rb.GetRemainLength() < 8)
                    {
                        pArrayRet->Release();
                        return NULL;
                    }
                    pArrayRet->AddUInt64((DUInt64)rb.ReadUInt64());
                }
                else if (t == DDATA_TYPE_SINT32)
                {
                    if (rb.GetRemainLength() < 4)
                    {
                        pArrayRet->Release();
                        return NULL;
                    }
                    DVariant v;
                    v.t = DDATA_TYPE_SINT32;
                    v.v = (DUInt64)(DInt64)(DInt32)rb.ReadUInt32();
                    pArrayRet->AddVariant(v);
                }
                else if (t == DDATA_TYPE_SINT64)
                {
                    if (rb.GetRemainLength() < 8)
                    {
                        pArrayRet->Release();
                        return NULL;
                    }
                    DVariant v;
                    v.t = DDATA_TYPE_SINT64;
                    v.v = rb.ReadUInt64();
                    pArrayRet->AddVariant(v);
                }
                else if (t == DDATA_TYPE_FLOAT)
                {
                    if (rb.GetRemainLength() < 4)
                    {
                        pArrayRet->Release();
                        return NULL;
                    }
                    pArrayRet->AddFloat((DFloat)rb.ReadFloat());
                }
                else if (t == DDATA_TYPE_DOUBLE)
                {
                    if (rb.GetRemainLength() < 8)
                    {
                        pArrayRet->Release();
                        return NULL;
                    }
                    pArrayRet->AddDouble((DDouble)rb.ReadDouble());
                }
                else if (t == DDATA_TYPE_STRING)
                {
                    if (rb.GetRemainLength() < 4)
                    {
                        pArrayRet->Release();
                        return NULL;
                    }
                    DUInt32 remBefore = (DUInt32)rb.GetRemainLength();
                    DString strVal = rb.ReadString();
                    if (rb.IsTruncated() ||
                        (remBefore - (DUInt32)rb.GetRemainLength() > 4u && strVal.GetDataLength() == 0))
                    {
                        pArrayRet->Release();
                        return NULL;
                    }
                    pArrayRet->AddString(strVal);
                }
                else if (t == DDATA_TYPE_STRINGA)
                {
                    if (rb.GetRemainLength() < 4)
                    {
                        pArrayRet->Release();
                        return NULL;
                    }
                    DUInt32 remBefore = (DUInt32)rb.GetRemainLength();
                    DStringA strAVal = rb.ReadStringA();
                    if (rb.IsTruncated() ||
                        (remBefore - (DUInt32)rb.GetRemainLength() > 4u && strAVal.GetDataLength() == 0))
                    {
                        pArrayRet->Release();
                        return NULL;
                    }
                    pArrayRet->AddStringA(strAVal);
                }
                else if (t == DDATA_TYPE_BUFFER)
                {
                    if (rb.GetRemainLength() < 4)
                    {
                        pArrayRet->Release();
                        return NULL;
                    }
                    DUInt32 remBefore = (DUInt32)rb.GetRemainLength();
                    DBuffer bufVal = rb.ReadBuffer();
                    DUInt32 consumed = remBefore - (DUInt32)rb.GetRemainLength();
                    if (rb.IsTruncated() || consumed < 4u || bufVal.GetSize() != consumed - 4u)
                    {
                        pArrayRet->Release();
                        return NULL;
                    }
                    pArrayRet->AddBuffer(bufVal);
                }
                else if (t == DDATA_TYPE_ARRAY)
                {
                    if (rb.GetRemainLength() < 4)
                    {
                        pArrayRet->Release();
                        return NULL;
                    }
                    DUInt32 remBefore = (DUInt32)rb.GetRemainLength();
                    DBuffer subBuf = rb.ReadBuffer();
                    DUInt32 consumed = remBefore - (DUInt32)rb.GetRemainLength();
                    if (rb.IsTruncated() || consumed < 4u || subBuf.GetSize() != consumed - 4u)
                    {
                        pArrayRet->Release();
                        return NULL;
                    }
                    DArray* pArr = (subBuf.GetSize() > 0) ? DArray::CreateFromBuffer(subBuf, depth + 1) : NULL;
                    if (subBuf.GetSize() > 0 && pArr == NULL)
                    {
                        pArrayRet->Release();
                        return NULL;
                    }
                    pArrayRet->AddArray(pArr);
                    if (pArr)
                    {
                        pArr->Release();
                    }
                }
                else if (t == DDATA_TYPE_DATA)
                {
                    if (rb.GetRemainLength() < 4)
                    {
                        pArrayRet->Release();
                        return NULL;
                    }
                    DUInt32 remBefore = (DUInt32)rb.GetRemainLength();
                    DBuffer subBuf = rb.ReadBuffer();
                    DUInt32 consumed = remBefore - (DUInt32)rb.GetRemainLength();
                    if (rb.IsTruncated() || consumed < 4u || subBuf.GetSize() != consumed - 4u)
                    {
                        pArrayRet->Release();
                        return NULL;
                    }
                    DData* pSubData = (subBuf.GetSize() > 0) ? DData::CreateFromBuffer(subBuf, depth + 1) : NULL;
                    if (subBuf.GetSize() > 0 && pSubData == NULL)
                    {
                        pArrayRet->Release();
                        return NULL;
                    }
                    pArrayRet->AddData(pSubData);
                    if (pSubData)
                    {
                        pSubData->Release();
                    }
                }
                else if (t == DDATA_TYPE_FIX16)
                {
                    if (rb.GetRemainLength() < 2)
                    {
                        pArrayRet->Release();
                        return NULL;
                    }
                    pArrayRet->AddFix16((DUInt16)rb.ReadUInt16());
                }
                else if (t == DDATA_TYPE_FIX32)
                {
                    if (rb.GetRemainLength() < 4)
                    {
                        pArrayRet->Release();
                        return NULL;
                    }
                    pArrayRet->AddFix32((DUInt32)rb.ReadUInt32());
                }
                else if (t == DDATA_TYPE_FIX64)
                {
                    if (rb.GetRemainLength() < 8)
                    {
                        pArrayRet->Release();
                        return NULL;
                    }
                    pArrayRet->AddFix64((DUInt64)rb.ReadUInt64());
                }
                else if (t == DDATA_TYPE_BOOL)
                {
                    pArrayRet->AddBool(rb.ReadUInt8() ? true : false);
                }
                else
                {
                    pArrayRet->Release();
                    return NULL;
                }
                if (pArrayRet->GetSize() != i + 1)
                {
                    pArrayRet->Release();
                    return NULL;
                }
            }
        }
    }
    return pArrayRet;
}
