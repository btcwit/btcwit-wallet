//
//  DData.cpp
//
//  Created by BTCWit Contributors on 22/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//

#include "DData.h"
#include "Base/DStdLib.h"
#include "Base/DMemAlloc.h"
#include "Base/DBuffer.h"
#include "Data/Array/DArray.h"

//hint for hash size
const DByte hSize[250] = {
    5,   5,   5,   5,   5,   5,   7,   11,  11,  11,  11,  13,  13,  17,  17,  17,  17,  19,  19,  23,  23,  23,  23,
    29,  29,  29,  29,  29,  29,  31,  31,  37,  37,  37,  37,  37,  37,  41,  41,  41,  41,  43,  43,  47,  47,  47,
    47,  53,  53,  53,  53,  53,  53,  59,  59,  59,  59,  59,  59,  61,  61,  67,  67,  67,  67,  67,  67,  71,  71,
    71,  71,  73,  73,  79,  79,  79,  79,  79,  79,  83,  83,  83,  83,  89,  89,  89,  89,  89,  89,  97,  97,  97,
    97,  97,  97,  97,  97,  101, 101, 101, 101, 103, 103, 107, 107, 107, 107, 109, 109, 113, 113, 113, 113, 127, 127,
    127, 127, 127, 127, 127, 127, 127, 127, 127, 127, 127, 127, 131, 131, 131, 131, 137, 137, 137, 137, 137, 137, 139,
    139, 149, 149, 149, 149, 149, 149, 149, 149, 149, 149, 151, 151, 157, 157, 157, 157, 157, 157, 163, 163, 163, 163,
    163, 163, 167, 167, 167, 167, 173, 173, 173, 173, 173, 173, 179, 179, 179, 179, 179, 179, 181, 181, 191, 191, 191,
    191, 191, 191, 191, 191, 191, 191, 193, 193, 197, 197, 197, 197, 199, 199, 211, 211, 211, 211, 211, 211, 211, 211,
    211, 211, 211, 211, 223, 223, 223, 223, 223, 223, 223, 223, 223, 223, 223, 223, 227, 227, 227, 227, 229, 229, 233,
    233, 233, 233, 239, 239, 239, 239, 239, 239, 241, 241, 251, 251, 251, 251, 251, 251, 251, 251, 251
};


DData::DData() : m_data(), m_keys()
{
    m_data.Create(16);
    m_keys.Create(16);
    m_refCount = 0;
}

DData::DData(_NoAllocTag) noexcept : m_refCount(0), m_data(), m_keys() {}

DBool DData::_Init(DUInt32 dataSize)
{
    if (dataSize > 0x3FFFFFFFu / (DUInt32)DSizeOf(DHashVarItem*))
    {
        return false;
    }
    const DInt32 bucketHint = (dataSize < 250u) ? (DInt32)hSize[dataSize] : (DInt32)dataSize;
    if (!m_data.Create(bucketHint))
    {
        return false;
    }
    if (!m_keys.Create(dataSize))
    {
        m_data.Resize(0);
        return false;
    }
    return true;
}

DData::DData(DUInt32 dataSize) : m_data(), m_keys()
{
    _Init(dataSize);
    m_refCount = 0;
}

DData::~DData()
{
    Clear();
}

static DVoid _RetainVariant(DVariant var)
{
    if (var.v == 0) return;
    switch (var.t)
    {
        case DDATA_TYPE_STRING:
        {
            DString str;
            str.Attach((DWChar*)var.v);
            if (!str.IsNull()) str.AddRef();
            str.Detach();
            break;
        }
        case DDATA_TYPE_STRINGA:
        {
            DStringA strA;
            strA.Attach((DChar*)var.v);
            if (!strA.IsNull()) strA.AddRef();
            strA.Detach();
            break;
        }
        case DDATA_TYPE_BUFFER:
        {
            DBuffer buf;
            buf.Attach((DByte*)var.v);
            if (!buf.IsNull()) buf.AddRef();
            buf.Detach();
            break;
        }
        case DDATA_TYPE_ARRAY:
            ((DArray*)var.v)->AddRef();
            break;
        case DDATA_TYPE_DATA:
            ((DData*)var.v)->AddRef();
            break;
        default:
            break;
    }
}

// PR-Data: dispatch on var.t 来正确 Release. 之前 Add{String,StringA,Buffer,
// Array,Data} 各自内联一段 release-previous 但都 unconditionally 把 var.v
// cast 成对应的 typed ptr. 类型变更 (e.g. AddInt8 then AddString same key)
// 会把 5 当 DWChar* / DByte* / DArray* / DData* — UB.
DVoid DData::_ReleaseVariant(DVariant var)
{
    if (var.v == 0) return;
    switch (var.t)
    {
        case DDATA_TYPE_STRING:
        {
            DString str;
            str.Attach((DWChar*)var.v);
            if (!str.IsNull()) str.Release();
            str.Detach();
            break;
        }
        case DDATA_TYPE_STRINGA:
        {
            DStringA strA;
            strA.Attach((DChar*)var.v);
            if (!strA.IsNull()) strA.Release();
            strA.Detach();
            break;
        }
        case DDATA_TYPE_BUFFER:
        {
            DBuffer buf;
            buf.Attach((DByte*)var.v);
            if (!buf.IsNull()) buf.Release();
            buf.Detach();
            break;
        }
        case DDATA_TYPE_ARRAY:
            ((DArray*)var.v)->Release();
            break;
        case DDATA_TYPE_DATA:
            ((DData*)var.v)->Release();
            break;
        default:
            // INT/UINT/FLOAT/DOUBLE/BOOL/FIX 系: var.v 是值不是 ptr, no-op.
            break;
    }
}

DVoid DData::Clear()
{
    // PR-Data: dispatch 已封装到 _ReleaseVariant. Clear() 之前自己 inline 一遍.
    int nKeyCount = (int)m_keys.GetSize();
    for (int i = 0; i < nKeyCount; i++)
    {
        _ReleaseVariant(m_data.Find(m_keys[i]));
    }

    m_keys.Empty();
    m_data.RemoveAll();
}

// 16 个标量 Add*: key 已存在时 Set 覆盖, 返回的旧值是串 / buffer / 子 DArray / 子 DData 就放掉 (台账 §2.31 —— 以前只有
// 指针型 Add* 先放旧值, 标量覆盖指针型时旧值漏掉; 旧值是标量时 _ReleaseVariant 什么都不做)。
DVoid DData::AddInt8(DUInt32 t, DInt8 c)
{
    DVariant v;
    v.t = DDATA_TYPE_INT8;
    v.v = c;
    if (m_data.Insert(t, v))
    {
        if (!m_keys.Add(t))
        {
            m_data.Remove(t);
            _ReleaseVariant(v);
        }
    }
    else if (m_data.Contains(t))
    {
        _ReleaseVariant(m_data.Set(t, v));
    }
}

DInt8 DData::GetInt8(DUInt32 t)
{
    DVariant v = m_data.Find(t);
    if (v.t == 0)
    {
        return 0;
    }
    return (DChar)v.v;
}

DVoid DData::AddUInt8(DUInt32 t, DUInt8 c)
{
    DVariant v;
    v.t = DDATA_TYPE_UINT8;
    v.v = c;
    if (m_data.Insert(t, v))
    {
        if (!m_keys.Add(t))
        {
            m_data.Remove(t);
            _ReleaseVariant(v);
        }
    }
    else if (m_data.Contains(t))
    {
        _ReleaseVariant(m_data.Set(t, v));
    }
}

DUInt8 DData::GetUInt8(DUInt32 t)
{
    DVariant v = m_data.Find(t);
    if (v.t == 0)
    {
        return 0;
    }
    return (DUInt8)v.v;
}

DVoid DData::AddInt16(DUInt32 t, DInt16 s)
{
    DVariant v;
    v.t = DDATA_TYPE_INT16;
    v.v = s;
    if (m_data.Insert(t, v))
    {
        if (!m_keys.Add(t))
        {
            m_data.Remove(t);
            _ReleaseVariant(v);
        }
    }
    else if (m_data.Contains(t))
    {
        _ReleaseVariant(m_data.Set(t, v));
    }
}

DInt16 DData::GetInt16(DUInt32 t)
{
    DVariant v = m_data.Find(t);
    if (v.t == 0)
    {
        return 0;
    }
    return (DInt16)v.v;
}

DVoid DData::AddUInt16(DUInt32 t, DUInt16 s)
{
    DVariant v;
    v.t = DDATA_TYPE_UINT16;
    v.v = s;
    if (m_data.Insert(t, v))
    {
        if (!m_keys.Add(t))
        {
            m_data.Remove(t);
            _ReleaseVariant(v);
        }
    }
    else if (m_data.Contains(t))
    {
        _ReleaseVariant(m_data.Set(t, v));
    }
}

DUInt16 DData::GetUInt16(DUInt32 t)
{
    DVariant v = m_data.Find(t);
    if (v.t == 0)
    {
        return 0;
    }
    return (DUInt16)v.v;
}

DVoid DData::AddInt32(DUInt32 t, DInt32 i)
{
    DVariant v;
    v.t = DDATA_TYPE_INT32;
    v.v = i;
    if (m_data.Insert(t, v))
    {
        if (!m_keys.Add(t))
        {
            m_data.Remove(t);
            _ReleaseVariant(v);
        }
    }
    else if (m_data.Contains(t))
    {
        _ReleaseVariant(m_data.Set(t, v));
    }
}

DInt32 DData::GetInt32(DUInt32 t)
{
    DVariant v = m_data.Find(t);
    if (v.t == 0)
    {
        return 0;
    }
    return (DInt32)v.v;
}

DVoid DData::AddUInt32(DUInt32 t, DUInt32 i)
{
    DVariant v;
    v.t = DDATA_TYPE_UINT32;
    v.v = i;
    if (m_data.Insert(t, v))
    {
        if (!m_keys.Add(t))
        {
            m_data.Remove(t);
            _ReleaseVariant(v);
        }
    }
    else if (m_data.Contains(t))
    {
        _ReleaseVariant(m_data.Set(t, v));
    }
}

DUInt32 DData::GetUInt32(DUInt32 t)
{
    DVariant v = m_data.Find(t);
    if (v.t == 0)
    {
        return 0;
    }
    return (DUInt32)v.v;
}

DVoid DData::AddInt64(DUInt32 t, DInt64 l)
{
    DVariant v;
    v.t = DDATA_TYPE_INT64;
    v.v = l;
    if (m_data.Insert(t, v))
    {
        if (!m_keys.Add(t))
        {
            m_data.Remove(t);
            _ReleaseVariant(v);
        }
    }
    else if (m_data.Contains(t))
    {
        _ReleaseVariant(m_data.Set(t, v));
    }
}

DInt64 DData::GetInt64(DUInt32 t)
{
    DVariant v = m_data.Find(t);
    if (v.t == 0)
    {
        return 0;
    }
    return (DInt64)v.v;
}

DVoid DData::AddUInt64(DUInt32 t, DUInt64 l)
{
    DVariant v;
    v.t = DDATA_TYPE_UINT64;
    v.v = l;
    if (m_data.Insert(t, v))
    {
        if (!m_keys.Add(t))
        {
            m_data.Remove(t);
            _ReleaseVariant(v);
        }
    }
    else if (m_data.Contains(t))
    {
        _ReleaseVariant(m_data.Set(t, v));
    }
}

DUInt64 DData::GetUInt64(DUInt32 t)
{
    DVariant v = m_data.Find(t);
    if (v.t == 0)
    {
        return 0;
    }
    return (DUInt64)v.v;
}

DVoid DData::AddSInt32(DUInt32 t, DInt32 i)
{
    DVariant v;
    v.t = DDATA_TYPE_SINT32;
    v.v = i;
    if (m_data.Insert(t, v))
    {
        if (!m_keys.Add(t))
        {
            m_data.Remove(t);
            _ReleaseVariant(v);
        }
    }
    else if (m_data.Contains(t))
    {
        _ReleaseVariant(m_data.Set(t, v));
    }
}

DInt32 DData::GetSInt32(DUInt32 t)
{
    DVariant v = m_data.Find(t);
    if (v.t == 0)
    {
        return 0;
    }
    return (DInt32)v.v;
}

DVoid DData::AddSInt64(DUInt32 t, DInt64 l)
{
    DVariant v;
    v.t = DDATA_TYPE_SINT64;
    v.v = l;
    if (m_data.Insert(t, v))
    {
        if (!m_keys.Add(t))
        {
            m_data.Remove(t);
            _ReleaseVariant(v);
        }
    }
    else if (m_data.Contains(t))
    {
        _ReleaseVariant(m_data.Set(t, v));
    }
}

DInt64 DData::GetSInt64(DUInt32 t)
{
    DVariant v = m_data.Find(t);
    if (v.t == 0)
    {
        return 0;
    }
    return (DInt64)v.v;
}

DVoid DData::AddFloat(DUInt32 t, DFloat f)
{
    DVariant v;
    v.t = DDATA_TYPE_FLOAT;
    DDouble d = f;
    DMemCopy(&v.v, 8, &d, 8);
    if (m_data.Insert(t, v))
    {
        if (!m_keys.Add(t))
        {
            m_data.Remove(t);
            _ReleaseVariant(v);
        }
    }
    else if (m_data.Contains(t))
    {
        _ReleaseVariant(m_data.Set(t, v));
    }
}

DFloat DData::GetFloat(DUInt32 t)
{
    DVariant v = m_data.Find(t);
    if (v.t == 0)
    {
        return 0;
    }
    DDouble d;
    DMemCopy(&d, 8, &v.v, 8);
    return (DFloat)d;
}

DVoid DData::AddDouble(DUInt32 t, DDouble f)
{
    DVariant v;
    v.t = DDATA_TYPE_DOUBLE;
    DMemCopy(&v.v, 8, &f, 8);
    if (m_data.Insert(t, v))
    {
        if (!m_keys.Add(t))
        {
            m_data.Remove(t);
            _ReleaseVariant(v);
        }
    }
    else if (m_data.Contains(t))
    {
        _ReleaseVariant(m_data.Set(t, v));
    }
}

DDouble DData::GetDouble(DUInt32 t)
{
    DVariant v = m_data.Find(t);
    if (v.t == 0)
    {
        return 0;
    }
    DDouble f;
    DMemCopy(&f, 8, &v.v, 8);
    return f;
}

DVoid DData::AddString(DUInt32 t, DCWStr s)
{
    AddString(t, DString(s));
}

DVoid DData::AddString(DUInt32 t, DString s)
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
    if (m_data.Insert(t, v))
    {
        if (!m_keys.Add(t))
        {
            m_data.Remove(t);
            _ReleaseVariant(v);
        }
    }
    else if (m_data.Contains(t))
    {
        _ReleaseVariant(m_data.Set(t, v));
    }
    else
    {
        _ReleaseVariant(v);
    }
}

DString DData::GetString(DUInt32 t)
{
    DVariant v = m_data.Find(t);
    // 指针型 getter 必须核对类型: 键存的是整数时把 v.v 当指针 Attach + AddRef 会写野地址
    // (DPBMap 在 int 键 entry 上 GetStringA 就撞过). 类型不符按"没有"处理.
    if (v.t != DDATA_TYPE_STRING)
    {
        return DString();
    }
    DString str;
    if (v.v != 0)
    {
        str.Attach((DWChar*)v.v);
        str.AddRef();
    }
    return str;
}

DVoid DData::AddStringA(DUInt32 t, DCStr sa)
{
    AddStringA(t, DStringA(sa));
}

DVoid DData::AddStringA(DUInt32 t, DStringA sa)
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
    if (m_data.Insert(t, v))
    {
        if (!m_keys.Add(t))
        {
            m_data.Remove(t);
            _ReleaseVariant(v);
        }
    }
    else if (m_data.Contains(t))
    {
        _ReleaseVariant(m_data.Set(t, v));
    }
    else
    {
        _ReleaseVariant(v);
    }
}

DStringA DData::GetStringA(DUInt32 t)
{
    DVariant v = m_data.Find(t);
    if (v.t != DDATA_TYPE_STRINGA)  // 类型不符按"没有" (见 GetString)
    {
        return DStringA();
    }
    DStringA strA;
    if (v.v != 0)
    {
        strA.Attach((DChar*)v.v);
        strA.AddRef();
    }
    return strA;
}

DVoid DData::AddBuffer(DUInt32 t, DBuffer b)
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
    if (m_data.Insert(t, v))
    {
        if (!m_keys.Add(t))
        {
            m_data.Remove(t);
            _ReleaseVariant(v);
        }
    }
    else if (m_data.Contains(t))
    {
        _ReleaseVariant(m_data.Set(t, v));
    }
    else
    {
        _ReleaseVariant(v);
    }
}

DBuffer DData::GetBuffer(DUInt32 t)
{
    DVariant v = m_data.Find(t);
    if (v.t != DDATA_TYPE_BUFFER)  // 类型不符按"没有" (见 GetString)
    {
        return DBuffer();
    }
    DBuffer buf;
    if (v.v != 0)
    {
        buf.Attach((DByte*)v.v);
        buf.AddRef();
    }
    return buf;
}

DVoid DData::AddArray(DUInt32 t, DArray* a)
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
    if (m_data.Insert(t, v))
    {
        if (!m_keys.Add(t))
        {
            m_data.Remove(t);
            _ReleaseVariant(v);
        }
    }
    else if (m_data.Contains(t))
    {
        _ReleaseVariant(m_data.Set(t, v));
    }
    else
    {
        _ReleaseVariant(v);
    }
}

DArray* DData::GetArray(DUInt32 t)
{
    DVariant var = m_data.Find(t);
    if (var.t != DDATA_TYPE_ARRAY)  // 类型不符按"没有" (见 GetString)
    {
        return NULL;
    }

    DArray* pArr = (DArray*)var.v;
    if (pArr != 0)
    {
        pArr->AddRef();
    }

    return pArr;
}

DVoid DData::AddData(DUInt32 t, DData* d)
{
    DVariant v;
    v.t = DDATA_TYPE_DATA;
    if (d == 0)
    {
        v.v = 0;
    }
    else
    {
        d->AddRef();
        v.v = (DUInt64)d;
    }
    if (m_data.Insert(t, v))
    {
        if (!m_keys.Add(t))
        {
            m_data.Remove(t);
            _ReleaseVariant(v);
        }
    }
    else if (m_data.Contains(t))
    {
        _ReleaseVariant(m_data.Set(t, v));
    }
    else
    {
        _ReleaseVariant(v);
    }
}

DData* DData::GetData(DUInt32 t)
{
    DVariant var = m_data.Find(t);
    if (var.t != DDATA_TYPE_DATA)  // 类型不符按"没有" (见 GetString)
    {
        return NULL;
    }

    DData* pData = (DData*)var.v;
    if (pData != 0)
    {
        pData->AddRef();
    }
    return pData;
}

DVoid DData::AddFix16(DUInt32 t, DUInt16 s)
{
    DVariant v;
    v.t = DDATA_TYPE_FIX16;
    v.v = s;
    if (m_data.Insert(t, v))
    {
        if (!m_keys.Add(t))
        {
            m_data.Remove(t);
            _ReleaseVariant(v);
        }
    }
    else if (m_data.Contains(t))
    {
        _ReleaseVariant(m_data.Set(t, v));
    }
}

DUInt16 DData::GetFix16(DUInt32 t)
{
    DVariant var = m_data.Find(t);
    if (var.t == 0)
    {
        return 0;
    }
    return (DUInt16)var.v;
}

DVoid DData::AddFix32(DUInt32 t, DUInt32 i)
{
    DVariant v;
    v.t = DDATA_TYPE_FIX32;
    v.v = i;
    if (m_data.Insert(t, v))
    {
        if (!m_keys.Add(t))
        {
            m_data.Remove(t);
            _ReleaseVariant(v);
        }
    }
    else if (m_data.Contains(t))
    {
        _ReleaseVariant(m_data.Set(t, v));
    }
}

DUInt32 DData::GetFix32(DUInt32 t)
{
    DVariant var = m_data.Find(t);
    if (var.t == 0)
    {
        return 0;
    }
    return (DUInt32)var.v;
}

DVoid DData::AddFix64(DUInt32 t, DUInt64 l)
{
    DVariant v;
    v.t = DDATA_TYPE_FIX64;
    v.v = l;
    if (m_data.Insert(t, v))
    {
        if (!m_keys.Add(t))
        {
            m_data.Remove(t);
            _ReleaseVariant(v);
        }
    }
    else if (m_data.Contains(t))
    {
        _ReleaseVariant(m_data.Set(t, v));
    }
}

DUInt64 DData::GetFix64(DUInt32 t)
{
    DVariant var = m_data.Find(t);
    if (var.t == 0)
    {
        return 0;
    }
    return (DUInt64)var.v;
}

DVoid DData::AddBool(DUInt32 t, DBool b)
{
    DVariant v;
    v.t = DDATA_TYPE_BOOL;
    v.v = b;
    if (m_data.Insert(t, v))
    {
        if (!m_keys.Add(t))
        {
            m_data.Remove(t);
            _ReleaseVariant(v);
        }
    }
    else if (m_data.Contains(t))
    {
        _ReleaseVariant(m_data.Set(t, v));
    }
}

DBool DData::GetBool(DUInt32 t)
{
    DVariant var = m_data.Find(t);
    if (var.t == 0)
    {
        return 0;
    }
    return (var.v != 0) ? true : false;
}

DIntArray DData::Keys()
{
    return m_keys;
}

DUInt32 DData::Type(DUInt32 t)
{
    DVariant var = m_data.Find(t);
    if (var.t == 0)
    {
        return DDATA_TYPE_UNKNOWN;
    }
    return var.t;
}

DVariant DData::Get(DUInt32 t)
{
    DVariant var = m_data.Find(t);
    if (var.t == 0)
    {
        var.t = 0;
        var.v = 0;
        return var;
    }
    return var;
}

DVoid DData::Del(DUInt32 t)
{
    DVariant var = m_data.Find(t);
    if (var.t == 0)
    {
        return;
    }
    if (m_data.Remove(t))
    {
        // 之前只摘 map 项不放引用: STRING / STRINGA / BUFFER / ARRAY / DATA 这些引用型值
        // Del 一次漏一份 (DPBOneOf::Clear 走这里, 每清一次字符串漏一块). 与 Clear() 同路.
        _ReleaseVariant(var);
        DInt32 index = m_keys.Find(t);
        if (index != -1)
        {
            m_keys.Remove(index);
        }
    }
}

DBool DData::Has(DUInt32 t)
{
    DVariant var = m_data.Find(t);
    if (var.t == 0)
    {
        return false;
    }
    return true;
}

DVoid DData::Dump(DData* nameData)
{
    DStringA strDump = GetDumpString(0, nameData);
    strDump.Print();
}

#ifndef DDATA_PARSE_MAX_DEPTH
#define DDATA_PARSE_MAX_DEPTH 1024  // 同 DJson/DXml 的嵌套上限
#endif

DStringA DData::GetDumpString(DInt32 indent, DData* nameData)
{
    DStringA strRet, strTemp;
    if (indent < 0 || indent > 64) return strRet;
    for (int i = 0; i < indent; i++)
    {
        strRet += "    ";
    }
    strTemp.Format("DData:%x Size:%d" D_LINES, (DUInt32)(DSizeT)this, (int)m_keys.GetSize());
    strRet += strTemp;
    for (int i = 0; i < (int)m_keys.GetSize(); i++)
    {
        DVariant var = m_data.Find(m_keys[i]);
        for (int j = 0; j < indent; j++)
        {
            strRet += "    ";
        }
        strRet += GetVariantString(indent, m_keys[i], var, nameData);
    }
    return strRet;
}

DStringA DData::GetVariantString(int indent, DInt32 key, DVariant v, DData* nameData)
{
    DStringA strRet, strTemp;

    DStringA rawName;
    if (nameData && (v.t != DDATA_TYPE_DATA) && (v.t != DDATA_TYPE_ARRAY))
    {
        rawName = nameData->GetStringA(key);
    }
    DStringA name;
    if (rawName.IsEmpty())
    {
        name.Format("%3d", key);
    }
    else
    {
        name.Format("%3d(%s)", key, rawName.GetStr());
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
        strRet.Format("%s: %lf" D_LINES, name.GetStr(), d);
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
            b.Attach(((DByte*)v.v));
            DStringA sa = b.ToHexString(DBUFFER_DUMP_MAX);
            strRet.Format("%s: [%d Bytes] %s" D_LINES, name.GetStr(), (int)b.GetSize(), sa.GetStr());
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
                DData* pSubName = nameData->GetData(key);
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
                DData* pSubName = nameData->GetData(key);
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
        // %llu: 实参是 DUInt64。以前写 %lu, 格式引擎按 32 位取 → ≥2^32 的值被截断 (Base review 2026-09-25 A5)。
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

DInt32 DData::GetKeyCount() const
{
    return (DInt32)m_keys.GetSize();
}

DInt32 DData::GetKeyAt(DInt32 i) const
{
    if (i < 0 || i >= (DInt32)m_keys.GetSize()) return 0;
    return m_keys[i];
}

static DStringA _EscapeJsonString(DCStr s)
{
    DStringA out;
    if (s == NULL) return out;
    for (DSizeT i = 0; s[i] != '\0'; i++)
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

DStringA DData::ToJson(DData* nameData, DInt32 indent)
{
    DStringA strRet, strTemp;
    if (indent < 0 || indent > 64) return strRet;

    if (indent == 0)
    {
        strRet += "{\n";
    }

    DStringA selfName;
    if (nameData)
        selfName = nameData->GetStringA(DDATA_SELFNAME);
    if (selfName.IsEmpty())
        strTemp = "\"Data\"";
    else
        strTemp.Format("\"%s\"", _EscapeJsonString(selfName.GetStr()).GetStr());
    strTemp += ":\n";
    strRet += strTemp;

    for (int i = 0; i < indent; i++)
    {
        strRet += "    ";
    }
    strRet += "{\n";

    for (int i = 0; i < (int)m_keys.GetSize(); i++)
    {
        DVariant var = m_data.Find(m_keys[i]);
        for (int j = 0; j < indent + 1; j++)
        {
            strRet += "    ";
        }
        strRet += GetVariantJson(indent, m_keys[i], var, nameData);
        if (i < (int)(m_keys.GetSize() - 1))
        {
            strRet += ",";
        }
        strRet += "\n";
    }
    for (int i = 0; i < indent; i++)
    {
        strRet += "    ";
    }
    strRet += "}";
    if (indent == 0)
    {
        strRet += "\n}";
    }
    return strRet;
}

DStringA DData::GetVariantJson(DInt32 indent, DInt32 key, DVariant v, DData* nameData)
{
    DStringA strRet, strTemp;

    DStringA name;
    if (nameData && (v.t != DDATA_TYPE_DATA) && (v.t != DDATA_TYPE_ARRAY))
    {
        name = _EscapeJsonString(nameData->GetStringA(key).GetStr());
    }
    if (name.IsEmpty())
    {
        name.Format("%3d", key);
    }

    if (v.t == DDATA_TYPE_INT8)
    {
        strRet.Format("\"%s\": %d", name.GetStr(), (DChar)v.v);
    }
    else if (v.t == DDATA_TYPE_UINT8)
    {
        strRet.Format("\"%s\": %u", name.GetStr(), (DByte)v.v);
    }
    else if (v.t == DDATA_TYPE_INT16)
    {
        strRet.Format("\"%s\": %d", name.GetStr(), (DInt16)v.v);
    }
    else if (v.t == DDATA_TYPE_UINT16)
    {
        strRet.Format("\"%s\": %u", name.GetStr(), (DUInt16)v.v);
    }
    else if (v.t == DDATA_TYPE_INT32)
    {
        strRet.Format("\"%s\": %d", name.GetStr(), (DInt32)v.v);
    }
    else if (v.t == DDATA_TYPE_UINT32)
    {
        strRet.Format("\"%s\": %u", name.GetStr(), (DUInt32)v.v);
    }
    else if (v.t == DDATA_TYPE_INT64)
    {
        strRet.Format("\"%s\": %I64d", name.GetStr(), (DInt64)v.v);
    }
    else if (v.t == DDATA_TYPE_UINT64)
    {
        strRet.Format("\"%s\": %I64u", name.GetStr(), (DUInt64)v.v);
    }
    else if (v.t == DDATA_TYPE_FLOAT)
    {
        DDouble d = 0;
        DMemCopy(&d, 8, &v.v, 8);
        strRet.Format("\"%s\": %lf", name.GetStr(), d);
    }
    else if (v.t == DDATA_TYPE_DOUBLE)
    {
        DDouble d = 0;
        DMemCopy(&d, 8, &v.v, 8);
        strRet.Format("\"%s\": %lf", name.GetStr(), d);
    }
    else if (v.t == DDATA_TYPE_STRING)
    {
        DString strU;
        if (v.v != 0)
        {
            strU.Attach((DWChar*)v.v);
            DStringA utf8 = strU.ToUTF8();
            strU.Detach();
            DStringA esc = _EscapeJsonString(utf8.GetStr());
            strRet.Format("\"%s\": \"%s\"", name.GetStr(), esc.GetStr());
        }
        else
        {
            strRet.Format("\"%s\": null", name.GetStr());
        }
    }
    else if (v.t == DDATA_TYPE_STRINGA)
    {
        DStringA strA;
        if (v.v != 0)
        {
            strA.Attach((DChar*)v.v);
            DStringA esc = _EscapeJsonString(strA.GetStr());
            strA.Detach();
            strRet.Format("\"%s\": \"%s\"", name.GetStr(), esc.GetStr());
        }
        else
        {
            strRet.Format("\"%s\": null", name.GetStr());
        }
    }
    else if (v.t == DDATA_TYPE_BUFFER)
    {
        DBuffer b;
        if (v.v != 0)
        {
            b.Attach(((DByte*)v.v));
            DStringA sa = b.ToHexString(DBUFFER_DUMP_MAX);
            strRet.Format("\"%s\": \"%s\"", name.GetStr(), sa.GetStr());
            b.Detach();
        }
        else
        {
            strRet.Format("\"%s\": null", name.GetStr());
        }
    }
    else if (v.t == DDATA_TYPE_ARRAY)
    {
        DArray* pSub = (DArray*)v.v;
        if (pSub)
        {
            if (nameData)
            {
                DData* pSubName = nameData->GetData(key);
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
            strTemp.Format("\"%s\": null", name.GetStr());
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
                DData* pSubName = nameData->GetData(key);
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
            strTemp.Format("\"%s\": null", name.GetStr());
            strRet += strTemp;
        }
    }
    else if (v.t == DDATA_TYPE_FIX16)
    {
        strRet.Format("\"%s\": %u", name.GetStr(), (DUInt16)v.v);
    }
    else if (v.t == DDATA_TYPE_FIX32)
    {
        strRet.Format("\"%s\": %u", name.GetStr(), (DUInt32)v.v);
    }
    else if (v.t == DDATA_TYPE_FIX64)
    {
        strRet.Format("\"%s\": %llu", name.GetStr(), (DUInt64)v.v);  // %llu, 同上 (A5)
    }
    else if (v.t == DDATA_TYPE_BOOL)
    {
        strRet.Format("\"%s\": %s", name.GetStr(), (v.v != 0) ? "true" : "false");
    }
    else if (v.t == DDATA_TYPE_SINT32)
    {
        strRet.Format("\"%s\": %d", name.GetStr(), (DInt32)v.v);
    }
    else if (v.t == DDATA_TYPE_SINT64)
    {
        strRet.Format("\"%s\": %I64d", name.GetStr(), (DInt64)v.v);
    }

    return strRet;
}

DData* DData::CreateDData(DUInt32 uSize)
{
    DData* pData = DNEW DData(_NoAllocTag());
    if (pData == NULL) return NULL;
    pData->AddRef();
    if (!pData->_Init(uSize))
    {
        pData->Release();
        return NULL;
    }
    return pData;
}

DData* DData::CreateNameData(DNameInfo* ninfo, DUInt32 count)
{
    if (ninfo == NULL && count > 0) return NULL;
    DData* pData = DData::CreateDData(count ? count : 1);
    if (pData == NULL) return NULL;
    for (DUInt32 i = 0; i < count; i++)
    {
        DStringA val(ninfo[i].keyName);
        if (ninfo[i].keyName != NULL && ninfo[i].keyName[0] != '\0' && val.GetDataLength() == 0)
        {
            pData->Release();
            return NULL;
        }
        pData->AddStringA(ninfo[i].keyIndex, val);
        if (!pData->Has(ninfo[i].keyIndex))
        {
            pData->Release();
            return NULL;
        }
    }
    return pData;
}

DVoid DData::AddVariant(DUInt32 t, DVariant v)
{
    if (v.t == DDATA_TYPE_UNKNOWN || v.t == DDATA_TYPE_POINTER || v.t > DDATA_TYPE_SINT64) return;
    _RetainVariant(v);
    // 覆盖既有键: 走 Set 原地替换并释放返回的旧值, 避免 Remove + Insert 往 m_keys 重复追加同一 key 导致 Clear() 二次释放。
    if (m_data.Insert(t, v))
    {
        if (!m_keys.Add(t))
        {
            m_data.Remove(t);
            _ReleaseVariant(v);
        }
    }
    else if (m_data.Contains(t))
    {
        _ReleaseVariant(m_data.Set(t, v));
    }
    else
    {
        _ReleaseVariant(v);
    }
}

DVariant DData::GetVariant(DUInt32 t)
{
    DVariant var = m_data.Find(t);
    if (var.t == 0)
    {
        DVariant v;
        v.t = 0;
        v.v = 0;
        return v;
    }
    return var;
}

DData* DData::Copy()
{
    DUInt32 nItemCount = m_keys.GetSize();
    if (nItemCount == 0) return NULL;

    DData* pNewData = DData::CreateDData(nItemCount);
    if (pNewData == NULL) return NULL;
    for (int i = 0; i < (int)nItemCount; i++)
    {
        DVariant v = m_data.Find(m_keys[i]);
        pNewData->AddVariant(m_keys[i], v);
    }
    if ((DUInt32)pNewData->GetKeyCount() != nItemCount)
    {
        pNewData->Release();
        return NULL;
    }
    return pNewData;
}

DInt32 DData::AddRef()
{
    m_refCount++;
    return m_refCount;
}

DVoid DData::Release()
{
    m_refCount--;
    if (m_refCount == 0)
    {
        DDELETE this;
    }
}

void* DData::operator new(size_t size) noexcept
{
    return DALLOC(size);
}

void* DData::operator new(size_t size, const DNewNothrowTag&) noexcept
{
    return DALLOC(size);
}

void* DData::operator new(size_t size, const char* file, int line) noexcept
{
    return DMemAlloc::DAlloc(size, file, line);
}

void DData::operator delete(void* p) noexcept
{
    DFREE(p);
}

void DData::operator delete(void* p, const DNewNothrowTag&) noexcept
{
    DFREE(p);
}

void DData::operator delete(void* p, const char* file, int line) noexcept
{
    (void)file;
    (void)line;
    DFREE(p);
}

DBuffer DData::ToBuffer(DInt32 depth)
{
    if (depth < 0 || depth > DDATA_PARSE_MAX_DEPTH) return DBuffer();
    DGrowBuffer gb;
    DUInt64 minBytes = 5;
    gb.AddUInt8(1);                       //Ver
    gb.AddUInt32((int)m_keys.GetSize());  //KeySize
    for (int i = 0; i < (int)m_keys.GetSize(); i++)
    {
        DVariant var = m_data.Find(m_keys[i]);
        gb.AddUInt32(m_keys[i]);
        minBytes += 4;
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
            // 之前误写成 DDATA_TYPE_INT64 (值一样, 但 CreateFromBuffer 回来类型码变了).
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
                b.Attach(((DByte*)var.v));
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
            gb.AddUInt16((DUInt16)var.v);
            minBytes += 3;
        }
        else if (var.t == DDATA_TYPE_FIX32)
        {
            gb.AddUInt8(DDATA_TYPE_FIX32);
            gb.AddUInt32((DUInt32)var.v);
            minBytes += 5;
        }
        else if (var.t == DDATA_TYPE_FIX64)
        {
            gb.AddUInt8(DDATA_TYPE_FIX64);
            gb.AddUInt64((DUInt64)var.v);
            minBytes += 9;
        }
        else if (var.t == DDATA_TYPE_BOOL)
        {
            gb.AddUInt8(DDATA_TYPE_BOOL);
            gb.AddUInt8(var.v ? true : false);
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

/*
DDATA_TYPE_INT8    = 1,
DDATA_TYPE_UINT8   = 2,
DDATA_TYPE_INT16   = 3,
DDATA_TYPE_UINT16  = 4,
DDATA_TYPE_INT32   = 5,		//support PB + SINT32
DDATA_TYPE_UINT32  = 6,		//support PB
DDATA_TYPE_INT64   = 7,		//support PB + SINT64
DDATA_TYPE_UINT64  = 8,		//support PB
DDATA_TYPE_FLOAT   = 9,		//support PB
DDATA_TYPE_DOUBLE  = 10,	//support PB
DDATA_TYPE_STRING  = 11,	//support PB (same as Buffer)
DDATA_TYPE_STRINGA = 12,	//support PB
DDATA_TYPE_BUFFER  = 13,	//support PB
DDATA_TYPE_ARRAY   = 14,	//support PB
DDATA_TYPE_DATA    = 15,	//support PB
DDATA_TYPE_FIX16   = 16,
DDATA_TYPE_FIX32   = 17,	//support PB
DDATA_TYPE_FIX64   = 18,	//support PB
DDATA_TYPE_BOOL    = 19,	//support PB
*/

DData* DData::CreateFromBuffer(DBuffer buf, DInt32 depth)
{
    // Backlog 1.16: 递归深度上限 — 恶意/损坏 buffer 每层 ~13 字节即可叠上万层
    // 打穿调用栈 (DJson/DXml 已有同款上限)。对外默认 depth=0 签名不变。
    if (depth < 0 || depth > DDATA_PARSE_MAX_DEPTH) return NULL;
    if (buf.GetSize() < 5) return NULL;
    DData* pDataRet = NULL;
    DReadBuffer rb(buf);
    DByte ver = rb.ReadUInt8();
    if (ver == 1)
    {
        DUInt32 size = rb.ReadUInt32();
        if (size == 0)
        {
            // 空对象 ToBuffer() 出 5 字节 (ver+size) — 返回空 DData 让
            // Save→Load 恒等 (旧版返 NULL; Backlog 1.18)。
            pDataRet = DData::CreateDData(0);
        }
        else if (size <= (buf.GetSize() - 5) / 6)  // 每条至少 4B key + 1B type + 1B payload = 6B
        {
            pDataRet = DData::CreateDData(size);
            if (pDataRet == NULL) return NULL;
            for (DUInt32 i = 0; i < size; i++)
            {
                if (rb.GetRemainLength() < 6)
                {
                    pDataRet->Release();
                    return NULL;
                }
                DUInt32 key = rb.ReadUInt32();
                DByte t = rb.ReadUInt8();
                const DBool hadKey = pDataRet->Has(key);
                const DInt32 prevKeys = pDataRet->GetKeyCount();
                if (t == DDATA_TYPE_INT8)
                {
                    pDataRet->AddInt8(key, (DChar)rb.ReadUInt8());
                }
                else if (t == DDATA_TYPE_UINT8)
                {
                    pDataRet->AddUInt8(key, (DByte)rb.ReadUInt8());
                }
                else if (t == DDATA_TYPE_INT16)
                {
                    if (rb.GetRemainLength() < 2)
                    {
                        pDataRet->Release();
                        return NULL;
                    }
                    pDataRet->AddInt16(key, (DInt16)rb.ReadUInt16());
                }
                else if (t == DDATA_TYPE_UINT16)
                {
                    if (rb.GetRemainLength() < 2)
                    {
                        pDataRet->Release();
                        return NULL;
                    }
                    pDataRet->AddUInt16(key, (DUInt16)rb.ReadUInt16());
                }
                else if (t == DDATA_TYPE_INT32)
                {
                    if (rb.GetRemainLength() < 4)
                    {
                        pDataRet->Release();
                        return NULL;
                    }
                    pDataRet->AddInt32(key, (DInt32)rb.ReadUInt32());
                }
                else if (t == DDATA_TYPE_UINT32)
                {
                    if (rb.GetRemainLength() < 4)
                    {
                        pDataRet->Release();
                        return NULL;
                    }
                    pDataRet->AddUInt32(key, (DUInt32)rb.ReadUInt32());
                }
                else if (t == DDATA_TYPE_INT64)
                {
                    if (rb.GetRemainLength() < 8)
                    {
                        pDataRet->Release();
                        return NULL;
                    }
                    pDataRet->AddInt64(key, (DInt64)rb.ReadUInt64());
                }
                else if (t == DDATA_TYPE_UINT64)
                {
                    if (rb.GetRemainLength() < 8)
                    {
                        pDataRet->Release();
                        return NULL;
                    }
                    pDataRet->AddUInt64(key, (DUInt64)rb.ReadUInt64());
                }
                else if (t == DDATA_TYPE_FLOAT)
                {
                    if (rb.GetRemainLength() < 4)
                    {
                        pDataRet->Release();
                        return NULL;
                    }
                    pDataRet->AddFloat(key, (DFloat)rb.ReadFloat());
                }
                else if (t == DDATA_TYPE_DOUBLE)
                {
                    if (rb.GetRemainLength() < 8)
                    {
                        pDataRet->Release();
                        return NULL;
                    }
                    pDataRet->AddDouble(key, (DDouble)rb.ReadDouble());
                }
                else if (t == DDATA_TYPE_STRING)
                {
                    if (rb.GetRemainLength() < 4)
                    {
                        pDataRet->Release();
                        return NULL;
                    }
                    DUInt32 remBefore = (DUInt32)rb.GetRemainLength();
                    DString strVal = rb.ReadString();
                    if (rb.IsTruncated() ||
                        (remBefore - (DUInt32)rb.GetRemainLength() > 4u && strVal.GetDataLength() == 0))
                    {
                        pDataRet->Release();
                        return NULL;
                    }
                    pDataRet->AddString(key, strVal);
                }
                else if (t == DDATA_TYPE_STRINGA)
                {
                    if (rb.GetRemainLength() < 4)
                    {
                        pDataRet->Release();
                        return NULL;
                    }
                    DUInt32 remBefore = (DUInt32)rb.GetRemainLength();
                    DStringA strAVal = rb.ReadStringA();
                    if (rb.IsTruncated() ||
                        (remBefore - (DUInt32)rb.GetRemainLength() > 4u && strAVal.GetDataLength() == 0))
                    {
                        pDataRet->Release();
                        return NULL;
                    }
                    pDataRet->AddStringA(key, strAVal);
                }
                else if (t == DDATA_TYPE_BUFFER)
                {
                    if (rb.GetRemainLength() < 4)
                    {
                        pDataRet->Release();
                        return NULL;
                    }
                    DUInt32 remBefore = (DUInt32)rb.GetRemainLength();
                    DBuffer bufVal = rb.ReadBuffer();
                    DUInt32 consumed = remBefore - (DUInt32)rb.GetRemainLength();
                    if (rb.IsTruncated() || consumed < 4u || bufVal.GetSize() != consumed - 4u)
                    {
                        pDataRet->Release();
                        return NULL;
                    }
                    pDataRet->AddBuffer(key, bufVal);
                }
                else if (t == DDATA_TYPE_ARRAY)
                {
                    if (rb.GetRemainLength() < 4)
                    {
                        pDataRet->Release();
                        return NULL;
                    }
                    DUInt32 remBefore = (DUInt32)rb.GetRemainLength();
                    DBuffer subBuf = rb.ReadBuffer();
                    DUInt32 consumed = remBefore - (DUInt32)rb.GetRemainLength();
                    if (rb.IsTruncated() || consumed < 4u || subBuf.GetSize() != consumed - 4u)
                    {
                        pDataRet->Release();
                        return NULL;
                    }
                    DArray* pArr = (subBuf.GetSize() > 0) ? DArray::CreateFromBuffer(subBuf, depth + 1) : NULL;
                    if (subBuf.GetSize() > 0 && pArr == NULL)
                    {
                        pDataRet->Release();
                        return NULL;
                    }
                    pDataRet->AddArray(key, pArr);
                    if (pArr)
                    {
                        pArr->Release();
                    }
                }
                else if (t == DDATA_TYPE_DATA)
                {
                    if (rb.GetRemainLength() < 4)
                    {
                        pDataRet->Release();
                        return NULL;
                    }
                    DUInt32 remBefore = (DUInt32)rb.GetRemainLength();
                    DBuffer subBuf = rb.ReadBuffer();
                    DUInt32 consumed = remBefore - (DUInt32)rb.GetRemainLength();
                    if (rb.IsTruncated() || consumed < 4u || subBuf.GetSize() != consumed - 4u)
                    {
                        pDataRet->Release();
                        return NULL;
                    }
                    DData* pSubData = (subBuf.GetSize() > 0) ? DData::CreateFromBuffer(subBuf, depth + 1) : NULL;
                    if (subBuf.GetSize() > 0 && pSubData == NULL)
                    {
                        pDataRet->Release();
                        return NULL;
                    }
                    pDataRet->AddData(key, pSubData);
                    if (pSubData)
                    {
                        pSubData->Release();
                    }
                }
                else if (t == DDATA_TYPE_FIX16)
                {
                    if (rb.GetRemainLength() < 2)
                    {
                        pDataRet->Release();
                        return NULL;
                    }
                    pDataRet->AddFix16(key, (DUInt16)rb.ReadUInt16());
                }
                else if (t == DDATA_TYPE_FIX32)
                {
                    if (rb.GetRemainLength() < 4)
                    {
                        pDataRet->Release();
                        return NULL;
                    }
                    pDataRet->AddFix32(key, (DUInt32)rb.ReadUInt32());
                }
                else if (t == DDATA_TYPE_FIX64)
                {
                    if (rb.GetRemainLength() < 8)
                    {
                        pDataRet->Release();
                        return NULL;
                    }
                    pDataRet->AddFix64(key, (DUInt64)rb.ReadUInt64());
                }
                else if (t == DDATA_TYPE_BOOL)
                {
                    pDataRet->AddBool(key, rb.ReadUInt8() ? true : false);
                }
                else if (t == DDATA_TYPE_SINT32)
                {
                    if (rb.GetRemainLength() < 4)
                    {
                        pDataRet->Release();
                        return NULL;
                    }
                    pDataRet->AddSInt32(key, (DInt32)rb.ReadUInt32());
                }
                else if (t == DDATA_TYPE_SINT64)
                {
                    if (rb.GetRemainLength() < 8)
                    {
                        pDataRet->Release();
                        return NULL;
                    }
                    pDataRet->AddSInt64(key, (DInt64)rb.ReadUInt64());
                }
                else
                {
                    // 未知类型码: 不消费 payload 也不报错会让后续字节错位,
                    // 静默产出垃圾对象 (Backlog 1.16)。
                    pDataRet->Release();
                    return NULL;
                }
                if (!hadKey && pDataRet->GetKeyCount() != prevKeys + 1)
                {
                    pDataRet->Release();
                    return NULL;
                }
            }
        }
    }

    return pDataRet;
}
