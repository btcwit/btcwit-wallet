//
//  DArray.h
//
//  Created by BTCWit Contributors on 21/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DNew.h"
#include "Base/DVector.h"

#define DARRAY_SIZEDEFALUT 20

class DStringA;
class DString;
class DBuffer;
class DData;

//4+16=20 (32 bit)
//4(8)+24=32 (64 bit)
class DAPI DArray
{
public:
    DArray();
    explicit DArray(DUInt32 dataSize);
    ~DArray();
    DArray(const DArray&) = delete;
    DArray& operator=(const DArray&) = delete;
    // C++11 move ctor / assignment：DArray 持有 DValArray 值类型，move 直接把
    // 底层 m_array 的 buffer 接管过来，不走 element-by-element 复制 + addref。
    // 同 PR #22 给 DStringA/DStringRefA/DBuffer 加的 move 语义。
    DArray(DArray&& src) noexcept;
    DArray& operator=(DArray&& src) noexcept;

public:
    DVoid AddInt8(DChar c);
    DChar GetInt8(DUInt32 index);
    DVoid AddUInt8(DByte c);
    DByte GetUInt8(DUInt32 index);
    DVoid AddInt16(DInt16 s);
    DInt16 GetInt16(DUInt32 index);
    DVoid AddUInt16(DUInt16 s);
    DUInt16 GetUInt16(DUInt32 index);
    DVoid AddInt32(DInt32 i);
    DInt32 GetInt32(DUInt32 index);
    DVoid AddUInt32(DUInt32 i);
    DUInt32 GetUInt32(DUInt32 index);
    DVoid AddInt64(DInt64 l);
    DInt64 GetInt64(DUInt32 index);
    DVoid AddUInt64(DUInt64 l);
    DUInt64 GetUInt64(DUInt32 index);
    DVoid AddFloat(DFloat f);
    DFloat GetFloat(DUInt32 index);
    DVoid AddDouble(DDouble f);
    DDouble GetDouble(DUInt32 index);
    DVoid AddString(DCWStr str);
    DVoid AddString(DString s);
    DString GetString(DUInt32 index);
    DVoid AddStringA(DCStr sa);
    DVoid AddStringA(DStringA sa);
    DStringA GetStringA(DUInt32 index);
    DVoid AddBuffer(const DBuffer& b);
    DBuffer GetBuffer(DUInt32 index);
    DVoid AddArray(DArray* a);
    DArray* GetArray(DUInt32 index);
    DVoid AddData(DData* d);
    DData* GetData(DUInt32 index);
    DVoid AddFix16(DUInt16 s);
    DUInt16 GetFix16(DUInt32 index);
    DVoid AddFix32(DUInt32 i);
    DUInt32 GetFix32(DUInt32 index);
    DVoid AddFix64(DUInt64 l);
    DUInt64 GetFix64(DUInt32 index);
    DVoid AddBool(DBool b);
    DBool GetBool(DUInt32 t);

public:
    DUInt32 GetSize();
    DUInt32 GetArrayType();
    DUInt32 GetType(DUInt32 index);
    // 删掉 index 处的元素 (后面的前移); 它是 String / StringA / Buffer / Array / Data 时一并放掉数组持有的那份引用,
    // 同 Clear (台账 §2.31: 以前只挪位不放, 删掉的全漏)。越界无操作。
    DVoid Remove(DUInt32 index);

    DVoid Dump(DData* nameData = NULL);
    DStringA GetDumpString(DInt32 indent, DData* nameData);
    DStringA GetVariantString(DInt32 indent, DInt32 index, DVariant v, DData* nameData);

    DStringA ToJson(DData* nameData = NULL, DInt32 indent = 0);
    DStringA GetVariantJson(DInt32 indent, DInt32 index, DVariant v, DData* nameData);

public:
    DBuffer ToBuffer(DInt32 depth = 0);
    // depth: 内部递归用 (恶意嵌套 ARRAY/DATA 打穿栈防御, 上限同 DData 1024); 调用方用默认值。
    static DArray* CreateFromBuffer(DBuffer buf, DInt32 depth = 0);

public:
    static DArray* CreateDArray(DUInt32 uSize = DARRAY_SIZEDEFALUT);
    DInt32 AddRef();
    DVoid Release();
    DArray* Copy();
    DVoid Clear();

public:
    DVoid AddVariant(DVariant v);
    DVariant GetVariant(DUInt32 index);
    DVoid SetVariant(DUInt32 index, DVariant v);

public:
    DVoid* operator new(size_t size) noexcept;
    DVoid operator delete(DVoid* p) noexcept;
    DVoid* operator new(size_t size, const DNewNothrowTag&) noexcept;
    DVoid operator delete(DVoid* p, const DNewNothrowTag&) noexcept;
    DVoid* operator new(size_t size, DCStr file, DInt32 line) noexcept;
    DVoid operator delete(DVoid* p, DCStr file, DInt32 line) noexcept;

private:
    struct _NoAllocTag
    {
    };
    explicit DArray(_NoAllocTag) noexcept;
    DBool _Init(DUInt32 dataSize);

    DInt32 m_refCount;
    DValArray m_array;
};
