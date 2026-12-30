//
//  DData.h
//
//  Created by BTCWit Contributors on 21/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DNew.h"
#include "Base/DVector.h"
#include "Data/Map/DMap.h"


#define DDATA_SELFNAME 9999

#define DBUFFER_DUMP_MAX 30

typedef struct tagDNameInfo
{
    DInt32 keyIndex;
    DCStr keyName;
} DNameInfo;

class DStringA;
class DString;
class DBuffer;
class DArray;

//4+12+12=28 (32 bit)
//4(8)+16+16=40 (64 bit)
class DAPI DData
{
public:
    DData();
    explicit DData(DUInt32 dataSize);
    ~DData();

public:
    DVoid AddInt8(DUInt32 t, DInt8 c);
    DInt8 GetInt8(DUInt32 t);
    DVoid AddUInt8(DUInt32 t, DUInt8 c);
    DUInt8 GetUInt8(DUInt32 t);
    DVoid AddInt16(DUInt32 t, DInt16 s);
    DInt16 GetInt16(DUInt32 t);
    DVoid AddUInt16(DUInt32 t, DUInt16 s);
    DUInt16 GetUInt16(DUInt32 t);
    DVoid AddInt32(DUInt32 t, DInt32 i);
    DInt32 GetInt32(DUInt32 t);
    DVoid AddUInt32(DUInt32 t, DUInt32 i);
    DUInt32 GetUInt32(DUInt32 t);
    DVoid AddInt64(DUInt32 t, DInt64 l);
    DInt64 GetInt64(DUInt32 t);
    DVoid AddUInt64(DUInt32 t, DUInt64 l);
    DUInt64 GetUInt64(DUInt32 t);
    DVoid AddFloat(DUInt32 t, DFloat f);
    DFloat GetFloat(DUInt32 t);
    DVoid AddDouble(DUInt32 t, DDouble f);
    DDouble GetDouble(DUInt32 t);
    DVoid AddString(DUInt32 t, DCWStr s);
    DVoid AddString(DUInt32 t, DString s);
    DString GetString(DUInt32 t);
    DVoid AddStringA(DUInt32 t, DStringA sa);
    DVoid AddStringA(DUInt32 t, DCStr sa);
    DStringA GetStringA(DUInt32 t);
    DVoid AddBuffer(DUInt32 t, DBuffer b);
    DBuffer GetBuffer(DUInt32 t);
    DVoid AddArray(DUInt32 t, DArray* a);
    DArray* GetArray(DUInt32 t);
    DVoid AddData(DUInt32 t, DData* d);
    DData* GetData(DUInt32 t);
    DVoid AddFix16(DUInt32 t, DUInt16 s);
    DUInt16 GetFix16(DUInt32 t);
    DVoid AddFix32(DUInt32 t, DUInt32 i);
    DUInt32 GetFix32(DUInt32 t);
    DVoid AddFix64(DUInt32 t, DUInt64 l);
    DUInt64 GetFix64(DUInt32 t);
    DVoid AddBool(DUInt32 t, DBool b);
    DBool GetBool(DUInt32 t);
    // PB sint32 / sint64 (zigzag varint): 值与 INT32 / INT64 存同一个槽位, 只有类型码不同,
    // 所以 GetInt32 / GetInt64 也能读到; 类型码给 DPBHelper 选 wire 编码用.
    DVoid AddSInt32(DUInt32 t, DInt32 i);
    DInt32 GetSInt32(DUInt32 t);
    DVoid AddSInt64(DUInt32 t, DInt64 l);
    DInt64 GetSInt64(DUInt32 t);

public:
    DIntArray Keys();
    DUInt32 Type(DUInt32 t);
    DVariant Get(DUInt32 t);
    DVoid Del(DUInt32 t);
    DBool Has(DUInt32 t);
    DVoid AddVariant(DUInt32 t, DVariant v);
    DVariant GetVariant(DUInt32 t);

    // 遍历用: 有哪些 key、第 i 个是哪个。
    //
    // 没有这两个就没法写"通用的 DData 遍历器" —— 一个自描述的容器却枚举不出自己
    // 装了什么, 只能靠调用方另外记一份 key 清单, 那份清单迟早跟数据对不上。
    // (内部的 ToJson / GetDumpString 一直在直接读 m_keys, 等于这个能力本来就有,
    //  只是没开出来。) 顺序 = 插入顺序。
    DInt32 GetKeyCount() const;
    DInt32 GetKeyAt(DInt32 i) const;

    DVoid Dump(DData* nameData = NULL);
    DStringA GetDumpString(DInt32 indent, DData* nameData);
    DStringA GetVariantString(DInt32 indent, DInt32 key, DVariant v, DData* nameData);

    DStringA ToJson(DData* nameData = NULL, DInt32 indent = 0);
    DStringA GetVariantJson(DInt32 indent, DInt32 key, DVariant v, DData* nameData);

public:
    DBuffer ToBuffer(DInt32 depth = 0);
    // depth: 内部递归用 (恶意嵌套打穿栈防御, 上限 1024 同 DJson/DXml); 调用方用默认值。
    static DData* CreateFromBuffer(DBuffer buf, DInt32 depth = 0);

public:
    static DData* CreateDData(DUInt32 uSize = 82);
    static DData* CreateNameData(DNameInfo* ninfo, DUInt32 count);
    DInt32 AddRef();
    DVoid Release();
    DData* Copy();
    DVoid Clear();

public:
    void* operator new(size_t size) noexcept;
    void operator delete(void* p) noexcept;
    void* operator new(size_t size, const DNewNothrowTag&) noexcept;
    void operator delete(void* p, const DNewNothrowTag&) noexcept;
    void* operator new(size_t size, const char* file, int line) noexcept;
    void operator delete(void* p, const char* file, int line) noexcept;

private:
    struct _NoAllocTag
    {
    };
    explicit DData(_NoAllocTag) noexcept;
    DBool _Init(DUInt32 dataSize);

    // PR-Data: 之前每个 Add{String,StringA,Buffer,Array,Data} 都内联了一段
    // "release previous" 但都 unconditionally 把 var.v 当对应类型 ptr cast.
    // 如果 caller 先 AddInt8(t, 5) 再 AddString(t, "x"), AddString 会
    // 拿 5 当 DWChar* 然后 Release/Detach — UB / segfault. 收编到一个
    // helper, 按 var.t dispatch.
    DVoid _ReleaseVariant(DVariant var);

private:
    DInt32 m_refCount;
    DInt2VarMap m_data;
    DIntArray m_keys;

    D_DISALLOW_COPY_AND_ASSIGN(DData);
};
