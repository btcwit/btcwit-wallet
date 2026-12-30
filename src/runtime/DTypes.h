//
//  DTypes.h
//
//  Created by BTCWit Contributors on 06/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//

#pragma once

#include "DConfig.h"

//Basic Types
typedef unsigned char DByte;
typedef char DChar;
typedef char* DStr;
typedef const char* DCStr;

//for u"xxx"
typedef char16_t DWChar;
typedef char16_t* DWStr;
typedef const char16_t* DCWStr;

typedef unsigned int DUChar;
typedef unsigned int* DUStr;
typedef const unsigned int* DCUStr;

typedef signed char DInt8;
typedef unsigned char DUInt8;
typedef short DInt16;
typedef unsigned short DUInt16;
typedef int DInt32;
typedef unsigned int DUInt32;
typedef long long DInt64;
typedef unsigned long long DUInt64;

typedef float DFloat;
typedef double DDouble;
typedef long double DLDouble;
typedef bool DBool;
typedef void DVoid;
typedef void* DVoidPtr;

#if defined(TARGET_64BIT)
typedef DInt64 DPtrDiff;
typedef DInt64 DSSizeT;
typedef DInt64 DIntPtr;
typedef DUInt64 DUIntPtr;
typedef DUInt64 DSizeT;
typedef DUInt64 DHandle;
typedef DUInt64 DULong;
#else
typedef DInt32 DPtrDiff;
typedef DInt32 DSSizeT;
typedef DInt32 DIntPtr;
typedef DUInt32 DUIntPtr;
typedef DUInt32 DSizeT;
typedef DUInt32 DHandle;
typedef DUInt32 DULong;
#endif

#if defined(__CHAR_UNSIGNED__) || defined(_CHAR_UNSIGNED)
#define D_CHAR_MAX 0xff
#define D_CHAR_MIN 0
#else
#define D_CHAR_MAX 0x7f
#define D_CHAR_MIN (-128)
#endif
#define D_SCHAR_MAX 127
#define D_SCHAR_MIN (-128)
#define D_UCHAR_MAX 0xff

#define D_SHRT_MAX 32767
#define D_SHRT_MIN (-32768)
#define D_USHRT_MAX 0xffff

#define D_INT_MAX 2147483647
#define D_INT_MIN (-2147483647 - 1)
#define D_UINT_MAX 0xffffffffU

#if defined(TARGET_64BIT) && !defined(BUILD_FOR_WINDOWS)
#define D_LONG_MAX 9223372036854775807L
#define D_LONG_MIN (-9223372036854775807L - 1L)
#define D_ULONG_MAX 0xffffffffffffffffUL
#else
#define D_LONG_MAX 2147483647L
#define D_LONG_MIN (-2147483647L - 1)
#define D_ULONG_MAX 0xffffffffUL
#endif

#define D_INT64_MAX 9223372036854775807LL
#define D_INT64_MIN (-9223372036854775807LL - 1LL)
#define D_UINT64_MAX 0xffffffffffffffffULL

typedef enum tagDDataType
{
    DDATA_TYPE_UNKNOWN = 0,
    DDATA_TYPE_INT8 = 1,
    DDATA_TYPE_UINT8 = 2,
    DDATA_TYPE_INT16 = 3,
    DDATA_TYPE_UINT16 = 4,
    DDATA_TYPE_INT32 = 5,     //support PB (int32 / enum, varint)
    DDATA_TYPE_UINT32 = 6,    //support PB
    DDATA_TYPE_INT64 = 7,     //support PB (int64, varint)
    DDATA_TYPE_UINT64 = 8,    //support PB
    DDATA_TYPE_FLOAT = 9,     //support PB
    DDATA_TYPE_DOUBLE = 10,   //support PB
    DDATA_TYPE_STRING = 11,   //support PB (same as Buffer)
    DDATA_TYPE_STRINGA = 12,  //support PB
    DDATA_TYPE_BUFFER = 13,   //support PB
    DDATA_TYPE_ARRAY = 14,    //support PB
    DDATA_TYPE_DATA = 15,     //support PB
    DDATA_TYPE_FIX16 = 16,
    DDATA_TYPE_FIX32 = 17,  //support PB
    DDATA_TYPE_FIX64 = 18,  //support PB
    DDATA_TYPE_BOOL = 19,   //support PB
    DDATA_TYPE_POINTER = 20,
    // 2026-09 追加 (只能加在末尾, 已有值不能动: DData::ToBuffer / PB sig 表都持久化了这些数字).
    // PB sint32 / sint64: 存储与 INT32 / INT64 同一个 64 位槽位, 只有 wire 编码不同 (zigzag varint);
    // DPBHelper 按 sig 表里的类型码决定走不走 zigzag. sig 表里 message id 必须 >= 23 (现有工具从 32 起).
    DDATA_TYPE_SINT32 = 21,  //support PB (sint32, zigzag varint)
    DDATA_TYPE_SINT64 = 22,  //support PB (sint64, zigzag varint)
} DDataType;

typedef struct tagDVariant
{
    DUInt32 t;
    DUInt64 v;
} DVariant;

#define DEXPORT extern

//Utility
#define DMax(x, y) (((x) > (y)) ? (x) : (y))
#define DMin(x, y) (((x) < (y)) ? (x) : (y))
#define D_INFINITE 0xFFFFFFFF
#define D_UNUSED(v) (void)(v)
#if defined(__clang__)
#define D_UNUSED_FIELD [[maybe_unused]]
#else
#define D_UNUSED_FIELD
#endif
#define D_LengthOf(x) (sizeof(x) / sizeof(*x))
#define D_DIM_OF(Array) (sizeof(Array) / sizeof(Array[0]))
#define D_INRANGE(low, Num, High) (((low) <= (Num)) && ((Num) <= (High)))
#define D_CLAMP(x, a, b) (DMin(b, DMax(a, x)))
#define D_HasBitSet(x, bit) (((x) & (bit)) == (bit))

#define DSizeOf(x) (unsigned int)sizeof(x)
#define DSizeOfBits(x) (sizeof(x) * 8)

#define D_MAKE_UINT16(a, b) \
    ((DUInt16)(((DByte)(((DUInt32)(a)) & 0xff)) | ((DUInt16)((DByte)(((DUInt32)(b)) & 0xff))) << 8))
#define D_MAKE_UINT32(a, b) \
    ((DUInt32)(((DUInt16)(((DUInt32)(a)) & 0xffff)) | ((DUInt32)((DUInt16)(((DUInt32)(b)) & 0xffff))) << 16))
// D_MAKE_UINT64: V8 风格两段十六进制字面量宏 (次参 b 为无 0x 前缀的裸十六进制字面量, 如 D_MAKE_UINT64(0x7FF00000, 00000000));
// 运行期变量拼装请使用 D_PACK_UINT64(hi, lo)。
#define D_MAKE_UINT64(a, b) ((static_cast<DUInt64>(static_cast<DUInt32>(a)) << 32) | 0x##b##ULL)
#define D_PACK_UINT64(hi, lo) \
    ((static_cast<DUInt64>(static_cast<DUInt32>(hi)) << 32) | static_cast<DUInt64>(static_cast<DUInt32>(lo)))
#define D_LOWORD(l) ((DUInt16)(((DUInt32)(l)) & 0xffff))
#define D_HIWORD(l) ((DUInt16)((((DUInt32)(l)) >> 16) & 0xffff))
#define D_LOBYTE(w) ((DByte)(((DUInt32)(w)) & 0xff))
#define D_HIBYTE(w) ((DByte)((((DUInt32)(w)) >> 8) & 0xff))

// D_AVG: 保持与 MPEG/pavgb 一致的四舍五入向正无穷 (((a)+(b)+1)>>1), 经 DInt64 消除 DInt32 加法溢出 UB
#define D_AVG(a, b) ((DInt32)(((DInt64)(a) + (DInt64)(b) + 1) >> 1))
#define D_ROUND(v) (((v) >= 0) ? (DInt32)((v) + 0.5) : (DInt32)((v) - 0.5))


#ifndef D_DISALLOW_COPY_AND_ASSIGN
// 弃用标记 (跨编译器): D_DEPRECATED("用 X 代替") 放在声明前.
#if defined(D_CC_MSVC)
#define D_DEPRECATED(msg) __declspec(deprecated(msg))
#elif defined(D_CC_CLANG) || defined(D_CC_GCC)
#define D_DEPRECATED(msg) __attribute__((deprecated(msg)))
#else
#define D_DEPRECATED(msg)
#endif

#define D_DISALLOW_COPY_AND_ASSIGN(TypeName) \
private:                                     \
    TypeName(const TypeName&) = delete;      \
    TypeName& operator=(const TypeName&) = delete;
#endif

#ifndef D_DISALLOW_ALL_DEFAULT
#define D_DISALLOW_ALL_DEFAULT(TypeName) \
private:                                 \
    TypeName() = delete;                 \
    ~TypeName() = delete;                \
    TypeName(const TypeName&) = delete;  \
    TypeName& operator=(const TypeName&) = delete;
#endif

//Used for DArray DData and COM objects
template <typename T>
class DAutoPtr
{
public:
    DAutoPtr() : m_p(nullptr) {}
    ~DAutoPtr()
    {
        if (m_p)
        {
            m_p->Release();
            m_p = nullptr;
        }
    }
    // 接管一个已持有引用的裸指针 (不 AddRef): DAutoPtr<DArray> p(pData->GetArray(i));
    DAutoPtr(T* p) : m_p(p) {}
    // 拷贝 = 共享同一对象, 必须 AddRef —— 之前漏了, 拷贝一次析构两次 Release (2026-09 修).
    DAutoPtr(const DAutoPtr<T>& o) : m_p(o.m_p)
    {
        if (m_p) m_p->AddRef();
    }
    DAutoPtr(DAutoPtr<T>&& o) noexcept : m_p(o.m_p)
    {
        o.m_p = nullptr;
    }
    // 之前两个 operator= 声明返 DAutoPtr 却没有 return (UB), 也没有自赋值守卫.
    DAutoPtr<T>& operator=(T* p)
    {
        if (m_p != p)
        {
            if (m_p) m_p->Release();
            m_p = p;
        }
        return *this;
    }
    DAutoPtr<T>& operator=(const DAutoPtr<T>& o)
    {
        if (this != &o)
        {
            if (o.m_p) o.m_p->AddRef();
            if (m_p) m_p->Release();
            m_p = o.m_p;
        }
        return *this;
    }
    DAutoPtr<T>& operator=(DAutoPtr<T>&& o) noexcept
    {
        if (this != &o)
        {
            if (m_p) m_p->Release();
            m_p = o.m_p;
            o.m_p = nullptr;
        }
        return *this;
    }
    DVoid Reset(T* p = nullptr)
    {
        if (m_p != p)
        {
            if (m_p) m_p->Release();
            m_p = p;
        }
    }
    DVoid Swap(DAutoPtr<T>& o) noexcept
    {
        T* tmp = m_p;
        m_p = o.m_p;
        o.m_p = tmp;
    }
    DBool operator==(T* p) const
    {
        return m_p == p;
    }
    DBool operator!=(T* p) const
    {
        return m_p != p;
    }
    T* operator->() const
    {
        return m_p;
    }
    operator const T*() const
    {
        return m_p;
    }
    operator T*() const
    {
        return m_p;
    }
    // 之前 operator* 返回 this (DAutoPtr*), 类型都不对, 只因无人调用才没炸.
    T& operator*() const
    {
        return *m_p;
    }
    T* Get() const
    {
        return m_p;
    }
    // 交出所有权 (不 Release), 之后 this 为空.
    T* Detach()
    {
        T* p = m_p;
        m_p = nullptr;
        return p;
    }

private:
    T* m_p;
};
