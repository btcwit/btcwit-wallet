//
//  DOID.h
//
//  ITU-T X.690 §8.19 Object Identifier (OID) Codec & PKI Registry:
//    - Arbitrary-precision (up to 512-bit / 128-bit UUID `2.25.<uuid>`) lossless
//      dotted-decimal <-> DER base-128 conversion on stack buffers.
//    - Strict canonical X.690 validation (rejects leading-zero arcs, leading 0x80
//      sub-identifiers, truncated continuation bytes, and invalid root arcs).
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Base/DString.h"
#include "Base/DVector.h"

typedef struct tagDOIDName
{
    const DByte* buf;
    DUInt32 len;
    DCStr sName;
} DOIDName;

// Owning dynamic array of 64-bit unsigned OID arcs (matching DIntArray's API without DInt32 truncation)
class DAPI DOIDArc64Array
{
public:
    DOIDArc64Array() noexcept;
    DOIDArc64Array(const DOIDArc64Array& src);
    DOIDArc64Array(DOIDArc64Array&& other) noexcept;
    DOIDArc64Array& operator=(const DOIDArc64Array& src);
    DOIDArc64Array& operator=(DOIDArc64Array&& other) noexcept;
    ~DOIDArc64Array();

    DVoid Empty() noexcept;
    DBool IsEmpty() const noexcept
    {
        return m_count == 0u;
    }
    DUInt32 GetSize() const noexcept
    {
        return m_count;
    }
    DUInt32 GetCount() const noexcept
    {
        return m_count;
    }
    DBool Add(DUInt64 val);
    DUInt64 GetAt(DInt32 index) const noexcept;
    DUInt64 operator[](DUInt32 index) const noexcept;
    const DUInt64* GetData() const noexcept
    {
        return m_data;
    }

private:
    DUInt64* m_data;
    DUInt32 m_count;
    DUInt32 m_cap;
};

class DAPI DOID
{
public:
    // OIDBuffer -> Human-readable PKI Registry Name (falls back to dotted OID string)
    static DStringA OIDBuf2Name(const DByte* pBuf, DUInt32 bufLen);
    static DStringA OIDBuf2ShortName(const DByte* pBuf, DUInt32 bufLen);
    static DStringA OIDBuf2ExName(const DByte* pBuf, DUInt32 bufLen);

    static DStringA OIDBuf2Name(const DBuffer& buf);
    static DStringA OIDBuf2ShortName(const DBuffer& buf);
    static DStringA OIDBuf2ExName(const DBuffer& buf);

public:
    // OIDBuffer -> Dotted OID String & Array Helpers
    static DIntArray* OIDBuf2IntArray(const DByte* pBuf, DUInt32 bufLen);
    static DStringA IntArray2OIDStr(DIntArray* pArray);
    static DStringA OIDBuf2OIDStr(const DByte* pBuf, DUInt32 bufLen);

    static DIntArray* OIDBuf2IntArray(const DBuffer& buf);
    static DStringA OIDBuf2OIDStr(const DBuffer& buf);

    // 64-bit unsigned arc extraction (supports arcs up to 2^64 - 1 without signed DInt32 truncation)
    static DBool OIDBuf2U64Vector(const DByte* pBuf, DUInt32 bufLen, DOIDArc64Array& outArcs);
    static DBool OIDStr2U64Vector(DCStr pStr, DOIDArc64Array& outArcs);

public:
    // Dotted OID String -> DER OID Body Bytes (without 0x06 tag/length)
    static DIntArray* OIDStr2IntArray(DCStr pStr);
    static DBuffer IntArray2OIDBuf(DIntArray* pArray);
    static DBuffer OIDStr2OIDBuf(DCStr pStr);
    static DBuffer OIDStr2OIDBuf(const DStringA& str);
};
