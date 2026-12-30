//
//  DASN1.h
//
//  Strict ITU-T X.690 DER Parser (Arena Slab Allocated) + Zero-Allocation
//  DDERReader Cursor & Single-Buffer DDERWriter Builder.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DStdLib.h"
#include "Base/DBuffer.h"

//////////////////////////////////////////////////////////////////////////////
// Classes
#define DASN1_TAG_CLASS_UNIVERSAL 0
#define DASN1_TAG_CLASS_APPLICATION 1
#define DASN1_TAG_CONTEXT_SPECIFIC 2
#define DASN1_TAG_PRIVATE 3

//////////////////////////////////////////////////////////////////////////////
// Universal Tags
#define DASN1_TAG_BER 0
#define DASN1_TAG_BOOLEAN 1
#define DASN1_TAG_INTEGER 2
#define DASN1_TAG_BIT_STRING 3
#define DASN1_TAG_OCTET_STRING 4
#define DASN1_TAG_NULL 5
#define DASN1_TAG_OBJECT_IDENTIFIER 6
#define DASN1_TAG_OBJECT_DESCRIPTOR 7
#define DASN1_TAG_INSTANCE_OF_EXTERNAL 8
#define DASN1_TAG_REAL 9
#define DASN1_TAG_ENUMERATED 10
#define DASN1_TAG_EMBEDDED_PPV 11
#define DASN1_TAG_UTF8_STRING 12
#define DASN1_TAG_RELATIVE_OID 13
#define DASN1_TAG_SEQUENCE 16
#define DASN1_TAG_SET 17
#define DASN1_TAG_NUMERIC_STRING 18
#define DASN1_TAG_PRINTABLE_STRING 19
#define DASN1_TAG_TELETEX_STRING 20
#define DASN1_TAG_T61_STRING 20
#define DASN1_TAG_VIDEOTEX_STRING 21
#define DASN1_TAG_IA5_STRING 22
#define DASN1_TAG_UTC_TIME 23
#define DASN1_TAG_GENERALIZED_TIME 24
#define DASN1_TAG_GRAPHIC_STRING 25
#define DASN1_TAG_VISIBLE_STRING 26
#define DASN1_TAG_ISO64_STRING 26
#define DASN1_TAG_GENERAL_STRING 27
#define DASN1_TAG_UNIVERSAL_STRING 28
#define DASN1_TAG_CHARACTER_STRING 29
#define DASN1_TAG_BMP_STRING 30

#define DASN1_MAX_PARSE_DEPTH 32
#define DASN1_MAX_PARSE_NODES 16384
#define DASN1_MAX_NODES 16384

typedef struct asn1struct
{
    DInt32 constructed;  // bit 6 (0x20) of the identifier byte
    DInt32 tag_class;    // bits 7-8 of the identifier byte
    DInt32 tag;          // bits 1-5 of the identifier byte
    DInt32 length;
    const DByte* data;
    struct asn1struct* children;
    struct asn1struct* next;
    DVoid* _arena;  // Internal slab arena handle on root node (NULL for unparsed / manual nodes)
} DASN1Node;

class DAPI DASN1
{
public:
    // Parse a single complete strict ITU-T X.690 DER TLV into `top` (trailing bytes after root TLV rejected).
    // Returns 0 on success, -1 on any malformed DER or bounds/depth/node-budget violation.
    // On failure, automatically frees any allocated slab memory and zeroes `top`.
    static DInt32 Parse(const DByte* buffer, DInt32 length, DASN1Node* top);
    static DInt32 Parse(const DBuffer& der, DASN1Node* top);

    // Parse the first strict DER TLV prefix from `buffer[0..length-1]`, ignoring trailing bytes after root TLV.
    // Sets `*outConsumedBytes` (if non-NULL) to the exact wire length of the parsed root TLV.
    static DInt32 ParsePrefix(const DByte* buffer, DInt32 length, DASN1Node* top, DInt32* outConsumedBytes = NULL);

    // Parse one or more concatenated strict DER TLVs at root level into `top` (linked via `top->next`).
    static DInt32 ParseStream(const DByte* buffer, DInt32 length, DASN1Node* top);

    static DVoid Show(DInt32 depth, DASN1Node* certificate);
    static DVoid Free(DASN1Node* node);
};

// RAII scope guard for DASN1Node
class DAPI DASN1Scope
{
public:
    DASN1Scope()
    {
        DStdLib::memset(&m_node, 0, sizeof(m_node));
    }
    ~DASN1Scope()
    {
        DASN1::Free(&m_node);
    }

    DASN1Node* Get()
    {
        return &m_node;
    }
    const DASN1Node* Get() const
    {
        return &m_node;
    }
    DASN1Node* operator->()
    {
        return &m_node;
    }
    const DASN1Node* operator->() const
    {
        return &m_node;
    }
    DASN1Node& operator*()
    {
        return m_node;
    }
    const DASN1Node& operator*() const
    {
        return m_node;
    }

    DVoid Reset()
    {
        DASN1::Free(&m_node);
        DStdLib::memset(&m_node, 0, sizeof(m_node));
    }

private:
    DASN1Scope(const DASN1Scope&) = delete;
    DASN1Scope& operator=(const DASN1Scope&) = delete;

private:
    DASN1Node m_node;
};

// Zero-allocation strict ITU-T X.690 DER TLV reader cursor
class DAPI DDERReader
{
public:
    DDERReader() noexcept : m_ptr(NULL), m_rem(0) {}
    DDERReader(const DByte* buf, DInt32 len) noexcept
        : m_ptr((buf != NULL && len >= 0) ? buf : NULL), m_rem((buf != NULL && len >= 0) ? len : 0)
    {
    }
    explicit DDERReader(const DBuffer& buf) noexcept
        : m_ptr(buf.GetBuf()), m_rem(buf.GetSize() <= (DUInt32)D_INT_MAX ? (DInt32)buf.GetSize() : 0)
    {
    }

    DBool IsEmpty() const noexcept
    {
        return m_rem == 0;
    }
    DInt32 Remaining() const noexcept
    {
        return m_rem;
    }
    const DByte* CurrentPtr() const noexcept
    {
        return m_ptr;
    }

    DBool PeekTag(DByte* outRawTag) const noexcept;

    // Read next strict DER TLV and validate Universal primitive/constructed & canonical encoding rules.
    DBool ReadTLV(DByte* outRawTag, const DByte** outVal, DInt32* outValLen, const DByte** outWire = NULL,
                  DInt32* outWireLen = NULL) noexcept;

    DBool EnterTag(DByte expectedRawTag, DDERReader* outChild, const DByte** outWire = NULL,
                   DInt32* outWireLen = NULL) noexcept;
    DBool EnterSequence(DDERReader* outSeq, const DByte** outWire = NULL, DInt32* outWireLen = NULL) noexcept;
    DBool EnterSet(DDERReader* outSet, const DByte** outWire = NULL, DInt32* outWireLen = NULL) noexcept;

    DBool ReadBoolean(DBool* outVal) noexcept;
    DBool ReadNull() noexcept;
    DBool ReadIntSmall(DInt32* outVal) noexcept;
    DBool ReadUnsignedBigInt(const DByte** outMag, DInt32* outMagLen) noexcept;
    DBool ReadOctetString(const DByte** outBytes, DInt32* outLen) noexcept;
    DBool ReadBitString(const DByte** outBytes, DInt32* outByteLen, DByte* outUnusedBits = NULL) noexcept;
    DBool ReadBitStringZeroUnused(const DByte** outBytes, DInt32* outByteLen) noexcept;
    DBool ReadOID(const DByte** outOidBody, DInt32* outOidLen) noexcept;
    DBool ReadAnyString(DByte* outRawTag, const DByte** outStr, DInt32* outLen) noexcept;

private:
    const DByte* m_ptr;
    DInt32 m_rem;
};

// Single-buffer DER builder (eliminates nested intermediate heap allocations)
class DAPI DDERWriter
{
public:
    explicit DDERWriter(DUInt32 initialCap = 256, DBool containsSecrets = false);
    ~DDERWriter();

    DBool IsOk() const noexcept
    {
        return m_ok;
    }
    DUInt32 CurrentSize() const noexcept
    {
        return m_len;
    }
    const DByte* Data() const noexcept
    {
        return m_buf.GetBuf();
    }

    // Begin / End arbitrary nested TLV container (e.g. 0x30 SEQUENCE, 0x31 SET, 0x04 OCTET STRING, 0xA0 [0])
    DBool BeginContainer(DByte rawTag, DUInt32* outMark);
    DBool EndContainer(DUInt32 mark);

    DBool BeginSequence(DUInt32* outMark)
    {
        return BeginContainer(0x30, outMark);
    }
    DBool EndSequence(DUInt32 mark)
    {
        return EndContainer(mark);
    }
    DBool BeginSet(DUInt32* outMark)
    {
        return BeginContainer(0x31, outMark);
    }
    DBool EndSet(DUInt32 mark)
    {
        return EndContainer(mark);
    }
    // BIT STRING (0x03) with 0 unused bits wrapping nested DER content (e.g. SubjectPublicKeyInfo)
    DBool BeginBitStringContainer(DUInt32* outMark);
    DBool EndBitStringContainer(DUInt32 mark);

    // Leaf writers
    DBool WriteRaw(const DByte* bytes, DUInt32 len);
    DBool WriteTLV(DByte rawTag, const DByte* content, DUInt32 contentLen);
    DBool WriteNull();
    DBool WriteBoolean(DBool val);
    DBool WriteIntSmall(DUInt32 val);
    DBool WriteUnsignedBigInt(const DByte* beMag, DUInt32 len);
    DBool WriteOID(const DByte* oidBody, DUInt32 oidLen);
    DBool WriteOctetString(const DByte* bytes, DUInt32 len);
    DBool WriteBitString(const DByte* bytes, DUInt32 len, DByte unusedBits = 0);
    DBool WriteUTF8String(DCStr s, DUInt32 len);
    DBool WritePrintableString(DCStr s, DUInt32 len);
    DBool WriteIA5String(DCStr s, DUInt32 len);

    // Finalize and return compact DBuffer (returns empty DBuffer if any prior write failed)
    DBuffer Finish();

    // Securely wipe internal buffer
    DVoid SecureWipe();

private:
    DBool EnsureExtra(DUInt32 extraBytes);

    DBuffer m_buf;
    DUInt32 m_len;
    DBool m_ok;
    DBool m_secrets;

    D_DISALLOW_COPY_AND_ASSIGN(DDERWriter)
};
