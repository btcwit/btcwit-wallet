//
//  DASN1.cpp
//

#include "DASN1.h"
#include "Base/DMemAlloc.h"
#include "Base/DStdLib.h"
#include "Crypt/X509/DOID.h"

namespace
{

static const DChar* kTagNames[] = {
    "BER",                         // 0
    "BOOLEAN",                     // 1
    "INTEGER",                     // 2
    "BIT STRING",                  // 3
    "OCTET STRING",                // 4
    "NULL",                        // 5
    "OBJECT IDENTIFIER",           // 6
    "ObjectDescriptor",            // 7
    "INSTANCE OF, EXTERNAL",       // 8
    "REAL",                        // 9
    "ENUMERATED",                  // 10
    "EMBEDDED PPV",                // 11
    "UTF8String",                  // 12
    "RELATIVE-OID",                // 13
    "undefined(14)",               // 14
    "undefined(15)",               // 15
    "SEQUENCE, SEQUENCE OF",       // 16
    "SET, SET OF",                 // 17
    "NumericString",               // 18
    "PrintableString",             // 19
    "TeletexString, T61String",    // 20
    "VideotexString",              // 21
    "IA5String",                   // 22
    "UTCTime",                     // 23
    "GeneralizedTime",             // 24
    "GraphicString",               // 25
    "VisibleString, ISO64String",  // 26
    "GeneralString",               // 27
    "UniversalString",             // 28
    "CHARACTER STRING",            // 29
    "BMPString"                    // 30
};

static constexpr DInt32 kMaxLengthOfLength = 4;
static constexpr DInt32 kSlabCapacity = 64;
static constexpr DUIntPtr kArenaChildSentinel = (DUIntPtr)1u;

struct DASN1Slab
{
    DASN1Slab* prev;
    DInt32 used;
    DASN1Node nodes[kSlabCapacity];
};

struct DASN1ParseCtx
{
    DASN1Slab* headSlab;
    DInt32 totalNodes;
};

static DASN1Node* ArenaAllocNode(DASN1ParseCtx* ctx) noexcept
{
    if (ctx->totalNodes >= DASN1_MAX_PARSE_NODES) return NULL;

    DASN1Slab* slab = ctx->headSlab;
    if (slab == NULL || slab->used >= kSlabCapacity)
    {
        slab = (DASN1Slab*)DALLOC(sizeof(DASN1Slab));
        if (slab == NULL) return NULL;
        slab->prev = ctx->headSlab;
        slab->used = 0;
        ctx->headSlab = slab;
    }

    DASN1Node* node = &slab->nodes[slab->used++];
    DStdLib::memset(node, 0, sizeof(DASN1Node));
    node->_arena = (DVoid*)kArenaChildSentinel;
    ++ctx->totalNodes;
    return node;
}

static DVoid FreeSlabs(DASN1Slab* slab) noexcept
{
    while (slab != NULL)
    {
        DASN1Slab* prev = slab->prev;
        DFREE(slab);
        slab = prev;
    }
}

// Strict ITU-T X.690 DER validation on tag class, constructed bit, and Universal primitive value encoding.
static DBool ValidateStrictDERValue(DByte rawTag, const DByte* val, DInt32 valLen) noexcept
{
    DInt32 tagClass = (DInt32)((rawTag >> 6) & 0x03u);
    DBool isConstructed = (rawTag & 0x20u) != 0;
    DInt32 tagNum = (DInt32)(rawTag & 0x1Fu);

    if (tagNum == 0x1F) return false;  // High-tag-number form rejected in X.509 DER
    if (valLen < 0 || (valLen > 0 && val == NULL)) return false;

    if (tagClass != DASN1_TAG_CLASS_UNIVERSAL)
    {
        return true;
    }

    // Universal tags 0 (EOC), 14, 15 are reserved / BER-only
    if (tagNum == 0 || tagNum == 14 || tagNum == 15) return false;

    // Universal constructed vs primitive rules (ITU-T X.690 §8.1.2 / §10.2)
    switch (tagNum)
    {
        case DASN1_TAG_SEQUENCE:
        case DASN1_TAG_SET:
        case DASN1_TAG_INSTANCE_OF_EXTERNAL:
        case DASN1_TAG_EMBEDDED_PPV:
        case DASN1_TAG_CHARACTER_STRING:
            if (!isConstructed) return false;
            return true;
        default:
            // All other Universal types (INTEGER, BIT STRING, OCTET STRING, OID, strings, times, etc.)
            // MUST use primitive encoding in DER!
            if (isConstructed) return false;
            break;
    }

    // Universal primitive value invariants
    switch (tagNum)
    {
        case DASN1_TAG_BOOLEAN:
            // ITU-T X.690 §11.1: DER BOOLEAN must be 1 byte, 0x00 (FALSE) or 0xFF (TRUE)
            if (valLen != 1) return false;
            return val[0] == 0x00u || val[0] == 0xFFu;

        case DASN1_TAG_INTEGER:
        case DASN1_TAG_ENUMERATED:
            // ITU-T X.690 §8.3.2: non-empty minimal two's-complement signed integer
            if (valLen < 1) return false;
            if (valLen > 1)
            {
                if (val[0] == 0x00u && (val[1] & 0x80u) == 0u) return false;
                if (val[0] == 0xFFu && (val[1] & 0x80u) != 0u) return false;
            }
            return true;

        case DASN1_TAG_BIT_STRING:
            // ITU-T X.690 §8.6 / §11.2.1: unused bits in [0..7], 0 if empty, and trailing unused bits == 0
            if (valLen < 1) return false;
            {
                DByte unused = val[0];
                if (unused > 7u) return false;
                if (valLen == 1 && unused != 0u) return false;
                if (unused > 0u)
                {
                    DByte mask = (DByte)((1u << unused) - 1u);
                    if ((val[valLen - 1] & mask) != 0u) return false;
                }
            }
            return true;

        case DASN1_TAG_NULL:
            return valLen == 0;

        case DASN1_TAG_OBJECT_IDENTIFIER:
        case DASN1_TAG_RELATIVE_OID:
            // ITU-T X.690 §8.19.2: non-empty, final byte bit 7 == 0, no sub-identifier starts with 0x80
            if (valLen < 1) return false;
            if ((val[valLen - 1] & 0x80u) != 0u) return false;
            {
                DBool subStart = true;
                for (DInt32 i = 0; i < valLen; ++i)
                {
                    if (subStart && val[i] == 0x80u) return false;
                    subStart = ((val[i] & 0x80u) == 0u);
                }
            }
            return true;

        default:
            return true;
    }
}

// Low-level single TLV decode + strict DER validation. Advances *pPtr / *pRem on success.
static DBool ReadOneStrictTLV(const DByte** pPtr, DInt32* pRem, DByte* outRawTag, const DByte** outVal,
                              DInt32* outValLen, const DByte** outWire, DInt32* outWireLen) noexcept
{
    if (pPtr == NULL || *pPtr == NULL || pRem == NULL || *pRem < 2) return false;

    const DByte* ptr = *pPtr;
    DInt32 rem = *pRem;
    const DByte* wireStart = ptr;

    DByte rawTag = *ptr++;
    --rem;
    if ((rawTag & 0x1Fu) == 0x1Fu) return false;

    DByte lenByte = *ptr++;
    --rem;

    DInt32 valLen = 0;
    if (lenByte == 0x80u)
    {
        return false;  // Indefinite length forbidden in DER
    }
    else if ((lenByte & 0x80u) != 0u)
    {
        DInt32 nlen = (DInt32)(lenByte & 0x7Fu);
        if (nlen <= 0 || nlen > kMaxLengthOfLength || nlen > rem) return false;
        if (*ptr == 0x00u) return false;  // Non-minimal leading 0x00 length byte

        DUInt32 ulen = 0;
        for (DInt32 i = 0; i < nlen; ++i)
        {
            ulen = (ulen << 8) | (DUInt32)(*ptr++);
            --rem;
        }
        if (ulen < 128u || ulen > (DUInt32)D_INT_MAX) return false;
        valLen = (DInt32)ulen;
    }
    else
    {
        valLen = (DInt32)lenByte;
    }

    if (valLen < 0 || valLen > rem) return false;

    const DByte* valPtr = ptr;
    if (!ValidateStrictDERValue(rawTag, valPtr, valLen)) return false;

    ptr += valLen;
    rem -= valLen;

    *pPtr = ptr;
    *pRem = rem;
    if (outRawTag) *outRawTag = rawTag;
    if (outVal) *outVal = valPtr;
    if (outValLen) *outValLen = valLen;
    if (outWire) *outWire = wireStart;
    if (outWireLen) *outWireLen = (DInt32)(ptr - wireStart);
    return true;
}

static DInt32 ParseRecursive(const DByte* buffer, DInt32 length, DASN1Node* token, DInt32 depth, DBool singleRootAtZero,
                             DASN1ParseCtx* ctx) noexcept
{
    if (depth > DASN1_MAX_PARSE_DEPTH) return -1;
    if (buffer == NULL || token == NULL || length <= 0 || ctx == NULL) return -1;

    const DByte* ptr = buffer;
    DInt32 rem = length;

    while (rem > 0)
    {
        DByte rawTag = 0;
        const DByte* valPtr = NULL;
        DInt32 valLen = 0;
        const DByte* wirePtr = NULL;
        DInt32 wireLen = 0;

        if (!ReadOneStrictTLV(&ptr, &rem, &rawTag, &valPtr, &valLen, &wirePtr, &wireLen))
        {
            return -1;
        }

        token->constructed = (DInt32)(rawTag & 0x20u);
        token->tag_class = (DInt32)((rawTag & 0xC0u) >> 6);
        token->tag = (DInt32)(rawTag & 0x1Fu);
        token->length = valLen;
        token->data = valPtr;
        token->children = NULL;
        token->next = NULL;

        if ((rawTag & 0x20u) != 0u)
        {
            // Constructed node: data / length span entire wire TLV for signature-verification callers (e.g. CRI/TBS)
            token->length = wireLen;
            token->data = wirePtr;

            if (valLen > 0)
            {
                DASN1Node* firstChild = ArenaAllocNode(ctx);
                if (firstChild == NULL) return -1;
                token->children = firstChild;
                if (ParseRecursive(valPtr, valLen, firstChild, depth + 1, false, ctx) != 0)
                {
                    return -1;
                }
            }
        }

        if (rem > 0)
        {
            if (depth == 0 && singleRootAtZero)
            {
                // Trailing bytes after root DER TLV are forbidden
                return -1;
            }
            DASN1Node* nextSibling = ArenaAllocNode(ctx);
            if (nextSibling == NULL) return -1;
            token->next = nextSibling;
            token = nextSibling;
        }
    }

    return 0;
}

static DInt32 ParseEntry(const DByte* buffer, DInt32 length, DASN1Node* top, DBool singleRoot)
{
    if (top == NULL) return -1;
    DStdLib::memset(top, 0, sizeof(DASN1Node));
    if (buffer == NULL || length <= 0) return -1;

    DASN1ParseCtx ctx;
    ctx.headSlab = NULL;
    ctx.totalNodes = 1;  // Count root `top`

    DInt32 rc = ParseRecursive(buffer, length, top, 0, singleRoot, &ctx);
    if (rc != 0)
    {
        FreeSlabs(ctx.headSlab);
        DStdLib::memset(top, 0, sizeof(DASN1Node));
        return -1;
    }

    top->_arena = (DVoid*)ctx.headSlab;
    return 0;
}

}  // namespace

//////////////////////////////////////////////////////////////////////////////
// DASN1

DInt32 DASN1::Parse(const DByte* buffer, DInt32 length, DASN1Node* top)
{
    return ParseEntry(buffer, length, top, true);
}

DInt32 DASN1::Parse(const DBuffer& der, DASN1Node* top)
{
    if (der.GetSize() > (DUInt32)D_INT_MAX)
    {
        if (top) DStdLib::memset(top, 0, sizeof(DASN1Node));
        return -1;
    }
    return ParseEntry(der.GetBuf(), (DInt32)der.GetSize(), top, true);
}

DInt32 DASN1::ParsePrefix(const DByte* buffer, DInt32 length, DASN1Node* top, DInt32* outConsumedBytes)
{
    if (outConsumedBytes != NULL) *outConsumedBytes = 0;
    if (top == NULL) return -1;
    DStdLib::memset(top, 0, sizeof(DASN1Node));
    if (buffer == NULL || length <= 0) return -1;

    const DByte* ptr = buffer;
    DInt32 rem = length;
    DInt32 wireLen = 0;
    if (!ReadOneStrictTLV(&ptr, &rem, NULL, NULL, NULL, NULL, &wireLen) || wireLen <= 0 || wireLen > length)
    {
        return -1;
    }
    if (ParseEntry(buffer, wireLen, top, true) != 0)
    {
        return -1;
    }
    if (outConsumedBytes != NULL) *outConsumedBytes = wireLen;
    return 0;
}

DInt32 DASN1::ParseStream(const DByte* buffer, DInt32 length, DASN1Node* top)
{
    return ParseEntry(buffer, length, top, false);
}

DVoid DASN1::Free(struct asn1struct* node)
{
    if (node == NULL) return;

    DUIntPtr arenaTag = (DUIntPtr)node->_arena;
    if (arenaTag == kArenaChildSentinel)
    {
        // Node belongs to an ancestor root's slab; simply detach pointers.
        node->children = NULL;
        node->next = NULL;
        return;
    }
    if (arenaTag != 0u)
    {
        // Root node owning a slab chain: free all slabs in O(slabs)!
        FreeSlabs((DASN1Slab*)node->_arena);
        node->_arena = NULL;
        node->children = NULL;
        node->next = NULL;
        return;
    }

    // Legacy fallback for manually DALLOC'd node chains (e.g. DTestASN1::TestDefensive)
    if (node->children)
    {
        Free(node->children);
        DFREE(node->children);
        node->children = NULL;
    }
    struct asn1struct* curr = node->next;
    node->next = NULL;
    while (curr)
    {
        struct asn1struct* nxt = curr->next;
        if (curr->children)
        {
            Free(curr->children);
            DFREE(curr->children);
            curr->children = NULL;
        }
        DFREE(curr);
        curr = nxt;
    }
}

DVoid DASN1::Show(DInt32 depth, DASN1Node* certificate)
{
    struct asn1struct* token = certificate;
    if (token == NULL || depth < 0 || depth > DASN1_MAX_PARSE_DEPTH) return;
    while (token)
    {
        for (DInt32 i = 0; i < depth; i++)
        {
            DPrintf(" ");
        }
        switch (token->tag_class)
        {
            case DASN1_TAG_CLASS_UNIVERSAL:
                if (token->tag >= 0 && token->tag < (DInt32)(sizeof(kTagNames) / sizeof(kTagNames[0])))
                {
                    DPrintf("%s", kTagNames[token->tag]);
                }
                else
                {
                    DPrintf("universal(%d)", token->tag);
                }
                break;
            case DASN1_TAG_CLASS_APPLICATION:
                DPrintf("application");
                break;
            case DASN1_TAG_CONTEXT_SPECIFIC:
                DPrintf("context");
                break;
            case DASN1_TAG_PRIVATE:
                DPrintf("private");
                break;
            default:
                DPrintf("unknown_class(%d)", token->tag_class);
                break;
        }
        DPrintf(" (%d:%d) ", token->tag, token->length);

        if (token->tag_class == DASN1_TAG_CLASS_UNIVERSAL)
        {
            switch (token->tag)
            {
                case DASN1_TAG_INTEGER:
                    break;
                case DASN1_TAG_BIT_STRING:
                case DASN1_TAG_OCTET_STRING:
                case DASN1_TAG_OBJECT_IDENTIFIER:
                    if (token->data != NULL && token->length > 0)
                    {
                        for (DInt32 i = 0; i < token->length; i++)
                        {
                            DPrintf("%.02x ", token->data[i]);
                        }
                    }
                    break;
                case DASN1_TAG_NUMERIC_STRING:
                case DASN1_TAG_PRINTABLE_STRING:
                case DASN1_TAG_TELETEX_STRING:
                case DASN1_TAG_VIDEOTEX_STRING:
                case DASN1_TAG_IA5_STRING:
                case DASN1_TAG_UTC_TIME:
                case DASN1_TAG_GENERALIZED_TIME:
                case DASN1_TAG_GRAPHIC_STRING:
                case DASN1_TAG_VISIBLE_STRING:
                case DASN1_TAG_GENERAL_STRING:
                case DASN1_TAG_UNIVERSAL_STRING:
                case DASN1_TAG_CHARACTER_STRING:
                case DASN1_TAG_BMP_STRING:
                case DASN1_TAG_UTF8_STRING:
                    if (token->length >= 0 && token->length < D_INT_MAX - 1 && token->data != NULL)
                    {
                        DChar* strVal = (DChar*)DALLOC((DSizeT)token->length + 1);
                        if (strVal)
                        {
                            DStdLib::memcpy(strVal, token->data, (DSizeT)token->length);
                            strVal[token->length] = 0;
                            DPrintf(" %s", strVal);
                            DFREE(strVal);
                        }
                    }
                    break;
                default:
                    break;
            }
        }

        DPrintf("\n");
        if (token->children)
        {
            Show(depth + 1, token->children);
        }
        token = token->next;
    }
}

//////////////////////////////////////////////////////////////////////////////
// DDERReader

DBool DDERReader::PeekTag(DByte* outRawTag) const noexcept
{
    if (m_ptr == NULL || m_rem <= 0) return false;
    if (outRawTag != NULL) *outRawTag = m_ptr[0];
    return true;
}

DBool DDERReader::ReadTLV(DByte* outRawTag, const DByte** outVal, DInt32* outValLen, const DByte** outWire,
                          DInt32* outWireLen) noexcept
{
    return ReadOneStrictTLV(&m_ptr, &m_rem, outRawTag, outVal, outValLen, outWire, outWireLen);
}

DBool DDERReader::EnterTag(DByte expectedRawTag, DDERReader* outChild, const DByte** outWire,
                           DInt32* outWireLen) noexcept
{
    const DByte* savedPtr = m_ptr;
    DInt32 savedRem = m_rem;

    DByte rawTag = 0;
    const DByte* val = NULL;
    DInt32 valLen = 0;
    if (!ReadOneStrictTLV(&m_ptr, &m_rem, &rawTag, &val, &valLen, outWire, outWireLen) || rawTag != expectedRawTag)
    {
        m_ptr = savedPtr;
        m_rem = savedRem;
        return false;
    }
    if (outChild != NULL) *outChild = DDERReader(val, valLen);
    return true;
}

DBool DDERReader::EnterSequence(DDERReader* outSeq, const DByte** outWire, DInt32* outWireLen) noexcept
{
    return EnterTag(0x30u, outSeq, outWire, outWireLen);
}

DBool DDERReader::EnterSet(DDERReader* outSet, const DByte** outWire, DInt32* outWireLen) noexcept
{
    return EnterTag(0x31u, outSet, outWire, outWireLen);
}

DBool DDERReader::ReadBoolean(DBool* outVal) noexcept
{
    const DByte* savedPtr = m_ptr;
    DInt32 savedRem = m_rem;
    DByte rawTag = 0;
    const DByte* val = NULL;
    DInt32 valLen = 0;
    if (!ReadTLV(&rawTag, &val, &valLen) || rawTag != 0x01u || valLen != 1)
    {
        m_ptr = savedPtr;
        m_rem = savedRem;
        return false;
    }
    if (outVal != NULL) *outVal = (val[0] == 0xFFu);
    return true;
}

DBool DDERReader::ReadNull() noexcept
{
    const DByte* savedPtr = m_ptr;
    DInt32 savedRem = m_rem;
    DByte rawTag = 0;
    const DByte* val = NULL;
    DInt32 valLen = 0;
    if (!ReadTLV(&rawTag, &val, &valLen) || rawTag != 0x05u || valLen != 0)
    {
        m_ptr = savedPtr;
        m_rem = savedRem;
        return false;
    }
    return true;
}

DBool DDERReader::ReadIntSmall(DInt32* outVal) noexcept
{
    const DByte* savedPtr = m_ptr;
    DInt32 savedRem = m_rem;
    DByte rawTag = 0;
    const DByte* val = NULL;
    DInt32 valLen = 0;
    if (!ReadTLV(&rawTag, &val, &valLen) || rawTag != 0x02u || valLen < 1 || valLen > 4 || (val[0] & 0x80u) != 0u)
    {
        m_ptr = savedPtr;
        m_rem = savedRem;
        return false;
    }
    DUInt32 acc = 0;
    for (DInt32 i = 0; i < valLen; ++i)
        acc = (acc << 8) | (DUInt32)val[i];
    if (acc > (DUInt32)D_INT_MAX)
    {
        m_ptr = savedPtr;
        m_rem = savedRem;
        return false;
    }
    if (outVal != NULL) *outVal = (DInt32)acc;
    return true;
}

DBool DDERReader::ReadUnsignedBigInt(const DByte** outMag, DInt32* outMagLen) noexcept
{
    const DByte* savedPtr = m_ptr;
    DInt32 savedRem = m_rem;
    DByte rawTag = 0;
    const DByte* val = NULL;
    DInt32 valLen = 0;
    if (!ReadTLV(&rawTag, &val, &valLen) || rawTag != 0x02u || valLen < 1 || (val[0] & 0x80u) != 0u)
    {
        m_ptr = savedPtr;
        m_rem = savedRem;
        return false;
    }
    if (valLen > 1 && val[0] == 0x00u)
    {
        ++val;
        --valLen;
    }
    if (outMag != NULL) *outMag = val;
    if (outMagLen != NULL) *outMagLen = valLen;
    return true;
}

DBool DDERReader::ReadOctetString(const DByte** outBytes, DInt32* outLen) noexcept
{
    const DByte* savedPtr = m_ptr;
    DInt32 savedRem = m_rem;
    DByte rawTag = 0;
    const DByte* val = NULL;
    DInt32 valLen = 0;
    if (!ReadTLV(&rawTag, &val, &valLen) || rawTag != 0x04u)
    {
        m_ptr = savedPtr;
        m_rem = savedRem;
        return false;
    }
    if (outBytes != NULL) *outBytes = val;
    if (outLen != NULL) *outLen = valLen;
    return true;
}

DBool DDERReader::ReadBitString(const DByte** outBytes, DInt32* outByteLen, DByte* outUnusedBits) noexcept
{
    const DByte* savedPtr = m_ptr;
    DInt32 savedRem = m_rem;
    DByte rawTag = 0;
    const DByte* val = NULL;
    DInt32 valLen = 0;
    if (!ReadTLV(&rawTag, &val, &valLen) || rawTag != 0x03u || valLen < 1)
    {
        m_ptr = savedPtr;
        m_rem = savedRem;
        return false;
    }
    if (outUnusedBits != NULL) *outUnusedBits = val[0];
    if (outBytes != NULL) *outBytes = val + 1;
    if (outByteLen != NULL) *outByteLen = valLen - 1;
    return true;
}

DBool DDERReader::ReadBitStringZeroUnused(const DByte** outBytes, DInt32* outByteLen) noexcept
{
    const DByte* savedPtr = m_ptr;
    DInt32 savedRem = m_rem;
    DByte unused = 0xFFu;
    if (!ReadBitString(outBytes, outByteLen, &unused) || unused != 0u)
    {
        m_ptr = savedPtr;
        m_rem = savedRem;
        return false;
    }
    return true;
}

DBool DDERReader::ReadOID(const DByte** outOidBody, DInt32* outOidLen) noexcept
{
    const DByte* savedPtr = m_ptr;
    DInt32 savedRem = m_rem;
    DByte rawTag = 0;
    const DByte* val = NULL;
    DInt32 valLen = 0;
    if (!ReadTLV(&rawTag, &val, &valLen) || rawTag != 0x06u)
    {
        m_ptr = savedPtr;
        m_rem = savedRem;
        return false;
    }
    if (outOidBody != NULL) *outOidBody = val;
    if (outOidLen != NULL) *outOidLen = valLen;
    return true;
}

DBool DDERReader::ReadAnyString(DByte* outRawTag, const DByte** outStr, DInt32* outLen) noexcept
{
    const DByte* savedPtr = m_ptr;
    DInt32 savedRem = m_rem;
    DByte rawTag = 0;
    const DByte* val = NULL;
    DInt32 valLen = 0;
    if (!ReadTLV(&rawTag, &val, &valLen)) return false;

    if (rawTag != 0x0Cu && rawTag != 0x13u && rawTag != 0x16u && rawTag != 0x12u && rawTag != 0x14u &&
        rawTag != 0x1Au && rawTag != 0x1Eu)
    {
        m_ptr = savedPtr;
        m_rem = savedRem;
        return false;
    }
    if (outRawTag != NULL) *outRawTag = rawTag;
    if (outStr != NULL) *outStr = val;
    if (outLen != NULL) *outLen = valLen;
    return true;
}

//////////////////////////////////////////////////////////////////////////////
// DDERWriter

DDERWriter::DDERWriter(DUInt32 initialCap, DBool containsSecrets)
    : m_buf(initialCap > 64u ? initialCap : 64u), m_len(0), m_ok(true), m_secrets(containsSecrets)
{
    if (m_buf.GetSize() == 0) m_ok = false;
}

DDERWriter::~DDERWriter()
{
    if (m_secrets)
    {
        m_buf.SecureWipe();
    }
}

DBool DDERWriter::EnsureExtra(DUInt32 extraBytes)
{
    if (!m_ok) return false;
    if ((DUInt64)m_len + (DUInt64)extraBytes > 0x3FFFFFFFULL)
    {
        m_ok = false;
        return false;
    }
    DUInt32 needed = m_len + extraBytes;
    DUInt32 curCap = m_buf.GetSize();
    if (needed <= curCap) return true;

    DUInt64 nextCap64 = (curCap > 0) ? (DUInt64)curCap * 2ULL : 256ULL;
    while (nextCap64 < (DUInt64)needed)
        nextCap64 *= 2ULL;
    if (nextCap64 > 0x3FFFFFFFULL) nextCap64 = (DUInt64)needed;

    DBuffer grown((DUInt32)nextCap64);
    if (grown.GetSize() != (DUInt32)nextCap64)
    {
        m_ok = false;
        return false;
    }
    if (m_len > 0)
    {
        DStdLib::memcpy(grown.GetBuf(), m_buf.GetBuf(), (DSizeT)m_len);
    }
    if (m_secrets) m_buf.SecureWipe();
    m_buf = grown;
    return true;
}

static DUInt32 EncodeDerLengthBytes(DUInt32 len, DByte out[5]) noexcept
{
    if (len < 128u)
    {
        out[0] = (DByte)len;
        return 1u;
    }
    DUInt32 n = (len <= 0xFFu) ? 1u : (len <= 0xFFFFu) ? 2u : (len <= 0xFFFFFFu) ? 3u : 4u;
    out[0] = (DByte)(0x80u | n);
    for (DUInt32 i = 0; i < n; ++i)
    {
        out[1u + i] = (DByte)((len >> ((n - 1u - i) * 8u)) & 0xFFu);
    }
    return 1u + n;
}

DBool DDERWriter::BeginContainer(DByte rawTag, DUInt32* outMark)
{
    if (outMark == NULL || !EnsureExtra(2u))
    {
        m_ok = false;
        return false;
    }
    *outMark = m_len;
    DByte* p = m_buf.GetBuf();
    p[m_len++] = rawTag;
    p[m_len++] = 0u;  // 1-byte length placeholder (< 128B fast path needs zero memmove)
    return true;
}

DBool DDERWriter::EndContainer(DUInt32 mark)
{
    if (!m_ok || mark + 2u > m_len)
    {
        m_ok = false;
        return false;
    }
    DUInt32 contentLen = m_len - (mark + 2u);
    DByte lenEnc[5];
    DUInt32 lenBytes = EncodeDerLengthBytes(contentLen, lenEnc);
    if (lenBytes == 1u)
    {
        m_buf.GetBuf()[mark + 1u] = lenEnc[0];
        return true;
    }

    DUInt32 extra = lenBytes - 1u;
    if (!EnsureExtra(extra)) return false;
    DByte* p = m_buf.GetBuf();
    if (contentLen > 0)
    {
        DStdLib::memmove(p + mark + 1u + lenBytes, p + mark + 2u, (DSizeT)contentLen);
    }
    DStdLib::memcpy(p + mark + 1u, lenEnc, (DSizeT)lenBytes);
    m_len += extra;
    return true;
}

DBool DDERWriter::BeginBitStringContainer(DUInt32* outMark)
{
    if (!BeginContainer(0x03u, outMark)) return false;
    DByte zeroUnused = 0u;
    return WriteRaw(&zeroUnused, 1u);
}

DBool DDERWriter::EndBitStringContainer(DUInt32 mark)
{
    return EndContainer(mark);
}

DBool DDERWriter::WriteRaw(const DByte* bytes, DUInt32 len)
{
    if (!m_ok) return false;
    if (len == 0u) return true;
    if (bytes == NULL || !EnsureExtra(len))
    {
        m_ok = false;
        return false;
    }
    DStdLib::memcpy(m_buf.GetBuf() + m_len, bytes, (DSizeT)len);
    m_len += len;
    return true;
}

DBool DDERWriter::WriteTLV(DByte rawTag, const DByte* content, DUInt32 contentLen)
{
    if (!m_ok || (contentLen > 0u && content == NULL))
    {
        m_ok = false;
        return false;
    }
    DByte lenEnc[5];
    DUInt32 lenBytes = EncodeDerLengthBytes(contentLen, lenEnc);
    if (!EnsureExtra(1u + lenBytes + contentLen)) return false;

    DByte* p = m_buf.GetBuf() + m_len;
    *p++ = rawTag;
    DStdLib::memcpy(p, lenEnc, (DSizeT)lenBytes);
    p += lenBytes;
    if (contentLen > 0u)
    {
        DStdLib::memcpy(p, content, (DSizeT)contentLen);
    }
    m_len += 1u + lenBytes + contentLen;
    return true;
}

DBool DDERWriter::WriteNull()
{
    return WriteTLV(0x05u, NULL, 0u);
}

DBool DDERWriter::WriteBoolean(DBool val)
{
    DByte b = val ? 0xFFu : 0x00u;
    return WriteTLV(0x01u, &b, 1u);
}

DBool DDERWriter::WriteIntSmall(DUInt32 val)
{
    DByte be[4];
    be[0] = (DByte)((val >> 24) & 0xFFu);
    be[1] = (DByte)((val >> 16) & 0xFFu);
    be[2] = (DByte)((val >> 8) & 0xFFu);
    be[3] = (DByte)(val & 0xFFu);
    return WriteUnsignedBigInt(be, 4u);
}

DBool DDERWriter::WriteUnsignedBigInt(const DByte* beMag, DUInt32 len)
{
    if (!m_ok || (len > 0u && beMag == NULL))
    {
        m_ok = false;
        return false;
    }
    DUInt32 idx = 0u;
    while (idx < len && beMag[idx] == 0u)
        ++idx;
    DUInt32 magLen = len - idx;
    if (magLen == 0u)
    {
        DByte z = 0u;
        return WriteTLV(0x02u, &z, 1u);
    }

    DBool needSignPad = (beMag[idx] & 0x80u) != 0u;
    DUInt32 contentLen = magLen + (needSignPad ? 1u : 0u);
    DByte lenEnc[5];
    DUInt32 lenBytes = EncodeDerLengthBytes(contentLen, lenEnc);
    if (!EnsureExtra(1u + lenBytes + contentLen)) return false;

    DByte* p = m_buf.GetBuf() + m_len;
    *p++ = 0x02u;
    DStdLib::memcpy(p, lenEnc, (DSizeT)lenBytes);
    p += lenBytes;
    if (needSignPad) *p++ = 0x00u;
    DStdLib::memcpy(p, beMag + idx, (DSizeT)magLen);
    m_len += 1u + lenBytes + contentLen;
    return true;
}

DBool DDERWriter::WriteOID(const DByte* oidBody, DUInt32 oidLen)
{
    if (oidBody == NULL || oidLen == 0u)
    {
        m_ok = false;
        return false;
    }
    return WriteTLV(0x06u, oidBody, oidLen);
}

DBool DDERWriter::WriteOctetString(const DByte* bytes, DUInt32 len)
{
    return WriteTLV(0x04u, bytes, len);
}

DBool DDERWriter::WriteBitString(const DByte* bytes, DUInt32 len, DByte unusedBits)
{
    if (!m_ok || unusedBits > 7u || (len == 0u && unusedBits != 0u) || (len > 0u && bytes == NULL))
    {
        m_ok = false;
        return false;
    }
    if (unusedBits > 0u && ((bytes[len - 1u] & ((1u << unusedBits) - 1u)) != 0u))
    {
        m_ok = false;
        return false;
    }
    DUInt32 contentLen = 1u + len;
    DByte lenEnc[5];
    DUInt32 lenBytes = EncodeDerLengthBytes(contentLen, lenEnc);
    if (!EnsureExtra(1u + lenBytes + contentLen)) return false;

    DByte* p = m_buf.GetBuf() + m_len;
    *p++ = 0x03u;
    DStdLib::memcpy(p, lenEnc, (DSizeT)lenBytes);
    p += lenBytes;
    *p++ = unusedBits;
    if (len > 0u) DStdLib::memcpy(p, bytes, (DSizeT)len);
    m_len += 1u + lenBytes + contentLen;
    return true;
}

DBool DDERWriter::WriteUTF8String(DCStr s, DUInt32 len)
{
    return WriteTLV(0x0Cu, (const DByte*)s, len);
}

DBool DDERWriter::WritePrintableString(DCStr s, DUInt32 len)
{
    return WriteTLV(0x13u, (const DByte*)s, len);
}

DBool DDERWriter::WriteIA5String(DCStr s, DUInt32 len)
{
    return WriteTLV(0x16u, (const DByte*)s, len);
}

DBuffer DDERWriter::Finish()
{
    if (!m_ok)
    {
        SecureWipe();
        return DBuffer();
    }
    DBuffer out(m_buf.GetBuf(), m_len);
    if (m_secrets) m_buf.SecureWipe();
    m_len = 0;
    return out;
}

DVoid DDERWriter::SecureWipe()
{
    m_buf.SecureWipe();
    m_len = 0;
}
