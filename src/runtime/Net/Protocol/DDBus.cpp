//
//  DDBus.cpp
//
//  D-Bus 线格式编解码 + 同步连接。格式说明见 DDBus.h。
//

#include "DDBus.h"
#include "Base/DMemAlloc.h"
#include "Base/DStdLib.h"
#include "Base/DByteOrder.h"
#include "Base/DAPI.h"
#include "Base/DNew.h"

template <typename T>
static inline DVoid DSwapVal(T& a, T& b) noexcept
{
    T tmp = static_cast<T&&>(a);
    a = static_cast<T&&>(b);
    b = static_cast<T&&>(tmp);
}

static const DUInt32 kMaxArray = 64u * 1024u * 1024u;     // 数组 64 MiB
static const DUInt32 kMaxMessage = 128u * 1024u * 1024u;  // 消息 128 MiB

// 类型码的对齐; 不认得返 0
static DUInt32 _AlignOf(DChar c)
{
    switch (c)
    {
        case 'y':
        case 'g':
        case 'v':
            return 1;
        case 'n':
        case 'q':
            return 2;
        case 'b':
        case 'i':
        case 'u':
        case 's':
        case 'o':
        case 'a':
        case 'h':
            return 4;
        case 'x':
        case 't':
        case 'd':
        case '(':
        case '{':
            return 8;
        default:
            return 0;
    }
}

static DBool _IsBasic(DChar c)
{
    switch (c)
    {
        case 'y':
        case 'b':
        case 'n':
        case 'q':
        case 'i':
        case 'u':
        case 'x':
        case 't':
        case 'd':
        case 's':
        case 'o':
        case 'g':
        case 'h':
            return true;
        default:
            return false;
    }
}

// 一个完整类型的长度 (字符数), 坏了返 0。arrays / structs: 已嵌套的层数 (规范各限 32)
static DInt32 _CTL(const char* p, DInt32 arrays, DInt32 structs)
{
    if (!p || !*p) return 0;
    DChar c = *p;
    if (_IsBasic(c) || c == 'v') return 1;
    if (c == 'a')
    {
        if (arrays + 1 > 32) return 0;
        if (p[1] == '{')  // dict entry: 只在数组里, {基本类型 任意完整类型}
        {
            if (structs + 1 > 32) return 0;
            if (!_IsBasic(p[2])) return 0;
            DInt32 v = _CTL(p + 3, arrays + 1, structs + 1);
            if (v == 0 || p[3 + v] != '}') return 0;
            return 1 + 1 + 1 + v + 1;
        }
        DInt32 e = _CTL(p + 1, arrays + 1, structs);
        return e ? 1 + e : 0;
    }
    if (c == '(')
    {
        if (structs + 1 > 32) return 0;
        const char* q = p + 1;
        if (*q == ')') return 0;  // 空 struct 不合法
        while (*q && *q != ')')
        {
            DInt32 n = _CTL(q, arrays, structs + 1);
            if (n == 0) return 0;
            q += n;
        }
        if (*q != ')') return 0;
        return (DInt32)(q - p) + 1;
    }
    return 0;  // '{' 不在数组里、')' '}' 落单、不认得的码
}

DInt32 DDBusMessage::CompleteTypeLen(DCStr sig)
{
    return _CTL(sig, 0, 0);
}

DBool DDBusMessage::ValidSignature(DCStr sig)
{
    if (!sig) return false;
    DUInt32 n = DStdLib::strlen(sig);
    if (n > 255) return false;
    const char* p = sig;
    while (*p)
    {
        DInt32 k = _CTL(p, 0, 0);
        if (k == 0) return false;
        p += k;
    }
    return true;
}

// ================================================================== DDBusWriter

DDBusWriter::DDBusWriter() : m_data(NULL), m_len(0), m_cap(0), m_depth(0), m_quiet(0), m_ok(true) {}

DDBusWriter::~DDBusWriter()
{
    if (m_data)
    {
        if (m_cap > 0) DSecureZero(m_data, m_cap);
        DFREE(m_data);
    }
}

DDBusWriter::DDBusWriter(DDBusWriter&& other) noexcept
    : m_data(NULL), m_len(0), m_cap(0), m_depth(0), m_quiet(0), m_ok(true)
{
    Swap(other);
}

DDBusWriter& DDBusWriter::operator=(DDBusWriter&& other) noexcept
{
    if (this != &other)
    {
        DDBusWriter temp(static_cast<DDBusWriter&&>(other));
        Swap(temp);
    }
    return *this;
}

DVoid DDBusWriter::Swap(DDBusWriter& other) noexcept
{
    DSwapVal(m_data, other.m_data);
    DSwapVal(m_len, other.m_len);
    DSwapVal(m_cap, other.m_cap);
    DSwapVal(m_sig, other.m_sig);
    for (DInt32 i = 0; i < kMaxDepth; i++)
    {
        DSwapVal(m_stack[i], other.m_stack[i]);
    }
    DSwapVal(m_depth, other.m_depth);
    DSwapVal(m_quiet, other.m_quiet);
    DSwapVal(m_ok, other.m_ok);
}

DVoid DDBusWriter::Reset()
{
    if (m_data && m_cap > 0) DSecureZero(m_data, m_cap);
    m_len = 0;
    m_sig = DStringA();
    m_depth = 0;
    m_quiet = 0;
    m_ok = true;
}

DBool DDBusWriter::_Room(DUInt32 n)
{
    if (m_len + n < m_len || m_len + n > kMaxMessage) return false;
    if (m_len + n <= m_cap) return true;
    DUInt32 cap = m_cap ? m_cap : 64;
    while (cap < m_len + n)
    {
        if (cap > 0x7FFFFFFF)
        {
            cap = m_len + n;
            break;
        }
        cap *= 2;
    }
    DByte* p = (DByte*)DALLOC(cap);
    if (!p) return false;
    if (m_data)
    {
        if (m_len > 0) DStdLib::memcpy(p, m_data, m_len);
        if (m_cap > 0) DSecureZero(m_data, m_cap);
        DFREE(m_data);
    }
    m_data = p;
    m_cap = cap;
    return true;
}

DVoid DDBusWriter::_Put(const DByte* p, DUInt32 n)
{
    if (!m_ok) return;
    if (!_Room(n))
    {
        m_ok = false;
        return;
    }
    if (n) DStdLib::memcpy(m_data + m_len, p, n);
    m_len += n;
}

DVoid DDBusWriter::_Pad(DUInt32 align)
{
    static const DByte z[8] = { 0 };
    if (align <= 1) return;
    DUInt32 r = m_len % align;
    if (r) _Put(z, align - r);
}

DVoid DDBusWriter::_Sig(DChar c)
{
    if (m_quiet > 0) return;
    m_sig += c;
    if (m_sig.GetDataLength() > 255) m_ok = false;
}

DVoid DDBusWriter::Align(DUInt32 n)
{
    _Pad(n);
}

DVoid DDBusWriter::Byte(DUInt8 v)
{
    _Sig('y');
    _Put(&v, 1);
}

DVoid DDBusWriter::Bool(DBool v)
{
    _Sig('b');
    _Pad(4);
    DByte b[4];
    DByteOrder::StoreLE32(b, v ? 1u : 0u);
    _Put(b, 4);
}

DVoid DDBusWriter::Int16(DInt16 v)
{
    _Sig('n');
    _Pad(2);
    DByte b[2];
    DByteOrder::StoreLE16(b, (DUInt16)v);
    _Put(b, 2);
}

DVoid DDBusWriter::UInt16(DUInt16 v)
{
    _Sig('q');
    _Pad(2);
    DByte b[2];
    DByteOrder::StoreLE16(b, v);
    _Put(b, 2);
}

DVoid DDBusWriter::Int32(DInt32 v)
{
    _Sig('i');
    _Pad(4);
    DByte b[4];
    DByteOrder::StoreLE32(b, (DUInt32)v);
    _Put(b, 4);
}

DVoid DDBusWriter::UInt32(DUInt32 v)
{
    _Sig('u');
    _Pad(4);
    DByte b[4];
    DByteOrder::StoreLE32(b, v);
    _Put(b, 4);
}

DVoid DDBusWriter::Int64(DInt64 v)
{
    _Sig('x');
    _Pad(8);
    DByte b[8];
    DByteOrder::StoreLE64(b, (DUInt64)v);
    _Put(b, 8);
}

DVoid DDBusWriter::UInt64(DUInt64 v)
{
    _Sig('t');
    _Pad(8);
    DByte b[8];
    DByteOrder::StoreLE64(b, v);
    _Put(b, 8);
}

DVoid DDBusWriter::Double(DDouble v)
{
    _Sig('d');
    _Pad(8);
    DUInt64 bits;
    DStdLib::memcpy(&bits, &v, 8);  // IEEE 754 双精度, 按整数的字节序存
    DByte b[8];
    DByteOrder::StoreLE64(b, bits);
    _Put(b, 8);
}

// s / o: u32 长度 + 字节 + '\0'。串里不许有 '\0'。
static DBool _NoNul(const DStringA& s)
{
    const char* p = s.GetStr();
    DInt32 n = s.GetDataLength();
    for (DInt32 i = 0; i < n; i++)
        if (p[i] == 0) return false;
    return true;
}

DVoid DDBusWriter::String(const DStringA& s)
{
    _Sig('s');
    if (!_NoNul(s)) m_ok = false;
    _Pad(4);
    DUInt32 n = (DUInt32)s.GetDataLength();
    DByte b[4];
    DByteOrder::StoreLE32(b, n);
    _Put(b, 4);
    _Put((const DByte*)s.GetStr(), n);
    DByte z = 0;
    _Put(&z, 1);
}

DVoid DDBusWriter::ObjectPath(const DStringA& s)
{
    _Sig('o');
    // 对象路径: '/' 开头, 由 [A-Za-z0-9_] 段组成, 段非空, 不以 '/' 结尾 (根 "/" 除外)
    const char* p = s.GetStr();
    DInt32 n = s.GetDataLength();
    DBool valid = n > 0 && p[0] == '/';
    for (DInt32 i = 1; valid && i < n; i++)
    {
        char c = p[i];
        DBool word = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
        if (c == '/')
            valid = p[i - 1] != '/' && i != n - 1;
        else
            valid = word;
    }
    if (!valid) m_ok = false;
    _Pad(4);
    DByte b[4];
    DByteOrder::StoreLE32(b, (DUInt32)n);
    _Put(b, 4);
    _Put((const DByte*)p, (DUInt32)n);
    DByte z = 0;
    _Put(&z, 1);
}

DVoid DDBusWriter::Signature(const DStringA& s)
{
    _Sig('g');
    if (!DDBusMessage::ValidSignature(s.GetStr())) m_ok = false;
    DUInt8 n = (DUInt8)s.GetDataLength();
    _Put(&n, 1);
    _Put((const DByte*)s.GetStr(), n);
    DByte z = 0;
    _Put(&z, 1);
}

DVoid DDBusWriter::BeginArray(DCStr elemSig)
{
    if (!m_ok) return;
    // 按 "a<元素>" 整体校验: dict entry {…} 只在数组里合法, 单独拿元素签名去量会被判坏
    DUInt32 elen = elemSig ? DStdLib::strlen(elemSig) : 0;
    char full[257];
    if (m_depth >= kMaxDepth || elen == 0 || elen > 254)
    {
        m_ok = false;
        return;
    }
    full[0] = 'a';
    DStdLib::memcpy(full + 1, elemSig, elen);
    full[elen + 1] = 0;
    if (_CTL(full, 0, 0) != (DInt32)elen + 1)
    {
        m_ok = false;
        return;
    }
    if (m_quiet == 0)
    {
        _Sig('a');
        for (const char* p = elemSig; *p; p++)
            _Sig(*p);
    }
    m_quiet++;
    _Pad(4);
    Frame& f = m_stack[m_depth++];
    f.kind = 'a';
    f.lenPos = m_len;
    DByte z[4] = { 0 };
    _Put(z, 4);
    _Pad(_AlignOf(elemSig[0]));  // 元素对齐的补齐不计入数组长度
    f.start = m_len;
}

DVoid DDBusWriter::EndArray()
{
    if (!m_ok) return;
    if (m_depth <= 0 || m_stack[m_depth - 1].kind != 'a')
    {
        m_ok = false;
        return;
    }
    Frame& f = m_stack[--m_depth];
    m_quiet--;
    DUInt32 n = m_len - f.start;
    if (n > kMaxArray)
    {
        m_ok = false;
        return;
    }
    DByteOrder::StoreLE32(m_data + f.lenPos, n);
}

DVoid DDBusWriter::BeginStruct()
{
    if (!m_ok) return;
    if (m_depth >= kMaxDepth)
    {
        m_ok = false;
        return;
    }
    _Sig('(');
    _Pad(8);
    m_stack[m_depth].kind = '(';
    m_depth++;
}

DVoid DDBusWriter::EndStruct()
{
    if (!m_ok) return;
    if (m_depth <= 0 || m_stack[m_depth - 1].kind != '(')
    {
        m_ok = false;
        return;
    }
    m_depth--;
    _Sig(')');
}

DVoid DDBusWriter::BeginDictEntry()
{
    if (!m_ok) return;
    if (m_depth >= kMaxDepth)
    {
        m_ok = false;
        return;
    }
    _Sig('{');
    _Pad(8);
    m_stack[m_depth].kind = '{';
    m_depth++;
}

DVoid DDBusWriter::EndDictEntry()
{
    if (!m_ok) return;
    if (m_depth <= 0 || m_stack[m_depth - 1].kind != '{')
    {
        m_ok = false;
        return;
    }
    m_depth--;
    _Sig('}');
}

DVoid DDBusWriter::BeginVariant(DCStr sig)
{
    if (!m_ok) return;
    DUInt32 n = sig ? DStdLib::strlen(sig) : 0;
    if (m_depth >= kMaxDepth || n == 0 || _CTL(sig, 0, 0) != (DInt32)n)
    {
        m_ok = false;
        return;
    }
    _Sig('v');
    DUInt8 len = (DUInt8)n;
    _Put(&len, 1);
    _Put((const DByte*)sig, n);
    DByte z = 0;
    _Put(&z, 1);
    m_quiet++;
    m_stack[m_depth].kind = 'v';
    m_depth++;
}

DVoid DDBusWriter::EndVariant()
{
    if (!m_ok) return;
    if (m_depth <= 0 || m_stack[m_depth - 1].kind != 'v')
    {
        m_ok = false;
        return;
    }
    m_depth--;
    m_quiet--;
}

const DByte* DDBusWriter::Data() const
{
    return m_data;
}

DBuffer DDBusWriter::ToBuffer() const
{
    if (m_len == 0) return DBuffer();
    DBuffer b(m_len, false);
    if (b.GetBuf() == NULL || b.GetSize() != m_len) return DBuffer();
    DStdLib::memcpy(b.GetBuf(), m_data, m_len);
    return b;
}

// ================================================================== DDBusReader

DDBusReader::DDBusReader()
    : m_data(NULL), m_len(0), m_pos(0), m_base(0), m_be(false), m_ok(false), m_stack(NULL), m_depth(0)
{
}

DDBusReader::~DDBusReader()
{
    if (m_stack) DFREE(m_stack);
}

DDBusReader::DDBusReader(DDBusReader&& other) noexcept
    : m_data(NULL), m_len(0), m_pos(0), m_base(0), m_be(false), m_ok(false), m_stack(NULL), m_depth(0)
{
    Swap(other);
}

DDBusReader& DDBusReader::operator=(DDBusReader&& other) noexcept
{
    if (this != &other)
    {
        DDBusReader temp(static_cast<DDBusReader&&>(other));
        Swap(temp);
    }
    return *this;
}

DVoid DDBusReader::Swap(DDBusReader& other) noexcept
{
    DSwapVal(m_data, other.m_data);
    DSwapVal(m_len, other.m_len);
    DSwapVal(m_pos, other.m_pos);
    DSwapVal(m_base, other.m_base);
    DSwapVal(m_be, other.m_be);
    DSwapVal(m_ok, other.m_ok);
    DSwapVal(m_stack, other.m_stack);
    DSwapVal(m_depth, other.m_depth);
}

DVoid DDBusReader::Init(const DByte* data, DUInt32 len, DCStr sig, DBool bigEndian, DUInt32 base)
{
    m_data = data;
    m_len = data ? len : 0;
    m_pos = 0;
    m_base = base;
    m_be = bigEndian;
    m_depth = 0;
    if (len > 0x08000000u || base > 0x08000000u)
    {
        m_len = 0;
        m_base = 0;
        m_ok = false;
        return;
    }
    m_ok = true;
    if (!m_stack) m_stack = (Frame*)DALLOC((DInt32)(sizeof(Frame) * kMaxDepth));
    if (!m_stack)
    {
        m_ok = false;
        return;
    }
    Frame& f = m_stack[0];
    f.sig = sig ? sig : "";
    f.sigEnd = f.sig + DStdLib::strlen(f.sig);
    f.elem = NULL;
    f.arrayEnd = m_len;
    f.kind = 0;
    m_depth = 1;
}

DBool DDBusReader::_Fail()
{
    m_ok = false;
    return false;
}

DChar DDBusReader::PeekType() const
{
    if (!m_ok || m_depth <= 0) return 0;
    const Frame& f = m_stack[m_depth - 1];
    if (f.kind == 'a' && m_pos >= f.arrayEnd) return 0;
    if (f.sig >= f.sigEnd) return 0;
    return *f.sig;
}

DStringA DDBusReader::ArrayElementSig() const
{
    if (m_depth <= 0 || m_stack[m_depth - 1].kind != 'a') return DStringA();
    const Frame& f = m_stack[m_depth - 1];
    return DStringA(f.elem, (DInt32)(f.sigEnd - f.elem));
}

DBool DDBusReader::_Align(DUInt32 n)
{
    if (n <= 1) return true;
    DUInt32 abs = m_base + m_pos;
    DUInt32 r = abs % n;
    if (r == 0) return true;
    DUInt32 pad = n - r;
    DUInt32 limit = m_stack[m_depth - 1].arrayEnd;
    if (limit > m_len) limit = m_len;
    if (m_pos > limit || pad > limit - m_pos) return _Fail();
    DUInt32 np = m_pos + pad;
    for (DUInt32 i = m_pos; i < np; i++)
        if (m_data[i] != 0) return _Fail();  // 补齐字节必须是 0
    m_pos = np;
    return true;
}

// 当前层签名前进 k 个字符; 数组的一个元素读完就回到元素签名开头
DVoid DDBusReader::_Advance(DInt32 k)
{
    Frame& f = m_stack[m_depth - 1];
    f.sig += k;
    if (f.kind == 'a' && f.sig >= f.sigEnd) f.sig = f.elem;
}

DBool DDBusReader::_Basic(DChar code, DUInt32 size, DByte* out)
{
    if (PeekType() != code) return _Fail();
    if (!_Align(size)) return false;
    DUInt32 limit = m_stack[m_depth - 1].arrayEnd;
    if (limit > m_len) limit = m_len;
    if (m_pos > limit || size > limit - m_pos) return _Fail();
    const DByte* p = m_data + m_pos;
    // 统一转成小端字节放进 out, 再由调用方按小端取
    for (DUInt32 i = 0; i < size; i++)
        out[i] = m_be ? p[size - 1 - i] : p[i];
    m_pos += size;
    _Advance(1);
    return true;
}

DBool DDBusReader::Byte(DUInt8* v)
{
    DByte b[1];
    if (!_Basic('y', 1, b)) return false;
    if (v) *v = b[0];
    return true;
}

DBool DDBusReader::Bool(DBool* v)
{
    DByte b[4];
    if (!_Basic('b', 4, b)) return false;
    DUInt32 x = DByteOrder::LoadLE32(b);
    if (x > 1) return _Fail();  // 规范: 只许 0 / 1
    if (v) *v = x != 0;
    return true;
}

DBool DDBusReader::Int16(DInt16* v)
{
    DByte b[2];
    if (!_Basic('n', 2, b)) return false;
    if (v) *v = (DInt16)DByteOrder::LoadLE16(b);
    return true;
}

DBool DDBusReader::UInt16(DUInt16* v)
{
    DByte b[2];
    if (!_Basic('q', 2, b)) return false;
    if (v) *v = DByteOrder::LoadLE16(b);
    return true;
}

DBool DDBusReader::Int32(DInt32* v)
{
    DByte b[4];
    if (!_Basic('i', 4, b)) return false;
    if (v) *v = (DInt32)DByteOrder::LoadLE32(b);
    return true;
}

DBool DDBusReader::UInt32(DUInt32* v)
{
    DByte b[4];
    if (!_Basic('u', 4, b)) return false;
    if (v) *v = DByteOrder::LoadLE32(b);
    return true;
}

DBool DDBusReader::Int64(DInt64* v)
{
    DByte b[8];
    if (!_Basic('x', 8, b)) return false;
    if (v) *v = (DInt64)DByteOrder::LoadLE64(b);
    return true;
}

DBool DDBusReader::UInt64(DUInt64* v)
{
    DByte b[8];
    if (!_Basic('t', 8, b)) return false;
    if (v) *v = DByteOrder::LoadLE64(b);
    return true;
}

DBool DDBusReader::Double(DDouble* v)
{
    DByte b[8];
    if (!_Basic('d', 8, b)) return false;
    DUInt64 bits = DByteOrder::LoadLE64(b);
    if (v) DStdLib::memcpy(v, &bits, 8);
    return true;
}

DBool DDBusReader::_Str(DChar code, DStringA* v)
{
    if (PeekType() != code) return _Fail();
    DUInt32 limit = m_stack[m_depth - 1].arrayEnd;
    if (limit > m_len) limit = m_len;
    DUInt32 n;
    if (code == 'g')
    {
        if (m_pos > limit || limit - m_pos < 1) return _Fail();
        n = m_data[m_pos];
        m_pos += 1;
    }
    else
    {
        if (!_Align(4)) return false;
        if (m_pos > limit || limit - m_pos < 4) return _Fail();
        DByte b[4];
        for (DUInt32 i = 0; i < 4; i++)
            b[i] = m_be ? m_data[m_pos + 3 - i] : m_data[m_pos + i];
        n = DByteOrder::LoadLE32(b);
        m_pos += 4;
    }
    if (m_pos > limit || n >= limit - m_pos) return _Fail();
    const char* p = (const char*)m_data + m_pos;
    if (p[n] != 0) return _Fail();  // 结尾必须是 '\0'
    for (DUInt32 i = 0; i < n; i++)
        if (p[i] == 0) return _Fail();  // 中间不许有 '\0'
    if (code == 'g')
    {
        DStringA tmp(p, (DInt32)n);
        if (!DDBusMessage::ValidSignature(tmp.GetStr())) return _Fail();
    }
    else if (code == 'o')
    {
        DBool valid = n > 0 && p[0] == '/';
        for (DUInt32 i = 1; valid && i < n; i++)
        {
            char c = p[i];
            DBool word = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
            if (c == '/')
                valid = (p[i - 1] != '/' && i != n - 1);
            else
                valid = word;
        }
        if (!valid) return _Fail();
    }
    if (v) *v = DStringA(p, (DInt32)n);
    m_pos += n + 1;
    _Advance(1);
    return true;
}

DBool DDBusReader::String(DStringA* v)
{
    return _Str('s', v);
}

DBool DDBusReader::ObjectPath(DStringA* v)
{
    return _Str('o', v);
}

DBool DDBusReader::Signature(DStringA* v)
{
    return _Str('g', v);
}

DBool DDBusReader::EnterArray()
{
    if (PeekType() != 'a') return _Fail();
    if (m_depth >= kMaxDepth) return _Fail();
    Frame& parent = m_stack[m_depth - 1];
    DInt32 elen = _CTL(parent.sig, 0, 0) - 1;  // 量整个 "a…" (dict entry 只在数组里合法) 再减去 'a'
    if (elen <= 0 || parent.sig + 1 + elen > parent.sigEnd) return _Fail();
    const char* elem = parent.sig + 1;
    if (!_Align(4)) return false;
    DUInt32 limit = parent.arrayEnd < m_len ? parent.arrayEnd : m_len;
    if (m_pos > limit || limit - m_pos < 4) return _Fail();
    DByte b[4];
    for (DUInt32 i = 0; i < 4; i++)
        b[i] = m_be ? m_data[m_pos + 3 - i] : m_data[m_pos + i];
    DUInt32 n = DByteOrder::LoadLE32(b);
    m_pos += 4;
    if (n > kMaxArray) return _Fail();
    if (!_Align(_AlignOf(elem[0]))) return false;  // 空数组也有这段补齐
    if (m_pos > limit || n > limit - m_pos) return _Fail();
    _Advance(1 + elen);
    Frame& f = m_stack[m_depth++];
    f.sig = elem;
    f.sigEnd = elem + elen;
    f.elem = elem;
    f.arrayEnd = m_pos + n;
    f.kind = 'a';
    return true;
}

DBool DDBusReader::EnterStruct()
{
    if (PeekType() != '(') return _Fail();
    if (m_depth >= kMaxDepth) return _Fail();
    Frame& parent = m_stack[m_depth - 1];
    DInt32 len = _CTL(parent.sig, 0, 0);
    if (len < 3 || parent.sig + len > parent.sigEnd) return _Fail();
    const char* inner = parent.sig + 1;
    DUInt32 limit = parent.arrayEnd;
    if (!_Align(8)) return false;
    _Advance(len);
    Frame& f = m_stack[m_depth++];
    f.sig = inner;
    f.sigEnd = inner + len - 2;
    f.elem = NULL;
    f.arrayEnd = limit;
    f.kind = '(';
    return true;
}

DBool DDBusReader::EnterDictEntry()
{
    if (PeekType() != '{') return _Fail();
    if (m_depth >= kMaxDepth) return _Fail();
    Frame& parent = m_stack[m_depth - 1];
    // dict entry 只出现在 "a{…}" 里: 父层是数组, 元素签名就是整个 {…}
    if (parent.kind != 'a') return _Fail();
    DInt32 len = (DInt32)(parent.sigEnd - parent.elem);
    const char* inner = parent.sig + 1;
    DUInt32 limit = parent.arrayEnd;
    if (!_Align(8)) return false;
    _Advance(len);
    Frame& f = m_stack[m_depth++];
    f.sig = inner;
    f.sigEnd = inner + len - 2;
    f.elem = NULL;
    f.arrayEnd = limit;
    f.kind = '{';
    return true;
}

DBool DDBusReader::EnterVariant(DStringA* sig)
{
    if (PeekType() != 'v') return _Fail();
    if (m_depth >= kMaxDepth) return _Fail();
    DUInt32 limit = m_stack[m_depth - 1].arrayEnd;
    if (limit > m_len) limit = m_len;
    if (m_pos > limit || limit - m_pos < 1) return _Fail();
    DUInt32 n = m_data[m_pos];
    if (n + 1 >= limit - m_pos) return _Fail();
    const char* p = (const char*)m_data + m_pos + 1;
    if (p[n] != 0) return _Fail();
    Frame& f = m_stack[m_depth];
    DStdLib::memcpy(f.vsig, p, n);
    f.vsig[n] = 0;
    // variant 里只放一个完整类型
    if (n == 0 || _CTL(f.vsig, 0, 0) != (DInt32)n) return _Fail();
    m_pos += 1 + n + 1;
    _Advance(1);
    f.sig = f.vsig;
    f.sigEnd = f.vsig + n;
    f.elem = NULL;
    f.arrayEnd = limit;
    f.kind = 'v';
    m_depth++;
    if (sig) *sig = DStringA(f.vsig, (DInt32)n);
    return true;
}

DBool DDBusReader::Leave()
{
    if (!m_ok || m_depth <= 1) return _Fail();
    Frame& f = m_stack[m_depth - 1];
    if (f.kind == 'a')
    {
        m_pos = f.arrayEnd;  // 没读完的元素整个跳过
    }
    else
    {
        while (m_ok && PeekType() != 0)
            if (!Skip()) return false;
    }
    m_depth--;
    return m_ok;
}

DBool DDBusReader::Skip()
{
    DChar c = PeekType();
    switch (c)
    {
        case 'y':
            return Byte(NULL);
        case 'b':
            return Bool(NULL);
        case 'n':
            return Int16(NULL);
        case 'q':
            return UInt16(NULL);
        case 'i':
            return Int32(NULL);
        case 'u':
            return UInt32(NULL);
        case 'x':
            return Int64(NULL);
        case 't':
            return UInt64(NULL);
        case 'd':
            return Double(NULL);
        case 'h':
        {
            DByte b[4];
            return _Basic('h', 4, b);
        }
        case 's':
        case 'o':
        case 'g':
            return _Str(c, NULL);
        case 'a':
            return EnterArray() && Leave();
        case '(':
            return EnterStruct() && Leave();
        case '{':
            return EnterDictEntry() && Leave();
        case 'v':
            return EnterVariant() && Leave();
        default:
            return _Fail();
    }
}

// ================================================================== DDBusMessage

DDBusMessage::DDBusMessage()
    : type(DDBUS_MSG_INVALID), flags(0), serial(0), replySerial(0), bigEndian(false), bodyOffset(0)
{
}

DDBusMessage::DDBusMessage(const DDBusMessage& other)
    : type(other.type),
      flags(other.flags),
      serial(other.serial),
      replySerial(other.replySerial),
      path(other.path),
      iface(other.iface),
      member(other.member),
      errorName(other.errorName),
      destination(other.destination),
      sender(other.sender),
      signature(other.signature),
      body(other.body),
      bigEndian(other.bigEndian),
      bodyOffset(other.bodyOffset)
{
}

DDBusMessage& DDBusMessage::operator=(const DDBusMessage& other)
{
    if (this != &other)
    {
        DDBusMessage temp(other);
        Swap(temp);
    }
    return *this;
}

DDBusMessage::DDBusMessage(DDBusMessage&& other) noexcept
    : type(DDBUS_MSG_INVALID), flags(0), serial(0), replySerial(0), bigEndian(false), bodyOffset(0)
{
    Swap(other);
}

DDBusMessage& DDBusMessage::operator=(DDBusMessage&& other) noexcept
{
    if (this != &other)
    {
        DDBusMessage temp(static_cast<DDBusMessage&&>(other));
        Swap(temp);
    }
    return *this;
}

DVoid DDBusMessage::Swap(DDBusMessage& other) noexcept
{
    DSwapVal(type, other.type);
    DSwapVal(flags, other.flags);
    DSwapVal(serial, other.serial);
    DSwapVal(replySerial, other.replySerial);
    DSwapVal(path, other.path);
    DSwapVal(iface, other.iface);
    DSwapVal(member, other.member);
    DSwapVal(errorName, other.errorName);
    DSwapVal(destination, other.destination);
    DSwapVal(sender, other.sender);
    DSwapVal(signature, other.signature);
    DSwapVal(body, other.body);
    DSwapVal(bigEndian, other.bigEndian);
    DSwapVal(bodyOffset, other.bodyOffset);
}

DDBusMessage DDBusMessage::MethodCall(DCStr destination, DCStr path, DCStr iface, DCStr member)
{
    DDBusMessage m;
    m.type = DDBUS_MSG_METHOD_CALL;
    if (destination) m.destination = destination;
    if (path) m.path = path;
    if (iface) m.iface = iface;
    if (member) m.member = member;
    return m;
}

DDBusMessage DDBusMessage::Signal(DCStr path, DCStr iface, DCStr member)
{
    DDBusMessage m;
    m.type = DDBUS_MSG_SIGNAL;
    if (path) m.path = path;
    if (iface) m.iface = iface;
    if (member) m.member = member;
    return m;
}

DDBusMessage DDBusMessage::MethodReturn(const DDBusMessage& call)
{
    DDBusMessage m;
    m.type = DDBUS_MSG_METHOD_RETURN;
    m.replySerial = call.serial;
    m.destination = call.sender;
    return m;
}

DDBusMessage DDBusMessage::Error(const DDBusMessage& call, DCStr errorName, DCStr text)
{
    DDBusMessage m;
    m.type = DDBUS_MSG_ERROR;
    m.replySerial = call.serial;
    m.destination = call.sender;
    if (errorName) m.errorName = errorName;
    if (text)
    {
        DDBusWriter w;
        w.String(DStringA(text));
        m.SetBody(w);
    }
    return m;
}

DBool DDBusMessage::SetBody(const DDBusWriter& w)
{
    if (!w.Ok())
    {
        body = DBuffer();
        signature = DStringA();
        return false;
    }
    body = w.ToBuffer();
    if (w.Size() > 0 && body.GetSize() != w.Size())
    {
        signature = DStringA();
        return false;
    }
    signature = w.Signature();
    return true;
}

DVoid DDBusMessage::BodyReader(DDBusReader* r) const
{
    if (r) r->Init(body.GetBuf(), body.GetSize(), signature.GetStr(), bigEndian, bodyOffset);
}

static DVoid _HeaderStr(DDBusWriter& h, DUInt8 code, DCStr sig, const DStringA& v)
{
    h.BeginStruct();
    h.Byte(code);
    h.BeginVariant(sig);
    if (sig[0] == 'o')
        h.ObjectPath(v);
    else if (sig[0] == 'g')
        h.Signature(v);
    else
        h.String(v);
    h.EndVariant();
    h.EndStruct();
}

DBool DDBusMessage::Encode(DBuffer* out) const
{
    if (!out || serial == 0) return false;
    switch (type)
    {
        case DDBUS_MSG_METHOD_CALL:
            if (path.IsEmpty() || member.IsEmpty()) return false;
            break;
        case DDBUS_MSG_SIGNAL:
            if (path.IsEmpty() || iface.IsEmpty() || member.IsEmpty()) return false;
            break;
        case DDBUS_MSG_ERROR:
            if (errorName.IsEmpty() || replySerial == 0) return false;
            break;
        case DDBUS_MSG_METHOD_RETURN:
            if (replySerial == 0) return false;
            break;
        default:
            return false;
    }
    if (body.GetSize() > 0 && signature.IsEmpty()) return false;
    DDBusWriter h;
    h.Byte('l');
    h.Byte(type);
    h.Byte(flags);
    h.Byte(1);
    h.UInt32(body.GetSize());
    h.UInt32(serial);
    h.BeginArray("(yv)");
    if (!path.IsEmpty()) _HeaderStr(h, 1, "o", path);
    if (!iface.IsEmpty()) _HeaderStr(h, 2, "s", iface);
    if (!member.IsEmpty()) _HeaderStr(h, 3, "s", member);
    if (!errorName.IsEmpty()) _HeaderStr(h, 4, "s", errorName);
    if (replySerial)
    {
        h.BeginStruct();
        h.Byte(5);
        h.BeginVariant("u");
        h.UInt32(replySerial);
        h.EndVariant();
        h.EndStruct();
    }
    if (!destination.IsEmpty()) _HeaderStr(h, 6, "s", destination);
    if (!sender.IsEmpty()) _HeaderStr(h, 7, "s", sender);
    if (!signature.IsEmpty()) _HeaderStr(h, 8, "g", signature);
    h.EndArray();
    h.Align(8);
    if (!h.Ok()) return false;
    if (h.Size() > kMaxMessage || body.GetSize() > kMaxMessage - h.Size()) return false;
    DUInt32 total = h.Size() + body.GetSize();
    DBuffer b(total, false);
    if (b.GetBuf() == NULL || b.GetSize() != total) return false;
    DStdLib::memcpy(b.GetBuf(), h.Data(), h.Size());
    if (body.GetSize()) DStdLib::memcpy(b.GetBuf() + h.Size(), body.GetBuf(), body.GetSize());
    *out = b;
    return true;
}

static DUInt32 _Load32(const DByte* p, DBool be)
{
    return be ? DByteOrder::LoadBE32(p) : DByteOrder::LoadLE32(p);
}

DInt32 DDBusMessage::MessageLength(const DByte* data, DUInt32 len)
{
    if (!data || len < 16) return 0;
    if (data[0] != 'l' && data[0] != 'B') return -1;
    if (data[3] != 1) return -1;  // 协议版本
    DBool be = data[0] == 'B';
    DUInt32 bodyLen = _Load32(data + 4, be);
    DUInt32 fieldsLen = _Load32(data + 12, be);
    if (fieldsLen > kMaxArray || bodyLen > kMaxMessage) return -1;
    DUInt32 hdr = 16 + fieldsLen;
    hdr = (hdr + 7) & ~7u;
    if (hdr > kMaxMessage || bodyLen > kMaxMessage - hdr) return -1;
    DUInt32 total = hdr + bodyLen;
    return (DInt32)total;
}

DBool DDBusMessage::Decode(const DByte* data, DUInt32 len, DDBusMessage* out)
{
    if (!out) return false;
    DInt32 total = MessageLength(data, len);
    if (total <= 0 || (DUInt32)total != len) return false;
    DBool be = data[0] == 'B';
    DUInt32 fieldsLen = _Load32(data + 12, be);
    DUInt32 hdrEnd = 16 + fieldsLen;
    DUInt32 bodyStart = (hdrEnd + 7) & ~7u;
    for (DUInt32 i = hdrEnd; i < bodyStart; i++)
        if (data[i] != 0) return false;  // 头后的补齐必须是 0
    DDBusMessage m;
    m.bigEndian = be;
    DDBusReader r;
    r.Init(data, hdrEnd, "yyyyuua(yv)", be, 0);
    DUInt8 endian, ver;
    DUInt32 bodyLen;
    if (!r.Byte(&endian) || !r.Byte(&m.type) || !r.Byte(&m.flags) || !r.Byte(&ver) || !r.UInt32(&bodyLen) ||
        !r.UInt32(&m.serial))
        return false;
    if (m.serial == 0) return false;
    if (!r.EnterArray()) return false;
    while (r.PeekType() != 0)
    {
        if (!r.EnterStruct()) return false;
        DUInt8 code;
        DStringA vs;
        if (!r.Byte(&code) || !r.EnterVariant(&vs)) return false;
        DBool ok = true;
        switch (code)
        {
            case 1:
                ok = vs == "o" && r.ObjectPath(&m.path);
                break;
            case 2:
                ok = vs == "s" && r.String(&m.iface);
                break;
            case 3:
                ok = vs == "s" && r.String(&m.member);
                break;
            case 4:
                ok = vs == "s" && r.String(&m.errorName);
                break;
            case 5:
                ok = vs == "u" && r.UInt32(&m.replySerial);
                break;
            case 6:
                ok = vs == "s" && r.String(&m.destination);
                break;
            case 7:
                ok = vs == "s" && r.String(&m.sender);
                break;
            case 8:
                ok = vs == "g" && r.Signature(&m.signature);
                break;
            default:
                ok = r.Skip();  // 不认得的头字段: 规范要求忽略 (含 9 UNIX_FDS —— 我们不收 fd)
                break;
        }
        if (!ok || !r.Leave() || !r.Leave()) return false;
    }
    if (!r.Leave() || !r.Ok()) return false;
    if (m.type < DDBUS_MSG_METHOD_CALL || m.type > DDBUS_MSG_SIGNAL) return false;
    if (m.type == DDBUS_MSG_METHOD_CALL && (m.path.IsEmpty() || m.member.IsEmpty())) return false;
    if (m.type == DDBUS_MSG_SIGNAL && (m.path.IsEmpty() || m.iface.IsEmpty() || m.member.IsEmpty())) return false;
    if ((m.type == DDBUS_MSG_METHOD_RETURN || m.type == DDBUS_MSG_ERROR) && m.replySerial == 0) return false;
    if (m.type == DDBUS_MSG_ERROR && m.errorName.IsEmpty()) return false;
    if (bodyLen > 0 && m.signature.IsEmpty()) return false;
    if (bodyLen > 0)
    {
        DBuffer b(bodyLen, false);
        if (b.GetBuf() == NULL || b.GetSize() != bodyLen) return false;
        DStdLib::memcpy(b.GetBuf(), data + bodyStart, bodyLen);
        m.body = b;
    }
    m.bodyOffset = bodyStart;
    *out = m;
    return true;
}

// ================================================================== DDBusConnection

DDBusConnection::DDBusConnection()
    : m_sock(DBadSocket), m_serial(0), m_rx(NULL), m_rxLen(0), m_rxCap(0), m_qHead(0), m_qCount(0)
{
    for (DInt32 i = 0; i < kQueueMax; i++)
        m_queue[i] = NULL;
}

DDBusConnection::DDBusConnection(DDBusConnection&& other) noexcept
    : m_sock(DBadSocket), m_serial(0), m_rx(NULL), m_rxLen(0), m_rxCap(0), m_qHead(0), m_qCount(0)
{
    for (DInt32 i = 0; i < kQueueMax; i++)
        m_queue[i] = NULL;
    Swap(other);
}

DDBusConnection& DDBusConnection::operator=(DDBusConnection&& other) noexcept
{
    if (this != &other)
    {
        DDBusConnection temp(static_cast<DDBusConnection&&>(other));
        Swap(temp);
    }
    return *this;
}

DVoid DDBusConnection::Swap(DDBusConnection& other) noexcept
{
    DSwapVal(m_sock, other.m_sock);
    DSwapVal(m_serial, other.m_serial);
    DSwapVal(m_unique, other.m_unique);
    DSwapVal(m_guid, other.m_guid);
    DSwapVal(m_err, other.m_err);
    DSwapVal(m_rx, other.m_rx);
    DSwapVal(m_rxLen, other.m_rxLen);
    DSwapVal(m_rxCap, other.m_rxCap);
    for (DInt32 i = 0; i < kQueueMax; i++)
    {
        DSwapVal(m_queue[i], other.m_queue[i]);
    }
    DSwapVal(m_qHead, other.m_qHead);
    DSwapVal(m_qCount, other.m_qCount);
}

DDBusConnection::~DDBusConnection()
{
    Close();
    if (m_rx)
    {
        DFREE(m_rx);
        m_rx = NULL;
    }
}

DVoid DDBusConnection::Close()
{
    if (m_sock != DBadSocket)
    {
        DNetAPI::CloseSocket(m_sock);
        m_sock = DBadSocket;
    }
    m_rxLen = 0;
    m_qHead = 0;
    m_qCount = 0;
    for (DInt32 i = 0; i < kQueueMax; i++)
    {
        if (m_queue[i])
        {
            delete m_queue[i];
            m_queue[i] = NULL;
        }
    }
    m_unique = DStringA();
    m_guid = DStringA();
}

DBool DDBusConnection::_Fail(DCStr why)
{
    m_err = why;
    return false;
}

// 地址里的 %XX 转义 (规范: 值里除了 [-0-9A-Za-z_/.\*] 都要转义; %00 在路径与抽象名里均非法)
static DStringA _Unescape(const char* p, DInt32 n)
{
    DStringA out;
    for (DInt32 i = 0; i < n; i++)
    {
        if (p[i] == '%' && i + 2 < n)
        {
            DInt32 v = 0;
            DBool ok = true;
            for (DInt32 k = 1; k <= 2; k++)
            {
                char c = p[i + k];
                v <<= 4;
                if (c >= '0' && c <= '9')
                    v |= c - '0';
                else if (c >= 'a' && c <= 'f')
                    v |= c - 'a' + 10;
                else if (c >= 'A' && c <= 'F')
                    v |= c - 'A' + 10;
                else
                    ok = false;
            }
            if (ok)
            {
                if (v == 0) return DStringA();
                out += (DChar)v;
                i += 2;
                continue;
            }
        }
        out += p[i];
    }
    return out;
}

// 一个地址条目 ("unix:path=…,guid=…" 或 "unix:abstract=…,guid=…") 里取 socket 路径;
// abstract= 转成 "@…" (DSockAddr::Unix 的 Linux 抽象命名空间约定)。
// 同一条目内 path= 与 abstract= 互斥 (规范要求只设其一); 不是 unix: 或不合法返空。
static DStringA _EntryPath(const char* e, DInt32 n)
{
    if (n < 5 || DStdLib::memcmp(e, "unix:", 5) != 0) return DStringA();
    DStringA out;
    DInt32 found = 0;
    DInt32 i = 5;
    while (i < n)
    {
        DInt32 j = i;
        while (j < n && e[j] != ',')
            j++;
        if (j - i > 5 && DStdLib::memcmp(e + i, "path=", 5) == 0)
        {
            DStringA u = _Unescape(e + i + 5, j - i - 5);
            if (u.IsEmpty() || u.GetAt(0) == '@') return DStringA();
            out = u;
            found++;
        }
        else if (j - i > 9 && DStdLib::memcmp(e + i, "abstract=", 9) == 0)
        {
            DStringA u = _Unescape(e + i + 9, j - i - 9);
            if (u.IsEmpty()) return DStringA();
            out = DStringA("@") + u;
            found++;
        }
        i = j + 1;
    }
    return (found == 1) ? out : DStringA();
}

DStringA DDBusConnection::ParseUnixPath(const DStringA& address)
{
    const char* p = address.GetStr();
    DInt32 n = address.GetDataLength();
    DInt32 i = 0;
    while (i < n)
    {
        DInt32 j = i;
        while (j < n && p[j] != ';')
            j++;
        DStringA path = _EntryPath(p + i, j - i);
        if (!path.IsEmpty()) return path;
        i = j + 1;
    }
    return DStringA();
}

DBool DDBusConnection::ConnectSession(DUInt32 timeoutMs)
{
    const char* a = DBaseAPI::getenv_native("DBUS_SESSION_BUS_ADDRESS");
    if (a && a[0]) return Connect(DStringA(a), timeoutMs, true);
    // 没设环境变量: systemd 的用户会话总线固定在 $XDG_RUNTIME_DIR/bus (libdbus / GDBus 同样这么找)
    const char* rt = DBaseAPI::getenv_native("XDG_RUNTIME_DIR");
    if (rt && rt[0]) return Connect(DStringA("unix:path=") + rt + "/bus", timeoutMs, true);
    return _Fail("no session bus (DBUS_SESSION_BUS_ADDRESS / XDG_RUNTIME_DIR not set)");
}

DBool DDBusConnection::Connect(const DStringA& address, DUInt32 timeoutMs, DBool hello)
{
    Close();
    const char* p = address.GetStr();
    DInt32 n = address.GetDataLength();
    DInt32 i = 0;
    DBool any = false;
    while (i < n)
    {
        DInt32 j = i;
        while (j < n && p[j] != ';')
            j++;
        DStringA path = _EntryPath(p + i, j - i);
        if (!path.IsEmpty())
        {
            any = true;
            if (_ConnectOne(path, timeoutMs, hello)) return true;
            Close();
        }
        i = j + 1;
    }
    if (!any) return _Fail("no unix:path= or unix:abstract= entry in address");
    return false;
}

DBool DDBusConnection::_ConnectOne(const DStringA& path, DUInt32 timeoutMs, DBool hello)
{
    DNetAPI::Init();
    DSockAddr sa = DSockAddr::Unix(path.GetStr());
    if (!sa.IsValid()) return _Fail("bad socket path");
    m_sock = DNetAPI::SocketUnix();
    if (m_sock == DBadSocket) return _Fail("socket(AF_UNIX) failed");
    if (!DNetAPI::Connect(m_sock, sa)) return _Fail("connect failed");
    if (!_Auth(timeoutMs)) return false;
    if (!hello) return true;
    DDBusMessage call =
        DDBusMessage::MethodCall("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello");
    DDBusMessage reply;
    if (!Call(call, &reply, timeoutMs)) return false;
    if (reply.type != DDBUS_MSG_METHOD_RETURN) return _Fail("Hello rejected");
    DDBusReader r;
    reply.BodyReader(&r);
    if (!r.String(&m_unique)) return _Fail("Hello reply malformed");
    return true;
}

DBool DDBusConnection::_SendAll(const DByte* p, DUInt32 n)
{
    while (n > 0)
    {
        DInt32 k = DNetAPI::Send(m_sock, p, n);
        if (k <= 0) return _Fail("send failed");
        p += k;
        n -= (DUInt32)k;
    }
    return true;
}

DInt32 DDBusConnection::_ReadMore(DUInt32 timeoutMs)
{
    if (m_sock == DBadSocket) return -1;
    DUInt8 ready = 0;
    DInt32 w = DNetAPI::WaitReadable(&m_sock, 1, &ready, timeoutMs);
    if (w < 0) return -1;
    if (w == 0) return 0;
    if (m_rxCap - m_rxLen < 4096)
    {
        DUInt32 cap = m_rxCap ? m_rxCap * 2 : 16384;
        if (cap > kMaxMessage + 65536) return -1;
        DByte* nb = m_rx ? (DByte*)DREALLOC(m_rx, cap) : (DByte*)DALLOC(cap);
        if (!nb) return -1;
        m_rx = nb;
        m_rxCap = cap;
    }
    DInt32 k = DNetAPI::Recv(m_sock, m_rx + m_rxLen, m_rxCap - m_rxLen);
    if (k <= 0) return -1;  // 对端关了 / 出错
    m_rxLen += (DUInt32)k;
    return 1;
}

// 读一行 SASL 回复 ("...\r\n"), 不含行尾; 用 scanPos 避免增量读时 O(N^2) 重扫
static DBool _TakeLine(DByte* buf, DUInt32* len, DUInt32* scanPos, DStringA* line)
{
    DUInt32 start = (scanPos != NULL) ? *scanPos : 0u;
    if (start > *len) start = 0u;
    for (DUInt32 i = start; i + 1 < *len; i++)
    {
        if (buf[i] == '\r' && buf[i + 1] == '\n')
        {
            *line = DStringA((const char*)buf, (DInt32)i);
            DUInt32 rest = *len - (i + 2);
            if (rest) DStdLib::memmove(buf, buf + i + 2, rest);
            *len = rest;
            if (scanPos != NULL) *scanPos = 0u;
            return true;
        }
    }
    if (scanPos != NULL) *scanPos = (*len > 0) ? (*len - 1u) : 0u;
    return false;
}

DBool DDBusConnection::_Auth(DUInt32 timeoutMs)
{
    // 不带 uid 的 EXTERNAL: 服务端回 DATA 要数据, 回空 DATA, 它按 socket 对端凭据认人
    static const char kHello[] = "\0AUTH EXTERNAL\r\n";
    static const DUInt32 kMaxAuthLineBytes = 16384u;
    if (!_SendAll((const DByte*)kHello, sizeof(kHello) - 1)) return false;
    DUInt64 deadline = DBaseAPI::MonotonicMs() + timeoutMs;
    DBool sentData = false;
    DUInt32 scanPos = 0u;
    for (;;)
    {
        DStringA line;
        while (!_TakeLine(m_rx, &m_rxLen, &scanPos, &line))
        {
            if (m_rxLen > kMaxAuthLineBytes) return _Fail("auth line too long");
            DUInt64 now = DBaseAPI::MonotonicMs();
            if (now >= deadline) return _Fail("auth timeout");
            DInt32 r = _ReadMore((DUInt32)(deadline - now));
            if (r < 0) return _Fail("auth: connection closed");
            if (m_rxLen > kMaxAuthLineBytes)
            {
                // Still allow one final check in case CRLF arrived within kMaxAuthLineBytes + trailing bytes
                if (_TakeLine(m_rx, &m_rxLen, &scanPos, &line))
                {
                    if (line.GetDataLength() > (DInt32)kMaxAuthLineBytes) return _Fail("auth line too long");
                    break;
                }
                return _Fail("auth line too long");
            }
        }
        if (line.GetDataLength() > (DInt32)kMaxAuthLineBytes) return _Fail("auth line too long");
        const char* s = line.GetStr();
        if (DStdLib::strncmp(s, "OK ", 3) == 0)
        {
            m_guid = DStringA(s + 3);
            break;
        }
        if (DStdLib::strcmp(s, "DATA") == 0 && !sentData)
        {
            sentData = true;
            if (!_SendAll((const DByte*)"DATA\r\n", 6)) return false;
            continue;
        }
        m_err = DStringA("auth rejected: ") + line;
        return false;
    }
    return _SendAll((const DByte*)"BEGIN\r\n", 7);
}

DUInt32 DDBusConnection::Send(DDBusMessage& msg)
{
    if (m_sock == DBadSocket)
    {
        _Fail("not connected");
        return 0;
    }
    m_serial++;
    if (m_serial == 0) m_serial = 1;  // 0 不许用
    msg.serial = m_serial;
    DBuffer wire;
    if (!msg.Encode(&wire))
    {
        _Fail("encode failed (missing header field / bad body)");
        return 0;
    }
    if (!_SendAll(wire.GetBuf(), wire.GetSize())) return 0;
    return msg.serial;
}

DInt32 DDBusConnection::_TakeMessage(DDBusMessage* out)
{
    DInt32 need = DDBusMessage::MessageLength(m_rx, m_rxLen);
    if (need < 0) return -1;
    if (need == 0 || (DUInt32)need > m_rxLen) return 0;
    if (!DDBusMessage::Decode(m_rx, (DUInt32)need, out)) return -1;
    DUInt32 rest = m_rxLen - (DUInt32)need;
    if (rest) DStdLib::memmove(m_rx, m_rx + need, rest);
    m_rxLen = rest;
    return 1;
}

DBool DDBusConnection::_Queue(const DDBusMessage& m)
{
    if (m_qCount >= kQueueMax)
    {
        // 满了丢最旧的一条 (调用方很久不 Read); 记下来, 别悄悄吞
        m_qHead = (m_qHead + 1) % kQueueMax;
        m_qCount--;
        m_err = "incoming queue overflow: dropped oldest message";
    }
    DInt32 slot = (m_qHead + m_qCount) % kQueueMax;
    if (!m_queue[slot]) m_queue[slot] = ::new (DNewNothrow) DDBusMessage();
    if (!m_queue[slot]) return false;
    *m_queue[slot] = m;
    m_qCount++;
    return true;
}

DInt32 DDBusConnection::Read(DDBusMessage* out, DUInt32 timeoutMs)
{
    if (!out) return -1;
    if (m_qCount > 0)
    {
        *out = *m_queue[m_qHead];
        *m_queue[m_qHead] = DDBusMessage();  // 释放体
        m_qHead = (m_qHead + 1) % kQueueMax;
        m_qCount--;
        return 1;
    }
    DUInt64 deadline = DBaseAPI::MonotonicMs() + timeoutMs;
    for (;;)
    {
        DInt32 t = _TakeMessage(out);
        if (t == 1) return 1;
        if (t < 0)
        {
            _Fail("malformed message from peer");
            return -1;
        }
        DUInt64 now = DBaseAPI::MonotonicMs();
        DUInt32 left = now >= deadline ? 0 : (DUInt32)(deadline - now);
        DInt32 r = _ReadMore(left);
        if (r == 0) return 0;
        if (r < 0)
        {
            _Fail("connection closed");
            return -1;
        }
    }
}

DBool DDBusConnection::Call(DDBusMessage& call, DDBusMessage* reply, DUInt32 timeoutMs)
{
    DUInt32 serial = Send(call);
    if (serial == 0) return false;
    DUInt64 deadline = DBaseAPI::MonotonicMs() + timeoutMs;
    for (;;)
    {
        DDBusMessage m;
        DInt32 t = _TakeMessage(&m);
        if (t < 0) return _Fail("malformed message from peer");
        if (t == 1)
        {
            if ((m.type == DDBUS_MSG_METHOD_RETURN || m.type == DDBUS_MSG_ERROR) && m.replySerial == serial)
            {
                if (reply) *reply = m;
                return true;
            }
            _Queue(m);  // 别的消息 (信号 / 别人调我们的方法) 留给 Read
            continue;
        }
        DUInt64 now = DBaseAPI::MonotonicMs();
        if (now >= deadline) return _Fail("call timeout");
        DInt32 r = _ReadMore((DUInt32)(deadline - now));
        if (r < 0) return _Fail("connection closed");
    }
}

// 调 org.freedesktop.DBus 上的方法; ERROR 回复把错误名 + 说明记进 m_err 返 false
static DBool _BusCall(DDBusConnection* c, DCStr member, DDBusWriter* args, DDBusMessage* reply, DStringA* err)
{
    DDBusMessage call =
        DDBusMessage::MethodCall("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", member);
    if (args && !call.SetBody(*args)) return false;
    if (!c->Call(call, reply, 5000)) return false;
    if (reply->type == DDBUS_MSG_ERROR)
    {
        DDBusReader r;
        reply->BodyReader(&r);
        DStringA text;
        if (r.PeekType() == 's') r.String(&text);
        *err = reply->errorName + ": " + text;
        return false;
    }
    return true;
}

DBool DDBusConnection::RequestName(DCStr name, DUInt32 flags, DUInt32* result)
{
    if (name == NULL) return false;
    DDBusWriter w;
    w.String(DStringA(name));
    w.UInt32(flags);
    DDBusMessage reply;
    if (!_BusCall(this, "RequestName", &w, &reply, &m_err)) return false;
    DDBusReader r;
    reply.BodyReader(&r);
    DUInt32 v = 0;
    if (!r.UInt32(&v)) return _Fail("RequestName reply malformed");
    if (result) *result = v;
    return true;
}

DBool DDBusConnection::ReleaseName(DCStr name)
{
    if (name == NULL) return false;
    DDBusWriter w;
    w.String(DStringA(name));
    DDBusMessage reply;
    return _BusCall(this, "ReleaseName", &w, &reply, &m_err);
}

DBool DDBusConnection::AddMatch(DCStr rule)
{
    if (rule == NULL) return false;
    DDBusWriter w;
    w.String(DStringA(rule));
    DDBusMessage reply;
    return _BusCall(this, "AddMatch", &w, &reply, &m_err);
}

DBool DDBusConnection::NameHasOwner(DCStr name, DBool* has)
{
    if (name == NULL) return false;
    DDBusWriter w;
    w.String(DStringA(name));
    DDBusMessage reply;
    if (!_BusCall(this, "NameHasOwner", &w, &reply, &m_err)) return false;
    DDBusReader r;
    reply.BodyReader(&r);
    DBool v = false;
    if (!r.Bool(&v)) return _Fail("NameHasOwner reply malformed");
    if (has) *has = v;
    return true;
}
