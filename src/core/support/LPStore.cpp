//
//  LPStore.cpp
//
//  实现: 固定容量槽位扁平模型。标量 (str/num/bool) typed 槽; 数组/对象成员
//  以 DJson::Stringify 的文本槽保存 (round-trip 保真, 避开 DJson 无
//  object-insert API 的限制)。Save 时拼对象, 字符串 escape 集中在这一份。
//

#include "LPStore.h"
#include "LPCrash.h"
#include "LPSelfTest.h"
#include "Base/DPath.h"
#include "Base/DFile.h"
#include "Base/DAPI.h"
#include "Base/DStdLib.h"
#include "Base/DMemAlloc.h"
#include "Base/DNew.h"
#include "Base/DFloatKit.h"
#include "Component/DFileMgr.h"


static const DInt32 kMaxSlots = 256;
static const DInt32 kKeyMax = 128;

enum SlotType
{
    kSlotEmpty = 0,
    kSlotStr = 1,
    kSlotNum = 2,
    kSlotBool = 3,
    kSlotRaw = 4,  // 数组/对象的序列化 JSON 文本
};

struct LPStoreSlot
{
    char key[kKeyMax];
    DInt32 type;
    DStringA sval;
    DDouble nval;
    DBool bval;

    LPStoreSlot() : type(0), nval(0.0), bval(false)
    {
        key[0] = 0;
    }
};


struct LPStore::Impl
{
    LPStoreSlot slots[kMaxSlots];
    DInt32 count;

    Impl() : count(0) {}
};

LPStore::LPStore()
{
    m_impl = ::new (DNewNothrow) Impl();
    if (m_impl) m_impl->count = 0;
    m_maxBytes = 1024 * 1024;
    m_loaded = false;
    m_dirty = false;
    DJson::InitValue(&m_root);
}

LPStore::~LPStore()
{
    DJson::FreeValue(&m_root);
    delete m_impl;
}

DVoid LPStore::SetPath(const DStringA& path)
{
    m_path = path;
}

DVoid LPStore::SetMaxBytes(DUInt32 maxBytes)
{
    m_maxBytes = maxBytes;
}

// ---------------------------------------------------------------- slots

static LPStoreSlot* _FindSlot(LPStore::Impl* im, DCStr key)
{
    if (!im || !key || !key[0] || DStdLib::strlen(key) >= (DSizeT)kKeyMax) return NULL;
    for (DInt32 i = 0; i < im->count; i++)
    {
        if (DStdLib::strcmp(im->slots[i].key, key) == 0) return &im->slots[i];
    }
    return NULL;
}

static LPStoreSlot* _UpsertSlot(LPStore::Impl* im, DCStr key)
{
    if (!im || !key || !key[0] || DStdLib::strlen(key) >= (DSizeT)kKeyMax) return NULL;
    LPStoreSlot* s = _FindSlot(im, key);
    if (s) return s;
    if (im->count >= kMaxSlots) return NULL;
    s = &im->slots[im->count++];  // new Impl() 已值初始化 (DStringA 默认构造, 勿 memset)
    DStdLib::strncpy(s->key, key, kKeyMax - 1);
    s->key[kKeyMax - 1] = 0;
    s->type = kSlotEmpty;
    return s;
}

// ---------------------------------------------------------------- JSON escape (集中唯一一份)

static DStringA _JsonEscape(const DStringA& v)
{
    DStringA out;
    const char* p = v.GetStr();
    DInt32 n = v.GetDataLength();
    for (DInt32 i = 0; i < n; i++)
    {
        char c = p[i];
        if (c == '"' || c == '\\') { out += '\\'; out += c; }
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if ((DByte)c < 0x20)
        {
            char b[8];
            DStdLib::snprintf(b, (DInt32)sizeof(b), "\\u%04x", (DInt32)(DByte)c);
            out += b;
        }
        else out += c;
    }
    return out;
}

// ---------------------------------------------------------------- file io

DStringA LPStore::ReadTextFile(const DStringA& path, DUInt32 maxBytes)
{
    DFile f;
    if (!f.OpenFileRead(path.GetStr())) return DStringA();
    DInt64 sz = f.GetSize();
    if (sz <= 0 || sz > (DInt64)maxBytes) { f.Close(); return DStringA(); }
    DBuffer b = f.Read((DInt32)sz);
    f.Close();
    if (b.GetSize() != (DUInt32)sz) return DStringA();
    DChar* tmp = (DChar*)DMemAlloc::DAlloc_R((DUInt32)(b.GetSize() + 1));
    if (!tmp) return DStringA();
    DStdLib::memcpy(tmp, b.GetBuf(), (DSizeT)b.GetSize());
    tmp[b.GetSize()] = 0;
    DStringA out(tmp);
    DMemAlloc::DFree_R(tmp);
    return out;
}

DBool LPStore::ReadBytesFile(const DStringA& path, DUInt32 maxBytes, DBuffer* out)
{
    return DFileMgr::ReadFileBytes(path.GetStr(), maxBytes, out);
}

DBool LPStore::WriteTextAtomic(const DStringA& path, const DStringA& text)
{
    return WriteBytesAtomic(path, (const DByte*)text.GetStr(), (DUInt32)text.GetDataLength());
}

DBool LPStore::WriteBufferAtomic(const DStringA& path, const DBuffer& data)
{
    return WriteBytesAtomic(path, data.GetBuf(), data.GetSize());
}

DBool LPStore::WriteBytesAtomic(const DStringA& path, const DByte* data, DUInt32 size)
{
    return DFileMgr::WriteFileAtomic(path.GetStr(), data, size, false);
}

DBool LPStore::WriteBytesAtomicMappedSafe(const DStringA& path, const DByte* data, DUInt32 size)
{
    return DFileMgr::WriteFileAtomic(path.GetStr(), data, size, true);
}

LPAtomicFile::LPAtomicFile(const DStringA& path) : m_path(path) {}

LPAtomicFile::~LPAtomicFile()
{
    m_file.Close();
    if (!m_temp.IsEmpty()) DFileMgr::DelFile(m_temp.GetStr());
}

DBool LPAtomicFile::Open()
{
    if (m_path.IsEmpty() || !m_temp.IsEmpty()) return false;
    DByte nonce[16];
    if (!DBaseAPI::SecureRandom(nonce, sizeof(nonce))) return false;
    char suffix[38] = ".tmp-";
    for (DInt32 i = 0; i < 16; ++i)
        DStdLib::snprintf(suffix + 5 + i * 2, 3, "%02x", (DInt32)nonce[i]);
    DStringA temp = m_path + suffix;
    if (!m_file.OpenFileWrite(temp.GetStr(), DFILE_CREATE_NEW)) return false;
    m_temp = temp;
    return true;
}

DBool LPAtomicFile::Commit()
{
    if (m_temp.IsEmpty() || !m_file.Flush()) return false;
    m_file.Close();
    if (!DBaseAPI::RenamePath(m_temp.GetStr(), m_path.GetStr())) return false;
    m_temp = DStringA();
    return true;
}

// ---------------------------------------------------------------- Load / Save

DBool LPStore::Load()
{
    if (!m_impl)
    {
        m_err = "out of memory";
        return false;
    }
    for (DInt32 i = 0; i < m_impl->count; i++)
    {
        m_impl->slots[i].type = kSlotEmpty;
        m_impl->slots[i].key[0] = 0;
        m_impl->slots[i].sval = DStringA();
        m_impl->slots[i].nval = 0.0;
        m_impl->slots[i].bval = false;
    }
    m_impl->count = 0;
    m_loaded = true;
    m_dirty = false;
    m_err = DStringA();
    DJson::FreeValue(&m_root);
    DJson::InitValue(&m_root);

    DStringA raw = ReadTextFile(m_path, m_maxBytes);
    if (raw.IsEmpty()) return false;  // 没有文件/空 → 全默认值, 不算错

    DCStr text = raw.GetStr();
    // 容错 UTF-8 BOM: JSON 标准不容 BOM, 但 Windows 一堆工具默认写。
    if ((DByte)text[0] == 0xEF && (DByte)text[1] == 0xBB && (DByte)text[2] == 0xBF)
        text += 3;

    if (DJson::Parse(&m_root, text) != DJSON_PARSE_OK || DJson::Get_type(&m_root) != DJSON_TYPE_JSON)
    {
        m_err = "parse failed";
        DJson::FreeValue(&m_root);
        DJson::InitValue(&m_root);
        return false;
    }

    // 顶层成员拷进槽: 标量 typed; 数组/对象 Stringify 成文本槽 (round-trip)。
    DSizeT n = DJson::Get_object_size(&m_root);
    for (DSizeT i = 0; i < n; i++)
    {
        DCStr k = DJson::Get_object_key(&m_root, i);
        DJsonValue* v = DJson::Get_object_value(&m_root, i);
        if (!k || !v) continue;
        DJsonDataType t = DJson::Get_type(v);
        if (t == DJSON_TYPE_NULL)
        {
            // null: 若已有同名槽 (重复 key 后被 null 覆盖) 则直接移除, 否则跳过不占槽位
            for (DInt32 si = 0; si < m_impl->count; si++)
            {
                if (DStdLib::strcmp(m_impl->slots[si].key, k) == 0)
                {
                    for (DInt32 sj = si; sj < m_impl->count - 1; sj++)
                    {
                        m_impl->slots[sj] = m_impl->slots[sj + 1];
                    }
                    m_impl->count--;
                    m_impl->slots[m_impl->count].type = kSlotEmpty;
                    m_impl->slots[m_impl->count].key[0] = 0;
                    m_impl->slots[m_impl->count].sval = DStringA();
                    m_impl->slots[m_impl->count].nval = 0.0;
                    m_impl->slots[m_impl->count].bval = false;
                    break;
                }
            }
            continue;
        }
        LPStoreSlot* s = _UpsertSlot(m_impl, k);
        if (!s) continue;
        if (t == DJSON_TYPE_STRING)
        {
            DCStr sv = DJson::Get_string(v);
            DSizeT slen = DJson::Get_string_length(v);
            s->type = kSlotStr;
            s->sval = (sv ? DStringA(sv, (DInt32)slen) : DStringA());
        }
        else if (t == DJSON_TYPE_NUMBER || t == DJSON_TYPE_DOUBLE)
        {
            s->type = kSlotNum;
            s->nval = DJson::Get_number(v);
        }
        else if (t == DJSON_TYPE_TRUE || t == DJSON_TYPE_FALSE)
        {
            s->type = kSlotBool;
            s->bval = (t == DJSON_TYPE_TRUE);
        }
        else if (t == DJSON_TYPE_ARRAY || t == DJSON_TYPE_JSON)
        {
            DSizeT len = 0;
            char* txt = DJson::Stringify(v, &len);
            if (txt)
            {
                s->type = kSlotRaw;
                s->sval = DStringA(txt, (DInt32)len);
                DFREE(txt);
            }
        }
    }
    return true;
}

DStringA LPStore::Stringify() const
{
    if (!m_impl) return DStringA("{}");
    DStringA out = "{";
    for (DInt32 i = 0; i < m_impl->count; i++)
    {
        LPStoreSlot& s = m_impl->slots[i];
        if (s.type == kSlotEmpty) continue;
        if (out.GetDataLength() > 1) out += ",";
        out += "\"";
        out += _JsonEscape(DStringA(s.key));
        out += "\":";
        if (s.type == kSlotStr)
        {
            out += "\"";
            out += _JsonEscape(s.sval);
            out += "\"";
        }
        else if (s.type == kSlotNum)
        {
            char b[32];
            // %.17g 保证 double round-trip; 整数值不带小数点更好看
            if (s.nval > -9.0e15 && s.nval < 9.0e15 && s.nval == (DInt64)s.nval)
                DStdLib::snprintf(b, (DInt32)sizeof(b), "%lld", (long long)s.nval);
            else
                DStdLib::snprintf(b, (DInt32)sizeof(b), "%.17g", s.nval);
            out += b;
        }
        else if (s.type == kSlotBool)
        {
            out += s.bval ? "true" : "false";
        }
        else  // kSlotRaw: 已是合法 JSON 文本, 原样嵌入
        {
            out += s.sval;
        }
    }
    out += "}";
    return out;
}

DBool LPStore::Save(DBool force)
{
    if (!m_dirty && !force) return true;
    if (m_path.IsEmpty()) { m_err = "no path"; return false; }

    DStringA out = Stringify();
    if (!WriteTextAtomic(m_path, out))
    {
        m_err = "write failed";
        return false;
    }
    m_dirty = false;
    return true;
}

// ---------------------------------------------------------------- dictionary operations

DBool LPStore::Has(DCStr key) const
{
    if (!key || !m_impl) return false;
    LPStoreSlot* s = _FindSlot(m_impl, key);
    return (s && s->type != kSlotEmpty);
}

DInt32 LPStore::Count() const
{
    if (!m_impl) return 0;
    DInt32 c = 0;
    for (DInt32 i = 0; i < m_impl->count; i++)
    {
        if (m_impl->slots[i].type != kSlotEmpty) c++;
    }
    return c;
}

DBool LPStore::Remove(DCStr key)
{
    if (!key || !m_impl || DStdLib::strlen(key) >= (DSizeT)kKeyMax) return false;
    for (DInt32 i = 0; i < m_impl->count; i++)
    {
        if (DStdLib::strcmp(m_impl->slots[i].key, key) == 0)
        {
            if (m_impl->slots[i].type == kSlotEmpty) return false;
            for (DInt32 j = i; j < m_impl->count - 1; j++)
            {
                m_impl->slots[j] = m_impl->slots[j + 1];
            }
            m_impl->count--;
            m_impl->slots[m_impl->count].type = kSlotEmpty;
            m_impl->slots[m_impl->count].key[0] = 0;
            m_impl->slots[m_impl->count].sval = DStringA();
            m_impl->slots[m_impl->count].nval = 0.0;
            m_impl->slots[m_impl->count].bval = false;
            _touch();
            return true;
        }
    }
    return false;
}

DVoid LPStore::Clear()
{
    if (!m_impl) return;
    DJson::FreeValue(&m_root);
    DJson::InitValue(&m_root);
    if (m_impl->count > 0)
    {
        for (DInt32 i = 0; i < m_impl->count; i++)
        {
            m_impl->slots[i].type = kSlotEmpty;
            m_impl->slots[i].key[0] = 0;
            m_impl->slots[i].sval = DStringA();
            m_impl->slots[i].nval = 0.0;
            m_impl->slots[i].bval = false;
        }
        m_impl->count = 0;
        _touch();
    }
}

// ---------------------------------------------------------------- typed get

DStringA LPStore::GetStr(DCStr key, DCStr dflt) const
{
    LPStoreSlot* s = _FindSlot(m_impl, key);
    if (s && s->type == kSlotStr) return s->sval;
    return DStringA(dflt ? dflt : "");
}

DDouble LPStore::GetNum(DCStr key, DDouble dflt) const
{
    LPStoreSlot* s = _FindSlot(m_impl, key);
    if (s && s->type == kSlotNum) return s->nval;
    if (s && s->type == kSlotBool) return s->bval ? 1.0 : 0.0;
    return dflt;
}

DBool LPStore::GetBool(DCStr key, DBool dflt) const
{
    LPStoreSlot* s = _FindSlot(m_impl, key);
    if (s && s->type == kSlotBool) return s->bval;
    if (s && s->type == kSlotNum) return s->nval != 0.0;
    return dflt;
}

// ---------------------------------------------------------------- typed set

DVoid LPStore::SetStr(DCStr key, const DStringA& v)
{
    LPStoreSlot* s = _UpsertSlot(m_impl, key);
    if (!s) { m_err = "too many keys"; return; }
    s->type = kSlotStr;
    s->sval = v;
    _touch();
}

DVoid LPStore::SetNum(DCStr key, DDouble v)
{
    if (Double(v).IsSpecial())
    {
        m_err = "non-finite number";
        return;
    }
    LPStoreSlot* s = _UpsertSlot(m_impl, key);
    if (!s) { m_err = "too many keys"; return; }
    s->type = kSlotNum;
    s->nval = v;
    _touch();
}

DVoid LPStore::SetBool(DCStr key, DBool v)
{
    LPStoreSlot* s = _UpsertSlot(m_impl, key);
    if (!s) { m_err = "too many keys"; return; }
    s->type = kSlotBool;
    s->bval = v;
    _touch();
}

// ---------------------------------------------------------------- arrays

DInt32 LPStore::GetStrArray(DCStr key, DStringA* out, DInt32 maxN) const
{
    LPStoreSlot* s = _FindSlot(m_impl, key);
    if (!s || s->type != kSlotRaw || maxN <= 0 || !out) return 0;

    DJsonValue root;
    DJson::InitValue(&root);
    DInt32 n = 0;
    if (DJson::Parse(&root, s->sval.GetStr()) == DJSON_PARSE_OK && DJson::Get_type(&root) == DJSON_TYPE_ARRAY)
    {
        DSizeT cnt = DJson::Get_array_size(&root);
        for (DSizeT i = 0; i < cnt && n < maxN; i++)
        {
            DJsonValue* e = DJson::Get_array_element(&root, i);
            if (!e || DJson::Get_type(e) != DJSON_TYPE_STRING) continue;
            DCStr sv = DJson::Get_string(e);
            DSizeT slen = DJson::Get_string_length(e);
            out[n++] = (sv ? DStringA(sv, (DInt32)slen) : DStringA());
        }
    }
    DJson::FreeValue(&root);
    return n;
}

DVoid LPStore::SetStrArray(DCStr key, const DStringA* items, DInt32 n)
{
    if (n < 0 || (n > 0 && !items))
    {
        m_err = "invalid string array";
        return;
    }
    LPStoreSlot* s = _UpsertSlot(m_impl, key);
    if (!s) { m_err = "too many keys"; return; }
    DStringA txt = "[";
    for (DInt32 i = 0; i < n; i++)
    {
        if (i) txt += ",";
        txt += "\"";
        txt += _JsonEscape(items[i]);
        txt += "\"";
    }
    txt += "]";
    s->type = kSlotRaw;
    s->sval = txt;
    _touch();
}

DInt32 LPStore::GetNumArray(DCStr key, DDouble* out, DInt32 maxN) const
{
    LPStoreSlot* s = _FindSlot(m_impl, key);
    if (!s || s->type != kSlotRaw || maxN <= 0 || !out) return 0;

    DJsonValue root;
    DJson::InitValue(&root);
    DInt32 n = 0;
    if (DJson::Parse(&root, s->sval.GetStr()) == DJSON_PARSE_OK && DJson::Get_type(&root) == DJSON_TYPE_ARRAY)
    {
        DSizeT cnt = DJson::Get_array_size(&root);
        for (DSizeT i = 0; i < cnt && n < maxN; i++)
        {
            DJsonValue* e = DJson::Get_array_element(&root, i);
            DJsonDataType t = e ? DJson::Get_type(e) : DJSON_TYPE_UNKNOWN;
            if (t != DJSON_TYPE_NUMBER && t != DJSON_TYPE_DOUBLE) continue;
            out[n++] = DJson::Get_number(e);
        }
    }
    DJson::FreeValue(&root);
    return n;
}

DVoid LPStore::SetNumArray(DCStr key, const DDouble* items, DInt32 n)
{
    if (n < 0 || (n > 0 && !items))
    {
        m_err = "invalid number array";
        return;
    }
    // Check the whole array before replacing its slot. +2^63 is excluded;
    // -2^63 is representable. These ordered comparisons also reject NaN/Inf.
    for (DInt32 i = 0; i < n; ++i)
        if (!(items[i] >= -9223372036854775808.0 && items[i] < 9223372036854775808.0))
        {
            m_err = "number outside int64 range";
            return;
        }
    LPStoreSlot* s = _UpsertSlot(m_impl, key);
    if (!s) { m_err = "too many keys"; return; }
    char b[32];
    DStringA txt = "[";
    for (DInt32 i = 0; i < n; i++)
    {
        if (i) txt += ",";
        DStdLib::snprintf(b, (DInt32)sizeof(b), "%lld", (long long)items[i]);  // ms 类整数场景够用
        txt += b;
    }
    txt += "]";
    s->type = kSlotRaw;
    s->sval = txt;
    _touch();
}

// ---------------------------------------------------------------- 读侧静态助手

DStringA LPStore::JStr(const DJsonValue* obj, DCStr key, DCStr dflt)
{
    DJsonValue* v = obj ? DJson::Find_object_value(obj, key) : NULL;
    if (!v || DJson::Get_type(v) != DJSON_TYPE_STRING) return DStringA(dflt ? dflt : "");
    DCStr s = DJson::Get_string(v);
    DSizeT slen = DJson::Get_string_length(v);
    return s ? DStringA(s, (DInt32)slen) : DStringA("");
}

DDouble LPStore::JNum(const DJsonValue* obj, DCStr key, DDouble dflt)
{
    DJsonValue* v = obj ? DJson::Find_object_value(obj, key) : NULL;
    if (!v) return dflt;
    DJsonDataType t = DJson::Get_type(v);
    if (t != DJSON_TYPE_NUMBER && t != DJSON_TYPE_DOUBLE) return dflt;
    return DJson::Get_number(v);
}

DBool LPStore::JBool(const DJsonValue* obj, DCStr key, DBool dflt)
{
    DJsonValue* v = obj ? DJson::Find_object_value(obj, key) : NULL;
    if (!v) return dflt;
    DJsonDataType t = DJson::Get_type(v);
    if (t == DJSON_TYPE_TRUE) return true;
    if (t == DJSON_TYPE_FALSE) return false;
    if (t == DJSON_TYPE_NUMBER || t == DJSON_TYPE_DOUBLE) return DJson::Get_number(v) != 0.0;
    return dflt;
}

DStringA LPStore::AppDir(DCStr appName)
{
    if (!appName || !*appName) return DStringA();
    for (DCStr p = appName; *p; ++p)
    {
        DByte c = (DByte)*p;
        if (c == '/' || c == '\\' || c == ':' || c < 0x20 || c == 0x7F) return DStringA();
    }
    if (DStdLib::strcmp(appName, ".") == 0 || DStdLib::strcmp(appName, "..") == 0) return DStringA();
    DStringA base = DPath::GetAppDataDir();
    if (base.IsEmpty()) base = DPath::GetExeDir();
    if (base.IsEmpty()) base = DStringA(".");
    return DPath::Join(base, DStringA(appName));
}
