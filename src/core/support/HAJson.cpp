//
//  HAJson.cpp — 见 HAJson.h。
//
#include "HAJson.h"
#include "Base/DBuffer.h"
#include "Base/DStdLib.h"
#include "Data/Serialize/DJson.h"

DStringA HAJson::Esc(DCStr s)
{
    if (!s || !s[0]) return DStringA();
    DInt32 outLen = 0;
    for (const DByte* p = (const DByte*)s; *p; p++)
    {
        DByte c = *p;
        if (c == '\"' || c == '\\' || c == '\n' || c == '\r' || c == '\t')
            outLen += 2;
        else if (c < 0x20)
            outLen += 6;
        else
            outLen += 1;
        if (outLen > 0x3FFFFFFF) return DStringA();
    }
    DBuffer tmp((DUInt32)outLen);
    if (tmp.GetSize() != (DUInt32)outLen) return DStringA();
    DChar* dst = (DChar*)tmp.GetBuf();
    DInt32 pos = 0;
    DChar buf[8];
    for (const DByte* p = (const DByte*)s; *p; p++)
    {
        DByte c = *p;
        switch (c)
        {
            case '\"':
                dst[pos++] = '\\';
                dst[pos++] = '\"';
                break;
            case '\\':
                dst[pos++] = '\\';
                dst[pos++] = '\\';
                break;
            case '\n':
                dst[pos++] = '\\';
                dst[pos++] = 'n';
                break;
            case '\r':
                dst[pos++] = '\\';
                dst[pos++] = 'r';
                break;
            case '\t':
                dst[pos++] = '\\';
                dst[pos++] = 't';
                break;
            default:
                if (c < 0x20)
                {
                    // 控制字符必须转成 \u00XX —— 直接塞进去 JSON 就是坏的
                    DStdLib::snprintf(buf, (DInt32)sizeof(buf), "\\u%04x", (DUInt32)c);
                    DStdLib::memcpy(dst + pos, buf, 6);
                    pos += 6;
                }
                else
                {
                    dst[pos++] = (DChar)c;
                }
                break;
        }
    }
    DStringA out(dst, pos);
    tmp.SecureWipe();
    return out;
}

DStringA HAJson::Num(DInt32 v)
{
    DChar b[16];
    DStdLib::snprintf(b, 16, "%d", (int)v);
    return DStringA(b);
}

DStringA HAJson::Num(DInt64 v)
{
    DChar b[32];
    DStdLib::snprintf(b, 32, "%lld", (long long)v);
    return DStringA(b);
}

DStringA HAJson::Num(DUInt64 v)
{
    DChar b[32];
    DStdLib::snprintf(b, 32, "%llu", (unsigned long long)v);
    return DStringA(b);
}

DStringA HAJson::Real(DFloat v)
{
    if (!(v == v) || (v - v) != 0.0f) return DStringA("0");
    DChar b[32];
    DStdLib::snprintf(b, 32, "%.3f", (double)v);
    return DStringA(b);
}

static DVoid _ZeroJsonTree(DJsonValue* v)
{
    if (!v) return;
    DJsonDataType t = DJson::Get_type(v);
    if (t == DJSON_TYPE_STRING)
    {
        DCStr s = DJson::Get_string(v);
        DSizeT slen = DJson::Get_string_length(v);
        if (s && slen > 0) DSecureZero((DVoid*)s, slen);
    }
    else if (t == DJSON_TYPE_ARRAY)
    {
        DSizeT n = DJson::Get_array_size(v);
        for (DSizeT i = 0; i < n; i++)
            _ZeroJsonTree(DJson::Get_array_element(v, i));
    }
    else if (t == DJSON_TYPE_JSON)
    {
        DSizeT n = DJson::Get_object_size(v);
        for (DSizeT i = 0; i < n; i++)
            _ZeroJsonTree(DJson::Get_object_value(v, i));
    }
}

// 解析 json 并定位顶层字段 key。成功: *out 指向字段值 (root 持有, 调方用完 FreeValue(root));
// 失败: root 已释放, 返 false。
static DBool _Field(DCStr json, DCStr key, DJsonValue* root, DJsonValue** out)
{
    *out = NULL;
    if (!json || !key) return false;
    DJson::InitValue(root);
    if (DJson::Parse(root, json) != DJSON_PARSE_OK) return false;
    if (DJson::Get_type(root) != DJSON_TYPE_JSON)
    {
        _ZeroJsonTree(root);
        DJson::FreeValue(root);
        return false;
    }
    DSizeT n = DJson::Get_object_size(root);
    DSizeT klen = (DSizeT)DStdLib::strlen(key);
    for (DSizeT i = 0; i < n; i++)
    {
        if (DJson::Get_object_key_length(root, i) != klen) continue;
        if (DStdLib::memcmp(DJson::Get_object_key(root, i), key, klen) != 0) continue;
        *out = DJson::Get_object_value(root, i);
        return true;
    }
    _ZeroJsonTree(root);
    DJson::FreeValue(root);
    return false;
}

DStringA HAJson::Str(DCStr json, DCStr key)
{
    DJsonValue root;
    DJsonValue* v = NULL;
    if (!_Field(json, key, &root, &v)) return DStringA();
    DStringA r;
    if (DJson::Get_type(v) == DJSON_TYPE_STRING)
    {
        DCStr s = DJson::Get_string(v);
        DSizeT slen = DJson::Get_string_length(v);
        if (s)
        {
            r = DStringA(s, (DInt32)slen);
        }
    }
    _ZeroJsonTree(&root);
    DJson::FreeValue(&root);
    return r;
}

DInt64 HAJson::Int(DCStr json, DCStr key, DInt64 def)
{
    DJsonValue root;
    DJsonValue* v = NULL;
    if (!_Field(json, key, &root, &v)) return def;
    DInt64 r = def;
    DJsonDataType t = DJson::Get_type(v);
    if (t == DJSON_TYPE_NUMBER || t == DJSON_TYPE_DOUBLE)
    {
        DDouble dv = DJson::Get_number(v);
        if (dv == dv && (dv - dv) == 0.0 && dv >= -9223372036854775808.0 && dv < 9223372036854775808.0)
        {
            r = (DInt64)dv;
        }
    }
    _ZeroJsonTree(&root);
    DJson::FreeValue(&root);
    return r;
}

DDouble HAJson::Flt(DCStr json, DCStr key, DDouble def)
{
    DJsonValue root;
    DJsonValue* v = NULL;
    if (!_Field(json, key, &root, &v)) return def;
    DDouble r = def;
    DJsonDataType t = DJson::Get_type(v);
    if (t == DJSON_TYPE_NUMBER || t == DJSON_TYPE_DOUBLE) r = DJson::Get_number(v);
    _ZeroJsonTree(&root);
    DJson::FreeValue(&root);
    return r;
}

DBool HAJson::Flag(DCStr json, DCStr key, DBool def)
{
    DJsonValue root;
    DJsonValue* v = NULL;
    if (!_Field(json, key, &root, &v)) return def;
    DJsonDataType t = DJson::Get_type(v);
    DBool r = def;
    if (t == DJSON_TYPE_TRUE) r = true;
    else if (t == DJSON_TYPE_FALSE) r = false;
    _ZeroJsonTree(&root);
    DJson::FreeValue(&root);
    return r;
}
