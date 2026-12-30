//
//  DJson.cpp
//
//  Created by BTCWit Contributors on 08/03/2018 for Dream.
//  Copyright 2017. All rights reserved.
//

#include "DJson.h"
#include "Base/DStdLib.h"
#include "Base/DMemAlloc.h"
#include "Base/DMath.h"
#include "Base/DFloatKit.h"
#include "Base/DError.h"
#include "Base/DNumConv.h"
#include "Base/DString.h"


// 嵌套深度上限。RFC 7159 没规定具体值，但所有现代 JSON 库都设上限来防
// stack-overflow DoS：serde_json 默认 128，jansson 1024，yyjson 1024，rapidjson
// 不内置但建议 1024。Dream 也在递归路径（Parse_array / Parse_object → Parse_value
// → Parse_array/...）累计深度，超 1024 直接 reject。
#ifndef DJSON_PARSE_MAX_DEPTH
#define DJSON_PARSE_MAX_DEPTH 1024
#endif

#ifndef DJSON_PARSE_STACK_INIT_SIZE
#define DJSON_PARSE_STACK_INIT_SIZE 256
#endif

#ifndef DJSON_PARSE_STRINGIFY_INIT_SIZE
#define DJSON_PARSE_STRINGIFY_INIT_SIZE 256
#endif

#define DEXPECT(c, ch)             \
    do                             \
    {                              \
        DAssert(*c->json == (ch)); \
        c->json++;                 \
    } while (0)

#define PUTC(c, ch)                                   \
    do                                                \
    {                                                 \
        char* dst = (char*)DJson::Context_push(c, 1); \
        if (dst) *dst = (ch);                         \
    } while (0)
#define PUTS(c, s, len)                          \
    do                                           \
    {                                            \
        void* dst = DJson::Context_push(c, len); \
        if (dst) DMemCopy(dst, len, s, len);     \
    } while (0)

////////////////////////////////////////////////////////////////////////////////
// DJson

DInt32 DJson::Parse(DJsonValue* v, DCStr json)
{
    DJsonContext c;
    int ret;
    if (v == NULL) return DJSON_PARSE_INVALID_VALUE;
    if (json == NULL)
    {
        InitValue(v);
        return DJSON_PARSE_INVALID_VALUE;
    }
    c.json = json;
    c.stack = NULL;
    c.size = c.top = 0;
    c.depth = 0;
    DJson::InitValue(v);
    DJson::Parse_whitespace(&c);
    if ((ret = DJson::Parse_value(&c, v)) == DJSON_PARSE_OK)
    {
        DJson::Parse_whitespace(&c);
        if (*c.json != '\0')
        {
            DJson::FreeValue(v);  // 台账 §2.31: 以前只改类型不释放, 已解析的整棵树漏掉 (FreeValue 自己置 NULL)
            ret = DJSON_PARSE_ROOT_NOT_SINGULAR;
        }
    }
    DAssert(c.top == 0);
    DFREE(c.stack);
    return ret;
}

void DJson::Parse_whitespace(DJsonContext* c)
{
    const char* p = c->json;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
        p++;
    c->json = p;
}

int DJson::Parse_true(DJsonContext* c, DJsonValue* v)
{
    DEXPECT(c, 't');
    if (c->json[0] != 'r' || c->json[1] != 'u' || c->json[2] != 'e') return DJSON_PARSE_INVALID_VALUE;
    c->json += 3;
    v->type = DJSON_TYPE_TRUE;
    return DJSON_PARSE_OK;
}

int DJson::Parse_false(DJsonContext* c, DJsonValue* v)
{
    DEXPECT(c, 'f');
    if (c->json[0] != 'a' || c->json[1] != 'l' || c->json[2] != 's' || c->json[3] != 'e')
        return DJSON_PARSE_INVALID_VALUE;
    c->json += 4;
    v->type = DJSON_TYPE_FALSE;
    return DJSON_PARSE_OK;
}

int DJson::Parse_null(DJsonContext* c, DJsonValue* v)
{
    DEXPECT(c, 'n');
    if (c->json[0] != 'u' || c->json[1] != 'l' || c->json[2] != 'l') return DJSON_PARSE_INVALID_VALUE;
    c->json += 3;
    v->type = DJSON_TYPE_NULL;
    return DJSON_PARSE_OK;
}

int DJson::Parse_literal(DJsonContext* c, DJsonValue* v, const char* literal, DJsonDataType type)
{
    DSizeT i;
    DEXPECT(c, literal[0]);
    for (i = 0; literal[i + 1]; i++)
        if (c->json[i] != literal[i + 1]) return DJSON_PARSE_INVALID_VALUE;
    c->json += i;
    v->type = type;
    return DJSON_PARSE_OK;
}

int DJson::Parse_number(DJsonContext* c, DJsonValue* v)
{
    const char* p = c->json;
    if (*p == '-') p++;
    if (*p == '0')
        p++;
    else
    {
        if (!DStdLib::isdigit1_9(*p)) return DJSON_PARSE_INVALID_VALUE;
        for (p++; DStdLib::isdigit(*p); p++)
            ;
    }
    if (*p == '.')
    {
        p++;
        if (!DStdLib::isdigit(*p)) return DJSON_PARSE_INVALID_VALUE;
        for (p++; DStdLib::isdigit(*p); p++)
            ;
    }
    if (*p == 'e' || *p == 'E')
    {
        p++;
        if (*p == '+' || *p == '-') p++;
        if (!DStdLib::isdigit(*p)) return DJSON_PARSE_INVALID_VALUE;
        for (p++; DStdLib::isdigit(*p); p++)
            ;
    }

    // 不依赖 <errno.h> + ERANGE — Data 目标 1 (只依赖 Base). 我们上面已经
    // 验完 JSON number 语法 (digits/sign/exp 都识别过), strtod 拿到的输入
    // 一定是 well-formed. C99 strtod 的单一失败模式是 overflow → ±HUGE_VAL
    // (= ±infinity). 直接看返值是不是 ±inf 就能判溢出, 不用 errno.
    // p 已停在数字段末尾 — 传段长走带 len 的 strtod。无长度版会对剩余输入整段
    // strlen, c->json 指向大文档中段时每个数字都是 O(文档长) 扫描 (O(n²) 解析)。
    v->u.n = DStdLib::strtod(c->json, (DInt32)(p - c->json), NULL);
    if (D_IS_HUGEVAL(v->u.n))
    {
        return DJSON_PARSE_NUMBER_TOO_BIG;
    }

    v->type = DJSON_TYPE_NUMBER;
    c->json = p;
    return DJSON_PARSE_OK;
}

const char* DJson::Parse_hex4(const char* p, unsigned* u)
{
    int i;
    *u = 0;
    for (i = 0; i < 4; i++)
    {
        char ch = *p++;
        *u <<= 4;
        if (ch >= '0' && ch <= '9')
            *u |= ch - '0';
        else if (ch >= 'A' && ch <= 'F')
            *u |= ch - ('A' - 10);
        else if (ch >= 'a' && ch <= 'f')
            *u |= ch - ('a' - 10);
        else
            return NULL;
    }
    return p;
}

void DJson::Encode_utf8(DJsonContext* c, unsigned u)
{
    if (u <= 0x7F)
    {
        PUTC(c, u & 0xFF);
    }
    else if (u <= 0x7FF)
    {
        PUTC(c, 0xC0 | ((u >> 6) & 0xFF));
        PUTC(c, 0x80 | (u & 0x3F));
    }
    else if (u <= 0xFFFF)
    {
        PUTC(c, 0xE0 | ((u >> 12) & 0xFF));
        PUTC(c, 0x80 | ((u >> 6) & 0x3F));
        PUTC(c, 0x80 | (u & 0x3F));
    }
    else
    {
        DAssert(u <= 0x10FFFF);
        PUTC(c, 0xF0 | ((u >> 18) & 0xFF));
        PUTC(c, 0x80 | ((u >> 12) & 0x3F));
        PUTC(c, 0x80 | ((u >> 6) & 0x3F));
        PUTC(c, 0x80 | (u & 0x3F));
    }
}

#define DJSON_STRING_ERROR(ret) \
    do                          \
    {                           \
        c->top = head;          \
        return ret;             \
    } while (0)

int DJson::Parse_string_raw(DJsonContext* c, char** str, DSizeT* len)
{
    DSizeT head = c->top;
    unsigned u, u2;
    const char* p;
    DEXPECT(c, '\"');
    p = c->json;
    for (;;)
    {
        // 常规段优化: 无转义的普通字符占 JSON 字符串体积的大头, 旧实现逐字符
        // PUTC (每字节一次函数调用+容量判断)。这里先整段扫到下一个需要特殊
        // 处理的位置 ('"' 结束 / '\\' 转义 / 控制符或结尾报错), 批量压栈。
        // 中文正文 (>=0x80) 全在常规段里, 收益最大。
        const char* q = p;
        while ((unsigned char)*q >= 0x20 && *q != '"' && *q != '\\') q++;
        if (q != p)
        {
            PUTS(c, p, (DSizeT)(q - p));
            p = q;
            if (*p == '\0')
            {
                DJSON_STRING_ERROR(DJSON_PARSE_MISS_QUOTATION_MARK);
            }
        }
        if (c->failed) DJSON_STRING_ERROR(DJSON_PARSE_OUT_OF_MEMORY);
        char ch = *p++;
        switch (ch)
        {
            case '\"':
                *len = c->top - head;
                *str = (char*)DJson::Context_pop(c, *len);
                c->json = p;
                return DJSON_PARSE_OK;
            case '\\':
                switch (*p++)
                {
                    case '\"':
                        PUTC(c, '\"');
                        break;
                    case '\\':
                        PUTC(c, '\\');
                        break;
                    case '/':
                        PUTC(c, '/');
                        break;
                    case 'b':
                        PUTC(c, '\b');
                        break;
                    case 'f':
                        PUTC(c, '\f');
                        break;
                    case 'n':
                        PUTC(c, '\n');
                        break;
                    case 'r':
                        PUTC(c, '\r');
                        break;
                    case 't':
                        PUTC(c, '\t');
                        break;
                    case 'u':
                        if (!(p = DJson::Parse_hex4(p, &u))) DJSON_STRING_ERROR(DJSON_PARSE_INVALID_UNICODE_HEX);
                        if (u >= 0xD800 && u <= 0xDBFF)
                        {
                            /* surrogate pair */
                            if (*p++ != '\\') DJSON_STRING_ERROR(DJSON_PARSE_INVALID_UNICODE_SURROGATE);
                            if (*p++ != 'u') DJSON_STRING_ERROR(DJSON_PARSE_INVALID_UNICODE_SURROGATE);
                            if (!(p = DJson::Parse_hex4(p, &u2))) DJSON_STRING_ERROR(DJSON_PARSE_INVALID_UNICODE_HEX);
                            if (u2 < 0xDC00 || u2 > 0xDFFF) DJSON_STRING_ERROR(DJSON_PARSE_INVALID_UNICODE_SURROGATE);
                            u = (((u - 0xD800) << 10) | (u2 - 0xDC00)) + 0x10000;
                        }
                        else if (u >= 0xDC00 && u <= 0xDFFF)
                        {
                            DJSON_STRING_ERROR(DJSON_PARSE_INVALID_UNICODE_SURROGATE);
                        }
                        DJson::Encode_utf8(c, u);
                        break;
                    default:
                        DJSON_STRING_ERROR(DJSON_PARSE_INVALID_STRING_ESCAPE);
                }
                break;
            case '\0':
                DJSON_STRING_ERROR(DJSON_PARSE_MISS_QUOTATION_MARK);
            default:
                // 普通可打印字符已在上面整段 PUTS, 到这里的只剩非法控制符 (<0x20);
                // 0x7F 及以上按字面通过 (与旧行为一致的宽松 UTF-8)。
                DJSON_STRING_ERROR(DJSON_PARSE_INVALID_STRING_CHAR);
        }
    }
}

int DJson::Parse_string(DJsonContext* c, DJsonValue* v)
{
    int ret;
    char* s;
    DSizeT len;
    if ((ret = DJson::Parse_string_raw(c, &s, &len)) == DJSON_PARSE_OK)
    {
        DJson::Set_string(v, s, len);
        if (v->type != DJSON_TYPE_STRING) return DJSON_PARSE_OUT_OF_MEMORY;
    }
    return ret;
}

int DJson::Parse_array(DJsonContext* c, DJsonValue* v)
{
    // 防 stack-overflow DoS：递归深度上限。Parse_array → Parse_value → Parse_array
    // 是无限互递归，没人挡住攻击者构造一万层嵌套 [[[[...]]]] 直接打爆栈。
    if (c->depth >= DJSON_PARSE_MAX_DEPTH) return DJSON_PARSE_INVALID_VALUE;
    c->depth++;

    DSizeT i, size = 0;
    int ret;
    DEXPECT(c, '[');
    DJson::Parse_whitespace(c);
    if (*c->json == ']')
    {
        c->json++;
        v->type = DJSON_TYPE_ARRAY;
        v->u.a.size = 0;
        v->u.a.e = NULL;
        c->depth--;
        return DJSON_PARSE_OK;
    }
    for (;;)
    {
        DJsonValue e;
        DJson::InitValue(&e);
        if ((ret = DJson::Parse_value(c, &e)) != DJSON_PARSE_OK) break;
        void* slot = DJson::Context_push(c, sizeof(DJsonValue));
        if (slot == NULL)
        {
            FreeValue(&e);
            ret = DJSON_PARSE_OUT_OF_MEMORY;
            break;
        }
        DMemCopy(slot, sizeof(DJsonValue), &e, sizeof(DJsonValue));
        size++;
        DJson::Parse_whitespace(c);
        if (*c->json == ',')
        {
            c->json++;
            DJson::Parse_whitespace(c);
        }
        else if (*c->json == ']')
        {
            c->json++;
            v->type = DJSON_TYPE_ARRAY;
            v->u.a.size = size;
            // 整数溢出防御：size * sizeof(DJsonValue) 在 attacker 构造 ~2^28
            // 元素的 array 时（DJsonValue 一般 16-32B）环绕成小数，DALLOC 拿到
            // 小 buffer + DMemCopy 拷大量数据 = 堆溢出。~(DSizeT)0 是 SIZE_MAX
            // 的可移植写法（DTypes.h 没有 D_MAX_SIZE_T 常量）。
            if (size > (~(DSizeT)0) / sizeof(DJsonValue))
            {
                ret = DJSON_PARSE_INVALID_VALUE;
                break;
            }
            DSizeT bytes = size * sizeof(DJsonValue);
            // [SECURITY] DALLOC 可能 NULL (huge arr OOM). 旧码内联赋值
            // `v->u.a.e = DALLOC(size)` 然后 DMemCopy 写 NULL → SIGSEGV.
            v->u.a.e = (DJsonValue*)DALLOC(bytes);
            if (v->u.a.e == NULL)
            {
                ret = DJSON_PARSE_OUT_OF_MEMORY;
                break;
            }
            DMemCopy(v->u.a.e, bytes, DJson::Context_pop(c, bytes), bytes);
            c->depth--;
            return DJSON_PARSE_OK;
        }
        else
        {
            ret = DJSON_PARSE_MISS_COMMA_OR_SQUARE_BRACKET;
            break;
        }
    }
    /* Pop and free values on the stack */
    for (i = 0; i < size; i++)
    {
        DJson::FreeValue((DJsonValue*)DJson::Context_pop(c, sizeof(DJsonValue)));
    }
    v->type = DJSON_TYPE_NULL;
    c->depth--;
    return ret;
}

int DJson::Parse_object(DJsonContext* c, DJsonValue* v)
{
    // 同 Parse_array：递归深度上限。
    if (c->depth >= DJSON_PARSE_MAX_DEPTH) return DJSON_PARSE_INVALID_VALUE;
    c->depth++;

    DSizeT i, size;
    DJsonKValue m;
    int ret;
    DEXPECT(c, '{');
    DJson::Parse_whitespace(c);
    if (*c->json == '}')
    {
        c->json++;
        v->type = DJSON_TYPE_JSON;
        v->u.o.m = 0;
        v->u.o.size = 0;
        c->depth--;
        return DJSON_PARSE_OK;
    }
    m.k = NULL;
    size = 0;
    for (;;)
    {
        char* str;
        DJson::InitValue(&m.v);
        /* parse key */
        if (*c->json != '"')
        {
            ret = DJSON_PARSE_MISS_KEY;
            break;
        }
        if ((ret = DJson::Parse_string_raw(c, &str, &m.klen)) != DJSON_PARSE_OK) break;

        m.k = (char*)DALLOC(m.klen + 1);
        // 旧实现：alloc 失败时 m.k=NULL，但代码继续往下走，把 {NULL key, klen, value}
        // 推到 context stack。后续 Get_object_key 会返回 NULL，调用方解 NULL 段错。
        // 真正的失败路径应该立即把错误码 propagate 上去。同 yyjson / serde_json 在
        // alloc 失败时立即 abort parse 的做法。
        if (m.k == NULL)
        {
            ret = DJSON_PARSE_OUT_OF_MEMORY;
            break;
        }
        DMemCopy(m.k, m.klen, str, m.klen);
        m.k[m.klen] = '\0';
        /* parse ws colon ws */
        DJson::Parse_whitespace(c);
        if (*c->json != ':')
        {
            ret = DJSON_PARSE_MISS_COLON;
            break;
        }
        c->json++;
        DJson::Parse_whitespace(c);
        /* parse value */
        if ((ret = DJson::Parse_value(c, &m.v)) != DJSON_PARSE_OK) break;
        void* slot = DJson::Context_push(c, sizeof(DJsonKValue));
        if (slot == NULL)
        {
            FreeValue(&m.v);
            ret = DJSON_PARSE_OUT_OF_MEMORY;
            break;
        }
        DMemCopy(slot, sizeof(DJsonKValue), &m, sizeof(DJsonKValue));
        size++;
        m.k = NULL; /* ownership is transferred to member on stack */
        /* parse ws [comma | right-curly-brace] ws */
        DJson::Parse_whitespace(c);
        if (*c->json == ',')
        {
            c->json++;
            DJson::Parse_whitespace(c);
        }
        else if (*c->json == '}')
        {
            // 整数溢出防御：sizeof(DJsonKValue) * size，attacker 构造 ~2^28
            // 成员的 object 触发环绕 → 堆溢出。
            if (size > (~(DSizeT)0) / sizeof(DJsonKValue))
            {
                ret = DJSON_PARSE_INVALID_VALUE;
                break;
            }
            DSizeT s = sizeof(DJsonKValue) * size;
            c->json++;
            v->type = DJSON_TYPE_JSON;
            v->u.o.size = size;
            // [SECURITY] 同 Parse_array: DALLOC NULL 内联赋值后 DMemCopy NULL.
            v->u.o.m = (DJsonKValue*)DALLOC(s);
            if (v->u.o.m == NULL)
            {
                v->u.o.size = 0;
                ret = DJSON_PARSE_OUT_OF_MEMORY;
                break;
            }
            DMemCopy(v->u.o.m, s, DJson::Context_pop(c, s), s);
            c->depth--;
            return DJSON_PARSE_OK;
        }
        else
        {
            ret = DJSON_PARSE_MISS_COMMA_OR_CURLY_BRACKET;
            break;
        }
    }
    /* Pop and free members on the stack */
    if (m.k != NULL)
    {
        DFREE(m.k);
        m.k = NULL;
    }
    for (i = 0; i < size; i++)
    {
        DJsonKValue* subm = (DJsonKValue*)DJson::Context_pop(c, sizeof(DJsonKValue));
        DFREE(subm->k);
        DJson::FreeValue(&subm->v);
    }
    v->type = DJSON_TYPE_NULL;
    c->depth--;
    return ret;
}

int DJson::Parse_value(DJsonContext* c, DJsonValue* v)
{
    switch (*c->json)
    {
        case 't':
            return DJson::Parse_true(c, v);
        case 'f':
            return DJson::Parse_false(c, v);
        case 'n':
            return DJson::Parse_null(c, v);
            /*
        case 't':  return lept_parse_literal(c, v, "true", LEPT_TRUE);
        case 'f':  return lept_parse_literal(c, v, "false", LEPT_FALSE);
        case 'n':  return lept_parse_literal(c, v, "null", LEPT_NULL);
        */
        default:
            return DJson::Parse_number(c, v);
        case '"':
            return DJson::Parse_string(c, v);
        case '[':
            return DJson::Parse_array(c, v);
        case '{':
            return DJson::Parse_object(c, v);
        case '\0':
            return DJSON_PARSE_EXPECT_VALUE;
    }
}


void DJson::Stringify_string(DJsonContext* c, const char* s, DSizeT len)
{
    static const char hex_digits[] = { '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F' };
    DSizeT i, size;
    char *head, *p;
    DAssert(s != NULL);
    if (len > ((~(DSizeT)0) - 2) / 6)
    {
        c->failed = true;
        return;
    }
    p = head = (char*)DJson::Context_push(c, size = len * 6 + 2); /* "\u00xx..." */
    // PR-G：Context_push 在 realloc OOM 下合法返回 NULL（line 600 已经显式检
    // NULL 不 abort）；旧实现立即 *p++ = '"' 段错。同函数 number 分支（line
    // 512）已经检了 NULL 跳过，这里 string 分支漏一处。OOM 攻击者构造大
    // string 即可触发。
    if (head == NULL) return;
    *p++ = '"';
    for (i = 0; i < len; i++)
    {
        unsigned char ch = (unsigned char)s[i];
        switch (ch)
        {
            case '\"':
                *p++ = '\\';
                *p++ = '\"';
                break;
            case '\\':
                *p++ = '\\';
                *p++ = '\\';
                break;
            case '\b':
                *p++ = '\\';
                *p++ = 'b';
                break;
            case '\f':
                *p++ = '\\';
                *p++ = 'f';
                break;
            case '\n':
                *p++ = '\\';
                *p++ = 'n';
                break;
            case '\r':
                *p++ = '\\';
                *p++ = 'r';
                break;
            case '\t':
                *p++ = '\\';
                *p++ = 't';
                break;
            default:
                if (ch < 0x20)
                {
                    *p++ = '\\';
                    *p++ = 'u';
                    *p++ = '0';
                    *p++ = '0';
                    *p++ = hex_digits[ch >> 4];
                    *p++ = hex_digits[ch & 15];
                }
                else
                    *p++ = s[i];
        }
    }
    *p++ = '"';
    c->top -= size - (p - head);
}

void DJson::Stringify_value(DJsonContext* c, const DJsonValue* v)
{
    DSizeT i;
    switch (v->type)
    {
        case DJSON_TYPE_NULL:
            PUTS(c, "null", 4);
            break;
        case DJSON_TYPE_FALSE:
            PUTS(c, "false", 5);
            break;
        case DJSON_TYPE_TRUE:
            PUTS(c, "true", 4);
            break;
        case DJSON_TYPE_NUMBER:
        case DJSON_TYPE_DOUBLE:
        {
            if (!DMath::isfinite(v->u.n))
            {
                PUTS(c, "null", 4);
                break;
            }
            // shortest representation（Ryu / Grisu）— "%.17g" 旧版 0.1 会输出 19 字节
            // ε 尾巴 "0.10000000000000001"，shortest 输出 "0.1"。yyjson / RapidJSON ≥
            // 1.1 / serde_json / Go encoding/json 标配。Dream 直接复用 DNumConv::
            // DoubletoString（google/double-conversion 的 EcmaScriptConverter::
            // ToShortest）。PR-D 临时绕了 DoubletoString 长度报告 bug 用 strlen，
            // PR-E 把根 bug 修了（DStringABuilder::size 返回 capacity 而非 position
            // 写入长度），现在直接信赖 GetDataLength()。
            DStringA s = DNumConv::DoubletoString(v->u.n);
            DInt32 len = s.GetDataLength();
            if (len <= 0)
            {
                c->failed = true;
                return;
            }
            DChar* buf = (char*)DJson::Context_push(c, (DSizeT)len);
            if (buf != NULL && len > 0) DMemCopy(buf, len, s.GetStr(), len);
            break;
        }
        case DJSON_TYPE_STRING:
            DJson::Stringify_string(c, v->u.s.s, v->u.s.len);
            break;
        case DJSON_TYPE_ARRAY:
            if (c->depth >= DJSON_PARSE_MAX_DEPTH)
            {
                c->failed = true;
                return;
            }
            c->depth++;
            PUTC(c, '[');
            for (i = 0; i < v->u.a.size; i++)
            {
                if (i > 0) PUTC(c, ',');
                DJson::Stringify_value(c, &v->u.a.e[i]);
            }
            PUTC(c, ']');
            c->depth--;
            break;
        case DJSON_TYPE_JSON:
            if (c->depth >= DJSON_PARSE_MAX_DEPTH)
            {
                c->failed = true;
                return;
            }
            c->depth++;
            PUTC(c, '{');
            for (i = 0; i < v->u.o.size; i++)
            {
                if (i > 0) PUTC(c, ',');
                DJson::Stringify_string(c, v->u.o.m[i].k, v->u.o.m[i].klen);
                PUTC(c, ':');
                DJson::Stringify_value(c, &v->u.o.m[i].v);
            }
            PUTC(c, '}');
            c->depth--;
            break;
        default:
            DAssert(0 && "invalid type");
    }
}

char* DJson::Stringify(const DJsonValue* v, DSizeT* length)
{
    if (v == NULL)
    {
        if (length) *length = 0;
        return NULL;
    }
    DJsonContext c;
    c.stack = (char*)DALLOC(c.size = DJSON_PARSE_STRINGIFY_INIT_SIZE);
    c.top = 0;
    c.depth = 0;
    if (c.stack == NULL) { if (length) *length = 0; return NULL; }
    DJson::Stringify_value(&c, v);
    DSizeT written = c.top;
    PUTC(&c, '\0');
    if (c.failed)
    {
        DFREE(c.stack);
        if (length) *length = 0;
        return NULL;
    }
    if (length) *length = written;
    return c.stack;
}

// ---- PrettyStringify ----
DVoid DJson::Pretty_writeIndent(DJsonContext* c, DInt32 spaces)
{
    if (spaces <= 0) return;
    DChar* buf = (DChar*)DJson::Context_push(c, (DSizeT)spaces);
    if (buf)
        for (DInt32 i = 0; i < spaces; i++)
            buf[i] = ' ';
}

DVoid DJson::Pretty_value(DJsonContext* c, const DJsonValue* v, DInt32 indent, DInt32 indentStep)
{
    DSizeT i;
    switch (v->type)
    {
        case DJSON_TYPE_NULL:
            PUTS(c, "null", 4);
            break;
        case DJSON_TYPE_FALSE:
            PUTS(c, "false", 5);
            break;
        case DJSON_TYPE_TRUE:
            PUTS(c, "true", 4);
            break;
        case DJSON_TYPE_NUMBER:
        case DJSON_TYPE_DOUBLE:
        {
            if (!DMath::isfinite(v->u.n))
            {
                PUTS(c, "null", 4);
                break;
            }
            DStringA s = DNumConv::DoubletoString(v->u.n);
            DInt32 len = s.GetDataLength();
            if (len <= 0)
            {
                c->failed = true;
                return;
            }
            DChar* buf = (char*)DJson::Context_push(c, (DSizeT)len);
            if (buf != NULL && len > 0) DMemCopy(buf, len, s.GetStr(), len);
            break;
        }
        case DJSON_TYPE_STRING:
            DJson::Stringify_string(c, v->u.s.s, v->u.s.len);
            break;
        case DJSON_TYPE_ARRAY:
            if (v->u.a.size == 0)
            {
                PUTS(c, "[]", 2);
            }
            else
            {
                if (c->depth >= DJSON_PARSE_MAX_DEPTH)
                {
                    c->failed = true;
                    return;
                }
                c->depth++;
                PUTC(c, '[');
                PUTC(c, '\n');
                for (i = 0; i < v->u.a.size; i++)
                {
                    Pretty_writeIndent(c, indent + indentStep);
                    Pretty_value(c, &v->u.a.e[i], indent + indentStep, indentStep);
                    if (i + 1 < v->u.a.size) PUTC(c, ',');
                    PUTC(c, '\n');
                }
                Pretty_writeIndent(c, indent);
                PUTC(c, ']');
                c->depth--;
            }
            break;
        case DJSON_TYPE_JSON:
            if (v->u.o.size == 0)
            {
                PUTS(c, "{}", 2);
            }
            else
            {
                if (c->depth >= DJSON_PARSE_MAX_DEPTH)
                {
                    c->failed = true;
                    return;
                }
                c->depth++;
                PUTC(c, '{');
                PUTC(c, '\n');
                for (i = 0; i < v->u.o.size; i++)
                {
                    Pretty_writeIndent(c, indent + indentStep);
                    DJson::Stringify_string(c, v->u.o.m[i].k, v->u.o.m[i].klen);
                    PUTC(c, ':');
                    PUTC(c, ' ');
                    Pretty_value(c, &v->u.o.m[i].v, indent + indentStep, indentStep);
                    if (i + 1 < v->u.o.size) PUTC(c, ',');
                    PUTC(c, '\n');
                }
                Pretty_writeIndent(c, indent);
                PUTC(c, '}');
                c->depth--;
            }
            break;
        default:
            DAssert(0 && "invalid type");
    }
}

char* DJson::PrettyStringify(const DJsonValue* v, DInt32 indent, DSizeT* length)
{
    if (v == NULL)
    {
        if (length) *length = 0;
        return NULL;
    }
    if (indent <= 0) return Stringify(v, length);
    if (indent > 64) indent = 64;

    DJsonContext c;
    c.stack = (char*)DALLOC(c.size = DJSON_PARSE_STRINGIFY_INIT_SIZE);
    c.top = 0;
    c.depth = 0;
    if (c.stack == NULL) { if (length) *length = 0; return NULL; }
    Pretty_value(&c, v, 0, indent);
    DSizeT written = c.top;
    PUTC(&c, '\0');
    if (c.failed)
    {
        DFREE(c.stack);
        if (length) *length = 0;
        return NULL;
    }
    if (length) *length = written;
    return c.stack;
}


void DJson::FreeValue(DJsonValue* v)
{
    DSizeT i;
    if (v == NULL) return;
    switch (v->type)
    {
        case DJSON_TYPE_STRING:
            if (v->u.s.s) DFREE(v->u.s.s);
            break;
        case DJSON_TYPE_ARRAY:
            if (v->u.a.e)
            {
                for (i = 0; i < v->u.a.size; i++)
                    DJson::FreeValue(&v->u.a.e[i]);
                DFREE(v->u.a.e);
            }
            break;
        case DJSON_TYPE_JSON:
            if (v->u.o.m)
            {
                for (i = 0; i < v->u.o.size; i++)
                {
                    if (v->u.o.m[i].k) DFREE(v->u.o.m[i].k);
                    DJson::FreeValue(&v->u.o.m[i].v);
                }
                DFREE(v->u.o.m);
            }
            break;
        default:
            break;
    }
    v->type = DJSON_TYPE_NULL;
}

void* DJson::Context_push(DJsonContext* c, DSizeT size)
{
    if (c->failed) return NULL;
    if (size > (~(DSizeT)0) - c->top)
    {
        c->failed = true;
        return NULL;
    }
    DSizeT needed = c->top + size;
    if (needed > c->size)
    {
        DSizeT newSize = c->size == 0 ? DJSON_PARSE_STACK_INIT_SIZE : c->size;
        while (newSize < needed)
        {
            DSizeT growth = newSize >> 1;
            if (growth == 0 || growth > (~(DSizeT)0) - newSize)
            {
                newSize = needed;
                break;
            }
            newSize += growth;
        }
        char* p = (char*)DREALLOC(c->stack, newSize);
        if (p == NULL)
        {
            c->failed = true;
            return NULL;
        }
        c->stack = p;
        c->size = newSize;
    }
    void* ret = c->stack ? c->stack + c->top : NULL;
    c->top = needed;
    return ret;
}

void* DJson::Context_pop(DJsonContext* c, DSizeT size)
{
    DAssert(c->top >= size);
    c->top -= size;
    return c->stack ? c->stack + c->top : NULL;
}

DJsonDataType DJson::Get_type(const DJsonValue* v)
{
    if (v == NULL) return DJSON_TYPE_NULL;
    return v->type;
}

int DJson::Get_boolean(const DJsonValue* v)
{
    if (v == NULL || (v->type != DJSON_TYPE_TRUE && v->type != DJSON_TYPE_FALSE)) return 0;
    return v->type == DJSON_TYPE_TRUE ? 1 : 0;
}

void DJson::Set_boolean(DJsonValue* v, int b)
{
    if (v == NULL) return;
    DJson::FreeValue(v);
    v->type = b ? DJSON_TYPE_TRUE : DJSON_TYPE_FALSE;
}

DDouble DJson::Get_number(const DJsonValue* v)
{
    if (v == NULL || (v->type != DJSON_TYPE_NUMBER && v->type != DJSON_TYPE_DOUBLE)) return 0.0;
    return v->u.n;
}

void DJson::Set_number(DJsonValue* v, double n)
{
    if (v == NULL) return;
    DJson::FreeValue(v);
    v->u.n = n;
    v->type = DJSON_TYPE_NUMBER;
}

const char* DJson::Get_string(const DJsonValue* v)
{
    if (v == NULL || v->type != DJSON_TYPE_STRING) return "";
    return v->u.s.s ? v->u.s.s : "";
}

DSizeT DJson::Get_string_length(const DJsonValue* v)
{
    if (v == NULL || v->type != DJSON_TYPE_STRING) return 0;
    return v->u.s.len;
}

void DJson::Set_string(DJsonValue* v, const char* s, DSizeT len)
{
    if (v == NULL || (s == NULL && len != 0)) return;
    if (s == NULL) s = "";
    if (len >= 0x7FFFFFFFU)
    {
        DJson::FreeValue(v);
        v->u.s.s = NULL;
        v->u.s.len = 0;
        return;
    }
    char* newBuf = (char*)DALLOC((DUInt32)(len + 1));
    if (newBuf == NULL)
    {
        DJson::FreeValue(v);
        v->u.s.s = NULL;
        v->u.s.len = 0;
        return;
    }
    if (len > 0)
    {
        DMemCopy(newBuf, len, s, len);
    }
    newBuf[len] = '\0';
    DJson::FreeValue(v);
    v->u.s.s = newBuf;
    v->u.s.len = len;
    v->type = DJSON_TYPE_STRING;
}

DSizeT DJson::Get_array_size(const DJsonValue* v)
{
    if (v == NULL || v->type != DJSON_TYPE_ARRAY) return 0;
    return v->u.a.size;
}

DJsonValue* DJson::Get_array_element(const DJsonValue* v, DSizeT index)
{
    if (v == NULL || v->type != DJSON_TYPE_ARRAY) return NULL;
    if (v->u.a.e == NULL || index >= v->u.a.size) return NULL;
    return &v->u.a.e[index];
}

DSizeT DJson::Get_object_size(const DJsonValue* v)
{
    if (v == NULL || v->type != DJSON_TYPE_JSON) return 0;
    return v->u.o.size;
}

const char* DJson::Get_object_key(const DJsonValue* v, DSizeT index)
{
    if (v == NULL || v->type != DJSON_TYPE_JSON) return NULL;
    if (v->u.o.m == NULL || index >= v->u.o.size) return NULL;
    return v->u.o.m[index].k;
}

DSizeT DJson::Get_object_key_length(const DJsonValue* v, DSizeT index)
{
    if (v == NULL || v->type != DJSON_TYPE_JSON) return 0;
    if (v->u.o.m == NULL || index >= v->u.o.size) return 0;
    return v->u.o.m[index].klen;
}

DJsonValue* DJson::Get_object_value(const DJsonValue* v, DSizeT index)
{
    if (v == NULL || v->type != DJSON_TYPE_JSON) return NULL;
    if (v->u.o.m == NULL || index >= v->u.o.size) return NULL;
    return &v->u.o.m[index].v;
}

DJsonValue* DJson::Find_object_value(const DJsonValue* v, DCStr strKey)
{
    // 同族的 Get_array_size / Get_object_size 都先验类型, 这里原来没验:
    // 传进来一个数字或字符串时 u.o.size 读到的是联合体里别的字段, 会拿一个
    // 垃圾长度去遍历成员。**外来 JSON 里字段类型不对是常态**(被劫持的门户、
    // 出错的代理), 不该是一次崩溃。找不到就返回 NULL —— 调用方本来就要处理
    // 这个返回值。
    if (v == NULL || v->type != DJSON_TYPE_JSON || strKey == NULL || v->u.o.m == NULL)
    {
        return NULL;
    }
    DSizeT keyLen = (DSizeT)DStdLib::strlen(strKey);
    DSizeT uCount = v->u.o.size;
    for (DSizeT i = 0; i < uCount; i++)
    {
        DCStr key = v->u.o.m[i].k;
        if (key != NULL && v->u.o.m[i].klen == keyLen && DStdLib::memcmp(key, strKey, keyLen) == 0)
        {
            return &v->u.o.m[i].v;
        }
    }
    return NULL;
}
