//
//  DJson.h
//
//  Created by BTCWit Contributors on 21/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//
//	Json in UTF-8

#pragma once

#include "DConfig.h"
#include "DTypes.h"

typedef enum tagDJsonDataType
{
    DJSON_TYPE_UNKNOWN = 0,
    DJSON_TYPE_NUMBER = 1,
    DJSON_TYPE_DOUBLE = 2,
    DJSON_TYPE_STRING = 3,
    DJSON_TYPE_TRUE = 4,
    DJSON_TYPE_FALSE = 5,
    DJSON_TYPE_NULL = 6,
    DJSON_TYPE_ARRAY = 7,
    DJSON_TYPE_JSON = 8,
} DJsonDataType;

typedef enum tagDJsonParseError
{
    DJSON_PARSE_OK = 0,
    DJSON_PARSE_EXPECT_VALUE,
    DJSON_PARSE_INVALID_VALUE,
    DJSON_PARSE_ROOT_NOT_SINGULAR,
    DJSON_PARSE_NUMBER_TOO_BIG,
    DJSON_PARSE_MISS_QUOTATION_MARK,
    DJSON_PARSE_INVALID_STRING_ESCAPE,
    DJSON_PARSE_INVALID_STRING_CHAR,
    DJSON_PARSE_INVALID_UNICODE_HEX,
    DJSON_PARSE_INVALID_UNICODE_SURROGATE,
    DJSON_PARSE_MISS_COMMA_OR_SQUARE_BRACKET,
    DJSON_PARSE_MISS_KEY,
    DJSON_PARSE_MISS_COLON,
    DJSON_PARSE_MISS_COMMA_OR_CURLY_BRACKET,
    DJSON_PARSE_OUT_OF_MEMORY
} DJsonParseError;

typedef struct tagDJsonContext
{
    const DChar* json;
    DChar* stack;
    DSizeT size, top;
    DBool failed = false;  // 栈分配失败后停止写入，仍允许弹栈清理。
    DInt32 depth;  // 当前递归深度（Parse_array / Parse_object 累计），防 stack-overflow
} DJsonContext;

typedef struct tagDJsonKValue DJsonKValue;

typedef struct tagDJsonValue
{
    union
    {
        struct
        {
            DJsonKValue* m;
            DSizeT size;
        } o;  // object: members, member count
        struct
        {
            struct tagDJsonValue* e;
            DSizeT size;
        } a;  // array:  elements, element count
        struct
        {
            DChar* s;
            DSizeT len;
        } s;        // string: null-terminated string, string length
        DDouble n;  // double
        DInt64 i;   // int64
    } u;
    DJsonDataType type;
} DJsonValue;

struct tagDJsonKValue
{
    DChar* k;
    DSizeT klen;  /* member key string, key string length */
    DJsonValue v; /* member value */
};

class DAPI DJson
{
public:
    static DInt32 Parse(DJsonValue* v, DCStr json);

protected:
    static DVoid Parse_whitespace(DJsonContext* c);
    static DInt32 Parse_true(DJsonContext* c, DJsonValue* v);
    static DInt32 Parse_false(DJsonContext* c, DJsonValue* v);
    static DInt32 Parse_null(DJsonContext* c, DJsonValue* v);
    static DInt32 Parse_literal(DJsonContext* c, DJsonValue* v, const char* literal, DJsonDataType type);
    static DInt32 Parse_number(DJsonContext* c, DJsonValue* v);

    static DCStr Parse_hex4(DCStr p, DUInt32* u);
    static DVoid Encode_utf8(DJsonContext* c, DUInt32 u);
    static DInt32 Parse_string_raw(DJsonContext* c, char** str, DSizeT* len);
    static DInt32 Parse_string(DJsonContext* c, DJsonValue* v);

    static DInt32 Parse_array(DJsonContext* c, DJsonValue* v);
    static DInt32 Parse_object(DJsonContext* c, DJsonValue* v);
    static DInt32 Parse_value(DJsonContext* c, DJsonValue* v);

public:
    static DJsonDataType Get_type(const DJsonValue* v);
    static inline void Set_null(DJsonValue* v)
    {
        DJson::FreeValue(v);
    }

    static DDouble Get_number(const DJsonValue* v);
    static DVoid Set_number(DJsonValue* v, double n);

    static DInt32 Get_boolean(const DJsonValue* v);
    static DVoid Set_boolean(DJsonValue* v, int b);

    static DCStr Get_string(const DJsonValue* v);
    static DSizeT Get_string_length(const DJsonValue* v);
    static DVoid Set_string(DJsonValue* v, DCStr s, DSizeT len);

    static DSizeT Get_array_size(const DJsonValue* v);
    static DJsonValue* Get_array_element(const DJsonValue* v, DSizeT index);

    static DSizeT Get_object_size(const DJsonValue* v);
    static DCStr Get_object_key(const DJsonValue* v, DSizeT index);
    static DSizeT Get_object_key_length(const DJsonValue* v, DSizeT index);
    static DJsonValue* Get_object_value(const DJsonValue* v, DSizeT index);

    static DJsonValue* Find_object_value(const DJsonValue* v, DCStr strKey);

    static inline DVoid InitValue(DJsonValue* v)
    {
        (v)->type = DJSON_TYPE_NULL;
    }
    static DVoid FreeValue(DJsonValue* v);

public:
    static DVoid* Context_push(DJsonContext* c, DSizeT size);
    static DVoid* Context_pop(DJsonContext* c, DSizeT size);

public:
    static DChar* Stringify(const DJsonValue* v, DSizeT* length);

    // PrettyStringify: 缩进 + 换行 序列化, 便于人类阅读 / diff / config 文件输出.
    //   indent: 每层缩进的空格数 (典型 2 或 4). 0 等价 Stringify (compact).
    //   返回 caller-owned char*, 用 DFREE 释放.
    //   length: 写出字节数 (不含 NUL terminator).
    //
    // 输出风格 (indent=2):
    //   {
    //     "key": [
    //       1,
    //       2
    //     ],
    //     "obj": {
    //       "x": null
    //     }
    //   }
    static DChar* PrettyStringify(const DJsonValue* v, DInt32 indent, DSizeT* length);

protected:
    static DVoid Stringify_string(DJsonContext* c, DCStr s, DSizeT len);
    static DVoid Stringify_value(DJsonContext* c, const DJsonValue* v);

    // 内部递归: indent 当前缩进字符数 (= depth * indentStep).
    static DVoid Pretty_value(DJsonContext* c, const DJsonValue* v, DInt32 indent, DInt32 indentStep);
    static DVoid Pretty_writeIndent(DJsonContext* c, DInt32 spaces);

private:
    D_DISALLOW_ALL_DEFAULT(DJson);
};
