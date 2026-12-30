//
//  HAJson.h — Lightweight JSON helper utilities (Dream::SDK)
//
//  出 JSON 靠手拼 (给页面的结构固定, DOM 式 builder 不划算), **但拼之前一律过 Esc**; 入参解析走
//  框架的 DJson (Data/Serialize) —— 页面传的是扁平小对象, 但用一个真正的解析器, 少一种失败方式
//  (之前 CCJson 用 strstr 刮字段: 嵌套里同名 key 会被先撞上, "key" 出现在字符串值里也会撞)。
//
//  四个 App 的 XXJson 类保留原名与原签名 (调用点上百处), 实现全部转发到这里。
//
#pragma once
#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"

class DAPI HAJson
{
public:
    // ---- 拼 ----
    static DStringA Esc(DCStr s);               // 字符串值转义: " \ \n \r \t, 其它控制字符 → \u00XX; 不含引号
    static DStringA Esc(const DStringA& s) { return Esc(s.GetStr()); }
    static DStringA Num(DInt32 v);
    static DStringA Num(DInt64 v);
    static DStringA Num(DUInt64 v);
    static DStringA Real(DFloat v);             // 三位小数 ("%.3f")
    static DStringA Bool(DBool v) { return DStringA(v ? "true" : "false"); }

    // ---- 取 (只看顶层字段; 缺字段 / 类型不对 / 不是 JSON 对象 → 默认值) ----
    static DStringA Str(DCStr json, DCStr key);                        // 字符串字段, 缺 → ""
    static DInt64   Int(DCStr json, DCStr key, DInt64 def);            // 数字字段截整
    static DDouble  Flt(DCStr json, DCStr key, DDouble def);           // 数字字段
    static DBool    Flag(DCStr json, DCStr key, DBool def);            // true / false 字段
};
