//
//  DUrlUtil.h — URL 编解码 + query string 拆 (RFC 3986).
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"


// ----------------------------------------------------------------------------
// DUrlUtil — 静态工具类, 字符级 URL encode/decode.
//
// RFC 3986 §2.3 unreserved 字符 = ALPHA / DIGIT / "-" / "." / "_" / "~"
// 其它字符 → %HH (2-digit hex).
//
// 例:
//   DUrlUtil::Encode("hello world!")  → "hello%20world%21"
//   DUrlUtil::Decode("hello%20world") → "hello world"
//
// 不做字符集转换 — 输入是字节流, 多字节字符 (UTF-8) 已是字节序列, 直接
// % 编码每字节即可. 调用方负责 UTF-8 → 字节 → encode 的链.
// ----------------------------------------------------------------------------
class DAPI DUrlUtil
{
public:
    // 编码: 不在 unreserved 集合的字节 → %HH. plusForSpace=true 时空格 →
    // "+" (application/x-www-form-urlencoded 风格), false → "%20" (RFC 3986).
    static DStringA Encode(const char* s, DBool plusForSpace = false);
    static DStringA Encode(const char* s, DInt32 len, DBool plusForSpace = false);

    // 解码: %HH → 字节; "+" → 空格 (兼容 form-urlencoded; RFC 3986 严格
    // 不要求, 但浏览器都这么发). 非 hex %XY 保留原文 (容错).
    static DStringA Decode(const char* s);
    static DStringA Decode(const char* s, DInt32 len);

    // 拆 "k1=v1&k2=v2&..." 形态串, 每个 k / v 走 Decode (plus=space). 用于
    // application/x-www-form-urlencoded body 或 URL query string. caller
    // 提供 outKeys / outVals 平行数组 (容量 maxPairs); 多出去的对丢弃.
    // 返实际解析出的 pair 数.
    //
    // 容错: 空 value (e.g. "k=") → ""; 没 "=" 的段 (e.g. "k1&k2=v") → k 不
    // 空 v "". s 不必 NUL 结尾 (用 sLen). sLen<0 时 strlen 取.
    static DInt32 ParseFormPairs(const char* s, DInt32 sLen, DStringA* outKeys, DStringA* outVals, DInt32 maxPairs);

    // ---- RFC 3986 的结构化操作 (internal issue tracker) ----
    //
    // 以前跟随重定向只认两种 Location: 绝对的 "http://..." 和根相对的 "/path"。
    // 服务端回 "../other" / "//cdn/x" / "?page=2" / "x.html" 都会拼错 —— 而这些都是合法的。

    // URL 拆成五段 (RFC 3986 §3)。缺的那段是空串; hasAuthority 用来区分
    // "没有 authority" 与 "authority 是空串" (前者如 mailto:x, 后者如 file:///x)。
    struct Parts
    {
        DStringA scheme;     // 不含 ':'
        DStringA authority;  // 不含 "//", 形如 "user@host:8080"
        DStringA path;
        DStringA query;     // 不含 '?'
        DStringA fragment;  // 不含 '#'
        DBool hasAuthority;
        DBool hasQuery;  // 区分 "没有 query" 与 "?" 后面是空
        DBool hasFragment;
        Parts() : hasAuthority(false), hasQuery(false), hasFragment(false) {}
    };
    // 纯语法拆分 (§3.1-§3.5 的正则), 不做任何校验 —— 任何字符串都能拆。
    static DBool Split(const char* url, Parts* out);
    // 把五段拼回去 (§5.3)。
    static DStringA Join(const Parts& p);

    // 去掉 "." 与 ".." 段 (§5.2.4)。**不是简单的字符串替换** —— "/a/b/../../../c"
    // 要得到 "/c" 而不是 "/../c", 越过根的 ".." 直接丢掉。
    static DStringA RemoveDotSegments(const char* path);

    // 相对引用解析 (§5.2.2): base 是绝对 URL, ref 可以是绝对 / 网络相对 ("//h/p") /
    // 绝对路径 ("/p") / 相对路径 ("p", "../p") / 只有 query ("?q") / 只有 fragment ("#f")。
    // RFC 3986 §5.4 给了一整套例子, 测试就是照抄那份表。
    static DStringA ResolveRelative(const char* base, const char* ref);

    // 规范化 (§6.2.2): scheme / host 转小写, 去掉默认端口 (http 80 / https 443 / ws 80 / wss 443),
    // 百分号转义里的十六进制转大写、unreserved 字符解回原样, 去掉点段, 有 authority 时空路径补 "/"。
    // **不做** §6.2.3 以外的猜测 (比如补 index.html), 那会改变语义。
    static DStringA Normalize(const char* url);

    // 改某一段 (C13 的"改某一部分")。which 是 kScheme/kAuthority/kPath/kQuery/kFragment。
    // value 传 NULL = 删掉那一段 (query / fragment 才有意义)。其余段原样保留。
    enum Component
    {
        kScheme = 0,
        kAuthority,
        kPath,
        kQuery,
        kFragment
    };
    static DStringA SetComponent(const char* url, Component which, const char* value);
};
