//
//  DUnicodeNorm.h
//
//  Unicode 归一化 —— NFC / NFD / NFKC / NFKD (UAX #15, Unicode 16.0.0)。
//
//  BTCWit Contributors
//
//  ---------------------------------------------------------------------------
//  为什么需要它
//
//  同一个"字"在 Unicode 里常有多种合法写法: "é" 可以是单个 U+00E9, 也可以是
//  "e" + U+0301 (组合尖音符)。字节不同, 但语义相同。不归一化就会出现:
//    - 两个"看起来一样"的字符串比较不相等 (登录名 / 文件名 / 缓存 key);
//    - IDN 域名按不同写法解析到不同结果 (RFC 5891 要求 NFC);
//    - 签名/摘要在不同来源的同一文本上算出不同值;
//    - BIP-39 多语种助记词与口令要求 UTF-8 NFKD;
//    - 标识符防同形异义字欺骗 (UAX #31 / RFC 8264 PRECIS) 依赖 NFKC。
//
//  ---------------------------------------------------------------------------
//  规范归一化 (NFC / NFD) vs 兼容归一化 (NFKC / NFKD)
//
//  - NFC / NFD: 无损规范等价 ("é" <-> "e\u0301"), 保持原始字符区分 ("①" 不变 "1")。
//  - NFKC / NFKD: 兼容等价有损折叠 ("①" -> "1", "ﬁ" -> "fi", 全角 "Ａ" -> "A",
//    "ｶﾞ" -> NFKD "カ\u3099" / NFKC "ガ", U+FDFA ﷺ -> 18 码点阿拉伯短语)。
//
//  表由 Scripts/gen_unicode_norm.py 从本机 Python unicodedata (16.0.0) 生成。
//  Hangul 音节 (U+AC00..U+D7A3) 走 UAX #15 §3.12 算法, 不占表。
//
//  ---------------------------------------------------------------------------
//  接口契约
//
//  1) 码点数组接口:
//     - 严格拒绝非法 Unicode 标量值 (UTF-16 代理项 0xD800..0xDFFF 及 > 0x10FFFF):
//       ToNF* 返 -1, IsNF* 返 false。合法 U+0000 正常支持。
//     - outCap 按**最终结果码点数**判断; 容量不足或输入非法返 -1, **绝不截断、且不脏写 out**。
//     - 支持 in == out 原地归一化及任意重叠区间 (内部经栈/堆临时缓冲安全拷回)。
//  2) UTF-8 便利包装:
//     - 输入不是良构 UTF-8 时返 false 且不动 out。
//     - 纯 ASCII 输入走 SIMD/SWAR O(1) 直通快路径; 已归一化 DStringA 走 COW 零分配共享。
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"

class DAPI DUnicodeNorm
{
public:
    // ---- 码点数组: 规范归一化 (NFD / NFC) ----

    // NFD: 规范分解 + 规范排序 (O(N) 计数排序, 免疫组合记号 Zalgo DoS)。
    // 返回写入的码点数; 容量不足或含非法标量返 -1 (不截断、不动 out)。支持 in == out 原地调用。
    static DInt32 ToNFD(const DUInt32* in, DInt32 inLen, DUInt32* out, DInt32 outCap);

    // NFC: 规范分解 + 规范排序 + 规范组合。outCap 按 **NFC 最终结果长度** 校验。
    // 容量不足、含非法标量或超长返 -1 (不截断、不动 out)。支持 in == out 原地调用。
    static DInt32 ToNFC(const DUInt32* in, DInt32 inLen, DUInt32* out, DInt32 outCap);

    // ---- 码点数组: 兼容归一化 (NFKD / NFKC) ----

    // NFKD: 兼容+规范完全分解 (含最长 18 码点展开) + 规范排序。
    // 返回写入的码点数; 容量不足或含非法标量返 -1 (不截断、不动 out)。支持 in == out 原地调用。
    static DInt32 ToNFKD(const DUInt32* in, DInt32 inLen, DUInt32* out, DInt32 outCap);

    // NFKC: 先 NFKD 再规范组合。outCap 按 **NFKC 最终结果长度** 校验。
    // 容量不足、含非法标量或超长返 -1 (不截断、不动 out)。支持 in == out 原地调用。
    static DInt32 ToNFKC(const DUInt32* in, DInt32 inLen, DUInt32* out, DInt32 outCap);

    // ---- 码点数组: 态判别 (Quick Check + 精确回退) ----

    static DBool IsNFC(const DUInt32* in, DInt32 inLen);
    static DBool IsNFD(const DUInt32* in, DInt32 inLen);
    static DBool IsNFKC(const DUInt32* in, DInt32 inLen);
    static DBool IsNFKD(const DUInt32* in, DInt32 inLen);

    // ---- UTF-8 归一化包装 (C 串 / 显式字节长 / DStringA / DStringRefA) ----
    //
    // 非良构 UTF-8 或 OOM 时返 false 且保持 out 原值不变。显式长度 / DStringA / DStringRefA
    // 重载完整支持内嵌 U+0000 而不提前截断。
    static DBool ToNFCUtf8(const char* in, DStringA& out);
    static DBool ToNFCUtf8(const char* in, DInt32 inBytes, DStringA& out);
    static DBool ToNFCUtf8(const DStringA& in, DStringA& out);
    static DBool ToNFCUtf8(DStringRefA in, DStringA& out);

    static DBool ToNFDUtf8(const char* in, DStringA& out);
    static DBool ToNFDUtf8(const char* in, DInt32 inBytes, DStringA& out);
    static DBool ToNFDUtf8(const DStringA& in, DStringA& out);
    static DBool ToNFDUtf8(DStringRefA in, DStringA& out);

    static DBool ToNFKCUtf8(const char* in, DStringA& out);
    static DBool ToNFKCUtf8(const char* in, DInt32 inBytes, DStringA& out);
    static DBool ToNFKCUtf8(const DStringA& in, DStringA& out);
    static DBool ToNFKCUtf8(DStringRefA in, DStringA& out);

    static DBool ToNFKDUtf8(const char* in, DStringA& out);
    static DBool ToNFKDUtf8(const char* in, DInt32 inBytes, DStringA& out);
    static DBool ToNFKDUtf8(const DStringA& in, DStringA& out);
    static DBool ToNFKDUtf8(DStringRefA in, DStringA& out);

    // ---- UTF-8 只读态判别 (零输出分配; 非法 UTF-8 返 false) ----

    static DBool IsNFCUtf8(const char* in);
    static DBool IsNFCUtf8(const DStringA& in);
    static DBool IsNFCUtf8(DStringRefA in);

    static DBool IsNFDUtf8(const char* in);
    static DBool IsNFDUtf8(const DStringA& in);
    static DBool IsNFDUtf8(DStringRefA in);

    static DBool IsNFKCUtf8(const char* in);
    static DBool IsNFKCUtf8(const DStringA& in);
    static DBool IsNFKCUtf8(DStringRefA in);

    static DBool IsNFKDUtf8(const char* in);
    static DBool IsNFKDUtf8(const DStringA& in);
    static DBool IsNFKDUtf8(DStringRefA in);

    // ---- 单点属性查询 ----

    // 规范组合类 (Canonical Combining Class, 0..254)。起始符及非法标量返 0。
    static DInt32 CombiningClass(DUInt32 cp);
};
