//
//  DIDN.h — 国际化域名 (IDNA) + Punycode (RFC 3492)。对标 curl urlapi 的 IDN 处理。
//
//  Dream 的 DURL 只做 ASCII URL; 真实国际化域名 (münchen.de / 中文.cn) 需 Punycode
//  编码成 "xn--" 形式才能查 DNS / 建连。本类补上 Punycode 核心 + 整域名 ToASCII/ToUnicode。
//  全自持 (纯算法, 无第三方)。
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"

class DAPI DIDN
{
public:
    // ---- Punycode 核心 (RFC 3492 Bootstring), 不含 "xn--" 前缀 ----
    // 码点数组 → punycode ascii。
    static DStringA PunycodeEncode(const DInt32* cps, DInt32 n);
    // punycode ascii → 码点数组 (填 out[0..maxOut))。返回码点数; 出错返 -1。
    static DInt32 PunycodeDecode(const char* s, DInt32* out, DInt32 maxOut);

    // ---- 整域名 (UTF-8 ↔ ASCII); 逐 label 按需 xn-- 编/解 ----
    // münchen.de → xn--mnchen-3ya.de (全 ASCII label 原样)。非法输入返空串。
    static DStringA ToASCII(const char* utf8Domain);
    // xn--mnchen-3ya.de → münchen.de (UTF-8)。非 xn-- label 原样。
    static DStringA ToUnicode(const char* asciiDomain);

private:
    D_DISALLOW_ALL_DEFAULT(DIDN);
};
