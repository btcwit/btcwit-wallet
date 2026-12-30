//
//  DURL.cpp
//
//  Created by BTCWit Contributors on 07/25/2018 for Dream.
//  Copyright 2018. All rights reserved.
//

#include "DURL.h"
#include "DIDN.h"
#include "Base/DNew.h"

DStringA DURL::HostToASCII(const DStringA& host)
{
    // 委托 DIDN::ToASCII: 纯 ASCII 主机原样返回; 含非 ASCII 的转 "xn--" punycode。
    if (host.IsEmpty()) return host;
    return DIDN::ToASCII((const char*)host);
}

static DBool _IsValidUrlPort(const DStringA& strPort)
{
    const DChar* p = strPort.GetStr();
    DInt32 len = strPort.GetDataLength();
    if (p == NULL || len <= 0) return false;
    DUInt32 val = 0;
    for (DInt32 i = 0; i < len; ++i)
    {
        if (p[i] < '0' || p[i] > '9') return false;
        val = val * 10u + (DUInt32)(p[i] - '0');
        if (val > 65535u) return false;
    }
    return val >= 1u && val <= 65535u;
}

DData* DURL::ParseURL(DStringA strURL)
{
    if (strURL.IsEmpty()) return NULL;

    // Reject ASCII control characters (0x00..0x1F and 0x7F) anywhere in URL (prevents CRLF/header injection)
    const DChar* rawUrl = strURL.GetStr();
    DInt32 rawLen = strURL.GetDataLength();
    if (rawUrl == NULL || rawLen <= 0) return NULL;
    for (DInt32 ui = 0; ui < rawLen; ++ui)
    {
        unsigned char c = (unsigned char)rawUrl[ui];
        if (c <= 0x1Fu || c == 0x7Fu) return NULL;
    }

    DData* pData = DData::CreateDData(10);
    if (pData == NULL) return NULL;

    DInt32 strIndex = strURL.Find("://", 0);
    if (strIndex <= 0)
    {
        pData->Release();
        return NULL;
    }
    DStringA strSub = strURL.Left(strIndex);
    pData->AddStringA(DURL_PART_SCHEME, strSub);

    DInt32 strIndexS = strIndex + 3;
    DInt32 urlLen = strURL.GetDataLength();
    DInt32 authEnd = urlLen;
    DInt32 slashIdx = strURL.Find('/', strIndexS);
    if (slashIdx != -1 && slashIdx < authEnd) authEnd = slashIdx;
    DInt32 qIdx = strURL.Find('?', strIndexS);
    if (qIdx != -1 && qIdx < authEnd) authEnd = qIdx;
    DInt32 hIdx = strURL.Find('#', strIndexS);
    if (hIdx != -1 && hIdx < authEnd) authEnd = hIdx;

    // Reject backslash '\' inside authority (before '/', '?', '#') to prevent host/authority confusion
    for (DInt32 ai = strIndexS; ai < authEnd; ++ai)
    {
        if (rawUrl[ai] == '\\')
        {
            pData->Release();
            return NULL;
        }
    }

    // RFC 3986 §3.2: split userinfo on the LAST '@' strictly inside authority.
    strIndex = -1;
    for (DInt32 ai = authEnd - 1; ai >= strIndexS; --ai)
    {
        if (strURL.GetStr()[ai] == '@')
        {
            strIndex = ai;
            break;
        }
    }
    if (strIndex != -1 && strIndex < authEnd)
    {
        //Has User/Password
        strSub = strURL.Mid(strIndexS, strIndex - strIndexS);
        DStringA strUser, strPwd;
        if (strSub.Split(':', strUser, strPwd))
        {
            pData->AddStringA(DURL_PART_USER, strUser);
            pData->AddStringA(DURL_PART_PASSWORD, strPwd);
        }
        else
        {
            pData->AddStringA(DURL_PART_USER, strUser);
        }
        strIndexS = strIndex + 1;
    }

    if (authEnd > strIndexS)
    {
        strSub = strURL.Mid(strIndexS, authEnd - strIndexS);
        if (strSub.GetDataLength() > 0 && strSub.GetStr()[0] == '[')
        {
            DInt32 closeBr = strSub.Find(']', 1);
            if (closeBr != -1)
            {
                DStringA strHost = strSub.Left(closeBr + 1);
                DInt32 rem = strSub.GetDataLength() - (closeBr + 1);
                if (rem > 0)
                {
                    if (strSub.GetStr()[closeBr + 1] != ':' || rem < 2)
                    {
                        pData->Release();
                        return NULL;
                    }
                    DStringA strPort = strSub.Right(rem - 1);
                    if (!_IsValidUrlPort(strPort))
                    {
                        pData->Release();
                        return NULL;
                    }
                    pData->AddStringA(DURL_PART_PORT, strPort);
                }
                pData->AddStringA(DURL_PART_HOST, strHost);
            }
            else
            {
                pData->Release();
                return NULL;
            }
        }
        else
        {
            DStringA strHost, strPort;
            if (strSub.Split(':', strHost, strPort))
            {
                if (strHost.IsEmpty() || !_IsValidUrlPort(strPort))
                {
                    pData->Release();
                    return NULL;
                }
                pData->AddStringA(DURL_PART_HOST, strHost);
                pData->AddStringA(DURL_PART_PORT, strPort);
            }
            else
            {
                pData->AddStringA(DURL_PART_HOST, strHost);
            }
        }
    }
    strIndexS = (slashIdx != -1 && slashIdx == authEnd) ? (authEnd + 1) : authEnd;

    strIndex = strURL.Find('?', strIndexS);
    if (strIndex != -1)
    {
        //Has Path/Params
        strSub = strURL.Mid(strIndexS, strIndex - strIndexS);
        DStringA strPath, strPara;
        if (strSub.Split(';', strPath, strPara))
        {
            pData->AddStringA(DURL_PART_PATH, strPath);
            pData->AddStringA(DURL_PART_PARAMS, strPara);
        }
        else
        {
            pData->AddStringA(DURL_PART_PATH, strPath);
        }

        DStringA strRemain = strURL.Right(strURL.GetDataLength() - strIndex - 1);
        //Query+Flag
        DStringA strQuery, strFlag;
        if (strRemain.Split('#', strQuery, strFlag))
        {
            pData->AddStringA(DURL_PART_QUERY, strQuery);
            pData->AddStringA(DURL_PART_FLAG, strFlag);
        }
        else
        {
            pData->AddStringA(DURL_PART_QUERY, strQuery);
        }
    }
    else
    {
        // PR-H：旧版 line 107 的 strFlag = strURL.Right(len - strIndex - 1)
        // 永远跑，无论 '#' 是否找到。当 strIndex == -1（无 '#'）时退化成
        // Right(len)，把整个 URL 当 fragment 存起来；同时 PATH 一项都没
        // 设置（path 解析只在 if 块里）。结果 `http://x/path` 这种最常见
        // 的 URL parse 出来 PATH 为空、FLAG 是整串。
        // 修：分两个 case — 有 '#' 时 path 在 '#' 前、flag 在 '#' 后；无 '#'
        // 时整个剩余串都是 path，没有 flag。
        strIndex = strURL.Find('#', strIndexS);
        if (strIndex != -1)
        {
            // Has Path/Params before '#'
            strSub = strURL.Mid(strIndexS, strIndex - strIndexS);
            DStringA strPath, strPara;
            if (strSub.Split(';', strPath, strPara))
            {
                pData->AddStringA(DURL_PART_PATH, strPath);
                pData->AddStringA(DURL_PART_PARAMS, strPara);
            }
            else
            {
                pData->AddStringA(DURL_PART_PATH, strPath);
            }
            DStringA strFlag = strURL.Right(strURL.GetDataLength() - strIndex - 1);
            if (!strFlag.IsEmpty())
            {
                pData->AddStringA(DURL_PART_FLAG, strFlag);
            }
        }
        else
        {
            // No '#' — everything from strIndexS to end is path[/params]
            strSub = strURL.Right(strURL.GetDataLength() - strIndexS);
            DStringA strPath, strPara;
            if (strSub.Split(';', strPath, strPara))
            {
                pData->AddStringA(DURL_PART_PATH, strPath);
                pData->AddStringA(DURL_PART_PARAMS, strPara);
            }
            else
            {
                pData->AddStringA(DURL_PART_PATH, strPath);
            }
        }
    }
    return pData;
}

// scheme format: <scheme>://<user>:<password>@<host>:<port>/<path>;<params>?<query>#<flag>
DStringA DURL::MakeURL(DData* pURLData)
{
    DStringA strRet;
    if (pURLData == NULL) return strRet;

    DStringA strPart = pURLData->GetStringA(DURL_PART_SCHEME);
    if (strPart.IsEmpty())
    {
        strPart = "http";
    }
    strRet += strPart;
    strRet += "://";

    DStringA strUser = pURLData->GetStringA(DURL_PART_USER);
    if (!strUser.IsEmpty())
    {
        strRet += strUser;
    }

    DStringA strPassword = pURLData->GetStringA(DURL_PART_PASSWORD);
    if (!strUser.IsEmpty() && !strPassword.IsEmpty())
    {
        strRet += ":";
        strRet += strPassword;
    }

    if (!strUser.IsEmpty())
    {
        strRet += "@";
    }

    DStringA strHost = pURLData->GetStringA(DURL_PART_HOST);
    if (!strHost.IsEmpty())
    {
        strRet += strHost;
    }

    DStringA strPort = pURLData->GetStringA(DURL_PART_PORT);
    if (!strPort.IsEmpty())
    {
        strRet += ":";
        strRet += strPort;
    }

    DStringA strPath = pURLData->GetStringA(DURL_PART_PATH);
    if (!strPath.IsEmpty())
    {
        if (strPath[0] != '/') strRet += "/";
        strRet += strPath;
    }

    DStringA strPara = pURLData->GetStringA(DURL_PART_PARAMS);
    if (!strPara.IsEmpty())
    {
        strRet += ";";
        strRet += strPara;
    }

    DStringA strQuery = pURLData->GetStringA(DURL_PART_QUERY);
    if (!strQuery.IsEmpty())
    {
        strRet += "?";
        strRet += strQuery;
    }

    DStringA strFlag = pURLData->GetStringA(DURL_PART_FLAG);
    if (!strFlag.IsEmpty())
    {
        strRet += "#";
        strRet += strFlag;
    }
    return strRet;
}

DStrPairArray* DURL::ParseQuery(DStringA strQuery)
{
    // 旧代码 new 一个空对象就 return，等于 stub。这里完成 query string 解析：
    // "k1=v1&k2=v2" → 三段切分（'&' 分对，'=' 分键值），均做 URL 解码。
    DStrPairArray* pRet = ::new (DNewNothrow) DStrPairArray();
    if (pRet == NULL) return NULL;

    if (strQuery.IsEmpty()) return pRet;

    // 跳过可能的前导 '?'
    DInt32 start = 0;
    if (strQuery.GetAt(0) == '?') start = 1;

    DInt32 len = strQuery.GetDataLength();
    while (start < len)
    {
        DInt32 amp = strQuery.Find('&', start);
        if (amp < 0) amp = len;

        DStringA pair = strQuery.Mid(start, amp - start);
        if (!pair.IsEmpty())
        {
            DInt32 eq = pair.Find('=');
            DStringA k, v;
            if (eq < 0)
            {
                k = pair;
            }
            else
            {
                k = pair.Left(eq);
                v = pair.Mid(eq + 1);
            }
            DURL::URLDecode(k);
            DURL::URLDecode(v);
            // DStrPair Add 接受非 const 指针；这里用 GetBuffer 拿可写缓冲。
            pRet->Add(k.GetBuffer(0), v.GetBuffer(0));
            k.ReleaseBuffer();
            v.ReleaseBuffer();
        }
        start = amp + 1;
    }
    return pRet;
}

// PR-Net/Http: 旧版 URLEncode 是 6 条 Replace 串行 — order 把 `%` 放在
// 最后, 之前的 `:`→`%3A` `/`→`%2F` 等输出里有 `%`, 最后一次 Replace
// `%`→`%25` 会把它们再次替换, 形成 `%253A %252F` 双重编码. 任何 input
// 含 `: / ? = &` 的串都中招.
//
// 修: 按 RFC 3986 §2.3 字符分类做 — unreserved (ALPHA / DIGIT / -._~)
// 保留, 其他全部 %HH. 这是 URI percent-encoding 的标准做法, 不再依
// 赖按 char 串行替换.
DVoid DURL::URLEncode(DStringA& strPath)
{
    DInt32 len = strPath.GetDataLength();
    if (len <= 0 || len > (0x7FFFFFFF - 1) / 3) return;
    DCStr src = strPath.GetStr();

    DStringA out;
    DChar* dst = out.GetBuffer(len * 3);  // 最坏 每字节 → 3 字节 %HH
    if (dst == NULL) return;
    DInt32 outLen = 0;
    const DChar hex[] = "0123456789ABCDEF";
    for (DInt32 i = 0; i < len; i++)
    {
        DByte b = (DByte)src[i];
        DBool unreserved = (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' ||
                           b == '.' || b == '_' || b == '~';
        if (unreserved)
        {
            dst[outLen++] = (DChar)b;
        }
        else
        {
            dst[outLen++] = '%';
            dst[outLen++] = hex[(b >> 4) & 0xF];
            dst[outLen++] = hex[b & 0xF];
        }
    }
    out.ReleaseBuffer(outLen);
    strPath = out;
}

// PR-H：旧版 URLDecode 是 6 条硬编码 Replace（%3A, %2F, %3F, %3D, %25, %26），
// 不解 %20 (space) / %41 (A) / %D0 / %E4 等任何其他字节，并且 Replace 顺序
// 还有 double-decode 问题（%2526 应当先 %25→% 再 %26→&，旧版反过来）。
// RFC 3986 §2.1 要求 percent-encoding 接受任意 %HH（HH 是 hex digit 对）。
// 修：实现完整 %HH 解码 — 遍历串，遇 % 读后两位 hex digit、合成字节、
// 跳过 3 字符；非 hex 跳过保留原样（fail-soft，常见浏览器行为）。
static DInt32 _HexDigit(DChar c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

DVoid DURL::URLDecode(DStringA& strPath)
{
    DInt32 len = strPath.GetDataLength();
    if (len < 3) return;  // 至少 %HH 才有意义

    DStringA out;
    DChar* dst = out.GetBuffer(len);  // capacity 优化：解码不可能比原串更长
    if (dst == NULL) return;
    DInt32 outLen = 0;
    DCStr src = strPath.GetStr();

    for (DInt32 i = 0; i < len;)
    {
        DChar ch = src[i];
        if (ch == '%' && i + 2 < len)
        {
            DInt32 h = _HexDigit(src[i + 1]);
            DInt32 l = _HexDigit(src[i + 2]);
            if (h >= 0 && l >= 0)
            {
                dst[outLen++] = (DChar)((h << 4) | l);
                i += 3;
                continue;
            }
        }
        // '+' → ' ' 是 application/x-www-form-urlencoded 的 deviation；标
        // 准 percent-encoding 不要求。这里保持 strict，不做 + 转换。
        dst[outLen++] = ch;
        i++;
    }
    out.ReleaseBuffer(outLen);
    strPath = out;
}
