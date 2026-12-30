//
//  DStrFmt.cpp
//
//  Created by BTCWit Contributors on 04/05/2022 for Dream.
//  Copyright 2022. All rights reserved.
//

#include "DStrFmt.h"
#include "Base/DMemAlloc.h"
#include "Base/DStdLib.h"
#include "Base/DNumConv.h"
#include "Base/DUTF16.h"
#include "Base/DUTF8.h"
#include "Base/DFloatKit.h"


// 宽度/精度上限: 杜绝攻击者通过 %*d 传负值(被当无符号读成 ~40 亿)或 %999999999d
// 字面量, 触发巨量 DALLOC/memset (审计)。合法格式宽度远小于此。
#define D_FMT_MAX_WIDTH 65536
#define DSTRFMT_MAX_SPEC D_FMT_MAX_WIDTH

// 内部私有归属标志位 (存放在 DPrintNode::nFlags 高 4 位, 与公开 D_* 标志 1..512 不重叠)
#define D_FMT_PRIV_ARENA_HEAP 0x80000000u
#define D_FMT_PRIV_ARENA_STACK 0x40000000u
#define D_FMT_PRIV_NODE_INLINE 0x20000000u
#define D_FMT_PRIV_STR_INLINE 0x10000000u
#define D_FMT_PRIV_ARENA_MASK (D_FMT_PRIV_ARENA_HEAP | D_FMT_PRIV_ARENA_STACK)
#define D_FMT_PRIV_NODE_MASK (D_FMT_PRIV_NODE_INLINE | D_FMT_PRIV_STR_INLINE)

static D_FORCE_INLINE DBool _IsArenaHead(const DPrintNode* pList)
{
    return pList != nullptr && pList->type == DPrintNodeType::HEAD && (pList->nFlags & D_FMT_PRIV_ARENA_MASK) != 0;
}

static DPrintNode* _AllocFmtNode(DPrintNode* pList, DUInt32* outPrivFlag)
{
    *outPrivFlag = 0;
    if (_IsArenaHead(pList))
    {
        DStrFmtArena* arena = reinterpret_cast<DStrFmtArena*>(pList);
        if (arena->nodeUsed < D_STRFMT_INLINE_NODES)
        {
            *outPrivFlag = D_FMT_PRIV_NODE_INLINE;
            return &arena->inlineNodes[arena->nodeUsed++];
        }
    }
    return (DPrintNode*)DALLOC(DSizeOf(DPrintNode));
}

static DChar* _AllocFmtStr(DPrintNode* pList, DPrintNode* pNode, DInt32 nBytes)
{
    const DInt32 allocBytes = (nBytes > 0) ? nBytes : 1;
    if (_IsArenaHead(pList))
    {
        DStrFmtArena* arena = reinterpret_cast<DStrFmtArena*>(pList);
        if (allocBytes <= D_STRFMT_INLINE_CHARS - arena->charUsed)
        {
            DChar* p = arena->inlineChars + arena->charUsed;
            arena->charUsed += allocBytes;
            pNode->nFlags |= D_FMT_PRIV_STR_INLINE;
            return p;
        }
    }
    return (DChar*)DALLOC((DSizeT)allocBytes);
}

static DVoid _FreeSingleFmtNode(DPrintNode* pNode)
{
    if (pNode == nullptr) return;
    if (pNode->type != DPrintNodeType::HEAD && pNode->type != DPrintNodeType::TEXT &&
        pNode->type != DPrintNodeType::PCT && pNode->type != DPrintNodeType::COUNT)
    {
        if (!D_HasBitSet(pNode->nFlags, D_FMT_PRIV_STR_INLINE) && pNode->pStr != nullptr)
        {
            DFREE(pNode->pStr);
        }
    }
    pNode->pStr = nullptr;
    if (!D_HasBitSet(pNode->nFlags, D_FMT_PRIV_NODE_INLINE))
    {
        DFREE(pNode);
    }
}

// 整数族（d/i/u/x/X/o/b）共享的 width / precision / flag 处理, 按 C99 §7.19.6.1 的顺序 (台账 §2.24):
//   1) digits (不含符号 / 前缀) 在左侧补 '0' 到 nMinDigits 位 —— 精度是"最小数字位数", 符号与 0x 不算在内;
//   2) 前面加 prefix: 符号 ('-' / '+' / ' ') 或基数前缀 ("0x" / "0X");
//   3) 按 width 补齐: '0' flag 且没指定精度 (nPrec < 0) 且非左对齐时, '0' 补在 prefix 与数字之间 ("%06d" -42 → "-00042");
//      否则补空格, 左对齐补在右边。
// nMinDigits 一般就是精度; 只有 %#o 会比精度多要一位 (C99: '#' 让八进制首位必为 0), 但那不算"指定了精度" ——
// 所以 '0' flag 生不生效只看调用方给的 nPrec ("%#08o" 8 → "00000010")。
// 原来符号 / 前缀拼在 digits 头上一起按精度补 0: "%.3d" -5 → "0-5"、"%#.4x" 255 → "0xff"。
static DBool _ApplyIntPad(DPrintNode* pList, DPrintNode* pNode, DCStr prefix, DInt32 prefixLen, DCStr digits,
                          DInt32 strLen, DUInt32 nFlags, DInt32 nWidth, DInt32 nPrec, DInt32 nMinDigits)
{
    if (nWidth < 0) nWidth = 0;
    if (nWidth > DSTRFMT_MAX_SPEC) nWidth = DSTRFMT_MAX_SPEC;
    if (nPrec > DSTRFMT_MAX_SPEC) nPrec = DSTRFMT_MAX_SPEC;
    if (nMinDigits > DSTRFMT_MAX_SPEC) nMinDigits = DSTRFMT_MAX_SPEC;
    DInt32 digitsLen = (nMinDigits > strLen) ? nMinDigits : strLen;
    DInt32 contentLen = prefixLen + digitsLen;
    DInt32 needLen = (nWidth > contentLen) ? nWidth : contentLen;
    pNode->nStrLen = needLen;
    pNode->pStr = _AllocFmtStr(pList, pNode, needLen);
    if (pNode->pStr == nullptr) return false;
    DBool leftJust = D_HasBitSet(nFlags, D_LEFTJUST);
    DBool zeroFill = D_HasBitSet(nFlags, D_LEADINGZERO) && !leftJust && nPrec < 0;
    DInt32 pad = needLen - contentLen;
    DChar* dst = (DChar*)pNode->pStr;
    if (!leftJust && !zeroFill && pad > 0)
    {
        DStdLib::memset(dst, ' ', pad);
        dst += pad;
    }
    if (prefixLen > 0)
    {
        DMemCopy(dst, prefixLen, prefix, prefixLen);
        dst += prefixLen;
    }
    if (zeroFill && pad > 0)
    {
        DStdLib::memset(dst, '0', pad);
        dst += pad;
    }
    if (digitsLen > strLen)
    {
        DStdLib::memset(dst, '0', digitsLen - strLen);
        dst += digitsLen - strLen;
    }
    if (strLen > 0)
    {
        DMemCopy(dst, strLen, digits, strLen);
        dst += strLen;
    }
    if (leftJust && pad > 0) DStdLib::memset(dst, ' ', pad);
    return true;
}


// 浮点专用 width / sign-flag 应用. 转换器 (DoubletoStringF/e/E/g) 已按精度产出
// 全部小数位, 故此处不做 _ApplyIntPad 的 "precision 补 0" — 只负责:
//   1) sign flag: 非负值按 '+'(D_LEADINGPLUS) / ' '(D_LEADINGSPACE) 前置;
//   2) width 填充: 右对齐空格 / 左对齐 / 0-flag (与 int 不同, 浮点 0-flag 不被
//      precision 抑制, 恒生效除非左对齐; inf/nan 时 C99 规定 0-flag 退化空格).
// sign 以 digits[0]=='-' 判定 (对 -0.0 / -inf 也正确, 不依赖 db<0).
static DBool _ApplyFloatPad(DPrintNode* pList, DPrintNode* pNode, DCStr digits, DInt32 strLen, DUInt32 nFlags,
                            DInt32 nWidth)
{
    if (strLen < 0) strLen = 0;
    if (nWidth < 0) nWidth = 0;
    if (nWidth > DSTRFMT_MAX_SPEC) nWidth = DSTRFMT_MAX_SPEC;
    DBool isNeg = (strLen > 0 && digits[0] == '-');
    DChar signCh = 0;
    if (!isNeg)
    {
        if (D_HasBitSet(nFlags, D_LEADINGPLUS))
            signCh = '+';
        else if (D_HasBitSet(nFlags, D_LEADINGSPACE))
            signCh = ' ';
    }
    DInt32 signLen = signCh ? 1 : 0;
    DInt32 contentLen = signLen + strLen;
    DInt32 needLen = contentLen;
    if (nWidth > needLen) needLen = nWidth;
    pNode->nStrLen = needLen;
    pNode->pStr = _AllocFmtStr(pList, pNode, needLen);
    if (pNode->pStr == nullptr) return false;

    DBool leftJust = D_HasBitSet(nFlags, D_LEFTJUST);
    // 数字首位 (跳过可能的 '-') 是 0-9 才算有限数; inf/nan 用字母 → 0-flag 不生效.
    DInt32 headIdx = isNeg ? 1 : 0;
    DBool isFinite = (strLen > headIdx) && (digits[headIdx] >= '0' && digits[headIdx] <= '9');
    DBool zeroFill = D_HasBitSet(nFlags, D_LEADINGZERO) && !leftJust && isFinite;
    DChar* dst = (DChar*)pNode->pStr;
    DInt32 pad = needLen - contentLen;

    if (leftJust)
    {
        // [sign][digits][spaces]
        if (signCh) *dst++ = signCh;
        DMemCopy(dst, strLen, digits, strLen);
        dst += strLen;
        if (pad > 0) DStdLib::memset(dst, ' ', pad);
    }
    else if (zeroFill)
    {
        // [sign / '-'][zeros][digits]: 符号必须留在最前, 0 填在符号与数字之间.
        const DChar* d = digits;
        DInt32 dlen = strLen;
        if (signCh)
        {
            *dst++ = signCh;
        }
        else if (isNeg)
        {
            *dst++ = digits[0];
            d = digits + 1;
            dlen = strLen - 1;
        }
        if (pad > 0)
        {
            DStdLib::memset(dst, '0', pad);
            dst += pad;
        }
        DMemCopy(dst, dlen, d, dlen);
    }
    else
    {
        // 右对齐空格: [spaces][sign][digits]
        if (pad > 0)
        {
            DStdLib::memset(dst, ' ', pad);
            dst += pad;
        }
        if (signCh) *dst++ = signCh;
        DMemCopy(dst, strLen, digits, strLen);
    }
    return true;
}


// %f / %e / %E (%F 经 %f) 共用 (台账 §2.26): 把转换器的输出调成 C99 的样子, 再按 width / flag 排进节点 ——
static DBool _ApplyFloatC99Raw(DPrintNode* pList, DPrintNode* pNode, DDouble db, DCStr src, DInt32 len, DUInt32 nFlags,
                               DInt32 nWidth, DInt32 nPrec, DBool upper)
{
    Double d(db);
    DBool neg = d.Sign() < 0;
    DBool special = d.IsSpecial();
    if (special)
    {
        DChar sp[8];
        DInt32 n = 0;
        if (neg) sp[n++] = '-';
        DCStr w = d.IsNan() ? (upper ? "NAN" : "nan") : (upper ? "INF" : "inf");
        for (DInt32 i = 0; i < 3; i++)
            sp[n++] = w[i];
        return _ApplyFloatPad(pList, pNode, sp, n, nFlags, nWidth);
    }
    if (src == nullptr || len == 0)  // 转换失败 (台账 §2.30)
    {
        return false;  // 分配失败不能降级为合法空输出。
    }
    DBool addMinus = neg && src[0] != '-';
    DBool addDot = D_HasBitSet(nFlags, D_LEADING_0X) && nPrec == 0;
    if (!addMinus && !addDot)
    {
        return _ApplyFloatPad(pList, pNode, src, len, nFlags, nWidth);
    }
    DChar stackTmp[512];
    DChar* tmp = (len + 2 <= (DInt32)sizeof(stackTmp)) ? stackTmp : (DChar*)DALLOC((DSizeT)len + 2);
    if (tmp == nullptr) return false;
    DInt32 n = 0;
    if (addMinus) tmp[n++] = '-';
    DInt32 e = 0;  // 指数 'e' / 'E' 的位置; %f 没有指数, 就是末尾
    while (e < len && src[e] != 'e' && src[e] != 'E')
        e++;
    if (e > 0) DMemCopy(tmp + n, e, src, e);
    n += e;
    if (addDot) tmp[n++] = '.';
    if (len > e) DMemCopy(tmp + n, len - e, src + e, len - e);
    n += len - e;
    DBool ok = _ApplyFloatPad(pList, pNode, tmp, n, nFlags, nWidth);
    if (tmp != stackTmp) DFREE(tmp);
    return ok;
}

// %F / %#B 用: 把节点里的 ASCII 小写字母转大写 (%F 的有限值只有数字 / 点 / 正负号, 只会动到 inf / nan; %B 只动 "0b")
static DVoid _UpperAscii(DChar* s, DInt32 n)
{
    for (DInt32 i = 0; i < n; i++)
        if (s[i] >= 'a' && s[i] <= 'z') s[i] = (DChar)(s[i] - 'a' + 'A');
}


DPrintNode* DStrFmt::FmtStr2List(DCStr format, ...)
{
    DVAList va;
    D_VA_Start(va, format);
    DPrintNode* pHead = DStrFmt::FmtStr2ListVA(format, va);
    D_VA_End(va);
    return pHead;
}

static DPrintNode* _ParseFmtIntoHead(DPrintNode* pHead, DCStr format, DVAList& va)
{
    DUInt32 flag = 0;
    DInt32 fwidth = 0;
    DInt32 fprec = 0;
    DChar* pCur = (DChar*)format;  // 当前扫描到的位置
    DChar* pNext = pCur;
    for (;;)
    {
        // 开始遍历字符串，找到第一个%
        pNext = DStdLib::strchr(pCur, '%');
        if (pNext == nullptr)
        {
            // 没找到就去结束部分
            break;
        }
        else
        {
            // 找到了, 把已有的部分添加进去
            if (pNext != pCur)
            {
                if (DStrFmt::AddNode_t(pHead, pCur, pNext) == nullptr)
                {
                    DStrFmt::FreeNodeList(pHead);
                    return nullptr;
                }
            }
            pCur = pNext + 1;  // 跳过 %
        }

        // %[flags][width].[precision][intsize][placement]
        // %[-+ #0][*|num].[*|num][h|l|ll|j|z|t|I|I64|I32][sScCneEgGfbBopxXudi]
        pCur = DStrFmt::ReadFlags(pCur, &flag);
        pCur = DStrFmt::ReadWidth(pCur, &fwidth, va);
        if (fwidth < 0)
        {
            // C99 §7.19.6.1p5: 负的 '*' 宽度 = '-' 标志 + 正宽度 (Base review 2026-09-25 A5)。
            flag |= D_LEFTJUST;
            fwidth = (fwidth == (DInt32)0x80000000u) ? 0x7FFFFFFF : -fwidth;
        }
        pCur = DStrFmt::ReadPrecision(pCur, &fprec, va);
        pCur = DStrFmt::ReadIntSize(pCur, &flag);
        DVoid* previousTail = pHead->pStr;
        pNext = DStrFmt::ReadPlacement(pHead, pCur, va, flag, fwidth, fprec);
        // 每种转换 (包括 %%、%n 和空字符串) 都追加节点; 尾节点不变表示构造失败。
        if (pHead->pStr == previousTail)
        {
            DStrFmt::FreeNodeList(pHead);
            return nullptr;
        }
        if (pNext != pCur)
        {
            // 成功读取的话，位置和链表也要后移
            pCur = pNext;
        }
    }

    // 找不到 % 了就算结束了
    if (DStrFmt::AddNode_t(pHead, pCur, nullptr) == nullptr)
    {
        DStrFmt::FreeNodeList(pHead);
        return nullptr;
    }
    return pHead;
}

DPrintNode* DStrFmt::FmtStr2ArenaVA(DStrFmtArena* pArena, DCStr format, DVAList& va)
{
    if (pArena == nullptr || format == nullptr) return nullptr;
    pArena->nodeUsed = 0;
    pArena->charUsed = 0;
    DPrintNode* pHead = &pArena->head;
    pHead->type = DPrintNodeType::HEAD;
    pHead->pStr = pHead;
    pHead->nStrLen = 0;
    pHead->nFlags = D_FMT_PRIV_ARENA_STACK;
    pHead->nWidth = 0;
    pHead->nPresion = 0;
    pHead->originValue = 0;
    pHead->pNext = nullptr;
    return _ParseFmtIntoHead(pHead, format, va);
}

DPrintNode* DStrFmt::FmtStr2ListVA(DCStr format, DVAList& va)
{
    if (format == nullptr) return nullptr;
    // 单次分配完整 Arena (含 16 个内联节点 + 512B 载荷池), 消除常规格式串的逐片段 DALLOC
    DStrFmtArena* pArena = (DStrFmtArena*)DALLOC(DSizeOf(DStrFmtArena));
    if (pArena == nullptr) return nullptr;
    pArena->nodeUsed = 0;
    pArena->charUsed = 0;
    DPrintNode* pHead = &pArena->head;
    pHead->type = DPrintNodeType::HEAD;
    pHead->pStr = pHead;
    pHead->nStrLen = 0;
    pHead->nFlags = D_FMT_PRIV_ARENA_HEAP;
    pHead->nWidth = 0;
    pHead->nPresion = 0;
    pHead->originValue = 0;
    pHead->pNext = nullptr;
    return _ParseFmtIntoHead(pHead, format, va);
}

DChar* DStrFmt::ReadFlags(DChar* pCur, DUInt32* pflag)
{
    DUInt32 flag = 0;
    for (;;)
    {
        switch (pCur[0])
        {
                // 左对齐
            case '-':
                flag |= D_LEFTJUST;
                ++pCur;
                continue;
                // 前面有正号
            case '+':
                flag |= D_LEADINGPLUS;
                ++pCur;
                continue;
                // 前面有空格
            case ' ':
                flag |= D_LEADINGSPACE;
                ++pCur;
                continue;
                // 前面有 0x
            case '#':
                flag |= D_LEADING_0X;
                ++pCur;
                continue;
                // 前面有 0
            case '0':
                flag |= D_LEADINGZERO;
                ++pCur;
                // C99 §7.19.6.1: flags **可以任意顺序**。旧码这里 break 出 switch,
                // 外层的 break 跟着退出循环 → "0" 后面的 flag 全丢, "%0#x" 拿不到
                // 那个 "0x" 前缀。改成 continue 继续扫。
                // (宽度不受影响: "%02d" 里的 '2' 会落进 default 照样退出循环。)
                continue;
            default:
                break;
        }
        break;
    }
    *pflag = flag;
    return pCur;
}

// 宽度/精度上限: 杜绝攻击者通过 %*d 传负值(被当无符号读成 ~40 亿)或 %999999999d
// 字面量, 触发巨量 DALLOC/memset (审计)。合法格式宽度远小于此。
#define D_FMT_MAX_WIDTH 65536

DChar* DStrFmt::ReadWidth(DChar* pCur, DInt32* pwidth, DVAList& va)
{
    DInt32 fwidth = 0;
    // 拿宽度域
    if (pCur[0] == '*')
    {
        // * 宽度实参是 int (不是 unsigned)。C99 规定负宽度 = 左对齐 + 绝对值: 这里保留符号 (钳到 ±上限,
        // INT_MIN 取反会溢出), 由 FmtStr2ListVA 转成 D_LEFTJUST —— ReadWidth 拿不到 flag。
        fwidth = D_VA_Arg(va, DInt32);
        if (fwidth < -D_FMT_MAX_WIDTH) fwidth = -D_FMT_MAX_WIDTH;
        ++pCur;
    }
    else
    {
        // 计算得到宽度 (带上限, 防字面量溢出 DInt32)
        while ((pCur[0] >= '0') && (pCur[0] <= '9'))
        {
            fwidth = fwidth * 10 + pCur[0] - '0';
            if (fwidth > D_FMT_MAX_WIDTH) fwidth = D_FMT_MAX_WIDTH;
            pCur++;
        }
    }
    if (fwidth > D_FMT_MAX_WIDTH) fwidth = D_FMT_MAX_WIDTH;
    *pwidth = fwidth;
    return pCur;
}

DChar* DStrFmt::ReadPrecision(DChar* pCur, DInt32* pprec, DVAList& va)
{
    // C99 §7.19.6.1: precision sentinel. -1 = "未指定" (默认不补 0, %05d 的
    // zero-fill 走 D_LEADINGZERO); >= 0 = "显式指定" (0-flag 被 C99 强制忽略).
    DInt32 fpres = -1;
    if (pCur[0] == '.')
    {
        ++pCur;  // 跳过
        if (pCur[0] == '*')
        {
            // * 精度实参是 int。C99: 负精度视为未指定(-1)。读成 int 再按此处理,
            // 杜绝旧代码按 unsigned 读出 ~40 亿精度 → 巨量分配 (审计)。
            fpres = D_VA_Arg(va, DInt32);
            if (fpres < 0) fpres = -1;
            ++pCur;
        }
        else
        {
            // 计算得到精度 ('.' 后无数字时显式 = 0; 带上限防溢出)
            fpres = 0;
            while ((pCur[0] >= '0') && (pCur[0] <= '9'))
            {
                fpres = fpres * 10 + pCur[0] - '0';
                if (fpres > D_FMT_MAX_WIDTH) fpres = D_FMT_MAX_WIDTH;
                pCur++;
            }
        }
        if (fpres > D_FMT_MAX_WIDTH) fpres = D_FMT_MAX_WIDTH;
    }
    *pprec = fpres;
    return pCur;
}

DChar* DStrFmt::ReadIntSize(DChar* pCur, DUInt32* pflag)
{
    // 处理整数尺寸 half or 64
    switch (pCur[0])
    {
        case 'h':
            // %hh → char, %h → short (Base review 2026-09-25 A5)。旧版只认一个 h: "%hhx" 剩下的 'h' 被当成转换符
            // (输出一个 '%'、不取参数), 后面的参数全部错位 —— "%hhx|%s" 把整数当 char* 读, 当场崩。
            if (pCur[1] == 'h')
            {
                *pflag |= D_CHARWIDTH;
                pCur += 2;
            }
            else
            {
                *pflag |= D_HALFWIDTH;
                ++pCur;
            }
            break;
        case 'l':
            // %ll → 64 位。单个 %l 跟着 long 走: LP64 (Linux / mac 64 位) 是 64 位, Windows (LLP64) 与 32 位平台是
            // 32 位 (A5)。旧版单个 l 恒按 32 位取, Linux 上 "%lu" 5000000000 输出 705032704。
            // 同时标记 D_LONGWIDTH 供 %ls / %lc 走宽串 / 宽字符路径。
            ++pCur;
            if (pCur[0] == 'l')
            {
                *pflag |= D_INTMAX;
                ++pCur;
            }
            else
            {
                *pflag |= D_LONGWIDTH | ((sizeof(long) == 8) ? D_INTMAX : 0);
            }
            break;
        case 'L':
            // %Lf 等: long double (A5)。旧版不认, 走 default 输出 '%' 且不取参数, 后续参数错位。整数转换带 L
            // 按 ll 处理 (同 glibc)。
            *pflag |= (D_LONGDOUBLE | D_INTMAX);
            ++pCur;
            break;
        case 'j':
            // %j for int64 c99 标准
            *pflag |= D_INTMAX;
            ++pCur;
            break;
        case 'z':
        case 't':
            // c99 标准
            // %z for size_t
            // %t for ptrdiff_t
            *pflag |= ((sizeof(char*) == 8) ? D_INTMAX : 0);
            ++pCur;
            break;
        case 'I':
            // %I64 微软风格
            if ((pCur[1] == '6') && (pCur[2] == '4'))
            {
                *pflag |= D_INTMAX;
                pCur += 3;
            }
            // %I32
            else if ((pCur[1] == '3') && (pCur[2] == '2'))
            {
                pCur += 3;
            }
            else
            {
                // 如果在64位机器上，则 %I 默认加上 D_INTMAX
                *pflag |= ((sizeof(void*) == 8) ? D_INTMAX : 0);
                ++pCur;
            }
            break;
        default:
            break;
    }
    return pCur;
}

// %hh / %h (Base review 2026-09-25 A5): 实参按 int 传进来 (默认实参提升), 这里截回 char / short 再格式化
// (C99 §7.19.6.1p7)。旧版不截: "%hx" 0x1FFFF 输出 "1ffff"。
static DInt32 _NarrowSigned(DInt32 v, DUInt32 flag)
{
    if (D_HasBitSet(flag, D_CHARWIDTH)) return (DInt32)(signed char)v;
    if (D_HasBitSet(flag, D_HALFWIDTH)) return (DInt32)(DInt16)v;
    return v;
}

static DUInt32 _NarrowUnsigned(DUInt32 v, DUInt32 flag)
{
    if (D_HasBitSet(flag, D_CHARWIDTH)) return (DUInt32)(DByte)v;
    if (D_HasBitSet(flag, D_HALFWIDTH)) return (DUInt32)(DUInt16)v;
    return v;
}

// %Lf (A5): 实参是 long double。MSVC 与 Apple ARM64 上 long double 就是 double; gcc / clang 在 x86-64 与 ARM64
// Linux 上更宽, 必须按 long double 取, 否则拿错字节并把后面的参数全部错位。
static DDouble _ReadFloatArg(DVAList& va, DUInt32 flag)
{
    if (D_HasBitSet(flag, D_LONGDOUBLE)) return (DDouble)D_VA_Arg(va, long double);
    return D_VA_Arg(va, DDouble);
}

// 处理替换字符 目前支持19种 12大类
// %c 拷贝1个字符
// %C 拷贝2个字符 MS extensions
// %s ANSI 拷贝
// %S Unicode 转 ANSI 之后拷贝 MS extensions
// %b/%B 二进制表示 glic
// %o 八进制表示
// %d/%i/%u 十进制表示
// %x/%X 十六进制表示
// %e/%E 浮点指数表示
// %g/%G 浮点最短表示
// %f 浮点固定表示
// %p 打印地址
// %n 当前写了多少字符，写回到参数int*中
DChar* DStrFmt::ReadPlacement(DPrintNode* pList, DChar* pCur, DVAList& va, DUInt32 flag, DInt32 width, DInt32 prec)
{
    DVoid* p;
    DChar* s;
    DWChar* sw;
    DInt32 d;
    DUInt32 ud;
    DInt64 d64;
    DUInt64 ud64;
    DDouble db;
    switch (pCur[0])
    {
        case 'c':
            d = D_VA_Arg(va, DInt32);
            if (D_HasBitSet(flag, D_LONGWIDTH))
                AddNode_C(pList, (DWChar)d, flag, width);
            else
                AddNode_c(pList, (DChar)d, flag, width);
            pCur++;
            break;
        case 'C':
            d = D_VA_Arg(va, DInt32);
            AddNode_C(pList, (DWChar)d, flag, width);
            pCur++;
            break;
        case 's':
            if (D_HasBitSet(flag, D_LONGWIDTH))
            {
                sw = D_VA_Arg(va, DWChar*);
                AddNode_S(pList, sw, flag, width, prec);
            }
            else
            {
                s = D_VA_Arg(va, DChar*);
                AddNode_s(pList, s, flag, width, prec);
            }
            pCur++;
            break;
        case 'S':
            sw = D_VA_Arg(va, DWChar*);
            AddNode_S(pList, sw, flag, width, prec);
            pCur++;
            break;
        case 'b':
        case 'B':
        {
            DPrintNode* pB = nullptr;
            if (D_HasBitSet(flag, D_INTMAX))
            {
                ud64 = D_VA_Arg(va, DUInt64);
                pB = AddNode_b(pList, ud64, flag, width, prec);
            }
            else
            {
                ud = _NarrowUnsigned(D_VA_Arg(va, DUInt32), flag);
                pB = AddNode_b(pList, (DUInt64)ud, flag, width, prec);
            }
            if (pCur[0] == 'B' && pB != nullptr) _UpperAscii((DChar*)pB->pStr, pB->nStrLen);  // %#B → "0B" (台账 §2.26)
            pCur++;
            break;
        }
        case 'o':
            if (D_HasBitSet(flag, D_INTMAX))
            {
                ud64 = D_VA_Arg(va, DUInt64);
                AddNode_o(pList, ud64, flag, width, prec);
            }
            else
            {
                ud = _NarrowUnsigned(D_VA_Arg(va, DUInt32), flag);
                AddNode_o(pList, (DUInt64)ud, flag, width, prec);
            }
            pCur++;
            break;
        case 'd':
        case 'i':
            if (D_HasBitSet(flag, D_INTMAX))
            {
                d64 = D_VA_Arg(va, DInt64);
                AddNode_d(pList, d64, flag, width, prec);
            }
            else
            {
                d = _NarrowSigned(D_VA_Arg(va, DInt32), flag);
                AddNode_d(pList, d, flag, width, prec);
            }
            pCur++;
            break;
        case 'u':
            if (D_HasBitSet(flag, D_INTMAX))
            {
                ud64 = D_VA_Arg(va, DUInt64);
                AddNode_u(pList, ud64, flag, width, prec);
            }
            else
            {
                ud = _NarrowUnsigned(D_VA_Arg(va, DUInt32), flag);
                AddNode_u(pList, ud, flag, width, prec);
            }
            pCur++;
            break;
        case 'x':
            if (D_HasBitSet(flag, D_INTMAX))
            {
                ud64 = D_VA_Arg(va, DUInt64);
                AddNode_x(pList, ud64, flag, width, prec);
            }
            else
            {
                ud = _NarrowUnsigned(D_VA_Arg(va, DUInt32), flag);
                AddNode_x(pList, (DUInt64)ud, flag, width, prec);
            }
            pCur++;
            break;
        case 'X':
            if (D_HasBitSet(flag, D_INTMAX))
            {
                ud64 = D_VA_Arg(va, DUInt64);
                AddNode_X(pList, ud64, flag, width, prec);
            }
            else
            {
                ud = _NarrowUnsigned(D_VA_Arg(va, DUInt32), flag);
                AddNode_X(pList, (DUInt64)ud, flag, width, prec);
            }
            pCur++;
            break;
        case 'e':
            db = _ReadFloatArg(va, flag);
            AddNode_e(pList, db, flag, width, prec);
            pCur++;
            break;
        case 'E':
            db = _ReadFloatArg(va, flag);
            AddNode_E(pList, db, flag, width, prec);
            pCur++;
            break;
        case 'g':
            db = _ReadFloatArg(va, flag);
            AddNode_g(pList, db, flag, width, prec);
            pCur++;
            break;
        case 'G':
            db = _ReadFloatArg(va, flag);
            AddNode_G(pList, db, flag, width, prec);
            pCur++;
            break;
        case 'f':
            db = _ReadFloatArg(va, flag);
            AddNode_f(pList, db, flag, width, prec);
            pCur++;
            break;
        case 'F':
        {
            // C99 的 %F: 同 %f, 只是 inf / nan 大写 (台账 §2.26)。原来不认 → 走 default 当 %% 输出一个 '%' 且不取参数,
            // 后面所有参数都错位。
            db = _ReadFloatArg(va, flag);
            DPrintNode* pF = AddNode_f(pList, db, flag, width, prec);
            if (pF != nullptr) _UpperAscii((DChar*)pF->pStr, pF->nStrLen);
            pCur++;
            break;
        }
        case 'p':
            p = D_VA_Arg(va, DVoid*);
            AddNode_p(pList, p, flag, width, prec);
            pCur++;
            break;
        case 'n':
            p = D_VA_Arg(va, DVoid*);
            AddNode_n(pList, p, flag);  // 写回宽度跟着长度修饰走 (A5: 旧版恒写 4 字节, %hn 越界 2 字节)
            pCur++;
            break;
        default:  // 如果不能识别 %，就按 %% 的情况处理，需要消耗一个字符
            if (pCur[0] == 0)
            {
                // 格式串以 % (或读了一半的 spec, 如 "%*") 结尾: 输出一个字面 % 并停在
                // NUL 上。若照常 pCur++ 会越过 NUL, 主循环下一轮 strchr / 末尾 AddNode_t
                // 的 strlen 都在读格式串缓冲之外的内存 (Base review 2026-09-22)。
                AddNode_pct(pList);
                return pCur;
            }
            AddNode_pct(pList);
            pCur++;
    }
    return pCur;
}

static DPrintNode* _AppendNode(DPrintNode* pList, DPrintNode* pNode)
{
    if (pList == nullptr || pNode->nStrLen < 0 || pList->nStrLen > D_INT_MAX - 1 - pNode->nStrLen)
    {
        _FreeSingleFmtNode(pNode);
        return nullptr;
    }
    DPrintNode* pTail = (DPrintNode*)(pList->pStr);
    pTail->pNext = pNode;
    pList->pStr = pNode;
    pList->nStrLen += pNode->nStrLen;
    return pNode;
}

// 原始文本
DPrintNode* DStrFmt::AddNode_t(DPrintNode* pList, DChar* start, DChar* end)
{
    if (start == nullptr) return nullptr;
    DUInt32 privFlag = 0;
    DPrintNode* pNode = _AllocFmtNode(pList, &privFlag);
    if (pNode == nullptr) return nullptr;

    pNode->type = DPrintNodeType::TEXT;
    pNode->pStr = start;
    pNode->nFlags = privFlag;
    if (end == nullptr)
    {
        DSizeT uLen = DStdLib::strlen(start);
        if (uLen > (DSizeT)(D_INT_MAX - 1))
        {
            _FreeSingleFmtNode(pNode);
            return nullptr;
        }
        pNode->nStrLen = (DInt32)uLen;
    }
    else
    {
        if (end < start || (DPtrDiff)(end - start) > (DPtrDiff)(D_INT_MAX - 1))
        {
            _FreeSingleFmtNode(pNode);
            return nullptr;
        }
        pNode->nStrLen = (DInt32)(end - start);
    }

    pNode->originValue = (DUInt64)(DUIntPtr)start;
    pNode->nWidth = 0;
    pNode->nPresion = 0;
    pNode->pNext = nullptr;

    return _AppendNode(pList, pNode);
}

// 一个字符, 文档是过时的，直接用代码看 flag 和 width 都是支持的
DPrintNode* DStrFmt::AddNode_c(DPrintNode* pList, DChar ch, DUInt32 nFlags, DInt32 nWidth)
{
    nFlags &= ~D_FMT_PRIV_NODE_MASK;
    DUInt32 privFlag = 0;
    DPrintNode* pNode = _AllocFmtNode(pList, &privFlag);
    if (pNode == nullptr) return nullptr;
    pNode->type = DPrintNodeType::CHAR;
    pNode->nFlags = nFlags | privFlag;
    pNode->nWidth = nWidth;
    pNode->nPresion = 0;
    pNode->originValue = (DUInt64)(DByte)ch;
    pNode->pStr = nullptr;
    if (nWidth < 0) nWidth = 0;
    if (nWidth > DSTRFMT_MAX_SPEC) nWidth = DSTRFMT_MAX_SPEC;
    if (nWidth == 0) nWidth = 1;
    DChar* pStr = _AllocFmtStr(pList, pNode, nWidth);
    if (pStr == nullptr)
    {
        _FreeSingleFmtNode(pNode);
        return nullptr;
    }
    DStdLib::memset(pStr, ' ', nWidth);
    if (D_HasBitSet(nFlags, D_LEFTJUST))
    {
        pStr[0] = ch;
    }
    else
    {
        if (D_HasBitSet(nFlags, D_LEADINGZERO))
        {
            DStdLib::memset(pStr, '0', nWidth);
        }
        pStr[nWidth - 1] = ch;
    }
    pNode->pStr = (DVoid*)pStr;
    pNode->nStrLen = nWidth;
    pNode->pNext = nullptr;

    return _AppendNode(pList, pNode);
}

// 一个宽字符 (产出良构 UTF-8 字节; 孤立代理码点输出 U+FFFD 替换符)
DPrintNode* DStrFmt::AddNode_C(DPrintNode* pList, DWChar wch, DUInt32 nFlags, DInt32 nWidth)
{
    nFlags &= ~D_FMT_PRIV_NODE_MASK;
    DUInt32 privFlag = 0;
    DPrintNode* pNode = _AllocFmtNode(pList, &privFlag);
    if (pNode == nullptr) return nullptr;
    pNode->type = DPrintNodeType::WCHAR;
    pNode->nFlags = nFlags | privFlag;
    pNode->nWidth = nWidth;
    pNode->nPresion = 0;
    pNode->originValue = wch;
    pNode->pStr = nullptr;
    if (nWidth < 0) nWidth = 0;
    if (nWidth > DSTRFMT_MAX_SPEC) nWidth = DSTRFMT_MAX_SPEC;
    if (nWidth == 0) nWidth = 1;
    DChar u8[3];
    DInt32 chBytes = 1;
    DUInt16 u = (DUInt16)wch;
    if (u >= 0xD800u && u <= 0xDFFFu)
    {
        u = 0xFFFDu;  // RFC 3629: 禁止输出孤立 UTF-16 代理项 CESU-8, 统一替换为 U+FFFD
    }
    if (u < 0x80)
    {
        u8[0] = (DChar)u;
        chBytes = 1;
    }
    else if (u < 0x800)
    {
        u8[0] = (DChar)(0xC0 | (u >> 6));
        u8[1] = (DChar)(0x80 | (u & 0x3F));
        chBytes = 2;
    }
    else
    {
        u8[0] = (DChar)(0xE0 | (u >> 12));
        u8[1] = (DChar)(0x80 | ((u >> 6) & 0x3F));
        u8[2] = (DChar)(0x80 | (u & 0x3F));
        chBytes = 3;
    }
    DInt32 padLen = (nWidth > 1) ? (nWidth - 1) : 0;
    if (padLen > 0x7FFFFFFF - chBytes)
    {
        _FreeSingleFmtNode(pNode);
        return nullptr;
    }
    DInt32 bufBytes = padLen + chBytes;
    DChar* pStr = _AllocFmtStr(pList, pNode, bufBytes);
    if (pStr == nullptr)
    {
        _FreeSingleFmtNode(pNode);
        return nullptr;
    }
    DStdLib::memset(pStr, ' ', bufBytes);
    if (D_HasBitSet(nFlags, D_LEFTJUST))
    {
        DMemCopy(pStr, chBytes, u8, chBytes);
    }
    else
    {
        if (D_HasBitSet(nFlags, D_LEADINGZERO))
        {
            DStdLib::memset(pStr, '0', padLen);
        }
        DMemCopy(pStr + padLen, chBytes, u8, chBytes);
    }
    pNode->pStr = (DVoid*)pStr;
    pNode->nStrLen = bufBytes;
    pNode->pNext = nullptr;

    return _AppendNode(pList, pNode);
}

// 字符串
DPrintNode* DStrFmt::AddNode_s(DPrintNode* pList, DChar* str, DUInt32 nFlags, DInt32 nWidth, DInt32 pprec)
{
    nFlags &= ~D_FMT_PRIV_NODE_MASK;
    DUInt32 privFlag = 0;
    DPrintNode* pNode = _AllocFmtNode(pList, &privFlag);
    if (pNode == nullptr) return nullptr;
    pNode->type = DPrintNodeType::ANSI_STR;
    pNode->nFlags = nFlags | privFlag;
    pNode->nWidth = nWidth;
    pNode->nPresion = pprec;
    pNode->originValue = (DUInt64)(DUIntPtr)str;
    pNode->pStr = nullptr;
    if (str == nullptr) str = (DChar*)"(null)";
    if (nWidth < 0) nWidth = 0;
    if (nWidth > DSTRFMT_MAX_SPEC) nWidth = DSTRFMT_MAX_SPEC;
    DInt32 originLen;
    if (pprec >= 0)
    {
        originLen = 0;
        while (originLen < pprec && str[originLen] != 0)
            originLen++;
    }
    else
    {
        DSizeT uLen = DStdLib::strlen(str);
        if (uLen > (DSizeT)(D_INT_MAX - 1))
        {
            _FreeSingleFmtNode(pNode);
            return nullptr;
        }
        originLen = (DInt32)uLen;
    }
    DInt32 needLen = originLen;
    if (pprec >= 0)
    {
        if (needLen > pprec) needLen = pprec;
    }
    if (nWidth > 0)
    {
        if (nWidth < needLen) nWidth = needLen;
    }
    if (nWidth == 0) nWidth = needLen;
    DChar* pStr = _AllocFmtStr(pList, pNode, nWidth);
    if (pStr == nullptr)
    {
        _FreeSingleFmtNode(pNode);
        return nullptr;
    }
    DStdLib::memset(pStr, ' ', nWidth);
    if (D_HasBitSet(nFlags, D_LEFTJUST))
    {
        if (needLen > 0) DMemCopy(pStr, needLen, str, needLen);
    }
    else
    {
        if (needLen > 0) DMemCopy(pStr + (nWidth - needLen), needLen, str, needLen);
    }
    pNode->pStr = (DVoid*)pStr;
    pNode->nStrLen = nWidth;
    pNode->pNext = nullptr;

    return _AppendNode(pList, pNode);
}

// 栈内 UTF-16 -> UTF-8 转码辅助 (含完整代理对编码 + 孤立代理转 U+FFFD), 消除常规 %S 的 DStringA 堆分配
static DInt32 _EncodeUtf16UnitsToUtf8(const DWChar* wstr, DInt32 units, DChar* dst, DInt32 dstCap)
{
    DInt32 out = 0;
    for (DInt32 i = 0; i < units; ++i)
    {
        DUInt32 cp = (DUInt16)wstr[i];
        if (cp >= 0xD800u && cp <= 0xDBFFu)
        {
            if (i + 1 < units)
            {
                const DUInt32 lo = (DUInt16)wstr[i + 1];
                if (lo >= 0xDC00u && lo <= 0xDFFFu)
                {
                    cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                    ++i;
                }
                else
                {
                    cp = 0xFFFDu;
                }
            }
            else
            {
                cp = 0xFFFDu;
            }
        }
        else if (cp >= 0xDC00u && cp <= 0xDFFFu)
        {
            cp = 0xFFFDu;
        }

        if (cp < 0x80u)
        {
            if (out + 1 > dstCap) break;
            dst[out++] = (DChar)cp;
        }
        else if (cp < 0x800u)
        {
            if (out + 2 > dstCap) break;
            dst[out++] = (DChar)(0xC0u | (cp >> 6));
            dst[out++] = (DChar)(0x80u | (cp & 0x3Fu));
        }
        else if (cp < 0x10000u)
        {
            if (out + 3 > dstCap) break;
            dst[out++] = (DChar)(0xE0u | (cp >> 12));
            dst[out++] = (DChar)(0x80u | ((cp >> 6) & 0x3Fu));
            dst[out++] = (DChar)(0x80u | (cp & 0x3Fu));
        }
        else
        {
            if (out + 4 > dstCap) break;
            dst[out++] = (DChar)(0xF0u | (cp >> 18));
            dst[out++] = (DChar)(0x80u | ((cp >> 12) & 0x3Fu));
            dst[out++] = (DChar)(0x80u | ((cp >> 6) & 0x3Fu));
            dst[out++] = (DChar)(0x80u | (cp & 0x3Fu));
        }
    }
    return out;
}

// 宽字符串
DPrintNode* DStrFmt::AddNode_S(DPrintNode* pList, DWChar* wstr, DUInt32 nFlags, DInt32 nWidth, DInt32 pprec)
{
    nFlags &= ~D_FMT_PRIV_NODE_MASK;
    DUInt32 privFlag = 0;
    DPrintNode* pNode = _AllocFmtNode(pList, &privFlag);
    if (pNode == nullptr) return nullptr;
    pNode->type = DPrintNodeType::UTF16_STR;
    pNode->nFlags = nFlags | privFlag;
    pNode->nWidth = nWidth;
    pNode->nPresion = pprec;
    pNode->originValue = (DUInt64)(DUIntPtr)wstr;
    pNode->pStr = nullptr;
    static const DWChar kNullW[] = u"(null)";
    if (wstr == nullptr) wstr = (DWChar*)kNullW;
    if (nWidth < 0) nWidth = 0;
    if (nWidth > DSTRFMT_MAX_SPEC) nWidth = DSTRFMT_MAX_SPEC;
    DInt32 originLen;
    if (pprec >= 0)
    {
        originLen = 0;
        while (originLen < pprec && wstr[originLen] != 0)
            originLen++;
    }
    else
    {
        DSizeT uLen = DStdLib::wcslen(wstr);
        if (uLen > (DSizeT)(D_INT_MAX - 1))
        {
            _FreeSingleFmtNode(pNode);
            return nullptr;
        }
        originLen = (DInt32)uLen;
    }
    DInt32 needLen = originLen;
    if (pprec >= 0)
    {
        if (needLen > pprec) needLen = pprec;
    }
    if (nWidth > 0)
    {
        if (nWidth < needLen) nWidth = needLen;
    }
    if (nWidth == 0) nWidth = needLen;
    if (nWidth < needLen) nWidth = needLen;
    DInt32 padLen = nWidth - needLen;
    if (needLen > (D_INT_MAX - padLen - 1) / 3)
    {
        _FreeSingleFmtNode(pNode);
        return nullptr;
    }
    DInt32 maxUtf8Bytes = 3 * needLen;
    DInt32 bufBytes = padLen + maxUtf8Bytes + 1;
    DChar* pStr = _AllocFmtStr(pList, pNode, bufBytes);
    if (pStr == nullptr)
    {
        _FreeSingleFmtNode(pNode);
        return nullptr;
    }
    DStdLib::memset(pStr, ' ', bufBytes);
    DChar* dest = D_HasBitSet(nFlags, D_LEFTJUST) ? pStr : (pStr + padLen);
    DInt32 u8Len = (needLen > 0) ? _EncodeUtf16UnitsToUtf8(wstr, needLen, dest, maxUtf8Bytes) : 0;

    pNode->pStr = (DVoid*)pStr;
    pNode->nStrLen = padLen + u8Len;
    pNode->pNext = nullptr;

    return _AppendNode(pList, pNode);
}

// ---- 整数 → 栈缓冲 digit 串 (优化) ----
// AddNode_d/u/b/o/x/X 旧版经 DNumConv::XtoString 返 DStringA, 每个数值占位
// 符 1~4 次堆分配 (转换串 + sign/前缀的字符串拼接) — DPrintf/Format/日志的
// 每个 %d 都付一遍. 改为倒序生成进调用方栈缓冲 (零堆分配); digit 串内容与
// DNumConv 版逐字节一致 (0 → "0", 无前导零). 入参 end 指向缓冲区尾后,
// 返回 digit 串首指针, *outLen 为长度. 调用方缓冲 ≥ 80 字节 (64 bit 二进制
// + sign/0x 前缀余量).
static DChar* _U64ToChars(DChar* end, DUInt64 u, DUInt32 base, DBool bUpper, DInt32* outLen)
{
    if (base == 10)
    {
        // 最热的十进制路径收敛到全库唯一实现 DStdLib::U64ToDecChars
        // (两位查表, 除法减半); 输出与下面的通用逐位版逐字节一致。
        return DStdLib::U64ToDecChars(end, u, outLen);
    }
    static const DChar kLower[] = "0123456789abcdef";
    static const DChar kUpper[] = "0123456789ABCDEF";
    const DChar* digits = bUpper ? kUpper : kLower;
    DChar* p = end;
    if (u == 0)
    {
        *(--p) = '0';
    }
    else
    {
        while (u)
        {
            *(--p) = digits[u % base];
            u /= base;
        }
    }
    *outLen = (DInt32)(end - p);
    return p;
}

DPrintNode* DStrFmt::AddNode_b(DPrintNode* pList, DUInt64 val, DUInt32 nFlags, DInt32 nWidth, DInt32 nPrec)
{
    nFlags &= ~D_FMT_PRIV_NODE_MASK;
    DUInt32 privFlag = 0;
    DPrintNode* pNode = _AllocFmtNode(pList, &privFlag);
    if (pNode == nullptr) return nullptr;
    pNode->type = DPrintNodeType::BINARY;
    pNode->nFlags = nFlags | privFlag;
    pNode->nWidth = nWidth;
    pNode->nPresion = nPrec;
    pNode->originValue = (DUInt64)val;
    pNode->pStr = nullptr;
    pNode->pNext = nullptr;
    DChar buf[80];
    DChar* p = buf + 80;
    DInt32 len = 0;
    const DUInt64 v = D_HasBitSet(nFlags, D_INTMAX) ? val : (DUInt64)(DUInt32)val;
    if (!(nPrec == 0 && v == 0))
    {
        p = _U64ToChars(buf + 80, v, 2, false, &len);
    }
    DInt32 binPre = (D_HasBitSet(nFlags, D_LEADING_0X) && v != 0) ? 2 : 0;
    if (!_ApplyIntPad(pList, pNode, "0b", binPre, p, len, nFlags, nWidth, nPrec, nPrec))
    {
        _FreeSingleFmtNode(pNode);
        return nullptr;
    }

    return _AppendNode(pList, pNode);
}

DPrintNode* DStrFmt::AddNode_o(DPrintNode* pList, DUInt64 val, DUInt32 nFlags, DInt32 nWidth, DInt32 nPrec)
{
    nFlags &= ~D_FMT_PRIV_NODE_MASK;
    DUInt32 privFlag = 0;
    DPrintNode* pNode = _AllocFmtNode(pList, &privFlag);
    if (pNode == nullptr) return nullptr;
    pNode->type = DPrintNodeType::OCT;
    pNode->nFlags = nFlags | privFlag;
    pNode->nWidth = nWidth;
    pNode->nPresion = nPrec;
    pNode->originValue = val;
    pNode->pStr = nullptr;
    pNode->pNext = nullptr;
    DChar buf[80];
    DChar* p = buf + 80;
    DInt32 len = 0;
    const DUInt64 v = D_HasBitSet(nFlags, D_INTMAX) ? val : (DUInt64)(DUInt32)val;
    if (!(nPrec == 0 && v == 0))
    {
        p = _U64ToChars(buf + 80, v, 8, false, &len);
    }
    DInt32 minDigits = nPrec;
    if (D_HasBitSet(nFlags, D_LEADING_0X))
    {
        DBool firstIsZero = (nPrec > len) || (len > 0 && p[0] == '0');
        if (!firstIsZero) minDigits = len + 1;
    }
    if (!_ApplyIntPad(pList, pNode, nullptr, 0, p, len, nFlags, nWidth, nPrec, minDigits))
    {
        _FreeSingleFmtNode(pNode);
        return nullptr;
    }

    return _AppendNode(pList, pNode);
}

DPrintNode* DStrFmt::AddNode_d(DPrintNode* pList, DInt64 dec, DUInt32 nFlags, DInt32 nWidth, DInt32 nPrec)
{
    nFlags &= ~D_FMT_PRIV_NODE_MASK;
    DUInt32 privFlag = 0;
    DPrintNode* pNode = _AllocFmtNode(pList, &privFlag);
    if (pNode == nullptr) return nullptr;
    pNode->type = DPrintNodeType::DEC;
    pNode->nFlags = nFlags | privFlag;
    pNode->nWidth = nWidth;
    pNode->nPresion = nPrec;
    pNode->originValue = (DUInt64)dec;
    pNode->pStr = nullptr;
    pNode->pNext = nullptr;
    DChar buf[80];
    DChar* p = buf + 80;
    DInt32 len = 0;
    const DInt64 sVal = D_HasBitSet(nFlags, D_INTMAX) ? dec : (DInt64)(DInt32)dec;
    if (!(nPrec == 0 && sVal == 0))
    {
        const DUInt64 mag = (sVal < 0) ? ((DUInt64)0 - (DUInt64)sVal) : (DUInt64)sVal;
        p = _U64ToChars(buf + 80, mag, 10, false, &len);
    }
    DChar sign = 0;
    if (sVal < 0)
        sign = '-';
    else if (D_HasBitSet(nFlags, D_LEADINGPLUS))
        sign = '+';
    else if (D_HasBitSet(nFlags, D_LEADINGSPACE))
        sign = ' ';
    if (!_ApplyIntPad(pList, pNode, &sign, (sign != 0) ? 1 : 0, p, len, nFlags, nWidth, nPrec, nPrec))
    {
        _FreeSingleFmtNode(pNode);
        return nullptr;
    }

    return _AppendNode(pList, pNode);
}

DPrintNode* DStrFmt::AddNode_u(DPrintNode* pList, DUInt64 dec, DUInt32 nFlags, DInt32 nWidth, DInt32 nPrec)
{
    nFlags &= ~D_FMT_PRIV_NODE_MASK;
    DUInt32 privFlag = 0;
    DPrintNode* pNode = _AllocFmtNode(pList, &privFlag);
    if (pNode == nullptr) return nullptr;
    pNode->type = DPrintNodeType::UDEC;
    pNode->nFlags = nFlags | privFlag;
    pNode->nWidth = nWidth;
    pNode->nPresion = nPrec;
    pNode->originValue = (DUInt64)dec;
    pNode->pStr = nullptr;
    pNode->pNext = nullptr;
    DChar buf[80];
    DChar* p = buf + 80;
    DInt32 len = 0;
    const DUInt64 v = D_HasBitSet(nFlags, D_INTMAX) ? dec : (DUInt64)(DUInt32)dec;
    if (!(nPrec == 0 && v == 0))
    {
        p = _U64ToChars(buf + 80, v, 10, false, &len);
    }
    if (!_ApplyIntPad(pList, pNode, nullptr, 0, p, len, nFlags, nWidth, nPrec, nPrec))
    {
        _FreeSingleFmtNode(pNode);
        return nullptr;
    }

    return _AppendNode(pList, pNode);
}

DPrintNode* DStrFmt::AddNode_x(DPrintNode* pList, DUInt64 val, DUInt32 nFlags, DInt32 nWidth, DInt32 nPrec)
{
    nFlags &= ~D_FMT_PRIV_NODE_MASK;
    DUInt32 privFlag = 0;
    DPrintNode* pNode = _AllocFmtNode(pList, &privFlag);
    if (pNode == nullptr) return nullptr;
    pNode->type = DPrintNodeType::HEX;
    pNode->nFlags = nFlags | privFlag;
    pNode->nWidth = nWidth;
    pNode->nPresion = nPrec;
    pNode->originValue = (DUInt64)val;
    pNode->pStr = nullptr;
    pNode->pNext = nullptr;
    DChar buf[80];
    DChar* p = buf + 80;
    DInt32 len = 0;
    const DUInt64 v = D_HasBitSet(nFlags, D_INTMAX) ? val : (DUInt64)(DUInt32)val;
    if (!(nPrec == 0 && v == 0))
    {
        p = _U64ToChars(buf + 80, v, 16, false, &len);
    }
    DInt32 preLen = (D_HasBitSet(nFlags, D_LEADING_0X) && v != 0) ? 2 : 0;
    if (!_ApplyIntPad(pList, pNode, "0x", preLen, p, len, nFlags, nWidth, nPrec, nPrec))
    {
        _FreeSingleFmtNode(pNode);
        return nullptr;
    }

    return _AppendNode(pList, pNode);
}

DPrintNode* DStrFmt::AddNode_X(DPrintNode* pList, DUInt64 val, DUInt32 nFlags, DInt32 nWidth, DInt32 nPrec)
{
    nFlags &= ~D_FMT_PRIV_NODE_MASK;
    DUInt32 privFlag = 0;
    DPrintNode* pNode = _AllocFmtNode(pList, &privFlag);
    if (pNode == nullptr) return nullptr;
    pNode->type = DPrintNodeType::HEX;
    pNode->nFlags = nFlags | privFlag;
    pNode->nWidth = nWidth;
    pNode->nPresion = nPrec;
    pNode->originValue = (DUInt64)val;
    pNode->pStr = nullptr;
    pNode->pNext = nullptr;
    DChar buf[80];
    DChar* p = buf + 80;
    DInt32 len = 0;
    const DUInt64 v = D_HasBitSet(nFlags, D_INTMAX) ? val : (DUInt64)(DUInt32)val;
    if (!(nPrec == 0 && v == 0))
    {
        p = _U64ToChars(buf + 80, v, 16, true, &len);
    }
    DInt32 preLen = (D_HasBitSet(nFlags, D_LEADING_0X) && v != 0) ? 2 : 0;
    if (!_ApplyIntPad(pList, pNode, "0X", preLen, p, len, nFlags, nWidth, nPrec, nPrec))
    {
        _FreeSingleFmtNode(pNode);
        return nullptr;
    }

    return _AppendNode(pList, pNode);
}

static DBool _FormatFloatExpStackOrHeap(DPrintNode* pList, DPrintNode* pNode, DDouble db, DUInt32 nFlags, DInt32 nWidth,
                                        DInt32 prec, DBool upper)
{
    if (Double(db).IsSpecial())
    {
        return _ApplyFloatC99Raw(pList, pNode, db, nullptr, 0, nFlags, nWidth, prec, upper);
    }
    if (prec <= 100)
    {
        DChar stackBuf[256];
        DStringABuilder builder(stackBuf, (int)sizeof(stackBuf));
        const int flags = DoubleToStringConverter::UNIQUE_ZERO | DoubleToStringConverter::EMIT_POSITIVE_EXPONENT_SIGN;
        const DoubleToStringConverter converter(flags, "Infinity", "NaN", upper ? 'E' : 'e', -6, 21, 6, 0, 2);
        if (!converter.ToExponential(db, prec, &builder)) return false;
        const DInt32 len = builder.position();
        return _ApplyFloatC99Raw(pList, pNode, db, stackBuf, len, nFlags, nWidth, prec, upper);
    }
    DStringA dbstr =
        upper ? DNumConv::DoubletoStringE(db, (DUInt32)prec) : DNumConv::DoubletoStringe(db, (DUInt32)prec);
    return _ApplyFloatC99Raw(pList, pNode, db, dbstr.GetStr(), dbstr.GetDataLength(), nFlags, nWidth, prec, upper);
}

DPrintNode* DStrFmt::AddNode_e(DPrintNode* pList, DDouble db, DUInt32 nFlags, DInt32 nWidth, DInt32 nPrec)
{
    nFlags &= ~D_FMT_PRIV_NODE_MASK;
    DUInt32 privFlag = 0;
    DPrintNode* pNode = _AllocFmtNode(pList, &privFlag);
    if (pNode == nullptr) return nullptr;
    if (nWidth < 0) nWidth = 0;
    if (nWidth > DSTRFMT_MAX_SPEC) nWidth = DSTRFMT_MAX_SPEC;
    if (nPrec > DSTRFMT_MAX_SPEC) nPrec = DSTRFMT_MAX_SPEC;
    pNode->type = DPrintNodeType::EXP;
    pNode->nFlags = nFlags | privFlag;
    pNode->nWidth = nWidth;
    pNode->nPresion = (nPrec < 0 ? 6 : nPrec);
    pNode->originValue = DFloatKit::double_to_uint64(db);
    pNode->pStr = nullptr;
    pNode->pNext = nullptr;
    if (!_FormatFloatExpStackOrHeap(pList, pNode, db, nFlags, nWidth, pNode->nPresion, false))
    {
        _FreeSingleFmtNode(pNode);
        return nullptr;
    }

    return _AppendNode(pList, pNode);
}

DPrintNode* DStrFmt::AddNode_E(DPrintNode* pList, DDouble db, DUInt32 nFlags, DInt32 nWidth, DInt32 nPrec)
{
    nFlags &= ~D_FMT_PRIV_NODE_MASK;
    DUInt32 privFlag = 0;
    DPrintNode* pNode = _AllocFmtNode(pList, &privFlag);
    if (pNode == nullptr) return nullptr;
    if (nWidth < 0) nWidth = 0;
    if (nWidth > DSTRFMT_MAX_SPEC) nWidth = DSTRFMT_MAX_SPEC;
    if (nPrec > DSTRFMT_MAX_SPEC) nPrec = DSTRFMT_MAX_SPEC;
    pNode->type = DPrintNodeType::EXP;
    pNode->nFlags = nFlags | privFlag;
    pNode->nWidth = nWidth;
    pNode->nPresion = (nPrec < 0 ? 6 : nPrec);
    pNode->originValue = DFloatKit::double_to_uint64(db);
    pNode->pStr = nullptr;
    pNode->pNext = nullptr;
    if (!_FormatFloatExpStackOrHeap(pList, pNode, db, nFlags, nWidth, pNode->nPresion, true))
    {
        _FreeSingleFmtNode(pNode);
        return nullptr;
    }

    return _AppendNode(pList, pNode);
}

DPrintNode* DStrFmt::AddNode_g(DPrintNode* pList, DDouble db, DUInt32 nFlags, DInt32 nWidth, DInt32 nPrec)
{
    nFlags &= ~D_FMT_PRIV_NODE_MASK;
    DUInt32 privFlag = 0;
    DPrintNode* pNode = _AllocFmtNode(pList, &privFlag);
    if (pNode == nullptr) return nullptr;
    if (nWidth < 0) nWidth = 0;
    if (nWidth > DSTRFMT_MAX_SPEC) nWidth = DSTRFMT_MAX_SPEC;
    if (nPrec > DSTRFMT_MAX_SPEC) nPrec = DSTRFMT_MAX_SPEC;
    pNode->type = DPrintNodeType::SHORTEST;
    pNode->nFlags = nFlags | privFlag;
    pNode->nWidth = nWidth;
    pNode->nPresion = (nPrec < 0 ? 6 : nPrec);
    pNode->originValue = DFloatKit::double_to_uint64(db);
    pNode->pStr = nullptr;
    pNode->pNext = nullptr;
    // %g: 沿用 Dream 最短可往返表示, 直接写入栈缓冲避免堆分配
    DChar stackBuf[64];
    DStringABuilder builder(stackBuf, (int)sizeof(stackBuf));
    DoubleToStringConverter::EcmaScriptConverter().ToShortest(db, &builder);
    const DInt32 len = builder.position();
    if (len == 0 || !_ApplyFloatPad(pList, pNode, stackBuf, len, nFlags, nWidth))
    {
        _FreeSingleFmtNode(pNode);
        return nullptr;
    }

    return _AppendNode(pList, pNode);
}

DPrintNode* DStrFmt::AddNode_G(DPrintNode* pList, DDouble db, DUInt32 nFlags, DInt32 nWidth, DInt32 nPrec)
{
    nFlags &= ~D_FMT_PRIV_NODE_MASK;
    DUInt32 privFlag = 0;
    DPrintNode* pNode = _AllocFmtNode(pList, &privFlag);
    if (pNode == nullptr) return nullptr;
    if (nWidth < 0) nWidth = 0;
    if (nWidth > DSTRFMT_MAX_SPEC) nWidth = DSTRFMT_MAX_SPEC;
    if (nPrec > DSTRFMT_MAX_SPEC) nPrec = DSTRFMT_MAX_SPEC;
    pNode->type = DPrintNodeType::SHORTEST;
    pNode->nFlags = nFlags | privFlag;
    pNode->nWidth = nWidth;
    pNode->nPresion = nPrec;
    pNode->originValue = DFloatKit::double_to_uint64(db);
    pNode->pStr = nullptr;
    pNode->pNext = nullptr;
    DChar stackBuf[64];
    DStringABuilder builder(stackBuf, (int)sizeof(stackBuf));
    const int flags = DoubleToStringConverter::UNIQUE_ZERO | DoubleToStringConverter::EMIT_POSITIVE_EXPONENT_SIGN;
    const DoubleToStringConverter converter(flags, "Infinity", "NaN", 'E', -6, 21, 6, 0, 2);
    converter.ToShortest(db, &builder);
    const DInt32 len = builder.position();
    if (len == 0 || !_ApplyFloatPad(pList, pNode, stackBuf, len, nFlags, nWidth))
    {
        _FreeSingleFmtNode(pNode);
        return nullptr;
    }

    return _AppendNode(pList, pNode);
}

DPrintNode* DStrFmt::AddNode_f(DPrintNode* pList, DDouble db, DUInt32 nFlags, DInt32 nWidth, DInt32 nPrec)
{
    nFlags &= ~D_FMT_PRIV_NODE_MASK;
    DUInt32 privFlag = 0;
    DPrintNode* pNode = _AllocFmtNode(pList, &privFlag);
    if (pNode == nullptr) return nullptr;
    if (nWidth < 0) nWidth = 0;
    if (nWidth > DSTRFMT_MAX_SPEC) nWidth = DSTRFMT_MAX_SPEC;
    if (nPrec > DSTRFMT_MAX_SPEC) nPrec = DSTRFMT_MAX_SPEC;
    pNode->type = DPrintNodeType::FIXED;
    pNode->nFlags = nFlags | privFlag;
    pNode->nWidth = nWidth;
    pNode->nPresion = (nPrec < 0 ? 6 : nPrec);
    pNode->originValue = DFloatKit::double_to_uint64(db);
    pNode->pStr = nullptr;
    pNode->pNext = nullptr;
    DBool ok = false;
    if (Double(db).IsSpecial())
    {
        ok = _ApplyFloatC99Raw(pList, pNode, db, nullptr, 0, nFlags, nWidth, pNode->nPresion, false);
    }
    else if (pNode->nPresion <= 100)
    {
        DChar stackBuf[512];
        DStringABuilder builder(stackBuf, (int)sizeof(stackBuf));
        if (DoubleToStringConverter::EcmaScriptConverter().ToFixed(db, pNode->nPresion, &builder))
        {
            ok = _ApplyFloatC99Raw(pList, pNode, db, stackBuf, builder.position(), nFlags, nWidth, pNode->nPresion,
                                   false);
        }
    }
    else
    {
        DStringA dbstr = DNumConv::DoubletoStringF(db, (DUInt32)pNode->nPresion);
        ok = _ApplyFloatC99Raw(pList, pNode, db, dbstr.GetStr(), dbstr.GetDataLength(), nFlags, nWidth, pNode->nPresion,
                               false);
    }
    if (!ok)
    {
        _FreeSingleFmtNode(pNode);
        return nullptr;
    }

    return _AppendNode(pList, pNode);
}

DPrintNode* DStrFmt::AddNode_p(DPrintNode* pList, DVoid* ptr, DUInt32 nFlags, DInt32 nWidth, DInt32 nPrec)
{
    nFlags &= ~D_FMT_PRIV_NODE_MASK;
    DUInt32 privFlag = 0;
    DPrintNode* pNode = _AllocFmtNode(pList, &privFlag);
    if (pNode == nullptr) return nullptr;
    if (nWidth < 0) nWidth = 0;
    if (nWidth > DSTRFMT_MAX_SPEC) nWidth = DSTRFMT_MAX_SPEC;
    pNode->type = DPrintNodeType::ADDRESS;
    pNode->nFlags = nFlags | privFlag;
    pNode->nWidth = nWidth;
    pNode->nPresion = nPrec;
    pNode->originValue = (DUInt64)(DUIntPtr)ptr;
    pNode->pStr = nullptr;
    pNode->pNext = nullptr;

    // 64 位平台 (含 Windows LLP64) 完整保留 64-bit DUIntPtr 地址, 不再因未设 D_INTMAX 截断高 32 位!
    const DUInt64 addr = (sizeof(DVoid*) == 8 || D_HasBitSet(nFlags, D_INTMAX)) ? (DUInt64)(DUIntPtr)ptr
                                                                                : (DUInt64)(DUInt32)(DUIntPtr)ptr;
    DChar hexBuf[32];
    DInt32 strLen = 0;
    const DChar* pHex = _U64ToChars(hexBuf + sizeof(hexBuf), addr, 16, true, &strLen);

    DInt32 ptrLen = DSizeOf(DChar*) * 2;
    DInt32 bodyLen = (strLen > ptrLen) ? strLen : ptrLen;
    DInt32 needLen = (nWidth > bodyLen) ? nWidth : bodyLen;
    DInt32 spaces = needLen - bodyLen;
    DBool leftJust = D_HasBitSet(nFlags, D_LEFTJUST);
    pNode->nStrLen = needLen;
    pNode->pStr = _AllocFmtStr(pList, pNode, needLen);
    if (pNode->pStr == nullptr)
    {
        _FreeSingleFmtNode(pNode);
        return nullptr;
    }
    DChar* dst = (DChar*)pNode->pStr;
    if (!leftJust && spaces > 0)
    {
        DStdLib::memset(dst, ' ', spaces);
        dst += spaces;
    }
    DStdLib::memset(dst, '0', bodyLen - strLen);
    DMemCopy(dst + bodyLen - strLen, strLen, pHex, strLen);
    dst += bodyLen;
    if (leftJust && spaces > 0) DStdLib::memset(dst, ' ', spaces);

    return _AppendNode(pList, pNode);
}

DPrintNode* DStrFmt::AddNode_pct(DPrintNode* pList)
{
    DUInt32 privFlag = 0;
    DPrintNode* pNode = _AllocFmtNode(pList, &privFlag);
    if (pNode == nullptr) return nullptr;
    pNode->type = DPrintNodeType::PCT;
    pNode->pStr = (DVoid*)"%";
    pNode->nStrLen = 1;
    pNode->nFlags = privFlag;
    pNode->nWidth = 0;
    pNode->nPresion = 0;
    pNode->originValue = 0;
    pNode->pNext = nullptr;

    return _AppendNode(pList, pNode);
}

DPrintNode* DStrFmt::AddNode_n(DPrintNode* pList, DVoid* ptr, DUInt32 nFlags)
{
    nFlags &= ~D_FMT_PRIV_NODE_MASK;
    DUInt32 privFlag = 0;
    DPrintNode* pNode = _AllocFmtNode(pList, &privFlag);
    if (pNode == nullptr) return nullptr;
    pNode->type = DPrintNodeType::COUNT;
    pNode->pStr = nullptr;
    pNode->nStrLen = 0;
    pNode->nFlags = nFlags | privFlag;
    pNode->nWidth = 0;
    pNode->nPresion = 0;
    pNode->originValue = (DUInt64)(DUIntPtr)ptr;
    pNode->pNext = nullptr;

    return _AppendNode(pList, pNode);
}

DVoid DStrFmt::PrintNodeList(DPrintNode* pHead)
{
    DPrintNode* pCur = pHead;
    while (pCur != nullptr)
    {
        if (pCur->type == DPrintNodeType::HEAD)
        {
            DStdLib::print_static("HEAD->\n", 7);
        }
        else if (pCur->type == DPrintNodeType::TEXT)
        {
            DStdLib::print_static("TEXT:", 5);
            DStdLib::print_static((DCStr)pCur->pStr, pCur->nStrLen);
            DStdLib::print_static("->\n", 3);
        }
        else if (pCur->type == DPrintNodeType::CHAR)
        {
            DStdLib::print_static("CHAR:", 5);
            DStdLib::print_static((DCStr)pCur->pStr, pCur->nStrLen);
            DStdLib::print_static("->\n", 3);
        }
        else if (pCur->type == DPrintNodeType::WCHAR)
        {
            DStdLib::print_static("WCHAR:", 6);
            DStdLib::print_static((DCStr)pCur->pStr, pCur->nStrLen);
            DStdLib::print_static("->\n", 3);
        }
        else if (pCur->type == DPrintNodeType::ANSI_STR)
        {
            DStdLib::print_static("ANSISTR:", 8);
            DStdLib::print_static((DCStr)pCur->pStr, pCur->nStrLen);
            DStdLib::print_static("->\n", 3);
        }
        else if (pCur->type == DPrintNodeType::UTF16_STR)
        {
            DStdLib::print_static("UTF16_STR:", 10);
            DStdLib::print_static((DCStr)pCur->pStr, pCur->nStrLen);
            DStdLib::print_static("->\n", 3);
        }
        else if (pCur->type == DPrintNodeType::BINARY)
        {
            DStdLib::print_static("BINARY:", 7);
            DStdLib::print_static((DCStr)pCur->pStr, pCur->nStrLen);
            DStdLib::print_static("->\n", 3);
        }
        else if (pCur->type == DPrintNodeType::OCT)
        {
            DStdLib::print_static("OCT:", 4);
            DStdLib::print_static((DCStr)pCur->pStr, pCur->nStrLen);
            DStdLib::print_static("->\n", 3);
        }
        else if (pCur->type == DPrintNodeType::DEC)
        {
            DStdLib::print_static("DEC:", 4);
            DStdLib::print_static((DCStr)pCur->pStr, pCur->nStrLen);
            DStdLib::print_static("->\n", 3);
        }
        else if (pCur->type == DPrintNodeType::UDEC)
        {
            DStdLib::print_static("UDEC:", 5);
            DStdLib::print_static((DCStr)pCur->pStr, pCur->nStrLen);
            DStdLib::print_static("->\n", 3);
        }
        else if (pCur->type == DPrintNodeType::HEX)
        {
            DStdLib::print_static("HEX:", 4);
            DStdLib::print_static((DCStr)pCur->pStr, pCur->nStrLen);
            DStdLib::print_static("->\n", 3);
        }
        else if (pCur->type == DPrintNodeType::EXP)
        {
            DStdLib::print_static("EXP:", 4);
            DStdLib::print_static((DCStr)pCur->pStr, pCur->nStrLen);
            DStdLib::print_static("->\n", 3);
        }
        else if (pCur->type == DPrintNodeType::SHORTEST)
        {
            DStdLib::print_static("SHORTEST:", 9);
            DStdLib::print_static((DCStr)pCur->pStr, pCur->nStrLen);
            DStdLib::print_static("->\n", 3);
        }
        else if (pCur->type == DPrintNodeType::FIXED)
        {
            DStdLib::print_static("FIXED:", 6);
            DStdLib::print_static((DCStr)pCur->pStr, pCur->nStrLen);
            DStdLib::print_static("->\n", 3);
        }
        else if (pCur->type == DPrintNodeType::ADDRESS)
        {
            DStdLib::print_static("ADDRESS:", 8);
            DStdLib::print_static((DCStr)pCur->pStr, pCur->nStrLen);
            DStdLib::print_static("->\n", 3);
        }
        else if (pCur->type == DPrintNodeType::PCT)
        {
            DStdLib::print_static("PCT:", 4);
            DStdLib::print_static((DCStr)pCur->pStr, pCur->nStrLen);
            DStdLib::print_static("->\n", 3);
        }
        else if (pCur->type == DPrintNodeType::COUNT)
        {
            DStdLib::print_static("COUNT:", 6);
            //DStdLib::print_static((DCStr)pCur->pStr, pCur->nStrLen);
            DStdLib::print_static("->\n", 3);
        }
        pCur = pCur->pNext;
    }
    DStdLib::print_static("END\n", 4);
}

DVoid DStrFmt::FreeNodeList(DPrintNode* pHead)
{
    if (pHead == nullptr) return;
    const DBool isStackArena = D_HasBitSet(pHead->nFlags, D_FMT_PRIV_ARENA_STACK);
    // 先遍历并释放所有子节点的非内联载荷与溢出堆节点 (必须在释放 pHead/arena 之前完成!)
    DPrintNode* pCur = pHead->pNext;
    while (pCur != nullptr)
    {
        DPrintNode* pNext = pCur->pNext;
        _FreeSingleFmtNode(pCur);
        pCur = pNext;
    }
    pHead->pNext = nullptr;
    pHead->pStr = pHead;
    if (!isStackArena)
    {
        DFREE(pHead);
    }
}

DUInt32 DStrFmt::BufferLength(DPrintNode* pList)
{
    if (pList == nullptr || pList->nStrLen < 0) return 0;
    DPrintNode* pNode = pList->pNext;
    DUInt32 totalLen = 0;
    while (pNode != nullptr)
    {
        if (pNode->nStrLen < 0) return 0;
        if (totalLen > (DUInt32)D_INT_MAX - (DUInt32)pNode->nStrLen) return 0;
        totalLen += (DUInt32)pNode->nStrLen;
        pNode = pNode->pNext;
    }
    return totalLen;
}

// %n 写回: 目标宽度跟长度修饰走 (C99 §7.19.6.1p7)。
static DVoid _WriteCount(const DPrintNode* pNode, DInt32 n)
{
    DVoid* p = (DVoid*)(DUIntPtr)pNode->originValue;
    if (p == nullptr) return;
    if (D_HasBitSet(pNode->nFlags, D_CHARWIDTH))
        *(signed char*)p = (signed char)n;
    else if (D_HasBitSet(pNode->nFlags, D_HALFWIDTH))
        *(DInt16*)p = (DInt16)n;
    else if (D_HasBitSet(pNode->nFlags, D_INTMAX))
        *(DInt64*)p = (DInt64)n;
    else
        *(DInt32*)p = n;
}

DBool DStrFmt::PList2Buffer(DPrintNode* pList, DVoid* pBuf, DUInt32 nLen)
{
    if (pList == nullptr || pBuf == nullptr) return false;
    if (pList->nStrLen < 0 || (DUInt32)pList->nStrLen > nLen) return false;

    // 预检所有片段: 拒绝负长度节点与超界累加, 确保异常节点绝不回绕成 4GB 或留下半截写入 / %n 污染。
    DUInt32 checkTotal = 0;
    for (DPrintNode* pChk = pList->pNext; pChk != nullptr; pChk = pChk->pNext)
    {
        if (pChk->nStrLen < 0) return false;
        if (pChk->nStrLen > 0 && pChk->type != DPrintNodeType::COUNT && pChk->pStr == nullptr) return false;
        if ((DUInt32)pChk->nStrLen > nLen - checkTotal) return false;
        checkTotal += (DUInt32)pChk->nStrLen;
    }

    DPrintNode* pNode = pList->pNext;
    DChar* pDst = (DChar*)pBuf;
    DUInt32 written = 0;
    while (pNode != nullptr)
    {
        if (pNode->type == DPrintNodeType::COUNT)
        {
            _WriteCount(pNode, (DInt32)written);
        }
        else
        {
            const DUInt32 nCopy = (DUInt32)pNode->nStrLen;
            if (nCopy > 0)
            {
                DMemCopy(pDst + written, nLen - written, pNode->pStr, nCopy);
                written += nCopy;
            }
        }
        pNode = pNode->pNext;
    }
    return true;
}

DBool DStrFmt::PList2BufferTrunc(DPrintNode* pList, DVoid* pBuf, DUInt32 nLen)
{
    // C99 §7.19.6.5 截断与探针 (pBuf==nullptr && nLen==0) 语义:
    //   - 任一节点负长度直接拒绝返回 false;
    //   - 最多写出 nLen 字节 (不写 NUL), %n 写入理论已格式化总字符数 virtualPos。
    if (pList == nullptr || pList->nStrLen < 0) return false;
    if (pBuf == nullptr && nLen > 0) return false;

    DInt32 checkVirtual = 0;
    for (DPrintNode* pChk = pList->pNext; pChk != nullptr; pChk = pChk->pNext)
    {
        if (pChk->nStrLen < 0) return false;
        if (pChk->nStrLen > 0 && pChk->type != DPrintNodeType::COUNT && pChk->pStr == nullptr) return false;
        if (pChk->nStrLen > D_INT_MAX - checkVirtual) return false;
        checkVirtual += pChk->nStrLen;
    }

    DPrintNode* pNode = pList->pNext;
    DChar* pDst = (DChar*)pBuf;
    DUInt32 written = 0;
    DInt32 virtualPos = 0;
    while (pNode != nullptr)
    {
        if (pNode->type == DPrintNodeType::COUNT)
        {
            _WriteCount(pNode, virtualPos);
        }
        else
        {
            const DUInt32 segLen = (DUInt32)pNode->nStrLen;
            const DUInt32 rem = nLen - written;
            const DUInt32 nCopy = (segLen < rem) ? segLen : rem;
            if (nCopy > 0)
            {
                DMemCopy(pDst + written, rem, pNode->pStr, nCopy);
                written += nCopy;
            }
            virtualPos += pNode->nStrLen;
        }
        pNode = pNode->pNext;
    }
    return true;
}
