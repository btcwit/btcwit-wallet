//
//  DStrFmt.h
//
//  Created by BTCWit Contributors on 04/05/2022 for Dream.
//  Copyright 2022. All rights reserved.
//
//  printf / snprintf 的核心格式解析与字符串生成引擎. 完全 Dream 内部实现,
//  不依赖 libc 的 vsnprintf, 跨平台位精度一致.
//
//  设计:
//    格式串 → FmtStr2List → 链表 (每节点 = 一个 fmt spec 或 raw text)
//                          → BufferLength 算总长 → PList2Buffer 写入
//
//  调用方:
//    上层 DStdLib::snprintf 是薄包装, 内部做这 4 步. DStrFmt 直接调主要给
//    自定义 sink (例如 写文件 / 网络 / 内存池) 用 — 可以遍历链表分段输出.
//
//  支持的 spec (与 C99 §7.19.6.1 对齐 + 扩展):
//    flags     : - + 空格 # 0
//    width     : 整数 或 * (从参数取)
//    precision : 整数 或 * (从参数取)
//    intsize   : h l ll j z t I I64 I32  (l + ll = lll? no — 只 ll)
//    spec      : c C s S b o d i u x X e E g G f p % n
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

// ----------------------------------------------------------------------------
// DPrintNodeType — 链表节点类型, 每种对应一个 fmt spec.
//
// 作用: PList2Buffer 按 type 决定怎么写 (含 COUNT 的 %n writeback 路径).
// ----------------------------------------------------------------------------
enum class DPrintNodeType
{
    TEXT = 0,        //普通文本 (% 之外的部分)
    CHAR = 1,        //%c  — 单字节字符
    WCHAR = 2,       //%C  — 宽字符 (MS 扩展)
    ANSI_STR = 3,    //%s  — ANSI 字符串
    UTF16_STR = 4,   //%S  — UTF-16 字符串 (MS 扩展)
    BINARY = 5,      //%b  — 二进制 (glibc 扩展)
    OCT = 6,         //%o  — 八进制
    DEC = 7,         //%d/%i — 有符号十进制
    UDEC = 8,        //%u  — 无符号十进制
    HEX = 9,         //%x  — 小写十六进制
    HEXU = 10,       //%X  — 大写十六进制
    EXP = 11,        //%e  — 小写科学计数法
    EXPU = 12,       //%E  — 大写科学计数法
    SHORTEST = 13,   //%g  — 最短表示 (e/f 取短)
    SHORTESTU = 14,  //%G
    FIXED = 15,      //%f  — 定点表示
    ADDRESS = 16,    //%p  — 指针 (16/8 位十六进制)
    PCT = 17,        //%%  — 字面 %
    COUNT = 18,      //%n  — 当前写入了多少字符 (writeback to int*)
    HEAD             // 链表头 sentinel
};

// ----------------------------------------------------------------------------
// Flag bitmask — 解析 flags ([-+ #0]) 后写到 DPrintNode::nFlags.
// 同时也用于 IntSize 标记 (D_INTMAX / D_HALFWIDTH 复用 flag 字段).
// ----------------------------------------------------------------------------
#define D_LEFTJUST 1      //%- 左对齐
#define D_LEADINGPLUS 2   //%+ 正号强制
#define D_LEADINGSPACE 4  //%' ' 正号位置加空格
#define D_LEADING_0X 8    //%# 进制前缀 (0x / 0X / 0)
#define D_LEADINGZERO 16  //%0 zero-padding (与左对齐互斥)
#define D_INTMAX 32       //for Int64 (ll/j/I64/L; 单个 l 在 LP64 上; z/t 在 64 位上)
#define D_HALFWIDTH 64    //for Int16 (h)
#define D_CHARWIDTH 128   //for Int8 (hh)
#define D_LONGDOUBLE 256  //for long double (L, 浮点转换)
#define D_LONGWIDTH 512   //for single l (%ls / %lc 宽串与宽字符)

// ----------------------------------------------------------------------------
// DPrintNode — 解析后的链表节点.
//
// 作用: 每个 fmt spec / raw text 都生成一个节点. 链表头是 HEAD sentinel,
//   pStr 指向尾节点 (用于 O(1) append), nStrLen 是已累计总字节数.
// 字段含义:
//   type        — DPrintNodeType
//   pStr        — 头节点指尾节点; 其它节点指本节点的字符串内容 (已转好)
//   nStrLen     — 头节点 = 总长; 其它节点 = 本节点的字节数
//   nFlags      — 本 spec 的 flag bitmask
//   nWidth      — 字段宽度 (含 padding)
//   nPresion    — 精度 (-1 = 未指定)
//   originValue — 原始参数值 (用 DUInt64 兼容 int/ptr/float bits)
//   pNext       — 链表下一节点
// ----------------------------------------------------------------------------
typedef struct _DPrintNode
{
    DPrintNodeType type;  // 节点类型，14种
    DVoid* pStr;          // 转换之后的原始字符串
    DInt32 nStrLen;       // 转换之后的原始字符串长度
    DUInt32 nFlags;
    DInt32 nWidth;
    DInt32 nPresion;
    DUInt64 originValue;
    struct _DPrintNode* pNext;
} DPrintNode;
// 头节点的特殊含义
// pStr 指向链表的尾巴
// nStrLen 为整个字符串的长度
// nFlags nWidth nPresion originValue 均为0
// pNext 指向下个节点

// ----------------------------------------------------------------------------
// DStrFmtArena — 内联固定容量节点与草稿池 (16 节点 + 512B 载荷缓冲).
//
// 作用: 让 99% 的 snprintf / fmtlen / printf / Format 调用在栈上零堆分配完成;
//   超出 16 个格式片段或 512 字节载荷时自动溢出到 DALLOC, FreeNodeList 统一回收。
//   head 位于偏移 0 (standard-layout 首成员), 与 DPrintNode* 无缝互转。
// ----------------------------------------------------------------------------
#define D_STRFMT_INLINE_NODES 16
#define D_STRFMT_INLINE_CHARS 512

typedef struct _DStrFmtArena
{
    DPrintNode head;
    DInt32 nodeUsed;
    DInt32 charUsed;
    DPrintNode inlineNodes[D_STRFMT_INLINE_NODES];
    DChar inlineChars[D_STRFMT_INLINE_CHARS];
} DStrFmtArena;

// ----------------------------------------------------------------------------
// DStrFmt — printf 引擎的全部静态接口.
//
// 作用: 把格式串 + 参数解析成链表, 再调 PList2Buffer 把链表内容拼到 buffer.
//   上层 DStdLib::snprintf / DStdLib::vsnprintf 都是薄包装.
// 实现:
//   - FmtStr2List 内部循环找 '%', 调 ReadFlags/Width/Precision/IntSize/Placement
//     分阶段消费格式串. 每个 spec 立即生成节点 (字符串已转好), 没有惰性求值.
//   - AddNode_<spec> 系列负责把具体类型的值转字符串, 应用 width / precision /
//     padding / sign / 进制前缀.
//   - PList2Buffer 顺序遍历链表 memcpy 到 buffer, 遇 COUNT (%n) 把当前 cursor
//     offset 写回 ptr.
// 例 (顶层):
//   DChar buf[64];
//   DStdLib::snprintf(buf, 64, "x=%d, y=%.3f", 42, 3.14);
//   // → "x=42, y=3.140"
// 例 (直接调链表):
//   DPrintNode* p = DStrFmt::FmtStr2List("err %d at %s", code, file);
//   DUInt32 n = DStrFmt::BufferLength(p);
//   DChar* buf = (DChar*)DALLOC(n);
//   DStrFmt::PList2Buffer(p, buf, n);
//   DStrFmt::FreeNodeList(p);
// ----------------------------------------------------------------------------
class DAPI DStrFmt
{
public:
    // 入口 — 把格式串 + 可变参数解析成链表. 返头节点, 调用方负责 FreeNodeList.
    // 分配或转换失败返 nullptr, 已创建的节点全部释放; 不返回部分成功的链表。
    // 支持所有 %[-+ #0][*|num].[*|num][h|l|ll|j|z|t|I|I64|I32][cCsSbodiuxXeEgGfp%n].
    static DPrintNode* FmtStr2List(DCStr format, ...);
    // 同上, 但参数从 va_list 来 (给 vsnprintf 用).
    static DPrintNode* FmtStr2ListVA(DCStr format, DVAList& va);
    // 栈内联 Arena 入口 — 99% 常见调用零堆分配; 返回 &pArena->head (失败返 nullptr 且内部已清理溢出块).
    // 成功使用完毕后仍调用 FreeNodeList(pHead) 以释放可能溢出的超长节点/载荷 (栈 Arena 自身不会被 DFREE).
    static DPrintNode* FmtStr2ArenaVA(DStrFmtArena* pArena, DCStr format, DVAList& va);

    // 以下函数用于解析 %[flags][width].[precision][intsize][placement]
    // 支持这些 %[-+ #0][*|num].[*|num][h|l|ll|j|z|t|I|I64|I32][cCsSbodiuxXeEgGfp%n]

    // 消费 flag 段 ([-+ #0]), 累加到 *pflag. 返跳过 flag 后的位置.
    static DChar* ReadFlags(DChar* pCur, DUInt32* pflag);  // 支持5种flag
    // 消费 width 段 (整数 或 '*'). 返跳过后的位置. '*' 时从 va 取, 实参为负时 *pwidth 也是负的 (C99: 负宽度 =
    // '-' 标志 + 绝对值, 由调用方 FmtStr2ListVA 转成 D_LEFTJUST —— 这里拿不到 flag)。
    static DChar* ReadWidth(DChar* pCur, DInt32* pwidth, DVAList& va);  // 可能来自输入
    // 消费 precision 段 ('.' + 整数 或 '*'). 返跳过后的位置. 未指定时 *pprec=-1.
    static DChar* ReadPrecision(DChar* pCur, DInt32* pprec, DVAList& va);  // 可能来自输入
    // 消费 intsize 段 (hh/h/l/ll/L/j/z/t/I/I64/I32), 写入 flag 的 D_CHARWIDTH/D_HALFWIDTH/D_INTMAX/D_LONGDOUBLE 位.
    // 单个 l 跟着 long 的宽度走 (LP64 64 位 / Windows 与 32 位平台 32 位)。
    static DChar* ReadIntSize(DChar* pCur, DUInt32* pflag);
    // 消费最终 spec 字符 (c/s/d/f 等), 调对应 AddNode_<spec> 生成节点.
    // Placement 读好后，加到 pList 中，返回最新的扫描起始地址
    static DChar* ReadPlacement(DPrintNode* pList, DChar* pCur, DVAList& va, DUInt32 flag, DInt32 width, DInt32 nPrec);

    // 有20种placement，每一种在添加的同时，就做好字符串转换的工作
    // 加到 pList 中，并返回新增节点

    // TEXT 节点 — 格式串中两个 % 之间的 raw text. pStr 直接指向原 format,
    // 不拷贝 (FreeNodeList 不会 free).
    static DPrintNode* AddNode_t(DPrintNode* pList, DChar* start, DChar* end);
    // %c — 单字节字符. nWidth>0 时左/右对齐 padding.
    static DPrintNode* AddNode_c(DPrintNode* pList, DChar ch, DUInt32 nFlags, DInt32 nWidth);
    // %C — 宽字符 (UTF-16). 直接截断到 ANSI byte (MS 行为).
    static DPrintNode* AddNode_C(DPrintNode* pList, DWChar wch, DUInt32 nFlags, DInt32 nWidth);
    // %s — ANSI 字符串. NULL → "(null)". precision 限截长.
    static DPrintNode* AddNode_s(DPrintNode* pList, DChar* str, DUInt32 nFlags, DInt32 nWidth, DInt32 nPrec);
    // %S — UTF-16 字符串. NULL → u"(null)". 内部 UCS2→GBK 转换.
    static DPrintNode* AddNode_S(DPrintNode* pList, DWChar* wstr, DUInt32 nFlags, DInt32 nWidth, DInt32 nPrec);

    // %b/%B — 二进制 (glibc 扩展). 输出 "10110" 风格.
    static DPrintNode* AddNode_b(DPrintNode* pList, DUInt64 val, DUInt32 nFlags, DInt32 nWidth, DInt32 nPrec);
    // %o — 八进制. # flag 加 "0" 前缀.
    static DPrintNode* AddNode_o(DPrintNode* pList, DUInt64 val, DUInt32 nFlags, DInt32 nWidth, DInt32 nPrec);
    // %d/%i — 有符号十进制. + flag 强制 sign, ' ' flag 正数前置空格.
    static DPrintNode* AddNode_d(DPrintNode* pList, DInt64 dec, DUInt32 nFlags, DInt32 nWidth, DInt32 nPrec);  // 同i
    // %u — 无符号十进制.
    static DPrintNode* AddNode_u(DPrintNode* pList, DUInt64 dec, DUInt32 nFlags, DInt32 nWidth, DInt32 nPrec);
    // %x — 小写十六进制. # flag 加 "0x" 前缀.
    static DPrintNode* AddNode_x(DPrintNode* pList, DUInt64 val, DUInt32 nFlags, DInt32 nWidth, DInt32 nPrec);
    // %X — 大写十六进制. # flag 加 "0X" 前缀.
    static DPrintNode* AddNode_X(DPrintNode* pList, DUInt64 val, DUInt32 nFlags, DInt32 nWidth, DInt32 nPrec);

    // %e — 小写科学计数法 (1.234e+05).
    static DPrintNode* AddNode_e(DPrintNode* pList, DDouble db, DUInt32 nFlags, DInt32 nWidth, DInt32 pprec);
    // %E — 大写 (1.234E+05).
    static DPrintNode* AddNode_E(DPrintNode* pList, DDouble db, DUInt32 nFlags, DInt32 nWidth, DInt32 pprec);
    // %g — e 和 f 中较短者.
    static DPrintNode* AddNode_g(DPrintNode* pList, DDouble db, DUInt32 nFlags, DInt32 nWidth, DInt32 pprec);
    // %G — 大写 %g.
    static DPrintNode* AddNode_G(DPrintNode* pList, DDouble db, DUInt32 nFlags, DInt32 nWidth, DInt32 pprec);
    // %f — 定点表示 (123.45).
    static DPrintNode* AddNode_f(DPrintNode* pList, DDouble db, DUInt32 nFlags, DInt32 nWidth, DInt32 pprec);

    // %p — 指针. 默认按字宽 zero-pad (32-bit 8 位 / 64-bit 16 位 hex).
    static DPrintNode* AddNode_p(DPrintNode* pList, DVoid* ptr, DUInt32 nFlags, DInt32 nWidth, DInt32 pprec);
    // %% — 字面单个 '%'.
    static DPrintNode* AddNode_pct(DPrintNode* pList);
    // %n — 把当前已写 cursor offset 写回 ptr (C99 §7.19.6.1). 不占输出空间. 写回宽度按 nFlags 的长度修饰:
    // hh → 1 字节, h → 2, 无 → 4 (int), D_INTMAX (ll / j / LP64 的 l / 64 位的 z t) → 8。
    static DPrintNode* AddNode_n(DPrintNode* pList, DVoid* ptr, DUInt32 nFlags = 0);

    // 打印链表内容到 stdout (debug).
    static DVoid PrintNodeList(DPrintNode* pList);
    // 总字符数 (= 头节点的 nStrLen). 用于 caller 预分配 buffer.
    static DUInt32 BufferLength(DPrintNode* pList);
    // 释放整个链表 (每个节点的 pStr 按 type 决定是否 free).
    static DVoid FreeNodeList(DPrintNode* pList);
    // 链表内容拼到 pBuf (容量 nLen). nLen < BufferLength 返 false 不写.
    // 内部识别 COUNT 节点做 %n writeback.
    static DBool PList2Buffer(DPrintNode* pList, DVoid* pBuf, DUInt32 nLen);
    // C99 §7.19.6.5 截断语义: nLen 不足时尽量写满 nLen 字节 (不写 NUL), 而非
    // 整体拒绝. DStdLib::vsnprintf 用它走 truncation 路径. 调用方负责写 NUL.
    // 返回值只说明链表有效 (总长为负时返 false), 不说明截没截断 —— 要知道就拿 BufferLength(p) 跟 nLen 比
    // (vsnprintf 就这么做; 台账 §5.6)。
    static DBool PList2BufferTrunc(DPrintNode* pList, DVoid* pBuf, DUInt32 nLen);

    D_DISALLOW_ALL_DEFAULT(DStrFmt)
};
