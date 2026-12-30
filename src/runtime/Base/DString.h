//
//  DString.h
//
//  Created by BTCWit Contributors on 06/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//
//  Dream 字符串类家族:
//    DStringA      — ANSI (单字节 char). 引用计数 + COW + SSO. UTF-8 safe.
//    DString       — UCS-2 wide string (DWChar = char16_t). 同样 COW.
//    DStringSSO    — small-string optimization 版 DString (< 16 chars 内联存).
//    DStringRefA   — DStringA 的不可修改视图 (ptr+len, no ownership).
//    DStringRef    — DString 的不可修改视图.
//    DStringABuilder — 高效拼接的 builder (Doubleto* 内部用).
//
//  设计要点:
//    - 内部 prefix layout: [refcount nDataLength nAllocLength | data... NUL]
//      GetStr() 返指向 data 的指针, 与 C 字符串 1:1 兼容.
//    - 拷贝/赋值 O(1) refcount inc; 修改触发 CopyBeforeWrite.
//    - GetStringRef() 返不带 refcount 的 view, 给 string-key map 用.
//    - Format / Format2 — printf-style 拼接, 内部走 DStrFmt.
//
//  典型用法:
//    DStringA s = "hello";
//    s += " world";                    // "hello world"
//    s.Replace("world", "C++");        // "hello C++"
//    if (s.Find("C") >= 0) { ... }
//    DString u = u"中文";
//    DStringA utf8 = u.ToUTF8();
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DStdLib.h"
#include "Base/DVector.h"

class DBuffer;
class DString;
class DStringRefA;  // 完整定义在 DStringA 类之后，DStringA 只用到名字
class DStringRef;   // 完整定义在 DString 类之后，DString / DStringSSO 只用到名字

struct DStringDataA
{
    DAtomInt32 nRefs;
    DInt32 nDataLength;   //in char count
    DInt32 nAllocLength;  //in char count

    DChar* data()
    {
        return (DChar*)(this + 1);
    }
};

//DStringDataA(12)+StringA(n)+\0(1)

// ----------------------------------------------------------------------------
// DStringA — ANSI / UTF-8 字符串. 引用计数 + COW.
//
// 内存布局: [DStringDataA header | data... '\0']
//                                 ^-- m_pchData 指这里 (= GetStr() 返这个)
//
// 对外接口与 ATL CString / MFC CStringA 类似, 大多数 method 同名同语义.
// 拷贝构造 / operator= 是 O(1) refcount 共享; 修改时触发 CopyBeforeWrite.
// 不同实例可跨线程共享、复制缓冲; 同一实例并发修改需外部同步。LockBuffer 不是互斥锁。
// ----------------------------------------------------------------------------
class DAPI DStringA
{
public:
    DStringA();
    ~DStringA();
    DStringA(DCStr lpsz);
    DStringA(DCStr lpsz, DInt32 len);
    DStringA(DChar ch, DInt32 nRepeat = 1);
    DStringA(const DStringA& stringSrc);
    DStringA(DStringA&& stringSrc) noexcept;  // C++11 move ctor — 接管指针，免去原子 refcount 读改写

    //Attribute — 元数据查询.
    DInt32 GetRefCount() const;     // 当前 refcount (调试用)
    DInt32 GetDataLength() const;   // 字节长度 (不含 NUL)
    DInt32 GetLength() const        // GetDataLength 别名 (与 DStringRefA / MFC CString 对齐)
    {
        return GetDataLength();
    }
    DInt32 GetAllocLength() const;  // 分配容量 (可能 > DataLength)
    DChar* GetStr() const;          // 内部 buffer 指针, NUL 结尾
    operator const DChar*() const;  // 隐式转 const char* (= GetStr)

    //operator = — 赋值. 触发 COW.
    DStringA& operator=(DChar c);
    DStringA& operator=(DChar* lpsz);
    DStringA& operator=(const DChar* lpsz);
    DStringA& operator=(const DStringA& stringSrc);
    DStringA& operator=(DStringA&& stringSrc) noexcept;

    //Ref — 引用计数控制. 一般不直接调, 拷贝构造自动处理.
    DVoid Init();               // 重置到 null sentinel
    DVoid AddRef();             // 显式 refcount++
    DVoid Release();            // 显式 refcount--, 0 时 free
    DVoid Attach(DChar* pStr);  // 接管外部 buffer (须 layout 兼容)
    DVoid Detach();             // 与 Attach 配对的借用: 只清空本对象, 不动引用计数
    DBool IsNull() const;       // 是否指向 sentinel _nullStringA
    DVoid Null();               // 强制设为 null

    //Print — debug 输出.
    DVoid Print() const;
    DVoid PrintIt() const;  // Print 别名
    DVoid Dump() const;     // 打印 + hex bytes

    //Operations — 字符级访问 + 状态查询.
    DChar GetAt(DInt32 nIndex) const;  // 读单字符. 越界 0.
    DChar operator[](DInt32 nIndex) const;
    DVoid SetAt(DInt32 nIndex, DChar ch);         // 写单字符. 触发 COW.
    DVoid SetStr(const DChar* lpsz, DInt32 len);  // 覆盖整串.
    DUInt32 CalStrLen() const;                    // 实际 strlen (= GetDataLength)
    DBool IsEmpty() const;                        // DataLen == 0 (including NULL and "")
    DVoid Empty();                                // Release or =""

    DBool StartWith(DCStr lpStr) const;
    // 现代化的视图版查询：一个签名同时吃 const char* 字面量、const DStringA&
    // 和 (buf, len) 三种入口（DStringRefA 隐式 ctor），全部零 alloc。
    // 注意: DStringRefA 不持有底层内存所有权; 若本 DStringA 独占 (nRefs==1) 且随后扩容/修改/析构,
    // 视图立即悬垂。Find / Append 等同时提供 const DStringA& 与 DStringRefA 重载以消除隐式转换歧义。
    DStringRefA AsRef() const;                   // 零拷贝 view (生命周期受限于本缓冲)
    DBool StartsWith(DStringRefA prefix) const;  // 修了 StartWith 的 OOB 读
    DBool EndsWith(DStringRefA suffix) const;
    DBool Contains(DStringRefA needle) const;
    DBool Split(DChar c, DStringA& part1, DStringA& part2) const;

    // 内嵌 NUL (台账 §5.8): Append(p, n) 允许串里有 NUL, 但下面这些走的是以 NUL 结尾的 DStdLib 函数, 只处理到第一个
    // NUL 为止 —— SpanIncluding / SpanExcluding / MakeUpper / MakeLower / MakeReverse / Find (字符、子串) / ReverseFind /
    // FindOneOf。按长度处理、不受内嵌 NUL 影响的: Left / Mid / Right、两个 Replace、operator==。
    // 子串 — 返回新 DStringA (refcount 共享 with COW).
    DStringA Left(DInt32 nCount) const;                      // 前 N 字符
    DStringA Mid(DInt32 nFirst, DInt32 nCount) const;        // 从 nFirst 起 nCount 字符
    DStringA Mid(DInt32 nFirst) const;                       // 从 nFirst 到末尾
    DStringA Right(DInt32 nCount) const;                     // 末尾 N 字符
    DStringA SpanIncluding(const DChar* lpszCharSet) const;  // strspn equivalent
    DStringA SpanExcluding(const DChar* lpszCharSet) const;  // strcspn equivalent

    // 大小写 / 反转 in-place. 触发 COW.
    DVoid MakeUpper();    // ASCII 转大写
    DVoid MakeLower();    // ASCII 转小写
    DVoid MakeReverse();  // 反转

    // 查找 — 返 index, -1 没找到.
    DInt32 Find(DChar ch) const;                       // 第一次出现
    DInt32 ReverseFind(DChar ch) const;                // 最后一次
    DInt32 Find(DChar ch, DInt32 nStart) const;        // 从 nStart 起找
    DInt32 FindOneOf(const DChar* lpszCharSet) const;  // CharSet 任一字符
    DInt32 Find(const DChar* lpszSub) const;           // 子串 (C 字符串, 遇内嵌 NUL 停)
    DInt32 Find(const DChar* lpszSub, DInt32 nStart) const;
    DInt32 Find(const DStringA& sub, DInt32 nStart = 0) const;
    DInt32 Find(DStringRefA sub, DInt32 nStart = 0) const;  // 视图子串 (按显式长度, 支持内嵌 NUL)
    DInt32 FindNoCase(const DChar* lpszSub, DInt32 nStart = 0) const;
    DInt32 FindNoCase(const DStringA& sub, DInt32 nStart = 0) const;
    DInt32 FindNoCase(DStringRefA sub, DInt32 nStart = 0) const;

    // 替换 / 删除. 返替换的次数.
    DInt32 Replace(DChar chOld, DChar chNew);
    DInt32 Replace(const DChar* lpszOld, const DChar* lpszNew);
    DInt32 Remove(DChar chRemove);  // 删除所有 chRemove

    // 修改 — 触发 COW.
    DInt32 Insert(DInt32 nIndex, DChar ch);           // 插单字符. 返新长度.
    // 插字符串。pstr 允许指进本串自己的缓冲区 (s.Insert(0, s.GetStr())):
    // 内部会先把源拷一份 (2026-09 Base review §2.9 修的 use-after-free)。
    DInt32 Insert(DInt32 nIndex, const DChar* pstr);
    DInt32 Delete(DInt32 nIndex, DInt32 nCount = 1);  // 删 nCount 字符. 返新长度.
    DStringA& Append(DInt32 n);                       // 拼接 int (转字符串)
    DStringA& Append(DChar* pStr);                    // 拼接 C 字符串
    DStringA& Append(const DChar* pStr);
    DStringA& Append(const DChar* pStr, DInt32 nLen);  // 拼接定长片段 (可含 NUL, 不要求终止符)
    DStringA& Append(const DStringA& str);             // 拼接 DStringA (保留内嵌 NUL)
    DStringA& Append(DStringRefA ref);                 // 拼接视图切片 (零临时分配)

    // Trim / Remove / Replace(ch): 单字节目标 (空白、chTarget、chRemove) 逐字节处理 —— 目标是 ASCII 时, UTF-8
    // 多字节字符的字节 (都 >= 0x80) 不会被误中; 目标集合 (lpszTargets) 按 UTF-8 字符整体匹配, 多字节目标只
    // 匹配完整字符。空串上都是无操作。(2026-09-25 以前按 GBK 双字节规则走, UTF-8 下会越过串尾, 见 CHANGELOG)
    DVoid TrimLeft();
    DVoid TrimRight();
    DVoid TrimLeft(DChar chTarget);
    DVoid TrimLeft(const DChar* lpszTargets);
    DVoid TrimRight(DChar chTarget);
    DVoid TrimRight(const DChar* lpszTargetList);

    // Chain helpers — 返回 *this, 可链式调用. 等价 TrimLeft() + TrimRight().
    //   DStringA s = ...; s.Trim().MakeUpper(); // 链
    // 不修改 default whitespace 集 (空格 + \t\n\r\v\f).
    DStringA& Trim();
    DStringA& Trim(DChar chTarget);  // 同 TrimLeft(c) + TrimRight(c)
    DStringA& Trim(const DChar* lpszTargets);

    // SplitAll: 按 separator 切分 string, 写入 out[] 数组. 返回写入 segment 数.
    //   "a,b,c"  + ',' → ["a", "b", "c"], return 3
    //   "a,,b"   + ',' → ["a", "", "b"], return 3   (保留空 segment)
    //   ""       + ',' → ["" ], return 1
    //   maxOut: out[] 容量上限; 输入 segments > maxOut 时丢后续 + 返 maxOut.
    // 字符串本身不修改.
    DInt32 SplitAll(DChar separator, DStringA* out, DInt32 maxOut) const;

    DVoid Reserve(DUInt32 charCount);
    DVoid Zero();                   // 安全擦除独占缓冲并置空长度 (共享态脱离引用, 不多拷明文)
    DVoid GenGUID();                // 生成 32 位大写十六进制 UUID v4 (无连字符/花括号)
    DStringA FilterBlanks() const;  //Remove 0x20 and \r\n for HEX Digit, return new

#if defined(BUILD_FOR_WINDOWS)
#pragma push_macro("Format")
#undef Format  //For ATL
#endif
    // 格式化成功返字符数 (空输出为 0), 分配或转换失败返 -1。
    DInt32 DX86_CCALL Format(const DChar* lpszFormat, ...);
#if defined(BUILD_FOR_WINDOWS)
#pragma pop_macro("Format")
#endif

    //Buffer — 把内部 buffer 暴露给 C API 用. 配对 GetBuffer/ReleaseBuffer.
    //  例: char* p = s.GetBuffer(256);  ::strcpy(p, ...);  s.ReleaseBuffer();
    DChar* GetBuffer(DInt32 nMinBufLength);        // 保证至少 nMin 容量, 返可写指针
    DChar* GetBufferSetLength(DInt32 nNewLength);  // 同上 + 直接设长度
    DVoid ReleaseBuffer(DInt32 nNewLength = -1);   // 释放 lock; -1 = 让 string 自己 strlen
    DVoid FreeExtra();                             // 把 alloc - data 的多余容量还回 allocator

    //Multi-thread — 临时锁 buffer 防 COW. (实际是把 refcount 设为 -1 标记 unsharable.)
    DChar* LockBuffer();
    DVoid UnlockBuffer();

    //UTF-8 Conversion — UTF-8 字节流操作.
    DBool IsTextUTF8() const;         // 判 BOM / 合法 UTF-8 序列
    DInt32 GetUTF8CharCount() const;  // 实际 unicode 字符数 (不是字节数)
    DString UTF8ToUnicode() const;    // UTF-8 → UTF-16 (DString)

    // 看 BOM 判是不是 UTF-16 (DUTF16::IsTextUCS2): 有 BOM 查其后是否合法 UTF-16; 没 BOM 只认小端纯 ASCII,
    // 不带 BOM 的中文 UTF-16 判 false。
    DBool IsTextUnicode() const;
    DString ToUnicode() const;  // GBK → UTF-16 (Dream 自研码表, 全平台, 不看系统代码页); UTF-8 用 UTF8ToUnicode
    DBuffer ToBuffer() const;   // 整串当 byte 数组返
    DUInt32 ToUInt32() const;   // atoi32 wrapper

    //Compare — 字典序比较, 返 -/0/+. CompareNoCase 大小写不敏感.
    //NaturalCompareNoCase / CompareNaturalNoCase — 自然序比较 (大小写不敏感, 连续数字按无符号大整数比较,
    //如 "img_2.jpg" < "img_10.jpg"、"第2集" < "第10集"; 数值相等时前导零多者靠前以保持确定性全序).
    //下面 == != < > <= >= 都是 friend, 走 Compare.
    DInt32 Compare(const DChar* lpsz) const;
    DInt32 CompareNoCase(const DChar* lpsz) const;
    DInt32 CompareNaturalNoCase(const DChar* lpsz) const;
    static DInt32 NaturalCompareNoCase(const DChar* a, const DChar* b);

    friend inline DBool DX86_STDCALL operator==(const DStringA& s1, const DStringA& s2)
    {
        // 长度 fast-path: GetDataLength O(1), 不等直接 false — map/set 查找、
        // 去重等热路径里长度不等占大多数. 长度已知后走 memcmp (8 字节 SWAR,
        // 优化) 而非逐字节 strcmp; 顺带真正落实"含内嵌 NUL 按整体内容相等"
        // 的语义 (strcmp 在首个 NUL 停, 会把 "a\0x"=="a\0y" 误判相等).
        if (s1.GetDataLength() != s2.GetDataLength()) return false;
        return DStdLib::memcmp(s1.GetStr(), s2.GetStr(), (DSizeT)s1.GetDataLength()) == 0;
    }

    friend inline DBool DX86_STDCALL operator==(const DStringA& s1, const DChar* s2)
    {
        return (s1.Compare(s2) == 0);
    }

    friend inline DBool DX86_STDCALL operator==(const DStringA& s1, DChar* s2)
    {
        return (s1.Compare(s2) == 0);
    }

    friend inline DBool DX86_STDCALL operator==(const DChar* s1, const DStringA& s2)
    {
        return (s2.Compare(s1) == 0);
    }

    friend inline DBool DX86_STDCALL operator!=(const DStringA& s1, const DStringA& s2)
    {
        return !(s1 == s2);  // 复用 == 的长度 fast-path, 语义对称
    }

    friend inline DBool DX86_CCALL operator!=(const DStringA& s1, const DChar* s2)
    {
        return !(s1.Compare(s2) == 0);
    }

    friend inline DBool DX86_STDCALL operator!=(const DChar* s1, const DStringA& s2)
    {
        return !(s2.Compare(s1) == 0);
    }

    friend inline DBool DX86_STDCALL operator<(const DStringA& s1, const DStringA& s2)
    {
        return (s1.Compare(s2) < 0);
    }

    friend inline DBool DX86_STDCALL operator<(const DStringA& s1, const DChar* s2)
    {
        return (s1.Compare(s2) < 0);
    }

    friend inline DBool DX86_STDCALL operator<(const DChar* s1, const DStringA& s2)
    {
        return (s2.Compare(s1) > 0);
    }

    friend inline DBool DX86_STDCALL operator>(const DStringA& s1, const DStringA& s2)
    {
        return (s1.Compare(s2) > 0);
    }

    friend inline DBool DX86_STDCALL operator>(const DStringA& s1, const DChar* s2)
    {
        return (s1.Compare(s2) > 0);
    }

    friend inline DBool DX86_STDCALL operator>(const DChar* s1, const DStringA& s2)
    {
        return (s2.Compare(s1) < 0);
    }

    friend inline DBool DX86_STDCALL operator<=(const DStringA& s1, const DStringA& s2)
    {
        return s1.Compare(s2) <= 0;
    }

    friend inline DBool DX86_STDCALL operator<=(const DStringA& s1, const DChar* s2)
    {
        return s1.Compare(s2) <= 0;
    }

    friend inline DBool DX86_STDCALL operator<=(const DChar* s1, const DStringA& s2)
    {
        return s2.Compare(s1) >= 0;
    }

    friend inline DBool DX86_STDCALL operator>=(const DStringA& s1, const DStringA& s2)
    {
        return s1.Compare(s2) >= 0;
    }

    friend inline DBool DX86_STDCALL operator>=(const DStringA& s1, const DChar* s2)
    {
        return s1.Compare(s2) >= 0;
    }

    friend inline DBool DX86_STDCALL operator>=(const DChar* s1, const DStringA& s2)
    {
        return s2.Compare(s1) <= 0;
    }

    //operator += — in-place 拼接. 触发 COW.
    DStringA& operator+=(const DChar ch);
    DStringA& operator+=(const DChar* lpsz);
    DStringA& operator+=(const DStringA& string);
    DStringA& operator+=(DStringRefA ref);

    //operator + — 拼接返新串. 走 ConcatCopy.
    //  例: DStringA c = a + b;  /  c = "prefix:" + a;
    friend inline DStringA DX86_STDCALL operator+(const DStringA& string1, const DStringA& string2)
    {
        DStringA s;
        s.ConcatCopy(string1.GetData()->nDataLength, string1.m_pchData, string2.GetData()->nDataLength,
                     string2.m_pchData);
        return s;
    }

    friend inline DStringA DX86_STDCALL operator+(const DStringA& string, DChar ch)
    {
        DStringA s;
        s.ConcatCopy(string.GetData()->nDataLength, string.m_pchData, 1, &ch);
        return s;
    }

    friend inline DStringA DX86_STDCALL operator+(DChar ch, const DStringA& string)
    {
        DStringA s;
        s.ConcatCopy(1, &ch, string.GetData()->nDataLength, string.m_pchData);
        return s;
    }

    friend inline DStringA DX86_STDCALL operator+(const DStringA& string, const DChar* lpsz)
    {
        DAssert(lpsz != NULL);
        DStringA s;
        if (lpsz != NULL)
        {
            s.ConcatCopy(string.GetData()->nDataLength, string.m_pchData, DStringA::DStrlen(lpsz), lpsz);
        }
        return s;
    }

    friend inline DStringA DX86_STDCALL operator+(const DChar* lpsz, const DStringA& string)
    {
        DAssert(lpsz != NULL);
        DStringA s;
        if (lpsz != NULL)
        {
            s.ConcatCopy(DStringA::DStrlen(lpsz), lpsz, string.GetData()->nDataLength, string.m_pchData);
        }
        return s;
    }

public:
    // 内部 helper — 把 DStringDataA refcount 减一并必要时 free.
    static DVoid DX86_STDCALL Release(DStringDataA* pData);
    // strlen 的 Dream 版本; 公开给 static 工具函数复用.
    static DUInt32 DX86_STDCALL DStrlen(DCStr lpsz);
    // 检查 ptr 是否非空, 且 NUL 在合理范围内. 防野指针.
    static DBool DX86_STDCALL IsValidString(DCStr lpsz);
    // 全局 null sentinel ref. 所有 default ctor 的 DStringA 共享这个 0-length 串.
    static const DStringA& DX86_STDCALL GetNullString();

protected:
    DChar* m_pchData;               // 指向 string content, 前置 DStringDataA 头
    DStringDataA* GetData() const;  // m_pchData - sizeof(header)

protected:
    // 内部 buffer 管理 — 实现 COW 用. 见 DString.cpp.
    DBool AllocBuffer(DInt32 nLen);
    DBool AllocCopy(DStringA& dest, DInt32 nCopyLen, DInt32 nCopyIndex, DInt32 nExtraLen) const;
    DVoid AssignCopy(DInt32 nSrcLen, const DChar* lpszSrcData);
    // COW 触发点 — refcount > 1 时分配新 buffer (null 哨兵也分配一块空块)。返回 false = 分配失败,
    // 串原样未动 (可能仍是共享块), 调用方必须放弃这次写。
    DBool CopyBeforeWrite();
    // p 是否指进本串当前的缓冲区 (自插入/自赋值检测, 2026-09 Base review §2.9)。
    DBool _PointsIntoBuffer(const DChar* p) const;
    DBool AllocBeforeWrite(DInt32 nLen);
    DVoid ConcatInPlace(DInt32 nSrcLen, const DChar* lpszSrcData);
    DBool ConcatCopy(DInt32 nSrc1Len, const DChar* lpszSrc1Data, DInt32 nSrc2Len, const DChar* lpszSrc2Data);
};


// 非拥有的字符串视图。
//
// === 来源经验 ===
// - C++17 std::string_view（P0220R1）— 解决"传字符串参数被迫做一次 owning
//   拷贝"的问题；想要兼容 const char*/std::string/裁剪过的 substring 共用
//   同一个签名时，view 是唯一不付 alloc 代价的方式。
// - LLVM llvm::StringRef（2009 起广泛使用）— 把 const char*+len 抽象成值
//   类型，编译器/解析器代码大量靠它免拷贝。设计接口（Compare/StartsWith/
//   EndsWith/Find/SubStr/Trim）几乎照抄。
// - Google absl::string_view（早于 C++17）— 同上，加了 npos / data 边界
//   规范；本类用 -1 而非 npos 让接口和现有 DStringA 一致。
//
// === 解决的问题 ===
// 旧 Dream 里 `void Foo(const DStringA& s)` 接收 const char* 字面量时，编译
// 器走 DStringA(DCStr) 隐式 ctor — 那条路径走 alloc + memcpy + 原子 refcount
// inc/dec 一对，所有这些只为了被读一遍。在解析/比较/HashKey 这种纯只读热
// 路径下浪费极大。换签名为 `void Foo(DStringRefA s)` 后：
//   Foo("literal");             // const char* → 仅一次 strlen，0 alloc
//   Foo(myDString);             // 隐式从 const DStringA& 取 ptr+len
//   Foo(DStringRefA(buf, n));   // 显式 buf+长度（可能不带 \0 结尾）
//
// 注意：m_data 不保证 \0 结尾；不要直接 strlen / printf %s。需要 C-string
// 时调 ToString() 显式拷一份。
// ----------------------------------------------------------------------------
// DStringRefA — DStringA 的轻量视图 (ptr + len), 不拥有 buffer.
//
// 作用: 给"传字符串到函数"的场景用. 避免拷贝/refcount 开销, 比 DStringA
//   小 (16 byte vs 8 byte + 引用上升 cost). 用于 hash key / 解析临时切片.
// 注意: 调用方必须确保引用的 buffer 在 ref 生命周期内有效.
// ----------------------------------------------------------------------------
class DAPI DStringRefA
{
public:
    DStringRefA() : m_data(NULL), m_len(0) {}
    // 隐式 ctor，方便函数签名直接吃 const char* / const DStringA&
    DStringRefA(const DChar* p) : m_data(p), m_len(p ? (DInt32)DStdLib::strlen(p) : 0) {}
    DStringRefA(const DChar* p, DInt32 len) : m_data(p), m_len(len) {}
    DStringRefA(const DStringA& s) : m_data(s.GetStr()), m_len(s.GetDataLength()) {}

    const DChar* GetStr() const
    {
        return m_data;
    }
    const DChar* data() const
    {
        return m_data;
    }
    DInt32 GetLength() const
    {
        return m_len;
    }
    DInt32 length() const
    {
        return (m_data != NULL && m_len > 0) ? m_len : 0;
    }
    DSizeT size() const
    {
        return (m_data != NULL && m_len > 0) ? (DSizeT)m_len : 0;
    }
    DBool IsEmpty() const
    {
        return m_len <= 0 || m_data == NULL;
    }
    DBool empty() const
    {
        return IsEmpty();
    }
    DChar operator[](DInt32 i) const
    {
        return (m_data != NULL && i >= 0 && i < m_len) ? m_data[i] : '\0';
    }

    DInt32 Compare(DStringRefA other) const;
    DInt32 CompareNoCase(DStringRefA other) const;
    DBool Equals(DStringRefA other) const
    {
        return Compare(other) == 0;
    }
    DBool EqualsNoCase(DStringRefA other) const
    {
        return CompareNoCase(other) == 0;
    }
    DBool StartsWith(DStringRefA prefix) const;
    DBool EndsWith(DStringRefA suffix) const;
    DInt32 Find(DChar ch, DInt32 from = 0) const;
    DInt32 Find(DStringRefA needle, DInt32 from = 0) const;
    DInt32 FindNoCase(DStringRefA needle, DInt32 from = 0) const;
    DBool Contains(DStringRefA needle) const
    {
        return Find(needle) >= 0;
    }

    // SubStr(from, len=-1) 表示从 from 取到末尾。越界部分 clamp。
    DStringRefA SubStr(DInt32 from, DInt32 len = -1) const;
    DStringRefA TrimLeft() const;
    DStringRefA TrimRight() const;
    DStringRefA Trim() const;

    // 真正需要拷一份独立拥有的字符串时用这个；其余情况直接传 view。
    DStringA ToString() const;

private:
    const DChar* m_data;
    DInt32 m_len;
};

inline DBool DX86_STDCALL operator==(DStringRefA a, DStringRefA b)
{
    return a.Equals(b);
}
inline DBool DX86_STDCALL operator!=(DStringRefA a, DStringRefA b)
{
    return !a.Equals(b);
}


// 固定容量内联字符串 — 整体放在栈/对象内，零 alloc，零 refcount。
//
// === 来源经验 ===
// - LLVM llvm::SmallString<N>（2009-）— "expected to be small but spillable
//   to heap" 风格；本类不带 spill 路径，更接近 Boost.Container static_string
//   / std::inplace_string 提案（P0843）的纯 inline 形态。
// - C++ std::string SSO 改造（libstdc++ ≥ gcc 5、libc++）— 22-char inline
//   是 fbstring 论文（folly, 2010）实测出的"业务里 70% 字符串落在这里"的
//   阈值。本类等同于"DStringA 不走 heap 时的那截"独立成型。
//
// === 解决的问题 ===
// DStringA 即便对 1 字符的字符串也走 DStringDataA(12B) + alloc + 原子 refcount
// inc/dec —— 在以下热路径上是纯浪费：
//   - HTTP/JSON 解析的字段名（多数 ≤ 16 字符）
//   - int/uint 转字符串的临时 buffer
//   - 日志 tag、enum→name 这种短映射
//   - hash key 主体已知短的查表
// 22 字符 inline + 单字节 size，总 sizeof = 24（恰好半个 cache line）。Copy
// 是 24 字节 memcpy（一次 movdqu + 一次 mov），比 atomic refcount inc 还快。
//
// 不能装下时 Append/Assign 返回 false（不做部分写入），调用方决定怎么办：
// 截断、报错、或转 DStringA（ToDStringA() 显式转换）。
// ----------------------------------------------------------------------------
// DStringSSOA — small-string-optimization 版 DStringA.
//
// 作用: 短字符串 (≤ 22 chars) 直接内联存到对象本身, 不分配堆. 比常规
//   DStringA 快很多 (无 atomic refcount, 无 alloc).
// 实现: union { inline buffer | heap ptr }, 用 size byte 高 bit 区分.
// ----------------------------------------------------------------------------
class DAPI DStringSSOA
{
public:
    static const DInt32 kCapacity = 22;

    DStringSSOA() : m_size(0)
    {
        m_data[0] = '\0';
    }
    ~DStringSSOA() = default;

    // 隐式 ctor 接受任何 DStringRefA（含 const char* / DStringA），超出
    // 容量时截断到 kCapacity。"截断"是当下两害取其轻：assert/throw 在
    // 库的下层不合适；返回 bool 给 ctor 用不上；显式 TryFrom() 走重载
    // 又增加表面积。截断行为请通过 GetLength() 验证或先用 src.GetLength()
    // <= kCapacity 检查。
    DStringSSOA(DStringRefA src);

    const DChar* GetStr() const
    {
        return m_data;
    }
    const DChar* c_str() const
    {
        return m_data;
    }
    const DChar* data() const
    {
        return m_data;
    }
    DInt32 GetLength() const
    {
        return (DInt32)m_size;
    }
    DInt32 length() const
    {
        return (DInt32)m_size;
    }
    DSizeT size() const
    {
        return (DSizeT)m_size;
    }
    DInt32 GetCapacity() const
    {
        return kCapacity;
    }
    DBool IsEmpty() const
    {
        return m_size == 0;
    }
    DBool empty() const
    {
        return m_size == 0;
    }
    DBool IsFull() const
    {
        return (DInt32)m_size == kCapacity;
    }
    DChar operator[](DInt32 i) const
    {
        return (i >= 0 && i < (DInt32)m_size) ? m_data[i] : '\0';
    }

    // 转 view（零拷贝）/ 转 owning DStringA（一次 alloc + memcpy）
    DStringRefA AsRef() const
    {
        return DStringRefA(m_data, (DInt32)m_size);
    }
    DStringA ToDStringA() const;

    // 改写：fail-fast — 装不下返回 false 且不做部分写入。
    DVoid Clear()
    {
        m_size = 0;
        m_data[0] = '\0';
    }
    DVoid Zero()
    {
        DSecureZero(m_data, sizeof(m_data));
        m_size = 0;
    }
    DBool Assign(DStringRefA src);
    DBool Append(DChar ch);
    DBool Append(DStringRefA s);

    // Compare 等都委托给 AsRef()，免得复制一遍 byte-wise 实现
    DInt32 Compare(DStringRefA other) const
    {
        return AsRef().Compare(other);
    }
    DInt32 CompareNoCase(DStringRefA other) const
    {
        return AsRef().CompareNoCase(other);
    }
    DBool Equals(DStringRefA other) const
    {
        return AsRef().Equals(other);
    }
    DBool EqualsNoCase(DStringRefA other) const
    {
        return AsRef().EqualsNoCase(other);
    }
    DBool StartsWith(DStringRefA p) const
    {
        return AsRef().StartsWith(p);
    }
    DBool EndsWith(DStringRefA s) const
    {
        return AsRef().EndsWith(s);
    }
    DInt32 Find(DChar ch, DInt32 from = 0) const
    {
        return AsRef().Find(ch, from);
    }
    DInt32 Find(DStringRefA n, DInt32 from = 0) const
    {
        return AsRef().Find(n, from);
    }
    DInt32 FindNoCase(DStringRefA n, DInt32 from = 0) const
    {
        return AsRef().FindNoCase(n, from);
    }
    DBool Contains(DStringRefA n) const
    {
        return AsRef().Contains(n);
    }

private:
    // m_data[kCapacity] 始终是合法 \0 槽：Assign/Append 后写到 m_data[m_size]。
    DChar m_data[kCapacity + 1];  // 23 bytes
    DByte m_size;                 //  1 byte，sizeof = 24 (8-byte aligned)
};

inline DBool DX86_STDCALL operator==(const DStringSSOA& a, const DStringSSOA& b)
{
    return a.Equals(b.AsRef());
}
inline DBool DX86_STDCALL operator!=(const DStringSSOA& a, const DStringSSOA& b)
{
    return !a.Equals(b.AsRef());
}
inline DBool DX86_STDCALL operator==(const DStringSSOA& a, DStringRefA b)
{
    return a.Equals(b);
}
inline DBool DX86_STDCALL operator!=(const DStringSSOA& a, DStringRefA b)
{
    return !a.Equals(b);
}


struct DStringData
{
    DAtomInt32 nRefs;
    DInt32 nDataLength;   //in wchar count
    DInt32 nAllocLength;  //in wchar count

    DWChar* data()
    {
        return (DWChar*)(this + 1);
    }
};

//DStringData(12)+String(2n)+\0(2)

// ----------------------------------------------------------------------------
// DString — UCS-2 wide string. 引用计数 + COW.
//
// 与 DStringA 同结构 (refcount + length + data), 但 char unit 是 DWChar
// (char16_t). 给国际化文本 / Win Unicode API 用.
//
// 与 DStringA 互转: ToUTF8 / FromUTF8 (内部走 DUTF8 模块).
// 例:
//   DString u = u"你好";
//   DStringA utf8 = u.ToUTF8();         // "\xE4\xBD\xA0\xE5\xA5\xBD"
//   DString back = DString::FromUTF8(utf8.GetStr());
// ----------------------------------------------------------------------------
class DAPI DString
{
public:
    DString();
    ~DString();
    DString(DCWStr lpsz);
    DString(const DWChar* lpch, DInt32 nLength);
    DString(DWChar ch, DInt32 nRepeat = 1);
#if defined(BUILD_FOR_WINDOWS)
    DString(const wchar_t* lpsz);
    DString(const wchar_t* lpch, DInt32 nLength);
    DString(wchar_t ch, DInt32 nRepeat = 1);
#endif
    DString(const DString& stringSrc);
    DString(DString&& stringSrc) noexcept;  // C++11 move ctor — 同 DStringA

    //Attribute
    DInt32 GetRefCount() const;
    DInt32 GetDataLength() const;
    DInt32 GetLength() const
    {
        return GetDataLength();
    }
    DInt32 GetAllocLength() const;
    DWChar* GetStr() const;
    operator const DWChar*() const;
#if defined(BUILD_FOR_WINDOWS)
    operator const wchar_t*() const;
#endif

    //operator =
    DString& operator=(DWChar ch);
    DString& operator=(DWChar* lpsz);
    DString& operator=(const DWChar* lpsz);
    DString& operator=(const DString& stringSrc);
    DString& operator=(DString&& stringSrc) noexcept;
#if defined(BUILD_FOR_WINDOWS)
    DString& operator=(wchar_t ch);
    DString& operator=(wchar_t* lpsz);
    DString& operator=(const wchar_t* lpsz);
#endif

    //Ref — 同 DStringA. 控制 refcount / 接管外部 buffer.
    DVoid Init();
    DVoid AddRef();
    DVoid Release();
    DVoid Attach(DWChar* pStr);
    DVoid Detach();        // 与 Attach 配对的借用: 只清空本对象, 不动引用计数
    DBool IsNull() const;  // Point to _nullString sentinel
    DVoid Null();
#if defined(BUILD_FOR_WINDOWS)
    DVoid Attach(wchar_t* pStr);
#endif

    //Print — debug 输出. PrintIt 是 Print 的别名 (avoid Win macro 冲突).
    DVoid Print() const;
    DVoid PrintIt() const;
    DVoid Dump() const;

    //Operations — 字符访问 / 状态. 语义同 DStringA, 但 unit = DWChar (2 byte).
    DWChar GetAt(DInt32 nIndex) const;
    DWChar operator[](DInt32 nIndex) const;
    DVoid SetAt(DInt32 nIndex, DWChar ch);
    DVoid SetStr(const DWChar* lpsz, DInt32 len);
    DUInt32 CalStrLen() const;
    DBool IsEmpty() const;
    DVoid Empty();
    DBool StartWith(const DWChar* lpStr) const;                    // 旧版转发 StartsWith
    DBool Split(DWChar wc, DString& part1, DString& part2) const;  // 按 wc 拆两段
#if defined(BUILD_FOR_WINDOWS)
    DVoid SetAt(DInt32 nIndex, wchar_t ch);
    DVoid SetStr(const wchar_t* lpsz, DInt32 len);
    DBool StartWith(const wchar_t* lpStr) const;
    DBool Split(wchar_t wc, DString& part1, DString& part2) const;
#endif
    // 同 DStringA：view-friendly 查询。一个签名同时吃 DCWStr 字面量、
    // const DString&、DStringRef(buf, len) — 全 0 alloc。
    // 注意: DStringRef 不持有内存所有权; 若本 DString 独占且扩容/修改/析构, 视图立即悬垂。
    DStringRef AsRef() const;                   // 零拷贝 view (生命周期受限于本缓冲)
    DBool StartsWith(DStringRef prefix) const;  // 修了 StartWith 的 OOB 读
    DBool EndsWith(DStringRef suffix) const;
    DBool Contains(DStringRef needle) const;

    // 内嵌 NUL (台账 §5.8): 同 DStringA —— 带长度的构造 DString(p, n) 允许串里有 NUL, 但 SpanIncluding / SpanExcluding /
    // MakeUpper / MakeLower / MakeReverse / Find / ReverseFind / FindOneOf 只处理到第一个 NUL 为止; Left / Mid / Right、
    // operator== 按长度。
    //More operation — 子串 / 字符集匹配. 均返新 DString (COW 共享).
    DString Left(DInt32 nCount) const;                       // 前 N wchar
    DString Mid(DInt32 nFirst, DInt32 nCount) const;         // 中段
    DString Mid(DInt32 nFirst) const;                        // 从 nFirst 到末
    DString Right(DInt32 nCount) const;                      // 末 N wchar
    DString SpanIncluding(const DWChar* lpszCharSet) const;  // wcsspn equivalent
    DString SpanExcluding(const DWChar* lpszCharSet) const;  // wcscspn equivalent
#if defined(BUILD_FOR_WINDOWS)
    DString SpanIncluding(const wchar_t* lpszCharSet) const;  // wcsspn equivalent
    DString SpanExcluding(const wchar_t* lpszCharSet) const;  // wcscspn equivalent
#endif

    // 大小写 / 反转 in-place. 只动 ASCII 范围 (高位 wchar 保留原样).
    DVoid MakeUpper();
    DVoid MakeLower();
    DVoid MakeReverse();

    // 查找 — 返 index, -1 没找到. 单位是 wchar.
    DInt32 Find(DWChar ch) const;
    DInt32 ReverseFind(DWChar ch) const;
    DInt32 Find(DWChar ch, DInt32 nStart) const;
    DInt32 FindOneOf(const DWChar* lpszCharSet) const;
    DInt32 Find(const DWChar* lpszSub) const;
    DInt32 Find(const DWChar* lpszSub, DInt32 nStart) const;
    DInt32 Find(const DString& sub, DInt32 nStart = 0) const;
    DInt32 Find(DStringRef sub, DInt32 nStart = 0) const;
    DInt32 FindNoCase(const DWChar* lpszSub, DInt32 nStart = 0) const;
    DInt32 FindNoCase(const DString& sub, DInt32 nStart = 0) const;
    DInt32 FindNoCase(DStringRef sub, DInt32 nStart = 0) const;
#if defined(BUILD_FOR_WINDOWS)
    DInt32 Find(wchar_t ch) const;
    DInt32 ReverseFind(wchar_t ch) const;
    DInt32 Find(wchar_t ch, DInt32 nStart) const;
    DInt32 FindOneOf(const wchar_t* lpszCharSet) const;
    DInt32 Find(const wchar_t* lpszSub) const;
    DInt32 Find(const wchar_t* lpszSub, DInt32 nStart) const;
    DInt32 FindNoCase(const wchar_t* lpszSub, DInt32 nStart = 0) const;
#endif

    // 替换 / 删除. 返替换的次数.
    DInt32 Replace(DWChar chOld, DWChar chNew);
    DInt32 Replace(const DWChar* lpszOld, const DWChar* lpszNew);
    DInt32 Remove(DWChar chRemove);
#if defined(BUILD_FOR_WINDOWS)
    DInt32 Replace(wchar_t chOld, wchar_t chNew);
    DInt32 Replace(const wchar_t* lpszOld, const wchar_t* lpszNew);
    DInt32 Remove(wchar_t chRemove);
#endif

    // 修改 — Insert/Delete/Append. 触发 COW.
    DInt32 Insert(DInt32 nIndex, DWChar ch);
    // 同 DStringA::Insert: pstr 允许指进本串自己的缓冲区。
    DInt32 Insert(DInt32 nIndex, const DWChar* pstr);
    DInt32 Delete(DInt32 nIndex, DInt32 nCount = 1);
    DString& Append(DInt32 n);  // 拼 int → 字符串
    DString& Append(DWChar* pStr);
    DString& Append(const DWChar* pStr);
    DString& Append(const DWChar* pStr, DInt32 nLen);
    DString& Append(const DString& str);
    DString& Append(DStringRef ref);
#if defined(BUILD_FOR_WINDOWS)
    DInt32 Insert(DInt32 nIndex, wchar_t ch);
    DInt32 Insert(DInt32 nIndex, const wchar_t* pstr);
    DString& Append(wchar_t* pStr);
    DString& Append(const wchar_t* pStr);
    DString& Append(const wchar_t* pStr, DInt32 nLen);
#endif
    // Trim — 去前/后空白或指定字符. in-place, 触发 COW. 空白只认 ASCII 的 6 个 (同 iswspace);
    // 2026-09-25 以前拿码元的低 8 位查表, 会把 '上' (U+4E0A) 这类字当成 '\n' 削掉, 见 CHANGELOG。
    DVoid TrimLeft();  // 默认 whitespace
    DVoid TrimRight();
    DVoid TrimLeft(DWChar chTarget);            // 单字符
    DVoid TrimLeft(const DWChar* lpszTargets);  // 字符集
    DVoid TrimRight(DWChar chTarget);
    DVoid TrimRight(const DWChar* lpszTargetList);
    DString& Trim();
    DString& Trim(DWChar chTarget);
    DString& Trim(const DWChar* lpszTargets);
#if defined(BUILD_FOR_WINDOWS)
    DVoid TrimLeft(wchar_t chTarget);
    DVoid TrimLeft(const wchar_t* lpszTargets);
    DVoid TrimRight(wchar_t chTarget);
    DVoid TrimRight(const wchar_t* lpszTargetList);
    DString& Trim(wchar_t chTarget);
    DString& Trim(const wchar_t* lpszTargets);
#endif

    DVoid Reserve(DUInt32 charCount);  // 预分配 charCount wchar 容量
    DVoid Zero();                      // 安全擦除独占缓冲并置空长度 (共享态脱离引用, 不多拷明文)
    DVoid GenGUID();                   // 生成 32 位大写十六进制 UUID v4 (无连字符/花括号)
    DString FilterBlanks() const;      //Remove 20 and \r\n, return new

#if defined(BUILD_FOR_WINDOWS)
#pragma push_macro("Format")
#undef Format  //For ATL
#endif
    // 格式化成功返字符数 (空输出为 0), 分配或转换失败返 -1。
    DInt32 DX86_CCALL Format(const DWChar* lpszFormat, ...);
#if defined(BUILD_FOR_WINDOWS)
    DInt32 DX86_CCALL Format(const wchar_t* lpszFormat, ...);
#endif

#if defined(BUILD_FOR_WINDOWS)
#pragma pop_macro("Format")
#endif

    //Buffer — 配对 GetBuffer/ReleaseBuffer 用于把 wchar 内部 buffer 给 Win API.
    DWChar* GetBuffer(DInt32 nMinBufLength);
    DWChar* GetBufferSetLength(DInt32 nNewLength);
    DVoid ReleaseBuffer(DInt32 nNewLength = -1);
    DVoid FreeExtra();

    //Multi-thread — 临时锁防 COW.
    DWChar* LockBuffer();
    DVoid UnlockBuffer();

    //Conversion — wchar → ansi/utf-8/bytes/integer.
    DStringA ToAnsi() const;   // UCS-2 → GBK (Dream 自研码表, 全平台, 不看系统代码页); 要 UTF-8 用 ToUTF8
    DStringA ToUTF8() const;   // UCS-2 → UTF-8 byte stream
    DBuffer ToBuffer() const;  // 整串当原始字节
    DUInt32 ToUInt32() const;  // wide atoi

    //Compare — 同 DStringA, 但走 wcscmp/wcsicmp.
    DInt32 Compare(const DWChar* lpsz) const;
    DInt32 CompareNoCase(const DWChar* lpsz) const;
#if defined(BUILD_FOR_WINDOWS)
    DInt32 Compare(const wchar_t* lpsz) const;
    DInt32 CompareNoCase(const wchar_t* lpsz) const;
#endif

    friend inline DBool DX86_STDCALL operator==(const DString& s1, const DString& s2)
    {
        // 长度 fast-path + memcmp — 同 DStringA::operator== (语义注见彼处).
        if (s1.GetDataLength() != s2.GetDataLength()) return false;
        return DStdLib::memcmp(s1.GetStr(), s2.GetStr(), (DSizeT)s1.GetDataLength() * sizeof(DWChar)) == 0;
    }

    friend inline DBool DX86_STDCALL operator==(const DString& s1, const DWChar* s2)
    {
        return s1.Compare(s2) == 0;
    }

    friend inline DBool DX86_STDCALL operator==(const DString& s1, DWChar* s2)
    {
        return (s1.Compare(s2) == 0);
    }

    friend inline DBool DX86_STDCALL operator==(const DWChar* s1, const DString& s2)
    {
        return s2.Compare(s1) == 0;
    }

    friend inline DBool DX86_STDCALL operator!=(const DString& s1, const DString& s2)
    {
        return !(s1 == s2);  // 复用 == 的长度 fast-path, 语义对称
    }

    friend inline DBool DX86_STDCALL operator!=(const DString& s1, const DWChar* s2)
    {
        return s1.Compare(s2) != 0;
    }

    friend inline DBool DX86_STDCALL operator!=(const DWChar* s1, const DString& s2)
    {
        return s2.Compare(s1) != 0;
    }

    friend inline DBool DX86_STDCALL operator<(const DString& s1, const DString& s2)
    {
        return s1.Compare(s2.GetStr()) < 0;
    }

    friend inline DBool DX86_STDCALL operator<(const DString& s1, const DWChar* s2)
    {
        return s1.Compare(s2) < 0;
    }

    friend inline DBool DX86_STDCALL operator<(const DWChar* s1, const DString& s2)
    {
        return s2.Compare(s1) > 0;
    }

    friend inline DBool DX86_STDCALL operator>(const DString& s1, const DString& s2)
    {
        return s1.Compare(s2.GetStr()) > 0;
    }

    friend inline DBool DX86_STDCALL operator>(const DString& s1, const DWChar* s2)
    {
        return s1.Compare(s2) > 0;
    }

    friend inline DBool DX86_STDCALL operator>(const DWChar* s1, const DString& s2)
    {
        return s2.Compare(s1) < 0;
    }

    friend inline DBool DX86_STDCALL operator<=(const DString& s1, const DString& s2)
    {
        return s1.Compare(s2.GetStr()) <= 0;
    }

    friend inline DBool DX86_STDCALL operator<=(const DString& s1, const DWChar* s2)
    {
        return s1.Compare(s2) <= 0;
    }

    friend inline DBool DX86_STDCALL operator<=(const DWChar* s1, const DString& s2)
    {
        return s2.Compare(s1) >= 0;
    }

    friend inline DBool DX86_STDCALL operator>=(const DString& s1, const DString& s2)
    {
        return s1.Compare(s2.GetStr()) >= 0;
    }

    friend inline DBool DX86_STDCALL operator>=(const DString& s1, const DWChar* s2)
    {
        return s1.Compare(s2) >= 0;
    }

    friend inline DBool DX86_STDCALL operator>=(const DWChar* s1, const DString& s2)
    {
        return s2.Compare(s1) <= 0;
    }

    //operator +=
    DString& operator+=(DWChar ch);
    DString& operator+=(const DWChar* lpsz);
    DString& operator+=(const DString& string);
    DString& operator+=(DStringRef ref);

    //operator +
    friend inline DString DX86_STDCALL operator+(const DString& string1, const DString& string2)
    {
        DString s;
        s.ConcatCopy(string1.GetData()->nDataLength, string1.m_pchData, string2.GetData()->nDataLength,
                     string2.m_pchData);
        return s;
    }

    friend inline DString DX86_STDCALL operator+(const DString& string, DWChar ch)
    {
        DString s;
        s.ConcatCopy(string.GetData()->nDataLength, string.m_pchData, 1, &ch);
        return s;
    }

    friend inline DString DX86_STDCALL operator+(DWChar ch, const DString& string)
    {
        DString s;
        s.ConcatCopy(1, &ch, string.GetData()->nDataLength, string.m_pchData);
        return s;
    }

    friend inline DString DX86_STDCALL operator+(const DString& string, const DWChar* lpsz)
    {
        DAssert(lpsz != NULL);
        DString s;
        if (lpsz != NULL)
        {
            s.ConcatCopy(string.GetData()->nDataLength, string.m_pchData, DString::DStrlen(lpsz), lpsz);
        }
        return s;
    }

    friend inline DString DX86_STDCALL operator+(const DWChar* lpsz, const DString& str)
    {
        DAssert(lpsz != NULL);
        DString s;
        if (lpsz != NULL)
        {
            s.ConcatCopy(DString::DStrlen(lpsz), lpsz, str.GetData()->nDataLength, str.m_pchData);
        }
        return s;
    }

protected:
    DWChar* m_pchData;
    DStringData* GetData() const;

protected:
    DBool AllocBuffer(DInt32 nLen);
    DBool AllocCopy(DString& dest, DInt32 nCopyLen, DInt32 nCopyIndex, DInt32 nExtraLen) const;
    DVoid AssignCopy(DInt32 nSrcLen, const DWChar* lpszSrcData);
    DBool CopyBeforeWrite();  // 同 DStringA::CopyBeforeWrite (false = 分配失败, 放弃写)
    // 同 DStringA::_PointsIntoBuffer。
    DBool _PointsIntoBuffer(const DWChar* p) const;
    DBool AllocBeforeWrite(DInt32 nLen);
    DVoid ConcatInPlace(DInt32 nSrcLen, const DWChar* lpszSrcData);
    DBool ConcatCopy(DInt32 nSrc1Len, const DWChar* lpszSrc1Data, DInt32 nSrc2Len, const DWChar* lpszSrc2Data);

protected:
    static DBool DX86_STDCALL IsValidString(const DWChar* lpsz);
    static DInt32 DX86_STDCALL DStrlen(const DWChar* lpsz);
    static DVoid DX86_STDCALL Release(DStringData* pData);
    static const DString& DX86_STDCALL GetEmptyString();
};


// 非拥有的宽字符串视图 — DStringRefA 的 wchar 兄弟。
//
// === 来源经验 ===
// 同 DStringRefA：C++17 std::wstring_view (P0220R1)、llvm::StringRef 的 wchar
// 等价物、Qt QStringView (Qt 5.10+)。Compare/Find 用朴素 byte-wise 实现 — 现
// 代 libc++ wstring_view::find 也是 O(N×M) 朴素扫描。
//
// === 解决的问题 ===
// 旧 Dream 里 `void Foo(const DString& s)` 接收 DCWStr 字面量时，编译器走
// DString(DCWStr) 隐式 ctor — alloc + memcpy + 原子 refcount inc/dec 一对，
// 全是为了被读一遍。换签名为 `void Foo(DStringRef s)` 后：
//   Foo(u"literal");           // DCWStr → ctor 仅 wcslen，0 alloc
//   Foo(myDString);            // 隐式从 const DString& 取 ptr+len
//   Foo(DStringRef(buf, n));   // 显式 buf+长度（可能不带 \0 结尾）
//
// 注意：m_data 不保证 \0 结尾；不要直接 wcslen / printf %S。需要 \0-terminated
// 时调 ToString() 显式拷一份。
class DAPI DStringRef
{
public:
    DStringRef() : m_data(NULL), m_len(0) {}
    // 隐式 ctor，方便函数签名直接吃 DCWStr / const DString&
    DStringRef(const DWChar* p) : m_data(p), m_len(p ? (DInt32)DStdLib::wcslen(p) : 0) {}
    DStringRef(const DWChar* p, DInt32 len) : m_data(p), m_len(len) {}
    DStringRef(const DString& s) : m_data(s.GetStr()), m_len(s.GetDataLength()) {}

    const DWChar* GetStr() const
    {
        return m_data;
    }
    const DWChar* data() const
    {
        return m_data;
    }
    DInt32 GetLength() const
    {
        return m_len;
    }
    DInt32 length() const
    {
        return (m_data != NULL && m_len > 0) ? m_len : 0;
    }
    DSizeT size() const
    {
        return (m_data != NULL && m_len > 0) ? (DSizeT)m_len : 0;
    }
    DBool IsEmpty() const
    {
        return m_len <= 0 || m_data == NULL;
    }
    DBool empty() const
    {
        return IsEmpty();
    }
    DWChar operator[](DInt32 i) const
    {
        return (m_data != NULL && i >= 0 && i < m_len) ? m_data[i] : (DWChar)0;
    }

    DInt32 Compare(DStringRef other) const;
    DInt32 CompareNoCase(DStringRef other) const;
    DBool Equals(DStringRef other) const
    {
        return Compare(other) == 0;
    }
    DBool EqualsNoCase(DStringRef other) const
    {
        return CompareNoCase(other) == 0;
    }
    DBool StartsWith(DStringRef prefix) const;
    DBool EndsWith(DStringRef suffix) const;
    DInt32 Find(DWChar ch, DInt32 from = 0) const;
    DInt32 Find(DStringRef needle, DInt32 from = 0) const;
    DInt32 FindNoCase(DStringRef needle, DInt32 from = 0) const;
    DBool Contains(DStringRef needle) const
    {
        return Find(needle) >= 0;
    }

    DStringRef SubStr(DInt32 from, DInt32 len = -1) const;
    DStringRef TrimLeft() const;
    DStringRef TrimRight() const;
    DStringRef Trim() const;

    // 真正需要拷一份独立拥有的 DString 时用这个；其余情况直接传 view。
    DString ToString() const;

private:
    const DWChar* m_data;
    DInt32 m_len;
};

inline DBool DX86_STDCALL operator==(DStringRef a, DStringRef b)
{
    return a.Equals(b);
}
inline DBool DX86_STDCALL operator!=(DStringRef a, DStringRef b)
{
    return !a.Equals(b);
}


// 固定容量内联宽字符串 — DStringSSOA 的 wchar 兄弟。32 字节对象内自包含，
// 零 alloc / refcount / COW。
//
// === 来源经验 ===
// 同 DStringSSOA：llvm::SmallString<N> + Boost.Container static_string +
// std::inplace_string (P0843)。容量 14 wchar 是为了把 sizeof 控制在 32 字节
// （半个 cache line + 8-byte 对齐）：data[15] = 30 字节 + size 1 字节 + 1
// 字节 padding = 32。比 DStringSSOA(24B) 大一档，因 wchar 一字 2 字节，原
// 始 22-char SSOA 的 byte 容量等价于 11 wchar；选 14 是因为 32B 已是合理
// 上限，再省 2 字节意义不大，14 个 UTF-16 单元更接近"能装下大多数短 i18n
// label / Win32 short identifier"。
//
// === 解决的问题 ===
// 同 DStringSSOA：DString 在短串热路径（Win32 短资源名、locale label、
// short hash key）上 alloc + refcount 是纯浪费。DStringSSO 24-32 字节
// memcpy 一次到位，比 atomic refcount inc 还快。
//
// 比较/查找方法直接接受 (ptr, len) 对；要更高级的 view 抽象等加 DStringRef
// (UTF-16) 时再补 overload。
class DAPI DStringSSO
{
public:
    static const DInt32 kCapacity = 14;

    DStringSSO() : m_size(0)
    {
        m_data[0] = (DWChar)0;
    }
    ~DStringSSO() = default;
    DStringSSO(const DWChar* p, DInt32 len);  // 截断到 kCapacity（同 DStringSSOA ctor）
    explicit DStringSSO(DCWStr nullTerm);     // 从 \0 终结串构造（计 wcslen，同样截断）

    const DWChar* GetStr() const
    {
        return m_data;
    }
    const DWChar* c_str() const
    {
        return m_data;
    }
    const DWChar* data() const
    {
        return m_data;
    }
    DInt32 GetLength() const
    {
        return (DInt32)m_size;
    }
    DInt32 length() const
    {
        return (DInt32)m_size;
    }
    DSizeT size() const
    {
        return (DSizeT)m_size;
    }
    DInt32 GetCapacity() const
    {
        return kCapacity;
    }
    DBool IsEmpty() const
    {
        return m_size == 0;
    }
    DBool empty() const
    {
        return m_size == 0;
    }
    DBool IsFull() const
    {
        return (DInt32)m_size == kCapacity;
    }
    DWChar operator[](DInt32 i) const
    {
        return (i >= 0 && i < (DInt32)m_size) ? m_data[i] : (DWChar)0;
    }

    // 零拷贝 view（指向自己 inline buffer）/ 转 owning DString（一次 alloc + memcpy）
    DStringRef AsRef() const
    {
        return DStringRef(m_data, (DInt32)m_size);
    }
    DString ToDString() const;

    // 改写：fail-fast — 装不下返回 false 且不做部分写入
    DVoid Clear()
    {
        m_size = 0;
        m_data[0] = (DWChar)0;
    }
    DVoid Zero()
    {
        DSecureZero(m_data, sizeof(m_data));
        m_size = 0;
    }
    DBool Assign(const DWChar* p, DInt32 len);
    DBool Assign(DCWStr nullTerm);
    DBool Assign(DStringRef src)
    {
        return Assign(src.GetStr(), src.GetLength());
    }
    DBool Append(DWChar ch);
    DBool Append(const DWChar* p, DInt32 len);
    DBool Append(DCWStr nullTerm);
    DBool Append(DStringRef src)
    {
        return Append(src.GetStr(), src.GetLength());
    }

    // 直接 byte-wise 实现（保留 (ptr, len) 和 DCWStr 重载向后兼容）。新增 DStringRef
    // 重载让 caller 用一个签名同时吃 DCWStr / const DString& / 显式 (buf, len)。
    DInt32 Compare(const DWChar* p, DInt32 len) const;
    DInt32 Compare(DCWStr nullTerm) const;
    DInt32 Compare(DStringRef other) const
    {
        return Compare(other.GetStr(), other.GetLength());
    }
    DBool Equals(const DWChar* p, DInt32 len) const
    {
        return Compare(p, len) == 0;
    }
    DBool Equals(DCWStr nullTerm) const
    {
        return Compare(nullTerm) == 0;
    }
    DBool Equals(DStringRef other) const
    {
        return Compare(other) == 0;
    }
    DBool StartsWith(const DWChar* p, DInt32 len) const;
    DBool StartsWith(DCWStr nullTerm) const;
    DBool StartsWith(DStringRef prefix) const
    {
        return StartsWith(prefix.GetStr(), prefix.GetLength());
    }
    DBool EndsWith(const DWChar* p, DInt32 len) const;
    DBool EndsWith(DCWStr nullTerm) const;
    DBool EndsWith(DStringRef suffix) const
    {
        return EndsWith(suffix.GetStr(), suffix.GetLength());
    }
    DInt32 Find(DWChar ch, DInt32 from = 0) const;
    DInt32 Find(DStringRef needle, DInt32 from = 0) const
    {
        return AsRef().Find(needle, from);
    }
    DInt32 FindNoCase(DStringRef needle, DInt32 from = 0) const
    {
        return AsRef().FindNoCase(needle, from);
    }
    DInt32 CompareNoCase(DStringRef other) const
    {
        return AsRef().CompareNoCase(other);
    }
    DBool EqualsNoCase(DStringRef other) const
    {
        return AsRef().EqualsNoCase(other);
    }
    DBool Contains(DStringRef needle) const
    {
        return Find(needle) >= 0;
    }

private:
    DWChar m_data[kCapacity + 1];  // 14 + 1 = 15 wchars = 30 bytes
    DByte m_size;                  //  1 byte; 编译器补 1 字节 padding = 32 bytes
};

inline DBool DX86_STDCALL operator==(const DStringSSO& a, const DStringSSO& b)
{
    return a.Compare(b.GetStr(), b.GetLength()) == 0;
}
inline DBool DX86_STDCALL operator!=(const DStringSSO& a, const DStringSSO& b)
{
    return a.Compare(b.GetStr(), b.GetLength()) != 0;
}


// ----------------------------------------------------------------------------
// DStringABuilder — 高效字符串拼接 builder (预分配缓冲区, 零堆分配).
//
// 作用: 大量 append 操作时, 比 DStringA::operator+= 快 (一次写入预分配缓冲, 无 COW).
//   主要给 DNumConv::Doubleto* / DStrFmt 输出用.
// 例:
//   char raw[128];
//   DStringABuilder b(raw, sizeof(raw));
//   b.AddCharacter('[');
//   b.AddString("hello");
//   b.AddCharacter(']');
//   DStringA s(b.Finalize());    // "[hello]"
// ----------------------------------------------------------------------------
class DAPI DStringABuilder
{
public:
    // 使用一段预分配好的 buffer 进行初始化
    DStringABuilder(char* buffer, int buffer_size) : buffer_(buffer, buffer_size), position_(0) {}
    ~DStringABuilder()
    {
        if (!is_finalized()) Finalize();
    }

    int size() const
    {
        return buffer_.length();
    }
    int position() const
    {
        DAssert(!is_finalized());
        return position_;
    }
    void Reset()
    {
        position_ = 0;
    }

    void AddCharacter(char c)
    {
        DAssert(!is_finalized());
        if (!is_finalized() && position_ < buffer_.length() - 1)
        {
            buffer_[position_++] = c;
        }
    }

    void AddString(const char* s)
    {
        if (s == NULL) return;
        AddSubstring(s, (int)DStdLib::strlen(s));
    }

    void AddString(const DStringA& str)
    {
        AddSubstring(str.GetStr(), str.GetDataLength());
    }

    void AddString(DStringRefA ref)
    {
        AddSubstring(ref.GetStr(), ref.GetLength());
    }

    void AddSubstring(const char* s, int n)
    {
        DAssert(!is_finalized());
        if (is_finalized() || s == NULL || n <= 0) return;
        int avail = buffer_.length() - 1 - position_;
        if (avail <= 0) return;
        if (n > avail) n = avail;
        DStdLib::memmove(&buffer_[position_], s, (DSizeT)n);
        position_ += n;
    }

    void AddSubstring(const char* s, DInt32 start, DInt32 count)
    {
        if (is_finalized() || s == NULL || count <= 0) return;
        if (start < 0) start = 0;
        DInt32 len = (DInt32)DStdLib::strlen(s);
        if (start >= len) return;
        if (count > len - start) count = len - start;
        AddSubstring(s + start, count);
    }

    void AddSubstring(const DStringA& str, DInt32 start, DInt32 count)
    {
        if (is_finalized() || count <= 0) return;
        if (start < 0) start = 0;
        DInt32 len = str.GetLength();
        if (start >= len) return;
        if (count > len - start) count = len - start;
        AddSubstring(str.GetStr() + start, count);
    }

    void AddSubstring(DStringRefA str, DInt32 start, DInt32 count)
    {
        if (is_finalized() || count <= 0) return;
        if (start < 0) start = 0;
        DInt32 len = str.length();
        if (start >= len) return;
        if (count > len - start) count = len - start;
        AddSubstring(str.GetStr() + start, count);
    }

    void AddPadding(char c, int count)
    {
        for (int i = 0; i < count; i++)
        {
            AddCharacter(c);
        }
    }

    // Finalize the string by 0-terminating it and returning the buffer.
    char* Finalize()
    {
        DAssert(!is_finalized());
        if (!is_finalized() && buffer_.length() > 0)
        {
            int idx = (position_ < buffer_.length()) ? position_ : (buffer_.length() - 1);
            // 在最后添加一个 \0
            buffer_[idx] = '\0';
            // 标记为结束
            position_ = -1;
        }
        else if (!is_finalized())
        {
            position_ = -1;
        }
        DAssert(is_finalized());
        return buffer_.start();
    }

private:
    // 管理一段字符 buffer 和 一个当前的位置 position
    DVector<char> buffer_;
    int position_;
    bool is_finalized() const
    {
        return position_ < 0;
    }

    D_DISALLOW_COPY_AND_ASSIGN(DStringABuilder)
};


// ----------------------------------------------------------------------------
// DStringWBuilder — 宽字符版预分配缓冲区拼接 builder (DStringABuilder 的 DWChar 兄弟).
// ----------------------------------------------------------------------------
class DAPI DStringWBuilder
{
public:
    DStringWBuilder(DWChar* buffer, int buffer_size) : buffer_(buffer, buffer_size), position_(0) {}
    ~DStringWBuilder()
    {
        if (!is_finalized()) Finalize();
    }

    int size() const
    {
        return buffer_.length();
    }
    int position() const
    {
        DAssert(!is_finalized());
        return position_;
    }
    void Reset()
    {
        position_ = 0;
    }

    void AddCharacter(DWChar c)
    {
        DAssert(!is_finalized());
        if (!is_finalized() && position_ < buffer_.length() - 1)
        {
            buffer_[position_++] = c;
        }
    }

    void AddString(const DWChar* s)
    {
        if (s == NULL) return;
        AddSubstring(s, (int)DStdLib::wcslen(s));
    }

    void AddString(const DString& str)
    {
        AddSubstring(str.GetStr(), str.GetDataLength());
    }

    void AddString(DStringRef ref)
    {
        AddSubstring(ref.GetStr(), ref.GetLength());
    }

#if defined(BUILD_FOR_WINDOWS)
    void AddString(const wchar_t* s)
    {
        if (s == NULL) return;
        AddSubstring((const DWChar*)s, (int)DStdLib::wcslen((const DWChar*)s));
    }
#endif

    void AddSubstring(const DWChar* s, int n)
    {
        DAssert(!is_finalized());
        if (is_finalized() || s == NULL || n <= 0) return;
        int avail = buffer_.length() - 1 - position_;
        if (avail <= 0) return;
        if (n > avail) n = avail;
        DStdLib::memmove(&buffer_[position_], s, (DSizeT)n * sizeof(DWChar));
        position_ += n;
    }

    void AddSubstring(const DWChar* s, DInt32 start, DInt32 count)
    {
        if (is_finalized() || s == NULL || count <= 0) return;
        if (start < 0) start = 0;
        DInt32 len = (DInt32)DStdLib::wcslen(s);
        if (start >= len) return;
        if (count > len - start) count = len - start;
        AddSubstring(s + start, count);
    }

    void AddSubstring(const DString& str, DInt32 start, DInt32 count)
    {
        if (is_finalized() || count <= 0) return;
        if (start < 0) start = 0;
        DInt32 len = str.GetLength();
        if (start >= len) return;
        if (count > len - start) count = len - start;
        AddSubstring(str.GetStr() + start, count);
    }

    void AddSubstring(DStringRef str, DInt32 start, DInt32 count)
    {
        if (is_finalized() || count <= 0) return;
        if (start < 0) start = 0;
        DInt32 len = str.length();
        if (start >= len) return;
        if (count > len - start) count = len - start;
        AddSubstring(str.GetStr() + start, count);
    }

#if defined(BUILD_FOR_WINDOWS)
    void AddSubstring(const wchar_t* s, int n)
    {
        AddSubstring((const DWChar*)s, n);
    }

    void AddSubstring(const wchar_t* s, DInt32 start, DInt32 count)
    {
        AddSubstring((const DWChar*)s, start, count);
    }
#endif

    void AddPadding(DWChar c, int count)
    {
        for (int i = 0; i < count; i++)
        {
            AddCharacter(c);
        }
    }

    DWChar* Finalize()
    {
        DAssert(!is_finalized());
        if (!is_finalized() && buffer_.length() > 0)
        {
            int idx = (position_ < buffer_.length()) ? position_ : (buffer_.length() - 1);
            buffer_[idx] = (DWChar)0;
            position_ = -1;
        }
        else if (!is_finalized())
        {
            position_ = -1;
        }
        DAssert(is_finalized());
        return buffer_.start();
    }

private:
    DVector<DWChar> buffer_;
    int position_;
    bool is_finalized() const
    {
        return position_ < 0;
    }

    D_DISALLOW_COPY_AND_ASSIGN(DStringWBuilder)
};
