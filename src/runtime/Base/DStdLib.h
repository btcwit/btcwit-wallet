//
//  DStdLib.h
//
//  Created by BTCWit Contributors on 06/27/2017 for Dream.
//  Copyright 2018. All rights reserved.
//
//  Dream 自实现的 C 标准库. 全静态接口, 不依赖 libc.
//
//  提供工程使用的 C 库子集; 不是完整 ISO C99/C11 实现. 部分能力走相邻头
//  (DMath/DTime/DFile/...). 支持范围见 runtime design notes
//
//  与 libc 同名、绝大多数语义相同, 调用方基本可以 1:1 替换 —— 例外都列在下面「与 libc 的已知差异」里
//  (台账 §5.7: 这里原来写的是 "同名同语义, 可以 1:1 替换", 不对), 按 libc 的直觉用之前先看一眼:
//    DStdLib::strlen("x")       ↔ ::strlen("x")
//    DStdLib::snprintf(...)     ↔ ::snprintf(...)
//    DStdLib::strtol(...)       ↔ ::strtol(...)
//
//  实现细节:
//    - ctype 函数走查表 (256-byte LUT), O(1) 比 libc 的 locale-aware 快.
//    - str* 函数手写循环 (8 字节 SWAR); 无 SIMD 版本 (旧注释提的
//      DStdLib_simd.cpp 从不存在, 2026-09-22 订正).
//    - printf / snprintf 走 DStrFmt 引擎.
//    - 数值转换 (atoi/strtol/strtod) 走 DNumConv.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
// 不 #include <stddef.h>: size_t 用 DSizeT (DTypes.h, ABI 兼容); NULL 经
// DConfig 链路提供. 整个 DStdLib.h 现已零 C-lib include.

// [ABSTRACTION] Base 层不应在 header 里 leak C 库 / 平台 header. 旧码
// `#include <stdio.h>` 让所有 #include "DStdLib.h" 的 consumer 透传拿到
// FILE*/printf/etc 命名空间污染. 本 header public surface 只用 Dream 类型,
// 不需要 stdio.h. 内部 .cpp 实现自己 include 即可.
//
// stddef.h 是 freestanding-required header, 只暴露 size_t/ptrdiff_t/NULL/
// offsetof 不引入 stdio/runtime, 影响最小.


// ----------------------------------------------------------------------------
// DStdLib — Dream 自实现的 C 库核心子集 + 转发层.
//
// 自实现 (Dream-native, 不依赖 libc):
//   - <ctype.h> + <wctype.h>: isalpha / isdigit / iswxxx 等 (LUT)
//   - <string.h> + <wchar.h>: strcpy / strstr / memcpy / wcsxxx 全套 (SWAR)
//   - <stdio.h> 格式化: printf / snprintf / scanf / sscanf (DStrFmt 引擎)
//   - <stdlib.h> 数值: atoi / strtol / strtod 全套 (DNumConv) + _n 后缀
//   - 算法: qsort / bsearch
//   - 流程: abort / exit / abs / div / llabs / lldiv / srand / rand
//   - 字节序: Swap16/32/64 + SignEx
//
// 转发到 sister 模块 (by-design, 关注点分离):
//   - <math.h>     → DMath.h (自实现, fdlibm-derived)
//   - <time.h>     → DTime.h
//   - <errno.h>    → DError.h
//   - <stdio.h> FILE* I/O (fopen/fread/fwrite/...) → DFile.h (无 C99 FILE* API)
//   - 多字节 mblen/mbtowc/mbstowcs → DUTF8.h / DUTF16.h (走 Unicode codec)
//
// 转发平台 (by-design, 需平台原语):
//   - <signal.h>: signal / raise → DBaseAPI 平台 trap
//   - getenv → DBaseAPI::getenv_native
//   - <fenv.h>: fegetround / fesetround → DBaseAPI 浅实现 (仅记 mode)
//   - <setjmp.h>: opt-in "Base/DSetjmp.h" (C 语言 setjmp 不可包函数)
//
// 设计内不实装 (stub 返默认):
//   - <locale.h>: setlocale 永远返 "C", Dream 是 UTF-8 native —— 所以 strcoll / strxfrm / wcscoll / wcsxfrm 按
//     C locale 实装 (与 strcmp 同序 / 恒等变换; 台账 §2.28 之前是返 0 的 stub)
//
// 与 libc 的已知差异 (台账 §5.7 收拢、逐条核过实现; 散在各声明处的说明以这里为准):
//   - 长度: strlen / strlen_q / wcslen 返 DUInt32 不是 size_t —— 超过 4 GB 的串长度会回绕 (64 位上也一样)。
//   - 宽字符: DWChar 是 char16_t (UTF-16 单元), 不是 wchar_t (Linux / Mac 上 wchar_t 是 32 位); wcs* 都按 16 位单元计。
//   - strtok / wcstok: 有内部状态、不可重入 (C99 的 wcstok 是带状态参数的三参数版, 这里是两参数), 没有 strtok_r。
//   - memcpy_s / DMemCopy / DMemMove: count > dstcap 时 Debug 断言、Release 截到 dstcap —— 不是 C11 Annex K 的
//     "清零目标 + 返回错误码"。
//   - printf 系 (DStrFmt 引擎):
//       · %g / %G 输出最短往返表示, 不看精度, 无穷 / NaN 打成 Infinity / NaN (DB 序列化 / DJson 依赖, 见
//         DStrFmt::AddNode_g);
//       · %p 不带 0x, 是按指针字宽补 0 的大写十六进制 (64 位 16 位、32 位 8 位, MSVC 风格), 空指针也照打数字
//         (glibc 是 0x.. / (nil)); 超出字宽的宽度补空格、- 左对齐 (台账 §2.26 之前也补 0、- 不生效);
//       · %S 将 UTF-16 字符串转成 UTF-8; %C 仅取单字节, 不支持 Unicode 字符输出, 只应用于 ASCII;
//         %b 二进制与 %I64 等 MS 尺寸前缀是扩展; %a/%A 十六进制浮点输出未实现;
//       · 台账 §2.24-§2.30 查出的格式化与 C99 / glibc 的不一致都已修 (2026-09-15): 带符号 / # 前缀配精度时补 0 的
//         位置; 恰好一半舍入到偶数; %f / %e 的 inf / nan 拼写 (%E / %F 大写)、-0.0 的负号、# 配精度 0 的小数点、
//         %#b 的 0b、认得 %F; %f 的整数部分不再限 60 位. 格式解析的宽度/精度上限为 65536;
//         分配或转换失败返 -1, 不能当合法空输出或部分成功处理。
//   - sscanf: 不支持 %[abc] / %[^abc] 字符类、%a 十六进制浮点、%lc/%ls 宽扫描、j/z/t 修饰。
//     不支持的格式在取参数/写入之前停止；整数与 %n 支持 hh/h/l/ll，浮点支持普通/l/L。
//   - 宽 printf (swprintf / swnprintf / vsw*): 实现是 "宽 → 窄 → 宽" 的 ASCII 桥 —— 格式串与输出里的非 ASCII 字符会坏,
//     不支持宽字符串 %s 实参. 格式串上限 1023、输出上限 2047 字符, 返回实际写入长度而非截断前完整长度;
//     不带容量的 swprintf / vswprintf 还假定缓冲 >= 256 DWChar, 新代码用 swnprintf。
//   - locale: setlocale 恒返 "C", strcoll / strxfrm 等照 C locale 算 (台账 §2.28 之前 coll 恒返 0、xfrm 恒返 0 且
//     不写目标); strxfrm / wcsxfrm 目标不够大时给补了 NUL 的截断前缀 (glibc 不补 NUL, C99 说内容不确定)。
//   - fenv: fegetround / fesetround 只记模式、不改硬件; feclearexcept / fetestexcept 恒返 0。
//   - rand: D_RAND_MAX = 32767 (glibc 是 2^31-1); 不是加密随机。
//
// 方法按 C99 章节分组 (注释里的 (N)xxx.h 标号). 每个方法的语义 = libc 同名, 例外见上面的差异表。
// ----------------------------------------------------------------------------
class DAPI DStdLib
{
public:
    //(1)assert.h
    // 断言. expression=0 时打印诊断并 abort. NDEBUG 下空操作.
    static DVoid dassert(int expression);

    //(2)ctype.h — 字符分类 + 大小写转换. 走 256-byte LUT, O(1).
    static DInt32 isalnum(DInt32 c);   // 字母或数字
    static DInt32 isalpha(DInt32 c);   // 字母
    static DInt32 iscntrl(DInt32 c);   // 控制字符 (0..31, 127)
    static DInt32 isdigit(DInt32 c);   // '0'..'9'
    static DInt32 isgraph(DInt32 c);   // 可见且非空格
    static DInt32 islower(DInt32 c);   // 'a'..'z'
    static DInt32 isprint(DInt32 c);   // 可打印 (含空格)
    static DInt32 ispunct(DInt32 c);   // 标点
    static DInt32 isspace(DInt32 c);   // 空白 (' '/\t/\n/\v/\f/\r)
    static DInt32 isupper(DInt32 c);   // 'A'..'Z'
    static DInt32 isxdigit(DInt32 c);  // 0-9 a-f A-F
    static DInt32 tolower(DInt32 c);   // 大写转小写
    static DInt32 toupper(DInt32 c);   // 小写转大写
    //new — Dream 扩展
    static DInt32 isdigit1_9(DInt32 c);  // '1'..'9' (不含 '0')
    static DInt32 isatof(DInt32 c);      // 'a'..'f' (lower hex digit)
    static DInt32 isAtoF(DInt32 c);      // 'A'..'F' (upper hex digit)
    static DInt32 isblank(DInt32 c);     // ' ' 或 '\t' (C++11)
    static DBool isspacew(DInt32 c);     // Unicode 空白 (含   等)

    //(3)error.h
    //See DError.h

    //(4)float.h
    //See DFloatKit.h

    //(5)limit.h 16 Marcos
    //See DTypes.h

    //(6)locale.h
    //Avoid Use

    //(7)math.h
    //See DMath.h

    //(8)setjmp.h
    //Avoid Use

    //(9)signal.h
    //See DMsgQueue.h

    //(10)stdarg.h
    //See DConfig_XXX.h

    //(11)stddef.h
    //See this file below

    //(12)stdio.h — 格式化 IO. 文件操作走 DFile, 不在这里.

    // printf-style 格式化输出. 内部走 DStrFmt 引擎. 例: printf("%d\n", 42).
    // 分配或转换失败返 -1; 合法空输出仍返 0。
    static DInt32 printf(DCStr format, ...);
    // 算 format 应用 va 后的字符数, 不实际写入. 给 caller 预分配 buffer 用.
    // 分配或转换失败返 -1。
    static DInt32 fmtlen(DCStr format, DVAList va);
    // 写到 buffer, 上限 bufSize. 返完整长度 (即使被截断, C99 §7.19.6.5).
    // 分配或转换失败返 -1; buffer 非空且容量为正时清空首字符。
    // 例: snprintf(buf, 64, "x=%d", 42);
    static DInt32 snprintf(DChar* buffer, DInt32 bufSize, DCStr format, ...);
    // snprintf 的 va_list 版.
    static DInt32 vsnprintf(DChar* buffer, DInt32 bufSize, DCStr format, DVAList va);

    // 输入 (stdin → buf). **stub: 未实现, 恒返 0** (设计内不实装 — 读 stdin
    // 用 DFile/DBaseAPI 的流接口拿数据后再走 sscanf).
    static DInt32 scanf(DCStr format, ...);
    // 从 buffer (而不是 stdin) 读. 不实现 wide variants.
    // 走 Dream-native parser (无 libc ::vsscanf). 支持: %d %i %u %o %x %X %b %s
    // %c %[...] %[^...] %n %% + 可选宽度 (e.g. %255s) + suppress (%*) + 长度修饰 hh/h/l/ll/L,
    // 十进制浮点 %f / %e / %g (支持超长有效位流式扫描、精确 inf/infinity/nan 与 -nan 符号保持) 及 0b 二进制前缀.
    static DInt32 sscanf(DCStr buffer, DCStr format, ...);
    // va_list 入参版, sscanf 内部走它.
    static DInt32 vsscanf(DCStr buffer, DCStr format, DVAList va);

    // Direct IO — 不格式化, 直接写/读 byte. 给 logger / panic 用 (避免递归).
    static DInt32 print_static(DCStr buf, DInt32 size);
    static DInt32 readinput(DVoid* buf, DInt32 bufSize);

    // stderr 直写 — CLI 工具区分诊断/进度(stderr) 与数据(stdout)。Win 走
    // STD_ERROR_HANDLE, POSIX 走 fd 2。eprintf 是其 printf 版 (DStrFmt 引擎)。
    static DInt32 print_err_static(DCStr buf, DInt32 size);
    static DInt32 eprintf(DCStr format, ...);

    //(13)stdlib.h — 数值转换 / 进程控制 / 算术.
    //内存操作走 DMemAlloc. 算法 (qsort/bsearch) 见下.

    // http://www.cplusplus.com/reference/cstdlib/
    // String conversion: String -> Number. 全部跳前置空格 + 处理 +/- + 进制前缀.

    // 字符串 → double. 无 endptr 版. 失败返 0.
    static DDouble atof(DCStr str);
    // 字符串 → int32.
    static DInt32 atoi(DCStr str);
    // 字符串 → long (32-bit Dream 上等价 atoi).
    static DInt32 atol(DCStr str);
    // C++11: 字符串 → int64.
    static DInt64 atoll(DCStr str);  //C++11

    // strtod 等: 带 endptr 输出"消费到哪里"; base 控制进制 (0=auto-detect).
    static DDouble strtod(DCStr str, DChar** endptr);
    // 带显式长度的重载: 只看 [str, str+len), str 不要求 NUL 终止。无长度版对
    // 剩余输入整段 strlen — 指向大文档中段时 (DJson 数字) 是 O(文档长) 扫描。
    static DDouble strtod(DCStr str, DInt32 len, DChar** endptr);
    static DFloat strtof(DCStr str, DChar** endptr);  //C++11
    static DInt32 strtol(DCStr str, DChar** endptr, DInt32 base);
    static DLDouble strtold(DCStr str, DChar** endptr);             //C++11
    static DInt64 strtoll(DCStr str, DChar** endptr, DInt32 base);  //C++11
    static DUInt32 strtoul(DCStr str, DChar** endptr, DInt32 base);
    static DUInt64 strtoull(DCStr str, DChar** endptr, DInt32 base);  //C++11

    // Dream native base-N parser (POSIX strtol 语义), 不依赖 libc <stdlib.h>.
    // 上面 strtol/strtoll/strtoul/strtoull 在 base!=10 时走这个; base==10 走
    // DNumConv. _n suffix 区分 (libc 版 与 Dream 版).
    static DInt32 strtol_n(DCStr str, DChar** endptr, DInt32 base);
    static DInt64 strtoll_n(DCStr str, DChar** endptr, DInt32 base);
    static DUInt32 strtoul_n(DCStr str, DChar** endptr, DInt32 base);
    static DUInt64 strtoull_n(DCStr str, DChar** endptr, DInt32 base);

    // Wide-string 数值转换 — DWChar (UCS-2) 输入. UTF-16 unicode 数字也支持.
    // 与 libc 的差异 (2026-09-22 记入): endptr 非空时**恒写 NULL**(不指向停止
    // 处, 别拿 *endptr==str 判失败 — 判失败看返回值是否为 0); 输入超 64 宽字
    // 符静默截断.
    static DDouble wcstod(DCWStr wcstr, DChar** endptr);
    static DInt32 wcstol(DCWStr wcstr, DChar** endptr, DInt32 base);
    static DUInt32 wcstoul(DCWStr wcstr, DChar** endptr, DInt32 base);

    // 整数 → 字符串. POSIX 不规定, 多平台都有但参数顺序乱; Dream 统一固定基 10.
    // 例: char buf[16]; DStdLib::itoa(42, buf); → buf="42".
    static DChar* itoa(DInt32 value, DChar* str);

    // 十进制无符号 → 字符串核心 (全库唯一实现; DNumConv/DStrFmt 都走这里).
    // 两位查表: 每处理两个十进制位付一次除法, u64 最坏 20 位 = 10 次除法
    // (旧的逐位 %10 副本曾散在 4 个文件里, 已全部收敛到这).
    // 从 bufEnd 往前写 (返回首字符指针, *outLen 为位数); u==0 输出 "0",
    // 无前导零. 调用方缓冲保证 bufEnd 前方 ≥ 20 字节 (u64 最大位数).
    // 例: char buf[24]; int n; char* p = DStdLib::U64ToDecChars(buf+24, 123, &n);
    static DChar* U64ToDecChars(DChar* bufEnd, DUInt64 u, DInt32* outLen);

    //Random — 走 LCG, 不是加密强度. 加密用 DCSPRNG.
    // 首次 rand() 前未 srand 过则自动播种 (单调钟+地址熵, 跨进程/跨启动不重复);
    // srand 之后为确定序列. 状态推进线程安全 (原子 CAS).
    static DVoid srand(DUInt32 seed);
    static DUInt32 rand();

    //Environment — 进程控制.
    // abort: 退出 (exit(D_EXIT_FAILURE) 的别名 — 不 raise SIGABRT、不调 atexit;
    //   此接口不提供 SIGABRT 或退出回调语义; 正常 main 返回另由运行时执行退出回调).
    static DVoid abort();
    // exit: 退出 (Windows ExitProcess / Unix _exit — 不调 atexit、不 flush stdio;
    //   CRT 构建下同样走直接退出. 旧注释称"调 atexit, flush stdio"失实, 同上订正).
    static DVoid exit(DUInt32 code);
    // [ABSTRACTION] 移除以下 dead+leaky API:
    //   - atexit(void (*)(void))      不作为 DStdLib API 暴露; CRT ABI 用于正常返回/模块卸载
    //   - getenv(const char*)         未实现, 走 raw `char*`, 无 const-DCStr
    //   - system(const char*)         未实现, shell-injection 风险, 不应在 base 暴露
    //   - mblen/mbtowc/wctomb         走平台 wchar_t (16/32-bit 不一致), 见
    //                                  DUTF8/DUTF16 模块的 Dream-typed API
    // C11 quick_exit / _Exit / at_quick_exit 也不暴露.

    typedef struct _ldiv_t
    {
        DInt32 quot;
        DInt32 rem;
    } Div_t;

    typedef struct _lldiv_t
    {
        DInt64 quot;
        DInt64 rem;
    } Div64_t;

    //Integer arithmetics

    // |n|. INT_MIN 时溢出未定义 (返 INT_MIN, 同 C99).
    static DInt32 abs(DInt32 n);
    // 同时返商 + 余. 比单调 / 和 % 快 (一条 idiv).
    static Div_t div(DInt32 numer, DInt32 denom);
    //static long int labs(long int n);
    //static ldiv_t ldiv(long int numer, long int denom);
    // 64-bit abs / div (C11).
    static DInt64 llabs(DInt64 n);                     // C11
    static Div64_t lldiv(DInt64 numer, DInt64 denom);  // C11

    //Conversions
    // [ABSTRACTION] 旧 mblen/mbtowc/wctomb 用平台 wchar_t/size_t/raw char,
    // wchar_t 在 Win 是 16-bit, Linux 是 32-bit, 行为不一致. Dream 用
    // DUTF8/DUTF16 module 提供平台一致 char16_t-based API. 这两个 wcstombsz/
    // mbstowcsz 走 Dream 类型保留.
    // count 是最多转换的源宽字符数 (DWChar, 含首个 NUL; 遇首个 NUL 即停, 绝不越过 NUL 读);
    // mbstr 必须预留至少 count * 2 字节的 worst-case GBK 容量 (与 C 标准 wcstombs 的字节上限不同)。
    static DInt32 wcstombsz(DCWStr wcstr, DChar* mbstr, DSizeT count);  //Unicode -> Ansi
    static DInt32 mbstowcsz(DWChar* wcstr, DCStr mbstr, DSizeT count);  //Ansi -> Unicode

    //(14)string.h — 字节内存 + ANSI 字符串. 全部走 Dream-implementation, 不调
    //libc. memcpy/memmove/memset 是热点, 多 unroll + 8 字节 SWAR (无 SIMD —
    //NO_CRT+MSVC 的 mem* 走 __stosb/__movsb intrinsic; 旧注释"SSE/NEON"失实,
    //2026-09-22 订正).

    // 找 c (DByte) 在 [buf, buf+count) 中第一次出现. 找到返指针, 否则 NULL.
    static DVoid* memchr(const DVoid* buf, DInt32 c, DSizeT count);
    // 反向查找 c (DByte) 在 [buf, buf+count) 中最后一次出现 (GNU/POSIX 扩展). 找到返指针, 否则 NULL.
    static DVoid* memrchr(const DVoid* buf, DInt32 c, DSizeT count);
    // 在二进制区间 [haystack, haystack+haystackLen) 中查找子串 [needle, needle+needleLen) (Two-Way O(N) 线性时间).
    static DVoid* memmem(const DVoid* haystack, DSizeT haystackLen, const DVoid* needle, DSizeT needleLen);
    // 字节级比较. 返 -/0/+ (按 unsigned char).
    static DInt32 memcmp(const DVoid* buf1, const DVoid* buf2, DSizeT count);
    // 字节拷贝. 区域重叠时 UB (用 memmove).
    static DVoid* memcpy(DVoid* dest, const DVoid* src, DSizeT count);
    // 区域重叠安全的拷贝.
    static DVoid* memmove(DVoid* dest, const DVoid* src, DSizeT count);
    // 带目标容量的安全拷贝: 实拷 min(count, dstcap), count>dstcap 时 debug 断言、
    // release 截断 (防目标溢出). DMemCopy/DMemMove 宏走这里, 见文件尾。
    static DVoid* memcpy_s(DVoid* dest, DSizeT dstcap, const DVoid* src, DSizeT count);
    static DVoid* memmove_s(DVoid* dest, DSizeT dstcap, const DVoid* src, DSizeT count);
    // 把 count 个字节置成 c (低 8 位).
    static DVoid* memset(DVoid* dest, DInt32 c, DSizeT count);

    // 字符串拼接. dest 必须有足够空间. 返 dest.
    static DChar* strcat(DChar* strDest, DCStr strSource);
    // 找字符 c 第一次出现. NULL 没找到.
    static DChar* strchr(DCStr str, DInt32 c);
    // strchr 的"quick"版: 行为同 strchr (遇 NUL 停, c 按 char 比), 按对齐的 4 字节一组扫。
    static DChar* strchr_q(DCStr str, DInt32 c);
    // 字典序比较. 返 -/0/+.
    static DInt32 strcmp(DCStr str1, DCStr str2);
    // Locale-aware 比较. setlocale 恒是 "C", 所以与 strcmp 同序 (台账 §2.28; 之前恒返 0, 任何两个串都算相等)。
    static DInt32 strcoll(DCStr string1, DCStr string2);
    // 拷贝包括 NUL. dest 必须够大. 返 dest.
    static DChar* strcpy(DChar* strDest, DCStr strSource);

    // 长度 = str 前最大 prefix 长度, 其中 prefix 不含 strCharSet 任何字符.
    static DSizeT strcspn(DCStr str, DCStr strCharSet);
    // errno → message. NIP, 走 locale.
    static DChar* strerror(DInt32 errnum);  //NIP, Locale Related
    // 字符串字节长度 (不含 NUL). 返 DUInt32 不是 size_t: 超过 4 GB 会回绕 (见文件头的差异表).
    static DUInt32 strlen(DCStr str);
    // POSIX 有界长度: 最多扫 maxlen 字节, 遇 NUL 停, 返 [0, maxlen].
    static DSizeT strnlen(DCStr str, DSizeT maxlen);
    // strlen 的"bounded"版 — 上限 maxlen, 防野指针 strlen 走死.
    static DUInt32 strlen_q(DCStr str, DUInt32 maxlen);
    // 拼最多 count 字符. 安全版 strcat.
    static DChar* strncat(DChar* strDest, DCStr strSource, DSizeT count);
    // 比较前 count 字符.
    static DInt32 strncmp(DCStr string1, DCStr string2, DSizeT count);

    // 拷贝 count 字符 (不足补 NUL, 超出截断不补 NUL — C99 quirky).
    static DChar* strncpy(DChar* strDest, DCStr strSource, DSizeT count);
    // 找 strCharSet 中任一字符在 str 第一次出现.
    static DChar* strpbrk(DCStr str, DCStr strCharSet);
    // 找字符 c 最后一次出现.
    static DChar* strrchr(DCStr str, DInt32 c);
    // 长度 = str 前最大 prefix 长度, 其中字符全在 strCharSet 中.
    static DSizeT strspn(DCStr str, DCStr strCharSet);
    // 子串查找 (KMP / Boyer-Moore). 找到返起始指针.
    static DChar* strstr(DCStr str, DCStr strSearch);

    // 分割串 — 用 strDelimit 中字符分隔. 第一次传 str, 后续传 NULL 取下个 token.
    // 内部状态为 thread_local (跨线程互不干扰; 同线程嵌套分词请用 strtok_r).
    static DChar* strtok(DChar* strToken, DCStr strDelimit);
    // POSIX 可重入分割串 — 显式由 *context 维护扫描进度.
    static DChar* strtok_r(DChar* strToken, DCStr strDelimit, DChar** context);
    // Locale 字符串变换 (排序键). C locale 下是恒等变换: 返回源串长度; count > 0 时拷 min(长度, count - 1) 个字符
    // 并补 NUL, 返回值 >= count 说明目标不够大; count == 0 时 strDest 可以是 NULL (台账 §2.28; 之前恒返 0、不写目标)。
    static DSizeT strxfrm(DChar* strDest, DCStr strSource, DSizeT count);

    //not in C89 — POSIX / BSD 扩展.

    // 字符串反转 in-place.
    static DChar* strrev(DChar* str);
    // 大小写不敏感 strcmp.
    static DInt32 stricmp(DCStr string1, DCStr string2);
    // 分配新 buffer 拷贝 strSource. caller 负责 DFREE.
    static DChar* strdup(DCStr strSource);
    // strdup 但接受 DByte* (二进制 buffer). 用于 protobuf 等场景.
    static DByte* mbsdup(const DByte* strSource);

    //New — Dream 扩展.

    // 双字节连续匹配查找 — 找连续两字节 (p[0] == ch1 && p[1] == ch2) 第一次出现;
    // 未找到时返回指向末尾 '\0' 的指针 (p == NULL 时返 NULL)。
    static DChar* strchr_db(DChar* p, DChar ch1, DChar ch2);
    // ANSI char-by-char walk. Win 上识别 DBCS (CharNextA 平台同名).
    static DChar* CharNextA(DChar* p);
    static DChar* CharNextA(DCStr p);
    // 整串转大写 (ASCII only).
    static DVoid MakeUpperA(DChar* p);
    // 整串转小写.
    static DVoid MakeLowerA(DChar* p);
    // UTF-8 byte stream walk (识别 1/2/3/4 byte multi-byte sequence).
    // 例: char* p = utf8str; p = DStdLib::CharNextU8(p);  // 跳到下个 unicode char
    static DChar* CharNextU8(DChar* p);
    static DChar* CharNextU8(DCStr p);

    //Unicode (wchar.h) — 上面 str* 系列的 wide-char 对应版本.
    // DWChar = char16_t = UCS-2; count 单位是 wchar 不是字节.

    static DWChar* wcscat(DWChar* strDest, DCWStr strSource);
    static DWChar* wcschr(DWChar* p, DWChar ch);
    static DInt32 wcscmp(DCWStr pstrOne, DCWStr pstrOther);
    static DInt32 wcscoll(DCWStr pstrOne, DCWStr pstrOther);  // 同 strcoll: 与 wcscmp 同序 (台账 §2.28)
    static DWChar* wcscpy(DWChar* strDest, DCWStr strSource);

    static DInt32 wcscspn(DCWStr pStr, DCWStr pCharSet);
    static DWChar* wcserror(DInt32 errnum);  //NIP, Locale Related
    static DUInt32 wcslen(DCWStr str);
    static DSizeT wcsnlen(DCWStr str, DSizeT maxlen);
    static DWChar* wcsncat(DWChar* strDest, DCWStr strSource, DSizeT count);
    static DInt32 wcsncmp(DCWStr string1, DCWStr string2, DSizeT count);

    static DWChar* wcsncpy(DWChar* strDest, DCWStr strSource, DSizeT count);
    static DCWStr wcspbrk(DCWStr p, DCWStr lpszCharSet);
    static DWChar* wcsrchr(DWChar* p, DWChar ch);
    static DInt32 wcsspn(DCWStr pStr, DCWStr pCharSet);
    static DCWStr wcsstr(DCWStr pStr, DCWStr pCharSet);

    static DWChar* wcstok(DWChar* strToken, DCWStr strDelimit);
    static DSizeT wcsxfrm(DWChar* strDest, DCWStr strSource, DSizeT count);  // 同 strxfrm, 单位是 DWChar (台账 §2.28)

    //not in C89 — wide string extensions.
    static DWChar* wcsrev(DWChar* pStr);
    static DInt32 wcsicmp(DCWStr pstrOne, DCWStr pstrOther);
    static DWChar* wcsdup(DCWStr strSource);

    //New — Dream wide ext.
    static DWChar* wcschr_db(DCWStr p, DWChar ch1, DWChar ch2);

    // <wctype.h> — 宽字符分类. C99 §7.25 "C" locale 语义: 只 ASCII 范围
    // (< 0x80) 走 ASCII 分类, 高位 (Unicode) 一律返 0. 对应 isalpha/isdigit
    // 等的 wide 变体.
    static DInt32 iswalpha(DWChar c);
    static DInt32 iswdigit(DWChar c);
    static DInt32 iswxdigit(DWChar c);
    static DInt32 iswspace(DWChar c);
    static DInt32 iswupper(DWChar c);
    static DInt32 iswlower(DWChar c);
    static DInt32 iswpunct(DWChar c);
    static DInt32 iswprint(DWChar c);
    static DInt32 iswgraph(DWChar c);
    static DInt32 iswcntrl(DWChar c);
    static DInt32 iswalnum(DWChar c);
    static DWChar towlower(DWChar c);
    static DWChar towupper(DWChar c);

    // <wchar.h> wmem* — 宽字符数组的 memcpy/memmove/memset/memcmp.
    // count 是 DWChar 元素数, 不是字节数 (跟 C99 一致).
    static DWChar* wmemcpy(DWChar* dest, const DWChar* src, DSizeT count);
    static DWChar* wmemmove(DWChar* dest, const DWChar* src, DSizeT count);
    static DWChar* wmemset(DWChar* dest, DWChar c, DSizeT count);
    static DInt32 wmemcmp(const DWChar* buf1, const DWChar* buf2, DSizeT count);

    // <stdlib.h> bsearch / qsort — 通用二分查找 + 快速排序.
    // 函数指针签名跟 C99 完全一致.
    static DVoid* bsearch(const DVoid* key, const DVoid* base, DSizeT nmemb, DSizeT size,
                          DInt32 (*cmp)(const DVoid*, const DVoid*));
    static DVoid qsort(DVoid* base, DSizeT nmemb, DSizeT size, DInt32 (*cmp)(const DVoid*, const DVoid*));

    // <stdlib.h> getenv — 走 DBaseAPI::getenv_native 拿平台 env var (Win 上是 UTF-8, 不限长度, 指针一直有效; 见那里).
    // 返 nullptr 表示未定义.
    static DCStr getenv(DCStr name);

    // <signal.h> — DBaseAPI::signal_register / raise_signal 转发. C99 §7.14.
    // 用 DSignalHandler typedef 取代 void(*)(int).
    typedef void (*DSignalHandler)(DInt32 sig);
    static DSignalHandler signal(DInt32 sig, DSignalHandler handler);
    static DInt32 raise(DInt32 sig);

    // <locale.h> — Dream UTF-8 路径不走 locale. setlocale 永远返 "C";
    // localeconv 返 C99 §7.11.2.1 "C" locale 默认值 lconv. 实现"在", 但行为
    // 是固定 stub, 给移植代码无 surprise.
    struct DLConv
    {
        DCStr decimal_point;       // "."
        DCStr thousands_sep;       // ""
        DCStr grouping;            // ""
        DCStr mon_decimal_point;   // ""
        DCStr mon_thousands_sep;   // ""
        DCStr mon_grouping;        // ""
        DCStr positive_sign;       // ""
        DCStr negative_sign;       // ""
        DCStr currency_symbol;     // ""
        DChar frac_digits;         // 0xFF (CHAR_MAX = "unspecified" per C99)
        DChar p_cs_precedes;       // 0xFF
        DChar n_cs_precedes;       // 0xFF
        DChar p_sep_by_space;      // 0xFF
        DChar n_sep_by_space;      // 0xFF
        DChar p_sign_posn;         // 0xFF
        DChar n_sign_posn;         // 0xFF
        DCStr int_curr_symbol;     // ""
        DChar int_frac_digits;     // 0xFF
        DChar int_p_cs_precedes;   // 0xFF
        DChar int_n_cs_precedes;   // 0xFF
        DChar int_p_sep_by_space;  // 0xFF
        DChar int_n_sep_by_space;  // 0xFF
        DChar int_p_sign_posn;     // 0xFF
        DChar int_n_sign_posn;     // 0xFF
    };
    static DCStr setlocale(DInt32 category, DCStr locale);  // 永远返 "C"
    static const DLConv* localeconv();                      // 返 C locale 默认

    // <fenv.h> 转发 (C99 §7.6). Dream stub 实现: round 模式只记不改硬件,
    // exceptions 一律 0. round 常量 D_FE_TONEAREST 等在 DBaseAPI.
    static DInt32 fegetround();
    static DInt32 fesetround(DInt32 rmode);
    static DInt32 feclearexcept(DInt32 except_mask);
    static DInt32 fetestexcept(DInt32 except_mask);

    // <setjmp.h> — 非局部跳转. setjmp 必须是宏 (return twice), 真正实现
    // 走编译器 intrinsic. DJmpBuf 是 opaque 512-byte buffer, 容纳任意平台
    // 的 jmp_buf (GCC builtin 5*ptr=40B, MSVC _setjmp ~256B).
    // 用法:
    //   DJmpBuf env;
    //   if (DSetjmp(env) == 0) {
    //       // 第一次: 设置 longjmp 目标
    //       DLongjmp(env, 42);   // 跳回 DSetjmp, 返 42
    //   }
    // <setjmp.h> — 不在 DStdLib.h 暴露 (setjmp 必须宏直调 libc, 不同平台
    // jmp_buf 类型不同, forward-decl 跟 <setjmp.h> 真实声明冲突). 上层
    // 需要时 #include "Base/DSetjmp.h" opt-in.

    // Wide Printf — wide → narrow (ASCII zero-extend) bridge. ASCII-only 格式
    // 跨平台等价 (Win/Linux/Mac 同实现); 不依赖 UCRT _vsnwprintf_s.
    // 新代码请用带 bufSize 的 swnprintf/vswnprintf. 无 size 的 swprintf/
    // vswprintf 是 legacy 入口: 内部假定 buffer 容量 >= 256 DWChar (不足则
    // 写溢出!), 超长结果截断到 255+NUL.
    static DInt32 swnprintf(DWChar* buffer, DInt32 bufSize, DCWStr format, ...);
    static DInt32 vswnprintf(DWChar* buffer, DInt32 bufSize, DCWStr format, DVAList va);
    static DInt32 swprintf(DWChar* buffer, DCWStr format, ...);
    static DInt32 vswprintf(DWChar* buffer, DCWStr format, DVAList va);
    static DWChar* CharNextW(DWChar* p);
    static DWChar* CharNextW(DCWStr p);
    static DVoid MakeUpperW(DWChar* p);
    static DVoid MakeLowerW(DWChar* p);

    //(15)time.h
    //See DTime.h

    //Misc
    static DUInt16 Swap16(DUInt16 h);
    static DUInt32 Swap32(DUInt32 h);
    static DUInt64 Swap64(DUInt64 h);
    static DUInt64 SignEx(DUInt8 h);
    static DUInt64 SignEx(DUInt16 h);
    static DUInt64 SignEx(DUInt32 h);

    static DVoid Debug(DCStr name, DUInt32 val);
    static DVoid Debug(DCStr name, DUInt64 val);
    static DVoid Debug(DCStr name, DChar* val);
    static DVoid Debug(DCStr name, DDouble val);

    D_DISALLOW_ALL_DEFAULT(DStdLib)
};

// DSetjmp / DLongjmp 单独 opt-in header: "Base/DSetjmp.h"


////////////////////////////////////////////////////////////////////
// ctype.h

extern const DUInt16 ctype_tab[257];
extern const DUInt16* _Ctype;

//extern will remove the static property of const
extern const DChar hexLetter[16];
extern const DWChar hexwLetter[16];
extern const DChar hexTable[512];

// ctype code bits (11 kinds)
#define D_ON 0x400  // One - Nine 9
#define D_XA 0x200  // extra alphabetic 26
#define D_XS 0x100  // extra space
#define D_BB 0x80   // BEL, BS, etc
#define D_CN 0x40   // CR, FF, HT, NL, VT 0-31 BS=Backspace(127) 33
#define D_DI 0x20   // '0'-'9' 10
#define D_LO 0x10   // 'a'-'z' 26
#define D_PU 0x08   // punctuation !"#$%&'();<=>?[\]*+,-./:^_{|}~ 32
#define D_SP 0x04   // space SP \f \n \r \t \v 6
#define D_UP 0x02   // 'A'-'Z' 26
#define D_XD 0x01   // 'O'-'9', 'A'-'F', 'a'-'f' 22
#define D_XDI (D_DI | D_XD)
#define D_XLO (D_LO | D_XD)
#define D_XUP (D_UP | D_XD)
#define D_XON (D_XDI | D_ON)

// ctype 查表统一入口。合法逻辑索引区间是 [-1(EOF), 255]，而 _CtypeFlags(c) 在调用方
// 传入符号扩展后的 char (值域 [-128,-2]) 时会越界读 ctype_tab 之前的内存 (审计发现)。
// 这里把 -1 当 EOF、其余一律按 unsigned char 归一到 [0,255]，杜绝越界。
inline DUInt16 _CtypeFlags(DInt32 c)
{
    if (c == -1) return ctype_tab[0];  // EOF 槽
    return ctype_tab[1 + (DByte)c];    // 归一到 0..255
}

inline DInt32 DStdLib::isalnum(DInt32 c)
{
    // 判断字符是否是字母+数字，有62个(48-57, 65-90, 97-122)
    return (_CtypeFlags(c) & (D_DI | D_LO | D_UP | D_XA));
}

inline DInt32 DStdLib::isalpha(DInt32 c)
{
    // 判断字符是否是字母+数字，有62个(48-57, 65-90, 97-122)
    return (_CtypeFlags(c) & (D_LO | D_UP | D_XA));
}

inline DInt32 DStdLib::iscntrl(DInt32 c)
{
    // 判断字符是否是控制字符，有33个(0-31 127)
    return (_CtypeFlags(c) & (D_BB | D_CN));
}

inline DInt32 DStdLib::isdigit(DInt32 c)
{
    // 判断字符是否是数字，有10个(48-57)
    return (_CtypeFlags(c) & (D_DI));
}

inline DInt32 DStdLib::isgraph(DInt32 c)
{
    // 判断字符是否可打印，而不是空格，有94个(33-126)
    return (_CtypeFlags(c) & (D_DI | D_LO | D_PU | D_UP | D_XA));
}

inline DInt32 DStdLib::islower(DInt32 c)
{
    // 判断字符是否是小写字母，有26个(97-122)
    return (_CtypeFlags(c) & D_LO);
}

inline DInt32 DStdLib::isprint(DInt32 c)
{
    // 判断字符是否可以打印，有95个字符(32–126)
    return (_CtypeFlags(c) & (D_DI | D_LO | D_PU | D_SP | D_UP | D_XA));
}

inline DInt32 DStdLib::ispunct(DInt32 c)
{
    // 判断字符是否是标点符号(punctuation)，有32个(33-47, 58-64, 91-96, 123-126)
    return (_CtypeFlags(c) & D_PU);
}

inline DInt32 DStdLib::isspace(DInt32 c)
{
    // 判断字符是否是空格，有6个字符(9(\t) 10(\n) 11(\v) 12(\f) 13(\r) 32)
    return (_CtypeFlags(c) & (D_CN | D_SP | D_XS));
}

inline DInt32 DStdLib::isupper(DInt32 c)
{
    // 判断字符是否是大写字母，有26个(65-90)
    return (_CtypeFlags(c) & D_UP);
}

inline DInt32 DStdLib::isxdigit(DInt32 c)
{
    // 判断字符是否是16进制字符，有22个(48-57, 65-70, 97-102)
    return (_CtypeFlags(c) & D_XD);
}

inline DInt32 DStdLib::isdigit1_9(DInt32 c)
{
    // 是否是1-9，有9个
    return (_CtypeFlags(c) & (D_ON));
}

inline DInt32 DStdLib::isatof(DInt32 c)
{
    // 是否是a-f，有6个
    return (_CtypeFlags(c) == D_XLO);
}

inline DInt32 DStdLib::isAtoF(DInt32 c)
{
    // 是否是A-F，有6个
    return (_CtypeFlags(c) == D_XUP);
}

inline DInt32 DStdLib::tolower(DInt32 ch)
{
    if (isupper(ch))
    {
        return ch + 'a' - 'A';
    }
    else
    {
        return ch;
    }
}

inline DInt32 DStdLib::toupper(DInt32 ch)
{
    if (islower(ch))
    {
        return ch + 'A' - 'a';
    }
    else
    {
        return ch;
    }
}

inline DInt32 DStdLib::isblank(DInt32 c)
{
    // 判断字符是否是空白，有2个(9(\t) or 32(空格))
    if ((c == 9) || (c == 32)) return true;
    return false;
}

// limit.h
#define D_CHAR_BIT 8
#define D_MB_LEN_MAX 5

//stddef.h
#define D_Offsetof(T, member) ((DSizeT) & ((T*)0)->member)


//Print
//
// D_SOURCE_MODE 模式下 (即 build 进 Dream_static 的所有 TU, 包括 demos /
// dream_test) — DPrintf 走 DLogger Debug 级别, 默认被 Info filter 掉.
// 这样库里 DStringA::Print / DIntArray::Dump / DBuffer::Print 等一堆历史
// debug 输出不再泄露到 CI 日志 (用户反馈 dream_test 输出几千行
// "DIntArray:... [0]:1 [1]:2 ..." 噪音的就是这条路径). 想 debug 时
// SetLogLevel(DLogLevel_Debug) 即可看见.
//
// 非 D_SOURCE_MODE (lib 被外部 binary 链接, e.g. 用户自己的工程) 时退化
// 到 stdout printf, 保旧行为不破坏 caller.
//
// 测试 TU 通过 DTestOutput.h (在 DTest.h 末尾自动 pull) 进一步把 DPrintf
// 改成 DLogInfo, 给那些故意 dump 状态的 demo-style 测试一个可见路径.
#ifndef DPrintf
#if defined(D_SOURCE_MODE)
#include "Base/DLog.h"
#define DPrintf(...) DLogger::Log(DLogLevel_Debug, "DPrintf", __FILE__, __LINE__, __VA_ARGS__)
#else
#define DPrintf(...) DStdLib::printf(__VA_ARGS__)
#endif
#endif

#define DDEBUG(x) DStdLib::Debug(#x, x)

//Assert
#ifdef NDEBUG
#define DAssert(x)
#define DVerify(x) x
#define DTrace(x)
#else
#define DAssert(x) DStdLib::dassert((int)(x))
#define DVerify(x) \
    if (!(x)) DAssert(false);
#define DTrace(x) DPrintf(x)
#endif


//stdio.h
#define D_IOBUFSIZ 512
#define D_EOF -1

//stdlib.h
#define D_EXIT_FAILURE 1
#define D_RAND_MAX 32767

//Functions
#define DMemZero(b, len) DStdLib::memset(b, 0, len)
// O7 优化: 把"目标容量检查"做成 header 内联, 不再走 out-of-line 的导出函数
// DStdLib::memcpy_s (它内部再调 DStdLib::memcpy — 每次 DMemCopy 两次跨 TU 调用)。
// 内联后: 常量 slen<=dlen 时编译器可直接消掉检查; 省掉 memcpy_s 这层调用帧。
// 仍调 Dream 自己的 SWAR memcpy (不引 libc, 符合项目设计)。语义与 memcpy_s 完全一致:
// count>dstcap 时 debug 断言 + release 截断到 dstcap。
inline DVoid* _DMemCopyInl(DVoid* dest, DSizeT dstcap, const DVoid* src, DSizeT count)
{
    if (count > dstcap)
    {
        DAssert(false);
        count = dstcap;
    }
    return DStdLib::memcpy(dest, src, count);
}
inline DVoid* _DMemMoveInl(DVoid* dest, DSizeT dstcap, const DVoid* src, DSizeT count)
{
    if (count > dstcap)
    {
        DAssert(false);
        count = dstcap;
    }
    return DStdLib::memmove(dest, src, count);
}
#define DMemCopy(d, dlen, s, slen) _DMemCopyInl(d, dlen, s, slen)
#define DMemMove(d, dlen, s, slen) _DMemMoveInl(d, dlen, s, slen)

// T1.4: secure zeroing for sensitive buffers (keys, plaintext, derived
// secrets). Plain memset/DMemZero on a stack buffer right before it goes
// out of scope can be dead-code eliminated by an optimizing compiler, since
// the zeroed bytes "won't be observed". DSecureZero guarantees the writes
// happen, by routing through a volatile function pointer the compiler
// cannot prove unused.
//
// Caller usage: at the end of a function holding a sensitive buffer,
//   DByte key[32]; ... use ...; DSecureZero(key, sizeof(key));
//
// Implementation: 全平台统一 volatile 逐字节写. volatile 访问是 observable
// behavior, 标准强制编译器逐条发出 store, 不可 dead-code 消除 — 这正是
// SecureZeroMemory (RtlSecureZeroMemory) / explicit_bzero 内部的同款手法,
// 安全性等价. 旧版按平台分支直透 ::SecureZeroMemory / ::explicit_bzero —
// 在公共头里泄漏平台符号 (违反 Base 目标2 "平台 API 收拢"), 且 Win 分支
// 要求调用点已 include windows.h. 统一 portable 版后零平台依赖; 用途都是
// 清几十字节的 key 材料, 逐字节写无性能顾虑.
static inline void DSecureZeroPortable(void* p, DSizeT n)
{
    if (p == NULL || n == 0) return;
    volatile DByte* vp = (volatile DByte*)p;
    while (n > 0 && (((DSizeT)vp) & 7u) != 0)
    {
        *vp++ = 0;
        --n;
    }
    volatile DUInt64* vp64 = (volatile DUInt64*)vp;
    while (n >= 8)
    {
        *vp64++ = 0;
        n -= 8;
    }
    vp = (volatile DByte*)vp64;
    while (n > 0)
    {
        *vp++ = 0;
        --n;
    }
#if defined(D_CC_CLANG) || defined(D_CC_GCC)
    __asm__ __volatile__("" : : "r"(p) : "memory");
#else
    volatile void* sink = p;
    (void)sink;
#endif
}
#define DSecureZero(p, n) DSecureZeroPortable((p), (n))
