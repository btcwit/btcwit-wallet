//
//  DTest.h
//	Test Framework for Dream
//
//  Created by BTCWit Contributors on 06/01/2018 for Dream.
//  Copyright 2018. All rights reserved.
//
//  Dream 自己的 testing framework (类 GoogleTest, 但宏化, 不依赖任何外部库).
//
//  用法:
//    DVoid TestFoo() {
//        ClearResult();
//        DEXPECT_TRUE(bar() == 42);
//        DEXPECT_EQ_INT(baz(), 100);
//        DEXPECT_NEAR_EQ_INT(approx(), 50, 2);
//        TestResult("TestFoo");
//    }
//
//  全局状态:
//    test_count / test_pass — 每个 sub-test 开头 ClearResult 清零, 末尾
//      TestResult 打印 "N/M (P%) passed".
//    assert_mode — true 时 EXPECT 失败立刻 DAssert (CI build 用), false 时
//      仅 log 错误继续 (开发期用).
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DStdLib.h"
#include "Base/DLog.h"
#include "Base/DAtomic.h"

// 2026-09 Base review §2.14: 这几个计数器原来是普通 DInt32 —— worker 线程里调 DEXCEPT*
// 会丢计数 (非原子的 ++), 而且是一个真 data race。现在是 DAtomInt32, 每次记账走
// DAtomFetchAdd32, **在任意线程里 DEXPECT 都算得准, 也不会被 TSan 报**。
// 代价是每条断言多一条 lock 前缀指令 —— 全量 34 万条断言合计不到 10 ms, 可以忽略。
extern DAtomInt32 test_count;  // 用例总数（定义见 Base/DTest.cpp）
extern DAtomInt32 test_pass;   // 用例通过数
extern DBool assert_mode;      // 是否打开 assert 模式 (只在 main 开头写一次, 之后只读)

// 跨 sub-test 累计 — ClearResult 每个 sub-test 开头会清 test_count/pass,
// 真正想知道 "整个 dream_test 跑了多少 case" 必须在 TestResult 时累加.
// ci_main 末尾打印 "All N cases passed".
extern DAtomInt32 test_total_count;
extern DAtomInt32 test_total_pass;
// 断言失败总数 — 不被 ClearResult 清零. 每条 DEXPECT* / DEXPECT_EQ* 失败 +1.
// 用途: Release (NDEBUG) 下 DAssert 展开为空, 不调 TestResult 的测试类失败后进程
// 仍会走到 main 末尾; ci_main / dreamui_test 靠这个计数决定 exit code, 不再
// 只凭 "跑到末尾" 当 pass (2026-09 第五批 §6.1).
extern DAtomInt32 test_fail_total;

// 必须是单条语句 (2026-09 Base review §2.14): 原来是裸的两条语句, `if (x) ClearResult();`
// 会只把第一条纳入 if, 第二条无条件执行 —— 静默错行为。
#define ClearResult()                 \
    do                                \
    {                                 \
        DAtomStore32(&test_count, 0); \
        DAtomStore32(&test_pass, 0);  \
    } while (0)

//Output diff when not equality
// 数值族走 DEXPECT_EQ_BASE2: expect/actual 先落局部, 比较/打印各一次 — 旧版
// equality 与失败打印各求值一遍, 带副作用的实参 (pop()/++it) 在失败时被执行
// 两次, 且第二次打出的值可能已不等于参与比较的值。
// 比较经模板助手: 字面量实参落成 int 局部后与无符号变量比较会触发 MSVC
// C4389 / gcc -Wsign-compare (旧宏直接比字面量不触发); 依赖类型在模板定义期
// 不告警 (gtest 的 CmpHelperEQ 同款做法)。
namespace DTestInternal
{
#if defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4389)  // == 的有符号/无符号: 实参类型组合在调用处, 定义期无法判断
#endif
template <typename T1, typename T2>
inline DBool Eq(const T1& a, const T2& b)
{
    // 经条件表达式取通常算术转换后的公共类型再比 (int vs unsigned 等混合实参
    // 与旧宏的 == 语义一致), 同型比较不给 gcc -Wsign-compare 实例化告警。
    using C = decltype(true ? a : b);
    return (C)a == (C)b;
}
#if defined(_MSC_VER)
#pragma warning(pop)
#endif

inline DBool CheckEqString(const DChar* a, const DChar* e, DSizeT n, const char* file, int line)
{
    const DBool ok = (n == 0) || (a != NULL && e != NULL && DStdLib::memcmp(e, a, n) == 0);
    DAtomFetchAdd32(&test_count, 1);
    if (ok)
    {
        DAtomFetchAdd32(&test_pass, 1);
        return true;
    }
    const DInt32 pn = (n > 4096) ? 4096 : (DInt32)n;
    DAtomFetchAdd32(&test_fail_total, 1);
    DLogger::Log(DLogLevel_Error, "DTest", file, line, "expect: %.*s actual: %.*s" D_LINES, pn,
                 (e != NULL ? e : "(null)"), pn, (a != NULL ? a : "(null)"));
    return false;
}
}  // namespace DTestInternal

// 失败分支里的 DAssert(0) 带花括号 (下面 DEXPECT_EQ_BASE 同): Release 下 DAssert 展开为空, 不加括号就剩
// `if (assert_mode) ;` —— clang 默认开的 -Wempty-body 加上 -Werror 直接编不过。mac 的 Release dream_test 以前就这样
// 编不过 (GCC / MSVC 不报这条, mac CI 又只编 Debug 的测试, 所以一直没人看见)。
#define DEXPECT_EQ_BASE2(expect, actual, format)                                            \
    do                                                                                      \
    {                                                                                       \
        const auto& _de_e = (expect);                                                       \
        const auto& _de_a = (actual);                                                       \
        DAtomFetchAdd32(&test_count, 1);                                                    \
        if (DTestInternal::Eq(_de_e, _de_a))                                                \
            DAtomFetchAdd32(&test_pass, 1);                                                 \
        else                                                                                \
        {                                                                                   \
            DAtomFetchAdd32(&test_fail_total, 1);                                           \
            DLogError("DTest", "expect: " format " actual: " format D_LINES, _de_e, _de_a); \
            if (assert_mode)                                                                \
            {                                                                               \
                DAssert(0);                                                                 \
            }                                                                               \
        }                                                                                   \
    } while (0)

// 非数值族保留旧 BASE (memcmp / 字面量, 实参无副作用); STRING 的失败打印要用
// 原始指针, BASE2 的 == 语义装不下。
#define DEXPECT_EQ_BASE(equality, expect, actual, format)                                     \
    do                                                                                        \
    {                                                                                         \
        DAtomFetchAdd32(&test_count, 1);                                                      \
        if (equality)                                                                         \
            DAtomFetchAdd32(&test_pass, 1);                                                   \
        else                                                                                  \
        {                                                                                     \
            DAtomFetchAdd32(&test_fail_total, 1);                                             \
            DLogError("DTest", "expect: " format " actual: " format D_LINES, expect, actual); \
            if (assert_mode)                                                                  \
            {                                                                                 \
                DAssert(0);                                                                   \
            }                                                                                 \
        }                                                                                     \
    } while (0)

//Test Int
#define DEXPECT_EQ_INT(actual, expect) DEXPECT_EQ_BASE2(expect, actual, "%d")
#define DEXPECT_EQ_UINT(actual, expect) DEXPECT_EQ_BASE2(expect, actual, "%u")

//Test Int64
#define DEXPECT_EQ_INT64(actual, expect) DEXPECT_EQ_BASE2(expect, actual, "%lld")
#define DEXPECT_EQ_UINT64(actual, expect) DEXPECT_EQ_BASE2(expect, actual, "%llu")

//Test Float
#define DEXPECT_EQ_FLOAT(actual, expect) DEXPECT_EQ_BASE2(expect, actual, "%.17f")

//Test Double
#define DEXPECT_EQ_DOUBLE(actual, expect) DEXPECT_EQ_BASE2(expect, actual, "%.17g")

//Test StringA (经函数传参保持临时 DStringA 全表达式生命周期 + 单次求值 + 空指针防御 + %.*s 定长打印防 ASan 越界读)
#define DEXPECT_EQ_STRING(actual, expect, alength)                                                                     \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!DTestInternal::CheckEqString((const DChar*)(actual), (const DChar*)(expect), (DSizeT)(alength), __FILE__, \
                                          __LINE__) &&                                                                 \
            assert_mode)                                                                                               \
        {                                                                                                              \
            DAssert(0);                                                                                                \
        }                                                                                                              \
    } while (0)

// (DEXPECT_EQ_BUFFER 已删 — 用 %s 打裸二进制缓冲会按 NUL 截止越界读, 且全库
//  0 使用; 二进制断言按长度 memcmp 后用 DEXPECT_TRUE, 失败 dump 自行十六进制打)

//Test SizeT
#if defined(TARGET_64BIT) && (TARGET_64BIT == 1)
#define DEXPECT_EQ_SIZE_T(actual, expect) DEXPECT_EQ_BASE2((DSizeT)(expect), (DSizeT)(actual), "%llu")
#else
#define DEXPECT_EQ_SIZE_T(actual, expect) DEXPECT_EQ_BASE2((DSizeT)(expect), (DSizeT)(actual), "%zu")
#endif

//Test True
#define DEXPECT_TRUE(actual) DEXPECT_EQ_BASE((actual) != 0, "true", "false", "%s")

//Test False
#define DEXPECT_FALSE(actual) DEXPECT_EQ_BASE((actual) == 0, "false", "true", "%s")

//Test Not Equal
#define DEXPECT_NE(actual, expect) DEXPECT_TRUE((actual) != (expect))

//Test Great or Equal
#define DEXPECT_GE(a, b) DEXPECT_TRUE((a) >= (b))
#define DEXPECT_GT(a, b) DEXPECT_TRUE((a) > (b))
#define DEXPECT_LE(a, b) DEXPECT_TRUE((a) <= (b))
#define DEXPECT_LT(a, b) DEXPECT_TRUE((a) < (b))

//Test with small integer miss (无符号差值防 INT64_MIN 异号有符号减法溢出 UB)
#define DEXPECT_NEAR_EQ_INT(actual, expect, miss)                                                     \
    do                                                                                                \
    {                                                                                                 \
        const DInt64 _d_actual = (DInt64)(actual);                                                    \
        const DInt64 _d_expect = (DInt64)(expect);                                                    \
        const DInt64 _d_miss = (DInt64)(miss);                                                        \
        const DUInt64 _d_diff = (_d_expect >= _d_actual) ? ((DUInt64)_d_expect - (DUInt64)_d_actual)  \
                                                         : ((DUInt64)_d_actual - (DUInt64)_d_expect); \
        const DBool _d_ok = (_d_miss >= 0) && (_d_diff <= (DUInt64)_d_miss);                          \
        DEXPECT_EQ_BASE(_d_ok, (long long)_d_expect, (long long)_d_actual, "%lld");                   \
    } while (0)

//Test floating-point absolute tolerance (单次求值 + NaN 必败 + 同号 Inf 相等)
#ifndef DEXPECT_NEAR
#define DEXPECT_NEAR(actual, expect, abs_tol)                                                                \
    do                                                                                                       \
    {                                                                                                        \
        const DDouble _dn_a = (DDouble)(actual);                                                             \
        const DDouble _dn_e = (DDouble)(expect);                                                             \
        const DDouble _dn_t = (DDouble)(abs_tol);                                                            \
        const DBool _dn_valid = (_dn_a == _dn_a) && (_dn_e == _dn_e) && (_dn_t == _dn_t) && (_dn_t >= 0.0);  \
        const DDouble _dn_diff = (_dn_a >= _dn_e) ? (_dn_a - _dn_e) : (_dn_e - _dn_a);                       \
        const DBool _dn_ok = _dn_valid && ((_dn_a == _dn_e) || (_dn_diff <= _dn_t));                         \
        DAtomFetchAdd32(&test_count, 1);                                                                     \
        if (_dn_ok)                                                                                          \
            DAtomFetchAdd32(&test_pass, 1);                                                                  \
        else                                                                                                 \
        {                                                                                                    \
            DAtomFetchAdd32(&test_fail_total, 1);                                                            \
            DLogError("DTest", "expect near: %.17g (+/- %.17g) actual: %.17g" D_LINES, _dn_e, _dn_t, _dn_a); \
            if (assert_mode)                                                                                 \
            {                                                                                                \
                DAssert(0);                                                                                  \
            }                                                                                                \
        }                                                                                                    \
    } while (0)
#endif


#define DEXPECT(condition) DCheckHelper(__FILE__, __LINE__, #condition, condition)

static inline DVoid DCheckHelper(DCStr file, DInt32 line, DCStr source, DBool condition)
{
    // 条件不满足就退出
    DAtomFetchAdd32(&test_count, 1);
    if (!condition)
    {
        DAtomFetchAdd32(&test_fail_total, 1);
        DLogger::Log(DLogLevel_Error, "DTest", file, line, "EXPECT(%s) failed\n", source);
        if (assert_mode)
        {
            DAssert(0);
        }
    }
    else
    {
        DAtomFetchAdd32(&test_pass, 1);
    }
}

#define DEXPECT_EQ(a, b) DCheckEqualsHelper(__FILE__, __LINE__, #a, a, #b, b)

// 利用 C++ 的重载，各种版本的比较(const char*, int, int64, double)
// const char* 版本
static inline DVoid DCheckEqualsHelper(DCStr file, DInt32 line, DCStr expected_source, DCStr expected,
                                       DCStr value_source, DCStr value)
{
    DAtomFetchAdd32(&test_count, 1);

    if ((expected == NULL && value != NULL) || (expected != NULL && value == NULL))
    {
        // 之前只 DAssert(0): Release 下无声, 且落到下面 else 分支被记成 pass.
        DAtomFetchAdd32(&test_fail_total, 1);
        DLogger::Log(DLogLevel_Error, "DTest", file, line,
                     "EXPECT_EQ(%s, %s) failed\n"
                     "#  one side is NULL\n",
                     expected_source, value_source);
        if (assert_mode)
        {
            DAssert(0);
        }
        return;
    }

    // 直接用 strcmp 对比
    if ((expected != NULL && value != NULL && DStdLib::strcmp(expected, value) != 0))
    {
        DAtomFetchAdd32(&test_fail_total, 1);
        DLogger::Log(DLogLevel_Error, "DTest", file, line,
                     "EXPECT_EQ(%s, %s) failed\n"
                     "#  Expected: %s\n"
                     "#  Found:    %s\n",
                     expected_source, value_source, expected, value);
        if (assert_mode)
        {
            DAssert(0);
        }
    }
    else
    {
        DAtomFetchAdd32(&test_pass, 1);
    }
}

// int 版本
static inline DVoid DCheckEqualsHelper(DCStr file, DInt32 line, DCStr expected_source, DInt32 expected,
                                       DCStr value_source, DInt32 value)
{
    DAtomFetchAdd32(&test_count, 1);

    if (expected != value)
    {
        DAtomFetchAdd32(&test_fail_total, 1);
        DLogger::Log(DLogLevel_Error, "DTest", file, line,
                     "EXPECT_EQ(%s, %s) failed\n"
                     "#  Expected: %d\n"
                     "#  Found:    %d\n",
                     expected_source, value_source, expected, value);
        if (assert_mode)
        {
            DAssert(0);
        }
    }
    else
    {
        DAtomFetchAdd32(&test_pass, 1);
    }
}

// int64 版本
static inline DVoid DCheckEqualsHelper(DCStr file, DInt32 line, DCStr expected_source, DInt64 expected,
                                       DCStr value_source, DInt64 value)
{
    DAtomFetchAdd32(&test_count, 1);

    if (expected != value)
    {
        DAtomFetchAdd32(&test_fail_total, 1);
        DLogger::Log(DLogLevel_Error, "DTest", file, line,
                     "EXPECT_EQ(%s, %s) failed\n"
                     "#  Expected: %lld\n"
                     "#  Found:    %lld\n",
                     expected_source, value_source, expected, value);
        if (assert_mode)
        {
            DAssert(0);
        }
    }
    else
    {
        DAtomFetchAdd32(&test_pass, 1);
    }
}

// double 版本
static inline DVoid DCheckEqualsHelper(DCStr file, DInt32 line, DCStr expected_source, DDouble expected,
                                       DCStr value_source, DDouble value)
{
    DAtomFetchAdd32(&test_count, 1);

    // If expected and value are NaNs then expected != value.
    if (expected != value && (expected == expected || value == value))
    {
        DAtomFetchAdd32(&test_fail_total, 1);
        DLogger::Log(DLogLevel_Error, "DTest", file, line,
                     "EXPECT_EQ(%s, %s) failed\n"
                     "#  Expected: %.30e\n"
                     "#  Found:    %.30e\n",
                     expected_source, value_source, expected, value);
        if (assert_mode)
        {
            DAssert(0);
        }
    }
    else
    {
        DAtomFetchAdd32(&test_pass, 1);
    }
}

//Output Result
//
// 默认行为 (无 DTEST_VERBOSE): 全 pass 不打 "100% passed", 只在有 fail 时打
// "[mod] X/Y (Z%) passed" 一行 (Error 级别, 这样 ci_run 拿 stderr 能 catch).
// 定义 DTEST_VERBOSE=1 (e.g. -DDTEST_VERBOSE=1 编译) 恢复旧行为 (每 section
// 都打 100% passed).
//
// 失败时:
//   1. 累计到 test_total_{count,pass} (供 ci_main 末尾打总数)
//   2. 打 Error 行 (file:line + N/M passed (FAIL))
//   3. assert_mode=true → 立刻 DStdLib::exit(1), 后续 sub-test 不再跑
//      (NDEBUG-gated DAssert 失效, 这里走 exit 才是真 fail-fast)
//
// 失败的 DEXPECT 行本身 (expect: X actual: Y) 已经在 DEXPECT_EQ_BASE /
// DCheckHelper 里以 Error 级别打出, 不需要在 TestResult 重复.
#if defined(DTEST_VERBOSE) && DTEST_VERBOSE
#define TestResult(mod_name)                                                                  \
    do                                                                                        \
    {                                                                                         \
        const DInt32 _dtestC = DAtomLoad32(&test_count);                                           \
        const DInt32 _dtestP = DAtomLoad32(&test_pass);                                            \
        DAtomFetchAdd32(&test_total_count, _dtestC);                                               \
        DAtomFetchAdd32(&test_total_pass, _dtestP);                                                \
        DLogInfo("DTest", "[%s] %d/%d (%3.2f%%) passed" D_LINES, mod_name, _dtestP, _dtestC,            \
                 (_dtestC != 0) ? (double)(_dtestP * 100.0 / _dtestC) : 0);                                  \
        if (_dtestP != _dtestC && assert_mode) DStdLib::exit(1);                                        \
    } while (0)
#else
#define TestResult(mod_name)                                                                       \
    do                                                                                             \
    {                                                                                              \
        const DInt32 _dtestC = DAtomLoad32(&test_count);                                                \
        const DInt32 _dtestP = DAtomLoad32(&test_pass);                                                 \
        DAtomFetchAdd32(&test_total_count, _dtestC);                                                    \
        DAtomFetchAdd32(&test_total_pass, _dtestP);                                                     \
        if (_dtestP != _dtestC)                                                                              \
        {                                                                                          \
            DLogError("DTest", "[%s] %d/%d (%3.2f%%) passed (FAIL)" D_LINES, mod_name, _dtestP, _dtestC,     \
                      (_dtestC != 0) ? (double)(_dtestP * 100.0 / _dtestC) : 0);                                  \
            if (assert_mode) DStdLib::exit(1);                                                     \
        }                                                                                          \
    } while (0)
#endif
#define ShowResult() TestResult(__FUNCTION__)

// dream_pc（D_SOURCE_MODE）单 exe 内：仅经由本头的测试 TU 将 DPrintf 指向 DLog。
// 勿对工程内全部 .cpp 做强制包含，否则会先于各编译单元的普通 include 注入 DLog，
// 与不包含 Dream/DTest 的 DClasses 源码冲突。
#if defined(D_SOURCE_MODE)
#include "Base/DTestOutput.h"
#endif
