//
//  DTest.cpp
//  Dream unit-test counters — single TU definitions for Dream headers using Base/DTest.h
//

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DAtomic.h"

DAtomInt32 test_count = 0;
DAtomInt32 test_pass = 0;
DBool assert_mode = true;
DAtomInt32 test_total_count = 0;
DAtomInt32 test_total_pass = 0;
DAtomInt32 test_fail_total = 0;  // 断言失败总数, 跨 ClearResult 累计 (见 DTest.h)
