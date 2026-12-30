//
//  DTestOutput.h
//
//  DPrintf —— DLogger（与 DTest.h 中 ASSERT/TestResult 一致）。
//  dream_pc：定义 D_SOURCE_MODE，且在包含 Dream/Base/DTest.h 之后由 DTest.h 末尾拉入本头；
//  请勿使用全局 ForcedInclude，以免先于普通 include 注入并打乱不含 Dream.h 的 DClasses .cpp。
//  macOS/Linux：可在 #include "Dream.h" 之前手动包含本头。
//
#pragma once

#include "Base/DLog.h"

#undef DPrintf
#define DPrintf(...) DLogInfo("DTest", __VA_ARGS__)