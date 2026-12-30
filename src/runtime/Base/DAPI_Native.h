//
//  DAPI_Native.h — 平台 API facade 汇总入口 (DBaseAPI + 平台 DWinAPI/DUnixAPI)
//
//  目标1 收尾 (纯度): DAPI.h 现在只暴露跨平台 DBaseAPI / DSockAddr / DAddrInfo /
//  DNetAPI (零平台类型); 平台原始 facade DWinAPI / DUnixAPI 拆到 DAPI_Win.h /
//  DAPI_Unix.h。**只有真正调 DWinAPI_* / DUNIX_API_* / DWinAPI:: / DUnixAPI:: 的
//  .cpp** include 本头 (按平台自动分发到对应平台头); 其它 ~44 个只用 DBaseAPI 的
//  文件继续 `#include "Base/DAPI.h"` 即可, 不再被动看到平台类型。
//  详见 runtime design notes。
//
#pragma once

#include "DAPI.h"

#if defined(BUILD_FOR_WINDOWS)
#include "DAPI_Win.h"
#else
#include "DAPI_Unix.h"

// 内部 POSIX 持久化助手: 临时文件在写入前即为 0600, 完整写入、fsync、close
// 成功后同目录原子替换。失败保留旧目标并清理临时文件; 不承诺目录断电持久化。
DBool _DWritePrivateFileAtomic(DCStr path, const DVoid* data, DInt32 size);
#endif
