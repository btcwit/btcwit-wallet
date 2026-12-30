//
//  DError.h
//
//  Created by BTCWit Contributors on 06/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//
//  跨平台错误码统一访问层. 把 4 个原本互不相通的错误源头 — C 库 errno、
//  Win32 GetLastError() / Unix 系统调用 errno、网络 WSAGetLastError() /
//  POSIX errno、Dream 自定义 DErrorCode — 抽到同一个 DError 静态接口下,
//  上层不再 `#ifdef BUILD_FOR_WINDOWS` 二分写法.
//
//  实现: 每族 Get*Error 走 DAPI 屏蔽平台访问 (Win 调 GetLastError, Unix
//  调 errno). Get*ErrorStr 走 strerror / FormatMessage. Dream 自己的错误码
//  (SetErrorCode / GetErrorCode) 存在 thread_local 里, 各线程互不相干, 任何线程
//  都能用 (台账 §5.9; 原来经 DThread 的线程表按线程 ID 查, 见 SetErrorCode 的注释).
//
//  典型用法:
//    if (DStdLib::fopen("x", "r") == NULL) {
//        DError::ReportCError("open file failed");
//        // log: "open file failed: 2 No such file or directory"
//    }
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"

///////////////////////////////////////////////////////////////////////////////
// Classes in this file:
//
// DError - 综合处理4类错误: 1.C 的 errno  2.API 的 error  3.Net 的 error
//          4.Dream 自己的 Errorcode
//

// ----------------------------------------------------------------------------
// DErrorCode — Dream 自定义错误码 enum.
//
// 作用: 提供 Dream 内部 API (DBuffer / DStdLib 的强类型校验) 的错误码语义.
// 取值与 POSIX errno 部分对齐 (DSTDLIB_ERANGE = 34, 对应 POSIX 的 ERANGE).
// 两族共用这一个 enum: DBUFFER_* (1-3, DBuffer 的 hex / base64 校验) 与 DSTDLIB_ERANGE (34);
// DError::SetErrorCode 收 DUInt32 不收 enum —— 存进去的是哪一族, 读的一方要知道, 边界靠约定
// (台账 §5.9; 改成收 enum 暂不做, 原因见台账)。异步 IO 的错误不在这里: 那是 Base/DIOErr.h 的
// 负数码空间, 随返回值带出, 不存线程状态。
// 例:
//   DErrorCode reason;
//   if (!DBuffer::IsValidHexStr("XX", &reason)) {
//       if (reason == DErrorCode::DBUFFER_INVALID_CHAR) { ... }
//   }
// ----------------------------------------------------------------------------
enum class DErrorCode
{
    DBUFFER_LENGTH_ZERO = 1,   // buffer 长度为 0
    DBUFFER_INVALID_CHAR = 2,  // buffer 含非法字符 (hex / base64 校验失败)
    DBUFFER_LENGTH_ERROR = 3,  // buffer 长度不符合预期 (例: hex 串奇长度)

    DSTDLIB_ERANGE = 34  // 数值越界, 对齐 POSIX ERANGE
};

// ----------------------------------------------------------------------------
// DError — 错误码 + 错误字符串的跨平台聚合.
//
// 作用: 上层不直接读 errno / GetLastError, 全走 DError 静态方法. 两族
//   (API / Net) 各自有独立的 Get*Error / Get*ErrorStr / Report*Error 三套
//   接口, 行为对称只是底层调用不同.
// 实现:
//   - GetLast*Error: Win 调 ::GetLastError() / WSAGetLastError(),
//     Unix 读 errno.
//   - GetLast*ErrorStr: Win 调 ::FormatMessageW, Unix 调 strerror.
//   - Report*Error: 拼 "msg: errno errstr" 写到 DLogError.
//   - SetErrorCode / GetErrorCode: 线程局部的 Dream 错误码 (thread_local, 与系统 errno 无关).
// 例:
//   FILE* fp = DStdLib::fopen("foo.txt", "r");
//   if (!fp) {
//       DUInt32 e = DError::GetLastAPIError();      // = ENOENT (2)
//       DStringA s = DError::GetLastAPIErrorStr();  // = "No such file or directory"
//       DError::ReportAPIError("open foo.txt failed");
//   }
// ----------------------------------------------------------------------------
class DAPI DError final
{
public:
    // 构造 — 初始化内部 m_errCode = 0 (供 Print 使用, 实例本身用得少, 静态
    // 接口才是主用法).
    DError();
    ~DError() = default;
    // 打印当前 m_errCode 到 stdout. 主要给调试用.
    DVoid Print();

public:
    // C 库 errno 族 (GetLastCError / GetLastCErrorStr / ReportCError) 已删除:
    // Unix 上与下面 API 族完全重复 (GetLastAPIError 本就返回 errno), Windows 上
    // 无意义 (真错误码走 GetLastError). 取 C 错误请用 API 族 (Unix 等价, Win 更准).

    // --- Win32 GetLastError / Unix 系统调用 errno 族 ---

    // Win 平台等价 ::GetLastError() (Win32 API 失败后调). Unix 上等价 errno
    // (因为 POSIX 没单独的 system error 概念, 系统调用失败都走 errno).
    static DUInt32 GetLastAPIError();
    // 写回线程 last-error (Win SetLastError / POSIX errno). 给 D_CHECK_* 插桩
    // 日志"先存后还"用 — 日志内部的系统调用会刷掉 caller 视角的错误码, 不还原
    // 的话 debug 构建的失败分支语义就和 release 分叉 (Backlog 1.14)。
    static DVoid SetLastAPIError(DUInt32 errCode);
    // 上面 errcode 的文字描述. Win 走 ::FormatMessageA, Unix 走 strerror.
    static DStringA GetLastAPIErrorStr();
    // 任意 errcode → string. 用于把已经存下来的错误号转人话.
    // 例: GetErrorStr(ENOENT) → "No such file or directory"
    static DStringA GetErrorStr(DUInt32 errorCode);
    // log API error 行. 同 ReportCError 但走 API 族取错误号.
    static DVoid ReportAPIError(DCStr msg);

    // --- 网络错误族 (socket / connect / send / recv 失败) ---

    // Win 等价 WSAGetLastError(), Unix 等价 errno (Unix 网络错误也走 errno).
    static DUInt32 GetLastNetError();
    // 上面 errcode 的文字描述. Win 走 FormatMessageA, Unix 走 strerror.
    static DStringA GetLastNetErrorStr();
    // log Net error 行.
    static DVoid ReportNetError(DCStr msg);

    // --- Thread-local 错误码 (Dream 自用) ---

    // 把 error code 存到当前线程的 thread_local. 用于 Dream 自己 API 报错
    // (调用方调 GetErrorCode 读). 与系统 errno 是两套独立机制, 不会互相覆盖.
    // 任何线程都能用 (不必是 DThread 建的), 线程之间互不影响, 新线程从 0 起。
    // 台账 §5.9 之前这里经 DThread 的线程表按 GetCurThreadID 查本线程那条记录: 没登记过的线程
    // 设了就丢、读恒 0; Linux 上 DThread 建的子线程也查不到自己 (两套线程 ID, 台账 §2.29), 同样丢。
    // 例:
    //   if (!param_valid) {
    //       DError::SetErrorCode((DUInt32)DErrorCode::DBUFFER_LENGTH_ZERO);
    //       return false;
    //   }
    static DVoid SetErrorCode(DUInt32 error);
    // 读本线程的错误码. 默认 0 (无错).
    static DUInt32 GetErrorCode();

private:
    DUInt32 m_errCode;  // for LastAPI Error — 给 Print() 用, 静态接口不读它

    D_DISALLOW_COPY_AND_ASSIGN(DError)
};
