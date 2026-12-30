//
//  DLog.h
//
//  Created by BTCWit Contributors on 18/03/2019 for Dream.
//  Copyright 2019. All rights reserved.
//
//  Lightweight logger inspired by spdlog. Picks the parts that matter:
//
//  - Levels: Trace / Debug / Info / Warning / Error / ErrorFinal / Off
//  - Sinks:  Console + File (bitmask, can combine)
//  - Format: [HH:MM:SS.mmm][T:tid][L][module] msg (file:line)
//  - Color console by level (ANSI on Unix, SetConsoleTextAttribute on Windows)
//  - Auto-injected source location (__FILE__:__LINE__) via the macros
//  - Thread-safe (single global mutex around the write path)
//  - Optional rotating file sink (default 10 MB threshold)
//  - Optional async ring-buffer mode (SetAsyncMode / ShutdownAsync)
//  - Auto-flush on Error and above
//
//  Not implemented (deliberate): multiple named loggers, pattern DSL.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

// ----------------------------------------------------------------------------
// DLogLevel — log 严重等级 (低 → 高).
//
// SetLogLevel(N) 让低于 N 的不输出. 默认 Info. Trace/Debug 通常给开发期开,
// 生产环境 Info 以上.
// ----------------------------------------------------------------------------
enum DLogLevel
{
    DLogLevel_Trace = 0,       // 极细 trace (函数进入/退出)
    DLogLevel_Debug = 1,       // 开发期调试信息
    DLogLevel_Info = 2,        // 正常运行状态
    DLogLevel_Warning = 3,     // 不影响功能的异常
    DLogLevel_Error = 4,       // 错误, 但 process 还能继续
    DLogLevel_ErrorFinal = 5,  // 致命错误, 之后 process 不可恢复
    DLogLevel_Off = 6,         // 关闭所有 log
};

// ----------------------------------------------------------------------------
// DLogDest — log 输出目的地 (bitmask, 可组合).
//
// SetLogMode(Console|File) 同时写两处.
// ----------------------------------------------------------------------------
enum DLogDest
{
    DLogDest_Console = 0x1,  // stdout (Win 上额外用 OutputDebugString)
    DLogDest_File = 0x2,     // 文件 (带轮转)
};

// 同时输出 console + file 的 mask.
#define DLogDest_All (DLogDest_Console | DLogDest_File)

// ----------------------------------------------------------------------------
// 用户接口宏 — 自动注入 __FILE__/__LINE__. 旧的 4-参签名仍兼容.
//
// 用法:
//   DLog("hello");
//   DLogInfo("Network", "connected to %s:%d", host, port);
//   DLogError("File", "open %s failed", path);
//
// 行级 log 格式: "[HH:MM:SS.mmm][T:tid][L][module] msg (file:line)"
// ----------------------------------------------------------------------------
// ----------------------------------------------------------------------------
// Forward decl: DLogger::GetLogLevel — 给 caller 拿当前过滤等级 (没这个 getter
// 时, 任何"临时改 level, 用完恢复"的代码只能硬编码 Info 当默认, 跟外部 setter
// 打架. e.g. DTestLogger 之前末尾 SetLogLevel(Info) 把外面调好的 Warning 给冲了.)
// ----------------------------------------------------------------------------

#define DLog(msg, ...) DLogger::Log(DLogLevel_Info, NULL, __FILE__, __LINE__, msg, ##__VA_ARGS__)
#define DLogTrace(mod, msg, ...) DLogger::Log(DLogLevel_Trace, mod, __FILE__, __LINE__, msg, ##__VA_ARGS__)
#define DLogDev(mod, msg, ...) DLogger::Log(DLogLevel_Debug, mod, __FILE__, __LINE__, msg, ##__VA_ARGS__)
#define DLogInfo(mod, msg, ...) DLogger::Log(DLogLevel_Info, mod, __FILE__, __LINE__, msg, ##__VA_ARGS__)
#define DLogWarn(mod, msg, ...) DLogger::Log(DLogLevel_Warning, mod, __FILE__, __LINE__, msg, ##__VA_ARGS__)
#define DLogError(mod, msg, ...) DLogger::Log(DLogLevel_Error, mod, __FILE__, __LINE__, msg, ##__VA_ARGS__)
#define DLogFinal(mod, msg, ...) DLogger::Log(DLogLevel_ErrorFinal, mod, __FILE__, __LINE__, msg, ##__VA_ARGS__)

// ----------------------------------------------------------------------------
// DLogger — 全局 logger 单例, 全静态接口.
//
// 作用: 类似 spdlog 的轻量 logger. 支持 level 过滤, 多 sink (console+file),
//   彩色控制台, 文件轮转, 自动 flush.
// 实现:
//   - 全局 mutex 串行化写入, 多线程安全.
//   - 文件后端 fopen 单文件, 写入按 byte 累计, 超 MaxFileSize 触发轮转
//     (重命名 a.log→a.log.1→a.log.2...).
//   - Error 及以上自动 flush.
//   - 颜色: ANSI escape (Unix) 或 SetConsoleTextAttribute (Win).
//   - 时间戳走 DTime::GetLogTimeMs (毫秒精度), tid 走 DThread::GetCurrentTID.
// 例:
//   DLogger::SetLogMode(DLogDest_All, "app.log");
//   DLogger::SetLogLevel(DLogLevel_Info);
//   DLogInfo("Boot", "version %s", ver);
//   DLogger::Flush();
// ----------------------------------------------------------------------------
class DAPI DLogger
{
public:
    // 全局配置

    // 设置输出目的地 + 文件路径. mode 是 DLogDest mask, logPath 文件后端时必填.
    // 例: SetLogMode(DLogDest_All, "/var/log/app.log");
    static DVoid SetLogMode(DUInt32 mode, DCStr logPath = NULL);
    // 设过滤级别, 低于此级别的 log 调用直接 return.
    static DVoid SetLogLevel(DInt32 level);
    // 读当前过滤级别. 给 save/restore 模式用.
    static DInt32 GetLogLevel();
    // 单文件大小上限. 超过触发轮转. 0 关闭轮转 (无限增长). 默认 10 MB.
    static DVoid SetMaxFileSize(DUInt64 bytes);  // 0 关闭轮转；默认 10 MB
    // 保留多少份历史. 默认 5: 共 a.log + a.log.1..a.log.4 五个文件 (轮转时删
    // 最老的 .{N-1}, 其余顺移; 旧注释".1..a.log.5"把总数数成 6, 2026-09-22 订正).
    static DVoid SetMaxRotateFiles(DUInt32 count);  // 历史保留份数，默认 5
    // 控制台 ANSI 颜色开关. tty 自动检测, 强行 off 给重定向到 file 的场景.
    static DVoid EnableColor(DBool enable);  // 控制台 ANSI 颜色，默认 on

    // 主写入入口 (宏会注入 file/line). 自带 printf-style format.
    static DVoid Log(DInt32 level, DCStr mod, DCStr file, DInt32 line, DCStr msg, ...);

    // 不带源位置的版本 (旧 API, 给已经预格式化好的字符串用).
    // 不会自动加 (file:line) 后缀.
    static DVoid LogStr(DInt32 level, DCStr mod, DCStr msg);

    // 维护
    // 强制 flush 文件缓冲到 disk. shutdown 前必调.
    static DVoid Flush();
    // 关闭文件 sink. 适合在重新 SetLogMode 切换文件前调.
    static DVoid CloseLogFile();
    // 拿到底层 file handle (高级用法, 例如自己 fseek 检查 layout).
    static DFileHandle GetLogFile();
    // 调试 hook — log 一条 final-error 时 break (debugger 触发断点).
    static DVoid WaitBreak();

    // ----- Async mode (opt-in) -----
    // 开启后: Log() 仅 format + 入 ring buffer 返回, 不阻塞业务线程; 后台
    // flusher 线程定时 drain 写文件/控制台. 适合高频 log + 慢磁盘场景.
    // 关闭后 (默认): 完全同步, 跟原行为一致.
    // ring 满时 fallback 同步写 (避免丢日志).
    // capacity: ring slot 数, 每 slot 是 2KB 行 buffer. 默认 1024.
    static DVoid SetAsyncMode(DBool on, DUInt32 capacity = 1024);
    // Shutdown 前必调 — drain ring + 等 flusher 退出.
    static DVoid ShutdownAsync();

    D_DISALLOW_ALL_DEFAULT(DLogger)
};