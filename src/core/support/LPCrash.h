//
//  LPCrash.h
//
//  Shared cross-platform exception capture and crash diagnostics module (Dream::SDK).
//
//  核心能力:
//    1. 跨平台致命异常/信号捕获:
//       - Windows: AddVectoredExceptionHandler + SetUnhandledExceptionFilter
//         (覆盖 0xC0000374 堆损坏 / 0xC0000409 栈缓冲溢出 / 0xC0000005 访问违例 / 除零 / 非法指令等)
//       - macOS / Linux: 信号处理器捕获 SIGSEGV / SIGABRT / SIGFPE / SIGILL
//    2. 面包屑轨迹 (Breadcrumbs):
//       - 静态无锁环形缓冲区记录最近 16 条操作 (如最后点击的 H5 桥接方法、Web3/HTTP 请求等)
//       - 自动挂钩 DCrashHandler::SetBreadcrumbHook, DWebView::_OnMessage 自动上报每次页面桥接调用,
//         并自动对助记词/私钥/密码字段做脱敏处理
//    3. 两阶段零堆分配安全落盘:
//       - 第一阶段仅用纯栈/静态缓冲 + OS 原生文件 API 写出异常码、寄存器、模块偏移、面包屑与调用栈并刷盘
//       - 第二阶段追加符号化栈帧 (函数名 + 源码行号) 与 Minidump (.dmp)
//    4. 启动自检与前端诊断:
//       - 启动时自动检测上次是否遗留崩溃日志 (HasPreviousCrash / GetPreviousCrashReport / BuildStatusJson)
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"

struct DAPI LPBreadcrumb
{
    DInt64 timestampMs;
    DChar category[24];
    DChar message[128];
};

class DAPI LPCrash
{
public:
    // 安装崩溃捕获处理器并初始化崩溃日志目录:
    //   appName     : Application identifier (e.g. "BTCWitWallet")
    //   dataDirName : Subdirectory under AppData (e.g. "BTCWitWallet"); empty uses executable dir
    static DVoid Install(DCStr appName, DCStr dataDirName = NULL);

    // 卸载崩溃捕获处理器。
    static DVoid Uninstall();

    // 是否已安装。
    static DBool IsInstalled();

    // 是否允许在 Windows 致命崩溃时生成 .dmp 栈转储 (钱包等敏感密钥进程建议关闭以防栈上明文落盘)。
    static DVoid SetMinidumpEnabled(DBool enabled);
    static DBool IsMinidumpEnabled();

    // 记录一条操作面包屑 (32 槽无锁零堆分配环形队列, 堆损坏时仍可安全读取; 自动过滤敏感字段)。
    static DVoid RecordBreadcrumb(DCStr category, DCStr message);
    static DVoid RecordBreadcrumb(DCStr category, DCStr action, DCStr detail);
    static DVoid SetBreadcrumb(DCStr action, DCStr detail = NULL);
    static DVoid ClearBreadcrumbs();
    static DInt32 GetBreadcrumbCount();
    static DStringA FormatBreadcrumbsJson();

    // 主动输出一份当前调用栈与面包屑诊断快照 (不终止进程, 供调试或非致命错误取证)。
    static DStringA WriteReportNow(DCStr reason);

    // 崩溃日志目录与最新崩溃报告路径 (UTF-8)。
    static DStringA CrashDir();
    static DStringA LatestCrashPath();

    // 上一次运行是否发生了崩溃 (Install 时自动扫描并缓存上次遗留的 crash_latest.log)。
    static DBool HasPreviousCrash();
    static DStringA GetPreviousCrashReport();
    static DStringA GetPreviousCrashPath();
    static DVoid ClearPreviousCrash();

    // 构造供 H5 桥接直接返回的 JSON 状态:
    //   {"hasCrash":true/false,"app":"...","crashDir":"...","latestPath":"...","report":"..."}
    static DStringA BuildStatusJson();
};
