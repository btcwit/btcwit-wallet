//
//  DWeb3NetLog.h — Web3 节点 HTTP/JSON-RPC 调用追踪内部钩子 (仅由 dream/Web3/*.cpp include)
//
//  采用 C++17 inline 零初始化原子函数指针, 不引入 Dream_BTC/EVM/TRON/SOL 对 Dream_Web3Unified
//  的反向依赖, 也不触发无 CRT Windows 下的局部 static 魔术初始化。
//
#pragma once

#include "Base/DAtomic.h"
#include "Base/DStdLib.h"
#include "Base/DString.h"
#include "Base/DTime.h"

struct DWeb3NetLogRaw
{
    DCStr chain;
    DCStr method;
    DCStr operation;
    DCStr rawUrl;
    DCStr rawProxy;
    DInt32 statusCode;
    DUInt64 durationMs;
    DBool ok;
    DCStr requestBody;
    DInt32 requestLen;
    DCStr responseBody;
    DInt32 responseLen;
    DCStr error;

    DWeb3NetLogRaw()
        : chain(""),
          method(""),
          operation(""),
          rawUrl(""),
          rawProxy(""),
          statusCode(0),
          durationMs(0),
          ok(false),
          requestBody(""),
          requestLen(0),
          responseBody(""),
          responseLen(0),
          error("")
    {
    }
};

typedef DVoid (*DWeb3NetLogSinkFn)(const DWeb3NetLogRaw& rec);

inline DAtomPtr g_dweb3NetLogSink = 0;

inline DVoid DWeb3NetLogSetSink(DWeb3NetLogSinkFn fn)
{
    DAtomStorePtr(&g_dweb3NetLogSink, (DVoid*)fn);
}

inline DBool DWeb3NetLogHasSink()
{
    return DAtomLoadPtr(&g_dweb3NetLogSink) != NULL;
}

inline DVoid DWeb3NetLogEmit(const DWeb3NetLogRaw& rec)
{
    DWeb3NetLogSinkFn fn = (DWeb3NetLogSinkFn)DAtomLoadPtr(&g_dweb3NetLogSink);
    if (fn != NULL) fn(rec);
}

// 从 JSON-RPC 请求体中提取 "method":"..." 值用于调用日志展示 (如 eth_sendRawTransaction)
inline DStringA DWeb3ExtractJsonRpcMethod(DCStr body)
{
    if (body == NULL || body[0] == 0) return DStringA("json-rpc");
    DCStr p = DStdLib::strstr(body, "\"method\"");
    if (p == NULL) return DStringA("json-rpc");
    p += 8;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
        ++p;
    if (*p != ':') return DStringA("json-rpc");
    ++p;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
        ++p;
    if (*p != '"') return DStringA("json-rpc");
    ++p;
    DCStr start = p;
    while (*p != 0 && *p != '"' && *p != '\\' && (DInt32)(p - start) < 96)
        ++p;
    if (*p != '"' || p <= start) return DStringA("json-rpc");
    return DStringA(start, (DInt32)(p - start));
}
