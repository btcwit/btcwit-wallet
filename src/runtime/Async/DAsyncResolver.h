//
//  DAsyncResolver.h — 异步 DNS 名字解析. thread-pool offload + Co* API.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DAPI.h"  // DSockAddr
#include "Async/DEventLoop.h"


class DCoroutine;


// 地址族偏好 (R3.3 / R3.10). 值与 DHttpClient::DHTTP_IPRESOLVE_* 一致, curl -4 / -6 语义.
enum DIPResolve
{
    DIPRESOLVE_WHATEVER = 0,  // 不限: v4 + v6 都要 (连接时 happy eyeballs 择优)
    DIPRESOLVE_V4 = 4,        // 只 IPv4
    DIPRESOLVE_V6 = 6,        // 只 IPv6
};

// 一次解析最多返回的地址数 (v4 + v6 合计; 多的丢掉).
#define DRESOLVE_MAX_ADDRS 16

// 解析完成回调 (老的单地址版). ip 是 NUL 结尾的 IP 字面量 (有 v4 取 v4, 否则 v6). 失败 ip[0]=0.
typedef DVoid (*DResolveCallback)(DBool ok, const char* ip, DVoid* ud);
// 列表版: addrs[0..count) 是 getaddrinfo 顺序 (系统按 RFC 6724 排好; 端口为 0). 失败 ok=false, count=0.
typedef DVoid (*DResolveListCallback)(DBool ok, const DSockAddr* addrs, DInt32 count, DVoid* ud);
// 反向解析完成: host 是 NUL 结尾主机名; 失败 ok=false, host[0]=0.
typedef DVoid (*DReverseCallback)(DBool ok, const char* host, DVoid* ud);


// ----------------------------------------------------------------------------
// DAsyncResolver — 异步 hostname → IP 解析 (+ 反向).
//
// 模型: getaddrinfo(3) / getnameinfo(3) 是 blocking syscall, 跟 DAsyncFile 同款 thread-pool
// offload — worker 线程跑, 完成时 loop->Post 把回调 hop 回 loop 线程. Co* API 协程内 yield 等结果.
//
// 单例 ResolverPool (默认 4 worker, 可配置 1..16, 消除单线程 DNS 队头阻塞), lazy-init, 进程内共享;
// 60 s TTL 缓存整个地址列表.
//
// 取消 (R3.10):
//   - 协程式 Co*: 当前协程挂着 DCancelToken (DCancelGuard) 时 token.Cancel() 立即唤醒, 返失败;
//   - 回调式 Resolve / ResolveAll / Reverse: Cancel() 让本实例所有未完成请求的回调不再触发
//     (析构也自动 Cancel, 之前析构后回调仍会打到野 ud). worker 里卡着的 getaddrinfo 本身没法中断, 结果直接丢.
//
// 例:
//   DAsyncResolver r(&loop);
//   DSockAddr addrs[DRESOLVE_MAX_ADDRS];
//   DInt32 n = r.CoResolveAll("www.example.com", addrs, DRESOLVE_MAX_ADDRS, DIPRESOLVE_WHATEVER, 3000);
//   char host[256];
//   r.CoReverse(DSockAddr::Parse("127.0.0.1", 0), host, sizeof(host), 3000);   // → "localhost"
//
// 对标 libuv `uv_getaddrinfo` / `uv_getnameinfo`, Boost.Asio `resolver::async_resolve`.
// ----------------------------------------------------------------------------
class DAPI DAsyncResolver
{
public:
    DAsyncResolver(DEventLoop* loop);
    ~DAsyncResolver();  // = Cancel()

    // 异步解析 (单地址, 兼容老调用方: 有 v4 取第一个 v4, 没有才给 v6). cb 在 loop 线程里调.
    // 完成投递节点准备失败时同步回调失败; 不提交 worker, 不留下待完成请求.
    DVoid Resolve(const char* hostname, DResolveCallback cb, DVoid* ud);
    // 异步解析, 整个列表. family = DIPResolve.
    DVoid ResolveAll(const char* hostname, DInt32 family, DResolveListCallback cb, DVoid* ud);
    // 异步反向解析. nameRequired=false 时查不到名字退回数字串 (仍 ok).
    DVoid Reverse(const DSockAddr& addr, DBool nameRequired, DReverseCallback cb, DVoid* ud);
    // 让本实例所有未完成的回调式请求作废 (回调不再触发). 协程式请求不受影响 (用 token 取消).
    DVoid Cancel();
    // 是否有未完成的回调式请求正在等待回调.
    DBool HasPending() const
    {
        return m_pending != NULL;
    }

    // 协程化版 (单地址, 语义同 Resolve) — 协程内调 yield. 返 true 成功, ipOut 装 NUL 结尾 IP 字面量.
    // bufSize ≥ 46 才装得下任意 v6 (INET6_ADDRSTRLEN); 装不下返 false. timeoutMs=0 = 等到底.
    DBool CoResolve(const char* hostname, char* ipOut, DUInt32 bufSize, DUInt32 timeoutMs = 0);
    // 协程化列表版: 写最多 maxOut 个到 out[] (端口 0), 返实际个数, 0 = 失败 / 超时 / 取消 / 无该族地址.
    // hostname 是 IP 字面量时不查 DNS 直接返 1 (族不合 family 时返 0).
    DInt32 CoResolveAll(const char* hostname, DSockAddr* out, DInt32 maxOut, DInt32 family = DIPRESOLVE_WHATEVER,
                        DUInt32 timeoutMs = 0);

    // ---- DNS 缓存 (internal issue tracker) ----
    //
    // 解析结果按主机名缓存 (进程内共享, 带 TTL, 查的时候再按地址族过滤)。缓存早就在了,
    // 但一直没有测试也没法从外面观测 —— 下面这几个静态接口就是为此加的。
    //
    // SetCacheTtlMs(0) = **关掉缓存** (每次都真查); 默认 60 秒, 跟 curl 的 --dns-cache-timeout 同量级。
    // 命中 / 未命中计数让"缓存真的在工作"能被断言 —— 拿"第二次快一点"当判据是计时断言,
    // 在负载高的机器上必然偶发假红。
    static DVoid SetCacheTtlMs(DUInt32 ms);
    static DUInt32 GetCacheTtlMs();
    static DVoid FlushCache();
    static DInt32 GetCacheHits();
    static DInt32 GetCacheMisses();
    static DVoid ResetCacheStats();
    // 配置 DNS 解析线程池大小 (默认 4, 范围 1..16, 对标 libuv UV_THREADPOOL_SIZE).
    // 池已启动时增大数量会在下次提交时按需扩容至目标值.
    static DVoid SetWorkerCount(DInt32 count);
    static DInt32 GetWorkerCount();
    // 协程化反向解析: addr → 主机名 (NUL 结尾写 hostOut). nameRequired 见 Reverse.
    DBool CoReverse(const DSockAddr& addr, char* hostOut, DUInt32 bufSize, DUInt32 timeoutMs = 0,
                    DBool nameRequired = false);

    // 测试钩子 (台账 §8.5, 只给 DTest 用): hold=true 扣住下一个提交给 worker 的作业 —— worker 取到它先等,
    // hold=false 放行; TestHeldJobFinished() = 被扣的那个已做完, 完成回调已投出 (或 loop 已死而丢弃).
    // completionAllocator 只影响被扣作业的 worker 完成阶段, 用于故障注入.
    static DVoid TestHoldNextJob(DBool hold, DUInt32 completionAllocator = 0);
    static DBool TestHeldJobFinished();
    // 下一次提交模拟 worker 启动失败 (池已启动也可注入), 验证回退和重试.
    static DVoid TestFailNextWorkerStart();

    // 内部 — 回调式请求完成时 (loop 线程) 摘 pending 链.
    DVoid _Unlink(struct DResolveJob* j);

private:
    DEventLoop* m_loop;
    struct DResolveJob* m_pending;  // 本实例发出的、尚未回调的回调式请求 (loop 线程内访问)

    DVoid _Submit(struct DResolveJob* j, DBool ready = false);

    DAsyncResolver(const DAsyncResolver&);
    DAsyncResolver& operator=(const DAsyncResolver&);
};
