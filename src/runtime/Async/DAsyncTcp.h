//
//  DAsyncTcp.h
//
//  非阻塞 TCP socket, 集成 DEventLoop. 不依赖 libuv.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Async/DEventLoop.h"
#include "Async/DAsyncResolver.h"  // DSockAddr / DIPResolve / DRESOLVE_MAX_ADDRS
#include "Base/DString.h"


// 前向声明
class DAsyncTcpConn;
class DAsyncTcpServer;
class DCoroutine;  // 协程化 IO 用
struct DCoIOWaiter;


// 连接 cb: 新连接 fd 到, server 拿到的 cb.
typedef DVoid (*DTcpAcceptCallback)(DAsyncTcpConn* conn, DVoid* ud);

// Connect cb: 客户端连接完成, success 表是否成功.
typedef DVoid (*DTcpConnectCallback)(DAsyncTcpConn* conn, DBool success, DVoid* ud);

// Read cb: 读到 size 字节, data 不持有 ownership (内部 buf).
typedef DVoid (*DTcpReadCallback)(DAsyncTcpConn* conn, const DByte* data, DInt32 size, DVoid* ud);

// Close cb: 对端关闭或本地 Close.
typedef DVoid (*DTcpCloseCallback)(DAsyncTcpConn* conn, DVoid* ud);

// Write drain cb: pending 写队列从非空排空到 0 时在 loop 线程触发一次 (写侧背压恢复通知).
typedef DVoid (*DTcpWriteDrainCallback)(DAsyncTcpConn* conn, DVoid* ud);


// ----------------------------------------------------------------------------
// DAsyncTcpConn — 非阻塞 TCP 连接. 由 DAsyncTcpServer accept 创建, 或
// DAsyncTcpConn::Connect 主动建立.
//
// 生命周期: 调用方 new + 自己负责 delete (或在 close_cb 里 delete this).
// ----------------------------------------------------------------------------
class DAPI DAsyncTcpConn
{
public:
    DAsyncTcpConn(DEventLoop* loop);
    ~DAsyncTcpConn();

    // 主动 connect — 非阻塞. host_ip 是 IPv4 / IPv6 字面量 (按族建 socket, R3.3). cb 在连接完成 (success/fail) 后回调.
    DBool Connect(const char* host_ip, DUInt16 port, DTcpConnectCallback cb, DVoid* ud);
    DBool Connect(const DSockAddr& addr, DTcpConnectCallback cb, DVoid* ud);

    // 注册 read callback. 触发条件: fd 有数据可读. 内部一次 recv, 调 cb.
    DVoid SetReadCallback(DTcpReadCallback cb, DVoid* ud);

    // 注册 close callback. 对端 FIN / 本地 Close 都触发一次.
    DVoid SetCloseCallback(DTcpCloseCallback cb, DVoid* ud);

    // 写数据. 同步尝试; 发不完的字节进 pending buf, EPOLLOUT 后继续发.
    // 返已发送或入队的字节数; OOM 时可部分成功, 未接受任何字节返 D_IOERR_NOMEM.
    DInt32 Write(const DByte* data, DInt32 size);

    // Scatter-gather 聚集写 (DNetAPI::SendV): 无 pending 时单次内核调用发出多段缓冲,
    // 未发完的尾部再入 pending 队列. 返已发送或入队的总字节数, 失败/OOM 返负错误码.
    DInt32 WriteV(const DIOVec* iov, DInt32 count);

    // 写侧背压查询与控制 (对标 libuv write_queue_size / highWaterMark / drain):
    //   GetWriteQueueSize(): 当前在 pending buf 中等待排空的字节数.
    //   SetWriteHighWaterMark(bytes): 设背压高水位 (<=0 表不设软阈值); 达标后 IsWriteBackpressured() 返 true.
    //   SetWriteDrainCallback(cb, ud): pending 队列从非空完全排空时回调一次 (供上层恢复生产).
    DInt32 GetWriteQueueSize() const
    {
        return (m_pendingTail > m_pendingHead) ? (m_pendingTail - m_pendingHead) : 0;
    }
    DVoid SetWriteHighWaterMark(DInt32 bytes)
    {
        m_writeHighWater = (bytes > 0) ? bytes : 0;
    }
    DInt32 GetWriteHighWaterMark() const
    {
        return m_writeHighWater;
    }
    DBool IsWriteBackpressured() const
    {
        return m_writeHighWater > 0 && GetWriteQueueSize() >= m_writeHighWater;
    }
    DVoid SetWriteDrainCallback(DTcpWriteDrainCallback cb, DVoid* ud);

    // 读侧背压控制 (对标 libuv uv_read_stop / uv_read_start):
    //   PauseRead():  撤掉 DIO_EVENT_READ 监听, 让内核 TCP 接收窗自然向对端施加流控.
    //   ResumeRead(): 恢复 DIO_EVENT_READ 监听 (对端未 FIN 且未触及自动读高水位时生效).
    //   SetReadHighWaterMark(bytes): 可选自动读背压阈值 (<=0 表关闭自动暂停);
    //     m_readOverflow 积压达到该阈值时自动撤掉 DIO_EVENT_READ, CoRead 消费降到一半以下时自动恢复.
    DBool PauseRead();
    DBool ResumeRead();
    DBool IsReadPaused() const
    {
        return m_readPaused;
    }
    DVoid SetReadHighWaterMark(DInt32 bytes);
    DInt32 GetReadHighWaterMark() const
    {
        return m_readHighWater;
    }
    DInt32 GetReadOverflowSize() const
    {
        return (m_readOverflowSize > m_readOverflowHead) ? (m_readOverflowSize - m_readOverflowHead) : 0;
    }

    // 主动关闭.
    DVoid Close();

    // ==== 协程化接口 (必须在 DScheduler::Spawn 的协程内调用) ====
    // 这些方法内部 yield, 等 IO 事件 ready 时由 EventLoop resume.
    // 写法跟同步代码完全一样, 不用嵌套 callback.

    // CoConnect — 阻塞协程直到连接建立 (或失败). timeoutMs=0 = 无限.
    // 返 true=成功. timeout 时 false (并 Close). host_ip 是 v4 / v6 字面量 (含 "[::1]" 写法).
    DBool CoConnect(const char* host_ip, DUInt16 port, DUInt32 timeoutMs = 0);
    DBool CoConnect(const DSockAddr& addr, DUInt32 timeoutMs = 0);

    // CoConnectHostname — host_or_ip 可以是域名 (走 DAsyncResolver 异步解析, v4 + v6 整表)
    // 也可以是 IP 字面量 (走快路径). timeoutMs 包含解析+建连两段 (实现里 resolver / connect
    // 各分一半). 解析出多个地址时走 CoConnectAddrs 的 happy eyeballs. 返 true=成功.
    DBool CoConnectHostname(const char* host_or_ip, DUInt16 port, DUInt32 timeoutMs = 0);

    // 上一次 CoConnectHostname 里 DNS 解析花了多少毫秒 (internal issue tracker)。
    // 传的是字面 IP 时解析会立刻返回, 这里就是 0 —— 跟 curl 的 time_namelookup 同义。
    DUInt32 GetLastResolveMs() const
    {
        return m_lastResolveMs;
    }

    // CoConnectAddrs — 对一组候选地址做简化版 happy eyeballs (RFC 8305, R3.3):
    // 先起 addrs[0]; 250 ms 内没连上就再并行起 addrs[1] (以此类推, 每 250 ms 多起一个);
    // 某个尝试失败立刻起下一个; 谁先连上用谁, 其余全关. 单地址退化成普通 CoConnect.
    // 调用方负责排序 (CoConnectHostname 已按 "首选族优先 + 两族交错" 排好; 首选族 = 本机有 v6
    // 路由时 v6, 否则 v4). SetIPResolve 过滤后没剩候选 → false (code 7). timeoutMs 是总预算.
    DBool CoConnectAddrs(const DSockAddr* addrs, DInt32 count, DUInt32 timeoutMs = 0);

    // 地址族偏好 (curl -4 / -6, R3.3): 影响 CoConnectHostname 的解析结果过滤与 CoConnect* 的候选过滤.
    // 默认取构造时的线程默认值 (SetThreadDefaultIPResolve), 一般 = DIPRESOLVE_WHATEVER.
    DVoid SetIPResolve(DInt32 family)
    {
        m_ipResolve = family;
    }
    DInt32 GetIPResolve() const
    {
        return m_ipResolve;
    }
    // 本线程之后构造的 DAsyncTcpConn 的默认族偏好 (thread_local). 给"内部自己 new DAsyncTcpConn 的
    // 包装层" (DAsyncSSLClient) 透传 -4/-6 用: 调用方在其 CoConnect* 前设、后还原. 返旧值.
    static DInt32 SetThreadDefaultIPResolve(DInt32 family);

    // 最近一次 CoConnect/CoConnectHostname 失败原因 (curl 退出码风格):
    // 0=无错/成功, 6=DNS 解析失败, 7=无法连接, 28=连接超时, 45=本地绑定 (--interface) 失败。成功后置 0。
    DInt32 GetConnectFailCode() const
    {
        return m_connFailCode;
    }

    // 绑定本地源地址 / 端口 (curl --interface / --local-port)。connect 前调。
    // localAddr 空 = 不绑地址 (任意); localPort 0 = 不绑端口。在 Connect 创建
    // socket 后、connect 前 bind()。
    DVoid SetLocalBind(const char* localAddr, DUInt16 localPort)
    {
        m_bindAddr = (localAddr != NULL) ? localAddr : "";
        m_bindPort = localPort;
    }

    // Phase 184: SOCKS5 (RFC 1928/1929) tunneling. 跑完后此 conn 透明转发
    //
    // **树里还有一份 SOCKS5: `Net/Protocol/DSock5`。两份不是重复, 别去"去重"。**
    // 分层铁律: Async 只许依赖 Base, 不能 include Net/ —— 所以这条协程化的客户端
    // 握手 (要真的收发, 是有 IO 的) 只能留在这里; `DSock5` 是 sans-IO 的报文
    // 编解码, 给服务端侧与测试用。改一边的线格式记得看另一边。
    // 到 target_host:target_port. target_host 可以是 IP 或 domain — proxy
    // 端解析 (ATYP=0x03 DOMAINNAME).
    //   proxy_user / proxy_pass 都 NULL → no-auth (METHOD 0x00)
    //   proxy_user / proxy_pass 都非空 → username/password auth (METHOD 0x02)
    //   只配其中一个 → 拒.
    // 返 true 表示 CONNECT 命令成功, conn 已透传 target. timeoutMs 总预算.
    DBool CoConnectViaSocks5(const char* target_host, DUInt16 target_port, const char* proxy_host, DUInt16 proxy_port,
                             const char* proxy_user, const char* proxy_pass, DUInt32 timeoutMs = 10000);
    // SOCKS4 / SOCKS4a (R2.9): target 是 IPv4 字面量 → SOCKS4 (DSTIP 真地址); 否则 → 4a (DSTIP=0.0.0.1 + 主机名交代理解析).
    // userid 可 NULL/空. remoteResolve 目前只作记录 (主机名一律交代理, 少一次本地 DNS; curl --socks4 会本地解析, 差别只在 DNS 在哪边).
    DBool CoConnectViaSocks4(const char* target_host, DUInt16 target_port, const char* proxy_host, DUInt16 proxy_port,
                             const char* userid, DBool remoteResolve, DUInt32 timeoutMs = 10000);

    // CoRead — 阻塞协程直到读到 1+ byte (或对端 FIN/出错/超时).
    // 返字节数; **0 = 对端干净地 FIN 了**; 负数 = 出错, 值是 `Base/DIOErr.h` 的统一
    // 错误码 (R3.11)。老约定的 -1 (未归类的错) 与 -2 (超时) 数值不变, 所以既有的
    // `n < 0` / `n == -2` 判断照样成立; 想知道具体原因就比 D_IOERR_CONNRESET 之类。
    // 常见: D_IOERR_TIMEDOUT(-2) / D_IOERR_CANCELED(-3) / D_IOERR_CONNRESET(-5)。
    // **注意 0 与负数的区别**: 之前对端 RST 掉的连接也报 0, 跟正常关闭分不出来 ——
    // 现在 RST 会给 D_IOERR_CONNRESET, 只有真的收到 FIN 才是 0。
    // timeoutMs=0 = 无限.
    DInt32 CoRead(DByte* buf, DInt32 maxSize, DUInt32 timeoutMs = 0);

    // CoWrite — 把 size 字节全发出去 (内部循环 + yield). 返实际发了多少;
    // 负数 = 出错 (同上, `Base/DIOErr.h` 的统一码)。
    // 当前没 timeout (一般 EAGAIN 立即 yield, 不会真卡; 留 API 一致性).
    DInt32 CoWrite(const DByte* data, DInt32 size);

    // CoSendFile — 协程分块流式发送文件区间 [offset, offset + length).
    // length == 0 表示从 offset 发送到文件末尾 (fileSize - offset).
    // outSent 非空时写出累计成功发送字节数.
    DBool CoSendFile(const char* filePath, DUInt64 offset = 0, DUInt64 length = 0, DUInt64* outSent = NULL,
                     DUInt32 timeoutMs = 0);

    // 最近一次 IO 失败的原因 (`Base/DIOErr.h` 的统一码); 0 = 没出过错。
    // 连接失败 (CoConnect* 返 false) 之后也是问这里 —— 之前只能知道"没连上"。
    DInt32 GetLastError() const
    {
        return m_lastErr;
    }
    // 内部用 — happy eyeballs 的候选是裸 fd (不属于任何 conn 对象), 失败原因要回填
    // 到发起连接的这个 conn 上。不是给调用方用的。
    DVoid _SetLastError(DInt32 err)
    {
        m_lastErr = err;
    }

    // ==== Socket options ====
    // TCP_NODELAY — 关 Nagle 算法 (小包低延迟). RTC/HTTP 长连接基本要开.
    DBool SetTcpNoDelay(DBool on);
    // SO_KEEPALIVE — 内核探活心跳. 长空闲连接掉死链探测用.
    DBool SetKeepAlive(DBool on);
    // TCP_QUICKACK (Linux 2.4.4+) — 立即发 ACK, 不等 delayed-ack 定时器
    // (200ms default). 短 request/response (HTTP/1.1 ping-pong, RPC) 显著
    // 降 RTT. 注: 内核可能 reset 标志, 在每次 recv 后再 set 1 才稳.
    // 非 Linux 平台 silent no-op.
    DBool SetTcpQuickAck(DBool on);
    // SO_LINGER (R3.9): on + seconds>0 = close 最多等 seconds 秒把发送队列排空; on + 0 = close 直接 RST 丢队列
    // (压测快速回收端口用); off = OS 默认 (后台排空). 连上后调.
    DBool SetLinger(DBool on, DInt32 seconds);
    // keepalive 参数 (R3.9, 顺便打开 SO_KEEPALIVE): 空闲 idleSec 后开始探测, 每 intervalSec 一次, count 次
    // 无应答判死 (count<=0 = 不改). 平台映射在 DNetAPI::SetKeepAliveParams (Win SIO_KEEPALIVE_VALS /
    // Linux TCP_KEEPIDLE+INTVL+CNT / mac TCP_KEEPALIVE+KEEPINTVL+KEEPCNT). 连上后调.
    DBool SetKeepAliveParams(DInt32 idleSec, DInt32 intervalSec, DInt32 count);

    // 半关闭. mode = 0:RD / 1:WR / 2:RDWR. HTTP/1.1 client 发完 request
    // 后 Shutdown(1) 让 server 知道"请求体结束", 但还能读 response.
    enum ShutdownHow
    {
        DSHUT_RD = 0,
        DSHUT_WR = 1,
        DSHUT_RDWR = 2
    };
    DBool Shutdown(DInt32 how);

    // Half-close 感知模式 (opt-in, 默认 false).
    // 默认: 对端 FIN (recv n==0) → 自动 Close 整 conn, close cb 触发.
    // 开启后: recv n==0 → 不自动 Close, 标 m_readClosed=true, 把 fd 上的
    //   READ event 关掉. Write 端仍可用, 调用方主动 Close 才彻底关. close
    //   cb 在主动 Close 时触发. 用于 HTTP/1.1 client Shutdown(WR) 后还要读
    //   response 的场景.
    DVoid SetHalfCloseAware(DBool on)
    {
        m_halfCloseAware = on;
    }
    DBool IsHalfCloseAware() const
    {
        return m_halfCloseAware;
    }
    DBool IsReadClosed() const
    {
        return m_readClosed;
    }

    // 连接是否处于打开状态 (未关闭且持有有效 socket).
    DBool IsOpen() const
    {
        return m_fd >= 0 && !m_closed;
    }

    // 内部 fd (不应直接使用; 调试 / 单测).
    DInt32 Fd() const
    {
        return m_fd;
    }

    // socket 缓冲大小调优 (setsockopt SO_SNDBUF / SO_RCVBUF). 默认 OS 自动 (Linux ~4MB).
    // 高带宽 BDP 场景 (千兆 + 大 RTT) 可调大; 内存紧 / 慢链路可调小.
    // 必须在 Connect / accept 之前调; 返 true OK.
    DBool SetSendBufferSize(DInt32 bytes);
    DBool SetRecvBufferSize(DInt32 bytes);
    // 查 OS 实际 buffer size (kernel 通常 double 你设的值 / 有最小上限).
    DInt32 GetSendBufferSize() const;
    DInt32 GetRecvBufferSize() const;

    // 拿对端 IP 地址 ("1.2.3.4" 或 RFC 5952 的 v6 "::1", 不带 []). 失败 / 未连返空串.
    // 走 getpeername.
    DStringA GetPeerIP() const;
    DUInt16 GetPeerPort() const;
    DSockAddr GetPeerAddr() const;  // 结构化版 (失败 IsValid()==false)

    // 拿本地 (bound) IP / port — getsockname. 失败 / 未连返空/0.
    // Listen 后 accept 出来的 conn 上, GetLocalPort = server listen port.
    DStringA GetLocalIP() const;
    DUInt16 GetLocalPort() const;
    DSockAddr GetLocalAddr() const;

    // 内部 — 给 server accept 设 fd 用.
    DBool _AttachFd(DInt32 fd);  // 接管 fd; 注册失败时关闭它并返回 false.
    // 内部 — IO event handler.
    static DVoid _OnIOEvent(DInt32 fd, DUInt32 events, DVoid* ud);
    // 内部 — CoRead cb 装 user buf 后, 把多余 byte 存进 conn 的 overflow.
    DBool _AppendReadOverflow(const DByte* data, DInt32 size);
    // 内部 — CoRead 取消/超时竞态时, 把直读缓冲已收出的前序字节插回 overflow 头部以保序.
    DBool _PrependReadOverflow(const DByte* data, DInt32 size);
    // 内部 — --interface / --local-port 应用到一个尚未 connect 的 socket 上 (CoConnectAddrs 的每个尝试各调一次).
    // 没配 = true; 配了但族与目标不合 / bind 失败 = false.
    DBool _BindLocal(DInt32 fd, DBool ipv6);
    // 内部 — happy eyeballs 赢家 fd 接管 (注册 READ 事件, 之后跟普通 connect 完成的 conn 一样).
    DBool _AdoptFd(DInt32 fd);

private:
    DBool _RegisterFd(DUInt32 events);
    DBool _CoWriteTimed(const DByte* data, DInt32 size, DUInt64 deadline, DUInt32 timeoutMs);
    DEventLoop* m_loop;
    DInt32 m_fd;
    DBool m_connecting;
    DBool m_closed;
    // R3.11: 最近一次 IO 失败的统一错误码 (Base/DIOErr.h)。_OnIOEvent 在把连接判死
    // 之前先把平台错误映射存这里, 于是 CoRead 能把"对端 RST"报成 D_IOERR_CONNRESET
    // 而不是跟干净的 FIN 一样报 0。
    DInt32 m_lastErr;
    DInt32 m_connFailCode;    // 最近 connect 失败原因 (0/6/7/28, curl 退出码风格)
    DUInt32 m_lastResolveMs;  // 上次 CoConnectHostname 的 DNS 耗时 (C9)
    DStringA m_bindAddr;      // --interface 源地址 (空=不绑)
    DUInt16 m_bindPort;       // --local-port 源端口 (0=不绑)

    DTcpReadCallback m_readCb;
    DVoid* m_readUd;
    DTcpCloseCallback m_closeCb;
    DVoid* m_closeUd;
    DTcpConnectCallback m_connectCb;
    DVoid* m_connectUd;
    DTcpWriteDrainCallback m_writeDrainCb;
    DVoid* m_writeDrainUd;

    // Pending write buffer — Write 发不完的 byte 在这里排队, EPOLLOUT 触发
    // 时继续 send. 单 contiguous buf, 简单环型未实现, 真大流量场景再升级.
    DByte* m_pendingBuf;
    DInt32 m_pendingCap;
    DInt32 m_pendingHead;  // 下次 send 起点
    DInt32 m_pendingTail;  // 已写入的末端 (= 队列字节数 from head)
    DInt32 m_writeHighWater;

    // CoRead 的"溢出 buffer" — 当 epoll recv 一次拿 4096 byte 但 CoRead 的
    // user buf 只能装 1024 时, 剩余 3072 留到这里, 下次 CoRead 先吃这里.
    DByte* m_readOverflow;
    DInt32 m_readOverflowCap;
    DInt32 m_readOverflowSize;
    // 已交付偏移 — 慢消费 backpressure 下 CoRead 一次只取走 maxSize, stash 头部
    // 已交付的字节不再 memmove 下移, 仅推进 head (O(cp) 代替 O(remaining)). live
    // 区间是 [head, size). head==size 时全清零复位. 大 body 拉取热点.
    DInt32 m_readOverflowHead;
    DInt32 m_readHighWater;

    // 可复用接收暂存缓冲 (按需 DALLOC 256 KB, 跨读事件复用, 消除每次读事件的堆分配与零填充).
    // 进入 m_readCb 前会先移交局部指针, 回调内 Close/delete 也不产生 UAF 或双释放.
    DByte* m_rxScratch;
    DInt32 m_rxScratchCap;

    // P1 零拷贝直读: CoRead 让出前登记其目标缓冲 (buf, cap)。_OnIOEvent 可读时
    // 直接 recv 进它, 省掉 socket→drain缓冲→user buf 的中间拷贝 (大 body 热点)。
    // 消费后立即置 NULL 防重入二次写。NULL = 当前无等待中的直读 (走常规 drain)。
    DByte* m_directReadBuf;
    DInt32 m_directReadCap;

    DBool m_fdRegistered;       // 当前 fd 是否已注册在 m_loop 上
    DBool m_watchingWrite;      // 是否当前正在监 EPOLLOUT
    DBool m_readPaused;         // 调用方显式 PauseRead()
    DBool m_readBackpressured;  // m_readOverflow 触及 m_readHighWater 自动暂停 READ
    DBool m_halfCloseAware;     // opt-in: 见 SetHalfCloseAware
    DBool m_readClosed;         // 对端已 FIN (recv 收到 0), 但 write 端仍开

    // 协程化 write/connect 完成等待 — Close/析构时唤醒避免悬空或 UAF.
    DCoIOWaiter* m_writeWaiter;
    DCoIOWaiter* m_connectWaiter;

    // 重入/自毁安全: _OnIOEvent 里 _FlushPending 的协程 resume 或各 user 回调可能
    // 在回调内 Close+析构掉本 conn (合法用法). _OnIOEvent 进来时把栈上 destroyed
    // 标地址存这里, 析构置 *m_destroyGuard=true; 回调后查到已毁就立刻返回, 绝不再
    // 碰 self (修 stack/heap-use-after-free, ASan 在 DTestAsyncTcp 抓到).
    DBool* m_destroyGuard;

    DInt32 m_ipResolve;  // DIPResolve: 族偏好 (SetIPResolve; 构造时取线程默认)

    // Helper.
    DBool _WantRead() const
    {
        return !m_readClosed && !m_readPaused && !m_readBackpressured;
    }
    DVoid _UpdateEvents();
    DVoid _CheckReadBackpressureAfterAppend();
    DVoid _CheckReadBackpressureAfterDrain();
    DBool _EnqueueWrite(const DByte* data, DInt32 size);
    DVoid _FlushPending();  // EPOLLOUT 时调; 把 pending 发到 EAGAIN 或空

    DAsyncTcpConn(const DAsyncTcpConn&);
    DAsyncTcpConn& operator=(const DAsyncTcpConn&);

public:
    // ==== Unix domain socket (R3.7, 2026-09; 实现在 .cpp 末尾) ====
    // 连到 path 上的 AF_UNIX 流 socket (Linux/Mac 原生; Windows 10 1803+ 也支持, 见 DNetAPI::SocketUnix).
    // 连上之后读写 / 半关闭 / CoRead / CoWrite / 回调全部与 TCP 同一份代码 —— 所以是 DAsyncTcpConn 上的
    // 两个入口, 不另起一个类. 本机不支持 AF_UNIX / path 不存在 / 超长 (>107) 时返 false.
    DBool ConnectUnix(const char* path, DTcpConnectCallback cb, DVoid* ud);
    // 协程版; 失败原因走 GetConnectFailCode (7 = 连不上, 28 = 超时).
    DBool CoConnectUnix(const char* path, DUInt32 timeoutMs = 0);
};


// ----------------------------------------------------------------------------
// DAsyncTcpServer — 监听 socket + accept loop. accept 来的 fd 包成
// DAsyncTcpConn 给 cb.
// ----------------------------------------------------------------------------
class DAPI DAsyncTcpServer
{
public:
    DAsyncTcpServer(DEventLoop* loop);
    ~DAsyncTcpServer();

    // Bind + Listen. cb 在每次有新连接时调. cb 可以传 NULL (只用 CoAccept 接, 或只为占个端口): 没有 CoAccept
    // 在等时接入的连接当场关掉, 对端马上读到 EOF (台账 §2.31; 以前是连接对象与 socket 都漏)。
    DBool Listen(DUInt16 port, DTcpAcceptCallback cb, DVoid* ud);
    // 指定监听地址 (R1.2): Listen(port) 只绑 127.0.0.1 (本机 H5 壳 / 自检用的安全默认, 有意为之);
    // 对外服务给 DSockAddr::V4(0, port) (0.0.0.0) 或 DSockAddr::Parse("::", port); v6 地址自动建 AF_INET6 socket.
    DBool Listen(const DSockAddr& bindAddr, DTcpAcceptCallback cb, DVoid* ud);

    // Listen with SO_REUSEPORT — Linux ≥3.9 / Mac/iOS / FreeBSD 内核做
    // connection load-balance, 同端口可起 N 个进程或 N 个 server (同一进程
    // 不同 loop), 自动分发. 业务多核 scale 推荐方式. Win 不支持, 自动
    // fall back 到普通 Listen.
    DBool ListenReusePort(DUInt16 port, DTcpAcceptCallback cb, DVoid* ud);
    DBool ListenReusePort(const DSockAddr& bindAddr, DTcpAcceptCallback cb, DVoid* ud);

    // IPV6_V6ONLY (R3.9): Listen 一个 v6 地址 ("::") 时是否只收 v6 (拒 v4-mapped ::ffff:a.b.c.d).
    // 不调 = OS 默认 (Linux/mac 双栈, Windows 只 v6). 必须在 Listen 之前调; 绑 v4 地址时无效果.
    DVoid SetV6Only(DBool on)
    {
        m_v6Only = on ? 1 : 0;
    }

    // 停止监听, 关 listen socket.
    DVoid Close();

    // CoAccept — 阻塞协程直到一个新连接到来. 返新 conn (caller 负责 delete).
    // timeoutMs=0 = 无限. 超时返 NULL.
    // 内部一次只接 1 个; 想 drain 全部 pending 用 Listen+callback 版.
    // 没有 CoAccept 在等时到的连接交给 Listen 的 cb; cb 是 NULL 就当场关掉 (见 Listen)。
    DAsyncTcpConn* CoAccept(DUInt32 timeoutMs = 0);

    // 监听器是否处于开启状态 (持有有效监听 socket).
    DBool IsOpen() const
    {
        return m_fd >= 0;
    }

    DInt32 Fd() const
    {
        return m_fd;
    }

    // 拿实际 bound port — Listen(0) 让 kernel 选时用. 走 getsockname.
    // 失败返 0.
    DUInt16 GetLocalPort() const;
    DSockAddr GetLocalAddr() const;  // 结构化版 (含地址族; 失败 IsValid()==false)

    // 内部.
    static DVoid _OnIOEvent(DInt32 fd, DUInt32 events, DVoid* ud);

private:
    DEventLoop* m_loop;
    DInt32 m_fd;
    DTcpAcceptCallback m_acceptCb;
    DVoid* m_acceptUd;
    DInt32 m_v6Only;  // -1 = 没设 (OS 默认), 0 / 1 = SetV6Only
    DBool m_inCoAccept;
    DCoIOWaiter* m_acceptWaiter;
    DBool* m_destroyGuard;

    DAsyncTcpServer(const DAsyncTcpServer&);
    DAsyncTcpServer& operator=(const DAsyncTcpServer&);

public:
    // ==== Unix domain socket 监听 (R3.7, 2026-09; 实现在 .cpp 末尾) ====
    // 在 path 上建 AF_UNIX 流 socket 并监听. bind 前先删掉遗留的旧 socket 文件 (上次没清干净会 EADDRINUSE).
    // accept 出来的连接与 TCP 同类型 (DAsyncTcpConn), 回调 / CoAccept 同一套. Close() **不删** socket 文件
    // (与 POSIX 语义一致; 下次 ListenUnix 会清), 要干净的话调用方自己 DBaseAPI::DeleteFileByPath(path).
    // 本机不支持 AF_UNIX (Win < 1803) / 已在监听 / path 超长 (>107) 时返 false.
    DBool ListenUnix(const char* path, DTcpAcceptCallback cb, DVoid* ud);
    // 本机能否建 AF_UNIX socket (= DNetAPI::UnixSocketSupported). 测试 / 功能探测用.
    static DBool IsUnixSocketSupported();
};
