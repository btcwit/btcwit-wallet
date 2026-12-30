#pragma once
#include "Async/DEventLoop.h"

// 内部单次投递凭证。等待注册前 Prepare，失败可回滚；成功后 Post 不再分配。
// Prepare/失败的 TryPost 返回的凭证归调用方，Post/成功的 TryPost 转给 loop。
// 凭证发布前清掉持有者字段，发布后不能再访问 callback 的 ud。
class DAPI DCoPreparedPost
{
public:
    typedef DVoid (*DPoolShutdownFn)();

    static DVoid* Prepare(DTaskCallback cb, DVoid* ud);
    static DVoid Post(DEventLoop* loop, DVoid* ticket);
    static DBool TryPost(DEventLoop* loop, DVoid* ticket);
    static DVoid Discard(DVoid* ticket);
    static DVoid RegisterPoolShutdown(DPoolShutdownFn fn);
};
