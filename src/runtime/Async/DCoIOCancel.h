//
//  DCoIOCancel.h — Co* IO 抢占式 cancel 公共 helper (Phase 194).
//
//  通用 wait pattern: 协程在 IO cb / timer / cancel 三路任一触发时 resume.
//  每路都先 CAS m_fired 0→1, 赢家负责 Resume; 输者 noop.
//
//  典型 Co* IO 模板:
//    DCoIOWaiter w;
//    DCoIOWaiterInit(&w, co, sched, loop);
//    DCoIOCancelReservation cancel(&w);
//    if (!cancel.IsReady()) return failure;
//    w.timer_id = loop->AddTimer(timeoutMs, my_timer_cb, &w);
//
//    DCancelListenerNode listener;
//    DBool listener_added = DCoIOWaiterArmCancel(&w, co, &listener);
//
//    // ... fire IO 异步操作, cb 拿 w ...
//    DCoroutine::Yield();
//
//    DCoIOWaiterDisarmCancel(co, &listener, listener_added);
//    if (w.timer_id != 0) loop->CancelTimer(w.timer_id);
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DAtomic.h"
#include "Base/DMemAlloc.h"
#include "Async/DCoroutine.h"
#include "Async/DEventLoop.h"
#include "Async/DScheduler.h"
#include "Async/DCancelToken.h"
#include "Async/DCoPreparedPost.h"


class DCoIOCancelReservation;

struct DCoIOWaiter
{
    DCoroutine* coro;
    DScheduler* sched;
    DEventLoop* loop;
    DUInt64 timer_id;
    DAtomInt32 fired;  // 0=未触发, 1=已被某路触发
    DBool closed;      // Close()/析构在 Claim 之前置 true, 醒来后绝不碰已销毁的 this
    DInt32 close_err;  // Close() 时的错误码快照 (避免醒来后读已销毁对象的 m_lastErr)
    DCoIOCancelReservation* reservation;
};


inline DVoid DCoIOWaiterInit(DCoIOWaiter* w, DCoroutine* co, DScheduler* sc, DEventLoop* loop)
{
    if (w == NULL) return;
    w->coro = co;
    w->sched = sc;
    w->loop = loop;
    w->timer_id = 0;
    w->closed = false;
    w->close_err = 0;
    w->reservation = NULL;
    DAtomStore32(&w->fired, 0);
}

// CAS fired 0→1. 赢家(true)负责 Resume coro; 输者(false) noop.
inline DBool DCoIOWaiterClaim(DCoIOWaiter* w)
{
    if (w == NULL) return false;
    DInt32 expected = 0;
    return DAtomCmpXchg32(&w->fired, &expected, 1);
}

// Post-back resume — 在 loop 线程跑, 取消 timer + Resume coro.
inline DVoid _DCoIOWaiterPostResume(DVoid* ud)
{
    DCoIOWaiter* w = (DCoIOWaiter*)ud;
    if (w == NULL) return;
    if (w->loop != NULL && w->timer_id != 0)
    {
        w->loop->CancelTimer(w->timer_id);
    }
    DScheduler* prev = DScheduler::_SetCurrent(w->sched);
    if (w->coro != NULL && !w->coro->IsDone())
    {
        w->coro->Resume();
    }
    DScheduler::_SetCurrent(prev);
}

// 在注册监听 / 发布 IO 前准备取消唤醒. guard 自己持有 ticket, 析构时不访问 waiter:
// File / Resolver 的 job 可先被释放, 未用到的 ticket 仍可随后正常回收.
// guard 必须活到 DisarmCancel 返回之后 (它会等正在触发的取消回调结束).
class DCoIOCancelReservation
{
public:
    explicit DCoIOCancelReservation(DCoIOWaiter* w, DBool enabled = true) : m_ticket(NULL), m_ready(w != NULL)
    {
        if (w == NULL) return;
        w->reservation = this;
        if (!enabled || w->coro == NULL || DGetCoroutineCancelTokenState(w->coro) == NULL) return;
        if (w->loop == NULL)
        {
            m_ready = false;
            return;
        }
        m_ticket = DCoPreparedPost::Prepare(_DCoIOWaiterPostResume, w);
        m_ready = m_ticket != NULL;
    }
    ~DCoIOCancelReservation()
    {
        DCoPreparedPost::Discard(m_ticket);
    }
    DBool IsReady() const
    {
        return m_ready;
    }
    DVoid Post(DEventLoop* loop)
    {
        DVoid* ticket = m_ticket;
        m_ticket = NULL;  // 发布后等待者可立即结束 guard, 不再访问成员.
        if (ticket == NULL) return;
        if (loop == NULL || !DCoPreparedPost::TryPost(loop, ticket)) DCoPreparedPost::Discard(ticket);
    }

private:
    DVoid* m_ticket;
    DBool m_ready;
    DCoIOCancelReservation(const DCoIOCancelReservation&);
    DCoIOCancelReservation& operator=(const DCoIOCancelReservation&);
};

// Cancel listener cb — token.Cancel() 时调. 可能在任意线程跑, 所以走
// Post 到 loop 线程做 Resume.
inline DVoid _DCoIOCancelListenerCb(DVoid* ud)
{
    DCoIOWaiter* w = (DCoIOWaiter*)ud;
    if (w == NULL) return;
    if (!DCoIOWaiterClaim(w)) return;  // 输给 IO cb / timer
    if (w->loop != NULL)
    {
        if (w->reservation != NULL)
            w->reservation->Post(w->loop);
        else
            w->loop->Post(_DCoIOWaiterPostResume, w);  // 未使用 reservation 的旧调用方.
    }
}

// Yield 前 arm cancel listener. node 由 caller 保活 (栈上 alloc).
// 返 true=进 list (后续必须 Disarm), false=未挂 (token 为 NULL) 或已 cancelled
// (cb 同步触发, 不必 Disarm).
inline DBool DCoIOWaiterArmCancel(DCoIOWaiter* w, DCoroutine* co, DCancelListenerNode* node)
{
    if (w == NULL || co == NULL || node == NULL) return false;
    DCancelTokenState* token = DGetCoroutineCancelTokenState(co);
    if (token == NULL) return false;
    node->on_cancel = _DCoIOCancelListenerCb;
    node->ud = w;
    node->next = NULL;
    node->prev = NULL;
    return token->AddListener(node);
}

inline DVoid DCoIOWaiterDisarmCancel(DCoroutine* co, DCancelListenerNode* node, DBool was_added)
{
    if (!was_added) return;
    if (co == NULL || node == NULL) return;
    DCancelTokenState* token = DGetCoroutineCancelTokenState(co);
    if (token != NULL) token->RemoveListener(node);
}
