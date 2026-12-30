//
//  DCancelToken.h — 结构化取消令牌 (Phase 190).
//
//  跨协程 / 跨 loop / 跨线程的可取消信号. 父子链: 父 cancel → 子也算
//  cancelled. 一个 token 可被多个协程引用 (shared, refcounted).
//
//  典型用法:
//    1) 请求级 timeout:
//       DCancelToken req_token;
//       loop.AddTimer(2000, [](DVoid* ud){ ((DCancelToken*)ud)->Cancel(); },
//                     &req_token);
//       sched.Spawn(worker_fn, /* worker 用 token */);
//
//    2) WebSocket 连接关闭 → 关掉所有派生协程:
//       DCoroutineScope scope(&sched);
//       scope.Spawn(heartbeat); scope.Spawn(read_loop); ...
//       // 析构时 scope.Cancel() + JoinAll, 所有 child 协程下一 yield 点 return.
//
//    3) 父子链:
//       DCancelToken root;
//       DCancelToken child = root.CreateChild();
//       root.Cancel();   // child.IsCancelled() 也 true (查链)
//
//  实装:
//    - 共享 state (refcount) — copy 仅 +ref, 没深拷
//    - state 含 cancelled flag (atomic) + 可选 parent state ptr (chain)
//    - IsCancelled 走链: 自己 OR 任一祖先 cancelled → true
//    - DCoroutine::AttachCancelToken(t) — token 状态指给协程, 协程内部
//      IsCancelled 同时 check 本地 m_cancelled + token chain.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DAtomic.h"
#include "Base/DAPI.h"
#include "Base/DMemAlloc.h"
#include "Base/DThread.h"      // DMutexLock for listener list
#include "Async/DCoroutine.h"  // Phase 198: DCancelGuard 需要 DCoroutine::Current
#include "Base/DNew.h"


// ----------------------------------------------------------------------------
// Phase 191: cancel listener — Cancel() 触发时同步调用的回调. 链式 list.
// 节点 caller 提供 (一般栈上 alloc), Add/Remove pair 在 yield 前后.
// ----------------------------------------------------------------------------
struct DCancelListenerNode
{
    DVoid (*on_cancel)(DVoid* ud);
    DVoid* ud;
    DCancelListenerNode* next;
    DCancelListenerNode* prev;
};


// ----------------------------------------------------------------------------
// DCancelTokenState — 内部 shared state. 不暴露给业务.
// ----------------------------------------------------------------------------
class DCancelTokenState
{
public:
    DCancelTokenState()
        : m_refs(1),
          m_cancelled(0),
          m_parent(NULL),
          m_listenerHead(NULL),
          m_fireHead(NULL),
          m_firing(NULL),
          m_firingTid(0),
          m_fireDone(m_listenerMutex),
          m_parentLinked(false)
    {
        m_parentLink.on_cancel = NULL;
        m_parentLink.ud = NULL;
        m_parentLink.next = NULL;
        m_parentLink.prev = NULL;
    }

    DVoid Ref()
    {
        DAtomFetchAdd32(&m_refs, 1);
    }
    DBool TryRef()
    {
        DInt32 cur = DAtomLoad32(&m_refs);
        while (cur > 0)
        {
            if (DAtomCmpXchg32(&m_refs, &cur, cur + 1)) return true;
        }
        return false;
    }
    DVoid Unref()
    {
        if (DAtomFetchSub32(&m_refs, 1) == 1)
        {
            if (m_parent != NULL)
            {
                // 台账 §8.6 (父子传播): 先从父令牌上摘掉自己的监听 —— 父若正在别的线程上触发它, RemoveListener
                // 等回调跑完才返回, 之后才能 delete this。
                if (m_parentLinked) m_parent->RemoveListener(&m_parentLink);
                m_parent->Unref();
            }
            m_listenerMutex.Lock();
            while (m_firingTid != 0 && m_firingTid != DThread::GetCurThreadID())
                m_fireDone.Wait(100);
            m_listenerMutex.Unlock();
            delete this;
        }
    }

    // 走链 check.
    DBool IsCancelled() const
    {
        if (DAtomLoad32((DAtomInt32*)&m_cancelled) != 0) return true;
        if (m_parent != NULL) return m_parent->IsCancelled();
        return false;
    }

    // 台账 §8.6 (父子传播): 子令牌挂在父令牌上的监听 —— 父 Cancel 时把子也 Cancel, 子令牌上的监听 (挂在它上面等
    // IO / Sleep 的协程) 随之触发。以前只有 IsCancelled 查链看得见父的取消, 挂在子令牌上的等待要等到自己超时。
    static DVoid _OnParentCancel(DVoid* ud)
    {
        ((DCancelTokenState*)ud)->Cancel();
    }

    // Phase 191: 触发取消 — 同时 fire 所有 listener. 安全: 在 unlock 后调
    // listener cb, 防止 cb 内回调 token API 死锁.
    // 台账 §8.6: 以前把整条链摘下来就撒手, 锁外逐个读节点、调回调 —— 等待方若同时被别的路 (完成 / 超时) 唤醒,
    // 它的 RemoveListener 看节点已不在链上就返回、离开栈帧, 这里却还拿着那个节点 (和它的 ud) 在用。现在待触发的
    // 节点留在锁管得到的 m_fireHead 链上, 每次只摘一个出来触发, 并在 m_firing 标着: RemoveListener 碰到还没轮到的
    // 就直接摘走 (不再触发), 碰到正在触发的就等回调跑完。
    DVoid Cancel()
    {
        m_listenerMutex.Lock();
        if (DAtomLoad32(&m_cancelled) != 0)
        {
            m_listenerMutex.Unlock();
            return;
        }
        DAtomStore32(&m_cancelled, 1);
        m_fireHead = m_listenerHead;
        m_listenerHead = NULL;
        m_firingTid = DThread::GetCurThreadID();
        while (m_fireHead != NULL)
        {
            DCancelListenerNode* n = m_fireHead;
            m_fireHead = n->next;
            if (m_fireHead != NULL) m_fireHead->prev = NULL;
            // 清 prev/next 防 listener cb 内 (不正确地) 误用.
            n->prev = NULL;
            n->next = NULL;
            DVoid (*cb)(DVoid*) = n->on_cancel;
            DVoid* ud = n->ud;
            m_firing = n;
            // 在锁外 fire listener — listener cb 内常 Post 到 loop, 涉及别的
            // 锁, 不能持本 mutex.
            m_listenerMutex.Unlock();
            if (cb != NULL) cb(ud);
            m_listenerMutex.Lock();
            m_firing = NULL;
            m_fireDone.NotifyAll();
        }
        m_firingTid = 0;
        m_fireDone.NotifyAll();
        m_listenerMutex.Unlock();
    }

    // Phase 191: 加 listener. 已 cancelled → 立即同步 fire cb, 不进 list.
    // 返 true = 进 list (后续 Remove 必要), false = 已 fire (Remove no-op).
    DBool AddListener(DCancelListenerNode* node)
    {
        if (node == NULL) return false;
        node->next = NULL;
        node->prev = NULL;
        m_listenerMutex.Lock();
        if (DAtomLoad32(&m_cancelled) != 0)
        {
            m_listenerMutex.Unlock();
            // 已 cancel — 立即 fire.
            if (node->on_cancel != NULL) node->on_cancel(node->ud);
            return false;
        }
        node->next = m_listenerHead;
        if (m_listenerHead != NULL) m_listenerHead->prev = node;
        m_listenerHead = node;
        m_listenerMutex.Unlock();
        return true;
    }

    // Phase 191: 摘 listener. 节点曾被 AddListener 加进 → 摘; 已经 fire
    // (Cancel 抢走) 或没加 → no-op. 调用方需保证不 double-Remove.
    // 台账 §8.6: 返回之后节点和 ud 都不会再被碰 —— 还在待触发链上 (Cancel 正在触发别的节点) 的直接摘走、不再触发;
    // 别的线程正在跑它的回调, 就等回调跑完。回调里摘自己 (同一线程) 不等, 否则是自己等自己。
    DVoid RemoveListener(DCancelListenerNode* node)
    {
        if (node == NULL) return;
        m_listenerMutex.Lock();
        // unlink: 通过 prev/next. 已经触发过 (或正在触发) 的 prev/next 都是 NULL、也不是哪条链的头, 安全 no-op.
        if (node->prev != NULL)
            node->prev->next = node->next;
        else if (m_listenerHead == node)
            m_listenerHead = node->next;
        else if (m_fireHead == node)
            m_fireHead = node->next;
        if (node->next != NULL) node->next->prev = node->prev;
        node->prev = NULL;
        node->next = NULL;
        while (m_firing == node && m_firingTid != DThread::GetCurThreadID())
            m_fireDone.Wait(100);
        m_listenerMutex.Unlock();
    }

    DAtomInt32 m_refs;
    DAtomInt32 m_cancelled;
    DCancelTokenState* m_parent;          // 非 NULL = 链到祖先. 持 +1 ref.
    DCancelListenerNode* m_listenerHead;  // Phase 191
    DMutexLock m_listenerMutex;           // Phase 191
    // 台账 §8.6: Cancel 正在逐个触发的节点 —— 都受 m_listenerMutex 保护。
    DCancelListenerNode* m_fireHead;  // 还没轮到的 (RemoveListener 可以直接摘走)
    DCancelListenerNode* m_firing;    // 回调正在跑的那个 (RemoveListener 要等它)
    DUInt32 m_firingTid;              // 跑回调的线程 (回调里摘自己不等)
    DCondVar m_fireDone;              // 每跑完一个回调 NotifyAll
    // 台账 §8.6 (父子传播): 本令牌挂在父令牌上的监听 (有 m_parent 时); 挂上了 (建的时候父还没取消) 才要在析构时摘。
    DCancelListenerNode m_parentLink;
    DBool m_parentLinked;

private:
    DCancelTokenState(const DCancelTokenState&);
    DCancelTokenState& operator=(const DCancelTokenState&);
};


// ----------------------------------------------------------------------------
// DCancelToken — 用户面 handle, RAII + shared.
// ----------------------------------------------------------------------------
class DAPI DCancelToken
{
public:
    DCancelToken()
    {
        m_state = ::new (DNewNothrow) DCancelTokenState();
    }

    DCancelToken(const DCancelToken& o)
    {
        m_state = o.m_state;
        if (m_state != NULL) m_state->Ref();
    }

    DCancelToken& operator=(const DCancelToken& o)
    {
        if (this != &o)
        {
            if (m_state != NULL) m_state->Unref();
            m_state = o.m_state;
            if (m_state != NULL) m_state->Ref();
        }
        return *this;
    }

    DCancelToken(DCancelToken&& o) noexcept : m_state(o.m_state)
    {
        o.m_state = NULL;
    }

    DCancelToken& operator=(DCancelToken&& o) noexcept
    {
        if (this != &o)
        {
            if (m_state != NULL) m_state->Unref();
            m_state = o.m_state;
            o.m_state = NULL;
        }
        return *this;
    }

    DVoid Swap(DCancelToken& o) noexcept
    {
        DCancelTokenState* tmp = m_state;
        m_state = o.m_state;
        o.m_state = tmp;
    }

    ~DCancelToken()
    {
        if (m_state != NULL) m_state->Unref();
    }

    DBool IsCancelled() const
    {
        if (m_state == NULL) return false;
        return m_state->IsCancelled();
    }

    DVoid Cancel()
    {
        if (m_state != NULL)
        {
            DCancelTokenState* st = m_state;
            st->Ref();
            st->Cancel();
            st->Unref();
        }
    }

    // 创建子 token, 链到当前. 子 cancel 不影响父; 父 cancel 影响子 —— 不只 IsCancelled 查链看得见, 子令牌上的监听也会
    // 触发 (挂在子令牌上等 IO / Sleep 的协程会被叫醒; 台账 §8.6)。父已取消时建的子令牌生来就是已取消。
    // 注意: 父取消时, 子令牌上的监听回调跑在取消父令牌的那条线程上; 回调里别放掉子令牌的最后一份引用。
    DCancelToken CreateChild() const
    {
        DCancelToken child;
        // 复用 child 已创建的状态; 分配失败时不持有父引用或发布监听.
        DCancelTokenState* new_state = child.m_state;
        if (new_state == NULL) return child;
        if (m_state != NULL)
        {
            m_state->Ref();
            new_state->m_parent = m_state;
            // 在父令牌上挂一个监听: 父 Cancel → 子 Cancel。父已取消时 AddListener 当场触发 (子随即也是已取消), 不挂表。
            new_state->m_parentLink.on_cancel = &DCancelTokenState::_OnParentCancel;
            new_state->m_parentLink.ud = new_state;
            new_state->m_parentLinked = m_state->AddListener(&new_state->m_parentLink);
        }
        return child;
    }

    // 给 DCoroutine::AttachCancelToken 用 — 拿到 state ptr (不 +ref, 调用方
    // 自己保活).
    DCancelTokenState* _GetState() const
    {
        return m_state;
    }

    // 给 DCoroutine 内联 check 调 — static 形式, 接受 opaque ptr.
    static DBool _CheckStatic(DVoid* opaque)
    {
        if (opaque == NULL) return false;
        return ((DCancelTokenState*)opaque)->IsCancelled();
    }
    static DVoid _ReleaseStatic(DVoid* opaque)
    {
        if (opaque != NULL) ((DCancelTokenState*)opaque)->Unref();
    }

    // Phase 191: 加 / 摘 listener. 高级用法 — 一般业务调 IsCancelled() 即可,
    // listener 给 wait primitive (Sleep / CoWait / CoRecv) 内部用做立即唤醒.
    //   AddListener: 返 true=已挂表, 调用方拥有 node 生命周期, 必须配对 Remove.
    //                返 false=已 cancelled, on_cancel cb 已 sync 触发, 不必 Remove.
    //   RemoveListener: 摘掉, 已 fire 过则 no-op; 别的线程正在触发它时, 等回调跑完才返回 (台账 §8.6).
    DBool AddListener(DCancelListenerNode* node)
    {
        if (m_state == NULL) return false;
        return m_state->AddListener(node);
    }
    DVoid RemoveListener(DCancelListenerNode* node)
    {
        if (m_state == NULL) return;
        m_state->RemoveListener(node);
    }

private:
    DCancelTokenState* m_state;
};


// 安全提取当前协程上挂载的 DCancelTokenState*.
// AttachCancelStateRaw 允许调用方挂任意自定义 (opaque, check_fn), 因此各等待原语
// 绝不可直接把 _GetCancelOpaque() 强转成 DCancelTokenState* (会造成类型混淆与内存破坏);
// 同时当父协程正处于取消屏蔽期 (DCoroutineScope 收尾 join) 时也返回 NULL, 不挂取消抢占监听.
inline DCancelTokenState* DGetCoroutineCancelTokenState(DCoroutine* co)
{
    if (co == NULL || co->_IsCancelSuppressed() || co->_GetCancelCheckFn() != &DCancelToken::_CheckStatic)
    {
        return NULL;
    }
    return (DCancelTokenState*)co->_GetCancelOpaque();
}


// ----------------------------------------------------------------------------
// Phase 198: DCancelGuard — RAII 把 token attach 到当前协程, 析构还原.
//
// 典型用法 — 包一段 Co* IO, 让段内全部 Co* 都响应该 token:
//   DCancelToken token;
//   // ... 把 token 给 timer / 跨线程 canceller 等 ...
//   {
//     DCancelGuard guard(token);   // 当前协程 attach token
//     http.CoGet(url, resp, 5000); // CoConnect/CoRead 内部都看 token.Cancel
//     ssl.CoRecv(...);
//   }   // ← 析构: 还原之前的挂载状态
//
// 不在协程内构造 = no-op (调用方应当只在协程内用).
// ----------------------------------------------------------------------------
class DAPI DCancelGuard
{
public:
    explicit DCancelGuard(const DCancelToken& token)
        : m_held_token(token), m_co(NULL), m_prev_opaque(NULL), m_prev_check_fn(NULL), m_prev_release_fn(NULL)
    {
        m_co = DCoroutine::Current();
        if (m_co == NULL) return;
        m_prev_opaque = m_co->_GetCancelOpaque();
        m_prev_check_fn = m_co->_GetCancelCheckFn();
        m_prev_release_fn = m_co->_GetCancelReleaseFn();
        if (m_prev_check_fn == &DCancelToken::_CheckStatic && m_prev_opaque != NULL)
        {
            ((DCancelTokenState*)m_prev_opaque)->Ref();
            m_prev_release_fn = &DCancelToken::_ReleaseStatic;
        }
        DCancelTokenState* curSt = m_held_token._GetState();
        if (curSt != NULL)
        {
            curSt->Ref();
            m_co->AttachCancelStateRaw(curSt, &DCancelToken::_CheckStatic, &DCancelToken::_ReleaseStatic);
        }
        else
        {
            m_co->AttachCancelStateRaw(NULL, &DCancelToken::_CheckStatic, NULL);
        }
    }

    ~DCancelGuard()
    {
        if (m_co != NULL)
        {
            // Transfer ownership of m_prev_opaque (with its Ref if DCancelTokenState*) directly back to m_co.
            m_co->AttachCancelStateRaw(m_prev_opaque, m_prev_check_fn, m_prev_release_fn);
        }
        else if (m_prev_opaque != NULL && m_prev_release_fn != NULL)
        {
            m_prev_release_fn(m_prev_opaque);
        }
    }

private:
    DCancelGuard(const DCancelGuard&);
    DCancelGuard& operator=(const DCancelGuard&);

    DCancelToken m_held_token;
    DCoroutine* m_co;
    DVoid* m_prev_opaque;
    DCoroutine::CancelCheckFn m_prev_check_fn;
    DCoroutine::CancelReleaseFn m_prev_release_fn;
};
