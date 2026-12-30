//
//  DAtomic.h
//
//  Created by BTCWit Contributors on 09/15/2021 for Dream.
//  Copyright 2021. All rights reserved.
//

#pragma once

#include "DTypes.h"

////////////////////////////////////////////////////////////////////////
// DAtomic — 跨平台原子操作, 不依赖 C++11 <atomic> / <stdatomic.h>.
//
// 实现路径 (按平台 ABI 直走):
//   - Windows: _Interlocked* / __iso_volatile_* intrinsic (来自 <intrin.h>)
//   - Linux/Mac/iOS/Android: GCC/Clang __atomic_* builtins (编译器 intrinsic,
//     不需要任何头文件)
//
// 类型定义: DAtomInt32 / DAtomInt64 / DAtomBool 都是 volatile 的 plain 整数,
// 原子性由操作函数 (而非类型) 提供. DAtomInt64 强制 8 字节对齐 (防 32 位结构体
// 4B 对齐导致 x86 cmpxchg8b 跨缓存行 split-lock 或 ARM32 ldrexd SIGBUS).
//
// 默认内存序为 SEQ_CST; 另提供显式 Acquire / Release / Relaxed 变体供热路径使用:
//   DAtomLoad32 / DAtomLoadAcquire32 / DAtomLoadRelaxed32
//   DAtomStore32 / DAtomStoreRelease32 / DAtomStoreRelaxed32
//   DAtomExchange32 / DAtomFetchAdd32 / DAtomFetchSub32 / DAtomCmpXchg32
//   (64-bit 与 Ptr 同构)

#if defined(BUILD_FOR_WINDOWS)

// 原子 intrinsic 走 <intrin.h> (编译器内建, 非 windows.h —— 不带 min/max 宏污染 / 平台 API);
// _Interlocked* / _ReadWriteBarrier / __dmb / __iso_volatile_* 都在此声明。
#include <intrin.h>

// Win 用 _Interlocked* — long 是 32-bit signed (Win 上 long 永远 32-bit).
typedef volatile long DAtomInt32;
typedef D_ALIGN(8) volatile long long DAtomInt64;
typedef volatile long DAtomBool;  // bool 在 Win 上对齐成 long 用 _Interlocked

inline void DAtomThreadFenceAcquire() noexcept
{
#if defined(_M_ARM64) || defined(_M_ARM64EC)
    __dmb(0x09);  // _ARM64_BARRIER_ISHLD
#elif defined(_M_ARM)
    __dmb(0x0B);  // _ARM_BARRIER_ISH
#else
    _ReadWriteBarrier();
#endif
}

inline void DAtomThreadFenceRelease() noexcept
{
#if defined(_M_ARM64) || defined(_M_ARM64EC) || defined(_M_ARM)
    __dmb(0x0B);  // _ARM(64)_BARRIER_ISH
#else
    _ReadWriteBarrier();
#endif
}

inline void DAtomThreadFenceSeqCst() noexcept
{
#if defined(_M_ARM64) || defined(_M_ARM64EC) || defined(_M_ARM)
    __dmb(0x0B);  // _ARM(64)_BARRIER_ISH
#else
    volatile long guard = 0;
    _InterlockedExchange(&guard, 0);
#endif
}

inline DInt32 DAtomLoadRelaxed32(const DAtomInt32* p) noexcept
{
#if defined(_M_ARM64) || defined(_M_ARM64EC) || defined(_M_ARM)
    return (DInt32)__iso_volatile_load32((const volatile __int32*)p);
#else
    return (DInt32)*p;
#endif
}

inline DInt32 DAtomLoadAcquire32(const DAtomInt32* p) noexcept
{
#if defined(_M_ARM64) || defined(_M_ARM64EC)
    DInt32 v = (DInt32)__iso_volatile_load32((const volatile __int32*)p);
    __dmb(0x09);  // _ARM64_BARRIER_ISHLD
    return v;
#elif defined(_M_ARM)
    DInt32 v = (DInt32)__iso_volatile_load32((const volatile __int32*)p);
    __dmb(0x0B);  // _ARM_BARRIER_ISH
    return v;
#else
    DInt32 v = (DInt32)*p;
    _ReadWriteBarrier();
    return v;
#endif
}

inline DInt32 DAtomLoad32(const DAtomInt32* p) noexcept
{
    // Windows ARM64 默认 /volatile:iso: 前置 dmb ish 防止前序 release store 被硬件重排到
    // 本次 SEQ_CST load 之后, 后置 dmb ishld 提供 acquire 语义; x86/x64 下所有 SEQ_CST
    // store 均走带 lock 的 _InterlockedExchange, 对齐读 + 编译器屏障即满足 SEQ_CST.
#if defined(_M_ARM64) || defined(_M_ARM64EC)
    __dmb(0x0B);  // _ARM64_BARRIER_ISH
    DInt32 v = (DInt32)__iso_volatile_load32((const volatile __int32*)p);
    __dmb(0x09);  // _ARM64_BARRIER_ISHLD
    return v;
#elif defined(_M_ARM)
    __dmb(0x0B);
    DInt32 v = (DInt32)__iso_volatile_load32((const volatile __int32*)p);
    __dmb(0x0B);
    return v;
#else
    DInt32 v = (DInt32)*p;
    _ReadWriteBarrier();
    return v;
#endif
}

inline void DAtomStoreRelaxed32(DAtomInt32* p, DInt32 v) noexcept
{
#if defined(_M_ARM64) || defined(_M_ARM64EC) || defined(_M_ARM)
    __iso_volatile_store32((volatile __int32*)p, (__int32)v);
#else
    *p = (long)v;
#endif
}

inline void DAtomStoreRelease32(DAtomInt32* p, DInt32 v) noexcept
{
#if defined(_M_ARM64) || defined(_M_ARM64EC) || defined(_M_ARM)
    __dmb(0x0B);  // _ARM(64)_BARRIER_ISH: 纯单向写屏障, 免去 RMW 独占缓存行抢占
    __iso_volatile_store32((volatile __int32*)p, (__int32)v);
#else
    _ReadWriteBarrier();
    *p = (long)v;
#endif
}

inline void DAtomStore32(DAtomInt32* p, DInt32 v) noexcept
{
    _InterlockedExchange((volatile long*)p, (long)v);
}

inline DInt32 DAtomFetchAdd32(DAtomInt32* p, DInt32 v) noexcept
{
    return (DInt32)_InterlockedExchangeAdd((volatile long*)p, (long)v);
}

inline DInt32 DAtomFetchSub32(DAtomInt32* p, DInt32 v) noexcept
{
    // 无符号取反避免 v == D_INT_MIN 时有符号整数溢出 UB
    return (DInt32)_InterlockedExchangeAdd((volatile long*)p, (long)(DInt32)(0u - (DUInt32)v));
}

inline DInt32 DAtomExchange32(DAtomInt32* p, DInt32 v) noexcept
{
    return (DInt32)_InterlockedExchange((volatile long*)p, (long)v);
}

inline DBool DAtomCmpXchg32(DAtomInt32* p, DInt32* expected, DInt32 desired) noexcept
{
    long cur = _InterlockedCompareExchange((volatile long*)p, (long)desired, (long)*expected);
    if (cur == (long)*expected) return true;
    *expected = (DInt32)cur;
    return false;
}

inline DInt64 DAtomLoadRelaxed64(const DAtomInt64* p) noexcept
{
#if defined(_M_ARM64) || defined(_M_ARM64EC)
    return (DInt64)__iso_volatile_load64((const volatile __int64*)p);
#elif defined(_M_X64)
    return (DInt64)*p;
#else
    return (DInt64)_InterlockedCompareExchange64((volatile long long*)p, 0, 0);
#endif
}

inline DInt64 DAtomLoadAcquire64(const DAtomInt64* p) noexcept
{
#if defined(_M_ARM64) || defined(_M_ARM64EC)
    DInt64 v = (DInt64)__iso_volatile_load64((const volatile __int64*)p);
    __dmb(0x09);  // _ARM64_BARRIER_ISHLD
    return v;
#elif defined(_M_X64)
    DInt64 v = (DInt64)*p;
    _ReadWriteBarrier();
    return v;
#else
    return (DInt64)_InterlockedCompareExchange64((volatile long long*)p, 0, 0);
#endif
}

inline DInt64 DAtomLoad64(const DAtomInt64* p) noexcept
{
#if defined(_M_ARM64) || defined(_M_ARM64EC)
    __dmb(0x0B);  // _ARM64_BARRIER_ISH
    DInt64 v = (DInt64)__iso_volatile_load64((const volatile __int64*)p);
    __dmb(0x09);  // _ARM64_BARRIER_ISHLD
    return v;
#elif defined(_M_X64)
    DInt64 v = (DInt64)*p;
    _ReadWriteBarrier();
    return v;
#else
    return (DInt64)_InterlockedCompareExchange64((volatile long long*)p, 0, 0);
#endif
}

// 64-bit RMW: x64/ARM64 有原生 64bit intrinsic; x86 用 _InterlockedCompareExchange64 (cmpxchg8b) 做 CAS 循环。
inline DInt64 DAtomExchange64(DAtomInt64* p, DInt64 v) noexcept
{
#if defined(_M_X64) || defined(_M_ARM64) || defined(_M_ARM64EC)
    return (DInt64)_InterlockedExchange64((volatile long long*)p, (long long)v);
#else
    long long old = (long long)DAtomLoadRelaxed64(p), prev;
    while ((prev = _InterlockedCompareExchange64((volatile long long*)p, (long long)v, old)) != old)
        old = prev;
    return (DInt64)old;
#endif
}

inline void DAtomStoreRelaxed64(DAtomInt64* p, DInt64 v) noexcept
{
#if defined(_M_ARM64) || defined(_M_ARM64EC)
    __iso_volatile_store64((volatile __int64*)p, (__int64)v);
#elif defined(_M_X64)
    *p = (long long)v;
#else
    (void)DAtomExchange64(p, v);
#endif
}

inline void DAtomStoreRelease64(DAtomInt64* p, DInt64 v) noexcept
{
#if defined(_M_ARM64) || defined(_M_ARM64EC)
    __dmb(0x0B);  // _ARM64_BARRIER_ISH
    __iso_volatile_store64((volatile __int64*)p, (__int64)v);
#elif defined(_M_X64)
    _ReadWriteBarrier();
    *p = (long long)v;
#else
    (void)DAtomExchange64(p, v);  // x86-32: 64bit 无原生原子单写, 保底 cmpxchg8b 全屏障
#endif
}

inline void DAtomStore64(DAtomInt64* p, DInt64 v) noexcept
{
#if defined(_M_X64) || defined(_M_ARM64) || defined(_M_ARM64EC)
    _InterlockedExchange64((volatile long long*)p, (long long)v);
#else
    (void)DAtomExchange64(p, v);
#endif
}

inline DInt64 DAtomFetchAdd64(DAtomInt64* p, DInt64 v) noexcept
{
#if defined(_M_X64) || defined(_M_ARM64) || defined(_M_ARM64EC)
    return (DInt64)_InterlockedExchangeAdd64((volatile long long*)p, (long long)v);
#else
    long long old = (long long)DAtomLoadRelaxed64(p), prev;
    while ((prev = _InterlockedCompareExchange64((volatile long long*)p, (long long)((DUInt64)old + (DUInt64)v),
                                                 old)) != old)
    {
        old = prev;
    }
    return (DInt64)old;
#endif
}

inline DInt64 DAtomFetchSub64(DAtomInt64* p, DInt64 v) noexcept
{
    // 无符号取反避免 v == D_INT64_MIN 时有符号整数溢出 UB
    return DAtomFetchAdd64(p, (DInt64)(0ULL - (DUInt64)v));
}

inline DBool DAtomCmpXchg64(DAtomInt64* p, DInt64* expected, DInt64 desired) noexcept
{
    long long cur = _InterlockedCompareExchange64((volatile long long*)p, (long long)desired, (long long)*expected);
    if (cur == (long long)*expected) return true;
    *expected = (DInt64)cur;
    return false;
}

inline DBool DAtomLoadBool(const DAtomBool* p) noexcept
{
    return DAtomLoad32((const DAtomInt32*)p) != 0;
}
inline void DAtomStoreBool(DAtomBool* p, DBool v) noexcept
{
    DAtomStore32((DAtomInt32*)p, v ? 1 : 0);
}
inline DBool DAtomExchangeBool(DAtomBool* p, DBool v) noexcept
{
    return DAtomExchange32((DAtomInt32*)p, v ? 1 : 0) != 0;
}

#else

// Linux / Mac / iOS / Android 用 GCC/Clang __atomic_* builtins.
typedef volatile DInt32 DAtomInt32;
typedef D_ALIGN(8) volatile DInt64 DAtomInt64;
typedef volatile DInt32 DAtomBool;  // bool 用 int32 backing, atomic 行为更稳

#if defined(__SANITIZE_THREAD__)
#define D_ATOMIC_TSAN_ACTIVE 1
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define D_ATOMIC_TSAN_ACTIVE 1
#endif
#endif

#ifdef D_ATOMIC_TSAN_ACTIVE
// GCC -fsanitize=thread 对独立 __atomic_thread_fence 报 -Werror=tsan（TSan 按变量地址维护向量时钟）。
// TSan 构建下通过全局共享锚点上的原子 RMW 建立真实 happens-before 边；生产构建保持零开销原生 fence。
inline DAtomInt32* _DAtomTsanFenceAnchor() noexcept
{
    static DAtomInt32 s_anchor = 0;
    return &s_anchor;
}
inline void DAtomThreadFenceAcquire() noexcept
{
    (void)__atomic_fetch_add(_DAtomTsanFenceAnchor(), 0, __ATOMIC_ACQUIRE);
}
inline void DAtomThreadFenceRelease() noexcept
{
    (void)__atomic_fetch_add(_DAtomTsanFenceAnchor(), 0, __ATOMIC_RELEASE);
}
inline void DAtomThreadFenceSeqCst() noexcept
{
    (void)__atomic_fetch_add(_DAtomTsanFenceAnchor(), 0, __ATOMIC_SEQ_CST);
}
#else
inline void DAtomThreadFenceAcquire() noexcept
{
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
}
inline void DAtomThreadFenceRelease() noexcept
{
    __atomic_thread_fence(__ATOMIC_RELEASE);
}
inline void DAtomThreadFenceSeqCst() noexcept
{
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
}
#endif

#undef D_ATOMIC_TSAN_ACTIVE

inline DInt32 DAtomLoadRelaxed32(const DAtomInt32* p) noexcept
{
    return __atomic_load_n(p, __ATOMIC_RELAXED);
}
inline DInt32 DAtomLoadAcquire32(const DAtomInt32* p) noexcept
{
    return __atomic_load_n(p, __ATOMIC_ACQUIRE);
}
inline DInt32 DAtomLoad32(const DAtomInt32* p) noexcept
{
    return __atomic_load_n(p, __ATOMIC_SEQ_CST);
}
inline void DAtomStoreRelaxed32(DAtomInt32* p, DInt32 v) noexcept
{
    __atomic_store_n(p, v, __ATOMIC_RELAXED);
}
inline void DAtomStoreRelease32(DAtomInt32* p, DInt32 v) noexcept
{
    __atomic_store_n(p, v, __ATOMIC_RELEASE);
}
inline void DAtomStore32(DAtomInt32* p, DInt32 v) noexcept
{
    __atomic_store_n(p, v, __ATOMIC_SEQ_CST);
}
inline DInt32 DAtomFetchAdd32(DAtomInt32* p, DInt32 v) noexcept
{
    return __atomic_fetch_add(p, v, __ATOMIC_SEQ_CST);
}
inline DInt32 DAtomFetchSub32(DAtomInt32* p, DInt32 v) noexcept
{
    return __atomic_fetch_sub(p, v, __ATOMIC_SEQ_CST);
}
inline DInt32 DAtomExchange32(DAtomInt32* p, DInt32 v) noexcept
{
    return __atomic_exchange_n(p, v, __ATOMIC_SEQ_CST);
}
inline DBool DAtomCmpXchg32(DAtomInt32* p, DInt32* expected, DInt32 desired) noexcept
{
    return __atomic_compare_exchange_n(p, expected, desired, false /*weak*/, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
}

inline DInt64 DAtomLoadRelaxed64(const DAtomInt64* p) noexcept
{
    return __atomic_load_n(p, __ATOMIC_RELAXED);
}
inline DInt64 DAtomLoadAcquire64(const DAtomInt64* p) noexcept
{
    return __atomic_load_n(p, __ATOMIC_ACQUIRE);
}
inline DInt64 DAtomLoad64(const DAtomInt64* p) noexcept
{
    return __atomic_load_n(p, __ATOMIC_SEQ_CST);
}
inline void DAtomStoreRelaxed64(DAtomInt64* p, DInt64 v) noexcept
{
    __atomic_store_n(p, v, __ATOMIC_RELAXED);
}
inline void DAtomStoreRelease64(DAtomInt64* p, DInt64 v) noexcept
{
    __atomic_store_n(p, v, __ATOMIC_RELEASE);
}
inline void DAtomStore64(DAtomInt64* p, DInt64 v) noexcept
{
    __atomic_store_n(p, v, __ATOMIC_SEQ_CST);
}
inline DInt64 DAtomFetchAdd64(DAtomInt64* p, DInt64 v) noexcept
{
    return __atomic_fetch_add(p, v, __ATOMIC_SEQ_CST);
}
inline DInt64 DAtomFetchSub64(DAtomInt64* p, DInt64 v) noexcept
{
    return __atomic_fetch_sub(p, v, __ATOMIC_SEQ_CST);
}
inline DInt64 DAtomExchange64(DAtomInt64* p, DInt64 v) noexcept
{
    return __atomic_exchange_n(p, v, __ATOMIC_SEQ_CST);
}
inline DBool DAtomCmpXchg64(DAtomInt64* p, DInt64* expected, DInt64 desired) noexcept
{
    return __atomic_compare_exchange_n(p, expected, desired, false /*weak*/, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
}

inline DBool DAtomLoadBool(const DAtomBool* p) noexcept
{
    return DAtomLoad32((const DAtomInt32*)p) != 0;
}
inline void DAtomStoreBool(DAtomBool* p, DBool v) noexcept
{
    DAtomStore32((DAtomInt32*)p, v ? 1 : 0);
}
inline DBool DAtomExchangeBool(DAtomBool* p, DBool v) noexcept
{
    return DAtomExchange32((DAtomInt32*)p, v ? 1 : 0) != 0;
}

#endif

// 兼容旧 macro (Inc/Dec/Add/Get/Set 32) — 内部走 FetchAdd/Store/Load.
#define DAtomInc32(addr) DAtomFetchAdd32(addr, 1)
#define DAtomDec32(addr) DAtomFetchSub32(addr, 1)
#define DAtomAdd32(addr, v) DAtomFetchAdd32(addr, v)
#define DAtomGet32(v) DAtomLoad32((const DAtomInt32*)&(v))
#define DAtomSet32(addr, v) DAtomStore32(addr, v)

inline DBool DAtomCAS32(DAtomInt32* p, DInt32 expected, DInt32 desired) noexcept
{
    return DAtomCmpXchg32(p, &expected, desired);
}
inline DBool DAtomCAS64(DAtomInt64* p, DInt64 expected, DInt64 desired) noexcept
{
    return DAtomCmpXchg64(p, &expected, desired);
}

#define DAtomInc64(addr) DAtomFetchAdd64(addr, 1)
#define DAtomDec64(addr) DAtomFetchSub64(addr, 1)
#define DAtomAdd64(addr, v) DAtomFetchAdd64(addr, v)
#define DAtomGet64(v) DAtomLoad64((const DAtomInt64*)&(v))
#define DAtomSet64(addr, v) DAtomStore64(addr, v)

// 指针宽原子操作 (DAtomPtr, 零初值用 `= 0` 初始化).
#if defined(TARGET_64BIT)
typedef DAtomInt64 DAtomPtr;
inline DVoid* DAtomLoadPtr(const DAtomPtr* p) noexcept
{
    return (DVoid*)(DUIntPtr)DAtomLoad64(p);
}
inline DVoid* DAtomLoadAcquirePtr(const DAtomPtr* p) noexcept
{
    return (DVoid*)(DUIntPtr)DAtomLoadAcquire64(p);
}
inline DVoid* DAtomLoadRelaxedPtr(const DAtomPtr* p) noexcept
{
    return (DVoid*)(DUIntPtr)DAtomLoadRelaxed64(p);
}
inline DVoid DAtomStorePtr(DAtomPtr* p, DVoid* v) noexcept
{
    DAtomStore64(p, (DInt64)(DUIntPtr)v);
}
inline DVoid DAtomStoreReleasePtr(DAtomPtr* p, DVoid* v) noexcept
{
    DAtomStoreRelease64(p, (DInt64)(DUIntPtr)v);
}
inline DVoid DAtomStoreRelaxedPtr(DAtomPtr* p, DVoid* v) noexcept
{
    DAtomStoreRelaxed64(p, (DInt64)(DUIntPtr)v);
}
inline DVoid* DAtomExchangePtr(DAtomPtr* p, DVoid* v) noexcept
{
    return (DVoid*)(DUIntPtr)DAtomExchange64(p, (DInt64)(DUIntPtr)v);
}
inline DBool DAtomCmpXchgPtr(DAtomPtr* p, DVoid** expected, DVoid* desired) noexcept
{
    DInt64 exp = (DInt64)(DUIntPtr)(*expected);
    DBool ok = DAtomCmpXchg64(p, &exp, (DInt64)(DUIntPtr)desired);
    if (!ok) *expected = (DVoid*)(DUIntPtr)exp;
    return ok;
}
#else
typedef DAtomInt32 DAtomPtr;
inline DVoid* DAtomLoadPtr(const DAtomPtr* p) noexcept
{
    return (DVoid*)(DUIntPtr)DAtomLoad32(p);
}
inline DVoid* DAtomLoadAcquirePtr(const DAtomPtr* p) noexcept
{
    return (DVoid*)(DUIntPtr)DAtomLoadAcquire32(p);
}
inline DVoid* DAtomLoadRelaxedPtr(const DAtomPtr* p) noexcept
{
    return (DVoid*)(DUIntPtr)DAtomLoadRelaxed32(p);
}
inline DVoid DAtomStorePtr(DAtomPtr* p, DVoid* v) noexcept
{
    DAtomStore32(p, (DInt32)(DUIntPtr)v);
}
inline DVoid DAtomStoreReleasePtr(DAtomPtr* p, DVoid* v) noexcept
{
    DAtomStoreRelease32(p, (DInt32)(DUIntPtr)v);
}
inline DVoid DAtomStoreRelaxedPtr(DAtomPtr* p, DVoid* v) noexcept
{
    DAtomStoreRelaxed32(p, (DInt32)(DUIntPtr)v);
}
inline DVoid* DAtomExchangePtr(DAtomPtr* p, DVoid* v) noexcept
{
    return (DVoid*)(DUIntPtr)DAtomExchange32(p, (DInt32)(DUIntPtr)v);
}
inline DBool DAtomCmpXchgPtr(DAtomPtr* p, DVoid** expected, DVoid* desired) noexcept
{
    DInt32 exp = (DInt32)(DUIntPtr)(*expected);
    DBool ok = DAtomCmpXchg32(p, &exp, (DInt32)(DUIntPtr)desired);
    if (!ok) *expected = (DVoid*)(DUIntPtr)exp;
    return ok;
}
#endif


//////////////////////////////////////////////////////////////////////////
// DSpinLock — 轻量 TTAS 自旋锁, 用 DAtomInt32 + CmpXchg 实现.

inline void DAtomSpinPause() noexcept
{
#if defined(BUILD_FOR_WINDOWS)
#if defined(_M_ARM64) || defined(_M_ARM64EC) || defined(_M_ARM)
    __yield();  // <intrin.h> intrinsic (≡ winnt.h YieldProcessor on ARM)
#else
    _mm_pause();  // <intrin.h> intrinsic (≡ winnt.h YieldProcessor on x86/x64)
#endif
#elif defined(__i386__) || defined(__x86_64__)
    __builtin_ia32_pause();
#elif defined(__aarch64__) || defined(__arm__)
    __asm__ __volatile__("yield");
#endif
}

class DAPI DSpinLock final
{
public:
    DSpinLock() noexcept : m_lock(0) {}

    // 非阻塞尝试加锁: 先做 relaxed 共享读避免无谓抢占独占缓存行, 空闲时再发 CAS.
    DBool TryLock() noexcept
    {
        if (DAtomLoadRelaxed32(&m_lock) != 0) return false;
        DInt32 expected = 0;
        return DAtomCmpXchg32(&m_lock, &expected, 1);
    }

    // 加锁 — test-and-test-and-set: 内层用 relaxed 只读自旋 + pause/yield (避免 ARM64 上
    // 每轮发射 ldar 屏障), 看到空闲再由外层 CAS 提供 acquire/seq_cst 同步.
    DVoid Lock() noexcept
    {
        for (;;)
        {
            DInt32 expected = 0;
            if (DAtomCmpXchg32(&m_lock, &expected, 1)) return;
            while (DAtomLoadRelaxed32(&m_lock) != 0)
            {
                DAtomSpinPause();
            }
        }
    }

    // 解锁 — release 存储即可, 临界区内的写对下一个 Lock 的 CAS 可见.
    DVoid Unlock() noexcept
    {
        DAtomStoreRelease32(&m_lock, 0);
    }

private:
    DAtomInt32 m_lock;
    D_DISALLOW_COPY_AND_ASSIGN(DSpinLock)
};

class DAPI DSpinLockGuard final
{
public:
    explicit DSpinLockGuard(DSpinLock& lock) noexcept : m_lock(lock)
    {
        m_lock.Lock();
    }
    ~DSpinLockGuard() noexcept
    {
        m_lock.Unlock();
    }

private:
    DSpinLock& m_lock;
    D_DISALLOW_COPY_AND_ASSIGN(DSpinLockGuard)
};
