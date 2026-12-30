//
//  DAPI_Co.cpp
//
//  DBaseAPI::Co*: 协程原语 (ucontext / Fiber), DCoroutine 的底座.
//  (2026-09 从 DAPI.cpp 拆出; 前导头必须第一个 include.)
//
#include "Base/DAPI_Prologue.h"

////////////////////////////////////////////////////////////////////////////////
//
// Coroutine 原语 — Phase 3 把 DCoroutine.cpp 的 ucontext / Fiber 平台头吃进
// DAPI. DCoroutine 走这套 opaque ctx, 自己不再 include <ucontext.h> / Fiber.
//
////////////////////////////////////////////////////////////////////////////////

#ifndef __has_feature
#define __has_feature(x) 0
#endif

#if !defined(BUILD_FOR_WINDOWS) && (defined(__SANITIZE_ADDRESS__) || __has_feature(address_sanitizer))
#define _DAPI_CO_ASAN 1
extern "C"
{
    void __sanitizer_start_switch_fiber(void** fake_stack_save, const void* bottom, size_t size);
    void __sanitizer_finish_switch_fiber(void* fake_stack_save, const void** bottom_old, size_t* size_old);
}
#else
#define _DAPI_CO_ASAN 0
#endif

#if !defined(BUILD_FOR_WINDOWS) && (defined(__SANITIZE_THREAD__) || __has_feature(thread_sanitizer))
#define _DAPI_CO_TSAN 1
extern "C"
{
    void* __tsan_get_current_fiber(void);
    void* __tsan_create_fiber(unsigned flags);
    void __tsan_destroy_fiber(void* fiber);
    void __tsan_switch_to_fiber(void* fiber, unsigned flags);
}
#else
#define _DAPI_CO_TSAN 0
#endif

// 非 Sanitizer 构建下, x86_64 与 aarch64 走纯用户态被调用者保存寄存器切换 (省掉 swapcontext 每次进内核调 sigprocmask);
// Sanitizer 构建、arm64e PAC 构建及其它架构自动走标准 ucontext_t 回退路径。
#if !defined(BUILD_FOR_WINDOWS) && !_DAPI_CO_ASAN && !_DAPI_CO_TSAN && \
    (defined(__x86_64__) || (defined(__aarch64__) && !defined(__ARM64E__) && !defined(__ARM_FEATURE_PAC_DEFAULT)))
#define _DAPI_CO_FAST_ASM 1
#else
#define _DAPI_CO_FAST_ASM 0
#endif

#if !defined(BUILD_FOR_WINDOWS)
static const DByte kDCoStackCanary[8] = { 0xDE, 0xAD, 0xC0, 0xDE, 0x5A, 0xA5, 0x3C, 0xC3 };
// 金丝雀区大小: 写 8 字节, 但从可用栈里划走 16 —— ARM64 要求 sp 16 字节对齐, 划 8 会让 ss_sp 错位。
static const DUInt32 kDCoCanaryZone = 16;
#endif

#if _DAPI_CO_FAST_ASM
#if defined(__x86_64__)
struct DCoFastRegs
{
    DUInt64 rsp;
    DUInt64 rbx;
    DUInt64 rbp;
    DUInt64 r12;
    DUInt64 r13;
    DUInt64 r14;
    DUInt64 r15;
    DUInt32 mxcsr;
    DUInt16 fcw;
    DUInt16 pad;
};

extern "C" void _dapi_co_swap_asm(DCoFastRegs* from, const DCoFastRegs* to);

#if defined(__APPLE__)
#define _DAPI_ASM_SYM(name) "_" #name
#define _DAPI_ASM_HIDDEN(name) ".private_extern _" #name "\n"
#define _DAPI_ASM_END_NOTE ""
#else
#define _DAPI_ASM_SYM(name) #name
#define _DAPI_ASM_HIDDEN(name) ".hidden " #name "\n.type " #name ", %function\n"
#define _DAPI_ASM_END_NOTE ".section .note.GNU-stack,\"\",%progbits\n.previous\n"
#endif

__asm__(
    ".text\n"
    ".globl " _DAPI_ASM_SYM(_dapi_co_swap_asm) "\n"
    _DAPI_ASM_HIDDEN(_dapi_co_swap_asm)
    ".p2align 4\n"
    _DAPI_ASM_SYM(_dapi_co_swap_asm) ":\n"
    "movq %rsp, 0x00(%rdi)\n"
    "movq %rbx, 0x08(%rdi)\n"
    "movq %rbp, 0x10(%rdi)\n"
    "movq %r12, 0x18(%rdi)\n"
    "movq %r13, 0x20(%rdi)\n"
    "movq %r14, 0x28(%rdi)\n"
    "movq %r15, 0x30(%rdi)\n"
    "stmxcsr 0x38(%rdi)\n"
    "fnstcw  0x3c(%rdi)\n"
    "ldmxcsr 0x38(%rsi)\n"
    "fldcw   0x3c(%rsi)\n"
    "movq 0x30(%rsi), %r15\n"
    "movq 0x28(%rsi), %r14\n"
    "movq 0x20(%rsi), %r13\n"
    "movq 0x18(%rsi), %r12\n"
    "movq 0x10(%rsi), %rbp\n"
    "movq 0x08(%rsi), %rbx\n"
    "movq 0x00(%rsi), %rsp\n"
    "retq\n"
    _DAPI_ASM_END_NOTE
);

static inline DVoid _DAPI_CaptureFpState(DCoFastRegs* regs)
{
    __asm__ volatile("stmxcsr %0\n\tfnstcw %1" : "=m"(regs->mxcsr), "=m"(regs->fcw));
}

#elif defined(__aarch64__)
struct DCoFastRegs
{
    DUInt64 x19, x20;
    DUInt64 x21, x22;
    DUInt64 x23, x24;
    DUInt64 x25, x26;
    DUInt64 x27, x28;
    DUInt64 x29, x30;
    DUInt64 sp, fpcr;
    DUInt64 d8, d9;
    DUInt64 d10, d11;
    DUInt64 d12, d13;
    DUInt64 d14, d15;
};

extern "C" void _dapi_co_swap_asm(DCoFastRegs* from, const DCoFastRegs* to);
extern "C" void _dapi_co_arm64_entry(void);

#if defined(__APPLE__)
#define _DAPI_ASM_SYM(name) "_" #name
#define _DAPI_ASM_HIDDEN(name) ".private_extern _" #name "\n"
#define _DAPI_ASM_END_NOTE ""
#else
#define _DAPI_ASM_SYM(name) #name
#define _DAPI_ASM_HIDDEN(name) ".hidden " #name "\n.type " #name ", %function\n"
#define _DAPI_ASM_END_NOTE ".section .note.GNU-stack,\"\",%progbits\n.previous\n"
#endif

__asm__(
    ".text\n"
    ".globl " _DAPI_ASM_SYM(_dapi_co_swap_asm) "\n"
    _DAPI_ASM_HIDDEN(_dapi_co_swap_asm)
    ".p2align 2\n"
    _DAPI_ASM_SYM(_dapi_co_swap_asm) ":\n"
    "hint #34\n"
    "stp x19, x20, [x0, #0x00]\n"
    "stp x21, x22, [x0, #0x10]\n"
    "stp x23, x24, [x0, #0x20]\n"
    "stp x25, x26, [x0, #0x30]\n"
    "stp x27, x28, [x0, #0x40]\n"
    "stp x29, x30, [x0, #0x50]\n"
    "mov x9, sp\n"
    "mrs x10, fpcr\n"
    "stp x9, x10, [x0, #0x60]\n"
    "stp d8,  d9,  [x0, #0x70]\n"
    "stp d10, d11, [x0, #0x80]\n"
    "stp d12, d13, [x0, #0x90]\n"
    "stp d14, d15, [x0, #0xA0]\n"
    "ldp x19, x20, [x1, #0x00]\n"
    "ldp x21, x22, [x1, #0x10]\n"
    "ldp x23, x24, [x1, #0x20]\n"
    "ldp x25, x26, [x1, #0x30]\n"
    "ldp x27, x28, [x1, #0x40]\n"
    "ldp x29, x30, [x1, #0x50]\n"
    "ldp x9,  x10, [x1, #0x60]\n"
    "mov sp, x9\n"
    "msr fpcr, x10\n"
    "ldp d8,  d9,  [x1, #0x70]\n"
    "ldp d10, d11, [x1, #0x80]\n"
    "ldp d12, d13, [x1, #0x90]\n"
    "ldp d14, d15, [x1, #0xA0]\n"
    "ret\n"
    ".globl " _DAPI_ASM_SYM(_dapi_co_arm64_entry) "\n"
    _DAPI_ASM_HIDDEN(_dapi_co_arm64_entry)
    ".p2align 2\n"
    _DAPI_ASM_SYM(_dapi_co_arm64_entry) ":\n"
    "hint #34\n"
    "mov x29, #0\n"
    "mov x30, #0\n"
    "mov x16, x19\n"
    "br  x16\n"
    _DAPI_ASM_END_NOTE
);

static inline DVoid _DAPI_CaptureFpState(DCoFastRegs* regs)
{
    DUInt64 fpcrVal = 0;
    __asm__ volatile("mrs %0, fpcr" : "=r"(fpcrVal));
    regs->fpcr = fpcrVal;
}
#endif
#endif  // _DAPI_CO_FAST_ASM

struct DCoCtx
{
#if defined(BUILD_FOR_WINDOWS)
    DVoid* fiberHandle;  // Win fiber HANDLE
#else
#if _DAPI_CO_FAST_ASM
    DCoFastRegs regs;
#else
    ucontext_t uc;
#endif
    DVoid* stackBase;    // mmap base for unmap (0 时表示 fallback malloc 栈)
    DUInt32 stackTotal;  // total mmap 字节 (含 guard page)
    DByte* stackTop;     // entry stack top (POSIX ss_sp); fallback DALLOC base
#if _DAPI_CO_ASAN
    DVoid* asanFakeStack;
    const DVoid* asanBottom;
    DSizeT asanSize;
#endif
#if _DAPI_CO_TSAN
    DVoid* tsanFiber;
#endif
#endif
    DBool isCaller;    // 由 CoCtxCurrent 标真, CoDestroy 不释放线程根上下文
    DCoCtx* lastFrom;  // 最近一次唤醒本协程的 resumer (供 trampoline 返回兜底切回)
    // entry/arg 由 CoCreateEntry 设, 首次 swap 时 trampoline 读.
    DVoid (*entry)(DVoid* arg);
    DVoid* entryArg;
};

#if defined(__APPLE__)
// 回归哨兵: macOS arm64 完整 ucontext_t (含内嵌 __mcontext_data) = 880B; 退化的
// 小布局 = 56B。若哪天有人调整 include 顺序、让某个系统头在文件顶端的
// _XOPEN_SOURCE 之前抢先以小布局锁住 ucontext_t, getcontext/swapcontext 就会按
// libsystem 的大布局往 DCoCtx 里溢出写 816B 寄存器块、冲掉 entry/堆 →
// 协程 trampoline 空跑 → _ctx_done 野指针崩。这里编译期拦下, 不让它溜到运行期。
static_assert(sizeof(ucontext_t) > 256,
    "macOS ucontext_t collapsed to the small layout (no embedded __mcontext_data) — "
    "_XOPEN_SOURCE must take effect before ANY system header; see top of DAPI.cpp.");
#endif

// thread_local: 当前活动协程 (trampoline 找当前 ctx + 自销毁防护).
// 注意: CoCtxCurrent() 每次为调用方分配一个独立的 isCaller=true 保存槽位 (由 ~DCoroutine 的 CoDestroy 释放内存但不 DeleteFiber),
// 这样嵌套协程 (协程 A 内启动并切入协程 B, 如 DHttpServer/DoH) 各自持有独立的返回槽位, 绝不互相覆盖返回地址或误销毁外层协程!
static thread_local DCoCtx* g_dapiCurCo = nullptr;
#if _DAPI_CO_ASAN
static thread_local DCoCtx* g_dapiAsanPrevFrom = nullptr;
#endif

#if defined(BUILD_FOR_WINDOWS)
static VOID WINAPI _DAPI_FiberEntry(LPVOID arg)
{
    DCoCtx* self = (DCoCtx*)arg;
    if (self && self->entry) self->entry(self->entryArg);
    // Fiber entry 不能返回 — 否则 Win 会 ExitThread 整个线程.
    // 若直接用 DBaseAPI::CoCreateEntry 的调用方让 entry 返回了, 兜底循环切回最近一次 resumer (lastFrom).
    while (1)
    {
        if (self && self->lastFrom && self->lastFrom->fiberHandle)
        {
            DBaseAPI::CoSwap(self, self->lastFrom);
        }
        else
        {
            ::Sleep(1000);
        }
    }
}
#else
static DVoid _DAPI_PosixTrampoline()
{
    DCoCtx* self = g_dapiCurCo;
#if _DAPI_CO_ASAN
    const void* prevBottom = nullptr;
    size_t prevSize = 0;
    __sanitizer_finish_switch_fiber(nullptr, &prevBottom, &prevSize);
    if (g_dapiAsanPrevFrom && g_dapiAsanPrevFrom->isCaller && g_dapiAsanPrevFrom->asanBottom == nullptr)
    {
        g_dapiAsanPrevFrom->asanBottom = prevBottom;
        g_dapiAsanPrevFrom->asanSize = (DSizeT)prevSize;
    }
#endif
    if (self && self->entry) self->entry(self->entryArg);
    // 与 Windows _DAPI_FiberEntry 及 DAPI.h 契约一致: 若 entry 返回, 循环切回最近一次 resumer, 绝不掉出栈底。
    while (1)
    {
        if (self && self->lastFrom)
        {
            DBaseAPI::CoSwap(self, self->lastFrom);
        }
        else
        {
            DBaseAPI::SleepMs(1000);
        }
    }
}
#endif

DCoCtx* DBaseAPI::CoCtxCurrent()
{
    DCoCtx* c = (DCoCtx*)DALLOC(sizeof(DCoCtx));
    if (!c) return nullptr;
    DStdLib::memset(c, 0, sizeof(*c));
    c->isCaller = true;
#if defined(BUILD_FOR_WINDOWS)
    if (!::IsThreadAFiber())
    {
        c->fiberHandle = (DVoid*)::ConvertThreadToFiberEx(nullptr, FIBER_FLAG_FLOAT_SWITCH);
        if (!c->fiberHandle) c->fiberHandle = (DVoid*)::ConvertThreadToFiber(nullptr);
        if (!c->fiberHandle) c->fiberHandle = (DVoid*)::GetCurrentFiber();
    }
    else
    {
        c->fiberHandle = (DVoid*)::GetCurrentFiber();
    }
    if (!c->fiberHandle)
    {
        DFREE(c);
        return nullptr;
    }
#else
#if !_DAPI_CO_FAST_ASM
    // macOS/ARM64 ucontext_t.uc_mcontext 是指针, 必须 getcontext 初始化指向内嵌 __mcontext_data。
    getcontext(&c->uc);
#endif
#if _DAPI_CO_TSAN
    c->tsanFiber = __tsan_get_current_fiber();
#endif
#endif
    return c;
}

DCoCtx* DBaseAPI::CoCreateEntry(DVoid (*entry)(DVoid* arg), DVoid* arg, DUInt32 stackSize)
{
    if (stackSize < 32 * 1024) stackSize = 32 * 1024;
#if _DAPI_CO_ASAN || _DAPI_CO_TSAN
    if (stackSize < 512 * 1024) stackSize = 512 * 1024;
#endif
    DCoCtx* c = (DCoCtx*)DALLOC(sizeof(DCoCtx));
    if (!c) return nullptr;
    DStdLib::memset(c, 0, sizeof(*c));
    c->entry = entry;
    c->entryArg = arg;
    c->isCaller = false;
#if defined(BUILD_FOR_WINDOWS)
    const SIZE_T reserveSz = (SIZE_T)stackSize;
    const SIZE_T commitSz = (reserveSz < (SIZE_T)(16u * 1024u)) ? reserveSz : (SIZE_T)(16u * 1024u);
    c->fiberHandle = (DVoid*)::CreateFiberEx(commitSz, reserveSz, FIBER_FLAG_FLOAT_SWITCH, _DAPI_FiberEntry, c);
    if (!c->fiberHandle)
    {
        c->fiberHandle = (DVoid*)::CreateFiber(reserveSz, _DAPI_FiberEntry, c);
    }
    if (!c->fiberHandle)
    {
        DFREE(c);
        return nullptr;
    }
#else
    // mmap 栈 + 低端 guard page (PROT_NONE). 栈向下生长, 撞 guard 立即 SIGSEGV.
    long pageSz = ::sysconf(_SC_PAGESIZE);
    if (pageSz <= 0) pageSz = 4096;
    DUInt32 page = (DUInt32)pageSz;
    if (stackSize > 0x7FFFFFFFu - 2u * page)
    {
        DFREE(c);
        return nullptr;
    }
    DUInt32 stackRound = (stackSize + page - 1) & ~(page - 1);
    DUInt32 total = stackRound + page;
    DVoid* base = ::mmap(nullptr, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED)
    {
        c->stackTop = (DByte*)DALLOC(stackSize);
        c->stackBase = nullptr;
        c->stackTotal = 0;
        stackRound = stackSize;
    }
    else
    {
        ::mprotect(base, page, PROT_NONE);
        c->stackTop = (DByte*)base + page;
        c->stackBase = base;
        c->stackTotal = total;
    }
    if (c->stackTop == nullptr || stackRound <= kDCoCanaryZone + 64u)
    {
        if (c->stackTotal > 0 && c->stackBase)
            ::munmap(c->stackBase, c->stackTotal);
        else if (c->stackTop)
            DFREE(c->stackTop);
        DFREE(c);
        return nullptr;
    }
    // 栈最低端 16 字节划出可用栈之外当金丝雀区 (写 8 字节图案)。
    for (DInt32 k = 0; k < 8; k++)
        c->stackTop[k] = kDCoStackCanary[k];

    DByte* usableBottom = c->stackTop + kDCoCanaryZone;
    DSizeT usableSize = (DSizeT)(stackRound - kDCoCanaryZone);
#if _DAPI_CO_ASAN
    c->asanBottom = usableBottom;
    c->asanSize = usableSize;
#endif
#if _DAPI_CO_TSAN
    c->tsanFiber = __tsan_create_fiber(0);
#endif

#if _DAPI_CO_FAST_ASM
    _DAPI_CaptureFpState(&c->regs);
    uintptr_t sp = ((uintptr_t)(usableBottom + usableSize)) & ~(uintptr_t)15u;
#if defined(__x86_64__)
    // System V AMD64 ABI: 函数入口需满足 %rsp % 16 == 8。
    // sp-8 处放 0 (伪返回地址, %rsp % 16 == 8), sp-16 处放 trampoline 地址供首次 retq 弹出。
    sp -= 8u;
    *(uintptr_t*)sp = 0u;
    sp -= 8u;
    *(uintptr_t*)sp = (uintptr_t)&_DAPI_PosixTrampoline;
    c->regs.rsp = (DUInt64)sp;
    c->regs.rbp = 0;
#elif defined(__aarch64__)
    // AAPCS64 / Darwin ARM64: sp 恒 16 字节对齐; 经 _dapi_co_arm64_entry 清零 x29/x30 后跳入 trampoline。
    sp -= 16u;
    ((uintptr_t*)sp)[0] = 0u;
    ((uintptr_t*)sp)[1] = 0u;
    c->regs.sp = (DUInt64)sp;
    c->regs.x19 = (DUInt64)(uintptr_t)&_DAPI_PosixTrampoline;
    c->regs.x29 = 0;
    c->regs.x30 = (DUInt64)(uintptr_t)&_dapi_co_arm64_entry;
#endif
#else
    getcontext(&c->uc);
    c->uc.uc_stack.ss_sp = usableBottom;
    c->uc.uc_stack.ss_size = usableSize;
    c->uc.uc_link = nullptr;
    makecontext(&c->uc, (void (*)())_DAPI_PosixTrampoline, 0);
#endif
#endif
    return c;
}

DVoid DBaseAPI::CoDestroy(DCoCtx* ctx)
{
    // 防御空指针与当前正在执行的协程自销毁; isCaller 槽位仅释放 DCoCtx 壳本身, 绝不 DeleteFiber/munmap 宿主线程!
    if (!ctx || ctx == g_dapiCurCo) return;
    if (ctx->isCaller)
    {
        DFREE(ctx);
        return;
    }
#if defined(BUILD_FOR_WINDOWS)
    if (ctx->fiberHandle)
    {
        ::DeleteFiber((LPVOID)ctx->fiberHandle);
    }
#else
#if _DAPI_CO_TSAN
    if (ctx->tsanFiber)
    {
        __tsan_destroy_fiber(ctx->tsanFiber);
        ctx->tsanFiber = nullptr;
    }
#endif
    if (ctx->stackTotal > 0 && ctx->stackBase)
    {
        ::munmap(ctx->stackBase, ctx->stackTotal);
    }
    else if (ctx->stackTop)
    {
        DFREE(ctx->stackTop);
    }
#endif
    DFREE(ctx);
}

DVoid DBaseAPI::CoSwap(DCoCtx* from, DCoCtx* to)
{
    if (!from || !to || from == to) return;
    DCoCtx* prev = g_dapiCurCo;
    g_dapiCurCo = to;
    to->lastFrom = from;
#if defined(BUILD_FOR_WINDOWS)
    if (from->isCaller) from->fiberHandle = (DVoid*)::GetCurrentFiber();
    ::SwitchToFiber((LPVOID)to->fiberHandle);
#else
    if (from->stackTop != nullptr)  // 让出方是协程 (caller ctx 没有自己的栈): 检查它的栈没溢出到最低端
    {
        for (DInt32 k = 0; k < 8; k++)
        {
            if (from->stackTop[k] != kDCoStackCanary[k])
            {
                DPrintf(
                    "[DCoroutine] stack canary smashed on yield: this coroutine wrote below its stack base -- "
                    "raise stackSize or move big locals off the coroutine stack\n");
                break;
            }
        }
    }
#if _DAPI_CO_TSAN
    if (from->isCaller) from->tsanFiber = __tsan_get_current_fiber();
    __tsan_switch_to_fiber(to->tsanFiber, 0);
#endif
#if _DAPI_CO_ASAN
    g_dapiAsanPrevFrom = from;
    __sanitizer_start_switch_fiber(&from->asanFakeStack, to->asanBottom, to->asanSize);
#endif

#if _DAPI_CO_FAST_ASM
    _dapi_co_swap_asm(&from->regs, &to->regs);
#else
    to->uc.uc_link = &from->uc;
    swapcontext(&from->uc, &to->uc);
#endif

#if _DAPI_CO_ASAN
    const void* prevBottom = nullptr;
    size_t prevSize = 0;
    __sanitizer_finish_switch_fiber(from->asanFakeStack, &prevBottom, &prevSize);
    if (g_dapiAsanPrevFrom && g_dapiAsanPrevFrom->isCaller && g_dapiAsanPrevFrom->asanBottom == nullptr)
    {
        g_dapiAsanPrevFrom->asanBottom = prevBottom;
        g_dapiAsanPrevFrom->asanSize = (DSizeT)prevSize;
    }
#endif
#endif
    g_dapiCurCo = prev;
}
