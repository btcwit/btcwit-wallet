; DChkStk_arm64.asm
;
; Windows freestanding (no-CRT) ARM64 assembly support routines:
;   1. __chkstk / _alloca_probe -- page-by-page stack probing (Windows ARM64 ABI: x15 = bytes / 16)
;   2. __security_push_cookie / __security_pop_cookie / __security_check_cookie -- MSVC ARM64 /GS stack cookie helpers
;   3. Dream_Setjmp / Dream_Longjmp -- Windows ARM64 ABI non-local jump (512-byte DJmpBuf)

    AREA    |.text|, CODE, READONLY, ALIGN=4

    IMPORT  __security_cookie
    IMPORT  Dream_ReportGsFailure

; ============================================================================
; __security_push_cookie -- MSVC ARM64 /GS prologue helper.
;   Allocates 16 bytes on SP and stores (SP - __security_cookie) at [SP, #8].
;   Preserves x0..x15 and all callee-saved registers; clobbers only x17.
; ============================================================================
    EXPORT  __security_push_cookie

__security_push_cookie PROC
    sub     sp, sp, #0x10
    adrp    x17, __security_cookie
    ldr     x17, [x17, __security_cookie]
    sub     x17, sp, x17
    str     x17, [sp, #8]
    ret
    ENDP

; ============================================================================
; __security_pop_cookie -- MSVC ARM64 /GS epilogue helper.
;   Verifies (SP - [SP, #8]) == __security_cookie, preserving return value in x0.
; ============================================================================
    EXPORT  __security_pop_cookie

__security_pop_cookie PROC
    ldr     x16, [sp, #8]
    adrp    x17, __security_cookie
    ldr     x17, [x17, __security_cookie]
    sub     x16, sp, x16
    cmp     x16, x17
    bne     sec_pop_fail
    add     sp, sp, #0x10
    ret
sec_pop_fail
    b       Dream_ReportGsFailure
    ENDP

; ============================================================================
; __security_check_cookie -- MSVC ARM64 direct /GS cookie check (x0 = cookie).
; ============================================================================
    EXPORT  __security_check_cookie

__security_check_cookie PROC
    adrp    x17, __security_cookie
    ldr     x17, [x17, __security_cookie]
    cmp     x0, x17
    bne     sec_chk_fail
    ret
sec_chk_fail
    b       Dream_ReportGsFailure
    ENDP

; ============================================================================
; __chkstk / _alloca_probe -- Windows ARM64 stack probe replacing CRT chkstk.obj.
;   ABI: x15 = allocation size divided by 16 (preserved); x18 = TEB;
;        [x18, #0x10] = TEB->StackLimit; SP unchanged on return.
; ============================================================================
    EXPORT  __chkstk
    EXPORT  _alloca_probe

__chkstk PROC
_alloca_probe
    ldr     x17, [x18, #0x10]
    subs    x16, sp, x15, uxtx #4
    csel    x16, xzr, x16, lo
    cmp     x16, x17
    bhs     chkstk_done
    lsr     x16, x16, #12
    lsl     x16, x16, #12
chkstk_probe
    sub     x17, x17, #1, lsl #12
    ldr     wzr, [x17]
    cmp     x16, x17
    blo     chkstk_probe
chkstk_done
    ret
    ENDP

; ============================================================================
; Dream_Setjmp / Dream_Longjmp -- Windows ARM64 ABI non-local jump (x0 = env)
;   Slot layout (within 512B DJmpBuf):
;     +0x00..+0x58 : x19..x28, fp(x29), lr(x30)
;     +0x60..+0x68 : sp, fpcr
;     +0x70..+0xA8 : d8..d15
; ============================================================================
    EXPORT  Dream_Setjmp

Dream_Setjmp PROC
    stp     x19, x20, [x0, #0x00]
    stp     x21, x22, [x0, #0x10]
    stp     x23, x24, [x0, #0x20]
    stp     x25, x26, [x0, #0x30]
    stp     x27, x28, [x0, #0x40]
    stp     x29, x30, [x0, #0x50]
    mov     x16, sp
    mrs     x17, fpcr
    stp     x16, x17, [x0, #0x60]
    stp     d8,  d9,  [x0, #0x70]
    stp     d10, d11, [x0, #0x80]
    stp     d12, d13, [x0, #0x90]
    stp     d14, d15, [x0, #0xA0]
    mov     w0, #0
    ret
    ENDP

    EXPORT  Dream_Longjmp

Dream_Longjmp PROC
    cmp     w1, #0
    csinc   w16, w1, wzr, ne
    ldp     x19, x20, [x0, #0x00]
    ldp     x21, x22, [x0, #0x10]
    ldp     x23, x24, [x0, #0x20]
    ldp     x25, x26, [x0, #0x30]
    ldp     x27, x28, [x0, #0x40]
    ldp     x29, x30, [x0, #0x50]
    ldp     x17, x9,  [x0, #0x60]
    mov     sp, x17
    msr     fpcr, x9
    ldp     d8,  d9,  [x0, #0x70]
    ldp     d10, d11, [x0, #0x80]
    ldp     d12, d13, [x0, #0x90]
    ldp     d14, d15, [x0, #0xA0]
    mov     w0, w16
    ret
    ENDP

; ============================================================================
; ARMv8.0 LL/SC Interlocked helpers for freestanding /NODEFAULTLIB builds.
; MSVC ARM64 emits out-of-line calls to these symbols for LSE/LLSC dispatch.
; ============================================================================
    EXPORT  _InterlockedExchange
_InterlockedExchange PROC
ie32_loop
    ldaxr   w8, [x0]
    stlxr   w9, w1, [x0]
    cbnz    w9, ie32_loop
    mov     w0, w8
    ret
    ENDP

    EXPORT  _InterlockedExchangeAdd
_InterlockedExchangeAdd PROC
iea32_loop
    ldaxr   w8, [x0]
    add     w10, w8, w1
    stlxr   w9, w10, [x0]
    cbnz    w9, iea32_loop
    mov     w0, w8
    ret
    ENDP

    EXPORT  _InterlockedCompareExchange
_InterlockedCompareExchange PROC
ice32_loop
    ldaxr   w8, [x0]
    cmp     w8, w2
    bne     ice32_fail
    stlxr   w9, w1, [x0]
    cbnz    w9, ice32_loop
    mov     w0, w8
    ret
ice32_fail
    clrex
    mov     w0, w8
    ret
    ENDP

    EXPORT  _InterlockedIncrement
_InterlockedIncrement PROC
iinc32_loop
    ldaxr   w8, [x0]
    add     w8, w8, #1
    stlxr   w9, w8, [x0]
    cbnz    w9, iinc32_loop
    mov     w0, w8
    ret
    ENDP

    EXPORT  _InterlockedDecrement
_InterlockedDecrement PROC
idec32_loop
    ldaxr   w8, [x0]
    sub     w8, w8, #1
    stlxr   w9, w8, [x0]
    cbnz    w9, idec32_loop
    mov     w0, w8
    ret
    ENDP

    EXPORT  _InterlockedExchange64
_InterlockedExchange64 PROC
ie64_loop
    ldaxr   x8, [x0]
    stlxr   w9, x1, [x0]
    cbnz    w9, ie64_loop
    mov     x0, x8
    ret
    ENDP

    EXPORT  _InterlockedExchangeAdd64
_InterlockedExchangeAdd64 PROC
iea64_loop
    ldaxr   x8, [x0]
    add     x10, x8, x1
    stlxr   w9, x10, [x0]
    cbnz    w9, iea64_loop
    mov     x0, x8
    ret
    ENDP

    EXPORT  _InterlockedCompareExchange64
_InterlockedCompareExchange64 PROC
ice64_loop
    ldaxr   x8, [x0]
    cmp     x8, x2
    bne     ice64_fail
    stlxr   w9, x1, [x0]
    cbnz    w9, ice64_loop
    mov     x0, x8
    ret
ice64_fail
    clrex
    mov     x0, x8
    ret
    ENDP

    EXPORT  _InterlockedIncrement64
_InterlockedIncrement64 PROC
iinc64_loop
    ldaxr   x8, [x0]
    add     x8, x8, #1
    stlxr   w9, x8, [x0]
    cbnz    w9, iinc64_loop
    mov     x0, x8
    ret
    ENDP

    EXPORT  _InterlockedDecrement64
_InterlockedDecrement64 PROC
idec64_loop
    ldaxr   x8, [x0]
    sub     x8, x8, #1
    stlxr   w9, x8, [x0]
    cbnz    w9, idec64_loop
    mov     x0, x8
    ret
    ENDP

    END
