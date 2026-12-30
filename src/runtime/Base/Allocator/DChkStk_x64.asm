; DChkStk_x64.asm
;
; Windows freestanding (no-CRT) x64 汇编支撑例程:
;   1. __chkstk     — 逐页栈探测 (含合规 PROC FRAME / .allocstack 展开元数据, 供 RtlVirtualUnwind 回溯)
;   2. Dream_Setjmp / Dream_Longjmp — Windows x64 ABI 非局部跳转 (保存 RBX/RBP/RDI/RSI/R12-R15/RSP/RIP + XMM6-15 + MXCSR/FPCW)

_TEXT SEGMENT

EXTERN __security_cookie:QWORD
EXTERN Dream_ReportGsFailure:PROC

; ============================================================================
; __security_check_cookie -- MSVC x64 /GS stack cookie check preserving RAX/XMM0.
; ============================================================================
PUBLIC __security_check_cookie

__security_check_cookie PROC
    cmp     rcx, QWORD PTR [__security_cookie]
    jne     short gs_fail
    rol     rcx, 16
    test    cx, cx
    jne     short gs_fail_restore
    ret
gs_fail_restore:
    ror     rcx, 16
gs_fail:
    jmp     Dream_ReportGsFailure
__security_check_cookie ENDP

; ============================================================================
; __chkstk — 栈探测 (stack probe), 替代 CRT chkstk.obj.
; ABI (MSVC x64): rax = 需要的栈帧字节数; 保留所有寄存器 (仅借栈暂存 r10/r11);
;   返回时 rsp 不变; gs:[10h] = TEB->StackLimit.
; ============================================================================
PUBLIC __chkstk

__chkstk PROC FRAME
    sub     rsp, 010h
    .allocstack 010h
    .endprolog
    mov     QWORD PTR [rsp], r10
    mov     QWORD PTR [rsp+8], r11
    xor     r11, r11
    lea     r10, [rsp+018h]          ; 调用方的 rsp (跳过本函数 16B 暂存 + 8B 返址)
    sub     r10, rax                 ; target = caller rsp - 帧大小
    cmovb   r10, r11                 ; 下溢 (帧大小 > rsp) → 钳 0
    mov     r11, QWORD PTR gs:[010h] ; TEB->StackLimit
    cmp     r10, r11
    jae     short cs_done            ; target 还在已提交区内 → 不用探测
    and     r10w, 0F000h             ; target 对齐到 4KB 页边界
cs_probe:
    lea     r11, [r11-01000h]        ; 往下一页
    test    BYTE PTR [r11], r11b     ; 只读摸页 — 触发 guard page 提交且不写脏缓存行
    cmp     r10, r11
    jne     short cs_probe
cs_done:
    mov     r10, QWORD PTR [rsp]
    mov     r11, QWORD PTR [rsp+8]
    add     rsp, 010h
    ret
__chkstk ENDP

; ============================================================================
; Dream_Setjmp / Dream_Longjmp — Windows x64 ABI 非局部跳转 (512B DJmpBuf, rcx=env)
; 槽位布局:
;   +00h..+38h : RBX, RBP, RDI, RSI, R12, R13, R14, R15
;   +40h       : 调用方返回后 RSP (即进入时 rsp + 8)
;   +48h       : 返回地址 RIP (进入时 [rsp])
;   +50h       : MXCSR (DWORD), +54h: x87 FPCW (WORD)
;   +60h..+F0h : XMM6 .. XMM15 (10 x 16B)
; ============================================================================
PUBLIC Dream_Setjmp

Dream_Setjmp PROC
    mov     QWORD PTR [rcx+000h], rbx
    mov     QWORD PTR [rcx+008h], rbp
    mov     QWORD PTR [rcx+010h], rdi
    mov     QWORD PTR [rcx+018h], rsi
    mov     QWORD PTR [rcx+020h], r12
    mov     QWORD PTR [rcx+028h], r13
    mov     QWORD PTR [rcx+030h], r14
    mov     QWORD PTR [rcx+038h], r15
    lea     rax, [rsp+8]
    mov     QWORD PTR [rcx+040h], rax
    mov     rax, QWORD PTR [rsp]
    mov     QWORD PTR [rcx+048h], rax
    stmxcsr DWORD PTR [rcx+050h]
    fnstcw  WORD PTR  [rcx+054h]
    movups  XMMWORD PTR [rcx+060h], xmm6
    movups  XMMWORD PTR [rcx+070h], xmm7
    movups  XMMWORD PTR [rcx+080h], xmm8
    movups  XMMWORD PTR [rcx+090h], xmm9
    movups  XMMWORD PTR [rcx+0A0h], xmm10
    movups  XMMWORD PTR [rcx+0B0h], xmm11
    movups  XMMWORD PTR [rcx+0C0h], xmm12
    movups  XMMWORD PTR [rcx+0D0h], xmm13
    movups  XMMWORD PTR [rcx+0E0h], xmm14
    movups  XMMWORD PTR [rcx+0F0h], xmm15
    xor     eax, eax
    ret
Dream_Setjmp ENDP

PUBLIC Dream_Longjmp

Dream_Longjmp PROC
    mov     eax, edx
    test    eax, eax
    jnz     short dlj_nonzero
    mov     eax, 1
dlj_nonzero:
    mov     rbx, QWORD PTR [rcx+000h]
    mov     rbp, QWORD PTR [rcx+008h]
    mov     rdi, QWORD PTR [rcx+010h]
    mov     rsi, QWORD PTR [rcx+018h]
    mov     r12, QWORD PTR [rcx+020h]
    mov     r13, QWORD PTR [rcx+028h]
    mov     r14, QWORD PTR [rcx+030h]
    mov     r15, QWORD PTR [rcx+038h]
    ldmxcsr DWORD PTR [rcx+050h]
    fnclex
    fldcw   WORD PTR  [rcx+054h]
    movups  xmm6,  XMMWORD PTR [rcx+060h]
    movups  xmm7,  XMMWORD PTR [rcx+070h]
    movups  xmm8,  XMMWORD PTR [rcx+080h]
    movups  xmm9,  XMMWORD PTR [rcx+090h]
    movups  xmm10, XMMWORD PTR [rcx+0A0h]
    movups  xmm11, XMMWORD PTR [rcx+0B0h]
    movups  xmm12, XMMWORD PTR [rcx+0C0h]
    movups  xmm13, XMMWORD PTR [rcx+0D0h]
    movups  xmm14, XMMWORD PTR [rcx+0E0h]
    movups  xmm15, XMMWORD PTR [rcx+0F0h]
    mov     rdx, QWORD PTR [rcx+048h]
    mov     rsp, QWORD PTR [rcx+040h]
    jmp     rdx
Dream_Longjmp ENDP

_TEXT ENDS

END
