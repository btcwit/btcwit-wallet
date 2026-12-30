; DCRTHelpers_x86.asm
;
; Windows freestanding (no-CRT) x86 编译器支持例程. x86 是 32 位 ISA, 没有 64 位
; ALU 也没有 FP<->64位整 的单指令, 所以 MSVC 把这些下放成 CRT helper (call __xxx).
; no-CRT (/NODEFAULTLIB) 下这些 helper 缺失 → LNK2019. 本文件自实装整套, 替代
; libcmt/libvcruntime 的对应 .obj. (x64 不需要 — 原生 64 位寄存器 + SSE2 全内联.)
;
; 四族 + chkstk/alloca + setjmp + TLS:
;   64 位整数: __allmul __alldiv __aulldiv __allrem __aullrem __alldvrm __aulldvrm
;              __allshl __allshr __aullshr
;   浮点<->64整: __ftol2 __ftol2_sse __ftoul2 __ftoul2_legacy
;              __dtol3 __dtoul3 __dtoul3_legacy
;              __ftol3 __ftoul3 __ftoul3_legacy
;              __ltod3 __ultod3 __ltof3 __ultof3
;   栈探测:    __chkstk __alloca_probe __alloca_probe_16 __alloca_probe_8
;   非局部跳转: _Dream_Setjmp _Dream_Longjmp (cdecl)
;   TLS:       __tls_array = 02Ch
;
; 注: 符号名按 .model flat 下 cl 反汇编实证, 全是最终 COFF 名 + PUBLIC, 不靠 model 装饰.

.686P
.XMM
.model flat

; ---- TLS array 偏移 (绝对符号) ----
PUBLIC __tls_array
__tls_array equ 02Ch

; ---- 浮点常量 (IEEE-754 double 位型, 精确) ----
.const
__dream_two63      QWORD 43E0000000000000h   ; 2^63 = 9223372036854775808.0
__dream_two64      QWORD 43F0000000000000h   ; 2^64 = 18446744073709551616.0
__dream_ultod_bias QWORD 4530000000100000h   ; 2^84 + 2^52 (SSE2 无双舍入 uint64->double 精确偏置)

.code

; ============================================================================
; __allmul — 64x64 -> 64 乘 (有/无符号同). 参数栈传 (a, b 各 QWORD), 结果 EDX:EAX,
;            callee 清栈 (ret 16). 搬自 CRT llmul.asm.
; ============================================================================
PUBLIC __allmul
__allmul PROC
    mov     eax, dword ptr [esp+8]      ; HIWORD(A)   A=[esp+4]
    mov     ecx, dword ptr [esp+16]     ; HIWORD(B)   B=[esp+12]
    or      ecx, eax                    ; 两 hiword 是否都 0
    mov     ecx, dword ptr [esp+12]     ; LOWORD(B)
    jnz     short almul_hard
    mov     eax, dword ptr [esp+4]      ; LOWORD(A)
    mul     ecx
    ret     16
almul_hard:
    push    ebx                          ; esp-4: A2=[esp+8] B2=[esp+16]
    mul     ecx                          ; eax(AHI) * ecx(BLO)
    mov     ebx, eax
    mov     eax, dword ptr [esp+8]      ; LOWORD(A2)
    mul     dword ptr [esp+20]          ; HIWORD(B2)
    add     ebx, eax
    mov     eax, dword ptr [esp+8]      ; LOWORD(A2)
    mul     ecx                          ; ALO * BLO
    add     edx, ebx
    pop     ebx
    ret     16
__allmul ENDP

; ============================================================================
; __alldiv — 有符号 64/64 -> 商 EDX:EAX, ret 16. 搬自 CRT lldiv.asm.
;   DVND=[esp+16] DVSR=[esp+24] (push edi/esi/ebx 之后)
; ============================================================================
PUBLIC __alldiv
__alldiv PROC
    push    edi
    push    esi
    push    ebx
    xor     edi, edi
    mov     eax, dword ptr [esp+20]     ; HIWORD(DVND)
    or      eax, eax
    jge     short adiv_L1
    inc     edi
    mov     edx, dword ptr [esp+16]     ; LOWORD(DVND)
    neg     eax
    neg     edx
    sbb     eax, 0
    mov     dword ptr [esp+20], eax
    mov     dword ptr [esp+16], edx
adiv_L1:
    mov     eax, dword ptr [esp+28]     ; HIWORD(DVSR)
    or      eax, eax
    jge     short adiv_L2
    inc     edi
    mov     edx, dword ptr [esp+24]     ; LOWORD(DVSR)
    neg     eax
    neg     edx
    sbb     eax, 0
    mov     dword ptr [esp+28], eax
    mov     dword ptr [esp+24], edx
adiv_L2:
    or      eax, eax
    jnz     short adiv_L3
    mov     ecx, dword ptr [esp+24]     ; LOWORD(DVSR)
    mov     eax, dword ptr [esp+20]     ; HIWORD(DVND)
    xor     edx, edx
    div     ecx
    mov     ebx, eax
    mov     eax, dword ptr [esp+16]     ; LOWORD(DVND)
    div     ecx
    mov     edx, ebx
    jmp     short adiv_L4
adiv_L3:
    mov     ebx, eax
    mov     ecx, dword ptr [esp+24]     ; LOWORD(DVSR)
    mov     edx, dword ptr [esp+20]     ; HIWORD(DVND)
    mov     eax, dword ptr [esp+16]     ; LOWORD(DVND)
adiv_L5:
    shr     ebx, 1
    rcr     ecx, 1
    shr     edx, 1
    rcr     eax, 1
    or      ebx, ebx
    jnz     short adiv_L5
    div     ecx
    mov     esi, eax
    mul     dword ptr [esp+28]          ; HIWORD(DVSR)
    mov     ecx, eax
    mov     eax, dword ptr [esp+24]     ; LOWORD(DVSR)
    mul     esi
    add     edx, ecx
    jc      short adiv_L6
    cmp     edx, dword ptr [esp+20]     ; HIWORD(DVND)
    ja      short adiv_L6
    jb      short adiv_L7
    cmp     eax, dword ptr [esp+16]     ; LOWORD(DVND)
    jbe     short adiv_L7
adiv_L6:
    dec     esi
adiv_L7:
    xor     edx, edx
    mov     eax, esi
adiv_L4:
    dec     edi
    jnz     short adiv_L8
    neg     edx
    neg     eax
    sbb     edx, 0
adiv_L8:
    pop     ebx
    pop     esi
    pop     edi
    ret     16
__alldiv ENDP

; ============================================================================
; __aulldiv — 无符号 64/64 -> 商 EDX:EAX, ret 16. 搬自 CRT ulldiv.asm.
;   DVND=[esp+12] DVSR=[esp+20] (push ebx/esi 之后)
; ============================================================================
PUBLIC __aulldiv
__aulldiv PROC
    push    ebx
    push    esi
    mov     eax, dword ptr [esp+24]     ; HIWORD(DVSR)
    or      eax, eax
    jnz     short audiv_L1
    mov     ecx, dword ptr [esp+20]     ; LOWORD(DVSR)
    mov     eax, dword ptr [esp+16]     ; HIWORD(DVND)
    xor     edx, edx
    div     ecx
    mov     ebx, eax
    mov     eax, dword ptr [esp+12]     ; LOWORD(DVND)
    div     ecx
    mov     edx, ebx
    jmp     short audiv_L2
audiv_L1:
    mov     ecx, eax                     ; ecx:ebx <- divisor
    mov     ebx, dword ptr [esp+20]     ; LOWORD(DVSR)
    mov     edx, dword ptr [esp+16]     ; HIWORD(DVND)
    mov     eax, dword ptr [esp+12]     ; LOWORD(DVND)
audiv_L3:
    shr     ecx, 1
    rcr     ebx, 1
    shr     edx, 1
    rcr     eax, 1
    or      ecx, ecx
    jnz     short audiv_L3
    div     ebx
    mov     esi, eax
    mul     dword ptr [esp+24]          ; HIWORD(DVSR)
    mov     ecx, eax
    mov     eax, dword ptr [esp+20]     ; LOWORD(DVSR)
    mul     esi
    add     edx, ecx
    jc      short audiv_L4
    cmp     edx, dword ptr [esp+16]     ; HIWORD(DVND)
    ja      short audiv_L4
    jb      short audiv_L5
    cmp     eax, dword ptr [esp+12]     ; LOWORD(DVND)
    jbe     short audiv_L5
audiv_L4:
    dec     esi
audiv_L5:
    xor     edx, edx
    mov     eax, esi
audiv_L2:
    pop     esi
    pop     ebx
    ret     16
__aulldiv ENDP

; ============================================================================
; __allrem — 有符号 64%64 -> 余 EDX:EAX, ret 16. 搬自 CRT llrem.asm.
;   DVND=[esp+12] DVSR=[esp+20] (push ebx/edi 之后)
; ============================================================================
PUBLIC __allrem
__allrem PROC
    push    ebx
    push    edi
    xor     edi, edi
    mov     eax, dword ptr [esp+16]     ; HIWORD(DVND)
    or      eax, eax
    jge     short arem_L1
    inc     edi
    mov     edx, dword ptr [esp+12]     ; LOWORD(DVND)
    neg     eax
    neg     edx
    sbb     eax, 0
    mov     dword ptr [esp+16], eax
    mov     dword ptr [esp+12], edx
arem_L1:
    mov     eax, dword ptr [esp+24]     ; HIWORD(DVSR)
    or      eax, eax
    jge     short arem_L2
    mov     edx, dword ptr [esp+20]     ; LOWORD(DVSR)
    neg     eax
    neg     edx
    sbb     eax, 0
    mov     dword ptr [esp+24], eax
    mov     dword ptr [esp+20], edx
arem_L2:
    or      eax, eax
    jnz     short arem_L3
    mov     ecx, dword ptr [esp+20]     ; LOWORD(DVSR)
    mov     eax, dword ptr [esp+16]     ; HIWORD(DVND)
    xor     edx, edx
    div     ecx
    mov     eax, dword ptr [esp+12]     ; LOWORD(DVND)
    div     ecx
    mov     eax, edx
    xor     edx, edx
    dec     edi
    jns     short arem_L4
    jmp     short arem_L8
arem_L3:
    mov     ebx, eax
    mov     ecx, dword ptr [esp+20]     ; LOWORD(DVSR)
    mov     edx, dword ptr [esp+16]     ; HIWORD(DVND)
    mov     eax, dword ptr [esp+12]     ; LOWORD(DVND)
arem_L5:
    shr     ebx, 1
    rcr     ecx, 1
    shr     edx, 1
    rcr     eax, 1
    or      ebx, ebx
    jnz     short arem_L5
    div     ecx
    mov     ecx, eax
    mul     dword ptr [esp+24]          ; HIWORD(DVSR)
    xchg    ecx, eax
    mul     dword ptr [esp+20]          ; LOWORD(DVSR)
    add     edx, ecx
    jc      short arem_L6
    cmp     edx, dword ptr [esp+16]     ; HIWORD(DVND)
    ja      short arem_L6
    jb      short arem_L7
    cmp     eax, dword ptr [esp+12]     ; LOWORD(DVND)
    jbe     short arem_L7
arem_L6:
    sub     eax, dword ptr [esp+20]     ; LOWORD(DVSR)
    sbb     edx, dword ptr [esp+24]     ; HIWORD(DVSR)
arem_L7:
    sub     eax, dword ptr [esp+12]     ; LOWORD(DVND)
    sbb     edx, dword ptr [esp+16]     ; HIWORD(DVND)
    dec     edi
    jns     short arem_L8
arem_L4:
    neg     edx
    neg     eax
    sbb     edx, 0
arem_L8:
    pop     edi
    pop     ebx
    ret     16
__allrem ENDP

; ============================================================================
; __aullrem — 无符号 64%64 -> 余 EDX:EAX, ret 16. 搬自 CRT ullrem.asm.
;   DVND=[esp+8] DVSR=[esp+16] (push ebx 之后)
; ============================================================================
PUBLIC __aullrem
__aullrem PROC
    push    ebx
    mov     eax, dword ptr [esp+20]     ; HIWORD(DVSR)
    or      eax, eax
    jnz     short aurem_L1
    mov     ecx, dword ptr [esp+16]     ; LOWORD(DVSR)
    mov     eax, dword ptr [esp+12]     ; HIWORD(DVND)
    xor     edx, edx
    div     ecx
    mov     eax, dword ptr [esp+8]      ; LOWORD(DVND)
    div     ecx
    mov     eax, edx
    xor     edx, edx
    jmp     short aurem_L2
aurem_L1:
    mov     ecx, eax
    mov     ebx, dword ptr [esp+16]     ; LOWORD(DVSR)
    mov     edx, dword ptr [esp+12]     ; HIWORD(DVND)
    mov     eax, dword ptr [esp+8]      ; LOWORD(DVND)
aurem_L3:
    shr     ecx, 1
    rcr     ebx, 1
    shr     edx, 1
    rcr     eax, 1
    or      ecx, ecx
    jnz     short aurem_L3
    div     ebx
    mov     ecx, eax
    mul     dword ptr [esp+20]          ; HIWORD(DVSR)
    xchg    ecx, eax
    mul     dword ptr [esp+16]          ; LOWORD(DVSR)
    add     edx, ecx
    jc      short aurem_L4
    cmp     edx, dword ptr [esp+12]     ; HIWORD(DVND)
    ja      short aurem_L4
    jb      short aurem_L5
    cmp     eax, dword ptr [esp+8]      ; LOWORD(DVND)
    jbe     short aurem_L5
aurem_L4:
    sub     eax, dword ptr [esp+16]     ; LOWORD(DVSR)
    sbb     edx, dword ptr [esp+20]     ; HIWORD(DVSR)
aurem_L5:
    sub     eax, dword ptr [esp+8]      ; LOWORD(DVND)
    sbb     edx, dword ptr [esp+12]     ; HIWORD(DVND)
    neg     edx
    neg     eax
    sbb     edx, 0
aurem_L2:
    pop     ebx
    ret     16
__aullrem ENDP

; ============================================================================
; __alldvrm — 有符号 64 divmod (MSVC /O2 同时求 a/b 与 a%b 时合并调用).
;   商 -> EDX:EAX, 余 -> EBX:ECX, ret 16 (保护 EDI/ESI/EBP; EBX 按约定返回余高字).
;   push edi/esi/ebp (12B) 后: DVND=[esp+16](lo)/[esp+20](hi); DVSR=[esp+24](lo)/[esp+28](hi)
; ============================================================================
PUBLIC __alldvrm
__alldvrm PROC
    push    edi
    push    esi
    push    ebp
    xor     edi, edi                    ; 商符号计数 (1 = 负)
    xor     ebp, ebp                    ; 余符号标志 (1 = 被除数为负 -> 余为负)
    mov     eax, dword ptr [esp+20]     ; HIWORD(DVND)
    or      eax, eax
    jge     short ldvrm_L1
    inc     edi
    inc     ebp
    mov     edx, dword ptr [esp+16]     ; LOWORD(DVND)
    neg     eax
    neg     edx
    sbb     eax, 0
    mov     dword ptr [esp+20], eax
    mov     dword ptr [esp+16], edx
ldvrm_L1:
    mov     eax, dword ptr [esp+28]     ; HIWORD(DVSR)
    or      eax, eax
    jge     short ldvrm_L2
    inc     edi
    mov     edx, dword ptr [esp+24]     ; LOWORD(DVSR)
    neg     eax
    neg     edx
    sbb     eax, 0
    mov     dword ptr [esp+28], eax
    mov     dword ptr [esp+24], edx
ldvrm_L2:
    or      eax, eax
    jnz     short ldvrm_L3
    mov     ecx, dword ptr [esp+24]     ; LOWORD(DVSR)
    mov     eax, dword ptr [esp+20]     ; HIWORD(DVND)
    xor     edx, edx
    div     ecx
    mov     ebx, eax                    ; HIWORD(|quot|)
    mov     eax, dword ptr [esp+16]     ; LOWORD(DVND)
    div     ecx
    mov     esi, eax                    ; LOWORD(|quot|)
    mov     eax, ebx
    mul     dword ptr [esp+24]          ; HIWORD(|quot|) * LOWORD(DVSR)
    mov     ecx, eax
    mov     eax, esi
    mul     dword ptr [esp+24]          ; LOWORD(|quot|) * LOWORD(DVSR)
    add     edx, ecx
    jmp     short ldvrm_L4
ldvrm_L3:
    mov     ebx, eax
    mov     ecx, dword ptr [esp+24]     ; LOWORD(DVSR)
    mov     edx, dword ptr [esp+20]     ; HIWORD(DVND)
    mov     eax, dword ptr [esp+16]     ; LOWORD(DVND)
ldvrm_L5:
    shr     ebx, 1
    rcr     ecx, 1
    shr     edx, 1
    rcr     eax, 1
    or      ebx, ebx
    jnz     short ldvrm_L5
    div     ecx
    mov     esi, eax
    mul     dword ptr [esp+28]          ; HIWORD(DVSR)
    mov     ecx, eax
    mov     eax, dword ptr [esp+24]     ; LOWORD(DVSR)
    mul     esi
    add     edx, ecx
    jc      short ldvrm_L6
    cmp     edx, dword ptr [esp+20]     ; HIWORD(DVND)
    ja      short ldvrm_L6
    jb      short ldvrm_L7
    cmp     eax, dword ptr [esp+16]     ; LOWORD(DVND)
    jbe     short ldvrm_L7
ldvrm_L6:
    dec     esi
    sub     eax, dword ptr [esp+24]     ; LOWORD(DVSR)
    sbb     edx, dword ptr [esp+28]     ; HIWORD(DVSR)
ldvrm_L7:
    xor     ebx, ebx
ldvrm_L4:
    sub     eax, dword ptr [esp+16]     ; edx:eax = |quot|*|DVSR| - |DVND| = -|rem|
    sbb     edx, dword ptr [esp+20]
    dec     ebp                         ; ebp 原为 1 (被除数为负) 时保持 -|rem|
    jns     short ldvrm_L9
    neg     edx
    neg     eax
    sbb     edx, 0                      ; 被除数非负 -> +|rem|
ldvrm_L9:
    mov     ecx, edx
    mov     edx, ebx                    ; HIWORD(|quot|)
    mov     ebx, ecx                    ; HIWORD(rem) -> EBX
    mov     ecx, eax                    ; LOWORD(rem) -> ECX
    mov     eax, esi                    ; LOWORD(|quot|)
    dec     edi                         ; edi 原为 1 时商取负
    jnz     short ldvrm_L8
    neg     edx
    neg     eax
    sbb     edx, 0
ldvrm_L8:
    pop     ebp
    pop     esi
    pop     edi
    ret     16
__alldvrm ENDP

; ============================================================================
; __aulldvrm — 无符号 64 divmod. 商 EDX:EAX, 余 EBX:ECX, ret 16. 搬自 ulldvrm.asm.
;   DVND=[esp+8] DVSR=[esp+16] (push esi 之后)
; ============================================================================
PUBLIC __aulldvrm
__aulldvrm PROC
    push    esi
    mov     eax, dword ptr [esp+20]     ; HIWORD(DVSR)
    or      eax, eax
    jnz     short advrm_L1
    mov     ecx, dword ptr [esp+16]     ; LOWORD(DVSR)
    mov     eax, dword ptr [esp+12]     ; HIWORD(DVND)
    xor     edx, edx
    div     ecx
    mov     ebx, eax
    mov     eax, dword ptr [esp+8]      ; LOWORD(DVND)
    div     ecx
    mov     esi, eax
    mov     eax, ebx
    mul     dword ptr [esp+16]          ; LOWORD(DVSR)
    mov     ecx, eax
    mov     eax, esi
    mul     dword ptr [esp+16]          ; LOWORD(DVSR)
    add     edx, ecx
    jmp     short advrm_L2
advrm_L1:
    mov     ecx, eax
    mov     ebx, dword ptr [esp+16]     ; LOWORD(DVSR)
    mov     edx, dword ptr [esp+12]     ; HIWORD(DVND)
    mov     eax, dword ptr [esp+8]      ; LOWORD(DVND)
advrm_L3:
    shr     ecx, 1
    rcr     ebx, 1
    shr     edx, 1
    rcr     eax, 1
    or      ecx, ecx
    jnz     short advrm_L3
    div     ebx
    mov     esi, eax
    mul     dword ptr [esp+20]          ; HIWORD(DVSR)
    mov     ecx, eax
    mov     eax, dword ptr [esp+16]     ; LOWORD(DVSR)
    mul     esi
    add     edx, ecx
    jc      short advrm_L4
    cmp     edx, dword ptr [esp+12]     ; HIWORD(DVND)
    ja      short advrm_L4
    jb      short advrm_L5
    cmp     eax, dword ptr [esp+8]      ; LOWORD(DVND)
    jbe     short advrm_L5
advrm_L4:
    dec     esi
    sub     eax, dword ptr [esp+16]     ; LOWORD(DVSR)
    sbb     edx, dword ptr [esp+20]     ; HIWORD(DVSR)
advrm_L5:
    xor     ebx, ebx
advrm_L2:
    sub     eax, dword ptr [esp+8]      ; LOWORD(DVND)
    sbb     edx, dword ptr [esp+12]     ; HIWORD(DVND)
    neg     edx
    neg     eax
    sbb     edx, 0
    mov     ecx, edx
    mov     edx, ebx
    mov     ebx, ecx
    mov     ecx, eax
    mov     eax, esi
    pop     esi
    ret     16
__aulldvrm ENDP

; ============================================================================
; __allshl — 64 << CL (有/无符号同). 值 EDX:EAX, 计数 CL → EDX:EAX. 搬自 llshl.asm.
; ============================================================================
PUBLIC __allshl
__allshl PROC
    cmp     cl, 64
    jae     short ashl_zero
    cmp     cl, 32
    jae     short ashl_more32
    shld    edx, eax, cl
    shl     eax, cl
    ret
ashl_more32:
    mov     edx, eax
    xor     eax, eax
    and     cl, 31
    shl     edx, cl
    ret
ashl_zero:
    xor     eax, eax
    xor     edx, edx
    ret
__allshl ENDP

; ============================================================================
; __allshr — 有符号 64 >> CL (算术). 搬自 llshr.asm.
; ============================================================================
PUBLIC __allshr
__allshr PROC
    cmp     cl, 64
    jae     short ashr_sign
    cmp     cl, 32
    jae     short ashr_more32
    shrd    eax, edx, cl
    sar     edx, cl
    ret
ashr_more32:
    mov     eax, edx
    sar     edx, 31
    and     cl, 31
    sar     eax, cl
    ret
ashr_sign:
    sar     edx, 31
    mov     eax, edx
    ret
__allshr ENDP

; ============================================================================
; __aullshr — 无符号 64 >> CL (逻辑). 搬自 ullshr.asm.
; ============================================================================
PUBLIC __aullshr
__aullshr PROC
    cmp     cl, 64
    jae     short aushr_zero
    cmp     cl, 32
    jae     short aushr_more32
    shrd    eax, edx, cl
    shr     edx, cl
    ret
aushr_more32:
    mov     eax, edx
    xor     edx, edx
    and     cl, 31
    shr     eax, cl
    ret
aushr_zero:
    xor     eax, eax
    xor     edx, edx
    ret
__aullshr ENDP

; ============================================================================
; __ftol2 — double (在 x87 ST(0)) → 截断 int64 EDX:EAX, 消耗 ST(0).
; ============================================================================
PUBLIC __ftol2
PUBLIC __ftol2_sse
__ftol2 PROC
__ftol2_sse = __ftol2
    push    ebp
    mov     ebp, esp
    sub     esp, 16
    fnstcw  word ptr [ebp-10]           ; 保存控制字
    movzx   eax, word ptr [ebp-10]
    or      eax, 0C00h                  ; RC=11 截断向零
    mov     word ptr [ebp-12], ax
    fldcw   word ptr [ebp-12]
    fistp   qword ptr [ebp-8]           ; 截断存 int64, 弹 ST(0)
    fldcw   word ptr [ebp-10]           ; 恢复控制字
    mov     eax, dword ptr [ebp-8]
    mov     edx, dword ptr [ebp-4]
    mov     esp, ebp
    pop     ebp
    ret
__ftol2 ENDP

; ============================================================================
; __ftoul2 — double (在 x87 ST(0), >=0) → 截断 uint64 EDX:EAX, 消耗 ST(0).
; ============================================================================
PUBLIC __ftoul2
PUBLIC __ftoul2_legacy
__ftoul2 PROC
__ftoul2_legacy = __ftoul2
    push    ebp
    mov     ebp, esp
    sub     esp, 16
    fnstcw  word ptr [ebp-10]
    movzx   eax, word ptr [ebp-10]
    or      eax, 0C00h
    mov     word ptr [ebp-12], ax
    fldcw   word ptr [ebp-12]           ; 截断模式
    fld     qword ptr [__dream_two63]   ; ST0=2^63, ST1=value
    fcomip  st(0), st(1)                ; 比较 2^63 与 value, 弹 2^63
    jbe     short ftoul2_big            ; 2^63 <= value → big
    fistp   qword ptr [ebp-8]           ; value < 2^63 直接截断
    fldcw   word ptr [ebp-10]
    mov     eax, dword ptr [ebp-8]
    mov     edx, dword ptr [ebp-4]
    jmp     short ftoul2_done
ftoul2_big:
    fsub    qword ptr [__dream_two63]   ; value - 2^63
    fistp   qword ptr [ebp-8]
    fldcw   word ptr [ebp-10]
    mov     eax, dword ptr [ebp-8]
    mov     edx, dword ptr [ebp-4]
    or      edx, 80000000h              ; 加回 2^63 (置 bit63)
ftoul2_done:
    mov     esp, ebp
    pop     ebp
    ret
__ftoul2 ENDP

; ============================================================================
; __dtol3 — double (xmm0) → 截断 int64 EDX:EAX.
; ============================================================================
PUBLIC __dtol3
__dtol3 PROC
    push    ebp
    mov     ebp, esp
    sub     esp, 16
    movsd   qword ptr [ebp-8], xmm0
    fld     qword ptr [ebp-8]
    fnstcw  word ptr [ebp-10]
    movzx   eax, word ptr [ebp-10]
    or      eax, 0C00h
    mov     word ptr [ebp-12], ax
    fldcw   word ptr [ebp-12]
    fistp   qword ptr [ebp-8]
    fldcw   word ptr [ebp-10]
    mov     eax, dword ptr [ebp-8]
    mov     edx, dword ptr [ebp-4]
    mov     esp, ebp
    pop     ebp
    ret
__dtol3 ENDP

; ============================================================================
; __dtoul3 — double (xmm0, >=0) → 截断 uint64 EDX:EAX.
; ============================================================================
PUBLIC __dtoul3
PUBLIC __dtoul3_legacy
__dtoul3 PROC
__dtoul3_legacy = __dtoul3
    push    ebp
    mov     ebp, esp
    sub     esp, 16
    movsd   qword ptr [ebp-8], xmm0
    fld     qword ptr [ebp-8]           ; ST0 = value
    fnstcw  word ptr [ebp-10]
    movzx   eax, word ptr [ebp-10]
    or      eax, 0C00h
    mov     word ptr [ebp-12], ax
    fldcw   word ptr [ebp-12]           ; 截断模式
    fld     qword ptr [__dream_two63]   ; ST0=2^63, ST1=value
    fcomip  st(0), st(1)                ; 比较 2^63 与 value, 弹 2^63
    jbe     short dtoul_big             ; 2^63 <= value → big
    fistp   qword ptr [ebp-8]           ; value < 2^63 直接截断
    fldcw   word ptr [ebp-10]
    mov     eax, dword ptr [ebp-8]
    mov     edx, dword ptr [ebp-4]
    jmp     short dtoul_done
dtoul_big:
    fsub    qword ptr [__dream_two63]   ; value - 2^63
    fistp   qword ptr [ebp-8]
    fldcw   word ptr [ebp-10]
    mov     eax, dword ptr [ebp-8]
    mov     edx, dword ptr [ebp-4]
    or      edx, 80000000h              ; 加回 2^63 (置 bit63)
dtoul_done:
    mov     esp, ebp
    pop     ebp
    ret
__dtoul3 ENDP

; ============================================================================
; __ftol3 — float (xmm0) → 截断 int64 EDX:EAX.
; ============================================================================
PUBLIC __ftol3
__ftol3 PROC
    push    ebp
    mov     ebp, esp
    sub     esp, 16
    movss   dword ptr [ebp-8], xmm0
    fld     dword ptr [ebp-8]           ; float → ST(0) (80 位, 精确)
    fnstcw  word ptr [ebp-10]
    movzx   eax, word ptr [ebp-10]
    or      eax, 0C00h                  ; RC=11 截断向零
    mov     word ptr [ebp-12], ax
    fldcw   word ptr [ebp-12]
    fistp   qword ptr [ebp-8]
    fldcw   word ptr [ebp-10]
    mov     eax, dword ptr [ebp-8]
    mov     edx, dword ptr [ebp-4]
    mov     esp, ebp
    pop     ebp
    ret
__ftol3 ENDP

; ============================================================================
; __ftoul3 — float (xmm0, >=0) → 截断 uint64 EDX:EAX.
; ============================================================================
PUBLIC __ftoul3
PUBLIC __ftoul3_legacy
__ftoul3 PROC
__ftoul3_legacy = __ftoul3
    push    ebp
    mov     ebp, esp
    sub     esp, 16
    movss   dword ptr [ebp-8], xmm0
    fld     dword ptr [ebp-8]           ; ST0 = value
    fnstcw  word ptr [ebp-10]
    movzx   eax, word ptr [ebp-10]
    or      eax, 0C00h
    mov     word ptr [ebp-12], ax
    fldcw   word ptr [ebp-12]           ; 截断模式
    fld     qword ptr [__dream_two63]   ; ST0=2^63, ST1=value
    fcomip  st(0), st(1)                ; 比较 2^63 与 value, 弹 2^63
    jbe     short ftoul_big             ; 2^63 <= value → big
    fistp   qword ptr [ebp-8]           ; value < 2^63 直接截断
    fldcw   word ptr [ebp-10]
    mov     eax, dword ptr [ebp-8]
    mov     edx, dword ptr [ebp-4]
    jmp     short ftoul_done
ftoul_big:
    fsub    qword ptr [__dream_two63]   ; value - 2^63
    fistp   qword ptr [ebp-8]
    fldcw   word ptr [ebp-10]
    mov     eax, dword ptr [ebp-8]
    mov     edx, dword ptr [ebp-4]
    or      edx, 80000000h              ; 加回 2^63 (置 bit63)
ftoul_done:
    mov     esp, ebp
    pop     ebp
    ret
__ftoul3 ENDP

; ============================================================================
; __ltod3 — 有符号 int64 (EDX=hi, ECX=lo) → double xmm0.
; ============================================================================
PUBLIC __ltod3
__ltod3 PROC
    push    edx                         ; [esp+4]=hi
    push    ecx                         ; [esp]=lo  → 内存 [lo][hi] = 小端 int64
    fild    qword ptr [esp]             ; 有符号 int64 → ST(0), 精确
    fstp    qword ptr [esp]             ; → double
    movsd   xmm0, qword ptr [esp]
    add     esp, 8
    ret
__ltod3 ENDP

; ============================================================================
; __ultod3 — 无符号 int64 (EDX=hi, ECX=lo) → double xmm0.
;   纯 SSE2 双通道魔法数精确单次舍入 (完全不碰 x87 栈与 FPCW 精度控制字):
;     X = 2^52 + lo (精确 double), Y = 2^84 + hi*2^32 (精确 double)
;     Y_sub = Y - (2^84 + 2^52) = hi*2^32 - 2^52 (对任意 32 位 hi 均精确无损)
;     result = Y_sub + X (单条 addsd 按 MXCSR 对真实值 u 做唯一一次 IEEE-754 舍入)
; ============================================================================
PUBLIC __ultod3
__ultod3 PROC
    sub     esp, 16
    mov     dword ptr [esp], ecx
    mov     dword ptr [esp+4], 43300000h
    mov     dword ptr [esp+8], edx
    mov     dword ptr [esp+12], 45300000h
    movsd   xmm0, qword ptr [esp+8]
    subsd   xmm0, qword ptr [__dream_ultod_bias]
    addsd   xmm0, qword ptr [esp]
    add     esp, 16
    ret
__ultod3 ENDP

; ============================================================================
; __ltof3 — 有符号 int64 (EDX=hi, ECX=lo) → float xmm0.
; ============================================================================
PUBLIC __ltof3
__ltof3 PROC
    push    edx                         ; [esp+4]=hi
    push    ecx                         ; [esp]=lo  → 内存 [lo][hi] = 小端 int64
    fild    qword ptr [esp]             ; 有符号 int64 → ST(0), 精确
    fstp    dword ptr [esp]             ; → float (当前舍入模式, 默认近偶)
    movss   xmm0, dword ptr [esp]
    add     esp, 8
    ret
__ltof3 ENDP

; ============================================================================
; __ultof3 — 无符号 int64 (EDX=hi, ECX=lo) → float xmm0.
; ============================================================================
PUBLIC __ultof3
__ultof3 PROC
    push    edx                         ; [esp+4]=hi (寄存器都不动, 只改栈上这份)
    push    ecx                         ; [esp]=lo
    test    edx, edx
    jns     short ultof_cvt
    shr     dword ptr [esp+4], 1        ; hi >>= 1, CF = hi 的 bit0
    rcr     dword ptr [esp], 1          ; lo = (CF << 31) | (lo >> 1), CF = 原 lo 的 bit0 (粘滞位)
    jnc     short ultof_half
    or      dword ptr [esp], 1          ; v = (u >> 1) | (u & 1)
ultof_half:
    fild    qword ptr [esp]             ; v < 2^63, 精确
    fstp    dword ptr [esp]             ; 单次舍入到 float
    movss   xmm0, dword ptr [esp]
    addss   xmm0, xmm0                  ; ×2, 精确 (结果 <= 2^64)
    add     esp, 8
    ret
ultof_cvt:
    fild    qword ptr [esp]
    fstp    dword ptr [esp]
    movss   xmm0, dword ptr [esp]
    add     esp, 8
    ret
__ultof3 ENDP

; ============================================================================
; __alloca_probe_16 / __alloca_probe_8 — 对齐 _alloca 栈分配辅助例程 (搬自 CRT alloca16.asm)
;   入口 EAX = 请求字节数; 调整 EAX 使返回给调用方的 ESP 满足 16 / 8 字节对齐后跳入 __chkstk.
; ============================================================================
PUBLIC __alloca_probe_16
__alloca_probe_16 PROC
    push    ecx
    lea     ecx, [esp+8]                ; 调用方 call 前的原始 ESP
    sub     ecx, eax                    ; 未对齐的新栈顶
    and     ecx, 0Fh                    ; 向下对齐到 16B 需补齐的字节数
    add     eax, ecx                    ; 补进分配尺寸
    sbb     ecx, ecx                    ; 若加法回绕 (CF=1) 则 ecx = -1
    or      eax, ecx                    ; 回绕时饱和为 0xFFFFFFFF 交由 __chkstk 钳 0 触发保护页
    pop     ecx
    jmp     __chkstk
__alloca_probe_16 ENDP

PUBLIC __alloca_probe_8
__alloca_probe_8 PROC
    push    ecx
    lea     ecx, [esp+8]
    sub     ecx, eax
    and     ecx, 07h
    add     eax, ecx
    sbb     ecx, ecx
    or      eax, ecx
    pop     ecx
    jmp     __chkstk
__alloca_probe_8 ENDP

; ============================================================================
; __chkstk — x86 栈探测. 入口 EAX=帧大小; 逐页摸到目标深度让 guard 提交.
; ============================================================================
PUBLIC __chkstk
PUBLIC __alloca_probe
__chkstk PROC
__alloca_probe = __chkstk
    push    ecx
    lea     ecx, [esp+8-4]              ; 调用方 TOS + ret 槽
    sub     ecx, eax                    ; 新 TOS
    sbb     eax, eax                    ; 0 / ~0 (wraparound 检测)
    not     eax
    and     ecx, eax                    ; wraparound → 0
    mov     eax, esp
    and     eax, 0FFFFF000h             ; 下对齐到页
cs_loop:
    cmp     ecx, eax
    jb      short cs_probe
    mov     eax, ecx
    pop     ecx
    xchg    esp, eax
    mov     eax, dword ptr [eax]        ; 取返址
    mov     dword ptr [esp], eax        ; 放到新 TOS
    ret
cs_probe:
    sub     eax, 1000h
    test    dword ptr [eax], eax        ; 摸页
    jmp     short cs_loop
__chkstk ENDP

; ============================================================================
; _Dream_Setjmp / _Dream_Longjmp — Windows x86 cdecl 非局部跳转
;   [esp+4] = env, _Dream_Longjmp 的 [esp+8] = val.
;   保存 EBX, EBP, EDI, ESI, post-ret ESP (entry_esp + 4, 调用方紧接着执行 add esp, 4), EIP ([esp]), MXCSR, FPCW.
; ============================================================================
PUBLIC _Dream_Setjmp
_Dream_Setjmp PROC
    mov     ecx, dword ptr [esp+4]
    mov     dword ptr [ecx+00h], ebx
    mov     dword ptr [ecx+04h], ebp
    mov     dword ptr [ecx+08h], edi
    mov     dword ptr [ecx+0Ch], esi
    lea     edx, [esp+4]
    mov     dword ptr [ecx+10h], edx
    mov     edx, dword ptr [esp]
    mov     dword ptr [ecx+14h], edx
    stmxcsr dword ptr [ecx+18h]
    fnstcw  word ptr  [ecx+1Ch]
    xor     eax, eax
    ret
_Dream_Setjmp ENDP

PUBLIC _Dream_Longjmp
_Dream_Longjmp PROC
    mov     ecx, dword ptr [esp+4]
    mov     eax, dword ptr [esp+8]
    test    eax, eax
    jnz     short dlj86_nonzero
    mov     eax, 1
dlj86_nonzero:
    mov     ebx, dword ptr [ecx+00h]
    mov     ebp, dword ptr [ecx+04h]
    mov     edi, dword ptr [ecx+08h]
    mov     esi, dword ptr [ecx+0Ch]
    ldmxcsr dword ptr [ecx+18h]
    fnclex
    fldcw   word ptr  [ecx+1Ch]
    mov     edx, dword ptr [ecx+14h]
    mov     esp, dword ptr [ecx+10h]
    jmp     edx
_Dream_Longjmp ENDP

END
