//
//  DConfig_Win.h
//
//  Created by BTCWit Contributors on 06/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//

#pragma once

// Windows 下的子平台架构，支持 X86 / X64 / ARM64 / ARM / IA64
#if defined(_M_IX86)
#define BUILD_FOR_X86 1
#elif defined(_M_X64) || defined(_M_AMD64)
#define BUILD_FOR_X64 1
#elif defined(_M_ARM64) || defined(_M_ARM64EC)
#define BUILD_FOR_ARM64 1
#elif defined(_M_ARM)
#define BUILD_FOR_ARM 1
#elif defined(_M_IA64)
#define BUILD_FOR_IA64 1
#endif

// 是否是 64位
#if defined(_WIN64) || defined(_M_X64) || defined(_M_AMD64) || defined(_M_ARM64) || defined(_M_ARM64EC)
#define TARGET_64BIT 1
#endif

// 内存页面的大小 (必须带外层括号防算术优先级错误)
#if defined(_M_IA64)
#define D_PAGESIZE (8 * 1024)  //8k
#else
#define D_PAGESIZE (4 * 1024)  //4k
#endif

// 调用约定，只适用于X86
#define DX86_STDCALL __stdcall        //small when many places call it. R2L_CALLEE_RETN
#define DX86_CCALL __cdecl            //default. R2L_CALLER_ADDESP
#define DX86_FASTCALL __fastcall      //R2L using ecx and edx for v1 and v2
#define DX86_THISCALL __thiscall      //member functions. R2L_USING_ECX
#define DX86_NAKED __declspec(naked)  //No prolog and epilog


// declspec
///////////////////////////////////////////////////////////////////////////////
// __declspec(novtable) is used on a class declaration to prevent the vtable
// pointer from being initialized in the constructor and destructor for the
// class.  This has many benefits because the linker can now eliminate the
// vtable and all the functions pointed to by the vtable.  Also, the actual
// constructor and destructor code are now smaller.
///////////////////////////////////////////////////////////////////////////////
// This should only be used on a class that is not directly createable but is
// rather only used as a base class.  Additionally, the constructor and
// destructor (if provided by the user) should not call anything that may cause
// a virtual function call to occur back on the object.
///////////////////////////////////////////////////////////////////////////////
// By default, the wizards will generate new ATL object classes with this
// attribute (through the ATL_NO_VTABLE macro).  This is normally safe as long
// the restriction mentioned above is followed.  It is always safe to remove
// this macro from your class, so if in doubt, remove it.
///////////////////////////////////////////////////////////////////////////////
#define D_NO_VTABLE __declspec(novtable)
#define D_LINK_ONCE __declspec(selectany)
#define D_NO_THROW __declspec(nothrow)
#define D_ALIGN(x) __declspec(align(x))
#define D_ALIGN_BEST D_ALIGN(64)

#if defined(D_EXPORT_DLL) || defined(DREAMDLL_EXPORTS)  // building Dream shared DLL
#define DAPI __declspec(dllexport)
#elif defined(D_BUILD_DLL)  // consuming Dream shared DLL
#define DAPI __declspec(dllimport)
#else
#ifndef D_SOURCE_MODE
#define D_SOURCE_MODE  // Default static/source mode
#endif
#define DAPI
#endif

#if defined(D_SOURCE_MODE) || defined(_LIB)
#undef DAPI
#define DAPI
#endif

// Attribute
#ifndef D_NO_RETURN
#define D_NO_RETURN __declspec(noreturn)
#endif

#ifdef __has_attribute
#define D_HAS_ATTRIBUTE(x) __has_attribute(x)
#else
#define D_HAS_ATTRIBUTE(x) 0
#endif

#ifndef D_UNUSED_ATTR
#if D_HAS_ATTRIBUTE(unused)
#define D_UNUSED_ATTR __attribute__((unused))
#else
#define D_UNUSED_ATTR
#endif
#endif


// Always compile using Unicode
#ifndef UNICODE
#define UNICODE
#endif

// When using Unicode Windows functions, use Unicode C-Runtime functions too.
#ifdef UNICODE
#ifndef _UNICODE
#define _UNICODE
#endif
#endif

// 编译警告消除
#define DWARNING_SUPPRESS(x) __pragma(warning(push)) __pragma(warning(disable : x))
#define DWARNING_UNSUPPRESS() __pragma(warning(pop))

// Used inside COM methods that do not want to throw
#ifndef DENSURE_RETURN_VAL
#define DENSURE_RETURN_VAL(expr, val) \
    do                                \
    {                                 \
        int condVal = !!(expr);       \
        DAssert(condVal);             \
        if (!(condVal)) return val;   \
    } while (0)
#endif  // DENSURE_RETURN_VAL

// GET_X_LPARAM / GET_Y_LPARAM 不在此定义 —— 它们由 <windowsx.h> 提供 (窗口过程解码
// 鼠标坐标用)。Dream 源码未直接用到; 需要的 Win-UI 代码 include <windowsx.h> 即可。
// (旧版在此自定义会与 windowsx.h 的定义冲突 → C4005 宏重定义。)

// ── Win SDK 头不在此 include (目标1 纯度: DConfig 零平台头) ──
// SDKDDKVer / winsock2 / windows / Tlhelp32 / Sddl / Psapi / shlobj / shellapi
// + STRICT + `#undef Yield` + shlobj 的 4091 warning-disable 全部收拢到
// Base/DAPI_Win.h —— 只有真正调 Win32 API 的 .cpp (经 DAPI_Native.h) 才看到它们,
// 不再经 DConfig.h → DTypes.h 漏给每个翻译单元。详见 runtime design notes。

//stdarg —— 唯一保留的 include: <vadefs.h>。
// MSVC (cl) 不支持 GCC/Clang 的 __builtin_va_list, va_list 也没有干净的 header-free
// 形式 (va_arg 是 ABI 相关的指针算术, 手搓极易错且会打碎全部 printf)。<vadefs.h> 是
// **纯编译器 varargs 后端** (只声明 __crt_va_* 宏 + va_list 类型), 不引入 windows.h /
// 任何 CRT lib symbol / 平台 API, freestanding (DREAM_NO_CRT) 安全 —— 跟 GCC 的内建
// __builtin_va_list 同等地位。故作为 DConfig 唯一 include 例外保留 (类比 DSetjmp.h 的
// <setjmp.h> 豁免)。Unix 侧用 __builtin_va_list, 0 头文件。
#include <vadefs.h>
typedef char* DVAList;
#define D_VA_Start __crt_va_start
#define D_VA_Arg __crt_va_arg
#define D_VA_End __crt_va_end
// MSVC CRT 没有专用 copy 宏；DVAList 是 char*，简单赋值即可。
#define D_VA_Copy(dst, src) ((dst) = (src))

//alignof
#define DAlignOf(x) __alignof(x)

//Line
#define D_LINE '\n'
#define D_LINES "\r\n"

//File — opaque (void* ≡ Win HANDLE); 不再依赖 windows.h, 平台头进 DAPI_Win.h
typedef void* DFileHandle;
#define D_INVALID_FILE ((void*)-1)  // ≡ INVALID_HANDLE_VALUE

//Path
#define D_PATH_SLASH '\\'
#define DW_PATH_SLASH u'\\'
#define D_PATH_SLASHS "\\"
#define DW_PATH_SLASHS u"\\"

//Socket — opaque 指针宽 (≡ Win SOCKET / UINT_PTR); 不依赖 winsock2.h
#if defined(TARGET_64BIT)
typedef unsigned long long DSocket;
#else
typedef unsigned int DSocket;
#endif
#define D_INVALID_SOCKET ((DSocket)~(DSocket)0)  // ≡ INVALID_SOCKET
