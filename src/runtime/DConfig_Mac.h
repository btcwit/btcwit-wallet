//
//  DConfig_Mac.h
//
//  Created by BTCWit Contributors on 09/27/2017 for Dream.
//  Copyright 2017. All rights reserved.
//

#pragma once

//Platform
#if defined(__aarch64__) || defined(__arm64__)
#define BUILD_FOR_ARM64 1
#elif defined(__x86_64__) || defined(__amd64__)
#define BUILD_FOR_X64 1
#endif

//Call Conventions
#define DX86_CCALL
#define DX86_STDCALL
#define DCALL_NAKED

//Export
#define DAPI

#define TARGET_64BIT 1

//Attribute
#ifndef D_NO_RETURN
#define D_NO_RETURN __attribute__((noreturn))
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

// ── POSIX / C 库系统头不在此 include (DConfig 零平台头, 系统头统一收拢到 Base/DAPI_Unix.h) ──

//stdarg.h
typedef __builtin_va_list DVAList;
#define D_VA_Start(ap, param) __builtin_va_start(ap, param)
#define D_VA_End(ap) __builtin_va_end(ap)
#define D_VA_Arg(ap, type) __builtin_va_arg(ap, type)
#define D_VA_Copy(dst, src) __builtin_va_copy(dst, src)

//Line
#define D_LINE '\n'
#define D_LINES "\n"

//File
typedef int DFileHandle;
#define D_INVALID_FILE -1

//Path
#define D_PATH_SLASH '/'
#define DW_PATH_SLASH u'/'
#define D_PATH_SLASHS "/"
#define DW_PATH_SLASHS u"/"

//Socket
typedef int DSocket;
#define D_INVALID_SOCKET (-1)
