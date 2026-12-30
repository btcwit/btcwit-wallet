//
//  DConfig_Linux.h
//
//  Created by BTCWit Contributors on 06/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//

#pragma once

//Platform
#if defined(__x86_64__) || defined(__amd64__)
#define BUILD_FOR_X64 1
#elif defined(__aarch64__) || defined(__arm64__)
#define BUILD_FOR_ARM64 1
#elif defined(__i386__)
#define BUILD_FOR_X86 1
#elif defined(__arm__)
#define BUILD_FOR_ARM 1
#elif defined(__mips64)
#define BUILD_FOR_MIPS64 1
#elif defined(__mips__)
#define BUILD_FOR_MIPS 1
#endif

#if defined(__LP64__) || defined(_LP64) || defined(__x86_64__) || defined(__aarch64__) || defined(__mips64)
#define TARGET_64BIT 1
#endif

//Call Conventions
#define DX86_STDCALL
#define DX86_CCALL
#define DCALL_NAKED

//Export
#define DAPI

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

//Linux Versions


// ── POSIX / C 库系统头不在此 include (目标1 纯度: DConfig 零平台头) ──
// sys/types|stat|termios|ioctl|epoll|mman|select|syscall / fcntl / unistd / poll /
// signal / pthread / time + stdio/stdlib/stddef/string 全部移到 Base/DAPI_Unix.h —— 只有
// 真正调 POSIX API 的 .cpp (经 DAPI_Native.h) 才看到, 不再经 DConfig.h → DTypes.h 漏给
// 每个翻译单元。详见 runtime design notes。


#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#ifndef _XOPEN_SOURCE
#if defined(SOLARIS)  // Solaris 10
#define _XOPEN_SOURCE 600
#else
#define _XOPEN_SOURCE 700
#endif
#endif

#define D_MAXLINE 4096  // max line length

//Default file access permissions. 直接八进制 (不依赖 <sys/stat.h> 的 S_I*)。
#define FILE_MODE 0644  // = S_IRUSR|S_IWUSR|S_IRGRP|S_IROTH
#define DIR_MODE 0755   // = FILE_MODE|S_IXUSR|S_IXGRP|S_IXOTH
typedef void Sigfunc(int);  // for signal handlers

//stdarg —— 编译器内建 va_list, 0 头文件 (不再 #include <stdarg.h>)。
// __builtin_va_* 是 GCC/Clang 原生内建 (va_list 本就是 __builtin_va_list 的别名)。
typedef __builtin_va_list DVAList;
#define D_VA_Start(ap, v) __builtin_va_start(ap, v)
#define D_VA_Arg(ap, t) __builtin_va_arg(ap, t)
#define D_VA_End(ap) __builtin_va_end(ap)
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
