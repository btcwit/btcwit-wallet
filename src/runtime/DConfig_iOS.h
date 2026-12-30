//
//  DConfig_iOS.h
//
//  Created by BTCWit Contributors on 06/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//

#pragma once

//Platform
//#define BUILD_FOR_ARMV7  0
//#define BUILD_FOR_ARMV7S 0
//#define BUILD_FOR_ARM64  0
//#define BUILD_FOR_X64	 1

#if defined(__arm__) && defined(__ARM_ARCH) && (__ARM_ARCH == 7) && defined(__ARM_ARCH_7A) && (__ARM_ARCH_7A == 1)
#define BUILD_FOR_ARMV7 1
#elif defined(__arm__) && defined(__ARM_ARCH) && (__ARM_ARCH == 7) && defined(__ARM_ARCH_7S) && (__ARM_ARCH_7S == 1)
#define BUILD_FOR_ARMV7S 1
#elif defined(__arm64__) || defined(__aarch64__)
#define BUILD_FOR_ARM64 1
#elif defined(__amd64__) || defined(__x86_64__)
#define BUILD_FOR_X64 1
#endif

//64 bit
#if (defined(BUILD_FOR_ARM64) && (BUILD_FOR_ARM64 == 1)) || (defined(BUILD_FOR_X64) && (BUILD_FOR_X64 == 1))
#define TARGET_64BIT 1
#endif

//Call Conventions
#define DX86_CCALL
#define DX86_STDCALL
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

//iOS Versions

//Header
//#include <sys/epoll.h>    //for epoll API


//stdarg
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
