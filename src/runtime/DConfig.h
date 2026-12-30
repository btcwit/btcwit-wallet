//
//  DConfig.h
//
//  Created by BTCWit Contributors on 06/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//

#pragma once

//Platforms
#if defined(_MSC_VER) || defined(_WIN32)
#define BUILD_FOR_WINDOWS 1
#elif defined(__APPLE__) && defined(__ENVIRONMENT_IPHONE_OS_VERSION_MIN_REQUIRED__)
#define BUILD_FOR_IOS 1
#elif defined(__APPLE__)
#define BUILD_FOR_MAC 1
#elif defined(__ANDROID__)
#define BUILD_FOR_ANDROID 1
#elif defined(__linux__) || defined(__unix__) || defined(__POSIX__)
#define BUILD_FOR_LINUX 1
#else
#error "Dream: Unsupported target platform"
#endif

// 编译器族 (与平台正交). Base 之外的模块要区分编译器 (intrinsic / 告警 pragma / 属性拼写) 只许用这三个,
// 不直接写 _MSC_VER / __clang__ / __GNUC__ (2026-09 收平台宏泄漏时加). clang-cl 归 CLANG (builtins 可用).
#if defined(__clang__)
#define D_CC_CLANG 1
#elif defined(_MSC_VER)
#define D_CC_MSVC 1
#elif defined(__GNUC__)
#define D_CC_GCC 1
#endif

// 目标 CPU 架构族 (与平台正交). 注意 MSVC 在 Windows ARM64EC 下同时定义 _M_ARM64EC 与 _M_X64,
// 因此 D_ARCH_X64 必须显式排除 _M_ARM64EC; D_ARCH_ARM64 仅标记纯正 AArch64 NEON/Crypto 可直编环境。
#if (defined(__x86_64__) || defined(_M_X64)) && !defined(_M_ARM64EC)
#define D_ARCH_X64 1
#define D_ARCH_X86_ANY 1
#elif defined(__i386__) || defined(_M_IX86)
#define D_ARCH_X86 1
#define D_ARCH_X86_ANY 1
#elif defined(__aarch64__) || defined(_M_ARM64)
#define D_ARCH_ARM64 1
#elif defined(_M_ARM64EC)
#define D_ARCH_ARM64EC 1
#endif

// NULL 托底 —— Dream 自研, 不再依赖 windows.h / <stddef.h> 提供 NULL。平台头从
// DConfig 全部移到 Base 的 DAPI_Win.h / DAPI_Unix.h 后, 这里给整库兜底 NULL。
// 后续平台头若也定义 NULL (带 #ifndef 守卫) 不冲突。
#ifndef NULL
#define NULL 0
#endif

//Windows
#if defined(BUILD_FOR_WINDOWS)
#include "DConfig_Win.h"
#endif

//iOS
#if defined(BUILD_FOR_IOS)
#include "DConfig_iOS.h"
#endif

//Android
#if defined(BUILD_FOR_ANDROID)
#include "DConfig_Android.h"
#endif

//Mac
#if defined(BUILD_FOR_MAC)
#include "DConfig_Mac.h"
#endif

//Linux
#if defined(BUILD_FOR_LINUX)
#include "DConfig_Linux.h"
#endif

// size_t 托底 (GCC/Clang) —— 不再靠 <stddef.h> 透传。__SIZE_TYPE__ 是编译器内建的
// size_t 底层类型, 与 <stddef.h> / 平台头里的 size_t 定义完全一致 (后续 .cpp include
// <stddef.h> 时是同型 typedef, C++ 允许重复)。MSVC 走 <vadefs.h> 提供的 size_t, 跳过。
#if !defined(_MSC_VER)
typedef __SIZE_TYPE__ size_t;
#endif

// 统一跨平台编译器提示与对齐宏 (各平台头若已定义则保留)
#ifndef D_FORCE_INLINE
#if defined(_MSC_VER) && !defined(__clang__)
#define D_FORCE_INLINE __forceinline
#elif defined(__GNUC__) || defined(__clang__)
#define D_FORCE_INLINE inline __attribute__((always_inline))
#else
#define D_FORCE_INLINE inline
#endif
#endif

#ifndef D_NO_INLINE
#if defined(_MSC_VER) && !defined(__clang__)
#define D_NO_INLINE __declspec(noinline)
#elif defined(__GNUC__) || defined(__clang__)
#define D_NO_INLINE __attribute__((noinline))
#else
#define D_NO_INLINE
#endif
#endif

#ifndef D_LIKELY
#if defined(__GNUC__) || defined(__clang__)
#define D_LIKELY(x) __builtin_expect(!!(x), 1)
#define D_UNLIKELY(x) __builtin_expect(!!(x), 0)
#else
#define D_LIKELY(x) (x)
#define D_UNLIKELY(x) (x)
#endif
#endif

#ifndef D_ALIGN
#if defined(_MSC_VER) && !defined(__clang__)
#define D_ALIGN(x) __declspec(align(x))
#else
#define D_ALIGN(x) __attribute__((aligned(x)))
#endif
#endif

#ifndef DAlignOf
#define DAlignOf(x) alignof(x)
#endif

#ifndef D_ALIGN_BEST
#define D_ALIGN_BEST D_ALIGN(64)
#endif

#ifndef D_PAGESIZE
#define D_PAGESIZE (4 * 1024)
#endif

#if !defined(D_LITTLE_ENDIAN) && !defined(D_BIG_ENDIAN)
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
#define D_BIG_ENDIAN 1
#else
#define D_LITTLE_ENDIAN 1
#endif
#endif

//Version
#define D_LIBNAME "Dream"
#define D_LIBVER "1.0.51"
#define D_LIBVERNO 0x010033  // 每段使用一个字节 (major.minor.patch)，单调递增
#define D_LIBVER_MAJOR 1
#define D_LIBVER_MINOR 0
#define D_LIBVER_REVISION 51
#define D_LIBVER_SUBREVISION 0
