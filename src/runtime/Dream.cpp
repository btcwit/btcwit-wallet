//
//  Dream.cpp
//
//  Created by BTCWit Contributors on 29/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//

#include "Dream.h"
#include "Base/DAPI_Native.h"  // PrintConfig 打印的 Mac/iOS/Android SDK 版本宏
                               // (__MAC_OS_X_VERSION_* / __IPHONE_OS_VERSION_* / __NDK_*)
                               // 旧由 DConfig_*.h 透传 Availability/ndk-version 头, 现走 DAPI_Unix.h

DCStr Dream::GetVersion()
{
    return D_LIBVER;
}

DUInt32 Dream::GetVersionNumber()
{
    return D_LIBVERNO;
}

DUInt32 Dream::GetCompileFlags()
{
    DUInt32 flags = 0;

#if defined(_DEBUG) || !defined(NDEBUG)
    flags += 1;
#endif

#if defined(TARGET_64BIT) && (TARGET_64BIT == 1)
    flags += 1 << 1;
#endif

#if defined(BUILD_FOR_WINDOWS)
    flags += 1 << 2;
#endif

#if defined(BUILD_FOR_IOS) && (BUILD_FOR_IOS == 1)
    flags += 1 << 3;
#endif

#if defined(BUILD_FOR_ANDROID) && (BUILD_FOR_ANDROID == 1)
    flags += 1 << 4;
#endif

#if defined(BUILD_FOR_MAC) && (BUILD_FOR_MAC == 1)
    flags += 1 << 5;
#endif

#if defined(BUILD_FOR_LINUX) && (BUILD_FOR_LINUX == 1)
    flags += 1 << 6;
#endif

    return flags;
}

DVoid Dream::Init()
{
    //全局对象初始化时，会分配内存，一旦发现未初始化，就会自动Init()
    DMemAlloc::Init();
    DThread::Init();
    //DNet::Init();
}

DVoid Dream::Uninit()
{
    DMemAlloc::Uninit();
}

DVoid Dream::PrintConfig()
{
    DPrintf("%s %s\n", D_LIBNAME, D_LIBVER);

#if defined(BUILD_FOR_WINDOWS)
    DPrintf("It's Windows\n");
    DPrintf("SDK Version:0x%04X DDK Version:0x%08X\n", _WIN32_WINNT, NTDDI_VERSION);
    DPrintf("MSVC Version:%d(%d)\n", _MSC_VER, _MSC_FULL_VER);
#elif defined(BUILD_FOR_IOS) && (BUILD_FOR_IOS == 1)
    DPrintf("It's iOS\n");
    DPrintf("IPHONE_OS_VERSION_MIN_REQUIRED:%d\n", __IPHONE_OS_VERSION_MIN_REQUIRED);
    DPrintf("IPHONE_OS_VERSION_MAX_ALLOWED:%d\n", __IPHONE_OS_VERSION_MAX_ALLOWED);
    DPrintf("Foundation:%s\n", __VERSION__);
    DPrintf("CLang Version:%d.%d.%d\n", __clang_major__, __clang_minor__, __clang_patchlevel__);
#elif defined(BUILD_FOR_ANDROID) && (BUILD_FOR_ANDROID == 1)
    DPrintf("It's Android");
    DPrintf("NDK Version:%d.%d.%d API Level:%d", __NDK_MAJOR__, __NDK_MINOR__, __NDK_BUILD__, __ANDROID_API__);
    DPrintf("CLang Version:%d.%d.%d", __clang_major__, __clang_minor__, __clang_patchlevel__);
#elif defined(BUILD_FOR_MAC) && (BUILD_FOR_MAC == 1)
    DPrintf("It's MacOS\n");
    DPrintf("MAC_OS_X_VERSION_MIN_REQUIRED:%d\n", __MAC_OS_X_VERSION_MIN_REQUIRED);
    DPrintf("MAC_OS_X_VERSION_MAX_ALLOWED:%d\n", __MAC_OS_X_VERSION_MAX_ALLOWED);
    DPrintf("Foundation:%s\n", __VERSION__);
    DPrintf("CLang Version:%d.%d.%d\n", __clang_major__, __clang_minor__, __clang_patchlevel__);
#elif defined(BUILD_FOR_LINUX) && (BUILD_FOR_LINUX == 1)
    DPrintf("It's Linux\n");
#endif
}

DVoid Dream::PrintTypes()
{
#if defined(TARGET_64BIT) && (TARGET_64BIT == 1)
    DPrintf("it's 64 bit system\n");
#else
    DPrintf("it's 32 bit system\n");
#endif

    DPrintf("sizeof(DByte)=%u\n", DSizeOf(DByte));
    DPrintf("sizeof(DChar)=%u\n", DSizeOf(DChar));
    DPrintf("sizeof(DWChar)=%u\n", DSizeOf(DWChar));
    DPrintf("sizeof(DUChar)=%u\n", DSizeOf(DUChar));
    DPrintf("sizeof(DStr)=%u\n", DSizeOf(DStr));
    DPrintf("sizeof(DCStr)=%u\n", DSizeOf(DCStr));
    DPrintf("sizeof(DWStr)=%u\n", DSizeOf(DWStr));
    DPrintf("sizeof(DCWStr)=%u\n", DSizeOf(DCWStr));
    DPrintf("sizeof(DUStr)=%u\n", DSizeOf(DUStr));
    DPrintf("sizeof(DCUStr)=%u\n", DSizeOf(DCUStr));
    DPrintf("sizeof(DInt8)=%u\n", DSizeOf(DInt8));
    DPrintf("sizeof(DUInt8)=%u\n", DSizeOf(DUInt8));
    DPrintf("sizeof(DInt16)=%u\n", DSizeOf(DInt16));
    DPrintf("sizeof(DUInt16)=%u\n", DSizeOf(DUInt16));
    DPrintf("sizeof(DInt32)=%u\n", DSizeOf(DInt32));
    DPrintf("sizeof(DUInt32)=%u\n", DSizeOf(DUInt32));
    DPrintf("sizeof(DInt64)=%u\n", DSizeOf(DInt64));
    DPrintf("sizeof(DUInt64)=%u\n", DSizeOf(DUInt64));
    DPrintf("sizeof(DFloat)=%u\n", DSizeOf(DFloat));
    DPrintf("sizeof(DDouble)=%u\n", DSizeOf(DDouble));
    DPrintf("sizeof(DBool)=%u\n", DSizeOf(DBool));
    DPrintf("sizeof(DVoidPtr)=%u\n", DSizeOf(DVoidPtr));
    DPrintf("sizeof(DSizeT)=%u\n", DSizeOf(DSizeT));
    DPrintf("sizeof(DVariant)=%u\n", DSizeOf(DVariant));

    DPrintf("sizeof(wchar_t)=%u\n", DSizeOf(wchar_t));  //Windows 2,Other 4
    DPrintf("sizeof(long)=%u\n", DSizeOf(long));        //Windows 4,Other 8
}
