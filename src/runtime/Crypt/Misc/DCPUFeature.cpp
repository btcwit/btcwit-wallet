//
//  DCPUFeature.cpp
//
//  全部 CPU 特性探测统一委托给 Base 层 DBaseAPI::HasX86Feature / HasArmCryptoFeature。
//  底层采用零初始化 DAtomInt32 位掩码缓存（无跨编译单元动态初始化顺序 SIOF、无 /Zc:threadSafeInit-
//  局部 static 数据竞争、无 clang-cl __cpu_model 链接依赖、无裸平台宏与内联汇编）。
//

#include "DCPUFeature.h"
#include "Base/DAPI.h"

DBool DCPUFeature::HasSSSE3()
{
    return DBaseAPI::HasX86Feature(D_X86_FEAT_SSSE3);
}

DBool DCPUFeature::HasSSE41()
{
    return DBaseAPI::HasX86Feature(D_X86_FEAT_SSE41);
}

DBool DCPUFeature::HasSSE42()
{
    return DBaseAPI::HasX86Feature(D_X86_FEAT_SSE42);
}

DBool DCPUFeature::HasAESNI()
{
    return DBaseAPI::HasX86Feature(D_X86_FEAT_AES);
}

DBool DCPUFeature::HasPCLMULQDQ()
{
    return DBaseAPI::HasX86Feature(D_X86_FEAT_PCLMUL);
}

DBool DCPUFeature::HasSHAExt()
{
    return DBaseAPI::HasX86Feature(D_X86_FEAT_SHA) && DBaseAPI::HasX86Feature(D_X86_FEAT_SSSE3) &&
           DBaseAPI::HasX86Feature(D_X86_FEAT_SSE41);
}

DBool DCPUFeature::HasAVX()
{
    return DBaseAPI::HasX86Feature(D_X86_FEAT_AVX);
}

DBool DCPUFeature::HasAVX2()
{
    return DBaseAPI::HasX86Feature(D_X86_FEAT_AVX2);
}

DBool DCPUFeature::HasAVX512F()
{
    return DBaseAPI::HasX86Feature(D_X86_FEAT_AVX512F);
}

DBool DCPUFeature::HasAVX512BW()
{
    return DBaseAPI::HasX86Feature(D_X86_FEAT_AVX512BW);
}

DBool DCPUFeature::HasAVX512VL()
{
    return DBaseAPI::HasX86Feature(D_X86_FEAT_AVX512VL);
}

DBool DCPUFeature::HasVAES()
{
    return DBaseAPI::HasX86Feature(D_X86_FEAT_VAES);
}

DBool DCPUFeature::HasVPCLMULQDQ()
{
    return DBaseAPI::HasX86Feature(D_X86_FEAT_VPCLMUL);
}

DBool DCPUFeature::HasBMI2()
{
    return DBaseAPI::HasX86Feature(D_X86_FEAT_BMI2);
}

DBool DCPUFeature::HasADX()
{
    return DBaseAPI::HasX86Feature(D_X86_FEAT_ADX);
}

DBool DCPUFeature::HasARMNEON()
{
#if defined(D_ARCH_ARM64)
    return true;
#else
    return false;
#endif
}

DBool DCPUFeature::HasARMAES()
{
    return DBaseAPI::HasArmCryptoFeature(D_ARM_FEAT_AES);
}

DBool DCPUFeature::HasARMSHA256()
{
    return DBaseAPI::HasArmCryptoFeature(D_ARM_FEAT_SHA256);
}

DBool DCPUFeature::HasARMSHA1()
{
    return DBaseAPI::HasArmCryptoFeature(D_ARM_FEAT_SHA1);
}

DBool DCPUFeature::HasARMPMULL()
{
    return DBaseAPI::HasArmCryptoFeature(D_ARM_FEAT_PMULL);
}

DBool DCPUFeature::HasARMSHA512()
{
    return DBaseAPI::HasArmCryptoFeature(D_ARM_FEAT_SHA512);
}

DBool DCPUFeature::HasARMSHA3()
{
    return DBaseAPI::HasArmCryptoFeature(D_ARM_FEAT_SHA3);
}
