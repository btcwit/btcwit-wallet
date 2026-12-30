//
//  DCPUFeature.h
//
//  Runtime CPU feature detection for SIMD-accelerated paths.
//
//  On x86_64: uses GCC/Clang __builtin_cpu_supports (which calls CPUID
//  once on init).
//  On ARM64: dispatches via DBaseAPI::HasArmCryptoFeature
//    (Linux: getauxval(AT_HWCAP/HWCAP2); macOS: sysctlbyname; Win: IsProcessorFeaturePresent).
//  On other archs: all features return false (forces software fallback).
//
//  Result is cached on first query so subsequent calls are a single
//  bool read.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"

class DAPI DCPUFeature
{
public:
    // SSSE3 / SSE4.1 / SSE4.2 (128-bit shuffle/blend/crc32).
    static DBool HasSSSE3();
    static DBool HasSSE41();
    static DBool HasSSE42();

    // Intel AES-NI instructions (Westmere 2010+).
    static DBool HasAESNI();

    // PCLMULQDQ — carry-less multiply (Westmere 2010+). Used for fast
    // GHASH / POLYVAL polynomial multiply.
    static DBool HasPCLMULQDQ();

    // SHA Extensions (sha1msg/sha256msg/...) — Goldmont 2016+ / Zen 1+.
    // 同时验证 SSSE3 + SSE4.1 已可用 (DSHANI 内部依赖 pshufb / pblendw).
    static DBool HasSHAExt();

    // AVX / AVX2 — for batched AES-CTR or ChaCha20.
    static DBool HasAVX();
    static DBool HasAVX2();

    // AVX-512 & Vector Crypto (Ice Lake 2019+, Zen 4 2022+).
    static DBool HasAVX512F();
    static DBool HasAVX512BW();
    static DBool HasAVX512VL();
    static DBool HasVAES();
    static DBool HasVPCLMULQDQ();
    static DBool HasBMI2();
    static DBool HasADX();

    // ARMv8 baseline NEON & Crypto Extensions.
    static DBool HasARMNEON();
    static DBool HasARMAES();
    static DBool HasARMSHA256();
    static DBool HasARMSHA1();
    static DBool HasARMPMULL();

    // ARMv8.2 optional extensions (Apple silicon M1+, Cortex-A78+, Win11 24H2+ Snapdragon X).
    static DBool HasARMSHA512();
    static DBool HasARMSHA3();
};
