//
//  DArgon2.h
//
//  Argon2d / Argon2i / Argon2id (RFC 9106 / PHC competition winner 2015) — memory-hard 口令哈希与密钥派生。
//
//  三种标准变体 (RFC 9106 §3):
//    - Argon2d  (type=0): 全程数据相关寻址，抗 GPU/ASIC 最强，存在缓存时序侧信道。
//    - Argon2i  (type=1): 全程数据无关寻址，抗缓存侧信道。
//    - Argon2id (type=2): 首轮前两段数据无关、其余数据相关（RFC 9106 与 OWASP 首选默认）。
//
//  参数契约 (RFC 9106 §3.1):
//    - p:      parallelism / lanes (1..255)
//    - tagLen: 输出字节数 (4..16777216，口令哈希常取 32)
//    - m:      内存容量 KiB (>= 8*p，上限 4 GiB；32 位平台自动防溢出封顶)
//    - t:      迭代趟数 (1..16777216)
//    - salt:   >= 8 字节（推荐 >= 16 字节）
//    - secret: 可选服务端 pepper 密钥（len == 0 时允许 NULL；len > 0 且 ptr == NULL 时 fail-closed 拒绝）
//    - ad:     可选关联数据（同上）
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Base/DString.h"

#define ARGON2_VERSION_13 0x13
#define ARGON2_BLOCK_BYTES 1024
#define ARGON2_MIN_MEMORY_KIB 8  // 实际下限 = 8*p
#define ARGON2_MIN_LANES 1
#define ARGON2_MAX_LANES 255
#define ARGON2_MAX_TIME 16777216u

class DAPI DArgon2
{
public:
    enum Variant : DInt32
    {
        Variant_Argon2d = 0,
        Variant_Argon2i = 1,
        Variant_Argon2id = 2
    };

    // Argon2id hash (RFC 9106 §3)
    static DBool HashId(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                        const DByte* secret, DInt32 secretLen, const DByte* ad, DInt32 adLen, DUInt32 t, DUInt32 m,
                        DUInt32 p, DByte* tag, DUInt32 tagLen);

    // 简化接口：只用 password + salt，不用 secret / ad。
    static DBool HashIdSimple(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen, DUInt32 t,
                              DUInt32 m, DUInt32 p, DByte* tag, DUInt32 tagLen);

    // Argon2d / Argon2i variants (RFC 9106 §3)
    static DBool HashD(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                       const DByte* secret, DInt32 secretLen, const DByte* ad, DInt32 adLen, DUInt32 t, DUInt32 m,
                       DUInt32 p, DByte* tag, DUInt32 tagLen);

    static DBool HashI(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                       const DByte* secret, DInt32 secretLen, const DByte* ad, DInt32 adLen, DUInt32 t, DUInt32 m,
                       DUInt32 p, DByte* tag, DUInt32 tagLen);

    // 裸指针常数时间验证接口
    static DBool VerifyId(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen,
                          const DByte* secret, DInt32 secretLen, const DByte* ad, DInt32 adLen, DUInt32 t, DUInt32 m,
                          DUInt32 p, const DByte* expectedTag, DUInt32 tagLen);

    // Modern DBuffer helpers & Constant-time verification
    static DBuffer HashId(const DBuffer& password, const DBuffer& salt, const DBuffer& secret, const DBuffer& ad,
                          DUInt32 t, DUInt32 m, DUInt32 p, DUInt32 tagLen);
    static DBuffer HashD(const DBuffer& password, const DBuffer& salt, const DBuffer& secret, const DBuffer& ad,
                         DUInt32 t, DUInt32 m, DUInt32 p, DUInt32 tagLen);
    static DBuffer HashI(const DBuffer& password, const DBuffer& salt, const DBuffer& secret, const DBuffer& ad,
                         DUInt32 t, DUInt32 m, DUInt32 p, DUInt32 tagLen);
    static DBuffer HashIdSimple(const DBuffer& password, const DBuffer& salt, DUInt32 t, DUInt32 m, DUInt32 p,
                                DUInt32 tagLen);
    static DBool VerifyId(const DBuffer& password, const DBuffer& salt, DUInt32 t, DUInt32 m, DUInt32 p,
                          const DBuffer& expectedTag);

    // PHC 标准字符串格式 ($argon2id$v=19$m=...,t=...,p=...$<b64salt>$<b64tag>, RFC 4648 §4 无 '=' 填充):
    //   EncodePHC: 计算哈希并编码为标准 PHC 字符串 (失败返回空串)
    //   FormatPHC: 将已有 salt + tag 编码为标准 PHC 字符串
    //   VerifyPHC: 解析 $argon2{id,i,d}$v=19$... 并以常数时间验证口令
    static DStringA EncodePHC(const DByte* password, DInt32 passwordLen, const DByte* salt, DInt32 saltLen, DUInt32 t,
                              DUInt32 m, DUInt32 p, DUInt32 tagLen = 32, DInt32 variant = Variant_Argon2id);
    static DStringA EncodePHC(const DBuffer& password, const DBuffer& salt, DUInt32 t, DUInt32 m, DUInt32 p,
                              DUInt32 tagLen = 32, DInt32 variant = Variant_Argon2id);
    static DStringA FormatPHC(DInt32 variant, DUInt32 t, DUInt32 m, DUInt32 p, const DByte* salt, DInt32 saltLen,
                              const DByte* tag, DUInt32 tagLen);
    static DBool VerifyPHC(DCStr phcStr, const DByte* password, DInt32 passwordLen, const DByte* secret = NULL,
                           DInt32 secretLen = 0, const DByte* ad = NULL, DInt32 adLen = 0);
    static DBool VerifyPHC(const DStringA& phcStr, const DBuffer& password);
};
