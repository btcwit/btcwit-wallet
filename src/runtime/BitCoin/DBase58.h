//
//  DBase58.h
//
//  Created by BTCWit Contributors on 09/12/2021 for Dream.
//  Copyright 2021. All rights reserved.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Base/DString.h"


class DAPI DBase58
{
public:
    static DStringA GetBase58String(DUInt32 num);

    // 任意字节数组的 Base58 编码 (Bitcoin alphabet, 无 0/O/I/l).
    // 算法: 把 input 当作 big-endian 大整数, 反复除以 58 取余, 倒序映射字母表.
    // input 中前缀为 0x00 的字节, 每个对应 output 的一个 '1'.
    // 返回 ASCII 字符串 (DStringA).
    static DStringA EncodeBytes(const DByte* data, DInt32 len);
    static DStringA EncodeBytes(const DBuffer& data);

    // Base58 解码. 输入 ASCII 字符串, 输出 byte 数组.
    //   out:    写入 buffer, 大小至少 strlen(b58) (输出 ≤ 输入长度)
    //   outCap: out buffer 容量
    // 返回实际写出字节数; 失败 (字符不在 alphabet 或 buffer 太小) 返回 -1.
    static DInt32 DecodeBytes(DCStr b58, DByte* out, DInt32 outCap);
    static DBuffer DecodeBytes(DCStr b58);
    static DBuffer DecodeBytes(const DStringA& b58);

    // Base58Check encode: append 4-byte SHA-256-double checksum then Base58.
    //   payload: data 任意 byte 数组 (Bitcoin 一般是 1-byte version || 20-byte hash160)
    //   返回 Base58Check 字符串.
    // checksum = SHA256(SHA256(data))[0..3]
    static DStringA EncodeCheck(const DByte* data, DInt32 len);
    static DStringA EncodeCheck(const DBuffer& data);

    // Base58Check decode + 验证 checksum.
    //   out:    payload buffer (剥 4-byte checksum 后的 raw bytes)
    //   outCap: out buffer 容量
    // 返回 payload 字节数 (= 解码总长 - 4); checksum 失败 / Base58 invalid /
    // 解码长度 < 4 等情况返回 -1.
    static DInt32 DecodeCheck(DCStr b58, DByte* out, DInt32 outCap);
    static DBuffer DecodeCheck(DCStr b58);
    static DBuffer DecodeCheck(const DStringA& b58);

    // 校验 Base58 字符是否均属于 Base58 字母表
    static DBool IsValid(DCStr b58);
    static DBool IsValid(const DStringA& b58);
};
