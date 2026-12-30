//
//  DIPv6.h
//
//  Created by BTCWit Contributors on 06/13/2021 for Dream.
//  Copyright 2021. All rights reserved.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"
#include "Base/DBuffer.h"
#include "Data/Serialize/DData.h"


// 128-bit IPv6 地址 (RFC 4291 / RFC 5952).
// 内部以 16 字节网络字节序存储 (m_ip[0] = 最高字节 = 在 wire 上第一个字节).
class DAPI DIPv6
{
public:
    DIPv6();                              // ::
    explicit DIPv6(const DByte* pBytes);  // 16 bytes, 网络字节序
    explicit DIPv6(DCStr strIP);          // RFC 4291 文本: 完整 / 压缩 / IPv4-mapped
    explicit DIPv6(const DStringA& strIP);
    explicit DIPv6(const DBuffer& buf);
    DIPv6(const DIPv6& src);
    DIPv6(DIPv6&& src) noexcept;
    DIPv6& operator=(const DIPv6& src);
    DIPv6& operator=(DIPv6&& src) noexcept;
    DIPv6& operator=(DCStr strIP);
    DIPv6& operator=(const DStringA& strIP);
    DIPv6& operator=(const DBuffer& buf);
    DVoid Swap(DIPv6& other) noexcept;

    DBool operator==(const DIPv6& other) const;
    DBool operator!=(const DIPv6& other) const;

public:
    DBool IsValid() const;       // 任何非全 0 或显式 :: 解析成功
    DBool IsZero() const;        // ::
    DBool IsLoopback() const;    // ::1
    DBool IsMulticast() const;   // ff00::/8
    DBool IsLinkLocal() const;   // fe80::/10
    DBool IsIPv4Mapped() const;  // ::ffff:0:0/96
    DStringA GetStr() const;     // RFC 5952 规范形式
    DBuffer GetBytes() const;    // 16 字节
    DBuffer GetValue() const;    // Alias for GetBytes()
    DVoid GetBytes(DByte out[16]) const;

    DBool IsInSubnet(const DIPv6& prefix, DInt32 prefixLen) const;
    static DIPv6 GetMask(DInt32 prefixLen);

    static DBool IsValid(DCStr strIPv6);
    static DBool IsValid(const DStringA& strIPv6);

public:
    // 解析: 失败返 size=0 的 DBuffer.
    static DBuffer IPStrToBuffer(DCStr strIPv6);
    static DBuffer IPStrToBuffer(const DStringA& strIPv6);
    // 格式化: bufIPv6.GetSize() 必须为 16, 否则返 "".
    static DStringA BufferToIPStr(const DBuffer& bufIPv6);

public:
    DByte m_ip[16];  // 网络字节序; m_ip[0] 是 wire 上首字节

private:
    DBool m_valid;
};
