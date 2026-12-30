//
//  DIP.h
//
//  Created by BTCWit Contributors on 07/17/2018 for Dream.
//  Copyright 2018. All rights reserved.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"
#include "Base/DBuffer.h"
#include "Data/Serialize/DData.h"

enum class DIPClass
{
    DIP_CLASS_Unknown = 0,
    DIP_CLASS_A = 1,  // 8 bits Net, First 0-127, 16777216 hosts
    DIP_CLASS_B = 2,  // 16 bits Net, First 128-191, 65536 hosts
    DIP_CLASS_C = 3,  // 24 bits Net, First 192-223, 256 hosts
    DIP_CLASS_D = 4,  // 224-239, multicast
    DIP_CLASS_E = 5,  // 240-255, experimental
};

enum DIP_DataInfo
{
    DIP_4BIT_VERS = 0,              // 4
    DIP_4BIT_HLEN = 1,              // 5, count of 4 bytes = 20
    DIP_UINT8_TYPE_OF_SERVICE = 2,  // [0-2bits 优先级0-7][bit3 D低延迟][bit4 T高吞吐][bit5 R高可靠]
    // AS A HINT for routine algorithm
    DIP_UINT16_TOTAL_LENGTH = 3,  // up to 65535 including 20 header, 如果是分帧，则为分帧的大小
    DIP_UINT16_ID = 4,  // fragmentation 分帧用，reassembly at the ultimate destination 在最后的接收机重组, 全局计数器+1
    DIP_3BIT_FLAG = 5,  // [是否是分帧位] [不要分帧位,如果真要,返回ICMP错误] [更多分帧位 这一位关闭 则没有更多分帧]
    DIP_13BIT_FRAGMENT_OFFSET = 6,   // 分帧的字节偏移量 8字节的倍数
    DIP_UINT8_TIME_TO_LIVE = 7,      // 每遇到一个路由器减1, 减到0则返回ICMP错误
    DIP_UINT8_PROTOCOL = 8,          // 0:IP 1:ICMP 2:IGMP 6:TCP 8:EGP 17:UDP 89:OSPF /etc/protocol
    DIP_UINT16_HEADER_CHECKSUM = 9,  // 假设CHECKSUM为0，HEADER全部相加的UINT16
    DIP_UINT32_SOURCE_IP = 10,       // 源IP地址
    DIP_UINT32_DEST_IP = 11          // 目的IP地址
};

class DAPI DIP
{
public:
    DIP();
    explicit DIP(DCStr strIP);  // 192.168.0.1
    explicit DIP(const DStringA& strIP);
    explicit DIP(DUInt32 nIP);  // should be in network order
    DIP(const DIP& ip);
    DIP(DIP&& other) noexcept;
    DIP& operator=(DUInt32 nIP);
    DIP& operator=(DCStr strIP);
    DIP& operator=(const DStringA& strIP);
    DIP& operator=(const DIP& ip);
    DIP& operator=(DIP&& other) noexcept;
    DVoid Swap(DIP& other) noexcept;

    DBool operator==(const DIP& other) const;
    DBool operator!=(const DIP& other) const;

public:
    DUInt32 GetValue() const;
    DStringA GetStr() const;
    DIPClass GetClass() const;

    DBool IsZero() const;
    DBool IsLoopback() const;
    DBool IsPrivateUse() const;
    DBool IsMulticast() const;
    DBool IsBroadcast() const;
    DBool IsLinkLocal() const;

    DBool IsInSubnet(const DIP& network, DInt32 prefixLen) const;
    static DIP GetMask(DInt32 prefixLen);

    DBuffer GetBytes() const;
    DVoid GetBytes(DByte out[4]) const;

public:
    static DIP GetNetworkAddr(const DIP& ip);  // 返回一个IP的网络部分
    static DBool IsLoopBack(const DIP& ip);
    static DBool IsPrivateUse(const DIP& ip);
    static DBool IsValid(DCStr strIP);
    static DBool IsValid(const DStringA& strIP);

public:
    static DUInt32 GetLoopbackIP();
    static DUInt32 GetBroadcastIP();
    static DUInt32 IPStrToUint32(DCStr strIP);
    static DUInt32 IPStrToUint32(const DStringA& strIP);
    static DStringA Uint32ToIPStr(DUInt32 nIP);

public:
    static DBuffer EncodeIPHeader(DData* pIPData);
    static DData* DecodeIPHeader(const DBuffer& bufHead);  // 20 bytes

public:
    static DArray* GetIPRouteTable();
    static DArray* GetIPOfAdapter();

public:
    DUInt32 m_ip;

private:
    static DChar* StrToUChar(DChar* pStr, DByte* pByte);
};
