//
//  DIP.cpp
//
//  Created by BTCWit Contributors on 07/17/2018 for Dream.
//  Copyright 2018. All rights reserved.
//

#include "DIP.h"
#include "Base/DAPI.h"  // DNetAPI::ListIPv4Interfaces, DNetInterface
#include "Base/DStdLib.h"
#include "Base/DMemAlloc.h"
#include "Data/Array/DArray.h"

///////////////////////////////////////////////////////////////////////
// DIP
// IP header contains 20 bytes, see DIP_DataInfo
// IPv4 was developed by the U.S. Department of Defense's Advanced Research Project Agency (ARPA)

DIP::DIP()
{
    m_ip = 0;
}

DIP::DIP(DCStr strIP)
{
    m_ip = DIP::IPStrToUint32(strIP);
}

DIP::DIP(const DStringA& strIP)
{
    m_ip = DIP::IPStrToUint32(strIP.GetStr());
}

DIP::DIP(DUInt32 nIP)
{
    m_ip = nIP;
}

DIP::DIP(const DIP& ip)
{
    m_ip = ip.m_ip;
}

DIP::DIP(DIP&& other) noexcept : m_ip(other.m_ip)
{
    other.m_ip = 0;
}

DIP& DIP::operator=(DUInt32 nIP)
{
    m_ip = nIP;
    return *this;
}

DIP& DIP::operator=(DCStr strIP)
{
    m_ip = DIP::IPStrToUint32(strIP);
    return *this;
}

DIP& DIP::operator=(const DStringA& strIP)
{
    m_ip = DIP::IPStrToUint32(strIP.GetStr());
    return *this;
}

DIP& DIP::operator=(const DIP& ip)
{
    m_ip = ip.m_ip;
    return *this;
}

DIP& DIP::operator=(DIP&& other) noexcept
{
    if (this != &other)
    {
        m_ip = other.m_ip;
        other.m_ip = 0;
    }
    return *this;
}

DVoid DIP::Swap(DIP& other) noexcept
{
    DUInt32 tmp = m_ip;
    m_ip = other.m_ip;
    other.m_ip = tmp;
}

DBool DIP::operator==(const DIP& other) const
{
    return m_ip == other.m_ip;
}

DBool DIP::operator!=(const DIP& other) const
{
    return m_ip != other.m_ip;
}

DUInt32 DIP::GetValue() const
{
    return m_ip;
}

DStringA DIP::GetStr() const
{
    DStringA str;
    DByte* pByte = (DByte*)&m_ip;
    str.Format("%d.%d.%d.%d", pByte[0], pByte[1], pByte[2], pByte[3]);
    return str;
}

DIPClass DIP::GetClass() const
{
    DIPClass ret = DIPClass::DIP_CLASS_Unknown;
    DByte* pByte = (DByte*)&m_ip;
    DByte cFirst = pByte[0];

    if (cFirst <= 127)
    {
        ret = DIPClass::DIP_CLASS_A;
    }
    else if (cFirst >= 128 && cFirst <= 191)
    {
        ret = DIPClass::DIP_CLASS_B;
    }
    else if (cFirst >= 192 && cFirst <= 223)
    {
        ret = DIPClass::DIP_CLASS_C;
    }
    else if (cFirst >= 224 && cFirst <= 239)
    {
        ret = DIPClass::DIP_CLASS_D;
    }
    else if (cFirst >= 240 && cFirst <= 255)
    {
        ret = DIPClass::DIP_CLASS_E;
    }
    return ret;
}

DIP DIP::GetNetworkAddr(const DIP& ip)
{
    DIP ipRet = ip;
    DByte* pByte = (DByte*)&ipRet;
    DIPClass c = ip.GetClass();
    if (c == DIPClass::DIP_CLASS_A)
    {
        pByte[1] = 0;
        pByte[2] = 0;
        pByte[3] = 0;
    }
    else if (c == DIPClass::DIP_CLASS_B)
    {
        pByte[2] = 0;
        pByte[3] = 0;
    }
    else if (c == DIPClass::DIP_CLASS_C)
    {
        pByte[3] = 0;
    }
    return ipRet;
}

// RFC 1122: 127.0.0.0/8
DBool DIP::IsLoopBack(const DIP& ip)
{
    DByte* pByte = (DByte*)&ip.m_ip;
    return pByte[0] == 127;
}

// For private use
// 10.0.0.0–10.255.255.255 (10.0.0.0/8)
// 172.16.0.0–172.31.255.255 (172.16.0.0/12)
// 192.168.0.0–192.168.255.255 (192.168.0.0/16)
DBool DIP::IsPrivateUse(const DIP& ip)
{
    DByte* pByte = (DByte*)&ip.m_ip;
    if (pByte[0] == 10)
    {
        return true;  // also class A
    }
    if (pByte[0] == 172 && (pByte[1] >= 16 && pByte[1] <= 31))
    {
        return true;  // also class B
    }
    if (pByte[0] == 192 && pByte[1] == 168)
    {
        return true;  // also class C
    }
    return false;
}

DBool DIP::IsZero() const
{
    return m_ip == 0;
}

DBool DIP::IsLoopback() const
{
    return IsLoopBack(*this);
}

DBool DIP::IsPrivateUse() const
{
    return IsPrivateUse(*this);
}

DBool DIP::IsMulticast() const
{
    DByte* pByte = (DByte*)&m_ip;
    return pByte[0] >= 224 && pByte[0] <= 239;
}

DBool DIP::IsBroadcast() const
{
    return m_ip == 0xFFFFFFFF;
}

DBool DIP::IsLinkLocal() const
{
    DByte* pByte = (DByte*)&m_ip;
    return pByte[0] == 169 && pByte[1] == 254;
}

DIP DIP::GetMask(DInt32 prefixLen)
{
    if (prefixLen <= 0) return DIP((DUInt32)0);
    if (prefixLen >= 32) return DIP((DUInt32)0xFFFFFFFF);
    DByte maskBytes[4] = { 0, 0, 0, 0 };
    for (DInt32 i = 0; i < 4; i++)
    {
        if (prefixLen >= 8)
        {
            maskBytes[i] = 0xFF;
            prefixLen -= 8;
        }
        else if (prefixLen > 0)
        {
            maskBytes[i] = (DByte)(0xFF << (8 - prefixLen));
            prefixLen = 0;
        }
    }
    DUInt32 nMask = *(DUInt32*)maskBytes;
    return DIP(nMask);
}

DBool DIP::IsInSubnet(const DIP& network, DInt32 prefixLen) const
{
    DIP mask = GetMask(prefixLen);
    return (m_ip & mask.m_ip) == (network.m_ip & mask.m_ip);
}

DBuffer DIP::GetBytes() const
{
    return DBuffer(&m_ip, 4);
}

DVoid DIP::GetBytes(DByte out[4]) const
{
    if (out != NULL) DStdLib::memcpy(out, &m_ip, 4);
}

DBool DIP::IsValid(DCStr strIP)
{
    if (strIP == NULL) return false;
    DUInt32 dummy = 0;
    DByte* pByte = (DByte*)&dummy;
    DChar* pStart = (DChar*)strIP;
    pStart = StrToUChar(pStart, pByte);
    if (pStart == NULL || *pStart != '.') return false;
    pStart = StrToUChar(pStart + 1, pByte + 1);
    if (pStart == NULL || *pStart != '.') return false;
    pStart = StrToUChar(pStart + 1, pByte + 2);
    if (pStart == NULL || *pStart != '.') return false;
    pStart = StrToUChar(pStart + 1, pByte + 3);
    if (pStart == NULL || *pStart != '\0') return false;
    return true;
}

DBool DIP::IsValid(const DStringA& strIP)
{
    return IsValid(strIP.GetStr());
}

DUInt32 DIP::GetLoopbackIP()
{
    DUInt32 ret;
    DByte* pByte = (DByte*)&ret;
    pByte[0] = 127;
    pByte[1] = 0;
    pByte[2] = 0;
    pByte[3] = 1;
    return ret;
}

// Better to use subnet broadcast
DUInt32 DIP::GetBroadcastIP()
{
    DUInt32 ret = 0xFFFFFFFF;
    return ret;
}

DUInt32 DIP::IPStrToUint32(DCStr strIP)
{
    if (strIP == NULL) return 0;
    DUInt32 ret = 0;
    DByte* pByte = (DByte*)&ret;
    DChar* pStart = (DChar*)strIP;
    pStart = StrToUChar(pStart, pByte);
    if ((pStart == NULL) || (*pStart != '.')) return 0;
    pStart = StrToUChar(pStart + 1, pByte + 1);
    if ((pStart == NULL) || (*pStart != '.')) return 0;
    pStart = StrToUChar(pStart + 1, pByte + 2);
    if ((pStart == NULL) || (*pStart != '.')) return 0;
    pStart = StrToUChar(pStart + 1, pByte + 3);
    if (pStart == NULL || (*pStart != '\0')) return 0;
    return ret;
}

DUInt32 DIP::IPStrToUint32(const DStringA& strIP)
{
    return IPStrToUint32(strIP.GetStr());
}

DStringA DIP::Uint32ToIPStr(DUInt32 nIP)
{
    DIP myIP(nIP);
    return myIP.GetStr();
}

DBuffer DIP::EncodeIPHeader(DData* pIPData)
{
    if (pIPData == nullptr) return DBuffer();
    DGrowBuffer gb;
    DUInt8 ver = pIPData->GetUInt8(DIP_4BIT_VERS);
    DUInt8 hlen = pIPData->GetUInt8(DIP_4BIT_HLEN);
    DUInt8 byte = ver << 4 | hlen;
    gb.AddUInt8(byte);
    gb.AddUInt8(pIPData->GetUInt8(DIP_UINT8_TYPE_OF_SERVICE));
    gb.AddUInt16(pIPData->GetUInt16(DIP_UINT16_TOTAL_LENGTH), true);
    gb.AddUInt16(pIPData->GetUInt16(DIP_UINT16_ID), true);
    DUInt16 flag = pIPData->GetUInt16(DIP_3BIT_FLAG);
    DUInt16 offset = pIPData->GetUInt16(DIP_13BIT_FRAGMENT_OFFSET);
    DUInt16 word = flag << 13 | offset;
    gb.AddUInt16(word, true);
    gb.AddUInt8(pIPData->GetUInt8(DIP_UINT8_TIME_TO_LIVE));
    gb.AddUInt8(pIPData->GetUInt8(DIP_UINT8_PROTOCOL));
    gb.AddUInt16(pIPData->GetUInt16(DIP_UINT16_HEADER_CHECKSUM), true);
    gb.AddUInt32(pIPData->GetUInt32(DIP_UINT32_SOURCE_IP));
    gb.AddUInt32(pIPData->GetUInt32(DIP_UINT32_DEST_IP));
    DBuffer bufRet = gb.Finish();
    return bufRet;
}

DData* DIP::DecodeIPHeader(const DBuffer& bufHead)
{
    if (bufHead.GetSize() < 20) return nullptr;
    DData* pDataRet = DData::CreateDData(20);
    if (!pDataRet) return nullptr;
    DReadBuffer rb(bufHead);

    DUInt8 byte = rb.ReadUInt8();
    DUInt8 ver = byte >> 4;
    DUInt8 hlen = byte & 0x0F;
    pDataRet->AddUInt8(DIP_4BIT_VERS, ver);
    pDataRet->AddUInt8(DIP_4BIT_HLEN, hlen);
    pDataRet->AddUInt8(DIP_UINT8_TYPE_OF_SERVICE, rb.ReadUInt8());
    pDataRet->AddUInt16(DIP_UINT16_TOTAL_LENGTH, rb.ReadUInt16(true));
    pDataRet->AddUInt16(DIP_UINT16_ID, rb.ReadUInt16(true));
    DUInt16 word = rb.ReadUInt16(true);
    DUInt16 flag = word >> 13;
    DUInt16 offset = word & 0x1FFF;
    pDataRet->AddUInt16(DIP_3BIT_FLAG, flag);
    pDataRet->AddUInt16(DIP_13BIT_FRAGMENT_OFFSET, offset);
    pDataRet->AddUInt8(DIP_UINT8_TIME_TO_LIVE, rb.ReadUInt8());
    pDataRet->AddUInt8(DIP_UINT8_PROTOCOL, rb.ReadUInt8());
    pDataRet->AddUInt16(DIP_UINT16_HEADER_CHECKSUM, rb.ReadUInt16(true));
    pDataRet->AddUInt32(DIP_UINT32_SOURCE_IP, rb.ReadUInt32());
    pDataRet->AddUInt32(DIP_UINT32_DEST_IP, rb.ReadUInt32());
    return pDataRet;
}

// IP 路由算法：对于目的IP D，所在的网络N
// 1) 若 N 匹配任何直连的网络，则解析 D 为物理地址，直接发送
// 2）路由表中有 D 的路由，发给其 next-hop
// 3）路由表中有 N 的路由，发给其 next-hop
// 4）发给默认的路由器
// 5）报告路由错误
DArray* DIP::GetIPRouteTable()
{
    // Schema (legacy MIB_IPADDRROW-shaped):
    //   0=ip 1=ifindex 2=netmask 3=bcast 4=reasm(always 0) 5=unused1(0)
    //   6=wType (24=loopback, 3=other; matches old MIB convention)
    DNetInterface ifs[32];
    DInt32 n = DNetAPI::ListIPv4Interfaces(ifs, 32);
    if (n <= 0) return nullptr;
    DArray* pArr = DArray::CreateDArray();
    if (!pArr) return nullptr;
    for (DInt32 i = 0; i < n; i++)
    {
        DData* pData = DData::CreateDData(7);
        if (!pData) continue;
        pData->AddUInt32(0, ifs[i].ip);
        pData->AddUInt32(1, ifs[i].ifindex);
        pData->AddUInt32(2, ifs[i].netmask);
        pData->AddUInt32(3, ifs[i].broadcast);
        pData->AddUInt32(4, 0);
        pData->AddUInt16(5, 0);
        pData->AddUInt16(6, (DUInt16)(ifs[i].isLoopback ? 24 : 3));
        pArr->AddData(pData);
        pData->Release();
    }
    return pArr;
}


DChar* DIP::StrToUChar(DChar* pStr, DByte* pByte)
{
    if (pStr == nullptr) return nullptr;

    // PR-H：旧版 `while (isdigit(*pStr))` 没有数字位数上限，攻击者构造
    // 巨长数字串（"99999999999999..."）会让 val 在 DUInt32 上溢，环绕后
    // 仍可能 ≤ 255 而被错误接受为合法 octet（IPv4 octet 应严格 0..255 且
    // 最多 3 位数）。RFC 791 单 octet 十进制表示最多 3 字符。
    DBool bValid = false;
    DUInt32 val = 0;
    DInt32 nDigits = 0;
    while (DStdLib::isdigit(*pStr))
    {
        if (++nDigits > 3) return nullptr;  // RFC 791：单 octet 最多 3 位
        bValid = true;
        val = val * 10 + *pStr - '0';
        pStr++;
    }
    if (bValid)
    {
        if (val <= 255)
        {
            *pByte = (DByte)val;
            return pStr;
        }
    }
    return nullptr;
}
