//
//  DAPI_SysInfo.cpp
//
//  DBaseAPI 的系统信息段: 物理盘 / 网卡 / 注册表 / 卷序列号 (Win 实装, POSIX noop).
//  (2026-09 从 DAPI.cpp 拆出; 前导头必须第一个 include.)
//
#include "Base/DAPI_Prologue.h"
#if defined(BUILD_FOR_LINUX)
#include <sched.h>
#endif

////////////////////////////////////////////////////////////////////////////////
//
// DSysInfo Win-only block — Phase 3.4c 把 DSysInfo.cpp 里 ~600 行 IOCTL /
// IP_ADAPTER_INFO / 注册表 / volume-serial 全搬到 DAPI. POSIX 侧全部 noop
// 返 false / 0.
//
////////////////////////////////////////////////////////////////////////////////

#if defined(BUILD_FOR_WINDOWS)

namespace _DSysInfo_PhysDrive
{

// 旧 SDK 缺 IOCTL_STORAGE_BASE / CTL_CODE — 兜底 inline.
#ifndef FILE_DEVICE_MASS_STORAGE
#define FILE_DEVICE_MASS_STORAGE 0x0000002d
#endif
#ifndef IOCTL_STORAGE_BASE
#define IOCTL_STORAGE_BASE FILE_DEVICE_MASS_STORAGE
#endif
#ifndef METHOD_BUFFERED
#define METHOD_BUFFERED 0
#endif
#ifndef FILE_ANY_ACCESS
#define FILE_ANY_ACCESS 0
#endif
#ifndef CTL_CODE
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))
#endif

#define IOCTL_STORAGE_QUERY_PROPERTY_HDSN CTL_CODE(IOCTL_STORAGE_BASE, 0x0500, METHOD_BUFFERED, FILE_ANY_ACCESS)

#pragma pack(1)

typedef struct _GETVERSIONOUTPARAMS
{
    BYTE bVersion;
    BYTE bRevision;
    BYTE bReserved;
    BYTE bIDEDeviceMap;
    DWORD fCapabilities;
    DWORD dwReserved[4];
} GETVERSIONOUTPARAMS;

typedef struct _IDSECTOR
{
    USHORT wGenConfig;
    USHORT wNumCyls;
    USHORT wReserved;
    USHORT wNumHeads;
    USHORT wBytesPerTrack;
    USHORT wBytesPerSector;
    USHORT wSectorsPerTrack;
    USHORT wVendorUnique[3];
    CHAR sSerialNumber[20];
    USHORT wBufferType;
    USHORT wBufferSize;
    USHORT wECCSize;
    CHAR sFirmwareRev[8];
    CHAR sModelNumber[40];
    USHORT wMoreVendorUnique;
    USHORT wDoubleWordIO;
    USHORT wCapabilities;
    USHORT wReserved1;
    USHORT wPIOTiming;
    USHORT wDMATiming;
    USHORT wBS;
    USHORT wNumCurrentCyls;
    USHORT wNumCurrentHeads;
    USHORT wNumCurrentSectorsPerTrack;
    ULONG ulCurrentSectorCapacity;
    USHORT wMultSectorStuff;
    ULONG ulTotalAddressableSectors;
    USHORT wSingleWordDMA;
    USHORT wMultiWordDMA;
    BYTE bReserved[128];
} IDSECTOR;

#define IDENTIFY_BUFFER_SIZE 512
#define SENDIDLENGTH (sizeof(SENDCMDOUTPARAMS) + IDENTIFY_BUFFER_SIZE)

typedef struct _SRB_IO_CONTROL
{
    ULONG HeaderLength;
    UCHAR Signature[8];
    ULONG Timeout;
    ULONG ControlCode;
    ULONG ReturnCode;
    ULONG Length;
} SRB_IO_CONTROL;

#define MAX_IDE_DRIVES 4
#define DFP_GET_VERSION 0x00074080
#define DFP_RECEIVE_DRIVE_DATA 0x0007c088
#define FILE_DEVICE_SCSI 0x0000001b
#define IOCTL_SCSI_MINIPORT_IDENTIFY ((FILE_DEVICE_SCSI << 16) + 0x0501)
#define IOCTL_SCSI_MINIPORT 0x0004D008
#define IDE_ATAPI_IDENTIFY 0xA1
#define IDE_ATA_IDENTIFY 0xEC

#pragma pack()

// ATA ID sector 的 word 数组: 每 word 2 字节 (高位先 + 低位后), index 10..19 = 20 字节序列号.
static DVoid _ConvertATAString(DWORD diskdata[256], int firstIndex, int lastIndex, char* out, DInt32 cap)
{
    char tmp[64];
    int rawLen = 0;
    for (int index = firstIndex; index <= lastIndex && rawLen + 2 < (int)sizeof(tmp); index++)
    {
        char hi = (char)((diskdata[index] >> 8) & 0xFF);
        char lo = (char)(diskdata[index] & 0xFF);
        if (hi != 0) tmp[rawLen++] = hi;
        if (lo != 0) tmp[rawLen++] = lo;
    }
    tmp[rawLen] = 0;
    int start = 0;
    while (start < rawLen && (tmp[start] == ' ' || tmp[start] == '\t'))
        start++;
    int end = rawLen;
    while (end > start && (tmp[end - 1] == ' ' || tmp[end - 1] == '\t' || tmp[end - 1] == '\r' || tmp[end - 1] == '\n'))
        end--;
    int copyLen = end - start;
    if (copyLen >= cap) copyLen = cap - 1;
    if (copyLen > 0) DStdLib::memcpy(out, tmp + start, (DSizeT)copyLen);
    out[copyLen > 0 ? copyLen : 0] = 0;
}

// 首选路径: IOCTL_STORAGE_QUERY_PROPERTY (dwDesiredAccess = 0 无需管理员权限, 原生支持 NVMe / SATA / SAS).
static DBool _ReadStoragePropertySerial(char* out, DInt32 cap)
{
    for (int drive = 0; drive < MAX_IDE_DRIVES; drive++)
    {
        wchar_t driveName[32];
        DStdLib::memcpy(driveName, L"\\\\.\\PhysicalDrive0", 18 * sizeof(wchar_t));
        driveName[17] = (wchar_t)(L'0' + drive);
        driveName[18] = 0;
        HANDLE h = ::CreateFileW(driveName, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) continue;

        STORAGE_PROPERTY_QUERY q;
        DStdLib::memset(&q, 0, sizeof(q));
        q.PropertyId = StorageDeviceProperty;
        q.QueryType = PropertyStandardQuery;

        char rb[1024];
        DStdLib::memset(rb, 0, sizeof(rb));
        DWORD nRet = 0;
        DBool ok = false;
        if (::DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), rb, sizeof(rb) - 1, &nRet, nullptr) &&
            nRet >= sizeof(STORAGE_DEVICE_DESCRIPTOR))
        {
            rb[nRet < sizeof(rb) ? nRet : (sizeof(rb) - 1)] = 0;
            STORAGE_DEVICE_DESCRIPTOR* d = (STORAGE_DEVICE_DESCRIPTOR*)rb;
            if (d->BusType != BusTypeUsb && d->SerialNumberOffset >= sizeof(STORAGE_DEVICE_DESCRIPTOR) &&
                d->SerialNumberOffset < nRet)
            {
                const char* p = rb + d->SerialNumberOffset;
                while (*p == ' ' || *p == '\t')
                    p++;
                DInt32 slen = (DInt32)DStdLib::strlen(p);
                while (slen > 0 &&
                       (p[slen - 1] == ' ' || p[slen - 1] == '\t' || p[slen - 1] == '\r' || p[slen - 1] == '\n'))
                    slen--;
                if (slen > 0)
                {
                    if (slen >= cap) slen = cap - 1;
                    DStdLib::memcpy(out, p, (DSizeT)slen);
                    out[slen] = 0;
                    ok = (out[0] != 0);
                }
            }
        }
        ::CloseHandle(h);
        if (ok) return true;
    }
    return false;
}

static BOOL _DoIdentify(HANDLE h, SENDCMDINPARAMS* in_, SENDCMDOUTPARAMS* out_, BYTE bIDCmd, BYTE drive, DWORD* nRet)
{
    in_->cBufferSize = IDENTIFY_BUFFER_SIZE;
    in_->irDriveRegs.bFeaturesReg = 0;
    in_->irDriveRegs.bSectorCountReg = 1;
    in_->irDriveRegs.bSectorNumberReg = 1;
    in_->irDriveRegs.bCylLowReg = 0;
    in_->irDriveRegs.bCylHighReg = 0;
    in_->irDriveRegs.bDriveHeadReg = (UCHAR)(0xA0 | ((drive & 1) << 4));
    in_->irDriveRegs.bCommandReg = bIDCmd;
    in_->bDriveNumber = drive;
    return ::DeviceIoControl(h, DFP_RECEIVE_DRIVE_DATA, in_, (DWORD)(sizeof(SENDCMDINPARAMS) - 1), out_,
                             (DWORD)(sizeof(SENDCMDOUTPARAMS) + IDENTIFY_BUFFER_SIZE - 1), nRet, nullptr);
}

static BOOL _IsUsbDisk(HANDLE h)
{
    const int nBuf = (int)sizeof(STORAGE_DEVICE_DESCRIPTOR) + 512;
    char buf[nBuf];
    DStdLib::memset(buf, 0, sizeof(buf));
    STORAGE_DEVICE_DESCRIPTOR* pd = (STORAGE_DEVICE_DESCRIPTOR*)buf;
    DWORD nRet = 0;
    STORAGE_PROPERTY_QUERY q = { StorageDeviceProperty, PropertyStandardQuery, { 0 } };
    pd->Size = nBuf;
    BOOL ok = ::DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY_HDSN, &q, sizeof(q), pd, pd->Size, &nRet, nullptr);
    return ok && nRet >= sizeof(STORAGE_DEVICE_DESCRIPTOR) && pd->BusType == BusTypeUsb;
}

// 主路径: PhysicalDrive%d 走 DFP_RECEIVE_DRIVE_DATA. 需要管理员权限.
// (下面两处 CreateFileA 吃的是 "\\.\PhysicalDrive0" / "\\.\Scsi0:" 这类**内部拼出
// 的纯 ASCII 设备名**, 不是用户路径 —— 不受 UTF-8/ACP 问题影响, 无需 W 化。)
static DBool _ReadPhysicalDrive(char* out, DInt32 cap)
{
    for (int drive = 0; drive < MAX_IDE_DRIVES; drive++)
    {
        char driveName[32];
        DStdLib::snprintf(driveName, (DInt32)sizeof(driveName), "\\\\.\\PhysicalDrive%d", drive);
        HANDLE h = ::CreateFileA(driveName, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                 OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) continue;
        GETVERSIONOUTPARAMS ver;
        DWORD nRet = 0;
        DStdLib::memset(&ver, 0, sizeof(ver));
        if (!::DeviceIoControl(h, DFP_GET_VERSION, nullptr, 0, &ver, sizeof(ver), &nRet, nullptr))
        {
            ::CloseHandle(h);
            continue;
        }
        if (_IsUsbDisk(h))
        {
            ::CloseHandle(h);
            continue;
        }
        if (ver.bIDEDeviceMap > 0)
        {
            BYTE bIDCmd = (ver.bIDEDeviceMap >> drive & 0x10) ? IDE_ATAPI_IDENTIFY : IDE_ATA_IDENTIFY;
            SENDCMDINPARAMS scip;
            BYTE outBuf[sizeof(SENDCMDOUTPARAMS) + IDENTIFY_BUFFER_SIZE - 1];
            DStdLib::memset(&scip, 0, sizeof(scip));
            DStdLib::memset(outBuf, 0, sizeof(outBuf));
            if (_DoIdentify(h, &scip, (SENDCMDOUTPARAMS*)outBuf, bIDCmd, (BYTE)drive, &nRet))
            {
                DWORD diskdata[256];
                USHORT* pIdSector = (USHORT*)((SENDCMDOUTPARAMS*)outBuf)->bBuffer;
                for (int i = 0; i < 256; i++)
                    diskdata[i] = pIdSector[i];
                _ConvertATAString(diskdata, 10, 19, out, cap);
                if (out[0] != 0)
                {
                    ::CloseHandle(h);
                    return true;
                }
            }
        }
        ::CloseHandle(h);
    }
    return false;
}

// 备用路径: SCSI miniport — 不要求管理员权限.
static DBool _ReadIdeDriveAsScsi(char* out, DInt32 cap)
{
    for (int controller = 0; controller < 2; controller++)
    {
        char drvName[32];
        DStdLib::snprintf(drvName, (DInt32)sizeof(drvName), "\\\\.\\Scsi%d:", controller);
        HANDLE h = ::CreateFileA(drvName, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                 OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) continue;
        for (int drive = 0; drive < 2; drive++)
        {
            char buf[sizeof(SRB_IO_CONTROL) + SENDIDLENGTH];
            SRB_IO_CONTROL* p = (SRB_IO_CONTROL*)buf;
            SENDCMDINPARAMS* in_ = (SENDCMDINPARAMS*)(buf + sizeof(SRB_IO_CONTROL));
            DWORD nRet = 0;
            DStdLib::memset(buf, 0, sizeof(buf));
            p->HeaderLength = sizeof(SRB_IO_CONTROL);
            p->Timeout = 10000;
            p->Length = (ULONG)SENDIDLENGTH;
            p->ControlCode = IOCTL_SCSI_MINIPORT_IDENTIFY;
            DStdLib::strncpy((char*)p->Signature, "SCSIDISK", 8);
            in_->irDriveRegs.bCommandReg = IDE_ATA_IDENTIFY;
            in_->bDriveNumber = (BYTE)drive;
            if (::DeviceIoControl(h, IOCTL_SCSI_MINIPORT, buf,
                                  (DWORD)(sizeof(SRB_IO_CONTROL) + sizeof(SENDCMDINPARAMS) - 1), buf,
                                  (DWORD)(sizeof(SRB_IO_CONTROL) + SENDIDLENGTH), &nRet, nullptr))
            {
                SENDCMDOUTPARAMS* pOut = (SENDCMDOUTPARAMS*)(buf + sizeof(SRB_IO_CONTROL));
                IDSECTOR* pId = (IDSECTOR*)(pOut->bBuffer);
                if (pId->sModelNumber[0])
                {
                    DWORD diskdata[256];
                    USHORT* pIdSector = (USHORT*)pId;
                    for (int i = 0; i < 256; i++)
                        diskdata[i] = pIdSector[i];
                    _ConvertATAString(diskdata, 10, 19, out, cap);
                    if (out[0] != 0)
                    {
                        ::CloseHandle(h);
                        return true;
                    }
                }
            }
        }
        ::CloseHandle(h);
    }
    return false;
}

}  // namespace _DSysInfo_PhysDrive

#endif  // BUILD_FOR_WINDOWS

DBool DBaseAPI::WinReadDiskSerial(char* buf, DInt32 cap)
{
    if (buf == nullptr || cap <= 0) return false;
    buf[0] = 0;
#if defined(BUILD_FOR_WINDOWS)
    if (_DSysInfo_PhysDrive::_ReadStoragePropertySerial(buf, cap)) return true;
    if (_DSysInfo_PhysDrive::_ReadPhysicalDrive(buf, cap)) return true;
    return _DSysInfo_PhysDrive::_ReadIdeDriveAsScsi(buf, cap);
#else
    return false;
#endif
}

DBool DBaseAPI::WinReadDiskProductId(char* buf, DInt32 cap)
{
    if (buf == nullptr || cap <= 0) return false;
    buf[0] = 0;
#if defined(BUILD_FOR_WINDOWS)
    for (int drive = 0; drive < MAX_IDE_DRIVES; drive++)
    {
        wchar_t driveName[32];
        DStdLib::memcpy(driveName, L"\\\\.\\PhysicalDrive0", 18 * sizeof(wchar_t));
        driveName[17] = (wchar_t)(L'0' + drive);
        driveName[18] = 0;
        HANDLE h = ::CreateFileW(driveName, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) continue;
        STORAGE_PROPERTY_QUERY q;
        DWORD nRet = 0;
        char rb[1024];
        DStdLib::memset(&q, 0, sizeof(q));
        q.PropertyId = StorageDeviceProperty;
        q.QueryType = PropertyStandardQuery;
        DStdLib::memset(rb, 0, sizeof(rb));
        DBool ok = false;
        if (::DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), rb, sizeof(rb) - 1, &nRet, nullptr) &&
            nRet >= sizeof(STORAGE_DEVICE_DESCRIPTOR))
        {
            rb[nRet < sizeof(rb) ? nRet : (sizeof(rb) - 1)] = 0;
            STORAGE_DEVICE_DESCRIPTOR* d = (STORAGE_DEVICE_DESCRIPTOR*)rb;
            if (d->ProductIdOffset >= sizeof(STORAGE_DEVICE_DESCRIPTOR) && d->ProductIdOffset < nRet)
            {
                const char* p = rb + d->ProductIdOffset;
                while (*p == ' ' || *p == '\t')
                    p++;
                DInt32 slen = (DInt32)DStdLib::strlen(p);
                while (slen > 0 &&
                       (p[slen - 1] == ' ' || p[slen - 1] == '\t' || p[slen - 1] == '\r' || p[slen - 1] == '\n'))
                    slen--;
                if (slen > 0 && DStdLib::isalnum((DByte)*p))
                {
                    if (slen >= cap) slen = cap - 1;
                    DStdLib::memcpy(buf, p, (DSizeT)slen);
                    buf[slen] = 0;
                    ok = true;
                }
            }
        }
        ::CloseHandle(h);
        if (ok) return true;
    }
    return false;
#else
    return false;
#endif
}

DBool DBaseAPI::GetMachineID(char* buf, DInt32 cap)
{
    if (buf == nullptr || cap <= 0) return false;
    buf[0] = 0;
#if defined(BUILD_FOR_WINDOWS)
    // 系统盘卷序列号 (W 版路径, 兼容任意语言系统盘挂载).
    wchar_t wsysdir[MAX_PATH];
    DWORD sysLen = ::GetSystemDirectoryW(wsysdir, MAX_PATH);
    DWORD sn = 0;
    DBool volOk = false;
    if (sysLen >= 3 && wsysdir[1] == L':')
    {
        wchar_t wroot[4] = { wsysdir[0], L':', L'\\', 0 };
        volOk = (::GetVolumeInformationW(wroot, nullptr, 0, &sn, nullptr, nullptr, nullptr, 0) != 0);
    }

    // MachineGuid 走 HKLM\SOFTWARE\Microsoft\Cryptography (W 版读取转 UTF-8).
    char guid[MAX_PATH];
    guid[0] = 0;
    DBool guidOk = false;
    HKEY hKey = nullptr;
    if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", 0, KEY_READ | KEY_WOW64_64KEY,
                        &hKey) == ERROR_SUCCESS)
    {
        wchar_t wguid[MAX_PATH];
        DStdLib::memset(wguid, 0, sizeof(wguid));
        DWORD dwBytes = (DWORD)((MAX_PATH - 1) * sizeof(wchar_t));
        DWORD type = 0;
        if (::RegQueryValueExW(hKey, L"MachineGuid", nullptr, &type, (LPBYTE)wguid, &dwBytes) == ERROR_SUCCESS &&
            (type == REG_SZ || type == REG_EXPAND_SZ) && wguid[0] != 0)
        {
            wguid[MAX_PATH - 1] = 0;
            int nb = ::WideCharToMultiByte(CP_UTF8, 0, wguid, -1, guid, (int)sizeof(guid), nullptr, nullptr);
            if (nb > 1)
                guidOk = true;
            else
                guid[0] = 0;
        }
        ::RegCloseKey(hKey);
    }
    if (!guidOk && (!volOk || sn == 0)) return false;

    DInt32 n = DStdLib::snprintf(buf, cap, "%x-%s", (unsigned)sn, guid);
    if (n <= 0 || n >= cap)
    {
        buf[0] = 0;
        return false;
    }
    return true;
#elif defined(BUILD_FOR_LINUX) && !defined(BUILD_FOR_ANDROID)
    // systemd 装机时生成、之后不变的 32 位十六进制; 老系统 / 容器里没有时退到 D-Bus 那份 (内容同格式)。
    // 文件末尾带换行, 只收十六进制位, 不是 32 位就当没有 (空文件 = 首次启动前的占位, 不能当 ID)。
    static const char* const kPaths[] = { "/etc/machine-id", "/var/lib/dbus/machine-id" };
    for (DInt32 p = 0; p < 2; p++)
    {
        int fd;
        do
        {
            fd = ::open(kPaths[p], O_RDONLY | O_CLOEXEC);
        } while (fd < 0 && errno == EINTR);
        if (fd < 0) continue;
        char raw[64];
        ssize_t n;
        do
        {
            n = ::read(fd, raw, sizeof(raw));
        } while (n < 0 && errno == EINTR);
        ::close(fd);
        DInt32 hex = 0;
        for (ssize_t i = 0; i < n; i++)
        {
            char c = raw[i];
            DBool isHex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!isHex) break;
            hex++;
        }
        if (hex != 32 || cap < 33) continue;
        DStdLib::memcpy(buf, raw, 32);
        buf[32] = 0;
        return true;
    }
    return false;
#elif defined(BUILD_FOR_MAC) && (BUILD_FOR_MAC == 1)
    // 硬件 UUID (= IOPlatformUUID, "系统信息"里那个), gethostuuid 在 libSystem 里, 不用链 IOKit。
    unsigned char u[16];
    struct timespec wait = { 1, 0 };
    if (::gethostuuid(u, &wait) != 0) return false;
    if (cap < 37) return false;
    DStdLib::snprintf(buf, cap, "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X", u[0], u[1],
                      u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
    return true;
#else
    return false;  // iOS (应用拿不到设备级 ID, 该用 identifierForVendor) / Android
#endif
}

DBool DBaseAPI::WinGetMachineID(char* buf, DInt32 cap)
{
#if defined(BUILD_FOR_WINDOWS)
    return GetMachineID(buf, cap);
#else
    if (buf != nullptr && cap > 0) buf[0] = 0;
    return false;  // 保持弃用前的语义: 非 Windows 恒 false
#endif
}

DInt32 DBaseAPI::EnumAdapterInfo(DVoid (*cb)(const DAdapterInfo* info, DVoid* ud), DVoid* ud)
{
    if (cb == nullptr) return 0;
#if defined(BUILD_FOR_WINDOWS)
    DWORD bufLen = 0;
    DWORD r = ::GetAdaptersInfo(nullptr, &bufLen);
    if (r == ERROR_NO_DATA) return 0;
    if (r != 0 && r != ERROR_BUFFER_OVERFLOW) return -1;
    if (bufLen == 0) return 0;
    IP_ADAPTER_INFO* p = nullptr;
    for (int attempt = 0; attempt < 3; ++attempt)
    {
        p = (IP_ADAPTER_INFO*)DALLOC(bufLen);
        if (!p) return -1;
        r = ::GetAdaptersInfo(p, &bufLen);
        if (r == 0) break;
        DFREE(p);
        p = nullptr;
        if (r == ERROR_NO_DATA) return 0;
        if (r != ERROR_BUFFER_OVERFLOW || bufLen == 0) return -1;
    }
    if (!p) return -1;
    DInt32 n = 0;
    for (IP_ADAPTER_INFO* a = p; a != nullptr; a = a->Next)
    {
        DAdapterInfo info;
        DStdLib::memset(&info, 0, sizeof(info));
        DStdLib::strncpy(info.name, a->AdapterName, sizeof(info.name) - 1);
        DStdLib::strncpy(info.description, a->Description, sizeof(info.description) - 1);
        UINT mcap = a->AddressLength < 6 ? a->AddressLength : 6;
        for (UINT i = 0; i < mcap; i++)
            info.mac[i] = a->Address[i];
        info.type = a->Type;
        info.dhcpEnabled = a->DhcpEnabled != 0;
        DStdLib::strncpy(info.primaryIp, a->IpAddressList.IpAddress.String, sizeof(info.primaryIp) - 1);
        DStdLib::strncpy(info.primaryMask, a->IpAddressList.IpMask.String, sizeof(info.primaryMask) - 1);
        DStdLib::strncpy(info.gateway, a->GatewayList.IpAddress.String, sizeof(info.gateway) - 1);
        DStdLib::strncpy(info.dhcpServer, a->DhcpServer.IpAddress.String, sizeof(info.dhcpServer) - 1);
        DStdLib::strncpy(info.primaryWins, a->PrimaryWinsServer.IpAddress.String, sizeof(info.primaryWins) - 1);
        DStdLib::strncpy(info.secondaryWins, a->SecondaryWinsServer.IpAddress.String, sizeof(info.secondaryWins) - 1);
        info.leaseObtainedTs = (DUInt64)a->LeaseObtained;
        info.leaseExpiresTs = (DUInt64)a->LeaseExpires;
        cb(&info, ud);
        n++;
    }
    DFREE(p);
    return n;
#else
    (void)ud;
    return 0;  // POSIX 暂不实装富 adapter 信息 — 调用方走 EnumNormalMacs +
               // DNetAPI::ListIPv4Interfaces 拼出.
#endif
}

static DAtomInt32 s_dlpProcessSandboxFlags = 0;
#if defined(BUILD_FOR_WINDOWS)
static DAtomPtr s_selfSandboxJob = 0;
#endif

DUInt32 DBaseAPI::GetProcessSandboxFlags()
{
    return (DUInt32)DAtomLoad32(&s_dlpProcessSandboxFlags);
}

DBool DBaseAPI::ApplyProcessSandbox(DUInt64 maxMemoryBytes, DUInt32 maxCpuSeconds, DBool disallowChildSpawn)
{
    DUInt32 appliedFlags = 0u;
#if defined(BUILD_FOR_WINDOWS)
    (void)maxCpuSeconds;
    if (DAtomLoadPtr(&s_selfSandboxJob) != nullptr)
    {
        // 已绑定进程级 KILL_ON_JOB_CLOSE JobObject，复用既有沙箱并绝不 CloseHandle（否则立即自杀终止进程）
        appliedFlags |= ((DUInt32)DAtomLoad32(&s_dlpProcessSandboxFlags) & (0x01u | 0x02u | 0x08u));
        if ((appliedFlags & 0x01u) == 0u) appliedFlags |= 0x01u;
    }
    else
    {
        HANDLE hJob = ::CreateJobObjectW(nullptr, nullptr);
        if (hJob != nullptr)
        {
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION extInfo;
            DStdLib::memset(&extInfo, 0, sizeof(extInfo));
            extInfo.BasicLimitInformation.LimitFlags =
                JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if (disallowChildSpawn)
            {
                extInfo.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                extInfo.BasicLimitInformation.ActiveProcessLimit = 1;
            }
            if (maxMemoryBytes >= (DUInt64)(16u * 1024u * 1024u))
            {
                DUInt64 capped = maxMemoryBytes;
#if !defined(TARGET_64BIT) || (TARGET_64BIT == 0)
                if (capped > (DUInt64)0x7FFFFFFFu) capped = (DUInt64)0x7FFFFFFFu;
#endif
                extInfo.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
                extInfo.ProcessMemoryLimit = (SIZE_T)capped;
            }
            ::SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &extInfo, sizeof(extInfo));

            JOBOBJECT_BASIC_UI_RESTRICTIONS uiRest;
            DStdLib::memset(&uiRest, 0, sizeof(uiRest));
            uiRest.UIRestrictionsClass = JOB_OBJECT_UILIMIT_DESKTOP | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS |
                                         JOB_OBJECT_UILIMIT_EXITWINDOWS | JOB_OBJECT_UILIMIT_GLOBALATOMS |
                                         JOB_OBJECT_UILIMIT_HANDLES | JOB_OBJECT_UILIMIT_READCLIPBOARD |
                                         JOB_OBJECT_UILIMIT_WRITECLIPBOARD | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS;
            DBool uiOk = (::SetInformationJobObject(hJob, JobObjectBasicUIRestrictions, &uiRest, sizeof(uiRest)) != 0);

            if (::AssignProcessToJobObject(hJob, ::GetCurrentProcess()))
            {
                appliedFlags |= 0x01u;  // JobObject active
                if (uiOk) appliedFlags |= 0x02u;
                if (disallowChildSpawn) appliedFlags |= 0x08u;
                // Job 句柄随沙箱子进程生命周期由 OS 回收；原子 CAS 固定首个句柄，并发竞态下绝不关闭已绑定 KILL_ON_JOB_CLOSE 句柄
                DVoid* expected = nullptr;
                (void)DAtomCmpXchgPtr(&s_selfSandboxJob, &expected, (DVoid*)hJob);
            }
            else
            {
                ::CloseHandle(hJob);
            }
        }
    }

    // Milestone 24: Windows Process Mitigation Policies (kernel32 动态解析, 无旧系统导入依赖)
    typedef BOOL(WINAPI * SetProcMitigationFn)(PROCESS_MITIGATION_POLICY, PVOID, SIZE_T);
    HMODULE hK32 = ::GetModuleHandleW(L"kernel32.dll");
    SetProcMitigationFn fnMit =
        hK32 ? (SetProcMitigationFn)(DVoid*)::GetProcAddress(hK32, "SetProcessMitigationPolicy") : nullptr;
    if (fnMit != nullptr)
    {
        PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY extPol;
        DStdLib::memset(&extPol, 0, sizeof(extPol));
        extPol.DisableExtensionPoints = 1;
        if (fnMit(ProcessExtensionPointDisablePolicy, &extPol, sizeof(extPol)))
        {
            appliedFlags |= 0x04u;
        }

        PROCESS_MITIGATION_IMAGE_LOAD_POLICY imgPol;
        DStdLib::memset(&imgPol, 0, sizeof(imgPol));
        imgPol.NoRemoteImages = 1;
        imgPol.NoLowMandatoryLabelImages = 1;
        if (fnMit(ProcessImageLoadPolicy, &imgPol, sizeof(imgPol)))
        {
            appliedFlags |= 0x20u;
        }

        if (disallowChildSpawn)
        {
            // ProcessChildProcessPolicy (枚举值 13): 内核级禁止创建任何子进程
            struct DlpChildProcMitPolicy
            {
                DWORD Flags;
            };
            DlpChildProcMitPolicy cpPol;
            cpPol.Flags = 1u;  // NoChildProcessCreation
            if (fnMit((PROCESS_MITIGATION_POLICY)13, &cpPol, sizeof(cpPol)))
            {
                appliedFlags |= 0x08u;
            }
        }
    }

    DAtomStore32(&s_dlpProcessSandboxFlags, (DInt32)appliedFlags);
    return (appliedFlags != 0u);
#else
    DBool isSanitized = false;
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
    isSanitized = true;
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
    isSanitized = true;
#endif
#endif

#if defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
#if defined(PR_SET_NO_NEW_PRIVS)
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0) appliedFlags |= 0x02u;
#endif
#if defined(PR_SET_DUMPABLE)
    if (!isSanitized && ::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0) appliedFlags |= 0x04u;
#endif
#endif

    struct rlimit rlCore;
    rlCore.rlim_cur = 0;
    rlCore.rlim_max = 0;
    if (::setrlimit(RLIMIT_CORE, &rlCore) == 0) appliedFlags |= 0x01u;

    if (maxCpuSeconds > 0)
    {
        struct rlimit rlCpu;
        rlCpu.rlim_cur = (rlim_t)maxCpuSeconds;
        rlCpu.rlim_max = (rlim_t)maxCpuSeconds;
        if (::setrlimit(RLIMIT_CPU, &rlCpu) == 0) appliedFlags |= 0x01u;
    }

    // 限制子进程单文件写盘上限 (16 MB) 与文件描述符上限 (256), 仅降低 soft/hard 不提权
    {
        struct rlimit rlFsize;
        if (::getrlimit(RLIMIT_FSIZE, &rlFsize) == 0)
        {
            rlim_t lim = (rlim_t)(16u * 1024u * 1024u);
            if (rlFsize.rlim_max == RLIM_INFINITY || rlFsize.rlim_max > lim) rlFsize.rlim_max = lim;
            if (rlFsize.rlim_cur == RLIM_INFINITY || rlFsize.rlim_cur > lim) rlFsize.rlim_cur = lim;
            if (::setrlimit(RLIMIT_FSIZE, &rlFsize) == 0) appliedFlags |= 0x20u;
        }
        struct rlimit rlNoFile;
        if (::getrlimit(RLIMIT_NOFILE, &rlNoFile) == 0)
        {
            rlim_t lim = 256;
            if (rlNoFile.rlim_cur == RLIM_INFINITY || rlNoFile.rlim_cur > lim)
            {
                rlNoFile.rlim_cur = lim;
                if (::setrlimit(RLIMIT_NOFILE, &rlNoFile) == 0) appliedFlags |= 0x20u;
            }
            else
            {
                appliedFlags |= 0x20u;
            }
        }
    }

    if (!isSanitized && maxMemoryBytes >= (DUInt64)(32u * 1024u * 1024u))
    {
        struct rlimit rlData;
        rlData.rlim_cur = (rlim_t)maxMemoryBytes;
        rlData.rlim_max = (rlim_t)maxMemoryBytes;
        if (::setrlimit(RLIMIT_DATA, &rlData) == 0) appliedFlags |= 0x01u;
    }

    // Milestone 24: Linux seccomp-bpf 危险系统调用拦截滤器 (fail-closed EPERM, 跨 x86_64/aarch64)
#if defined(BUILD_FOR_LINUX) && defined(SECCOMP_MODE_FILTER) && defined(PR_SET_SECCOMP) && \
    (defined(__x86_64__) || defined(__aarch64__))
    if ((appliedFlags & 0x02u) != 0u)
    {
#if defined(__x86_64__)
        const DUInt32 kExpectedArch = AUDIT_ARCH_X86_64;
#else
        const DUInt32 kExpectedArch = AUDIT_ARCH_AARCH64;
#endif
        struct sock_filter prog[64];
        DUInt16 pc = 0;
        auto emit = [&](DUInt16 code, DUInt8 jt, DUInt8 jf, DUInt32 k)
        {
            if (pc < 64)
            {
                prog[pc].code = code;
                prog[pc].jt = jt;
                prog[pc].jf = jf;
                prog[pc].k = k;
                ++pc;
            }
        };
        // 检查架构匹配 (若不匹配直接 EPERM)
        emit(BPF_LD | BPF_W | BPF_ABS, 0, 0, (DUInt32)offsetof(struct seccomp_data, arch));
        emit(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, kExpectedArch);
        emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA));
        // 加载 syscall nr
        emit(BPF_LD | BPF_W | BPF_ABS, 0, 0, (DUInt32)offsetof(struct seccomp_data, nr));

        auto denySyscall = [&](DUInt32 nr)
        {
            if (pc + 2 <= 62)
            {
                emit(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, nr);
                emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA));
            }
        };
#if defined(__NR_mount)
        denySyscall((DUInt32)__NR_mount);
#endif
#if defined(__NR_umount2)
        denySyscall((DUInt32)__NR_umount2);
#endif
#if defined(__NR_chroot)
        denySyscall((DUInt32)__NR_chroot);
#endif
#if defined(__NR_pivot_root)
        denySyscall((DUInt32)__NR_pivot_root);
#endif
#if defined(__NR_reboot)
        denySyscall((DUInt32)__NR_reboot);
#endif
#if defined(__NR_kexec_load)
        denySyscall((DUInt32)__NR_kexec_load);
#endif
#if defined(__NR_init_module)
        denySyscall((DUInt32)__NR_init_module);
#endif
#if defined(__NR_finit_module)
        denySyscall((DUInt32)__NR_finit_module);
#endif
#if defined(__NR_delete_module)
        denySyscall((DUInt32)__NR_delete_module);
#endif
#if defined(__NR_bpf)
        denySyscall((DUInt32)__NR_bpf);
#endif
#if defined(__NR_keyctl)
        denySyscall((DUInt32)__NR_keyctl);
#endif
#if defined(__NR_add_key)
        denySyscall((DUInt32)__NR_add_key);
#endif
#if defined(__NR_setns)
        denySyscall((DUInt32)__NR_setns);
#endif
#if defined(__NR_unshare)
        denySyscall((DUInt32)__NR_unshare);
#endif
        if (!isSanitized)
        {
#if defined(__NR_ptrace)
            denySyscall((DUInt32)__NR_ptrace);
#endif
            if (disallowChildSpawn)
            {
#if defined(__NR_execve)
                denySyscall((DUInt32)__NR_execve);
#endif
#if defined(__NR_execveat)
                denySyscall((DUInt32)__NR_execveat);
#endif
            }
        }
        emit(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);

        struct sock_fprog fprog;
        fprog.len = pc;
        fprog.filter = prog;
        if (::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog, 0, 0) == 0)
        {
            appliedFlags |= 0x10u;  // seccomp-bpf active
            if (!isSanitized && disallowChildSpawn) appliedFlags |= 0x08u;
        }
    }
#else
    (void)disallowChildSpawn;
#endif

    DAtomStore32(&s_dlpProcessSandboxFlags, (DInt32)appliedFlags);
    return (appliedFlags != 0u);
#endif
}

DInt32 DBaseAPI::StdioRead(DByte* buf, DInt32 cap)
{
    if (buf == nullptr || cap <= 0) return -1;
#if defined(BUILD_FOR_WINDOWS)
    HANDLE hIn = ::GetStdHandle(STD_INPUT_HANDLE);
    if (hIn == nullptr || hIn == INVALID_HANDLE_VALUE) return -1;
    DWORD got = 0;
    if (!::ReadFile(hIn, buf, (DWORD)cap, &got, nullptr))
    {
        DWORD err = ::GetLastError();
        if (err == ERROR_BROKEN_PIPE || err == ERROR_HANDLE_EOF) return 0;
        return -1;
    }
    return (DInt32)got;
#else
    for (;;)
    {
        ssize_t n = ::read(0, buf, (size_t)cap);
        if (n < 0 && errno == EINTR) continue;
        return (n < 0) ? -1 : (DInt32)n;
    }
#endif
}

DInt32 DBaseAPI::StdioWrite(const DByte* buf, DInt32 len)
{
    if (buf == nullptr || len < 0) return -1;
    if (len == 0) return 0;
#if defined(BUILD_FOR_WINDOWS)
    HANDLE hOut = ::GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut == nullptr || hOut == INVALID_HANDLE_VALUE) return -1;
    DInt32 total = 0;
    while (total < len)
    {
        DWORD wrote = 0;
        if (!::WriteFile(hOut, buf + total, (DWORD)(len - total), &wrote, nullptr)) return -1;
        if (wrote == 0) return -1;
        total += (DInt32)wrote;
    }
    return total;
#else
    DInt32 total = 0;
    while (total < len)
    {
        ssize_t n = ::write(1, buf + total, (size_t)(len - total));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        total += (DInt32)n;
    }
    return total;
#endif
}

DBool DBaseAPI::DisableCoreDumps()
{
#if defined(BUILD_FOR_WINDOWS)
    ::SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    return true;
#else
    DBool ok = false;
    struct rlimit rlCore;
    rlCore.rlim_cur = 0;
    rlCore.rlim_max = 0;
    if (::setrlimit(RLIMIT_CORE, &rlCore) == 0) ok = true;

    DBool isSanitized = false;
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
    isSanitized = true;
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
    isSanitized = true;
#endif
#endif

#if (defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)) && defined(PR_SET_DUMPABLE)
    if (!isSanitized && ::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0) ok = true;
#else
    (void)isSanitized;
#endif
    return ok;
#endif
}

DBool DBaseAPI::LockMemory(DVoid* ptr, DSizeT len)
{
    if (ptr == nullptr || len == 0) return false;
#if defined(BUILD_FOR_WINDOWS)
    return ::VirtualLock(ptr, (SIZE_T)len) != FALSE;
#else
    return ::mlock(ptr, (size_t)len) == 0;
#endif
}

DBool DBaseAPI::UnlockMemory(DVoid* ptr, DSizeT len)
{
    if (ptr == nullptr || len == 0) return false;
#if defined(BUILD_FOR_WINDOWS)
    return ::VirtualUnlock(ptr, (SIZE_T)len) != FALSE;
#else
    return ::munlock(ptr, (size_t)len) == 0;
#endif
}

DBool DBaseAPI::GetProcessRUsage(DProcessRUsage* out)
{
    if (out == nullptr) return false;
    DStdLib::memset(out, 0, sizeof(*out));
#if defined(BUILD_FOR_WINDOWS)
    HANDLE proc = ::GetCurrentProcess();
    FILETIME ftCreate, ftExit, ftKernel, ftUser;
    if (!::GetProcessTimes(proc, &ftCreate, &ftExit, &ftKernel, &ftUser)) return false;
    ULARGE_INTEGER u, k;
    u.LowPart = ftUser.dwLowDateTime;
    u.HighPart = ftUser.dwHighDateTime;
    k.LowPart = ftKernel.dwLowDateTime;
    k.HighPart = ftKernel.dwHighDateTime;
    out->userTimeUs = u.QuadPart / 10ULL;    // 100ns -> us
    out->systemTimeUs = k.QuadPart / 10ULL;  // 100ns -> us

    PROCESS_MEMORY_COUNTERS pmc;
    DStdLib::memset(&pmc, 0, sizeof(pmc));
    pmc.cb = sizeof(pmc);
    if (::GetProcessMemoryInfo(proc, &pmc, sizeof(pmc)))
    {
        out->currentRssBytes = (DUInt64)pmc.WorkingSetSize;
        out->maxRssBytes = (DUInt64)pmc.PeakWorkingSetSize;
        out->pageFaults = (DUInt64)pmc.PageFaultCount;
    }
    return true;
#else
    struct rusage ru;
    DStdLib::memset(&ru, 0, sizeof(ru));
    if (::getrusage(RUSAGE_SELF, &ru) != 0) return false;
    out->userTimeUs = (DUInt64)ru.ru_utime.tv_sec * 1000000ULL + (DUInt64)ru.ru_utime.tv_usec;
    out->systemTimeUs = (DUInt64)ru.ru_stime.tv_sec * 1000000ULL + (DUInt64)ru.ru_stime.tv_usec;
#if defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    out->maxRssBytes = (DUInt64)ru.ru_maxrss;  // Darwin ru_maxrss is already bytes
#else
    out->maxRssBytes = (DUInt64)ru.ru_maxrss * 1024ULL;  // Linux ru_maxrss is KiB
#endif
    out->currentRssBytes = GetWorkingSetBytes();
    if (out->currentRssBytes == 0ULL) out->currentRssBytes = out->maxRssBytes;
    out->pageFaults = (DUInt64)ru.ru_majflt;
    return true;
#endif
}

DDouble DBaseAPI::GetSystemUptimeSec()
{
#if defined(BUILD_FOR_WINDOWS)
    return (DDouble)::GetTickCount64() / 1000.0;
#else
    struct timespec ts;
    DStdLib::memset(&ts, 0, sizeof(ts));
#if defined(CLOCK_BOOTTIME)
    if (::clock_gettime(CLOCK_BOOTTIME, &ts) == 0) return (DDouble)ts.tv_sec + (DDouble)ts.tv_nsec * 1.0e-9;
#endif
    if (::clock_gettime(CLOCK_MONOTONIC, &ts) == 0) return (DDouble)ts.tv_sec + (DDouble)ts.tv_nsec * 1.0e-9;
    return 0.0;
#endif
}

DBool DBaseAPI::GetLoadAvg(DDouble out[3])
{
    if (out == nullptr) return false;
    out[0] = out[1] = out[2] = 0.0;
#if defined(BUILD_FOR_WINDOWS)
    // 与 libuv uv_loadavg 一致: Windows 无 POSIX load average 概念, 置零返 true
    return true;
#elif defined(BUILD_FOR_LINUX) || defined(BUILD_FOR_ANDROID)
    int fd = ::open("/proc/loadavg", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char buf[128];
    ssize_t n = ::read(fd, buf, sizeof(buf) - 1);
    ::close(fd);
    if (n <= 0) return false;
    buf[n] = '\0';
    const char* p = buf;
    for (DInt32 i = 0; i < 3; ++i)
    {
        while (*p == ' ' || *p == '\t')
            ++p;
        if (*p < '0' || *p > '9') return false;
        DDouble v = 0.0;
        while (*p >= '0' && *p <= '9')
        {
            v = v * 10.0 + (DDouble)(*p - '0');
            ++p;
        }
        if (*p == '.')
        {
            ++p;
            DDouble frac = 0.1;
            while (*p >= '0' && *p <= '9')
            {
                v += (DDouble)(*p - '0') * frac;
                frac *= 0.1;
                ++p;
            }
        }
        out[i] = v;
    }
    return true;
#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    double avgs[3] = { 0.0, 0.0, 0.0 };
    if (::getloadavg(avgs, 3) != 3) return false;
    out[0] = avgs[0];
    out[1] = avgs[1];
    out[2] = avgs[2];
    return true;
#else
    return false;
#endif
}

DUInt32 DBaseAPI::GetAvailableParallelism()
{
#if defined(BUILD_FOR_WINDOWS)
    DWORD active = ::GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    if (active > 0) return (DUInt32)active;
    return GetCPUCount();
#elif defined(BUILD_FOR_LINUX)
    cpu_set_t set;
    CPU_ZERO(&set);
    if (::sched_getaffinity(0, sizeof(set), &set) == 0)
    {
        int cnt = CPU_COUNT(&set);
        if (cnt > 0) return (DUInt32)cnt;
    }
    return GetCPUCount();
#else
    return GetCPUCount();
#endif
}

DBool DBaseAPI::FileAllocate(DInt32 fd, DInt64 offset, DInt64 len)
{
    if (!FileFdValid(fd) || offset < 0 || len <= 0) return false;
    if (offset > (DInt64)0x7FFFFFFFFFFFFFFFLL - len) return false;
    const DInt64 endPos = offset + len;
#if defined(BUILD_FOR_WINDOWS)
    DInt64 curSz = FileSizeFd(fd);
    if (curSz < 0) return false;
    if (endPos <= curSz) return true;
    return FileTruncateFd(fd, endPos);
#elif defined(BUILD_FOR_LINUX)
    int rc;
    do
    {
        rc = ::fallocate((int)fd, 0, (off_t)offset, (off_t)len);
    } while (rc < 0 && errno == EINTR);
    if (rc == 0) return true;
    if (errno == EOPNOTSUPP || errno == ENOSYS)
    {
        DInt64 curSz = FileSizeFd(fd);
        if (curSz < 0) return false;
        if (curSz >= endPos) return true;
        return FileTruncateFd(fd, endPos);
    }
    return false;
#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)
    fstore_t store;
    DStdLib::memset(&store, 0, sizeof(store));
    store.fst_flags = F_ALLOCATECONTIG;
    store.fst_posmode = F_PEOFPOSMODE;
    store.fst_offset = (off_t)offset;
    store.fst_length = (off_t)len;
    if (::fcntl((int)fd, F_PREALLOCATE, &store) != 0)
    {
        store.fst_flags = F_ALLOCATEALL;
        (void)::fcntl((int)fd, F_PREALLOCATE, &store);
    }
    DInt64 curSz = FileSizeFd(fd);
    if (curSz < 0) return false;
    if (endPos > curSz) return FileTruncateFd(fd, endPos);
    return true;
#else
    DInt64 curSz = FileSizeFd(fd);
    if (curSz < 0) return false;
    if (endPos > curSz) return FileTruncateFd(fd, endPos);
    return true;
#endif
}
