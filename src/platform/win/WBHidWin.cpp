//
//  WBHidWin.cpp —— Windows 零依赖 USB HID 硬件钱包传输层 (动态加载 System32 hid.dll / setupapi.dll)
//
#include "shell/WBHidPlatform.h"
#include "Base/DNew.h"
#include "Base/DStdLib.h"
#include <windows.h>

#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800
#endif

namespace
{
#pragma pack(push, 1)
struct _HidAttributes
{
    ULONG Size;
    USHORT VendorID;
    USHORT ProductID;
    USHORT VersionNumber;
};
#pragma pack(pop)

struct _SpDevInterfaceData
{
    DWORD cbSize;
    GUID InterfaceClassGuid;
    DWORD Flags;
    ULONG_PTR Reserved;
};

struct _SpDevInterfaceDetailDataW
{
    DWORD cbSize;
    WCHAR DevicePath[1];
};

typedef VOID(WINAPI* PFN_HidD_GetHidGuid)(GUID*);
typedef BOOLEAN(WINAPI* PFN_HidD_GetAttributes)(HANDLE, _HidAttributes*);
typedef BOOLEAN(WINAPI* PFN_HidD_GetSerialNumberString)(HANDLE, PVOID, ULONG);

typedef PVOID _HDevInfo;
typedef _HDevInfo(WINAPI* PFN_SetupDiGetClassDevsW)(const GUID*, PCWSTR, HWND, DWORD);
typedef BOOL(WINAPI* PFN_SetupDiEnumDeviceInterfaces)(_HDevInfo, PVOID, const GUID*, DWORD, _SpDevInterfaceData*);
typedef BOOL(WINAPI* PFN_SetupDiGetDeviceInterfaceDetailW)(_HDevInfo, _SpDevInterfaceData*, _SpDevInterfaceDetailDataW*,
                                                           DWORD, PDWORD, PVOID);
typedef BOOL(WINAPI* PFN_SetupDiDestroyDeviceInfoList)(_HDevInfo);

static const DWORD kDigcfPresent = 0x00000002u;
static const DWORD kDigcfDeviceInterface = 0x00000010u;

static DStringA _WideToUtf8(const WCHAR* ws)
{
    if (!ws || !ws[0]) return DStringA();
    const int need = ::WideCharToMultiByte(CP_UTF8, 0, ws, -1, NULL, 0, NULL, NULL);
    if (need <= 1 || need > 4096) return DStringA();
    DBuffer buf((DUInt32)need);
    if (buf.GetSize() != (DUInt32)need) return DStringA();
    const int wrote = ::WideCharToMultiByte(CP_UTF8, 0, ws, -1, (LPSTR)buf.GetBuf(), need, NULL, NULL);
    if (wrote <= 1) return DStringA();
    return DStringA((DCStr)buf.GetBuf(), wrote - 1);
}

static DBool _IsSafeHidDevicePath(DCStr path)
{
    if (!path) return false;
    // 仅允许 Windows 设备管理器枚举出的 HID 接口路径 (\\?\hid#...), 拒绝任何普通磁盘/UNC/管道路径
    static const char kPrefix[] = "\\\\?\\hid#";
    for (DInt32 i = 0; i < 8; ++i)
    {
        DChar c = path[i];
        if (c >= 'A' && c <= 'Z') c = (DChar)(c - 'A' + 'a');
        if (c != kPrefix[i]) return false;
    }
    const DInt32 len = (DInt32)DStdLib::strlen(path);
    return len >= 12 && len <= 512;
}

class _WBWinHidTransport : public IDBtcHidTransport
{
public:
    virtual DInt32 Enumerate(DBtcHwiDeviceInfo* outDevices, DInt32 maxDevices) override
    {
        if (!outDevices || maxDevices <= 0) return 0;

        HMODULE hHid = ::LoadLibraryExW(L"hid.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
        HMODULE hSetup = ::LoadLibraryExW(L"setupapi.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!hHid || !hSetup)
        {
            if (hHid) ::FreeLibrary(hHid);
            if (hSetup) ::FreeLibrary(hSetup);
            return 0;
        }

        PFN_HidD_GetHidGuid pGetGuid = (PFN_HidD_GetHidGuid)::GetProcAddress(hHid, "HidD_GetHidGuid");
        PFN_HidD_GetAttributes pGetAttr = (PFN_HidD_GetAttributes)::GetProcAddress(hHid, "HidD_GetAttributes");
        PFN_HidD_GetSerialNumberString pGetSerial =
            (PFN_HidD_GetSerialNumberString)::GetProcAddress(hHid, "HidD_GetSerialNumberString");
        PFN_SetupDiGetClassDevsW pGetDevs = (PFN_SetupDiGetClassDevsW)::GetProcAddress(hSetup, "SetupDiGetClassDevsW");
        PFN_SetupDiEnumDeviceInterfaces pEnumIf =
            (PFN_SetupDiEnumDeviceInterfaces)::GetProcAddress(hSetup, "SetupDiEnumDeviceInterfaces");
        PFN_SetupDiGetDeviceInterfaceDetailW pGetDetail =
            (PFN_SetupDiGetDeviceInterfaceDetailW)::GetProcAddress(hSetup, "SetupDiGetDeviceInterfaceDetailW");
        PFN_SetupDiDestroyDeviceInfoList pDestroy =
            (PFN_SetupDiDestroyDeviceInfoList)::GetProcAddress(hSetup, "SetupDiDestroyDeviceInfoList");

        DInt32 found = 0;
        if (pGetGuid && pGetAttr && pGetDevs && pEnumIf && pGetDetail && pDestroy)
        {
            GUID hidGuid;
            DStdLib::memset(&hidGuid, 0, sizeof(hidGuid));
            pGetGuid(&hidGuid);

            _HDevInfo infoSet = pGetDevs(&hidGuid, NULL, NULL, kDigcfPresent | kDigcfDeviceInterface);
            if (infoSet && infoSet != INVALID_HANDLE_VALUE)
            {
                _SpDevInterfaceData ifData;
                for (DWORD idx = 0; found < maxDevices && idx < 512; ++idx)
                {
                    DStdLib::memset(&ifData, 0, sizeof(ifData));
                    ifData.cbSize = sizeof(ifData);
                    if (!pEnumIf(infoSet, NULL, &hidGuid, idx, &ifData)) break;

                    DWORD reqBytes = 0;
                    pGetDetail(infoSet, &ifData, NULL, 0, &reqBytes, NULL);
                    if (reqBytes < sizeof(_SpDevInterfaceDetailDataW) || reqBytes > 8192u) continue;
                    DBuffer detBuf((DUInt32)reqBytes);
                    if (detBuf.GetSize() != (DUInt32)reqBytes) continue;
                    _SpDevInterfaceDetailDataW* det = (_SpDevInterfaceDetailDataW*)detBuf.GetBuf();
                    det->cbSize = (DWORD)(sizeof(DWORD) + sizeof(WCHAR));
                    // 64 位 Windows 上 SP_DEVICE_INTERFACE_DETAIL_DATA_W 的 cbSize 固定为 8, 32 位为 6
#if defined(_WIN64)
                    det->cbSize = 8;
#else
                    det->cbSize = 6;
#endif
                    if (!pGetDetail(infoSet, &ifData, det, reqBytes, NULL, NULL)) continue;

                    HANDLE hDev = ::CreateFileW(det->DevicePath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                                OPEN_EXISTING, 0, NULL);
                    if (hDev == INVALID_HANDLE_VALUE) continue;

                    _HidAttributes attr;
                    DStdLib::memset(&attr, 0, sizeof(attr));
                    attr.Size = sizeof(attr);
                    if (pGetAttr(hDev, &attr))
                    {
                        DBtcHwiVendor vendor = DBTC_HWI_UNKNOWN;
                        DStringA vendorName, modelName;
                        DBool supSign = false;
                        if (DBtcHwi::IdentifyUsbDevice(attr.VendorID, attr.ProductID, vendor, vendorName, modelName,
                                                       supSign))
                        {
                            DBtcHwiDeviceInfo& d = outDevices[found++];
                            d = DBtcHwiDeviceInfo();
                            d.vendor = vendor;
                            d.vid = attr.VendorID;
                            d.pid = attr.ProductID;
                            d.vendorName = vendorName;
                            d.modelName = modelName;
                            d.supportsUsbSign = supSign;
                            d.devicePath = _WideToUtf8(det->DevicePath);
                            if (pGetSerial)
                            {
                                WCHAR serW[128];
                                DStdLib::memset(serW, 0, sizeof(serW));
                                if (pGetSerial(hDev, serW, (ULONG)sizeof(serW))) d.serialNumber = _WideToUtf8(serW);
                            }
                        }
                    }
                    ::CloseHandle(hDev);
                }
                pDestroy(infoSet);
            }
        }

        ::FreeLibrary(hSetup);
        ::FreeLibrary(hHid);
        return found;
    }

    virtual DVoid* Open(DCStr devicePath) override
    {
        if (!_IsSafeHidDevicePath(devicePath)) return NULL;
        const int wlen = ::MultiByteToWideChar(CP_UTF8, 0, devicePath, -1, NULL, 0);
        if (wlen <= 1 || wlen > 1024) return NULL;
        WCHAR wpath[1024] = { 0 };
        const int conv = ::MultiByteToWideChar(CP_UTF8, 0, devicePath, -1, wpath, wlen);
        if (conv <= 1) return NULL;
        wpath[1023] = 0;
        HANDLE h = ::CreateFileW(wpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                 OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (h == INVALID_HANDLE_VALUE) return NULL;
        return (DVoid*)h;
    }

    virtual DBool WritePacket64(DVoid* handle, const DByte packet64[64]) override
    {
        if (!handle || !packet64) return false;
        HANDLE h = (HANDLE)handle;
        // Check actual WriteFile byte count: standard Report-ID-0 HID uses 65 bytes;
        // Trezor One HID v1 uses 64 bytes starting with Report ID 0x3F.
        DByte buf65[65];
        DWORD writeLen = 65u;
        if (packet64[0] == 0x3Fu)
        {
            DStdLib::memcpy(buf65, packet64, 64);
            writeLen = 64u;
        }
        else
        {
            buf65[0] = 0x00u;  // Windows HID Report ID 0
            DStdLib::memcpy(buf65 + 1, packet64, 64);
        }

        OVERLAPPED ov;
        DStdLib::memset(&ov, 0, sizeof(ov));
        ov.hEvent = ::CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!ov.hEvent) return false;

        DWORD written = 0;
        BOOL ok = ::WriteFile(h, buf65, writeLen, &written, &ov);
        if (!ok && ::GetLastError() == ERROR_IO_PENDING)
        {
            if (::WaitForSingleObject(ov.hEvent, 5000u) == WAIT_OBJECT_0)
            {
                ok = ::GetOverlappedResult(h, &ov, &written, FALSE);
            }
            else
            {
                ::CancelIoEx(h, &ov);
                DWORD dummy = 0;
                ::GetOverlappedResult(h, &ov, &dummy, TRUE);
                ok = FALSE;
            }
        }
        ::CloseHandle(ov.hEvent);
        return ok && written == writeLen;
    }

    virtual DBool ReadPacket64(DVoid* handle, DByte outPacket64[64], DUInt32 timeoutMs) override
    {
        if (!handle || !outPacket64) return false;
        HANDLE h = (HANDLE)handle;
        DByte buf65[65];
        DStdLib::memset(buf65, 0, sizeof(buf65));

        OVERLAPPED ov;
        DStdLib::memset(&ov, 0, sizeof(ov));
        ov.hEvent = ::CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!ov.hEvent) return false;

        DWORD got = 0;
        BOOL ok = ::ReadFile(h, buf65, 65u, &got, &ov);
        if (!ok && ::GetLastError() == ERROR_IO_PENDING)
        {
            if (::WaitForSingleObject(ov.hEvent, timeoutMs > 0u ? timeoutMs : 5000u) == WAIT_OBJECT_0)
            {
                ok = ::GetOverlappedResult(h, &ov, &got, FALSE);
            }
            else
            {
                ::CancelIoEx(h, &ov);
                DWORD dummy = 0;
                ::GetOverlappedResult(h, &ov, &dummy, TRUE);
                ok = FALSE;
            }
        }
        ::CloseHandle(ov.hEvent);
        if (!ok || got < 64u) return false;
        if (got >= 65u && buf65[0] == 0x00u)
            DStdLib::memcpy(outPacket64, buf65 + 1, 64);
        else
            DStdLib::memcpy(outPacket64, buf65, 64);
        return true;
    }

    virtual DVoid Close(DVoid* handle) override
    {
        if (handle) ::CloseHandle((HANDLE)handle);
    }
};

static _WBWinHidTransport g_winHid;
}  // namespace

IDBtcHidTransport* WBGetPlatformHidTransport()
{
    return &g_winHid;
}
