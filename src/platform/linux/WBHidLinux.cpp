//
//  WBHidLinux.cpp —— Linux 零依赖 USB HID 硬件钱包传输层 (原生 /dev/hidraw* + ioctl + poll)
//
#include "shell/WBHidPlatform.h"
#include "Base/DNew.h"
#include "Base/DStdLib.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/hidraw.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace
{
static DBool _IsSafeLinuxHidrawPath(DCStr path)
{
    if (!path) return false;
    // 严格仅允许 /dev/hidraw<数字> 字符设备路径，拒绝任何符号链接、路径穿越或普通文件
    static const char kPrefix[] = "/dev/hidraw";
    if (DStdLib::strncmp(path, kPrefix, 11) != 0) return false;
    DCStr p = path + 11;
    if (*p == 0) return false;
    DInt32 digits = 0;
    while (*p != 0)
    {
        if (*p < '0' || *p > '9') return false;
        if (++digits > 4) return false;
        ++p;
    }
    return true;
}

struct _WBLinuxHidHandle
{
    int fd;
};

class _WBLinuxHidTransport : public IDBtcHidTransport
{
public:
    virtual DInt32 Enumerate(DBtcHwiDeviceInfo* outDevices, DInt32 maxDevices) override
    {
        if (!outDevices || maxDevices <= 0) return 0;
        DIR* dir = ::opendir("/dev");
        if (!dir) return 0;

        DInt32 found = 0;
        struct dirent* ent = NULL;
        while (found < maxDevices && (ent = ::readdir(dir)) != NULL)
        {
            if (DStdLib::strncmp(ent->d_name, "hidraw", 6) != 0) continue;
            DChar fullPath[64];
            DStdLib::snprintf(fullPath, (DInt32)sizeof(fullPath), "/dev/%s", ent->d_name);
            if (!_IsSafeLinuxHidrawPath(fullPath)) continue;

            const int fd = ::open(fullPath, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
            if (fd < 0) continue;

            struct stat st;
            if (::fstat(fd, &st) != 0 || !S_ISCHR(st.st_mode))
            {
                ::close(fd);
                continue;
            }

            struct hidraw_devinfo rawInfo;
            DStdLib::memset(&rawInfo, 0, sizeof(rawInfo));
            if (::ioctl(fd, HIDIOCGRAWINFO, &rawInfo) == 0)
            {
                const DUInt16 vid = (DUInt16)(rawInfo.vendor & 0xFFFF);
                const DUInt16 pid = (DUInt16)(rawInfo.product & 0xFFFF);
                DBtcHwiVendor vendor = DBTC_HWI_UNKNOWN;
                DStringA vendorName, modelName;
                DBool supportsSign = false;
                if (DBtcHwi::IdentifyUsbDevice(vid, pid, vendor, vendorName, modelName, supportsSign))
                {
                    DBtcHwiDeviceInfo& dst = outDevices[found++];
                    dst = DBtcHwiDeviceInfo();
                    dst.vendor = vendor;
                    dst.vid = vid;
                    dst.pid = pid;
                    dst.vendorName = vendorName;
                    dst.modelName = modelName;
                    dst.devicePath = fullPath;
                    dst.supportsUsbSign = supportsSign;

                    char rawName[128];
                    DStdLib::memset(rawName, 0, sizeof(rawName));
                    if (::ioctl(fd, HIDIOCGRAWNAME(sizeof(rawName) - 1), rawName) >= 0 && rawName[0] != 0)
                    {
                        if (dst.modelName.IsEmpty()) dst.modelName = rawName;
                    }
                }
            }
            ::close(fd);
        }
        ::closedir(dir);
        return found;
    }

    virtual DVoid* Open(DCStr devicePath) override
    {
        if (!_IsSafeLinuxHidrawPath(devicePath)) return NULL;
        const int fd = ::open(devicePath, O_RDWR | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) return NULL;
        struct stat st;
        if (::fstat(fd, &st) != 0 || !S_ISCHR(st.st_mode))
        {
            ::close(fd);
            return NULL;
        }
        _WBLinuxHidHandle* h = ::new (DNewNothrow) _WBLinuxHidHandle();
        if (!h)
        {
            ::close(fd);
            return NULL;
        }
        h->fd = fd;
        return h;
    }

    virtual DBool WritePacket64(DVoid* handle, const DByte packet64[64]) override
    {
        _WBLinuxHidHandle* h = (_WBLinuxHidHandle*)handle;
        if (!h || h->fd < 0 || !packet64) return false;
        // Linux hidraw 写入首个字节为 Report ID (0x00) + 64 字节 HID 负载 = 65 字节
        DByte frame[65];
        frame[0] = 0x00u;
        DStdLib::memcpy(frame + 1, packet64, 64);

        struct pollfd pfd;
        pfd.fd = h->fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        int pr = 0;
        do
        {
            pr = ::poll(&pfd, 1, 2000);
        } while (pr < 0 && errno == EINTR);
        if (pr <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) return false;

        ssize_t wr = 0;
        do
        {
            wr = ::write(h->fd, frame, sizeof(frame));
        } while (wr < 0 && errno == EINTR);
        return wr == (ssize_t)sizeof(frame);
    }

    virtual DBool ReadPacket64(DVoid* handle, DByte outPacket64[64], DUInt32 timeoutMs) override
    {
        _WBLinuxHidHandle* h = (_WBLinuxHidHandle*)handle;
        if (!h || h->fd < 0 || !outPacket64) return false;
        DStdLib::memset(outPacket64, 0, 64);
        const int tmo = (timeoutMs == 0u) ? 5000 : ((timeoutMs > 60000u) ? 60000 : (int)timeoutMs);

        struct pollfd pfd;
        pfd.fd = h->fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr = 0;
        do
        {
            pr = ::poll(&pfd, 1, tmo);
        } while (pr < 0 && errno == EINTR);
        if (pr <= 0 || (pfd.revents & POLLIN) == 0) return false;

        DByte raw[65];
        DStdLib::memset(raw, 0, sizeof(raw));
        ssize_t rd = 0;
        do
        {
            rd = ::read(h->fd, raw, sizeof(raw));
        } while (rd < 0 && errno == EINTR);
        if (rd <= 0) return false;
        if (rd == 65 && raw[0] == 0x00u)
        {
            DStdLib::memcpy(outPacket64, raw + 1, 64);
        }
        else
        {
            const DSizeT copyN = (rd > 64) ? 64u : (DSizeT)rd;
            DStdLib::memcpy(outPacket64, raw, copyN);
        }
        return true;
    }

    virtual DVoid Close(DVoid* handle) override
    {
        _WBLinuxHidHandle* h = (_WBLinuxHidHandle*)handle;
        if (!h) return;
        if (h->fd >= 0) ::close(h->fd);
        delete h;
    }
};
}  // namespace

IDBtcHidTransport* WBGetPlatformHidTransport()
{
    static _WBLinuxHidTransport g_tr;
    return &g_tr;
}
