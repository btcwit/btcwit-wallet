//
//  WBHidMac.mm —— macOS 原生 IOKit USB HID 硬件钱包传输层 (Coldcard / Trezor / Ledger / BitBox02)
//
#import "shell/WBHidPlatform.h"
#import "Base/DNew.h"
#import "Base/DStdLib.h"
#import <CoreFoundation/CoreFoundation.h>
#import <IOKit/hid/IOHIDManager.h>

namespace
{
static DUInt32 _GetHidU32Prop(IOHIDDeviceRef dev, CFStringRef key)
{
    CFTypeRef ref = IOHIDDeviceGetProperty(dev, key);
    if (!ref || CFGetTypeID(ref) != CFNumberGetTypeID()) return 0;
    int64_t val = 0;
    if (!CFNumberGetValue((CFNumberRef)ref, kCFNumberSInt64Type, &val)) return 0;
    return (DUInt32)(val & 0xFFFFFFFFu);
}

static DUInt16 _GetHidIntProp(IOHIDDeviceRef dev, CFStringRef key)
{
    return (DUInt16)(_GetHidU32Prop(dev, key) & 0xFFFFu);
}

static DVoid _SetHwiVendorMatching(IOHIDManagerRef mgr)
{
    // Match only supported hardware wallet USB VIDs so macOS never prompts for Input Monitoring (keyboard access).
    static const int kHwiVids[] = { 0x2c97, 0x534c, 0x1209, 0xd13e, 0x03eb };
    CFMutableArrayRef arr = CFArrayCreateMutable(kCFAllocatorDefault, 5, &kCFTypeArrayCallBacks);
    if (!arr) return;
    for (int i = 0; i < 5; ++i)
    {
        CFMutableDictionaryRef dict =
            CFDictionaryCreateMutable(kCFAllocatorDefault, 1, &kCFTypeDictionaryKeyCallBacks,
                                      &kCFTypeDictionaryValueCallBacks);
        if (dict)
        {
            int vid = kHwiVids[i];
            CFNumberRef num = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &vid);
            if (num)
            {
                CFDictionarySetValue(dict, CFSTR(kIOHIDVendorIDKey), num);
                CFRelease(num);
                CFArrayAppendValue(arr, dict);
            }
            CFRelease(dict);
        }
    }
    IOHIDManagerSetDeviceMatchingMultiple(mgr, arr);
    CFRelease(arr);
}

static DStringA _GetHidStrProp(IOHIDDeviceRef dev, CFStringRef key)
{
    CFTypeRef ref = IOHIDDeviceGetProperty(dev, key);
    if (!ref || CFGetTypeID(ref) != CFStringGetTypeID()) return DStringA();
    char buf[256];
    DStdLib::memset(buf, 0, sizeof(buf));
    if (!CFStringGetCString((CFStringRef)ref, buf, (CFIndex)sizeof(buf), kCFStringEncodingUTF8)) return DStringA();
    return DStringA(buf);
}

class _WBMacHidTransport : public IDBtcHidTransport
{
public:
    virtual DInt32 Enumerate(DBtcHwiDeviceInfo* outDevices, DInt32 maxDevices) override
    {
        if (!outDevices || maxDevices <= 0) return 0;
        IOHIDManagerRef mgr = IOHIDManagerCreate(kCFAllocatorDefault, kIOHIDOptionsTypeNone);
        if (!mgr) return 0;
        _SetHwiVendorMatching(mgr);
        if (IOHIDManagerOpen(mgr, kIOHIDOptionsTypeNone) != kIOReturnSuccess)
        {
            CFRelease(mgr);
            return 0;
        }
        CFSetRef set = IOHIDManagerCopyDevices(mgr);
        DInt32 found = 0;
        if (set)
        {
            const CFIndex cnt = CFSetGetCount(set);
            if (cnt > 0 && cnt <= 256)
            {
                IOHIDDeviceRef* vals = ::new (DNewNothrow) IOHIDDeviceRef[(DSizeT)cnt];
                if (vals)
                {
                    CFSetGetValues(set, (const void**)vals);
                    for (CFIndex i = 0; i < cnt && found < maxDevices; ++i)
                    {
                        const DUInt16 vid = _GetHidIntProp(vals[i], CFSTR(kIOHIDVendorIDKey));
                        const DUInt16 pid = _GetHidIntProp(vals[i], CFSTR(kIOHIDProductIDKey));
                        DBtcHwiVendor vendor = DBTC_HWI_UNKNOWN;
                        DStringA vName, mName;
                        DBool supSign = false;
                        if (DBtcHwi::IdentifyUsbDevice(vid, pid, vendor, vName, mName, supSign))
                        {
                            DBtcHwiDeviceInfo& d = outDevices[found++];
                            d = DBtcHwiDeviceInfo();
                            d.vendor = vendor;
                            d.vid = vid;
                            d.pid = pid;
                            d.vendorName = vName;
                            d.modelName = mName;
                            d.supportsUsbSign = supSign;
                            d.serialNumber = _GetHidStrProp(vals[i], CFSTR(kIOHIDSerialNumberKey));
                            DChar locBuf[64];
                            DStdLib::snprintf(locBuf, (DInt32)sizeof(locBuf), "iokit:%04x:%04x:%08x", (unsigned)vid,
                                              (unsigned)pid,
                                              (unsigned)_GetHidU32Prop(vals[i], CFSTR(kIOHIDLocationIDKey)));
                            d.devicePath = locBuf;
                        }
                    }
                    delete[] vals;
                }
            }
            CFRelease(set);
        }
        IOHIDManagerClose(mgr, kIOHIDOptionsTypeNone);
        CFRelease(mgr);
        return found;
    }

    struct _MacHidHandle
    {
        IOHIDManagerRef mgr;
        IOHIDDeviceRef dev;
        DByte reportBuf[65];
        DByte rxRing[32][64];
        DInt32 rxHead;
        DInt32 rxTail;

        _MacHidHandle() : mgr(NULL), dev(NULL), rxHead(0), rxTail(0)
        {
            DStdLib::memset(reportBuf, 0, sizeof(reportBuf));
            DStdLib::memset(rxRing, 0, sizeof(rxRing));
        }
    };

    static void _OnInputReport(void* ctx, IOReturn result, void*, IOHIDReportType, uint32_t, uint8_t* report,
                               CFIndex reportLength)
    {
        _MacHidHandle* h = (_MacHidHandle*)ctx;
        if (!h || result != kIOReturnSuccess || !report || reportLength <= 0) return;
        const DInt32 nextTail = (h->rxTail + 1) % 32;
        if (nextTail == h->rxHead) return;
        DByte* dst = h->rxRing[h->rxTail];
        DStdLib::memset(dst, 0, 64);
        if (reportLength >= 65 && report[0] == 0x00u)
        {
            DStdLib::memcpy(dst, report + 1, 64);
        }
        else
        {
            const DInt32 copyLen = (reportLength >= 64) ? 64 : (DInt32)reportLength;
            DStdLib::memcpy(dst, report, (DSizeT)copyLen);
        }
        h->rxTail = nextTail;
    }

    virtual DVoid* Open(DCStr devicePath) override
    {
        if (!devicePath || DStdLib::strncmp(devicePath, "iokit:", 6) != 0) return NULL;
        IOHIDManagerRef mgr = IOHIDManagerCreate(kCFAllocatorDefault, kIOHIDOptionsTypeNone);
        if (!mgr) return NULL;
        _SetHwiVendorMatching(mgr);
        if (IOHIDManagerOpen(mgr, kIOHIDOptionsTypeNone) != kIOReturnSuccess)
        {
            CFRelease(mgr);
            return NULL;
        }
        CFSetRef set = IOHIDManagerCopyDevices(mgr);
        IOHIDDeviceRef matched = NULL;
        if (set)
        {
            const CFIndex cnt = CFSetGetCount(set);
            if (cnt > 0 && cnt <= 256)
            {
                IOHIDDeviceRef* vals = ::new (DNewNothrow) IOHIDDeviceRef[(DSizeT)cnt];
                if (vals)
                {
                    CFSetGetValues(set, (const void**)vals);
                    for (CFIndex i = 0; i < cnt; ++i)
                    {
                        const DUInt16 vid = _GetHidIntProp(vals[i], CFSTR(kIOHIDVendorIDKey));
                        const DUInt16 pid = _GetHidIntProp(vals[i], CFSTR(kIOHIDProductIDKey));
                        DBtcHwiVendor vendor = DBTC_HWI_UNKNOWN;
                        DStringA vName, mName;
                        DBool supSign = false;
                        if (!DBtcHwi::IdentifyUsbDevice(vid, pid, vendor, vName, mName, supSign)) continue;
                        DChar locBuf[64];
                        DStdLib::snprintf(locBuf, (DInt32)sizeof(locBuf), "iokit:%04x:%04x:%08x", (unsigned)vid,
                                          (unsigned)pid, (unsigned)_GetHidU32Prop(vals[i], CFSTR(kIOHIDLocationIDKey)));
                        if (DStdLib::strcmp(locBuf, devicePath) == 0)
                        {
                            matched = vals[i];
                            CFRetain(matched);
                            break;
                        }
                    }
                    delete[] vals;
                }
            }
            CFRelease(set);
        }
        if (!matched)
        {
            IOHIDManagerClose(mgr, kIOHIDOptionsTypeNone);
            CFRelease(mgr);
            return NULL;
        }
        if (IOHIDDeviceOpen(matched, kIOHIDOptionsTypeNone) != kIOReturnSuccess)
        {
            CFRelease(matched);
            IOHIDManagerClose(mgr, kIOHIDOptionsTypeNone);
            CFRelease(mgr);
            return NULL;
        }
        _MacHidHandle* h = ::new (DNewNothrow) _MacHidHandle();
        if (!h)
        {
            IOHIDDeviceClose(matched, kIOHIDOptionsTypeNone);
            CFRelease(matched);
            IOHIDManagerClose(mgr, kIOHIDOptionsTypeNone);
            CFRelease(mgr);
            return NULL;
        }
        h->mgr = mgr;
        h->dev = matched;
        IOHIDDeviceScheduleWithRunLoop(h->dev, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
        IOHIDDeviceRegisterInputReportCallback(h->dev, h->reportBuf, (CFIndex)sizeof(h->reportBuf), _OnInputReport, h);
        return h;
    }

    virtual DBool WritePacket64(DVoid* handle, const DByte pkt64[64]) override
    {
        _MacHidHandle* h = (_MacHidHandle*)handle;
        if (!h || !h->dev || !pkt64) return false;
        return IOHIDDeviceSetReport(h->dev, kIOHIDReportTypeOutput, 0, pkt64, 64) == kIOReturnSuccess;
    }

    virtual DBool ReadPacket64(DVoid* handle, DByte outPkt64[64], DUInt32 timeoutMs) override
    {
        _MacHidHandle* h = (_MacHidHandle*)handle;
        if (!h || !h->dev || !outPkt64) return false;
        if (timeoutMs == 0u) timeoutMs = 5000u;
        const CFTimeInterval deadline = CFAbsoluteTimeGetCurrent() + (CFTimeInterval)timeoutMs / 1000.0;
        while (h->rxHead == h->rxTail)
        {
            const CFTimeInterval rem = deadline - CFAbsoluteTimeGetCurrent();
            if (rem <= 0.0) return false;
            const CFTimeInterval slice = (rem > 0.05) ? 0.05 : rem;
            CFRunLoopRunInMode(kCFRunLoopDefaultMode, slice, true);
        }
        DStdLib::memcpy(outPkt64, h->rxRing[h->rxHead], 64);
        h->rxHead = (h->rxHead + 1) % 32;
        return true;
    }

    virtual DVoid Close(DVoid* handle) override
    {
        _MacHidHandle* h = (_MacHidHandle*)handle;
        if (!h) return;
        if (h->dev)
        {
            IOHIDDeviceRegisterInputReportCallback(h->dev, h->reportBuf, (CFIndex)sizeof(h->reportBuf), NULL, NULL);
            IOHIDDeviceUnscheduleFromRunLoop(h->dev, CFRunLoopGetCurrent(), kCFRunLoopDefaultMode);
            IOHIDDeviceClose(h->dev, kIOHIDOptionsTypeNone);
            CFRelease(h->dev);
        }
        if (h->mgr)
        {
            IOHIDManagerClose(h->mgr, kIOHIDOptionsTypeNone);
            CFRelease(h->mgr);
        }
        delete h;
    }
};

static _WBMacHidTransport g_macHid;
}  // namespace

IDBtcHidTransport* WBGetPlatformHidTransport()
{
    return &g_macHid;
}
