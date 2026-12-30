//
//  DUIClipboard.cpp
//

#include "DUIClipboard.h"
#include "Base/DStdLib.h"
#include "Base/DMemAlloc.h"
#include "Base/DUTF8.h"
#include "Base/DBuffer.h"


// 进程内假剪贴板 — 两个用途:
//   1) 平台兜底: Linux/Android/headless 没系统剪贴板可用, 它就是剪贴板; Win 上
//      OpenClipboard 失败 (别的进程占着) 时 GetText 也退回这里.
//   2) 测试模式: SetTestMode(true) 后所有读写强制走这里, 一次都不碰系统剪贴板.
static DBool    g_testMode = false;
static DStringA g_inProcessClipboard;
static DBuffer  g_inProcessImage;
static DInt32   g_inProcessImageW = 0;
static DInt32   g_inProcessImageH = 0;


// ============================================================================
// 测试钩子 + 假剪贴板 — 全平台共用一份 (平台实现在入口处转发过来, 包括另一个
// TU 里的 Mac/iOS 实装 OCBridge/DUIClipboardMac.mm).
// ============================================================================

DBool DUIClipboard::SetTestMode(DBool enable)
{
    DBool prev = g_testMode;
    g_testMode = enable;
    // 进出都清 — 免得上一轮用例的内容 (或 Win OpenClipboard 失败时兜底写进来
    // 的真实剪贴板内容) 串到下一轮.
    g_inProcessClipboard = "";
    g_inProcessImage = DBuffer();
    g_inProcessImageW = 0;
    g_inProcessImageH = 0;
    return prev;
}

DBool DUIClipboard::IsTestMode() { return g_testMode; }

DBool DUIClipboard::_TestSetText(DStringA text)
{
    g_inProcessClipboard = text;
    return true;
}

DStringA DUIClipboard::_TestGetText() { return g_inProcessClipboard; }

DBool DUIClipboard::_TestSetImage(const DByte* rgba, DInt32 w, DInt32 h)
{
    if (!rgba || w <= 0 || h <= 0) return false;
    // w*h*4 走 64 位算再判, 别在 DInt32 里溢出.
    DUInt64 total = (DUInt64)(DUInt32)w * (DUInt32)h * 4;
    if (total > 0x7FFFFFFFull) return false;
    DBuffer tmp((DUInt32)total);
    if (tmp.GetSize() != (DUInt32)total) return false;  // OOM
    DStdLib::memcpy(tmp.GetBuf(), rgba, (DUInt32)total);
    g_inProcessImage = tmp;
    g_inProcessImageW = w;
    g_inProcessImageH = h;
    return true;
}

DBool DUIClipboard::_TestGetImage(DBuffer* outRgba, DInt32* outW, DInt32* outH)
{
    if (!outRgba || !outW || !outH) return false;
    if (g_inProcessImageW <= 0 || g_inProcessImageH <= 0) return false;
    *outRgba = g_inProcessImage;  // DBuffer 是 COW, 拷贝 O(1)
    *outW = g_inProcessImageW;
    *outH = g_inProcessImageH;
    return true;
}

DBool DUIClipboard::_TestHasImage()
{ return g_inProcessImageW > 0 && g_inProcessImageH > 0; }

DBool DUIClipboard::_TestHasText() { return !g_inProcessClipboard.IsEmpty(); }


#if defined(BUILD_FOR_WINDOWS)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

DBool DUIClipboard::SetText(DStringA text)
{
    if (g_testMode) return _TestSetText(text);
    g_inProcessClipboard = text;
    if (!OpenClipboard(NULL)) return false;
    EmptyClipboard();
    // UTF-8 → UTF-16 (Win Unicode clipboard, CF_UNICODETEXT 走 wchar_t*).
    DString u16 = DUTF8::UTF8ToUCS2((DByte*)text.GetStr(), (DUInt32)text.GetDataLength());
    // 长度 — DString 内部 wchar 数, 走 strlen-style 数.
    const DWChar* src = u16.GetStr();
    DInt32 n16 = 0;
    if (src) while (src[n16]) n16++;
    DUInt32 bytes = (DUInt32)((n16 + 1) * (DInt32)sizeof(DWChar));
    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!hMem)
    {
        CloseClipboard();
        return false;
    }
    void* p = GlobalLock(hMem);
    if (p)
    {
        if (src) DStdLib::memcpy(p, src, (DUInt32)(n16 * (DInt32)sizeof(DWChar)));
        ((DWChar*)p)[n16] = 0;
    }
    GlobalUnlock(hMem);
    if (!SetClipboardData(CF_UNICODETEXT, hMem))
    {
        GlobalFree(hMem);
        CloseClipboard();
        return false;
    }
    CloseClipboard();
    return true;
}

static DVoid _WinSetClipboardDwordFlag(const WCHAR* formatName, DWORD value)
{
    UINT fmt = ::RegisterClipboardFormatW(formatName);
    if (fmt == 0) return;
    HGLOBAL hFlag = ::GlobalAlloc(GMEM_MOVEABLE, sizeof(DWORD));
    if (!hFlag) return;
    void* pf = ::GlobalLock(hFlag);
    if (pf)
    {
        *(DWORD*)pf = value;
        ::GlobalUnlock(hFlag);
        if (!::SetClipboardData(fmt, hFlag)) ::GlobalFree(hFlag);
    }
    else
    {
        ::GlobalFree(hFlag);
    }
}

DBool DUIClipboard::SetSensitiveText(DStringA text)
{
    if (g_testMode)
    {
        DBool ok = _TestSetText(text);
        text.Zero();
        text.Empty();
        return ok;
    }
    if (!OpenClipboard(NULL))
    {
        text.Zero();
        text.Empty();
        return false;
    }
    EmptyClipboard();
    // 敏感文本绝不写入 g_inProcessClipboard 静态全局变量, 且先清空旧缓存
    g_inProcessClipboard.Zero();
    g_inProcessClipboard.Empty();

    DString u16 = DUTF8::UTF8ToUCS2((DByte*)text.GetStr(), (DUInt32)text.GetDataLength());
    text.Zero();
    text.Empty();
    const DWChar* src = u16.GetStr();
    DInt32 n16 = 0;
    if (src)
        while (src[n16])
            n16++;
    DUInt32 bytes = (DUInt32)((n16 + 1) * (DInt32)sizeof(DWChar));
    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!hMem)
    {
        u16.Zero();
        u16.Empty();
        CloseClipboard();
        return false;
    }
    void* p = GlobalLock(hMem);
    if (p)
    {
        if (src) DStdLib::memcpy(p, src, (DUInt32)(n16 * (DInt32)sizeof(DWChar)));
        ((DWChar*)p)[n16] = 0;
    }
    GlobalUnlock(hMem);
    u16.Zero();
    u16.Empty();
    if (!SetClipboardData(CF_UNICODETEXT, hMem))
    {
        GlobalFree(hMem);
        CloseClipboard();
        return false;
    }
    // 禁止 Windows 剪贴板历史 (Win+V)、云剪贴板同步及剪贴板监控器归档
    _WinSetClipboardDwordFlag(L"ExcludeClipboardContentFromMonitorProcessing", 1);
    _WinSetClipboardDwordFlag(L"CanIncludeInClipboardHistory", 0);
    _WinSetClipboardDwordFlag(L"CanUploadToCloudClipboard", 0);
    CloseClipboard();
    return true;
}

DStringA DUIClipboard::GetText()
{
    if (g_testMode) return _TestGetText();
    if (!OpenClipboard(NULL)) return g_inProcessClipboard;
    HGLOBAL hMem = GetClipboardData(CF_UNICODETEXT);
    if (!hMem)
    {
        CloseClipboard();
        return DStringA();
    }
    const DWChar* p16 = (const DWChar*)GlobalLock(hMem);
    DStringA out;
    if (p16)
    {
        SIZE_T memBytes = GlobalSize(hMem);
        DInt32 maxChars = (DInt32)(memBytes / sizeof(DWChar));
        DInt32 n16 = 0;
        while (n16 < maxChars && p16[n16])
            n16++;
        // UCS2ToUTF8 第二参是 *字节数* (内部 / sizeof(DUInt16) 算元素数);
        // 之前传 n16 (元素数), 长字符串会被截成一半. e.g. 15 字符 → maxElems
        // = 15/2 = 7, 只解前 7 个. 必须乘 sizeof(DWChar).
        out = DUTF8::UCS2ToUTF8((DUInt16*)p16, (DUInt32)n16 * (DUInt32)sizeof(DWChar));
    }
    GlobalUnlock(hMem);
    CloseClipboard();
    return out;
}

static UINT _WinPngClipboardFormat()
{
    static UINT s_fmt = 0;
    if (s_fmt == 0) s_fmt = RegisterClipboardFormatW(L"PNG");
    return s_fmt;
}

static DByte _WinExtractMaskByte(DUInt32 px, DUInt32 mask)
{
    if (mask == 0) return 0;
    DInt32 shift = 0;
    while (((mask >> shift) & 1u) == 0u && shift < 31)
        shift++;
    DUInt32 maxVal = mask >> shift;
    if (maxVal == 0) return 0;
    DUInt32 v = (px & mask) >> shift;
    if (maxVal == 255u) return (DByte)v;
    return (DByte)((v * 255u + (maxVal >> 1)) / maxVal);
}

// ===== Image clipboard (Win32 PNG + bottom-up CF_DIB / CF_DIBV5) =====
DBool DUIClipboard::SetImage(const DByte* rgba, DInt32 w, DInt32 h)
{
    if (g_testMode) return _TestSetImage(rgba, w, h);
    if (!rgba || w <= 0 || h <= 0 || w > 32768 || h > 32768) return false;
    DUInt64 imageSize64 = (DUInt64)(DUInt32)w * (DUInt64)(DUInt32)h * 4ULL;
    if (imageSize64 == 0 || imageSize64 > 0x3FFFFFFFULL) return false;
    g_inProcessClipboard = "";
    if (!OpenClipboard(NULL)) return false;
    EmptyClipboard();
    DUInt32 imageSize = (DUInt32)imageSize64;

    // 1. 标准 bottom-up 32bpp CF_DIB (biHeight = +h, 广泛兼容画图/Office/微信/浏览器)
    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, sizeof(BITMAPINFOHEADER) + (SIZE_T)imageSize);
    if (!hMem)
    {
        CloseClipboard();
        return false;
    }
    BYTE* p = (BYTE*)GlobalLock(hMem);
    if (!p)
    {
        GlobalFree(hMem);
        CloseClipboard();
        return false;
    }
    BITMAPINFOHEADER bih = { 0 };
    bih.biSize = sizeof(bih);
    bih.biWidth = w;
    bih.biHeight = h;  // bottom-up
    bih.biPlanes = 1;
    bih.biBitCount = 32;
    bih.biCompression = BI_RGB;
    bih.biSizeImage = imageSize;
    DStdLib::memcpy(p, &bih, sizeof(bih));
    const DSizeT stride = (DSizeT)w * 4u;
    BYTE* dstRows = p + sizeof(bih);
    for (DInt32 y = 0; y < h; y++)
    {
        DStdLib::memcpy(dstRows + (DSizeT)y * stride, rgba + (DSizeT)(h - 1 - y) * stride, stride);
    }
    GlobalUnlock(hMem);
    if (!SetClipboardData(CF_DIB, hMem))
    {
        GlobalFree(hMem);
        CloseClipboard();
        return false;
    }

    CloseClipboard();
    return true;
}

DBool DUIClipboard::GetImage(DBuffer* outRgba, DInt32* outW, DInt32* outH)
{
    if (g_testMode) return _TestGetImage(outRgba, outW, outH);
    if (!outRgba || !outW || !outH) return false;
    if (!OpenClipboard(NULL)) return false;

    // 读取 CF_DIBV5 或 CF_DIB (兼容 24/32-bit BI_RGB 及 32-bit BI_BITFIELDS)
    HGLOBAL hMem = (HGLOBAL)GetClipboardData(CF_DIBV5);
    if (!hMem) hMem = (HGLOBAL)GetClipboardData(CF_DIB);
    if (!hMem)
    {
        CloseClipboard();
        return false;
    }
    SIZE_T memSize = GlobalSize(hMem);
    BYTE* p = (BYTE*)GlobalLock(hMem);
    if (!p || memSize < sizeof(BITMAPINFOHEADER))
    {
        if (p) GlobalUnlock(hMem);
        CloseClipboard();
        return false;
    }
    BITMAPINFOHEADER* bih = (BITMAPINFOHEADER*)p;
    DInt64 rawW = (DInt64)bih->biWidth;
    DInt64 rawH = (DInt64)bih->biHeight;
    DInt64 absH = rawH > 0 ? rawH : -rawH;
    DBool topDown = rawH < 0;
    DBool is32 = (bih->biBitCount == 32);
    DBool is24 = (bih->biBitCount == 24);
    DBool isRgb = (bih->biCompression == BI_RGB);
    DBool isBf = (bih->biCompression == BI_BITFIELDS);
    if (bih->biSize < sizeof(BITMAPINFOHEADER) || (SIZE_T)bih->biSize > memSize || rawW <= 0 || rawW > 32768 ||
        absH <= 0 || absH > 32768 || !(is32 || is24) || !(isRgb || (is32 && isBf)))
    {
        GlobalUnlock(hMem);
        CloseClipboard();
        return false;
    }

    DUInt32 rMask = 0x00FF0000u, gMask = 0x0000FF00u, bMask = 0x000000FFu, aMask = 0xFF000000u;
    SIZE_T pixelOff = (SIZE_T)bih->biSize;
    if (isBf)
    {
        if (bih->biSize >= sizeof(BITMAPV4HEADER))
        {
            const BITMAPV4HEADER* v4 = (const BITMAPV4HEADER*)p;
            rMask = (DUInt32)v4->bV4RedMask;
            gMask = (DUInt32)v4->bV4GreenMask;
            bMask = (DUInt32)v4->bV4BlueMask;
            aMask = (DUInt32)v4->bV4AlphaMask;
        }
        else if (bih->biSize == sizeof(BITMAPINFOHEADER))
        {
            if (pixelOff + 12u > memSize)
            {
                GlobalUnlock(hMem);
                CloseClipboard();
                return false;
            }
            const DUInt32* masks = (const DUInt32*)(p + pixelOff);
            rMask = masks[0];
            gMask = masks[1];
            bMask = masks[2];
            aMask = ~(rMask | gMask | bMask);
            pixelOff += 12u;
        }
    }
    if (bih->biClrUsed > 0 && bih->biBitCount <= 8)
    {
        pixelOff += (SIZE_T)bih->biClrUsed * 4u;
    }

    DInt32 w = (DInt32)rawW;
    DInt32 h = (DInt32)absH;
    DSizeT srcStride = is32 ? ((DSizeT)w * 4u) : ((((DSizeT)w * 3u) + 3u) & ~(DSizeT)3u);
    DSizeT dstStride = (DSizeT)w * 4u;
    DUInt64 srcTotal64 = (DUInt64)srcStride * (DUInt64)(DUInt32)h;
    DUInt64 dstTotal64 = (DUInt64)dstStride * (DUInt64)(DUInt32)h;
    if (dstTotal64 == 0 || dstTotal64 > 0x3FFFFFFFULL || pixelOff > memSize ||
        srcTotal64 > (DUInt64)(memSize - pixelOff))
    {
        GlobalUnlock(hMem);
        CloseClipboard();
        return false;
    }

    const BYTE* pixels = p + pixelOff;
    DUInt32 total = (DUInt32)dstTotal64;
    DBuffer tmp(total);
    if (tmp.GetSize() != total)
    {
        GlobalUnlock(hMem);
        CloseClipboard();
        return false;
    }

    const DBool stdBgraMasks = (!isBf || (rMask == 0x00FF0000u && gMask == 0x0000FF00u && bMask == 0x000000FFu));
    DByte* outBuf = tmp.GetBuf();
    for (DInt32 y = 0; y < h; y++)
    {
        const BYTE* sr = pixels + (DSizeT)(topDown ? y : (h - 1 - y)) * srcStride;
        DByte* dr = outBuf + (DSizeT)y * dstStride;
        if (is32 && stdBgraMasks)
        {
            DStdLib::memcpy(dr, sr, dstStride);
            if (isBf && aMask == 0u)
            {
                for (DInt32 x = 0; x < w; x++)
                    dr[(DSizeT)x * 4u + 3u] = 255;
            }
        }
        else if (is32)
        {
            for (DInt32 x = 0; x < w; x++)
            {
                DUInt32 px = (DUInt32)sr[x * 4 + 0] | ((DUInt32)sr[x * 4 + 1] << 8) | ((DUInt32)sr[x * 4 + 2] << 16) |
                             ((DUInt32)sr[x * 4 + 3] << 24);
                dr[x * 4 + 0] = _WinExtractMaskByte(px, bMask);
                dr[x * 4 + 1] = _WinExtractMaskByte(px, gMask);
                dr[x * 4 + 2] = _WinExtractMaskByte(px, rMask);
                dr[x * 4 + 3] = (aMask != 0u) ? _WinExtractMaskByte(px, aMask) : 255;
            }
        }
        else  // 24-bit BGR -> BGRA (alpha = 255)
        {
            for (DInt32 x = 0; x < w; x++)
            {
                dr[x * 4 + 0] = sr[x * 3 + 0];
                dr[x * 4 + 1] = sr[x * 3 + 1];
                dr[x * 4 + 2] = sr[x * 3 + 2];
                dr[x * 4 + 3] = 255;
            }
        }
    }
    *outRgba = tmp;
    *outW = w;
    *outH = h;
    GlobalUnlock(hMem);
    CloseClipboard();
    return true;
}

DBool DUIClipboard::HasImage()
{
    if (g_testMode) return _TestHasImage();
    UINT pngFmt = _WinPngClipboardFormat();
    return IsClipboardFormatAvailable(CF_DIB) != 0 || IsClipboardFormatAvailable(CF_DIBV5) != 0 ||
           (pngFmt != 0 && IsClipboardFormatAvailable(pngFmt) != 0);
}
DBool DUIClipboard::HasText()
{
    if (g_testMode) return _TestHasText();
    return (IsClipboardFormatAvailable(CF_UNICODETEXT) ||
            IsClipboardFormatAvailable(CF_TEXT)) != 0;
}


#elif defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)

// Mac/iOS 实装走 OCBridge/DUIClipboardMac.mm.

#elif defined(BUILD_FOR_LINUX) && !defined(UICORE_HEADLESS)

// Linux 桌面 (X11) 实装走 UICore/DUIClipboardX11.cpp (CLIPBOARD selection)。
// 那边连不上 X 显示时自己退回下面这份进程内假剪贴板的同一套存储。

#elif defined(BUILD_FOR_LINUX) && defined(BTCWIT_LINUX_GTK_WEBKIT)

extern DBool _DLinuxGtkSetClipboardText(DCStr utf8);
extern DBool _DLinuxGtkGetClipboardText(DStringA& out);

DBool DUIClipboard::SetText(DStringA text)
{
    if (g_testMode) return _TestSetText(text);
    g_inProcessClipboard = text;
    if (_DLinuxGtkSetClipboardText(text.GetStr())) return true;
    return true;
}
DBool DUIClipboard::SetSensitiveText(DStringA text)
{
    if (g_testMode)
    {
        DBool ok = _TestSetText(text);
        text.Zero();
        text.Empty();
        return ok;
    }
    g_inProcessClipboard.Zero();
    g_inProcessClipboard.Empty();
    if (!_DLinuxGtkSetClipboardText(text.GetStr()))
    {
        _TestSetText(text);
    }
    text.Zero();
    text.Empty();
    return true;
}
DStringA DUIClipboard::GetText()
{
    if (g_testMode) return _TestGetText();
    DStringA out;
    if (_DLinuxGtkGetClipboardText(out)) return out;
    return _TestGetText();
}
DBool DUIClipboard::SetImage(const DByte* rgba, DInt32 w, DInt32 h)
{
    return g_testMode ? _TestSetImage(rgba, w, h) : false;
}
DBool DUIClipboard::GetImage(DBuffer* outRgba, DInt32* outW, DInt32* outH)
{
    return g_testMode ? _TestGetImage(outRgba, outW, outH) : false;
}
DBool DUIClipboard::HasImage()
{
    return g_testMode ? _TestHasImage() : false;
}
DBool DUIClipboard::HasText()
{
    if (g_testMode) return _TestHasText();
    DStringA out;
    if (_DLinuxGtkGetClipboardText(out)) return !out.IsEmpty();
    return _TestHasText();
}

#else

// Android / Headless: 进程内缓存. 不跨进程.
// text 侧生产路径本来就是那份假剪贴板, 跟测试模式同一份存储, 不用再判
// g_testMode; image 侧生产是 stub, 只有测试模式下才真存.
DBool DUIClipboard::SetText(DStringA text) { return _TestSetText(text); }
DBool DUIClipboard::SetSensitiveText(DStringA text)
{
    DBool ok = _TestSetText(text);
    text.Zero();
    text.Empty();
    return ok;
}
DStringA DUIClipboard::GetText() { return _TestGetText(); }
DBool DUIClipboard::SetImage(const DByte* rgba, DInt32 w, DInt32 h)
{ return g_testMode ? _TestSetImage(rgba, w, h) : false; }
DBool DUIClipboard::GetImage(DBuffer* outRgba, DInt32* outW, DInt32* outH)
{ return g_testMode ? _TestGetImage(outRgba, outW, outH) : false; }
DBool DUIClipboard::HasImage() { return g_testMode ? _TestHasImage() : false; }
DBool DUIClipboard::HasText() { return _TestHasText(); }

#endif

#if !(defined(BUILD_FOR_LINUX) && !defined(UICORE_HEADLESS))
// 测试钩子 (dreamui_test 用 extern 声明, 不进公开头): 系统剪贴板是不是走 X11 后端、且连上了显示。
// 真实现在 DUIClipboardX11.cpp; 其它平台 / 构建恒为 false, 测试据此跳过 X11 互通段。
DBool _DUIClipboardX11Active()
{
    return false;
}
DVoid _DUIClipboardX11SetTimeouts(DUInt32, DUInt32) {}
#endif
