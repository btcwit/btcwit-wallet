//
//  DUIDialog.cpp
//

#include "DUIDialog.h"
#include "DUIWindow.h"
#include "DUITheme.h"  // DUIColor
#include "Base/DMemAlloc.h"


// ===========================================================================
// filter 解析 —— 全平台都编, 因为它是纯字符串逻辑, 也因为**只有它有逻辑**。
//
// Windows 那侧把 filter 原样交给 COMMDLG, 不需要解析; Mac/Linux 的原生 API 要的
// 是一串扩展名, 必须自己从 "显示名\0 通配\0" 的 pair 里抠出来。把这一步放在
// 跨平台的 .cpp 里 (而不是 DUIDialogMac.mm 里) 只为一件事: **它能在 Linux 的
// dreamui_test 里被直接测到**。对话框本身是模态的, CI 里没人点, 这段解析是这条
// 路上唯一测得动的部分。
//
// 不放进 DUIDialog.h: 那是 PublicHeaders.list 里的公开头, 为一个内部 helper 改
// 公开 API 面不值当。用非 static 的自由函数跨 TU 共享 (DUIDialogMac.mm 与
// DTestDreamUI.cpp 各自 extern 声明一次)。
//
// 入参就是 DUIDialog::OpenFile 的 filter: "Images\0*.png;*.jpg\0All\0*.*\0"。
// DStringA 内部允许存 \0, 所以要用 GetDataLength() 取长度, 不能当 C 串走。
//
// 出参 out 收去重后的**小写、不带点**的扩展名 ("png" / "jpg")。返回写入个数。
// outAllowAll: 遇到 "*.*" 或裸 "*" 时置 true —— 那表示"不限类型", 调用方应当
// 干脆不设类型过滤, 而不是把 "*" 当成一个扩展名去匹配。
// ===========================================================================
DInt32 _DUIDialogParseFilterExts(DStringA filter, DStringA* out, DInt32 maxOut, DBool* outAllowAll)
{
    if (outAllowAll) *outAllowAll = false;
    if (out == NULL || maxOut <= 0) return 0;

    DInt32 n = filter.GetDataLength();
    const char* p = filter.GetStr();
    if (n <= 0 || p == NULL)
    {
        // 空 filter = "所有文件" (跟 Win 侧 _BuildFilterW 的默认一致)。
        if (outAllowAll) *outAllowAll = true;
        return 0;
    }

    DInt32 got = 0;
    DInt32 segIdx = 0;  // 第几段 (偶数 = 显示名, 奇数 = 通配)
    DInt32 segStart = 0;
    for (DInt32 i = 0; i <= n; i++)
    {
        if (i < n && p[i] != 0) continue;
        DInt32 segLen = i - segStart;
        // 通配段才解析; 显示名段跳过。
        if ((segIdx & 1) != 0 && segLen > 0)
        {
            // 段内按 ';' 再切: "*.png;*.jpg"
            DInt32 tokStart = 0;
            for (DInt32 k = 0; k <= segLen; k++)
            {
                if (k < segLen && p[segStart + k] != ';') continue;
                const char* t = p + segStart + tokStart;
                DInt32 tl = k - tokStart;
                tokStart = k + 1;
                // 去掉两端空白
                while (tl > 0 && (*t == ' ' || *t == '\t'))
                {
                    t++;
                    tl--;
                }
                while (tl > 0 && (t[tl - 1] == ' ' || t[tl - 1] == '\t'))
                    tl--;
                if (tl <= 0) continue;
                // "*.*" / "*" → 不限类型
                if ((tl == 1 && t[0] == '*') || (tl == 3 && t[0] == '*' && t[1] == '.' && t[2] == '*'))
                {
                    if (outAllowAll) *outAllowAll = true;
                    continue;
                }
                // 只取最后一个 '.' 之后的部分: "*.png" → "png", "*.tar.gz" → "gz"
                // (Mac/Linux 的原生 API 都只认单段扩展名)
                DInt32 dot = -1;
                for (DInt32 d = tl - 1; d >= 0; d--)
                    if (t[d] == '.')
                    {
                        dot = d;
                        break;
                    }
                const char* e = (dot >= 0) ? (t + dot + 1) : t;
                DInt32 el = (dot >= 0) ? (tl - dot - 1) : tl;
                if (el <= 0) continue;
                // 扩展名里还带通配 (如 "*.p?g") 的, 原生 API 表达不了, 丢掉 ——
                // 丢掉比塞一个匹配不到任何文件的类型好。
                DBool wild = false;
                for (DInt32 d = 0; d < el; d++)
                    if (e[d] == '*' || e[d] == '?')
                    {
                        wild = true;
                        break;
                    }
                if (wild) continue;

                DStringA ext;
                for (DInt32 d = 0; d < el; d++)
                {
                    DChar c = e[d];
                    if (c >= 'A' && c <= 'Z') c = (DChar)(c - 'A' + 'a');
                    ext += c;
                }
                // 去重 (大小写已归一)
                DBool dup = false;
                for (DInt32 d = 0; d < got; d++)
                    if (out[d].Compare(ext.GetStr()) == 0)
                    {
                        dup = true;
                        break;
                    }
                if (dup) continue;
                if (got >= maxOut) return got;  // 放不下就截断, 已收的照样有效
                out[got++] = ext;
            }
        }
        segIdx++;
        segStart = i + 1;
        if (i >= n) break;
    }

    // 一个具体扩展名都没抠出来 —— 那这个 filter 实际上就是"所有文件"。
    if (got == 0 && outAllowAll) *outAllowAll = true;
    return got;
}


#if defined(BUILD_FOR_WINDOWS)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <commdlg.h>
#include <shlobj.h>
#include <shobjidl.h>
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")


// ---------------------------------------------------------------------------
// 这三个对话框全部走 W 版 API。
//
// 原来用的是 A 版 (GetOpenFileNameA / SHBrowseForFolderA)。A 版收发的是
// **ANSI 代码页**的字节 (中文机器上是 GBK/936), 而 DreamUI 的窄串一律 UTF-8
// —— 于是 "D:\电影\片子.mp4" 选完拿回来是一串 GBK 字节, 再交给任何按 UTF-8
// 转 UTF-16 的下游 (DSysVideo / DAudioPlayer / DFile), 结果是"文件不存在"。
// 这条路上没有任何报错, 只是打不开。(同一个坑窗口标题踩过, 见 DUIWindow.cpp
// 的 _DUISetWindowTitleUtf8。)
//
// 反过来 filter / title 也一样要转: 把 UTF-8 字节喂给 A 版, 中文提示语在对话
// 框里就是乱码。
// ---------------------------------------------------------------------------

// UTF-8 → UTF-16。失败或空 → 写空串。返回写入的字符数 (不含结尾 NUL)。
static DInt32 _U8ToW(const char* utf8, WCHAR* out, DInt32 cap)
{
    if (out == NULL || cap <= 0) return 0;
    out[0] = 0;
    if (utf8 == NULL || utf8[0] == 0) return 0;
    int n = MultiByteToWideChar(CP_UTF8, 0, utf8, -1, out, cap);
    if (n <= 0) { out[0] = 0; return 0; }   // 非法 UTF-8 / 放不下 → 宁可空, 不喂半截
    return (DInt32)(n - 1);
}

// UTF-16 → UTF-8 DStringA。
static DStringA _WToU8(const WCHAR* w)
{
    if (w == NULL || w[0] == 0) return DStringA();
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    if (n <= 1) return DStringA();
    char* buf = (char*)DMemAlloc::DAlloc_R((DUInt32)n);
    if (buf == NULL) return DStringA();
    buf[0] = 0;
    WideCharToMultiByte(CP_UTF8, 0, w, -1, buf, n, NULL, NULL);
    DStringA ret(buf);
    DMemAlloc::DFree_R(buf);
    return ret;
}

// Win COMMDLG filter — \0 双零结尾的宽串。caller 传的 filter 是 UTF-8, 且
// DStringA 内部不存 \0, 必须用 GetDataLength + 手抠, 再逐段转宽。
static DVoid _BuildFilterW(DStringA filter, WCHAR* out, DInt32 cap)
{
    if (out == NULL || cap < 8) { if (out != NULL && cap > 0) out[0] = 0; return; }
    if (filter.IsEmpty())
    {
        const WCHAR* def = L"All Files";
        DInt32 i = 0;
        while (def[i] && i < cap - 6) { out[i] = def[i]; i++; }
        out[i++] = 0;
        out[i++] = L'*';
        out[i++] = L'.';
        out[i++] = L'*';
        out[i++] = 0;
        out[i++] = 0;
        return;
    }
    // 一段一段转: 段内是普通 UTF-8 串, 段之间的 \0 原样保留。
    DInt32 n = filter.GetDataLength();
    const char* p = filter.GetStr();
    DInt32 j = 0;
    DInt32 segStart = 0;
    for (DInt32 i = 0; i <= n && j < cap - 2; i++)
    {
        if (i < n && p[i] != 0) continue;
        DInt32 segLen = i - segStart;
        if (segLen > 0)
        {
            int got = MultiByteToWideChar(CP_UTF8, 0, p + segStart, segLen,
                                          out + j, cap - 2 - j);
            if (got > 0) j += got;
        }
        out[j++] = 0;
        segStart = i + 1;
        if (i >= n) break;
    }
    out[j] = 0;
}


// 将 COMMDLG 双零结尾宽串 filter 解析为 COMDLG_FILTERSPEC 数组 (供 IFileOpenDialog / IFileSaveDialog 用)。
static DInt32 _BuildFilterSpecsW(const WCHAR* filterBuf, COMDLG_FILTERSPEC* outSpecs, DInt32 maxSpecs)
{
    if (!filterBuf || !outSpecs || maxSpecs <= 0) return 0;
    DInt32 count = 0;
    const WCHAR* p = filterBuf;
    while (*p && count < maxSpecs)
    {
        const WCHAR* name = p;
        p += lstrlenW(p) + 1;
        if (!*p) break;
        const WCHAR* spec = p;
        p += lstrlenW(p) + 1;
        outSpecs[count].pszName = name;
        outSpecs[count].pszSpec = spec;
        count++;
    }
    return count;
}

// 从建议文件名或首个过滤器提取默认扩展名 (不含前导点, 供 IFileSaveDialog::SetDefaultExtension 用)。
static DVoid _ExtractDefaultExtW(const WCHAR* defaultName, const COMDLG_FILTERSPEC* specs, DInt32 specCount,
                                 WCHAR* outExt, DInt32 cap)
{
    if (!outExt || cap < 2) return;
    outExt[0] = 0;
    if (defaultName && defaultName[0])
    {
        const WCHAR* dot = NULL;
        for (const WCHAR* q = defaultName; *q; ++q)
        {
            if (*q == L'.')
                dot = q + 1;
            else if (*q == L'\\' || *q == L'/')
                dot = NULL;
        }
        if (dot && dot[0] && lstrlenW(dot) < cap)
        {
            lstrcpynW(outExt, dot, cap);
            return;
        }
    }
    if (specs && specCount > 0 && specs[0].pszSpec)
    {
        const WCHAR* s = specs[0].pszSpec;
        if (s[0] == L'*' && s[1] == L'.' && s[2] != 0 && s[2] != L'*')
        {
            DInt32 w = 0;
            for (const WCHAR* q = s + 2; *q && *q != L';' && w < cap - 1; ++q)
            {
                if (*q == L'*' || *q == L'?')
                {
                    w = 0;
                    break;
                }
                outExt[w++] = *q;
            }
            outExt[w] = 0;
        }
    }
}

static DBool _OpenFilesModernWin(HWND hwndOwner, const WCHAR* titleBuf, const WCHAR* filterBuf, DBool multiSelect,
                                 DStringA* outResult)
{
    if (!outResult) return false;
    *outResult = DStringA();
    HRESULT hrInit = ::CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    DBool needUninit = (hrInit == S_OK || hrInit == S_FALSE);
    if (FAILED(hrInit)) return false;

    DBool handled = false;
    IFileOpenDialog* pfd = NULL;
    HRESULT hr = ::CoCreateInstance(__uuidof(FileOpenDialog), NULL, CLSCTX_INPROC_SERVER, __uuidof(IFileOpenDialog),
                                    (void**)&pfd);
    if (SUCCEEDED(hr) && pfd)
    {
        DWORD opts = 0;
        HRESULT hrOpts = pfd->GetOptions(&opts);
        if (SUCCEEDED(hrOpts))
        {
            DWORD addFlags = FOS_FORCEFILESYSTEM | FOS_FILEMUSTEXIST | FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR;
            if (multiSelect) addFlags |= FOS_ALLOWMULTISELECT;
            hrOpts = pfd->SetOptions(opts | addFlags);
        }
        if (SUCCEEDED(hrOpts))
        {
            if (titleBuf && titleBuf[0]) pfd->SetTitle(titleBuf);
            COMDLG_FILTERSPEC specs[32];
            DInt32 specCount = _BuildFilterSpecsW(filterBuf, specs, 32);
            if (specCount > 0)
            {
                pfd->SetFileTypes((UINT)specCount, specs);
                pfd->SetFileTypeIndex(1);
            }
            handled = true;
            HRESULT hrShow = pfd->Show(hwndOwner);
            if (SUCCEEDED(hrShow))
            {
                if (!multiSelect)
                {
                    IShellItem* psi = NULL;
                    if (SUCCEEDED(pfd->GetResult(&psi)) && psi)
                    {
                        PWSTR pszPath = NULL;
                        if (SUCCEEDED(psi->GetDisplayName(SIGDN_FILESYSPATH, &pszPath)) && pszPath)
                        {
                            *outResult = _WToU8(pszPath);
                            ::CoTaskMemFree(pszPath);
                        }
                        psi->Release();
                    }
                }
                else
                {
                    IShellItemArray* psia = NULL;
                    if (SUCCEEDED(pfd->GetResults(&psia)) && psia)
                    {
                        DWORD cnt = 0;
                        if (SUCCEEDED(psia->GetCount(&cnt)))
                        {
                            DStringA joined;
                            for (DWORD i = 0; i < cnt; ++i)
                            {
                                IShellItem* psi = NULL;
                                if (SUCCEEDED(psia->GetItemAt(i, &psi)) && psi)
                                {
                                    PWSTR pszPath = NULL;
                                    if (SUCCEEDED(psi->GetDisplayName(SIGDN_FILESYSPATH, &pszPath)) && pszPath)
                                    {
                                        DStringA one = _WToU8(pszPath);
                                        if (!one.IsEmpty())
                                        {
                                            if (!joined.IsEmpty()) joined += "\n";
                                            joined += one;
                                        }
                                        ::CoTaskMemFree(pszPath);
                                    }
                                    psi->Release();
                                }
                            }
                            *outResult = joined;
                        }
                        psia->Release();
                    }
                }
            }
        }
        pfd->Release();
    }
    if (needUninit) ::CoUninitialize();
    return handled;
}

static DBool _SaveFileModernWin(HWND hwndOwner, const WCHAR* titleBuf, const WCHAR* filterBuf, const WCHAR* defaultName,
                                DStringA* outResult)
{
    if (!outResult) return false;
    *outResult = DStringA();
    HRESULT hrInit = ::CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    DBool needUninit = (hrInit == S_OK || hrInit == S_FALSE);
    if (FAILED(hrInit)) return false;

    DBool handled = false;
    IFileSaveDialog* pfd = NULL;
    HRESULT hr = ::CoCreateInstance(__uuidof(FileSaveDialog), NULL, CLSCTX_INPROC_SERVER, __uuidof(IFileSaveDialog),
                                    (void**)&pfd);
    if (SUCCEEDED(hr) && pfd)
    {
        DWORD opts = 0;
        HRESULT hrOpts = pfd->GetOptions(&opts);
        if (SUCCEEDED(hrOpts))
        {
            hrOpts =
                pfd->SetOptions(opts | FOS_FORCEFILESYSTEM | FOS_OVERWRITEPROMPT | FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR);
        }
        if (SUCCEEDED(hrOpts))
        {
            if (titleBuf && titleBuf[0]) pfd->SetTitle(titleBuf);
            COMDLG_FILTERSPEC specs[32];
            DInt32 specCount = _BuildFilterSpecsW(filterBuf, specs, 32);
            if (specCount > 0)
            {
                pfd->SetFileTypes((UINT)specCount, specs);
                pfd->SetFileTypeIndex(1);
            }
            if (defaultName && defaultName[0]) pfd->SetFileName(defaultName);
            WCHAR defExt[32];
            _ExtractDefaultExtW(defaultName, specs, specCount, defExt, 32);
            if (defExt[0]) pfd->SetDefaultExtension(defExt);

            handled = true;
            if (SUCCEEDED(pfd->Show(hwndOwner)))
            {
                IShellItem* psi = NULL;
                if (SUCCEEDED(pfd->GetResult(&psi)) && psi)
                {
                    PWSTR pszPath = NULL;
                    if (SUCCEEDED(psi->GetDisplayName(SIGDN_FILESYSPATH, &pszPath)) && pszPath)
                    {
                        *outResult = _WToU8(pszPath);
                        ::CoTaskMemFree(pszPath);
                    }
                    psi->Release();
                }
            }
        }
        pfd->Release();
    }
    if (needUninit) ::CoUninitialize();
    return handled;
}


DStringA DUIDialog::OpenFile(DUIWindow* owner, DStringA title, DStringA filter)
{
    WCHAR filterBuf[2048] = { 0 };
    WCHAR titleBuf[256] = { 0 };
    _BuildFilterW(filter, filterBuf, (DInt32)(sizeof(filterBuf) / sizeof(WCHAR)));
    _U8ToW(title.IsEmpty() ? NULL : title.GetStr(), titleBuf,
           (DInt32)(sizeof(titleBuf) / sizeof(WCHAR)));
    HWND hwndOwner = owner ? (HWND)owner->NativeHandle() : NULL;

    DStringA modernRet;
    if (_OpenFilesModernWin(hwndOwner, titleBuf, filterBuf, false, &modernRet)) return modernRet;

    WCHAR buf[1024] = { 0 };
    OPENFILENAMEW ofn = { 0 };
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwndOwner;
    ofn.lpstrFilter = filterBuf;
    ofn.lpstrFile = buf;
    ofn.nMaxFile = (DWORD)(sizeof(buf) / sizeof(WCHAR));
    ofn.lpstrTitle = titleBuf[0] ? titleBuf : NULL;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (!GetOpenFileNameW(&ofn)) return DStringA();
    return _WToU8(buf);
}

DStringA DUIDialog::OpenFiles(DUIWindow* owner, DStringA title, DStringA filter)
{
    WCHAR filterBuf[2048] = { 0 };
    WCHAR titleBuf[256] = { 0 };
    _BuildFilterW(filter, filterBuf, (DInt32)(sizeof(filterBuf) / sizeof(WCHAR)));
    _U8ToW(title.IsEmpty() ? NULL : title.GetStr(), titleBuf, (DInt32)(sizeof(titleBuf) / sizeof(WCHAR)));
    HWND hwndOwner = owner ? (HWND)owner->NativeHandle() : NULL;

    DStringA modernRet;
    if (_OpenFilesModernWin(hwndOwner, titleBuf, filterBuf, true, &modernRet)) return modernRet;

    const DWORD kBufChars = 65536;
    WCHAR* buf = (WCHAR*)DMemAlloc::DAlloc_R(kBufChars * sizeof(WCHAR));
    if (!buf) return DStringA();
    buf[0] = 0;

    OPENFILENAMEW ofn = { 0 };
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwndOwner;
    ofn.lpstrFilter = filterBuf;
    ofn.lpstrFile = buf;
    ofn.nMaxFile = kBufChars;
    ofn.lpstrTitle = titleBuf[0] ? titleBuf : NULL;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_ALLOWMULTISELECT | OFN_EXPLORER;
    if (!GetOpenFileNameW(&ofn))
    {
        DMemAlloc::DFree_R(buf);
        return DStringA();
    }

    // OFN_EXPLORER + OFN_ALLOWMULTISELECT: 单选时 buf 为完整路径且紧随双 NUL;
    // 多选时首段为目录, 后续为各文件名, 双 NUL 结束.
    DWORD firstLen = (DWORD)lstrlenW(buf);
    if (firstLen + 1 >= kBufChars || buf[firstLen + 1] == 0)
    {
        DStringA single = _WToU8(buf);
        DMemAlloc::DFree_R(buf);
        return single;
    }

    DStringA dir = _WToU8(buf);
    if (!dir.IsEmpty())
    {
        DChar last = dir.GetStr()[dir.GetDataLength() - 1];
        if (last != '\\' && last != '/') dir += "\\";
    }
    DStringA joined;
    const WCHAR* p = buf + firstLen + 1;
    while (*p)
    {
        DStringA name = _WToU8(p);
        if (!name.IsEmpty())
        {
            if (!joined.IsEmpty()) joined += "\n";
            joined += dir;
            joined += name;
        }
        p += lstrlenW(p) + 1;
    }
    DMemAlloc::DFree_R(buf);
    return joined;
}

DStringA DUIDialog::SaveFile(DUIWindow* owner, DStringA title, DStringA filter,
                              DStringA defaultName)
{
    WCHAR buf[1024] = { 0 };
    WCHAR filterBuf[2048] = { 0 };
    WCHAR titleBuf[256] = { 0 };
    _BuildFilterW(filter, filterBuf, (DInt32)(sizeof(filterBuf) / sizeof(WCHAR)));
    _U8ToW(title.IsEmpty() ? NULL : title.GetStr(), titleBuf,
           (DInt32)(sizeof(titleBuf) / sizeof(WCHAR)));
    // 建议文件名当 lpstrFile 的初值 (用户可改)。
    _U8ToW(defaultName.IsEmpty() ? NULL : defaultName.GetStr(), buf,
           (DInt32)(sizeof(buf) / sizeof(WCHAR)));
    HWND hwndOwner = owner ? (HWND)owner->NativeHandle() : NULL;

    DStringA modernRet;
    if (_SaveFileModernWin(hwndOwner, titleBuf, filterBuf, buf, &modernRet)) return modernRet;

    OPENFILENAMEW ofn = { 0 };
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwndOwner;
    ofn.lpstrFilter = filterBuf;
    ofn.lpstrFile = buf;
    ofn.nMaxFile = (DWORD)(sizeof(buf) / sizeof(WCHAR));
    ofn.lpstrTitle = titleBuf[0] ? titleBuf : NULL;
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (!GetSaveFileNameW(&ofn)) return DStringA();
    return _WToU8(buf);
}

DStringA DUIDialog::SelectFolder(DUIWindow* owner, DStringA title)
{
    WCHAR titleBuf[256] = { 0 };
    _U8ToW(title.IsEmpty() ? NULL : title.GetStr(), titleBuf,
           (DInt32)(sizeof(titleBuf) / sizeof(WCHAR)));
    HWND hwndOwner = owner ? (HWND)owner->NativeHandle() : NULL;

    // 优先走现代 Vista+ IFileOpenDialog(FOS_PICKFOLDERS): 支持地址栏/快捷访问/长路径, 且不会像
    // SHBrowseForFolder(BIF_USENEWUI) 在非 STA 线程或特定 Shell 扩展下挂死。
    HRESULT hrInit = ::CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    DBool needUninit = (hrInit == S_OK || hrInit == S_FALSE);
    if (SUCCEEDED(hrInit))
    {
        IFileOpenDialog* pfd = NULL;
        HRESULT hr = ::CoCreateInstance(__uuidof(FileOpenDialog), NULL, CLSCTX_INPROC_SERVER, __uuidof(IFileOpenDialog),
                                        (void**)&pfd);
        if (SUCCEEDED(hr) && pfd)
        {
            DWORD opts = 0;
            HRESULT hrOpts = pfd->GetOptions(&opts);
            if (SUCCEEDED(hrOpts))
            {
                hrOpts =
                    pfd->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR);
            }
            if (SUCCEEDED(hrOpts))
            {
                if (titleBuf[0]) pfd->SetTitle(titleBuf);

                DStringA ret;
                if (SUCCEEDED(pfd->Show(hwndOwner)))
                {
                    IShellItem* psi = NULL;
                    if (SUCCEEDED(pfd->GetResult(&psi)) && psi)
                    {
                        PWSTR pszPath = NULL;
                        if (SUCCEEDED(psi->GetDisplayName(SIGDN_FILESYSPATH, &pszPath)) && pszPath)
                        {
                            ret = _WToU8(pszPath);
                            ::CoTaskMemFree(pszPath);
                        }
                        psi->Release();
                    }
                }
                pfd->Release();
                if (needUninit) ::CoUninitialize();
                return ret;
            }
            pfd->Release();
        }
        if (needUninit) ::CoUninitialize();
    }

    // 回退 SHBrowseForFolderW: 严禁带 BIF_USENEWUI (在 MTA 线程下必死锁)。
    BROWSEINFOW bi = { 0 };
    bi.hwndOwner = hwndOwner;
    bi.lpszTitle = titleBuf[0] ? titleBuf : NULL;
    bi.ulFlags = BIF_RETURNONLYFSDIRS;
    LPITEMIDLIST pidl = SHBrowseForFolderW(&bi);
    if (!pidl) return DStringA();
    WCHAR buf[MAX_PATH] = { 0 };
    DStringA ret;
    if (SHGetPathFromIDListW(pidl, buf)) ret = _WToU8(buf);
    IMalloc* m = NULL;
    if (SUCCEEDED(SHGetMalloc(&m)) && m) { m->Free(pidl); m->Release(); }
    return ret;
}

DVoid DUIDialog::PickColor(DUIWindow* owner, const DUIColor& initial,
                            DUIColor* outColor, DBool* outOk)
{
    if (outOk) *outOk = false;
    if (!outColor) return;
    *outColor = initial;

    // Win CHOOSECOLOR — COLORREF = 0x00BBGGRR.
    COLORREF init = RGB((BYTE)(initial.r * 255.0f + 0.5f),
                        (BYTE)(initial.g * 255.0f + 0.5f),
                        (BYTE)(initial.b * 255.0f + 0.5f));
    static COLORREF s_customColors[16] = { 0 };  // 用户自定义槽
    CHOOSECOLORW cc = { 0 };
    cc.lStructSize = sizeof(cc);
    cc.hwndOwner = owner ? (HWND)owner->NativeHandle() : NULL;
    cc.rgbResult = init;
    cc.lpCustColors = s_customColors;
    cc.Flags = CC_FULLOPEN | CC_RGBINIT;
    if (!ChooseColorW(&cc)) return;
    outColor->r = (DFloat)GetRValue(cc.rgbResult) / 255.0f;
    outColor->g = (DFloat)GetGValue(cc.rgbResult) / 255.0f;
    outColor->b = (DFloat)GetBValue(cc.rgbResult) / 255.0f;
    outColor->a = 1.0f;
    if (outOk) *outOk = true;
}


#elif defined(BUILD_FOR_MAC)

// 实装走 OCBridge/DUIDialogMac.mm (NSOpenPanel / NSSavePanel / NSColorPanel)。
// 同 DUIClipboard 的分法: ObjC 只能进 .mm, 这里留空。

#elif defined(BUILD_FOR_LINUX)

// 实装走 UICore/DUIDialogLinux.cpp (XDG 桌面门户的 FileChooser, D-Bus)。

#else  // Android / iOS — 还没有原生后端。
//
// **返空 = "用户取消"**, 调用方分不出"没这个功能"和"用户点了取消"。iOS 也走这条
// (UIKit 没有对等的同步模态文件选择器, 要的是 UIDocumentPickerViewController 那套
// 异步 delegate, 跟本接口的同步契约对不上)。
DStringA DUIDialog::OpenFile(DUIWindow*, DStringA, DStringA) { return DStringA(); }
DStringA DUIDialog::OpenFiles(DUIWindow*, DStringA, DStringA)
{
    return DStringA();
}
DStringA DUIDialog::SaveFile(DUIWindow*, DStringA, DStringA, DStringA) { return DStringA(); }
DStringA DUIDialog::SelectFolder(DUIWindow*, DStringA) { return DStringA(); }
DVoid DUIDialog::PickColor(DUIWindow*, const DUIColor& initial, DUIColor* out, DBool* ok)
{
    if (out) *out = initial;
    if (ok) *ok = false;
}

#endif
