//
//  DDirScan.cpp —— 流式目录扫描, 平台实现
//  Created by BTCWit Contributors for Dream.
//
#include "DDirScan.h"
#include "Base/DStdLib.h"
#include "Base/DMemAlloc.h"

#if defined(BUILD_FOR_WINDOWS)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <dirent.h>
#include <sys/stat.h>
#endif

// ---------------------------------------------------------------- 目录栈
//
// 用显式栈而不是递归: 目录深度是外部输入 (用户的盘上真有几百层的 node_modules),
// 递归实现遇到就爆栈。栈项存"待展开的目录路径 + 深度"。
namespace
{

struct _StackItem
{
    DChar* path;    // 自己持有, 出栈时释放
    DInt32 depth;
};

class _DirStack
{
public:
    _DirStack() : m_buf(NULL), m_cap(0), m_n(0) {}
    ~_DirStack()
    {
        while (m_n > 0) Pop(NULL, NULL);
        if (m_buf) DMemAlloc::DFree_R(m_buf);
    }

    DBool Push(DCStr path, DInt32 depth)
    {
        if (!path) return false;
        if (m_n == m_cap)
        {
            if (m_cap >= (1 << 24)) return false;
            DInt32 nc = m_cap ? m_cap * 2 : 64;
            DUInt64 allocBytes = (DUInt64)nc * (DUInt64)sizeof(_StackItem);
            if (allocBytes > 0x7FFFFFFFULL) return false;
            _StackItem* nb = (_StackItem*)DMemAlloc::DAlloc_R((DUInt32)allocBytes);
            if (!nb) return false;
            if (m_buf)
            {
                DStdLib::memcpy(nb, m_buf, (DSizeT)m_n * sizeof(_StackItem));
                DMemAlloc::DFree_R(m_buf);
            }
            m_buf = nb; m_cap = nc;
        }
        DUInt32 len = DStdLib::strlen(path);
        DChar* p = (DChar*)DMemAlloc::DAlloc_R(len + 1);
        if (!p) return false;
        DStdLib::memcpy(p, path, len + 1);
        m_buf[m_n].path = p;
        m_buf[m_n].depth = depth;
        m_n++;
        return true;
    }

    DBool Pop(DChar** outPath, DInt32* outDepth)
    {
        if (m_n == 0) return false;
        m_n--;
        if (outPath) *outPath = m_buf[m_n].path;
        else DMemAlloc::DFree_R(m_buf[m_n].path);
        if (outDepth) *outDepth = m_buf[m_n].depth;
        return true;
    }

    DBool Empty() const { return m_n == 0; }

private:
    _StackItem* m_buf;
    DInt32 m_cap;
    DInt32 m_n;

    D_DISALLOW_COPY_AND_ASSIGN(_DirStack)
};

// 祖先目录 ID 栈 (DFS 活跃路径 [0..depth]): 仅在 m_followReparse 为 true 时启用，
// 检测重解析点/符号链接构成的目录环，避免无限遍历。
struct _DirId
{
    DUInt64 dev;
    DUInt64 ino;
    DBool valid;
};

class _AncestorIds
{
public:
    _AncestorIds() : m_buf(NULL), m_cap(0), m_n(0) {}
    ~_AncestorIds()
    {
        if (m_buf) DMemAlloc::DFree_R(m_buf);
    }

    DBool SetAt(DInt32 depth, const _DirId& id)
    {
        if (depth < 0) return false;
        if (depth >= m_cap)
        {
            DInt32 nc = m_cap ? m_cap * 2 : 32;
            while (nc <= depth)
            {
                if (nc >= (1 << 20)) return false;
                nc *= 2;
            }
            DUInt64 allocBytes = (DUInt64)nc * (DUInt64)sizeof(_DirId);
            if (allocBytes > 0x7FFFFFFFULL) return false;
            _DirId* nb = (_DirId*)DMemAlloc::DAlloc_R((DUInt32)allocBytes);
            if (!nb) return false;
            if (m_buf && m_n > 0) DStdLib::memcpy(nb, m_buf, (DSizeT)m_n * sizeof(_DirId));
            if (m_buf) DMemAlloc::DFree_R(m_buf);
            m_buf = nb;
            m_cap = nc;
        }
        for (DInt32 i = m_n; i < depth; i++)
        {
            m_buf[i].dev = 0;
            m_buf[i].ino = 0;
            m_buf[i].valid = false;
        }
        m_buf[depth] = id;
        m_n = depth + 1;
        return true;
    }

    DBool Contains(const _DirId& id) const
    {
        if (!id.valid) return false;
        for (DInt32 i = 0; i < m_n; i++)
        {
            if (m_buf[i].valid && m_buf[i].dev == id.dev && m_buf[i].ino == id.ino) return true;
        }
        return false;
    }

private:
    _DirId* m_buf;
    DInt32 m_cap;
    DInt32 m_n;

    D_DISALLOW_COPY_AND_ASSIGN(_AncestorIds)
};

}  // namespace

// ---------------------------------------------------------------- 公共部分

DDirScan::DDirScan()
    : m_followReparse(false), m_skipHidden(false), m_maxDepth(0),
      m_dirFilter(NULL), m_dirFilterUd(NULL)
{
    DAtomStore32(&m_cancel, 0);
    DStdLib::memset(&m_stats, 0, sizeof(m_stats));
}

DDirScan::~DDirScan() {}

DVoid DDirScan::SetFollowReparse(DBool on) { m_followReparse = on; }
DVoid DDirScan::SetMaxDepth(DInt32 depth)  { m_maxDepth = depth; }
DVoid DDirScan::SetSkipHidden(DBool on)    { m_skipHidden = on; }
DVoid DDirScan::SetDirFilter(DirFilterFn fn, DVoid* ud)
{
    m_dirFilter = fn;
    m_dirFilterUd = ud;
}
DVoid DDirScan::Cancel()                   { DAtomStore32(&m_cancel, 1); }
DBool DDirScan::IsCancelled() const
{
    return DAtomLoad32((DAtomInt32*)&m_cancel) != 0;
}
const DDirStats& DDirScan::Stats() const { return m_stats; }

static DBool _MeasureCb(const DDirEntry*, DVoid*) { return true; }

DBool DDirScan::Measure(DCStr root, DDirStats* out, DDirScan* ctl)
{
    if (out) DStdLib::memset(out, 0, sizeof(DDirStats));
    if (!root || !root[0]) return false;
    DDirScan local;
    DDirScan& s = ctl ? *ctl : local;
    DBool ok = s.Run(root, _MeasureCb, NULL);
    if (out) *out = s.Stats();
    return ok;
}

#if defined(BUILD_FOR_WINDOWS)

// UTF-8 → UTF-16, 并加 "\\?\" 前缀绕开 MAX_PATH。
// 不加的话, 用户盘上任何一条超过 260 字符的路径都会静默扫不到 —— 而那正是
// "空间去哪了"最容易藏东西的地方 (深层 node_modules / 备份目录)。
static WCHAR* _ToWideLong(DCStr utf8)
{
    if (!utf8) return NULL;
    int n = ::MultiByteToWideChar(CP_UTF8, 0, utf8, -1, NULL, 0);
    if (n <= 0) return NULL;
    WCHAR* rawW = (WCHAR*)DMemAlloc::DAlloc_R((DUInt32)(n * sizeof(WCHAR)));
    if (!rawW) return NULL;
    int got = ::MultiByteToWideChar(CP_UTF8, 0, utf8, -1, rawW, n);
    if (got <= 0)
    {
        DMemAlloc::DFree_R(rawW);
        return NULL;
    }

    // 已经带 \\?\ 或 \\.\ 前缀的路径不剥除前导 '\\', 也不重复加前缀; 仅统一分隔符.
    if ((rawW[0] == L'\\' || rawW[0] == L'/') && (rawW[1] == L'\\' || rawW[1] == L'/') &&
        (rawW[2] == L'?' || rawW[2] == L'.') && (rawW[3] == L'\\' || rawW[3] == L'/'))
    {
        for (int i = 0; rawW[i]; i++)
            if (rawW[i] == L'/') rawW[i] = L'\\';
        return rawW;
    }

    // 所有非 \\?\ 路径先经 GetFullPathNameW 规范化 ('/' → '\\'、'.' / '..' 折叠、相对路径转绝对),
    // 因为 "\\?\" 会关掉 Win32 内核的路径规范化与相对路径解析。
    // 若超长路径 (> MAX_PATH) 在未启用 LongPathsEnabled 的系统上使 GetFullPathNameW 返回 0,
    // 退回对已有绝对路径就地折叠 '/'、'.'、'..' 后再拼前缀。
    DBool normalizedByOs = false;
    {
        DWORD fullNeed = ::GetFullPathNameW(rawW, 0, NULL, NULL);
        if (fullNeed > 0)
        {
            WCHAR* fullW = (WCHAR*)DMemAlloc::DAlloc_R((DUInt32)((fullNeed + 2) * sizeof(WCHAR)));
            if (fullW)
            {
                DWORD fullGot = ::GetFullPathNameW(rawW, fullNeed + 1, fullW, NULL);
                if (fullGot > 0 && fullGot <= fullNeed)
                {
                    DMemAlloc::DFree_R(rawW);
                    rawW = fullW;
                    normalizedByOs = true;
                }
                else
                {
                    DMemAlloc::DFree_R(fullW);
                }
            }
        }
    }

    if (!normalizedByOs)
    {
        for (int i = 0; rawW[i]; i++)
            if (rawW[i] == L'/') rawW[i] = L'\\';
        // 就地折叠 \.\ 与 \..\ (保底长路径分支), 跳过盘符根 "X:\" 或 UNC 根 "\\srv\shr\".
        int rootEnd = 0;
        if (((rawW[0] >= L'A' && rawW[0] <= L'Z') || (rawW[0] >= L'a' && rawW[0] <= L'z')) && rawW[1] == L':' &&
            rawW[2] == L'\\')
        {
            rootEnd = 3;
        }
        else if (rawW[0] == L'\\' && rawW[1] == L'\\')
        {
            int p = 2;
            while (rawW[p] && rawW[p] != L'\\')
                p++;
            if (rawW[p] == L'\\')
            {
                p++;
                while (rawW[p] && rawW[p] != L'\\')
                    p++;
                if (rawW[p] == L'\\') p++;
            }
            rootEnd = p;
        }
        if (rootEnd > 0)
        {
            int dst = rootEnd;
            int src = rootEnd;
            while (rawW[src])
            {
                while (rawW[src] == L'\\')
                    src++;
                if (!rawW[src]) break;
                int segStart = src;
                while (rawW[src] && rawW[src] != L'\\')
                    src++;
                int segLen = src - segStart;
                if (segLen == 1 && rawW[segStart] == L'.')
                {
                    continue;
                }
                if (segLen == 2 && rawW[segStart] == L'.' && rawW[segStart + 1] == L'.')
                {
                    if (dst > rootEnd)
                    {
                        if (rawW[dst - 1] == L'\\') dst--;
                        while (dst > rootEnd && rawW[dst - 1] != L'\\')
                            dst--;
                    }
                    continue;
                }
                if (dst > rootEnd && rawW[dst - 1] != L'\\') rawW[dst++] = L'\\';
                for (int k = 0; k < segLen; k++)
                    rawW[dst++] = rawW[segStart + k];
            }
            rawW[dst] = 0;
        }
    }

    DBool isUnc = ((rawW[0] == L'\\' || rawW[0] == L'/') && (rawW[1] == L'\\' || rawW[1] == L'/'));

    const WCHAR* pre = isUnc ? L"\\\\?\\UNC\\" : L"\\\\?\\";
    int pl = 0;
    while (pre[pl])
        pl++;
    const WCHAR* body = isUnc ? rawW + 2 : rawW;
    int bodyLen = 0;
    while (body[bodyLen])
        bodyLen++;
    WCHAR* w = (WCHAR*)DMemAlloc::DAlloc_R((DUInt32)((pl + bodyLen + 1) * sizeof(WCHAR)));
    if (!w)
    {
        DMemAlloc::DFree_R(rawW);
        return NULL;
    }
    for (int i = 0; i < pl; i++)
        w[i] = pre[i];
    for (int i = 0; i <= bodyLen; i++)
        w[pl + i] = (body[i] == L'/') ? L'\\' : body[i];
    DMemAlloc::DFree_R(rawW);
    return w;
}

static DChar* _ToUtf8(const WCHAR* w)
{
    int n = ::WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    if (n <= 0) return NULL;
    DChar* a = (DChar*)DMemAlloc::DAlloc_R((DUInt32)n);
    if (!a) return NULL;
    if (::WideCharToMultiByte(CP_UTF8, 0, w, -1, a, n, NULL, NULL) <= 0)
    {
        DMemAlloc::DFree_R(a);
        return NULL;
    }
    return a;
}

static DInt64 _FileTimeToUnix(const FILETIME& ft)
{
    ULARGE_INTEGER u;
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    if (u.QuadPart <= 116444736000000000ULL) return 0;
    return (DInt64)((u.QuadPart - 116444736000000000ULL) / 10000000ULL);
}

// 云占位符: 读它会触发下载。算大小/哈希时必须先看这个标志。
static DBool _IsCloudStub(DWORD attr)
{
#ifndef FILE_ATTRIBUTE_RECALL_ON_OPEN
#define FILE_ATTRIBUTE_RECALL_ON_OPEN 0x00040000
#endif
#ifndef FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
#define FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS 0x00400000
#endif
    return (attr & (FILE_ATTRIBUTE_RECALL_ON_OPEN |
                    FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS |
                    FILE_ATTRIBUTE_OFFLINE)) != 0;
}

static DBool _GetWinDirId(DCStr path, _DirId* outId)
{
    if (!outId) return false;
    outId->dev = 0;
    outId->ino = 0;
    outId->valid = false;
    WCHAR* w = _ToWideLong(path);
    if (!w) return false;
    HANDLE h = ::CreateFileW(w, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                             FILE_FLAG_BACKUP_SEMANTICS, NULL);
    DMemAlloc::DFree_R(w);
    if (h == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info;
    DStdLib::memset(&info, 0, sizeof(info));
    BOOL ok = ::GetFileInformationByHandle(h, &info);
    ::CloseHandle(h);
    if (!ok) return false;
    outId->dev = (DUInt64)info.dwVolumeSerialNumber;
    outId->ino = ((DUInt64)info.nFileIndexHigh << 32) | (DUInt64)info.nFileIndexLow;
    outId->valid = true;
    return true;
}

DBool DDirScan::Run(DCStr root, EntryFn fn, DVoid* ud)
{
    if (!root || !root[0]) return false;
    DStdLib::memset(&m_stats, 0, sizeof(m_stats));
    DAtomStore32(&m_cancel, 0);

    _DirStack stack;
    _AncestorIds ancestors;
    if (!stack.Push(root, 0)) return false;

    // 根目录打不开要返回 false, 不能"扫了 0 个文件, 一切正常" —— 上层拿到
    // true + 0 字节会当成"这个目录是空的", 而不是"路径写错了/没权限"。
    DBool rootOk = false;
    DChar* cur = NULL;
    DInt32 depth = 0;
    while (stack.Pop(&cur, &depth))
    {
        if (IsCancelled()) { DMemAlloc::DFree_R(cur); return false; }

        if (m_followReparse)
        {
            _DirId curId = { 0, 0, false };
            _GetWinDirId(cur, &curId);
            if (!ancestors.SetAt(depth, curId))
            {
                DMemAlloc::DFree_R(cur);
                return false;
            }
        }

        // 拼 "dir\*"
        DUInt32 cl = DStdLib::strlen(cur);
        DChar* pat = (DChar*)DMemAlloc::DAlloc_R(cl + 4);
        if (!pat) { DMemAlloc::DFree_R(cur); return false; }
        DStdLib::memcpy(pat, cur, cl);
        DInt32 pl = (DInt32)cl;
        if (pl > 0 && pat[pl - 1] != '\\' && pat[pl - 1] != '/') pat[pl++] = '\\';
        pat[pl++] = '*'; pat[pl] = 0;

        WCHAR* patW = _ToWideLong(pat);
        DMemAlloc::DFree_R(pat);
        if (!patW)
        {
            DMemAlloc::DFree_R(cur);
            return false;
        }

        WIN32_FIND_DATAW fd;
        // LARGE_FETCH: 批量取目录项, 大目录上明显更快
        HANDLE h = ::FindFirstFileExW(patW, FindExInfoBasic, &fd,
                                      FindExSearchNameMatch, NULL, FIND_FIRST_EX_LARGE_FETCH);
        DMemAlloc::DFree_R(patW);
        if (h == INVALID_HANDLE_VALUE)
        {
            DWORD err = ::GetLastError();
            if (err == ERROR_FILE_NOT_FOUND || err == ERROR_NO_MORE_FILES)
            {
                // Empty drive roots (e.g. E:\) lack "." / ".." entries — valid empty directory.
                if (depth == 0) rootOk = true;
            }
            else
            {
                // 权限不足是常态 (System Volume Information 之类), 计数继续, 不当失败。
                // 但如果连**根**都打不开, 那是调用方给错了路径, 要如实报错。
                m_stats.skippedDenied++;
            }
            DMemAlloc::DFree_R(cur);
            continue;
        }
        if (depth == 0) rootOk = true;

        do
        {
            if (IsCancelled()) break;
            if (fd.cFileName[0] == L'.' &&
                (fd.cFileName[1] == 0 || (fd.cFileName[1] == L'.' && fd.cFileName[2] == 0)))
                continue;

            DBool isDir     = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            DBool isReparse = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
            DBool isHidden  = (fd.dwFileAttributes & FILE_ATTRIBUTE_HIDDEN) != 0;
            if (m_skipHidden && isHidden) continue;

            DChar* nameA = _ToUtf8(fd.cFileName);
            if (!nameA)
            {
                ::FindClose(h);
                DMemAlloc::DFree_R(cur);
                return false;
            }
            DUInt32 nl = DStdLib::strlen(nameA);
            DChar* full = (DChar*)DMemAlloc::DAlloc_R(cl + nl + 2);
            if (!full)
            {
                DMemAlloc::DFree_R(nameA);
                ::FindClose(h);
                DMemAlloc::DFree_R(cur);
                return false;
            }
            DStdLib::memcpy(full, cur, cl);
            DInt32 fl = (DInt32)cl;
            if (fl > 0 && full[fl - 1] != '\\' && full[fl - 1] != '/') full[fl++] = '\\';
            DStdLib::memcpy(full + fl, nameA, nl + 1);

            DDirEntry e;
            DStdLib::memset(&e, 0, sizeof(e));
            e.path = full;
            e.name = nameA;
            e.depth = depth + 1;
            e.isDir = isDir;
            e.isReparse = isReparse;
            e.isHidden = isHidden;
            e.isCloudStub = _IsCloudStub(fd.dwFileAttributes);
            e.mtime = _FileTimeToUnix(fd.ftLastWriteTime);
            if (!isDir)
            {
                ULARGE_INTEGER sz;
                sz.LowPart = fd.nFileSizeLow;
                sz.HighPart = fd.nFileSizeHigh;
                e.logicalSize = (DUInt64)sz.QuadPart;
                e.diskSize = e.logicalSize;
                // 压缩/稀疏文件的实际占用要单独问一次。只对带标志的文件问 ——
                // 每个文件都问会多一次系统调用, 大目录上很贵。
                if (fd.dwFileAttributes & (FILE_ATTRIBUTE_COMPRESSED | FILE_ATTRIBUTE_SPARSE_FILE))
                {
                    WCHAR* fw = _ToWideLong(full);
                    if (fw)
                    {
                        DWORD hi = 0;
                        DWORD lo = ::GetCompressedFileSizeW(fw, &hi);
                        if (lo != INVALID_FILE_SIZE || ::GetLastError() == NO_ERROR)
                            e.diskSize = ((DUInt64)hi << 32) | lo;
                        DMemAlloc::DFree_R(fw);
                    }
                }
                m_stats.files++;
                m_stats.logicalBytes += e.logicalSize;
                m_stats.diskBytes += e.diskSize;
            }
            else
            {
                m_stats.dirs++;
            }
            if (e.isCloudStub) m_stats.cloudStubs++;

            DBool go = fn ? fn(&e, ud) : true;

            if (isDir)
            {
                if (isReparse && !m_followReparse) m_stats.skippedReparse++;
                else if (isReparse && m_followReparse)
                {
                    _DirId targetId = { 0, 0, false };
                    if (_GetWinDirId(full, &targetId) && ancestors.Contains(targetId))
                    {
                        m_stats.skippedReparse++;
                    }
                    else if (m_maxDepth > 0 && depth + 1 >= m_maxDepth)
                    { /* 到底了 */
                    }
                    else if (m_dirFilter && !m_dirFilter(&e, m_dirFilterUd))
                    { /* 调用方剪掉了 */
                    }
                    else if (!stack.Push(full, depth + 1))
                    {
                        DMemAlloc::DFree_R(full);
                        DMemAlloc::DFree_R(nameA);
                        ::FindClose(h);
                        DMemAlloc::DFree_R(cur);
                        return false;
                    }
                }
                else if (m_maxDepth > 0 && depth + 1 >= m_maxDepth) { /* 到底了 */ }
                else if (m_dirFilter && !m_dirFilter(&e, m_dirFilterUd)) { /* 调用方剪掉了 */ }
                else if (!stack.Push(full, depth + 1))
                {
                    DMemAlloc::DFree_R(full);
                    DMemAlloc::DFree_R(nameA);
                    ::FindClose(h);
                    DMemAlloc::DFree_R(cur);
                    return false;
                }
            }

            DMemAlloc::DFree_R(full);
            DMemAlloc::DFree_R(nameA);
            if (!go) { Cancel(); break; }
        } while (::FindNextFileW(h, &fd));

        ::FindClose(h);
        DMemAlloc::DFree_R(cur);
    }
    return rootOk && !IsCancelled();
}

#else   // ---------------------------------------------------------- POSIX

DBool DDirScan::Run(DCStr root, EntryFn fn, DVoid* ud)
{
    if (!root || !root[0]) return false;
    DStdLib::memset(&m_stats, 0, sizeof(m_stats));
    DAtomStore32(&m_cancel, 0);

    _DirStack stack;
    _AncestorIds ancestors;
    if (!stack.Push(root, 0)) return false;

    // 同 Win 分支: 根打不开要返回 false (见那边的注释)
    DBool rootOk = false;
    DChar* cur = NULL;
    DInt32 depth = 0;
    while (stack.Pop(&cur, &depth))
    {
        if (IsCancelled()) { DMemAlloc::DFree_R(cur); return false; }
        DIR* d = opendir(cur);
        if (!d) { m_stats.skippedDenied++; DMemAlloc::DFree_R(cur); continue; }
        if (depth == 0) rootOk = true;
        if (m_followReparse)
        {
            _DirId curId = { 0, 0, false };
            struct stat curSt;
            if (stat(cur, &curSt) == 0)
            {
                curId.dev = (DUInt64)curSt.st_dev;
                curId.ino = (DUInt64)curSt.st_ino;
                curId.valid = true;
            }
            if (!ancestors.SetAt(depth, curId))
            {
                closedir(d);
                DMemAlloc::DFree_R(cur);
                return false;
            }
        }

        DUInt32 cl = DStdLib::strlen(cur);
        struct dirent* de = NULL;
        while ((de = readdir(d)) != NULL)
        {
            if (IsCancelled()) break;
            if (de->d_name[0] == '.' &&
                (de->d_name[1] == 0 || (de->d_name[1] == '.' && de->d_name[2] == 0)))
                continue;

            DUInt32 nl = DStdLib::strlen(de->d_name);
            DChar* full = (DChar*)DMemAlloc::DAlloc_R(cl + nl + 2);
            if (!full)
            {
                closedir(d);
                DMemAlloc::DFree_R(cur);
                return false;
            }
            DStdLib::memcpy(full, cur, cl);
            DInt32 fl = (DInt32)cl;
            if (fl > 0 && full[fl - 1] != '/') full[fl++] = '/';
            DStdLib::memcpy(full + fl, de->d_name, nl + 1);

            // lstat 而不是 stat: 要认出符号链接本身; 若是软链接再看目标是否为目录 (对齐 Windows 目录重解析点语义)
            struct stat st;
            if (lstat(full, &st) != 0) { DMemAlloc::DFree_R(full); continue; }

            DBool isLink = S_ISLNK(st.st_mode);
            DBool isDir  = S_ISDIR(st.st_mode);
            _DirId linkTargetId = { 0, 0, false };
            if (isLink)
            {
                struct stat targetSt;
                if (stat(full, &targetSt) == 0 && S_ISDIR(targetSt.st_mode))
                {
                    isDir = true;
                    linkTargetId.dev = (DUInt64)targetSt.st_dev;
                    linkTargetId.ino = (DUInt64)targetSt.st_ino;
                    linkTargetId.valid = true;
                }
            }
            DBool isHidden = (de->d_name[0] == '.');
            if (m_skipHidden && isHidden) { DMemAlloc::DFree_R(full); continue; }

            DDirEntry e;
            DStdLib::memset(&e, 0, sizeof(e));
            e.path = full;
            e.name = de->d_name;
            e.depth = depth + 1;
            e.isDir = isDir;
            e.isReparse = isLink;
            e.isHidden = isHidden;
            e.mtime = (DInt64)st.st_mtime;
            if (!isDir)
            {
                e.logicalSize = (DUInt64)st.st_size;
                e.diskSize = (DUInt64)st.st_blocks * 512;   // 稀疏文件在这儿体现
                // 有些文件系统不报 st_blocks (WSL 挂载的 /mnt/c 就恒为 0)。
                // 那种情况下退回逻辑大小 —— 一个近似值远好过让整块盘的"占用"显示 0。
                if (e.diskSize == 0 && e.logicalSize > 0) e.diskSize = e.logicalSize;
                m_stats.files++;
                m_stats.logicalBytes += e.logicalSize;
                m_stats.diskBytes += e.diskSize;
            }
            else m_stats.dirs++;

            DBool go = fn ? fn(&e, ud) : true;

            if (isDir)
            {
                if (isLink && !m_followReparse) m_stats.skippedReparse++;
                else if (isLink && m_followReparse && ancestors.Contains(linkTargetId))
                    m_stats.skippedReparse++;
                else if (m_maxDepth > 0 && depth + 1 >= m_maxDepth) { }
                else if (m_dirFilter && !m_dirFilter(&e, m_dirFilterUd)) { /* 调用方剪掉了 */ }
                else if (!stack.Push(full, depth + 1))
                {
                    DMemAlloc::DFree_R(full);
                    closedir(d);
                    DMemAlloc::DFree_R(cur);
                    return false;
                }
            }
            DMemAlloc::DFree_R(full);
            if (!go) { Cancel(); break; }
        }
        closedir(d);
        DMemAlloc::DFree_R(cur);
    }
    return rootOk && !IsCancelled();
}

#endif
