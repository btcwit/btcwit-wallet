//
//  DFileMgr.cpp
//
//  Created by BTCWit Contributors on 10/09/2019 for Dream.
//  Copyright 2019. All rights reserved.
//

#include "DFileMgr.h"
#include "Base/DStdLib.h"
#include "Base/DAPI.h"  // DBaseAPI::FileStatByPath / ListDir / Mkdir / Rmdir / DeleteFileByPath / FileOpenRW / FileCloseFd
#include "Base/DFile.h"
#include "Base/DString.h"
#include "Data/Serialize/DData.h"


// ---- 路径分隔符 (Win = '\\', Unix = '/', 由 DConfig_*.h 提供 D_PATH_SLASH) 用于跨平台拼接 subdir 路径. ----
static inline DChar _SepChar()
{
    return D_PATH_SLASH;
}

// 拼路径 — 用 _SepChar() 分隔, 避免产生重复斜杠.
static DStringA _Join(DCStr dir, DCStr name)
{
    DStringA r(dir ? dir : "");
    if (r.GetDataLength() > 0)
    {
        DChar last = r[r.GetDataLength() - 1];
        if (last != _SepChar() && last != '/' && last != '\\')
        {
            DChar sep[2] = { _SepChar(), 0 };
            r += sep;
        }
    }
    if (name) r += name;
    return r;
}


// ===========================================================================
// GetFileNames — 列目录, 返 leaf 文件/目录名 (不带路径).
// 子目录递归 (incSub=true) — 返子目录的相对路径 (dirname/subfile.txt).
// ===========================================================================
namespace
{
static const DInt32 kMaxDirRecurseDepth = 64;

static DArray* _GetFileNamesDepth(DCStr dirPath, DFileType type, DBool incSub, DInt32 depth);
static DArray* _GetFilePathsDepth(DCStr dirPath, DCStr postfix, DBool incSub, DInt32 depth);
static DArray* _GetFileInfosDepth(DCStr dirPath, DBool incSub, DInt32 depth);

struct _NameCtx
{
    DArray* arr;
    DCStr dirPath;
    DFileType type;
    DBool incSub;
    DInt32 depth;
};
DVoid _OnNameEntry(const char* name, DBool isDir, DVoid* ud)
{
    _NameCtx* c = (_NameCtx*)ud;
    // skip "." / hidden ".name" — POSIX hidden convention, Win 上 ListDir
    // 已过滤 "." / "..", 这里再过滤其它隐藏文件.
    if (name[0] == '.') return;
    if (isDir && c->type == DFileType::kOnlyFile)
    {
        if (c->incSub && c->depth < kMaxDirRecurseDepth)
        {
            DStringA sub = _Join(c->dirPath, name);
            DArray* subArr = _GetFileNamesDepth(sub.GetStr(), c->type, true, c->depth + 1);
            if (subArr)
            {
                DUInt32 sz = subArr->GetSize();
                for (DUInt32 i = 0; i < sz; i++)
                {
                    DStringA item = subArr->GetStringA(i);
                    DStringA composed = _Join(name, item.GetStr());
                    c->arr->AddStringA(composed);
                }
                subArr->Release();
            }
        }
        return;
    }
    if (!isDir && c->type == DFileType::kOnlyFolder) return;
    c->arr->AddStringA(DStringA(name));
    if (isDir && c->incSub && c->depth < kMaxDirRecurseDepth)
    {
        DStringA sub = _Join(c->dirPath, name);
        DArray* subArr = _GetFileNamesDepth(sub.GetStr(), c->type, true, c->depth + 1);
        if (subArr)
        {
            DUInt32 sz = subArr->GetSize();
            for (DUInt32 i = 0; i < sz; i++)
            {
                DStringA item = subArr->GetStringA(i);
                DStringA composed = _Join(name, item.GetStr());
                c->arr->AddStringA(composed);
            }
            subArr->Release();
        }
    }
}

static DArray* _GetFileNamesDepth(DCStr dirPath, DFileType type, DBool incSub, DInt32 depth)
{
    DArray* pArrRet = DArray::CreateDArray();
    if (pArrRet == NULL) return NULL;
    if (dirPath == NULL || dirPath[0] == 0 || depth > kMaxDirRecurseDepth) return pArrRet;
    _NameCtx ctx = { pArrRet, dirPath, type, incSub, depth };
    DBaseAPI::ListDir(dirPath, _OnNameEntry, &ctx);
    return pArrRet;
}
}  // namespace

DArray* DFileMgr::GetFileNames(DCStr dirPath, DFileType type, DBool incSub)
{
    return _GetFileNamesDepth(dirPath, type, incSub, 0);
}


// ===========================================================================
// GetFilePaths — 递归找所有文件 (返带 dirPath 前缀的全路径), 可选 postfix
// 过滤. 旧版 Win 路径 OK, Unix 整个 return nullptr — LAN 传输 app 列源目
// 录就死. 现 Unix 走 readdir + recurse, 跟 Win 行为对称.
// ===========================================================================
static DBool _MatchPostfix(DCStr name, DCStr postfix)
{
    if (name == NULL) return false;
    if (postfix == NULL) return true;
    DUInt32 nlen = DStdLib::strlen(name);
    DUInt32 plen = DStdLib::strlen(postfix);
    if (plen == 0) return true;
    // 兼容 "*.*" 或 "*" 匹配所有文件
    if (DStdLib::strcmp(postfix, "*.*") == 0 || DStdLib::strcmp(postfix, "*") == 0) return true;
    // 兼容 "*." prefix — caller 可能传 "*.txt" 或 "txt".
    if (postfix[0] == '*' && postfix[1] == '.')
    {
        postfix += 2;
        plen -= 2;
    }
    if (postfix[0] == '.')
    {
        postfix++;
        plen--;
    }
    if (plen == 0 || DStdLib::strcmp(postfix, "*") == 0) return true;
    if (nlen <= plen) return false;
    if (name[nlen - plen - 1] != '.') return false;
    return DStdLib::strcmp(name + nlen - plen, postfix) == 0;
}

namespace
{
struct _PathCtx
{
    DArray* arr;
    DCStr dirPath;
    DCStr postfix;
    DBool incSub;
    DInt32 depth;
};
DVoid _OnPathEntry(const char* name, DBool isDir, DVoid* ud)
{
    _PathCtx* c = (_PathCtx*)ud;
    if (name[0] == '.') return;
    if (isDir)
    {
        if (!c->incSub || c->depth >= kMaxDirRecurseDepth) return;  // 非递归或触达深度上限: 子目录跳过
        DStringA sub = _Join(c->dirPath, name);
        DArray* subArr = _GetFilePathsDepth(sub.GetStr(), c->postfix, true, c->depth + 1);
        if (subArr)
        {
            DUInt32 sz = subArr->GetSize();
            for (DUInt32 i = 0; i < sz; i++)
            {
                c->arr->AddStringA(subArr->GetStringA(i));
            }
            subArr->Release();
        }
    }
    else
    {
        if (!_MatchPostfix(name, c->postfix)) return;
        DStringA full = _Join(c->dirPath, name);
        c->arr->AddStringA(full);
    }
}

static DArray* _GetFilePathsDepth(DCStr dirPath, DCStr postfix, DBool incSub, DInt32 depth)
{
    DArray* pArrRet = DArray::CreateDArray();
    if (pArrRet == NULL) return NULL;
    if (dirPath == NULL || dirPath[0] == 0 || depth > kMaxDirRecurseDepth) return pArrRet;
    _PathCtx ctx = { pArrRet, dirPath, postfix, incSub, depth };
    DBaseAPI::ListDir(dirPath, _OnPathEntry, &ctx);
    return pArrRet;
}
}  // namespace

DArray* DFileMgr::GetFilePaths(DCStr dirPath, DCStr postfix, DBool incSub)
{
    return _GetFilePathsDepth(dirPath, postfix, incSub, 0);
}


// ===========================================================================
// GetFileInfos — 每条目返 DData {ATTR, NAME, SIZE, CTIME, ATIME, WTIME}.
// 时间戳: Unix epoch 秒 (跨平台合一; 旧版 Win 用 FILETIME 100ns, 这一档统一).
// ===========================================================================
namespace
{
struct _InfoCtx
{
    DArray* arr;
    DCStr dirPath;
    DBool incSub;
    DInt32 depth;
};
DVoid _OnInfoEntry(const char* name, DBool isDir, DVoid* ud)
{
    _InfoCtx* c = (_InfoCtx*)ud;
    if (name[0] == '.') return;
    DStringA full = _Join(c->dirPath, name);
    DFileStat st;
    if (!DBaseAPI::FileStatByPath(full.GetStr(), &st)) return;

    DData* sub = DData::CreateDData(6);
    if (sub)
    {
        // 旧 schema 一直用 attr 字段: Win 是 FILE_ATTRIBUTE_*, Unix 是 isDir bit.
        // 这里统一用 1=dir / 0=non-dir; Win 高级属性 (hidden/system/...) 需要的
        // caller 走 isHidden 字段, 不再嵌进单个 32-bit.
        DUInt32 attr = (st.isDir ? 1u : 0u) | (st.isHidden ? 2u : 0u);
        sub->AddUInt32(DUINT32_FILE_ATTR, attr);
        sub->AddStringA(DSTRINGA_FILE_NAME, DStringA(name));
        sub->AddUInt64(DUINT64_FILE_SIZE, st.size);
        sub->AddUInt64(DUINT64_FILE_CTIME, st.ctimeSec);
        sub->AddUInt64(DUINT64_FILE_ATIME, st.atimeSec);
        sub->AddUInt64(DUINT64_FILE_WTIME, st.mtimeSec);
        c->arr->AddData(sub);
        sub->Release();
    }
    if (c->incSub && isDir && c->depth < kMaxDirRecurseDepth)
    {
        DArray* subArr = _GetFileInfosDepth(full.GetStr(), true, c->depth + 1);
        if (subArr)
        {
            DUInt32 sz = subArr->GetSize();
            for (DUInt32 i = 0; i < sz; i++)
            {
                DData* e = subArr->GetData(i);  // GetData 给新引用, AddData 自己再拿一份 —— 这份要放 (台账 §2.31)
                c->arr->AddData(e);
                if (e) e->Release();
            }
            subArr->Release();
        }
    }
}

static DArray* _GetFileInfosDepth(DCStr dirPath, DBool incSub, DInt32 depth)
{
    DArray* pArrRet = DArray::CreateDArray();
    if (pArrRet == NULL) return NULL;
    if (dirPath == NULL || dirPath[0] == 0 || depth > kMaxDirRecurseDepth) return pArrRet;
    _InfoCtx ctx = { pArrRet, dirPath, incSub, depth };
    DBaseAPI::ListDir(dirPath, _OnInfoEntry, &ctx);
    return pArrRet;
}
}  // namespace

DArray* DFileMgr::GetFileInfos(DCStr dirPath, DBool incSub)
{
    return _GetFileInfosDepth(dirPath, incSub, 0);
}


// ===========================================================================
// MakeDir / DelDir / MakeFile / DelFile — 单文件/目录原语. 全走 DAPI.
// ===========================================================================
DBool DFileMgr::MakeDir(DCStr dirPath)
{
    if (dirPath == NULL || dirPath[0] == 0) return false;
    if (DBaseAPI::Mkdir(dirPath)) return true;
    // already-exists 算成功 (跟旧版兼容).
    DFileStat st;
    return DBaseAPI::FileStatByPath(dirPath, &st) && st.isDir;
}

DBool DFileMgr::MakeDirRecursive(DCStr dirPath)
{
    if (dirPath == NULL || dirPath[0] == 0) return false;
    if (IsDir(dirPath)) return true;

    DStringA cur(dirPath);
    DInt32 len = cur.GetDataLength();
    while (len > 1 && (cur[len - 1] == '/' || cur[len - 1] == '\\'))
    {
        if (len == 3 && cur[1] == ':') break;  // Windows 盘符根 "C:\"
        cur = DStringA(cur.GetStr(), len - 1);
        len = cur.GetDataLength();
    }
    if (IsDir(cur.GetStr())) return true;

    // 跳过根前缀: "/" 或 "C:\" 或 UNC "\\server\share\"
    DInt32 start = 0;
    if (len >= 2 && (cur[0] == '\\' || cur[0] == '/') && (cur[1] == '\\' || cur[1] == '/'))
    {
        DInt32 slashes = 0;
        start = 2;
        while (start < len && slashes < 2)
        {
            if (cur[start] == '\\' || cur[start] == '/') slashes++;
            start++;
        }
    }
    else if (len >= 2 && cur[1] == ':')
    {
        start = (len >= 3 && (cur[2] == '\\' || cur[2] == '/')) ? 3 : 2;
    }
    else if (cur[0] == '/' || cur[0] == '\\')
    {
        start = 1;
    }

    for (DInt32 i = start; i <= len; ++i)
    {
        if (i == len || cur[i] == '/' || cur[i] == '\\')
        {
            if (i > start)
            {
                DStringA prefix(cur.GetStr(), i);
                if (!MakeDir(prefix.GetStr())) return false;
            }
        }
    }
    return IsDir(cur.GetStr());
}

// 平台判断走 Base 的 FileStatByPath —— 这里一个 #ifdef 都不该有 (平台缝在 Base)。
DBool DFileMgr::Exists(DCStr path)
{
    if (path == NULL || path[0] == 0) return false;
    DFileStat st;
    return DBaseAPI::FileStatByPath(path, &st);
}

DBool DFileMgr::IsDir(DCStr path)
{
    if (path == NULL || path[0] == 0) return false;
    DFileStat st;
    return DBaseAPI::FileStatByPath(path, &st) && st.isDir;
}

DBool DFileMgr::DelDir(DCStr dirPath)
{
    if (dirPath == NULL || dirPath[0] == 0) return false;
    return DBaseAPI::Rmdir(dirPath);  // 仅删空目录
}

DBool DFileMgr::MakeFile(DCStr filePath)
{
    if (filePath == NULL || filePath[0] == 0) return false;
    // CREAT | EXCL — 已存在则 fail (Win CREATE_NEW / POSIX O_CREAT|O_EXCL).
    // 跟旧版语义一致, DTestFileMgrCross 也依赖这点 (重复 Make 同名文件应 false).
    DInt32 fd = DBaseAPI::FileOpenRW(filePath, D_FILE_WRONLY | D_FILE_CREAT | D_FILE_EXCL);
    if (fd < 0) return false;
    DBaseAPI::FileCloseFd(fd);
    return true;
}

DBool DFileMgr::DelFile(DCStr filePath)
{
    if (filePath == NULL || filePath[0] == 0) return false;
    return DBaseAPI::DeleteFileByPath(filePath);
}

DBool DFileMgr::ReadFileBytes(DCStr path, DUInt32 maxBytes, DBuffer* out)
{
    if (path == NULL || path[0] == 0 || out == NULL) return false;
    *out = DBuffer();
    DFile f;
    if (!f.OpenFileRead(path)) return false;
    DInt64 sz = f.GetSize();
    if (sz < 0 || sz > (DInt64)maxBytes || sz > (DInt64)D_INT_MAX)
    {
        f.Close();
        return false;
    }
    if (sz == 0)
    {
        f.Close();
        return true;
    }
    DBuffer buf;
    if (!buf.Reserve((DUInt32)sz))
    {
        f.Close();
        return false;
    }
    DUInt32 total = 0;
    while (total < (DUInt32)sz)
    {
        DInt32 got = f.ReadTo(buf.GetBuf() + total, (DUInt32)sz - total);
        if (got <= 0)
        {
            f.Close();
            return false;
        }
        total += (DUInt32)got;
    }
    f.Close();
    *out = buf;
    return true;
}

static DStringA _MakeUniqueSuffix(DCStr prefix)
{
    DByte nonce[16];
    if (!DBaseAPI::SecureRandom(nonce, sizeof(nonce))) return DStringA();
    DStringA s(prefix ? prefix : ".tmp-");
    char hex[3];
    for (DInt32 i = 0; i < 16; ++i)
    {
        DStdLib::snprintf(hex, sizeof(hex), "%02x", (DInt32)nonce[i]);
        s += hex;
    }
    return s;
}

DBool DFileMgr::WriteFileAtomic(DCStr path, const DByte* data, DUInt32 size, DBool mappedSafe)
{
    if (path == NULL || path[0] == 0) return false;
    if (size > 0 && data == NULL) return false;

    DStringA target(path);
    DStringA temp;
    DFile f;
    DBool opened = false;
    for (DInt32 attempt = 0; attempt < 4; ++attempt)
    {
        DStringA sfx = _MakeUniqueSuffix(".tmp-");
        if (sfx.IsEmpty()) return false;
        temp = target + sfx;
        if (f.OpenFileWrite(temp.GetStr(), DFILE_CREATE_NEW))
        {
            opened = true;
            break;
        }
    }
    if (!opened) return false;

    DBool ok = true;
    const DUInt32 kChunk = 1024 * 1024;
    DUInt32 off = 0;
    while (ok && off < size)
    {
        DUInt32 n = size - off;
        if (n > kChunk) n = kChunk;
        DBuffer chunk((DVoid*)(data + off), n);
        if (chunk.GetSize() != n)
        {
            ok = false;
            break;
        }
        DInt32 wrote = 0;
        if (!f.Write(chunk, &wrote) || wrote != (DInt32)n)
        {
            ok = false;
            break;
        }
        off += n;
    }
    if (ok && !f.Flush()) ok = false;
    f.Close();
    if (!ok)
    {
        DelFile(temp.GetStr());
        return false;
    }

    // 快速路径: 直接原子重命名替换 (POSIX 恒成立; Windows 上未被内存映射时也一次成功)
    if (DBaseAPI::RenamePath(temp.GetStr(), target.GetStr())) return true;

    if (!mappedSafe || !Exists(target.GetStr()))
    {
        DelFile(temp.GetStr());
        return false;
    }

    // Windows ERROR_USER_MAPPED_FILE 兼容路径:
    // 目标文件正被其他进程以 FILE_SHARE_DELETE 只读映射时, 直接覆盖会失败,
    // 但把旧映射文件改名挪到 .old 槽位是允许的; 挪开后再把新文件原子就位, 失败时回滚。
    DStringA oldSlot;
    for (DInt32 slot = 0; slot <= 8; ++slot)
    {
        DStringA cand = target + ".old";
        if (slot > 0)
        {
            char numBuf[16];
            DStdLib::snprintf(numBuf, sizeof(numBuf), ".%d", (int)slot);
            cand += numBuf;
        }
        DelFile(cand.GetStr());  // 顺手清掉已解除映射的历史 .old
        if (oldSlot.IsEmpty() && !Exists(cand.GetStr())) oldSlot = cand;
    }
    if (oldSlot.IsEmpty())
    {
        DStringA sfx = _MakeUniqueSuffix(".old-");
        if (sfx.IsEmpty())
        {
            DelFile(temp.GetStr());
            return false;
        }
        oldSlot = target + sfx;
    }

    DBool movedOld = DBaseAPI::RenamePath(target.GetStr(), oldSlot.GetStr());
    if (!DBaseAPI::RenamePath(temp.GetStr(), target.GetStr()))
    {
        if (movedOld) DBaseAPI::RenamePath(oldSlot.GetStr(), target.GetStr());
        DelFile(temp.GetStr());
        return false;
    }
    if (movedOld) DelFile(oldSlot.GetStr());  // 若仍被映射, 忽略失败, 留待下次自动清理
    return true;
}

// isDirectory / isHidden / isSystem — 旧版 Win-only, 接 raw FILE_ATTRIBUTE_*.
// 现 schema (GetFileInfos 里) attr = 1 (dir) | 2 (hidden); isSystem 没暴露
// (Win-only 概念), 永返 false.
DBool DFileMgr::isDirectory(DUInt32 attr)
{
    return (attr & 1u) ? true : false;
}

DBool DFileMgr::isHidden(DUInt32 attr)
{
    return (attr & 2u) ? true : false;
}

DBool DFileMgr::isSystem(DUInt32 attr)
{
    (void)attr;
    return false;
}
