//
//  DFile.cpp
//
//  Created by BTCWit Contributors on 09/23/2018 for Dream.
//  Copyright 2018. All rights reserved.
//

#include "DFile.h"
#include "Base/DString.h"
#include "Base/DStdLib.h"
#include "Base/DStrFmt.h"
#include "Base/DMemAlloc.h"
#include "Base/DError.h"
#include "Base/DAPI_Native.h"
// POSIX mmap/munmap/msync 通过 DUNIX_API_* 走 DAPI 收敛 (Goal 1); MAP_FAILED /
// PROT_READ / PROT_WRITE / MAP_SHARED / MS_SYNC 等常量由 DConfig_*.h 透传.

#if defined(BUILD_FOR_WINDOWS)
// 把属性可选值都列在这里，要用的时候，就不需要看文档了
#define WIN_ACCESS 0 | GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL
#define WIN_SHARE 0 | FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
#define WIN_CREATE CREATE_NEW | CREATE_ALWAYS | OPEN_EXISTING | OPEN_ALWAYS | TRUNCATE_EXISTING
#define WIN_FLAGS                                                                                            \
    FILE_FLAG_NO_BUFFERING | FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_RANDOM_ACCESS | FILE_FLAG_WRITE_THROUGH | \
        FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_POSIX_SEMANTICS |                 \
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL | FILE_FLAG_OVERLAPPED
#define WIN_ATTRS                                                                                                     \
    FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_ENCRYPTED | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_NORMAL |               \
        FILE_ATTRIBUTE_NOT_CONTENT_INDEXED FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_SYSTEM | \
        FILE_ATTRIBUTE_TEMPORARY | FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_DEVICE | FILE_ATTRIBUTE_SPARSE_FILE |    \
        FILE_ATTRIBUTE_COMPRESSED
#define DCloseFile DWinAPI_CloseHandle
#else
// POSIX 文件常量 (O_*, S_I*, off_t, SEEK_*) 由 DConfig_Linux.h /
// DConfig_Mac.h / DConfig_iOS.h 透传 <sys/types.h> <sys/stat.h>
// <fcntl.h> <unistd.h>; 这里不再重复 include.
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
#define LINUX_FLAGS O_RDONLY | O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND
#define LINUX_MODES S_IRUSR | S_IWUSR | S_IXUSR | S_IRGRP | S_IW_GRP | S_IXGRP | S_IROTH | S_IWOTH | S_IXOTH
//permission bits = mode & ~umask
#define DCloseFile DUNIX_API_close
#endif


//////////////////////////////////////////////////////////////////////////////////////////////////////////
// DFile

DFile::DFile()
{
    m_hFile = D_INVALID_FILE;
}

DFile::DFile(DFileHandle fh)
{
    m_hFile = fh;
}

DFile::~DFile()
{
    if (m_hFile != D_INVALID_FILE)
    {
        DCloseFile(m_hFile);
    }
    m_hFile = D_INVALID_FILE;
}

DVoid DFile::Attach(DFileHandle fh)
{
    if (m_hFile == fh) return;
    Close();
    m_hFile = fh;
}

DFileHandle DFile::Detach()
{
    DFileHandle old = m_hFile;
    m_hFile = D_INVALID_FILE;
    return old;
}

DBool DFile::OpenFileRead(DCStr strPath)
{
    Close();
    if (strPath == NULL || strPath[0] == 0) return false;
#if defined(BUILD_FOR_WINDOWS)
    DString strPathW = DStringA(strPath).UTF8ToUnicode();
    // 加上 FILE_SHARE_DELETE: 与 POSIX open(O_RDONLY) 语义对齐, 避免只读打开期间阻塞
    // 另一进程对该文件执行原子重命名替换 (MoveFileExW / LPAtomicFile / DFileMgr::WriteFileAtomic)。
    m_hFile = DWinAPI_CreateFileW((LPCWSTR)strPathW.GetStr(), GENERIC_READ,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                                  FILE_FLAG_SEQUENTIAL_SCAN, NULL);
#else
    m_hFile = DUNIX_API_open(strPath, O_RDONLY | O_CLOEXEC);
#endif
    if (m_hFile == D_INVALID_FILE)
    {
        return false;
    }
    return true;
}

DBool DFile::OpenFileWrite(DCStr strPath, DOpenFileMode nFlag)
{
    Close();
    if (strPath == NULL || strPath[0] == 0) return false;
#if defined(BUILD_FOR_WINDOWS)
    DString strPathW = DStringA(strPath).UTF8ToUnicode();
    m_hFile = DWinAPI_CreateFileW((LPCWSTR)strPathW.GetStr(), GENERIC_WRITE, FILE_SHARE_READ, NULL, nFlag,
                                  FILE_FLAG_SEQUENTIAL_SCAN, NULL);
#else
    // POSIX 映射 — 旧码只接 OPEN_ALWAYS/OPEN_EXISTING, 漏 CREATE_*/TRUNCATE_*,
    // 单测里 DFILE_CREATE_ALWAYS 路径 fall-through 让 m_hFile 残留 INVALID,
    // 但下面有 if return false 兜底; 真正坑是: 不补全 → 文件根本不创建,
    // 后续 OpenFileRead/GetSize 全失败.
    DInt32 mode_perm = S_IWUSR | S_IRUSR | S_IWGRP | S_IRGRP | S_IROTH;
    if (nFlag == DFILE_OPEN_ALWAYS)
        m_hFile = DUNIX_API_open(strPath, O_WRONLY | O_CREAT | O_CLOEXEC, mode_perm);
    else if (nFlag == DFILE_OPEN_EXISTING)
        m_hFile = DUNIX_API_open(strPath, O_WRONLY | O_CLOEXEC);
    else if (nFlag == DFILE_CREATE_ALWAYS)
        m_hFile = DUNIX_API_open(strPath, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode_perm);
    else if (nFlag == DFILE_CREATE_NEW)
        m_hFile = DUNIX_API_open(strPath, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, mode_perm);
    else if (nFlag == DFILE_TRUNCATE_EXISTING)
        m_hFile = DUNIX_API_open(strPath, O_WRONLY | O_TRUNC | O_CLOEXEC);
#endif
    if (m_hFile == D_INVALID_FILE)
    {
        return false;
    }
    return true;
}

DBool DFile::OpenFileRW(DCStr strPath, DOpenFileMode nFlag)
{
    Close();
    if (strPath == NULL || strPath[0] == 0) return false;
#if defined(BUILD_FOR_WINDOWS)
    // 旧版只处理 OPEN_ALWAYS / OPEN_EXISTING — CREATE_ALWAYS/CREATE_NEW/
    // TRUNCATE_EXISTING 三个 mode 直接 fall through, m_hFile 未赋值 → 返
    // false. POSIX 分支 (下面) 已补全 5 个 mode. Win 也补.
    DStringA strPathA(strPath);
    // 转换结果必须存对象留住生命周期 — 临时 DString 在分号处析构, 只存
    // GetStr() 裸指针的话到下面 CreateFileW 时已是悬垂 (审计).
    DString strPathW = strPathA.UTF8ToUnicode();
    DWORD disp = 0;
    if (nFlag == DFILE_OPEN_ALWAYS)
        disp = OPEN_ALWAYS;
    else if (nFlag == DFILE_OPEN_EXISTING)
        disp = OPEN_EXISTING;
    else if (nFlag == DFILE_CREATE_ALWAYS)
        disp = CREATE_ALWAYS;
    else if (nFlag == DFILE_CREATE_NEW)
        disp = CREATE_NEW;
    else if (nFlag == DFILE_TRUNCATE_EXISTING)
        disp = TRUNCATE_EXISTING;
    else
        return false;
    m_hFile = DWinAPI_CreateFileW((LPCWSTR)strPathW.GetStr(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, disp,
                                  FILE_FLAG_SEQUENTIAL_SCAN, NULL);
#else
    // POSIX RW 映射 — 同 OpenFileWrite, 补全 5 个 mode.
    DInt32 mode_perm = S_IWUSR | S_IRUSR | S_IWGRP | S_IRGRP | S_IROTH;
    if (nFlag == DFILE_OPEN_ALWAYS)
        m_hFile = DUNIX_API_open(strPath, O_RDWR | O_CREAT | O_CLOEXEC, mode_perm);
    else if (nFlag == DFILE_OPEN_EXISTING)
        m_hFile = DUNIX_API_open(strPath, O_RDWR | O_CLOEXEC);
    else if (nFlag == DFILE_CREATE_ALWAYS)
        m_hFile = DUNIX_API_open(strPath, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, mode_perm);
    else if (nFlag == DFILE_CREATE_NEW)
        m_hFile = DUNIX_API_open(strPath, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, mode_perm);
    else if (nFlag == DFILE_TRUNCATE_EXISTING)
        m_hFile = DUNIX_API_open(strPath, O_RDWR | O_TRUNC | O_CLOEXEC);
#endif
    if (m_hFile == D_INVALID_FILE)
    {
        return false;
    }
    return true;
}

DBuffer DFile::Read(DInt32 size, DInt32* result)
{
    if (m_hFile == D_INVALID_FILE)
    {
        if (result) *result = -1;
        return DBuffer();
    }
    if (size <= 0)
    {
        if (result) *result = 0;
        return DBuffer();
    }
    DBuffer buf;
    if (!buf.Reserve(size))
    {
        if (result) *result = -1;
        return DBuffer();
    }
    DInt32 totalRead = 0;
    DByte* dst = (DByte*)buf.GetBuf();
    while (totalRead < size)
    {
        DInt32 got = ReadTo(dst + totalRead, (DUInt32)(size - totalRead));
        if (got > 0)
        {
            totalRead += got;
        }
        else if (got == 0)
        {
            break;  // EOF
        }
        else
        {
            if (totalRead == 0)
            {
                if (result) *result = -1;
                return DBuffer();
            }
            break;
        }
    }
    if (result != NULL) *result = totalRead;
    if (totalRead == 0)
    {
        return DBuffer();
    }
    if (totalRead < size)
    {
        buf.Truncate((DUInt32)totalRead);
    }
    return buf;
}

DInt32 DFile::ReadTo(DByte* buf, DUInt32 bufsize)
{
    // 契约 (DFile.h): 返实际字节数, 0 = EOF, **负值 = 错误**。
    DUInt32 readsize = 0;
    if (m_hFile == D_INVALID_FILE)
    {
        return -1;
    }
    if (bufsize == 0) return 0;
    if (buf == NULL) return -1;
    if (bufsize > (DUInt32)D_INT_MAX) bufsize = (DUInt32)D_INT_MAX;

#if defined(BUILD_FOR_WINDOWS)
    BOOL bOK = DWinAPI_ReadFile(m_hFile, buf, bufsize, (LPDWORD)&readsize, (LPOVERLAPPED)NULL);
    if (!bOK) return -1;
#else
    ssize_t sRead;
    do
    {
        sRead = DUNIX_API_read(m_hFile, buf, bufsize);
    } while (sRead < 0 && *DUNIX_API_errno_ptr() == EINTR);
    if (sRead < 0) return -1;
    readsize = (DUInt32)sRead;
#endif
    return (DInt32)readsize;
}

DInt32 DFile::PRead(DVoid* buf, DUInt32 size, DUInt64 offset)
{
    if (m_hFile == D_INVALID_FILE) return -1;
    if (size == 0) return 0;
    if (buf == NULL) return -1;
    if (size > (DUInt32)D_INT_MAX) size = (DUInt32)D_INT_MAX;
    if (offset > (DUInt64)0x7FFFFFFFFFFFFFFFULL) return -1;
    DInt32 n = DBaseAPI::FilePRead((DInt32)(DSizeT)m_hFile, (DByte*)buf, (DInt32)size, (DInt64)offset);
    return (n < 0) ? -1 : n;
}

DInt32 DFile::PWrite(const DVoid* buf, DUInt32 size, DUInt64 offset)
{
    if (m_hFile == D_INVALID_FILE) return -1;
    if (size == 0) return 0;
    if (buf == NULL) return -1;
    if (size > (DUInt32)D_INT_MAX) size = (DUInt32)D_INT_MAX;
    if (offset > (DUInt64)0x7FFFFFFFFFFFFFFFULL) return -1;
    DInt32 n = DBaseAPI::FilePWrite((DInt32)(DSizeT)m_hFile, (const DByte*)buf, (DInt32)size, (DInt64)offset);
    return (n < 0) ? -1 : n;
}

DBool DFile::Write(DBuffer buf, DInt32* result)
{
    if (m_hFile == D_INVALID_FILE)
    {
        if (result) *result = -1;
        return false;
    }
#if defined(BUILD_FOR_WINDOWS)
    if (buf.GetSize() == 0)
    {
        DWORD written = 0;
        BOOL ok = DWinAPI_WriteFile(m_hFile, buf.GetBuf(), 0, &written, NULL);
        if (result) *result = ok ? 0 : -1;
        return ok != FALSE;
    }
    DUInt32 totalWritten = 0;
    const DByte* pData = (const DByte*)buf.GetBuf();
    DUInt32 toWrite = buf.GetSize();
    BOOL lastOk = TRUE;
    while (totalWritten < toWrite)
    {
        DUInt32 rem = toWrite - totalWritten;
        DWORD chunk = (rem > 0x7FFFFFFFu) ? (DWORD)0x7FFFFFFFu : (DWORD)rem;
        DWORD written = 0;
        lastOk = DWinAPI_WriteFile(m_hFile, pData + totalWritten, chunk, &written, NULL);
        if (!lastOk || written == 0)
        {
            break;
        }
        totalWritten += (DUInt32)written;
    }
    if (totalWritten == 0 && !lastOk)
    {
        if (result) *result = -1;
        return false;
    }
    if (result) *result = (totalWritten > (DUInt32)D_INT_MAX) ? D_INT_MAX : (DInt32)totalWritten;
    return totalWritten == toWrite;
#else
    if (buf.GetSize() == 0)
    {
        ssize_t n = DUNIX_API_write(m_hFile, buf.GetBuf(), 0);
        if (result) *result = (n < 0) ? -1 : 0;
        return n >= 0;
    }
    DUInt32 totalWritten = 0;
    const DByte* pData = (const DByte*)buf.GetBuf();
    DUInt32 toWrite = buf.GetSize();
    ssize_t n = 0;
    while (totalWritten < toWrite)
    {
        DUInt32 rem = toWrite - totalWritten;
        size_t chunk = (rem > 0x7FFFFFFFu) ? (size_t)0x7FFFFFFFu : (size_t)rem;
        n = DUNIX_API_write(m_hFile, pData + totalWritten, chunk);
        if (n > 0)
        {
            totalWritten += (DUInt32)n;
        }
        else if (n < 0)
        {
            if (*DUNIX_API_errno_ptr() == EINTR)
            {
                continue;
            }
            break;
        }
        else
        {
            break;
        }
    }
    if (totalWritten == 0 && n < 0)
    {
        if (result) *result = -1;
        return false;
    }
    if (result) *result = (totalWritten > (DUInt32)D_INT_MAX) ? D_INT_MAX : (DInt32)totalWritten;
    return totalWritten == toWrite;
#endif
}

DInt32 DFile::Write(DCStr format, ...)
{
    if (m_hFile == D_INVALID_FILE || format == NULL) return -1;
    // 单次解析 (优化): 节点链表只构建一次. 旧版 fmtlen + vsnprintf 跑两遍
    // 引擎, 且 vsnprintf(bufSize=result) 落入 C99 截断路径 — 末字符被换成
    // NUL 写进文件 (隐性 bug, 顺带修复: 现在写恰好 result 字节完整内容).
    DVAList va;
    D_VA_Start(va, format);
    DPrintNode* pList = DStrFmt::FmtStr2ListVA(format, va);
    D_VA_End(va);
    if (pList == NULL) return -1;
    DInt32 result = pList->nStrLen;
    if (result > 0)
    {
        DBuffer buf((DUInt32)result, false);
        if (buf.GetSize() == (DUInt32)result && DStrFmt::PList2Buffer(pList, buf.GetBuf(), (DUInt32)result))
        {
            if (!Write(buf)) result = -1;
        }
        else
            result = -1;
    }
    DStrFmt::FreeNodeList(pList);
    return result;
}


DBool DFile::SeekToEnd()
{
    return SetPos(0, DFILE_END);
}

DInt64 DFile::GetSize()
{
    if (m_hFile == D_INVALID_FILE) return 0;
#if defined(BUILD_FOR_WINDOWS)
    LARGE_INTEGER lpSize;
    lpSize.QuadPart = 0;
    if (DWinAPI_GetFileSizeEx(m_hFile, &lpSize))
    {
        return lpSize.QuadPart;
    }
    return 0;
#else
    // fstat 一次拿 size 且不动文件指针 (优化): 旧版 3 次 lseek (存当前位置/
    // 甩到尾/恢复) — DLog 轮转判断、ReadLine 等每次都付 3 个 syscall.
    return DBaseAPI::FileSizeFd((DInt32)m_hFile);
#endif
}

DInt64 DFile::GetPos()
{
    if (m_hFile == D_INVALID_FILE) return 0;
#if defined(BUILD_FOR_WINDOWS)
    LARGE_INTEGER pos;
    pos.QuadPart = 0;
    LARGE_INTEGER newpos;
    DBool bOK = DWinAPI_SetFilePointerEx(m_hFile, pos, &newpos, FILE_CURRENT) ? true : false;
    if (bOK)
    {
        return newpos.QuadPart;
    }
    else
    {
        return 0;
    }
#else
    off_t oldpos = DUNIX_API_lseek(m_hFile, 0, SEEK_CUR);
    return (oldpos == (off_t)-1) ? 0 : (DInt64)oldpos;
#endif
}

DBool DFile::SetPos(DUInt64 pos, DFileMoveMethod dwMoveMethod)
{
    if (m_hFile == D_INVALID_FILE) return false;
    if (dwMoveMethod == DFILE_BEGIN && pos > (DUInt64)0x7FFFFFFFFFFFFFFFLL)
    {
        return false;
    }
#if defined(BUILD_FOR_WINDOWS)
    DWORD dwMethod = 0;
    switch (dwMoveMethod)
    {
        case DFILE_BEGIN:
            dwMethod = FILE_BEGIN;
            break;
        case DFILE_CURRENT:
            dwMethod = FILE_CURRENT;
            break;
        case DFILE_END:
            dwMethod = FILE_END;
            break;
        default:
            return false;
    }
    LARGE_INTEGER distance;
    distance.QuadPart = (LONGLONG)pos;
    LARGE_INTEGER newpos;
    // Each handle has a pointer
    return DWinAPI_SetFilePointerEx(m_hFile, distance, &newpos, dwMethod) ? true : false;
#else
    int whence;
    switch (dwMoveMethod)
    {
        case DFILE_BEGIN:
            whence = SEEK_SET;
            break;
        case DFILE_CURRENT:
            whence = SEEK_CUR;
            break;
        case DFILE_END:
            whence = SEEK_END;
            break;
        default:
            return false;
    }
    off_t r = DUNIX_API_lseek(m_hFile, (off_t)pos, whence);
    return (r != (off_t)-1);
#endif
}

DBool DFile::SetEndOfFile()
{
    if (m_hFile == D_INVALID_FILE) return false;
#if defined(BUILD_FOR_WINDOWS)
    return DWinAPI_SetEndOfFile(m_hFile) ? true : false;
#else
    off_t cur = DUNIX_API_lseek(m_hFile, 0, SEEK_CUR);
    if (cur == (off_t)-1) return false;
    return (DUNIX_API_ftruncate(m_hFile, cur) == 0);
#endif
}

DBool DFile::Flush()
{
    if (m_hFile == D_INVALID_FILE) return false;
#if defined(BUILD_FOR_WINDOWS)
    return DWinAPI_FlushFileBuffers(m_hFile) ? true : false;
#else
    return (DUNIX_API_fsync(m_hFile) == 0);
#endif
}

DBuffer DFile::IOControl(DInt32 controlCode, DUInt32 sizeofOut, DBuffer& inbuf)
{
#if defined(BUILD_FOR_WINDOWS)
    DBuffer buf;
    if (sizeofOut > (DUInt32)(D_INT_MAX - 1))
    {
        DError::SetLastAPIError(ERROR_INVALID_PARAMETER);
        return buf;
    }
    if (m_hFile == D_INVALID_FILE)
    {
        DError::SetLastAPIError(ERROR_INVALID_HANDLE);
        return DBuffer();
    }
    if (!buf.Reserve((DInt32)sizeofOut))
    {
        DError::SetLastAPIError(ERROR_NOT_ENOUGH_MEMORY);
        return DBuffer();
    }
    DWORD readsize = 0;
    if (!DWinAPI_DeviceIoControl(m_hFile, (DWORD)controlCode, inbuf.GetSize() ? inbuf.GetBuf() : NULL, inbuf.GetSize(),
                                 sizeofOut ? buf.GetBuf() : NULL, sizeofOut, &readsize, NULL))
    {
        DUInt32 error = DError::GetLastAPIError();
        buf.Release();
        DError::SetLastAPIError(error);
        return DBuffer();
    }
    if (readsize > sizeofOut)
    {
        buf.Release();
        DError::SetLastAPIError(ERROR_INVALID_DATA);
        return DBuffer();
    }
    buf.Truncate(readsize);
    DError::SetLastAPIError(0);
    return buf;
#else
    // Win32 control codes are not portable POSIX ioctl requests.
    (void)controlCode;
    (void)sizeofOut;
    (void)inbuf;
    DError::SetLastAPIError(ENOTSUP);
    return DBuffer();
#endif
}

void DFile::Close()
{
    if (m_hFile != D_INVALID_FILE)
    {
        DCloseFile(m_hFile);
    }
    m_hFile = D_INVALID_FILE;
}


DBuffer DFile::FilePath2Buffer(DCStr strPath)
{
    DFile file;
    if (!file.OpenFileRead(strPath)) return DBuffer();
    DInt64 size = file.GetSize();
    if (size <= 0 || size > D_INT_MAX)
    {
        // 单缓冲一次读 >2GB 文件不被支持，避免静默截断
        return DBuffer();
    }
    DInt32 nRead = 0;
    DBuffer readBuf = file.Read((DInt32)size, &nRead);
    if (nRead != (DInt32)size) return DBuffer();
    return readBuf;
}


DBool DFile::Rename(DCStr fromPath, DCStr toPath)
{
    if (fromPath == NULL || toPath == NULL) return false;
#if defined(BUILD_FOR_WINDOWS)
    // MoveFileExW + REPLACE_EXISTING: 同卷 atomic, 跨卷复制+删. 目标已存在时覆盖 ——
    // 与 POSIX rename(2) 语义对齐 (旧版 MoveFileW 目标存在就失败, LXStore / LMPlaylist /
    // LMLibrary 被迫用"先删再改名"的两步 workaround, 两步间崩溃就丢文件; 台账 2.13)。
    // PR-Q: 之前 DLog 直接 ::MoveFileA 是 abstraction leak; 这里集中走
    // DAPI, 维持 cross-platform 抽象.
    //
    // 曾走 A 版, 注释写着"配合 DLog/DFileMgr 用 DCStr (UTF-8/ANSI) 输入" ——
    // 那个 "UTF-8/ANSI" 二选一本身就是 bug: Dream 全程约定路径是 UTF-8, A 版按
    // 系统 ANSI 代码页解释 (简中 = GBK), 中文文件名 rename 必失败且静默返 false
    // (日志轮转、批量重命名都踩这条)。统一 W 化。
    DString strFromW = DStringA(fromPath).UTF8ToUnicode();
    DString strToW = DStringA(toPath).UTF8ToUnicode();
    return DWinAPI_MoveFileExW((LPCWSTR)strFromW.GetStr(), (LPCWSTR)strToW.GetStr(), MOVEFILE_REPLACE_EXISTING) ? true
                                                                                                                : false;
#else
    // POSIX rename via DAPI 抽象 (DUNIX_API_rename = ::rename / DUnixAPI::rename).
    // 跨 fs 时 errno=EXDEV → 当前仅返 false. 跨 fs 移动是少见用例, 调用方
    // 需要时走 copy + unlink.
    return DUNIX_API_rename(fromPath, toPath) == 0;
#endif
}

DBool DFile::WriteAtomic(DCStr path, const DVoid* data, DSizeT size, DBool privatePerm)
{
    if (path == NULL || path[0] == 0) return false;
    if (size > 0 && data == NULL) return false;
    return DBaseAPI::FileWriteAtomic(path, data, size, privatePerm);
}


//////////////////////////////////////////////////////////////////////////////////////////////////////////
// DInputStream

DInputStream::DInputStream(DFile& file)
{
    m_hFile = file.m_hFile;
    DMemZero((DByte*)buf, DSTREAM_SIZE);
    buf_cnt = 0;
    buf_ptr = buf;
}

DInt32 DInputStream::ReadTo(DChar* usrbuf, DInt32 bufsize)
{
    if (usrbuf == nullptr || bufsize <= 0) return (bufsize == 0 && usrbuf != nullptr) ? 0 : -1;
    DFile rFile(m_hFile);
    while (buf_cnt <= 0)
    {
        buf_cnt = rFile.ReadTo((DByte*)buf, DSTREAM_SIZE);
        if (buf_cnt < 0)
        {
            rFile.Detach();
            return -1;
        }
        else if (buf_cnt == 0)
        {
            rFile.Detach();
            return 0;
        }
        else
        {
            buf_ptr = buf;
        }
    }

    //Copy min(bufSize, buf_cnt) bytes from internal buf to user buf
    DInt32 cnt = bufsize;
    if (buf_cnt < bufsize) cnt = buf_cnt;

    DStdLib::memcpy(usrbuf, buf_ptr, cnt);
    buf_ptr += cnt;
    buf_cnt -= cnt;

    rFile.Detach();
    return cnt;
}

DInt32 DInputStream::ReadLine(DStringA& line, DInt32 maxLineLen)
{
    line.Empty();
    if (maxLineLen < 0) return -1;

    DInt32 total = 0;
    DFile rFile(m_hFile);
    for (;;)
    {
        if (buf_cnt <= 0)
        {
            buf_cnt = rFile.ReadTo((DByte*)buf, DSTREAM_SIZE);
            if (buf_cnt < 0)
            {
                rFile.Detach();
                return -1;
            }
            if (buf_cnt == 0)
            {
                rFile.Detach();
                return total;  // 0 = EOF 无数据; >0 = 末行无尾换行
            }
            buf_ptr = buf;
        }

        const DChar* nl = (const DChar*)DStdLib::memchr(buf_ptr, '\n', (DSizeT)buf_cnt);
        DInt32 avail = (nl != nullptr) ? (DInt32)(nl - buf_ptr + 1) : buf_cnt;
        DBool hitCap = false;
        if (maxLineLen > 0)
        {
            DInt32 remCap = maxLineLen - total;
            if (avail >= remCap)
            {
                avail = remCap;
                hitCap = true;
            }
        }

        if (avail > 0)
        {
            DInt32 prevLen = line.GetDataLength();
            if (avail > D_INT_MAX - prevLen)
            {
                rFile.Detach();
                return -1;
            }
            line.Append(buf_ptr, avail);
            if (line.GetDataLength() != prevLen + avail)
            {
                rFile.Detach();
                return -1;
            }
            buf_ptr += avail;
            buf_cnt -= avail;
            total += avail;
        }

        if (nl != nullptr || hitCap)
        {
            rFile.Detach();
            return total;
        }
    }
}


////////////////////////////////////////////////////////////////////////////////
// DFileMap

// 契约 2: **不接管**调用方 handle/fd 的所有权。
DFileMap::DFileMap(DFileHandle hFile, DFileMapMode mode)
{
    m_pAddress = nullptr;
    m_mapSize = 0;
    m_readOnly = (mode == DFILEMAP_READONLY);
    const DUInt64 kMaxSizeT = (DUInt64)(~(DSizeT)0);
#if defined(BUILD_FOR_WINDOWS)
    // m_hFileMap 存的是我们自己建的 mapping 对象 => 归我们释放。
    m_ownHandle = true;
    m_hFileMap = nullptr;
    if (hFile == D_INVALID_FILE) return;
    LARGE_INTEGER li;
    li.QuadPart = 0;
    DUInt64 cur = DWinAPI_GetFileSizeEx(hFile, &li) ? (DUInt64)li.QuadPart : 0;
    if (cur == 0 || cur > kMaxSizeT) return;  // 空文件或 32 位下 >4GB 拒绝映射防截断
    DWORD protect = m_readOnly ? PAGE_READONLY : PAGE_READWRITE;
    m_hFileMap = DWinAPI_CreateFileMappingW(hFile, NULL, protect, (DWORD)(cur >> 32), (DWORD)(cur & 0xFFFFFFFFu), NULL);
    if (m_hFileMap != nullptr) m_mapSize = (DSizeT)cur;
#else
    // m_hFileMap 存的就是调用方的 fd => **不**归我们关。
    m_ownHandle = false;
    m_hFileMap = hFile;
    if (m_hFileMap != D_INVALID_FILE)
    {
        DInt64 len = DBaseAPI::FileSizeFd((DInt32)m_hFileMap);
        if (len > 0 && (DUInt64)len <= kMaxSizeT) m_mapSize = (DSizeT)len;
    }
#endif
}

// 契约 1: 打开已有或新建, **绝不截断**; 尺寸**只增不减**。
DFileMap::DFileMap(DCStr strFilePath, DUInt32 nInitSize, DFileMapMode mode)
{
    m_pAddress = nullptr;
    m_mapSize = 0;
    m_ownHandle = true;
    m_readOnly = (mode == DFILEMAP_READONLY);
    const DUInt64 kMaxSizeT = (DUInt64)(~(DSizeT)0);
#if defined(BUILD_FOR_WINDOWS)
    m_hFileMap = nullptr;
    if (strFilePath == NULL || strFilePath[0] == 0) return;
    DString strPathW = DStringA(strFilePath).UTF8ToUnicode();
    if (m_readOnly)
    {
        HANDLE hRO = DWinAPI_CreateFileW((LPCWSTR)strPathW.GetStr(), GENERIC_READ,
                                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                                         FILE_ATTRIBUTE_NORMAL, NULL);
        if (hRO == INVALID_HANDLE_VALUE) return;
        LARGE_INTEGER liRO;
        liRO.QuadPart = 0;
        DUInt64 size = DWinAPI_GetFileSizeEx(hRO, &liRO) ? (DUInt64)liRO.QuadPart : 0;
        if (size > 0 && size <= kMaxSizeT)
        {
            m_hFileMap = DWinAPI_CreateFileMappingW(hRO, NULL, PAGE_READONLY, 0, 0, NULL);
            if (m_hFileMap != nullptr) m_mapSize = (DSizeT)size;
        }
        DWinAPI_CloseHandle(hRO);
        return;
    }
    HANDLE hFile =
        DWinAPI_CreateFileW((LPCWSTR)strPathW.GetStr(), GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return;

    LARGE_INTEGER li;
    li.QuadPart = 0;
    DUInt64 cur = DWinAPI_GetFileSizeEx(hFile, &li) ? (DUInt64)li.QuadPart : 0;
    DUInt64 want = ((DUInt64)nInitSize > cur) ? (DUInt64)nInitSize : cur;  // 只增不减
    if (want == 0 || want > kMaxSizeT)
    {
        DWinAPI_CloseHandle(hFile);
        return;
    }
    m_hFileMap =
        DWinAPI_CreateFileMappingW(hFile, NULL, PAGE_READWRITE, (DWORD)(want >> 32), (DWORD)(want & 0xFFFFFFFFu), NULL);
    if (m_hFileMap != nullptr) m_mapSize = (DSizeT)want;
    DWinAPI_CloseHandle(hFile);
#else
    m_hFileMap = D_INVALID_FILE;
    if (strFilePath == NULL || strFilePath[0] == 0) return;
    if (m_readOnly)
    {
        m_hFileMap = DUNIX_API_open(strFilePath, O_RDONLY | O_CLOEXEC);
        if (m_hFileMap == D_INVALID_FILE) return;
        off_t roLen = DUNIX_API_lseek(m_hFileMap, 0, SEEK_END);
        DUNIX_API_lseek(m_hFileMap, 0, SEEK_SET);
        if (roLen > 0 && (DUInt64)roLen <= kMaxSizeT)
        {
            m_mapSize = (DSizeT)roLen;
        }
        else if (roLen > 0)
        {
            DUNIX_API_close(m_hFileMap);
            m_hFileMap = D_INVALID_FILE;
        }
        return;
    }
    m_hFileMap = DUNIX_API_open(strFilePath, O_RDWR | O_CREAT | O_CLOEXEC, S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
    if (m_hFileMap == D_INVALID_FILE) return;

    off_t len = DUNIX_API_lseek(m_hFileMap, 0, SEEK_END);
    DUNIX_API_lseek(m_hFileMap, 0, SEEK_SET);
    DUInt64 cur = (len > 0) ? (DUInt64)len : 0;
    DUInt64 want = ((DUInt64)nInitSize > cur) ? (DUInt64)nInitSize : cur;  // 只增不减
    if (want > kMaxSizeT)
    {
        DUNIX_API_close(m_hFileMap);
        m_hFileMap = D_INVALID_FILE;
        return;
    }
    if (want > cur)
    {
        if (DUNIX_API_ftruncate(m_hFileMap, (off_t)want) != 0) want = cur;
    }
    m_mapSize = (DSizeT)want;
#endif
}

// 契约 5: 先 UnMap 再释放自己拥有的资源; 不碰调用方的 handle。
// 此前 Win 分支**不 UnMap** (每个 DFileMap 泄漏一块映射视图), 且无条件 CloseHandle。
DFileMap::~DFileMap()
{
    UnMap();
#if defined(BUILD_FOR_WINDOWS)
    if (m_ownHandle && m_hFileMap != nullptr) DWinAPI_CloseHandle(m_hFileMap);
#else
    if (m_ownHandle && m_hFileMap != D_INVALID_FILE) DUNIX_API_close(m_hFileMap);
#endif
}

// 契约 3: 映射 [0, m_mapSize); 无效对象 / 空文件返 NULL; 重复调用返同一地址。
DVoid* DFileMap::Map()
{
    if (m_pAddress != nullptr) return m_pAddress;  // 已映射, 幂等
    if (m_mapSize == 0) return nullptr;
#if defined(BUILD_FOR_WINDOWS)
    if (m_hFileMap == nullptr) return nullptr;
    // 长度传 0 = 映射整个 mapping 对象, 而它已在 ctor 里按 m_mapSize 建好。
    // 只读 mapping (PAGE_READONLY) 上要 FILE_MAP_ALL_ACCESS 会失败, 只能要 FILE_MAP_READ。
    m_pAddress = DWinAPI_MapViewOfFile(m_hFileMap, m_readOnly ? FILE_MAP_READ : FILE_MAP_ALL_ACCESS, 0, 0, 0);
#else
    if (m_hFileMap == D_INVALID_FILE) return nullptr;
    // 只读打开的 fd (O_RDONLY) 上要 PROT_WRITE + MAP_SHARED 会 EACCES。
    void* p = DUNIX_API_mmap(nullptr, m_mapSize, m_readOnly ? PROT_READ : (PROT_READ | PROT_WRITE), MAP_SHARED,
                             m_hFileMap, 0);
    m_pAddress = (p == MAP_FAILED) ? nullptr : p;
#endif
    return m_pAddress;
}

// 契约 4: 幂等 + 解除后置空。此前 Win 分支既不判空 (二次调用把悬垂指针交给
// UnmapViewOfFile) 也不置空 —— POSIX 侧一直是对的。
DVoid DFileMap::UnMap()
{
    if (m_pAddress == nullptr) return;
#if defined(BUILD_FOR_WINDOWS)
    DWinAPI_UnmapViewOfFile(m_pAddress);
#else
    if (m_mapSize > 0) DUNIX_API_munmap(m_pAddress, m_mapSize);
#endif
    m_pAddress = nullptr;
}

DVoid DFileMap::Flush(DVoid* pAddr, DSizeT size)
{
#if defined(BUILD_FOR_WINDOWS)
    DWinAPI_FlushViewOfFile(pAddr, size);
#else
    if (pAddr != nullptr && size > 0) DUNIX_API_msync(pAddr, size, MS_SYNC);
#endif
}
