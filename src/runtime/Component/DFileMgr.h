//
//  DFileMgr.h
//
//  Created by BTCWit Contributors on 10/09/2019 for Dream.
//  Copyright 2019. All rights reserved.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Data/Array/DArray.h"

enum
{
    DUINT32_FILE_ATTR = 0,
    DSTRINGA_FILE_NAME = 1,
    DUINT64_FILE_SIZE = 2,
    DUINT64_FILE_CTIME = 3,
    DUINT64_FILE_ATIME = 4,
    DUINT64_FILE_WTIME = 5,
};

enum class DFileType
{
    kOnlyFile,
    kOnlyFolder,
    kAll
};


class DAPI DFileMgr
{
public:
    // ============================================================================
    // 所有权约定 (重要):
    //   GetFileNames / GetFilePaths / GetFileInfos 返回 *new* DArray* —
    //   caller 必须 Release(). 失败返非 NULL 但空 array (count == 0), 也
    //   要 Release. NULL / 空串 dirPath 同等处理 (即刻返空 array, 不遍历).
    //   不 Release = 内存泄漏.
    //
    //   惯用法:
    //     DArray* arr = DFileMgr::GetFileNames("/tmp", DFileType::kAll, false);
    //     for (DUInt32 i = 0; i < arr->GetSize(); i++) {
    //         DStringA name = arr->GetStringA(i);
    //         // 处理 name
    //     }
    //     arr->Release();
    // ============================================================================

    // 查找某个目录下的文件或者目录
    // 返回所有匹配文件的名字
    static DArray* GetFileNames(DCStr dirPath, DFileType type = DFileType::kAll, DBool incSub = false);

    // 递归查找某个目录下, 某种后缀类型的文件, 默认为*.*, 也可以是"cpp"
    // 返回所有匹配文件的全路径
    static DArray* GetFilePaths(DCStr dirPath, DCStr postfix = NULL, DBool incSub = false);

    //获取一个目录路径下, 所有文件的信息
    //Array内容包括 全部enum的内容
    static DArray* GetFileInfos(DCStr dirPath, DBool incSub = false);

public:
    // 这个路径存不存在 / 是不是目录。
    // 判断"是文件还是目录"以前只能自己 stat 或者拿 GetFileInfos 的 attr 绕 ——
    // 拖放、命令行参数这类"用户给了个路径"的场景每次都要写一遍。
    static DBool Exists(DCStr path);
    static DBool IsDir(DCStr path);

    static DBool MakeDir(DCStr dirPath);
    // 递归创建多级目录 (含已存在目录视为成功); 支持 '/' 与 '\\' 分隔符。
    static DBool MakeDirRecursive(DCStr dirPath);
    static DBool DelDir(DCStr dirPath);
    static DBool MakeFile(DCStr filePath);
    static DBool DelFile(DCStr filePath);

    // 读整份二进制文件进 out (限长 maxBytes, 防异常大文件撑爆内存)。
    // 空文件 (0 字节) 返 true 且 *out 为空; 文件不存在 / 超限 / 读失败返 false。
    static DBool ReadFileBytes(DCStr path, DUInt32 maxBytes, DBuffer* out);

    // 原子写文件: 同目录创建随机唯一临时文件 -> 写盘 -> Flush -> Rename 覆盖目标。
    // 允许 size == 0 (原子截断/创建空文件)。
    // mappedSafe=true 时兼容 Windows ERROR_USER_MAPPED_FILE (目标文件被其他进程以
    // FILE_SHARE_DELETE 只读内存映射时, 先将旧映射文件改名挪到 .old 槽位再将新文件就位)。
    static DBool WriteFileAtomic(DCStr path, const DByte* data, DUInt32 size, DBool mappedSafe = false);

public:
    // attr 是 GetFileInfos 返回的 DUINT32_FILE_ATTR (bit 0=dir, bit 1=hidden).
    // isSystem 在跨平台 schema 不再支持 (Win-only 概念), 永返 false.
    static DBool isDirectory(DUInt32 attr);
    static DBool isHidden(DUInt32 attr);
    static DBool isSystem(DUInt32 attr);
};
