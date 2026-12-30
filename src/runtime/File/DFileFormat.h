//
//  DFileFormat.h
//
//  Created by BTCWit Contributors for Dream.
//
//  抽象文件格式基类 — 所有 D*File 继承.
//
//  统一提供:
//    - Load (从文件 / 从内存)
//    - Save (写回文件 / 写到内存)
//    - IsValid (快速合法性检查)
//    - 错误状态 (GetErrorMessage / GetErrorCode)
//
//  字段级 mutation API 由子类自定义:
//    - DBmpFile::GetWidth() / SetWidth() / GetBitsPerPixel() / ...
//    - DZipFile::GetEntryCount() / GetEntry(i) / AddEntry() / ...
//
//  典型用法:
//    DBmpFile bmp;
//    if (!bmp.Load("test.bmp")) {
//        DPrintf("load failed: %s\n", bmp.GetErrorMessage().GetStr());
//        return -1;
//    }
//    DPrintf("%ux%u @%d\n", bmp.GetWidth(), bmp.GetHeight(), bmp.GetBitsPerPixel());
//    bmp.SetWidth(bmp.GetWidth() / 2);          // 字段级 mutation
//    bmp.Save("out.bmp");
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"
#include "Base/DString.h"

class DData;


// 文件格式错误码 — 子类共用.
enum class DFileFormatError
{
    None             = 0,
    NotLoaded        = 1,
    FileNotFound     = 2,
    FileTooSmall     = 3,
    BadMagic         = 4,
    BadHeader        = 5,
    UnsupportedFormat = 6,
    WriteFailed      = 7,
    InvalidArgument  = 8,
};


class DAPI DFileFormat
{
public:
    DFileFormat();
    virtual ~DFileFormat();

    // 从文件路径加载. 默认实现: 读全文件 buf → LoadFromBuffer.
    virtual DBool Load(DCStr filePath);

    // 从内存 buffer 加载 (DBuffer 重载).
    virtual DBool Load(const DBuffer& buf);
    virtual DBool LoadFromBuffer(const DBuffer& buf);

    // 从内存 buffer 加载 — 必须实现.
    virtual DBool LoadFromBuffer(const DByte* buf, DInt32 len) = 0;

    // 保存到文件路径. 默认实现: SaveToBuffer → 写文件.
    virtual DBool Save(DCStr filePath) const;

    // 序列化到内存 buffer — 必须实现.
    virtual DBuffer SaveToBuffer() const = 0;

    // 快速 magic + header 合法性检查 (不构造完整内部结构) — 必须实现.
    // 用于自动 detect 文件类型, 不需要先 Load.
    virtual DBool IsValid(const DByte* buf, DInt32 len) const = 0;
    virtual DBool IsValid(const DBuffer& buf) const;

    // 格式名 (BMP/PNG/ZIP/...) 与 MIME — 必须实现.
    virtual DCStr GetFormatName() const = 0;
    virtual DCStr GetMimeType()   const = 0;

    // ToData — 把所有字段映射成 DData (DUInt32 key → typed value) 对象.
    // 调用方拿到后 GetUInt32(KEY) / GetBuffer(KEY) 访问每个字段, 不用知道
    // 具体 file format class. 字段 key 由子类自定义 enum (例 DBmpFileData).
    //
    // 调用方负责 delete 返回的 DData*.
    // 必须实现.
    virtual DData* ToData() const = 0;

    // 状态.
    DBool            IsLoaded()         const { return m_loaded; }
    DFileFormatError GetErrorCode()     const { return m_errorCode; }
    const DStringA&  GetErrorMessage()  const { return m_errorMessage; }

protected:
    DBool            m_loaded;
    DFileFormatError m_errorCode;
    DStringA         m_errorMessage;

    // 子类 helper.
    DVoid SetError(DFileFormatError code, DCStr msg);
    DVoid ClearError();
    DVoid SetLoaded(DBool loaded) { m_loaded = loaded; }
};
