//
//  DFileFormat.cpp
//

#include "File/DFileFormat.h"
#include "Base/DFile.h"
#include "Base/DAPI.h"


DFileFormat::DFileFormat()
    : m_loaded(false)
    , m_errorCode(DFileFormatError::None)
{
}

DFileFormat::~DFileFormat() = default;


DBool DFileFormat::Load(DCStr filePath)
{
    ClearError();
    SetLoaded(false);
    if (filePath == NULL || filePath[0] == '\0')
    {
        SetError(DFileFormatError::InvalidArgument, "invalid file path");
        return false;
    }
    DBuffer buf = DFile::FilePath2Buffer(filePath);
    if (buf.GetSize() == 0)
    {
        SetError(DFileFormatError::FileNotFound, "file not found or empty");
        return false;
    }
    if (buf.GetSize() > (DUInt32)D_INT_MAX)
    {
        SetError(DFileFormatError::UnsupportedFormat, "file too large");
        return false;
    }
    return LoadFromBuffer(buf.GetBuf(), (DInt32)buf.GetSize());
}


DBool DFileFormat::Load(const DBuffer& buf)
{
    return LoadFromBuffer(buf);
}


DBool DFileFormat::LoadFromBuffer(const DBuffer& buf)
{
    ClearError();
    SetLoaded(false);
    if (buf.IsNull() || buf.GetSize() == 0)
    {
        SetError(DFileFormatError::FileNotFound, "buffer is empty");
        return false;
    }
    if (buf.GetSize() > (DUInt32)D_INT_MAX)
    {
        SetError(DFileFormatError::UnsupportedFormat, "buffer too large");
        return false;
    }
    return LoadFromBuffer(buf.GetBuf(), (DInt32)buf.GetSize());
}


DBool DFileFormat::IsValid(const DBuffer& buf) const
{
    if (buf.IsNull() || buf.GetSize() == 0 || buf.GetSize() > (DUInt32)D_INT_MAX)
    {
        return false;
    }
    return IsValid(buf.GetBuf(), (DInt32)buf.GetSize());
}


DBool DFileFormat::Save(DCStr filePath) const
{
    if (filePath == NULL || filePath[0] == '\0') return false;
    DBuffer buf = SaveToBuffer();
    if (buf.GetSize() == 0 || buf.GetSize() > (DUInt32)D_INT_MAX)
    {
        // SaveToBuffer 已设过 m_errorMessage (或没数据可存); 不动 const this.
        return false;
    }
    DStringA tmpPath(filePath);
    tmpPath += ".tmp";
    DFile f;
    if (!f.OpenFileWrite(tmpPath.GetStr(), DFILE_CREATE_ALWAYS)) return false;
    DInt32 written = 0;
    if (!f.Write(buf, &written) || written != (DInt32)buf.GetSize() || !f.Flush())
    {
        f.Close();
        DBaseAPI::DeleteFileByPath(tmpPath.GetStr());
        return false;
    }
    f.Close();
    if (!DBaseAPI::RenamePath(tmpPath.GetStr(), filePath))
    {
        DBaseAPI::DeleteFileByPath(tmpPath.GetStr());
        return false;
    }
    return true;
}


DVoid DFileFormat::SetError(DFileFormatError code, DCStr msg)
{
    m_errorCode = code;
    m_errorMessage = msg ? msg : "";
}

DVoid DFileFormat::ClearError()
{
    m_errorCode = DFileFormatError::None;
    m_errorMessage = "";
}
