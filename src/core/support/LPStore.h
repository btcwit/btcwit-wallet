//
//  LPStore.h
//
//  Apps 层设置持久化公共件 (台账 §3.5: FPSettings/LVSettings/CCStore/LXStore
//  四套手写 load/save + JSON escape ×4 的公共收编)。
//
//  模型: 一个 JSON 对象文档, Load 读文件解析, Set* 改内存树 (置 dirty),
//  Save 序列化 + 原子写 (tmp + rename REPLACE_EXISTING)。
//  简单 key 走 typed Get/Set; 复杂结构 (数组/嵌套对象) 拿 Root() 直接走 DJson。
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"
#include "Base/DFile.h"
#include "Data/Serialize/DJson.h"

class DAPI LPStore
{
public:
    LPStore();
    ~LPStore();

    // 配置文件绝对路径。Save 前必须设。
    DVoid SetPath(const DStringA& path);
    // 读入字节上限 (默认 1MB; 防损坏文件撑爆内存)。
    DVoid SetMaxBytes(DUInt32 maxBytes);

    // 读 + 解析。无文件 / 超限 / 解析失败 → 返 false, 内部树为空对象
    // (caller 的 Get* 拿到的是自己给的默认值, 语义与旧版"静默退默认"一致)。
    // 容错 UTF-8 BOM (Windows 记事本/Out-File 常写)。
    DBool Load();

    // 序列化 + 原子写。dirty=false 时跳过 (省盘) — force=true 强写。
    DBool Save(DBool force = false);

    DBool IsDirty() const { return m_dirty; }
    DVoid ClearDirty() { m_dirty = false; }

    // ---- 字典管理 (Has / Count / Remove / Clear) ----
    DBool Has(DCStr key) const;
    DInt32 Count() const;
    DBool Remove(DCStr key);
    DVoid Clear();

    // ---- typed get (key 不存在/类型不符 → dflt) ----
    DStringA GetStr(DCStr key, DCStr dflt) const;
    DDouble  GetNum(DCStr key, DDouble dflt) const;
    DBool    GetBool(DCStr key, DBool dflt) const;

    // ---- typed set (改内存树 + 置 dirty) ----
    DVoid SetStr(DCStr key, const DStringA& v);
    // 仅接收有限 double; NaN/Inf 保留原设置和 dirty 状态, Err() 说明失败.
    DVoid SetNum(DCStr key, DDouble v);
    DVoid SetBool(DCStr key, DBool v);

    // ---- 复杂结构出口 (recent 数组这类) ----
    // 根对象 (Load 后有效; 空 Load 时是空对象)。
    DJsonValue* Root() { return &m_root; }
    // 读字符串数组 → out (最多 maxN 个), 返实际个数。
    DInt32 GetStrArray(DCStr key, DStringA* out, DInt32 maxN) const;
    // 写字符串数组 (整组替换)。
    DVoid SetStrArray(DCStr key, const DStringA* items, DInt32 n);
    // 数值数组 (如 recentPos 并行数组), 写入时向零截断为 int64.
    DInt32 GetNumArray(DCStr key, DDouble* out, DInt32 maxN) const;
    // 非有限值、越界或非法参数拒绝整组, 原设置和 dirty 状态不变, Err() 说明失败.
    DVoid SetNumArray(DCStr key, const DDouble* items, DInt32 n);

    // 序列化当前树为 JSON 文本 (Save 内部用它; 设置页回显也用它)。
    DStringA Stringify() const;

    // 读侧小助手 (任意已解析 JSON 对象; 此前 4 份重复): key 不存在/类型不符 → dflt。
    static DStringA JStr(const DJsonValue* obj, DCStr key, DCStr dflt);
    static DDouble  JNum(const DJsonValue* obj, DCStr key, DDouble dflt);
    static DBool    JBool(const DJsonValue* obj, DCStr key, DBool dflt);

    // ---- 文件工具 (各 App 手写 _ReadAll/_WriteAll 的公共化; 不依赖实例) ----
    // 读整个文本文件 (NUL 结尾保证)。超 maxBytes / 空 / 失败 → 空串。
    static DStringA ReadTextFile(const DStringA& path, DUInt32 maxBytes);
    // 读整个二进制文件 (透传 DFileMgr::ReadFileBytes)。
    static DBool ReadBytesFile(const DStringA& path, DUInt32 maxBytes, DBuffer* out);
    // 原子写: tmp + rename REPLACE_EXISTING (老写法先删再改会开"两份都没有"窗口)。
    static DBool WriteTextAtomic(const DStringA& path, const DStringA& text);
    static DBool WriteBufferAtomic(const DStringA& path, const DBuffer& data);
    static DBool WriteBytesAtomic(const DStringA& path, const DByte* data, DUInt32 size);
    // 兼容 Windows 只读内存映射占用的原子替换 (如词库 .lpd / .lxd 热替换)。
    static DBool WriteBytesAtomicMappedSafe(const DStringA& path, const DByte* data, DUInt32 size);

    // Application config directory path (AppData/<appName>, rejects traversal characters).
    static DStringA AppDir(DCStr appName);

    DStringA Err() const { return m_err; }

    // pimpl (文件内定义槽位表; 公开嵌套声明以便 .cpp 在类外定义)。
    struct Impl;

private:
    DVoid _touch() { m_dirty = true; }

    Impl* m_impl;

    DStringA m_path;
    DUInt32 m_maxBytes;
    DJsonValue m_root;
    DBool m_loaded;
    DBool m_dirty;
    DStringA m_err;

    D_DISALLOW_COPY_AND_ASSIGN(LPStore)
};

// Same-directory staging: the destination is untouched until Commit succeeds.
// Owns only an exclusively created temporary file; destruction aborts the write.
class DAPI LPAtomicFile
{
public:
    explicit LPAtomicFile(const DStringA& path);
    ~LPAtomicFile();
    DBool Open();
    DFile& File()
    {
        return m_file;
    }
    DBool Commit();

private:
    DStringA m_path, m_temp;
    DFile m_file;
    D_DISALLOW_COPY_AND_ASSIGN(LPAtomicFile);
};
