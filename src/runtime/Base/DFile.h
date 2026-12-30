//
//  DFile.h
//
//  Created by BTCWit Contributors on 09/23/2018 for Dream.
//  Copyright 2018. All rights reserved.
//
//  跨平台文件 IO 三件套:
//    DFile        — 文件基本操作 (open/read/write/seek/close).
//    DInputStream — 带 8KB 缓存的逐行 / 按字节读. 给文本协议用.
//    DFileMap     — 内存映射 (mmap / CreateFileMapping). 大文件随机访问/IPC.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DBuffer.h"

///////////////////////////////////////////////////////////////////////////////
// Classes in this file:
//
// DFile - 文件的基本操作
// DInputStream - 文件读入的流，带缓存
// DFileMap - 内存映射文件
//

// ----------------------------------------------------------------------------
// DOpenFileMode — open 时的文件创建/打开语义 (与 Win32 CreateFile 对齐).
// ----------------------------------------------------------------------------
typedef enum tagDOpenFileMode
{
    DFILE_CREATE_NEW = 1,         // 必须不存在; 存在则失败
    DFILE_CREATE_ALWAYS = 2,      // 总创建新文件 (存在则截断)
    DFILE_OPEN_EXISTING = 3,      // 必须存在; 不存在失败
    DFILE_OPEN_ALWAYS = 4,        // 存在就用, 不存在就建
    DFILE_TRUNCATE_EXISTING = 5,  // 必须存在, 打开后截到 0 字节
} DOpenFileMode;

// SetPos 的相对基准.
typedef enum tagDFileMoveMethod
{
    DFILE_BEGIN = 0,    // 相对文件开头
    DFILE_CURRENT = 1,  // 相对当前位置
    DFILE_END = 2,      // 相对文件末尾
} DFileMoveMethod;

// DFileMap(path) 的映射方式 (见 DFileMap 契约 7).
typedef enum tagDFileMapMode
{
    DFILEMAP_READWRITE = 0,  // 读写: 不存在则创建, 可扩展 (契约 1)
    DFILEMAP_READONLY = 1,   // 只读: 只开已有文件, 绝不创建 / 扩展
} DFileMapMode;


// ----------------------------------------------------------------------------
// DFile — 文件 IO 实例.
//
// 作用: 基本 open/read/write/seek/close. 默认 binary 模式 (不做 CR/LF 转换).
// 实现:
//   - Win: CreateFile / ReadFile / WriteFile / SetFilePointer.
//   - POSIX: open / read / write / lseek.
//   - Read 返 DBuffer (拷贝出来), 适合小文件; 大文件用 DFileMap.
//   - Write 接 DBuffer 或 printf-style format.
// 例:
//   DFile f;
//   if (f.OpenFileRead("data.txt")) {
//       DBuffer all = f.Read((DInt32)f.GetSize());
//       f.Close();
//   }
// ----------------------------------------------------------------------------
class DAPI DFile
{
public:
    // 默认构造 — 无文件 handle.
    DFile();
    // 从已有 file handle 构造 (取所有权, 析构会 close).
    explicit DFile(DFileHandle fh);
    // 析构 — 自动 Close (若未 Detach).
    ~DFile();
    // 接管外部 handle, 先关闭旧 handle; 同一 handle 重复 Attach 不操作. 析构时会 Close.
    DVoid Attach(DFileHandle fh);
    // 交出 handle 所有权, this 不再 close 它. 调用方负责后续 Close.
    DFileHandle Detach();

    // 所有 Open 先关闭旧 handle; 失败后对象不持有文件. 只读打开失败返 false (errno 可查).
    DBool OpenFileRead(DCStr strPath);
    // 写入打开. nFlag 控制创建策略.
    DBool OpenFileWrite(DCStr strPath, DOpenFileMode nFlag = DFILE_OPEN_EXISTING);
    // 读 + 写打开.
    DBool OpenFileRW(DCStr strPath, DOpenFileMode nFlag = DFILE_OPEN_EXISTING);

    // 读 size 字节返 DBuffer (自动重试 EINTR 并循环补齐短读; EOF 短读时自动截断为实际字节数, 0/错误返空 DBuffer).
    // result 可选, 输出实际读到的字节数 (0=EOF, -1=错误).
    DBuffer Read(DInt32 size, DInt32* result = NULL);
    // 读到 caller buffer (避免分配). 返实际字节数, 0 = EOF, 负值表示错误.
    DInt32 ReadTo(DByte* buf, DUInt32 bufsize);
    // 按显式文件偏移定位读/写 (底层 pread/pwrite 或 OVERLAPPED). 返实际字节数, 0 = EOF, -1 = 错误.
    DInt32 PRead(DVoid* buf, DUInt32 size, DUInt64 offset);
    DInt32 PWrite(const DVoid* buf, DUInt32 size, DUInt64 offset);
    // 写 buffer 内容. 完整写入返 true, 有效可写句柄的空写也返 true。
    // result 输出实际写入字节数; 无效句柄或底层 IO 失败为 -1, 短写为实际字节数且返 false。
    DBool Write(DBuffer buf, DInt32* result = NULL);
    // 写 printf-style. 完整写入返字节数, 合法空输出返 0; 分配、转换或写入失败 (含短写) 返 -1.
    DInt32 Write(DCStr format, ...);

    // 把 cursor 移到文件末尾 (= SetPos(0, END)).
    DBool SeekToEnd();
    // 文件总字节数.
    DInt64 GetSize();
    // 当前 cursor 位置 (字节 offset).
    DInt64 GetPos();
    // 移动 cursor. dwMoveMethod 决定 pos 是绝对还是相对.
    // 例: SetPos(0, DFILE_END) → 末尾; SetPos(100, DFILE_BEGIN) → 偏 100.
    DBool SetPos(DUInt64 pos, DFileMoveMethod dwMoveMethod = DFILE_BEGIN);
    // 把文件长度设到当前 cursor (截断 / 扩展).
    DBool SetEndOfFile();
    // 把缓存刷到 disk (fsync / FlushFileBuffers).
    DBool Flush();

    // Windows DeviceIoControl: 输入为 inbuf，返回实际写入的字节。
    // 失败返空并保留 GetLastAPIError；成功清错误码为 0（成功无输出也返空）。
    // sizeofOut 为输出容量；POSIX 不支持 Win32 控制码，返空 + ENOTSUP。
    DBuffer IOControl(DInt32 controlCode, DUInt32 sizeofOut, DBuffer& inbuf);
    // 关闭 handle.
    DVoid Close();

public:
    // 一次性读整个文件到 DBuffer. 等价 open + read + close 三步.
    // 例: DBuffer all = DFile::FilePath2Buffer("config.json");
    static DBuffer FilePath2Buffer(DCStr strPath);

    // 跨平台文件重命名 / 移动. 同分区时是 atomic rename, 跨分区会复制 +
    // 删源 (Win MoveFile 行为). 失败返 false.
    //   Windows: ::MoveFileA(from, to)
    //   Unix:    ::rename(from, to) via DUNIX_API_rename
    // 用 raw const char* 路径 (DCStr), 跟 OpenFileRead/OpenFileWrite 一致.
    static DBool Rename(DCStr fromPath, DCStr toPath);

    // 原子写整个文件 (同目录临时文件写完刷盘后原子替换目标; privatePerm=true 时仅属主可读写).
    static DBool WriteAtomic(DCStr path, const DVoid* data, DSizeT size, DBool privatePerm = false);

    D_DISALLOW_COPY_AND_ASSIGN(DFile)

public:
    DFileHandle m_hFile;  // 底层 OS file handle (Win HANDLE / Unix int fd)
};


// 内部读缓冲大小. 一次 syscall 读 8KB, 上层按字节/行消费.
#define DSTREAM_SIZE 8192

// ----------------------------------------------------------------------------
// DInputStream — 8KB 缓存的逐字节/逐行读包装.
//
// 作用: DFile::Read 每次 syscall, 逐字节读慢. DInputStream 内部一次读 8KB,
//   外部 ReadTo / ReadLine 走 buf 命中.
// 例:
//   DFile f; f.OpenFileRead("log.txt");
//   DInputStream stream(f);
//   DStringA line;
//   while (stream.ReadLine(line) > 0) { process(line); }
// ----------------------------------------------------------------------------
class DAPI DInputStream
{
public:
    // 绑定到一个已打开的 DFile. 不接管 ownership.
    DInputStream(DFile& file);

public:
    // 读到 caller buffer. 返实际字节数. 0 = EOF, -1 = 错误.
    DInt32 ReadTo(DChar* usrbuf, DInt32 bufsize);
    // 读到下个 '\n' 为止 (含). maxLineLen > 0 时限制单行最大返回字节数 (0 = 不限).
    // 返实际读入字节数; 0 = EOF, -1 = 错误.
    DInt32 ReadLine(DStringA& line, DInt32 maxLineLen = 0);

public:
    DFileHandle m_hFile;
    DChar buf[DSTREAM_SIZE];  //Internal Buffer
    DInt32 buf_cnt;           //Unread bytes in internal buffer
    DChar* buf_ptr;           //Next unread byte in internal buffer

    D_DISALLOW_COPY_AND_ASSIGN(DInputStream)
};


// ----------------------------------------------------------------------------
// DFileMap — 内存映射文件.
//
// 作用: 把整个文件映射到地址空间, 像访问内存一样访问文件. 大文件 + 随机
//   访问场景比 read 快; IPC (共享内存) 也用它.
// 实现: Win CreateFileMapping + MapViewOfFile; POSIX mmap.
// 例:
//   DFileMap m("large.dat");
//   DByte* p = (DByte*)m.Map();
//   // 像数组一样 p[123] 访问, OS 按需 page-fault 加载
//   m.UnMap();
// ----------------------------------------------------------------------------
// 内存映射文件 —— Windows / Linux / macOS **语义一致**是本类的硬要求。
//
// 底层三端都有 (Win: CreateFileMapping+MapViewOfFile / POSIX: mmap), 但 2026-09
// Base review 逐项比对时发现两侧行为在 6 个点上不一致, 已按下面这份契约统一。
// 改这个类时请对着契约逐条核, 别只改一端。
//
// === 契约 (三端必须一致) ===
//  1. DFileMap(path, nInitSize)
//     - 文件不存在则创建; **已存在则打开并保留内容** —— 任何情况下都不截断。
//     - 尺寸**只增不减**: 已有文件比 nInitSize 大时按其现有大小映射, 绝不缩短。
//       nInitSize == 0 表示"就用文件当前大小"。
//     - 打开/扩展失败时对象进入无效态, Map() 返 NULL (ctor 无其它失败信号)。
//  2. DFileMap(handle)
//     - **不接管**调用方的 handle/fd; 生命周期仍归调用方, 由调用方关闭。
//       (映射一旦建立, 两端都允许调用方随后关掉原 handle, 映射依然有效。)
//  3. Map()   映射 [0, size); 失败或文件为空 → NULL。可重复调用。
//  4. UnMap() **幂等**, 且解除后把内部指针置空; 未映射时调用是 no-op。
//  5. ~DFileMap() 先 UnMap(), 再释放自己拥有的资源 (不碰调用方的 handle)。
//  6. Flush(addr, size) 把脏页写回 (msync / FlushViewOfFile)。
//  7. DFileMap(path, 0, DFILEMAP_READONLY) —— 只读映射:
//     - 只打开**已有**文件; 不存在就进无效态, **绝不创建**。nInitSize 忽略 (只读没法扩展)。
//     - 映射只读 (POSIX PROT_READ / Win PAGE_READONLY + FILE_MAP_READ): 往 Map() 返的内存里写会崩
//       (SIGSEGV / SIGBUS / 访问违例)。空文件同样 Map() 返 NULL; 契约 3-5 照旧, Flush 无事可做。
//     - 给没有写权限的文件用 (系统字体、正在运行的程序文件): 读写方式要写权限, 打不开。
//       比整个读进内存省: 只有碰到的页才进内存, 而且是文件支撑的干净页, 内存紧时系统可以直接丢。
class DAPI DFileMap
{
public:
    // 从已打开 handle 构造 (默认读写, 可选 DFILEMAP_READONLY)。**不接管所有权** —— 调用方负责关闭 hFile。
    DFileMap(DFileHandle hFile, DFileMapMode mode = DFILEMAP_READWRITE);
    // 从路径构造: 打开已有或新建, **绝不截断已有内容**。
    // nInitSize > 0 且大于文件现有大小时扩展到 nInitSize; 小于则忽略 (只增不减)。
    // mode = DFILEMAP_READONLY: 只读映射已有文件, 不创建、不扩展 (契约 7)。
    DFileMap(DCStr strFilePath, DUInt32 nInitSize = 0, DFileMapMode mode = DFILEMAP_READWRITE);
    ~DFileMap();

    // 实际做映射, 返虚拟地址. 失败 / 空文件返 NULL.
    DVoid* Map();
    // 解除映射. 幂等 (未映射时 no-op), 解除后内部指针置空. 析构会自动调.
    DVoid UnMap();
    // 把 [pAddr, pAddr+size) 范围的脏页 flush 到 disk (msync / FlushViewOfFile).
    DVoid Flush(DVoid* pAddr, DSizeT size);

    // 当前映射长度 (字节). Map() 前即已按契约 1 确定; 无效对象为 0.
    DSizeT GetMapSize() const
    {
        return m_mapSize;
    }

private:
    DFileHandle m_hFileMap;
    DVoid* m_pAddress;
    // 映射长度。POSIX munmap 需要它; Win 侧也据此建 mapping 对象 (契约 1 的"只增不减"
    // 结果就存在这里), 两端语义相同。
    DSizeT m_mapSize;
    // 本对象是否拥有 m_hFileMap: ctor(path) 自己开的 => true, ctor(handle) 传入的 => false。
    // 契约 2 靠它落地 (此前 POSIX 会关掉调用方的 fd, Win 不关 —— 两端相反)。
    DBool m_ownHandle;
    // 只读映射 (契约 7): Map() 按只读页保护映射。
    DBool m_readOnly;

    D_DISALLOW_COPY_AND_ASSIGN(DFileMap)
};
