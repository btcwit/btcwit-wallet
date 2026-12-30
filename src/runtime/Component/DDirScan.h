//
//  DDirScan.h —— 可取消的流式目录扫描器
//  Created by BTCWit Contributors for Dream.
//
//  为什么不用 DFileMgr::GetFilePaths:
//    那个把结果全量塞进 DArray 再返回。扫一块 100 万文件的盘, 光路径字符串就
//    几百 MB, 而且中途没法取消、没法报进度 —— UI 只能干等。
//  这里改成流式: 每条目回调一次, 留什么由调用方决定; 扫描器自己只维护一个
//  显式目录栈 (不递归, 深目录不会爆栈) 和一份统计。
//
//  三条默认行为是安全考虑, 不是省事:
//    - **默认不跟随重解析点** (junction / symlink / OneDrive 云占位符)。
//      跟随会造成跨卷递归、目录环、以及为算大小把云文件全下载回来。
//    - 权限不足的目录跳过并计数, 不中断整次扫描。
//    - 云占位符 (FILE_ATTRIBUTE_RECALL_ON_*) 单独标记, 让上层能提示"仅在线"
//      而不是默默把它当普通文件。
//
//  Cancel() 可从别的线程调用 (原子标志)。
//
#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DAtomic.h"

struct DDirEntry
{
    DCStr   path;          // 完整路径 (UTF-8)。**只在回调期间有效**, 要留自己拷
    DCStr   name;          // 最后一段
    DUInt64 logicalSize;   // 文件逻辑大小 (目录为 0)
    DUInt64 diskSize;      // 实际占用: 压缩/稀疏文件小于逻辑大小
    DInt64  mtime;         // 最后修改, Unix 秒
    DInt32  depth;         // 相对扫描根的深度, 根下直接子项 = 1
    DBool   isDir;
    DBool   isReparse;     // junction / symlink / 挂载点
    DBool   isCloudStub;   // 云占位符: 本地没有内容, 读它会触发下载
    DBool   isHidden;
};

struct DDirStats
{
    DUInt64 files;
    DUInt64 dirs;
    DUInt64 logicalBytes;
    DUInt64 diskBytes;
    DUInt64 skippedDenied;    // 权限不足的目录数
    DUInt64 skippedReparse;   // 没跟进去的重解析点数
    DUInt64 cloudStubs;
};

class DAPI DDirScan
{
public:
    // 返 false = 请求停止扫描 (等价于 Cancel)。
    typedef DBool (*EntryFn)(const DDirEntry* e, DVoid* ud);

    // 目录过滤: 返 false = **不进这个目录**, 但它本身仍会作为一条 entry 报出来。
    // 与 EntryFn 返 false (停掉整次扫描) 是两回事 —— 这条只剪一棵子树。
    //
    // 为什么需要它: 磁盘分析类的工具经常要"找到就别再往里走"。找工程里的
    // node_modules 时, 一个匹配到的目录里可能还有几万个文件和嵌套的
    // node_modules; 没有剪枝就只能靠 SetMaxDepth 硬压深度, 结果是深一点的
    // 工程直接漏掉 —— 用深度上限当剪枝用, 是把"找得准"换成了"跑得完"。
    typedef DBool (*DirFilterFn)(const DDirEntry* dir, DVoid* ud);

    DDirScan();
    ~DDirScan();

    DVoid SetFollowReparse(DBool on);   // 默认 false, 想清楚再开
    DVoid SetMaxDepth(DInt32 depth);    // <= 0 不限深
    DVoid SetSkipHidden(DBool on);      // 默认 false
    DVoid SetDirFilter(DirFilterFn fn, DVoid* ud);   // 默认无, 即全都进

    // 请求停止。线程安全 —— 典型用法是 UI 线程调它, 扫描线程在跑。
    DVoid Cancel();
    DBool IsCancelled() const;

    // 扫。root 必须是已存在的目录。回调在**调用线程**上跑, 不自己开线程 ——
    // 要后台跑的话由上层丢进 DThreadPool, 扫描器不替调用方决定线程模型。
    DBool Run(DCStr root, EntryFn fn, DVoid* ud);

    const DDirStats& Stats() const;

    // 只要总量的便捷入口 (目录大小)。ctl 可传一个外部 DDirScan 用于取消。
    static DBool Measure(DCStr root, DDirStats* out, DDirScan* ctl = NULL);

private:
    DAtomInt32 m_cancel;
    DBool      m_followReparse;
    DBool      m_skipHidden;
    DInt32     m_maxDepth;
    DirFilterFn m_dirFilter;
    DVoid*      m_dirFilterUd;
    DDirStats  m_stats;

    D_DISALLOW_COPY_AND_ASSIGN(DDirScan)
};
