//
//  DList.h
//
//  Created by BTCWit Contributors on 21/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//
//  单链表两种实现:
//    DSList  — 维护头尾指针 + size 计数的双端单链表 (head→tail, 单向 pNext).
//              Append/InsertAfter/Find/Reverse 都 O(1)~O(n).
//    DKVList — 静态接口操作 "首节点 = list ID 锚点" 的 K→V 链表, 内嵌
//              CheckCircle 检环工具.
//
//  常见用法:
//    DSList lst;
//    lst.Add(p1); lst.Add(p2);
//    DSLinkNode* n = lst.GetHead();
//    while (n) { /* 用 n->pData */ n = n->pNext; }
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"

///////////////////////////////////////////////////////////////////////////////
// Classes in this file:
//
// DSList - 双端单链表, 维护头尾指针
// DKVList - 带头节点双端单链表, 获取 Size 更容易, Find 更一致
//

// ----------------------------------------------------------------------------
// DSLinkNodeType — 描述 pData 所有权语义, 让 Clear/Delete 时知道怎么 free.
//
// 不同 type 决定析构 callback:
//   Value         : 不管 pData 内存 (caller 自管)
//   Buffer_Free   : 用 DFREE(pData)
//   Object_Delete : 用 delete pData (C++ 对象)
//   DThreadData   : 走 DThread 自定义清理 (内部 thread state)
// ----------------------------------------------------------------------------
enum class DSLinkNodeType
{
    Value = 0,          // 一般数据, 不释放
    Buffer_Free = 1,    // 需要 DFREE(pData)
    Object_Delete = 2,  // 需要 delete pData
    DThreadData = 3,    // 管理 DThreadData
};

// 链表节点. 单向 pNext + 两种 payload (pData 指针 / nData32 标量) + 类型标签.
typedef struct tagDSLinkNode
{
    struct tagDSLinkNode* pNext;
    DVoid* pData;       // 主 payload, 通用指针
    DUInt32 nData32;    // 副 payload, 32-bit 整数 (Find32 用)
    DUInt32 nDataType;  // DSLinkNodeType, Clear 时控制释放路径
} DSLinkNode;


// ----------------------------------------------------------------------------
// DSList — 单向链表, 头/尾指针 + size 计数.
//
// 作用: 比 std::list 更轻的链表; 用于 Dream 内部不需要双向迭代的场景 (event
//   queue / TLS thread list / free pool).
// 实现:
//   - m_pHead / m_pTail 双指针, m_nSize 计数, Add 是 tail-append O(1).
//   - InsertAfter 给定节点后插. Delete 找到再 unlink, O(n) (单链没 prev).
//   - 节点本身用 DALLOC 分配; DSLinkNodeType 决定 pData 析构 callback.
// 例:
//   DSList lst;
//   lst.Add((DVoid*)"hello");
//   lst.Add((DVoid*)"world");
//   for (DSLinkNode* n = lst.GetHead(); n; n = n->pNext) {
//       DPrintf("%s\n", (DCStr)n->pData);
//   }
//   lst.Clear();   // 不 free pData (Value type 默认)
// ----------------------------------------------------------------------------
class DAPI DSList
{
public:
    // 构造 — 空 list (head=tail=NULL, size=0).
    DSList();
    // 析构 — 调 Clear() 把所有节点 unlink, 并按 type 释放 pData.
    ~DSList();
    // 清空 — 遍历每个节点, 按 nDataType 决定是否 free pData, 再 free 节点本身.
    DVoid Clear();
    // size == 0.
    DBool IsEmpty() const;
    // 返当前节点数, O(1) (维护了 m_nSize).
    DUInt32 GetSize() const;
    DUInt32 GetCount() const
    {
        return m_nSize;
    }
    // 头节点 (NULL 如空 list). 用作迭代起点.
    DSLinkNode* GetHead() const;
    // 尾节点 (NULL 如空 list).
    DSLinkNode* GetTail() const;

public:
    // 头部插入一个节点, type=Value (不 free pData). O(1). 分配失败返回 false 且绝不触碰 pData.
    DBool AddHead(DVoid* pData);
    DBool AddHead(DVoid* pData, DUInt32 nDataSize, DSLinkNodeType type);
    // 尾部追加一个节点, type=Value (不 free pData). O(1). 分配失败返回 false 且绝不触碰 pData.
    DBool Add(DVoid* pData);
    // 在 pNode 后面插入新节点. pNode 必须是本 list 内的非空节点. O(1). 失败返回 false 且绝不触碰 pData.
    DBool InsertAfter(DSLinkNode* pNode, DVoid* pData);
    // 找到第一个 pData == 入参的节点并 unlink + free. O(n). 没找到 no-op.
    DVoid Delete(DVoid* pData);
    // unlink + free 指定节点. caller 必须保证 pNode 是本 list 内. O(n) (单链
    // 找 prev).
    DVoid Delete(DSLinkNode* pNode);
    // 找第一个 pData == 入参的节点. NULL 没找到. O(n).
    DSLinkNode* Find(const DVoid* pData) const;
    // 按 nData32 找. O(n).
    DSLinkNode* Find32(DUInt32 nData32) const;
    // 从 pNode **自身**开始找 pData (2026-09 Base review §1.9: 要跳过当前项请自行传 pNode->pNext).
    DSLinkNode* FindAfter(const DSLinkNode* pNode, const DVoid* pData) const;
    // 按 nData32 查找: pStartAfter == nullptr 从头找; 非空则从 pStartAfter->pNext 开始向后找.
    DSLinkNode* Find32After(DUInt32 nData32, const DSLinkNode* pStartAfter = nullptr) const;

    // 带 type 标记的 Add. 成功后 Clear/Delete 会按 type free pData;
    // 若节点分配失败 (OOM) 返回 false, **绝不释放** 调用方传入的 pData!
    DBool Add(DVoid* pData, DUInt32 nDataSize, DSLinkNodeType type);
    // 带 type 标记的 InsertAfter. 若 pNode 为空或节点分配失败返回 false, **绝不释放** pData!
    DBool InsertAfter(DSLinkNode* pNode, DVoid* pData, DUInt32 nDataSize, DSLinkNodeType type);

public:
    // Reverse the list in-place (O(n)). Head and tail swap; pNext pointers
    // 全部反向. 适用 "process in reverse order" workflow without 额外 alloc.
    // 例:
    //   DSList lst; lst.Add(p1); lst.Add(p2); lst.Add(p3);
    //   lst.Reverse();  // 现在 Head=p3, Tail=p1
    DVoid Reverse();

    // GetAt(index): walk to index-th node (0-based). Returns NULL if out of
    // range. O(n). 用于 indexed iteration; 推荐 walk Head→Next 仍然是 O(1)/step.
    DSLinkNode* GetAt(DUInt32 index) const;

    // 检环 — Floyd 快慢指针算法. 有环返回 true, 无环返回 false.
    DBool CheckCircle() const;

public:
    // 把 list 内容序列化到字符串 (debug 用). 格式自定义.
    DStringA GetDumpString() const;
    // GetDumpString + 打印到 stdout. 调试用.
    DVoid Dump() const;
    // 静态释放函数 — 析构 list 内每个节点的 pData 并清空. 等价 list.Clear().
    static DVoid FreeList(DSList& list);

    D_DISALLOW_COPY_AND_ASSIGN(DSList)

private:
    // 按 nDataType 释放节点 payload — Clear/Delete 共用.
    DVoid FreeNodeData(DSLinkNode* pNode);

    DSLinkNode* m_pHead;
    DSLinkNode* m_pTail;
    DUInt32 m_nSize;  // 与链表长度同步, GetSize() O(1)
};


// ----------------------------------------------------------------------------
// DKVList — 全静态接口的 K→V 单链表 (key=DUInt32, value=DVoid*).
//
// 作用: 给 Dream 内部 thread-local / tls-table 等场景做轻量 dict, 用一个
//   "首节点 = listID 锚点" 的固定 head, 后续节点存 key/value. 调用方持有
//   首节点指针, 全部操作走静态方法.
// 实现:
//   - Create(listID): 分配 head node, nDataType = listID.
//   - Add(list, key, val): 在尾部插新节点, nData32=key, pData=val (存裸指针,
//     不拷贝 — value 生命周期由调用方保证, 测试断言依赖此语义).
//   - Find(list, key): 顺序扫描.
//   - Free: 释放整个 list 包含 head (只 free 节点, 不碰 pData).
// 例:
//   DSLinkNode* dict = DKVList::Create(0x1234);
//   int v = 42;                                  // v 须活得比 dict 久
//   DKVList::Add(dict, 1, &v, sizeof(int));
//   DSLinkNode* hit = DKVList::Find(dict, 1);   // hit->pData == &v
//   DKVList::Free(dict);
// ----------------------------------------------------------------------------
class DAPI DKVList
{
public:
    // 创建一个新 list — 返首节点, nDataType = listID, pData 维护 O(1) tail 指针, nData32 维护计数.
    static DSLinkNode* Create(DUInt32 listID);
    // 尾部 O(1) 追加 K→V 对. pValue 按裸指针存入 (不拷贝), nValueSize 记录在节点 nDataType 字段.
    static DBool Add(DSLinkNode* pList, DUInt32 key, DVoid* pValue, DUInt32 nValueSize = 0);
    // 按键更新或插入 (Upsert): 若 key 已存在则原位更新首个匹配并清理重复项; 不存在则尾部 O(1) 追加.
    static DBool Set(DSLinkNode* pList, DUInt32 key, DVoid* pValue, DUInt32 nValueSize = 0);
    // 删除所有匹配 key 的节点 (只 free 节点, 不碰 pData). Remove 返回是否至少删了 1 项.
    static DBool Remove(DSLinkNode* pList, DUInt32 key);
    static DVoid Delete(DSLinkNode* pList, DUInt32 key);
    // 清空全部数据节点, 保留首节点 (重置为空表可继续复用).
    static DVoid Clear(DSLinkNode* pList);
    // 找 key, 返节点 (NULL 没找到). pData 即 Add/Set 时传入的指针.
    static DSLinkNode* Find(const DSLinkNode* pList, DUInt32 key);
    // 释放整个 list 的所有节点含首节点 (不碰各节点 pData).
    static DVoid Free(DSLinkNode* pList);

public:
    // size == 0 (除 head).
    static DBool IsEmpty(const DSLinkNode* pList);
    // 节点数 (不含 head), O(1).
    static DUInt32 GetSize(const DSLinkNode* pList);

public:
    // 检环 — Floyd 算法 (快慢指针). 调试 / 防 list 自环卡死 walk.
    // 例:
    //   if (DKVList::CheckCircle(pList)) DLogError("list has cycle");
    static DBool CheckCircle(const DSLinkNode* pList);  // 检查是否有环
    // 删除指定节点 (狸猫换太子: 后继内容前移, 释放后继). 仅限 **无头结点** 的裸链!
    // 带 head 的链表 (DKVList::Create 产物) 必须用 Delete(pList, key): 本函数没有 head,
    // 无法维护 head 里的 tail 指针 (pData) 与计数 (nData32) —— 释放的若是 tail,
    // head->pData 悬空、计数偏大, 之后任何碰 tail / GetSize 的代码都在走错 (台账 2.13)。
    static DVoid Delete(DSLinkNode* pNode);  // 无头结点单链表删除一个节点(不是第一,也不是最后)
};
