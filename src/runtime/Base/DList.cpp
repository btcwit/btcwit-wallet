//
//  DList.cpp
//
//  Created by BTCWit Contributors on 22/12/2017 for Dream.
//  Copyright 2017. All rights reserved.
//

#include "DList.h"
#include "Base/DMemAlloc.h"
#include "Base/DStdLib.h"

////////////////////////////////////////////////////////////////////////////////////////////////
// DSList
// 双端单链表，维护头尾指针，在Tail处插入快
// [x1]->[x2]->...->[xn]
// ^                 ^
// head             tail

DSList::DSList() : m_pHead(nullptr), m_pTail(nullptr), m_nSize(0) {}

DSList::~DSList()
{
    Clear();
}

// 按 nDataType 释放节点 payload — Clear/Delete/FreeList 共用.
// 旧版只有 FreeList 走这套释放, Clear/析构对 Buffer_Free/DThreadData
// 节点直接丢 payload, 与 DList.h "Clear/Delete 会按 type free pData"
// 的契约矛盾 → 必泄漏 (审计).
DVoid DSList::FreeNodeData(DSLinkNode* pNode)
{
    if (pNode->nDataType == (DUInt32)DSLinkNodeType::Buffer_Free)
    {
        DFREE(pNode->pData);
    }
    else if (pNode->nDataType == (DUInt32)DSLinkNodeType::Object_Delete)
    {
        // void* 无类型信息, 无法真正按类型 delete (会漏析构), 且该分支目前
        // 无任何 Add 创建. cast 到 DByte* 让 delete 良构 (消 -Wdelete-incomplete);
        // 真需类型化释放应让调用方传 deleter 或存基类指针.
        DDELETE static_cast<DByte*>(pNode->pData);
    }
    else if (pNode->nDataType == (DUInt32)DSLinkNodeType::DThreadData)
    {
        // DThreadData 中是否有其余的需要处理的数据
        DFREE(pNode->pData);
    }
}

DVoid DSList::Clear()
{
    // 从起点开始，依次释放节点 (payload 按 nDataType 释放)
    DSLinkNode* pNode = m_pHead;
    while (pNode != nullptr)
    {
        //临时缓存下个节点
        DSLinkNode* temp = pNode->pNext;
        FreeNodeData(pNode);
        DFREE(pNode);
        pNode = temp;
    }
    m_pHead = nullptr;
    m_pTail = nullptr;
    m_nSize = 0;
}

DBool DSList::IsEmpty() const
{
    return ((m_pHead == nullptr) && (m_pTail == nullptr));
}

DUInt32 DSList::GetSize() const
{
    return m_nSize;
}

DSLinkNode* DSList::GetHead() const
{
    return m_pHead;
}

DSLinkNode* DSList::GetTail() const
{
    return m_pTail;
}

DVoid DSList::Reverse()
{
    if (m_pHead == NULL || m_pHead->pNext == NULL) return;  // 0 or 1 element

    // Walk forward, flip pNext pointers.
    DSLinkNode* prev = NULL;
    DSLinkNode* cur = m_pHead;
    while (cur != NULL)
    {
        DSLinkNode* nxt = cur->pNext;
        cur->pNext = prev;
        prev = cur;
        cur = nxt;
    }
    // 头尾互换
    DSLinkNode* oldHead = m_pHead;
    m_pHead = m_pTail;
    m_pTail = oldHead;
}

DSLinkNode* DSList::GetAt(DUInt32 index) const
{
    if (index >= m_nSize) return NULL;
    DSLinkNode* cur = m_pHead;
    for (DUInt32 i = 0; i < index && cur != NULL; i++)
        cur = cur->pNext;
    return cur;
}

DBool DSList::CheckCircle() const
{
    return DKVList::CheckCircle(m_pHead);
}

DBool DSList::AddHead(DVoid* pData)
{
    return DSList::AddHead(pData, 0, DSLinkNodeType::Value);
}

DBool DSList::AddHead(DVoid* pData, DUInt32 nDataSize, DSLinkNodeType type)
{
    DSLinkNode* pNode = (DSLinkNode*)DALLOC(sizeof(DSLinkNode));
    if (pNode == nullptr)
    {
        return false;  // OOM: 绝不释放调用方传入的 pData!
    }
    pNode->pData = pData;
    pNode->nData32 = nDataSize;
    pNode->nDataType = (DUInt32)type;
    pNode->pNext = m_pHead;
    m_pHead = pNode;
    if (m_pTail == nullptr)
    {
        m_pTail = pNode;
    }
    m_nSize++;
    return true;
}

DBool DSList::Add(DVoid* pData)
{
    return DSList::Add(pData, 0, DSLinkNodeType::Value);
}

DBool DSList::InsertAfter(DSLinkNode* pNode, DVoid* pData)
{
    return DSList::InsertAfter(pNode, pData, 0, DSLinkNodeType::Value);
}

DVoid DSList::Delete(DVoid* pData)
{
    DSLinkNode* pNode = Find(pData);
    if (pNode)
    {
        Delete(pNode);
    }
}

DVoid DSList::Delete(DSLinkNode* pNode)
{
    if (pNode == nullptr) return;

    // 如果只有一个节点，并且要删的就是它
    if ((m_pHead == pNode) && (m_pTail == pNode))
    {
        FreeNodeData(m_pHead);
        DFREE(m_pHead);
        m_pHead = nullptr;
        m_pTail = nullptr;
        m_nSize = 0;
        return;
    }

    // 如果要删除的是 Head
    if (m_pHead == pNode)
    {
        DSLinkNode* pTemp = m_pHead->pNext;
        FreeNodeData(m_pHead);
        DFREE(m_pHead);
        m_pHead = pTemp;
        m_nSize--;
    }
    else
    {
        DSLinkNode* pCurNode = m_pHead;
        while (pCurNode != nullptr)
        {
            // 要删除的是下个节点
            if (pCurNode->pNext == pNode)
            {
                DBool deleting_tail = (m_pTail == pNode);
                pCurNode->pNext = pNode->pNext;
                FreeNodeData(pNode);
                DFREE(pNode);
                m_nSize--;
                if (deleting_tail) m_pTail = pCurNode;
                break;
            }
            pCurNode = pCurNode->pNext;
        }
    }
}

DBool DSList::Add(DVoid* pData, DUInt32 nDataSize, DSLinkNodeType type)
{
    DSLinkNode* pNode = (DSLinkNode*)DALLOC(sizeof(DSLinkNode));
    if (pNode == nullptr)
    {
        return false;  // OOM: 绝不释放调用方传入的 pData!
    }
    pNode->pData = pData;
    pNode->nData32 = nDataSize;
    pNode->nDataType = (DUInt32)type;
    pNode->pNext = nullptr;
    if (m_pHead == nullptr) m_pHead = pNode;
    if (m_pTail == nullptr)
    {
        m_pTail = pNode;
    }
    else
    {
        m_pTail->pNext = pNode;
        m_pTail = pNode;
    }
    m_nSize++;
    return true;
}

DBool DSList::InsertAfter(DSLinkNode* pNode, DVoid* pData, DUInt32 nDataSize, DSLinkNodeType type)
{
    if (pNode == nullptr)
    {
        return false;  // 参数错误: 绝不释放调用方传入的 pData!
    }
    DSLinkNode* pNodeNew = (DSLinkNode*)DALLOC(sizeof(DSLinkNode));
    if (pNodeNew == nullptr)
    {
        return false;  // OOM: 绝不释放调用方传入的 pData!
    }
    pNodeNew->pData = pData;
    pNodeNew->nData32 = nDataSize;
    pNodeNew->nDataType = (DUInt32)type;
    pNodeNew->pNext = pNode->pNext;
    pNode->pNext = pNodeNew;
    if (m_pTail == pNode) m_pTail = pNodeNew;
    m_nSize++;
    return true;
}

DSLinkNode* DSList::Find(const DVoid* pData) const
{
    DSLinkNode* pNode = m_pHead;
    while (pNode != nullptr)
    {
        if (pNode->pData == pData) break;
        pNode = pNode->pNext;
    }
    return pNode;
}

DSLinkNode* DSList::Find32(DUInt32 nData32) const
{
    DSLinkNode* pNode = m_pHead;
    while (pNode != nullptr)
    {
        if (pNode->nData32 == nData32) break;
        pNode = pNode->pNext;
    }
    return pNode;
}

DSLinkNode* DSList::FindAfter(const DSLinkNode* pNode, const DVoid* pData) const
{
    DSLinkNode* pCur = const_cast<DSLinkNode*>(pNode);
    while (pCur != nullptr)
    {
        if (pCur->pData == pData) break;
        pCur = pCur->pNext;
    }
    return pCur;
}

DSLinkNode* DSList::Find32After(DUInt32 nData32, const DSLinkNode* pStartAfter) const
{
    DSLinkNode* pNode = (pStartAfter == nullptr) ? m_pHead : pStartAfter->pNext;
    while (pNode != nullptr)
    {
        if (pNode->nData32 == nData32) break;
        pNode = pNode->pNext;
    }
    return pNode;
}

DStringA DSList::GetDumpString() const
{
    DStringA strRet, strTemp;
    for (DSLinkNode* pNode = m_pHead; pNode != NULL; pNode = pNode->pNext)
    {
        strTemp.Format("%llx->", (DUInt64)(DSizeT)pNode->pData);
        strRet += strTemp;
    }
    strRet += "nullptr\n";
    return strRet;
}

DVoid DSList::Dump() const
{
    DStringA strRet = GetDumpString();
    strRet.Print();
}

DVoid DSList::FreeList(DSList& list)
{
    // Clear 现在按 nDataType 释放 payload + 重置 head/tail/size, 与本函数
    // 语义完全一致 (历史上 Clear 不 free payload, 两者才分了家). 直接转调.
    list.Clear();
}


////////////////////////////////////////////////////////////////////////////////////////////////
// DKVList
// 加一个 DSLinkNode 用作头节点

DSLinkNode* DKVList::Create(DUInt32 listID)
{
    DSLinkNode* pHead = (DSLinkNode*)DALLOC(DSizeOf(DSLinkNode));
    if (pHead)
    {
        pHead->nDataType = listID;  // 链表ID
        pHead->pNext = nullptr;     // 指向第一个节点
        pHead->pData = nullptr;     // 指向最后一个节点 (O(1) tail)
        pHead->nData32 = 0;         // 保存链表大小
    }
    return pHead;
}

DBool DKVList::Add(DSLinkNode* pList, DUInt32 key, DVoid* pValue, DUInt32 nValueSize)
{
    if (pList == nullptr) return false;
    DSLinkNode* pNode = (DSLinkNode*)DALLOC(sizeof(DSLinkNode));
    if (pNode == nullptr) return false;

    // 普通节点：nData32 存 key（与 Find/Delete 检索字段一致），nDataType 存值的字节大小
    pNode->nData32 = key;
    pNode->pData = pValue;
    pNode->nDataType = nValueSize;
    pNode->pNext = nullptr;
    if (pList->pNext == nullptr) pList->pNext = pNode;
    if (pList->pData == nullptr)
    {
        pList->pData = pNode;
    }
    else
    {
        DSLinkNode* pTail = (DSLinkNode*)pList->pData;
        pTail->pNext = pNode;
        pList->pData = pNode;
    }
    pList->nData32++;  // head 节点的 nData32 维护链表大小
    return true;
}

DBool DKVList::Set(DSLinkNode* pList, DUInt32 key, DVoid* pValue, DUInt32 nValueSize)
{
    if (pList == nullptr) return false;
    DSLinkNode* pNode = pList->pNext;
    while (pNode != nullptr)
    {
        if (pNode->nData32 == key)
        {
            pNode->pData = pValue;
            pNode->nDataType = nValueSize;
            // 清理后续同名重复键, 保证键唯一并维护 tail 与计数
            DSLinkNode* pPrev = pNode;
            DSLinkNode* pDup = pNode->pNext;
            while (pDup != nullptr)
            {
                if (pDup->nData32 == key)
                {
                    DSLinkNode* pNext = pDup->pNext;
                    pPrev->pNext = pNext;
                    if (pList->pData == pDup)
                    {
                        pList->pData = pPrev;
                    }
                    DFREE(pDup);
                    if (pList->nData32 > 0) pList->nData32--;
                    pDup = pNext;
                }
                else
                {
                    pPrev = pDup;
                    pDup = pDup->pNext;
                }
            }
            return true;
        }
        pNode = pNode->pNext;
    }
    return Add(pList, key, pValue, nValueSize);
}

DBool DKVList::Remove(DSLinkNode* pList, DUInt32 key)
{
    if (pList == nullptr) return false;
    DBool removed = false;
    DSLinkNode* pPrev = pList;
    DSLinkNode* pNode = pList->pNext;
    while (pNode != nullptr)
    {
        if (pNode->nData32 == key)
        {
            DSLinkNode* pNext = pNode->pNext;
            pPrev->pNext = pNext;
            if (pList->pData == pNode)
            {
                pList->pData = (pPrev == pList) ? nullptr : pPrev;
            }
            DFREE(pNode);
            if (pList->nData32 > 0) pList->nData32--;
            removed = true;
            pNode = pNext;
        }
        else
        {
            pPrev = pNode;
            pNode = pNode->pNext;
        }
    }
    return removed;
}

DVoid DKVList::Delete(DSLinkNode* pList, DUInt32 key)
{
    (DVoid) Remove(pList, key);
}

DVoid DKVList::Clear(DSLinkNode* pList)
{
    if (pList == nullptr) return;
    DSLinkNode* pCur = pList->pNext;
    while (pCur != nullptr)
    {
        DSLinkNode* pNext = pCur->pNext;
        DFREE(pCur);
        pCur = pNext;
    }
    pList->pNext = nullptr;
    pList->pData = nullptr;
    pList->nData32 = 0;
}

DSLinkNode* DKVList::Find(const DSLinkNode* pList, DUInt32 key)
{
    if (pList == nullptr) return nullptr;
    DSLinkNode* pNode = pList->pNext;
    while (pNode != nullptr)
    {
        if (pNode->nData32 == key) break;
        pNode = pNode->pNext;
    }
    return pNode;
}

DVoid DKVList::Free(DSLinkNode* pList)
{
    DSLinkNode* pCur = pList;
    while (pCur != nullptr)
    {
        DSLinkNode* pNext = pCur->pNext;
        DFREE(pCur);
        pCur = pNext;
    }
}

DBool DKVList::IsEmpty(const DSLinkNode* pList)
{
    return (GetSize(pList) == 0);
}

DUInt32 DKVList::GetSize(const DSLinkNode* pList)
{
    if (pList == nullptr) return 0;  // 防空指针解引用 (审计)
    return pList->nData32;
}

// 双指针法 (Floyd's tortoise and hare) — slow 走 1 步, fast 走 2 步, 链表有环
// 则两者迟早相遇; 无环 fast 先到 NULL.
DBool DKVList::CheckCircle(const DSLinkNode* pList)
{
    if (pList == NULL) return false;
    const DSLinkNode* slow = pList;
    const DSLinkNode* fast = pList;
    while (fast != NULL && fast->pNext != NULL)
    {
        slow = slow->pNext;
        fast = fast->pNext->pNext;
        if (slow == fast) return true;  // 相遇 = 有环
    }
    return false;
}

// 狸猫换太子，把后面的内容挪到前面来，然后删后面的。
// 仅限无头结点的裸链 (警示详见 DList.h 声明处): 带 head 的链表用它会把
// head 的 tail 指针留成悬空、计数偏大 (台账 2.13) —— 那种删除请用 Delete(pList, key)。
DVoid DKVList::Delete(DSLinkNode* pNode)
{
    if (pNode == nullptr) return;
    DSLinkNode* pNext = pNode->pNext;
    if (pNext == nullptr)
    {
        // 最后一个节点没办法
        return;
    }
    else
    {
        pNode->nDataType = pNext->nDataType;
        pNode->pData = pNext->pData;
        pNode->nData32 = pNext->nData32;
        pNode->pNext = pNext->pNext;
        DFREE(pNext);
    }
}
