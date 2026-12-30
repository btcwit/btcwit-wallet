//
//  LPSelfTest.cpp — App 自检的临时数据目录 (见 LPSelfTest.h)
//

#include "core/support/LPSelfTest.h"
#include "Base/DAPI.h"
#include "Base/DPath.h"
#include "Base/DProcess.h"
#include "Base/DStdLib.h"
#include "Base/DNumConv.h"
#include "Component/DDirScan.h"
#include "Component/DFileMgr.h"
#include "Data/Array/DArray.h"

#if defined(BUILD_FOR_MAC)
extern DBool _DSecretStoreMacUseTestKeychain(DCStr path, DCStr password);
#elif defined(BUILD_FOR_LINUX)
extern DVoid _DSecretStoreLinuxSetBusAddress(const char* addr);
#endif

// 当前沙箱 (空串 = 不在沙箱里)。静态字符数组, 没有构造函数, 不依赖全局对象的构造顺序。
static DChar g_box[1024];

// DDirScan 回调: 记下一个直接子项, 编码成 "D:名字" (普通目录) / "L:名字" (重解析点: junction / symlink) / "F:名字"
static DBool _OnKid(const DDirEntry* e, DVoid* ud)
{
    DStringA k(e->isReparse ? "L:" : (e->isDir ? "D:" : "F:"));
    k += e->name;
    ((DArray*)ud)->AddStringA(k);
    return true;
}

// 删掉 dir 整棵树。先把直接子项列全再动手 (边扫边删会搅乱目录枚举); 普通目录递归, 重解析点只删链接本身 ——
// POSIX 上 unlink 删的就是链接 (lstat 看到的是链接, DDirScan 不会把它当目录), Windows 的目录 junction 用
// RemoveDirectory 删掉的也只是 junction, 都不会进到沙箱外面去。
static DVoid _RmTree(const DStringA& dir)
{
    DArray* kids = DArray::CreateDArray();
    if (kids == NULL) return;
    DDirScan scan;
    scan.SetMaxDepth(1);  // 只要直接子项; 往下由这里自己递归 (链接不进去)
    scan.Run(dir.GetStr(), _OnKid, kids);
    for (DUInt32 i = 0; i < kids->GetSize(); i++)
    {
        DStringA k = kids->GetStringA(i);
        if (k.GetDataLength() < 2) continue;
        DStringA path = DPath::Join(dir, DStringA(k.GetStr() + 2));
        if (k.GetStr()[0] == 'D')
            _RmTree(path);
        else if (k.GetStr()[0] == 'L')
        {
            if (!DFileMgr::DelFile(path.GetStr())) DFileMgr::DelDir(path.GetStr());
        }
        else
            DFileMgr::DelFile(path.GetStr());
    }
    kids->Release();
    DFileMgr::DelDir(dir.GetStr());
}

DStringA LPSelfTest::BeginSandbox(DCStr app)
{
    if (g_box[0]) return DStringA(g_box);
    DStringA leaf;
    if (app && app[0])
    {
        for (DCStr p = app; *p && leaf.GetDataLength() < 48; ++p)
        {
            DChar c = *p;
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-')
                leaf += c;
            else
                leaf += '_';
        }
    }
    if (leaf.IsEmpty()) leaf = "app";
    leaf += "_selftest_";
    leaf += DNumConv::UInt32toString(DProcess::GetPID()).GetStr();
    DByte rnd[4] = { 0 };
    if (DBaseAPI::SecureRandom(rnd, sizeof(rnd)))
    {
        static const DChar kHex[] = "0123456789abcdef";
        DChar suffix[10];
        suffix[0] = '_';
        for (DInt32 i = 0; i < 4; ++i)
        {
            suffix[1 + i * 2] = kHex[(rnd[i] >> 4) & 0x0F];
            suffix[2 + i * 2] = kHex[rnd[i] & 0x0F];
        }
        suffix[9] = 0;
        leaf += suffix;
    }
    DStringA box = DPath::Join(DPath::GetTempDir(), leaf);
    if ((DSizeT)box.GetDataLength() >= sizeof(g_box)) return DStringA();
    DFileStat st;
    if (DBaseAPI::FileLStatByPath(box.GetStr(), &st))
    {
        if (st.isLink)
        {
            if (!DFileMgr::DelFile(box.GetStr())) DFileMgr::DelDir(box.GetStr());
        }
        else
        {
            _RmTree(box);  // 同一个 pid 上次跑剩的 (pid 会复用) 先清掉
        }
    }
    if (!DFileMgr::MakeDir(box.GetStr()) || !DFileMgr::IsDir(box.GetStr())) return DStringA();
    if (!DPath::SetAppDataDirOverride(box.GetStr()))
    {
        DFileMgr::DelDir(box.GetStr());
        return DStringA();
    }
#if defined(BUILD_FOR_MAC)
    // 隔离 macOS Keychain 到沙箱内的一次性解锁钥匙串文件, 既不污染用户登录钥匙串, 也避免 headless CI 登录钥匙串未解锁导致存取失败。
    DStringA kc = DPath::Join(box, DStringA("selftest.keychain-db"));
    (DVoid) _DSecretStoreMacUseTestKeychain(kc.GetStr(), "lpselftest");
#elif defined(BUILD_FOR_LINUX)
    // 隔离 Linux Secret Service 会话总线, 既不污染用户桌面钥匙串, 也避免 headless CI 碰到锁定的 gnome-keyring 挂起等密码框超时。
    _DSecretStoreLinuxSetBusAddress("unix:path=/nonexistent/dream-selftest-bus");
#endif
    DStdLib::memcpy(g_box, box.GetStr(), (DSizeT)box.GetDataLength() + 1);
    return box;
}

DBool LPSelfTest::EndSandbox()
{
    if (!g_box[0]) return true;
    DStringA box(g_box);
    g_box[0] = 0;
#if defined(BUILD_FOR_MAC)
    (DVoid) _DSecretStoreMacUseTestKeychain(NULL, NULL);
#elif defined(BUILD_FOR_LINUX)
    _DSecretStoreLinuxSetBusAddress(NULL);
#endif
    DPath::SetAppDataDirOverride(NULL);
    _RmTree(box);
    return !DFileMgr::Exists(box.GetStr());
}

DStringA LPSelfTest::Current()
{
    return DStringA(g_box);
}
