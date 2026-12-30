//
//  DSecretStore.cpp
//
#include "DSecretStore.h"
#include "Base/DAPI.h"
#include "Base/DAtomic.h"
#include "Base/DFile.h"
#include "Base/DProcess.h"
#include "Base/DStdLib.h"
#include "Base/DMemAlloc.h"
#include "Component/DFileMgr.h"

#if defined(BUILD_FOR_WINDOWS)
#include "WinExtra/DWinSecret.h"
#elif defined(BUILD_FOR_MAC)
// Keychain 是 macOS 上 DPAPI 的对偶: 密钥由系统保管、绑当前用户 (登录钥匙串)。
// Security.framework 是**纯 C API**, 所以这段能直接待在 .cpp 里, 不用走 OCBridge。
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>

// 钥匙串条目按 (service, account) 定位。service 固定, account 用调用方给的 path ——
// 这样 Win 那边"一个文件一个秘密"的用法在这边原样成立, 只是东西不落在那个文件里,
// 而是落在钥匙串里 (所以 Mac 上那个路径**不会**真的出现一个文件, 这是有意的:
// 落一份加密文件在磁盘上, 只是把同样的东西换个地方放, 没有额外好处)。
static const char* kSecretService = "Dream.SecretStore";

// 测试钩子 (_DSecretStoreMacUseTestKeychain) 设的一次性钥匙串; 平时是 NULL = 默认钥匙串 / 默认搜索列表。
// 文件式钥匙串 (SecKeychain*、kSecUseKeychain) 这套 API 标了弃用, 但指定"用哪一个钥匙串文件"只有它 —— 只在测试钩子
// 这条路上用, 生产路径 (s_testKeychain == NULL) 一个都不碰。
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static SecKeychainRef s_testKeychain = NULL;

// 给条目 / 查询字典补上"用哪个钥匙串" (拿走 base 的所有权): 平时原样; 测试钥匙串在时, 加条目用 kSecUseKeychain,
// 查和删用只含它的 kSecMatchSearchList —— 登录钥匙串里同名的条目碰不到, 反过来也一样。
static CFDictionaryRef _WithKeychain(CFDictionaryRef base, DBool forAdd)
{
    if (s_testKeychain == NULL || base == NULL) return base;
    CFMutableDictionaryRef m = CFDictionaryCreateMutableCopy(NULL, 0, base);
    CFRelease(base);
    if (m == NULL) return NULL;
    if (forAdd)
        CFDictionarySetValue(m, kSecUseKeychain, s_testKeychain);
    else
    {
        const void* one[] = { s_testKeychain };
        CFArrayRef list = CFArrayCreate(NULL, one, 1, &kCFTypeArrayCallBacks);
        if (!list)
        {
            CFRelease(m);
            return NULL;
        }
        CFDictionarySetValue(m, kSecMatchSearchList, list);
        CFRelease(list);
    }
    return m;
}

// 测试用 (不进 DSecretStore.h, 测试里 extern 一次): 在 path 建一个一次性的钥匙串文件 (建好就是解锁的), 之后
// Save / Load / Erase 都只对它; 传 path = NULL 删掉它、回到默认钥匙串。不改默认钥匙串、不进钥匙串搜索列表。
// 为什么要有: CI 的 Mac mini 上登录钥匙串没解锁, DTestSecretStore 在那儿以前只能验"存不下时失败得干净",
// 钥匙串这条路 CI 从没跑过 (台账 2.3)。
DBool _DSecretStoreMacUseTestKeychain(DCStr path, DCStr password)
{
    if (s_testKeychain != NULL)
    {
        SecKeychainDelete(s_testKeychain);  // 连文件一起删
        CFRelease(s_testKeychain);
        s_testKeychain = NULL;
    }
    if (path == NULL) return true;
    const char* pw = password ? password : "";
    SecKeychainRef kc = NULL;
    OSStatus st = SecKeychainCreate(path, (UInt32)DStdLib::strlen(pw), pw, false, NULL, &kc);
    if (st != errSecSuccess || kc == NULL) return false;
    s_testKeychain = kc;
    return true;
}
#pragma clang diagnostic pop

static DBool _KeychainDelete(DCStr account)
{
    CFStringRef svc = CFStringCreateWithCString(NULL, kSecretService, kCFStringEncodingUTF8);
    CFStringRef acc = CFStringCreateWithCString(NULL, account, kCFStringEncodingUTF8);
    if (!svc || !acc) { if (svc) CFRelease(svc); if (acc) CFRelease(acc); return false; }
    const void* keys[] = { kSecClass, kSecAttrService, kSecAttrAccount };
    const void* vals[] = { kSecClassGenericPassword, svc, acc };
    CFDictionaryRef q = _WithKeychain(
        CFDictionaryCreate(NULL, keys, vals, 3, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks),
        false);
    OSStatus st = q ? SecItemDelete(q) : errSecParam;
    if (q) CFRelease(q);
    CFRelease(svc); CFRelease(acc);
    return (st == errSecSuccess || st == errSecItemNotFound);
}
#elif defined(BUILD_FOR_LINUX)
// Secret Service (gnome-keyring / KWallet / KeePassXC), 实现在 DSecretStoreLinux.cpp。跟 Mac 一样东西在钥匙串里,
// path 只当条目的 account, 不落文件。
extern DBool _DSecretLinuxAvailable();
extern DBool _DSecretLinuxSave(DCStr key, DCStr secret);
extern DBool _DSecretLinuxLoad(DCStr key, DStringA& out);
extern DBool _DSecretLinuxErase(DCStr key);
#endif

DBool DSecretStore::IsAvailable()
{
#if defined(BUILD_FOR_WINDOWS) || defined(BUILD_FOR_MAC)
    return true;
#elif defined(BUILD_FOR_LINUX)
    return _DSecretLinuxAvailable();  // 编进了不等于有: 要会话总线上有 Secret Service
#else
    return false;
#endif
}

DBool DSecretStore::Save(DCStr path, DCStr secret)
{
    if (!path || path[0] == '\0' || !secret) return false;
#if defined(BUILD_FOR_WINDOWS)
    DSizeT slen = DStdLib::strlen(secret);
    if (slen == 0 || slen > 64 * 1024) return false;
    DBuffer enc;
    if (!DWinSecret::Protect((const DByte*)secret, (DInt32)slen, "Dream secret", enc)) return false;
    DStringA tmpPath;
    DFile f;
    DBool opened = false;
    static DAtomInt32 s_secretTmpSeq = 0;
    const DUInt32 pid = DProcess::GetPID();
    for (DInt32 attempt = 0; attempt < 8; ++attempt)
    {
        DByte rnd[8] = { 0 };
        DUInt64 rndVal = 0;
        if (DBaseAPI::SecureRandom(rnd, 8))
        {
            DStdLib::memcpy(&rndVal, rnd, sizeof(rndVal));
        }
        else
        {
            rndVal = DBaseAPI::MonotonicNs() ^ ((DUInt64)(DUInt32)DAtomFetchAdd32(&s_secretTmpSeq, 1) << 32);
        }
        DChar suffix[48];
        DStdLib::snprintf(suffix, (DInt32)sizeof(suffix), ".tmp.%u.%016llx", (unsigned)pid, (unsigned long long)rndVal);
        tmpPath = DStringA(path) + suffix;
        if (f.OpenFileWrite(tmpPath.GetStr(), DFILE_CREATE_NEW))
        {
            opened = true;
            break;
        }
    }
    if (!opened) return false;
    DInt32 wrote = 0;
    DBool ok = f.Write(enc, &wrote) && wrote == (DInt32)enc.GetSize();
    if (ok) ok = f.Flush();
    f.Close();
    if (!ok || !DFile::Rename(tmpPath.GetStr(), path))
    {
        DFileMgr::DelFile(tmpPath.GetStr());
        return false;
    }
    return true;
#elif defined(BUILD_FOR_MAC)
    DSizeT slen = DStdLib::strlen(secret);
    if (slen == 0 || slen > 64 * 1024) return false;

    CFStringRef svc = CFStringCreateWithCString(NULL, kSecretService, kCFStringEncodingUTF8);
    CFStringRef acc = CFStringCreateWithCString(NULL, path, kCFStringEncodingUTF8);
    CFDataRef val = CFDataCreate(NULL, (const UInt8*)secret, (CFIndex)slen);
    if (!svc || !acc || !val)
    { if (svc) CFRelease(svc); if (acc) CFRelease(acc); if (val) CFRelease(val); return false; }

    // Try atomic in-place SecItemUpdate first so failures never destroy an existing secret.
    const void* qKeys[] = { kSecClass, kSecAttrService, kSecAttrAccount };
    const void* qVals[] = { kSecClassGenericPassword, svc, acc };
    CFDictionaryRef query = _WithKeychain(
        CFDictionaryCreate(NULL, qKeys, qVals, 3, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks),
        false);
    const void* uKeys[] = { kSecValueData };
    const void* uVals[] = { val };
    CFDictionaryRef attrsToUpdate =
        CFDictionaryCreate(NULL, uKeys, uVals, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    OSStatus st = (query && attrsToUpdate) ? SecItemUpdate(query, attrsToUpdate) : errSecParam;
    if (query) CFRelease(query);
    if (attrsToUpdate) CFRelease(attrsToUpdate);

    if (st == errSecItemNotFound)
    {
        const void* keys[] = { kSecClass, kSecAttrService, kSecAttrAccount, kSecValueData, kSecAttrAccessible };
        // ThisDeviceOnly: 不进 iCloud 钥匙串。刷新令牌是绑这台设备的, 同步到别的
        // 设备上既没用也是多一份暴露面。
        const void* vals[] = { kSecClassGenericPassword, svc, acc, val,
                               kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly };
        CFDictionaryRef item = _WithKeychain(
            CFDictionaryCreate(NULL, keys, vals, 5, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks),
            true);
        st = item ? SecItemAdd(item, NULL) : errSecParam;
        if (item) CFRelease(item);
    }
    CFRelease(svc); CFRelease(acc); CFRelease(val);
    return st == errSecSuccess;
#elif defined(BUILD_FOR_LINUX)
    DSizeT slen = DStdLib::strlen(secret);
    if (slen == 0 || slen > 64 * 1024) return false;
    return _DSecretLinuxSave(path, secret);
#else
    (void)path; (void)secret;
    return false;
#endif
}

DBool DSecretStore::Load(DCStr path, DStringA& out)
{
    if (!path || path[0] == '\0') return false;
#if defined(BUILD_FOR_WINDOWS)
    DFile f;
    if (!f.OpenFileRead(path)) return false;
    DInt64 sz = f.GetSize();
    if (sz <= 0 || sz > 68 * 1024)
    {
        f.Close();
        return false;
    }
    DBuffer raw = f.Read((DInt32)sz);
    f.Close();
    DBuffer dec;
    if (!DWinSecret::Unprotect(raw.GetBuf(), (DInt32)raw.GetSize(), dec)) return false;
    if (dec.GetSize() <= 0 || dec.GetBuf() == NULL) return false;
    if (dec.GetSize() > 64 * 1024)
    {
        dec.SecureWipe();
        return false;
    }
    const DChar* p = (const DChar*)dec.GetBuf();
    for (DInt32 i = 0; i < (DInt32)dec.GetSize(); i++)
    {
        if (p[i] == 0)
        {
            dec.SecureWipe();
            return false;
        }
    }
    // 存进去的是不带结尾 0 的字符串, 这里按长度还原
    DInt32 expectedLen = (DInt32)dec.GetSize();
    DChar* tmp = (DChar*)DMemAlloc::DAlloc_R((DUInt32)(expectedLen + 1));
    if (!tmp)
    {
        dec.SecureWipe();
        return false;
    }
    DStdLib::memcpy(tmp, dec.GetBuf(), (DSizeT)expectedLen);
    tmp[expectedLen] = 0;
    out = DStringA(tmp);
    DSecureZero(tmp, (DSizeT)expectedLen);  // 明文不留在堆上
    dec.SecureWipe();                       // DPAPI 解出缓冲也安全擦除
    DMemAlloc::DFree_R(tmp);
    return out.GetDataLength() == expectedLen;
#elif defined(BUILD_FOR_MAC)
    CFStringRef svc = CFStringCreateWithCString(NULL, kSecretService, kCFStringEncodingUTF8);
    CFStringRef acc = CFStringCreateWithCString(NULL, path, kCFStringEncodingUTF8);
    if (!svc || !acc) { if (svc) CFRelease(svc); if (acc) CFRelease(acc); return false; }
    const void* keys[] = { kSecClass, kSecAttrService, kSecAttrAccount,
                           kSecReturnData, kSecMatchLimit };
    const void* vals[] = { kSecClassGenericPassword, svc, acc,
                           kCFBooleanTrue, kSecMatchLimitOne };
    CFDictionaryRef q = _WithKeychain(
        CFDictionaryCreate(NULL, keys, vals, 5, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks),
        false);
    CFTypeRef found = NULL;
    OSStatus st = q ? SecItemCopyMatching(q, &found) : errSecParam;
    if (q) CFRelease(q);
    CFRelease(svc); CFRelease(acc);
    if (st != errSecSuccess || !found) { if (found) CFRelease(found); return false; }

    CFDataRef data = (CFDataRef)found;
    CFIndex n = CFDataGetLength(data);
    if (n <= 0 || n > 64 * 1024) { CFRelease(found); return false; }
    const UInt8* rawPtr = CFDataGetBytePtr(data);
    if (!rawPtr)
    {
        CFRelease(found);
        return false;
    }
    for (CFIndex i = 0; i < n; i++)
    {
        if (rawPtr[i] == 0)
        {
            CFRelease(found);
            return false;
        }
    }
    DChar* tmp = (DChar*)DMemAlloc::DAlloc_R((DUInt32)(n + 1));
    if (!tmp) { CFRelease(found); return false; }
    DStdLib::memcpy(tmp, rawPtr, (DSizeT)n);
    tmp[n] = 0;
    out = DStringA(tmp, (DInt32)n);
    DSecureZero(tmp, (DSizeT)n);  // 明文不留在堆上
    DMemAlloc::DFree_R(tmp);
    CFRelease(found);
    return out.GetDataLength() == (DInt32)n;
#elif defined(BUILD_FOR_LINUX)
    return _DSecretLinuxLoad(path, out);
#else
    (void)path; (void)out;
    return false;
#endif
}

DBool DSecretStore::Erase(DCStr path)
{
    if (!path || path[0] == '\0') return false;
#if defined(BUILD_FOR_MAC) || defined(BUILD_FOR_LINUX)
        // Mac / Linux 上东西在钥匙串里, 那个路径通常根本没有文件。两边都清一下:
        // 万一是从别的实现迁移过来的, 磁盘上可能真有一份。
#if defined(BUILD_FOR_MAC)
    DBool kc = _KeychainDelete(path);
#else
    DBool kc = _DSecretLinuxErase(path);
#endif
    if (DFileMgr::Exists(path)) return DFileMgr::DelFile(path) && kc;
    return kc;
#else
    if (!DFileMgr::Exists(path)) return true;
    return DFileMgr::DelFile(path);
#endif
}
