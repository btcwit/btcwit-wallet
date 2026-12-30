//
//  DSecretStoreLinux.cpp — DSecretStore 的 Linux 后端: freedesktop Secret Service (D-Bus 上的 org.freedesktop.secrets)。
//
//  Secret Service 是 Linux 桌面上 DPAPI / 钥匙串的对偶: GNOME 的 gnome-keyring、KDE 的 KWallet (5.97 起)、KeePassXC
//  都实现它, 密钥由它们保管、跟登录会话一起解锁。我们不链 libsecret —— 在会话总线上直接说协议, 走自研的
//  Net/Protocol/DDBus。
//
//  跟 Mac 一样, 东西不落在调用方给的 path 上, 而是一个条目: 属性 xdg:schema = org.dream.SecretStore、
//  service = Dream.SecretStore、account = path (同钥匙串的 service / account)。
//
//  === 协议 (org.freedesktop.Secret.*) ===
//    Service.OpenSession(DH 算法, v ay 公钥) → (v ay 服务端公钥, o 会话)。
//    秘密用 (o 会话, ay 参数, ay 值, s 内容类型) 结构传。
//    Collection.CreateItem(a{sv} 属性, 秘密, b 覆盖) → (o 条目, o 提示), 发给**别名路径**
//      /org/freedesktop/secrets/aliases/default (同 libsecret —— gnome-keyring 在还没设过 default 别名时也把它
//      映射到 login 集合, ReadAlias("default") 这时却回 "/", 所以不先查别名)。
//      回 IsLocked: 解锁默认集合 (ReadAlias 拿真路径, 拿不到就用别名路径) 再试一次。
//      回 NoSuchObject: 没有默认集合 (新装的系统 / 没接 PAM 的登录), 同 libsecret 用
//      Service.CreateCollection(a{sv} 属性, s 别名 "default") → (o 集合, o 提示) 建一个 (桌面弹"给新钥匙串设密码"
//      的框) 再试一次。
//    Service.Unlock(ao) → (ao 已解锁, o 提示): 提示不是 "/" 就调 Prompt.Prompt(""), 等提示路径上的
//      Prompt.Completed(b 被取消, v 结果) 信号 —— 桌面这时弹"解锁钥匙串"的密码框, 所以等得比较久。
//    Service.SearchItems(a{ss}) → (ao 已解锁, ao 锁着的); Service.GetSecrets(ao, o 会话) → a{o 秘密}。
//    Item.Delete() → o 提示。
//
//  === 传输 ===
//    优先 dh-ietf1024-sha256-aes128-cbc-pkcs7 (Secret Service §7.3): RFC2409 第二组 DH +
//    HKDF-SHA256 + AES128-CBC / PKCS7, 每次写独立随机 IV。校验对端公钥范围 / 子群与返回的会话、填充。
//    只有服务明确回 org.freedesktop.DBus.Error.NotSupported 才兼容 plain; 其他错误不会降级。
//    plain 兼容模式的秘密仍在总线上明文传输。DH 模式擦除本地密钥、共享秘密和明文临时缓冲;
//    plain 的 D-Bus 消息缓冲仍沿用 DDBus 的生命周期。
//
//  === 同步 ===
//    跟 Win / Mac 一样是阻塞调用。要解锁时会等用户在桌面的密码框里操作, 最多 kPromptMs。没有会话总线 / 没有
//    Secret Service (连不上、ServiceUnknown) 就失败 —— **不退化成明文文件**。
//
//  测试钩子 (不进 DSecretStore.h): _DSecretStoreLinuxSetBusAddress —— 连私有总线, 测试绝不碰用户的钥匙串。
//

#include "DConfig.h"
#if defined(BUILD_FOR_LINUX)

#include "DTypes.h"
#include "Base/DString.h"
#include "Base/DStdLib.h"
#include "Base/DMemAlloc.h"
#include "Base/DAPI.h"
#include "Crypt/Cipher/Sym/DSymCrypt.h"
#include "Crypt/Misc/DSecretServiceDH.h"
#include "Net/Protocol/DDBus.h"

static const char* kSecDest = "org.freedesktop.secrets";
static const char* kSecPath = "/org/freedesktop/secrets";
static const char* kIfService = "org.freedesktop.Secret.Service";
static const char* kDefaultAlias = "/org/freedesktop/secrets/aliases/default";
static const DUInt32 kCallMs = 10000;     // 第一次调用可能要把 gnome-keyring 按需拉起来
static const DUInt32 kPromptMs = 120000;  // 等用户在解锁框里输密码
static const DInt32 kMaxItems = 8;  // 同一 account 的条目 (正常只有一个; 别的程序写了重复的也一并处理)
static const DInt32 kMaxSecret = 64 * 1024;
static const char* kSecDh = "dh-ietf1024-sha256-aes128-cbc-pkcs7";

static DStringA _g_secretBus;  // 测试钩子: 非空就连这个地址, 不连会话总线

DVoid _DSecretStoreLinuxSetBusAddress(const char* addr)
{
    _g_secretBus = addr ? DStringA(addr) : DStringA();
}

namespace
{
struct _SecConn
{
    DDBusConnection c;
    DStringA session;  // OpenSession 给的会话路径; 空 = 没开
    DBool encrypted = false;
    DByte key[16] = {};
    _SecConn() = default;
    ~_SecConn()
    {
        DSecureZero(key, sizeof(key));
    }
    D_DISALLOW_COPY_AND_ASSIGN(_SecConn)
};

struct _SecSensitiveBuffer
{
    DBuffer bytes;
    _SecSensitiveBuffer() = default;
    ~_SecSensitiveBuffer()
    {
        bytes.SecureWipe();
    }
    D_DISALLOW_COPY_AND_ASSIGN(_SecSensitiveBuffer)
};

struct _SecDhBytes
{
    DByte exponent[32] = {};
    _SecDhBytes() = default;
    ~_SecDhBytes()
    {
        DSecureZero(this, sizeof(*this));
    }
    D_DISALLOW_COPY_AND_ASSIGN(_SecDhBytes)
};
}  // namespace

static DVoid _SecWriteBytes(DDBusWriter& w, const DByte* bytes, DInt32 len)
{
    w.BeginArray("y");
    for (DInt32 i = 0; i < len; ++i)
        w.Byte(bytes[i]);
    w.EndArray();
}

static DBool _SecReadBytes(DDBusReader& r, DBuffer& bytes, DInt32 max, DInt32& len)
{
    len = 0;
    if (!r.EnterArray()) return false;
    DBool ok = bytes.Reserve(max);
    while (ok && r.PeekType() == 'y')
    {
        DUInt8 b;
        if (len == max || !r.Byte(&b))
        {
            ok = false;
            break;
        }
        bytes.GetBuf()[len++] = b;
    }
    return r.Leave() && ok;
}

static DBool _SecEncode(_SecConn& s, DCStr secret, DBuffer& payload, DByte iv[16], DInt32& ivLen)
{
    DInt32 len = (DInt32)DStdLib::strlen(secret);
    if (len <= 0 || len > kMaxSecret) return false;
    ivLen = s.encrypted ? 16 : 0;
    DInt32 size = s.encrypted ? (len / 16 + 1) * 16 : len;
    if (!payload.Reserve(size)) return false;
    if (!s.encrypted)
    {
        DMemCopy(payload.GetBuf(), size, secret, len);
        return true;
    }
    if (!DBaseAPI::SecureRandom(iv, 16)) return false;
    _SecSensitiveBuffer plain;
    if (!plain.bytes.Reserve(size)) return false;
    DMemCopy(plain.bytes.GetBuf(), size, secret, len);
    for (DInt32 i = len; i < size; ++i)
        plain.bytes.GetBuf()[i] = (DByte)(size - len);
    DByte workingIv[16];
    DMemCopy(workingIv, sizeof(workingIv), iv, 16);
    DSymCrypt::AES128_Encrypt(plain.bytes.GetBuf(), size, payload.GetBuf(), workingIv, s.key);
    return true;
}

static DBool _SecDecode(_SecConn& s, const DBuffer& params, DInt32 paramLen, DBuffer& payload, DInt32 payloadLen,
                        DStringA& out)
{
    if (payloadLen <= 0) return false;
    _SecSensitiveBuffer plain;
    if (!plain.bytes.Reserve(payloadLen)) return false;
    DInt32 len = payloadLen;
    if (s.encrypted)
    {
        if (paramLen != 16 || payloadLen % 16 || payloadLen > kMaxSecret + 16) return false;
        DByte iv[16];
        DMemCopy(iv, sizeof(iv), params.GetBuf(), 16);
        DSymCrypt::AES128_Decrypt(payload.GetBuf(), payloadLen, plain.bytes.GetBuf(), iv, s.key);
        DInt32 pad = plain.bytes.GetBuf()[payloadLen - 1];
        if (pad < 1 || pad > 16) return false;
        for (DInt32 i = 0; i < pad; ++i)
            if (plain.bytes.GetBuf()[payloadLen - 1 - i] != pad) return false;
        len -= pad;
    }
    else
    {
        if (paramLen != 0) return false;
        DMemCopy(plain.bytes.GetBuf(), payloadLen, payload.GetBuf(), payloadLen);
    }
    if (len <= 0 || len > kMaxSecret) return false;
    for (DInt32 i = 0; i < len; ++i)
        if (plain.bytes.GetBuf()[i] == 0) return false;
    out = DStringA((DCStr)plain.bytes.GetBuf(), len);
    return out.GetDataLength() == len;
}

static DBool _SecConnect(DDBusConnection& c)
{
    return _g_secretBus.IsEmpty() ? c.ConnectSession(3000) : c.Connect(_g_secretBus, 3000);
}

// 调方法, 只有 METHOD_RETURN 算成功 (ERROR / 超时 / 断线都失败)
static DBool _SecCall(_SecConn& s, DDBusMessage& call, DDBusMessage* reply, DUInt32 ms = kCallMs)
{
    if (!s.c.Call(call, reply, ms)) return false;
    return reply->type == DDBUS_MSG_METHOD_RETURN;
}

static DVoid _SecAttrs(DDBusWriter& w, DCStr key)
{
    w.BeginArray("{ss}");
    w.BeginDictEntry();
    w.String("xdg:schema");
    w.String("org.dream.SecretStore");
    w.EndDictEntry();
    w.BeginDictEntry();
    w.String("service");
    w.String("Dream.SecretStore");
    w.EndDictEntry();
    w.BeginDictEntry();
    w.String("account");
    w.String(key);
    w.EndDictEntry();
    w.EndArray();
}

static DBool _SecOpenPlain(_SecConn& s)
{
    DDBusMessage call = DDBusMessage::MethodCall(kSecDest, kSecPath, kIfService, "OpenSession");
    DDBusWriter w;
    w.String("plain");
    w.BeginVariant("s");
    w.String("");
    w.EndVariant();
    call.SetBody(w);
    DDBusMessage reply;
    if (!_SecCall(s, call, &reply)) return false;
    DDBusReader r;
    reply.BodyReader(&r);
    r.Skip();  // v 算法输出 (plain 为空)
    if (!r.ObjectPath(&s.session) || s.session.IsEmpty() || s.session == "/") return false;
    return true;
}

static DBool _SecOpenDh(_SecConn& s, DBool& unsupported)
{
    unsupported = false;
    _SecDhBytes material;
    if (!DBaseAPI::SecureRandom(material.exponent, sizeof(material.exponent))) return false;
    material.exponent[0] |= 0x80;  // 固定为 256 位且 >1, 远小于 p。
    DByte publicBytes[128];
    if (!_DSecretServiceDhPublic(material.exponent, publicBytes)) return false;
    DDBusMessage call = DDBusMessage::MethodCall(kSecDest, kSecPath, kIfService, "OpenSession");
    DDBusWriter w;
    w.String(kSecDh);
    w.BeginVariant("ay");
    _SecWriteBytes(w, publicBytes, sizeof(publicBytes));
    w.EndVariant();
    if (!call.SetBody(w)) return false;
    DDBusMessage reply;
    if (!s.c.Call(call, &reply, kCallMs)) return false;
    if (reply.type == DDBUS_MSG_ERROR)
    {
        unsupported = reply.errorName == "org.freedesktop.DBus.Error.NotSupported";
        return false;
    }
    if (reply.type != DDBUS_MSG_METHOD_RETURN) return false;
    DDBusReader r;
    reply.BodyReader(&r);
    DStringA sig;
    DBuffer peer;
    DInt32 peerLen = 0;
    if (!r.EnterVariant(&sig)) return false;
    DBool good = sig == "ay" && _SecReadBytes(r, peer, 256, peerLen);
    if (!r.Leave() || !r.ObjectPath(&s.session) || s.session.IsEmpty() || s.session == "/") return false;
    if (!good || peerLen == 0 || !_DSecretServiceDhKey(material.exponent, peer.GetBuf(), peerLen, s.key)) return false;
    s.encrypted = true;
    return true;
}

static DBool _SecAvailable(DDBusConnection& c)
{
    DBool has = false;
    if (c.NameHasOwner(kSecDest, &has) && has) return true;
    // 没人占着名字: 可能是按需激活的 (gnome-keyring 常这样), 看总线的可激活名单
    DDBusMessage call = DDBusMessage::MethodCall("org.freedesktop.DBus", "/org/freedesktop/DBus",
                                                 "org.freedesktop.DBus", "ListActivatableNames");
    DDBusMessage reply;
    if (!c.Call(call, &reply, 3000) || reply.type != DDBUS_MSG_METHOD_RETURN) return false;
    DDBusReader r;
    reply.BodyReader(&r);
    if (!r.EnterArray()) return false;
    while (r.PeekType() == 's')
    {
        DStringA name;
        if (!r.String(&name)) return false;
        if (name == kSecDest) return true;
    }
    return false;
}

static DBool _SecOpen(_SecConn& s)
{
    if (!_SecConnect(s.c) || !_SecAvailable(s.c)) return false;
    DBool unsupported = false;
    if (_SecOpenDh(s, unsupported)) return true;
    // 只允许明确的算法不支持降级; 超时、坏公钥和畸形回复都失败, 不发送明文秘密。
    return unsupported && _SecOpenPlain(s);
}

static DVoid _SecClose(_SecConn& s)
{
    if (!s.session.IsEmpty())
    {
        DDBusMessage call =
            DDBusMessage::MethodCall(kSecDest, s.session.GetStr(), "org.freedesktop.Secret.Session", "Close");
        DDBusMessage reply;
        s.c.Call(call, &reply, 2000);
        s.session = DStringA();
    }
    s.c.Close();
    DSecureZero(s.key, sizeof(s.key));
    s.encrypted = false;
}

// 读一个 ao 到 out[] (最多 kMaxItems 个), 返个数; 读坏返 -1
static DInt32 _SecReadPaths(DDBusReader& r, DStringA* out)
{
    if (!r.EnterArray()) return -1;
    DInt32 n = 0;
    while (r.PeekType() == 'o')
    {
        DStringA p;
        if (!r.ObjectPath(&p)) return -1;
        if (n < kMaxItems) out[n++] = p;
    }
    r.Leave();
    return n;
}

// 走一遍提示: "/" = 不用提示, 直接算成; 否则先订 Completed 再调 Prompt, 等信号。用户取消 / 超时返 false
static DBool _SecPrompt(_SecConn& s, const DStringA& prompt)
{
    if (prompt.IsEmpty() || prompt == "/") return true;
    DStringA rule =
        DStringA("type='signal',interface='org.freedesktop.Secret.Prompt',member='Completed',path='") + prompt + "'";
    if (!s.c.AddMatch(rule.GetStr())) return false;
    DDBusMessage call = DDBusMessage::MethodCall(kSecDest, prompt.GetStr(), "org.freedesktop.Secret.Prompt", "Prompt");
    DDBusWriter w;
    w.String("");  // 父窗口 id: 没有
    call.SetBody(w);
    DDBusMessage reply;
    if (!_SecCall(s, call, &reply)) return false;
    DUInt64 end = DBaseAPI::MonotonicMs() + kPromptMs;
    while (DBaseAPI::MonotonicMs() < end)
    {
        DDBusMessage m;
        DInt32 rr = s.c.Read(&m, 1000);
        if (rr < 0) return false;
        if (rr == 0) continue;
        if (m.type != DDBUS_MSG_SIGNAL || m.member != "Completed" || m.path != prompt) continue;
        DDBusReader r;
        m.BodyReader(&r);
        DBool dismissed = true;
        if (!r.Bool(&dismissed)) return false;
        return !dismissed;
    }
    return false;
}

// 建默认集合 (别名 default; 可能要走提示)
static DBool _SecCreateDefault(_SecConn& s)
{
    DDBusMessage call = DDBusMessage::MethodCall(kSecDest, kSecPath, kIfService, "CreateCollection");
    DDBusWriter w;
    w.BeginArray("{sv}");
    w.BeginDictEntry();
    w.String("org.freedesktop.Secret.Collection.Label");
    w.BeginVariant("s");
    w.String("Default keyring");
    w.EndVariant();
    w.EndDictEntry();
    w.EndArray();
    w.String("default");
    call.SetBody(w);
    DDBusMessage reply;
    if (!_SecCall(s, call, &reply)) return false;
    DDBusReader r;
    reply.BodyReader(&r);
    DStringA created, prompt;
    if (!r.ObjectPath(&created) || !r.ObjectPath(&prompt)) return false;
    if (prompt == "/") return !created.IsEmpty() && created != "/";
    return _SecPrompt(s, prompt);
}

// 默认集合的真路径 (解锁要用); 没设 default 别名时用别名路径
static DStringA _SecDefaultPath(_SecConn& s)
{
    DDBusMessage call = DDBusMessage::MethodCall(kSecDest, kSecPath, kIfService, "ReadAlias");
    DDBusWriter w;
    w.String("default");
    call.SetBody(w);
    DDBusMessage reply;
    DStringA coll;
    if (_SecCall(s, call, &reply))
    {
        DDBusReader r;
        reply.BodyReader(&r);
        r.ObjectPath(&coll);
    }
    return (coll.IsEmpty() || coll == "/") ? DStringA(kDefaultAlias) : coll;
}

// 解锁 objs[0..n); 不用解锁 / 解锁成了返 true
static DBool _SecUnlock(_SecConn& s, const DStringA* objs, DInt32 n)
{
    if (n <= 0) return true;
    DDBusMessage call = DDBusMessage::MethodCall(kSecDest, kSecPath, kIfService, "Unlock");
    DDBusWriter w;
    w.BeginArray("o");
    for (DInt32 i = 0; i < n; i++)
        w.ObjectPath(objs[i]);
    w.EndArray();
    call.SetBody(w);
    DDBusMessage reply;
    if (!_SecCall(s, call, &reply)) return false;
    DDBusReader r;
    reply.BodyReader(&r);
    DStringA done[kMaxItems];
    DInt32 nd = _SecReadPaths(r, done);
    DStringA prompt;
    if (nd < 0 || !r.ObjectPath(&prompt)) return false;
    if (prompt == "/") return nd >= n;
    return _SecPrompt(s, prompt);
}

// 按 account 找条目: 已解锁的进 un[], 锁着的进 lk[]
static DBool _SecSearch(_SecConn& s, DCStr key, DStringA* un, DInt32* nu, DStringA* lk, DInt32* nl)
{
    DDBusMessage call = DDBusMessage::MethodCall(kSecDest, kSecPath, kIfService, "SearchItems");
    DDBusWriter w;
    _SecAttrs(w, key);
    call.SetBody(w);
    DDBusMessage reply;
    if (!_SecCall(s, call, &reply)) return false;
    DDBusReader r;
    reply.BodyReader(&r);
    *nu = _SecReadPaths(r, un);
    *nl = *nu < 0 ? -1 : _SecReadPaths(r, lk);
    return *nu >= 0 && *nl >= 0;
}

// 找条目, 锁着的先解锁再找一遍; 返已解锁的条目
static DBool _SecFind(_SecConn& s, DCStr key, DStringA* items, DInt32* n)
{
    DStringA lk[kMaxItems];
    DInt32 nl = 0;
    if (!_SecSearch(s, key, items, n, lk, &nl)) return false;
    if (nl == 0) return true;
    if (!_SecUnlock(s, lk, nl)) return false;
    return _SecSearch(s, key, items, n, lk, &nl) && nl == 0;
}

DBool _DSecretLinuxAvailable()
{
    DDBusConnection c;
    return _SecConnect(c) && _SecAvailable(c);
}

DBool _DSecretLinuxSave(DCStr key, DCStr secret)
{
    _SecConn s;
    DBool ok = false;
    do
    {
        if (!_SecOpen(s)) break;
        _SecSensitiveBuffer payload;
        DByte iv[16] = {};
        DInt32 ivLen = 0;
        if (!_SecEncode(s, secret, payload.bytes, iv, ivLen)) break;
        DBool unlocked = false, created = false;
        for (;;)
        {
            DDBusMessage call =
                DDBusMessage::MethodCall(kSecDest, kDefaultAlias, "org.freedesktop.Secret.Collection", "CreateItem");
            DDBusWriter w;
            w.BeginArray("{sv}");
            w.BeginDictEntry();
            w.String("org.freedesktop.Secret.Item.Label");
            w.BeginVariant("s");
            w.String(DStringA("Dream.SecretStore: ") + key);
            w.EndVariant();
            w.EndDictEntry();
            w.BeginDictEntry();
            w.String("org.freedesktop.Secret.Item.Attributes");
            w.BeginVariant("a{ss}");
            _SecAttrs(w, key);
            w.EndVariant();
            w.EndDictEntry();
            w.EndArray();
            w.BeginStruct();
            w.ObjectPath(s.session);
            _SecWriteBytes(w, iv, ivLen);
            _SecWriteBytes(w, payload.bytes.GetBuf(), payload.bytes.GetSize());
            w.String("text/plain; charset=utf8");
            w.EndStruct();
            w.Bool(true);  // 同属性的条目已存在就覆盖
            DBool bodyOk = call.SetBody(w);
            w.Reset();
            if (!bodyOk) break;
            DDBusMessage reply;
            DBool called = s.c.Call(call, &reply, kCallMs);
            call.body.SecureWipe();
            if (!called) break;
            if (reply.type == DDBUS_MSG_ERROR)
            {
                if (!unlocked && reply.errorName == "org.freedesktop.Secret.Error.IsLocked")
                {
                    unlocked = true;
                    DStringA coll = _SecDefaultPath(s);
                    if (!_SecUnlock(s, &coll, 1)) break;
                    continue;
                }
                if (!created && (reply.errorName == "org.freedesktop.Secret.Error.NoSuchObject" ||
                                 reply.errorName == "org.freedesktop.DBus.Error.UnknownObject" ||
                                 reply.errorName == "org.freedesktop.DBus.Error.UnknownMethod"))
                {
                    created = true;
                    if (!_SecCreateDefault(s)) break;
                    continue;
                }
                break;
            }
            if (reply.type != DDBUS_MSG_METHOD_RETURN) break;
            DDBusReader r;
            reply.BodyReader(&r);
            DStringA item, prompt;
            if (!r.ObjectPath(&item) || !r.ObjectPath(&prompt)) break;
            if (prompt != "/")
                ok = _SecPrompt(s, prompt);
            else
                ok = !item.IsEmpty() && item != "/";
            break;
        }
    } while (0);
    _SecClose(s);
    return ok;
}

DBool _DSecretLinuxLoad(DCStr key, DStringA& out)
{
    _SecConn s;
    DBool ok = false;
    DDBusMessage reply;
    do
    {
        if (!_SecOpen(s)) break;
        DStringA items[kMaxItems];
        DInt32 n = 0;
        if (!_SecFind(s, key, items, &n) || n == 0) break;

        DDBusMessage call = DDBusMessage::MethodCall(kSecDest, kSecPath, kIfService, "GetSecrets");
        DDBusWriter w;
        w.BeginArray("o");
        w.ObjectPath(items[0]);
        w.EndArray();
        w.ObjectPath(s.session);
        call.SetBody(w);
        if (!_SecCall(s, call, &reply)) break;
        DDBusReader r;
        reply.BodyReader(&r);
        if (!r.EnterArray() || r.PeekType() != '{') break;
        DStringA path, sess;
        if (!r.EnterDictEntry() || !r.ObjectPath(&path) || path != items[0] || !r.EnterStruct() ||
            !r.ObjectPath(&sess) || sess != s.session)
            break;
        _SecSensitiveBuffer params, payload;
        DInt32 paramLen = 0, payloadLen = 0;
        if (!_SecReadBytes(r, params.bytes, 16, paramLen) ||
            !_SecReadBytes(r, payload.bytes, kMaxSecret + 16, payloadLen))
            break;
        DStringA contentType;
        if (r.String(&contentType) && r.Leave())
            ok = _SecDecode(s, params.bytes, paramLen, payload.bytes, payloadLen, out);
    } while (0);
    reply.body.SecureWipe();
    _SecClose(s);
    return ok;
}

DBool _DSecretLinuxErase(DCStr key)
{
    _SecConn s;
    DBool ok = false;
    do
    {
        if (!_SecOpen(s)) break;
        DStringA items[kMaxItems];
        DInt32 n = 0;
        if (!_SecFind(s, key, items, &n)) break;
        ok = true;
        for (DInt32 i = 0; i < n; i++)
        {
            DDBusMessage call =
                DDBusMessage::MethodCall(kSecDest, items[i].GetStr(), "org.freedesktop.Secret.Item", "Delete");
            DDBusMessage reply;
            DStringA prompt;
            if (!_SecCall(s, call, &reply))
            {
                ok = false;
                continue;
            }
            DDBusReader r;
            reply.BodyReader(&r);
            if (!r.ObjectPath(&prompt) || !_SecPrompt(s, prompt)) ok = false;
        }
    } while (0);
    _SecClose(s);
    return ok;
}

#endif  // BUILD_FOR_LINUX
