//
//  DWebView.cpp
//

#include "DWebView.h"
#include "UICore/DUIWindow.h"
#include "Base/DAPI.h"
#include "Base/DNew.h"
#include "Base/DStdLib.h"
#include "Base/DMemAlloc.h"
#include "Base/DAtomic.h"
#include "Base/DThread.h"
#include "Component/Error/DCrashHandler.h"

#if defined(BUILD_FOR_WINDOWS)
#include "WinExtra/COM/DWinWebView2.h"
typedef DWinWebView2 _DWebNative;
#define _DWEB_HAS_BACKEND 1
#elif defined(BUILD_FOR_MAC)
#include "OCBridge/DMacWebView.h"
typedef DMacWebView _DWebNative;
extern DBool _DMacWebViewPostUiTask(DVoid (*fn)(DVoid*), DVoid* ud);
#define _DWEB_HAS_BACKEND 1
#elif defined(BUILD_FOR_LINUX) && defined(BTCWIT_LINUX_GTK_WEBKIT)
#include "UIWeb/DLinuxWebView.h"
typedef DLinuxWebView _DWebNative;
#define _DWEB_HAS_BACKEND 1
#endif
// 没有后端的平台 (Linux) 下面那些只服务于后端的 static 会变成"定义了没人用" ——
// gcc 的 -Werror 会直接判红, 所以统一用这个宏圈起来, 而不是靠 (void) 之类的障眼法。
//
// 两个后端的方法名是**对齐**的 (Create/Destroy/Navigate/Eval/SetXxxFn/...), 所以
// 下面的转发只写一遍, 认 _DWebNative 这个 typedef。每个方法各写一份
// #if WIN / #elif MAC 的话, 接第三个平台就得把整份转发再抄一遍。


// ============================ 注入到页面的 bootstrap ============================
//
// 页面不需要 import 任何东西 —— 文档创建前这段就已经跑过了。它把平台原始通道
// (Win: chrome.webview.postMessage / Mac: webkit.messageHandlers) 包成 window.dream,
// 并维护一张 id → {resolve,reject} 表把回包结掉。
#if defined(_DWEB_HAS_BACKEND)
static DCStr _kBootstrap =
"(function(){"
"  var seq=1, pend={};"
"  function raw(s){"
"    if(window.chrome&&window.chrome.webview) window.chrome.webview.postMessage(s);"
"    else if(window.webkit&&window.webkit.messageHandlers&&window.webkit.messageHandlers.dream)"
"      window.webkit.messageHandlers.dream.postMessage(s);"
"  }"
"  window.__dreamRecv=function(m){"
"    if(m.t==='res'||m.t==='err'){"
"      var p=pend[m.id]; if(!p) return; delete pend[m.id];"
"      if(m.t==='res') p.res(m.r);"
"      else { var e=new Error(m.e||m.c); e.code=m.c; p.rej(e); }"
"    } else if(m.t==='evt'){"
"      var hs=window.dream.__h[m.n]; if(hs) hs.slice().forEach(function(f){ try{f(m.d);}catch(x){} });"
"    }"
"  };"
"  window.dream={"
"    __h:{},"
"    invoke:function(name,args){"
"      var id=seq++;"
"      return new Promise(function(res,rej){"
"        pend[id]={res:res,rej:rej};"
"        raw(JSON.stringify({t:'req',id:id,m:name,a:args||{}}));"
"      });"
"    },"
"    on:function(n,f){ (this.__h[n]=this.__h[n]||[]).push(f); return this; }"
"  };"
"})();";
#endif  // _DWEB_HAS_BACKEND


// ============================ 小工具 ============================

// 只做 JSON 字符串值需要的转义。C++ 侧所有往页面送的字符串都要过这里 ——
// 名字里带个引号就能把整条报文毁掉。
static DVoid _AppendEscaped(DStringA& out, DCStr s)
{
    if (!s || !*s) return;
    DInt32 sLen = (DInt32)DStdLib::strlen(s);
    out.Reserve(out.GetDataLength() + sLen + 64);

    const DChar* p = s;
    const DChar* spanStart = s;
    while (*p)
    {
        DByte b = (DByte)*p;
        if (b < 0x20 || b == '"' || b == '\\')
        {
            if (p > spanStart)
            {
                out.Append(spanStart, (DInt32)(p - spanStart));
            }
            switch (*p)
            {
                case '"':
                    out.Append("\\\"", 2);
                    break;
                case '\\':
                    out.Append("\\\\", 2);
                    break;
                case '\n':
                    out.Append("\\n", 2);
                    break;
                case '\r':
                    out.Append("\\r", 2);
                    break;
                case '\t':
                    out.Append("\\t", 2);
                    break;
                default:
                {
                    DChar hexBuf[8];
                    DStdLib::snprintf(hexBuf, 8, "\\u%04X", (DInt32)b);
                    out.Append(hexBuf, 6);
                    break;
                }
            }
            p++;
            spanStart = p;
        }
        else
        {
            p++;
        }
    }
    if (p > spanStart)
    {
        out.Append(spanStart, (DInt32)(p - spanStart));
    }
}

// 从一条报文里抠顶层字段。跳过字符串字面量与 depth > 1 的嵌套对象/数组，
// 防止用户参数内包含 "\"m\":" 或 "\"a\":" 劫持顶层键查找。
static DBool _FindKey(DCStr json, DCStr key, DInt32* outPos)
{
    if (!json || !key) return false;
    DInt32 n = (DInt32)DStdLib::strlen(json);
    DInt32 keyLen = (DInt32)DStdLib::strlen(key);
    DInt32 depth = 0;
    DBool expectKey = false;
    for (DInt32 i = 0; i < n; i++)
    {
        DChar c = json[i];
        if (c == '"')
        {
            DInt32 strStart = i + 1;
            i++;
            while (i < n && json[i] != '"')
            {
                if (json[i] == '\\' && i + 1 < n) i++;
                i++;
            }
            DInt32 strEnd = i;
            if (depth == 1 && expectKey && (strEnd - strStart) == keyLen &&
                DStdLib::memcmp(json + strStart, key, (DSizeT)keyLen) == 0)
            {
                DInt32 k = strEnd + 1;
                while (k < n && (json[k] == ' ' || json[k] == '\t' || json[k] == '\r' || json[k] == '\n'))
                    k++;
                if (k < n && json[k] == ':')
                {
                    *outPos = k + 1;
                    return true;
                }
            }
            continue;
        }
        if (c == '{' || c == '[')
        {
            depth++;
            if (depth == 1 && c == '{') expectKey = true;
        }
        else if (c == '}' || c == ']')
        {
            if (depth == 1) expectKey = false;
            depth--;
        }
        else if (depth == 1)
        {
            if (c == ':')
                expectKey = false;
            else if (c == ',')
                expectKey = true;
        }
    }
    return false;
}

static DInt64 _GetInt(DCStr json, DCStr key, DInt64 def)
{
    DInt32 pos = 0;
    if (!_FindKey(json, key, &pos)) return def;
    while (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n')
        pos++;
    DBool neg = (json[pos] == '-'); if (neg) pos++;
    DInt64 v = 0; DBool any = false;
    while (json[pos] >= '0' && json[pos] <= '9')
    {
        v = (DInt64)((DUInt64)v * 10ULL + (DUInt64)(json[pos] - '0'));
        pos++;
        any = true;
    }
    if (!any) return def;
    return neg ? (DInt64)(0ULL - (DUInt64)v) : v;
}

static DBool _ParseHex4(DCStr s, DUInt32* outVal)
{
    DUInt32 v = 0;
    for (DInt32 i = 0; i < 4; i++)
    {
        DChar c = s[i];
        v <<= 4;
        if (c >= '0' && c <= '9')
            v |= (DUInt32)(c - '0');
        else if (c >= 'a' && c <= 'f')
            v |= (DUInt32)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F')
            v |= (DUInt32)(c - 'A' + 10);
        else
            return false;
    }
    *outVal = v;
    return true;
}

static DVoid _AppendUTF8CodePoint(DStringA& out, DUInt32 cp)
{
    DChar buf[5];
    if (cp <= 0x7Fu)
    {
        buf[0] = (DChar)cp;
        buf[1] = 0;
    }
    else if (cp <= 0x7FFu)
    {
        buf[0] = (DChar)(0xC0u | (cp >> 6));
        buf[1] = (DChar)(0x80u | (cp & 0x3Fu));
        buf[2] = 0;
    }
    else if (cp <= 0xFFFFu)
    {
        buf[0] = (DChar)(0xE0u | (cp >> 12));
        buf[1] = (DChar)(0x80u | ((cp >> 6) & 0x3Fu));
        buf[2] = (DChar)(0x80u | (cp & 0x3Fu));
        buf[3] = 0;
    }
    else if (cp <= 0x10FFFFu)
    {
        buf[0] = (DChar)(0xF0u | (cp >> 18));
        buf[1] = (DChar)(0x80u | ((cp >> 12) & 0x3Fu));
        buf[2] = (DChar)(0x80u | ((cp >> 6) & 0x3Fu));
        buf[3] = (DChar)(0x80u | (cp & 0x3Fu));
        buf[4] = 0;
    }
    else
    {
        return;
    }
    out += buf;
}

static DStringA _GetStr(DCStr json, DCStr key)
{
    DInt32 pos = 0;
    if (!_FindKey(json, key, &pos)) return DStringA();
    while (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n')
        pos++;
    if (json[pos] != '"') return DStringA();
    pos++;
    DStringA out;
    while (json[pos] && json[pos] != '"')
    {
        DChar ch = json[pos];
        if (ch == '\\' && json[pos + 1])
        {
            pos++;
            if (json[pos] == 'u')
            {
                DUInt32 u1 = 0;
                if (_ParseHex4(json + pos + 1, &u1))
                {
                    pos += 5;
                    if (u1 >= 0xD800u && u1 <= 0xDBFFu && json[pos] == '\\' && json[pos + 1] == 'u')
                    {
                        DUInt32 u2 = 0;
                        if (_ParseHex4(json + pos + 2, &u2) && u2 >= 0xDC00u && u2 <= 0xDFFFu)
                        {
                            pos += 6;
                            u1 = 0x10000u + (((u1 - 0xD800u) << 10) | (u2 - 0xDC00u));
                        }
                    }
                    _AppendUTF8CodePoint(out, u1);
                    continue;
                }
            }
            switch (json[pos])
            {
                case '"':
                    ch = '"';
                    break;
                case '\\':
                    ch = '\\';
                    break;
                case '/':
                    ch = '/';
                    break;
                case 'n':
                    ch = '\n';
                    break;
                case 'r':
                    ch = '\r';
                    break;
                case 't':
                    ch = '\t';
                    break;
                case 'b':
                    ch = '\b';
                    break;
                case 'f':
                    ch = '\f';
                    break;
                default:
                    ch = json[pos];
                    break;
            }
        }
        DChar b[2] = { ch, 0 };
        out += b;
        pos++;
    }
    return out;
}

// 取 key 后面那个完整的 {...} (按大括号配对; 字符串里的括号要跳过)
static DStringA _GetObject(DCStr json, DCStr key)
{
    DInt32 pos = 0;
    if (!_FindKey(json, key, &pos)) return DStringA("{}");
    while (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n')
        pos++;
    if (json[pos] != '{') return DStringA("{}");
    DInt32 depth = 0, start = pos;
    DBool inStr = false;
    for (; json[pos]; pos++)
    {
        DChar c = json[pos];
        if (inStr)
        {
            if (c == '\\')
            {
                if (json[pos + 1]) pos++;
            }
            else if (c == '"')
                inStr = false;
            continue;
        }
        if (c == '"') { inStr = true; continue; }
        if (c == '{') depth++;
        else if (c == '}') { depth--; if (depth == 0) { pos++; break; } }
    }
    if (depth != 0 || pos <= start) return DStringA("{}");
    return DStringA(json + start, pos - start);
}


// ============================ DWebReply ============================

static DAtomInt32 s_replyLock = 0;

static DVoid _LockReplies()
{
    while (DAtomExchange32(&s_replyLock, 1) != 0)
    {
        DAtomSpinPause();
    }
}

static DVoid _UnlockReplies()
{
    DAtomStore32(&s_replyLock, 0);
}

struct _ReplyLinkNode
{
    DWebView* owner;
    DInt32 inFlight;
    DUInt32 sendTid;
    DBool detaching;
    _ReplyLinkNode* prev;
    _ReplyLinkNode* next;
    _ReplyLinkNode(DWebView* o) : owner(o), inFlight(0), sendTid(0), detaching(false), prev(NULL), next(NULL) {}
};

struct DWebReply::Shared : _ReplyLinkNode
{
    DAtomInt32 rc;
    DInt64 id;
    DAtomInt32 settled;
    Shared(DWebView* o, DInt64 i) : _ReplyLinkNode(o), id(i)
    {
        DAtomStore32(&rc, 1);
        DAtomStore32(&settled, 0);
    }
};

static _ReplyLinkNode* s_liveReplies = NULL;

static DVoid _LinkReply(_ReplyLinkNode* s)
{
    if (!s) return;
    _LockReplies();
    s->prev = NULL;
    s->next = s_liveReplies;
    if (s_liveReplies) s_liveReplies->prev = s;
    s_liveReplies = s;
    _UnlockReplies();
}

static DVoid _UnlinkReply(_ReplyLinkNode* s)
{
    _LockReplies();
    if (s->prev)
        s->prev->next = s->next;
    else if (s_liveReplies == s)
        s_liveReplies = s->next;
    if (s->next) s->next->prev = s->prev;
    s->prev = NULL;
    s->next = NULL;
    _UnlockReplies();
}

static DVoid _DetachOwnerReplies(DWebView* owner)
{
    DUInt32 selfTid = DThread::GetCurThreadID();
    for (;;)
    {
        DBool busy = false;
        _LockReplies();
        for (_ReplyLinkNode* s = s_liveReplies; s != NULL; s = s->next)
        {
            if (s->owner == owner)
            {
                s->detaching = true;
                if (s->inFlight > 0 && s->sendTid != selfTid)
                    busy = true;
                else if (s->inFlight == 0)
                    s->owner = NULL;
            }
        }
        _UnlockReplies();
        if (!busy) break;
        DAtomSpinPause();
    }
    _LockReplies();
    for (_ReplyLinkNode* s = s_liveReplies; s != NULL; s = s->next)
    {
        if (s->owner == owner) s->owner = NULL;
    }
    _UnlockReplies();
}

static DVoid _SendIfOwnerAlive(_ReplyLinkNode* s, DCStr json, DBool sensitive = false)
{
    if (!s) return;
    _LockReplies();
    DWebView* owner = (!s->detaching) ? s->owner : NULL;
    if (owner)
    {
        s->inFlight++;
        s->sendTid = DThread::GetCurThreadID();
    }
    _UnlockReplies();
    if (owner)
    {
        if (sensitive)
            owner->_SendRawSensitive(json);
        else
            owner->_SendRaw(json);
        _LockReplies();
        s->inFlight--;
        if (s->inFlight == 0)
        {
            s->sendTid = 0;
            if (s->detaching) s->owner = NULL;
        }
        _UnlockReplies();
    }
}

DWebReply::DWebReply() : m_s(NULL) {}
DWebReply::DWebReply(DWebView* owner, DInt64 id)
{
    m_s = ::new (DNewNothrow) Shared(owner, id);
    if (m_s) _LinkReply(m_s);
}
DWebReply::DWebReply(const DWebReply& o)
{
    m_s = o.m_s;
    if (m_s) DAtomFetchAdd32(&m_s->rc, 1);
}

DWebReply& DWebReply::operator=(const DWebReply& o)
{
    if (this == &o) return *this;
    if (o.m_s) DAtomFetchAdd32(&o.m_s->rc, 1);
    if (m_s && DAtomFetchSub32(&m_s->rc, 1) == 1)
    {
        DInt32 exp = 0;
        if (DAtomCmpXchg32(&m_s->settled, &exp, 1))
        {
            DStringA j("{\"t\":\"err\",\"id\":");
            DChar b[32];
            DStdLib::snprintf(b, 32, "%lld", (long long)m_s->id);
            j += b;
            j += ",\"c\":\"EDROPPED\",\"e\":\"handler dropped the reply\"}";
            _SendIfOwnerAlive(m_s, j.GetStr());
        }
        _UnlinkReply(m_s);
        delete m_s;
    }
    m_s = o.m_s;
    return *this;
}

DWebReply::~DWebReply()
{
    if (!m_s) return;
    if (DAtomFetchSub32(&m_s->rc, 1) == 1)
    {
        // 最后一个持有者走了还没兑现 → 主动回一个错。悬着的 Promise 比报错难查。
        DInt32 exp = 0;
        if (DAtomCmpXchg32(&m_s->settled, &exp, 1))
        {
            DStringA j("{\"t\":\"err\",\"id\":");
            DChar b[32]; DStdLib::snprintf(b, 32, "%lld", (long long)m_s->id);
            j += b;
            j += ",\"c\":\"EDROPPED\",\"e\":\"handler dropped the reply\"}";
            _SendIfOwnerAlive(m_s, j.GetStr());
        }
        _UnlinkReply(m_s);
        delete m_s;
    }
    m_s = NULL;
}

DBool DWebReply::IsSettled() const
{
    return m_s ? (DAtomLoad32(&m_s->settled) != 0) : true;
}

DVoid DWebReply::Resolve(DCStr resultJson)
{
    if (!m_s) return;
    DInt32 exp = 0;
    if (!DAtomCmpXchg32(&m_s->settled, &exp, 1)) return;
    DStringA j("{\"t\":\"res\",\"id\":");
    DChar b[32]; DStdLib::snprintf(b, 32, "%lld", (long long)m_s->id);
    j += b;
    j += ",\"r\":";
    j += (resultJson && resultJson[0]) ? resultJson : "null";
    j += "}";
    _SendIfOwnerAlive(m_s, j.GetStr(), false);
}

DVoid DWebReply::ResolveSensitive(DCStr resultJson)
{
    if (!m_s) return;
    DInt32 exp = 0;
    if (!DAtomCmpXchg32(&m_s->settled, &exp, 1)) return;
    DCStr body = (resultJson && resultJson[0]) ? resultJson : "null";
    DInt32 bodyLen = (DInt32)DStdLib::strlen(body);
    DStringA j;
    j.Reserve(bodyLen + 64);
    j.Append("{\"t\":\"res\",\"id\":");
    DChar b[32];
    DStdLib::snprintf(b, 32, "%lld", (long long)m_s->id);
    j.Append(b);
    j.Append(",\"r\":");
    j.Append(body, bodyLen);
    j.Append("}");
    _SendIfOwnerAlive(m_s, j.GetStr(), true);
    j.Zero();
    j.Empty();
}

DVoid DWebReply::Reject(DCStr code, DCStr message)
{
    if (!m_s) return;
    DInt32 exp = 0;
    if (!DAtomCmpXchg32(&m_s->settled, &exp, 1)) return;
    DStringA j("{\"t\":\"err\",\"id\":");
    DChar b[32]; DStdLib::snprintf(b, 32, "%lld", (long long)m_s->id);
    j += b;
    j += ",\"c\":\"";
    _AppendEscaped(j, code ? code : "EFAIL");
    j += "\",\"e\":\"";
    _AppendEscaped(j, message ? message : "");
    j += "\"}";
    _SendIfOwnerAlive(m_s, j.GetStr());
}


// ============================ DWebView ============================

struct _Binding { DStringA name; DWebView::InvokeFn fn; DVoid* ud; };

struct _AsyncJsNode
{
    DInt32 kind;  // 0=Eval, 1=DlpReply, 2=DlpEmit
    DInt32 reqId;
    DBool ok;
    DBool sensitive;
    DStringA name;
    DStringA js;
    _AsyncJsNode* next;
    _AsyncJsNode(DCStr s, DBool sens = false) : kind(0), reqId(0), ok(true), sensitive(sens), js(s ? s : ""), next(NULL)
    {
    }
    _AsyncJsNode(DInt32 k, DInt32 id, DBool isOk, DCStr n, DCStr payload, DBool sens = false)
        : kind(k), reqId(id), ok(isOk), sensitive(sens), name(n ? n : ""), js(payload ? payload : ""), next(NULL)
    {
    }
    ~_AsyncJsNode()
    {
        if (sensitive)
        {
            js.Zero();
            js.Empty();
        }
    }
};

struct _AsyncDispatchToken
{
    DAtomInt32 rc;
    DMutexLock lock;
    DWebView* view;
    _AsyncDispatchToken(DWebView* v) : view(v)
    {
        DAtomStore32(&rc, 1);
    }
    DVoid Retain()
    {
        DAtomFetchAdd32(&rc, 1);
    }
    DVoid Release()
    {
        if (DAtomFetchSub32(&rc, 1) == 1) delete this;
    }
};

static DBool _AsciiStartsWithCI(DCStr s, DCStr pfx)
{
    if (!s || !pfx) return false;
    while (*pfx)
    {
        DChar a = *s++;
        DChar b = *pfx++;
        if (a >= 'A' && a <= 'Z') a = (DChar)(a + ('a' - 'A'));
        if (b >= 'A' && b <= 'Z') b = (DChar)(b + ('a' - 'A'));
        if (a != b) return false;
    }
    return true;
}

static DBool _IsTrustedWebViewUrl(DCStr url)
{
    if (!url || !url[0]) return true;
    if (_AsciiStartsWithCI(url, "about:blank")) return true;
    if (_AsciiStartsWithCI(url, "file:"))
    {
        DCStr rest = NULL;
        if (_AsciiStartsWithCI(url, "file:///"))
            rest = url + 8;
        else if (_AsciiStartsWithCI(url, "file://localhost/"))
            rest = url + 17;
        else
            return false;
        // Reject UNC/SMB-like forms (e.g. file:////host/share or file:///\\host\share).
        if (*rest == '/' || *rest == '\\') return false;
        return true;
    }
    if (_AsciiStartsWithCI(url, "app:") || _AsciiStartsWithCI(url, "dream:"))
    {
        return true;
    }
    DCStr hostStart = NULL;
    if (_AsciiStartsWithCI(url, "http://"))
        hostStart = url + 7;
    else if (_AsciiStartsWithCI(url, "https://"))
        hostStart = url + 8;
    if (!hostStart) return false;

    DCStr authEnd = hostStart;
    while (*authEnd && *authEnd != '/' && *authEnd != '?' && *authEnd != '#')
    {
        DByte ch = (DByte)*authEnd;
        if (ch == '@' || ch == '\\' || ch <= 0x20 || ch == 0x7F) return false;
        authEnd++;
    }
    if (authEnd <= hostStart) return false;

    DCStr hostEnd = hostStart;
    if (*hostStart == '[')
    {
        hostEnd = hostStart + 1;
        while (hostEnd < authEnd && *hostEnd != ']')
            hostEnd++;
        if (hostEnd >= authEnd || *hostEnd != ']') return false;
        hostEnd++;
    }
    else
    {
        while (hostEnd < authEnd && *hostEnd != ':')
            hostEnd++;
    }

    if (hostEnd < authEnd)
    {
        if (*hostEnd != ':') return false;
        DCStr portP = hostEnd + 1;
        if (portP >= authEnd) return false;
        DUInt32 portVal = 0;
        DInt32 digits = 0;
        while (portP < authEnd)
        {
            if (*portP < '0' || *portP > '9') return false;
            portVal = portVal * 10u + (DUInt32)(*portP - '0');
            if (++digits > 5 || portVal > 65535u) return false;
            portP++;
        }
        if (portVal == 0u) return false;
    }

    DInt32 hLen = (DInt32)(hostEnd - hostStart);
    if (hLen <= 0) return false;
    DStringA host(hostStart, hLen);
    return host.CompareNoCase("127.0.0.1") == 0 || host.CompareNoCase("localhost") == 0 ||
           host.CompareNoCase("[::1]") == 0;
}

static DAtomInt32 s_defaultBackendMode = DWEB_BACKEND_AUTO;

static DWebBackendMode _ResolveEffectiveBackend(DWebBackendMode instMode)
{
    (void)instMode;
    return DWEB_BACKEND_NATIVE;
}

struct DWebView::Impl
{
#if defined(_DWEB_HAS_BACKEND)
    _DWebNative native;
#endif
    DWebBackendMode backendMode;
    DBool devToolsEnabled;
    DUIWindow* hostWin;
    DInt32 lastWinW;
    DInt32 lastWinH;
    _Binding binds[256];
    DInt32 bindCount;
    DWebView::ReadyFn rdyFn; DVoid* rdyUd;
    DWebView::NavFn userNavFn;
    DVoid* userNavUd;
    DStringA lastError;
    DUInt32 uiTid;
    DBool isTrustedOrigin;
    DBool loadingHostHtml;
    DMutexLock queueLock;
    _AsyncJsNode* qHead;
    _AsyncJsNode* qTail;
    DInt32 qCount;
    DBool wakePending;
    _AsyncDispatchToken* token;

    Impl(DWebView* owner)
        : backendMode(DWEB_BACKEND_NATIVE),
          devToolsEnabled(false),
          hostWin(NULL),
          lastWinW(0),
          lastWinH(0),
          bindCount(0),
          rdyFn(NULL),
          rdyUd(NULL),
          userNavFn(NULL),
          userNavUd(NULL),
          uiTid(DThread::GetCurThreadID()),
          isTrustedOrigin(true),
          loadingHostHtml(false),
          qHead(NULL),
          qTail(NULL),
          qCount(0),
          wakePending(false),
          token(::new (DNewNothrow) _AsyncDispatchToken(owner))
    {
    }

    ~Impl()
    {
        ClearQueue();
        if (token)
        {
            token->lock.Lock();
            token->view = NULL;
            token->lock.Unlock();
            token->Release();
            token = NULL;
        }
    }

    DVoid ClearQueue()
    {
        queueLock.Lock();
        _AsyncJsNode* cur = qHead;
        qHead = NULL;
        qTail = NULL;
        qCount = 0;
        wakePending = false;
        queueLock.Unlock();
        while (cur)
        {
            _AsyncJsNode* nxt = cur->next;
            delete cur;
            cur = nxt;
        }
    }
};

#if defined(_DWEB_HAS_BACKEND)
static DVoid _OnNativeReady(DBool ok, DVoid* ud)
{
    DWebView* self = (DWebView*)ud;
    if (self) self->_OnReady(ok);
}

static DVoid _OnNativeMessage(DCStr utf8, DVoid* ud)
{
    DWebView* self = (DWebView*)ud;
    if (self) self->_OnMessage(utf8);
}

static DBool _OnNativeNav(DCStr utf8Url, DVoid* ud)
{
    DWebView* self = (DWebView*)ud;
    return self ? self->_OnNavigate(utf8Url) : false;
}

static DVoid _OnAsyncFlush(DVoid* ud)
{
    _AsyncDispatchToken* tok = (_AsyncDispatchToken*)ud;
    if (!tok) return;
    tok->lock.Lock();
    DWebView* v = tok->view;
    if (v) v->_FlushAsyncQueue();
    tok->lock.Unlock();
    tok->Release();
}
#endif

DWebView::DWebView()
{
    m_impl = ::new (DNewNothrow) Impl(this);
#if defined(_DWEB_HAS_BACKEND)
    if (m_impl)
    {
        m_impl->native.SetMessageFn(_OnNativeMessage, this);
        m_impl->native.SetReadyFn(_OnNativeReady, this);
        m_impl->native.SetNavFn(_OnNativeNav, this);
    }
#endif
}

DWebView::~DWebView()
{
    _DetachOwnerReplies(this);
    Destroy();
    delete m_impl;
}

DVoid DWebView::SetDefaultBackendMode(DWebBackendMode mode)
{
    DInt32 v = (mode == DWEB_BACKEND_NATIVE || mode == DWEB_BACKEND_DLP) ? (DInt32)mode : (DInt32)DWEB_BACKEND_AUTO;
    DAtomStore32(&s_defaultBackendMode, v);
}

DWebBackendMode DWebView::GetDefaultBackendMode()
{
    return (DWebBackendMode)DAtomLoad32(&s_defaultBackendMode);
}

DBool DWebView::WillUseDlpBackend(DWebBackendMode instanceMode)
{
    (void)instanceMode;
    return false;
}

DVoid DWebView::SetBackendMode(DWebBackendMode mode)
{
    if (m_impl) m_impl->backendMode = mode;
}

DWebBackendMode DWebView::GetBackendMode() const
{
    return m_impl ? m_impl->backendMode : DWEB_BACKEND_NATIVE;
}

DBool DWebView::IsUsingDlpBackend() const
{
    return false;
}

DLPWebView* DWebView::GetDlpView() const
{
    return NULL;
}

DBool DWebView::IsAvailable()
{
#if defined(_DWEB_HAS_BACKEND)
    return _DWebNative::IsRuntimeAvailable();
#else
    return false;
#endif
}

DStringA DWebView::GetEngineVersion()
{
#if defined(_DWEB_HAS_BACKEND)
    return _DWebNative::GetRuntimeVersion();
#else
    return DStringA();
#endif
}

DBool DWebView::Create(DUIWindow* host)
{
    if (!host)
    {
        if (m_impl) m_impl->lastError = DStringA("null host window");
        return false;
    }
    return CreateNative(host->NativeHandle());
}

DBool DWebView::CreateNative(DVoid* nativeHost)
{
    if (!m_impl) return false;
    m_impl->uiTid = DThread::GetCurThreadID();
    if (m_impl->token)
    {
        m_impl->token->lock.Lock();
        m_impl->token->view = this;
        m_impl->token->lock.Unlock();
    }
    (void)_ResolveEffectiveBackend(m_impl->backendMode);

#if defined(_DWEB_HAS_BACKEND)
    if (!nativeHost) { m_impl->lastError = DStringA("null native host"); return false; }
    DBool ok = m_impl->native.Create(nativeHost, NULL, _kBootstrap);
    if (!ok) m_impl->lastError = m_impl->native.GetLastError();
    return ok;
#else
    (void)nativeHost;
    m_impl->lastError = DStringA("no web backend on this platform");
    return false;
#endif
}

DVoid DWebView::Destroy()
{
    _DetachOwnerReplies(this);
    if (m_impl)
    {
        if (m_impl->token)
        {
            m_impl->token->lock.Lock();
            m_impl->token->view = NULL;
            m_impl->token->lock.Unlock();
        }
        m_impl->ClearQueue();
    }
#if defined(_DWEB_HAS_BACKEND)
    if (m_impl) m_impl->native.Destroy();
#endif
}

DBool DWebView::IsReady() const
{
#if defined(_DWEB_HAS_BACKEND)
    return m_impl ? m_impl->native.IsReady() : false;
#else
    return false;
#endif
}

DVoid DWebView::SetBounds(DInt32 x, DInt32 y, DInt32 w, DInt32 h)
{
    if (!m_impl) return;
#if defined(_DWEB_HAS_BACKEND)
    if (DThread::GetCurThreadID() == m_impl->uiTid) _FlushAsyncQueue();
    m_impl->native.SetBounds(x, y, w, h);
#else
    (void)x; (void)y; (void)w; (void)h;
#endif
}

DBool DWebView::DispatchDlpEvent(const DUIEvent&)
{
    return false;
}

DVoid DWebView::PumpDlpFrame(DInt32)
{
}

DVoid DWebView::Navigate(DCStr url)
{
    if (m_impl)
    {
        m_impl->loadingHostHtml = false;
        m_impl->isTrustedOrigin = _IsTrustedWebViewUrl(url);
    }
#if defined(_DWEB_HAS_BACKEND)
    if (m_impl) m_impl->native.Navigate(url);
#else
    (void)url;
#endif
}

DVoid DWebView::LoadHTML(DCStr html)
{
    if (m_impl)
    {
        m_impl->isTrustedOrigin = true;
        m_impl->loadingHostHtml = true;
    }
#if defined(_DWEB_HAS_BACKEND)
    if (m_impl) m_impl->native.NavigateToString(html);
#else
    (void)html;
#endif
}

DVoid DWebView::LoadHTMLWithOrigin(DCStr html, DCStr secureOriginUrl)
{
#if (defined(BUILD_FOR_WINDOWS) || defined(BUILD_FOR_MAC) || (defined(BUILD_FOR_LINUX) && defined(BTCWIT_LINUX_GTK_WEBKIT))) && defined(_DWEB_HAS_BACKEND)
    if (m_impl && secureOriginUrl && secureOriginUrl[0] && _IsTrustedWebViewUrl(secureOriginUrl))
    {
        m_impl->isTrustedOrigin = true;
        m_impl->loadingHostHtml = true;
        m_impl->native.NavigateToHtmlAtOrigin(html, secureOriginUrl);
        return;
    }
#else
    (void)secureOriginUrl;
#endif
    LoadHTML(html);
}

DBool DWebView::CapturePng(DCStr path, CaptureFn fn, DVoid* ud)
{
#if defined(_DWEB_HAS_BACKEND)
    return m_impl ? m_impl->native.CapturePng(path, fn, ud) : false;
#else
    (void)path; (void)fn; (void)ud;
    return false;
#endif
}

DVoid DWebView::_FlushAsyncQueue()
{
    if (!m_impl) return;
    for (;;)
    {
        m_impl->queueLock.Lock();
        _AsyncJsNode* batch = m_impl->qHead;
        m_impl->qHead = NULL;
        m_impl->qTail = NULL;
        m_impl->qCount = 0;
        m_impl->wakePending = false;
        m_impl->queueLock.Unlock();

        if (!batch) break;
        while (batch)
        {
            _AsyncJsNode* nxt = batch->next;
#if defined(_DWEB_HAS_BACKEND)
            if (batch->kind == 0)
            {
                m_impl->native.Eval(batch->js.GetStr());
            }
#endif
            delete batch;
            batch = nxt;
        }
    }
}

DVoid DWebView::Eval(DCStr js)
{
    _EvalInternal(js, false);
}

DVoid DWebView::_EvalInternal(DCStr js, DBool sensitive)
{
    if (!m_impl || !js || !js[0]) return;
#if defined(_DWEB_HAS_BACKEND)
    if (DThread::GetCurThreadID() == m_impl->uiTid)
    {
        _FlushAsyncQueue();
        m_impl->native.Eval(js);
        return;
    }
    _AsyncJsNode* node = ::new (DNewNothrow) _AsyncJsNode(js, sensitive);
    if (!node) return;
    DBool needWake = false;
    m_impl->queueLock.Lock();
    if (m_impl->qCount >= 4096)
    {
        m_impl->queueLock.Unlock();
        delete node;
        return;
    }
    if (m_impl->qTail)
        m_impl->qTail->next = node;
    else
        m_impl->qHead = node;
    m_impl->qTail = node;
    m_impl->qCount++;
    if (!m_impl->wakePending)
    {
        m_impl->wakePending = true;
        needWake = true;
    }
    _AsyncDispatchToken* tok = m_impl->token;
    if (needWake && tok) tok->Retain();
    m_impl->queueLock.Unlock();

    if (needWake && tok)
    {
        DBool posted = false;
#if defined(BUILD_FOR_WINDOWS)
        posted = m_impl->native.PostUiTask(_OnAsyncFlush, tok);
#elif defined(BUILD_FOR_MAC)
        posted = _DMacWebViewPostUiTask(_OnAsyncFlush, tok);
#elif defined(BUILD_FOR_LINUX) && defined(BTCWIT_LINUX_GTK_WEBKIT)
        posted = _DLinuxWebViewPostUiTask(_OnAsyncFlush, tok);
#endif
        if (!posted)
        {
            m_impl->queueLock.Lock();
            m_impl->wakePending = false;
            m_impl->queueLock.Unlock();
            tok->Release();
        }
    }
#else
    (void)sensitive;
#endif
}

DVoid DWebView::SetDevTools(DBool on)
{
    if (m_impl) m_impl->devToolsEnabled = on;
#if defined(_DWEB_HAS_BACKEND)
    if (m_impl) m_impl->native.SetDevTools(on);
#else
    (void)on;
#endif
}

DVoid DWebView::SetNonPersistentDataStore(DBool on)
{
#if defined(_DWEB_HAS_BACKEND)
    if (m_impl) m_impl->native.SetNonPersistentDataStore(on);
#else
    (void)on;
#endif
}

DVoid DWebView::SetNavFn(NavFn fn, DVoid* ud)
{
    if (m_impl)
    {
        m_impl->userNavFn = fn;
        m_impl->userNavUd = ud;
    }
}

DBool DWebView::_OnNavigate(DCStr utf8Url)
{
    if (!m_impl) return false;
    // 宿主显式 LoadHTML() 触发的当次内嵌文档加载 (WebView2 为 data:text/html;..., WKWebView 为 about:blank):
    // 一次性消费令牌放行并保持信任源，杜绝后续页面脚本跳转 data:/http(s): 绕过导航锁。
    if (m_impl->loadingHostHtml &&
        (!utf8Url || !utf8Url[0] || _AsciiStartsWithCI(utf8Url, "data:text/html") ||
         _AsciiStartsWithCI(utf8Url, "about:blank") || _AsciiStartsWithCI(utf8Url, "about:srcdoc")))
    {
        m_impl->loadingHostHtml = false;
        m_impl->isTrustedOrigin = true;
        return false;
    }
    m_impl->loadingHostHtml = false;
    if (m_impl->userNavFn && m_impl->userNavFn(utf8Url, m_impl->userNavUd))
    {
        return true;
    }
    m_impl->isTrustedOrigin = _IsTrustedWebViewUrl(utf8Url);
    return false;
}

DBool DWebView::IsTrustedOrigin() const
{
    return m_impl ? m_impl->isTrustedOrigin : false;
}

DBool DWebView::SetAllowExternalDrop(DBool allow)
{
#if defined(_DWEB_HAS_BACKEND)
    return m_impl ? m_impl->native.SetAllowExternalDrop(allow) : false;
#else
    (void)allow;
    return false;
#endif
}

DVoid DWebView::SetReadyFn(ReadyFn fn, DVoid* ud)
{
    if (m_impl)
    {
        m_impl->rdyFn = fn;
        m_impl->rdyUd = ud;
    }
}
DStringA DWebView::GetLastError() const
{
    return m_impl ? m_impl->lastError : DStringA();
}

DVoid* DWebView::NativeView() const
{
#if defined(BUILD_FOR_MAC)
    return m_impl ? m_impl->native.NativeView() : NULL;
#else
    // Win 后端还没暴露那个子窗口的 HWND —— 目前没有调用方需要它。真要用时
    // 在 DWinWebView2 补一个 GetHWND(), 别在这儿伪造一个句柄出来。
    return NULL;
#endif
}

DVoid DWebView::Bind(DCStr name, InvokeFn fn, DVoid* ud)
{
    if (!m_impl || !name || !fn) return;
    for (DInt32 i = 0; i < m_impl->bindCount; i++)
    {
        if (m_impl->binds[i].name == name)
        {
            m_impl->binds[i].fn = fn;
            m_impl->binds[i].ud = ud;
            return;
        }
    }
    if (m_impl->bindCount >= 256) return;
    _Binding& b = m_impl->binds[m_impl->bindCount++];
    b.name = DStringA(name); b.fn = fn; b.ud = ud;
}

DVoid DWebView::Emit(DCStr name, DCStr dataJson)
{
    DStringA j("{\"t\":\"evt\",\"n\":\"");
    _AppendEscaped(j, name ? name : "");
    j += "\",\"d\":";
    j += (dataJson && dataJson[0]) ? dataJson : "null";
    j += "}";
    _SendRaw(j.GetStr());
}

DVoid DWebView::_SendRaw(DCStr json)
{
    if (!json) return;
    DStringA js("window.__dreamRecv(JSON.parse(\"");
    _AppendEscaped(js, json);
    js += "\"))";
    Eval(js.GetStr());
}

DVoid DWebView::_SendRawSensitive(DCStr json)
{
    if (!json) return;
    DInt32 jLen = (DInt32)DStdLib::strlen(json);
    DStringA js;
    js.Reserve(jLen * 2 + 64);
    js.Append("window.__dreamRecv(JSON.parse(\"");
    _AppendEscaped(js, json);
    js.Append("\"))");
    _EvalInternal(js.GetStr(), true);
    js.Zero();
    js.Empty();
}

DVoid DWebView::_OnDlpInvoke(DCStr, DCStr, DInt32)
{
}

DVoid DWebView::_OnReady(DBool ok)
{
    if (!m_impl) return;
    if (!ok) m_impl->lastError = DStringA("web backend failed to start");
    if (m_impl->rdyFn) m_impl->rdyFn(ok, m_impl->rdyUd);
}

// 收到页面一条报文 → 查方法表 → 交给 handler, 由它兑现 reply。
DVoid DWebView::_OnMessage(DCStr utf8)
{
    if (!m_impl || !m_impl->isTrustedOrigin || !utf8) return;
    DStringA t = _GetStr(utf8, "t");
    if (t != DStringA("req")) return;          // M1 只认 req

    DInt64 id = _GetInt(utf8, "id", -1);
    if (id < 0) return;
    DStringA m = _GetStr(utf8, "m");
    DStringA args = _GetObject(utf8, "a");

    DWebReply reply(this, id);
    for (DInt32 i = 0; i < m_impl->bindCount; i++)
    {
        if (m_impl->binds[i].name == m)
        {
            DCrashHandler::TraceBreadcrumb("bridge", m.GetStr());
            m_impl->binds[i].fn(args.GetStr(), reply, m_impl->binds[i].ud);
            args.Zero();
            return;
        }
    }
    args.Zero();
    // 没注册过的名字一律拒 —— 白名单, 不做反射式"任意调用 C++"。
    reply.Reject("ENOMETHOD", "no such method");
}
