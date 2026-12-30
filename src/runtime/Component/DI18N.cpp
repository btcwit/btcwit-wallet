//
//  DI18N.cpp
//
#include "DI18N.h"
#include "Base/DAPI.h"
#include "Base/DAtomic.h"
#include "Base/DStdLib.h"
#include "Base/DFile.h"
#include "Component/DFileMgr.h"
#include "Base/DPath.h"
#include "Crypt/Hash/DFNV.h"

static DSpinLock g_i18nLock;

// 表由应用持有 (静态数组), 这里只存指针。
static const DI18N::Entry* g_tbl = NULL;
static DInt32 g_tblN = 0;

// 开放寻址哈希: 槽里存的是 g_tbl 的下标, -1 = 空。
// 为什么要哈希: 自绘界面里 Tr 会被频繁调 (布局、重绘都可能过一遍), 几百条的
// 线性扫在这种调用密度下是能看出来的。桶数取 >= 2*count 的 2 的幂, 装载率 < 0.5,
// 探测长度基本是 1。
static const DInt32 kMaxBuckets = 4096;
static DInt32 g_bucket[kMaxBuckets];
static DInt32 g_nBucket = 0;

static DLang g_raw = D_LANG_AUTO;
static DLang g_eff = D_LANG_ZH;
static DBool   g_sysResolved = false;
static DLang g_sys = D_LANG_ZH;

static DI18N::ChangeFn g_onChange = NULL;
static DVoid* g_onChangeUd = NULL;

// FNV-1a (DFNV)。字符串是 UTF-8, 按字节走即可。
static DUInt32 _Hash(DCStr s)
{
    return DFNV::Hash32((const DByte*)s, (DInt32)DStdLib::strlen(s));  // 正本 Crypt/Hash/DFNV (FNV-1a), 不再内联一份
}

static DVoid _Rehash()
{
    g_nBucket = 0;
    for (DInt32 i = 0; i < kMaxBuckets; i++) g_bucket[i] = -1;
    if (!g_tbl || g_tblN <= 0) return;

    DInt32 want = 4;
    while (want < g_tblN * 2 && want < kMaxBuckets) want <<= 1;
    g_nBucket = want;

    for (DInt32 i = 0; i < g_tblN; i++)
    {
        if (!g_tbl[i].zh) continue;
        DInt32 m = g_nBucket - 1;
        DInt32 at = (DInt32)(_Hash(g_tbl[i].zh) & (DUInt32)m);
        // 线性探测。表放不下 (条目多于桶) 时后面的就查不到了 —— 那时 Tr 退回
        // 返回原文, 界面显示中文, 不会出错只是没翻译。
        for (DInt32 k = 0; k < g_nBucket; k++)
        {
            DInt32 slot = (at + k) & m;
            if (g_bucket[slot] < 0) { g_bucket[slot] = i; break; }
        }
    }
}

DVoid DI18N::SetTable(const Entry* table, DInt32 count)
{
    DSpinLockGuard guard(g_i18nLock);
    g_tbl = table;
    g_tblN = (table && count > 0) ? count : 0;
    _Rehash();
}

static DLang _SystemLangLocked()
{
    if (!g_sysResolved)
    {
        g_sysResolved = true;
        char tag[64] = { 0 };
        DBaseAPI::GetUILanguage(tag, (DInt32)sizeof(tag));
        // 只看主语言那一段: zh-CN / zh-TW / zh-Hans 都算中文。
        g_sys = (tag[0] == 'z' && tag[1] == 'h') ? D_LANG_ZH : D_LANG_EN;
    }
    return g_sys;
}

static DLang _EffectiveLangLocked()
{
    if (g_raw == D_LANG_AUTO && !g_sysResolved)
    {
        g_eff = _SystemLangLocked();
    }
    return g_eff;
}

DLang DI18N::SystemLang()
{
    DSpinLockGuard guard(g_i18nLock);
    return _SystemLangLocked();
}

DVoid DI18N::SetLang(DLang l)
{
    ChangeFn cb = NULL;
    DVoid* ud = NULL;
    DBool changed = false;
    {
        DSpinLockGuard guard(g_i18nLock);
        DLang prevEff = _EffectiveLangLocked();
        DLang eff = (l == D_LANG_AUTO) ? _SystemLangLocked() : l;
        changed = (g_raw != l) || (prevEff != eff);
        g_raw = l;
        g_eff = eff;
        cb = g_onChange;
        ud = g_onChangeUd;
    }
    if (changed && cb) cb(ud);
}

DLang DI18N::Lang()
{
    DSpinLockGuard guard(g_i18nLock);
    return _EffectiveLangLocked();
}

DLang DI18N::RawLang()
{
    DSpinLockGuard guard(g_i18nLock);
    return g_raw;
}

DCStr DI18N::Tr(DCStr zh)
{
    if (!zh || !zh[0]) return zh;
    DSpinLockGuard guard(g_i18nLock);
    if (_EffectiveLangLocked() == D_LANG_ZH) return zh;  // 中文是原文, 不用查
    if (g_nBucket <= 0 || !g_tbl) return zh;

    DInt32 m = g_nBucket - 1;
    DInt32 at = (DInt32)(_Hash(zh) & (DUInt32)m);
    for (DInt32 k = 0; k < g_nBucket; k++)
    {
        DInt32 slot = (at + k) & m;
        DInt32 idx = g_bucket[slot];
        if (idx < 0) break;                    // 撞到空槽 = 表里没有
        if (idx < g_tblN && g_tbl[idx].zh && DStdLib::strcmp(g_tbl[idx].zh, zh) == 0)
            return (g_tbl[idx].en && g_tbl[idx].en[0]) ? g_tbl[idx].en : zh;
    }
    return zh;                                 // 漏翻 → 显示中文, 不显示空白
}

DCStr DI18N::LangName(DLang l)
{
    if (l == D_LANG_ZH) return "简体中文";
    if (l == D_LANG_EN) return "English";
    DSpinLockGuard guard(g_i18nLock);
    return (_EffectiveLangLocked() == D_LANG_EN) ? "Follow system" : "跟随系统";
}

DVoid DI18N::SetOnChange(ChangeFn fn, DVoid* userData)
{
    DSpinLockGuard guard(g_i18nLock);
    g_onChange = fn;
    g_onChangeUd = userData;
}

DCStr DI18N::ToTag(DLang l)
{
    if (l == D_LANG_ZH) return "zh";
    if (l == D_LANG_EN) return "en";
    return "auto";
}

DLang DI18N::FromTag(DCStr tag)
{
    if (!tag) return D_LANG_AUTO;
    if (DStdLib::strcmp(tag, "zh") == 0) return D_LANG_ZH;
    if (DStdLib::strcmp(tag, "en") == 0) return D_LANG_EN;
    return D_LANG_AUTO;
}

// ---------------------------------------------------------------- 语言偏好持久化
//
// 原本 LPAudio/LPSysOpt/LPHttp 各抄一份 (台账 §3.5 lang 三胞胎); 差异只有
// app 目录名。文件很小说明: 故意独立于各 app 的主配置 —— 语言是偏好, 主配置
// 将来被清理/重置时不该顺手把语言也清掉。

DStringA DI18N::LoadLangPref(DCStr appName)
{
    if (appName == NULL || !appName[0]) return DStringA("auto");
    DStringA dir = DPath::Join(DPath::GetAppDataDir(), DStringA(appName));
    DStringA path = DPath::Join(dir, DStringA("lang.txt"));
    DFile f;
    if (!f.OpenFileRead(path.GetStr())) return DStringA("auto");
    DInt64 sz = f.GetSize();
    if (sz <= 0 || sz > 16) { f.Close(); return DStringA("auto"); }
    DBuffer b = f.Read((DInt32)sz);
    f.Close();
    DChar t[24] = { 0 };
    DInt32 n = (DInt32)b.GetSize();
    if (n > 16) n = 16;
    DStdLib::memcpy(t, b.GetBuf(), (DSizeT)n);
    DInt32 start = 0;
    while (start < n && (t[start] == ' ' || t[start] == '\t' || t[start] == 13 || t[start] == 10))
        start++;
    DInt32 end = start;
    while (end < n && t[end] != 0 && t[end] != ' ' && t[end] != '\t' && t[end] != 13 && t[end] != 10)
        end++;
    t[end] = 0;
    const DChar* val = t + start;
    if (DStdLib::strcmp(val, "zh") != 0 && DStdLib::strcmp(val, "en") != 0 && DStdLib::strcmp(val, "auto") != 0)
    {
        return DStringA("auto");
    }
    return DStringA(val);
}

DVoid DI18N::SaveLangPref(DCStr appName, DCStr tag)
{
    if (appName == NULL || !appName[0] || tag == NULL) return;
    DUInt32 len = (DUInt32)DStdLib::strlen(tag);
    DBuffer b((DVoid*)tag, len);
    if (len > 0 && b.GetSize() != len) return;
    DStringA dir = DPath::Join(DPath::GetAppDataDir(), DStringA(appName));
    DFileMgr::MakeDir(dir.GetStr());
    DStringA path = DPath::Join(dir, DStringA("lang.txt"));
    DStringA tmpPath = path;
    tmpPath += ".tmp";
    DFile f;
    if (!f.OpenFileWrite(tmpPath.GetStr(), DFILE_CREATE_ALWAYS)) return;
    DBool ok = (len == 0) ? true : f.Write(b);
    if (ok) ok = f.Flush();
    f.Close();
    if (!ok || !DFile::Rename(tmpPath.GetStr(), path.GetStr()))
    {
        DFileMgr::DelFile(tmpPath.GetStr());
    }
}

// JSON 字符串转义 (只处理 " \\ 控制字符; UTF-8 原样).
static DVoid _JsonEsc(DStringA& out, DCStr s)
{
    static const char kHex[] = "0123456789abcdef";
    for (const char* q = s; q && *q; ++q)
    {
        DByte c = (DByte)*q;
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == 0x0A) out += "\\n";
        else if (c == 0x0D) out += "\\r";
        else if (c == 0x09) out += "\\t";
        else if (c < 0x20)
        {
            char u[7] = { '\\', 'u', '0', '0', kHex[c >> 4], kHex[c & 0xF], 0 };
            out += u;
        }
        else
        {
            char one[2] = { (char)c, 0 };
            out += one;
        }
    }
}

DStringA DI18N::DictJson()
{
    DLang raw = D_LANG_AUTO;
    DLang eff = D_LANG_ZH;
    const DI18N::Entry* tbl = NULL;
    DInt32 tblN = 0;
    {
        DSpinLockGuard guard(g_i18nLock);
        raw = g_raw;
        eff = _EffectiveLangLocked();
        tbl = g_tbl;
        tblN = g_tblN;
    }
    DStringA j("{\"lang\":\"");
    j += ToTag(raw);
    j += "\",\"eff\":\"";
    j += ToTag(eff);
    j += "\",\"dict\":{";
    if (eff == D_LANG_EN && tbl)
    {
        DBool first = true;
        for (DInt32 i = 0; i < tblN; i++)
        {
            if (!tbl[i].en || !tbl[i].en[0] || !tbl[i].zh) continue;
            if (!first) j += ",";
            first = false;
            j += "\"";
            _JsonEsc(j, tbl[i].zh);
            j += "\":\"";
            _JsonEsc(j, tbl[i].en);
            j += "\"";
        }
    }
    j += "}}";
    return j;
}
