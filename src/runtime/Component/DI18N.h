//
//  DI18N.h —— 中英文切换
//  Created by BTCWit Contributors for Dream.
//
//  **key 就是中文原文。** 不发明 IDS_OPEN_FILE 那种符号:
//    - 转换现有代码是机械的: "打开文件" → D_TR("打开文件"), 不用先给每条串起名字,
//      也不会出现"名字起了但对不上哪句话"的表。
//    - 查不到就原样返回 —— 漏翻一条的后果是那处显示中文, 不是显示 IDS_XXX 或空白。
//      这个仓库是中文优先的, 中文兜底正好是对的。
//    - 代价: 同一句中文在不同语境要不同英文时分不开。真遇到了就把中文写细一点
//      (界面上本来也该写细), 别为这个换掉整套机制。
//
//  用法:
//      static const DI18N::Entry kTbl[] = {
//          { "打开文件", "Open File" },
//          { "设置",     "Settings"  },
//      };
//      DI18N::SetTable(kTbl, D_LengthOf(kTbl));
//      DI18N::SetLang(D_LANG_AUTO);          // 跟系统
//      button.SetText(D_TR("打开文件"));
//
//  表由**应用**提供并持有 (静态数组), 这里只记指针 —— Tr 返回的指针直接指进表里,
//  所以表必须是静态生存期的。
//
//  切语言之后界面不会自己变: 已经 SetText 过的控件还留着旧串。应用要在 OnChange
//  回调里把界面重建一遍 (自绘的重设文案; WebView 的让页面重渲染)。
//
#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"

enum DLang
{
    D_LANG_AUTO = 0,   // 跟随系统
    D_LANG_ZH = 1,
    D_LANG_EN = 2
};

class DAPI DI18N
{
public:
    // 一条译文。key 就是 zh 这一列。
    struct Entry
    {
        DCStr zh;
        DCStr en;
    };

    // 装一张表 (替换上一张)。表必须活得比进程久 (静态数组)。
    // 内部只建一张指针哈希, 不拷字符串。
    static DVoid SetTable(const Entry* table, DInt32 count);

    // 切语言。AUTO = 跟系统。会触发 OnChange。
    static DVoid SetLang(DLang l);

    // 当前**实际**语言 —— AUTO 已经折算成 ZH 或 EN, 只会返这两个之一。
    static DLang Lang();
    // 用户选的原值 (可能是 AUTO)。存盘要存这个, 不是 Lang()。
    static DLang RawLang();
    // 系统界面语言折算出来的 ZH / EN。
    static DLang SystemLang();

    // 查译文。当前是中文 / 查不到 / 传空 → 原样返回。
    static DCStr Tr(DCStr zh);

    // 给语言选择菜单用的显示名 ("跟随系统" / "简体中文" / "English")。
    static DCStr LangName(DLang l);

    // 语言变了之后调它 —— 应用在这儿重建界面。
    typedef DVoid (*ChangeFn)(DVoid* userData);
    static DVoid SetOnChange(ChangeFn fn, DVoid* userData);

    // 存盘用: 语言 ↔ 短标识 ("auto" / "zh" / "en")。
    static DCStr  ToTag(DLang l);
    static DLang FromTag(DCStr tag);

    // 语言偏好持久化 (台账 §3.5 lang 三胞胎): %APPDATA%/<appName>/lang.txt
    // 一行 tag。无文件/坏文件 → "auto"; 写入直接覆盖 (几字节, 无需原子级)。
    static DStringA LoadLangPref(DCStr appName);
    static DVoid SaveLangPref(DCStr appName, DCStr tag);

    // 给 H5 壳用: {"lang":"<用户选的 tag>","eff":"<生效 tag>","dict":{"中文原文":"English",...}}. 英文生效时 dict 装当前表里
    // 有英文的条目, 中文生效时 dict 为空对象 (页面直接用中文原文). 之前六个 H5 壳各自手拼这一段 (2026-09 收敛).
    static DStringA DictJson();
};

// 界面上所有露脸的中文都该套一层这个。
#define D_TR(s) DI18N::Tr(s)
