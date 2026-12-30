//
//  DUITheme.h
//
//  集中色 / 字体 / spacing 常量 — 全 widget OnPaint 走 DUITheme::Current()
//  读, 不再硬编码 float 常量. 换肤 = SetCurrent(&newTheme).
//
//  使用模式:
//    DUITheme dark = DUITheme::MakeDark();
//    DUITheme::SetCurrent(&dark);
//    ... 跑 ...
//    DUITheme light = DUITheme::MakeLight();
//    DUITheme::SetCurrent(&light);
//
//  默认 (未调 SetCurrent) → 走内置 dark theme.
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"


struct DUIColor
{
    DFloat r = 0.0f, g = 0.0f, b = 0.0f, a = 1.0f;
};


class DAPI DUITheme
{
public:
    // Window / 通用背景.
    DUIColor windowBg;

    // 通用边框 (默认 vs focus).
    DUIColor borderNormal;
    DUIColor borderFocus;

    // 文本.
    DUIColor textPrimary;     // 主文 (浅色文字, 深底 UI)
    DUIColor textSecondary;   // 次要文 (label hint, 灰)
    DUIColor textOnLight;     // 深色文 (用于 Edit/TextArea 白底)
    DUIColor textDisabled;

    // Button.
    DUIColor buttonBg;
    DUIColor buttonBgHot;
    DUIColor buttonBgPressed;
    DUIColor buttonBorderLight;  // 顶/左边亮线
    DUIColor buttonBorderDark;   // 底/右边暗线

    // Edit / TextArea.
    DUIColor editBg;             // 白底
    DUIColor editText;           // 黑字
    DUIColor caretColor;
    DUIColor selectionBg;

    // CheckBox / Radio.
    DUIColor checkBg;
    DUIColor checkBgHot;
    DUIColor checkMark;          // 对勾 / 圆点

    // ScrollBar.
    DUIColor scrollTrack;
    DUIColor scrollThumb;
    DUIColor scrollThumbPressed;

    // ListBox / ComboBox popup.
    DUIColor listBg;
    DUIColor listSelected;
    DUIColor listHover;
    DUIColor listBorder;
    DUIColor popupShadow;

    // ComboBox bar + arrow.
    DUIColor comboBg;
    DUIColor comboBgHot;
    DUIColor comboBgOpen;
    DUIColor comboArrow;

    // ===== 图像资源 key (Q2 — 皮肤引擎预留) =====
    // 各 widget OnPaint 若 image key 非空, 走 DUIResources::GetImage(key) 取
    // 纹理画 (9-patch / 拉伸); 空字符串 → 走 color 路径 (向后兼容).
    // 现阶段 widget 实装暂未读这些字段, 仅占位 — image-driven painter (Phase
    // 后) 启用时直接读.
    DStringA buttonBgImage;       // 3-state: 用 buttonBgImage / buttonBgHotImage / buttonBgPressedImage
    DStringA buttonBgHotImage;
    DStringA buttonBgPressedImage;
    DStringA editBgImage;
    DStringA checkBoxImage;       // unchecked
    DStringA checkBoxCheckedImage;
    DStringA radioImage;
    DStringA radioCheckedImage;
    DStringA scrollThumbImage;
    DStringA scrollTrackImage;

    // 主字体 key (DUIResources::GetFont 查). 空 → caller 自己 SetFont.
    DStringA mainFont;
    DStringA monoFont;

    // ============================================================
    // 语义设计 token (现代 app / desktop app 用) — widget/app 按语义名直接读
    // (theme.panel / theme.accent...), 而非上面 widget-specific 字段.
    // MakeAtlas{Dark,Light} 按设计稿精确赋值; 旧 widget 字段由这些派生 (向后兼容).
    // ============================================================
    DUIColor bg;          // 最底背景
    DUIColor panel;       // 面板 (侧栏/工具区)
    DUIColor panel2;      // 次面板 (hover / 输入底)
    DUIColor raise;       // 抬升面 (滑块槽 / 缩略图底)
    DUIColor line;        // 分隔线
    DUIColor line2;       // 强分隔线 (输入边框)
    DUIColor txt;         // 主文
    DUIColor dim;         // 次文
    DUIColor faint;       // 弱文 (占位 / 序号)
    DUIColor accent;      // 强调色
    DUIColor accentSoft;  // 强调 @ ~16% (选中底)
    DUIColor accentLine;  // 强调 @ ~38% (选中边)
    DUIColor accentText;  // 强调提亮 (选中文字 = mix accent 72% white)
    DUIColor onAccent;    // 强调上的文字 (通常白)
    DUIColor titlebar;    // 标题栏 / 状态栏底
    DFloat radius = 4.0f;      // 圆角基准 (px) —— 旧的单值旋钮, 见下面 radius* 三档
    DFloat rowH = 1.0f;        // 信息密度倍率 (1.0 = 标准)
    DFloat panelAlpha = 1.0f;  // 面板不透明度 (1 = 不透明; <1 配壁纸 = 玻璃)

    // ===================================================================
    // 几何 / 动效 token —— 全部是**逻辑像素**, 用前过 LogicalToPhysical
    // ===================================================================
    //
    // 为什么要这一组: 控件的 OnPaint 里长期散着 3 / 4 / 6 这类裸数字, 后果有二 ——
    //   ① 不成体系: 输入框 3、按钮 4、菜单项 6, 三个数字没有任何关系, 拼在一屏
    //      里就是"每个控件各画各的", 这正是"看着不像一套东西"的来源;
    //   ② 改不动: 想让整个 UI 圆一点 / 松一点, 得翻 6800 行 DUIControl.cpp 逐个改。
    // 收进 theme 之后, 每根轴变成一个旋钮, 而且换肤能整体带走。
    //
    // 踩过的坑 (2026-08): 半径原来是硬编码字面量且**不乘 uiScale**, 而 ax/ay/aw/ah
    // 是已放大的物理像素 —— 2x 屏上按钮尺寸翻倍、圆角还是 4 物理像素, 于是看着是
    // 方块。所有这些 token 都是逻辑值, **务必过 r->LogicalToPhysical()**。

    // --- 圆角三档 (4 的倍数, 成比例才成体系) ---
    DInt32 radiusSm = 4;   // 4  — 小件: 标签 / 输入框 / 下拉条 / 色块
    DInt32 radiusMd = 8;   // 8  — 常规: 按钮 / 菜单项 / 列表行 / 卡片
    DInt32 radiusLg = 12;  // 12 — 大件: 对话框 / 弹层 / 面板
    // "全圆"(胶囊 / 圆点) 没有 token —— 它依赖控件自身高度, 直接写 h/2。

    // --- 间距阶 (4 基数; 同一屏里只用这几档, 才有节奏感) ---
    DInt32 space1 = 4;   // 4
    DInt32 space2 = 8;   // 8
    DInt32 space3 = 12;  // 12
    DInt32 space4 = 16;  // 16
    DInt32 space6 = 24;  // 24

    // --- 描边宽度 (逻辑 px, 可小数 —— SDF 路径支持 1.5px 发丝线) ---
    DFloat strokeThin = 1.0f;   // 1.0 — 常规边框
    DFloat strokeFocus = 2.0f;  // 2.0 — 聚焦态高亮边

    // --- 高度 / 阴影 (配 SDF 的真高斯软阴影用) ---
    // blur = 高斯 sigma; dy = 垂直偏移。视觉模糊半径 ≈ 2*blur。
    DFloat elev1Blur = 4.0f, elev1Dy = 1.0f;   // 4 / 1  — 悬浮的小件 (hover 起来的卡片)
    DFloat elev2Blur = 8.0f, elev2Dy = 2.0f;   // 8 / 2  — 下拉 / 菜单 / 气泡
    DFloat elev3Blur = 16.0f, elev3Dy = 4.0f;  // 16 / 4 — 模态对话框 / 抽屉
    DUIColor shadowColor;        // 阴影色 (含 alpha; 亮色主题该更淡)

    // --- 动效时长 (ms) ---
    // 参考值来自主流设计系统的共识区间: 太快显得生硬, 太慢显得拖沓。
    DInt32 motionFast = 120;  // 120 — 状态切换 (hover / pressed 的底色淡入)
    DInt32 motionBase = 200;  // 200 — 常规 (下拉展开 / 气泡出现)
    DInt32 motionSlow = 320;  // 320 — 大位移 (抽屉滑入 / 页面切换)

    // --- 字阶 (逻辑 px 字号; 用时乘 uiScale) ---
    //
    // 各 App 原来各写各的: LPHttp 16/15/18, LPImage 15/13, demo 15。问题不在
    // 具体数值, 而在**相邻档之间差得太小** —— 16 和 15 肉眼分不出来, 于是"正文"
    // 和"次要信息"看着一样重, 整屏没有主次。这是"排版没设计过"的头号症状。
    //
    // 这里按约 1.25 的比例定四档, 保证**每一档都一眼能分辨**:
    DInt32 fontCaption = 13;  // 13 — 辅助信息: 状态栏 / 提示 / 标签 / 次要说明
    DInt32 fontBody = 16;     // 16 — 正文与控件默认 (2026-08 用户反馈 14 偏小, 定 16)
    DInt32 fontTitle = 20;    // 20 — 区块标题 / 分组头
    DInt32 fontDisplay = 28;  // 28 — 页面主标题 / 空状态大字

    // 语义预设 (desktop app 石墨灰 · app.css 精确 token).
    static DUITheme MakeAtlasDark();
    static DUITheme MakeAtlasLight();

    // 运行时皮肤: 改强调色 (重算 soft/line/text + 派生) / 密度 / 圆角. 就地改.
    DVoid ApplyAccent(DUIColor a);
    DVoid SetDensity(DFloat rh);
    DVoid SetRadius(DFloat rpx);

    // ===== Static 当前 theme =====
    static DUITheme* Current();
    static DVoid SetCurrent(DUITheme* t);

    // 内置 theme factory.
    static DUITheme MakeDark();
    static DUITheme MakeLight();

    // 系统主题感知 — Win 读 HKCU\...\Personalize\AppsUseLightTheme (键不存在 = 老系统, 当 light);
    // Mac 读 NSApp.effectiveAppearance (App 自己指定了外观就跟 App; 还没建 NSApp 时读全局偏好
    // AppleInterfaceStyle, 不存在 = light); Linux 还没接 (GSettings color-scheme), 恒 light.
    // 返 true = 当前是 dark, false = light。外观切换时窗口收到 DUI_EVT_THEME_CHANGED (Win / Mac).
    static DBool IsSystemDarkMode();

    // 一次性设 — 按 OS 当前 light/dark 选 Make{Light,Dark} 并 SetCurrent.
    // 应用收到 DUI_EVT_THEME_CHANGED 后调一次即可跟系统同步.
    // 注意: 内部用 static DUITheme, 多线程别同时调.
    static DVoid ApplySystem();
};
