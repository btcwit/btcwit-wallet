//
//  DUITheme.cpp
//

#include "DUITheme.h"

#if defined(BUILD_FOR_WINDOWS)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif
#if defined(BUILD_FOR_MAC)
DBool DUIMacIsSystemDarkMode();  // OCBridge/DUIWindowMac.mm: NSApp.effectiveAppearance
#endif


static DUITheme g_default = DUITheme::MakeDark();
static DUITheme* g_current = &g_default;
// ApplySystem 内部要给 SetCurrent 传地址 — 临时挂 static, 避免 caller
// 必须自己持 DUITheme 实例 (ApplySystem 内 stack 实例出函数就析构, 不可).
static DUITheme g_systemDark = DUITheme::MakeDark();
static DUITheme g_systemLight = DUITheme::MakeLight();


DUITheme* DUITheme::Current()
{
    return g_current;
}

DVoid DUITheme::SetCurrent(DUITheme* t)
{
    g_current = t ? t : &g_default;
}

DBool DUITheme::IsSystemDarkMode()
{
#if defined(BUILD_FOR_WINDOWS)
    // HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize
    // → AppsUseLightTheme (DWORD): 0 = dark, 1 = light. Win10 1809+ 才有,
    // 老 Win 默认 light. Win11 同名 key 行为一致.
    HKEY key = NULL;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize", 0,
                      KEY_READ, &key) != ERROR_SUCCESS)
        return false;
    DWORD value = 1, sz = sizeof(value), type = 0;
    LONG r = RegQueryValueExA(key, "AppsUseLightTheme", NULL, &type, (LPBYTE)&value, &sz);
    RegCloseKey(key);
    if (r != ERROR_SUCCESS || type != REG_DWORD) return false;
    return value == 0;  // 0 = dark
#elif defined(BUILD_FOR_MAC)
    return DUIMacIsSystemDarkMode();  // 以前这里恒 false (mac 上 "跟随系统" 永远是浅色)
#else
    // Linux (GSettings `org.gnome.desktop.interface color-scheme`) 还没接, 默认 light.
    return false;
#endif
}

DVoid DUITheme::ApplySystem()
{
    SetCurrent(IsSystemDarkMode() ? &g_systemDark : &g_systemLight);
}


static DUIColor _C(DFloat r, DFloat g, DFloat b, DFloat a)
{
    DUIColor c = { r, g, b, a };
    return c;
}

// 0xRRGGBB → DUIColor (a=1). 设计稿 hex token 直译.
static DUIColor _RGBHex(DUInt32 rgb)
{
    return _C((DFloat)((rgb >> 16) & 0xFF) / 255.0f, (DFloat)((rgb >> 8) & 0xFF) / 255.0f,
              (DFloat)(rgb & 0xFF) / 255.0f, 1.0f);
}

// 几何 / 动效 token 的默认值 —— **每个 Make* 都必须调到**, 否则那些字段是未初始化
// 的野值 (theme 是裸 struct, 没有构造函数)。挂在 _FillSemanticFromWidget 和
// _DeriveWidgetFields 里, 是因为 4 个工厂函数各自至少走其中一个, 谁也漏不掉。
//
// 数值取 4 的倍数 —— 成体系的关键不在于某个数字"对不对", 而在于同一屏里的数字
// **彼此成比例**。原来输入框 3 / 按钮 4 / 菜单项 6, 三个数没有任何关系, 拼在一起
// 就是"每个控件各画各的"。
static DVoid _FillGeometryTokens(DUITheme& t)
{
    t.radiusSm = 4;
    t.radiusMd = 8;
    t.radiusLg = 12;

    t.space1 = 4;
    t.space2 = 8;
    t.space3 = 12;
    t.space4 = 16;
    t.space6 = 24;

    t.strokeThin = 1.0f;
    t.strokeFocus = 2.0f;

    // 阴影: blur 是高斯 sigma, 视觉模糊半径 ≈ 2*blur. dy 给"光从上方来"的错觉。
    t.elev1Blur = 4.0f;
    t.elev1Dy = 1.0f;
    t.elev2Blur = 8.0f;
    t.elev2Dy = 2.0f;
    t.elev3Blur = 16.0f;
    t.elev3Dy = 4.0f;
    // 默认按暗色主题给 (纯黑半透); 亮色主题在自己的 Make* 里覆盖成更淡的。
    t.shadowColor = _C(0.0f, 0.0f, 0.0f, 0.45f);

    t.motionFast = 120;
    t.motionBase = 200;
    t.motionSlow = 320;

    t.fontCaption = 13;
    t.fontBody = 16;
    t.fontTitle = 20;
    t.fontDisplay = 28;
}

// 既有 widget-specific 字段 → 语义 token (只填语义, 不动 widget 字段 → 既有外观不变).
// MakeDark/MakeLight 末尾调, 让语义名可读且不破坏 image-diff 基线.
static DVoid _FillSemanticFromWidget(DUITheme& t)
{
    _FillGeometryTokens(t);
    t.bg = t.windowBg;
    t.panel = t.buttonBg;
    t.panel2 = t.buttonBgHot;
    t.raise = t.scrollTrack;
    t.line = t.borderNormal;
    t.line2 = t.borderNormal;
    t.txt = t.textPrimary;
    t.dim = t.textSecondary;
    t.faint = t.textDisabled;
    t.accent = t.borderFocus;
    t.accentSoft = _C(t.borderFocus.r, t.borderFocus.g, t.borderFocus.b, 0.16f);
    t.accentLine = _C(t.borderFocus.r, t.borderFocus.g, t.borderFocus.b, 0.38f);
    t.accentText = t.borderFocus;
    t.onAccent = _C(1.0f, 1.0f, 1.0f, 1.0f);
    t.titlebar = t.windowBg;
    t.radius = 6.0f;
    t.rowH = 1.0f;
    t.panelAlpha = 1.0f;
}

// 语义 token → 既有 widget-specific 字段 (让 35 个既有 widget 在语义主题下也正确着色).
static DVoid _DeriveWidgetFields(DUITheme& t)
{
    _FillGeometryTokens(t);
    t.windowBg = t.bg;
    t.borderNormal = t.line2;
    t.borderFocus = t.accent;
    t.textPrimary = t.txt;
    t.textSecondary = t.dim;
    t.textOnLight = t.txt;
    t.textDisabled = t.faint;
    t.buttonBg = t.panel2;
    t.buttonBgHot = t.raise;
    t.buttonBgPressed = t.line2;
    t.buttonBorderLight = t.line2;
    t.buttonBorderDark = t.line;
    t.editBg = t.bg;
    t.editText = t.txt;
    t.caretColor = t.txt;
    t.selectionBg = t.accentSoft;
    t.checkBg = t.panel2;
    t.checkBgHot = t.raise;
    t.checkMark = t.accent;
    t.scrollTrack = t.raise;
    t.scrollThumb = t.line2;
    t.scrollThumbPressed = t.dim;
    t.listBg = t.panel;
    t.listSelected = t.accentSoft;
    t.listHover = t.panel2;
    t.listBorder = t.line;
    t.popupShadow = _C(0.0f, 0.0f, 0.0f, 0.5f);
    t.comboBg = t.panel2;
    t.comboBgHot = t.raise;
    t.comboBgOpen = t.raise;
    t.comboArrow = t.dim;
}


DUITheme DUITheme::MakeDark()
{
    DUITheme t;
    t.windowBg = _C(0.10f, 0.12f, 0.15f, 1.0f);
    t.borderNormal = _C(0.50f, 0.50f, 0.50f, 1.0f);
    t.borderFocus = _C(0.30f, 0.50f, 1.00f, 1.0f);
    t.textPrimary = _C(1.00f, 1.00f, 1.00f, 1.0f);
    t.textSecondary = _C(0.70f, 0.75f, 0.80f, 1.0f);
    t.textOnLight = _C(0.00f, 0.00f, 0.00f, 1.0f);
    t.textDisabled = _C(0.45f, 0.45f, 0.50f, 1.0f);
    t.buttonBg = _C(0.30f, 0.30f, 0.30f, 1.0f);
    t.buttonBgHot = _C(0.40f, 0.40f, 0.40f, 1.0f);
    t.buttonBgPressed = _C(0.50f, 0.50f, 0.50f, 1.0f);
    t.buttonBorderLight = _C(1.00f, 1.00f, 1.00f, 1.0f);
    t.buttonBorderDark = _C(0.10f, 0.10f, 0.10f, 1.0f);
    t.editBg = _C(1.00f, 1.00f, 1.00f, 1.0f);
    t.editText = _C(0.00f, 0.00f, 0.00f, 1.0f);
    t.caretColor = _C(0.00f, 0.00f, 0.00f, 1.0f);
    t.selectionBg = _C(0.30f, 0.50f, 1.00f, 0.4f);
    t.checkBg = _C(0.30f, 0.30f, 0.30f, 1.0f);
    t.checkBgHot = _C(0.40f, 0.40f, 0.40f, 1.0f);
    t.checkMark = _C(1.00f, 1.00f, 1.00f, 1.0f);
    t.scrollTrack = _C(0.18f, 0.18f, 0.20f, 1.0f);
    t.scrollThumb = _C(0.45f, 0.45f, 0.45f, 1.0f);
    t.scrollThumbPressed = _C(0.70f, 0.70f, 0.70f, 1.0f);
    t.listBg = _C(0.13f, 0.14f, 0.16f, 1.0f);
    t.listSelected = _C(0.25f, 0.45f, 0.85f, 1.0f);
    t.listHover = _C(0.30f, 0.45f, 0.85f, 1.0f);
    t.listBorder = _C(0.50f, 0.55f, 0.65f, 1.0f);
    t.popupShadow = _C(0.00f, 0.00f, 0.00f, 0.35f);
    t.comboBg = _C(0.25f, 0.25f, 0.25f, 1.0f);
    t.comboBgHot = _C(0.30f, 0.30f, 0.30f, 1.0f);
    t.comboBgOpen = _C(0.35f, 0.35f, 0.35f, 1.0f);
    t.comboArrow = _C(0.85f, 0.85f, 0.90f, 1.0f);
    _FillSemanticFromWidget(t);  // 填语义 token (不动 widget 字段 → 既有外观不变)
    return t;
}


DUITheme DUITheme::MakeLight()
{
    DUITheme t;
    t.windowBg = _C(0.92f, 0.93f, 0.95f, 1.0f);
    t.borderNormal = _C(0.65f, 0.65f, 0.70f, 1.0f);
    t.borderFocus = _C(0.20f, 0.45f, 0.90f, 1.0f);
    t.textPrimary = _C(0.10f, 0.10f, 0.12f, 1.0f);
    t.textSecondary = _C(0.40f, 0.40f, 0.45f, 1.0f);
    t.textOnLight = _C(0.00f, 0.00f, 0.00f, 1.0f);
    t.textDisabled = _C(0.65f, 0.65f, 0.70f, 1.0f);
    t.buttonBg = _C(0.85f, 0.85f, 0.88f, 1.0f);
    t.buttonBgHot = _C(0.92f, 0.92f, 0.95f, 1.0f);
    t.buttonBgPressed = _C(0.75f, 0.75f, 0.80f, 1.0f);
    t.buttonBorderLight = _C(1.00f, 1.00f, 1.00f, 1.0f);
    t.buttonBorderDark = _C(0.50f, 0.50f, 0.55f, 1.0f);
    t.editBg = _C(1.00f, 1.00f, 1.00f, 1.0f);
    t.editText = _C(0.00f, 0.00f, 0.00f, 1.0f);
    t.caretColor = _C(0.00f, 0.00f, 0.00f, 1.0f);
    t.selectionBg = _C(0.30f, 0.50f, 1.00f, 0.35f);
    t.checkBg = _C(0.95f, 0.95f, 0.97f, 1.0f);
    t.checkBgHot = _C(0.85f, 0.85f, 0.90f, 1.0f);
    t.checkMark = _C(0.10f, 0.10f, 0.12f, 1.0f);
    t.scrollTrack = _C(0.85f, 0.85f, 0.88f, 1.0f);
    t.scrollThumb = _C(0.55f, 0.55f, 0.60f, 1.0f);
    t.scrollThumbPressed = _C(0.35f, 0.35f, 0.40f, 1.0f);
    t.listBg = _C(1.00f, 1.00f, 1.00f, 1.0f);
    t.listSelected = _C(0.20f, 0.45f, 0.90f, 1.0f);
    t.listHover = _C(0.85f, 0.90f, 1.00f, 1.0f);
    t.listBorder = _C(0.65f, 0.65f, 0.70f, 1.0f);
    t.popupShadow = _C(0.00f, 0.00f, 0.00f, 0.20f);
    t.comboBg = _C(0.98f, 0.98f, 1.00f, 1.0f);
    t.comboBgHot = _C(0.92f, 0.95f, 1.00f, 1.0f);
    t.comboBgOpen = _C(0.88f, 0.92f, 1.00f, 1.0f);
    t.comboArrow = _C(0.10f, 0.10f, 0.12f, 1.0f);
    _FillSemanticFromWidget(t);  // 填语义 token (不动 widget 字段 → 既有外观不变)
    // 亮色主题阴影要淡 (理由同 MakeAtlasLight).
    t.shadowColor = _C(0.06f, 0.08f, 0.12f, 0.16f);
    return t;
}


// ============================================================
// 语义 token 主题 (desktop app) + 运行时皮肤
// ============================================================

DVoid DUITheme::ApplyAccent(DUIColor a)
{
    DBool isLight = (bg.r + bg.g + bg.b) > 1.5f;
    accent = a;
    accentSoft = _C(a.r, a.g, a.b, isLight ? 0.13f : 0.16f);
    accentLine = _C(a.r, a.g, a.b, 0.38f);
    accentText = isLight ? _C(a.r * 0.80f, a.g * 0.80f, a.b * 0.80f, 1.0f)
                         : _C(a.r * 0.72f + 0.28f, a.g * 0.72f + 0.28f, a.b * 0.72f + 0.28f, 1.0f);
    onAccent = _C(1.0f, 1.0f, 1.0f, 1.0f);
    // 重新派生受 accent 影响的旧 widget 字段
    borderFocus = a;
    selectionBg = accentSoft;
    listSelected = accentSoft;
    checkMark = a;
}

DVoid DUITheme::SetDensity(DFloat rh)
{
    rowH = (rh > 0.5f && rh < 2.0f) ? rh : 1.0f;
}
DVoid DUITheme::SetRadius(DFloat rpx)
{
    radius = (rpx >= 0.0f && rpx <= 40.0f) ? rpx : 12.0f;
}

DUITheme DUITheme::MakeAtlasDark()
{
    DUITheme t;
    t.bg = _RGBHex(0x15171a);
    t.panel = _RGBHex(0x1d2024);
    t.panel2 = _RGBHex(0x24272b);
    t.raise = _RGBHex(0x2b2f34);
    t.line = _RGBHex(0x303338);
    t.line2 = _RGBHex(0x3a3e44);
    t.txt = _RGBHex(0xe7e9ec);
    t.dim = _RGBHex(0x8e9398);
    t.faint = _RGBHex(0x5f646a);
    t.titlebar = _RGBHex(0x101214);
    t.radius = 12.0f;
    t.rowH = 1.0f;
    t.panelAlpha = 1.0f;
    t.ApplyAccent(_RGBHex(0x2A6FDB));  // 设 accent + soft/line/text
    _DeriveWidgetFields(t);            // 语义 → 既有 widget 字段
    return t;
}

DUITheme DUITheme::MakeAtlasLight()
{
    DUITheme t;
    t.bg = _RGBHex(0xf5f7fa);
    t.panel = _RGBHex(0xffffff);
    t.panel2 = _RGBHex(0xf1f5f9);
    t.raise = _RGBHex(0xe2e8f0);
    t.line = _RGBHex(0xe5eaf0);
    t.line2 = _RGBHex(0xcbd5e1);
    t.txt = _RGBHex(0x0f172a);
    t.dim = _RGBHex(0x475569);
    t.faint = _RGBHex(0x94a3b8);
    t.titlebar = _RGBHex(0xf3f6fa);
    t.radius = 12.0f;
    t.rowH = 1.0f;
    t.panelAlpha = 1.0f;
    t.ApplyAccent(_RGBHex(0x2563EB));
    _DeriveWidgetFields(t);
    // 亮色主题的阴影要淡得多 —— 暗色下的纯黑半透打在浅底上是"脏"而不是"浮起来".
    t.shadowColor = _C(0.06f, 0.08f, 0.14f, 0.12f);  // 偏冷的极淡灰蓝
    return t;
}
