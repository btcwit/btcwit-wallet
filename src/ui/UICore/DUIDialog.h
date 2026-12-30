//
//  DUIDialog.h
//
//  原生系统对话框 — Open/Save file picker, Folder picker, Color picker.
//  各平台调原生 API, 不自己画 modal 窗口. 内部 modal 等待 → 同步返结果.
//
//  后端现状 (2026-09):
//    Windows  OPENFILENAME / SHBrowseForFolder / CHOOSECOLOR
//    macOS    NSOpenPanel / NSSavePanel / NSColorPanel  (OCBridge/DUIDialogMac.mm)
//    Linux    XDG 桌面门户 (org.freedesktop.portal.FileChooser, D-Bus; UICore/DUIDialogLinux.cpp) ——
//             弹的是桌面自己的原生对话框 (GNOME / KDE …), 不链 GTK。没有门户 / 会话总线时按"用户取消"返回。
//             PickColor 门户没有对应的对话框, 仍按取消返回。
//    其它     **没有后端** —— 四个入口一律返"用户取消" (空串 / outOk=false)。
//             iOS 的 UIDocumentPicker 是异步 delegate, 跟本接口的同步契约对不上, 要接得先改接口形状。
//
//  两条 macOS 上的语义差异, 调用方要知道:
//    · **owner 被忽略** —— Mac 走 app-modal (panel runModal), 不挂父窗口。
//      挂父窗口的 sheet 那套是异步回调, 跟"同步返结果"这条契约冲突。
//    · **PickColor 的确认/取消是自己贴上去的** —— 系统取色面板本身是 modeless、
//      只有一个关闭按钮, 没有 OK/Cancel。实装在面板底部加了一对按钮来对上
//      outOk 这个出参; 点关闭按钮等同取消。
//
//  没有 GUI 会话时 (命令行工具 / headless CI, NSApp 还是 nil) 四个入口同样按
//  "用户取消"返回 —— 不去弹一个没人能点的模态框。
//
//  使用模式:
//    DStringA path = DUIDialog::OpenFile(&win, "Open Image",
//                                         "Images\0*.png;*.jpg\0All\0*.*\0");
//    if (!path.IsEmpty()) {
//        // 用户选了文件
//    }
//

#pragma once

#include "DConfig.h"
#include "DTypes.h"
#include "Base/DString.h"

class DUIWindow;
struct DUIColor;


class DAPI DUIDialog
{
public:
    // Open file picker (single file). owner 可 NULL (无 parent 窗口).
    //
    // filter 格式: 跟 Win COMMDLG 一致 — pair of "<display>\0<pattern>\0",
    // 整 list 以双 \0 结束. e.g.:
    //   "Text Files\0*.txt\0All Files\0*.*\0"
    // Mac/Linux 把 filter 解析成 extension list 转给原生 API.
    //
    // 返用户选的文件绝对路径 (UTF-8). 用户 cancel → 空字串.
    static DStringA OpenFile(DUIWindow* owner, DStringA title, DStringA filter);

    // 多文件选择器 (multi-file). 返 '\n' 分隔的 UTF-8 绝对路径列表; 用户 cancel → 空字串.
    static DStringA OpenFiles(DUIWindow* owner, DStringA title, DStringA filter);

    // Save file picker. defaultName 是建议的文件名 (用户可改).
    // filter / 返值同 OpenFile.
    static DStringA SaveFile(DUIWindow* owner, DStringA title, DStringA filter,
                              DStringA defaultName);

    // 选目录 (single). 返绝对路径 / 空.
    static DStringA SelectFolder(DUIWindow* owner, DStringA title);

    // 颜色选择器. initial = 初始颜色 (RGBA 0..1, alpha 在 Win 上被忽略).
    // 返用户选的色; cancel 时返 initial. ok 出参表是否用户确认 (NULL 不要).
    static DVoid PickColor(DUIWindow* owner, const DUIColor& initial,
                            DUIColor* outColor, DBool* outOk);
};
