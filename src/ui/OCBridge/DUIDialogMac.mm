//
//  DUIDialogMac.mm — DUIDialog 的 macOS 实装 (NSOpenPanel / NSSavePanel / NSColorPanel)。
//
//  在这之前 UICore/DUIDialog.cpp 的非 Windows 分支是四个返空的桩 ——
//  而"返空"在本接口里的含义是**用户取消**。于是 Mac 上点"上传"/"下载"每次都得到
//  "已取消", 看起来完全像是自己点错了 (app 的上传下载、app的"打开视频"
//  都卡在这一条上)。
//
//  ── 三条实现上的取舍 ────────────────────────────────────────────────────
//
//  1. **app-modal, 不用 sheet。** 本接口的契约是"同步等到用户选完再返回"
//     (见 DUIDialog.h 抬头)。sheet 那套是 beginSheetModalForWindow: + 完成回调,
//     天然异步; 要把它掰成同步就得在回调外面自己转一个嵌套 runloop —— 而这个
//     接口的调用方 (S3Bridge) 恰恰是为了躲开重入才把弹框挪到自己的 Pump 里的。
//     所以走 [panel runModal]: 它自带模态循环, 同步返回, 没有额外的重入面。
//     代价是 owner 参数在 Mac 上用不上 (app-modal 不挂父窗口), 保留只为签名一致。
//
//  2. **类型过滤走 UTType, 不用 allowedFileTypes。** 后者在 macOS 12 被标
//     deprecated, 而本仓库 mac 档是 -Werror + CMAKE_OSX_DEPLOYMENT_TARGET=12.0,
//     用它直接编不过。UTType 是 macOS 11+ 的接口, 在部署目标之内。
//     认不出来的扩展名 (自造的私有后缀) UTTypeWithFilenameExtension: 会返 nil,
//     跳过即可 —— 把 nil 塞进数组会 crash。**一个都认不出来时不设过滤**,
//     而不是设一个空数组 (空数组 = 什么都选不中, 比不过滤糟得多)。
//
//  3. **NSColorPanel 自己配一个"确定 / 取消"。** 系统的取色面板是 modeless 的,
//     只有一个关闭按钮, 没有确认语义 —— 而 Win 的 ChooseColor 有 OK/Cancel,
//     outOk 出参要的就是这个区分。所以挂一个 accessoryView 放两个按钮, 走
//     runModalForWindow: 等它。
//     NSColorPanel 是**进程级单例**, 用完必须把 target/action 和 accessoryView
//     摘干净, 否则下一次别处用它会踩到我们留下的东西。
//
//  本文件不开 ARC (全仓 ObjC 都是手动引用计数), 凡 alloc 出来的都在同一作用域 release。
//
#include "DConfig.h"
#if defined(BUILD_FOR_MAC)

#include "Component/DI18N.h"
#include "UICore/DUIDialog.h"
#include "UICore/DUIWindow.h"
#include "UICore/DUITheme.h"  // DUIColor

#import <AppKit/AppKit.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

// 定义在 UICore/DUIDialog.cpp (全平台都编, 因此 Linux 的 dreamui_test 测得到)。
// 出参收去重后的小写、不带点的扩展名; allowAll 表示 filter 里出现过 "*.*" / "*"。
extern DInt32 _DUIDialogParseFilterExts(DStringA filter, DStringA* out, DInt32 maxOut, DBool* outAllowAll);

static const DInt32 kMaxExts = 64;

// ---------------------------------------------------------------------------
// 小工具
// ---------------------------------------------------------------------------

static NSString* _NS(DStringA s)
{
    if (s.IsEmpty()) return nil;
    // 非法 UTF-8 时 stringWithUTF8String: 返 nil —— 调用方一律判 nil 后再用。
    return [NSString stringWithUTF8String:s.GetStr()];
}

static DStringA _U8(NSString* s)
{
    if (s == nil) return DStringA();
    const char* u = [s UTF8String];
    return u ? DStringA(u) : DStringA();
}

// AppKit 只能在主线程上开面板。本接口是同步的, 所以非主线程调用时同步派发过去。
// (已经在主线程还 dispatch_sync 到主队列 = 死锁, 必须先判。)
static DVoid _OnMain(void (^blk)(void))
{
    if ([NSThread isMainThread])
        blk();
    else
        dispatch_sync(dispatch_get_main_queue(), blk);
}

// 有没有一个能弹模态的 GUI 会话。
//
// NSApp 在 [NSApplication sharedApplication] 第一次被调之前是 nil —— 命令行工具
// 和 headless 的 dreamui_test 就是这个状态。那时候 runModal / runModalForWindow:
// 要么崩要么挂; 挂在 CI 上尤其糟 (没人点, 只能等 job 超时)。
// 返 false 时各入口按"用户取消"处理 —— 跟没有原生后端的平台一致。
static DBool _HasGuiSession()
{
    return NSApp != nil;
}

// filter → allowedContentTypes。认不出来的扩展名跳过; 一个都没有就不设过滤。
static DVoid _ApplyTypes(NSSavePanel* panel, DStringA filter)
{
    DStringA exts[kMaxExts];
    DBool allowAll = false;
    DInt32 n = _DUIDialogParseFilterExts(filter, exts, kMaxExts, &allowAll);

    if (allowAll || n <= 0)
    {
        // 不限类型。allowsOtherFileTypes 只在设了 allowedContentTypes 时才有意义,
        // 这里干脆整个不设。
        return;
    }

    NSMutableArray<UTType*>* types = [NSMutableArray arrayWithCapacity:(NSUInteger)n];
    for (DInt32 i = 0; i < n; i++)
    {
        NSString* e = _NS(exts[i]);
        if (e == nil) continue;
        UTType* t = [UTType typeWithFilenameExtension:e];
        if (t != nil) [types addObject:t];  // nil 进数组会崩
    }
    if ([types count] == 0) return;  // 全是私有后缀 → 宁可不过滤
    [panel setAllowedContentTypes:types];
    // 过滤之外的文件也允许用户自己敲文件名存 (Save 面板才有实际效果)。
    [panel setAllowsOtherFileTypes:YES];
}

// ---------------------------------------------------------------------------
// OpenFile
// ---------------------------------------------------------------------------

DStringA DUIDialog::OpenFile(DUIWindow* owner, DStringA title, DStringA filter)
{
    (void)owner;  // app-modal, 不挂父窗口 —— 见文件抬头第 1 条
    __block DStringA ret;
    if (!_HasGuiSession()) return ret;
    _OnMain(^{
        @autoreleasepool
        {
            NSOpenPanel* p = [NSOpenPanel openPanel];
            [p setCanChooseFiles:YES];
            [p setCanChooseDirectories:NO];
            [p setAllowsMultipleSelection:NO];
            [p setResolvesAliases:YES];
            // 现代 macOS 的面板不显示 title, 显示的是 message —— 两个都设,
            // 免得标题在某些辅助功能/旧系统上丢掉。
            NSString* t = _NS(title);
            if (t != nil)
            {
                [p setTitle:t];
                [p setMessage:t];
            }
            _ApplyTypes(p, filter);

            if ([p runModal] == NSModalResponseOK)
            {
                NSURL* u = [p URL];
                // 只认本地文件路径: iCloud / 网络位置给的 URL 没有 path,
                // 返空比返一个下游打不开的串好。
                if (u != nil && [u isFileURL]) ret = _U8([u path]);
            }
        }
    });
    return ret;
}

DStringA DUIDialog::OpenFiles(DUIWindow* owner, DStringA title, DStringA filter)
{
    (void)owner;
    __block DStringA ret;
    if (!_HasGuiSession()) return ret;
    _OnMain(^{
        @autoreleasepool
        {
            NSOpenPanel* p = [NSOpenPanel openPanel];
            [p setCanChooseFiles:YES];
            [p setCanChooseDirectories:NO];
            [p setAllowsMultipleSelection:YES];
            [p setResolvesAliases:YES];
            NSString* t = _NS(title);
            if (t != nil)
            {
                [p setTitle:t];
                [p setMessage:t];
            }
            _ApplyTypes(p, filter);

            if ([p runModal] == NSModalResponseOK)
            {
                for (NSURL* u in [p URLs])
                {
                    if (u != nil && [u isFileURL])
                    {
                        DStringA one = _U8([u path]);
                        if (!one.IsEmpty())
                        {
                            if (!ret.IsEmpty()) ret += "\n";
                            ret += one;
                        }
                    }
                }
            }
        }
    });
    return ret;
}

// ---------------------------------------------------------------------------
// SaveFile
// ---------------------------------------------------------------------------

DStringA DUIDialog::SaveFile(DUIWindow* owner, DStringA title, DStringA filter, DStringA defaultName)
{
    (void)owner;
    __block DStringA ret;
    if (!_HasGuiSession()) return ret;
    _OnMain(^{
        @autoreleasepool
        {
            NSSavePanel* p = [NSSavePanel savePanel];
            NSString* t = _NS(title);
            if (t != nil)
            {
                [p setTitle:t];
                [p setMessage:t];
            }
            [p setCanCreateDirectories:YES];
            // 覆盖确认是 NSSavePanel 自带的, 不用像 Win 那样显式要 OFN_OVERWRITEPROMPT。

            // 建议文件名。只取最后一段 —— 调用方给的是"文件名", 但接口是公开的,
            // 真塞进来一个带 '/' 的串的话 nameFieldStringValue 会原样显示成一个
            // 含斜杠的怪名字 (macOS 文件名里 '/' 非法)。
            if (!defaultName.IsEmpty())
            {
                const char* s = defaultName.GetStr();
                DInt32 len = defaultName.GetDataLength();
                DInt32 cut = 0;
                for (DInt32 i = 0; i < len; i++)
                    if (s[i] == '/') cut = i + 1;
                NSString* nm = _NS(DStringA(s + cut));
                if (nm != nil && [nm length] > 0) [p setNameFieldStringValue:nm];
            }
            _ApplyTypes(p, filter);

            if ([p runModal] == NSModalResponseOK)
            {
                NSURL* u = [p URL];
                if (u != nil && [u isFileURL]) ret = _U8([u path]);
            }
        }
    });
    return ret;
}

// ---------------------------------------------------------------------------
// SelectFolder
// ---------------------------------------------------------------------------

DStringA DUIDialog::SelectFolder(DUIWindow* owner, DStringA title)
{
    (void)owner;
    __block DStringA ret;
    if (!_HasGuiSession()) return ret;
    _OnMain(^{
        @autoreleasepool
        {
            NSOpenPanel* p = [NSOpenPanel openPanel];
            [p setCanChooseFiles:NO];
            [p setCanChooseDirectories:YES];
            [p setAllowsMultipleSelection:NO];
            [p setCanCreateDirectories:YES];
            [p setResolvesAliases:YES];
            NSString* t = _NS(title);
            if (t != nil)
            {
                [p setTitle:t];
                [p setMessage:t];
            }

            if ([p runModal] == NSModalResponseOK)
            {
                NSURL* u = [p URL];
                if (u != nil && [u isFileURL]) ret = _U8([u path]);
            }
        }
    });
    return ret;
}

// ---------------------------------------------------------------------------
// PickColor
//
// NSColorPanel 没有确认/取消, 自己贴一个 accessoryView 补上 (见抬头第 3 条)。
// ---------------------------------------------------------------------------

@interface _DUIColorPickHelper : NSObject
@property (assign, nonatomic) BOOL confirmed;
- (void)onOk:(id)sender;
- (void)onCancel:(id)sender;
- (void)onPanelWillClose:(NSNotification*)note;
@end

@implementation _DUIColorPickHelper
- (void)onOk:(id)sender
{
    (void)sender;
    self.confirmed = YES;
    [NSApp stopModal];
    [[NSColorPanel sharedColorPanel] orderOut:nil];
}
- (void)onCancel:(id)sender
{
    (void)sender;
    self.confirmed = NO;
    [NSApp stopModal];
    [[NSColorPanel sharedColorPanel] orderOut:nil];
}
- (void)onPanelWillClose:(NSNotification*)note
{
    // 用户点了面板左上角的关闭按钮 —— 等同取消。不在这里 stopModal 的话
    // runModalForWindow: 会一直挂着, 整个 App 卡死。
    (void)note;
    self.confirmed = NO;
    [NSApp stopModal];
}
@end

DVoid DUIDialog::PickColor(DUIWindow* owner, const DUIColor& initial, DUIColor* outColor, DBool* outOk)
{
    (void)owner;
    if (outOk) *outOk = false;
    if (outColor == NULL) return;
    *outColor = initial;
    if (!_HasGuiSession()) return;

    __block DFloat r = initial.r, g = initial.g, b = initial.b;
    __block DBool ok = false;

    _OnMain(^{
        @autoreleasepool
        {
            NSColorPanel* cp = [NSColorPanel sharedColorPanel];
            _DUIColorPickHelper* helper = [[_DUIColorPickHelper alloc] init];

            // 确定 / 取消 —— 横排两个按钮, 贴在面板底部。
            NSView* acc = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, 220, 40)];
            NSButton* cancel = [[NSButton alloc] initWithFrame:NSMakeRect(10, 6, 96, 28)];
            [cancel setTitle:@"Cancel"];
            [cancel setBezelStyle:NSBezelStyleRounded];
            [cancel setTarget:helper];
            [cancel setAction:@selector(onCancel:)];
            NSButton* okBtn = [[NSButton alloc] initWithFrame:NSMakeRect(114, 6, 96, 28)];
            [okBtn setTitle:@"OK"];
            [okBtn setBezelStyle:NSBezelStyleRounded];
            [okBtn setKeyEquivalent:@"\r"];  // 回车 = 确定
            [okBtn setTarget:helper];
            [okBtn setAction:@selector(onOk:)];
            [acc addSubview:cancel];
            [acc addSubview:okBtn];

            // Win 侧 ChooseColor 忽略 alpha, 这里也关掉取色面板的 alpha 滑块,
            // 保持两端一致 (DUIDialog.h 写明了 "alpha 在 Win 上被忽略")。
            [cp setShowsAlpha:NO];
            // sRGB 取色: DUIColor 是 0..1 的 RGB, 不做色彩管理转换。用
            // deviceRGB 的话在广色域屏上取到的数跟页面画出来的对不上。
            NSColor* init = [NSColor colorWithSRGBRed:(CGFloat)initial.r
                                                green:(CGFloat)initial.g
                                                 blue:(CGFloat)initial.b
                                                alpha:1.0];
            [cp setColor:init];
            [cp setAccessoryView:acc];
            [[NSNotificationCenter defaultCenter] addObserver:helper
                                                     selector:@selector(onPanelWillClose:)
                                                         name:NSWindowWillCloseNotification
                                                       object:cp];

            [cp makeKeyAndOrderFront:nil];
            [NSApp runModalForWindow:cp];

            if (helper.confirmed)
            {
                NSColor* c = [[cp color] colorUsingColorSpace:[NSColorSpace sRGBColorSpace]];
                if (c != nil)
                {
                    r = (DFloat)[c redComponent];
                    g = (DFloat)[c greenComponent];
                    b = (DFloat)[c blueComponent];
                    ok = true;
                }
            }

            // 收摊 —— NSColorPanel 是进程级单例, 留下 target/action/accessoryView
            // 会让下一个用它的人踩到我们的按钮。
            [[NSNotificationCenter defaultCenter] removeObserver:helper];
            [cp setAccessoryView:nil];
            [cancel setTarget:nil];
            [okBtn setTarget:nil];
            [cancel release];
            [okBtn release];
            [acc release];
            [helper release];
        }
    });

    if (ok)
    {
        outColor->r = r;
        outColor->g = g;
        outColor->b = b;
        outColor->a = 1.0f;
        if (outOk) *outOk = true;
    }
}

#endif  // BUILD_FOR_MAC
