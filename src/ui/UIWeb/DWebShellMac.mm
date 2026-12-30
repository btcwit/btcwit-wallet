//
//  DWebShellMac.mm — 见 DWebShellMac.h. 正文原样来自 CCChat/mac/main.mm.
//
#import <Cocoa/Cocoa.h>
#import <WebKit/WebKit.h>
#include "DWebShellMac.h"
#include "DWebView.h"
#include "Base/DFile.h"
#include "Base/DPath.h"
#include "Base/DStdLib.h"
#include "Component/DI18N.h"

DBool DWebShellMac::Exists(const DStringA& p)
{
    DFile f;
    if (!f.OpenFileRead(p.GetStr())) return false;
    f.Close();
    return true;
}

DStringA DWebShellMac::ResDir(DCStr sub)
{
    @autoreleasepool
    {
        NSString* rp = [[NSBundle mainBundle] resourcePath];
        const char* c = rp ? [rp UTF8String] : NULL;
        if (c) return DPath::Join(DStringA(c), DStringA(sub));
    }
    return DPath::Join(DPath::GetExeDir(), DStringA(sub));
}

DStringA DWebShellMac::ToFileUrl(const DStringA& path)
{
    DStringA u("file://");
    DCStr s = path.GetStr();
    if (s[0] != '/') u += "/";
    static const DChar hex[] = "0123456789ABCDEF";
    for (DInt32 i = 0; s[i]; i++)
    {
        DByte c = (DByte)s[i];
        if (c == '\\')
        {
            u += "/";
            continue;
        }
        DBool keep = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '/' ||
                     c == ':' || c == '-' || c == '_' || c == '.' || c == '~';
        if (keep)
        {
            DChar b[2] = { (DChar)c, 0 };
            u += b;
        }
        else
        {
            DChar b[4] = { '%', hex[c >> 4], hex[c & 15], 0 };
            u += b;
        }
    }
    return u;
}

DVoid DWebShellMac::TakeShotAndQuit(DWebView* web, DCStr shotPath)
{
    WKWebView* wv = (__bridge WKWebView*)(web ? web->NativeView() : NULL);
    if (!wv) { [NSApp terminate:nil]; return; }
    NSString* path = shotPath ? [NSString stringWithUTF8String:shotPath] : nil;
    DStringA keep(shotPath ? shotPath : "");
    WKSnapshotConfiguration* cfg = [[WKSnapshotConfiguration alloc] init];
    [cfg setAfterScreenUpdates:YES];
    [wv takeSnapshotWithConfiguration:cfg completionHandler:^(NSImage* img, NSError* err) {
        if (!img)
            DPrintf("shot failed: %s\n", err ? [[err localizedDescription] UTF8String] : "?");
        else
        {
            CGImageRef cg = [img CGImageForProposedRect:NULL context:nil hints:nil];
            NSBitmapImageRep* rep = cg ? [[NSBitmapImageRep alloc] initWithCGImage:cg] : nil;
            NSData* png = rep ? [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}] : nil;
            if (png && path) [png writeToFile:path atomically:YES];
            if (rep) [rep release];
            DPrintf("shot: %s (%dx%d)\n", keep.GetStr(), (int)[img size].width, (int)[img size].height);
        }
        [cfg release];
        [NSApp terminate:nil];
    }];
}

DStringA DWebShellMac::FindPage(DCStr devDir, DCStr name)
{
    if (devDir && devDir[0])
    {
        DStringA dev = DPath::Join(DStringA(devDir), DStringA(name));
        if (Exists(dev)) return dev;    // 开发期直接读源码树, 改页面不用重编
    }
    // 装好之后: .app/Contents/Resources/web/ (问 NSBundle 要, 不从 exe 路径往上爬); 非 bundle 退 exe 旁 web/
    DStringA p = DPath::Join(ResDir("web"), DStringA(name));
    if (Exists(p)) return p;
    return DStringA();
}

DVoid DWebShellMac::StyleWindow(DVoid* nsWindow, DInt32 minW, DInt32 minH, DFloat r, DFloat g, DFloat b, DBool frameless)
{
    NSWindow* w = (__bridge NSWindow*)nsWindow;
    if (!w) return;
    if (frameless)
    {
        // 无边框风格: 顶上留给系统三个灯 + 一条自绘拖动带 (壳再 SetTitlebarDragHeight)
        [w setTitlebarAppearsTransparent:YES];
        [w setTitleVisibility:NSWindowTitleHidden];
        [w setStyleMask:[w styleMask] | NSWindowStyleMaskFullSizeContentView];
    }
    [w setContentMinSize:NSMakeSize(minW, minH)];
    [w setBackgroundColor:[NSColor colorWithSRGBRed:r green:g blue:b alpha:1.0]];
    [w center];
}

static NSString* _NS(const DStringA& s)
{
    NSString* ns = s.GetStr() ? [NSString stringWithUTF8String:s.GetStr()] : nil;
    return ns ? ns : @"";
}

DVoid DWebShellMac::BuildStandardMenu(DCStr appName)
{
    @autoreleasepool
    {
        DStringA app(appName ? appName : "");
        NSMenu* bar = [[NSMenu alloc] init];
        NSMenuItem* appItem = [[NSMenuItem alloc] init];
        [bar addItem:appItem];

        NSMenu* appMenu = [[NSMenu alloc] init];
        DStringA about("About "); about += app;
        DStringA hide("Hide "); hide += app;
        DStringA quit("Quit "); quit += app;
        [appMenu addItemWithTitle:_NS(about) action:@selector(orderFrontStandardAboutPanel:) keyEquivalent:@""];
        [appMenu addItem:[NSMenuItem separatorItem]];
        [[appMenu addItemWithTitle:_NS(hide) action:@selector(hide:) keyEquivalent:@"h"]
            setKeyEquivalentModifierMask:NSEventModifierFlagCommand];
        [appMenu addItem:[NSMenuItem separatorItem]];
        [[appMenu addItemWithTitle:_NS(quit) action:@selector(terminate:) keyEquivalent:@"q"]
            setKeyEquivalentModifierMask:NSEventModifierFlagCommand];
        [appItem setSubmenu:appMenu];

        NSMenuItem* editItem = [[NSMenuItem alloc] init];
        [bar addItem:editItem];
        NSMenu* edit = [[NSMenu alloc] initWithTitle:@"Edit"];
        [[edit addItemWithTitle:@"Undo" action:@selector(undo:) keyEquivalent:@"z"]
            setKeyEquivalentModifierMask:NSEventModifierFlagCommand];
        [[edit addItemWithTitle:@"Redo" action:@selector(redo:) keyEquivalent:@"z"]
            setKeyEquivalentModifierMask:NSEventModifierFlagCommand | NSEventModifierFlagShift];
        [edit addItem:[NSMenuItem separatorItem]];
        [[edit addItemWithTitle:@"Cut" action:@selector(cut:) keyEquivalent:@"x"]
            setKeyEquivalentModifierMask:NSEventModifierFlagCommand];
        [[edit addItemWithTitle:@"Copy" action:@selector(copy:) keyEquivalent:@"c"]
            setKeyEquivalentModifierMask:NSEventModifierFlagCommand];
        [[edit addItemWithTitle:@"Paste" action:@selector(paste:) keyEquivalent:@"v"]
            setKeyEquivalentModifierMask:NSEventModifierFlagCommand];
        [[edit addItemWithTitle:@"Select All" action:@selector(selectAll:) keyEquivalent:@"a"]
            setKeyEquivalentModifierMask:NSEventModifierFlagCommand];
        [editItem setSubmenu:edit];

        NSMenuItem* winItem = [[NSMenuItem alloc] init];
        [bar addItem:winItem];
        NSMenu* wm = [[NSMenu alloc] initWithTitle:@"Window"];
        [[wm addItemWithTitle:@"Minimize" action:@selector(performMiniaturize:) keyEquivalent:@"m"]
            setKeyEquivalentModifierMask:NSEventModifierFlagCommand];
        [wm addItemWithTitle:@"Zoom" action:@selector(performZoom:) keyEquivalent:@""];
        [winItem setSubmenu:wm];
        [NSApp setWindowsMenu:wm];

        [NSApp setMainMenu:bar];
        // MRC: setMainMenu / setSubmenu / addItem 各自 retain 了, 放掉我们手里的那一份
        [appItem release]; [editItem release]; [winItem release];
        [appMenu release]; [edit release]; [wm release]; [bar release];
    }
}

DVoid* DWebShellMac::StartHeartbeat(DDouble intervalSec, DDouble leewaySec, TickFn fn, DVoid* ud)
{
    dispatch_source_t t = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
    if (!t) return NULL;
    dispatch_source_set_timer(t, dispatch_time(DISPATCH_TIME_NOW, 0),
                              (uint64_t)(intervalSec * NSEC_PER_SEC), (uint64_t)(leewaySec * NSEC_PER_SEC));
    dispatch_source_set_event_handler(t, ^{ if (fn) fn(ud); });
    dispatch_resume(t);
    return (DVoid*)t;   // MRC: create 给的 +1 归调方, StopHeartbeat 里 release
}

DVoid DWebShellMac::StopHeartbeat(DVoid* source)
{
    if (!source) return;
    dispatch_source_t t = (dispatch_source_t)source;
    dispatch_source_cancel(t);
    dispatch_release(t);
}
