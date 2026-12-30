//
//  DUIWindowMac.mm — Phase 0.5 Cocoa NSWindow 实装.
//
//  目标: 在 macOS (BUILD_FOR_MAC) 提供 DUIWindow 的 native 实现.
//  iOS (BUILD_FOR_IOS) 也走本文件 (UIKit 分支), 但 Phase 0.5 暂只覆盖 Mac;
//  iOS 留 placeholder, Create 失败.
//

#include "DConfig.h"
#if defined(BUILD_FOR_MAC) || defined(BUILD_FOR_IOS)

#include "UICore/DUIWindow.h"
#include "UICore/DUIScreen.h"
#include "Base/DAPI.h"
#include "Base/DNew.h"
#include "Base/DStdLib.h"
#include "Base/DMemAlloc.h"
#include "Component/DI18N.h"

#if defined(BUILD_FOR_MAC)
#import <Cocoa/Cocoa.h>
#endif


// 环形事件队列 (跟 .cpp 里同结构, 单独 copy 以避免链接耦合).
#define _DUIEV_CAP_MAC 256
struct _DUIEvQMac
{
    DUIEvent buf[_DUIEV_CAP_MAC];
    DInt32 head;
    DInt32 tail;
    _DUIEvQMac() : head(0), tail(0) {}
    DBool Push(const DUIEvent& e)
    {
        DInt32 next = (tail + 1) % _DUIEV_CAP_MAC;
        if (next == head) return false;
        buf[tail] = e;
        tail = next;
        return true;
    }
    DBool Pop(DUIEvent* out)
    {
        if (head == tail) return false;
        *out = buf[head];
        head = (head + 1) % _DUIEV_CAP_MAC;
        return true;
    }
};


#if defined(BUILD_FOR_MAC)

@class DUIWindowMacView;
@class DUIWindowMacDelegate;

struct DUIWindow::Impl
{
    NSWindow* win;
    DUIWindowMacView* view;
    DUIWindowMacDelegate* delegate;
    DBool alive;
    DBool visible;
    DBool frameless;  // Create 时传了 DUI_WIN_FRAMELESS
    DInt32 width;
    DInt32 height;
    DStringA lastError;
    _DUIEvQMac q;
    // Blit 内容 — 上次 caller 提供的 buffer (深拷一份, drawRect 时画).
    DByte* blitBuf;
    DInt32 blitW;
    DInt32 blitH;
    // 输入法候选框位置 (SetIMECandidatePos 给的, 视图坐标); 没给过就用最近一次鼠标按下的位置。
    DBool imePosSet;
    DInt32 imeX;
    DInt32 imeY;
    HitTestFn hitTestFn;
    DVoid* hitTestUd;
    Impl()
        : win(nil),
          view(nil),
          delegate(nil),
          alive(false),
          visible(false),
          frameless(false),
          width(0),
          height(0),
          blitBuf(NULL),
          blitW(0),
          blitH(0),
          imePosSet(false),
          imeX(0),
          imeY(0),
          hitTestFn(NULL),
          hitTestUd(NULL)
    {
    }
};

// 修饰键: 鼠标和键盘事件共用 (以前只有鼠标事件填了, 键盘事件的 modifiers 恒为 0 ——
// ⌘C / ⌘V / Shift 选区 / Shift+Tab 全都失效)。⌘ → SUPER; DreamUI 的控件把 CTRL | SUPER 都当快捷键修饰键。
static DInt32 _MacModsToDUI(NSEventModifierFlags f)
{
    DInt32 m = 0;
    if (f & NSEventModifierFlagShift) m |= DUI_MOD_SHIFT;
    if (f & NSEventModifierFlagControl) m |= DUI_MOD_CTRL;
    if (f & NSEventModifierFlagOption) m |= DUI_MOD_ALT;
    if (f & NSEventModifierFlagCommand) m |= DUI_MOD_SUPER;
    if (f & NSEventModifierFlagCapsLock) m |= DUI_MOD_CAPS_LOCK;
    return m;
}

// Custom NSView — 接 mouse/key events + drawRect 上 blit buf.
// 实现 NSTextInputClient: 输入法 (拼音 / 日文 / 死键 ´+e / 表情与符号面板 / 听写) 都经这个协议跟视图说话。
@interface DUIWindowMacView : NSView <NSTextInputClient>
{
@public
    DUIWindow::Impl* owner;
    NSMutableString* marked;   // 输入法拼写中的串 (marked text); 空 = 没在拼
    NSMutableString* keyText;  // keyDown 期间 insertText: 攒下的上屏文字 —— 等 KEY_DOWN 发完再发 CHAR (同 Win 的先后)
    BOOL inKeyDown;
    BOOL keyCommitted;      // keyDown 期间是不是输入法上屏 (是才补发 IME_COMMIT)
    BOOL hasMouseDown;      // 是否收到过鼠标按下 (未点过时兜底落到视图内而非左上角 (0,0))
    NSPoint lastMouseDown;  // 候选框位置兜底 (应用没调 SetIMECandidatePos 时)
}
@end

@implementation DUIWindowMacView
- (instancetype)initWithFrame:(NSRect)frame
{
    self = [super initWithFrame:frame];
    if (self)
    {
        marked = [[NSMutableString alloc] init];
        keyText = [[NSMutableString alloc] init];
        // 接 Finder 拖进来的文件 (以前 mac 上没注册, LPImage / LPVideo 拖文件进窗口没反应)。
        [self registerForDraggedTypes:[NSArray arrayWithObject:NSPasteboardTypeFileURL]];
    }
    return self;
}

// ---- 拖文件进窗口 (NSDraggingDestination) ----
// 同 Win 的 WM_DROPFILES: 每个文件一条 DUI_EVT_FILE_DROP, x/y = 落点 (视图坐标, 左上原点), path = UTF-8。
// 只收文件: 拖进来的文字 / 图片数据 / 网页链接一律不接。
static NSDictionary* _FileURLsOnly()
{
    return [NSDictionary dictionaryWithObject:[NSNumber numberWithBool:YES]
                                       forKey:NSPasteboardURLReadingFileURLsOnlyKey];
}
- (NSDragOperation)draggingEntered:(id<NSDraggingInfo>)sender
{
    NSPasteboard* pb = [sender draggingPasteboard];
    BOOL files = [pb canReadObjectForClasses:[NSArray arrayWithObject:[NSURL class]] options:_FileURLsOnly()];
    return files ? NSDragOperationCopy : NSDragOperationNone;
}
- (NSDragOperation)draggingUpdated:(id<NSDraggingInfo>)sender
{
    return [self draggingEntered:sender];
}
- (BOOL)performDragOperation:(id<NSDraggingInfo>)sender
{
    NSArray* urls = [[sender draggingPasteboard] readObjectsForClasses:[NSArray arrayWithObject:[NSURL class]]
                                                               options:_FileURLsOnly()];
    if ([urls count] == 0) return NO;
    NSPoint p = [self convertPoint:[sender draggingLocation] fromView:nil];
    DInt32 mods = _MacModsToDUI([NSEvent modifierFlags]);
    DInt32 totalValid = 0;
    for (NSURL* u in urls)
    {
        const char* path = [[u path] UTF8String];
        if (path && path[0]) totalValid++;
    }
    DInt32 batchIdx = 0;
    for (NSURL* u in urls)
    {
        const char* path = [[u path] UTF8String];
        if (!path || !path[0]) continue;
        DUIEvent e;
        e.type = DUI_EVT_FILE_DROP;
        e.x = (DInt32)p.x;
        e.y = (DInt32)p.y;
        e.width = totalValid;
        e.button = batchIdx++;
        e.modifiers = mods;
        e.path = DStringA(path);
        if (owner) owner->q.Push(e);
    }
    return YES;
}
- (void)dealloc
{
    [marked release];
    [keyText release];
    [super dealloc];
}
- (BOOL)isFlipped
{
    return YES;
}  // top-left origin to match Win/X11
// 系统 (或 App / 窗口) 外观在深浅之间切了: 同 Win 的 WM_SETTINGCHANGE "ImmersiveColorSet" → DUI_EVT_THEME_CHANGED,
// App 收到后 DUITheme::ApplySystem() + 全树重绘。macOS 10.14+ 的 NSView 回调, 视图的有效外观一变就来。
- (void)viewDidChangeEffectiveAppearance
{
    [super viewDidChangeEffectiveAppearance];
    DUIEvent e;
    e.type = DUI_EVT_THEME_CHANGED;
    if (owner) owner->q.Push(e);
}
- (BOOL)acceptsFirstResponder
{
    return YES;
}

- (void)pushEvent:(DUIEventType)t mouseEvent:(NSEvent*)ev button:(DInt32)btn
{
    DUIEvent e;
    e.type = t;
    NSPoint p = [self convertPoint:[ev locationInWindow] fromView:nil];
    e.x = (DInt32)p.x;
    e.y = (DInt32)p.y;
    e.button = btn;
    e.modifiers = _MacModsToDUI([ev modifierFlags]);
    if (t == DUI_EVT_MOUSE_DOWN)
    {
        hasMouseDown = YES;
        lastMouseDown = p;
    }
    if (owner) owner->q.Push(e);
}

static DInt32 _MacOtherButtonToDUI(NSEvent* ev)
{
    NSInteger b = [ev buttonNumber];
    if (b == 3) return DUI_BTN_X1;
    if (b == 4) return DUI_BTN_X2;
    return DUI_BTN_MIDDLE;
}

static DInt32 _MacScrollToWheelDelta(CGFloat d, BOOL precise)
{
    double scaled = (double)d * (precise ? 3.0 : 120.0);
    DInt32 iv = (DInt32)scaled;
    if (iv == 0 && (d >= 0.05 || d <= -0.05)) iv = (d > 0) ? 1 : -1;
    return iv;
}

- (void)mouseDown:(NSEvent*)ev
{
    [self pushEvent:DUI_EVT_MOUSE_DOWN mouseEvent:ev button:DUI_BTN_LEFT];
    if ([ev clickCount] == 2) [self pushEvent:DUI_EVT_MOUSE_DBLCLICK mouseEvent:ev button:DUI_BTN_LEFT];
}
- (void)mouseUp:(NSEvent*)ev
{
    [self pushEvent:DUI_EVT_MOUSE_UP mouseEvent:ev button:DUI_BTN_LEFT];
}
- (void)rightMouseDown:(NSEvent*)ev
{
    [self pushEvent:DUI_EVT_MOUSE_DOWN mouseEvent:ev button:DUI_BTN_RIGHT];
}
- (void)rightMouseUp:(NSEvent*)ev
{
    [self pushEvent:DUI_EVT_MOUSE_UP mouseEvent:ev button:DUI_BTN_RIGHT];
}
- (void)otherMouseDown:(NSEvent*)ev
{
    [self pushEvent:DUI_EVT_MOUSE_DOWN mouseEvent:ev button:_MacOtherButtonToDUI(ev)];
}
- (void)otherMouseUp:(NSEvent*)ev
{
    [self pushEvent:DUI_EVT_MOUSE_UP mouseEvent:ev button:_MacOtherButtonToDUI(ev)];
}
- (void)mouseMoved:(NSEvent*)ev
{
    [self pushEvent:DUI_EVT_MOUSE_MOVE mouseEvent:ev button:0];
}
- (void)mouseDragged:(NSEvent*)ev
{
    [self pushEvent:DUI_EVT_MOUSE_MOVE mouseEvent:ev button:DUI_BTN_LEFT];
}
- (void)rightMouseDragged:(NSEvent*)ev
{
    [self pushEvent:DUI_EVT_MOUSE_MOVE mouseEvent:ev button:DUI_BTN_RIGHT];
}
- (void)otherMouseDragged:(NSEvent*)ev
{
    [self pushEvent:DUI_EVT_MOUSE_MOVE mouseEvent:ev button:_MacOtherButtonToDUI(ev)];
}

- (void)scrollWheel:(NSEvent*)ev
{
    DUIEvent e;
    e.type = DUI_EVT_MOUSE_WHEEL;
    NSPoint p = [self convertPoint:[ev locationInWindow] fromView:nil];
    e.x = (DInt32)p.x;
    e.y = (DInt32)p.y;
    e.modifiers = _MacModsToDUI([ev modifierFlags]);
    // 离散滚轮 scrollingDelta 是"行数" (* 120 折合 Win WHEEL_DELTA);
    // 触控板 / Magic Mouse (hasPreciseScrollingDeltas=YES) 已是"逻辑点" (~40pt ≈ 一格 120, * 3 平滑无暴冲).
    BOOL precise = [ev hasPreciseScrollingDeltas];
    e.wheelDelta = _MacScrollToWheelDelta([ev scrollingDeltaY], precise);
    e.wheelDeltaX = _MacScrollToWheelDelta([ev scrollingDeltaX], precise);
    if (e.wheelDelta == 0 && e.wheelDeltaX == 0) return;
    if (owner) owner->q.Push(e);
}

- (void)magnifyWithEvent:(NSEvent*)event
{
    if (!owner) return;
    CGFloat mag = [event magnification];
    DInt32 delta = (DInt32)((double)mag * 800.0);
    if (delta == 0 && (mag >= 0.0005 || mag <= -0.0005)) delta = (mag > 0) ? 1 : -1;
    if (delta == 0) return;
    DUIEvent e;
    e.type = DUI_EVT_MOUSE_WHEEL;
    NSPoint p = [self convertPoint:[event locationInWindow] fromView:nil];
    e.x = (DInt32)p.x;
    e.y = (DInt32)p.y;
    e.modifiers = _MacModsToDUI([event modifierFlags]) | DUI_MOD_CTRL;
    e.wheelDelta = delta;
    owner->q.Push(e);
}

- (void)smartMagnifyWithEvent:(NSEvent*)event
{
    [self pushEvent:DUI_EVT_MOUSE_DBLCLICK mouseEvent:event button:DUI_BTN_LEFT];
}

static DInt32 _MacKeyToDUI(unsigned short kc)
{
    // Mac kVK_* (Carbon HIToolbox keycodes) —— 按物理键位的那一类: 功能键 / 方向键 / 控制键 / 修饰键。
    switch (kc)
    {
        case 56:
            return DUI_KEY_SHIFT;  // Left Shift (0x10)
        case 60:
            return 0xA1;  // Right Shift (VK_RSHIFT)
        case 59:
            return DUI_KEY_CTRL;  // Left Control (0x11)
        case 62:
            return 0xA3;  // Right Control (VK_RCONTROL)
        case 58:
            return DUI_KEY_ALT;  // Left Option (0x12)
        case 61:
            return 0xA5;  // Right Option (VK_RMENU)
        case 55:
            return 0x5B;  // Left Command (VK_LWIN)
        case 54:
            return 0x5C;  // Right Command (VK_RWIN)
        case 57:
            return 0x14;  // Caps Lock (VK_CAPITAL)
        case 53:
            return DUI_KEY_ESCAPE;
        case 48:
            return DUI_KEY_TAB;
        case 51:
            return DUI_KEY_BACKSPACE;
        case 36:
            return DUI_KEY_ENTER;
        case 76:
            return DUI_KEY_ENTER;  // 小键盘 Enter
        case 49:
            return DUI_KEY_SPACE;
        case 123:
            return DUI_KEY_LEFT;
        case 126:
            return DUI_KEY_UP;
        case 124:
            return DUI_KEY_RIGHT;
        case 125:
            return DUI_KEY_DOWN;
        case 115:
            return DUI_KEY_HOME;
        case 119:
            return DUI_KEY_END;
        case 116:
            return DUI_KEY_PAGE_UP;
        case 121:
            return DUI_KEY_PAGE_DOWN;
        case 117:
            return DUI_KEY_DELETE;  // 向前删除 (fn+⌫)
        case 114:
            return DUI_KEY_INSERT;  // PC 键盘的 Insert 在 Mac 上报成 Help
        case 122:
            return DUI_KEY_F1;
        case 120:
            return DUI_KEY_F1 + 1;
        case 99:
            return DUI_KEY_F1 + 2;
        case 118:
            return DUI_KEY_F1 + 3;
        case 96:
            return DUI_KEY_F1 + 4;
        case 97:
            return DUI_KEY_F1 + 5;
        case 98:
            return DUI_KEY_F1 + 6;
        case 100:
            return DUI_KEY_F1 + 7;
        case 101:
            return DUI_KEY_F1 + 8;  // F9  (以前 F9–F12 没映射)
        case 109:
            return DUI_KEY_F1 + 9;  // F10
        case 103:
            return DUI_KEY_F11;
        case 111:
            return DUI_KEY_F12;
    }
    return DUI_KEY_UNKNOWN;
}

static DInt32 _MacPunctCharToVK(unichar c)
{
    switch (c)
    {
        case ';':
        case ':':
            return 0xBA;  // VK_OEM_1
        case '=':
        case '+':
            return 0xBB;  // VK_OEM_PLUS
        case ',':
        case '<':
            return 0xBC;  // VK_OEM_COMMA
        case '-':
        case '_':
            return 0xBD;  // VK_OEM_MINUS
        case '.':
        case '>':
            return 0xBE;  // VK_OEM_PERIOD
        case '/':
        case '?':
            return 0xBF;  // VK_OEM_2
        case '`':
        case '~':
            return 0xC0;  // VK_OEM_3
        case '[':
        case '{':
            return 0xDB;  // VK_OEM_4
        case '\\':
        case '|':
            return 0xDC;  // VK_OEM_5
        case ']':
        case '}':
            return 0xDD;  // VK_OEM_6
        case '\'':
        case '"':
            return 0xDE;  // VK_OEM_7
        default:
            return DUI_KEY_UNKNOWN;
    }
}

// 字母 / 数字 / 标点键 → DUI_KEY_A..Z / 0..9 / VK_OEM_* (与 Win VK 同值)。
// 先看当前键盘布局出的字符 —— 跟 Win 的 VK_A.. 一样随布局走 (Dvorak 上 ⌘C 是打出 c 的那个键);
// 非拉丁布局 (俄文 / 希腊文…) 出不了 ASCII, 退回物理键位 (ANSI 排列), 快捷键至少还能按位置用。
static DInt32 _MacCharKeyToDUI(NSEvent* ev)
{
    NSString* s = [ev charactersIgnoringModifiers];
    if (s && [s length] == 1)
    {
        unichar c = [s characterAtIndex:0];
        if (c >= 'a' && c <= 'z') return (DInt32)(c - 'a' + 'A');
        if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) return (DInt32)c;
        DInt32 pvk = _MacPunctCharToVK(c);
        if (pvk != DUI_KEY_UNKNOWN) return pvk;
    }
    static const char kAnsi[51] = { 'A',  'S', 'D', 'F',  'H', 'G', 'Z', 'X', 'C', 'V', 0,   'B', 'Q',
                                    'W',  'E', 'R', 'Y',  'T', '1', '2', '3', '4', '6', '5', '=', '9',
                                    '7',  '-', '8', '0',  ']', 'O', 'U', '[', 'I', 'P', 0,   'L', 'J',
                                    '\'', 'K', ';', '\\', ',', '/', 'N', 'M', '.', 0,   0,   '`' };
    unsigned short kc = [ev keyCode];
    if (kc < sizeof(kAnsi) && kAnsi[kc])
    {
        char ch = kAnsi[kc];
        if ((ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')) return (DInt32)ch;
        return _MacPunctCharToVK((unichar)ch);
    }
    return DUI_KEY_UNKNOWN;
}

static DInt32 _MacKeyEventToDUI(NSEvent* ev)
{
    DInt32 k = _MacKeyToDUI([ev keyCode]);
    return (k != DUI_KEY_UNKNOWN) ? k : _MacCharKeyToDUI(ev);
}

- (void)pushChar:(DUInt32)c
{
    DUIEvent ce;
    ce.type = DUI_EVT_CHAR;
    ce.charCode = c;
    if (owner) owner->q.Push(ce);
}

// 上屏文字 → 逐个 UTF-16 码元发 CHAR (代理对由 DUIEdit::AccumCharUnit 拼回, 同 Win 的 WM_CHAR);
// 来自输入法拼写的再补一条 IME_COMMIT (整段 UTF-8, 同 Win 的 GCS_RESULTSTR)。
- (void)pushText:(NSString*)s commit:(BOOL)commit
{
    if (!s || [s length] == 0) return;
    for (NSUInteger i = 0; i < [s length]; i++)
        [self pushChar:(DUInt32)[s characterAtIndex:i]];
    if (commit)
    {
        DUIEvent ce;
        ce.type = DUI_EVT_IME_COMMIT;
        const char* u = [s UTF8String];
        ce.path = DStringA(u ? u : "");
        if (owner) owner->q.Push(ce);
    }
}

- (void)pushPreedit
{
    DUIEvent pe;
    pe.type = DUI_EVT_IME_PREEDIT;
    const char* u = [marked UTF8String];
    pe.path = DStringA(u ? u : "");
    if (owner) owner->q.Push(pe);
}

- (void)keyDown:(NSEvent*)ev
{
    NSEventModifierFlags f = [ev modifierFlags];
    BOOL composing = [self hasMarkedText];

    // 1. 先交给输入法 (NSTextInputContext): 拼音等在这里接管按键, 上屏的字经 insertText: 攒进 keyText。
    //    ⌘ 组合键是快捷键, 不进输入法、不产生字符 (以前 ⌘V 会往编辑框里敲一个 "v") —— 拼写中例外, 那时按键都归输入法。
    if (composing || !(f & NSEventModifierFlagCommand))
    {
        inKeyDown = YES;
        keyCommitted = NO;
        [keyText setString:@""];
        [self interpretKeyEvents:[NSArray arrayWithObject:ev]];
        inKeyDown = NO;
    }

    // 2. 拼写中 (按之前或按之后) 的键归输入法, 不发 KEY_DOWN —— 否则退格会同时删拼音和编辑框里的字,
    //    空格 / 回车选词会同时触发控件自己的空格 / 回车, Esc 取消拼写会顺带关掉对话框。
    if (!(composing || [self hasMarkedText]))
    {
        DUIEvent e;
        e.type = DUI_EVT_KEY_DOWN;
        e.button = _MacKeyEventToDUI(ev);
        e.modifiers = _MacModsToDUI(f);
        if (owner) owner->q.Push(e);
        // 控制字符照旧发 CHAR (回车 / Tab / Esc / 退格 …, 对应 Win 的 WM_CHAR)。方向键 / 功能键出的是 U+F700 起
        // 的私用区字符, 不发 —— 以前发了, 编辑框只挡 < 0x20 和 0x7F, 按一下方向键就插进一个乱码。
        if (!(f & NSEventModifierFlagCommand))
        {
            NSString* s = [ev characters];
            for (NSUInteger i = 0; s && i < [s length]; i++)
            {
                unichar c = [s characterAtIndex:i];
                if (c < 0x20 || c == 0x7F) [self pushChar:c];
            }
        }
    }

    // 3. 这次按键上屏的文字 (普通字母, 或输入法选词) 排在 KEY_DOWN 之后发, 跟 Win 的 WM_KEYDOWN → WM_CHAR 一致。
    if ([keyText length] > 0)
    {
        NSString* t = [NSString stringWithString:keyText];
        [keyText setString:@""];
        [self pushText:t commit:keyCommitted];
    }
}
- (void)keyUp:(NSEvent*)ev
{
    DUIEvent e;
    e.type = DUI_EVT_KEY_UP;
    e.button = _MacKeyEventToDUI(ev);
    e.modifiers = _MacModsToDUI([ev modifierFlags]);
    if (owner) owner->q.Push(e);
}
- (void)flagsChanged:(NSEvent*)ev
{
    NSEventModifierFlags f = [ev modifierFlags];
    unsigned short kc = [ev keyCode];
    DInt32 vk = _MacKeyToDUI(kc);
    if (vk != DUI_KEY_UNKNOWN)
    {
        NSEventModifierFlags mask = 0;
        if (kc == 56 || kc == 60)
            mask = NSEventModifierFlagShift;
        else if (kc == 59 || kc == 62)
            mask = NSEventModifierFlagControl;
        else if (kc == 58 || kc == 61)
            mask = NSEventModifierFlagOption;
        else if (kc == 55 || kc == 54)
            mask = NSEventModifierFlagCommand;
        else if (kc == 57)
            mask = NSEventModifierFlagCapsLock;
        if (mask != 0)
        {
            DUIEvent e;
            e.type = (f & mask) ? DUI_EVT_KEY_DOWN : DUI_EVT_KEY_UP;
            e.button = vk;
            e.modifiers = _MacModsToDUI(f);
            if (owner) owner->q.Push(e);
        }
    }
}

// ---- NSTextInputClient ----
// 拼写中的串作为 IME_PREEDIT 事件交给上层, 由编辑框画在光标处 (DUIEdit / DUITextArea; 三平台同一套);
// 上屏走 insertText: → 先发空 PREEDIT 收起拼写串, 再发 CHAR (+ IME_COMMIT)。
- (void)insertText:(id)string replacementRange:(NSRange)replacementRange
{
    (void)replacementRange;
    NSString* s =
        [string isKindOfClass:[NSAttributedString class]] ? [(NSAttributedString*)string string] : (NSString*)string;
    BOOL fromIME = [marked length] > 0;
    if (fromIME)
    {
        [marked setString:@""];
        [self pushPreedit];  // 拼写串清空 (同 Win: 上屏后 GCS_COMPSTR 变空)
    }
    if (!s || [s length] == 0) return;
    if (inKeyDown)
    {
        [keyText appendString:s];
        if (fromIME) keyCommitted = YES;
    }
    else
    {
        [self pushText:s commit:fromIME];  // 不经按键的上屏: 表情与符号面板、听写、鼠标点候选词
    }
}
- (void)setMarkedText:(id)string selectedRange:(NSRange)selectedRange replacementRange:(NSRange)replacementRange
{
    (void)selectedRange;
    (void)replacementRange;
    NSString* s =
        [string isKindOfClass:[NSAttributedString class]] ? [(NSAttributedString*)string string] : (NSString*)string;
    [marked setString:(s ? s : @"")];
    [self pushPreedit];
}
- (void)unmarkText
{
    if ([marked length] == 0) return;
    [marked setString:@""];
    [self pushPreedit];
}
- (BOOL)hasMarkedText
{
    return [marked length] > 0;
}
- (NSRange)markedRange
{
    return ([marked length] > 0) ? NSMakeRange(0, [marked length]) : NSMakeRange(NSNotFound, 0);
}
- (NSRange)selectedRange
{
    return NSMakeRange(NSNotFound, 0);
}
- (NSArray*)validAttributesForMarkedText
{
    return [NSArray array];
}
- (NSAttributedString*)attributedSubstringForProposedRange:(NSRange)range actualRange:(NSRangePointer)actualRange
{
    (void)range;
    (void)actualRange;
    return nil;
}
- (NSUInteger)characterIndexForPoint:(NSPoint)point
{
    (void)point;
    return NSNotFound;
}
// 候选框放哪: 应用用 SetIMECandidatePos 给过就用它 (视图坐标, 同 Win 的 CFS_POINT); 没给过就用最近一次
// 鼠标按下的位置 —— 用户多半是先点进编辑框再打字, 比贴在窗口左下角强。
- (NSRect)firstRectForCharacterRange:(NSRange)range actualRange:(NSRangePointer)actualRange
{
    (void)range;
    (void)actualRange;
    NSWindow* w = [self window];
    if (!w) return NSZeroRect;
    NSRect bounds = [self bounds];
    NSPoint p;
    if (owner && owner->imePosSet)
    {
        p = NSMakePoint(owner->imeX, owner->imeY);
    }
    else if (hasMouseDown)
    {
        p = lastMouseDown;
    }
    else
    {
        p = NSMakePoint(bounds.size.width * 0.5, bounds.size.height > 48.0 ? (bounds.size.height - 48.0) : 0.0);
    }
    if (bounds.size.width > 1.0)
    {
        if (p.x < 0.0) p.x = 0.0;
        if (p.x > bounds.size.width - 1.0) p.x = bounds.size.width - 1.0;
    }
    if (bounds.size.height > 18.0)
    {
        if (p.y < 0.0) p.y = 0.0;
        if (p.y > bounds.size.height - 18.0) p.y = bounds.size.height - 18.0;
    }
    NSRect local = NSMakeRect(p.x, p.y, 1, 18);  // 高度按一行字估; 候选框摆在它下面
    return [w convertRectToScreen:[self convertRect:local toView:nil]];
}
// 方向键 / 回车等 "命令" 已经作为 KEY_DOWN 发出去了; 这里接住, 不让 NSResponder 默认实现 "没人处理就响一声"。
- (void)doCommandBySelector:(SEL)selector
{
    (void)selector;
}

- (void)drawRect:(NSRect)dirtyRect
{
    (void)dirtyRect;
    if (!owner || !owner->blitBuf) return;
    DInt32 w = owner->blitW;
    DInt32 h = owner->blitH;
    if (w <= 0 || h <= 0) return;
    CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
    CGDataProviderRef provider = CGDataProviderCreateWithData(NULL, owner->blitBuf, w * h * 4, NULL);
    // ARGB32 in Win convention = BGRA in memory (B,G,R,A); on Mac use
    // kCGBitmapByteOrder32Little + premultiplied first to interpret.
    CGImageRef img =
        CGImageCreate(w, h, 8, 32, w * 4, cs, kCGBitmapByteOrder32Little | (uint32_t)kCGImageAlphaPremultipliedFirst,
                      provider, NULL, false, kCGRenderingIntentDefault);
    NSGraphicsContext* gc = [NSGraphicsContext currentContext];
    CGContextRef ctx = [gc CGContext];
    if (ctx && img)
    {
        CGContextSaveGState(ctx);
        CGContextTranslateCTM(ctx, 0, (CGFloat)h);
        CGContextScaleCTM(ctx, 1.0, -1.0);
        CGContextDrawImage(ctx, CGRectMake(0, 0, w, h), img);
        CGContextRestoreGState(ctx);
    }
    if (img) CGImageRelease(img);
    if (provider) CGDataProviderRelease(provider);
    if (cs) CGColorSpaceRelease(cs);
}
@end

// Window delegate — 接 close / resize / focus.
@interface DUIWindowMacDelegate : NSObject <NSWindowDelegate>
{
@public
    DUIWindow::Impl* owner;
}
@end

@implementation DUIWindowMacDelegate
- (BOOL)windowShouldClose:(NSWindow*)sender
{
    (void)sender;
    if (owner)
    {
        DUIEvent e;
        e.type = DUI_EVT_CLOSE;
        owner->q.Push(e);
    }
    return NO;  // 让 caller 自己决定关不关
}
- (void)windowDidResize:(NSNotification*)n
{
    (void)n;
    if (!owner || !owner->view) return;
    NSRect r = [owner->view bounds];
    owner->width = (DInt32)r.size.width;
    owner->height = (DInt32)r.size.height;
    DUIEvent e;
    e.type = DUI_EVT_RESIZE;
    e.width = owner->width;
    e.height = owner->height;
    owner->q.Push(e);
}
- (void)windowDidBecomeKey:(NSNotification*)n
{
    (void)n;
    if (!owner) return;
    DUIEvent e;
    e.type = DUI_EVT_FOCUS_IN;
    owner->q.Push(e);
}
- (void)windowDidResignKey:(NSNotification*)n
{
    (void)n;
    if (!owner) return;
    DUIEvent e;
    e.type = DUI_EVT_FOCUS_OUT;
    owner->q.Push(e);
}
@end


// ---- 从访达打开文件 (双击 / "打开方式" / `open -a`) ----------------------------------------------------------
//
// 访达让 App 打开文件, 发的是"打开文档"这个 Apple Event, 不走命令行参数; AppKit 把它交给 NSApp 的 delegate 的
// application:openURLs:。DreamUI 以前不设 delegate —— 于是在访达里用 DreamUI 的 App 打开图片, App 起来了、
// 图没打开 (已经开着的话干脆没反应)。这里装一个只接这一个回调的 delegate: 每个文件一条 DUI_EVT_OPEN_FILE,
// 进当前 key 窗口 (没有就第一个活着的 DreamUI 窗口) 的队列。
// · App 自己设了 delegate (LPAudio 这类 H5 壳自己接 openURLs:) 就不装, 不抢。
// · 冷启动时回调可能早于窗口建好 (有窗口之前 App 就泵了事件): 先存着, 窗口 Create 完补发。
static NSMutableArray* s_pendingOpen = nil;  // NSString (绝对路径), 还没窗口可投时先存这

static DUIWindow::Impl* _DUIMacOpenTarget()
{
    NSMutableArray* cands = [NSMutableArray array];
    if ([NSApp keyWindow] != nil) [cands addObject:[NSApp keyWindow]];
    [cands addObjectsFromArray:[NSApp windows]];
    for (NSWindow* w in cands)
    {
        id d = [w delegate];
        if (![d isKindOfClass:[DUIWindowMacDelegate class]]) continue;
        DUIWindow::Impl* o = ((DUIWindowMacDelegate*)d)->owner;
        if (o != NULL && o->alive) return o;
    }
    return NULL;
}

static void _DUIMacFlushOpen()
{
    if (s_pendingOpen == nil || [s_pendingOpen count] == 0) return;
    @autoreleasepool  // Create 里调时外面未必有池
    {
        DUIWindow::Impl* o = _DUIMacOpenTarget();
        if (o == NULL) return;  // 还没有窗口: 留到 Create 之后
        for (NSString* p in s_pendingOpen)
        {
            const char* u = [p UTF8String];
            if (!u || !u[0]) continue;
            DUIEvent e;
            e.type = DUI_EVT_OPEN_FILE;
            e.path = DStringA(u);
            o->q.Push(e);
        }
        [s_pendingOpen removeAllObjects];
    }
}

@interface DUIMacAppDelegate : NSObject <NSApplicationDelegate>
@end

@implementation DUIMacAppDelegate
- (void)application:(NSApplication*)app openURLs:(NSArray<NSURL*>*)urls
{
    (void)app;
    if (s_pendingOpen == nil) s_pendingOpen = [[NSMutableArray alloc] init];
    for (NSURL* u in urls)
        if ([u isFileURL] && [u path] != nil) [s_pendingOpen addObject:[u path]];
    _DUIMacFlushOpen();
}
@end

static DUIMacAppDelegate* s_appDelegate = nil;  // NSApp 的 delegate 是弱引用, 这里常驻一份

static void _DUIMacEnsureApp()
{
    static DBool s_inited = false;
    if (s_inited) return;
    s_inited = true;
    [NSApplication sharedApplication];
    [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
    // 必须赶在 finishLaunching 之前: 冷启动那条"打开文档"事件就在它之后第一批送到。
    if ([NSApp delegate] == nil)
    {
        s_appDelegate = [[DUIMacAppDelegate alloc] init];
        [NSApp setDelegate:s_appDelegate];
    }
    [NSApp finishLaunching];
}

// ---- 默认菜单栏 -----------------------------------------------------------------------------------------------
//
// DreamUI 自绘的 App (LPHttp / LPVideo / demo) 没人建菜单栏 —— 在 macOS 上就没有 ⌘Q, 菜单栏里只剩一个空的应用菜单。
// App 自己没设主菜单时, 建窗口时装一份最小的: 应用菜单 (关于 / 隐藏 ⌘H / 隐藏其他 ⌥⌘H / 全部显示 / 退出 ⌘Q) +
// 窗口菜单 (最小化 ⌘M / 缩放 / 前置全部窗口)。App 之后自己 setMainMenu 会整个换掉它 (LPImage、H5 那几个壳就是)。
//
// 不放"编辑"菜单: 它的 ⌘C / ⌘V / ⌘Z 会先被菜单吃掉, 而 DreamUI 的视图不走 copy: / paste: 那套响应链 —— 这些键
// 本来由 keyDown 交给 DreamUI 的编辑框, 装了编辑菜单它们反而全失灵。
//
// "退出"不直接 terminate:。DreamUI 的 App 自己跑事件循环, terminate: 会当场 exit(), App 关窗时的收尾 (存设置、存
// 窗口大小) 全跳过。改成给每个 DreamUI 窗口发 DUI_EVT_CLOSE —— 跟点红色关闭钮一样, 怎么退由 App 自己决定。
@interface DUIMacMenuTarget : NSObject
- (void)quitAll:(id)sender;
@end

@implementation DUIMacMenuTarget
- (void)quitAll:(id)sender
{
    (void)sender;
    for (NSWindow* w in [NSApp windows])
    {
        id d = [w delegate];
        if (![d isKindOfClass:[DUIWindowMacDelegate class]]) continue;
        DUIWindow::Impl* o = ((DUIWindowMacDelegate*)d)->owner;
        if (o == NULL) continue;
        DUIEvent e;
        e.type = DUI_EVT_CLOSE;
        o->q.Push(e);
    }
}
@end

static DUIMacMenuTarget* s_menuTarget = nil;  // 菜单项只弱引用 target, 这里常驻一份

static NSMenuItem* _DUIMacMenuItem(NSMenu* m, NSString* title, SEL action, NSString* key, NSUInteger mods)
{
    NSMenuItem* it = [m addItemWithTitle:title action:action keyEquivalent:key];
    if ([key length] > 0) [it setKeyEquivalentModifierMask:mods];
    return it;
}

// App 自己装过菜单没有。不能只看 mainMenu 是不是 nil: AppKit 会自己塞一个占位的 (只有应用名那一项, 下面是空的),
// 实测清掉主菜单再建窗口, 拿到的就是这么个空壳。所以"每个子菜单都是空的"也算没装。
static DBool _DUIMacAppHasMenu()
{
    NSMenu* bar = [NSApp mainMenu];
    if (bar == nil) return false;
    for (NSMenuItem* top in [bar itemArray])
        if ([[top submenu] numberOfItems] > 0) return true;
    return false;
}

static void _DUIMacInstallDefaultMenu()
{
    if (_DUIMacAppHasMenu()) return;
    @autoreleasepool
    {
        NSString* app = [[NSRunningApplication currentApplication] localizedName];
        if (app == nil) app = [[NSProcessInfo processInfo] processName];
        if (s_menuTarget == nil) s_menuTarget = [[DUIMacMenuTarget alloc] init];

        NSMenu* bar = [[NSMenu alloc] init];
        NSMenuItem* appItem = [[NSMenuItem alloc] init];
        [bar addItem:appItem];
        NSMenu* am = [[NSMenu alloc] init];
        _DUIMacMenuItem(am, [NSString stringWithFormat:@"About %@", app],
                        @selector(orderFrontStandardAboutPanel:), @"", 0);
        [am addItem:[NSMenuItem separatorItem]];
        _DUIMacMenuItem(am, [NSString stringWithFormat:@"Hide %@", app], @selector(hide:), @"h",
                        NSEventModifierFlagCommand);
        _DUIMacMenuItem(am, @"Hide Others", @selector(hideOtherApplications:), @"h",
                        NSEventModifierFlagCommand | NSEventModifierFlagOption);
        _DUIMacMenuItem(am, @"Show All", @selector(unhideAllApplications:), @"", 0);
        [am addItem:[NSMenuItem separatorItem]];
        NSMenuItem* quit = _DUIMacMenuItem(am, [NSString stringWithFormat:@"Quit %@", app],
                                           @selector(quitAll:), @"q", NSEventModifierFlagCommand);
        [quit setTarget:s_menuTarget];
        [appItem setSubmenu:am];

        NSMenuItem* winItem = [[NSMenuItem alloc] init];
        [bar addItem:winItem];
        NSMenu* wm = [[NSMenu alloc] initWithTitle:@"Window"];
        _DUIMacMenuItem(wm, @"Minimize", @selector(performMiniaturize:), @"m",
                        NSEventModifierFlagCommand);
        _DUIMacMenuItem(wm, @"Zoom", @selector(performZoom:), @"", 0);
        [wm addItem:[NSMenuItem separatorItem]];
        _DUIMacMenuItem(wm, @"Bring All to Front", @selector(arrangeInFront:), @"", 0);
        [winItem setSubmenu:wm];
        [NSApp setWindowsMenu:wm];

        [NSApp setMainMenu:bar];
        // MRC: setMainMenu / setSubmenu / addItem 各自 retain 过, 放掉手里这一份
        [appItem release];
        [winItem release];
        [am release];
        [wm release];
        [bar release];
    }
}

DUIWindow::DUIWindow()
{
    m_impl = ::new (DNewNothrow) Impl();
}
DUIWindow::~DUIWindow()
{
    Close();
    delete m_impl;
}

DBool DUIWindow::Create(DStringA title, DInt32 width, DInt32 height, DInt32 flags)
{
    // DUI_WIN_GL 在 Mac 上不需要特殊处理 (NSOpenGLContext 不挑 pixel format);
    // DUI_WIN_FRAMELESS 要认 —— 不认的话自绘标题栏会**叠在系统标题栏下面**,
    // 一个窗口顶着两条标题栏 (LPHttp 移植过来时就是这个样子)。
    //
    // Mac 上的"无边框"跟 Windows 不一样: 这里**不摘掉窗口按钮**, 只是让标题栏
    // 透明 + 内容铺满整窗 —— 红黄绿三个灯是 macOS 的身份标识, 摘了用户会觉得
    // 这个程序不对劲。应用那侧的自绘按钮由 DUITitleBar 在 Mac 上自动隐藏。
    if (!m_impl) return false;
    if (m_impl->alive)
    {
        m_impl->lastError = "already created";
        return false;
    }
    _DUIMacEnsureApp();
    _DUIMacInstallDefaultMenu();
    @autoreleasepool
    {
        NSRect frame = NSMakeRect(100, 100, width, height);
        NSUInteger style = NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskMiniaturizable |
                           NSWindowStyleMaskResizable;
        if (flags & DUI_WIN_FRAMELESS) style |= NSWindowStyleMaskFullSizeContentView;
        NSWindow* w = [[NSWindow alloc] initWithContentRect:frame
                                                  styleMask:style
                                                    backing:NSBackingStoreBuffered
                                                      defer:NO];
        if (!w)
        {
            m_impl->lastError = "NSWindow alloc failed";
            return false;
        }
        [w setReleasedWhenClosed:NO];
        NSString* t = [NSString stringWithUTF8String:title.GetStr()];
        if (t) [w setTitle:t];
        DUIWindowMacView* v = [[DUIWindowMacView alloc] initWithFrame:frame];
        DUIWindowMacDelegate* d = [[DUIWindowMacDelegate alloc] init];
        if (!v || !d)
        {
            [v release];
            [d release];
            [w release];
            m_impl->lastError = "view/delegate alloc failed";
            return false;
        }
        v->owner = m_impl;
        [w setContentView:v];
        [w makeFirstResponder:v];
        d->owner = m_impl;
        [w setDelegate:d];
        [w setAcceptsMouseMovedEvents:YES];
        m_impl->win = w;
        m_impl->view = v;
        m_impl->delegate = d;
        m_impl->alive = true;
        m_impl->width = width;
        m_impl->height = height;
        m_impl->frameless = (flags & DUI_WIN_FRAMELESS) != 0;
        if (m_impl->frameless)
        {
            [w setTitlebarAppearsTransparent:YES];
            [w setTitleVisibility:NSWindowTitleHidden];
        }
    }
    // 无边框: 顶上留一条透明拖动带给系统三个灯 + 拖窗。必须在 contentView 就位之后
    // 装 —— 它挂在 themeFrame 上 (见 SetTitlebarDragHeight)。
    if (m_impl->frameless) SetTitlebarDragHeight(28);
    _DUIMacFlushOpen();  // 冷启动时窗口建好之前就到了的"打开文档", 现在有地方投了
    return true;
}

DVoid DUIWindow::Show()
{
    if (!m_impl || !m_impl->win) return;
    [m_impl->win makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
    m_impl->visible = true;
}
DVoid DUIWindow::Hide()
{
    if (!m_impl || !m_impl->win) return;
    [m_impl->win orderOut:nil];
    m_impl->visible = false;
}
DVoid DUIWindow::Close()
{
    if (!m_impl) return;
    m_impl->alive = false;
    m_impl->visible = false;
    m_impl->hitTestFn = NULL;
    m_impl->hitTestUd = NULL;
    if (m_impl->win)
    {
        SetTitlebarDragHeight(0);
        [m_impl->win setDelegate:nil];
        [m_impl->win close];
        [m_impl->win release];
    }
    if (m_impl->view)
    {
        m_impl->view->owner = NULL;
        [m_impl->view release];
    }
    if (m_impl->delegate)
    {
        m_impl->delegate->owner = NULL;
        [m_impl->delegate release];
    }
    m_impl->win = nil;
    m_impl->view = nil;
    m_impl->delegate = nil;
    m_impl->alive = false;
    m_impl->visible = false;
    if (m_impl->blitBuf)
    {
        DFREE(m_impl->blitBuf);
        m_impl->blitBuf = NULL;
    }
}

DBool DUIWindow::IsAlive() const
{
    return m_impl && m_impl->alive;
}
DBool DUIWindow::IsVisible() const
{
    return m_impl && m_impl->visible;
}
DBool DUIWindow::IsFrameless() const
{
    return m_impl && m_impl->frameless;
}
DStringA DUIWindow::GetError() const
{
    return m_impl ? m_impl->lastError : DStringA();
}
// 以前这四个在 Mac 上是空的: H5 壳页面上的最小化 / 最大化钮、LPImage 的"最大化"开关、LPHttp 启动时恢复最大化,
// 在 Mac 上全都没反应; IsMaximized 恒 false 还让 LPImage 把最大化时的尺寸当普通尺寸存下来。
// Mac 的"最大化"是 zoom (撑到屏幕可用区, 不盖菜单栏和 Dock), 不是全屏 —— 全屏另有 SetFullscreen。
// 窗口都带 Miniaturizable | Resizable (无边框也只是标题栏透明), 所以 miniaturize: / zoom: 都能用。
DVoid DUIWindow::Minimize()
{
    if (m_impl && m_impl->win) [m_impl->win miniaturize:nil];
}
DVoid DUIWindow::Maximize()
{
    if (m_impl && m_impl->win && ![m_impl->win isZoomed]) [m_impl->win zoom:nil];
}
DVoid DUIWindow::Restore()
{
    if (!m_impl || !m_impl->win) return;
    if ([m_impl->win isMiniaturized])
        [m_impl->win deminiaturize:nil];
    else if ([m_impl->win isZoomed])
        [m_impl->win zoom:nil];
}
DBool DUIWindow::IsMaximized() const
{
    return m_impl && m_impl->win != nil && [m_impl->win isZoomed];
}
// Mac 的全屏走系统那套 (独立 Space + 动画), 不是自己把 frame 撑到屏幕大小 ——
// 后者在 Mac 上会盖住菜单栏和 Dock 且退不回去, 是明显不像 Mac 的做法。
// toggleFullScreen: 是异步的, 所以状态从 styleMask 现读, 不自己记一份。
DBool DUIWindow::SetFullscreen(DBool on)
{
    if (!m_impl || !m_impl->win) return false;
    if (IsFullscreen() == (on ? true : false)) return true;
    [m_impl->win toggleFullScreen:nil];
    return true;
}
DBool DUIWindow::IsFullscreen() const
{
    if (!m_impl || !m_impl->win) return false;
    return ([m_impl->win styleMask] & NSWindowStyleMaskFullScreen) != 0;
}
// Mac 无边框窗的拖动走 SetTitlebarDragHeight 那条 (系统自己的拖动带), 不需要这个。
DBool DUIWindow::BeginSystemDrag(DragEdge)
{
    return false;
}
DVoid DUIWindow::SetHitTestFn(HitTestFn fn, DVoid* userData)
{
    if (m_impl)
    {
        m_impl->hitTestFn = fn;
        m_impl->hitTestUd = userData;
    }
}
DVoid DUIWindow::SetPaintCallback(PaintFn, DVoid*) {}
DVoid DUIWindow::InvokePaintCallback() {}
// 最小内容尺寸 (logical px, 跟 Create 的宽高同一套单位)。以前空实现, 窗口能拖到几十像素宽, 界面挤成一团。
DVoid DUIWindow::SetMinSize(DInt32 w, DInt32 h)
{
    if (m_impl && m_impl->win && w > 0 && h > 0) [m_impl->win setContentMinSize:NSMakeSize(w, h)];
}
// Mac/iOS 暂不接: 这两个 backend 的窗口背景由 NSWindow/UIView 自己管,
// 这里只把颜色记下 (GetBackColor 仍可读回), 不影响绘制。
DVoid DUIWindow::_ApplyBackColor() {}
DVoid DUIWindow::GetSize(DInt32* outW, DInt32* outH) const
{
    if (m_impl && m_impl->win && [m_impl->win contentView])
    {
        NSRect b = [[m_impl->win contentView] bounds];
        if (b.size.width > 0 && b.size.height > 0)
        {
            m_impl->width = (DInt32)b.size.width;
            m_impl->height = (DInt32)b.size.height;
        }
    }
    if (outW) *outW = m_impl ? m_impl->width : 0;
    if (outH) *outH = m_impl ? m_impl->height : 0;
}
DVoid DUIWindow::SetTitle(DStringA title)
{
    if (!m_impl || !m_impl->win) return;
    NSString* t = [NSString stringWithUTF8String:title.GetStr()];
    if (t) [m_impl->win setTitle:t];
}

static void _DUIMacPump(DUIWindow::Impl* self)
{
    if (!self->win) return;
    // 宿主自己在跑 [NSApp run] (mac 的 H5 壳就是: 主循环 + 心跳定时器) 时不泵 —— 事件已经由那条主循环分发,
    // 这里再泵就成了在定时器回调里嵌套处理鼠标 / 键盘 / 窗口拖动。PollEvent 只取已经排好的队。
    if ([NSApp isRunning]) return;
    while (true)
    {
        NSEvent* ev = [NSApp nextEventMatchingMask:NSEventMaskAny
                                         untilDate:[NSDate distantPast]
                                            inMode:NSDefaultRunLoopMode
                                           dequeue:YES];
        if (!ev) break;
        [NSApp sendEvent:ev];
    }
}

// DUITheme::IsSystemDarkMode 的 mac 实现。优先看 NSApp.effectiveAppearance —— App 没自己指定外观时它就是系统设置,
// 而且由 AppKit 随系统切换实时更新; 进程还没建 NSApp (还没开过窗口) 时读全局偏好 AppleInterfaceStyle ("Dark" = 深色,
// 浅色时这个键不存在), 先 synchronize 免得读到进程里缓存的旧值。
DBool DUIMacIsSystemDarkMode()
{
    @autoreleasepool
    {
        if (NSApp)
        {
            NSAppearance* ap = [NSApp effectiveAppearance];
            if (ap)
            {
                NSAppearanceName n =
                    [ap bestMatchFromAppearancesWithNames:[NSArray arrayWithObjects:NSAppearanceNameAqua,
                                                                                    NSAppearanceNameDarkAqua, nil]];
                return [n isEqualToString:NSAppearanceNameDarkAqua] ? true : false;
            }
        }
        CFPreferencesAppSynchronize(kCFPreferencesAnyApplication);
        CFPropertyListRef v = CFPreferencesCopyAppValue(CFSTR("AppleInterfaceStyle"), kCFPreferencesAnyApplication);
        DBool dark = v && CFGetTypeID(v) == CFStringGetTypeID() &&
                     CFStringCompare((CFStringRef)v, CFSTR("Dark"), 0) == kCFCompareEqualTo;
        if (v) CFRelease(v);
        return dark;
    }
}

DVoid _DUIMacSetWindowDarkMode(DVoid* nsWin, DBool dark)
{
    if (!nsWin) return;
    @autoreleasepool
    {
        NSWindow* w = (NSWindow*)nsWin;
        NSAppearance* ap = [NSAppearance appearanceNamed:(dark ? NSAppearanceNameDarkAqua : NSAppearanceNameAqua)];
        if (ap) [w setAppearance:ap];
    }
}

DBool DUIWindow::PollEvent(DUIEvent* outEvent)
{
    if (!m_impl) return false;
    _DUIMacPump(m_impl);
    return m_impl->q.Pop(outEvent);
}

DBool DUIWindow::WaitEvent(DUIEvent* outEvent)
{
    if (!m_impl) return false;
    while (m_impl->alive)
    {
        if (m_impl->q.Pop(outEvent)) return true;
        NSEvent* ev = [NSApp nextEventMatchingMask:NSEventMaskAny
                                         untilDate:[NSDate distantFuture]
                                            inMode:NSDefaultRunLoopMode
                                           dequeue:YES];
        if (!ev) return false;
        [NSApp sendEvent:ev];
    }
    return false;
}

DVoid DUIWindow::Blit(const DByte* argb, DInt32 stride, DInt32 w, DInt32 h)
{
    if (!m_impl || !m_impl->view || !argb) return;
    if (w <= 0) w = m_impl->width;
    if (h <= 0) h = m_impl->height;
    if (w <= 0 || h <= 0) return;
    if (stride <= 0) stride = w * 4;
    if (stride < w * 4) return;
    DInt64 totalBytes = (DInt64)w * (DInt64)h * 4;
    if (totalBytes <= 0 || totalBytes > 256LL * 1024 * 1024) return;
    DUInt32 bytes = (DUInt32)totalBytes;
    if (m_impl->blitBuf && (m_impl->blitW != w || m_impl->blitH != h))
    {
        DFREE(m_impl->blitBuf);
        m_impl->blitBuf = NULL;
    }
    if (!m_impl->blitBuf) m_impl->blitBuf = (DByte*)DALLOC(bytes);
    if (!m_impl->blitBuf) return;
    DInt32 dstStride = w * 4;
    if (stride == dstStride)
    {
        DStdLib::memcpy(m_impl->blitBuf, argb, bytes);
    }
    else
    {
        for (DInt32 row = 0; row < h; row++)
        {
            DStdLib::memcpy(m_impl->blitBuf + (DSizeT)row * (DSizeT)dstStride, argb + (DSizeT)row * (DSizeT)stride,
                            (DUInt32)dstStride);
        }
    }
    m_impl->blitW = w;
    m_impl->blitH = h;
    [m_impl->view setNeedsDisplay:YES];
}

DVoid* DUIWindow::NativeHandle() const
{
    return m_impl ? (__bridge DVoid*)m_impl->win : NULL;
}

// ---------------------------------------------------------------- 屏幕坐标
//
// Cocoa 的屏幕坐标是**左下角原点**, 而 DUIWindow 这套公开 API 沿用 Win/X11 的
// **左上角原点** (见头文件里 MoveTo/GetScreenRect 的说明)。转换基准取"主屏"——
// 就是原点在 (0,0) 的那块; 多屏时别的屏坐标可以是负的, 这个换算照样成立。
static CGFloat _DUIMacScreenTop(void)
{
    NSArray* ss = [NSScreen screens];
    if ([ss count] == 0) return 0;
    return NSMaxY([[ss objectAtIndex:0] frame]);
}

DVoid DUIWindow::MoveTo(DInt32 screenX, DInt32 screenY)
{
    if (!m_impl || !m_impl->win) return;
    [m_impl->win setFrameTopLeftPoint:NSMakePoint((CGFloat)screenX, _DUIMacScreenTop() - (CGFloat)screenY)];
}

DVoid DUIWindow::Resize(DInt32 w, DInt32 h)
{
    if (!m_impl || !m_impl->win || w <= 0 || h <= 0) return;
    // **左上角不动**是这个接口的约定, 而 Cocoa 的 frame 原点在左下 —— 直接
    // setContentSize 会让窗口看起来往上跳。所以高度差要从下边补回去。
    NSRect content = [m_impl->win contentRectForFrameRect:[m_impl->win frame]];
    CGFloat dh = (CGFloat)h - content.size.height;
    NSRect want = NSMakeRect(content.origin.x, content.origin.y - dh, (CGFloat)w, (CGFloat)h);
    [m_impl->win setFrame:[m_impl->win frameRectForContentRect:want] display:YES];
}

DVoid DUIWindow::SetTopMost(DBool on)
{
    if (!m_impl || !m_impl->win) return;
    // NSFloatingWindowLevel 是"浮在普通窗口之上"那一层, 正是迷你播放器该待的
    // 地方。别用更高的层 (NSStatusWindowLevel / NSScreenSaverWindowLevel) ——
    // 那些会压在系统菜单和 Dock 之上, 一个音乐播放器没有这个资格。
    [m_impl->win setLevel:(on ? NSFloatingWindowLevel : NSNormalWindowLevel)];
}

DVoid DUIWindow::ClientToScreen(DInt32 cx, DInt32 cy, DInt32* outSX, DInt32* outSY) const
{
    if (outSX) *outSX = cx;
    if (outSY) *outSY = cy;
    if (!m_impl || !m_impl->win || !m_impl->view) return;
    // view 是 flipped 的 (左上原点), 先到窗口坐标, 再到屏幕, 最后翻成左上原点
    NSPoint inWin = [m_impl->view convertPoint:NSMakePoint((CGFloat)cx, (CGFloat)cy) toView:nil];
    NSRect onScreen = [m_impl->win convertRectToScreen:NSMakeRect(inWin.x, inWin.y, 0, 0)];
    if (outSX) *outSX = (DInt32)onScreen.origin.x;
    if (outSY) *outSY = (DInt32)(_DUIMacScreenTop() - onScreen.origin.y);
}

DVoid DUIWindow::GetScreenRect(DInt32* outX, DInt32* outY, DInt32* outW, DInt32* outH) const
{
    if (outX) *outX = 0;
    if (outY) *outY = 0;
    if (outW) *outW = 0;
    if (outH) *outH = 0;
    if (!m_impl || !m_impl->win) return;
    NSRect c = [m_impl->win contentRectForFrameRect:[m_impl->win frame]];
    if (outX) *outX = (DInt32)c.origin.x;
    if (outY) *outY = (DInt32)(_DUIMacScreenTop() - NSMaxY(c));  // 上边缘
    if (outW) *outW = (DInt32)c.size.width;
    if (outH) *outH = (DInt32)c.size.height;
}

DVoid DUIWindow::GetGlobalCursorPos(DInt32* outX, DInt32* outY)
{
    NSPoint p = [NSEvent mouseLocation];  // 不需要窗口, 也不需要事件
    if (outX) *outX = (DInt32)p.x;
    if (outY) *outY = (DInt32)(_DUIMacScreenTop() - p.y);
}

DBool DUIWindow::IsMouseButtonDownGlobal()
{
    // bit0 = 左键, bit1 = 右键。中键之类不算 —— 头文件说的就是这两个。
    return ([NSEvent pressedMouseButtons] & 0x3) != 0;
}

DBool DUIWindow::WaitForInput(DInt32 timeoutMs)
{
    if (!m_impl || !m_impl->alive) return false;
    // 队列里已经有解析好的事件就别去睡 —— 那些是 view 回调塞进来的, NSApp 的
    // 事件队列里未必还有对应的原始事件, 睡下去会白等一个超时。
    if (m_impl->q.head != m_impl->q.tail) return true;

    NSDate* until = (timeoutMs < 0)    ? [NSDate distantFuture]
                    : (timeoutMs == 0) ? [NSDate distantPast]
                                       : [NSDate dateWithTimeIntervalSinceNow:timeoutMs / 1000.0];
    @autoreleasepool
    {
        // **dequeue:NO** —— 接口约定是"不消费事件", 调用方回头照常 PollEvent 排空。
        NSEvent* ev = [NSApp nextEventMatchingMask:NSEventMaskAny
                                         untilDate:until
                                            inMode:NSDefaultRunLoopMode
                                           dequeue:NO];
        return ev != nil;
    }
}

// 顶部那条透明拖动带。见头文件里为什么必须有它。
@interface DUIDragBar : NSView
{
@public
    DUIWindow::Impl* owner;
}
@end

@implementation DUIDragBar
// 若应用注册了 SetHitTestFn (如 LPVNC / LPHttp 在自绘标题栏右侧放了工具按钮),
// 先问回调该点属于 HIT_CAPTION 还是 HIT_CLIENT; 若不是 HIT_CAPTION 则返回 nil 透传给下层 contentView。
- (NSView*)hitTest:(NSPoint)point
{
    NSView* hit = [super hitTest:point];
    if (!hit) return nil;
    if (owner && owner->hitTestFn && owner->view && [self superview])
    {
        NSPoint cp = [owner->view convertPoint:point fromView:[self superview]];
        DUIWindow::HitTest ht = owner->hitTestFn((DInt32)cp.x, (DInt32)cp.y, owner->hitTestUd);
        if (ht != DUIWindow::HIT_CAPTION) return nil;
    }
    return hit;
}

// 整条都算"窗口背景", 按住就能拖 —— 这一条让 AppKit 自己就能处理大部分情况
- (BOOL)mouseDownCanMoveWindow
{
    return YES;
}

- (void)mouseDown:(NSEvent*)ev
{
    NSWindow* w = [self window];
    if (!w) return;
    // 双击 = 系统的"双击标题栏"动作 (缩放/最小化, 跟系统偏好走)。
    // 不自己判 performZoom: 用户可能把它设成了最小化。
    if ([ev clickCount] == 2)
    {
        NSString* act = [[NSUserDefaults standardUserDefaults] stringForKey:@"AppleActionOnDoubleClick"];
        if ([act isEqualToString:@"Minimize"])
            [w performMiniaturize:nil];
        else if (!act || [act isEqualToString:@"Maximize"])
            [w performZoom:nil];
        return;
    }
    // 交给系统的窗口拖动循环: 贴边吸附 / 多显示器 / 触控全都是它的事,
    // 自己算 delta 移动窗口远没这么跟手。
    [w performWindowDragWithEvent:ev];
}
@end

DVoid DUIWindow::SetTitlebarDragHeight(DInt32 px)
{
    if (!m_impl || !m_impl->win) return;
    @autoreleasepool
    {
        NSView* content = [m_impl->win contentView];
        NSView* theme = content ? [content superview] : nil;
        if (!theme) return;

        // 已经有一条就复用 (改高度 / 撤掉)
        DUIDragBar* bar = nil;
        for (NSView* v in [theme subviews])
            if ([v isKindOfClass:[DUIDragBar class]])
            {
                bar = (DUIDragBar*)v;
                break;
            }

        if (px <= 0)
        {
            if (bar) bar->owner = NULL;
            [bar removeFromSuperview];
            return;
        }

        NSRect tf = [theme frame];
        NSRect r = NSMakeRect(0, tf.size.height - px, tf.size.width, px);
        if (!bar)
        {
            bar = [[DUIDragBar alloc] initWithFrame:r];
            bar->owner = m_impl;
            // **插在内容之上、标题栏之下**: 三个灯在标题栏里, 还在这条之上,
            // 所以照样能点; 内容被这条挡住的只有顶上这几十点。
            [theme addSubview:bar positioned:NSWindowAbove relativeTo:content];
            // themeFrame 不是 flipped 的, 所以"钉在顶上"= 下边距可变
            [bar setAutoresizingMask:NSViewWidthSizable | NSViewMinYMargin];
            [bar release];
        }
        else
        {
            bar->owner = m_impl;
            [bar setFrame:r];
        }
    }
}

// 候选框位置: 视图坐标 (左上原点, 同事件坐标)。NSTextInputClient 的 firstRectForCharacterRange: 按它回答输入法;
// invalidateCharacterCoordinates 让正在显示的候选框立刻跟过去。
DVoid DUIWindow::SetIMECandidatePos(DInt32 x, DInt32 y)
{
    if (!m_impl) return;
    if (x < 0 || y < 0)
    {
        // 头文件约定: 负数 = 还原默认 (焦点移到无文本光标控件/远端画布时 DUIControlTree 会传 (-1, -1)),
        // 清除 imePosSet 让 firstRectForCharacterRange: 回退到 lastMouseDown, 避免候选框飘到窗口外。
        m_impl->imePosSet = false;
        m_impl->imeX = 0;
        m_impl->imeY = 0;
    }
    else
    {
        m_impl->imePosSet = true;
        m_impl->imeX = x;
        m_impl->imeY = y;
    }
    if (m_impl->view) [[m_impl->view inputContext] invalidateCharacterCoordinates];
}

DVoid DUIWindow::SetCursor(CursorShape s)  // Mac NSCursor 映射
{
    NSCursor* c = nil;
    switch (s)
    {
        case CURSOR_HAND:
            c = [NSCursor pointingHandCursor];
            break;
        case CURSOR_IBEAM:
            c = [NSCursor IBeamCursor];
            break;
        case CURSOR_SIZE_WE:
            c = [NSCursor resizeLeftRightCursor];
            break;
        case CURSOR_SIZE_NS:
            c = [NSCursor resizeUpDownCursor];
            break;
        case CURSOR_CROSS:
            c = [NSCursor crosshairCursor];
            break;
        case CURSOR_GRAB:
            c = [NSCursor openHandCursor];
            break;  // ✋ 内置
        case CURSOR_GRABBING:
            c = [NSCursor closedHandCursor];
            break;  // ✊ 内置
        case CURSOR_NONE:
        {
            static NSCursor* sBlankCursor = nil;
            if (!sBlankCursor)
            {
                NSImage* blank = [[NSImage alloc] initWithSize:NSMakeSize(1, 1)];
                sBlankCursor = [[NSCursor alloc] initWithImage:blank hotSpot:NSMakePoint(0, 0)];
            }
            c = sBlankCursor;
            break;
        }
        case CURSOR_WAIT:
        case CURSOR_ARROW:
        default:
            c = [NSCursor arrowCursor];
            break;
    }
    if (c) [c set];
}

DBool DUIWindow::NativeAttach(DVoid*, DInt32, DInt32)
{
    return false;
}
DVoid DUIWindow::PushEvent(const DUIEvent& e)
{
    if (m_impl) m_impl->q.Push(e);
}

DVoid DUIWindow::GetPlatformInternal(PlatformInternal* out) const
{
    if (!out) return;
    out->dpy = m_impl ? (__bridge DVoid*)m_impl->win : NULL;
    out->win = 0;
    out->aux = m_impl ? (__bridge DVoid*)m_impl->view : NULL;
}

#else  // BUILD_FOR_IOS — Phase 0.6 接 UIKit (UIWindow + custom UIView + touch).

#import <UIKit/UIKit.h>

@class DUIWindowIOSView;

struct DUIWindow::Impl
{
    UIWindow* win;
    DUIWindowIOSView* view;
    DBool alive;
    DBool visible;
    DInt32 width;
    DInt32 height;
    DStringA lastError;
    _DUIEvQMac q;
    DByte* blitBuf;
    DInt32 blitW;
    DInt32 blitH;
    Impl() : win(nil), view(nil), alive(false), visible(false), width(0), height(0), blitBuf(NULL), blitW(0), blitH(0)
    {
    }
};

@interface DUIWindowIOSView : UIView
{
@public
    DUIWindow::Impl* owner;
}
@end

@implementation DUIWindowIOSView

- (void)pushTouch:(DUIEventType)t event:(UIEvent*)ev touches:(NSSet*)ts
{
    (void)ev;
    for (UITouch* t2 in ts)
    {
        DUIEvent e;
        e.type = t;
        CGPoint p = [t2 locationInView:self];
        e.x = (DInt32)p.x;
        e.y = (DInt32)p.y;
        e.touchId = (DInt32)(intptr_t)t2;
        if (owner) owner->q.Push(e);
    }
}
- (void)touchesBegan:(NSSet*)ts withEvent:(UIEvent*)ev
{
    [self pushTouch:DUI_EVT_TOUCH_DOWN event:ev touches:ts];
}
- (void)touchesMoved:(NSSet*)ts withEvent:(UIEvent*)ev
{
    [self pushTouch:DUI_EVT_TOUCH_MOVE event:ev touches:ts];
}
- (void)touchesEnded:(NSSet*)ts withEvent:(UIEvent*)ev
{
    [self pushTouch:DUI_EVT_TOUCH_UP event:ev touches:ts];
}
- (void)touchesCancelled:(NSSet*)ts withEvent:(UIEvent*)ev
{
    [self pushTouch:DUI_EVT_TOUCH_UP event:ev touches:ts];
}

- (void)drawRect:(CGRect)rect
{
    (void)rect;
    if (!owner || !owner->blitBuf) return;
    DInt32 w = owner->blitW;
    DInt32 h = owner->blitH;
    if (w <= 0 || h <= 0) return;
    CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
    CGDataProviderRef provider = CGDataProviderCreateWithData(NULL, owner->blitBuf, w * h * 4, NULL);
    CGImageRef img = CGImageCreate(w, h, 8, 32, w * 4, cs, kCGBitmapByteOrder32Little | kCGImageAlphaPremultipliedFirst,
                                   provider, NULL, false, kCGRenderingIntentDefault);
    CGContextRef ctx = UIGraphicsGetCurrentContext();
    if (ctx && img)
    {
        CGContextSaveGState(ctx);
        CGContextTranslateCTM(ctx, 0, (CGFloat)h);
        CGContextScaleCTM(ctx, 1.0, -1.0);
        CGContextDrawImage(ctx, CGRectMake(0, 0, w, h), img);
        CGContextRestoreGState(ctx);
    }
    if (img) CGImageRelease(img);
    if (provider) CGDataProviderRelease(provider);
    if (cs) CGColorSpaceRelease(cs);
}

@end


DUIWindow::DUIWindow()
{
    m_impl = ::new (DNewNothrow) Impl();
}
DUIWindow::~DUIWindow()
{
    Close();
    delete m_impl;
}

// iOS 不让 native 自起 UIWindow (必须在 UIApplication 启动后 + main thread).
// caller 该走 NativeAttach 把已有 UIWindow 注入.
DBool DUIWindow::Create(DStringA title, DInt32 width, DInt32 height, DInt32 flags)
{
    (void)title;
    (void)width;
    (void)height;
    (void)flags;
    if (m_impl) m_impl->lastError = "iOS: use NativeAttach(UIWindow*) after UIApplicationMain ran";
    return false;
}

DBool DUIWindow::NativeAttach(DVoid* nativeHandle, DInt32 width, DInt32 height)
{
    if (!m_impl) return false;
    if (m_impl->alive)
    {
        m_impl->lastError = "already attached";
        return false;
    }
    if (!nativeHandle)
    {
        m_impl->lastError = "null UIWindow*";
        return false;
    }
    UIWindow* w = (__bridge UIWindow*)nativeHandle;
    @autoreleasepool
    {
        CGRect frame = CGRectMake(0, 0, width, height);
        DUIWindowIOSView* v = [[DUIWindowIOSView alloc] initWithFrame:frame];
        if (!v)
        {
            m_impl->lastError = "DUIWindowIOSView alloc failed";
            return false;
        }
        v->owner = m_impl;
        v.multipleTouchEnabled = YES;
        v.opaque = YES;
        [w addSubview:v];
        m_impl->win = w;
        m_impl->view = v;
    }
    m_impl->width = width;
    m_impl->height = height;
    m_impl->alive = true;
    m_impl->visible = true;
    return true;
}

DVoid DUIWindow::PushEvent(const DUIEvent& e)
{
    if (m_impl) m_impl->q.Push(e);
}

DVoid DUIWindow::Show()
{
    if (!m_impl) return;
    if (m_impl->view) m_impl->view.hidden = NO;
    m_impl->visible = true;
}
DVoid DUIWindow::Hide()
{
    if (!m_impl) return;
    if (m_impl->view) m_impl->view.hidden = YES;
    m_impl->visible = false;
}
DVoid DUIWindow::Close()
{
    if (!m_impl) return;
    if (m_impl->view)
    {
        m_impl->view->owner = NULL;
        [m_impl->view removeFromSuperview];
        [m_impl->view release];
        m_impl->view = nil;
    }
    m_impl->win = nil;
    m_impl->alive = false;
    m_impl->visible = false;
    if (m_impl->blitBuf)
    {
        DFREE(m_impl->blitBuf);
        m_impl->blitBuf = NULL;
    }
}

DBool DUIWindow::IsAlive() const
{
    return m_impl && m_impl->alive;
}
DBool DUIWindow::IsVisible() const
{
    return m_impl && m_impl->visible;
}
DBool DUIWindow::IsFrameless() const
{
    return false;
}
DStringA DUIWindow::GetError() const
{
    return m_impl ? m_impl->lastError : DStringA();
}
DVoid DUIWindow::Minimize() {}
DVoid DUIWindow::Maximize() {}
DVoid DUIWindow::Restore() {}
DBool DUIWindow::IsMaximized() const
{
    return false;
}
// iOS 本来就没有"窗口多大"这回事 —— 一直是满屏, 所以恒为全屏、切换恒成功。
DBool DUIWindow::SetFullscreen(DBool)
{
    return true;
}
DBool DUIWindow::IsFullscreen() const
{
    return true;
}
DBool DUIWindow::BeginSystemDrag(DragEdge)
{
    return false;
}
DVoid DUIWindow::SetHitTestFn(HitTestFn, DVoid*) {}
DVoid DUIWindow::SetPaintCallback(PaintFn, DVoid*) {}
DVoid DUIWindow::InvokePaintCallback() {}
DVoid DUIWindow::SetMinSize(DInt32, DInt32) {}
// Mac/iOS 暂不接: 这两个 backend 的窗口背景由 NSWindow/UIView 自己管,
// 这里只把颜色记下 (GetBackColor 仍可读回), 不影响绘制。
DVoid DUIWindow::_ApplyBackColor() {}
DVoid DUIWindow::GetSize(DInt32* outW, DInt32* outH) const
{
    if (outW) *outW = m_impl ? m_impl->width : 0;
    if (outH) *outH = m_impl ? m_impl->height : 0;
}
DVoid DUIWindow::SetTitle(DStringA) {}  // iOS 没 title 概念 (UIWindow 不显标题栏)

// iOS 没自家 native event loop; events 走 UIKit dispatch, 通过 view 回调入队.
// Poll/Wait 仅 drain queue. WaitEvent 阻塞返 false (避免在 UI thread 死锁).
DBool DUIWindow::PollEvent(DUIEvent* outEvent)
{
    return m_impl && m_impl->q.Pop(outEvent);
}
DBool DUIWindow::WaitEvent(DUIEvent* outEvent)
{
    // iOS 不能在 UI thread 阻塞; 退化为 poll.
    return m_impl && m_impl->q.Pop(outEvent);
}

DVoid DUIWindow::Blit(const DByte* argb, DInt32 stride, DInt32 w, DInt32 h)
{
    if (!m_impl || !m_impl->view || !argb) return;
    if (w <= 0) w = m_impl->width;
    if (h <= 0) h = m_impl->height;
    if (w <= 0 || h <= 0) return;
    if (stride <= 0) stride = w * 4;
    if (stride < w * 4) return;
    DInt64 totalBytes = (DInt64)w * (DInt64)h * 4;
    if (totalBytes <= 0 || totalBytes > 256LL * 1024 * 1024) return;
    DUInt32 bytes = (DUInt32)totalBytes;
    if (m_impl->blitBuf && (m_impl->blitW != w || m_impl->blitH != h))
    {
        DFREE(m_impl->blitBuf);
        m_impl->blitBuf = NULL;
    }
    if (!m_impl->blitBuf) m_impl->blitBuf = (DByte*)DALLOC(bytes);
    if (!m_impl->blitBuf) return;
    DInt32 dstStride = w * 4;
    if (stride == dstStride)
    {
        DStdLib::memcpy(m_impl->blitBuf, argb, bytes);
    }
    else
    {
        for (DInt32 row = 0; row < h; row++)
        {
            DStdLib::memcpy(m_impl->blitBuf + (DSizeT)row * (DSizeT)dstStride, argb + (DSizeT)row * (DSizeT)stride,
                            (DUInt32)dstStride);
        }
    }
    m_impl->blitW = w;
    m_impl->blitH = h;
    [m_impl->view setNeedsDisplay];
}

DVoid* DUIWindow::NativeHandle() const
{
    return m_impl ? (__bridge DVoid*)m_impl->win : NULL;
}

DVoid DUIWindow::MoveTo(DInt32, DInt32) {}  // iOS 没有可自由摆放的窗口
DVoid DUIWindow::Resize(DInt32, DInt32) {}
DVoid DUIWindow::SetTopMost(DBool) {}  // iOS 没有窗口层级
DVoid DUIWindow::ClientToScreen(DInt32 cx, DInt32 cy, DInt32* sx, DInt32* sy) const
{
    if (sx) *sx = cx;
    if (sy) *sy = cy;
}  // 全屏应用: client 就是屏幕
DVoid DUIWindow::GetScreenRect(DInt32* x, DInt32* y, DInt32* w, DInt32* h) const
{
    if (x) *x = 0;
    if (y) *y = 0;
    GetSize(w, h);
}
DVoid DUIWindow::GetGlobalCursorPos(DInt32* x, DInt32* y)
{
    if (x) *x = 0;
    if (y) *y = 0;
}
DBool DUIWindow::IsMouseButtonDownGlobal()
{
    return false;
}  // 触摸屏没有"按住"这个全局态
DBool DUIWindow::WaitForInput(DInt32)
{
    return false;
}  // UIKit 自己驱动主循环
DVoid DUIWindow::SetTitlebarDragHeight(DInt32) {}       // iOS 没有窗口这一说
DVoid DUIWindow::SetIMECandidatePos(DInt32, DInt32) {}  // iOS — 系统 IME 自决定
DVoid DUIWindow::SetCursor(CursorShape) {}              // iOS — 无传统鼠标

DVoid DUIWindow::GetPlatformInternal(PlatformInternal* out) const
{
    if (!out) return;
    out->dpy = m_impl ? (__bridge DVoid*)m_impl->win : NULL;
    out->win = 0;
    out->aux = m_impl ? (__bridge DVoid*)m_impl->view : NULL;
}

#endif


// ============================================================================
// DUIScreen — Mac / iOS
// ============================================================================

#if defined(BUILD_FOR_MAC)
DInt32 DUIScreen::PrimaryWidth()
{
    NSScreen* s = [NSScreen mainScreen];
    if (!s) return 0;
    return (DInt32)[s frame].size.width;
}
DInt32 DUIScreen::PrimaryHeight()
{
    NSScreen* s = [NSScreen mainScreen];
    if (!s) return 0;
    return (DInt32)[s frame].size.height;
}
DFloat DUIScreen::PrimaryDPI()
{
    NSScreen* s = [NSScreen mainScreen];
    if (!s) return 96.0f;
    return (DFloat)([s backingScaleFactor] * 72.0);  // Mac base = 72 DPI × scale
}
DFloat DUIScreen::PrimaryDpiScale()
{
    // Mac: backingScaleFactor 直接 = logical→physical 倍率 (Retina = 2.0).
    NSScreen* s = [NSScreen mainScreen];
    if (!s) return 1.0f;
    return (DFloat)[s backingScaleFactor];
}
DFloat DUIScreen::DpiScaleForWindow(DVoid* hwnd)
{
    if (!hwnd) return PrimaryDpiScale();
    NSWindow* w = (__bridge NSWindow*)hwnd;
    NSScreen* s = [w screen];
    if (!s) s = [NSScreen mainScreen];
    if (!s) return 1.0f;
    return (DFloat)[s backingScaleFactor];
}
DFloat DUIScreen::LayoutScale()
{
    // Mac 恒 1.0 —— 逻辑坐标就是点, 2 倍 backing store 在 DUIRender 那层兜。
    // 理由见 DUIScreen.h 的长注释。
    return 1.0f;
}
DInt32 DUIScreen::Count()
{
    return (DInt32)[[NSScreen screens] count];
}

DVoid DUIScreen::WorkAreaAt(DInt32 sx, DInt32 sy, DInt32* outX, DInt32* outY, DInt32* outW, DInt32* outH)
{
    // 找含该点的那块屏. 注意 Cocoa 的 y 轴向上, 而 DreamUI 全程用 y 向下的
    // top-left 坐标系 —— 这里按主屏高度翻一次。
    NSArray<NSScreen*>* screens = [NSScreen screens];
    NSScreen* main = [NSScreen mainScreen];
    const CGFloat primaryH = _DUIMacScreenTop();
    NSPoint p = NSMakePoint((CGFloat)sx, primaryH - (CGFloat)sy);
    NSScreen* hit = main;
    for (NSScreen* s in screens)
    {
        if (NSPointInRect(p, s.frame))
        {
            hit = s;
            break;
        }
    }
    if (hit)
    {
        NSRect v = hit.visibleFrame;  // 已扣掉菜单栏 / Dock
        if (outX) *outX = (DInt32)v.origin.x;
        if (outY) *outY = (DInt32)(primaryH - (v.origin.y + v.size.height));
        if (outW) *outW = (DInt32)v.size.width;
        if (outH) *outH = (DInt32)v.size.height;
        return;
    }
    if (outX) *outX = 0;
    if (outY) *outY = 0;
    if (outW) *outW = PrimaryWidth();
    if (outH) *outH = PrimaryHeight();
}

DDouble DUIScreen::GetRefreshRateHz(DVoid* hwnd)
{
    NSScreen* s = nil;
    if (hwnd)
    {
        NSWindow* w = (__bridge NSWindow*)hwnd;
        s = [w screen];
    }
    if (!s) s = [NSScreen mainScreen];
    if (!s) return 60.0;

    if (@available(macOS 12.0, *))
    {
        NSInteger fps = [s maximumFramesPerSecond];
        if (fps >= 24 && fps <= 480) return (DDouble)fps;
    }
    NSDictionary* desc = [s deviceDescription];
    NSNumber* num = desc ? [desc objectForKey:@"NSScreenNumber"] : nil;
    if (num)
    {
        CGDirectDisplayID did = (CGDirectDisplayID)[num unsignedIntValue];
        CGDisplayModeRef mode = CGDisplayCopyDisplayMode(did);
        if (mode)
        {
            double rate = CGDisplayModeGetRefreshRate(mode);
            CGDisplayModeRelease(mode);
            if (rate >= 23.0 && rate <= 480.0) return (DDouble)rate;
        }
    }
    return 60.0;
}

DBool DUIScreen::QueryVBlankTiming(DVoid* hwnd, DInt64* outPeriodUs, DInt64* outLastVBlankUs)
{
    DDouble hz = GetRefreshRateHz(hwnd);
    if (outPeriodUs) *outPeriodUs = (DInt64)(1000000.0 / (hz > 1.0 ? hz : 60.0) + 0.5);
    if (outLastVBlankUs) *outLastVBlankUs = DBaseAPI::MonotonicMs() * 1000LL;
    return true;
}

DBool DUIScreen::GetMonitorIccProfile(DVoid* hwnd, DBuffer* outIccBytes, DStringA* outProfileName)
{
    if (!outIccBytes) return false;
    *outIccBytes = DBuffer();
    if (outProfileName) *outProfileName = DStringA();

    NSScreen* s = nil;
    if (hwnd)
    {
        NSWindow* w = (__bridge NSWindow*)hwnd;
        s = [w screen];
    }
    if (!s) s = [NSScreen mainScreen];
    if (!s) return false;

    NSColorSpace* cs = [s colorSpace];
    NSData* icc = cs ? [cs ICCProfileData] : nil;
    if (!icc || [icc length] < 128 || [icc length] > 16u * 1024u * 1024u) return false;

    *outIccBytes = DBuffer((const DByte*)[icc bytes], (DUInt32)[icc length]);
    if (outIccBytes->GetSize() != (DUInt32)[icc length]) return false;
    if (outProfileName)
    {
        NSString* name = [cs localizedName];
        if (name && [name UTF8String]) *outProfileName = DStringA([name UTF8String]);
    }
    return true;
}
#else  // iOS
DInt32 DUIScreen::PrimaryWidth()
{
    UIScreen* s = [UIScreen mainScreen];
    if (!s) return 0;
    return (DInt32)(s.bounds.size.width * s.scale);
}
DInt32 DUIScreen::PrimaryHeight()
{
    UIScreen* s = [UIScreen mainScreen];
    if (!s) return 0;
    return (DInt32)(s.bounds.size.height * s.scale);
}
DFloat DUIScreen::PrimaryDPI()
{
    UIScreen* s = [UIScreen mainScreen];
    if (!s) return 96.0f;
    // iOS 标 163 DPI (iPhone 1x); 现代 retina 是 326+ — 用 scale 推算.
    return 163.0f * (DFloat)s.scale;
}
DFloat DUIScreen::PrimaryDpiScale()
{
    UIScreen* s = [UIScreen mainScreen];
    if (!s) return 1.0f;
    return (DFloat)s.scale;
}
DFloat DUIScreen::DpiScaleForWindow(DVoid* hwnd)
{
    if (!hwnd) return PrimaryDpiScale();
    UIWindow* w = (__bridge UIWindow*)hwnd;
    UIScreen* s = w.screen;
    if (!s) s = [UIScreen mainScreen];
    if (!s) return 1.0f;
    return (DFloat)s.scale;
}
DFloat DUIScreen::LayoutScale()
{
    return 1.0f;
}  // iOS 同 Mac: 逻辑坐标 = 点
DInt32 DUIScreen::Count()
{
    return (DInt32)[[UIScreen screens] count];
}
DDouble DUIScreen::GetRefreshRateHz(DVoid*)
{
    UIScreen* s = [UIScreen mainScreen];
    if (s && s.maximumFramesPerSecond >= 24) return (DDouble)s.maximumFramesPerSecond;
    return 60.0;
}
DBool DUIScreen::QueryVBlankTiming(DVoid* hwnd, DInt64* outPeriodUs, DInt64* outLastVBlankUs)
{
    DDouble hz = GetRefreshRateHz(hwnd);
    if (outPeriodUs) *outPeriodUs = (DInt64)(1000000.0 / (hz > 1.0 ? hz : 60.0) + 0.5);
    if (outLastVBlankUs) *outLastVBlankUs = DBaseAPI::MonotonicMs() * 1000LL;
    return true;
}
DBool DUIScreen::GetMonitorIccProfile(DVoid*, DBuffer* outIccBytes, DStringA* outProfileName)
{
    if (outIccBytes) *outIccBytes = DBuffer();
    if (outProfileName) *outProfileName = DStringA();
    return false;
}
#endif

#endif  // BUILD_FOR_MAC || BUILD_FOR_IOS
