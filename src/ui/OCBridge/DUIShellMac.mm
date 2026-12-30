//
//  DUIShellMac.mm — DUIShell 的 macOS AppKit / Foundation 实现
//

#include "DConfig.h"
#if defined(BUILD_FOR_MAC)

#include "UICore/DUIShell.h"
#include "Base/DPath.h"
#include "Base/DThread.h"

#import <Cocoa/Cocoa.h>

static DMutexLock g_keepAwakeLock;
static id<NSObject> g_keepAwakeActivity = nil;

DBool DUIShell::OpenUrl(DCStr url)
{
    if (!IsAllowedExternalUrl(url)) return false;
    @autoreleasepool
    {
        NSString* s = [NSString stringWithUTF8String:url];
        NSURL* nu = s ? [NSURL URLWithString:s] : nil;
        if (!nu) return false;
        return [[NSWorkspace sharedWorkspace] openURL:nu] ? true : false;
    }
}

DBool DUIShell::RevealInFolder(DCStr localPath)
{
    if (DPath::IsUnsafeLocalPath(localPath)) return false;
    @autoreleasepool
    {
        NSString* s = [NSString stringWithUTF8String:localPath];
        if (!s || [s length] == 0) return false;
        NSURL* nu = [NSURL fileURLWithPath:s];
        if (!nu) return false;
        [[NSWorkspace sharedWorkspace] activateFileViewerSelectingURLs:@[ nu ]];
        return true;
    }
}

DBool DUIShell::OpenLocalPath(DCStr localPath)
{
    if (DPath::IsUnsafeLocalPath(localPath)) return false;
    @autoreleasepool
    {
        NSString* s = [NSString stringWithUTF8String:localPath];
        if (!s || [s length] == 0) return false;
        NSURL* nu = [NSURL fileURLWithPath:s];
        if (!nu) return false;
        return [[NSWorkspace sharedWorkspace] openURL:nu] ? true : false;
    }
}

DBool DUIShell::SetKeepAwake(DBool keepDisplayOn)
{
    DMutexLockGuard g(g_keepAwakeLock);
    @autoreleasepool
    {
        if (keepDisplayOn)
        {
            if (g_keepAwakeActivity == nil)
            {
                NSActivityOptions opts = NSActivityIdleDisplaySleepDisabled | NSActivityUserInitiated;
                g_keepAwakeActivity =
                    [[[NSProcessInfo processInfo] beginActivityWithOptions:opts
                                                                    reason:@"Dream DUIShell KeepAwake"] retain];
            }
            return g_keepAwakeActivity != nil;
        }
        else
        {
            if (g_keepAwakeActivity != nil)
            {
                [[NSProcessInfo processInfo] endActivity:g_keepAwakeActivity];
                [g_keepAwakeActivity release];
                g_keepAwakeActivity = nil;
            }
            return true;
        }
    }
}

DBool DUIShell::SetTaskbarProgress(DUIWindow*, DUITaskbarState, DUInt64, DUInt64)
{
    return false;
}

#endif
