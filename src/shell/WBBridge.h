//
//  WBBridge.h -- BTCWit Wallet JS bridge layer (cross-platform, Windows/macOS)
//
#pragma once

#include "UIWeb/DWebShellApp.h"
#include "UIWeb/DWebShellBase.h"
#include "Dream.h"
#include "UIWeb/DWebView.h"

class DUIWindow;

class WBBridge
{
public:
    typedef DWebShellDefaultHost Host;

    static DVoid BindAll(DWebView* web, Host* host);
    static DVoid Pump();
    static DVoid Shutdown();
    static DInt32 RunSelfTest(DCStr outPath);
};
