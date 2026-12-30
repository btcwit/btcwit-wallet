//
//  main.mm — BTCWit Wallet macOS desktop shell (DreamUI::DWebShellApp + WKWebView)
//
#include "Dream.h"
#include "Base/DAPI.h"
#include "Base/DStdLib.h"
#include "core/support/LPCrash.h"
#include "UIWeb/DWebShellApp.h"
#include "core/WBVersion.h"
#include "shell/WBBridge.h"
#include "shell/WBEmbeddedWeb.h"

namespace
{
static DBool _HasSelfTestArg(DInt32 argc, char** argv)
{
    for (DInt32 i = 1; i < argc; ++i)
    {
        if (argv[i] && DStdLib::strcmp(argv[i], "--selftest") == 0) return true;
    }
    return false;
}
static DBool _Init(DInt32 argc, char** argv, DVoid*)
{
    DBaseAPI::DisableCoreDumps();
    if (!_HasSelfTestArg(argc, argv))
    {
        LPCrash::Install(WB_APP_NAME_EN, WB_DATA_DIR);
        LPCrash::SetMinidumpEnabled(false);
    }
    return true;
}
static DInt32 _SelfTest(DCStr reportPath, DVoid*)
{
    return WBBridge::RunSelfTest(reportPath);
}
static DVoid _Bind(DWebView* web, DWebShellDefaultHost* host, DVoid*)
{
    WBBridge::BindAll(web, host);
}
static DVoid _Tick(DWebView*, DBool, DVoid*)
{
    WBBridge::Pump();
}
static DVoid _Shutdown(DVoid*)
{
    WBBridge::Shutdown();
}
static DStringA _BuildEmbeddedHtml(DVoid*)
{
    return WBEmbeddedWeb::BuildIndexHtml();
}
}  // namespace

int main(int argc, char** argv)
{
    DWebShellAppConfig cfg;
    cfg.appName = WB_APP_NAME;
    cfg.defaultShotFile = WB_DEFAULT_SHOT_FILE;
    cfg.defaultSelfTestFile = WB_DEFAULT_SELFTEST_FILE;
    cfg.onBuildEmbeddedHtml = _BuildEmbeddedHtml;
    cfg.secureVirtualOrigin = "https://localhost/btcwitwallet.html";
    cfg.singleInstanceKey = "BTCWitWallet_v1";
    cfg.missingHtml = "<h3 style='font:14px sans-serif'>Failed to load embedded BTCWit Wallet UI assets.</h3>";
    cfg.width = 1040;
    cfg.height = 700;
    cfg.minWidth = 820;
    cfg.minHeight = 560;
    cfg.backColorRGB = 0x0B1120U;
    cfg.macTitlebarDragHeight = 34;
    cfg.protectScreenCapture = true;
    cfg.disableDevToolsInRelease = true;
    cfg.nonPersistentWebData = true;
    cfg.onInit = _Init;
    cfg.onSelfTest = _SelfTest;
    cfg.onBind = _Bind;
    cfg.onTick = _Tick;
    cfg.onShutdown = _Shutdown;
    return DWebShellApp::Run(argc, argv, cfg);
}
