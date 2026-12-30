//
//  WBTorManager.h -- BTCWit Wallet managed Tor daemon and local Tor SOCKS5 probe controller (Win/Mac interface)
//
#pragma once

#include "DTypes.h"
#include "Base/DString.h"

struct WBTorStatus
{
    DBool running;
    DBool managedByUs;
    DBool binaryFound;
    DUInt16 socksPort;
    DStringA socksProxyUrl;  // e.g., "socks5h://127.0.0.1:19050" or "socks5h://127.0.0.1:9050"
    DStringA binaryPath;
    DStringA modeLabel;  // "Managed Tor" / "System Tor (9050)" / "Tor Browser (9150)" / "Not Installed"
    DStringA message;

    WBTorStatus() : running(false), managedByUs(false), binaryFound(false), socksPort(0) {}
};

class WBTorManager
{
public:
    static WBTorStatus GetStatus();
    // Set/get user-selected local tor binary path (strictly validates local regular file named tor.exe / tor)
    static DBool SetCustomBinaryPath(DCStr path, DStringA* errOut = NULL);
    static DStringA GetCustomBinaryPath();
    // Start managed Tor or attach to an already-running local Tor instance (dataDir is an isolated Tor DataDirectory)
    static DBool StartOrAttach(DCStr dataDir, WBTorStatus& outStatus, DStringA* errOut = NULL);
    // Stop the managed Tor process launched by this wallet (never kills external user Tor daemons)
    static DVoid StopManaged();
};
