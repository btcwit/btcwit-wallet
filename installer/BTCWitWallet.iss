; BTCWit Wallet - Windows Installer (Inno Setup 6)
;
; Build x64:   ISCC.exe /DTargetArch=x64 installer\BTCWitWallet.iss
; Build arm64: ISCC.exe /DTargetArch=arm64 installer\BTCWitWallet.iss
; Output: dist\BTCWitWallet-setup-<version>-<arch>.exe
; Note: .pdb symbol files are intentionally NOT packaged into end-user installers.

#ifndef TargetArch
  #define TargetArch "x64"
#endif

#define MyAppName "BTCWit Wallet"
#define MyAppExeSlug "BTCWitWallet"
#define MyAppPublisher "BTCWit Contributors"
#define MyAppURL "https://github.com/btcwit/btcwit-wallet"
#define MyAppExeName "BTCWitWallet.exe"

#if TargetArch == "arm64"
  #if FileExists("..\build\win-ninja-arm64\Release\BTCWitWallet.exe")
    #define MyBuildDir "..\build\win-ninja-arm64\Release"
  #elif FileExists("..\build\arm64\Release\BTCWitWallet.exe")
    #define MyBuildDir "..\build\arm64\Release"
  #else
    #error "Release ARM64 BTCWitWallet.exe not found! Build the ARM64 Release target before running ISCC."
  #endif
  #define MyArchAllowed "arm64"
  #define MyArchInstall64 "arm64"
  #define MyArchSuffix "arm64"
#else
  #if FileExists("..\build\win-ninja-x64\Release\BTCWitWallet.exe")
    #define MyBuildDir "..\build\win-ninja-x64\Release"
  #elif FileExists("..\build\Release\BTCWitWallet.exe")
    #define MyBuildDir "..\build\Release"
  #else
    #error "Release x64 BTCWitWallet.exe not found! Build the x64 Release target before running ISCC."
  #endif
  #define MyArchAllowed "x64compatible"
  #define MyArchInstall64 "x64compatible"
  #define MyArchSuffix "x64"
#endif
#define MyAppExe MyBuildDir + "\BTCWitWallet.exe"

#define MyAppVersion GetStringFileInfo(MyAppExe, "ProductVersion")

[Setup]
AppId={{6D8F3A21-4E9B-4C72-A1F5-8C3D2E9B7401}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion} ({#MyArchSuffix})
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
LicenseFile=USER_AGREEMENT.txt
DefaultDirName={autopf}\{#MyAppExeSlug}
DisableDirPage=no
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=commandline
OutputDir=..\dist
OutputBaseFilename={#MyAppExeSlug}-setup-{#MyAppVersion}-{#MyArchSuffix}
SetupIconFile=..\src\platform\win\res\BTCWitWallet.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed={#MyArchAllowed}
ArchitecturesInstallIn64BitMode={#MyArchInstall64}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Messages]
WizardLicense=User Agreement
LicenseLabel=Please read the following User Agreement carefully before continuing.
LicenseLabel3=Please read the following User Agreement. You must accept the terms of this agreement before continuing with the installation.
WelcomeLabel2=This will install [name/ver] on your computer.%n%nBTCWit Wallet is a self-custodial, open-source native Bitcoin desktop wallet supporting SegWit (BIP-84), Taproot (BIP-86), Nested SegWit (BIP-49), Legacy (BIP-44), P2WSH Multisig, Watch-Only Descriptors, PSBT v0/v2, BBQr animated QR air-gapped signing, Miniscript/Tapscript vaults, MuSig2, PayJoin, Silent Payments (BIP-352), BIP-353 DNSSEC payments, Neutrino BIP-157/158 SPV, USB hardware wallets, and managed Tor routing.

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[InstallDelete]
Type: filesandordirs; Name: "{app}\web"

[Files]
Source: "{#MyAppExe}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\NOTICE"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#MyBuildDir}\tor\*"; DestDir: "{app}\tor"; Flags: ignoreversion recursesubdirs createallsubdirs skipifsourcedoesntexist

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Flags: nowait postinstall skipifsilent
