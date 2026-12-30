@echo off
REM BTCWit Wallet - Build Windows Installer (Inno Setup 6)
REM   Usage: build_installer.bat [x64|arm64]
REM   1) CMake builds Release BTCWitWallet.exe
REM   2) Inno Setup (ISCC) compiles installer\BTCWitWallet.iss -> dist\BTCWitWallet-setup-<version>-<arch>.exe

setlocal
set ARCH=%1
if "%ARCH%"=="" set ARCH=x64
set REPO=%~dp0..
set ISS=%~dp0BTCWitWallet.iss
set BDIR=%REPO%\build\win-ninja-%ARCH%

echo [1/3] Building Release BTCWitWallet.exe (%ARCH%) ...
if exist "%BDIR%\build.ninja" (
  cmake --build "%BDIR%" --target BTCWitWallet --config Release
) else (
  if /I "%ARCH%"=="arm64" (
    cmake -S "%REPO%" -B "%BDIR%" -G "Ninja Multi-Config" -DCMAKE_SYSTEM_NAME=Windows -DCMAKE_SYSTEM_PROCESSOR=ARM64
  ) else (
    cmake -S "%REPO%" -B "%BDIR%" -G "Ninja Multi-Config"
  )
  if errorlevel 1 ( echo Configure failed. & exit /b 1 )
  cmake --build "%BDIR%" --target BTCWitWallet --config Release
)
if errorlevel 1 ( echo Build failed. & exit /b 1 )

if /I "%ARCH%"=="x64" (
  echo [2/3] Running desktop app self-test ...
  "%BDIR%\Release\BTCWitWallet.exe" --selftest
  if errorlevel 1 ( echo Self-test failed. & exit /b 1 )
) else (
  echo [2/3] Skipping cross-compiled ARM64 execution on x64 host ...
)

echo [3/3] Locating Inno Setup compiler (ISCC) ...
set ISCC=
for %%P in (
  "%LocalAppData%\Programs\Inno Setup 6\ISCC.exe"
  "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
  "%ProgramFiles%\Inno Setup 6\ISCC.exe"
) do if exist "%%~P" set ISCC=%%~P

if "%ISCC%"=="" (
  echo ISCC.exe not found. Install via: winget install --id JRSoftware.InnoSetup
  exit /b 2
)
echo   ISCC = %ISCC%

"%ISCC%" /DTargetArch=%ARCH% "%ISS%"
if errorlevel 1 ( echo Packaging failed. & exit /b 3 )

echo.
echo Done. Installer generated in %REPO%\dist\
endlocal
