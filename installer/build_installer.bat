@echo off
REM BTCWit Wallet - Build Windows Installer (Inno Setup 6)
REM   1) CMake builds Release BTCWitWallet.exe
REM   2) Inno Setup (ISCC) compiles installer\BTCWitWallet.iss -> dist\BTCWitWallet-setup-<version>.exe

setlocal
set REPO=%~dp0..
set ISS=%~dp0BTCWitWallet.iss

echo [1/2] Building Release BTCWitWallet.exe ...
if exist "%REPO%\build\win-ninja-x64\build.ninja" (
  cmake --build "%REPO%\build\win-ninja-x64" --target BTCWitWallet --config Release
) else (
  cmake -S "%REPO%" -B "%REPO%\build\win-ninja-x64" -G "Ninja Multi-Config"
  if errorlevel 1 ( echo Configure failed. & exit /b 1 )
  cmake --build "%REPO%\build\win-ninja-x64" --target BTCWitWallet --config Release
)
if errorlevel 1 ( echo Build failed. & exit /b 1 )

echo [2/3] Running desktop app self-test ...
"%REPO%\build\win-ninja-x64\Release\BTCWitWallet.exe" --selftest
if errorlevel 1 ( echo Self-test failed. & exit /b 1 )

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

"%ISCC%" "%ISS%"
if errorlevel 1 ( echo Packaging failed. & exit /b 3 )

echo.
echo Done. Installer generated in %REPO%\dist\
endlocal
