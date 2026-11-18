@echo off
rem Scripture Armor - Windows entry point (card layout v2). It ONLY explains: no Windows package is built.
rem It never runs another platform's build, never downloads, never elevates, never installs.
setlocal
set "HERE=%~dp0"
set "ARCH=%PROCESSOR_ARCHITECTURE%"
if defined PROCESSOR_ARCHITEW6432 set "ARCH=%PROCESSOR_ARCHITEW6432%"
set "PLAT=windows-unknown"
if /I "%ARCH%"=="AMD64" set "PLAT=windows-x64"
if /I "%ARCH%"=="ARM64" set "PLAT=windows-arm64"
if /I "%ARCH%"=="x86" set "PLAT=windows-x86"
echo Scripture Armor card
for /f "delims=" %%v in ('ver') do echo   host: %%v, CPU architecture %ARCH% (%PLAT%), %NUMBER_OF_PROCESSORS% logical processors
echo.
if not exist "%HERE%manifest.json" (
  echo   REFUSED: no manifest.json beside this file - this is not a Scripture Armor card.
  exit /b 66
)
echo   The card's package list for %PLAT% (read WITHOUT signature verification, for information only:
echo   stock Windows has no Ed25519 verifier this script can use, so it trusts nothing it reads here^):
findstr /C:"{\"id\":\"%PLAT%\"," "%HERE%manifest.json"
if errorlevel 1 echo   (no entry for %PLAT%)
echo.
echo   REFUSED: there is no verified Windows package on this card, and this entry point cannot launch one.
echo   What is needed (owner decisions, nothing happens automatically^):
echo     1. the official Node.js 26.4.0 Windows runtime admitted through Armor's supply-chain gate (it is not admitted^);
echo     2. a Windows build of Scripture Armor and a Windows session launcher (named-pipe runtime dir^), both not written;
echo     3. the card manifest re-signed with the new package listed.
echo   Until then use the card on a Mac (Apple silicon^): open Terminal, then run  "/Volumes/<card>/ScriptureArmor/start" check
echo   Windows itself will not run anything from this card automatically: AutoRun for removable drives is disabled by Windows.
exit /b 67
