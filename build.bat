@echo off
rem Build with the .NET Framework compiler that ships with Windows (no SDK needed)
rem Requires .NET Framework 4.7.2 or later (certificate APIs used by the HTTPS decrypting proxy)
rem   ProcPacketTool.exe   : GUI, AnyCPU (64-bit on 64-bit Windows, 32-bit on 32-bit Windows)
rem   ProcPacketTool32.exe : GUI, forced x86 (32-bit)
rem   ppt.exe              : command line client (talks to a running ProcPacketTool over a named pipe)
cd /d "%~dp0"
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" set CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe
if not exist "%CSC%" (
  echo csc.exe not found. .NET Framework 4.x is required.
  exit /b 1
)
set OPTS=/nologo /codepage:65001 /optimize+ /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.Security.dll
set SRC=ProcPacketTool.cs ProxyMode.cs Cli.cs OnlineProcessSender.cs

rem Existing-socket sending must remain self-contained in ProcPacketTool.
rem A target DLL dependency was a real scope mistake; fail before compiling if it returns.
findstr /s /i /m /c:"OnlineSocketAgent" /c:"SocketControl" /c:"MyPatch.dll" *.cs >nul 2>nul
if not errorlevel 1 (
  echo BUILD FAILED: existing-socket send must not depend on or modify a target DLL. Use OnlineProcessSender.cs.
  exit /b 1
)

"%CSC%" %OPTS% /target:winexe /main:ProcPacketTool.MainForm /platform:anycpu /out:ProcPacketTool.exe %SRC%
if errorlevel 1 goto fail
"%CSC%" %OPTS% /target:winexe /main:ProcPacketTool.MainForm /platform:x86 /out:ProcPacketTool32.exe %SRC%
if errorlevel 1 goto fail
"%CSC%" %OPTS% /target:exe /main:ProcPacketTool.CliMain /platform:anycpu /out:ppt.exe %SRC%
if errorlevel 1 goto fail
echo OK: %~dp0ProcPacketTool.exe
echo OK: %~dp0ProcPacketTool32.exe
echo OK: %~dp0ppt.exe

rem Update the admin copy in Program Files that the "ProcPacketTool (admin)" scheduled task runs.
rem Asks for UAC once. Skip with: build.bat nodeploy
if /i "%~1"=="nodeploy" exit /b 0
echo Updating admin copy in Program Files (UAC prompt)...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install-admin-task.ps1"
if errorlevel 1 (
  echo DEPLOY FAILED: build is OK, but Program Files copy was not updated
  exit /b 1
)
exit /b 0

:fail
echo BUILD FAILED
exit /b 1
