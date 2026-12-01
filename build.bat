@echo off
rem Build with the .NET Framework compiler that ships with Windows (no SDK needed)
rem Requires .NET Framework 4.7.2 or later (certificate APIs used by the HTTPS decrypting proxy)
rem   ProcPacketTool.exe   : AnyCPU, runs 64-bit on 64-bit Windows and 32-bit on 32-bit Windows
rem   ProcPacketTool32.exe : forced x86 (32-bit) build
cd /d "%~dp0"
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" set CSC=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe
if not exist "%CSC%" (
  echo csc.exe not found. .NET Framework 4.x is required.
  exit /b 1
)
set OPTS=/nologo /codepage:65001 /target:winexe /optimize+ /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.Security.dll
set SRC=ProcPacketTool.cs ProxyMode.cs

"%CSC%" %OPTS% /platform:anycpu /out:ProcPacketTool.exe %SRC%
if errorlevel 1 goto fail
"%CSC%" %OPTS% /platform:x86 /out:ProcPacketTool32.exe %SRC%
if errorlevel 1 goto fail
echo OK: %~dp0ProcPacketTool.exe
echo OK: %~dp0ProcPacketTool32.exe
exit /b 0

:fail
echo BUILD FAILED
exit /b 1
