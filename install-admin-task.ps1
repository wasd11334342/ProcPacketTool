# 建立「以系統管理員開啟 ProcPacketTool」的排程工作，之後 ppt start-admin 就不用再按 UAC。
# 必須以系統管理員執行。為了不讓一般權限的程式能藉由替換 exe 取得系統管理員權限，
# 工具會先複製到 Program Files（一般權限改不了），排程只執行那一份。
#
#   安裝／更新（重新編譯後要再跑一次）： powershell -ExecutionPolicy Bypass -File install-admin-task.ps1
#   移除：                               powershell -ExecutionPolicy Bypass -File install-admin-task.ps1 -Uninstall
param(
    [switch]$Uninstall,
    [string]$Log
)

$ErrorActionPreference = 'Stop'
$TaskName = 'ProcPacketTool (admin)'
$InstallDir = Join-Path $env:ProgramFiles 'ProcPacketTool'
$Exe = Join-Path $InstallDir 'ProcPacketTool.exe'
$RuleName = "ProcPacketTool capture ($Exe)"   # 要跟程式裡 FirewallRuleName() 的格式一致
if ($Log) { Start-Transcript -Path $Log -Force | Out-Null }

try {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw '請以系統管理員身分執行這個腳本'
    }

    if ($Uninstall) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
        netsh advfirewall firewall delete rule name="$RuleName" | Out-Null
        if (Test-Path $InstallDir) { Remove-Item -Recurse -Force $InstallDir }
        Write-Output "已移除排程、防火牆規則與 $InstallDir"
        return
    }

    $src = Join-Path $PSScriptRoot 'ProcPacketTool.exe'
    if (-not (Test-Path $src)) { throw "找不到 $src，請先執行 build.bat" }

    # 正在執行的那份要先關掉才能覆蓋
    Get-Process ProcPacketTool -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $Exe } | Stop-Process -Force
    New-Item -ItemType Directory -Force $InstallDir | Out-Null
    Copy-Item $src $Exe -Force
    Write-Output "已複製到 $Exe"

    # 執行者：目前登入的使用者、只在登入時於桌面上執行（工具有視窗），最高權限
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $action = New-ScheduledTaskAction -Execute $Exe -Argument '--minimized'
    $taskPrincipal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $TaskName -Action $action -Principal $taskPrincipal -Settings $settings -Force | Out-Null
    Write-Output "已建立排程：$TaskName（執行者 $user，最高權限）"

    # 收包需要的防火牆輸入規則
    netsh advfirewall firewall delete rule name="$RuleName" | Out-Null
    netsh advfirewall firewall add rule name="$RuleName" dir=in action=allow enable=yes profile=any program="$Exe" | Out-Null
    Write-Output "已新增防火牆規則：$RuleName"
    Write-Output '完成'
}
catch {
    Write-Output ('錯誤：' + $_.Exception.Message)
    exit 1
}
finally {
    if ($Log) { Stop-Transcript | Out-Null }
}
