# -*- coding: utf-8 -*-
# ==============================================================================
# DB-MCP Windows Server Service / Scheduled Task Installer
# Compatible with Windows PowerShell 5.1+ (Run as Administrator)
#
# Hosting Modes:
#   - Auto (default): Uses NSSM if nssm.exe is found; otherwise falls back to
#                     Windows Task Scheduler (AtStartup, SYSTEM, auto-restart).
#   - NSSM:           Forces NSSM Windows Service registration.
#   - ScheduledTask:  Forces Windows Task Scheduler registration.
#
# Examples:
#   # Install & start service/task + open TCP 8095 for intranet subnets
#   powershell -ExecutionPolicy Bypass -File .\deploy\install_windows_service.ps1 -OpenFirewall
#
#   # Uninstall service/task and firewall rule
#   powershell -ExecutionPolicy Bypass -File .\deploy\install_windows_service.ps1 -Uninstall
# ==============================================================================
[CmdletBinding()]
param(
    [string]$ServiceName = "DB-MCP-ReadOnly",
    [string]$PythonExe = "",
    [string]$BindHost = "0.0.0.0",
    [int]$Port = 8095,
    [ValidateSet("Auto", "NSSM", "ScheduledTask")]
    [string]$Mode = "Auto",
    [string]$NssmPath = "",
    [switch]$OpenFirewall,
    [string]$FirewallRemoteAddress = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16",
    [switch]$NoStart,
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$env:PYTHONUTF8 = "1"

$Root = Split-Path -Parent $PSScriptRoot
$StartScript = Join-Path $Root "deploy\start_windows.ps1"
$LogsDir = Join-Path $Root "logs"
$FirewallRuleName = "$ServiceName-TCP-$Port"

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Administrator privileges are required. Please re-run PowerShell as Administrator."
    }
}

function Find-Nssm {
    param([string]$Hint)
    $candidates = @()
    if ($Hint) { $candidates += $Hint }
    $cmd = Get-Command nssm.exe -ErrorAction SilentlyContinue
    if ($cmd) { $candidates += $cmd.Source }
    $candidates += @(
        (Join-Path $Root "deploy\nssm.exe"),
        "C:\Program Files\nssm\win64\nssm.exe",
        "C:\Program Files\nssm\nssm.exe",
        "C:\Windows\System32\nssm.exe"
    )
    foreach ($c in $candidates) {
        if ($c -and (Test-Path $c)) {
            return (Resolve-Path $c).Path
        }
    }
    return $null
}

function Resolve-TargetPython {
    param([string]$Requested)
    if ($Requested -and (Test-Path $Requested)) {
        return (Resolve-Path $Requested).Path
    }
    $venvPy = Join-Path $Root ".venv\Scripts\python.exe"
    if (Test-Path $venvPy) {
        return $venvPy
    }
    if ($env:DB_MCP_PYTHON -and (Test-Path $env:DB_MCP_PYTHON)) {
        return (Resolve-Path $env:DB_MCP_PYTHON).Path
    }
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }
    throw "Python executable not found. Checked '$venvPy', env:DB_MCP_PYTHON, and PATH. Pass -PythonExe <path>."
}

function Remove-ExistingDeployment {
    param([string]$NssmExe)

    # 1. Remove Windows Service if present
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($svc) {
        Write-Host "[CLEANUP] Stopping and removing Windows Service '$ServiceName' ..." -ForegroundColor Yellow
        if ($svc.Status -ne "Stopped") {
            Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 2
        }
        if ($NssmExe) {
            & $NssmExe remove $ServiceName confirm | Out-Null
        } else {
            & sc.exe delete $ServiceName | Out-Null
        }
        Start-Sleep -Seconds 1
    }

    # 2. Remove Scheduled Task if present
    $task = Get-ScheduledTask -TaskName $ServiceName -ErrorAction SilentlyContinue
    if ($task) {
        Write-Host "[CLEANUP] Stopping and removing Scheduled Task '$ServiceName' ..." -ForegroundColor Yellow
        Stop-ScheduledTask -TaskName $ServiceName -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 1
        Unregister-ScheduledTask -TaskName $ServiceName -Confirm:$false
    }

    # 3. Stop any stray python server.py launched from $Root
    $escapedRoot = [Regex]::Escape($Root)
    Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue | Where-Object {
        $_.CommandLine -and ($_.CommandLine -match "server\.py") -and ($_.CommandLine -match $escapedRoot)
    } | ForEach-Object {
        Write-Host "[CLEANUP] Stopping leftover process PID=$($_.ProcessId) ..." -ForegroundColor Yellow
        Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
    }
}

function Set-FirewallRule {
    Write-Host "[FIREWALL] Configuring inbound TCP rule '$FirewallRuleName' (Port=$Port, Remote=$FirewallRemoteAddress) ..." -ForegroundColor Cyan
    $existing = Get-NetFirewallRule -DisplayName $FirewallRuleName -ErrorAction SilentlyContinue
    if ($existing) {
        Remove-NetFirewallRule -DisplayName $FirewallRuleName
    }
    $remoteList = $FirewallRemoteAddress -split "," | ForEach-Object { $_.Trim() } | Where-Object { $_ }
    New-NetFirewallRule `
        -DisplayName $FirewallRuleName `
        -Description "Allow intranet access to DB-MCP Read-Only Server on TCP $Port" `
        -Direction Inbound `
        -Protocol TCP `
        -LocalPort $Port `
        -RemoteAddress $remoteList `
        -Action Allow `
        -Profile Domain,Private | Out-Null
    Write-Host "[OK] Firewall rule '$FirewallRuleName' enabled." -ForegroundColor Green
}

function Test-HealthEndpoint {
    param([int]$TargetPort)
    $url = "http://127.0.0.1:$TargetPort/health"
    for ($i = 1; $i -le 10; $i++) {
        Start-Sleep -Seconds 1
        try {
            $resp = Invoke-RestMethod -Uri $url -Method Get -TimeoutSec 3
            Write-Host "[OK] Health check passed ($url): $($resp | ConvertTo-Json -Compress)" -ForegroundColor Green
            return $true
        } catch {
            # Wait for startup
        }
    }
    Write-Host "[WARN] Health check did not respond yet at $url. Inspect logs in $LogsDir." -ForegroundColor Yellow
    return $false
}

Assert-Administrator
$DetectedNssm = Find-Nssm -Hint $NssmPath

# Handle -Uninstall
if ($Uninstall) {
    Write-Host "==============================================================================" -ForegroundColor Yellow
    Write-Host " Uninstalling $ServiceName" -ForegroundColor Yellow
    Write-Host "==============================================================================" -ForegroundColor Yellow
    Remove-ExistingDeployment -NssmExe $DetectedNssm
    $fw = Get-NetFirewallRule -DisplayName $FirewallRuleName -ErrorAction SilentlyContinue
    if ($fw) {
        Write-Host "[CLEANUP] Removing Firewall rule '$FirewallRuleName' ..." -ForegroundColor Yellow
        Remove-NetFirewallRule -DisplayName $FirewallRuleName
    }
    Write-Host "[OK] Uninstall completed." -ForegroundColor Green
    exit 0
}

if (-not (Test-Path $StartScript)) {
    throw "Startup script not found: $StartScript"
}
$ResolvedPython = Resolve-TargetPython -Requested $PythonExe
New-Item -ItemType Directory -Force -Path $LogsDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $Root "data") | Out-Null

# Decide hosting mode
$EffectiveMode = $Mode
if ($EffectiveMode -eq "Auto") {
    if ($DetectedNssm) {
        $EffectiveMode = "NSSM"
    } else {
        $EffectiveMode = "ScheduledTask"
    }
}
if ($EffectiveMode -eq "NSSM" -and -not $DetectedNssm) {
    throw "Mode 'NSSM' requested, but nssm.exe was not found. Pass -NssmPath <path> or use -Mode ScheduledTask."
}

Write-Host "==============================================================================" -ForegroundColor Cyan
Write-Host " DB-MCP Windows Service Installer" -ForegroundColor Cyan
Write-Host " Service Name : $ServiceName" -ForegroundColor Cyan
Write-Host " Mode         : $EffectiveMode" -ForegroundColor Cyan
Write-Host " Project Root : $Root" -ForegroundColor Cyan
Write-Host " Python       : $ResolvedPython" -ForegroundColor Cyan
Write-Host " Listen       : http://${BindHost}:${Port}/mcp" -ForegroundColor Cyan
Write-Host "==============================================================================" -ForegroundColor Cyan

# Clean previous installation before registering
Remove-ExistingDeployment -NssmExe $DetectedNssm

$PsExe = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
$StdoutLog = Join-Path $LogsDir "service_stdout.log"
$StderrLog = Join-Path $LogsDir "service_stderr.log"

if ($EffectiveMode -eq "NSSM") {
    Write-Host "[1/2] Registering Windows Service via NSSM ($DetectedNssm) ..." -ForegroundColor Cyan
    $psArgs = "-NoProfile -ExecutionPolicy Bypass -File `"$StartScript`" -BindHost $BindHost -Port $Port -Transport http -PythonExe `"$ResolvedPython`""

    & $DetectedNssm install $ServiceName $PsExe $psArgs
    if ($LASTEXITCODE -ne 0) { throw "nssm install failed (exit $LASTEXITCODE)." }

    & $DetectedNssm set $ServiceName AppDirectory $Root | Out-Null
    & $DetectedNssm set $ServiceName DisplayName "DB-MCP Read-Only Server" | Out-Null
    & $DetectedNssm set $ServiceName Description "Enterprise Read-Only DBA MCP Server (HTTP/SSE on port $Port)" | Out-Null
    & $DetectedNssm set $ServiceName Start SERVICE_AUTO_START | Out-Null
    & $DetectedNssm set $ServiceName AppExit Default Restart | Out-Null
    & $DetectedNssm set $ServiceName AppRestartDelay 5000 | Out-Null
    & $DetectedNssm set $ServiceName AppKillProcessTree 1 | Out-Null
    & $DetectedNssm set $ServiceName AppStdout $StdoutLog | Out-Null
    & $DetectedNssm set $ServiceName AppStderr $StderrLog | Out-Null
    & $DetectedNssm set $ServiceName AppStdoutCreationDisposition 4 | Out-Null
    & $DetectedNssm set $ServiceName AppStderrCreationDisposition 4 | Out-Null
    & $DetectedNssm set $ServiceName AppRotateFiles 1 | Out-Null
    & $DetectedNssm set $ServiceName AppRotateOnline 1 | Out-Null
    & $DetectedNssm set $ServiceName AppRotateBytes 10485760 | Out-Null
    & $DetectedNssm set $ServiceName AppEnvironmentExtra "PYTHONUTF8=1`nPYTHONNOUSERSITE=1`nPYTHONPATH=" | Out-Null

    Write-Host "[OK] NSSM service '$ServiceName' registered (AutoStart + CrashRestart + LogRotation)." -ForegroundColor Green

    if (-not $NoStart) {
        Write-Host "[2/2] Starting Windows Service '$ServiceName' ..." -ForegroundColor Cyan
        Start-Service -Name $ServiceName
        Test-HealthEndpoint -TargetPort $Port | Out-Null
    }
} else {
    Write-Host "[1/2] NSSM not found; registering Windows Scheduled Task '$ServiceName' (AtStartup / SYSTEM) ..." -ForegroundColor Cyan

    # Generate small cmd wrapper so stdout & stderr reliably append to logs\
    $WrapperCmd = Join-Path $Root "deploy\_run_service_task.cmd"
    $cmdBody = @(
        "@echo off",
        "setlocal",
        "set PYTHONUTF8=1",
        "set PYTHONNOUSERSITE=1",
        "set PYTHONPATH=",
        "cd /d `"$Root`"",
        "`"$PsExe`" -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$StartScript`" -BindHost $BindHost -Port $Port -Transport http -PythonExe `"$ResolvedPython`" >> `"$StdoutLog`" 2>> `"$StderrLog`""
    ) -join "`r`n"
    [System.IO.File]::WriteAllText($WrapperCmd, $cmdBody + "`r`n", (New-Object System.Text.ASCIIEncoding))

    $Action = New-ScheduledTaskAction -Execute "cmd.exe" -Argument "/c `"$WrapperCmd`"" -WorkingDirectory $Root
    $Trigger = New-ScheduledTaskTrigger -AtStartup
    $Principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $Settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -StartWhenAvailable `
        -ExecutionTimeLimit (New-TimeSpan -Days 0) `
        -RestartCount 999 `
        -RestartInterval (New-TimeSpan -Minutes 1) `
        -MultipleInstances IgnoreNew

    Register-ScheduledTask `
        -TaskName $ServiceName `
        -Description "Enterprise Read-Only DBA MCP Server (HTTP/SSE on port $Port, AtStartup, AutoRestart)" `
        -Action $Action `
        -Trigger $Trigger `
        -Principal $Principal `
        -Settings $Settings `
        -Force | Out-Null

    Write-Host "[OK] Scheduled Task '$ServiceName' registered (AtStartup, SYSTEM, no time limit, auto-restart)." -ForegroundColor Green

    if (-not $NoStart) {
        Write-Host "[2/2] Starting Scheduled Task '$ServiceName' ..." -ForegroundColor Cyan
        Start-ScheduledTask -TaskName $ServiceName
        Test-HealthEndpoint -TargetPort $Port | Out-Null
    }
}

if ($OpenFirewall) {
    Set-FirewallRule
}

Write-Host ""
Write-Host "==============================================================================" -ForegroundColor Green
Write-Host "[SUCCESS] $ServiceName deployment finished (Mode=$EffectiveMode)." -ForegroundColor Green
Write-Host "  Health URL : http://127.0.0.1:${Port}/health"
Write-Host "  MCP URL    : http://${BindHost}:${Port}/mcp"
Write-Host "  Stdout Log : $StdoutLog"
Write-Host "  Stderr Log : $StderrLog"
Write-Host "  Uninstall  : powershell -ExecutionPolicy Bypass -File .\deploy\install_windows_service.ps1 -Uninstall"
Write-Host "==============================================================================" -ForegroundColor Green
