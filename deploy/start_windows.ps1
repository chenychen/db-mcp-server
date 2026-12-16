# -*- coding: utf-8 -*-
# Windows Startup Script (PowerShell 5.1+ compatible)
param(
    [string]$BindHost = "0.0.0.0",
    [int]$Port = 8095,
    [string]$Transport = "http",
    [string]$PythonExe = ""
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

$env:PYTHONUTF8 = "1"
$env:PYTHONPATH = ""
$env:PYTHONNOUSERSITE = "1"

# Load .env if present
$EnvFile = Join-Path $Root ".env"
if (Test-Path $EnvFile) {
    Get-Content $EnvFile | ForEach-Object {
        $line = $_.Trim()
        if ($line -and -not $line.StartsWith("#") -and $line.Contains("=")) {
            $idx = $line.IndexOf("=")
            $k = $line.Substring(0, $idx).Trim()
            $v = $line.Substring($idx + 1).Trim().Trim('"').Trim("'")
            if ($k -and $v) {
                [System.Environment]::SetEnvironmentVariable($k, $v, "Process")
            }
        }
    }
}

$env:DB_MCP_TRANSPORT = $Transport
$env:DB_MCP_HOST = $BindHost
$env:DB_MCP_PORT = "$Port"

# Resolve Python interpreter: -PythonExe -> .venv -> $env:DB_MCP_PYTHON -> PATH
$VenvPython = Join-Path $Root ".venv\Scripts\python.exe"
$ResolvedPython = $null
if ($PythonExe -and (Test-Path $PythonExe)) {
    $ResolvedPython = (Resolve-Path $PythonExe).Path
} elseif (Test-Path $VenvPython) {
    $ResolvedPython = $VenvPython
} elseif ($env:DB_MCP_PYTHON -and (Test-Path $env:DB_MCP_PYTHON)) {
    $ResolvedPython = (Resolve-Path $env:DB_MCP_PYTHON).Path
} else {
    $pyCmd = Get-Command python -ErrorAction SilentlyContinue
    if ($pyCmd) {
        $ResolvedPython = $pyCmd.Source
    } else {
        throw "Python executable not found. Checked '$VenvPython', env:DB_MCP_PYTHON, and PATH."
    }
}

New-Item -ItemType Directory -Force -Path (Join-Path $Root "logs") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $Root "data") | Out-Null

$DemoDb = Join-Path $Root "data\demo_dba.db"
if (-not (Test-Path $DemoDb)) {
    & $ResolvedPython (Join-Path $Root "server.py") --init-demo-db
}

Write-Host "[db-mcp-server] Python: $ResolvedPython" -ForegroundColor DarkCyan
Write-Host "[db-mcp-server] Starting Read-Only DBA MCP Server ($Transport on ${BindHost}:${Port})..." -ForegroundColor Cyan
& $ResolvedPython (Join-Path $Root "server.py") --transport $Transport --host $BindHost --port $Port
exit $LASTEXITCODE
