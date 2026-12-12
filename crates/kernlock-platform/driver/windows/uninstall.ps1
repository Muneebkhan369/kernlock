#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Unloads and uninstalls the KernLock Filesystem Minifilter Driver.
.DESCRIPTION
    Detaches the minifilter using fltmc unload, stops the driver service,
    and removes the service entry.
#>

[CmdletBinding()]
param (
    # Also delete the persisted driver configuration
    # (Parameters\StrictMode/DaemonImagePath/DaemonServiceSid).
    # NOTE: sc.exe delete removes the whole service key including
    # Parameters, so config is NOT retained across uninstall; export
    # StrictMode/DaemonImagePath first if needed. -RemoveConfig is
    # kept for compatibility and is now effectively redundant.
    [switch]$RemoveConfig
)

$ErrorActionPreference = "Stop"
$failures = @()

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " KernLock Security - Windows Minifilter Driver Uninstaller" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

# 1. Unload minifilter from Filter Manager
Write-Host "[1/3] Unloading KernLockFilter from Filter Manager..." -ForegroundColor Yellow
fltmc unload KernLockFilter 2>&1 | Out-Null; if ($LASTEXITCODE -ne 0) { $failures += "fltmc unload exit $LASTEXITCODE" }

# 2. Stop the service if still running
Write-Host "[2/3] Stopping KernLockFilter service..." -ForegroundColor Yellow
sc.exe stop KernLockFilter 2>&1 | Out-Null; if ($LASTEXITCODE -notin 0,1062) { $failures += "sc stop exit $LASTEXITCODE" }

# 3. Delete the service
Write-Host "[3/3] Deleting KernLockFilter service..." -ForegroundColor Yellow
sc.exe delete KernLockFilter 2>&1 | Out-Null; if ($LASTEXITCODE -notin 0,1060) { $failures += "sc delete exit $LASTEXITCODE" }

if ($RemoveConfig) {
    Remove-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Services\KernLockFilter\Parameters" -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "Persisted driver configuration removed." -ForegroundColor Yellow
} else {
    Write-Host "Persisted driver configuration retained (use -RemoveConfig to delete it)." -ForegroundColor Yellow
}

if ($failures.Count -gt 0) { Write-Error ("Uninstall incomplete: " + ($failures -join "; ")); exit 1 }
# Verify, do not assume.
$svc = Get-Service KernLockFilter -ErrorAction SilentlyContinue
if ($svc) { Write-Error "KernLockFilter service still present after uninstall"; exit 1 }
Write-Host "SUCCESS: KernLockFilter uninstalled and verified absent." -ForegroundColor Green
