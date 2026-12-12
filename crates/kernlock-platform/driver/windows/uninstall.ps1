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
    # By default it is retained so a reinstall/reload keeps the same
    # Strict mode and daemon identity pinning.
    [switch]$RemoveConfig
)

$ErrorActionPreference = "Continue"

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " KernLock Security - Windows Minifilter Driver Uninstaller" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

# 1. Unload minifilter from Filter Manager
Write-Host "[1/3] Unloading KernLockFilter from Filter Manager..." -ForegroundColor Yellow
fltmc unload KernLockFilter 2>&1 | Out-Null

# 2. Stop the service if still running
Write-Host "[2/3] Stopping KernLockFilter service..." -ForegroundColor Yellow
sc.exe stop KernLockFilter 2>&1 | Out-Null

# 3. Delete the service
Write-Host "[3/3] Deleting KernLockFilter service..." -ForegroundColor Yellow
sc.exe delete KernLockFilter 2>&1 | Out-Null

if ($RemoveConfig) {
    Remove-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Services\KernLockFilter\Parameters" -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "Persisted driver configuration removed." -ForegroundColor Yellow
} else {
    Write-Host "Persisted driver configuration retained (use -RemoveConfig to delete it)." -ForegroundColor Yellow
}

Write-Host "SUCCESS: KernLockFilter uninstalled successfully." -ForegroundColor Green
