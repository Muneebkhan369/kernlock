#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs and starts the KernLock Filesystem Minifilter Driver.
.DESCRIPTION
    Installs kernlock_filter.inf, copies kernlock_filter.sys to C:\Windows\System32\drivers,
    creates the KernLockFilter service, and attaches the minifilter using fltmc.
#>

[CmdletBinding()]
param (
    [string]$DriverPath = $PSScriptRoot
)

$ErrorActionPreference = "Stop"

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " KernLock Security - Windows Minifilter Driver Installer" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan

# 1. Verify administrative privileges
$currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "Administrative privileges are required to install kernel drivers."
    exit 1
}

# 2. Check test-signing / driver signing requirements.
# A development (test-signed) driver cannot load with testsigning off,
# and a production driver must be WHQL-signed. Verify with signtool
# when available; never warn-and-continue past an unverifiable driver.
$codeIntegrity = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\CI" -Name "Testsigning" -ErrorAction SilentlyContinue
$testSigningOn = $codeIntegrity -and $codeIntegrity.Testsigning -eq 1
if (-not $testSigningOn) {
    Write-Warning "Windows Testsigning is not enabled. A test-signed development driver requires 'bcdedit /set testsigning on' followed by a reboot; a production driver must be WHQL attestation signed by Microsoft."
}

# 3. Locate files — all three package components are required. A missing
# .sys or .cat previously went unchecked and the script exited 0.
$infFile = Join-Path $DriverPath "kernlock_filter.inf"
$sysFile = Join-Path $DriverPath "kernlock_filter.sys"
$catFile = Join-Path $DriverPath "kernlock_filter.cat"

if (-not (Test-Path $infFile)) {
    Write-Error "INF file not found at: $infFile"
    exit 1
}
if (-not (Test-Path $sysFile)) {
    Write-Error "Driver binary not found at: $sysFile"
    exit 1
}
if (-not (Test-Path $catFile)) {
    Write-Error "Driver catalog not found at: $catFile (run Inf2Cat before installing)"
    exit 1
}

# 3b. Verify the driver signature before installing. With testsigning off
# this must be a WHQL/Microsoft signature; with testsigning on a
# test signature rooted in the local test root is accepted (/pa).
$signtool = (Get-Command signtool.exe -ErrorAction SilentlyContinue).Source
if (-not $signtool) {
    Write-Error "signtool.exe not found; cannot verify the driver signature, refusing to install."
    exit 1
}
& $signtool verify /pa /v $sysFile
if ($LASTEXITCODE -ne 0) {
    Write-Error "Driver signature verification failed for $sysFile (exit $LASTEXITCODE); refusing to install."
    exit 1
}
& $signtool verify /pa /v $catFile
if ($LASTEXITCODE -ne 0) {
    Write-Error "Catalog signature verification failed for $catFile (exit $LASTEXITCODE); refusing to install."
    exit 1
}

# 4. Install INF via DefaultInstall (no Invoke-Expression: fixed args only)
Write-Host "[1/3] Installing INF: $infFile" -ForegroundColor Yellow
& rundll32.exe setupapi,InstallHinfSection DefaultInstall 128 $infFile
if ($LASTEXITCODE -ne 0) {
    Write-Error "INF installation failed (exit $LASTEXITCODE)."
    exit 1
}

# 5. Start / Load Minifilter — a load failure is fatal, not a warning.
Write-Host "[2/3] Loading Minifilter Driver (KernLockFilter)..." -ForegroundColor Yellow
$loadResult = fltmc load KernLockFilter 2>&1
Write-Host $loadResult
if ($LASTEXITCODE -ne 0) {
    Write-Error "fltmc load KernLockFilter failed (exit $LASTEXITCODE): $loadResult"
    exit 1
}

# 6. Verify driver status — absence is fatal, not a warning.
Write-Host "[3/3] Verifying Minifilter status..." -ForegroundColor Yellow
$filters = fltmc filters
if ($filters -match "KernLockFilter") {
    Write-Host "SUCCESS: KernLockFilter is active and attached to filesystems." -ForegroundColor Green
    Write-Host "Altitude: 325000 (FSFilter Anti-Virus, development placeholder — see kernlock_filter.h)" -ForegroundColor Green
    Write-Host "Communication Port: \KernLockFilterPort" -ForegroundColor Green
} else {
    Write-Error "KernLockFilter does not appear in active filters after install. Review Event Viewer (System log)."
    exit 1
}
