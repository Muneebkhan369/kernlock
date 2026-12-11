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
    [string]$DriverPath = $PSScriptRoot,
    # Persisted Strict mode the driver starts in (fail-closed before
    # the daemon connects). Default on; pass -StrictMode:$false only
    # for a deliberate Protection/Audit deployment.
    [bool]$StrictMode = $true,
    # Full path of the daemon executable. If set, only that image may
    # connect to the driver port (in addition to the token check).
    # An NT device path (\Device\HarddiskVolumeN\...) pins exactly;
    # a Win32 path (C:\...) is matched as a suffix after the drive.
    [string]$DaemonImagePath = "",
    # String SID (S-1-...) of the daemon service account, e.g. a
    # virtual service account SID. Added to the port DACL and accepted
    # by the driver's connect authentication.
    [string]$DaemonServiceSid = "",
    # Test = test-signed development package (requires testsigning on,
    # disposable VM only). Production = WHQL-signed; refused while
    # testsigning is on. Altitude 325000 is a dev placeholder either way.
    [ValidateSet('Test','Production')][string]$PackageKind = 'Test'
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
if ($PackageKind -eq 'Test' -and -not $testSigningOn) {
    Write-Error "Test package requires testsigning on ('bcdedit /set testsigning on' + reboot, disposable VM only). Refusing to install a test-signed driver that cannot load."
    exit 1
}
if ($PackageKind -eq 'Production' -and $testSigningOn) {
    Write-Error "Production package refused while testsigning is on; production requires WHQL attestation signing and testsigning off."
    exit 1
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
Write-Host "[1/4] Installing INF: $infFile" -ForegroundColor Yellow
& rundll32.exe setupapi,InstallHinfSection DefaultInstall 128 $infFile
if ($LASTEXITCODE -ne 0) {
    Write-Error "INF installation failed (exit $LASTEXITCODE)."
    exit 1
}

# 4b. Write driver authentication/Strict configuration BEFORE loading,
# so the driver never runs with unintended defaults. Any failure here
# is fatal: a driver loaded without the configured identity pinning
# would accept any SYSTEM/Administrator process as its daemon.
Write-Host "[2/4] Writing driver configuration (StrictMode=$StrictMode)..." -ForegroundColor Yellow
if ($DaemonServiceSid -and $DaemonServiceSid -notmatch '^S-1-\d+(-\d+)+$') {
    Write-Error "DaemonServiceSid '$DaemonServiceSid' is not a valid string SID (expected S-1-...)."
    exit 1
}
if ($DaemonImagePath -and $DaemonImagePath -notmatch '^\\Device\\') {
    if (-not (Test-Path $DaemonImagePath)) {
        Write-Error "DaemonImagePath '$DaemonImagePath' does not exist."
        exit 1
    }
    $DaemonImagePath = (Resolve-Path $DaemonImagePath).Path
}
if (-not $DaemonImagePath) {
    Write-Warning "No -DaemonImagePath given: any SYSTEM/Administrator process (or the configured service SID) will be able to connect as the daemon. Set -DaemonImagePath for production."
}
$paramsKey = "HKLM:\SYSTEM\CurrentControlSet\Services\KernLockFilter\Parameters"
try {
    if (-not (Test-Path $paramsKey)) {
        New-Item -Path $paramsKey -Force | Out-Null
    }
    New-ItemProperty -Path $paramsKey -Name "StrictMode" -PropertyType DWord -Value ([int]$StrictMode) -Force | Out-Null
    if ($DaemonImagePath) {
        New-ItemProperty -Path $paramsKey -Name "DaemonImagePath" -PropertyType String -Value $DaemonImagePath -Force | Out-Null
    } else {
        Remove-ItemProperty -Path $paramsKey -Name "DaemonImagePath" -ErrorAction SilentlyContinue
    }
    if ($DaemonServiceSid) {
        New-ItemProperty -Path $paramsKey -Name "DaemonServiceSid" -PropertyType String -Value $DaemonServiceSid -Force | Out-Null
    } else {
        Remove-ItemProperty -Path $paramsKey -Name "DaemonServiceSid" -ErrorAction SilentlyContinue
    }
    # Read back and verify: a silently unwritten value would change
    # the driver's authentication/boot behaviour.
    $written = Get-ItemProperty -Path $paramsKey
    if ([int]$written.StrictMode -ne [int]$StrictMode) {
        throw "StrictMode readback mismatch (wrote $([int]$StrictMode), read $($written.StrictMode))"
    }
    if ($DaemonImagePath -and $written.DaemonImagePath -ne $DaemonImagePath) {
        throw "DaemonImagePath readback mismatch"
    }
    if ($DaemonServiceSid -and $written.DaemonServiceSid -ne $DaemonServiceSid) {
        throw "DaemonServiceSid readback mismatch"
    }
} catch {
    Write-Error "Failed to write driver configuration under ${paramsKey}: $_"
    exit 1
}

# 5. Start / Load Minifilter — a load failure is fatal, not a warning.
Write-Host "[3/4] Loading Minifilter Driver (KernLockFilter)..." -ForegroundColor Yellow
$loadResult = fltmc load KernLockFilter 2>&1
Write-Host $loadResult
if ($LASTEXITCODE -ne 0) {
    Write-Error "fltmc load KernLockFilter failed (exit $LASTEXITCODE): $loadResult"
    exit 1
}

# 6. Verify driver status — absence is fatal, not a warning.
Write-Host "[4/4] Verifying Minifilter status..." -ForegroundColor Yellow
$filters = fltmc filters
if ($filters -match "KernLockFilter") {
    Write-Host "SUCCESS: KernLockFilter is active and attached to filesystems." -ForegroundColor Green
    Write-Host "Altitude: 325000 (FSFilter Anti-Virus, development placeholder — see kernlock_filter.h)" -ForegroundColor Green
    Write-Host "Communication Port: \KernLockFilterPort" -ForegroundColor Green
} else {
    Write-Error "KernLockFilter does not appear in active filters after install. Review Event Viewer (System log)."
    exit 1
}
