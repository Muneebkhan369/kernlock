#Requires -RunAsAdministrator
<#
.SYNOPSIS Disposable-VM native runtime harness (P15). Run ONLY in a
throwaway Windows VM with test-signing enabled (test package) or a
WHQL-signed production package. Compilation/Inf2Cat/test-signing in CI
do NOT count as runtime verification; this harness produces that
evidence. Fails loudly (exit 2) on preflight mismatch - no silent skips.
Altitude 325000 is a development placeholder until Microsoft assigns one.
#>
[CmdletBinding()]
param(
  [ValidateSet('Preflight','Install','Auth','Verdicts','StrictPersistence','RebootVerify','ReparseToctou','Unload','Cleanup')]
  [string]$Phase = 'Preflight',
  [ValidateSet('Test','Production')][string]$PackageKind = 'Test',
  [string]$PackageDir = $PSScriptRoot,
  [string]$ResultsPath = "$env:TEMP\kernlock-vm-results.json"
)
$ErrorActionPreference = 'Stop'
function Fail($m) { Write-Error $m; exit 2 }
function Record($name, $ok, $detail) {
  $r = @{ phase=$Phase; check=$name; ok=$ok; detail=$detail; at=(Get-Date).ToUniversalTime().ToString('o') }
  $r | ConvertTo-Json -Compress | Add-Content $ResultsPath
  Write-Host ("[{0}] {1}: {2}" -f $(if($ok){'PASS'}else{'FAIL'}), $name, $detail)
  if (-not $ok) { Fail "$name failed: $detail" }
}
$testSigning = (bcdedit /enum '{current}' | Select-String 'testsigning\s+Yes') -ne $null
switch ($Phase) {
  'Preflight' {
    if ($PackageKind -eq 'Test' -and -not $testSigning) { Fail 'Test package requires testsigning on (disposable VM only)' }
    if ($PackageKind -eq 'Production' -and $testSigning) { Fail 'Production package must not run with testsigning on' }
    foreach ($f in 'kernlock_filter.sys','kernlock_filter.inf','kernlock_filter.cat') {
      if (-not (Test-Path (Join-Path $PackageDir $f))) { Fail "missing $f in $PackageDir" }
    }
    Record 'preflight' $true "kind=$PackageKind testsigning=$testSigning"
  }
  'Install' {
    & (Join-Path $PackageDir 'install.ps1') -PackageKind $PackageKind
    $svc = Get-Service KernLockFilter -ErrorAction SilentlyContinue
    Record 'driver-service' ($null -ne $svc) "status=$($svc.Status)"
    $filters = fltmc filters
    Record 'fltmc-registered' ($filters -match 'KernLockFilter') ($filters -join ';')
  }
  'Auth' {
    # Unauthorized client: an unprivileged/non-pinned process connecting
    # to \KernLockPort must be rejected by the DACL/ConnectNotify.
    # The daemon harness binary performs probe/production connects;
    # absence is a loud failure, not a skip.
    $harness = Join-Path $PackageDir 'kernlock-vm-harness.exe'
    if (-not (Test-Path $harness)) { Fail "harness binary missing: $harness (build vm-harness crate first)" }
    & $harness auth; Record 'auth' ($LASTEXITCODE -eq 0) "exit=$LASTEXITCODE"
  }
  'Verdicts' {
    $harness = Join-Path $PackageDir 'kernlock-vm-harness.exe'
    if (-not (Test-Path $harness)) { Fail "harness binary missing: $harness" }
    & $harness verdicts; Record 'verdicts-replay-nonce-sequence' ($LASTEXITCODE -eq 0) "exit=$LASTEXITCODE"
  }
  'StrictPersistence' {
    $v = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\KernLockFilter\Parameters' -ErrorAction SilentlyContinue).StrictMode
    Record 'strict-persisted' ($v -eq 1) "StrictMode=$v (set Strict via daemon, reboot, run RebootVerify)"
  }
  'RebootVerify' {
    $svc = Get-Service KernLockFilter -ErrorAction SilentlyContinue
    Record 'post-reboot-service' ($null -ne $svc) "status=$($svc.Status) demand-start=no enforcement until load (documented)"
  }
  'ReparseToctou' {
    $harness = Join-Path $PackageDir 'kernlock-vm-harness.exe'
    if (-not (Test-Path $harness)) { Fail "harness binary missing: $harness" }
    & $harness reparse-toctou; Record 'reparse-toctou' ($LASTEXITCODE -eq 0) "exit=$LASTEXITCODE"
  }
  'Unload' {
    & (Join-Path $PackageDir 'uninstall.ps1')
    Record 'unload-uninstall' ($LASTEXITCODE -eq 0) "exit=$LASTEXITCODE"
  }
  'Cleanup' {
    Remove-Item $ResultsPath -ErrorAction SilentlyContinue
    Record 'cleanup' $true 'results removed'
  }
}
