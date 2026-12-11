# Diagnostic only (GitHub Actions): run a nested MSBuild of the driver
# project, capture its output, and emit error lines as an Actions
# annotation (job logs require sign-in). Guarded against recursion by
# KERNLOCK_CI_PROBE; does not affect the real build result.
$ErrorActionPreference = 'Continue'
try {
    $proj = Join-Path $PSScriptRoot 'kernlock_filter.vcxproj'
    $env:KERNLOCK_CI_PROBE = '1'
    $raw = & msbuild $proj /p:Configuration=Release /p:Platform=x64 `
        /p:TargetVersion=Windows10 /p:SignMode=Off /p:EnableInfVerif=false `
        /p:EnableApiValidator=false /p:EnableInf2Cat=false `
        /v:minimal /nologo 2>&1 | Out-String
    $lines = $raw -split "`n" | Where-Object { $_ -match 'error|warning C|fatal' }
    $out = ($lines -join "`n")
    if (-not $out) { $out = "(no error lines; raw tail:) " + $raw.Substring([Math]::Max(0, $raw.Length - 2000)) }
    if ($out.Length -gt 3000) { $out = $out.Substring(0, 3000) }
    $out = $out.Replace('%', '%25').Replace("`r", '%0D').Replace("`n", '%0A')
    Write-Host "::error title=nested msbuild probe::$out"
} catch {
    $msg = $_.Exception.Message.Replace('%', '%25').Replace("`n", '%0A')
    Write-Host "::error title=nested msbuild probe failed to run::$msg"
}
