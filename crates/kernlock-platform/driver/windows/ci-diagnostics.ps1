# Emit MSBuild errors as a GitHub Actions annotation so CI driver-build
# failures are readable via the check-run annotations API (job logs
# require sign-in). Bounded and escaped; no-op content if no log.
$log = Join-Path $PSScriptRoot 'msbuild.log'
if (Test-Path $log) {
    $text = Get-Content $log -Raw
    if ($text.Length -gt 3000) { $text = $text.Substring($text.Length - 3000) }
    $text = $text.Replace('%', '%25').Replace("`r", '%0D').Replace("`n", '%0A')
    Write-Host "::error title=Minifilter driver build errors::$text"
} else {
    Write-Host "::error title=Minifilter driver build errors::msbuild.log not found (diagnostics target ran, file logger did not produce a log)"
}
