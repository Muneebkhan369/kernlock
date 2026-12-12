# Emit MSBuild errors as a GitHub Actions annotation (job logs require
# sign-in; annotations are readable via API). Bounded and escaped.
$candidates = @(
    (Join-Path $PSScriptRoot 'msbuild.log'),
    (Join-Path (Get-Location) 'msbuild.log'),
    (Join-Path $env:GITHUB_WORKSPACE 'msbuild.log')
)
$found = $candidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if ($found) {
    $text = Get-Content $found -Raw
    if ($text.Length -gt 3000) { $text = $text.Substring($text.Length - 3000) }
    $text = $text.Replace('%', '%25').Replace("`r", '%0D').Replace("`n", '%0A')
    Write-Host "::error title=MSBuild errors ($found)::$text"
} else {
    Write-Host "::error title=MSBuild errors::msbuild.log not found in: $($candidates -join '; ')"
}
