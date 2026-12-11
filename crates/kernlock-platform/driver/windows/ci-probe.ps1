# Diagnostic only (GitHub Actions): compile kernlock_filter.c directly
# with cl.exe and emit compiler output as an Actions annotation, since
# job logs require sign-in. Does not affect the real build result.
$ErrorActionPreference = 'Continue'
try {
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    $vs = & $vswhere -latest -property installationPath
    $cl = Get-ChildItem "$vs\VC\Tools\MSVC" -Directory | Sort-Object Name -Descending |
        Select-Object -First 1 | ForEach-Object { Join-Path $_.FullName 'bin\Hostx64\x64\cl.exe' }
    $pkgRoot = Join-Path $PSScriptRoot 'packages'
    $km = Get-ChildItem $pkgRoot -Recurse -Directory -Filter 'km' |
        Where-Object { $_.FullName -match 'Include' } | Select-Object -First 1
    $shared = Join-Path (Split-Path $km.FullName -Parent) 'shared'
    $src = Join-Path $PSScriptRoot 'kernlock_filter.c'
    $out = & $cl /c /nologo /W4 /WX /kernel /D_AMD64_ /DAMD64 /D_WIN64 `
        /DNTDDI_VERSION=0x0A000000 /D_WIN32_WINNT=0x0A00 `
        "/I$($km.FullName)" "/I$shared" "/I$PSScriptRoot" `
        "/Fo$env:TEMP\kernlock_probe.obj" $src 2>&1 | Out-String
    if ($out.Length -gt 3000) { $out = $out.Substring(0, 3000) }
    $out = $out.Replace('%', '%25').Replace("`r", '%0D').Replace("`n", '%0A')
    Write-Host "::error title=cl.exe probe (km=$($km.FullName))::$out"
} catch {
    $msg = $_.Exception.Message.Replace('%', '%25').Replace("`n", '%0A')
    Write-Host "::error title=cl.exe probe failed to run::$msg"
}
